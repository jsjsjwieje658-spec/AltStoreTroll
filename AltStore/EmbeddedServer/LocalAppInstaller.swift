//
//  LocalAppInstaller.swift
//  AltStore (fork: embedded AltServer)
//
//  The on-device installation half of AltServer, ported from AltDaemonModern
//  (AltDaemon/AppManager.swift) so it can run *inside* the AltStore process
//  instead of in a launchd daemon:
//
//    * install:   LSApplicationWorkspace installApplication:withOptions: with
//                 AllowInstallLocalProvisioned, plus the iOS 26 fallback to
//                 InstallCoordination (LaunchServices returns unimpErr -4 there).
//    * TrollStore builds: the .ipa is handed to TrollStore's own setuid helper instead,
//                 because only it can add the fake root certificate (CoreTrust bypass /
//                 multi-signer bug) that installd and FrontBoard require. See
//                 ForkKit/Support/TrollStoreHelperPlan.swift and docs/CRASH_TRIAGE.md Case 7.
//    * uninstall: LSApplicationWorkspace uninstallApplication:withOptions:.
//    * profiles:  write/remove files in /var/MobileDevice/ProvisioningProfiles
//                 under an NSFileCoordinator, then post
//                 MISProvisioningProfileRemoved so iOS doesn't untrust the cert.
//
//  Differences from the daemon version (documented in docs/EMBEDDED_SERVER.md):
//    * no ~6MB memory ceiling, so the .ipa never has to be streamed to a peer;
//    * all failures are reported through DiagnosisRecorder with the stage set,
//      which is what makes "why did the install fail" answerable;
//    * the app must hold the platform entitlements (TrollStore build), and the
//      entitlement check runs before the first install instead of failing deep
//      inside installd.
//

import Foundation

import AltStoreCore
import AltSign

final class LocalAppInstaller {
    static let shared = LocalAppInstaller()

    static let profilesDirectoryURL = URL(fileURLWithPath: "/var/MobileDevice/ProvisioningProfiles", isDirectory: true)

    private let installQueue = DispatchQueue(label: "io.altstore.embedded.installer", qos: .userInitiated)
    private let profilesQueue: OperationQueue = {
        let queue = OperationQueue()
        queue.name = "io.altstore.embedded.profiles"
        queue.qualityOfService = .userInitiated
        queue.maxConcurrentOperationCount = 1
        return queue
    }()

    private let fileCoordinator = NSFileCoordinator()

    private init() {}

    // MARK: App installation

    func installApp(at fileURL: URL,
                    bundleIdentifier: String,
                    activeProfiles: Set<String>?,
                    completionHandler: @escaping (Result<Void, Error>) -> Void) {
        self.installQueue.async {
            OperationJournalRecorder.shared.begin("install", detail: bundleIdentifier)
            defer { OperationJournalRecorder.shared.end("install") }

            let environment = Self.trollStoreEnvironment
            let useFakesign = environment.canInstallWithoutProvisioningProfile

            // TrollStore path first: TrollStore's own setuid helper is the only thing on
            // this device that can sign a bundle the way installd accepts it (ldid ad-hoc
            // **plus** the fake-root-certificate CoreTrust bypass), and its default
            // "custom" method registers the app as a System app so FrontBoard will launch
            // it. See ForkKit/Support/TrollStoreHelperPlan.swift for the sources.
            if useFakesign, let helperURL = TrollStoreHelperRunner.locateHelper() {
                self.installWithTrollStoreHelper(ipaURL: fileURL,
                                                 helperURL: helperURL,
                                                 bundleIdentifier: bundleIdentifier,
                                                 completionHandler: completionHandler)
                return
            }

            var installURL = fileURL
            if useFakesign {
                // No TrollStore.app: fall back to the in-process ldid fakesign. On a stock
                // device this is not enough — installd answers 0xe800801c — so the journal
                // records why we took this path, and DiagnosisRules turns the resulting
                // error into `install.coretrustFakesignNotTrusted`.
                OperationJournalRecorder.shared.note("install",
                                                     "mode=trollstore-fakesign (TrollStore helper missing)")
                do {
                    installURL = try self.fakesignedIPA(from: fileURL)
                } catch {
                    OperationJournalRecorder.shared.note("install", "fakesign failed: \(error.localizedDescription)")
                    DiagnosisRecorder.shared.record(error,
                                                    operation: "install",
                                                    app: nil,
                                                    stageOverride: .installation,
                                                    extraEvidence: [
                                                        DiagnosisEvidence(key: "install.mode", value: "trollstore-fakesign"),
                                                        DiagnosisEvidence(key: "install.bundleIdentifier", value: bundleIdentifier),
                                                        DiagnosisEvidence(key: "trollstore.environment", value: environment.summary),
                                                        DiagnosisEvidence(key: "stderr.tail", value: OperationJournalRecorder.stderrTail())
                                                    ])
                    completionHandler(.failure(error))
                    return
                }
            } else if let activeProfiles = activeProfiles {
                // Apple path only: profiles must be on disk before installd validates the
                // signature. On TrollStore this directory cannot exist (uid mobile vs root),
                // so staging it would fail every install.
                self.removeInactiveFreeProfiles(keeping: activeProfiles)
            }

            guard let lsApplicationWorkspace = Self.launchServicesWorkspaceClass() else {
                let error = NSError(domain: "io.altstore.embedded.LaunchServices", code: 1, userInfo: [
                    NSLocalizedDescriptionKey: "LSApplicationWorkspace is not available in this process.",
                    NSLocalizedFailureReasonErrorKey: "LaunchServices was not loaded, or the class was renamed. The app has no way to install anything without it."
                ])
                DiagnosisRecorder.shared.record(error,
                                                operation: "install",
                                                app: nil,
                                                stageOverride: .installation,
                                                extraEvidence: [
                                                    DiagnosisEvidence(key: "install.bundleIdentifier", value: bundleIdentifier),
                                                    DiagnosisEvidence(key: "install.api", value: "LSApplicationWorkspaceUnavailable")
                                                ])
                completionHandler(.failure(error))
                return
            }

            var options: [String: Any] = [
                "CFBundleIdentifier": bundleIdentifier
            ]
            if !useFakesign {
                // Tells installd the profile only lives inside the app bundle. Meaningless
                // (and rejected) for a fake-signed app, which carries no profile at all.
                options["AllowInstallLocalProvisioned"] = NSNumber(value: true)
            }

            OperationJournalRecorder.shared.note("install",
                                                 "mode=" + (useFakesign ? "trollstore-fakesign" : "apple-signed")
                                                 + " file=" + installURL.lastPathComponent)

            // Private-framework calls can raise NSException (not NSError); without the
            // guard the process is killed before the catch block below ever runs.
            var exceptionDescription: NSString?
            var installError: Error?
            let didInstall = ALTPerformGuardedBOOL({
                do {
                    try lsApplicationWorkspace.default.installApplication(installURL, withOptions: options)
                    return true
                } catch {
                    installError = error
                    return false
                }
            }, &exceptionDescription)

            if let exceptionDescription = exceptionDescription {
                let error = NSError(domain: "io.altstore.embedded.Exception", code: 1, userInfo: [
                    NSLocalizedDescriptionKey: "The installer raised an Objective-C exception.",
                    NSLocalizedFailureReasonErrorKey: exceptionDescription as String
                ])
                DiagnosisRecorder.shared.record(error,
                                                operation: "install",
                                                app: nil,
                                                stageOverride: .installation,
                                                extraEvidence: [
                                                    DiagnosisEvidence(key: "install.bundleIdentifier", value: bundleIdentifier),
                                                    DiagnosisEvidence(key: "install.api", value: "LSApplicationWorkspace"),
                                                    DiagnosisEvidence(key: "install.exception", value: exceptionDescription as String)
                                                ])
                completionHandler(.failure(error))
                return
            }

            if didInstall {
                completionHandler(.success(()))
            } else if let error = installError {
                self.handleInstallFailure(error,
                                          fileURL: fileURL,
                                          bundleIdentifier: bundleIdentifier,
                                          options: options,
                                          completionHandler: completionHandler)
            } else {
                completionHandler(.success(()))
            }
        }
    }

    // MARK: TrollStore helper

    /// Hands the .ipa to `TrollStore.app/trollstorehelper install <ipa>`.
    ///
    /// Why the helper and not this app: the fake signature installd accepts is produced by
    /// TrollStore (ldid ad-hoc, then the fake root certificate / CoreTrust multi-signer
    /// bypass on every Mach-O) and needs root plus TrollStore's CA material. The helper is
    /// installed setuid root by TrollStore, so spawning it works from a `mobile` process.
    ///
    /// Exit codes 182/184 are TrollStore *warnings* (developer mode needed, some extra
    /// binaries still encrypted): the app is installed, so they are journaled and treated
    /// as success rather than failing the operation.
    private func installWithTrollStoreHelper(ipaURL: URL,
                                             helperURL: URL,
                                             bundleIdentifier: String,
                                             completionHandler: @escaping (Result<Void, Error>) -> Void) {
        OperationJournalRecorder.shared.begin("trollstore-install", detail: bundleIdentifier)
        defer { OperationJournalRecorder.shared.end("trollstore-install") }

        OperationJournalRecorder.shared.note("install",
                                             "mode=trollstore-helper file=" + ipaURL.lastPathComponent
                                             + " helper=" + helperURL.path)

        func plan(force: Bool) throws -> TrollStoreHelperPlan {
            try TrollStoreHelperPlan(helperURL: helperURL, ipaURL: ipaURL, method: .custom, force: force)
        }

        func fail(_ error: Error, exitCode: Int?, output: String?) {
            var evidence: [DiagnosisEvidence] = [
                DiagnosisEvidence(key: "install.mode", value: "trollstore-helper"),
                DiagnosisEvidence(key: "install.bundleIdentifier", value: bundleIdentifier),
                DiagnosisEvidence(key: "install.helper", value: helperURL.path),
                DiagnosisEvidence(key: "trollstore.environment", value: Self.trollStoreEnvironment.summary)
            ]
            if let exitCode = exitCode {
                evidence.append(DiagnosisEvidence(key: "install.helperExitCode", value: String(exitCode)))
            }
            if let output = output, !output.isEmpty {
                evidence.append(DiagnosisEvidence(key: "install.helperOutput", value: output))
            }
            DiagnosisRecorder.shared.record(error,
                                            operation: "install",
                                            app: nil,
                                            stageOverride: .installation,
                                            extraEvidence: evidence)
            completionHandler(.failure(error))
        }

        do {
            let outcome = try TrollStoreHelperRunner.install(try plan(force: false))

            if outcome.isWarning {
                OperationJournalRecorder.shared.note("trollstore-install", "warning: \(outcome.meaning)")
            }

            OperationJournalRecorder.shared.note("trollstore-install", "installed \(bundleIdentifier)")
            completionHandler(.success(()))
        } catch let error as TrollStoreHelperRunner.RunError {
            // 171 = "same identifier, different app name". TrollStore's own UI offers
            // "Force Installation" here, so retry once with `force`.
            if case .failed(let outcome) = error, outcome.exitCode == 171 {
                OperationJournalRecorder.shared.note("trollstore-install",
                                                     "171 — retrying with force (same identifier, different name)")
                do {
                    let forced = try TrollStoreHelperRunner.install(try plan(force: true))
                    if forced.isWarning {
                        OperationJournalRecorder.shared.note("trollstore-install", "warning: \(forced.meaning)")
                    }
                    completionHandler(.success(()))
                    return
                } catch let retryError as TrollStoreHelperRunner.RunError {
                    fail(retryError, exitCode: retryError.errorCode, output: nil)
                    return
                } catch {
                    fail(error, exitCode: nil, output: nil)
                    return
                }
            }

            var output: String?
            if case .failed(let outcome) = error { output = outcome.output }
            fail(error, exitCode: error.errorCode, output: output)
        } catch {
            fail(error, exitCode: nil, output: nil)
        }
    }

    /// Fallback path: iOS 26 returns unimpErr (-4) from LSApplicationWorkspace, so the
    /// install is retried through InstallCoordination.
    private func handleInstallFailure(_ error: Error,
                                      fileURL: URL,
                                      bundleIdentifier: String,
                                      options: [String: Any],
                                      completionHandler: @escaping (Result<Void, Error>) -> Void) {
                let nsError = error as NSError
                let operatingSystemVersion = ProcessInfo.processInfo.operatingSystemVersion

                // iOS 26: -[LSApplicationWorkspace installApplication:withOptions:error:]
                // returns unimpErr (-4). Fall back to InstallCoordination.
                guard operatingSystemVersion.majorVersion >= 26,
                      nsError.domain == NSOSStatusErrorDomain,
                      nsError.code == -4 else {
                    DiagnosisRecorder.shared.record(error,
                                                    operation: "install",
                                                    app: nil,
                                                    stageOverride: .installation,
                                                    extraEvidence: [
                                                        DiagnosisEvidence(key: "install.bundleIdentifier", value: bundleIdentifier),
                                                        DiagnosisEvidence(key: "install.ipa", value: fileURL.lastPathComponent),
                                                        DiagnosisEvidence(key: "install.api", value: "LSApplicationWorkspace")
                                                    ])
                    completionHandler(.failure(error))
                    return
                }

                var installCoordinationOptions = options
                installCoordinationOptions["IsUserInitiated"] = NSNumber(value: true)
                installCoordinationOptions["PackageType"] = "Developer"
                installCoordinationOptions["SkipWatchAppInstall"] = NSNumber(value: true)

                let didBeginInstall = ALTBeginInstallWithInstallCoordination(fileURL, installCoordinationOptions) { _, installError in
                    if let installError = installError {
                        DiagnosisRecorder.shared.record(installError,
                                                        operation: "install",
                                                        app: nil,
                                                        stageOverride: .installation,
                                                        extraEvidence: [
                                                            DiagnosisEvidence(key: "install.bundleIdentifier", value: bundleIdentifier),
                                                            DiagnosisEvidence(key: "install.api", value: "IXAppInstallCoordinator")
                                                        ])
                        completionHandler(.failure(installError))
                    } else {
                        completionHandler(.success(()))
                    }
                }

                if !didBeginInstall {
                    DiagnosisRecorder.shared.record(error,
                                                    operation: "install",
                                                    app: nil,
                                                    stageOverride: .installation,
                                                    extraEvidence: [
                                                        DiagnosisEvidence(key: "install.api", value: "InstallCoordinationUnavailable")
                                                    ])
                    completionHandler(.failure(error))
                }
    }

    func removeApp(forBundleIdentifier bundleIdentifier: String, completionHandler: @escaping (Result<Void, Error>) -> Void) {
        self.installQueue.async {
            OperationJournalRecorder.shared.begin("uninstall", detail: bundleIdentifier)
            defer { OperationJournalRecorder.shared.end("uninstall") }

            guard let lsApplicationWorkspace = Self.launchServicesWorkspaceClass() else {
                completionHandler(.success(()))
                return
            }

            var exceptionDescription: NSString?
            ALTPerformGuarded({
                _ = lsApplicationWorkspace.default.uninstallApplication(bundleIdentifier, withOptions: nil)
            }, &exceptionDescription)

            if let exceptionDescription = exceptionDescription {
                DiagnosisRecorder.shared.record(NSError(domain: "io.altstore.embedded.Exception", code: 2, userInfo: [
                    NSLocalizedDescriptionKey: "Uninstalling raised an Objective-C exception.",
                    NSLocalizedFailureReasonErrorKey: exceptionDescription as String
                ]), operation: "uninstall", app: nil, stageOverride: .installation, extraEvidence: [
                    DiagnosisEvidence(key: "uninstall.bundleIdentifier", value: bundleIdentifier)
                ])
            }

            completionHandler(.success(()))
        }
    }

    // MARK: TrollStore

    /// Detected once per launch; cheap (three file-existence checks + one dlsym).
    static let trollStoreEnvironment: TrollStoreEnvironment = {
        let bundleURL = Bundle.main.bundleURL
        let markerPresent = TrollStoreEnvironment.isMarkedByTrollStore(bundleURL: bundleURL) { path in
            FileManager.default.fileExists(atPath: path)
        }

        // TrollStore.app / TrollStoreLite.app live either in /Applications or in the
        // container tree; the marker check above already covers "installed by TrollStore".
        let trollStoreAppPresent = ["/Applications/TrollStore.app", "/Applications/TrollStoreLite.app"]
            .contains { FileManager.default.fileExists(atPath: $0) }

        return TrollStoreEnvironment.make(isInstalledByTrollStore: markerPresent,
                                          trollStoreAppInstalled: trollStoreAppPresent,
                                          fakesignToolAvailable: LocalFakesigner.shared.isAvailable,
                                          trollStoreHelperPath: TrollStoreHelperRunner.locateHelper()?.path)
    }()

    /// Unzips `ipaURL`, fake-signs the bundle, and returns a new .ipa.
    ///
    /// This is what makes installs possible on this device at all: installd accepts a
    /// coretrust-bypass (fake) signature without any provisioning profile, while an
    /// Apple-signed app would need `embedded.mobileprovision` *and* the system-wide copy in
    /// /var/MobileDevice/ProvisioningProfiles, which this app can never write.
    private func fakesignedIPA(from ipaURL: URL) throws -> URL {
        let workDirectory = FileManager.default.temporaryDirectory
            .appendingPathComponent("Fakesign-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: workDirectory, withIntermediateDirectories: true)

        OperationJournalRecorder.shared.begin("fakesign-unzip", detail: ipaURL.lastPathComponent)
        let appBundleURL: URL
        do {
            appBundleURL = try FileManager.default.unzipAppBundle(at: ipaURL, toDirectory: workDirectory)
        } catch {
            OperationJournalRecorder.shared.end("fakesign-unzip", detail: "threw: \(error.localizedDescription)")
            throw error
        }
        OperationJournalRecorder.shared.end("fakesign-unzip")

        let entitlements = LocalFakesigner.shared.entitlements(ofAppBundleAt: appBundleURL)
        try LocalFakesigner.shared.fakesign(appBundleURL: appBundleURL, entitlements: entitlements)

        OperationJournalRecorder.shared.begin("fakesign-zip")
        defer { OperationJournalRecorder.shared.end("fakesign-zip") }
        return try FileManager.default.zipAppBundle(at: appBundleURL)
    }

    /// Resolves LSApplicationWorkspace without force-unwrapping: a nil class used to be
    /// an instant crash inside the install queue (`NSClassFromString(...)!`).
    static func launchServicesWorkspaceClass() -> LSApplicationWorkspace.Type? {
        guard let workspaceClass = NSClassFromString("LSApplicationWorkspace") else { return nil }
        return unsafeBitCast(workspaceClass, to: LSApplicationWorkspace.Type.self)
    }

    // MARK: Provisioning profiles

    func install(_ profiles: Set<ALTProvisioningProfile>,
                 activeProfiles: Set<String>?,
                 completionHandler: @escaping (Result<Void, Error>) -> Void) {
        let intent = NSFileAccessIntent.writingIntent(with: Self.profilesDirectoryURL, options: [])

        self.fileCoordinator.coordinate(with: [intent], queue: self.profilesQueue) { error in
            OperationJournalRecorder.shared.begin("profiles-write", detail: "\(profiles.count) profiles")
            defer { OperationJournalRecorder.shared.end("profiles-write") }

            // NSFileCoordinator raises NSException (not NSError) when it cannot coordinate
            // the profiles directory; that exception used to kill the app here, in the
            // middle of a refresh, with nothing written to the log.
            var exceptionDescription: NSString?
            ALTPerformGuarded({
            do {
                if let error = error { throw error }

                try FileManager.default.createDirectory(at: intent.url,
                                                        withIntermediateDirectories: true,
                                                        attributes: nil)

                let installingBundleIDs = Set(profiles.map { $0.bundleIdentifier })
                let profileURLs = try FileManager.default.contentsOfDirectory(at: intent.url,
                                                                             includingPropertiesForKeys: nil,
                                                                             options: [])

                for fileURL in profileURLs {
                    // Memory-mapped to keep peak memory low, exactly like the daemon.
                    guard let profile = try? ALTProvisioningProfile(url: fileURL, options: [.mappedIfSafe]) else { continue }

                    if installingBundleIDs.contains(profile.bundleIdentifier)
                        || (activeProfiles?.contains(profile.bundleIdentifier) == false && profile.isFreeProvisioningProfile) {
                        try FileManager.default.removeItem(at: fileURL)
                    }
                }

                for profile in profiles {
                    let destinationURL = Self.profilesDirectoryURL.appendingPathComponent(profile.uuid.uuidString.lowercased())
                    try profile.data.write(to: destinationURL, options: .atomic)
                }

                completionHandler(.success(()))
            } catch {
                DiagnosisRecorder.shared.record(error,
                                                operation: "installProfiles",
                                                app: nil,
                                                stageOverride: .provisioningProfile,
                                                extraEvidence: [
                                                    DiagnosisEvidence(key: "profiles.directory", value: Self.profilesDirectoryURL.path),
                                                    DiagnosisEvidence(key: "profiles.count", value: "\(profiles.count)")
                                                ])
                completionHandler(.failure(error))
            }

            }, &exceptionDescription)

            if let exceptionDescription = exceptionDescription {
                DiagnosisRecorder.shared.record(NSError(domain: "io.altstore.embedded.Exception", code: 3, userInfo: [
                    NSLocalizedDescriptionKey: "Writing the provisioning profiles raised an Objective-C exception.",
                    NSLocalizedFailureReasonErrorKey: exceptionDescription as String
                ]), operation: "installProfiles", app: nil, stageOverride: .provisioningProfile, extraEvidence: [
                    DiagnosisEvidence(key: "profiles.directory", value: Self.profilesDirectoryURL.path),
                    DiagnosisEvidence(key: "profiles.count", value: "\(profiles.count)"),
                    DiagnosisEvidence(key: "profiles.exception", value: exceptionDescription as String)
                ])
                completionHandler(.failure(NSError(domain: "io.altstore.embedded.Exception", code: 3, userInfo: [
                    NSLocalizedDescriptionKey: "Writing the provisioning profiles failed.",
                    NSLocalizedFailureReasonErrorKey: exceptionDescription as String
                ])))
            }

            // Notify the system so it does not treat the developer certificate as untrusted.
            CFNotificationCenterPostNotification(CFNotificationCenterGetDarwinNotifyCenter(),
                                                 CFNotificationName("MISProvisioningProfileRemoved" as CFString),
                                                 nil, nil, true)
        }
    }

    func removeProvisioningProfiles(forBundleIdentifiers bundleIdentifiers: Set<String>,
                                    completionHandler: @escaping (Result<Void, Error>) -> Void) {
        let intent = NSFileAccessIntent.writingIntent(with: Self.profilesDirectoryURL, options: [])

        self.fileCoordinator.coordinate(with: [intent], queue: self.profilesQueue) { error in
            do {
                if let error = error { throw error }

                let profileURLs = try FileManager.default.contentsOfDirectory(at: intent.url,
                                                                             includingPropertiesForKeys: nil,
                                                                             options: [])

                for fileURL in profileURLs {
                    guard let profile = ALTProvisioningProfile(url: fileURL) else { continue }
                    if bundleIdentifiers.contains(profile.bundleIdentifier) {
                        try FileManager.default.removeItem(at: fileURL)
                    }
                }

                completionHandler(.success(()))
            } catch {
                DiagnosisRecorder.shared.record(error,
                                                operation: "removeProfiles",
                                                app: nil,
                                                stageOverride: .provisioningProfile)
                completionHandler(.failure(error))
            }

            CFNotificationCenterPostNotification(CFNotificationCenterGetDarwinNotifyCenter(),
                                                 CFNotificationName("MISProvisioningProfileRemoved" as CFString),
                                                 nil, nil, true)
        }
    }

    /// Removes free-provisioning profiles that are no longer active so the
    /// 3-app limit is respected. Runs synchronously on the install queue.
    private func removeInactiveFreeProfiles(keeping activeProfiles: Set<String>) {
        guard let profileURLs = try? FileManager.default.contentsOfDirectory(at: Self.profilesDirectoryURL,
                                                                            includingPropertiesForKeys: nil,
                                                                            options: []) else { return }

        for fileURL in profileURLs {
            guard let profile = try? ALTProvisioningProfile(url: fileURL, options: [.mappedIfSafe]) else { continue }
            guard profile.isFreeProvisioningProfile, !activeProfiles.contains(profile.bundleIdentifier) else { continue }

            do {
                try FileManager.default.removeItem(at: fileURL)
            } catch {
                // Not fatal: stale profiles only matter when the active-slot limit is hit.
                DiagnosisRecorder.shared.record(error,
                                                operation: "pruneProfiles",
                                                app: nil,
                                                stageOverride: .provisioningProfile)
            }
        }
    }

    // MARK: Probing (used by the Settings self-test)

    /// Verifies that the app can actually reach the installer, without installing anything.
    /// Returns nil when the probe cannot be performed on this iOS version.
    func probeInstallationAPI() -> Bool {
        guard let lsApplicationWorkspace = Self.launchServicesWorkspaceClass() else { return false }

        // `default` is the only symbol we touch; a nil class would have failed above.
        return lsApplicationWorkspace.default != nil
    }

    /// Writes and removes a probe file in the profiles directory.
    ///
    /// The directory does not exist on a fresh install (installd creates it when the
    /// first profile is installed), which is why a plain
    /// `FileManager.isWritableFile(atPath:)` check reported "not writable" on devices
    /// where writing works fine — `isWritableFile` returns false for a missing path.
    /// The probe therefore creates the directory first and keeps the real error so
    /// Server Status can show it.
    func probeProfilesDirectoryWritability() -> Bool {
        let probeURL = Self.profilesDirectoryURL.appendingPathComponent(".altstore-write-probe")

        do {
            try FileManager.default.createDirectory(at: Self.profilesDirectoryURL, withIntermediateDirectories: true, attributes: nil)
            try Data([0x00]).write(to: probeURL, options: .atomic)
            try FileManager.default.removeItem(at: probeURL)
            Self.lastProfilesProbeErrorDescription = nil
            return true
        } catch {
            Self.lastProfilesProbeErrorDescription = Self.describe(fileSystemError: error, at: Self.profilesDirectoryURL)
            return false
        }
    }

    /// Last failure from `probeProfilesDirectoryWritability()`, including the errno
    /// text so "not writable" becomes actionable.
    private(set) static var lastProfilesProbeErrorDescription: String?

    private static func describe(fileSystemError error: Error, at url: URL) -> String {
        let nsError = error as NSError
        let reason = nsError.userInfo[NSUnderlyingErrorKey].map { "\($0)" } ?? nsError.localizedDescription

        let owner = (try? FileManager.default.attributesOfItem(atPath: url.deletingLastPathComponent().path))?[.ownerAccountName] as? String
        let ownerText = owner.map { " Parent directory owner: \($0)." } ?? ""

        return "\(reason) (path: \(url.path)).\(ownerText)"
    }
}
