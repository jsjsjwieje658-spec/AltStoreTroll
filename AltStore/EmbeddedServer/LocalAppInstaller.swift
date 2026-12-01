//
//  LocalAppInstaller.swift
//  AltStore (fork: embedded AltServer)
//
//  The on-device installation half of AltServer, ported from AltDaemonModern
//  (AltDaemon/AppManager.swift) so it can run *inside* the AltStore process
//  instead of in a launchd daemon:
//
//    * install:   an ordered ladder of strategies, decided per-artefact (see
//                 ForkKit/Support/InstallStrategyPlan.swift):
//                   1. TrollStore's setuid helper, when it exists — ldid + CoreTrust bypass.
//                   2. the Apple-signed .ipa as AltSign produced it, installed with
//                      `AllowInstallLocalProvisioned` so installd verifies the profile that
//                      travels inside the bundle (what AltDaemon and SideStore do).
//                   3. in-process ldid fake-signing, last resort only.
//                 LaunchServices is used first, with the iOS 26 fallback to
//                 InstallCoordination (LaunchServices returns unimpErr -4 there).
//    * uninstall: LSApplicationWorkspace uninstallApplication:withOptions:.
//    * profiles:  write/remove files in /var/MobileDevice/ProvisioningProfiles
//                 under an NSFileCoordinator, then post
//                 MISProvisioningProfileRemoved so iOS doesn't untrust the cert. On a
//                 non-jailbroken device this directory belongs to root, so the write is a
//                 best-effort no-op: installd installs the profile embedded in the bundle
//                 itself (`-[MIInstallableBundle _installEmbeddedProfileInBundle:]`).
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
// Round 26: the ESign path anchors its "Open in…" sheet to the foreground view controller,
// so the installer needs UIKit for the presenter lookup only (no view code lives here).
import UIKit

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

    /// Everything one install needs, carried down the strategy ladder.
    private struct InstallContext {
        let ipaURL: URL
        let bundleIdentifier: String
        let activeProfiles: Set<String>?
        let environment: TrollStoreEnvironment
        let plan: InstallStrategyPlan
    }

    /// One failed attempt, kept so the report can show the whole ladder.
    private struct AttemptFailure {
        let strategy: InstallStrategy
        let error: Error

        var summary: String {
            "\(self.strategy.journalMode): " + LocalAppInstaller.describe(self.error)
        }
    }

    func installApp(at fileURL: URL,
                    bundleIdentifier: String,
                    activeProfiles: Set<String>?,
                    completionHandler: @escaping (Result<Void, Error>) -> Void) {
        self.installQueue.async {
            OperationJournalRecorder.shared.begin("install", detail: bundleIdentifier)
            defer { OperationJournalRecorder.shared.end("install") }

            let environment = Self.trollStoreEnvironment

            // The strategy is decided by *what the artefact is*, not only by what the device
            // looks like. Log 2026-11-28 (log.zip-8) shows the opposite order: every .ipa was
            // fake-signed because the environment probe said "TrollStore-capable", and the
            // Apple-signed bundle inside it was never offered to installd, so every install
            // ended at 0xe800801c. See ForkKit/Support/InstallStrategyPlan.swift.
            //
            // Round 26 adds the ESign path: ESign owns a certificate and an installer, so an
            // .ipa handed to it can be installed on a device that has neither TrollStore nor a
            // usable Apple signing identity (ForkKit/Install/ESignBridge.swift).
            let profile = Self.provisioningProfileKnowledge(inIPAAt: fileURL)
            let eSignBundleIdentifier = ESignHandoff.shared.installedBundleIdentifier()
            let eSignAction = ESignBridge.action(eSignInstalled: eSignBundleIdentifier != nil,
                                                 handoffVerified: ESignHandoff.shared.hasVerifiedHandoff,
                                                 selfInstalledByESign: ESignHandoff.shared.selfWasInstalledByESign)
            let plan = InstallStrategyPlan.plan(profile: profile,
                                                helperAvailable: environment.canInstallViaTrollStoreHelper,
                                                fakeSignAvailable: environment.fakesignToolAvailable,
                                                eSignInstalled: eSignAction != .unavailable,
                                                eSignCanReceiveFiles: eSignAction == .automate,
                                                alreadyInstalledWithSameTeam: Self.isInstalledWithSameTeam(bundleIdentifier: bundleIdentifier),
                                                selfInstalledByESign: ESignHandoff.shared.selfWasInstalledByESign)

            OperationJournalRecorder.shared.note("install",
                                                 "plan=" + plan.attemptSummary
                                                 + " file=" + fileURL.lastPathComponent
                                                 + " env=[" + environment.summary + "]"
                                                 + " esign=[" + (eSignBundleIdentifier ?? "absent") + "/" + eSignAction.rawValue + "]")
            for note in plan.notes {
                OperationJournalRecorder.shared.note("install", "plan: " + note)
            }

            let context = InstallContext(ipaURL: fileURL,
                                         bundleIdentifier: bundleIdentifier,
                                         activeProfiles: activeProfiles,
                                         environment: environment,
                                         plan: plan)

            guard !plan.attemptable.isEmpty else {
                let error = NSError(domain: "io.altstore.embedded.InstallStrategy", code: 1, userInfo: [
                    NSLocalizedDescriptionKey: "There is no way to install this app on this device.",
                    NSLocalizedFailureReasonErrorKey: "The .ipa has no embedded provisioning profile, TrollStore's helper is not installed, ESign is not installed and ldid is unavailable, so installd has nothing it would accept."
                ])
                self.recordFinalFailure(error, attempts: [], context: context, completionHandler: completionHandler)
                return
            }

            self.runStrategies(plan.strategies,
                               at: 0,
                               context: context,
                               failures: [],
                               completionHandler: completionHandler)
        }
    }

    /// Tries `strategies[index]`, and moves on to the next one when it fails.
    private func runStrategies(_ strategies: [InstallStrategy],
                               at index: Int,
                               context: InstallContext,
                               failures: [AttemptFailure],
                               completionHandler: @escaping (Result<Void, Error>) -> Void) {
        guard index < strategies.count else {
            let lastError = failures.last?.error ?? NSError(domain: "io.altstore.embedded.InstallStrategy", code: 2, userInfo: [
                NSLocalizedDescriptionKey: "Every install strategy failed."
            ])
            self.recordFinalFailure(lastError, attempts: failures, context: context, completionHandler: completionHandler)
            return
        }

        let strategy = strategies[index]
        OperationJournalRecorder.shared.note("install",
                                             "attempt \(index + 1)/\(strategies.count): mode="
                                             + strategy.journalMode + " — " + strategy.title)

        self.attempt(strategy, context: context) { result in
            switch result {
            case .success:
                OperationJournalRecorder.shared.note("install",
                                                     "installed " + context.bundleIdentifier
                                                     + " via " + strategy.journalMode)
                completionHandler(.success(()))

            case .failure(let error):
                OperationJournalRecorder.shared.note("install",
                                                     "attempt " + strategy.journalMode
                                                     + " failed: " + Self.describe(error))
                let nextFailures = failures + [AttemptFailure(strategy: strategy, error: error)]
                self.runStrategies(strategies,
                                   at: index + 1,
                                   context: context,
                                   failures: nextFailures,
                                   completionHandler: completionHandler)
            }
        }
    }

    /// Performs one strategy. Everything asynchronous completes through `completionHandler`
    /// on the install queue.
    private func attempt(_ strategy: InstallStrategy,
                         context: InstallContext,
                         completionHandler: @escaping (Result<Void, Error>) -> Void) {
        switch strategy {
        case .alreadyInstalled:
            // Nothing to copy: the same bundle ID is installed and signed by the same team.
            OperationJournalRecorder.shared.note("install",
                                                 "already-installed: " + context.bundleIdentifier
                                                 + " is present with the same signing team — skipping")
            completionHandler(.success(()))

        case .esignHandoff, .esignAutomation:
            self.attemptESign(strategy: strategy, context: context, completionHandler: completionHandler)

        case .trollStoreHelper:
            guard let helperURL = TrollStoreHelperRunner.locateHelper() else {
                let error = NSError(domain: TrollStoreHelperPlan.errorDomain,
                                    code: Int(TrollStoreHelperPlan.OwnCode.helperMissing.rawValue),
                                    userInfo: [NSLocalizedDescriptionKey: "TrollStore.app/trollstorehelper is not installed."])
                completionHandler(.failure(error))
                return
            }
            self.attemptTrollStoreHelper(context: context,
                                         helperURL: helperURL,
                                         completionHandler: completionHandler)

        case .appleSigned, .fakeSigned:
            var installURL = context.ipaURL

            if strategy.needsFakesign {
                do {
                    installURL = try self.fakesignedIPA(from: context.ipaURL)
                } catch {
                    completionHandler(.failure(error))
                    return
                }
            } else if let activeProfiles = context.activeProfiles {
                // Best-effort: free-account profile hygiene. This directory belongs to root,
                // so on this device it is a no-op that must not fail the install — installd
                // installs the *embedded* profile itself during verification
                // (`-[MIInstallableBundle _installEmbeddedProfileInBundle:]`).
                self.removeInactiveFreeProfiles(keeping: activeProfiles)
            }

            var options: [String: Any] = ["CFBundleIdentifier": context.bundleIdentifier]
            if strategy.allowsLocalProvisionedInstall {
                // "The profile for this bundle lives inside the bundle." Without it installd
                // only looks at /var/MobileDevice/ProvisioningProfiles, which this process
                // (uid mobile) can never write.
                options["AllowInstallLocalProvisioned"] = NSNumber(value: true)
            }

            OperationJournalRecorder.shared.note("install",
                                                 "mode=" + strategy.journalMode
                                                 + " file=" + installURL.lastPathComponent)
            self.installViaLaunchServices(installURL: installURL,
                                          options: options,
                                          bundleIdentifier: context.bundleIdentifier,
                                          strategy: strategy,
                                          completionHandler: completionHandler)
        }
    }

    /// Hands the .ipa to ESign, which signs it with its own certificate and installs it.
    ///
    /// Two shapes, both in `ESignHandoff`:
    ///   * `.esignHandoff` — `UIDocumentInteractionController`; iOS copies the file into ESign's
    ///     container, the user taps ESign's own "sign & install". Completing successfully means
    ///     "ESign received the file", which is the only signal available.
    ///   * `.esignAutomation` — ESign's import URL, only reachable once a handoff was verified.
    ///
    /// The install itself happens in ESign's process, so a success here is reported to the
    /// caller as a *handoff*, not as a verified install; `ESignBridge.outcomeIsObservable` says
    /// the same thing to the diagnosis engine.
    private func attemptESign(strategy: InstallStrategy,
                              context: InstallContext,
                              completionHandler: @escaping (Result<Void, Error>) -> Void) {
        // The phase is closed in `finishESign`, not here: both ESign paths complete
        // asynchronously (the sheet, then ESign's own import), so a `defer` would close the
        // journal while the user is still looking at the sheet.
        OperationJournalRecorder.shared.begin("esign-install", detail: context.bundleIdentifier)

        OperationJournalRecorder.shared.note("esign-install",
                                             "mode=" + strategy.journalMode
                                             + " file=" + context.ipaURL.lastPathComponent)
        OperationJournalRecorder.shared.note("esign-install", ESignBridge.explanation(for: strategy == .esignAutomation ? .automate : .handoff))

        let dispatch = { [weak self] in
            guard let self else { return }
            if strategy == .esignAutomation {
                ESignHandoff.shared.automate(ipaURL: context.ipaURL) { result in
                    self.finishESign(result, context: context, completionHandler: completionHandler)
                }
                return
            }

            guard let presenter = Self.esignPresenter() else {
                let error = NSError(domain: "io.altstore.embedded.ESignHandoff", code: 4, userInfo: [
                    NSLocalizedDescriptionKey: "There is no view controller to present ESign from.",
                    NSLocalizedFailureReasonErrorKey: "Bring AltStore to the foreground and retry; the ESign sheet needs a presenting view."
                ])
                self.finishESign(.failure(error), context: context, completionHandler: completionHandler)
                return
            }

            ESignHandoff.shared.handOff(ipaURL: context.ipaURL, presenter: presenter) { result in
                self.finishESign(result, context: context, completionHandler: completionHandler)
            }
        }

        if Thread.isMainThread {
            dispatch()
        } else {
            DispatchQueue.main.async(execute: dispatch)
        }
    }

    /// Common tail for both ESign strategies: journal the outcome and translate ESign's own
    /// error into something the diagnosis rules can classify.
    private func finishESign(_ result: Result<Void, Error>,
                             context: InstallContext,
                             completionHandler: @escaping (Result<Void, Error>) -> Void) {
        defer { OperationJournalRecorder.shared.end("esign-install") }

        switch result {
        case .success:
            OperationJournalRecorder.shared.note("esign-install",
                                                 "handed " + context.bundleIdentifier
                                                 + " to ESign — ESign signs and installs it in its own process")
            DiagnosisRecorder.shared.recordActionSuccess(
                operation: "esignInstall",
                title: "Handed \(context.bundleIdentifier) to ESign",
                detail: "ESign received the .ipa. It signs the bundle with its own certificate and installs it; AltStore cannot observe ESign's progress, so this is a handoff, not a verified install.",
                stage: .installation
            )
            completionHandler(.success(()))

        case .failure(let error):
            OperationJournalRecorder.shared.note("esign-install",
                                                 "handoff failed: " + Self.describe(error))
            let nsError = error as NSError
            let translated = NSError(domain: "io.altstore.embedded.ESignHandoff",
                                     code: nsError.code,
                                     userInfo: nsError.userInfo)
            completionHandler(.failure(translated))
        }
    }

    /// The view controller ESign's sheet is anchored to. Main thread only.
    private static func esignPresenter() -> UIViewController? {
        let scene = UIApplication.shared.connectedScenes
            .compactMap { $0 as? UIWindowScene }
            .first { $0.activationState == .foregroundActive }
        var top = (scene?.windows.first { $0.isKeyWindow } ?? UIApplication.shared.windows.first)?.rootViewController
        while let presented = top?.presentedViewController {
            top = presented
        }
        return top
    }

    /// True when LaunchServices already has this bundle ID installed *and* its Mach-O is signed
    /// by the same team as ours. Used to short-circuit an install that would only re-copy the
    /// same bundle (and, on the ESign path, would bounce the user to ESign for nothing).
    static func isInstalledWithSameTeam(bundleIdentifier: String) -> Bool {
        guard let workspaceClass = self.launchServicesWorkspaceClass() else { return false }
        guard let proxies = workspaceClass.default.allInstalledApplications() as? [LSApplicationProxy] else { return false }

        guard let proxy = proxies.first(where: {
            $0.applicationIdentifier.map { JITSupport.bundleIdentifiersMatch($0, bundleIdentifier) } ?? false
        }), let bundleURL = proxy.bundleURL else {
            return false
        }

        let installedTeam = JITTargetAudit.teamIdentifier(forBundleURL: bundleURL)
        let selfTeam = JITTargetAudit.teamIdentifier(forBundleURL: Bundle.main.bundleURL)

        guard let installedTeam, let selfTeam else { return false }
        return installedTeam == selfTeam
    }

    /// `-[LSApplicationWorkspace installApplication:withOptions:error:]`, with the Objective-C
    /// exception boundary (a raised NSException would otherwise kill the process) and the
    /// iOS 26 InstallCoordination fallback.
    private func installViaLaunchServices(installURL: URL,
                                          options: [String: Any],
                                          bundleIdentifier: String,
                                          strategy: InstallStrategy,
                                          completionHandler: @escaping (Result<Void, Error>) -> Void) {
        guard let lsApplicationWorkspace = Self.launchServicesWorkspaceClass() else {
            let error = NSError(domain: "io.altstore.embedded.LaunchServices", code: 1, userInfo: [
                NSLocalizedDescriptionKey: "LSApplicationWorkspace is not available in this process.",
                NSLocalizedFailureReasonErrorKey: "LaunchServices was not loaded, or the class was renamed. The app has no way to install anything without it."
            ])
            completionHandler(.failure(error))
            return
        }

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
            completionHandler(.failure(error))
            return
        }

        if didInstall {
            completionHandler(.success(()))
            return
        }

        guard let error = installError else {
            completionHandler(.success(()))
            return
        }

        self.installViaInstallCoordinationIfNeeded(error: error,
                                                  installURL: installURL,
                                                  options: options,
                                                  bundleIdentifier: bundleIdentifier,
                                                  strategy: strategy,
                                                  completionHandler: completionHandler)
    }

    /// iOS 26 returns unimpErr (-4) from LaunchServices; retry through InstallCoordination.
    /// Only the Apple-signed strategy can use it — InstallCoordination checks the profile too.
    private func installViaInstallCoordinationIfNeeded(error: Error,
                                                       installURL: URL,
                                                       options: [String: Any],
                                                       bundleIdentifier: String,
                                                       strategy: InstallStrategy,
                                                       completionHandler: @escaping (Result<Void, Error>) -> Void) {
        let nsError = error as NSError
        let operatingSystemVersion = ProcessInfo.processInfo.operatingSystemVersion

        guard strategy.allowsLocalProvisionedInstall,
              operatingSystemVersion.majorVersion >= 26,
              nsError.domain == NSOSStatusErrorDomain,
              nsError.code == -4 else {
            completionHandler(.failure(error))
            return
        }

        var installCoordinationOptions = options
        installCoordinationOptions["IsUserInitiated"] = NSNumber(value: true)
        installCoordinationOptions["PackageType"] = "Developer"
        installCoordinationOptions["SkipWatchAppInstall"] = NSNumber(value: true)

        OperationJournalRecorder.shared.note("install", "mode=install-coordination (LaunchServices returned unimpErr)")

        let didBeginInstall = ALTBeginInstallWithInstallCoordination(installURL, installCoordinationOptions) { _, installError in
            if let installError = installError {
                completionHandler(.failure(installError))
            } else {
                completionHandler(.success(()))
            }
        }

        if !didBeginInstall {
            completionHandler(.failure(error))
        }
    }

    /// Records the ladder in the diagnosis and hands the *informative* failure back.
    ///
    /// The Apple-signed failure is preferred when it happened: `0xE8008015` means the profile
    /// does not cover this device, `0xE8008016` means the entitlements are not permitted by
    /// it — both say what must change. The fakesign failure (`0xe800801c`) only says "ldid
    /// produced an ad-hoc signature", which is expected and cannot be fixed from here.
    private func recordFinalFailure(_ error: Error,
                                    attempts: [AttemptFailure],
                                    context: InstallContext,
                                    completionHandler: @escaping (Result<Void, Error>) -> Void) {
        let reportedError = attempts.first(where: { $0.strategy == .appleSigned })?.error ?? error

        var evidence: [DiagnosisEvidence] = [
            DiagnosisEvidence(key: "install.plan", value: context.plan.summary),
            DiagnosisEvidence(key: "install.strategy", value: attempts.last?.strategy.journalMode ?? "none"),
            DiagnosisEvidence(key: "install.attempts", value: attempts.isEmpty ? "none" : attempts.map(\.summary).joined(separator: " | ")),
            DiagnosisEvidence(key: "install.bundleIdentifier", value: context.bundleIdentifier),
            DiagnosisEvidence(key: "install.ipa", value: context.ipaURL.lastPathComponent),
            DiagnosisEvidence(key: "install.api", value: "LSApplicationWorkspace"),
            DiagnosisEvidence(key: "install.profile", value: Self.provisioningProfileKnowledge(inIPAAt: context.ipaURL).journalValue),
            DiagnosisEvidence(key: "trollstore.environment", value: context.environment.summary)
        ]

        let stderrTail = OperationJournalRecorder.stderrTail()
        if !stderrTail.isEmpty {
            evidence.append(DiagnosisEvidence(key: "stderr.tail", value: stderrTail))
        }

        DiagnosisRecorder.shared.record(reportedError,
                                        operation: "install",
                                        app: nil,
                                        stageOverride: .installation,
                                        extraEvidence: evidence)
        completionHandler(.failure(reportedError))
    }

    /// `"AltServer.ServerError -1 (…)"` — compact, for journals and evidence.
    static func describe(_ error: Error) -> String {
        let nsError = error as NSError
        return "\(nsError.domain) \(nsError.code) (\(nsError.localizedDescription))"
    }

    /// Reads the .ipa's ZIP index to find out whether it carries a provisioning profile.
    /// Never throws: an unreadable archive is `.unknown`, which makes the plan try the Apple
    /// path first (its error is the informative one) instead of silently fake-signing.
    static func provisioningProfileKnowledge(inIPAAt url: URL) -> ProvisioningProfileKnowledge {
        let fileManager = FileManager.default

        // Direct bundle installs (TrollStore staging, App Bundle payloads).
        var isDirectory: ObjCBool = false
        if fileManager.fileExists(atPath: url.path, isDirectory: &isDirectory), isDirectory.boolValue {
            let profileURL = url.appendingPathComponent(IPAZipIndex.embeddedProvisioningProfileName)
            return fileManager.fileExists(atPath: profileURL.path) ? .embedded : .absent
        }

        do {
            let index = try IPAZipIndex.read(from: url)
            OperationJournalRecorder.shared.note("install", "ipa: " + index.summary)
            return index.hasEmbeddedProvisioningProfile ? .embedded : .absent
        } catch {
            OperationJournalRecorder.shared.note("install",
                                                 "ipa inspection failed: " + Self.describe(error as NSError))
            return .unknown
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
    private func attemptTrollStoreHelper(context: InstallContext,
                                         helperURL: URL,
                                         completionHandler: @escaping (Result<Void, Error>) -> Void) {
        OperationJournalRecorder.shared.begin("trollstore-install", detail: context.bundleIdentifier)
        defer { OperationJournalRecorder.shared.end("trollstore-install") }

        OperationJournalRecorder.shared.note("install",
                                             "mode=trollstore-helper file=" + context.ipaURL.lastPathComponent
                                             + " helper=" + helperURL.path)

        func plan(force: Bool) throws -> TrollStoreHelperPlan {
            try TrollStoreHelperPlan(helperURL: helperURL,
                                     ipaURL: context.ipaURL,
                                     method: .custom,
                                     force: force)
        }

        do {
            let outcome = try TrollStoreHelperRunner.install(try plan(force: false))

            if outcome.isWarning {
                OperationJournalRecorder.shared.note("trollstore-install", "warning: \(outcome.meaning)")
            }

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
                } catch {
                    completionHandler(.failure(error))
                    return
                }
            }

            if case .failed(let outcome) = error, !outcome.output.isEmpty {
                OperationJournalRecorder.shared.note("trollstore-install", "output: \(outcome.output)")
            }
            completionHandler(.failure(error))
        } catch {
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

        // TrollStore.app / TrollStoreLite.app live in /Applications, /var/jb/Applications,
        // or the container tree (including Dopamine-roothide .jbroot-*/Applications); the
        // marker check above already covers "installed by TrollStore".
        let helperPath = TrollStoreHelperRunner.locateHelper()?.path
        let trollStoreAppPresent = helperPath != nil || [
            "/Applications/TrollStore.app",
            "/Applications/TrollStoreLite.app",
            "/var/jb/Applications/TrollStore.app",
            "/var/jb/Applications/TrollStoreLite.app"
        ].contains { FileManager.default.fileExists(atPath: $0) }

        return TrollStoreEnvironment.make(isInstalledByTrollStore: markerPresent,
                                          trollStoreAppInstalled: trollStoreAppPresent,
                                          fakesignToolAvailable: LocalFakesigner.shared.isAvailable,
                                          trollStoreHelperPath: helperPath)
    }()

    /// Unzips `ipaURL`, fake-signs the bundle, and returns a new .ipa.
    ///
    /// Last resort only. An ldid ad-hoc signature has no certificate chain, so installd
    /// answers 0xe800801c unless it is running under TrollStore's CoreTrust bypass — which is
    /// why `InstallStrategyPlan` offers the Apple-signed .ipa first and keeps this path for
    /// archives that carry no profile at all.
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
                // Round 13: a permission denial here is expected on a non-jailbroken device
                // (the directory belongs to root) and is *not* an install blocker — installd
                // installs the profile embedded in the bundle. Failing the operation here made
                // RefreshAppOperation fail after a successful resign, which reads like a
                // signing problem. Real errors (ENOSPC, EIO) still fail.
                if ProvisioningProfileStaging.isIgnorable(error) {
                    OperationJournalRecorder.shared.note("profiles-write",
                                                         "skipped: " + Self.describe(error)
                                                         + " — " + ProvisioningProfileStaging.rationale)
                    completionHandler(.success(()))
                    return
                }

                DiagnosisRecorder.shared.record(error,
                                                operation: "installProfiles",
                                                app: nil,
                                                stageOverride: .provisioningProfile,
                                                extraEvidence: [
                                                    DiagnosisEvidence(key: "profiles.directory", value: Self.profilesDirectoryURL.path),
                                                    DiagnosisEvidence(key: "profiles.count", value: "\(profiles.count)"),
                                                    DiagnosisEvidence(key: "profiles.staging", value: ProvisioningProfileStaging.rationale)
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
                // Same rule as above: nothing to clean up when the directory is root-owned.
                if ProvisioningProfileStaging.isIgnorable(error) {
                    OperationJournalRecorder.shared.note("profiles-remove", "skipped: " + Self.describe(error))
                    completionHandler(.success(()))
                    return
                }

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
