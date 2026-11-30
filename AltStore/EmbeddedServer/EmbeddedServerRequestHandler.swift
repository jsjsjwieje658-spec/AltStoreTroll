//
//  EmbeddedServerRequestHandler.swift
//  AltStore (fork: embedded AltServer)
//
//  The `RequestHandler` half of the in-process AltServer. It is the same request
//  set the AltDaemon XPC service answers (DaemonRequestHandler.swift in
//  AltDaemonModern), with three deliberate differences:
//
//    1. It runs inside AltStore, so there is no XPC peer to code-sign-check:
//       the peer *is* this process.
//    2. The .ipa never needs to be streamed: the client and the server share the
//       file system, so `PrepareAppRequest.fileURL` is authoritative and the
//       daemon's ~6MB memory workaround is unnecessary.
//    3. Installing AltStore over itself still terminates the process, so the
//       self-install path stages the IPA outside the dying container first
//       (SelfInstallStager) and only then calls installd.
//

import Foundation

import AltStoreCore
import AltSign

struct EmbeddedServerRequestHandler: RequestHandler {

    // MARK: Anisette

    func handleAnisetteDataRequest(_ request: AnisetteDataRequest,
                                   for connection: Connection,
                                   completionHandler: @escaping (Result<AnisetteDataResponse, Error>) -> Void) {
        Task {
            do {
                let anisetteData = try await LocalAnisetteProvider.shared.requestAnisetteData()
                completionHandler(.success(AnisetteDataResponse(anisetteData: anisetteData)))
            } catch {
                completionHandler(.failure(error))
            }
        }
    }

    // MARK: Install

    func handlePrepareAppRequest(_ request: PrepareAppRequest,
                                 for connection: Connection,
                                 completionHandler: @escaping (Result<InstallationProgressResponse, Error>) -> Void) {
        guard let fileURL = request.fileURL else {
            completionHandler(.failure(ALTServerError(.invalidRequest)))
            return
        }

        PendingAppRequests.shared.store(fileURL, contentSize: request.contentSize, for: connection)

        // The client always follows PrepareAppRequest with BeginInstallationRequest
        // on the same connection; answering before it arrives would break framing.
        connection.receiveRequest { result in
            do {
                guard case .beginInstallation(let beginRequest) = try result.get() else {
                    throw ALTServerError(.unknownRequest)
                }
                guard let bundleIdentifier = beginRequest.bundleIdentifier else {
                    throw ALTServerError(.invalidRequest)
                }

                let fileURL = PendingAppRequests.shared.take(for: connection) ?? fileURL

                if Self.isAltStoreBundleIdentifier(bundleIdentifier) {
                    self.handleSelfInstall(fileURL: fileURL,
                                           bundleIdentifier: bundleIdentifier,
                                           activeProfiles: beginRequest.activeProfiles,
                                           completionHandler: completionHandler)
                    return
                }

                LocalAppInstaller.shared.installApp(at: fileURL,
                                                    bundleIdentifier: bundleIdentifier,
                                                    activeProfiles: beginRequest.activeProfiles) { installResult in
                    switch installResult {
                    case .success:
                        completionHandler(.success(InstallationProgressResponse(progress: 1.0)))
                    case .failure(let error):
                        completionHandler(.failure(error))
                    }
                }
            } catch {
                completionHandler(.failure(error))
            }
        }
    }

    /// Refreshing AltStore itself replaces the process running this handler, so:
    /// stage the IPA somewhere that survives the replacement → answer 1.0 (the
    /// client then marks the app refreshed and stops waiting) → install after a
    /// short delay so the client's UI and database write can finish.
    private func handleSelfInstall(fileURL: URL,
                                   bundleIdentifier: String,
                                   activeProfiles: Set<String>?,
                                   completionHandler: @escaping (Result<InstallationProgressResponse, Error>) -> Void) {
        let stager = SelfInstallStager(stagingDirectory: Self.stagingDirectory())

        do {
            let stagedURL = try stager.stage(fileURL)

            completionHandler(.success(InstallationProgressResponse(progress: 1.0)))

            let delay: TimeInterval = 2.0
            DispatchQueue.global(qos: .userInitiated).asyncAfter(deadline: .now() + delay) {
                LocalAppInstaller.shared.installApp(at: stagedURL,
                                                    bundleIdentifier: bundleIdentifier,
                                                    activeProfiles: activeProfiles) { result in
                    switch result {
                    case .success:
                        DiagnosisRecorder.shared.recordEvent("AltStore self-install completed",
                                                             stage: .selfInstallation,
                                                             evidence: [DiagnosisEvidence(key: "staged.ipa", value: stagedURL.lastPathComponent)])
                    case .failure(let error):
                        DiagnosisRecorder.shared.record(error,
                                                        operation: "selfInstall",
                                                        app: nil,
                                                        stageOverride: .selfInstallation,
                                                        extraEvidence: [DiagnosisEvidence(key: "staged.ipa", value: stagedURL.lastPathComponent)])
                    }

                    try? FileManager.default.removeItem(at: stagedURL)
                }
            }
        } catch {
            DiagnosisRecorder.shared.record(error,
                                            operation: "selfInstall.stage",
                                            app: nil,
                                            stageOverride: .selfInstallation,
                                            extraEvidence: [
                                                DiagnosisEvidence(key: "source.ipa", value: fileURL.lastPathComponent),
                                                DiagnosisEvidence(key: "staging.directory", value: Self.stagingDirectory().path)
                                            ])
            completionHandler(.failure(error))
        }
    }

    // MARK: Provisioning profiles

    func handleInstallProvisioningProfilesRequest(_ request: InstallProvisioningProfilesRequest,
                                                  for connection: Connection,
                                                  completionHandler: @escaping (Result<InstallProvisioningProfilesResponse, Error>) -> Void) {
        LocalAppInstaller.shared.install(request.provisioningProfiles, activeProfiles: request.activeProfiles) { result in
            switch result {
            case .success:
                completionHandler(.success(InstallProvisioningProfilesResponse()))
            case .failure(let error):
                completionHandler(.failure(error))
            }
        }
    }

    func handleRemoveProvisioningProfilesRequest(_ request: RemoveProvisioningProfilesRequest,
                                                 for connection: Connection,
                                                 completionHandler: @escaping (Result<RemoveProvisioningProfilesResponse, Error>) -> Void) {
        LocalAppInstaller.shared.removeProvisioningProfiles(forBundleIdentifiers: request.bundleIdentifiers) { result in
            switch result {
            case .success:
                completionHandler(.success(RemoveProvisioningProfilesResponse()))
            case .failure(let error):
                completionHandler(.failure(error))
            }
        }
    }

    // MARK: Remove app

    func handleRemoveAppRequest(_ request: RemoveAppRequest,
                                for connection: Connection,
                                completionHandler: @escaping (Result<RemoveAppResponse, Error>) -> Void) {
        LocalAppInstaller.shared.removeApp(forBundleIdentifier: request.bundleIdentifier) { result in
            switch result {
            case .success:
                completionHandler(.success(RemoveAppResponse()))
            case .failure(let error):
                completionHandler(.failure(error))
            }
        }
    }

    // MARK: JIT

    func handleEnableUnsignedCodeExecutionRequest(_ request: EnableUnsignedCodeExecutionRequest,
                                                  for connection: Connection,
                                                  completionHandler: @escaping (Result<EnableUnsignedCodeExecutionResponse, Error>) -> Void) {
        let processName = request.processName
        let processID = request.processID.map { Int32($0) }
        let bundleIdentifier = request.bundleIdentifier

        let requestedName = processName ?? bundleIdentifier ?? processID.map(String.init) ?? "unknown process"
        OperationJournalRecorder.shared.note("enableJIT", "JIT enable requested for " + requestedName)
        ServerActivityLog.shared.append(category: "jit", message: "request enableJIT for " + requestedName)

        DispatchQueue.global(qos: .userInitiated).async {
            let result = OnDeviceJITAttacher.enableJIT(processName: processName,
                                                       processID: processID,
                                                       bundleIdentifier: bundleIdentifier)

            switch result {
            case .success(let outcome):
                let beforeStr = outcome.flagsBefore.map { "0x" + String($0, radix: 16) } ?? "?"
                let afterStr = outcome.flagsAfter.map { "0x" + String($0, radix: 16) } ?? "?"

                OperationJournalRecorder.shared.note("enableJIT",
                                                     "JIT enabled pid " + String(outcome.pid) + " ("
                                                     + outcome.processName + ") via " + outcome.via
                                                     + ", csops " + beforeStr + " -> " + afterStr)

                ServerActivityLog.shared.append(category: "jit",
                                                message: "JIT on for " + outcome.processName
                                                    + " (pid " + String(outcome.pid) + ") via " + outcome.via
                                                    + (outcome.endpoint.map { " [" + $0 + "]" } ?? "")
                                                    + ", csops " + afterStr)

                if outcome.selfHookMasked {
                    let warningText = "WARNING: Dopamine systemhook masks userland csops(getpid()); enable Dopamine → Settings → Allow JIT in Apps (and relaunch \(outcome.processName)) if \(outcome.processName) still reports JIT off."
                    OperationJournalRecorder.shared.note("enableJIT", warningText)
                    ServerActivityLog.shared.append(category: "jit", message: warningText)
                }

                JITAttachReportStore.shared.recordSuccess(
                    summary: "JIT enabled for \(outcome.processName) (pid \(outcome.pid)) via \(outcome.via)",
                    evidence: outcome.evidence,
                    selfHookMasked: outcome.selfHookMasked
                )

                // External AltKit clients (not in-app `AppManager.enableJIT` loopback) don't run
                // through `AppManager`, so log their attach outcome here directly.
                if !(connection is LoopbackConnection) {
                    var extra = outcome.evidence
                        .sorted(by: { $0.key < $1.key })
                        .map { DiagnosisEvidence(key: $0.key, value: $0.value) }
                    if let name = processName {
                        extra.append(DiagnosisEvidence(key: "jit.requestedProcess", value: name))
                    }
                    let remediation = outcome.selfHookMasked
                        ? ["Open Dopamine → Settings and turn on \"Allow JIT in Apps\", then relaunch \(outcome.processName)."]
                        : []
                    let detail = "Enabled JIT for \(outcome.processName) (pid \(outcome.pid)) via \(outcome.via), csops \(beforeStr) -> \(afterStr)."
                        + (outcome.selfHookMasked ? " Warning: Dopamine systemhook masks userland csops(getpid())." : "")
                    DiagnosisRecorder.shared.recordActionSuccess(
                        operation: "enableJIT",
                        title: outcome.selfHookMasked ? "Enabled JIT for \(outcome.processName) (systemhook warning)" : "Enabled JIT for \(outcome.processName)",
                        detail: detail,
                        appName: outcome.processName,
                        bundleIdentifier: bundleIdentifier,
                        stage: .installation,
                        severity: outcome.selfHookMasked ? .warning : .info,
                        remediation: remediation,
                        extraEvidence: extra
                    )
                }

                completionHandler(.success(EnableUnsignedCodeExecutionResponse()))

            case .failure(let failure):
                let reason = failure.errorDescription ?? "The debugserver attach failed."

                OperationJournalRecorder.shared.note("enableJIT", "attach failed: " + reason)
                ServerActivityLog.shared.append(category: "jit", message: "JIT refused for " + requestedName + ": " + reason)
                JITAttachReportStore.shared.record(failure: reason)

                var evidence = failure.evidence.map { DiagnosisEvidence(key: $0.key, value: $0.value) }
                evidence.append(DiagnosisEvidence(key: "jit.reason", value: reason))
                if let name = processName {
                    evidence.append(DiagnosisEvidence(key: "jit.processName", value: name))
                }
                if let bundleIdentifier {
                    evidence.append(DiagnosisEvidence(key: "jit.bundleIdentifier", value: bundleIdentifier))
                }

                if let audit = OnDeviceJITAttacher.lastAudit {
                    for (key, value) in audit.evidence.sorted(by: { $0.key < $1.key }) {
                        evidence.append(DiagnosisEvidence(key: key, value: value))
                    }
                }

                let errorCode: ALTServerError.Code
                switch failure {
                case .processNotFound:
                    errorCode = .requestedAppNotRunning
                case .developerDiskMountFailed:
                    errorCode = .incompatibleDeveloperDisk
                default:
                    errorCode = .unknownRequest
                }

                let error = ALTServerError(errorCode)
                // Only record directly for external AltKit clients; internal `AppManager.enableJIT`
                // records the authoritative diagnosis entry for in-app taps with app metadata.
                if !(connection is LoopbackConnection) {
                    DiagnosisRecorder.shared.record(error,
                                                    operation: "enableJIT",
                                                    app: nil,
                                                    stageOverride: .installation,
                                                    extraEvidence: evidence)
                }

                completionHandler(.failure(error))
            }
        }
    }

    // MARK: Helpers

    /// Canonical AltStore bundle ID or a team-prefixed re-signed variant.
    /// The rule itself lives in ForkKit so it is unit-tested on every platform.
    static func isAltStoreBundleIdentifier(_ bundleIdentifier: String) -> Bool {
        return AltStoreBundleIdentifier.isAltStore(bundleIdentifier)
    }

    /// Staging lives in the app group container when available so it survives the
    /// AltStore bundle being replaced; the temporary directory is only a fallback
    /// (it can be purged while the install is queued).
    static func stagingDirectory() -> URL {
        let baseURL = FileManager.default
            .containerURL(forSecurityApplicationGroupIdentifier: "group.io.altstore.AltStore")
            ?? FileManager.default.temporaryDirectory

        return baseURL.appendingPathComponent("io.altstore.self-install-staging", isDirectory: true)
    }
}

/// Tracks the .ipa handed over by `PrepareAppRequest` until the matching
/// `BeginInstallationRequest` arrives on the same connection.
final class PendingAppRequests {
    static let shared = PendingAppRequests()

    private struct Entry {
        let fileURL: URL
        let contentSize: Int
        let date: Date
    }

    private let lock = NSLock()
    private var entries: [ObjectIdentifier: Entry] = [:]

    private init() {}

    func store(_ fileURL: URL, contentSize: Int, for connection: Connection) {
        self.lock.lock()
        defer { self.lock.unlock() }
        self.entries[ObjectIdentifier(connection)] = Entry(fileURL: fileURL,
                                                           contentSize: contentSize,
                                                           date: Date())
    }

    func take(for connection: Connection) -> URL? {
        self.lock.lock()
        defer { self.lock.unlock() }
        return self.entries.removeValue(forKey: ObjectIdentifier(connection))?.fileURL
    }

    /// Drops entries that never received their begin-installation request, so a
    /// cancelled install cannot leak file URLs forever.
    func prune(olderThan age: TimeInterval, now: Date = Date()) {
        self.lock.lock()
        defer { self.lock.unlock() }
        let cutoff = now.addingTimeInterval(-age)
        self.entries = self.entries.filter { $0.value.date >= cutoff }
    }

    var count: Int {
        self.lock.lock()
        defer { self.lock.unlock() }
        return self.entries.count
    }
}
