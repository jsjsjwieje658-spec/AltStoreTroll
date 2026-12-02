//
//  DiagnosisRecorder.swift
//  AltStore (fork: embedded AltServer + diagnosis logging)
//
//  Single entry point for every failure in the app. It replaces the old
//  "LoggedError in Core Data + flat Error Log list" mechanism:
//
//      error  →  FailureInput  →  DiagnosisEngine (root cause + remediation)
//             →  DiagnosisLogStore (redacted JSONL, capped)
//
//  AppManager.log(_:operation:app:) keeps its signature so the ~30 call sites do
//  not change; only the destination does.
//

import Foundation
import os.log

import AltStoreCore

final class DiagnosisRecorder {
    static let shared = DiagnosisRecorder()

    /// Posted after a report is stored so the Settings header / log screen can refresh.
    static let didRecordReportNotification = Notification.Name("io.altstore.DiagnosisRecorder.didRecordReport")

    static let successDomain = "io.altstore.Diagnosis.Success"
    static let eventDomain = "io.altstore.Diagnosis.Event"

    private let engine = DiagnosisEngine()
    private let store: DiagnosisLogStore
    private let queue = DispatchQueue(label: "io.altstore.diagnosisRecorder", qos: .utility)

    private let log = OSLog(subsystem: "io.altstore.AltStore", category: "Diagnosis")

    private init() {
        self.store = DiagnosisLogStore(fileURL: Self.defaultLogURL)
    }

    static var defaultLogURL: URL {
        let baseURL = FileManager.default.urls(for: .libraryDirectory, in: .userDomainMask).first
            ?? FileManager.default.temporaryDirectory
        return baseURL
            .appendingPathComponent("Diagnosis", isDirectory: true)
            .appendingPathComponent("reports.jsonl")
    }

    // MARK: Recording

    /// Records a failure with full context. Safe to call from any thread.
    @discardableResult
    func record(_ error: Error,
                operation: String?,
                app: AppProtocol?,
                stageOverride: DiagnosisStage? = nil,
                extraEvidence: [DiagnosisEvidence] = []) -> DiagnosisReport {
        let input = Self.makeFailureInput(from: error,
                                          operation: operation,
                                          app: app,
                                          stageOverride: stageOverride)
        let environmentCauses = Self.environmentCauses()
        let evidence = Self.makeEvidence(extra: extraEvidence)

        let report = self.engine.diagnose(input,
                                          evidence: evidence,
                                          environmentCauses: environmentCauses)

        self.persist(report)
        return report
    }

    static func isUserCancellation(_ error: Error) -> Bool {
        if error is CancellationError { return true }
        let nsError = error as NSError
        if nsError.domain == CancellationError()._domain { return true }
        if nsError.domain == "AltStore.OperationError", nsError.code == 1002 { return true }
        if nsError.domain == NSCocoaErrorDomain, nsError.code == NSUserCancelledError { return true }
        if nsError.domain == "com.apple.AuthenticationServices.WebAuthenticationSession", nsError.code == 1 { return true }
        return false
    }

    /// Thread-safe action failure recorder (accepts plain app metadata strings so Core Data
    /// objects do not need to cross queues, and automatically skips user cancellations).
    @discardableResult
    func recordActionFailure(_ error: Error,
                             operation: String,
                             appName: String? = nil,
                             bundleIdentifier: String? = nil,
                             stage: DiagnosisStage? = nil,
                             extraEvidence: [DiagnosisEvidence] = []) -> DiagnosisReport? {
        guard !Self.isUserCancellation(error) else { return nil }

        let nsError = error as NSError
        let baseInput = Self.makeFailureInput(from: error,
                                              operation: operation,
                                              app: nil,
                                              stageOverride: stage)
        let input = FailureInput(domain: baseInput.domain,
                                 code: baseInput.code,
                                 localizedDescription: baseInput.localizedDescription,
                                 failureReason: baseInput.failureReason ?? nsError.localizedFailureReason,
                                 underlyingErrors: baseInput.underlyingErrors,
                                 userInfo: baseInput.userInfo,
                                 stage: baseInput.stage,
                                 operation: operation,
                                 appName: appName,
                                 appBundleIdentifier: bundleIdentifier,
                                 httpStatusCode: baseInput.httpStatusCode,
                                 serverErrorCode: baseInput.serverErrorCode)
        let report = self.engine.diagnose(input,
                                          evidence: Self.makeEvidence(extra: extraEvidence),
                                          environmentCauses: Self.environmentCauses())
        self.persist(report)
        return report
    }

    /// Records a successful (or warning-annotated) user action so Diagnosis Log tracks
    /// both successes and failures across the app.
    @discardableResult
    func recordActionSuccess(operation: String,
                             title: String,
                             detail: String? = nil,
                             appName: String? = nil,
                             bundleIdentifier: String? = nil,
                             stage: DiagnosisStage,
                             severity: DiagnosisSeverity = .info,
                             remediation: [String] = [],
                             extraEvidence: [DiagnosisEvidence] = []) -> DiagnosisReport {
        let explanation = detail ?? title
        let summary: String
        if let appName, !appName.isEmpty {
            summary = "\(title) (\(appName))"
        } else {
            summary = title
        }

        var evidence = extraEvidence
        if !evidence.contains(where: { $0.key == "action.result" }) {
            evidence.insert(DiagnosisEvidence(key: "action.result",
                                              value: severity == .warning ? "warning" : "success"),
                            at: 0)
        }

        let cause = DiagnosisCause(id: "success.\(operation)",
                                   title: title,
                                   explanation: explanation,
                                   remediation: remediation,
                                   severity: severity,
                                   stage: stage)
        let report = DiagnosisReport(operation: operation,
                                     appName: appName,
                                     appBundleIdentifier: bundleIdentifier,
                                     stage: stage,
                                     domain: Self.successDomain,
                                     code: 0,
                                     ruleID: "success.\(operation)",
                                     summary: summary,
                                     rootCause: cause,
                                     contributingCauses: [],
                                     evidence: Self.makeEvidence(extra: evidence),
                                     rawDescription: explanation)
        self.persist(report)
        return report
    }

    /// Records a non-error milestone (server start/stop, self-test results) so the
    /// timeline in the log explains what the app was doing around a failure.
    @discardableResult
    func recordEvent(_ message: String,
                     stage: DiagnosisStage,
                     evidence: [DiagnosisEvidence] = []) -> DiagnosisReport {
        let cause = DiagnosisCause(id: "event",
                                   title: message,
                                   explanation: message,
                                   remediation: [],
                                   severity: .info,
                                   stage: stage)
        let report = DiagnosisReport(stage: stage,
                                     domain: Self.eventDomain,
                                     code: 0,
                                     ruleID: "event.\(stage.rawValue)",
                                     summary: message,
                                     rootCause: cause,
                                     contributingCauses: [],
                                     evidence: Self.makeEvidence(extra: evidence),
                                     rawDescription: message)
        self.persist(report)
        return report
    }

    /// Records a step where the app's *process ended* (crash journal recovery).
    ///
    /// This is the only report that can describe an `exit()`/jetsam death: by the time
    /// the app is gone there is no error object to hand to `record(_:operation:app:)`,
    /// only the journal line the previous launch wrote before it died.
    @discardableResult
    func recordCrashJournal(phase: String,
                            explanation: String,
                            evidence: [DiagnosisEvidence],
                            journalTail: [String]) -> DiagnosisReport {
        let stage = JournalAnalysis.stage(forPhase: phase)

        let cause = DiagnosisCause(id: "crash.unfinishedPhase",
                                   title: "App terminated during \"\(phase)\"",
                                   explanation: explanation,
                                   remediation: [
                                       "Export the full diagnosis log (Settings → Diagnosis → Export) and keep it: this report names the exact step.",
                                       "If the step is a signing step (resign/sign/zip), the IPA that was being signed is the input — try installing a smaller build or clear the downloaded file and retry.",
                                       "If resident memory is above ~300 MB, iOS killed the app for memory (jetsam): close other apps before installing.",
                                       "Look in Settings → Privacy & Security → Analytics Data for an AltStore crash report around the same time; the fork re-raises the signal so the system writes one."
                                   ],
                                   severity: .critical,
                                   stage: stage)

        let summary = evidence.first(where: { $0.key == "journal.diedFromSignal" })?.value == "yes"
            ? "App crashed during the \"\(phase)\" step (\(evidence.first(where: { $0.key == "journal.signalName" })?.value ?? "signal") — see journal.backtrace)."
            : "App was killed during the \"\(phase)\" step (no error was reported, so this was exit() or jetsam)."

        var allEvidence = Self.makeEvidence(extra: evidence)
        if !journalTail.isEmpty {
            allEvidence.append(DiagnosisEvidence(key: "journal.tail", value: journalTail.joined(separator: " ⏎ ")))
        }
        let report = DiagnosisReport(operation: nil,
                                     appName: nil,
                                     appBundleIdentifier: nil,
                                     stage: stage,
                                     domain: "io.altstore.OperationJournal",
                                     code: 0,
                                     ruleID: "crash.unfinishedPhase",
                                     summary: summary,
                                     rootCause: cause,
                                     contributingCauses: [],
                                     evidence: allEvidence,
                                     rawDescription: explanation)

        self.persist(report)
        return report
    }

    func reports() -> [DiagnosisReport] {
        self.store.loadAll().sorted { $0.date > $1.date }
    }

    func recentReports(limit: Int) -> [DiagnosisReport] {
        Array(self.reports().prefix(limit))
    }

    var reportCount: Int {
        self.store.loadAll().count
    }

    func clear() {
        self.store.clear()
        NotificationCenter.default.post(name: Self.didRecordReportNotification, object: self)
    }

    func exportText() -> String {
        let reports = self.reports()
        let body = reports.isEmpty
            ? "No diagnosis reports recorded."
            : reports.map { $0.textRepresentation() }.joined(separator: "\n\n" + String(repeating: "-", count: 60) + "\n\n")

        return body + "\n\n" + Self.crashArtifactsText()
    }

    /// The raw evidence a crash leaves behind: captured stderr (ldid explains its
    /// rejections there) and the previous session's journal. Included in the export
    /// because these files cannot be reconstructed after the fact, and "send me the
    /// export" should be enough to diagnose a killed process.
    static func crashArtifactsText() -> String {
        var sections: [String] = []
        let separator = String(repeating: "-", count: 60)

        let stderrTail = OperationJournalRecorder.stderrTail(maxCharacters: 4000)
        if !stderrTail.isEmpty {
            sections.append("=== Captured stderr (last lines, includes ldid output) ===\n" + stderrTail)
        }

        let journalURL = OperationJournalRecorder.journalURL
            .deletingLastPathComponent()
            .appendingPathComponent("operation-journal.previous.jsonl")
        if let data = try? Data(contentsOf: journalURL),
           let text = String(data: data, encoding: .utf8),
           !text.isEmpty {
            let lines = text.split(separator: "\n").suffix(60).joined(separator: "\n")
            sections.append("=== Operation journal (previous session, last 60 lines) ===\n" + lines)
        }

        guard !sections.isEmpty else { return "" }
        return separator + "\n\n" + sections.joined(separator: "\n\n" + separator + "\n\n")
    }

    // MARK: Private

    private func persist(_ report: DiagnosisReport) {
        let logType: OSLogType = report.severity == .info ? .info : .error
        os_log("Diagnosis: %{public}@", log: self.log, type: logType, report.summary)

        self.queue.async {
            do {
                _ = try self.store.append(report)
            } catch {
                os_log("Failed to persist diagnosis report: %{public}@", log: self.log, type: .error, error.localizedDescription)
            }

            DispatchQueue.main.async {
                NotificationCenter.default.post(name: Self.didRecordReportNotification, object: self)
            }
        }
    }

    static func makeFailureInput(from error: Error,
                                 operation: String?,
                                 app: AppProtocol?,
                                 stageOverride: DiagnosisStage?) -> FailureInput {
        let nsError = error as NSError

        // An ALTServerError wrapping another error is normal in this codebase;
        // unwrap it so the rules see the real domain/code.
        if let serverError = error as? ALTServerError,
           serverError.code == .underlyingError,
           let underlyingError = serverError.underlyingError {
            let underlying = underlyingError as NSError
            return FailureInput(domain: underlying.domain,
                                code: underlying.code,
                                localizedDescription: underlying.localizedDescription,
                                failureReason: underlying.localizedFailureReason,
                                underlyingErrors: Self.flatten(underlying),
                                userInfo: DiagnosisRedactor.redact(userInfo: underlying.userInfo),
                                stage: stageOverride ?? DiagnosisStageInference.infer(from: underlying.domain,
                                                                                       code: underlying.code,
                                                                                       text: underlying.localizedDescription),
                                operation: operation,
                                appName: app?.name,
                                appBundleIdentifier: app?.bundleIdentifier,
                                serverErrorCode: serverError.code.rawValue)
        }

        let stage = stageOverride ?? DiagnosisStageInference.infer(from: nsError.domain,
                                                                    code: nsError.code,
                                                                    text: nsError.localizedDescription + " " + (nsError.localizedFailureReason ?? ""))

        return FailureInput(domain: nsError.domain,
                            code: nsError.code,
                            localizedDescription: nsError.localizedDescription,
                            failureReason: nsError.localizedFailureReason,
                            underlyingErrors: Self.flatten(nsError),
                            userInfo: DiagnosisRedactor.redact(userInfo: nsError.userInfo),
                            stage: stage,
                            operation: operation,
                            appName: app?.name,
                            appBundleIdentifier: app?.bundleIdentifier,
                            serverErrorCode: (error as? ALTServerError)?.code.rawValue)
    }

    /// Flattens NSUnderlyingErrorKey / NSMultipleUnderlyingErrorsKey into a list.
    static func flatten(_ error: NSError, depth: Int = 0) -> [DiagnosisUnderlyingError] {
        guard depth < 4 else { return [] }

        var result: [DiagnosisUnderlyingError] = []

        if let underlyingErrors = error.userInfo[NSMultipleUnderlyingErrorsKey] as? [NSError] {
            for underlyingError in underlyingErrors {
                result.append(DiagnosisUnderlyingError(domain: underlyingError.domain,
                                                       code: underlyingError.code,
                                                       localizedDescription: underlyingError.localizedDescription))
                result.append(contentsOf: flatten(underlyingError, depth: depth + 1))
            }
        }

        if let underlyingError = error.userInfo[NSUnderlyingErrorKey] as? NSError {
            result.append(DiagnosisUnderlyingError(domain: underlyingError.domain,
                                                   code: underlyingError.code,
                                                   localizedDescription: underlyingError.localizedDescription))
            result.append(contentsOf: flatten(underlyingError, depth: depth + 1))
        }

        return result
    }

    /// Environment evidence that is cheap enough to collect on every failure.
    static func makeEvidence(extra: [DiagnosisEvidence] = []) -> [DiagnosisEvidence] {
        var evidence: [DiagnosisEvidence] = []

        evidence.append(DiagnosisEvidence(key: "fork.build", value: ForkBuildStamp.description))
        evidence.append(DiagnosisEvidence(key: "ios.version", value: ProcessInfo.processInfo.operatingSystemVersionString))
        evidence.append(DiagnosisEvidence(key: "altstore.version", value: Bundle.main.object(forInfoDictionaryKey: "ALTVersion") as? String ?? "unknown"))
        evidence.append(DiagnosisEvidence(key: "embeddedServer.state", value: EmbeddedServer.shared.state.lifecycle.rawValue))
        evidence.append(DiagnosisEvidence(key: "embeddedServer.connections", value: "\(EmbeddedServer.shared.numberOfActiveConnections)"))
        evidence.append(DiagnosisEvidence(key: "anisette.result", value: LocalAnisetteProvider.shared.lastResult.rawValue))
        evidence.append(DiagnosisEvidence(key: "anisette.provider", value: LocalAnisetteProvider.shared.lastProvider?.rawValue ?? "none"))
        evidence.append(DiagnosisEvidence(key: "anisette.authkitRejected", value: LocalAnisetteProvider.shared.authKitRejected ? "yes" : "no"))
        evidence.append(DiagnosisEvidence(key: "entitlements.platform-application", value: EntitlementReader.hasEntitlement(ReadinessEntitlements.platformApplication) ? "present" : "absent"))
        evidence.append(DiagnosisEvidence(key: "entitlements.no-sandbox", value: EntitlementReader.hasEntitlement(ReadinessEntitlements.noSandbox) ? "present" : "absent"))
        evidence.append(DiagnosisEvidence(key: "entitlements.mobileinstall", value: EntitlementReader.hasEntitlement(ReadinessEntitlements.mobileInstallSPI) ? "present" : "absent"))
        evidence.append(DiagnosisEvidence(key: "entitlements.persona-mgmt", value: EntitlementReader.hasEntitlement(ReadinessEntitlements.personaMgmt) ? "present" : "absent"))
        evidence.append(DiagnosisEvidence(key: "entitlements.task_for_pid-allow", value: EntitlementReader.hasEntitlement(ReadinessEntitlements.taskForPIDAllow) ? "present" : "absent"))
        evidence.append(DiagnosisEvidence(key: "profiles.directory", value: LocalAppInstaller.profilesDirectoryURL.path))
        let deviceResolution = DeviceIdentity.resolution()
        evidence.append(DiagnosisEvidence(key: "device.udid", value: deviceResolution.udid ?? "unavailable"))
        evidence.append(DiagnosisEvidence(key: "device.udidSource", value: deviceResolution.source?.rawValue ?? "none"))
        evidence.append(DiagnosisEvidence(key: "device.udidHardware", value: DeviceIdentity.isHardwareBacked ? "yes" : "no"))
        if !deviceResolution.rejected.isEmpty {
            let rejected = deviceResolution.rejected.map { "\($0.value)[\($0.source.rawValue)]" }.joined(separator: ",")
            evidence.append(DiagnosisEvidence(key: "device.udidRejected", value: rejected))
        }
        // A TrollStore install has no application-group container, so anything that
        // force-unwraps `Bundle.main.altstoreAppGroup` traps. Recording it here means a
        // report states it outright instead of needing an .ips to find out.
        let appGroup = Bundle.main.altstoreAppGroup
        evidence.append(DiagnosisEvidence(key: "appgroup.identifier", value: appGroup ?? "none"))
        evidence.append(DiagnosisEvidence(key: "appgroup.container", value: HTTPCookieStorage.hasAppGroupCookieStorage ? "present" : "absent"))
        evidence.append(DiagnosisEvidence(key: "corecrypto.available", value: CorecryptoProbe.isAvailable ? "yes" : "no"))
        evidence.append(DiagnosisEvidence(key: "corecrypto.srpSymbols", value: CorecryptoProbe.summary))

        // Round 34. The user's export contained no escalation information at all, so it
        // was impossible to tell whether the exploit had run, been refused, or was not
        // even compiled in. These keys are cheap, read-only, and present on EVERY report.
        let kernel = KernelExploitController.shared
        evidence.append(DiagnosisEvidence(key: "kexp.engineCompiled", value: kernel.engineAvailable ? "yes" : "no"))
        evidence.append(DiagnosisEvidence(key: "kexp.optIn", value: kernel.optedIn ? "on" : "off"))
        evidence.append(DiagnosisEvidence(key: "kexp.unverifiedAccepted", value: kernel.allowsUnverifiedBranch ? "yes" : "no"))
        evidence.append(DiagnosisEvidence(key: "kexp.installOrigin", value: ESignEnvironment.isSandboxedInstall ? "sandboxed" : "privileged"))
        evidence.append(DiagnosisEvidence(key: "kexp.offsetBranch", value: kernel.offsetBranch))
        evidence.append(DiagnosisEvidence(key: "kexp.branchVerified", value: kernel.legacyBranchUnverified ? "no" : "yes"))
        evidence.append(DiagnosisEvidence(key: "kexp.verifiedProfile", value: KernelOffsetProfile.current() == nil ? "none" : "loaded"))
        evidence.append(DiagnosisEvidence(key: "kexp.gateRefusal", value: kernel.preflight?.refusal?.rawValue ?? "none"))
        evidence.append(DiagnosisEvidence(key: "kexp.verdict", value: kernel.verdict))
        // Round 35: auto-run state, so an exported report explains why the launch run did
        // or did not happen — including after a reboot, which is when it matters most.
        let autoState = kernel.autoRunState
        evidence.append(DiagnosisEvidence(key: "kexp.autoRun.unfinished",
                                          value: "\(autoState.unfinishedAttempts)/\(KernelExploitAutoRunState.attemptLimit)"))
        evidence.append(DiagnosisEvidence(key: "kexp.autoRun.probablePanic",
                                          value: autoState.probablePanic ? "yes" : "no"))
        evidence.append(DiagnosisEvidence(key: "kexp.autoRun.succeededBuild",
                                          value: autoState.succeededBuild ?? "none"))
        let osForCreds = ProcessInfo.processInfo.operatingSystemVersion
        let credLayout = KernelCredentialLayout.resolve(major: osForCreds.majorVersion,
                                                        minor: osForCreds.minorVersion)
        evidence.append(DiagnosisEvidence(key: "kexp.creds.readOnly",
                                          value: credLayout.credentialsAreReadOnly ? "yes" : "no"))
        evidence.append(DiagnosisEvidence(key: "kexp.creds.writable",
                                          value: credLayout.canWriteCredentials(hasPhysicalWrite: false) ? "yes" : "no"))
        evidence.append(DiagnosisEvidence(key: "kexp.creds.procRoCSFlags",
                                          value: "0x" + String(credLayout.procRoPCSFlags, radix: 16)))
        evidence.append(DiagnosisEvidence(key: "kexp.creds.procRoUcred",
                                          value: "0x" + String(credLayout.procRoPUcred, radix: 16)))
        // Round 36: automatic offset discovery. Without these keys an exported report
        // cannot say whether the offsets were verified or merely assumed.
        if let chain = kernel.resolvedChain {
            evidence.append(DiagnosisEvidence(key: "kexp.resolver.status", value: "verified"))
            evidence.append(DiagnosisEvidence(key: "kexp.resolver.threadTRo",
                                              value: "0x" + String(chain.threadTRo, radix: 16)))
            evidence.append(DiagnosisEvidence(key: "kexp.resolver.soBackgroundThread",
                                              value: "0x" + String(chain.socketSoBackgroundThread, radix: 16)))
            evidence.append(DiagnosisEvidence(key: "kexp.resolver.procRo",
                                              value: "0x" + String(chain.selfProcRo, radix: 16)))
        } else {
            evidence.append(DiagnosisEvidence(key: "kexp.resolver.status", value: "not-verified"))
        }
        evidence.append(DiagnosisEvidence(key: "kexp.resolver.savedProfile",
                                          value: kernel.learnedProfile == nil ? "none" : "present"))
        if let probe = kernel.probe {
            evidence.append(DiagnosisEvidence(key: "kexp.krw", value: probe.krwLive ? "live" : "dead"))
            evidence.append(DiagnosisEvidence(key: "kexp.kernelBase", value: "0x" + String(probe.kernelBase, radix: 16)))
            evidence.append(DiagnosisEvidence(key: "kexp.selfProc", value: "0x" + String(probe.selfProc, radix: 16)))
        }

        evidence.append(contentsOf: extra)

        return evidence
    }

    /// Causes derived from the environment rather than from the error itself.
    /// These turn "install failed with EPERM" into "install failed because the
    /// build lost no-sandbox", which is the whole point of this layer.
    static func environmentCauses() -> [DiagnosisCause] {
        var causes: [DiagnosisCause] = []

        // The identifier Apple issues provisioning profiles for must be this iPhone's
        // hardware UDID, otherwise every install dies inside installd with 0xE8008015.
        let deviceResolution = DeviceIdentity.resolution()

        if deviceResolution.udid == nil {
            let rejected = deviceResolution.rejected.map { "\($0.value) [\($0.source.rawValue)]" }
            let rejectedText = rejected.isEmpty ? "no candidate at all" : rejected.joined(separator: ", ")
            let explanation = "AltStore could not read this iPhone's UDID. Tried, in order: manual override, MobileGestalt, pairing records, Info.plist. Rejected: "
                + rejectedText
                + ". iOS ships upstream AltStore's Info.plist value (another iPhone's UDID), so an on-device build must read the hardware identifier instead — that needs the TrollStore entitlements and a reinstall."
            causes.append(DiagnosisCause(id: "device.udidUnavailable",
                                         title: "This iPhone's UDID could not be read",
                                         explanation: explanation,
                                         remediation: ["Reinstall this build through TrollStore so com.apple.private.MobileGestalt.AllowedProtectedKeys is applied.",
                                                       "Then open Server Status: the Device row must show a UDID whose source is 'mobilegestalt'.",
                                                       "Sign out and sign in again so Apple registers this device."],
                                         severity: .critical,
                                         stage: .provisioningProfile))
        }
        else if !deviceResolution.isVerified {
            let value = deviceResolution.udid ?? "unknown"
            let explanation = "The UDID in use ("
                + value
                + ") came from "
                + (deviceResolution.source?.rawValue ?? "an unknown source")
                + ". It may not be this iPhone's identifier. When it is not, Apple issues the provisioning profile for a different device and installd rejects every install with 0xE8008015."
            causes.append(DiagnosisCause(id: "device.udidUnverified",
                                         title: "Signing device UDID is not verified against hardware",
                                         explanation: explanation,
                                         remediation: ["Keep the TrollStore entitlements (they allow reading the hardware UDID) and retry.",
                                                       "If the Device row keeps showing 'info-plist', reinstall the build and check Server Status again."],
                                         severity: .warning,
                                         stage: .provisioningProfile))
        }

        // Sign-in depends on Apple's private libcorecrypto (AltSign's SRP). It is
        // linked weakly on purpose, so check it instead of trapping on a null import.
        if !CorecryptoProbe.isAvailable || CorecryptoProbe.resolvedSymbolCount < CorecryptoProbe.requiredSymbols.count
        {
            let missing = CorecryptoProbe.missingSymbols.joined(separator: ", ")
            let explanation = "AltStore signs in with Apple's SRP exchange, which calls into "
                + CorecryptoProbe.path
                + ". This build does not expose these symbols: "
                + missing
                + ". Sign-in cannot succeed no matter which anisette provider is used, and every Apple ID request fails with 3020."

            causes.append(DiagnosisCause(id: "env.corecrypto",
                                         title: "libcorecrypto is missing SRP symbols on this iOS build",
                                         explanation: explanation,
                                         remediation: ["Install this build on a supported iOS version (16.x) — Apple has shipped libcorecrypto with these symbols since iOS 13.",
                                                       "Do not retry sign-in on this device: the missing symbols are an OS-level constraint, not a network or account problem."],
                                         severity: .critical,
                                         stage: .authentication))
        }

        if !EntitlementReader.hasEntitlement(ReadinessEntitlements.platformApplication) {
            causes.append(DiagnosisCause(id: "env.platform-application",
                                         title: "platform-application entitlement missing",
                                         explanation: "This build was not signed with platform-application, so installd and LaunchServices reject on-device installs.",
                                         remediation: ["Install this build through TrollStore with the fork's entitlements."],
                                         severity: .critical,
                                         stage: .environment))
        }

        if !EntitlementReader.hasEntitlement(ReadinessEntitlements.mobileInstallSPI) {
            causes.append(DiagnosisCause(id: "env.mobileinstall-spi",
                                         title: "mobileinstall SPI entitlement missing",
                                         explanation: "Installing with AllowInstallLocalProvisioned requires com.apple.private.mobileinstall.allowedSPI.",
                                         remediation: ["Use the entitlements file shipped in this fork."],
                                         severity: .critical,
                                         stage: .environment))
        }

        if !EntitlementReader.hasEntitlement(ReadinessEntitlements.noSandbox) {
            causes.append(DiagnosisCause(id: "env.no-sandbox",
                                         title: "no-sandbox entitlement missing",
                                         explanation: "Provisioning profiles live outside the app container; the sandbox denies that write without no-sandbox.",
                                         remediation: ["Sign with com.apple.private.security.no-sandbox (TrollStore build)."],
                                         severity: .warning,
                                         stage: .environment))
        }

        return causes
    }
}
