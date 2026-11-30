//
//  OnDeviceJITAttacher.swift
//  AltStore (fork: embedded AltServer)
//
//  Grants JIT cleanly across iOS 14 through iOS 26+ using:
//
//    1. Self-contained In-App JIT Engine (`TrollStoreJIT`, pairing-free, zero external apps):
//       * In-app Root Helper (`--altstore-jit-helper`, persona 99, uid 0 / gid 0) ->
//         `ptrace(PT_ATTACHEXC)` -> `SSTOP` sync -> `PT_DETACH` (`EBUSY` retry) ->
//         multi-layer kernel verification (`SYS_csops`, `P_TRACED == 0`, target liveness).
//       * In-app Direct ptrace (`--allow-nonroot` / direct `SYS_ptrace`) fallback.
//       * In-app `PT_TRACE_ME` (`--altstore-self-traceme`) pairing-free Self-JIT fallback.
//
//    2. Embedded AltServer `debugserver` / `DebugProxy` via `IDevice` (legacy fallback when
//       unentitled or when iOS 26 TXM Breakpoint Mode is enabled):
//       * iOS 14 – 16.x    : Lockdown TCP -> Legacy DDI -> `com.apple.debugserver`
//       * iOS 17.0 – 17.3.x: Lockdown TCP -> CoreDeviceProxy -> RSD -> Personalized DDI -> DebugProxy
//       * iOS 17.4 – 26.3  : RPPairing Tunnel -> RSD -> Personalized DDI -> DebugProxy
//       * iOS >= 26.4      : RPPairing Tunnel -> RSD -> Cryptex1 DDI -> DebugProxy (+ TXM loop)
//

import Foundation
import Darwin
import IDevice
import OpenSSL

struct OnDeviceJITAttacher {

    // MARK: - Results & Failures

    struct Outcome {
        var pid: Int32
        var processName: String
        var via: String
        var endpoint: String?
        var ddiStatus: String
        var flagsBefore: UInt32?
        var flagsAfter: UInt32?
        var attachReply: String?
        var targetVerification: JITTargetVerificationResult? = nil

        var evidence: [String: String] {
            var dict: [String: String] = [
                "jit.attach": "ok",
                "jit.path": self.via,
                "jit.pid": String(self.pid),
                "jit.process": self.processName,
                "jit.endpoint": self.endpoint ?? "none",
                "jit.ddi": self.ddiStatus,
                "jit.reply": self.attachReply ?? "none",
                "jit.csopsBefore": self.flagsBefore.map { JITCSFlagsDecoder.format($0) } ?? "unreadable",
                "jit.csopsAfter": self.flagsAfter.map { JITCSFlagsDecoder.format($0) } ?? "unreadable"
            ]
            if let tv = self.targetVerification {
                dict["jit.targetVerify.score"] = "\(tv.layersPassed)/\(tv.totalLayers)"
                dict["jit.targetVerify.origin"] = tv.installOrigin.rawValue
                dict["jit.targetVerify.remoteWX"] = String(tv.remoteWXProven)
                dict["jit.targetVerify.activeJIT"] = tv.hasActiveJITPages
                    ? "\(tv.activeJITRegionCount) regions (\(tv.activeJITMemoryKB) KB)"
                    : "0 active pages (ready=\(tv.remoteWXProven))"
                dict["jit.targetVerify.summary"] = tv.summary
                for line in tv.evidence {
                    let parts = line.split(separator: "=", maxSplits: 1)
                    if parts.count == 2 {
                        dict[String(parts[0])] = String(parts[1])
                    }
                }
            }
            if self.pid != getpid(),
               let maskNote = JITController.shared.selfUserlandMaskExplanation {
                dict["jit.selfUserlandCSOpsMasked"] = "true"
                dict["jit.userlandCSOpsNote"] = maskNote
            }
            return dict
        }
    }

    enum Failure: Error, LocalizedError {
        case processNotFound(String)
        case pairingMissing(JITTransportStrategy)
        case endpointUnreachable(JITTransportStrategy)
        case developerModeDisabled
        case developerDiskMountFailed(String)
        case debugServerFailed(String)
        case selfJITFailed(String)
        case targetNotDebuggable(pid: Int32, summary: String)

        var errorDescription: String? {
            switch self {
            case .processNotFound(let name):
                return "\(name) is not running. Open the app first, then enable JIT for it."
            case .pairingMissing(let strategy):
                switch strategy {
                case .remotePairing:
                    return "No RPPairing file found. Open Settings → Enable JIT → Pair This Device (or import an RPPairing file)."
                case .lockdownTCP, .coreDeviceProxy:
                    return "No Lockdown pairing file found. Generate a .mobiledevicepairing file once over USB with Wi-Fi Sync enabled, then open Settings → Enable JIT → Import Pairing File…."
                }
            case .endpointUnreachable(let strategy):
                switch strategy {
                case .remotePairing:
                    return "Could not find the RemotePairing service. Turn on LocalDevVPN / StosVPN (10.7.0.1) or configure the manual endpoint in Settings → Enable JIT."
                case .lockdownTCP, .coreDeviceProxy:
                    return "Could not reach a responsive lockdownd on port 62078 (QueryType failed or was reset across LocalDevVPN 10.7.0.1, Wi-Fi, and 127.0.0.1 — stock iOS rejects loopback 127.0.0.1). Connect LocalDevVPN / StosVPN or verify Wi-Fi Sync."
                }
            case .developerModeDisabled:
                return "Developer Mode is turned off. Go to Settings → Privacy & Security → Developer Mode, turn it on, and restart your device."
            case .developerDiskMountFailed(let reason):
                return "Could not prepare Developer Disk Image: \(reason)"
            case .debugServerFailed(let reason):
                return reason
            case .selfJITFailed(let reason):
                return reason
            case .targetNotDebuggable(let pid, let summary):
                return "debugserver attached and detached from pid \(pid), but CS_DEBUGGED stayed off. \(summary)"
            }
        }

        var evidence: [String: String] {
            switch self {
            case .processNotFound(let name):
                return ["jit.attach": "failed", "jit.reason": "processNotFound", "jit.process": name]
            case .pairingMissing(let strategy):
                return ["jit.attach": "failed", "jit.reason": "pairingMissing", "jit.transport": strategy.rawValue]
            case .endpointUnreachable(let strategy):
                return ["jit.attach": "failed", "jit.reason": "endpointUnreachable", "jit.transport": strategy.rawValue]
            case .developerModeDisabled:
                return ["jit.attach": "failed", "jit.reason": "developerModeDisabled"]
            case .developerDiskMountFailed(let detail):
                return ["jit.attach": "failed", "jit.reason": "ddiMountFailed", "jit.detail": detail]
            case .debugServerFailed(let detail):
                return ["jit.attach": "failed", "jit.reason": "debugServerFailed", "jit.detail": detail]
            case .selfJITFailed(let detail):
                return ["jit.attach": "failed", "jit.reason": "selfJITFailed", "jit.detail": detail]
            case .targetNotDebuggable(let pid, let summary):
                return ["jit.attach": "failed", "jit.reason": "targetNotDebuggable", "jit.pid": String(pid), "jit.detail": summary]
            }
        }
    }

    // MARK: - Process enumeration

    static func runningProcesses() -> [JITSupport.ProcessCandidate] {
        var mib: [Int32] = [CTL_KERN, KERN_PROC, KERN_PROC_ALL, 0]
        var size = 0

        guard sysctl(&mib, u_int(mib.count), nil, &size, nil, 0) == 0, size > 0 else { return [] }

        var buffer = [UInt8](repeating: 0, count: size + MemoryLayout<kinfo_proc>.stride * 32)
        var actualSize = buffer.count

        guard sysctl(&mib, u_int(mib.count), &buffer, &actualSize, nil, 0) == 0 else { return [] }

        let count = actualSize / MemoryLayout<kinfo_proc>.stride
        guard count > 0 else { return [] }

        var candidates: [JITSupport.ProcessCandidate] = []
        buffer.withUnsafeBytes { raw in
            guard let base = raw.baseAddress?.assumingMemoryBound(to: kinfo_proc.self) else { return }
            for index in 0..<count {
                var info = base[index]
                let pid = info.kp_proc.p_pid
                guard pid > 0 else { continue }
                let name = withUnsafeBytes(of: &info.kp_proc.p_comm) { comm -> String in
                    guard let ptr = comm.baseAddress?.assumingMemoryBound(to: CChar.self) else { return "" }
                    return String(cString: ptr)
                }
                candidates.append(JITSupport.ProcessCandidate(pid: pid, name: name))
            }
        }
        return candidates
    }

    static func isRunning(processName: String) -> Bool {
        JITSupport.matchProcess(name: processName, pid: nil, candidates: self.runningProcesses()) != nil
    }

    // MARK: - Target audit cache

    private static let auditLock = NSLock()
    private static var storedAudit: JITTargetAudit.Report?

    private static func recordAudit(_ report: JITTargetAudit.Report) {
        self.auditLock.lock()
        self.storedAudit = report
        self.auditLock.unlock()
    }

    static var lastAudit: JITTargetAudit.Report? {
        self.auditLock.lock()
        defer { self.auditLock.unlock() }
        return self.storedAudit
    }

    // MARK: - Deep 7-Layer Target Verification

    /// Runs non-invasive 7-layer JIT verification against an already-running target app (`verifyOnly == true`).
    /// Does NOT attach `ptrace`; inspects origin, entitlements, `SYS_csops`, `task_for_pid` threads,
    /// remote `vm_map` `RW->RX` & `RX->RW->RX` W^X capability, active dynamic JIT regions, and liveness.
    static func verifyRunningTargetJIT(appName: String,
                                       bundleIdentifier: String?,
                                       processID: Int32) -> JITTargetVerificationResult {
        let audit = JITTargetAudit.audit(pid: processID)
        Self.recordAudit(audit)
        return self.verifyTargetProcess(
            pid: processID,
            appName: appName,
            bundleIdentifier: bundleIdentifier ?? audit.bundleIdentifier,
            auditReport: audit,
            backendMethod: "liveInspect",
            helperUID: nil,
            attachSucceeded: true,
            detachSucceeded: true,
            verifyOnly: true,
            inlineProbe: nil
        )
    }

    static func verifyTargetProcess(pid: Int32,
                                    appName: String,
                                    bundleIdentifier: String?,
                                    auditReport: JITTargetAudit.Report?,
                                    backendMethod: String,
                                    helperUID: UInt32?,
                                    attachSucceeded: Bool,
                                    detachSucceeded: Bool,
                                    verifyOnly: Bool,
                                    inlineProbe: JITTargetProbeLine?) -> JITTargetVerificationResult {
        let controller = JITController.shared
        let audit = auditReport ?? JITTargetAudit.audit(pid: pid)
        if auditReport == nil {
            Self.recordAudit(audit)
        }

        let resolvedBundleID = bundleIdentifier ?? audit.bundleIdentifier ?? appName

        // Poll briefly until CS_DEBUGGED settles, then collect or reuse TARGET_PROBE.
        var rawAfter: UInt32? = inlineProbe?.csRawReadable == true ? inlineProbe?.csRawFlags : nil
        var libcAfter: UInt32? = inlineProbe?.csLibcReadable == true ? inlineProbe?.csLibcFlags : nil
        if rawAfter == nil {
            for _ in 0..<4 {
                rawAfter = controller.codeSigningFlagsRaw(of: pid)
                libcAfter = controller.codeSigningFlagsLibc(of: pid)
                let effective = rawAfter ?? libcAfter
                if let effective, JITSupport.isDebugged(csFlags: effective) {
                    break
                }
                usleep(50_000)
            }
        }

        let probe: JITTargetProbeLine?
        if let inlineProbe {
            probe = inlineProbe
        } else {
            probe = TrollStoreJIT.verifyTargetOnly(
                bundleIdentifier: resolvedBundleID,
                targetPID: pid,
                executableName: appName
            )
        }

        if rawAfter == nil, let probe, probe.csRawReadable {
            rawAfter = probe.csRawFlags
        }
        if libcAfter == nil, let probe, probe.csLibcReadable {
            libcAfter = probe.csLibcFlags
        }

        var tracedInt: Int32 = 0
        let tracedReadable = ALTProcessIsTraced(pid, &tracedInt) == 0
        let alive = probe?.processAlive ?? ((kill(pid, 0) == 0) || (errno != ESRCH))

        let canInspectTask: Bool = {
            #if targetEnvironment(simulator)
            return false
            #else
            return TrollStoreJIT.canUseInAppRootHelper
                || EntitlementReader.hasEntitlement(ReadinessEntitlements.taskForPIDAllow)
            #endif
        }()

        let snapshot = JITTargetVerificationSnapshot(
            appName: appName,
            bundleID: resolvedBundleID,
            pid: pid,
            installOrigin: audit.installOrigin,
            verifyOnly: verifyOnly,
            binaryEntitlementVerdict: audit.amfiVerdict,
            entitlementSummary: audit.capabilitySummary,
            backendMethod: backendMethod,
            helperElevatedUID: helperUID ?? probe?.verifierEUID,
            attachSucceeded: attachSucceeded,
            detachSucceeded: detachSucceeded,
            postRawCSFlags: rawAfter,
            postLibcCSFlags: libcAfter,
            postTraced: probe?.traced ?? (tracedReadable ? (tracedInt != 0) : nil),
            processAlive: alive,
            probe: probe,
            requireDeepProbe: canInspectTask
        )
        let result = JITTargetVerifier.evaluate(snapshot)

        OperationJournalRecorder.shared.note("enableJIT", result.summary)
        ServerActivityLog.shared.append(category: "jit", message: result.summary)
        ServerActivityLog.shared.append(
            category: "jit",
            message: "  [\(result.installOrigin.shortTag)] caps=\(audit.capabilitySummary) | \(audit.installOrigin.securityNote)"
        )
        for layer in result.layers {
            ServerActivityLog.shared.append(
                category: "jit",
                message: "  [\(layer.statusBadge)] \(layer.title): \(layer.detail)"
            )
        }

        return result
    }

    // MARK: - Public entry points

    /// Enables JIT for a process via self-contained TrollStore-style JIT (`TrollStoreJIT`)
    /// first (zero pairing file, zero external apps), with multi-layer target verification
    /// (`JITTargetAudit` + attach/detach + kernel `SYS_csops` + `P_TRACED==0` + liveness).
    /// Falls back to embedded `debugserver` / `DebugProxy` only when `txmMode == true` or
    /// when AltStore lacks self-contained JIT entitlements.
    static func enableJIT(processName: String?,
                          processID: Int32?,
                          bundleIdentifier: String? = nil,
                          txmMode: Bool = JITPairingStore.shared.txmModeEnabled) -> Result<Outcome, Failure> {
        Self.initializeIdeviceLoggerOnce()
        idevice_set_global_timeout(12)

        let version = ProcessInfo.processInfo.operatingSystemVersion
        let strategy = JITTransportStrategy.forOSVersion(major: version.majorVersion, minor: version.minorVersion)

        let localCandidates = self.runningProcesses()
        let matchedLocal = JITSupport.matchProcess(name: processName, pid: processID, candidates: localCandidates)

        let controller = JITController.shared
        let selfPID = getpid()

        if matchedLocal?.pid == selfPID
            || processID == selfPID
            || (bundleIdentifier != nil && bundleIdentifier == Bundle.main.bundleIdentifier) {
            return self.enableJITForSelf(strategy: strategy,
                                         osMajor: version.majorVersion,
                                         osMinor: version.minorVersion,
                                         txmMode: txmMode)
        }

        let candidatePID = matchedLocal?.pid ?? processID
        var targetAudit: JITTargetAudit.Report?
        if let pid = candidatePID, pid > 0 {
            let audit = JITTargetAudit.audit(pid: pid)
            targetAudit = audit
            Self.recordAudit(audit)
        }

        let displayName = matchedLocal?.name ?? processName ?? bundleIdentifier ?? "App"
        let fallbackBundleID = bundleIdentifier
            ?? Self.hintedBundleIdentifier(for: matchedLocal?.name ?? processName)
        let targetBundleID: String?
        if let candidatePID, candidatePID > 0 {
            targetBundleID = targetAudit?.bundleIdentifier ?? fallbackBundleID
        } else {
            targetBundleID = fallbackBundleID ?? targetAudit?.bundleIdentifier
        }

        var fastPathNotes: [String] = []

        if !txmMode {
            // Self-contained pairing-free JIT (`--altstore-jit-helper` persona 99 -> direct ptrace)
            let targetExecutableName = matchedLocal?.name ?? processName
            if TrollStoreJIT.isAvailable,
               (targetBundleID != nil || (candidatePID ?? 0) > 1 || (targetExecutableName?.isEmpty == false)) {
                let beforeFlags = candidatePID.flatMap { controller.codeSigningFlagsRaw(of: $0) ?? controller.codeSigningFlags(of: $0) }
                let primaryID = targetBundleID ?? ""
                var helperResult = TrollStoreJIT.enableJIT(bundleIdentifier: primaryID,
                                                           targetPID: candidatePID,
                                                           executableName: targetExecutableName)
                let label = primaryID.isEmpty ? (targetExecutableName ?? "pid \(candidatePID ?? -1)") : primaryID
                OperationJournalRecorder.shared.note("enableJIT", "self-contained JIT (\(label)): \(helperResult.summary)")
                ServerActivityLog.shared.append(category: "jit", message: "self-contained JIT (\(label)): \(helperResult.summary)")

                if !helperResult.succeeded,
                   let altBundleID = fallbackBundleID,
                   altBundleID != targetBundleID {
                    let retryResult = TrollStoreJIT.enableJIT(bundleIdentifier: altBundleID,
                                                              targetPID: candidatePID,
                                                              executableName: targetExecutableName)
                    OperationJournalRecorder.shared.note("enableJIT", "self-contained JIT retry (\(altBundleID)): \(retryResult.summary)")
                    ServerActivityLog.shared.append(category: "jit", message: "self-contained JIT retry (\(altBundleID)): \(retryResult.summary)")
                    if retryResult.succeeded {
                        helperResult = retryResult
                    }
                }

                if helperResult.succeeded {
                    let verifyPID = helperResult.targetPID
                        ?? candidatePID
                        ?? JITSupport.matchProcess(name: targetExecutableName,
                                                   pid: nil,
                                                   candidates: self.runningProcesses())?.pid
                    if let verifyPID, verifyPID > 0 {
                        let verification = self.verifyTargetProcess(
                            pid: verifyPID,
                            appName: displayName,
                            bundleIdentifier: targetBundleID,
                            auditReport: targetAudit,
                            backendMethod: helperResult.source.rawValue,
                            helperUID: helperResult.helperUID,
                            attachSucceeded: (helperResult.attachErrno ?? 0) == 0,
                            detachSucceeded: (helperResult.detachErrno ?? 0) == 0,
                            verifyOnly: false,
                            inlineProbe: helperResult.parsedTargetProbe
                        )

                        if verification.passed {
                            let endpointLabel = helperResult.source == .inAppRootHelper
                                ? "in-app root helper (persona 99, uid \(helperResult.helperUID ?? 0))"
                                : "in-app direct ptrace"
                            let rawAfter = verification.layers.first { $0.id == .kernelCSFlags } != nil
                                ? (helperResult.afterRawFlags ?? controller.codeSigningFlagsRaw(of: verifyPID) ?? controller.codeSigningFlagsLibc(of: verifyPID))
                                : controller.codeSigningFlagsRaw(of: verifyPID)
                            return .success(Outcome(pid: verifyPID,
                                                    processName: displayName,
                                                    via: helperResult.source.rawValue,
                                                    endpoint: endpointLabel,
                                                    ddiStatus: "not-needed",
                                                    flagsBefore: beforeFlags,
                                                    flagsAfter: rawAfter ?? helperResult.afterRawFlags,
                                                    attachReply: "verified \(verification.layersPassed)/\(verification.totalLayers)",
                                                    targetVerification: verification))
                        }

                        fastPathNotes.append(verification.failureReason ?? verification.summary)
                    } else {
                        fastPathNotes.append("\(helperResult.source.rawValue) exited 0 but target PID not matched")
                    }
                } else {
                    fastPathNotes.append("\(helperResult.source.rawValue): \(helperResult.summary)")
                }
            }
        }

        // Only try legacy debugserver fallback if TXM mode is on, self-contained JIT wasn't available,
        // or a pairing file is explicitly configured. Never ask TrollStore users for a pairing file!
        let cap = controller.makeCapability(checkEndpoint: false)
        if !txmMode && TrollStoreJIT.isAvailable && !cap.hasRequiredPairing {
            let reason = fastPathNotes.isEmpty
                ? "Target app could not be attached by self-contained JIT helper. Confirm \(displayName) is running and carries get-task-allow."
                : fastPathNotes.joined(separator: "; ")
            return .failure(.debugServerFailed(reason))
        }

        let result = self.attachViaDebugServer(targetPID: candidatePID,
                                               processName: matchedLocal?.name ?? processName,
                                               bundleIdentifier: targetBundleID,
                                               strategy: strategy,
                                               osMajor: version.majorVersion,
                                               osMinor: version.minorVersion,
                                               txmMode: txmMode)
        if case .failure = result, !fastPathNotes.isEmpty {
            let summary = fastPathNotes.joined(separator: "; ")
            OperationJournalRecorder.shared.note("enableJIT", "prior self-contained JIT note: \(summary)")
        }
        return result
    }

    // MARK: - Process name -> bundle identifier hints

    private static let hintLock = NSLock()
    private static var bundleHints: [String: String] = [:]

    static func registerBundleHint(processName: String, bundleIdentifier: String) {
        self.hintLock.lock()
        self.bundleHints[processName.lowercased()] = bundleIdentifier
        self.hintLock.unlock()
    }

    static func hintedBundleIdentifier(for processName: String?) -> String? {
        guard let processName, !processName.isEmpty else { return nil }
        self.hintLock.lock()
        defer { self.hintLock.unlock() }
        return self.bundleHints[processName.lowercased()]
    }

    /// Invoked directly by the headless detached helper child process (`ALTSTORE_SELF_JIT_DEBUGPROXY_CHILD=1`).
    static func runDetachedSelfHelperAttach(targetPID: Int32) -> Int32 {
        Self.initializeIdeviceLoggerOnce()
        idevice_set_global_timeout(12)

        let version = ProcessInfo.processInfo.operatingSystemVersion
        let strategy = JITTransportStrategy.forOSVersion(major: version.majorVersion, minor: version.minorVersion)

        let result = self.attachViaDebugServer(targetPID: targetPID,
                                               processName: "AltStore",
                                               bundleIdentifier: Bundle.main.bundleIdentifier,
                                               strategy: strategy,
                                               osMajor: version.majorVersion,
                                               osMinor: version.minorVersion,
                                               txmMode: false)
        switch result {
        case .success:
            return 0
        case .failure(let error):
            let msg = error.errorDescription ?? "unknown failure"
            fputs("AltStore self-JIT helper failed: \(msg)\n", stderr)
            return 1
        }
    }

    // MARK: - Self-JIT (avoids single-process debugserver deadlock)

    private static func enableJITForSelf(strategy: JITTransportStrategy,
                                           osMajor: Int,
                                           osMinor: Int,
                                           txmMode: Bool) -> Result<Outcome, Failure> {
        let controller = JITController.shared
        let selfPID = getpid()
        let before = controller.codeSigningFlagsRaw(of: selfPID) ?? controller.codeSigningFlags
        var selfNotes: [String] = []

        if !txmMode && (TrollStoreJIT.isAvailable || TrollStoreJIT.canUseSelfTraceMe) {
            let selfBundleID = Bundle.main.bundleIdentifier ?? ""
            let helperResult = TrollStoreJIT.enableJIT(bundleIdentifier: selfBundleID,
                                                       targetPID: selfPID,
                                                       executableName: "AltStore")
            OperationJournalRecorder.shared.note("enableJIT", "self-contained JIT \(helperResult.source.rawValue): \(helperResult.summary)")
            ServerActivityLog.shared.append(category: "jit", message: "self \(helperResult.source.rawValue): \(helperResult.summary)")

            if helperResult.succeeded {
                let verification = self.verifyTargetProcess(
                    pid: selfPID,
                    appName: "AltStore",
                    bundleIdentifier: selfBundleID.isEmpty ? "io.altstore.AltStore" : selfBundleID,
                    auditReport: nil,
                    backendMethod: helperResult.source.rawValue,
                    helperUID: helperResult.helperUID,
                    attachSucceeded: true,
                    detachSucceeded: (helperResult.detachErrno ?? 0) == 0,
                    verifyOnly: false,
                    inlineProbe: helperResult.parsedTargetProbe
                )
                let after = controller.codeSigningFlagsRaw(of: selfPID) ?? controller.codeSigningFlagsLibc(of: selfPID)
                if verification.passed, let after, JITSupport.isDebugged(csFlags: after) {
                    let endpointLabel: String
                    switch helperResult.source {
                    case .inAppRootHelper:
                        endpointLabel = "in-app root helper (persona 99, uid \(helperResult.helperUID ?? 0))"
                    case .inAppDirectPtrace:
                        endpointLabel = "in-app direct ptrace"
                    case .inAppSelfTraceMe:
                        endpointLabel = "in-app PT_TRACE_ME"
                    case .none:
                        endpointLabel = "self-contained"
                    }
                    return .success(Outcome(pid: selfPID,
                                            processName: "AltStore",
                                            via: helperResult.source.rawValue,
                                            endpoint: endpointLabel,
                                            ddiStatus: "not-needed",
                                            flagsBefore: before,
                                            flagsAfter: after,
                                            attachReply: "verified \(verification.layersPassed)/\(verification.totalLayers)",
                                            targetVerification: verification))
                }
                selfNotes.append(verification.failureReason ?? verification.summary)
            } else {
                selfNotes.append(helperResult.summary)
            }
        }

        let cap = controller.makeCapability(checkEndpoint: false)
        if !txmMode && cap.hasSelfContainedJIT && !cap.hasRequiredPairing {
            let reason = selfNotes.isEmpty
                ? "Self-contained Self-JIT could not verify CS_DEBUGGED on AltStore."
                : selfNotes.joined(separator: "; ")
            return .failure(.selfJITFailed(reason))
        }

        // Legacy debugserver fallback (only for sideloaded builds without TrollStore entitlements, or TXM mode).
        if let executablePath = Bundle.main.executablePath {
            let spawnOutcome = self.spawnDetachedSelfHelper(executablePath: executablePath, targetPID: selfPID)
            switch spawnOutcome {
            case .exited(let exitStatus, let childOutput):
                usleep(100_000)
                let after = controller.codeSigningFlagsRaw(of: selfPID) ?? controller.codeSigningFlags
                if exitStatus == 0, let after, JITSupport.isDebugged(csFlags: after) {
                    return .success(Outcome(pid: selfPID,
                                            processName: "AltStore",
                                            via: "selfDetachedHelper+\(strategy.rawValue)",
                                            endpoint: JITPairingStore.shared.lastConnectedHost,
                                            ddiStatus: "mounted",
                                            flagsBefore: before,
                                            flagsAfter: after,
                                            attachReply: "helper-exit=\(exitStatus)"))
                }
                let detail = childOutput.isEmpty
                    ? "Self-JIT debugserver helper exited with status \(exitStatus). Ensure pairing and DDI are configured if using legacy debugserver fallback."
                    : childOutput
                return .failure(.selfJITFailed(detail))
            case .spawnFailed:
                break
            }
        }

        return self.attachSelfPipelinedFallback(selfPID: selfPID,
                                                strategy: strategy,
                                                osMajor: osMajor,
                                                osMinor: osMinor,
                                                beforeFlags: before)
    }

    private enum SpawnHelperOutcome {
        case exited(Int32, output: String)
        case spawnFailed(Int32)
    }

    private static func spawnDetachedSelfHelper(executablePath: String, targetPID: Int32) -> SpawnHelperOutcome {
        let config = JITSupport.SelfJITLaunchConfig(
            targetPID: targetPID,
            pairingDirectoryPath: JITPairingStore.shared.baseDirectoryURL.path,
            endpointHost: JITPairingStore.shared.manualHost ?? JITPairingStore.shared.lastConnectedHost,
            endpointPort: JITPairingStore.shared.manualPort ?? JITPairingStore.shared.lastConnectedPort
        )
        let env = JITSupport.makeSelfJITChildEnvironment(base: ProcessInfo.processInfo.environment,
                                                        config: config)

        let logURL = FileManager.default.temporaryDirectory
            .appendingPathComponent("altstore-self-jit-\(UUID().uuidString).log")
        defer { try? FileManager.default.removeItem(at: logURL) }

        var fileActions: posix_spawn_file_actions_t?
        posix_spawn_file_actions_init(&fileActions)
        defer { posix_spawn_file_actions_destroy(&fileActions) }

        let logFD = open(logURL.path, O_WRONLY | O_CREAT | O_TRUNC, 0o644)
        if logFD >= 0 {
            posix_spawn_file_actions_adddup2(&fileActions, logFD, STDOUT_FILENO)
            posix_spawn_file_actions_adddup2(&fileActions, logFD, STDERR_FILENO)
        }
        defer {
            if logFD >= 0 { close(logFD) }
        }

        let argv: [UnsafeMutablePointer<CChar>?] = [strdup(executablePath), nil]
        var envp: [UnsafeMutablePointer<CChar>?] = env.map { strdup("\($0.key)=\($0.value)") }
        envp.append(nil)
        defer {
            argv.forEach { if let p = $0 { free(p) } }
            envp.forEach { if let p = $0 { free(p) } }
        }

        var childPID: pid_t = 0
        let rc = posix_spawn(&childPID, executablePath, &fileActions, nil, argv, envp)
        guard rc == 0 else {
            return .spawnFailed(rc)
        }

        var status: Int32 = 0
        var waited = 0
        while waited < 250 { // up to 25 s
            let r = waitpid(childPID, &status, WNOHANG)
            if r == childPID {
                let exitCode = (status & 0x7f) == 0 ? ((status >> 8) & 0xff) : -1
                let output: String
                if let data = try? Data(contentsOf: logURL), !data.isEmpty {
                    output = String(decoding: data.suffix(2048), as: UTF8.self)
                        .replacingOccurrences(of: "\0", with: "")
                        .trimmingCharacters(in: .whitespacesAndNewlines)
                } else {
                    output = ""
                }
                return .exited(exitCode, output: output)
            }
            if r < 0 && errno != EINTR {
                break
            }
            usleep(100_000)
            waited += 1
        }

        kill(childPID, SIGKILL)
        _ = waitpid(childPID, &status, 0)
        return .spawnFailed(ETIMEDOUT)
    }

    private static func attachSelfPipelinedFallback(selfPID: Int32,
                                                    strategy: JITTransportStrategy,
                                                    osMajor: Int,
                                                    osMinor: Int,
                                                    beforeFlags: UInt32?) -> Result<Outcome, Failure> {
        // Only viable when DebugProxy / debugserver accepts pipelined `$vAttach;<hex>#..$D#44`
        switch strategy {
        case .remotePairing:
            guard JITPairingStore.shared.hasRPPairing else { return .failure(.pairingMissing(.remotePairing)) }
            guard let endpoint = JITEndpointDiscovery.shared.resolveRemotePairingEndpoint() else {
                return .failure(.endpointUnreachable(.remotePairing))
            }
            do {
                let pairing = try JITPairingStore.shared.copyRPPairingHandle()
                defer { rp_pairing_file_free(pairing) }
                var tunnel = try Self.createRPPairingTunnel(addressData: endpoint.addressData, pairing: pairing)
                defer { tunnel.free() }
                try DeveloperDiskImageService.shared.ensureMountedOverRSD(
                    adapter: tunnel.adapter!,
                    handshake: tunnel.handshake!,
                    chipID: nil,
                    osMajor: osMajor,
                    osMinor: osMinor
                )
                let debugProxy = try Self.connectRSDDebugProxy(adapter: tunnel.adapter!, handshake: tunnel.handshake!)
                defer { debug_proxy_free(debugProxy) }

                try Self.enableNoAckMode(debugProxy: debugProxy)
                var burst = Data()
                burst.append(DebugserverRSP.checksummedPacket(DebugserverRSP.formatVAttach(pid: selfPID, padded: false)))
                burst.append(DebugserverRSP.checksummedPacket("D"))

                let sendErr = burst.withUnsafeBytes { raw -> UnsafeMutablePointer<IdeviceFfiError>? in
                    guard let ptr = raw.bindMemory(to: UInt8.self).baseAddress else { return nil }
                    return debug_proxy_send_raw(debugProxy, ptr, UInt(burst.count))
                }
                if let sendErr {
                    let msg = JITPairingStore.consumeFFIErrorMessage(sendErr, fallback: "Failed pipelined self-JIT")
                    return .failure(.selfJITFailed(msg))
                }
                usleep(250_000)
                let after = JITController.shared.codeSigningFlagsRaw(of: selfPID) ?? JITController.shared.codeSigningFlags
                if let after, JITSupport.isDebugged(csFlags: after) {
                    return .success(Outcome(pid: selfPID,
                                            processName: "AltStore",
                                            via: "selfPipelinedRSP",
                                            endpoint: "\(endpoint.host):\(endpoint.port)",
                                            ddiStatus: "mounted",
                                            flagsBefore: beforeFlags,
                                            flagsAfter: after,
                                            attachReply: "pipelined-OK"))
                }
                return .failure(.selfJITFailed("Pipelined self-attach was sent, but CS_DEBUGGED was not set."))
            } catch let failure as Failure {
                return .failure(failure)
            } catch {
                return .failure(.selfJITFailed(error.localizedDescription))
            }

        case .lockdownTCP, .coreDeviceProxy:
            return .failure(.selfJITFailed("Self-JIT on iOS \(osMajor).\(osMinor) requires the detached helper (unsandboxed TrollStore build) or remote AltServer."))
        }
    }

    // MARK: - Transport Dispatch (iOS 14–16 / 17.0–17.3 / 17.4–26+)

    private static func attachViaDebugServer(targetPID: Int32?,
                                             processName: String?,
                                             bundleIdentifier: String?,
                                             strategy: JITTransportStrategy,
                                             osMajor: Int,
                                             osMinor: Int,
                                             txmMode: Bool) -> Result<Outcome, Failure> {
        switch strategy {
        case .remotePairing:
            return self.attachViaRemotePairing(targetPID: targetPID,
                                                 processName: processName,
                                                 bundleIdentifier: bundleIdentifier,
                                                 osMajor: osMajor,
                                                 osMinor: osMinor,
                                                 txmMode: txmMode)
        case .coreDeviceProxy:
            return self.attachViaCoreDeviceProxy(targetPID: targetPID,
                                                   processName: processName,
                                                   bundleIdentifier: bundleIdentifier,
                                                   osMajor: osMajor,
                                                   osMinor: osMinor,
                                                   txmMode: txmMode)
        case .lockdownTCP:
            return self.attachViaLockdownTCP(targetPID: targetPID,
                                               processName: processName,
                                               bundleIdentifier: bundleIdentifier,
                                               osMajor: osMajor,
                                               osMinor: osMinor)
        }
    }

    // MARK: - Path A: iOS 17.4–26+ (RemotePairing Tunnel -> RSD -> DDI -> DebugProxy)

    private static func attachViaRemotePairing(targetPID: Int32?,
                                               processName: String?,
                                               bundleIdentifier: String?,
                                               osMajor: Int,
                                               osMinor: Int,
                                               txmMode: Bool) -> Result<Outcome, Failure> {
        guard JITPairingStore.shared.hasRPPairing else {
            return .failure(.pairingMissing(.remotePairing))
        }
        guard let endpoint = JITEndpointDiscovery.shared.resolveRemotePairingEndpoint() else {
            return .failure(.endpointUnreachable(.remotePairing))
        }

        let pairing: OpaquePointer
        do {
            pairing = try JITPairingStore.shared.copyRPPairingHandle()
        } catch {
            return .failure(.pairingMissing(.remotePairing))
        }
        defer { rp_pairing_file_free(pairing) }

        var tunnel: TunnelHandles
        do {
            tunnel = try Self.createRPPairingTunnel(addressData: endpoint.addressData, pairing: pairing)
        } catch {
            return .failure(.debugServerFailed("RemotePairing tunnel to \(endpoint.host):\(endpoint.port) failed: \(error.localizedDescription)"))
        }
        defer { tunnel.free() }

        guard let adapter = tunnel.adapter, let handshake = tunnel.handshake else {
            return .failure(.debugServerFailed("RemotePairing tunnel returned invalid handles."))
        }

        // Check Developer Mode status via lockdownd over RSD if available
        if let devModeDisabled = Self.checkDeveloperModeDisabledOverRSD(adapter: adapter, handshake: handshake),
           devModeDisabled {
            return .failure(.developerModeDisabled)
        }

        // Ensure Personalized (17.4–26.3) or Cryptex1 (>=26.4) DDI is mounted
        do {
            try DeveloperDiskImageService.shared.ensureMountedOverRSD(
                adapter: adapter,
                handshake: handshake,
                chipID: nil,
                osMajor: osMajor,
                osMinor: osMinor
            )
        } catch {
            return .failure(.developerDiskMountFailed(error.localizedDescription))
        }

        return self.executeRSDDebugProxySession(
            adapter: adapter,
            handshake: handshake,
            endpointLabel: "\(endpoint.host):\(endpoint.port)",
            via: "remotePairingTunnel",
            targetPID: targetPID,
            processName: processName,
            bundleIdentifier: bundleIdentifier,
            txmMode: txmMode,
            makeHeartbeatTunnel: {
                let pf = try JITPairingStore.shared.copyRPPairingHandle()
                defer { rp_pairing_file_free(pf) }
                return try Self.createRPPairingTunnel(addressData: endpoint.addressData, pairing: pf)
            }
        )
    }

    // MARK: - Path B: iOS 17.0–17.3.x (CoreDeviceProxy -> TCP Adapter -> RSD -> DDI -> DebugProxy)

    private static func attachViaCoreDeviceProxy(targetPID: Int32?,
                                                 processName: String?,
                                                 bundleIdentifier: String?,
                                                 osMajor: Int,
                                                 osMinor: Int,
                                                 txmMode: Bool) -> Result<Outcome, Failure> {
        guard let pairingBytes = JITPairingStore.shared.lockdownPairingData() else {
            return .failure(.pairingMissing(.coreDeviceProxy))
        }
        let discovery = JITEndpointDiscovery.shared.discoverLockdownEndpointReport()
        guard let host = discovery.host else {
            OperationJournalRecorder.shared.note("cdp-discovery", discovery.diagnosticSummary)
            ServerActivityLog.shared.append(category: "jit", message: "cdp-discovery: \(discovery.diagnosticSummary)")
            return .failure(.endpointUnreachable(.coreDeviceProxy))
        }

        let provider: OpaquePointer
        do {
            provider = try Self.makeTCPProvider(host: host, pairingBytes: pairingBytes, label: "AltStore-CDP")
        } catch {
            return .failure(.debugServerFailed(error.localizedDescription))
        }
        defer { idevice_provider_free(provider) }

        // Check Developer Mode
        if Self.checkDeveloperModeDisabledOverLockdown(host: host, pairingBytes: pairingBytes) == true {
            return .failure(.developerModeDisabled)
        }

        var cdp: OpaquePointer?
        if let err = core_device_proxy_connect(provider, &cdp) {
            let msg = JITPairingStore.consumeFFIErrorMessage(err, fallback: "CoreDeviceProxy connection failed")
            return .failure(.debugServerFailed(msg))
        }
        guard let cdp else {
            return .failure(.debugServerFailed("CoreDeviceProxy returned nil handle."))
        }
        defer { core_device_proxy_free(cdp) }

        var rsdPort: UInt16 = 0
        if let err = core_device_proxy_get_server_rsd_port(cdp, &rsdPort) {
            let msg = JITPairingStore.consumeFFIErrorMessage(err, fallback: "Failed to read CoreDeviceProxy RSD port")
            return .failure(.debugServerFailed(msg))
        }

        var adapter: OpaquePointer?
        if let err = core_device_proxy_create_tcp_adapter(cdp, &adapter) {
            let msg = JITPairingStore.consumeFFIErrorMessage(err, fallback: "Failed to create CoreDeviceProxy adapter")
            return .failure(.debugServerFailed(msg))
        }
        guard let adapter else {
            return .failure(.debugServerFailed("CoreDeviceProxy adapter was nil."))
        }
        defer { adapter_free(adapter) }

        var stream: OpaquePointer?
        if let err = adapter_connect(adapter, rsdPort, &stream) {
            let msg = JITPairingStore.consumeFFIErrorMessage(err, fallback: "Failed to connect CoreDeviceProxy RSD stream")
            return .failure(.debugServerFailed(msg))
        }
        guard let stream else {
            return .failure(.debugServerFailed("RSD stream was nil."))
        }

        var handshake: OpaquePointer?
        // rsd_handshake_new consumes `stream` even on error
        if let err = rsd_handshake_new(stream, &handshake) {
            let msg = JITPairingStore.consumeFFIErrorMessage(err, fallback: "RSD handshake failed")
            return .failure(.debugServerFailed(msg))
        }
        guard let handshake else {
            return .failure(.debugServerFailed("RSD handshake was nil."))
        }
        defer { rsd_handshake_free(handshake) }

        do {
            try DeveloperDiskImageService.shared.ensureMountedOverRSD(
                adapter: adapter,
                handshake: handshake,
                chipID: nil,
                osMajor: osMajor,
                osMinor: osMinor
            )
        } catch {
            return .failure(.developerDiskMountFailed(error.localizedDescription))
        }

        return self.executeRSDDebugProxySession(
            adapter: adapter,
            handshake: handshake,
            endpointLabel: "\(host):62078->rsd:\(rsdPort)",
            via: "coreDeviceProxy",
            targetPID: targetPID,
            processName: processName,
            bundleIdentifier: bundleIdentifier,
            txmMode: txmMode,
            makeHeartbeatTunnel: nil
        )
    }

    // MARK: - Path C: iOS 14–16 (Lockdown TCP -> Legacy DDI -> debugserver)

    private static func attachViaLockdownTCP(targetPID: Int32?,
                                             processName: String?,
                                             bundleIdentifier: String?,
                                             osMajor: Int,
                                             osMinor: Int) -> Result<Outcome, Failure> {
        guard let pairingBytes = JITPairingStore.shared.lockdownPairingData() else {
            return .failure(.pairingMissing(.lockdownTCP))
        }
        let discovery = JITEndpointDiscovery.shared.discoverLockdownEndpointReport()
        guard let host = discovery.host else {
            OperationJournalRecorder.shared.note("lockdown-discovery", discovery.diagnosticSummary)
            ServerActivityLog.shared.append(category: "jit", message: "lockdown-discovery: \(discovery.diagnosticSummary)")
            return .failure(.endpointUnreachable(.lockdownTCP))
        }

        // Start a shared Lockdown heartbeat (`Marco`/`Polo`) and keep its lockdownd connection open
        // for the entire duration of DDI mount + debugserver.
        let heartbeatSession: LockdownHeartbeatSession?
        do {
            heartbeatSession = try LockdownHeartbeatSession.start(host: host, pairingBytes: pairingBytes)
        } catch {
            return .failure(.debugServerFailed(error.localizedDescription))
        }
        defer { heartbeatSession?.stop() }

        // Keep one authenticated lockdownd client open across AMFI Developer Mode check,
        // MobileImageMounter DDI mount, and debugserver service launch/session.
        let controlLockdown: OpaquePointer
        do {
            controlLockdown = try Self.openLockdownClient(host: host,
                                                          port: EndpointDiscoveryPlanner.lockdownPort,
                                                          pairingBytes: pairingBytes,
                                                          label: "AltStore-ControlLockdown")
        } catch {
            return .failure(.debugServerFailed(error.localizedDescription))
        }
        defer { lockdownd_client_free(controlLockdown) }

        // Check Developer Mode status on iOS 16+ (and reveal UI option if disabled)
        if osMajor >= 16,
           Self.checkDeveloperModeDisabled(using: controlLockdown, host: host, pairingBytes: pairingBytes) == true {
            return .failure(.developerModeDisabled)
        }

        // Ensure Legacy DDI is mounted with the retained LockdownClient
        do {
            try DeveloperDiskImageService.shared.ensureLegacyMounted(
                using: controlLockdown,
                host: host,
                pairingBytes: pairingBytes,
                osMajor: osMajor,
                osMinor: osMinor
            )
        } catch {
            return .failure(.developerDiskMountFailed(error.localizedDescription))
        }

        // Resolve target PID or bundle paths for pre-17 attach/launch
        var resolvedPID = targetPID
        if resolvedPID == nil, let processName {
            resolvedPID = JITSupport.matchProcess(name: processName, pid: nil, candidates: self.runningProcesses())?.pid
        }

        let displayName = processName ?? bundleIdentifier ?? "App"

        func openDebugSession(useRootIdentity: Bool, maxTLS12: Bool) throws -> (session: LockdownDebugSession, port: UInt16) {
            let service = try Self.startLockdownDebugServerService(using: controlLockdown)
            let session = try Self.connectLockdownDebugSession(
                host: host,
                port: service.port,
                useSSL: service.ssl,
                serviceName: service.serviceName,
                pairingBytes: pairingBytes,
                useRootIdentity: useRootIdentity,
                maxTLS12: maxTLS12
            )
            return (session, service.port)
        }

        func withDebugSessionFallback<T>(_ body: (LockdownDebugSession, UInt16) throws -> T) throws -> T {
            do {
                let primary = try openDebugSession(useRootIdentity: false, maxTLS12: false)
                defer { primary.session.close() }
                return try body(primary.session, primary.port)
            } catch let primaryError as NSError where LockdownDebugSession.shouldRetryWithRootTLS12Fallback(primaryError) {
                do {
                    let fallback = try openDebugSession(useRootIdentity: true, maxTLS12: true)
                    defer { fallback.session.close() }
                    return try body(fallback.session, fallback.port)
                } catch let fallbackError {
                    throw NSError(domain: "io.altstore.JIT", code: -37, userInfo: [
                        NSLocalizedDescriptionKey: "primary(Host): \(primaryError.localizedDescription) | fallback(Root+TLS1.2): \(fallbackError.localizedDescription)"
                    ])
                }
            }
        }

        if let pid = resolvedPID {
            let beforeFlags = JITController.shared.codeSigningFlags(of: pid)
            let attachCmd = DebugserverRSP.formatVAttach(pid: pid, padded: true)
            do {
                enum AttachStep {
                    case notRunning
                    case errorReply(code: Int, raw: String)
                    case attached(port: UInt16, attachReply: String, detachReply: String)
                }

                let step: AttachStep = try withDebugSessionFallback { debugSession, debugPort in
                    let attachResp = try debugSession.sendCommand(attachCmd)
                    let parsed = DebugserverRSP.parseResponse(attachResp)
                    if DebugserverRSP.isNotRunningResponse(parsed) {
                        return .notRunning
                    }
                    if case .error(let code, let raw) = parsed {
                        return .errorReply(code: code, raw: raw)
                    }
                    let detachResp = try debugSession.sendCommand("D")
                    return .attached(port: debugPort, attachReply: attachResp, detachReply: detachResp)
                }

                switch step {
                case .notRunning:
                    if let bundleIdentifier {
                        return try withDebugSessionFallback { debugSession, debugPort in
                            try self.launchAndDetachPre17(host: host,
                                                          debugPort: debugPort,
                                                          pairingBytes: pairingBytes,
                                                          bundleIdentifier: bundleIdentifier,
                                                          displayName: displayName,
                                                          debugSession: debugSession)
                        }
                    }
                    return .failure(.processNotFound(displayName))

                case .errorReply(let code, let raw):
                    return .failure(.debugServerFailed("debugserver \(attachCmd) failed with E\(code) (\(raw))."))

                case .attached(let debugPort, let attachResp, let detachResp):
                    usleep(80_000)
                    let afterFlags = JITController.shared.codeSigningFlags(of: pid)

                    if let afterFlags, !JITSupport.isDebugged(csFlags: afterFlags) {
                        let auditSummary = JITTargetAudit.audit(pid: pid).summary
                        return .failure(.targetNotDebuggable(pid: pid, summary: auditSummary))
                    }

                    let verification = self.verifyTargetProcess(
                        pid: pid,
                        appName: displayName,
                        bundleIdentifier: bundleIdentifier,
                        auditReport: nil,
                        backendMethod: "lockdownDebugServer",
                        helperUID: nil,
                        attachSucceeded: true,
                        detachSucceeded: true,
                        verifyOnly: false,
                        inlineProbe: nil
                    )
                    if !verification.passed {
                        return .failure(.targetNotDebuggable(pid: pid, summary: verification.failureReason ?? verification.summary))
                    }

                    return .success(Outcome(pid: pid,
                                            processName: displayName,
                                            via: "lockdownDebugServer",
                                            endpoint: "\(host):\(debugPort)",
                                            ddiStatus: "mounted",
                                            flagsBefore: beforeFlags,
                                            flagsAfter: afterFlags,
                                            attachReply: "\(attachResp) / D=\(detachResp)",
                                            targetVerification: verification))
                }
            } catch let failure as Failure {
                return .failure(failure)
            } catch {
                return .failure(.debugServerFailed(error.localizedDescription))
            }
        }

        if let bundleIdentifier {
            do {
                return try withDebugSessionFallback { debugSession, debugPort in
                    try self.launchAndDetachPre17(host: host,
                                                  debugPort: debugPort,
                                                  pairingBytes: pairingBytes,
                                                  bundleIdentifier: bundleIdentifier,
                                                  displayName: displayName,
                                                  debugSession: debugSession)
                }
            } catch let failure as Failure {
                return .failure(failure)
            } catch {
                return .failure(.debugServerFailed(error.localizedDescription))
            }
        }

        return .failure(.processNotFound(displayName))
    }

    private static func launchAndDetachPre17(host: String,
                                             debugPort: UInt16 = 62078,
                                             pairingBytes: Data,
                                             bundleIdentifier: String,
                                             displayName: String,
                                             debugSession: LockdownDebugSession) throws -> Result<Outcome, Failure> {
        let paths = try Self.lookupAppPathsOverLockdown(host: host, pairingBytes: pairingBytes, bundleID: bundleIdentifier)
        _ = try? debugSession.sendCommand("QSetMaxPacketSize:1024")
        _ = try? debugSession.sendCommand("QSetWorkingDir:\(paths.container)")

        // Format properly framed GDB RSP `A<len>,<idx>,<hex>` packet directly
        let hexArg = Data(paths.bundlePath.utf8).map { String(format: "%02x", $0) }.joined()
        let argvReply = try debugSession.sendCommand("A\(hexArg.count),0,\(hexArg)")
        if case .error(let code, let raw) = DebugserverRSP.parseResponse(argvReply) {
            return .failure(.debugServerFailed("debugserver set-argv failed with E\(code) (\(raw))."))
        }

        let launchResp = try debugSession.sendCommand("qLaunchSuccess")
        if case .error(let code, let raw) = DebugserverRSP.parseResponse(launchResp) {
            return .failure(.debugServerFailed("debugserver launch failed with E\(code) (\(raw))."))
        }
        let detachResp = try debugSession.sendCommand("D")
        let pid = JITSupport.matchProcess(name: paths.executableName ?? displayName,
                                           pid: nil,
                                           candidates: self.runningProcesses())?.pid ?? 0
        let verification: JITTargetVerificationResult? = pid > 0
            ? self.verifyTargetProcess(
                pid: pid,
                appName: paths.executableName ?? displayName,
                bundleIdentifier: bundleIdentifier,
                auditReport: nil,
                backendMethod: "lockdownDebugServer-launch",
                helperUID: nil,
                attachSucceeded: true,
                detachSucceeded: true,
                verifyOnly: false,
                inlineProbe: nil
            )
            : nil
        if let verification, !verification.passed {
            return .failure(.targetNotDebuggable(pid: pid, summary: verification.failureReason ?? verification.summary))
        }
        return .success(Outcome(pid: pid,
                                processName: paths.executableName ?? displayName,
                                via: "lockdownDebugServer-launch",
                                endpoint: "\(host):\(debugPort)",
                                ddiStatus: "mounted",
                                flagsBefore: nil,
                                flagsAfter: pid > 0 ? JITController.shared.codeSigningFlags(of: pid) : nil,
                                attachReply: "\(launchResp) / D=\(detachResp)",
                                targetVerification: verification))
    }

    // MARK: - Shared RSD DebugProxy Session (iOS 17.0+)

    private static func executeRSDDebugProxySession(adapter: OpaquePointer,
                                                    handshake: OpaquePointer,
                                                    endpointLabel: String,
                                                    via: String,
                                                    targetPID: Int32?,
                                                    processName: String?,
                                                    bundleIdentifier: String?,
                                                    txmMode: Bool,
                                                    makeHeartbeatTunnel: (() throws -> TunnelHandles)?) -> Result<Outcome, Failure> {
        let debugProxy: OpaquePointer
        do {
            debugProxy = try Self.connectRSDDebugProxy(adapter: adapter, handshake: handshake)
        } catch {
            return .failure(.debugServerFailed(error.localizedDescription))
        }
        defer { debug_proxy_free(debugProxy) }

        do {
            try Self.enableNoAckMode(debugProxy: debugProxy)
        } catch {
            return .failure(.debugServerFailed(error.localizedDescription))
        }

        // Resolve PID via RSD AppService when not already known locally, or launch suspended via DVT ProcessControl
        var pid = targetPID
        var displayName = processName ?? bundleIdentifier ?? "App"

        if pid == nil {
            if let found = try? Self.findProcessOverRSD(adapter: adapter,
                                                         handshake: handshake,
                                                         processName: processName,
                                                         bundleIdentifier: bundleIdentifier) {
                pid = found.pid
                displayName = found.name
            }
        }

        if pid == nil, let bundleIdentifier {
            if let launchedPID = try? Self.launchAppOverRSD(adapter: adapter,
                                                            handshake: handshake,
                                                            bundleIdentifier: bundleIdentifier,
                                                            suspended: txmMode) {
                pid = launchedPID
            }
        }

        guard let resolvedPID = pid, resolvedPID > 0 else {
            return .failure(.processNotFound(displayName))
        }

        let beforeFlags = JITController.shared.codeSigningFlags(of: resolvedPID)
        let attachCmd = DebugserverRSP.formatVAttach(pid: resolvedPID, padded: false)

        do {
            let attachReply = try Self.sendDebugCommand(attachCmd, debugProxy: debugProxy) ?? ""
            let parsed = DebugserverRSP.parseResponse(attachReply)
            if DebugserverRSP.isNotRunningResponse(parsed) {
                return .failure(.processNotFound(displayName))
            }
            if case .error(let code, let raw) = parsed {
                return .failure(.debugServerFailed("DebugProxy \(attachCmd) failed with E\(code) (\(raw))."))
            }

            if txmMode {
                Self.runTXMBreakpointLoop(debugProxy: debugProxy,
                                          makeHeartbeatTunnel: makeHeartbeatTunnel)
            }

            let detachReply = try Self.sendDebugCommand("D", debugProxy: debugProxy) ?? "OK"
            usleep(80_000)
            let afterFlags = JITController.shared.codeSigningFlags(of: resolvedPID)

            if let afterFlags, !JITSupport.isDebugged(csFlags: afterFlags) {
                let summary = JITTargetAudit.audit(pid: resolvedPID).summary
                return .failure(.targetNotDebuggable(pid: resolvedPID, summary: summary))
            }

            let viaName = txmMode ? "\(via)+txm" : via
            let verification = self.verifyTargetProcess(
                pid: resolvedPID,
                appName: displayName,
                bundleIdentifier: bundleIdentifier,
                auditReport: nil,
                backendMethod: viaName,
                helperUID: nil,
                attachSucceeded: true,
                detachSucceeded: true,
                verifyOnly: false,
                inlineProbe: nil
            )
            if !verification.passed {
                return .failure(.targetNotDebuggable(pid: resolvedPID, summary: verification.failureReason ?? verification.summary))
            }

            return .success(Outcome(pid: resolvedPID,
                                    processName: displayName,
                                    via: viaName,
                                    endpoint: endpointLabel,
                                    ddiStatus: "mounted",
                                    flagsBefore: beforeFlags,
                                    flagsAfter: afterFlags,
                                    attachReply: "\(attachReply) / D=\(detachReply)",
                                    targetVerification: verification))
        } catch {
            return .failure(.debugServerFailed(error.localizedDescription))
        }
    }

    // MARK: - iOS 26+ TXM Universal JIT26 Breakpoint Handler (`brk #0xf00d` / `brk #0x69`)

    private static func runTXMBreakpointLoop(debugProxy: OpaquePointer,
                                             makeHeartbeatTunnel: (() throws -> TunnelHandles)?) {
        var keepAlive: HeartbeatKeepAlive?
        if let makeHeartbeatTunnel {
            let hb = HeartbeatKeepAlive(makeTunnel: makeHeartbeatTunnel)
            hb.start()
            keepAlive = hb
        }
        defer { keepAlive?.stop() }

        let deadline = Date().addingTimeInterval(20.0)
        while Date() < deadline {
            guard let stopRaw = try? Self.sendDebugCommand("c", debugProxy: debugProxy) else {
                break
            }

            let action = TXMJITInterpreter.evaluateStop(
                stopRaw,
                readInstructionHex: { pc in
                    try? Self.sendDebugCommand("m\(String(pc, radix: 16)),4", debugProxy: debugProxy)
                },
                allocateRX: { size in
                    guard let rxHex = try? Self.sendDebugCommand("_M\(String(size, radix: 16)),rx", debugProxy: debugProxy) else {
                        return nil
                    }
                    return UInt64(rxHex.trimmingCharacters(in: .whitespacesAndNewlines), radix: 16)
                }
            )

            switch action {
            case .passSignal(let command):
                _ = try? Self.sendDebugCommand(command, debugProxy: debugProxy)
            case .prepareLegacyAndDetach(let advancePCCommand, let pagePackets):
                _ = try? Self.sendDebugCommand(advancePCCommand, debugProxy: debugProxy)
                if !pagePackets.isEmpty {
                    Self.sendTXMPackets(debugProxy: debugProxy, packets: pagePackets)
                }
                return
            case .prepareRegionAndContinue(let advancePCCommand, let updateX0Command, let pagePackets):
                _ = try? Self.sendDebugCommand(advancePCCommand, debugProxy: debugProxy)
                if !pagePackets.isEmpty {
                    Self.sendTXMPackets(debugProxy: debugProxy, packets: pagePackets)
                }
                if let updateX0Command {
                    _ = try? Self.sendDebugCommand(updateX0Command, debugProxy: debugProxy)
                }
            case .skipUnknownCommandAndContinue(let advancePCCommand):
                _ = try? Self.sendDebugCommand(advancePCCommand, debugProxy: debugProxy)
            case .detach(let advancePCCommand):
                if let advancePCCommand {
                    _ = try? Self.sendDebugCommand(advancePCCommand, debugProxy: debugProxy)
                }
                return
            case .stop:
                return
            }
        }
    }

    private static func sendTXMPackets(debugProxy: OpaquePointer, packets: [Data]) {
        let batchSize = 128

        for start in stride(from: 0, to: packets.count, by: batchSize) {
            let slice = packets[start..<min(start + batchSize, packets.count)]
            var combined = Data()
            combined.reserveCapacity(slice.count * 19)
            for pkt in slice { combined.append(pkt) }

            let sendErr = combined.withUnsafeBytes { raw -> UnsafeMutablePointer<IdeviceFfiError>? in
                guard let ptr = raw.bindMemory(to: UInt8.self).baseAddress else { return nil }
                return debug_proxy_send_raw(debugProxy, ptr, UInt(combined.count))
            }
            if let sendErr {
                idevice_error_free(sendErr)
                return
            }

            for _ in 0..<slice.count {
                var resp: UnsafeMutablePointer<CChar>?
                if let err = debug_proxy_read_response(debugProxy, &resp) {
                    if let resp { idevice_string_free(resp) }
                    idevice_error_free(err)
                    return
                }
                if let resp { idevice_string_free(resp) }
            }
        }
    }

    // MARK: - Multi-Layer Runtime JIT Self-Test

    struct SelfTest {
        var strategy: JITTransportStrategy
        var selfContainedAvailable: Bool
        var selfContainedWorked: Bool
        var selfContainedSummary: String?
        var verificationReport: JITVerificationReport?
        var hasPairing: Bool
        var endpoint: String?
        var discoveryReportSummary: String?
        var developerModeOK: Bool?
        var ddiMounted: Bool
        var spawnedProbe: Bool
        var probePID: Int32
        var attachReply: String?
        var probeDebugged: Bool
        var notes: [String]

        var debugserverSucceeded: Bool {
            if self.spawnedProbe {
                return self.probeDebugged
            }
            return self.hasPairing && self.endpoint != nil && self.ddiMounted && self.attachReply != nil
        }

        var succeeded: Bool {
            self.selfContainedWorked || self.debugserverSucceeded
        }

        var verdict: String {
            var lines: [String] = []
            if let report = self.verificationReport {
                lines.append(report.summaryLine)
                for layer in report.layers {
                    lines.append("[\(layer.status.badge)] \(layer.id.displayName): \(layer.detail)")
                }
            } else if !self.selfContainedAvailable {
                lines.append("Self-Contained In-App JIT: entitlements missing (no persona-mgmt / no-sandbox)")
            } else if self.selfContainedWorked {
                lines.append("Self-Contained In-App JIT: works (\(self.selfContainedSummary ?? "verified"))")
            } else {
                lines.append("Self-Contained In-App JIT: failed (\(self.selfContainedSummary ?? "did not verify"))")
            }

            if self.hasPairing && self.endpoint != nil {
                if self.developerModeOK == false {
                    lines.append("Legacy debugserver fallback: Developer Mode is turned off.")
                } else if !self.ddiMounted {
                    lines.append("Legacy debugserver fallback: DDI mount failed (\(self.notes.last ?? "unknown error")).")
                } else if self.spawnedProbe && self.probeDebugged {
                    lines.append("Legacy debugserver fallback: works (\(self.strategy.localizedTitle), \(self.endpoint ?? "?"), CS_DEBUGGED verified).")
                } else if let attachReply = self.attachReply {
                    lines.append("Legacy debugserver fallback: verified (\(attachReply)).")
                } else if !self.notes.isEmpty {
                    lines.append("Legacy debugserver fallback: \(self.notes.last ?? "did not complete").")
                }
            } else if self.selfContainedWorked {
                lines.append("Legacy debugserver fallback: skipped (not needed — self-contained pairing-free JIT verified).")
            } else if !self.hasPairing {
                lines.append("Legacy debugserver fallback: not configured (no \(self.strategy == .remotePairing ? "RPPairing" : "Lockdown") pairing file).")
            } else if self.endpoint == nil {
                lines.append("Legacy debugserver fallback: no reachable endpoint (\(self.discoveryReportSummary ?? self.strategy.localizedTitle)).")
            }

            return lines.joined(separator: "\n")
        }

        var evidence: [String: String] {
            var dict: [String: String] = [
                "jit.selftest.strategy": self.strategy.rawValue,
                "jit.selftest.selfContainedAvailable": String(self.selfContainedAvailable),
                "jit.selftest.selfContainedWorked": String(self.selfContainedWorked),
                "jit.selftest.selfContainedSummary": self.selfContainedSummary ?? "none",
                "jit.selftest.hasPairing": String(self.hasPairing),
                "jit.selftest.endpoint": self.endpoint ?? "none",
                "jit.selftest.discovery": self.discoveryReportSummary ?? "none",
                "jit.selftest.developerMode": self.developerModeOK.map(String.init) ?? "unknown",
                "jit.selftest.ddiMounted": String(self.ddiMounted),
                "jit.selftest.spawned": String(self.spawnedProbe),
                "jit.selftest.probePid": String(self.probePID),
                "jit.selftest.debugged": String(self.probeDebugged),
                "jit.selftest.reply": self.attachReply ?? "none"
            ]
            if let report = self.verificationReport {
                dict["jit.verify.score"] = "\(report.passedLayerCount)/\(report.totalLayerCount)"
                dict["jit.verify.trulyWorks"] = String(report.jitTrulyWorks)
                dict["jit.verify.fullyVerified"] = String(report.isFullyVerified)
                for layer in report.layers {
                    dict["jit.verify.layer.\(layer.id.rawValue)"] = "\(layer.status.badge): \(layer.detail)"
                }
                for strat in report.strategies {
                    dict["jit.verify.strategy.\(strat.name)"] = "\(strat.outcome) cur=0x\(String(strat.curProt, radix: 16)) max=0x\(String(strat.maxProt, radix: 16)) sig=\(strat.signal) err=\(strat.errnoValue) ret=\(strat.ret1),\(strat.ret2),\(strat.ret3)"
                }
            }
            return dict
        }
    }

    private final class InteractiveProbeChild {
        let pid: pid_t
        private var stdinWriteFD: Int32
        private var stdoutReadFD: Int32
        private var buffered = Data()
        private var collectedLines: [String] = []
        private var reaped = false
        private(set) var exitStatus: Int32?
        private(set) var terminationSignal: Int32?

        private init(pid: pid_t, stdinWriteFD: Int32, stdoutReadFD: Int32) {
            self.pid = pid
            self.stdinWriteFD = stdinWriteFD
            self.stdoutReadFD = stdoutReadFD
        }

        deinit {
            self.terminate()
        }

        static func spawn() -> InteractiveProbeChild? {
            guard let executablePath = Bundle.main.executablePath else { return nil }

            var parentToChild: [Int32] = [-1, -1]
            var childToParent: [Int32] = [-1, -1]
            guard pipe(&parentToChild) == 0 else { return nil }
            guard pipe(&childToParent) == 0 else {
                close(parentToChild[0]); close(parentToChild[1])
                return nil
            }

            var actions: posix_spawn_file_actions_t?
            posix_spawn_file_actions_init(&actions)
            defer { posix_spawn_file_actions_destroy(&actions) }

            posix_spawn_file_actions_adddup2(&actions, parentToChild[0], STDIN_FILENO)
            posix_spawn_file_actions_adddup2(&actions, childToParent[1], STDOUT_FILENO)
            posix_spawn_file_actions_addclose(&actions, parentToChild[0])
            posix_spawn_file_actions_addclose(&actions, parentToChild[1])
            posix_spawn_file_actions_addclose(&actions, childToParent[0])
            posix_spawn_file_actions_addclose(&actions, childToParent[1])

            var env = ProcessInfo.processInfo.environment
            env[JITSupport.jitProbeMarker] = "1"
            env.removeValue(forKey: JITSupport.selfDebugProxyMarker)

            let argv: [UnsafeMutablePointer<CChar>?] = [strdup(executablePath), nil]
            var envp: [UnsafeMutablePointer<CChar>?] = env.map { strdup("\($0.key)=\($0.value)") }
            envp.append(nil)
            defer {
                argv.forEach { if let p = $0 { free(p) } }
                envp.forEach { if let p = $0 { free(p) } }
            }

            var probePID: pid_t = 0
            let rc = posix_spawn(&probePID, executablePath, &actions, nil, argv, envp)
            close(parentToChild[0])
            close(childToParent[1])

            guard rc == 0, probePID > 0 else {
                close(parentToChild[1])
                close(childToParent[0])
                return nil
            }

            return InteractiveProbeChild(pid: probePID,
                                         stdinWriteFD: parentToChild[1],
                                         stdoutReadFD: childToParent[0])
        }

        func readUntilLine(prefix: String, timeoutSeconds: TimeInterval) -> [String] {
            let deadline = Date().addingTimeInterval(timeoutSeconds)
            while Date() < deadline {
                if self.collectedLines.contains(where: { $0.hasPrefix(prefix) }) {
                    return self.collectedLines
                }
                if !self.readAvailable(timeoutMs: 120) {
                    break
                }
            }
            return self.collectedLines
        }

        func sendVerifyAndDrain(nonce1: Int32, nonce2: Int32, nonce3: Int32, timeoutSeconds: TimeInterval = 12.0) -> [String] {
            if self.stdinWriteFD >= 0 {
                let cmd = "VERIFY \(nonce1) \(nonce2) \(nonce3)\n"
                _ = cmd.withCString { ptr in
                    write(self.stdinWriteFD, ptr, strlen(ptr))
                }
                close(self.stdinWriteFD)
                self.stdinWriteFD = -1
            }

            let deadline = Date().addingTimeInterval(timeoutSeconds)
            while Date() < deadline {
                if self.collectedLines.contains(where: { $0.hasPrefix("DONE|") }) {
                    // Drain any trailing bytes briefly then break
                    _ = self.readAvailable(timeoutMs: 50)
                    break
                }
                if !self.readAvailable(timeoutMs: 150) {
                    break
                }
            }

            self.waitForExit(timeoutSeconds: 2.0)
            return self.collectedLines
        }

        func waitForExit(timeoutSeconds: TimeInterval) {
            guard !self.reaped else { return }
            let deadline = Date().addingTimeInterval(timeoutSeconds)
            var status: Int32 = 0
            while Date() < deadline {
                let r = waitpid(self.pid, &status, WNOHANG)
                if r == self.pid {
                    self.recordWaitStatus(status)
                    self.reaped = true
                    return
                }
                if r < 0 && errno != EINTR {
                    self.reaped = true
                    return
                }
                usleep(20_000)
            }
        }

        func terminate() {
            if self.stdinWriteFD >= 0 {
                let exitCmd = "EXIT\n"
                _ = exitCmd.withCString { ptr in
                    write(self.stdinWriteFD, ptr, strlen(ptr))
                }
                close(self.stdinWriteFD)
                self.stdinWriteFD = -1
            }
            if self.stdoutReadFD >= 0 {
                close(self.stdoutReadFD)
                self.stdoutReadFD = -1
            }
            if !self.reaped && self.pid > 0 {
                var status: Int32 = 0
                if waitpid(self.pid, &status, WNOHANG) == self.pid {
                    self.recordWaitStatus(status)
                    self.reaped = true
                } else {
                    kill(self.pid, SIGKILL)
                    _ = waitpid(self.pid, &status, 0)
                    self.reaped = true
                }
            }
        }

        private func recordWaitStatus(_ status: Int32) {
            let sig = status & 0x7f
            if sig != 0 && sig != 0x7f {
                self.terminationSignal = sig
                self.exitStatus = nil
            } else {
                self.terminationSignal = nil
                self.exitStatus = (status >> 8) & 0xff
            }
        }

        private func readAvailable(timeoutMs: Int32) -> Bool {
            guard self.stdoutReadFD >= 0 else { return false }
            var pfd = pollfd(fd: self.stdoutReadFD, events: Int16(POLLIN), revents: 0)
            let pr = poll(&pfd, 1, timeoutMs)
            if pr < 0 {
                return errno == EINTR
            }
            if pr == 0 {
                return true
            }
            var chunk = [UInt8](repeating: 0, count: 4096)
            let n = read(self.stdoutReadFD, &chunk, chunk.count)
            if n <= 0 {
                if n < 0 && errno == EINTR {
                    return true
                }
                if !self.buffered.isEmpty, let tail = String(data: self.buffered, encoding: .utf8) {
                    self.collectedLines.append(tail)
                    self.buffered.removeAll()
                }
                return false
            }
            self.buffered.append(contentsOf: chunk[0..<n])
            while let nlIdx = self.buffered.firstIndex(of: 0x0A) {
                let lineData = self.buffered.subdata(in: self.buffered.startIndex..<nlIdx)
                self.buffered.removeSubrange(self.buffered.startIndex...nlIdx)
                if let line = String(data: lineData, encoding: .utf8) {
                    self.collectedLines.append(line.trimmingCharacters(in: .whitespacesAndNewlines))
                }
            }
            return true
        }
    }

    static func runSelfTest() -> SelfTest {
        Self.initializeIdeviceLoggerOnce()
        idevice_set_global_timeout(12)

        let ver = ProcessInfo.processInfo.operatingSystemVersion
        let strategy = JITTransportStrategy.forOSVersion(major: ver.majorVersion, minor: ver.minorVersion)

        var test = SelfTest(strategy: strategy,
                            selfContainedAvailable: TrollStoreJIT.isAvailable,
                            selfContainedWorked: false,
                            selfContainedSummary: nil,
                            verificationReport: nil,
                            hasPairing: false,
                            endpoint: nil,
                            discoveryReportSummary: nil,
                            developerModeOK: nil,
                            ddiMounted: false,
                            spawnedProbe: false,
                            probePID: 0,
                            attachReply: nil,
                            probeDebugged: false,
                            notes: [])

        if test.selfContainedAvailable {
            test.notes.append("Self-contained JIT enabled (persona-mgmt/no-sandbox, zero external helper)")

            if let probe = InteractiveProbeChild.spawn() {
                defer { probe.terminate() }

                _ = probe.readUntilLine(prefix: "BASELINE|", timeoutSeconds: 3.0)
                let selfBundleID = Bundle.main.bundleIdentifier ?? ""
                let helperResult = TrollStoreJIT.enableJIT(bundleIdentifier: selfBundleID,
                                                           targetPID: probe.pid,
                                                           executableName: "AltStore")

                let nonce1 = Int32.random(in: 200...9999)
                var nonce2 = Int32.random(in: 10000...19999)
                if nonce2 == nonce1 { nonce2 += 1 }
                var nonce3 = Int32.random(in: 20000...30000)
                if nonce3 == nonce1 || nonce3 == nonce2 { nonce3 += 1 }

                let lines = probe.sendVerifyAndDrain(nonce1: nonce1, nonce2: nonce2, nonce3: nonce3)
                let transcript = JITProbeTranscript.parse(lines: lines,
                                                          exitStatus: probe.exitStatus,
                                                          terminationSignal: probe.terminationSignal)
                let evalInput = JITAttachVerificationInput(
                    backendName: helperResult.source.rawValue,
                    attachSucceeded: helperResult.succeeded,
                    attachDetail: helperResult.summary,
                    attachHelperUID: helperResult.helperUID,
                    attachErrno: helperResult.attachErrno,
                    detachErrno: helperResult.detachErrno,
                    nonce1: nonce1,
                    nonce2: nonce2,
                    nonce3: nonce3,
                    transcript: transcript
                )
                let report = JITVerificationEvaluator.evaluate(evalInput)
                JITController.shared.updateVerificationReport(report)

                test.verificationReport = report
                test.selfContainedWorked = report.jitTrulyWorks
                test.selfContainedSummary = report.summaryLine
                test.notes.append(report.summaryLine)
            } else {
                test.selfContainedSummary = "Failed to spawn isolated multi-layer JIT probe child."
                test.notes.append(test.selfContainedSummary ?? "probe spawn failed")
            }
        }

        switch strategy {
        case .remotePairing:
            test.hasPairing = JITPairingStore.shared.hasRPPairing
            if test.hasPairing, let ep = JITEndpointDiscovery.shared.resolveRemotePairingEndpoint() {
                test.endpoint = "\(ep.host):\(ep.port)"
            }
        case .coreDeviceProxy, .lockdownTCP:
            test.hasPairing = JITPairingStore.shared.hasLockdownPairing
            if test.hasPairing {
                let report = JITEndpointDiscovery.shared.discoverLockdownEndpointReport()
                test.discoveryReportSummary = report.diagnosticSummary
                if let host = report.host {
                    test.endpoint = "\(host):62078"
                }
            }
        }

        guard test.hasPairing, test.endpoint != nil else {
            let summaryLine = "\(test.verdict) | evidence=\(test.evidence) | notes=\(test.notes.joined(separator: "; "))"
            OperationJournalRecorder.shared.note("jit-selftest", summaryLine)
            ServerActivityLog.shared.append(category: "jit", message: "self-test: " + summaryLine)
            return test
        }

        // Optional secondary debugserver test when pairing + endpoint are present.
        let dbgProbe = InteractiveProbeChild.spawn()
        let probePID = dbgProbe?.pid ?? 0
        if let dbgProbe, probePID > 0 {
            _ = dbgProbe.readUntilLine(prefix: "BASELINE|", timeoutSeconds: 2.0)
            test.spawnedProbe = true
            test.probePID = probePID
        }
        defer { dbgProbe?.terminate() }

        let result: Result<Outcome, Failure>
        if probePID > 0 {
            result = self.attachViaDebugServer(targetPID: probePID,
                                               processName: "AltStore",
                                               bundleIdentifier: Bundle.main.bundleIdentifier,
                                               strategy: strategy,
                                               osMajor: ver.majorVersion,
                                               osMinor: ver.minorVersion,
                                               txmMode: false)
        } else {
            result = self.enableJITForSelf(strategy: strategy,
                                           osMajor: ver.majorVersion,
                                           osMinor: ver.minorVersion,
                                           txmMode: true)
        }

        switch result {
        case .success(let outcome):
            test.developerModeOK = true
            test.ddiMounted = true
            test.attachReply = outcome.attachReply
            if let after = outcome.flagsAfter {
                test.probeDebugged = JITSupport.isDebugged(csFlags: after)
            } else if probePID > 0, let readFlags = JITController.shared.codeSigningFlags(of: probePID) {
                test.probeDebugged = JITSupport.isDebugged(csFlags: readFlags)
            } else {
                test.probeDebugged = outcome.attachReply != nil
            }

        case .failure(let failure):
            switch failure {
            case .pairingMissing, .endpointUnreachable:
                test.ddiMounted = false
                test.notes.append(failure.errorDescription ?? "endpoint unavailable")
            case .developerModeDisabled:
                test.developerModeOK = false
                test.ddiMounted = false
            case .developerDiskMountFailed(let msg):
                test.developerModeOK = true
                test.ddiMounted = false
                test.notes.append(msg)
            case .debugServerFailed(let msg), .selfJITFailed(let msg):
                test.developerModeOK = true
                test.ddiMounted = true
                test.notes.append(msg)
            case .targetNotDebuggable(_, let msg):
                test.developerModeOK = true
                test.ddiMounted = true
                test.notes.append(msg)
            case .processNotFound(let name):
                test.developerModeOK = true
                test.ddiMounted = true
                test.notes.append("Probe process \(name) was not found")
            }
        }

        let summaryLine = "\(test.verdict) | evidence=\(test.evidence) | notes=\(test.notes.joined(separator: "; "))"
        OperationJournalRecorder.shared.note("jit-selftest", summaryLine)
        ServerActivityLog.shared.append(category: "jit", message: "self-test: " + summaryLine)
        return test
    }

    // MARK: - Low-level IDevice Helpers

    private struct TunnelHandles {
        var adapter: OpaquePointer?
        var handshake: OpaquePointer?

        mutating func free() {
            if let handshake {
                rsd_handshake_free(handshake)
                self.handshake = nil
            }
            if let adapter {
                adapter_free(adapter)
                self.adapter = nil
            }
        }
    }

    private final class SendableOpaqueBox: @unchecked Sendable {
        let pointer: OpaquePointer
        init(_ pointer: OpaquePointer) {
            self.pointer = pointer
        }
    }

    private final class HeartbeatKeepAlive: @unchecked Sendable {
        private let makeTunnel: () throws -> TunnelHandles
        private let lock = NSLock()
        private var stopRequested = false

        init(makeTunnel: @escaping () throws -> TunnelHandles) {
            self.makeTunnel = makeTunnel
        }

        func start() {
            DispatchQueue.global(qos: .utility).async {
                self.run()
            }
        }

        func stop() {
            self.lock.lock()
            self.stopRequested = true
            self.lock.unlock()
        }

        private func isStopping() -> Bool {
            self.lock.lock()
            defer { self.lock.unlock() }
            return self.stopRequested
        }

        private func run() {
            guard var tunnel = try? self.makeTunnel(),
                  let adapter = tunnel.adapter,
                  let handshake = tunnel.handshake else {
                return
            }
            defer { tunnel.free() }

            var hb: OpaquePointer?
            if let err = heartbeat_connect_rsd(adapter, handshake, &hb) {
                idevice_error_free(err)
                return
            }
            guard let hb else { return }
            defer { heartbeat_client_free(hb) }

            var interval: UInt64 = 15
            while !self.isStopping() {
                var next: UInt64 = 0
                if let err = heartbeat_get_marco(hb, interval, &next) {
                    idevice_error_free(err)
                    break
                }
                if self.isStopping() { break }
                interval = max(next &+ 5, 15)
                if let err = heartbeat_send_polo(hb) {
                    idevice_error_free(err)
                    break
                }
            }
        }
    }

    /// Persistent `com.apple.mobile.heartbeat` session for iOS <= 16 Lockdown/DDI/debugserver operations.
    /// Synchronously exchanges the initial `Marco`/`Polo` before returning so Wi-Fi/VPN lockdownd does not
    /// tear down services mid-attach, then moves the heartbeat loop onto a dedicated background worker
    /// which owns `heartbeat_client_free`.
    private final class LockdownHeartbeatSession: @unchecked Sendable {
        private let lock = NSLock()
        private var stopRequested = false
        private var lockdown: OpaquePointer?

        private init(lockdown: OpaquePointer) {
            self.lockdown = lockdown
        }

        deinit {
            if let lockdown = self.lockdown {
                lockdownd_client_free(lockdown)
                self.lockdown = nil
            }
        }

        static func start(host: String, pairingBytes: Data) throws -> LockdownHeartbeatSession? {
            let lockdown = try OnDeviceJITAttacher.openLockdownClient(
                host: host,
                port: EndpointDiscoveryPlanner.lockdownPort,
                pairingBytes: pairingBytes,
                label: "AltStore-Heartbeat-Lockdown"
            )
            var ownsLockdown = true
            defer {
                if ownsLockdown {
                    lockdownd_client_free(lockdown)
                }
            }

            var hbPort: UInt16 = 0
            var hbSSL = false
            if let err = "com.apple.mobile.heartbeat".withCString({ lockdownd_start_service(lockdown, $0, &hbPort, &hbSSL) }) {
                let code = err.pointee.code
                let msg = JITPairingStore.consumeFFIErrorMessage(err, fallback: "StartService com.apple.mobile.heartbeat failed")
                if code == 21 { // ServiceNotFound
                    return nil
                }
                throw NSError(domain: "io.altstore.JIT", code: -35, userInfo: [
                    NSLocalizedDescriptionKey: OnDeviceJITAttacher.enrichLockdownFailureMessage(msg, lockdown: lockdown)
                ])
            }
            guard hbPort > 0 else { return nil }

            let hbSocket = try OnDeviceJITAttacher.connectIdeviceTCPSocket(
                host: host,
                port: hbPort,
                label: "AltStore-Heartbeat"
            )

            if hbSSL {
                var pf: OpaquePointer?
                let pfErr = pairingBytes.withUnsafeBytes { raw -> UnsafeMutablePointer<IdeviceFfiError>? in
                    guard let ptr = raw.bindMemory(to: UInt8.self).baseAddress else { return nil }
                    return idevice_pairing_file_from_bytes(ptr, UInt(pairingBytes.count), &pf)
                }
                if let pfErr {
                    idevice_free(hbSocket)
                    let msg = JITPairingStore.consumeFFIErrorMessage(pfErr, fallback: "Invalid Lockdown pairing file")
                    throw NSError(domain: "io.altstore.JIT", code: -35, userInfo: [NSLocalizedDescriptionKey: msg])
                }
                guard let pf else {
                    idevice_free(hbSocket)
                    throw NSError(domain: "io.altstore.JIT", code: -35, userInfo: [
                        NSLocalizedDescriptionKey: "Lockdown pairing file handle was nil."
                    ])
                }
                defer { idevice_pairing_file_free(pf) }

                if let tlsErr = idevice_start_session(hbSocket, pf, false) {
                    idevice_free(hbSocket)
                    let msg = JITPairingStore.consumeFFIErrorMessage(tlsErr, fallback: "Heartbeat TLS handshake failed")
                    throw NSError(domain: "io.altstore.JIT", code: -35, userInfo: [NSLocalizedDescriptionKey: msg])
                }
            }

            var hb: OpaquePointer?
            if let err = heartbeat_new(hbSocket, &hb) {
                // `heartbeat_new` consumes `hbSocket` on valid args
                let msg = JITPairingStore.consumeFFIErrorMessage(err, fallback: "Failed to create heartbeat client")
                throw NSError(domain: "io.altstore.JIT", code: -35, userInfo: [NSLocalizedDescriptionKey: msg])
            }
            guard let hb else {
                throw NSError(domain: "io.altstore.JIT", code: -35, userInfo: [
                    NSLocalizedDescriptionKey: "Heartbeat client handle was nil."
                ])
            }

            var initialNext: UInt64 = 0
            if let err = heartbeat_get_marco(hb, 15, &initialNext) {
                heartbeat_client_free(hb)
                let msg = JITPairingStore.consumeFFIErrorMessage(err, fallback: "Initial heartbeat Marco timed out")
                throw NSError(domain: "io.altstore.JIT", code: -35, userInfo: [NSLocalizedDescriptionKey: msg])
            }
            if let err = heartbeat_send_polo(hb) {
                heartbeat_client_free(hb)
                let msg = JITPairingStore.consumeFFIErrorMessage(err, fallback: "Initial heartbeat Polo failed")
                throw NSError(domain: "io.altstore.JIT", code: -35, userInfo: [NSLocalizedDescriptionKey: msg])
            }

            // Retain the originating `lockdown` handle inside the session so lockdownd does not
            // tear down services started while heartbeat is running.
            ownsLockdown = false
            let session = LockdownHeartbeatSession(lockdown: lockdown)
            let box = SendableOpaqueBox(hb)
            DispatchQueue.global(qos: .utility).async {
                defer { heartbeat_client_free(box.pointer) }
                var nextInterval = initialNext
                while !session.isStopping() {
                    let waitTimeout = max(nextInterval &+ 5, 15)
                    var nextVal: UInt64 = 0
                    if let err = heartbeat_get_marco(box.pointer, waitTimeout, &nextVal) {
                        idevice_error_free(err)
                        break
                    }
                    if session.isStopping() { break }
                    nextInterval = nextVal
                    if let err = heartbeat_send_polo(box.pointer) {
                        idevice_error_free(err)
                        break
                    }
                }
            }
            return session
        }

        func stop() {
            self.lock.lock()
            self.stopRequested = true
            let clientToFree = self.lockdown
            self.lockdown = nil
            self.lock.unlock()

            if let clientToFree {
                lockdownd_client_free(clientToFree)
            }
        }

        private func isStopping() -> Bool {
            self.lock.lock()
            defer { self.lock.unlock() }
            return self.stopRequested
        }
    }

    private static var loggerInitialized = false
    private static let loggerLock = NSLock()

    private static func initializeIdeviceLoggerOnce() {
        self.loggerLock.lock()
        defer { self.loggerLock.unlock() }
        guard !self.loggerInitialized else { return }
        _ = idevice_init_logger(Disabled, Disabled, nil)
        self.loggerInitialized = true
    }

    private static func createRPPairingTunnel(addressData: Data, pairing: OpaquePointer) throws -> TunnelHandles {
        var storage = sockaddr_storage()
        guard addressData.count <= MemoryLayout<sockaddr_storage>.size else {
            throw NSError(domain: "io.altstore.JIT", code: -18, userInfo: [
                NSLocalizedDescriptionKey: "Invalid RemotePairing socket address length."
            ])
        }
        withUnsafeMutableBytes(of: &storage) { _ = addressData.copyBytes(to: $0) }

        var tunnel = TunnelHandles()
        let ffiErr = "AltStore".withCString { hostPtr in
            withUnsafePointer(to: &storage) { storagePtr in
                storagePtr.withMemoryRebound(to: idevice_sockaddr.self, capacity: 1) { saPtr in
                    tunnel_create_rppairing(
                        saPtr,
                        idevice_socklen_t(addressData.count),
                        hostPtr,
                        pairing,
                        nil,
                        nil,
                        &tunnel.adapter,
                        &tunnel.handshake
                    )
                }
            }
        }
        if let ffiErr {
            tunnel.free()
            let msg = JITPairingStore.consumeFFIErrorMessage(ffiErr, fallback: "Failed to create RPPairing tunnel")
            throw NSError(domain: "io.altstore.JIT", code: -33, userInfo: [NSLocalizedDescriptionKey: msg])
        }
        guard tunnel.adapter != nil, tunnel.handshake != nil else {
            tunnel.free()
            throw NSError(domain: "io.altstore.JIT", code: -33, userInfo: [
                NSLocalizedDescriptionKey: "RPPairing tunnel handles were nil."
            ])
        }
        return tunnel
    }

    private static func connectIdeviceTCPSocket(host: String, port: UInt16, label: String) throws -> OpaquePointer {
        guard let addrData = JITEndpointDiscovery.sockaddrData(host: host, port: port),
              addrData.count <= MemoryLayout<sockaddr_storage>.size else {
            throw NSError(domain: "io.altstore.JIT", code: -34, userInfo: [
                NSLocalizedDescriptionKey: "Invalid IP address for \(label): \(host)"
            ])
        }

        var storage = sockaddr_storage()
        withUnsafeMutableBytes(of: &storage) { _ = addrData.copyBytes(to: $0) }

        var sock: OpaquePointer?
        let sockErr = withUnsafePointer(to: &storage) { storagePtr in
            storagePtr.withMemoryRebound(to: idevice_sockaddr.self, capacity: 1) { saPtr in
                label.withCString { labelPtr in
                    idevice_new_tcp_socket(saPtr, idevice_socklen_t(addrData.count), labelPtr, &sock)
                }
            }
        }
        if let sockErr {
            let msg = JITPairingStore.consumeFFIErrorMessage(sockErr, fallback: "Failed to connect TCP socket to \(host):\(port)")
            throw NSError(domain: "io.altstore.JIT", code: -34, userInfo: [NSLocalizedDescriptionKey: msg])
        }
        guard let sock else {
            throw NSError(domain: "io.altstore.JIT", code: -34, userInfo: [
                NSLocalizedDescriptionKey: "TCP socket handle for \(host):\(port) was nil."
            ])
        }
        return sock
    }

    private static func openLockdownClient(host: String,
                                         port: UInt16,
                                         pairingBytes: Data,
                                         label: String) throws -> OpaquePointer {
        var pf: OpaquePointer?
        let pfErr = pairingBytes.withUnsafeBytes { raw -> UnsafeMutablePointer<IdeviceFfiError>? in
            guard let ptr = raw.bindMemory(to: UInt8.self).baseAddress else { return nil }
            return idevice_pairing_file_from_bytes(ptr, UInt(pairingBytes.count), &pf)
        }
        if let pfErr {
            let msg = JITPairingStore.consumeFFIErrorMessage(pfErr, fallback: "Invalid Lockdown pairing file")
            throw NSError(domain: "io.altstore.JIT", code: -35, userInfo: [NSLocalizedDescriptionKey: msg])
        }
        guard let pf else {
            throw NSError(domain: "io.altstore.JIT", code: -35, userInfo: [
                NSLocalizedDescriptionKey: "Lockdown pairing file handle was nil."
            ])
        }
        defer { idevice_pairing_file_free(pf) }

        let sock = try Self.connectIdeviceTCPSocket(host: host, port: port, label: label)
        var lockdown: OpaquePointer?
        if let err = lockdownd_new(sock, &lockdown) {
            // `lockdownd_new` consumes `sock`
            let msg = JITPairingStore.consumeFFIErrorMessage(err, fallback: "Failed to create lockdownd client")
            throw NSError(domain: "io.altstore.JIT", code: -35, userInfo: [NSLocalizedDescriptionKey: msg])
        }
        guard let lockdown else {
            throw NSError(domain: "io.altstore.JIT", code: -35, userInfo: [
                NSLocalizedDescriptionKey: "lockdownd handle was nil."
            ])
        }

        if let sessErr = lockdownd_start_session(lockdown, pf) {
            let rawMsg = JITPairingStore.consumeFFIErrorMessage(sessErr, fallback: "Lockdown StartSession failed")
            let detailed = Self.enrichLockdownFailureMessage(rawMsg, lockdown: lockdown)
            lockdownd_client_free(lockdown)
            throw NSError(domain: "io.altstore.JIT", code: -35, userInfo: [NSLocalizedDescriptionKey: detailed])
        }

        return lockdown
    }

    private static func enrichLockdownFailureMessage(_ message: String, lockdown: OpaquePointer) -> String {
        let lower = message.lowercased()
        let looksLikeResetOrHostMismatch = lower.contains("brokenpipe")
            || lower.contains("broken pipe")
            || lower.contains("connectionreset")
            || lower.contains("connection reset")
            || lower.contains("invalidhostid")
            || lower.contains("invalid host")

        if looksLikeResetOrHostMismatch {
            var wifiVal: plist_t?
            if let err = lockdownd_get_value(lockdown, "EnableWifiConnections", "com.apple.mobile.wireless_lockdown", &wifiVal) {
                idevice_error_free(err)
            } else if let wifiVal {
                defer { plist_free(wifiVal) }
                var enabled: UInt8 = 1
                plist_get_bool_val(wifiVal, &enabled)
                if enabled == 0 {
                    return "\(message) — Wi-Fi Sync (EnableWifiConnections) is OFF on this device. Connect to a computer over USB, enable 'Show this iPhone when on Wi-Fi' in Finder / Apple Devices, and import the updated .mobiledevicepairing file."
                }
            }
            return "\(message) — ensure the imported .mobiledevicepairing matches this device, Wi-Fi Sync is enabled in Finder / Apple Devices, and the device is unlocked."
        }
        return message
    }

    private static func makeTCPProvider(host: String, pairingBytes: Data, label: String) throws -> OpaquePointer {
        var pairingHandle: OpaquePointer?
        let pfErr = pairingBytes.withUnsafeBytes { raw -> UnsafeMutablePointer<IdeviceFfiError>? in
            guard let ptr = raw.bindMemory(to: UInt8.self).baseAddress else { return nil }
            return idevice_pairing_file_from_bytes(ptr, UInt(pairingBytes.count), &pairingHandle)
        }
        if let pfErr {
            let msg = JITPairingStore.consumeFFIErrorMessage(pfErr, fallback: "Invalid Lockdown pairing file")
            throw NSError(domain: "io.altstore.JIT", code: -34, userInfo: [NSLocalizedDescriptionKey: msg])
        }
        guard let pairingHandle else {
            throw NSError(domain: "io.altstore.JIT", code: -34, userInfo: [
                NSLocalizedDescriptionKey: "Lockdown pairing file handle was nil."
            ])
        }

        guard let addrData = JITEndpointDiscovery.sockaddrData(host: host, port: EndpointDiscoveryPlanner.lockdownPort),
              addrData.count <= MemoryLayout<sockaddr_storage>.size else {
            idevice_pairing_file_free(pairingHandle)
            throw NSError(domain: "io.altstore.JIT", code: -34, userInfo: [
                NSLocalizedDescriptionKey: "Invalid host IP address: \(host)"
            ])
        }
        var storage = sockaddr_storage()
        withUnsafeMutableBytes(of: &storage) { _ = addrData.copyBytes(to: $0) }

        var provider: OpaquePointer?
        let provErr = withUnsafePointer(to: &storage) { ptr in
            ptr.withMemoryRebound(to: idevice_sockaddr.self, capacity: 1) { saPtr in
                label.withCString { labelPtr in
                    // Consumes `pairingHandle` once C strings/addrs succeed
                    idevice_tcp_provider_new(saPtr, pairingHandle, labelPtr, &provider)
                }
            }
        }
        if let provErr {
            let msg = JITPairingStore.consumeFFIErrorMessage(provErr, fallback: "Failed to create TCP provider")
            throw NSError(domain: "io.altstore.JIT", code: -34, userInfo: [NSLocalizedDescriptionKey: msg])
        }
        guard let provider else {
            throw NSError(domain: "io.altstore.JIT", code: -34, userInfo: [
                NSLocalizedDescriptionKey: "TCP provider handle was nil."
            ])
        }
        return provider
    }

    private static func checkDeveloperModeDisabledOverLockdown(host: String, pairingBytes: Data) -> Bool? {
        guard let lockdown = try? Self.openLockdownClient(host: host,
                                                           port: EndpointDiscoveryPlanner.lockdownPort,
                                                           pairingBytes: pairingBytes,
                                                           label: "AltStore-AMFI") else {
            return nil
        }
        defer { lockdownd_client_free(lockdown) }
        return Self.checkDeveloperModeDisabled(using: lockdown, host: host, pairingBytes: pairingBytes)
    }

    private static func checkDeveloperModeDisabled(using lockdown: OpaquePointer,
                                                   host: String,
                                                   pairingBytes: Data) -> Bool? {
        var val: plist_t?
        if let valErr = lockdownd_get_value(lockdown, "DeveloperModeStatus", "com.apple.security.mac.amfi", &val) {
            idevice_error_free(valErr)
            return nil
        }
        guard let val else { return nil }
        defer { plist_free(val) }

        var enabled: UInt8 = 1
        plist_get_bool_val(val, &enabled)
        if enabled == 0 {
            Self.revealDeveloperModeOverProvider(host: host, pairingBytes: pairingBytes)
            return true
        }
        return false
    }

    private static func revealDeveloperModeOverProvider(host: String, pairingBytes: Data) {
        guard let provider = try? Self.makeTCPProvider(host: host, pairingBytes: pairingBytes, label: "AltStore-AMFI-UI") else {
            return
        }
        defer { idevice_provider_free(provider) }
        var amfi: OpaquePointer?
        if let err = amfi_connect(provider, &amfi) {
            idevice_error_free(err)
            return
        }
        guard let amfi else { return }
        defer { amfi_client_free(amfi) }
        if let err = amfi_reveal_developer_mode_option_in_ui(amfi) {
            idevice_error_free(err)
        }
    }

    private static func checkDeveloperModeDisabledOverRSD(adapter: OpaquePointer, handshake: OpaquePointer) -> Bool? {
        var lockdown: OpaquePointer?
        if let err = lockdownd_connect_rsd(adapter, handshake, &lockdown) {
            idevice_error_free(err)
            return nil
        }
        guard let lockdown else { return nil }
        defer { lockdownd_client_free(lockdown) }

        var val: plist_t?
        if let valErr = lockdownd_get_value(lockdown, "DeveloperModeStatus", "com.apple.security.mac.amfi", &val) {
            idevice_error_free(valErr)
            return nil
        }
        guard let val else { return nil }
        defer { plist_free(val) }

        var enabled: UInt8 = 1
        plist_get_bool_val(val, &enabled)
        if enabled == 0 {
            var amfi: OpaquePointer?
            if let err = amfi_connect_rsd(adapter, handshake, &amfi) {
                idevice_error_free(err)
            } else if let amfi {
                defer { amfi_client_free(amfi) }
                if let revErr = amfi_reveal_developer_mode_option_in_ui(amfi) {
                    idevice_error_free(revErr)
                }
            }
            return true
        }
        return false
    }

    private static func startLockdownDebugServerService(using lockdown: OpaquePointer) throws -> (port: UInt16, ssl: Bool, serviceName: String) {
        var lastError: Error?
        for service in ["com.apple.debugserver.DVTSecureSocketProxy", "com.apple.debugserver"] {
            var port: UInt16 = 0
            var ssl = false
            let err = service.withCString { servicePtr in
                lockdownd_start_service(lockdown, servicePtr, &port, &ssl)
            }
            if let err {
                let msg = JITPairingStore.consumeFFIErrorMessage(err, fallback: "StartService \(service) failed")
                lastError = NSError(domain: "io.altstore.JIT", code: -36, userInfo: [NSLocalizedDescriptionKey: msg])
                continue
            }
            if port > 0 {
                return (port: port, ssl: ssl, serviceName: service)
            }
        }

        throw lastError ?? NSError(domain: "io.altstore.JIT", code: -36, userInfo: [
            NSLocalizedDescriptionKey: "Could not start com.apple.debugserver via lockdownd."
        ])
    }

    private final class LockdownDebugSession {
        private static let transportRetryKey = "ALTLockdownDebugTransportRetryable"

        private var fd: Int32 = -1
        private var sslCtx: OpaquePointer?
        private var ssl: OpaquePointer?
        private let noAckMode = false
        private var receivedAnyPacket = false
        private var rxBuffer = Data()

        init(host: String,
             port: UInt16,
             tls: Bool,
             pairingBytes: Data,
             useRootIdentity: Bool = false,
             maxTLS12: Bool = false) throws {
            guard let addrData = JITEndpointDiscovery.sockaddrData(host: host, port: port),
                  addrData.count <= MemoryLayout<sockaddr_storage>.size else {
                throw NSError(domain: "io.altstore.JIT", code: -37, userInfo: [
                    NSLocalizedDescriptionKey: "Invalid debugserver host IP address: \(host)"
                ])
            }
            var storage = sockaddr_storage()
            withUnsafeMutableBytes(of: &storage) { _ = addrData.copyBytes(to: $0) }

            let sock = Darwin.socket(Int32(storage.ss_family), SOCK_STREAM, 0)
            guard sock >= 0 else {
                throw NSError(domain: "io.altstore.JIT", code: -37, userInfo: [
                    NSLocalizedDescriptionKey: "Failed to create debugserver TCP socket: \(String(cString: strerror(errno)))"
                ])
            }
            self.fd = sock

            var noSigPipe: Int32 = 1
            _ = Darwin.setsockopt(sock, SOL_SOCKET, SO_NOSIGPIPE, &noSigPipe, socklen_t(MemoryLayout<Int32>.size))
            var noDelay: Int32 = 1
            _ = Darwin.setsockopt(sock, IPPROTO_TCP, TCP_NODELAY, &noDelay, socklen_t(MemoryLayout<Int32>.size))
            var timeout = timeval(tv_sec: 30, tv_usec: 0)
            _ = Darwin.setsockopt(sock, SOL_SOCKET, SO_RCVTIMEO, &timeout, socklen_t(MemoryLayout<timeval>.size))
            _ = Darwin.setsockopt(sock, SOL_SOCKET, SO_SNDTIMEO, &timeout, socklen_t(MemoryLayout<timeval>.size))

            let connectRc = withUnsafePointer(to: &storage) { ptr in
                ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { saPtr in
                    Darwin.connect(sock, saPtr, socklen_t(addrData.count))
                }
            }
            guard connectRc == 0 else {
                let errText = String(cString: strerror(errno))
                self.close()
                throw NSError(domain: "io.altstore.JIT", code: -37, userInfo: [
                    NSLocalizedDescriptionKey: "TCP connect to debugserver (\(host):\(port)) failed: \(errText)"
                ])
            }

            if tls {
                do {
                    try self.upgradeToTLS(pairingBytes: pairingBytes,
                                          useRootIdentity: useRootIdentity,
                                          maxTLS12: maxTLS12)
                } catch {
                    self.close()
                    throw error
                }
            }
        }

        deinit {
            self.close()
        }

        static func shouldRetryWithRootTLS12Fallback(_ error: NSError) -> Bool {
            error.domain == "io.altstore.JIT"
                && (error.userInfo[Self.transportRetryKey] as? Bool) == true
        }

        func close() {
            if let ssl = self.ssl {
                _ = SSL_shutdown(ssl)
                SSL_free(ssl)
                self.ssl = nil
            }
            if let ctx = self.sslCtx {
                SSL_CTX_free(ctx)
                self.sslCtx = nil
            }
            if self.fd >= 0 {
                _ = Darwin.close(self.fd)
                self.fd = -1
            }
        }

        private func upgradeToTLS(pairingBytes: Data,
                                  useRootIdentity: Bool,
                                  maxTLS12: Bool) throws {
            guard let material = PairingFileClassifier.extractLockdownIdentityMaterial(from: pairingBytes) else {
                throw NSError(domain: "io.altstore.JIT", code: -37, userInfo: [
                    NSLocalizedDescriptionKey: "Lockdown pairing file lacks HostCertificate / HostPrivateKey for debugserver TLS."
                ])
            }
            guard let method = TLS_client_method(),
                  let ctx = SSL_CTX_new(method) else {
                throw NSError(domain: "io.altstore.JIT", code: -37, userInfo: [
                    NSLocalizedDescriptionKey: "OpenSSL SSL_CTX_new failed."
                ])
            }
            self.sslCtx = ctx
            // Match libimobiledevice / idevice / pymobiledevice3: allow legacy RSA/SHA-1 lockdown certs
            // across TLS 1.0–1.2+ without server hostname verification or RI renegotiation rejections.
            SSL_CTX_set_security_level(ctx, 0)
            _ = SSL_CTX_ctrl(ctx, Int32(SSL_CTRL_SET_MIN_PROTO_VERSION), Int(TLS1_VERSION), nil)
            if maxTLS12 {
                _ = SSL_CTX_ctrl(ctx, Int32(SSL_CTRL_SET_MAX_PROTO_VERSION), Int(TLS1_2_VERSION), nil)
            }
            _ = SSL_CTX_set_options(ctx, UInt(SSL_OP_LEGACY_SERVER_CONNECT))
            _ = SSL_CTX_set_cipher_list(ctx, "ALL:!aNULL:!eNULL:@SECLEVEL=0")
            SSL_CTX_set_verify(ctx, 0, nil) // SSL_VERIFY_NONE: device presents self-signed lockdown cert

            let usingRootCertKey = useRootIdentity
                && material.rootCertificatePEM != nil
                && material.rootPrivateKeyPEM != nil

            if let rootPEM = material.rootCertificatePEM {
                if let rootCert = Self.parseX509PEM(rootPEM) {
                    if let store = SSL_CTX_get_cert_store(ctx) {
                        _ = X509_STORE_add_cert(store, rootCert)
                    }
                    X509_free(rootCert)
                }
                if !usingRootCertKey, let chainCert = Self.parseX509PEM(rootPEM) {
                    if SSL_CTX_ctrl(ctx, Int32(SSL_CTRL_EXTRA_CHAIN_CERT), 0, UnsafeMutableRawPointer(chainCert)) != 1 {
                        X509_free(chainCert)
                    }
                }
            }

            let selectedCertPEM: Data
            let selectedKeyPEM: Data
            if usingRootCertKey,
               let rootCertPEM = material.rootCertificatePEM,
               let rootKeyPEM = material.rootPrivateKeyPEM {
                selectedCertPEM = rootCertPEM
                selectedKeyPEM = rootKeyPEM
            } else {
                selectedCertPEM = material.hostCertificatePEM
                selectedKeyPEM = material.hostPrivateKeyPEM
            }

            guard let cert = Self.parseX509PEM(selectedCertPEM) else {
                throw NSError(domain: "io.altstore.JIT", code: -37, userInfo: [
                    NSLocalizedDescriptionKey: "Failed to parse client certificate PEM for debugserver TLS."
                ])
            }
            defer { X509_free(cert) }
            guard SSL_CTX_use_certificate(ctx, cert) == 1 else {
                let errInfo = Self.lastOpenSSLError("SSL_CTX_use_certificate", ssl: nil, returnCode: 0, capturedErrno: errno)
                throw NSError(domain: "io.altstore.JIT", code: -37, userInfo: [
                    NSLocalizedDescriptionKey: errInfo.message
                ])
            }

            guard let pkey = Self.parsePrivateKeyPEM(selectedKeyPEM) else {
                throw NSError(domain: "io.altstore.JIT", code: -37, userInfo: [
                    NSLocalizedDescriptionKey: "Failed to parse client private key PEM for debugserver TLS."
                ])
            }
            defer { EVP_PKEY_free(pkey) }
            guard SSL_CTX_use_PrivateKey(ctx, pkey) == 1 else {
                let errInfo = Self.lastOpenSSLError("SSL_CTX_use_PrivateKey", ssl: nil, returnCode: 0, capturedErrno: errno)
                throw NSError(domain: "io.altstore.JIT", code: -37, userInfo: [
                    NSLocalizedDescriptionKey: errInfo.message
                ])
            }

            guard let ssl = SSL_new(ctx) else {
                let errInfo = Self.lastOpenSSLError("SSL_new", ssl: nil, returnCode: 0, capturedErrno: errno)
                throw NSError(domain: "io.altstore.JIT", code: -37, userInfo: [
                    NSLocalizedDescriptionKey: errInfo.message
                ])
            }
            self.ssl = ssl

            "Device".withCString { hostPtr in
                _ = SSL_ctrl(ssl,
                             Int32(SSL_CTRL_SET_TLSEXT_HOSTNAME),
                             Int(TLSEXT_NAMETYPE_host_name),
                             UnsafeMutableRawPointer(mutating: hostPtr))
            }

            let setFdRc = SSL_set_fd(ssl, self.fd)
            guard setFdRc == 1 else {
                let errInfo = Self.lastOpenSSLError("SSL_set_fd", ssl: ssl, returnCode: setFdRc, capturedErrno: errno)
                throw NSError(domain: "io.altstore.JIT", code: -37, userInfo: [
                    NSLocalizedDescriptionKey: errInfo.message,
                    Self.transportRetryKey: true
                ])
            }

            let connectRc = SSL_connect(ssl)
            guard connectRc == 1 else {
                let savedErrno = errno
                let errInfo = Self.lastOpenSSLError("debugserver TLS handshake", ssl: ssl, returnCode: connectRc, capturedErrno: savedErrno)
                throw NSError(domain: "io.altstore.JIT", code: -37, userInfo: [
                    NSLocalizedDescriptionKey: errInfo.message,
                    Self.transportRetryKey: !errInfo.isTimeout
                ])
            }
        }

        private static func parseX509PEM(_ pemData: Data) -> OpaquePointer? {
            let bio = pemData.withUnsafeBytes { raw in
                BIO_new_mem_buf(raw.baseAddress, Int32(raw.count))
            }
            defer { if let bio { _ = BIO_free(bio) } }
            guard let bio else { return nil }
            return PEM_read_bio_X509(bio, nil, nil, nil)
        }

        private static func parsePrivateKeyPEM(_ pemData: Data) -> OpaquePointer? {
            let bio = pemData.withUnsafeBytes { raw in
                BIO_new_mem_buf(raw.baseAddress, Int32(raw.count))
            }
            defer { if let bio { _ = BIO_free(bio) } }
            guard let bio else { return nil }
            return PEM_read_bio_PrivateKey(bio, nil, nil, nil)
        }

        func sendCommand(_ command: String) throws -> String {
            let packet = DebugserverRSP.checksummedPacket(command)
            for _ in 0..<4 {
                try self.writeRaw(packet)
                var retransmit = false
                while !retransmit {
                    if let event = DebugserverRSP.extractNextPacket(from: &self.rxBuffer) {
                        switch event {
                        case .packet(let payload):
                            self.receivedAnyPacket = true
                            if !self.noAckMode {
                                try? self.writeRaw(Data("+".utf8))
                            }
                            return payload
                        case .retransmitRequested:
                            retransmit = true
                        case .checksumMismatch:
                            if !self.noAckMode {
                                try? self.writeRaw(Data("-".utf8))
                            }
                        }
                    } else {
                        let chunk = try self.readChunk()
                        self.rxBuffer.append(chunk)
                    }
                }
            }
            throw NSError(domain: "io.altstore.JIT", code: -39, userInfo: [
                NSLocalizedDescriptionKey: "debugserver requested retransmit repeatedly for '\(command)'."
            ])
        }

        private func writeRaw(_ data: Data) throws {
            guard !data.isEmpty else { return }
            try data.withUnsafeBytes { raw in
                guard let base = raw.baseAddress else { return }
                var offset = 0
                while offset < data.count {
                    let written: Int32
                    if let ssl = self.ssl {
                        written = SSL_write(ssl, base.advanced(by: offset), Int32(data.count - offset))
                    } else {
                        written = Int32(Darwin.send(self.fd, base.advanced(by: offset), data.count - offset, 0))
                    }
                    let savedErrno = errno
                    if written <= 0 {
                        let canRetry = !self.receivedAnyPacket
                        if let ssl = self.ssl {
                            let errInfo = Self.lastOpenSSLError("SSL_write", ssl: ssl, returnCode: written, capturedErrno: savedErrno)
                            throw NSError(domain: "io.altstore.JIT", code: -39, userInfo: [
                                NSLocalizedDescriptionKey: "debugserver write failed: \(errInfo.message)",
                                Self.transportRetryKey: canRetry && !errInfo.isTimeout
                            ])
                        }
                        let isTimeout = (savedErrno == EAGAIN || savedErrno == EWOULDBLOCK)
                        throw NSError(domain: "io.altstore.JIT", code: -39, userInfo: [
                            NSLocalizedDescriptionKey: "debugserver write failed: errno=\(savedErrno) (\(String(cString: strerror(savedErrno))))",
                            Self.transportRetryKey: canRetry && !isTimeout
                        ])
                    }
                    offset += Int(written)
                }
            }
        }

        private func readChunk() throws -> Data {
            var buf = [UInt8](repeating: 0, count: 4096)
            let count: Int32
            if let ssl = self.ssl {
                count = SSL_read(ssl, &buf, Int32(buf.count))
            } else {
                count = Int32(Darwin.recv(self.fd, &buf, buf.count, 0))
            }
            let savedErrno = errno
            guard count > 0 else {
                let canRetry = !self.receivedAnyPacket
                if let ssl = self.ssl {
                    let errInfo = Self.lastOpenSSLError("SSL_read", ssl: ssl, returnCode: count, capturedErrno: savedErrno)
                    throw NSError(domain: "io.altstore.JIT", code: -39, userInfo: [
                        NSLocalizedDescriptionKey: "debugserver read failed: \(errInfo.message)",
                        Self.transportRetryKey: canRetry && !errInfo.isTimeout
                    ])
                }
                let isTimeout = (savedErrno == EAGAIN || savedErrno == EWOULDBLOCK)
                let reason = count == 0
                    ? "EOF (peer closed socket)"
                    : "errno=\(savedErrno) (\(String(cString: strerror(savedErrno))))"
                throw NSError(domain: "io.altstore.JIT", code: -39, userInfo: [
                    NSLocalizedDescriptionKey: "debugserver read failed: \(reason)",
                    Self.transportRetryKey: canRetry && !isTimeout
                ])
            }
            return Data(buf.prefix(Int(count)))
        }

        private static func lastOpenSSLError(_ prefix: String,
                                             ssl: OpaquePointer?,
                                             returnCode: Int32,
                                             capturedErrno: Int32) -> (message: String, isTimeout: Bool) {
            let sslErr = ssl.map { SSL_get_error($0, returnCode) }
            var tlsVersion: String?
            var cipherName: String?
            if let ssl {
                if let verPtr = SSL_get_version(ssl) {
                    tlsVersion = String(cString: verPtr)
                }
                if let cipher = SSL_get_current_cipher(ssl),
                   let namePtr = SSL_CIPHER_get_name(cipher) {
                    cipherName = String(cString: namePtr)
                }
            }

            var opensslErrors: [String] = []
            while true {
                let code = ERR_get_error()
                if code == 0 { break }
                var buf = [CChar](repeating: 0, count: 256)
                ERR_error_string_n(code, &buf, buf.count)
                opensslErrors.append(String(cString: buf))
            }

            let isTimeout = (capturedErrno == EAGAIN || capturedErrno == EWOULDBLOCK || capturedErrno == ETIMEDOUT)
                && (sslErr == SSL_ERROR_SYSCALL || sslErr == SSL_ERROR_WANT_READ || sslErr == SSL_ERROR_WANT_WRITE)

            var parts: [String] = []
            if let sslErr {
                parts.append("ssl_err=\(sslErr)")
            }
            if capturedErrno != 0 {
                parts.append("errno=\(capturedErrno) (\(String(cString: strerror(capturedErrno))))")
            }
            if let tlsVersion {
                parts.append("tls=\(tlsVersion)")
            }
            if let cipherName {
                parts.append("cipher=\(cipherName)")
            }
            if !opensslErrors.isEmpty {
                parts.append(opensslErrors.joined(separator: "; "))
            }

            let detail = parts.isEmpty ? "unknown OpenSSL failure" : parts.joined(separator: ", ")
            return ("\(prefix) failed (\(detail)).", isTimeout)
        }
    }

    private static func connectLockdownDebugSession(host: String,
                                                    port: UInt16,
                                                    useSSL: Bool,
                                                    serviceName: String,
                                                    pairingBytes: Data,
                                                    useRootIdentity: Bool = false,
                                                    maxTLS12: Bool = false) throws -> LockdownDebugSession {
        // DVTSecureSocketProxy expects TLS on iOS 14–16 even if EnableServiceSSL was omitted.
        let initialTLS = useSSL || serviceName == "com.apple.debugserver.DVTSecureSocketProxy"
        do {
            return try LockdownDebugSession(host: host,
                                            port: port,
                                            tls: initialTLS,
                                            pairingBytes: pairingBytes,
                                            useRootIdentity: useRootIdentity,
                                            maxTLS12: maxTLS12)
        } catch {
            if !useSSL && initialTLS {
                return try LockdownDebugSession(host: host,
                                                port: port,
                                                tls: false,
                                                pairingBytes: pairingBytes,
                                                useRootIdentity: useRootIdentity,
                                                maxTLS12: maxTLS12)
            }
            throw error
        }
    }

    private static func connectRSDDebugProxy(adapter: OpaquePointer, handshake: OpaquePointer) throws -> OpaquePointer {
        var debugProxy: OpaquePointer?
        if let err = debug_proxy_connect_rsd(adapter, handshake, &debugProxy) {
            let msg = JITPairingStore.consumeFFIErrorMessage(err, fallback: "Failed to connect DebugProxy over RSD")
            throw NSError(domain: "io.altstore.JIT", code: -38, userInfo: [NSLocalizedDescriptionKey: msg])
        }
        guard let debugProxy else {
            throw NSError(domain: "io.altstore.JIT", code: -38, userInfo: [
                NSLocalizedDescriptionKey: "DebugProxy handle was nil."
            ])
        }
        return debugProxy
    }

    private static func enableNoAckMode(debugProxy: OpaquePointer) throws {
        if let err = debug_proxy_send_ack(debugProxy) { idevice_error_free(err) }
        if let err = debug_proxy_send_ack(debugProxy) { idevice_error_free(err) }
        let reply = (try? Self.sendDebugCommand("QStartNoAckMode", debugProxy: debugProxy)) ?? ""
        if reply == "OK" {
            debug_proxy_set_ack_mode(debugProxy, 0)
        }
    }

    private static func sendDebugCommand(_ command: String, debugProxy: OpaquePointer) throws -> String? {
        guard let cmdHandle = debugserver_command_new(command, nil, 0) else {
            throw NSError(domain: "io.altstore.JIT", code: -39, userInfo: [
                NSLocalizedDescriptionKey: "Failed to allocate debugserver command: \(command)"
            ])
        }
        defer { debugserver_command_free(cmdHandle) }

        var response: UnsafeMutablePointer<CChar>?
        let err = debug_proxy_send_command(debugProxy, cmdHandle, &response)
        if let err {
            if let response { idevice_string_free(response) }
            let msg = JITPairingStore.consumeFFIErrorMessage(err, fallback: "Debug command '\(command)' failed")
            throw NSError(domain: "io.altstore.JIT", code: -39, userInfo: [NSLocalizedDescriptionKey: msg])
        }
        guard let response else { return nil }
        defer { idevice_string_free(response) }
        return String(cString: response)
    }

    private static func findProcessOverRSD(adapter: OpaquePointer,
                                             handshake: OpaquePointer,
                                             processName: String?,
                                             bundleIdentifier: String?) throws -> JITSupport.ProcessCandidate? {
        var targetExecName = processName
        var bundleFolderName: String?

        if let bundleIdentifier {
            var instProxy: OpaquePointer?
            if let err = installation_proxy_connect_rsd(adapter, handshake, &instProxy) {
                idevice_error_free(err)
            } else if let instProxy {
                defer { installation_proxy_client_free(instProxy) }
                var rawApps: UnsafeMutableRawPointer?
                var count = 0
                let lookupErr = bundleIdentifier.withCString { bidPtr in
                    let ids: [UnsafePointer<CChar>?] = [bidPtr]
                    return installation_proxy_get_apps(instProxy, nil, ids, 1, &rawApps, &count)
                }
                if let lookupErr {
                    idevice_error_free(lookupErr)
                } else if let rawApps, count > 0 {
                    let apps = rawApps.assumingMemoryBound(to: plist_t?.self)
                    defer {
                        for i in 0..<count { plist_free(apps[i]) }
                        Darwin.free(rawApps)
                    }
                    if let first = apps[0] {
                        if targetExecName == nil, let execItem = plist_dict_get_item(first, "CFBundleExecutable") {
                            var strPtr: UnsafeMutablePointer<CChar>?
                            plist_get_string_val(execItem, &strPtr)
                            if let strPtr {
                                targetExecName = String(cString: strPtr)
                                plist_mem_free(strPtr)
                            }
                        }
                        if let pathItem = plist_dict_get_item(first, "Path") {
                            var strPtr: UnsafeMutablePointer<CChar>?
                            plist_get_string_val(pathItem, &strPtr)
                            if let strPtr {
                                bundleFolderName = URL(fileURLWithPath: String(cString: strPtr)).lastPathComponent
                                plist_mem_free(strPtr)
                            }
                        }
                    }
                }
            }
        }

        var appService: OpaquePointer?
        if let err = app_service_connect_rsd(adapter, handshake, &appService) {
            let msg = JITPairingStore.consumeFFIErrorMessage(err, fallback: "Failed to connect AppService over RSD")
            throw NSError(domain: "io.altstore.JIT", code: -40, userInfo: [NSLocalizedDescriptionKey: msg])
        }
        guard let appService else { return nil }
        defer { app_service_free(appService) }

        var procPtr: UnsafeMutablePointer<ProcessTokenC>?
        var procCount: UInt = 0
        if let err = app_service_list_processes(appService, &procPtr, &procCount) {
            let msg = JITPairingStore.consumeFFIErrorMessage(err, fallback: "app_service_list_processes failed")
            throw NSError(domain: "io.altstore.JIT", code: -40, userInfo: [NSLocalizedDescriptionKey: msg])
        }
        defer {
            if let procPtr {
                app_service_free_process_list(procPtr, procCount)
            }
        }

        guard let procPtr, procCount > 0 else { return nil }
        var candidates: [JITSupport.ProcessCandidate] = []
        candidates.reserveCapacity(Int(procCount))

        for i in 0..<Int(procCount) {
            let token = procPtr[i]
            guard let urlPtr = token.executable_url else { continue }
            let path = String(cString: urlPtr)
            let execName = URL(fileURLWithPath: path).lastPathComponent
            if let bundleFolderName, path.contains("/\(bundleFolderName)/") {
                return JITSupport.ProcessCandidate(pid: Int32(token.pid), name: execName)
            }
            candidates.append(JITSupport.ProcessCandidate(pid: Int32(token.pid), name: execName))
        }

        return JITSupport.matchProcess(name: targetExecName, pid: nil, candidates: candidates)
    }

    private static func launchAppOverRSD(adapter: OpaquePointer,
                                         handshake: OpaquePointer,
                                         bundleIdentifier: String,
                                         suspended: Bool) throws -> Int32 {
        var remoteServer: OpaquePointer?
        if let err = remote_server_connect_rsd(adapter, handshake, &remoteServer) {
            let msg = JITPairingStore.consumeFFIErrorMessage(err, fallback: "Failed to connect RemoteServer")
            throw NSError(domain: "io.altstore.JIT", code: -41, userInfo: [NSLocalizedDescriptionKey: msg])
        }
        guard let remoteServer else {
            throw NSError(domain: "io.altstore.JIT", code: -41, userInfo: [
                NSLocalizedDescriptionKey: "RemoteServer handle was nil."
            ])
        }
        defer { remote_server_free(remoteServer) }

        var procControl: OpaquePointer?
        if let err = process_control_new(remoteServer, &procControl) {
            let msg = JITPairingStore.consumeFFIErrorMessage(err, fallback: "Failed to open ProcessControl")
            throw NSError(domain: "io.altstore.JIT", code: -41, userInfo: [NSLocalizedDescriptionKey: msg])
        }
        guard let procControl else {
            throw NSError(domain: "io.altstore.JIT", code: -41, userInfo: [
                NSLocalizedDescriptionKey: "ProcessControl handle was nil."
            ])
        }
        defer { process_control_free(procControl) }

        var launchedPID: UInt64 = 0
        let err = bundleIdentifier.withCString { bidPtr in
            process_control_launch_app(procControl, bidPtr, nil, 0, nil, 0, suspended, false, &launchedPID)
        }
        if let err {
            let msg = JITPairingStore.consumeFFIErrorMessage(err, fallback: "ProcessControl failed to launch \(bundleIdentifier)")
            throw NSError(domain: "io.altstore.JIT", code: -41, userInfo: [NSLocalizedDescriptionKey: msg])
        }
        return Int32(launchedPID)
    }

    private static func lookupAppPathsOverLockdown(host: String,
                                                   pairingBytes: Data,
                                                   bundleID: String) throws -> (container: String, bundlePath: String, executableName: String?) {
        let provider = try Self.makeTCPProvider(host: host, pairingBytes: pairingBytes, label: "AltStore-InstProxy")
        defer { idevice_provider_free(provider) }

        var instProxy: OpaquePointer?
        if let err = installation_proxy_connect(provider, &instProxy) {
            let msg = JITPairingStore.consumeFFIErrorMessage(err, fallback: "installation_proxy_connect failed")
            throw NSError(domain: "io.altstore.JIT", code: -42, userInfo: [NSLocalizedDescriptionKey: msg])
        }
        guard let instProxy else {
            throw NSError(domain: "io.altstore.JIT", code: -42, userInfo: [
                NSLocalizedDescriptionKey: "InstallationProxy handle was nil."
            ])
        }
        defer { installation_proxy_client_free(instProxy) }

        var outResult: UnsafeMutableRawPointer?
        var outLen: Int = 0
        let err = bundleID.withCString { bidPtr in
            let ids: [UnsafePointer<CChar>?] = [bidPtr]
            return installation_proxy_get_apps(instProxy, nil, ids, 1, &outResult, &outLen)
        }
        if let err {
            let msg = JITPairingStore.consumeFFIErrorMessage(err, fallback: "installation_proxy_get_apps failed")
            throw NSError(domain: "io.altstore.JIT", code: -42, userInfo: [NSLocalizedDescriptionKey: msg])
        }
        guard let outResult, outLen > 0 else {
            throw NSError(domain: "io.altstore.JIT", code: -42, userInfo: [
                NSLocalizedDescriptionKey: "App \(bundleID) not found on device."
            ])
        }

        let apps = outResult.assumingMemoryBound(to: plist_t?.self)
        defer {
            for i in 0..<outLen { plist_free(apps[i]) }
            Darwin.free(outResult)
        }

        var container = ""
        var bundlePath = ""
        var execName: String?

        func readString(_ dict: plist_t, _ key: String) -> String? {
            guard let item = plist_dict_get_item(dict, key) else { return nil }
            var cStr: UnsafeMutablePointer<CChar>?
            plist_get_string_val(item, &cStr)
            guard let cStr else { return nil }
            let val = String(cString: cStr)
            plist_mem_free(cStr)
            return val
        }

        for i in 0..<outLen {
            guard let item = apps[i] else { continue }
            if let c = readString(item, "Container"), !c.isEmpty { container = c }
            if let p = readString(item, "Path"), !p.isEmpty { bundlePath = p }
            if let e = readString(item, "CFBundleExecutable"), !e.isEmpty { execName = e }
        }

        guard !container.isEmpty, !bundlePath.isEmpty else {
            throw NSError(domain: "io.altstore.JIT", code: -42, userInfo: [
                NSLocalizedDescriptionKey: "Could not resolve container/path for \(bundleID)."
            ])
        }

        return (container, bundlePath, execName)
    }
}
