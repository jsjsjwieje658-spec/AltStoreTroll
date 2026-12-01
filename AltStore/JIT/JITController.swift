//
//  JITController.swift
//  AltStore
//
//  Owns kernel `SYS_csops` queries, `JITCapability` evaluation for UI/diagnostics,
//  early child-process entrypoints for the isolated multi-layer JIT probe and optional
//  detached self-JIT fallback, and the high-level self-JIT trigger.
//

import UIKit
import Darwin

import AltStoreCore

final class JITController {

    static let shared = JITController()

    private init() {}

    /// Most recent 6-layer verification report from "Test JIT mechanism" (or self-JIT verification).
    private let reportLock = NSLock()
    private var _lastVerificationReport: JITVerificationReport?

    var lastVerificationReport: JITVerificationReport? {
        self.reportLock.lock()
        defer { self.reportLock.unlock() }
        return self._lastVerificationReport
    }

    func updateVerificationReport(_ report: JITVerificationReport?) {
        self.reportLock.lock()
        self._lastVerificationReport = report
        self.reportLock.unlock()
    }

    // MARK: - State

    private struct CSOps {
        @_silgen_name("csops")
        static func call(_ pid: pid_t, _ ops: UInt32, _ useraddr: UnsafeMutableRawPointer?, _ usersize: Int) -> Int32
    }

    struct CSOpsComparison {
        var effective: UInt32?
        var raw: UInt32?
        var libc: UInt32?

        var differsFromUserland: Bool {
            guard let raw, let libc else { return false }
            return raw != libc
        }
    }

    /// Current true kernel `CS_OPS_STATUS` flags of this process, or nil when csops refused.
    var codeSigningFlags: UInt32? {
        self.codeSigningFlags(of: getpid())
    }

    /// Reads `CS_OPS_STATUS` directly via `syscall(SYS_csops, ...)`, returning true kernel flags.
    func codeSigningFlagsRaw(of pid: pid_t) -> UInt32? {
        var flags: UInt32 = 0
        let result = withUnsafeMutablePointer(to: &flags) { pointer in
            ALTCSOpsRaw(pid, JITSupport.csOpsStatus, UnsafeMutableRawPointer(pointer), MemoryLayout<UInt32>.size)
        }
        return result == 0 ? flags : nil
    }

    /// Reads `CS_OPS_STATUS` via libc `csops`.
    func codeSigningFlagsLibc(of pid: pid_t) -> UInt32? {
        var flags: UInt32 = 0
        let result = withUnsafeMutablePointer(to: &flags) { pointer in
            CSOps.call(pid, JITSupport.csOpsStatus, UnsafeMutableRawPointer(pointer), MemoryLayout<UInt32>.size)
        }
        return result == 0 ? flags : nil
    }

    /// Always prefers unhooked kernel `ALTCSOpsRaw` (`SYS_csops`), falling back to libc `csops`
    /// only if raw syscall is unavailable.
    func codeSigningFlags(of pid: pid_t) -> UInt32? {
        return self.codeSigningFlagsRaw(of: pid) ?? self.codeSigningFlagsLibc(of: pid)
    }

    func codeSigningFlagsComparison(of pid: pid_t) -> CSOpsComparison {
        let raw = self.codeSigningFlagsRaw(of: pid)
        let libc = self.codeSigningFlagsLibc(of: pid)
        let effective = raw ?? libc
        return CSOpsComparison(effective: effective, raw: raw, libc: libc)
    }

    /// True when two csops reads of AltStore's own pid disagree about CS_DEBUGGED. On a clean
    /// system this never happens (XNU does not mask the bit); it indicates a csops interposer
    /// in this process or a flag change between the two reads — NOT a normal "libc mask".
    var isSelfUserlandCSOpsMasked: Bool {
        let comp = self.codeSigningFlagsComparison(of: getpid())
        guard let raw = comp.raw, let libc = comp.libc else { return false }
        return JITSupport.isDebugged(csFlags: raw) && !JITSupport.isDebugged(csFlags: libc)
    }

    /// Plain technical explanation returned only when `isSelfUserlandCSOpsMasked` is true.
    var selfUserlandMaskExplanation: String? {
        let comp = self.codeSigningFlagsComparison(of: getpid())
        guard let raw = comp.raw,
              let libc = comp.libc,
              JITSupport.isDebugged(csFlags: raw),
              !JITSupport.isDebugged(csFlags: libc) else {
            return nil
        }
        return String(
            format: NSLocalizedString(
                "Kernel SYS_csops reports CS_DEBUGGED=1 (raw=0x%x) but a second csops read returned 0x%x without it. On a clean system libc csops does NOT strip CS_DEBUGGED — XNU's csops_internal copies p_csflags straight out (apple/darwin-xnu kern_proc.c) — so a difference means either a csops interposer is loaded in this process (a jailbreak tweak) or the flag changed between the two reads. This concerns AltStore's own pid. If a TARGET app still reports JIT off, the cause is almost always that its current pid lacks CS_DEBUGGED because it relaunched (JIT is per-process): re-enable JIT, or keep AltStore open so JITLiveSession re-applies it to the live pid.",
                comment: ""
            ),
            raw,
            libc
        )
    }

    var isDebugged: Bool {
        guard let flags = self.codeSigningFlags else { return false }
        let unsafeFlags = JITSupport.csHardFlag | JITSupport.csKillFlag | JITSupport.csKilledFlag
        return JITSupport.isDebugged(csFlags: flags) && (flags & unsafeFlags) == 0
    }

    /// Snapshot of self-contained JIT capabilities (and legacy fallback readiness) for Settings & Diagnosis.
    var capability: JITCapability {
        self.makeCapability(checkEndpoint: true)
    }

    func makeCapability(checkEndpoint: Bool) -> JITCapability {
        let ver = ProcessInfo.processInfo.operatingSystemVersion
        let environment = LocalAppInstaller.trollStoreEnvironment
        let entitlements = EntitlementReader.entitlements

        let hasGetTaskAllow = (entitlements[ReadinessEntitlements.getTaskAllow] as? Bool) == true
        let hasTaskForPIDAllow = (entitlements[ReadinessEntitlements.taskForPIDAllow] as? Bool) == true
        let isSandboxed = (entitlements[ReadinessEntitlements.noSandbox] as? Bool) != true
            && (entitlements["com.apple.private.security.no-container"] as? Bool) != true

        let strategy = JITTransportStrategy.forOSVersion(major: ver.majorVersion, minor: ver.minorVersion)
        let endpointOK = checkEndpoint ? JITEndpointDiscovery.shared.hasAnyReachableEndpoint(for: strategy) : true

        return JITCapability(
            osMajorVersion: ver.majorVersion,
            osMinorVersion: ver.minorVersion,
            hasLockdownPairing: JITPairingStore.shared.hasLockdownPairing,
            hasRPPairing: JITPairingStore.shared.hasRPPairing,
            hasReachableEndpoint: endpointOK,
            hasLocalDDI: DeveloperDiskImageService.shared.areFilesCached(),
            hasGetTaskAllow: hasGetTaskAllow,
            isSandboxed: isSandboxed,
            isDebugged: self.isDebugged,
            isTrollStoreInstalled: environment.isInstalledByTrollStore || environment.trollStoreAppInstalled,
            hasInAppRootJIT: TrollStoreJIT.canUseInAppRootHelper,
            hasTaskForPIDAllow: hasTaskForPIDAllow
        )
    }

    // MARK: - Self-JIT via Self-Contained Engine (with Legacy Fallback only if unentitled)

    /// Enables JIT on AltStore itself using the self-contained TrollStore-style JIT engine
    /// (`persona 99` root helper -> direct ptrace -> `PT_TRACE_ME`, falling back to `debugserver`
    /// only when AltStore lacks TrollStore entitlements). Returns nil on success, or an error string.
    func enableJITThroughEmbeddedServer(recordDiagnosis: Bool = true) -> String? {
        JITAttachReportStore.shared.record(failure: nil)
        let result = OnDeviceJITAttacher.enableJIT(processName: "AltStore",
                                                   processID: getpid(),
                                                   bundleIdentifier: Bundle.main.bundleIdentifier,
                                                   txmMode: false)
        switch result {
        case .success(let outcome):
            let tv = outcome.targetVerification
            JITAttachReportStore.shared.recordSuccess(
                summary: tv?.summary ?? "JIT enabled for AltStore via \(outcome.via)",
                evidence: outcome.evidence,
                verification: tv
            )
            OperationJournalRecorder.shared.note(
                "enableJIT",
                "self-jit via \(outcome.via) flags=\(outcome.flagsAfter.map { JITCSFlagsDecoder.format($0) } ?? "?")"
            )
            ServerActivityLog.shared.append(
                category: "jit",
                message: "JIT verified for AltStore (pid \(outcome.pid)) via \(outcome.via)"
                    + (outcome.endpoint.map { " [\($0)]" } ?? "")
                    + (tv.map { " (\($0.layersPassed)/\($0.totalLayers) checks)" } ?? "")
            )
            if recordDiagnosis {
                let extra = outcome.evidence
                    .sorted(by: { $0.key < $1.key })
                    .map { DiagnosisEvidence(key: $0.key, value: $0.value) }
                let detail = tv?.detailedReport
                    ?? "JIT enabled & kernel-verified on AltStore (pid \(outcome.pid)) via \(outcome.via)."
                DiagnosisRecorder.shared.recordActionSuccess(
                    operation: "enableJIT",
                    title: "Enabled JIT for AltStore",
                    detail: detail,
                    appName: "AltStore",
                    bundleIdentifier: Bundle.main.bundleIdentifier,
                    stage: .jit,
                    severity: .info,
                    remediation: [],
                    extraEvidence: extra
                )
            }
            return nil

        case .failure(let failure):
            let reason = failure.errorDescription ?? "Could not enable JIT for AltStore."
            JITAttachReportStore.shared.record(failure: reason)
            OperationJournalRecorder.shared.note("enableJIT", "self-jit failed: \(reason)")
            ServerActivityLog.shared.append(category: "jit", message: "Self-JIT failed: \(reason)")
            if recordDiagnosis {
                let extra = failure.evidence
                    .sorted(by: { $0.key < $1.key })
                    .map { DiagnosisEvidence(key: $0.key, value: $0.value) }
                DiagnosisRecorder.shared.recordActionFailure(
                    failure,
                    operation: "enableJIT",
                    appName: "AltStore",
                    bundleIdentifier: Bundle.main.bundleIdentifier,
                    stage: .jit,
                    extraEvidence: extra
                )
            }
            return reason
        }
    }

    // MARK: - Early Child Process Entrypoints (called from AltStore/main.swift before UIKit)

    /// Runs inside the isolated cold probe child (`ALTSTORE_JIT_PROBE_CHILD=1`) for Settings → Enable JIT → "Test JIT mechanism".
    /// Emits baseline state over stdout, waits for `VERIFY <n1> <n2> <n3>` on stdin after attach,
    /// executes real ARM64 W^X + live repatch payloads, and exits cleanly.
    static func performJITProbeIfNeeded() -> Bool {
        guard ProcessInfo.processInfo.environment[JITSupport.jitProbeMarker] == "1" else { return false }
        let code = ALTJITProbeInteractiveChildMain()
        _exit(code)
    }

    /// Runs inside the optional legacy headless child copy of AltStore when Self-JIT falls back to `debugserver`.
    static func performSelfJITHelperIfNeeded() -> Bool {
        guard let config = JITSupport.parseSelfJITChildEnvironment(ProcessInfo.processInfo.environment,
                                                                   fallbackPID: getppid()) else {
            return false
        }

        let exitCode = OnDeviceJITAttacher.runDetachedSelfHelperAttach(targetPID: config.targetPID)
        _exit(exitCode)
    }

    // MARK: - Reporting

    var evidence: [String: String] {
        let capability = self.makeCapability(checkEndpoint: false)
        let selfDiag = self.codeSigningFlagsComparison(of: getpid())
        let flags = selfDiag.effective.map { "0x" + String($0, radix: 16) } ?? "unavailable"
        let rawFlags = selfDiag.raw.map { "0x" + String($0, radix: 16) } ?? "unavailable"
        let libcFlags = selfDiag.libc.map { "0x" + String($0, radix: 16) } ?? "unavailable"

        var dict: [String: String] = [
            "jit.csops": flags,
            "jit.csopsRaw": rawFlags,
            "jit.csopsLibc": libcFlags,
            "jit.selfUserlandCSOpsMasked": String(self.isSelfUserlandCSOpsMasked),
            "jit.debugged": String(capability.isDebugged),
            "jit.inAppRootJIT": String(capability.hasInAppRootJIT),
            "jit.selfTraceMeReady": String(capability.hasSelfTraceMeReady),
            "jit.selfContained": String(capability.hasSelfContainedJIT),
            "jit.preferredBackend": capability.preferredBackend.rawValue,
            "jit.transport": capability.transportStrategy.rawValue,
            "jit.ddi": capability.ddiStrategy.identifier,
            "jit.lockdownPairing": String(capability.hasLockdownPairing),
            "jit.rpPairing": String(capability.hasRPPairing),
            "jit.debugserverReady": String(capability.hasDebugserverReady),
            "jit.txmMode": String(JITPairingStore.shared.txmModeEnabled)
        ]

        if let report = self.lastVerificationReport {
            dict["jit.verify.score"] = "\(report.passedLayerCount)/\(report.totalLayerCount)"
            dict["jit.verify.trulyWorks"] = String(report.jitTrulyWorks)
            dict["jit.verify.fullyVerified"] = String(report.isFullyVerified)
            dict["jit.verify.summary"] = report.summaryLine
        }

        return dict
    }
}
