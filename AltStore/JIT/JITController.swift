//
//  JITController.swift
//  AltStore
//
//  Owns `csops(CS_OPS_STATUS)` queries, `JITCapability` evaluation for UI/diagnostics,
//  early child-process entrypoints for detached self-JIT (`debugserver`) and mechanism
//  self-test probes, and the high-level self-JIT trigger.
//

import UIKit
import Darwin

import AltStoreCore

final class JITController {

    static let shared = JITController()

    private init() {}

    // MARK: - State

    private struct CSOps {
        @_silgen_name("csops")
        static func call(_ pid: pid_t, _ ops: UInt32, _ useraddr: UnsafeMutableRawPointer?, _ usersize: Int) -> Int32
    }

    struct CSOpsComparison {
        var effective: UInt32?
        var raw: UInt32?
        var libc: UInt32?

        var hookMasked: Bool {
            guard let raw, let libc else { return false }
            return raw != libc
        }
    }

    /// Current `CS_OPS_STATUS` flags of this process, or nil when csops refused.
    var codeSigningFlags: UInt32? {
        self.codeSigningFlags(of: getpid())
    }

    /// Reads `CS_OPS_STATUS` directly via `syscall(SYS_csops, ...)` so Dopamine / roothide
    /// `systemhook`'s userspace `csops` hook cannot mask `CS_DEBUGGED` for `pid != getpid()`.
    func codeSigningFlagsRaw(of pid: pid_t) -> UInt32? {
        var flags: UInt32 = 0
        let result = withUnsafeMutablePointer(to: &flags) { pointer in
            ALTCSOpsRaw(pid, JITSupport.csOpsStatus, UnsafeMutableRawPointer(pointer), MemoryLayout<UInt32>.size)
        }
        return result == 0 ? flags : nil
    }

    /// Reads `CS_OPS_STATUS` via libc `csops` (subject to userspace hooks).
    func codeSigningFlagsLibc(of pid: pid_t) -> UInt32? {
        var flags: UInt32 = 0
        let result = withUnsafeMutablePointer(to: &flags) { pointer in
            CSOps.call(pid, JITSupport.csOpsStatus, UnsafeMutableRawPointer(pointer), MemoryLayout<UInt32>.size)
        }
        return result == 0 ? flags : nil
    }

    /// `CS_OPS_STATUS` flags of a process:
    /// - For `self` (`pid == getpid()`), prefers libc `csops` so `isDebugged` reflects what userland
    ///   inside the app observes (catching when `systemhook` strips `CS_DEBUGGED` because `Allow JIT in Apps` is off).
    /// - For another process (`pid != getpid()`), prefers unhooked `ALTCSOpsRaw` (`SYS_csops`) so
    ///   AltStore's own `systemhook` hook (which always clears `CS_DEBUGGED` for foreign PIDs) cannot hide kernel state.
    func codeSigningFlags(of pid: pid_t) -> UInt32? {
        if pid == getpid() {
            return self.codeSigningFlagsLibc(of: pid) ?? self.codeSigningFlagsRaw(of: pid)
        }
        return self.codeSigningFlagsRaw(of: pid) ?? self.codeSigningFlagsLibc(of: pid)
    }

    func codeSigningFlagsComparison(of pid: pid_t) -> CSOpsComparison {
        let raw = self.codeSigningFlagsRaw(of: pid)
        let libc = self.codeSigningFlagsLibc(of: pid)
        let effective = pid == getpid() ? (libc ?? raw) : (raw ?? libc)
        return CSOpsComparison(effective: effective, raw: raw, libc: libc)
    }

    var isSelfHookMasked: Bool {
        let selfDiag = self.codeSigningFlagsComparison(of: getpid())
        guard let raw = selfDiag.raw, let libc = selfDiag.libc else { return false }
        return JITSupport.isDebugged(csFlags: raw) && !JITSupport.isDebugged(csFlags: libc)
    }

    var isDebugged: Bool {
        guard let flags = self.codeSigningFlags else { return false }
        return JITSupport.isDebugged(csFlags: flags)
    }

    /// Snapshot of pairing, endpoint, DDI, and code-signing readiness for Settings & Diagnosis.
    var capability: JITCapability {
        self.makeCapability(checkEndpoint: true)
    }

    func makeCapability(checkEndpoint: Bool) -> JITCapability {
        let ver = ProcessInfo.processInfo.operatingSystemVersion
        let environment = LocalAppInstaller.trollStoreEnvironment
        let entitlements = EntitlementReader.entitlements

        let hasGetTaskAllow = (entitlements["get-task-allow"] as? Bool) == true
        let isSandboxed = (entitlements["com.apple.private.security.no-sandbox"] as? Bool) != true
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
            hasTrollStoreHelper: TrollStoreJIT.hasExternalHelper
        )
    }

    // MARK: - Self-JIT via 2-mechanism ladder (In-app Root JIT / TrollStore -> embedded debugserver)

    /// Enables JIT on AltStore itself using In-app Root JIT / TrollStore Helper (Mechanism 1) or
    /// detached debugserver (Mechanism 2). Returns nil on success, or an actionable error message on failure.
    func enableJITThroughEmbeddedServer(recordDiagnosis: Bool = true) -> String? {
        JITAttachReportStore.shared.record(failure: nil)
        let result = OnDeviceJITAttacher.enableJIT(processName: "AltStore",
                                                   processID: getpid(),
                                                   bundleIdentifier: Bundle.main.bundleIdentifier,
                                                   txmMode: false)
        switch result {
        case .success(let outcome):
            JITAttachReportStore.shared.recordSuccess(
                summary: "JIT enabled for AltStore via \(outcome.via)",
                evidence: outcome.evidence,
                selfHookMasked: outcome.selfHookMasked
            )
            OperationJournalRecorder.shared.note(
                "enableJIT",
                "self-jit via \(outcome.via) flags=\(outcome.flagsAfter.map { "0x" + String($0, radix: 16) } ?? "?")"
            )
            ServerActivityLog.shared.append(
                category: "jit",
                message: "JIT on for AltStore (pid \(outcome.pid)) via \(outcome.via)"
                    + (outcome.endpoint.map { " [\($0)]" } ?? "")
            )
            if outcome.selfHookMasked {
                ServerActivityLog.shared.append(
                    category: "jit",
                    message: "WARNING: Dopamine systemhook masks userland csops(getpid()); turn on Dopamine → Settings → Allow JIT in Apps if apps report JIT off."
                )
            }
            if recordDiagnosis {
                let extra = outcome.evidence
                    .sorted(by: { $0.key < $1.key })
                    .map { DiagnosisEvidence(key: $0.key, value: $0.value) }
                let remediation = outcome.selfHookMasked
                    ? ["Open Dopamine → Settings and enable \"Allow JIT in Apps\" (then relaunch target apps), or disable tweak injection for target apps."]
                    : []
                let detail = "JIT enabled on AltStore (pid \(outcome.pid)) via \(outcome.via)"
                    + (outcome.selfHookMasked ? " — warning: Dopamine systemhook masks userland csops(getpid())." : ".")
                DiagnosisRecorder.shared.recordActionSuccess(
                    operation: "enableJIT",
                    title: outcome.selfHookMasked ? "Enabled JIT for AltStore (systemhook warning)" : "Enabled JIT for AltStore",
                    detail: detail,
                    appName: "AltStore",
                    bundleIdentifier: Bundle.main.bundleIdentifier,
                    stage: .jit,
                    severity: outcome.selfHookMasked ? .warning : .info,
                    remediation: remediation,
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

    /// Runs inside the headless child copy of AltStore spawned when enabling JIT for AltStore itself.
    /// Connects to `debugserver` / `DebugProxy`, attaches + detaches from the parent PID, and exits.
    static func performSelfJITHelperIfNeeded() -> Bool {
        guard let config = JITSupport.parseSelfJITChildEnvironment(ProcessInfo.processInfo.environment,
                                                                   fallbackPID: getppid()) else {
            return false
        }

        let exitCode = OnDeviceJITAttacher.runDetachedSelfHelperAttach(targetPID: config.targetPID)
        _exit(exitCode)
    }

    /// Target half of Settings → Enable JIT → "Test JIT mechanism".
    static func performJITProbeIfNeeded() -> Bool {
        guard ProcessInfo.processInfo.environment[JITSupport.jitProbeMarker] == "1" else { return false }

        for _ in 0..<30 {
            if getppid() <= 1 {
                _exit(0)
            }
            sleep(1)
        }
        _exit(0)
    }

    // MARK: - Reporting

    var evidence: [String: String] {
        let capability = self.makeCapability(checkEndpoint: false)
        let selfDiag = self.codeSigningFlagsComparison(of: getpid())
        let flags = selfDiag.effective.map { "0x" + String($0, radix: 16) } ?? "unavailable"
        let rawFlags = selfDiag.raw.map { "0x" + String($0, radix: 16) } ?? "unavailable"
        let libcFlags = selfDiag.libc.map { "0x" + String($0, radix: 16) } ?? "unavailable"

        return [
            "jit.csops": flags,
            "jit.csopsRaw": rawFlags,
            "jit.csopsLibc": libcFlags,
            "jit.selfHookMasked": String(self.isSelfHookMasked),
            "jit.debugged": String(capability.isDebugged),
            "jit.transport": capability.transportStrategy.rawValue,
            "jit.ddi": capability.ddiStrategy.identifier,
            "jit.ddiCached": String(capability.hasLocalDDI),
            "jit.inAppRootJIT": String(capability.hasInAppRootJIT),
            "jit.trollStoreHelper": String(capability.hasTrollStoreHelper),
            "jit.trollStoreHelperPath": TrollStoreJIT.helperPath ?? "none",
            "jit.lockdownPairing": String(capability.hasLockdownPairing),
            "jit.rpPairing": String(capability.hasRPPairing),
            "jit.debugserverReady": String(capability.hasDebugserverReady),
            "jit.txmMode": String(JITPairingStore.shared.txmModeEnabled),
            "jit.preferredBackend": capability.preferredBackend.rawValue
        ]
    }
}
