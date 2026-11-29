//
//  JITController.swift
//  AltStore
//
//  Round 18 — the on-device JIT syscalls, minus the TrollStore URL hand-off.
//
//  ForkKit/JIT/JITSupport.swift explains *what* is possible and owns the wording; this file owns
//  `csops` for this process and the self-attach fallback:
//
//    * `csops(CS_OPS_STATUS)`                       → is this process already CS_DEBUGGED?
//    * `posix_spawn(self)` + child `ptrace(PT_TRACE_ME)` → this process becomes CS_DEBUGGED.
//
//  Turning JIT on for *another* app is done by the embedded server
//  (`AltStore/EmbeddedServer/OnDeviceJITAttacher.swift`), because that is where the AltServer
//  request arrives. The TrollStore URL scheme that round 15 added is gone: build 89 proved it was
//  never reached on the device (`JITCapability.isJITAvailable` was false, so `EnableJITOperation`
//  fell through to the server and the server rejected the request).
//

import UIKit
import Darwin
import os

import AltStoreCore

final class JITController {

    static let shared = JITController()

    private init() {}

    // MARK: - State

    private struct CSOps {
        @_silgen_name("csops")
        static func call(_ pid: pid_t, _ ops: UInt32, _ useraddr: UnsafeMutableRawPointer?, _ usersize: Int) -> Int32
    }

    /// `ptrace(2)`. Swift's Darwin module does not export `<sys/ptrace.h>`, so the symbol is
    /// declared here instead of relying on a bridging header (this file also compiles for the
    /// extension targets where that header does not exist).
    @_silgen_name("ptrace")
    static func ptraceCall(_ request: CInt, _ pid: pid_t, _ address: UnsafeMutableRawPointer?, _ data: CInt) -> CInt

    /// Current `CS_OPS_STATUS` flags of this process, or nil when csops refused.
    var codeSigningFlags: UInt32? {
        self.codeSigningFlags(of: getpid())
    }

    /// `CS_OPS_STATUS` flags of another process. Needs the same privileges as the attach itself
    /// (`task_for_pid-allow`); returns nil when the kernel refuses, which the attacher reports as
    /// "unknown" rather than as a failure.
    func codeSigningFlags(of pid: pid_t) -> UInt32? {
        var flags: UInt32 = 0
        let result = withUnsafeMutablePointer(to: &flags) { pointer in
            CSOps.call(pid, JITSupport.csOpsStatus, UnsafeMutableRawPointer(pointer), MemoryLayout<UInt32>.size)
        }
        return result == 0 ? flags : nil
    }

    var isDebugged: Bool {
        guard let flags = self.codeSigningFlags else { return false }
        return JITSupport.isDebugged(csFlags: flags)
    }

    /// Everything the UI and the diagnosis reports need.
    var capability: JITCapability {
        let environment = LocalAppInstaller.trollStoreEnvironment
        let entitlements = EntitlementReader.entitlements

        let hasGetTaskAllow = (entitlements["get-task-allow"] as? Bool) == true
        let hasTaskForPidAllow = (entitlements["task_for_pid-allow"] as? Bool) == true
            || (entitlements["platform-application"] as? Bool) == true
        let isSandboxed = (entitlements["com.apple.private.security.no-sandbox"] as? Bool) != true
            && (entitlements["com.apple.private.security.no-container"] as? Bool) != true

        return JITCapability(isTrollStoreInstalled: environment.isInstalledByTrollStore || environment.trollStoreAppInstalled,
                             hasGetTaskAllow: hasGetTaskAllow,
                             isSandboxed: isSandboxed,
                             isDebugged: self.isDebugged,
                             hasTaskForPidAllow: hasTaskForPidAllow,
                             hasJailbreakBridge: JailbreakBridge.isAvailable)
    }

    // MARK: - Self-attach

    /// Spawns a copy of this binary whose only job is `ptrace(PT_TRACE_ME)`; the kernel then marks
    /// *both* processes `CS_DEBUGGED`. Returns nil on success, or the reason it could not run.
    ///
    /// The child never reaches `UIApplicationMain`: `AppDelegate` sees `JITSupport.selfAttachMarker`
    /// in the environment, calls `ptrace`, and `_exit(0)`s immediately (see `performSelfAttachIfNeeded`).
    ///
    /// This only ever helps this process. Another app is handled by the server attacher.
    func enableJITThroughSelfAttach() -> String? {
        guard let executablePath = Bundle.main.executablePath else {
            return "The app bundle has no executable path."
        }

        var environment = ProcessInfo.processInfo.environment
        environment[JITSupport.selfAttachMarker] = "1"

        var argv: [UnsafeMutablePointer<CChar>?] = [strdup(executablePath), nil]
        var envp: [UnsafeMutablePointer<CChar>?] = environment.map { strdup("\($0.key)=\($0.value)") }
        envp.append(nil)
        defer {
            argv.forEach { free($0) }
            envp.forEach { free($0) }
        }

        var pid: pid_t = 0
        let spawnResult = posix_spawn(&pid, executablePath, nil, nil, argv, envp)
        guard spawnResult == 0 else {
            return "posix_spawn failed with errno \(spawnResult)."
        }

        // Give the child a moment to call ptrace(PT_TRACE_ME) and let the kernel update our flags.
        var flags: UInt32 = 0
        for _ in 0..<20 {
            usleep(50_000) // 50 ms
            if let current = self.codeSigningFlags {
                flags = current
                if JITSupport.isDebugged(csFlags: current) { break }
            }
        }

        // The child is a headless copy that already exited; make sure it is really gone.
        kill(pid, SIGKILL)

        OperationJournalRecorder.shared.note("enableJIT",
                                             "self-attach child=" + String(pid) + " flags=0x" + String(flags, radix: 16)
                                             + " debugged=" + String(JITSupport.isDebugged(csFlags: flags)))

        return JITSupport.isDebugged(csFlags: flags) ? nil : "The child process ran, but CS_DEBUGGED was not set (flags 0x" + String(flags, radix: 16) + ")."
    }

    /// The target half of `OnDeviceJITAttacher.runSelfTest()`.
    ///
    /// This process only exists so the parent has something with a known signature to attach to, so
    /// it must not run UIKit and must not exit before the parent measures it: it parks in `sleep`.
    /// The parent kills it when it is done.
    ///
    /// Returns true when the caller must stop launching (the probe path).
    static func performJITProbeIfNeeded() -> Bool {
        guard ProcessInfo.processInfo.environment[JITSupport.jitProbeMarker] == "1" else { return false }

        while true {
            sleep(1)
        }
    }

    /// Called as early as possible from `AppDelegate`. When this process *is* the spawned child,
    /// it becomes traced by its parent and exits immediately.
    ///
    /// Returns true when the caller must stop launching (the child path).
    static func performSelfAttachIfNeeded() -> Bool {
        guard ProcessInfo.processInfo.environment[JITSupport.selfAttachMarker] == "1" else { return false }

        // Child: ask the parent (the real AltStore process) to trace us.
        _ = JITController.ptraceCall(JITSupport.ptTraceMe, 0, nil, 0)

        // Stay alive just long enough for the parent to observe CS_DEBUGGED, then leave without
        // running any UIKit code.
        usleep(300_000)
        _exit(0)
    }

    // MARK: - Reporting

    /// Facts for `DiagnosisRecorder`, so a JIT attempt can be explained from a log alone.
    var evidence: [String: String] {
        let capability = self.capability
        let flags = self.codeSigningFlags.map { "0x" + String($0, radix: 16) } ?? "unavailable"

        return [
            "jit.csops": flags,
            "jit.debugged": String(capability.isDebugged),
            "jit.getTaskAllow": String(capability.hasGetTaskAllow),
            "jit.taskForPidAllow": String(capability.hasTaskForPidAllow),
            "jit.sandboxed": String(capability.isSandboxed),
            "jit.trollstore": String(capability.isTrollStoreInstalled),
            "jit.preferredBackend": capability.preferredBackend.rawValue,
            "jit.jailbreak": capability.hasJailbreakBridge ? "available" : "missing",
            "jit.jailbreakOrigin": JailbreakBridge.origin ?? "none",
            "jit.jailbreakState": JailbreakBridge.stateName
        ]
    }
}
