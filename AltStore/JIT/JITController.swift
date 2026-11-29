//
//  JITController.swift
//  AltStore
//
//  Round 15 — turning JIT on, on-device.
//
//  ForkKit/JIT/JITSupport.swift explains *what* is possible and owns the wording; this file is
//  the only place that performs syscalls and opens URLs:
//
//    * `csops(CS_OPS_STATUS)`            → is this process already CS_DEBUGGED?
//    * `UIApplication.open(apple-magnifier://enable-jit?bundle-id=…)` → TrollStore attaches.
//    * `posix_spawn(self)` + child `ptrace(PT_TRACE_ME)` → parent becomes CS_DEBUGGED.
//
//  Everything is opt-in: no JIT attempt happens unless the user taps a button, because
//  self-attach replaces nothing but does spawn a second copy of the process for a moment.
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
    private static func ptraceCall(_ request: CInt, _ pid: pid_t, _ address: UnsafeMutableRawPointer?, _ data: CInt) -> CInt

    /// Current `CS_OPS_STATUS` flags, or nil when csops refused (sandboxed build).
    var codeSigningFlags: UInt32? {
        var flags: UInt32 = 0
        let result = withUnsafeMutablePointer(to: &flags) { pointer in
            CSOps.call(getpid(), JITSupport.csOpsStatus, UnsafeMutableRawPointer(pointer), MemoryLayout<UInt32>.size)
        }
        return result == 0 ? flags : nil
    }

    /// True when iOS can open `apple-magnifier://` at all, i.e. TrollStore registered its URL
    /// scheme. Requires `apple-magnifier` in `LSApplicationQueriesSchemes` (Info.plist).
    ///
    /// This is the difference between "JIT failed" and "TrollStore is not listening": with the
    /// scheme off, `UIApplication.open` returns false and the user sees nothing happen at all —
    /// exactly the state the round-16 log was in.
    var trollStoreSchemeIsRegistered: Bool {
        guard let url = URL(string: JITSupport.trollStoreScheme + "://enable-jit") else { return false }
        return UIApplication.shared.canOpenURL(url)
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
        let isSandboxed = (entitlements["com.apple.private.security.no-sandbox"] as? Bool) != true
            && (entitlements["com.apple.private.security.no-container"] as? Bool) != true

        return JITCapability(isTrollStoreInstalled: environment.isInstalledByTrollStore || environment.trollStoreAppInstalled,
                             hasGetTaskAllow: hasGetTaskAllow,
                             isSandboxed: isSandboxed,
                             isDebugged: self.isDebugged)
    }

    // MARK: - TrollStore URL scheme

    /// Asks TrollStore to re-open `bundleIdentifier` with JIT and waits for the round trip.
    ///
    /// TrollStore attaches with `PT_ATTACHEXC` for ~100 ms and detaches; the kernel keeps
    /// `CS_DEBUGGED` on the target. For our own bundle AltStore will be relaunched, so this
    /// method finishes with `stillAlive == false` in that case — that is expected, not a failure.
    func enableJITThroughTrollStore(bundleIdentifier: String, completion: @escaping (Bool) -> Void) {
        guard let url = JITSupport.enableJITURL(bundleIdentifier: bundleIdentifier) else {
            completion(false)
            return
        }

        // Report the real reason in the journal instead of a silent `false`.
        guard self.trollStoreSchemeIsRegistered else {
            OperationJournalRecorder.shared.note("enableJIT",
                                                 "apple-magnifier:// is not registered — TrollStore → Settings → URL Scheme is off")
            completion(false)
            return
        }

        OperationJournalRecorder.shared.note("enableJIT", "open " + url.absoluteString)

        // `UIApplication.open` must run on the main thread and needs a scene to be foreground.
        DispatchQueue.main.async {
            UIApplication.shared.open(url, options: [:]) { opened in
                OperationJournalRecorder.shared.note("enableJIT", "trollstore-handoff opened=" + String(opened))
                completion(opened)
            }
        }
    }

    // MARK: - Self-attach

    /// Spawns a copy of this binary whose only job is `ptrace(PT_TRACE_ME)`; the kernel then marks
    /// *both* processes `CS_DEBUGGED`. Returns nil on success, or the reason it could not run.
    ///
    /// The child never reaches `UIApplicationMain`: `AppDelegate` sees `JITSupport.selfAttachMarker`
    /// in the environment, calls `ptrace`, and `_exit(0)`s immediately (see `performSelfAttachIfNeeded`).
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
            "jit.sandboxed": String(capability.isSandboxed),
            "jit.trollstore": String(capability.isTrollStoreInstalled),
            "jit.schemeRegistered": String(self.trollStoreSchemeIsRegistered),
            "jit.preferredBackend": capability.preferredBackend.rawValue
        ]
    }
}
