//
//  JITSupport.swift
//  AltStoreForkKit
//
//  Round 18 — JIT is granted by *our own server*, not by TrollStore's URL scheme.
//
//  History, because it explains the shape of this file:
//
//   * Round 15 added a TrollStore hand-off (`apple-magnifier://enable-jit?bundle-id=…`). It is the
//     documented way for a jailed app to get JIT on iOS 14–16, but on this device it never ran:
//     build 89 (`2026-11-28-jit-trollstore-path`) still produced `AltServer.ServerError 11`
//     reports, i.e. `JITCapability.isJITAvailable` was false and the server path was taken.
//   * Round 18 removes that mechanism and implements the grant **inside the embedded server**,
//     which is what the user asked for: `task_for_pid` + `ptrace(PT_ATTACHEXC)` + `PT_DETACH`, the
//     same three calls TrollStore's own `RootHelper/jit.m` makes. The kernel sets `CS_DEBUGGED` on
//     the target and keeps it after the detach, which is what allows `mprotect(PROT_EXEC)`.
//
//  What that needs (and why the app is only able to do it when TrollStore installed it):
//
//   * `task_for_pid-allow` + `platform-application` in the app's entitlements. Both are in
//     AltStore-TrollStore.entitlements. `com.apple.private.cs.debugger` would be the other way,
//     but TrollStore's README lists it as *banned* on iOS 15+ A12+ devices — an app signed with it
//     crashes on launch — so it is deliberately absent.
//   * Developer Mode on iOS 16+ (`Settings → Privacy & Security → Developer Mode`).
//   * The target app must have `get-task-allow`; TrollStore installs everything with it, an app
//     installed with an Apple ID never has it.
//
//  Everything in this file is platform-independent so `swift test` can pin it on Linux; the
//  syscalls live in `AltStore/EmbeddedServer/OnDeviceJITAttacher.swift`.
//

import Foundation

public enum JITBackend: String, Codable, CaseIterable, Sendable {

    /// The embedded server performs `task_for_pid` + `ptrace(PT_ATTACHEXC)`/`PT_DETACH` on the
    /// target. Needs `task_for_pid-allow` in this app's entitlements.
    case serverAttach

    /// This app spawns a copy of itself whose only job is `ptrace(PT_TRACE_ME)`; the kernel then
    /// marks both processes `CS_DEBUGGED`. Only helps *this* process.
    case selfAttach

    /// `jbclient_platform_set_process_debugged` from libjailbreak: the jailbreak daemon runs the
    /// kernel's own `cs_allow_invalid()` for the pid, so JIT lands even when AMFI refused the
    /// attach. Needs a jailbroken device; no entitlement of ours is involved.
    case jailbreakBridge

    /// Nothing on this device can do it (e.g. the app was signed with a free Apple ID).
    case unavailable

    public var localizedTitle: String {
        switch self {
        case .serverAttach: return "the embedded AltServer"
        case .selfAttach: return "a self-attach"
        case .jailbreakBridge: return "the jailbreak"
        case .unavailable: return "nothing on this device"
        }
    }
}

public struct JITCapability: Equatable, Sendable {

    /// Kept for the Settings/diagnosis text: only a TrollStore install carries the entitlements
    /// the attach needs.
    public var isTrollStoreInstalled: Bool
    public var hasGetTaskAllow: Bool
    public var isSandboxed: Bool
    /// `csops(CS_OPS_STATUS) & CS_DEBUGGED` — true once something attached to this process.
    public var isDebugged: Bool
    /// `task_for_pid-allow` from our own entitlements: the one key that decides whether the
    /// embedded server can attach to another process at all.
    public var hasTaskForPidAllow: Bool
    /// `libjailbreak` is reachable and exposes `jbclient_platform_set_process_debugged` (round 20).
    public var hasJailbreakBridge: Bool

    public init(isTrollStoreInstalled: Bool = false,
                hasGetTaskAllow: Bool = false,
                isSandboxed: Bool = true,
                isDebugged: Bool = false,
                hasTaskForPidAllow: Bool = false,
                hasJailbreakBridge: Bool = false) {
        self.isTrollStoreInstalled = isTrollStoreInstalled
        self.hasGetTaskAllow = hasGetTaskAllow
        self.isSandboxed = isSandboxed
        self.isDebugged = isDebugged
        self.hasTaskForPidAllow = hasTaskForPidAllow
        self.hasJailbreakBridge = hasJailbreakBridge
    }

    /// Backends that can work here, best first.
    public var availableBackends: [JITBackend] {
        var backends: [JITBackend] = []
        if self.hasTaskForPidAllow {
            backends.append(.serverAttach)
        }
        // Self-attach is the fallback: it needs get-task-allow and no sandbox, and it cannot help
        // any process other than this one.
        if self.hasGetTaskAllow, !self.isSandboxed {
            backends.append(.selfAttach)
        }
        // Last because it is the only one that needs something outside the app; but it is also the
        // only one that works when AMFI refuses the attach on a jailbroken device.
        if self.hasJailbreakBridge {
            backends.append(.jailbreakBridge)
        }
        return backends.isEmpty ? [.unavailable] : backends
    }

    public var preferredBackend: JITBackend {
        self.availableBackends.first ?? .unavailable
    }

    public var isJITAvailable: Bool {
        self.preferredBackend != .unavailable
    }
}

public enum JITSupport {

    // MARK: csops flags

    /// `#define CS_DEBUGGED 0x10000000` (kern/cs_blobs.h). Set by the kernel once a debugger has
    /// attached — and it is the flag that makes `mprotect(PROT_EXEC)`/`MAP_JIT` legal.
    public static let csDebuggedFlag: UInt32 = 0x1000_0000
    /// `#define CS_HARD 0x00000100` — useful to tell "nothing checked" from "checked and clean".
    public static let csHardFlag: UInt32 = 0x0000_0100
    /// `CS_OPS_STATUS` (sys/codesign.h).
    public static let csOpsStatus: UInt32 = 0

    public static func isDebugged(csFlags: UInt32) -> Bool {
        (csFlags & self.csDebuggedFlag) == self.csDebuggedFlag
    }

    // MARK: ptrace requests

    /// `PT_ATTACHEXC` (sys/ptrace.h) — attach and deliver Mach exceptions instead of signals.
    /// This is what TrollStore's `jit.m` uses; it is also what lets the target keep running
    /// normally after the detach.
    public static let ptAttachEXC: Int32 = 14
    /// `PT_DETACH` (sys/ptrace.h). `CS_DEBUGGED` stays set afterwards — the flag is per-process,
    /// not per-attachment, and the kernel never clears it until the process exits.
    public static let ptDetach: Int32 = 11
    /// `PT_TRACE_ME` (sys/ptrace.h) — used by the self-attach child.
    public static let ptTraceMe: Int32 = 0

    /// Environment variable that tells the freshly spawned copy "you are the tracer child".
    public static let selfAttachMarker = "ALTSTORE_SELF_JIT_CHILD"

    /// Environment variable that tells a spawned copy of the app "you exist to be attached to".
    ///
    /// Round 21: the self-test needs a target whose signature we know, and the only such process on
    /// a stock device is a copy of this app (get-task-allow + platform-application + no sandbox).
    public static let jitProbeMarker = "ALTSTORE_JIT_PROBE_CHILD"

    // MARK: Process matching

    /// One row of `sysctl(KERN_PROC_ALL)`, kept free of platform types so it can be tested.
    public struct ProcessCandidate: Equatable, Sendable {
        public var pid: Int32
        public var name: String

        public init(pid: Int32, name: String) {
            self.pid = pid
            self.name = name
        }
    }

    /// `struct kinfo_proc.extern_proc.p_comm` is a 16-byte C string, i.e. 15 usable characters.
    /// `LiveContainer` fits; `AltStore` fits; anything longer arrives truncated and must still
    /// match, otherwise "Enable JIT" would answer "process not found" for a running app.
    public static let processNameLimit = 15

    /// Picks the process the server should attach to.
    ///
    /// Order: an explicit pid wins when it is in the list; then an exact (case-insensitive) name
    /// match; then the truncated-`p_comm` match. Deliberately *not* fuzzy beyond that: attaching
    /// to the wrong process would hand JIT to an app the user did not ask for.
    public static func matchProcess(name: String?,
                                    pid: Int32?,
                                    candidates: [ProcessCandidate]) -> ProcessCandidate? {
        if let pid, pid > 0, let match = candidates.first(where: { $0.pid == pid }) {
            return match
        }

        guard let name, !name.isEmpty else { return nil }

        if let exact = candidates.first(where: { $0.name.caseInsensitiveCompare(name) == .orderedSame }) {
            return exact
        }

        // Truncated match: only when the requested name is longer than what p_comm can hold, so a
        // short name can never accidentally match a different, longer process.
        guard name.count > self.processNameLimit else { return nil }
        let prefix = String(name.prefix(self.processNameLimit))
        return candidates.first(where: { $0.name.caseInsensitiveCompare(prefix) == .orderedSame })
    }

    // MARK: What the user is told

    /// One-line status for Settings.
    public static func statusLine(capability: JITCapability) -> String {
        if capability.isDebugged {
            return "JIT is enabled in this process (CS_DEBUGGED)."
        }
        if capability.isJITAvailable {
            return "JIT is not on yet — the embedded AltServer can attach to an app and turn it on."
        }
        return "This build cannot enable JIT by itself."
    }

    /// One line for the "Jailbreak bridge" row (round 20).
    /// Round 21: three answers, not two. A library that resolves without a jailbreak root used to be
    /// reported as "Available" while the same screen said "no jailbreak".
    public static func jailbreakBridgeLine(available: Bool, origin: String?, inactive: Bool = false) -> String {
        if available {
            let where_ = origin.map { " (" + $0 + ")" } ?? ""
            return "Available" + where_ + " — the last rung can mark an app debugged even when the "
                + "kernel refuses the attach."
        }

        if inactive {
            let where_ = origin.map { " (" + $0 + ")" } ?? ""
            return "Not usable" + where_ + " — the library is on disk but this device has no jailbreak "
                + "root, so nothing answers the call. Ignore this line: JIT does not need it."
        }

        return "Missing — no jailbreak on this device. Nothing else changes: the attach is the path, "
            + "and JIT is designed to work without a jailbreak."
    }

    /// Why nothing works, when nothing works.
    public static func unavailableReason(capability: JITCapability) -> String? {
        guard !capability.isJITAvailable else { return nil }

        if !capability.hasTaskForPidAllow {
            return "This build cannot attach to other processes: it has no task_for_pid-allow "
                + "entitlement. That key only survives on a TrollStore install "
                + "(AltStore-TrollStore.entitlements). A build signed with an Apple ID cannot do it."
        }
        return "This build has get-task-allow but runs inside the app sandbox, so it cannot attach "
            + "to itself. Install the TrollStore build instead."
    }

    /// What the server-side attach needs from the system and the user. Kept next to the code that
    /// uses it so the screen and the report cannot drift apart.
    public static let attachRequirements: [String] = [
        "AltStore must be installed by TrollStore: the attach needs task_for_pid-allow and "
            + "platform-application, which only a TrollStore install keeps.",
        "iOS 16 needs Developer Mode: Settings → Privacy & Security → Developer Mode → on, then restart.",
        "The app being enabled must have get-task-allow. Every app TrollStore installs has it; an "
            + "app installed with an Apple ID never does.",
        "JIT lasts until the app is quit. iOS does not keep it across launches."
    ]

    /// The honest limitation: certificates from a free Apple ID do not carry get-task-allow, so
    /// apps installed through Apple-signed provisioning profiles cannot get JIT this way.
    public static let provisioningProfileLimitation =
        "Apps installed through an Apple provisioning profile (free or paid developer account) cannot get "
        + "JIT on-device: their profile has no get-task-allow, and the attach needs it. For those, AltJIT "
        + "running on a Mac (or AltServer on a computer) is the only option."
}

/// The reason the last server-side attach failed, written by the request handler (which runs the
/// syscalls) and read by `EnableJITOperation` (which builds the user-facing message).
///
/// Why a store instead of the wire protocol: `ErrorResponse` can only carry an `ALTServerError`,
/// whose text for `.unknownRequest` is the famously unhelpful "AltServer does not support this
/// request." — the exact sentence in the round-16 and round-17 logs. Client and server live in the
/// same process here, so the detail can travel beside the response instead of inside it.
public final class JITAttachReportStore: @unchecked Sendable {

    public static let shared = JITAttachReportStore()

    private let lock = NSLock()
    private var _lastFailure: String?

    public init() {}

    public var lastFailure: String? {
        self.lock.lock()
        defer { self.lock.unlock() }
        return self._lastFailure
    }

    public func record(failure: String?) {
        self.lock.lock()
        self._lastFailure = failure
        self.lock.unlock()
    }
}
