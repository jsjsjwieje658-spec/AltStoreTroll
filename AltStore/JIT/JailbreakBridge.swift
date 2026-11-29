//
//  JailbreakBridge.swift
//  AltStore
//
//  Round 20 — the third way to get `CS_DEBUGGED` onto another app, for devices that have one.
//
//  Why this exists (build 91's log, `uploads/AltStore-Diagnosis-1795934276.txt`):
//
//      jit.pid: 1949   jit.attempts: attachexc=0,attach=-1 errno=45
//      jit.csopsAfter: 0x22003005   jit.tracerCsops: 0x36003005
//
//  `ptrace` succeeded (the syscall returned 0, so `kauth_authorize_process(KAUTH_PROCESS_CANTRACE)`
//  said yes) but the target never got `CS_DEBUGGED`. Reading XNU explains it exactly: after a
//  successful attach the kernel calls `cs_allow_invalid(t)` (bsd/kern/mach_process.c), and that
//  function starts with
//
//      if (0 != mac_proc_check_run_cs_invalid(p)) return 0;   // bsd/kern/kern_cs.c
//
//  i.e. AMFI decides, silently, whether the target may run invalid pages. When it says no, ptrace
//  still returns success and nothing is marked — which is precisely what the log shows. The
//  entitlement that would change AMFI's answer is `com.apple.private.cs.debugger`, and that one is
//  not on the table here: opa334's TrollStore README lists it as banned on iOS 15+ A12+ ("apps
//  signed with them will crash on launch"), and it is a standing constraint of this fork not to use
//  it.
//
//  A jailbroken device does not need any of that. Dopamine ships libjailbreak, whose public client
//  call `jbclient_platform_set_process_debugged(pid, fullyDebugged)` asks the jailbreak daemon to
//  run the kernel's own `cs_allow_invalid(proc, true)` for that pid — the same three lines the
//  kernel runs after a debugger attach, executed by a process that is allowed to touch `p_csflags`.
//  That works for any app with `get-task-allow`, on any iOS version the jailbreak supports, and it
//  needs no entitlement of ours.
//
//  The bridge therefore only *looks* for that symbol; if the device is not jailbroken (or the
//  library is not reachable) every call returns a reason and the JIT ladder moves on. Nothing here
//  is linked at build time: `libjailbreak` is `dlopen`ed so the TrollStore-only build still starts
//  on a clean device.
//

import Foundation
import Darwin

enum JailbreakBridge {

    /// `int jbclient_platform_set_process_debugged(uint64_t pid, bool fullyDebugged)`
    /// (libjailbreak/src/jbclient_xpc.h).
    private typealias SetProcessDebuggedPointer = @convention(c) (UInt64, Bool) -> Int32

    private static let lock = NSLock()
    private static var resolved: (function: SetProcessDebuggedPointer, origin: String)?
    private static var attemptedResolution = false

    /// Where libjailbreak lives, most likely first.
    ///
    /// `/var/jb` is the rootless layout every modern jailbreak exposes; roothide randomises its
    /// root, so the environment variables it exports are consulted first and the randomised
    /// directory is only reached through them.
    private static var candidateOrigins: [String] {
        var origins: [String] = []

        // Already loaded into this process (roothide injects its helper into every app)?
        origins.append("rtld-default")

        for variable in ["JB_ROOT_PATH", "JBROOT", "JailbreakRoot"] {
            if let root = ProcessInfo.processInfo.environment[variable], !root.isEmpty {
                origins.append(root.hasSuffix("/") ? root + "usr/lib/libjailbreak.dylib"
                                                   : root + "/usr/lib/libjailbreak.dylib")
            }
        }

        origins.append("/var/jb/usr/lib/libjailbreak.dylib")
        origins.append("/usr/lib/libjailbreak.dylib")
        origins.append("/var/jb/basebin/libjailbreak.dylib")

        return origins
    }

    private static func resolve() -> (function: SetProcessDebuggedPointer, origin: String)? {
        self.lock.lock()
        defer { self.lock.unlock() }

        if let resolved { return resolved }
        guard !self.attemptedResolution else { return nil }
        self.attemptedResolution = true

        let symbolName = "jbclient_platform_set_process_debugged"

        for origin in self.candidateOrigins {
            let handle: UnsafeMutableRawPointer?
            if origin == "rtld-default" {
                // `RTLD_DEFAULT` is -2; a plain `dlsym` against it finds a symbol that is already
                // mapped into the process without loading anything new.
                handle = UnsafeMutableRawPointer(bitPattern: -2)
            } else {
                handle = dlopen(origin, RTLD_NOW)
            }

            guard let handle, let symbol = dlsym(handle, symbolName) else {
                if origin != "rtld-default", let handle {
                    dlclose(handle)
                }
                continue
            }

            let function = unsafeBitCast(symbol, to: SetProcessDebuggedPointer.self)
            self.resolved = (function, origin)
            return self.resolved
        }

        return nil
    }

    // MARK: - What the UI and the report ask

    /// The honest three-way answer, because build 92's log said `jit.jailbreak: available` and
    /// `jit.jailbreakReason: no jailbreak` in the same report.
    ///
    /// Resolving the symbol proves only that *something* exports it. Dopamine's app bundle and its
    /// pre-jailbreak files keep a copy of libjailbreak on disk that any process can `dlopen`, so a
    /// phone that was never jailbroken — or was jailbroken and then rebooted — resolves the symbol
    /// and still has no daemon to ask. The difference is whether a jailbreak root exists:

    enum State: Equatable {
        /// A jailbreak root is present and the debugged call resolved: the last rung can work.
        case available(origin: String)
        /// The library resolved but no jailbreak root exists: nothing will answer the call.
        case inactive(origin: String)
        /// No library at all.
        case missing
    }

    static var state: State {
        guard let resolved = self.resolve() else { return .missing }
        guard self.jailbreakRoot != nil else { return .inactive(origin: resolved.origin) }
        return .available(origin: resolved.origin)
    }

    /// True only when the call can actually reach a daemon — not merely when the symbol exists.
    static var isAvailable: Bool {
        if case .available = self.state { return true }
        return false
    }

    /// True when a library was found but there is no jailbreak to talk to (the build 92 situation).
    static var isInactive: Bool {
        if case .inactive = self.state { return true }
        return false
    }

    /// One word for the diagnosis report: `available`, `inactive` or `missing`.
    static var stateName: String {
        switch self.state {
        case .available: return "available"
        case .inactive: return "inactive"
        case .missing: return "missing"
        }
    }

    /// Where a running jailbreak would live, or nil when there is none.
    ///
    /// Rootless (`/var/jb`) and rootful (`/`) layouts are both accepted; roothide publishes its
    /// randomised root through the environment variables read above.
    private static var jailbreakRoot: String? {
        for variable in ["JB_ROOT_PATH", "JBROOT", "JailbreakRoot"] {
            if let root = ProcessInfo.processInfo.environment[variable], !root.isEmpty {
                return root
            }
        }

        for path in ["/var/jb/usr/lib/libjailbreak.dylib",
                     "/var/jb/basebin/jbctl",
                     "/var/jb/Applications/Sileo.app",
                     "/usr/lib/libjailbreak.dylib"]
        {
            if FileManager.default.fileExists(atPath: path) {
                return (path as NSString).deletingLastPathComponent
            }
        }

        return nil
    }

    /// Where the symbol came from (`/var/jb/usr/lib/libjailbreak.dylib`, …), or nil.
    static var origin: String? {
        self.resolve()?.origin
    }

    // MARK: - Doing it

    /// Asks the jailbreak daemon to mark `pid` debugged. Returns nil on success, else the reason.
    ///
    /// The caller still verifies with `csops`: this only *asks*. A jailbreak that refuses (roothide
    /// builds differ) must not be reported as a working JIT path.
    static func markDebugged(pid: Int32) -> String? {
        guard pid > 0 else { return "No pid to mark." }

        guard let resolved = self.resolve() else {
            return "libjailbreak is not reachable (no jailbreak on this device, or the symbol is missing)."
        }

        if self.jailbreakRoot == nil {
            return "libjailbreak resolved from " + resolved.origin + ", but there is no jailbreak root on "
                + "this device, so no daemon can answer it. Nothing on the jailbreak rung is expected to work."
        }

        let result = resolved.function(UInt64(pid), true)
        if result == 0 {
            ServerActivityLog.shared.append(category: "jit",
                                            message: "libjailbreak marked pid " + String(pid)
                                                + " debugged (" + resolved.origin + ")")
            return nil
        }

        return "libjailbreak refused to mark pid \(pid) debugged (returned \(result))."
    }
}
