//
//  JailbreakBridge.swift
//  AltStore (fork: embedded AltServer)
//
//  Pairing-free JIT fast path on actively jailbroken devices (Dopamine, Dopamine-roothide,
//  palera1n / rootless jailbreaks exporting `jbclient_platform_set_process_debugged`).
//
//  Important truthfulness rule: on semi-untethered jailbreaks (like Dopamine / Dopamine-roothide),
//  `libjailbreak.dylib` remains on disk inside `.jbroot-<16hex>/basebin/` or `/var/jb/basebin/`
//  even after rebooting into stock iOS. Therefore we do NOT declare the bridge active just
//  because `dlopen` finds the dylib — we also verify `jbclient_get_jbroot()` returns non-NULL
//  (confirming `launchd`'s `jbserver` is actively running in this boot session) and, after
//  calling `jbclient_platform_set_process_debugged(pid, true)`, the caller verifies `csops`
//  `CS_DEBUGGED`.
//

import Darwin
import Foundation

enum JailbreakBridge {

    enum State: Equatable {
        case available(libraryPath: String, jbRootPath: String?)
        case inactive(libraryPath: String, reason: String)
        case missing
    }

    struct MarkResult {
        var succeeded: Bool
        var returnCode: Int32
        var libraryPath: String?
        var detail: String

        var evidence: [String: String] {
            var dict: [String: String] = [
                "jit.jb.ok": String(self.succeeded),
                "jit.jb.rc": String(self.returnCode),
                "jit.jb.detail": self.detail
            ]
            if let libraryPath = self.libraryPath {
                dict["jit.jb.library"] = libraryPath
            }
            return dict
        }
    }

    private typealias SetProcessDebuggedFn = @convention(c) (UInt64, Bool) -> Int32
    private typealias GetJBRootFn = @convention(c) () -> UnsafePointer<CChar>?

    private static let lock = NSLock()
    private static var cachedState: State?
    private static var cachedHandle: UnsafeMutableRawPointer?
    private static var cachedSetDebugged: SetProcessDebuggedFn?

    // MARK: - Probing

    static var state: State {
        self.lock.lock()
        defer { self.lock.unlock() }
        return self.resolveLocked()
    }

    static var isAvailable: Bool {
        if case .available = self.state {
            return true
        }
        return false
    }

    static var stateName: String {
        switch self.state {
        case .available: return "available"
        case .inactive: return "inactive"
        case .missing: return "missing"
        }
    }

    static var summary: String {
        switch self.state {
        case .available(let path, let root):
            if let root, !root.isEmpty {
                return "Active (\(path), root \(root))"
            }
            return "Active (\(path))"
        case .inactive(let path, let reason):
            return "Inactive (\(path)): \(reason)"
        case .missing:
            return "Not installed (no libjailbreak found)"
        }
    }

    // MARK: - Action

    /// Requests the active jailbreak server (`jbserver` inside `launchd`) to set `CS_DEBUGGED`
    /// on `pid`. Callers must verify the target PID via `csops` afterwards.
    static func markDebugged(pid: Int32) -> MarkResult {
        guard pid > 0 else {
            return MarkResult(succeeded: false,
                              returnCode: -1,
                              libraryPath: nil,
                              detail: "Invalid pid \(pid).")
        }

        self.lock.lock()
        let currentState = self.resolveLocked()
        let fn = self.cachedSetDebugged
        self.lock.unlock()

        switch currentState {
        case .missing:
            return MarkResult(succeeded: false,
                              returnCode: -1,
                              libraryPath: nil,
                              detail: "libjailbreak.dylib not found.")

        case .inactive(let path, let reason):
            return MarkResult(succeeded: false,
                              returnCode: -1,
                              libraryPath: path,
                              detail: reason)

        case .available(let path, _):
            guard let fn else {
                return MarkResult(succeeded: false,
                                  returnCode: -1,
                                  libraryPath: path,
                                  detail: "jbclient_platform_set_process_debugged symbol missing.")
            }

            let rc = fn(UInt64(pid), true)
            if rc == 0 {
                return MarkResult(succeeded: true,
                                  returnCode: 0,
                                  libraryPath: path,
                                  detail: "jbclient_platform_set_process_debugged(\(pid), true) returned 0")
            }
            return MarkResult(succeeded: false,
                              returnCode: rc,
                              libraryPath: path,
                              detail: "jbclient_platform_set_process_debugged(\(pid), true) returned \(rc) (requires CS_PLATFORM_BINARY / active jbserver)")
        }
    }

    // MARK: - Private resolution

    private static func resolveLocked() -> State {
        if let existing = self.cachedState {
            // Re-probe inactive/missing states cleanly only if not yet resolved as available,
            // so booting/activating jailbreak later or checking live jbserver stays accurate.
            if case .available = existing {
                return existing
            }
        }

        let symbolName = "jbclient_platform_set_process_debugged"

        // 1. Check RTLD_DEFAULT first (if systemhook already mapped libjailbreak into this process).
        let rtldDefault = UnsafeMutableRawPointer(bitPattern: -2)
        if let sym = dlsym(rtldDefault, symbolName) {
            let fn = unsafeBitCast(sym, to: SetProcessDebuggedFn.self)
            let jbRoot = self.queryJBRoot(in: rtldDefault)
            if let jbRoot {
                let state = State.available(libraryPath: "RTLD_DEFAULT", jbRootPath: jbRoot)
                self.cachedSetDebugged = fn
                self.cachedState = state
                return state
            }
            // If `jbclient_get_jbroot` is present and returned NULL, do NOT cache as available.
            if dlsym(rtldDefault, "jbclient_get_jbroot") != nil {
                let state = State.inactive(libraryPath: "RTLD_DEFAULT",
                                           reason: "jbserver is not active in this boot session.")
                self.cachedState = state
                return state
            }
            let state = State.available(libraryPath: "RTLD_DEFAULT", jbRootPath: nil)
            self.cachedSetDebugged = fn
            self.cachedState = state
            return state
        }

        // 2. Search filesystem candidate paths (env, roothide .jbroot-*, rootless /var/jb, rootful).
        let fm = FileManager.default
        var firstFoundLibraryPath: String?

        for candidate in self.candidateLibraryPaths(fileManager: fm) where fm.fileExists(atPath: candidate) {
            if firstFoundLibraryPath == nil {
                firstFoundLibraryPath = candidate
            }

            guard let handle = dlopen(candidate, RTLD_NOW | RTLD_LOCAL) else {
                continue
            }
            guard let sym = dlsym(handle, symbolName) else {
                dlclose(handle)
                continue
            }

            let fn = unsafeBitCast(sym, to: SetProcessDebuggedFn.self)
            let hasGetJBRoot = dlsym(handle, "jbclient_get_jbroot") != nil
            let jbRoot = self.queryJBRoot(in: handle)

            if hasGetJBRoot && jbRoot == nil {
                // `libjailbreak` exists on disk, but `jbserver` in launchd is not active.
                dlclose(handle)
                let state = State.inactive(libraryPath: candidate,
                                           reason: "jbserver in launchd is inactive (device is not currently jailbroken).")
                self.cachedState = state
                return state
            }

            self.cachedHandle = handle
            self.cachedSetDebugged = fn
            let state = State.available(libraryPath: candidate, jbRootPath: jbRoot)
            self.cachedState = state
            return state
        }

        if let firstFoundLibraryPath {
            let state = State.inactive(libraryPath: firstFoundLibraryPath,
                                       reason: "Could not load jbclient_platform_set_process_debugged from \(firstFoundLibraryPath).")
            self.cachedState = state
            return state
        }

        let state = State.missing
        self.cachedState = state
        return state
    }

    private static func queryJBRoot(in handle: UnsafeMutableRawPointer?) -> String? {
        guard let sym = dlsym(handle, "jbclient_get_jbroot") else { return nil }
        let getRoot = unsafeBitCast(sym, to: GetJBRootFn.self)
        guard let cStr = getRoot() else { return nil }
        let root = String(cString: cStr)
        return root.isEmpty ? nil : root
    }

    static func candidateLibraryPaths(fileManager: FileManager = .default) -> [String] {
        var candidates: [String] = []
        var seen = Set<String>()

        func appendRoot(_ root: String) {
            let clean = root.hasSuffix("/") && root.count > 1 ? String(root.dropLast()) : root
            for rel in ["basebin/libjailbreak.dylib", "usr/lib/libjailbreak.dylib"] {
                let full = clean.isEmpty ? "/\(rel)" : "\(clean)/\(rel)"
                if seen.insert(full).inserted {
                    candidates.append(full)
                }
            }
        }

        let env = ProcessInfo.processInfo.environment
        for key in ["JB_ROOT_PATH", "JBROOT", "JailbreakRoot"] {
            if let root = env[key], !root.isEmpty {
                appendRoot(root)
            }
        }

        // Dopamine-roothide randomized `.jbroot-<16hex>` under `/var/containers/Bundle/Application`
        let containerRoot = TrollStoreHelperPlan.applicationContainerRoot
        if let entries = try? fileManager.contentsOfDirectory(atPath: containerRoot) {
            for entry in entries.sorted() where TrollStoreHelperPlan.isRoothideJailbreakRootDirectoryName(entry) {
                appendRoot(containerRoot + "/" + entry)
            }
        }

        // Standard rootless (`/var/jb`) and rootful (`/`) paths
        appendRoot("/var/jb")
        appendRoot("")
        return candidates
    }
}
