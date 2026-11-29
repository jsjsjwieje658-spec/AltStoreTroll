//
//  TrollStoreJIT.swift
//  AltStore (fork: embedded AltServer)
//
//  Round 23 — the rung that actually works on this device.
//
//  Build 94's self-test finally settled *who* refuses JIT here. It attaches to a copy of AltStore
//  (a process that certainly carries get-task-allow, platform-application and no sandbox) and the
//  kernel accepts the attach — `attach=0` — and still returns
//
//      csops = 0x26003005      (CS_DEBUGGED, 0x10000000, missing)
//
//  while AltStore itself runs with 0x36003005, i.e. *with* CS_DEBUGGED. So the syscall sequence is
//  right, the target's signature is right, and the kernel still will not grant the bit to a process
//  that attaches from the app's own uid: AMFI's `proc_check_run_cs_invalid` answers "no" and
//  `cs_allow_invalid()` returns silently (bsd/kern/kern_cs.c).
//
//  The missing variable is **privilege**, not entitlements. TrollStore does not enable JIT from its
//  app process either — it does this (TSApplicationsManager.m):
//
//      - (int)enableJITForBundleID:(NSString *)appId
//      {
//          return spawnRoot(rootHelperPath(), @[@"enable-jit", appId], nil, nil);
//      }
//
//  and `spawnRoot` (Shared/TSUtil.m) is a `posix_spawn` with a **persona override**:
//
//      posix_spawnattr_set_persona_np(&attr, 99, POSIX_SPAWN_PERSONA_FLAGS_OVERRIDE);
//      posix_spawnattr_set_persona_uid_np(&attr, 0);
//      posix_spawnattr_set_persona_gid_np(&attr, 0);
//
//  i.e. TrollStore.app (which carries `com.apple.private.persona-mgmt`) launches
//  `TrollStore.app/trollstorehelper` **as root**, and the helper's `enable-jit` command runs
//  `ptrace(PT_ATTACHEXC)` / `PT_DETACH` as uid 0 (RootHelper/jit.m, RootHelper/main.m). Root passes
//  AMFI's unrestricted-debugging path, which is why TrollStore's own "Open with JIT" works on stock
//  iOS while the same three syscalls from the app process do not.
//
//  So this file does exactly what TrollStore does — no URL scheme (the fork is not allowed to use
//  `apple-magnifier://enable-jit`, and does not need to: the helper is a binary we can spawn), no
//  jailbreak, no banned entitlement. The only new entitlement is `com.apple.private.persona-mgmt`,
//  which TrollStore.app itself carries:
//
//      TrollStore.app/trollstorehelper enable-jit <bundle id>
//
//  The helper is the *standalone* build: RootHelper/jit.m compiles `enableJIT` away only under
//  `EMBEDDED_ROOT_HELPER`, which is used for the helper embedded in the persistence-helper app, not
//  for this binary. Its `main` refuses to run unless `getuid() == 0`, which is the check that proves
//  the persona override worked: a helper launched without it exits -1 immediately.
//

import Darwin
import Foundation

enum TrollStoreJIT {

    /// `POSIX_SPAWN_PERSONA_FLAGS_OVERRIDE` (spawn_private.h) — replace, do not inherit, the persona.
    private static let personaFlagsOverride: UInt32 = 1
    /// The persona TrollStore uses for its root helper.
    private static let personaID: UInt32 = 99

    // The persona attributes are private in the SDK but exported by libsystem, and they are the
    // entire mechanism — `posix_spawn` has no public way to start a child as uid 0.
    @_silgen_name("posix_spawnattr_set_persona_np")
    private static func setPersonaNP(_ attributes: UnsafeMutableRawPointer?, _ persona: UInt32, _ flags: UInt32) -> Int32

    @_silgen_name("posix_spawnattr_set_persona_uid_np")
    private static func setPersonaUIDNP(_ attributes: UnsafeMutableRawPointer?, _ uid: uid_t) -> Int32

    @_silgen_name("posix_spawnattr_set_persona_gid_np")
    private static func setPersonaGIDNP(_ attributes: UnsafeMutableRawPointer?, _ gid: gid_t) -> Int32

    struct Result {
        /// The helper's exit status, or a negative value of our own when it never ran.
        var exitCode: Int32
        /// What the helper printed (it logs its argv, which is how a wrong helper is spotted).
        var output: String
        var helperPath: String?
        /// Set when the spawn itself failed (no helper, no persona entitlement, …).
        var launchError: String?

        var didLaunch: Bool { self.launchError == nil }
        var isSuccess: Bool { self.didLaunch && self.exitCode == 0 }

        var summary: String {
            if let launchError {
                return "TrollStore helper: " + launchError
            }
            if self.exitCode == 0 {
                return "TrollStore helper enabled JIT (exit 0)"
            }
            if self.exitCode == -1 {
                return "TrollStore helper exited -1 — it did not run as root (persona override refused) "
                    + "or this is the embedded helper build, which has the JIT command compiled out"
            }
            return "TrollStore helper exited " + String(self.exitCode)
        }

        var evidence: [String: String] {
            var evidence: [String: String] = [
                "jit.helper.exit": self.didLaunch ? String(self.exitCode) : "not-launched",
                "jit.helper.path": self.helperPath.map { URL(fileURLWithPath: $0).lastPathComponent } ?? "missing"
            ]
            if let launchError {
                evidence["jit.helper.error"] = String(launchError.prefix(160))
            }
            return evidence
        }
    }

    /// True when a helper that can take `enable-jit` was found.
    static var isAvailable: Bool {
        TrollStoreHelperRunner.locateHelper() != nil
    }

    static var helperPath: String? {
        TrollStoreHelperRunner.locateHelper()?.path
    }

    /// Asks TrollStore's root helper to attach/detach the app with that bundle identifier.
    ///
    /// Blocking for ~0.2 s (the helper sleeps 100 ms between attach and detach). Call it off the
    /// main thread, then **verify with csops**: the helper's exit code only means the syscalls were
    /// accepted, exactly like our own attach.
    @discardableResult
    static func enableJIT(bundleIdentifier: String) -> Result {
        guard !bundleIdentifier.isEmpty else {
            return Result(exitCode: Int32.min, output: "", helperPath: nil,
                          launchError: "no bundle identifier for the target")
        }

        guard let helperURL = TrollStoreHelperRunner.locateHelper() else {
            return Result(exitCode: Int32.min, output: "", helperPath: nil,
                          launchError: "TrollStore.app/trollstorehelper was not found (is TrollStore still installed?)")
        }

        let result = self.spawnAsRoot(path: helperURL.path, arguments: ["enable-jit", bundleIdentifier])

        OperationJournalRecorder.shared.note("jit-helper", result.summary)
        ServerActivityLog.shared.append(category: "jit",
                                        message: "TrollStore helper enable-jit "
                                            + bundleIdentifier + ": " + result.summary)

        return result
    }

    // MARK: - Spawning

    /// `spawnRoot` from TrollStore's Shared/TSUtil.m, in Swift: posix_spawn with a root persona,
    /// output redirected to a temp file so the helper's own log reaches the diagnosis report.
    private static func spawnAsRoot(path: String, arguments: [String]) -> Result {
        let fileManager = FileManager.default
        let outputURL = fileManager.temporaryDirectory
            .appendingPathComponent("trollstore-enable-jit-\(UUID().uuidString).log")
        defer { try? fileManager.removeItem(at: outputURL) }

        var fileActions: posix_spawn_file_actions_t?
        posix_spawn_file_actions_init(&fileActions)
        defer { posix_spawn_file_actions_destroy(&fileActions) }

        let outputFD = open(outputURL.path, O_WRONLY | O_CREAT | O_TRUNC, 0o644)
        guard outputFD >= 0 else {
            return Result(exitCode: Int32.min, output: "", helperPath: path,
                          launchError: "could not create the helper log (errno \(errno))")
        }
        defer { close(outputFD) }

        posix_spawn_file_actions_adddup2(&fileActions, outputFD, STDOUT_FILENO)
        posix_spawn_file_actions_adddup2(&fileActions, outputFD, STDERR_FILENO)

        var attributes: posix_spawnattr_t?
        posix_spawnattr_init(&attributes)
        defer { posix_spawnattr_destroy(&attributes) }

        var personaFailure: Int32 = 0
        withUnsafeMutablePointer(to: &attributes) { pointer in
            let raw = UnsafeMutableRawPointer(pointer)
            personaFailure = Self.setPersonaNP(raw, Self.personaID, Self.personaFlagsOverride)
            if personaFailure == 0 {
                personaFailure = Self.setPersonaUIDNP(raw, 0)
            }
            if personaFailure == 0 {
                personaFailure = Self.setPersonaGIDNP(raw, 0)
            }
        }

        guard personaFailure == 0 else {
            return Result(exitCode: Int32.min, output: "", helperPath: path,
                          launchError: "the persona override was refused (errno \(personaFailure)) — this build "
                              + "needs com.apple.private.persona-mgmt, which TrollStore grants automatically")
        }

        // argv[0] must be the helper's own path, and envp must never be NULL.
        var argv: [UnsafeMutablePointer<CChar>?] = ([path] + arguments).map { strdup($0) }
        var envp: [UnsafeMutablePointer<CChar>?] = ProcessInfo.processInfo.environment.map {
            strdup("\($0.key)=\($0.value)")
        }
        defer {
            for pointer in argv where pointer != nil { free(pointer!) }
            for pointer in envp where pointer != nil { free(pointer!) }
        }
        argv.append(nil)
        envp.append(nil)

        var pid: pid_t = 0
        let spawnStatus = argv.withUnsafeMutableBufferPointer { argvBuffer in
            envp.withUnsafeMutableBufferPointer { envpBuffer in
                withUnsafeMutablePointer(to: &attributes) { attributesPointer in
                    posix_spawn(&pid,
                                path,
                                &fileActions,
                                attributesPointer,
                                argvBuffer.baseAddress,
                                envpBuffer.baseAddress)
                }
            }
        }

        let output = self.readTail(of: outputURL, maxBytes: 2048)

        guard spawnStatus == 0 else {
            return Result(exitCode: Int32.min, output: output, helperPath: path,
                          launchError: "posix_spawn failed (\(String(cString: strerror(spawnStatus))))")
        }

        var status: Int32 = 0
        var waited: pid_t
        repeat {
            waited = waitpid(pid, &status, 0)
        } while waited == -1 && errno == EINTR

        guard waited == pid else {
            return Result(exitCode: Int32.min, output: output, helperPath: path,
                          launchError: "waitpid failed (errno \(errno))")
        }

        let signal = status & 0x7f
        guard signal == 0 else {
            return Result(exitCode: Int32.min, output: output, helperPath: path,
                          launchError: "the helper was killed by signal \(signal)")
        }

        return Result(exitCode: (status >> 8) & 0xff,
                      output: self.readTail(of: outputURL, maxBytes: 2048),
                      helperPath: path,
                      launchError: nil)
    }

    private static func readTail(of url: URL, maxBytes: Int) -> String {
        guard let handle = try? FileHandle(forReadingFrom: url) else { return "" }
        defer { try? handle.close() }

        let size = (try? handle.seekToEnd()) ?? 0
        let offset = size > UInt64(maxBytes) ? size - UInt64(maxBytes) : 0
        try? handle.seek(toOffset: offset)

        let data = (try? handle.readToEnd()) ?? Data()
        return String(decoding: data, as: UTF8.self)
            .replacingOccurrences(of: "\0", with: "")
            .trimmingCharacters(in: .whitespacesAndNewlines)
    }
}
