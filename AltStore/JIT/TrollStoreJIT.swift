//
//  TrollStoreJIT.swift
//  AltStore (fork: embedded AltServer)
//
//  Pairing-free JIT fast path via TrollStore / TrollStoreLite's root helper:
//
//      posix_spawn(trollstorehelper, ["trollstorehelper", "enable-jit", bundleIdentifier])
//
//  `trollstorehelper` (`opa334/TrollStore/RootHelper/jit.m`) resolves the app's PID via
//  RunningBoardServices (`RBSProcessPredicate`) and toggles `CS_DEBUGGED` using
//  `ptrace(PT_ATTACHEXC)` + `PT_DETACH` as root (`uid 0`), needing zero pairing files,
//  zero local VPN, and zero Developer Disk Image.
//
//  Spawning strategy:
//    1. Locate `trollstorehelper` across classic TrollStore (`/Applications`, container UUID),
//       rootless TrollStoreLite (`/var/jb/Applications/TrollStoreLite.app`), and
//       Dopamine-roothide (`.jbroot-<16hex>/Applications/TrollStoreLite.app`).
//    2. Try `posix_spawn` with root persona (`POSIX_SPAWN_PERSONA_FLAGS_OVERRIDE`, uid 0 / gid 0)
//       using `com.apple.private.persona-mgmt` when available.
//    3. If the persona spawn fails with an error (e.g. `EPERM` on some kernels) or returns
//       `-1` (255), fall back once to a plain `posix_spawn` so setuid (`04755`) helpers still run.
//

import Darwin
import Foundation

enum TrollStoreJIT {

    struct Result {
        var succeeded: Bool
        var helperPath: String?
        var exitCode: Int32?
        var spawnError: Int32?
        var usedPersonaOverride: Bool
        var output: String
        var summary: String

        var evidence: [String: String] {
            var dict: [String: String] = [
                "jit.helper.ok": String(self.succeeded),
                "jit.helper.persona": String(self.usedPersonaOverride),
                "jit.helper.summary": self.summary
            ]
            if let helperPath = self.helperPath {
                dict["jit.helper.path"] = helperPath
            }
            if let exitCode = self.exitCode {
                dict["jit.helper.exit"] = String(exitCode)
            }
            if let spawnError = self.spawnError {
                dict["jit.helper.errno"] = String(spawnError)
            }
            if !self.output.isEmpty {
                dict["jit.helper.output"] = self.output
            }
            return dict
        }
    }

    // MARK: - Discovery

    static var helperURL: URL? {
        TrollStoreHelperRunner.locateHelper()
    }

    static var helperPath: String? {
        self.helperURL?.path
    }

    static var isAvailable: Bool {
        self.helperURL != nil
    }

    // MARK: - Invocation

    /// Asks `trollstorehelper enable-jit <bundleIdentifier>` to mark all running processes
    /// matching `bundleIdentifier` debuggable. Never throws; captures exact status for fallback.
    static func enableJIT(bundleIdentifier: String) -> Result {
        guard !bundleIdentifier.isEmpty else {
            return Result(succeeded: false,
                          helperPath: nil,
                          exitCode: nil,
                          spawnError: nil,
                          usedPersonaOverride: false,
                          output: "",
                          summary: "Missing bundle identifier for trollstorehelper enable-jit.")
        }

        guard let helper = self.helperURL else {
            let tried = TrollStoreHelperRunner.candidateHelperPaths().joined(separator: ", ")
            return Result(succeeded: false,
                          helperPath: nil,
                          exitCode: nil,
                          spawnError: nil,
                          usedPersonaOverride: false,
                          output: "",
                          summary: "trollstorehelper not found (checked: \(tried.isEmpty ? "none" : tried)).")
        }

        // First attempt: persona override uid 0 (standard TrollStore spawnRoot pattern).
        let personaAttempt = self.spawnHelper(at: helper.path,
                                              bundleIdentifier: bundleIdentifier,
                                              useRootPersona: true)
        if personaAttempt.succeeded {
            return personaAttempt
        }

        // Second attempt: plain posix_spawn (relies on setuid bit 04755 when persona SPI returns EPERM).
        let shouldRetryWithoutPersona = personaAttempt.spawnError != nil || personaAttempt.exitCode == 255 || personaAttempt.exitCode == -1
        if shouldRetryWithoutPersona {
            let plainAttempt = self.spawnHelper(at: helper.path,
                                                bundleIdentifier: bundleIdentifier,
                                                useRootPersona: false)
            if plainAttempt.succeeded {
                return plainAttempt
            }

            let combinedSummary = "persona=(\(personaAttempt.summary)); setuid=(\(plainAttempt.summary))"
            return Result(succeeded: false,
                          helperPath: helper.path,
                          exitCode: plainAttempt.exitCode ?? personaAttempt.exitCode,
                          spawnError: plainAttempt.spawnError ?? personaAttempt.spawnError,
                          usedPersonaOverride: false,
                          output: plainAttempt.output.isEmpty ? personaAttempt.output : plainAttempt.output,
                          summary: combinedSummary)
        }

        return personaAttempt
    }

    // MARK: - Private posix_spawn plumbing

    private typealias SetPersonaNP = @convention(c) (UnsafeMutablePointer<posix_spawnattr_t?>, uid_t, UInt32, uid_t, gid_t, UnsafeMutableRawPointer?) -> Int32
    private typealias SetPersonaUIDNP = @convention(c) (UnsafeMutablePointer<posix_spawnattr_t?>, uid_t) -> Int32
    private typealias SetPersonaGIDNP = @convention(c) (UnsafeMutablePointer<posix_spawnattr_t?>, gid_t) -> Int32

    private static let personaOverrideFlag: UInt32 = 1 << 0 // POSIX_SPAWN_PERSONA_FLAGS_OVERRIDE
    private static let personaSystemID: uid_t = 99

    private static func spawnHelper(at path: String,
                                    bundleIdentifier: String,
                                    useRootPersona: Bool) -> Result {
        let outputURL = FileManager.default.temporaryDirectory
            .appendingPathComponent("trollstore-jit-\(UUID().uuidString).log")
        defer { try? FileManager.default.removeItem(at: outputURL) }

        var fileActions: posix_spawn_file_actions_t?
        posix_spawn_file_actions_init(&fileActions)
        defer { posix_spawn_file_actions_destroy(&fileActions) }

        let outFD = open(outputURL.path, O_WRONLY | O_CREAT | O_TRUNC, 0o644)
        if outFD >= 0 {
            posix_spawn_file_actions_adddup2(&fileActions, outFD, STDOUT_FILENO)
            posix_spawn_file_actions_adddup2(&fileActions, outFD, STDERR_FILENO)
        }
        defer {
            if outFD >= 0 { close(outFD) }
        }

        var attr: posix_spawnattr_t?
        var attrInitialized = false
        var actuallyUsedPersona = false
        if useRootPersona {
            if posix_spawnattr_init(&attr) == 0 {
                attrInitialized = true
                if let sym = dlsym(UnsafeMutableRawPointer(bitPattern: -2), "posix_spawnattr_set_persona_np") {
                    let setPersona = unsafeBitCast(sym, to: SetPersonaNP.self)
                    if setPersona(&attr, Self.personaSystemID, Self.personaOverrideFlag, 0, 0, nil) == 0 {
                        actuallyUsedPersona = true
                        if let uidSym = dlsym(UnsafeMutableRawPointer(bitPattern: -2), "posix_spawnattr_set_persona_uid_np") {
                            let setUID = unsafeBitCast(uidSym, to: SetPersonaUIDNP.self)
                            _ = setUID(&attr, 0)
                        }
                        if let gidSym = dlsym(UnsafeMutableRawPointer(bitPattern: -2), "posix_spawnattr_set_persona_gid_np") {
                            let setGID = unsafeBitCast(gidSym, to: SetPersonaGIDNP.self)
                            _ = setGID(&attr, 0)
                        }
                    }
                }
            }
        }
        defer {
            if attrInitialized { posix_spawnattr_destroy(&attr) }
        }

        let binaryName = URL(fileURLWithPath: path).lastPathComponent
        let arguments = [binaryName.isEmpty ? TrollStoreHelperPlan.helperFileName : binaryName, "enable-jit", bundleIdentifier]
        var argv: [UnsafeMutablePointer<CChar>?] = arguments.map { strdup($0) }
        var envp: [UnsafeMutablePointer<CChar>?] = ProcessInfo.processInfo.environment.map {
            strdup("\($0.key)=\($0.value)")
        }
        argv.append(nil)
        envp.append(nil)
        defer {
            argv.forEach { free($0) }
            envp.forEach { free($0) }
        }

        var childPID: pid_t = 0
        let spawnRc = argv.withUnsafeMutableBufferPointer { argvBuf in
            envp.withUnsafeMutableBufferPointer { envpBuf in
                if attrInitialized {
                    return posix_spawn(&childPID,
                                       path,
                                       &fileActions,
                                       &attr,
                                       argvBuf.baseAddress,
                                       envpBuf.baseAddress)
                } else {
                    return posix_spawn(&childPID,
                                       path,
                                       &fileActions,
                                       nil,
                                       argvBuf.baseAddress,
                                       envpBuf.baseAddress)
                }
            }
        }

        guard spawnRc == 0 else {
            return Result(succeeded: false,
                          helperPath: path,
                          exitCode: nil,
                          spawnError: spawnRc,
                          usedPersonaOverride: actuallyUsedPersona,
                          output: "",
                          summary: "posix_spawn errno \(spawnRc) (\(String(cString: strerror(spawnRc))))")
        }

        var status: Int32 = 0
        var waited: pid_t = -1
        repeat {
            waited = waitpid(childPID, &status, 0)
        } while waited == -1 && errno == EINTR

        let output = self.readOutput(at: outputURL)

        guard waited == childPID else {
            let err = errno
            return Result(succeeded: false,
                          helperPath: path,
                          exitCode: nil,
                          spawnError: err,
                          usedPersonaOverride: actuallyUsedPersona,
                          output: output,
                          summary: "waitpid errno \(err)")
        }

        let signal = status & 0x7f
        if signal != 0 {
            return Result(succeeded: false,
                          helperPath: path,
                          exitCode: nil,
                          spawnError: nil,
                          usedPersonaOverride: actuallyUsedPersona,
                          output: output,
                          summary: "killed by signal \(signal)")
        }

        let rawByte = (status >> 8) & 0xff
        // WEXITSTATUS is unsigned 8-bit (`255` == `(uint8_t)-1` from helper)
        let exitCode: Int32 = rawByte == 255 ? -1 : rawByte

        if exitCode == 0 {
            return Result(succeeded: true,
                          helperPath: path,
                          exitCode: 0,
                          spawnError: nil,
                          usedPersonaOverride: actuallyUsedPersona,
                          output: output,
                          summary: "trollstorehelper enable-jit \(bundleIdentifier) exited 0")
        }

        let extra = output.isEmpty ? "" : " — \(output)"
        return Result(succeeded: false,
                      helperPath: path,
                      exitCode: exitCode,
                      spawnError: nil,
                      usedPersonaOverride: actuallyUsedPersona,
                      output: output,
                      summary: "exit \(exitCode)\(extra)")
    }

    private static func readOutput(at url: URL) -> String {
        guard let data = try? Data(contentsOf: url), !data.isEmpty else { return "" }
        return String(decoding: data.suffix(2048), as: UTF8.self)
            .replacingOccurrences(of: "\0", with: "")
            .trimmingCharacters(in: .whitespacesAndNewlines)
    }
}
