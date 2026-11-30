//
//  TrollStoreJIT.swift
//  AltStore (fork: embedded AltServer)
//
//  Pairing-free Mechanism 1 JIT fast path:
//
//    1. In-app TrollStore-style root JIT helper (`--altstore-jit-helper`):
//       AltStore spawns its own executable (`Bundle.main.executablePath`) with Darwin persona 99
//       (`POSIX_SPAWN_PERSONA_FLAGS_OVERRIDE`, uid 0 / gid 0) using `com.apple.private.persona-mgmt`
//       (automatically fixed up on iOS 17.6+ Dopamine-roothide by `jbclient_persona_fix`).
//       The pre-UIKit child (`AltStore/main.swift`) resolves target PIDs via `sysctl(KERN_PROC_ALL)`
//       + `proc_pidpath` (with optional `RBSProcessPredicate` fallback) and performs
//       `ptrace(PT_ATTACHEXC)` + `usleep(100_000)` + `ptrace(PT_DETACH)` as root (`uid 0`),
//       requiring no external `TrollStore.app` / `trollstorehelper` binary on device.
//
//    2. External `trollstorehelper enable-jit <bundleID>` fallback:
//       When present (classic TrollStore, rootless `/var/jb`, or Dopamine-roothide `.jbroot-*`),
//       tried automatically if the in-app root helper could not elevate or attach, with persona 99
//       first and plain setuid `posix_spawn` fallback.
//

import Darwin
import Foundation
import ObjectiveC.runtime

enum TrollStoreJIT {

    enum Source: String {
        case inAppRootHelper = "inAppRootHelper"
        case externalTrollStoreHelper = "trollstoreHelper"
        case none = "none"
    }

    struct Result {
        var succeeded: Bool
        var source: Source
        var helperPath: String?
        var exitCode: Int32?
        var spawnError: Int32?
        var usedPersonaOverride: Bool
        var output: String
        var summary: String

        var evidence: [String: String] {
            var dict: [String: String] = [
                "jit.helper.ok": String(self.succeeded),
                "jit.helper.source": self.source.rawValue,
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

    // MARK: - Discovery & Capabilities

    static var helperURL: URL? {
        TrollStoreHelperRunner.locateHelper()
    }

    static var helperPath: String? {
        self.helperURL?.path
    }

    static var hasExternalHelper: Bool {
        self.helperURL != nil
    }

    /// True when this binary carries `com.apple.private.persona-mgmt` (or is an unsandboxed
    /// TrollStore install) and can spawn `--altstore-jit-helper` with root persona `99` / `uid 0`.
    static var canUseInAppRootHelper: Bool {
        guard Bundle.main.executablePath != nil else { return false }
        if EntitlementReader.hasEntitlement(ReadinessEntitlements.personaMgmt) {
            return true
        }
        return LocalAppInstaller.trollStoreEnvironment.isInstalledByTrollStore
            && EntitlementReader.hasEntitlement(ReadinessEntitlements.noSandbox)
    }

    static var isAvailable: Bool {
        self.canUseInAppRootHelper || self.hasExternalHelper
    }

    // MARK: - Invocation

    /// Grants `CS_DEBUGGED` using Mechanism 1 (in-app root JIT helper first, then external
    /// `trollstorehelper` fallback when installed). Never throws; captures full status for Mechanism 2.
    static func enableJIT(bundleIdentifier: String,
                          targetPID: Int32? = nil,
                          executableName: String? = nil) -> Result {
        var inAppFailure: Result?

        if self.canUseInAppRootHelper, let selfExecutable = Bundle.main.executablePath {
            var helperArgs = [
                URL(fileURLWithPath: selfExecutable).lastPathComponent,
                JITSupport.inAppRootJITArgument
            ]
            if !bundleIdentifier.isEmpty {
                helperArgs.append(contentsOf: ["--bundle-id", bundleIdentifier])
            }
            if let targetPID, targetPID > 1 {
                helperArgs.append(contentsOf: ["--pid", String(targetPID)])
            }
            if let executableName, !executableName.isEmpty {
                helperArgs.append(contentsOf: ["--executable-name", executableName])
            }

            let attempt = self.spawnHelper(at: selfExecutable,
                                           arguments: helperArgs,
                                           source: .inAppRootHelper,
                                           useRootPersona: true,
                                           successDescription: "in-app root JIT (\(bundleIdentifier.isEmpty ? (executableName ?? "pid \(targetPID ?? -1)") : bundleIdentifier)) exited 0")
            if attempt.succeeded {
                return attempt
            }
            inAppFailure = attempt
        }

        guard let helper = self.helperURL else {
            if let inAppFailure {
                return inAppFailure
            }
            let tried = TrollStoreHelperRunner.candidateHelperPaths().joined(separator: ", ")
            return Result(succeeded: false,
                          source: .none,
                          helperPath: nil,
                          exitCode: nil,
                          spawnError: nil,
                          usedPersonaOverride: false,
                          output: "",
                          summary: "Neither persona-mgmt in-app root JIT nor trollstorehelper is available (checked: \(tried.isEmpty ? "none" : tried)).")
        }

        guard !bundleIdentifier.isEmpty else {
            return inAppFailure ?? Result(succeeded: false,
                                          source: .externalTrollStoreHelper,
                                          helperPath: helper.path,
                                          exitCode: nil,
                                          spawnError: nil,
                                          usedPersonaOverride: false,
                                          output: "",
                                          summary: "Missing bundle identifier for trollstorehelper enable-jit.")
        }

        let helperName = URL(fileURLWithPath: helper.path).lastPathComponent
        let externalArgs = [helperName.isEmpty ? TrollStoreHelperPlan.helperFileName : helperName, "enable-jit", bundleIdentifier]

        // External attempt 1: persona override uid 0 (standard TrollStore spawnRoot pattern).
        let personaAttempt = self.spawnHelper(at: helper.path,
                                              arguments: externalArgs,
                                              source: .externalTrollStoreHelper,
                                              useRootPersona: true,
                                              successDescription: "trollstorehelper enable-jit \(bundleIdentifier) exited 0")
        if personaAttempt.succeeded {
            return personaAttempt
        }

        // External attempt 2: plain posix_spawn (relies on setuid bit 04755 when persona SPI returns EPERM).
        let shouldRetryWithoutPersona = personaAttempt.spawnError != nil || personaAttempt.exitCode == 255 || personaAttempt.exitCode == -1
        if shouldRetryWithoutPersona {
            let plainAttempt = self.spawnHelper(at: helper.path,
                                                arguments: externalArgs,
                                                source: .externalTrollStoreHelper,
                                                useRootPersona: false,
                                                successDescription: "trollstorehelper enable-jit \(bundleIdentifier) exited 0")
            if plainAttempt.succeeded {
                return plainAttempt
            }

            var parts: [String] = []
            if let inAppFailure {
                parts.append("inApp=(\(inAppFailure.summary))")
            }
            parts.append("persona=(\(personaAttempt.summary))")
            parts.append("setuid=(\(plainAttempt.summary))")
            return Result(succeeded: false,
                          source: .externalTrollStoreHelper,
                          helperPath: helper.path,
                          exitCode: plainAttempt.exitCode ?? personaAttempt.exitCode,
                          spawnError: plainAttempt.spawnError ?? personaAttempt.spawnError,
                          usedPersonaOverride: false,
                          output: plainAttempt.output.isEmpty ? (personaAttempt.output.isEmpty ? (inAppFailure?.output ?? "") : personaAttempt.output) : plainAttempt.output,
                          summary: parts.joined(separator: "; "))
        }

        if let inAppFailure {
            return Result(succeeded: false,
                          source: .externalTrollStoreHelper,
                          helperPath: helper.path,
                          exitCode: personaAttempt.exitCode,
                          spawnError: personaAttempt.spawnError,
                          usedPersonaOverride: personaAttempt.usedPersonaOverride,
                          output: personaAttempt.output.isEmpty ? inAppFailure.output : personaAttempt.output,
                          summary: "inApp=(\(inAppFailure.summary)); external=(\(personaAttempt.summary))")
        }

        return personaAttempt
    }

    // MARK: - Pre-UIKit Root Helper Entrypoint (`AltStore/main.swift`)

    /// Executed inside the short-lived `uid 0` child spawned with `--altstore-jit-helper`.
    /// Must never touch UIKit, Core Data, or `OperationJournalRecorder`. Returns exit status for `_exit`.
    static func performInAppRootJITHelperMain(arguments: [String]) -> Int32 {
        var requestedPID: pid_t?
        var bundleIdentifier: String?
        var executableName: String?

        var idx = 1
        while idx < arguments.count {
            let arg = arguments[idx]
            if arg == "--pid", idx + 1 < arguments.count {
                requestedPID = Int32(arguments[idx + 1])
                idx += 2
            } else if arg == "--bundle-id", idx + 1 < arguments.count {
                let value = arguments[idx + 1].trimmingCharacters(in: .whitespacesAndNewlines)
                if !value.isEmpty { bundleIdentifier = value }
                idx += 2
            } else if arg == "--executable-name", idx + 1 < arguments.count {
                let value = arguments[idx + 1].trimmingCharacters(in: .whitespacesAndNewlines)
                if !value.isEmpty { executableName = value }
                idx += 2
            } else {
                idx += 1
            }
        }

        let selfUID = getuid()
        let selfEUID = geteuid()
        let selfPID = getpid()

        fputs("altstore-jit-helper: uid=\(selfUID) euid=\(selfEUID) requestedPID=\(requestedPID ?? -1) bundle=\(bundleIdentifier ?? "-") exe=\(executableName ?? "-")\n", stderr)

        let targetPIDs = self.resolveTargetPIDs(requestedPID: requestedPID,
                                                bundleIdentifier: bundleIdentifier,
                                                executableName: executableName,
                                                excludingPID: selfPID)

        guard !targetPIDs.isEmpty else {
            fputs("altstore-jit-helper: target process not found\n", stderr)
            fflush(stderr)
            return 3 // ESRCH
        }

        var lastErrno: Int32 = EPERM
        for pid in targetPIDs {
            var beforeFlags: UInt32 = 0
            let beforeOK = ALTCSOpsRaw(pid, JITSupport.csOpsStatus, &beforeFlags, MemoryLayout<UInt32>.size) == 0

            var attachErrno: Int32 = 0
            let attachRC = ALTPtrace(Int32(ALT_PT_ATTACHEXC), pid, nil, 0, &attachErrno)
            if attachRC == 0 {
                usleep(100_000)

                var detachErrno: Int32 = 0
                let detachRC = ALTPtrace(Int32(ALT_PT_DETACH), pid, nil, 0, &detachErrno)

                var afterFlags: UInt32 = 0
                let afterOK = ALTCSOpsRaw(pid, JITSupport.csOpsStatus, &afterFlags, MemoryLayout<UInt32>.size) == 0
                let beforeStr = beforeOK ? "0x" + String(beforeFlags, radix: 16) : "err"
                let afterStr = afterOK ? "0x" + String(afterFlags, radix: 16) : "err"
                fputs("altstore-jit-helper: attached pid=\(pid) detachRC=\(detachRC) detachErrno=\(detachErrno) csops \(beforeStr)->\(afterStr)\n", stderr)
                fflush(stderr)
                return 0
            }

            lastErrno = attachErrno == 0 ? EPERM : attachErrno
            fputs("altstore-jit-helper: ptrace(PT_ATTACHEXC, \(pid)) failed rc=\(attachRC) errno=\(lastErrno) (\(String(cString: strerror(lastErrno))))\n", stderr)
        }

        fflush(stderr)
        if selfEUID != 0 && lastErrno == EPERM {
            return 77 // persona-mgmt root elevation did not take effect
        }
        return Int32(max(1, min(120, lastErrno)))
    }

    // MARK: - Pre-UIKit PID Resolution (no UIKit / RunningBoard entitlement required)

    private struct ProcessEntry {
        var pid: pid_t
        var comm: String
        var path: String?
        var bundleIdentifier: String?
    }

    private static func resolveTargetPIDs(requestedPID: pid_t?,
                                          bundleIdentifier: String?,
                                          executableName: String?,
                                          excludingPID: pid_t) -> [pid_t] {
        var ordered: [pid_t] = []
        var seen = Set<pid_t>()

        func appendUnique(_ pid: pid_t) {
            guard pid > 1, pid != excludingPID, !seen.contains(pid) else { return }
            seen.insert(pid)
            ordered.append(pid)
        }

        // 1. Validate explicit `--pid` first (avoid PID-reuse mismatch if Info.plist disagrees).
        if let requestedPID, requestedPID > 1, requestedPID != excludingPID {
            errno = 0
            let alive = kill(requestedPID, 0) == 0 || errno != ESRCH
            if alive {
                let path = self.executablePath(forPID: requestedPID)
                let resolvedBID = path.flatMap { JITSupport.bundleIdentifier(forExecutableURL: URL(fileURLWithPath: $0)) }
                if let bundleIdentifier, let resolvedBID, resolvedBID.caseInsensitiveCompare(bundleIdentifier) != .orderedSame {
                    fputs("altstore-jit-helper: ignoring requestedPID=\(requestedPID) (belongs to \(resolvedBID), expected \(bundleIdentifier))\n", stderr)
                } else {
                    appendUnique(requestedPID)
                }
            }
        }

        // 2. Scan sysctl(KERN_PROC_ALL) + ALTProcPidPath for exact bundle ID or executable name matches.
        let entries = self.snapshotProcesses(excludingPID: excludingPID)
        if let bundleIdentifier {
            for entry in entries {
                if let bid = entry.bundleIdentifier, bid.caseInsensitiveCompare(bundleIdentifier) == .orderedSame {
                    appendUnique(entry.pid)
                }
            }
        }

        if ordered.isEmpty, let executableName, !executableName.isEmpty {
            for entry in entries {
                if let bundleIdentifier, let bid = entry.bundleIdentifier,
                   bid.caseInsensitiveCompare(bundleIdentifier) != .orderedSame {
                    continue
                }
                let baseName = entry.path.map { URL(fileURLWithPath: $0).lastPathComponent } ?? entry.comm
                if baseName.caseInsensitiveCompare(executableName) == .orderedSame {
                    appendUnique(entry.pid)
                } else if executableName.count > JITSupport.processNameLimit {
                    let prefix = String(executableName.prefix(JITSupport.processNameLimit))
                    if entry.comm.caseInsensitiveCompare(prefix) == .orderedSame {
                        appendUnique(entry.pid)
                    }
                }
            }
        }

        // 3. Optional dynamic RunningBoardServices fallback (matches TrollStore/RootHelper/jit.m).
        if ordered.isEmpty, let bundleIdentifier {
            for pid in self.runningBoardPIDs(bundleIdentifier: bundleIdentifier) {
                appendUnique(pid)
            }
        }

        return ordered
    }

    private static func snapshotProcesses(excludingPID: pid_t) -> [ProcessEntry] {
        var mib: [Int32] = [CTL_KERN, KERN_PROC, KERN_PROC_ALL, 0]
        var size = 0
        guard sysctl(&mib, u_int(mib.count), nil, &size, nil, 0) == 0, size > 0 else { return [] }

        var buffer = [UInt8](repeating: 0, count: size + MemoryLayout<kinfo_proc>.stride * 64)
        var actualSize = buffer.count
        guard sysctl(&mib, u_int(mib.count), &buffer, &actualSize, nil, 0) == 0 else { return [] }

        let count = actualSize / MemoryLayout<kinfo_proc>.stride
        guard count > 0 else { return [] }

        var results: [ProcessEntry] = []
        results.reserveCapacity(count)

        buffer.withUnsafeBytes { raw in
            guard let base = raw.baseAddress?.assumingMemoryBound(to: kinfo_proc.self) else { return }
            for index in 0..<count {
                var info = base[index]
                let pid = info.kp_proc.p_pid
                guard pid > 1, pid != excludingPID else { continue }
                let comm = withUnsafeBytes(of: &info.kp_proc.p_comm) { commBuf -> String in
                    guard let ptr = commBuf.baseAddress?.assumingMemoryBound(to: CChar.self) else { return "" }
                    return String(cString: ptr)
                }
                let path = self.executablePath(forPID: pid)
                let bundleID = path.flatMap { JITSupport.bundleIdentifier(forExecutableURL: URL(fileURLWithPath: $0)) }
                results.append(ProcessEntry(pid: pid, comm: comm, path: path, bundleIdentifier: bundleID))
            }
        }
        return results
    }

    private static func executablePath(forPID pid: pid_t) -> String? {
        var buffer = [CChar](repeating: 0, count: Int(MAXPATHLEN) * 2)
        var outErrno: Int32 = 0
        let length = buffer.withUnsafeMutableBufferPointer { buf -> Int32 in
            guard let base = buf.baseAddress else { return -1 }
            return ALTProcPidPath(pid, base, UInt32(buf.count), &outErrno)
        }
        guard length > 0 else { return nil }
        return String(cString: buffer)
    }

    private static func runningBoardPIDs(bundleIdentifier: String) -> [pid_t] {
        return autoreleasepool {
            _ = dlopen("/System/Library/PrivateFrameworks/RunningBoardServices.framework/RunningBoardServices", RTLD_LAZY | RTLD_LOCAL)
            guard let predicateClass = NSClassFromString("RBSProcessPredicate") as AnyObject?,
                  let handleClass = NSClassFromString("RBSProcessHandle") as AnyObject? else {
                return []
            }

            let predSel = NSSelectorFromString("predicateMatchingBundleIdentifier:")
            let handleSel = NSSelectorFromString("handleForPredicate:error:")
            guard let predMethod = class_getClassMethod(object_getClass(predicateClass), predSel),
                  let handleMethod = class_getClassMethod(object_getClass(handleClass), handleSel) else {
                return []
            }

            typealias PredIMP = @convention(c) (AnyObject, Selector, NSString) -> AnyObject?
            typealias HandleIMP = @convention(c) (AnyObject, Selector, AnyObject, AutoreleasingUnsafeMutablePointer<NSError?>?) -> AnyObject?

            let predFn = unsafeBitCast(method_getImplementation(predMethod), to: PredIMP.self)
            guard let predicate = predFn(predicateClass, predSel, bundleIdentifier as NSString) else {
                return []
            }

            let handleFn = unsafeBitCast(method_getImplementation(handleMethod), to: HandleIMP.self)
            var rbsError: NSError?
            guard let handle = handleFn(handleClass, handleSel, predicate, &rbsError) else {
                return []
            }

            if let pidNumber = (handle as? NSObject)?.value(forKey: "pid") as? NSNumber {
                let pid = pidNumber.int32Value
                return pid > 1 ? [pid] : []
            }
            return []
        }
    }

    // MARK: - Private posix_spawn plumbing

    // Verified against apple-oss-distributions/xnu (libsyscall/wrappers/spawn/spawn_private.h)
    // and opa334/TrollStore (Shared/TSUtil.m): posix_spawnattr_set_persona_np takes 3 args.
    private typealias SetPersonaNP = @convention(c) (UnsafeMutablePointer<posix_spawnattr_t?>, uid_t, UInt32) -> Int32
    private typealias SetPersonaUIDNP = @convention(c) (UnsafeMutablePointer<posix_spawnattr_t?>, uid_t) -> Int32
    private typealias SetPersonaGIDNP = @convention(c) (UnsafeMutablePointer<posix_spawnattr_t?>, gid_t) -> Int32

    private static let personaOverrideFlag: UInt32 = 1 << 0 // POSIX_SPAWN_PERSONA_FLAGS_OVERRIDE
    private static let personaSystemID: uid_t = 99

    private static func spawnHelper(at path: String,
                                    arguments: [String],
                                    source: Source,
                                    useRootPersona: Bool,
                                    successDescription: String) -> Result {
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
                    if setPersona(&attr, Self.personaSystemID, Self.personaOverrideFlag) == 0 {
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

        var cleanEnv = ProcessInfo.processInfo.environment
        cleanEnv.removeValue(forKey: JITSupport.selfDebugProxyMarker)
        cleanEnv.removeValue(forKey: JITSupport.jitProbeMarker)

        var argv: [UnsafeMutablePointer<CChar>?] = arguments.map { strdup($0) }
        var envp: [UnsafeMutablePointer<CChar>?] = cleanEnv.map {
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
                          source: source,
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
                          source: source,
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
                          source: source,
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
                          source: source,
                          helperPath: path,
                          exitCode: 0,
                          spawnError: nil,
                          usedPersonaOverride: actuallyUsedPersona,
                          output: output,
                          summary: successDescription)
        }

        let extra = output.isEmpty ? "" : " — \(output)"
        return Result(succeeded: false,
                      source: source,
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
