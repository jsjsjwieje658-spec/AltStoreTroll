//
//  TrollStoreJIT.swift
//  AltStore (fork: embedded AltServer)
//
//  100% self-contained, pairing-free, TrollStore-style JIT engine (zero external helper apps,
//  zero pairing files, zero VPN requirements):
//
//    1. In-app Root JIT helper (`--altstore-jit-helper`, persona 99, uid 0 / gid 0):
//       Spawns `Bundle.main.executablePath` with `posix_spawnattr_set_persona_np(99, OVERRIDE)`
//       + `uid 0 / gid 0` using `com.apple.private.persona-mgmt` (`no-sandbox` / `platform-application`).
//       Inside the pre-UIKit child (`AltStore/main.swift`):
//         - Resolves target PIDs via explicit `--pid`, `sysctl(KERN_PROC_ALL)` + `proc_pidpath` +
//           team-suffix-aware bundle ID matching, executable name, and `RunningBoardServices`.
//         - Attaches with `ptrace(PT_ATTACHEXC)`, synchronizes `SSTOP` via `waitpid(WUNTRACED|WNOHANG)`,
//           detaches with `PT_DETACH` (`EBUSY` retry loop so targets never stay stopped),
//           and verifies post-detach kernel `SYS_csops` (`CS_DEBUGGED=1`, `CS_KILL=0`, `CS_HARD=0`)
//           plus `P_TRACED=0` before reporting success.
//
//    2. In-app Direct ptrace fallback (`--altstore-jit-helper --allow-nonroot` / direct syscall):
//       Used when persona elevation is unavailable on permissive/jailbroken kernels carrying
//       `task_for_pid-allow` + `no-sandbox`; strictly verified via kernel `SYS_csops`.
//
//    3. In-app `PT_TRACE_ME` Self-JIT (`--altstore-self-traceme`):
//       Spawns a short-lived self child calling `ptrace(PT_TRACE_ME)` (which makes XNU call
//       `cs_allow_invalid()` on both child and parent when MAC allows debugging), detaches
//       cleanly, and verifies kernel `CS_DEBUGGED` on AltStore itself without needing persona 99.
//

import Darwin
import Foundation
import ObjectiveC.runtime

enum TrollStoreJIT {

    enum Source: String {
        case inAppRootHelper = "inAppRootHelper"
        case inAppDirectPtrace = "inAppDirectPtrace"
        case inAppSelfTraceMe = "inAppSelfTraceMe"
        case none = "none"
    }

    struct Result {
        var succeeded: Bool
        var source: Source
        var helperPath: String?
        var exitCode: Int32?
        var spawnError: Int32?
        var usedPersonaOverride: Bool
        var helperUID: UInt32?
        var targetPID: Int32?
        var attachErrno: Int32?
        var detachErrno: Int32?
        var beforeRawFlags: UInt32?
        var afterRawFlags: UInt32?
        var postTraced: Bool?
        var targetProbeLine: String? = nil
        var output: String
        var summary: String

        var parsedTargetProbe: JITTargetProbeLine? {
            self.targetProbeLine.flatMap { JITTargetProbeLine.parse($0) }
        }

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
            if let helperUID = self.helperUID {
                dict["jit.helper.uid"] = String(helperUID)
            }
            if let targetPID = self.targetPID {
                dict["jit.helper.targetPID"] = String(targetPID)
            }
            if let attachErrno = self.attachErrno {
                dict["jit.helper.attachErrno"] = String(attachErrno)
            }
            if let detachErrno = self.detachErrno {
                dict["jit.helper.detachErrno"] = String(detachErrno)
            }
            if let beforeRawFlags = self.beforeRawFlags {
                dict["jit.helper.beforeCSFlags"] = "0x" + String(beforeRawFlags, radix: 16)
            }
            if let afterRawFlags = self.afterRawFlags {
                dict["jit.helper.afterCSFlags"] = "0x" + String(afterRawFlags, radix: 16)
            }
            if let postTraced = self.postTraced {
                dict["jit.helper.postTraced"] = String(postTraced)
            }
            if !self.output.isEmpty {
                dict["jit.helper.output"] = self.output
            }
            return dict
        }
    }

    // MARK: - Capabilities (Self-Contained Only)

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

    /// True when this binary can try direct non-persona `ptrace` (e.g. `task_for_pid-allow` + `no-sandbox`).
    static var canUseDirectPtraceFallback: Bool {
        guard Bundle.main.executablePath != nil else { return false }
        return EntitlementReader.hasEntitlement(ReadinessEntitlements.noSandbox)
            && (EntitlementReader.hasEntitlement(ReadinessEntitlements.taskForPIDAllow) || self.canUseInAppRootHelper)
    }

    /// True when this binary can spawn `--altstore-self-traceme` for pairing-free Self-JIT.
    static var canUseSelfTraceMe: Bool {
        guard Bundle.main.executablePath != nil else { return false }
        let isUnsandboxed = EntitlementReader.hasEntitlement(ReadinessEntitlements.noSandbox)
        let hasGetTaskAllow = EntitlementReader.hasEntitlement(ReadinessEntitlements.getTaskAllow)
        return isUnsandboxed && hasGetTaskAllow
    }

    static var isAvailable: Bool {
        self.canUseInAppRootHelper || self.canUseDirectPtraceFallback
    }

    // MARK: - Invocation

    /// Grants `CS_DEBUGGED` entirely using self-contained in-app logic (no external apps, no pairing).
    /// Ladder:
    ///   1. In-app Root Helper (`persona 99`, `uid 0`) -> `--altstore-jit-helper`
    ///   2. In-app Direct ptrace helper (`--altstore-jit-helper --allow-nonroot`) or in-process `ALTPtrace`
    ///   3. In-app Self `PT_TRACE_ME` (`--altstore-self-traceme`, when `targetPID == getpid()`)
    static func enableJIT(bundleIdentifier: String,
                          targetPID: Int32? = nil,
                          executableName: String? = nil) -> Result {
        let nonce1 = UInt16.random(in: 1000...30000)
        let nonce2 = UInt16.random(in: 1000...30000)
        guard let selfExecutable = Bundle.main.executablePath else {
            return Result(succeeded: false,
                          source: .none,
                          helperPath: nil,
                          exitCode: nil,
                          spawnError: nil,
                          usedPersonaOverride: false,
                          helperUID: nil,
                          targetPID: targetPID,
                          attachErrno: nil,
                          detachErrno: nil,
                          beforeRawFlags: nil,
                          afterRawFlags: nil,
                          postTraced: nil,
                          output: "",
                          summary: "Missing Bundle.main.executablePath for self-contained JIT helper.")
        }

        let isSelfTarget = (targetPID == getpid()) ||
            (!bundleIdentifier.isEmpty &&
             Bundle.main.bundleIdentifier.map { JITSupport.bundleIdentifiersMatch($0, bundleIdentifier) } == true &&
             targetPID == nil)

        var failures: [String] = []
        var lastResult: Result?

        // Rung 1: In-app Root Persona 99 Helper
        if self.canUseInAppRootHelper {
            let helperArgs = self.makeHelperArguments(executablePath: selfExecutable,
                                                      bundleIdentifier: bundleIdentifier,
                                                      targetPID: targetPID,
                                                      executableName: executableName,
                                                      allowNonRoot: false,
                                                      verifyOnly: false,
                                                      nonce1: nonce1,
                                                      nonce2: nonce2)
            let rootAttempt = self.spawnHelper(at: selfExecutable,
                                               arguments: helperArgs,
                                               source: .inAppRootHelper,
                                               useRootPersona: true,
                                               successDescription: "in-app root JIT (\(bundleIdentifier.isEmpty ? (executableName ?? "pid \(targetPID ?? -1)") : bundleIdentifier)) verified CS_DEBUGGED")
            if rootAttempt.succeeded {
                return rootAttempt
            }
            failures.append("root=(\(rootAttempt.summary))")
            lastResult = rootAttempt
        }

        // Rung 2: Non-persona helper / direct ptrace (strictly kernel-verified!)
        if self.canUseDirectPtraceFallback {
            let directArgs = self.makeHelperArguments(executablePath: selfExecutable,
                                                      bundleIdentifier: bundleIdentifier,
                                                      targetPID: targetPID,
                                                      executableName: executableName,
                                                      allowNonRoot: true,
                                                      verifyOnly: false,
                                                      nonce1: nonce1,
                                                      nonce2: nonce2)
            let directSpawn = self.spawnHelper(at: selfExecutable,
                                               arguments: directArgs,
                                               source: .inAppDirectPtrace,
                                               useRootPersona: false,
                                               successDescription: "in-app direct ptrace helper verified CS_DEBUGGED")
            if directSpawn.succeeded {
                return directSpawn
            }
            failures.append("directSpawn=(\(directSpawn.summary))")
            lastResult = directSpawn

            if let pid = targetPID, pid > 1, pid != getpid() {
                let inProcAttempt = self.directAttachInProcess(pid: pid)
                if inProcAttempt.succeeded {
                    return inProcAttempt
                }
                failures.append("directInProc=(\(inProcAttempt.summary))")
                lastResult = inProcAttempt
            }
        }

        // Rung 3: Self PT_TRACE_ME (`--altstore-self-traceme`, zero persona requirement)
        if isSelfTarget && self.canUseSelfTraceMe {
            let traceMeAttempt = self.enableSelfViaTraceMe(executablePath: selfExecutable)
            if traceMeAttempt.succeeded {
                return traceMeAttempt
            }
            failures.append("selfTraceMe=(\(traceMeAttempt.summary))")
            lastResult = traceMeAttempt
        }

        if let lastResult {
            return Result(succeeded: false,
                          source: lastResult.source,
                          helperPath: selfExecutable,
                          exitCode: lastResult.exitCode,
                          spawnError: lastResult.spawnError,
                          usedPersonaOverride: lastResult.usedPersonaOverride,
                          helperUID: lastResult.helperUID,
                          targetPID: lastResult.targetPID ?? targetPID,
                          attachErrno: lastResult.attachErrno,
                          detachErrno: lastResult.detachErrno,
                          beforeRawFlags: lastResult.beforeRawFlags,
                          afterRawFlags: lastResult.afterRawFlags,
                          postTraced: lastResult.postTraced,
                          targetProbeLine: lastResult.targetProbeLine,
                          output: lastResult.output,
                          summary: failures.isEmpty ? lastResult.summary : failures.joined(separator: "; "))
        }

        return Result(succeeded: false,
                      source: .none,
                      helperPath: selfExecutable,
                      exitCode: nil,
                      spawnError: nil,
                      usedPersonaOverride: false,
                      helperUID: nil,
                      targetPID: targetPID,
                      attachErrno: nil,
                      detachErrno: nil,
                      beforeRawFlags: nil,
                      afterRawFlags: nil,
                      postTraced: nil,
                      output: "",
                      summary: "Self-contained JIT entitlements unavailable (persona-mgmt=false, no-sandbox=false).")
    }

    /// Runs non-invasive deep target verification (`task_for_pid` + remote `vm_map` W^X + live JIT memory scan + CS_FLAGS)
    /// without calling `PT_ATTACHEXC` (so running target apps are inspected without pausing).
    static func verifyTargetOnly(bundleIdentifier: String,
                                 targetPID: Int32,
                                 executableName: String? = nil) -> JITTargetProbeLine? {
        let nonce1 = UInt16.random(in: 1000...30000)
        let nonce2 = UInt16.random(in: 1000...30000)
        if self.canUseInAppRootHelper, let selfExecutable = Bundle.main.executablePath {
            let args = self.makeHelperArguments(executablePath: selfExecutable,
                                                bundleIdentifier: bundleIdentifier,
                                                targetPID: targetPID,
                                                executableName: executableName,
                                                allowNonRoot: false,
                                                verifyOnly: true,
                                                nonce1: nonce1,
                                                nonce2: nonce2)
            let res = self.spawnHelper(at: selfExecutable,
                                       arguments: args,
                                       source: .inAppRootHelper,
                                       useRootPersona: true,
                                       successDescription: "live target verification completed")
            if let probe = res.parsedTargetProbe {
                return probe
            }
        }
        return self.inspectTargetInProcess(pid: targetPID, nonce1: nonce1, nonce2: nonce2)
    }

    static func inspectTargetInProcess(pid: Int32,
                                       nonce1: UInt16 = UInt16.random(in: 1000...30000),
                                       nonce2: UInt16 = UInt16.random(in: 1000...30000)) -> JITTargetProbeLine? {
        guard pid > 0 else { return nil }
        var result = ALTJITTargetInspectResult()
        var identity = [CChar](repeating: 0, count: 128)
        var teamID = [CChar](repeating: 0, count: 64)
        var cdhash = [CChar](repeating: 0, count: 48)
        let rc = ALTJITProbeInspectTargetPID(pid, nonce1, nonce2, &result,
                                             &identity, identity.count,
                                             &teamID, teamID.count,
                                             &cdhash, cdhash.count)
        guard rc == 0 else { return nil }
        var line = [CChar](repeating: 0, count: 2048)
        let fmtRC = ALTJITProbeFormatTargetReportLine(&result, &identity, &teamID, &cdhash, &line, line.count)
        guard fmtRC == 0 else { return nil }
        return JITTargetProbeLine.parse(String(cString: line))
    }

    private static func makeHelperArguments(executablePath: String,
                                            bundleIdentifier: String,
                                            targetPID: Int32?,
                                            executableName: String?,
                                            allowNonRoot: Bool,
                                            verifyOnly: Bool = false,
                                            nonce1: UInt16 = 1234,
                                            nonce2: UInt16 = 5678) -> [String] {
        var helperArgs = [
            URL(fileURLWithPath: executablePath).lastPathComponent,
            JITSupport.inAppRootJITArgument
        ]
        if allowNonRoot {
            helperArgs.append("--allow-nonroot")
        }
        if verifyOnly {
            helperArgs.append(JITSupport.inAppVerifyTargetArgument)
        }
        helperArgs.append(contentsOf: ["--nonce1", String(nonce1), "--nonce2", String(nonce2)])
        if !bundleIdentifier.isEmpty {
            helperArgs.append(contentsOf: ["--bundle-id", bundleIdentifier])
        }
        if let targetPID, targetPID > 1 {
            helperArgs.append(contentsOf: ["--pid", String(targetPID)])
        }
        if let executableName, !executableName.isEmpty {
            helperArgs.append(contentsOf: ["--executable-name", executableName])
        }
        return helperArgs
    }

    // MARK: - Pre-UIKit Root Helper Entrypoint (`AltStore/main.swift`)

    /// Executed inside the short-lived child spawned with `--altstore-jit-helper`.
    /// Must never touch UIKit, Core Data, or `OperationJournalRecorder`. Returns exit status for `_exit`.
    static func performInAppRootJITHelperMain(arguments: [String]) -> Int32 {
        var requestedPID: pid_t?
        var bundleIdentifier: String?
        var executableName: String?
        var allowNonRoot = false
        var verifyOnly = false
        var nonce1: UInt16 = 1357
        var nonce2: UInt16 = 2468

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
            } else if arg == "--nonce1", idx + 1 < arguments.count {
                if let parsed = UInt16(arguments[idx + 1]) { nonce1 = parsed }
                idx += 2
            } else if arg == "--nonce2", idx + 1 < arguments.count {
                if let parsed = UInt16(arguments[idx + 1]) { nonce2 = parsed }
                idx += 2
            } else if arg == "--allow-nonroot" {
                allowNonRoot = true
                idx += 1
            } else if arg == JITSupport.inAppVerifyTargetArgument {
                verifyOnly = true
                idx += 1
            } else {
                idx += 1
            }
        }

        let selfUID = getuid()
        let selfEUID = geteuid()
        let selfPID = getpid()

        fputs("altstore-jit-helper: uid=\(selfUID) euid=\(selfEUID) requestedPID=\(requestedPID ?? -1) bundle=\(bundleIdentifier ?? "-") exe=\(executableName ?? "-") allowNonRoot=\(allowNonRoot) verifyOnly=\(verifyOnly)\n", stderr)

        if !allowNonRoot && selfEUID != 0 {
            fputs("altstore-jit-helper: root elevation (persona 99, euid 0) did not take effect (euid=\(selfEUID))\n", stderr)
            fflush(stderr)
            return 77
        }

        let targetPIDs = self.resolveTargetPIDs(requestedPID: requestedPID,
                                                bundleIdentifier: bundleIdentifier,
                                                executableName: executableName,
                                                excludingPID: selfPID)

        guard !targetPIDs.isEmpty else {
            fputs("altstore-jit-helper: target process not found\n", stderr)
            fflush(stderr)
            return 3 // ESRCH
        }

        if verifyOnly {
            let pid = targetPIDs[0]
            _ = ALTJITProbeEmitTargetReportLine(pid, nonce1, nonce2)
            fflush(stderr)
            return 0
        }

        var lastErrno: Int32 = EPERM
        for pid in targetPIDs {
            let attachOutcome = self.attachDetachAndVerify(pid: pid)
            let beforeStr = attachOutcome.beforeFlags.map { "0x" + String($0, radix: 16) } ?? "err"
            let afterStr = attachOutcome.afterFlags.map { "0x" + String($0, radix: 16) } ?? "err"
            let tracedInt = attachOutcome.postTraced.map { $0 ? 1 : 0 } ?? -1
            fputs("JIT_ATTACH|uid=\(selfUID)|euid=\(selfEUID)|pid=\(pid)|attach=\(attachOutcome.attachErrno)|detach=\(attachOutcome.detachErrno)|before=\(beforeStr)|after=\(afterStr)|traced=\(tracedInt)|ok=\(attachOutcome.succeeded ? 1 : 0)\n", stderr)

            if attachOutcome.succeeded {
                _ = ALTJITProbeEmitTargetReportLine(pid, nonce1, nonce2)
                fflush(stderr)
                return 0
            }

            if attachOutcome.attachErrno != 0 {
                lastErrno = attachOutcome.attachErrno
            } else if attachOutcome.detachErrno != 0 {
                lastErrno = attachOutcome.detachErrno
            } else {
                lastErrno = EACCES
            }
        }

        fflush(stderr)
        if selfEUID != 0 && lastErrno == EPERM {
            return 77
        }
        return Int32(max(1, min(120, lastErrno)))
    }

    /// Pre-UIKit child spawned with `--altstore-self-traceme` for Self-JIT without needing persona 99.
    /// XNU `ptrace(PT_TRACE_ME)` calls `cs_allow_invalid()` on both child and parent (`AltStore`).
    static func performInAppSelfTraceMeChild() -> Int32 {
        var traceErrno: Int32 = 0
        let rc = ALTPtrace(Int32(ALT_PT_TRACE_ME), 0, nil, 0, &traceErrno)
        if rc != 0 {
            let code = traceErrno == 0 ? EPERM : traceErrno
            fputs("altstore-self-traceme: PT_TRACE_ME failed rc=\(rc) errno=\(code) (\(String(cString: strerror(code))))\n", stderr)
            fflush(stderr)
            return Int32(max(1, min(120, code)))
        }
        fputs("altstore-self-traceme: PT_TRACE_ME ok pid=\(getpid()) ppid=\(getppid())\n", stderr)
        fflush(stderr)
        _ = raise(SIGSTOP)
        return 0
    }

    // MARK: - Core XNU Attach / SSTOP Sync / Detach / csops Verification

    private struct AttachOutcome {
        var succeeded: Bool
        var attachErrno: Int32
        var detachErrno: Int32
        var beforeFlags: UInt32?
        var afterFlags: UInt32?
        var postTraced: Bool?
    }

    private static func attachDetachAndVerify(pid: pid_t) -> AttachOutcome {
        var beforeRaw: UInt32 = 0
        let beforeOK = ALTCSOpsRaw(pid, JITSupport.csOpsStatus, &beforeRaw, MemoryLayout<UInt32>.size) == 0
        let beforeFlags: UInt32? = beforeOK ? beforeRaw : nil

        var attachErrno: Int32 = 0
        var attachRC = ALTPtrace(Int32(ALT_PT_ATTACHEXC), pid, nil, 0, &attachErrno)
        if attachRC != 0 && (attachErrno == ENOSYS || attachErrno == EPERM) {
            // Secondary direct syscall(SYS_ptrace) probe in case libc ptrace was altered/wrapped.
            var directErrno: Int32 = 0
            let directRC = ALTDirectPtrace(Int32(ALT_PT_ATTACHEXC), pid, nil, 0, &directErrno)
            if directRC == 0 {
                attachRC = 0
                attachErrno = 0
            } else if attachErrno == ENOSYS {
                attachRC = directRC
                attachErrno = directErrno
            }
        }

        guard attachRC == 0 else {
            return AttachOutcome(
                succeeded: false,
                attachErrno: attachErrno == 0 ? EPERM : attachErrno,
                detachErrno: 0,
                beforeFlags: beforeFlags,
                afterFlags: beforeFlags,
                postTraced: Self.readIsTraced(pid: pid)
            )
        }

        // Synchronize with asynchronous SIGSTOP delivery (`t->p_stat == SSTOP`) so PT_DETACH never leaves target frozen.
        var stopStatus: Int32 = 0
        var sawStop = false
        for _ in 0..<5 {
            if waitpid(pid, &stopStatus, WUNTRACED | WNOHANG) == pid {
                sawStop = true
                break
            }
            usleep(20_000)
        }
        if !sawStop {
            usleep(40_000)
        }

        var detachErrno: Int32 = 0
        var detachRC: Int32 = -1
        for _ in 0..<25 {
            detachErrno = 0
            detachRC = ALTPtrace(Int32(ALT_PT_DETACH), pid, nil, 0, &detachErrno)
            if detachRC == 0 {
                break
            }
            if detachErrno == ENOSYS {
                detachErrno = 0
                detachRC = ALTDirectPtrace(Int32(ALT_PT_DETACH), pid, nil, 0, &detachErrno)
                if detachRC == 0 {
                    break
                }
            }
            if detachErrno != EBUSY {
                break
            }
            _ = waitpid(pid, &stopStatus, WUNTRACED | WNOHANG)
            usleep(20_000)
        }

        var afterRaw: UInt32 = 0
        let afterOK = ALTCSOpsRaw(pid, JITSupport.csOpsStatus, &afterRaw, MemoryLayout<UInt32>.size) == 0
        let afterFlags: UInt32? = afterOK ? afterRaw : nil
        let postTraced = Self.readIsTraced(pid: pid)

        let csDebugged = afterFlags.map { ($0 & JITSupport.csDebuggedFlag) != 0 } ?? false
        let csUnsafe = afterFlags.map { ($0 & (JITSupport.csHardFlag | JITSupport.csKillFlag | JITSupport.csKilledFlag)) != 0 } ?? true
        let detachedCleanly = (detachRC == 0) && (postTraced != true)

        return AttachOutcome(
            succeeded: detachedCleanly && csDebugged && !csUnsafe,
            attachErrno: 0,
            detachErrno: detachRC == 0 ? 0 : (detachErrno == 0 ? EBUSY : detachErrno),
            beforeFlags: beforeFlags,
            afterFlags: afterFlags,
            postTraced: postTraced
        )
    }

    private static func directAttachInProcess(pid: pid_t) -> Result {
        let outcome = self.attachDetachAndVerify(pid: pid)
        let beforeHex = outcome.beforeFlags.map { "0x" + String($0, radix: 16) } ?? "?"
        let afterHex = outcome.afterFlags.map { "0x" + String($0, radix: 16) } ?? "?"
        let msg = "direct ptrace pid=\(pid) attachErrno=\(outcome.attachErrno) detachErrno=\(outcome.detachErrno) csops \(beforeHex)->\(afterHex) traced=\(outcome.postTraced.map(String.init) ?? "?")"
        return Result(succeeded: outcome.succeeded,
                      source: .inAppDirectPtrace,
                      helperPath: Bundle.main.executablePath,
                      exitCode: outcome.succeeded ? 0 : 1,
                      spawnError: nil,
                      usedPersonaOverride: false,
                      helperUID: geteuid(),
                      targetPID: pid,
                      attachErrno: outcome.attachErrno,
                      detachErrno: outcome.detachErrno,
                      beforeRawFlags: outcome.beforeFlags,
                      afterRawFlags: outcome.afterFlags,
                      postTraced: outcome.postTraced,
                      output: msg,
                      summary: outcome.succeeded ? "in-app direct ptrace verified CS_DEBUGGED (\(afterHex))" : msg)
    }

    private static func enableSelfViaTraceMe(executablePath: String) -> Result {
        let outputURL = FileManager.default.temporaryDirectory
            .appendingPathComponent("altstore-traceme-\(UUID().uuidString).log")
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

        let selfPID = getpid()
        var beforeFlags: UInt32 = 0
        let hasBefore = ALTCSOpsRaw(selfPID, JITSupport.csOpsStatus, &beforeFlags, MemoryLayout<UInt32>.size) == 0

        var cleanEnv = ProcessInfo.processInfo.environment
        cleanEnv.removeValue(forKey: JITSupport.selfDebugProxyMarker)
        cleanEnv.removeValue(forKey: JITSupport.jitProbeMarker)

        let args = [
            URL(fileURLWithPath: executablePath).lastPathComponent,
            JITSupport.inAppSelfTraceMeArgument
        ]
        var argv: [UnsafeMutablePointer<CChar>?] = args.map { strdup($0) }
        var envp: [UnsafeMutablePointer<CChar>?] = cleanEnv.map { strdup("\($0.key)=\($0.value)") }
        argv.append(nil)
        envp.append(nil)
        defer {
            argv.forEach { free($0) }
            envp.forEach { free($0) }
        }

        var childPID: pid_t = 0
        let spawnRc = argv.withUnsafeMutableBufferPointer { argvBuf in
            envp.withUnsafeMutableBufferPointer { envpBuf in
                posix_spawn(&childPID, executablePath, &fileActions, nil, argvBuf.baseAddress, envpBuf.baseAddress)
            }
        }

        guard spawnRc == 0 else {
            return Result(succeeded: false,
                          source: .inAppSelfTraceMe,
                          helperPath: executablePath,
                          exitCode: nil,
                          spawnError: spawnRc,
                          usedPersonaOverride: false,
                          helperUID: geteuid(),
                          targetPID: selfPID,
                          attachErrno: nil,
                          detachErrno: nil,
                          beforeRawFlags: hasBefore ? beforeFlags : nil,
                          afterRawFlags: nil,
                          postTraced: nil,
                          output: "",
                          summary: "posix_spawn self-traceme errno \(spawnRc) (\(String(cString: strerror(spawnRc))))")
        }

        var status: Int32 = 0
        var waited: pid_t = -1
        repeat {
            waited = waitpid(childPID, &status, WUNTRACED)
        } while waited == -1 && errno == EINTR

        var detachErrno: Int32 = 0
        if waited == childPID && Self.isWaitStatusStopped(status) {
            _ = ALTPtrace(Int32(ALT_PT_DETACH), childPID, nil, 0, &detachErrno)
            var finalStatus: Int32 = 0
            var reaped: pid_t = -1
            repeat {
                reaped = waitpid(childPID, &finalStatus, 0)
            } while reaped == -1 && errno == EINTR
        }

        let output = self.readOutput(at: outputURL)
        var afterFlags: UInt32 = 0
        let hasAfter = ALTCSOpsRaw(selfPID, JITSupport.csOpsStatus, &afterFlags, MemoryLayout<UInt32>.size) == 0
        let debugged = hasAfter && ((afterFlags & JITSupport.csDebuggedFlag) != 0)
        let unsafe = !hasAfter || ((afterFlags & (JITSupport.csHardFlag | JITSupport.csKillFlag | JITSupport.csKilledFlag)) != 0)
        let succeeded = debugged && !unsafe
        let afterHex = hasAfter ? "0x" + String(afterFlags, radix: 16) : "err"

        return Result(succeeded: succeeded,
                      source: .inAppSelfTraceMe,
                      helperPath: executablePath,
                      exitCode: succeeded ? 0 : 1,
                      spawnError: nil,
                      usedPersonaOverride: false,
                      helperUID: geteuid(),
                      targetPID: selfPID,
                      attachErrno: nil,
                      detachErrno: detachErrno,
                      beforeRawFlags: hasBefore ? beforeFlags : nil,
                      afterRawFlags: hasAfter ? afterFlags : nil,
                      postTraced: Self.readIsTraced(pid: selfPID),
                      output: output,
                      summary: succeeded ? "in-app PT_TRACE_ME verified CS_DEBUGGED (\(afterHex))" : "PT_TRACE_ME did not grant CS_DEBUGGED (after=\(afterHex), out=\(output))")
    }

    private static func isWaitStatusStopped(_ status: Int32) -> Bool {
        (status & 0x7f) == 0x7f
    }

    private static func readIsTraced(pid: pid_t) -> Bool? {
        var traced: Int32 = 0
        guard ALTProcessIsTraced(pid, &traced) == 0 else { return nil }
        return traced != 0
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

        // 1. Validate explicit `--pid` first (supports team-suffixed bundle IDs, rejects reused unrelated PIDs).
        if let requestedPID, requestedPID > 1, requestedPID != excludingPID {
            errno = 0
            let alive = kill(requestedPID, 0) == 0 || errno != ESRCH
            if alive {
                let path = self.executablePath(forPID: requestedPID)
                let resolvedBID = path.flatMap { JITSupport.bundleIdentifier(forExecutableURL: URL(fileURLWithPath: $0)) }
                if let bundleIdentifier, let resolvedBID, !JITSupport.bundleIdentifiersMatch(resolvedBID, bundleIdentifier) {
                    fputs("altstore-jit-helper: ignoring requestedPID=\(requestedPID) (belongs to \(resolvedBID), expected \(bundleIdentifier))\n", stderr)
                } else {
                    appendUnique(requestedPID)
                }
            }
        }

        // 2. Scan sysctl(KERN_PROC_ALL) + ALTProcPidPath for exact or team-suffixed bundle ID matches.
        let entries = self.snapshotProcesses(excludingPID: excludingPID)
        if let bundleIdentifier {
            for entry in entries {
                if let bid = entry.bundleIdentifier, JITSupport.bundleIdentifiersMatch(bid, bundleIdentifier) {
                    appendUnique(entry.pid)
                }
            }
        }

        if ordered.isEmpty, let executableName, !executableName.isEmpty {
            for entry in entries {
                if let bundleIdentifier, let bid = entry.bundleIdentifier,
                   !JITSupport.bundleIdentifiersMatch(bid, bundleIdentifier) {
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
            .appendingPathComponent("altstore-jit-\(UUID().uuidString).log")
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
                          helperUID: nil,
                          targetPID: nil,
                          attachErrno: nil,
                          detachErrno: nil,
                          beforeRawFlags: nil,
                          afterRawFlags: nil,
                          postTraced: nil,
                          output: "",
                          summary: "posix_spawn errno \(spawnRc) (\(String(cString: strerror(spawnRc))))")
        }

        var status: Int32 = 0
        var waited: pid_t = -1
        repeat {
            waited = waitpid(childPID, &status, 0)
        } while waited == -1 && errno == EINTR

        let output = self.readOutput(at: outputURL)
        let parsed = self.parseAttachLine(from: output)

        guard waited == childPID else {
            let err = errno
            return Result(succeeded: false,
                          source: source,
                          helperPath: path,
                          exitCode: nil,
                          spawnError: err,
                          usedPersonaOverride: actuallyUsedPersona,
                          helperUID: parsed.uid,
                          targetPID: parsed.pid,
                          attachErrno: parsed.attachErrno,
                          detachErrno: parsed.detachErrno,
                          beforeRawFlags: parsed.beforeFlags,
                          afterRawFlags: parsed.afterFlags,
                          postTraced: parsed.traced,
                          targetProbeLine: parsed.targetProbeLine,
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
                          helperUID: parsed.uid,
                          targetPID: parsed.pid,
                          attachErrno: parsed.attachErrno,
                          detachErrno: parsed.detachErrno,
                          beforeRawFlags: parsed.beforeFlags,
                          afterRawFlags: parsed.afterFlags,
                          postTraced: parsed.traced,
                          targetProbeLine: parsed.targetProbeLine,
                          output: output,
                          summary: "killed by signal \(signal)")
        }

        let rawByte = (status >> 8) & 0xff
        let exitCode: Int32 = rawByte == 255 ? -1 : rawByte

        if exitCode == 0 {
            return Result(succeeded: true,
                          source: source,
                          helperPath: path,
                          exitCode: 0,
                          spawnError: nil,
                          usedPersonaOverride: actuallyUsedPersona,
                          helperUID: parsed.uid,
                          targetPID: parsed.pid,
                          attachErrno: parsed.attachErrno,
                          detachErrno: parsed.detachErrno,
                          beforeRawFlags: parsed.beforeFlags,
                          afterRawFlags: parsed.afterFlags,
                          postTraced: parsed.traced,
                          targetProbeLine: parsed.targetProbeLine,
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
                      helperUID: parsed.uid,
                      targetPID: parsed.pid,
                      attachErrno: parsed.attachErrno,
                      detachErrno: parsed.detachErrno,
                      beforeRawFlags: parsed.beforeFlags,
                      afterRawFlags: parsed.afterFlags,
                      postTraced: parsed.traced,
                      targetProbeLine: parsed.targetProbeLine,
                      output: output,
                      summary: "exit \(exitCode)\(extra)")
    }

    private struct ParsedAttachTelemetry {
        var uid: UInt32?
        var pid: Int32?
        var attachErrno: Int32?
        var detachErrno: Int32?
        var beforeFlags: UInt32?
        var afterFlags: UInt32?
        var traced: Bool?
        var targetProbeLine: String?
    }

    private static func parseAttachLine(from output: String) -> ParsedAttachTelemetry {
        var res = ParsedAttachTelemetry()
        for line in output.split(separator: "\n") {
            let s = String(line).trimmingCharacters(in: .whitespacesAndNewlines)
            if s.hasPrefix("TARGET_PROBE|") {
                res.targetProbeLine = s
                continue
            }
            guard s.hasPrefix("JIT_ATTACH|") else { continue }
            var kv: [String: String] = [:]
            for part in s.split(separator: "|").dropFirst() {
                let pair = part.split(separator: "=", maxSplits: 1)
                if pair.count == 2 {
                    kv[String(pair[0])] = String(pair[1])
                }
            }
            res.uid = kv["euid"].flatMap(UInt32.init) ?? kv["uid"].flatMap(UInt32.init)
            res.pid = kv["pid"].flatMap(Int32.init)
            res.attachErrno = kv["attach"].flatMap(Int32.init)
            res.detachErrno = kv["detach"].flatMap(Int32.init)
            if let b = kv["before"], b.hasPrefix("0x") {
                res.beforeFlags = UInt32(b.dropFirst(2), radix: 16)
            }
            if let a = kv["after"], a.hasPrefix("0x") {
                res.afterFlags = UInt32(a.dropFirst(2), radix: 16)
            }
            if let t = kv["traced"], let ti = Int(t), ti >= 0 {
                res.traced = (ti != 0)
            }
        }
        return res
    }

    private static func readOutput(at url: URL) -> String {
        guard let data = try? Data(contentsOf: url), !data.isEmpty else { return "" }
        return String(decoding: data.suffix(8192), as: UTF8.self)
            .replacingOccurrences(of: "\0", with: "")
            .trimmingCharacters(in: .whitespacesAndNewlines)
    }
}
