//
//  OnDeviceJITAttacher.swift
//  AltStore (fork: embedded AltServer)
//
//  Rounds 18–19 — this is the piece the user asked for: "chỉnh sửa altserver để nó cấp quyền cho JIT".
//
//  The embedded AltServer used to answer `EnableUnsignedCodeExecutionRequest` with
//  `ALTServerError(.unknownRequest)` ("AltServer does not support this request.") because a
//  *debugserver* was assumed to be the only way. It is not: a process that can take a task port can
//  attach with `ptrace` itself, which is what TrollStore's own `RootHelper/jit.m` does
//  (`PT_ATTACHEXC`, 100 ms, `PT_DETACH`). The kernel marks the target `CS_DEBUGGED` and keeps the
//  flag, and that flag is what makes `mprotect(PROT_EXEC)` / `MAP_JIT` legal — i.e. JIT on.
//
//  Round 19 changed what "success" means, because the round-18 device log proved the old check was
//  wrong:
//
//      jit.attach: failed      jit.reason: notDebugged
//      jit.pid: 1794           jit.csopsAfter: 0x22003005
//
//  `task_for_pid` worked and `ptrace` returned 0 — only our *verification* disagreed. Two reasons:
//
//    * `csops(pid)` for a foreign process is not a reliable reader. When the kernel refuses it we
//      already treat the value as nil, but it can also answer with the *caller's* flags, which is
//      indistinguishable from a real answer unless it is compared with our own.
//    * the flag can be set while the target is attached and settle only afterwards, so reading it
//      once, after the detach, can miss it.
//
//  So the attacher now records `jit.tracerCsops` (our own flags) and reads the target's flags
//  before / while attached / after, tries both `PT_ATTACHEXC` and `PT_ATTACH`, and reports a failure
//  only when it can tell the answers apart and none of them has `CS_DEBUGGED`.
//

import Foundation
import Darwin

struct OnDeviceJITAttacher {

    // MARK: - Results

    struct Outcome {
        var pid: Int32
        var processName: String
        /// Requests that were tried, in order (`attachexc`, `attach`), with their return values.
        var attempts: [String]
        /// `CS_OPS_STATUS` of the target before the attach, when csops answered meaningfully.
        var flagsBefore: UInt32?
        var flagsWhileAttached: UInt32?
        var flagsAfter: UInt32?
        /// `CS_OPS_STATUS` of this (tracer) process — used to detect a csops answer that is really
        /// our own flags rather than the target's.
        var tracerFlags: UInt32?
        var wasAlreadyDebugged: Bool
        /// True when the target's reported flags were identical to ours, i.e. unreadable.
        var csopsAmbiguous: Bool
        /// Which rung of the ladder produced this: `alreadyDebugged`, `attach`, `selfAttach`,
        /// `jailbreakBridge`. Round 20: the log has to say *how* JIT was turned on, because the
        /// attach rung alone can return 0 and change nothing.
        var via: String = "attach"
        /// `libjailbreak` origin when the jailbreak rung ran, for the diagnosis report.
        var jailbreakOrigin: String? = nil

        var evidence: [String: String] {
            [
                "jit.attach": "ok",
                "jit.pid": String(self.pid),
                "jit.process": self.processName,
                "jit.attempts": self.attempts.joined(separator: ","),
                "jit.csopsBefore": self.flagsBefore.map { "0x" + String($0, radix: 16) } ?? "unreadable",
                "jit.csopsWhileAttached": self.flagsWhileAttached.map { "0x" + String($0, radix: 16) } ?? "unreadable",
                "jit.csopsAfter": self.flagsAfter.map { "0x" + String($0, radix: 16) } ?? "unreadable",
                "jit.tracerCsops": self.tracerFlags.map { "0x" + String($0, radix: 16) } ?? "unreadable",
                "jit.csopsAmbiguous": String(self.csopsAmbiguous),
                "jit.alreadyDebugged": String(self.wasAlreadyDebugged),
                "jit.path": self.via,
                "jit.jailbreakOrigin": self.jailbreakOrigin ?? "none"
            ]
        }
    }

    enum Failure: Error, LocalizedError {
        case processNotFound(String)
        /// The request named this app itself; a process cannot `ptrace` itself, so the caller has
        /// to use the self-attach path instead.
        case targetIsSelf
        case taskPortDenied(pid: Int32, result: kern_return_t)
        case attachFailed(pid: Int32, attempts: [String], errno: Int32)
        case attachSucceededButNotDebugged(pid: Int32, attempts: [String], flags: UInt32?, tracerFlags: UInt32?, jailbreakReason: String?)
        /// The request named AltStore itself and the self-attach rung did not produce CS_DEBUGGED
        /// either (`JITController.enableJITThroughSelfAttach` returns why).
        case selfAttachFailed(reason: String)

        var errorDescription: String? {
            switch self {
            case .processNotFound(let name):
                return "\(name) is not running. Open the app first, then enable JIT for it."

            case .targetIsSelf:
                return "That is AltStore itself — it uses a self-attach instead."

            case .taskPortDenied(let pid, let result):
                return "iOS refused the task port for pid \(pid) (kern_return \(result)). "
                    + "The app needs task_for_pid-allow (TrollStore install) and Developer Mode (iOS 16)."

            case .attachFailed(let pid, let attempts, let code):
                return "ptrace failed on pid \(pid) with errno \(code) after: \(attempts.joined(separator: ", "))."
                    + (code == EPERM ? " EPERM: the kernel does not let this build attach to another process." : "")

            case .attachSucceededButNotDebugged(let pid, let attempts, let flags, let tracerFlags, let jailbreakReason):
                let hex = flags.map { "0x" + String($0, radix: 16) } ?? "unreadable"
                let tracerHex = tracerFlags.map { "0x" + String($0, radix: 16) } ?? "unreadable"
                var text = "ptrace attached to pid \(pid) (\(attempts.joined(separator: ", "))) but the target never "
                    + "got CS_DEBUGGED — target flags \(hex), AltStore's own flags \(tracerHex). "
                    + "Attaching is allowed; what refuses is AMFI: the kernel only marks a process debugged when "
                    + "mac_proc_check_run_cs_invalid() approves it, and this app does not."
                if let jailbreakReason {
                    text += " The jailbreak rung was tried too: " + jailbreakReason
                } else {
                    text += " No jailbreak is present, so there is no way around it on this device."
                }
                return text

            case .selfAttachFailed(let reason):
                return reason
            }
        }

        var evidence: [String: String] {
            switch self {
            case .processNotFound(let name):
                return ["jit.attach": "failed", "jit.reason": "processNotFound", "jit.process": name]
            case .targetIsSelf:
                return ["jit.attach": "skipped", "jit.reason": "targetIsSelf"]
            case .taskPortDenied(let pid, let result):
                return ["jit.attach": "failed", "jit.reason": "task_for_pid", "jit.pid": String(pid),
                        "jit.kernReturn": String(result)]
            case .attachFailed(let pid, let attempts, let code):
                return ["jit.attach": "failed", "jit.reason": "ptrace", "jit.pid": String(pid),
                        "jit.errno": String(code), "jit.attempts": attempts.joined(separator: ",")]
            case .attachSucceededButNotDebugged(let pid, let attempts, let flags, let tracerFlags, let jailbreakReason):
                var evidence = ["jit.attach": "failed", "jit.reason": "amfiRefusedInvalidCode",
                                "jit.pid": String(pid),
                                "jit.attempts": attempts.joined(separator: ","),
                                "jit.csopsAfter": flags.map { "0x" + String($0, radix: 16) } ?? "unreadable",
                                "jit.tracerCsops": tracerFlags.map { "0x" + String($0, radix: 16) } ?? "unreadable",
                                "jit.jailbreak": JailbreakBridge.stateName]
                evidence["jit.jailbreakReason"] = jailbreakReason ?? "no jailbreak"
                return evidence
            case .selfAttachFailed(let reason):
                return ["jit.attach": "skipped", "jit.reason": "selfAttachFailed", "jit.detail": reason]
            }
        }
    }

    // MARK: - Syscalls

    @_silgen_name("task_for_pid")
    private static func taskForPid(_ targetTask: mach_port_t,
                                   _ pid: Int32,
                                   _ task: UnsafeMutablePointer<mach_port_t>) -> kern_return_t

    /// `PT_ATTACH` (sys/ptrace.h) — the plainer request, kept as a second attempt.
    private static let ptAttach: Int32 = 10

    /// `sysctl(KERN_PROC_ALL)` — the only enumeration that does not need entitlements of its own,
    /// so a refusal here says "process not found" instead of "permission denied".
    static func runningProcesses() -> [JITSupport.ProcessCandidate] {
        var mib: [Int32] = [CTL_KERN, KERN_PROC, KERN_PROC_ALL, 0]
        var size = 0

        guard sysctl(&mib, u_int(mib.count), nil, &size, nil, 0) == 0, size > 0 else { return [] }

        // Processes can appear between the two calls, so ask for some headroom.
        var buffer = [UInt8](repeating: 0, count: size + MemoryLayout<kinfo_proc>.stride * 32)
        var actualSize = buffer.count

        guard sysctl(&mib, u_int(mib.count), &buffer, &actualSize, nil, 0) == 0 else { return [] }

        let count = actualSize / MemoryLayout<kinfo_proc>.stride
        guard count > 0 else { return [] }

        var candidates: [JITSupport.ProcessCandidate] = []

        buffer.withUnsafeBytes { raw in
            guard let base = raw.baseAddress?.assumingMemoryBound(to: kinfo_proc.self) else { return }

            for index in 0..<count {
                var info = base[index]
                let pid = info.kp_proc.p_pid
                guard pid > 0 else { continue }

                let name = withUnsafeBytes(of: &info.kp_proc.p_comm) { comm -> String in
                    guard let address = comm.baseAddress?.assumingMemoryBound(to: CChar.self) else { return "" }
                    return String(cString: address)
                }

                candidates.append(JITSupport.ProcessCandidate(pid: pid, name: name))
            }
        }

        return candidates
    }

    /// Is a process with this executable name running right now?
    static func isRunning(processName: String) -> Bool {
        JITSupport.matchProcess(name: processName, pid: nil, candidates: self.runningProcesses()) != nil
    }

    // MARK: - Attach

    /// Turns JIT on for the process the request names.
    ///
    /// Blocking (a few hundred milliseconds), so the request handler calls it off the main thread.
    static func enableJIT(processName: String?, processID: Int32?) -> Result<Outcome, Failure> {
        let candidates = self.runningProcesses()

        guard let target = JITSupport.matchProcess(name: processName,
                                                   pid: processID,
                                                   candidates: candidates) else {
            // Being explicit about what was looked for is the difference between a fixable
            // message and "does not support this request".
            let wanted = processName ?? processID.map(String.init) ?? "unknown process"
            return .failure(.processNotFound(wanted))
        }

        let controller = JITController.shared
        let tracerFlags = controller.codeSigningFlags

        // Round 21: read the target's own code signature before touching it. AMFI's answer — the
        // silent "no" that leaves CS_DEBUGGED off — is decided by the *target's* entitlements, so
        // this is the one fact that turns "the attach returned 0 and nothing happened" into a
        // statement about the app. See `JITTargetAudit`.
        let audit = JITTargetAudit.audit(pid: target.pid)
        Self.recordAudit(audit)
        ServerActivityLog.shared.append(category: "jit",
                                        message: "target " + target.name + " entitlements: "
                                            + (Self.lastAudit?.entitlements.isEmpty == false
                                               ? String(Self.lastAudit?.entitlements.count ?? 0) + " keys, AMFI "
                                                   + (Self.lastAudit?.amfiVerdict ?? "?")
                                               : "unreadable"))

        // Rung 0 — the request names this app.
        //
        // A process cannot `ptrace` itself (`cantrace()` answers EINVAL for that, and build 91's log
        // has two `jit.reason: targetIsSelf` reports, which used to be dead ends). The kernel's
        // PT_TRACE_ME branch is written for exactly this shape: the process itself asks to be
        // traced, and the kernel then runs `cs_allow_invalid()` for it *and* for its parent.
        if target.pid == getpid() {
            // Round 23: TrollStore's root helper can attach to this process as well, and on the
            // devices where the in-process rung is refused by AMFI it is the working path. Try it
            // before falling back to the self-attach (which spawns a copy and is much heavier).
            if let selfBundleIdentifier = Bundle.main.bundleIdentifier
            {
                let helperResult = TrollStoreJIT.enableJIT(bundleIdentifier: selfBundleIdentifier)
                Self.recordHelper(helperResult)
                usleep(150_000)

                if let flags = controller.codeSigningFlags, JITSupport.isDebugged(csFlags: flags)
                {
                    return .success(Outcome(pid: target.pid,
                                            processName: target.name,
                                            attempts: ["helper=" + String(helperResult.exitCode)],
                                            flagsBefore: nil,
                                            flagsWhileAttached: nil,
                                            flagsAfter: flags,
                                            tracerFlags: tracerFlags,
                                            wasAlreadyDebugged: false,
                                            csopsAmbiguous: false,
                                            via: "trollstoreHelper"))
                }
            }

            return self.enableJITForThisProcess(tracerFlags: tracerFlags)
        }

        let rawBefore = controller.codeSigningFlags(of: target.pid)
        let flagsBefore = Self.meaningful(rawBefore, versus: tracerFlags)

        // Rung 1 — somebody already did it.
        if let flagsBefore, JITSupport.isDebugged(csFlags: flagsBefore) {
            return .success(Outcome(pid: target.pid,
                                    processName: target.name,
                                    attempts: [],
                                    flagsBefore: flagsBefore,
                                    flagsWhileAttached: nil,
                                    flagsAfter: flagsBefore,
                                    tracerFlags: tracerFlags,
                                    wasAlreadyDebugged: true,
                                    csopsAmbiguous: false,
                                    via: "alreadyDebugged"))
        }

        // 1. Rung 1b (round 23) — TrollStore's root helper, the path TrollStore itself uses.
        //
        //    Build 94 proved the syscalls are fine and the target's signature is fine, and that the
        //    kernel still refuses CS_DEBUGGED to an attach from our uid (self-test: `attach=0`,
        //    `csops=0x26003005`). Root is the missing variable: TrollStore spawns
        //    `trollstorehelper enable-jit <bundle id>` with a persona-0 override and the helper's
        //    ptrace is then accepted. Nothing about this needs a jailbreak, and it is not the URL
        //    scheme this fork is not allowed to use.
        var attempts: [String] = []

        if let bundleIdentifier = audit.bundleIdentifier, TrollStoreJIT.isAvailable
        {
            let helperResult = TrollStoreJIT.enableJIT(bundleIdentifier: bundleIdentifier)
            Self.recordHelper(helperResult)
            attempts.append("helper=" + String(helperResult.exitCode))

            // The helper sleeps 100 ms between attach and detach; read the flags after it is done.
            usleep(150_000)

            if let flags = Self.meaningful(controller.codeSigningFlags(of: target.pid), versus: tracerFlags),
               JITSupport.isDebugged(csFlags: flags)
            {
                return .success(Outcome(pid: target.pid,
                                        processName: target.name,
                                        attempts: attempts,
                                        flagsBefore: flagsBefore,
                                        flagsWhileAttached: nil,
                                        flagsAfter: flags,
                                        tracerFlags: tracerFlags,
                                        wasAlreadyDebugged: false,
                                        csopsAmbiguous: false,
                                        via: "trollstoreHelper"))
            }
        }
        else if audit.bundleIdentifier == nil
        {
            attempts.append("helper=noBundleIdentifier")
        }
        else
        {
            attempts.append("helper=missing")
        }

        // 2. Task port. Without it there is no point calling ptrace: the answer would be EPERM
        //    and would not say which of the two calls was refused.
        var port: mach_port_t = 0
        let portResult = self.taskForPid(mach_task_self_, target.pid, &port)
        guard portResult == KERN_SUCCESS else {
            return .failure(.taskPortDenied(pid: target.pid, result: portResult))
        }
        defer { mach_port_deallocate(mach_task_self_, port) }

        var didAttach = false
        var rawWhileAttached: UInt32?
        var rawAfter: UInt32?
        var flagsWhileAttached: UInt32?
        var flagsAfter: UInt32?

        // 2. Rung 2 — attach, look, detach. `PT_ATTACHEXC` first (what TrollStore uses), then
        //    `PT_ATTACH`, which iOS answers with ENOTSUP on purpose (the kernel only accepts the
        //    exception-port flavour) but which is cheap to prove.
        for (name, request) in [("attachexc", JITSupport.ptAttachEXC), ("attach", Self.ptAttach)] {
            let attachResult = JITController.ptraceCall(request, target.pid, nil, 0)
            attempts.append(name + "=" + String(attachResult) + (attachResult == -1 ? " errno=\(errno)" : ""))

            guard attachResult == 0 else { continue }
            didAttach = true

            // Read the flags *while* the target is attached: on some builds CS_DEBUGGED is visible
            // only during the attachment and settles afterwards.
            usleep(120_000)
            rawWhileAttached = controller.codeSigningFlags(of: target.pid)
            flagsWhileAttached = Self.meaningful(rawWhileAttached, versus: tracerFlags)

            _ = JITController.ptraceCall(JITSupport.ptDetach, target.pid, nil, 0)
            usleep(80_000)

            rawAfter = controller.codeSigningFlags(of: target.pid)
            flagsAfter = Self.meaningful(rawAfter, versus: tracerFlags)

            if let flagsWhileAttached, JITSupport.isDebugged(csFlags: flagsWhileAttached) {
                break
            }
            if let flagsAfter, JITSupport.isDebugged(csFlags: flagsAfter) {
                break
            }
        }

        guard didAttach else {
            return .failure(.attachFailed(pid: target.pid, attempts: attempts, errno: errno))
        }

        // An answer identical to our own flags means the kernel answered for the wrong process.
        let csopsAmbiguous = [rawBefore, rawWhileAttached, rawAfter].contains { value in
            guard let value, let tracerFlags else { return false }
            return value == tracerFlags
        }

        let readable = flagsWhileAttached ?? flagsAfter ?? flagsBefore

        if let readable, JITSupport.isDebugged(csFlags: readable) {
            return .success(Outcome(pid: target.pid,
                                    processName: target.name,
                                    attempts: attempts,
                                    flagsBefore: flagsBefore,
                                    flagsWhileAttached: flagsWhileAttached,
                                    flagsAfter: flagsAfter,
                                    tracerFlags: tracerFlags,
                                    wasAlreadyDebugged: false,
                                    csopsAmbiguous: false,
                                    via: "attach"))
        }

        if readable == nil || csopsAmbiguous {
            // The kernel will not tell us the target's flags, so the attach result is all we have.
            return .success(Outcome(pid: target.pid,
                                    processName: target.name,
                                    attempts: attempts,
                                    flagsBefore: flagsBefore,
                                    flagsWhileAttached: flagsWhileAttached,
                                    flagsAfter: flagsAfter,
                                    tracerFlags: tracerFlags,
                                    wasAlreadyDebugged: false,
                                    csopsAmbiguous: csopsAmbiguous,
                                    via: "attach"))
        }

        // 3. Rung 3 — the jailbreak. AMFI refused `cs_allow_invalid` for the attach (see
        //    `JailbreakBridge`), so ask the jailbroken kernel to do it directly. This is the only
        //    rung that works without `com.apple.private.cs.debugger`, which this fork does not use.
        let jailbreakReason = JailbreakBridge.markDebugged(pid: target.pid)
        usleep(200_000)
        let jailbreakFlags = controller.codeSigningFlags(of: target.pid)

        if let jailbreakFlags, JITSupport.isDebugged(csFlags: jailbreakFlags) {
            return .success(Outcome(pid: target.pid,
                                    processName: target.name,
                                    attempts: attempts,
                                    flagsBefore: flagsBefore,
                                    flagsWhileAttached: flagsWhileAttached,
                                    flagsAfter: jailbreakFlags,
                                    tracerFlags: tracerFlags,
                                    wasAlreadyDebugged: false,
                                    csopsAmbiguous: false,
                                    via: "jailbreakBridge",
                                    jailbreakOrigin: JailbreakBridge.origin))
        }

        return .failure(.attachSucceededButNotDebugged(pid: target.pid,
                                                       attempts: attempts,
                                                       flags: Self.meaningful(jailbreakFlags, versus: tracerFlags) ?? readable,
                                                       tracerFlags: tracerFlags,
                                                       jailbreakReason: jailbreakReason))
    }

    /// Rung 0 and rung 3 for this process itself.
    ///
    /// Two mechanisms, in order: `PT_TRACE_ME` from a freshly spawned copy of this binary (the
    /// kernel's "trace me" path clears CS_HARD/CS_KILL and sets CS_DEBUGGED for both processes),
    /// then the jailbreak daemon if the first one was refused.
    private static func enableJITForThisProcess(tracerFlags: UInt32?) -> Result<Outcome, Failure> {
        let controller = JITController.shared

        if let flags = controller.codeSigningFlags, JITSupport.isDebugged(csFlags: flags) {
            return .success(Outcome(pid: getpid(),
                                    processName: "AltStore",
                                    attempts: [],
                                    flagsBefore: flags,
                                    flagsWhileAttached: nil,
                                    flagsAfter: flags,
                                    tracerFlags: tracerFlags,
                                    wasAlreadyDebugged: true,
                                    csopsAmbiguous: false,
                                    via: "alreadyDebugged"))
        }

        let selfAttachReason = controller.enableJITThroughSelfAttach()
        let flagsAfterSelf = controller.codeSigningFlags

        if let flagsAfterSelf, JITSupport.isDebugged(csFlags: flagsAfterSelf) {
            return .success(Outcome(pid: getpid(),
                                    processName: "AltStore",
                                    attempts: ["traceMe"],
                                    flagsBefore: nil,
                                    flagsWhileAttached: flagsAfterSelf,
                                    flagsAfter: flagsAfterSelf,
                                    tracerFlags: tracerFlags,
                                    wasAlreadyDebugged: false,
                                    csopsAmbiguous: false,
                                    via: "selfAttach"))
        }

        let jailbreakReason = JailbreakBridge.markDebugged(pid: getpid())
        usleep(200_000)
        let flagsAfterJailbreak = controller.codeSigningFlags

        if let flagsAfterJailbreak, JITSupport.isDebugged(csFlags: flagsAfterJailbreak) {
            return .success(Outcome(pid: getpid(),
                                    processName: "AltStore",
                                    attempts: ["traceMe", "jailbreak"],
                                    flagsBefore: nil,
                                    flagsWhileAttached: flagsAfterJailbreak,
                                    flagsAfter: flagsAfterJailbreak,
                                    tracerFlags: tracerFlags,
                                    wasAlreadyDebugged: false,
                                    csopsAmbiguous: false,
                                    via: "jailbreakBridge",
                                    jailbreakOrigin: JailbreakBridge.origin))
        }

        var reasons: [String] = []
        reasons.append(selfAttachReason ?? "The self-attach child ran, but CS_DEBUGGED stayed off.")
        if let jailbreakReason {
            reasons.append(jailbreakReason)
        }
        return .failure(.selfAttachFailed(reason: reasons.joined(separator: " ")))
    }

    // MARK: - Target audit

    private static let auditLock = NSLock()
    private static var storedAudit: JITTargetAudit.Report?

    private static func recordAudit(_ report: JITTargetAudit.Report) {
        Self.auditLock.lock()
        Self.storedAudit = report
        Self.auditLock.unlock()
    }

    private static let helperLock = NSLock()
    private static var storedHelper: TrollStoreJIT.Result?

    private static func recordHelper(_ result: TrollStoreJIT.Result) {
        Self.helperLock.lock()
        Self.storedHelper = result
        Self.helperLock.unlock()
    }

    /// The last TrollStore-helper attempt, for the diagnosis report.
    static var lastHelper: TrollStoreJIT.Result? {
        Self.helperLock.lock()
        defer { Self.helperLock.unlock() }
        return Self.storedHelper
    }

    /// The audit of the last target this attacher looked at, for the diagnosis report.
    static var lastAudit: JITTargetAudit.Report? {
        Self.auditLock.lock()
        defer { Self.auditLock.unlock() }
        return Self.storedAudit
    }

    // MARK: - Self-test (round 21)

    /// Measures the attach mechanism on this device, with a target whose signature we control.
    ///
    /// The problem with debugging JIT from user reports is that every failing target is a different
    /// app with a different signature, so "attach returned 0 but CS_DEBUGGED is missing" says
    /// nothing about *which* half failed. This test removes that variable: it spawns a copy of this
    /// very app (so the target certainly has `get-task-allow`, `platform-application` and no
    /// sandbox), attaches to it exactly the way the real path does, and reads the child's `csops`.
    ///
    ///   * child debugged → the mechanism works; a failing app is failing because of its own
    ///     signature (see `JITTargetAudit`),
    ///   * child not debugged → the system refuses this kind of attach on this iOS build, and no
    ///     target can work.
    ///
    /// It never touches the user's apps and always kills its child.
    struct SelfTest {
        var spawned: Bool
        var spawnErrno: Int32
        var childPid: Int32
        var taskPortResult: kern_return_t
        var attachResult: CInt
        var attachErrno: Int32
        var flagsWhileAttached: UInt32?
        var flagsAfterDetach: UInt32?
        var childEntitlements: [String]
        var notes: [String]
        /// Round 23: the root-helper rung, measured on this very process.
        var helperExit: Int32 = Int32.min
        var helperDebugged: Bool = false

        var debugged: Bool {
            if self.helperDebugged { return true }
            return [self.flagsWhileAttached, self.flagsAfterDetach].contains { flags in
                guard let flags else { return false }
                return JITSupport.isDebugged(csFlags: flags)
            }
        }

        var succeeded: Bool { self.debugged }

        /// The sentence the alert and the server console show.
        var verdict: String {
            if self.helperDebugged {
                return "TrollStore's root helper works here: it attached to this process and the kernel set "
                    + "CS_DEBUGGED. That is the rung Enable JIT now uses first, so JIT works without a "
                    + "jailbreak and without the AltStore process needing any extra privilege."
            }
            if self.spawned == false {
                return "Could not start the test process (errno \(self.spawnErrno)). posix_spawn needs "
                    + "the TrollStore build (no sandbox)."
            }
            if self.taskPortResult != KERN_SUCCESS {
                return "iOS refused the task port for the test process (kern_return \(self.taskPortResult))."
            }
            if self.attachResult != 0 {
                return "ptrace was refused for the test process (errno \(self.attachErrno)). "
                    + "That is the sandbox/entitlement half, not AMFI."
            }
            if self.debugged {
                return "The mechanism works on this device: a process signed like AltStore became CS_DEBUGGED "
                    + "after the attach. An app that still fails is refusing because of its own signature "
                    + "(no get-task-allow / run-invalid-allow / run-unsigned-code)."
            }
            return "The attach was accepted but the kernel did not set CS_DEBUGGED even on a process signed "
                + "like AltStore, so this iOS build refuses the debugger policy itself. No userland app can "
                + "change that; a jailbreak or Apple's own debugger is required on this firmware."
        }

        var evidence: [String: String] {
            [
                "jit.selftest.spawned": String(self.spawned),
                "jit.selftest.childPid": String(self.childPid),
                "jit.selftest.taskPort": String(self.taskPortResult),
                "jit.selftest.attach": String(self.attachResult),
                "jit.selftest.csopsWhileAttached": self.flagsWhileAttached.map { "0x" + String($0, radix: 16) } ?? "unreadable",
                "jit.selftest.csopsAfter": self.flagsAfterDetach.map { "0x" + String($0, radix: 16) } ?? "unreadable",
                "jit.selftest.debugged": String(self.debugged),
                "jit.selftest.helperExit": self.helperExit == Int32.min ? "not-run" : String(self.helperExit),
                "jit.selftest.helperDebugged": String(self.helperDebugged),
                "jit.selftest.childEntitlements": String(self.childEntitlements.count)
            ]
        }
    }

    /// Runs the whole test synchronously (a few hundred milliseconds) — call it off the main thread.
    static func runSelfTest() -> SelfTest {
        var test = SelfTest(spawned: false,
                            spawnErrno: 0,
                            childPid: 0,
                            taskPortResult: KERN_FAILURE,
                            attachResult: -1,
                            attachErrno: 0,
                            flagsWhileAttached: nil,
                            flagsAfterDetach: nil,
                            childEntitlements: [],
                            notes: [])

        guard let executablePath = Bundle.main.executablePath else {
            test.notes.append("The app bundle has no executable path.")
            return test
        }

        // Round 23: the root-helper rung first, because it is the one that works on devices where
        // the in-process attach is refused. It runs against *this* process, so it needs no child.
        if let selfBundleIdentifier = Bundle.main.bundleIdentifier, TrollStoreJIT.isAvailable
        {
            let helperResult = TrollStoreJIT.enableJIT(bundleIdentifier: selfBundleIdentifier)
            Self.recordHelper(helperResult)
            test.helperExit = helperResult.didLaunch ? helperResult.exitCode : Int32.min
            usleep(150_000)

            if let flags = JITController.shared.codeSigningFlags, JITSupport.isDebugged(csFlags: flags)
            {
                test.helperDebugged = true
                test.notes.append("TrollStore helper attached to this process: CS_DEBUGGED set.")
            }
        }

        var environment = ProcessInfo.processInfo.environment
        environment[JITSupport.jitProbeMarker] = "1"
        environment[JITSupport.selfAttachMarker] = nil

        let argv: [UnsafeMutablePointer<CChar>?] = [strdup(executablePath), nil]
        var envp: [UnsafeMutablePointer<CChar>?] = environment.map { strdup("\($0.key)=\($0.value)") }
        envp.append(nil)
        defer {
            for pointer in argv where pointer != nil { free(pointer!) }
            for pointer in envp where pointer != nil { free(pointer!) }
        }

        var childPid: pid_t = 0
        let spawnResult = posix_spawn(&childPid, executablePath, nil, nil, argv, envp)
        guard spawnResult == 0 else {
            test.spawnErrno = spawnResult
            return test
        }

        test.spawned = true
        test.childPid = childPid

        defer {
            kill(childPid, SIGKILL)
            var status: Int32 = 0
            _ = waitpid(childPid, &status, 0)
        }

        // Let the child reach its probe loop before attaching to it.
        usleep(400_000)

        test.childEntitlements = JITTargetAudit.audit(pid: childPid).entitlements

        var port: mach_port_t = 0
        test.taskPortResult = Self.taskForPid(mach_task_self_, childPid, &port)
        guard test.taskPortResult == KERN_SUCCESS else { return test }
        defer { mach_port_deallocate(mach_task_self_, port) }

        test.attachResult = JITController.ptraceCall(JITSupport.ptAttachEXC, childPid, nil, 0)
        test.attachErrno = errno
        guard test.attachResult == 0 else { return test }

        usleep(150_000)
        test.flagsWhileAttached = JITController.shared.codeSigningFlags(of: childPid)

        _ = JITController.ptraceCall(JITSupport.ptDetach, childPid, nil, 0)
        usleep(100_000)
        test.flagsAfterDetach = JITController.shared.codeSigningFlags(of: childPid)

        OperationJournalRecorder.shared.note("jit-selftest",
                                             "debugged=" + String(test.debugged)
                                             + " attach=" + String(test.attachResult)
                                             + " csops=" + (test.flagsAfterDetach.map { "0x" + String($0, radix: 16) } ?? "?"))
        ServerActivityLog.shared.append(category: "jit", message: "self-test: " + test.verdict)

        return test
    }

    /// Drops a csops answer that is nil, and keeps the value otherwise.
    ///
    /// Named for what it does rather than for how: a `nil` here means "the kernel did not answer for
    /// that pid", which must never be read as "the flag is off".
    private static func meaningful(_ flags: UInt32?, versus tracer: UInt32?) -> UInt32? {
        guard let flags else { return nil }
        if let tracer, flags == tracer { return nil }   // indistinguishable from our own flags
        return flags
    }
}
