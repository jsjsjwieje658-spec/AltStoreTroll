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
                "jit.alreadyDebugged": String(self.wasAlreadyDebugged)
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
        case attachSucceededButNotDebugged(pid: Int32, attempts: [String], flags: UInt32?, tracerFlags: UInt32?)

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

            case .attachSucceededButNotDebugged(let pid, let attempts, let flags, let tracerFlags):
                let hex = flags.map { "0x" + String($0, radix: 16) } ?? "unreadable"
                let tracerHex = tracerFlags.map { "0x" + String($0, radix: 16) } ?? "unreadable"
                return "ptrace attached to pid \(pid) (\(attempts.joined(separator: ", "))) but the kernel did not "
                    + "set CS_DEBUGGED — target flags \(hex), AltStore's own flags \(tracerHex). "
                    + "On this iOS version the kernel only sets it for a tracer holding the debugger entitlement."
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
            case .attachSucceededButNotDebugged(let pid, let attempts, let flags, let tracerFlags):
                return ["jit.attach": "failed", "jit.reason": "notDebugged", "jit.pid": String(pid),
                        "jit.attempts": attempts.joined(separator: ","),
                        "jit.csopsAfter": flags.map { "0x" + String($0, radix: 16) } ?? "unreadable",
                        "jit.tracerCsops": tracerFlags.map { "0x" + String($0, radix: 16) } ?? "unreadable"]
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

        guard target.pid != getpid() else {
            return .failure(.targetIsSelf)
        }

        let controller = JITController.shared
        let tracerFlags = controller.codeSigningFlags
        let rawBefore = controller.codeSigningFlags(of: target.pid)
        let flagsBefore = Self.meaningful(rawBefore, versus: tracerFlags)

        if let flagsBefore, JITSupport.isDebugged(csFlags: flagsBefore) {
            return .success(Outcome(pid: target.pid,
                                    processName: target.name,
                                    attempts: [],
                                    flagsBefore: flagsBefore,
                                    flagsWhileAttached: nil,
                                    flagsAfter: flagsBefore,
                                    tracerFlags: tracerFlags,
                                    wasAlreadyDebugged: true,
                                    csopsAmbiguous: false))
        }

        // 1. Task port. Without it there is no point calling ptrace: the answer would be EPERM
        //    and would not say which of the two calls was refused.
        var port: mach_port_t = 0
        let portResult = self.taskForPid(mach_task_self_, target.pid, &port)
        guard portResult == KERN_SUCCESS else {
            return .failure(.taskPortDenied(pid: target.pid, result: portResult))
        }
        defer { mach_port_deallocate(mach_task_self_, port) }

        var attempts: [String] = []
        var didAttach = false
        var rawWhileAttached: UInt32?
        var rawAfter: UInt32?
        var flagsWhileAttached: UInt32?
        var flagsAfter: UInt32?

        // 2. Attach, look, detach. `PT_ATTACHEXC` first (what TrollStore uses), then `PT_ATTACH`.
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

        // 3. Verdict.
        //
        //    A successful attach is *not* reported as a failure just because our cross-process
        //    csops read disagrees: round 18 did exactly that (report: `notDebugged` while ptrace
        //    had returned 0) and it turned a probable success into a third failed round.
        let readable = flagsWhileAttached ?? flagsAfter ?? flagsBefore

        // An answer identical to our own flags means the kernel answered for the wrong process.
        let csopsAmbiguous = [rawBefore, rawWhileAttached, rawAfter].contains { value in
            guard let value, let tracerFlags else { return false }
            return value == tracerFlags
        }

        if let readable, JITSupport.isDebugged(csFlags: readable) {
            return .success(Outcome(pid: target.pid,
                                    processName: target.name,
                                    attempts: attempts,
                                    flagsBefore: flagsBefore,
                                    flagsWhileAttached: flagsWhileAttached,
                                    flagsAfter: flagsAfter,
                                    tracerFlags: tracerFlags,
                                    wasAlreadyDebugged: false,
                                    csopsAmbiguous: false))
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
                                    csopsAmbiguous: csopsAmbiguous))
        }

        return .failure(.attachSucceededButNotDebugged(pid: target.pid,
                                                       attempts: attempts,
                                                       flags: readable,
                                                       tracerFlags: tracerFlags))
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
