//
//  OnDeviceJITAttacher.swift
//  AltStore (fork: embedded AltServer)
//
//  Round 18 — this is the piece the user asked for: "chỉnh sửa altserver để nó cấp quyền cho JIT".
//
//  The embedded AltServer used to answer `EnableUnsignedCodeExecutionRequest` with
//  `ALTServerError(.unknownRequest)` ("AltServer does not support this request.") because a
//  *debugserver* was assumed to be the only way. It is not: a process that is allowed to take a
//  task port can attach with `ptrace` itself, which is exactly what TrollStore's own
//  `RootHelper/jit.m` does (`PT_ATTACHEXC`, 100 ms, `PT_DETACH`). The kernel sets `CS_DEBUGGED` on
//  the target and keeps it after the detach, and that flag is what makes `mprotect(PROT_EXEC)` /
//  `MAP_JIT` legal — i.e. JIT on.
//
//  Three calls, in order:
//
//      1. task_for_pid(mach_task_self_, pid, &port)   needs `task_for_pid-allow`
//                                                     (+ platform-application), both of which are
//                                                     in AltStore-TrollStore.entitlements.
//      2. ptrace(PT_ATTACHEXC, pid, 0, 0)             needs the same privilege. Deliberately NOT
//                                                     com.apple.private.cs.debugger: TrollStore's
//                                                     README lists that entitlement as banned on
//                                                     iOS 15+ A12+, where an app signed with it
//                                                     crashes at launch.
//      3. ptrace(PT_DETACH, pid, 0, 0)                the target keeps running; CS_DEBUGGED stays.
//
//  Every step is journaled and every failure carries its errno/kern_return, because "does not
//  support this request" was the sentence that hid this for three rounds.
//

import Foundation
import Darwin

struct OnDeviceJITAttacher {

    // MARK: - Results

    struct Outcome {
        var pid: Int32
        var processName: String
        /// `CS_OPS_STATUS` before the attach, when csops answered for that pid.
        var flagsBefore: UInt32?
        /// `CS_OPS_STATUS` after the attach/detach, when csops answered for that pid.
        var flagsAfter: UInt32?
        /// True when the target was already `CS_DEBUGGED` (nothing to do, still a success).
        var wasAlreadyDebugged: Bool

        var evidence: [String: String] {
            [
                "jit.attach": "ok",
                "jit.pid": String(self.pid),
                "jit.process": self.processName,
                "jit.csopsBefore": self.flagsBefore.map { "0x" + String($0, radix: 16) } ?? "unreadable",
                "jit.csopsAfter": self.flagsAfter.map { "0x" + String($0, radix: 16) } ?? "unreadable",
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
        case attachFailed(pid: Int32, errno: Int32)
        case attachSucceededButNotDebugged(pid: Int32, flags: UInt32?)

        var errorDescription: String? {
            switch self {
            case .processNotFound(let name):
                return "\(name) is not running. Open the app first, then enable JIT for it."

            case .targetIsSelf:
                return "That is AltStore itself — it uses a self-attach instead."

            case .taskPortDenied(let pid, let result):
                return "iOS refused the task port for pid \(pid) (kern_return \(result)). "
                    + "The app needs task_for_pid-allow (TrollStore install) and Developer Mode (iOS 16)."

            case .attachFailed(let pid, let code):
                return "ptrace(PT_ATTACHEXC) on pid \(pid) failed with errno \(code)"
                    + (code == EPERM ? " (EPERM: the kernel does not allow this build to attach)." : ".")

            case .attachSucceededButNotDebugged(let pid, let flags):
                let hex = flags.map { "0x" + String($0, radix: 16) } ?? "unreadable"
                return "The attach succeeded but pid \(pid) is still not CS_DEBUGGED (flags \(hex))."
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
            case .attachFailed(let pid, let code):
                return ["jit.attach": "failed", "jit.reason": "ptrace", "jit.pid": String(pid),
                        "jit.errno": String(code)]
            case .attachSucceededButNotDebugged(let pid, let flags):
                return ["jit.attach": "failed", "jit.reason": "notDebugged", "jit.pid": String(pid),
                        "jit.csopsAfter": flags.map { "0x" + String($0, radix: 16) } ?? "unreadable"]
            }
        }
    }

    // MARK: - Syscalls

    @_silgen_name("task_for_pid")
    private static func taskForPid(_ targetTask: mach_port_t,
                                   _ pid: Int32,
                                   _ task: UnsafeMutablePointer<mach_port_t>) -> kern_return_t

    /// `sysctl(KERN_PROC_ALL)` — the only enumeration that does not need entitlements of its own,
    /// so a refusal here says "process not found" instead of "permission denied".
    private static func runningProcesses() -> [JITSupport.ProcessCandidate] {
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

    // MARK: - Attach

    /// Turns JIT on for the process the request names.
    ///
    /// Blocking (about 250 ms of `usleep`), so the request handler calls it off the main thread.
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
        let flagsBefore = controller.codeSigningFlags(of: target.pid)

        if let flagsBefore, JITSupport.isDebugged(csFlags: flagsBefore) {
            return .success(Outcome(pid: target.pid,
                                    processName: target.name,
                                    flagsBefore: flagsBefore,
                                    flagsAfter: flagsBefore,
                                    wasAlreadyDebugged: true))
        }

        // 1. Task port. Without it there is no point calling ptrace: the answer would be EPERM
        //    and would not say which of the two calls was refused.
        var port: mach_port_t = 0
        let portResult = self.taskForPid(mach_task_self_, target.pid, &port)
        guard portResult == KERN_SUCCESS else {
            return .failure(.taskPortDenied(pid: target.pid, result: portResult))
        }
        defer { mach_port_deallocate(mach_task_self_, port) }

        // 2. Attach.
        let attachResult = JITController.ptraceCall(JITSupport.ptAttachEXC, target.pid, nil, 0)
        guard attachResult == 0 else {
            let code = errno
            return .failure(.attachFailed(pid: target.pid, errno: code))
        }

        // TrollStore uses 100 ms; a little more leaves room for a busy device without making the
        // user wait.
        usleep(150_000)

        // 3. Detach. CS_DEBUGGED stays set; the target keeps running.
        _ = JITController.ptraceCall(JITSupport.ptDetach, target.pid, nil, 0)

        // Verify, when the kernel lets us read another process's flags.
        var flagsAfter = controller.codeSigningFlags(of: target.pid)
        if flagsAfter == nil {
            for _ in 0..<10 {
                usleep(50_000)
                flagsAfter = controller.codeSigningFlags(of: target.pid)
                if flagsAfter != nil { break }
            }
        }

        if let flagsAfter, !JITSupport.isDebugged(csFlags: flagsAfter) {
            return .failure(.attachSucceededButNotDebugged(pid: target.pid, flags: flagsAfter))
        }

        return .success(Outcome(pid: target.pid,
                                processName: target.name,
                                flagsBefore: flagsBefore,
                                flagsAfter: flagsAfter,
                                wasAlreadyDebugged: false))
    }
}
