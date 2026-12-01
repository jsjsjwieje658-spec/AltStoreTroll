//
//  SocketABIProbe.swift
//  AltStore (fork)
//
//  Measures `KernelExploitABI` on this device — the one input to the DarkSword/ClearSword plan
//  that can be checked in one syscall instead of guessed.
//
//  Safety
//  ------
//  Exactly three calls, all through the C helpers in `AltStore-Bridging-Header.h`:
//      socket(AF_INET6, SOCK_DGRAM, IPPROTO_ICMPV6)     -> a plain ICMPv6 socket
//      ALTFileportMakeport(fd, &port)                   -> the port the exploit's spray uses first
//      ALTProcInfoFileportSocketInfo(port, buf, 0x400)  -> proc_info(PROC_PIDFILEPORTINFO)
//  then the port is deallocated and the socket closed. No spray, no race, no memory mapping, no
//  write to anything outside this process.
//
//  Everything private (fileport_makeport, SYS_proc_info) lives in C on purpose
//  --------------------------------------------------------------------------
//  The simulator SDK — which is what CI compiles against — declares neither `fileport_makeport`
//  nor `__proc_info`, and `import Darwin` does not export them. Calling them from Swift means
//  either a fragile `@_silgen_name` or a declaration the SDK may not have; a small C helper that
//  resolves the symbol with `dlsym` and returns `ENOSYS` when it is absent compiles everywhere,
//  which is why the C side is the only place that touches them. The Swift side therefore carries
//  no private ABI and stays unit-testable.
//
//  A refused step yields `.notMeasured`, which is a truthful answer and never an optimistic one.
//

import Foundation

final class SocketABIProbe {

    static let shared = SocketABIProbe()

    /// The most recent measurement, kept so the readiness engine and the Settings screen do not
    /// each have to re-run it.
    private(set) var lastOutcome: Outcome?
    private let lock = NSLock()

    struct Outcome {
        var verification: KernelExploitABI.Verification
        var gencnt: UInt64
        /// `errno` of the first step that failed, for the report. 0 when everything succeeded.
        var failedStep: Int32
        var failedStepName: String?

        var summary: String {
            if let name = failedStepName {
                return "\(verification.localizedTitle) — \(name) failed (errno \(failedStep))"
            }
            return verification.localizedTitle
        }
    }

    /// Runs (or returns the cached) measurement. The call is cheap, but it is also idempotent, so
    /// caching only prevents pointless repetition within a screen refresh.
    func run(reuseCache: Bool = true) -> Outcome {
        self.lock.lock()
        defer { self.lock.unlock() }

        if reuseCache, let outcome = self.lastOutcome {
            return outcome
        }

        let outcome = self.measure()
        self.lastOutcome = outcome
        return outcome
    }

    // MARK: Steps

    private func measure() -> Outcome {
        // 1. A plain ICMPv6 socket. Same family the spray uses, but exactly one.
        let fd = socket(AF_INET6, SOCK_DGRAM, IPPROTO_ICMPV6)
        guard fd >= 0 else {
            return Outcome(verification: .notMeasured, gencnt: 0, failedStep: errno,
                           failedStepName: "socket(AF_INET6, SOCK_DGRAM, IPPROTO_ICMPV6)")
        }
        defer { close(fd) }

        // 2. Turn it into a fileport — the handle proc_info needs.
        var port: mach_port_t = 0
        var stepErrno: Int32 = 0
        guard ALTFileportMakeport(fd, &port, &stepErrno) == 0, port != 0 else {
            return Outcome(verification: .notMeasured, gencnt: 0, failedStep: stepErrno,
                           failedStepName: "fileport_makeport")
        }
        defer { mach_port_deallocate(mach_task_self_, port) }

        // 3. Ask XNU for the socket_fdinfo of that fileport.
        var buffer = [UInt8](repeating: 0, count: KernelExploitABI.bufferSize)
        var callErrno: Int32 = 0
        let callResult: Int32 = buffer.withUnsafeMutableBytes { raw in
            guard let base = raw.baseAddress else { return -1 }
            return ALTProcInfoFileportSocketInfo(port, base, Int32(KernelExploitABI.bufferSize), &callErrno)
        }
        guard callResult >= 0 else {
            return Outcome(verification: .notMeasured, gencnt: 0, failedStep: callErrno,
                           failedStepName: "proc_info(PROC_PIDFILEPORTINFO)")
        }

        let (verification, gencnt) = KernelExploitABI().verify(buffer: buffer)
        return Outcome(verification: verification, gencnt: gencnt, failedStep: 0, failedStepName: nil)
    }

    // MARK: Evidence

    /// `kernel.abi.*` keys, for the readiness/self-test report.
    func evidence() -> [String: String] {
        let outcome = self.run()
        let abi = KernelExploitABI()
        var evidence: [String: String] = [:]
        for line in abi.evidenceLines(measured: outcome.verification, gencnt: outcome.gencnt) {
            let parts = line.split(separator: "=", maxSplits: 1)
            if parts.count == 2 { evidence[String(parts[0])] = String(parts[1]) }
        }
        evidence["kernel.abi.summary"] = outcome.summary
        if outcome.failedStep != 0 {
            evidence["kernel.abi.failedStep"] = outcome.failedStepName ?? "unknown"
            evidence["kernel.abi.errno"] = String(outcome.failedStep)
        }
        return evidence
    }
}
