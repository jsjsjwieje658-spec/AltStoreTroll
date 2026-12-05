//
//  DarkSwordController.swift
//  AltStore (fork)
//
//  Owns the automatic exploit pipeline. Runs ds_run() on a background queue the
//  moment the app launches (the round-50 request: "tự động exploit ngay lập tức"),
//  caches verified offset facts between runs, and keeps a panic-surviving circuit
//  breaker (the one piece of the round-35 auto-run design worth keeping verbatim:
//  the state is written to disk BEFORE the kernel is touched — the only ordering
//  that works when the failure mode is "the process and the OS die together").
//
//  What the rewrite REMOVES from the previous 50 rounds: the 5,900-line discovery
//  scaffolding (KernelOffsetDiscovery / KernelChainResolver / KernelApertureProbe /
//  KernelMacLabelSurvey / KernelProcRoIdentity / telemetry / forensics). The engine
//  now verifies each candidate against a kernel invariant inline (a wrong candidate
//  costs safe reads), so there is nothing left to "discover" or store — only a small
//  cache of which candidates won, for a faster NEXT run.
//

import Foundation
#if canImport(Darwin)
import Darwin
#endif

final class DarkSwordController {
    static let shared = DarkSwordController()

    // MARK: Status

    enum Status: Equatable {
        case idle
        case running
        case escalated          // csflags + uid + sandbox all applied
        case partial(reason: String)
        case failed(reason: String)
        case unsupported(reason: String)
    }

    private let stateLock = NSLock()
    private var _status: Status = .idle
    private(set) var lastReportSummary: String = ""
    private var logLines: [String] = []
    private let logLimit = 600

    var status: Status {
        self.stateLock.lock()
        defer { self.stateLock.unlock() }
        return self._status
    }

    var engineAvailable: Bool { !Self.isSimulator }

    private static var isSimulator: Bool {
        #if targetEnvironment(simulator)
        return true
        #else
        return false
        #endif
    }

    /// C struct char-arrays import as Swift tuples; this reads them as C strings.
    private static func cString<T>(from value: T) -> String {
        withUnsafeBytes(of: value) { raw in
            String(cString: raw.baseAddress!.assumingMemoryBound(to: CChar.self))
        }
    }

    var recentLog: [String] {
        self.stateLock.lock()
        defer { self.stateLock.unlock() }
        return self.logLines
    }

    private func appendLog(_ line: String) {
        self.stateLock.lock()
        self.logLines.append(line)
        if self.logLines.count > self.logLimit {
            self.logLines.removeFirst(self.logLines.count - self.logLimit)
        }
        self.stateLock.unlock()
    }

    /// The engine calls a C function pointer — a capturing Swift closure cannot form
    /// one, so the sink reads a static instance reference (no capture).
    private static weak var g_instance: DarkSwordController?

    private init() {
        Self.g_instance = self
        ds_log_set_callback { line in
            DarkSwordController.g_instance?.appendLog(String(cString: line!))
        }
    }

    // MARK: Circuit breaker (survives reboot — written before the kernel is touched)

    private struct BreakerState: Codable {
        var unfinishedAttempts: Int = 0
        var probablePanic: Bool = false
        var succeededBuild: String?
        var lastAttemptAt: TimeInterval = 0
        /// Offsets/candidates that verified on this device, for a faster next run.
        var verifiedBranch: String?
        var verifiedGeometry: String?
        var verifiedSandboxSlot: Int?
    }

    static let attemptLimit = 2
    static let cooldownSeconds: TimeInterval = 300

    private var breakerURL: URL {
        let appSupport = FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask).first
            ?? URL(fileURLWithPath: NSTemporaryDirectory())
        return appSupport.appendingPathComponent("DarkSwordState.json")
    }

    private func loadBreaker() -> BreakerState {
        if let data = try? Data(contentsOf: self.breakerURL),
           let state = try? JSONDecoder().decode(BreakerState.self, from: data) {
            return state
        }
        return BreakerState()
    }

    private func saveBreaker(_ state: BreakerState) {
        if let data = try? JSONEncoder().encode(state) {
            try? data.write(to: self.breakerURL, options: .atomic)
        }
    }

    // MARK: Launch hook (called from AppDelegate before anything else)

    func autoRunOnLaunch() {
        guard self.engineAvailable else {
            self.stateLock.lock()
            self._status = .unsupported(reason: "engine is device-only")
            self.stateLock.unlock()
            return
        }

        var breaker = self.loadBreaker()
        let build = Self.currentBuild()

        // A probable panic outranks everything: continuing would reboot again.
        if breaker.probablePanic {
            self.stateLock.lock()
            self._status = .failed(reason: "previous attempt probably panicked the device — re-arm from Settings → DarkSword")
            self.stateLock.unlock()
            return
        }
        if breaker.unfinishedAttempts >= Self.attemptLimit {
            self.stateLock.lock()
            self._status = .failed(reason: "circuit breaker open after \(breaker.unfinishedAttempts) unfinished attempts — re-arm from Settings → DarkSword")
            self.stateLock.unlock()
            return
        }
        if breaker.succeededBuild == build {
            // Escalation does not survive a reboot (rights are per-process) — but a
            // SUCCEEDED run proves the offsets work; rerun immediately and quietly.
        }
        if breaker.lastAttemptAt > 0 {
            let elapsed = Date().timeIntervalSince1970 - breaker.lastAttemptAt
            if elapsed >= 0, elapsed < Self.cooldownSeconds {
                ds_log_emit("i", "auto-run deferred: %.0f s of cooldown remain", Self.cooldownSeconds - elapsed)
                return
            }
        }

        breaker.unfinishedAttempts += 1
        breaker.lastAttemptAt = Date().timeIntervalSince1970
        self.saveBreaker(breaker)   // BEFORE the kernel is touched

        self.runNow { [weak self] _ in }
    }

    // MARK: Run

    func runNow(completion: ((Status) -> Void)? = nil) {
        guard self.engineAvailable else {
            completion?(.unsupported(reason: "engine is device-only"))
            return
        }
        self.stateLock.lock()
        guard self._status != .running else {
            self.stateLock.unlock()
            completion?(.running)
            return
        }
        self._status = .running
        self.stateLock.unlock()

        DispatchQueue.global(qos: .userInitiated).async { [weak self] in
            guard let self else { return }

            var report = ds_run_report()
            let rc = ds_run(&report)

            var breaker = self.loadBreaker()
            let build = Self.currentBuild()

            let status: Status
            switch rc {
            case DS_RC_OK:
                breaker.unfinishedAttempts = 0
                breaker.probablePanic = false
                breaker.succeededBuild = build
                let branchAndGeometry = Self.cString(from: report.chain_branch)
                if let split = branchAndGeometry.split(separator: "/").last {
                    breaker.verifiedGeometry = String(split)
                }
                if let split = branchAndGeometry.split(separator: "/").first {
                    breaker.verifiedBranch = String(split)
                }
                breaker.verifiedSandboxSlot = Int(report.sandbox_slot)
                status = .escalated
                self.stateLock.lock()
                self.lastReportSummary = String(
                    format: "sandbox cleared (slot %d), uid=%u, csflags 0x%x → 0x%x (%.0f ms, %@)",
                    report.sandbox_slot, report.uid_after, report.csflags_before,
                    report.csflags_after, report.elapsed_ms,
                    Self.cString(from: report.chain_branch))
                ds_log_emit("i", "escalated: %s", (self.lastReportSummary as NSString).utf8String!)
                self.stateLock.unlock()
            case DS_RC_SIMULATOR:
                status = .unsupported(reason: "simulator")
            case DS_RC_UNSUPPORTED:
                status = .unsupported(reason: "iOS version outside 15.0–26.0.x")
            case DS_RC_BUSY:
                status = .running
            case DS_RC_TRIGGER:
                breaker.unfinishedAttempts = 0   // clean failure — the app survived
                status = .failed(reason: "the exploit race did not win (no kernel r/w)")
            case DS_RC_KRW_DEAD:
                breaker.unfinishedAttempts = 0
                status = .failed(reason: "kernel r/w died right after the race")
            case DS_RC_CHAIN:
                breaker.unfinishedAttempts = 0
                status = .failed(reason: "struct chain could not be verified (offset candidates exhausted)")
            case DS_RC_PHYSMAP:
                breaker.unfinishedAttempts = 0
                status = .failed(reason: "physical-aperture translation could not be proven")
            case DS_RC_POST_PARTIAL:
                breaker.unfinishedAttempts = 0
                status = .partial(reason: "applied, but some fields were refused — see log")
            case DS_RC_SANDBOX:
                breaker.unfinishedAttempts = 0
                status = .partial(reason: "csflags/uid path ran; the sandbox slot was not verified")
            default:
                breaker.unfinishedAttempts = 0
                status = .failed(reason: "engine rc=\(rc)")
            }
            self.saveBreaker(breaker)

            self.stateLock.lock()
            switch status {
            case .running: break   // keep the .running state; a busy call changes nothing
            default: self._status = status
            }
            self.stateLock.unlock()
            completion?(status)
        }
    }

    /// Explicit user re-arm after reviewing a panic/failure.
    func rearm() {
        var breaker = self.loadBreaker()
        breaker.unfinishedAttempts = 0
        breaker.probablePanic = false
        breaker.lastAttemptAt = 0
        self.saveBreaker(breaker)
        ds_log_emit("i", "circuit breaker re-armed manually")
    }

    func markProbablePanic() {
        var breaker = self.loadBreaker()
        breaker.probablePanic = true
        self.saveBreaker(breaker)
    }

    // MARK: Diagnosis surface (keeps the kexp.* keys the Diagnosis export had)

    func diagnosisEvidence() -> [(key: String, value: String)] {
        let breaker = self.loadBreaker()
        let s = self.status
        return [
            ("ds.engine", self.engineAvailable ? "compiled" : "absent"),
            ("ds.status", Self.statusLabel(s)),
            ("ds.build", Self.currentBuild()),
            ("ds.machine", Self.currentMachine()),
            ("ds.summary", self.lastReportSummary),
            ("ds.breaker.unfinished", String(breaker.unfinishedAttempts)),
            ("ds.breaker.succeededBuild", breaker.succeededBuild ?? "none"),
            ("ds.verified.branch", breaker.verifiedBranch ?? "none"),
            ("ds.verified.geometry", breaker.verifiedGeometry ?? "none"),
        ]
    }

    static func statusLabel(_ s: Status) -> String {
        switch s {
        case .idle: return "idle"
        case .running: return "running"
        case .escalated: return "escalated"
        case .partial(let r): return "partial: \(r)"
        case .failed(let r): return "failed: \(r)"
        case .unsupported(let r): return "unsupported: \(r)"
        }
    }

    static func currentBuild() -> String {
        #if canImport(Darwin)
        var size = 64
        var value = [CChar](repeating: 0, count: size)
        sysctlbyname("kern.osversion", &value, &size, nil, 0)
        return String(cString: value)
        #else
        return "linux"
        #endif
    }

    static func currentMachine() -> String {
        #if canImport(Darwin)
        var size = 64
        var value = [CChar](repeating: 0, count: size)
        sysctlbyname("hw.machine", &value, &size, nil, 0)
        return String(cString: value)
        #else
        return "linux"
        #endif
    }
}
