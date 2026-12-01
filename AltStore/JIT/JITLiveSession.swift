//
//  JITLiveSession.swift
//  AltStore (fork: embedded AltServer)
//
//  Round 30 — keep JIT attached to the app the user is ACTUALLY running.
//
//  Why this file exists (root cause, verified against XNU + PojavLauncher source)
//  ---------------------------------------------------------------------------
//  The 7-layer verifier (`JITTargetVerifier`) is genuinely strict: it only reports
//  success when the kernel has set `CS_DEBUGGED` on the *exact* target pid, both at
//  verify time and after the probe. `csops(CS_OPS_STATUS)` does NOT mask that bit
//  (apple/darwin-xnu `kern_proc.c::csops_internal` copies `p_csflags` straight out),
//  and PojavLauncher runs its JVM in-process and checks `csops(getpid()) & CS_DEBUGGED`.
//  So a real "7/7" means JIT truly works on that pid at that instant.
//
//  The failure users hit — "AltStore says enabled, but the app still says
//  'Checking for JIT'" — is therefore a PROCESS-LIFECYCLE problem, not a verifier bug:
//  `CS_DEBUGGED` is per-process and is lost on exec/relaunch. If the app is relaunched
//  after we attached (user quits/reopens it, SpringBoard restarts it, or it respawns),
//  the new pid has no `CS_DEBUGGED`. The pid we verified is no longer the pid in use.
//
//  This session watches the tracked app's LIVE pid while AltStore is foreground and
//  re-attaches automatically when the pid changes or the flag is lost. It cannot run
//  while AltStore is suspended (iOS freezes our threads in the background), so the
//  practical recovery point is the moment the user returns to AltStore: we re-attach
//  to whatever instance is running now, before they switch back to the app.
//
//  Honesty: this does not make JIT survive a relaunch that happens while AltStore is
//  suspended — nothing userspace can. It makes the common "come back to AltStore"
//  flow self-heal, and gives the UI a way to verify the CURRENT foreground instance.
//

import Foundation
import UIKit

final class JITLiveSession: NSObject {

    static let shared = JITLiveSession()

    /// Posted on the main thread whenever a tracked app's JIT state changes.
    /// userInfo: ["bundleIdentifier": String, "pid": Int32, "state": String, "detail": String]
    static let stateDidChangeNotification = Notification.Name("altstore.jit.liveSession.stateDidChange")

    struct TrackedApp {
        let appName: String
        let bundleIdentifier: String
        let executableName: String
        var lastPID: Int32
        var reattachCount: Int
        var lastState: State
    }

    enum State: String {
        case attached      // CS_DEBUGGED present on the live pid
        case reattaching   // pid changed / flag lost, re-attach in flight
        case notRunning    // app not currently running
        case failed        // re-attach attempted and failed
    }

    // MARK: Configuration

    /// Max automatic re-attaches per app per foreground session (avoids hammering a
    /// crashing app). Reset when AltStore becomes active again.
    private let maxReattachPerSession = 4
    private let pollInterval: TimeInterval = 2.0

    // MARK: State

    private let lock = NSLock()
    private var tracked: [String: TrackedApp] = [:]
    private var inFlight: Set<String> = []
    private var timer: Timer?
    private var isForeground = false
    private var observersInstalled = false

    private override init() {
        super.init()
    }

    // MARK: Public API

    /// Start watching an app right after a successful JIT enable.
    func beginTracking(appName: String, bundleIdentifier: String, executableName: String, pid: Int32) {
        // Self-JIT is owned by JITController/EnableJITOperation; never watch ourselves.
        guard bundleIdentifier != Bundle.main.bundleIdentifier, !bundleIdentifier.isEmpty else { return }

        lock.lock()
        tracked[bundleIdentifier] = TrackedApp(appName: appName,
                                               bundleIdentifier: bundleIdentifier,
                                               executableName: executableName,
                                               lastPID: pid,
                                               reattachCount: 0,
                                               lastState: .attached)
        lock.unlock()

        installObserversIfNeeded()
        OperationJournalRecorder.shared.note("jit.live", "tracking \(bundleIdentifier) pid \(pid)")
        startTimerIfForeground()
    }

    func stopTracking(bundleIdentifier: String) {
        lock.lock()
        tracked.removeValue(forKey: bundleIdentifier)
        inFlight.remove(bundleIdentifier)
        let empty = tracked.isEmpty
        lock.unlock()
        if empty { stopTimer() }
    }

    func stopAll() {
        lock.lock()
        tracked.removeAll()
        inFlight.removeAll()
        lock.unlock()
        stopTimer()
    }

    /// Verify the CURRENT running instance of an app (the pid the user sees now),
    /// without attaching. Returns nil when the app is not running. For the UI's
    /// "Verify Live Only" action so it checks the real foreground pid, not a stale one.
    func verifyLive(bundleIdentifier: String) -> JITTargetVerificationResult? {
        lock.lock()
        let app = tracked[bundleIdentifier]
        lock.unlock()

        let execName = app?.executableName
        guard let pid = livePID(executableName: execName, bundleIdentifier: bundleIdentifier) else { return nil }
        let name = app?.appName ?? execName ?? bundleIdentifier
        return OnDeviceJITAttacher.verifyRunningTargetJIT(appName: name,
                                                          bundleIdentifier: bundleIdentifier,
                                                          processID: pid)
    }

    /// Force a re-attach to the current instance now (manual "Re-enable JIT" button).
    func reattachNow(bundleIdentifier: String, completion: ((Bool, String) -> Void)? = nil) {
        lock.lock()
        let app = tracked[bundleIdentifier]
        lock.unlock()
        guard let app else {
            completion?(false, "App is not tracked.")
            return
        }
        performReattach(app, reason: "manual", completion: completion)
    }

    // MARK: Foreground lifecycle

    private func installObserversIfNeeded() {
        lock.lock()
        let needed = !observersInstalled
        observersInstalled = true
        lock.unlock()
        guard needed else { return }

        let center = NotificationCenter.default
        center.addObserver(self, selector: #selector(appDidBecomeActive), name: UIApplication.didBecomeActiveNotification, object: nil)
        center.addObserver(self, selector: #selector(appDidEnterBackground), name: UIApplication.didEnterBackgroundNotification, object: nil)

        // If we are already active (tracking started while foreground), arm immediately.
        DispatchQueue.main.async { [weak self] in
            guard let self else { return }
            if UIApplication.shared.applicationState == .active {
                self.appDidBecomeActive()
            }
        }
    }

    @objc private func appDidBecomeActive() {
        isForeground = true
        // Fresh budget each foreground session.
        lock.lock()
        for key in tracked.keys { tracked[key]?.reattachCount = 0 }
        lock.unlock()
        startTimerIfForeground()
        // Immediately reconcile: the app may have relaunched while we were suspended.
        refreshAll()
    }

    @objc private func appDidEnterBackground() {
        isForeground = false
        stopTimer()
    }

    private func startTimerIfForeground() {
        guard isForeground else { return }
        stopTimer()
        let t = Timer(timeInterval: pollInterval, repeats: true) { [weak self] _ in
            self?.refreshAll()
        }
        RunLoop.main.add(t, forMode: .common)
        timer = t
    }

    private func stopTimer() {
        timer?.invalidate()
        timer = nil
    }

    // MARK: Reconciliation

    private func refreshAll() {
        guard isForeground, UIApplication.shared.applicationState == .active else { return }

        lock.lock()
        let apps = Array(tracked.values)
        lock.unlock()

        let candidates = OnDeviceJITAttacher.runningProcesses()

        for app in apps {
            guard let pid = livePID(executableName: app.executableName,
                                    bundleIdentifier: app.bundleIdentifier,
                                    candidates: candidates) else {
                updateState(app.bundleIdentifier, pid: app.lastPID, state: .notRunning, detail: "not running")
                continue
            }

            let flags = readCSFlags(pid)
            let debugged = flags.map { JITSupport.isDebugged(csFlags: $0) } ?? false
            let pidChanged = pid != app.lastPID

            if debugged && !pidChanged {
                updateState(app.bundleIdentifier, pid: pid, state: .attached, detail: "CS_DEBUGGED on live pid")
                lock.lock(); tracked[app.bundleIdentifier]?.lastPID = pid; lock.unlock()
                continue
            }

            // pid changed (relaunch) or flag lost → re-attach, bounded.
            lock.lock()
            let count = tracked[app.bundleIdentifier]?.reattachCount ?? 0
            let busy = inFlight.contains(app.bundleIdentifier)
            lock.unlock()

            if busy { continue }
            if count >= maxReattachPerSession {
                updateState(app.bundleIdentifier, pid: pid, state: .failed,
                            detail: "re-attach budget exhausted this session; tap Re-enable JIT")
                continue
            }

            updateState(app.bundleIdentifier, pid: pid, state: .reattaching,
                        detail: pidChanged ? "app relaunched (pid \(app.lastPID)→\(pid))" : "CS_DEBUGGED lost")
            performReattach(app, reason: pidChanged ? "relaunch" : "flag-lost", completion: nil)
        }
    }

    private func performReattach(_ app: TrackedApp, reason: String, completion: ((Bool, String) -> Void)?) {
        lock.lock()
        if inFlight.contains(app.bundleIdentifier) { lock.unlock(); completion?(false, "already in flight"); return }
        inFlight.insert(app.bundleIdentifier)
        tracked[app.bundleIdentifier]?.reattachCount += 1
        lock.unlock()

        OperationJournalRecorder.shared.note("jit.live", "re-attach \(app.bundleIdentifier) (\(reason))")

        DispatchQueue.global(qos: .userInitiated).async { [weak self] in
            guard let self else { return }
            let result = OnDeviceJITAttacher.enableJIT(processName: app.executableName,
                                                       processID: nil,
                                                       bundleIdentifier: app.bundleIdentifier)
            DispatchQueue.main.async {
                self.lock.lock()
                self.inFlight.remove(app.bundleIdentifier)
                self.lock.unlock()

                switch result {
                case .success(let outcome):
                    self.lock.lock()
                    self.tracked[app.bundleIdentifier]?.lastPID = outcome.pid
                    self.lock.unlock()
                    self.updateState(app.bundleIdentifier, pid: outcome.pid, state: .attached,
                                     detail: "re-attached via \(outcome.via)")
                    OperationJournalRecorder.shared.note("jit.live", "re-attach ok \(app.bundleIdentifier) pid \(outcome.pid)")
                    completion?(true, "Re-enabled JIT for \(app.appName) (pid \(outcome.pid)).")
                case .failure(let failure):
                    let reason = failure.errorDescription ?? "attach failed"
                    self.updateState(app.bundleIdentifier, pid: app.lastPID, state: .failed, detail: reason)
                    OperationJournalRecorder.shared.note("jit.live", "re-attach failed \(app.bundleIdentifier): \(reason)")
                    completion?(false, reason)
                }
            }
        }
    }

    // MARK: PID resolution

    /// Resolve the live pid of the tracked app, preferring an exact executable-name match
    /// and disambiguating by `proc_pidpath` when several processes share the name.
    private func livePID(executableName: String?,
                         bundleIdentifier: String,
                         candidates: [JITSupport.ProcessCandidate]? = nil) -> Int32? {
        guard let execName = executableName, !execName.isEmpty else { return nil }
        let list = candidates ?? OnDeviceJITAttacher.runningProcesses()
        let selfPID = getpid()

        // Name match (p_comm is truncated to 15 chars; matchProcess handles the prefix).
        let matches = list.filter { $0.pid != selfPID && JITSupport.matchProcess(name: execName, pid: nil, candidates: [$0]) != nil }
        if matches.isEmpty { return nil }
        if matches.count == 1 { return matches[0].pid }

        // Several processes share the name: disambiguate by executable path suffix.
        for candidate in matches {
            if let path = executablePath(candidate.pid), path.hasSuffix("/" + execName) {
                return candidate.pid
            }
        }
        return matches[0].pid
    }

    private func executablePath(_ pid: Int32) -> String? {
        var buffer = [CChar](repeating: 0, count: 4096)
        var err: Int32 = 0
        let rc = ALTProcPidPath(pid, &buffer, UInt32(buffer.count), &err)
        guard rc == 0 else { return nil }
        return String(cString: buffer)
    }

    private func readCSFlags(_ pid: Int32) -> UInt32? {
        var flags: UInt32 = 0
        guard ALTCSOpsRaw(pid, JITSupport.csOpsStatus, &flags, MemoryLayout<UInt32>.size) == 0 else { return nil }
        return flags
    }

    // MARK: State publishing

    private func updateState(_ bundleIdentifier: String, pid: Int32, state: State, detail: String) {
        lock.lock()
        let previous = tracked[bundleIdentifier]?.lastState
        tracked[bundleIdentifier]?.lastState = state
        lock.unlock()

        guard previous != state else { return }
        ServerActivityLog.shared.append(category: "jit", message: "live[\(bundleIdentifier)] \(state.rawValue): \(detail)")
        NotificationCenter.default.post(name: Self.stateDidChangeNotification,
                                        object: nil,
                                        userInfo: ["bundleIdentifier": bundleIdentifier,
                                                   "pid": pid,
                                                   "state": state.rawValue,
                                                   "detail": detail])
    }
}
