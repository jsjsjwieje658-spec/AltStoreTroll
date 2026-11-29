//
//  EmbeddedServerCoordinator.swift
//  AltStore
//
//  Round 16 — "khi dùng shortcut refresh bên ngoài app, server Alt tự chạy để refresh và tự tắt
//  khi xong" (yêu cầu của user).
//
//  Vì sao trước đây không chạy được
//  ------------------------------
//  Fork này có một quy tắc: embedded AltServer **chỉ sống khi app đang mở**
//  (`AppDelegate.applicationDidEnterBackground` → `EmbeddedServer.shared.stop()`). Quy tắc đó đúng
//  cho pin, nhưng nó làm hỏng đường Shortcuts:
//
//    1. Shortcuts gọi intent ⇒ iOS mở AltStore **ở background**.
//    2. `didFinishLaunching` → `EmbeddedServer.shared.start()` (đúng).
//    3. App vào background ⇒ `applicationDidEnterBackground` → `stop()` **ngay lập tức**.
//    4. `FindServerOperation` chờ 1 s rồi mới kiểm tra `isRunning` ⇒ thấy false ⇒
//       `OperationError.serverNotFound` ⇒ refresh thất bại, và trong log chỉ có "server not found"
//       chứ không nói rằng server vừa bị chính app tắt.
//
//  Cách sửa: một **phiên** (session) đếm được. Trong phiên, server không được tắt vì lý do
//  background, và app xin thêm thời gian chạy nền (`beginBackgroundTask`) để refresh kịp xong.
//  Khi phiên cuối kết thúc: nếu app đang ở background và **chính phiên này** đã bật server thì tắt.
//
//  Mọi bước đều ghi vào operation journal (`server-session`), nên lần log sau đọc được đúng chuỗi
//  "bật → refresh → tắt" thay vì phải đoán.
//

import UIKit

import AltStoreCore

final class EmbeddedServerCoordinator {

    static let shared = EmbeddedServerCoordinator()

    private let lock = NSLock()

    /// Số phiên đang mở. > 0 ⇒ background transition **không** được tắt server.
    private var sessions = 0
    /// True khi server đang chạy là do một phiên Shortcuts bật, không phải do app được mở.
    private var startedBySession = false
    /// `UIApplication.beginBackgroundTask` đang giữ.
    private var backgroundTask: UIBackgroundTaskIdentifier = .invalid

    private init() {}

    var hasActiveSession: Bool {
        self.lock.lock()
        defer { self.lock.unlock() }
        return self.sessions > 0
    }

    // MARK: - External work (Shortcuts)

    /// Bật server (idempotent), giữ app chạy nền, rồi gọi `completion` khi server đã listening.
    ///
    /// `completion` nhận `true` khi **chính phiên này** đã bật server (để `endExternalWork()` biết
    /// có nên tắt hay không).
    func beginExternalWork(reason: String, timeout: TimeInterval = 5.0, completion: @escaping (Bool) -> Void) {
        // App Intents run off-main; `beginBackgroundTask` and `applicationState` are main-thread
        // APIs, so the whole session is opened on the main thread and the completion is delivered
        // from there (or from the polling queue once the server is listening).
        guard Thread.isMainThread else {
            DispatchQueue.main.async { [weak self] in
                self?.beginExternalWork(reason: reason, timeout: timeout, completion: completion)
            }
            return
        }

        self.lock.lock()
        self.sessions += 1
        let wasRunning = EmbeddedServer.shared.isRunning
        if !wasRunning {
            self.startedBySession = true
        }
        let needsBackgroundTask = self.backgroundTask == .invalid
        self.lock.unlock()

        if needsBackgroundTask {
            let task = UIApplication.shared.beginBackgroundTask(withName: reason) { [weak self] in
                // Hết thời gian nền: nhả task để iOS không kill app, phiên vẫn được đóng ở
                // `endExternalWork()` khi operation kết thúc.
                OperationJournalRecorder.shared.note("server-session", "background task expired")
                self?.releaseBackgroundTask()
            }
            self.lock.lock()
            self.backgroundTask = task
            self.lock.unlock()
        }

        OperationJournalRecorder.shared.note("server-session",
                                             reason + ": begin (wasRunning=" + String(wasRunning) + ")")
        ServerActivityLog.shared.append(category: "session",
                                        message: reason + " began (server "
                                            + (wasRunning ? "already" : "not") + " running)")

        if wasRunning {
            completion(false)
            return
        }

        EmbeddedServer.shared.start()
        self.waitUntilListening(deadline: Date().addingTimeInterval(timeout)) { listening in
            OperationJournalRecorder.shared.note("server-session", "listening=" + String(listening))
            // Hand back on the main queue: the polling happens on a global queue, and every caller
            // in this app (intents, operations) then touches UIKit-adjacent state.
            DispatchQueue.main.async { completion(true) }
        }
    }

    /// Đóng phiên. Nếu đây là phiên cuối, app đang ở background **và** server do phiên bật ⇒ tắt.
    func endExternalWork() {
        guard Thread.isMainThread else {
            DispatchQueue.main.async { [weak self] in self?.endExternalWork() }
            return
        }

        self.lock.lock()
        self.sessions = max(0, self.sessions - 1)
        let isLastSession = self.sessions == 0
        let shouldStop = isLastSession && self.startedBySession
        if shouldStop {
            self.startedBySession = false
        }
        self.lock.unlock()

        OperationJournalRecorder.shared.note("server-session",
                                             "end (remaining=" + String(max(0, self.sessions)) + ")")
        ServerActivityLog.shared.append(category: "session",
                                        message: "session ended (" + String(max(0, self.sessions)) + " left)")

        if shouldStop, UIApplication.shared.applicationState != .active {
            // Đúng yêu cầu: refresh xong thì server tự tắt.
            EmbeddedServer.shared.stop()
            OperationJournalRecorder.shared.note("server-session", "server stopped after refresh")
        }

        self.releaseBackgroundTask()
    }

    /// Keeps the server up for an operation that needs it, without the caller having to pair
    /// `beginExternalWork`/`endExternalWork`. Closes itself after `timeout` seconds.
    ///
    /// Round 19: `FindServerOperation` starts the server and calls this, so a refresh or a JIT
    /// attach that begins while the app is in the background no longer talks to a server that was
    /// stopped a moment earlier (`connectionFailed` in the round-19 log).
    func holdForOperations(reason: String = "operation", timeout: TimeInterval = 60) {
        self.beginExternalWork(reason: reason, timeout: 5.0) { _ in }

        DispatchQueue.main.asyncAfter(deadline: .now() + timeout) { [weak self] in
            self?.endExternalWork()
        }
    }

    // MARK: - Background transitions

    /// Thay cho `EmbeddedServer.shared.stop()` trong `applicationDidEnterBackground` /
    /// `sceneDidEnterBackground`.
    func suspendIfIdle() {
        guard !self.hasActiveSession else {
            OperationJournalRecorder.shared.note("server-session", "background: server kept for active session")
            return
        }

        EmbeddedServer.shared.stop()
    }

    // MARK: - Private

    private func waitUntilListening(deadline: Date, completion: @escaping (Bool) -> Void) {
        if EmbeddedServer.shared.isRunning {
            completion(true)
            return
        }

        guard Date() < deadline else {
            completion(EmbeddedServer.shared.isRunning)
            return
        }

        DispatchQueue.global(qos: .userInitiated).asyncAfter(deadline: .now() + 0.05) { [weak self] in
            self?.waitUntilListening(deadline: deadline, completion: completion)
        }
    }

    private func releaseBackgroundTask() {
        self.lock.lock()
        let task = self.backgroundTask
        self.backgroundTask = .invalid
        self.lock.unlock()

        guard task != .invalid else { return }
        UIApplication.shared.endBackgroundTask(task)
    }
}
