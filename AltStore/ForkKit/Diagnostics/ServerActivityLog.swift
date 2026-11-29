//
//  ServerActivityLog.swift
//  AltStore (fork: embedded AltServer)
//
//  Round 20 — the backing store for Settings → Server Alt.
//
//  The user asked for one screen that shows **only** what the embedded AltServer did:
//  "khi vào là màn hình console log và chỉ cho xem log hoạt động của server Alt, không trộn log
//  khác". The existing diagnosis log cannot serve that: `DiagnosisLogStore` stores *reports* (one
//  per failure, with root-cause prose), and `OperationJournal` stores one line per operation step
//  with no notion of which process did it. Neither answers "what did the server just do?".
//
//  So this is a small, deliberately dumb ring buffer:
//
//    * Foundation only — it lives in ForkKit so `swift test` can pin its behaviour on Linux,
//    * fixed capacity, oldest entries dropped first, so a runaway loop cannot grow the app's heap,
//    * one notification when it changes, so the console screen can follow along live.
//
//  Every entry is written by the embedded-server code paths themselves
//  (`EmbeddedServer`, `EmbeddedServerCoordinator`, `EmbeddedServerRequestHandler`,
//  `OnDeviceJITAttacher`), never by UI code, which is what keeps the screen free of unrelated log
//  lines.
//

import Foundation

public final class ServerActivityLog: @unchecked Sendable {

    // MARK: - Entry

    public struct Entry: Equatable, Sendable {

        public var date: Date
        public var category: String
        public var message: String

        public init(date: Date = Date(), category: String, message: String) {
            self.date = date
            self.category = category
            self.message = message
        }

        /// `12:04:31.402  listen   started on 127.0.0.1:6168`
        public func line(formatter: DateFormatter) -> String {
            formatter.dateFormat = "HH:mm:ss.SSS"
            let stamp = formatter.string(from: self.date)
            let padded = self.category.padding(toLength: 11,
                                               withPad: " ",
                                               startingAt: 0)
            return stamp + "  " + padded + "  " + self.message
        }
    }

    // MARK: - Shared

    public static let shared = ServerActivityLog()

    /// Posted after every `append`/`clear`, on whatever thread performed it. Observers must hop to
    /// the main queue themselves — the console screen does.
    public static let didChangeNotification = Notification.Name("AltStoreForkKit.ServerActivityLogDidChange")

    // MARK: - State

    private let lock = NSLock()
    private let capacity: Int
    private var storage: [Entry] = []

    public init(capacity: Int = 600) {
        self.capacity = max(1, capacity)
    }

    // MARK: - Writing

    public func append(category: String, message: String) {
        self.append(Entry(category: category, message: message))
    }

    public func append(_ entry: Entry) {
        self.lock.lock()
        self.storage.append(entry)
        if self.storage.count > self.capacity {
            self.storage.removeFirst(self.storage.count - self.capacity)
        }
        self.lock.unlock()

        NotificationCenter.default.post(name: ServerActivityLog.didChangeNotification, object: self)
    }

    public func clear() {
        self.lock.lock()
        self.storage.removeAll()
        self.lock.unlock()

        NotificationCenter.default.post(name: ServerActivityLog.didChangeNotification, object: self)
    }

    // MARK: - Reading

    public var entries: [Entry] {
        self.lock.lock()
        defer { self.lock.unlock() }
        return self.storage
    }

    public var count: Int {
        self.lock.lock()
        defer { self.lock.unlock() }
        return self.storage.count
    }

    /// The whole buffer as text, ready for a `UITextView`.
    ///
    /// `maximumEntries` lets the screen cap what it renders; the buffer itself still keeps
    /// everything up to `capacity`.
    public func text(maximumEntries: Int? = nil) -> String {
        var entries = self.entries
        if let maximumEntries, maximumEntries > 0, entries.count > maximumEntries {
            entries = Array(entries.suffix(maximumEntries))
        }

        let formatter = DateFormatter()
        formatter.locale = Locale(identifier: "en_US_POSIX")
        formatter.timeZone = TimeZone.current
        formatter.dateFormat = "HH:mm:ss.SSS"

        return entries.map { $0.line(formatter: formatter) }.joined(separator: "\n")
    }
}
