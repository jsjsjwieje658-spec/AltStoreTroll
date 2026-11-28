//
//  Transport/LoopbackChannel.swift
//  AltStore (fork: embedded AltServer)
//
//  A pure-Swift duplex byte channel used by the in-process "AltServer".
//  It is deliberately platform independent (Foundation only) so the exact same
//  code that ships inside the app is unit tested on Linux.
//
//  Why a byte channel instead of calling the request handler directly:
//  the AltStore client code speaks a length-prefixed wire protocol
//  (Int32 size + JSON payload) through the `Connection` protocol. Keeping the
//  byte channel means the embedded server exercises the *same* framing,
//  ordering and disconnect semantics as a real AltServer/AltDaemon connection,
//  so a protocol bug shows up as a failing test instead of being bypassed by a
//  shortcut call.
//

import Foundation

public final class LoopbackChannel {
    public enum ChannelError: Error, Equatable, Sendable {
        case closed
        /// The peer asked for a negative length. Was a `precondition` (a hard crash);
        /// a malformed frame must never terminate the app, so it is reported instead.
        case invalidFrame(String)
    }

    private struct PendingRead {
        let expectedSize: Int
        let completion: (Result<Data, ChannelError>) -> Void
    }

    private let lock = NSLock()
    private var buffer = Data()
    private var pendingReads: [PendingRead] = []
    private var isClosed = false
    private var closeHandlers: [() -> Void] = []

    public init() {}

    // MARK: Introspection (used by tests and the status screen)

    public var bufferedByteCount: Int {
        self.lock.lock()
        defer { self.lock.unlock() }
        return self.buffer.count
    }

    public var pendingReadCount: Int {
        self.lock.lock()
        defer { self.lock.unlock() }
        return self.pendingReads.count
    }

    public var closed: Bool {
        self.lock.lock()
        defer { self.lock.unlock() }
        return self.isClosed
    }

    // MARK: Producer side

    /// Appends bytes and satisfies parked reads in FIFO order.
    /// Returns `false` when the channel is already closed.
    @discardableResult
    public func write(_ data: Data) -> Bool {
        var ready: [(completion: (Result<Data, ChannelError>) -> Void, chunk: Data)] = []

        self.lock.lock()
        if self.isClosed {
            self.lock.unlock()
            return false
        }

        self.buffer.append(data)

        while let first = self.pendingReads.first, self.buffer.count >= first.expectedSize {
            let chunk: Data
            if first.expectedSize == 0 {
                chunk = Data()
            } else {
                chunk = self.buffer.prefix(first.expectedSize)
                self.buffer.removeFirst(first.expectedSize)
            }
            self.pendingReads.removeFirst()
            ready.append((first.completion, chunk))
        }
        self.lock.unlock()

        // Deliver outside the lock: completions may synchronously call read() again.
        for entry in ready {
            entry.completion(.success(entry.chunk))
        }

        return true
    }

    // MARK: Consumer side

    public func read(expectedSize: Int, completion: @escaping (Result<Data, ChannelError>) -> Void) {
        guard expectedSize >= 0 else {
            completion(.failure(.invalidFrame("expectedSize must not be negative (got \(expectedSize))")))
            return
        }

        self.lock.lock()
        if self.isClosed {
            self.lock.unlock()
            completion(.failure(.closed))
            return
        }

        if self.buffer.count >= expectedSize {
            let chunk: Data
            if expectedSize == 0 {
                chunk = Data()
            } else {
                chunk = self.buffer.prefix(expectedSize)
                self.buffer.removeFirst(expectedSize)
            }
            self.lock.unlock()
            completion(.success(chunk))
            return
        }

        self.pendingReads.append(PendingRead(expectedSize: expectedSize, completion: completion))
        self.lock.unlock()
    }

    // MARK: Closing

    public func onClose(_ handler: @escaping () -> Void) {
        var runNow = false
        self.lock.lock()
        if self.isClosed {
            runNow = true
        } else {
            self.closeHandlers.append(handler)
        }
        self.lock.unlock()

        if runNow { handler() }
    }

    /// Fails every parked read exactly once; later reads fail immediately.
    public func close() {
        var pending: [PendingRead] = []
        var handlers: [() -> Void] = []

        self.lock.lock()
        guard !self.isClosed else {
            self.lock.unlock()
            return
        }
        self.isClosed = true
        pending = self.pendingReads
        self.pendingReads.removeAll()
        self.buffer.removeAll()
        handlers = self.closeHandlers
        self.closeHandlers.removeAll()
        self.lock.unlock()

        for read in pending {
            read.completion(.failure(.closed))
        }
        for handler in handlers {
            handler()
        }
    }
}

/// Wires two channels together as the two ends of one logical connection.
public final class LoopbackChannelPair {
    public let clientChannel: LoopbackChannel
    public let serverChannel: LoopbackChannel

    public init() {
        let client = LoopbackChannel()
        let server = LoopbackChannel()
        self.clientChannel = client
        self.serverChannel = server

        // Closing either end closes the other, matching a dropped socket.
        client.onClose { [weak server] in server?.close() }
        server.onClose { [weak client] in client?.close() }
    }
}
