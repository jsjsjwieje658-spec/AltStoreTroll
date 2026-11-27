//
//  LoopbackConnection.swift
//  AltStore (fork: embedded AltServer)
//
//  `Connection` conformance over an in-process byte channel.
//  It looks like a socket to the rest of AltStore: same framing, same
//  disconnect semantics, same async completion behaviour — only the bytes never
//  leave the process.
//
//  Because the transport is byte-for-byte identical to AltServer/AltDaemon, the
//  whole existing pipeline (SendAppOperation → InstallAppOperation →
//  ServerConnection) keeps working without a single change on the client side.
//

import Foundation

import AltStoreCore

final class LoopbackConnection: NSObject, Connection, @unchecked Sendable {
    private let inbound: LoopbackChannel
    private let outbound: LoopbackChannel

    /// Serialises writes so the byte order on the wire never depends on the caller's thread.
    private let writeQueue = DispatchQueue(label: "io.altstore.embedded.loopback.write")

    private let lock = NSLock()
    private var isDisconnected = false

    /// Handlers run once when either side closes, so the server can drop its bookkeeping.
    private var disconnectHandlers: [() -> Void] = []

    init(inbound: LoopbackChannel, outbound: LoopbackChannel) {
        self.inbound = inbound
        self.outbound = outbound
        super.init()

        self.inbound.onClose { [weak self] in
            self?.notifyDisconnected()
        }
    }

    // MARK: Connection

    func __send(_ data: Data, completionHandler: @escaping (Bool, Error?) -> Void) {
        self.writeQueue.async {
            let didWrite = self.outbound.write(data)

            if didWrite {
                completionHandler(true, nil)
            } else {
                completionHandler(false, ALTServerError(.lostConnection))
            }
        }
    }

    func __receiveData(expectedSize: Int, completionHandler: @escaping (Data?, Error?) -> Void) {
        self.inbound.read(expectedSize: expectedSize) { result in
            switch result {
            case .success(let data):
                completionHandler(data, nil)

            case .failure:
                completionHandler(nil, ALTServerError(.lostConnection))
            }
        }
    }

    func disconnect() {
        self.lock.lock()
        let alreadyDisconnected = self.isDisconnected
        self.isDisconnected = true
        self.lock.unlock()

        guard !alreadyDisconnected else { return }

        // Closing our inbound channel also closes the peer's inbound channel
        // (see LoopbackChannelPair), which fails any parked read on both ends.
        self.inbound.close()
        self.notifyDisconnected()
    }

    /// Registers a close callback, running it immediately if the connection is already closed.
    func addDisconnectHandler(_ handler: @escaping () -> Void) {
        self.lock.lock()
        let alreadyDisconnected = self.isDisconnected
        if !alreadyDisconnected {
            self.disconnectHandlers.append(handler)
        }
        self.lock.unlock()

        if alreadyDisconnected { handler() }
    }

    private func notifyDisconnected() {
        self.lock.lock()
        let handlers = self.disconnectHandlers
        self.disconnectHandlers.removeAll()
        self.lock.unlock()

        handlers.forEach { $0() }
    }
}

extension LoopbackConnection {
    override var description: String {
        return "loopback (in-process)"
    }
}
