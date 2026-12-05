//
//  EmbeddedServer.swift
//  AltStore (fork: embedded AltServer)
//
//  Owns the lifetime of the in-process AltServer:
//
//    * starts as soon as the app becomes active (AppDelegate/SceneDelegate),
//    * stops the moment the app leaves the foreground, because the requirement
//      for this fork is "the server only exists while AltStore is open",
//    * hands out client-side `Connection`s to ServerManager so the normal
//      install/refresh pipeline talks to it exactly like to a remote AltServer
//      or the AltDaemon XPC service.
//
//  Nothing here runs in the background: no listener thread survives
//  backgrounding, no background modes are used, so the "server dies with the
//  app" contract is enforced by construction rather than by hope.
//

import Foundation
import os.log

import AltStoreCore

final class EmbeddedServer {
    static let shared = EmbeddedServer()

    enum State: Equatable {
        case stopped
        case starting
        case listening
        case failed(String)

        var lifecycle: EmbeddedServerLifecycleState {
            switch self {
            case .stopped: return .stopped
            case .starting: return .starting
            case .listening: return .listening
            case .failed: return .failed
            }
        }
    }

    private let stateLock = NSLock()
    private var _state: State = .stopped
    private var manager: ConnectionManager<EmbeddedServerRequestHandler>?
    private var connectionHandler: LoopbackConnectionHandler?
    private var activeConnections = 0

    /// Serialises start/stop so a foreground/background race cannot leave a
    /// half-started server behind.
    private let lifecycleQueue = DispatchQueue(label: "io.altstore.embeddedServer.lifecycle")

    private init() {}

    // MARK: State

    var state: State {
        self.stateLock.lock()
        defer { self.stateLock.unlock() }
        return self._state
    }

    var isRunning: Bool {
        self.state == .listening
    }

    var numberOfActiveConnections: Int {
        self.stateLock.lock()
        defer { self.stateLock.unlock() }
        return self.activeConnections
    }

    var lastErrorDescription: String? {
        if case .failed(let message) = self.state { return message }
        return nil
    }

    // MARK: Lifecycle

    /// Idempotent. Called from `applicationDidFinishLaunching`,
    /// `applicationWillEnterForeground` and `sceneWillEnterForeground`.
    func start() {
        self.lifecycleQueue.async {
            guard !self.isRunning else { return }

            self.setState(.starting)
            ServerActivityLog.shared.append(category: "listen", message: "starting")

            let requestHandler = EmbeddedServerRequestHandler()
            let connectionHandler = LoopbackConnectionHandler()
            let manager = ConnectionManager(requestHandler: requestHandler, connectionHandlers: [connectionHandler])

            // ConnectionManager wires handler.connectionHandler/disconnectionHandler
            // to itself in its initialiser, so we only need to feed it connections.
            connectionHandler.didAcceptConnection = { [weak self] connection in
                self?.didOpenConnection(connection)
            }
            connectionHandler.didCloseConnection = { [weak self] connection in
                self?.didCloseConnection(connection)
            }

            manager.start()

            self.stateLock.lock()
            self.manager = manager
            self.connectionHandler = connectionHandler
            self.activeConnections = 0
            self.stateLock.unlock()

            self.setState(.listening)

            os_log("Embedded AltServer listening (in-process).", log: .default, type: .info)
            ServerActivityLog.shared.append(category: "listen", message: "listening in-process")
            DiagnosisRecorder.shared.recordEvent("Embedded server started",
                                                 stage: .environment,
                                                 evidence: [DiagnosisEvidence(key: "server.state", value: "listening")])
        }
    }

    /// Idempotent. Called from `applicationDidEnterBackground` and `sceneDidEnterBackground`.
    func stop() {
        self.lifecycleQueue.async {
            guard self.isRunning || self.state == .starting else { return }

            self.stateLock.lock()
            let manager = self.manager
            self.manager = nil
            self.connectionHandler = nil
            self.activeConnections = 0
            self.stateLock.unlock()

            manager?.stop()
            self.setState(.stopped)

            os_log("Embedded AltServer stopped.", log: .default, type: .info)
            ServerActivityLog.shared.append(category: "listen", message: "stopped")
            DiagnosisRecorder.shared.recordEvent("Embedded server stopped",
                                                 stage: .environment,
                                                 evidence: [DiagnosisEvidence(key: "server.state", value: "stopped")])
        }
    }

    func restart() {
        self.stop()
        // stop() is asynchronous on lifecycleQueue; enqueue the start behind it.
        self.lifecycleQueue.async { [weak self] in
            self?.start()
        }
    }

    // MARK: Connections

    /// Client half of a fresh in-process connection, or nil when the server is
    /// not listening (then the pipeline falls back to a remote server / error).
    func makeClientConnection() -> Connection? {
        guard self.isRunning else { return nil }

        self.stateLock.lock()
        let connectionHandler = self.connectionHandler
        self.stateLock.unlock()

        guard let connectionHandler = connectionHandler else { return nil }

        let pair = LoopbackChannelPair()
        let clientConnection = LoopbackConnection(inbound: pair.clientChannel, outbound: pair.serverChannel)
        let serverConnection = LoopbackConnection(inbound: pair.serverChannel, outbound: pair.clientChannel)

        // Hop off the caller's thread: ConnectionManager immediately starts a
        // receive loop that parks until the client sends data.
        DispatchQueue.global(qos: .userInitiated).async {
            connectionHandler.accept(serverConnection)
        }

        return clientConnection
    }

    // MARK: Private

    private func setState(_ state: State) {
        self.stateLock.lock()
        self._state = state
        self.stateLock.unlock()

        // Posted on the main thread on purpose: observers are UI (the Settings readiness
        // card, the Server Status screen). Delivering on the posting background queue made
        // them touch UIKit off-main, which raises NSInternalInconsistencyException from the
        // layout engine and kills the process (2026-11-28 crash, stack: stop() → setState →
        // SettingsViewController.refreshReadinessHeader → autolayout).
        if Thread.isMainThread {
            NotificationCenter.default.post(name: EmbeddedServer.stateDidChangeNotification, object: self)
        } else {
            DispatchQueue.main.async { [weak self] in
                guard let self = self else { return }
                NotificationCenter.default.post(name: EmbeddedServer.stateDidChangeNotification, object: self)
            }
        }
    }

    private func didOpenConnection(_ connection: Connection) {
        self.stateLock.lock()
        self.activeConnections += 1
        let count = self.activeConnections
        self.stateLock.unlock()

        ServerActivityLog.shared.append(category: "conn", message: "accepted (" + String(count) + " open)")
    }

    private func didCloseConnection(_ connection: Connection) {
        self.stateLock.lock()
        self.activeConnections = max(self.activeConnections - 1, 0)
        let count = self.activeConnections
        self.stateLock.unlock()

        ServerActivityLog.shared.append(category: "conn", message: "closed (" + String(count) + " open)")
    }
}

extension EmbeddedServer {
    static let stateDidChangeNotification = Notification.Name("io.altstore.EmbeddedServer.stateDidChange")

    /// Client-side connection factory used by `ServerManager`.
    static func connect(_ completion: @escaping (Result<Connection, Error>) -> Void) {
        guard let connection = EmbeddedServer.shared.makeClientConnection() else {
            let error = ALTServerError(.connectionFailed)
            DiagnosisRecorder.shared.record(error,
                                            operation: "connect",
                                            app: nil,
                                            stageOverride: .transport,
                                            extraEvidence: [
                                                DiagnosisEvidence(key: "embeddedServer.state",
                                                                  value: EmbeddedServer.shared.state.lifecycle.rawValue)
                                            ])
            completion(.failure(error))
            return
        }

        completion(.success(connection))
    }
}

/// Bridges `ConnectionHandler` (which expects a listener that can be started and
/// stopped) onto the loopback channel pairs created on demand.
final class LoopbackConnectionHandler: NSObject, ConnectionHandler {
    var connectionHandler: ((Connection) -> Void)?
    var disconnectionHandler: ((Connection) -> Void)?

    /// Extra hooks so EmbeddedServer can maintain its counters even if
    /// ConnectionManager changes how it stores connections.
    var didAcceptConnection: ((Connection) -> Void)?
    var didCloseConnection: ((Connection) -> Void)?

    private(set) var isListening = false

    func startListening() {
        self.isListening = true
    }

    func stopListening() {
        self.isListening = false
    }

    func accept(_ connection: Connection) {
        guard self.isListening else {
            connection.disconnect()
            return
        }

        if let loopbackConnection = connection as? LoopbackConnection {
            loopbackConnection.addDisconnectHandler { [weak self, weak connection] in
                guard let self, let connection else { return }
                self.disconnectionHandler?(connection)
                self.didCloseConnection?(connection)
            }
        }

        self.connectionHandler?(connection)
        self.didAcceptConnection?(connection)
    }
}
