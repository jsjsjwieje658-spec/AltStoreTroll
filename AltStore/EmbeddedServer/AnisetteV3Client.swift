//
//  AnisetteV3Client.swift
//  AltStore (fork: embedded AltServer)
//
//  Networking half of the anisette-v3 fallback. The wire format lives in
//  AltStore/ForkKit/Anisette/AnisetteV3Protocol.swift (unit tested on Linux);
//  this file only speaks HTTP/WebSocket and turns the result into ALTAnisetteData.
//
//  Ported from AltDaemonModern's `ModernAnisetteV3Provider`, minus Starscream:
//  URLSessionWebSocketTask does the socket, so no new package dependency and no
//  build-system risk (min iOS 16 has it).
//

import Foundation

import AltSign

final class AnisetteV3Client {

    enum ClientError: LocalizedError {
        case transport(String)
        case httpStatus(Int)
        case invalidAppleResponse(String)

        var errorDescription: String? {
            switch self {
            case .transport(let detail):
                return "Anisette provider connection failed: \(detail)"
            case .httpStatus(let status):
                return "Anisette provider answered with HTTP \(status)."
            case .invalidAppleResponse(let detail):
                return "Apple's provisioning response could not be read (\(detail))."
            }
        }
    }

    static let shared = AnisetteV3Client()

    /// Persisted per device: the identifier must survive launches, and `adi_pb`
    /// is only re-fetched when the provider forgets it (-45061).
    enum StateKey {
        static let identifier = "fork.anisette.identifier"
        static let adiPB = "fork.anisette.adi_pb"
        /// Optional comma separated list of providers. Set through
        /// `UserDefaults.standard.set("https://my-server", forKey:)` (or a future
        /// Settings row) to self-host; empty means the default public list.
        static let providerURLs = "fork.anisette.providerURLs"
    }

    /// Guard rail for the provisioning socket: providers need at most four
    /// round-trips, so anything above two dozen messages means we are stuck.
    private static let maximumProvisioningMessages = 24
    private static let provisioningTimeout: TimeInterval = 60
    private static let requestTimeout: TimeInterval = 30

    private let state: UserDefaults
    private let session: URLSession
    private let providers: [AnisetteV3Endpoints]

    init(state: UserDefaults = .standard, providers: [AnisetteV3Endpoints]? = nil) {
        self.state = state
        self.providers = providers ?? Self.resolveProviders(from: state)

        let configuration = URLSessionConfiguration.ephemeral
        configuration.timeoutIntervalForRequest = AnisetteV3Client.requestTimeout
        configuration.timeoutIntervalForResource = 120
        configuration.httpAdditionalHeaders = ["Accept-Language": "en-US"]
        self.session = URLSession(configuration: configuration)
    }

    // MARK: State

    private static func resolveProviders(from state: UserDefaults) -> [AnisetteV3Endpoints] {
        let defaults = AnisetteV3Endpoints.defaultProviderURLStrings.compactMap { AnisetteV3Endpoints(providerURLString: $0) }

        guard let raw = state.string(forKey: StateKey.providerURLs) else { return defaults }

        let configured = AnisetteV3Endpoints.parseProviderURLs(raw).compactMap { AnisetteV3Endpoints(providerURLString: $0.absoluteString) }
        // A typo must not leave the device without any provider at all.
        return configured.isEmpty ? defaults : configured
    }

    var isProvisioned: Bool {
        return self.state.string(forKey: StateKey.adiPB) != nil
    }

    /// Drops the cached `adi_pb` so the next request re-provisions from scratch.
    func resetProvisioning() {
        self.state.removeObject(forKey: StateKey.adiPB)
    }

    private func identifier() -> AnisetteV3Identifier {
        if let stored = self.state.string(forKey: StateKey.identifier),
           let identifier = AnisetteV3Identifier(base64Encoded: stored) {
            return identifier
        }

        let identifier = AnisetteV3Identifier.random()
        self.state.set(identifier.base64Encoded, forKey: StateKey.identifier)
        return identifier
    }

    // MARK: Public API

    func requestAnisetteData() async throws -> ALTAnisetteData {
        let identifier = self.identifier()

        var adiPB = self.state.string(forKey: StateKey.adiPB)
        if adiPB == nil {
            adiPB = try await self.provision(identifier: identifier)
            self.state.set(adiPB, forKey: StateKey.adiPB)
        }

        do {
            let headers = try await self.fetchHeaders(identifier: identifier, adiPB: adiPB!)
            return self.makeAnisetteData(headers: headers, identifier: identifier)
        } catch AnisetteV3ProtocolError.notProvisioned {
            // -45061: the provider forgot this identifier. Provision once more, then
            // reject instead of looping.
            self.resetProvisioning()
            let freshADI = try await self.provision(identifier: identifier)
            self.state.set(freshADI, forKey: StateKey.adiPB)

            let headers = try await self.fetchHeaders(identifier: identifier, adiPB: freshADI)
            return self.makeAnisetteData(headers: headers, identifier: identifier)
        }
    }

    // MARK: Headers

    private func fetchHeaders(identifier: AnisetteV3Identifier, adiPB: String) async throws -> AnisetteV3Headers {
        let body = try JSONSerialization.data(withJSONObject: [
            "identifier": identifier.base64Encoded,
            "adi_pb": adiPB
        ], options: [])

        var lastError: Error = AnisetteV3ProtocolError.invalidProviderURL("")

        for provider in self.providers {
            do {
                var request = URLRequest(url: provider.headersURL)
                request.httpMethod = "POST"
                request.setValue("application/json", forHTTPHeaderField: "Content-Type")
                request.httpBody = body

                let data = try await self.send(request, context: provider.providerURL.absoluteString)
                return try AnisetteV3Headers(jsonData: data)
            } catch AnisetteV3ProtocolError.notProvisioned {
                // Provider-specific: no other provider can fix this, bubble it up.
                throw AnisetteV3ProtocolError.notProvisioned
            } catch {
                lastError = error
            }
        }

        throw lastError
    }

    // MARK: Provisioning

    private func provision(identifier: AnisetteV3Identifier) async throws -> String {
        let context = try await self.lookupProvisioningContext(identifier: identifier)

        var lastError: Error = AnisetteV3ProtocolError.invalidProviderURL("")

        for provider in self.providers {
            guard let websocketURL = provider.provisioningSessionURL else { continue }

            do {
                return try await self.withTimeout(seconds: Self.provisioningTimeout) {
                    try await self.runProvisioningSession(websocketURL: websocketURL,
                                                          identifier: identifier,
                                                          context: context)
                }
            } catch {
                lastError = error
            }
        }

        throw lastError
    }

    private func lookupProvisioningContext(identifier: AnisetteV3Identifier) async throws -> AnisetteV3ProvisioningContext {
        var request = self.appleRequest(url: AnisetteV3ProvisioningContext.lookupURL, identifier: identifier)
        request.httpMethod = "GET"

        let data: Data
        do {
            data = try await self.send(request, context: "Apple provisioning lookup")
        } catch {
            // Apple only answers the lookup when the identity headers are accepted;
            // report it as Apple's problem, not the provider's.
            throw ClientError.invalidAppleResponse(error.localizedDescription)
        }

        do {
            return try AnisetteV3ProvisioningContext(lookupPlist: data)
        } catch {
            throw ClientError.invalidAppleResponse("missing urls dictionary")
        }
    }

    private func runProvisioningSession(websocketURL: URL,
                                        identifier: AnisetteV3Identifier,
                                        context: AnisetteV3ProvisioningContext) async throws -> String {
        let task = self.session.webSocketTask(with: websocketURL)
        task.resume()
        defer { task.cancel(with: .goingAway, reason: nil) }

        var messageCount = 0

        while true {
            let message: URLSessionWebSocketTask.Message
            do {
                message = try await task.receive()
            } catch {
                throw ClientError.transport("provisioning socket closed (\(error.localizedDescription))")
            }

            messageCount += 1
            guard messageCount <= Self.maximumProvisioningMessages else {
                throw AnisetteV3ProtocolError.provisioningLimitExceeded
            }

            let data: Data
            switch message {
            case .string(let text):
                data = Data(text.utf8)
            case .data(let payload):
                data = payload
            @unknown default:
                throw AnisetteV3ProtocolError.invalidProvisioningMessage("unsupported frame")
            }

            switch try AnisetteV3ProvisioningEvent(jsonData: data) {
            case .giveIdentifier:
                try await self.send(AnisetteV3ProvisioningRequest.identifier(identifier.base64Encoded), through: task)

            case .giveStartProvisioningData:
                let spim = try await self.startProvisioning(context: context, identifier: identifier)
                try await self.send(.startProvisioningData(spim: spim), through: task)

            case .giveEndProvisioningData(let cpim):
                let values = try await self.finishProvisioning(context: context, cpim: cpim, identifier: identifier)
                try await self.send(.endProvisioningData(ptm: values.ptm, tk: values.tk), through: task)

            case .provisioningSuccess(let adiPB):
                return adiPB
            }
        }
    }

    private func startProvisioning(context: AnisetteV3ProvisioningContext,
                                   identifier: AnisetteV3Identifier) async throws -> String {
        let body: [String: Any] = ["Header": [String: Any](), "Request": [String: Any]()]

        var request = self.appleRequest(url: context.startURL, identifier: identifier)
        request.httpMethod = "POST"
        request.httpBody = try PropertyListSerialization.data(fromPropertyList: body, format: .xml, options: 0)

        let data = try await self.send(request, context: "starting anisette provisioning")

        guard let plist = try? PropertyListSerialization.propertyList(from: data, options: [], format: nil),
              let root = plist as? [String: Any],
              let response = root["Response"] as? [String: Any],
              let spim = AnisetteV3JSON.nonEmptyString(response["spim"]) else {
            throw ClientError.invalidAppleResponse("starting provisioning returned no spim")
        }

        return spim
    }

    private func finishProvisioning(context: AnisetteV3ProvisioningContext,
                                    cpim: String,
                                    identifier: AnisetteV3Identifier) async throws -> (ptm: String, tk: String) {
        let body: [String: Any] = ["Header": [String: Any](), "Request": ["cpim": cpim]]

        var request = self.appleRequest(url: context.finishURL, identifier: identifier)
        request.httpMethod = "POST"
        request.httpBody = try PropertyListSerialization.data(fromPropertyList: body, format: .xml, options: 0)

        let data = try await self.send(request, context: "finishing anisette provisioning")

        guard let plist = try? PropertyListSerialization.propertyList(from: data, options: [], format: nil),
              let root = plist as? [String: Any],
              let response = root["Response"] as? [String: Any],
              let ptm = AnisetteV3JSON.nonEmptyString(response["ptm"]),
              let tk = AnisetteV3JSON.nonEmptyString(response["tk"]) else {
            throw ClientError.invalidAppleResponse("finishing provisioning returned no ptm/tk")
        }

        return (ptm, tk)
    }

    // MARK: Transport

    private func appleRequest(url: URL, identifier: AnisetteV3Identifier) -> URLRequest {
        let headers = AnisetteV3AppleRequestHeaders(localUserID: identifier.localUserID,
                                                    deviceID: identifier.deviceID)

        var request = URLRequest(url: url)
        for (field, value) in headers.httpHeaders {
            request.setValue(value, forHTTPHeaderField: field)
        }
        return request
    }

    private func send(_ message: AnisetteV3ProvisioningRequest,
                      through task: URLSessionWebSocketTask) async throws {
        guard let text = String(data: message.jsonData, encoding: .utf8) else {
            throw AnisetteV3ProtocolError.invalidProvisioningMessage("message is not UTF-8")
        }
        try await task.send(.string(text))
    }

    private func send(_ request: URLRequest, context: String) async throws -> Data {
        let (data, response) = try await self.session.data(for: request)

        if let httpResponse = response as? HTTPURLResponse, !(200..<300).contains(httpResponse.statusCode) {
            throw ClientError.httpStatus(httpResponse.statusCode)
        }

        guard !data.isEmpty else {
            throw ClientError.transport("\(context) returned an empty body")
        }
        return data
    }

    private func withTimeout<T>(seconds: TimeInterval, operation: @escaping () async throws -> T) async throws -> T {
        try await withThrowingTaskGroup(of: T.self) { group in
            group.addTask { try await operation() }
            group.addTask {
                try await Task.sleep(nanoseconds: UInt64(seconds * 1_000_000_000))
                throw AnisetteV3ProtocolError.timedOut
            }

            guard let result = try await group.next() else {
                throw AnisetteV3ProtocolError.timedOut
            }
            group.cancelAll()
            return result
        }
    }

    // MARK: Model

    private func makeAnisetteData(headers: AnisetteV3Headers,
                                 identifier: AnisetteV3Identifier) -> ALTAnisetteData {
        return ALTAnisetteData(machineID: headers.machineID,
                               oneTimePassword: headers.oneTimePassword,
                               localUserID: identifier.localUserID,
                               routingInfo: headers.routingInfo,
                               deviceUniqueIdentifier: identifier.deviceID,
                               deviceSerialNumber: "0",
                               deviceDescription: AnisetteV3Endpoints.clientInfo,
                               date: Date(),
                               locale: Locale.current,
                               timeZone: TimeZone.current)
    }
}
