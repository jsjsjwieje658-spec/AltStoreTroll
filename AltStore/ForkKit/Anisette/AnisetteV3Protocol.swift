//
//  AnisetteV3Protocol.swift
//  AltStore (fork: embedded AltServer)
//
//  Wire format for the anisette-v3 provisioning protocol, ported from
//  AltDaemonModern (AltDaemon/AnisetteDataManager.swift, `ModernAnisetteV3Provider`).
//
//  Why the fork needs it:
//   * `LocalAnisetteProvider` asks the device's own AuthKit for the anisette
//     headers. On some iOS versions AuthKit happily returns a header set that
//     Apple's GSA then rejects, and AltSign can only report the generic
//     `ALTAppleAPIErrorAuthenticationHandshakeFailed` (every failure branch in
//     ALTAppleAPI+Authentication.m throws that one code). Without a second
//     provider there is nothing left to try and sign-in can never succeed.
//   * anisette-v3 is therefore the *fallback*, not the primary path: AuthKit is
//     still tried first because it is local and needs no third party.
//
//  This file contains only the platform-independent wire format (JSON plist
//  dictionaries, URLs, header names) so it can be unit tested on Linux. The
//  networking lives in AltStore/EmbeddedServer/AnisetteV3Client.swift.
//

import Foundation

// MARK: - Errors

public enum AnisetteV3ProtocolError: Error, Equatable {
    /// The provider answered with `result: "…Error"` (or an unknown result).
    case providerError(String, String?)
    /// The stored `adi_pb` is no longer valid and must be re-provisioned.
    case notProvisioned
    case invalidProvisioningMessage(String)
    case invalidHeaders(String)
    case invalidLookupResponse
    case invalidProviderURL(String)
    case invalidIdentifier
    /// The provider kept sending messages we could not answer.
    case provisioningLimitExceeded
    case timedOut
}

extension AnisetteV3ProtocolError: LocalizedError {
    public var errorDescription: String? {
        switch self {
        case .providerError(let result, let message):
            if let message, !message.isEmpty {
                return "The anisette provider returned \(result): \(message)"
            }
            return "The anisette provider returned \(result)."
        case .notProvisioned:
            return "This device is not provisioned with the anisette provider yet."
        case .invalidProvisioningMessage(let detail):
            return "Unexpected anisette provisioning message (\(detail))."
        case .invalidHeaders(let detail):
            return "The anisette provider did not return usable headers (\(detail))."
        case .invalidLookupResponse:
            return "Apple's provisioning lookup response could not be parsed."
        case .invalidProviderURL(let value):
            return "Invalid anisette provider URL: \(value)"
        case .invalidIdentifier:
            return "The anisette identifier must be 16 bytes."
        case .provisioningLimitExceeded:
            return "The anisette provisioning session kept sending unsupported messages."
        case .timedOut:
            return "The anisette provisioning session timed out."
        }
    }
}

// MARK: - JSON helpers

public enum AnisetteV3JSON {

    /// Accepts only non-empty strings, so `{"cpim": ""}` is treated as missing.
    public static func nonEmptyString(_ value: Any?) -> String? {
        guard let string = value as? String else { return nil }
        let trimmed = string.trimmingCharacters(in: .whitespacesAndNewlines)
        return trimmed.isEmpty ? nil : trimmed
    }

    public static func dictionary(from data: Data) throws -> [String: Any] {
        let object = try? JSONSerialization.jsonObject(with: data, options: [])
        guard let dictionary = object as? [String: Any] else {
            throw AnisetteV3ProtocolError.invalidProvisioningMessage("not a JSON object")
        }
        return dictionary
    }
}

// MARK: - Identifier

/// The 16-byte identifier this device presents to the anisette provider.
/// Apple derives `X-Apple-I-MD-LU` and `X-Mme-Device-Id` from it, so it has to
/// stay stable across launches — losing it means re-provisioning.
public struct AnisetteV3Identifier: Equatable, Sendable {

    public static let byteCount = 16

    public let bytes: Data

    public init?(bytes: Data) {
        guard bytes.count == AnisetteV3Identifier.byteCount else { return nil }
        self.bytes = bytes
    }

    public init?(base64Encoded string: String) {
        guard let data = Data(base64Encoded: string), data.count == AnisetteV3Identifier.byteCount else { return nil }
        self.bytes = data
    }

    public static func random() -> AnisetteV3Identifier {
        let bytes = Data((0..<AnisetteV3Identifier.byteCount).map { _ in UInt8.random(in: UInt8.min...UInt8.max) })
        return AnisetteV3Identifier(bytes: bytes)!
    }

    public var base64Encoded: String {
        return self.bytes.base64EncodedString()
    }

    /// SHA-256 of the identifier, uppercase hex — same derivation AltDaemon uses.
    public var localUserID: String {
        return AnisetteSHA256.hexDigest(self.bytes)
    }

    /// Apple wants a UUID in X-Mme-Device-Id; the identifier bytes are exactly 16.
    /// Formatted by hand (not via `uuid_t`) so Darwin and swift-corelibs-foundation
    /// produce the same string — `uuid_t` is a different type on each.
    public var deviceID: String {
        let hex = self.bytes.map { String(format: "%02X", $0) }
        let groups = [hex[0..<4], hex[4..<6], hex[6..<8], hex[8..<10], hex[10..<16]]
        return groups.map { $0.joined() }.joined(separator: "-")
    }
}

// MARK: - Provisioning messages

/// Messages the provider sends over the provisioning WebSocket.
public enum AnisetteV3ProvisioningEvent: Equatable {

    case giveIdentifier
    case giveStartProvisioningData
    case giveEndProvisioningData(cpim: String)
    case provisioningSuccess(adiPB: String)

    public init(jsonData: Data) throws {
        let json = try AnisetteV3JSON.dictionary(from: jsonData)

        guard let result = AnisetteV3JSON.nonEmptyString(json["result"]) else {
            throw AnisetteV3ProtocolError.invalidProvisioningMessage("missing result")
        }

        switch result {
        case "GiveIdentifier":
            self = .giveIdentifier

        case "GiveStartProvisioningData":
            self = .giveStartProvisioningData

        case "GiveEndProvisioningData":
            guard let cpim = AnisetteV3JSON.nonEmptyString(json["cpim"]) else {
                throw AnisetteV3ProtocolError.invalidProvisioningMessage("GiveEndProvisioningData without cpim")
            }
            self = .giveEndProvisioningData(cpim: cpim)

        case "ProvisioningSuccess":
            guard let adiPB = AnisetteV3JSON.nonEmptyString(json["adi_pb"]) else {
                throw AnisetteV3ProtocolError.invalidProvisioningMessage("ProvisioningSuccess without adi_pb")
            }
            self = .provisioningSuccess(adiPB: adiPB)

        default:
            throw AnisetteV3ProtocolError.providerError(result, AnisetteV3JSON.nonEmptyString(json["message"]))
        }
    }
}

/// Messages this app sends back over the same socket.
public enum AnisetteV3ProvisioningRequest: Equatable {

    case identifier(String)
    case startProvisioningData(spim: String)
    case endProvisioningData(ptm: String, tk: String)

    public var jsonObject: [String: Any] {
        switch self {
        case .identifier(let value):
            return ["identifier": value]
        case .startProvisioningData(let spim):
            return ["spim": spim]
        case .endProvisioningData(let ptm, let tk):
            return ["ptm": ptm, "tk": tk]
        }
    }

    public var jsonData: Data {
        // All values are strings, so serialisation cannot fail.
        return (try? JSONSerialization.data(withJSONObject: self.jsonObject, options: [])) ?? Data()
    }
}

// MARK: - Header response

/// `POST /v3/get_headers` result.
public struct AnisetteV3Headers: Equatable {

    public let machineID: String
    public let oneTimePassword: String
    public let routingInfo: UInt64

    public init(jsonData: Data) throws {
        let json = try AnisetteV3JSON.dictionary(from: jsonData)

        if let result = AnisetteV3JSON.nonEmptyString(json["result"]), result.contains("Error") {
            let message = AnisetteV3JSON.nonEmptyString(json["message"])

            // -45061 means the provider forgot this identifier: re-provision.
            if message?.contains("-45061") == true {
                throw AnisetteV3ProtocolError.notProvisioned
            }
            throw AnisetteV3ProtocolError.providerError(result, message)
        }

        guard let machineID = AnisetteV3JSON.nonEmptyString(json["X-Apple-I-MD-M"]),
              let oneTimePassword = AnisetteV3JSON.nonEmptyString(json["X-Apple-I-MD"]),
              let routingValue = AnisetteV3JSON.nonEmptyString(json["X-Apple-I-MD-RINFO"]),
              let routingInfo = UInt64(routingValue)
        else {
            let missing = ["X-Apple-I-MD-M", "X-Apple-I-MD", "X-Apple-I-MD-RINFO"].filter {
                AnisetteV3JSON.nonEmptyString(json[$0]) == nil
            }
            throw AnisetteV3ProtocolError.invalidHeaders(missing.isEmpty ? "X-Apple-I-MD-RINFO is not numeric" : "missing " + missing.joined(separator: ", "))
        }

        self.machineID = machineID
        self.oneTimePassword = oneTimePassword
        self.routingInfo = routingInfo
    }
}

// MARK: - Provider endpoints

/// One anisette-v3 provider (any server implementing the `ani.sidestore.io` API).
public struct AnisetteV3Endpoints: Equatable {

    public static let defaultProviderURLStrings = [
        "https://ani.sidestore.io",
        "https://ani.sidestore.app",
        "https://ani.sidestore.zip"
    ]

    /// GSA rejects an identity whose client-info platform does not match the ADI
    /// that produced the anisette data (-22410), so this must stay coherent with
    /// what the provider expects (same tuple AltDaemon ships).
    public static let clientInfo = "<Pixel 7> <Android;14;UQ1A.240205.002> <com.apple.AuthKit/1 (com.apple.akd/1.0)>"
    public static let userAgent = "AuthKit/1 (Macintosh; OS X 26.5.2) (com.apple.dt.Xcode/26.0)"

    public let providerURL: URL

    public init?(providerURLString: String) {
        let trimmed = providerURLString.trimmingCharacters(in: .whitespacesAndNewlines)
        guard let url = URL(string: trimmed),
              let scheme = url.scheme?.lowercased(),
              scheme == "https" || scheme == "http",
              url.host?.isEmpty == false else {
            return nil
        }
        self.providerURL = url
    }

    public var headersURL: URL {
        return self.providerURL.appendingPathComponent("v3").appendingPathComponent("get_headers")
    }

    /// `https` → `wss`, `http` → `ws`.
    public var provisioningSessionURL: URL? {
        guard var components = URLComponents(url: self.providerURL, resolvingAgainstBaseURL: false) else { return nil }
        switch components.scheme?.lowercased() {
        case "https": components.scheme = "wss"
        case "http": components.scheme = "ws"
        default: return nil
        }
        components.path = (components.path.hasSuffix("/") ? components.path : components.path + "/") + "v3/provisioning_session"
        return components.url
    }

    /// Parses a comma/space/newline separated list, dropping unusable entries.
    public static func parseProviderURLs(_ raw: String) -> [URL] {
        let separators = CharacterSet(charactersIn: ",;\n\r\t ")
        return raw.components(separatedBy: separators)
            .compactMap { AnisetteV3Endpoints(providerURLString: $0)?.providerURL }
    }
}

// MARK: - Apple lookup

/// The `midStartProvisioning` / `midFinishProvisioning` URLs from
/// `GET https://gsa.apple.com/grandslam/GsService2/lookup`.
public struct AnisetteV3ProvisioningContext: Equatable {

    public static let lookupURL = URL(string: "https://gsa.apple.com/grandslam/GsService2/lookup")!

    public let startURL: URL
    public let finishURL: URL

    public init(startURL: URL, finishURL: URL) {
        self.startURL = startURL
        self.finishURL = finishURL
    }

    public init(lookupPlist data: Data) throws {
        guard let plist = try? PropertyListSerialization.propertyList(from: data, options: [], format: nil),
              let root = plist as? [String: Any],
              let urls = root["urls"] as? [String: Any],
              let start = AnisetteV3JSON.nonEmptyString(urls["midStartProvisioning"]).flatMap(URL.init(string:)),
              let finish = AnisetteV3JSON.nonEmptyString(urls["midFinishProvisioning"]).flatMap(URL.init(string:))
        else {
            throw AnisetteV3ProtocolError.invalidLookupResponse
        }
        self.startURL = start
        self.finishURL = finish
    }
}

// MARK: - Apple request headers

/// Headers that must accompany the GSA lookup/provisioning calls, otherwise
/// Apple answers the lookup with a plist that has no `urls` dictionary.
public struct AnisetteV3AppleRequestHeaders: Equatable {

    public let localUserID: String
    public let deviceID: String
    public let clientInfo: String
    public let userAgent: String
    public let date: Date
    public let localeIdentifier: String
    public let timeZone: TimeZone

    public init(localUserID: String,
                deviceID: String,
                clientInfo: String = AnisetteV3Endpoints.clientInfo,
                userAgent: String = AnisetteV3Endpoints.userAgent,
                date: Date = Date(),
                localeIdentifier: String = Locale.current.identifier,
                timeZone: TimeZone = TimeZone.current) {
        self.localUserID = localUserID
        self.deviceID = deviceID
        self.clientInfo = clientInfo
        self.userAgent = userAgent
        self.date = date
        self.localeIdentifier = localeIdentifier
        self.timeZone = timeZone
    }

    public var httpHeaders: [String: String] {
        return [
            "X-Mme-Client-Info": self.clientInfo,
            "User-Agent": self.userAgent,
            "Content-Type": "text/x-xml-plist",
            "Accept": "*/*",
            "X-Apple-I-MD-LU": self.localUserID,
            "X-Mme-Device-Id": self.deviceID,
            "X-Apple-I-Client-Time": Self.appleDateString(self.date),
            "X-Apple-Locale": self.localeIdentifier,
            "X-Apple-I-TimeZone": Self.timeZoneName(self.timeZone, at: self.date)
        ]
    }

    public static func appleDateString(_ date: Date) -> String {
        let formatter = DateFormatter()
        formatter.locale = Locale(identifier: "en_US_POSIX")
        formatter.calendar = Calendar(identifier: .gregorian)
        formatter.timeZone = TimeZone(secondsFromGMT: 0)
        formatter.dateFormat = "yyyy-MM-dd'T'HH:mm:ss'Z'"
        return formatter.string(from: date)
    }

    /// Apple accepts a zone abbreviation ("ICT") or a GMT offset ("GMT+0700").
    public static func timeZoneName(_ timeZone: TimeZone, at date: Date) -> String {
        if let abbreviation = timeZone.abbreviation(for: date), !abbreviation.isEmpty {
            return abbreviation
        }

        let seconds = timeZone.secondsFromGMT(for: date)
        let sign = seconds < 0 ? "-" : "+"
        let magnitude = abs(seconds)
        return String(format: "GMT%@%02d%02d", sign, magnitude / 3600, (magnitude % 3600) / 60)
    }
}
