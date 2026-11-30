//
//  JITProtocolSupport.swift
//  AltStoreForkKit
//
//  Pure-Swift protocol planners, pairing-file classifiers, DDI URL manifests,
//  endpoint candidate sorting, and GDB Remote Serial Protocol (debugserver + TXM)
//  encoders/decoders. Tested directly on Linux via `swift test`.
//

import Foundation

// MARK: - Pairing File Classification

public enum PairingFileKind: String, Equatable, Codable, Sendable {
    case lockdown
    case rpPairing
    case unknown

    public var localizedTitle: String {
        switch self {
        case .lockdown: return "Lockdown (.mobiledevicepairing)"
        case .rpPairing: return "RemotePairing (RPPairing)"
        case .unknown: return "Unknown plist"
        }
    }
}

public struct PairingFileInspection: Equatable, Sendable {
    public var kind: PairingFileKind
    public var udid: String?
    public var deviceName: String?
    public var hostname: String?

    public init(kind: PairingFileKind,
                udid: String? = nil,
                deviceName: String? = nil,
                hostname: String? = nil) {
        self.kind = kind
        self.udid = udid
        self.deviceName = deviceName
        self.hostname = hostname
    }
}

public struct LockdownIdentityMaterial: Equatable, Sendable {
    public var hostCertificatePEM: Data
    public var hostPrivateKeyPEM: Data
    public var rootCertificatePEM: Data?
    public var rootPrivateKeyPEM: Data?

    public init(hostCertificatePEM: Data,
                hostPrivateKeyPEM: Data,
                rootCertificatePEM: Data? = nil,
                rootPrivateKeyPEM: Data? = nil) {
        self.hostCertificatePEM = hostCertificatePEM
        self.hostPrivateKeyPEM = hostPrivateKeyPEM
        self.rootCertificatePEM = rootCertificatePEM
        self.rootPrivateKeyPEM = rootPrivateKeyPEM
    }
}

public enum PairingFileClassifier {
    public static func inspect(data: Data) -> PairingFileInspection {
        guard let raw = try? PropertyListSerialization.propertyList(from: data, options: [], format: nil),
              let dict = raw as? [String: Any] else {
            return PairingFileInspection(kind: .unknown)
        }

        let udid = (dict["UDID"] as? String)
            ?? (dict["udid"] as? String)
            ?? (dict["UniqueDeviceID"] as? String)
            ?? (dict["remotepairing_udid"] as? String)
        let deviceName = (dict["DeviceName"] as? String) ?? (dict["name"] as? String)
        let hostname = (dict["hostname"] as? String) ?? (dict["HostID"] as? String)

        // RPPairing plist keys emitted by SideStore/idevice (`RpPairingFile`) and Apple RemotePairing
        let hasRPPairingKeys = dict["private_key"] != nil
            || dict["alt_irk"] != nil
            || dict["altIRK"] != nil
            || dict["remoteUnlockHostKey"] != nil
            || (dict["identifier"] != nil && dict["public_key"] != nil)

        if hasRPPairingKeys {
            return PairingFileInspection(kind: .rpPairing, udid: udid, deviceName: deviceName, hostname: hostname)
        }

        // Lockdown plist keys emitted by usbmuxd / libimobiledevice / idevice (`PairingFile`)
        let hasLockdownKeys = dict["HostCertificate"] != nil
            && dict["RootCertificate"] != nil
            && (dict["HostPrivateKey"] != nil || dict["RootPrivateKey"] != nil)

        if hasLockdownKeys {
            return PairingFileInspection(kind: .lockdown, udid: udid, deviceName: deviceName, hostname: hostname)
        }

        return PairingFileInspection(kind: .unknown, udid: udid, deviceName: deviceName, hostname: hostname)
    }

    public static func classify(data: Data) -> PairingFileKind {
        self.inspect(data: data).kind
    }

    public static func extractLockdownIdentityMaterial(from data: Data) -> LockdownIdentityMaterial? {
        guard let raw = try? PropertyListSerialization.propertyList(from: data, options: [], format: nil),
              let dict = raw as? [String: Any] else {
            return nil
        }

        func pemData(forKey key: String) -> Data? {
            if let value = dict[key] as? Data, !value.isEmpty {
                return value
            }
            if let str = dict[key] as? String, !str.isEmpty {
                return Data(str.utf8)
            }
            return nil
        }

        guard let cert = pemData(forKey: "HostCertificate"),
              let key = pemData(forKey: "HostPrivateKey") else {
            return nil
        }
        return LockdownIdentityMaterial(
            hostCertificatePEM: cert,
            hostPrivateKeyPEM: key,
            rootCertificatePEM: pemData(forKey: "RootCertificate"),
            rootPrivateKeyPEM: pemData(forKey: "RootPrivateKey")
        )
    }
}

// MARK: - Developer Disk Image Manifests

public struct DDIDownloadFile: Equatable, Sendable {
    public var name: String
    public var fileName: String
    public var urlString: String
    public var fallbackURLString: String?

    public init(name: String, fileName: String, urlString: String, fallbackURLString: String? = nil) {
        self.name = name
        self.fileName = fileName
        self.urlString = urlString
        self.fallbackURLString = fallbackURLString
    }
}

public struct DDIManifest: Equatable, Sendable {
    public var strategy: JITDDIStrategy
    public var cacheSubdirectory: String
    public var files: [DDIDownloadFile]

    public init(strategy: JITDDIStrategy, cacheSubdirectory: String, files: [DDIDownloadFile]) {
        self.strategy = strategy
        self.cacheSubdirectory = cacheSubdirectory
        self.files = files
    }
}

public enum DDIManifestPlanner {
    private static let doronzBase = "https://github.com/doronz88/DeveloperDiskImage/raw/refs/heads/main"

    /// Known iOS < 17 legacy DDI directories published in `doronz88/DeveloperDiskImage`.
    /// Maps higher point releases within a major line (e.g. 16.8) to the newest published image (16.7).
    public static func normalizedLegacyVersion(major: Int, minor: Int) -> (Int, Int) {
        switch major {
        case ..<14:
            return (14, max(0, minor))
        case 14:
            return (14, min(max(0, minor), 8))
        case 15:
            return (15, min(max(0, minor), 8))
        default:
            return (16, min(max(0, minor), 7))
        }
    }

    public static func manifest(forOSMajor major: Int, minor: Int) -> DDIManifest {
        let strategy = JITDDIStrategy.forOSVersion(major: major, minor: minor)
        switch strategy {
        case .legacy(let rawMajor, let rawMinor):
            let (normMajor, normMinor) = self.normalizedLegacyVersion(major: rawMajor, minor: rawMinor)
            let version = "\(normMajor).\(normMinor)"
            let base = "\(self.doronzBase)/DeveloperDiskImages/\(version)"
            return DDIManifest(
                strategy: .legacy(major: normMajor, minor: normMinor),
                cacheSubdirectory: "Legacy-\(version)",
                files: [
                    DDIDownloadFile(
                        name: "Developer Disk Image",
                        fileName: "DeveloperDiskImage.dmg",
                        urlString: "\(base)/DeveloperDiskImage.dmg"
                    ),
                    DDIDownloadFile(
                        name: "Developer Disk Signature",
                        fileName: "DeveloperDiskImage.dmg.signature",
                        urlString: "\(base)/DeveloperDiskImage.dmg.signature"
                    )
                ]
            )

        case .personalized:
            let base = "\(self.doronzBase)/PersonalizedImages/Xcode_iOS_DDI_Personalized"
            return DDIManifest(
                strategy: .personalized,
                cacheSubdirectory: "Personalized",
                files: [
                    DDIDownloadFile(name: "Build Manifest", fileName: "BuildManifest.plist", urlString: "\(base)/BuildManifest.plist"),
                    DDIDownloadFile(name: "Image", fileName: "Image.dmg", urlString: "\(base)/Image.dmg"),
                    DDIDownloadFile(name: "TrustCache", fileName: "Image.dmg.trustcache", urlString: "\(base)/Image.dmg.trustcache")
                ]
            )

        case .cryptex:
            let base = "\(self.doronzBase)/PersonalizedImages/Xcode_iOS_DDI_Cryptex"
            return DDIManifest(
                strategy: .cryptex,
                cacheSubdirectory: "Cryptex",
                files: [
                    DDIDownloadFile(name: "Build Manifest", fileName: "BuildManifest.plist", urlString: "\(base)/BuildManifest.plist"),
                    DDIDownloadFile(name: "Image", fileName: "Image.dmg", urlString: "\(base)/Image.dmg"),
                    DDIDownloadFile(name: "TrustCache", fileName: "Image.dmg.trustcache", urlString: "\(base)/Image.dmg.trustcache"),
                    DDIDownloadFile(name: "Cryptex Info", fileName: "Image.dmg.cryptex_info", urlString: "\(base)/Image.dmg.cryptex_info"),
                    DDIDownloadFile(name: "Root Hash", fileName: "Image.dmg.root_hash", urlString: "\(base)/Image.dmg.root_hash")
                ]
            )
        }
    }
}

// MARK: - Endpoint Discovery Planning

public struct JITEndpointCandidate: Equatable, Sendable {
    public enum Source: Int, Comparable, Codable, Sendable {
        case manual = 0
        case bonjour = 1
        case vpnUtun = 2
        case loopback = 3
        case wifi = 4

        public static func < (lhs: Source, rhs: Source) -> Bool {
            lhs.rawValue < rhs.rawValue
        }

        public var label: String {
            switch self {
            case .manual: return "manual"
            case .bonjour: return "bonjour"
            case .vpnUtun: return "vpn-utun"
            case .loopback: return "loopback"
            case .wifi: return "wifi"
            }
        }
    }

    public var host: String
    public var port: UInt16?
    public var source: Source
    public var interfaceName: String?

    public init(host: String, port: UInt16? = nil, source: Source, interfaceName: String? = nil) {
        self.host = host
        self.port = port
        self.source = source
        self.interfaceName = interfaceName
    }
}

public enum LockdownProbeCodec {

    public enum ProbePacketParseResult: Equatable, Sendable {
        case incomplete(expectedLength: Int?)
        case validLockdown(type: String)
        case unexpectedPayload(String)
    }

    public static let maxProbeFrameBytes = 1024 * 1024

    public static func queryTypeRequestPacket(label: String = "AltStore") -> Data {
        let plist: [String: Any] = [
            "Label": label,
            "Request": "QueryType"
        ]
        return (try? self.encodePacket(plist: plist)) ?? Data()
    }

    public static func encodePacket(plist: [String: Any]) throws -> Data {
        let payload = try PropertyListSerialization.data(fromPropertyList: plist, format: .xml, options: 0)
        var beLength = UInt32(payload.count).bigEndian
        var frame = Data(bytes: &beLength, count: 4)
        frame.append(payload)
        return frame
    }

    public static func parseResponsePacket(_ buffer: Data) -> ProbePacketParseResult {
        guard buffer.count >= 4 else {
            return .incomplete(expectedLength: nil)
        }

        let start = buffer.startIndex
        let length = (Int(buffer[start]) << 24)
            | (Int(buffer[start + 1]) << 16)
            | (Int(buffer[start + 2]) << 8)
            | Int(buffer[start + 3])

        guard length > 0, length <= self.maxProbeFrameBytes else {
            return .unexpectedPayload("Invalid lockdownd frame length \(length).")
        }

        let totalLength = 4 + length
        guard buffer.count >= totalLength else {
            return .incomplete(expectedLength: totalLength)
        }

        let body = buffer[(start + 4)..<(start + totalLength)]
        guard let raw = try? PropertyListSerialization.propertyList(from: Data(body), options: [], format: nil),
              let dict = raw as? [String: Any] else {
            return .unexpectedPayload("lockdownd probe response was not a valid plist dictionary.")
        }

        if let type = dict["Type"] as? String, !type.isEmpty {
            return .validLockdown(type: type)
        }
        if let err = dict["Error"] as? String, !err.isEmpty {
            return .unexpectedPayload("lockdownd returned error: \(err)")
        }
        return .unexpectedPayload("lockdownd response missing Type field.")
    }
}

public enum EndpointDiscoveryPlanner {
    public static let lockdownPort: UInt16 = 62078
    public static let defaultLocalVPNHost = "10.7.0.1"
    public static let defaultLoopbackHost = "127.0.0.1"
    public static let remotePairingPortRange: ClosedRange<UInt16> = 49152...65535

    /// Normalizes a user-entered or cached endpoint host (trims whitespace and strips CIDR
    /// suffix such as `/32` copied from LocalDevVPN / StosVPN).
    public static func normalizeHost(_ rawHost: String) -> String? {
        var cleaned = rawHost.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !cleaned.isEmpty else { return nil }

        if let slashIndex = cleaned.lastIndex(of: "/") {
            let suffix = cleaned[cleaned.index(after: slashIndex)...].trimmingCharacters(in: .whitespacesAndNewlines)
            guard !suffix.isEmpty, suffix.allSatisfy({ ("0"..."9").contains($0) }) else {
                return nil
            }
            cleaned = String(cleaned[..<slashIndex]).trimmingCharacters(in: .whitespacesAndNewlines)
        }

        return cleaned.isEmpty ? nil : cleaned
    }

    /// Orders candidate endpoints specifically for `lockdownd` (TCP port 62078):
    /// `manual` -> `vpnUtun` (`10.7.0.1` first) -> `wifi` (`en0`) -> `loopback` (`127.0.0.1` LAST).
    /// Stock iOS `lockdownd` rejects `127.0.0.1` immediately after TCP accept (`ECONNRESET` / `EPIPE`),
    /// so loopback must never shadow `10.7.0.1` or Wi-Fi.
    public static func lockdownOrder(_ candidates: [JITEndpointCandidate]) -> [JITEndpointCandidate] {
        self.orderCandidates(candidates, preferLoopbackFirst: false, demoteLoopback: true)
    }

    /// Orders and deduplicates candidate endpoints, keeping the highest-priority source for each `(host, port)`.
    public static func orderCandidates(_ candidates: [JITEndpointCandidate],
                                       preferLoopbackFirst: Bool = false) -> [JITEndpointCandidate] {
        self.orderCandidates(candidates, preferLoopbackFirst: preferLoopbackFirst, demoteLoopback: false)
    }

    private static func orderCandidates(_ candidates: [JITEndpointCandidate],
                                        preferLoopbackFirst: Bool,
                                        demoteLoopback: Bool) -> [JITEndpointCandidate] {
        let normalized: [JITEndpointCandidate] = candidates.compactMap { candidate in
            guard let host = self.normalizeHost(candidate.host) else { return nil }
            var copy = candidate
            copy.host = host
            return copy
        }

        let sorted = normalized.sorted { lhs, rhs in
            let lhsRank = self.rank(lhs, preferLoopbackFirst: preferLoopbackFirst, demoteLoopback: demoteLoopback)
            let rhsRank = self.rank(rhs, preferLoopbackFirst: preferLoopbackFirst, demoteLoopback: demoteLoopback)
            if lhsRank != rhsRank {
                return lhsRank < rhsRank
            }
            if lhs.host == Self.defaultLocalVPNHost && rhs.host != Self.defaultLocalVPNHost {
                return true
            }
            if rhs.host == Self.defaultLocalVPNHost && lhs.host != Self.defaultLocalVPNHost {
                return false
            }
            return (lhs.port ?? 0) > (rhs.port ?? 0)
        }

        var seen = Set<String>()
        var unique: [JITEndpointCandidate] = []
        for candidate in sorted {
            let key = "\(candidate.host):\(candidate.port.map(String.init) ?? "*")"
            if seen.insert(key).inserted {
                unique.append(candidate)
            }
        }
        return unique
    }

    private static func rank(_ candidate: JITEndpointCandidate,
                             preferLoopbackFirst: Bool,
                             demoteLoopback: Bool) -> Int {
        switch candidate.source {
        case .manual:
            return 0
        case .bonjour:
            return 1
        case .loopback:
            if demoteLoopback {
                return 5
            }
            return preferLoopbackFirst ? 2 : 3
        case .vpnUtun:
            return preferLoopbackFirst ? 3 : 2
        case .wifi:
            return 4
        }
    }

    /// Ports to try when scanning for RemotePairing `remoted` listener if Bonjour does not answer.
    /// Places cached/common ports first, then sweeps `49152...65535` skipping `62078` (lockdownd).
    public static func remotePairingScanPorts(preferredPort: UInt16? = nil) -> [UInt16] {
        var ports: [UInt16] = []
        if let preferredPort, self.remotePairingPortRange.contains(preferredPort), preferredPort != self.lockdownPort {
            ports.append(preferredPort)
        }
        for port in self.remotePairingPortRange where port != self.lockdownPort && port != preferredPort {
            ports.append(port)
        }
        return ports
    }
}

// MARK: - Debugserver GDB Remote Serial Protocol + TXM JIT26

public enum DebugserverRSP {

    public enum Response: Equatable, Sendable {
        case ok
        case output(String)
        case warning(String)
        case error(code: Int, raw: String)
        case stopped(signal: Int?, threadID: String?, registers: [String: UInt64], mainThreadState: UInt64?)
        case raw(String)
    }

    public static let arm64BrkMask: UInt32 = 0xFFE0_001F
    public static let arm64BrkOpcode: UInt32 = 0xD420_0000
    public static let txmUniversalBrkImmediate: UInt16 = 0xF00D
    public static let txmLegacyBrkImmediate: UInt16 = 0x0069
    public static let txmScriptBrkImmediate: UInt16 = 0x0068
    public static let jitPageSize: UInt64 = 16_384

    public static func formatVAttach(pid: Int32, padded: Bool = false) -> String {
        let unsigned = UInt32(bitPattern: pid)
        let hex = String(unsigned, radix: 16)
        if padded {
            let pad = max(0, 8 - hex.count)
            return "vAttach;" + String(repeating: "0", count: pad) + hex
        }
        return "vAttach;\(hex)"
    }

    public static func formatVAttachOrWait(processName: String) -> String {
        let hex = Data(processName.utf8).map { byte -> String in
            let raw = String(byte, radix: 16, uppercase: true)
            return raw.count == 1 ? "0" + raw : raw
        }.joined()
        return "vAttachOrWait;\(hex)"
    }

    public static func formatCommand(_ name: String, arguments: [String] = []) -> String {
        guard !arguments.isEmpty else { return name }
        return ([name] + arguments).joined(separator: ":")
    }

    /// Computes GDB RSP checksum (sum of payload bytes mod 256) and wraps as `$<payload>#<xx>`.
    public static func checksummedPacket(_ payload: String) -> Data {
        let bytes = Array(payload.utf8)
        let checksum = bytes.reduce(UInt8(0)) { $0 &+ $1 }
        let hex = String(checksum, radix: 16)
        let suffix = "#" + (hex.count == 1 ? "0" + hex : hex)
        var out = Data()
        out.reserveCapacity(1 + bytes.count + 3)
        out.append(0x24) // '$'
        out.append(contentsOf: bytes)
        out.append(contentsOf: suffix.utf8)
        return out
    }

    public static func parseResponse(_ raw: String) -> Response {
        guard !raw.isEmpty else { return .ok }
        if raw == "OK" { return .ok }

        let first = raw[raw.startIndex]
        let body = String(raw.dropFirst())

        switch first {
        case "O":
            return .output(body)
        case "W":
            return .warning(body)
        case "E":
            let codeToken = body.split(separator: ";", maxSplits: 1, omittingEmptySubsequences: false).first.map(String.init) ?? body
            let code = Int(codeToken) ?? -1
            return .error(code: code, raw: raw)
        case "T":
            let parsed = self.parseStopReply(raw)
            return .stopped(signal: parsed.signal,
                            threadID: parsed.threadID,
                            registers: parsed.registers,
                            mainThreadState: parsed.mainThreadState)
        default:
            return .raw(raw)
        }
    }

    public static func isNotRunningResponse(_ response: Response) -> Bool {
        switch response {
        case .error(let code, _):
            return code == 96
        case .stopped(_, _, _, let state):
            return state == 0
        default:
            return false
        }
    }

    private static func parseStopReply(_ raw: String) -> (signal: Int?, threadID: String?, registers: [String: UInt64], mainThreadState: UInt64?) {
        let body = String(raw.dropFirst())
        let parts = body.split(separator: ";", omittingEmptySubsequences: true)
        let signal = parts.first.flatMap { Int(String($0.prefix(2)), radix: 16) }

        var threadID: String?
        var registers: [String: UInt64] = [:]
        var mainThreadState: UInt64?

        for part in parts {
            let entry = String(part)
            if let colon = entry.firstIndex(of: ":") {
                let key = String(entry[..<colon])
                let val = String(entry[entry.index(after: colon)...])
                if key == "thread" || key.hasSuffix("thread") {
                    if threadID == nil {
                        threadID = val
                    }
                } else if val.count == 16, let parsed = self.littleEndianHexToUInt64(val) {
                    registers[key.lowercased()] = parsed
                } else if mainThreadState == nil, key.allSatisfy({ $0.isHexDigit }), let parsed = UInt64(val, radix: 16) {
                    mainThreadState = parsed
                }
            }
        }

        // Also handle `T00thread:1234;` where `thread:` starts inside the first segment after the 2-char signal.
        if threadID == nil, let firstPart = parts.first {
            let text = String(firstPart)
            if let range = text.range(of: "thread:") {
                threadID = String(text[range.upperBound...])
            }
        }

        return (signal, threadID, registers, mainThreadState)
    }

    /// Parses 16-hex-character ARM64 little-endian register bytes (as emitted by debugserver `T` packets)
    /// into a 64-bit host integer, preserving full 64-bit values (matching `universal.js` and ARM64 addresses).
    public static func littleEndianHexToUInt64(_ hex: String) -> UInt64? {
        let trimmed = hex.trimmingCharacters(in: .whitespacesAndNewlines)
        guard trimmed.count >= 2, trimmed.count % 2 == 0, trimmed.count <= 16 else { return nil }
        var result: UInt64 = 0
        var shift: UInt64 = 0
        var idx = trimmed.startIndex
        while idx < trimmed.endIndex {
            let next = trimmed.index(idx, offsetBy: 2)
            guard let byte = UInt8(trimmed[idx..<next], radix: 16) else { return nil }
            result |= UInt64(byte) << shift
            shift += 8
            idx = next
        }
        return result
    }

    public static func uint64ToLittleEndianHex(_ value: UInt64) -> String {
        var bytes = [String]()
        bytes.reserveCapacity(8)
        var v = value
        for _ in 0..<8 {
            let hex = String(UInt8(v & 0xFF), radix: 16)
            bytes.append(hex.count == 1 ? "0" + hex : hex)
            v >>= 8
        }
        return bytes.joined()
    }

    public static func littleEndianHexToUInt32(_ hex: String) -> UInt32? {
        let trimmed = hex.trimmingCharacters(in: .whitespacesAndNewlines)
        guard trimmed.count == 8 else { return nil }
        guard let value = self.littleEndianHexToUInt64(trimmed) else { return nil }
        return UInt32(truncatingIfNeeded: value)
    }

    /// Extracts the 16-bit immediate from an ARM64 `BRK #imm` instruction, or nil if not `BRK`.
    public static func extractBrkImmediate(_ instruction: UInt32) -> UInt16? {
        guard (instruction & self.arm64BrkMask) == self.arm64BrkOpcode else {
            return nil
        }
        return UInt16((instruction >> 5) & 0xFFFF)
    }

    /// Builds the TXM JIT26 memory-preparation RSP packets (`$M<addr>,1:69#<csum>`) across a region,
    /// stepped by 16 KiB pages (matching StikDebug's `JSDebugSupport`).
    public static func txmPagePrepPackets(startAddress: UInt64,
                                          regionSize: UInt64,
                                          pageSize: UInt64 = DebugserverRSP.jitPageSize) -> [Data] {
        guard regionSize > 0, pageSize > 0 else { return [] }
        let count = Int(((regionSize - 1) / pageSize) + 1)
        var packets: [Data] = []
        packets.reserveCapacity(count)

        var current = startAddress
        for _ in 0..<count {
            let rawHex = String(current, radix: 16)
            let addrHex = String(repeating: "0", count: max(0, 9 - rawHex.count)) + rawHex
            packets.append(self.checksummedPacket("M\(addrHex),1:69"))
            current &+= pageSize
        }
        return packets
    }

    /// Verifies that a framed GDB RSP packet `$<payload>#<xx>` has a valid modular-256 checksum.
    public static func verifyChecksummedPacket(_ data: Data) -> String? {
        guard let text = String(data: data, encoding: .utf8),
              text.first == "$",
              let hash = text.lastIndex(of: "#") else {
            return nil
        }
        let payloadStart = text.index(after: text.startIndex)
        guard payloadStart <= hash else { return nil }
        let payload = String(text[payloadStart..<hash])
        let csumStr = String(text[text.index(after: hash)...])
        guard csumStr.count == 2, let expected = UInt8(csumStr, radix: 16) else {
            return nil
        }
        let actual = payload.utf8.reduce(UInt8(0)) { $0 &+ $1 }
        return actual == expected ? payload : nil
    }

    public enum RSPFrameEvent: Equatable, Sendable {
        case packet(String)
        case retransmitRequested
        case checksumMismatch(String)
    }

    /// Consumes and decodes the next complete GDB RSP packet (or NACK retransmit signal) from a
    /// streaming receive buffer, unescaping `}` (`0x7d` ^ `0x20`) sequences after verifying checksum.
    public static func extractNextPacket(from buffer: inout Data) -> RSPFrameEvent? {
        while !buffer.isEmpty {
            let first = buffer[buffer.startIndex]
            if first == 0x2B { // '+' ACK
                buffer.removeFirst()
                continue
            }
            if first == 0x2D { // '-' NACK
                buffer.removeFirst()
                return .retransmitRequested
            }
            if first != 0x24 { // discard noise before '$'
                if let dollarIdx = buffer.firstIndex(of: 0x24) {
                    buffer.removeSubrange(buffer.startIndex..<dollarIdx)
                } else {
                    buffer.removeAll()
                    return nil
                }
            }

            // Find `#` followed by 2 hex checksum bytes
            guard let hashIdx = buffer.firstIndex(of: 0x23) else {
                return nil
            }
            let csumStart = buffer.index(after: hashIdx)
            guard buffer.distance(from: csumStart, to: buffer.endIndex) >= 2 else {
                return nil
            }
            let csumEnd = buffer.index(csumStart, offsetBy: 2)
            let payloadSlice = buffer[buffer.index(after: buffer.startIndex)..<hashIdx]
            let csumData = buffer[csumStart..<csumEnd]
            buffer.removeSubrange(buffer.startIndex..<csumEnd)

            let csumStr = String(decoding: csumData, as: UTF8.self)
            guard let expected = UInt8(csumStr, radix: 16) else {
                let raw = String(decoding: payloadSlice, as: UTF8.self)
                return .checksumMismatch(raw)
            }
            let actual = payloadSlice.reduce(UInt8(0)) { $0 &+ $1 }
            guard actual == expected else {
                let raw = String(decoding: payloadSlice, as: UTF8.self)
                return .checksumMismatch(raw)
            }

            // Unescape GDB RSP `0x7d <byte ^ 0x20>` sequences
            var unescaped = Data()
            unescaped.reserveCapacity(payloadSlice.count)
            var idx = payloadSlice.startIndex
            while idx < payloadSlice.endIndex {
                let byte = payloadSlice[idx]
                if byte == 0x7D {
                    let nextIdx = payloadSlice.index(after: idx)
                    if nextIdx < payloadSlice.endIndex {
                        unescaped.append(payloadSlice[nextIdx] ^ 0x20)
                        idx = payloadSlice.index(after: nextIdx)
                        continue
                    }
                }
                unescaped.append(byte)
                idx = payloadSlice.index(after: idx)
            }
            return .packet(String(decoding: unescaped, as: UTF8.self))
        }
        return nil
    }
}

// MARK: - TXM Step Planner (iOS 26+ Universal JIT26 Breakpoint Machine)

public enum TXMStepAction: Equatable, Sendable {
    case passSignal(command: String)
    case prepareLegacyAndDetach(advancePCCommand: String, pagePackets: [Data])
    case prepareRegionAndContinue(advancePCCommand: String,
                                  updateX0Command: String?,
                                  pagePackets: [Data])
    case skipUnknownCommandAndContinue(advancePCCommand: String)
    case detach(advancePCCommand: String?)
    case stop
}

public enum TXMJITInterpreter {
    /// Evaluates one `c` stop reply from `debugserver` during iOS 26+ TXM execution and produces
    /// the exact next GDB RSP commands to issue.
    public static func evaluateStop(_ stopRaw: String,
                                    readInstructionHex: (UInt64) -> String?,
                                    allocateRX: (UInt64) -> UInt64?) -> TXMStepAction {
        guard case .stopped(let signal, let threadID, let regs, _) = DebugserverRSP.parseResponse(stopRaw),
              let tid = threadID,
              let pc = regs["20"] else {
            return .stop
        }

        guard let memHex = readInstructionHex(pc),
              let instr = DebugserverRSP.littleEndianHexToUInt32(memHex) else {
            return .stop
        }

        guard let imm = DebugserverRSP.extractBrkImmediate(instr) else {
            if let signal {
                let rawHex = String(signal, radix: 16)
                let sigHex = rawHex.count == 1 ? "0" + rawHex : rawHex
                return .passSignal(command: "vCont;S\(sigHex):\(tid)")
            }
            return .stop
        }

        let pcPlus4 = DebugserverRSP.uint64ToLittleEndianHex(pc &+ 4)
        let advancePC = "P20=\(pcPlus4);thread:\(tid);"

        if imm == DebugserverRSP.txmLegacyBrkImmediate {
            let x0 = regs["00"] ?? 0
            let x1 = regs["01"] ?? 0
            let packets = (x0 != 0 && x1 > 0)
                ? DebugserverRSP.txmPagePrepPackets(startAddress: x0, regionSize: x1)
                : []
            return .prepareLegacyAndDetach(advancePCCommand: advancePC, pagePackets: packets)
        }

        if imm == DebugserverRSP.txmUniversalBrkImmediate {
            let x16 = regs["10"] ?? 0
            if x16 == 0 {
                return .detach(advancePCCommand: advancePC)
            }
            if x16 == 1 {
                let size = regs["01"] ?? 0
                var pageAddr = regs["00"] ?? 0
                var updateX0: String?
                var packets: [Data] = []

                if size > 0 {
                    if pageAddr == 0, let allocated = allocateRX(size), allocated != 0 {
                        pageAddr = allocated
                    }
                    if pageAddr != 0 {
                        packets = DebugserverRSP.txmPagePrepPackets(startAddress: pageAddr, regionSize: size)
                        let encodedAddr = DebugserverRSP.uint64ToLittleEndianHex(pageAddr)
                        updateX0 = "P0=\(encodedAddr);thread:\(tid);"
                    }
                }
                return .prepareRegionAndContinue(advancePCCommand: advancePC,
                                                 updateX0Command: updateX0,
                                                 pagePackets: packets)
            }
            return .skipUnknownCommandAndContinue(advancePCCommand: advancePC)
        }

        return .stop
    }
}

// MARK: - DDI Cache Validator

public enum DDICacheValidator {
    public static func areFilesCached(for manifest: DDIManifest,
                                      in directoryURL: URL,
                                      fileManager: FileManager = .default) -> Bool {
        manifest.files.allSatisfy { item in
            let url = directoryURL.appendingPathComponent(item.fileName)
            guard let attrs = try? fileManager.attributesOfItem(atPath: url.path),
                  let size = attrs[.size] as? NSNumber else {
                return false
            }
            return size.int64Value > 0
        }
    }
}
