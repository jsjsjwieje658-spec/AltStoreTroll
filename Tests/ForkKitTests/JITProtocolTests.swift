//
//  JITProtocolTests.swift
//  AltStoreForkKitTests
//
//  Realistic protocol simulation & integration tests for the embedded AltServer
//  debugserver stack: XML & binary pairing plist classification, DDI version matrix
//  & filesystem cache validation, multi-interface endpoint ordering, GDB RSP packet
//  checksum verification, and a multi-step iOS 26 TXM (`brk #0xf00d` / `0x69`) VM simulation.
//

import Foundation
import XCTest
@testable import AltStoreForkKit

final class JITProtocolTests: XCTestCase {

    // MARK: - Pairing File Classification (XML + Binary + Negative Fixtures)

    func testClassifierDetectsRealisticLockdownXMLAndBinaryPlists() throws {
        let lockdownRecord: [String: Any] = [
            "DeviceCertificate": Data(repeating: 0x30, count: 64),
            "EscrowBag": Data(repeating: 0x11, count: 32),
            "HostCertificate": Data(repeating: 0x30, count: 64),
            "HostPrivateKey": Data(repeating: 0x30, count: 128),
            "RootCertificate": Data(repeating: 0x30, count: 64),
            "RootPrivateKey": Data(repeating: 0x30, count: 128),
            "HostID": "7A3C92A0-1122-4455-8899-AABBCCDDEEFF",
            "SystemBUID": "99887766-5544-3322-1100-FFEEDDCCBBAA",
            "WiFiMACAddress": "aa:bb:cc:dd:ee:ff",
            "UDID": "00008130-001122334455667E",
            "DeviceName": "iPhone 15 Pro"
        ]

        for format in [PropertyListSerialization.PropertyListFormat.xml, .binary] {
            let data = try PropertyListSerialization.data(fromPropertyList: lockdownRecord, format: format, options: 0)
            let inspection = PairingFileClassifier.inspect(data: data)
            XCTAssertEqual(inspection.kind, .lockdown)
            XCTAssertEqual(inspection.udid, "00008130-001122334455667E")
            XCTAssertEqual(inspection.deviceName, "iPhone 15 Pro")
            XCTAssertEqual(inspection.hostname, "7A3C92A0-1122-4455-8899-AABBCCDDEEFF")
        }
    }

    func testClassifierDetectsAllRPPairingVariants() throws {
        // SideStore/idevice snake_case format
        let ideviceRP: [String: Any] = [
            "private_key": Data(repeating: 0xAA, count: 32),
            "alt_irk": Data(repeating: 0xBB, count: 16),
            "identifier": "host-uuid-1",
            "hostname": "Mac17,7",
            "remotepairing_udid": "00008140-000102030405060E",
            "name": "User iPhone"
        ]
        // camelCase altIRK + Apple RemotePairing remoteUnlockHostKey format
        let appleRP: [String: Any] = [
            "altIRK": Data(repeating: 0xCC, count: 16),
            "remoteUnlockHostKey": Data(repeating: 0xDD, count: 32),
            "UniqueDeviceID": "00008140-000908070605040E"
        ]
        // Public+identifier variant
        let publicRP: [String: Any] = [
            "identifier": "pair-1",
            "public_key": Data(repeating: 0xEE, count: 32)
        ]

        for (payload, expectedUDID) in [
            (ideviceRP, Optional("00008140-000102030405060E")),
            (appleRP, Optional("00008140-000908070605040E")),
            (publicRP, nil)
        ] {
            let bin = try PropertyListSerialization.data(fromPropertyList: payload, format: .binary, options: 0)
            let inspection = PairingFileClassifier.inspect(data: bin)
            XCTAssertEqual(inspection.kind, .rpPairing)
            XCTAssertEqual(inspection.udid, expectedUDID)
        }
    }

    func testClassifierRejectsNonPairingPlistsAndCorruptedBytes() throws {
        let infoPlist: [String: Any] = [
            "CFBundleIdentifier": "com.rileytestut.AltStore",
            "CFBundleShortVersionString": "2.3.12"
        ]
        let infoData = try PropertyListSerialization.data(fromPropertyList: infoPlist, format: .xml, options: 0)
        XCTAssertEqual(PairingFileClassifier.classify(data: infoData), .unknown)

        // Incomplete lockdown plist missing private key must not be accepted as valid pairing
        let incompleteLockdown: [String: Any] = [
            "HostCertificate": Data([1, 2, 3]),
            "RootCertificate": Data([4, 5, 6])
        ]
        let incompleteData = try PropertyListSerialization.data(fromPropertyList: incompleteLockdown, format: .xml, options: 0)
        XCTAssertEqual(PairingFileClassifier.classify(data: incompleteData), .unknown)

        XCTAssertEqual(PairingFileClassifier.classify(data: Data()), .unknown)
        XCTAssertEqual(PairingFileClassifier.classify(data: Data("not-a-plist-at-all".utf8)), .unknown)
    }

    // MARK: - Developer Disk Image Matrix & On-Disk Cache Validator

    func testDDIManifestURLsAreValidHTTPSAndUniqueAcrossVersions() {
        let versions: [(Int, Int, String)] = [
            (14, 0, "Legacy-14.0"),
            (14, 9, "Legacy-14.8"),
            (15, 2, "Legacy-15.2"),
            (15, 9, "Legacy-15.8"),
            (16, 7, "Legacy-16.7"),
            (16, 8, "Legacy-16.7"),
            (17, 0, "Personalized"),
            (18, 5, "Personalized"),
            (26, 3, "Personalized"),
            (26, 4, "Cryptex"),
            (27, 0, "Cryptex")
        ]

        for (major, minor, expectedSubdir) in versions {
            let manifest = DDIManifestPlanner.manifest(forOSMajor: major, minor: minor)
            XCTAssertEqual(manifest.cacheSubdirectory, expectedSubdir)
            XCTAssertFalse(manifest.files.isEmpty)

            let uniqueNames = Set(manifest.files.map(\.fileName))
            XCTAssertEqual(uniqueNames.count, manifest.files.count)

            for file in manifest.files {
                guard let url = URL(string: file.urlString) else {
                    XCTFail("Invalid DDI URL: \(file.urlString)")
                    continue
                }
                XCTAssertEqual(url.scheme, "https")
                XCTAssertEqual(url.host, "github.com")
                XCTAssertEqual(url.lastPathComponent, file.fileName)
            }
        }
    }

    func testDDICacheValidatorRejectsMissingZeroByteAndPartialFiles() throws {
        let fm = FileManager.default
        let tempRoot = fm.temporaryDirectory.appendingPathComponent("altstore-ddi-test-\(UUID().uuidString)", isDirectory: true)
        defer { try? fm.removeItem(at: tempRoot) }

        let manifest = DDIManifestPlanner.manifest(forOSMajor: 26, minor: 4)
        let ddiDir = tempRoot.appendingPathComponent(manifest.cacheSubdirectory, isDirectory: true)

        // 1. Directory missing
        XCTAssertFalse(DDICacheValidator.areFilesCached(for: manifest, in: ddiDir, fileManager: fm))

        try fm.createDirectory(at: ddiDir, withIntermediateDirectories: true)

        // 2. Partial files (missing root_hash & cryptex_info)
        for file in manifest.files.prefix(3) {
            try Data([0xDE, 0xAD, 0xBE, 0xEF]).write(to: ddiDir.appendingPathComponent(file.fileName))
        }
        XCTAssertFalse(DDICacheValidator.areFilesCached(for: manifest, in: ddiDir, fileManager: fm))

        // 3. Remaining files written, but one is 0 bytes (truncated download)
        try Data([0x01, 0x02]).write(to: ddiDir.appendingPathComponent("Image.dmg.cryptex_info"))
        try Data().write(to: ddiDir.appendingPathComponent("Image.dmg.root_hash"))
        XCTAssertFalse(DDICacheValidator.areFilesCached(for: manifest, in: ddiDir, fileManager: fm))

        // 4. All files non-empty -> valid cache hit
        try Data([0x99]).write(to: ddiDir.appendingPathComponent("Image.dmg.root_hash"))
        XCTAssertTrue(DDICacheValidator.areFilesCached(for: manifest, in: ddiDir, fileManager: fm))
    }

    // MARK: - Endpoint Discovery Priority & Port Scan Guarantees

    func testEndpointOrderingRespectsLoopbackPreferenceAndTrimsWhitespace() {
        let candidates = [
            JITEndpointCandidate(host: "   ", source: .manual),
            JITEndpointCandidate(host: "192.168.1.55", source: .wifi),
            JITEndpointCandidate(host: "127.0.0.1", source: .loopback),
            JITEndpointCandidate(host: "10.7.0.2", source: .vpnUtun),
            JITEndpointCandidate(host: "10.7.0.1", source: .vpnUtun),
            JITEndpointCandidate(host: " 10.7.0.1 ", source: .manual)
        ]

        let orderedForIOS26 = EndpointDiscoveryPlanner.orderCandidates(candidates, preferLoopbackFirst: false)
        XCTAssertEqual(orderedForIOS26.map(\.host), ["10.7.0.1", "10.7.0.2", "127.0.0.1", "192.168.1.55"])
        XCTAssertEqual(orderedForIOS26.first?.source, .manual)

        let noManual = candidates.filter { $0.source != .manual }
        let orderedForIOS16 = EndpointDiscoveryPlanner.orderCandidates(noManual, preferLoopbackFirst: true)
        XCTAssertEqual(orderedForIOS16.first?.host, "127.0.0.1")
        XCTAssertEqual(orderedForIOS16[1].host, "10.7.0.1")
        XCTAssertEqual(orderedForIOS16.last?.host, "192.168.1.55")
    }

    func testRemotePairingPortSweepCoversFullEphemeralRangeWithoutLockdownPort() {
        let ports = EndpointDiscoveryPlanner.remotePairingScanPorts(preferredPort: 62078) // 62078 must be skipped
        XCTAssertEqual(ports.count, Int(EndpointDiscoveryPlanner.remotePairingPortRange.upperBound) - Int(EndpointDiscoveryPlanner.remotePairingPortRange.lowerBound))
        XCTAssertFalse(ports.contains(62078))
        XCTAssertEqual(ports.first, 49152)
        XCTAssertEqual(ports.last, 65535)

        let withPreferred = EndpointDiscoveryPlanner.remotePairingScanPorts(preferredPort: 58123)
        XCTAssertEqual(withPreferred.first, 58123)
        XCTAssertEqual(withPreferred.filter { $0 == 58123 }.count, 1)
    }

    // MARK: - GDB RSP Framing, Edge Cases, & TXM JIT26 Simulation

    func testRSPChecksumVerificationAcceptsValidAndRejectsCorruptedPackets() {
        for payload in ["QStartNoAckMode", "vAttach;1f4", "D", "c", "M100000000,1:69", ""] {
            let packet = DebugserverRSP.checksummedPacket(payload)
            XCTAssertEqual(DebugserverRSP.verifyChecksummedPacket(packet), payload)
        }

        XCTAssertNil(DebugserverRSP.verifyChecksummedPacket(Data("$D#45".utf8))) // bad checksum
        XCTAssertNil(DebugserverRSP.verifyChecksummedPacket(Data("D#44".utf8)))  // missing $
        XCTAssertNil(DebugserverRSP.verifyChecksummedPacket(Data("$D#4".utf8)))  // short checksum
        XCTAssertNil(DebugserverRSP.verifyChecksummedPacket(Data("$D#zz".utf8))) // non-hex checksum
    }

    func testRSPFormatsAndStopParsingEdgeCases() {
        XCTAssertEqual(DebugserverRSP.formatCommand("QSetWorkingDir", arguments: ["/var/mobile"]), "QSetWorkingDir:/var/mobile")
        XCTAssertEqual(DebugserverRSP.formatCommand("QStartNoAckMode"), "QStartNoAckMode")
        XCTAssertEqual(DebugserverRSP.formatVAttach(pid: -1, padded: false), "vAttach;ffffffff")
        XCTAssertEqual(DebugserverRSP.formatVAttachOrWait(processName: "com.test.App"),
                       "vAttachOrWait;636F6D2E746573742E417070")

        XCTAssertEqual(DebugserverRSP.parseResponse(""), .ok)
        XCTAssertEqual(DebugserverRSP.parseResponse("OK"), .ok)
        XCTAssertEqual(DebugserverRSP.parseResponse("O48656c6c6f"), .output("48656c6c6f"))
        XCTAssertEqual(DebugserverRSP.parseResponse("W00"), .warning("00"))
        XCTAssertEqual(DebugserverRSP.parseResponse("E96;not running"), .error(code: 96, raw: "E96;not running"))
        XCTAssertTrue(DebugserverRSP.isNotRunningResponse(DebugserverRSP.parseResponse("E96;not running")))
        XCTAssertTrue(DebugserverRSP.isNotRunningResponse(DebugserverRSP.parseResponse("T00thread:1234;00:0;")))
        XCTAssertFalse(DebugserverRSP.isNotRunningResponse(DebugserverRSP.parseResponse("T05thread:1234;00:0100000000000000;")))
    }

    func testTXMInterpreterSimulatesFullIOS26UniversalAndLegacySessions() {
        // ARM64 instructions in little-endian 4-byte hex as returned by debugserver `m<pc>,4`
        let brkF00DHex = "a0013ed4" // 0xD43E01A0 -> brk #0xf00d
        let brk0069Hex = "200d20d4" // 0xD4200D20 -> brk #0x69
        let brk0068Hex = "000d20d4" // 0xD4200D00 -> brk #0x68
        let nopHex     = "1f2003d5" // 0xD503201F -> nop

        let pcStep1: UInt64 = 0x0000_0001_0400_1000
        let pcStep2: UInt64 = 0x0000_0001_0400_1040
        let pcStep3: UInt64 = 0x0000_0001_0400_1080
        let pcStep4: UInt64 = 0x0000_0001_0400_10C0
        let pcStep5: UInt64 = 0x0000_0001_0400_2000

        let memoryMap: [UInt64: String] = [
            pcStep1: nopHex,
            pcStep2: brkF00DHex,
            pcStep3: brkF00DHex,
            pcStep4: brkF00DHex,
            pcStep5: brk0069Hex
        ]
        _ = brk0068Hex

        // Step 1: non-BRK signal (SIGUSR1 = 30 = 0x1e) -> pass signal cleanly
        let stop1 = "T1ethread:1a2b;20:\(DebugserverRSP.uint64ToLittleEndianHex(pcStep1));"
        let act1 = TXMJITInterpreter.evaluateStop(stop1, readInstructionHex: { memoryMap[$0] }, allocateRX: { _ in nil })
        XCTAssertEqual(act1, .passSignal(command: "vCont;S1e:1a2b"))

        // Step 2: Universal TXM CMD_PREPARE_REGION (x16=1, x0=0 -> auto-alloc, x1=40_000 bytes -> ceil(40000/16384)=3 pages)
        let stop2 = "T05thread:1a2b;20:\(DebugserverRSP.uint64ToLittleEndianHex(pcStep2));"
            + "10:\(DebugserverRSP.uint64ToLittleEndianHex(1));"
            + "00:\(DebugserverRSP.uint64ToLittleEndianHex(0));"
            + "01:\(DebugserverRSP.uint64ToLittleEndianHex(40_000));"
        var allocatedRequestSize: UInt64 = 0
        let act2 = TXMJITInterpreter.evaluateStop(
            stop2,
            readInstructionHex: { memoryMap[$0] },
            allocateRX: { size in
                allocatedRequestSize = size
                return 0x0000_0001_1000_0000
            }
        )
        XCTAssertEqual(allocatedRequestSize, 40_000)
        guard case .prepareRegionAndContinue(let adv2, let updX0, let pkts2) = act2 else {
            return XCTFail("Expected prepareRegionAndContinue, got \(act2)")
        }
        XCTAssertEqual(adv2, "P20=\(DebugserverRSP.uint64ToLittleEndianHex(pcStep2 + 4));thread:1a2b;")
        XCTAssertEqual(updX0, "P0=\(DebugserverRSP.uint64ToLittleEndianHex(0x0000_0001_1000_0000));thread:1a2b;")
        XCTAssertEqual(pkts2.count, 3)
        XCTAssertEqual(DebugserverRSP.verifyChecksummedPacket(pkts2[0]), "M110000000,1:69")
        XCTAssertEqual(DebugserverRSP.verifyChecksummedPacket(pkts2[1]), "M110004000,1:69")
        XCTAssertEqual(DebugserverRSP.verifyChecksummedPacket(pkts2[2]), "M110008000,1:69")

        // Step 3: Universal TXM > 128 pages (2_100_000 bytes = 128*16384 + 2816 -> 129 packets) with pre-allocated x0
        let stop3 = "T05thread:1a2b;20:\(DebugserverRSP.uint64ToLittleEndianHex(pcStep3));"
            + "10:\(DebugserverRSP.uint64ToLittleEndianHex(1));"
            + "00:\(DebugserverRSP.uint64ToLittleEndianHex(0x0000_0001_2000_0000));"
            + "01:\(DebugserverRSP.uint64ToLittleEndianHex(2_100_000));"
        let act3 = TXMJITInterpreter.evaluateStop(stop3, readInstructionHex: { memoryMap[$0] }, allocateRX: { _ in
            XCTFail("allocateRX must not be called when x0 is already non-zero")
            return nil
        })
        guard case .prepareRegionAndContinue(_, _, let pkts3) = act3 else {
            return XCTFail("Expected prepareRegionAndContinue for 129-page region")
        }
        XCTAssertEqual(pkts3.count, 129)
        for pkt in pkts3 {
            XCTAssertNotNil(DebugserverRSP.verifyChecksummedPacket(pkt), "Every packet in multi-batch must have valid RSP checksum")
        }
        XCTAssertEqual(DebugserverRSP.verifyChecksummedPacket(pkts3[128]), "M120200000,1:69")

        // Step 4: Universal TXM CMD_DETACH (x16=0)
        let stop4 = "T05thread:1a2b;20:\(DebugserverRSP.uint64ToLittleEndianHex(pcStep4));"
            + "10:\(DebugserverRSP.uint64ToLittleEndianHex(0));"
        let act4 = TXMJITInterpreter.evaluateStop(stop4, readInstructionHex: { memoryMap[$0] }, allocateRX: { _ in nil })
        XCTAssertEqual(act4, .detach(advancePCCommand: "P20=\(DebugserverRSP.uint64ToLittleEndianHex(pcStep4 + 4));thread:1a2b;"))

        // Step 5: Legacy TXM brk #0x69 -> single region + detach
        let stop5 = "T05thread:2c3d;20:\(DebugserverRSP.uint64ToLittleEndianHex(pcStep5));"
            + "00:\(DebugserverRSP.uint64ToLittleEndianHex(0x0000_0001_5000_0000));"
            + "01:\(DebugserverRSP.uint64ToLittleEndianHex(16_384));"
        let act5 = TXMJITInterpreter.evaluateStop(stop5, readInstructionHex: { memoryMap[$0] }, allocateRX: { _ in nil })
        guard case .prepareLegacyAndDetach(let adv5, let pkts5) = act5 else {
            return XCTFail("Expected prepareLegacyAndDetach")
        }
        XCTAssertEqual(adv5, "P20=\(DebugserverRSP.uint64ToLittleEndianHex(pcStep5 + 4));thread:2c3d;")
        XCTAssertEqual(pkts5.count, 1)
        XCTAssertEqual(DebugserverRSP.verifyChecksummedPacket(pkts5[0]), "M150000000,1:69")
    }

    func testLockdownIdentityMaterialExtractionAndRSPStreamingDecode() throws {
        let certPEM = "-----BEGIN CERTIFICATE-----\nMIIBTESTCERT\n-----END CERTIFICATE-----\n"
        let keyPEM = "-----BEGIN RSA PRIVATE KEY-----\nMIIBTESTKEY\n-----END RSA PRIVATE KEY-----\n"
        let rootCertPEM = "-----BEGIN CERTIFICATE-----\nROOT\n-----END CERTIFICATE-----\n"
        let rootKeyPEM = "-----BEGIN RSA PRIVATE KEY-----\nROOTKEY\n-----END RSA PRIVATE KEY-----\n"
        let plistDict: [String: Any] = [
            "HostCertificate": Data(certPEM.utf8),
            "RootCertificate": Data(rootCertPEM.utf8),
            "RootPrivateKey": rootKeyPEM,
            "HostPrivateKey": keyPEM, // verify String PEM also accepted
            "SystemBUID": "TEST-BUID",
        ]
        let binaryPlist = try PropertyListSerialization.data(fromPropertyList: plistDict, format: .binary, options: 0)
        let extracted = PairingFileClassifier.extractLockdownIdentityMaterial(from: binaryPlist)
        XCTAssertEqual(extracted?.hostCertificatePEM, Data(certPEM.utf8))
        XCTAssertEqual(extracted?.hostPrivateKeyPEM, Data(keyPEM.utf8))
        XCTAssertEqual(extracted?.rootCertificatePEM, Data(rootCertPEM.utf8))
        XCTAssertEqual(extracted?.rootPrivateKeyPEM, Data(rootKeyPEM.utf8))

        // Partial pairing plist without RootPrivateKey still yields HostCertificate + HostPrivateKey
        let partialDict: [String: Any] = [
            "HostCertificate": Data(certPEM.utf8),
            "HostPrivateKey": Data(keyPEM.utf8),
            "RootCertificate": Data(rootCertPEM.utf8),
        ]
        let partialPlist = try PropertyListSerialization.data(fromPropertyList: partialDict, format: .xml, options: 0)
        let partialExtracted = PairingFileClassifier.extractLockdownIdentityMaterial(from: partialPlist)
        XCTAssertEqual(partialExtracted?.hostCertificatePEM, Data(certPEM.utf8))
        XCTAssertEqual(partialExtracted?.rootCertificatePEM, Data(rootCertPEM.utf8))
        XCTAssertNil(partialExtracted?.rootPrivateKeyPEM)

        let rpOnly = try PropertyListSerialization.data(fromPropertyList: ["identifier": "abc", "private_key": Data([1, 2])], format: .xml, options: 0)
        XCTAssertNil(PairingFileClassifier.extractLockdownIdentityMaterial(from: rpOnly))

        // Fragmented RSP stream: '+' ACK, '-' NACK, partial packet, escaped '$' (0x7d 0x04), and pipelined packet
        var rx = Data("+-$".utf8)
        XCTAssertEqual(DebugserverRSP.extractNextPacket(from: &rx), .retransmitRequested)
        XCTAssertNil(DebugserverRSP.extractNextPacket(from: &rx)) // waiting for '#xx'

        rx.append(Data("OK#9a$T05thread:1234;#".utf8))
        XCTAssertEqual(DebugserverRSP.extractNextPacket(from: &rx), .packet("OK"))
        // Missing 2 checksum hex bytes on second packet
        XCTAssertNil(DebugserverRSP.extractNextPacket(from: &rx))

        let t05Payload = "T05thread:1234;"
        let t05Sum = t05Payload.utf8.reduce(UInt8(0)) { $0 &+ $1 }
        let t05RawHex = String(t05Sum, radix: 16)
        let t05Csum = t05RawHex.count == 1 ? "0" + t05RawHex : t05RawHex
        rx.append(Data(t05Csum.utf8))
        XCTAssertEqual(DebugserverRSP.extractNextPacket(from: &rx), .packet(t05Payload))
        XCTAssertTrue(rx.isEmpty)

        // Escaped 0x7d 0x04 -> '$' (0x24) checksummed over escaped bytes
        let escapedBytes: [UInt8] = Array("O".utf8) + [0x7D, 0x04] + Array("!".utf8)
        let escSum = escapedBytes.reduce(UInt8(0)) { $0 &+ $1 }
        let escRawHex = String(escSum, radix: 16)
        let escCsum = escRawHex.count == 1 ? "0" + escRawHex : escRawHex
        var escBuf = Data([0x24] + escapedBytes + Array("#\(escCsum)".utf8))
        XCTAssertEqual(DebugserverRSP.extractNextPacket(from: &escBuf), .packet("O$!"))

        // Bad checksum returns checksumMismatch and consumes packet
        var badBuf = Data("$OK#ff$OK#9a".utf8)
        XCTAssertEqual(DebugserverRSP.extractNextPacket(from: &badBuf), .checksumMismatch("OK"))
        XCTAssertEqual(DebugserverRSP.extractNextPacket(from: &badBuf), .packet("OK"))
    }

    // MARK: - Lockdown Endpoint Normalization, Ordering & QueryType Frame Codec

    func testHostNormalizationAndLockdownOrderDemotesLoopback() {
        XCTAssertEqual(EndpointDiscoveryPlanner.normalizeHost("10.7.0.1/32"), "10.7.0.1")
        XCTAssertEqual(EndpointDiscoveryPlanner.normalizeHost(" 192.168.1.40 / 24 "), "192.168.1.40")
        XCTAssertEqual(EndpointDiscoveryPlanner.normalizeHost("fe80::1/128"), "fe80::1")
        XCTAssertNil(EndpointDiscoveryPlanner.normalizeHost("   "))
        XCTAssertNil(EndpointDiscoveryPlanner.normalizeHost("10.7.0.1/notacidr"))

        let candidates = [
            JITEndpointCandidate(host: "127.0.0.1", source: .loopback),
            JITEndpointCandidate(host: "192.168.1.15", source: .wifi),
            JITEndpointCandidate(host: "10.7.0.1/32", source: .vpnUtun),
            JITEndpointCandidate(host: "10.7.0.99", source: .manual),
        ]

        let ordered = EndpointDiscoveryPlanner.lockdownOrder(candidates)
        XCTAssertEqual(ordered.map(\.host), ["10.7.0.99", "10.7.0.1", "192.168.1.15", "127.0.0.1"])
        XCTAssertEqual(ordered.last?.source, .loopback)
    }

    func testLockdownProbeCodecEncodesQueryTypeAndDecodesPlistFrames() throws {
        let req = LockdownProbeCodec.queryTypeRequestPacket()
        XCTAssertGreaterThan(req.count, 4)
        let reqLength = req.prefix(4).withUnsafeBytes { raw in
            UInt32(bigEndian: raw.loadUnaligned(as: UInt32.self))
        }
        XCTAssertEqual(Int(reqLength), req.count - 4)
        let reqPlist = try PropertyListSerialization.propertyList(from: Data(req.dropFirst(4)), format: nil) as? [String: Any]
        XCTAssertEqual(reqPlist?["Request"] as? String, "QueryType")

        let replyDict: [String: Any] = ["Request": "QueryType", "Type": "com.apple.mobile.lockdown"]
        for format in [PropertyListSerialization.PropertyListFormat.xml, .binary] {
            let body = try PropertyListSerialization.data(fromPropertyList: replyDict, format: format, options: 0)
            var frame = Data()
            var beLen = UInt32(body.count).bigEndian
            withUnsafeBytes(of: &beLen) { frame.append(contentsOf: $0) }
            frame.append(body)

            let parsed = LockdownProbeCodec.parseResponsePacket(frame)
            XCTAssertEqual(parsed, .validLockdown(type: "com.apple.mobile.lockdown"))
        }

        // Truncated or oversized headers handled cleanly
        XCTAssertEqual(LockdownProbeCodec.parseResponsePacket(Data([0x00, 0x01])), .incomplete(expectedLength: nil))
        XCTAssertEqual(LockdownProbeCodec.parseResponsePacket(Data([0x00, 0x00, 0x00, 0x64, 0x3C])), .incomplete(expectedLength: 104))
        guard case .unexpectedPayload = LockdownProbeCodec.parseResponsePacket(Data([0x01, 0x00, 0x00, 0x00, 0x3C])) else {
            return XCTFail("Oversized header should return unexpectedPayload")
        }
    }
}
