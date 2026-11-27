//
//  AnisetteV3ProtocolTests.swift
//  AltStoreForkKitTests
//
//  The anisette-v3 wire format is the fallback that makes Apple ID sign-in
//  possible when AuthKit's headers are rejected, so its parsing is pinned here:
//  every branch that can throw is exercised, and the values Apple sees
//  (identifier → X-Apple-I-MD-LU / X-Mme-Device-Id) are asserted literally.
//

import XCTest
@testable import AltStoreForkKit

final class AnisetteV3ProtocolTests: XCTestCase {

    // MARK: SHA-256

    func testSHA256KnownVectors() {
        XCTAssertEqual(AnisetteSHA256.hexDigest(Data("abc".utf8)),
                       "BA7816BF8F01CFEA414140DE5DAE2223B00361A396177A9CB410FF61F20015AD")
        XCTAssertEqual(AnisetteSHA256.hexDigest(Data()),
                       "E3B0C44298FC1C149AFBF4C8996FB92427AE41E4649B934CA495991B7852B855")
        // Exactly one block boundary after padding — the classic off-by-one.
        XCTAssertEqual(AnisetteSHA256.hexDigest(Data(repeating: 0x61, count: 55)),
                       "9F4390F8D30C2DD92EC9F095B65E2B9AE9B0A925A5258E241C9F1E910F734318")
        XCTAssertEqual(AnisetteSHA256.hexDigest(Data(repeating: 0x61, count: 56)),
                       "B35439A4AC6F0948B6D6F9E3C6AF0F5F590CE20F1BDE7090EF7970686EC6738A")
    }

    // MARK: Identifier

    func testIdentifierRequiresSixteenBytes() {
        XCTAssertNil(AnisetteV3Identifier(bytes: Data(repeating: 0, count: 15)))
        XCTAssertNil(AnisetteV3Identifier(bytes: Data(repeating: 0, count: 17)))
        XCTAssertNotNil(AnisetteV3Identifier(bytes: Data(repeating: 7, count: 16)))
    }

    func testIdentifierRoundTripsThroughBase64() {
        let identifier = AnisetteV3Identifier.random()
        let restored = AnisetteV3Identifier(base64Encoded: identifier.base64Encoded)

        XCTAssertEqual(restored, identifier)
        XCTAssertNil(AnisetteV3Identifier(base64Encoded: "not base64"))
    }

    func testIdentifierDerivesStableLocalUserIDAndDeviceID() {
        let bytes = Data([
            0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77,
            0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff
        ])
        let identifier = AnisetteV3Identifier(bytes: bytes)!

        // localUserID must be SHA-256(bytes) in uppercase hex.
        XCTAssertEqual(identifier.localUserID, AnisetteSHA256.hexDigest(bytes))
        XCTAssertEqual(identifier.localUserID.count, 64)

        // deviceID must be a UUID built from the same 16 bytes.
        XCTAssertEqual(identifier.deviceID, "00112233-4455-6677-8899-AABBCCDDEEFF")
        XCTAssertEqual(identifier.deviceID.count, 36)
    }

    func testTwoRandomIdentifiersDiffer() {
        XCTAssertNotEqual(AnisetteV3Identifier.random(), AnisetteV3Identifier.random())
    }

    // MARK: Provisioning events

    func testParsesGiveIdentifier() throws {
        let event = try AnisetteV3ProvisioningEvent(jsonData: Data(#"{"result":"GiveIdentifier"}"#.utf8))
        XCTAssertEqual(event, .giveIdentifier)
    }

    func testParsesGiveStartProvisioningData() throws {
        let event = try AnisetteV3ProvisioningEvent(jsonData: Data(#"{"result":"GiveStartProvisioningData"}"#.utf8))
        XCTAssertEqual(event, .giveStartProvisioningData)
    }

    func testParsesGiveEndProvisioningDataWithCPIM() throws {
        let event = try AnisetteV3ProvisioningEvent(jsonData: Data(#"{"result":"GiveEndProvisioningData","cpim":"Zm9v"}"#.utf8))
        XCTAssertEqual(event, .giveEndProvisioningData(cpim: "Zm9v"))
    }

    func testGiveEndProvisioningDataWithoutCPIMThrows() {
        XCTAssertThrowsError(try AnisetteV3ProvisioningEvent(jsonData: Data(#"{"result":"GiveEndProvisioningData"}"#.utf8)))
        XCTAssertThrowsError(try AnisetteV3ProvisioningEvent(jsonData: Data(#"{"result":"GiveEndProvisioningData","cpim":"   "}"#.utf8)))
    }

    func testParsesProvisioningSuccessWithADIPB() throws {
        let event = try AnisetteV3ProvisioningEvent(jsonData: Data(#"{"result":"ProvisioningSuccess","adi_pb":"AAEC"}"#.utf8))
        XCTAssertEqual(event, .provisioningSuccess(adiPB: "AAEC"))
    }

    func testProvisioningSuccessWithoutADIPBThrows() {
        XCTAssertThrowsError(try AnisetteV3ProvisioningEvent(jsonData: Data(#"{"result":"ProvisioningSuccess"}"#.utf8)))
    }

    func testUnknownProvisioningResultBecomesProviderError() throws {
        let data = Data(#"{"result":"SomeError","message":"boom"}"#.utf8)

        XCTAssertThrowsError(try AnisetteV3ProvisioningEvent(jsonData: data)) { error in
            XCTAssertEqual(error as? AnisetteV3ProtocolError, .providerError("SomeError", "boom"))
        }
    }

    func testInvalidProvisioningMessageThrows() {
        XCTAssertThrowsError(try AnisetteV3ProvisioningEvent(jsonData: Data("not json".utf8)))
        XCTAssertThrowsError(try AnisetteV3ProvisioningEvent(jsonData: Data("{}".utf8)))
    }

    // MARK: Provisioning requests

    func testProvisioningRequestJSON() throws {
        func json(_ request: AnisetteV3ProvisioningRequest) throws -> [String: Any] {
            return try XCTUnwrap(try JSONSerialization.jsonObject(with: request.jsonData) as? [String: Any])
        }

        let identifier = try json(.identifier("AAAA"))
        XCTAssertEqual(identifier["identifier"] as? String, "AAAA")

        let start = try json(.startProvisioningData(spim: "spim-value"))
        XCTAssertEqual(start["spim"] as? String, "spim-value")

        let end = try json(.endProvisioningData(ptm: "ptm-value", tk: "tk-value"))
        XCTAssertEqual(end["ptm"] as? String, "ptm-value")
        XCTAssertEqual(end["tk"] as? String, "tk-value")
        XCTAssertEqual(end.count, 2)
    }

    // MARK: Header responses

    func testParsesHeaders() throws {
        let data = Data(#"{"result":"Success","X-Apple-I-MD-M":"machine","X-Apple-I-MD":"otp","X-Apple-I-MD-RINFO":"17106176"}"#.utf8)
        let headers = try AnisetteV3Headers(jsonData: data)

        XCTAssertEqual(headers.machineID, "machine")
        XCTAssertEqual(headers.oneTimePassword, "otp")
        XCTAssertEqual(headers.routingInfo, 17_106_176)
    }

    func test45061MapsToNotProvisioned() {
        let data = Data(#"{"result":"GetHeadersError","message":"-45061: invalid adi.pb"}"#.utf8)

        XCTAssertThrowsError(try AnisetteV3Headers(jsonData: data)) { error in
            XCTAssertEqual(error as? AnisetteV3ProtocolError, .notProvisioned)
        }
    }

    func testOtherProviderErrorKeepsMessage() {
        let data = Data(#"{"result":"GetHeadersError","message":"-12345: nope"}"#.utf8)

        XCTAssertThrowsError(try AnisetteV3Headers(jsonData: data)) { error in
            XCTAssertEqual(error as? AnisetteV3ProtocolError, .providerError("GetHeadersError", "-12345: nope"))
        }
    }

    func testMissingHeaderIsReportedByName() {
        let data = Data(#"{"X-Apple-I-MD-M":"machine","X-Apple-I-MD":"otp"}"#.utf8)

        XCTAssertThrowsError(try AnisetteV3Headers(jsonData: data)) { error in
            guard case .invalidHeaders(let detail)? = error as? AnisetteV3ProtocolError else {
                return XCTFail("unexpected error \(error)")
            }
            XCTAssertTrue(detail.contains("X-Apple-I-MD-RINFO"))
        }
    }

    func testNonNumericRoutingInfoIsInvalid() {
        let data = Data(#"{"X-Apple-I-MD-M":"machine","X-Apple-I-MD":"otp","X-Apple-I-MD-RINFO":"soon"}"#.utf8)

        XCTAssertThrowsError(try AnisetteV3Headers(jsonData: data)) { error in
            guard case .invalidHeaders(let detail)? = error as? AnisetteV3ProtocolError else {
                return XCTFail("unexpected error \(error)")
            }
            XCTAssertTrue(detail.contains("not numeric"))
        }
    }

    // MARK: Endpoints

    func testGetHeadersURL() throws {
        let endpoints = try XCTUnwrap(AnisetteV3Endpoints(providerURLString: "https://ani.example.com"))
        XCTAssertEqual(endpoints.headersURL.absoluteString, "https://ani.example.com/v3/get_headers")
    }

    func testWebSocketURLUpgradesScheme() throws {
        let secure = try XCTUnwrap(AnisetteV3Endpoints(providerURLString: "https://ani.example.com"))
        XCTAssertEqual(secure.provisioningSessionURL?.absoluteString, "wss://ani.example.com/v3/provisioning_session")

        let insecure = try XCTUnwrap(AnisetteV3Endpoints(providerURLString: "http://127.0.0.1:8080/"))
        XCTAssertEqual(insecure.provisioningSessionURL?.absoluteString, "ws://127.0.0.1:8080/v3/provisioning_session")
    }

    func testInvalidProviderURLsAreRejected() {
        XCTAssertNil(AnisetteV3Endpoints(providerURLString: ""))
        XCTAssertNil(AnisetteV3Endpoints(providerURLString: "ftp://ani.example.com"))
        XCTAssertNil(AnisetteV3Endpoints(providerURLString: "https://"))
    }

    func testParseProviderListDropsGarbage() {
        let urls = AnisetteV3Endpoints.parseProviderURLs("https://a.example.com, nonsense\nhttps://b.example.com; https://")
        XCTAssertEqual(urls.map(\.absoluteString), ["https://a.example.com", "https://b.example.com"])
    }

    func testDefaultProviderListIsUsable() {
        let endpoints = AnisetteV3Endpoints.defaultProviderURLStrings.compactMap { AnisetteV3Endpoints(providerURLString: $0) }
        XCTAssertEqual(endpoints.count, AnisetteV3Endpoints.defaultProviderURLStrings.count)
        XCTAssertTrue(endpoints.allSatisfy { $0.provisioningSessionURL != nil })
    }

    // MARK: Apple lookup

    func testParsesLookupPlist() throws {
        let plist: [String: Any] = [
            "urls": [
                "midStartProvisioning": "https://gsa.apple.com/start",
                "midFinishProvisioning": "https://gsa.apple.com/finish"
            ]
        ]
        let data = try PropertyListSerialization.data(fromPropertyList: plist, format: .xml, options: 0)

        let context = try AnisetteV3ProvisioningContext(lookupPlist: data)
        XCTAssertEqual(context.startURL.absoluteString, "https://gsa.apple.com/start")
        XCTAssertEqual(context.finishURL.absoluteString, "https://gsa.apple.com/finish")
    }

    func testLookupPlistWithoutURLsThrows() throws {
        let data = try PropertyListSerialization.data(fromPropertyList: ["status": 1], format: .xml, options: 0)

        XCTAssertThrowsError(try AnisetteV3ProvisioningContext(lookupPlist: data)) { error in
            XCTAssertEqual(error as? AnisetteV3ProtocolError, .invalidLookupResponse)
        }
        XCTAssertThrowsError(try AnisetteV3ProvisioningContext(lookupPlist: Data("junk".utf8)))
    }

    // MARK: Apple request headers

    func testAppleRequestHeaders() throws {
        let date = Date(timeIntervalSince1970: 1_700_000_000)
        let headers = AnisetteV3AppleRequestHeaders(localUserID: "LU",
                                                    deviceID: "DEVICE",
                                                    date: date,
                                                    localeIdentifier: "en_US",
                                                    timeZone: try XCTUnwrap(TimeZone(identifier: "Asia/Ho_Chi_Minh")))

        let http = headers.httpHeaders
        XCTAssertEqual(http["X-Apple-I-MD-LU"], "LU")
        XCTAssertEqual(http["X-Mme-Device-Id"], "DEVICE")
        XCTAssertEqual(http["X-Mme-Client-Info"], AnisetteV3Endpoints.clientInfo)
        XCTAssertEqual(http["User-Agent"], AnisetteV3Endpoints.userAgent)
        XCTAssertEqual(http["Content-Type"], "text/x-xml-plist")
        XCTAssertEqual(http["Accept"], "*/*")
        XCTAssertEqual(http["X-Apple-Locale"], "en_US")
        XCTAssertEqual(http["X-Apple-I-Client-Time"], "2023-11-14T22:13:20Z")
        XCTAssertEqual(headers.httpHeaders.count, 9)
    }

    func testAppleDateStringUsesUTC() {
        XCTAssertEqual(AnisetteV3AppleRequestHeaders.appleDateString(Date(timeIntervalSince1970: 0)),
                       "1970-01-01T00:00:00Z")
    }

    func testTimeZoneNameFallsBackToOffset() throws {
        let zone = try XCTUnwrap(TimeZone(secondsFromGMT: 7 * 3600))
        XCTAssertEqual(AnisetteV3AppleRequestHeaders.timeZoneName(zone, at: Date(timeIntervalSince1970: 0)),
                       zone.abbreviation() ?? "GMT+0700")
    }

    // MARK: Error messages

    func testErrorDescriptionsAreUserFacing() {
        XCTAssertEqual(AnisetteV3ProtocolError.notProvisioned.localizedDescription,
                       "This device is not provisioned with the anisette provider yet.")
        XCTAssertEqual(AnisetteV3ProtocolError.invalidIdentifier.localizedDescription,
                       "The anisette identifier must be 16 bytes.")
        XCTAssertTrue(AnisetteV3ProtocolError.providerError("GetHeadersError", "x").localizedDescription
            .contains("GetHeadersError: x"))
    }
}
