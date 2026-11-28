//
//  AnisetteClientInfoTests.swift
//  AltStoreForkKitTests
//
//  Regression tests for the -80046 fix. Apple stopped issuing Xcode app tokens
//  (`GsService2/apptokens`) for anisette data produced by an Android ADI on
//  2026-10-21, so the fork has to (a) prefer macOS-ADI providers and (b) send the
//  identity that provider actually is. Both decisions are pure functions, pinned here
//  so a future "simplification" cannot silently restore the Android tuple.
//

import XCTest
@testable import AltStoreForkKit

final class AnisetteClientInfoTests: XCTestCase {

    // MARK: Parsing

    func testParsesMacOSIdentity() {
        let info = AnisetteClientInfo(raw: "<MacBookPro13,3> <Mac OS X;10.12.6;16G29> <com.apple.AuthKit/1 (com.apple.akd/1.0)>")
        XCTAssertEqual(info.model, "MacBookPro13,3")
        XCTAssertEqual(info.operatingSystem, "Mac OS X;10.12.6;16G29")
        XCTAssertEqual(info.platform, .macOS)
        XCTAssertTrue(info.isUsableForAppTokens)
    }

    func testDetectsAndroidADI() {
        let info = AnisetteClientInfo(raw: "<Pixel 7> <Android;14;UQ1A.240205.002> <com.apple.AuthKit/1 (com.apple.akd/1.0)>")
        XCTAssertEqual(info.platform, .android)
        // This is the tuple the fork used to send, and the one Apple now answers -80046 to.
        XCTAssertFalse(info.isUsableForAppTokens)
    }

    func testDetectsSamsungAndroidADI() {
        let info = AnisetteClientInfo(raw: "<SM-G991B> <Android;13;TP1A.220624.014> <com.apple.AuthKit/1 (com.apple.akd/1.0)>")
        XCTAssertEqual(info.platform, .android)
        XCTAssertFalse(info.isUsableForAppTokens)
    }

    func testDetectsIOSIdentity() {
        let info = AnisetteClientInfo(raw: "<iPhone10,5> <iOS;16.7.16;20H392> <com.apple.AuthKit/1 (com.apple.akd/1.0)>")
        XCTAssertEqual(info.platform, .iOS)
        // The device's own ADI is what AuthKit hands out; it cannot get an app token either.
        XCTAssertFalse(info.isUsableForAppTokens)
    }

    func testUnknownTupleIsNotUsable() {
        let info = AnisetteClientInfo(raw: "<SomeBox> <Fuchsia;1.0;X> <com.apple.AuthKit/1>")
        XCTAssertEqual(info.platform, .unknown)
        XCTAssertFalse(info.isUsableForAppTokens)
    }

    // MARK: Sanitising

    func testStripsTrailingNewlineAndCarriageReturns() {
        let info = AnisetteClientInfo(raw: "<MacBookPro13,3> <Mac OS X;10.12.6;16G29> <com.apple.AuthKit/1 (com.apple.akd/1.0)>\r\n")
        XCTAssertEqual(info.raw, "<MacBookPro13,3> <Mac OS X;10.12.6;16G29> <com.apple.AuthKit/1 (com.apple.akd/1.0)>")
        XCTAssertFalse(info.raw.contains("\n"))
        XCTAssertEqual(info.platform, .macOS)
    }

    func testEmptyInputDoesNotCrash() {
        let info = AnisetteClientInfo(raw: "")
        XCTAssertEqual(info.platform, .unknown)
        XCTAssertEqual(info.model, "")
        XCTAssertFalse(info.isUsableForAppTokens)
    }

    // MARK: Endpoint defaults

    func testDefaultProvidersAreAllMacOSADIHosts() {
        // Every default must be a macOS-ADI server: pointing the defaults back at an
        // Android-ADI host reintroduces -80046 for every user with a clean install.
        let macHosts = Set([
            "mac-ani.jkcoxson.com",
            "new.ani.sidestore.io",
            "ani3.stikstore.app",
            "ani.iloader.app",
            "ani.jkcoxson.com",
            "ani2.stikstore.app"
        ])

        for raw in AnisetteV3Endpoints.defaultProviderURLStrings {
            guard let endpoints = AnisetteV3Endpoints(providerURLString: raw) else {
                return XCTFail("default provider \(raw) is not a usable URL")
            }
            XCTAssertEqual(endpoints.providerURL.scheme, "https")
            XCTAssertTrue(macHosts.contains(endpoints.providerURL.host ?? ""),
                          "default provider \(raw) is not a known macOS-ADI host")
        }
    }

    func testDefaultClientInfoIsMacOS() {
        let info = AnisetteClientInfo(raw: AnisetteV3Endpoints.clientInfo)
        XCTAssertEqual(info.platform, .macOS)
        XCTAssertTrue(info.isUsableForAppTokens)
    }

    func testEndpointsExposeClientInfoAndHeadersPaths() {
        let endpoints = AnisetteV3Endpoints(providerURLString: "https://mac-ani.jkcoxson.com")!
        XCTAssertEqual(endpoints.clientInfoURL.absoluteString, "https://mac-ani.jkcoxson.com/v3/client_info")
        XCTAssertEqual(endpoints.headersURL.absoluteString, "https://mac-ani.jkcoxson.com/v3/get_headers")
    }
}
