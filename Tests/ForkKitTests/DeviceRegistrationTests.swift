//
//  DeviceRegistrationTests.swift
//  AltStoreForkKitTests
//
//  Regression tests for the 2026-11-28 device log, which ended a *successful* Apple ID +
//  2FA sign-in with
//
//      failure(Error Domain=AltStore.AppleDeveloperError Code=3006
//              "This device is already registered with this team.")
//
//  Being registered is the state signing needs, so that answer must not abort the
//  pipeline — and a canonical UDID comparison must not miss a device that is listed.
//

import XCTest
@testable import AltStoreForkKit

final class DeviceRegistrationTests: XCTestCase {

    private let udid = "102E03E0D56583407853E9518F945642C72298D3"

    // MARK: Listing

    func testFindsListedDevice() {
        let outcome = DeviceRegistration.outcome(udid: udid, listedIdentifiers: ["AAA", udid])
        XCTAssertEqual(outcome, .found(identifier: udid))
    }

    func testFindsListedDeviceRegardlessOfCase() {
        let outcome = DeviceRegistration.outcome(udid: udid.lowercased(), listedIdentifiers: [udid])
        XCTAssertEqual(outcome, .found(identifier: udid))
    }

    func testFindsListedDeviceWithSeparators() {
        let separated = "102E03E0-D565-8340-7853-E9518F945642C72298D3"
        let outcome = DeviceRegistration.outcome(udid: separated, listedIdentifiers: [udid])
        XCTAssertEqual(outcome, .found(identifier: udid))
    }

    func testEmptyUDIDNeverMatches() {
        let outcome = DeviceRegistration.outcome(udid: "", listedIdentifiers: ["", "AAA"])
        XCTAssertEqual(outcome, .notRegistered)
    }

    // MARK: Registration answer

    func testAlreadyRegisteredIsNotAFailure() {
        let outcome = DeviceRegistration.outcome(udid: udid,
                                                listedIdentifiers: [],
                                                errorDomain: AltSignAppleAPIErrorCode.domain,
                                                errorCode: 3006,
                                                errorDescription: "This device is already registered with this team.")
        XCTAssertEqual(outcome, .alreadyRegistered)
    }

    func testAlreadyRegisteredIsAcceptedFromTheLegacyDomainToo() {
        let outcome = DeviceRegistration.outcome(udid: udid,
                                                listedIdentifiers: [],
                                                errorDomain: "com.rileytestut.ALTAppleAPI",
                                                errorCode: 3006)
        XCTAssertEqual(outcome, .alreadyRegistered)
    }

    func testOtherErrorsStillFail() {
        let outcome = DeviceRegistration.outcome(udid: udid,
                                                listedIdentifiers: [],
                                                errorDomain: AltSignAppleAPIErrorCode.domain,
                                                errorCode: 3005,
                                                errorDescription: "invalid device id")
        guard case .failed(let domain, let code, _) = outcome else {
            return XCTFail("3005 must not be treated as registered: \(outcome)")
        }
        XCTAssertEqual(domain, AltStoreDomain)
        XCTAssertEqual(code, 3005)
    }

    func testNoErrorMeansRegisterIt() {
        XCTAssertEqual(DeviceRegistration.outcome(udid: udid, listedIdentifiers: []), .notRegistered)
    }

    // MARK: Domain constant

    func testAltSignDomainIsTheOneInThePinnedSource() {
        // AltSign/Categories/NSError+ALTErrors.m:12 at d882f6b.
        XCTAssertEqual(AltSignAppleAPIErrorCode.domain, "AltStore.AppleDeveloperError")
        XCTAssertEqual(AltStoreDomain, AltSignAppleAPIErrorCode.domain)
    }

    private var AltStoreDomain: String { AltSignAppleAPIErrorCode.domain }
}
