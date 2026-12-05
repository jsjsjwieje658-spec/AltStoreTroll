//
//  DeviceDiagnosisTests.swift
//  ForkKitTests
//
//  Rules added after the second on-device round: sign-in worked, but every install and
//  refresh failed. The cause was that AltStore signed for upstream's Info.plist UDID
//  (another iPhone), so the provisioning profile never listed this device and installd
//  answered 0xE8008015. These tests pin the rules that make that failure legible.
//

import XCTest
@testable import AltStoreForkKit

final class DeviceDiagnosisTests: XCTestCase {

    private func resolve(domain: String, code: Int, description: String) -> DiagnosisResolution {
        let input = FailureInput(domain: domain,
                                 code: code,
                                 localizedDescription: description,
                                 stage: .installation,
                                 operation: "test")
        return DiagnosisRules.resolve(input)
    }

    // MARK: 0xE8008015

    func testMisNoValidProvisioningProfileMapsToDeviceNotInProfile() {
        let resolution = self.resolve(domain: DiagnosisRules.miInstallerErrorDomain,
                                      code: 3892346901,
                                      description: "A valid provisioning profile for this executable was not found.")

        XCTAssertEqual(resolution.ruleID, "install.deviceNotInProfile")
        XCTAssertEqual(resolution.rootCause.stage, .provisioningProfile)
        XCTAssertTrue(resolution.rootCause.title.contains("0xE8008015"))
    }

    func testSignedVariantOfTheMisCodeIsRecognised() {
        let resolution = self.resolve(domain: DiagnosisRules.miInstallerErrorDomain,
                                      code: -402620395,
                                      description: "The application does not have a valid signature.")

        XCTAssertEqual(resolution.ruleID, "install.deviceNotInProfile")
    }

    func testHexCodeInTextIsRecognisedWhenTheDomainIsDifferent() {
        let resolution = self.resolve(domain: DiagnosisRules.cocoaErrorDomain,
                                      code: 4099,
                                      description: "Install failed: 0xE8008015")

        XCTAssertEqual(resolution.ruleID, "install.deviceNotInProfile")
    }

    func testProfileTextWithoutDeviceWordingStaysWithTheProfileRule() {
        // Plain "profile missing" keeps its own rule: the fix is different (write the
        // profile) from "profile exists but lists another device".
        let resolution = self.resolve(domain: DiagnosisRules.miInstallerErrorDomain,
                                      code: 1,
                                      description: "ProfileNotFound: no valid provisioning profile.")

        XCTAssertEqual(resolution.ruleID, "install.profileMissing")
    }

    // MARK: UDID unavailable

    func testUnknownUDIDTextIsExplained() {
        let resolution = self.resolve(domain: "io.altstore.OperationError",
                                      code: 1006,
                                      description: "AltStore could not determine this device's UDID.")

        XCTAssertEqual(resolution.ruleID, "device.udidUnavailable")
        XCTAssertEqual(resolution.rootCause.severity, .critical)
        XCTAssertTrue(resolution.rootCause.remediation.contains { $0.contains("MobileGestalt") })
    }

    // MARK: Apple-side device errors

    func testInvalidDeviceID() {
        let resolution = self.resolve(domain: DiagnosisRules.altAppleAPIDomain,
                                      code: AltSignAppleAPIErrorCode.invalidDeviceID,
                                      description: "Invalid device identifier.")

        XCTAssertEqual(resolution.ruleID, "appleID.invalidDeviceID")
        XCTAssertTrue(resolution.rootCause.remediation.contains { $0.contains("mobilegestalt") })
    }

    func testDeviceAlreadyRegisteredIsInformational() {
        let resolution = self.resolve(domain: DiagnosisRules.altAppleAPIDomain,
                                      code: AltSignAppleAPIErrorCode.deviceAlreadyRegistered,
                                      description: "This device is already registered.")

        XCTAssertEqual(resolution.ruleID, "appleID.deviceAlreadyRegistered")
        XCTAssertEqual(resolution.rootCause.severity, .info)
    }
}
