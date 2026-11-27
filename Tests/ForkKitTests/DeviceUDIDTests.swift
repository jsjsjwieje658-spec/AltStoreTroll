//
//  DeviceUDIDTests.swift
//  ForkKitTests
//
//  The fork shipped upstream's Info.plist value (another iPhone's UDID) as the device
//  it signs for, so every provisioning profile was issued for the wrong phone and
//  installd rejected every install with 0xE8008015. These tests pin the rules that
//  stop that value — and any other non-hardware identifier — from being used.
//

import XCTest
@testable import AltStoreForkKit

final class DeviceUDIDTests: XCTestCase {

    // MARK: Validation

    func testAcceptsModernUDID() {
        XCTAssertTrue(DeviceUDID.isValid("00008120-001270DA119B401E"))
        XCTAssertTrue(DeviceUDID.isValid("00008130-001A2C3D0EF8401E"))
    }

    func testAcceptsLegacyFortyCharacterUDID() {
        XCTAssertTrue(DeviceUDID.isValid(String(repeating: "A", count: 40)))
        XCTAssertTrue(DeviceUDID.isValid("9f8c1d2e3a4b5c6d7e8f9a0b1c2d3e4f5a6b7c8d".uppercased()))
    }

    func testRejectsMalformedValues() {
        XCTAssertFalse(DeviceUDID.isValid(""))
        XCTAssertFalse(DeviceUDID.isValid("00008120"))
        XCTAssertFalse(DeviceUDID.isValid("00008120-001270DA119B401"))          // 15 hex after dash
        XCTAssertFalse(DeviceUDID.isValid("00008120_001270DA119B401E"))         // wrong separator
        XCTAssertFalse(DeviceUDID.isValid("0000812G-001270DA119B401E"))         // non-hex
        XCTAssertFalse(DeviceUDID.isValid("A5E1B2C3-D4E5F60718293A4"))          // 15 hex after dash
        XCTAssertFalse(DeviceUDID.isValid("a5e1b2c3d4e5f60718293a4b5c6d7e8f9a0b1c2d"))  // lowercase, 40 → rejected after normalization only
    }

    func testNormalizeTrimsAndUppercases() {
        XCTAssertEqual(DeviceUDID.normalize("  00008120-001270DA119B401E\n"), "00008120-001270DA119B401E")
        XCTAssertEqual(DeviceUDID.normalize("9f8c1d2e3a4b5c6d7e8f9a0b1c2d3e4f5a6b7c8d"),
                       "9F8C1D2E3A4B5C6D7E8F9A0B1C2D3E4F5A6B7C8D")
        XCTAssertNil(DeviceUDID.normalize("not-a-udid"))
        XCTAssertNil(DeviceUDID.normalize(nil))
        XCTAssertNil(DeviceUDID.normalize("   "))
    }

    // MARK: Placeholder

    func testUpstreamPlaceholderIsRecognised() {
        // AltStore/Info.plist in rileytestut/AltStore.
        XCTAssertTrue(DeviceUDID.isPlaceholder("00008120-001270DA119B401E"))
        XCTAssertTrue(DeviceUDID.isPlaceholder(" 00008120-001270da119b401e "))
        XCTAssertFalse(DeviceUDID.isPlaceholder("00008130-001A2C3D0EF8401E"))
        XCTAssertFalse(DeviceUDID.isPlaceholder(nil))
    }

    func testPlaceholderIsNeverUsable() {
        XCTAssertFalse(DeviceUDID.isUsable("00008120-001270DA119B401E", source: .infoPlist))
        XCTAssertFalse(DeviceUDID.isUsable("00008120-001270DA119B401E", source: .mobileGestalt))
    }

    func testUsableRequiresValidValueAndKnownSource() {
        XCTAssertTrue(DeviceUDID.isUsable("00008130-001A2C3D0EF8401E", source: .mobileGestalt))
        XCTAssertTrue(DeviceUDID.isUsable("00008130-001A2C3D0EF8401E", source: .manualOverride))
        // A real UDID written into Info.plist is usable, just not verified.
        XCTAssertTrue(DeviceUDID.isUsable("00008130-001A2C3D0EF8401E", source: .infoPlist))
        XCTAssertFalse(DeviceUDID.isUsable("00008130-001A2C3D0EF8401E", source: nil))
        XCTAssertFalse(DeviceUDID.isUsable(nil, source: .mobileGestalt))
    }

    // MARK: Sources

    func testOnlyHardwareSourcesCountAsHardwareBacked() {
        XCTAssertTrue(DeviceUDIDSource.mobileGestalt.isHardwareBacked)
        XCTAssertTrue(DeviceUDIDSource.pairingRecord.isHardwareBacked)
        XCTAssertTrue(DeviceUDIDSource.manualOverride.isHardwareBacked)
        XCTAssertFalse(DeviceUDIDSource.infoPlist.isHardwareBacked)
    }

    func testInfoPlistIsNotTrustworthy() {
        XCTAssertFalse(DeviceUDIDSource.infoPlist.isTrustworthy)
        XCTAssertTrue(DeviceUDIDSource.mobileGestalt.isTrustworthy)
    }

    func testInfoPlistKeyMatchesUpstream() {
        // AltServer writes this key at install time on macOS; the fork must not keep
        // reading it as if it described this device.
        XCTAssertEqual(DeviceUDID.infoPlistKey, "ALTDeviceID")
    }
}
