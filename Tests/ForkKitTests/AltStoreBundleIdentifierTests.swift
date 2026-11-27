//
//  AltStoreBundleIdentifierTests.swift
//  AltStoreForkKitTests
//

import XCTest
@testable import AltStoreForkKit

final class AltStoreBundleIdentifierTests: XCTestCase {
    func testCanonicalIdentifiersAreRecognised() {
        XCTAssertTrue(AltStoreBundleIdentifier.isAltStore("io.altstore.AltStore"))
        XCTAssertTrue(AltStoreBundleIdentifier.isAltStore("com.rileytestut.AltStore"))
    }

    func testAppExtensionsAreTreatedAsAltStore() {
        // Self-install detection must also fire for an extension update, because
        // the extension bundle is inside the bundle that gets replaced.
        XCTAssertTrue(AltStoreBundleIdentifier.isAltStore("io.altstore.AltStore.AltWidget"))
        XCTAssertTrue(AltStoreBundleIdentifier.isAltStore("com.rileytestut.AltStore.AltXPC"))
    }

    func testTeamPrefixedIdentifiersAreRecognised() {
        // Free-account re-sign prefix used by AltStore itself when it refreshes.
        XCTAssertTrue(AltStoreBundleIdentifier.isAltStore("com.6XVY5G3U44.io.altstore.AltStore"))
        XCTAssertTrue(AltStoreBundleIdentifier.isAltStore("com.6XVY5G3U44.com.rileytestut.AltStore"))
        XCTAssertTrue(AltStoreBundleIdentifier.isAltStore("com.6XVY5G3U44.com.rileytestut.AltStore.AltWidget"))
    }

    func testLookAlikeIdentifiersAreRejected() {
        XCTAssertFalse(AltStoreBundleIdentifier.isAltStore("com.example.io.altstore.AltStore"))
        XCTAssertFalse(AltStoreBundleIdentifier.isAltStore("io.altstore.AltStoreClone"))
        XCTAssertFalse(AltStoreBundleIdentifier.isAltStore("com.rileytestut.AltStoreBackup"))
        // lowercase/too-short prefixes are not team identifiers
        XCTAssertFalse(AltStoreBundleIdentifier.isAltStore("com.6xvy5g3u44.io.altstore.AltStore"))
        XCTAssertFalse(AltStoreBundleIdentifier.isAltStore("com.ABC.io.altstore.AltStore"))
    }

    func testUnrelatedAppsAreRejected() {
        XCTAssertFalse(AltStoreBundleIdentifier.isAltStore("com.apple.mobilesafari"))
        XCTAssertFalse(AltStoreBundleIdentifier.isAltStore(""))
        XCTAssertFalse(AltStoreBundleIdentifier.isAltStore("6XVY5G3U44.com.rileytestut.AltStore"))
    }

    func testRunningBundleIdentifierDefaultsToCurrentProcess() {
        // In the test runner this is the test bundle, which must not be AltStore.
        XCTAssertFalse(AltStoreBundleIdentifier.isRunningAltStore())
        XCTAssertFalse(AltStoreBundleIdentifier.isRunningAltStore(bundleIdentifier: nil))
        XCTAssertTrue(AltStoreBundleIdentifier.isRunningAltStore(bundleIdentifier: "io.altstore.AltStore"))
    }
}
