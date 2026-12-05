//
//  TrollStoreEnvironmentTests.swift
//  ForkKitTests
//
//  The install path depends on these answers: "was this app installed by TrollStore?" and
//  "can we fake-sign here?". Getting them wrong either keeps the impossible Apple path
//  (needs root to create /var/MobileDevice/ProvisioningProfiles) or claims an install
//  method that does not exist.
//

import XCTest

@testable import AltStoreForkKit

final class TrollStoreEnvironmentTests: XCTestCase {

    // MARK: Marker detection (opa334/TrollStore: TS_MARKER "_TrollStore")

    func testMarkerNextToBundleMeansInstalledByTrollStore() {
        let bundleURL = URL(fileURLWithPath: "/var/containers/Bundle/Application/ABC-123/AltStore.app")

        let marked = TrollStoreEnvironment.isMarkedByTrollStore(bundleURL: bundleURL) { path in
            path == "/var/containers/Bundle/Application/ABC-123/_TrollStore"
        }

        XCTAssertTrue(marked)
    }

    func testTrollStoreLiteMarkerIsAccepted() {
        let bundleURL = URL(fileURLWithPath: "/var/containers/Bundle/Application/ABC-123/AltStore.app")

        let marked = TrollStoreEnvironment.isMarkedByTrollStore(bundleURL: bundleURL) { path in
            path.hasSuffix("_TrollStoreLite")
        }

        XCTAssertTrue(marked)
    }

    func testNoMarkerMeansNotInstalledByTrollStore() {
        let bundleURL = URL(fileURLWithPath: "/var/containers/Bundle/Application/ABC-123/AltStore.app")

        XCTAssertFalse(TrollStoreEnvironment.isMarkedByTrollStore(bundleURL: bundleURL) { _ in false })
    }

    /// The marker must be looked for in the container, not inside the app bundle: a stray
    /// file inside the bundle would come from the .ipa and must not enable fakesign mode.
    func testMarkerInsideTheBundleIsNotCounted() {
        let bundleURL = URL(fileURLWithPath: "/var/containers/Bundle/Application/ABC-123/AltStore.app")

        let marked = TrollStoreEnvironment.isMarkedByTrollStore(bundleURL: bundleURL) { path in
            path == "/var/containers/Bundle/Application/ABC-123/AltStore.app/_TrollStore"
        }

        XCTAssertFalse(marked)
    }

    // MARK: Capability decisions

    func testFakesignRequiresBothTrollStoreAndTool() {
        let full = TrollStoreEnvironment.make(isInstalledByTrollStore: true,
                                              trollStoreAppInstalled: true,
                                              fakesignToolAvailable: true)
        XCTAssertTrue(full.canInstallWithoutProvisioningProfile)
        XCTAssertFalse(full.requiresProvisioningProfileDirectory)

        let noTool = TrollStoreEnvironment.make(isInstalledByTrollStore: true,
                                                trollStoreAppInstalled: true,
                                                fakesignToolAvailable: false)
        XCTAssertFalse(noTool.canInstallWithoutProvisioningProfile)
        XCTAssertTrue(noTool.requiresProvisioningProfileDirectory)

        let noTrollStore = TrollStoreEnvironment.make(isInstalledByTrollStore: false,
                                                      trollStoreAppInstalled: false,
                                                      fakesignToolAvailable: true)
        XCTAssertFalse(noTrollStore.canInstallWithoutProvisioningProfile)
        XCTAssertTrue(noTrollStore.requiresProvisioningProfileDirectory)
    }

    func testSummaryNamesEveryProbe() {
        let environment = TrollStoreEnvironment.make(isInstalledByTrollStore: true,
                                                     trollStoreAppInstalled: false,
                                                     fakesignToolAvailable: true)
        XCTAssertTrue(environment.summary.contains("installed by TrollStore"))
        XCTAssertTrue(environment.summary.contains("TrollStore app absent"))
        XCTAssertTrue(environment.summary.contains("fakesign available"))
    }
}
