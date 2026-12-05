//
//  SigningAccountSnapshotTests.swift
//  AltStoreForkKitTests
//
//  Round 14 added `SigningAccountSnapshot` so Settings → Apple ID / Certificates can answer
//  "how many App IDs, how many certificates, when does this expire" without asking Apple on
//  every table reload. The numbers and the sentences are the product here, so they are pinned.
//

import XCTest
@testable import AltStoreForkKit

final class SigningAccountSnapshotTests: XCTestCase {

    private let now = Date(timeIntervalSince1970: 1_800_000_000)

    private func makeSnapshot(certificates: Int = 1,
                              appIDs: Int = 3,
                              devices: [SigningDeviceSummary]? = nil,
                              profiles: [SigningProfileSummary] = [],
                              free: Bool = true,
                              error: String? = nil) -> SigningAccountSnapshot {
        SigningAccountSnapshot(
            appleIDEmail: "someone@example.com",
            teamName: "Vu Phan",
            teamIdentifier: "5D6S67DU8Z",
            isFreeAccount: free,
            certificates: (0..<certificates).map { index in
                SigningCertificateSummary(name: "iPhone Developer: someone@example.com (ABCDEFGHIJ)",
                                          serialNumber: "SERIAL\(index)0000000000000000000000000000000",
                                          machineName: "AltStore - iPhone",
                                          isActive: index == 0)
            },
            devices: devices ?? [SigningDeviceSummary(name: "iPhone", identifier: "102E03E0D56583407853E9518F945642C72298D3", typeName: "iOS", isThisDevice: true)],
            appIDs: (0..<appIDs).map { SigningAppIDSummary(name: "App \($0)", bundleIdentifier: "com.example.app\($0)") },
            profiles: profiles,
            capturedAt: self.now,
            lastErrorDescription: error
        )
    }

    func testFreeLimitsMatchApple() {
        XCTAssertEqual(SigningAccountSnapshot.freeCertificateLimit, 2)
        XCTAssertEqual(SigningAccountSnapshot.freeAppIDLimit, 10)
    }

    func testCertificateCountDescriptionShowsTheLimit() {
        XCTAssertEqual(self.makeSnapshot(certificates: 2).certificateCountDescription, "2/2")
        XCTAssertEqual(self.makeSnapshot(appIDs: 7).appIDCountDescription, "7/10")
    }

    func testActiveCertificateIsTheOneMarkedActiveNotJustTheFirstOne() {
        var snapshot = self.makeSnapshot(certificates: 2)
        snapshot.certificates[0].isActive = false
        snapshot.certificates[1].isActive = true

        XCTAssertEqual(snapshot.activeCertificate?.serialNumber, snapshot.certificates[1].serialNumber)
    }

    func testExpirationDescriptionCountsDays() {
        let snapshot = self.makeSnapshot()
        let sixDays = self.now.addingTimeInterval(6 * 86_400)

        XCTAssertTrue(snapshot.expirationDescription(for: sixDays, now: self.now).hasPrefix("expires in 6 day"))
        XCTAssertTrue(snapshot.expirationDescription(for: self.now.addingTimeInterval(-2 * 86_400), now: self.now).hasPrefix("expired 2 day"))
    }

    func testEarliestExpirationPrefersTheSoonestProfile() {
        let snapshot = self.makeSnapshot(profiles: [
            SigningProfileSummary(bundleIdentifier: "com.kdt.livecontainer", name: "LiveContainer",
                                  expirationDate: self.now.addingTimeInterval(2 * 86_400)),
            SigningProfileSummary(bundleIdentifier: "com.ncs.gbox", name: "GBox",
                                  expirationDate: self.now.addingTimeInterval(5 * 86_400))
        ])

        let earliest = snapshot.earliestExpiration
        XCTAssertEqual(earliest?.what, "Profile for com.kdt.livecontainer")
    }

    func testBothCertificateSlotsUsedProducesARevokeWarning() {
        let warnings = self.makeSnapshot(certificates: 2).warnings(now: self.now)
        XCTAssertTrue(warnings.contains { $0.contains("certificate slots") })
    }

    func testPaidTeamDoesNotWarnAboutFreeLimits() {
        let warnings = self.makeSnapshot(certificates: 2, appIDs: 10, free: false).warnings(now: self.now)
        XCTAssertFalse(warnings.contains { $0.contains("certificate slots") })
        XCTAssertFalse(warnings.contains { $0.contains("free App IDs") })
    }

    func testThisDeviceMissingFromDeviceListIsCalledOut() {
        let otherDevice = SigningDeviceSummary(name: "Another iPhone",
                                               identifier: "00008120-001270DA119B401E",
                                               typeName: "iOS",
                                               isThisDevice: false)
        let warnings = self.makeSnapshot(devices: [otherDevice]).warnings(now: self.now)

        XCTAssertTrue(warnings.contains { $0.contains("0xE8008015") })
    }

    func testNoDevicesIsAWarningToo() {
        let warnings = self.makeSnapshot(devices: []).warnings(now: self.now)
        XCTAssertTrue(warnings.contains { $0.contains("No device is registered") })
    }

    func testLastFetchErrorIsShownAsBeingFromCache() {
        let warnings = self.makeSnapshot(error: "The request timed out.").warnings(now: self.now)
        XCTAssertTrue(warnings.contains { $0.contains("last saved numbers") })
    }

    func testSettingsRowDetailStaysOneLine() {
        let detail = self.makeSnapshot(certificates: 2).settingsRowDetail(now: self.now)

        XCTAssertTrue(detail.contains("Vu Phan"))
        XCTAssertTrue(detail.contains("certs 2/2"))
        XCTAssertFalse(detail.contains("\n"))
    }

    func testAccountRowsIncludeEveryNumberTheUserAskedFor() {
        let rows = self.makeSnapshot().accountRows(now: self.now)
        let titles = rows.map(\.title)

        for expected in ["Apple ID", "Team", "Account type", "Registered devices", "App IDs", "Certificates"] {
            XCTAssertTrue(titles.contains(expected), "missing row \(expected)")
        }
    }

    func testSnapshotRoundTripsThroughTheStore() {
        let suiteName = "SigningAccountSnapshotTests"
        let defaults = UserDefaults(suiteName: suiteName)!
        defaults.removePersistentDomain(forName: suiteName)

        let store = SigningAccountSnapshotStore(defaults: defaults)
        let snapshot = self.makeSnapshot(certificates: 2, appIDs: 4)
        store.save(snapshot)

        XCTAssertEqual(store.load(), snapshot)

        defaults.removePersistentDomain(forName: suiteName)
    }

    func testStoreUsesItsOwnDefaultsKey() {
        XCTAssertEqual(SigningAccountSnapshotStore.defaultsKey, "io.altstore.fork.signingAccountSnapshot.v1")
    }
}
