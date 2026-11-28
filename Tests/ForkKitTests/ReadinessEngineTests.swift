import XCTest
@testable import AltStoreForkKit

final class ReadinessEngineTests: XCTestCase {
    private let engine = ReadinessEngine()

    private func readyEnvironment() -> ReadinessEnvironment {
        ReadinessEnvironment(
            entitlements: [
                ReadinessEntitlements.platformApplication: "true",
                ReadinessEntitlements.mobileInstallSPI: "Install,Uninstall,InstallLocalProvisioned",
                ReadinessEntitlements.installCoordination: "true",
                ReadinessEntitlements.noSandbox: "true",
                ReadinessEntitlements.authKitClient: "true"
            ],
            osVersion: "16.7.2",
            isTrollStoreInstalled: true,
            isJailbroken: false,
            embeddedServerState: .listening,
            embeddedServerActiveConnections: 0,
            installSPIProbePassed: true,
            profilesDirectoryWritable: true,
            anisetteLastResult: .succeeded,
            deviceUDID: "00008110-0000000000000001",
            deviceUDIDMatchesHardware: true,
            appleIDEmail: "user@example.com",
            sessionExpirationDate: Date().addingTimeInterval(7 * 24 * 60 * 60),
            hasSigningIdentity: true,
            earliestAppExpirationDate: Date().addingTimeInterval(6 * 24 * 60 * 60),
            activeAppSlotsUsed: 1,
            activeAppSlotsLimit: 3,
            freeDiskBytes: 8 * 1024 * 1024 * 1024,
            isBackgroundRefreshEnabled: true
        )
    }

    func testFullyConfiguredEnvironmentIsReady() {
        let report = self.engine.evaluate(self.readyEnvironment())
        XCTAssertEqual(report.overall, .ready)
        XCTAssertTrue(report.items.allSatisfy { $0.status == .ready })
        XCTAssertTrue(report.headline.contains("ready"))
    }

    func testMissingPlatformEntitlementBlocks() {
        var environment = self.readyEnvironment()
        environment.entitlements[ReadinessEntitlements.platformApplication] = nil

        let report = self.engine.evaluate(environment)
        XCTAssertEqual(report.overall, .blocked)
        XCTAssertTrue(report.blockedItems.contains { $0.id == "entitlement.platform-application" })
    }

    func testIncompleteMobileInstallSPIBlocks() {
        var environment = self.readyEnvironment()
        environment.entitlements[ReadinessEntitlements.mobileInstallSPI] = "Install"

        let report = self.engine.evaluate(environment)
        let item = report.items.first { $0.id == "entitlement.mobileinstall-spi" }
        XCTAssertEqual(item?.status, .blocked)
        XCTAssertTrue(item?.detail.contains("InstallLocalProvisioned") ?? false)
    }

    func testMissingNoSandboxIsWarningNotBlocked() {
        var environment = self.readyEnvironment()
        environment.entitlements[ReadinessEntitlements.noSandbox] = nil

        let report = self.engine.evaluate(environment)
        XCTAssertEqual(report.overall, .warning)
        XCTAssertTrue(report.warningItems.contains { $0.id == "entitlement.no-sandbox" })
    }

    func testStoppedServerBlocks() {
        var environment = self.readyEnvironment()
        environment.embeddedServerState = .stopped

        let report = self.engine.evaluate(environment)
        XCTAssertEqual(report.overall, .blocked)
        let item = report.items.first { $0.id == "server.stopped" }
        XCTAssertEqual(item?.status, .blocked)
        XCTAssertFalse(item?.remediation.isEmpty ?? true)
    }

    func testFailedServerCarriesLastError() {
        var environment = self.readyEnvironment()
        environment.embeddedServerState = .failed
        environment.embeddedServerLastError = "Listener could not bind"

        let report = self.engine.evaluate(environment)
        let item = report.items.first { $0.id == "server.failed" }
        XCTAssertEqual(item?.detail, "Listener could not bind")
    }

    func testLowDiskBlocksAndTightDiskWarns() {
        var environment = self.readyEnvironment()
        environment.freeDiskBytes = 100 * 1024 * 1024
        XCTAssertEqual(self.engine.evaluate(environment).items.first { $0.id == "storage.free" }?.status, .blocked)

        environment.freeDiskBytes = 800 * 1024 * 1024
        XCTAssertEqual(self.engine.evaluate(environment).items.first { $0.id == "storage.free" }?.status, .warning)
    }

    func testMissingSigningIdentityBlocks() {
        var environment = self.readyEnvironment()
        environment.hasSigningIdentity = false

        let report = self.engine.evaluate(environment)
        XCTAssertEqual(report.items.first { $0.id == "signing.identity" }?.status, .blocked)
        XCTAssertEqual(report.overall, .blocked)
    }

    func testExpiredAppWarns() {
        var environment = self.readyEnvironment()
        environment.earliestAppExpirationDate = Date().addingTimeInterval(-60)

        let report = self.engine.evaluate(environment)
        XCTAssertEqual(report.items.first { $0.id == "signing.appExpiration" }?.status, .warning)
        XCTAssertEqual(report.overall, .warning)
    }

    func testExpiringSessionWarns() {
        var environment = self.readyEnvironment()
        environment.sessionExpirationDate = Date().addingTimeInterval(60 * 60)

        let report = self.engine.evaluate(environment)
        XCTAssertEqual(report.items.first { $0.id == "account.session" }?.status, .warning)
    }

    func testNotSignedInBlocksAccount() {
        var environment = self.readyEnvironment()
        environment.appleIDEmail = nil

        let report = self.engine.evaluate(environment)
        XCTAssertEqual(report.items.first { $0.id == "account.appleid" }?.status, .blocked)
    }

    func testAnisetteStates() {
        var environment = self.readyEnvironment()

        // AuthKit missing is no longer fatal: anisette-v3 is the documented
        // fallback, so this is a warning, not a blocker.
        environment.anisetteLastResult = .authKitUnavailable
        environment.anisetteLastError = "AuthKit could not be loaded."
        let authKitItem = self.engine.evaluate(environment).items.first { $0.id == "anisette.state" }
        XCTAssertEqual(authKitItem?.status, .warning)
        XCTAssertTrue(authKitItem?.detail.contains("anisette-v3") == true)

        environment.anisetteLastResult = .unknown
        XCTAssertEqual(self.engine.evaluate(environment).items.first { $0.id == "anisette.state" }?.status, .unknown)

        // Both providers failing blocks sign-in outright.
        environment.anisetteLastResult = .failed
        environment.anisetteLastError = "No anisette provider could produce a usable identity."
        let failedItem = self.engine.evaluate(environment).items.first { $0.id == "anisette.state" }
        XCTAssertEqual(failedItem?.status, .blocked)
        XCTAssertTrue(failedItem?.remediation.contains { $0.contains("Reset anisette") } == true)
    }

    func testAnisetteItemNamesTheProviderThatWorked() {
        var environment = self.readyEnvironment()
        environment.anisetteLastResult = .succeeded
        environment.anisetteProvider = "anisette-v3"

        let item = self.engine.evaluate(environment).items.first { $0.id == "anisette.state" }
        XCTAssertEqual(item?.status, .ready)
        XCTAssertTrue(item?.detail.contains("anisette-v3") == true)
        XCTAssertTrue(item?.detail.contains("AuthKit") == true)
    }

    func testProfilesDirectoryProbeErrorIsSurfaced() {
        var environment = self.readyEnvironment()
        environment.profilesDirectoryWritable = false
        environment.profilesDirectoryProbeError = "You don’t have permission to save the file (path: /var/MobileDevice/ProvisioningProfiles)."

        let item = self.engine.evaluate(environment).items.first { $0.id == "install.profiles-directory" }
        // Round 13: the directory is not required for an install, so the probe error is
        // surfaced as information (ready), never as a blocker.
        XCTAssertEqual(item?.status, .ready)
        // Round 14: the probe error no longer leaks into the sentence users read.
        XCTAssertFalse(item?.detail.contains("Probe") == true)
        XCTAssertTrue(item?.detail.contains("embedded.mobileprovision") == true)
    }

    /// Device log 2026-11-28: /var/MobileDevice/ProvisioningProfiles returned EPERM on an
    /// install path that does not need it. Reporting "needs attention" there sent the
    /// diagnosis in the wrong direction, so the item must be ready and must say why.
    func testProfilesDirectoryIsNotABlockerWhenFakesignIsAvailable() {
        var environment = self.readyEnvironment()
        environment.profilesDirectoryWritable = false
        environment.profilesDirectoryProbeError = "Error Domain=NSPOSIXErrorDomain Code=1 \"Operation not permitted\""
        environment.fakesignAvailable = true

        let item = self.engine.evaluate(environment).items.first { $0.id == "install.profiles-directory" }
        XCTAssertEqual(item?.status, .ready)
        XCTAssertTrue(item?.detail.contains("embedded.mobileprovision") == true)
        XCTAssertEqual(item?.remediation, [])
    }

    func testProfilesDirectoryExplainsRootOwnershipWithoutBlocking() {
        var environment = self.readyEnvironment()
        environment.profilesDirectoryWritable = false
        environment.fakesignAvailable = false

        let item = self.engine.evaluate(environment).items.first { $0.id == "install.profiles-directory" }
        XCTAssertEqual(item?.status, .ready)
        XCTAssertTrue(item?.detail.contains("/var/MobileDevice/ProvisioningProfiles") == true)
        let detail = item?.detail ?? ""
        XCTAssertTrue(detail.contains("Not needed") || detail.contains("not needed"))
    }

    func testServerCategorySortsFirst() {
        let report = self.engine.evaluate(self.readyEnvironment())
        XCTAssertEqual(report.categories.first, .server)
    }

    func testHeadlineMentionsBlockedItem() {
        var environment = self.readyEnvironment()
        environment.embeddedServerState = .stopped
        let headline = self.engine.evaluate(environment).headline
        XCTAssertTrue(headline.contains("Blocked"))
        XCTAssertTrue(headline.contains("Embedded AltServer"))
    }
}
