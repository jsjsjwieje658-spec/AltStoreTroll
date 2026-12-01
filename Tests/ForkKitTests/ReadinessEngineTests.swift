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
                ReadinessEntitlements.authKitClient: "true",
                ReadinessEntitlements.personaMgmt: "true",
                ReadinessEntitlements.taskForPIDAllow: "true"
            ],
            osVersion: "16.7.2",
            isTrollStoreInstalled: true,
            isJailbroken: false,
            embeddedServerState: .listening,
            embeddedServerActiveConnections: 0,
            installSPIProbePassed: true,
            profilesDirectoryWritable: true,
            // Round 26: the two new rows have inputs too. A measured "sandboxed" process is a
            // *ready* state as long as something can sign; there is no ESign here, so no row.
            sandboxEscaped: false,
            sandboxEffectiveUID: 501,
            kernelSupport: .patched,
            anisetteLastResult: .succeeded,
            deviceUDID: "00008110-0000000000000001",
            deviceUDIDMatchesHardware: true,
            appleIDEmail: "user@example.com",
            sessionExpirationDate: Date().addingTimeInterval(7 * 24 * 60 * 60),
            hasSigningIdentity: true,
            // Round 15: "signed in" now needs the password too, otherwise Status says the
            // account will be asked for a sign-in again (and every operation ends in 1004).
            hasAppleIDPassword: true,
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

    func testMissingRootJITEntitlementsWarn() {
        var environment = self.readyEnvironment()
        environment.entitlements[ReadinessEntitlements.personaMgmt] = nil
        environment.entitlements[ReadinessEntitlements.taskForPIDAllow] = nil

        let report = self.engine.evaluate(environment)
        XCTAssertEqual(report.overall, .warning)
        XCTAssertTrue(report.warningItems.contains { $0.id == "entitlement.persona-mgmt" })
        XCTAssertTrue(report.warningItems.contains { $0.id == "entitlement.task-for-pid" })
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

    /// Round 19: the user asked for the authentication-session numbers to be removed from the
    /// Status row, so the readiness report must not contain the item at all — not even as a
    /// warning that would show up in the Settings header.
    func testAuthenticationSessionIsNotReported() {
        var environment = self.readyEnvironment()
        environment.sessionExpirationDate = Date().addingTimeInterval(60 * 60)

        let report = self.engine.evaluate(environment)
        XCTAssertNil(report.items.first { $0.id == "account.session" })
    }

    /// Same reason: Background Refresh lost its switch in round 18, so an item that warns
    /// "disabled in Settings" could never be cleared.
    func testBackgroundRefreshIsNotReported() {
        var environment = self.readyEnvironment()
        environment.isBackgroundRefreshEnabled = false

        let report = self.engine.evaluate(environment)
        XCTAssertNil(report.items.first { $0.id == "account.backgroundRefresh" })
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

    /// Round 15: the item was deleted outright. The user's complaint was that Status carried
    /// rows that never meant anything, and this one could never fail (installd installs the
    /// profile that travels inside the bundle). Nothing may bring it back silently.
    func testProvisioningProfileDirectoryIsNoLongerReported() {
        var environment = self.readyEnvironment()
        environment.profilesDirectoryWritable = false
        environment.profilesDirectoryProbeError = "You don’t have permission to save the file (path: /var/MobileDevice/ProvisioningProfiles)."

        let report = self.engine.evaluate(environment)
        XCTAssertNil(report.items.first { $0.id == "install.profiles-directory" })
        XCTAssertNil(report.items.first { $0.id == "runtime.os" })
    }

    /// Log 10, 14:02:28: the account existed in Core Data but the password was unreadable, so
    /// every operation failed with 1004. Status must say exactly that instead of "signed in".
    func testSignedInWithoutPasswordIsAWarningNotReady() {
        var environment = self.readyEnvironment()
        environment.appleIDEmail = "someone@example.com"
        environment.hasAppleIDPassword = false

        let item = self.engine.evaluate(environment).items.first { $0.id == "account.appleid" }
        XCTAssertEqual(item?.status, .warning)
        XCTAssertTrue(item?.detail.contains("password") == true)
        XCTAssertEqual(item?.remediation.isEmpty, false)
    }

    func testSignedInWithPasswordIsReady() {
        var environment = self.readyEnvironment()
        environment.appleIDEmail = "someone@example.com"
        environment.hasAppleIDPassword = true

        let item = self.engine.evaluate(environment).items.first { $0.id == "account.appleid" }
        XCTAssertEqual(item?.status, .ready)
    }

    /// Round 15: the PKCS#12 blob is what signing needs; the serial string alone is not a
    /// certificate. Requiring both kept the row red on builds where iCloud Keychain was
    /// unreadable (log 10).
    func testSigningIdentityUsesTheCertificateBlob() {
        var environment = self.readyEnvironment()
        environment.hasSigningIdentity = true

        let item = self.engine.evaluate(environment).items.first { $0.id == "signing.identity" }
        XCTAssertEqual(item?.status, .ready)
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
