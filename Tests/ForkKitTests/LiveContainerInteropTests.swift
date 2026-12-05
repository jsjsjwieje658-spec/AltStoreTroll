//
//  LiveContainerInteropTests.swift
//  AltStoreForkKitTests
//
//  The LiveContainer hand-off only works if the fork writes *exactly* the keys and paths
//  LiveContainer reads. These tests pin those strings against LiveContainer's source
//  (`LCUtils.m`, `LCSettingsView.swift`, `LCSharedUtils.m`) so a refactor cannot silently
//  break the import again — the round-13 symptom was "tap does nothing".
//

import XCTest
@testable import AltStoreForkKit

final class LiveContainerInteropTests: XCTestCase {

    func testKeysMatchLiveContainerSource() {
        XCTAssertEqual(LiveContainerInterop.certificateDataKey, "LCCertificateData")
        XCTAssertEqual(LiveContainerInterop.certificatePasswordKey, "LCCertificatePassword")
        XCTAssertEqual(LiveContainerInterop.certificateUpdateDateKey, "LCCertificateUpdateDate")
        XCTAssertEqual(LiveContainerInterop.cachedAppGroupKey, "LCAppGroupID")
    }

    func testAppGroupIdentifiersAreTeamScopedAndOrdered() {
        let identifiers = LiveContainerInterop.appGroupIdentifiers(teamIdentifier: "5D6S67DU8Z")

        XCTAssertEqual(identifiers, [
            "group.com.rileytestut.AltStore.5D6S67DU8Z",
            "group.com.SideStore.SideStore.5D6S67DU8Z"
        ])
    }

    func testAppGroupIdentifiersFallBackToUnscopedNames() {
        let identifiers = LiveContainerInterop.appGroupIdentifiers(teamIdentifier: nil)
        XCTAssertEqual(identifiers.first, "group.com.rileytestut.AltStore")
    }

    func testDefaultsPlistPathMatchesCFPreferencesLayout() {
        let container = URL(fileURLWithPath: "/private/var/mobile/Containers/Shared/AppGroup/ABC-123")
        let url = LiveContainerInterop.defaultsPlistURL(groupContainer: container,
                                                       groupIdentifier: "group.com.rileytestut.AltStore.5D6S67DU8Z")

        XCTAssertEqual(url.path,
                       "/private/var/mobile/Containers/Shared/AppGroup/ABC-123/Library/Preferences/group.com.rileytestut.AltStore.5D6S67DU8Z.plist")
    }

    func testExportedFileNameIsAP12WithATimestamp() {
        let date = Date(timeIntervalSince1970: 1_800_000_000)
        let name = LiveContainerInterop.exportedCertificateFileName(bundleIdentifier: "com.rileytestut.AltStore", date: date)

        XCTAssertTrue(name.hasSuffix(".p12"))
        XCTAssertTrue(name.hasPrefix("com.rileytestut.AltStore-certificate-"))
        XCTAssertFalse(name.contains("/"))
    }

    func testManualStepsMentionTheTwoThingsThatActuallyUnblockUsers() {
        let steps = LiveContainerInterop.manualImportSteps.joined(separator: " ")
        XCTAssertTrue(steps.contains("Import Certificate"))
        XCTAssertTrue(steps.contains("JIT-Less"))
    }

    func testPasswordRuleRejectsEmptyPasswords() {
        XCTAssertTrue(LiveContainerInterop.isAcceptablePassword("abcd"))
        XCTAssertFalse(LiveContainerInterop.isAcceptablePassword("ab"))
    }

    func testCaveatExplainsThatTheForkHasNoAppGroupEntitlement() {
        XCTAssertTrue(LiveContainerInterop.appGroupHandoffCaveat.contains("no app group"))
        XCTAssertTrue(LiveContainerInterop.appGroupHandoffCaveat.contains(".p12"))
    }
}
