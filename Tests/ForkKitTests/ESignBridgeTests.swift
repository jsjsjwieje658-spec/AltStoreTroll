//
//  ESignBridgeTests.swift
//  ForkKitTests
//
//  Round 26. The ESign path is the "install without TrollStore" answer, so its *rules* have to
//  be pinned down precisely — a mistake here means AltStore either launches ESign when it does
//  not need to, or claims an automation that the device never proved.
//

import XCTest

@testable import AltStoreForkKit

final class ESignBridgeTests: XCTestCase {

    // MARK: Identity

    func testKnownBundleIdentifierIsESign() {
        XCTAssertTrue(ESignBridge.isESign(bundleIdentifier: "com.nyasami.esign"))
        // Case-insensitive: LaunchServices is not consistent about it across re-signs.
        XCTAssertTrue(ESignBridge.isESign(bundleIdentifier: "com.NYASAMI.ESign"))
    }

    func testOtherBundlesAreNotESign() {
        XCTAssertFalse(ESignBridge.isESign(bundleIdentifier: "com.nyasami.esign.fake"))
        XCTAssertFalse(ESignBridge.isESign(bundleIdentifier: "io.altstore.AltStore"))
        XCTAssertFalse(ESignBridge.isESign(bundleIdentifier: ""))
        XCTAssertFalse(ESignBridge.isESign(bundleIdentifier: nil))
    }

    // MARK: Action rule

    func testNoESignMeansNoPath() {
        XCTAssertEqual(ESignBridge.action(eSignInstalled: false,
                                          handoffVerified: false,
                                          selfInstalledByESign: false), .unavailable)
        XCTAssertNil(ESignBridge.Action.unavailable.strategy)
    }

    /// The first ESign install must never assume the import URL works: handoff until proven.
    func testFirstInstallIsAHandoff() {
        XCTAssertEqual(ESignBridge.action(eSignInstalled: true,
                                          handoffVerified: false,
                                          selfInstalledByESign: false), .handoff)
    }

    func testVerifiedHandoffUnlocksAutomation() {
        XCTAssertEqual(ESignBridge.action(eSignInstalled: true,
                                          handoffVerified: true,
                                          selfInstalledByESign: false), .automate)
    }

    /// AltStore installed by ESign must not hand .ipas back to the installer that owns its own
    /// container — that replaces the running app.
    func testSelfInstalledByESignDisablesThePath() {
        XCTAssertEqual(ESignBridge.action(eSignInstalled: true,
                                          handoffVerified: true,
                                          selfInstalledByESign: true), .unavailable)
    }

    func testStrategyMapping() {
        XCTAssertEqual(ESignBridge.Action.handoff.strategy, .esignHandoff)
        XCTAssertEqual(ESignBridge.Action.automate.strategy, .esignAutomation)
        XCTAssertTrue(InstallStrategy.esignHandoff.requiresESign)
        XCTAssertTrue(InstallStrategy.esignAutomation.requiresESign)
        XCTAssertTrue(InstallStrategy.esignHandoff.isESignPath)
        XCTAssertFalse(InstallStrategy.appleSigned.isESignPath)
        XCTAssertFalse(InstallStrategy.esignHandoff.needsFakesign)
    }

    // MARK: URL shape

    func testImportURLCarriesTheFileURL() {
        let fileURL = URL(fileURLWithPath: "/private/var/mobile/Documents/My App.ipa")
        let url = ESignBridge.importURL(forFileAt: fileURL)

        XCTAssertNotNil(url)
        XCTAssertEqual(url?.scheme, "esign")
        XCTAssertEqual(url?.host, "import")
        XCTAssertTrue(ESignBridge.isImportURL(url!))

        // The nested file URL has to survive percent-encoding as a *value*; decoding the query
        // must give back exactly what we put in.
        let components = URLComponents(url: url!, resolvingAgainstBaseURL: false)
        XCTAssertEqual(components?.queryItems?.first?.name, ESignBridge.importQueryItem)
        XCTAssertEqual(components?.queryItems?.first?.value, fileURL.absoluteString)
    }

    func testImportURLRejectsForeignSchemes() {
        // A URL that is not ours must not be reported as one (the installer uses this to refuse
        // redirect loops through other apps' schemes).
        XCTAssertFalse(ESignBridge.isImportURL(URL(string: "https://example.com/import")!))
        XCTAssertFalse(ESignBridge.isImportURL(URL(string: "altstore://import")!))
    }

    // MARK: Honesty

    func testOutcomeIsNotObservable() {
        // ESign installs in its own process. If this ever becomes `true`, the install report has
        // to change with it — that is why it is a named constant and a test.
        XCTAssertFalse(ESignBridge.outcomeIsObservable)
    }

    func testExplanationsNameTheMechanism() {
        XCTAssertTrue(ESignBridge.explanation(for: .handoff).contains("handed to ESign"))
        XCTAssertTrue(ESignBridge.explanation(for: .automate).contains("import URL"))
        XCTAssertTrue(ESignBridge.explanation(for: .unavailable).contains("not used"))
    }

    func testStagedFileNameIsALowercasedIPA() {
        XCTAssertEqual(ESignBridge.stagedFileName(for: "My App"), "my-app.ipa")
        XCTAssertEqual(ESignBridge.stagedFileName(for: "app.ipa"), "app.ipa")
        XCTAssertEqual(ESignBridge.stagedFileName(for: "APP.IPA"), "app.ipa")
    }

    // MARK: Integration with the plan

    /// ESign sits after the Apple path and before the fake signature: a bundle installd can
    /// verify needs no third-party installer, and an ldid ad-hoc signature cannot work at all.
    func testESignOrderingInsideTheLadder() {
        let plan = InstallStrategyPlan.plan(profile: .absent,
                                            helperAvailable: false,
                                            fakeSignAvailable: true,
                                            eSignInstalled: true)

        XCTAssertEqual(plan.strategies, [.esignHandoff, .fakeSigned])
        XCTAssertEqual(plan.summary, "esign-handoff,trollstore-fakesign")
        // The import URL is not planned before the first verified handoff, and the note says why.
        XCTAssertTrue(plan.notes.contains { $0.hasPrefix("esign-handoff:") })
    }

    func testAutomationIsPreferredOnceVerified() {
        let plan = InstallStrategyPlan.plan(profile: .absent,
                                            helperAvailable: false,
                                            fakeSignAvailable: false,
                                            eSignInstalled: true,
                                            eSignCanReceiveFiles: true)

        XCTAssertEqual(plan.strategies, [.esignAutomation])
        XCTAssertTrue(plan.notes.contains { $0.hasPrefix("esign-automation:") })
    }

    /// Absent ESign drops *both* ESign strategies from `attemptable` while keeping them in
    /// `strategies`, so the report still explains that the option existed.
    func testAbsentESignIsDroppedButExplained() {
        let plan = InstallStrategyPlan.plan(profile: .embedded,
                                            helperAvailable: false,
                                            fakeSignAvailable: true,
                                            eSignInstalled: false)

        // No ESign strategy is planned at all — the ladder must not offer a path that cannot run.
        XCTAssertEqual(plan.strategies, [.appleSigned, .fakeSigned])
        XCTAssertEqual(plan.attemptable, plan.strategies)
        XCTAssertTrue(plan.notes.contains { $0.hasPrefix("esign: skipped") })
    }

    /// AltStore installed by ESign: the strategy is not even planned.
    func testSelfInstalledByESignRemovesItFromThePlan() {
        let plan = InstallStrategyPlan.plan(profile: .absent,
                                            helperAvailable: false,
                                            fakeSignAvailable: false,
                                            eSignInstalled: true,
                                            selfInstalledByESign: true)

        XCTAssertFalse(plan.strategies.contains(.esignHandoff))
        XCTAssertTrue(plan.notes.contains { $0.contains("this AltStore build was itself installed by ESign") })
    }

    /// Already installed with the same team: nothing else is attempted first.
    func testAlreadyInstalledComesFirstAndIsNoopSuccess() {
        let plan = InstallStrategyPlan.plan(profile: .embedded,
                                            helperAvailable: true,
                                            fakeSignAvailable: false,
                                            alreadyInstalledWithSameTeam: true)

        XCTAssertEqual(plan.strategies.first, .alreadyInstalled)
        XCTAssertTrue(plan.strategies.first!.isNoopSuccess)
    }
}
