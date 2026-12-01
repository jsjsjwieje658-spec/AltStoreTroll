//
//  InstallStrategyPlanTests.swift
//  ForkKitTests
//
//  Round 13 (log.zip-8) root cause: the installer picked its strategy from the *device*
//  (`TrollStoreEnvironment.canInstallWithoutProvisioningProfile`) instead of from the
//  artefact, so the Apple-signed .ipa was always overwritten by an ldid ad-hoc signature and
//  installd answered `0xe800801c` on every install:
//
//      install | mode=trollstore-fakesign (TrollStore helper missing)
//
//  These tests pin the replacement ordering rule down: helper first (when it exists), then
//  the Apple-signed bundle whenever the .ipa carries a profile, then — and only then — the
//  fake signature.
//

import XCTest

@testable import AltStoreForkKit

final class InstallStrategyPlanTests: XCTestCase {

    private func plan(_ profile: ProvisioningProfileKnowledge,
                      helper: Bool = false,
                      fakesign: Bool = true) -> InstallStrategyPlan
    {
        InstallStrategyPlan.plan(profile: profile, helperAvailable: helper, fakeSignAvailable: fakesign)
    }

    // MARK: Ordering

    /// The device from log.zip-8: no helper, ldid available, .ipa carrying a profile.
    /// The Apple-signed bundle must be tried first — this is the case that used to go
    /// straight to `trollstore-fakesign` and fail with 0xe800801c.
    func testAppleSignedIsTriedBeforeFakesign() {
        let plan = self.plan(.embedded)

        XCTAssertEqual(plan.strategies, [.appleSigned, .fakeSigned])
        XCTAssertEqual(plan.summary, "apple-signed,trollstore-fakesign")
    }

    /// A real TrollStore device: the helper is the only strategy that accepts arbitrary
    /// (unsigned) .ipas, so it goes first; the Apple path stays as the fallback.
    func testHelperComesFirstWhenPresent() {
        let plan = self.plan(.embedded, helper: true)

        XCTAssertEqual(plan.strategies, [.trollStoreHelper, .appleSigned, .fakeSigned])
        XCTAssertEqual(plan.summary, "trollstore-helper,apple-signed,trollstore-fakesign")
    }

    func testHelperIsStillFirstWithoutProfile() {
        XCTAssertEqual(self.plan(.absent, helper: true).strategies, [.trollStoreHelper, .fakeSigned])
    }

    /// No profile in the archive: installd has nothing to verify, so the Apple attempt would
    /// only add an error line. It is skipped, and the fakesign path stays with a note that
    /// says it is expected to fail without the CoreTrust bypass.
    func testArmWithoutProfileSkipsApplePath() {
        let plan = self.plan(.absent)

        XCTAssertEqual(plan.strategies, [.fakeSigned])
        XCTAssertTrue(plan.notes.contains { $0.hasPrefix("apple-signed: skipped") })
    }

    /// An .ipa that could not be inspected is *not* treated as "no profile": the Apple path is
    /// attempted anyway, because its error code (0xE8008015 / 0xE8008016 / 0xe800801c) is the
    /// informative one and costs a single installd round-trip.
    func testUnknownProfileStillTriesApplePath() {
        let plan = self.plan(.unknown)

        XCTAssertEqual(plan.strategies, [.appleSigned, .fakeSigned])
        XCTAssertTrue(plan.notes.contains { $0.contains("could not be inspected") })
    }

    // MARK: Degenerate input

    func testEmptyPlanWhenNothingCanBeTried() {
        let plan = self.plan(.embedded, helper: false, fakesign: false)

        // The Apple path is still available: it needs no ldid at all.
        XCTAssertEqual(plan.strategies, [.appleSigned])

        let nothing = self.plan(.absent, helper: false, fakesign: false)
        XCTAssertTrue(nothing.isEmpty)
        XCTAssertEqual(nothing.summary, "")
        XCTAssertTrue(nothing.notes.contains { $0.hasPrefix("trollstore-fakesign: skipped") })
        XCTAssertTrue(nothing.notes.contains { $0.hasPrefix("apple-signed: skipped") })
    }

    // MARK: Strategy semantics

    func testStrategyFlags() {
        XCTAssertTrue(InstallStrategy.appleSigned.allowsLocalProvisionedInstall)
        XCTAssertFalse(InstallStrategy.appleSigned.needsFakesign)

        XCTAssertFalse(InstallStrategy.fakeSigned.allowsLocalProvisionedInstall)
        XCTAssertTrue(InstallStrategy.fakeSigned.needsFakesign)

        // The helper signs on its own; the app must neither pre-sign nor pass the option.
        XCTAssertFalse(InstallStrategy.trollStoreHelper.allowsLocalProvisionedInstall)
        XCTAssertFalse(InstallStrategy.trollStoreHelper.needsFakesign)

        // Round 26 added the ESign pair and the "nothing to do" case. Order matters: it is the
        // order the ladder is documented in (InstallStrategyPlan.swift).
        XCTAssertEqual(InstallStrategy.allCases.map(\.journalMode),
                       ["already-installed", "trollstore-helper", "apple-signed",
                        "esign-handoff", "esign-automation", "trollstore-fakesign"])
        XCTAssertFalse(InstallStrategy.alreadyInstalled.needsFakesign)
        XCTAssertTrue(InstallStrategy.alreadyInstalled.isNoopSuccess)
        XCTAssertFalse(InstallStrategy.alreadyInstalled.allowsLocalProvisionedInstall)
    }

    /// The signals the installer feeds into the plan are exactly the ones it journals.
    func testProfileKnowledgeJournalValues() {
        XCTAssertEqual(ProvisioningProfileKnowledge.embedded.journalValue, "embedded")
        XCTAssertEqual(ProvisioningProfileKnowledge.absent.journalValue, "absent")
        XCTAssertEqual(ProvisioningProfileKnowledge.unknown.journalValue, "unknown")
    }

    // MARK: Profile staging is optional

    /// `/var/MobileDevice/ProvisioningProfiles` answers EPERM for uid mobile; that must not
    /// fail a refresh that already signed successfully.
    func testPermissionDenialIsIgnorable() {
        let direct = NSError(domain: NSPOSIXErrorDomain, code: 1,
                             userInfo: [NSLocalizedDescriptionKey: "Operation not permitted"])
        XCTAssertTrue(ProvisioningProfileStaging.isIgnorable(direct))

        // FileManager wraps the POSIX error under NSCocoaErrorDomain.
        let wrapped = NSError(domain: NSCocoaErrorDomain, code: 513,
                              userInfo: [NSUnderlyingErrorKey: direct])
        XCTAssertTrue(ProvisioningProfileStaging.isIgnorable(wrapped))

        XCTAssertTrue(ProvisioningProfileStaging.isIgnorable(
            NSError(domain: NSPOSIXErrorDomain, code: 13, userInfo: nil))
        )
    }

    /// Real failures still fail: a full disk is not "the directory belongs to root".
    func testOtherErrorsAreNotIgnorable() {
        XCTAssertFalse(ProvisioningProfileStaging.isIgnorable(
            NSError(domain: NSPOSIXErrorDomain, code: 28, userInfo: nil))    // ENOSPC
        )
        XCTAssertFalse(ProvisioningProfileStaging.isIgnorable(
            NSError(domain: NSCocoaErrorDomain, code: 4, userInfo: nil))
        )
        XCTAssertFalse(ProvisioningProfileStaging.isIgnorable(
            NSError(domain: "io.altstore.embedded.LaunchServices", code: 1, userInfo: nil))
        )
    }
}
