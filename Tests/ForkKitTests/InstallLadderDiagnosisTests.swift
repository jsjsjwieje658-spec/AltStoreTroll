//
//  InstallLadderDiagnosisTests.swift
//  ForkKitTests
//
//  Round 13 added two outcomes to the install ladder and one new installd verdict. The report
//  has to name them, because the whole point of the round was that the *reported* rule was
//  misleading (`install.coretrustFakesignNotTrusted` for an install that never offered the
//  Apple-signed bundle).
//
//    * 0xE8008016 → `install.entitlementsNotPermittedByProfile` (not a signature problem);
//    * an empty plan → `install.noUsableStrategy`;
//    * 0xe800801c still → `install.coretrustFakesignNotTrusted`, now as the last rung.
//

import XCTest

@testable import AltStoreForkKit

final class InstallLadderDiagnosisTests: XCTestCase {

    /// Real installd output (iOS 8/xcodebuild logs carry the same strings):
    ///
    ///     installd: entitlement 'beta-reports-active' has value not permitted by
    ///               provisioning profile 'test TEST AdHoc 2015'
    ///     … : 0xe8008016 (Entitlements found that are not permitted by provisioning profile)
    func testEntitlementsNotPermittedByProfile() {
        let description = "Failed to verify code signature of /private/var/installd/Library/Caches/"
            + "com.apple.mobile.installd.staging/temp.asUxKy/extracted/Payload/Test.app : "
            + "0xe8008016 (Entitlements found that are not permitted by provisioning profile)"

        let input = FailureInput(domain: DiagnosisRules.miInstallerErrorDomain,
                                 code: 13,
                                 localizedDescription: description,
                                 stage: .installation)

        let resolution = DiagnosisRules.resolve(input)

        XCTAssertEqual(resolution.ruleID, "install.entitlementsNotPermittedByProfile")
        XCTAssertTrue(resolution.rootCause.title.contains("0xE8008016"))
        XCTAssertTrue(resolution.rootCause.remediation.contains { $0.contains("Refresh") })
        // It must not be mistaken for the ad-hoc signature rule: the chain was accepted.
        XCTAssertNotEqual(resolution.ruleID, "install.coretrustFakesignNotTrusted")
    }

    /// The LibMISErrorNumber alone is enough (that is all some error payloads keep).
    func testEntitlementsErrorIsRecognisedByLibMISNumber() {
        let input = FailureInput(domain: DiagnosisRules.miInstallerErrorDomain,
                                 code: 13,
                                 localizedDescription: "ApplicationVerificationFailed (LibMISErrorNumber=-402620394)",
                                 stage: .installation)

        XCTAssertEqual(DiagnosisRules.resolve(input).ruleID, "install.entitlementsNotPermittedByProfile")
    }

    func testEmptyInstallPlanIsReportedAsSuch() {
        let input = FailureInput(domain: "io.altstore.embedded.InstallStrategy",
                                 code: 1,
                                 localizedDescription: "There is no way to install this app on this device.",
                                 stage: .installation)

        let resolution = DiagnosisRules.resolve(input)

        XCTAssertEqual(resolution.ruleID, "install.noUsableStrategy")
        XCTAssertTrue(resolution.rootCause.explanation.contains("install.plan"))
    }

    /// The fakesign rule keeps its own wording, and now points at install.plan first.
    func testFakesignRulePointsAtThePlan() {
        let input = FailureInput(domain: DiagnosisRules.miInstallerErrorDomain,
                                 code: 13,
                                 localizedDescription: "0xe800801c (No code signature found.) LibMISErrorNumber=-402620388",
                                 stage: .installation)

        let resolution = DiagnosisRules.resolve(input)

        XCTAssertEqual(resolution.ruleID, "install.coretrustFakesignNotTrusted")
        XCTAssertTrue(resolution.rootCause.remediation.contains { $0.contains("install.plan") })
    }

    /// A profile that does not cover the device still resolves to the UDID rule, not to the
    /// fakesign one — the two failures are one ladder rung apart and must not be confused.
    func testProfileNotCoveringDeviceKeepsItsRule() {
        let input = FailureInput(domain: DiagnosisRules.miInstallerErrorDomain,
                                 code: 13,
                                 localizedDescription: "0xe8008015 (A valid provisioning profile for this executable was not found.)",
                                 stage: .installation)

        XCTAssertEqual(DiagnosisRules.resolve(input).ruleID, "install.deviceNotInProfile")
    }
}
