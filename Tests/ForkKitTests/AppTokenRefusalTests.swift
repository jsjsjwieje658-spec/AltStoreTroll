//
//  AppTokenRefusalTests.swift
//  AltStoreForkKitTests
//
//  On-device report `2026-11-28-mainthread-fakesign` ended at:
//
//      operation authenticate · stage authentication · rule apple.appToken.refused
//      Apple.APIError -80046 — "This action cannot be completed at this time."
//
//  and the rule told the user to "keep the Mac identity for the app-token request,
//  this build already does that" — which was both wrong and a dead end, because the
//  identity was never the problem. These tests pin the corrected rule (Mac *ADI*
//  required since 2026-10-21) and the retry classification that makes the app rotate
//  to another anisette provider instead of showing the same error forever.
//

import XCTest
@testable import AltStoreForkKit

final class AppTokenRefusalTests: XCTestCase {

    private func resolve(code: Int, domain: String = AltSignAppleAPIErrorCode.appleAPIErrorDomain) -> DiagnosisResolution {
        let input = FailureInput(domain: domain,
                                 code: code,
                                 localizedDescription: "This action cannot be completed at this time.",
                                 stage: .authentication)
        return DiagnosisRules.resolve(input)
    }

    // MARK: Rule

    func testAppTokenRefusalKeepsItsRuleAndStage() {
        let resolution = self.resolve(code: -80046)

        XCTAssertEqual(resolution.ruleID, "apple.appToken.refused")
        XCTAssertEqual(resolution.rootCause.stage, .authentication)
        XCTAssertEqual(resolution.rootCause.severity, .error)
    }

    func testAppTokenRefusalExplainsTheADIOriginNotTheIdentity() {
        let explanation = self.resolve(code: -80046).rootCause.explanation

        XCTAssertTrue(explanation.contains("macOS"))
        XCTAssertTrue(explanation.contains("2026-10-21"))
        // The old text claimed the request identity was the problem.
        XCTAssertFalse(explanation.contains("this build already does that"))
    }

    func testAppTokenRefusalRemediationIsActionable() {
        let remediation = self.resolve(code: -80046).rootCause.remediation.joined(separator: " | ")

        XCTAssertTrue(remediation.contains("Reset Anisette"))
        XCTAssertTrue(remediation.contains("fork.anisette.providerURLs"))
        XCTAssertTrue(remediation.contains("mac-ani.jkcoxson.com"))
        XCTAssertTrue(remediation.contains("retries once"))
    }

    // MARK: Retry classification

    func testAppTokenRefusalCountsAsAnisetteRelated() {
        XCTAssertTrue(AltSignAppleAPIErrorCode.isAnisetteRelated(domain: AltSignAppleAPIErrorCode.appleAPIErrorDomain,
                                                                 code: AltSignAppleAPIErrorCode.appTokenRefused))
        // AltSign sometimes wraps Apple's code in its own domain.
        XCTAssertTrue(AltSignAppleAPIErrorCode.isAnisetteRelated(domain: AltSignAppleAPIErrorCode.domain,
                                                                 code: AltSignAppleAPIErrorCode.appTokenRefused))
    }

    func testPlatformMismatchCodesAreAnisetteRelated() {
        for code in [AltSignAppleAPIErrorCode.clientInfoPlatformMismatch,
                     AltSignAppleAPIErrorCode.invalidClientInfo,
                     AltSignAppleAPIErrorCode.invalidClientInfoAlternate] {
            XCTAssertTrue(AltSignAppleAPIErrorCode.isAnisetteRelated(domain: AltSignAppleAPIErrorCode.appleAPIErrorDomain, code: code),
                          "\(code) should trigger the provider retry")
        }
    }

    func testWrongPasswordIsNotRetriedWithAnotherProvider() {
        XCTAssertFalse(AltSignAppleAPIErrorCode.isAnisetteRelated(domain: AltSignAppleAPIErrorCode.domain,
                                                                  code: 3002))
        XCTAssertFalse(AltSignAppleAPIErrorCode.isAppTokenRefused(domain: AltSignAppleAPIErrorCode.appleAPIErrorDomain,
                                                                  code: 3002))
    }

    func testPlatformMismatchRuleStillOwnsMinus22410() {
        // -22410/-22411 must keep their own rule: they happen during SRP, before apptokens.
        XCTAssertEqual(self.resolve(code: -22410).ruleID, "apple.gsa.platformMismatch")
        XCTAssertEqual(self.resolve(code: -22411).ruleID, "apple.gsa.platformMismatch")
    }

    func testMinus80045IsReportedAsPlatformMismatch() {
        XCTAssertEqual(self.resolve(code: -80045).ruleID, "apple.clientInfo.platformMismatch")
    }
}
