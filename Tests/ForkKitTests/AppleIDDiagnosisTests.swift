//
//  AppleIDDiagnosisTests.swift
//  AltStoreForkKitTests
//
//  The user-visible symptom this fork had to fix was
//  "Failed to Log In — Failed to perform authentication handshake with server."
//  AltSign reports 3020 (ALTAppleAPIErrorAuthenticationHandshakeFailed) for every
//  failing branch of the SRP handshake, so the diagnosis rules are the only place
//  where the message becomes actionable. These tests pin that mapping — and the
//  codes themselves — so it cannot silently regress into "TLS handshake with Apple
//  failed", and so a check written against the wrong number (20 vs 3020, which
//  silently disabled the anisette fallback once) fails the build.
//

import XCTest
@testable import AltStoreForkKit

final class AppleIDDiagnosisTests: XCTestCase {

    private func resolve(code: Int, description: String = "Failed to perform authentication handshake with server.") -> DiagnosisResolution {
        let input = FailureInput(domain: DiagnosisRules.altAppleAPIDomain,
                                 code: code,
                                 localizedDescription: description,
                                 stage: .authentication)
        return DiagnosisRules.resolve(input)
    }

    func testHandshakeFailureIsNotReportedAsTLS() {
        let resolution = self.resolve(code: AltSignAppleAPIErrorCode.authenticationHandshakeFailed)

        XCTAssertEqual(resolution.ruleID, "appleID.anisetteHandshake")
        XCTAssertEqual(resolution.rootCause.stage, .authentication)
        XCTAssertEqual(resolution.rootCause.severity, .error)
        XCTAssertNotEqual(resolution.ruleID, "network.tls")
        XCTAssertTrue(resolution.rootCause.title.lowercased().contains("anisette"))
    }

    func testHandshakeFailureRecommendsTheFallbackProvider() {
        let resolution = self.resolve(code: AltSignAppleAPIErrorCode.authenticationHandshakeFailed)

        XCTAssertTrue(resolution.rootCause.remediation.contains { $0.contains("anisette-v3") })
        XCTAssertTrue(resolution.rootCause.remediation.contains { $0.contains("Reset anisette") })
    }

    func testHandshakeExplanationSaysItIsNotANetworkProblem() {
        let explanation = self.resolve(code: AltSignAppleAPIErrorCode.authenticationHandshakeFailed).rootCause.explanation

        XCTAssertTrue(explanation.contains("not a network or TLS problem"))
    }

    func testDomainIsAltSignsRealDomain() {
        // NSError+ALTErrors.m at the pinned commit (d882f6b):
        //     NSErrorDomain const ALTAppleAPIErrorDomain = @"AltStore.AppleDeveloperError";
        // The old value here was com.rileytestut.ALTAppleAPI, which AltSign has not shipped
        // for years — every rule below it was dead code on device.
        XCTAssertEqual(DiagnosisRules.altAppleAPIDomain, "AltStore.AppleDeveloperError")
        XCTAssertTrue(AltSignAppleAPIErrorCode.isAltSignDomain("com.rileytestut.ALTAppleAPI"))
    }

    func testIncorrectCredentials() {
        let resolution = self.resolve(code: 3002, description: "The Apple ID or password is incorrect.")

        XCTAssertEqual(resolution.ruleID, "appleID.incorrectCredentials")
        XCTAssertTrue(resolution.rootCause.remediation.contains { $0.contains("app-specific password") })
    }

    func testAppSpecificPasswordRequired() {
        XCTAssertEqual(self.resolve(code: 3003).ruleID, "appleID.appSpecificPassword")
    }

    func testTwoFactorAndVerificationCode() {
        XCTAssertEqual(self.resolve(code: 3018).ruleID, "appleID.twoFactorRequired")
        XCTAssertEqual(self.resolve(code: 3018).rootCause.severity, .warning)
        XCTAssertEqual(self.resolve(code: 3019).ruleID, "appleID.incorrectVerificationCode")
    }

    func testNoTeams() {
        let resolution = self.resolve(code: 3004)

        XCTAssertEqual(resolution.ruleID, "appleID.noTeams")
        XCTAssertTrue(resolution.rootCause.remediation.contains { $0.contains("developer.apple.com") })
    }

    func testAppIDLimitUsesProvisioningStage() {
        let resolution = self.resolve(code: 3013)

        XCTAssertEqual(resolution.ruleID, "appleID.appIDLimit")
        XCTAssertEqual(resolution.rootCause.stage, .provisioningProfile)
    }

    func testInvalidAnisetteDataHasItsOwnRule() {
        let resolution = self.resolve(code: AltSignAppleAPIErrorCode.invalidAnisetteData)

        XCTAssertEqual(resolution.ruleID, "appleID.invalidAnisetteData")
        XCTAssertEqual(resolution.rootCause.stage, .anisette)
        XCTAssertTrue(resolution.rootCause.title.contains("22421"))
    }

    func testUnknownAppleIDCodeKeepsTheCodeVisible() {
        let resolution = self.resolve(code: 3050)

        XCTAssertEqual(resolution.ruleID, "appleID.other")
        XCTAssertTrue(resolution.rootCause.title.contains("3050"))
    }

    // MARK: Codes

    func testCodesMatchPinnedAltSign() {
        // AltSign/Categories/NSError+ALTErrors.h → NS_ERROR_ENUM(ALTAppleAPIErrorDomain,…)
        XCTAssertEqual(AltSignAppleAPIErrorCode.unknown, 3000)
        XCTAssertEqual(AltSignAppleAPIErrorCode.incorrectCredentials, 3002)
        XCTAssertEqual(AltSignAppleAPIErrorCode.appSpecificPasswordRequired, 3003)
        XCTAssertEqual(AltSignAppleAPIErrorCode.noTeams, 3004)
        XCTAssertEqual(AltSignAppleAPIErrorCode.maximumAppIDLimitReached, 3013)
        XCTAssertEqual(AltSignAppleAPIErrorCode.requiresTwoFactorAuthentication, 3018)
        XCTAssertEqual(AltSignAppleAPIErrorCode.incorrectVerificationCode, 3019)
        XCTAssertEqual(AltSignAppleAPIErrorCode.authenticationHandshakeFailed, 3020)
        XCTAssertEqual(AltSignAppleAPIErrorCode.invalidAnisetteData, 3021)
    }

    func testAnisetteRelatedCodes() {
        XCTAssertTrue(AltSignAppleAPIErrorCode.isAnisetteRelated(domain: "com.rileytestut.ALTAppleAPI", code: 3020))
        XCTAssertTrue(AltSignAppleAPIErrorCode.isAnisetteRelated(domain: "com.rileytestut.ALTAppleAPI", code: 3021))

        // The old buggy check: 20 is not an AltSign code at all.
        XCTAssertFalse(AltSignAppleAPIErrorCode.isAnisetteRelated(domain: "com.rileytestut.ALTAppleAPI", code: 20))
        // Wrong domain must never match.
        XCTAssertFalse(AltSignAppleAPIErrorCode.isAnisetteRelated(domain: "NSURLErrorDomain", code: 3020))
    }

    func testDomainMatchesTheOneInAltSignSource() {
        XCTAssertEqual(AltSignAppleAPIErrorCode.domain, "AltStore.AppleDeveloperError")
        XCTAssertEqual(DiagnosisRules.altAppleAPIDomain, AltSignAppleAPIErrorCode.domain)
    }

    func testOtherDomainsStillFallThroughToTheirOwnRules() {
        // A genuine NSURLErrorDomain TLS failure must keep the TLS rule.
        let input = FailureInput(domain: DiagnosisRules.urlErrorDomain,
                                 code: -1200,
                                 localizedDescription: "An SSL error has occurred.",
                                 stage: .authentication)

        XCTAssertEqual(DiagnosisRules.resolve(input).ruleID, "network.tls")
    }

    func testAnisetteStageOverrideIsPreserved() {
        // The anisette rules (e.g. -45061) must still win over the generic
        // authentication rules for Apple service codes embedded in text.
        let input = FailureInput(domain: "SomeDomain",
                                 code: 0,
                                 localizedDescription: "Provisioning failed (-45061)",
                                 stage: .anisette)

        XCTAssertEqual(DiagnosisRules.resolve(input).ruleID, "apple.anisette.reprovision")
    }
}
