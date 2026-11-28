//
//  DiagnosisDomainTests.swift
//  AltStoreForkKitTests
//
//  The device log of 2026-11-28 recorded
//
//      3018 "This account requires signing in with two-factor authentication."
//      3019 "The verification code you entered is incorrect."
//      3006 "This device is already registered with this team."
//
//  all in domain `AltStore.AppleDeveloperError` — and Diagnosis answered every one of them
//  with "Unclassified failure", because the fork's rule table was gated on
//  `com.rileytestut.ALTAppleAPI`, a domain the pinned AltSign never produces. These tests
//  pin the domain the pinned source actually uses, so the gate cannot drift again.
//

import XCTest
@testable import AltStoreForkKit

final class DiagnosisDomainTests: XCTestCase {

    private func resolve(_ code: Int,
                         domain: String = AltSignAppleAPIErrorCode.domain,
                         description: String = "") -> DiagnosisResolution {
        let input = FailureInput(domain: domain, code: code, localizedDescription: description, stage: .authentication)
        return DiagnosisRules.resolve(input)
    }

    func testTwoFactorRequiredIsActionable() {
        let resolution = self.resolve(AltSignAppleAPIErrorCode.requiresTwoFactorAuthentication,
                                      description: "This account requires signing in with two-factor authentication.")

        XCTAssertEqual(resolution.ruleID, "appleID.twoFactorRequired")
        XCTAssertNotEqual(resolution.ruleID, "generic.unclassified")
        XCTAssertEqual(resolution.rootCause.stage, .authentication)
    }

    func testIncorrectVerificationCodeIsActionable() {
        let resolution = self.resolve(AltSignAppleAPIErrorCode.incorrectVerificationCode,
                                      description: "The verification code you entered is incorrect.")

        XCTAssertEqual(resolution.ruleID, "appleID.incorrectVerificationCode")
        XCTAssertTrue(resolution.rootCause.remediation.contains { $0.lowercased().contains("code") })
    }

    func testDeviceAlreadyRegisteredIsInformational() {
        let resolution = self.resolve(AltSignAppleAPIErrorCode.deviceAlreadyRegistered,
                                      description: "This device is already registered with this team.")

        XCTAssertEqual(resolution.ruleID, "appleID.deviceAlreadyRegistered")
        // It is not an error: sign-in continues with the registered device.
        XCTAssertEqual(resolution.rootCause.severity, .info)
    }

    func testHandshakeFailureResolvesInTheRealDomain() {
        let resolution = self.resolve(AltSignAppleAPIErrorCode.authenticationHandshakeFailed,
                                      description: "Failed to perform authentication handshake with server.")

        XCTAssertEqual(resolution.ruleID, "appleID.anisetteHandshake")
    }

    func testLegacyDomainStillResolves() {
        let resolution = self.resolve(AltSignAppleAPIErrorCode.requiresTwoFactorAuthentication,
                                      domain: AltSignAppleAPIErrorCode.legacyDomain,
                                      description: "This account requires signing in with two-factor authentication.")

        XCTAssertEqual(resolution.ruleID, "appleID.twoFactorRequired")
    }

    func testUnknownDomainDoesNotClaimAltSignRules() {
        let resolution = self.resolve(AltSignAppleAPIErrorCode.requiresTwoFactorAuthentication,
                                      domain: "NSURLErrorDomain")

        XCTAssertNotEqual(resolution.ruleID, "appleID.twoFactorRequired")
    }

    func testHandshakeRetryClassificationWorksInTheRealDomain() {
        // The automatic anisette-provider retry uses the same helper; with the wrong domain
        // constant it never fired for AltSign failures either.
        XCTAssertTrue(AltSignAppleAPIErrorCode.isAnisetteRelated(domain: AltSignAppleAPIErrorCode.domain,
                                                                 code: AltSignAppleAPIErrorCode.authenticationHandshakeFailed))
        XCTAssertTrue(AltSignAppleAPIErrorCode.isAnisetteRelated(domain: AltSignAppleAPIErrorCode.domain,
                                                                 code: AltSignAppleAPIErrorCode.invalidAnisetteData))
        XCTAssertFalse(AltSignAppleAPIErrorCode.isAnisetteRelated(domain: AltSignAppleAPIErrorCode.domain,
                                                                  code: AltSignAppleAPIErrorCode.requiresTwoFactorAuthentication))
    }
}

/// Round 14 additions.
///
/// Log 9 also contained three `AltServer.ServerError 11 "AltServer does not support this
/// request."` entries (the embedded server's deliberate refusal of "Enable JIT") and one
/// `AltStore.AppleDeveloperError 3011` from refreshing AltStore itself. Both resolved to
/// `unknown.fallback` / `appleID.other` before round 14.
final class Round14DiagnosisRuleTests: XCTestCase {

    func testEnableJITRefusalIsExplainedInsteadOfFallingBack() {
        let input = FailureInput(domain: "AltServer.ServerError",
                                 code: 11,
                                 localizedDescription: "AltServer does not support this request.",
                                 stage: .installation)
        let resolution = DiagnosisRules.resolve(input)

        XCTAssertEqual(resolution.ruleID, "altserver.jitNotAvailableInProcess")
        XCTAssertTrue(resolution.rootCause.remediation.contains { $0.localizedCaseInsensitiveContains("JIT-Less") })
    }

    func testAltServerDomainSuffixIsAccepted() {
        XCTAssertTrue(DiagnosisRules.isAltServerErrorDomain("AltServerErrorDomain"))
        XCTAssertTrue(DiagnosisRules.isAltServerErrorDomain("SideStore.ServerError"))
        XCTAssertFalse(DiagnosisRules.isAltServerErrorDomain("NSPOSIXErrorDomain"))
    }

    func testBundleIdentifierUnavailableIsActionable() {
        let input = FailureInput(domain: AltSignAppleAPIErrorCode.domain,
                                 code: 3011,
                                 localizedDescription: "The bundle identifier for this app has already been registered.",
                                 stage: .authentication)
        let resolution = DiagnosisRules.resolve(input)

        XCTAssertEqual(resolution.ruleID, "appleID.bundleIdentifierUnavailable")
    }

    /// Round 15, log 10: `Apple.APIError -20970` ("Your account information was entered
    /// incorrectly") used to fall through to "Unclassified failure", which hides the fact that
    /// Apple rejected the credentials themselves.
    func testGSACredentialRejectionIsClassified() {
        let input = FailureInput(domain: AltSignAppleAPIErrorCode.appleAPIErrorDomain,
                                 code: -20970,
                                 localizedDescription: "Your account information was entered incorrectly. (-20970)",
                                 stage: .authentication)
        let resolution = DiagnosisRules.resolve(input)
        XCTAssertEqual(resolution.ruleID, "appleID.gsaRejectedCredentials")
        XCTAssertEqual(resolution.rootCause.stage, .authentication)
        XCTAssertFalse(resolution.rootCause.remediation.isEmpty)
    }

    func testGSARefusedAnisetteIsClassifiedSeparately() {
        let input = FailureInput(domain: AltSignAppleAPIErrorCode.appleAPIErrorDomain,
                                 code: -22421,
                                 localizedDescription: "Anisette data was rejected. (-22421)",
                                 stage: .authentication)
        let resolution = DiagnosisRules.resolve(input)
        XCTAssertEqual(resolution.ruleID, "appleID.gsaRefusedAnisette")
    }
}
