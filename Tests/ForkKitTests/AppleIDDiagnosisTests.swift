//
//  AppleIDDiagnosisTests.swift
//  AltStoreForkKitTests
//
//  The user-visible symptom this fork had to fix was
//  "Failed to Log In — Failed to perform authentication handshake with server."
//  AltSign reports that single code (20, ALTAppleAPIErrorAuthenticationHandshakeFailed)
//  for every failing branch of the SRP handshake, so the diagnosis rules are the only
//  place where the message becomes actionable. These tests pin that mapping so it
//  cannot silently regress into "TLS handshake with Apple failed".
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
        let resolution = self.resolve(code: 20)

        XCTAssertEqual(resolution.ruleID, "appleID.anisetteHandshake")
        XCTAssertEqual(resolution.rootCause.stage, .authentication)
        XCTAssertEqual(resolution.rootCause.severity, .error)
        XCTAssertNotEqual(resolution.ruleID, "network.tls")
        XCTAssertTrue(resolution.rootCause.title.lowercased().contains("anisette"))
    }

    func testHandshakeFailureRecommendsTheFallbackProvider() {
        let resolution = self.resolve(code: 20)

        XCTAssertTrue(resolution.rootCause.remediation.contains { $0.contains("anisette-v3") })
        XCTAssertTrue(resolution.rootCause.remediation.contains { $0.contains("Reset anisette") })
    }

    func testHandshakeExplanationSaysItIsNotANetworkProblem() {
        let explanation = self.resolve(code: 20).rootCause.explanation

        XCTAssertTrue(explanation.contains("not a network or TLS problem"))
    }

    func testDomainIsAltSignsRealDomain() {
        // NSError+ALTErrors.m: `NSErrorDomain const ALTAppleAPIErrorDomain = @"com.rileytestut.ALTAppleAPI";`
        XCTAssertEqual(DiagnosisRules.altAppleAPIDomain, "com.rileytestut.ALTAppleAPI")
    }

    func testIncorrectCredentials() {
        let resolution = self.resolve(code: 2, description: "The Apple ID or password is incorrect.")

        XCTAssertEqual(resolution.ruleID, "appleID.incorrectCredentials")
        XCTAssertTrue(resolution.rootCause.remediation.contains { $0.contains("app-specific password") })
    }

    func testAppSpecificPasswordRequired() {
        XCTAssertEqual(self.resolve(code: 3).ruleID, "appleID.appSpecificPassword")
    }

    func testTwoFactorAndVerificationCode() {
        XCTAssertEqual(self.resolve(code: 18).ruleID, "appleID.twoFactorRequired")
        XCTAssertEqual(self.resolve(code: 18).rootCause.severity, .warning)
        XCTAssertEqual(self.resolve(code: 19).ruleID, "appleID.incorrectVerificationCode")
    }

    func testNoTeams() {
        let resolution = self.resolve(code: 4)

        XCTAssertEqual(resolution.ruleID, "appleID.noTeams")
        XCTAssertTrue(resolution.rootCause.remediation.contains { $0.contains("developer.apple.com") })
    }

    func testAppIDLimitUsesProvisioningStage() {
        let resolution = self.resolve(code: 13)

        XCTAssertEqual(resolution.ruleID, "appleID.appIDLimit")
        XCTAssertEqual(resolution.rootCause.stage, .provisioningProfile)
    }

    func testUnknownAppleIDCodeKeepsTheCodeVisible() {
        let resolution = self.resolve(code: 99)

        XCTAssertEqual(resolution.ruleID, "appleID.other")
        XCTAssertTrue(resolution.rootCause.title.contains("99"))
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
