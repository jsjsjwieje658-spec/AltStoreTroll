import XCTest
@testable import AltStoreForkKit

final class DiagnosisRulesTests: XCTestCase {

    func testInstallationFailedMapsToInstalldStage() {
        let input = FailureInput(domain: DiagnosisRules.altServerErrorDomain,
                                 code: 8,
                                 localizedDescription: "Installation failed.",
                                 stage: .installation,
                                 serverErrorCode: 8)
        let resolution = DiagnosisRules.resolve(input)
        XCTAssertEqual(resolution.ruleID, "altserver.installationFailed")
        XCTAssertEqual(resolution.rootCause.stage, .installation)
        XCTAssertEqual(resolution.rootCause.severity, .error)
    }

    func testUnderlyingWrapperIsUnwrapped() {
        let input = FailureInput(domain: DiagnosisRules.altServerErrorDomain,
                                 code: -1,
                                 localizedDescription: "Underlying error",
                                 underlyingErrors: [
                                    DiagnosisUnderlyingError(domain: DiagnosisRules.miInstallerErrorDomain,
                                                             code: 1,
                                                             localizedDescription: "ProfileNotFound: no profile")
                                 ],
                                 stage: .installation)
        let resolution = DiagnosisRules.resolve(input)
        XCTAssertEqual(resolution.ruleID, "install.profileMissing")
        // The wrapper is kept as a contributing cause so the chain stays visible.
        XCTAssertTrue(resolution.contributingCauses.contains(where: { $0.id == "altserver.wrapped" }))
    }

    func testLaunchServicesUnimplementedOnIOS26() {
        let input = FailureInput(domain: DiagnosisRules.osStatusErrorDomain,
                                 code: -4,
                                 localizedDescription: "The operation could not be completed.",
                                 stage: .installation)
        let resolution = DiagnosisRules.resolve(input)
        XCTAssertEqual(resolution.ruleID, "install.launchServices.unimplemented")
        XCTAssertTrue(resolution.rootCause.explanation.contains("iOS 26"))
    }

    func testMIInstallerSignatureRejection() {
        let input = FailureInput(domain: DiagnosisRules.miInstallerErrorDomain,
                                 code: 1,
                                 localizedDescription: "ApplicationVerificationFailed",
                                 stage: .installation)
        let resolution = DiagnosisRules.resolve(input)
        XCTAssertEqual(resolution.ruleID, "install.signatureRejected")
        XCTAssertFalse(resolution.contributingCauses.isEmpty)
    }

    func testMIInstallerBundleIDMismatch() {
        let input = FailureInput(domain: DiagnosisRules.miInstallerErrorDomain,
                                 code: 1,
                                 localizedDescription: "MismatchedApplicationIdentifierEntitlement",
                                 stage: .installation)
        XCTAssertEqual(DiagnosisRules.resolve(input).ruleID, "install.bundleIDMismatch")
    }

    func testMIInstallerUnknownKeepsInstalldText() {
        let input = FailureInput(domain: DiagnosisRules.miInstallerErrorDomain,
                                 code: 42,
                                 localizedDescription: "Something installd specific happened",
                                 stage: .installation)
        let resolution = DiagnosisRules.resolve(input)
        XCTAssertEqual(resolution.ruleID, "install.miInstaller.generic")
        XCTAssertTrue(resolution.rootCause.explanation.contains("Something installd specific happened"))
    }

    func testSandboxPermissionDenied() {
        let input = FailureInput(domain: DiagnosisRules.posixErrorDomain,
                                 code: 1, // EPERM
                                 localizedDescription: "Operation not permitted",
                                 stage: .provisioningProfile)
        let resolution = DiagnosisRules.resolve(input)
        XCTAssertEqual(resolution.ruleID, "fs.permissionDenied")
        XCTAssertEqual(resolution.rootCause.severity, .critical)
        XCTAssertEqual(resolution.rootCause.stage, .environment)
    }

    func testCocoaWriteNoPermission() {
        let input = FailureInput(domain: DiagnosisRules.cocoaErrorDomain,
                                 code: 513,
                                 localizedDescription: "You don’t have permission to save the file.",
                                 stage: .provisioningProfile)
        XCTAssertEqual(DiagnosisRules.resolve(input).ruleID, "fs.permissionDenied")
    }

    func testOutOfSpacePOSIX() {
        let input = FailureInput(domain: DiagnosisRules.posixErrorDomain,
                                 code: 28,
                                 localizedDescription: "No space left on device",
                                 stage: .installation)
        XCTAssertEqual(DiagnosisRules.resolve(input).ruleID, "fs.outOfSpace")
    }

    func testOfflineNetwork() {
        let input = FailureInput(domain: DiagnosisRules.urlErrorDomain,
                                 code: -1009,
                                 localizedDescription: "The Internet connection appears to be offline.",
                                 stage: .authentication)
        let resolution = DiagnosisRules.resolve(input)
        XCTAssertEqual(resolution.ruleID, "network.offline")
        XCTAssertTrue(resolution.rootCause.isTransient)
    }

    func testAppleGSA22410() {
        let input = FailureInput(domain: "GSAErrorDomain",
                                 code: -22410,
                                 localizedDescription: "This action could not be completed. Try again.",
                                 stage: .authentication)
        XCTAssertEqual(DiagnosisRules.resolve(input).ruleID, "apple.gsa.platformMismatch")
    }

    func testAppleHTTP429() {
        let input = FailureInput(domain: DiagnosisRules.altServerErrorDomain,
                                 code: 0,
                                 localizedDescription: "HTTP 429",
                                 stage: .authentication,
                                 httpStatusCode: 429)
        XCTAssertEqual(DiagnosisRules.resolve(input).ruleID, "apple.http.429")
    }

    func testXPCInterrupted() {
        let input = FailureInput(domain: DiagnosisRules.cocoaErrorDomain,
                                 code: 4097,
                                 localizedDescription: "The connection to service was interrupted.",
                                 stage: .transport)
        XCTAssertEqual(DiagnosisRules.resolve(input).ruleID, "transport.xpcInterrupted")
    }

    func testUnknownFallsBackButKeepsError() {
        let input = FailureInput(domain: "Totally.New.Domain", code: 1234, localizedDescription: "boom")
        let resolution = DiagnosisRules.resolve(input)
        XCTAssertEqual(resolution.ruleID, "unknown.fallback")
        XCTAssertEqual(resolution.rootCause.severity, .error)
    }

    func testJITRuleExplainsSelfContainedJITWithoutDopamineAdvice() {
        let input = FailureInput(domain: DiagnosisRules.altServerErrorDomain,
                                 code: 11,
                                 localizedDescription: "JIT attach failed",
                                 stage: .installation,
                                 serverErrorCode: 11)
        let resolution = DiagnosisRules.resolve(input)
        XCTAssertEqual(resolution.ruleID, "altserver.jitNotAvailableInProcess")
        XCTAssertTrue(resolution.rootCause.explanation.contains("--altstore-jit-helper"))
        XCTAssertTrue(resolution.rootCause.explanation.contains("--altstore-self-traceme"))
        XCTAssertFalse(resolution.rootCause.explanation.localizedCaseInsensitiveContains("Dopamine"))
        XCTAssertFalse(resolution.rootCause.remediation.contains { $0.contains("Allow JIT in Apps") })
    }
}

final class DiagnosisEngineTests: XCTestCase {

    func testSummaryNamesOperationAppAndStage() {
        let engine = DiagnosisEngine()
        let input = FailureInput(domain: DiagnosisRules.altServerErrorDomain,
                                 code: 8,
                                 localizedDescription: "Installation failed.",
                                 stage: .installation,
                                 operation: "install",
                                 appName: "Delta",
                                 appBundleIdentifier: "com.example.delta",
                                 serverErrorCode: 8)
        let report = engine.diagnose(input)
        XCTAssertEqual(report.appBundleIdentifier, "com.example.delta")
        XCTAssertTrue(report.summary.contains("Install failed"))
        XCTAssertTrue(report.summary.contains("Delta"))
        XCTAssertTrue(report.summary.contains("installation"))
        XCTAssertFalse(report.rootCause.remediation.isEmpty)
    }

    func testEnvironmentCausesAreDeduplicatedAndAppended() {
        let engine = DiagnosisEngine()
        let environmentCause = DiagnosisCause(id: "env.no-sandbox",
                                              title: "no-sandbox missing",
                                              explanation: "Profiles cannot be written.",
                                              remediation: ["Reinstall via TrollStore."],
                                              severity: .warning,
                                              stage: .environment)
        let input = FailureInput(domain: DiagnosisRules.posixErrorDomain,
                                 code: 1,
                                 localizedDescription: "Operation not permitted",
                                 stage: .provisioningProfile)
        let report = engine.diagnose(input, evidence: [], environmentCauses: [environmentCause, environmentCause])
        XCTAssertEqual(report.contributingCauses.filter { $0.id == "env.no-sandbox" }.count, 1)
        XCTAssertEqual(report.rootCause.id, "fs.permissionDenied")
    }

    func testEvidenceIsPreservedInExport() {
        let engine = DiagnosisEngine()
        let input = FailureInput(domain: DiagnosisRules.posixErrorDomain,
                                 code: 13,
                                 localizedDescription: "Permission denied",
                                 stage: .provisioningProfile)
        let report = engine.diagnose(input, evidence: [
            DiagnosisEvidence(key: "profilesDirectory", value: "/var/MobileDevice/ProvisioningProfiles"),
            DiagnosisEvidence(key: "entitlement.no-sandbox", value: "absent")
        ])
        let text = report.textRepresentation()
        XCTAssertTrue(text.contains("ROOT CAUSE"))
        XCTAssertTrue(text.contains("/var/MobileDevice/ProvisioningProfiles"))
        XCTAssertTrue(text.contains("entitlement.no-sandbox"))
    }

    func testReportRoundTripsThroughJSON() throws {
        let engine = DiagnosisEngine()
        let report = engine.diagnose(FailureInput(domain: DiagnosisRules.urlErrorDomain,
                                                  code: -1001,
                                                  localizedDescription: "Timed out",
                                                  stage: .authentication))
        let data = try JSONEncoder().encode(report)
        let decoded = try JSONDecoder().decode(DiagnosisReport.self, from: data)
        XCTAssertEqual(decoded, report)
    }
}

// MARK: - In-process signer (ldid)

/// Build `2026-11-28-appgroup-fallback` died with SIGABRT on queue
/// `io.altstore.embedded.installer`; stderr said
/// `libc++abi: terminating due to uncaught exception of type std::runtime_error:
///  ldid.cpp(3464): _assert(): flag_S`. These tests pin how that text is explained now that
/// `LdidCallGuard` turns the exception into an error instead of letting it kill the app.
final class DiagnosisSignerRuleTests: XCTestCase {

    func testDirectoryAssertIsNamedSpecifically() {
        let input = FailureInput(domain: "io.altstore.embedded.Fakesign",
                                 code: -1000,
                                 localizedDescription: "ldid refused to sign this app: ldid.cpp(3464): _assert(): flag_S",
                                 stage: .installation)
        let resolution = DiagnosisRules.resolve(input)

        XCTAssertEqual(resolution.ruleID, "signing.ldidDirectoryAssert")
        XCTAssertEqual(resolution.rootCause.stage, .installation)
        XCTAssertEqual(resolution.rootCause.severity, .critical)
        XCTAssertTrue(resolution.rootCause.explanation.contains("S_ISDIR()"))
    }

    func testOtherLdidAssertionsFallBackToTheGenericSignerRule() {
        let input = FailureInput(domain: "io.altstore.embedded.Fakesign",
                                 code: -1000,
                                 localizedDescription: "ldid refused to sign this app",
                                 failureReason: "ldid.cpp(3563): _assert(): signature != NULL",
                                 stage: .installation)
        let resolution = DiagnosisRules.resolve(input)

        XCTAssertEqual(resolution.ruleID, "signing.ldidAssertion")
        XCTAssertEqual(resolution.rootCause.severity, .error)
    }

    func testSignerRuleDoesNotSwallowUnrelatedErrors() {
        let input = FailureInput(domain: DiagnosisRules.altServerErrorDomain,
                                 code: 8,
                                 localizedDescription: "Installation failed.",
                                 stage: .installation,
                                 serverErrorCode: 8)
        XCTAssertNotEqual(DiagnosisRules.resolve(input).ruleID, "signing.ldidAssertion")
    }
}
