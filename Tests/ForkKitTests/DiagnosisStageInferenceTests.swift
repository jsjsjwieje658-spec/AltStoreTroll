import XCTest
@testable import AltStoreForkKit

final class DiagnosisStageInferenceTests: XCTestCase {

    func testInstallationDomains() {
        XCTAssertEqual(DiagnosisStageInference.infer(from: DiagnosisRules.miInstallerErrorDomain, code: 1, text: ""), .installation)
        XCTAssertEqual(DiagnosisStageInference.infer(from: DiagnosisRules.ixErrorDomain, code: 1, text: ""), .installation)
        XCTAssertEqual(DiagnosisStageInference.infer(from: DiagnosisRules.osStatusErrorDomain, code: -4, text: ""), .installation)
    }

    func testKeywordInference() {
        XCTAssertEqual(DiagnosisStageInference.infer(from: "X", code: 1, text: "The provisioning profile is missing"), .provisioningProfile)
        XCTAssertEqual(DiagnosisStageInference.infer(from: "X", code: 1, text: "Anisette data was invalid"), .anisette)
        XCTAssertEqual(DiagnosisStageInference.infer(from: "X", code: 1, text: "Apple ID sign in failed"), .authentication)
        XCTAssertEqual(DiagnosisStageInference.infer(from: "X", code: 1, text: "Resign failed"), .resigning)
        XCTAssertEqual(DiagnosisStageInference.infer(from: "X", code: 1, text: "Operation not permitted by the sandbox"), .environment)
        XCTAssertEqual(DiagnosisStageInference.infer(from: "X", code: 1, text: "Core Data could not save"), .database)
    }

    func testNetworkDomainMapsToAuthentication() {
        XCTAssertEqual(DiagnosisStageInference.infer(from: DiagnosisRules.urlErrorDomain, code: -1009, text: ""), .authentication)
        XCTAssertEqual(DiagnosisStageInference.infer(from: DiagnosisRules.cocoaErrorDomain, code: 4097, text: ""), .transport)
    }

    func testUnknownWhenNothingMatches() {
        XCTAssertEqual(DiagnosisStageInference.infer(from: "com.example.whatever", code: 7, text: "mystery"), .unknown)
    }
}
