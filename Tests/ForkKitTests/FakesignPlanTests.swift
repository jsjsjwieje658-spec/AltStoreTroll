//
//  FakesignPlanTests.swift
//  AltStoreForkKitTests
//
//  Build `2026-11-28-ldid-guard` failed every install with
//
//      ldid refused to sign this app: ldid.cpp(1306): _assert(): errno=2
//
//  ldid.cpp:1306 is `File::open`'s `_syscall(::open(path, flags))`, so errno 2 (ENOENT) means
//  a path ldid was given did not exist: the entitlements file from `-S<path>`, deleted by a
//  `defer` that was scoped to the `if` block that wrote it. These tests pin the ordering that
//  broke — the file must still exist when the arguments are ready, and only go away after
//  ldid has run.
//

import XCTest
@testable import AltStoreForkKit

final class FakesignPlanTests: XCTestCase {

    private var workDirectory: URL!

    override func setUpWithError() throws {
        self.workDirectory = FileManager.default.temporaryDirectory
            .appendingPathComponent("FakesignPlanTests-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: self.workDirectory, withIntermediateDirectories: true)
    }

    override func tearDownWithError() throws {
        try? FileManager.default.removeItem(at: self.workDirectory)
    }

    private func makeBundle(named name: String = "Payload/Example.app") throws -> URL {
        let bundleURL = self.workDirectory.appendingPathComponent(name, isDirectory: true)
        try FileManager.default.createDirectory(at: bundleURL, withIntermediateDirectories: true)
        return bundleURL
    }

    func testEntitlementsFileExistsWhileTheArgumentsAreInUse() throws {
        let bundleURL = try self.makeBundle()
        let entitlements = Data("<plist><dict/></plist>".utf8)

        let plan = try FakesignPlan(bundleURL: bundleURL, entitlements: entitlements)
        defer { plan.discardEntitlementsFile() }

        let entitlementArgument = try XCTUnwrap(plan.arguments.first(where: { $0.hasPrefix("-S") && $0 != "-S" }))
        let path = String(entitlementArgument.dropFirst(2))

        // Regression: this file used to be deleted before ldid ran, which ldid reported as
        // `_assert(): errno=2`.
        XCTAssertTrue(FileManager.default.fileExists(atPath: path))
        XCTAssertEqual(try Data(contentsOf: URL(fileURLWithPath: path)), entitlements)
        XCTAssertNoThrow(try plan.preflight())
    }

    func testDiscardingRemovesTheEntitlementsFileAfterSigning() throws {
        let bundleURL = try self.makeBundle()
        let plan = try FakesignPlan(bundleURL: bundleURL, entitlements: Data("<plist/>".utf8))
        let url = try XCTUnwrap(plan.entitlementsURL)

        XCTAssertTrue(FileManager.default.fileExists(atPath: url.path))
        plan.discardEntitlementsFile()
        XCTAssertFalse(FileManager.default.fileExists(atPath: url.path))
    }

    func testDuplicateNamesDoNotShareTheEntitlementsFile() throws {
        let bundleURL = try self.makeBundle()
        let first = try FakesignPlan(bundleURL: bundleURL, entitlements: Data("<plist>1</plist>".utf8))
        let second = try FakesignPlan(bundleURL: bundleURL, entitlements: Data("<plist>2</plist>".utf8))
        defer {
            first.discardEntitlementsFile()
            second.discardEntitlementsFile()
        }

        XCTAssertNotEqual(first.entitlementsURL, second.entitlementsURL)
        // A fixed filename would let one install delete the other's file mid-sign.
        XCTAssertTrue(FileManager.default.fileExists(atPath: try XCTUnwrap(first.entitlementsURL).path))
        XCTAssertTrue(FileManager.default.fileExists(atPath: try XCTUnwrap(second.entitlementsURL).path))
    }

    func testNoEntitlementsSignsWithABareDashS() throws {
        let bundleURL = try self.makeBundle()
        let plan = try FakesignPlan(bundleURL: bundleURL, entitlements: nil)

        XCTAssertNil(plan.entitlementsURL)
        XCTAssertEqual(plan.arguments, ["ldid", "-M", "-S", bundleURL.path])
        XCTAssertNoThrow(try plan.preflight())
    }

    func testEmptyEntitlementsDataCountsAsNone() throws {
        let bundleURL = try self.makeBundle()
        let plan = try FakesignPlan(bundleURL: bundleURL, entitlements: Data())

        // ldid's Map asserts on a zero-length file, so an empty blob must not be written.
        XCTAssertNil(plan.entitlementsURL)
        XCTAssertEqual(plan.arguments, ["ldid", "-M", "-S", bundleURL.path])
    }

    func testMissingBundleIsRejectedBeforeCallingLdid() {
        let bundleURL = self.workDirectory.appendingPathComponent("Missing.app", isDirectory: true)

        XCTAssertThrowsError(try FakesignPlan(bundleURL: bundleURL, entitlements: nil)) { error in
            guard case FakesignPlan.PlanningError.bundleMissing = error else {
                return XCTFail("expected .bundleMissing, got \(error)")
            }
        }
    }

    func testPreflightCatchesAnEntitlementsFileThatDisappeared() throws {
        let bundleURL = try self.makeBundle()
        let plan = try FakesignPlan(bundleURL: bundleURL, entitlements: Data("<plist/>".utf8))
        defer { plan.discardEntitlementsFile() }

        try FileManager.default.removeItem(at: try XCTUnwrap(plan.entitlementsURL))

        // This is the failure that reached ldid as `errno=2`; now it is caught first, with the
        // path in the message.
        XCTAssertThrowsError(try plan.preflight()) { error in
            guard case FakesignPlan.PlanningError.entitlementsMissing(let path) = error else {
                return XCTFail("expected .entitlementsMissing, got \(error)")
            }
            XCTAssertTrue(path.contains(".altstore-entitlements-"))
        }
    }

    func testJournalDescriptionCarriesThePathsButNotArgvZero() throws {
        let bundleURL = try self.makeBundle()
        let plan = try FakesignPlan(bundleURL: bundleURL, entitlements: nil)

        XCTAssertFalse(plan.journalDescription.hasPrefix("ldid"))
        XCTAssertTrue(plan.journalDescription.contains("-S"))
        XCTAssertTrue(plan.journalDescription.contains(bundleURL.path))
    }
}

// MARK: - Signing context

/// Log 6 (build `2026-11-28-ldid-guard`) reported the sideload-from-Files attempt as
/// `Install failed for LiveContainer: Unclassified failure [installation/AltStore.OperationError 1008]`
/// — `invalidParameters` names nothing. `SigningContextReport` is what the guards throw now.
final class SigningContextReportTests: XCTestCase {

    func testItNamesEveryMissingValue() {
        let report = SigningContextReport(hasApp: true,
                                          hasTeam: false,
                                          hasSession: false,
                                          hasCertificate: false,
                                          hasProvisioningProfiles: false)

        XCTAssertFalse(report.isComplete)
        XCTAssertEqual(report.missing, ["session", "team", "certificate", "provisioning profiles"])
        XCTAssertTrue(report.description.contains("missing: session, team"))
        XCTAssertTrue(report.errorMessage.contains("authentication problem"))
    }

    func testCompleteContextIsQuiet() {
        let report = SigningContextReport(hasApp: true,
                                          hasTeam: true,
                                          hasSession: true,
                                          hasCertificate: true,
                                          hasProvisioningProfiles: true)

        XCTAssertTrue(report.isComplete)
        XCTAssertTrue(report.missing.isEmpty)
        XCTAssertFalse(report.description.contains("missing:"))
    }

    func testTheThrownErrorCarriesTheDomainAndTheList() throws {
        let report = SigningContextReport(hasApp: true,
                                          hasTeam: true,
                                          hasSession: false,
                                          hasCertificate: true,
                                          hasProvisioningProfiles: true)
        let error = report.error

        XCTAssertEqual(error.domain, SigningContextReport.errorDomain)
        XCTAssertEqual(error.userInfo["missing"] as? [String], ["session"])
        XCTAssertTrue(error.localizedDescription.contains("session"))
    }

    /// The whole point: such a failure must land on a rule, not on `unknown.fallback`.
    func testDiagnosisResolvesTheContextError() {
        let report = SigningContextReport(hasApp: true,
                                          hasTeam: true,
                                          hasSession: false,
                                          hasCertificate: true,
                                          hasProvisioningProfiles: true)
        let error = report.error
        let input = FailureInput(domain: error.domain,
                                 code: error.code,
                                 localizedDescription: error.localizedDescription,
                                 stage: .resigning)

        let resolution = DiagnosisRules.resolve(input)
        XCTAssertEqual(resolution.ruleID, "signing.contextIncomplete")
        XCTAssertEqual(resolution.rootCause.stage, .resigning)
        XCTAssertFalse(resolution.rootCause.remediation.isEmpty)
    }

    func testLdidErrnoIsExplainedAsAMissingPath() {
        let input = FailureInput(domain: "AltStore.LocalFakesigner.FakesignError",
                                 code: 2,
                                 localizedDescription: "ldid refused to sign this app: ldid.cpp(1306): _assert(): errno=2",
                                 stage: .installation)
        let resolution = DiagnosisRules.resolve(input)

        XCTAssertEqual(resolution.ruleID, "signing.ldidMissingPath")
        XCTAssertTrue(resolution.rootCause.explanation.contains("ENOENT"))
    }
}
