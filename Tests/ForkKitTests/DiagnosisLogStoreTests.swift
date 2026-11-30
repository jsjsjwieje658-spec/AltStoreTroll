import XCTest
@testable import AltStoreForkKit

final class DiagnosisLogStoreTests: XCTestCase {
    private var directory: URL!

    override func setUpWithError() throws {
        self.directory = FileManager.default.temporaryDirectory
            .appendingPathComponent("DiagnosisLogStoreTests-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: self.directory, withIntermediateDirectories: true)
    }

    override func tearDownWithError() throws {
        try? FileManager.default.removeItem(at: self.directory)
    }

    private func makeReport(description: String = "boom",
                            evidence: [DiagnosisEvidence] = []) -> DiagnosisReport {
        DiagnosisEngine().diagnose(
            FailureInput(domain: DiagnosisRules.altServerErrorDomain,
                         code: 8,
                         localizedDescription: description,
                         stage: .installation,
                         operation: "install",
                         serverErrorCode: 8),
            evidence: evidence
        )
    }

    func testAppendAndLoad() throws {
        let store = DiagnosisLogStore(fileURL: self.directory.appendingPathComponent("diagnosis.jsonl"))
        try store.append(self.makeReport(description: "first"))
        try store.append(self.makeReport(description: "second"))

        let reports = store.loadAll()
        XCTAssertEqual(reports.count, 2)
        XCTAssertEqual(reports.first?.rawDescription, "first")
        XCTAssertEqual(reports.last?.rawDescription, "second")
    }

    func testSensitiveEvidenceIsRedactedBeforeWrite() throws {
        let fileURL = self.directory.appendingPathComponent("diagnosis.jsonl")
        let store = DiagnosisLogStore(fileURL: fileURL)

        try store.append(self.makeReport(evidence: [
            DiagnosisEvidence(key: "X-Apple-I-MD", value: "SECRET-OTP"),
            DiagnosisEvidence(key: "adi.pb", value: "SECRET-ADI"),
            DiagnosisEvidence(key: "profilesDirectory", value: "/var/MobileDevice/ProvisioningProfiles")
        ]))

        let raw = try String(contentsOf: fileURL, encoding: .utf8)
        XCTAssertFalse(raw.contains("SECRET-OTP"))
        XCTAssertFalse(raw.contains("SECRET-ADI"))
        // NOTE: swift-corelibs-foundation on Linux escapes forward slashes in
        // JSON ("\/"), so assert on the decoded value instead of the raw bytes.

        let reports = store.loadAll()
        XCTAssertEqual(reports.first?.evidence.first(where: { $0.key == "X-Apple-I-MD" })?.value,
                       DiagnosisRedactor.mask)
        XCTAssertEqual(reports.first?.evidence.first(where: { $0.key == "profilesDirectory" })?.value,
                       "/var/MobileDevice/ProvisioningProfiles")
    }

    func testEntryCapKeepsNewest() throws {
        let fileURL = self.directory.appendingPathComponent("diagnosis.jsonl")
        let store = DiagnosisLogStore(fileURL: fileURL, limits: .init(maximumEntries: 5, maximumBytes: 10 * 1024 * 1024))

        for index in 0..<12 {
            try store.append(self.makeReport(description: "report-\(index)"))
        }

        let reports = store.loadAll()
        XCTAssertEqual(reports.count, 5)
        XCTAssertEqual(reports.last?.rawDescription, "report-11")
        XCTAssertEqual(reports.first?.rawDescription, "report-7")
    }

    func testCorruptLineDoesNotBreakHistory() throws {
        let fileURL = self.directory.appendingPathComponent("diagnosis.jsonl")
        let store = DiagnosisLogStore(fileURL: fileURL)
        try store.append(self.makeReport(description: "good-1"))

        let handle = try FileHandle(forWritingTo: fileURL)
        try handle.seekToEnd()
        try handle.write(contentsOf: Data("{ this is not json }\n".utf8))
        try handle.close()

        try store.append(self.makeReport(description: "good-2"))

        let reports = store.loadAll()
        XCTAssertEqual(reports.map { $0.rawDescription }, ["good-1", "good-2"])
    }

    func testClearEmptiesStore() throws {
        let fileURL = self.directory.appendingPathComponent("diagnosis.jsonl")
        let store = DiagnosisLogStore(fileURL: fileURL)
        try store.append(self.makeReport())
        store.clear()
        XCTAssertTrue(store.loadAll().isEmpty)
        XCTAssertEqual(store.currentByteCount, 0)
    }

    func testLoadRecentLimitsResult() throws {
        let fileURL = self.directory.appendingPathComponent("diagnosis.jsonl")
        let store = DiagnosisLogStore(fileURL: fileURL)
        for index in 0..<6 { try store.append(self.makeReport(description: "r\(index)")) }
        XCTAssertEqual(store.loadRecent(limit: 2).map { $0.rawDescription }, ["r4", "r5"])
    }

    func testSuccessActionStagesRoundTripThroughStore() throws {
        let fileURL = self.directory.appendingPathComponent("diagnosis.jsonl")
        let store = DiagnosisLogStore(fileURL: fileURL)
        for stage in [DiagnosisStage.jit, .sources, .settings] {
            let cause = DiagnosisCause(id: "success.test",
                                       title: "Succeeded (\(stage.rawValue))",
                                       explanation: "Action completed cleanly.",
                                       remediation: [],
                                       severity: .info,
                                       stage: stage)
            let report = DiagnosisReport(operation: "test",
                                         appName: "Demo",
                                         appBundleIdentifier: "com.example.demo",
                                         stage: stage,
                                         domain: "io.altstore.Diagnosis.Success",
                                         code: 0,
                                         ruleID: "success.test",
                                         summary: "Succeeded",
                                         rootCause: cause,
                                         rawDescription: "Succeeded")
            try store.append(report)
        }
        let loaded = store.loadAll()
        XCTAssertEqual(loaded.map(\.stage), [.jit, .sources, .settings])
        XCTAssertTrue(loaded.allSatisfy { $0.code == 0 && $0.severity == .info })
    }
}

final class DiagnosisRedactorTests: XCTestCase {

    func testMasksSensitiveKeys() {
        XCTAssertEqual(DiagnosisRedactor.redact(key: "X-Apple-I-MD-M", value: "abc"), DiagnosisRedactor.mask)
        XCTAssertEqual(DiagnosisRedactor.redact(key: "password", value: "hunter2"), DiagnosisRedactor.mask)
        XCTAssertEqual(DiagnosisRedactor.redact(key: "dsid", value: "123"), DiagnosisRedactor.mask)
        XCTAssertEqual(DiagnosisRedactor.redact(key: "operation", value: "install"), "install")
    }

    func testTruncatesLongValues() {
        let long = String(repeating: "a", count: 5000)
        let redacted = DiagnosisRedactor.redact(key: "log", value: long)
        XCTAssertLessThan(redacted.count, 5000)
        XCTAssertTrue(redacted.contains("truncated"))
    }

    func testRedactsUserInfoDictionary() {
        let redacted = DiagnosisRedactor.redact(userInfo: [
            "X-Apple-I-MD": "otp",
            "ALTUnderlyingErrorCodeErrorKey": 8
        ])
        XCTAssertEqual(redacted["X-Apple-I-MD"], DiagnosisRedactor.mask)
        XCTAssertEqual(redacted["ALTUnderlyingErrorCodeErrorKey"], "8")
    }
}
