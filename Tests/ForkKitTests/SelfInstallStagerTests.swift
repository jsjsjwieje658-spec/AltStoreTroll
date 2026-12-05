import XCTest
@testable import AltStoreForkKit

final class SelfInstallStagerTests: XCTestCase {
    private var root: URL!
    private var staging: URL!

    override func setUpWithError() throws {
        self.root = FileManager.default.temporaryDirectory
            .appendingPathComponent("SelfInstallStagerTests-\(UUID().uuidString)", isDirectory: true)
        self.staging = self.root.appendingPathComponent("staging", isDirectory: true)
        try FileManager.default.createDirectory(at: self.root, withIntermediateDirectories: true)
    }

    override func tearDownWithError() throws {
        try? FileManager.default.removeItem(at: self.root)
    }

    private func makeIPA(name: String = "AltStore.ipa", bytes: Int = 1024) throws -> URL {
        let url = self.root.appendingPathComponent(name)
        try Data(repeating: 0x41, count: bytes).write(to: url)
        return url
    }

    func testStageCopiesWithUniqueName() throws {
        let source = try self.makeIPA()
        let stager = SelfInstallStager(stagingDirectory: self.staging)

        let first = try stager.stage(source)
        let second = try stager.stage(source)

        XCTAssertNotEqual(first, second)
        XCTAssertTrue(FileManager.default.fileExists(atPath: first.path))
        XCTAssertEqual(try Data(contentsOf: first).count, 1024)
        XCTAssertTrue(first.lastPathComponent.hasPrefix("AltStore-"))
        XCTAssertEqual(first.pathExtension, "ipa")
    }

    func testEmptyFileIsRejected() throws {
        let source = try self.makeIPA(name: "empty.ipa", bytes: 0)
        let stager = SelfInstallStager(stagingDirectory: self.staging)
        XCTAssertThrowsError(try stager.stage(source)) { error in
            XCTAssertEqual(error as? SelfInstallStager.StagingError, .emptyFile)
        }
    }

    func testDirectoryIsRejected() throws {
        let directory = self.root.appendingPathComponent("not-a-file.ipa", isDirectory: true)
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)

        let stager = SelfInstallStager(stagingDirectory: self.staging)
        XCTAssertThrowsError(try stager.stage(directory)) { error in
            XCTAssertEqual(error as? SelfInstallStager.StagingError, .notARegularFile)
        }
    }

    func testTooLargeIsRejected() throws {
        let source = try self.makeIPA()
        let policy = SelfInstallStager.Policy(maximumSizeBytes: 10)
        let stager = SelfInstallStager(stagingDirectory: self.staging, policy: policy)

        XCTAssertThrowsError(try stager.stage(source)) { error in
            XCTAssertEqual(error as? SelfInstallStager.StagingError, .tooLarge)
        }
    }

    func testStaleFilesAreRemovedButFreshOnesKept() throws {
        try FileManager.default.createDirectory(at: self.staging, withIntermediateDirectories: true)

        let stager = SelfInstallStager(stagingDirectory: self.staging)
        let fresh = self.staging.appendingPathComponent("AltStore-fresh.ipa")
        let stale = self.staging.appendingPathComponent("AltStore-stale.ipa")
        let unrelated = self.staging.appendingPathComponent("keep-me.txt")

        try Data([1]).write(to: fresh)
        try Data([1]).write(to: stale)
        try Data([1]).write(to: unrelated)

        try FileManager.default.setAttributes(
            [.modificationDate: Date().addingTimeInterval(-48 * 60 * 60)],
            ofItemAtPath: stale.path
        )

        let removed = stager.removeStaleFiles()
        XCTAssertEqual(removed.map { $0.lastPathComponent }, ["AltStore-stale.ipa"])
        XCTAssertTrue(FileManager.default.fileExists(atPath: fresh.path))
        XCTAssertTrue(FileManager.default.fileExists(atPath: unrelated.path))
    }

    func testStagedFileCount() throws {
        let source = try self.makeIPA()
        let stager = SelfInstallStager(stagingDirectory: self.staging)
        XCTAssertEqual(stager.stagedFileCount, 0)
        _ = try stager.stage(source)
        _ = try stager.stage(source)
        XCTAssertEqual(stager.stagedFileCount, 2)
    }
}
