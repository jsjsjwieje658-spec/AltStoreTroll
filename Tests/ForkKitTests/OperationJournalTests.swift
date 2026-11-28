//
//  OperationJournalTests.swift
//  ForkKitTests
//
//  The journal is the only mechanism that can report a step in which the app's
//  process was killed (ldid's exit(-1) or jetsam). These tests pin down the part that
//  must never be wrong: which phase an unfinished journal belongs to.
//

import XCTest

@testable import AltStoreForkKit

final class OperationJournalTests: XCTestCase {

    private let base = Date(timeIntervalSince1970: 1_764_000_000)

    private func entry(_ kind: JournalEntry.Kind,
                       _ phase: String,
                       offset: TimeInterval = 0,
                       residentBytes: Int64? = nil,
                       detail: String? = nil) -> JournalEntry {
        JournalEntry(kind: kind,
                     phase: phase,
                     timestamp: self.base.addingTimeInterval(offset),
                     residentBytes: residentBytes,
                     detail: detail)
    }

    // MARK: Round trip

    func testEncodesAndDecodesLineFormat() throws {
        let entries = [
            self.entry(.begin, "download", residentBytes: 120_000_000, detail: "abc123.ipa"),
            self.entry(.note, "download", offset: 3, detail: "62%"),
            self.entry(.end, "download", offset: 9)
        ]

        let encoder = JournalAnalysis.encoder()
        encoder.outputFormatting = []
        var data = Data()
        for entry in entries {
            data.append(try encoder.encode(entry))
            data.append(0x0A)
        }

        let decoded = JournalAnalysis.decode(data)
        XCTAssertEqual(decoded.count, 3)
        XCTAssertEqual(decoded[0].phase, "download")
        XCTAssertEqual(decoded[0].residentBytes, 120_000_000)
        XCTAssertEqual(decoded[0].detail, "abc123.ipa")
        XCTAssertEqual(decoded[0].timestamp.timeIntervalSince1970,
                       self.base.timeIntervalSince1970,
                       accuracy: 0.001)
        XCTAssertEqual(decoded.map(\.kind), [.begin, .note, .end])
    }

    /// A process that dies mid-write leaves a half line; it must be skipped, not fatal.
    func testDecodeSkipsTruncatedTrailingLine() throws {
        let encoder = JournalAnalysis.encoder()
        var data = try encoder.encode(self.entry(.begin, "sign"))
        data.append(0x0A)
        data.append(Data("{\"kind\":\"end\",\"pha".utf8))

        let decoded = JournalAnalysis.decode(data)
        XCTAssertEqual(decoded.count, 1)
        XCTAssertEqual(decoded.first?.phase, "sign")
    }

    /// The signal handler cannot format a timestamp; that line still has to decode.
    func testDecodesCrashLineWithoutTimestamp() {
        let line = Data("{\"kind\":\"crash\",\"phase\":\"sign\",\"signo\":6}\n".utf8)

        let decoded = JournalAnalysis.decode(line)
        XCTAssertEqual(decoded.count, 1)
        XCTAssertEqual(decoded.first?.kind, .crash)
        XCTAssertEqual(decoded.first?.phase, "sign")
        XCTAssertEqual(decoded.first?.detail, "signal 6")
    }

    // MARK: Unfinished phase detection

    func testNoUnfinishedPhaseWhenEveryPhaseEnded() {
        let entries = [
            self.entry(.begin, "download"),
            self.entry(.end, "download", offset: 5),
            self.entry(.begin, "verify"),
            self.entry(.end, "verify", offset: 6)
        ]

        XCTAssertNil(JournalAnalysis.unfinishedPhase(in: entries))
    }

    func testUnfinishedPhaseIsTheOneThatNeverEnded() {
        let entries = [
            self.entry(.begin, "download", residentBytes: 90_000_000),
            self.entry(.end, "download", offset: 5),
            self.entry(.begin, "unzip", offset: 6, residentBytes: 210_000_000),
            self.entry(.note, "unzip", offset: 7, detail: "extracting Payload/App.app")
        ]

        let unfinished = JournalAnalysis.unfinishedPhase(in: entries)
        XCTAssertEqual(unfinished?.phase, "unzip")
        XCTAssertEqual(unfinished?.residentBytes, 210_000_000)
        XCTAssertEqual(unfinished?.notes, ["extracting Payload/App.app"])
        XCTAssertEqual(unfinished?.diedFromSignal, false)
    }

    func testNestedPhaseResolvesToInnermost() {
        let entries = [
            self.entry(.begin, "ResignApp"),
            self.entry(.begin, "sign", offset: 1),
            self.entry(.note, "sign", offset: 2, detail: "resident=340000000")
        ]

        let unfinished = JournalAnalysis.unfinishedPhase(in: entries)
        XCTAssertEqual(unfinished?.phase, "sign", "the innermost open phase is where the process died")
        XCTAssertTrue(unfinished?.notes.contains("ResignApp was also in progress") ?? false)
    }

    func testEndingInnerPhasePopsOnlyThatPhase() {
        let entries = [
            self.entry(.begin, "ResignApp"),
            self.entry(.begin, "sign", offset: 1),
            self.entry(.end, "sign", offset: 2),
            self.entry(.note, "ResignApp", offset: 3)
        ]

        let unfinished = JournalAnalysis.unfinishedPhase(in: entries)
        XCTAssertEqual(unfinished?.phase, "ResignApp")
    }

    func testEndingOuterPhasePopsNestedPhasesToo() {
        // A nested phase that never closed is dropped when its parent closes, so a
        // sloppy bookkeeping mistake cannot produce a phantom crash report later.
        let entries = [
            self.entry(.begin, "ResignApp"),
            self.entry(.begin, "zip", offset: 1),
            self.entry(.end, "ResignApp", offset: 2)
        ]

        XCTAssertNil(JournalAnalysis.unfinishedPhase(in: entries))
    }

    func testCrashEntryMarksTheInnermostPhaseAsSignalDeath() {
        let entries = [
            self.entry(.begin, "ResignApp"),
            self.entry(.begin, "sign", offset: 1, residentBytes: 180_000_000),
            self.entry(.crash, "sign", offset: 30, residentBytes: 182_000_000, detail: "signal 6")
        ]

        let unfinished = JournalAnalysis.unfinishedPhase(in: entries)
        XCTAssertEqual(unfinished?.phase, "sign")
        XCTAssertTrue(unfinished?.diedFromSignal ?? false)
        XCTAssertEqual(unfinished?.residentBytes, 182_000_000)
        XCTAssertTrue(unfinished?.notes.contains("signal 6") ?? false)
    }

    func testCrashEntryWithoutAnyBeginStillReportsAPhase() {
        let entries = [self.entry(.crash, "install", detail: "signal 9")]

        let unfinished = JournalAnalysis.unfinishedPhase(in: entries)
        XCTAssertEqual(unfinished?.phase, "install")
        XCTAssertTrue(unfinished?.diedFromSignal ?? false)
    }

    // MARK: Presentation

    func testExplainNamesThePhaseAndDistinguishesExit() {
        let unfinished = JournalAnalysis.UnfinishedPhase(phase: "sign",
                                                        startedAt: self.base,
                                                        residentBytes: 400 * 1024 * 1024,
                                                        notes: [],
                                                        diedFromSignal: false)

        let text = JournalAnalysis.explain(unfinished, now: self.base.addingTimeInterval(30))
        XCTAssertTrue(text.contains("\"sign\""))
        XCTAssertTrue(text.contains("30 seconds"))
        XCTAssertTrue(text.contains("exit()"))
        XCTAssertTrue(text.contains("jetsam"))
        XCTAssertTrue(text.contains("400"))
    }

    func testExplainMentionsSignalWhenKnown() {
        let unfinished = JournalAnalysis.UnfinishedPhase(phase: "zip",
                                                        startedAt: self.base,
                                                        residentBytes: nil,
                                                        notes: [],
                                                        diedFromSignal: true)
        let text = JournalAnalysis.explain(unfinished, now: self.base.addingTimeInterval(3))
        XCTAssertTrue(text.contains("crash signal"))
        XCTAssertTrue(text.contains("unknown"), "memory is unknown when the handler could not read it")
    }

    // MARK: Stage mapping

    func testStageMappingCoversEveryPipelineStep() {
        XCTAssertEqual(JournalAnalysis.stage(forPhase: "download"), .download)
        XCTAssertEqual(JournalAnalysis.stage(forPhase: "unzip"), .download)
        XCTAssertEqual(JournalAnalysis.stage(forPhase: "verify"), .verification)
        XCTAssertEqual(JournalAnalysis.stage(forPhase: "hash"), .verification)
        XCTAssertEqual(JournalAnalysis.stage(forPhase: "anisette"), .anisette)
        XCTAssertEqual(JournalAnalysis.stage(forPhase: "auth"), .authentication)
        XCTAssertEqual(JournalAnalysis.stage(forPhase: "profiles-write"), .provisioningProfile)
        XCTAssertEqual(JournalAnalysis.stage(forPhase: "sign"), .resigning)
        XCTAssertEqual(JournalAnalysis.stage(forPhase: "zip"), .resigning)
        XCTAssertEqual(JournalAnalysis.stage(forPhase: "send"), .transport)
        XCTAssertEqual(JournalAnalysis.stage(forPhase: "install"), .installation)
        XCTAssertEqual(JournalAnalysis.stage(forPhase: "self-install"), .selfInstallation)
        XCTAssertEqual(JournalAnalysis.stage(forPhase: "mystery"), .unknown)
    }
}
