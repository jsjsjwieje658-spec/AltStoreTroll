//
//  CrashJournalBacktraceTests.swift
//  AltStoreForkKitTests
//
//  Build `2026-11-28-2fa-registration` produced four crash reports that all read
//
//      App terminated during "Authentication" | AltStore.UpdatePatrons started |
//      Authentication started | signal 5
//
//  and nothing else: no message on stderr, no stack, no hint. A SIGTRAP with no text is
//  one of a dozen unrelated bugs, so those reports were unactionable. These tests pin the
//  new journal contract — signal number and call stack are first-class — and the words the
//  report uses to explain each signal.
//

import XCTest
@testable import AltStoreForkKit

final class CrashJournalBacktraceTests: XCTestCase {

    private func decode(_ jsonl: String) -> [JournalEntry] {
        JournalAnalysis.decode(Data(jsonl.utf8))
    }

    func testCrashLineCarriesSignalNumber() {
        let entries = self.decode("""
        {"kind":"begin","phase":"Authentication","timestamp":100}
        {"kind":"crash","phase":"Authentication","signo":5}
        """)

        XCTAssertEqual(entries.count, 2)
        XCTAssertEqual(entries.last?.signal, 5)
        // Backwards compatibility: the human-readable detail still mentions it.
        XCTAssertEqual(entries.last?.detail, "signal 5")
    }

    func testBacktraceLineIsParsedIntoFrames() {
        let entries = self.decode("""
        {"kind":"begin","phase":"FetchAppIDs","timestamp":100}
        {"kind":"crash","phase":"FetchAppIDs","signo":5}
        {"kind":"backtrace","phase":"FetchAppIDs","frames":["/AltStore.app/AltStore +0x1a2b4c","/AltStoreCore +0x9f10 sign(:)"]}
        """)

        XCTAssertEqual(entries.count, 3)
        XCTAssertEqual(entries.last?.kind, .backtrace)
        XCTAssertEqual(entries.last?.frames?.count, 2)
    }

    func testUnfinishedPhaseCarriesSignalAndStack() {
        let entries = self.decode("""
        {"kind":"begin","phase":"AltStore.UpdatePatrons","timestamp":100}
        {"kind":"begin","phase":"Authentication","timestamp":110}
        {"kind":"crash","phase":"Authentication","signo":5}
        {"kind":"backtrace","phase":"Authentication","frames":["/AltStore.app/AltStore +0x1a2b4c","/AltStoreCore +0x9f10"]}
        """)

        guard let unfinished = JournalAnalysis.unfinishedPhase(in: entries) else {
            return XCTFail("the crash line must produce an unfinished phase")
        }

        XCTAssertEqual(unfinished.phase, "Authentication")
        XCTAssertTrue(unfinished.diedFromSignal)
        XCTAssertEqual(unfinished.signal, 5)
        XCTAssertEqual(unfinished.backtrace.count, 2)
        XCTAssertEqual(unfinished.backtrace.first, "/AltStore.app/AltStore +0x1a2b4c")
    }

    func testBacktraceLineIsNotTreatedAsAPhase() {
        let entries = self.decode("""
        {"kind":"begin","phase":"Authentication","timestamp":100}
        {"kind":"backtrace","phase":"Authentication","frames":["x"]}
        {"kind":"end","phase":"Authentication","timestamp":120}
        """)

        XCTAssertNil(JournalAnalysis.unfinishedPhase(in: entries))
    }

    func testExplanationNamesTheSignalAndShowsTheStack() {
        let unfinished = JournalAnalysis.UnfinishedPhase(phase: "Authentication",
                                                         startedAt: Date(),
                                                         residentBytes: 60_000_000,
                                                         notes: [],
                                                         diedFromSignal: true,
                                                         signal: 5,
                                                         backtrace: ["/AltStore.app/AltStore +0x1a2b4c", "/AltStoreCore +0x9f10"])

        let text = JournalAnalysis.explain(unfinished)

        XCTAssertTrue(text.contains("SIGTRAP"))
        XCTAssertTrue(text.contains("fatalError"))
        // The old text claimed "exit() or jetsam", which sent every reader the wrong way.
        XCTAssertFalse(text.contains("jetsam"))
        XCTAssertTrue(text.contains("/AltStore.app/AltStore +0x1a2b4c"))
    }

    func testSignalNames() {
        XCTAssertEqual(JournalAnalysis.signalName(5), "SIGTRAP")
        XCTAssertEqual(JournalAnalysis.signalName(6), "SIGABRT")
        XCTAssertEqual(JournalAnalysis.signalName(9), "SIGKILL")
        XCTAssertEqual(JournalAnalysis.signalName(11), "SIGSEGV")
        XCTAssertEqual(JournalAnalysis.signalName(nil), "none")
    }

    func testTrapExplanationIsNotAboutMemory() {
        let text = JournalAnalysis.explainSignal(5)
        XCTAssertTrue(text.contains("fatalError"))
        XCTAssertTrue(text.contains("CheckedContinuation"))
        XCTAssertTrue(text.contains("never a memory-pressure kill"))
    }

    /// `capture` is new (it says whether `_Unwind_Backtrace` or `backtrace()` produced the
    /// frames); older readers must keep parsing such lines, so the key is ignored rather
    /// than rejected.
    func testBacktraceLineWithCaptureFieldStillDecodes() {
        let entries = self.decode("""
        {"kind":"crash","phase":"Installing","signo":5}
        {"kind":"backtrace","phase":"Installing","capture":"unwind","frames":["AltStore +0x1a92c ONE-TIME-INIT","AltStore +0x9fdf0 DownloadAppOperation.init"]}
        """)

        XCTAssertEqual(entries.count, 2)
        XCTAssertEqual(entries.last?.kind, .backtrace)
        XCTAssertEqual(entries.last?.frames?.count, 2)
        XCTAssertEqual(entries.last?.frames?.first, "AltStore +0x1a92c ONE-TIME-INIT")
    }

    /// The `2026-11-28-095910` crash was a force-unwrap inside a `dispatch_once` static
    /// initializer; the explanation has to say so, otherwise the next reader repeats the
    /// "SIGTRAP means AltSign" guess.
    func testTrapExplanationNamesStaticInitializerTraps() {
        let text = JournalAnalysis.explainSignal(5)
        XCTAssertTrue(text.contains("one-time initialization function"))
        XCTAssertTrue(text.contains("_dispatch_once_callout"))
        XCTAssertTrue(text.contains("app-group"))
    }

    func testAbortExplanationMentionsObjCExceptions() {
        XCTAssertTrue(JournalAnalysis.explainSignal(6).contains("Objective-C"))
    }

    func testKillExplanationMentionsJetsam() {
        XCTAssertTrue(JournalAnalysis.explainSignal(9).contains("jetsam"))
    }
}
