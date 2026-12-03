//
//  KernelMacLabelSurveyTests.swift
//  AltStoreForkKitTests — round 47b.
//
//  The survey exists to NAME the Sandbox slot from evidence instead of guessing it.
//  These tests pin the two properties that matter: it can only read, and it never walks
//  past a proc whose proc_ro does not point back at it.
//

import XCTest
@testable import AltStoreForkKit

/// A reader-only fake. It does not conform to KernelMemoryWriting, so "the survey cannot
/// write" is enforced by the type system, not by a promise in a comment.
private final class SurveyKernel: KernelMemoryReading {
    var mem: [UInt64: UInt64] = [:]
    private(set) var readLog: [UInt64] = []
    func read64(_ address: UInt64) -> UInt64? {
        readLog.append(address)
        return mem[address & ~7]
    }
}

final class KernelMacLabelSurveyTests: XCTestCase {

    private let procs: [UInt64] = [0xffffffe198407000, 0xffffffe198408000, 0xffffffe198409000]

    /// Three processes. Slot 0 is set for all of them (AMFI-like); slot 1 is set only for
    /// the first two (Sandbox-like); slots 2 and 3 are empty everywhere. Four slots are
    /// surveyed, not three: MAC_MAX_SLOTS is 3 on iOS but 4 with CONFIG_VNGUARD
    /// (_label.h:70-79), and the survey must cover the upper bound rather than assume.
    private func world(sandboxlessLast: Bool = true) -> SurveyKernel {
        let k = SurveyKernel()
        for (i, p) in procs.enumerated() {
            let ro: UInt64 = 0xffffffe199000000 + UInt64(i) * 0x100
            let cred: UInt64 = 0xffffffe199100000 + UInt64(i) * 0x100
            let label: UInt64 = 0xffffffe199200000 + UInt64(i) * 0x100
            k.mem[p + 0x00] = procs[(i + 1) % procs.count]      // p_list.le_next (circular)
            k.mem[p + 0x18] = ro                                 // p_proc_ro
            k.mem[p + 0x60] = UInt64(100 + i)                    // p_pid
            k.mem[ro + 0x00] = p                                 // pr_proc back-reference
            k.mem[ro + 0x20] = cred                              // p_ucred
            k.mem[cred + 0x78] = label                           // cr_label
            k.mem[label + 0x00] = cred + 0x78                    // l_owner
            k.mem[label + 0x08] = 0xffffffe19a000000 + UInt64(i) // slot 0: always set
            let hasSandbox = !(sandboxlessLast && i == procs.count - 1)
            k.mem[label + 0x10] = hasSandbox ? 0xffffffe19b000000 + UInt64(i) : 0
            k.mem[label + 0x18] = 0                              // slot 2: empty
        }
        return k
    }

    private func survey(_ k: SurveyKernel, maxProcs: Int = 24, budget: Int = 512) -> KernelMacLabelSurvey {
        KernelMacLabelSurvey(config: KernelMacLabelSurveyConfig(selfProc: procs[0],
                                                               maxProcs: maxProcs,
                                                               readBudget: budget),
                             memory: k)
    }

    func testItSeparatesAAlwaysSetSlotFromAVaryingOne() {
        let k = world()
        let r = survey(k).run()
        XCTAssertEqual(r.visited, 3)
        XCTAssertEqual(r.identified, 3)
        XCTAssertEqual(r.slotSet, [3, 2, 0, 0])
        XCTAssertEqual(r.slotEmpty, [0, 1, 3, 3])
        XCTAssertEqual(r.alwaysSetSlots, [0], "a slot set for every process is not the Sandbox candidate")
        XCTAssertEqual(r.varyingSlots, [1], "the varying slot is the candidate")
        XCTAssertTrue(r.summary.contains("not verified"), r.summary)
    }

    func testItReportsNoCandidateWhenNothingVaries() {
        let k = world(sandboxlessLast: false)
        let r = survey(k).run()
        XCTAssertEqual(r.slotSet, [3, 3, 0, 0])
        XCTAssertTrue(r.varyingSlots.isEmpty)
        XCTAssertEqual(r.alwaysSetSlots, [0, 1])
    }

    func testItNeverReadsPastAFailedBackReference() {
        let k = world()
        // Break the SECOND process's back-reference. Its ucred/label must not be read.
        let ro1: UInt64 = 0xffffffe199000100
        k.mem[ro1 + 0x00] = procs[1] + 8
        let before = k.readLog.count
        let r = survey(k).run()
        XCTAssertEqual(r.identified, 2, "the broken proc must not be counted as identified")
        let cred1: UInt64 = 0xffffffe199100100
        XCTAssertFalse(k.readLog[before...].contains(cred1 + 0x78),
                       "it read a label pointer through an unproven proc_ro")
        XCTAssertTrue(r.lines.contains { $0.contains("back-reference did not match") })
    }

    func testItStopsAtTheProcessLimit() {
        let k = world()
        let r = survey(k, maxProcs: 2).run()
        XCTAssertEqual(r.visited, 2)
        XCTAssertEqual(r.identified, 2)
    }

    func testItStaysInsideTheReadBudget() {
        let k = world()
        let r = survey(k, budget: 12).run()
        XCTAssertLessThanOrEqual(r.reads, 12)
        XCTAssertLessThanOrEqual(k.readLog.count, 12)
    }

    func testItDoesNotLoopForeverOnACircularList() {
        let k = world()      // the list is circular by construction
        let r = survey(k).run()
        XCTAssertEqual(r.visited, 3, "it must stop when it comes back to a proc it already saw")
    }

    func testANonKernelSelfProcReadsNothing() {
        let k = SurveyKernel()
        let s = KernelMacLabelSurvey(config: KernelMacLabelSurveyConfig(selfProc: 0x7000000008), memory: k)
        let r = s.run()
        XCTAssertEqual(r.visited, 0)
        XCTAssertTrue(k.readLog.isEmpty)
    }

    func testPidIsReportedSoTheLogIsActionable() {
        let k = world()
        let r = survey(k).run()
        XCTAssertTrue(r.lines.contains { $0.contains("pid 100") }, r.lines.joined(separator: "\n"))
        XCTAssertTrue(r.lines.contains { $0.contains("s1=empty") }, r.lines.joined(separator: "\n"))
    }
}
