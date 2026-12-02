//
//  KernelProcRoIdentityTests.swift
//  Round 40. A fake kernel shaped like the 2026-12-02 device log
//  (iPhone10,5 / 16.7.16 / 20H392, pid 624, uid 501, cs_flags 0x22003305).
//
//  The point of these tests is the distinction the resolver's log could not make:
//  "the cs_flags offset moved" versus "the cs_flags value disagrees". Both produce
//  "no candidate verified" in the old log; they need different fixes.
//

import XCTest
@testable import AltStoreForkKit

/// Sparse kernel memory with a read log, so "never writes" and "stays in budget" are
/// assertions rather than claims.
final class FakeProcRoKernel: KernelMemoryReading {
    private var words: [UInt64: UInt64] = [:]
    private(set) var readLog: [UInt64] = []
    var refusing: Set<UInt64> = []

    // Anchors, taken from the device log.
    let selfProc: UInt64 = 0xffffffdfec50d640
    let selfTask: UInt64 = 0xffffffdfec50dd70
    let anchor: UInt64   = 0xffffffe0d28b0800     // rw_socket_pcb / inp_list_next
    let procRo: UInt64   = 0xffffffe0b7770000
    let ucred: UInt64    = 0xffffffe0b8880000

    let pid: UInt32 = 624
    let uid: UInt32 = 501
    let csFlags: UInt32 = 0x22003305

    var pProcRo: UInt64 = 0x18
    var pCSFlags: UInt64 = 0x1c
    var pUcred: UInt64 = 0x20
    var crUid: UInt64 = 0x18

    func set64(_ address: UInt64, _ value: UInt64) { words[address & ~7] = value }
    func get64(_ address: UInt64) -> UInt64 { words[address & ~7] ?? 0 }

    /// Write a 32-bit field without disturbing its neighbour.
    func set32(_ address: UInt64, _ value: UInt32) {
        let base = address & ~7
        let old = words[base] ?? 0
        if address % 8 == 0 {
            words[base] = (old & 0xFFFFFFFF00000000) | UInt64(value)
        } else {
            words[base] = (old & 0x00000000FFFFFFFF) | (UInt64(value) << 32)
        }
    }

    func read64(_ address: UInt64) -> UInt64? {
        readLog.append(address)
        if refusing.contains(address & ~7) { return nil }
        return words[address & ~7] ?? 0
    }

    /// A world where proc_ro is exactly where proc_ro.h says it is.
    func populate() {
        set64(selfProc + pProcRo, procRo)
        set64(procRo + 0x00, selfProc)      // pr_proc
        set64(procRo + 0x08, selfTask)      // pr_task
        set64(procRo + 0x10, 0x123456789)   // p_uniqueid
        set32(procRo + pCSFlags, csFlags)
        set64(procRo + pUcred, ucred)
        set32(ucred + crUid, uid)
    }

    /// Simpler explicit config helper, so tests state exactly what they pass.
    func makeConfig(selfTask task: UInt64? = nil, readBudget: Int = 512,
                    anchorOverride: UInt64? = nil, selfProcOverride: UInt64? = nil,
                    priorPProcRo: UInt64 = 0x18) -> KernelProcRoIdentityConfig {
        KernelProcRoIdentityConfig(
            selfProc: selfProcOverride ?? selfProc,
            selfTask: task ?? selfTask,
            pid: pid, uid: uid, csFlags: csFlags,
            anchor: anchorOverride ?? anchor,
            priorPProcRo: priorPProcRo, priorCrUid: crUid, readBudget: readBudget)
    }
}

final class KernelProcRoIdentityTests: XCTestCase {

    private func probe(_ k: FakeProcRoKernel, task: UInt64? = nil,
                       readBudget: Int = 512) -> KernelProcRoIdentityProbe {
        KernelProcRoIdentityProbe(config: k.makeConfig(selfTask: task, readBudget: readBudget),
                                  memory: k)
    }

    // MARK: Identification by the pr_proc anchor (round 41 corrects the pr_task claim)

    func testIdentifiesProcRoByBothBackReferences() {
        let k = FakeProcRoKernel()
        k.populate()
        guard let f = probe(k).run().finding else { return XCTFail("expected identification") }
        XCTAssertEqual(f.procRo, k.procRo)
        XCTAssertEqual(f.pProcRoOffset, 0x18)
        XCTAssertEqual(f.backrefProc, k.selfProc)
        XCTAssertEqual(f.backrefTask, k.selfTask)
        XCTAssertTrue(f.taskBackrefChecked)
        XCTAssertEqual(f.evidence["written"], "none")
    }

    /// The whole reason this probe exists: cs_flags is at the prior offset and matches,
    /// so the object is provably ours even when a resolver elsewhere reported failure.
    func testReportsTheObservedCsFlagsAtThePriorOffset() {
        let k = FakeProcRoKernel()
        k.populate()
        guard let f = probe(k).run().finding else { return XCTFail("no identification") }
        // 0x1c is the HIGH half of the 8-byte word at 0x18 — the dump strides by 8, so
        // this must be extracted from the containing word, not looked up as offset 0x1c.
        XCTAssertEqual(f.observedCSFlags, k.csFlags,
                       "the value at the prior cs_flags offset must be reported")
        XCTAssertTrue(f.csFlagsOffsets.contains(0x1c))
        XCTAssertFalse(f.csFlagsMoved)
    }

    func testAMovedCsFlagsOffsetIsLocatedByValue() {
        let k = FakeProcRoKernel()
        k.populate()
        k.set32(k.procRo + 0x1c, 0)          // clear the prior position
        k.set32(k.procRo + 0x2c, k.csFlags)  // it moved
        let p = probe(k)
        guard let f = p.run().finding else { return XCTFail("no identification") }
        XCTAssertEqual(f.observedCSFlags, 0, "the prior position now holds something else")
        XCTAssertTrue(f.csFlagsOffsets.contains(0x2c))
        XCTAssertTrue(f.csFlagsMoved)
        XCTAssertTrue(p.logLines().contains { $0.contains("MISMATCH") })
    }

    /// The case the old log could not distinguish from a moved offset.
    func testAValueDisagreementIsReportedAsSuch() {
        let k = FakeProcRoKernel()
        k.populate()
        k.set32(k.procRo + 0x1c, 0xdeadbeef)   // a different value entirely
        let p = probe(k)
        guard let f = p.run().finding else { return XCTFail("no identification") }
        XCTAssertEqual(f.observedCSFlags, 0xdeadbeef)
        XCTAssertTrue(f.csFlagsOffsets.isEmpty, "the expected value is nowhere in the object")
        XCTAssertTrue(p.logLines().contains { $0.contains("NOWHERE") })
        XCTAssertTrue(p.logLines().contains { $0.contains("value disagreement, not a moved offset") })
    }

    func testUcredIsLocatedByMatchingCrUid() {
        let k = FakeProcRoKernel()
        k.populate()
        guard let f = probe(k).run().finding else { return XCTFail("no identification") }
        XCTAssertEqual(f.ucred, k.ucred)
        XCTAssertEqual(f.ucredOffset, 0x20)
    }

    func testAPointerWhoseUidDoesNotMatchIsNotAcceptedAsUcred() {
        let k = FakeProcRoKernel()
        k.populate()
        k.set32(k.ucred + k.crUid, 0)   // wrong uid
        guard let f = probe(k).run().finding else { return XCTFail("no identification") }
        XCTAssertNil(f.ucred)
        XCTAssertNil(f.ucredOffset)
    }

    // MARK: Refusals and weaker anchors

    func testRefusesWithoutAnchorsAndReadsNothing() {
        let k = FakeProcRoKernel()
        k.populate()
        let cfg = KernelProcRoIdentityConfig(selfProc: 0, selfTask: k.selfTask, pid: k.pid,
                                             uid: k.uid, csFlags: k.csFlags, anchor: k.anchor)
        let p = KernelProcRoIdentityProbe(config: cfg, memory: k)
        if case .refused = p.run() {} else { XCTFail("must refuse without self_proc") }
        XCTAssertTrue(k.readLog.isEmpty, "a refusal must not touch the kernel")
    }

    func testRefusesANonKernelSelfProc() {
        let k = FakeProcRoKernel()
        k.populate()
        let cfg = k.makeConfig(selfProcOverride: 0x7000000008)
        let p = KernelProcRoIdentityProbe(config: cfg, memory: k)
        if case .refused = p.run() {} else { XCTFail("a non-kernel self_proc must be refused") }
        XCTAssertTrue(k.readLog.isEmpty)
    }

    /// A candidate that points back at our proc but at the WRONG task is not proc_ro.
    ///
    /// Round 41: on a real device this disagreement is only reachable at an offset OTHER
    /// than the one the engine used to derive self_task. At that prior offset the word
    /// being compared IS the word the engine read, so it cannot differ (proc_ro is
    /// read-only). The guard is still correct and still tested — it just is not the
    /// second independent witness round 40 claimed it was.
    func testAnObjectMatchingOnlyPrProcIsRejectedWhenTaskIsKnown() {
        let k = FakeProcRoKernel()
        k.populate()
        k.set64(k.procRo + 0x08, k.selfTask ^ 0x1000)
        let p = probe(k)
        guard case .notIdentified(let reason) = p.run() else {
            return XCTFail("pr_task disagreement must defeat identification")
        }
        XCTAssertTrue(reason.contains("matched pr_proc but not pr_task"), reason)
    }

    func testWithoutSelfTaskOnlyPrProcIsCheckedAndItSaysSo() {
        let k = FakeProcRoKernel()
        k.populate()
        k.set64(k.procRo + 0x08, 0xdeadbeefdeadbeef)   // would fail the task check
        let p = probe(k, task: 0)
        guard let f = p.run().finding else { return XCTFail("pr_proc alone should still identify") }
        XCTAssertFalse(f.taskBackrefChecked)
        XCTAssertEqual(f.evidence["taskBackrefChecked"], "no")
        XCTAssertTrue(p.logLines().contains { $0.contains("pr_proc is the only back-reference checked") })
        XCTAssertFalse(f.taskBackrefIndependent,
                       "no task check at all cannot be an independent task witness")
    }

    func testAWrongPriorProcRoOffsetIsStillFound() {
        let k = FakeProcRoKernel()
        k.pProcRo = 0x30                 // the real field moved
        k.populate()
        let p = probe(k)
        guard let f = p.run().finding else { return XCTFail("the neighbourhood search should find it") }
        XCTAssertEqual(f.procRo, k.procRo)
        XCTAssertEqual(f.pProcRoOffset, 0x30)
    }

    func testAnEmptyWorldIsNotIdentified() {
        let k = FakeProcRoKernel()
        if case .notIdentified = probe(k).run() {} else { XCTFail("empty memory must not identify") }
    }

    // MARK: Round 41 — the task back-reference is circular at the engine's own offset

    /// ke_glue.c derives self_task via task_from_proc(), which reads
    /// *(*(proc + proc_p_ro) + proc_ro_task) — through offset 0x18, the very pointer under
    /// test. So at 0x18 the comparison pr_task == self_task is X == X. It must be reported
    /// as a consistency re-read, never as a second independent witness.
    func testTheTaskBackrefIsNotIndependentAtTheEngineOffset() {
        let k = FakeProcRoKernel()
        k.populate()
        let p = probe(k)
        guard let f = p.run().finding else { return XCTFail("no identification") }
        XCTAssertEqual(f.pProcRoOffset, 0x18)
        XCTAssertTrue(f.taskBackrefChecked, "the word is still re-read")
        XCTAssertFalse(f.taskBackrefIndependent,
                       "at the engine's own offset the task comparison is a tautology")
        XCTAssertEqual(f.evidence["taskBackrefIndependent"], "no (same word the engine read)")
        XCTAssertTrue(p.logLines().contains { $0.contains("NOT independent evidence") })
        XCTAssertTrue(p.logLines().contains { $0.contains("consistency, not independent") })
    }

    /// Reached through a DIFFERENT proc field, the same task pointer IS a second fact:
    /// the engine never read this word to produce self_task.
    func testTheTaskBackrefIsIndependentAtAnotherOffset() {
        let k = FakeProcRoKernel()
        k.pProcRo = 0x30                  // found somewhere the engine did not read
        k.populate()
        let p = probe(k)
        guard let f = p.run().finding else { return XCTFail("no identification") }
        XCTAssertEqual(f.pProcRoOffset, 0x30)
        XCTAssertTrue(f.taskBackrefChecked)
        XCTAssertTrue(f.taskBackrefIndependent,
                      "a different offset makes the task pointer genuine second evidence")
        XCTAssertEqual(f.evidence["taskBackrefIndependent"], "yes")
        XCTAssertTrue(p.logLines().contains { $0.contains("pr_task IS independent here") })
    }

    /// The log must explain WHY it is circular, so a reader of the device log does not
    /// repeat round 40's mistake of counting it as two witnesses.
    func testTheLogExplainsWhyThePriorOffsetCheckIsCircular() {
        let k = FakeProcRoKernel()
        k.populate()
        let p = probe(k)
        guard p.run().finding != nil else { return XCTFail("no identification") }
        let lines = p.logLines()
        XCTAssertTrue(lines.contains { $0.contains("task_from_proc") })
        XCTAssertTrue(lines.contains { $0.contains("read-only, so it cannot disagree") })
        XCTAssertTrue(lines.contains { $0.contains("without touching proc_ro") },
                      "it must name pr_proc as the independent anchor")
    }

    /// pr_proc is independent because find_self_proc() walks
    /// inpcb -> socket -> thread -> thread_ro -> tr_proc and never dereferences proc_ro.
    /// The ucred/uid witness is independent for a different reason: uid comes from
    /// getuid() in userland, not from the kernel walk at all.
    func testTheUcredWitnessIsLabelledIndependentOfTheKernelWalk() {
        let k = FakeProcRoKernel()
        k.populate()
        let p = probe(k)
        guard p.run().finding != nil else { return XCTFail("no identification") }
        XCTAssertTrue(p.logLines().contains { $0.contains("independent of the kernel walk") })
    }

    /// The source offset is configurable, so the claim tracks the engine rather than a
    /// hardcoded 0x18. If the engine ever derives self_task elsewhere, this follows.
    func testTheSourceOffsetIsConfigurableNotHardcoded() {
        let k = FakeProcRoKernel()
        k.pProcRo = 0x30
        k.populate()
        let cfg = KernelProcRoIdentityConfig(
            selfProc: k.selfProc, selfTask: k.selfTask, pid: k.pid, uid: k.uid,
            csFlags: k.csFlags, anchor: k.anchor, priorPProcRo: 0x18, priorCrUid: k.crUid,
            selfTaskSourceOffset: 0x30)     // the engine read THIS offset
        let p = KernelProcRoIdentityProbe(config: cfg, memory: k)
        guard let f = p.run().finding else { return XCTFail("no identification") }
        XCTAssertEqual(f.pProcRoOffset, 0x30)
        XCTAssertFalse(f.taskBackrefIndependent,
                       "circularity is defined by the engine's source offset, not by 0x18")
    }

    // MARK: Safety

    func testItNeverWrites() {
        let k = FakeProcRoKernel()
        k.populate()
        let before = k.get64(k.procRo + 0x18)
        _ = probe(k).run()
        XCTAssertEqual(k.get64(k.procRo + 0x18), before)
        XCTAssertFalse(k.readLog.isEmpty)
    }

    func testTheReadBudgetIsRespected() {
        let k = FakeProcRoKernel()
        k.populate()
        let p = probe(k, readBudget: 12)
        _ = p.run()
        XCTAssertLessThanOrEqual(p.readsPerformed, 12)
        XCTAssertLessThanOrEqual(k.readLog.count, 12)
    }

    func testARefusedReadDoesNotIdentify() {
        let k = FakeProcRoKernel()
        k.populate()
        k.refusing.insert(k.procRo)      // pr_proc unreadable
        if case .identified = probe(k).run() { XCTFail("a refused read must not identify") }
    }

    func testTheDumpCoversTheCredentialFields() {
        let k = FakeProcRoKernel()
        k.populate()
        guard let f = probe(k).run().finding else { return XCTFail("no identification") }
        XCTAssertEqual(f.dump.count, 8, "0x40 bytes at 8-byte stride")
        XCTAssertEqual(f.dump.first?.offset, 0)
        XCTAssertEqual(f.dump.last?.offset, 0x38)
        XCTAssertEqual(f.dump.first { $0.offset == 0x20 }?.value, k.ucred)
    }

    func testLayoutConstantsMatchProcRoHeader() {
        XCTAssertEqual(KernelProcRoLayout.prProc, 0x00)
        XCTAssertEqual(KernelProcRoLayout.prTask, 0x08)
        XCTAssertEqual(KernelProcRoLayout.pUniqueid, 0x10)
        XCTAssertEqual(KernelProcRoLayout.pIdversion, 0x18)
        XCTAssertEqual(KernelProcRoLayout.pCSFlags, 0x1c)
        XCTAssertEqual(KernelProcRoLayout.pUcred, 0x20)
    }

    /// The log must explain the nine-hops-fail illusion, because that is what misled
    /// the reading of the previous device log.
    func testTheLogStatesItIsReadOnly() {
        let k = FakeProcRoKernel()
        k.populate()
        // Read the log of the probe that actually RAN. An earlier version of this test
        // built a second, unrun probe and read its empty log, so it asserted nothing.
        let p = probe(k)
        guard p.run().finding != nil else { return XCTFail("no identification") }
        let lines = p.logLines()
        XCTAssertTrue(lines.contains { $0.contains("READ-ONLY") })
        XCTAssertTrue(lines.contains { $0.contains("nothing written") })
    }
}
