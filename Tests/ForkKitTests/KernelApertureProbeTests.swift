//
//  KernelApertureProbeTests.swift
//  Round 39. A fake kernel with real page tables, so the READ-ONLY aperture probe can be
//  exercised without a device — including the two defects I found in my own first draft.
//
//  The addresses are shaped like the reporting device's log (iPhone10,5 / 16.7.16):
//  kernel VAs with the top 24 bits set, 16 KiB pages, zone objects near each other.
//

import XCTest
@testable import AltStoreForkKit

/// Sparse kernel memory with a `readLog`, so "it never writes" and "it stays in budget"
/// are assertions rather than claims.
final class FakeApertureKernel: KernelMemoryReading {
    private var words: [UInt64: UInt64] = [:]
    private(set) var readLog: [UInt64] = []
    var refusing: Set<UInt64> = []

    // Anchors, shaped like the device log.
    let selfTask: UInt64   = 0xffffffe198406000
    let kernelTask: UInt64 = 0xffffffe198400000
    let selfPmap: UInt64   = 0xffffffe198500000
    let kernelPmap: UInt64 = 0xffffffe198501000
    let selfMap: UInt64    = 0xffffffe198700000
    let kernelMap: UInt64  = 0xffffffe198701000
    let selfProc: UInt64   = 0xffffffe198407000
    /// Page offset 0x40, so preserving the offset is actually tested.
    let selfProcRo: UInt64 = 0xffffffe198600040

    // Aperture: VA = PA + bias.
    let apertureBase: UInt64 = 0xffffffe000000000
    let firstPhys: UInt64    = 0x800000000
    var bias: UInt64 { apertureBase - firstPhys }

    let selfRootPA: UInt64   = 0x811000000
    let kernelRootPA: UInt64 = 0x810000000
    let l1PA: UInt64         = 0x810004000
    let l2PA: UInt64         = 0x810008000
    let l3PA: UInt64         = 0x81000c000
    /// The physical page backing proc_ro.
    let procRoPagePA: UInt64 = 0x820000000

    var taskMapOff: UInt64 = 0x28
    var vmMapPmapOff: UInt64 = 0x20
    var taskTasksOff: UInt64 = 0x38

    func set64(_ address: UInt64, _ value: UInt64) { words[address & ~7] = value }
    func get64(_ address: UInt64) -> UInt64 { words[address & ~7] ?? 0 }
    func va(_ pa: UInt64) -> UInt64 { pa + bias }

    func read64(_ address: UInt64) -> UInt64? {
        readLog.append(address)
        if refusing.contains(address & ~7) { return nil }
        return words[address & ~7] ?? 0
    }

    var aliasOfProcRo: UInt64 { va(procRoPagePA) + (selfProcRo & 0x3FFF) }
    /// What the OLD, buggy walk would have produced by stopping at L2.
    var aliasIfStoppedAtL2: UInt64 { va(l3PA) + (selfProcRo & 0x3FFF) }

    /// ROUND 50. Which geometry this world is built for, and how far into its page the root
    /// sits. The default mirrors the reporting device: a 64-byte sub-page root at offset
    /// 0x34c0, addressed by a THREE-bit L1 index (proc_reg.h:1203).
    private(set) var geometry: KernelApertureWalkGeometry = .subPageL1_16k
    private(set) var rootPageOffset: UInt64 = 0x34c0

    var kernelRootVA: UInt64 { va(kernelRootPA) + rootPageOffset }
    /// The address round 49 read: an 11-bit index walked clean off the root's page.
    var round49WrongSlot: UInt64 { kernelRootVA + ((selfProcRo >> 36) & 0x7FF) * 8 }

    /// Build a consistent world: two tasks in a circular list, our pmap root zeroed (as
    /// XNU does), and an L1→L2→L3 walk under the kernel pmap — XNU's native 16 KiB root is
    /// L1 (pmap.c:250), NOT L0.
    func populate(kernelRootWorks: Bool = true, aliasWord: UInt64? = nil,
                  geometry: KernelApertureWalkGeometry = .subPageL1_16k) {
        self.geometry = geometry
        self.rootPageOffset = geometry == .subPageL1_16k ? 0x34c0 : 0
        // proc_ro.pr_proc — the known backref, through the zone VA.
        set64(selfProcRo, selfProc)

        // Our own pmap root pair: the bias calibration source.
        // ttep = ml_static_vtop(tte) keeps the page offset, so tte - ttep is still the bias.
        set64(selfPmap + 0x00, va(selfRootPA) + rootPageOffset)
        set64(selfPmap + 0x08, selfRootPA + rootPageOffset)
        // User root is zeroed (pmap.c:2951-2953) — leave every entry 0.

        // task.map → vm_map.pmap
        set64(selfTask + taskMapOff, selfMap)
        set64(selfMap + vmMapPmapOff, selfPmap)
        set64(kernelTask + taskMapOff, kernelMap)
        set64(kernelMap + vmMapPmapOff, kernelPmap)

        // task.tasks: a two-element circular list, so next.prev == self holds.
        set64(selfTask + taskTasksOff, kernelTask)
        set64(selfTask + taskTasksOff + 8, kernelTask)
        set64(kernelTask + taskTasksOff, selfTask)
        set64(kernelTask + taskTasksOff + 8, selfTask)

        // Kernel pmap root pair + the page tables.
        set64(kernelPmap + 0x00, kernelRootVA)
        set64(kernelPmap + 0x08, kernelRootPA + rootPageOffset)

        let l1i = geometry.rootIndex(for: selfProcRo)
        let l2i = (selfProcRo >> 25) & geometry.indexMasks[2]
        let l3i = (selfProcRo >> 14) & geometry.indexMasks[3]

        // The root IS the L1 table, so its entries point at L2 tables.
        set64(kernelRootVA + l1i * 8, l2PA | 0x3)   // valid | table
        set64(va(l2PA) + l2i * 8, l3PA | 0x3)
        set64(va(l3PA) + l3i * 8, procRoPagePA | 0x3)   // leaf PTE

        // The aperture alias reads back the same storage.
        set64(aliasOfProcRo, aliasWord ?? selfProc)

        if !kernelRootWorks {
            set64(kernelRootVA + l1i * 8, 0)
        }
    }

    func config(readBudget: Int = 2048, maxTasks: Int = 48,
                readLowglo: Bool = false) -> KernelApertureConfig {
        KernelApertureConfig(selfTask: selfTask, selfPmap: selfPmap, selfProc: selfProc,
                             selfProcRo: selfProcRo, readBudget: readBudget,
                             maxTasks: maxTasks, readLowglo: readLowglo)
    }

    /// Install a valid lowglo block whose aperture description yields `agreesBias`.
    func populateLowglo(base: UInt64, agreesBias: Bool) {
        set64(base + 0x2080, 0xC0DEC0DE)
        set64(base + 0x20C8, 14)
        set64(base + 0x20D0, firstPhys)
        set64(base + 0x20D8, firstPhys + 0x400000000)
        set64(base + 0x20E0, agreesBias ? apertureBase : apertureBase + 0x4000)
        set64(base + 0x20E8, apertureBase + 0x400000000)
    }
}

final class KernelApertureProbeTests: XCTestCase {

    private func probe(_ k: FakeApertureKernel, readBudget: Int = 2048,
                       maxTasks: Int = 48, readLowglo: Bool = false) -> KernelApertureProbe {
        KernelApertureProbe(config: k.config(readBudget: readBudget, maxTasks: maxTasks,
                                             readLowglo: readLowglo), memory: k)
    }

    // MARK: The happy path — and the L3 regression

    /// This pins the defect in my first draft: the walk used `startLevel..<3` and treated
    /// L2 as the leaf, so it returned the L3 TABLE address masked as a PTE and never read
    /// the real PTE. With that bug the alias would be `aliasIfStoppedAtL2`, whose contents
    /// are a PTE value, not self_proc — so the proof would fail and this test would not pass.
    func testProvesTheAliasThroughAFullFourLevelWalk() {
        let k = FakeApertureKernel()
        k.populate()
        let p = probe(k)
        guard let f = p.run().finding else {
            return XCTFail("expected a proven translation, got \(p.run())")
        }
        XCTAssertEqual(f.procRoPagePA, k.procRoPagePA, "must read the L3 PTE, not stop at L2")
        XCTAssertNotEqual(f.alias, k.aliasIfStoppedAtL2, "the L2-stop bug must not reproduce")
        XCTAssertEqual(f.alias, k.aliasOfProcRo)
        XCTAssertEqual(f.bias, k.bias)
        XCTAssertEqual(f.kernelPmap, k.kernelPmap)
        XCTAssertEqual(f.kernelTask, k.kernelTask)
        XCTAssertEqual(f.provenBackref, k.selfProc)
        XCTAssertEqual(f.geometry, .subPageL1_16k, "the proof must name the geometry it used")
        XCTAssertFalse(k.readLog.contains(k.round49WrongSlot),
                       "must never read the out-of-page slot round 49 read")
    }

    func testThePageOffsetIsPreserved() {
        let k = FakeApertureKernel()
        k.populate()
        guard let f = probe(k).run().finding else { return XCTFail("no proof") }
        XCTAssertEqual(f.alias & 0x3FFF, k.selfProcRo & 0x3FFF)
        XCTAssertNotEqual(f.alias, k.selfProcRo, "the alias must be a DIFFERENT address")
    }

    func testEvidenceSaysNothingWasWritten() {
        let k = FakeApertureKernel()
        k.populate()
        let p = probe(k)
        guard let f = p.run().finding else { return XCTFail("no proof") }
        XCTAssertEqual(f.evidence["written"], "none")
        XCTAssertTrue(p.logLines().contains { $0.contains("nothing written") })
        XCTAssertTrue(p.logLines().contains { $0.contains("READ-ONLY") })
    }

    /// The protocol has no write method at all, so "never writes" is structural. Assert the
    /// observable consequence too: every address touched was a read, and the aliased word
    /// in the fake is unchanged.
    func testTheAliasedWordIsUntouched() {
        let k = FakeApertureKernel()
        k.populate()
        _ = probe(k).run()
        XCTAssertEqual(k.get64(k.aliasOfProcRo), k.selfProc)
        XCTAssertEqual(k.get64(k.selfProcRo), k.selfProc)
        XCTAssertFalse(k.readLog.isEmpty)
    }

    // MARK: Refusals — no kernel read at all

    func testRefusesWhenAnAnchorIsMissing() {
        let k = FakeApertureKernel()
        k.populate()
        let cfg = KernelApertureConfig(selfTask: 0, selfPmap: k.selfPmap,
                                       selfProc: k.selfProc, selfProcRo: k.selfProcRo)
        let p = KernelApertureProbe(config: cfg, memory: k)
        XCTAssertEqual(p.run(), .refused(reason: "the engine did not establish self_task / self_pmap / "
                                               + "self_proc / proc_ro, so there is nothing to anchor a proof to"))
        XCTAssertTrue(k.readLog.isEmpty, "a refusal must not touch the kernel")
    }

    func testRefusesANonKernelAnchor() {
        let k = FakeApertureKernel()
        k.populate()
        // The address from the user's panic log: not a kernel VA.
        let cfg = KernelApertureConfig(selfTask: k.selfTask, selfPmap: k.selfPmap,
                                       selfProc: k.selfProc, selfProcRo: 0x7000000008)
        let p = KernelApertureProbe(config: cfg, memory: k)
        if case .refused = p.run() {} else { XCTFail("a non-kernel anchor must be refused") }
        XCTAssertTrue(k.readLog.isEmpty)
    }

    // MARK: The anchor and the proof

    func testRefusesToTranslateAProcRoThatIsNotOurs() {
        let k = FakeApertureKernel()
        k.populate()
        k.set64(k.selfProcRo, k.selfProc ^ 0x1000)   // wrong backref
        let p = probe(k)
        guard case .unproven(let reason) = p.run() else { return XCTFail("must be unproven") }
        XCTAssertTrue(reason.contains("proc_ro is not ours"), reason)
    }

    func testASingleDifferingBitInTheAliasDefeatsTheProof() {
        let k = FakeApertureKernel()
        k.populate(aliasWord: k.selfProc ^ 1)
        let p = probe(k)
        guard case .unproven = p.run() else { return XCTFail("a mismatching read-back must not prove") }
    }

    func testAZeroAliasReadIsNotProof() {
        let k = FakeApertureKernel()
        k.populate(aliasWord: 0)
        if case .proven = probe(k).run() { XCTFail("a zero alias read must never prove") }
    }

    func testARefusedAliasReadIsNotProof() {
        let k = FakeApertureKernel()
        k.populate()
        k.refusing.insert(k.aliasOfProcRo & ~7)
        if case .proven = probe(k).run() { XCTFail("a refused read must never prove") }
    }

    // MARK: Bias calibration

    func testUnalignedRootPairIsRejected() {
        let k = FakeApertureKernel()
        k.populate()
        k.set64(k.selfPmap + 0x08, k.selfRootPA + 8)   // PA no longer page-aligned
        let p = probe(k)
        guard case .unproven(let reason) = p.run() else { return XCTFail("must be unproven") }
        XCTAssertTrue(reason.contains("bias"), reason)
    }

    func testInvertedRootPairIsRejected() {
        let k = FakeApertureKernel()
        k.populate()
        k.set64(k.selfPmap + 0x00, k.selfRootPA)          // VA below PA
        k.set64(k.selfPmap + 0x08, k.va(k.selfRootPA))
        if case .proven = probe(k).run() { XCTFail("an inverted pair must not calibrate") }
    }

    func testTheBiasLimitationIsStatedInTheLog() {
        let k = FakeApertureKernel()
        k.populate()
        let p = probe(k)
        _ = p.run()
        XCTAssertTrue(p.logLines().contains { $0.contains("LIMITATION") },
                      "an aligned-but-wrong pair passes structure; the log must say so")
    }

    // MARK: Offset discovery is verified, not trusted

    func testOffsetsAreDiscoveredEvenWhenThePriorsAreWrong() {
        let k = FakeApertureKernel()
        k.taskMapOff = 0x30
        k.vmMapPmapOff = 0x28
        k.taskTasksOff = 0x48
        k.populate()
        guard let f = probe(k).run().finding else { return XCTFail("shifted offsets must still be found") }
        XCTAssertEqual(f.taskMapOffset, 0x30)
        XCTAssertEqual(f.vmMapPmapOffset, 0x28)
        XCTAssertEqual(f.taskTasksOffset, 0x48)
    }

    /// ROUND 48: superseded, same reasoning as
    /// testAnInconsistentSelfPmapDoesNotBlockAGenuineProof. A wrong self_pmap is the DEVICE's
    /// actual condition; it must not veto a proof the page table genuinely supplies.
    func testAWrongSelfPmapStillLetsTheProofChooseTheBias() {
        let k = FakeApertureKernel()
        k.populate()
        k.set64(k.selfMap + k.vmMapPmapOff, k.kernelPmap)   // wrong pmap
        let p = probe(k)
        guard let f = p.run().finding else {
            return XCTFail("the proof, not self_pmap, decides\n"
                         + p.logLines().joined(separator: "\n"))
        }
        XCTAssertEqual(f.bias, k.bias)
        XCTAssertEqual(f.alias, k.aliasOfProcRo)
        XCTAssertEqual(f.provenBackref, k.selfProc)
    }

    func testNoProofWhenTheListInvariantFails() {
        let k = FakeApertureKernel()
        k.populate()
        // Break next.prev == self.
        k.set64(k.kernelTask + k.taskTasksOff + 8, k.selfTask ^ 0x8000)
        let p = probe(k)
        guard case .unproven(let reason) = p.run() else { return XCTFail("must be unproven") }
        XCTAssertTrue(reason.contains("task.tasks"), reason)
    }

    // MARK: Only the kernel root can complete the walk

    func testAUserRootAloneCannotProveAnything() {
        let k = FakeApertureKernel()
        k.populate(kernelRootWorks: false)
        if case .proven = probe(k).run() { XCTFail("a zeroed kernel root must not prove") }
    }

    func testACyclicTaskListTerminates() {
        let k = FakeApertureKernel()
        k.populate(kernelRootWorks: false)
        let p = probe(k, maxTasks: 6)
        if case .proven = p.run() { XCTFail("must be unproven") }
        XCTAssertLessThanOrEqual(p.readsPerformed, 2048)
    }

    // MARK: Budget

    func testTheReadBudgetIsRespected() {
        let k = FakeApertureKernel()
        k.populate()
        let p = probe(k, readBudget: 12)
        _ = p.run()
        XCTAssertLessThanOrEqual(p.readsPerformed, 12)
        XCTAssertLessThanOrEqual(k.readLog.count, 12)
    }

    func testExhaustedBudgetIsUnprovenNotProven() {
        let k = FakeApertureKernel()
        k.populate()
        if case .proven = probe(k, readBudget: 4).run() {
            XCTFail("an exhausted budget must not produce a proof")
        }
    }

    // MARK: lowglo is opt-in

    func testLowgloIsSkippedByDefault() {
        let k = FakeApertureKernel()
        k.populate()
        let p = probe(k)
        guard let f = p.run().finding else { return XCTFail("no proof") }
        XCTAssertNil(f.lowgloAgreed, "lowglo must not be read unless asked for")
        XCTAssertTrue(p.logLines().contains { $0.contains("lowglo: skipped (opt-in)") })
    }

    func testLowgloAgreementIsReported() {
        let k = FakeApertureKernel()
        k.populate()
        k.populateLowglo(base: 0xfffffff000000000, agreesBias: true)
        guard let f = probe(k, readLowglo: true).run().finding else { return XCTFail("no proof") }
        XCTAssertEqual(f.lowgloAgreed, true)
        XCTAssertEqual(f.evidence["lowgloAgreed"], "yes")
    }

    func testLowgloDisagreementRefusesEverything() {
        let k = FakeApertureKernel()
        k.populate()
        k.populateLowglo(base: 0xfffffff000000000, agreesBias: false)
        let p = probe(k, readLowglo: true)
        guard case .unproven(let reason) = p.run() else {
            return XCTFail("disagreeing sources must refuse")
        }
        XCTAssertTrue(reason.contains("disagree"), reason)
    }

    func testTheLargeMemoryBaseIsAlsoTried() {
        let k = FakeApertureKernel()
        k.populate()
        k.populateLowglo(base: 0xfffffe0000000000, agreesBias: true)
        guard let f = probe(k, readLowglo: true).run().finding else { return XCTFail("no proof") }
        XCTAssertEqual(f.lowgloAgreed, true)
    }

    func testThe16KAliasBaseIsAlsoTried() {
        let k = FakeApertureKernel()
        k.populate()
        k.populateLowglo(base: 0xfffffff000000000 + 0x4000, agreesBias: true)
        guard let f = probe(k, readLowglo: true).run().finding else { return XCTFail("no proof") }
        XCTAssertEqual(f.lowgloAgreed, true)
    }

    func testAWrongLowgloMagicIsNotAccepted() {
        let k = FakeApertureKernel()
        k.populate()
        k.populateLowglo(base: 0xfffffff000000000, agreesBias: true)
        k.set64(0xfffffff000000000 + 0x2080, 0xDEADBEEF)
        let p = probe(k, readLowglo: true)
        guard case .unproven = p.run() else { return XCTFail("a bad magic must not validate lowglo") }
    }

    // MARK: Constants

    // MARK: The 16K low-bit precondition (round 39 follow-up)

    /// A table descriptor with bits 12-13 set points 0x1000/0x2000 into the WRONG page. The
    /// walk must refuse the descriptor itself, not merely hope the wrong page is unmapped.
    ///
    /// This test is built so that the misaligned page contains a WORKING leaf PTE: without
    /// the guard the walk completes, the alias reads back self_proc, and the probe PROVES a
    /// translation it reached through a malformed descriptor. That is what makes the test
    /// non-vacuous — an earlier version of it left the wrong page empty, so it passed with
    /// the guard removed and asserted nothing.
    func testAMisalignedTableDescriptorIsNeverDereferenced() {
        for dirty: UInt64 in [0x1000, 0x2000] {
            let k = FakeApertureKernel()
            k.populate()
            let l2i = (k.selfProcRo >> 25) & 0x7FF
            let l3i = (k.selfProcRo >> 14) & 0x7FF
            let descriptorAddr = k.va(k.l2PA) + l2i * 8
            k.set64(descriptorAddr, k.get64(descriptorAddr) | dirty)

            // Plant a valid leaf in the wrong page, so only the guard can stop this.
            let wrongTableVA = k.va(k.l3PA) + dirty
            k.set64(wrongTableVA + l3i * 8, k.procRoPagePA | 0x3)

            let p = probe(k)
            if case .proven = p.run() {
                XCTFail("a descriptor with low bits 0x\(String(dirty, radix: 16)) must not prove")
            }
            XCTAssertFalse(k.readLog.contains { $0 >= wrongTableVA && $0 < wrongTableVA + 0x4000 },
                           "the wrong page must never be read (low bits 0x\(String(dirty, radix: 16)))")
        }
    }

    /// A malformed leaf must not yield a translation either. Two layers enforce this: the
    /// walk checks bits 12-13, and the caller independently requires a page-aligned PA.
    /// They are equivalent for a leaf (the mask already clears bits 0-11), so this pins the
    /// OUTCOME as a regression; the extraction math itself is pinned non-vacuously in C.
    func testALeafPTEWithDirtyLowBitsIsRefused() {
        for dirty: UInt64 in [0x1000, 0x2000, 0x3000] {
            let k = FakeApertureKernel()
            k.populate()
            let l3i = (k.selfProcRo >> 14) & 0x7FF
            let leafAddr = k.va(k.l3PA) + l3i * 8
            k.set64(leafAddr, k.get64(leafAddr) | dirty)
            // The alias still holds the right value, so a missing check would prove.
            if case .proven = probe(k).run() {
                XCTFail("a leaf PTE with low bits 0x\(String(dirty, radix: 16)) set must not prove")
            }
        }
    }

    /// The guards must not reject well-formed entries.
    func testCleanDescriptorsStillProve() {
        let k = FakeApertureKernel()
        k.populate()
        XCTAssertEqual(probe(k).run().finding?.procRoPagePA, k.procRoPagePA)
    }

    func testArchitecturalConstants() {
        XCTAssertEqual(KernelApertureConstants.pmapTTE, 0x00)
        XCTAssertEqual(KernelApertureConstants.pmapTTEP, 0x08)
        XCTAssertEqual(KernelApertureConstants.procRoBackref, 0x00)
        XCTAssertEqual(KernelApertureConstants.pageShift, 14)
        XCTAssertEqual(KernelApertureConstants.pageSize, 0x4000)
        XCTAssertEqual(KernelApertureConstants.levelShifts, [47, 36, 25, 14])
        XCTAssertEqual(KernelApertureConstants.tteTableMask, 0x0000fffffffff000)
        XCTAssertEqual(KernelApertureConstants.pteMask, 0x0000fffffffff000)
        XCTAssertEqual(KernelApertureConstants.pte16KLowBits, 0x3000)
        XCTAssertEqual(KernelApertureConstants.pteTypeValid, 0x3)
        XCTAssertEqual(KernelApertureConstants.lowgloLayoutMagic, 0xC0DEC0DE)
        XCTAssertEqual(KernelApertureConstants.lowgloBaseNormal, 0xfffffff000000000)
        XCTAssertEqual(KernelApertureConstants.lowgloBaseLarge, 0xfffffe0000000000)
        XCTAssertEqual(KernelApertureConstants.lowgloAliasOffset, 0x4000)
        XCTAssertEqual(KernelApertureConstants.lowgloOffPhysMapBase, 0x20E0)
        XCTAssertEqual(KernelApertureConstants.lowgloOffVmFirstPhys, 0x20D0)
    }
}
// MARK: - Round 43: the engine's own map path is not evidence
//
// ke_glue.c produces self_pmap with pmap_from_task(): *(*(task + task_map) + 0x40),
// task_map = 0x28 (utils.c, in the "same for all" block), 0x40 hardcoded in kmem.c.
// discoverMapOffsets() accepts a pair when re-reading it yields cfg.selfPmap, and that
// pair is inside the candidate set — so it matches BY CONSTRUCTION. Round 42 pinned the
// resolver's anchor premise but swept past this one. These tests pin the honest reading.
extension KernelApertureProbeTests {

    private func probe43(_ k: FakeApertureKernel) -> KernelApertureProbe {
        KernelApertureProbe(config: k.config(), memory: k)
    }

    /// The engine's constants must be what the config claims, or the independence test
    /// below would compare against the wrong pair and quietly pass.
    func testTheConfigDefaultsMatchHowTheEngineActuallyReadSelfPmap() {
        let k = FakeApertureKernel()
        let cfg = k.config()
        XCTAssertEqual(cfg.selfPmapSourceTaskMap, 0x28, "utils.c: g_offsets.task_map = 0x28")
        XCTAssertEqual(cfg.selfPmapSourceVmMapPmap, 0x40, "kmem.c: early_kread64(task_map + 0x40)")
    }

    /// A world where ONLY the engine's path matches: the probe still works, but it must
    /// not claim it verified anything. Before round 43 this reported a verified offset.
    func testTheEnginesOwnMapPathIsNotIndependentEvidence() {
        let k = FakeApertureKernel()
        k.vmMapPmapOff = 0x40          // exactly where the engine read it
        k.populate()
        let p = probe43(k)
        guard let f = p.run().finding else { return XCTFail("the engine's path must still be usable") }
        XCTAssertEqual(f.taskMapOffset, 0x28)
        XCTAssertEqual(f.vmMapPmapOffset, 0x40)
        XCTAssertFalse(f.mapOffsetsIndependent,
                       "re-reading the engine's own path proves nothing about the offsets")
        XCTAssertEqual(f.evidence["mapOffsetsIndependent"], "no (the engine's own path)")
        XCTAssertTrue(p.logLines().contains { $0.contains("NO independent evidence") },
                      "the log must say the discovery produced no independent evidence")
        XCTAssertTrue(p.logLines().contains { $0.contains("0 independent, 1 re-read") },
                      p.logLines().joined(separator: "\n"))
    }

    /// A SECOND pair reaching the same self_pmap is real corroboration: the engine never
    /// read through it, so agreeing is information. This is what "verified" may mean.
    func testASecondMatchingMapPairIsGenuineCorroboration() {
        let k = FakeApertureKernel()
        k.populate()                                     // plants the Swift prior 0x20
        k.set64(k.selfMap + 0x40, k.selfPmap)            // and the engine's 0x40
        k.set64(k.kernelMap + 0x40, k.kernelPmap)
        let p = probe43(k)
        guard let f = p.run().finding else { return XCTFail("must still prove") }
        XCTAssertEqual(f.vmMapPmapOffset, 0x20, "the independent pair is preferred")
        XCTAssertTrue(f.mapOffsetsIndependent, "0x20 is not the path the engine read")
        XCTAssertEqual(f.evidence["mapOffsetsIndependent"], "yes")
        XCTAssertTrue(p.logLines().contains { $0.contains("1 independent, 1 re-read") },
                      p.logLines().joined(separator: "\n"))
        XCTAssertFalse(p.logLines().contains { $0.contains("NO independent evidence") })
    }

    /// Round 43b. The 0x20-vs-0x40 conflict is RESOLVED from the headers, not by a vote:
    /// _vm_map = lck_rw_t lock (16) + vm_map_header hdr (0x30, rb_head_store included)
    /// => pmap at 0x40. And task.map/tasks are adjacent, so tasks == map + 8 == 0x30.
    /// The old priors (0x20, 0x38) were simply wrong.
    func testThePriorsMatchTheSourceDerivedLayout() {
        XCTAssertEqual(KernelApertureConfig.priorTaskMap, 0x28, "task.h:186")
        XCTAssertEqual(KernelApertureConfig.priorVmMapPmap, 0x40,
                       "vm_map.h:491 — lock 0x10 + hdr 0x30; 0x20 was wrong")
        XCTAssertEqual(KernelApertureConfig.priorTaskTasks, 0x30,
                       "task.h:187 — adjacent to map; 0x38 was wrong")
        XCTAssertEqual(KernelApertureConfig.priorTaskTasks, KernelApertureConfig.priorTaskMap + 8,
                       "queue_chain_t tasks immediately follows vm_map_t map")
        XCTAssertEqual(KernelApertureConfig.priorVmMapPmap,
                       FakeApertureKernel().config().selfPmapSourceVmMapPmap,
                       "the prior and the engine's path must agree now")
    }

    /// The divergence branch must still work: if a caller claims the engine read through
    /// some other offset, the log says so instead of silently trusting it.
    func testADivergentEnginePathIsFlagged() {
        let k = FakeApertureKernel()
        k.populate()
        let cfg = KernelApertureConfig(selfTask: k.selfTask, selfPmap: k.selfPmap,
                                       selfProc: k.selfProc, selfProcRo: k.selfProcRo,
                                       selfPmapSourceVmMapPmap: 0x20)
        let p = KernelApertureProbe(config: cfg, memory: k)
        _ = p.run()
        XCTAssertTrue(p.logLines().contains { $0.contains("DIVERGENT") },
                      "a config that disagrees with the derived prior must be flagged:\n"
                        + p.logLines().joined(separator: "\n"))
    }

    /// With corroboration available, the pair actually USED must be the independent one,
    /// not the engine's guaranteed re-read.
    func testAnIndependentPairIsPreferredOverTheEnginesPath() {
        let k = FakeApertureKernel()
        k.vmMapPmapOff = 0x40                            // engine path matches
        k.populate()
        k.set64(k.selfMap + 0x20, k.selfPmap)            // a second, independent pair
        k.set64(k.kernelMap + 0x20, k.kernelPmap)
        let p = probe43(k)
        guard let f = p.run().finding else { return XCTFail("must prove") }
        XCTAssertEqual(f.vmMapPmapOffset, 0x20, "the corroborated pair must be tried first")
        XCTAssertTrue(f.mapOffsetsIndependent)
    }

    /// ROUND 48 supersedes the old mapPairs.isEmpty sanity net.
    ///
    /// This world points self_pmap at kernel_pmap, so nothing "reaches self_pmap" and the
    /// old guard refused. But the aperture is genuinely provable here, and the device log
    /// proved self_pmap CANNOT be trusted on this build — refusing a real proof because an
    /// unverified pointer disagrees is the bug that kept the sandbox alive.
    ///
    /// The replacement assertion is STRONGER, not weaker: it demands the proof be genuine
    /// (right bias, right alias, right backref) rather than merely demanding a refusal.
    func testAnInconsistentSelfPmapDoesNotBlockAGenuineProof() {
        let k = FakeApertureKernel()
        k.vmMapPmapOff = 0x40
        k.populate()
        k.set64(k.selfMap + 0x40, k.kernelPmap)   // even the engine's path now disagrees
        let p = probe43(k)
        guard let f = p.run().finding else {
            return XCTFail("a genuine backref proof must not be refused over self_pmap\n"
                         + p.logLines().joined(separator: "\n"))
        }
        XCTAssertEqual(f.bias, k.bias, "the bias must be the real translation bias")
        XCTAssertEqual(f.alias, k.aliasOfProcRo, "the alias must be the real physical alias")
        XCTAssertEqual(f.provenBackref, k.selfProc)
        XCTAssertEqual(f.evidence["written"], "none", "still read-only")
    }

    /// ...and when the aperture really is unprovable, refusal still happens.
    func testAWorldWithNoTranslatableRootStillRefuses() {
        let k = FakeApertureKernel()
        k.vmMapPmapOff = 0x40
        k.populate()
        k.set64(k.selfMap + 0x40, k.kernelPmap)
        // Destroy every root table pointer the walk could use.
        k.set64(k.kernelPmap, 0)
        k.set64(k.selfPmap, 0)
        guard case .unproven = probe43(k).run() else {
            return XCTFail("with no root table there is nothing to prove and it must refuse")
        }
    }

    /// Nothing about round 43 may open a write path: the probe stays read-only.
    func testRound43KeepsTheProbeReadOnly() {
        let k = FakeApertureKernel()
        k.vmMapPmapOff = 0x40
        k.populate()
        let p = probe43(k)
        guard let f = p.run().finding else { return XCTFail("must prove") }
        XCTAssertEqual(f.evidence["written"], "none")
        XCTAssertEqual(k.get64(k.aliasOfProcRo), k.selfProc, "the aliased word is untouched")
        XCTAssertTrue(p.logLines().contains { $0.contains("READ-ONLY") })
    }
}
