//
//  KernelPhysicalWritePathTests.swift
//  AltStoreForkKitTests — round 46.
//
//  The fake memory below models the ONE property this whole subsystem rests on:
//  a read-only zone VA and its physical-aperture alias are the same storage, but only
//  the alias is writable. A direct write to a zone address is refused by the fake, just
//  as the hardware refuses it on the device. That makes "the writer never writes a zone
//  VA" and "a wrong translation never produces a write" testable without a phone.
//

import XCTest
@testable import AltStoreForkKit

// MARK: - Fake with real aliasing

private final class AliasedKernel: KernelMemoryReading, KernelMemoryWriting {
    var mem: [UInt64: UInt64] = [:]
    /// aperture page base → zone page base. Resolution is by RANGE, like a real mapping.
    var aliases: [(alias: UInt64, zone: UInt64)] = []
    var zonePages: [UInt64] = []
    var writes: [UInt64] = []
    var reads: [UInt64] = []
    /// The primitive refuses every write (mirrors ke_write64_safe returning -1).
    var refuseWrites = false
    /// The primitive claims success but the value does not stick.
    var swallowWrites = false

    static let page: UInt64 = 0x4000

    func resolve(_ a: UInt64) -> UInt64 {
        for pair in aliases {
            if a >= pair.alias && a < pair.alias + Self.page { return pair.zone + (a - pair.alias) }
        }
        return a
    }

    func isAlias(_ a: UInt64) -> Bool {
        aliases.contains { a >= $0.alias && a < $0.alias + Self.page }
    }

    func isZoneVA(_ a: UInt64) -> Bool {
        zonePages.contains { a >= $0 && a < $0 + Self.page }
    }

    func read64(_ address: UInt64) -> UInt64? {
        reads.append(address)
        return mem[resolve(address)]
    }

    func write64(_ address: UInt64, _ value: UInt64) -> Bool {
        writes.append(address)
        if refuseWrites { return false }
        // Hardware: the zone mapping is read-only. Only the alias may be written.
        if isZoneVA(address) && !isAlias(address) { return false }
        if swallowWrites { return true }
        mem[resolve(address)] = value
        return true
    }
}

// MARK: - Fixture

private final class Fixture {
    let k = AliasedKernel()
    let bias: UInt64 = 0xffffffe000000000
    let rootVA: UInt64 = 0xffffffe100004000
    let geometry = KernelApertureWalkGeometry.fullL1_16k

    let selfProc: UInt64 = 0xffffffdfe6b54b20
    let procRo: UInt64 = 0xffffffe0b7770380      // page 0xffffffe0b7770000, offset 0x380
    let ucred: UInt64 = 0xffffffe0c8880240       // page 0xffffffe0c8880000, offset 0x240
    let label: UInt64 = 0xffffffe0c9990100       // page 0xffffffe0c9990000, offset 0x100

    let procRoPA: UInt64 = 0x140000000
    let ucredPA: UInt64 = 0x150000000
    let labelPA: UInt64 = 0x160000000

    var labelOffset: UInt64 = 0x78
    var csFlagsBefore: UInt32 = 0x22002305
    var uid: UInt32 = 501

    private var tables: [String: UInt64] = [:]
    private var nextTable: UInt64 = 0x200000000

    init() {
        k.zonePages = [procRo & ~0x3FFF, ucred & ~0x3FFF, label & ~0x3FFF]
    }

    func pageOf(_ va: UInt64) -> UInt64 { va & ~0x3FFF }

    /// Install a walk from the geometry's root level for va → pagePA.
    func map(_ va: UInt64, to pagePA: UInt64) {
        let shifts = geometry.levelShifts
        var tableVA = rootVA
        for level in geometry.rootLevel...3 {
            let index = (va >> shifts[level]) & geometry.indexMasks[level]
            let slotVA = tableVA + index * 8
            if level == 3 {
                k.mem[slotVA] = pagePA | 0x3          // leaf PTE, bits 12-13 clear
                return
            }
            let key = "\(tableVA)/\(index)"
            let childPA: UInt64
            if let existing = tables[key] {
                childPA = existing
            } else {
                childPA = nextTable
                nextTable += 0x4000
                tables[key] = childPA
                k.mem[slotVA] = childPA | 0x3         // table descriptor
            }
            tableVA = childPA + bias
        }
    }

    /// Register the aperture alias of a whole page and mirror nothing: reads and writes
    /// through the alias resolve to the SAME storage as the zone VA.
    func aliasPage(_ zoneVA: UInt64, pa: UInt64) {
        map(zoneVA, to: pa)
        k.aliases.append((alias: pa + bias, zone: pageOf(zoneVA)))
    }

    func populate() {
        k.mem[procRo] = selfProc                                   // pr_proc
        k.mem[procRo + 0x18] = 0x2f8 | (UInt64(csFlagsBefore) << 32) // idversion | cs_flags
        k.mem[procRo + 0x20] = ucred                               // p_ucred
        k.mem[ucred + 0x18] = UInt64(uid) | (UInt64(uid) << 32)    // cr_uid | cr_ruid
        k.mem[ucred + 0x20] = UInt64(uid) | (UInt64(3) << 32)      // cr_svuid | cr_ngroups
        k.mem[ucred + labelOffset] = label                         // cr_label
        k.mem[label] = ucred + labelOffset                         // l_owner (mac_label.c:98)
        k.mem[label + 0x08] = 0xffffffe0aaaa0000                   // slot 0
        k.mem[label + 0x10] = 0xffffffe0bbbb0000                   // slot 1
        k.mem[label + 0x18] = 0                                     // slot 2 empty
        aliasPage(procRo, pa: procRoPA)
        aliasPage(ucred, pa: ucredPA)
        aliasPage(label, pa: labelPA)
    }

    func finding() -> KernelApertureFinding {
        KernelApertureFinding(
            bias: bias, kernelTask: 0xffffffe000001000, kernelPmap: 0xffffffe000002000,
            kernelRootVA: rootVA, geometry: geometry,
            taskTasksOffset: 0x30, taskMapOffset: 0x28, vmMapPmapOffset: 0x40,
            mapOffsetsIndependent: true, procRoPagePA: procRoPA,
            alias: procRoPA + bias + (procRo & 0x3FFF),
            provenBackref: selfProc, lowgloAgreed: nil)
    }

    func config(slot: UInt64? = nil, budget: Int = 256, csAfter: UInt32 = 0x26003305) -> KernelPhysicalWriteConfig {
        KernelPhysicalWriteConfig(selfProc: selfProc, selfProcRo: procRo, currentUID: uid,
                                  csFlagsAfter: csAfter, sandboxSlot: slot, readBudget: budget)
    }

    func writer(slot: UInt64? = nil, budget: Int = 256) -> KernelPhysicalCredentialWriter {
        KernelPhysicalCredentialWriter(finding: finding(), config: config(slot: slot, budget: budget),
                                       reader: k, writer: k)
    }
}

final class KernelPhysicalWritePathTests: XCTestCase {

    // MARK: The happy path — an actual write, through the alias only

    func testWritesCredentialsAndCSFlagsThroughTheAlias() {
        let f = Fixture(); f.populate()
        let w = f.writer()
        let r = w.run()

        guard case .written(let before, let after, _) = r.csFlags else {
            return XCTFail("cs_flags was not written: \(r.csFlags)")
        }
        XCTAssertEqual(UInt32(truncatingIfNeeded: before >> 32), f.csFlagsBefore)
        XCTAssertEqual(UInt32(truncatingIfNeeded: after >> 32), 0x26003305)
        // p_idversion in the low half must survive.
        XCTAssertEqual(after & 0xFFFFFFFF, 0x2f8)

        guard case .written = r.credentials else {
            return XCTFail("credentials were not written: \(r.credentials)")
        }
        XCTAssertEqual(f.k.mem[f.ucred + 0x18], 0, "cr_uid and cr_ruid must both be 0")
        // cr_ngroups shares the saved-uid word and must NOT be zeroed.
        XCTAssertEqual(f.k.mem[f.ucred + 0x20], UInt64(3) << 32)
        XCTAssertTrue(r.fullySucceeded)
    }

    func testNoWriteEverTargetsAZoneVA() {
        let f = Fixture(); f.populate()
        let w = f.writer(slot: 1)
        _ = w.run()
        XCTAssertFalse(w.writeAddresses.isEmpty, "the run should have written something")
        for a in w.writeAddresses {
            XCTAssertTrue(f.k.isAlias(a), "write to \(String(a, radix: 16)) is not an aperture alias")
            XCTAssertFalse(f.k.isZoneVA(a), "write to a read-only zone VA — the bug this file exists to prevent")
        }
        // And the fake would have refused them anyway: no write was silently dropped.
        XCTAssertEqual(f.k.writes.count, w.writeAddresses.count)
    }

    func testZoneReadBackReflectsTheWrite() {
        let f = Fixture(); f.populate()
        _ = f.writer().run()
        // Reading through the ZONE address shows the new uid: proof of one physical page.
        XCTAssertEqual(f.k.read64(f.ucred + 0x18), 0)
        XCTAssertEqual(f.k.read64(f.procRo + 0x18)! >> 32, 0x26003305)
    }

    // MARK: Refusals — each one must cost zero writes

    func testStaleAnchorRefusesEverything() {
        let f = Fixture(); f.populate()
        f.k.mem[f.procRo] = f.selfProc + 0x1000        // proc_ro is no longer ours
        let w = f.writer(slot: 1)
        let r = w.run()
        guard case .refused = r.csFlags else { return XCTFail("\(r.csFlags)") }
        XCTAssertTrue(w.writeAddresses.isEmpty)
        XCTAssertFalse(r.wroteAnything)
    }

    func testAliasContentMismatchRefusesEverything() {
        let f = Fixture(); f.populate()
        // Point the proc_ro alias at a DIFFERENT page that holds a different value.
        let other: UInt64 = 0xffffffe0dead0000
        f.k.mem[other + (f.procRo & 0x3FFF)] = f.selfProc + 8
        f.k.aliases[0] = (alias: f.procRoPA + f.bias, zone: other)
        let w = f.writer(slot: 1)
        let r = w.run()
        guard case .refused = r.csFlags else { return XCTFail("\(r.csFlags)") }
        XCTAssertTrue(w.writeAddresses.isEmpty)
    }

    func testZeroWordCannotProveAnAlias() {
        let f = Fixture(); f.populate()
        f.k.mem[f.procRo + 0x18] = 0
        let w = f.writer()
        let r = w.run()
        guard case .refused = r.csFlags else { return XCTFail("\(r.csFlags)") }
        XCTAssertFalse(r.csFlags.didWrite)
        // The credential step is independent and still provable.
        guard case .written = r.credentials else { return XCTFail("\(r.credentials)") }
    }

    func testCredentialOfAnotherProcessIsRefused() {
        let f = Fixture(); f.populate()
        // Another process's credential: non-zero (so the alias proof passes) but a
        // different uid. Note the ordering this pins — an ALREADY-root credential reads
        // as a zero word, which cannot prove an alias at all and is refused one step
        // earlier. Either way the outcome is the same: no write to a credential that
        // has not been shown to be ours.
        let foreign: UInt64 = UInt64(502) | (UInt64(502) << 32)
        f.k.mem[f.ucred + 0x18] = foreign
        let w = f.writer()
        let r = w.run()
        guard case .refused(let why) = r.credentials else { return XCTFail("\(r.credentials)") }
        XCTAssertTrue(why.contains("not ours"), why)
        XCTAssertEqual(f.k.mem[f.ucred + 0x18], foreign)
        XCTAssertFalse(r.credentials.didWrite)
    }

    func testUntranslatableUcredRefusesOnlyCredentials() {
        let f = Fixture(); f.populate()
        // Remove the ucred page mapping: the walk now fails for that page.
        f.k.aliases.removeAll { $0.zone == f.pageOf(f.ucred) }
        let w = f.writer()
        let r = w.run()
        guard case .written = r.csFlags else { return XCTFail("\(r.csFlags)") }
        guard case .refused = r.credentials else { return XCTFail("\(r.credentials)") }
    }

    func testCorruptLeafPTERefusesTranslation() {
        let f = Fixture(); f.populate()
        // Set bits 12-13 in the leaf PTE of the ucred page: pte_to_pa would mis-mask it.
        let shifts: [UInt64] = [47, 36, 25, 14]
        var tableVA = f.rootVA
        for level in 1...3 {
            let index = (f.ucred >> shifts[level]) & 0x7FF
            let slot = tableVA + index * 8
            if level == 3 { f.k.mem[slot] = f.k.mem[slot]! | 0x1000; break }
            tableVA = (f.k.mem[slot]! & 0x0000fffffffff000) + f.bias
        }
        let w = f.writer()
        let r = w.run()
        guard case .refused = r.credentials else { return XCTFail("\(r.credentials)") }
    }

    func testExhaustedReadBudgetWritesNothing() {
        let f = Fixture(); f.populate()
        let w = f.writer(budget: 2)
        let r = w.run()
        XCTAssertFalse(r.wroteAnything)
        XCTAssertTrue(w.writeAddresses.isEmpty)
    }

    // MARK: Failure is reported as failure

    func testRefusedWriteIsReportedAsFailed() {
        let f = Fixture(); f.populate()
        f.k.refuseWrites = true
        let r = f.writer().run()
        guard case .failed = r.csFlags else { return XCTFail("\(r.csFlags)") }
        XCTAssertTrue(r.wroteAnything, "a write was ATTEMPTED — it must not be reported as clean")
        XCTAssertFalse(r.fullySucceeded)
    }

    func testWriteThatDoesNotStickIsReportedAsFailed() {
        let f = Fixture(); f.populate()
        f.k.swallowWrites = true
        let r = f.writer().run()
        guard case .failed(let why) = r.csFlags else { return XCTFail("\(r.csFlags)") }
        XCTAssertTrue(why.contains("read-back"), why)
        XCTAssertFalse(r.fullySucceeded)
    }

    // MARK: Sandbox — the slot is never guessed

    func testSandboxIsSkippedWithoutAVerifiedSlot() {
        let f = Fixture(); f.populate()
        let r = f.writer(slot: nil).run()
        guard case .skipped(let why) = r.sandbox else { return XCTFail("\(r.sandbox)") }
        XCTAssertTrue(why.contains("not verified"), why)
        XCTAssertEqual(f.k.mem[f.label + 0x08], 0xffffffe0aaaa0000)
        XCTAssertEqual(f.k.mem[f.label + 0x10], 0xffffffe0bbbb0000)
        // The slots are still reported, read-only, so the device log carries the data.
        XCTAssertEqual(r.labelSlots.count, 4)
    }

    func testSandboxIsWrittenWithAVerifiedSlot() {
        let f = Fixture(); f.populate()
        let w = f.writer(slot: 1)
        let r = w.run()
        guard case .written(let before, let after, _) = r.sandbox else {
            return XCTFail("\(r.sandbox)")
        }
        XCTAssertEqual(before, 0xffffffe0bbbb0000)
        XCTAssertEqual(after, 0)
        XCTAssertEqual(f.k.mem[f.label + 0x10], 0)
        XCTAssertEqual(f.k.mem[f.label + 0x08], 0xffffffe0aaaa0000, "slot 0 must be untouched")
        for a in w.writeAddresses { XCTAssertFalse(f.k.isZoneVA(a)) }
    }

    func testSandboxSlotOutsideMacMaxSlotsIsRefused() {
        let f = Fixture(); f.populate()
        let r = f.writer(slot: 9).run()
        guard case .refused = r.sandbox else { return XCTFail("\(r.sandbox)") }
        XCTAssertEqual(f.k.mem[f.label + 0x10], 0xffffffe0bbbb0000)
    }

    func testSandboxNeedsTheLOwnerBackReference() {
        let f = Fixture(); f.populate()
        f.k.mem[f.label] = f.ucred + 0x999          // wrong owner: XNU would panic on this
        let r = f.writer(slot: 1).run()
        guard case .skipped(let why) = r.sandbox else { return XCTFail("\(r.sandbox)") }
        XCTAssertTrue(why.contains("l_owner"), why)
        XCTAssertEqual(f.k.mem[f.label + 0x10], 0xffffffe0bbbb0000)
    }

    func testCrLabelIsFoundByBackrefNotByThePriorOffset() {
        let f = Fixture()
        f.labelOffset = 0x70                        // a different build's prior
        f.populate()
        let r = f.writer(slot: 1).run()
        guard case .written = r.sandbox else { return XCTFail("\(r.sandbox)") }
        XCTAssertEqual(r.evidence["crLabelOffset"], "0x70")
    }

    func testSandboxSlotHoldingNonPointerIsRefused() {
        let f = Fixture(); f.populate()
        f.k.mem[f.label + 0x10] = 0x414141414141    // not a kernel VA
        let r = f.writer(slot: 1).run()
        guard case .refused = r.sandbox else { return XCTFail("\(r.sandbox)") }
    }

    // MARK: The shared walk

    func testSharedWalkRejectsAnOutOfRangeRootLevel() {
        let f = Fixture(); f.populate()
        let leafRoot = KernelApertureWalkGeometry(name: "leaf-root", rootLevel: 3,
                                                 levelShifts: [47, 36, 25, 14],
                                                 indexMasks: [0x1, 0x7FF, 0x7FF, 0x7FF])
        XCTAssertNil(KernelAperturePageWalk.pagePA(rootVA: f.rootVA, va: f.procRo, bias: f.bias,
                                                   geometry: leafRoot, read: { f.k.read64($0) }))
        XCTAssertEqual(KernelAperturePageWalk.pagePA(rootVA: f.rootVA, va: f.procRo, bias: f.bias,
                                                     geometry: f.geometry, read: { f.k.read64($0) }),
                       f.procRoPA)
    }

    /// ROUND 50. The writer must translate with the geometry that PRODUCED the proof. If a
    /// finding ever carries a geometry that cannot address the root, the translation fails
    /// and the writer must refuse — never fall back to guessing, never write.
    func testWriterRefusesWhenTheGeometryCannotAddressTheRoot() {
        let f = Fixture(); f.populate()
        let mismatched = KernelApertureFinding(
            bias: f.bias, kernelTask: 0xffffffe000001000, kernelPmap: 0xffffffe000002000,
            kernelRootVA: f.rootVA, geometry: .subPageL1_16k,   // world is full-page L1
            taskTasksOffset: 0x30, taskMapOffset: 0x28, vmMapPmapOffset: 0x40,
            mapOffsetsIndependent: true, procRoPagePA: f.procRoPA,
            alias: f.procRoPA + f.bias + (f.procRo & 0x3FFF),
            provenBackref: f.selfProc, lowgloAgreed: nil)
        let w = KernelPhysicalCredentialWriter(finding: mismatched, config: f.config(),
                                              reader: f.k, writer: f.k)
        _ = w.run()
        XCTAssertTrue(f.k.writes.isEmpty, "a failed translation must not write anything: \(f.k.writes)")
    }

    func testUserPmapRootStopsImmediately() {
        let f = Fixture(); f.populate()
        // An all-zero root (a user pmap) must fail at the first descriptor, not walk on.
        let zeroRoot: UInt64 = 0xffffffe100008000
        XCTAssertNil(KernelAperturePageWalk.pagePA(rootVA: zeroRoot, va: f.procRo, bias: f.bias,
                                                   geometry: f.geometry, read: { f.k.read64($0) }))
    }
}
