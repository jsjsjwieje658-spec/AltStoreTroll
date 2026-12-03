//
//  KernelSubPageRootRegressionTests.swift
//  AltStoreForkKit — round 48.
//
//  THE DEVICE FAILURE THIS FILE PINS
//  ---------------------------------
//  Device log, iPhone10,5 / 16.7.16 (20H392), round 47b build:
//
//      tte  = 0xfffffff05892a340
//      ttep = 0x80a92a340
//      "not an aligned root pair"  → probe aborted → credential write refused
//
//  That pair is VALID. XNU allocates the root translation table with a size that can be
//  smaller than a page and derives ttep from tte by static translation:
//
//      pmap.c:2818  pmap_root_alloc_size = (index_mask >> shift + 1) * sizeof(tt_entry_t)
//      pmap.c:2938  p->tte  = pmap_tt1_allocate(p, pmap_root_alloc_size(p), ...)
//      pmap.c:2947  p->ttep = ml_static_vtop((vm_offset_t)p->tte)
//      pmap.c:3486  pmap_tt_allocate carves pages into sub-page tables (tt_entry_free)
//
//  ml_static_vtop and phystokv are inverses over the same ptov_table / gPhysBase /
//  gVirtBase (arm_vm_init.c:411 and :370), so the invariant belongs to the DIFFERENCE:
//
//      tte - ttep = 0xffffffe84e000000   (page-aligned)
//      tte & 0x3FFF == ttep & 0x3FFF == 0x2340
//
//  Round 47 demanded each address be page-aligned, which no sub-page root can satisfy.
//  These tests use the device's exact numbers so that gate can never come back.
//

import XCTest
@testable import AltStoreForkKit

/// A fake kernel built from the reporting device's own values, with SUB-PAGE root tables
/// and physically shared alias pages (a write to the alias is visible at the zone VA).
///
/// Reader AND writer are separate roles: the probe is handed only the reading face, so
/// "the probe never writes" stays a structural fact rather than a promise.
final class DeviceShapedKernel: KernelMemoryReading, KernelMemoryWriting {
    // Anchors — verbatim from the device log.
    let selfProc: UInt64   = 0xffffffe33f6c0908
    let selfTask: UInt64   = 0xffffffe33f6c1038
    let selfProcRo: UInt64 = 0xffffffe125e48580
    let selfUcred: UInt64  = 0xffffffe172a6cf10
    let selfPmap: UInt64   = 0xffffffe259e82a08

    let kernelTask: UInt64 = 0xffffffe33f6c0000
    let kernelPmap: UInt64 = 0xffffffe259e83000
    let selfMap: UInt64    = 0xffffffe259f00000
    let kernelMap: UInt64  = 0xffffffe259f01000

    // The device's root pair, and the bias it implies.
    let selfTTE: UInt64  = 0xfffffff05892a340
    let selfTTEP: UInt64 = 0x80a92a340
    var deviceBias: UInt64 { selfTTE - selfTTEP }

    /// The kernel root is sub-page too, at a different offset, so a probe that "worked"
    /// only because both roots happened to share an offset would be caught.
    let kernelTTEP: UInt64 = 0x80a92b180
    var kernelTTE: UInt64 { kernelTTEP + deviceBias }

    let procRoPagePA: UInt64 = 0x825e48000
    let ucredPagePA: UInt64  = 0x822a6c000

    var taskMapOff: UInt64 = 0x28
    var vmMapPmapOff: UInt64 = 0x40      // the offset the SOURCE says, confirmed by the device
    var taskTasksOff: UInt64 = 0x30

    private var words: [UInt64: UInt64] = [:]
    /// alias page base → zone page base: the two VAs are one physical page.
    private var sharedPages: [UInt64: UInt64] = [:]
    private var nextTablePA: UInt64 = 0x830000000
    private(set) var readLog: [UInt64] = []
    private(set) var writtenAddresses: [UInt64] = []
    var refusing: Set<UInt64> = []
    var writeRefuses = false

    private func canonical(_ address: UInt64) -> UInt64 {
        let page = address & ~UInt64(0x3FFF)
        let base = sharedPages[page] ?? page
        return (base + (address & 0x3FFF)) & ~UInt64(7)
    }

    func set64(_ address: UInt64, _ value: UInt64) { words[canonical(address)] = value }
    func get64(_ address: UInt64) -> UInt64 { words[canonical(address)] ?? 0 }
    func va(_ pa: UInt64) -> UInt64 { pa + deviceBias }

    func read64(_ address: UInt64) -> UInt64? {
        readLog.append(address)
        if refusing.contains(canonical(address)) { return nil }
        return words[canonical(address)] ?? 0
    }

    func write64(_ address: UInt64, _ value: UInt64) -> Bool {
        writtenAddresses.append(address)
        if writeRefuses { return false }
        words[canonical(address)] = value
        return true
    }

    var aliasOfProcRo: UInt64 { va(procRoPagePA) + (selfProcRo & 0x3FFF) }
    var aliasOfUcred: UInt64 { va(ucredPagePA) + (selfUcred & 0x3FFF) }

    /// Install an L1→L2→L3 translation for `va`, allocating intermediate tables on demand.
    /// The ROOT is the sub-page table, exactly as the device has it.
    ///
    /// ROUND 50. This world used to be built with an 11-bit L1 index from an L0 root — the
    /// SAME wrong assumption the production walk made, which is why 689 green tests never
    /// caught it. A fake world must be built from the SOURCE (proc_reg.h:1203, pmap.c:250),
    /// never from the code under test, or the test only proves the code agrees with itself.
    private func mapVA(_ va: UInt64, toPagePA pa: UInt64) {
        let g = KernelApertureWalkGeometry.subPageL1_16k
        let indices = (0..<4).map { (va >> g.levelShifts[$0]) & g.indexMasks[$0] }
        var tableVA = kernelTTE
        for level in g.rootLevel..<3 {
            let entry = tableVA + indices[level] * 8
            let existing = get64(entry)
            let nextPA: UInt64
            if existing & 0x3 == 0x3 {
                nextPA = existing & ~UInt64(0x3FFF)   // 16 KiB page mask, also clears valid|table
            } else {
                nextPA = nextTablePA
                nextTablePA += 0x4000
                set64(entry, nextPA | 0x3)          // valid | table
            }
            tableVA = self.va(nextPA)
        }
        set64(tableVA + indices[3] * 8, pa | 0x3)   // leaf PTE
    }

    /// Build the device world. `enginePmapIsReal == false` reproduces a build where the
    /// engine's self_pmap is some other object — the round 47 condition.
    func populate(enginePmapIsReal: Bool = true, aliasWord: UInt64? = nil,
                  ucredUID: UInt32 = 501, csFlags: UInt32 = 0x22003305) {
        // proc_ro: pr_proc backref, p_csflags (u32 @0x1c), p_ucred @0x20.
        set64(selfProcRo + 0x00, selfProc)
        set64(selfProcRo + 0x18, UInt64(csFlags) << 32)
        set64(selfProcRo + 0x20, selfUcred)

        // ucred: cr_uid @0x18, cr_svuid @0x20.
        set64(selfUcred + 0x18, UInt64(ucredUID))
        set64(selfUcred + 0x20, UInt64(ucredUID))

        // task.map → vm_map.pmap, and the task list invariant next.prev == self.
        set64(selfTask + taskMapOff, selfMap)
        set64(selfMap + vmMapPmapOff, enginePmapIsReal ? selfPmap : bogusObject)
        set64(kernelTask + taskMapOff, kernelMap)
        set64(kernelMap + vmMapPmapOff, kernelPmap)
        set64(selfTask + taskTasksOff, kernelTask)
        set64(selfTask + taskTasksOff + 8, kernelTask)
        set64(kernelTask + taskTasksOff, selfTask)
        set64(kernelTask + taskTasksOff + 8, selfTask)

        // A vm_map header advertising the 16 KiB granule.
        set64(selfMap + 0x30, UInt64(14) << 32)
        set64(kernelMap + 0x30, UInt64(14) << 32)

        // The device's SUB-PAGE root pair.
        set64(selfPmap + 0x00, selfTTE)
        set64(selfPmap + 0x08, selfTTEP)
        set64(kernelPmap + 0x00, kernelTTE)
        set64(kernelPmap + 0x08, kernelTTEP)

        // Two list pointers whose DIFFERENCE is also page-aligned. This is the trap the
        // relaxed structural filter opens, and the proof must be what rejects it.
        set64(bogusObject + 0x00, 0xffffffe198600111)
        set64(bogusObject + 0x08, 0x811000111)

        // The real pmap is also reachable at a neighbouring offset, so a search can find
        // it when the engine's pointer is wrong.
        set64(selfMap + 0x38, selfPmap)
        set64(kernelMap + 0x38, kernelPmap)

        mapVA(selfProcRo, toPagePA: procRoPagePA)
        mapVA(selfUcred, toPagePA: ucredPagePA)

        // The alias and the zone VA are the same storage.
        sharedPages[va(procRoPagePA)] = selfProcRo & ~UInt64(0x3FFF)
        sharedPages[va(ucredPagePA)] = selfUcred & ~UInt64(0x3FFF)
        if let w = aliasWord { set64(aliasOfProcRo, w) }
    }

    let bogusObject: UInt64 = 0xffffffe198555000

    /// ROUND 49. The global `tasks` queue_head_t lives in the kernel image near kernel_base,
    /// NOT in the task zone. Device: kernel_base=0xfffffff016714000,
    /// selfTask=0xffffffe33cea0518 — 0xcd9873ae8 apart, far outside the 32 GiB zoneWindow.
    let kernelBase: UInt64 = 0xfffffff016714000
    let queueHead: UInt64  = 0xfffffff016e1a800

    /// Rewire the task list into the topology the device actually has when our task is the
    /// newest one: queue_enter (queue.h:752-767) sets our .next to the HEAD, head.prev to us,
    /// and head.next to the FIRST task — kernel_task (task.c:1005-1010 creates it first).
    func installQueueHeadTopology() {
        set64(selfTask + taskTasksOff, queueHead)          // our next = the sentinel
        set64(selfTask + taskTasksOff + 8, kernelTask)     // our prev = the previous task
        set64(queueHead + 0x00, kernelTask)                // head.next  (queue.h:201-204)
        set64(queueHead + 0x08, selfTask)                  // head.prev
        set64(kernelTask + taskTasksOff, selfTask)
        set64(kernelTask + taskTasksOff + 8, queueHead)
    }

    func config(readBudget: Int = 2048) -> KernelApertureConfig {
        KernelApertureConfig(selfTask: selfTask, selfPmap: selfPmap, selfProc: selfProc,
                             selfProcRo: selfProcRo, readBudget: readBudget)
    }

    func writeConfig(sandboxSlot: UInt64? = nil) -> KernelPhysicalWriteConfig {
        KernelPhysicalWriteConfig(selfProc: selfProc, selfProcRo: selfProcRo,
                                  currentUID: 501, csFlagsAfter: 0x22003305,
                                  sandboxSlot: sandboxSlot)
    }
}

final class KernelSubPageRootRegressionTests: XCTestCase {

    private func probe(_ k: DeviceShapedKernel, readBudget: Int = 2048) -> KernelApertureProbe {
        KernelApertureProbe(config: k.config(readBudget: readBudget), memory: k)
    }

    // MARK: - The arithmetic the old gate got wrong

    /// Documents the device pair with no code under test: if this ever stops holding, the
    /// premise of the fix has changed and the fix must be re-derived, not patched.
    func testTheDevicePairIsValidAndSubPage() {
        let tte: UInt64 = 0xfffffff05892a340
        let ttep: UInt64 = 0x80a92a340
        let mask: UInt64 = 0x3FFF

        XCTAssertEqual(tte & mask, 0x2340, "the root table sits mid-page")
        XCTAssertEqual(ttep & mask, 0x2340, "and so does its physical address")
        XCTAssertEqual(tte & mask, ttep & mask, "phystokv(ttep) == tte")
        XCTAssertEqual(tte - ttep, 0xffffffe84e000000)
        XCTAssertEqual((tte - ttep) & mask, 0, "THE BIAS is what must be page-aligned")
        XCTAssertEqual(ttep + (tte - ttep), tte)
        // The old round-47 condition, stated so its failure is explicit:
        XCTAssertFalse(tte & mask == 0 && ttep & mask == 0,
                       "round 47 required this and therefore rejected a valid pair")
    }

    // MARK: - The probe must accept it

    func testTheDeviceRootPairIsAcceptedDespiteItsSubPageOffset() {
        let k = DeviceShapedKernel()
        k.populate()
        let p = probe(k)
        guard let f = p.run().finding else {
            return XCTFail("the device's own root pair must prove\n"
                         + p.logLines().joined(separator: "\n"))
        }
        XCTAssertEqual(f.bias, 0xffffffe84e000000, "the exact bias from the device log")
        XCTAssertEqual(f.procRoPagePA, k.procRoPagePA)
        XCTAssertEqual(f.alias, k.aliasOfProcRo)
        XCTAssertEqual(f.provenBackref, k.selfProc)
        XCTAssertTrue(p.logLines().contains { $0.contains("SUB-PAGE") },
                      "the log must explain why a mid-page root is legitimate")
    }

    /// The engine's pointer is right on this build, so no search should be spent.
    func testTheFastPathStillWinsOnTheDeviceWorld() {
        let k = DeviceShapedKernel()
        k.populate()
        let p = probe(k)
        XCTAssertNotNil(p.run().finding)
        let log = p.logLines().joined(separator: "\n")
        XCTAssertTrue(log.contains("self_pmap (the engine's own)"), log)
        XCTAssertFalse(log.contains("Searching for a pair that IS one"),
                       "a provable engine pointer must not trigger the 9x9 grid")
    }

    /// The bias must be chosen by PROOF. A bogus pair with a page-aligned difference passes
    /// the structural filter, so committing to the first plausible bias would poison the run.
    func testAStructurallyPlausibleButWrongBiasCannotWin() {
        let k = DeviceShapedKernel()
        k.populate(enginePmapIsReal: false)
        // The engine hands us the object its own chain landed on, which is NOT a pmap.
        let cfg = KernelApertureConfig(selfTask: k.selfTask, selfPmap: k.bogusObject,
                                       selfProc: k.selfProc, selfProcRo: k.selfProcRo)
        let p = KernelApertureProbe(config: cfg, memory: k)
        guard let f = p.run().finding else {
            return XCTFail("a wrong engine pointer must not end the run\n"
                         + p.logLines().joined(separator: "\n"))
        }
        XCTAssertEqual(f.bias, k.deviceBias, "the PROVEN bias, not the first plausible one")
        XCTAssertEqual(f.alias, k.aliasOfProcRo)
        let log = p.logLines().joined(separator: "\n")
        XCTAssertTrue(log.contains("must be treated as unverified"), log)
        XCTAssertTrue(log.contains("CONFIRMED"), log)
    }

    /// Relaxing alignment must not relax the anchor. A wrong word at the alias still refuses.
    func testSubPageRootsDoNotWeakenTheBackrefRequirement() {
        let k = DeviceShapedKernel()
        k.populate()
        // Break the shared storage so the alias reads something else.
        k.set64(k.aliasOfProcRo, k.selfProc ^ 0x10)
        let p = probe(k)
        guard case .unproven = p.run() else {
            return XCTFail("a mid-page root is not a licence to accept a wrong backref")
        }
    }

    func testTheProbeStaysReadOnlyOnTheDeviceWorld() {
        let k = DeviceShapedKernel()
        k.populate()
        let p = probe(k)
        guard let f = p.run().finding else { return XCTFail("must prove") }
        XCTAssertEqual(f.evidence["written"], "none")
        XCTAssertTrue(k.writtenAddresses.isEmpty, "the probe must never write")
        XCTAssertEqual(k.get64(k.aliasOfProcRo), k.selfProc, "the aliased word is untouched")
    }

    func testTheDeviceWorldStaysInsideTheReadBudget() {
        let k = DeviceShapedKernel()
        k.populate()
        let p = probe(k, readBudget: 60)
        _ = p.run()
        XCTAssertLessThanOrEqual(p.readsPerformed, 60)
    }

    // MARK: - End to end: does the fix actually unlock the write?

    /// This is the acceptance criterion the user asked for. Round 47b stopped at
    /// "credential write refused (read-only zone, aperture unproven)". With the pair
    /// accepted, the SAME gated write path must now reach cs_flags and cr_uid.
    func testTheDeviceBiasUnlocksThePhysicalWriteEndToEnd() {
        let k = DeviceShapedKernel()
        k.populate()
        let p = probe(k)
        guard let finding = p.run().finding else {
            return XCTFail("no proof, so nothing downstream can be tested")
        }

        let path = KernelPhysicalCredentialWriter(finding: finding, config: k.writeConfig(),
                                          reader: k, writer: k)
        let report = path.run()

        guard case .written = report.csFlags else {
            return XCTFail("cs_flags must be written through the proven alias: \(report.csFlags)\n"
                         + report.log.joined(separator: "\n"))
        }
        guard case .written = report.credentials else {
            return XCTFail("cr_uid must be written through the proven alias: \(report.credentials)\n"
                         + report.log.joined(separator: "\n"))
        }
        XCTAssertTrue(report.fullySucceeded)

        // The storage really changed, seen through the ZONE VA.
        XCTAssertEqual(k.get64(k.selfUcred + 0x18) & 0xFFFFFFFF, 0, "cr_uid is now 0")
        XCTAssertEqual(k.get64(k.selfUcred + 0x20) & 0xFFFFFFFF, 0, "cr_svuid is now 0")

        // And no zone VA was ever written — the read-only mapping is untouched.
        let zonePages: Set<UInt64> = [k.selfProcRo & ~UInt64(0x3FFF), k.selfUcred & ~UInt64(0x3FFF)]
        for address in path.writeAddresses {
            XCTAssertFalse(zonePages.contains(address & ~UInt64(0x3FFF)),
                           "wrote a zone VA: 0x\(String(address, radix: 16))")
        }
    }

    /// The sandbox slot is still never guessed: with no verified slot it must be skipped,
    /// even though the aperture now works. Unlocking the write must not unlock a guess.
    func testTheSandboxSlotIsStillNotGuessed() {
        let k = DeviceShapedKernel()
        k.populate()
        guard let finding = probe(k).run().finding else { return XCTFail("must prove") }
        let report = KernelPhysicalCredentialWriter(finding: finding, config: k.writeConfig(sandboxSlot: nil),
                                            reader: k, writer: k).run()
        guard case .skipped = report.sandbox else {
            return XCTFail("an unverified sandbox slot must be skipped, got \(report.sandbox)")
        }
    }

    /// A dropped read still vetoes the write, aperture or no aperture.
    func testAFailedReadStillRefusesTheWrite() {
        let k = DeviceShapedKernel()
        k.populate()
        guard let finding = probe(k).run().finding else { return XCTFail("must prove") }
        k.refusing.insert(k.selfProcRo)          // the anchor can no longer be re-proven
        let report = KernelPhysicalCredentialWriter(finding: finding, config: k.writeConfig(),
                                            reader: k, writer: k).run()
        XCTAssertFalse(report.wroteAnything)
        XCTAssertTrue(k.writtenAddresses.isEmpty)
    }
}
