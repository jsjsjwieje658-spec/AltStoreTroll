//
//  KernelPageTableGeometryRegressionTests.swift
//  Round 50. The defect that made EVERY aperture round fail on the device.
//
//  The walk indexed the root with an 11-bit L1 index. This device's kernel is built with
//  __ARM64_PMAP_SUBPAGE_L1__, where proc_reg.h:1203 gives L1 a THREE-bit index mask
//  (0x7000000000): 8 entries, a 64-byte root carved out of a page. An 11-bit index walks
//  clean off that page and reads whatever physical memory follows — which is why the device
//  log showed ARM64 instructions (0xaa1803e2aa1903e1) where descriptors should be.
//
//  These tests pin the arithmetic against the exact numbers the device reported, and pin
//  the cheap invariant that would have caught it: pmap_tt1_allocate never lets a root cross
//  its page, so a wrong geometry can be ruled out without spending a single kernel read.
//

import XCTest
@testable import AltStoreForkKit

final class KernelPageTableGeometryRegressionTests: XCTestCase {

    // The reporting device: iPhone10,5 / 16.7.16 / 20H392, round 49 log.
    private let deviceRoot: UInt64   = 0xfffffff05faff4c0   // page offset 0x34c0
    private let deviceProcRo: UInt64 = 0xffffffe125e4e700
    private let deviceBias: UInt64   = 0xffffffe84e000000
    private let pageMask: UInt64     = KernelApertureConstants.pageMask
    private let pageSize: UInt64     = KernelApertureConstants.pageSize

    // MARK: The geometry constants, against source

    func testGeometryConstantsMatchXNUSource() {
        // pmap.c:250 — the native 16 KiB root is L1, never L0.
        XCTAssertEqual(KernelApertureWalkGeometry.subPageL1_16k.rootLevel, 1)
        XCTAssertEqual(KernelApertureWalkGeometry.fullL1_16k.rootLevel, 1)
        // proc_reg.h:1203 vs :1205 — the two masks, after shifting.
        XCTAssertEqual(KernelApertureWalkGeometry.subPageL1_16k.indexMasks, [0x1, 0x7, 0x7FF, 0x7FF])
        XCTAssertEqual(KernelApertureWalkGeometry.fullL1_16k.indexMasks, [0x1, 0x7FF, 0x7FF, 0x7FF])
        XCTAssertEqual(KernelApertureWalkGeometry.subPageL1_16k.levelShifts, [47, 36, 25, 14])
        // pmap.c:2823 — root size = ((mask >> shift) + 1) * 8.
        let sub = KernelApertureWalkGeometry.subPageL1_16k
        let entries = sub.indexMasks[sub.rootLevel] + 1
        XCTAssertEqual(entries * 8, 64, "a sub-page L1 root is 64 bytes, which is why it sits mid-page")
    }

    // MARK: The device's own numbers

    func testSubPageGeometryAddressesTheDeviceRoot() {
        let g = KernelApertureWalkGeometry.subPageL1_16k
        XCTAssertEqual(g.rootIndex(for: deviceProcRo), 6)
        XCTAssertEqual(deviceRoot + g.rootIndex(for: deviceProcRo) * 8, 0xfffffff05faff4f0)
        XCTAssertTrue(g.rootIndexFits(rootVA: deviceRoot, va: deviceProcRo,
                                      pageMask: pageMask, pageSize: pageSize))
    }

    /// The round-49 arithmetic, kept as a test so it can never come back unnoticed.
    func testFullPageGeometryWalksOffTheDeviceRootPage() {
        let g = KernelApertureWalkGeometry.fullL1_16k
        XCTAssertEqual(g.rootIndex(for: deviceProcRo), 2046)
        XCTAssertFalse(g.rootIndexFits(rootVA: deviceRoot, va: deviceProcRo,
                                       pageMask: pageMask, pageSize: pageSize))
        // 0x34c0 + 2046*8 = 0x74b0 — a whole page beyond the root.
        XCTAssertEqual((deviceRoot & pageMask) + g.rootIndex(for: deviceProcRo) * 8, 0x74b0)
    }

    /// Every index a sub-page root can produce must stay inside its page — the invariant
    /// pmap_tt1_allocate guarantees by construction.
    func testEverySubPageRootIndexStaysInsideThePage() {
        let g = KernelApertureWalkGeometry.subPageL1_16k
        for index: UInt64 in 0...g.indexMasks[g.rootLevel] {
            let byteOffset = (deviceRoot & pageMask) + index * 8
            XCTAssertLessThanOrEqual(byteOffset + 8, pageSize, "index \(index) left the page")
        }
    }

    // MARK: Rejecting the wrong geometry costs nothing

    func testWrongGeometryIsRefusedWithoutSpendingASingleRead() {
        let k = FakeApertureKernel()
        k.populate()
        let before = k.readLog.count
        let w = KernelAperturePageWalk.walk(rootVA: deviceRoot, va: deviceProcRo, bias: deviceBias,
                                           geometry: .fullL1_16k, read: { k.read64($0) })
        XCTAssertNil(w.pagePA)
        XCTAssertEqual(k.readLog.count, before, "a geometry that cannot address the root must cost 0 reads")
        XCTAssertTrue(w.reason.contains("wrong geometry, no read spent"), "reason was: \(w.reason)")
        XCTAssertTrue(w.reason.contains("fullL1-16k"), "the refusal must name the geometry: \(w.reason)")
    }

    /// The SECOND invariant, and the stronger one: pmap_tt1_allocate hands out roots at
    /// phystokv(pa) + k*size, so the page offset must be a multiple of the root size. Because
    /// the offset is then at most pageSize - rootSize, this also implies the index can never
    /// leave the page — it subsumes the bounds check, which is kept as defence in depth.
    func testRootPageOffsetMustBeAMultipleOfTheRootAllocation() {
        let sub = KernelApertureWalkGeometry.subPageL1_16k
        let full = KernelApertureWalkGeometry.fullL1_16k
        XCTAssertEqual(sub.rootSize, 64)
        XCTAssertEqual(full.rootSize, 16384)
        // Three independent measurements from the device, rounds 48 and 49.
        for root: UInt64 in [0xfffffff05faff4c0, 0xfffffff058929e40, 0xfffffff05892a340] {
            XCTAssertTrue(sub.rootAllocationFits(rootVA: root, pageMask: pageMask),
                          "0x\(String(root & pageMask, radix: 16)) must fit a 64-byte root")
            XCTAssertFalse(full.rootAllocationFits(rootVA: root, pageMask: pageMask),
                           "a 16 KiB root must be page aligned, and this one is not")
        }
        XCTAssertEqual((0xfffffff05faff4c0 & pageMask) / sub.rootSize, 211)
        XCTAssertEqual((0xfffffff058929e40 & pageMask) / sub.rootSize, 121)
        XCTAssertEqual((0xfffffff05892a340 & pageMask) / sub.rootSize, 141)
    }

    /// A mid-page root is not accepted just because it is mid-page: 0x34c8 is not a multiple
    /// of 64, so even the sub-page geometry must refuse it, without reading.
    func testAnUnalignedSubPageRootIsAlsoRefused() {
        let k = FakeApertureKernel()
        k.populate()
        let before = k.readLog.count
        let w = KernelAperturePageWalk.walk(rootVA: 0xfffffff05faff4c8, va: deviceProcRo,
                                           bias: deviceBias, geometry: .subPageL1_16k,
                                           read: { k.read64($0) })
        XCTAssertNil(w.pagePA)
        XCTAssertEqual(k.readLog.count, before)
        XCTAssertTrue(w.reason.contains("not a multiple"), "reason was: \(w.reason)")
    }

    // MARK: Both geometries, end to end through the probe

    func testDeviceShapedSubPageWorldProvesTheAlias() {
        let k = FakeApertureKernel()
        k.populate()                                  // 64-byte root at page offset 0x34c0
        let p = KernelApertureProbe(config: k.config(), memory: k)
        guard let f = p.run().finding else { return XCTFail("sub-page world did not prove: \(p.run())") }
        XCTAssertEqual(f.geometry, .subPageL1_16k)
        XCTAssertEqual(f.procRoPagePA, k.procRoPagePA)
        XCTAssertEqual(f.provenBackref, k.selfProc)
        XCTAssertFalse(k.readLog.contains(k.round49WrongSlot),
                       "the probe must never read the out-of-page slot round 49 read")
    }

    func testFullPageWorldStillProvesWithItsOwnGeometry() {
        let k = FakeApertureKernel()
        k.populate(geometry: .fullL1_16k)             // 16 KiB root, page aligned
        let p = KernelApertureProbe(config: k.config(), memory: k)
        guard let f = p.run().finding else { return XCTFail("full-page world did not prove: \(p.run())") }
        XCTAssertEqual(f.geometry, .fullL1_16k)
        XCTAssertEqual(f.procRoPagePA, k.procRoPagePA)
        XCTAssertEqual(f.provenBackref, k.selfProc)
    }

    /// The bias is NOT what was broken: ttep = ml_static_vtop(tte) preserves the page offset,
    /// so tte - ttep is the bias even for a mid-page root. Round 48 got this right.
    func testSubPageRootStillYieldsTheSameBias() {
        let k = FakeApertureKernel()
        k.populate()
        XCTAssertEqual(k.get64(k.selfPmap + 0x00) - k.get64(k.selfPmap + 0x08), k.bias)
        XCTAssertEqual(k.get64(k.selfPmap + 0x00) & pageMask, 0x34c0)
        let p = KernelApertureProbe(config: k.config(), memory: k)
        XCTAssertEqual(p.run().finding?.bias, k.bias)
    }
}
