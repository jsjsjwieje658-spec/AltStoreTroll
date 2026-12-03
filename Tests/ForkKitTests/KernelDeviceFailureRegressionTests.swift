//
//  KernelDeviceFailureRegressionTests.swift
//  AltStoreForkKitTests — round 47.
//
//  Both tests below reproduce a failure that ACTUALLY HAPPENED on the reporting device
//  (iPhone10,5 / iOS 16.7.16 / 20H392, log of 2026-12-03T06:52Z), not a hypothetical one.
//
//  Failure 1 — the run aborted before any write:
//      offset resolver: VERIFIED — proc=… proc_ro=… ucred=…; saved for this build
//      proc->p_pid: ambiguous(0x28,0x44,0x60)
//      ✗ Derive post-exploit offsets — Could not resolve this process in the kernel
//
//  Failure 2 — the aperture probe died at its FIRST step:
//      aperture: anchor: proc_ro.pr_proc == self_proc … through the zone VA
//      aperture: bias: self_pmap root pair is not page-aligned
//      aperture: reads: 3 performed, 0 refused; nothing written
//      ✗ aperture-bias-uncalibrated
//

import XCTest
@testable import AltStoreForkKit

final class KernelDeviceFailureRegressionTests: XCTestCase {

    // MARK: - Failure 1: a verified chain must not be vetoed by an ambiguous scan

    /// The chain exactly as the device resolved it (offsets from the log).
    private func deviceChain() -> KernelResolvedChain {
        KernelResolvedChain(
            inpcbInpSocket: 0x40, socketSoBackgroundThread: 0x288,
            threadTRo: 0x350, threadRoProc: 0x10, procPProcRo: 0x18,
            procPPid: 0x60, procRoPCSFlags: 0x1c, procRoPUcred: 0x20,
            ucredCrUid: 0x18,
            selfProc: 0xffffffdfe6b7f0b0, selfProcRo: 0xffffffdd34b4d600,
            selfUcred: 0xffffffdd34b6ee90)
    }

    /// The scan result exactly as the device produced it.
    private func deviceScan() -> KernelOffsetDiscoveryResult {
        KernelOffsetDiscoveryResult(
            procPID: .ambiguous([0x28, 0x44, 0x60]),
            procCSFlags: .notFound,
            procUCred: .ambiguous([0x0, 0x18, 0x78, 0xb0]),
            ucredUID: .ambiguous([0x2c, 0x30, 0x34]),
            ucredAddress: nil, pointerProbes: 22, failedReads: 0)
    }

    func testTheDeviceScanAloneRefusesToWrite() {
        // The control case: this is what the device did, and it is CORRECT for a scan.
        let plan = KernelPatchPlanner.plan(discovery: deviceScan(), csFlagsBefore: 0x22003305,
                                           sandboxProfileVerified: false)
        XCTAssertFalse(plan.writesAnything)
        XCTAssertFalse(plan.patchCSFlags)
        XCTAssertFalse(plan.patchCredentials)
    }

    func testAVerifiedChainRescuesTheRunTheScanAborted() {
        let derived = KernelOffsetDiscoveryResult.fromVerifiedChain(deviceChain(), failedReads: 0)
        let unwrapped = try? XCTUnwrap(derived)
        guard let d = unwrapped ?? nil else { return XCTFail("the device chain must be usable") }

        XCTAssertTrue(d.procPID.isUnique)
        XCTAssertEqual(d.procPID.offset, 0x60)
        XCTAssertEqual(d.procCSFlags.offset, 0x1c)
        XCTAssertEqual(d.procUCred.offset, 0x20)
        XCTAssertEqual(d.ucredUID.offset, 0x18)
        XCTAssertEqual(d.ucredAddress, 0xffffffdd34b6ee90)
        XCTAssertTrue(d.canPatchCSFlags)
        XCTAssertTrue(d.canPatchCredentials)

        let plan = KernelPatchPlanner.plan(discovery: d, csFlagsBefore: 0x22003305,
                                           sandboxProfileVerified: false)
        XCTAssertTrue(plan.writesAnything, "a verified chain must reach the write path")
        XCTAssertTrue(plan.patchCSFlags)
        XCTAssertTrue(plan.patchCredentials)
        // Sandbox is still not authorised by a chain — it needs a verified MAC slot.
        XCTAssertFalse(plan.clearSandbox)
        // cs_flags target keeps the volatile-bit policy the planner already had.
        XCTAssertEqual(plan.csFlagsAfter & KernelPatchPlanner.csPlatformBinary,
                       KernelPatchPlanner.csPlatformBinary)
        XCTAssertEqual(plan.csFlagsAfter & KernelPatchPlanner.csEnforcement, 0)
    }

    func testChainOffsetsAreMarkedProcRoRelative() {
        // Without this flag a caller could add a proc_ro offset to selfProc and write a
        // completely different object. The legacy path checks it before writing.
        let d = KernelOffsetDiscoveryResult.fromVerifiedChain(deviceChain(), failedReads: 0)
        XCTAssertEqual(d?.credentialBaseIsProcRo, true)
        XCTAssertEqual(d?.evidence["kexp.disc.credBase"], "proc_ro")
        XCTAssertEqual(deviceScan().credentialBaseIsProcRo, false)
    }

    func testEvidenceSaysTheChainNotAScan() {
        let d = KernelOffsetDiscoveryResult.fromVerifiedChain(deviceChain(), failedReads: 0)
        XCTAssertEqual(d?.evidence["kexp.disc.source"],
                       "resolver chain (pid + cs_flags + uid verified on this build)")
        XCTAssertEqual(deviceScan().source, "live scan")
    }

    func testAChainWithAMissingOffsetIsNotALicenceToWrite() {
        var chain = deviceChain()
        chain.ucredCrUid = 0
        XCTAssertNil(KernelOffsetDiscoveryResult.fromVerifiedChain(chain, failedReads: 0))
        var chain2 = deviceChain()
        chain2.selfUcred = 0
        XCTAssertNil(KernelOffsetDiscoveryResult.fromVerifiedChain(chain2, failedReads: 0))
        var chain3 = deviceChain()
        chain3.procRoPCSFlags = 0
        XCTAssertNil(KernelOffsetDiscoveryResult.fromVerifiedChain(chain3, failedReads: 0))
    }

    func testAFailedReadStillVetoesEveryWrite() {
        // The chain is verified, but the primitive dropped a read in this run. Reliability
        // is measured, not assumed, and it disqualifies ALL writes.
        let d = KernelOffsetDiscoveryResult.fromVerifiedChain(deviceChain(), failedReads: 1)!
        let plan = KernelPatchPlanner.plan(discovery: d, csFlagsBefore: 0x22003305,
                                           sandboxProfileVerified: false)
        XCTAssertFalse(plan.writesAnything)
        XCTAssertTrue(plan.refusalReasons.contains { $0.contains("read(s) failed") })
    }

    // MARK: - Failure 2: the probe must not die on the engine's self_pmap

    /// Rebuild the device situation: the engine's task.map/vm_map.pmap chain lands on an
    /// object that is NOT a pmap, while the real pmap sits at a neighbouring offset.
    private func deviceApertureWorld() -> (FakeApertureKernel, UInt64) {
        let k = FakeApertureKernel()
        k.taskMapOff = 0x28
        k.vmMapPmapOff = 0x38        // the offset that actually works in this world
        k.taskTasksOff = 0x30
        k.populate()

        // A real vm_map advertises the 16 KiB granule in hdr.page_shift (0x34).
        k.set64(k.selfMap + 0x30, UInt64(14) << 32)
        k.set64(k.kernelMap + 0x30, UInt64(14) << 32)

        // What the engine's 0x40 actually points at: two list pointers, kernel VAs but
        // not page-aligned — exactly the shape that produced "root pair is not page-aligned".
        let bogus: UInt64 = 0xffffffe198555000
        k.set64(k.selfMap + 0x40, bogus)
        k.set64(bogus + 0x00, 0xffffffe198600111)
        k.set64(bogus + 0x08, 0x811000111)
        return (k, bogus)
    }

    func testProbeRecoversWhenTheEnginesSelfPmapIsNotAPmap() {
        let (k, bogus) = deviceApertureWorld()
        let cfg = KernelApertureConfig(selfTask: k.selfTask, selfPmap: bogus,
                                       selfProc: k.selfProc, selfProcRo: k.selfProcRo,
                                       readBudget: 2048)
        let probe = KernelApertureProbe(config: cfg, memory: k)
        let outcome = probe.run()

        guard case .proven(let finding) = outcome else {
            return XCTFail("the probe must search instead of aborting: \(outcome)\n"
                         + probe.logLines().joined(separator: "\n"))
        }
        XCTAssertEqual(finding.bias, k.bias)
        XCTAssertEqual(finding.vmMapPmapOffset, 0x38, "it must report the pair that actually worked")
        XCTAssertEqual(finding.taskMapOffset, 0x28)
        XCTAssertEqual(finding.alias, k.aliasOfProcRo)
        XCTAssertEqual(finding.provenBackref, k.selfProc)
        // The proof still had to come from the kernel root, not from the bogus pointer.
        XCTAssertEqual(finding.kernelPmap, k.kernelPmap)
    }

    func testTheSearchLogsTheActualRootValues() {
        let (k, bogus) = deviceApertureWorld()
        let cfg = KernelApertureConfig(selfTask: k.selfTask, selfPmap: bogus,
                                       selfProc: k.selfProc, selfProcRo: k.selfProcRo)
        let probe = KernelApertureProbe(config: cfg, memory: k)
        _ = probe.run()
        let log = probe.logLines().joined(separator: "\n")
        // The old message named no values, which cost a round of guessing on the device.
        XCTAssertTrue(log.contains("tte=0xffffffe198600111"), log)
        XCTAssertTrue(log.contains("ttep=0x811000111"), log)
        XCTAssertTrue(log.contains("must be treated as unverified"), log)
    }

    func testTheFastPathIsStillUsedWhenSelfPmapIsCorrect() {
        let k = FakeApertureKernel()
        k.populate()
        let probe = KernelApertureProbe(config: k.config(), memory: k)
        guard case .proven = probe.run() else { return XCTFail("the normal path must still work") }
        let log = probe.logLines().joined(separator: "\n")
        XCTAssertTrue(log.contains("self_pmap (the engine's own)"), log)
        XCTAssertFalse(log.contains("Searching for a pair that IS one"),
                       "no search should be spent when the engine's value is already a root pair")
    }

    func testNoUsableRootPairAnywhereIsStillARefusal() {
        let (k, bogus) = deviceApertureWorld()
        // Remove the real pmap from every slot the search can reach.
        k.set64(k.selfMap + 0x38, bogus)
        k.set64(k.kernelMap + 0x38, bogus)
        let cfg = KernelApertureConfig(selfTask: k.selfTask, selfPmap: bogus,
                                       selfProc: k.selfProc, selfProcRo: k.selfProcRo)
        let probe = KernelApertureProbe(config: cfg, memory: k)
        guard case .unproven(let reason) = probe.run() else {
            return XCTFail("with no root pair the probe must report unproven, not a proof")
        }
        XCTAssertTrue(reason.contains("bias"), reason)
        // ROUND 48: with sub-page roots allowed, the bogus pair DOES pass the structural
        // filter. Refusal must therefore come from the PROOF failing, and the log must say
        // so — a structural pass is never a verdict.
        XCTAssertTrue(reason.contains("no candidate bias"), reason)
        XCTAssertTrue(probe.logLines().contains { $0.contains("did not prove") },
                      probe.logLines().joined(separator: "\n"))
    }

    func testTheSearchStaysInsideTheReadBudget() {
        let (k, bogus) = deviceApertureWorld()
        let cfg = KernelApertureConfig(selfTask: k.selfTask, selfPmap: bogus,
                                       selfProc: k.selfProc, selfProcRo: k.selfProcRo,
                                       readBudget: 40)
        let probe = KernelApertureProbe(config: cfg, memory: k)
        _ = probe.run()
        XCTAssertLessThanOrEqual(probe.readsPerformed, 40)
    }
}
