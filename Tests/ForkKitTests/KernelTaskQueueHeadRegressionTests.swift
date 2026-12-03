//
//  KernelTaskQueueHeadRegressionTests.swift
//  AltStoreForkKit — round 49.
//
//  THE DEVICE FAILURE THIS FILE PINS
//  ---------------------------------
//  Device log, iPhone10,5 / 16.7.16 (20H392), round 48 build:
//
//      bias: self_pmap ... SUB-PAGE ... candidate bias 0xffffffe84e000000     ← round 48 worked
//      bias: testing candidate ... against the backref proof
//      bias: ... produced a structurally plausible bias but no proof
//      reads: 389 performed, 0 refused (budget 2048); nothing written
//      ✗ Prove a writable aperture alias — bias could not be calibrated
//
//  The bias was RIGHT. What failed was reaching kernel_task, the only pmap whose root maps
//  kernel virtual addresses. `tasks` is a circular queue whose sentinel is the global
//  queue_head_t in the kernel image:
//
//      queue.h:752-767  queue_enter: (elt)->field.next = head; (head)->prev = elt
//      queue.h:201-204  struct queue_entry { next@0x00, prev@0x08 }
//      task.c:1808      queue_enter(&tasks, new_task, task_t, tasks)
//      task.c:1005-1010 kernel_task is created FIRST, so it is at the head of the queue
//
//  Round 48 required every list pointer to be a zone object within 32 GiB of selfTask. The
//  sentinel is 0xcd9873ae8 away, so the walk broke instead of wrapping — kernel_task was
//  never visited. These tests reproduce that exact topology.
//

import XCTest
@testable import AltStoreForkKit

final class KernelTaskQueueHeadRegressionTests: XCTestCase {

    private func deviceWorld() -> DeviceShapedKernel {
        let k = DeviceShapedKernel()
        k.populate()
        k.installQueueHeadTopology()
        return k
    }

    private func probe(_ k: DeviceShapedKernel, readBudget: Int = 4096) -> KernelApertureProbe {
        KernelApertureProbe(config: k.config(readBudget: readBudget), memory: k)
    }

    // MARK: - The arithmetic that made the old gate fail

    /// No code under test: the sentinel really is outside the window round 48 used.
    func testTheQueueHeadIsOutsideTheOldZoneWindow() {
        let selfTask: UInt64 = 0xffffffe33cea0518
        let kernelBase: UInt64 = 0xfffffff016714000
        let window: UInt64 = 0x800000000            // 32 GiB, the round-48 zoneWindow
        let lo = selfTask - window, hi = selfTask + window
        XCTAssertFalse(kernelBase >= lo && kernelBase <= hi,
                       "the kernel image is outside the task zone window — that is why the walk broke")
        XCTAssertEqual(kernelBase - selfTask, 0xcd9873ae8)
    }

    // MARK: - The walk must traverse the sentinel

    func testTheTasksQueueHeadIsTraversedAndKernelTaskIsReached() {
        let k = deviceWorld()
        let p = probe(k)
        guard let f = p.run().finding else {
            return XCTFail("the queue head must be wrapped, not rejected\n"
                         + p.logLines().joined(separator: "\n"))
        }
        XCTAssertEqual(f.bias, k.deviceBias)
        XCTAssertEqual(f.kernelTask, k.kernelTask, "the proof must come from kernel_task's root")
        XCTAssertEqual(f.kernelPmap, k.kernelPmap)
        XCTAssertEqual(f.alias, k.aliasOfProcRo)
        XCTAssertEqual(f.provenBackref, k.selfProc)
        let log = p.logLines().joined(separator: "\n")
        XCTAssertTrue(log.contains("QUEUE HEAD"), log)
        XCTAssertTrue(log.contains("task(s) visited"), log)
    }

    /// The sentinel must be identified by head.prev == the task we came from, never assumed.
    func testAForeignPointerOutsideTheZoneIsStillRejected() {
        // Discovery must succeed first, so the run actually reaches the traversal step.
        let k = DeviceShapedKernel()
        k.populate()                                  // our next is a real task: discovery passes
        // Point that root at an all-zero page: every descriptor reads 0, so the walk stops
        // at the first level and the traversal must advance to the next task.
        k.set64(k.kernelPmap + 0x00, k.va(0x840000000))
        k.set64(k.kernelTask + k.taskTasksOff, k.queueHead)
        // Someone else's object: a kernel VA outside the zone, but head.prev is not the task
        // we came from (we came from kernelTask, this says selfTask).
        k.set64(k.queueHead + 0x08, k.selfTask)
        let p = probe(k)
        guard case .unproven = p.run() else {
            return XCTFail("a pointer that fails the head.prev equality must stop the walk")
        }
        XCTAssertTrue(p.logLines().contains { $0.contains("NOT the tasks queue head") },
                      p.logLines().joined(separator: "\n"))
    }

    /// A head whose first entry is not a task must not be followed.
    func testAHeadWithNoUsableFirstTaskStops() {
        let k = deviceWorld()
        k.set64(k.queueHead + 0x00, 0xfffffff016000000)   // another kernel-image address
        let p = probe(k)
        guard case .unproven = p.run() else {
            return XCTFail("head.next must be a task in the zone before it is followed")
        }
    }

    /// The traversal must still be bounded even though the list is long.
    func testTheTraversalStaysInsideTheReadBudget() {
        let k = deviceWorld()
        let p = probe(k, readBudget: 80)
        _ = p.run()
        XCTAssertLessThanOrEqual(p.readsPerformed, 80)
    }

    /// Two rounds ended with "did not prove" and no detail. The log must now say WHERE.
    func testTheWalkReportsWhereItStopped() {
        let k = DeviceShapedKernel()
        k.populate()
        // An all-zero root page: no translation can complete at any level.
        k.set64(k.kernelPmap + 0x00, k.va(0x840000000))
        let p = probe(k)
        _ = p.run()
        let log = p.logLines().joined(separator: "\n")
        XCTAssertTrue(log.contains("deepest translation reached L"), log)
        XCTAssertTrue(log.contains("Furthest attempt"), log)
    }

    /// Reaching kernel_task must not weaken the anchor: a wrong word still refuses.
    func testTheSentinelWrapDoesNotWeakenTheBackrefProof() {
        let k = deviceWorld()
        k.set64(k.aliasOfProcRo, k.selfProc ^ 0x40)
        let p = probe(k)
        guard case .unproven = p.run() else {
            return XCTFail("traversal is not a licence to accept a wrong backref")
        }
        XCTAssertTrue(k.writtenAddresses.isEmpty)
    }

    // MARK: - End to end on the device topology

    func testTheDeviceTopologyReachesThePhysicalWrite() {
        let k = deviceWorld()
        let p = probe(k)
        guard let finding = p.run().finding else {
            return XCTFail("no proof on the device topology\n" + p.logLines().joined(separator: "\n"))
        }
        let report = KernelPhysicalCredentialWriter(finding: finding, config: k.writeConfig(),
                                                   reader: k, writer: k).run()
        guard case .written = report.csFlags else {
            return XCTFail("cs_flags: \(report.csFlags)\n" + report.log.joined(separator: "\n"))
        }
        guard case .written = report.credentials else {
            return XCTFail("cr_uid: \(report.credentials)\n" + report.log.joined(separator: "\n"))
        }
        XCTAssertEqual(k.get64(k.selfUcred + 0x18) & 0xFFFFFFFF, 0, "uid is 0 through the zone VA")
        let zonePages: Set<UInt64> = [k.selfProcRo & ~UInt64(0x3FFF), k.selfUcred & ~UInt64(0x3FFF)]
        for a in k.writtenAddresses {
            XCTAssertFalse(zonePages.contains(a & ~UInt64(0x3FFF)),
                           "wrote a zone VA: 0x\(String(a, radix: 16))")
        }
    }
}
