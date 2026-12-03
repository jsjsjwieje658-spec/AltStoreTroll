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

    /// ROUND 48 — the credential path, which is what the device actually has.
    ///
    /// mac_process.c:94  mac_cred_label_alloc → mac_labelzone_alloc
    /// mac_label.c:74    → zalloc_ro_update_elem(..., &empty_label)
    /// mac_label.c:48    empty_label sets no .l_owner  ⇒ l_owner == 0
    ///
    /// Round 47b demanded l_owner == &cr_label and therefore reported 0/24 on a healthy
    /// device. A credential label with l_owner == 0 must be identified.
    private func credentialWorld() -> SurveyKernel {
        let k = world()
        for (i, _) in procs.enumerated() {
            let label: UInt64 = 0xffffffe199200000 + UInt64(i) * 0x100
            k.mem[label + 0x00] = 0        // l_owner == 0, the credential path
        }
        return k
    }

    func testItIdentifiesCredentialLabelsWithNoOwner() {
        let r = survey(credentialWorld()).run()
        XCTAssertEqual(r.visited, 3)
        XCTAssertEqual(r.identified, 3, "l_owner == 0 is CORRECT for a credential label")
        XCTAssertEqual(r.ownerZero, 3)
        XCTAssertEqual(r.slotSet, [3, 2, 0, 0])
        XCTAssertEqual(r.varyingSlots, [1], "the Sandbox candidate must still surface")
        XCTAssertTrue(r.summary.contains("credential path"), r.summary)
    }

    /// The offset histogram is the evidence that tells us which offset is right on a build
    /// with no symbols. It must attribute the hit to the offset that actually worked.
    func testItRecordsWhichCandidateOffsetIdentifiedTheLabel() {
        let r = survey(credentialWorld()).run()
        XCTAssertEqual(r.offsetHits.reduce(0, +), 3)
        XCTAssertEqual(r.offsetHits.first, 3, "+0x78 is the first candidate and the one used")
        XCTAssertTrue(r.summary.contains("offset hits"), r.summary)
    }

    /// A foreign object must still be rejected: relaxing the owner rule is not a licence
    /// to treat any pointer as a label.
    func testAForeignOwnerIsStillRejected() {
        let k = credentialWorld()
        for (i, _) in procs.enumerated() {
            let label: UInt64 = 0xffffffe199200000 + UInt64(i) * 0x100
            k.mem[label + 0x00] = 0xffffffe1deadbeef      // neither 0 nor &cr_label
        }
        let r = survey(k).run()
        XCTAssertEqual(r.identified, 0)
        XCTAssertTrue(r.lines.contains { $0.contains("l_owner=0xffffffe1deadbeef") },
                      "the rejected owner must be named so the device log is diagnosable")
    }

    /// A non-canonical pointer (e.g. PAC-signed on arm64e) is reported raw, never stripped
    /// silently — the reporting device is A11 and has no PAC at all.
    func testANonCanonicalPointerIsReportedNotStripped() {
        let k = credentialWorld()
        let cred: UInt64 = 0xffffffe199100000
        k.mem[cred + 0x78] = 0x001affe199200000        // high bits wrong for a kernel VA
        let r = survey(k).run()
        XCTAssertTrue(r.lines.contains { $0.contains("+0x78=0x1affe199200000") },
                      r.lines.joined(separator: "\n"))
    }

    /// ROUND 48 — the discriminator that "varies" cannot provide.
    ///
    /// kernel_proc (pid 0) and launchd (pid 1) are not confined by Sandbox on iOS, while
    /// ordinary apps are. A slot EMPTY for both and SET for an app is behaving like
    /// Sandbox; a slot set for all three is behaving like AMFI. Still only a CANDIDATE.
    private func pidWorld() -> SurveyKernel {
        let k = SurveyKernel()
        let pids: [UInt64] = [0, 1, 501]
        for (i, p) in procs.enumerated() {
            let ro: UInt64 = 0xffffffe199000000 + UInt64(i) * 0x100
            let cred: UInt64 = 0xffffffe199100000 + UInt64(i) * 0x100
            let label: UInt64 = 0xffffffe199200000 + UInt64(i) * 0x100
            k.mem[p + 0x00] = procs[(i + 1) % procs.count]
            k.mem[p + 0x18] = ro
            k.mem[p + 0x60] = pids[i]
            k.mem[ro + 0x00] = p
            k.mem[ro + 0x20] = cred
            k.mem[cred + 0x78] = label
            k.mem[label + 0x00] = 0                              // credential path
            k.mem[label + 0x08] = 0xffffffe19a000000 + UInt64(i)  // AMFI-like: set for all
            k.mem[label + 0x10] = pids[i] > 1 ? 0xffffffe19b000000 : 0   // Sandbox-like
            k.mem[label + 0x18] = 0
        }
        return k
    }

    func testItCorrelatesAnEmptySlotForLowPidsWithSandbox() {
        let r = survey(pidWorld()).run()
        XCTAssertEqual(r.lowPidCount, 2, "pid 0 and pid 1 were both reached")
        XCTAssertEqual(r.slotSetLowPid, [2, 0, 0, 0])
        XCTAssertEqual(r.slotSetAppPid, [1, 1, 0, 0])
        XCTAssertEqual(r.sandboxCandidatesByPid, [1],
                       "empty for pid<=1 and set for an app is the stronger candidate")
        XCTAssertEqual(r.alwaysSetSlots, [0], "the AMFI-like slot is excluded")
        XCTAssertTrue(r.summary.contains("still not verified"), r.summary)
    }

    /// With no low-pid process reached, the correlation must be reported as UNAVAILABLE
    /// rather than silently returning an empty list that looks like "no candidate".
    func testTheCorrelationIsUnavailableWhenNoLowPidProcessWasReached() {
        let r = survey(credentialWorld()).run()
        XCTAssertEqual(r.lowPidCount, 0)
        XCTAssertTrue(r.sandboxCandidatesByPid.isEmpty)
        XCTAssertTrue(r.summary.contains("correlation unavailable"), r.summary)
    }

    /// The walk was widened to reach pid 0/1; it must still be bounded.
    func testTheWiderWalkStaysInsideItsBudget() {
        let k = credentialWorld()
        let s = survey(k, maxProcs: 160, budget: 40)
        let r = s.run()
        XCTAssertLessThanOrEqual(r.reads, 40)
    }

    /// ROUND 49 — the device's ACTUAL label layout.
    ///
    /// From the 160-process device log: adjacent labels are exactly 0x20 apart (e.g.
    /// 0xffffffe125fc1440 and 0xffffffe125fc1460), so sizeof(struct label) = 32 = 8 + 3*8
    /// ⇒ MAC_MAX_SLOTS = 3 (_label.h:70-84), NOT 4. Slot 3 was therefore reading the NEXT
    /// element's l_owner — which is why it looked like a pointer into the proc region and
    /// "varied". And slot 2 read 0xffffffffffffffff everywhere, which mac_label.c:43/184
    /// define as the ENCODED EMPTY slot, not a label pointer.
    private func deviceLayoutWorld() -> SurveyKernel {
        let k = SurveyKernel()
        let base: UInt64 = 0xffffffe125fc1440
        let pids: [UInt64] = [890, 680, 624, 346]
        for (i, p) in procs.enumerated() {
            let ro: UInt64 = 0xffffffe125e48580 + UInt64(i) * 0x100
            let cred: UInt64 = 0xffffffe172a6ce80 + UInt64(i) * 0x100
            let label = base + UInt64(i) * 0x20            // adjacent zone elements
            k.mem[p + 0x00] = procs[(i + 1) % procs.count]
            k.mem[p + 0x18] = ro
            k.mem[p + 0x60] = pids[i]
            k.mem[ro + 0x00] = p
            k.mem[ro + 0x20] = cred
            k.mem[cred + 0x78] = label
            k.mem[label + 0x00] = 0                        // l_owner == 0, credential path
            k.mem[label + 0x08] = 0xffffffe50be4a3e0 + UInt64(i)   // s0: set for all
            // s1: EMPTY (encoded) for one process, set for the others
            k.mem[label + 0x10] = pids[i] == 680 ? UInt64.max : 0xffffffe1729f2350 + UInt64(i)
            k.mem[label + 0x18] = UInt64.max               // s2: NULL_SLOT everywhere
            // s3 would be the NEXT element's l_owner. Make it a proc-region pointer for one
            // element so the phantom "varying slot 3" is reproduced and must be excluded.
            k.mem[label + 0x20] = (i == 1) ? 0xffffffe33cea0668 : 0
        }
        return k
    }

    func testItInfersThreeSlotsFromAdjacentLabelSpacing() {
        let r = survey(deviceLayoutWorld()).run()
        XCTAssertEqual(r.labelElementSize, 32, "adjacent labels are 0x20 apart on the device")
        XCTAssertEqual(r.effectiveSlots, 3, "8-byte l_owner + 3 slots")
        XCTAssertEqual(r.slotSet.count, 3, "the out-of-bounds slot must not be counted at all")
        XCTAssertEqual(r.visited, 3)
        XCTAssertTrue(r.lines.contains { $0.contains("OUT OF BOUNDS") },
                      r.lines.joined(separator: "\n"))
        XCTAssertTrue(r.summary.contains("3 real slots"), r.summary)
    }

    func testItDecodesNullSlotAsEmptyNotSet() {
        let r = survey(deviceLayoutWorld()).run()
        // Three processes: s0 set for all 3; s1 set for 2 and encoded-empty for 1;
        // s2 encoded-empty for all 3.
        XCTAssertEqual(r.slotSet, [3, 2, 0])
        XCTAssertEqual(r.slotEmpty, [0, 1, 3])
        XCTAssertEqual(r.varyingSlotsDecoded, [1], "slot 1 is the honest varying candidate")
        XCTAssertEqual(r.alwaysSetSlots, [0])
        XCTAssertTrue(r.lines.contains { $0.contains("empty(NULL_SLOT)") },
                      "the encoded empty value must be labelled, not shown as a pointer")
    }

    /// The pids where a slot is empty are what lets userspace names settle Sandbox vs AMFI.
    func testItReportsWhichPidsHaveAnEmptySlot() {
        let r = survey(deviceLayoutWorld()).run()
        XCTAssertEqual(r.emptySlotPids[1], [680])
        XCTAssertTrue(r.lines.contains { $0.contains("slot 1 is EMPTY for pid(s) 680") },
                      r.lines.joined(separator: "\n"))
        XCTAssertTrue(r.lines.contains { $0.contains("tell Sandbox from AMFI") })
    }

    /// With spacing that does not determine the size, it must SAY SO instead of guessing.
    func testItRefusesToGuessTheElementSizeFromAmbiguousSpacing() {
        let r = survey(credentialWorld()).run()      // labels 0x100 apart: not adjacent elements
        XCTAssertEqual(r.labelElementSize, 0)
        XCTAssertTrue(r.summary.contains("NOT determined"), r.summary)
        XCTAssertTrue(r.lines.contains { $0.contains("did not determine sizeof(label)") })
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
