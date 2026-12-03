//
//  KernelChainResolverTests.swift
//  Round 36. A fake kernel that models the real object graph, so the resolver's search
//  can be exercised without a device — including the exact failure that rebooted the
//  reporting phone and the exact failure my own round-35 guard caused.
//

import XCTest
@testable import AltStoreForkKit

/// A sparse kernel memory. Addresses are real-looking zone addresses from the device's
/// own panic log / exploit log, so the zone-neighbourhood constraint is exercised for real.
final class FakeKernel: KernelMemoryReading {
    private var words: [UInt64: UInt64] = [:]
    private(set) var readLog: [UInt64] = []
    /// Addresses that refuse (models a rejected read without killing the primitive).
    var refusing: Set<UInt64> = []
    var failAll = false

    // Object bases taken from the reporting device's logs.
    let inpcb: UInt64 = 0xffffffdfe95c4800
    let socket: UInt64 = 0xffffffe205a7c520
    let thread: UInt64 = 0xffffffe198405038
    let threadRo: UInt64 = 0xffffffe0a1234000
    let proc: UInt64 = 0xffffffe198406000
    let procRo: UInt64 = 0xffffffe0b7770000
    let ucred: UInt64 = 0xffffffe0c8880000

    func set64(_ address: UInt64, _ value: UInt64) {
        words[address & ~7] = value
    }

    func set32(_ address: UInt64, _ value: UInt32) {
        let base = address & ~7
        let existing = words[base] ?? 0
        if address % 8 == 0 {
            words[base] = (existing & 0xFFFFFFFF00000000) | UInt64(value)
        } else {
            words[base] = (existing & 0x00000000FFFFFFFF) | (UInt64(value) << 32)
        }
    }

    func read64(_ address: UInt64) -> UInt64? {
        readLog.append(address)
        if failAll || refusing.contains(address & ~7) { return nil }
        return words[address & ~7] ?? 0
    }

    /// Build a consistent graph with the given offsets.
    func populate(pid: UInt32, uid: UInt32, csFlags: UInt32,
                  inpSocket: UInt64 = 0x40, soBgThread: UInt64 = 0x288,
                  tRo: UInt64 = 0x350, trProc: UInt64 = 0x10,
                  pProcRo: UInt64 = 0x18, pPid: UInt64 = 0x60,
                  roCSFlags: UInt64 = 0x1c, roUcred: UInt64 = 0x20,
                  crUid: UInt64 = 0x18) {
        set64(inpcb + inpSocket, socket)
        set64(socket + soBgThread, thread)
        set64(thread + tRo, threadRo)
        set64(threadRo + trProc, proc)
        set32(proc + pPid, pid)
        set64(proc + pProcRo, procRo)
        set32(procRo + roCSFlags, csFlags)
        set64(procRo + roUcred, ucred)
        set32(ucred + crUid, uid)
    }
}

final class KernelChainResolverTests: XCTestCase {

    private let pid: UInt32 = 974
    private let uid: UInt32 = 501
    private let csFlags: UInt32 = 0x22003305

    private func invariants(_ k: FakeKernel, major: Int = 16, minor: Int = 7,
                            budget: Int = 4096) -> KernelChainInvariants {
        KernelChainInvariants(pid: pid, uid: uid, csFlags: csFlags,
                              rwSocketPcb: k.inpcb, iosMajor: major, iosMinor: minor,
                              readBudget: budget)
    }

    // MARK: The happy path

    func testResolvesIOS16WithTheCorrectedPrior() {
        let k = FakeKernel()
        k.populate(pid: pid, uid: uid, csFlags: csFlags)
        let r = KernelChainResolver(invariants: invariants(k), memory: k)
        let result = r.resolve()
        guard let chain = result.chain else { return XCTFail("expected resolution, got \(result)") }
        XCTAssertEqual(chain.threadTRo, 0x350)
        XCTAssertEqual(chain.selfProc, k.proc)
        XCTAssertEqual(chain.selfProcRo, k.procRo)
        XCTAssertEqual(chain.selfUcred, k.ucred)
        // The prior is right, so this must be cheap — no exploring reads.
        XCTAssertLessThan(r.readsPerformed, 20)
    }

    func testPriorPathDoesNotExplore() {
        let k = FakeKernel()
        k.populate(pid: pid, uid: uid, csFlags: csFlags)
        let r = KernelChainResolver(invariants: invariants(k), memory: k)
        _ = r.resolve()
        // Every read must be inside one of the real objects, never a speculative address.
        let objects = [k.inpcb, k.socket, k.thread, k.threadRo, k.proc, k.procRo, k.ucred]
        for address in k.readLog {
            XCTAssertTrue(objects.contains { address >= $0 && address < $0 + 0x1000 },
                          "read at 0x\(String(address, radix: 16)) is outside every known object")
        }
    }

    // MARK: The reboot, reproduced and then fixed by search

    /// This is the round-35 device failure: t_ro at 0x358 instead of 0x350. The resolver
    /// must NOT follow the garbage; it must search and find 0x350.
    func testSearchCorrectsTheOffsetThatRebootedTheDevice() {
        let k = FakeKernel()
        // Real layout uses 0x350; put a garbage "pointer" at the wrong 0x358 slot.
        k.populate(pid: pid, uid: uid, csFlags: csFlags, tRo: 0x350)
        k.set64(k.thread + 0x358, 0x7000000008)   // the exact value from the panic log
        let prior = KernelChainPrior(
            major: 16, inpcbInpSocket: 0x40, socketSoBackgroundThread: 0x288,
            threadTRo: 0x358, threadRoProc: 0x10, procPProcRo: 0x18, procRoTask: 0x8,
            procPPid: 0x60, procRoPCSFlags: 0x1c, procRoPUcred: 0x20, ucredCrUid: 0x18,
            evidence: "test: the wrong upstream value")
        let r = KernelChainResolver(invariants: invariants(k), memory: k)
        let result = r.resolve(extraPriors: [prior])
        guard let chain = result.chain else { return XCTFail("expected the search to recover, got \(result)") }
        XCTAssertEqual(chain.threadTRo, 0x350)
        XCTAssertTrue(r.logLines().contains { $0.contains("thread.t_ro") && $0.contains("verified") })
    }

    /// The garbage value must never be dereferenced. Following it is what panicked XNU.
    func testThePanicAddressIsNeverDereferenced() {
        let k = FakeKernel()
        k.populate(pid: pid, uid: uid, csFlags: csFlags)
        k.set64(k.thread + 0x358, 0x7000000008)
        let prior = KernelChainPrior(
            major: 16, inpcbInpSocket: 0x40, socketSoBackgroundThread: 0x288,
            threadTRo: 0x358, threadRoProc: 0x10, procPProcRo: 0x18, procRoTask: 0x8,
            procPPid: 0x60, procRoPCSFlags: 0x1c, procRoPUcred: 0x20, ucredCrUid: 0x18,
            evidence: "test")
        let r = KernelChainResolver(invariants: invariants(k), memory: k)
        _ = r.resolve(extraPriors: [prior])
        XCTAssertFalse(k.readLog.contains(0x7000000008),
                       "the resolver dereferenced the address that panicked the device")
        XCTAssertFalse(k.readLog.contains { $0 >= 0x7000000000 && $0 < 0x7100000000 })
    }

    func testSearchCorrectsSoBackgroundThread() {
        let k = FakeKernel()
        k.populate(pid: pid, uid: uid, csFlags: csFlags, soBgThread: 0x2a0)
        let r = KernelChainResolver(invariants: invariants(k), memory: k)
        guard let chain = r.resolve().chain else { return XCTFail("no resolution") }
        XCTAssertEqual(chain.socketSoBackgroundThread, 0x2a0)
    }

    func testSearchCorrectsPidOffset() {
        let k = FakeKernel()
        k.populate(pid: pid, uid: uid, csFlags: csFlags, pPid: 0x68)
        let r = KernelChainResolver(invariants: invariants(k), memory: k)
        guard let chain = r.resolve().chain else { return XCTFail("no resolution") }
        XCTAssertEqual(chain.procPPid, 0x68)
    }

    // MARK: Refusals must not abort discovery (lesson 2)

    func testARefusedReadDoesNotStopTheSearch() {
        let k = FakeKernel()
        k.populate(pid: pid, uid: uid, csFlags: csFlags, tRo: 0x348)
        // Some speculative reads refuse; the resolver must keep going and still find it.
        k.refusing = [k.thread + 0x350, k.thread + 0x358]
        let r = KernelChainResolver(invariants: invariants(k), memory: k)
        guard let chain = r.resolve().chain else { return XCTFail("refusals aborted discovery") }
        XCTAssertEqual(chain.threadTRo, 0x348)
        XCTAssertGreaterThan(r.refusedReadsEncountered, 0)
    }

    // MARK: Ambiguity is failure (lesson 4)

    /// Ambiguity governs the SEARCH stage: the prior is wrong, and two different offsets
    /// both produce a fully consistent chain. Nothing distinguishes them, so refuse.
    func testTwoValidSolutionsAreReportedAmbiguous() {
        let k = FakeKernel()
        k.populate(pid: pid, uid: uid, csFlags: csFlags, tRo: 0x350)
        // A second, equally consistent chain at 0x360.
        k.set64(k.thread + 0x360, k.threadRo)
        // Force the search by supplying a prior that does not verify.
        let wrongPrior = KernelChainPrior(
            major: 16, inpcbInpSocket: 0x40, socketSoBackgroundThread: 0x288,
            threadTRo: 0x390, threadRoProc: 0x10, procPProcRo: 0x18, procRoTask: 0x8,
            procPPid: 0x60, procRoPCSFlags: 0x1c, procRoPUcred: 0x20, ucredCrUid: 0x18,
            evidence: "test: a prior outside the search window of either solution")
        let r = KernelChainResolver(invariants: invariants(k), memory: k)
        let result = r.resolve(extraPriors: [wrongPrior])
        if case .ambiguous = result {} else {
            XCTFail("two consistent offset sets must be ambiguous, got \(result)")
        }
        XCTAssertNil(result.chain, "an ambiguous result must not expose a chain")
    }

    /// The complement, and it is deliberate: a prior that verifies all three invariants is
    /// accepted immediately, without speculative reads. Exploring for alternatives would
    /// add dereferences that can fault, for no gain against three 32-bit matches.
    func testAVerifiedPriorIsAcceptedWithoutExploringAlternatives() {
        let k = FakeKernel()
        k.populate(pid: pid, uid: uid, csFlags: csFlags, tRo: 0x350)
        k.set64(k.thread + 0x360, k.threadRo)   // an alternative exists but is not consulted
        let r = KernelChainResolver(invariants: invariants(k), memory: k)
        guard let chain = r.resolve().chain else { return XCTFail("prior should verify") }
        XCTAssertEqual(chain.threadTRo, 0x350)
        XCTAssertFalse(k.readLog.contains(k.thread + 0x360),
                       "a verified prior must not trigger speculative reads")
    }

    // MARK: Wrong process is never accepted

    func testChainLeadingToAnotherProcessIsRejected() {
        let k = FakeKernel()
        k.populate(pid: 1, uid: 0, csFlags: 0xdeadbeef)   // launchd, not us
        let r = KernelChainResolver(invariants: invariants(k), memory: k)
        XCTAssertNil(r.resolve().chain)
    }

    func testMatchingPidButWrongCsFlagsIsRejected() {
        let k = FakeKernel()
        k.populate(pid: pid, uid: uid, csFlags: 0x11111111)
        let r = KernelChainResolver(invariants: invariants(k), memory: k)
        XCTAssertNil(r.resolve().chain, "cs_flags is an independent check and must be enforced")
    }

    func testMatchingPidAndCsFlagsButWrongUidIsRejected() {
        let k = FakeKernel()
        k.populate(pid: pid, uid: 0, csFlags: csFlags)
        let r = KernelChainResolver(invariants: invariants(k), memory: k)
        XCTAssertNil(r.resolve().chain, "uid is an independent check and must be enforced")
    }

    // MARK: Budgets and refusals

    func testReadBudgetIsEnforced() {
        let k = FakeKernel()   // empty memory: nothing verifies
        let r = KernelChainResolver(invariants: invariants(k, budget: 40), memory: k)
        _ = r.resolve()
        XCTAssertLessThanOrEqual(r.readsPerformed, 40)
    }

    func testNoAnchorIsRefused() {
        let k = FakeKernel()
        let inv = KernelChainInvariants(pid: pid, uid: uid, csFlags: csFlags,
                                        rwSocketPcb: 0, iosMajor: 16, iosMinor: 7)
        let result = KernelChainResolver(invariants: inv, memory: k).resolve()
        if case .refused = result {} else { XCTFail("expected refusal, got \(result)") }
    }

    func testUnsupportedVersionIsRefused() {
        let k = FakeKernel()
        let result = KernelChainResolver(invariants: invariants(k, major: 14, minor: 0), memory: k).resolve()
        if case .refused = result {} else { XCTFail("expected refusal for iOS 14, got \(result)") }
    }

    func testEmptyMemoryIsNotFoundNotResolved() {
        let k = FakeKernel()
        let result = KernelChainResolver(invariants: invariants(k), memory: k).resolve()
        if case .notFound = result {} else { XCTFail("expected notFound, got \(result)") }
    }

    // MARK: Safety envelope

    func testObjectPointerRejectsThePanicValueAndUnalignedAndDistant() {
        let k = FakeKernel()
        let r = KernelChainResolver(invariants: invariants(k), memory: k)
        XCTAssertFalse(r.isObjectPointer(0x7000000008), "the panic address")
        XCTAssertFalse(r.isObjectPointer(0), "NULL")
        XCTAssertFalse(r.isObjectPointer(0x16fed2778), "userspace")
        XCTAssertFalse(r.isObjectPointer(k.proc + 4), "zalloc objects are 8-aligned")
        XCTAssertFalse(r.isObjectPointer(0xfffffff027fc8000), "kernel text is not a zone object near the anchor")
        XCTAssertTrue(r.isObjectPointer(k.proc))
        XCTAssertTrue(r.isObjectPointer(k.ucred))
    }

    // MARK: Every supported line has a usable prior

    func testEverySupportedLineHasAUsablePrior() {
        for (major, minor) in [(15, 2), (15, 7), (16, 0), (16, 7), (17, 1), (17, 5), (18, 0), (18, 7), (26, 0)] {
            let p = KernelOffsetPriors.prior(major: major, minor: minor)
            XCTAssertNotNil(p, "no prior for \(major).\(minor)")
            XCTAssertTrue(KernelOffsetPriors.isUsable(p!), "unusable prior for \(major).\(minor)")
            XCTAssertFalse(p!.evidence.isEmpty, "prior for \(major).\(minor) has no provenance")
        }
    }

    func testUnsupportedLinesHaveNoPrior() {
        XCTAssertNil(KernelOffsetPriors.prior(major: 14, minor: 8))
        XCTAssertNil(KernelOffsetPriors.prior(major: 15, minor: 1))
        XCTAssertNil(KernelOffsetPriors.prior(major: 27, minor: 0))
    }

    func testExternalPriorOverridesBuiltIn() {
        let custom = KernelChainPrior(
            major: 16, inpcbInpSocket: 0x40, socketSoBackgroundThread: 0x288,
            threadTRo: 0x340, threadRoProc: 0x10, procPProcRo: 0x18, procRoTask: 0x8,
            procPPid: 0x60, procRoPCSFlags: 0x1c, procRoPUcred: 0x20, ucredCrUid: 0x18,
            evidence: "discovered on another iPhone10,5")
        let p = KernelOffsetPriors.prior(major: 16, minor: 7, extra: [custom])
        XCTAssertEqual(p?.threadTRo, 0x340, "a learned prior must be able to override the built-in one")
    }

    func testUnusableExternalPriorIsDropped() {
        let broken = KernelChainPrior(
            major: 16, inpcbInpSocket: 0, socketSoBackgroundThread: 0x288,
            threadTRo: 0x350, threadRoProc: 0x10, procPProcRo: 0x18, procRoTask: 0x8,
            procPPid: 0x60, procRoPCSFlags: 0x1c, procRoPUcred: 0x20, ucredCrUid: 0x18,
            evidence: "broken")
        XCTAssertFalse(KernelOffsetPriors.isUsable(broken))
        XCTAssertFalse(KernelOffsetPriors.merged(with: [broken]).contains(broken))
    }

    // MARK: A learned prior makes the next device cheap

    func testLearnedPriorResolvesWithoutSearch() {
        let k = FakeKernel()
        k.populate(pid: pid, uid: uid, csFlags: csFlags, tRo: 0x340)
        let learned = KernelChainPrior(
            major: 16, inpcbInpSocket: 0x40, socketSoBackgroundThread: 0x288,
            threadTRo: 0x340, threadRoProc: 0x10, procPProcRo: 0x18, procRoTask: 0x8,
            procPPid: 0x60, procRoPCSFlags: 0x1c, procRoPUcred: 0x20, ucredCrUid: 0x18,
            evidence: "learned")
        let r = KernelChainResolver(invariants: invariants(k), memory: k)
        XCTAssertNotNil(r.resolve(extraPriors: [learned]).chain)
        XCTAssertLessThan(r.readsPerformed, 20, "a learned prior must avoid the search")
    }

    // MARK: Evidence is always produced

    func testResolutionAlwaysLogsProvenanceAndReadCounts() {
        let k = FakeKernel()
        k.populate(pid: pid, uid: uid, csFlags: csFlags)
        let r = KernelChainResolver(invariants: invariants(k), memory: k)
        _ = r.resolve()
        let lines = r.logLines()
        XCTAssertTrue(lines.contains { $0.contains("prior:") })
        XCTAssertTrue(lines.contains { $0.contains("invariants:") })
        XCTAssertTrue(lines.contains { $0.contains("reads:") })
    }
}

// MARK: - Round 37: the failure the device actually reported
//
// văn bản-3.txt, build 2026-12-02-kernel-exploit-auto-offsets:
//   resolver: prior chain failed at credential cross-check through proc_ro after 12 reads
//   resolver: thread.t_ro: no candidate in ±0x40 verified
//   ... all five hops "no candidate" ... 275 reads, 0 refused
//
// The engine had already resolved proc/task/pmap ("source=engine offsets") and pid
// matched, so the first five hops were CORRECT. The break was in the proc_ro credential
// hops — and round 36's hopOrder contained none of them. It re-searched five hops that
// were already right and never looked at the broken one. Guaranteed to fail.
extension KernelChainResolverTests {

    /// A wrong p_ucred alone. Round 36 could not repair this; round 37 must.
    func testSearchRepairsAWrongProcRoUcredOffset() {
        let k = FakeKernel()
        k.populate(pid: 1400, uid: uid, csFlags: csFlags, roUcred: 0x28)
        let inv = KernelChainInvariants(pid: 1400, uid: uid, csFlags: csFlags,
                                        rwSocketPcb: k.inpcb, iosMajor: 16, iosMinor: 7)
        let r = KernelChainResolver(invariants: inv, memory: k)
        guard let chain = r.resolve().chain else {
            return XCTFail("p_ucred 0x20 -> 0x28 must be repairable; log: \(r.logLines())")
        }
        XCTAssertEqual(chain.procRoPUcred, 0x28)
        XCTAssertEqual(chain.selfUcred, k.ucred)
    }

    /// p_csflags is a 32-bit field. With round 36's fixed step of 8, a prior of 0x1c
    /// could only reach 0x14/0x24/0x0c… — never 0x18 or 0x20. Half the plausible
    /// positions were unreachable. Step must be 4 for scalars.
    func testScalarHopUsesFourByteStepSoAdjacentPositionsAreReachable() {
        let k = FakeKernel()
        k.populate(pid: 1400, uid: uid, csFlags: csFlags, roCSFlags: 0x18)
        let inv = KernelChainInvariants(pid: 1400, uid: uid, csFlags: csFlags,
                                        rwSocketPcb: k.inpcb, iosMajor: 16, iosMinor: 7)
        let r = KernelChainResolver(invariants: inv, memory: k)
        guard let chain = r.resolve().chain else {
            return XCTFail("0x1c -> 0x18 is one 4-byte step; log: \(r.logLines())")
        }
        XCTAssertEqual(chain.procRoPCSFlags, 0x18)
    }

    /// p_csflags and p_ucred are adjacent fields of the same embedded proc_ro_data.
    /// When it grows they shift TOGETHER, so no single-hop trial can ever verify the
    /// whole chain. Stage C searches a shared delta.
    func testSharedProcRoDataShiftIsRepaired() {
        let k = FakeKernel()
        k.populate(pid: 1400, uid: uid, csFlags: csFlags, roCSFlags: 0x24, roUcred: 0x28)
        let inv = KernelChainInvariants(pid: 1400, uid: uid, csFlags: csFlags,
                                        rwSocketPcb: k.inpcb, iosMajor: 16, iosMinor: 7)
        let r = KernelChainResolver(invariants: inv, memory: k)
        guard let chain = r.resolve().chain else {
            return XCTFail("a shared +8 proc_ro_data shift must be repairable; log: \(r.logLines())")
        }
        XCTAssertEqual(chain.procRoPCSFlags, 0x24)
        XCTAssertEqual(chain.procRoPUcred, 0x28)
    }

    /// The search must start at the hop that actually failed, and say so.
    func testTheFailingHopIsNamedAndSearchedFirst() {
        let k = FakeKernel()
        k.populate(pid: 1400, uid: uid, csFlags: csFlags, roUcred: 0x28)
        let inv = KernelChainInvariants(pid: 1400, uid: uid, csFlags: csFlags,
                                        rwSocketPcb: k.inpcb, iosMajor: 16, iosMinor: 7)
        let r = KernelChainResolver(invariants: inv, memory: k)
        _ = r.resolve()
        let log = r.logLines().joined(separator: "\n")
        XCTAssertTrue(log.contains("proc_ro.p_ucred"),
                      "the opaque 'credential cross-check through proc_ro' must be gone: \(log)")
        XCTAssertFalse(log.contains("credential cross-check through proc_ro"))
        XCTAssertTrue(log.contains("searching the failing hop first: proc_ro.p_ucred"), log)
    }

    /// Every credential hop must be reachable by the search, not just the five that
    /// happened to be listed in round 36.
    func testEveryCredentialHopIsSearchable() {
        let cases: [(String, UInt64)] = [("p_proc_ro", 0x20), ("p_csflags", 0x18),
                                        ("p_ucred", 0x28), ("cr_uid", 0x1c)]
        for (name, value) in cases {
            let k = FakeKernel()
            switch name {
            case "p_proc_ro": k.populate(pid: 1400, uid: uid, csFlags: csFlags, pProcRo: value)
            case "p_csflags": k.populate(pid: 1400, uid: uid, csFlags: csFlags, roCSFlags: value)
            case "p_ucred":   k.populate(pid: 1400, uid: uid, csFlags: csFlags, roUcred: value)
            default:          k.populate(pid: 1400, uid: uid, csFlags: csFlags, crUid: value)
            }
            let inv = KernelChainInvariants(pid: 1400, uid: uid, csFlags: csFlags,
                                            rwSocketPcb: k.inpcb, iosMajor: 16, iosMinor: 7)
            let r = KernelChainResolver(invariants: inv, memory: k)
            XCTAssertNotNil(r.resolve().chain, "\(name) at 0x\(String(value, radix: 16)) must be repairable; log: \(r.logLines())")
        }
    }

    /// Widening the search must not weaken the invariants: a wrong pid still fails.
    func testWiderSearchStillRejectsAWrongPid() {
        let k = FakeKernel()
        k.populate(pid: 4321, uid: uid, csFlags: csFlags, roUcred: 0x28)
        let inv = KernelChainInvariants(pid: 1400, uid: uid, csFlags: csFlags,
                                        rwSocketPcb: k.inpcb, iosMajor: 16, iosMinor: 7)
        let r = KernelChainResolver(invariants: inv, memory: k)
        XCTAssertNil(r.resolve().chain, "pid 4321 != 1400 must never resolve")
    }
}

// MARK: - Round 37: ground truth from the engine's own self_proc
//
// The device log shows `self_proc 0xffffffdf0085a590 (source=engine offsets)` — the engine
// had ALREADY recovered proc through its own validated walk, while the resolver was still
// trying to re-derive it through five offsets. Re-deriving a known address through hops
// that could each be wrong is strictly worse than starting from the known address.
extension KernelChainResolverTests {

    private func inv(_ k: FakeKernel, selfProc: UInt64) -> KernelChainInvariants {
        KernelChainInvariants(pid: 1400, uid: uid, csFlags: csFlags,
                              rwSocketPcb: k.inpcb, iosMajor: 16, iosMinor: 7,
                              selfProc: selfProc)
    }

    /// With ground truth, a wrong credential hop is repaired directly from proc.
    func testGroundTruthRepairsCredentialHopsWithoutRewalkingTheChain() {
        let k = FakeKernel()
        k.populate(pid: 1400, uid: uid, csFlags: csFlags, roUcred: 0x28)
        let r = KernelChainResolver(invariants: inv(k, selfProc: k.proc), memory: k)
        guard let chain = r.resolve().chain else {
            return XCTFail("ground truth must repair p_ucred; log: \(r.logLines())")
        }
        XCTAssertEqual(chain.procRoPUcred, 0x28)
        XCTAssertEqual(chain.selfProc, k.proc)
        XCTAssertTrue(r.logLines().joined(separator: "\n").contains("ground truth"),
                      "the ground-truth path must be reported")
    }

    /// Ground truth is cheaper: it must not re-derive proc through the socket chain
    /// while searching the credential hops.
    func testGroundTruthIsCheaperThanBlindSearch() {
        let k = FakeKernel()
        k.populate(pid: 1400, uid: uid, csFlags: csFlags, roCSFlags: 0x24, roUcred: 0x28)
        let blind = KernelChainResolver(invariants: inv(k, selfProc: 0), memory: k)
        _ = blind.resolve()

        let k2 = FakeKernel()
        k2.populate(pid: 1400, uid: uid, csFlags: csFlags, roCSFlags: 0x24, roUcred: 0x28)
        let grounded = KernelChainResolver(invariants: inv(k2, selfProc: k2.proc), memory: k2)
        XCTAssertNotNil(grounded.resolve().chain, "ground truth must resolve the shared shift")
        XCTAssertLessThan(grounded.readsPerformed, blind.readsPerformed,
                          "starting from a known proc must cost fewer reads than re-deriving it")
    }

    /// Ground truth must make the resolver STRICTER, never looser: a chain that reaches a
    /// different proc than the engine's must be rejected even if pid happens to match.
    func testGroundTruthRejectsAChainThatReachesTheWrongProc() {
        let k = FakeKernel()
        k.populate(pid: 1400, uid: uid, csFlags: csFlags)
        // Ask for a proc the chain does not reach.
        let wrong = k.proc &+ 0x1000
        let r = KernelChainResolver(invariants: inv(k, selfProc: wrong), memory: k)
        XCTAssertNil(r.resolve().chain,
                     "a chain reaching 0x\(String(k.proc, radix: 16)) must not satisfy self_proc 0x\(String(wrong, radix: 16))")
    }

    /// A wrong pid is still fatal even when ground truth matches.
    func testGroundTruthStillRequiresThePidToMatch() {
        let k = FakeKernel()
        k.populate(pid: 4321, uid: uid, csFlags: csFlags)
        let r = KernelChainResolver(invariants: inv(k, selfProc: k.proc), memory: k)
        XCTAssertNil(r.resolve().chain, "pid 4321 != 1400 must never resolve")
    }

    /// selfProc = 0 means "engine did not establish it" and must not constrain anything.
    func testZeroGroundTruthIsIgnored() {
        let k = FakeKernel()
        k.populate(pid: 1400, uid: uid, csFlags: csFlags)
        let r = KernelChainResolver(invariants: inv(k, selfProc: 0), memory: k)
        XCTAssertNotNil(r.resolve().chain, "an absent ground truth must not block resolution")
    }

    /// The read budget still governs the ground-truth search.
    func testGroundTruthRespectsTheReadBudget() {
        let k = FakeKernel()
        k.populate(pid: 1400, uid: uid, csFlags: csFlags, roCSFlags: 0x24, roUcred: 0x28)
        let budget = 40
        let i = KernelChainInvariants(pid: 1400, uid: uid, csFlags: csFlags,
                                      rwSocketPcb: k.inpcb, iosMajor: 16, iosMinor: 7,
                                      selfProc: k.proc, readBudget: budget)
        let r = KernelChainResolver(invariants: i, memory: k)
        _ = r.resolve()
        XCTAssertLessThanOrEqual(r.readsPerformed, budget, "discovery must never exceed its budget")
    }
}


// MARK: - Round 42: the ground-truth check is independent because the anchors differ
//
// Round 41 found a check that was X == X: pr_task compared against a self_task the engine
// had derived through that same word. The same question asked of the resolver's
// proc == selfProc has a different answer, and the reason is worth pinning: the engine
// walks from control_socket_pcb, the resolver from rw_socket_pcb, and poc.c:311 sets
// control_socket_pcb = *(rw_socket_pcb + 0x20). Two different inpcbs.
//
// If those anchors are ever unified, the resolver's strongest check becomes a tautology
// while still looking strong. These tests pin the separation; check_round42() pins the
// C premise behind it.
extension KernelChainResolverTests {

    private func inv42(_ k: FakeKernel, selfProc: UInt64) -> KernelChainInvariants {
        KernelChainInvariants(pid: 1400, uid: uid, csFlags: csFlags,
                              rwSocketPcb: k.inpcb, iosMajor: 16, iosMinor: 7,
                              selfProc: selfProc)
    }

    /// The resolver must start at the RW anchor, never at the engine's control anchor.
    func testTheResolverWalksFromTheRwAnchorNotTheControlAnchor() {
        let k = FakeKernel()
        k.populate(pid: 1400, uid: uid, csFlags: csFlags)
        let r = KernelChainResolver(invariants: inv42(k, selfProc: k.proc), memory: k)
        XCTAssertNotNil(r.resolve().chain)
        XCTAssertEqual(k.readLog.first, k.inpcb + 0x40,
                       "the first read must be rw_socket_pcb + inpcb.inp_socket")
        XCTAssertFalse(k.readLog.contains(k.inpcb + 0x20),
                       "deriving control_socket_pcb is the ENGINE's walk, not the resolver's")
    }

    /// Model the real graph: two distinct inpcbs, both leading to the same proc. The
    /// engine used the control one, the resolver uses the RW one, and they agree.
    func testTwoDistinctAnchorsAgreeingOnProcIsGenuineCorroboration() {
        let k = FakeKernel()
        k.populate(pid: 1400, uid: uid, csFlags: csFlags)
        let controlInpcb: UInt64 = 0xffffffdfe95c4c00      // a DIFFERENT inpcb
        k.set64(k.inpcb + 0x20, controlInpcb)              // poc.c:311
        k.set64(controlInpcb + 0x40, k.socket)             // engine's path to the same proc
        XCTAssertNotEqual(controlInpcb, k.inpcb, "the premise is that these are different objects")

        let r = KernelChainResolver(invariants: inv42(k, selfProc: k.proc), memory: k)
        XCTAssertNotNil(r.resolve().chain, "two independent paths reaching proc must resolve")
        XCTAssertEqual(k.readLog.first, k.inpcb + 0x40)
        XCTAssertFalse(k.readLog.contains(controlInpcb + 0x40),
                       "the resolver must not walk the engine's path; that would be circular")
    }

    /// The check still has teeth: an engine proc the RW walk does not reach is rejected.
    func testADisagreeingEngineProcIsStillRejected() {
        let k = FakeKernel()
        k.populate(pid: 1400, uid: uid, csFlags: csFlags)
        let controlInpcb: UInt64 = 0xffffffdfe95c4c00
        k.set64(k.inpcb + 0x20, controlInpcb)
        let r = KernelChainResolver(invariants: inv42(k, selfProc: k.proc &+ 0x1000), memory: k)
        XCTAssertNil(r.resolve().chain,
                     "a different proc from the engine must defeat resolution, not be ignored")
    }
}
// MARK: - Round 44: cs_flags is a live value, so exact equality is a race
//
// The reporting device (uploads/Logexploit có phần chế độ readonly .txt) read
// proc_ro+0x1c = 0x22002305 while csops had reported 0x22003305 — one bit apart,
// CS_ENFORCEMENT (0x1000). Every offset was correct; the resolver still refused all
// nine hops and the gate said "No verified kernel offsets for this device".
//
// Source: kern_proc.c:1724 proc_getcsflags reads that same field, and
// kern_proc.c:1741-1760 proc_csflags_update/set/clear mutate it IN PLACE at runtime
// via zalloc_ro_update_field. So a snapshot compared with == is a race.
extension KernelChainResolverTests {

    private func inv44(_ k: FakeKernel, csFlags: UInt32) -> KernelChainInvariants {
        KernelChainInvariants(pid: pid, uid: uid, csFlags: csFlags,
                              rwSocketPcb: k.inpcb, iosMajor: 16, iosMinor: 7,
                              selfProc: k.proc)
    }

    /// The exact device case: kernel one CS_ENFORCEMENT bit below the csops snapshot.
    /// This MUST resolve — refusing here is what blocked escalation.
    func testResolvesWhenCsFlagsDifferOnlyByTheEnforcementBit() {
        let k = FakeKernel()
        k.populate(pid: pid, uid: uid, csFlags: 0x22002305)   // what the kernel really held
        let r = KernelChainResolver(invariants: inv44(k, csFlags: 0x22003305), memory: k)
        guard let chain = r.resolve().chain else {
            return XCTFail("a single runtime-mutable bit must not defeat resolution")
        }
        XCTAssertEqual(chain.procRoPCSFlags, 0x1c, "the offset was right all along")
        XCTAssertEqual(chain.selfProc, k.proc)
        XCTAssertTrue(r.evidence.contains {
            $0.contains("runtime-mutable bits ignored") && $0.contains("0x1000")
        }, "the ignored bit must be reported, not silently swallowed:\n"
            + r.evidence.joined(separator: "\n"))
    }

    /// The mask is narrow on purpose. CS_VALID (0x1) is NOT runtime-mutable in the
    /// sense we rely on, so a value differing there is still a wrong read.
    func testStillRejectsCsFlagsDifferingInANonVolatileBit() {
        let k = FakeKernel()
        k.populate(pid: pid, uid: uid, csFlags: 0x22003304)   // clears CS_VALID
        let r = KernelChainResolver(invariants: inv44(k, csFlags: 0x22003305), memory: k)
        XCTAssertNil(r.resolve().chain, "a non-volatile difference must still be rejected")
    }

    /// A wholly different value must not slip through either.
    func testStillRejectsACompletelyDifferentCsFlags() {
        let k = FakeKernel()
        k.populate(pid: pid, uid: uid, csFlags: 0xdeadbeef)
        let r = KernelChainResolver(invariants: inv44(k, csFlags: 0x22003305), memory: k)
        XCTAssertNil(r.resolve().chain)
    }

    /// An exact match still works and says nothing about masking.
    func testAnExactCsFlagsMatchDoesNotMentionMasking() {
        let k = FakeKernel()
        k.populate(pid: pid, uid: uid, csFlags: 0x22003305)
        let r = KernelChainResolver(invariants: inv44(k, csFlags: 0x22003305), memory: k)
        XCTAssertNotNil(r.resolve().chain)
        XCTAssertFalse(r.evidence.contains { $0.contains("runtime-mutable bits ignored") },
                       "nothing was ignored, so nothing should be reported")
    }

    /// Pin the mask: it must cover the bits XNU mutates on a live process and must
    /// NOT cover the ones that still discriminate a wrong read.
    func testTheVolatileMaskIsNarrowAndSourceGrounded() {
        let m = KernelChainResolver.csFlagsVolatileMask
        XCTAssertEqual(m & 0x00001000, 0x00001000, "CS_ENFORCEMENT — kern_cs.c:763")
        XCTAssertEqual(m & 0x00000004, 0x00000004, "CS_GET_TASK_ALLOW")
        XCTAssertEqual(m & 0x00000020, 0x00000020, "CS_INVALID_ALLOWED — kern_cs.c:780")
        XCTAssertEqual(m & 0x10000000, 0x10000000, "CS_DEBUGGED")
        XCTAssertEqual(m & 0x04000000, 0x04000000, "CS_PLATFORM_BINARY — kern_cs.c:751")
        XCTAssertEqual(m & 0x00000001, 0, "CS_VALID must still discriminate")
        XCTAssertEqual(m & 0x20000000, 0, "CS_SIGNED must still discriminate")
        XCTAssertEqual(m & 0x00000100, 0, "CS_HARD must still discriminate")
        XCTAssertEqual(m & 0x00000200, 0, "CS_KILL must still discriminate")
        XCTAssertEqual(m & 0x00002000, 0, "CS_REQUIRE_LV must still discriminate")
    }

    /// kern_fork.c:983 sets p_uniqueid = ++nextuniqueid, a counter SEPARATE from pid.
    /// In the device log it happened to equal pid (0x10d == 269). That is a coincidence
    /// and must never become an acceptance criterion, so the resolver must not read it.
    func testTheResolverDoesNotUsePUniqueidAsAnInvariant() {
        let k = FakeKernel()
        k.populate(pid: pid, uid: uid, csFlags: 0x22003305)
        k.set64(k.procRo + 0x10, 0x999)          // uniqueid deliberately NOT pid
        let r = KernelChainResolver(invariants: inv44(k, csFlags: 0x22003305), memory: k)
        XCTAssertNotNil(r.resolve().chain, "uniqueid is irrelevant to identification")
        XCTAssertFalse(k.readLog.contains(k.procRo + 0x10),
                       "p_uniqueid must not be read as an invariant")
    }
}
