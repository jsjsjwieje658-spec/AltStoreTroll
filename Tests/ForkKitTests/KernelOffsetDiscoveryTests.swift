//
//  KernelOffsetDiscoveryTests.swift
//  AltStore (fork) — round 34.
//
//  The point of these tests is the REFUSALS. A unique match is easy; the dangerous
//  cases are "the value appeared twice" and "a read failed", because on a device
//  those become a write through a guessed offset, i.e. a kernel panic.
//

import XCTest
@testable import AltStoreForkKit

/// A synthetic `struct proc` plus one ucred, addressed like real kernel memory.
private struct SyntheticKernel: KernelMemoryReading {
    var words: [UInt64: UInt64] = [:]
    /// Addresses that exist but cannot be read (models a flaky primitive).
    var unreadable: Set<UInt64> = []

    func read64(_ address: UInt64) -> UInt64? {
        if unreadable.contains(address) { return nil }
        return words[address]
    }

    /// Writes a UInt32 at a byte offset, preserving the other half of the word.
    mutating func put32(_ base: UInt64, _ byteOffset: Int, _ value: UInt32) {
        let wordAddress = base + UInt64(byteOffset - (byteOffset % 8))
        var word = words[wordAddress] ?? 0
        if byteOffset % 8 == 0 {
            word = (word & 0xFFFFFFFF00000000) | UInt64(value)
        } else {
            word = (word & 0x00000000FFFFFFFF) | (UInt64(value) << 32)
        }
        words[wordAddress] = word
    }

    mutating func put64(_ base: UInt64, _ byteOffset: Int, _ value: UInt64) {
        words[base + UInt64(byteOffset)] = value
    }
}

final class KernelOffsetDiscoveryTests: XCTestCase {

    private let procAddress: UInt64 = 0xFFFFFFE1A0000000
    private let ucredAddress: UInt64 = 0xFFFFFFE1B0000000
    private let pid: UInt32 = 1168
    private let uid: UInt32 = 501
    /// The real cs_flags of the crashed build, from the .ips.
    private let csFlags: UInt32 = 0x22002305

    /// A proc image where every field appears exactly once.
    private func healthyKernel() -> SyntheticKernel {
        var kernel = SyntheticKernel()
        // Fill the window so absent fields are genuinely absent, not zero-matches.
        for offset in stride(from: 0, to: 0x400, by: 8) {
            kernel.put64(procAddress, offset, 0xDEADBEEF00000000 + UInt64(offset))
        }
        kernel.put32(procAddress, 0x10, pid)
        kernel.put32(procAddress, 0x2C8, csFlags)
        kernel.put64(procAddress, 0xD8, ucredAddress)

        for offset in stride(from: 0, to: 0x60, by: 8) {
            kernel.put64(ucredAddress, offset, 0xCCCCCCCC00000000 + UInt64(offset))
        }
        kernel.put32(ucredAddress, 0x18, uid)
        return kernel
    }

    private func invariants(selfProc: UInt64? = nil) -> OffsetDiscoveryInvariants {
        OffsetDiscoveryInvariants(pid: pid, uid: uid, csFlags: csFlags,
                                  selfProc: selfProc ?? procAddress)
    }

    // MARK: Happy path

    func testUniqueMatchesAreFoundAtTheRightByteOffsets() {
        let result = KernelOffsetDiscovery.discover(invariants(), memory: healthyKernel())

        XCTAssertEqual(result.procPID, .unique(0x10))
        XCTAssertEqual(result.procCSFlags, .unique(0x2C8))
        XCTAssertEqual(result.procUCred, .unique(0xD8))
        XCTAssertEqual(result.ucredUID, .unique(0x18))
        XCTAssertEqual(result.ucredAddress, ucredAddress)
        XCTAssertEqual(result.failedReads, 0)
        XCTAssertTrue(result.canPatchCSFlags)
        XCTAssertTrue(result.canPatchCredentials)
    }

    func testSandboxIsNeverDiscoverable() {
        let result = KernelOffsetDiscovery.discover(invariants(), memory: healthyKernel())
        XCTAssertFalse(result.canClearSandbox,
                       "the MAC label has no value this process can know, so it must never be guessed")
        XCTAssertEqual(result.evidence["kexp.disc.canSandbox"], "no")
    }

    func testFieldInTheHighHalfOfAWordIsFound() {
        var kernel = healthyKernel()
        // Move cs_flags from 0x2C8 (low half) to 0x2CC (high half of the same word).
        kernel.put32(procAddress, 0x2C8, 0)
        kernel.put32(procAddress, 0x2CC, csFlags)

        let result = KernelOffsetDiscovery.discover(invariants(), memory: kernel)
        XCTAssertEqual(result.procCSFlags, .unique(0x2CC))
    }

    // MARK: Refusals — the cases that would otherwise panic a device

    func testAmbiguousPidIsRefused() {
        var kernel = healthyKernel()
        kernel.put32(procAddress, 0x40, pid)   // a second p_pid-looking field

        let result = KernelOffsetDiscovery.discover(invariants(), memory: kernel)
        XCTAssertEqual(result.procPID, .ambiguous([0x10, 0x40]))
        XCTAssertFalse(result.canPatchCSFlags,
                       "an unconfirmed proc must disqualify the cs_flags write too")
    }

    func testAmbiguousCSFlagsIsRefused() {
        var kernel = healthyKernel()
        kernel.put32(procAddress, 0x100, csFlags)

        let result = KernelOffsetDiscovery.discover(invariants(), memory: kernel)
        XCTAssertEqual(result.procCSFlags, .ambiguous([0x100, 0x2C8]))
        XCTAssertFalse(result.canPatchCSFlags)
        XCTAssertTrue(result.canPatchCredentials, "an unrelated field must not be disqualified")
    }

    func testMissingCSFlagsIsRefused() {
        var kernel = healthyKernel()
        kernel.put32(procAddress, 0x2C8, 0)

        let result = KernelOffsetDiscovery.discover(invariants(), memory: kernel)
        XCTAssertEqual(result.procCSFlags, .notFound)
        XCTAssertFalse(result.canPatchCSFlags)
    }

    func testTwoUcredCandidatesAreAmbiguousEvenWhenEachFieldMatchesOnce() {
        var kernel = healthyKernel()
        let secondUcred: UInt64 = 0xFFFFFFE1C0000000
        for offset in stride(from: 0, to: 0x60, by: 8) {
            kernel.put64(secondUcred, offset, 0xDDDDDDDD00000000 + UInt64(offset))
        }
        kernel.put32(secondUcred, 0x18, uid)
        kernel.put64(procAddress, 0xE0, secondUcred)

        let result = KernelOffsetDiscovery.discover(invariants(), memory: kernel)
        XCTAssertEqual(result.procUCred, .ambiguous([0xD8, 0xE0]))
        XCTAssertFalse(result.canPatchCredentials)
        XCTAssertNil(result.ucredAddress, "an ambiguous slot must not publish an address")
    }

    func testFailedReadDisqualifiesEveryWrite() {
        var kernel = healthyKernel()
        kernel.unreadable.insert(procAddress + 0x100)

        let result = KernelOffsetDiscovery.discover(invariants(), memory: kernel)
        XCTAssertEqual(result.failedReads, 1)

        let plan = KernelPatchPlanner.plan(discovery: result, csFlagsBefore: csFlags,
                                           sandboxProfileVerified: true)
        XCTAssertFalse(plan.writesAnything,
                       "a flaky read primitive must not be written through at all")
        XCTAssertTrue(plan.refusalReasons.contains { $0.contains("kernel read(s) failed") })
    }

    func testUnusableInvariantsAttemptNothing() {
        let kernel = healthyKernel()
        let zeroProc = OffsetDiscoveryInvariants(pid: pid, uid: uid, csFlags: csFlags, selfProc: 0)
        let result = KernelOffsetDiscovery.discover(zeroProc, memory: kernel)

        XCTAssertEqual(result.procPID, .notAttempted("unusable invariants"))
        XCTAssertEqual(result.pointerProbes, 0)
        XCTAssertFalse(result.canPatchCSFlags)
        XCTAssertFalse(result.canPatchCredentials)
    }

    func testZeroCSFlagsIsUnusableBecauseItCannotValidateAnything() {
        let input = OffsetDiscoveryInvariants(pid: pid, uid: uid, csFlags: 0, selfProc: procAddress)
        XCTAssertFalse(input.isUsable)
    }

    // MARK: Pointer predicate

    func testKernelPointerPredicate() {
        XCTAssertTrue(KernelOffsetDiscovery.isKernelPointer(0xFFFFFFE1A0000000))
        XCTAssertFalse(KernelOffsetDiscovery.isKernelPointer(0), "null is not a pointer")
        XCTAssertFalse(KernelOffsetDiscovery.isKernelPointer(0xFFFFFFE1A0000001), "unaligned")
        XCTAssertFalse(KernelOffsetDiscovery.isKernelPointer(0x0000000102030400), "userspace address")
        XCTAssertFalse(KernelOffsetDiscovery.isKernelPointer(501), "a plain integer must not be dereferenced")
    }

    func testPointerProbeCountIsBounded() {
        var kernel = SyntheticKernel()
        // Every slot looks like a kernel pointer; none contains the uid.
        for offset in stride(from: 0, to: 0x400, by: 8) {
            kernel.put64(procAddress, offset, 0xFFFFFFE200000000 + UInt64(offset))
        }
        let input = OffsetDiscoveryInvariants(pid: pid, uid: uid, csFlags: csFlags,
                                              selfProc: procAddress, maximumPointerProbes: 8)
        let result = KernelOffsetDiscovery.discover(input, memory: kernel)
        XCTAssertEqual(result.pointerProbes, 8, "the dereference count must respect the cap")
    }

    // MARK: Patch plan

    func testTargetCSFlagsMatchesTheRealCrashedBuild() {
        // before = 0x22002305 (the .ips). Add platform|debugged|get-task-allow,
        // remove hard|kill|restrict|enforcement|require-lv.
        XCTAssertEqual(KernelPatchPlanner.targetCSFlags(from: 0x22002305), 0x36000005)
    }

    func testTargetCSFlagsIsIdempotent() {
        let once = KernelPatchPlanner.targetCSFlags(from: 0x22002305)
        XCTAssertEqual(KernelPatchPlanner.targetCSFlags(from: once), once)
    }

    func testPlanOnHealthyKernelAllowsFlagsAndCredentialsButNotSandbox() {
        let result = KernelOffsetDiscovery.discover(invariants(), memory: healthyKernel())
        let plan = KernelPatchPlanner.plan(discovery: result, csFlagsBefore: csFlags,
                                           sandboxProfileVerified: false)
        XCTAssertTrue(plan.patchCSFlags)
        XCTAssertTrue(plan.patchCredentials)
        XCTAssertFalse(plan.clearSandbox)
        XCTAssertEqual(plan.csFlagsAfter, 0x36000005)
        XCTAssertTrue(plan.refusalReasons.contains { $0.contains("Sandbox MAC slot") })
    }

    func testPlanNeverClearsSandboxEvenWithAVerifiedProfile() {
        let result = KernelOffsetDiscovery.discover(invariants(), memory: healthyKernel())
        let plan = KernelPatchPlanner.plan(discovery: result, csFlagsBefore: csFlags,
                                           sandboxProfileVerified: true)
        XCTAssertFalse(plan.clearSandbox,
                       "this round does not implement a sandbox-slot write; claiming otherwise would be a lie")
    }

    func testEvidenceKeysAreStableForTheExport() {
        let result = KernelOffsetDiscovery.discover(invariants(), memory: healthyKernel())
        let evidence = result.evidence
        XCTAssertEqual(evidence["kexp.disc.pid"], "0x10")
        XCTAssertEqual(evidence["kexp.disc.csflags"], "0x2c8")
        XCTAssertEqual(evidence["kexp.disc.canCSFlags"], "yes")
        XCTAssertEqual(evidence["kexp.disc.ucredAddr"], "0xffffffe1b0000000")
        XCTAssertEqual(result.logLines().count, 6)
    }

    func testHalfWordHelpers() {
        XCTAssertEqual(KernelOffsetDiscovery.lowHalf(0x1122334455667788), 0x55667788)
        XCTAssertEqual(KernelOffsetDiscovery.highHalf(0x1122334455667788), 0x11223344)
    }
}
