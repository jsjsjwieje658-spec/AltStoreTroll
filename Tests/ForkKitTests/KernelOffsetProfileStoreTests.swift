//
//  KernelOffsetProfileStoreTests.swift
//  Round 36. A verified chain must survive a relaunch, be reusable as a prior, and be
//  shareable to another device on the same build — without ever becoming an unverified
//  "trusted table".
//

import XCTest
@testable import AltStoreForkKit

final class KernelOffsetProfileStoreTests: XCTestCase {

    private func chain(tRo: UInt64 = 0x350) -> KernelResolvedChain {
        KernelResolvedChain(
            inpcbInpSocket: 0x40, socketSoBackgroundThread: 0x288,
            threadTRo: tRo, threadRoProc: 0x10, procPProcRo: 0x18,
            procPPid: 0x60, procRoPCSFlags: 0x1c, procRoPUcred: 0x20,
            ucredCrUid: 0x18,
            selfProc: 0xffffffe198406000, selfProcRo: 0xffffffe0b7770000,
            selfUcred: 0xffffffe0c8880000)
    }

    private func profile(build: String = "20H392", machine: String = "iPhone10,5",
                         tRo: UInt64 = 0x350, at: TimeInterval = 1_800_000_000,
                         evidence: [String] = ["prior verified"]) -> KernelLearnedProfile {
        KernelLearnedProfile(
            iosBuild: build, machine: machine, iosMajor: 16, iosMinor: 7,
            chain: chain(tRo: tRo), procRoTask: 0x8,
            verifiedPid: 974, verifiedUid: 501, verifiedCSFlags: 0x22003305,
            verifiedAt: at, evidence: evidence)
    }

    // MARK: Round trip

    func testRememberThenLoad() {
        let store = KernelOffsetProfileStore(storage: KernelInMemoryProfileStorage())
        XCTAssertTrue(store.remember(profile()))
        let loaded = store.profile(build: "20H392", machine: "iPhone10,5")
        XCTAssertNotNil(loaded)
        XCTAssertEqual(loaded?.threadTRo, 0x350)
        XCTAssertEqual(loaded?.verifiedCSFlags, 0x22003305)
    }

    func testKeyIncludesBothBuildAndMachine() {
        let store = KernelOffsetProfileStore(storage: KernelInMemoryProfileStorage())
        store.remember(profile())
        XCTAssertNil(store.profile(build: "20H392", machine: "iPhone10,6"),
                     "a different chip must not inherit the profile")
        XCTAssertNil(store.profile(build: "20H364", machine: "iPhone10,5"),
                     "a different build must not inherit the profile")
    }

    func testForget() {
        let store = KernelOffsetProfileStore(storage: KernelInMemoryProfileStorage())
        store.remember(profile())
        store.forget(build: "20H392", machine: "iPhone10,5")
        XCTAssertNil(store.profile(build: "20H392", machine: "iPhone10,5"))
    }

    // MARK: A learned profile becomes a prior

    func testProfileBecomesAPriorThatOverridesTheBuiltIn() {
        let p = profile(tRo: 0x340)
        let prior = p.asPrior()
        XCTAssertEqual(prior.threadTRo, 0x340)
        XCTAssertTrue(prior.evidence.contains("learned on iPhone10,5"))
        let resolved = KernelOffsetPriors.prior(major: 16, minor: 7, extra: [prior])
        XCTAssertEqual(resolved?.threadTRo, 0x340)
    }

    func testStoreSuppliesPriorsForTheResolver() {
        let store = KernelOffsetProfileStore(storage: KernelInMemoryProfileStorage())
        store.remember(profile(tRo: 0x340))
        let priors = store.priors(build: "20H392", machine: "iPhone10,5")
        XCTAssertEqual(priors.count, 1)
        XCTAssertEqual(priors.first?.threadTRo, 0x340)
    }

    func testNoProfileMeansNoExtraPriors() {
        let store = KernelOffsetProfileStore(storage: KernelInMemoryProfileStorage())
        XCTAssertTrue(store.priors(build: "20H392", machine: "iPhone10,5").isEmpty)
    }

    /// The whole point: a learned profile lets the next launch skip the search entirely.
    func testLearnedProfileResolvesWithoutSpeculativeReads() {
        let store = KernelOffsetProfileStore(storage: KernelInMemoryProfileStorage())
        store.remember(profile(tRo: 0x340))

        let k = FakeKernel()
        k.populate(pid: 974, uid: 501, csFlags: 0x22003305, tRo: 0x340)
        let inv = KernelChainInvariants(pid: 974, uid: 501, csFlags: 0x22003305,
                                        rwSocketPcb: k.inpcb, iosMajor: 16, iosMinor: 7)
        let r = KernelChainResolver(invariants: inv, memory: k)
        let extra = store.priors(build: "20H392", machine: "iPhone10,5")
        guard let resolved = r.resolve(extraPriors: extra).chain else {
            return XCTFail("learned prior should resolve")
        }
        XCTAssertEqual(resolved.threadTRo, 0x340)
        XCTAssertLessThan(r.readsPerformed, 20)
    }

    // MARK: Unusable profiles are never trusted

    func testUnusableProfileIsNotRemembered() {
        let store = KernelOffsetProfileStore(storage: KernelInMemoryProfileStorage())
        let broken = KernelLearnedProfile(
            iosBuild: "20H392", machine: "iPhone10,5", iosMajor: 16, iosMinor: 7,
            chain: chain(tRo: 0), procRoTask: 0x8,
            verifiedPid: 974, verifiedUid: 501, verifiedCSFlags: 0x22003305,
            verifiedAt: 1_800_000_000, evidence: ["x"])
        XCTAssertFalse(broken.isUsable)
        XCTAssertFalse(store.remember(broken))
        XCTAssertNil(store.profile(build: "20H392", machine: "iPhone10,5"))
    }

    func testProfileWithNoVerificationTimeIsUnusable() {
        XCTAssertFalse(profile(at: 0).isUsable)
    }

    func testProfileWithEmptyBuildIsUnusable() {
        XCTAssertFalse(profile(build: "").isUsable)
    }

    func testCorruptStorageIsIgnored() {
        let storage = KernelInMemoryProfileStorage()
        storage.saveData(Data("not json".utf8), forKey: "fork.esign.kernelProfile.20H392|iPhone10,5")
        let store = KernelOffsetProfileStore(storage: storage)
        XCTAssertNil(store.profile(build: "20H392", machine: "iPhone10,5"))
    }

    // MARK: Sharing between devices

    func testExportImportRoundTrip() {
        let store = KernelOffsetProfileStore(storage: KernelInMemoryProfileStorage())
        let json = store.exportJSON(profile())
        XCTAssertNotNil(json)
        let imported = store.importJSON(json!)
        XCTAssertEqual(imported, profile())
    }

    func testImportAndRememberMakesItAvailableOnThisDevice() {
        let source = KernelOffsetProfileStore(storage: KernelInMemoryProfileStorage())
        let json = source.exportJSON(profile(tRo: 0x348))!

        let target = KernelOffsetProfileStore(storage: KernelInMemoryProfileStorage())
        XCTAssertTrue(target.importAndRemember(json))
        XCTAssertEqual(target.profile(build: "20H392", machine: "iPhone10,5")?.threadTRo, 0x348)
    }

    func testImportRefusesGarbage() {
        let store = KernelOffsetProfileStore(storage: KernelInMemoryProfileStorage())
        XCTAssertNil(store.importJSON("{}"))
        XCTAssertNil(store.importJSON("nonsense"))
        XCTAssertFalse(store.importAndRemember("{}"))
    }

    /// An import with no evidence is an unverified claim. That is the "trusted table"
    /// problem this round removed, so it must be refused.
    func testImportRefusesAProfileWithNoEvidence() {
        let store = KernelOffsetProfileStore(storage: KernelInMemoryProfileStorage())
        let json = store.exportJSON(profile(evidence: []))!
        XCTAssertNil(store.importJSON(json))
        XCTAssertFalse(store.importAndRemember(json))
    }

    func testExportIsStableAndReadable() {
        let store = KernelOffsetProfileStore(storage: KernelInMemoryProfileStorage())
        let a = store.exportJSON(profile())!
        let b = store.exportJSON(profile())!
        XCTAssertEqual(a, b, "sorted keys make the export diffable between devices")
        XCTAssertTrue(a.contains("\"threadTRo\""))
        XCTAssertTrue(a.contains("20H392"))
    }
}
