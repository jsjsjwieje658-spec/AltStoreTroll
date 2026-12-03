import XCTest
@testable import AltStoreForkKit

/// ROUND 45 — does the round-44 fix actually reach the gate the user saw?
///
/// Round 44 fixed a comparison inside the resolver. The user's symptom, however, was
/// `kexp.gate.offsets FAILED offsets-unavailable` at PREFLIGHT, before any run. Fixing
/// the resolver only helps if the whole chain downstream of it holds:
///
///   resolver .resolved(chain)
///     -> KernelLearnedProfile(chain:)          (controller)
///     -> store.remember()                      requires profile.isUsable
///     -> store.profile(build:machine:)         re-checks isUsable + build + machine
///     -> KernelOffsetProfile.current()         (app target: file, then learned)
///     -> ExploitPreflightInput.hasVerifiedOffsetProfile
///     -> gate 4 in ExploitPreflight.evaluate
///
/// Every link above was read in the source this round; these tests execute the ForkKit
/// part of it end to end, so a future change to isUsable, the store key, or the gate
/// cannot silently re-break escalation while the resolver tests stay green.
///
/// The build/machine and the cs_flags values are the reporting device's own:
/// iPhone10,5 / 20H392, kernel 0x22002305 vs csops 0x22003305 (one CS_ENFORCEMENT bit).
final class KernelEscalateGateChainTests: XCTestCase {

    private let build = "20H392"
    private let machine = "iPhone10,5"
    private let pid: UInt32 = 269
    private let uid: UInt32 = 501

    /// Escalate, not probe: `requiresPostExploit` is what makes gate 4 a hard gate.
    private func escalatePreflight(profileExists: Bool) -> ExploitPreflightResult {
        ExploitPreflight.evaluate(ExploitPreflightInput(
            userOptedIn: true,
            isSandboxedInstall: true,
            iosMajor: 16, iosMinor: 7, iosPatch: 16,
            hasVerifiedOffsetProfile: profileExists,
            profileIsLegacyUnverified: true,
            allowUnverifiedBranch: true,
            requiresPostExploit: true))
    }

    private func learn(_ chain: KernelResolvedChain,
                       into store: KernelOffsetProfileStore) -> KernelLearnedProfile {
        KernelLearnedProfile(
            iosBuild: build, machine: machine, iosMajor: 16, iosMinor: 7,
            chain: chain, procRoTask: KernelOffsetPriors.stableProcRoTask,
            verifiedPid: pid, verifiedUid: uid, verifiedCSFlags: 0x22003305,
            verifiedAt: 1_800_000_000, evidence: ["round 45 chain test"])
    }

    /// The whole point: a chain that only verifies BECAUSE of the volatile-bit tolerance
    /// must still produce a usable profile, and that profile must open the offsets gate.
    func testTheVolatileBitFixReachesTheOffsetsGate() {
        let k = FakeKernel()
        k.populate(pid: pid, uid: uid, csFlags: 0x22002305)   // what the kernel really held
        let inv = KernelChainInvariants(pid: pid, uid: uid, csFlags: 0x22003305,
                                        rwSocketPcb: k.inpcb, iosMajor: 16, iosMinor: 7,
                                        selfProc: k.proc)
        guard let chain = KernelChainResolver(invariants: inv, memory: k).resolve().chain else {
            return XCTFail("round 44 must resolve this; without it nothing downstream runs")
        }

        let store = KernelOffsetProfileStore(storage: KernelInMemoryProfileStorage())
        let profile = learn(chain, into: store)
        XCTAssertTrue(profile.isUsable, "an unusable profile is never saved, so the gate would stay shut")
        XCTAssertTrue(store.remember(profile), "remember() refused the profile")

        let loaded = store.profile(build: build, machine: machine)
        XCTAssertNotNil(loaded, "the controller reads the profile back by build+machine")

        let result = escalatePreflight(profileExists: loaded != nil)
        XCTAssertTrue(result.mayRun, "the offsets gate must now pass: \(String(describing: result.refusal))")
        XCTAssertNil(result.refusal)
    }

    /// The control. A difference in a NON-volatile bit still fails resolution, so no
    /// profile is learned and the gate still refuses with exactly the user's error.
    /// Without this, the test above could pass for reasons unrelated to round 44.
    func testANonVolatileDifferenceStillLeavesTheGateShut() {
        let k = FakeKernel()
        k.populate(pid: pid, uid: uid, csFlags: 0x22003304)   // CS_VALID cleared
        let inv = KernelChainInvariants(pid: pid, uid: uid, csFlags: 0x22003305,
                                        rwSocketPcb: k.inpcb, iosMajor: 16, iosMinor: 7,
                                        selfProc: k.proc)
        XCTAssertNil(KernelChainResolver(invariants: inv, memory: k).resolve().chain)

        let store = KernelOffsetProfileStore(storage: KernelInMemoryProfileStorage())
        XCTAssertNil(store.profile(build: build, machine: machine))

        let result = escalatePreflight(profileExists: false)
        XCTAssertFalse(result.mayRun)
        XCTAssertEqual(result.refusal, .offsetsUnavailable,
                       "this is the exact refusal the device reported")
        XCTAssertEqual(result.refusal?.title, "No verified kernel offsets for this device")
    }

    /// Baseline: nothing learned yet => escalate refuses. This is the state the device
    /// was in, and it is why a PROBE run has to succeed once before escalate can pass.
    func testEscalateRefusesUntilAProbeHasLearnedAProfile() {
        let store = KernelOffsetProfileStore(storage: KernelInMemoryProfileStorage())
        XCTAssertNil(store.profile(build: build, machine: machine))
        XCTAssertEqual(escalatePreflight(profileExists: false).refusal, .offsetsUnavailable)

        // A probe-only run does not need the profile, and says SKIPPED rather than passed.
        let probe = ExploitPreflight.evaluate(ExploitPreflightInput(
            userOptedIn: true, isSandboxedInstall: true,
            iosMajor: 16, iosMinor: 7, iosPatch: 16,
            hasVerifiedOffsetProfile: false, profileIsLegacyUnverified: true,
            allowUnverifiedBranch: true, requiresPostExploit: false))
        XCTAssertTrue(probe.mayRun, "a probe must still be allowed to run and learn")
    }

    /// A profile learned on another build or chip must NOT open this device's gate.
    /// Struct layout differs across builds; trusting a foreign profile is a panic.
    func testALearnedProfileDoesNotOpenTheGateForAnotherBuildOrMachine() {
        let k = FakeKernel()
        k.populate(pid: pid, uid: uid, csFlags: 0x22002305)
        let inv = KernelChainInvariants(pid: pid, uid: uid, csFlags: 0x22003305,
                                        rwSocketPcb: k.inpcb, iosMajor: 16, iosMinor: 7,
                                        selfProc: k.proc)
        guard let chain = KernelChainResolver(invariants: inv, memory: k).resolve().chain else {
            return XCTFail("expected resolution")
        }
        let store = KernelOffsetProfileStore(storage: KernelInMemoryProfileStorage())
        XCTAssertTrue(store.remember(learn(chain, into: store)))

        XCTAssertNil(store.profile(build: "20H388", machine: machine), "different build")
        XCTAssertNil(store.profile(build: build, machine: "iPhone14,5"), "different chip")
        XCTAssertNotNil(store.profile(build: build, machine: machine), "the right pair still works")
    }
}
