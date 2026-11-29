//
//  JITSupportTests.swift
//  AltStoreForkKitTests
//
//  Round 18: what JIT can and cannot do, pinned as tests.
//
//  These are the decisions that silently turn "Enable JIT" into a no-op on device, so each one is
//  asserted here rather than discovered from another device log:
//
//    * which backend is chosen from the entitlements we actually have,
//    * whether a truncated `p_comm` can be matched to a real process (it is 15 characters),
//    * the ptrace request numbers (a wrong number is an EINVAL on device, not a compile error),
//    * the reason string a failure surfaces to the user.
//

import XCTest
@testable import AltStoreForkKit

final class JITSupportTests: XCTestCase {

    // MARK: csops

    func testDebuggedFlagIsTheKernelBit() {
        XCTAssertTrue(JITSupport.isDebugged(csFlags: JITSupport.csDebuggedFlag))
        XCTAssertTrue(JITSupport.isDebugged(csFlags: JITSupport.csDebuggedFlag | JITSupport.csHardFlag))
        XCTAssertFalse(JITSupport.isDebugged(csFlags: JITSupport.csHardFlag))
        XCTAssertFalse(JITSupport.isDebugged(csFlags: 0))
    }

    // MARK: ptrace request numbers

    func testPtraceRequestsMatchTheHeaders() {
        // sys/ptrace.h: PT_TRACE_ME 0, PT_DETACH 11, PT_ATTACHEXC 14. These are passed straight to
        // ptrace(), so a wrong value fails on device with EINVAL instead of at compile time.
        XCTAssertEqual(JITSupport.ptTraceMe, 0)
        XCTAssertEqual(JITSupport.ptDetach, 11)
        XCTAssertEqual(JITSupport.ptAttachEXC, 14)
    }

    // MARK: Process matching

    func testExactNameMatches() {
        let candidates = [
            JITSupport.ProcessCandidate(pid: 100, name: "SpringBoard"),
            JITSupport.ProcessCandidate(pid: 200, name: "LiveContainer")
        ]

        XCTAssertEqual(JITSupport.matchProcess(name: "LiveContainer", pid: nil, candidates: candidates)?.pid, 200)
        // Case-insensitive: the request carries the executable name, which can differ in case.
        XCTAssertEqual(JITSupport.matchProcess(name: "livecontainer", pid: nil, candidates: candidates)?.pid, 200)
    }

    func testTruncatedProcessNameMatches() {
        // `p_comm` holds 15 characters plus the terminator, so a longer executable name arrives
        // truncated. Without this rule, "Enable JIT" would answer "process not found" for a running
        // app — the kind of dead end this round is removing.
        let longName = "DeltaEmulatorExtended"          // 21 characters
        let truncated = String(longName.prefix(JITSupport.processNameLimit))
        let candidates = [JITSupport.ProcessCandidate(pid: 42, name: truncated)]

        XCTAssertEqual(JITSupport.matchProcess(name: longName, pid: nil, candidates: candidates)?.pid, 42)
    }

    func testShortNameNeverMatchesByPrefix() {
        // "Delta" must not match "DeltaEmulator" just because one is a prefix of the other: that
        // would hand JIT to a process the user did not ask for.
        let candidates = [JITSupport.ProcessCandidate(pid: 7, name: "DeltaEmulator")]
        XCTAssertNil(JITSupport.matchProcess(name: "Delta", pid: nil, candidates: candidates))
    }

    func testExplicitPIDWins() {
        let candidates = [
            JITSupport.ProcessCandidate(pid: 10, name: "LiveContainer"),
            JITSupport.ProcessCandidate(pid: 11, name: "LiveContainer")
        ]

        XCTAssertEqual(JITSupport.matchProcess(name: "LiveContainer", pid: 11, candidates: candidates)?.pid, 11)
    }

    func testUnknownProcessMatchesNothing() {
        let candidates = [JITSupport.ProcessCandidate(pid: 1, name: "launchd")]
        XCTAssertNil(JITSupport.matchProcess(name: "LiveContainer", pid: nil, candidates: candidates))
        XCTAssertNil(JITSupport.matchProcess(name: nil, pid: nil, candidates: candidates))
        XCTAssertNil(JITSupport.matchProcess(name: "", pid: nil, candidates: candidates))
    }

    // MARK: Capability decisions

    func testTrollStoreBuildPrefersTheServerAttach() {
        // task_for_pid-allow is the key the server needs; with it, the server does the work.
        let capability = JITCapability(isTrollStoreInstalled: true,
                                       hasGetTaskAllow: true,
                                       isSandboxed: false,
                                       isDebugged: false,
                                       hasTaskForPidAllow: true)
        XCTAssertEqual(capability.preferredBackend, .serverAttach)
        XCTAssertEqual(capability.availableBackends, [.serverAttach, .selfAttach])
        XCTAssertTrue(capability.isJITAvailable)
    }

    func testSandboxedBuildWithoutTaskPortUsesOnlySelfAttach() {
        let capability = JITCapability(isTrollStoreInstalled: true,
                                       hasGetTaskAllow: true,
                                       isSandboxed: false,
                                       hasTaskForPidAllow: false)
        XCTAssertEqual(capability.availableBackends, [.selfAttach])
    }

    func testBuildWithoutTaskForPidAllowCannotAttach() {
        // This is exactly what build 89 was: get-task-allow present, no task_for_pid-allow, so the
        // server path was taken and rejected. The reason must name the missing key.
        let capability = JITCapability(isTrollStoreInstalled: true,
                                       hasGetTaskAllow: true,
                                       isSandboxed: true,
                                       hasTaskForPidAllow: false,
                                       isDebugged: false)
        XCTAssertEqual(capability.availableBackends, [.unavailable])
        XCTAssertFalse(capability.isJITAvailable)

        let reason = JITSupport.unavailableReason(capability: capability)
        XCTAssertNotNil(reason)
        XCTAssertTrue(reason!.contains("task_for_pid-allow"))
    }

    func testDegenerateCapabilityHasNoBackend() {
        // No get-task-allow and no task port: nothing on the device can help this build.
        let capability = JITCapability()
        XCTAssertFalse(capability.isJITAvailable)
        XCTAssertEqual(capability.preferredBackend, .unavailable)
    }

    func testDebuggedProcessReportsEnabled() {
        let capability = JITCapability(hasGetTaskAllow: true,
                                       isSandboxed: false,
                                       isDebugged: true,
                                       hasTaskForPidAllow: true)
        XCTAssertTrue(JITSupport.statusLine(capability: capability).contains("CS_DEBUGGED"))
        XCTAssertNil(JITSupport.unavailableReason(capability: capability))
    }

    func testRequirementsMentionDeveloperModeAndTheEntitlement() {
        // Both are required on iOS 16 and neither is something the app can fix by itself, so the
        // screen has to state them instead of pretending the attach will work.
        let text = JITSupport.attachRequirements.joined(separator: " ")
        XCTAssertTrue(text.contains("Developer Mode"))
        XCTAssertTrue(text.contains("task_for_pid-allow"))
        XCTAssertTrue(text.contains("get-task-allow"))
    }

    // MARK: Failure reporting

    func testReportStoreRemembersTheLastFailure() {
        let store = JITAttachReportStore()
        XCTAssertNil(store.lastFailure)

        store.record(failure: "ptrace failed with errno 1")
        XCTAssertEqual(store.lastFailure, "ptrace failed with errno 1")

        store.record(failure: nil)
        XCTAssertNil(store.lastFailure)
    }
}
