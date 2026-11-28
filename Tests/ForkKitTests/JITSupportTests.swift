//
//  JITSupportTests.swift
//  AltStoreForkKitTests
//
//  Round 15: what JIT can and cannot do, pinned as tests. The rules come from
//  RESEARCH_NOTES.md (TrollStore 2.0.12 README, PojavLauncher `ccaa941`, StikDebug/iOS 17.4),
//  and the point of testing them here is that a wrong decision silently turns "Enable JIT"
//  into a no-op on device — which is exactly the bug this round started from.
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

    // MARK: TrollStore URL scheme

    func testEnableJITURLMatchesTrollStoreFormat() {
        let url = JITSupport.enableJITURL(bundleIdentifier: "com.example.app")
        XCTAssertEqual(url?.absoluteString, "apple-magnifier://enable-jit?bundle-id=com.example.app")
        XCTAssertTrue(JITSupport.isEnableJITURL(url!))
    }

    func testEnableJITURLPercentEncodesTheBundleIdentifier() {
        // Bundle identifiers may contain characters that are legal in a CFBundleIdentifier but
        // not in a URL query (Apple allows `+` in some legacy identifiers), so they must be
        // escaped rather than pasted in.
        let url = JITSupport.enableJITURL(bundleIdentifier: "com.example.app+beta")
        XCTAssertEqual(url?.query, "bundle-id=com.example.app%2Bbeta")
    }

    func testEnableJITURLRejectsEmptyBundleIdentifier() {
        XCTAssertNil(JITSupport.enableJITURL(bundleIdentifier: ""))
    }

    // MARK: Capability decisions

    func testTrollStoreBuildPrefersTheURLScheme() {
        let capability = JITCapability(isTrollStoreInstalled: true,
                                       hasGetTaskAllow: true,
                                       isSandboxed: false,
                                       isDebugged: false)
        XCTAssertEqual(capability.preferredBackend, .trollStoreURLScheme)
        XCTAssertEqual(capability.availableBackends, [.trollStoreURLScheme, .selfAttach])
        XCTAssertTrue(capability.isJITAvailable)
    }

    func testSandboxedTrollStoreBuildCannotSelfAttach() {
        let capability = JITCapability(isTrollStoreInstalled: true,
                                       hasGetTaskAllow: true,
                                       isSandboxed: true)
        XCTAssertEqual(capability.availableBackends, [.trollStoreURLScheme])
    }

    func testFreeDeveloperBuildHasNoOnDevicePath() {
        // An app installed through an Apple provisioning profile has no get-task-allow, so
        // neither TrollStore nor self-attach can help it. This is the limitation the Settings
        // screen has to state instead of pretending JIT will work.
        let capability = JITCapability(isTrollStoreInstalled: true,
                                       hasGetTaskAllow: false,
                                       isSandboxed: false)
        XCTAssertFalse(capability.isJITAvailable)
        XCTAssertEqual(capability.preferredBackend, .unavailable)

        let reason = JITSupport.unavailableReason(capability: capability)
        XCTAssertNotNil(reason)
        XCTAssertTrue(reason!.contains("get-task-allow"))
    }

    func testDebuggedProcessReportsEnabled() {
        let capability = JITCapability(isTrollStoreInstalled: false,
                                       hasGetTaskAllow: true,
                                       isSandboxed: false,
                                       isDebugged: true)
        XCTAssertTrue(JITSupport.statusLine(capability: capability).contains("CS_DEBUGGED"))
        XCTAssertNil(JITSupport.unavailableReason(capability: capability))
    }

    func testRequirementsMentionTheURLSchemeSwitch() {
        // Without TrollStore's "URL Scheme" setting the link opens Magnifier instead, which
        // looks like AltStore did nothing at all.
        XCTAssertTrue(JITSupport.trollStoreRequirements.contains { $0.contains("URL Scheme") })
    }
}
