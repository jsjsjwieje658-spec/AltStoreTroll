//
//  JITSupportTests.swift
//  AltStoreForkKitTests
//
//  Pins the embedded-AltServer debugserver JIT decision logic, self-JIT child helper
//  environment propagation, process matching, Diagnosis integration, and concurrency safety.
//

import Dispatch
import Foundation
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

    func testBundleIdentifierForExecutableURLReadsAppAndNestedInfoPlist() throws {
        let root = FileManager.default.temporaryDirectory.appendingPathComponent("jit-bundle-id-\(UUID().uuidString)", isDirectory: true)
        defer { try? FileManager.default.removeItem(at: root) }

        let iosApp = root.appendingPathComponent("UUID1234/Dopamine.app", isDirectory: true)
        try FileManager.default.createDirectory(at: iosApp, withIntermediateDirectories: true)
        let iosPlist = try PropertyListSerialization.data(fromPropertyList: ["CFBundleIdentifier": "com.opa334.Dopamine-roothide"], format: .xml, options: 0)
        try iosPlist.write(to: iosApp.appendingPathComponent("Info.plist"))

        XCTAssertEqual(
            JITSupport.bundleIdentifier(forExecutableURL: iosApp.appendingPathComponent("Dopamine")),
            "com.opa334.Dopamine-roothide"
        )

        let extDir = iosApp.appendingPathComponent("PlugIns/Widget.appex", isDirectory: true)
        try FileManager.default.createDirectory(at: extDir, withIntermediateDirectories: true)
        let extPlist = try PropertyListSerialization.data(fromPropertyList: ["CFBundleIdentifier": "com.opa334.Dopamine-roothide.Widget"], format: .xml, options: 0)
        try extPlist.write(to: extDir.appendingPathComponent("Info.plist"))

        XCTAssertEqual(
            JITSupport.bundleIdentifier(forExecutableURL: extDir.appendingPathComponent("Widget")),
            "com.opa334.Dopamine-roothide.Widget"
        )

        XCTAssertNil(JITSupport.bundleIdentifier(forExecutableURL: root.appendingPathComponent("Missing/Binary")))
    }

    // MARK: Process matching

    func testExactNameMatchesCaseInsensitively() {
        let candidates = [
            JITSupport.ProcessCandidate(pid: 1, name: "launchd"),
            JITSupport.ProcessCandidate(pid: 100, name: "SpringBoard"),
            JITSupport.ProcessCandidate(pid: 200, name: "LiveContainer")
        ]

        XCTAssertEqual(JITSupport.matchProcess(name: "LiveContainer", pid: nil, candidates: candidates)?.pid, 200)
        XCTAssertEqual(JITSupport.matchProcess(name: "livecontainer", pid: nil, candidates: candidates)?.pid, 200)
    }

    func testTruncatedProcessNameMatches15CharKernelComm() {
        let longName = "DeltaEmulatorExtended" // 21 characters
        let truncated = String(longName.prefix(JITSupport.processNameLimit))
        XCTAssertEqual(truncated.count, 15)
        let candidates = [
            JITSupport.ProcessCandidate(pid: 41, name: "DeltaEmulatorEx_other"),
            JITSupport.ProcessCandidate(pid: 42, name: truncated)
        ]

        XCTAssertEqual(JITSupport.matchProcess(name: longName, pid: nil, candidates: candidates)?.pid, 42)
    }

    func testShortNameNeverMatchesByPrefix() {
        let candidates = [
            JITSupport.ProcessCandidate(pid: 7, name: "DeltaEmulator"),
            JITSupport.ProcessCandidate(pid: 8, name: "DolphiniOS")
        ]
        XCTAssertNil(JITSupport.matchProcess(name: "Delta", pid: nil, candidates: candidates))
        XCTAssertNil(JITSupport.matchProcess(name: "Dolphin", pid: nil, candidates: candidates))
    }

    func testExplicitPositivePIDWinsOverNameMismatch() {
        let candidates = [
            JITSupport.ProcessCandidate(pid: 10, name: "LiveContainer"),
            JITSupport.ProcessCandidate(pid: 11, name: "LiveContainer"),
            JITSupport.ProcessCandidate(pid: 12, name: "Helper")
        ]

        XCTAssertEqual(JITSupport.matchProcess(name: "LiveContainer", pid: 11, candidates: candidates)?.pid, 11)
        XCTAssertEqual(JITSupport.matchProcess(name: "WrongName", pid: 12, candidates: candidates)?.pid, 12)
        // Non-positive PID falls back to name match
        XCTAssertEqual(JITSupport.matchProcess(name: "LiveContainer", pid: 0, candidates: candidates)?.pid, 10)
        XCTAssertEqual(JITSupport.matchProcess(name: "LiveContainer", pid: -1, candidates: candidates)?.pid, 10)
    }

    func testUnknownProcessMatchesNothing() {
        let candidates = [JITSupport.ProcessCandidate(pid: 1, name: "launchd")]
        XCTAssertNil(JITSupport.matchProcess(name: "LiveContainer", pid: nil, candidates: candidates))
        XCTAssertNil(JITSupport.matchProcess(name: nil, pid: nil, candidates: candidates))
        XCTAssertNil(JITSupport.matchProcess(name: "", pid: nil, candidates: candidates))
    }

    // MARK: Transport & DDI Strategy Matrix

    func testTransportStrategySelectsCorrectProtocolAcrossAllIOSLines() {
        let expected: [(Int, Int, JITTransportStrategy)] = [
            (14, 4, .lockdownTCP),
            (15, 8, .lockdownTCP),
            (16, 0, .lockdownTCP),
            (16, 7, .lockdownTCP),
            (17, 0, .coreDeviceProxy),
            (17, 2, .coreDeviceProxy),
            (17, 3, .coreDeviceProxy),
            (17, 4, .remotePairing),
            (18, 4, .remotePairing),
            (26, 0, .remotePairing),
            (26, 3, .remotePairing),
            (26, 4, .remotePairing),
            (27, 0, .remotePairing)
        ]

        for (major, minor, expectedStrategy) in expected {
            XCTAssertEqual(
                JITTransportStrategy.forOSVersion(major: major, minor: minor),
                expectedStrategy,
                "Unexpected transport strategy for iOS \(major).\(minor)"
            )
        }
    }

    func testDDIStrategySelectsLegacyPersonalizedAndCryptex() {
        XCTAssertEqual(JITDDIStrategy.forOSVersion(major: 15, minor: 8), .legacy(major: 15, minor: 8))
        XCTAssertEqual(JITDDIStrategy.forOSVersion(major: 16, minor: 7), .legacy(major: 16, minor: 7))
        XCTAssertEqual(JITDDIStrategy.forOSVersion(major: 17, minor: 0), .personalized)
        XCTAssertEqual(JITDDIStrategy.forOSVersion(major: 18, minor: 6), .personalized)
        XCTAssertEqual(JITDDIStrategy.forOSVersion(major: 26, minor: 3), .personalized)
        XCTAssertEqual(JITDDIStrategy.forOSVersion(major: 26, minor: 4), .cryptex)
        XCTAssertEqual(JITDDIStrategy.forOSVersion(major: 27, minor: 0), .cryptex)
    }

    // MARK: Capability Decisions

    func testIOS16WithLockdownPairingAndLoopbackIsReady() {
        let capability = JITCapability(osMajorVersion: 16,
                                       osMinorVersion: 7,
                                       hasLockdownPairing: true,
                                       hasRPPairing: false,
                                       hasReachableEndpoint: true,
                                       hasGetTaskAllow: true,
                                       isSandboxed: false)
        XCTAssertTrue(capability.isJITAvailable)
        XCTAssertEqual(capability.preferredBackend, .lockdownDebugServer)
        XCTAssertEqual(capability.availableBackends, [.lockdownDebugServer, .selfDetachedHelper])
        XCTAssertNil(JITSupport.unavailableReason(capability: capability))
        XCTAssertTrue(JITSupport.statusLine(capability: capability).contains("Lockdown debugserver"))
    }

    func testIOS17Point2UsesCoreDeviceProxyWithLockdownPairing() {
        let missing = JITCapability(osMajorVersion: 17,
                                    osMinorVersion: 2,
                                    hasLockdownPairing: false,
                                    hasRPPairing: true, // Wrong pairing kind for CoreDeviceProxy
                                    hasReachableEndpoint: true,
                                    isSandboxed: true)
        XCTAssertFalse(missing.isJITAvailable)
        XCTAssertEqual(missing.preferredBackend, .unavailable)
        XCTAssertTrue(JITSupport.unavailableReason(capability: missing)?.contains("Lockdown pairing") == true)

        let ready = JITCapability(osMajorVersion: 17,
                                  osMinorVersion: 2,
                                  hasLockdownPairing: true,
                                  hasRPPairing: false,
                                  hasReachableEndpoint: true,
                                  isSandboxed: true)
        XCTAssertTrue(ready.isJITAvailable)
        XCTAssertEqual(ready.preferredBackend, .coreDeviceProxy)
        // Sandboxed sideload build cannot posix_spawn selfDetachedHelper
        XCTAssertEqual(ready.availableBackends, [.coreDeviceProxy])
    }

    func testIOS18And26RequireRPPairingAndReachableEndpoint() {
        let missingRPPairing = JITCapability(osMajorVersion: 18,
                                             osMinorVersion: 2,
                                             hasLockdownPairing: true,
                                             hasRPPairing: false,
                                             hasReachableEndpoint: true)
        XCTAssertFalse(missingRPPairing.isJITAvailable)
        XCTAssertEqual(missingRPPairing.preferredBackend, .unavailable)
        XCTAssertTrue(JITSupport.unavailableReason(capability: missingRPPairing)?.contains("RPPairing") == true)

        let missingVPN = JITCapability(osMajorVersion: 26,
                                       osMinorVersion: 4,
                                       hasLockdownPairing: false,
                                       hasRPPairing: true,
                                       hasReachableEndpoint: false)
        XCTAssertFalse(missingVPN.isJITAvailable)
        XCTAssertTrue(JITSupport.unavailableReason(capability: missingVPN)?.contains("LocalDevVPN") == true)
        XCTAssertTrue(JITSupport.statusLine(capability: missingVPN).contains("LocalDevVPN"))

        let withRPPairing = JITCapability(osMajorVersion: 26,
                                          osMinorVersion: 4,
                                          hasLockdownPairing: false,
                                          hasRPPairing: true,
                                          hasReachableEndpoint: true,
                                          isSandboxed: false)
        XCTAssertTrue(withRPPairing.isJITAvailable)
        XCTAssertEqual(withRPPairing.preferredBackend, .remotePairingTunnel)
        XCTAssertEqual(withRPPairing.availableBackends, [.remotePairingTunnel, .selfDetachedHelper])
    }

    func testDebuggedProcessReportsEnabled() {
        let capability = JITCapability(osMajorVersion: 17,
                                       osMinorVersion: 5,
                                       hasRPPairing: true,
                                       hasReachableEndpoint: true,
                                       isDebugged: true)
        XCTAssertTrue(JITSupport.statusLine(capability: capability).contains("CS_DEBUGGED"))
        XCTAssertNil(JITSupport.unavailableReason(capability: capability))
    }

    func testRequirementsCoverEveryOSFamily() {
        let selfContainedText = JITSupport.attachRequirements(forOSMajor: 16, minor: 7, hasSelfContainedJIT: true).joined(separator: " ")
        XCTAssertTrue(selfContainedText.contains("no external helper app"))
        XCTAssertTrue(selfContainedText.contains("no pairing file"))
        XCTAssertTrue(selfContainedText.contains("get-task-allow"))

        let text16 = JITSupport.attachRequirements(forOSMajor: 16, minor: 7, hasSelfContainedJIT: false).joined(separator: " ")
        XCTAssertTrue(text16.contains("Developer Mode"))
        XCTAssertTrue(text16.contains("Lockdown pairing"))
        XCTAssertTrue(text16.contains("get-task-allow"))

        let text17_1 = JITSupport.attachRequirements(forOSMajor: 17, minor: 1, hasSelfContainedJIT: false).joined(separator: " ")
        XCTAssertTrue(text17_1.contains("CoreDeviceProxy"))

        let text26 = JITSupport.attachRequirements(forOSMajor: 26, minor: 4, hasSelfContainedJIT: false).joined(separator: " ")
        XCTAssertTrue(text26.contains("RPPairing"))
        XCTAssertTrue(text26.contains("LocalDevVPN"))
        XCTAssertTrue(text26.contains("brk #0xf00d"))
    }

    // MARK: Self-JIT Detached Child Environment

    func testSelfJITChildEnvironmentRoundTripAndProbeGuard() {
        let baseEnv: [String: String] = [
            "PATH": "/usr/bin",
            JITSupport.jitProbeMarker: "1"
        ]
        let config = JITSupport.SelfJITLaunchConfig(
            targetPID: 4321,
            pairingDirectoryPath: "/var/mobile/Containers/Data/Application/ABC/Library/Application Support/JIT/Pairing",
            endpointHost: " 10.7.0.1 ",
            endpointPort: 54321
        )

        let childEnv = JITSupport.makeSelfJITChildEnvironment(base: baseEnv, config: config)
        XCTAssertEqual(childEnv[JITSupport.selfDebugProxyMarker], "1")
        XCTAssertNil(childEnv[JITSupport.jitProbeMarker], "Child helper must strip probe marker to avoid sleeping forever")
        XCTAssertEqual(childEnv["PATH"], "/usr/bin")

        let parsed = JITSupport.parseSelfJITChildEnvironment(childEnv, fallbackPID: 999)
        XCTAssertEqual(parsed, JITSupport.SelfJITLaunchConfig(
            targetPID: 4321,
            pairingDirectoryPath: config.pairingDirectoryPath,
            endpointHost: "10.7.0.1",
            endpointPort: 54321
        ))

        // Invalid PID falls back to getppid() equivalent
        var badPidEnv = childEnv
        badPidEnv[JITSupport.selfTargetPIDEnv] = "-10"
        XCTAssertEqual(JITSupport.parseSelfJITChildEnvironment(badPidEnv, fallbackPID: 999)?.targetPID, 999)

        // Blank endpoint host/port omitted cleanly
        let cleanNoEndpoint = JITSupport.makeSelfJITChildEnvironment(
            base: [JITSupport.selfEndpointHostEnv: "old", JITSupport.selfEndpointPortEnv: "123"],
            config: JITSupport.SelfJITLaunchConfig(targetPID: 55, pairingDirectoryPath: "/tmp", endpointHost: "   ", endpointPort: 0)
        )
        XCTAssertNil(cleanNoEndpoint[JITSupport.selfEndpointHostEnv])
        XCTAssertNil(cleanNoEndpoint[JITSupport.selfEndpointPortEnv])

        // Main process without marker returns nil
        XCTAssertNil(JITSupport.parseSelfJITChildEnvironment(baseEnv, fallbackPID: 1))
    }

    // MARK: Diagnosis Integration for Embedded Debugserver Errors

    func testDiagnosisRulesClassifyJITFailuresAcrossDomains() {
        for domain in ["AltServer.ServerError", "AltStore.ServerError", "AltServerErrorDomain", "SideStore.ServerError"] {
            let input = FailureInput(domain: domain,
                                     code: 11,
                                     localizedDescription: "JIT attach failed.",
                                     stage: .installation)
            let resolution = DiagnosisRules.resolve(input)
            XCTAssertEqual(resolution.ruleID, "altserver.jitNotAvailableInProcess")
            XCTAssertTrue(resolution.rootCause.explanation.contains("--altstore-jit-helper"))
            XCTAssertTrue(resolution.rootCause.explanation.contains("no external helper app"))
            XCTAssertTrue(resolution.rootCause.remediation.contains { $0.contains("Test JIT mechanism") })
            XCTAssertTrue(resolution.rootCause.remediation.contains { $0.localizedCaseInsensitiveContains("JIT-Less") })
            XCTAssertFalse(resolution.rootCause.explanation.localizedCaseInsensitiveContains("Dopamine"))
            XCTAssertFalse(resolution.rootCause.remediation.contains { $0.localizedCaseInsensitiveContains("Allow JIT in Apps") })
        }

        let notRunning = DiagnosisRules.resolve(
            FailureInput(domain: "AltServer.ServerError", code: 100, localizedDescription: "Not running", stage: .installation)
        )
        XCTAssertEqual(notRunning.ruleID, "altserver.appNotRunning")

        let ddi = DiagnosisRules.resolve(
            FailureInput(domain: "AltServer.ServerError", code: 101, localizedDescription: "DDI failed", stage: .environment)
        )
        XCTAssertEqual(ddi.ruleID, "altserver.developerDisk")
    }

    // MARK: Failure reporting & concurrency

    func testStoreIsThreadSafeUnderConcurrentUpdates() {
        let store = JITAttachReportStore()
        XCTAssertNil(store.lastFailure)
        XCTAssertNil(store.lastSuccessSummary)

        DispatchQueue.concurrentPerform(iterations: 100) { idx in
            if idx.isMultiple(of: 2) {
                store.record(failure: "Failure \(idx)")
            } else {
                store.recordSuccess(summary: "OK \(idx)", evidence: ["jit.path": "inAppRootHelper"])
            }
            _ = store.lastFailure
            _ = store.lastSuccessSummary
        }

        store.recordSuccess(summary: "JIT ok", evidence: ["jit.path": "inAppRootHelper"])
        XCTAssertNil(store.lastFailure)
        XCTAssertEqual(store.lastSuccessSummary, "JIT ok")
        XCTAssertEqual(store.lastSuccessEvidence["jit.path"], "inAppRootHelper")

        store.record(failure: "No RPPairing file found")
        XCTAssertEqual(store.lastFailure, "No RPPairing file found")
        XCTAssertNil(store.lastSuccessSummary)
        XCTAssertTrue(store.lastSuccessEvidence.isEmpty)

        store.record(failure: nil)
        XCTAssertNil(store.lastFailure)
    }

    // MARK: Self-Contained Pairing-Free JIT Matrix & Bundle Matching

    func testSelfContainedJITMatrixAndBundleIdentifierMatching() {
        XCTAssertTrue(JITSupport.bundleIdentifiersMatch("com.ncs.gbox", "com.ncs.gbox"))
        XCTAssertTrue(JITSupport.bundleIdentifiersMatch("com.ncs.gbox", "COM.NCS.GBOX.5D6S67DU8Z"))
        XCTAssertTrue(JITSupport.bundleIdentifiersMatch("com.rileytestut.AltStore.9A8B7C6D5E", "com.rileytestut.AltStore"))
        XCTAssertFalse(JITSupport.bundleIdentifiersMatch("com.ncs.gbox", "com.ncs.gbox2"))
        XCTAssertFalse(JITSupport.bundleIdentifiersMatch("com.ncs.gbox", "com.ncs.gbox.ext"))

        let inAppRootCap = JITCapability(osMajorVersion: 16,
                                         osMinorVersion: 7,
                                         hasLockdownPairing: false,
                                         hasRPPairing: false,
                                         hasReachableEndpoint: false,
                                         hasGetTaskAllow: true,
                                         isSandboxed: false,
                                         isTrollStoreInstalled: true,
                                         hasInAppRootJIT: true,
                                         hasTaskForPIDAllow: true)
        XCTAssertTrue(inAppRootCap.isJITAvailable)
        XCTAssertTrue(inAppRootCap.hasRootJITReady)
        XCTAssertTrue(inAppRootCap.hasSelfContainedJIT)
        XCTAssertFalse(inAppRootCap.hasDebugserverReady)
        XCTAssertEqual(inAppRootCap.preferredBackend, .inAppRootJIT)
        XCTAssertEqual(inAppRootCap.availableBackends, [.inAppRootJIT, .inAppDirectPtrace, .inAppSelfTraceMe])
        XCTAssertNil(JITSupport.unavailableReason(capability: inAppRootCap))
        XCTAssertTrue(JITSupport.statusLine(capability: inAppRootCap).contains("no external app needed"))
        XCTAssertEqual(JITSupport.inAppRootJITArgument, "--altstore-jit-helper")
        XCTAssertEqual(JITSupport.inAppSelfTraceMeArgument, "--altstore-self-traceme")

        let traceMeOnlyCap = JITCapability(osMajorVersion: 16,
                                           osMinorVersion: 7,
                                           hasLockdownPairing: false,
                                           hasRPPairing: false,
                                           hasReachableEndpoint: false,
                                           hasGetTaskAllow: true,
                                           isSandboxed: false,
                                           isTrollStoreInstalled: true,
                                           hasInAppRootJIT: false,
                                           hasTaskForPIDAllow: false)
        XCTAssertTrue(traceMeOnlyCap.isJITAvailable)
        XCTAssertTrue(traceMeOnlyCap.hasSelfTraceMeReady)
        XCTAssertEqual(traceMeOnlyCap.preferredBackend, .inAppSelfTraceMe)
        XCTAssertEqual(traceMeOnlyCap.availableBackends, [.inAppSelfTraceMe])
        XCTAssertNil(JITSupport.unavailableReason(capability: traceMeOnlyCap))

        let bothMechCap = JITCapability(osMajorVersion: 16,
                                        osMinorVersion: 7,
                                        hasLockdownPairing: true,
                                        hasRPPairing: false,
                                        hasReachableEndpoint: true,
                                        hasGetTaskAllow: true,
                                        isSandboxed: false,
                                        isTrollStoreInstalled: true,
                                        hasInAppRootJIT: true,
                                        hasTaskForPIDAllow: true)
        XCTAssertTrue(bothMechCap.hasDebugserverReady)
        XCTAssertEqual(bothMechCap.preferredBackend, .inAppRootJIT)
        XCTAssertEqual(bothMechCap.availableBackends, [
            .inAppRootJIT,
            .inAppDirectPtrace,
            .inAppSelfTraceMe,
            .lockdownDebugServer,
            .selfDetachedHelper,
        ])
        XCTAssertTrue(JITSupport.debugserverStatusLine(capability: bothMechCap).contains("Lockdown debugserver"))
        XCTAssertFalse(JITBackend.allCases.contains { $0.rawValue == "jailbreakBridge" || $0.rawValue == "trollStoreHelper" })
    }
}
