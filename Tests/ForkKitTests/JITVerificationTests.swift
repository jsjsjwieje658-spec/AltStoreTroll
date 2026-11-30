//
//  JITVerificationTests.swift
//  AltStoreForkKitTests
//
//  Validates all 6 runtime verification layers (entitlements, root attach/detach,
//  kernel SYS_csops, Mach VM W^X protection, ARM64 execution nonces, and dynamic W^X repatch)
//  plus 4-layer target-app verification.
//

import Foundation
import XCTest
@testable import AltStoreForkKit

final class JITVerificationTests: XCTestCase {

    private func makePassingLines(n1: Int32 = 4211, n2: Int32 = 17429, n3: Int32 = 28103) -> [String] {
        [
            "BASELINE|pid=5100|ppid=123|uid=501|euid=501|raw=0x22004205|libc=0x22004205|raw_ok=1|libc_ok=1|debugged=0|valid=1|hard=1|kill=1|killed=0|traced=0|traced_ok=1|ent_blob=1|ent_len=1024|sec_get_task_allow=1|sec_persona=1|sec_no_sandbox=1|sec_platform=1|sec_tfp=1|pagesize=16384",
            "POSTATTACH|pid=5100|ppid=123|uid=501|euid=501|raw=0x32004005|libc=0x32004005|raw_ok=1|libc_ok=1|debugged=1|valid=1|hard=0|kill=0|killed=0|traced=0|traced_ok=1|ent_blob=1|ent_len=1024|sec_get_task_allow=1|sec_persona=1|sec_no_sandbox=1|sec_platform=1|sec_tfp=1|pagesize=16384",
            "STAGE|0|rwx_drop_wx|write",
            "STAGE|0|rwx_drop_wx|jump",
            "STRAT|0|rwx_drop_wx|1|pass|0x5|0x7|1|0|0|\(n1)|\(n2)|-1|-",
            "STAGE|1|rw_to_rx|write",
            "STAGE|1|rw_to_rx|jump",
            "STRAT|1|rw_to_rx|5|signalled|0x5|0x3|1|10|0|-1|-1|-1|jump",
            "STAGE|2|rx_rw_rx|write",
            "STAGE|2|rx_rw_rx|jump",
            "STRAT|2|rx_rw_rx|5|signalled|0x5|0x5|1|10|0|-1|-1|-1|jump",
            "STAGE|3|live_repatch|write",
            "STAGE|3|live_repatch|jump",
            "STAGE|3|live_repatch|repatch_write",
            "STAGE|3|live_repatch|repatch_jump",
            "STRAT|3|live_repatch|1|pass|0x5|0x7|1|0|0|\(n1)|\(n2)|\(n3)|-",
            "STRAT|4|map_jit|4|write_faulted|0x0|0x0|0|10|0|-1|-1|-1|write",
            "DONE|passed=2|exec_ok=1|repatch_ok=1"
        ]
    }

    func testFullSixLayerVerificationPassesWhenAllLayersSucceed() {
        let lines = self.makePassingLines(n1: 4211, n2: 17429, n3: 28103)
        let transcript = JITProbeTranscript.parse(lines: lines, exitStatus: 0, terminationSignal: nil)

        let report = JITVerificationEvaluator.evaluate(
            JITAttachVerificationInput(
                backendName: "inAppRootHelper",
                attachSucceeded: true,
                attachDetail: "ok",
                attachHelperUID: 0,
                attachErrno: 0,
                detachErrno: 0,
                nonce1: 4211,
                nonce2: 17429,
                nonce3: 28103,
                transcript: transcript
            )
        )

        XCTAssertTrue(report.jitTrulyWorks)
        XCTAssertTrue(report.isFullyVerified)
        XCTAssertEqual(report.passedLayerCount, 6)
        XCTAssertEqual(report.totalLayerCount, 6)
        XCTAssertTrue(report.layers.allSatisfy { $0.status == .passed })
    }

    func testFailsWhenCSDebuggedIsMissingEvenIfHelperExitedZero() {
        var lines = self.makePassingLines()
        lines[1] = "POSTATTACH|pid=5100|ppid=123|uid=501|euid=501|raw=0x22004205|libc=0x22004205|raw_ok=1|libc_ok=1|debugged=0|valid=1|hard=1|kill=1|killed=0|traced=0|traced_ok=1|ent_blob=1|ent_len=1024|sec_get_task_allow=1|sec_persona=1|sec_no_sandbox=1|sec_platform=1|sec_tfp=1|pagesize=16384"
        let transcript = JITProbeTranscript.parse(lines: lines, exitStatus: 0, terminationSignal: nil)

        let report = JITVerificationEvaluator.evaluate(
            JITAttachVerificationInput(
                backendName: "inAppRootHelper",
                attachSucceeded: true,
                attachDetail: "exit=0",
                attachHelperUID: 0,
                attachErrno: 0,
                detachErrno: 0,
                nonce1: 4211,
                nonce2: 17429,
                nonce3: 28103,
                transcript: transcript
            )
        )

        XCTAssertFalse(report.jitTrulyWorks)
        XCTAssertEqual(report.layers.first(where: { $0.id == .kernelCSFlags })?.status, .failed)
    }

    func testFailsWhenCSKillRemainsSet() {
        var lines = self.makePassingLines()
        lines[1] = "POSTATTACH|pid=5100|ppid=123|uid=501|euid=501|raw=0x32004205|libc=0x32004205|raw_ok=1|libc_ok=1|debugged=1|valid=1|hard=0|kill=1|killed=0|traced=0|traced_ok=1|ent_blob=1|ent_len=1024|sec_get_task_allow=1|sec_persona=1|sec_no_sandbox=1|sec_platform=1|sec_tfp=1|pagesize=16384"
        let transcript = JITProbeTranscript.parse(lines: lines, exitStatus: 0, terminationSignal: nil)

        let report = JITVerificationEvaluator.evaluate(
            JITAttachVerificationInput(
                backendName: "inAppRootHelper",
                attachSucceeded: true,
                attachDetail: "ok",
                attachHelperUID: 0,
                attachErrno: 0,
                detachErrno: 0,
                nonce1: 4211,
                nonce2: 17429,
                nonce3: 28103,
                transcript: transcript
            )
        )

        XCTAssertFalse(report.jitTrulyWorks)
        XCTAssertEqual(report.layers.first(where: { $0.id == .kernelCSFlags })?.status, .failed)
    }

    func testFailsWhenProcessRemainsTracedAfterDetach() {
        var lines = self.makePassingLines()
        lines[1] = "POSTATTACH|pid=5100|ppid=123|uid=501|euid=501|raw=0x32004005|libc=0x32004005|raw_ok=1|libc_ok=1|debugged=1|valid=1|hard=0|kill=0|killed=0|traced=1|traced_ok=1|ent_blob=1|ent_len=1024|sec_get_task_allow=1|sec_persona=1|sec_no_sandbox=1|sec_platform=1|sec_tfp=1|pagesize=16384"
        let transcript = JITProbeTranscript.parse(lines: lines, exitStatus: 0, terminationSignal: nil)

        let report = JITVerificationEvaluator.evaluate(
            JITAttachVerificationInput(
                backendName: "inAppRootHelper",
                attachSucceeded: true,
                attachDetail: "ok",
                attachHelperUID: 0,
                attachErrno: 0,
                detachErrno: 16,
                nonce1: 4211,
                nonce2: 17429,
                nonce3: 28103,
                transcript: transcript
            )
        )

        XCTAssertFalse(report.jitTrulyWorks)
        XCTAssertEqual(report.layers.first(where: { $0.id == .rootAttachDetach })?.status, .failed)
        XCTAssertEqual(report.layers.first(where: { $0.id == .kernelCSFlags })?.status, .failed)
    }

    func testFailsWhenMachVMStillWritableOrNonExecutable() {
        var lines = self.makePassingLines()
        lines[4] = "STRAT|0|rwx_drop_wx|1|pass|0x7|0x7|1|0|0|4211|17429|-1|-" // cur_prot still RWX (0x7) -> W^X violated
        lines[15] = "STRAT|3|live_repatch|1|pass|0x3|0x3|1|0|0|4211|17429|28103|-" // cur_prot lacks X
        let transcript = JITProbeTranscript.parse(lines: lines, exitStatus: 0, terminationSignal: nil)

        let report = JITVerificationEvaluator.evaluate(
            JITAttachVerificationInput(
                backendName: "inAppRootHelper",
                attachSucceeded: true,
                attachDetail: "ok",
                attachHelperUID: 0,
                attachErrno: 0,
                detachErrno: 0,
                nonce1: 4211,
                nonce2: 17429,
                nonce3: 28103,
                transcript: transcript
            )
        )

        XCTAssertFalse(report.jitTrulyWorks)
        XCTAssertEqual(report.layers.first(where: { $0.id == .vmProtection })?.status, .failed)
    }

    func testFailsWhenChildKilledOrWrongNonceReturned() {
        let lines = [
            "BASELINE|pid=5100|ppid=123|uid=501|euid=501|raw=0x22004205|libc=0x22004205|raw_ok=1|libc_ok=1|debugged=0|valid=1|hard=1|kill=1|killed=0|traced=0|traced_ok=1|ent_blob=1|ent_len=1024|sec_get_task_allow=1|sec_persona=1|sec_no_sandbox=1|sec_platform=1|sec_tfp=1|pagesize=16384",
            "POSTATTACH|pid=5100|ppid=123|uid=501|euid=501|raw=0x32004005|libc=0x32004005|raw_ok=1|libc_ok=1|debugged=1|valid=1|hard=0|kill=0|killed=0|traced=0|traced_ok=1|ent_blob=1|ent_len=1024|sec_get_task_allow=1|sec_persona=1|sec_no_sandbox=1|sec_platform=1|sec_tfp=1|pagesize=16384",
            "STAGE|0|rwx_drop_wx|write",
            "STAGE|0|rwx_drop_wx|jump"
        ]
        let killedTranscript = JITProbeTranscript.parse(lines: lines, exitStatus: nil, terminationSignal: 9)

        let killedReport = JITVerificationEvaluator.evaluate(
            JITAttachVerificationInput(
                backendName: "inAppRootHelper",
                attachSucceeded: true,
                attachDetail: "ok",
                attachHelperUID: 0,
                attachErrno: 0,
                detachErrno: 0,
                nonce1: 4211,
                nonce2: 17429,
                nonce3: 28103,
                transcript: killedTranscript
            )
        )

        XCTAssertFalse(killedReport.jitTrulyWorks)
        let execDetail = killedReport.layers.first(where: { $0.id == .arm64Execution })?.detail ?? ""
        XCTAssertTrue(execDetail.contains("signal 9"))
        XCTAssertTrue(execDetail.contains("rwx_drop_wx/jump"))
    }

    func testTargetAppVerifierRequiresAllSevenChecks() {
        let pass = JITTargetVerifier.evaluate(
            JITTargetVerificationSnapshot(
                appName: "LiveContainer",
                bundleID: "com.kdt.livecontainer.5D6S67DU8Z",
                pid: 888,
                installOrigin: .altStoreOrDevSigned,
                binaryEntitlementVerdict: "allows",
                helperElevatedUID: 0,
                attachSucceeded: true,
                detachSucceeded: true,
                postRawCSFlags: JITSupport.csDebuggedFlag | JITSupport.csValidFlag,
                postLibcCSFlags: JITSupport.csValidFlag,
                postTraced: false,
                processAlive: true
            )
        )
        XCTAssertTrue(pass.passed)
        XCTAssertEqual(pass.layersPassed, 7)

        let denied = JITTargetVerifier.evaluate(
            JITTargetVerificationSnapshot(
                bundleID: "com.example.emu",
                pid: 888,
                binaryEntitlementVerdict: "denies",
                helperElevatedUID: 0,
                attachSucceeded: true,
                detachSucceeded: true,
                postRawCSFlags: JITSupport.csDebuggedFlag | JITSupport.csValidFlag,
                postLibcCSFlags: JITSupport.csDebuggedFlag | JITSupport.csValidFlag,
                postTraced: false,
                processAlive: true
            )
        )
        XCTAssertFalse(denied.passed)
        XCTAssertEqual(denied.layersPassed, 6)
        XCTAssertTrue(denied.failureReason?.contains("get-task-allow") == true)
    }

    func testTargetProbeLineParsingAndRemoteVMWXRequirement() {
        let goodLine = "TARGET_PROBE|pid=4052|vuid=0|veuid=0|alive=1|cs_raw=1|raw=0x32003005|cs_libc=1|libc=0x22003005|cs_dbg=1|cs_valid=1|cs_adhoc=0|cs_gta=1|cs_hard=0|cs_kill=0|cs_killed=0|cs_enf=1|cs_lv=1|cs_entval=0|cs_plat=0|cs_signed=1|ent_ok=1|ent_len=1420|traced_ok=1|traced=0|tfp_kr=0|task_ok=1|pft_kr=0|pft_ok=1|susp=0|res_kb=24576|virt_kb=512000|threads=8|running=8|stopped=0|alloc_kr=0|rwrx_kr=0|rwxrx_kr=-1|repatch_kr=0|rem_cur=0x5|rem_max=0x7|rem_wx=1|rem_repatch=1|rem_bytes=1|vm_reg=310|vm_exec=44|vm_rwx=0|vm_jit=2|vm_jit_kb=512|vm_js=1|post_alive=1|post_traced_ok=1|post_traced=0|post_cs_ok=1|post_cs=0x32003005|id=com.kdt.livecontainer|team=5D6S67DU8Z|cdhash=0123456789abcdef0123456789abcdef01234567"
        guard let parsed = JITTargetProbeLine.parse(goodLine) else {
            return XCTFail("Failed to parse valid TARGET_PROBE line")
        }
        XCTAssertEqual(parsed.targetPID, 4052)
        XCTAssertEqual(parsed.csRawFlags, 0x3200_3005)
        XCTAssertEqual(parsed.vmJITCapableRegions, 2)
        XCTAssertEqual(parsed.vmJITCapableKB, 512)
        XCTAssertEqual(parsed.csTeamID, "5D6S67DU8Z")

        let decoded = JITCSFlagsDecoder.format(parsed.csRawFlags)
        XCTAssertTrue(decoded.contains("CS_DEBUGGED"))
        XCTAssertTrue(decoded.contains("CS_GET_TASK_ALLOW"))

        let deepPass = JITTargetVerifier.evaluate(
            JITTargetVerificationSnapshot(
                appName: "LiveContainer",
                bundleID: "com.kdt.livecontainer.5D6S67DU8Z",
                pid: 4052,
                installOrigin: .altStoreOrDevSigned,
                binaryEntitlementVerdict: "allows",
                entitlementSummary: "get-task-allow",
                helperElevatedUID: 0,
                attachSucceeded: true,
                detachSucceeded: true,
                postRawCSFlags: parsed.csRawFlags,
                postLibcCSFlags: parsed.csLibcFlags,
                postTraced: false,
                processAlive: true,
                probe: parsed,
                requireDeepProbe: true
            )
        )
        XCTAssertTrue(deepPass.passed)
        XCTAssertEqual(deepPass.layersPassed, 7)
        XCTAssertTrue(deepPass.hasActiveJITPages)
        XCTAssertTrue(deepPass.remoteWXProven)
        XCTAssertEqual(deepPass.activeJITMemoryKB, 512)

        // Simulate AltStore app where CS_DEBUGGED=1 is present in csops, yet target vm_map blocks W^X!
        let blockedWXLine = goodLine
            .replacingOccurrences(of: "rwrx_kr=0", with: "rwrx_kr=2")
            .replacingOccurrences(of: "rwxrx_kr=-1", with: "rwxrx_kr=2")
            .replacingOccurrences(of: "rem_wx=1", with: "rem_wx=0")
            .replacingOccurrences(of: "rem_repatch=1", with: "rem_repatch=0")
        let blockedProbe = JITTargetProbeLine.parse(blockedWXLine)!
        let deepFail = JITTargetVerifier.evaluate(
            JITTargetVerificationSnapshot(
                appName: "SandboxedAltApp",
                bundleID: "com.example.altapp.TEAM123456",
                pid: 4052,
                installOrigin: .altStoreOrDevSigned,
                binaryEntitlementVerdict: "allows",
                helperElevatedUID: 0,
                attachSucceeded: true,
                detachSucceeded: true,
                postRawCSFlags: blockedProbe.csRawFlags,
                postLibcCSFlags: blockedProbe.csLibcFlags,
                postTraced: false,
                processAlive: true,
                probe: blockedProbe,
                requireDeepProbe: true
            )
        )
        XCTAssertFalse(deepFail.passed)
        XCTAssertEqual(deepFail.layersPassed, 6)
        XCTAssertFalse(deepFail.remoteWXProven)
        XCTAssertTrue(deepFail.failureReason?.contains("vm_map rejected JIT W^X") == true)

        // Verify live-inspect mode (TrollStore app, verifyOnly = true)
        let trollLive = JITTargetVerifier.evaluate(
            JITTargetVerificationSnapshot(
                appName: "DolphiniOS",
                bundleID: "me.oatmealdome.DolphiniOS",
                pid: 4052,
                installOrigin: .trollStore,
                verifyOnly: true,
                binaryEntitlementVerdict: "allows",
                helperElevatedUID: 0,
                attachSucceeded: true,
                detachSucceeded: true,
                postRawCSFlags: parsed.csRawFlags,
                postLibcCSFlags: parsed.csLibcFlags,
                postTraced: false,
                processAlive: true,
                probe: parsed,
                requireDeepProbe: true
            )
        )
        XCTAssertTrue(trollLive.passed)
        XCTAssertEqual(trollLive.layers.first(where: { $0.id == .attachAndDetach })?.statusBadge, "LIVE")
        XCTAssertTrue(trollLive.summary.contains("[TrollStore]"))
    }

    func testBackgroundSuspendedAppPassesLayer4WhileStoppedThreadsStillFail() {
        let baseLine = "TARGET_PROBE|pid=5248|vuid=0|veuid=0|alive=1|cs_raw=1|raw=0x32003005|cs_libc=1|libc=0x22003005|cs_dbg=1|cs_valid=1|cs_adhoc=0|cs_gta=1|cs_hard=0|cs_kill=0|cs_killed=0|cs_enf=1|cs_lv=1|cs_entval=0|cs_plat=0|cs_signed=1|ent_ok=1|ent_len=2128|traced_ok=1|traced=0|tfp_kr=0|task_ok=1|pft_kr=0|pft_ok=1|susp=1|res_kb=12288|virt_kb=512000|threads=6|running=6|stopped=0|alloc_kr=0|rwrx_kr=0|rwxrx_kr=-1|repatch_kr=0|rem_cur=0x5|rem_max=0x7|rem_wx=1|rem_repatch=1|rem_bytes=1|vm_reg=250|vm_exec=25|vm_rwx=0|vm_jit=0|vm_jit_kb=0|vm_js=0|post_alive=1|post_traced_ok=1|post_traced=0|post_cs_ok=1|post_cs=0x32003005|id=com.nyasami.esign|team=SXZRE8S42M|cdhash=0123456789abcdef0123456789abcdef01234567"

        // iOS RunningBoard background suspend (susp=1, stopped=0, traced=0) must PASS Layer 4.
        let bgProbe = JITTargetProbeLine.parse(baseLine)!
        let bgResult = JITTargetVerifier.evaluate(
            JITTargetVerificationSnapshot(
                appName: "ESign",
                bundleID: "com.nyasami.esign",
                pid: 5248,
                installOrigin: .altStoreOrDevSigned,
                verifyOnly: true,
                binaryEntitlementVerdict: "allows",
                helperElevatedUID: 0,
                attachSucceeded: true,
                detachSucceeded: true,
                postRawCSFlags: bgProbe.csRawFlags,
                postLibcCSFlags: bgProbe.csLibcFlags,
                postTraced: false,
                processAlive: true,
                probe: bgProbe,
                requireDeepProbe: true
            )
        )
        XCTAssertTrue(bgResult.passed)
        XCTAssertEqual(bgResult.layersPassed, 7)
        let l4Detail = bgResult.layers.first(where: { $0.id == .taskAndThreads })?.detail ?? ""
        XCTAssertTrue(l4Detail.contains("iOS bg-suspended"))

        // Cross-PID libc difference is labeled neutrally without "[masked]".
        let l3Detail = bgResult.layers.first(where: { $0.id == .kernelCSFlags })?.detail ?? ""
        XCTAssertTrue(l3Detail.contains("cross-pid libc=0x22003005"))
        XCTAssertFalse(l3Detail.contains("[masked]"))

        // Stopped thread or P_TRACED=1 must still fail Layer 4.
        let stoppedLine = baseLine.replacingOccurrences(of: "stopped=0", with: "stopped=1")
        let stoppedProbe = JITTargetProbeLine.parse(stoppedLine)!
        let stoppedResult = JITTargetVerifier.evaluate(
            JITTargetVerificationSnapshot(
                appName: "ESign",
                bundleID: "com.nyasami.esign",
                pid: 5248,
                installOrigin: .altStoreOrDevSigned,
                verifyOnly: true,
                binaryEntitlementVerdict: "allows",
                helperElevatedUID: 0,
                attachSucceeded: true,
                detachSucceeded: true,
                postRawCSFlags: stoppedProbe.csRawFlags,
                postLibcCSFlags: stoppedProbe.csLibcFlags,
                postTraced: false,
                processAlive: true,
                probe: stoppedProbe,
                requireDeepProbe: true
            )
        )
        XCTAssertFalse(stoppedResult.passed)
        XCTAssertEqual(stoppedResult.layers.first(where: { $0.id == .taskAndThreads })?.statusBadge, "FAIL")
    }

    func testInstallOriginClassificationAndActiveEntitlementParsing() {
        let troll = JITTargetInstallOrigin.classify(
            executablePath: "/var/containers/Bundle/Application/UUID/TrollApp.app/TrollApp",
            bundlePath: "/var/containers/Bundle/Application/UUID/TrollApp.app",
            hasTrollStoreMarker: true,
            hasProvisioningProfile: false,
            hasStoreReceiptOrDRM: true,
            entitlements: []
        )
        XCTAssertEqual(troll, .trollStore)
        XCTAssertTrue(troll.isSideloadedJITOrigin)

        let alt = JITTargetInstallOrigin.classify(
            executablePath: "/var/containers/Bundle/Application/UUID/PojavLauncher.app/PojavLauncher",
            bundlePath: "/var/containers/Bundle/Application/UUID/PojavLauncher.app",
            hasTrollStoreMarker: false,
            hasProvisioningProfile: true,
            hasStoreReceiptOrDRM: false,
            entitlements: ["get-task-allow"]
        )
        XCTAssertEqual(alt, .altStoreOrDevSigned)
        XCTAssertTrue(alt.isSideloadedJITOrigin)

        let appStore = JITTargetInstallOrigin.classify(
            executablePath: "/var/containers/Bundle/Application/UUID/Discord.app/Discord",
            bundlePath: "/var/containers/Bundle/Application/UUID/Discord.app",
            hasTrollStoreMarker: false,
            hasProvisioningProfile: false,
            hasStoreReceiptOrDRM: true,
            entitlements: ["application-identifier"]
        )
        XCTAssertEqual(appStore, .systemOrAppStore)
        XCTAssertFalse(appStore.isSideloadedJITOrigin)

        let systemApp = JITTargetInstallOrigin.classify(
            executablePath: "/Applications/Safari.app/Safari",
            bundlePath: "/Applications/Safari.app",
            hasTrollStoreMarker: false,
            hasProvisioningProfile: false,
            hasStoreReceiptOrDRM: false,
            entitlements: ["platform-application"]
        )
        XCTAssertEqual(systemApp, .systemOrAppStore)
        XCTAssertFalse(systemApp.isSideloadedJITOrigin)

        let noMarkerEntitlementFallback = JITTargetInstallOrigin.classify(
            executablePath: "/var/containers/Bundle/Application/UUID/Custom.app/Custom",
            bundlePath: "/var/containers/Bundle/Application/UUID/Custom.app",
            hasTrollStoreMarker: false,
            hasProvisioningProfile: false,
            hasStoreReceiptOrDRM: false,
            entitlements: ["platform-application", "com.apple.private.security.no-sandbox"]
        )
        XCTAssertEqual(noMarkerEntitlementFallback, .trollStore)

        // Release App Store binary carrying `<key>get-task-allow</key><false/>` must NOT count as JIT-capable.
        let falseEntitlementPlist = """
        <?xml version="1.0" encoding="UTF-8"?>
        <!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
        <plist version="1.0">
        <dict>
            <key>application-identifier</key>
            <string>JCX4YNL2GB.com.heygo.bem</string>
            <key>get-task-allow</key>
            <false/>
        </dict>
        </plist>
        """.data(using: .utf8)!
        let parsedFalse = MachOEntitlements.activeEntitlementKeys(fromPlistData: falseEntitlementPlist)
        XCTAssertEqual(parsedFalse.totalKeyCount, 2)
        XCTAssertFalse(parsedFalse.activeKeys.contains("get-task-allow"))
        XCTAssertTrue(parsedFalse.activeKeys.contains("application-identifier"))

        // True `<key>get-task-allow</key><true/>` must be preserved.
        let trueEntitlementPlist = """
        <?xml version="1.0" encoding="UTF-8"?>
        <!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
        <plist version="1.0">
        <dict>
            <key>application-identifier</key>
            <string>5D6S67DU8Z.com.ncs.gbox.5D6S67DU8Z</string>
            <key>get-task-allow</key>
            <true/>
        </dict>
        </plist>
        """.data(using: .utf8)!
        let parsedTrue = MachOEntitlements.activeEntitlementKeys(fromPlistData: trueEntitlementPlist)
        XCTAssertEqual(parsedTrue.totalKeyCount, 2)
        XCTAssertTrue(parsedTrue.activeKeys.contains("get-task-allow"))

        // AltStoreBundleIdentifier filters both fork and upstream IDs.
        XCTAssertTrue(AltStoreBundleIdentifier.isAltStore("io.altstore.AltStore"))
        XCTAssertTrue(AltStoreBundleIdentifier.isAltStore("com.rileytestut.AltStore"))
        XCTAssertFalse(AltStoreBundleIdentifier.isAltStore("com.ncs.gbox.5D6S67DU8Z"))
    }
}
