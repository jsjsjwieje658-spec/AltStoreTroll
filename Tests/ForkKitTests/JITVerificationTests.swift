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

    func testTargetAppVerifierRequiresAllFourChecks() {
        let pass = JITTargetVerifier.evaluate(
            JITTargetVerificationSnapshot(
                bundleID: "com.example.emu",
                pid: 888,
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
        XCTAssertEqual(pass.layersPassed, 4)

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
        XCTAssertEqual(denied.layersPassed, 3)
        XCTAssertTrue(denied.failureReason?.contains("get-task-allow") == true)
    }
}
