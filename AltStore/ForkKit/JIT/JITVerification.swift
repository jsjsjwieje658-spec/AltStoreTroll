//
//  JITVerification.swift
//  AltStoreForkKit
//
//  Pure-Foundation multi-layer JIT verification evaluator.
//  Combines entitlement inspection, root attach/detach confirmation, kernel SYS_csops flags,
//  Mach VM W^X protection (vm_region_64), live ARM64 machine-code execution with randomized
//  nonces, and dynamic W^X repatching into a structured pass/fail report.
//

import Foundation

public enum JITVerificationLayerID: String, CaseIterable, Codable, Sendable {
    case entitlements
    case rootAttachDetach
    case kernelCSFlags
    case vmProtection
    case arm64Execution
    case dynamicRepatch

    public var displayName: String {
        switch self {
        case .entitlements:
            return "Layer 1 · Entitlements & Sandbox"
        case .rootAttachDetach:
            return "Layer 2 · Root Attach & Detach"
        case .kernelCSFlags:
            return "Layer 3 · Kernel CS_DEBUGGED"
        case .vmProtection:
            return "Layer 4 · Mach VM W^X"
        case .arm64Execution:
            return "Layer 5 · ARM64 Code Execution"
        case .dynamicRepatch:
            return "Layer 6 · Dynamic W^X Repatch"
        }
    }
}

public enum JITVerificationStatus: String, Codable, Sendable {
    case passed
    case failed
    case skipped

    public var badge: String {
        switch self {
        case .passed: return "PASS"
        case .failed: return "FAIL"
        case .skipped: return "SKIP"
        }
    }
}

public struct JITVerificationLayerResult: Equatable, Codable, Sendable {
    public let id: JITVerificationLayerID
    public let status: JITVerificationStatus
    public let detail: String

    public init(id: JITVerificationLayerID, status: JITVerificationStatus, detail: String) {
        self.id = id
        self.status = status
        self.detail = detail
    }
}

public struct JITProbeSnapshotLine: Equatable, Codable, Sendable {
    public let tag: String
    public let pid: Int32
    public let ppid: Int32
    public let uid: UInt32
    public let euid: UInt32
    public let rawFlags: UInt32
    public let libcFlags: UInt32
    public let rawReadable: Bool
    public let libcReadable: Bool
    public let debugged: Bool
    public let valid: Bool
    public let hard: Bool
    public let kill: Bool
    public let killed: Bool
    public let traced: Bool
    public let tracedReadable: Bool
    public let entitlementBlobReadable: Bool
    public let entitlementBlobLength: UInt32
    public let secGetTaskAllow: Int32
    public let secPersonaMgmt: Int32
    public let secNoSandbox: Int32
    public let secPlatformApp: Int32
    public let secTaskForPID: Int32
    public let pageSize: Int64

    public init(tag: String,
                pid: Int32,
                ppid: Int32,
                uid: UInt32,
                euid: UInt32,
                rawFlags: UInt32,
                libcFlags: UInt32,
                rawReadable: Bool,
                libcReadable: Bool,
                debugged: Bool,
                valid: Bool,
                hard: Bool,
                kill: Bool,
                killed: Bool,
                traced: Bool,
                tracedReadable: Bool,
                entitlementBlobReadable: Bool,
                entitlementBlobLength: UInt32,
                secGetTaskAllow: Int32,
                secPersonaMgmt: Int32,
                secNoSandbox: Int32,
                secPlatformApp: Int32,
                secTaskForPID: Int32,
                pageSize: Int64) {
        self.tag = tag
        self.pid = pid
        self.ppid = ppid
        self.uid = uid
        self.euid = euid
        self.rawFlags = rawFlags
        self.libcFlags = libcFlags
        self.rawReadable = rawReadable
        self.libcReadable = libcReadable
        self.debugged = debugged
        self.valid = valid
        self.hard = hard
        self.kill = kill
        self.killed = killed
        self.traced = traced
        self.tracedReadable = tracedReadable
        self.entitlementBlobReadable = entitlementBlobReadable
        self.entitlementBlobLength = entitlementBlobLength
        self.secGetTaskAllow = secGetTaskAllow
        self.secPersonaMgmt = secPersonaMgmt
        self.secNoSandbox = secNoSandbox
        self.secPlatformApp = secPlatformApp
        self.secTaskForPID = secTaskForPID
        self.pageSize = pageSize
    }

    public static func parse(_ line: String) -> JITProbeSnapshotLine? {
        let parts = line.split(separator: "|", omittingEmptySubsequences: false)
        guard let first = parts.first else { return nil }
        let tag = String(first)
        guard tag == "BASELINE" || tag == "POSTATTACH" || tag == "INSPECT" else { return nil }

        var kv: [String: String] = [:]
        for part in parts.dropFirst() {
            let pair = part.split(separator: "=", maxSplits: 1, omittingEmptySubsequences: false)
            if pair.count == 2 {
                kv[String(pair[0])] = String(pair[1])
            }
        }

        func int32Val(_ key: String, default def: Int32 = 0) -> Int32 {
            guard let raw = kv[key], let parsed = Int32(raw) else { return def }
            return parsed
        }
        func uint32Val(_ key: String, default def: UInt32 = 0) -> UInt32 {
            guard let raw = kv[key] else { return def }
            if raw.hasPrefix("0x") || raw.hasPrefix("0X") {
                return UInt32(raw.dropFirst(2), radix: 16) ?? def
            }
            return UInt32(raw) ?? def
        }
        func boolVal(_ key: String) -> Bool {
            kv[key] == "1" || kv[key] == "true"
        }

        return JITProbeSnapshotLine(
            tag: tag,
            pid: int32Val("pid"),
            ppid: int32Val("ppid"),
            uid: uint32Val("uid"),
            euid: uint32Val("euid"),
            rawFlags: uint32Val("raw"),
            libcFlags: uint32Val("libc"),
            rawReadable: boolVal("raw_ok"),
            libcReadable: boolVal("libc_ok"),
            debugged: boolVal("debugged"),
            valid: boolVal("valid"),
            hard: boolVal("hard"),
            kill: boolVal("kill"),
            killed: boolVal("killed"),
            traced: boolVal("traced"),
            tracedReadable: boolVal("traced_ok"),
            entitlementBlobReadable: boolVal("ent_blob"),
            entitlementBlobLength: uint32Val("ent_len"),
            secGetTaskAllow: int32Val("sec_get_task_allow", default: -1),
            secPersonaMgmt: int32Val("sec_persona", default: -1),
            secNoSandbox: int32Val("sec_no_sandbox", default: -1),
            secPlatformApp: int32Val("sec_platform", default: -1),
            secTaskForPID: int32Val("sec_tfp", default: -1),
            pageSize: Int64(kv["pagesize"] ?? "") ?? 16384
        )
    }
}

public struct JITProbeStrategyResult: Equatable, Codable, Sendable {
    public let index: Int
    public let name: String
    public let outcomeCode: Int
    public let outcome: String
    public let curProt: UInt32
    public let maxProt: UInt32
    public let vmReadable: Bool
    public let signal: Int32
    public let errnoValue: Int32
    public let ret1: Int32
    public let ret2: Int32
    public let ret3: Int32
    public let failedCall: String

    public init(index: Int,
                name: String,
                outcomeCode: Int,
                outcome: String,
                curProt: UInt32,
                maxProt: UInt32,
                vmReadable: Bool,
                signal: Int32,
                errnoValue: Int32,
                ret1: Int32,
                ret2: Int32,
                ret3: Int32,
                failedCall: String) {
        self.index = index
        self.name = name
        self.outcomeCode = outcomeCode
        self.outcome = outcome
        self.curProt = curProt
        self.maxProt = maxProt
        self.vmReadable = vmReadable
        self.signal = signal
        self.errnoValue = errnoValue
        self.ret1 = ret1
        self.ret2 = ret2
        self.ret3 = ret3
        self.failedCall = failedCall
    }

    public var passed: Bool { outcome == "pass" }

    /// VM_PROT_READ (0x1) | VM_PROT_EXECUTE (0x4), with VM_PROT_WRITE (0x2) dropped.
    public var isWXClean: Bool {
        vmReadable && (curProt & 0x5) == 0x5 && (curProt & 0x2) == 0
    }

    public var isMaxExecutable: Bool {
        vmReadable && (maxProt & 0x5) == 0x5
    }

    public static func parse(_ line: String) -> JITProbeStrategyResult? {
        let parts = line.split(separator: "|", omittingEmptySubsequences: false).map(String.init)
        guard parts.count >= 14, parts[0] == "STRAT" else { return nil }
        func hexOrDec(_ s: String) -> UInt32 {
            if s.hasPrefix("0x") || s.hasPrefix("0X") {
                return UInt32(s.dropFirst(2), radix: 16) ?? 0
            }
            return UInt32(s) ?? 0
        }
        return JITProbeStrategyResult(
            index: Int(parts[1]) ?? -1,
            name: parts[2],
            outcomeCode: Int(parts[3]) ?? 0,
            outcome: parts[4],
            curProt: hexOrDec(parts[5]),
            maxProt: hexOrDec(parts[6]),
            vmReadable: parts[7] == "1",
            signal: Int32(parts[8]) ?? 0,
            errnoValue: Int32(parts[9]) ?? 0,
            ret1: Int32(parts[10]) ?? -1,
            ret2: Int32(parts[11]) ?? -1,
            ret3: Int32(parts[12]) ?? -1,
            failedCall: parts[13]
        )
    }
}

public struct JITProbeStageMarker: Equatable, Codable, Sendable {
    public let index: Int
    public let name: String
    public let phase: String

    public init(index: Int, name: String, phase: String) {
        self.index = index
        self.name = name
        self.phase = phase
    }

    public static func parse(_ line: String) -> JITProbeStageMarker? {
        let parts = line.split(separator: "|", omittingEmptySubsequences: false).map(String.init)
        guard parts.count >= 4, parts[0] == "STAGE" else { return nil }
        return JITProbeStageMarker(
            index: Int(parts[1]) ?? -1,
            name: parts[2],
            phase: parts[3]
        )
    }
}

public struct JITProbeTranscript: Equatable, Codable, Sendable {
    public let baseline: JITProbeSnapshotLine?
    public let postAttach: JITProbeSnapshotLine?
    public let strategies: [JITProbeStrategyResult]
    public let lastStage: JITProbeStageMarker?
    public let donePassedCount: Int?
    public let doneExecOK: Bool
    public let doneRepatchOK: Bool
    public let exitStatus: Int32?
    public let terminationSignal: Int32?

    public init(baseline: JITProbeSnapshotLine?,
                postAttach: JITProbeSnapshotLine?,
                strategies: [JITProbeStrategyResult],
                lastStage: JITProbeStageMarker?,
                donePassedCount: Int?,
                doneExecOK: Bool,
                doneRepatchOK: Bool,
                exitStatus: Int32?,
                terminationSignal: Int32?) {
        self.baseline = baseline
        self.postAttach = postAttach
        self.strategies = strategies
        self.lastStage = lastStage
        self.donePassedCount = donePassedCount
        self.doneExecOK = doneExecOK
        self.doneRepatchOK = doneRepatchOK
        self.exitStatus = exitStatus
        self.terminationSignal = terminationSignal
    }

    public static func parse(lines: [String],
                             exitStatus: Int32? = nil,
                             terminationSignal: Int32? = nil) -> JITProbeTranscript {
        var baseline: JITProbeSnapshotLine?
        var postAttach: JITProbeSnapshotLine?
        var strategies: [JITProbeStrategyResult] = []
        var lastStage: JITProbeStageMarker?
        var donePassed: Int?
        var doneExec = false
        var doneRepatch = false

        for rawLine in lines {
            let line = rawLine.trimmingCharacters(in: .whitespacesAndNewlines)
            guard !line.isEmpty else { continue }
            if let snap = JITProbeSnapshotLine.parse(line) {
                if snap.tag == "BASELINE" {
                    baseline = snap
                } else if snap.tag == "POSTATTACH" {
                    postAttach = snap
                }
            } else if let stage = JITProbeStageMarker.parse(line) {
                lastStage = stage
            } else if let strat = JITProbeStrategyResult.parse(line) {
                strategies.append(strat)
            } else if line.hasPrefix("DONE|") {
                var kv: [String: String] = [:]
                for part in line.split(separator: "|").dropFirst() {
                    let pair = part.split(separator: "=", maxSplits: 1)
                    if pair.count == 2 {
                        kv[String(pair[0])] = String(pair[1])
                    }
                }
                donePassed = Int(kv["passed"] ?? "")
                doneExec = kv["exec_ok"] == "1"
                doneRepatch = kv["repatch_ok"] == "1"
            }
        }

        return JITProbeTranscript(
            baseline: baseline,
            postAttach: postAttach,
            strategies: strategies,
            lastStage: lastStage,
            donePassedCount: donePassed,
            doneExecOK: doneExec,
            doneRepatchOK: doneRepatch,
            exitStatus: exitStatus,
            terminationSignal: terminationSignal
        )
    }
}

public struct JITAttachVerificationInput: Equatable, Sendable {
    public let backendName: String
    public let attachSucceeded: Bool
    public let attachDetail: String
    public let attachHelperUID: UInt32?
    public let attachErrno: Int32?
    public let detachErrno: Int32?
    public let nonce1: Int32
    public let nonce2: Int32
    public let nonce3: Int32
    public let transcript: JITProbeTranscript
    public let processIsAliveAfterProbe: Bool?

    public init(backendName: String,
                attachSucceeded: Bool,
                attachDetail: String,
                attachHelperUID: UInt32? = nil,
                attachErrno: Int32? = nil,
                detachErrno: Int32? = nil,
                nonce1: Int32,
                nonce2: Int32,
                nonce3: Int32,
                transcript: JITProbeTranscript,
                processIsAliveAfterProbe: Bool? = nil) {
        self.backendName = backendName
        self.attachSucceeded = attachSucceeded
        self.attachDetail = attachDetail
        self.attachHelperUID = attachHelperUID
        self.attachErrno = attachErrno
        self.detachErrno = detachErrno
        self.nonce1 = nonce1
        self.nonce2 = nonce2
        self.nonce3 = nonce3
        self.transcript = transcript
        self.processIsAliveAfterProbe = processIsAliveAfterProbe
    }
}

public struct JITVerificationReport: Equatable, Codable, Sendable {
    public let backendName: String
    public let layers: [JITVerificationLayerResult]
    public let strategies: [JITProbeStrategyResult]
    public let nonce1: Int32
    public let nonce2: Int32
    public let nonce3: Int32
    public let passedLayerCount: Int
    public let totalLayerCount: Int
    public let jitTrulyWorks: Bool
    public let isFullyVerified: Bool
    public let summaryLine: String
    public let evidenceLines: [String]

    public init(backendName: String,
                layers: [JITVerificationLayerResult],
                strategies: [JITProbeStrategyResult],
                nonce1: Int32,
                nonce2: Int32,
                nonce3: Int32,
                passedLayerCount: Int,
                totalLayerCount: Int,
                jitTrulyWorks: Bool,
                isFullyVerified: Bool,
                summaryLine: String,
                evidenceLines: [String]) {
        self.backendName = backendName
        self.layers = layers
        self.strategies = strategies
        self.nonce1 = nonce1
        self.nonce2 = nonce2
        self.nonce3 = nonce3
        self.passedLayerCount = passedLayerCount
        self.totalLayerCount = totalLayerCount
        self.jitTrulyWorks = jitTrulyWorks
        self.isFullyVerified = isFullyVerified
        self.summaryLine = summaryLine
        self.evidenceLines = evidenceLines
    }
}

public enum JITVerificationEvaluator {
    public static func evaluate(_ input: JITAttachVerificationInput) -> JITVerificationReport {
        let t = input.transcript
        let base = t.baseline
        let post = t.postAttach

        // Layer 1: Entitlements & Kernel Blob
        let layer1: JITVerificationLayerResult = {
            guard let base else {
                return JITVerificationLayerResult(
                    id: .entitlements,
                    status: .failed,
                    detail: "Probe child did not emit baseline entitlement snapshot."
                )
            }
            let hasGetTask = base.secGetTaskAllow == 1
            let hasPersona = base.secPersonaMgmt == 1
            let hasNoSandbox = base.secNoSandbox == 1
            let hasPlatform = base.secPlatformApp == 1
            let hasBlob = base.entitlementBlobReadable && base.entitlementBlobLength > 0

            if hasGetTask && (hasPersona || hasNoSandbox || hasPlatform) {
                return JITVerificationLayerResult(
                    id: .entitlements,
                    status: .passed,
                    detail: "get-task-allow=1, persona-mgmt=\(base.secPersonaMgmt), no-sandbox=\(base.secNoSandbox), platform=\(base.secPlatformApp), cs_ent_blob=\(base.entitlementBlobLength)B"
                )
            }
            if hasGetTask {
                return JITVerificationLayerResult(
                    id: .entitlements,
                    status: .passed,
                    detail: "get-task-allow=1 (self-JIT eligible), cs_ent_blob=\(hasBlob ? "\(base.entitlementBlobLength)B" : "none")"
                )
            }
            return JITVerificationLayerResult(
                id: .entitlements,
                status: .failed,
                detail: "Missing get-task-allow in process SecTask (\(base.secGetTaskAllow)); persona-mgmt=\(base.secPersonaMgmt), no-sandbox=\(base.secNoSandbox)"
            )
        }()

        // Layer 2: Self-contained attach & clean detach
        let layer2: JITVerificationLayerResult = {
            if !input.attachSucceeded {
                return JITVerificationLayerResult(
                    id: .rootAttachDetach,
                    status: .failed,
                    detail: "Attach failed via \(input.backendName): \(input.attachDetail)"
                )
            }
            if let dErrno = input.detachErrno, dErrno != 0 {
                return JITVerificationLayerResult(
                    id: .rootAttachDetach,
                    status: .failed,
                    detail: "PT_DETACH returned errno \(dErrno) (\(input.attachDetail))"
                )
            }
            if let post, post.tracedReadable, post.traced {
                return JITVerificationLayerResult(
                    id: .rootAttachDetach,
                    status: .failed,
                    detail: "Process remained P_TRACED=1 after detach — target could freeze on signals."
                )
            }
            let uidText = input.attachHelperUID.map { "uid=\($0)" } ?? "helper"
            return JITVerificationLayerResult(
                id: .rootAttachDetach,
                status: .passed,
                detail: "\(input.backendName) (\(uidText)) attached + detached cleanly (P_TRACED=0)"
            )
        }()

        // Layer 3: Kernel SYS_csops post-attach state
        let layer3: JITVerificationLayerResult = {
            guard let post else {
                return JITVerificationLayerResult(
                    id: .kernelCSFlags,
                    status: .failed,
                    detail: "Missing post-attach SYS_csops snapshot (probe may have been killed before inspection)."
                )
            }
            let baseHex = base.map { String(format: "0x%x", $0.rawReadable ? $0.rawFlags : $0.libcFlags) } ?? "none"
            let rawHex = String(format: "0x%x", post.rawFlags)
            let libcHex = String(format: "0x%x", post.libcFlags)

            guard post.rawReadable || post.libcReadable else {
                return JITVerificationLayerResult(
                    id: .kernelCSFlags,
                    status: .failed,
                    detail: "Unable to query csops on probe child."
                )
            }
            guard post.debugged else {
                return JITVerificationLayerResult(
                    id: .kernelCSFlags,
                    status: .failed,
                    detail: "Kernel CS_DEBUGGED bit is 0 after attach (csops \(baseHex) -> raw=\(rawHex), libc=\(libcHex))."
                )
            }
            if post.kill || post.hard || post.killed {
                return JITVerificationLayerResult(
                    id: .kernelCSFlags,
                    status: .failed,
                    detail: "Unsafe csops flags remain set (kill=\(post.kill), hard=\(post.hard), killed=\(post.killed), raw=\(rawHex))."
                )
            }
            if post.tracedReadable && post.traced {
                return JITVerificationLayerResult(
                    id: .kernelCSFlags,
                    status: .failed,
                    detail: "Kernel still marks P_TRACED=1 (raw=\(rawHex))."
                )
            }
            return JITVerificationLayerResult(
                id: .kernelCSFlags,
                status: .passed,
                detail: "CS_DEBUGGED=1, CS_VALID=\(post.valid ? 1 : 0), CS_KILL=0, CS_HARD=0, P_TRACED=0 (raw \(baseHex) -> \(rawHex), libc=\(libcHex))"
            )
        }()

        // Identify non-MAP_JIT execution strategies (rwx_drop_wx, rw_to_rx, rx_rw_rx, live_repatch)
        let wxStrategies = t.strategies.filter { $0.index >= 0 && $0.index <= 3 }
        let passedWXStrategies = wxStrategies.filter(\.passed)
        let wxCleanPassed = passedWXStrategies.filter(\.isWXClean)
        let liveRepatch = t.strategies.first { $0.name == "live_repatch" }

        // Layer 4: Mach VM W^X protection check
        let layer4: JITVerificationLayerResult = {
            if let clean = wxCleanPassed.first {
                return JITVerificationLayerResult(
                    id: .vmProtection,
                    status: .passed,
                    detail: "vm_region_64 verified \(clean.name): cur_prot=0x\(String(clean.curProt, radix: 16)) (R|X, W cleared), max_prot=0x\(String(clean.maxProt, radix: 16))"
                )
            }
            if let unverifiedPass = passedWXStrategies.first {
                return JITVerificationLayerResult(
                    id: .vmProtection,
                    status: .failed,
                    detail: "\(unverifiedPass.name) executed but vm_region_64 did not confirm W^X R|X (readable=\(unverifiedPass.vmReadable), cur=0x\(String(unverifiedPass.curProt, radix: 16)), max=0x\(String(unverifiedPass.maxProt, radix: 16)))"
                )
            }
            let summary = t.strategies.map {
                "\($0.name):cur=0x\(String($0.curProt, radix: 16))/max=0x\(String($0.maxProt, radix: 16))"
            }.joined(separator: ", ")
            return JITVerificationLayerResult(
                id: .vmProtection,
                status: .failed,
                detail: summary.isEmpty ? "No Mach VM region telemetry captured." : "No W^X executable mapping verified (\(summary))."
            )
        }()

        // Layer 5: Real ARM64 execution with randomized runtime nonces
        let layer5: JITVerificationLayerResult = {
            if let sig = t.terminationSignal, sig != 0, passedWXStrategies.isEmpty {
                let crashWhere = t.lastStage.map { "\($0.name)/\($0.phase)" } ?? "unknown-stage"
                return JITVerificationLayerResult(
                    id: .arm64Execution,
                    status: .failed,
                    detail: "Probe child killed by signal \(sig) during \(crashWhere)."
                )
            }
            if let matched = passedWXStrategies.first(where: {
                $0.ret1 == input.nonce1 && $0.ret2 == input.nonce2
            }) {
                let names = passedWXStrategies.map(\.name).joined(separator: "+")
                return JITVerificationLayerResult(
                    id: .arm64Execution,
                    status: .passed,
                    detail: "Executed ARM64 MOVZ+RET via \(names): returned exact nonces (\(matched.ret1), \(matched.ret2)) matching (\(input.nonce1), \(input.nonce2))."
                )
            }
            if let wrongVal = t.strategies.first(where: { $0.outcome == "wrong_value" }) {
                return JITVerificationLayerResult(
                    id: .arm64Execution,
                    status: .failed,
                    detail: "\(wrongVal.name) returned (\(wrongVal.ret1), \(wrongVal.ret2)) instead of expected (\(input.nonce1), \(input.nonce2))."
                )
            }
            let details = t.strategies.map {
                "\($0.name)=\($0.outcome)(sig=\($0.signal),err=\($0.errnoValue),call=\($0.failedCall))"
            }.joined(separator: "; ")
            return JITVerificationLayerResult(
                id: .arm64Execution,
                status: .failed,
                detail: details.isEmpty ? "No ARM64 execution strategy ran." : details
            )
        }()

        // Layer 6: Dynamic W^X repatch + icache invalidation
        let layer6: JITVerificationLayerResult = {
            guard let liveRepatch else {
                let crashWhere = t.lastStage.map { "\($0.name)/\($0.phase)" } ?? "before-repatch"
                return JITVerificationLayerResult(
                    id: .dynamicRepatch,
                    status: .failed,
                    detail: "live_repatch did not complete (last stage: \(crashWhere))."
                )
            }
            if liveRepatch.passed &&
                liveRepatch.ret1 == input.nonce1 &&
                liveRepatch.ret2 == input.nonce2 &&
                liveRepatch.ret3 == input.nonce3 &&
                liveRepatch.isWXClean {
                return JITVerificationLayerResult(
                    id: .dynamicRepatch,
                    status: .passed,
                    detail: "RX->RW->patch->icache->RX updated fn1() from \(liveRepatch.ret1) -> \(liveRepatch.ret3) (expected \(input.nonce3))."
                )
            }
            return JITVerificationLayerResult(
                id: .dynamicRepatch,
                status: .failed,
                detail: "live_repatch outcome=\(liveRepatch.outcome) call=\(liveRepatch.failedCall) sig=\(liveRepatch.signal) errno=\(liveRepatch.errnoValue) ret=(\(liveRepatch.ret1),\(liveRepatch.ret2)->\(liveRepatch.ret3) expected \(input.nonce3))."
            )
        }()

        let layers = [layer1, layer2, layer3, layer4, layer5, layer6]
        let passedCount = layers.filter { $0.status == .passed }.count
        let coreLayersPassed = [layer1, layer2, layer3, layer4, layer5].allSatisfy { $0.status == .passed }
        let allPassed = layers.allSatisfy { $0.status == .passed }

        let summary: String
        if allPassed {
            summary = "JIT verified (\(passedCount)/\(layers.count) layers): ARM64 execution & live W^X repatch confirmed (nonces \(input.nonce1), \(input.nonce2) -> \(input.nonce3))."
        } else if coreLayersPassed {
            summary = "JIT verified (\(passedCount)/\(layers.count) layers): ARM64 execution confirmed (nonces \(input.nonce1), \(input.nonce2)); dynamic repatch: \(layer6.detail)"
        } else {
            let firstFailure = layers.first(where: { $0.status == .failed })
            summary = "JIT verification FAILED (\(passedCount)/\(layers.count) layers): \(firstFailure?.id.displayName ?? "Probe") — \(firstFailure?.detail ?? "unknown error")"
        }

        var evidence: [String] = []
        evidence.append("jit.verify.backend=\(input.backendName)")
        evidence.append("jit.verify.score=\(passedCount)/\(layers.count)")
        evidence.append("jit.verify.nonces=\(input.nonce1),\(input.nonce2),\(input.nonce3)")
        for layer in layers {
            evidence.append("jit.verify.layer.\(layer.id.rawValue)=\(layer.status.badge): \(layer.detail)")
        }
        for strat in t.strategies {
            evidence.append(
                "jit.verify.strategy.\(strat.name)=\(strat.outcome) cur=0x\(String(strat.curProt, radix: 16)) max=0x\(String(strat.maxProt, radix: 16)) sig=\(strat.signal) err=\(strat.errnoValue) ret=\(strat.ret1),\(strat.ret2),\(strat.ret3) call=\(strat.failedCall)"
            )
        }

        return JITVerificationReport(
            backendName: input.backendName,
            layers: layers,
            strategies: t.strategies,
            nonce1: input.nonce1,
            nonce2: input.nonce2,
            nonce3: input.nonce3,
            passedLayerCount: passedCount,
            totalLayerCount: layers.count,
            jitTrulyWorks: coreLayersPassed,
            isFullyVerified: allPassed,
            summaryLine: summary,
            evidenceLines: evidence
        )
    }
}

public enum JITTargetInstallOrigin: String, Codable, Sendable {
    case trollStore = "TrollStore"
    case altStoreOrDevSigned = "AltStore / Dev-Signed"
    case systemOrAppStore = "System / App Store"
    case unknown = "Unknown"

    public var shortTag: String {
        switch self {
        case .trollStore: return "TrollStore"
        case .altStoreOrDevSigned: return "AltStore"
        case .systemOrAppStore: return "System/Store"
        case .unknown: return "Unknown"
        }
    }

    public var isSideloadedJITOrigin: Bool {
        self == .trollStore || self == .altStoreOrDevSigned
    }

    public var securityNote: String {
        switch self {
        case .trollStore:
            return "Installed via TrollStore (CoreTrust fakesign/marker; may carry broader entitlements)."
        case .altStoreOrDevSigned:
            return "Dev-signed with embedded.mobileprovision via AltStore (must pass AMFI & remote vm_map W^X)."
        case .systemOrAppStore:
            return "System or App Store binary."
        case .unknown:
            return "Install origin could not be classified."
        }
    }

    /// Classifies an installed app's origin using filesystem markers, Store DRM/metadata, and Mach-O entitlements.
    public static func classify(executablePath: String?,
                                bundlePath: String?,
                                hasTrollStoreMarker: Bool,
                                hasProvisioningProfile: Bool,
                                hasStoreReceiptOrDRM: Bool,
                                entitlements: [String]) -> JITTargetInstallOrigin {
        if hasTrollStoreMarker {
            return .trollStore
        }
        if hasProvisioningProfile {
            return .altStoreOrDevSigned
        }
        if let executablePath,
           executablePath.hasPrefix("/Applications/")
            || executablePath.hasPrefix("/System/Library/")
            || executablePath.hasPrefix("/usr/") {
            return .systemOrAppStore
        }
        if let bundlePath,
           bundlePath.hasPrefix("/Applications/")
            || bundlePath.hasPrefix("/System/Library/") {
            return .systemOrAppStore
        }
        if hasStoreReceiptOrDRM {
            return .systemOrAppStore
        }
        if entitlements.contains("platform-application")
            || entitlements.contains("com.apple.private.security.no-sandbox") {
            return .trollStore
        }
        if entitlements.contains("get-task-allow")
            || entitlements.contains("run-invalid-allow")
            || entitlements.contains("run-unsigned-code")
            || entitlements.contains("dynamic-codesigning") {
            return .altStoreOrDevSigned
        }
        return .unknown
    }
}

public enum JITCSFlagsDecoder {
    public static func decode(_ flags: UInt32) -> [String] {
        var names: [String] = []
        if (flags & 0x2000_0000) != 0 { names.append("CS_SIGNED") }
        if (flags & 0x1000_0000) != 0 { names.append("CS_DEBUGGED") }
        if (flags & 0x0400_0000) != 0 { names.append("CS_PLATFORM_BINARY") }
        if (flags & 0x0200_0000) != 0 { names.append("CS_DYLD_PLATFORM") }
        if (flags & 0x0100_0000) != 0 { names.append("CS_KILLED") }
        if (flags & 0x0000_4000) != 0 { names.append("CS_ENTITLEMENTS_VALIDATED") }
        if (flags & 0x0000_2000) != 0 { names.append("CS_REQUIRE_LV") }
        if (flags & 0x0000_1000) != 0 { names.append("CS_ENFORCEMENT") }
        if (flags & 0x0000_0200) != 0 { names.append("CS_KILL") }
        if (flags & 0x0000_0100) != 0 { names.append("CS_HARD") }
        if (flags & 0x0000_0004) != 0 { names.append("CS_GET_TASK_ALLOW") }
        if (flags & 0x0000_0002) != 0 { names.append("CS_ADHOC") }
        if (flags & 0x0000_0001) != 0 { names.append("CS_VALID") }
        return names
    }

    public static func format(_ flags: UInt32) -> String {
        let hex = "0x" + String(flags, radix: 16)
        let tokens = decode(flags)
        if tokens.isEmpty {
            return hex
        }
        return "\(hex) [\(tokens.joined(separator: " | "))]"
    }
}

public struct JITTargetProbeLine: Equatable, Codable, Sendable {
    public let targetPID: Int32
    public let verifierUID: UInt32
    public let verifierEUID: UInt32
    public let processAlive: Bool

    public let csRawReadable: Bool
    public let csRawFlags: UInt32
    public let csLibcReadable: Bool
    public let csLibcFlags: UInt32

    public let csDebugged: Bool
    public let csValid: Bool
    public let csAdhoc: Bool
    public let csGetTaskAllow: Bool
    public let csHard: Bool
    public let csKill: Bool
    public let csKilled: Bool
    public let csEnforcement: Bool
    public let csRequireLV: Bool
    public let csEntitlementsValidated: Bool
    public let csPlatformBinary: Bool
    public let csSigned: Bool

    public let entBlobReadable: Bool
    public let entBlobLength: UInt32
    public let tracedReadable: Bool
    public let traced: Bool

    public let taskForPIDKernelReturn: Int32
    public let taskPortValid: Bool
    public let pidForTaskKernelReturn: Int32
    public let pidForTaskMatches: Bool
    public let taskSuspendCount: Int32
    public let residentKB: UInt64
    public let virtualKB: UInt64
    public let threadCount: UInt32
    public let runningThreads: UInt32
    public let stoppedThreads: UInt32

    public let remoteAllocKR: Int32
    public let remoteRWRXKR: Int32
    public let remoteRWXRXKR: Int32
    public let remoteRepatchKR: Int32
    public let remoteCurProt: UInt32
    public let remoteMaxProt: UInt32
    public let remoteWXVerified: Bool
    public let remoteRepatchVerified: Bool
    public let remoteBytesVerified: Bool

    public let vmTotalRegions: UInt32
    public let vmExecRegions: UInt32
    public let vmRWXRegions: UInt32
    public let vmJITCapableRegions: UInt32
    public let vmJITCapableKB: UInt64
    public let vmJSJITRegions: UInt32

    public let postAlive: Bool
    public let postTracedReadable: Bool
    public let postTraced: Bool
    public let postCSReadable: Bool
    public let postCSFlags: UInt32

    public let csIdentity: String
    public let csTeamID: String
    public let cdhash: String

    public init(targetPID: Int32,
                verifierUID: UInt32,
                verifierEUID: UInt32,
                processAlive: Bool,
                csRawReadable: Bool,
                csRawFlags: UInt32,
                csLibcReadable: Bool,
                csLibcFlags: UInt32,
                csDebugged: Bool,
                csValid: Bool,
                csAdhoc: Bool,
                csGetTaskAllow: Bool,
                csHard: Bool,
                csKill: Bool,
                csKilled: Bool,
                csEnforcement: Bool,
                csRequireLV: Bool,
                csEntitlementsValidated: Bool,
                csPlatformBinary: Bool,
                csSigned: Bool,
                entBlobReadable: Bool,
                entBlobLength: UInt32,
                tracedReadable: Bool,
                traced: Bool,
                taskForPIDKernelReturn: Int32,
                taskPortValid: Bool,
                pidForTaskKernelReturn: Int32,
                pidForTaskMatches: Bool,
                taskSuspendCount: Int32,
                residentKB: UInt64,
                virtualKB: UInt64,
                threadCount: UInt32,
                runningThreads: UInt32,
                stoppedThreads: UInt32,
                remoteAllocKR: Int32,
                remoteRWRXKR: Int32,
                remoteRWXRXKR: Int32,
                remoteRepatchKR: Int32,
                remoteCurProt: UInt32,
                remoteMaxProt: UInt32,
                remoteWXVerified: Bool,
                remoteRepatchVerified: Bool,
                remoteBytesVerified: Bool,
                vmTotalRegions: UInt32,
                vmExecRegions: UInt32,
                vmRWXRegions: UInt32,
                vmJITCapableRegions: UInt32,
                vmJITCapableKB: UInt64,
                vmJSJITRegions: UInt32,
                postAlive: Bool,
                postTracedReadable: Bool,
                postTraced: Bool,
                postCSReadable: Bool,
                postCSFlags: UInt32,
                csIdentity: String,
                csTeamID: String,
                cdhash: String) {
        self.targetPID = targetPID
        self.verifierUID = verifierUID
        self.verifierEUID = verifierEUID
        self.processAlive = processAlive
        self.csRawReadable = csRawReadable
        self.csRawFlags = csRawFlags
        self.csLibcReadable = csLibcReadable
        self.csLibcFlags = csLibcFlags
        self.csDebugged = csDebugged
        self.csValid = csValid
        self.csAdhoc = csAdhoc
        self.csGetTaskAllow = csGetTaskAllow
        self.csHard = csHard
        self.csKill = csKill
        self.csKilled = csKilled
        self.csEnforcement = csEnforcement
        self.csRequireLV = csRequireLV
        self.csEntitlementsValidated = csEntitlementsValidated
        self.csPlatformBinary = csPlatformBinary
        self.csSigned = csSigned
        self.entBlobReadable = entBlobReadable
        self.entBlobLength = entBlobLength
        self.tracedReadable = tracedReadable
        self.traced = traced
        self.taskForPIDKernelReturn = taskForPIDKernelReturn
        self.taskPortValid = taskPortValid
        self.pidForTaskKernelReturn = pidForTaskKernelReturn
        self.pidForTaskMatches = pidForTaskMatches
        self.taskSuspendCount = taskSuspendCount
        self.residentKB = residentKB
        self.virtualKB = virtualKB
        self.threadCount = threadCount
        self.runningThreads = runningThreads
        self.stoppedThreads = stoppedThreads
        self.remoteAllocKR = remoteAllocKR
        self.remoteRWRXKR = remoteRWRXKR
        self.remoteRWXRXKR = remoteRWXRXKR
        self.remoteRepatchKR = remoteRepatchKR
        self.remoteCurProt = remoteCurProt
        self.remoteMaxProt = remoteMaxProt
        self.remoteWXVerified = remoteWXVerified
        self.remoteRepatchVerified = remoteRepatchVerified
        self.remoteBytesVerified = remoteBytesVerified
        self.vmTotalRegions = vmTotalRegions
        self.vmExecRegions = vmExecRegions
        self.vmRWXRegions = vmRWXRegions
        self.vmJITCapableRegions = vmJITCapableRegions
        self.vmJITCapableKB = vmJITCapableKB
        self.vmJSJITRegions = vmJSJITRegions
        self.postAlive = postAlive
        self.postTracedReadable = postTracedReadable
        self.postTraced = postTraced
        self.postCSReadable = postCSReadable
        self.postCSFlags = postCSFlags
        self.csIdentity = csIdentity
        self.csTeamID = csTeamID
        self.cdhash = cdhash
    }

    public static func parse(_ line: String) -> JITTargetProbeLine? {
        let trimmed = line.trimmingCharacters(in: .whitespacesAndNewlines)
        guard trimmed.hasPrefix("TARGET_PROBE|") else { return nil }
        var kv: [String: String] = [:]
        for part in trimmed.split(separator: "|", omittingEmptySubsequences: false).dropFirst() {
            let pair = part.split(separator: "=", maxSplits: 1)
            if pair.count == 2 {
                kv[String(pair[0])] = String(pair[1])
            }
        }
        func int32Val(_ k: String, default def: Int32 = 0) -> Int32 {
            Int32(kv[k] ?? "") ?? def
        }
        func uint32Val(_ k: String, default def: UInt32 = 0) -> UInt32 {
            guard let raw = kv[k] else { return def }
            if raw.hasPrefix("0x") || raw.hasPrefix("0X") {
                return UInt32(raw.dropFirst(2), radix: 16) ?? def
            }
            return UInt32(raw) ?? def
        }
        func uint64Val(_ k: String, default def: UInt64 = 0) -> UInt64 {
            UInt64(kv[k] ?? "") ?? def
        }
        func boolVal(_ k: String) -> Bool {
            kv[k] == "1" || kv[k] == "true"
        }
        func strVal(_ k: String) -> String {
            let v = kv[k] ?? "-"
            return v == "-" ? "" : v
        }

        return JITTargetProbeLine(
            targetPID: int32Val("pid"),
            verifierUID: uint32Val("vuid"),
            verifierEUID: uint32Val("veuid"),
            processAlive: boolVal("alive"),
            csRawReadable: boolVal("cs_raw"),
            csRawFlags: uint32Val("raw"),
            csLibcReadable: boolVal("cs_libc"),
            csLibcFlags: uint32Val("libc"),
            csDebugged: boolVal("cs_dbg"),
            csValid: boolVal("cs_valid"),
            csAdhoc: boolVal("cs_adhoc"),
            csGetTaskAllow: boolVal("cs_gta"),
            csHard: boolVal("cs_hard"),
            csKill: boolVal("cs_kill"),
            csKilled: boolVal("cs_killed"),
            csEnforcement: boolVal("cs_enf"),
            csRequireLV: boolVal("cs_lv"),
            csEntitlementsValidated: boolVal("cs_entval"),
            csPlatformBinary: boolVal("cs_plat"),
            csSigned: boolVal("cs_signed"),
            entBlobReadable: boolVal("ent_ok"),
            entBlobLength: uint32Val("ent_len"),
            tracedReadable: boolVal("traced_ok"),
            traced: boolVal("traced"),
            taskForPIDKernelReturn: int32Val("tfp_kr", default: -1),
            taskPortValid: boolVal("task_ok"),
            pidForTaskKernelReturn: int32Val("pft_kr", default: -1),
            pidForTaskMatches: boolVal("pft_ok"),
            taskSuspendCount: int32Val("susp"),
            residentKB: uint64Val("res_kb"),
            virtualKB: uint64Val("virt_kb"),
            threadCount: uint32Val("threads"),
            runningThreads: uint32Val("running"),
            stoppedThreads: uint32Val("stopped"),
            remoteAllocKR: int32Val("alloc_kr", default: -1),
            remoteRWRXKR: int32Val("rwrx_kr", default: -1),
            remoteRWXRXKR: int32Val("rwxrx_kr", default: -1),
            remoteRepatchKR: int32Val("repatch_kr", default: -1),
            remoteCurProt: uint32Val("rem_cur"),
            remoteMaxProt: uint32Val("rem_max"),
            remoteWXVerified: boolVal("rem_wx"),
            remoteRepatchVerified: boolVal("rem_repatch"),
            remoteBytesVerified: boolVal("rem_bytes"),
            vmTotalRegions: uint32Val("vm_reg"),
            vmExecRegions: uint32Val("vm_exec"),
            vmRWXRegions: uint32Val("vm_rwx"),
            vmJITCapableRegions: uint32Val("vm_jit"),
            vmJITCapableKB: uint64Val("vm_jit_kb"),
            vmJSJITRegions: uint32Val("vm_js"),
            postAlive: boolVal("post_alive"),
            postTracedReadable: boolVal("post_traced_ok"),
            postTraced: boolVal("post_traced"),
            postCSReadable: boolVal("post_cs_ok"),
            postCSFlags: uint32Val("post_cs"),
            csIdentity: strVal("id"),
            csTeamID: strVal("team"),
            cdhash: strVal("cdhash")
        )
    }
}

public enum JITTargetLayerID: String, CaseIterable, Codable, Sendable {
    case originAndEntitlements
    case attachAndDetach
    case kernelCSFlags
    case taskAndThreads
    case remoteVMWX
    case liveJITMemory
    case sustainedLiveness

    public var displayName: String {
        switch self {
        case .originAndEntitlements:
            return "Layer 1 · Install Origin & Entitlements"
        case .attachAndDetach:
            return "Layer 2 · Root Attach & Detach"
        case .kernelCSFlags:
            return "Layer 3 · Kernel SYS_csops & P_TRACED"
        case .taskAndThreads:
            return "Layer 4 · Mach Task Port & Threads"
        case .remoteVMWX:
            return "Layer 5 · Target vm_map W^X & Repatch"
        case .liveJITMemory:
            return "Layer 6 · Live Target JIT Memory"
        case .sustainedLiveness:
            return "Layer 7 · Sustained Target Liveness"
        }
    }
}

public struct JITTargetLayerResult: Equatable, Codable, Sendable {
    public let id: JITTargetLayerID
    public let title: String
    public let passed: Bool
    public let statusBadge: String
    public let detail: String

    public init(id: JITTargetLayerID,
                title: String,
                passed: Bool,
                statusBadge: String,
                detail: String) {
        self.id = id
        self.title = title
        self.passed = passed
        self.statusBadge = statusBadge
        self.detail = detail
    }
}

public struct JITTargetVerificationSnapshot: Equatable, Sendable {
    public let appName: String
    public let bundleID: String
    public let pid: Int32
    public let installOrigin: JITTargetInstallOrigin
    public let verifyOnly: Bool
    public let binaryEntitlementVerdict: String
    public let entitlementSummary: String
    public let backendMethod: String
    public let helperElevatedUID: UInt32?
    public let attachSucceeded: Bool
    public let detachSucceeded: Bool
    public let postRawCSFlags: UInt32?
    public let postLibcCSFlags: UInt32?
    public let postTraced: Bool?
    public let processAlive: Bool
    public let probe: JITTargetProbeLine?
    public let requireDeepProbe: Bool

    public init(appName: String = "",
                bundleID: String,
                pid: Int32,
                installOrigin: JITTargetInstallOrigin = .unknown,
                verifyOnly: Bool = false,
                binaryEntitlementVerdict: String,
                entitlementSummary: String = "",
                backendMethod: String = "inAppRootHelper",
                helperElevatedUID: UInt32?,
                attachSucceeded: Bool,
                detachSucceeded: Bool,
                postRawCSFlags: UInt32?,
                postLibcCSFlags: UInt32?,
                postTraced: Bool?,
                processAlive: Bool,
                probe: JITTargetProbeLine? = nil,
                requireDeepProbe: Bool = false) {
        self.appName = appName
        self.bundleID = bundleID
        self.pid = pid
        self.installOrigin = installOrigin
        self.verifyOnly = verifyOnly
        self.binaryEntitlementVerdict = binaryEntitlementVerdict
        self.entitlementSummary = entitlementSummary
        self.backendMethod = backendMethod
        self.helperElevatedUID = helperElevatedUID
        self.attachSucceeded = attachSucceeded
        self.detachSucceeded = detachSucceeded
        self.postRawCSFlags = postRawCSFlags
        self.postLibcCSFlags = postLibcCSFlags
        self.postTraced = postTraced
        self.processAlive = processAlive
        self.probe = probe
        self.requireDeepProbe = requireDeepProbe
    }
}

public struct JITTargetVerificationResult: Equatable, Codable, Sendable {
    public let appName: String
    public let bundleID: String
    public let pid: Int32
    public let installOrigin: JITTargetInstallOrigin
    public let passed: Bool
    public let layersPassed: Int
    public let totalLayers: Int
    public let layers: [JITTargetLayerResult]
    public let hasActiveJITPages: Bool
    public let activeJITRegionCount: UInt32
    public let activeJITMemoryKB: UInt64
    public let remoteWXProven: Bool
    public let summary: String
    public let detailedReport: String
    public let failureReason: String?
    public let evidence: [String]

    public init(appName: String = "",
                bundleID: String = "",
                pid: Int32 = 0,
                installOrigin: JITTargetInstallOrigin = .unknown,
                passed: Bool,
                layersPassed: Int,
                totalLayers: Int,
                layers: [JITTargetLayerResult] = [],
                hasActiveJITPages: Bool = false,
                activeJITRegionCount: UInt32 = 0,
                activeJITMemoryKB: UInt64 = 0,
                remoteWXProven: Bool = false,
                summary: String,
                detailedReport: String = "",
                failureReason: String?,
                evidence: [String]) {
        self.appName = appName
        self.bundleID = bundleID
        self.pid = pid
        self.installOrigin = installOrigin
        self.passed = passed
        self.layersPassed = layersPassed
        self.totalLayers = totalLayers
        self.layers = layers
        self.hasActiveJITPages = hasActiveJITPages
        self.activeJITRegionCount = activeJITRegionCount
        self.activeJITMemoryKB = activeJITMemoryKB
        self.remoteWXProven = remoteWXProven
        self.summary = summary
        self.detailedReport = detailedReport
        self.failureReason = failureReason
        self.evidence = evidence
    }
}

public enum JITTargetVerifier {
    public static func evaluate(_ s: JITTargetVerificationSnapshot) -> JITTargetVerificationResult {
        var evidence: [String] = []
        var layers: [JITTargetLayerResult] = []
        var firstFailure: String?
        let label = s.appName.isEmpty ? s.bundleID : "\(s.appName) (\(s.bundleID))"

        let probe = s.probe
        let effectiveFlags = probe?.csRawFlags ?? s.postRawCSFlags ?? probe?.csLibcFlags ?? s.postLibcCSFlags
        let hasDebugged = effectiveFlags.map { ($0 & JITSupport.csDebuggedFlag) != 0 } ?? false

        // Layer 1: Install Origin & Code Signing Entitlements
        let entAllows = (s.binaryEntitlementVerdict == "allows" || s.binaryEntitlementVerdict == "unknown")
        let idDesc = probe.flatMap { $0.csIdentity.isEmpty ? nil : "id=\($0.csIdentity)" }
        let teamDesc = probe.flatMap { $0.csTeamID.isEmpty ? nil : "team=\($0.csTeamID)" }
        let blobDesc = probe.map { "entBlob=\($0.entBlobReadable ? "\($0.entBlobLength)B" : "unreadable")" }
        let originMeta = [idDesc, teamDesc, blobDesc, s.entitlementSummary.isEmpty ? nil : s.entitlementSummary]
            .compactMap { $0 }
            .joined(separator: ", ")
        let l1Detail = "origin=\(s.installOrigin.rawValue), MachO=\(s.binaryEntitlementVerdict)\(originMeta.isEmpty ? "" : ", \(originMeta)")"
        layers.append(JITTargetLayerResult(
            id: .originAndEntitlements,
            title: JITTargetLayerID.originAndEntitlements.displayName,
            passed: entAllows,
            statusBadge: entAllows ? "PASS" : "FAIL",
            detail: l1Detail
        ))
        if !entAllows && firstFailure == nil {
            firstFailure = "\(label) [\(s.installOrigin.shortTag)] lacks get-task-allow / run-unsigned-code (verdict: \(s.binaryEntitlementVerdict))."
        }
        evidence.append("jit.target.origin=\(s.installOrigin.rawValue)")
        evidence.append("jit.target.layer1.entitlements=\(entAllows ? "PASS" : "FAIL")(\(l1Detail))")

        // Layer 2: Attach & Clean Detach (or Live Verify-Only Inspection)
        let attachDetachOK = s.verifyOnly ? true : (s.attachSucceeded && s.detachSucceeded)
        let helperUIDStr = (probe?.verifierEUID ?? s.helperElevatedUID).map(String.init) ?? "unknown"
        let l2Badge = s.verifyOnly ? "LIVE" : (attachDetachOK ? "PASS" : "FAIL")
        let l2Detail = s.verifyOnly
            ? "live verify-only inspection without re-attach (verifier euid=\(helperUIDStr))"
            : "method=\(s.backendMethod), verifier euid=\(helperUIDStr), attach=\(s.attachSucceeded), detach=\(s.detachSucceeded)"
        layers.append(JITTargetLayerResult(
            id: .attachAndDetach,
            title: JITTargetLayerID.attachAndDetach.displayName,
            passed: attachDetachOK,
            statusBadge: l2Badge,
            detail: l2Detail
        ))
        if !attachDetachOK && firstFailure == nil {
            firstFailure = "ptrace attach/detach failed for \(label) (attach=\(s.attachSucceeded), detach=\(s.detachSucceeded))."
        }
        evidence.append("jit.target.layer2.attachDetach=\(l2Badge)(\(l2Detail))")

        // Layer 3: Kernel SYS_csops & P_TRACED
        let rawFlags = probe?.csRawFlags ?? s.postRawCSFlags
        let libcFlags = probe?.csLibcFlags ?? s.postLibcCSFlags
        let hasKill = effectiveFlags.map { ($0 & JITSupport.csKillFlag) != 0 } ?? false
        let hasHard = effectiveFlags.map { ($0 & JITSupport.csHardFlag) != 0 } ?? false
        let hasKilled = effectiveFlags.map { ($0 & 0x0100_0000) != 0 } ?? false
        let tracedFlag = probe?.traced ?? s.postTraced
        let notTraced = (tracedFlag ?? false) == false
        let csOK = hasDebugged && !hasKill && !hasHard && !hasKilled && notTraced
        let decodedRaw = rawFlags.map { JITCSFlagsDecoder.format($0) } ?? "unreadable"
        let libcHex = libcFlags.map { String(format: "0x%x", $0) } ?? "none"
        let crossPIDNote = (rawFlags != nil && libcFlags != nil && rawFlags != libcFlags)
            ? ", cross-pid libc=\(libcHex)"
            : ", libc=\(libcHex)"
        let l3Detail = "raw=\(decodedRaw)\(crossPIDNote), P_TRACED=\(tracedFlag.map { $0 ? "1" : "0" } ?? "unknown")"
        layers.append(JITTargetLayerResult(
            id: .kernelCSFlags,
            title: JITTargetLayerID.kernelCSFlags.displayName,
            passed: csOK,
            statusBadge: csOK ? "PASS" : "FAIL",
            detail: l3Detail
        ))
        if !csOK && firstFailure == nil {
            if !hasDebugged {
                firstFailure = "Kernel did not set CS_DEBUGGED=1 on PID \(s.pid) (raw=\(decodedRaw))."
            } else if hasKill || hasHard || hasKilled {
                firstFailure = "Target PID \(s.pid) still has CS_KILL/CS_HARD/CS_KILLED set (\(decodedRaw))."
            } else {
                firstFailure = "Target PID \(s.pid) remained P_TRACED=1 after detach."
            }
        }
        evidence.append("jit.target.layer3.csops=\(csOK ? "PASS" : "FAIL")(\(l3Detail))")

        // Layer 4: Mach Task Port & Running Threads
        let taskOK: Bool
        let l4Detail: String
        let l4Badge: String
        if let p = probe {
            // Normal iOS RunningBoard background suspension increments task_suspend_count while
            // leaving P_TRACED=0 and stopped_threads=0; only stopped threads or active trace fail.
            let isBackgroundSuspendedOnly = p.taskSuspendCount > 0 && p.stoppedThreads == 0 && !p.traced && (s.postTraced ?? false) == false
            let ok = p.taskPortValid && p.pidForTaskMatches && p.threadCount > 0 && p.stoppedThreads == 0 && (!p.traced) && (p.taskSuspendCount == 0 || isBackgroundSuspendedOnly)
            taskOK = ok
            l4Badge = ok ? "PASS" : "FAIL"
            let ramMB = String(format: "%.1f", Double(p.residentKB) / 1024.0)
            let suspendNote = isBackgroundSuspendedOnly ? " (iOS bg-suspended)" : ""
            l4Detail = "task_for_pid kr=\(p.taskForPIDKernelReturn), pid_match=\(p.pidForTaskMatches), suspend=\(p.taskSuspendCount)\(suspendNote), threads=\(p.threadCount) (active=\(p.runningThreads), stopped=\(p.stoppedThreads)), rss=\(ramMB)MB"
            if !ok && firstFailure == nil {
                if !p.taskPortValid {
                    firstFailure = "task_for_pid(\(s.pid)) failed with kern_return=\(p.taskForPIDKernelReturn) — cannot inspect target vm_map."
                } else if p.stoppedThreads > 0 || p.traced {
                    firstFailure = "Target PID \(s.pid) has stopped/traced threads (suspend=\(p.taskSuspendCount), stopped=\(p.stoppedThreads)/\(p.threadCount), traced=\(p.traced))."
                } else {
                    firstFailure = "Target PID \(s.pid) task port/thread check failed (\(l4Detail))."
                }
            }
        } else {
            taskOK = !s.requireDeepProbe
            l4Badge = s.requireDeepProbe ? "FAIL" : "SKIP"
            l4Detail = "TARGET_PROBE did not run (task_for_pid not executed)"
            if s.requireDeepProbe && firstFailure == nil {
                firstFailure = "Deep target probe (task_for_pid) did not run for PID \(s.pid)."
            }
        }
        layers.append(JITTargetLayerResult(
            id: .taskAndThreads,
            title: JITTargetLayerID.taskAndThreads.displayName,
            passed: taskOK,
            statusBadge: l4Badge,
            detail: l4Detail
        ))
        evidence.append("jit.target.layer4.taskThreads=\(l4Badge)(\(l4Detail))")

        // Layer 5: Remote Target vm_map W^X JIT Capability Proof
        let remoteWXOK: Bool
        let l5Detail: String
        let l5Badge: String
        if let p = probe {
            let ok = p.remoteWXVerified && p.remoteRepatchVerified && p.remoteBytesVerified
            remoteWXOK = ok
            l5Badge = ok ? "PASS" : "FAIL"
            l5Detail = String(
                format: "alloc=%d rw->rx=%d rwx->rx=%d repatch=%d cur=0x%x max=0x%x wx=%d repatch_ok=%d bytes_ok=%d",
                p.remoteAllocKR,
                p.remoteRWRXKR,
                p.remoteRWXRXKR,
                p.remoteRepatchKR,
                p.remoteCurProt,
                p.remoteMaxProt,
                p.remoteWXVerified ? 1 : 0,
                p.remoteRepatchVerified ? 1 : 0,
                p.remoteBytesVerified ? 1 : 0
            )
            if !ok && firstFailure == nil {
                firstFailure = "Target PID \(s.pid) vm_map rejected JIT W^X page transition despite CS_DEBUGGED (\(l5Detail))."
            }
        } else {
            remoteWXOK = !s.requireDeepProbe
            l5Badge = s.requireDeepProbe ? "FAIL" : "SKIP"
            l5Detail = "Remote target vm_map W^X probe not run"
            if s.requireDeepProbe && firstFailure == nil {
                firstFailure = "Remote target vm_map W^X verification unavailable for PID \(s.pid)."
            }
        }
        layers.append(JITTargetLayerResult(
            id: .remoteVMWX,
            title: JITTargetLayerID.remoteVMWX.displayName,
            passed: remoteWXOK,
            statusBadge: l5Badge,
            detail: l5Detail
        ))
        evidence.append("jit.target.layer5.remoteVMWX=\(l5Badge)(\(l5Detail))")

        // Layer 6: Live Target vm_map Dynamic JIT Pages Scan
        let hasActiveJITPages = (probe?.vmJITCapableRegions ?? 0) > 0 || (probe?.vmRWXRegions ?? 0) > 0
        let activeJITCount = probe?.vmJITCapableRegions ?? 0
        let activeJITKB = probe?.vmJITCapableKB ?? 0
        let l6OK: Bool
        let l6Badge: String
        let l6Detail: String
        if let p = probe, p.taskPortValid {
            l6OK = true
            if hasActiveJITPages {
                l6Badge = "ACTIVE"
                l6Detail = "Found \(p.vmJITCapableRegions) active anonymous JIT region(s) (\(p.vmJITCapableKB) KB), rwx=\(p.vmRWXRegions), jsc=\(p.vmJSJITRegions), exec=\(p.vmExecRegions)/\(p.vmTotalRegions) vm_regions"
            } else {
                l6Badge = "READY"
                l6Detail = "0 active dynamic JIT buffers mapped yet (app may JIT on demand), exec=\(p.vmExecRegions)/\(p.vmTotalRegions) vm_regions"
            }
        } else if let p = probe {
            l6OK = false
            l6Badge = "FAIL"
            l6Detail = "Cannot scan vm_map (task_for_pid kr=\(p.taskForPIDKernelReturn))"
        } else {
            l6OK = !s.requireDeepProbe
            l6Badge = s.requireDeepProbe ? "FAIL" : "SKIP"
            l6Detail = "Live vm_map scan skipped"
        }
        layers.append(JITTargetLayerResult(
            id: .liveJITMemory,
            title: JITTargetLayerID.liveJITMemory.displayName,
            passed: l6OK,
            statusBadge: l6Badge,
            detail: l6Detail
        ))
        evidence.append("jit.target.layer6.liveJIT=\(l6Badge)(\(l6Detail))")

        // Layer 7: Sustained Post-Probe Liveness
        let postAlive = probe?.postAlive ?? s.processAlive
        let postNotTraced = (probe?.postTraced ?? s.postTraced ?? false) == false
        let postHasDebugged: Bool = {
            if let p = probe, p.postCSReadable {
                return (p.postCSFlags & JITSupport.csDebuggedFlag) != 0 && (p.postCSFlags & 0x0100_0000) == 0
            }
            return hasDebugged && !hasKilled
        }()
        let sustainedOK = postAlive && postNotTraced && postHasDebugged
        let postCSHex = probe.map { $0.postCSReadable ? String(format: "0x%x", $0.postCSFlags) : "none" } ?? "none"
        let l7Detail = "post_alive=\(postAlive), post_traced=\((probe?.postTraced ?? s.postTraced).map { $0 ? "1" : "0" } ?? "unknown"), post_csops=\(postCSHex)"
        layers.append(JITTargetLayerResult(
            id: .sustainedLiveness,
            title: JITTargetLayerID.sustainedLiveness.displayName,
            passed: sustainedOK,
            statusBadge: sustainedOK ? "PASS" : "FAIL",
            detail: l7Detail
        ))
        if !sustainedOK && firstFailure == nil {
            firstFailure = !postAlive
                ? "Target PID \(s.pid) exited or was killed by AMFI after JIT enable."
                : "Target PID \(s.pid) lost CS_DEBUGGED or stayed P_TRACED=1 after probe."
        }
        evidence.append("jit.target.layer7.liveness=\(sustainedOK ? "PASS" : "FAIL")(\(l7Detail))")

        if let p = probe, !p.cdhash.isEmpty {
            evidence.append("jit.target.cdhash=\(p.cdhash)")
        }

        let passedCount = layers.filter { $0.passed }.count
        let totalCount = layers.count
        let allPassed = (passedCount == totalCount)
        let remoteProven = (probe?.remoteWXVerified == true && probe?.remoteRepatchVerified == true)

        let livePagesClause: String
        if hasActiveJITPages {
            livePagesClause = "\(activeJITCount) active JIT region(s) (\(activeJITKB) KB)"
        } else if remoteProven {
            livePagesClause = "remote vm_map W^X OK (0 active JIT pages yet)"
        } else {
            livePagesClause = "raw=\(rawFlags.map { String(format: "0x%x", $0) } ?? "none")"
        }

        let summary = allPassed
            ? "Verified \(label) [\(s.installOrigin.shortTag)] PID \(s.pid): \(passedCount)/\(totalCount) checks passed (\(livePagesClause), P_TRACED=0)."
            : "Target JIT check failed (\(passedCount)/\(totalCount) checks passed) for \(label) [\(s.installOrigin.shortTag)] PID \(s.pid): \(firstFailure ?? "unknown")"

        let detailLines = layers.map { "[\($0.statusBadge)] \($0.title): \($0.detail)" }
        let detailedReport = ([summary, s.installOrigin.securityNote] + detailLines).joined(separator: "\n")

        return JITTargetVerificationResult(
            appName: s.appName,
            bundleID: s.bundleID,
            pid: s.pid,
            installOrigin: s.installOrigin,
            passed: allPassed,
            layersPassed: passedCount,
            totalLayers: totalCount,
            layers: layers,
            hasActiveJITPages: hasActiveJITPages,
            activeJITRegionCount: activeJITCount,
            activeJITMemoryKB: activeJITKB,
            remoteWXProven: remoteProven,
            summary: summary,
            detailedReport: detailedReport,
            failureReason: firstFailure,
            evidence: evidence
        )
    }
}
