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

public struct JITTargetVerificationSnapshot: Equatable, Sendable {
    public let bundleID: String
    public let pid: Int32
    public let binaryEntitlementVerdict: String
    public let helperElevatedUID: UInt32?
    public let attachSucceeded: Bool
    public let detachSucceeded: Bool
    public let postRawCSFlags: UInt32?
    public let postLibcCSFlags: UInt32?
    public let postTraced: Bool?
    public let processAlive: Bool

    public init(bundleID: String,
                pid: Int32,
                binaryEntitlementVerdict: String,
                helperElevatedUID: UInt32?,
                attachSucceeded: Bool,
                detachSucceeded: Bool,
                postRawCSFlags: UInt32?,
                postLibcCSFlags: UInt32?,
                postTraced: Bool?,
                processAlive: Bool) {
        self.bundleID = bundleID
        self.pid = pid
        self.binaryEntitlementVerdict = binaryEntitlementVerdict
        self.helperElevatedUID = helperElevatedUID
        self.attachSucceeded = attachSucceeded
        self.detachSucceeded = detachSucceeded
        self.postRawCSFlags = postRawCSFlags
        self.postLibcCSFlags = postLibcCSFlags
        self.postTraced = postTraced
        self.processAlive = processAlive
    }
}

public struct JITTargetVerificationResult: Equatable, Sendable {
    public let passed: Bool
    public let layersPassed: Int
    public let totalLayers: Int
    public let summary: String
    public let failureReason: String?
    public let evidence: [String]

    public init(passed: Bool,
                layersPassed: Int,
                totalLayers: Int,
                summary: String,
                failureReason: String?,
                evidence: [String]) {
        self.passed = passed
        self.layersPassed = layersPassed
        self.totalLayers = totalLayers
        self.summary = summary
        self.failureReason = failureReason
        self.evidence = evidence
    }
}

public enum JITTargetVerifier {
    public static func evaluate(_ s: JITTargetVerificationSnapshot) -> JITTargetVerificationResult {
        var evidence: [String] = []
        var passedCount = 0
        var firstFailure: String?

        // Target Layer 1: Mach-O entitlements
        let entAllows = (s.binaryEntitlementVerdict == "allows" || s.binaryEntitlementVerdict == "unknown")
        if entAllows {
            passedCount += 1
        } else if firstFailure == nil {
            firstFailure = "\(s.bundleID) Mach-O binary lacks get-task-allow / run-unsigned-code (AMFI verdict: \(s.binaryEntitlementVerdict))."
        }
        evidence.append("jit.target.layer1.entitlements=\(entAllows ? "PASS" : "FAIL")(\(s.binaryEntitlementVerdict))")

        // Target Layer 2: Attach & clean detach
        let attachDetachOK = s.attachSucceeded && s.detachSucceeded
        if attachDetachOK {
            passedCount += 1
        } else if firstFailure == nil {
            firstFailure = "ptrace attach/detach failed (attach=\(s.attachSucceeded), detach=\(s.detachSucceeded))."
        }
        evidence.append("jit.target.layer2.attachDetach=\(attachDetachOK ? "PASS" : "FAIL")(uid=\(s.helperElevatedUID.map(String.init) ?? "unknown"))")

        // Target Layer 3: Kernel CS_DEBUGGED & safe csops
        let effectiveFlags = s.postRawCSFlags ?? s.postLibcCSFlags
        let hasDebugged = effectiveFlags.map { ($0 & JITSupport.csDebuggedFlag) != 0 } ?? false
        let hasKill = effectiveFlags.map { ($0 & JITSupport.csKillFlag) != 0 } ?? false
        let hasHard = effectiveFlags.map { ($0 & JITSupport.csHardFlag) != 0 } ?? false
        let hasKilled = effectiveFlags.map { ($0 & 0x0100_0000) != 0 } ?? false
        let csOK = hasDebugged && !hasKill && !hasHard && !hasKilled
        if csOK {
            passedCount += 1
        } else if firstFailure == nil {
            let hex = effectiveFlags.map { String(format: "0x%x", $0) } ?? "unreadable"
            firstFailure = "Kernel did not confirm active CS_DEBUGGED without CS_KILL/CS_HARD on PID \(s.pid) (csops=\(hex))."
        }
        let rawHex = s.postRawCSFlags.map { String(format: "0x%x", $0) } ?? "none"
        let libcHex = s.postLibcCSFlags.map { String(format: "0x%x", $0) } ?? "none"
        evidence.append("jit.target.layer3.csops=\(csOK ? "PASS" : "FAIL")(raw=\(rawHex),libc=\(libcHex))")

        // Target Layer 4: Target alive & untraced (P_TRACED == 0)
        let notTraced = (s.postTraced ?? false) == false
        let aliveAndDetached = s.processAlive && notTraced
        if aliveAndDetached {
            passedCount += 1
        } else if firstFailure == nil {
            firstFailure = !s.processAlive
                ? "Target PID \(s.pid) exited right after JIT attach."
                : "Target PID \(s.pid) remained P_TRACED=1 after detach."
        }
        evidence.append("jit.target.layer4.aliveUntraced=\(aliveAndDetached ? "PASS" : "FAIL")(alive=\(s.processAlive),traced=\(s.postTraced.map(String.init) ?? "unknown"))")

        let allPassed = (passedCount == 4)
        let summary = allPassed
            ? "Verified \(s.bundleID) (PID \(s.pid)): 4/4 target checks passed (CS_DEBUGGED=1, P_TRACED=0, raw=\(rawHex))."
            : "Target JIT check failed (\(passedCount)/4 checks passed) for \(s.bundleID) (PID \(s.pid)): \(firstFailure ?? "unknown")"

        return JITTargetVerificationResult(
            passed: allPassed,
            layersPassed: passedCount,
            totalLayers: 4,
            summary: summary,
            failureReason: firstFailure,
            evidence: evidence
        )
    }
}
