//
//  JITSupport.swift
//  AltStoreForkKit
//
//  Platform-independent JIT decision logic, status wording, and process matching.
//
//  Primary mechanism (self-contained, TrollStore-style, pairing-free, no external helper app):
//    1. In-app Root JIT (`--altstore-jit-helper`): spawns `Bundle.main.executablePath` with
//       `posix_spawnattr_set_persona_np(99)` + `uid 0 / gid 0`, runs `ptrace(PT_ATTACHEXC)` ->
//       wait for SSTOP -> `PT_DETACH`, leaving kernel `CS_DEBUGGED` active on the target.
//    2. In-app Direct `ptrace` (when privileged / non-sandboxed without persona).
//    3. In-app `PT_TRACE_ME` (`--altstore-self-traceme`) for Self-JIT without needing persona.
//
//  Legacy fallback (only when AltStore is sideloaded without TrollStore entitlements, or
//  when iOS 26 TXM Breakpoint Mode is explicitly requested):
//    * iOS 14 – 16.x    : `lockdownd` over TCP -> Legacy DDI -> `com.apple.debugserver`
//    * iOS 17.0 – 17.3.x: `CoreDeviceProxy` -> RSD -> Personalized DDI -> `DebugProxy`
//    * iOS 17.4 – 26.3  : `RPPairing` tunnel -> RSD -> Personalized DDI -> `DebugProxy`
//    * iOS >= 26.4      : `RPPairing` tunnel -> RSD -> Cryptex1 DDI -> `DebugProxy` (+ TXM loop)
//
//  Everything in this file and `JITVerification.swift` depends only on `Foundation` so
//  `swift test` validates the decision logic on Linux as well as iOS.
//

import Foundation

public enum JITTransportStrategy: String, Codable, CaseIterable, Sendable {
    case lockdownTCP
    case coreDeviceProxy
    case remotePairing

    public var localizedTitle: String {
        switch self {
        case .lockdownTCP: return "Lockdown TCP (iOS 14–16)"
        case .coreDeviceProxy: return "CoreDeviceProxy RSD (iOS 17.0–17.3)"
        case .remotePairing: return "RemotePairing Tunnel (iOS 17.4+)"
        }
    }

    public static func forOSVersion(major: Int, minor: Int) -> JITTransportStrategy {
        if major < 17 {
            return .lockdownTCP
        }
        if major == 17 && minor < 4 {
            return .coreDeviceProxy
        }
        return .remotePairing
    }
}

public enum JITDDIStrategy: Equatable, Codable, Sendable {
    case legacy(major: Int, minor: Int)
    case personalized
    case cryptex

    public var identifier: String {
        switch self {
        case .legacy(let major, let minor):
            return "legacy-\(major).\(minor)"
        case .personalized:
            return "personalized"
        case .cryptex:
            return "cryptex"
        }
    }

    public var localizedTitle: String {
        switch self {
        case .legacy(let major, let minor):
            return "DeveloperDiskImage \(major).\(minor)"
        case .personalized:
            return "Personalized DDI"
        case .cryptex:
            return "Cryptex1 DDI"
        }
    }

    public static func forOSVersion(major: Int, minor: Int) -> JITDDIStrategy {
        if major < 17 {
            return .legacy(major: major, minor: minor)
        }
        if major > 26 || (major == 26 && minor >= 4) {
            return .cryptex
        }
        return .personalized
    }
}

public enum JITBackend: String, Codable, CaseIterable, Sendable {
    /// Self-contained Mechanism 1a: AltStore's own root helper child (persona 99, uid 0), pairing-free.
    case inAppRootJIT
    /// Self-contained Mechanism 1b: Direct in-app `ptrace(PT_ATTACHEXC)` helper, pairing-free.
    case inAppDirectPtrace
    /// Self-contained Mechanism 1c: Spawned self-child `ptrace(PT_TRACE_ME)` for AltStore Self-JIT.
    case inAppSelfTraceMe
    /// Legacy Fallback 2a: Embedded AltServer connects to iOS 17.4+ `remoted` via `RPPairing`.
    case remotePairingTunnel
    /// Legacy Fallback 2b: Embedded AltServer connects to iOS 17.0–17.3.x `CoreDeviceProxy`.
    case coreDeviceProxy
    /// Legacy Fallback 2c: Embedded AltServer connects to iOS 14–16 `lockdownd`.
    case lockdownDebugServer
    /// Legacy Self-JIT via a spawned helper child connecting through `debugserver`.
    case selfDetachedHelper
    /// Missing self-contained JIT entitlements and missing legacy pairing/endpoint.
    case unavailable

    public var localizedTitle: String {
        switch self {
        case .inAppRootJIT: return "In-app Root JIT (self-contained, pairing-free)"
        case .inAppDirectPtrace: return "In-app Direct ptrace (self-contained, pairing-free)"
        case .inAppSelfTraceMe: return "In-app PT_TRACE_ME Self-JIT (self-contained)"
        case .remotePairingTunnel: return "RemotePairing debugserver"
        case .coreDeviceProxy: return "CoreDeviceProxy debugserver"
        case .lockdownDebugServer: return "Lockdown debugserver"
        case .selfDetachedHelper: return "Detached helper + debugserver"
        case .unavailable: return "not configured yet"
        }
    }
}

public struct JITCapability: Equatable, Sendable {
    public var osMajorVersion: Int
    public var osMinorVersion: Int
    public var hasLockdownPairing: Bool
    public var hasRPPairing: Bool
    public var hasReachableEndpoint: Bool
    public var hasLocalDDI: Bool
    public var hasGetTaskAllow: Bool
    public var isSandboxed: Bool
    /// `SYS_csops(CS_OPS_STATUS) & CS_DEBUGGED` — true once kernel marks process debugged.
    public var isDebugged: Bool
    public var isTrollStoreInstalled: Bool
    /// Self-contained in-app root JIT capability (`persona-mgmt` + `no-sandbox` + `platform-application`).
    public var hasInAppRootJIT: Bool
    /// Process holds `task_for_pid-allow` / `no-sandbox` enabling direct/self `ptrace` fallback.
    public var hasTaskForPIDAllow: Bool

    public init(osMajorVersion: Int = 16,
                osMinorVersion: Int = 0,
                hasLockdownPairing: Bool = false,
                hasRPPairing: Bool = false,
                hasReachableEndpoint: Bool = false,
                hasLocalDDI: Bool = false,
                hasGetTaskAllow: Bool = false,
                isSandboxed: Bool = true,
                isDebugged: Bool = false,
                isTrollStoreInstalled: Bool = false,
                hasInAppRootJIT: Bool = false,
                hasTaskForPIDAllow: Bool = false) {
        self.osMajorVersion = osMajorVersion
        self.osMinorVersion = osMinorVersion
        self.hasLockdownPairing = hasLockdownPairing
        self.hasRPPairing = hasRPPairing
        self.hasReachableEndpoint = hasReachableEndpoint
        self.hasLocalDDI = hasLocalDDI
        self.hasGetTaskAllow = hasGetTaskAllow
        self.isSandboxed = isSandboxed
        self.isDebugged = isDebugged
        self.isTrollStoreInstalled = isTrollStoreInstalled
        self.hasInAppRootJIT = hasInAppRootJIT
        self.hasTaskForPIDAllow = hasTaskForPIDAllow
    }

    public var transportStrategy: JITTransportStrategy {
        JITTransportStrategy.forOSVersion(major: self.osMajorVersion, minor: self.osMinorVersion)
    }

    public var ddiStrategy: JITDDIStrategy {
        JITDDIStrategy.forOSVersion(major: self.osMajorVersion, minor: self.osMinorVersion)
    }

    public var hasRequiredPairing: Bool {
        switch self.transportStrategy {
        case .remotePairing:
            return self.hasRPPairing
        case .lockdownTCP, .coreDeviceProxy:
            return self.hasLockdownPairing
        }
    }

    public var hasDebugserverReady: Bool {
        self.hasRequiredPairing && self.hasReachableEndpoint
    }

    /// True when AltStore can enable JIT entirely on its own without external apps or pairing files.
    public var hasRootJITReady: Bool {
        self.hasInAppRootJIT
    }

    public var hasSelfTraceMeReady: Bool {
        !self.isSandboxed && self.hasGetTaskAllow
    }

    public var hasSelfContainedJIT: Bool {
        self.hasInAppRootJIT || self.hasSelfTraceMeReady
    }

    public var availableBackends: [JITBackend] {
        var backends: [JITBackend] = []
        if self.hasInAppRootJIT {
            backends.append(.inAppRootJIT)
        }
        if !self.isSandboxed && (self.hasInAppRootJIT || self.hasTaskForPIDAllow) {
            backends.append(.inAppDirectPtrace)
        }
        if self.hasSelfTraceMeReady && (!self.hasDebugserverReady || self.hasInAppRootJIT) {
            backends.append(.inAppSelfTraceMe)
        }

        if self.hasRequiredPairing && self.hasReachableEndpoint {
            switch self.transportStrategy {
            case .remotePairing:
                backends.append(.remotePairingTunnel)
            case .coreDeviceProxy:
                backends.append(.coreDeviceProxy)
            case .lockdownTCP:
                backends.append(.lockdownDebugServer)
            }

            if !self.isSandboxed {
                backends.append(.selfDetachedHelper)
            }
        }

        return backends.isEmpty ? [.unavailable] : backends
    }

    public var preferredBackend: JITBackend {
        self.availableBackends.first ?? .unavailable
    }

    public var isJITAvailable: Bool {
        self.preferredBackend != .unavailable
    }
}

public enum JITSupport {

    // MARK: csops flags

    /// `#define CS_VALID 0x00000001` (kern/cs_blobs.h).
    public static let csValidFlag: UInt32 = 0x0000_0001
    /// `#define CS_HARD 0x00000100`
    public static let csHardFlag: UInt32 = 0x0000_0100
    /// `#define CS_KILL 0x00000200`
    public static let csKillFlag: UInt32 = 0x0000_0200
    /// `#define CS_KILLED 0x01000000`
    public static let csKilledFlag: UInt32 = 0x0100_0000
    /// `#define CS_DEBUGGED 0x10000000` (kern/cs_blobs.h). Set by kernel once debugger/root ptrace attaches.
    public static let csDebuggedFlag: UInt32 = 0x1000_0000
    /// `CS_OPS_STATUS` (sys/codesign.h).
    public static let csOpsStatus: UInt32 = 0

    public static func isDebugged(csFlags: UInt32) -> Bool {
        (csFlags & self.csDebuggedFlag) == self.csDebuggedFlag
    }

    /// Matches bundle identifiers accounting for Apple Team-ID suffixes appended during re-signing
    /// (e.g., `com.foo.App` <-> `com.foo.App.5D6S67DU8Z`), without false substring matches.
    public static func bundleIdentifiersMatch(_ lhs: String, _ rhs: String) -> Bool {
        let a = lhs.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        let b = rhs.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        guard !a.isEmpty, !b.isEmpty else { return false }
        if a == b {
            return true
        }
        let shorter = a.count < b.count ? a : b
        let longer = a.count < b.count ? b : a
        guard longer.hasPrefix(shorter + ".") else { return false }
        let suffix = String(longer.dropFirst(shorter.count + 1))
        // Apple Team ID suffix is 10 alphanumeric characters (sometimes 10-char team ID without dots).
        return suffix.count == 10 && suffix.allSatisfy { $0.isASCII && ($0.isLetter || $0.isNumber) }
    }

    private static func readPlistString(_ key: String, at plistURL: URL, fileManager: FileManager) -> String? {
        guard fileManager.fileExists(atPath: plistURL.path),
              let data = try? Data(contentsOf: plistURL),
              let obj = try? PropertyListSerialization.propertyList(from: data, format: nil),
              let dict = obj as? [String: Any],
              let value = (dict[key] as? String)?.trimmingCharacters(in: .whitespacesAndNewlines),
              !value.isEmpty else {
            return nil
        }
        return value
    }

    /// Resolves the `CFBundleIdentifier` of an app or extension bundle containing `executableURL`
    /// by reading `Info.plist` directly (handles `<bundle>/<name>.app/<exe>`, nested
    /// `Contents/MacOS/<exe>`, and `.appex` plugins without `Bundle(url:)` caching).
    public static func bundleIdentifier(forExecutableURL executableURL: URL,
                                        fileManager: FileManager = .default) -> String? {
        var dir = executableURL.standardizedFileURL.deletingLastPathComponent()
        let fallbackPlist = dir.appendingPathComponent("Info.plist")

        for _ in 0..<5 {
            let ext = dir.pathExtension.lowercased()
            if ext == "app" || ext == "appex" {
                for plistURL in [
                    dir.appendingPathComponent("Info.plist"),
                    dir.appendingPathComponent("Contents").appendingPathComponent("Info.plist")
                ] {
                    if let bid = readPlistString("CFBundleIdentifier", at: plistURL, fileManager: fileManager) {
                        return bid
                    }
                }
            }

            let parent = dir.deletingLastPathComponent()
            if parent.path == dir.path {
                break
            }
            dir = parent
        }

        return readPlistString("CFBundleIdentifier", at: fallbackPlist, fileManager: fileManager)
    }

    /// Reads `CFBundleExecutable` from `<bundleURL>/Info.plist` (or `Contents/Info.plist`),
    /// returning nil if unavailable.
    public static func executableName(inBundleAt bundleURL: URL,
                                      fileManager: FileManager = .default) -> String? {
        for plistURL in [
            bundleURL.appendingPathComponent("Info.plist"),
            bundleURL.appendingPathComponent("Contents").appendingPathComponent("Info.plist")
        ] {
            if let exe = readPlistString("CFBundleExecutable", at: plistURL, fileManager: fileManager) {
                return exe
            }
        }
        return nil
    }

    // MARK: Self-contained child helper markers

    /// CLI argument for AltStore's own TrollStore-style root JIT helper (`posix_spawn` persona 99 / uid 0).
    public static let inAppRootJITArgument = "--altstore-jit-helper"
    /// Flag passed to `--altstore-jit-helper` to perform non-invasive live target verification (`task_for_pid` + `vm_map` W^X + live JIT scan) without calling `PT_ATTACHEXC`.
    public static let inAppVerifyTargetArgument = "--verify-target"
    /// CLI argument for AltStore's pairing-free Self-JIT child calling `ptrace(PT_TRACE_ME)`.
    public static let inAppSelfTraceMeArgument = "--altstore-self-traceme"

    /// Environment variable marking the optional legacy child process when Self-JIT falls back to `debugserver`.
    public static let selfDebugProxyMarker = "ALTSTORE_SELF_JIT_DEBUGPROXY_CHILD"
    public static let selfTargetPIDEnv = "ALTSTORE_SELF_JIT_TARGET_PID"
    public static let selfPairingDirEnv = "ALTSTORE_SELF_JIT_PAIRING_DIR"
    public static let selfEndpointHostEnv = "ALTSTORE_SELF_JIT_ENDPOINT_HOST"
    public static let selfEndpointPortEnv = "ALTSTORE_SELF_JIT_ENDPOINT_PORT"

    /// Environment variable marking the isolated cold child process used by multi-layer JIT verification.
    public static let jitProbeMarker = "ALTSTORE_JIT_PROBE_CHILD"

    public struct SelfJITLaunchConfig: Equatable, Sendable {
        public var targetPID: Int32
        public var pairingDirectoryPath: String
        public var endpointHost: String?
        public var endpointPort: UInt16?

        public init(targetPID: Int32,
                    pairingDirectoryPath: String,
                    endpointHost: String? = nil,
                    endpointPort: UInt16? = nil) {
            self.targetPID = targetPID
            self.pairingDirectoryPath = pairingDirectoryPath
            self.endpointHost = endpointHost
            self.endpointPort = endpointPort
        }
    }

    /// Builds child environment variables for the detached self-JIT helper, ensuring probe markers
    /// are stripped so the child never enters the probe pipe loop.
    public static func makeSelfJITChildEnvironment(base: [String: String],
                                                   config: SelfJITLaunchConfig) -> [String: String] {
        var env = base
        env[self.selfDebugProxyMarker] = "1"
        env[self.selfTargetPIDEnv] = String(config.targetPID)
        env[self.selfPairingDirEnv] = config.pairingDirectoryPath
        env.removeValue(forKey: self.jitProbeMarker)

        if let host = config.endpointHost?.trimmingCharacters(in: .whitespacesAndNewlines), !host.isEmpty {
            env[self.selfEndpointHostEnv] = host
        } else {
            env.removeValue(forKey: self.selfEndpointHostEnv)
        }

        if let port = config.endpointPort, port > 0 {
            env[self.selfEndpointPortEnv] = String(port)
        } else {
            env.removeValue(forKey: self.selfEndpointPortEnv)
        }

        return env
    }

    /// Parses child helper launch configuration from `ProcessInfo.environment`, or returns `nil`
    /// when this process is the main app rather than the self-JIT child.
    public static func parseSelfJITChildEnvironment(_ env: [String: String],
                                                    fallbackPID: Int32) -> SelfJITLaunchConfig? {
        guard env[self.selfDebugProxyMarker] == "1" else { return nil }
        let parsedPID = env[self.selfTargetPIDEnv].flatMap(Int32.init)
        let targetPID = (parsedPID ?? 0) > 0 ? parsedPID! : fallbackPID
        let pairingDir = env[self.selfPairingDirEnv] ?? ""
        let host = env[self.selfEndpointHostEnv].flatMap { $0.isEmpty ? nil : $0 }
        let port = env[self.selfEndpointPortEnv].flatMap(UInt16.init).flatMap { $0 > 0 ? $0 : nil }
        return SelfJITLaunchConfig(targetPID: targetPID,
                                   pairingDirectoryPath: pairingDir,
                                   endpointHost: host,
                                   endpointPort: port)
    }

    // MARK: Process matching

    /// One row of `sysctl(KERN_PROC_ALL)` or `app_service_list_processes`.
    public struct ProcessCandidate: Equatable, Sendable {
        public var pid: Int32
        public var name: String

        public init(pid: Int32, name: String) {
            self.pid = pid
            self.name = name
        }
    }

    /// `struct kinfo_proc.extern_proc.p_comm` is a 16-byte C string (15 usable characters).
    public static let processNameLimit = 15

    public static func matchProcess(name: String?,
                                    pid: Int32?,
                                    candidates: [ProcessCandidate]) -> ProcessCandidate? {
        if let pid, pid > 0, let match = candidates.first(where: { $0.pid == pid }) {
            return match
        }

        guard let name, !name.isEmpty else { return nil }

        if let exact = candidates.first(where: { $0.name.caseInsensitiveCompare(name) == .orderedSame }) {
            return exact
        }

        guard name.count > self.processNameLimit else { return nil }
        let prefix = String(name.prefix(self.processNameLimit))
        return candidates.first(where: { $0.name.caseInsensitiveCompare(prefix) == .orderedSame })
    }

    // MARK: Status & requirements copy

    public static func statusLine(capability: JITCapability) -> String {
        if capability.isDebugged {
            return "JIT is enabled in this process (CS_DEBUGGED verified)."
        }
        switch capability.preferredBackend {
        case .inAppRootJIT:
            return "Ready — Self-contained In-App Root JIT (pairing-free, no external app needed)."
        case .inAppDirectPtrace:
            return "Ready — Self-contained In-App Direct ptrace JIT (pairing-free)."
        case .inAppSelfTraceMe:
            return "Ready — Self-contained PT_TRACE_ME JIT (pairing-free)."
        case .remotePairingTunnel, .coreDeviceProxy, .lockdownDebugServer, .selfDetachedHelper, .unavailable:
            return self.debugserverStatusLine(capability: capability)
        }
    }

    public static func debugserverStatusLine(capability: JITCapability) -> String {
        if capability.hasDebugserverReady {
            switch capability.transportStrategy {
            case .remotePairing:
                return "Ready — RemotePairing debugserver"
            case .coreDeviceProxy:
                return "Ready — CoreDeviceProxy debugserver"
            case .lockdownTCP:
                return "Ready — Lockdown debugserver"
            }
        }
        if !capability.hasRequiredPairing {
            switch capability.transportStrategy {
            case .remotePairing:
                return "Pairing file needed for legacy debugserver fallback (RPPairing)."
            case .lockdownTCP, .coreDeviceProxy:
                return "Pairing file needed for legacy debugserver fallback (.mobiledevicepairing)."
            }
        }
        if !capability.hasReachableEndpoint {
            switch capability.transportStrategy {
            case .remotePairing:
                return "Tunnel endpoint not reachable yet — connect LocalDevVPN / StosVPN (10.7.0.1) or set a manual endpoint."
            case .lockdownTCP, .coreDeviceProxy:
                return "Lockdown endpoint not reachable — connect LocalDevVPN / StosVPN (10.7.0.1) or enable Wi-Fi Sync."
            }
        }
        return "Debugserver prerequisites incomplete."
    }

    public static func unavailableReason(capability: JITCapability) -> String? {
        guard !capability.isJITAvailable else { return nil }
        return self.debugserverUnavailableReason(capability: capability)
    }

    public static func debugserverUnavailableReason(capability: JITCapability) -> String? {
        guard !capability.hasDebugserverReady else { return nil }

        if !capability.hasRequiredPairing {
            switch capability.transportStrategy {
            case .remotePairing:
                return "Missing an RPPairing file for iOS \(capability.osMajorVersion).\(capability.osMinorVersion). "
                    + "Use Pair This Device or import a pairing file (SideStore / StikDebug / Jitterbug / pymobiledevice3)."
            case .lockdownTCP, .coreDeviceProxy:
                return "Missing a Lockdown pairing file (.mobiledevicepairing / .plist) for iOS \(capability.osMajorVersion).\(capability.osMinorVersion). "
                    + "Stock lockdownd rejects TCP/loopback pairing, so generate this file once via USB with Wi-Fi Sync enabled and import it here."
            }
        }

        if !capability.hasReachableEndpoint {
            switch capability.transportStrategy {
            case .remotePairing:
                return "No reachable device debugging endpoint was found. Connect LocalDevVPN / StosVPN (10.7.0.1) "
                    + "or verify Bonjour / manual endpoint reachability."
            case .lockdownTCP, .coreDeviceProxy:
                return "No reachable lockdownd endpoint answered QueryType on port 62078. Connect LocalDevVPN / StosVPN (10.7.0.1) "
                    + "or ensure Wi-Fi Sync (EnableWifiConnections) is turned on for this USB pairing record (stock iOS rejects 127.0.0.1)."
            }
        }

        return nil
    }

    public static func attachRequirements(forOSMajor major: Int = 16,
                                          minor: Int = 0,
                                          hasSelfContainedJIT: Bool = true) -> [String] {
        var lines: [String] = []
        if hasSelfContainedJIT {
            lines.append("Self-contained Root JIT runs completely inside AltStore with no external helper app and no pairing file or VPN needed.")
            lines.append("AltStore spawns its built-in root helper (persona 99, uid 0), attaches with ptrace(PT_ATTACHEXC), waits for stop, detaches cleanly, and verifies CS_DEBUGGED + ARM64 W^X execution.")
            lines.append("The target app must be running and signed with get-task-allow (TrollStore installs and developer-signed apps include it).")
            lines.append("JIT lasts until the app exits. On iOS 26+ TXM devices, enable TXM Breakpoint Mode only if an app specifically expects brk #0xf00d handling.")
            return lines
        }

        let strategy = JITTransportStrategy.forOSVersion(major: major, minor: minor)
        switch strategy {
        case .remotePairing:
            lines.append("iOS 17.4+ debugserver fallback requires an RPPairing file and a local loopback VPN (LocalDevVPN or StosVPN) so AltStore can reach remoted.")
        case .coreDeviceProxy:
            lines.append("iOS 17.0–17.3.x CoreDeviceProxy debugserver fallback uses a USB-generated Lockdown pairing file (.mobiledevicepairing) with Wi-Fi Sync enabled over LocalDevVPN / StosVPN (10.7.0.1) or Wi-Fi.")
        case .lockdownTCP:
            lines.append("iOS 14–16 debugserver fallback uses a USB-generated Lockdown pairing file (.mobiledevicepairing) with Wi-Fi Sync enabled over LocalDevVPN / StosVPN (10.7.0.1) or Wi-Fi.")
        }

        lines.append("Developer Mode must be enabled on iOS 16+: Settings → Privacy & Security → Developer Mode → On.")
        lines.append("A matching Developer Disk Image is downloaded and mounted automatically before debugserver attaches.")
        lines.append("The target app must be running and signed with get-task-allow (TrollStore installs and developer-signed apps include it).")
        lines.append("JIT lasts until the app exits. On iOS 26+ TXM devices, enable TXM Breakpoint Mode if an app expects brk #0xf00d handling.")
        return lines
    }

    public static let txmGuidance =
        "On iOS 26+ with TXM (Trusted Execution Monitor), apps using universal JIT26 syscalls (brk #0xf00d / brk #0x69) "
        + "need TXM Breakpoint Mode enabled so debugserver stays attached with heartbeat keepalive and prepares JIT memory pages."
}

/// Carries the real JIT attach outcome or failure out-of-band alongside `ALTServerError`.
public final class JITAttachReportStore: @unchecked Sendable {

    public static let shared = JITAttachReportStore()

    private let lock = NSLock()
    private var _lastFailure: String?
    private var _lastSuccessSummary: String?
    private var _lastSuccessEvidence: [String: String] = [:]
    private var _lastTargetVerification: JITTargetVerificationResult?
    private var _recentTargetVerifications: [JITTargetVerificationResult] = []

    public init() {}

    public var lastFailure: String? {
        self.lock.lock()
        defer { self.lock.unlock() }
        return self._lastFailure
    }

    public var lastSuccessSummary: String? {
        self.lock.lock()
        defer { self.lock.unlock() }
        return self._lastSuccessSummary
    }

    public var lastSuccessEvidence: [String: String] {
        self.lock.lock()
        defer { self.lock.unlock() }
        return self._lastSuccessEvidence
    }

    public var lastTargetVerification: JITTargetVerificationResult? {
        self.lock.lock()
        defer { self.lock.unlock() }
        return self._lastTargetVerification
    }

    public var recentTargetVerifications: [JITTargetVerificationResult] {
        self.lock.lock()
        defer { self.lock.unlock() }
        return self._recentTargetVerifications
    }

    public func record(failure: String?,
                       verification: JITTargetVerificationResult? = nil) {
        self.lock.lock()
        self._lastFailure = failure
        if failure != nil {
            self._lastSuccessSummary = nil
            self._lastSuccessEvidence = [:]
        }
        if let verification {
            self._lastTargetVerification = verification
            self._recentTargetVerifications.removeAll { $0.bundleID == verification.bundleID && $0.pid == verification.pid }
            self._recentTargetVerifications.insert(verification, at: 0)
            if self._recentTargetVerifications.count > 12 {
                self._recentTargetVerifications = Array(self._recentTargetVerifications.prefix(12))
            }
        }
        self.lock.unlock()
    }

    public func recordSuccess(summary: String,
                              evidence: [String: String],
                              verification: JITTargetVerificationResult? = nil) {
        self.lock.lock()
        self._lastFailure = nil
        self._lastSuccessSummary = summary
        self._lastSuccessEvidence = evidence
        if let verification {
            self._lastTargetVerification = verification
            self._recentTargetVerifications.removeAll { $0.bundleID == verification.bundleID && $0.pid == verification.pid }
            self._recentTargetVerifications.insert(verification, at: 0)
            if self._recentTargetVerifications.count > 12 {
                self._recentTargetVerifications = Array(self._recentTargetVerifications.prefix(12))
            }
        }
        self.lock.unlock()
    }
}
