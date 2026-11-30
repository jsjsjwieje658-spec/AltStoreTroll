//
//  JITSupport.swift
//  AltStoreForkKit
//
//  Platform-independent JIT decision logic, status wording, and process matching.
//
//  The embedded AltServer grants JIT using Apple's own `debugserver` / `DebugProxy`
//  (via `IDevice`), the exact same mechanism desktop AltServer and AltJIT use:
//
//    * iOS 14 – 16.x    : `lockdownd` over TCP → Legacy DDI → `com.apple.debugserver(.DVTSecureSocketProxy)`
//    * iOS 17.0 – 17.3.x: `CoreDeviceProxy` → RSD → Personalized DDI → `DebugProxy`
//    * iOS 17.4 – 26.3  : `RPPairing` tunnel → RSD → Personalized DDI → `DebugProxy`
//    * iOS >= 26.4      : `RPPairing` tunnel → RSD → Cryptex1 DDI → `DebugProxy` (+ optional TXM JIT26 loop)
//
//  Because Apple's platform `debugserver` holds `com.apple.private.cs.debugger`, the kernel
//  accepts `ptrace(PT_ATTACHEXC)` + detach (`D`) and sets `CS_DEBUGGED` on any target carrying
//  `get-task-allow` without any jailbreak or `trollstorehelper` JIT hack.
//
//  Everything in this file and `JITProtocolSupport.swift` depends only on `Foundation` so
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
    /// Mechanism 1a: pairing-free fast path via AltStore's own root helper child (persona 99, uid 0).
    case inAppRootJIT
    /// Mechanism 1b: pairing-free fast path via external TrollStore / TrollStoreLite root helper (`trollstorehelper enable-jit`).
    case trollStoreHelper
    /// Mechanism 2a: Embedded AltServer connects to iOS 17.4+ `remoted` via `RPPairing` + Local VPN/loopback.
    case remotePairingTunnel
    /// Mechanism 2b: Embedded AltServer connects to iOS 17.0–17.3.x `CoreDeviceProxy` via Lockdown TCP -> RSD.
    case coreDeviceProxy
    /// Mechanism 2c: Embedded AltServer connects to iOS 14–16 `lockdownd` over TCP -> `com.apple.debugserver`.
    case lockdownDebugServer
    /// Self-JIT via a spawned helper child connecting through the embedded AltServer debugserver path
    /// so `AltStore` itself never deadlocks waiting on its own frozen threads.
    case selfDetachedHelper
    /// Missing root JIT / TrollStore helper, pairing file, or reachable endpoint on this device.
    case unavailable

    public var localizedTitle: String {
        switch self {
        case .inAppRootJIT: return "In-app Root JIT (pairing-free)"
        case .trollStoreHelper: return "TrollStore Helper (pairing-free)"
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
    /// `csops(CS_OPS_STATUS) & CS_DEBUGGED` — true once debugserver or root ptrace attached & detached.
    public var isDebugged: Bool
    public var isTrollStoreInstalled: Bool
    public var hasInAppRootJIT: Bool
    public var hasTrollStoreHelper: Bool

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
                hasTrollStoreHelper: Bool = false) {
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
        self.hasTrollStoreHelper = hasTrollStoreHelper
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

    public var hasRootJITReady: Bool {
        self.hasInAppRootJIT || self.hasTrollStoreHelper
    }

    public var availableBackends: [JITBackend] {
        var backends: [JITBackend] = []
        if self.hasInAppRootJIT {
            backends.append(.inAppRootJIT)
        }
        if self.hasTrollStoreHelper {
            backends.append(.trollStoreHelper)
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

    /// `#define CS_DEBUGGED 0x10000000` (kern/cs_blobs.h). Set by the kernel once `debugserver`
    /// attaches and kept after detach (`D`).
    public static let csDebuggedFlag: UInt32 = 0x1000_0000
    /// `#define CS_HARD 0x00000100`
    public static let csHardFlag: UInt32 = 0x0000_0100
    /// `CS_OPS_STATUS` (sys/codesign.h).
    public static let csOpsStatus: UInt32 = 0

    public static func isDebugged(csFlags: UInt32) -> Bool {
        (csFlags & self.csDebuggedFlag) == self.csDebuggedFlag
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
                    if fileManager.fileExists(atPath: plistURL.path),
                       let dict = NSDictionary(contentsOf: plistURL),
                       let bid = (dict["CFBundleIdentifier"] as? String)?.trimmingCharacters(in: .whitespacesAndNewlines),
                       !bid.isEmpty {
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

        if fileManager.fileExists(atPath: fallbackPlist.path),
           let dict = NSDictionary(contentsOf: fallbackPlist),
           let bid = (dict["CFBundleIdentifier"] as? String)?.trimmingCharacters(in: .whitespacesAndNewlines),
           !bid.isEmpty {
            return bid
        }
        return nil
    }

    // MARK: Self-JIT detached helper markers

    /// CLI argument for AltStore's own TrollStore-style root JIT helper (`posix_spawn` persona 99 / uid 0).
    public static let inAppRootJITArgument = "--altstore-jit-helper"
    /// Exact Dopamine-roothide UI toggle name controlling `gFullyDebugged` / `markAppsAsDebugged`.
    public static let dopamineAllowJITSettingName = "Allow JIT in Apps"

    /// Environment variable marking the short-lived child process spawned when AltStore enables
    /// JIT on its own PID via `debugserver`, preventing single-process self-attach deadlock.
    public static let selfDebugProxyMarker = "ALTSTORE_SELF_JIT_DEBUGPROXY_CHILD"
    public static let selfTargetPIDEnv = "ALTSTORE_SELF_JIT_TARGET_PID"
    public static let selfPairingDirEnv = "ALTSTORE_SELF_JIT_PAIRING_DIR"
    public static let selfEndpointHostEnv = "ALTSTORE_SELF_JIT_ENDPOINT_HOST"
    public static let selfEndpointPortEnv = "ALTSTORE_SELF_JIT_ENDPOINT_PORT"

    /// Environment variable marking the target child process used by "Test JIT mechanism".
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
    /// are stripped so the child never drops into the infinite probe sleep loop.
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
            return "JIT is enabled in this process (CS_DEBUGGED)."
        }
        if capability.hasRootJITReady {
            let extra = capability.hasDebugserverReady ? "" : " (pairing-free)"
            return "Ready — \(capability.preferredBackend.localizedTitle)\(extra)."
        }
        if capability.isJITAvailable {
            return "Ready — the embedded AltServer can grant JIT via \(capability.preferredBackend.localizedTitle)."
        }
        return self.debugserverStatusLine(capability: capability)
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
                return "Pairing file needed — pair this device (RPPairing) or import a file below."
            case .lockdownTCP, .coreDeviceProxy:
                return "Pairing file needed — import a USB-generated .mobiledevicepairing file below."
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

    public static func attachRequirements(forOSMajor major: Int = 16, minor: Int = 0) -> [String] {
        let strategy = JITTransportStrategy.forOSVersion(major: major, minor: minor)
        var lines: [String] = []

        switch strategy {
        case .remotePairing:
            lines.append("iOS 17.4+ requires an RPPairing file and a local loopback VPN (LocalDevVPN or StosVPN) so AltStore can reach remoted.")
        case .coreDeviceProxy:
            lines.append("iOS 17.0–17.3.x debugserver uses a USB-generated Lockdown pairing file (.mobiledevicepairing) with Wi-Fi Sync enabled, reaching CoreDeviceProxy over LocalDevVPN / StosVPN (10.7.0.1) or Wi-Fi (stock iOS rejects 127.0.0.1 and blocks TCP pairing). In-app Root JIT / TrollStore helper needs no pairing.")
        case .lockdownTCP:
            lines.append("iOS 14–16 debugserver uses a USB-generated Lockdown pairing file (.mobiledevicepairing) with Wi-Fi Sync enabled, reaching lockdownd over LocalDevVPN / StosVPN (10.7.0.1) or Wi-Fi (stock iOS rejects 127.0.0.1 and blocks TCP pairing). In-app Root JIT / TrollStore helper needs no pairing.")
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

/// Carries the real debugserver/pairing/DDI attach outcome or failure out-of-band alongside `ALTServerError`.
public final class JITAttachReportStore: @unchecked Sendable {

    public static let shared = JITAttachReportStore()

    private let lock = NSLock()
    private var _lastFailure: String?
    private var _lastSuccessSummary: String?
    private var _lastSuccessEvidence: [String: String] = [:]
    private var _lastSuccessSelfHookMasked: Bool = false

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

    public var lastSuccessSelfHookMasked: Bool {
        self.lock.lock()
        defer { self.lock.unlock() }
        return self._lastSuccessSelfHookMasked
    }

    public func record(failure: String?) {
        self.lock.lock()
        self._lastFailure = failure
        if failure != nil {
            self._lastSuccessSummary = nil
            self._lastSuccessEvidence = [:]
            self._lastSuccessSelfHookMasked = false
        }
        self.lock.unlock()
    }

    public func recordSuccess(summary: String,
                              evidence: [String: String],
                              selfHookMasked: Bool) {
        self.lock.lock()
        self._lastFailure = nil
        self._lastSuccessSummary = summary
        self._lastSuccessEvidence = evidence
        self._lastSuccessSelfHookMasked = selfHookMasked
        self.lock.unlock()
    }
}
