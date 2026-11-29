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
    /// Embedded AltServer connects to iOS 17.4+ `remoted` via `RPPairing` + Local VPN/loopback.
    case remotePairingTunnel
    /// Embedded AltServer connects to iOS 17.0–17.3.x `CoreDeviceProxy` via Lockdown TCP -> RSD.
    case coreDeviceProxy
    /// Embedded AltServer connects to iOS 14–16 `lockdownd` over TCP -> `com.apple.debugserver`.
    case lockdownDebugServer
    /// Self-JIT via a spawned helper child connecting through the embedded AltServer debugserver path
    /// so `AltStore` itself never deadlocks waiting on its own frozen threads.
    case selfDetachedHelper
    /// Missing pairing file or reachable endpoint on this device.
    case unavailable

    public var localizedTitle: String {
        switch self {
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
    /// `csops(CS_OPS_STATUS) & CS_DEBUGGED` — true once debugserver attached & detached.
    public var isDebugged: Bool
    public var isTrollStoreInstalled: Bool

    public init(osMajorVersion: Int = 16,
                osMinorVersion: Int = 0,
                hasLockdownPairing: Bool = false,
                hasRPPairing: Bool = false,
                hasReachableEndpoint: Bool = false,
                hasLocalDDI: Bool = false,
                hasGetTaskAllow: Bool = false,
                isSandboxed: Bool = true,
                isDebugged: Bool = false,
                isTrollStoreInstalled: Bool = false) {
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

    public var availableBackends: [JITBackend] {
        guard self.hasRequiredPairing, self.hasReachableEndpoint else {
            return [.unavailable]
        }

        var backends: [JITBackend]
        switch self.transportStrategy {
        case .remotePairing:
            backends = [.remotePairingTunnel]
        case .coreDeviceProxy:
            backends = [.coreDeviceProxy]
        case .lockdownTCP:
            backends = [.lockdownDebugServer]
        }

        if !self.isSandboxed {
            backends.append(.selfDetachedHelper)
        }
        return backends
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

    // MARK: Self-JIT detached helper markers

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
        if capability.isJITAvailable {
            return "Ready — the embedded AltServer can grant JIT via \(capability.preferredBackend.localizedTitle)."
        }
        if !capability.hasRequiredPairing {
            return "Pairing file needed — pair this device or import a pairing file below."
        }
        if !capability.hasReachableEndpoint {
            return "Tunnel or loopback endpoint not reachable yet — connect LocalDevVPN / StosVPN or set a manual endpoint."
        }
        return "JIT prerequisites incomplete."
    }

    public static func unavailableReason(capability: JITCapability) -> String? {
        guard !capability.isJITAvailable else { return nil }

        if !capability.hasRequiredPairing {
            switch capability.transportStrategy {
            case .remotePairing:
                return "Missing an RPPairing file for iOS \(capability.osMajorVersion).\(capability.osMinorVersion). "
                    + "Use Pair This Device or import a pairing file (SideStore / StikDebug / Jitterbug / pymobiledevice3)."
            case .lockdownTCP, .coreDeviceProxy:
                return "Missing a Lockdown pairing file (.mobiledevicepairing / .plist) for iOS \(capability.osMajorVersion).\(capability.osMinorVersion). "
                    + "Import a pairing file from a trusted Mac/PC (or pair over network if reachable)."
            }
        }

        if !capability.hasReachableEndpoint {
            return "No reachable device debugging endpoint was found. Connect LocalDevVPN / StosVPN (10.7.0.1) "
                + "or verify loopback / local Wi-Fi reachability."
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
            lines.append("iOS 17.0–17.3.x requires a Lockdown pairing file (.mobiledevicepairing) and a reachable CoreDeviceProxy endpoint (127.0.0.1 when unsandboxed, or LocalDevVPN/Wi-Fi).")
        case .lockdownTCP:
            lines.append("iOS 14–16 requires a Lockdown pairing file (.mobiledevicepairing) and a reachable lockdownd endpoint (127.0.0.1 when unsandboxed, or LocalDevVPN/Wi-Fi).")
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

/// Carries the real debugserver/pairing/DDI failure reason out-of-band alongside `ALTServerError`.
public final class JITAttachReportStore: @unchecked Sendable {

    public static let shared = JITAttachReportStore()

    private let lock = NSLock()
    private var _lastFailure: String?

    public init() {}

    public var lastFailure: String? {
        self.lock.lock()
        defer { self.lock.unlock() }
        return self._lastFailure
    }

    public func record(failure: String?) {
        self.lock.lock()
        self._lastFailure = failure
        self.lock.unlock()
    }
}
