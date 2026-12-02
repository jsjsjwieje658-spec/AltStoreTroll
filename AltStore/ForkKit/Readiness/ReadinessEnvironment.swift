//
//  Readiness/ReadinessEnvironment.swift
//  AltStore (fork: embedded AltServer)
//
//  Snapshot of the device/app state the readiness checks are allowed to look at.
//  The app adapter (AltStore/Diagnostics/AppReadinessEnvironment.swift) builds it
//  from real APIs; tests build it by hand. The checks themselves stay pure.
//

import Foundation

public enum EmbeddedServerLifecycleState: String, Codable, Sendable {
    case stopped
    case starting
    case listening
    case failed

    public var localizedTitle: String {
        switch self {
        case .stopped: return "Stopped"
        case .starting: return "Starting"
        case .listening: return "Running"
        case .failed: return "Failed"
        }
    }
}

public enum AnisetteProbeResult: String, Codable, Sendable {
    case unknown
    case succeeded
    case authKitUnavailable
    case missingEntitlement
    case failed

    public var localizedTitle: String {
        switch self {
        case .unknown: return "Not tested"
        case .succeeded: return "Working"
        case .authKitUnavailable: return "AuthKit unavailable"
        case .missingEntitlement: return "Missing entitlement"
        case .failed: return "Failed"
        }
    }
}

public struct ReadinessEnvironment: Sendable {
    /// Entitlements of the running binary, keyed by entitlement name.
    public var entitlements: [String: String]
    public var osVersion: String
    public var isTrollStoreInstalled: Bool
    public var isJailbroken: Bool

    public var embeddedServerState: EmbeddedServerLifecycleState
    public var embeddedServerLastError: String?
    public var embeddedServerActiveConnections: Int

    /// nil = the probe has not run yet.
    public var installSPIProbePassed: Bool?
    public var installCoordinationProbePassed: Bool?
    public var profilesDirectoryPath: String
    public var profilesDirectoryWritable: Bool
    /// True when the bundled ldid entry point is usable, i.e. the app can fake-sign a
    /// bundle and install it without any provisioning profile (TrollStore path).
    public var fakesignAvailable: Bool
    /// Why the write probe failed, straight from Foundation (nil when writable).
    public var profilesDirectoryProbeError: String?

    public var anisetteLastResult: AnisetteProbeResult
    public var anisetteLastError: String?
    /// Provider that produced the last successful header set ("authkit" / "anisette-v3").
    public var anisetteProvider: String?
    /// True once anisette-v3 holds an `adi_pb` for this device.
    public var anisetteFallbackProvisioned: Bool

    public var deviceUDID: String?
    public var deviceUDIDMatchesHardware: Bool

    public var appleIDEmail: String?
    public var sessionExpirationDate: Date?
    /// True when AltStore holds a signing certificate (the PKCS#12 blob) in the keychain.
    public var hasSigningIdentity: Bool
    /// True when the Apple ID *password* is readable from the keychain.
    ///
    /// Round 15: this is the difference between "signed in" and "will ask you to sign in again
    /// after the next launch". AltStore signs in silently with `appleIDEmailAddress` +
    /// `appleIDPassword`; when only the email survives (TrollStore builds could not read the
    /// iCloud keychain) every operation ended in `OperationError 1004` — log 10, 14:02:28.
    public var hasAppleIDPassword: Bool
    /// Soonest provisioning-profile expiration across installed apps.
    public var earliestAppExpirationDate: Date?

    public var activeAppSlotsUsed: Int
    public var activeAppSlotsLimit: Int?

    public var freeDiskBytes: Int64
    public var isBackgroundRefreshEnabled: Bool

    public init(entitlements: [String: String] = [:],
                osVersion: String = "",
                isTrollStoreInstalled: Bool = false,
                isJailbroken: Bool = false,
                embeddedServerState: EmbeddedServerLifecycleState = .stopped,
                embeddedServerLastError: String? = nil,
                embeddedServerActiveConnections: Int = 0,
                installSPIProbePassed: Bool? = nil,
                installCoordinationProbePassed: Bool? = nil,
                profilesDirectoryPath: String = "/var/MobileDevice/ProvisioningProfiles",
                profilesDirectoryWritable: Bool = false,
                fakesignAvailable: Bool = false,
                profilesDirectoryProbeError: String? = nil,
                anisetteLastResult: AnisetteProbeResult = .unknown,
                anisetteLastError: String? = nil,
                anisetteProvider: String? = nil,
                anisetteFallbackProvisioned: Bool = false,
                deviceUDID: String? = nil,
                deviceUDIDMatchesHardware: Bool = true,
                appleIDEmail: String? = nil,
                sessionExpirationDate: Date? = nil,
                hasSigningIdentity: Bool = false,
                hasAppleIDPassword: Bool = false,
                earliestAppExpirationDate: Date? = nil,
                activeAppSlotsUsed: Int = 0,
                activeAppSlotsLimit: Int? = nil,
                freeDiskBytes: Int64 = 0,
                isBackgroundRefreshEnabled: Bool = true) {
        self.entitlements = entitlements
        self.osVersion = osVersion
        self.isTrollStoreInstalled = isTrollStoreInstalled
        self.isJailbroken = isJailbroken
        self.embeddedServerState = embeddedServerState
        self.embeddedServerLastError = embeddedServerLastError
        self.embeddedServerActiveConnections = embeddedServerActiveConnections
        self.installSPIProbePassed = installSPIProbePassed
        self.installCoordinationProbePassed = installCoordinationProbePassed
        self.profilesDirectoryPath = profilesDirectoryPath
        self.profilesDirectoryWritable = profilesDirectoryWritable
        self.fakesignAvailable = fakesignAvailable
        self.profilesDirectoryProbeError = profilesDirectoryProbeError
        self.anisetteLastResult = anisetteLastResult
        self.anisetteLastError = anisetteLastError
        self.anisetteProvider = anisetteProvider
        self.anisetteFallbackProvisioned = anisetteFallbackProvisioned
        self.deviceUDID = deviceUDID
        self.deviceUDIDMatchesHardware = deviceUDIDMatchesHardware
        self.appleIDEmail = appleIDEmail
        self.sessionExpirationDate = sessionExpirationDate
        self.hasSigningIdentity = hasSigningIdentity
        self.hasAppleIDPassword = hasAppleIDPassword
        self.earliestAppExpirationDate = earliestAppExpirationDate
        self.activeAppSlotsUsed = activeAppSlotsUsed
        self.activeAppSlotsLimit = activeAppSlotsLimit
        self.freeDiskBytes = freeDiskBytes
        self.isBackgroundRefreshEnabled = isBackgroundRefreshEnabled
    }
}

public enum ReadinessEntitlements {
    public static let platformApplication = "platform-application"
    public static let mobileInstallSPI = "com.apple.private.mobileinstall.allowedSPI"
    public static let installCoordination = "com.apple.private.InstallCoordination.allowed"
    public static let noSandbox = "com.apple.private.security.no-sandbox"
    public static let authKitClient = "com.apple.authkit.client.private"
    public static let getTaskAllow = "get-task-allow"
    public static let personaMgmt = "com.apple.private.persona-mgmt"
    public static let taskForPIDAllow = "task_for_pid-allow"

    /// CloudKit (round 33). Constructing a CKContainer without these raises an
    /// Objective-C exception Swift cannot catch, killing the app inside the
    /// `iCloudAPI.shared` dispatch_once. They must be probed before any container is built.
    public static let icloudContainerIdentifiers = CloudKitAvailability.containerIdentifiersKey
    public static let icloudServices = CloudKitAvailability.servicesKey

    /// SPI names installd must allow for a local install/refresh.
    public static let requiredSPIs = ["Install", "Uninstall", "InstallLocalProvisioned"]
}
