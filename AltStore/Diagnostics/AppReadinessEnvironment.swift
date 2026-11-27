//
//  AppReadinessEnvironment.swift
//  AltStore (fork: embedded AltServer)
//
//  Builds the ReadinessEnvironment snapshot from real app state. All the
//  decision-making lives in ForkKit.ReadinessEngine (unit tested on Linux); this
//  file only gathers facts.
//

import Foundation
import UIKit

import AltStoreCore
import AltSign

enum AppReadinessEnvironment {

    static func make(includeProbes: Bool = false) -> ReadinessEnvironment {
        let context = DatabaseManager.shared.persistentContainer.viewContext

        let activeTeam = DatabaseManager.shared.activeTeam(in: context)
        let activeApps = InstalledApp.fetch(InstalledApp.activeAppsFetchRequest(), in: context)

        var environment = ReadinessEnvironment(
            entitlements: EntitlementReader.stringValues(),
            osVersion: ProcessInfo.processInfo.operatingSystemVersionString,
            isTrollStoreInstalled: EntitlementReader.isLikelyTrollStoreInstalled,
            isJailbroken: UIDevice.current.isJailbroken,
            embeddedServerState: EmbeddedServer.shared.state.lifecycle,
            embeddedServerLastError: EmbeddedServer.shared.lastErrorDescription,
            embeddedServerActiveConnections: EmbeddedServer.shared.numberOfActiveConnections,
            installSPIProbePassed: includeProbes ? LocalAppInstaller.shared.probeInstallationAPI() : nil,
            installCoordinationProbePassed: nil,
            profilesDirectoryPath: LocalAppInstaller.profilesDirectoryURL.path,
            // Always probe: the probe creates the directory, so it is the only check
            // that reflects reality on a fresh install (see
            // LocalAppInstaller.probeProfilesDirectoryWritability).
            profilesDirectoryWritable: LocalAppInstaller.shared.probeProfilesDirectoryWritability(),
            profilesDirectoryProbeError: LocalAppInstaller.lastProfilesProbeErrorDescription,
            anisetteLastResult: LocalAnisetteProvider.shared.lastResult,
            anisetteLastError: LocalAnisetteProvider.shared.lastErrorDescription,
            anisetteProvider: LocalAnisetteProvider.shared.lastProvider?.rawValue
                ?? (LocalAnisetteProvider.shared.authKitRejected ? LocalAnisetteProvider.Provider.anisetteV3.rawValue : nil),
            anisetteFallbackProvisioned: LocalAnisetteProvider.shared.isProvisionedWithFallback,
            deviceUDID: Bundle.main.object(forInfoDictionaryKey: Bundle.Info.deviceID) as? String,
            deviceUDIDMatchesHardware: Self.deviceIDMatchesHardware(),
            appleIDEmail: Keychain.shared.appleIDEmailAddress,
            sessionExpirationDate: nil,
            hasSigningIdentity: Keychain.shared.signingCertificate != nil && Keychain.shared.signingCertificateSerialNumber != nil,
            earliestAppExpirationDate: InstalledApp.all(in: context).compactMap { $0.expirationDate }.min(),
            activeAppSlotsUsed: activeApps.map { $0.requiredActiveSlots }.reduce(0, +),
            activeAppSlotsLimit: UserDefaults.standard.activeAppsLimit,
            freeDiskBytes: Self.freeDiskBytes(),
            isBackgroundRefreshEnabled: UserDefaults.standard.isBackgroundRefreshEnabled
        )

        // A team without an account means the local database is signed out even if a
        // stale email is still in the keychain.
        if activeTeam == nil, environment.appleIDEmail != nil {
            environment.appleIDEmail = nil
        }

        return environment
    }

    // MARK: Facts

    private static func freeDiskBytes() -> Int64 {
        let url = URL(fileURLWithPath: NSHomeDirectory())
        let values = try? url.resourceValues(forKeys: [.volumeAvailableCapacityForImportantUsageKey])
        if let capacity = values?.volumeAvailableCapacityForImportantUsage {
            return Int64(capacity)
        }

        let fallback = try? url.resourceValues(forKeys: [.volumeAvailableCapacityKey])
        return Int64(fallback?.volumeAvailableCapacity ?? 0)
    }

    /// The UDID embedded in Info.plist is written by whoever installed the app.
    /// A mismatch means signing requests will target a different device.
    private static func deviceIDMatchesHardware() -> Bool {
        guard let embeddedDeviceID = Bundle.main.object(forInfoDictionaryKey: Bundle.Info.deviceID) as? String else {
            return false
        }

        // AltStore stores the device identifier it was installed with; compare against
        // the identifier the app group knows about when available.
        if let knownDeviceID = UserDefaults(suiteName: Bundle.baseAltStoreAppGroupID)?.string(forKey: "ALTDeviceID") {
            return knownDeviceID.caseInsensitiveCompare(embeddedDeviceID) == .orderedSame
        }

        return !embeddedDeviceID.isEmpty
    }
}
