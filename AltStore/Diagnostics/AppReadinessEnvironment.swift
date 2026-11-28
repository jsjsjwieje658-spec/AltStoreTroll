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
            isTrollStoreInstalled: LocalAppInstaller.trollStoreEnvironment.isInstalledByTrollStore
                || LocalAppInstaller.trollStoreEnvironment.trollStoreAppInstalled,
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
            // With fakesigning available the profile directory is not part of the install
            // path, so the readiness card must not flag it (see TrollStoreEnvironment).
            fakesignAvailable: LocalAppInstaller.trollStoreEnvironment.canInstallWithoutProvisioningProfile,
            profilesDirectoryProbeError: LocalAppInstaller.lastProfilesProbeErrorDescription,
            anisetteLastResult: LocalAnisetteProvider.shared.lastResult,
            anisetteLastError: LocalAnisetteProvider.shared.lastErrorDescription,
            anisetteProvider: LocalAnisetteProvider.shared.lastProvider?.rawValue
                ?? (LocalAnisetteProvider.shared.authKitRejected ? LocalAnisetteProvider.Provider.anisetteV3.rawValue : nil),
            anisetteFallbackProvisioned: LocalAnisetteProvider.shared.isProvisionedWithFallback,
            deviceUDID: DeviceIdentity.udid,
            deviceUDIDMatchesHardware: DeviceIdentity.isHardwareBacked,
            appleIDEmail: Keychain.shared.appleIDEmailAddress,
            sessionExpirationDate: nil,
            // Round 15: a username-only or serial-only keychain state is not what signing needs;
            // the PKCS#12 blob is. Requiring the serial number *as well* is what kept this item
            // red on TrollStore builds even while signing worked (log 10), because only the
            // iCloud keychain ever had the serial. `signingCertificate` alone is enough: the
            // serial is derived from the p12 when it is needed.
            hasSigningIdentity: Keychain.shared.signingCertificate != nil,
            hasAppleIDPassword: Keychain.shared.appleIDPassword != nil,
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

    // Device identity now lives in DeviceIdentity (Diagnostics/DeviceIdentity.swift):
    // it resolves the *hardware* UDID instead of trusting the value upstream's
    // Info.plist happens to contain.

}
