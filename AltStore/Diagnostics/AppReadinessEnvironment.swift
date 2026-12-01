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

        // The sandbox probe touches the file system (one listing, one tiny write), so it only
        // runs when the caller asked for probes. One run, two facts.
        let sandboxProbe = includeProbes ? SandboxEscapeProbe.shared.run() : nil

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
            // Round 26: ESign, the measured sandbox state, and the kernel gate. These three are
            // facts about how an install can happen, and they are collected here (not in the
            // engine) so the engine stays pure and testable.
            eSignBundleIdentifier: ESignHandoff.shared.installedBundleIdentifier(),
            eSignHandoffVerified: ESignHandoff.shared.hasVerifiedHandoff,
            selfInstalledByESign: ESignHandoff.shared.selfWasInstalledByESign,
            sandboxEscaped: sandboxProbe?.isEscaped,
            sandboxEffectiveUID: sandboxProbe?.effectiveUID,
            kernelSupport: Self.kernelSupport(),
            kernelFileportABI: includeProbes ? SocketABIProbe.shared.run().verification : nil,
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

    /// `utsname.machine`, e.g. `iPhone12,1`.
    static func hardwareIdentifier() -> String? {
        var systemInfo = utsname()
        guard uname(&systemInfo) == 0 else { return nil }
        return withUnsafePointer(to: &systemInfo.machine) {
            $0.withMemoryRebound(to: CChar.self, capacity: 1) { String(cString: $0) }
        }
    }

    /// How *this* binary was signed, as far as the process can tell.
    ///
    /// The order matters: a TrollStore install also carries an `application-identifier` and may
    /// look like a normal install from the inside, but it is the only class that can carry
    /// `platform-application`, so it is tested first. Everything else falls back to "normal
    /// certificate" because that is the conservative answer: it forbids the kernel stage.
    static func signatureClass() -> KernelSignatureClass {
        let trollStore = LocalAppInstaller.trollStoreEnvironment
        if trollStore.isInstalledByTrollStore || trollStore.trollStoreAppInstalled {
            return .trollStore
        }
        if UIDevice.current.isJailbroken { return .trollStore }
        if ESignHandoff.shared.selfWasInstalledByESign { return .normalCertificate }
        return EntitlementReader.hasEntitlement(ReadinessEntitlements.platformApplication)
            ? .trollStore
            : .normalCertificate
    }

    /// The kernel gate's verdict for this device (see ForkKit/JIT/KernelExploitEnvironment.swift).
    ///
    /// Note what is *not* passed: `sandboxAttested` stays `false`, because nothing in this build
    /// runs a kernel stage. The verdict therefore only ever says "the window is open on this iOS
    /// version" — never "this process is privileged".
    static func kernelSupport() -> KernelExploitSupport {
        Self.kernelEnvironment().support
    }

    /// The full gate input, built from real facts. Used by both the readiness engine and the
    /// Settings screen so the two can never disagree.
    static func kernelEnvironment(sandboxProbe: SandboxEscapeProbe.Result? = nil,
                                  measureABI: Bool = true) -> KernelExploitEnvironment {
        let version = ProcessInfo.processInfo.operatingSystemVersion
        let signatureClass = Self.signatureClass()
        // One syscall round-trip (socket + fileport + proc_info), cached after the first run.
        let abi = measureABI ? SocketABIProbe.shared.run().verification : .notMeasured

        return KernelExploitEnvironment(iosMajor: version.majorVersion,
                                        iosMinor: version.minorVersion,
                                        iosPatch: version.patchVersion,
                                        hardwareIdentifier: Self.hardwareIdentifier(),
                                        sandboxAttested: sandboxProbe?.isEscaped ?? false,
                                        selfCSDebugged: sandboxProbe?.selfCSDebugged ?? false,
                                        userlandCSOpsMasked: sandboxProbe?.userlandCSOpsMasked ?? false,
                                        pageSize: Int(getpagesize()),
                                        signatureClass: signatureClass,
                                        offsetSource: KernelExploitEnvironment.offsetSource(
                                            major: version.majorVersion,
                                            minor: version.minorVersion,
                                            patch: version.patchVersion),
                                        fileportABI: abi)
    }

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
