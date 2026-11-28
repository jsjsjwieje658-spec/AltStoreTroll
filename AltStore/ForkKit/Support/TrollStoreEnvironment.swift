//
//  TrollStoreEnvironment.swift
//  ForkKit
//
//  What "TrollStore mode" means for this fork, and how it is detected.
//
//  Background (device evidence, 2026-11-28)
//  ----------------------------------------
//  On iOS 16.7.16 the app runs as uid `mobile` inside a bundle container:
//
//      /private/var/containers/Bundle/Application/761294AA-…/AltStore.app
//
//  AltStore's Apple path needs `/var/MobileDevice/ProvisioningProfiles` to exist and be
//  writable, because installd only trusts a free development certificate when the same
//  profile is installed system-wide (`MISProvisioningProfileRemoved` dance). That
//  directory is created by `installd`/AltServer/AltDaemon — the last two as **root**:
//
//      AltServer (macOS)  → writes over AFC, which is root-equivalent
//      AltDaemon          → launchd daemon running as root
//      this app           → uid mobile, even with platform-application/no-sandbox
//
//  So `mkdir("/var/MobileDevice/ProvisioningProfiles")` fails with EPERM/EACCES no matter
//  which entitlements the app carries. Every Apple-signed install from inside the app is
//  therefore impossible on this device, which is exactly what Server Status reports.
//
//  TrollStore (opa334/TrollStore) solves the same problem differently: it *fake-signs*
//  the bundle and lets the CoreTrust bypass make installd accept it, so no profile is
//  involved at all. TrollStore marks every app it installs with a `_TrollStore` file next
//  to the bundle (`TS_MARKER` in Shared/TSUtil.h), which is the detection used here.
//
//  Sources
//  -------
//  * opa334/TrollStore — `Shared/TSUtil.h` (`TS_MARKER "_TrollStore"`, `_TrollStoreLite`,
//    app ids `com.opa334.TrollStore` / `com.opa334.TrollStoreLite`),
//    `TrollStore/TSApplicationsManager.m` (install via root helper, error codes 173/185
//    about fake CoreTrust signatures), `RootHelper/main.m` (`signApp`, installd method).
//  * Device log 2026-11-28 — `NSPOSIXErrorDomain Code=1` on
//    `/var/MobileDevice/ProvisioningProfiles`, uid mobile.
//

import Foundation

public struct TrollStoreEnvironment: Equatable, Sendable {

    /// TrollStore marker file names, from TrollStore's `Shared/TSUtil.h`.
    public static let activeMarkers = ["_TrollStore", "_TrollStoreLite"]

    /// Bundle identifiers of the TrollStore app itself.
    public static let trollStoreBundleIdentifiers = ["com.opa334.TrollStore", "com.opa334.TrollStoreLite"]

    /// True when *this* app was installed by TrollStore (marker next to its bundle).
    public var isInstalledByTrollStore: Bool
    /// True when a TrollStore app is present somewhere in the containers.
    public var trollStoreAppInstalled: Bool
    /// True when the bundled ldid entry point (`ldid_main`, from AltSign) is resolvable, so
    /// the app can fake-sign a bundle itself.
    public var fakesignToolAvailable: Bool
    /// `TrollStore.app/trollstorehelper` when it was found. Installing *through* that helper
    /// is the only path that produces a signature installd/FrontBoard accept on a stock
    /// device: it adds TrollStore's fake root certificate (CoreTrust bypass) to every
    /// Mach-O after ldid signed the bundle, and registers the app as a System app.
    public var trollStoreHelperPath: String?

    public init(isInstalledByTrollStore: Bool,
                trollStoreAppInstalled: Bool,
                fakesignToolAvailable: Bool,
                trollStoreHelperPath: String? = nil) {
        self.isInstalledByTrollStore = isInstalledByTrollStore
        self.trollStoreAppInstalled = trollStoreAppInstalled
        self.fakesignToolAvailable = fakesignToolAvailable
        self.trollStoreHelperPath = trollStoreHelperPath
    }

    /// Can installs be delegated to TrollStore's setuid helper (CoreTrust bypass included)?
    public var canInstallViaTrollStoreHelper: Bool { self.trollStoreHelperPath != nil }

    /// Can this build install an app without Apple signing / without a provisioning profile?
    public var canInstallWithoutProvisioningProfile: Bool {
        (self.isInstalledByTrollStore || self.trollStoreAppInstalled) && self.fakesignToolAvailable
    }

    /// The Apple path needs a system-wide profile directory; on TrollStore installs it is
    /// not needed at all, so the readiness card must not report it as a blocker.
    public var requiresProvisioningProfileDirectory: Bool {
        !self.canInstallWithoutProvisioningProfile
    }

    public var summary: String {
        var parts: [String] = []
        parts.append(self.isInstalledByTrollStore ? "installed by TrollStore" : "not installed by TrollStore")
        parts.append(self.trollStoreAppInstalled ? "TrollStore app present" : "TrollStore app absent")
        parts.append(self.fakesignToolAvailable ? "fakesign available" : "fakesign unavailable")
        parts.append(self.canInstallViaTrollStoreHelper ? "trollstorehelper present" : "trollstorehelper missing")
        return parts.joined(separator: ", ")
    }

    // MARK: Detection (pure core, so it is testable without a device)

    /// A bundle is TrollStore-managed when the marker file sits in the *container* directory,
    /// i.e. next to `Payload`-less `<UUID>/App.app`.
    public static func isMarkedByTrollStore(bundleURL: URL,
                                            fileExists: (String) -> Bool) -> Bool {
        let containerURL = bundleURL.deletingLastPathComponent()

        return self.activeMarkers.contains { marker in
            fileExists(containerURL.appendingPathComponent(marker).path)
        }
    }

    /// Builds the environment from already-collected probes.
    public static func make(isInstalledByTrollStore: Bool,
                            trollStoreAppInstalled: Bool,
                            fakesignToolAvailable: Bool,
                            trollStoreHelperPath: String? = nil) -> TrollStoreEnvironment {
        TrollStoreEnvironment(isInstalledByTrollStore: isInstalledByTrollStore,
                              trollStoreAppInstalled: trollStoreAppInstalled,
                              fakesignToolAvailable: fakesignToolAvailable,
                              trollStoreHelperPath: trollStoreHelperPath)
    }
}
