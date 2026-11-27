//
//  Readiness/ReadinessEngine.swift
//  AltStore (fork: embedded AltServer)
//
//  Deterministic readiness checks. No UIKit, no I/O: everything arrives through
//  ReadinessEnvironment, which makes every branch unit-testable.
//

import Foundation

public struct ReadinessEngine: Sendable {
    public struct Thresholds: Sendable {
        public var minimumFreeDiskBytes: Int64
        public var warningFreeDiskBytes: Int64
        public var sessionWarningInterval: TimeInterval
        public var certificateWarningInterval: TimeInterval

        public init(minimumFreeDiskBytes: Int64 = 300 * 1024 * 1024,
                    warningFreeDiskBytes: Int64 = 1_500 * 1024 * 1024,
                    sessionWarningInterval: TimeInterval = 2 * 24 * 60 * 60,
                    certificateWarningInterval: TimeInterval = 3 * 24 * 60 * 60) {
            self.minimumFreeDiskBytes = minimumFreeDiskBytes
            self.warningFreeDiskBytes = warningFreeDiskBytes
            self.sessionWarningInterval = sessionWarningInterval
            self.certificateWarningInterval = certificateWarningInterval
        }

        public static let `default` = Thresholds()
    }

    public let thresholds: Thresholds

    public init(thresholds: Thresholds = .default) {
        self.thresholds = thresholds
    }

    public func evaluate(_ environment: ReadinessEnvironment, now: Date = Date()) -> ReadinessReport {
        var items: [ReadinessItem] = []

        items.append(self.serverCheck(environment))
        items.append(contentsOf: self.entitlementChecks(environment))
        items.append(contentsOf: self.installationChecks(environment))
        items.append(self.anisetteCheck(environment))
        items.append(contentsOf: self.signingChecks(environment, now: now))
        items.append(contentsOf: self.accountChecks(environment, now: now))
        items.append(self.storageCheck(environment))
        items.append(contentsOf: self.runtimeChecks(environment))

        return ReadinessReport(generatedAt: now, items: items)
    }

    // MARK: Server

    private func serverCheck(_ environment: ReadinessEnvironment) -> ReadinessItem {
        switch environment.embeddedServerState {
        case .listening:
            return ReadinessItem(id: "server.running",
                                 title: "Embedded AltServer",
                                 category: .server,
                                 status: .ready,
                                 detail: "Listening in-process. \(environment.embeddedServerActiveConnections) active connection(s).",
                                 remediation: [])
        case .starting:
            return ReadinessItem(id: "server.starting",
                                 title: "Embedded AltServer",
                                 category: .server,
                                 status: .unknown,
                                 detail: "Starting…",
                                 remediation: ["Wait a moment and refresh."])
        case .stopped:
            return ReadinessItem(id: "server.stopped",
                                 title: "Embedded AltServer",
                                 category: .server,
                                 status: .blocked,
                                 detail: "Stopped. Installs and refreshes will fail until it is running.",
                                 remediation: [
                                    "Bring AltStore to the foreground; the server starts with the app.",
                                    "If the app is already in the foreground, tap Start Server."
                                 ])
        case .failed:
            return ReadinessItem(id: "server.failed",
                                 title: "Embedded AltServer",
                                 category: .server,
                                 status: .blocked,
                                 detail: environment.embeddedServerLastError ?? "Failed to start.",
                                 remediation: ["Check the Diagnosis Log for the recorded cause, then restart the app."])
        }
    }

    // MARK: Entitlements

    private func entitlementChecks(_ environment: ReadinessEnvironment) -> [ReadinessItem] {
        var items: [ReadinessItem] = []
        let entitlements = environment.entitlements

        let hasPlatform = entitlements[ReadinessEntitlements.platformApplication] != nil
        items.append(ReadinessItem(id: "entitlement.platform-application",
                                   title: "platform-application",
                                   category: .permissions,
                                   status: hasPlatform ? .ready : .blocked,
                                   detail: hasPlatform
                                   ? "Present. The app may use platform-private APIs."
                                   : "Missing. Install this build with TrollStore (or sign it with this fork's entitlements).",
                                   remediation: hasPlatform ? [] : ["Reinstall the IPA through TrollStore so the embedded entitlements are applied."]))

        let spi = entitlements[ReadinessEntitlements.mobileInstallSPI]
        let missingSPIs = ReadinessEntitlements.requiredSPIs.filter { spi?.contains($0) == false }
        let spiStatus: ReadinessStatus = (spi == nil) ? .blocked : (missingSPIs.isEmpty ? .ready : .blocked)
        items.append(ReadinessItem(id: "entitlement.mobileinstall-spi",
                                   title: "mobileinstall SPI",
                                   category: .permissions,
                                   status: spiStatus,
                                   detail: spi == nil
                                   ? "Missing com.apple.private.mobileinstall.allowedSPI."
                                   : (missingSPIs.isEmpty
                                      ? "Install, Uninstall and InstallLocalProvisioned allowed."
                                      : "Missing SPI entries: \(missingSPIs.joined(separator: ", "))."),
                                   remediation: spiStatus == .ready ? [] : ["Use the entitlements file shipped with this fork."]))

        let hasCoordination = entitlements[ReadinessEntitlements.installCoordination] != nil
        items.append(ReadinessItem(id: "entitlement.install-coordination",
                                   title: "InstallCoordination",
                                   category: .permissions,
                                   status: hasCoordination ? .ready : .warning,
                                   detail: hasCoordination
                                   ? "Present. Required as the iOS 26 fallback path."
                                   : "Missing. On iOS 26 the install will fail because LaunchServices returns unimpErr (-4).",
                                   remediation: hasCoordination ? [] : ["Add com.apple.private.InstallCoordination.allowed."]))

        let hasNoSandbox = entitlements[ReadinessEntitlements.noSandbox] != nil
        items.append(ReadinessItem(id: "entitlement.no-sandbox",
                                   title: "no-sandbox",
                                   category: .permissions,
                                   status: hasNoSandbox ? .ready : .warning,
                                   detail: hasNoSandbox
                                   ? "Present. The embedded server can write provisioning profiles."
                                   : "Missing. Provisioning-profile installation will be denied by the sandbox.",
                                   remediation: hasNoSandbox ? [] : ["Sign with com.apple.private.security.no-sandbox (TrollStore build)."]))

        return items
    }

    // MARK: Installation

    private func installationChecks(_ environment: ReadinessEnvironment) -> [ReadinessItem] {
        var items: [ReadinessItem] = []

        switch environment.installSPIProbePassed {
        case .some(true):
            items.append(ReadinessItem(id: "install.spi-probe",
                                       title: "Installer probe (LaunchServices)",
                                       category: .installation,
                                       status: .ready,
                                       detail: "LSApplicationWorkspace + installd reachable.",
                                       remediation: []))
        case .some(false):
            items.append(ReadinessItem(id: "install.spi-probe",
                                       title: "Installer probe (LaunchServices)",
                                       category: .installation,
                                       status: .blocked,
                                       detail: "LaunchServices installation is not reachable from this build.",
                                       remediation: ["Verify the mobileinstall entitlement and reinstall via TrollStore."]))
        case .none:
            items.append(ReadinessItem(id: "install.spi-probe",
                                       title: "Installer probe (LaunchServices)",
                                       category: .installation,
                                       status: .unknown,
                                       detail: "Not run yet.",
                                       remediation: ["Run the self-test."]))
        }

        if !environment.profilesDirectoryWritable {
            items.append(ReadinessItem(id: "install.profiles-directory",
                                       title: "Provisioning profile directory",
                                       category: .installation,
                                       status: .warning,
                                       detail: "\(environment.profilesDirectoryPath) is not writable. Installs need a profile on disk.",
                                       remediation: [
                                        "Confirm the no-sandbox entitlement is present.",
                                        "If you are not on TrollStore, installs will keep failing with a missing-profile error."
                                       ]))
        } else {
            items.append(ReadinessItem(id: "install.profiles-directory",
                                       title: "Provisioning profile directory",
                                       category: .installation,
                                       status: .ready,
                                       detail: "\(environment.profilesDirectoryPath) is writable.",
                                       remediation: []))
        }

        return items
    }

    // MARK: Anisette

    private func anisetteCheck(_ environment: ReadinessEnvironment) -> ReadinessItem {
        switch environment.anisetteLastResult {
        case .succeeded:
            return ReadinessItem(id: "anisette.state",
                                 title: "On-device anisette (AuthKit)",
                                 category: .anisette,
                                 status: .ready,
                                 detail: "AuthKit returned a complete identity header set.",
                                 remediation: [])
        case .unknown:
            return ReadinessItem(id: "anisette.state",
                                 title: "On-device anisette (AuthKit)",
                                 category: .anisette,
                                 status: .unknown,
                                 detail: "Not tested yet.",
                                 remediation: ["Run the self-test."])
        case .authKitUnavailable:
            return ReadinessItem(id: "anisette.state",
                                 title: "On-device anisette (AuthKit)",
                                 category: .anisette,
                                 status: .blocked,
                                 detail: environment.anisetteLastError ?? "AuthKit could not be loaded.",
                                 remediation: [
                                    "AuthKit is required for local sign-in; without it AltStore can only use a remote AltServer.",
                                    "Reboot the device and retry; if it persists, report the iOS version."
                                 ])
        case .missingEntitlement:
            return ReadinessItem(id: "anisette.state",
                                 title: "On-device anisette (AuthKit)",
                                 category: .anisette,
                                 status: .blocked,
                                 detail: environment.anisetteLastError ?? "com.apple.authkit.client.private is missing.",
                                 remediation: ["Reinstall with the fork's entitlements."])
        case .failed:
            return ReadinessItem(id: "anisette.state",
                                 title: "On-device anisette (AuthKit)",
                                 category: .anisette,
                                 status: .warning,
                                 detail: environment.anisetteLastError ?? "Last anisette request failed.",
                                 remediation: ["Retry the self-test; if it keeps failing, export the Diagnosis Log."])
        }
    }

    // MARK: Signing

    private func signingChecks(_ environment: ReadinessEnvironment, now: Date) -> [ReadinessItem] {
        var items: [ReadinessItem] = []

        if environment.hasSigningIdentity {
            items.append(ReadinessItem(id: "signing.identity",
                                       title: "Signing certificate",
                                       category: .signing,
                                       status: .ready,
                                       detail: "A certificate and its serial are stored locally.",
                                       remediation: []))
        } else {
            items.append(ReadinessItem(id: "signing.identity",
                                       title: "Signing certificate",
                                       category: .signing,
                                       status: .blocked,
                                       detail: "No certificate stored. Nothing can be signed.",
                                       remediation: ["Sign in with your Apple ID in Settings, then refresh once."]))
        }

        if let expiration = environment.earliestAppExpirationDate {
            let remaining = expiration.timeIntervalSince(now)
            if remaining <= 0 {
                items.append(ReadinessItem(id: "signing.appExpiration",
                                           title: "Installed apps",
                                           category: .signing,
                                           status: .warning,
                                           detail: "At least one app expired on \(Self.dateFormatter.string(from: expiration)).",
                                           remediation: ["Refresh All now; expired apps must be reinstalled, not refreshed."]))
            } else if remaining < self.thresholds.certificateWarningInterval {
                items.append(ReadinessItem(id: "signing.appExpiration",
                                           title: "Installed apps",
                                           category: .signing,
                                           status: .warning,
                                           detail: "Soonest expiration: \(Self.dateFormatter.string(from: expiration)).",
                                           remediation: ["Refresh your apps to extend them."]))
            } else {
                items.append(ReadinessItem(id: "signing.appExpiration",
                                           title: "Installed apps",
                                           category: .signing,
                                           status: .ready,
                                           detail: "Soonest expiration: \(Self.dateFormatter.string(from: expiration)).",
                                           remediation: []))
            }
        } else {
            items.append(ReadinessItem(id: "signing.appExpiration",
                                       title: "Installed apps",
                                       category: .signing,
                                       status: .unknown,
                                       detail: "No installed apps with a known expiration date.",
                                       remediation: []))
        }

        return items
    }

    // MARK: Account

    private func accountChecks(_ environment: ReadinessEnvironment, now: Date) -> [ReadinessItem] {
        var items: [ReadinessItem] = []

        if let email = environment.appleIDEmail, !email.isEmpty {
            items.append(ReadinessItem(id: "account.appleid",
                                       title: "Apple ID",
                                       category: .account,
                                       status: .ready,
                                       detail: "Signed in as \(email).",
                                       remediation: []))
        } else {
            items.append(ReadinessItem(id: "account.appleid",
                                       title: "Apple ID",
                                       category: .account,
                                       status: .blocked,
                                       detail: "Not signed in. Nothing can be signed or installed.",
                                       remediation: ["Sign in in Settings."]))
        }

        if let expiration = environment.sessionExpirationDate {
            let remaining = expiration.timeIntervalSince(now)
            if remaining <= 0 {
                items.append(ReadinessItem(id: "account.session",
                                           title: "Authentication session",
                                           category: .account,
                                           status: .warning,
                                           detail: "Expired. The next request will require a fresh sign-in.",
                                           remediation: ["Sign in again."]))
            } else if remaining < self.thresholds.sessionWarningInterval {
                items.append(ReadinessItem(id: "account.session",
                                           title: "Authentication session",
                                           category: .account,
                                           status: .warning,
                                           detail: "Expires \(Self.dateFormatter.string(from: expiration)).",
                                           remediation: ["Refresh apps soon to extend it."]))
            } else {
                items.append(ReadinessItem(id: "account.session",
                                           title: "Authentication session",
                                           category: .account,
                                           status: .ready,
                                           detail: "Valid until \(Self.dateFormatter.string(from: expiration)).",
                                           remediation: []))
            }
        } else {
            items.append(ReadinessItem(id: "account.session",
                                       title: "Authentication session",
                                       category: .account,
                                       status: .unknown,
                                       detail: "No cached session.",
                                       remediation: []))
        }

        if !environment.isBackgroundRefreshEnabled {
            items.append(ReadinessItem(id: "account.backgroundRefresh",
                                       title: "Background refresh",
                                       category: .account,
                                       status: .warning,
                                       detail: "Disabled in Settings. Apps will expire without being refreshed.",
                                       remediation: ["Enable Background Refresh."]))
        }

        return items
    }

    // MARK: Storage

    private func storageCheck(_ environment: ReadinessEnvironment) -> ReadinessItem {
        let free = environment.freeDiskBytes
        let formatted = ByteCountFormatter.string(fromByteCount: free, countStyle: .file)

        if free < self.thresholds.minimumFreeDiskBytes {
            return ReadinessItem(id: "storage.free",
                                 title: "Free storage",
                                 category: .storage,
                                 status: .blocked,
                                 detail: "\(formatted) free — not enough for an install.",
                                 remediation: ["Free up storage (an install needs roughly the app size twice)."])
        } else if free < self.thresholds.warningFreeDiskBytes {
            return ReadinessItem(id: "storage.free",
                                 title: "Free storage",
                                 category: .storage,
                                 status: .warning,
                                 detail: "\(formatted) free — tight for large apps.",
                                 remediation: ["Consider freeing space before installing a large app."])
        } else {
            return ReadinessItem(id: "storage.free",
                                 title: "Free storage",
                                 category: .storage,
                                 status: .ready,
                                 detail: "\(formatted) free.",
                                 remediation: [])
        }
    }

    // MARK: Runtime

    private func runtimeChecks(_ environment: ReadinessEnvironment) -> [ReadinessItem] {
        var items: [ReadinessItem] = []

        items.append(ReadinessItem(id: "runtime.trollstore",
                                   title: "TrollStore",
                                   category: .runtime,
                                   status: environment.isTrollStoreInstalled ? .ready : .warning,
                                   detail: environment.isTrollStoreInstalled
                                   ? "Detected. TrollStore is what makes the platform entitlements legitimate on this device."
                                   : "Not detected. This build is designed to be installed through TrollStore.",
                                   remediation: environment.isTrollStoreInstalled ? [] : ["Install via TrollStore, or expect entitlement errors."]))

        if let udid = environment.deviceUDID, !udid.isEmpty {
            items.append(ReadinessItem(id: "runtime.udid",
                                       title: "Device identifier",
                                       category: .runtime,
                                       status: environment.deviceUDIDMatchesHardware ? .ready : .warning,
                                       detail: environment.deviceUDIDMatchesHardware
                                       ? "Matches this device."
                                       : "Mismatch: the app was built/installed with a different ALTDeviceID.",
                                       remediation: environment.deviceUDIDMatchesHardware ? [] : ["Reinstall with your own ALTDeviceID."]))
        } else {
            items.append(ReadinessItem(id: "runtime.udid",
                                       title: "Device identifier",
                                       category: .runtime,
                                       status: .warning,
                                       detail: "ALTDeviceID missing from Info.plist.",
                                       remediation: ["Reinstall with your own ALTDeviceID."]))
        }

        items.append(ReadinessItem(id: "runtime.os",
                                   title: "iOS version",
                                   category: .runtime,
                                   status: .ready,
                                   detail: environment.osVersion.isEmpty ? "Unknown" : environment.osVersion
                                   + (environment.isJailbroken ? " (jailbreak detected — embedded server not required)" : ""),
                                   remediation: []))

        return items
    }

    // MARK: Helpers

    static let dateFormatter: DateFormatter = {
        let formatter = DateFormatter()
        formatter.dateStyle = .medium
        formatter.timeStyle = .short
        return formatter
    }()
}
