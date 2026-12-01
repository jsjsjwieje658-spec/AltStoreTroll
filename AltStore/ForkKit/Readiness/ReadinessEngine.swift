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
        // Round 26: the kernel/sandbox/ESign rows last — they qualify every row above.
        items.append(contentsOf: self.privilegeChecks(environment))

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

        let hasPersonaMgmt = entitlements[ReadinessEntitlements.personaMgmt] != nil
        items.append(ReadinessItem(id: "entitlement.persona-mgmt",
                                   title: "persona-mgmt",
                                   category: .permissions,
                                   status: hasPersonaMgmt ? .ready : .warning,
                                   detail: hasPersonaMgmt
                                   ? "Present. AltStore can spawn its in-app root JIT helper (persona 99 / uid 0)."
                                   : "Missing. In-app root JIT spawning requires com.apple.private.persona-mgmt (TrollStore install).",
                                   remediation: hasPersonaMgmt ? [] : ["Install via TrollStore with this fork's entitlements."]))

        let hasTaskForPID = entitlements[ReadinessEntitlements.taskForPIDAllow] != nil
        items.append(ReadinessItem(id: "entitlement.task-for-pid",
                                   title: "task_for_pid-allow",
                                   category: .permissions,
                                   status: hasTaskForPID ? .ready : .warning,
                                   detail: hasTaskForPID
                                   ? "Present. Root JIT task access entitlement is present."
                                   : "Missing. Direct task/ptrace helper diagnostics will be limited.",
                                   remediation: hasTaskForPID ? [] : ["Install via TrollStore with this fork's entitlements."]))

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

        // Round 15: the "Provisioning profile directory" item is gone entirely. Round 14 had
        // already turned it into one reassuring sentence, but it is still a row that can never be
        // wrong: installd installs the profile that travels inside the bundle. The user asked for
        // the Status screen to stop carrying parameters that do not mean anything.

        return items
    }

    // MARK: Anisette

    private func anisetteCheck(_ environment: ReadinessEnvironment) -> ReadinessItem {
        let provider = Self.anisetteProviderTitle(environment.anisetteProvider)
        let fallbackNote = environment.anisetteFallbackProvisioned
            ? " anisette-v3 already holds an adi_pb for this device and is used as the fallback."
            : " anisette-v3 has not been provisioned yet; it is used as the fallback automatically."

        switch environment.anisetteLastResult {
        case .succeeded:
            let usedFallback = environment.anisetteProvider == "anisette-v3"
            let detail = usedFallback
                ? "\(provider) returned a complete identity header set. AuthKit's headers were rejected by Apple on this device, so the provider is preferred from now on."
                : "\(provider) returned a complete identity header set.\(fallbackNote)"
            return ReadinessItem(id: "anisette.state",
                                 title: "On-device anisette",
                                 category: .anisette,
                                 status: .ready,
                                 detail: detail,
                                 remediation: [])

        case .unknown:
            return ReadinessItem(id: "anisette.state",
                                 title: "On-device anisette",
                                 category: .anisette,
                                 status: .unknown,
                                 detail: "Not tested yet.\(fallbackNote)",
                                 remediation: ["Run the self-test."])

        case .authKitUnavailable:
            return ReadinessItem(id: "anisette.state",
                                 title: "On-device anisette",
                                 category: .anisette,
                                 status: .warning,
                                 detail: (environment.anisetteLastError ?? "AuthKit could not be loaded.") + fallbackNote,
                                 remediation: [
                                    "AuthKit is optional: sign-in falls back to anisette-v3, which needs a working internet connection.",
                                    "Reboot the device and retry; if it persists, report the iOS version."
                                 ])

        case .missingEntitlement:
            return ReadinessItem(id: "anisette.state",
                                 title: "On-device anisette",
                                 category: .anisette,
                                 status: .warning,
                                 detail: (environment.anisetteLastError ?? "com.apple.authkit.client.private is missing.") + fallbackNote,
                                 remediation: ["Reinstall with the fork's entitlements, or rely on the anisette-v3 fallback."])

        case .failed:
            return ReadinessItem(id: "anisette.state",
                                 title: "On-device anisette",
                                 category: .anisette,
                                 status: .blocked,
                                 detail: environment.anisetteLastError ?? "Both anisette providers failed.",
                                 remediation: [
                                    "Both providers failed, so Apple ID sign-in cannot complete: check the internet connection (anisette-v3 needs it).",
                                    "Open Server Status and use \"Reset anisette\" to clear the cached identifier and provisioning state.",
                                    "Export the Diagnosis Log if it still fails."
                                 ])
        }
    }

    private static func anisetteProviderTitle(_ raw: String?) -> String {
        switch raw {
        case "authkit"?: return "AuthKit"
        case "anisette-v3"?: return "anisette-v3"
        default: return "The on-device anisette provider"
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

        if let email = environment.appleIDEmail, !email.isEmpty, environment.hasAppleIDPassword {
            items.append(ReadinessItem(id: "account.appleid",
                                       title: "Apple ID",
                                       category: .account,
                                       status: .ready,
                                       detail: "Signed in as \(email).",
                                       remediation: []))
        } else if let email = environment.appleIDEmail, !email.isEmpty {
            // Round 15: the exact state log 10 was in — account in the database, password gone.
            items.append(ReadinessItem(id: "account.appleid",
                                       title: "Apple ID",
                                       category: .account,
                                       status: .warning,
                                       detail: "Signed in as \(email), but the Apple ID password is not in this build's keychain, so AltStore has to ask you to sign in again.",
                                       remediation: [
                                            "Open Settings → More detail and sign in once: the password is then stored in the local keychain and survives relaunches.",
                                            "TrollStore re-signs AltStore on every install, which can hide iCloud-keychain items from the app."
                                       ]))
        } else {
            items.append(ReadinessItem(id: "account.appleid",
                                       title: "Apple ID",
                                       category: .account,
                                       status: .blocked,
                                       detail: "Not signed in. Nothing can be signed or installed.",
                                       remediation: ["Sign in in Settings."]))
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
                                   ? "Detected: fakesigned install (platform entitlements, no Apple provisioning profile). TrollStore is what makes those entitlements legitimate on this device."
                                   : "Not detected: this bundle still carries an Apple provisioning profile, so it was not installed through TrollStore.",
                                   remediation: environment.isTrollStoreInstalled ? [] : ["Install via TrollStore, or expect entitlement errors."]))

        if let udid = environment.deviceUDID, !udid.isEmpty {
            items.append(ReadinessItem(id: "runtime.udid",
                                       title: "Device identifier",
                                       category: .runtime,
                                       status: environment.deviceUDIDMatchesHardware ? .ready : .warning,
                                       detail: environment.deviceUDIDMatchesHardware
                                       ? "\(udid) — read from this device's hardware."
                                       : "\(udid) — not verified against this device's hardware. Apple issues provisioning profiles for the registered identifier, so a value that belongs to another iPhone makes every install fail with 0xE8008015.",
                                       remediation: environment.deviceUDIDMatchesHardware ? [] : [
                                            "Tap this row to paste this iPhone's UDID if you know it.",
                                            "Otherwise reinstall the build so the MobileGestalt entitlement applies, then sign out and in again."
                                       ]))
        } else {
            items.append(ReadinessItem(id: "runtime.udid",
                                       title: "Device identifier",
                                       category: .runtime,
                                       status: .blocked,
                                       detail: "No usable UDID: neither MobileGestalt nor the pairing records nor Info.plist produced one. AltStore cannot register this device with Apple, so signing and installing cannot work.",
                                       remediation: [
                                            "Tap this row to paste this iPhone's UDID manually.",
                                            "Reinstall the build so com.apple.private.MobileGestalt.AllowedProtectedKeys is applied."
                                       ]))
        }

        // Round 15: the plain "iOS version" row was removed from Status — it is already shown in
        // Settings' footer and never actionable. The version still travels in every diagnosis
        // report as `ios.version` evidence.

        return items
    }

    // MARK: Helpers

    static let dateFormatter: DateFormatter = {
        let formatter = DateFormatter()
        formatter.dateStyle = .medium
        formatter.timeStyle = .short
        return formatter
    }()

    // MARK: Privilege (ESign, sandbox, kernel gate)

    /// Three rows that answer "how is this build allowed to install anything?":
    ///
    /// * `install.esign` — ESign is installed, so the fork can hand .ipas to it instead of
    ///   needing TrollStore or its own Apple signing identity.
    /// * `sandbox.state` — *measured*, not inferred: did any outside-container probe succeed?
    /// * `kernel.gate` — is CVE-2025-43520 even applicable here (iOS window + hardware)?
    ///
    /// The three are deliberately separate. A device can be inside the kernel window and still
    /// sandboxed (nothing has run the exploit), and a TrollStore build can be outside the sandbox
    /// with a patched kernel. Collapsing them into one "privileged: yes/no" row is exactly the
    /// mistake that makes an install fail three screens later with 0xE800801C.
    private func privilegeChecks(_ environment: ReadinessEnvironment) -> [ReadinessItem] {
        var items: [ReadinessItem] = []

        // ESign
        //
        // Absent ESign is *not* a problem, and a row that can only ever say "not installed" is
        // noise (the same reasoning that removed the profiles-directory row in round 15): the
        // Apple-signed and TrollStore paths need nothing from ESign. The row therefore exists
        // only when ESign is installed — and then it reports whether a handoff has been proven.
        if let bundleIdentifier = environment.eSignBundleIdentifier, !bundleIdentifier.isEmpty {
            let status: ReadinessStatus
            let detail: String
            let remediation: [String]

            if environment.selfInstalledByESign {
                status = .warning
                detail = "ESign (\(bundleIdentifier)) is installed, but this AltStore build was itself installed by ESign, so it is never used as an install target for other apps."
                remediation = ["Use ESign directly for this app, or install AltStore through TrollStore / a signed profile if you want AltStore to drive installs."]
            } else if environment.eSignHandoffVerified {
                status = .ready
                detail = "ESign (\(bundleIdentifier)) is installed and has accepted a file handoff on this device, so installs are handed to it through its import URL; ESign signs with its own certificate and installs the result."
                remediation = []
            } else {
                status = .unknown
                detail = "ESign (\(bundleIdentifier)) is installed. The first ESign install opens the .ipa in ESign (its own sign → install flow); after that handoff is verified on this device, later installs use ESign's import URL."
                remediation = ["Nothing to configure: ESign is used automatically when the TrollStore helper and a signed profile are both unavailable."]
            }

            items.append(ReadinessItem(id: "install.esign",
                                       title: "ESign signing & installing",
                                       category: .installation,
                                       status: status,
                                       detail: detail,
                                       remediation: remediation))
        }

        // Sandbox — measured, never inferred.
        //
        // "Sandboxed" is the *normal* state for a build installed by ESign or a free Apple ID,
        // and installs still work through a signer installd trusts. It is therefore only a
        // warning when nothing in the ladder could sign anything, which is the case where the
        // measure actually costs the user something.
        let anySignerAvailable = environment.hasSigningIdentity
            || (environment.eSignBundleIdentifier?.isEmpty == false)
            || environment.entitlements[ReadinessEntitlements.mobileInstallSPI] != nil

        switch environment.sandboxEscaped {
        case .some(true):
            let uidText = environment.sandboxEffectiveUID.map { " (euid \($0))" } ?? ""
            items.append(ReadinessItem(id: "sandbox.state",
                                       title: "Sandbox",
                                       category: .kernel,
                                       status: .ready,
                                       detail: "Measured on this device: access outside the app container succeeded\(uidText), so the paths that need a non-sandboxed process can be used.",
                                       remediation: []))
        case .some(false):
            items.append(ReadinessItem(id: "sandbox.state",
                                       title: "Sandbox",
                                       category: .kernel,
                                       status: anySignerAvailable ? .ready : .warning,
                                       detail: anySignerAvailable
                                       ? "Measured on this device: every outside-container probe was denied, so this process is sandboxed. That is fine — installs go through a signer installd trusts (TrollStore helper, an Apple-signed profile, or ESign), never through a privileged process."
                                       : "Measured on this device: every outside-container probe was denied, and there is no signer to hand the .ipa to either — no Apple signing identity, no ESign, no mobile-install SPI.",
                                       remediation: anySignerAvailable ? [] : [
                                            "Sign in with an Apple ID so the .ipa can be signed and installed with its own profile.",
                                            "Or install ESign and let it sign the bundle."
                                       ]))
        case .none:
            items.append(ReadinessItem(id: "sandbox.state",
                                       title: "Sandbox",
                                       category: .kernel,
                                       status: .unknown,
                                       detail: "The sandbox probe has not run yet.",
                                       remediation: ["Run the self-test."]))
        }

        // Kernel gate
        switch environment.kernelSupport {
        case .some(let support):
            let inWindow = support.isInPublishedWindow
            items.append(ReadinessItem(id: "kernel.gate",
                                       title: "Kernel privilege gate (\(KernelExploitEnvironment.cve))",
                                       category: .kernel,
                                       status: inWindow ? .warning : .ready,
                                       detail: inWindow
                                       ? "iOS is inside the declared \(KernelExploitEnvironment.exploitName) window (\(KernelExploitEnvironment.declaredWindowDescription); \(KernelExploitEnvironment.patchedVersionsDescription) are patched). The kernel stage is not linked into this build: it needs a trust-cache-signed binary (a normal certificate cannot carry the entitlements it requires) and an offset set verified against this exact build, and it stays off the install ladder until a sandbox escape is measured on this device."
                                       : "\(support.localizedTitle): \(KernelExploitEnvironment.exploitName) cannot be used on this device, and nothing in this build depends on it.",
                                       remediation: inWindow ? [
                                            "Use the ESign or Apple-signed path first — they need no kernel work at all.",
                                            "Open Settings → Kernel & Sandbox for the full gate report (version window, hardware, measured sandbox state)."
                                       ] : []))
        case .none:
            break
        }

        // Socket ABI: the one input the port hardcodes that can be measured in a syscall.
        switch environment.kernelFileportABI {
        case .some(let abi) where abi != .matches:
            items.append(ReadinessItem(id: "kernel.abi",
                                       title: "Socket ABI (proc_pidfileportinfo)",
                                       category: .kernel,
                                       status: .warning,
                                       detail: abi == .drifted
                                       ? "This build's inp_gencnt is NOT at 0x110, where the open-source port reads it. A port would have to re-derive the offset before the socket primitive could work, so nothing in this build relies on it."
                                       : "The fileport ABI could not be measured on this device (\(abi.localizedTitle)), so the offset the port hardcodes is unverified here.",
                                       remediation: ["Open Settings → Kernel & Sandbox for the derivation and the measured value."]))
        case .some(KernelExploitABI.Verification.matches):
            items.append(ReadinessItem(id: "kernel.abi",
                                       title: "Socket ABI (proc_pidfileportinfo)",
                                       category: .kernel,
                                       status: .ready,
                                       detail: "Measured: inp_gencnt is at 0x110, exactly where both the header derivation (0x18 + 0xF8) and the open-source port expect it. This removes one reason a port could be wrong — it does not make the kernel stage runnable.",
                                       remediation: []))
        case .some, .none:
            break
        }

        return items
    }

}