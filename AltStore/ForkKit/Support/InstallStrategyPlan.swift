//
//  InstallStrategyPlan.swift
//  ForkKit
//
//  Decides — from the artefact and the environment, in that order — *how* an .ipa should
//  be handed to installd, and in which order to try the ways when one of them fails.
//
//  Evidence that drove this file (2026-11-28, log.zip-8)
//  ----------------------------------------------------
//  * The fork's install journal shows exactly one strategy being used, always:
//
//        install | mode=trollstore-fakesign (TrollStore helper missing)
//        install | mode=trollstore-fakesign file=App.ipa
//        → installd: 0xe800801c (No code signature found.)
//
//    `mode` was chosen by `TrollStoreEnvironment.canInstallWithoutProvisioningProfile`,
//    i.e. from the *device*, never from the .ipa. Every install — including the ones
//    AltSign had just signed with the user's certificate — was re-signed ad-hoc by ldid
//    and offered to installd, which cannot accept an ad-hoc signature without TrollStore's
//    CoreTrust bypass. The device has no TrollStore helper, so the fakesign path could
//    never work, and the Apple-signed bundle inside the same .ipa was never tried.
//
//  * The Apple-signed path is what every working installer uses:
//      - SideStore (SideStore/SideStore@main, Dependencies/minimuxer@develop)
//        `LibimobiledeviceGateway.syncInstallAppBundle` sends `installation_proxy`
//        `Install` with `ClientOptions = { PackageType = "Developer" }` for a bundle that
//        SideSign signed with the user's certificate (no ldid, no CoreTrust bypass), and
//        installs the profile through `misagent` (`com.apple.misagent`).
//      - AltDaemon (this repo, AltDaemon/AppManager.swift) installs with
//        `LSApplicationWorkspace installApplication:withOptions:` and the single option
//        `AllowInstallLocalProvisioned = 1` — the same call this fork makes in-process.
//      - installd itself installs the profile that travels in the bundle:
//        `-[MIInstallableBundle _installEmbeddedProfileInBundle:]` (seen in device logs as
//        `Could not install embedded profile: 0xe8008012 (Unsupported device)` when the
//        profile did not cover the device). So a system-wide copy under
//        /var/MobileDevice/ProvisioningProfiles is *not* a precondition for
//        `AllowInstallLocalProvisioned`; that is what the option means.
//
//  Ordering rule
//  -------------
//  1. `already-installed` — the bundle ID is already installed on this device with exactly
//     the same signing team. Nothing to do; installing again would only re-copy the same
//     bundle. (Reported as success so a batch install does not fail on it.)
//  2. `trollstore-helper` — when TrollStore.app/trollstorehelper exists. It signs with
//     the CoreTrust bypass, so it accepts *any* .ipa, needs no Apple ID and never expires.
//  3. `apple-signed` — when the .ipa carries `embedded.mobileprovision` (or when that could
//     not be determined: trying it costs one installd round-trip and its error code is the
//     informative one). Installd verifies a real certificate chain, installs the profile
//     from the bundle and the app runs under the ordinary developer trust.
//  4. `esign-handoff` / `esign-automation` — "let ESign do the signing". ESign already holds
//     a certificate and an installer of its own, so handing it the .ipa is the *supported*
//     way to install without TrollStore and without the fork's own signing identity:
//       * `esign-handoff` opens ESign with the .ipa (document open / share extension), so
//         the user signs it once in ESign's UI. Always available when ESign is installed;
//         it needs no entitlement of ours at all.
//       * `esign-automation` then finishes the job with ESign's own import URL scheme, which
//         only works when ESign accepts the file path; it is verified after a handoff, never
//         assumed, and it is never chosen for the very first ESign attempt (see
//         `ESignBridge`).
//  5. `trollstore-fakesign` — only as the last resort, for an .ipa without a profile and
//     only when TrollStore-style signing is available. On a device without the bypass this
//     is *known* to fail with 0xe800801c; it stays in the plan so the report can say so
//     instead of silently giving up.
//
//  Two kinds of strategy
//  ---------------------
//  `InstallStrategyPlan.attemptable` drops the strategies that cannot change the outcome in
//  the current environment (ESign paths when ESign is absent, the helper when it is missing).
//  The *reason* they were dropped stays in `notes`, so a report explains the plan instead of
//  listing attempts that were never going to run.
//
//  Anti-loop rule (round 26)
//  -------------------------
//  If AltStore was *itself* installed by ESign, the ESign strategies are not in the plan at
//  all. AltStore cannot hand an .ipa to the installer that is about to replace it — ESign
//  lives in the same container tree and its own install ends this process — and the user
//  asked for the opposite direction anyway (AltStore installing through ESign, not the
//  other way round).
//

import Foundation

/// What the .ipa says about provisioning profiles.
public enum ProvisioningProfileKnowledge: String, Equatable, Sendable {
    /// `Payload/App.app/embedded.mobileprovision` is present (see `IPAZipIndex`).
    case embedded
    /// The archive was read successfully and contains no profile at all.
    case absent
    /// The archive could not be inspected (corrupt/partial download, unreadable file).
    case unknown

    public var journalValue: String { self.rawValue }
}

/// One way of getting a bundle into installd.
public enum InstallStrategy: String, Equatable, Sendable, CaseIterable {
    /// The same bundle ID is already installed with the same signing team; nothing to do.
    case alreadyInstalled = "already-installed"
    /// `TrollStore.app/trollstorehelper install <ipa>` — ldid + CoreTrust bypass + System
    /// registration, run by TrollStore's setuid root helper.
    case trollStoreHelper = "trollstore-helper"
    /// The .ipa as AltSign produced it, handed to `LSApplicationWorkspace` with
    /// `AllowInstallLocalProvisioned`.
    case appleSigned = "apple-signed"
    /// Hand the .ipa to ESign (document open / share sheet), which owns a certificate and
    /// an installer, so the app is signed and installed by ESign instead of by us.
    case esignHandoff = "esign-handoff"
    /// ESign's own import URL scheme, used after a successful handoff (see `ESignBridge`).
    case esignAutomation = "esign-automation"
    /// ldid ad-hoc signing in-process, then `LSApplicationWorkspace` without the profile
    /// option. Only installd running under a CoreTrust bypass accepts this.
    case fakeSigned = "trollstore-fakesign"

    /// Value used for the `install.mode` journal note / diagnosis evidence.
    public var journalMode: String { self.rawValue }

    /// True when the .ipa must be re-signed in-process before it can be installed.
    public var needsFakesign: Bool { self == .fakeSigned }

    /// True when the install options must carry `AllowInstallLocalProvisioned`.
    public var allowsLocalProvisionedInstall: Bool { self == .appleSigned }

    /// True for the two strategies that go through ESign rather than through installd
    /// directly. They are the only ones that do not consume AltStore's own signature.
    public var isESignPath: Bool { self == .esignHandoff || self == .esignAutomation }

    /// True when the strategy needs ESign.app to be installed.
    public var requiresESign: Bool { self.isESignPath }

    /// True when a successful run means "the app is already on the device", not "the bundle
    /// was copied in". The caller completes without waiting for a later verification.
    public var isNoopSuccess: Bool { self == .alreadyInstalled }

    public var title: String {
        switch self {
        case .alreadyInstalled:
            return "already installed (same bundle ID and signing team)"
        case .trollStoreHelper:
            return "TrollStore helper (ldid + CoreTrust bypass)"
        case .appleSigned:
            return "Apple-signed bundle with its embedded profile"
        case .esignHandoff:
            return "open ESign and let it sign & install this .ipa"
        case .esignAutomation:
            return "ESign import URL (ESign signs & installs on its own)"
        case .fakeSigned:
            return "in-process ldid fake signature"
        }
    }
}

/// The ordered list of strategies to attempt for one install.
public struct InstallStrategyPlan: Equatable, Sendable {

    public let strategies: [InstallStrategy]

    /// Human-readable reasons, journaled as `install.plan` notes so the next log explains
    /// the decision without reading the code.
    public let notes: [String]

    public var isEmpty: Bool { self.strategies.isEmpty }

    /// The strategies that will actually be attempted, in order.
    ///
    /// The planner only ever appends a strategy that can run right now; everything it skipped is
    /// explained in `notes` instead. Keep this as the single list the installer iterates — a
    /// strategy that cannot run must never cost the user a failed launch or a modal sheet.
    public var attemptable: [InstallStrategy] { self.strategies }

    /// Same list, named for the journal call sites that say "attempt".
    public var attemptSummary: String { self.summary }

    /// `"trollstore-helper,apple-signed,trollstore-fakesign"`
    public var summary: String {
        self.strategies.map(\.journalMode).joined(separator: ",")
    }

    /// Builds the plan. Pure: every input is a fact the caller already observed.
    ///
    /// - Parameters:
    ///   - profile: what the .ipa itself says about provisioning profiles.
    ///   - helperAvailable: `TrollStore.app/trollstorehelper` was found.
    ///   - fakeSignAvailable: ldid is resolvable in-process.
    ///   - eSignInstalled: ESign (`com.nyasami.esign`) is installed on this device.
    ///   - eSignCanReceiveFiles: a handoff to ESign succeeded before (document open / share),
    ///     i.e. the ESign path is known to work on this device. `false` on the first attempt.
    ///   - alreadyInstalledWithSameTeam: the bundle ID is installed and signed by the same team.
    ///   - selfInstalledByESign: *this* build came from ESign, so ESign is not a target.
    public static func plan(profile: ProvisioningProfileKnowledge,
                            helperAvailable: Bool,
                            fakeSignAvailable: Bool,
                            eSignInstalled: Bool = false,
                            eSignCanReceiveFiles: Bool = false,
                            alreadyInstalledWithSameTeam: Bool = false,
                            selfInstalledByESign: Bool = false) -> InstallStrategyPlan {
        var strategies: [InstallStrategy] = []
        var notes: [String] = ["profile=\(profile.journalValue)",
                               "helper=" + (helperAvailable ? "present" : "missing"),
                               "fakesign=" + (fakeSignAvailable ? "available" : "unavailable"),
                               "esign=" + (eSignInstalled ? (eSignCanReceiveFiles ? "present, handoff verified" : "present") : "absent")]

        if alreadyInstalledWithSameTeam {
            strategies.append(.alreadyInstalled)
            notes.append("already-installed: LaunchServices reports this bundle ID signed by the same team — reinstalling would copy the same bundle again")
        }

        if helperAvailable {
            strategies.append(.trollStoreHelper)
            notes.append("trollstore-helper: trollstorehelper found — CoreTrust bypass, no Apple ID needed")
        } else {
            notes.append("trollstore-helper: skipped — TrollStore.app/trollstorehelper was not found, so nothing can produce the signature installd accepts")
        }

        switch profile {
        case .embedded, .unknown:
            strategies.append(.appleSigned)
            if profile == .embedded {
                notes.append("apple-signed: the .ipa carries embedded.mobileprovision — installd verifies it with AllowInstallLocalProvisioned")
            } else {
                notes.append("apple-signed: the .ipa could not be inspected, so the Apple path is tried first — its error code is the informative one")
            }
        case .absent:
            notes.append("apple-signed: skipped — the .ipa contains no embedded.mobileprovision, so installd has no profile to verify")
        }

        // ESign: the "install without TrollStore and without our own signing identity" path.
        // It is placed *after* the Apple path on purpose — a bundle installd can verify needs no
        // third-party installer — and before the fake signature, which cannot work on a stock
        // device at all.
        //
        // Only the strategy that can actually run is appended; the other one — and the reason it
        // is not there — stays in `notes`, so `strategies` remains "what will be attempted".
        if selfInstalledByESign {
            notes.append("esign: skipped — this AltStore build was itself installed by ESign, and handing an .ipa to the installer that owns this container would replace the running app")
        } else if !eSignInstalled {
            notes.append("esign: skipped — ESign is not installed, so it cannot sign anything")
        } else if eSignCanReceiveFiles {
            strategies.append(.esignAutomation)
            notes.append("esign-automation: ESign accepted a file handoff before, so its import URL can be used directly")
        } else {
            strategies.append(.esignHandoff)
            notes.append("esign-handoff: ESign is installed — the .ipa is opened in it so the user signs once there; the import URL is only used after a handoff has been verified")
        }

        if fakeSignAvailable {
            strategies.append(.fakeSigned)
            notes.append("trollstore-fakesign: kept as the last resort — without the CoreTrust bypass installd answers 0xe800801c")
        } else {
            notes.append("trollstore-fakesign: skipped — ldid is not available in this process")
        }

        return InstallStrategyPlan(strategies: strategies, notes: notes)
    }
}

/// Whether a failed write to `/var/MobileDevice/ProvisioningProfiles` should fail the
/// operation or only be journaled.
///
/// Round 13: on a non-jailbroken device that directory belongs to `root`, so the write can
/// only ever answer `EPERM`/`EACCES` — and it is **not** needed for the install, because
/// installd installs the profile that travels inside the bundle
/// (`-[MIInstallableBundle _installEmbeddedProfileInBundle:]`). Treating it as a hard error
/// made `RefreshAppOperation` fail *after* signing succeeded, which looked like a signing
/// problem. Anything else (disk full, I/O error) is still a real failure.
public struct ProvisioningProfileStaging: Sendable {

    public static let directoryPath = "/var/MobileDevice/ProvisioningProfiles"

    /// `EPERM` (1) and `EACCES` (13) in `NSPOSIXErrorDomain`.
    public static let permissionDenialCodes: Set<Int> = [1, 13]

    public static let rationale = "The profile is embedded in the bundle; installd installs it during verification, so a system-wide copy is not required for the install. This directory belongs to root, which is why only AltDaemon/AltServer can write it."

    /// True when the error is a permission denial, at any depth of the underlying-error chain.
    public static func isPermissionDenial(_ error: Error, depth: Int = 0) -> Bool {
        guard depth < 5 else { return false }

        let nsError = error as NSError
        if nsError.domain == NSPOSIXErrorDomain, self.permissionDenialCodes.contains(nsError.code) {
            return true
        }
        if let underlying = nsError.userInfo[NSUnderlyingErrorKey] as? NSError {
            return self.isPermissionDenial(underlying, depth: depth + 1)
        }
        return false
    }

    /// True when this failure may be journaled and skipped instead of failing the operation.
    public static func isIgnorable(_ error: Error) -> Bool {
        self.isPermissionDenial(error)
    }
}
