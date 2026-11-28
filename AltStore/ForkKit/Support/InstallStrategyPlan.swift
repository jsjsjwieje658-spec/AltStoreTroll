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
//  1. `trollstore-helper` — when TrollStore.app/trollstorehelper exists. It signs with
//     the CoreTrust bypass, so it accepts *any* .ipa, needs no Apple ID and never expires.
//  2. `apple-signed` — when the .ipa carries `embedded.mobileprovision` (or when that could
//     not be determined: trying it costs one installd round-trip and its error code is the
//     informative one). Installd verifies a real certificate chain, installs the profile
//     from the bundle and the app runs under the ordinary developer trust.
//  3. `trollstore-fakesign` — only as the last resort, for an .ipa without a profile and
//     only when TrollStore-style signing is available. On a device without the bypass this
//     is *known* to fail with 0xe800801c; it stays in the plan so the report can say so
//     instead of silently giving up.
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
    /// `TrollStore.app/trollstorehelper install <ipa>` — ldid + CoreTrust bypass + System
    /// registration, run by TrollStore's setuid root helper.
    case trollStoreHelper = "trollstore-helper"
    /// The .ipa as AltSign produced it, handed to `LSApplicationWorkspace` with
    /// `AllowInstallLocalProvisioned`.
    case appleSigned = "apple-signed"
    /// ldid ad-hoc signing in-process, then `LSApplicationWorkspace` without the profile
    /// option. Only installd running under a CoreTrust bypass accepts this.
    case fakeSigned = "trollstore-fakesign"

    /// Value used for the `install.mode` journal note / diagnosis evidence.
    public var journalMode: String { self.rawValue }

    /// True when the .ipa must be re-signed in-process before it can be installed.
    public var needsFakesign: Bool { self == .fakeSigned }

    /// True when the install options must carry `AllowInstallLocalProvisioned`.
    public var allowsLocalProvisionedInstall: Bool { self == .appleSigned }

    public var title: String {
        switch self {
        case .trollStoreHelper:
            return "TrollStore helper (ldid + CoreTrust bypass)"
        case .appleSigned:
            return "Apple-signed bundle with its embedded profile"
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

    public init(strategies: [InstallStrategy], notes: [String] = []) {
        self.strategies = strategies
        self.notes = notes
    }

    public var isEmpty: Bool { self.strategies.isEmpty }

    /// `"trollstore-helper,apple-signed,trollstore-fakesign"`
    public var summary: String {
        self.strategies.map(\.journalMode).joined(separator: ",")
    }

    /// Builds the plan. Pure: every input is a fact the caller already observed.
    public static func plan(profile: ProvisioningProfileKnowledge,
                            helperAvailable: Bool,
                            fakeSignAvailable: Bool) -> InstallStrategyPlan {
        var strategies: [InstallStrategy] = []
        var notes: [String] = ["profile=\(profile.journalValue)",
                               "helper=" + (helperAvailable ? "present" : "missing"),
                               "fakesign=" + (fakeSignAvailable ? "available" : "unavailable")]

        if helperAvailable {
            strategies.append(.trollStoreHelper)
            notes.append("trollstore-helper: trollstorehelper found — CoreTrust bypass, no Apple ID needed")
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
