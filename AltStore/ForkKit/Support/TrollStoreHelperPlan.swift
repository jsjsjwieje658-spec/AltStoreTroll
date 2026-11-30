//
//  TrollStoreHelperPlan.swift
//  ForkKit
//
//  How this fork gets an .ipa installed on a TrollStore device, now that it is clear
//  what was missing.
//
//  Why ldid alone was never enough (device log 2026-11-28, build 2026-11-28-fakesign-plan)
//  ------------------------------------------------------------------------------------
//  The log showed the fakesign step succeeding and installd rejecting the result anyway:
//
//      end fakesign                       (ldid -M -S<plist> /var/tmp/Fakesign-…/App.app)
//      note install mode=trollstore-fakesign file=App.ipa
//      MIInstallerErrorDomain 13 "Failed to verify code signature of …/Payload/App.app
//      : 0xe800801c (No code signature found.)"  LibMISErrorNumber=-402620388
//
//  ldid produced a *valid ad-hoc* signature — exit status 0, nothing on stderr — and
//  installd still refused it. That is correct behaviour on a stock device: an ad-hoc
//  signature has no certificate chain, so libmis/CoreTrust cannot evaluate it.
//
//  TrollStore does not stop at ldid. Its own sources say so explicitly:
//
//    * README.md: "It works because of an AMFI/CoreTrust bug where iOS does not
//      correctly verify code signatures of binaries in which there are **multiple
//      signers**" and "The binaries inside an IPA can have arbitrary entitlements,
//      fakesign them with ldid … and TrollStore will preserve the entitlements when
//      **resigning them with the fake root certificate** on installation."
//    * RootHelper/main.m, signApp():  signAdhoc(bundleMainExecutable, entitlements) for
//      every bundle → signAdhoc(appPath, nil) (ldid, recursive) → then, for **every**
//      Mach-O in the bundle, apply_coretrust_bypass().
//    * Exploits/fastPathSign/src/coretrust_bug.c: the bypass inserts a template
//      "App Store" CodeDirectory as the *first* signer, adds a CMS blob signed with a
//      **fake CA key/cert** (Templates/CADetails.h) over both CDHashes, copies the App
//      Store team id onto the real (SHA-256) CodeDirectory and clears its flags. That
//      multi-signer layout is the bug CoreTrust mis-verifies.
//    * RootHelper/main.m: "ERROR: trollstorehelper has to be run as root." — the helper
//      runs with the setuid bit TrollStore installs, and TrollStore's README adds that
//      the CoreTrust bug only yields *System*-registered apps, which is exactly what the
//      helper's default ("custom") install method registers.
//
//  Consequences for this fork — three things we cannot do from inside the app:
//    1. we run as uid mobile, so we cannot write /var/containers/Bundle/Application or
//       lsd's client truth (no System registration);
//    2. we do not ship the fake root CA key/material and no OpenSSL CMS encoder, so we
//       cannot produce a CoreTrust-acceptable signature ourselves;
//    3. the bypass has to be applied to every Mach-O *after* ldid signed the bundle.
//
//  So the plan is to let TrollStore's own setuid helper do the signing + install, and to
//  keep our in-process ldid path only as a fallback that reports a precise diagnosis
//  (`install.coretrustFakesignNotTrusted`) instead of a bare 0xe800801c.
//
//  Sources
//  -------
//  * opa334/TrollStore, README.md ("Features", "Persistence Helper"), RootHelper/main.m
//    (signApp, signAdhoc, the `install` command and its exit codes),
//    TrollStore/TSApplicationsManager.m (errorForCode: 166…185),
//    Exploits/fastPathSign/src/coretrust_bug.c (apply_coretrust_bypass).
//  * Device log 2026-11-28 (log.zip-7): journal `install`, `fakesign`,
//    `MIInstallerErrorDomain 13 / 0xe800801c`.
//

import Foundation

/// The exact `trollstorehelper install …` invocation, plus TrollStore's exit-code table.
///
/// Everything here is pure: paths in, arguments out, no process spawning. The spawning
/// lives in `TrollStoreHelperRunner` (app target), so this file also compiles on Linux and
/// is covered by `swift test`.
public struct TrollStoreHelperPlan: Equatable, Sendable {

    /// Which of TrollStore's two install methods to ask for.
    ///
    /// TrollStore's `install` command uses its **custom** method unless `installd` is
    /// passed (`RootHelper/main.m`: "use system method when specified, otherwise use
    /// custom method"). Custom copies the bundle into
    /// `/var/containers/Bundle/Application` and registers it as a **System** app, which is
    /// what makes a fake-signed app launchable; the installd method goes through
    /// `MobileInstallation` and leaves the app registered as **User**.
    public enum InstallMethod: String, Equatable, Sendable {
        case custom
        case installd
    }

    public enum PlanningError: Error, Equatable, CustomStringConvertible {
        case helperMissing(triedPaths: [String])
        case helperNotExecutable(String)
        case ipaMissing(String)

        public var description: String {
            switch self {
            case .helperMissing(let tried):
                return "TrollStore's helper (trollstorehelper) was not found; tried: " + tried.joined(separator: ", ")
            case .helperNotExecutable(let path):
                return "TrollStore's helper is not executable at \(path)"
            case .ipaMissing(let path):
                return "the .ipa to install is gone: \(path)"
            }
        }
    }

    /// Error domain used by the runner (app target) for helper failures, so the diagnosis
    /// rules can match them without importing anything app-side.
    public static let errorDomain = "io.altstore.trollstore.helper"

    /// Own error codes (negative, so they cannot collide with TrollStore's 166…185).
    public enum OwnCode: Int32 {
        case helperMissing = -101
        case launchFailed = -102
        case killedBySignal = -103
        case statusUnavailable = -104
    }

    /// File TrollStore ships next to its main executable (Makefile: `assemble_trollstore`
    /// copies `trollstorehelper` into `TrollStore.app/`).
    public static let helperFileName = "trollstorehelper"

    /// Standalone RootHelper binary name built when `TROLLSTORE_LITE` is enabled.
    public static let liteHelperFileName = "trollstorehelper_lite"

    /// CLI fallback paths where `trollstorehelper_lite` can be installed when not copied
    /// inside `TrollStoreLite.app` as `trollstorehelper`.
    public static let wellKnownCLIHelperPaths = [
        "/usr/local/bin/trollstorehelper_lite",
        "/var/jb/usr/local/bin/trollstorehelper_lite"
    ]

    /// Bundle identifiers of TrollStore itself (Shared/TSUtil.h).
    public static let bundleIdentifiers = TrollStoreEnvironment.trollStoreBundleIdentifiers

    /// Where TrollStore.app / TrollStoreLite.app ends up, depending on install style
    /// (rootful `/Applications`, TrollStoreLite `/var/jb/Applications`).
    public static let wellKnownApplicationPaths = [
        "/Applications/TrollStore.app",
        "/Applications/TrollStoreLite.app",
        "/var/jb/Applications/TrollStore.app",
        "/var/jb/Applications/TrollStoreLite.app"
    ]

    /// Containers live here; TrollStore.app is usually `<UUID>/TrollStore.app`, while
    /// Dopamine-roothide places TrollStoreLite inside `.jbroot-<16hex>/Applications/TrollStoreLite.app`.
    public static let applicationContainerRoot = "/var/containers/Bundle/Application"

    /// True when `name` matches Dopamine-roothide's randomized jailbreak root prefix
    /// (`.jbroot-` followed by 16 hexadecimal digits).
    public static func isRoothideJailbreakRootDirectoryName(_ name: String) -> Bool {
        let prefix = ".jbroot-"
        guard name.hasPrefix(prefix) else { return false }
        let suffix = name.dropFirst(prefix.count)
        guard suffix.count == 16 else { return false }
        return suffix.allSatisfy { char in
            ("0"..."9").contains(char) || ("a"..."f").contains(char) || ("A"..."F").contains(char)
        }
    }

    public let helperURL: URL
    public let ipaURL: URL
    public let method: InstallMethod
    public let force: Bool

    /// argv, argv[0] included.
    public let arguments: [String]

    public init(helperURL: URL,
                ipaURL: URL,
                method: InstallMethod = .custom,
                force: Bool = false,
                fileExists: (String) -> Bool = { FileManager.default.fileExists(atPath: $0) },
                isExecutable: (String) -> Bool = { FileManager.default.isExecutableFile(atPath: $0) }) throws
    {
        guard fileExists(ipaURL.path) else { throw PlanningError.ipaMissing(ipaURL.path) }
        guard fileExists(helperURL.path) else { throw PlanningError.helperMissing(triedPaths: [helperURL.path]) }
        guard isExecutable(helperURL.path) else { throw PlanningError.helperNotExecutable(helperURL.path) }

        self.helperURL = helperURL
        self.ipaURL = ipaURL
        self.method = method
        self.force = force

        var arguments = [Self.helperFileName, "install"]
        if force {
            // `force` skips TrollStore's "same identifier, different app name" refusal
            // (error 171 in TSApplicationsManager.errorForCode:).
            arguments.append("force")
        }
        if method == .installd {
            arguments.append("installd")
        }
        // The helper takes the .ipa as the *last* argument (`args.lastObject`).
        arguments.append(ipaURL.path)
        self.arguments = arguments
    }

    /// Every place a helper could live, in the order the runner should probe them.
    ///
    /// `applicationBundlePaths` is whatever the caller discovered (typically
    /// `<container>/TrollStore.app` for each UUID under `applicationContainerRoot`).
    public static func candidateHelperPaths(applicationBundlePaths: [String]) -> [String] {
        var paths: [String] = []

        for bundlePath in applicationBundlePaths + self.wellKnownApplicationPaths {
            let candidate = URL(fileURLWithPath: bundlePath, isDirectory: true)
                .appendingPathComponent(self.helperFileName)
                .path

            if !paths.contains(candidate) {
                paths.append(candidate)
            }
        }

        return paths
    }

    /// Extended discovery list including `trollstorehelper_lite` inside app bundles and CLI
    /// `usr/local/bin` prefixes (preserving `candidateHelperPaths` order first).
    public static func allCandidateHelperPaths(applicationBundlePaths: [String],
                                               roothideRootPaths: [String] = []) -> [String] {
        var paths = self.candidateHelperPaths(applicationBundlePaths: applicationBundlePaths)

        for bundlePath in applicationBundlePaths + self.wellKnownApplicationPaths {
            let candidate = URL(fileURLWithPath: bundlePath, isDirectory: true)
                .appendingPathComponent(self.liteHelperFileName)
                .path
            if !paths.contains(candidate) {
                paths.append(candidate)
            }
        }

        for cliPath in self.wellKnownCLIHelperPaths {
            if !paths.contains(cliPath) {
                paths.append(cliPath)
            }
        }

        for root in roothideRootPaths where !root.isEmpty {
            let cliPath = URL(fileURLWithPath: root, isDirectory: true)
                .appendingPathComponent("usr/local/bin/\(self.liteHelperFileName)")
                .path
            if !paths.contains(cliPath) {
                paths.append(cliPath)
            }
        }

        return paths
    }

    /// True when an `Info.plist` belongs to TrollStore (used when scanning containers).
    public static func isTrollStoreApp(infoPlist: [String: Any]) -> Bool {
        guard let identifier = infoPlist["CFBundleIdentifier"] as? String else { return false }
        return self.bundleIdentifiers.contains { $0.caseInsensitiveCompare(identifier) == .orderedSame }
    }

    /// Journal line: the arguments actually handed to the helper.
    public var journalDescription: String {
        self.arguments.dropFirst().joined(separator: " ")
    }

    public var isInstalldMethod: Bool { self.method == .installd }

    // MARK: Exit codes

    /// What a helper exit status means, using TrollStore's own table
    /// (`TSApplicationsManager errorForCode:`) plus the helper's argument/root errors.
    ///
    /// These are reported verbatim in the diagnosis so a failed install no longer looks
    /// like "the app is broken" when the real cause is, for example, "ldid is not
    /// installed in TrollStore's settings" (173) or "the main binary is encrypted" (180).
    public static func meaning(ofExitCode code: Int32) -> String {
        switch code {
        case 0:
            return "the helper reported success"

        // trollstorehelper's own returns (RootHelper/main.m).
        case -1:
            return "trollstorehelper refused to run: it must run as root (it is normally setuid "
                + "root inside TrollStore.app), or no command was given"
        case -3:
            return "trollstorehelper was given an incomplete command line"

        // TrollStore's TSApplicationsManager.errorForCode: table.
        case 166: return "The IPA file does not exist or is not accessible."
        case 167: return "The IPA file does not appear to contain an app."
        case 168: return "Failed to extract IPA file."
        case 169: return "Failed to extract update tar file."
        case 170: return "Failed to create container for app bundle."
        case 171: return "An app with the same identifier but a different name is already installed "
            + "(use force to override)."
        case 172: return "The app does not contain an Info.plist file."
        case 173: return "The app is not signed with a fake CoreTrust certificate and ldid is not "
            + "installed inside TrollStore.app. Install ldid in TrollStore's settings tab and retry."
        case 174: return "The app's main executable does not exist."
        case 175: return "Failed to sign the app: ldid returned a non-zero status code."
        case 176: return "The app's Info.plist is missing required values."
        case 177: return "Failed to mark the app as a TrollStore app."
        case 178: return "Failed to copy the app bundle."
        case 179: return "The app has the same identifier as a system app; installing it is refused "
            + "to protect the device."
        case 180: return "The app's main binary is encrypted (FairPlay), so the CoreTrust bypass "
            + "cannot be applied. Install a decrypted build."
        case 181: return "Failed to add the app to the icon cache."
        case 182: return "The app was installed but needs developer mode to run. Reboot and turn "
            + "developer mode on."
        case 183: return "Failed to enable developer mode."
        case 184: return "The app was installed, but it contains additional encrypted binaries "
            + "(extensions, plugins, frameworks); parts of it may not work."
        case 185: return "Failed to sign the app: the CoreTrust bypass returned a non-zero status."

        default:
            return "The helper returned an undocumented status (\(code))."
        }
    }

    /// TrollStore's informational statuses: the install *succeeded*, but something needs
    /// the user's attention (developer mode, partial encryption).
    public static func isWarningExitCode(_ code: Int32) -> Bool {
        code == 182 || code == 184
    }
}
