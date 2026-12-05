//
//  LiveContainerInterop.swift
//  ForkKit
//
//  The contract between this fork and LiveContainer, written down as code so both the
//  exporter and the tests agree on it.
//
//  Why (round 14, log.zip-9)
//  -------------------------
//  LiveContainer is installed through this fork and then reports "certificate not found",
//  and the user's "Import Certificate from AltStore" button does nothing at all:
//
//  * LiveContainer asks *another app* for the signing certificate. Its Settings button only
//    exists when it can see a store (`LCUtils.store()`), and the standalone import path
//    (`LCSettingsView.importCertificateFromSideStore`) reads **keychain items** with
//    `kSecAttrService = "com.kdt.livecontainer"`, accounts `signingCertificate` and
//    `signingCertificatePassword` — items written by the LiveContainer build that has
//    SideStore *inside* it, not by an external store.
//  * For an external store the documented workflow is the manual one: the store exports a
//    password-protected `.p12`, and LiveContainer's `importCertificate()` reads that file
//    (`Data(contentsOf:)`), validates it with `ZSigner.getTeamIdWithCert`, then stores it in
//    the **app group** user defaults as `LCCertificateData` / `LCCertificatePassword` /
//    `LCCertificateUpdateDate` (`LCSharedUtils.appGroupID`,
//    `LCSharedUtils.certificatePassword`).
//  * That app group is `group.com.rileytestut.AltStore.<teamID>` (or
//    `group.com.SideStore.SideStore.<teamID>`), see `LCSharedUtils.appGroupID` and
//    `entitlements.xml` of LiveContainer (`$(APP_GROUP_SIDESTORE)`, `$(APP_GROUP_ALTSTORE)`).
//
//  This fork has **no app group of its own** (log.zip-9: `appgroup.container = absent`), so
//  it cannot use `containerURLForSecurityApplicationGroupIdentifier:`. It runs with
//  `no-sandbox` + `platform-application` though, and app-group containers live under
//  `/private/var/mobile/Containers/Shared/AppGroup/<UUID>` owned by `mobile` — the same uid
//  this app runs as. So the bridge is: locate the container by its metadata identifier, then
//  write the same defaults LiveContainer reads.
//

import Foundation

public struct LiveContainerInterop: Sendable {

    // MARK: What LiveContainer reads

    /// `LCUtils.m` → `[nud objectForKey:@"LCCertificateData"]` (the `.p12` bytes).
    public static let certificateDataKey = "LCCertificateData"
    /// `LCUtils.m` → `LCCertificatePassword`.
    public static let certificatePasswordKey = "LCCertificatePassword"
    /// `LCSettingsView.importCertificate()` → `LCCertificateUpdateDate`.
    public static let certificateUpdateDateKey = "LCCertificateUpdateDate"
    /// Cached app-group identifier, written by LiveContainer after a successful import.
    public static let cachedAppGroupKey = "LCAppGroupID"

    public static let liveContainerBundleIdentifiers = ["com.kdt.livecontainer", "com.SideStore.SideStore"]

    /// App groups LiveContainer tries, in order (`LCSharedUtils.appGroupID`). Apple prefixes
    /// app groups with the team on free accounts, hence the `.<teamID>` suffix.
    public static func appGroupIdentifiers(teamIdentifier: String?) -> [String] {
        let bases = ["group.com.rileytestut.AltStore", "group.com.SideStore.SideStore"]
        guard let teamIdentifier = teamIdentifier, !teamIdentifier.isEmpty else { return bases }
        return bases.map { $0 + "." + teamIdentifier }
    }

    /// `NSUserDefaults(suiteName:)` stores a plist named after the suite inside the group
    /// container: `<container>/Library/Preferences/<groupID>.plist`.
    public static func defaultsPlistURL(groupContainer: URL, groupIdentifier: String) -> URL {
        groupContainer
            .appendingPathComponent("Library", isDirectory: true)
            .appendingPathComponent("Preferences", isDirectory: true)
            .appendingPathComponent(groupIdentifier + ".plist")
    }

    /// Where an exported certificate file is written inside this app's Documents directory.
    /// `.p12` so LiveContainer's file importer (`types: [.p12]`) accepts it.
    public static func exportedCertificateFileName(bundleIdentifier: String, date: Date = Date()) -> String {
        let formatter = DateFormatter()
        formatter.locale = Locale(identifier: "en_US_POSIX")
        formatter.dateFormat = "yyyy-MM-dd-HHmm"
        let safeBundleIdentifier = bundleIdentifier.replacingOccurrences(of: "/", with: "-")
        return "\(safeBundleIdentifier)-certificate-\(formatter.string(from: date)).p12"
    }

    // MARK: What the user is told

    /// Steps shown in the export sheet. Kept here so the UI and the report cannot drift.
    public static let manualImportSteps: [String] = [
        "Tap Share and save the .p12 to Files (or copy it to the iPhone).",
        "Open LiveContainer → Settings → Import Certificate.",
        "Choose the saved .p12 and enter the password you set in AltStore.",
        "LiveContainer → Settings → JIT-Less Mode Diagnose → Test, and expect “JIT-Less Mode Test Passed”."
    ]

    /// Why the one-tap hand-off can fail even after the file is written.
    public static let appGroupHandoffCaveat =
        "LiveContainer normally reads the certificate from the shared app group "
        + "group.com.rileytestut.AltStore.<teamID>. This fork has no app group of its own, so it "
        + "writes that group's defaults directly (it runs as uid mobile with no-sandbox). If "
        + "LiveContainer still says “certificate not found”, use the manual .p12 import — that path "
        + "needs no entitlement at all."

    /// True when a password is strong enough to be worth writing into a `.p12` that will be
    /// copied around. LiveContainer passes it to `ZSigner` unchanged.
    public static func isAcceptablePassword(_ password: String) -> Bool {
        password.count >= 4
    }
}
