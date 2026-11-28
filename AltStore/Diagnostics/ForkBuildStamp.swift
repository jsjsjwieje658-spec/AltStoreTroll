//
//  ForkBuildStamp.swift
//  AltStore (fork: embedded AltServer)
//
//  A visible, versioned marker for "which fork build produced this report".
//
//  Why: diagnosing the Apple ID sign-in failure took a round trip because nothing in
//  an exported Diagnosis Log said which build was running — two builds that behave
//  completely differently (SRP compiled out vs. real SRP) both reported
//  `altstore.version = 2.3.3`. Every report now carries `fork.build`, so a log
//  identifies itself. Bump `identifier` whenever on-device behaviour changes.
//

import Foundation

enum ForkBuildStamp {

    /// Bump on every behavioural change. Format: date + short description.
    ///
    /// `crash-journal`: every pipeline step is journaled with fsync, stderr is captured,
    /// fatal signals are recorded and re-raised, and the Objective-C exception guard is in
    /// place. If the app still dies, the export names the step it died in.
    ///
    /// `mainthread-fakesign`: the off-main UIKit crash is fixed (the actual reason the app
    /// vanished — evidence in docs/CRASH_TRIAGE.md), and installs use the TrollStore
    /// fake-sign path so /var/MobileDevice/ProvisioningProfiles is no longer required.
    ///
    /// `appgroup-fallback`: the app no longer traps on install. `HTTPCookieStorage.altstore`
    /// force-unwrapped `Bundle.main.altstoreAppGroup`, which is nil on a TrollStore install
    /// (no app-group container), so `DownloadAppOperation.init` → `.sharedCookies` died with
    /// SIGTRAP inside `dispatch_once` (AltStore-2026-11-28-095910.ips). It now falls back to
    /// the process-wide cookie storage, and the journal captures stacks with
    /// `_Unwind_Backtrace` because `backtrace()` returned only the handler's own two frames.
    static let identifier = "2026-11-28-appgroup-fallback"

    /// `identifier` plus the bundle version, so TestFlight/CI builds stay distinguishable.
    static var description: String {
        let version = Bundle.main.object(forInfoDictionaryKey: "CFBundleVersion") as? String ?? "?"
        let shortVersion = Bundle.main.object(forInfoDictionaryKey: "CFBundleShortVersionString") as? String ?? "?"
        return "\(self.identifier) (\(shortVersion).\(version))"
    }
}
