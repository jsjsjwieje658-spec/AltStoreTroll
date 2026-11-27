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
    static let identifier = "2026-11-27-device-udid-hardware"

    /// `identifier` plus the bundle version, so TestFlight/CI builds stay distinguishable.
    static var description: String {
        let version = Bundle.main.object(forInfoDictionaryKey: "CFBundleVersion") as? String ?? "?"
        let shortVersion = Bundle.main.object(forInfoDictionaryKey: "CFBundleShortVersionString") as? String ?? "?"
        return "\(self.identifier) (\(shortVersion).\(version))"
    }
}
