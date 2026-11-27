//
//  AltStoreBundleIdentifier.swift
//  AltStoreForkKit
//
//  Which bundle identifiers belong to AltStore itself.
//
//  This matters a lot at runtime: when the embedded server installs/refreshes
//  AltStore *itself*, the process that is doing the installing is the one being
//  replaced. That has to be detected reliably (stage the .ipa, reply 1.0, install
//  after a delay) instead of attempting a normal in-process install.
//
//  The identifier is not a single constant, because AltStore ships in several
//  shapes:
//    * io.altstore.AltStore            – the Xcode project / TrollStore build
//    * com.rileytestut.AltStore        – official distribution
//    * com.<TEAMID>.io.altstore.AltStore / com.<TEAMID>.com.rileytestut.AltStore
//                                      – re-signed by a free developer account
//    * …plus ".AltWidget"/".AltXPC"/".AltBackup" app extensions
//
//  It lives in ForkKit (pure Swift, no UIKit) so the matching rules are covered by
//  unit tests that run on every platform, not just on-device.
//

import Foundation

public enum AltStoreBundleIdentifier {
    /// Canonical identifiers AltStore has shipped under.
    public static let canonicalIdentifiers: [String] = [
        "io.altstore.AltStore",
        "com.rileytestut.AltStore",
    ]

    /// `/usr/lib/executable` style team prefixes are exactly 10 uppercase
    /// alphanumerics; anything else is not a re-sign prefix.
    static func isTeamIdentifier(_ value: String) -> Bool {
        guard value.count == 10 else { return false }

        let allowed = CharacterSet.uppercaseLetters.union(CharacterSet.decimalDigits)
        return value.unicodeScalars.allSatisfy { allowed.contains($0) }
    }

    /// True for AltStore itself and its embedded app extensions, false for
    /// look-alike apps (e.g. `com.example.io.altstore.AltStore`).
    public static func isAltStore(_ bundleIdentifier: String) -> Bool {
        for canonical in self.canonicalIdentifiers {
            if bundleIdentifier == canonical || bundleIdentifier.hasPrefix(canonical + ".") {
                return true
            }
        }

        // Re-signed variant: com.<TEAMID>.<canonical>[.suffix]
        let components = bundleIdentifier.split(separator: ".", omittingEmptySubsequences: false)
        guard components.count >= 4, components[0] == "com", isTeamIdentifier(String(components[1])) else {
            return false
        }

        let remainder = components.dropFirst(2).joined(separator: ".")
        for canonical in self.canonicalIdentifiers {
            if remainder == canonical || remainder.hasPrefix(canonical + ".") {
                return true
            }
        }

        return false
    }

    /// The identifier of the running app, if it is AltStore.
    public static func isRunningAltStore(bundleIdentifier: String? = Bundle.main.bundleIdentifier) -> Bool {
        guard let bundleIdentifier else { return false }
        return isAltStore(bundleIdentifier)
    }
}
