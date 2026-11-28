//
//  SigningAccountSnapshot.swift
//  ForkKit
//
//  Everything the new Settings → Account / Certificates screens show, as a value type that
//  can be computed, formatted and unit tested without a device, a network or AltSign.
//
//  Why this exists (round 14)
//  -------------------------
//  After round 13 installs finally work (`plan=apple-signed` in log.zip-9), the remaining
//  questions are about the *account*: how many certificates and App IDs the Apple ID has
//  used, when the signing materials expire, which device is registered, and which
//  certificate should be revoked to free a slot. AltStore keeps the answers behind four
//  different `ALTAppleAPI` calls and a keychain blob, so the fork had no single place that
//  could say "2 of 2 certificates, 7 App IDs, expires in 6 days".
//
//  The struct is deliberately transport-free: `SigningAccountViewController` fills it from
//  ALTTeam/ALTCertificate/ALTDevice/ALTAppID and this file owns every derived number and
//  every sentence, so the wording is testable.
//

import Foundation

/// One certificate the Apple ID has on Apple's side (`ALTCertificate`).
public struct SigningCertificateSummary: Equatable, Codable, Sendable {

    /// `ALTCertificate.name` — "iPhone Developer: someone@example.com (XXXXXXXXXX)".
    public var name: String
    /// `ALTCertificate.serialNumber` — 40 hex characters, the only stable identifier.
    public var serialNumber: String
    /// `ALTCertificate.machineName` / `machineIdentifier` when Apple returns them.
    public var machineName: String?
    /// True when this is the certificate AltStore signs with right now (keychain copy).
    public var isActive: Bool
    /// Round 15: certificates expire after a year, and "more detail" should be able to say when.
    /// Optional so snapshots written by round 14 still decode.
    public var expirationDate: Date?

    public init(name: String, serialNumber: String, machineName: String? = nil, isActive: Bool = false, expirationDate: Date? = nil) {
        self.name = name
        self.serialNumber = serialNumber
        self.machineName = machineName
        self.isActive = isActive
        self.expirationDate = expirationDate
    }

    /// Short serial for the row subtitle: first 8 characters.
    public var shortSerialNumber: String {
        String(self.serialNumber.prefix(8))
    }

    /// "iPhone Developer: someone@example.com" — the name without the trailing serial Apple
    /// appends inside parentheses.
    public var displayName: String {
        guard let range = self.name.range(of: " (", options: .backwards) else { return self.name }
        return String(self.name[self.name.startIndex..<range.lowerBound])
    }
}

/// One registered device (`ALTDevice`).
public struct SigningDeviceSummary: Equatable, Codable, Sendable {
    public var name: String
    public var identifier: String
    /// "iPhone" / "iPad" / "Apple TV" — `ALTDeviceType.osName`.
    public var typeName: String
    /// True when this is the device the app is running on.
    public var isThisDevice: Bool

    public init(name: String, identifier: String, typeName: String, isThisDevice: Bool = false) {
        self.name = name
        self.identifier = identifier
        self.typeName = typeName
        self.isThisDevice = isThisDevice
    }
}

/// One App ID (`ALTAppID`).
public struct SigningAppIDSummary: Equatable, Codable, Sendable {
    public var name: String
    public var bundleIdentifier: String
    public var expirationDate: Date?

    public init(name: String, bundleIdentifier: String, expirationDate: Date? = nil) {
        self.name = name
        self.bundleIdentifier = bundleIdentifier
        self.expirationDate = expirationDate
    }
}

/// A profile that is currently installed/embedded, so the screen can show the earliest
/// expiry (the thing that forces a refresh every 7 days on a free account).
public struct SigningProfileSummary: Equatable, Codable, Sendable {
    public var bundleIdentifier: String
    public var name: String
    public var expirationDate: Date
    public var deviceIDs: [String]

    public init(bundleIdentifier: String, name: String, expirationDate: Date, deviceIDs: [String] = []) {
        self.bundleIdentifier = bundleIdentifier
        self.name = name
        self.expirationDate = expirationDate
        self.deviceIDs = deviceIDs
    }
}

/// A complete picture of the signed-in Apple ID, as shown in Settings.
public struct SigningAccountSnapshot: Equatable, Codable, Sendable {

    public var appleIDEmail: String?
    public var teamName: String?
    public var teamIdentifier: String?
    /// `ALTTeam.type` — `.free` or `.paid`.
    public var isFreeAccount: Bool

    public var certificates: [SigningCertificateSummary]
    public var devices: [SigningDeviceSummary]
    public var appIDs: [SigningAppIDSummary]
    public var profiles: [SigningProfileSummary]

    /// When these numbers were fetched. Apple's lists change, so the screen says how old it is.
    public var capturedAt: Date
    /// The error that prevented a fresh fetch, if any (the screen then shows cached numbers).
    public var lastErrorDescription: String?

    public init(appleIDEmail: String? = nil,
                teamName: String? = nil,
                teamIdentifier: String? = nil,
                isFreeAccount: Bool = true,
                certificates: [SigningCertificateSummary] = [],
                devices: [SigningDeviceSummary] = [],
                appIDs: [SigningAppIDSummary] = [],
                profiles: [SigningProfileSummary] = [],
                capturedAt: Date = Date(),
                lastErrorDescription: String? = nil)
    {
        self.appleIDEmail = appleIDEmail
        self.teamName = teamName
        self.teamIdentifier = teamIdentifier
        self.isFreeAccount = isFreeAccount
        self.certificates = certificates
        self.devices = devices
        self.appIDs = appIDs
        self.profiles = profiles
        self.capturedAt = capturedAt
        self.lastErrorDescription = lastErrorDescription
    }

    // MARK: Limits Apple applies to free accounts

    /// Apple allows a free team 2 iOS development certificates; the third has to revoke one.
    /// Source: Apple Developer "Free provisioning" + AltStore's own limit handling
    /// (`Team.maximumFreeCertificates`, `Team.maximumFreeAppIDs`).
    public static let freeCertificateLimit = 2
    /// `Team.maximumFreeAppIDs` in this fork (AltStoreCore).
    public static let freeAppIDLimit = 10
    /// The signing profile lifetime of a free team (7 days), used for "expires in" copy.
    public static let freeProfileLifetime: TimeInterval = 7 * 24 * 60 * 60

    // MARK: Derived values

    public var activeCertificate: SigningCertificateSummary? {
        self.certificates.first(where: \.isActive) ?? self.certificates.first
    }

    public var certificateCountDescription: String {
        "\(self.certificates.count)/\(Self.freeCertificateLimit)"
    }

    public var appIDCountDescription: String {
        "\(self.appIDs.count)/\(Self.freeAppIDLimit)"
    }

    /// The soonest-expiring thing the user has to care about: a profile, or else an App ID.
    public var earliestExpiration: (date: Date, what: String)? {
        var candidates: [(Date, String)] = self.profiles.map { ($0.expirationDate, "Profile for \($0.bundleIdentifier)") }
        candidates += self.appIDs.compactMap { appID in appID.expirationDate.map { ($0, "App ID \(appID.bundleIdentifier)") } }
        guard let earliest = candidates.min(by: { $0.0 < $1.0 }) else { return nil }
        return (earliest.0, earliest.1)
    }

    /// "expires in 6 days (2026-12-05 09:14)" / "expired 2 days ago".
    public func expirationDescription(for date: Date, now: Date = Date()) -> String {
        let formatter = DateFormatter()
        formatter.dateStyle = .medium
        formatter.timeStyle = .short
        let absolute = formatter.string(from: date)

        let interval = date.timeIntervalSince(now)
        let days = Int((abs(interval) / 86_400).rounded(.down))
        if interval <= 0 {
            return "expired \(days == 0 ? "today" : "\(days) day(s) ago") (\(absolute))"
        }
        if interval < 86_400 {
            let hours = Int((interval / 3_600).rounded(.down))
            return "expires in \(max(1, hours)) hour(s) (\(absolute))"
        }
        return "expires in \(days) day(s) (\(absolute))"
    }

    /// Lines for the Settings row subtitle — deliberately short.
    public func settingsRowDetail(now: Date = Date()) -> String {
        var parts: [String] = []
        if let teamName = self.teamName { parts.append(teamName) }
        parts.append("certs \(self.certificateCountDescription)")
        if let (date, _) = self.earliestExpiration {
            parts.append(self.expirationDescription(for: date, now: now))
        }
        return parts.joined(separator: " · ")
    }

    /// Warnings shown at the top of the Account screen. Empty when everything is healthy.
    public func warnings(now: Date = Date()) -> [String] {
        var warnings: [String] = []

        if self.isFreeAccount, self.certificates.count >= Self.freeCertificateLimit {
            warnings.append("Your Apple ID is using both free-account certificate slots (\(self.certificates.count)/\(Self.freeCertificateLimit)). Creating another certificate revokes one of these — that is why AltStore asks before signing in again.")
        }

        if self.isFreeAccount, self.appIDs.count >= Self.freeAppIDLimit {
            warnings.append("All \(Self.freeAppIDLimit) free App IDs are in use (\(self.appIDs.count)). Installing another app needs Apple to expire an unused App ID first.")
        }

        if let (date, what) = self.earliestExpiration {
            let remaining = date.timeIntervalSince(now)
            if remaining <= 0 {
                warnings.append("\(what) has already expired — refresh it to keep the app launchable.")
            } else if remaining < 2 * 86_400 {
                warnings.append("\(what) \(self.expirationDescription(for: date, now: now)) — refresh within \(Int(remaining / 3_600)) hours.")
            }
        }

        if self.devices.isEmpty {
            warnings.append("No device is registered for this Apple ID, so no profile can cover this iPhone. Sign out and back in so the hardware UDID is registered.")
        } else if !self.devices.contains(where: \.isThisDevice) {
            warnings.append("This iPhone is not in the registered device list — installs will fail with 0xE8008015 until it is registered.")
        }

        if let error = self.lastErrorDescription {
            warnings.append("Showing the last saved numbers: \(error)")
        }

        return warnings
    }

    /// Rows for the "Account" section of the screen.
    public func accountRows(now: Date = Date()) -> [(title: String, value: String)] {
        var rows: [(String, String)] = []
        rows.append(("Apple ID", self.appleIDEmail ?? "not signed in"))
        rows.append(("Team", [self.teamName, self.teamIdentifier].compactMap { $0 }.joined(separator: " · ")))
        rows.append(("Account type", self.isFreeAccount ? "free (7-day profiles)" : "paid"))
        rows.append(("Registered devices", "\(self.devices.count)"))
        rows.append(("App IDs", self.appIDCountDescription))
        rows.append(("Certificates", self.certificateCountDescription))
        if let (date, what) = self.earliestExpiration {
            rows.append(("Earliest expiry", "\(what) — \(self.expirationDescription(for: date, now: now))"))
        }
        return rows
    }
}

/// Persists the last snapshot so the screen can open instantly (and offline).
public struct SigningAccountSnapshotStore: Sendable {

    public static let defaultsKey = "io.altstore.fork.signingAccountSnapshot.v1"

    private let defaults: UserDefaults

    public init(defaults: UserDefaults = .standard) {
        self.defaults = defaults
    }

    public func save(_ snapshot: SigningAccountSnapshot) {
        guard let data = try? JSONEncoder().encode(snapshot) else { return }
        self.defaults.set(data, forKey: Self.defaultsKey)
    }

    public func load() -> SigningAccountSnapshot? {
        guard let data = self.defaults.data(forKey: Self.defaultsKey) else { return nil }
        return try? JSONDecoder().decode(SigningAccountSnapshot.self, from: data)
    }

    public func clear() {
        self.defaults.removeObject(forKey: Self.defaultsKey)
    }
}
