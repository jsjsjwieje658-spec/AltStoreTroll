//
//  DeviceUDID.swift
//  AltStore (fork: embedded AltServer)
//
//  Validation for the device identifier AltStore signs provisioning profiles for.
//
//  Why this file exists
//  --------------------
//  AltStore is built as a *Mac* app: AltServer writes the connected iPhone's UDID
//  into `ALTDeviceID` in the app's Info.plist while installing. Upstream therefore
//  ships a real UDID in the repository, and an on-device build inherits it:
//
//      AltStore/Info.plist → ALTDeviceID = 00008120-001270DA119B401E   (Riley Testut's iPhone)
//
//  That value is what `AuthenticationOperation` registers with Apple and what the
//  per-team provisioning profile lists in `ProvisionedDevices`. Apple issues the
//  profile for *that* device, and installd on this iPhone then rejects the install
//  with 0xE8008015 ("no valid provisioning profile") because its own hardware UDID
//  is not in the list. Both symptoms the fork shipped with — "cannot install the
//  .ipa" and "refresh does nothing" — come from here: the profile is valid, it is
//  just valid for somebody else's phone.
//
//  The rules below live in ForkKit so they are unit tested on every platform.
//

import Foundation

/// Where a UDID value came from. Only hardware-backed sources can satisfy installd.
public enum DeviceUDIDSource: String, CaseIterable {
    /// Typed in by the user (Settings → Device).
    case manualOverride = "manual-override"
    /// `MGCopyAnswer("UniqueDeviceID")` — the real hardware UDID, gated by the
    /// `com.apple.private.MobileGestalt.AllowedProtectedKeys` entitlement.
    case mobileGestalt = "mobilegestalt"
    /// A pairing record under /var/lib/lockdown (present when the device has been
    /// paired, or on jailbroken devices).
    case pairingRecord = "pairing-record"
    /// `ALTDeviceID` in Info.plist — written by whoever installed the app, and the
    /// upstream placeholder unless someone replaced it.
    case infoPlist = "info-plist"

    /// True when the value must be this device's own hardware identifier.
    public var isHardwareBacked: Bool {
        switch self {
        case .manualOverride, .mobileGestalt, .pairingRecord: return true
        case .infoPlist: return false
        }
    }

    public var isTrustworthy: Bool {
        return self != .infoPlist
    }
}

public enum DeviceUDID {

    /// The Info.plist key AltServer writes when installing AltStore onto a device.
    public static let infoPlistKey = "ALTDeviceID"

    /// UDIDs baked into upstream AltStore's Info.plist. Signing for any of these
    /// produces a profile this device can never install.
    public static let upstreamPlaceholders: Set<String> = [
        "00008120-001270DA119B401E"      // rileytestut/AltStore, AltStore/Info.plist
    ]

    /// Trims, upper-cases and validates; returns nil when the value cannot be a UDID.
    public static func normalize(_ raw: String?) -> String? {
        guard let raw = raw else { return nil }

        let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines).uppercased()
        guard isValid(trimmed) else { return nil }

        return trimmed
    }

    /// Accepts the two shapes Apple uses:
    ///   * A12+ devices: `00008120-001270DA119B401E` (8 hex, dash, 16 hex)
    ///   * older devices: 40 hex characters, no dash
    public static func isValid(_ value: String) -> Bool {
        guard !value.isEmpty else { return false }

        let characters = Array(value)
        if value.contains("-") {
            guard characters.count == 25 else { return false }

            for (index, character) in characters.enumerated() {
                if index == 8 {
                    guard character == "-" else { return false }
                } else {
                    guard isHexDigit(character) else { return false }
                }
            }

            return true
        }

        guard characters.count == 40 else { return false }
        return characters.allSatisfy(isHexDigit)
    }

    /// True for the identifiers shipped in upstream AltStore — never a real device.
    public static func isPlaceholder(_ value: String?) -> Bool {
        guard let normalized = normalize(value) else { return false }
        return upstreamPlaceholders.contains(normalized)
    }

    /// True when a value can be registered with Apple *and* satisfy installd.
    ///
    /// The source does not matter here beyond the placeholder check: an Info.plist
    /// value is legitimate when it really is this device's UDID (AltServer/our build
    /// script can write it), it is just not *verifiable*. `isVerified` says which.
    public static func isUsable(_ value: String?, source: DeviceUDIDSource?) -> Bool {
        guard let normalized = normalize(value) else { return false }
        guard !upstreamPlaceholders.contains(normalized) else { return false }
        return source != nil
    }

    private static func isHexDigit(_ character: Character) -> Bool {
        switch character {
        case "0"..."9", "A"..."F": return true
        default: return false
        }
    }
}
