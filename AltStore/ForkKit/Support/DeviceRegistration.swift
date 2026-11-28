//
//  DeviceRegistration.swift
//  AltStore (fork: embedded AltServer)
//
//  Deciding whether this iPhone is registered with the developer team.
//
//  AltStore's sign-in pipeline registers the device as its fourth step and treats any
//  failure there as fatal, which is how the 2026-11-28 device log ended:
//
//      Authenticated for fetching App IDs with result:
//      failure(Error Domain=AltStore.AppleDeveloperError Code=3006
//              "This device is already registered with this team.")
//
//  Apple returned 3006 ("already exists") from `ios/addDevice.action` because the device
//  had been registered by an earlier attempt seconds before — `ios/listDevices.action`
//  simply had not caught up yet (Apple's device list is eventually consistent, and it also
//  only returns devices the team created through the same portal path). The device being
//  registered is precisely the state signing needs, so refusing to continue there throws
//  away a successful Apple ID login for no reason.
//
//  The decision is pure so it can be tested on Linux.
//

import Foundation

public enum DeviceRegistrationOutcome: Equatable, Sendable {

    /// Apple lists this hardware UDID (compared normalised). Use the identifier Apple
    /// returned, not ours.
    case found(identifier: String)

    /// Apple answered 3006: the UDID is registered even though the list did not show it.
    /// Continue with the UDID we have.
    case alreadyRegistered

    /// Not registered and Apple said nothing about it — register it.
    case notRegistered

    /// A different failure; sign-in must surface it.
    case failed(domain: String, code: Int, description: String)
}

public enum DeviceRegistration {

    /// `addDevice` reports a duplicate as resultCode 35, which AltSign maps to
    /// `ALTAppleAPIErrorDeviceAlreadyRegistered` (3006).
    public static let alreadyRegisteredCode = 3006

    /// UDIDs are 40 hex characters; Apple stores them upper-cased, and some sources
    /// (pairing records) hand them out with separators. Compare in one canonical form.
    public static func normalize(_ identifier: String) -> String {
        let upper = identifier.uppercased()
        let stripped = upper.filter { $0.isHexDigit }
        return stripped.isEmpty ? upper.trimmingCharacters(in: .whitespacesAndNewlines) : stripped
    }

    /// - Parameters:
    ///   - udid: the hardware UDID this app wants registered.
    ///   - listedIdentifiers: `deviceNumber` of every device `listDevices` returned.
    ///   - errorDomain/errorCode/errorDescription: the `addDevice` result, when the list
    ///     did not contain the device and a registration was attempted.
    public static func outcome(udid: String,
                               listedIdentifiers: [String],
                               errorDomain: String? = nil,
                               errorCode: Int? = nil,
                               errorDescription: String = "") -> DeviceRegistrationOutcome {
        let wanted = normalize(udid)
        if let match = listedIdentifiers.first(where: { normalize($0) == wanted && !wanted.isEmpty }) {
            return .found(identifier: match)
        }

        guard let code = errorCode else { return .notRegistered }

        if code == alreadyRegisteredCode,
           (errorDomain.map(AltSignAppleAPIErrorCode.isAltSignDomain) ?? true) {
            return .alreadyRegistered
        }

        return .failed(domain: errorDomain ?? "unknown", code: code, description: errorDescription)
    }
}
