//
//  SigningContextReport.swift
//  AltStore (fork: embedded AltServer)
//
//  What the resign step needs, and which of those things is missing.
//
//  Why: `ResignAppOperation` and `FetchProvisioningProfilesOperation` both bail out with
//  `OperationError.invalidParameters` ("Invalid parameters.", code 1008) when a value in the
//  operation context is nil. That message names nothing, so the diagnosis report for the
//  "sideload an .ipa from Files" attempt in log 6 read
//
//      Install failed for LiveContainer: Unclassified failure
//      [installation/AltStore.OperationError 1008]
//
//  and the journal only showed `FetchProvisioningProfiles begin/end` in 0 ms followed by
//  `ResignApp begin/end` in 0 ms — the failure was visible, the reason was not. This type
//  turns "something in the context is nil" into "team and certificate are nil".
//

import Foundation

public struct SigningContextReport: Equatable, CustomStringConvertible {

    /// Error domain used when the context is incomplete, so the diagnosis rules can match it
    /// instead of falling back to "unclassified".
    public static let errorDomain = "io.altstore.fork.SigningContext"

    public let hasApp: Bool
    public let hasTeam: Bool
    public let hasSession: Bool
    public let hasCertificate: Bool
    public let hasProvisioningProfiles: Bool

    public init(hasApp: Bool,
                hasTeam: Bool,
                hasSession: Bool,
                hasCertificate: Bool,
                hasProvisioningProfiles: Bool)
    {
        self.hasApp = hasApp
        self.hasTeam = hasTeam
        self.hasSession = hasSession
        self.hasCertificate = hasCertificate
        self.hasProvisioningProfiles = hasProvisioningProfiles
    }

    /// Names of the missing values, in the order the resign step needs them.
    public var missing: [String] {
        var missing: [String] = []
        if !self.hasApp { missing.append("app bundle") }
        if !self.hasSession { missing.append("session") }
        if !self.hasTeam { missing.append("team") }
        if !self.hasCertificate { missing.append("certificate") }
        if !self.hasProvisioningProfiles { missing.append("provisioning profiles") }
        return missing
    }

    public var isComplete: Bool { self.missing.isEmpty }

    /// One line for the journal and the diagnosis evidence.
    public var description: String {
        let present = [
            "app=\(self.hasApp ? "yes" : "no")",
            "session=\(self.hasSession ? "yes" : "no")",
            "team=\(self.hasTeam ? "yes" : "no")",
            "certificate=\(self.hasCertificate ? "yes" : "no")",
            "profiles=\(self.hasProvisioningProfiles ? "yes" : "no")",
        ].joined(separator: " ")

        guard !self.isComplete else { return present }
        return present + " | missing: " + self.missing.joined(separator: ", ")
    }

    /// Message for the thrown error. Says what is missing and why it matters, because the
    /// resign step cannot invent an Apple team or certificate.
    public var errorMessage: String {
        guard !self.isComplete else { return "The resign context is complete." }
        return "Signing this app needs \(self.missing.joined(separator: ", ")), which the operation "
            + "context does not have. AltStore signs every build with the Apple team and certificate "
            + "from the account it is signed in with, so this is an authentication problem, not a "
            + "problem with the .ipa."
    }

    /// The error thrown by the guards, carrying the message above.
    public var error: NSError {
        NSError(domain: Self.errorDomain,
                code: 1,
                userInfo: [NSLocalizedDescriptionKey: self.errorMessage,
                           "missing": self.missing])
    }
}
