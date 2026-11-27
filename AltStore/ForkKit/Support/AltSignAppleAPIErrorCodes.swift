//
//  AltSignAppleAPIErrorCodes.swift
//  AltStore (fork: embedded AltServer)
//
//  The numeric codes of `ALTAppleAPIErrorDomain`, copied from the AltSign commit
//  this repository pins (Dependencies/AltSign, branch `ios14`) —
//  AltSign/Categories/NSError+ALTErrors.h:
//
//      ALTAppleAPIErrorUnknown = 3000 … ALTAppleAPIErrorInvalidAnisetteData = 3021
//
//  They live here (instead of using the imported Swift constants) because the rule
//  table in ForkKit has to stay free of AltSign imports to be testable on Linux, and
//  because hardcoding the numbers in two places is how this fork ended up matching
//  code 20 for an error that is actually 3020 — which silently disabled the
//  anisette-provider fallback on Apple ID sign-in.
//

import Foundation

public enum AltSignAppleAPIErrorCode {

    /// `ALTAppleAPIErrorDomain` value (`NSError+ALTErrors.m`).
    public static let domain = "com.rileytestut.ALTAppleAPI"

    public static let unknown = 3000
    public static let invalidParameters = 3001
    public static let incorrectCredentials = 3002
    public static let appSpecificPasswordRequired = 3003
    public static let noTeams = 3004
    public static let invalidDeviceID = 3005
    public static let deviceAlreadyRegistered = 3006
    public static let invalidCertificateRequest = 3007
    public static let certificateDoesNotExist = 3008
    public static let invalidAppIDName = 3009
    public static let invalidBundleIdentifier = 3010
    public static let bundleIdentifierUnavailable = 3011
    public static let appIDDoesNotExist = 3012
    public static let maximumAppIDLimitReached = 3013
    public static let invalidAppGroup = 3014
    public static let appGroupDoesNotExist = 3015
    public static let invalidProvisioningProfileIdentifier = 3016
    public static let provisioningProfileDoesNotExist = 3017
    public static let requiresTwoFactorAuthentication = 3018
    public static let incorrectVerificationCode = 3019

    /// 3020 — "Failed to perform authentication handshake with server."
    ///
    /// AltSign throws this from every failing branch of the GSA handshake *and*
    /// when its SRP code is compiled out (`MARKETPLACE`), so on its own it says
    /// "the identity/session we sent was not usable", nothing more.
    public static let authenticationHandshakeFailed = 3020

    /// 3021 — Apple answered `-22421`: the anisette headers themselves were refused.
    public static let invalidAnisetteData = 3021

    /// Codes worth retrying with a different anisette provider: both mean "Apple did
    /// not accept the identity we presented", which a fresh identity can fix.
    public static let anisetteRelatedCodes: Set<Int> = [authenticationHandshakeFailed, invalidAnisetteData]

    public static func isAnisetteRelated(domain: String, code: Int) -> Bool {
        return domain == AltSignAppleAPIErrorCode.domain && anisetteRelatedCodes.contains(code)
    }
}
