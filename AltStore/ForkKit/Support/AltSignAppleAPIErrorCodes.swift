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

    /// `ALTAppleAPIErrorDomain` in the AltSign commit this repository pins
    /// (`d882f6b`, branch `ios14`) — `AltSign/Categories/NSError+ALTErrors.m:12`:
    ///
    ///     NSErrorDomain const ALTAppleAPIErrorDomain = @"AltStore.AppleDeveloperError";
    ///
    /// This constant used to say `com.rileytestut.ALTAppleAPI`, a value AltSign has not
    /// shipped for years. Every (domain, code) rule in DiagnosisRules was therefore dead
    /// and every Apple ID failure — 2FA required, wrong code, device already registered —
    /// was reported as "Unclassified failure", which is exactly what the device log from
    /// 2026-11-28 08:26 showed.
    public static let domain = "AltStore.AppleDeveloperError"

    /// Older AltSign releases used this domain; failures recorded by older builds still
    /// carry it, and they must keep resolving to the same rules.
    public static let legacyDomain = "com.rileytestut.ALTAppleAPI"

    public static let domains: Set<String> = [domain, legacyDomain]

    public static func isAltSignDomain(_ value: String) -> Bool {
        return domains.contains(value)
    }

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

    /// AltSign surfaces Apple's raw GSA `ec` values in this domain.
    public static let appleAPIErrorDomain = "Apple.APIError"

    // Apple's own GSA / developer-services codes. These are *not* AltSign codes: they come
    // straight from Apple's `Status.ec` field, which is why they are negative.

    /// `GsService2/apptokens` refused to issue the Xcode app token.
    ///
    /// Since 2026-10-21 this is what Apple answers when the anisette data was produced by
    /// an ADI it no longer accepts — Apple's Android ADI library (most older community
    /// providers, iCloud for Windows) and the device's own ADI as handed out by AuthKit.
    /// Password + 2FA succeed, the account is fine, only the token request fails.
    public static let appTokenRefused = -80046

    /// Sign-in refused because the client-info does not match the anisette platform.
    public static let clientInfoPlatformMismatch = -80045

    /// Mac client-info sent with non-Mac anisette data.
    public static let invalidClientInfo = -22410
    /// Same family as -22410 (AltServer Windows hit this when it tried Mac client info
    /// with iCloud-for-Windows anisette).
    public static let invalidClientInfoAlternate = -22411

    /// Every code that means "this identity cannot be used; try another one".
    public static let identityRefusedCodes: Set<Int> = [
        authenticationHandshakeFailed,
        invalidAnisetteData,
        appTokenRefused,
        clientInfoPlatformMismatch,
        invalidClientInfo,
        invalidClientInfoAlternate
    ]

    public static func isAnisetteRelated(domain: String, code: Int) -> Bool {
        let isAltSign = isAltSignDomain(domain)

        // 3020/3021 are AltSign's own codes: they only mean something in its domain.
        if isAltSign && anisetteRelatedCodes.contains(code) {
            return true
        }

        // Apple's raw codes (negative) are only meaningful inside the Apple/AltSign error
        // domains. Matching the number alone would turn unrelated failures that happen to
        // use the same integer into anisette retries.
        let isAppleDomain = (domain == AltSignAppleAPIErrorCode.appleAPIErrorDomain) || isAltSign
        guard isAppleDomain else { return false }

        return identityRefusedCodes.contains(code)
    }

    public static func isAppTokenRefused(domain: String, code: Int) -> Bool {
        return code == appTokenRefused
    }
}
