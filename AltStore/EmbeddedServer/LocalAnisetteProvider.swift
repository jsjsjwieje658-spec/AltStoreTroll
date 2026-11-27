//
//  LocalAnisetteProvider.swift
//  AltStore (fork: embedded AltServer)
//
//  On-device anisette with two providers, in this order:
//
//    1. AuthKit (`AKAppleIDSession -appleIDHeadersForRequest:`, through the
//       Objective-C runtime so a framework change degrades into a thrown error
//       instead of a link failure). Local, free, no third party. Ported from
//       AltDaemonModern's `NativeAnisetteProvider`.
//
//    2. anisette-v3 (AnisetteV3Client). Remote, needs a provisioning session
//       with a public provider.
//
//  Why the fallback exists — this is the fix for
//  "Failed to perform authentication handshake with server":
//  AltSign throws the *same* `ALTAppleAPIErrorAuthenticationHandshakeFailed`
//  (code 20) for every failure branch in ALTAppleAPI+Authentication.m, including
//  "GSA rejected the identity headers we sent". AuthKit on iOS 16 can return a
//  header set GSA refuses, and a single-provider implementation then has nothing
//  left to try, so sign-in fails forever with a message that blames the network.
//  `AuthenticationOperation` now calls `markAuthKitRejected()` on code 20, which
//  makes the next request (and every later one, since the choice is persisted)
//  come from anisette-v3 instead.
//
//  Note on Apple rejecting Xcode identities: GSA validates that the client-info
//  tuple matches the ADI that produced the anisette data (-22410), so the AuthKit
//  path keeps the device's own model/OS and only normalises the Xcode token.
//

import Foundation
import CryptoKit

import AltSign

final class LocalAnisetteProvider {
    static let shared = LocalAnisetteProvider()

    /// Which provider produced (or should produce) the next header set.
    enum Provider: String, Sendable {
        case authKit = "authkit"
        case anisetteV3 = "anisette-v3"

        var localizedTitle: String {
            switch self {
            case .authKit: return "AuthKit (on-device)"
            case .anisetteV3: return "anisette-v3 (provider)"
            }
        }
    }

    enum AnisetteError: LocalizedError {
        case authKitUnavailable
        case missingClass(String)
        case missingSelector(String)
        case incompleteHeaders([String])
        case allProvidersFailed(String)

        var errorDescription: String? {
            switch self {
            case .authKitUnavailable:
                return "AuthKit could not be loaded. On-device anisette is required for local sign-in."
            case .missingClass(let name):
                return "AuthKit class \(name) is unavailable on this iOS version."
            case .missingSelector(let name):
                return "AuthKit selector \(name) is unavailable on this iOS version."
            case .incompleteHeaders(let names):
                return "AuthKit did not return: \(names.joined(separator: ", "))."
            case .allProvidersFailed(let detail):
                return "No anisette provider could produce a usable identity: \(detail)"
            }
        }
    }

    enum PreferenceKey {
        /// Set once Apple rejected AuthKit's headers; persisted so refreshes and
        /// installs also use the provider that is known to work on this device.
        static let authKitRejected = "fork.anisette.authKitRejected"
    }

    /// Last probe result, surfaced by Server Status without re-running AuthKit.
    private(set) var lastResult: AnisetteProbeResult = .unknown
    private(set) var lastErrorDescription: String?

    /// Provider that produced the most recent successful header set.
    private(set) var lastProvider: Provider?

    private let defaults: UserDefaults

    /// Serialises AuthKit calls: AKAppleIDSession is not documented as thread-safe
    /// and two concurrent sign-ins would otherwise race inside AuthKit.
    private let lock = NSLock()

    private init(defaults: UserDefaults = .standard) {
        self.defaults = defaults
    }

    // MARK: Preference

    /// True when Apple already rejected AuthKit's headers on this device.
    var authKitRejected: Bool {
        return self.defaults.bool(forKey: PreferenceKey.authKitRejected)
    }

    /// Called by AuthenticationOperation after `ALTAppleAPIErrorAuthenticationHandshakeFailed`.
    /// Returns true when this actually switched providers (i.e. a retry is worth doing).
    @discardableResult
    func markAuthKitRejected() -> Bool {
        guard !self.authKitRejected else { return false }

        self.defaults.set(true, forKey: PreferenceKey.authKitRejected)
        self.lastErrorDescription = nil

        let rejection = NSError(domain: "io.altstore.fork.anisette",
                                code: 20,
                                userInfo: [NSLocalizedDescriptionKey: "Apple rejected AuthKit's identity headers (ALTAppleAPIErrorAuthenticationHandshakeFailed); switching to anisette-v3."])

        DiagnosisRecorder.shared.record(rejection,
                                        operation: "anisette",
                                        app: nil,
                                        stageOverride: .anisette,
                                        extraEvidence: [
                                            DiagnosisEvidence(key: "anisette.result", value: "authkit-rejected"),
                                            DiagnosisEvidence(key: "anisette.provider", value: Provider.anisetteV3.rawValue)
                                        ])
        return true
    }

    /// Lets the user force AuthKit again from Server Status after a device change.
    func resetPreference() {
        self.defaults.removeObject(forKey: PreferenceKey.authKitRejected)
        AnisetteV3Client.shared.resetProvisioning()
        self.lastResult = .unknown
        self.lastProvider = nil
        self.lastErrorDescription = nil
    }

    /// True once anisette-v3 has a cached `adi_pb` for this device.
    var isProvisionedWithFallback: Bool {
        return AnisetteV3Client.shared.isProvisioned
    }

    // MARK: Public API

    /// Order: anisette-v3 when AuthKit is known-bad on this device, otherwise
    /// AuthKit first and the provider as the fallback.
    func requestAnisetteData() async throws -> ALTAnisetteData {
        let primary: Provider = self.authKitRejected ? .anisetteV3 : .authKit
        let secondary: Provider = (primary == .authKit) ? .anisetteV3 : .authKit

        do {
            return try await self.requestAnisetteData(using: primary)
        } catch {
            let primaryError = error

            do {
                return try await self.requestAnisetteData(using: secondary)
            } catch {
                let detail = "\(primary.localizedTitle): \(primaryError.localizedDescription); \(secondary.localizedTitle): \(error.localizedDescription)"
                let combined = AnisetteError.allProvidersFailed(detail)

                self.lastResult = .failed
                self.lastErrorDescription = combined.localizedDescription

                DiagnosisRecorder.shared.record(combined,
                                                operation: "anisette",
                                                app: nil,
                                                stageOverride: .anisette,
                                                extraEvidence: [
                                                    DiagnosisEvidence(key: "anisette.result", value: AnisetteProbeResult.failed.rawValue),
                                                    DiagnosisEvidence(key: "anisette.providers", value: "\(primary.rawValue),\(secondary.rawValue)")
                                                ])
                throw combined
            }
        }
    }

    func requestAnisetteData(using provider: Provider) async throws -> ALTAnisetteData {
        do {
            let data: ALTAnisetteData
            switch provider {
            case .authKit:
                data = try self.requestAnisetteDataFromAuthKit()
            case .anisetteV3:
                data = try await AnisetteV3Client.shared.requestAnisetteData()
            }

            self.lastResult = .succeeded
            self.lastProvider = provider
            self.lastErrorDescription = nil
            return data
        } catch {
            let nsError = error as NSError

            switch error {
            case AnisetteError.authKitUnavailable:
                self.lastResult = .authKitUnavailable
            case AnisetteError.incompleteHeaders where nsError.localizedDescription.contains("entitlement"):
                self.lastResult = .missingEntitlement
            default:
                self.lastResult = .failed
            }
            self.lastErrorDescription = error.localizedDescription

            DiagnosisRecorder.shared.record(error,
                                            operation: "anisette",
                                            app: nil,
                                            stageOverride: .anisette,
                                            extraEvidence: [
                                                DiagnosisEvidence(key: "anisette.result", value: self.lastResult.rawValue),
                                                DiagnosisEvidence(key: "anisette.provider", value: provider.rawValue),
                                                DiagnosisEvidence(key: "ios.version", value: ProcessInfo.processInfo.operatingSystemVersionString)
                                            ])
            throw error
        }
    }

    // MARK: AuthKit

    private func requestAnisetteDataFromAuthKit() throws -> ALTAnisetteData {
        self.lock.lock()
        defer { self.lock.unlock() }

        guard dlopen("/System/Library/PrivateFrameworks/AuthKit.framework/AuthKit", RTLD_NOW) != nil else {
            throw AnisetteError.authKitUnavailable
        }

        guard let sessionClass = NSClassFromString("AKAppleIDSession") else { throw AnisetteError.missingClass("AKAppleIDSession") }
        guard let deviceClass = NSClassFromString("AKDevice") else { throw AnisetteError.missingClass("AKDevice") }

        let allocSelector = NSSelectorFromString("alloc")
        let initSelector = NSSelectorFromString("initWithIdentifier:")
        let headersSelector = NSSelectorFromString("appleIDHeadersForRequest:")
        let currentDeviceSelector = NSSelectorFromString("currentDevice")

        guard let allocated = (sessionClass as AnyObject).perform(allocSelector)?.takeUnretainedValue() as? NSObject,
              allocated.responds(to: initSelector) else {
            throw AnisetteError.missingSelector("initWithIdentifier:")
        }

        guard let session = allocated.perform(initSelector, with: "com.apple.gs.xcode.auth")?.takeUnretainedValue() as? NSObject,
              session.responds(to: headersSelector) else {
            throw AnisetteError.missingSelector("appleIDHeadersForRequest:")
        }

        let request = NSURLRequest(url: URL(string: "https://developerservices2.apple.com/services/QH65B2/listTeams.action?clientId=XABBG36SBA")!)

        guard let rawHeaders = session.perform(headersSelector, with: request)?.takeUnretainedValue() as? [AnyHashable: Any] else {
            throw AnisetteError.incompleteHeaders(["headers"])
        }

        var headers: [String: String] = [:]
        for (key, value) in rawHeaders {
            guard let key = key as? String else { continue }
            headers[key.lowercased()] = (value as? String) ?? "\(value)"
        }

        var device: NSObject?
        if (deviceClass as AnyObject).responds(to: currentDeviceSelector) {
            device = (deviceClass as AnyObject).perform(currentDeviceSelector)?.takeUnretainedValue() as? NSObject
        }

        func deviceString(_ name: String) -> String? {
            guard let device = device else { return nil }
            let selector = NSSelectorFromString(name)
            guard device.responds(to: selector) else { return nil }
            return device.perform(selector)?.takeUnretainedValue() as? String
        }

        func nonEmpty(_ value: String?) -> String? {
            guard let trimmed = value?.trimmingCharacters(in: .whitespacesAndNewlines), !trimmed.isEmpty else { return nil }
            return trimmed
        }

        let machineID = nonEmpty(headers["x-apple-i-md-m"])
        let oneTimePassword = nonEmpty(headers["x-apple-i-md"])
        let routingInfo = nonEmpty(headers["x-apple-i-md-rinfo"]).flatMap { UInt64($0) }
        let deviceID = nonEmpty(headers["x-mme-device-id"]) ?? nonEmpty(deviceString("uniqueDeviceIdentifier"))

        // AuthKit does not always return X-Apple-I-MD-LU; derive a stable value from
        // the device ID (same SHA-256 hex form the daemon uses) so the request stays coherent.
        var localUserID = nonEmpty(headers["x-apple-i-md-lu"])
            ?? nonEmpty(deviceString("localUserUUID"))
            ?? nonEmpty(deviceString("localUserID"))

        if localUserID == nil, let deviceID = deviceID {
            localUserID = SHA256.hash(data: Data(deviceID.utf8)).map { String(format: "%02X", $0) }.joined()
        }

        let serial = nonEmpty(headers["x-apple-i-srl-no"]) ?? nonEmpty(deviceString("serialNumber")) ?? "0"
        let rawDescription = nonEmpty(headers["x-mme-client-info"]) ?? nonEmpty(deviceString("serverFriendlyDescription"))

        var missing: [String] = []
        if machineID == nil { missing.append("X-Apple-I-MD-M") }
        if oneTimePassword == nil { missing.append("X-Apple-I-MD") }
        if routingInfo == nil { missing.append("X-Apple-I-MD-RINFO") }
        if localUserID == nil { missing.append("X-Apple-I-MD-LU") }
        if deviceID == nil { missing.append("X-Mme-Device-Id") }
        if rawDescription == nil { missing.append("X-MMe-Client-Info") }

        guard missing.isEmpty,
              let machineID = machineID,
              let oneTimePassword = oneTimePassword,
              let routingInfo = routingInfo,
              let localUserID = localUserID,
              let deviceID = deviceID,
              let rawDescription = rawDescription else {
            throw AnisetteError.incompleteHeaders(missing)
        }

        // GSA rejects requests that identify as Xcode; keep the real device model/OS
        // but use the com.apple.akd client token.
        var description = rawDescription.replacingOccurrences(of: "com\\.apple\\.dt\\.Xcode/[0-9.]+",
                                                              with: "com.apple.akd/1.0",
                                                              options: .regularExpression)
        description = description.replacingOccurrences(of: "\\(null\\)/[0-9.]+",
                                                       with: "com.apple.akd/1.0",
                                                       options: .regularExpression)
        description = description.replacingOccurrences(of: "(null)", with: "com.apple.akd")

        return ALTAnisetteData(machineID: machineID,
                               oneTimePassword: oneTimePassword,
                               localUserID: localUserID,
                               routingInfo: routingInfo,
                               deviceUniqueIdentifier: deviceID,
                               deviceSerialNumber: serial,
                               deviceDescription: description,
                               date: Date(),
                               locale: Locale.current,
                               timeZone: TimeZone.current)
    }
}
