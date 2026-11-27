//
//  LocalAnisetteProvider.swift
//  AltStore (fork: embedded AltServer)
//
//  On-device anisette, ported from AltDaemonModern's
//  `NativeAnisetteProvider` (AltDaemon/AnisetteDataManager.swift, MARK:
//  "On-device (AuthKit) anisette").
//
//  Why this exact approach:
//   * The daemon talks to AuthKit through the Objective-C runtime, so a
//     framework change degrades into a thrown error instead of a link failure.
//   * Apple's GSA rejects requests whose client-info platform does not match the
//     ADI that produced the anisette data (error -22410, see
//     RELEASE_NOTES_1.2.4.md), so the device's own identity is used and only the
//     Xcode client token is normalised.
//
//  Deliberately NOT ported: the anisette-v3 WebSocket fallback. It needs the
//  Starscream Swift package plus a public provider, and an app that is supposed
//  to be self-contained should not silently depend on a third-party server.
//  When AuthKit fails, Server Status says so and the pipeline can still use a
//  remote AltServer. See docs/EMBEDDED_SERVER.md ("What was intentionally left
//  out").
//

import Foundation
import CryptoKit

import AltSign

final class LocalAnisetteProvider {
    static let shared = LocalAnisetteProvider()

    enum AnisetteError: LocalizedError {
        case authKitUnavailable
        case missingClass(String)
        case missingSelector(String)
        case incompleteHeaders([String])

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
            }
        }
    }

    /// Last probe result, surfaced by Server Status without re-running AuthKit.
    private(set) var lastResult: AnisetteProbeResult = .unknown
    private(set) var lastErrorDescription: String?

    private init() {}

    // MARK: Public API

    func requestAnisetteData() async throws -> ALTAnisetteData {
        do {
            let data = try Self.requestAnisetteDataFromAuthKit()
            self.lastResult = .succeeded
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
                                                DiagnosisEvidence(key: "ios.version", value: ProcessInfo.processInfo.operatingSystemVersionString)
                                            ])
            throw error
        }
    }

    // MARK: AuthKit

    private static func requestAnisetteDataFromAuthKit() throws -> ALTAnisetteData {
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
