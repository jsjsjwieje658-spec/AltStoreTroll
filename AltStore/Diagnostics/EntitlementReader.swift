//
//  EntitlementReader.swift
//  AltStore (fork: embedded AltServer)
//
//  Reads the entitlements the *running* binary was signed with. Everything the
//  embedded server needs (platform-application, mobileinstall SPI,
//  InstallCoordination, no-sandbox, AuthKit) is checked here rather than being
//  discovered as a mysterious EPERM deep inside installd.
//
//  Declarations live in AltStore-Bridging-Header.h (SecTask SPI).
//

import Foundation
import Security

enum EntitlementReader {
    private static let lock = NSLock()
    private static var _cachedEntitlements: [String: Any]?

    /// Parsed entitlements of the current task. Empty when the SPI is unavailable.
    static var entitlements: [String: Any] {
        self.lock.lock()
        defer { self.lock.unlock() }

        if let cached = self._cachedEntitlements { return cached }

        var entitlements: [String: Any] = [:]

        if let task = ALTSecTaskCreateFromSelf(kCFAllocatorDefault) {
            let names = [
                ReadinessEntitlements.platformApplication,
                ReadinessEntitlements.mobileInstallSPI,
                ReadinessEntitlements.installCoordination,
                ReadinessEntitlements.noSandbox,
                ReadinessEntitlements.authKitClient,
                ReadinessEntitlements.getTaskAllow
            ]

            for name in names {
                var error: Unmanaged<CFError>?
                let value = ALTSecTaskCopyValueForEntitlement(task, name as CFString, &error)
                if let value = value {
                    entitlements[name] = value
                    error?.release()
                } else {
                    error?.release()
                }
            }

            ALTSecTaskRelease(task)
        }

        self._cachedEntitlements = entitlements
        return entitlements
    }

    static func hasEntitlement(_ name: String) -> Bool {
        self.entitlements[name] != nil
    }

    /// Entitlements flattened to strings, for the readiness snapshot / evidence.
    static func stringValues() -> [String: String] {
        var values: [String: String] = [:]

        for (key, value) in self.entitlements {
            switch value {
            case let number as NSNumber:
                values[key] = number.boolValue ? "true" : number.stringValue
            case let array as [Any]:
                values[key] = array.map { "\($0)" }.joined(separator: ",")
            case let string as String:
                values[key] = string
            default:
                values[key] = String(describing: value)
            }
        }

        return values
    }

    /// Whether this binary looks like it was installed by TrollStore
    /// (platform-application + a non-Apple signature is the practical signal).
    static var isLikelyTrollStoreInstalled: Bool {
        guard self.hasEntitlement(ReadinessEntitlements.platformApplication) else { return false }

        // TrollStore installs keep the app in /var/containers/Bundle/Application but
        // give it a non-provisioned signature; the presence of its helper paths is
        // the cheapest reliable hint without private SPI.
        let candidates = [
            "/var/mobile/Library/TrollStore",
            "/private/preboot/trollstore",
            "/var/jb"
        ]

        return candidates.contains { FileManager.default.fileExists(atPath: $0) }
    }
}
