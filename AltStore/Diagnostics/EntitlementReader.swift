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
                ReadinessEntitlements.getTaskAllow,
                ReadinessEntitlements.personaMgmt,
                ReadinessEntitlements.taskForPIDAllow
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

    /// True when this build runs with the fork's platform entitlements but was not
    /// installed by Apple — i.e. TrollStore (or another fakesigning installer) put it
    /// on the device.
    ///
    /// The previous implementation required `platform-application` *plus* one of
    /// /var/mobile/Library/TrollStore, /private/preboot/trollstore or /var/jb. TrollStore
    /// 2.x keeps nothing at those paths on a non-jailbroken iOS 16 device and can even
    /// be deleted after it installed us, so a genuinely TrollStore-installed build
    /// reported "TrollStore: Not detected" while its entitlements were all present
    /// (exactly what the on-device Diagnosis report showed). Fakesigning is the
    /// reliable signal: no embedded.mobileprovision + platform entitlements.
    static var isLikelyTrollStoreInstalled: Bool {
        guard self.hasEntitlement(ReadinessEntitlements.platformApplication),
              self.hasEntitlement(ReadinessEntitlements.noSandbox) else {
            return false
        }

        // An Apple-signed install always carries the provisioning profile it was
        // signed with; a fakesigned install never does.
        let profilePath = Bundle.main.bundlePath + "/embedded.mobileprovision"
        guard !FileManager.default.fileExists(atPath: profilePath) else { return false }

        return true
    }
}
