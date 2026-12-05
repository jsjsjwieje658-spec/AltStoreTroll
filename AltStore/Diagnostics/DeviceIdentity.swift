//
//  DeviceIdentity.swift
//  AltStore (fork: embedded AltServer)
//
//  Resolves *this* iPhone's UDID at runtime.
//
//  The bug this fixes
//  ------------------
//  Every operation that talks to Apple (`SendAppOperation`, `RefreshAppOperation`,
//  `ResignAppOperation`, the sign-in device registration) read the identifier from
//  `Bundle.main.object(forInfoDictionaryKey: "ALTDeviceID")`. On a Mac build that key
//  is written by AltServer at install time; an on-device build inherits the value
//  hardcoded in upstream's Info.plist — `00008120-001270DA119B401E`, i.e. Riley
//  Testut's iPhone. See ForkKit/Support/DeviceUDID.swift for the full story.
//
//  Resolution order (first trustworthy value wins, and the source is reported so the
//  Diagnosis screen can say *where* the identifier came from):
//
//    1. manual override      UserDefaults "fork.device.udidOverride"
//    2. MobileGestalt        MGCopyAnswer("UniqueDeviceID") — real hardware UDID,
//                            allowed by com.apple.private.MobileGestalt.AllowedProtectedKeys
//                            (already present in AltStore-TrollStore.entitlements)
//    3. pairing record       /var/lib/lockdown/*.plist (no-sandbox builds can read it)
//    4. Info.plist           last resort, *not* hardware backed
//

import Foundation

#if canImport(Darwin)
import Darwin
#endif

enum DeviceIdentity {

    struct Resolution {
        let udid: String?
        /// Where `udid` came from; nil when nothing usable was found.
        let source: DeviceUDIDSource?
        /// Values that were rejected, in the order they were tried. Reported as
        /// diagnosis evidence so "why is the UDID wrong" is answerable from a log.
        let rejected: [(source: DeviceUDIDSource, value: String)]

        var isUsable: Bool {
            return DeviceUDID.isUsable(self.udid, source: self.source)
        }

        /// True when the value was read from hardware (or typed in by the user), i.e.
        /// it is this device's identifier rather than a leftover from Info.plist.
        var isVerified: Bool {
            return self.isUsable && (self.source?.isHardwareBacked == true)
        }

        var summary: String {
            guard let udid = self.udid else { return "unavailable" }
            return "\(udid) (\(self.source?.rawValue ?? "unknown"))"
        }
    }

    /// UserDefaults key for the manual override (Settings → Device).
    static let overrideDefaultsKey = "fork.device.udidOverride"

    private static let lock = NSLock()
    private static var cachedResolution: Resolution?

    // MARK: Public

    /// The identifier to register with Apple and to embed in signed apps.
    static var udid: String? {
        return self.resolution().udid
    }

    static var source: DeviceUDIDSource? {
        return self.resolution().source
    }

    /// True only when the value is this device's own hardware identifier.
    static var isHardwareBacked: Bool {
        return self.resolution().isVerified
    }

    static func invalidate() {
        self.lock.lock()
        self.cachedResolution = nil
        self.lock.unlock()
    }

    static func resolution() -> Resolution {
        self.lock.lock()
        if let cached = self.cachedResolution {
            self.lock.unlock()
            return cached
        }
        self.lock.unlock()

        let resolution = self.resolve()

        self.lock.lock()
        self.cachedResolution = resolution
        self.lock.unlock()

        return resolution
    }

    static func setOverride(_ raw: String?) {
        let defaults = UserDefaults.standard

        if let raw = raw, let normalized = DeviceUDID.normalize(raw) {
            defaults.set(normalized, forKey: self.overrideDefaultsKey)
        } else {
            defaults.removeObject(forKey: self.overrideDefaultsKey)
        }

        self.invalidate()
    }

    // MARK: Resolution

    private static func resolve() -> Resolution {
        var rejected: [(source: DeviceUDIDSource, value: String)] = []

        let candidates: [(DeviceUDIDSource, () -> String?)] = [
            (.manualOverride, { UserDefaults.standard.string(forKey: self.overrideDefaultsKey) }),
            (.mobileGestalt, { self.mobileGestaltUDID() }),
            (.pairingRecord, { self.pairingRecordUDID() }),
            (.infoPlist, { Bundle.main.object(forInfoDictionaryKey: DeviceUDID.infoPlistKey) as? String })
        ]

        for (source, provider) in candidates {
            guard let raw = provider(), let value = DeviceUDID.normalize(raw) else { continue }

            // Upstream's own iPhone (or any other placeholder): keep looking, and
            // report it in the evidence so the log shows what was rejected.
            if DeviceUDID.isPlaceholder(value) {
                rejected.append((source, value))
                continue
            }

            return Resolution(udid: value, source: source, rejected: rejected)
        }

        // Nothing usable. A placeholder is *never* returned: using it would register
        // another phone's identifier and make every install fail at installd with a
        // message that has nothing to do with the real cause.
        return Resolution(udid: nil, source: nil, rejected: rejected)
    }

    // MARK: Sources

    /// `MGCopyAnswer("UniqueDeviceID")` from libMobileGestalt.
    ///
    /// MobileGestalt only answers protected keys (UDID, serial number, MACs) for a
    /// process whose signature carries `com.apple.private.MobileGestalt.AllowedProtectedKeys`
    /// listing that key — which the TrollStore entitlements do. Without it the call
    /// returns nil, which is why the resolver keeps going instead of trusting it.
    private static func mobileGestaltUDID() -> String? {
        #if canImport(Darwin)
        typealias MGCopyAnswerFunction = @convention(c) (UnsafeRawPointer) -> UnsafeMutableRawPointer?

        guard let handle = dlopen("/usr/lib/libMobileGestalt.dylib", RTLD_LAZY) else { return nil }
        defer { dlclose(handle) }

        guard let symbol = dlsym(handle, "MGCopyAnswer") else { return nil }
        let copyAnswer = unsafeBitCast(symbol, to: MGCopyAnswerFunction.self)

        let key = Unmanaged.passRetained("UniqueDeviceID" as CFString)
        defer { key.release() }

        guard let answer = copyAnswer(key.toOpaque()) else { return nil }

        let value = Unmanaged<CFString>.fromOpaque(answer).takeRetainedValue() as String
        return value
        #else
        return nil
        #endif
    }

    /// Pairing records under /var/lib/lockdown. Only readable because the TrollStore
    /// build runs with no-sandbox; the value is this device's own UDID when present.
    private static func pairingRecordUDID() -> String? {
        let directories = [
            "/var/lib/lockdown",
            "/private/var/lib/lockdown",
            "/var/mobile/Library/Lockdown",
            "/private/var/mobile/Library/Lockdown"
        ]

        let keys = ["UniqueDeviceID", "DeviceUDID", "UDID"]

        for directory in directories {
            guard let names = try? FileManager.default.contentsOfDirectory(atPath: directory) else { continue }

            for name in names.sorted() where name.hasSuffix(".plist") {
                let path = (directory as NSString).appendingPathComponent(name)
                guard let data = FileManager.default.contents(atPath: path),
                      let plist = try? PropertyListSerialization.propertyList(from: data, options: [], format: nil),
                      let dictionary = plist as? [String: Any]
                else { continue }

                for key in keys {
                    if let value = dictionary[key] as? String, let normalized = DeviceUDID.normalize(value) {
                        return normalized
                    }
                }

                // Some layouts name the record after the device it belongs to.
                let baseName = (name as NSString).deletingPathExtension
                if let normalized = DeviceUDID.normalize(baseName), normalized.contains("-") {
                    return normalized
                }
            }
        }

        return nil
    }
}
