//
//  JITPairing.swift
//  AltStore (fork) — JIT rewrite, branch B storage.
//
//  The SideStore model: the DEVICE'S OWN pairing record (exported from a computer
//  with Wi-Fi Sync, or from Settings in the SideStore flow) is imported into the
//  app. With it, an in-app lockdown client can authenticate to THIS device's
//  lockdownd over the loopback TCP listener (port 62078) and start services —
//  including com.apple.debugserver, which is what enables JIT without any external
//  helper (SideStore/minimuxer's exact approach).
//
//  Note recorded from the previous rounds (kept true): stock lockdownd REFUSES
//  pairing-over-TCP — the pairing file must be generated once over USB and
//  imported here. Session-start with an EXISTING pairing record does work over
//  loopback.
//

import Foundation
import IDevice

/// The vendored idevice 0.1.68 exposes `IdeviceFfiError.message` as an OPTIONAL char
/// pointer; `String(cString:)` does not accept that — this helper mirrors the
/// accessor the previous implementation validated on-device.
enum JITFFI {
    static func message(_ err: UnsafeMutablePointer<IdeviceFfiError>?, fallback: String) -> String {
        guard let err else { return fallback }
        let code = err.pointee.code
        let detail = err.pointee.message.flatMap { String(validatingUTF8: $0) }
        idevice_error_free(err)
        if let detail, !detail.isEmpty {
            return "\(fallback): \(detail) (code \(code))"
        }
        return "\(fallback) (code \(code))"
    }
}

final class JITPairing {
    static let shared = JITPairing()

    private let fileManager = FileManager.default
    private let lock = NSLock()

    var pairingURL: URL {
        let appSupport = self.fileManager.urls(for: .applicationSupportDirectory, in: .userDomainMask).first
            ?? URL(fileURLWithPath: NSTemporaryDirectory())
        return appSupport
            .appendingPathComponent("JIT", isDirectory: true)
            .appendingPathComponent("pairing.mobiledevicepairing")
    }

    var hasPairing: Bool { self.fileManager.fileExists(atPath: self.pairingURL.path) }

    func pairingData() -> Data? {
        guard self.hasPairing else { return nil }
        return try? Data(contentsOf: self.pairingURL)
    }

    @discardableResult
    func importData(_ data: Data) throws -> URL {
        // Validate BEFORE writing: idevice_pairing_file_from_bytes parses the record
        // and returns an FFI error for a malformed file.
        var handle: OpaquePointer?
        let err = data.withUnsafeBytes { raw -> UnsafeMutablePointer<IdeviceFfiError>? in
            idevice_pairing_file_from_bytes(raw.baseAddress!.assumingMemoryBound(to: UInt8.self),
                                            UInt(raw.count), &handle)
        }
        if let err {
            throw JITTargetError.lockdown(JITFFI.message(err, fallback: "pairing file invalid"))
        }
        if handle != nil {
            idevice_pairing_file_free(handle)
        }

        try FileManager.default.createDirectory(at: self.pairingURL.deletingLastPathComponent(),
                                                withIntermediateDirectories: true)
        try data.write(to: self.pairingURL, options: .atomic)
        DS_LOG_SAFE("pairing: imported \(data.count) bytes → \(self.pairingURL.lastPathComponent)")
        return self.pairingURL
    }

    func removePairing() {
        try? self.fileManager.removeItem(at: self.pairingURL)
    }
}
