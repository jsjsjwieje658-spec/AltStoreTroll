//
//  DeveloperDiskImageService.swift
//  AltStore
//
//  Downloads, caches, and mounts the matching Developer Disk Image (Legacy .dmg for iOS < 17,
//  Personalized DDI for iOS 17.0–26.3, and Cryptex1 DDI for iOS >= 26.4) via IDevice so
//  Apple's platform debugserver/DebugProxy is available on-device.
//

import Foundation
import IDevice

final class DeveloperDiskImageService {
    static let shared = DeveloperDiskImageService()

    private let fileManager = FileManager.default
    private let lock = NSLock()
    private let session = URLSession(configuration: .ephemeral)

    private init() {}

    // MARK: - Cache layout

    var baseDirectoryURL: URL {
        let appSupport = self.fileManager.urls(for: .applicationSupportDirectory, in: .userDomainMask).first
            ?? URL(fileURLWithPath: NSTemporaryDirectory(), isDirectory: true)
        return appSupport
            .appendingPathComponent("JIT", isDirectory: true)
            .appendingPathComponent("DDI", isDirectory: true)
    }

    func cacheDirectory(for manifest: DDIManifest) -> URL {
        self.baseDirectoryURL.appendingPathComponent(manifest.cacheSubdirectory, isDirectory: true)
    }

    func currentManifest() -> DDIManifest {
        let ver = ProcessInfo.processInfo.operatingSystemVersion
        return DDIManifestPlanner.manifest(forOSMajor: ver.majorVersion, minor: ver.minorVersion)
    }

    func areFilesCached(for manifest: DDIManifest? = nil) -> Bool {
        let manifest = manifest ?? self.currentManifest()
        let dir = self.cacheDirectory(for: manifest)
        return DDICacheValidator.areFilesCached(for: manifest, in: dir, fileManager: self.fileManager)
    }

    // MARK: - Download

    func ensureFilesDownloaded(for manifest: DDIManifest? = nil,
                               forceRedownload: Bool = false,
                               progressHandler: ((Double, String) -> Void)? = nil) throws -> URL {
        let manifest = manifest ?? self.currentManifest()
        let dir = self.cacheDirectory(for: manifest)
        try self.fileManager.createDirectory(at: dir, withIntermediateDirectories: true)

        if !forceRedownload && self.areFilesCached(for: manifest) {
            progressHandler?(1.0, "Developer Disk Image already cached.")
            return dir
        }

        let total = Double(max(manifest.files.count, 1))
        for (index, item) in manifest.files.enumerated() {
            let destination = dir.appendingPathComponent(item.fileName)
            if !forceRedownload && self.fileManager.fileExists(atPath: destination.path) {
                if let size = (try? self.fileManager.attributesOfItem(atPath: destination.path)[.size] as? NSNumber)?.intValue,
                   size > 0 {
                    continue
                }
            }

            progressHandler?(Double(index) / total, "Downloading \(item.name)…")
            try self.downloadSynchronously(from: item.urlString,
                                           fallbackURLString: item.fallbackURLString,
                                           to: destination)
        }

        progressHandler?(1.0, "Developer Disk Image ready.")
        return dir
    }

    private func downloadSynchronously(from urlString: String,
                                       fallbackURLString: String?,
                                       to destination: URL) throws {
        var urlsToTry: [URL] = []
        if let primary = URL(string: urlString) { urlsToTry.append(primary) }
        if let fallbackURLString, let fallback = URL(string: fallbackURLString) { urlsToTry.append(fallback) }

        var lastError: Error?
        for url in urlsToTry {
            do {
                let (tempURL, response) = try self.performBlockingDownload(url: url)
                guard let http = response as? HTTPURLResponse else {
                    throw NSError(domain: "io.altstore.JIT.DDI", code: -1, userInfo: [
                        NSLocalizedDescriptionKey: "Invalid HTTP response while downloading \(url.lastPathComponent)."
                    ])
                }
                guard (200..<300).contains(http.statusCode) else {
                    throw NSError(domain: "io.altstore.JIT.DDI", code: http.statusCode, userInfo: [
                        NSLocalizedDescriptionKey: "DDI download failed with HTTP \(http.statusCode) for \(url.lastPathComponent)."
                    ])
                }

                try self.fileManager.createDirectory(at: destination.deletingLastPathComponent(), withIntermediateDirectories: true)
                if self.fileManager.fileExists(atPath: destination.path) {
                    try self.fileManager.removeItem(at: destination)
                }
                try self.fileManager.moveItem(at: tempURL, to: destination)
                return
            } catch {
                lastError = error
            }
        }

        throw lastError ?? NSError(domain: "io.altstore.JIT.DDI", code: -1, userInfo: [
            NSLocalizedDescriptionKey: "Could not download \(destination.lastPathComponent)."
        ])
    }

    private func performBlockingDownload(url: URL) throws -> (URL, URLResponse?) {
        let semaphore = DispatchSemaphore(value: 0)
        var result: Result<(URL, URLResponse?), Error>!
        let tempCopyURL = self.fileManager.temporaryDirectory.appendingPathComponent("ddi-\(UUID().uuidString)")

        let task = self.session.downloadTask(with: url) { location, response, error in
            if let error {
                result = .failure(error)
                semaphore.signal()
                return
            }
            guard let location else {
                result = .failure(NSError(domain: "io.altstore.JIT.DDI", code: -2, userInfo: [
                    NSLocalizedDescriptionKey: "Download completed without a temporary file."
                ]))
                semaphore.signal()
                return
            }
            do {
                if self.fileManager.fileExists(atPath: tempCopyURL.path) {
                    try self.fileManager.removeItem(at: tempCopyURL)
                }
                try self.fileManager.moveItem(at: location, to: tempCopyURL)
                result = .success((tempCopyURL, response))
            } catch {
                result = .failure(error)
            }
            semaphore.signal()
        }
        task.resume()
        semaphore.wait()
        return try result.get()
    }

    // MARK: - Mounting (RSD: iOS 17.0+)

    /// Ensures the Personalized DDI (17.0–26.3) or Cryptex1 DDI (>= 26.4) is mounted over an active RSD tunnel.
    func ensureMountedOverRSD(adapter: OpaquePointer,
                              handshake: OpaquePointer,
                              chipID: UInt64?,
                              osMajor: Int,
                              osMinor: Int,
                              progressHandler: ((Double, String) -> Void)? = nil) throws {
        let manifest = DDIManifestPlanner.manifest(forOSMajor: osMajor, minor: osMinor)
        switch manifest.strategy {
        case .cryptex:
            var installed: UnsafeMutablePointer<InstalledCryptexC>?
            let checkErr = cryptexd_installed_ddi(adapter, handshake, &installed)
            if let installed {
                cryptexd_free_installed_cryptex(installed)
                progressHandler?(1.0, "Cryptex DDI already mounted.")
                return
            }
            if let checkErr {
                idevice_error_free(checkErr)
            }

            let dir = try self.ensureFilesDownloaded(for: manifest, progressHandler: progressHandler)
            var assets: OpaquePointer?
            let loadErr = dir.path.withCString { pathPtr in
                cryptex1_assets_load(pathPtr, &assets)
            }
            if let loadErr {
                let msg = JITPairingStore.consumeFFIErrorMessage(loadErr, fallback: "Failed to load Cryptex1 DDI assets")
                throw NSError(domain: "io.altstore.JIT.DDI", code: -10, userInfo: [NSLocalizedDescriptionKey: msg])
            }
            guard let assets else {
                throw NSError(domain: "io.altstore.JIT.DDI", code: -10, userInfo: [
                    NSLocalizedDescriptionKey: "Cryptex1 assets handle was nil."
                ])
            }
            defer { cryptex1_assets_free(assets) }

            progressHandler?(0.9, "Installing Cryptex DDI on device…")
            var mounted: UnsafeMutablePointer<InstalledCryptexC>?
            let installErr = cryptexd_install_ddi(adapter, handshake, assets, &mounted)
            if let mounted {
                cryptexd_free_installed_cryptex(mounted)
            }
            if let installErr {
                let msg = JITPairingStore.consumeFFIErrorMessage(installErr, fallback: "Failed to install Cryptex DDI")
                throw NSError(domain: "io.altstore.JIT.DDI", code: -11, userInfo: [NSLocalizedDescriptionKey: msg])
            }
            progressHandler?(1.0, "Cryptex DDI mounted.")

        case .personalized, .legacy:
            var mounter: OpaquePointer?
            if let err = image_mounter_connect_rsd(adapter, handshake, &mounter) {
                let msg = JITPairingStore.consumeFFIErrorMessage(err, fallback: "Failed to connect to MobileImageMounter")
                throw NSError(domain: "io.altstore.JIT.DDI", code: -12, userInfo: [NSLocalizedDescriptionKey: msg])
            }
            guard let mounter else {
                throw NSError(domain: "io.altstore.JIT.DDI", code: -12, userInfo: [
                    NSLocalizedDescriptionKey: "ImageMounter handle was nil."
                ])
            }
            defer { image_mounter_free(mounter) }

            if Self.isImageMounted(mounter: mounter, imageType: "Personalized") {
                progressHandler?(1.0, "Personalized DDI already mounted.")
                return
            }

            let resolvedChipID: UInt64
            if let chipID {
                resolvedChipID = chipID
            } else {
                resolvedChipID = try Self.readChipIDOverRSD(adapter: adapter, handshake: handshake)
            }
            let dir = try self.ensureFilesDownloaded(for: manifest, progressHandler: progressHandler)

            let image = try Data(contentsOf: dir.appendingPathComponent("Image.dmg"), options: .mappedIfSafe)
            let trustcache = try Data(contentsOf: dir.appendingPathComponent("Image.dmg.trustcache"), options: .mappedIfSafe)
            let buildManifest = try Data(contentsOf: dir.appendingPathComponent("BuildManifest.plist"), options: .mappedIfSafe)

            progressHandler?(0.9, "Mounting Personalized DDI…")
            let mountErr = image.withUnsafeBytes { imgRaw in
                trustcache.withUnsafeBytes { tcRaw in
                    buildManifest.withUnsafeBytes { manRaw in
                        image_mounter_mount_personalized_rsd(
                            mounter,
                            adapter,
                            handshake,
                            imgRaw.bindMemory(to: UInt8.self).baseAddress,
                            image.count,
                            tcRaw.bindMemory(to: UInt8.self).baseAddress,
                            trustcache.count,
                            manRaw.bindMemory(to: UInt8.self).baseAddress,
                            buildManifest.count,
                            nil,
                            resolvedChipID
                        )
                    }
                }
            }
            if let mountErr {
                let msg = JITPairingStore.consumeFFIErrorMessage(mountErr, fallback: "Failed to mount Personalized DDI")
                throw NSError(domain: "io.altstore.JIT.DDI", code: -13, userInfo: [NSLocalizedDescriptionKey: msg])
            }
            progressHandler?(1.0, "Personalized DDI mounted.")
        }
    }

    // MARK: - Mounting (Lockdown TCP provider: iOS 14–16)

    /// Ensures the Legacy DeveloperDiskImage is mounted over a Lockdown TCP provider on iOS < 17.
    /// Note: `image_mounter_connect` frees `provider` on error, so caller gives up ownership via `takeProvider`.
    func ensureLegacyMountedOverProvider(makeProvider: () throws -> OpaquePointer,
                                         osMajor: Int,
                                         osMinor: Int,
                                         progressHandler: ((Double, String) -> Void)? = nil) throws {
        let provider = try makeProvider()
        var mounter: OpaquePointer?
        if let connErr = image_mounter_connect(provider, &mounter) {
            // `image_mounter_connect` frees `provider` inside its Err branch.
            let msg = JITPairingStore.consumeFFIErrorMessage(connErr, fallback: "Failed to connect to MobileImageMounter")
            throw NSError(domain: "io.altstore.JIT.DDI", code: -14, userInfo: [NSLocalizedDescriptionKey: msg])
        }
        defer { idevice_provider_free(provider) }

        guard let mounter else {
            throw NSError(domain: "io.altstore.JIT.DDI", code: -14, userInfo: [
                NSLocalizedDescriptionKey: "ImageMounter handle was nil."
            ])
        }
        defer { image_mounter_free(mounter) }

        if Self.isImageMounted(mounter: mounter, imageType: "Developer") {
            progressHandler?(1.0, "Developer Disk Image already mounted.")
            return
        }

        let manifest = DDIManifestPlanner.manifest(forOSMajor: osMajor, minor: osMinor)
        let dir = try self.ensureFilesDownloaded(for: manifest, progressHandler: progressHandler)

        let dmg = try Data(contentsOf: dir.appendingPathComponent("DeveloperDiskImage.dmg"), options: .mappedIfSafe)
        let sig = try Data(contentsOf: dir.appendingPathComponent("DeveloperDiskImage.dmg.signature"), options: .mappedIfSafe)

        progressHandler?(0.9, "Mounting Developer Disk Image \(osMajor).\(osMinor)…")
        let mountErr = dmg.withUnsafeBytes { dmgRaw in
            sig.withUnsafeBytes { sigRaw in
                image_mounter_mount_developer(
                    mounter,
                    dmgRaw.bindMemory(to: UInt8.self).baseAddress,
                    dmg.count,
                    sigRaw.bindMemory(to: UInt8.self).baseAddress,
                    sig.count
                )
            }
        }
        if let mountErr {
            let msg = JITPairingStore.consumeFFIErrorMessage(mountErr, fallback: "Failed to mount DeveloperDiskImage")
            throw NSError(domain: "io.altstore.JIT.DDI", code: -15, userInfo: [NSLocalizedDescriptionKey: msg])
        }
        progressHandler?(1.0, "Developer Disk Image mounted.")
    }

    // MARK: - Helpers

    private static func isImageMounted(mounter: OpaquePointer, imageType: String) -> Bool {
        var sigPtr: UnsafeMutablePointer<UInt8>?
        var sigLen: Int = 0
        let lookupErr = imageType.withCString { typePtr in
            image_mounter_lookup_image(mounter, typePtr, &sigPtr, &sigLen)
        }
        if let sigPtr {
            idevice_data_free(sigPtr, UInt(sigLen))
        }
        if lookupErr == nil && sigLen > 0 {
            return true
        }
        if let lookupErr {
            idevice_error_free(lookupErr)
        }

        var devicesPtr: UnsafeMutablePointer<plist_t?>?
        var devicesLen: Int = 0
        let copyErr = image_mounter_copy_devices(mounter, &devicesPtr, &devicesLen)
        if let copyErr {
            idevice_error_free(copyErr)
            return false
        }
        if let devicesPtr, devicesLen > 0 {
            idevice_plist_array_free(devicesPtr, UInt(devicesLen))
            return true
        }
        return false
    }

    private static func readChipIDOverRSD(adapter: OpaquePointer, handshake: OpaquePointer) throws -> UInt64 {
        var lockdown: OpaquePointer?
        if let err = lockdownd_connect_rsd(adapter, handshake, &lockdown) {
            let msg = JITPairingStore.consumeFFIErrorMessage(err, fallback: "Failed to connect lockdownd over RSD")
            throw NSError(domain: "io.altstore.JIT.DDI", code: -16, userInfo: [NSLocalizedDescriptionKey: msg])
        }
        guard let lockdown else {
            throw NSError(domain: "io.altstore.JIT.DDI", code: -16, userInfo: [
                NSLocalizedDescriptionKey: "RSD lockdownd handle was nil."
            ])
        }
        defer { lockdownd_client_free(lockdown) }

        var plistVal: plist_t?
        let valErr = lockdownd_get_value(lockdown, "UniqueChipID", nil, &plistVal)
        if let valErr {
            let msg = JITPairingStore.consumeFFIErrorMessage(valErr, fallback: "Failed to query UniqueChipID")
            throw NSError(domain: "io.altstore.JIT.DDI", code: -16, userInfo: [NSLocalizedDescriptionKey: msg])
        }
        guard let plistVal else {
            throw NSError(domain: "io.altstore.JIT.DDI", code: -16, userInfo: [
                NSLocalizedDescriptionKey: "UniqueChipID was missing from lockdownd."
            ])
        }
        defer { plist_free(plistVal) }

        var chipID: UInt64 = 0
        plist_get_uint_val(plistVal, &chipID)
        return chipID
    }
}
