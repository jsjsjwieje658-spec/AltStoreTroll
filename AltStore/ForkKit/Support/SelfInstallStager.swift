//
//  Support/SelfInstallStager.swift
//  AltStore (fork: embedded AltServer)
//
//  Installing AltStore over itself terminates the process that is running the
//  install. AltDaemonModern solved this in the daemon by copying the .ipa to a
//  staging directory, replying "progress = 1.0" first, and only then calling
//  installd (DeferredAltStoreInstaller in AltDaemon/DaemonRequestHandler.swift).
//
//  The embedded server needs the same thing, but the staging directory must live
//  *outside* the app container that is about to be replaced, otherwise the copy
//  is deleted together with the old bundle. This type owns that logic and is
//  unit tested (size validation, uniqueness, stale cleanup).
//

import Foundation

public struct SelfInstallStager {
    public struct Policy: Sendable {
        public var staleAge: TimeInterval
        public var maximumSizeBytes: Int64
        public var fileNamePrefix: String

        public init(staleAge: TimeInterval = 24 * 60 * 60,
                    maximumSizeBytes: Int64 = 2 * 1024 * 1024 * 1024,
                    fileNamePrefix: String = "AltStore-") {
            self.staleAge = staleAge
            self.maximumSizeBytes = maximumSizeBytes
            self.fileNamePrefix = fileNamePrefix
        }

        public static let `default` = Policy()
    }

    public enum StagingError: Error, Equatable, Sendable {
        case notARegularFile
        case emptyFile
        case tooLarge
        case copyFailed(String)
        case sizeMismatch(expected: Int64, actual: Int64)
    }

    public let stagingDirectory: URL
    public let policy: Policy

    private let fileManager: FileManager

    public init(stagingDirectory: URL, policy: Policy = .default, fileManager: FileManager = .default) {
        self.stagingDirectory = stagingDirectory
        self.policy = policy
        self.fileManager = fileManager
    }

    /// Copies `sourceURL` into the staging directory under a unique name and
    /// verifies the copy byte-for-byte in size. Throws instead of returning a
    /// partially written file, because a truncated self-install bricks the app.
    public func stage(_ sourceURL: URL) throws -> URL {
        let values = try sourceURL.resourceValues(forKeys: [.isRegularFileKey, .fileSizeKey])
        guard values.isRegularFile == true else { throw StagingError.notARegularFile }

        let size = Int64(values.fileSize ?? 0)
        guard size > 0 else { throw StagingError.emptyFile }
        guard size <= self.policy.maximumSizeBytes else { throw StagingError.tooLarge }

        try self.fileManager.createDirectory(at: self.stagingDirectory,
                                             withIntermediateDirectories: true,
                                             attributes: [.posixPermissions: NSNumber(value: 0o700)])
        self.removeStaleFiles()

        let destinationURL = self.stagingDirectory
            .appendingPathComponent(self.policy.fileNamePrefix + UUID().uuidString)
            .appendingPathExtension("ipa")

        do {
            try self.fileManager.copyItem(at: sourceURL, to: destinationURL)
        } catch {
            throw StagingError.copyFailed(error.localizedDescription)
        }

        let stagedValues = try destinationURL.resourceValues(forKeys: [.fileSizeKey])
        let stagedSize = Int64(stagedValues.fileSize ?? 0)
        guard stagedSize == size else {
            try? self.fileManager.removeItem(at: destinationURL)
            throw StagingError.sizeMismatch(expected: size, actual: stagedSize)
        }

        return destinationURL
    }

    /// Deletes staged copies older than `policy.staleAge`.
    @discardableResult
    public func removeStaleFiles(now: Date = Date()) -> [URL] {
        guard let contents = try? self.fileManager.contentsOfDirectory(
            at: self.stagingDirectory,
            includingPropertiesForKeys: [.contentModificationDateKey],
            options: [.skipsHiddenFiles]
        ) else { return [] }

        let cutoff = now.addingTimeInterval(-self.policy.staleAge)
        var removed: [URL] = []

        for fileURL in contents where fileURL.lastPathComponent.hasPrefix(self.policy.fileNamePrefix) {
            let modified = (try? fileURL.resourceValues(forKeys: [.contentModificationDateKey]))?.contentModificationDate
            if modified == nil || modified! < cutoff {
                if (try? self.fileManager.removeItem(at: fileURL)) != nil {
                    removed.append(fileURL)
                }
            }
        }

        return removed
    }

    public var stagedFileCount: Int {
        (try? self.fileManager.contentsOfDirectory(at: self.stagingDirectory,
                                                   includingPropertiesForKeys: nil,
                                                   options: [.skipsHiddenFiles]))?
            .filter { $0.lastPathComponent.hasPrefix(self.policy.fileNamePrefix) }
            .count ?? 0
    }
}
