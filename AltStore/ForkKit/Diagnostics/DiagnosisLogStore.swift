//
//  DiagnosisLogStore.swift
//  AltStore (fork: embedded AltServer + diagnosis logging)
//
//  Replaces the Core Data backed "Error Log". Reports are appended as JSON lines
//  so a single corrupt line can never make the whole history unreadable, the file
//  is size- and count-capped, and every write is redacted first.
//

import Foundation

public final class DiagnosisLogStore {
    public struct Limits: Sendable {
        public var maximumEntries: Int
        public var maximumBytes: Int

        public init(maximumEntries: Int = 400, maximumBytes: Int = 2 * 1024 * 1024) {
            self.maximumEntries = maximumEntries
            self.maximumBytes = maximumBytes
        }

        public static let `default` = Limits()
    }

    public let fileURL: URL
    public let limits: Limits

    private let queue = DispatchQueue(label: "io.altstore.fork.diagnosisLog")
    private let encoder: JSONEncoder
    private let decoder: JSONDecoder

    public init(fileURL: URL, limits: Limits = .default) {
        self.fileURL = fileURL
        self.limits = limits

        let encoder = JSONEncoder()
        encoder.dateEncodingStrategy = .iso8601
        self.encoder = encoder

        let decoder = JSONDecoder()
        decoder.dateDecodingStrategy = .iso8601
        self.decoder = decoder
    }

    // MARK: Writing

    @discardableResult
    public func append(_ report: DiagnosisReport) throws -> DiagnosisReport {
        let redacted = DiagnosisRedactor.redact(report)

        try self.queue.sync {
            try FileManager.default.createDirectory(at: self.fileURL.deletingLastPathComponent(),
                                                    withIntermediateDirectories: true)

            var line = try self.encoder.encode(redacted)
            line.append(0x0A) // newline

            if FileManager.default.fileExists(atPath: self.fileURL.path) {
                let handle = try FileHandle(forWritingTo: self.fileURL)
                defer { try? handle.close() }
                try handle.seekToEnd()
                try handle.write(contentsOf: line)
            } else {
                try line.write(to: self.fileURL, options: .atomic)
            }

            try self.enforceLimitsLocked()
        }

        return redacted
    }

    // MARK: Reading

    public func loadAll() -> [DiagnosisReport] {
        self.queue.sync {
            guard let data = try? Data(contentsOf: self.fileURL) else { return [] }
            return Self.decodeLines(data, decoder: self.decoder)
        }
    }

    public func loadRecent(limit: Int) -> [DiagnosisReport] {
        let all = self.loadAll()
        guard all.count > limit else { return all }
        return Array(all.suffix(limit))
    }

    public func clear() {
        self.queue.sync {
            try? FileManager.default.removeItem(at: self.fileURL)
        }
    }

    public var currentByteCount: Int {
        (try? Data(contentsOf: self.fileURL).count) ?? 0
    }

    // MARK: Limits

    private func enforceLimitsLocked() throws {
        var reports = Self.decodeLines(try Data(contentsOf: self.fileURL), decoder: self.decoder)
        guard reports.count > self.limits.maximumEntries else {
            // Count is fine, but the byte cap can still be exceeded by huge reports.
            if self.currentByteCount > self.limits.maximumBytes {
                try self.rewrite(reports: Array(reports.suffix(max(self.limits.maximumEntries / 2, 1))))
            }
            return
        }

        reports = Array(reports.suffix(self.limits.maximumEntries))
        try self.rewrite(reports: reports)
    }

    private func rewrite(reports: [DiagnosisReport]) throws {
        var data = Data()
        for report in reports {
            var line = try self.encoder.encode(report)
            line.append(0x0A)
            data.append(line)
        }

        // Safety valve: if even the trimmed history is too large, keep the newest
        // reports that fit instead of dropping the file entirely.
        while data.count > self.limits.maximumBytes, reports.count > 1 {
            let trimmed = Array(reports.suffix(max(reports.count / 2, 1)))
            var trimmedData = Data()
            for report in trimmed {
                var line = try self.encoder.encode(report)
                line.append(0x0A)
                trimmedData.append(line)
            }
            data = trimmedData
            break
        }

        try data.write(to: self.fileURL, options: .atomic)
    }

    // MARK: Decoding

    static func decodeLines(_ data: Data, decoder: JSONDecoder) -> [DiagnosisReport] {
        guard !data.isEmpty else { return [] }

        return data.split(separator: 0x0A, omittingEmptySubsequences: true).compactMap { line in
            try? decoder.decode(DiagnosisReport.self, from: Data(line))
        }
    }
}
