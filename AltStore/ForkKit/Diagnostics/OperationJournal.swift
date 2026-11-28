//
//  OperationJournal.swift
//  AltStore (fork: embedded AltServer)
//
//  A crash-survivable record of *which step the app was executing*.
//
//  Why this exists
//  ---------------
//  On device, install and refresh made the app vanish — no error dialog, no crash
//  report the user could find, and (before this file) nothing in the exported
//  diagnosis log except "Embedded server started". Two mechanisms kill a process
//  like that without giving the app a chance to report:
//
//    * `exit(-1)` from C code. ldid (bundled inside AltSign, Dependencies/ldid) uses
//      `_assert`, which is compiled to `exit(-1)` when C++ exceptions are off, and
//      `_syscall`, which does the same on any errno it does not expect. Signing runs
//      that code in-process, so a rejected Mach-O or an unreadable file inside the
//      app bundle terminates AltStore instantly.
//    * jetsam. Signed device apps get a few hundred MB of headroom; unzipping,
//      hashing and re-signing a 100–300 MB IPA can cross it and the kernel kills the
//      process with no signal to anyone.
//
//  Neither is observable after the fact unless the app writes down what it was doing
//  *before* it dies, with an fsync so the note survives. That is what this journal
//  does: `begin(phase)` writes a line and flushes, `end(phase)` writes the matching
//  line. At the next launch, a `begin` without its `end` is the phase the app died
//  in — which is exactly the answer to "rốt cuộc lỗi ở đâu".
//
//  The pure logic (parsing + analysis) lives here so it is unit tested on Linux; the
//  file I/O and the signal handler live in AltStore/Diagnostics/OperationJournalRecorder.swift.
//

import Foundation

/// One line of the journal.
public struct JournalEntry: Codable, Equatable, Sendable {

    public enum Kind: String, Codable, Sendable {
        /// A phase started. Written with fsync so it survives a hard kill.
        case begin
        /// The phase finished (successfully or with an error the app could report).
        case end
        /// Free-form note inside a phase (for example "signing 12 binaries").
        case note
        /// Written from a signal handler: the process is dying right now.
        case crash
    }

    public var kind: Kind
    /// Short, stable phase name: `download`, `unzip`, `verify`, `anisette`,
    /// `profiles`, `resign`, `sign`, `zip`, `send`, `install`, `profiles-write`.
    public var phase: String
    public var timestamp: Date
    /// Resident memory at the moment of the entry, when known. Makes "killed for
    /// memory" distinguishable from "exit(-1)".
    public var residentBytes: Int64?
    public var detail: String?

    public init(kind: Kind,
                phase: String,
                timestamp: Date = Date(),
                residentBytes: Int64? = nil,
                detail: String? = nil) {
        self.kind = kind
        self.phase = phase
        self.timestamp = timestamp
        self.residentBytes = residentBytes
        self.detail = detail
    }

    private enum CodingKeys: String, CodingKey {
        case kind, phase, timestamp, residentBytes, detail, signo
    }

    /// Lenient on purpose: the `crash` line is written by a signal handler that only
    /// uses async-signal-safe calls, so it carries no timestamp (and no memory figure).
    /// A journal entry must never be dropped just because it is short.
    public init(from decoder: Decoder) throws {
        let container = try decoder.container(keyedBy: CodingKeys.self)

        self.kind = try container.decode(Kind.self, forKey: .kind)
        self.phase = try container.decode(String.self, forKey: .phase)
        self.timestamp = try container.decodeIfPresent(Date.self, forKey: .timestamp) ?? Date(timeIntervalSince1970: 0)
        self.residentBytes = try container.decodeIfPresent(Int64.self, forKey: .residentBytes)

        var detail = try container.decodeIfPresent(String.self, forKey: .detail)
        if let signo = try container.decodeIfPresent(Int.self, forKey: .signo) {
            detail = detail.map { "\($0) (signal \(signo))" } ?? "signal \(signo)"
        }
        self.detail = detail
    }

    public func encode(to encoder: Encoder) throws {
        var container = encoder.container(keyedBy: CodingKeys.self)

        try container.encode(self.kind, forKey: .kind)
        try container.encode(self.phase, forKey: .phase)
        try container.encode(self.timestamp, forKey: .timestamp)
        try container.encodeIfPresent(self.residentBytes, forKey: .residentBytes)
        try container.encodeIfPresent(self.detail, forKey: .detail)
    }
}

public enum JournalAnalysis {

    /// The phase the app died in.
    public struct UnfinishedPhase: Equatable, Sendable {
        public var phase: String
        public var startedAt: Date
        public var residentBytes: Int64?
        public var notes: [String]
        public var diedFromSignal: Bool

        public init(phase: String,
                    startedAt: Date,
                    residentBytes: Int64? = nil,
                    notes: [String] = [],
                    diedFromSignal: Bool = false) {
            self.phase = phase
            self.startedAt = startedAt
            self.residentBytes = residentBytes
            self.notes = notes
            self.diedFromSignal = diedFromSignal
        }
    }

    /// Finds the phase that began but never ended.
    ///
    /// * A `crash` entry wins: the handler ran, so the last `begin` is the phase.
    /// * Otherwise, phases are matched as a stack (begin pushes, end pops by name), so
    ///   nested phases such as `resign` → `sign` resolve to the innermost one.
    public static func unfinishedPhase(in entries: [JournalEntry]) -> UnfinishedPhase? {
        var stack: [JournalEntry] = []

        for entry in entries {
            switch entry.kind {
            case .begin:
                stack.append(entry)

            case .end:
                if let index = stack.lastIndex(where: { $0.phase == entry.phase }) {
                    stack.removeSubrange(index...)
                }

            case .note:
                continue

            case .crash:
                guard let innermost = stack.last ?? entries.last(where: { $0.kind == .begin }) else {
                    return UnfinishedPhase(phase: entry.phase,
                                           startedAt: entry.timestamp,
                                           residentBytes: entry.residentBytes,
                                           notes: entry.detail.map { [$0] } ?? [],
                                           diedFromSignal: true)
                }

                return UnfinishedPhase(phase: innermost.phase,
                                       startedAt: innermost.timestamp,
                                       residentBytes: entry.residentBytes ?? innermost.residentBytes,
                                       notes: stack.map { "\($0.phase) started" } + (entry.detail.map { [$0] } ?? []),
                                       diedFromSignal: true)
            }
        }

        guard let innermost = stack.last else { return nil }

        let notes = stack.dropLast().map { "\($0.phase) was also in progress" }
            + entries.filter { $0.kind == .note && $0.phase == innermost.phase }.compactMap { $0.detail }

        return UnfinishedPhase(phase: innermost.phase,
                               startedAt: innermost.timestamp,
                               residentBytes: innermost.residentBytes,
                               notes: notes,
                               diedFromSignal: false)
    }

    /// Maps a journal phase onto the diagnosis stage the log UI groups by, so a crash
    /// shows up in the same place a reported error in that step would.
    public static func stage(forPhase phase: String) -> DiagnosisStage {
        switch phase {
        case "download", "unzip", "unzip-ipa":
            return .download
        case "verify", "verify-ipa", "hash":
            return .verification
        case "anisette", "anisette-refresh":
            return .anisette
        case "auth", "authenticate":
            return .authentication
        case "profiles", "profiles-fetch", "profiles-write":
            return .provisioningProfile
        case "resign", "sign", "sign-binaries", "zip", "zip-ipa":
            return .resigning
        case "send", "upload":
            return .transport
        case "install", "install-coordination", "install-workspace":
            return .installation
        case "self-install":
            return .selfInstallation
        default:
            return .unknown
        }
    }

    /// Human-readable diagnosis text for an unfinished phase.
    public static func explain(_ unfinished: UnfinishedPhase, now: Date = Date()) -> String {
        let seconds = max(0, now.timeIntervalSince(unfinished.startedAt))
        let memory = unfinished.residentBytes.map { ByteCountFormatter.string(fromByteCount: $0, countStyle: .memory) } ?? "unknown"

        var text = "The app stopped while running the \"\(unfinished.phase)\" step "
        text += String(format: "(it started %.0f seconds before the app disappeared, resident memory %@). ", seconds, memory)
        text += unfinished.diedFromSignal
            ? "A crash signal was caught in that step. "
            : "No error was reported for that step, so the process was terminated from inside it — either C code called exit() (ldid does this when it rejects a binary: `_assert` compiles to exit(-1)) or iOS killed the app for memory (jetsam). "
        return text
    }

    /// Decodes a JSON-lines journal, skipping truncated/garbage lines (a process that
    /// died mid-write leaves one).
    public static func decode(_ data: Data, decoder: JSONDecoder = JournalAnalysis.defaultDecoder) -> [JournalEntry] {
        guard let text = String(data: data, encoding: .utf8) else { return [] }

        return text.split(separator: "\n").compactMap { line in
            guard let lineData = line.data(using: .utf8) else { return nil }
            return try? decoder.decode(JournalEntry.self, from: lineData)
        }
    }

    public static var defaultDecoder: JSONDecoder {
        let decoder = JSONDecoder()
        decoder.dateDecodingStrategy = .secondsSince1970
        return decoder
    }

    public static func encoder() -> JSONEncoder {
        let encoder = JSONEncoder()
        encoder.dateEncodingStrategy = .secondsSince1970
        return encoder
    }
}
