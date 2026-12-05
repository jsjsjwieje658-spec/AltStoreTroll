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
        /// Written immediately after `crash`: the call stack at the trap, one frame per
        /// element of `frames`. A trap that prints nothing (Swift `fatalError` compiled
        /// without the message, `__builtin_trap()`, libdispatch/malloc assertions) is
        /// undiagnosable without it.
        case backtrace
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
    /// Only on `crash` entries: the signal that killed the process.
    public var signal: Int?
    /// Only on `backtrace` entries: "image +0xoffset symbol" per frame.
    public var frames: [String]?

    public init(kind: Kind,
                phase: String,
                timestamp: Date = Date(),
                residentBytes: Int64? = nil,
                detail: String? = nil,
                signal: Int? = nil,
                frames: [String]? = nil) {
        self.kind = kind
        self.phase = phase
        self.timestamp = timestamp
        self.residentBytes = residentBytes
        self.detail = detail
        self.signal = signal
        self.frames = frames
    }

    private enum CodingKeys: String, CodingKey {
        case kind, phase, timestamp, residentBytes, detail, signo, frames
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
        self.signal = try container.decodeIfPresent(Int.self, forKey: .signo)
        if let signo = self.signal {
            detail = detail.map { "\($0) (signal \(signo))" } ?? "signal \(signo)"
        }
        self.detail = detail
        self.frames = try container.decodeIfPresent([String].self, forKey: .frames)
    }

    public func encode(to encoder: Encoder) throws {
        var container = encoder.container(keyedBy: CodingKeys.self)

        try container.encode(self.kind, forKey: .kind)
        try container.encode(self.phase, forKey: .phase)
        try container.encode(self.timestamp, forKey: .timestamp)
        try container.encodeIfPresent(self.residentBytes, forKey: .residentBytes)
        try container.encodeIfPresent(self.detail, forKey: .detail)
        try container.encodeIfPresent(self.signal, forKey: .signo)
        try container.encodeIfPresent(self.frames, forKey: .frames)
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
        /// Signal that ended the process, when the handler caught one.
        public var signal: Int?
        /// Call stack captured inside the signal handler ("image +0x… symbol").
        public var backtrace: [String]

        public init(phase: String,
                    startedAt: Date,
                    residentBytes: Int64? = nil,
                    notes: [String] = [],
                    diedFromSignal: Bool = false,
                    signal: Int? = nil,
                    backtrace: [String] = []) {
            self.phase = phase
            self.startedAt = startedAt
            self.residentBytes = residentBytes
            self.notes = notes
            self.diedFromSignal = diedFromSignal
            self.signal = signal
            self.backtrace = backtrace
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

            case .note, .backtrace:
                continue

            case .crash:
                // The handler always writes the backtrace line right after the crash
                // line; it describes the same moment, so pull it in here.
                let frames = entries.drop(while: { $0 != entry })
                    .first(where: { $0.kind == .backtrace })?.frames ?? []

                guard let innermost = stack.last ?? entries.last(where: { $0.kind == .begin }) else {
                    return UnfinishedPhase(phase: entry.phase,
                                           startedAt: entry.timestamp,
                                           residentBytes: entry.residentBytes,
                                           notes: entry.detail.map { [$0] } ?? [],
                                           diedFromSignal: true,
                                           signal: entry.signal,
                                           backtrace: frames)
                }

                return UnfinishedPhase(phase: innermost.phase,
                                       startedAt: innermost.timestamp,
                                       residentBytes: entry.residentBytes ?? innermost.residentBytes,
                                       notes: stack.map { "\($0.phase) started" } + (entry.detail.map { [$0] } ?? []),
                                       diedFromSignal: true,
                                       signal: entry.signal,
                                       backtrace: frames)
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
            // Kernel-escalation phases are written as "kexp.<stage>" by the exploit
            // recorder. They are recognised by prefix so a new stage added later still
            // lands in the right group without editing this switch.
            if phase.hasPrefix("kexp.") { return .kernelExploit }
            return .unknown
        }
    }

    /// Human-readable diagnosis text for an unfinished phase.
    public static func explain(_ unfinished: UnfinishedPhase, now: Date = Date()) -> String {
        let seconds = max(0, now.timeIntervalSince(unfinished.startedAt))
        let memory = unfinished.residentBytes.map { ByteCountFormatter.string(fromByteCount: $0, countStyle: .memory) } ?? "unknown"

        var text = "The app stopped while running the \"\(unfinished.phase)\" step "
        text += String(format: "(it started %.0f seconds before the app disappeared, resident memory %@). ", seconds, memory)
        if unfinished.diedFromSignal {
            text += Self.explainSignal(unfinished.signal) + " "
        } else {
            text += "No error was reported for that step, so the process was terminated from inside it — either C code called exit() (ldid does this when it rejects a binary: `_assert` compiles to exit(-1)) or iOS killed the app for memory (jetsam). "
        }

        if !unfinished.backtrace.isEmpty {
            let frames = unfinished.backtrace.prefix(6).joined(separator: " ← ")
            text += "Crash stack (innermost first): \(frames)."
        } else if unfinished.diedFromSignal {
            text += "No stack was captured (the handler could not unwind) — the next build reports one."
        }
        return text
    }

    /// Turns a raw signal number into the sentence a user can act on.
    public static func explainSignal(_ signal: Int?) -> String {
        switch signal {
        case 5:
            return "The process trapped (SIGTRAP). That is what Swift throws for fatalError/precondition failures, force-unwrapped nil, an out-of-range index, a failed `as!` cast and a double-resumed `CheckedContinuation` — and what C code throws for `__builtin_trap()` and most `assert()`-style checks. It is never a memory-pressure kill. If the innermost frame is a `one-time initialization function for X` under `_dispatch_once_callout`, then a lazy global's initializer trapped: on a TrollStore build that is usually an app-group container that does not exist."
        case 6:
            return "The process aborted (SIGABRT) — typically an uncaught Objective-C exception or a failed `assert()` in release C code."
        case 4:
            return "The process died on an illegal instruction (SIGILL), which on arm64 is the same family as a Swift trap."
        case 10, 11:
            return "The process hit an invalid memory access (SIGBUS/SIGSEGV) — a bad pointer, a stack overflow or a corrupted heap."
        case 8:
            return "The process raised SIGFPE (arithmetic trap)."
        case 9:
            return "The process was killed (SIGKILL) without a chance to report — jetsam, watchdog or a force-quit."
        case let signal?:
            return "The process died from signal \(signal)."
        case nil:
            return "A crash signal was caught in that step."
        }
    }

    /// Short name for the report evidence (`SIGTRAP`, `SIGABRT`, …).
    public static func signalName(_ signal: Int?) -> String {
        switch signal {
        case 4: return "SIGILL"
        case 5: return "SIGTRAP"
        case 6: return "SIGABRT"
        case 8: return "SIGFPE"
        case 9: return "SIGKILL"
        case 10: return "SIGBUS"
        case 11: return "SIGSEGV"
        case let signal?: return "signal \(signal)"
        case nil: return "none"
        }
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
