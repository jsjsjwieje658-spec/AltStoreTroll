//
//  OperationJournalRecorder.swift
//  AltStore (fork: embedded AltServer)
//
//  iOS-side half of the crash journal (the testable logic is
//  ForkKit/Diagnostics/OperationJournal.swift).
//
//  Three jobs, all of them about *seeing* a crash that produces no error:
//
//   1. Write `begin` / `end` lines for every pipeline step, flushed with fsync, so the
//      next launch knows exactly which step the process died in.
//   2. Redirect stderr to a file. ldid (bundled in AltSign) reports the reason it
//      rejects a Mach-O with `fprintf(stderr, ...)` and then calls `exit(-1)`. On a
//      device stderr is /dev/null, so this was previously invisible; with the
//      redirect the reason is still on disk after the process is gone.
//   3. Install signal handlers that append a `crash` line (only async-signal-safe
//      calls: write(2)), then re-raise with the default handler so iOS also writes a
//      normal crash report into Settings → Privacy & Security → Analytics Data.
//

import Darwin
import Foundation
import os.log

// No `import ForkKit`: the ForkKit sources are compiled directly into the app target
// (see scripts/pbxproj-fork-files.py), there is no separate module in Xcode.

final class OperationJournalRecorder {

    static let shared = OperationJournalRecorder()

    /// Posted after a previous crash has been turned into a diagnosis report.
    static let didRecoverCrashNotification = Notification.Name("io.altstore.OperationJournal.didRecoverCrash")

    private let log = OSLog(subsystem: "io.altstore.AltStore", category: "OperationJournal")
    private let queue = DispatchQueue(label: "io.altstore.operationJournal", qos: .utility)
    private let encoder = JournalAnalysis.encoder()

    private var handle: FileHandle?
    private var isStarted = false
    /// Innermost phase currently open, used by `checkpoint()` and by nested phases.
    private var openPhases: [String] = []

    private init() {}

    // MARK: Locations

    private static var diagnosisDirectoryURL: URL {
        DiagnosisRecorder.defaultLogURL.deletingLastPathComponent()
    }

    static var journalURL: URL {
        self.diagnosisDirectoryURL.appendingPathComponent("operation-journal.jsonl")
    }

    static var stderrURL: URL {
        self.diagnosisDirectoryURL.appendingPathComponent("stderr.log")
    }

    /// Set once at launch, before any handler can fire. Async-signal-safe to read.
    private static let phaseScratch = UnsafeMutablePointer<CChar>.allocate(capacity: 96)
    private static let lineScratch = UnsafeMutablePointer<CChar>.allocate(capacity: 192)
    /// 32 frames × up to ~120 bytes of text is more than 2 KB; the writer stops before
    /// overflowing and the JSON stays valid because it only truncates whole frames…
    /// which is why the buffer is generous (4 KB) and frames are written atomically.
    static let backtraceScratchSize = 4096
    private static let backtraceScratch = UnsafeMutablePointer<CChar>.allocate(capacity: 4096)
    static let frameCapacity = 40
    private static let frameBuffer = UnsafeMutablePointer<UnsafeMutableRawPointer?>.allocate(capacity: 40)

    /// Count of frames `_Unwind_Backtrace` collected into `frameBuffer`; written from the
    /// unwind callback, so it is a plain static var (no allocation, no locking).
    private static var unwindFrameCount = 0

    typealias UnwindCallback = @convention(c) (UnsafeMutableRawPointer?, UnsafeMutableRawPointer?) -> Int32
    typealias UnwindBacktraceFunction = @convention(c) (UnwindCallback?, UnsafeMutableRawPointer?) -> Int32
    typealias UnwindGetIPFunction = @convention(c) (UnsafeMutableRawPointer?) -> UInt

    /// `_Unwind_Backtrace` walks the compact-unwind tables, so it still produces a full
    /// stack in Release builds where arm64 omits frame pointers. `backtrace()` relies on
    /// that chain and returned exactly two frames (the handler's own) on device:
    ///
    ///     AltStore +0x11d6c …writeBacktrace ← AltStore +0x12318 …handleFatalSignal
    ///
    /// …which is useless for locating a trap. These live in libSystem on iOS and in
    /// libgcc_s on Linux, so they are resolved with `dlsym` like `backtrace`/`dladdr`.
    static let unwindBacktraceFunction: UnwindBacktraceFunction? = {
        guard let symbol = dlsym(UnsafeMutableRawPointer(bitPattern: -2), "_Unwind_Backtrace") else { return nil }
        return unsafeBitCast(symbol, to: UnwindBacktraceFunction.self)
    }()

    static let unwindGetIPFunction: UnwindGetIPFunction? = {
        guard let symbol = dlsym(UnsafeMutableRawPointer(bitPattern: -2), "_Unwind_GetIP") else { return nil }
        return unsafeBitCast(symbol, to: UnwindGetIPFunction.self)
    }()

    /// `Self` is not allowed in a stored-property initializer, hence the explicit type
    /// name. The callback cannot capture anything either (it is a C function pointer), so
    /// it only touches these preallocated statics.
    static let unwindCallback: UnwindCallback = { context, _ in
        let ip = OperationJournalRecorder.unwindGetIPFunction?(context) ?? 0
        let index = OperationJournalRecorder.unwindFrameCount
        if ip != 0, index < OperationJournalRecorder.frameCapacity
        {
            OperationJournalRecorder.frameBuffer[index] = UnsafeMutableRawPointer(bitPattern: ip)
            OperationJournalRecorder.unwindFrameCount = index + 1
        }
        return 0  // _URC_NO_REASON: keep walking
    }
    /// Static hex digits: `Array("0123456789abcdef".utf8)` would allocate per frame.
    static let hexDigits: [UInt8] = Array("0123456789abcdef".utf8)
    private static var signalFD: Int32 = -1

    // MARK: Lifecycle

    /// Call as the very first thing in `application(_:didFinishLaunchingWithOptions:)`.
    func start() {
        guard !self.isStarted else { return }
        self.isStarted = true

        self.redirectStandardError()

        do {
            try FileManager.default.createDirectory(at: Self.diagnosisDirectoryURL, withIntermediateDirectories: true)
            if !FileManager.default.fileExists(atPath: Self.journalURL.path) {
                FileManager.default.createFile(atPath: Self.journalURL.path, contents: nil)
            }
            let handle = try FileHandle(forWritingTo: Self.journalURL)
            try handle.seekToEnd()
            self.handle = handle
            Self.signalFD = handle.fileDescriptor
        } catch {
            os_log("Cannot open operation journal: %{public}@", log: self.log, type: .error, error.localizedDescription)
        }

        // Resolve `backtrace`/`dladdr` now: those are lazy `static let`s, and letting the
        // first access happen inside the signal handler would take a lock (`swift_once`)
        // in the crash path — the classic way a crash handler turns a crash into a hang.
        _ = Self.backtraceFunction
        _ = Self.dladdrFunction
        _ = Self.unwindBacktraceFunction
        _ = Self.unwindGetIPFunction
        _ = Self.unwindCallback

        self.installSignalHandlers()
    }

    private func redirectStandardError() {
        let path = Self.stderrURL.path
        try? FileManager.default.createDirectory(at: Self.diagnosisDirectoryURL, withIntermediateDirectories: true)

        // Keep the log from growing without bound across many launches.
        if let size = (try? FileManager.default.attributesOfItem(atPath: path))?[.size] as? Int, size > 256 * 1024 {
            try? FileManager.default.removeItem(atPath: path)
        }

        _ = freopen(path, "a", stderr)
        _ = freopen(path, "a", stdout)
        setvbuf(stderr, nil, _IOLBF, 0)
        setvbuf(stdout, nil, _IOLBF, 0)
    }

    private func installSignalHandlers() {
        // Only "the process is being killed" signals. A Swift trap is SIGTRAP/SIGILL,
        // `abort()` (precondition/fatalError in release) is SIGABRT, and a bad memory
        // access is SIGSEGV/SIGBUS.
        for signo in [SIGABRT, SIGILL, SIGSEGV, SIGBUS, SIGTRAP, SIGFPE] {
            var action = sigaction()
            action.__sigaction_u.__sa_handler = { received in
                OperationJournalRecorder.handleFatalSignal(received)
            }
            action.sa_flags = SA_RESETHAND
            sigemptyset(&action.sa_mask)
            sigaction(signo, &action, nil)
        }
    }

    // MARK: Phases

    /// Marks the start of a pipeline phase. Cheap (one small fsync'd write).
    func begin(_ phase: String, detail: String? = nil) {
        self.queue.sync {
            self.openPhases.append(phase)
            self.appendEntry(.begin, phase: phase, detail: detail)
        }
        self.updateSignalPhase(phase)
    }

    /// Marks the end of a phase. `detail` is used for failures so the log keeps the
    /// reason next to the step.
    func end(_ phase: String, detail: String? = nil) {
        self.queue.sync {
            if let index = self.openPhases.lastIndex(of: phase) {
                self.openPhases.removeSubrange(index...)
            }
            self.appendEntry(.end, phase: phase, detail: detail)
        }
        self.updateSignalPhase(self.openPhases.last ?? "idle")
    }

    /// Note inside the current (or given) phase, without changing phase state.
    func note(_ phase: String? = nil, _ detail: String) {
        self.queue.sync {
            self.appendEntry(.note, phase: phase ?? self.openPhases.last ?? "idle", detail: detail)
        }
    }

    /// Runs `body` between `begin` and `end`, recording the throwing path too.
    /// Nested use is fine: phases are tracked as a stack.
    @discardableResult
    func track<T>(_ phase: String, detail: String? = nil, _ body: () throws -> T) rethrows -> T {
        self.begin(phase, detail: detail)
        do {
            let value = try body()
            self.end(phase)
            return value
        } catch {
            self.end(phase, detail: "threw: \(error.localizedDescription)")
            throw error
        }
    }

    /// Resident memory right now; the number that separates "jetsam" from "exit()".
    static func residentMemoryBytes() -> Int64? {
        var info = mach_task_basic_info()
        var count = mach_msg_type_number_t(MemoryLayout<mach_task_basic_info>.size / MemoryLayout<natural_t>.size)
        let result = withUnsafeMutablePointer(to: &info) { pointer in
            pointer.withMemoryRebound(to: integer_t.self, capacity: Int(count)) { rebound in
                task_info(mach_task_self_, task_flavor_t(MACH_TASK_BASIC_INFO), rebound, &count)
            }
        }
        return result == KERN_SUCCESS ? Int64(info.resident_size) : nil
    }

    // MARK: Reading / recovery

    /// Turns the previous launch's unfinished phase into a diagnosis report.
    /// Call after `start()`. Returns the phase name that was recovered, if any.
    @discardableResult
    func recoverPreviousSession() -> String? {
        let entries: [JournalEntry]
        do {
            let data = try Data(contentsOf: Self.journalURL)
            entries = JournalAnalysis.decode(data)
        } catch {
            return nil
        }

        guard !entries.isEmpty else { return nil }
        guard let unfinished = JournalAnalysis.unfinishedPhase(in: entries) else {
            self.rotateJournal(entries: [])
            return nil
        }

        // A phase that never closed because the user force-quit or the watchdog fired
        // is still worth reporting: either way the step did not complete.
        let stderrTail = Self.stderrTail()
        let explanation = JournalAnalysis.explain(unfinished)

        var evidence: [DiagnosisEvidence] = [
            DiagnosisEvidence(key: "journal.phase", value: unfinished.phase),
            DiagnosisEvidence(key: "journal.started", value: Self.iso(unfinished.startedAt)),
            DiagnosisEvidence(key: "journal.diedFromSignal", value: unfinished.diedFromSignal ? "yes" : "no"),
            DiagnosisEvidence(key: "journal.signal", value: unfinished.signal.map { "\($0)" } ?? "none"),
            DiagnosisEvidence(key: "journal.signalName", value: JournalAnalysis.signalName(unfinished.signal)),
            DiagnosisEvidence(key: "journal.resident", value: unfinished.residentBytes.map { "\($0)" } ?? "unknown"),
            DiagnosisEvidence(key: "journal.residentHuman", value: unfinished.residentBytes.map { ByteCountFormatter.string(fromByteCount: $0, countStyle: .memory) } ?? "unknown"),
            DiagnosisEvidence(key: "journal.openPhases", value: unfinished.notes.joined(separator: " | "))
        ]

        if !unfinished.backtrace.isEmpty {
            // The frames are what make a silent trap actionable: they name the binary,
            // the offset inside it and (when the symbol table survives) the function.
            evidence.append(DiagnosisEvidence(key: "journal.backtrace",
                                              value: unfinished.backtrace.prefix(16).joined(separator: " ← ")))
            evidence.append(DiagnosisEvidence(key: "journal.backtraceFrames",
                                              value: "\(unfinished.backtrace.count)"))
        }

        if unfinished.signal == 5 {
            evidence.append(DiagnosisEvidence(key: "journal.hint",
                                              value: "SIGTRAP is a Swift/C trap, never a memory kill: fatalError, precondition, force-unwrapped nil, index out of range, `as!`, double-resumed CheckedContinuation, or __builtin_trap()/assert in C. Read journal.backtrace top-down. A top frame named `one-time initialization function for X` (inside _dispatch_once_callout) means a lazy global's initializer trapped — usually a force-unwrap of a value that does not exist on a TrollStore build, such as an application-group container."))
        }

        if !stderrTail.isEmpty {
            evidence.append(DiagnosisEvidence(key: "stderr.tail", value: stderrTail))
        }

        // A memory number near the jetsam limit plus a non-signal death is jetsam.
        if let resident = unfinished.residentBytes, resident > 300 * 1024 * 1024, !unfinished.diedFromSignal {
            evidence.append(DiagnosisEvidence(key: "journal.hint", value: "resident above 300 MB with no signal — consistent with jetsam (out of memory), not exit()"))
        }

        DiagnosisRecorder.shared.recordCrashJournal(phase: unfinished.phase,
                                                    explanation: explanation,
                                                    evidence: evidence,
                                                    journalTail: entries.suffix(12).map(Self.describe))

        self.rotateJournal(entries: [])
        NotificationCenter.default.post(name: Self.didRecoverCrashNotification, object: self)
        return unfinished.phase
    }

    private func rotateJournal(entries: [JournalEntry]) {
        self.queue.sync {
            _ = try? self.handle?.close()
            self.handle = nil

            let archiveURL = Self.diagnosisDirectoryURL.appendingPathComponent("operation-journal.previous.jsonl")
            try? FileManager.default.removeItem(at: archiveURL)
            try? FileManager.default.moveItem(at: Self.journalURL, to: archiveURL)

            FileManager.default.createFile(atPath: Self.journalURL.path, contents: nil)
            self.handle = try? FileHandle(forWritingTo: Self.journalURL)
            try? self.handle?.seekToEnd()
            Self.signalFD = self.handle?.fileDescriptor ?? -1
        }
    }

    /// Last lines of captured stderr — this is where ldid's rejection reason lands.
    static func stderrTail(maxCharacters: Int = 1200) -> String {
        guard let text = try? String(contentsOf: stderrURL, encoding: .utf8), !text.isEmpty else { return "" }
        let trimmed = text.split(separator: "\n").suffix(20).joined(separator: "\n")
        return String(trimmed.suffix(maxCharacters))
    }

    private static func describe(_ entry: JournalEntry) -> String {
        let stamp = Self.iso(entry.timestamp)
        let memory = entry.residentBytes.map { ByteCountFormatter.string(fromByteCount: $0, countStyle: .memory) } ?? "-"
        return "\(stamp) \(entry.kind.rawValue) \(entry.phase) [\(memory)]\(entry.detail.map { " — \($0)" } ?? "")"
    }

    private static func iso(_ date: Date) -> String {
        let formatter = ISO8601DateFormatter()
        formatter.formatOptions = [.withInternetDateTime]
        return formatter.string(from: date)
    }

    // MARK: Writing

    private func appendEntry(_ kind: JournalEntry.Kind, phase: String, detail: String? = nil) {
        guard let handle = self.handle else { return }

        let entry = JournalEntry(kind: kind,
                                 phase: phase,
                                 timestamp: Date(),
                                 residentBytes: OperationJournalRecorder.residentMemoryBytes(),
                                 detail: detail)

        guard var data = try? self.encoder.encode(entry) else { return }
        data.append(0x0A)

        do {
            try handle.write(contentsOf: data)
            // fsync on begin: this line is the only thing that survives a hard kill.
            // end/note are cheap, but the file is tiny (a few KB per install) so we
            // flush everything and never have to reason about ordering.
            try handle.synchronize()
        } catch {
            os_log("Journal write failed: %{public}@", log: self.log, type: .error, error.localizedDescription)
        }
    }

    // MARK: Signal handler (async-signal-safe: write(2) + strlen/memcpy only)

    private func updateSignalPhase(_ phase: String) {
        _ = phase.withCString { source in
            strlcpy(Self.phaseScratch, source, 96)
        }
    }

    /// Called from a signal handler. Must not allocate, lock, or call into Swift runtime
    /// machinery; the only calls are write(2)/backtrace/dladdr/strlen/memcpy, then the
    /// default handler.
    ///
    /// The crash line alone was not enough: every report from build `2fa-registration`
    /// said "App terminated during <phase> | signal 5" with **no message on stderr**, so
    /// the trap could not be located at all. A SIGTRAP with no text is one of
    /// `fatalError`/`precondition`, a force-unwrapped nil, an out-of-range index, a failed
    /// `as!`, a double-resumed `CheckedContinuation`, `__builtin_trap()`, or a libdispatch/
    /// malloc assertion — and the call stack is the only thing that separates them.
    fileprivate static func handleFatalSignal(_ signo: Int32) {
        let fd = Self.signalFD
        if fd >= 0 {
            let line = Self.lineScratch
            var offset = 0

            func append(_ text: UnsafePointer<CChar>) {
                let length = strlen(text)
                memcpy(line + offset, text, length)
                offset += length
            }

            append("{\"kind\":\"crash\",\"phase\":\"")
            append(UnsafePointer(Self.phaseScratch))
            append("\",\"signo\":")
            // Two-digit unsigned formatting without printf (small ints only).
            let value = signo
            if value >= 10 {
                line[offset] = CChar(48 + (value / 10) % 10); offset += 1
            }
            line[offset] = CChar(48 + value % 10); offset += 1
            line[offset] = CChar(125)  // }
            line[offset + 1] = CChar(10)  // \n
            offset += 2

            _ = write(fd, line, offset)
            _ = fsync(fd)

            Self.writeBacktrace(fd: fd)
        }

        // Re-raise with the default action so iOS still writes a crash report the user
        // can find in Settings → Privacy & Security → Analytics Data.
        signal(signo, SIG_DFL)
        raise(signo)
    }

    // MARK: Crash stack

    /// Layout of Darwin's `Dl_info` (dlfcn.h) and of glibc's, which is identical.
    /// Declared here instead of using the imported struct because `backtrace`/`dladdr`
    /// are resolved with `dlsym`: that removes any dependency on the SDK exposing
    /// `execinfo.h`/`dlfcn.h` to Swift, and lets the same code be exercised on Linux.
    struct CrashDlInfo {
        var dliFname: UnsafePointer<CChar>?
        var dliFbase: UnsafeMutableRawPointer?
        var dliSname: UnsafePointer<CChar>?
        var dliSaddr: UnsafeMutableRawPointer?
    }

    typealias BacktraceFunction = @convention(c) (UnsafeMutablePointer<UnsafeMutableRawPointer?>?, Int32) -> Int32
    /// The struct argument is passed as a raw pointer: a struct containing C pointers is
    /// not "representable in Objective-C", so it cannot appear in a `@convention(c)`
    /// signature directly.
    typealias DladdrFunction = @convention(c) (UnsafeRawPointer?, UnsafeMutableRawPointer?) -> Int32

    /// `backtrace` is in libSystem/libc but not always visible to Swift; `dlsym` always is.
    static let backtraceFunction: BacktraceFunction? = {
        guard let symbol = dlsym(UnsafeMutableRawPointer(bitPattern: -2), "backtrace") else { return nil }
        return unsafeBitCast(symbol, to: BacktraceFunction.self)
    }()

    static let dladdrFunction: DladdrFunction? = {
        guard let symbol = dlsym(UnsafeMutableRawPointer(bitPattern: -2), "dladdr") else { return nil }
        return unsafeBitCast(symbol, to: DladdrFunction.self)
    }()

    /// True when the last capture came from `_Unwind_Backtrace` (the reliable path on
    /// arm64 Release builds).
    private static var usedUnwindCapture = false

    /// Captures the faulting stack, preferring `_Unwind_Backtrace`.
    private static func captureFrames() -> Int32 {
        Self.unwindFrameCount = 0
        Self.usedUnwindCapture = false

        if let unwind = Self.unwindBacktraceFunction, Self.unwindGetIPFunction != nil
        {
            _ = unwind(Self.unwindCallback, nil)
            if Self.unwindFrameCount > 0
            {
                Self.usedUnwindCapture = true
                return Int32(Self.unwindFrameCount)
            }
        }

        guard let backtrace = Self.backtraceFunction else { return 0 }
        return backtrace(Self.frameBuffer, Int32(Self.frameCapacity))
    }

    /// Drops the frames belonging to this handler (`writeBacktrace` → `handleFatalSignal`
    /// → `__sigtramp`), so the first reported frame is the one that actually trapped.
    private static func isHandlerFrame(_ address: UnsafeMutableRawPointer?) -> Bool {
        guard let dladdr = Self.dladdrFunction, let address else { return false }

        var info = CrashDlInfo()
        let resolved = withUnsafeMutablePointer(to: &info) { pointer in
            dladdr(address, UnsafeMutableRawPointer(pointer))
        }
        guard resolved != 0, let symbol = info.dliSname else { return false }

        return strstr(symbol, "writeBacktrace") != nil
            || strstr(symbol, "handleFatalSignal") != nil
            || strstr(symbol, "sigtramp") != nil
    }

    /// Writes `{"kind":"backtrace","phase":"…","frames":["image +0x… symbol", …]}`.
    ///
    /// This is the instrument the previous build was missing: every crash report from
    /// `2fa-registration` said "App terminated during <phase> | signal 5" with **no text
    /// on stderr**, which makes the trap unfindable by inspection. Nothing here
    /// allocates: pre-allocated buffers, a static hex table, `write(2)`.
    private static func writeBacktrace(fd: Int32) {
        let count = Self.captureFrames()
        guard count > 0 else { return }

        let line = Self.backtraceScratch

        func put(_ cursor: Int, _ text: UnsafePointer<CChar>) -> Int {
            let length = strlen(text)
            guard cursor + length < Self.backtraceScratchSize else { return cursor }
            memcpy(line + cursor, text, length)
            return cursor + length
        }

        func putHex(_ cursor: Int, _ value: UInt, digitsLimit: Int) -> Int {
            let table = Self.hexDigits
            var cursor = cursor
            var started = false
            var shift = (digitsLimit - 1) * 4
            while shift >= 0 {
                let nibble = Int((value >> UInt(shift)) & 0xF)
                if nibble != 0 || started || shift == 0 {
                    started = true
                    guard cursor < Self.backtraceScratchSize - 2 else { return cursor }
                    line[cursor] = CChar(bitPattern: table[nibble])
                    cursor += 1
                }
                shift -= 4
            }
            return cursor
        }

        var cursor = put(0, "{\"kind\":\"backtrace\",\"phase\":\"")
        cursor = put(cursor, UnsafePointer(Self.phaseScratch))
        cursor = put(cursor, "\",\"capture\":\"")
        cursor = put(cursor, Self.usedUnwindCapture ? "unwind" : "backtrace")
        cursor = put(cursor, "\",\"frames\":[")

        var wroteFrame = false
        for index in 0 ..< Int(count) {
            guard !Self.isHandlerFrame(Self.frameBuffer[index]) else { continue }
            if wroteFrame { cursor = put(cursor, ",") }
            wroteFrame = true
            cursor = put(cursor, "\"")

            let address = Self.frameBuffer[index]
            var resolved = false
            if let dladdr = Self.dladdrFunction {
                var info = CrashDlInfo()
                let resolvedPointer = withUnsafeMutablePointer(to: &info) { pointer in
                    dladdr(address, UnsafeMutableRawPointer(pointer))
                }
                if resolvedPointer != 0, let image = info.dliFname {
                    cursor = put(cursor, image)
                    let base = UInt(bitPattern: address) &- UInt(bitPattern: info.dliFbase)
                    cursor = put(cursor, " +0x")
                    cursor = putHex(cursor, base, digitsLimit: 12)
                    if let symbol = info.dliSname {
                        cursor = put(cursor, " ")
                        cursor = put(cursor, symbol)
                    }
                    resolved = true
                }
            }

            if !resolved {
                cursor = put(cursor, "0x")
                cursor = putHex(cursor, UInt(bitPattern: address), digitsLimit: 16)
            }

            guard cursor < Self.backtraceScratchSize - 4 else { break }
            line[cursor] = CChar(34)  // closing quote keeps the JSON valid up to here
            cursor += 1
        }

        guard cursor < Self.backtraceScratchSize - 4 else { return }
        line[cursor] = CChar(93)  // ]
        cursor += 1
        line[cursor] = CChar(125)  // }
        cursor += 1
        line[cursor] = CChar(10)  // newline
        cursor += 1

        _ = write(fd, line, cursor)
        _ = fsync(fd)
    }
}
