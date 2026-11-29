//
//  ForkDiagnosticsExport.swift
//  AltStore (fork)
//
//  Round 22 — the crash that could not be read.
//
//  The user reported the Settings tab closing instantly on build 93 and — this is the important
//  part — **no .ips in Settings → Privacy → Analytics Data**. That is a trap for this fork: the only
//  way to read the crash journal was Settings → View Diagnosis Log, i.e. the very screen that was
//  dying. A crash you cannot read is worse than a crash, because every fix is a guess.
//
//  So the diagnosis directory (`Library/Diagnosis`, which holds `operation-journal.jsonl`,
//  `stderr.log` and `reports.jsonl`) is mirrored into the app's **Documents** folder at every
//  launch, and `UIFileSharingEnabled` / `LSSupportsOpeningDocumentsInPlace` are now on in Info.plist.
//  Documents is visible from the Files app (and from Filza), so the journal is reachable even when
//  the UI is not:
//
//      On My iPhone → AltStore → AltStore-Diagnostics → operation-journal.jsonl
//
//  The journal is written with `fsync` before a fatal signal is re-raised, so the last line of the
//  mirrored file is the phase the app died in.
//

import Foundation

enum ForkDiagnosticsExport {

    /// Where the mirrored copy lives, relative to Documents. Kept stable: it is quoted in reports.
    static let directoryName = "AltStore-Diagnostics"

    /// Copies the diagnosis directory into Documents. Never throws, never blocks on anything that
    /// can fail loudly: this runs at every launch, including the launch that follows a crash.
    static func mirrorToDocuments(recoveredSession: String? = nil)
    {
        let fileManager = FileManager.default

        guard let documentsURL = fileManager.urls(for: .documentDirectory, in: .userDomainMask).first else { return }

        let destinationURL = documentsURL.appendingPathComponent(Self.directoryName, isDirectory: true)
        try? fileManager.createDirectory(at: destinationURL, withIntermediateDirectories: true)

        let sourceURL = DiagnosisRecorder.defaultLogURL.deletingLastPathComponent()
        let names = ["operation-journal.jsonl",
                     "operation-journal.previous.jsonl",
                     "stderr.log",
                     "reports.jsonl"]

        for name in names
        {
            let from = sourceURL.appendingPathComponent(name)
            let to = destinationURL.appendingPathComponent(name)

            guard fileManager.fileExists(atPath: from.path) else { continue }

            try? fileManager.removeItem(at: to)
            try? fileManager.copyItem(at: from, to: to)
        }

        let header = """
            AltStore fork — on-device diagnostics
            ====================================
            build:      \(ForkBuildStamp.description)
            iOS:        \(ProcessInfo.processInfo.operatingSystemVersionString)
            copied at:  \(ISO8601DateFormatter().string(from: Date()))
            last crash: \(recoveredSession ?? "none recorded for the previous launch")

            Files:
              operation-journal.jsonl          ← the phase-by-phase journal; its last line is where
                                                 the previous launch died (written with fsync before
                                                 the fatal signal is re-raised)
              operation-journal.previous.jsonl ← the journal rotated by that crash
              stderr.log                       ← stderr, last 1200 characters are quoted in reports
              reports.jsonl                    ← the reports Settings → View Diagnosis Log shows

            If the app dies before it can draw a screen, send operation-journal.jsonl and
            stderr.log: those two name the step, which is all that is needed to fix it.
            """

        try? header.write(to: destinationURL.appendingPathComponent("README.txt"),
                          atomically: true,
                          encoding: .utf8)
    }
}
