//
//  SandboxEscapeProbe.swift
//  AltStore (fork: embedded AltServer)
//
//  Measures — on *this* device, every time it runs — whether the app is actually outside its
//  sandbox, instead of inferring it from an entitlement name or from the fact that a kernel
//  exploit exists.
//
//  Why this exists
//  ---------------
//  Everything the embedded AltServer does (writing `/var/MobileDevice/ProvisioningProfiles`,
//  reading another app's bundle, `task_for_pid` on an app we did not launch) is gated by the
//  sandbox and by the entitlements AMFI granted the *running binary*. Those are two different
//  things:
//
//    * TrollStore builds carry `com.apple.private.security.no-sandbox` + `platform-application`
//      in their signature, so `sandbox_check()` never runs for them.
//    * A build installed by ESign / a free Apple ID cannot carry those keys: AMFI drops them,
//      and the process starts inside the ordinary app sandbox.
//
//  A kernel r/w primitive (see `ForkKit/JIT/KernelExploitEnvironment.swift`, CVE-2025-43520) is
//  the only thing that could change the second case into the first — by rewriting this
//  process's sandbox profile and credentials from the kernel side. Until that is *measured*,
//  the honest answer is "sandboxed", and the installer must not take paths that need otherwise.
//
//  What is measured
//  ----------------
//  Six independent probes, cheapest first, each of which only succeeds outside the sandbox:
//
//    1. `/` is readable and lists `Applications` — the container profile does not allow it.
//    2. `/var/mobile/Library/Preferences` is listable (root/mobile-readable, sandbox-denied).
//    3. a file can be created in `/var/mobile/Library/AltStore` (outside the data container).
//    4. `/dev/disk0s*` can be opened for reading (`disk-image` is denied by default).
//    5. `getuid()`/`geteuid()` are 0 — what a credential patch would have to produce.
//    6. the JIT entitlement state (`CS_DEBUGGED`, `get-task-allow`) is visible on ourselves,
//       which is what the kernel stage reports even when it cannot escalate.
//
//  Probes 1–4 are read/write attempts against paths a sandboxed app cannot touch. They are
//  deliberately *harmless*: no existing file is modified, probe 3 writes into a directory the
//  fork owns the name of and removes what it wrote.
//
//  Sources
//  -------
//  * `sandbox_check` semantics: XNU `bsd/security/mac_sandbox.c` / the container profile denies
//    `file-read-data` on `/` and on other apps' containers.
//  * Device evidence (Diagnosis 1796058834, iOS 16.7.16): the TrollStore build reports
//    `entitlements.no-sandbox: present`, yet the profiles directory probe still answers
//    `EPERM` for uid mobile — entitlements and *privilege* are not the same thing, which is
//    exactly why this probe measures effects rather than names.
//

import Foundation
import Darwin
import os.log

import AltStoreCore

struct SandboxEscapeProbe {

    static let shared = SandboxEscapeProbe()

    // MARK: Result

    struct Result {
        /// True when at least one outside-container access succeeded (or the process is root).
        var isEscaped: Bool
        /// True when every outside-container probe was denied — the ordinary state of an app
        /// installed by ESign or by a free Apple ID.
        var isSandboxed: Bool
        /// Effective uid: 0 only after a credential patch.
        var effectiveUID: uid_t
        /// `CS_DEBUGGED` on our own process, from the raw syscall.
        var selfCSDebugged: Bool
        /// True when libc `csops(getpid())` hides CS_DEBUGGED that the raw syscall shows.
        var userlandCSOpsMasked: Bool
        /// One line per probe, for the Diagnosis report.
        var lines: [String]
        /// Short verdict for the Settings row.
        var summary: String
    }

    // MARK: Paths

    /// Directories a sandboxed app cannot enumerate.
    private static let outsidePaths = [
        "/Applications",
        "/var/mobile/Library/Preferences",
        "/var/containers/Bundle/Application"
    ]

    /// Directory the write probe uses. Created only if the sandbox allows it; never otherwise.
    private static let writeProbeDirectory = "/var/mobile/Library/AltStore"

    // MARK: Probe

    /// Runs every probe. Cheap (one directory listing, one tiny write, one open), safe, and
    /// idempotent. Call it from a background queue on the Settings screen and from the
    /// readiness engine's environment builder.
    func run() -> Result {
        var lines: [String] = []
        var anyOutsideAccess = false
        var everyAccessDenied = true

        // 1–2. Directory listings outside the container.
        for path in Self.outsidePaths {
            let readable = self.canList(path)
            lines.append("sandbox.probe.list[\(path)]=\(readable ? "allowed" : "denied")")
            if readable {
                anyOutsideAccess = true
                everyAccessDenied = false
            }
        }

        // 3. Write outside the container.
        let writeAllowed = self.canWriteOutsideContainer()
        lines.append("sandbox.probe.write[\(Self.writeProbeDirectory)]=\(writeAllowed ? "allowed" : "denied")")
        if writeAllowed { anyOutsideAccess = true; everyAccessDenied = false }

        // 4. Raw disk read — the strongest "no sandbox" signal that does not need root.
        let diskReadable = self.canReadRawDisk()
        lines.append("sandbox.probe.diskRead=\(diskReadable ? "allowed" : "denied")")
        if diskReadable { anyOutsideAccess = true; everyAccessDenied = false }

        // 5. Credentials. A sandbox escape alone does not change them; a kernel credential patch
        //    would. Reported separately because "read /Applications" and "be root" are different
        //    achievements, and the fork must not conflate them.
        let uid = geteuid()
        lines.append("sandbox.probe.euid=\(uid)")
        let isRoot = (uid == 0)

        // 6. Code-signing state of ourselves.
        let controller = JITController.shared
        let comparison = controller.codeSigningFlagsComparison(of: getpid())
        let raw = comparison.raw
        let libc = comparison.libc
        let debugged = raw.map { JITSupport.isDebugged(csFlags: $0) } ?? false
        let masked = raw != nil && libc != nil
            && (raw.map { JITSupport.isDebugged(csFlags: $0) } ?? false)
            && !(libc.map { JITSupport.isDebugged(csFlags: $0) } ?? false)
        lines.append("sandbox.probe.csRaw=\(raw.map { String(format: "0x%x", $0) } ?? "unreadable")")
        lines.append("sandbox.probe.csLibc=\(libc.map { String(format: "0x%x", $0) } ?? "unreadable")")
        lines.append("sandbox.probe.csDebugged=\(debugged)")
        lines.append("sandbox.probe.userlandMasked=\(masked)")

        // A build that was never sandboxed to begin with (TrollStore) reads /Applications
        // through its entitlements; a build that a kernel stage freed reads it through the
        // rewritten profile. Both are "escaped" for our purposes, and both are *measured* here.
        let isEscaped = anyOutsideAccess || isRoot
        let isSandboxed = !isEscaped && everyAccessDenied

        let summary: String
        switch (isEscaped, isRoot) {
        case (true, true):
            summary = "Outside the sandbox as uid 0 (all probes allowed)"
        case (true, false):
            summary = "Outside the sandbox (outside-container access allowed), still uid \(uid)"
        case (false, _):
            summary = "Sandboxed: every outside-container probe was denied"
        }

        let result = Result(isEscaped: isEscaped,
                            isSandboxed: isSandboxed,
                            effectiveUID: uid,
                            selfCSDebugged: debugged,
                            userlandCSOpsMasked: masked,
                            lines: lines,
                            summary: summary)

        ServerActivityLog.shared.append(category: "sandbox", message: summary)
        return result
    }

    // MARK: Individual probes

    private func canList(_ path: String) -> Bool {
        guard let contents = try? FileManager.default.contentsOfDirectory(atPath: path) else { return false }
        return !contents.isEmpty || FileManager.default.isReadableFile(atPath: path)
    }

    private func canWriteOutsideContainer() -> Bool {
        let directory = URL(fileURLWithPath: Self.writeProbeDirectory, isDirectory: true)
        let probeName = String(format: ".probe-%08x", arc4random())

        do {
            try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true, attributes: nil)
            let probeURL = directory.appendingPathComponent(probeName)
            try Data([0x00]).write(to: probeURL, options: .atomic)
            try? FileManager.default.removeItem(at: probeURL)
            return true
        } catch {
            return false
        }
    }

    private func canReadRawDisk() -> Bool {
        // `/dev/disk0` needs the `disk-image` sandbox operation, which the app container does
        // not grant. Opening it read-only is harmless.
        let fd = open("/dev/disk0", O_RDONLY)
        guard fd >= 0 else { return false }
        close(fd)
        return true
    }

    // MARK: Evidence for the Diagnosis report

    /// `sandbox.*` keys, wired into the readiness/self-test evidence exactly like `kernel.*`.
    var evidence: [String: String] {
        let result = self.run()
        var evidence: [String: String] = [
            "sandbox.isEscaped": String(result.isEscaped),
            "sandbox.isSandboxed": String(result.isSandboxed),
            "sandbox.euid": String(result.effectiveUID),
            "sandbox.selfCSDebugged": String(result.selfCSDebugged),
            "sandbox.userlandMasked": String(result.userlandCSOpsMasked),
            "sandbox.summary": result.summary
        ]
        for line in result.lines {
            let parts = line.split(separator: "=", maxSplits: 1)
            if parts.count == 2 {
                evidence[String(parts[0])] = String(parts[1])
            }
        }
        return evidence
    }
}
