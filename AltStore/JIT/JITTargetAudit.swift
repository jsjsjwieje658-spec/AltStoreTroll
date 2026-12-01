//
//  JITTargetAudit.swift
//  AltStore
//
//  Round 21 — why "the attach works but the app never becomes debuggable" has a *name*, and it is
//  the target's entitlements.
//
//  Build 92's log (uploads/AltStore-Diagnosis-1795936104.txt) is unambiguous:
//
//      jit.attempts: attachexc=0, attach=-1 errno=45     ← the kernel accepted the attach
//      jit.csopsAfter: 0x22003005                        ← and did not set CS_DEBUGGED
//      jit.tracerCsops: 0x36003005                       ← AltStore itself does have it
//
//  The kernel only skips that flag on purpose, in `cs_allow_invalid()`:
//
//      if (0 != mac_proc_check_run_cs_invalid(p)) return 0;      // bsd/kern/kern_cs.c
//
//  and the AMFI implementation of that hook (decompiled, `AMFI::proc_check_run_cs_invalid`) is:
//
//      if (!entitled(p, "get-task-allow")
//          && !entitled(p, "run-invalid-allow")
//          && !entitled(p, "run-unsigned-code")
//          && !_permitUnrestrictedDebugging()) {
//              if (cs_debug) IOLog("AMFI: run invalid not allowed");
//              return 1;                                  // ← "no", silently, ptrace still 0
//      }
//
//  Note what the `p` is: the **target**. So the question "can this app be given JIT?" is answered
//  by the target's own code signature, not by ours and not by `ptrace`. That is testable from
//  userland without any privileged call: read the target's executable, parse its embedded
//  entitlements (the fork already has `MachOEntitlements` for exactly this kind of read) and look
//  for those three keys.
//
//  This is what makes the failure explainable — and, when an app does carry `get-task-allow`, what
//  proves that the remaining problem is the *system* rather than the app.
//

import Foundation
import Darwin

enum JITTargetAudit {

    /// `int proc_pidpath(int pid, void *buffer, uint32_t buffersize)` — libproc.
    @_silgen_name("proc_pidpath")
    private static func processPath(_ pid: Int32, _ buffer: UnsafeMutableRawPointer, _ size: UInt32) -> Int32

    struct Report {
        var pid: Int32
        var executablePath: String?
        var bundleIdentifier: String?
        var bundleURL: URL?
        var installOrigin: JITTargetInstallOrigin
        /// Active (non-false) entitlement keys present in the target's embedded entitlements, sorted.
        var entitlements: [String] = []
        /// Total keys declared in the embedded entitlements plist (including `<false/>` entries).
        var totalEntitlementCount: Int = 0

        var hasGetTaskAllow: Bool
        var hasRunInvalidAllow: Bool
        var hasRunUnsignedCode: Bool
        var hasPlatformApplication: Bool
        var hasDebuggerEntitlement: Bool
        var hasNoSandbox: Bool
        var hasDynamicCodesigning: Bool
        var hasAllowJIT: Bool
        var hasProvisioningProfile: Bool

        init(pid: Int32,
             executablePath: String? = nil,
             bundleIdentifier: String? = nil,
             bundleURL: URL? = nil,
             installOrigin: JITTargetInstallOrigin = .unknown,
             entitlements: [String] = [],
             totalEntitlementCount: Int? = nil,
             hasProvisioningProfile: Bool = false) {
            self.pid = pid
            self.executablePath = executablePath
            self.bundleIdentifier = bundleIdentifier
            self.bundleURL = bundleURL
            self.installOrigin = installOrigin
            self.entitlements = entitlements
            self.totalEntitlementCount = totalEntitlementCount ?? entitlements.count
            self.hasGetTaskAllow = entitlements.contains("get-task-allow")
            self.hasRunInvalidAllow = entitlements.contains("run-invalid-allow")
            self.hasRunUnsignedCode = entitlements.contains("run-unsigned-code")
            self.hasPlatformApplication = entitlements.contains("platform-application")
            self.hasDebuggerEntitlement = entitlements.contains("com.apple.private.cs.debugger")
            self.hasNoSandbox = entitlements.contains("com.apple.private.security.no-sandbox")
            self.hasDynamicCodesigning = entitlements.contains("dynamic-codesigning")
            self.hasAllowJIT = entitlements.contains("com.apple.security.cs.allow-jit")
            self.hasProvisioningProfile = hasProvisioningProfile
        }

        /// The three keys AMFI looks for, as one word, for the diagnosis report.
        var amfiVerdict: String {
            if self.hasGetTaskAllow || self.hasRunInvalidAllow || self.hasRunUnsignedCode {
                return "allows"
            }
            return "refuses"
        }

        var capabilitySummary: String {
            var flags: [String] = []
            if self.hasGetTaskAllow { flags.append("get-task-allow") }
            if self.hasRunInvalidAllow { flags.append("run-invalid-allow") }
            if self.hasRunUnsignedCode { flags.append("run-unsigned-code") }
            if self.hasDynamicCodesigning { flags.append("dynamic-codesigning") }
            if self.hasAllowJIT { flags.append("allow-jit") }
            if self.hasPlatformApplication { flags.append("platform-app") }
            if self.hasNoSandbox { flags.append("no-sandbox") }
            if flags.isEmpty {
                return self.totalEntitlementCount == 0
                    ? "entitlements=unreadable"
                    : "entitlements=\(self.totalEntitlementCount)(no-jit-keys)"
            }
            return flags.joined(separator: ",")
        }

        var evidence: [String: String] {
            var evidence: [String: String] = [
                "jit.target.pid": String(self.pid),
                "jit.target.origin": self.installOrigin.rawValue,
                "jit.target.executable": self.executablePath.map { URL(fileURLWithPath: $0).lastPathComponent } ?? "unknown",
                "jit.target.entitlements": self.totalEntitlementCount == 0 ? "unreadable" : String(self.totalEntitlementCount),
                "jit.target.capabilities": self.capabilitySummary,
                "jit.target.provisioningProfile": String(self.hasProvisioningProfile),
                "jit.target.getTaskAllow": String(self.hasGetTaskAllow),
                "jit.target.runInvalidAllow": String(self.hasRunInvalidAllow),
                "jit.target.runUnsignedCode": String(self.hasRunUnsignedCode),
                "jit.target.amfi": self.amfiVerdict
            ]

            if self.hasPlatformApplication {
                evidence["jit.target.platformApplication"] = "yes"
            }
            if self.hasDebuggerEntitlement {
                evidence["jit.target.csDebugger"] = "yes"
            }
            if let bundleIdentifier = self.bundleIdentifier {
                evidence["jit.target.bundleID"] = bundleIdentifier
            }
            return evidence
        }

        /// One sentence for the UI and the server console.
        var summary: String {
            switch self.executablePath {
            case nil:
                return "Could not read the app's executable."
            default:
                break
            }

            if self.amfiVerdict == "allows" {
                return "[\(self.installOrigin.rawValue)] Signed with \(self.capabilitySummary); AMFI permits debuggable state."
            }

            return "[\(self.installOrigin.rawValue)] Signature has none of get-task-allow, run-invalid-allow or run-unsigned-code. "
                + "iOS only marks a process debuggable when the target carries one of them."
        }
    }

    // MARK: - Reading

    /// Audits a running process. Never throws: an unreadable target is reported as such, because
    /// "unknown" and "no entitlements" must not look the same in a log.
    static func audit(pid: Int32) -> Report {
        guard pid > 0 else { return Report(pid: pid) }

        let path = self.executablePath(for: pid)
        var entitlements: [String] = []
        var totalEntitlementCount = 0
        var bundleIdentifier: String?
        var bundleURL: URL?
        var hasProvision = false

        if let path {
            let url = URL(fileURLWithPath: path)
            bundleURL = self.appBundleURL(forExecutableURL: url)
            if let bundleURL {
                hasProvision = FileManager.default.fileExists(
                    atPath: bundleURL.appendingPathComponent("embedded.mobileprovision").path
                )
            }

            var payload: Data?
            do
            {
                payload = try MachOEntitlements.entitlements(inExecutableAt: url)
            }
            catch
            {
                payload = nil
            }

            if let data = payload, !data.isEmpty {
                let parsed = MachOEntitlements.activeEntitlementKeys(fromPlistData: data)
                entitlements = parsed.activeKeys
                totalEntitlementCount = parsed.totalKeyCount
            }

            bundleIdentifier = JITSupport.bundleIdentifier(forExecutableURL: url)
        }

        let origin = self.classifyOrigin(
            executablePath: path,
            bundleURL: bundleURL,
            hasProvisioningProfile: hasProvision,
            entitlements: entitlements
        )

        return Report(pid: pid,
                      executablePath: path,
                      bundleIdentifier: bundleIdentifier,
                      bundleURL: bundleURL,
                      installOrigin: origin,
                      entitlements: entitlements,
                      totalEntitlementCount: totalEntitlementCount,
                      hasProvisioningProfile: hasProvision)
    }

    /// Signing team of the app bundle at `bundleURL`, read from its Mach-O entitlements.
    ///
    /// Two sources, in order of authority:
    ///   * `com.apple.developer.team-identifier` — written by every developer/App-Store signature;
    ///   * `application-identifier` of the form `<TEAMID>.<bundle id>` — the only one present on
    ///     older installers and on ad-hoc signatures produced by ldid with a full plist.
    ///
    /// Returns `nil` rather than guessing when neither is present (an ad-hoc, entitlement-less
    /// binary has no team at all), because the caller uses this to decide whether two bundles
    /// are the *same* install — and "unknown" must never match.
    static func teamIdentifier(forBundleURL bundleURL: URL) -> String? {
        guard let executableName = JITSupport.executableName(inBundleAt: bundleURL) else { return nil }
        let executableURL = bundleURL.appendingPathComponent(executableName)

        guard let data = try? MachOEntitlements.entitlements(inExecutableAt: executableURL),
              !data.isEmpty,
              let parsed = try? PropertyListSerialization.propertyList(from: data, format: nil) as? [String: Any] else {
            return nil
        }

        if let team = parsed["com.apple.developer.team-identifier"] as? String, !team.isEmpty {
            return team
        }

        if let identifier = parsed["application-identifier"] as? String,
           let prefix = identifier.split(separator: ".").first,
           prefix.count == 10 {
            return String(prefix)
        }

        return nil
    }

    static func hasStoreMetadata(bundleURL: URL) -> Bool {
        let fm = FileManager.default
        if fm.fileExists(atPath: bundleURL.appendingPathComponent("SC_Info").path) {
            return true
        }
        let containerMetadata = bundleURL.deletingLastPathComponent()
            .appendingPathComponent("iTunesMetadata.plist").path
        return fm.fileExists(atPath: containerMetadata)
    }

    static func classifyOrigin(executablePath: String?,
                               bundleURL: URL?,
                               hasProvisioningProfile: Bool,
                               entitlements: [String]) -> JITTargetInstallOrigin {
        let hasMarker = bundleURL.map {
            TrollStoreEnvironment.isMarkedByTrollStore(bundleURL: $0, fileExists: { FileManager.default.fileExists(atPath: $0) })
        } ?? false
        let hasStore = bundleURL.map { self.hasStoreMetadata(bundleURL: $0) } ?? false

        return JITTargetInstallOrigin.classify(
            executablePath: executablePath,
            bundlePath: bundleURL?.path,
            hasTrollStoreMarker: hasMarker,
            hasProvisioningProfile: hasProvisioningProfile,
            hasStoreReceiptOrDRM: hasStore,
            entitlements: entitlements
        )
    }

    static func classifyOrigin(forBundleURL bundleURL: URL) -> JITTargetInstallOrigin {
        let fm = FileManager.default
        let hasMarker = TrollStoreEnvironment.isMarkedByTrollStore(
            bundleURL: bundleURL,
            fileExists: { fm.fileExists(atPath: $0) }
        )
        let hasProvision = fm.fileExists(atPath: bundleURL.appendingPathComponent("embedded.mobileprovision").path)
        let hasStore = self.hasStoreMetadata(bundleURL: bundleURL)

        let quick = JITTargetInstallOrigin.classify(
            executablePath: nil,
            bundlePath: bundleURL.path,
            hasTrollStoreMarker: hasMarker,
            hasProvisioningProfile: hasProvision,
            hasStoreReceiptOrDRM: hasStore,
            entitlements: []
        )
        if quick != .unknown {
            return quick
        }

        // Fall back to reading Mach-O entitlements for dev-signed or TrollStore bundles without markers.
        var entitlements: [String] = []
        if let exeName = JITSupport.executableName(inBundleAt: bundleURL) {
            let exeURL = bundleURL.appendingPathComponent(exeName)
            if let data = try? MachOEntitlements.entitlements(inExecutableAt: exeURL), !data.isEmpty {
                entitlements = MachOEntitlements.activeEntitlementKeys(fromPlistData: data).activeKeys
            }
        }

        return JITTargetInstallOrigin.classify(
            executablePath: nil,
            bundlePath: bundleURL.path,
            hasTrollStoreMarker: hasMarker,
            hasProvisioningProfile: hasProvision,
            hasStoreReceiptOrDRM: hasStore,
            entitlements: entitlements
        )
    }

    private static func appBundleURL(forExecutableURL url: URL) -> URL? {
        var current = url.deletingLastPathComponent()
        while current.path != "/" {
            if current.pathExtension == "app" {
                return current
            }
            let parent = current.deletingLastPathComponent()
            if parent.path == current.path { break }
            current = parent
        }
        return nil
    }

    static func executablePath(for pid: Int32) -> String? {
        var buffer = [UInt8](repeating: 0, count: Int(MAXPATHLEN) * 2)

        let written = buffer.withUnsafeMutableBytes { raw -> Int32 in
            guard let base = raw.baseAddress else { return 0 }
            return self.processPath(pid, base, UInt32(raw.count))
        }

        guard written > 0 else { return nil }

        return buffer.withUnsafeBytes { raw in
            guard let address = raw.baseAddress?.assumingMemoryBound(to: CChar.self) else { return nil }
            return String(cString: address)
        }
    }
}
