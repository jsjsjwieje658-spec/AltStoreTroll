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
        /// Keys present in the target's embedded entitlements, sorted.
        var entitlements: [String] = []

        var hasGetTaskAllow: Bool
        var hasRunInvalidAllow: Bool
        var hasRunUnsignedCode: Bool
        var hasPlatformApplication: Bool
        var hasDebuggerEntitlement: Bool

        init(pid: Int32,
             executablePath: String? = nil,
             bundleIdentifier: String? = nil,
             entitlements: [String] = []) {
            self.pid = pid
            self.executablePath = executablePath
            self.bundleIdentifier = bundleIdentifier
            self.entitlements = entitlements
            self.hasGetTaskAllow = entitlements.contains("get-task-allow")
            self.hasRunInvalidAllow = entitlements.contains("run-invalid-allow")
            self.hasRunUnsignedCode = entitlements.contains("run-unsigned-code")
            self.hasPlatformApplication = entitlements.contains("platform-application")
            self.hasDebuggerEntitlement = entitlements.contains("com.apple.private.cs.debugger")
        }

        /// The three keys AMFI looks for, as one word, for the diagnosis report.
        var amfiVerdict: String {
            if self.hasGetTaskAllow || self.hasRunInvalidAllow || self.hasRunUnsignedCode {
                return "allows"
            }
            return "refuses"
        }

        var evidence: [String: String] {
            var evidence: [String: String] = [
                "jit.target.pid": String(self.pid),
                "jit.target.executable": self.executablePath.map { URL(fileURLWithPath: $0).lastPathComponent } ?? "unknown",
                "jit.target.entitlements": self.entitlements.isEmpty ? "unreadable" : String(self.entitlements.count),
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
                return "The app is signed with the entitlement JIT needs, so iOS should have marked it "
                    + "debugged. If it did not, the refusal is on the system side — see the self-test."
            }

            return "The app's signature has none of get-task-allow, run-invalid-allow or run-unsigned-code. "
                + "iOS only marks a process debuggable when the *process itself* carries one of them, so no "
                + "attach from any app can turn JIT on for this build of it. Install it through TrollStore "
                + "with those entitlements (or use the JIT-less mode of the app)."
        }
    }

    // MARK: - Reading

    /// Audits a running process. Never throws: an unreadable target is reported as such, because
    /// "unknown" and "no entitlements" must not look the same in a log.
    static func audit(pid: Int32) -> Report {
        guard pid > 0 else { return Report(pid: pid) }

        let path = self.executablePath(for: pid)
        var entitlements: [String] = []
        var bundleIdentifier: String?

        if let path {
            let url = URL(fileURLWithPath: path)

            // `entitlements(inExecutableAt:)` throws and returns `Data?`, so both levels are unwrapped
            // before parsing: an app with no signature block is "no entitlements", not an error.
            var payload: Data?
            do
            {
                payload = try MachOEntitlements.entitlements(inExecutableAt: url)
            }
            catch
            {
                payload = nil
            }

            if let data = payload, !data.isEmpty,
               let object = try? PropertyListSerialization.propertyList(from: data, format: nil),
               let plist = object as? [String: Any]
            {
                entitlements = plist.keys.sorted()
            }

            // <bundle>/<name>.app/<executable> → <bundle>/<name>.app
            bundleIdentifier = Bundle(url: url.deletingLastPathComponent().deletingLastPathComponent())?
                .object(forInfoDictionaryKey: "CFBundleIdentifier") as? String
        }

        return Report(pid: pid,
                      executablePath: path,
                      bundleIdentifier: bundleIdentifier,
                      entitlements: entitlements)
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
