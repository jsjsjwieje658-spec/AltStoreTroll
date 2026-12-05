//
//  JITController.swift
//  AltStore (fork) — JIT rewrite.
//
//  Two branches, one verifier:
//    A. TrollStore-style ptrace attach/detach (no pairing file). Needs a privileged
//       context: the TrollStore build, or DarkSword escalation on signing-installed
//       builds. Falls back to the persona-root child exactly like TrollStore does.
//    B. SideStore-style pairing file → in-app lockdown → Apple's debugserver
//       attaches → flag persists. No privileges needed in our process.
//
//  Verification is THE fix for the old behaviour the user reported ("success"
//  messages, no real JIT): a run is only reported successful when the target's
//  CURRENT pid reports CS_DEBUGGED through the raw kernel csops. JIT is
//  per-process — if the target relaunches, enable again; the UI states this.
//

import Foundation
#if canImport(Darwin)
import Darwin
#else
import Glibc
#endif

final class JITController {
    static let shared = JITController()

    struct Capability {
        let isTrollStoreBuild: Bool
        let darkSwordEscalated: Bool
        let hasPairing: Bool
        let branchAReady: Bool
        let branchBReady: Bool
    }

    var capability: Capability {
        let trollStore = LocalAppInstaller.trollStoreEnvironment.isInstalledByTrollStore
        let escalated: Bool
        switch DarkSwordController.shared.status {
        case .escalated: escalated = true
        default: escalated = false
        }
        let hasPairing = JITPairing.shared.hasPairing
        let entitlements = EntitlementReader.entitlements
        let personaMgmt = entitlements["com.apple.private.persona-mgmt"] != nil
            || entitlements["com.apple.private.security.no-sandbox"] != nil
        return Capability(
            isTrollStoreBuild: trollStore,
            darkSwordEscalated: escalated,
            hasPairing: hasPairing,
            branchAReady: trollStore || escalated || personaMgmt,
            branchBReady: hasPairing
        )
    }

    /// Enable JIT for a running app. Returns nil on success, else a localized reason.
    @discardableResult
    func enableJIT(bundleID: String, name: String) -> String? {
        guard let pid = JITTarget.livePID(forBundleID: bundleID) else {
            DS_LOG_SAFE("controller: no live process for \(bundleID)")
            return JITTargetError.processNotFound.localizedDescription
        }

        let cap = self.capability
        DS_LOG_SAFE("controller: enableJIT \(bundleID) pid \(pid) — branchA ready: \(cap.branchAReady), branchB ready: \(cap.branchBReady)")

        // Branch A first (faster, no external state), then branch B as fallback.
        if cap.branchAReady, let failure = JITBranchA.run(bundleID: bundleID, name: name) {
            DS_LOG_SAFE("controller: branch A failed: \(failure)")
            if cap.branchBReady, let failureB = JITBranchB.run(bundleID: bundleID, name: name, pid: pid) {
                DS_LOG_SAFE("controller: branch B failed: \(failureB)")
                return failureB.localizedDescription
            }
            if cap.branchBReady {
                self.recordSuccess(bundleID: bundleID, name: name, via: "pairing/debugserver", pid: pid)
                return nil
            }
            return failure.localizedDescription
        }
        if cap.branchAReady {
            self.recordSuccess(bundleID: bundleID, name: name, via: "ptrace", pid: pid)
            return nil
        }
        if cap.branchBReady, let failureB = JITBranchB.run(bundleID: bundleID, name: name, pid: pid) {
            DS_LOG_SAFE("controller: branch B failed: \(failureB)")
            return failureB.localizedDescription
        }
        if cap.branchBReady {
            self.recordSuccess(bundleID: bundleID, name: name, via: "pairing/debugserver", pid: pid)
            return nil
        }
        return JITTargetError.darkswordRequired.localizedDescription
    }

    /// JIT for AltStore ITSELF: after a DarkSword escalation the csflags patch already
    /// carries CS_DEBUGGED, so self-JIT is a capability question, not an attach.
    func selfJITState() -> String {
        guard let flags = JITSupport.csopsRaw(pid: getpid()) else {
            return NSLocalizedString("csops unavailable", comment: "")
        }
        if flags & JITSupport.csDebugged != 0 {
            return NSLocalizedString("JIT capable (CS_DEBUGGED set on this process)", comment: "")
        }
        return NSLocalizedString("JIT not enabled for this process — run DarkSword first", comment: "")
    }

    private func recordSuccess(bundleID: String, name: String, via: String, pid: pid_t) {
        DS_LOG_SAFE("controller: SUCCESS \(bundleID) pid \(pid) via \(via)")
        OperationJournalRecorder.shared.note("enableJIT", "verified CS_DEBUGGED pid \(pid) via \(via)")
    }
}
