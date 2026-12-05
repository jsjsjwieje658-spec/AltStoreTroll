//
//  JITTarget.swift
//  AltStore (fork) — JIT rewrite.
//
//  Resolves a bundle ID to a LIVE pid exactly the way TrollStore's JIT enabler does
//  (RootHelper/jit.m): FrontBoardServices' RBSProcessPredicate / RBSProcessHandle.
//  The pid is resolved AT ATTACH TIME — a cached pid is worthless because JIT is
//  per-process and dies with the process.
//

import Foundation

enum JITTargetError: LocalizedError {
    case processNotFound
    case attachRefused(errno: Int32)
    case notDebuggedAfterAttach(rawFlags: UInt32?)
    case darkswordRequired
    case pairingRequired
    case lockdown(String)
    case debugserver(String)

    var errorDescription: String? {
        switch self {
        case .processNotFound:
            return NSLocalizedString("The app is not running right now. Launch it, then enable JIT (it must stay running).", comment: "")
        case .attachRefused(let errnoValue):
            return String(format: NSLocalizedString("ptrace attach was refused (errno %d). On a signing-installed build, DarkSword must have succeeded first (root + unsandboxed).", comment: ""), errnoValue)
        case .notDebuggedAfterAttach(let flags):
            return String(format: NSLocalizedString("Attach completed but the target did not report CS_DEBUGGED (csops 0x%@). Report this with the log.", comment: ""), flags.map { String($0, radix: 16) } ?? "nil")
        case .darkswordRequired:
            return NSLocalizedString("JIT branch A (no pairing) needs DarkSword escalation on this build. Import a pairing file to use branch B instead.", comment: "")
        case .pairingRequired:
            return NSLocalizedString("No pairing file imported. Settings → Enable JIT → Import Pairing File.", comment: "")
        case .lockdown(let message):
            return NSLocalizedString("Lockdown: ", comment: "") + message
        case .debugserver(let message):
            return NSLocalizedString("debugserver: ", comment: "") + message
        }
    }
}

struct JITTarget {
    let bundleIdentifier: String
    let name: String

    /// FrontBoardServices (private, but the exact calls TrollStore's RootHelper uses).
    /// Apple-only: RBS classes + the Unmanaged-perform API do not exist in
    /// swift-corelibs-foundation, so the Linux type-check build gets an honest nil.
    /// AnyClass needs the NSObject.Type cast before `.perform(_:,with:)` resolves to
    /// the Unmanaged-returning selector API.
    static func livePID(forBundleID bundleID: String) -> pid_t? {
        #if canImport(Darwin)
        guard let predicateClass = NSClassFromString("RBSProcessPredicate") as? NSObject.Type,
              let handleClass = NSClassFromString("RBSProcessHandle") as? NSObject.Type else {
            return nil
        }

        let predicate = predicateClass.perform(
            NSSelectorFromString("predicateMatchingBundleIdentifier:"),
            with: bundleID)?.takeRetainedValue()
        guard let predicate else { return nil }

        let handle = handleClass.perform(
            NSSelectorFromString("handleForPredicate:error:"),
            with: predicate)?.takeUnretainedValue()
        guard let handle else { return nil }

        let pidNumber = handle.perform(NSSelectorFromString("rbs_pid"))?.takeUnretainedValue() as? Int
        guard let pid = pidNumber, pid > 0 else { return nil }
        return pid_t(pid)
        #else
        return nil
        #endif
    }
}

// MARK: Install-origin classification (compact replacement for JITTargetAudit)

enum JITTargetInstallOrigin: String {
    case unknown
    case appStore
    case trollStore
    case sideloaded

    /// Branch A's attach needs a debuggable target: App Store apps are CS_RESTRICT
    /// without get-task-allow, so only sideloaded origins are attach candidates.
    var isSideloadedJITOrigin: Bool {
        switch self {
        case .sideloaded, .trollStore: return true
        case .appStore, .unknown: return false
        }
    }

    var shortTag: String { rawValue }
}

enum JITTargetAudit {
    /// Classify by bundle contents: SC_Info + iTunesMetadata = App Store DRM;
    /// "_TrollStore" marker file = TrollStore; embedded.mobileprovision = sideloaded.
    static func classifyOrigin(forBundleURL bundleURL: URL) -> JITTargetInstallOrigin {
        let fileManager = FileManager.default
        if fileManager.fileExists(atPath: bundleURL.appendingPathComponent("SC_Info").path) {
            return .appStore
        }
        if fileManager.fileExists(atPath: bundleURL.appendingPathComponent("_TrollStore").path) {
            return .trollStore
        }
        if fileManager.fileExists(atPath: bundleURL.appendingPathComponent("embedded.mobileprovision").path) {
            return .sideloaded
        }
        return .unknown
    }
}
