//
//  JITSupport.swift
//  AltStore (fork) — JIT rewrite.
//
//  The single place with the XNU facts both JIT branches rely on:
//   * a debugger attach marks the TARGET process CS_DEBUGGED and the flag PERSISTS
//     after detach — this is the shared primitive of:
//       Branch A: TrollStore's RootHelper/jit.m (ptrace PT_ATTACHEXC → 100 ms →
//                 PT_DETACH), and
//       Branch B: SideStore's pairing route (lockdownd spawns Apple's debugserver,
//                 which attaches the target the same way).
//   * MAP_JIT is then allowed for the target (vm_map.c:9041 shows cs_debugged
//     relaxing the JIT-region policy; the entitlement gate lives in AMFI, which is
//     why the dynamic-codesigning route is IMPOSSIBLE on iOS 15+/A12+ — TrollStore's
//     README lists that entitlement as banned).
//  CS flag values are verbatim from xnu osfmk/kern/cs_blobs.h.
//

import Foundation
#if canImport(Darwin)
import Darwin
#else
import Glibc
#endif

enum JITSupport {

    // MARK: csops

    static let csOpsStatus: UInt32 = 0              // CS_OPS_STATUS (bsd/sys/codesign.h)
    static let sysCsops: Int32 = 169                // SYS_csops (bsd/kern/syscalls.master)

    // MARK: CS flags (xnu osfmk/kern/cs_blobs.h, verbatim)

    static let csValid: UInt32 = 0x00000001
    static let csGetTaskAllow: UInt32 = 0x00000004
    static let csInstaller: UInt32 = 0x00000008
    static let csHard: UInt32 = 0x00000100
    static let csKill: UInt32 = 0x00000200
    static let csRestrict: UInt32 = 0x00000800
    static let csEnforcement: UInt32 = 0x00001000
    static let csRequireLV: UInt32 = 0x00002000
    static let csKilled: UInt32 = 0x01000000
    static let csPlatformBinary: UInt32 = 0x04000000
    static let csDebugged: UInt32 = 0x10000000

    static func isDebugged(csFlags: UInt32) -> Bool {
        csFlags & csDebugged != 0
    }

    /// ptrace requests (bsd/sys/ptrace.h). PT_ATTACHEXC=14, PT_DETACH=11 — the exact
    /// pair TrollStore's RootHelper/jit.m uses.
    static let ptAttachExc: Int32 = 14
    static let ptDetach: Int32 = 11

    /// The early child-process marker for the persona-root attach helper (TrollStore
    /// build, when in-process attach is refused). main.swift dispatches on it and
    /// never boots UIKit in that mode.
    static let rootChildArgument = "--ds-jit-child"

    static func parseRootChildArguments(_ arguments: [String]) -> pid_t? {
        guard let index = arguments.firstIndex(of: rootChildArgument),
              arguments.count > index + 1,
              let pid = pid_t(arguments[index + 1]) else { return nil }
        return pid
    }

    // MARK: bundle-id matching (targets may carry the resigned AltStore prefix)

    static func bundleIdentifiersMatch(_ a: String, _ b: String) -> Bool {
        if a.caseInsensitiveCompare(b) == .orderedSame { return true }
        // AltStore resigns apps under a prefixed id ("com.x.y" → "com.x.y.AltStore"?
        // No — it keeps the id). Match the fork's historical convention: a target id
        // that ends with the requested id still counts.
        if a.lowercased().hasSuffix(b.lowercased()) { return true }
        if b.lowercased().hasSuffix(a.lowercased()) { return true }
        return false
    }

    // MARK: verification

    /// The honest success signal both branches share: the target's CURRENT pid
    /// reports CS_DEBUGGED through the raw kernel syscall. JIT is per-process: if
    /// the target relaunches, the flag is gone and enabling must be repeated.
    static func targetIsDebugged(pid: pid_t) -> Bool {
        guard let flags = csopsRaw(pid: pid) else { return false }
        return flags & csDebugged != 0
    }

    /// Raw SYS_csops — reads the true kernel flags even if libc csops is interposed.
    /// Uses ALTCSOpsRaw (the C static inline in AltStore-Bridging-Header.h, which does
    /// the raw syscall in C — the same helper the previous build verified on-device;
    /// a Swift-side `syscall(...)` variadic import is refused by the compiler).
    static func csopsRaw(pid: pid_t) -> UInt32? {
        #if canImport(Darwin)
        var flags: UInt32 = 0
        let result = withUnsafeMutablePointer(to: &flags) { pointer in
            ALTCSOpsRaw(pid, csOpsStatus, UnsafeMutableRawPointer(pointer), MemoryLayout<UInt32>.size)
        }
        return result == 0 ? flags : nil
        #else
        return nil   // Linux type-check build only; the engine is device-only anyway
        #endif
    }

    /// CFBundleExecutable for a bundle whose LSApplicationProxy lacks bundleExecutable.
    static func executableName(inBundleAt bundleURL: URL) -> String? {
        guard let bundle = Bundle(url: bundleURL) else { return nil }
        if let executableURL = bundle.executableURL?.lastPathComponent, !executableURL.isEmpty {
            return executableURL
        }
        return bundle.bundleIdentifier
    }
}
