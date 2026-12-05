//
//  JITBranchA.swift
//  AltStore (fork) — JIT rewrite, branch A: TrollStore-style, no pairing file.
//
//  THE MECHANISM (verified against TrollStore's source, RootHelper/jit.m + main.m
//  "enable-jit" command + TSApplicationsManager spawnRoot):
//
//      pid = RBSProcessHandle(bundleID).rbs_pid
//      ptrace(PT_ATTACHEXC, pid)      ← target becomes CS_DEBUGGED
//      usleep(100_000)
//      ptrace(PT_DETACH, pid)         ← flag persists; process resumes; MAP_JIT allowed
//
//  TrollStore runs this as a ROOT helper because its installed apps may be
//  ad-hoc/App-Store-signed (attach needs privileges). This fork has two privileged
//  contexts, tried in order:
//
//    1. IN-PROCESS, when the process can already attach:
//         * the TrollStore build (no-sandbox + platform-application entitlements);
//         * any build AFTER DarkSword escalated (root + unsandboxed + platform).
//    2. PERSONA-ROOT CHILD — TrollStore's own spawnRoot trick
//       (posix_spawnattr_set_persona_np(99) + persona uid/gid 0; needs
//       com.apple.private.persona-mgmt, which the TrollStore entitlements carry).
//       The child re-executes this binary with "--ds-jit-child <pid>"; main.swift
//       handles it before UIKit boots, and the child attach+detach+verifies+exits.
//
//  If neither context can attach, branch B (pairing) is the fallback.
//

import Foundation
#if canImport(Darwin)
import Darwin
#else
import Glibc
#endif

// Private libc symbol absent from the public SDK — resolved at link time from
// libsystem_kernel, same approach the bridging header uses for csops.
@_silgen_name("ptrace")
func ds_ptrace(_ request: Int32, _ pid: pid_t, _ addr: UnsafeMutableRawPointer?, _ data: Int32) -> Int32

// The persona SPIs take `posix_spawnattr_t *`, which Swift imports as
// UnsafeMutablePointer<posix_spawnattr_t?> on Apple platforms — they are resolved
// via dlsym and cast to these conventions, the exact pattern the fork's previous
// persona helper validated on-device (build 94 self-test). Apple-only: on Linux the
// spawnattr struct is a plain Glibc type and the optional-pointer convention is not
// representable, so the whole persona path is compiled out (the child spawn is a
// TrollStore-build mechanism; Linux never runs it).
#if canImport(Darwin)
private typealias SetPersonaNP = @convention(c) (UnsafeMutablePointer<posix_spawnattr_t?>, uid_t, UInt32) -> Int32
private typealias SetPersonaUIDNP = @convention(c) (UnsafeMutablePointer<posix_spawnattr_t?>, uid_t) -> Int32
private typealias SetPersonaGIDNP = @convention(c) (UnsafeMutablePointer<posix_spawnattr_t?>, gid_t) -> Int32

/// POSIX_SPAWN_PERSONA_FLAGS_OVERRIDE (spawn_private.h). The fork's on-device
/// self-test used OVERRIDE (1 << 0); VERIFY refuses persona ids outside the
/// calling process's entitlement scope.
private let personaOverrideFlag: UInt32 = 1 << 0
private let personaSystemID: uid_t = 99
#endif

enum JITBranchA {

    /// Attach→detach on `pid`. Returns nil on success, or the failure.
    static func enableJIT(pid: pid_t, name: String) -> JITTargetError? {
        let before = JITSupport.csopsRaw(pid: pid)
        DS_LOG_SAFE("branchA: attaching pid \(pid) (\(name)) — csops before 0x\(before.map { String($0, radix: 16) } ?? "nil")")

        if ds_ptrace(JITSupport.ptAttachExc, pid, nil, 0) == -1 {
            return .attachRefused(errno: errno)
        }
        usleep(100_000)   // TrollStore's exact delay — let the kernel mark the target
        if ds_ptrace(JITSupport.ptDetach, pid, nil, 0) == -1 {
            // The attach already did its job, but the target must not stay stopped.
            usleep(50_000)
            _ = ds_ptrace(JITSupport.ptDetach, pid, nil, 0)
        }

        // THE honest verification: the target's CURRENT pid must report CS_DEBUGGED.
        // ("Test succeeded" messages without this check are exactly what made the old
        // implementation lie — the flag must be observed, not assumed.)
        let after = JITSupport.csopsRaw(pid: pid)
        DS_LOG_SAFE("branchA: csops after 0x\(after.map { String($0, radix: 16) } ?? "nil")")
        guard let flags = after, flags & JITSupport.csDebugged != 0 else {
            return .notDebuggedAfterAttach(rawFlags: after)
        }
        return nil
    }

    /// Entry: in-process attempt, then persona-root child when available.
    static func run(bundleID: String, name: String) -> JITTargetError? {
        guard let pid = JITTarget.livePID(forBundleID: bundleID) else {
            return .processNotFound
        }

        if let failure = enableJIT(pid: pid, name: name) {
            DS_LOG_SAFE("branchA: in-process attach failed (\(failure)) — trying the persona-root child")
        } else {
            return nil
        }

        guard EntitlementReader.entitlements["com.apple.private.persona-mgmt"] != nil else {
            return .darkswordRequired
        }
        if let childFailure = spawnRootChild(pid: pid) {
            return childFailure
        }
        // The child verified the flag itself; re-check here for the caller's report.
        guard JITSupport.targetIsDebugged(pid: pid) else {
            return .notDebuggedAfterAttach(rawFlags: JITSupport.csopsRaw(pid: pid))
        }
        return nil
    }

    /// posix_spawn self with persona 99 / uid 0 — TrollStore's Shared/TSUtil.m
    /// spawnRoot(), applied to our own binary. Apple-only mechanism (persona SPI +
    /// the Apple posix_spawnattr_t import); Linux type-check builds refuse.
    private static func spawnRootChild(pid: pid_t) -> JITTargetError? {
        #if canImport(Darwin)
        guard let executable = Bundle.main.executablePath else {
            return .attachRefused(errno: ENOENT)
        }
        let arguments = [executable, JITSupport.rootChildArgument, String(pid)]

        // posix_spawnattr_t cannot be constructed directly in Swift (Apple imports the
        // typedef as an opaque optional); the OPTIONAL-pointer form is what the overlay
        // declares for posix_spawnattr_init — the pattern the previous build proved.
        var attr: posix_spawnattr_t?
        guard posix_spawnattr_init(&attr) == 0 else {
            return .attachRefused(errno: errno)
        }
        defer { posix_spawnattr_destroy(&attr) }

        guard let personaHandle = dlsym(UnsafeMutableRawPointer(bitPattern: -2),
                                        "posix_spawnattr_set_persona_np") else {
            DS_LOG_SAFE("branchA: posix_spawnattr_set_persona_np unavailable via dlsym")
            return .attachRefused(errno: ENOTSUP)
        }
        let setPersona = unsafeBitCast(personaHandle, to: SetPersonaNP.self)
        guard setPersona(&attr, personaSystemID, personaOverrideFlag) == 0 else {
            DS_LOG_SAFE("branchA: set_persona_np refused persona 99")
            return .attachRefused(errno: errno)
        }
        if let uidHandle = dlsym(UnsafeMutableRawPointer(bitPattern: -2), "posix_spawnattr_set_persona_uid_np") {
            unsafeBitCast(uidHandle, to: SetPersonaUIDNP.self)(&attr, 0)
        }
        if let gidHandle = dlsym(UnsafeMutableRawPointer(bitPattern: -2), "posix_spawnattr_set_persona_gid_np") {
            unsafeBitCast(gidHandle, to: SetPersonaGIDNP.self)(&attr, 0)
        }

        var argv: [UnsafeMutablePointer<CChar>?] = arguments.map { strdup($0) }
        argv.append(nil)
        defer { for p in argv where p != nil { free(p) } }

        var childPID: pid_t = 0
        let rc = posix_spawn(&childPID, executable, nil, &attr, &argv, environ)
        guard rc == 0 else {
            DS_LOG_SAFE("branchA: posix_spawn persona child failed rc=\(rc)")
            return .attachRefused(errno: Int32(rc))
        }

        var status: Int32 = 0
        waitpid(childPID, &status, 0)
        if status != 0 {
            DS_LOG_SAFE("branchA: persona child exited \(status)")
            return .attachRefused(errno: status)
        }
        return nil
        #else
        return .attachRefused(errno: ENOTSUP)   // persona spawn is Apple-only
        #endif
    }
}

/// The child entrypoint (main.swift, before UIKit). Mirrors TrollStore's helper:
/// attach, 100 ms, detach, VERIFY, exit 0 only when the flag really landed.
func JITRootChildMain(arguments: [String]) -> Int32 {
    guard let pid = JITSupport.parseRootChildArguments(arguments) else { return 65 }  // EX_USAGE
    guard pid > 0, kill(pid, 0) == 0 else { return 66 }                               // EX_NOINPUT-ish: no such process
    if ds_ptrace(JITSupport.ptAttachExc, pid, nil, 0) == -1 {
        return Int32(errno)
    }
    usleep(100_000)
    _ = ds_ptrace(JITSupport.ptDetach, pid, nil, 0)
    usleep(50_000)
    return JITSupport.targetIsDebugged(pid: pid) ? 0 : 70   // EX_SOFTWARE: attach landed, flag did not
}

/// Swift-side log sink into the shared engine log so both modules appear in one export.
/// (Swift cannot call imported C variadics on iOS — ds_log_swift is the non-variadic
/// entry point ds_api.c exposes for exactly this.)
func DS_LOG_SAFE(_ format: String) {
    ds_log_swift("jit", format)
}
