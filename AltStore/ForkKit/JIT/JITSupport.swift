//
//  JITSupport.swift
//  ForkKit
//
//  Round 15 — "make JIT actually work on this device".
//
//  What the research established (see RESEARCH_NOTES.md, sources cross-checked)
//  ---------------------------------------------------------------------------
//  * `AltJIT/` in this repo is a **Mac CLI**: it runs `pymobiledevice3 lockdown start-tunnel`,
//    then `developer debugserver start-server`, then attaches `lldb`. It cannot run on the
//    iPhone by itself, which is why the embedded server rejects "Enable JIT" (error 11).
//  * On iOS 16.7.x the only on-device paths are:
//      1. TrollStore 2.0.12+ URL scheme: `apple-magnifier://enable-jit?bundle-id=<id>`.
//         TrollStore opens the app, `ptrace(PT_ATTACHEXC)` for ~100 ms, `PT_DETACH`, and the
//         kernel leaves `CS_DEBUGGED` set on that process — which is exactly what JIT needs.
//         Requires the *target* app to carry `get-task-allow`, and TrollStore's "URL Scheme"
//         setting to be on.
//      2. Self-attach: spawn a copy of our own binary and have the child call
//         `ptrace(PT_TRACE_ME)`; the parent ends up `CS_DEBUGGED` too. Used by UTM SE,
//         PojavLauncher (`ccaa941`) and CMCLauncher. Requires `get-task-allow` and no sandbox.
//  * StikDebug/debugserver needs iOS 17.4+ (`com.apple.dt.serviced`/RSD), so it is not an
//    option on 16.7.x.
//
//  This file is the platform-independent half: it decides what is possible, builds the URLs
//  and owns every sentence the UI shows. `AltStore/JIT/JITController.swift` does the syscalls.
//

import Foundation

/// How JIT can be obtained for a given app on this device.
public enum JITBackend: String, Codable, CaseIterable, Sendable {
    /// `apple-magnifier://enable-jit?bundle-id=…` — TrollStore attaches and detaches.
    case trollStoreURLScheme
    /// Parent spawns itself, child calls `ptrace(PT_TRACE_ME)`.
    case selfAttach
    /// Nothing on this device can do it (e.g. app signed with a free developer profile).
    case unavailable

    public var localizedTitle: String {
        switch self {
        case .trollStoreURLScheme: return "TrollStore"
        case .selfAttach: return "Self-attach (ptrace)"
        case .unavailable: return "Not available"
        }
    }
}

/// Why a backend is or is not usable, in a form the UI can render and tests can pin.
public struct JITCapability: Equatable, Sendable {

    public var isTrollStoreInstalled: Bool
    public var hasGetTaskAllow: Bool
    public var isSandboxed: Bool
    /// `csops(CS_OPS_STATUS) & CS_DEBUGGED` — true once a debugger attached, i.e. JIT is allowed.
    public var isDebugged: Bool

    public init(isTrollStoreInstalled: Bool = false,
                hasGetTaskAllow: Bool = false,
                isSandboxed: Bool = true,
                isDebugged: Bool = false) {
        self.isTrollStoreInstalled = isTrollStoreInstalled
        self.hasGetTaskAllow = hasGetTaskAllow
        self.isSandboxed = isSandboxed
        self.isDebugged = isDebugged
    }

    /// Backends that can work here, best first.
    public var availableBackends: [JITBackend] {
        var backends: [JITBackend] = []
        // TrollStore's own path is preferred: it does not touch our process lifetime, and the
        // user already sees the TrollStore banner.
        if self.isTrollStoreInstalled, self.hasGetTaskAllow {
            backends.append(.trollStoreURLScheme)
        }
        if self.hasGetTaskAllow, !self.isSandboxed {
            backends.append(.selfAttach)
        }
        return backends.isEmpty ? [.unavailable] : backends
    }

    public var preferredBackend: JITBackend {
        self.availableBackends.first ?? .unavailable
    }

    public var isJITAvailable: Bool {
        self.preferredBackend != .unavailable
    }
}

public enum JITSupport {

    // MARK: csops flags

    /// `#define CS_DEBUGGED 0x10000000` (kern/cs_blobs.h). Set by the kernel once a debugger has
    /// attached — and it is the flag that makes `mprotect(PROT_EXEC)`/`MAP_JIT` legal.
    public static let csDebuggedFlag: UInt32 = 0x1000_0000
    /// `#define CS_HARD 0x00000100` — useful to tell "nothing checked" from "checked and clean".
    public static let csHardFlag: UInt32 = 0x0000_0100
    /// `CS_OPS_STATUS` (sys/codesign.h).
    public static let csOpsStatus: UInt32 = 0

    public static func isDebugged(csFlags: UInt32) -> Bool {
        (csFlags & self.csDebuggedFlag) == self.csDebuggedFlag
    }

    // MARK: TrollStore URL scheme

    /// The scheme TrollStore registers instead of its own name (TrollStore README → "URL Scheme").
    /// It deliberately replaces `apple-magnifier` so jailbreak detection cannot see TrollStore.
    public static let trollStoreScheme = "apple-magnifier"

    /// `apple-magnifier://enable-jit?bundle-id=<bundle identifier>`.
    public static func enableJITURL(bundleIdentifier: String) -> URL? {
        var allowed = CharacterSet.alphanumerics
        allowed.insert(charactersIn: "-._~")
        guard let encoded = bundleIdentifier.addingPercentEncoding(withAllowedCharacters: allowed),
              !encoded.isEmpty else { return nil }
        return URL(string: "\(self.trollStoreScheme)://enable-jit?bundle-id=\(encoded)")
    }

    /// Recognises the request we build, so a log line can show what was attempted.
    public static func isEnableJITURL(_ url: URL) -> Bool {
        url.scheme == self.trollStoreScheme && url.host == "enable-jit"
    }

    // MARK: Self-attach

    /// Environment variable that tells the freshly spawned copy "you are the tracer child".
    public static let selfAttachMarker = "ALTSTORE_SELF_JIT_CHILD"

    /// `PT_TRACE_ME` (sys/ptrace.h) — 0.
    public static let ptTraceMe: Int32 = 0

    // MARK: What the user is told

    /// One-line status for Settings.
    public static func statusLine(capability: JITCapability) -> String {
        if capability.isDebugged {
            return "JIT is enabled in this process (CS_DEBUGGED)."
        }
        if capability.isJITAvailable {
            return "JIT is not enabled yet — it can be enabled with \(capability.preferredBackend.localizedTitle)."
        }
        return "This build cannot enable JIT by itself."
    }

    /// Why nothing works, when nothing works.
    public static func unavailableReason(capability: JITCapability) -> String? {
        guard !capability.isJITAvailable else { return nil }

        if !capability.hasGetTaskAllow {
            return "JIT needs the get-task-allow entitlement, which this build does not have. "
                + "Install the TrollStore build of AltStore (AltStore-TrollStore.entitlements ships with it), "
                + "or sign in with a developer certificate and use AltJIT on a Mac."
        }
        return "This build has get-task-allow but runs inside the app sandbox, so it cannot attach "
            + "to itself. Use the TrollStore URL-scheme path instead."
    }

    /// What the TrollStore path needs from the user. Kept next to the code that uses it so the
    /// screen and the report cannot drift apart.
    public static let trollStoreRequirements: [String] = [
        "TrollStore 2.0.12 or newer (the version that added “Open with JIT”).",
        "TrollStore → Settings → “URL Scheme” turned ON. With it off, the link opens Magnifier instead.",
        "The app you want JIT for must have get-task-allow — every app TrollStore installs from this build does."
    ]

    /// The honest limitation: certificates from a free Apple ID do not carry get-task-allow, so
    /// apps installed through Apple-signed provisioning profiles cannot get JIT this way.
    public static let provisioningProfileLimitation =
        "Apps installed through an Apple provisioning profile (free or paid developer account) cannot get "
        + "JIT on-device: their profile has no get-task-allow. For those, AltJIT running on a Mac (or "
        + "AltServer on a computer) is the only option."
}
