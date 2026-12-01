//
//  DiagnosisRules.swift
//  AltStore (fork: embedded AltServer + diagnosis logging)
//
//  A deterministic rule table. Every rule maps a concrete (domain, code, text)
//  failure to a root cause with remediation steps.
//
//  Sources for the codes used here:
//  * AltServerErrorDomain codes: Shared/Categories/NSError+ALTServerError.h in this repo.
//  * `unimpErr` (-4) from LaunchServices on iOS 26 and the InstallCoordination
//    fallback: AltDaemon/AppManager.swift + AltDaemon/AltDaemon-Bridging-Header.h
//    in ichitaso/AltDaemonModern (the fork this feature is modelled on).
//  * ALTAppleAPIErrorDomain codes (com.rileytestut.ALTAppleAPI): the NS_ERROR_ENUM
//    order in AltSign/Categories/NSError+ALTErrors.h — 20 is
//    AuthenticationHandshakeFailed, which every failing branch of
//    ALTAppleAPI+Authentication.m reports.
//  * Apple service codes (-22410, -45061, -80046, 1100) and the GSA platform
//    check: RELEASE_NOTES_1.2.4.md of AltDaemonModern.
//  * MIInstaller / IX error domains are matched on their documented
//    `LegacyErrorString` / description text instead of guessing numeric codes.
//

import Foundation

public struct DiagnosisResolution: Equatable, Sendable {
    public var ruleID: String
    public var rootCause: DiagnosisCause
    public var contributingCauses: [DiagnosisCause]
    public var stageOverride: DiagnosisStage?

    public init(ruleID: String,
                rootCause: DiagnosisCause,
                contributingCauses: [DiagnosisCause] = [],
                stageOverride: DiagnosisStage? = nil) {
        self.ruleID = ruleID
        self.rootCause = rootCause
        self.contributingCauses = contributingCauses
        self.stageOverride = stageOverride
    }
}

public enum DiagnosisRules {
    // MARK: Domains

    /// Log 9 (2026-11-28) proved these constants were wrong: every server failure arrives in
    /// `AltServer.ServerError` (the domain is derived from the Swift type name by
    /// `ALTErrorCode.errorDomain`), so `guard input.domain == "AltServerErrorDomain"` never
    /// matched and all of them — including the JIT "does not support this request" — were
    /// reported as "Unclassified failure". Both spellings are accepted now.
    public static let altServerErrorDomain = "AltServerErrorDomain"
    public static let altServerErrorDomains: Set<String> = [
        "AltServerErrorDomain", "AltStore.ServerError", "AltServer.ServerError", "SideStore.ServerError"
    ]

    /// True for any AltServer/SideStore server-error domain, current or legacy.
    public static func isAltServerErrorDomain(_ value: String) -> Bool {
        self.altServerErrorDomains.contains(value) || value.hasSuffix(".ServerError")
    }
    public static let altServerInstallationErrorDomain = "AltServerInstallationErrorDomain"
    public static let altServerConnectionErrorDomain = "AltServerConnectionErrorDomain"
    public static let cocoaErrorDomain = "NSCocoaErrorDomain"
    public static let urlErrorDomain = "NSURLErrorDomain"
    public static let posixErrorDomain = "NSPOSIXErrorDomain"
    public static let osStatusErrorDomain = "NSOSStatusErrorDomain"
    public static let miInstallerErrorDomain = "MIInstallerErrorDomain"
    public static let ixErrorDomain = "IXErrorDomain"
    /// Errors thrown by the opt-in ESign / ClearSword escalation (round 32). Codes are
    /// the explicit, frozen `ExploitFailure.code` values (gates 1xx, setup 2xx, race 3xx,
    /// post-exploit 4xx, lifecycle 5xx) — never an `allCases` index, which would silently
    /// change meaning if a case were ever reordered.
    public static let kernelExploitErrorDomain = "AltStore.KernelExploitError"
    /// ALTAppleAPIErrorDomain in AltSign (NSError+ALTErrors.m).
    public static let altAppleAPIDomain = AltSignAppleAPIErrorCode.domain

    /// MobileInstallation's "no valid provisioning profile" code, 0xE8008015, which
    /// instald reports (unsigned and as int32) when the embedded profile's
    /// ProvisionedDevices does not contain this device's hardware UDID.
    public static let misNoValidProvisioningProfileCodes: Set<Int> = [3892346901, -402620395]

    // MARK: Public entry point

    /// Resolves the failure to a cause chain. Never returns nil: unknown
    /// failures fall back to a rule that still carries the whole error chain.
    public static func resolve(_ input: FailureInput) -> DiagnosisResolution {
        if let resolution = resolveKernelExploitError(input) { return resolution }
        if let resolution = resolveSigningContextError(input) { return resolution }
        if let resolution = resolveSignerError(input) { return resolution }
        if let resolution = resolveDeviceIdentityError(input) { return resolution }
        if let resolution = resolveAltServerError(input) { return resolution }
        if let resolution = resolveAppleIDError(input) { return resolution }
        if let resolution = resolveAppleResponseError(input) { return resolution }
        if let resolution = resolveAppleServiceError(input) { return resolution }
        if let resolution = resolveInstallationError(input) { return resolution }
        if let resolution = resolveFileSystemAndPermissionError(input) { return resolution }
        if let resolution = resolveNetworkError(input) { return resolution }
        if let resolution = resolveTransportError(input) { return resolution }
        if let resolution = resolveOperationError(input) { return resolution }
        return fallback(input)
    }

    // MARK: Kernel exploit (opt-in escalation, round 32)

    /// Runs FIRST, before every other rule, for two reasons:
    ///  1. an exploit failure mentions "sandbox", "entitlement" and "signature", which
    ///     later rules would happily mis-file as environment / resigning errors;
    ///  2. the remediation is safety-critical and must not be diluted — "reboot and
    ///     re-verify offsets" is the opposite of the generic "sign in again".
    ///
    /// A gate refusal is reported at `.info`, not `.error`: declining to run is the
    /// intended behaviour, and flooding the log with red entries for it would train
    /// the user to ignore real ones.
    private static func resolveKernelExploitError(_ input: FailureInput) -> DiagnosisResolution? {
        let text = input.searchableText
        let isExploitError = input.domain == kernelExploitErrorDomain
            || text.localizedCaseInsensitiveContains(kernelExploitErrorDomain)

        guard isExploitError else { return nil }

        // Prefer the explicit marker; fall back to the frozen numeric code.
        let failure = input.userInfo["kexp.failure"]
            .flatMap { ExploitFailure(rawValue: $0) }
            ?? ExploitFailure.from(code: input.code)

        guard let failure else {
            return DiagnosisResolution(ruleID: "kexp.unknownCode",
                                       rootCause: cause(
                                        id: "kexp.unknownCode",
                                        title: "The kernel escalation failed with an unrecognised code",
                                        explanation: "The error came from the kernel escalation (domain \(kernelExploitErrorDomain)) but code \(input.code) is not in the frozen failure table. This usually means the report was written by a newer build. The raw description is preserved below; no remediation is guessed.",
                                        remediation: ["Export this log and compare it with the failure table in ExploitFailure.swift."],
                                        severity: .error,
                                        stage: .kernelExploit),
                                       stageOverride: .kernelExploit)
        }

        var contributing: [DiagnosisCause] = []

        // If kernel memory may already be modified, that is a separate, louder cause:
        // the user must know the device state is unknown even if the root cause reads
        // like a simple offset problem.
        if failure.mayHaveCorruptedKernel {
            contributing.append(cause(
                id: "kexp.kernelStateUnknown",
                title: "Kernel memory may already be modified",
                explanation: "This failure happened after the escalation began writing kernel memory. The device is in a partially modified state: socket structures, code-signing flags or credentials may have been changed without the matching cleanup. Continuing to write is unsafe.",
                remediation: ["Reboot the device before any further attempt.",
                              "Do not retry immediately in the same boot."],
                severity: .critical,
                stage: .kernelExploit))
        }

        // An inferred conclusion must be labelled as such in the report itself.
        if failure.isInferred {
            contributing.append(cause(
                id: "kexp.inferredConclusion",
                title: "This conclusion is inferred, not measured",
                explanation: "No direct return code produced this diagnosis. It was reconstructed from indirect evidence (an unfinished journal phase, uptime, or a rights check that disagrees with the write). Treat it as the best available explanation, not a measurement.",
                remediation: ["Check the timeline below for the stage that began without a result."],
                severity: .warning,
                stage: .kernelExploit))
        }

        if failure.isRetryable {
            contributing.append(cause(
                id: "kexp.probabilisticRace",
                title: "The underlying race is probabilistic",
                explanation: "CVE-2025-43520 is a timing window in the VFS contiguous-I/O path. Losing it repeatedly is expected behaviour on a busy device and does not by itself indicate a wrong offset. The attempt count in the evidence distinguishes 'never won' from 'won but no overlap'.",
                remediation: ["Retry with less system load before concluding the offsets are wrong."],
                severity: .info,
                stage: .kernelExploit,
                isTransient: true))
        }

        return DiagnosisResolution(ruleID: "kexp." + failure.rawValue,
                                   rootCause: failure.cause,
                                   contributingCauses: contributing,
                                   stageOverride: .kernelExploit)
    }

    // MARK: Signing context (resign prerequisites)

    /// `ResignAppOperation` / `FetchProvisioningProfilesOperation` used to fail with
    /// `OperationError.invalidParameters` — "Invalid parameters." — when the operation context
    /// lacked the app, session, team, certificate or profiles. The report then said
    /// "Unclassified failure" (log 6, LiveContainer sideload). They now throw
    /// `SigningContextReport.error`, whose domain and message name exactly what is missing.
    private static func resolveSigningContextError(_ input: FailureInput) -> DiagnosisResolution? {
        let text = input.searchableText
        let isContextError = input.domain == SigningContextReport.errorDomain
            || text.localizedCaseInsensitiveContains(SigningContextReport.errorDomain)
            || text.localizedCaseInsensitiveContains("which the operation context does not have")

        guard isContextError else { return nil }

        return DiagnosisResolution(ruleID: "signing.contextIncomplete", rootCause: cause(
            id: "signing.contextIncomplete",
            title: "The resign step was missing Apple account credentials",
            explanation: "AltStore signs every build with the team, session and certificate of the signed-in Apple ID, and it also fetches a provisioning profile for the app. One of those was not in the operation context when resigning started, so the step aborted before touching the .ipa — the app itself is not the problem. The journal's `context:` note lists exactly which value was absent.",
            remediation: [
                "Open Settings → Account and sign out, then sign in again: the team and certificate are re-fetched and stored.",
                "Check Server Status → Authentication: it must show a team and a certificate, not just a session.",
                "If only the sideload-from-Files path fails while Browse → Install works, send the log: the journal line names the missing value."
            ],
            severity: .error,
            stage: .resigning
        ))
    }

    // MARK: Operation errors

    /// `AltStore.OperationError` codes that used to fall through to "Unclassified failure".
    ///
    /// Round 19 log: two `enableJIT` reports were `AltStore.OperationError 1011` and the report only
    /// said "Unclassified failure". 1011 is `openAppFailed`: the operation could not start the app
    /// before attaching, because it used AltStore's own `altstore-<bundle id>://` scheme, which does
    /// not exist for apps TrollStore installed. The operation now launches through LaunchServices
    /// first (`JITAppLauncher`), so this rule mostly documents the past — and names it if it ever
    /// comes back.
    private static func resolveOperationError(_ input: FailureInput) -> DiagnosisResolution? {
        guard input.domain == "AltStore.OperationError" else { return nil }

        switch input.code {
        case 1011: // openAppFailed
            return DiagnosisResolution(ruleID: "operation.openAppFailed", rootCause: cause(
                id: "operation.openAppFailed",
                title: "The app could not be started, so nothing was attached",
                explanation: "Enable JIT has to attach to a running process. Starting the app is the step before that, and it failed: neither LaunchServices nor the app's AltStore URL scheme opened it. The attach was therefore never attempted, and the app itself is unaffected.",
                remediation: [
                    "Open the app by hand, leave it on screen, then switch back to AltStore and tap Enable JIT again.",
                    "Apps installed by TrollStore have no AltStore URL scheme; this build starts them through LaunchServices, so a failure here means LaunchServices itself refused (the app may be uninstalled or disabled).",
                    "Send the log if it repeats with the app open: the journal line `enableJIT` names which launch attempt failed."
                ],
                severity: .warning,
                stage: .installation
            ))

        default:
            return nil
        }
    }

    // MARK: In-process signer (ldid)

    /// ldid is the signer this fork uses on TrollStore builds. It has no error codes: it
    /// reports every failure by throwing a C++ exception whose text names the assertion,
    /// e.g. `ldid.cpp(3464): _assert(): flag_S`. Before `LdidCallGuard` existed that
    /// exception was uncaught, so the app died with SIGABRT and the report only said
    /// "App terminated during install" (AltStore-2026-11-28-101915.ips). Recognising the
    /// text keeps the cause readable whether it arrives as an error or as a crash.
    private static func resolveSignerError(_ input: FailureInput) -> DiagnosisResolution? {
        let text = input.searchableText

        let mentionsLdid = text.localizedCaseInsensitiveContains("ldid.cpp(")
            || text.localizedCaseInsensitiveContains("_assert():")
            || text.localizedCaseInsensitiveContains("ldid refused to sign")
            || text.localizedCaseInsensitiveContains("ldid failed")

        guard mentionsLdid else { return nil }

        if text.localizedCaseInsensitiveContains("errno=") {
            return DiagnosisResolution(ruleID: "signing.ldidMissingPath", rootCause: cause(
                id: "signing.ldidMissingPath",
                title: "ldid could not open a file it was given",
                explanation: "ldid reports a failed open() as `_assert(): errno=<n>` from ldid.cpp:1306 (`File::open`), without naming the path. errno 2 is ENOENT. The two paths ldid receives are the app bundle and the entitlements file from -S<path>; the journal's `fakesign args:` note now lists both, and the plan checks they exist before ldid runs.",
                remediation: [
                    "Look at the `fakesign args:` note in the diagnosis log right before the failure: it lists the exact paths.",
                    "If the entitlement path is missing, this is a bug in the fork, not in the app — report it with the log."
                ],
                severity: .error,
                stage: .installation
            ))
        }

        if text.localizedCaseInsensitiveContains("_assert(): flag_s") {
            return DiagnosisResolution(ruleID: "signing.ldidDirectoryAssert", rootCause: cause(
                id: "signing.ldidDirectoryAssert",
                title: "ldid was asked to sign a folder without -S (its own _assert)",
                explanation: "ldid's main() checks S_ISDIR() first and the directory branch begins with _assert(flag_S). Any invocation that passes a .app directory without -S therefore throws std::runtime_error, and an uncaught C++ exception terminates the app with SIGABRT. The fork reads entitlements itself now, so this path is closed; if it reappears, some code is calling ldid with a bundle path and no -S.",
                remediation: [
                    "Report it with the diagnosis log: the journal records which ldid call ran.",
                    "Do not pass a .app directory to ldid -e or any flag other than -S/-M."
                ],
                severity: .critical,
                stage: .installation
            ))
        }

        return DiagnosisResolution(ruleID: "signing.ldidAssertion", rootCause: cause(
            id: "signing.ldidAssertion",
            title: "ldid refused to fake-sign the app",
            explanation: "The in-process signer failed an assertion (ldid.cpp): the binary it was handed cannot be resigned as-is — unsupported CPU type, a truncated Mach-O, a missing code signature slot, or unreadable files inside the bundle. The guard caught the C++ exception, so the app survived and the assertion text is reported here.",
            remediation: [
                "Re-download the app: a truncated IPA fails inside ldid exactly like this.",
                "Check Server Status → Environment: platform-application, no-sandbox and mobileinstall must all be present.",
                "Attach the diagnosis log; the exact ldid assertion is in the report's error text."
            ],
            severity: .error,
            stage: .installation
        ))
    }

    // MARK: Device identity (UDID)

    /// Sign-in, install and refresh all sign/register for one device identifier.
    /// When that identifier is not this iPhone's hardware UDID (the fork shipped with
    /// upstream's placeholder for a long time) the profile lists another phone and
    /// installd refuses the install, which is invisible unless the rule says so.
    private static func resolveDeviceIdentityError(_ input: FailureInput) -> DiagnosisResolution? {
        let text = input.searchableText

        if text.localizedCaseInsensitiveContains("could not determine this device's UDID")
            || text.localizedCaseInsensitiveContains("unknownudid") {
            return DiagnosisResolution(ruleID: "device.udidUnavailable", rootCause: cause(
                id: "device.udidUnavailable",
                title: "This iPhone's UDID could not be read",
                explanation: "AltStore must register the device's real UDID with Apple before it can sign an app for it. Nothing in the resolver chain produced a hardware identifier, so signing and installing cannot proceed.",
                remediation: [
                    "Server Status → Device shows which sources were tried (MobileGestalt, pairing record, Info.plist).",
                    "Reinstall the IPA so the TrollStore entitlements are applied — they include com.apple.private.MobileGestalt.AllowedProtectedKeys, which is what allows reading the UDID."
                ],
                severity: .critical,
                stage: .authentication
            ))
        }

        let mentionsProfile = text.localizedCaseInsensitiveContains("provisioning profile")
            || text.localizedCaseInsensitiveContains("mobileprovision")
        let mentionsThisDevice = text.localizedCaseInsensitiveContains("does not include")
            || text.localizedCaseInsensitiveContains("not include")
            || text.localizedCaseInsensitiveContains("not valid for this device")
            || text.localizedCaseInsensitiveContains("different device")

        if misNoValidProvisioningProfileCodes.contains(input.code)
            || text.localizedCaseInsensitiveContains("0xe8008015")
            || (mentionsProfile && mentionsThisDevice) {
            return DiagnosisResolution(ruleID: "install.deviceNotInProfile", rootCause: cause(
                id: "install.deviceNotInProfile",
                title: "The provisioning profile does not include this iPhone (0xE8008015)",
                explanation: "Apple issued the profile for the UDID AltStore registered at sign-in, and installd compares that list with the hardware UDID when installing. If the registered UDID was not this device's, the profile is valid but for another phone, so every install and refresh fails at the very last step — after signing succeeded.",
                remediation: [
                    "Check Server Status → Device: the UDID must come from MobileGestalt (hardware), not from Info.plist.",
                    "Sign out and sign in again so the hardware UDID is registered with Apple.",
                    "Then install again — the profile is regenerated with this device in ProvisionedDevices."
                ],
                severity: .error,
                stage: .provisioningProfile
            ))
        }

        return nil
    }

    // MARK: AltServerError

    private static func resolveAltServerError(_ input: FailureInput) -> DiagnosisResolution? {
        guard self.isAltServerErrorDomain(input.domain) else { return nil }

        // -1 (underlyingError) is a wrapper: diagnose the wrapped error instead.
        if input.code == -1, let underlying = input.underlyingErrors.first {
            var nested = input
            nested.domain = underlying.domain
            nested.code = underlying.code
            nested.localizedDescription = underlying.localizedDescription
            nested.underlyingErrors = Array(input.underlyingErrors.dropFirst())
            nested.serverErrorCode = nil
            var resolution = resolve(nested)
            resolution.contributingCauses.append(cause(
                id: "altserver.wrapped",
                title: "AltServer reported an underlying error",
                explanation: "The server layer wrapped \(underlying.domain) \(underlying.code); the wrapped error is the real failure.",
                remediation: [],
                severity: .info,
                stage: .transport
            ))
            return resolution
        }

        let code = input.serverErrorCode ?? input.code
        switch code {
        case 1: // connectionFailed
            return DiagnosisResolution(ruleID: "altserver.connectionFailed", rootCause: cause(
                id: "altserver.connectionFailed",
                title: "No AltServer connection (embedded server not running or unreachable)",
                explanation: "AltStore could not open a connection to a server. With the embedded AltServer this means the in-app server is stopped, was suspended, or the app was launched from a path where the loopback listener could not start.",
                remediation: [
                    "Keep AltStore in the foreground while installing; the embedded server stops when the app is backgrounded.",
                    "Open Settings → Server Status and confirm the embedded server shows Running.",
                    "If you also run AltServer on a computer, make sure both are reachable and retry."
                ],
                severity: .error,
                stage: .transport
            ))

        case 2: // lostConnection
            return DiagnosisResolution(ruleID: "altserver.lostConnection", rootCause: cause(
                id: "altserver.lostConnection",
                title: "Connection to the embedded server dropped mid-request",
                explanation: "The loopback connection was closed before the response arrived. This happens when the app is suspended during an install, or when the server side crashed while handling the request.",
                remediation: [
                    "Retry while the app stays in the foreground.",
                    "If it repeats for one specific app, export the diagnosis report: the evidence section records which pipeline stage the server reached."
                ],
                severity: .error,
                stage: .transport
            ))

        case 3: // deviceNotFound
            return DiagnosisResolution(ruleID: "altserver.deviceNotFound", rootCause: cause(
                id: "altserver.deviceNotFound",
                title: "The server could not find the target device",
                explanation: "The server resolved no device for the request. On a local server this is almost always a missing or stale ALTDeviceID.",
                remediation: [
                    "Run Settings → Server Status → Self-test to verify the device identifier is present and matches this device.",
                    "Reinstall the app with your own ALTDeviceID if the self-test reports a mismatch."
                ],
                severity: .error,
                stage: .environment
            ))

        case 4: // deviceWriteFailed
            return DiagnosisResolution(ruleID: "altserver.deviceWriteFailed", rootCause: cause(
                id: "altserver.deviceWriteFailed",
                title: "Writing to the device failed",
                explanation: "The server could not write the installation payload to the device.",
                remediation: ["Check free storage in Settings → Server Status, then retry."],
                severity: .error,
                stage: .installation
            ))

        case 5: // invalidRequest
            return DiagnosisResolution(ruleID: "altserver.invalidRequest", rootCause: cause(
                id: "altserver.invalidRequest",
                title: "Invalid request payload",
                explanation: "The request was rejected before work started, usually a missing file URL or a malformed begin-installation message.",
                remediation: [
                    "Retry the operation; if it persists, the staged .ipa may be missing or empty.",
                    "Export the diagnosis report — the evidence lists the staged file path and size."
                ],
                severity: .error,
                stage: .transport
            ))

        case 6: // invalidResponse
            return DiagnosisResolution(ruleID: "altserver.invalidResponse", rootCause: cause(
                id: "altserver.invalidResponse",
                title: "The server returned a malformed response",
                explanation: "The response could not be decoded. This is a protocol mismatch, not a user error.",
                remediation: ["Reinstall this build of AltStore; if it persists, report it with the exported diagnosis report."],
                severity: .critical,
                stage: .transport
            ))

        case 7: // invalidApp
            return DiagnosisResolution(ruleID: "altserver.invalidApp", rootCause: cause(
                id: "altserver.invalidApp",
                title: "The .ipa is not a valid application bundle",
                explanation: "The archive is missing Info.plist, Payload/, or a readable executable.",
                remediation: ["Re-download the app from its source and retry."],
                severity: .error,
                stage: .verification
            ))

        case 8: // installationFailed
            return DiagnosisResolution(ruleID: "altserver.installationFailed", rootCause: cause(
                id: "altserver.installationFailed",
                title: "installd rejected the installation",
                explanation: "The install was handed to the system installer and refused. The underlying error in this report carries installd's own reason.",
                remediation: [
                    "Look at the underlying MIInstallerErrorDomain entry: it names the rejected entitlement or missing profile.",
                    "Run Settings → Server Status → Self-test to confirm the mobileinstall SPI entitlement is present."
                ],
                severity: .error,
                stage: .installation
            ))

        case 9: // maximumFreeAppLimitReached
            return DiagnosisResolution(ruleID: "altserver.maximumFreeAppLimit", rootCause: cause(
                id: "altserver.maximumFreeAppLimit",
                title: "Free-developer app limit reached (3 active apps)",
                explanation: "A free Apple ID can only keep three apps active at once.",
                remediation: ["Deactivate an app in My Apps, then retry."],
                severity: .warning,
                stage: .installation
            ))

        case 10: // unsupportediOSVersion
            return DiagnosisResolution(ruleID: "altserver.unsupportedOS", rootCause: cause(
                id: "altserver.unsupportedOS",
                title: "Unsupported iOS version for this request",
                explanation: "The server refused because the OS version is outside the supported range.",
                remediation: ["Update AltStore to a build that supports this iOS version."],
                severity: .error,
                stage: .environment
            ))

        case 11: // unknownRequest — surfaced when JIT prerequisites or attach failed
            return DiagnosisResolution(ruleID: "altserver.jitNotAvailableInProcess", rootCause: cause(
                id: "altserver.jitNotAvailableInProcess",
                title: "The embedded AltServer could not grant JIT",
                explanation: "\"Enable JIT\" uses AltStore's self-contained, pairing-free JIT engine first (`--altstore-jit-helper` with persona 99 / uid 0, direct `ptrace`, or `--altstore-self-traceme` for Self-JIT — requiring no external helper app or pairing file), falling back to Apple's platform `debugserver` / `DebugProxy` only when entitlements are missing or TXM Breakpoint Mode is enabled. Check `jit.reason`, `jit.verify.*`, and `jit.target.amfi` to inspect which verification layer failed.",
                remediation: [
                    "Confirm the target app is running and carries `get-task-allow` (TrollStore installs and developer-signed apps include it).",
                    "Run Settings → Enable JIT → Test JIT mechanism to verify all 6 layers (entitlements, root attach/detach, kernel SYS_csops, Mach VM W^X, ARM64 code execution, and live repatch).",
                    "If using a non-TrollStore sideloaded build without `persona-mgmt` / `no-sandbox`, expand Legacy Debugserver Fallback in Settings → Enable JIT and import a pairing file or pair over RemotePairing.",
                    "On iOS 26+ TXM devices, enable TXM Breakpoint Mode in Settings → Enable JIT if the app expects brk #0xf00d page preparation.",
                    "For LiveContainer specifically, JIT-Less mode is also available: Settings → Export Signing Certificate, import it in LiveContainer, then LiveContainer → Settings → JIT-Less Mode Diagnose → Test."
                ],
                severity: .warning,
                stage: .installation
            ))

        case 12: // unknownResponse
            return DiagnosisResolution(ruleID: "altserver.unknownResponse", rootCause: cause(
                id: "altserver.unknownResponse",
                title: "Unexpected response type",
                explanation: "The server replied with a message this build does not understand.",
                remediation: ["Reinstall this build of AltStore and retry."],
                severity: .critical,
                stage: .transport
            ))

        case 13: // invalidAnisetteData
            return DiagnosisResolution(ruleID: "altserver.invalidAnisette", rootCause: cause(
                id: "altserver.invalidAnisette",
                title: "Anisette data was rejected",
                explanation: "Apple's identity headers were missing or internally inconsistent, so the request could not be signed for Apple.",
                remediation: [
                    "Run Settings → Server Status → Self-test to check the AuthKit anisette path.",
                    "Make sure the app is signed with com.apple.authkit.client.private (TrollStore install with this fork's entitlements)."
                ],
                severity: .error,
                stage: .anisette
            ))

        case 14: // pluginNotFound
            return DiagnosisResolution(ruleID: "altserver.pluginNotFound", rootCause: cause(
                id: "altserver.pluginNotFound",
                title: "AltServer plugin missing",
                explanation: "A required helper plugin was not found.",
                remediation: ["Reinstall AltStore."],
                severity: .warning,
                stage: .environment
            ))

        case 15: // profileNotFound
            return DiagnosisResolution(ruleID: "altserver.profileNotFound", rootCause: cause(
                id: "altserver.profileNotFound",
                title: "Provisioning profile for this app is missing on the device",
                explanation: "installd only accepts a locally provisioned build when the matching profile is present in /var/MobileDevice/ProvisioningProfiles. The embedded server could not find it.",
                remediation: [
                    "Retry the install so the embedded server can write the profile again.",
                    "Confirm Settings → Server Status shows the provisioning-profile directory as writable (it requires the no-sandbox entitlement)."
                ],
                severity: .error,
                stage: .provisioningProfile
            ))

        case 16: // appDeletionFailed
            return DiagnosisResolution(ruleID: "altserver.appDeletionFailed", rootCause: cause(
                id: "altserver.appDeletionFailed",
                title: "Uninstall failed",
                explanation: "LaunchServices refused to remove the app, usually because it is still installing or the bundle ID is wrong.",
                remediation: ["Wait for any running install to finish, then retry."],
                severity: .error,
                stage: .installation
            ))

        case 100: // requestedAppNotRunning
            return DiagnosisResolution(ruleID: "altserver.appNotRunning", rootCause: cause(
                id: "altserver.appNotRunning",
                title: "The target app is not running",
                explanation: "This operation requires the target process to be alive (JIT-style attach).",
                remediation: ["Launch the target app, keep it in the foreground, retry."],
                severity: .warning,
                stage: .installation
            ))

        case 101: // incompatibleDeveloperDisk
            return DiagnosisResolution(ruleID: "altserver.developerDisk", rootCause: cause(
                id: "altserver.developerDisk",
                title: "Incompatible developer disk image",
                explanation: "A developer disk image is required and the mounted one does not match this iOS version.",
                remediation: ["Let AltJIT/AltServer mount a matching disk image."],
                severity: .error,
                stage: .environment
            ))

        default:
            return nil
        }
    }

    // MARK: Apple services (GSA / developer services / anisette)

    private static func resolveAppleServiceError(_ input: FailureInput) -> DiagnosisResolution? {
        // Apple service codes are surfaced either as raw NSNumber codes or as
        // codes embedded in GSA JSON, so match on both numeric code and text.
        func matches(_ value: Int) -> Bool { input.code == value || input.searchableText.contains("\(value)") }

        if matches(-22410) || matches(-22411) {
            return DiagnosisResolution(ruleID: "apple.gsa.platformMismatch", rootCause: cause(
                id: "apple.gsa.platformMismatch",
                title: "Apple rejected the sign-in because the anisette identity did not match the client platform (-22410)",
                explanation: "GSA refuses SRP authentication when the platform in X-MMe-Client-Info differs from the platform of the ADI that produced the anisette data. On a device this means the anisette path handed out data produced for another platform.",
                remediation: [
                    "Keep one anisette provider per install: Server Status shows which one produced the headers.",
                    "Reset anisette from Server Status so the provider re-provisions instead of reusing the mismatched identity.",
                    "Sign out and back in only after the anisette self-test passes.",
                    "Since 2026-10-21 the pairing that works is macOS anisette + the identity from that provider's /v3/client_info; a Mac tuple over Android-ADI data always lands here."
                ],
                severity: .error,
                stage: .authentication
            ))
        }

        if matches(-45061) {
            return DiagnosisResolution(ruleID: "apple.anisette.reprovision", rootCause: cause(
                id: "apple.anisette.reprovision",
                title: "Anisette identity needs reprovisioning (-45061)",
                explanation: "Apple invalidated the stored anisette provisioning blob (adi.pb), so identity headers are no longer accepted.",
                remediation: [
                    "Clear the stored anisette identity from Server Status, then retry sign-in.",
                    "If it repeats immediately, the identity is being reused by another install on this device."
                ],
                severity: .warning,
                stage: .anisette
            ))
        }

        if matches(-80046) {
            return DiagnosisResolution(ruleID: "apple.appToken.refused", rootCause: cause(
                id: "apple.appToken.refused",
                title: "Apple refused the Xcode app token for this anisette identity (-80046)",
                explanation: """
                The password/SRP exchange and the 2FA code succeeded — this is the `apptokens` step of GSA refusing to issue the token that signs the IPA. Since 2026-10-21 Apple only issues that token for anisette data produced by a **macOS** ADI. Anisette data from Apple's Android ADI (most older community providers, iCloud for Windows) or from the device's own ADI (on-device AuthKit) is answered with -80046 regardless of the client-info sent with it. AltStore 2.3.2 / AltServer 1.8.1, SideStore, iPASide and atvloadly all fixed this the same way: sign in with macOS-ADI anisette, with the client-info taken from that provider.
                """,
                remediation: [
                    "This build now retries once automatically with a freshly provisioned macOS anisette identity — if the retry also failed, no macOS provider could be reached.",
                    "Server Status → Reset Anisette: clears the cached adi.pb/identity so the next sign-in provisions against the current macOS provider.",
                    "If it still fails, set an explicit macOS provider (fork.anisette.providerURLs, comma separated) to e.g. https://mac-ani.jkcoxson.com,https://new.ani.sidestore.io,https://ani3.stikstore.app, then Reset Anisette and sign in again.",
                    "Do not switch back to on-device AuthKit to 'keep a Mac identity': the identity was never the problem, the ADI origin is.",
                    "Same failure reported and fixed upstream in altstoreio/AltStore#1846, AltStore 2.3.2 / AltServer 1.8.1, SideStore#1688, iPASide#9 and GetMoreRam#48."
                ],
                severity: .error,
                stage: .authentication
            ))
        }

        if matches(-80045) {
            return DiagnosisResolution(ruleID: "apple.clientInfo.platformMismatch", rootCause: cause(
                id: "apple.clientInfo.platformMismatch",
                title: "Client-info does not match the anisette platform (-80045)",
                explanation: "GSA compares the X-MMe-Client-Info tuple with the platform that produced the anisette data. A Mac tuple sent with Android/Windows/iOS ADI (or the reverse) is refused during sign-in.",
                remediation: [
                    "Retry after Server Status → Reset Anisette: the identity is re-read from the provider's /v3/client_info and used verbatim.",
                    "If a custom provider is configured, prefer a macOS-ADI one; a mixed pair never succeeds."
                ],
                severity: .error,
                stage: .authentication
            ))
        }

        if matches(1100) {
            return DiagnosisResolution(ruleID: "apple.developerServices.identity", rootCause: cause(
                id: "apple.developerServices.identity",
                title: "developer.apple.com rejected the session identity (1100)",
                explanation: "The developer-services request used a client identity different from the one that authenticated.",
                remediation: ["Retry; if it persists the anisette/authentication pair is inconsistent — export the report."],
                severity: .error,
                stage: .authentication
            ))
        }

        if input.httpStatusCode == 429 {
            return DiagnosisResolution(ruleID: "apple.http.429", rootCause: cause(
                id: "apple.http.429",
                title: "Apple rate-limited the request (HTTP 429)",
                explanation: "Apple throttles repeated sign-in/refresh attempts from the same identity.",
                remediation: ["Wait a few minutes before retrying; avoid repeated Refresh All."],
                severity: .warning,
                stage: .authentication
            ))
        }

        if input.httpStatusCode == 503 {
            return DiagnosisResolution(ruleID: "apple.http.503", rootCause: cause(
                id: "apple.http.503",
                title: "Apple's edge returned HTTP 503",
                explanation: "GSA answers 503 for some client-info strings (for example macOS;) and during Apple-side incidents.",
                remediation: ["Retry later; if it always fails, the client-info string is wrong for this anisette identity."],
                severity: .warning,
                stage: .authentication
            ))
        }

        if input.code == 503 || input.httpStatusCode == 503 {
            return nil
        }

        return nil
    }

    // MARK: Installation (installd / InstallCoordination)

    // MARK: Apple returned something that is not a plist

    /// Apple's account services answer with an **HTML page** when they refuse the request
    /// (sign-in required, bad/expired session, rate limit, outage), and AltSign hands that
    /// body to libplist, which reports the parser failure rather than the HTTP status:
    ///
    ///     Authenticated for fetching App IDs with result:
    ///       failure(NSCocoaErrorDomain 3840 "Encountered unknown tag html on line 1")
    ///
    /// Nothing about the app or the device is wrong — the request was answered by a web
    /// page, so the App ID / profile step could not run at all (log 7, 11:00 and 11:01).
    private static func resolveAppleResponseError(_ input: FailureInput) -> DiagnosisResolution? {
        let text = input.searchableText

        let looksLikeHTML = text.localizedCaseInsensitiveContains("unknown tag html")
            || text.localizedCaseInsensitiveContains("unknown tag !doctype")
            || text.localizedCaseInsensitiveContains("html on line")
            || text.localizedCaseInsensitiveContains("unexpected character <")

        guard looksLikeHTML else { return nil }

        return DiagnosisResolution(ruleID: "appleApi.htmlInsteadOfPlist", rootCause: cause(
            id: "appleApi.htmlInsteadOfPlist",
            title: "Apple answered with an HTML page instead of the expected plist",
            explanation: "AltSign expects an XML plist from Apple's developer services, and the body it received starts with HTML, so libplist fails with \"Encountered unknown tag html\". An HTML body means the request was refused before it reached the API: an expired or invalid session cookie / X-Apple-* identity, a throttled Apple ID (too many App IDs requested in a short window), or an Apple-side outage. The App ID, certificate and profile steps cannot succeed while this is returned, so signing stops there.",
            remediation: [
                "Open Settings → Account, sign out and sign back in: the session and the App ID cache are rebuilt with fresh tokens.",
                "If it repeats immediately after signing in, use Server Status → Reset anisette and retry — a stale anisette identity is refused the same way.",
                "Check whether developer.apple.com loads for this Apple ID in Safari; if it also shows an error page, the account is throttled or Apple is down and waiting is the only fix.",
                "Export the Diagnosis Log: the request that produced the HTML is journaled with the operation that was running."
            ],
            severity: .error,
            stage: .authentication
        ))
    }

    // MARK: Install strategy ladder

    /// `InstallStrategyPlan` leaves the app with nothing it can try (no helper, no profile in
    /// the .ipa, no ldid in-process). Reported explicitly instead of as a generic failure.
    private static func resolveInstallStrategyError(_ input: FailureInput) -> DiagnosisResolution? {
        guard input.domain == "io.altstore.embedded.InstallStrategy" else { return nil }

        return DiagnosisResolution(ruleID: "install.noUsableStrategy", rootCause: cause(
            id: "install.noUsableStrategy",
            title: "No install strategy can work with this .ipa on this device",
            explanation: "The install ladder is built from three facts: does TrollStore.app/trollstorehelper exist (ldid + CoreTrust bypass), does the .ipa contain Payload/App.app/embedded.mobileprovision (Apple-signed, verifiable by installd), and is ldid available in-process (fake signature). All three were unavailable or the plan was empty, so the .ipa was never handed to installd. install.plan in the evidence holds the exact combination that was observed.",
            remediation: [
                "If the .ipa came from Files, retry the import: it has to be re-signed with your certificate first (ResignApp), which is what writes embedded.mobileprovision into the bundle.",
                "If signing failed before the install, fix that first — the journal shows the ResignApp/Sign step right before install.",
                "Without a profile and without TrollStore there is no way to install on this device: use AltServer on a computer."
            ],
            severity: .error,
            stage: .installation
        ))
    }

    // MARK: Install via TrollStore's helper

    /// Failures of `TrollStore.app/trollstorehelper install <ipa>` (see
    /// `TrollStoreHelperPlan`). The helper's exit status *is* TrollStore's error code, so the
    /// report can say "install ldid in TrollStore's settings" (173) or "the main binary is
    /// encrypted" (180) instead of leaving a bare non-zero status.
    private static func resolveTrollStoreHelperError(_ input: FailureInput) -> DiagnosisResolution? {
        guard input.domain == TrollStoreHelperPlan.errorDomain else { return nil }

        if input.code == Int(TrollStoreHelperPlan.OwnCode.helperMissing.rawValue) {
            return DiagnosisResolution(ruleID: "install.trollstoreHelperMissing", rootCause: cause(
                id: "install.trollstoreHelperMissing",
                title: "TrollStore's helper (trollstorehelper) is not installed, so the app cannot be signed for installd",
                explanation: "This build installs by handing the .ipa to TrollStore's own setuid helper, because that helper is what produces the signature installd accepts: ldid ad-hoc signing followed by the CoreTrust bypass (fake root certificate as a second signer), plus System registration so FrontBoard will launch the app. No TrollStore.app/trollstorehelper was found in /Applications or under /var/containers/Bundle/Application, so the fork moved to the next strategy in install.plan: the Apple-signed .ipa (when it carries embedded.mobileprovision), and only after that an in-process ldid fake signature, which cannot satisfy installd on a stock device (0xe800801c).",
                remediation: [
                    "Install TrollStore.app (or reinstall it if it was removed) and open it once so its helper is registered.",
                    "Keep the helper in place: it is installed setuid root inside TrollStore.app and is what performs the fake-root-certificate signing.",
                    "If this iPhone cannot run TrollStore any more, install apps with AltServer on a computer instead — the fake-signature path cannot work without it."
                ],
                severity: .error,
                stage: .installation
            ))
        }

        if input.code == Int(TrollStoreHelperPlan.OwnCode.launchFailed.rawValue) {
            return DiagnosisResolution(ruleID: "install.trollstoreHelperSpawnFailed", rootCause: cause(
                id: "install.trollstoreHelperSpawnFailed",
                title: "TrollStore's helper could not be started",
                explanation: "posix_spawn() itself failed for TrollStore.app/trollstorehelper. Either the file is no longer executable (its permissions were lost — TrollStore installs it setuid root), the sandbox refused the exec, or the app was moved/updated while the install was queued. iOS reports this as an errno, not as a helper status, so nothing inside TrollStore ran.",
                remediation: [
                    "Open TrollStore.app once so it restores its helper, then retry.",
                    "Reinstall the TrollStore build of AltStore if the platform-application / no-sandbox entitlements are missing (Server Status → Environment shows them).",
                    "Export the Diagnosis Log: the journal records the exact errno and helper path."
                ],
                severity: .error,
                stage: .installation
            ))
        }

        let meaning = TrollStoreHelperPlan.meaning(ofExitCode: Int32(input.code))

        return DiagnosisResolution(ruleID: "install.trollstoreHelperFailed", rootCause: cause(
            id: "install.trollstoreHelperFailed",
            title: "TrollStore's helper refused the install (status \(input.code))",
            explanation: "The install was delegated to TrollStore.app/trollstorehelper, which unarchives the .ipa, fake-signs every bundle with ldid, applies the CoreTrust bypass to every Mach-O and then copies the bundle in and registers it. It stopped with its own status code, and for status \(input.code) TrollStore reports: \"\(meaning)\" The helper's own log tail is attached as install.helperOutput evidence.",
            remediation: [
                "Follow the status above: 173 → install ldid in TrollStore's settings tab; 180 → install a decrypted build; 171 → retry (this build already retries once with force); 175/185 → the bundle could not be signed, usually a truncated download.",
                "Open TrollStore.app once and try installing the same .ipa from there: if TrollStore also fails, the .ipa or the device state is the cause, not AltStore.",
                "Export the Diagnosis Log: install.helperOutput holds the helper's last lines."
            ],
            severity: .error,
            stage: .installation
        ))
    }


    private static func resolveInstallationError(_ input: FailureInput) -> DiagnosisResolution? {
        let text = input.searchableText

        if let resolution = resolveTrollStoreHelperError(input) { return resolution }
        if let resolution = resolveInstallStrategyError(input) { return resolution }

        // installd verified the profile and the signature but found an entitlement the
        // profile does not permit (0xE8008016, LibMISErrorNumber -402620394):
        //
        //   installd: entitlement 'beta-reports-active' has value not permitted by
        //   provisioning profile
        //   … : 0xe8008016 (Entitlements found that are not permitted by provisioning profile)
        //
        // This is *not* a CoreTrust problem: the signature chain was accepted, so the Apple
        // path works and the bundle itself needs a narrower entitlement set (a free profile
        // only permits what the App ID enables).
        let entitlementsNotPermitted = text.localizedCaseInsensitiveContains("0xe8008016")
            || text.localizedCaseInsensitiveContains("-402620394")
            || text.localizedCaseInsensitiveContains("not permitted by provisioning profile")
            || text.localizedCaseInsensitiveContains("Entitlements found that are not permitted")

        if entitlementsNotPermitted {
            return DiagnosisResolution(ruleID: "install.entitlementsNotPermittedByProfile", rootCause: cause(
                id: "install.entitlementsNotPermittedByProfile",
                title: "The app asks for entitlements the provisioning profile does not allow (0xE8008016)",
                explanation: "installd accepted the certificate chain and the profile, then compared the bundle's entitlements with the profile's. At least one entitlement in the signed bundle (for example aps-environment, an app group, or a *-reports-active key) is not enabled for this App ID in the developer team, so the profile cannot authorise it. The Apple-signed path itself is working — this is the last check before the bundle is copied in, and it fails on the bundle's content, not on the device.",
                remediation: [
                    "Refresh the app inside AltStore: the App ID and profile are re-fetched, and free profiles only carry the capabilities the App ID declares.",
                    "If the app needs a capability the resolver does not enable (push, app groups), sign it with a paid team / a profile that enables it — a free account cannot authorise those entitlements.",
                    "Export the Diagnosis Log: install.attempts shows whether the Apple-signed attempt was the one that failed (it always is for 0xE8008016 — fake signatures fail earlier with 0xe800801c)."
                ],
                severity: .error,
                stage: .installation
            ))
        }

        // This fork used to fake-sign with ldid and hand the result straight to
        // LSApplicationWorkspace. ldid succeeds and installd still refuses, because an
        // ad-hoc signature carries no certificate chain for libmis/CoreTrust to evaluate:
        //
        //   Failed to verify code signature of …/extracted/Payload/App.app
        //   : 0xe800801c (No code signature found.)   LibMISErrorNumber=-402620388
        //
        // TrollStore does not stop at ldid: RootHelper signApp() runs ldid and then
        // apply_coretrust_bypass() on every Mach-O, which adds the fake root certificate
        // (README: "binaries in which there are multiple signers"). Reported here instead
        // of as a generic MIInstaller failure so the log says what is actually missing.
        let noSignature = text.localizedCaseInsensitiveContains("no code signature found")
            || text.localizedCaseInsensitiveContains("0xe800801c")
            || text.localizedCaseInsensitiveContains("-402620388")
            // Deliberately *not* plain "ApplicationVerificationFailed": that string also
            // arrives for expired certificates and UDID mismatches, which the older
            // `install.signatureRejected` rule explains better.

        if noSignature {
            return DiagnosisResolution(ruleID: "install.coretrustFakesignNotTrusted", rootCause: cause(
                id: "install.coretrustFakesignNotTrusted",
                title: "installd found no signature it trusts (0xe800801c) — the app was only fake-signed with ldid",
                explanation: "installd verifies every bundle with libmis/CoreTrust before copying it. An ldid ad-hoc signature is structurally valid but has no certificate chain, so verification reports \"No code signature found\" (MIInstallerErrorDomain 13, LegacyErrorString ApplicationVerificationFailed, LibMISErrorNumber -402620388). This is exactly the step TrollStore adds on top of ldid: after signing the bundle it applies the CoreTrust bypass, inserting a fake root certificate as an extra signer (multiple signers are what the AMFI/CoreTrust bug mis-verifies). This report now means the install ladder reached its *last* strategy: the .ipa carried no embedded.mobileprovision (so installd had no profile to verify) and TrollStore.app/trollstorehelper was not found. install.plan in the evidence lists what was tried, in order.",
                remediation: [
                    "Check install.plan in the evidence: if \"apple-signed\" is missing, the .ipa has no embedded profile — re-import/refresh it so it is re-signed with your certificate (that step writes embedded.mobileprovision).",
                    "If \"apple-signed\" is in the plan, the profile-only path was refused earlier and its error is the one to fix; this 0xe800801c line is then just the end of the ladder.",
                    "Install TrollStore.app and keep its bundled ldid installed (TrollStore → Settings → Install ldid) only if you want to install unsigned builds: its helper applies ldid + CoreTrust bypass + System registration."
                ],
                severity: .error,
                stage: .installation
            ))
        }

        // LaunchServices' legacy installer returns unimpErr (-4) on iOS 26; the
        // embedded server must fall back to InstallCoordination.
        if input.domain == osStatusErrorDomain && input.code == -4 {
            return DiagnosisResolution(ruleID: "install.launchServices.unimplemented", rootCause: cause(
                id: "install.launchServices.unimplemented",
                title: "LaunchServices installation API is unavailable on this iOS version (unimpErr -4)",
                explanation: "On iOS 26 -[LSApplicationWorkspace installApplication:withOptions:error:] returns unimpErr. The embedded server must use the InstallCoordination path (IXAppInstallCoordinator + MIInstallOptions) instead.",
                remediation: [
                    "This build falls back automatically; seeing this as the root cause means the fallback was also refused.",
                    "Check that com.apple.private.InstallCoordination.allowed is present in Server Status."
                ],
                severity: .error,
                stage: .installation
            ))
        }

        if input.domain == miInstallerErrorDomain {
            if text.localizedCaseInsensitiveContains("ApplicationVerificationFailed")
                || text.localizedCaseInsensitiveContains("not signed with a valid certificate")
                || text.localizedCaseInsensitiveContains("code signature") {
                return DiagnosisResolution(ruleID: "install.signatureRejected", rootCause: cause(
                    id: "install.signatureRejected",
                    title: "installd rejected the code signature",
                    explanation: "The resigned app's signature or the embedded profile did not match what installd accepts. Typical causes: signature made with a different certificate than the installed profile, or the profile expired.",
                    remediation: [
                        "Refresh the app so a fresh profile is written, then retry.",
                        "Confirm the certificate used for signing is the one from your Apple ID team (Settings → Account)."
                    ],
                    severity: .error,
                    stage: .installation
                ), contributingCauses: [cause(
                    id: "install.signatureRejected.evidence",
                    title: "installd detail",
                    explanation: text,
                    remediation: [],
                    severity: .info,
                    stage: .installation
                )])
            }

            if text.localizedCaseInsensitiveContains("MismatchedApplicationIdentifierEntitlement") {
                return DiagnosisResolution(ruleID: "install.bundleIDMismatch", rootCause: cause(
                    id: "install.bundleIDMismatch",
                    title: "The app's application-identifier does not match its bundle ID",
                    explanation: "The resigned binary declares an application-identifier entitlement for a different bundle ID than the one being installed. This happens when a bundle ID was reused from another team's prefix.",
                    remediation: ["Refresh the app inside AltStore so it is re-signed with the current team prefix."],
                    severity: .error,
                    stage: .installation
                ))
            }

            if text.localizedCaseInsensitiveContains("ProfileNotFound")
                || text.localizedCaseInsensitiveContains("provisioning profile")
                || text.localizedCaseInsensitiveContains("no valid provisioning profile") {
                let resolution = DiagnosisResolution(ruleID: "install.profileMissing", rootCause: cause(
                    id: "install.profileMissing",
                    title: "installd could not find a provisioning profile it can use",
                    explanation: "installd looks for the profile in two places: inside the bundle (embedded.mobileprovision, which it installs itself during verification when the install carries AllowInstallLocalProvisioned) and in the system-wide store at /var/MobileDevice/ProvisioningProfiles. It found neither a bundle profile that covers this device nor a system copy. On a non-jailbroken device only the first can exist, because that directory belongs to root — so this error means the bundle AltSign produced has no usable profile: the resign step did not write it, or the profile is for another App ID/team.",
                    remediation: [
                        "Refresh the app inside AltStore so it is re-signed and a fresh profile is embedded (ResignApp → Sign → embedded.mobileprovision).",
                        "Check Server Status → Signing: the profile must name this app's bundle ID and list this device's UDID.",
                        "If the profile was revoked in the developer portal, sign out and back in so AltStore fetches a new one."
                    ],
                    severity: .error,
                    stage: .provisioningProfile
                ))
                return resolution
            }

            if text.localizedCaseInsensitiveContains("Insufficient space")
                || text.localizedCaseInsensitiveContains("ENOSPC")
                || text.localizedCaseInsensitiveContains("not enough disk") {
                return DiagnosisResolution(ruleID: "install.outOfSpace", rootCause: cause(
                    id: "install.outOfSpace",
                    title: "Not enough free storage to install",
                    explanation: "installd needs roughly the extracted size of the .ipa plus headroom.",
                    remediation: ["Free up storage and retry; Server Status reports free space."],
                    severity: .error,
                    stage: .installation
                ))
            }

            if text.localizedCaseInsensitiveContains("DeviceOSVersionTooLow") {
                return DiagnosisResolution(ruleID: "install.osTooLow", rootCause: cause(
                    id: "install.osTooLow",
                    title: "The app requires a newer iOS version",
                    explanation: "The app's MinimumOSVersion is higher than this device's iOS version.",
                    remediation: ["Install an older build of the app that supports this iOS version."],
                    severity: .error,
                    stage: .installation
                ))
            }

            // Unknown MIInstaller error: keep installd's own text as the cause body.
            return DiagnosisResolution(ruleID: "install.miInstaller.generic", rootCause: cause(
                id: "install.miInstaller.generic",
                title: "installd returned an unclassified installation error",
                explanation: text,
                remediation: ["Export the diagnosis report; the MIInstaller description above is installd's own reason."],
                severity: .error,
                stage: .installation
            ))
        }

        if input.domain == ixErrorDomain {
            return DiagnosisResolution(ruleID: "install.coordination", rootCause: cause(
                id: "install.coordination",
                title: "InstallCoordination refused the install",
                explanation: "The IX coordinator rejected the request (options object, persona, or coordinator type).",
                remediation: [
                    "Confirm the InstallCoordination entitlement is present.",
                    "Retry; if it repeats, export the report — the evidence records which coordinator entry point was used."
                ],
                severity: .error,
                stage: .installation
            ))
        }

        return nil
    }

    // MARK: Filesystem / permissions

    private static func resolveFileSystemAndPermissionError(_ input: FailureInput) -> DiagnosisResolution? {
        let text = input.searchableText
        let isPermission = (input.domain == posixErrorDomain && (input.code == 1 || input.code == 13))
            || (input.domain == cocoaErrorDomain && [513, 257, 642].contains(input.code))
            || text.localizedCaseInsensitiveContains("operation not permitted")
            || text.localizedCaseInsensitiveContains("permission denied")

        if isPermission {
            return DiagnosisResolution(ruleID: "fs.permissionDenied", rootCause: cause(
                id: "fs.permissionDenied",
                title: "The app is not allowed to touch the file it needs (sandbox / entitlement)",
                explanation: "The embedded server writes outside its container (provisioning profiles) and installs through private SPI. Without platform-application + no-sandbox + mobileinstall entitlements, the sandbox denies these operations with EPERM/EACCES.",
                remediation: [
                    "Reinstall AltStore with the TrollStore entitlements shipped in this fork.",
                    "Check Settings → Server Status: the Entitlements section lists every missing key."
                ],
                severity: .critical,
                stage: .environment
            ))
        }

        if input.domain == posixErrorDomain && input.code == 2 {
            return DiagnosisResolution(ruleID: "fs.notFound", rootCause: cause(
                id: "fs.notFound",
                title: "A required file or directory does not exist",
                explanation: "The path the server expected was removed or never created (staged .ipa, profiles directory, or app bundle).",
                remediation: ["Retry the operation; the evidence section records the exact path."],
                severity: .error,
                stage: .environment
            ))
        }

        if (input.domain == posixErrorDomain && input.code == 28)
            || (input.domain == cocoaErrorDomain && input.code == 640) {
            return DiagnosisResolution(ruleID: "fs.outOfSpace", rootCause: cause(
                id: "fs.outOfSpace",
                title: "The disk is full",
                explanation: "Writing the staged .ipa or the installed bundle ran out of space.",
                remediation: ["Free up storage and retry."],
                severity: .error,
                stage: .environment
            ))
        }

        return nil
    }

    // MARK: Apple ID (AltSign)

    /// AltSign reports Apple-ID problems with its own domain, so these must be
    /// matched by (domain, code) *before* the network rules: the handshake failure
    /// in particular looks like a generic "could not reach the server" message and
    /// was previously reported as a TLS problem, which sent users after the wrong
    /// cause. Codes follow the NS_ERROR_ENUM in
    /// AltSign/Categories/NSError+ALTErrors.h (0-based, declaration order).
    private static func resolveAppleIDError(_ input: FailureInput) -> DiagnosisResolution? {
        // AltSign's domain used to be listed as com.rileytestut.ALTAppleAPI here, which no
        // AltSign build has used for years: the guard never matched on device, so every
        // 3xxx failure fell through to the generic "Unclassified failure" rule.
        // Round 15, log 10: three `authenticate` failures were reported as
        // "Unclassified failure", domain `Apple.APIError`, code -20970, description
        // "Your account information was entered incorrectly. (-20970)".
        //
        // That domain is Apple's *raw* GSA answer, which AltSign forwards untouched
        // (`AltSignAppleAPIErrorCode.appleAPIErrorDomain` was declared for exactly this and
        // never used, so the rule never existed). -20970 is not a network problem and not an
        // is-it-signed-in problem: Apple's auth endpoint rejected the credential *pair* we sent.
        if input.domain == AltSignAppleAPIErrorCode.appleAPIErrorDomain
        {
            switch input.code
            {
            case -20970:
                return DiagnosisResolution(ruleID: "appleID.gsaRejectedCredentials", rootCause: cause(
                    id: "appleID.gsaRejectedCredentials",
                    title: "Apple rejected the Apple ID / password (-20970)",
                    explanation: "This is Apple's answer from the sign-in endpoint itself, forwarded unchanged by AltSign. It is returned when the password is not the account password (an app-specific password was pasted, or a typo), when the account is temporarily locked after several failed attempts, or when the anisette identity does not belong to the same pseudo-device as the session being resumed. The device log from 2026-11-28 13:52/14:03 shows three attempts in eleven minutes with anisette-v3 through mac-ani.jkcoxson.com — i.e. a *different* anisette identity than the AuthKit one the earlier successful sign-in used.",
                    remediation: [
                        "Sign in again and type the account password (not an app-specific one) — AltStore asks for the password, not an App-Specific Password, unless 2FA forces it.",
                        "If you just failed a few times, wait about 15 minutes: Apple rate-limits this endpoint and the same password then works.",
                        "Keep one anisette provider: after this error the fork keeps using anisette-v3, so do not reset anisette between attempts.",
                        "Confirm the password on appleid.apple.com; if 2FA is on, approve the prompt on a trusted device when it appears."
                    ],
                    severity: .error,
                    stage: .authentication
                ))

            case -22421:
                return DiagnosisResolution(ruleID: "appleID.gsaRefusedAnisette", rootCause: cause(
                    id: "appleID.gsaRefusedAnisette",
                    title: "Apple refused the anisette headers (-22421)",
                    explanation: "Apple answered -22421 to the sign-in request, which always means the X-Apple-I-MD* headers were not acceptable: the identity was produced for another platform/client or has expired.",
                    remediation: [
                        "Server Status → Reset anisette, then sign in again.",
                        "Keep the anisette-v3 provider enabled if AuthKit keeps being refused."
                    ],
                    severity: .error,
                    stage: .anisette
                ))

            default:
                break
            }
        }

        guard AltSignAppleAPIErrorCode.isAltSignDomain(input.domain) else { return nil }

        let codes = AltSignAppleAPIErrorCode.self

        switch input.code {
        case codes.authenticationHandshakeFailed:
            return DiagnosisResolution(ruleID: "appleID.anisetteHandshake", rootCause: cause(
                id: "appleID.anisetteHandshake",
                title: "Apple rejected the sign-in handshake (anisette identity not accepted)",
                explanation: "AltSign reports 3020 for every failing branch of the GSA SRP exchange and also when its own SRP code is compiled out, so it alone does not say which. It is not a network or TLS problem: the request reached Apple (or never left the app at all) and the identity was refused. Two causes cover this fork's history — Apple refusing the anisette headers, and AltSign built with MARKETPLACE defined, where GSAContext.start() returns nil before any request.",
                remediation: [
                    "Retry sign-in: the fork switches to the anisette-v3 provider automatically after this error and tries once more.",
                    "Keep an internet connection available — anisette-v3 provisions with the provider the first time.",
                    "If it still fails, open Server Status → Reset anisette, then retry.",
                    "Export the Diagnosis Log: it records which provider produced the refused headers."
                ],
                severity: .error,
                stage: .authentication
            ))

        case codes.invalidAnisetteData:
            return DiagnosisResolution(ruleID: "appleID.invalidAnisetteData", rootCause: cause(
                id: "appleID.invalidAnisetteData",
                title: "Apple refused the anisette headers (-22421)",
                explanation: "GSA accepted the request but rejected the X-Apple-I-MD* header set, which means the identity was produced for a different platform/client than the one AltSign presents.",
                remediation: [
                    "Reset anisette from Server Status so the identity is re-provisioned, then retry.",
                    "If AuthKit keeps producing refused headers, keep the anisette-v3 provider enabled (the fork does this automatically)."
                ],
                severity: .error,
                stage: .anisette
            ))

        case codes.bundleIdentifierUnavailable:
            // Log 9 (2026-11-28): refreshing AltStore itself failed with
            //   AltStore.AppleDeveloperError 3011 "The bundle identifier for this app has
            //   already been registered."
            // Apple still holds the App ID, but its App ID listing for the team did not return
            // it, so `FetchProvisioningProfilesOperation.registerAppID` tried to create it again.
            // The operation now re-fetches once before failing; this rule explains what to do
            // when even that misses.
            return DiagnosisResolution(ruleID: "appleID.bundleIdentifierUnavailable", rootCause: cause(
                id: "appleID.bundleIdentifierUnavailable",
                title: "Apple still has this App ID but does not list it for your team (3011)",
                explanation: "Apple refuses to create the App ID because one with this bundle identifier already exists, yet the App ID listing that AltStore fetched did not contain it. Two situations produce that: the identifier belongs to a *different* team (for example SideStore/AltStore was set up once with another Apple ID), or Apple keeps an expired App ID of your team out of the listing until it is deleted. Either way the App ID cannot be created again and cannot be fetched either, so refresh of that app fails at signing.",
                remediation: [
                    "Sign out and sign back in with the same Apple ID, then retry: the App ID list is re-fetched with a fresh session and a vanished App ID often reappears.",
                    "If it still fails for AltStore itself (com.rileytestut.AltStore), reinstall AltStore once through AltServer on a computer: the fresh install registers a new App ID and self-refresh works again.",
                    "On a paid team, delete the stale identifier at developer.apple.com → Identifiers, then retry; free teams cannot manage identifiers, so reinstalling is the only fix there.",
                    "Export the Diagnosis Log: install.attempts / the operations list show which bundle identifier was being registered."
                ],
                severity: .error,
                stage: .provisioningProfile
            ))

        case codes.incorrectCredentials:
            return DiagnosisResolution(ruleID: "appleID.incorrectCredentials", rootCause: cause(
                id: "appleID.incorrectCredentials",
                title: "Wrong Apple ID or password",
                explanation: "Apple refused the credentials themselves, so anisette is not involved.",
                remediation: [
                    "Sign in on appleid.apple.com to confirm the password.",
                    "If two-factor authentication is on, use an app-specific password.",
                    "Free accounts require a password change/verification after too many attempts."
                ],
                severity: .error,
                stage: .authentication
            ))

        case codes.appSpecificPasswordRequired:
            return DiagnosisResolution(ruleID: "appleID.appSpecificPassword", rootCause: cause(
                id: "appleID.appSpecificPassword",
                title: "An app-specific password is required",
                explanation: "This Apple ID has two-factor authentication enabled, so the account password cannot be used for the developer portal.",
                remediation: [
                    "Create an app-specific password at appleid.apple.com → Sign-In and Security.",
                    "Sign in again with that password instead of the account password."
                ],
                severity: .error,
                stage: .authentication
            ))

        case codes.requiresTwoFactorAuthentication:
            return DiagnosisResolution(ruleID: "appleID.twoFactorRequired", rootCause: cause(
                id: "appleID.twoFactorRequired",
                title: "Two-factor verification code required",
                explanation: "Apple asked for the 6-digit code sent to your trusted devices.",
                remediation: ["Enter the code in the prompt AltStore shows, or retry sign-in."],
                severity: .warning,
                stage: .authentication
            ))

        case codes.incorrectVerificationCode:
            return DiagnosisResolution(ruleID: "appleID.incorrectVerificationCode", rootCause: cause(
                id: "appleID.incorrectVerificationCode",
                title: "The verification code was rejected",
                explanation: "The 6-digit code expired or was entered for the wrong request.",
                remediation: ["Retry sign-in so Apple sends a fresh code."],
                severity: .warning,
                stage: .authentication
            ))

        case codes.invalidDeviceID:
            return DiagnosisResolution(ruleID: "appleID.invalidDeviceID", rootCause: cause(
                id: "appleID.invalidDeviceID",
                title: "Apple rejected the device identifier (3005)",
                explanation: "AltStore registers this iPhone's UDID with the team before signing. Apple refused the identifier, which happens when the value is not a hardware UDID of this device — for example upstream's Info.plist placeholder.",
                remediation: [
                    "Server Status must show a UDID whose source is 'mobilegestalt'.",
                    "Reinstall the build so the MobileGestalt entitlement applies, then sign out and in again."
                ],
                severity: .error,
                stage: .authentication
            ))

        case codes.deviceAlreadyRegistered:
            return DiagnosisResolution(ruleID: "appleID.deviceAlreadyRegistered", rootCause: cause(
                id: "appleID.deviceAlreadyRegistered",
                title: "This device is already registered with the team (3006)",
                explanation: "Apple reports the UDID as registered for the team. That is the expected state on repeat sign-ins and safe to ignore.",
                remediation: [],
                severity: .info,
                stage: .authentication
            ))

        case codes.noTeams:
            return DiagnosisResolution(ruleID: "appleID.noTeams", rootCause: cause(
                id: "appleID.noTeams",
                title: "The Apple ID has no developer team",
                explanation: "AltStore signs apps with a free personal team; Apple returned an empty team list, which happens for accounts that never opened the developer portal or are region-restricted.",
                remediation: [
                    "Sign in once on developer.apple.com with this Apple ID.",
                    "Then retry sign-in in AltStore."
                ],
                severity: .error,
                stage: .authentication
            ))

        case codes.maximumAppIDLimitReached:
            return DiagnosisResolution(ruleID: "appleID.appIDLimit", rootCause: cause(
                id: "appleID.appIDLimit",
                title: "Free-account App ID limit reached",
                explanation: "A free Apple ID can register a limited number of App IDs per week/day, and Apple refused another one.",
                remediation: [
                    "Delete unused apps from AltStore and retry.",
                    "Wait for Apple's limit window to reset (up to 7 days for the weekly cap)."
                ],
                severity: .error,
                stage: .provisioningProfile
            ))

        default:
            return DiagnosisResolution(ruleID: "appleID.other", rootCause: cause(
                id: "appleID.other",
                title: "Apple ID request failed (code \(input.code))",
                explanation: "AltSign reported an Apple ID/developer-portal error without a dedicated rule. The evidence section holds the exact message Apple returned.",
                remediation: [
                    "Retry once; if it repeats, export the Diagnosis Log.",
                    "Check the Apple developer system status if several operations fail at once."
                ],
                severity: .error,
                stage: .authentication
            ))
        }
    }

    // MARK: Network

    private static func resolveNetworkError(_ input: FailureInput) -> DiagnosisResolution? {
        guard input.domain == urlErrorDomain else { return nil }

        switch input.code {
        case -1009:
            return DiagnosisResolution(ruleID: "network.offline", rootCause: cause(
                id: "network.offline",
                title: "The device is offline",
                explanation: "AltStore needs Apple's servers to authenticate, sign, and fetch profiles.",
                remediation: ["Connect to Wi-Fi or cellular and retry."],
                severity: .warning,
                stage: .authentication,
                isTransient: true
            ))
        case -1001:
            return DiagnosisResolution(ruleID: "network.timeout", rootCause: cause(
                id: "network.timeout",
                title: "Request to Apple timed out",
                explanation: "The connection was established but no response arrived in time.",
                remediation: ["Retry; on slow networks the resign + profile fetch can exceed the timeout."],
                severity: .warning,
                stage: .authentication,
                isTransient: true
            ))
        case -1200, -1202, -9802:
            return DiagnosisResolution(ruleID: "network.tls", rootCause: cause(
                id: "network.tls",
                title: "TLS handshake with Apple failed",
                explanation: "Certificate validation failed — either a broken system clock, a proxy intercepting traffic, or a tampered trust store.",
                remediation: [
                    "Set the date/time automatically and retry.",
                    "Disable any MITM proxy or VPN that terminates TLS."
                ],
                severity: .error,
                stage: .authentication
            ))
        case -1004:
            return DiagnosisResolution(ruleID: "network.connectFailed", rootCause: cause(
                id: "network.connectFailed",
                title: "Could not connect to Apple's servers",
                explanation: "DNS resolved but the TCP connection was refused or reset.",
                remediation: ["Retry, or switch networks."],
                severity: .warning,
                stage: .authentication,
                isTransient: true
            ))
        default:
            return nil
        }
    }

    // MARK: Transport (XPC / loopback)

    private static func resolveTransportError(_ input: FailureInput) -> DiagnosisResolution? {
        if input.domain == cocoaErrorDomain && input.code == 4097 {
            return DiagnosisResolution(ruleID: "transport.xpcInterrupted", rootCause: cause(
                id: "transport.xpcInterrupted",
                title: "Connection interrupted",
                explanation: "The loopback server endpoint was torn down while the client waited.",
                remediation: ["Retry with AltStore in the foreground."],
                severity: .error,
                stage: .transport,
                isTransient: true
            ))
        }

        if input.domain == cocoaErrorDomain && input.code == 4099 {
            return DiagnosisResolution(ruleID: "transport.xpcInvalid", rootCause: cause(
                id: "transport.xpcInvalid",
                title: "Connection invalidated",
                explanation: "The endpoint no longer exists (server stopped, app suspended, or handler crashed).",
                remediation: ["Open Server Status and start the embedded server again, then retry."],
                severity: .error,
                stage: .transport
            ))
        }

        return nil
    }

    // MARK: Fallback

    private static func fallback(_ input: FailureInput) -> DiagnosisResolution {
        DiagnosisResolution(ruleID: "unknown.fallback", rootCause: cause(
            id: "unknown.fallback",
            title: "Unclassified failure",
            explanation: "No rule matched this error. The original description, failure reason and the full underlying chain are preserved below so the failure can still be located.",
            remediation: ["Export the diagnosis report and attach it to a bug report."],
            severity: .error,
            stage: input.stage
        ))
    }

    // MARK: Helpers

    private static func cause(id: String,
                              title: String,
                              explanation: String,
                              remediation: [String],
                              severity: DiagnosisSeverity,
                              stage: DiagnosisStage,
                              isTransient: Bool = false) -> DiagnosisCause {
        DiagnosisCause(id: id,
                       title: title,
                       explanation: explanation,
                       remediation: remediation,
                       severity: severity,
                       stage: stage,
                       isTransient: isTransient)
    }
}
