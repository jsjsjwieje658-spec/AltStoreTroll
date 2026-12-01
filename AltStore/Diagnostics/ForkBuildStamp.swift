//
//  ForkBuildStamp.swift
//  AltStore (fork: embedded AltServer)
//
//  A visible, versioned marker for "which fork build produced this report".
//
//  Why: diagnosing the Apple ID sign-in failure took a round trip because nothing in
//  an exported Diagnosis Log said which build was running — two builds that behave
//  completely differently (SRP compiled out vs. real SRP) both reported
//  `altstore.version = 2.3.3`. Every report now carries `fork.build`, so a log
//  identifies itself. Bump `identifier` whenever on-device behaviour changes.
//

import Foundation

enum ForkBuildStamp {

    /// Bump on every behavioural change. Format: date + short description.
    ///
    /// `crash-journal`: every pipeline step is journaled with fsync, stderr is captured,
    /// fatal signals are recorded and re-raised, and the Objective-C exception guard is in
    /// place. If the app still dies, the export names the step it died in.
    ///
    /// `mainthread-fakesign`: the off-main UIKit crash is fixed (the actual reason the app
    /// vanished — evidence in docs/CRASH_TRIAGE.md), and installs use the TrollStore
    /// fake-sign path so /var/MobileDevice/ProvisioningProfiles is no longer required.
    ///
    /// `appgroup-fallback`: the app no longer traps on install. `HTTPCookieStorage.altstore`
    /// force-unwrapped `Bundle.main.altstoreAppGroup`, which is nil on a TrollStore install
    /// (no app-group container), so `DownloadAppOperation.init` → `.sharedCookies` died with
    /// SIGTRAP inside `dispatch_once` (AltStore-2026-11-28-095910.ips). It now falls back to
    /// the process-wide cookie storage, and the journal captures stacks with
    /// `_Unwind_Backtrace` because `backtrace()` returned only the handler's own two frames.
    ///
    /// `ldid-guard`: installs no longer die inside ldid. Reading entitlements with
    /// `ldid -e <bundle>` hit `_assert(flag_S)` (ldid.cpp:3464) because ldid's directory
    /// branch requires `-S`; a C++ exception cannot be caught from Swift, so the app
    /// aborted (AltStore-2026-11-28-101915.ips, queue `io.altstore.embedded.installer`).
    /// Entitlements are parsed in Swift now (MachOEntitlements), and every remaining ldid
    /// call goes through LdidCallGuard, which turns any assert into a failed install.
    ///
    /// `fakesign-plan`: every install failed with `ldid.cpp(1306): _assert(): errno=2` because the
    /// `-S<file>` entitlements file was deleted by a `defer` scoped to the `if` that wrote it —
    /// ldid then could not open it (ENOENT) and, characteristically, did not say which path.
    /// `FakesignPlan` now owns that file until ldid has run, checks every path exists first, and
    /// journals the argv. Resign-context failures also name what is missing instead of
    /// "Invalid parameters.".
    ///
    /// `coretrust-helper`: the fakesign plan worked — ldid ran with exit 0 and nothing on
    /// stderr — and installd still refused every bundle with `0xe800801c (No code signature
    /// found.)`. That is not an AltStore bug: an ldid **ad-hoc** signature has no certificate
    /// chain, so libmis/CoreTrust cannot evaluate it. TrollStore signs a second time with a
    /// fake root certificate (the multi-signer AMFI/CoreTrust bug) and registers the app as
    /// System; both need root and TrollStore's CA material. Installs are therefore delegated to
    /// `TrollStore.app/trollstorehelper`, and the in-process ldid path is only a fallback that
    /// now reports `install.coretrustFakesignNotTrusted` instead of a bare 0xe800801c.
    /// `trollstore-root-helper-jit`: build 94's self-test proved the syscalls and the target's
    /// signature were never the problem — `attach=0` and still no CS_DEBUGGED, on a copy of AltStore
    /// (0x26003005 versus the app's own 0x36003005). What was missing is **privilege**: TrollStore
    /// does not enable JIT from its app either, it runs `spawnRoot(rootHelperPath(),
    /// @["enable-jit", appId])` — a `posix_spawn` with `posix_spawnattr_set_persona_uid_np(0)` — and
    /// the helper's ptrace runs as root. `TrollStoreJIT` now does exactly that (persona SPI + the
    /// helper's own `enable-jit` command, the same binary, no URL scheme, no jailbreak), and it is
    /// the first rung of the ladder for both other apps and AltStore itself; the in-process attach
    /// stays as the fallback and the report now carries `jit.helper.*` and
    /// `jit.selftest.helperDebugged`. The new entitlement is `com.apple.private.persona-mgmt`, which
    /// TrollStore.app itself carries. Settings got its visual pass in code (SF Symbol + coloured
    /// state word + tinted chevron) because round 21 proved that touching those cells in the
    /// storyboard kills the tab.
    ///
    /// `settings-crash-revert-and-documents-journal`: build 93 killed the Settings tab on launch of
    /// the screen, and left no .ips — the crash journal could only be read from Settings, i.e. from
    /// the screen that was dying. Two changes: (1) the fork cells' storyboard is back to the
    /// build-92 shape (removing `IBUITableViewCellStyleDefault` from a *static* cell stopped it
    /// matching the layout IB compiled), and the chevron is now `.disclosureIndicator`, drawn by
    /// UIKit in the accessory area, with the storyboard's `Next` image view hidden — so exactly one
    /// `>` can appear, and no storyboard edit is involved; (2) `Library/Diagnosis` is mirrored into
    /// Documents at every launch (`ForkDiagnosticsExport`) and file sharing is on, so
    /// `operation-journal.jsonl` is readable from Files/Filza even when the UI cannot start.
    ///
    /// `target-signature-audit-and-selftest`: build 92 answered the next question itself. AMFI's
    /// `proc_check_run_cs_invalid` consults the **target's** entitlements — `get-task-allow`, else
    /// `run-invalid-allow`, else `run-unsigned-code`, else `_permitUnrestrictedDebugging()` — so the
    /// report now carries them: `JITTargetAudit` reads the target's executable with
    /// `proc_pidpath` + `MachOEntitlements` and records `jit.target.amfi` (allows/refuses) and the
    /// three keys. Settings → Enable JIT gained **Test JIT mechanism**, which spawns a throwaway
    /// copy of this app (known-good signature), attaches to it exactly like the real path and
    /// records `jit.selftest.*`: that separates "this app can never be marked debugged" from "this
    /// firmware refuses every attach", instead of leaving both as "JIT doesn't work".
    /// `JailbreakBridge` also stopped lying: it reported `available` because `dlsym` found the
    /// symbol in the copy of libjailbreak that sits on disk without a jailbreak, while the same
    /// report said `no jailbreak` — it now checks for a jailbreak *root* and reports
    /// available/inactive/missing, and it is not on the JIT path at all.
    /// Settings → Server Alt is a terminal: black, green monospaced, prompt and cursor, toolbar
    /// (Clear · Pause · Back) and an explicit ‹ Settings button. The five fork rows are plain cells
    /// now — the storyboard's `IBUITableViewCellStyleDefault` gave each of them a UIKit-made
    /// `textLabel`, so the storyboard's own chevron image view was never laid out and no runtime
    /// accessory could appear next to the text; the chevron is verified in `willDisplay`.
    ///
    /// `amfi-jailbreak-rung-and-server-console`: build 91's log answered *why* JIT still failed and
    /// the answer is in XNU, not in our code: after a successful attach the kernel calls
    /// `cs_allow_invalid(t)` (bsd/kern/mach_process.c), which returns early — silently, with ptrace
    /// already having returned 0 — when AMFI's `mac_proc_check_run_cs_invalid()` says no
    /// (bsd/kern/kern_cs.c). The log shows exactly that: `attachexc=0`, target `0x22003005` with no
    /// `CS_DEBUGGED`. `com.apple.private.cs.debugger` would change AMFI's answer and is exactly what
    /// this fork may not use, so the ladder gained two entitlement-free rungs: `PT_TRACE_ME` for
    /// "Enable JIT" on AltStore itself (`targetIsSelf` used to be a dead end — two of them in the
    /// log) and `jbclient_platform_set_process_debugged` from libjailbreak for everything else on a
    /// jailbroken device. The launch path also stopped trusting LaunchServices (`1011` twice):
    /// it reads the target's own `CFBundleURLSchemes` from its Info.plist and, if that is refused
    /// too, says "open the app and tap again" instead of "denied permission".
    /// Settings: the fork rows now set their own chevron at runtime (`Next` by name, system
    /// accessory only when there is no image view, never both), `Status` is called **Alt Status**,
    /// `View Error Log` is **View Diagnosis Log**, and the new **Server Alt** row opens a console
    /// fed only by the embedded server (`ServerActivityLog`).
    ///
    /// `jit-launch-and-honest-verdict`: build 90's log showed the attach *was* attempted
    /// (`task_for_pid` ok, `ptrace` returned 0) but two earlier attempts died with
    /// `OperationError 1011 (openAppFailed)` and two with `connectionFailed`, and the verifier
    /// reported `notDebugged` from a cross-process `csops` read. Round 19: the target is started
    /// through `LSApplicationWorkspace -openApplicationWithBundleID:` (apps TrollStore installed
    /// have no AltStore URL scheme), the embedded server is kept alive with a coordinator session,
    /// and the verdict no longer calls a successful attach a failure when csops cannot answer for
    /// the target. Status no longer shows the authentication-session numbers, and the Certificates
    /// / More detail screens render symbols, capacity bars and colour-coded expiry.
    ///
    /// `server-jit-attach`: the TrollStore URL hand-off is gone (it never ran: build 89's report
    /// still showed `AltServer.ServerError 11`, so `JITCapability.isJITAvailable` was false on the
    /// device). The embedded server now grants JIT itself — `OnDeviceJITAttacher` does
    /// `task_for_pid` + `ptrace(PT_ATTACHEXC)` + `PT_DETACH`, the same three calls TrollStore's
    /// `RootHelper/jit.m` makes — and `AltStore-TrollStore.entitlements` carries
    /// `task_for_pid-allow` for it. `com.apple.private.cs.debugger` is deliberately not used: the
    /// TrollStore README lists it as banned on iOS 15+ A12+, where it crashes the app at launch.
    /// Settings lost two rows (Background Refresh, Add to Siri…) and the fork rows are one line
    /// each again (no sub-label, one chevron).
    ///
    /// `jit-trollstore-path`: log zip of round 16 (build 2.3.12.87) explained the JIT failure and
    /// the font bug. Every `enableJIT` report said
    /// `AltServer.ServerError code 11 — "AltServer does not support this request."`, because
    /// My Apps → Enable JIT still went through `EnableUnsignedCodeExecutionRequest`, which needs a
    /// debugserver the embedded server does not have. That operation now takes the TrollStore path
    /// (`apple-magnifier://enable-jit`, with a pre-flight `canOpenURL` check so "URL Scheme is off"
    /// is reported instead of silence), and the server is only used when the device has no
    /// TrollStore. Shortcuts refreshes keep an `EmbeddedServerCoordinator` session alive so the
    /// server outlives `applicationDidEnterBackground` and stops when the last refresh ends. The
    /// five Settings cells added in round 15 were rebuilt: their `textLabel`/`detailTextLabel`
    /// outlets pointed at ids that did not exist, so UIKit drew its own labels over the storyboard
    /// ones — the "lồng font" the user saw.
    ///
    /// `apple-signed-first`: log.zip-8 proved the previous ordering wrong. Every install ran
    /// `mode=trollstore-fakesign (TrollStore helper missing)` — decided from the *device* — and
    /// installd answered 0xe800801c, while the Apple-signed bundle AltSign had just produced sat
    /// inside the same .ipa, never offered to installd. `InstallStrategyPlan` now decides
    /// per-artefact (helper → Apple-signed → fakesign), reads the .ipa's ZIP index
    /// (`IPAZipIndex`) for embedded.mobileprovision, installs the Apple-signed bundle with
    /// AllowInstallLocalProvisioned (AltDaemon/SideStore do exactly this) and only fake-signs as
    /// a last resort. `/var/MobileDevice/ProvisioningProfiles` is no longer treated as a
    /// precondition: installd installs the profile from the bundle
    /// (`-[MIInstallableBundle _installEmbeddedProfileInBundle:]`).
    /// `embedded-debugserver-jit`: replaces the old ptrace / TrollStore helper / jailbreak JIT
    /// patchwork with the real Apple `debugserver` / `DebugProxy` engine inside the embedded
    /// AltServer (powered by `IDevice.xcframework`):
    ///   * iOS 14–16.x    : Lockdown TCP -> Legacy DDI -> `com.apple.debugserver(.DVTSecureSocketProxy)`
    ///   * iOS 17.0–17.3.x: `CoreDeviceProxy` -> TCP Adapter -> RSD -> Personalized DDI -> `DebugProxy`
    ///   * iOS 17.4–26.3  : `RPPairing` tunnel -> RSD -> Personalized DDI -> `DebugProxy` (+ TXM loop)
    ///   * iOS >= 26.4    : `RPPairing` tunnel -> RSD -> Cryptex1 DDI -> `DebugProxy` (+ TXM loop)
    /// Self-JIT spawns a short-lived detached child copy of AltStore so the child talks to
    /// `debugserver` while AltStore pauses momentarily and resumes with `CS_DEBUGGED`.
    /// `jit-ladder-lockdown-fix`: repairs iOS 14–16 Lockdown/DDI/debugserver JIT and restores
    /// pairing-free fast paths ahead of embedded debugserver:
    ///   1. `TrollStoreJIT`: discovers TrollStore & TrollStoreLite root helpers across `/var/jb`,
    ///      `.jbroot-<16hex>`, and env paths, using root persona `posix_spawn` with automatic
    ///      plain-spawn fallback when Dopamine 16.7.x/17.5.x returns `EPERM` on `persona_np`.
    ///   2. `JailbreakBridge`: activates `libjailbreak.dylib` (`jbclient_platform_set_process_debugged`)
    ///      only when `jbclient_get_jbroot() != NULL`, verified via `csops(CS_DEBUGGED)`.
    ///   3. `JITEndpointDiscovery` & `JITPairingStore`: orders Lockdown probing `manual -> vpnUtun -> wifi -> loopback`,
    ///      probes port 62078 with a real `LockdownProbeCodec` `QueryType` plist frame instead of SYN-only
    ///      connect (preventing `127.0.0.1` accept+reset from shadowing `10.7.0.1` / `en0`), strips `/32` CIDR
    ///      suffixes, checks `IFF_UP | IFF_RUNNING`, and moves probing off the Settings main thread.
    ///   4. `DeveloperDiskImageService` & `OnDeviceJITAttacher`: opens a shared `LockdownHeartbeatSession`
    ///      (`Marco`/`Polo` with `max(next + 5, 15)` timeout), retains a live `LockdownClient` queried with
    ///      `GetValue(ProductVersion)` right after opening `ImageMounter` (`ensureLegacyMountedOverHost`) and
    ///      for `debugserver`, and stops treating DDI socket errors as "not mounted".
    /// `jit-selftest-tls-csops-fix`: fixes all four JIT failure clusters observed on iOS 16.7.16
    /// (`Dopamine-roothide` / `Palera1n-roothide`) in `AltStore-Diagnosis-1796013377.txt`:
    ///   1. `ALTCSOpsRaw` (`syscall(SYS_csops, ...)`): bypasses `Dopamine-roothide`'s arm64 `systemhook`
    ///      `csops` hook that stripped `CS_DEBUGGED` for `pid != getpid()`, so `JailbreakBridge`
    ///      verification and `jit-selftest` probe checks see real kernel `cs_flags` (with libc fallback).
    ///   2. Bundle ID & LaunchServices alignment: passes `bundle.bundleIdentifier ?? resignedBundleIdentifier`
    ///      in `EnableJITOperation` -> `EnableUnsignedCodeExecutionRequest`, fixes `JITTargetAudit`'s
    ///      double-parent `Info.plist` lookup (`JITSupport.bundleIdentifier(forExecutableURL:)`), adds
    ///      `springboard.launchapplications` / `frontboard.launchapplications` / `opensensitiveurl`
    ///      entitlements, scans `/var/jb/Applications` + `.jbroot-*/Applications` in `JITAppLauncher`,
    ///      and fixes `OperationError.openAppFailed` / `attachError` error reporting.
    ///   3. Lockdown/TLS `debugserver` parity: retains `LockdownHeartbeatSession`'s originating
    ///      `lockdown` client across the session, shares one control `LockdownClient` across AMFI /
    ///      DDI / `debugserver`, configures OpenSSL 1.1.1l (`@SECLEVEL=0`, `TLS1_VERSION`,
    ///      `SSL_OP_LEGACY_SERVER_CONNECT`, SNI `"Device"`, `RootCertificate` trust/chain + `RootCertificate`
    ///      /TLS 1.2 fallback), removes `"++"` / `QStartNoAckMode`, raises socket timeouts to 30 s, and
    ///      records `SSL_get_error` / `errno` / TLS cipher diagnostics.
    ///   4. Child probe isolation & truthful selftest reporting: runs child entrypoints in `AppDelegate`
    ///      before `OperationJournalRecorder.start()`, checks `waitpid(..., WNOHANG)` on probe spawn,
    ///      and stops setting `ddiMounted = true` on pre-DDI failures.
    /// `jit-two-mechanism-fix`: fixes the build-96 `alreadyDebugged` false positive on Dopamine-roothide
    /// arm64 and simplifies JIT strictly to 2 real mechanisms (`TrollStoreJIT` + `debugserver`):
    ///   1. Removes `alreadyDebugged` short-circuits in `OnDeviceJITAttacher` (`enableJIT`,
    ///      `enableJITForSelf`, `runSelfTest`): Dopamine-roothide sets kernel `CS_DEBUGGED` via
    ///      `cs_allow_invalid` at process spawn even when `systemhook` masks userland `csops` inside
    ///      target apps (`Apps JIT` off), which caused build 96 to skip both JIT mechanisms.
    ///   2. Removes `JailbreakBridge` (`AltStore/JIT/JailbreakBridge.swift`, `JITBackend.jailbreakBridge`,
    ///      `hasJailbreakBridge`) across app, ForkKit, UI, diagnostics, and tests, keeping strictly:
    ///      (1) TrollStore / TrollStoreLite helper (`trollstorehelper` / `trollstorehelper_lite`) and
    ///      (2) embedded AltServer `debugserver` / `DebugProxy`.
    ///   3. Distinguishes self vs cross-process `csops` in `JITController` (userland `libc` for `self`
    ///      plus `isSelfHookMasked` detection for Dopamine `systemhook`, raw `ALTCSOpsRaw` for targets),
    ///      captures detached self-JIT helper `stderr`, actually executes Mechanism 1 during
    ///      `runSelfTest()`, and removes the stale `afterFlags != tracerFlags` guard.
    /// `inapp-root-jit-and-action-log`: adds pairing-free in-app root JIT (`--altstore-jit-helper`
    ///   with pre-UIKit `AltStore/main.swift` dispatcher, 3-arg `posix_spawnattr_set_persona_np(&attr, 99, 1)`,
    ///   `sysctl(KERN_PROC_ALL)`/`proc_pidpath` + `ALTPtrace(PT_ATTACHEXC)`/`PT_DETACH`), fixes the 6-arg
    ///   persona ABI bug in `TrollStoreJIT`, tests Mechanism 1 and Mechanism 2 on isolated cold probe
    ///   children in `runSelfTest()`, updates Dopamine wording to `Allow JIT in Apps` + surfaces
    ///   `selfHookMasked` warnings when Dopamine masks userland `csops(getpid())`, and logs unified
    ///   user-action successes and failures to `DiagnosisRecorder` while keeping `ServerActivityLog`
    ///   embedded-server-only.
    /// `self-contained-verified-jit`: Build 99:
    ///   1. 100% self-contained, pairing-free JIT engine (`TrollStoreJIT` + `AltStore/main.swift`):
    ///      removes external `trollstorehelper` / `TrollStore.app` from JIT paths and hides pairing
    ///      clutter when self-contained JIT is active; adds `waitpid(WUNTRACED|WNOHANG)` + `PT_DETACH`
    ///      `EBUSY` retry loop, `SYS_ptrace` syscall fallback, team-suffixed bundle ID matching, and
    ///      `--altstore-self-traceme` (`PT_TRACE_ME`) fallback.
    ///   2. 6-layer runtime JIT verification (`JITRuntimeProbe.{h,c}` + `JITVerification.swift`):
    ///      verifies entitlements, root attach/detach, kernel `SYS_csops` (`CS_DEBUGGED=1`,
    ///      `CS_KILL=0`, `CS_HARD=0`, `P_TRACED=0`), Mach `vm_region_64` W^X (`cur_prot == R|X`),
    ///      real ARM64 `MOVZ W0; RET` execution with randomized nonces, and live `RX->RW->patch->RX`
    ///      repatching inside an isolated two-pipe probe child (`ALTSTORE_JIT_PROBE_CHILD=1`).
    ///   3. Removes all Dopamine `"Allow JIT in Apps"` / `systemhook` user warnings, toasts, and
    ///      `.warning` severity downgrades across JIT UI, embedded server, and diagnostics.
    /// `deep-target-jit-verify`: Build 100:
    ///   1. Cross-process 7-layer target JIT verification (`ALTJITProbeInspectTargetPID` + `JITTargetVerifier`):
    ///      - Install-origin classification (`TrollStore` `_TrollStore` marker vs `AltStore / Dev-Signed` provisioning profile vs `System`).
    ///      - Kernel `SYS_csops` + `CS_OPS_ENTITLEMENTS_BLOB`/`IDENTITY`/`TEAMID`/`CDHASH` + full flag decoding (`JITCSFlagsDecoder`).
    ///      - `task_for_pid` + `pid_for_task` + `MACH_TASK_BASIC_INFO` + `task_threads` (`TH_STATE_STOPPED == 0`).
    ///      - Remote target `vm_map` JIT W^X proof (`vm_allocate` + `RW->RX`/`RWX->RX` + `vm_region_64` + `vm_read_overwrite` + live repatch).
    ///      - Live target `vm_map` active JIT memory scan (`vm_rwx_regions`, `vm_jit_capable_regions`, `vm_js_jit_regions`, KB).
    ///      - Sustained 120ms post-probe liveness (`post_alive && !post_traced && CS_DEBUGGED`).
    ///   2. `--verify-target` UID-0 live inspect mode + full TrollStore & AltStore app discovery in
    ///      Settings → Enable JIT (`JITViewController` + `DeviceApps`), plus rich per-layer logging under
    ///      `stage: .jit` in Server Alt, Operation Journal, and Diagnosis Reports.
    /// `jit-ui-filter-and-csops-clarity`: Build 101:
    ///   1. Excludes System / App Store apps and AltStore itself from Settings → Enable JIT:
    ///      adds `JITTargetInstallOrigin.classify(...)`, `SC_Info`/`iTunesMetadata.plist` store
    ///      detection, `MachOEntitlements.activeEntitlementKeys(fromPlistData:)` (rejecting
    ///      `<key>get-task-allow</key><false/>` entries seen in Release App Store binaries),
    ///      and `DeviceApps.sideloadedApps()`, plus explicit `AltStoreBundleIdentifier` and
    ///      `proc.pid != getpid()` guards in `JITViewController`.
    ///   2. Fixes Layer 4 false failures on backgrounded iOS apps (`task_suspend_count > 0` from
    ///      RunningBoard when `stopped_threads == 0` and `P_TRACED == 0`).
    ///   3. Labels cross-PID `libc` neutrally (`cross-pid libc=`) in `JITTargetVerifier`, emits
    ///      a plain `userland libc csops(getpid())` explanation only when `getpid()`'s own raw
    ///      `SYS_csops` has `CS_DEBUGGED=1` while `libc csops(getpid())` omits it, and streamlines
    ///      `JITViewController` into compact tap-to-view 6/7-layer rows with collapsed `Advanced`.
    /// `esign-ladder-and-kernel-gate`: Build 102 — "install through ESign, no TrollStore required",
    ///   and an honest gate for the kernel path that would replace TrollStore's install-time
    ///   privileges.
    ///   1. Install ladder (`InstallStrategyPlan`) gains two strategies and one short-circuit:
    ///      `already-installed` (same bundle ID + same signing team → nothing to copy),
    ///      `esign-handoff` (open the .ipa in ESign, which owns a certificate and an installer) and
    ///      `esign-automation` (ESign's import URL, only after a handoff was verified on this
    ///      device). The planner now appends *only* strategies that can run; everything skipped is
    ///      explained in `install.plan` notes instead of costing a failed launch.
    ///   2. `ForkKit/Install/ESignBridge.swift` (pure, unit tested) + `AltStore/Install/ESignHandoff.swift`
    ///      (document interaction / import URL, persisted `handoff verified` and
    ///      `this build came from ESign` flags). An AltStore installed by ESign never hands .ipas
    ///      back to ESign: that would replace the running app.
    ///   3. `ForkKit/JIT/KernelExploitEnvironment.swift`: the CVE-2025-43520 (DarkSword, reference
    ///      port ClearSword) gate — patch-aware version window (18.7.1 vulnerable, 18.7.2 and 26.1
    ///      fixed), MTE hardware exclusion (iPhone17,x / iPad17,x), and the rule that "inside the
    ///      window" never implies "this process is privileged". The exploit itself is **not**
    ///      compiled into the app; the gate, the report and the refusal are.
    ///   4. `AltStore/Install/SandboxEscapeProbe.swift`: six measured probes (outside-container
    ///      listing + write, raw disk open, euid, raw/libc csops) so `sandbox.state` is a measured
    ///      fact instead of an entitlement name — device log 1796058834 shows a build that carries
    ///      `no-sandbox` and still gets `EPERM` on `/var/MobileDevice/ProvisioningProfiles`.
    ///   5. Settings → Kernel & Sandbox (`KernelSandboxViewController`): verdict, probe lines, the
    ///      three ways an install can happen (TrollStore / Apple-signed / ESign), and a copyable
    ///      gate report. Readiness gains the `kernel` category and an ESign row that only exists
    ///      when ESign is installed.
    ///   6. JIT wording fix: the `userlandCSOpsNote` numbers are AltStore's own flags and are now
    ///      interpolated (it used to print a hard-coded `0x36003005` next to a target's `0x32003005`).
    ///   7. Version-window correction (revision v2): the window is what the sources declare —
    ///      iOS 15.0–18.7.1 and 26.0–26.0.1, per `Dopamine/Exploits/{ClearSword,DarkSword}/Info.plist`
    ///      (`DPSupportedRanges`) and `darksword-kexploit`'s README. The old
    ///      `earlierVersionNeedsPort` verdict for iOS 15–17 was wrong and is gone; versions inside
    ///      the window that the reference table does not key are `supportedWithCaveat` and carry an
    ///      `offsetSource` of `runtimeDerived`, which is how Dopamine's `libjailbreak/src/info.c`
    ///      builds its offsets. New independent axis: `signatureClass` — a normal-certificate
    ///      (ESign / free Apple ID) build cannot carry the restricted entitlements the exploit
    ///      needs, so it is never eligible, whatever the iOS version.
    ///   8. Second hard blocker, and it is measurable: the socket primitive harvests `inp_gencnt`
    ///      from `proc_pidfileportinfo` at a hardcoded `0x110` (`ClearSword exploit/socket.c:68`),
    ///      which is a userspace-header layout — `sizeof(proc_fileinfo) 0x18` +
    ///      `offsetof(socket_info, insi_gencnt) 0xF8` — not a kernelcache offset. The XNU headers
    ///      that ship iOS 16 … 26 are byte-identical here (8020.121.3 / 10002.1.13 / 11215.1.10 /
    ///      12377.1.9), and `KernelExploitABI` + `SocketABIProbe` check it on-device in three
    ///      syscalls. `KernelExploitPreconditions` names every precondition and keeps the one that
    ///      cannot be measured (winning the race) separate from the ones that can.
    static let identifier = "2026-12-01-static-table-and-cloudkit-fixes"

    /// `identifier` plus the bundle version, so TestFlight/CI builds stay distinguishable.
    static var description: String {
        let version = Bundle.main.object(forInfoDictionaryKey: "CFBundleVersion") as? String ?? "?"
        let shortVersion = Bundle.main.object(forInfoDictionaryKey: "CFBundleShortVersionString") as? String ?? "?"
        return "\(self.identifier) (\(shortVersion).\(version))"
    }
}
