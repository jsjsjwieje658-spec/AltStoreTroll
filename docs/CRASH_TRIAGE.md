# Crash triage: when the app disappears with no error

This is the guide for the failure mode that has no error to show: install or refresh
happens, the app vanishes, Diagnosis is empty, and there is nothing in the log except
`Embedded server started`.

That combination means the **process** died — not that an operation failed. An operation
failure always travels back through `Result`/`Error` and lands in Diagnosis, because every
step in the pipeline reports there. Nothing reached that point, so the app was killed
from inside a step.

Three things can kill the process that way, and all three are now instrumented:

| Cause | How it kills | What it looks like |
| --- | --- | --- |
| `exit(-1)` in C code | ldid (`_assert`, `_syscall`) calls `exit(-1)`; libc runs `atexit`+stdio flush, then the process is gone | No signal, no crash report, stderr message only |
| Objective-C exception | `NSException` unwinds through Swift frames → `std::terminate`/`abort` | SIGABRT, crash report exists |
| jetsam (out of memory) | Kernel kills the app | SIGKILL, no app-level trace, memory high |

## 1. The operation journal

`AltStore/ForkKit/Diagnostics/OperationJournal.swift` (logic, unit tested on Linux) and
`AltStore/Diagnostics/OperationJournalRecorder.swift` (I/O, signal handler) write one JSON
line per step and **`fsync` every line**, so the last line survives a hard kill.

```
{"kind":"begin","phase":"ResignApp","timestamp":1764200000,"residentBytes":154000000}
{"kind":"begin","phase":"unzip","timestamp":1764200001,"residentBytes":156000000}
{"kind":"end","phase":"unzip","timestamp":1764200004}
{"kind":"begin","phase":"sign","timestamp":1764200004,"residentBytes":188000000}
```

* Every `Operation` subclass is journaled automatically from `Operation.main()` /
  `Operation.finish()`; the phase name is the class name minus `Operation`
  (`ResignApp`, `InstallApp`, `DownloadApp`, …). No call site needs to remember.
* Sub-steps are journaled explicitly where one operation does several dangerously
  different things: `unzip`, `sign` (ldid runs in process here), `zip`, `copy-ipa`,
  `hash`, `install`, `uninstall`, `profiles-write`.
* On the next launch, `recoverPreviousSession()` reads the journal and a `begin` without
  its matching `end` **is** the step the app died in. It becomes a `critical` diagnosis
  report with `ruleID = crash.unfinishedPhase`, the phase, the resident memory at that
  moment, how long the step ran, and the tail of captured stderr.

Phases nest as a stack, so the innermost open phase wins: dying inside `sign` inside
`ResignApp` reports `sign`.

### Reading the report

The report summary names the step, for example:

> App was killed during the "sign" step (no error was reported, so this was exit() or jetsam).

A `resident` figure near the device's jetsam limit plus no signal means memory. A signal
(`journal.diedFromSignal = yes`) means an exception or a Swift trap. Neither, with a
normal memory figure, points at `exit()` from C code — i.e. ldid.

## 2. stderr capture

ldid reports *why* it rejects a Mach-O with `fprintf(stderr, …)` and then exits. On a
device, stderr is `/dev/null`, so that reason was previously lost forever. At launch the
recorder redirects `stderr`/`stdout` to
`Library/Diagnosis/stderr.log` (rotated at 256 KB), and the crash report includes its last
20 lines as `stderr.tail` evidence.

If the phase is `sign` and `stderr.tail` starts with

```
style: invalid
```

or contains `Unknown load command`, the IPA being signed is the problem, not the pipeline.

## 3. Crash reports

The signal handler writes the journal line with `write(2)` only (async-signal-safe), then
re-raises the signal with `SIG_DFL` so iOS still writes a normal crash report. To find it:

**Settings → Privacy & Security → Analytics & Data → Analytics Data →** scroll to
`AltStore-2026-…` (or `JetsamEvent-…` if iOS killed it for memory).

* `AltStore-…` = the app raised a signal (exception, trap, abort).
* `JetsamEvent-…` = out of memory; look at `reason` and `memoryStatus`.
* Neither file = the process called `exit()` (ldid) or was killed by the watchdog. That is
  the one case where the journal is the *only* evidence, which is why it exists.

## 4. What changed for each suspected cause

| Suspect | Before | Now |
| --- | --- | --- |
| ldid `exit(-1)` | invisible | `sign` phase + `stderr.tail` with ldid's reason |
| OOM from `Data(contentsOf: ipaURL)` in `VerifyAppOperation` | whole IPA in one allocation | `hash` phase streams SHA-256 in 4 MB chunks (`sha256Hex(of:)`) |
| `try! NWListener` in `ServerManager` | app killed at launch | throws → diagnosis report, app keeps running |
| `precondition` in `LoopbackChannel.read` | app killed by a malformed frame | `ChannelError.invalidFrame` |
| `NSClassFromString("LSApplicationWorkspace")!` | app killed in the install queue | guarded lookup → diagnosis report |
| `installApplication:withOptions:error:` raising `NSException` | app killed before the `catch` ran | `ALTPerformGuardedBOOL` (bridging header) → diagnosis report |
| `NSFileCoordinator` raising `NSException` while writing profiles | app killed mid-refresh | `ALTPerformGuarded` → diagnosis report |

## 5. If a phase is still not enough

The journal names the step; to get the exact line, attach to the device with Xcode or use
the console streaming around the install:

```
log stream --predicate 'process == "AltStore"' --level debug
```

With the journal saying `sign`, the next question is always the same: does ldid reject the
specific Mach-O? Extract the app bundle that `ResignApp` was working on and run the same
`ldid` from the repo over it on a Mac: if it fails there too, the IPA is the problem and
the fallback is the fakesign + TrollStore-entitlements path (see `DECISIONS.md`, D12).

## 6. SOLVED (2026-11-28): the crash was UIKit off the main thread

The journal + stderr capture from the previous build caught it on the first run. The
captured stderr ends with:

```
*** Terminating app due to uncaught exception 'NSInternalInconsistencyException',
reason: 'Modifications to the layout engine must not be performed from a background thread
after it has been accessed from the main thread.'
Stack:
  5 AltStore  SettingsViewController.layoutReadinessHeader(…)
  6 AltStore  SettingsViewController.refreshReadinessHeader(…)
 13 AltStore  EmbeddedServer.setState(…)
 14 AltStore  EmbeddedServer.stop()
```

and the journal's last line is `{"kind":"crash","phase":"Authentication","signo":6}` — SIGABRT
during authentication, which is when the embedded server is stopped and restarted.

Chain: `EmbeddedServer.stop()` (background queue) → `setState` → `NotificationCenter.post`
→ `SettingsViewController.refreshReadinessHeader` (runs on the **posting** thread) →
`UITableView.tableHeaderView = …` → layout engine → NSException → process killed.

Nothing could report it: `NSInternalInconsistencyException` cannot be caught by Swift, and
the app died before any operation result existed. It was not ldid, not jetsam, not the UDID.

Fixes:

* `ForkKit/Support/MainThread.swift` — `MainThread.run` / `deferToMainIfNeeded`.
* `SettingsViewController.refreshReadinessHeader` and
  `DiagnosisLogViewController.reloadReports` hop to main before touching UIKit.
* `EmbeddedServer.setState` posts its notification on the main thread, so any future
  observer is safe by default.

`OperationJournal`, stderr capture and the signal handler stayed: they are what turned a
silent kill into a named phase plus an exception reason, and they will do it again for the
next failure.

---

## Case 3 — SIGTRAP on install: the app-group force-unwrap

Report: `AltStore-2026-11-28-095910.ips` (bug_type 309, build `2026-11-28-trap-backtrace`,
iPhone10,5 / iOS 16.7.16, alive 30 s). This is the first report with symbols, and it names
the bug outright:

```
AltStoreCore  one-time initialization function for altstore
 ← _dispatch_client_callout
 ← _dispatch_once_callout
AltStoreCore  one-time initialization function for sharedCookies
 ← _dispatch_client_callout
 ← _dispatch_once_callout
AltStoreCore  NSURLSessionConfiguration.sharedCookies.unsafeMutableAddressor
AltStore      specialized DownloadAppOperation.init(app:destinationURL:context:)
AltStore      specialized AppManager._install(…)
AltStore      performAppOperations #1 in AppManager.perform(…)
CoreData      developerSubmittedBlockToNSManagedObjectContextPerform   (main thread)
```

`AltStoreCore/Extensions/HTTPCookieStorage+AltStore.swift` had

```swift
static let altstore = HTTPCookieStorage.sharedCookieStorage(
    forGroupContainerIdentifier: Bundle.main.altstoreAppGroup!) // Should never crash for valid AltStore PAL + Classic builds.
```

That comment is the assumption that breaks: PAL/Classic builds are signed with a profile
that provisions the `group.io.altstore.AltStore` container, so `altstoreAppGroup` is non-nil.
A TrollStore install carries the entitlement (this fork's entitlements do list the group)
but **never gets the container**, and the container URL is what the storage is built from —
so the `!` trapped, inside a `dispatch_once`, on the main thread, on the first app install.
It also explains the earlier confusion: `signal 5` with no message, right after sign-in,
because the install is the first code path that touches `.sharedCookies`.

Fixes:

* `HTTPCookieStorage.altstore` is now built by `makeCookieStorage()`: use the group
  container only when `containerURL(forSecurityApplicationGroupIdentifier:)` actually
  returns one, otherwise fall back to `HTTPCookieStorage.shared` and log it. Cookies keep
  working; they are simply not shared with extensions, which a TrollStore install has none of.
* `HTTPCookieStorage.hasAppGroupCookieStorage` exposes the same check, and
  `DiagnosisRecorder` records `appgroup.identifier` / `appgroup.container`, so the next
  report states this outright instead of needing an `.ips`.
* `OperationJournalRecorder` now captures stacks with `_Unwind_Backtrace`. `backtrace()`
  needs a frame-pointer chain, which arm64 Release builds omit: on device it returned only
  the handler's own two frames (`writeBacktrace`, `handleFatalSignal`). `_Unwind_Backtrace`
  walks the compact-unwind tables, and the writer drops the handler's frames so frame 0 is
  where the trap actually happened. Verified on Linux against the real extracted source.
* `scripts/audit-appgroup-unwraps.py` (run by CI) fails the build if an app-group value is
  force-unwrapped again.

---

## Case 4 — SIGABRT on install: `ldid.cpp(3464): _assert(): flag_S`

Report: `AltStore-2026-11-28-101915.ips` (EXC_CRASH / SIGABRT, `abort() called`, faulting
thread 6, queue `io.altstore.embedded.installer`, build `2026-11-28-appgroup-fallback`,
alive 60 s). The stack is the plain terminate path — the exception had already unwound every
Swift frame:

```
libsystem_c    abort
libc++abi      abort_message / demangling_terminate_handler()
libobjc        _objc_terminate()
libc++abi      std::terminate()
libdispatch    _dispatch_client_callout
```

The reason was on stderr, captured by the journal's stderr redirect:

```
libc++abi: terminating due to uncaught exception of type std::runtime_error:
ldid.cpp(3464): _assert(): flag_S
```

and the journal (previous session) shows exactly where it happened:

```
ResignApp → unzip → sign (ok) → zip → SendApp → InstallApp
  → install (begin)
  → fakesign-unzip (begin/end)
  → crash, phase "install", signo 6
```

`LocalFakesigner.entitlements(ofAppBundleAt:)` called `ldid -e /…/Payload/Foo.app`. ldid's
`main` dispatches on `stat()` **before** looking at the flags, and the directory branch
starts with `_assert(flag_S)` (ldid.cpp:3464); `-e` never sets `flag_S`. `_assert` is
`throw std::runtime_error(...)` when `__EXCEPTIONS` is defined (how AltSign builds it), Swift
cannot catch C++, so libc++abi terminates the process. Hence "SIGABRT, one second after
fakesign-unzip".

Passing the executable instead of the bundle is **not** the fix: `-e` then reaches
`_assert(signature != NULL)` (ldid.cpp:3563), which aborts on any unsigned binary.

Fixes:

* `ForkKit/Support/MachOEntitlements.swift` — entitlement extraction in Swift (fat + thin,
  `LC_CODE_SIGNATURE` → `SuperBlob` → `CSSLOT_ENTITLEMENTS`), fully bounds-checked, with
  tests built from synthetic Mach-O files. No ldid call at all.
* `LocalFakesigner` resolves the executable via `CFBundleExecutable` and reads it with that
  parser; the stdout-redirection hack and the `-e` call are gone.
* `AltStore/EmbeddedServer/LdidCallGuard.{h,cpp}` — every remaining ldid call
  (`ldid -M -S… <bundle>`) goes through a C++ `try`/`catch`. An assert now returns
  `ALTLDID_CAUGHT_EXCEPTION` plus the assertion text, which becomes
  `FakesignError.assertionFailed(reason)` → a failed install with a readable cause. Verified
  with g++ on Linux: the exact device text `ldid.cpp(3464): _assert(): flag_S` is caught and
  returned instead of aborting.
* `DiagnosisRules.resolveSignerError` explains that text (`signing.ldidDirectoryAssert` /
  `signing.ldidAssertion`), and `scripts/audit-ldid-usage.py` fails CI if `ldid -e`, `-q`, or
  a directory call without `-S` ever comes back.

---

## Case 5 — every install fails with `ldid.cpp(1306): _assert(): errno=2`

Log: `log.zip-6` (build `2026-11-28-ldid-guard`). Three installs in one session — AltStore's own
refresh, GBox, LiveContainer — and after the đợt-10 guard did its job the app survived each one
and reported:

```
Sideloaded … with result: failure(Error Domain=AltServer.ServerError Code=-1
  "ldid refused to sign this app: ldid.cpp(1306): _assert(): errno=2")
```

The journal pinned it to the first millisecond of signing:

```
fakesign-unzip (end)
note  fakesign  entitlements: 389 bytes      ← the Mach-O parser works on a real app
begin fakesign  4 args
note  fakesign  ldid threw: ldid.cpp(1306): _assert(): errno=2
end   fakesign
```

`errno=2` is ENOENT, and ldid.cpp:1306 is `File::open`'s `_syscall(::open(path, flags))`. The only
paths ldid receives from the fork are the bundle and the entitlements file from `-S<path>` — and
that file was deleted one line after it was written:

```swift
if let entitlements = entitlements {
    try entitlements.write(to: entitlementsURL, options: .atomic)
    defer { try? FileManager.default.removeItem(at: entitlementsURL) }  // ← scoped to this if
    arguments.append("-S" + entitlementsURL.path)
}
```

`defer` runs at the end of *its own scope*, so the file was gone before `invoke()`. ldid's message
does not name the path, which is why this cost a round trip; the fix removes the class of bug:

* `ForkKit/Support/FakesignPlan.swift` — the plan owns the entitlements file for the whole `ldid`
  call (`init` writes it, `discardEntitlementsFile()` removes it after ldid returns), uses a
  unique file name so two concurrent installs cannot delete each other's file, refuses an empty
  blob (ldid's `Map` asserts on a zero-length file), and `preflight()` checks that every path
  exists before ldid is called.
* `LocalFakesigner.fakesign` builds the invocation through the plan, journals `args: …` (the exact
  paths given to ldid) and maps planning failures to `FakesignError.invalidPlan`.
* `DiagnosisRules`: `signing.ldidMissingPath` explains `errno=` and points at that journal line.
* `scripts/audit-ldid-usage.py` fails CI if `LocalFakesigner` stops going through `FakesignPlan`.

## Case 6 — sideloading an .ipa from Files fails with "Invalid parameters."

Same log, the LiveContainer attempt: `AltStore.OperationError 1008` arrived, and the diagnosis
report said `Unclassified failure` because `invalidParameters` is thrown by a guard that checks
five different context values:

```swift
guard let app = …, let profiles = …, let team = …, let certificate = … else {
    return self.finish(.failure(OperationError.invalidParameters))
}
```

The journal showed `FetchProvisioningProfiles begin/end` in 0 ms and `ResignApp begin/end` in 0 ms,
i.e. the pipeline aborted before doing any work, but nothing said which value was nil.

Fixes:

* `ForkKit/Support/SigningContextReport.swift` — reports which of app/session/team/certificate/
  profiles are present, with a message ("Signing this app needs session, which the operation
  context does not have…") and an error in its own domain so rules can match it.
* `ResignAppOperation` and `FetchProvisioningProfilesOperation` throw it and journal `context: …`.
* `DiagnosisRules.resolveSigningContextError` → `signing.contextIncomplete` (stage `resigning`,
  remediation: sign out/in, check Server Status → Authentication).

The next log will therefore say `context: app=yes session=no team=…` instead of "Invalid
parameters.", which is what identifies the real cause of the sideload path.

## Case 7 — install ends with `0xe800801c (No code signature found.)` after a successful fakesign

Log 7 (build `2026-11-28-fakesign-plan`). The previous round's bug is gone — `grep -c ldid` on
`stderr.log` is **0** — and the journal shows the plan working:

```
fakesign | entitlements: 389 bytes
fakesign | args: -M -S/var/tmp/Fakesign-D85754F4…/.altstore-entitlements-3DFF12BC….plist /var/tmp/Fakesign-D85754F4…/App.app
end fakesign                                   ← ldid exit 0, nothing on stderr
install  | mode=trollstore-fakesign file=App.ipa
```

installd then refuses the bundle anyway:

```
MIInstallerErrorDomain 13 "Failed to verify code signature of …/extracted/Payload/App.app
  : 0xe800801c (No code signature found.)"
  LegacyErrorString=ApplicationVerificationFailed  LibMISErrorNumber=-402620388
  FunctionName=+[MICodeSigningVerifier _validateSignatureAndCopyInfoForURL:withOptions:error:]
```

**Root cause: ldid was never the last step.** `0xe800801c` does not mean "the Mach-O has no
`LC_CODE_SIGNATURE`" in this case — it means libmis/CoreTrust found no signature *it can chain to
a trusted anchor*. An ad-hoc signature (what `ldid -S` writes) is structurally valid and has no
certificate chain, so installd rejects it. TrollStore installs ad-hoc apps only because it does
something extra, and its own sources say so:

* `README.md`: "It works because of an AMFI/CoreTrust bug where iOS does not correctly verify code
  signatures of binaries in which there are **multiple signers**" … "fakesign them with ldid … and
  TrollStore will **resign them with the fake root certificate** on installation."
* `RootHelper/main.m` `signApp()`: per-bundle `ldid -S<ents>` → whole-bundle `ldid` → **then**
  `apply_coretrust_bypass()` for *every* Mach-O in the bundle.
* `Exploits/fastPathSign/src/coretrust_bug.c`: the bypass inserts a template *App Store*
  CodeDirectory as the first signer, adds a CMS blob signed with TrollStore's **fake CA**
  (`Templates/CADetails.h`), copies the App Store team id onto the real SHA-256 CodeDirectory and
  clears its flags. That is the multi-signer layout CoreTrust mis-verifies.
* `RootHelper/main.m`: "ERROR: trollstorehelper has to be run as root" — and TrollStore's README
  adds that the bug only yields **System**-registered apps, which is exactly what its default
  ("custom") install method registers.

None of that can happen inside AltStore: the app runs as `mobile` (cannot write
`/var/containers/Bundle/Application` or `lsd`'s client truth), and it has neither TrollStore's CA
key material nor an OpenSSL CMS encoder. So the fix is to stop pretending ldid is enough:

* `ForkKit/Support/TrollStoreHelperPlan.swift` (new) — locates `TrollStore.app/trollstorehelper`,
  builds `install [force] [installd] <ipa>` (TrollStore's argv contract: the `.ipa` is the last
  argument), and carries TrollStore's exit-code table (166…185 plus the helper's -1/-3) so 173
  ("install ldid in TrollStore's settings"), 180 ("main binary is encrypted") and 185 ("CoreTrust
  bypass failed") are reported as sentences.
* `EmbeddedServer/TrollStoreHelperRunner.swift` (new) — `posix_spawn` + `waitpid` of the setuid
  helper with stdout/stderr redirected to a temp file whose tail becomes `install.helperOutput`
  evidence; exit codes 182/184 are TrollStore *warnings* (developer mode / extra encrypted
  binaries) and are treated as success.
* `LocalAppInstaller.installApp` delegates whenever a helper is found, retrying once with `force`
  on status 171 (TrollStore's own "Force Installation" button). The in-process fakesign now only
  runs when TrollStore.app is missing, and journals `mode=trollstore-fakesign (TrollStore helper
  missing)` so the fallback is never invisible.
* `DiagnosisRules`: `install.coretrustFakesignNotTrusted` (matches `0xe800801c`,
  "No code signature found" and `LibMISErrorNumber=-402620388`),
  `install.trollstoreHelperMissing`, `install.trollstoreHelperSpawnFailed`,
  `install.trollstoreHelperFailed`. Deliberately *not* matching bare
  "ApplicationVerificationFailed", which still belongs to `install.signatureRejected`.
* `scripts/audit-ldid-usage.py` fails CI if the runner stops spawning the plan's argv or if
  `LocalAppInstaller` stops asking for the helper first.

## Case 8 — `Encountered unknown tag html on line 1` while fetching App IDs

```
Authenticated for fetching App IDs with result: failure(
  NSCocoaErrorDomain 3840 "Encountered unknown tag html on line 1")
```

Apple's account services answer with an **HTML page** when they refuse a request (expired session
cookie / `X-Apple-*` identity, throttled Apple ID, or an outage). AltSign hands that body to
libplist, so the report shows a *parser* error instead of "the request was refused". Nothing about
the app is wrong; the App ID → certificate → profile chain simply cannot run while HTML comes back.

`DiagnosisRules.resolveAppleResponseError` → `appleApi.htmlInsteadOfPlist` (stage
`authentication`): sign out/in, reset anisette, check that developer.apple.com loads for the same
account, then wait if Apple is throttling. The rule is matched before the generic Apple-service
rules but only on HTML-specific text, so normal plist errors are untouched.

## Case 9 — every install runs `mode=trollstore-fakesign` and dies at `0xe800801c`, although the .ipa was Apple-signed

Log 8 (`log.zip-8`, build `2026-11-28-coretrust-helper`, iPhone10,5 / iOS 16.7.16). The helper
round did what it promised — the journal names the missing helper instead of guessing:

```
install | mode=trollstore-fakesign (TrollStore helper missing)
fakesign-unzip → fakesign (entitlements: 742 bytes) → fakesign-zip
install | mode=trollstore-fakesign file=App.ipa
MIInstallerErrorDomain 13 … 0xe800801c (No code signature found.) LibMISErrorNumber=-402620388
```

That journal is the finding: **`trollstore-fakesign` was not a fallback, it was the only strategy
the build ever tried**, and it was chosen from the *device*, not from the artefact:

```swift
let useFakesign = environment.canInstallWithoutProvisioningProfile   // before round 13
```

`canInstallWithoutProvisioningProfile` is `(marker || TrollStore.app) && ldid` — a property of the
device. The .ipa that arrives here has just been through `ResignApp` → `Sign`, so it contains
`Payload/App.app/embedded.mobileprovision` and a real certificate chain (AltSign:
`ALTSigner.mm` `prepareApp` writes `profile.data` to `embedded.mobileprovision`). The Apple-signed
bundle was **thrown away** and replaced with an ldid ad-hoc signature, which installd can only
accept under TrollStore's CoreTrust bypass — and this device has no helper.

Why the Apple path works on a stock device (the claim round 5 got wrong):

| Evidence | What it shows |
| --- | --- |
| `installd: -[MIInstallableBundle _installEmbeddedProfileInBundle:]` in device logs, failing only with `0xe8008012 (Unsupported device)` when the profile did not list the phone | installd installs the profile **from the bundle**, as root; `/var/MobileDevice/ProvisioningProfiles` is not a precondition |
| `AltDaemon/AppManager.swift` → `installApplication:withOptions: ["CFBundleIdentifier": …, "AllowInstallLocalProvisioned": 1]` | the option means "the profile lives inside the bundle" — this is what the fork already passes |
| `SideStore` + `minimuxer@develop` → `LibimobiledeviceGateway.syncInstallAppBundle` sends `installation_proxy` `Install` with `PackageType = "Developer"`, and installs the profile through `misagent` | the reference on-device installer signs with the user's certificate only — no ldid, no CoreTrust bypass, no fake certificate |
| `SideStore/AltStore.entitlements` contains only `aps-environment`, three kernel-memory limits and an app group | no private signing entitlement is involved |

Fix (round 13): `ForkKit/Support/InstallStrategyPlan.swift` decides per artefact and tries in
order —

1. `trollstore-helper` when `TrollStore.app/trollstorehelper` exists (unchanged round 12),
2. `apple-signed` when the .ipa carries `embedded.mobileprovision` (or when that could not be
   determined), installed with `AllowInstallLocalProvisioned`,
3. `trollstore-fakesign` only for an .ipa with no profile at all.

`ForkKit/Support/IPAZipIndex.swift` reads the .ipa's ZIP central directory (no unzip) to answer
"does this bundle carry a profile"; `.unknown` (corrupt archive) is deliberately *not* treated as
"no profile", because then the build would silently fake-sign again. Every rung is journaled
(`plan=…`, `attempt 1/3: mode=…`) and every failure is kept, so `install.attempts` in the report
lists the entire ladder. The reported error is the **Apple-signed** one when it happened:
`0xE8008015` (profile does not cover this device) and `0xE8008016` (entitlements the profile does
not permit — new rule `install.entitlementsNotPermittedByProfile`) say what to change, while
`0xe800801c` only says "ad-hoc signature", which is expected from the last rung.

What to look for in the next log:

```
install | plan=apple-signed,trollstore-fakesign file=Refreshed.ipa env=[not installed by TrollStore, …]
install | plan: profile=embedded helper=missing fakesign=available
install | plan: apple-signed: the .ipa carries embedded.mobileprovision …
install | ipa: 812 entries, embedded profile: Payload/App.app/embedded.mobileprovision
install | attempt 1/2: mode=apple-signed — Apple-signed bundle with its embedded profile
```

If that attempt succeeds, the app is installed and launchable with the ordinary developer trust.
If it fails, the rule that fires is now the real reason — and `install.attempts` shows whether the
Apple rung was even reached.

## Case 10 — SIGABRT when Settings is open: `reloadRows` on the static Settings table

Report: `AltStore-2026-11-28-130953.ips.json` (iOS 16.7.16, build 87, 13:09:53 +0700),
`EXC_CRASH / SIGABRT`, uncaught `NSException` turned into `std::terminate` (dispatch block on the
main queue).

```
libobjc                        objc_exception_throw
UIKitCore                      -[UITableViewDataSource tableView:indentationLevelForRowAtIndexPath:]
UIKitCore                      -[UITableView _configureCellForDisplay:forIndexPath:]
UIKitCore                      -[UITableView _heightForRowAtIndexPath:]
UIKitCore                      -[_UITableViewUpdateSupport _faultInRealHeightsOfNeededElements]
UIKitCore                      -[UITableView _endCellAnimationsWithContext:]
UIKitCore                      -[UITableView _updateRowsAtIndexPaths:withUpdateAction:…]
UIKitCore                      -[UITableView reloadRowsAtIndexPaths:withRowAnimation:]
AltStore                       SettingsViewController.refreshStatusRow()
CoreFoundation                 __CFNOTIFICATIONCENTER_IS_CALLING_OUT_TO_AN_OBSERVER__
AltStore                       closure #1 in EmbeddedServer.setState(_:)
```

### Cause (introduced by round 14, not a pre-existing bug)

Round 14 replaced the readiness card with a code-built Settings section (`Section.fork`), because
`Settings.storyboard` is a **static** table view. The section draws correctly — `cellForRowAt`
returns our own `UITableViewCell` and never asks the storyboard store — but
`refreshStatusRow()` called `reloadRows(at:with:)`. A row-level reload asks UIKit to *re-measure*
the row through `tableView:indentationLevelForRowAtIndexPath:`, and for a static table that
question is answered by UIKit's internal static store, which does not contain the fork section →
`NSException` → `abort()`.

Trigger: any `EmbeddedServer` state change (`start()`/`stop()` posts
`stateDidChangeNotification`), i.e. every install/refresh while Settings is in front.

### Fix

`refreshStatusRow()` no longer performs any table update. It invalidates the cached readiness
report, and — only when the row is actually on screen (`isViewLoaded && view.window != nil` and
`cellForRow(at:)` returns a cell) — rewrites that one cell's labels in place via
`configure(forkCell:at:layoutOnly:)`. When the row is off screen, `cellForRowAt` rebuilds it from
the invalidated cache on the next appearance (`viewWillAppear` also clears the cache).

### Rule for the future

**Never call `reloadRows`/`insertRows`/`deleteRows` on `SettingsViewController.tableView`.** It is
a static table view; only `reloadData()` and `cellForRow`-level work are safe. The fork section
exists precisely because the storyboard cannot grow, so UIKit's update machinery cannot know about
it.

### Case 10, follow-up — ips `AltStore-2026-11-28-133342` (crash when tapping the Settings tab)

The first fix (update the visible cell instead of `reloadRows`) removed the *reload* path but the
app still died in the same UIKit method — this time while **drawing**:

```
UIKitCore  -[UITableViewDataSource tableView:indentationLevelForRowAtIndexPath:]   ← threw
UIKitCore  -[UITableView _configureCellForDisplay:forIndexPath:]
UIKitCore  -[UITableView _updateVisibleCellsNow:]
UIKitCore  -[UITableView layoutSubviews]
QuartzCore CA::Transaction::commit()
```

That proved the diagnosis was incomplete: the problem was never the reload API, it was that a
**code-injected section inside a static table view** produces index paths the static store cannot
answer, and `indentationLevelForRowAtIndexPath:` is asked for *every* cell UIKit configures — so
opening the Settings tab was enough to crash.

Final fix (commit after `1e115fe`):

* The four rows are now **static cells in `Settings.storyboard`**
  (`IBUITableViewCellStyleSubtitle` + `InsetGroupTableViewCell`, styles top/middle/middle/bottom,
  section `fk14-sec-t0p`, four cells `fkC-e0-001…004`).
* `Section.fork` is the **first case** of the `Section` enum, so enum order == storyboard order and
  every index path goes to `super` unchanged. The `sectionOrder` remap and all `section - 1`
  arithmetic are gone.
* `cellForRowAt` obtains the storyboard cell from `super` and only fills `textLabel` /
  `detailTextLabel`; `refreshStatusRow()` does the same for the on-screen cell.
* Tall readiness card stays gone (as requested in round 14): the section is a normal Settings
  section with a "STATUS & SIGNING" header.
