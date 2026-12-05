# Install path on TrollStore: why the profile directory can never be written, and what to do instead

Device evidence: 2026-11-28, iPhone10,5, iOS 16.7.16 (20H392), app in
`/private/var/containers/Bundle/Application/761294AA-…/AltStore.app`, bundle build
`2026-11-27-crash-journal`, entitlements `platform-application`, `no-sandbox`,
`mobileinstall` **all present**.

## 1. The warning is correct, and it is not fixable with entitlements

Server Status reported:

```
Provisioning profile directory
  /var/MobileDevice/ProvisioningProfiles could not be created/written
  Reason: NSPOSIXErrorDomain Code=1 "Operation not permitted"
  Parent directory owner: root
```

`/var/MobileDevice` is owned by `root:wheel`; `ProvisioningProfiles` inside it is created
by:

| Who | How | Privilege |
| --- | --- | --- |
| `installd` | when a profile is installed system-wide | root |
| AltServer (macOS) | writes over AFC (`MobileDevice`/lockdown) | root-equivalent |
| AltDaemon | launchd daemon on the device | root |
| **this app** | `FileManager.createDirectory` | **uid mobile** |

The app carries `com.apple.private.security.no-sandbox` (the log proves it), and it still
gets `EPERM` — because the restriction here is **not** the sandbox, it is the POSIX owner
of `/var` and `/var/MobileDevice` plus installd's own protection. No entitlement turns uid
501 into root. That is why the earlier remediation ("confirm the no-sandbox entitlement")
could never work, and why three rounds of diagnosis kept pointing at the wrong thing.

Apple-signed installs from inside this app are therefore impossible **by construction**:
installd only trusts a free development certificate when the *same* profile is installed
system-wide (`MISProvisioningProfileRemoved` + `AllowInstallLocalProvisioned`), and this
app cannot put it there.

> **Correction, round 13 (log.zip-8).** The last sentence is wrong, and it sent a whole
> round of work in the wrong direction. `AllowInstallLocalProvisioned` means *"the profile
> for this bundle lives inside the bundle"*: installd installs it itself, as root, during
> verification —
>
> ```
> installd: -[MIInstallableBundle _installEmbeddedProfileInBundle:]:
>           Could not install embedded profile: 0xe8008012 (Unsupported device)
> ```
>
> — so a system-wide copy under `/var/MobileDevice/ProvisioningProfiles` is **not** a
> precondition. What is true is only this: *this app* cannot create that directory itself,
> which matters for AltDaemon-style free-account profile *cleanup*, not for installing.
> AltDaemon (`AltDaemon/AppManager.swift`) and SideStore (`installation_proxy Install` with
> `PackageType = "Developer"` over minimuxer) both install Apple-signed bundles without the
> app writing that directory. Round 13 therefore restored the Apple-signed path as the
> second rung of the install ladder (`ForkKit/Support/InstallStrategyPlan.swift`) and made
> fake-signing the last resort. See `docs/CRASH_TRIAGE.md` Case 9.

## 2. What TrollStore does instead: fake-sign, no profile

`opa334/TrollStore` does not use Apple signing at all. It re-signs the bundle with a
CoreTrust-bypass ("fake") signature and lets installd accept it:

* `TrollStore/TSApplicationsManager.m` — `installIpa:` → `spawnRoot(rootHelperPath(), ["install", …, path])`;
  error 173: *"The app is not signed with a fake CoreTrust certificate and ldid is not
  installed"*; error 185: *"Failed to sign the app. The CoreTrust bypass returned a non
  zero status code."*
* `RootHelper/main.m` — `signApp()` (CoreTrust bypass sign, `#import "coretrust_bug.h"`) then
  either the "custom" install or the "installd" method (`LSApplicationWorkspace
  installApplication:withOptions:` on a placeholder).
* `Shared/TSUtil.h` — every app TrollStore installs gets a marker file next to the bundle:
  `#define TS_MARKER @"_TrollStore"` (TrollStore Lite: `_TrollStoreLite`).

No provisioning profile, no certificate, no 7-day expiry — the whole Apple identity chain
(and its `-80046` app-token failures) is irrelevant to installing.

## 3. What this fork now does

1. **Detects TrollStore** — `ForkKit/Support/TrollStoreEnvironment.swift`:
   `_TrollStore`/`_TrollStoreLite` marker next to the app bundle, TrollStore.app present,
   and whether the bundled ldid entry point is resolvable. Pure logic, unit tested.
2. **Fake-signs the IPA at install time** — `EmbeddedServer/LocalFakesigner.swift`:
   AltSign vendors `rileytestut/ldid` and compiles it with `#define main ldid_main`
   (`AltSign/ldid/alt_ldid.cpp`); the symbol `_Z9ldid_mainiPPc` is present in
   `AltStoreCore.framework` of the shipped build. The signer is resolved with `dlsym`
   (never linked), so a future AltSign pin cannot break the build — it only makes
   `isAvailable` false, which the readiness card reports.
   Entitlements are read from the bundle itself (`ldid -e`), i.e. the app keeps exactly the
   entitlements it shipped with — the same rule TrollStore applies.
3. **Installs through an ordered ladder** (`InstallStrategyPlan`, round 13) instead of always
   fake-signing: `trollstore-helper` (when the helper exists) → `apple-signed` (the .ipa as
   AltSign signed it, with `AllowInstallLocalProvisioned`; installd installs the profile from
   the bundle) → `trollstore-fakesign` (only for an .ipa without a profile). The .ipa's ZIP
   index is read first (`IPAZipIndex`) to find `embedded.mobileprovision`. Journal: `plan=…`,
   `plan: …` notes, `ipa: … entries, embedded profile: …`, `attempt 1/3: mode=…`.
   The fakesign rungs keep their phases: `fakesign-unzip`, `fakesign`, `fakesign-zip`.
4. **Stops calling the profile directory a blocker** — `ReadinessEngine`: the
   `/var/MobileDevice/ProvisioningProfiles` item is always `ready` now, with the explanation
   that installd installs the embedded profile, so an unwritable directory only costs
   free-account profile cleanup. A permission denial when staging profiles is journaled and
   skipped (`ProvisioningProfileStaging`), because it can never succeed as uid mobile and is
   not needed for the install.

## 4. How to read the next log

The install note line now names the mode:

```
{"kind":"note","phase":"install","detail":"mode=trollstore-fakesign file=App.ipa"}
```

* `fakesign` phase missing → `dlsym` did not find `ldid_main`:
  `trollstore.environment` evidence says `fakesign unavailable`, and the ldid symbol has to
  be re-checked against the AltSign pin.
* `fakesign` phase present then crash → ldid called `exit(-1)`; `stderr.tail` in the
  diagnosis report contains its `_assert` message (this is exactly what the journal +
  stderr capture added in the previous build are for).
* `install` fails with `0xE8008015` → installd rejected the fake signature: the device is
  not TrollStore-patched (marker missing) or CoreTrust bypass is not active.

`AltStoreDiagnosis` evidence to check first: `trollstore.environment` (three probes),
`install.mode`, `fakesign.*` journal phases.
