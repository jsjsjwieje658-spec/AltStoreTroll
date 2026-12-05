# Device UDID — why installs and refreshes failed after sign-in worked

Round 2 of on-device testing (build `2026-11-27-altsign-ios14-srp`) ended with:
sign-in **succeeds**, `corecrypto.srpSymbols = 5/5`, `embeddedServer.state = listening`
— and then *every* install and *every* refresh fails. The exported diagnosis contained
only `event.environment` entries, so it said nothing about the failure.

## Root cause: AltStore signed for someone else's iPhone

`AltStore/Info.plist` ships

```xml
<key>ALTDeviceID</key>
<string>00008120-001270DA119B401E</string>
<key>ALTServerID</key>
<string>1F7D5B55-79CE-4546-A029-D4DDC4AF3B6D</string>
```

That is not a placeholder invented by this fork: it is **upstream AltStore's own
Info.plist**, i.e. Riley Testut's iPhone. On a Mac build it does not matter, because
AltServer *rewrites* both keys with the connected device's values while installing
AltStore onto the phone. An on-device build never gets rewritten, so the fork inherited
"this iPhone is 00008120-001270DA119B401E".

Why that breaks installing:

1. Sign-in calls `AuthenticationOperation.registerCurrentDevice`, which reads
   `ALTDeviceID` and calls `ALTAppleAPI.registerDevice(identifier:)`. Apple accepts any
   well-formed identifier, so sign-in succeeds and the **team's device list now contains
   another phone's UDID**.
2. `FetchProvisioningProfilesOperation` asks Apple for a profile with only
   `appIdId` + platform (see `AltSign/Apple API/ALTAppleAPI.m`,
   `fetchProvisioningProfileForAppID:deviceType:team:session:`). Apple builds
   `ProvisionedDevices` from the **team's registered devices** — so the profile lists
   `00008120-001270DA119B401E`.
3. Signing therefore succeeds. Then installd compares the profile's `ProvisionedDevices`
   with **this** iPhone's hardware UDID, does not find it, and refuses the install:
   `0xE8008015` (*"a valid provisioning profile for this executable was not found"*),
   surfaced by `LSApplicationWorkspace` as `MIInstallerErrorDomain`.
4. Refresh has the same defect from the other side: it writes a fresh profile into
   `/var/MobileDevice/ProvisioningProfiles`, but that profile still does not cover this
   device, so it cannot extend anything.

Nothing about anisette, signing crypto, the embedded server or entitlements is involved:
the profile is valid, it is just valid for a different phone.

## The fix

`AltStore/Diagnostics/DeviceIdentity.swift` resolves **this** device's UDID at runtime,
in this order, recording which source answered:

| # | Source | How |
| --- | --- | --- |
| 1 | manual override | `UserDefaults["fork.device.udidOverride"]` (Server Status → Device identifier) |
| 2 | MobileGestalt | `MGCopyAnswer("UniqueDeviceID")`, allowed by `com.apple.private.MobileGestalt.AllowedProtectedKeys`, which the TrollStore entitlements already carry |
| 3 | pairing record | `UDID`/`UniqueDeviceID` in `/var/lib/lockdown/*.plist` (readable with `no-sandbox`) |
| 4 | Info.plist | last resort, marked *not hardware backed* |

Rules live in `AltStore/ForkKit/Support/DeviceUDID.swift` (portable, unit tested):

* `isValid` — `8-16 hex` (A12+) or `40 hex` (older) shapes only;
* `isPlaceholder` — rejects upstream's `00008120-001270DA119B401E`, so a build that only
  finds Info.plist reports "UDID unavailable" instead of silently registering another
  phone and failing 30 seconds later inside installd;
* `isUsable` / `isVerified` — usable = valid + not a placeholder; verified = came from
  hardware or manual entry.

Every operation that used to read Info.plist now asks `DeviceIdentity`:
`SendAppOperation`, `RefreshAppOperation`, `ResignAppOperation` (×2), `RemoveAppOperation`,
`DeactivateAppOperation`, `EnableJITOperation`, `AuthenticationOperation`,
`AppReadinessEnvironment`.

## Second defect found in the same path

`SendAppOperation.sendApp` loaded the **entire** `.ipa` into memory
(`Data(contentsOf:)`) only to report `contentSize`, even when the server reads the file
itself (embedded/AltDaemon). On a phone that is 50–500 MB of resident memory during
signing + install, and when the read fails the operation reports *"invalid app"*. It now
reads the file size via `resourceValues(forKey: .fileSizeKey)` and only loads the data
when the app is actually streaming it to a remote AltServer.

## Third defect: the diagnosis said nothing

`RefreshGroup` is the funnel every per-app install/refresh result passes through, and
`RefreshGroup.finish()` is where auth/server failures surface. Neither recorded
anything, which is why the exported log had four "server started" events and no failure.
Both now write a `DiagnosisRecord` (stage inferred, evidence: bundle ID, server state,
UDID source), and the recorder adds `device.udid`, `device.udidSource`,
`device.udidHardware`, `device.udidRejected` to every report.

New rules:

| Rule | Trigger | Meaning |
| --- | --- | --- |
| `install.deviceNotInProfile` | `MIInstallerErrorDomain` `3892346901` / `-402620395`, `0xE8008015` in the text, or "profile … does not include … device" | profile does not cover this iPhone → fix the UDID, re-sign-in |
| `device.udidUnavailable` | "could not determine this device's UDID" | no hardware identifier at all |
| `appleID.invalidDeviceID` | `ALTAppleAPIErrorDomain` 3005 | Apple refused the identifier we registered |
| `appleID.deviceAlreadyRegistered` | 3006 | expected on repeat sign-ins, informational |

Plus two environment causes in every report: `device.udidUnavailable` (critical) and
`device.udidUnverified` (warning).

## Verifying on device

1. Install the new build. **Server Status → Device identifier** must read
   `… (mobilegestalt)` and be green. If it is orange/red, tap the row and paste your
   UDID by hand (Finder → device → copy the identifier).
2. Sign out, sign in again. This registers the hardware UDID with the team (the old
   bogus device stays in Apple's list; harmless).
3. Install an app. Signing is unchanged, but now the profile covers this iPhone, so
   installd accepts it.
4. Refresh a previously installed app: it must now extend the app instead of failing.
5. If anything still fails, the exported diagnosis will contain the failing operation,
   `0xE8008015`-style codes and the UDID source, instead of only server-start events.

## Fallback if Apple refuses new devices

Free teams have a device limit. If `registerDevice` is refused because the team already
holds too many devices (upstream's placeholder counts as one), the diagnosis shows
`appleID.invalidDeviceID` / the Apple error text. The long-term escape hatch is to stop
using Apple-ID signing for local installs entirely and fakesign with `ldid` + the app's
own entitlements (the way TrollStore installs persist), which needs no profile and no
UDID at all. That is written down as decision D12 in `/home/user/DECISIONS.md`; it is a
larger behavioural change (apps would stop expiring), so it is not part of this round.
