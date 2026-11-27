# Sửa lỗi đăng nhập Apple ID trên iOS 16.7.16 (20H392)

Tài liệu này ghi lại ca lỗi thật, bằng chứng, root cause và bản sửa — để lần sau không
phải suy luận lại từ đầu.

## 1. Triệu chứng (báo cáo Server Status trên máy thật)

| Mục | Giá trị |
| --- | --- |
| iOS | 16.7.16 (20H392), fork 2.3.3 |
| Embedded server | `listening`, `connections = 0` |
| Entitlements | `platform-application`, `no-sandbox`, `mobileinstall` → **present** |
| Signing certificate | No certificate stored |
| Apple ID | Not signed in |
| TrollStore | **Not detected** |
| Profile directory | `/var/MobileDevice/ProvisioningProfiles` — "not writable" |
| Lỗi khi đăng nhập | **"Failed to Log In — Failed to perform authentication handshake with server."** |

## 2. Root cause

### 2.1 Lỗi đăng nhập = `ALTAppleAPIErrorAuthenticationHandshakeFailed` (code 20)

Chuỗi gọi: `AuthenticationOperation.signIn` → `authenticate(appleID:password:)` →
`FetchAnisetteDataOperation` → loopback `AnisetteDataRequest` → `LocalAnisetteProvider`
→ `ALTAppleAPI.authenticate(...)` (GSA `init`/`complete`, SRP).

`AltSign/Apple API/ALTAppleAPI+Authentication.m` ném code 20 ở **mọi** nhánh hỏng:
`ALTPBKDF2SRP` nil, `ccsrp_client_process_challenge != 0`, `verify_session` false,
`np` nil / HMAC sai, `ALTDecryptDataCBC` nil. Message người dùng thấy vì thế **không**
cho biết là lỗi mạng, lỗi mật khẩu hay lỗi danh tính anisette. Bản chỉ có AuthKit
không có nhánh thứ hai, nên khi GSA từ chối header AuthKit thì đăng nhập hỏng mà
không có cách nào tiến tiếp.

**Bản sửa:** `AuthenticationOperation` bắt (domain, code) = (`com.rileytestut.ALTAppleAPI`, 20),
bật cờ `authKitRejected` (lưu bền), rồi thử lại **một lần** qua anisette-v3.

### 2.2 "TrollStore: Not detected" là báo sai

`EntitlementReader.isLikelyTrollStoreInstalled` đòi `platform-application` **và** một
trong các path `/var/mobile/Library/TrollStore`, `/private/preboot/trollstore`, `/var/jb`.
TrollStore 2.x trên iOS 16 không-jailbreak không tạo path nào trong số đó, và có thể bị
xoá sau khi đã cài app → app cài bằng TrollStore bị báo "Not detected" dù entitlements
đủ (đúng như JSON báo cáo).

**Bản sửa:** nhận diện bằng dấu hiệu fakesign thật sự — có `platform-application` +
`no-sandbox` **và** bundle không có `embedded.mobileprovision`. App do Apple ký luôn có
profile nhúng; app fakesign thì không.

### 2.3 "Profile directory: not writable" là báo sai

`AppReadinessEnvironment` dùng `FileManager.isWritableFile(atPath:)`. Hàm này trả
**false khi path chưa tồn tại**, mà `/var/MobileDevice/ProvisioningProfiles` chỉ được
installd tạo ở lần cài profile đầu tiên. Trên máy mới, thư mục chưa có → UI báo đỏ dù
việc ghi hoàn toàn có thể làm được.

**Bản sửa:** luôn chạy probe thật (`createDirectory(withIntermediateDirectories:)` +
ghi/xoá 1 byte), và khi thất bại thì hiển thị **lý do POSIX** kèm path
(`profilesDirectoryProbeError`).

### 2.4 Diagnosis map sai hướng

Trước đây lỗi này rơi vào rule TLS (`network.tls`, -1200/-1202/-9802) — tức là đổ lỗi
cho mạng/proxy trong khi request **đã tới** Apple và bị từ chối. Đã thêm
`DiagnosisRules.resolveAppleIDError` cho domain `com.rileytestut.ALTAppleAPI`
(codes 2, 3, 4, 13, 18, 19, 20 + mặc định), đứng **trước** các rule mạng.

## 3. Thay đổi trong code

| File | Thay đổi |
| --- | --- |
| `AltStore/ForkKit/Anisette/AnisetteV3Protocol.swift` | Wire format anisette-v3 (identifier 16B, event/request JSON, header response, endpoint, lookup plist, header Apple) — thuần Foundation, test trên Linux |
| `AltStore/ForkKit/Anisette/AnisetteSHA256.swift` | SHA-256 portable (CryptoKit không có trên Linux) |
| `AltStore/EmbeddedServer/AnisetteV3Client.swift` | HTTP + `URLSessionWebSocketTask`: lookup → provisioning session → `adi_pb` → `get_headers`; retry khi `-45061` |
| `AltStore/EmbeddedServer/LocalAnisetteProvider.swift` | 2 provider + `markAuthKitRejected()` / `resetPreference()` / `lastProvider` |
| `AltStore/Operations/AuthenticationOperation.swift` | `performAuthentication(...)`: retry đúng một lần sau code 20 |
| `AltStore/Diagnostics/EntitlementReader.swift` | Nhận diện TrollStore bằng fakesign |
| `AltStore/EmbeddedServer/LocalAppInstaller.swift` | Probe thư mục profile + lưu lý do lỗi POSIX |
| `AltStore/Diagnostics/AppReadinessEnvironment.swift` | Luôn probe, đưa provider + probe error vào environment |
| `AltStore/ForkKit/Readiness/{ReadinessEnvironment,ReadinessEngine}.swift` | Field mới `anisetteProvider`, `anisetteFallbackProvisioned`, `profilesDirectoryProbeError`; item anisette nói rõ provider nào đã chạy |
| `AltStore/Diagnostics/SelfTestRunner.swift` | Bỏ semaphore chặn 20 s (không đủ cho provisioning), dựng environment trên main queue (Core Data) |
| `AltStore/Diagnostics/EmbeddedServerStatusViewController.swift` | Hành động **Reset anisette** |
| `AltStore/ForkKit/Diagnostics/DiagnosisRules.swift` | Rule cho `ALTAppleAPIErrorDomain` |

## 4. Kiểm chứng

```bash
swift test                                  # 109 test, trong đó 24 test mới cho anisette-v3 + rule Apple ID
python3 scripts/pbxproj-fork-files.py --verify   # 29 file fork được compile
bash scripts/verify-fork-targets.sh
python3 scripts/ios16-audit.py --root AltStore
```

Trên máy: Settings → Server Status → self-test phải cho thấy
`On-device anisette — Working` kèm provider (`AuthKit` hoặc `anisette-v3`), và
`TrollStore — Detected` với ghi chú "fakesigned install". Sau khi đăng nhập Apple ID
thành công, mục *Provisioning profile directory* mới có ý nghĩa (installd tạo thư mục
ở lần cài app đầu tiên); nếu vẫn đỏ, câu detail chứa lý do POSIX cụ thể.

---

## Root cause of the persistent sign-in failure (2026-11-27, build `2026-11-27-altsign-ios14-srp`)

### Symptom

Sign-in failed **instantly** with
*"Failed to perform authentication handshake with server."* (`ALTAppleAPIErrorDomain`,
code **3020**). No network request was visible, no anisette provider helped, and the
exported Diagnosis Log contained **only** `event.environment` entries, because the
failure was never recorded.

### What was actually wrong

`Dependencies/AltSign` was pinned to **`790b9cc`**, the tip of AltSign's
**`marketplace`** branch. That branch exists for AltStore's *App Store Marketplace*
build, where Apple ID sign-in is not used, so its `Package.swift` defines
`MARKETPLACE` and every SRP entry point is compiled out:

```swift
// AltSign/Sources/GSAContext.swift @ 790b9cc (marketplace)
func makeAKey(x: Data) -> Data? {
    #if MARKETPLACE
    return nil                      // ← no SRP, no error, no request
    #else
    …real KDF and SRP math…
    #endif
}
```

Diff `790b9cc..d882f6b` (marketplace vs `ios14`) is **three files only**:
`GSAContext.swift` (−57 lines), `Data+Encryption.swift` (−19 lines) and
`Package.swift` (−3 lines, the `MARKETPLACE` define). Everything else — API, types,
module names — is identical, which is why the app compiled and looked healthy.

`GSAContext.start()` therefore returned `nil` before any HTTP request, and
`ALTAppleAPI+Authentication` mapped that to `ALTAppleAPIErrorAuthenticationHandshakeFailed`
= **3020**. Nothing about anisette, TLS, entitlements or the embedded server was
involved — the crypto layer of the pinned library was empty.

### Second defect found while reading the error table

`AuthenticationOperation` decided whether to retry sign-in with the anisette-v3
provider by comparing the error code to **20**:

```swift
// before
private static func isAuthenticationHandshakeFailure(_ error: Error) -> Bool
{
    let nsError = error as NSError
    return nsError.domain == "com.rileytestut.ALTAppleAPI" && nsError.code == 20
}
```

AltSign's real code is **3020** (`NSError+ALTErrors.h`), so the predicate was always
false and the provider fallback (added earlier) never ran on device. The numbers are
now in one place — `ForkKit/Support/AltSignAppleAPIErrorCodes.swift` — and both the
operation and the diagnosis rules use them; a unit test pins 3020/3021 and asserts that
`20` no longer matches.

### Why no linker stub existed for iOS

AltSign's SRP calls Apple's private `libcorecrypto` (`ccsrp_client_start_authentication`,
`ccsha256_di`, `ccpbkdf2_hmac`, `cchmac*`, `ccaes_*`). On iOS the dylib lives in the
dyld shared cache at `/usr/lib/system/libcorecrypto.dylib`, but **the iOS SDK ships no
`.tbd` stub for it** (macOS does — that is the one AltServer links). Without a stub the
`ios14` branch cannot link, which is the reason the fork had drifted onto `marketplace`
and lost SRP in the first place.

The fork now generates its own stub and links it weakly:

* `scripts/gen-corecrypto-tbd.py` reads the headers of the pinned AltSign checkout and
  writes `Dependencies/libcorecrypto-ios.tbd` (`tbd-version: 4`, install-name
  `/usr/lib/system/libcorecrypto.dylib`, targets `arm64/arm64e-ios` +
  `arm64/x86_64-ios-simulator`, ~890 symbols). `--check` fails the build when it is stale.
* `scripts/pbxproj-fork-files.py` adds
  `-weak_library $(SRCROOT)/Dependencies/libcorecrypto-ios.tbd` to
  `OTHER_LDFLAGS[sdk=iphoneos*]` and `[sdk=iphonesimulator*]` of the app target.
  Weak on purpose: a strong import would make dyld refuse to launch the app if the
  dylib were ever absent; weak keeps the app usable and lets the diagnosis explain it.

### Guards so this cannot silently regress

| Check | Fails when |
| --- | --- |
| `scripts/verify-fork-targets.sh` (step 6) | gitlink ≠ `d882f6b…` (`ios14`), `MARKETPLACE` in `AltSign/Package.swift`, `#if MARKETPLACE` in AltSign sources, stub missing/stale/unlinked |
| `scripts/gen-corecrypto-tbd.py --check` | stub out of date w.r.t. the pinned headers, or required symbols absent |
| `Tests/ForkKitTests/AppleIDDiagnosisTests.swift` | AltSign codes drift, or `isAnisetteRelated` accepts `20` / a foreign domain |
| `AltStore/Diagnostics/CorecryptoProbe.swift` | never fails the build — it reports `corecrypto.available` / `corecrypto.srpSymbols` in every diagnosis, and raises `env.corecrypto` (critical) when the symbols are missing at runtime |

### Visibility fixes (why the report was empty)

* `AuthenticationOperation` now records the sign-in failure itself
  (stage `authentication`, plus `error.domain`, `error.code`,
  `authentication.retriedWithFallback`, anisette provider evidence).
* Every report carries `fork.build` (`AltStore/Diagnostics/ForkBuildStamp.swift`), so a
  log identifies the build that produced it; bump the identifier on behavioural changes.
* Every report carries `corecrypto.available` and `corecrypto.srpSymbols`.

### How to verify on device

1. Install the build; open **Server Status → Diagnosis** — `fork.build` must read
   `2026-11-27-altsign-ios14-srp`, and `corecrypto.srpSymbols` must be `5/5 srp symbols`.
2. Sign in with the Apple ID. A wrong password must now produce *"Wrong Apple ID or
   password"* (3002) — that alone proves SRP ran, because before this fix every attempt
   died at 3020 regardless of the password.
3. If 3020 appears again, the log now shows which anisette provider produced the
   refused headers and whether the fallback was tried, instead of nothing.

---

## After sign-in works: install/refresh failures (2026-11-27, build `2026-11-27-device-udid-hardware`)

Sign-in was fixed by pinning AltSign to `ios14` and generating the libcorecrypto stub.
The next round showed login working and *installing/refreshing* failing. Root cause:
AltStore signed for upstream's `ALTDeviceID` (`00008120-001270DA119B401E`, Riley Testut's
iPhone), so Apple issued every provisioning profile for another device and installd
rejected each install with `0xE8008015`. Full analysis, fix and verification steps:
**docs/DEVICE_UDID.md**.
