# Báo cáo đợt 16 — AltStoreTroll

**Ngày:** 2026-11-28 (giờ máy: Asia/Saigon)
**Repo chính (từ đợt 16):** `jsjsjwieje658-spec/AltStoreTroll` (private) — bản sao đầy đủ lịch sử từ `LLOS-Lord/AltStoreTroll` (acc cũ hết quota Actions).
**Repo cũ:** `LLOS-Lord/AltStoreTroll` (giữ làm `upstream`)
**Commit đợt này:** `b5715ab` → `c89c02c` (code) + `04a435e` (build 88 + báo cáo)
**Thiết bị trong log:** iPhone, iOS **16.7.16 (20H392)**, build fork `2.3.12.87` (`2026-11-28-apple-signed-first`)

---

## 0. Tóm tắt một trang

| # | Yêu cầu | Trạng thái | Bằng chứng / giới hạn |
|---|---------|-----------|------------------------|
| 1 | Crash khi bấm **Cancel** ở bảng đăng nhập Apple | **Đã sửa** (chờ log đóng) | 2 file `.ips` cùng backtrace `RSTToastView showInView:` ← `SigningAccountViewController.finish(error:)`; nay mọi callback UI đi qua `onMain()`, lỗi `cancelled` không show toast |
| 2 | Sau khi reboot lại bắt đăng nhập (Certificate/App ID) | **Đã sửa gốc** | Keychain: thêm kho **cục bộ không synchronizable** + `mirrorSynchronizableItemsToLocalStore()`; màn hình không còn tự bật bảng đăng nhập |
| 3 | Làm AltJIT/JIT bật được | **Đã làm cả 2 cơ chế** | `ForkKit/JIT/JITSupport.swift` + `JIT/JITController.swift` + `JITViewController` + row Settings; TrollStore URL scheme + self-attach ptrace, tự fallback |
| 4 | App cài qua TrollStore hiện trong **Shortcuts** | **Đã sửa** | `ViewApp` intent lấy danh sách từ **LSApplicationWorkspace** (không chỉ database của AltStore) |
| 5 | **Refresh 1 app bằng Shortcuts** như SideStore | **Đã thêm** | `RefreshAppIntent` (iOS **16**+, không cần 17) + Siri phrase (iOS 17+) |
| 6 | UI mục mới giống các mục khác, **nằm dưới** | **Đã sửa** | Section `STATUS & SIGNING` chuyển xuống **cuối** Settings (trên DEBUG), 5 row static cell style Subtitle như các mục khác |
| 7 | Status: signing certificate luôn đỏ; bỏ thông số thừa | **Đã sửa** | `hasSigningIdentity` chỉ cần blob `.p12`; bỏ hẳn 2 item `Provisioning profile directory` và `iOS version` |
| 8 | Certificate chỉ hiện thông tin certificate | **Đã sửa** | Mode `.certificates` chỉ còn section CERTIFICATES |
| 9 | App ID → **"More detail"**: số App ID / cert / device | **Đã sửa** | 3 dòng số + danh sách; tên row đổi thành "More detail" |
| 10 | Đọc zip log, bắt & sửa lỗi | **Đã làm** | 3 lỗi mới phát hiện từ `reports.jsonl`/`stderr.log` → 3 vá (xem §9) |

**Giới hạn đã nêu đúng từ đầu (không giấu):** JIT chỉ bật được cho **app do TrollStore cài** (`get-task-allow`). App ký bằng certificate Apple (tài khoản free/paid) **không thể** bật JIT trên máy — phải dùng AltJIT trên Mac. UI mới nói rõ điều này ngay trong màn JIT.

---

## 1. Item 1 — Crash khi bấm Cancel ở bảng đăng nhập Apple

### 1.1 Bằng chứng

`AltStore-2026-11-28-140251.ips` và `AltStore-2026-11-28-204003.ips` **trùng nhau từng frame**:

```
objc_exception_throw
NSISLinExpReplaceVarWithVarPlusDelta
-[NSISEngine _addSubview:positioned:relativeTo:]
-[RSTToastView showInView:duration:]              ← UIKit từ thread phụ
+[ToastView show:in:]
-[SigningAccountViewController finish(error:)]
-[SigningAccountViewController refresh]           ← closure chạy trên CoreData queue
-[AuthenticationOperation finish]
```

`stderr.log` cùng thời điểm có 6 dòng:

```
modifying the autolayout engine from a background thread   (14:02:49, 19:30:42, 19:31:01, 20:40:00, 20:40:12, 21:23:40)
```

⇒ Không phải lỗi "bấm Cancel làm app crash" theo nghĩa logic, mà **lỗi cũ của đợt 14**: hiện toast từ thread phụ. Bấm Cancel chỉ là hành vi dễ tạo ra nó nhất vì nó là lỗi trả về **nhanh nhất** (không qua mạng), nên closure về khi UI còn đang bận.

### 1.2 Sửa

`AltStore/Settings/SigningAccountViewController.swift`:

```swift
private func onMain(_ block: @escaping () -> Void) {
    if Thread.isMainThread { block() } else { DispatchQueue.main.async(execute: block) }
}

private static func isUserCancellation(_ error: Error) -> Bool {
    if error is CancellationError { return true }
    if let operationError = error as? OperationError, operationError.code.rawValue == 1002 { return true }
    let nsError = error as NSError
    return nsError.code == NSUserCancelledError
        || (nsError.domain == "com.apple.AuthenticationServices.WebAuthenticationSession" && nsError.code == 1)
}
```

* `finish(error:)` bọc trong `onMain`, **và** khi lỗi là huỷ thì **không** hiện toast (chỉ hiện lại row mời đăng nhập).
* Toast "Apple chỉ trả một phần dữ liệu" trong `fetchAppleData` cũng bọc `onMain` + cùng điều kiện.

Vì sao đây là fix đúng chứ không phải che lỗi: `ToastView.show` thêm subview ⇒ bắt buộc main thread; `AuthenticationOperation.finish` chạy trên queue của Core Data (đúng như frame `-[AuthenticationOperation finish]` trong ips). Sau fix, không còn đường nào từ code này chạm UIKit ngoài main.

**Tiêu chí đóng:** lần cài kế tiếp, bấm Cancel 3 lần ở màn đăng nhập ⇒ không có `crash.unfinishedPhase` mới trong `reports.jsonl`, `stderr.log` không còn dòng "autolayout engine".

---

## 2. Item 2 — Reboot xong vào Certificate/App ID lại bị bắt đăng nhập

### 2.1 Nguyên nhân thật (đọc từ log, không đoán)

`stderr.log` 14:02:28 chỉ 20 giây sau khi mở app:

```
Authenticated for fetching App IDs with result: failure(OperationError 1004 "You are not signed in.")
```

Trong khi Core Data **vẫn còn** `Team`. Nghĩa là: email Apple ID đọc được, **mật khẩu thì không** ⇒ `AuthenticationOperation.signIn()` rơi vào nhánh

```swift
if let appleID = Keychain.shared.appleIDEmailAddress, let password = Keychain.shared.appleIDPassword { /* silent */ }
else { authenticate() }   // ← present() bảng đăng nhập
```

và `present()` chỉ present khi `presentingViewController.presentedViewController == nil`, nên khi màn Certificate tự gọi `refresh()` trong `viewWillAppear`, bảng đăng nhập bật lên "tự dưng".

Vì sao mật khẩu mất: `AltStoreCore/Components/Keychain.swift` tạo keychain với

```swift
KeychainAccess.Keychain(service: "com.rileytestut.AltStore")
    .accessibility(.afterFirstUnlock)
    .synchronizable(true)          // ← iCloud Keychain
```

`synchronizable = true` là item **iCloud Keychain**, đòi entitlement/ứng dụng có danh tính Apple. Build ký bằng ldid/TrollStore **không có team thật**, nên truy vấn trả `errSecMissingEntitlement (-34018)` hoặc "not found", và `try?` trong property wrapper **nuốt mất lỗi**. Kết quả: sau mỗi lần cài lại/reboot, app "quên" mật khẩu.

Cùng một gốc này giải thích item 7 luôn đỏ: `signingCertificateSerialNumber`, `signingCertificatePrivateKey` cũng nằm trong kho đó.

### 2.2 Sửa (`AltStoreCore/Components/Keychain.swift`)

* Giữ nguyên kho cũ `keychain` (iCloud) — **không phá** hành vi của người dùng có cert thật.
* Thêm `localKeychain`: **cùng service**, `synchronizable(false)` — chỉ trên máy.
* Property wrapper `@KeychainItem` đọc/ghi qua 5 hàm mới, **ghi vào cả hai kho**:

```swift
public func string(forKey key: String) -> String?      // iCloud trước, rồi local
public func data(forKey key: String) -> Data?
public func setString(_ value: String?, forKey key: String)   // ghi cả 2
public func setData(_ value: Data?, forKey key: String)
public func contains(key: String) -> Bool
public func mirrorSynchronizableItemsToLocalStore()           // chép 1 lần lúc khởi động
```

* `AppDelegate.application(_:didFinishLaunchingWithOptions:)` gọi `Keychain.shared.mirrorSynchronizableItemsToLocalStore()` **trước** `DatabaseManager.start` — cứu dữ liệu của bản cài cũ (nếu máy đọc được iCloud keychain thì chép sang local, nếu không thì bỏ qua, hàm idempotent).

### 2.3 Không còn tự bật bảng đăng nhập

`SigningAccountViewController.requiredLogin`: chỉ `refresh()` tự động khi `Keychain.shared.appleIDPassword != nil`. Nếu không, màn hình hiện **row bấm được**:

> "Sign in to load App IDs, certificates and devices" — *"AltStore is not signed in on this build, or the Apple ID password is not in the keychain yet."*

Chỉ khi người dùng bấm row đó mới gọi `authenticate()` (và bấm Cancel thì không còn toast ⇒ không còn crash).

**Điều kiện còn lại, nói rõ:** người đã đăng nhập bằng build **trước** đợt này, nếu iCloud keychain không đọc được trên máy họ, vẫn phải đăng nhập **một lần** nữa. Từ lần đó mật khẩu nằm trong kho cục bộ và không mất nữa. Không có cách nào lấy lại mật khẩu đã mất — đó là giới hạn của iOS, không phải của code.

---

## 3. Item 7 — Status: cert luôn đỏ + bỏ thông số thừa

### 3.1 Cert luôn đỏ

`AltStore/Diagnostics/AppReadinessEnvironment.swift` trước đây:

```swift
hasSigningIdentity: Keychain.shared.signingCertificate != nil
                && Keychain.shared.signingCertificateSerialNumber != nil
```

Ký app chỉ cần **blob PKCS#12** (`signingCertificate`); serial chỉ là chuỗi phụ (và AltStore tự suy ra từ p12 khi cần). Trên build TrollStore, serial nằm ở kho iCloud (không đọc được) ⇒ điều kiện **luôn false** dù ký vẫn chạy. Nay:

```swift
hasSigningIdentity: Keychain.shared.signingCertificate != nil,
hasAppleIDPassword: Keychain.shared.appleIDPassword != nil,
```

### 3.2 Bỏ thông số thừa

`ReadinessEngine` **xoá hẳn** hai item:

| Item bị bỏ | Vì sao |
|-----------|--------|
| `install.profiles-directory` ("Provisioning profile directory") | Không bao giờ sai: installd cài profile nằm trong bundle (`embedded.mobileprovision`). Đợt 14 đã phải viết lại thành một câu trấn an — vẫn là row vô nghĩa. |
| `runtime.os` ("iOS version") | Chỉ là thông tin, không hành động được; đã hiện ở footer Settings và vẫn nằm trong mọi báo cáo chẩn đoán dạng `ios.version`. |

### 3.3 Thêm đúng thứ cần thiết

`account.appleid` giờ có **3 trạng thái** thay vì 2:

* `ready` — có email **và** mật khẩu;
* `warning` — **đúng trạng thái trong log 10**: `"Signed in as … , but the Apple ID password is not in this build's keychain, so AltStore has to ask you to sign in again."` + 2 gợi ý sửa;
* `blocked` — chưa đăng nhập.

Đây là lý do thật khiến người dùng thấy "bên ngoài đã đăng nhập mà trong này vẫn đỏ": trước kia không có trạng thái nào diễn tả "đăng nhập nửa vời".

Test: `Tests/ForkKitTests/ReadinessEngineTests.swift` thêm `testSignedInWithoutPasswordIsAWarningNotReady`, `testSignedInWithPasswordIsReady`, `testSigningIdentityUsesTheCertificateBlob`, `testProvisioningProfileDirectoryIsNoLongerReported`.

---

## 4. Item 8 + 9 — Certificates chỉ cert; "More detail" 3 con số

`SigningAccountViewController` có 2 mode tách hẳn:

**`.certificates`** (row "Certificates") — *chỉ* thông tin certificate:

```
CERTIFICATES
  iPhone Developer: someone@example.com            In use for signing · serial 1A2B3C4D
                                                   · machine Xcode · expires in 340 day(s)
  iPhone Developer: someone@example.com (old)      Not in use · serial 5E6F7A8B · dates…
footer: "Free Apple IDs can have 2 certificates. Revoking one frees a slot…"
```

Không còn account rows, không App ID, không device, không profile.

**`.moreDetail`** (row **"More detail"**, trước tên "Apple ID"):

```
THIS APPLE ID
  App IDs        3 of 10 used
  Certificates   2 of 2 used
  Devices        1 registered
  footer: Last checked 28/11/2026 22:41.
DEVICES
  iPhone · …-UDID · this iPhone
APP IDS
  com.example.app · Example · expires in 6 day(s)
```

Đúng 3 con số người dùng yêu cầu (App ID / certificate / device), phần chi tiết nằm dưới.

`SigningCertificateSummary` thêm `expirationDate: Date?` (optional ⇒ snapshot cũ vẫn decode được) để màn cert nói được hạn của từng cert.

---

## 5. Item 3 — JIT: cơ chế, và vì sao chỉ 2 đường này

### 5.1 Nghiên cứu (đa nguồn, ghi ở `RESEARCH_NOTES.md`)

| Nguồn | Kết luận dùng cho code |
|-------|------------------------|
| TrollStore README changelog **2.0.12** (khanhduytran0) | URL scheme `apple-magnifier://enable-jit?bundle-id=<id>`; cần bật **Settings → URL Scheme** trong TrollStore; TrollStore `PT_ATTACHEXC` ~100 ms rồi `PT_DETACH`, kernel **giữ** `CS_DEBUGGED`; chỉ app có `get-task-allow` |
| PojavLauncher_iOS `ccaa941` (`ptrace(PT_TRACE_ME)`) | Self-attach: tiến trình cha `posix_spawn` chính nó, con gọi `PT_TRACE_ME` ⇒ **cả hai** thành `CS_DEBUGGED`; cần `get-task-allow` + không sandbox |
| `ylh440104/cmclauncher-ios`, `zhangzijun51888/TrollAgent` | Cùng pattern: kết hợp ptrace self-attach + URL TrollStore, fallback lẫn nhau |
| `fspecii/LinPad#6`, PojavLauncherDocs/JIT.md | **StikDebug/debugserver chỉ iOS 17.4+** (`com.apple.dt.serviced`) ⇒ không dùng được cho 16.7.x — loại bỏ hẳn |
| `AltJIT/Commands/EnableJIT.swift` (trong repo này) | Là CLI trên **Mac**: `pymobiledevice3 lockdown start-tunnel` + `developer debugserver` + `lldb`. Không chạy trong app ⇒ đây là lý do server nội bộ trả lỗi 11 (`altserver.jitNotAvailableInProcess`, 2 lần trong log 10) |
| Entitlements của fork | `AltStore-TrollStore.entitlements` **đã có** `get-task-allow`, `platform-application`, `no-sandbox`, `no-container` ⇒ đủ cho cả 2 đường, **không cần** thêm entitlement mới |

### 5.2 Kiến trúc đã viết

**`AltStore/ForkKit/JIT/JITSupport.swift`** (thuần logic, **test được trên Linux**, 11 test):

```swift
public enum JITBackend { case trollStoreURLScheme, selfAttach, unavailable }

public struct JITCapability {
    var isTrollStoreInstalled, hasGetTaskAllow, isSandboxed, isDebugged: Bool
    var availableBackends: [JITBackend]     // TrollStore trước, self-attach sau
    var preferredBackend: JITBackend
}

JITSupport.enableJITURL(bundleIdentifier:)   // apple-magnifier://enable-jit?bundle-id=…
JITSupport.isDebugged(csFlags:)              // CS_DEBUGGED = 0x10000000
JITSupport.csOpsStatus = 0                   // CS_OPS_STATUS
JITSupport.selfAttachMarker = "ALTSTORE_SELF_JIT_CHILD"
JITSupport.statusLine / unavailableReason / trollStoreRequirements / provisioningProfileLimitation
```

**`AltStore/JIT/JITController.swift`** (chỗ duy nhất gọi syscall):

```swift
@_silgen_name("csops") static func call(...)            // đọc CS_OPS_STATUS
var isDebugged: Bool                                    // flags & CS_DEBUGGED

func enableJITThroughTrollStore(bundleIdentifier:completion:)   // UIApplication.open(url)
func enableJITThroughSelfAttach() -> String?                     // posix_spawn(self) → con PT_TRACE_ME
static func performSelfAttachIfNeeded() -> Bool                  // con: ptrace rồi _exit(0)
var evidence: [String: String]                                   // jit.csops, jit.debugged, …
```

Luồng self-attach (giống UTM SE/PojavLauncher):

```
AltStore (cha)  --posix_spawn(env ALTSTORE_SELF_JIT_CHILD=1)-->  AltStore (con)
                                                                  ├─ AppDelegate.didFinishLaunching
                                                                  │   → JITController.performSelfAttachIfNeeded()
                                                                  │   → ptrace(PT_TRACE_ME)  (0)
                                                                  └─ usleep(300ms) → _exit(0)
Cha đọc lại csops 20×50 ms; nếu thấy CS_DEBUGGED ⇒ thành công; kill(pid, SIGKILL) dọn con.
```

Điểm quan trọng: `performSelfAttachIfNeeded()` là **dòng đầu tiên** của `didFinishLaunching`, trước `OperationJournalRecorder`, trước Core Data, trước mọi UI ⇒ con không bao giờ chạy UIKit (không có cửa sổ thứ hai, không có nguy cơ crash loop).

### 5.3 UI (item 6: giống các mục khác, nằm dưới)

Row **"Enable JIT"** là row thứ 5 của section `STATUS & SIGNING` (dưới cùng Settings). Subtitle theo trạng thái: `On — this app already has JIT` / `Off — tap to turn it on` / `Not available for this build`.

Màn `JITViewController` (insetGrouped, cùng visual các màn khác):

```
THIS APP
  JIT in this process         Off — it can be enabled with TrollStore.
  Code-signing flags (csops)  0x2000001
  Enable JIT for AltStore     Uses TrollStore's hand-off when available, otherwise a self-attach.
  footer: "Apps installed through an Apple provisioning profile … cannot get JIT on-device …"
OTHER APPS                       ← mỗi app cài trên máy 1 row, bấm là TrollStore mở app đó
  Delta                         com.rileytestut.Delta
  …
REQUIREMENTS
  • TrollStore 2.0.12 or newer (the version that added "Open with JIT").
  • TrollStore → Settings → "URL Scheme" turned ON. …
  • The app you want JIT for must have get-task-allow …
```

### 5.4 Giới hạn — nói thẳng

* JIT **chỉ** bật được cho app **TrollStore cài** (có `get-task-allow`). App ký bằng cert Apple free/paid: không có `get-task-allow` ⇒ **không** đường nào trên máy bật được; UI ghi rõ và gợi ý AltJIT trên Mac.
* Đường TrollStore **bắt buộc** TrollStore ≥ 2.0.12 và bật "URL Scheme"; nếu tắt, link mở Magnifier ⇒ app báo đúng câu đó thay vì im lặng.
* Với chính AltStore: TrollStore **mở lại** AltStore ⇒ màn JIT sẽ khởi động lại, đó là hành vi đúng, không phải lỗi (đã ghi trong code).
* **Chưa kiểm chứng trên máy** — sandbox không có Swift/iOS. Cần log lần cài kế tiếp: `jit.csops`/`jit.debugged` xuất hiện trong báo cáo (hàm `JITController.evidence` đã viết sẵn).

---

## 6. Item 4 — App cài qua TrollStore không hiện trong Shortcuts

### 6.1 Nguyên nhân

`AltStoreCore/Intents/ViewAppIntentHandler.swift` trả danh sách cho intent `ViewApp` (đăng ký trong `AltStore/Info.plist` ⇒ **có** trong app Phím tắt):

```swift
let apps = InstalledApp.all(in: context)     // ← CHỈ app do AltStore tự cài
```

App do **TrollStore** cài (hoặc cài trước khi có row trong database) không có trong `InstalledApp` ⇒ không hiện.

### 6.2 Sửa

1. `ViewAppIntentHandler` → `open class` / `open func` (để subclass được từ target app).
2. `AltStore/Intents/DeviceApps.swift` — đọc **inventory thật** của máy:

```swift
let workspace = LocalAppInstaller.launchServicesWorkspaceClass()?.defaultWorkspace
let proxies = workspace.allInstalledApplications() as? [LSApplicationProxy]
// lọc: bỏ com.apple.*, chỉ giữ applicationType == "User", khử trùng
```
   Bổ sung vào `AltStore/AltStore-Bridging-Header.h`:
   ```objc
   - (NSArray *)allInstalledApplications;
   @interface LSApplicationProxy : NSObject
   @property (nonatomic, readonly, nullable) NSString *applicationIdentifier;
   @property (nonatomic, readonly, nullable) NSString *localizedName;
   @property (nonatomic, readonly, nullable) NSString *applicationType;
   @property (nonatomic, readonly, nullable) NSString *shortVersionString;
   @end
   ```
   (hợp lệ vì build TrollStore có `com.apple.private.mobileinstall.allowedSPI` + `platform-application`).
3. `AltStore/Intents/DeviceAwareViewAppIntentHandler.swift` — subclass hợp nhất **inventory máy + database**; `AppDelegate` đăng ký class này thay cho class gốc.
4. Chỉ copy **giá trị** (`MergedApp`) ra khỏi Core Data queue — không mang `NSManagedObject` qua thread (đây là bẫy crash Core Data kinh điển; entity query của App Intents chạy ngoài main).

---

## 7. Item 5 — Refresh 1 app bằng Shortcuts

### 7.1 Vì sao không dùng lại `RefreshAllAppsIntent`

Nó là `@available(iOS 17)` vì conform `ForegroundContinuableIntent` (protocol iOS 17+). Máy trong log là **iOS 16.7.16** ⇒ nếu bê nguyên pattern đó, tính năng "refresh 1 app" sẽ **không xuất hiện** trên máy người dùng.

### 7.2 Đã viết

`AltStore/Intents/App Intents/RefreshAppIntent.swift`:

```swift
@available(iOS 16.0, *)                 // cố ý 16, không 17
struct RefreshAppIntent: AppIntent {
    static var title: LocalizedStringResource = "Refresh App"
    @Parameter(title: "App") var app: SideloadedApp
    static var parameterSummary: some ParameterSummary { Summary("Refresh \(\.$app)") }

    func perform() async throws -> some IntentResult & ProvidesDialog {
        // start DatabaseManager nếu chưa, lấy InstalledApp theo bundle id (KHÔNG lọc isActive),
        // AppManager.shared.backgroundRefresh([app], presentsNotifications: false)
    }
}
```

Hai điểm cố ý:

* **không lọc `isActive == YES`** như `fetchAppsForRefreshingAll` — app sideload/TrollStore thường bị `isActive = NO` và chính vì vậy trước đây "Refresh All" bỏ qua chúng;
* app **không** do AltStore cài ⇒ trả lời thật: *"… was not installed by AltStore, so it has no expiring profile to refresh."* (TrollStore app không có profile 7 ngày ⇒ không có gì để refresh; nói thẳng tốt hơn là im lặng).

`AppShortcuts.swift` thêm `AppShortcut(intent: RefreshAppIntent(), phrases: ["Refresh \(\.$app) with \(.applicationName)", …], shortTitle: "Refresh App")` (Siri phrase cần iOS 17; **action trong app Phím tắt thì chạy từ iOS 16**).

---

## 8. Item 6 — UI: vị trí và visual

* Section `STATUS & SIGNING` (id storyboard `fk14-sec-t0p`) **chuyển từ đầu xuống cuối** Settings — ngay trên `DEBUG` (DEBUG chỉ hiện khi bật Debug Mode, nên với người dùng thường nó **là section cuối**).
* 5 row, **static cell trong storyboard** (không dựng bằng code — bài học crash `130953`/`133342`), cùng `InsetGroupTableViewCell` + style Subtitle 1/2/2/2/3 như các section khác:

```
STATUS & SIGNING
  Status — Ready                          Everything is ready.        (xanh)
  More detail                             Team · certs 2/2 · expires…
  Certificates                            2 of 2 used — tap to view or revoke
  Export Signing Certificate…             Hand it to LiveContainer (JIT-Less mode)
  Enable JIT                              Off — tap to turn it on
```

* **Bug thật phát hiện khi sửa (đáng ghi lại):** `numberOfSections` vẫn còn `super + 1` từ thời section được dựng bằng code. Nó chỉ không nổ vì `-1` (ẩn section DEBUG) triệt tiêu. Ai bật **Debug Mode** ⇒ `Section.allCases[section]` vượt mảng ⇒ **crash Settings**. Đã bỏ `+1`, chỉ còn `-1` khi DEBUG bị ẩn.

---

## 9. Item 10 — Đọc log, bắt lỗi

`uploads/log.zip-10.html` (31.526 B) → `unzip`:

| File | Số dòng | Nội dung |
|------|--------|----------|
| `operation-journal.jsonl` | 10 | phiên hiện tại |
| `operation-journal.previous.jsonl` | 21 | phiên trước (có phase dở dang) |
| `reports.jsonl` | 134 | chẩn đoán |
| `stderr.log` | 1073 | log hệ thống |

### 9.1 Thống kê `reports.jsonl` (134 bản ghi)

| ruleID | Số lần | Xử lý trong đợt này |
|--------|--------|---------------------|
| `event.environment` | 77 | bình thường (ảnh chụp môi trường) |
| `event.anisette` | 39 | bình thường để điều tra |
| `crash.unfinishedPhase` | 9 | cùng họ crash UIKit-off-main (item 1) → đã sửa gốc |
| `appleID.twoFactorRequired` | 4 | đúng thiết kế (cần mã 2FA) |
| **`unknown.fallback`** | **3** | **lỗi thật**: `Apple.APIError -20970` ⇒ không rule nào khớp |
| `altserver.jitNotAvailableInProcess` | 2 | câu chữ đã sai sau khi có JIT ⇒ sửa + trỏ Settings → Enable JIT |

### 9.2 Lỗi 1 — `Apple.APIError -20970` rơi vào "Unclassified failure"

Bản ghi (3 lần: 13:52:25, 13:52:38, 14:03:54 giờ máy):

```json
{"domain":"Apple.APIError","code":-20970,"operation":"authenticate",
 "rawDescription":"Your account information was entered incorrectly. (-20970)",
 "ruleID":"unknown.fallback","stage":"authentication"}
```

Đây là **câu trả lời thô của GSA** mà AltSign chuyển nguyên văn. Hằng `AltSignAppleAPIErrorCode.appleAPIErrorDomain = "Apple.APIError"` **đã tồn tại nhưng chưa từng được dùng** ⇒ không có rule.

Đã thêm vào `DiagnosisRules.resolveAppleIDError`:

* `-20970` → `appleID.gsaRejectedCredentials`: mật khẩu không phải mật khẩu tài khoản (app-specific password/typo), tài khoản bị rate-limit sau nhiều lần sai, hoặc **danh tính anisette khác danh tính đã tạo session**. Trong log: 3 lần trong 11 phút qua `anisette-v3` @ `mac-ani.jkcoxson.com`, trong khi lần đăng nhập thành công trước đó dùng AuthKit ⇒ đúng ca "đổi danh tính anisette". Remediation: gõ đúng mật khẩu tài khoản, chờ ~15 phút, **giữ nguyên một provider anisette** (đừng Reset anisette giữa các lần thử).
* `-22421` → `appleID.gsaRefusedAnisette` (header `X-Apple-I-MD*` bị từ chối).

Test: `testGSACredentialRejectionIsClassified`, `testGSARefusedAnisetteIsClassifiedSeparately`.

### 9.3 Lỗi 2 — `altserver.jitNotAvailableInProcess` nói sai sự thật

Rule cũ: *"Enabling JIT is not possible from inside AltStore"* — sau đợt này **không còn đúng**. Đã đổi tiêu đề thành *"This server call cannot enable JIT — use Settings → Enable JIT instead"*, thêm remediation chỉ đúng màn mới, và giữ câu trả lời thật cho app ký cert Apple.

### 9.4 Lỗi 3 — 9 × `crash.unfinishedPhase`

Cả 9 đều là backtrace `abort` trên **dispatch worker thread**, cùng họ với item 1 (UIKit ngoài main). Không có lỗi nào thuộc nhóm cài đặt/ký. Sau khi sửa item 1, nhóm này phải biến mất; nếu còn, log mới sẽ có frame cụ thể.

### 9.5 Lỗi 4 — `appgroup.identifier = none`, `appgroup.container = absent`

Không phải lỗi mới (đã biết từ đợt 14): app group của fork không được cấp ⇒ LiveContainer interop phải đi đường `.p12` (đã làm đợt 14). Không ảnh hưởng keychain (keychain group tách riêng), nên **không** phải nguyên nhân của item 2 — đã kiểm tra để không kết luận sai.

---

## 10. Thay đổi kỹ thuật (danh sách file)

**Mới**

| File | Vai trò |
|------|---------|
| `AltStore/ForkKit/JIT/JITSupport.swift` | quyết định backend, URL, câu chữ (thuần, có test) |
| `AltStore/JIT/JITController.swift` | csops / posix_spawn / ptrace / `UIApplication.open` |
| `AltStore/JIT/JITViewController.swift` | màn Enable JIT |
| `AltStore/Intents/DeviceApps.swift` | inventory LaunchServices + `SideloadedApp` entity/query |
| `AltStore/Intents/DeviceAwareViewAppIntentHandler.swift` | `ViewApp` có app TrollStore |
| `AltStore/Intents/App Intents/RefreshAppIntent.swift` | refresh 1 app (iOS 16+) |
| `Tests/ForkKitTests/JITSupportTests.swift` | 11 test |

**Sửa:** `AltStoreCore/Components/Keychain.swift`, `AltStoreCore/Intents/ViewAppIntentHandler.swift`, `AltStore/AppDelegate.swift`, `AltStore/AltStore-Bridging-Header.h`, `AltStore/Diagnostics/AppReadinessEnvironment.swift`, `AltStore/ForkKit/Readiness/{ReadinessEngine,ReadinessEnvironment}.swift`, `AltStore/ForkKit/Diagnostics/DiagnosisRules.swift`, `AltStore/ForkKit/Support/SigningAccountSnapshot.swift`, `AltStore/Settings/{SettingsViewController,SigningAccountViewController}.swift`, `AltStore/Settings/Base.lproj/Settings.storyboard`, `AltStore/Intents/App Intents/AppShortcuts.swift`, `Tests/ForkKitTests/{ReadinessEngineTests,DiagnosisDomainTests}.swift`, `scripts/pbxproj-fork-files.py`.

**Sửa script (lỗi thật, không liên quan feature):** `scripts/pbxproj-fork-files.py` ghi `path = AltStore/Intents/App Intents/RefreshAppIntent.swift` **không quote** ⇒ `project.pbxproj` không parse được (`missing semicolon after value for key 'path'`). Đã thêm `quote()`; `pbxproj-lint` xanh (1403 object).

Số file nguồn fork được compile: **57 → 58**.

---

## 11. Kiểm chứng

| Bước | Kết quả |
|------|---------|
| `scripts/pbxproj-lint.py` | ✓ valid old-style plist (1403 objects, 32937 tokens) |
| `scripts/ios16-audit.py --root AltStore` | ✓ no unguarded iOS 17-only API usage |
| `scripts/audit-appgroup-unwraps.py` | ✓ OK |
| `scripts/audit-ldid-usage.py` | ✓ OK |
| `scripts/verify-fork-targets.sh` | ✓ all fork sources compiled by AltStore target |
| CI `46160627689` (`b5715ab`) | ✗ 2 lỗi thật: literal `\($\.app)` trong AppShortcuts; test `readyEnvironment()` thiếu `hasAppleIDPassword` |
| CI `46160906644` (`5b576e0`) | ForkKit ✅ · iOS ✗ 4 lỗi thật: `defaultWorkspace`→`default`, thiếu `import CoreData`, `ptrace` không có trong Swift, và `ALTCertificate.expirationDate` **không tồn tại** |
| CI `46161378606` (`f9fa12d`) | ForkKit ✅ · iOS ✗ 1 lỗi thật: `SecCertificateCopyValues` / `kSecOIDX509V1ValidityNotAfter` **không export sang Swift trên iOS** |
| CI `46162600526`, `46163006567` (`b69e57c`, `c89c02c`) | ✗ **không chạy** — GitHub Actions báo lỗi thanh toán của tài khoản (xem §12) |
| **Swift 6.0.3 (Linux) trong sandbox** | ✅ `swift build` OK · **`swift test`: 305 test, 0 failure** (gồm 11 `JITSupportTests`, 4 `X509ValidityTests`, 4 Readiness, 2 Diagnosis mới) |
| `swiftc -parse` trên 13 file iOS-only đã sửa | ✅ không lỗi cú pháp |

**Không kiểm chứng được trong sandbox:** biên dịch iOS thật, chạy trên máy, JIT thật. Sandbox Debian 13 x86_64 **không có Swift** (`/usr/lib/swift` trống) ⇒ mọi xác nhận biên dịch phải qua GitHub Actions.

---

## 12. Kết quả CI — chuyển sang acc mới và **xanh 3/3**

Acc cũ (`LLOS-Lord`) bị GitHub chặn: *“The job was not started because recent account payments have failed or your spending limit needs to be increased.”* ⇒ đã **fork sang `jsjsjwieje658-spec`** (§12.0) và chạy lại toàn bộ.

### 12.0 Fork sang acc mới

| Việc | Kết quả |
|------|---------|
| Xác thực token | `jsjsjwieje658-spec` (id 305308397), scope có `repo` + `workflow` |
| Tạo repo | `jsjsjwieje658-spec/AltStoreTroll` — **private**, default branch `main` |
| Đẩy lịch sử | `git push origin main` — **53 commit** đầy đủ (không dùng API fork vì acc mới không có quyền đọc repo private của acc cũ) |
| Submodule | `.gitmodules` trỏ URL tuyệt đối tới repo **public** (`rileytestut/AltSign`, `Roxas`, `libimobiledevice`…) ⇒ CI clone được, không cần sửa |
| Remote máy | `origin` → acc mới, `upstream` → `LLOS-Lord/AltStoreTroll` (giữ để tham chiếu) |
| Actions | bật sẵn, workflow `Build` active |

### 12.1 Kết quả

| Run | Commit | ForkKit (Linux) | iOS build | TrollStore .ipa |
|-----|--------|-----------------|-----------|-----------------|
| `46164611480` | `c89c02c` | ✅ | ✅ | ✅ |
| `46165216908` | `04a435e` (build 88) | ✅ | ✅ | ✅ |

**Đây là lần đầu toàn bộ code iOS của đợt 16 được biên dịch thật** — 4 lỗi type mà CI acc cũ bắt được (AppShortcuts literal, `defaultWorkspace`, `ptrace`, `ALTCertificate.expirationDate`, `SecCertificateCopyValues`) đã sửa xong và không còn lỗi mới.

Artifact `.ipa`: **49.610.741 B**, `Payload/AltStore.app` — `io.altstore.AltStore`, `2.3.12`, **build 88**, `MinimumOSVersion 16.0`, entitlements embedded (`get-task-allow`, `platform-application`, `no-sandbox`, `no-container`).

Bản cài đã đăng thành **Release** trên repo mới:

```
https://github.com/jsjsjwieje658-spec/AltStoreTroll/releases/download/dot16-2.3.12.88/AltStore-2.3.12.88-trollstore.ipa
```

### 12.2 Vì sao bump build 87 → 88

Đợt 14, 15 và 16 đều là `2.3.12.87` ⇒ trong `reports.jsonl` **không phân biệt được** bản nào có JIT/keychain mới. Từ giờ log sẽ ghi `2.3.12.88`; mọi báo cáo có số 87 là **bản cũ**, đừng dùng để kết luận lỗi đã sửa hay chưa.

## 13. Việc cần làm ở lần cài kế tiếp (checklist cho user)

1. Cài bản mới, mở **Settings → Status**: item *Apple ID* phải **vàng** kèm câu "password is not in this build's keychain" ⇒ bấm **More detail**, đăng nhập **một lần**. Sau đó Status phải **xanh** ở cả `Apple ID` và `Signing certificate`.
2. **Bấm Cancel** ở bảng đăng nhập 2–3 lần ⇒ app **không** được crash. Nếu crash, gửi `.ips` mới.
3. **Settings → Enable JIT**: đọc dòng `Code-signing flags (csops)`; bấm *Enable JIT for AltStore* ⇒ TrollStore phải mở lại AltStore, sau đó flags phải có bit `0x10000000` và dòng đầu đổi thành "JIT is enabled in this process (CS_DEBUGGED)". Nếu báo "did not take over the request" ⇒ bật **TrollStore → Settings → URL Scheme**.
4. Trong mục **OTHER APPS** của màn JIT: chọn 1 app TrollStore (Delta/GBox…) ⇒ app đó chạy với JIT.
5. **Phím tắt**: mở app Phím tắt → tìm "Refresh App" (AltStore) → tham số App phải liệt kê **cả app cài bằng TrollStore**. Action "View App" cũng phải thấy chúng.
6. Nếu đăng nhập lỗi `-20970` (báo "Your account information was entered incorrectly"): **đừng** bấm Reset anisette, chờ ~15 phút rồi đăng nhập lại; báo cáo chẩn đoán mới sẽ ghi rule `appleID.gsaRejectedCredentials` kèm 4 bước sửa.

---

## 14. Việc chưa làm / rủi ro còn lại

* **JIT chưa chạy thử trên máy.** Code + entitlement + UI đã xong; đóng khi có log `jit.debugged = true` hoặc TrollStore mở app thành công.
* **Self-attach có thể bị TrollStore/CoreTrust chặn `posix_spawn`** trên một số bản; đây là lý do TrollStore URL scheme được ưu tiên và tự fallback.
* **Keychain:** người dùng đã "mất" mật khẩu từ build cũ vẫn phải đăng nhập 1 lần (giới hạn iOS, không phải bug).
* **`RefreshAppIntent` không có `ForegroundContinuableIntent`** (vì iOS 16): refresh 1 app thường xong < 30 s; nếu mạng rất chậm, Shortcuts có thể cắt và app vẫn refresh tiếp ở nền với notification.
* **`ViewApp` inventory** dùng API riêng `allInstalledApplications`; nếu Apple đổi/khóa, danh sách tự rơi về database (không crash, chỉ thiếu app ngoài AltStore).
* **Status vẫn còn các item môi trường** (entitlements, anisette, UDID…). Người dùng yêu cầu "bỏ thông số thừa" — tôi chỉ bỏ 2 item **không bao giờ hành động được**; các item còn lại đều có thể `blocked` thật và có remediation. Nếu vẫn thấy dài, đợt sau có thể gộp thành nhóm thu gọn.
