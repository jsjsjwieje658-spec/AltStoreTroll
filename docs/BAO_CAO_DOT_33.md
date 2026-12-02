# BÁO CÁO ĐỢT 33 — Crash lúc mở app (SIGABRT sau 2,1 giây)

Ngày: 2026-12-02. Nguồn: `AltStore-2026-12-02-115855.ips.json` do user gửi.

---

## Phần A — Sự thật đọc được từ crash report

| Trường | Giá trị |
|---|---|
| App | AltStore 2.3.12 (build 101) |
| Thiết bị | **iPhone10,5** (iPhone 8 Plus, A11) |
| iOS | **16.7.16 (20H392)** |
| Exception | `EXC_CRASH` / **SIGABRT**, `abort() called` |
| Mở app → crash | **2,138 giây** |
| Team chữ ký | **SXZRE8S42M** |
| Cờ chữ ký | `0x22002305` |

Giải mã `codeSigningFlags`: có `CS_VALID`, `CS_GET_TASK_ALLOW`, `CS_HARD`, `CS_KILL`,
`CS_REQUIRE_LV`, `CS_SIGNED`. **Không** có `CS_PLATFORM_BINARY`, `CS_DEBUGGED`,
`CS_ENTITLEMENTS_VALIDATED`, `CS_INSTALLER`.

⇒ Đây là **bản sideload ký lại bằng chứng chỉ dev (kiểu ESign/SideStore)**, **không phải
TrollStore**. Điều này quyết định toàn bộ nguyên nhân.

## Phần B — Chuỗi gọi gây crash

Thread gây lỗi (thread 2), đọc từ trong ra:

```
__pthread_kill ← pthread_kill ← abort ← abort_message
  ← demangling_terminate_handler ← _objc_terminate ← std::terminate
  ← _dispatch_client_callout ← _dispatch_once_callout
  ← CloudKit (4 frame)
  ← AltStore: "one-time initialization function for shared"
  ← _dispatch_once_callout
  ← AltStore: closure #1 … FetchSourceOperation.updateFediverseMetadata
```

`lastExceptionBacktrace` cho thấy đỉnh là **`objc_exception_throw`** — tức một
**Objective-C exception**, không phải lỗi Swift.

Ba thread khác (6, 8, 9) đều đứng ở `_dispatch_once_wait`, tại
`closure #2 / #3 / #4 … updateFediverseMetadata`.

**Đối chiếu mã nguồn — khớp tuyệt đối.** `FetchSourceOperation.updateFediverseMetadata`
có đúng **4 `async let`**, mỗi cái chạm `iCloudAPI.shared`:

```swift
async let sourceRecord      = iCloudAPI.shared.fetchSource(id: sourceID)        // closure #1
async let newsItemRecords   = iCloudAPI.shared.fetchNewsItems(for: source)      // closure #2
async let appRecords        = iCloudAPI.shared.fetchApps(for: source)           // closure #3
async let appVersionRecords = iCloudAPI.shared.fetchAppVersions(for: source)    // closure #4
```

Closure #1 chạy initializer của `shared` và chết; #2/#3/#4 kẹt chờ chính `dispatch_once` đó.
Tên symbol trong crash report **không phải** nhiễu symbolication — nó đúng từng chữ.

## Phần C — Nguyên nhân gốc

`AltStore/Fediverse/iCloudAPI.swift` (code upstream, không phải code fork thêm):

```swift
final class iCloudAPI {
    static let shared = iCloudAPI()
    private let sourcesContainer  = CKContainer(identifier: "iCloud.io.altstore.AltStore.Sources")
    private let mastodonContainer = CKContainer(identifier: "iCloud.io.altstore.AltStore.Mastodon")
}
```

Hai container là **stored property** ⇒ được tạo **bên trong `dispatch_once`** của
`static let shared`, ngay lần chạm đầu tiên.

`CKContainer(identifier:)` **ném Objective-C exception khi binary không có entitlement
iCloud**. Swift `do/catch` **không bắt được** ObjC exception. Exception thoát khỏi
`dispatch_once` ⇒ `_objc_terminate` ⇒ `std::terminate` ⇒ `abort()`.

Bản ký lại bằng team SXZRE8S42M **không thể** mang container `iCloud.io.altstore.AltStore.*`
(chúng thuộc team Apple Developer của AltStore). ESign/profile khác team sẽ tước các
entitlement này. Vì vậy lần refresh source đầu tiên sau khi mở app là app chết.

`do { … } catch` có sẵn trong `updateFediverseMetadata` **không hề có cơ hội chạy**.

### Đối chiếu nguồn độc lập (3 nguồn)

1. [jianshu.com/p/72d1b39c6b62](https://www.jianshu.com/p/72d1b39c6b62) — IPA cài qua
   monkeydev: `uncaught exception 'CKException', reason: 'The application is missing
   required entitlement com.apple.developer.icloud-services'`, từ `containerWithIdentifier:`.
2. [doublegate/RustyNES#578](https://github.com/doublegate/RustyNES/pull/578) —
   "Without the container entitlement, `CKContainer.default()` throws an uncatchable
   CKException, and `CKContainer(identifier:)` traps too (measured)."
3. [shivams07/nomi-ios#65](https://github.com/shivams07/nomi-ios/pull/65) —
   "Constructing a CKContainer in a process without the iCloud entitlement raises an
   uncatchable ObjC exception."

Nguồn 2 còn đo được: trên OS mới hơn nó **trap cứng (`brk`)** chứ không throw — nghĩa là
`@try/@catch` **cũng không cứu được**. Đây là lý do thiết kế phải có **2 lớp**.

## Phần D — Cách sửa

### Lớp 1 (chính): không gọi CloudKit khi không được phép
`AltStore/ForkKit/Support/CloudKitAvailability.swift` — logic thuần, test trên Linux.
Đọc 2 entitlement `com.apple.developer.icloud-services` và
`com.apple.developer.icloud-container-identifiers`; chỉ cho tạo container khi **cả hai**
đều hợp lệ và chứa đúng identifier.

**Fail closed**: không đọc được entitlement ⇒ từ chối, nhưng ghi rõ là
`entitlementsUnreadable` (chưa biết) chứ **không** khẳng định là "build thiếu entitlement".
Mất metadata Fediverse là chuyện nhỏ; mất cả app lúc mở là chuyện lớn.

### Lớp 2: `@try/@catch` Objective-C
`AltStore/Fediverse/ALTObjCExceptionGuard.{h,m}` — cùng ý tưởng với `LdidCallGuard`
(vốn chắn C++ exception của ldid), nhưng chắn ObjC exception. Dùng cho các phiên bản
CloudKit *throw* thay vì *trap*.

### `iCloudAPI` không còn chạm CloudKit trong initializer
Container thành **lazy + cache**, resolve qua `container(_:) throws -> CKContainer`.
Hỏng thì **throw lỗi Swift bình thường** (`iCloudAPIError`) để `do/catch` của caller xử lý.

### Không biến crash thành treo — đã kiểm tra
`updateFediverseMetadata` có `catch { completion(.failure(error)) }`, và caller
(`FetchSourceOperation` dòng ~182) log lỗi rồi vẫn `finish(.success(source))`.
⇒ Refresh source **hoàn tất bình thường**, chỉ thiếu metadata Fediverse.

### Chẩn đoán
Ghi **một** event vào Diagnosis Log mỗi container mỗi lần chạy (không spam), kèm evidence
`cloudkit.verdict / services / containers`, phân biệt `<unreadable>` với rỗng.

### Chống tái diễn
`scripts/audit-cloudkit-usage.py`: mọi `CKContainer(` phải nằm sau
`ALTObjCExceptionGuard.catchingBlock` và chỉ trong `iCloudAPI.container(_:)`; cấm stored
property/global initializer. Nối vào CI, **không `|| true`**.
Đã kiểm chứng bằng cách tái tạo đúng dạng bug: script báo 2 lỗi, exit 1; restore thì pass.

## Phần E — Kiểm chứng

### ĐÃ KIỂM CHỨNG trong sandbox
- Swift 6.0.3: `swift test --parallel` → **437 test pass, exit 0** (thêm 14 test CloudKit).
- `pbxproj-fork-files.py --verify`: **85 fork file**; lint plist hợp lệ (1460 object).
- `app-bridge-typecheck.py`, `ios16-audit`, `audit-appgroup-unwraps`, `audit-ldid-usage`,
  `audit-cloudkit-usage`, `kernel-exploit-check`, `verify-fork-targets.sh`: **OK hết**.
- `swiftc -parse` sạch cho các file sửa.
- Test đối chiếu **entitlements thật**: cả `AltStore.entitlements` và
  `AltStore-TrollStore.entitlements` đều liệt kê đúng 2 container + CloudKit ⇒ bản ký đúng
  vẫn chạy Fediverse bình thường.
- Chuỗi `completion` khi throw đã đọc mã xác nhận không treo.

### CHƯA KIỂM CHỨNG
- **Chưa chạy trên iOS thật.** Chưa thể tuyên bố "đã hết crash trên máy" cho tới khi user
  cài bản mới và xác nhận.
- **Không so được UUID** với artifact CI để xác định crash thuộc build nào: PAT và
  `.cache` đã bị snapshot loại khỏi workspace. Tuy nhiên code gây crash
  (`iCloudAPI.swift`, `FetchSourceOperation.swift`) là **upstream, không bị các commit
  đợt 30–32 đụng tới**, nên crash này **không do code fork thêm gây ra**.
- Hành vi CloudKit trên bản TrollStore fakesign (entitlement có nhưng container khác team)
  chỉ mới suy luận: khi đó gate cho qua, CloudKit có thể trả lỗi Swift lúc fetch — đã được
  `do/catch` xử lý, không crash.

## Phần F — Việc user cần làm

Cài bản build mới. Fediverse (Mastodon/Bluesky metadata) sẽ **tắt** trên bản ký lại bằng
team khác — đó là giới hạn của chữ ký, không phải lỗi. **Cài app và refresh vẫn hoạt động.**
Nếu vẫn crash, gửi file `.ips` mới: lần này Diagnosis Log sẽ có mục `cloudkit.*` để đối chiếu.

---

## Phần G — Diễn biến CI và lỗi biên dịch đã sửa

### Lần 1 — run `46816118671` (commit `da67705`): FAILURE

| Job | Kết quả |
|---|---|
| ForkKit tests (Linux) — 437 test + app-bridge typecheck | success |
| iOS build — Static fork checks (gồm `audit-cloudkit-usage`) | success |
| iOS build — Build AltStore (iOS Simulator) | **failure** |
| TrollStore .ipa | skipped |

Lỗi **duy nhất**:

```
AltStore/Fediverse/iCloudAPI.swift:88:45: error:
  'catchingBlock' has been renamed to 'catching(_:)'
note: 'catchingBlock' was obsoleted in Swift 3
  open class func catchingBlock(_ block: (() -> Any?)? = nil) -> ALTObjCExceptionGuardResult
```

**Phân tích (trước khi sửa).** Đây là luật **"omit needless words"** của bộ nhập khẩu
Objective-C → Swift (Swift 3): khi phần cuối tên selector trùng với *loại* của tham số,
bộ nhập khẩu cắt từ đó đi. Tham số là một **block**, nên hậu tố `Block` bị cắt:
`catchingBlock:` → `catching(_:)`. Tên cũ bị đánh dấu **obsoleted in Swift 3** ⇒ lỗi cứng,
không phải warning.

Đây **không phải** lỗi logic của bản sửa crash: cơ chế 2 lớp vẫn đúng. Chỉ là **tên Swift
của một method ObjC** bị dịch khác dự đoán. Đáng chú ý: compiler không báo lỗi/warning nào
khác ở các file mới ⇒ phần `guarded.value as? CKContainer`, `.didThrow`, `.exceptionName`
đều nhập khẩu đúng như thiết kế.

**Vì sao sandbox không bắt được:** Linux không có Foundation/ObjC runtime nên không thể
biên dịch `.m` hay kiểm tra việc nhập khẩu tên ObjC → Swift. `swiftc -parse` chỉ kiểm cú
pháp. Đây là lớp lỗi chỉ lộ ra khi biên dịch bằng Xcode thật.

### Sửa triệt để

1. **Ghim tên tường minh** trong header:
   `+ (…)catchingBlock:(…)block NS_SWIFT_NAME(catching(_:));`
   Tên Swift giờ là khai báo, không còn phụ thuộc heuristic. Annotation này **trùng** với
   tên bộ nhập khẩu tự chọn ⇒ hai đường không thể lệch nhau.
2. Call site dùng `ALTObjCExceptionGuard.catching { … }`.
3. `audit-cloudkit-usage.py` mở rộng, nối CI:
   - cấm `ALTObjCExceptionGuard.catchingBlock` trong Swift (tên đã obsolete);
   - bắt buộc header có `NS_SWIFT_NAME(catching(_:))`;
   - khớp bằng **regex**, không dùng substring — vì `"…catching"` là *tiền tố* của
     `"…catchingBlock"`, phép kiểm `in` sẽ cho lời gọi sai lọt qua.

**Đã kiểm chứng chốt chặn bằng 2 negative test:**
- tái tạo đúng lỗi CI (`catchingBlock`) → báo 2 lỗi, **exit 1**;
- bỏ ghim `NS_SWIFT_NAME` → báo 1 lỗi, **exit 1**;
- khôi phục → **exit 0**.

Toàn bộ kiểm tra lại: 437 test pass, 8/8 audit OK, pbxproj 85 fork files, lint hợp lệ.

### Lần 2 — run `46817245664` (commit `f6d68aa`): SUCCESS 3/3

https://github.com/jsjsjwieje658-spec/AltStoreTroll/actions/runs/46817245664

| Job | Kết quả | Thời điểm (UTC) |
|---|---|---|
| ForkKit tests (Linux) | **success** | 05:28:50 |
| iOS build (AltStore target, Simulator) | **success** | 05:35:13 |
| TrollStore .ipa (device, unsigned) | **success** | 05:42:54 |

Tổng thời gian: 05:27:30 → 05:42:43 (**15 phút 13 giây**).

**Bằng chứng trích từ log CI thật:**

- `ios-build`: số dòng chứa `error:` = **0**; `BUILD SUCCEEDED` xuất hiện ở cả
  `ios-build` và `trollstore-ipa`.
- Không còn warning/error nào ở `iCloudAPI.swift`, `CloudKitAvailability.swift`,
  `ALTObjCExceptionGuard.{h,m}`, `EntitlementReader.swift`.
- Chốt chặn chạy trong CI:
  `audit-cloudkit-usage: OK — 1 CKContainer construction(s), all behind
  ALTObjCExceptionGuard.catching in AltStore/Fediverse/iCloudAPI.swift.`
- `app-bridge-typecheck: OK — … type-checks against 41 ForkKit files.`
- **437 XCTest** chạy trong CI (đếm 437 dòng `Testing AltStoreForkKitTests`;
  dòng "Test run with 0 tests" là của swift-testing, không phải bộ XCTest).

**Artifact:**

| Tên | Kích thước | Hết hạn |
|---|---|---|
| `AltStore-trollstore-ipa` | 51,1 MB (53.547.337 byte) | 2026-12-16 |
| `ios-build-log` | 0,2 MB | 2026-12-09 |
| `ios-device-build-log` | 0,1 MB | 2026-12-09 |

IPA bên trong: `AltStore-trollstore-unsigned.ipa`, 51 MB.

### Bằng chứng quan trọng nhất: entitlement đã nằm trong binary

Bước "Embed entitlements and package .ipa" chạy `ldid -S` rồi in lại blob bằng
`ldid -e`. Log CI cho thấy **đúng thứ mà crash report nói là thiếu**:

```xml
<key>com.apple.developer.icloud-services</key>
<array><string>CloudKit</string></array>
<key>com.apple.developer.icloud-container-identifiers</key>
<array>
  <string>iCloud.io.altstore.AltStore.Sources</string>
  <string>iCloud.io.altstore.AltStore.Mastodon</string>
</array>
<key>com.apple.developer.icloud-container-environment</key>
<string>Production</string>
```

Nghĩa là: với IPA này, lớp 1 (`CloudKitAvailability`) sẽ đọc được entitlement và
cho phép CloudKit chạy bình thường — tính năng Fediverse **không** bị vô hiệu hoá.
Lớp gate chỉ chặn khi entitlement thật sự vắng, tức đúng trường hợp bản sideload
đã crash.

### Điều vẫn CHƯA được chứng minh

- **Chưa chạy trên iPhone thật.** Máy này không có Xcode/iOS device; toàn bộ bằng
  chứng trên là *biên dịch + đóng gói + test logic*, không phải kiểm thử runtime.
- Chưa xác nhận app hết crash trên iPhone10,5 / iOS 16.7.16 của bạn. Cần bạn cài
  IPA mới và mở app; nếu vẫn chết, gửi file `.ips` mới.
- Nguồn gốc binary đã crash vẫn chưa đối chiếu được UUID với artifact CI.
- Phần kernel exploit (đợt 30–32) vẫn chưa kiểm chứng trên thiết bị, như đã ghi ở
  các báo cáo trước.
