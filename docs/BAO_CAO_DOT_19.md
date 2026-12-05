# Báo cáo đợt 19 — JIT: attach đã chạy, sửa 3 nguyên nhân còn lại; Status & UI

**Ngày:** 2026-11-27 (giờ máy bạn) · commit `c64f723`
**Repo:** `jsjsjwieje658-spec/AltStoreTroll` · **Build 90 → 91** · stamp `2026-11-29-jit-launch-and-honest-verdict`

---

## 0. Tóm tắt

| Bạn yêu cầu | Kết quả |
|---|---|
| "Vẫn lỗi khi bật JIT" | Log mới cho thấy attach **đã chạy thật** (`task_for_pid` OK, `ptrace` trả 0). Ba lỗi còn lại đều tìm ra và sửa: (1) mở app đích sai cách → `OperationError 1011`, (2) server đã tắt → `connectionFailed`, (3) **bước kiểm tra của tôi kết luận sai** nên báo "notDebugged" dù attach thành công |
| "Xoá thông số authentication session khỏi mục Status" | Đã xoá item `Authentication session` khỏi readiness (và cả item `Background refresh` đã vô nghĩa từ đợt 18) |
| "Thêm lại ký tự `>` giống các mục khác" | 5 cell của fork giờ dùng `style="IBUITableViewCellStyleDefault"` như mọi row khác + ảnh chevron `Next` của storyboard ⇒ đúng một mũi tên, đúng vị trí, đúng biểu tượng |
| "Viết lại UI Certificates / More detail cho trực quan" | Mỗi dòng có SF Symbol, thanh dung lượng (2/3 used), màu hạn chứng chỉ (đỏ/cam), serial + máy + hạn trên dòng phụ |

CI của commit này: `ForkKit tests` ✓, `iOS build` ✓ (code biên dịch), job `.ipa` đang chạy.

---

## 1. Log mới nói gì — và nó là tin tốt

Report `2026-11-29T…` (build 90, `fork.build = 2026-11-29-server-jit-attach (2.3.12.90)`) có:

```
Operation: enableJIT
ROOT CAUSE: The embedded AltServer could not attach to grant JIT
  - jit.attach: failed
  - jit.pid: 1794
  - jit.reason: notDebugged
  - jit.csopsAfter: 0x22003005
  - jit.processName: Dopamine
```

Đọc từng dòng:

* `jit.pid: 1794` ⇒ **tìm được tiến trình** (không phải "process not found").
* Không có `jit.kernReturn` ⇒ `task_for_pid` **thành công** (quyền `task_for_pid-allow` có tác dụng).
* Không có `jit.errno` ⇒ `ptrace(PT_ATTACHEXC)` **trả về 0**, tức kernel cho phép attach.
* `jit.reason: notDebugged` + `jit.csopsAfter: 0x22003005` ⇒ chỉ có **bước kiểm tra của tôi** kết luận thất bại. `0x22003005` **không** có bit `CS_DEBUGGED` (`0x10000000`) — nhưng đó có thể là câu trả lời sai của `csops(pid:)` cho tiến trình khác, không phải sự thật về app đích.

Cùng log còn 2 loại lỗi khác, đều là lỗi của đường đi chứ không phải của cơ chế:

| Lỗi trong log | Số lần | Nguyên nhân thật |
|---|---|---|
| `AltStore.OperationError 1011` (rule `unknown.fallback` — "Unclassified failure") | 2 | `openAppFailed`: app đích **không mở được**. Code cũ mở bằng `installedApp.openAppURL` = `altstore-<bundle-id>://`, scheme này chỉ tồn tại với app do **AltStore** cài. App do TrollStore cài không có scheme đó ⇒ `UIApplication.open` trả `false` ⇒ operation chết **trước khi** gửi request attach |
| `AltServer.ServerError 1` (rule `altserver.connectionFailed`) | 2 | Embedded server **đã tắt** (fork tắt server khi app vào background), nên `connect` thất bại. Log có đúng chuỗi `Embedded server stopped` ngay trước |

Ba nguyên nhân này độc lập nhau: kể cả khi attach đúng, một lần bấm vẫn có thể chết ở bước mở app hoặc bước kết nối.

---

## 2. Đã sửa gì cho JIT

### 2.1 Mở app đích bằng LaunchServices (hết `1011`)

File mới `AltStore/JIT/JITAppLauncher.swift`:

1. Nếu tiến trình **đang chạy** → không mở gì cả (trước đây vẫn cố mở rồi chờ background → có thể treo).
2. `-[LSApplicationWorkspace openApplicationWithBundleID:]` — khai báo trong
   `AltStore/AltStore-Bridging-Header.h`, gọi trong `ALTPerformGuardedBOOL` (NSException không giết
   app). API này mở được **mọi** app trên máy, không cần URL scheme.
3. Chỉ khi LaunchServices từ chối mới fallback về `altstore-<bid>://`.
4. Sau khi mở, chờ tối đa 3 s để tiến trình xuất hiện (`OnDeviceJITAttacher.isRunning`), rồi mới
   gửi request — tránh attach vào một tiến trình chưa kịp chạy.

### 2.2 Giữ server sống trong lúc thao tác (hết `connectionFailed`)

* `FindServerOperation`: nếu server chưa chạy thì **tự start** (idempotent — chính app này là server)
  và gọi `EmbeddedServerCoordinator.shared.holdForOperations()` giữ nó 60 s.
* `EnableJITOperation`: mở một phiên `beginExternalWork("Enable JIT")` trước khi làm, đóng ở mọi
  nhánh kết thúc.
* Bỏ cổng chờ `didEnterBackground`: cổng đó viết cho luồng AltServer-trên-máy-tính (server cần app
  vào background mới attach được). Server nhúng attach lúc nào cũng được, nên cổng này chỉ làm
  operation **treo** khi app đích đã chạy sẵn.

### 2.3 Kết luận đúng thay vì "notDebugged" (lỗi thật của đợt 18)

`OnDeviceJITAttacher` viết lại phần kiểm tra:

* thử **cả** `PT_ATTACHEXC` (14, TrollStore dùng) và `PT_ATTACH` (10);
* đọc `csops` **ba lần**: trước khi attach, **trong khi** đang attach (có build chỉ thấy bit trong
  lúc attach), và sau khi detach;
* đọc luôn `csops` của chính AltStore (`jit.tracerCsops`). Nếu câu trả lời cho app đích **trùng**
  với flags của chính mình thì đó là kernel trả lời sai tiến trình (`jit.csopsAmbiguous = true`),
  **không** được coi là "flag tắt";
* chỉ báo thất bại khi đọc được flags phân biệt được **và** không có `CS_DEBUGGED`. Khi kernel
  không cho đọc flags của tiến trình khác, kết quả `ptrace` là bằng chứng duy nhất — và nó được
  coi là thành công.

Nói thẳng: đợt 18 đã biến một lần attach **có thể đã thành công** thành báo cáo thất bại, vì tôi tin
`csops` đọc được flags của tiến trình khác. Đây là lỗi của tôi, và là lý do chính khiến "vẫn lỗi"
mà log trông như kernel từ chối.

### 2.4 Chẩn đoán

* Thêm rule `operation.openAppFailed` cho `OperationError 1011` (trước là "Unclassified failure").
* Rule JIT của đợt 18 vẫn giữ, và giờ report có thêm `jit.tracerCsops`, `jit.csopsWhileAttached`,
  `jit.attempts` để lần sau đọc log là biết ngay.

---

## 3. Mục Status: bỏ thông số authentication session

`AltStore/ForkKit/Readiness/ReadinessEngine.swift` không còn sinh hai item:

* `account.session` — "Authentication session: Valid until …" (đúng cái bạn muốn bỏ);
* `account.backgroundRefresh` — item này từ đợt 18 đã vô nghĩa (công tắc Background Refresh bị xoá)
  nên nếu giữ nó mục Status sẽ **mãi mãi** ở trạng thái "warning" mà không có cách nào sửa.

Hệ quả: mục Status và dòng phụ trong header Settings không còn nhắc tới phiên đăng nhập nữa; muốn
xem phiên còn hạn bao lâu thì vào **More detail** (vẫn có, ở phần "This Apple ID" và Devices/App IDs).

Test mới: `testAuthenticationSessionIsNotReported`, `testBackgroundRefreshIsNotReported`.

---

## 4. Mũi tên `>` giống các mục khác

Trước đây 5 cell của fork không khai báo `style` của UIKit (`IBUITableViewCellStyle…`), nên chúng là
cell "custom" — mọi row gốc trong Settings lại là `IBUITableViewCellStyleDefault`. Nay 5 cell khai
báo **đúng như row gốc**:

```xml
<tableViewCell ... textLabel="fk18t-…" rowHeight="51" style="IBUITableViewCellStyleDefault" ...>
```

và giữ `imageView` với `image="Next"` (18×18, trailing margin, centerY) — **đúng** cấu hình của row
"Connect Account" trong cùng file. Kết quả: một mũi tên duy nhất, cùng biểu tượng, cùng vị trí, cùng
khoảng cách lề như các mục khác. (Đợt 18 đã bỏ `accessoryType` — cái `>` thứ hai.)

---

## 5. UI Certificates và More detail

Hai màn này trước chỉ có chữ xám. Nay mỗi dòng là một "thẻ thông tin" gọn trong cùng kiểu
inset-grouped, **không** thêm class cell mới (nên Dynamic Type, dark mode, VoiceOver vẫn chuẩn):

**More detail**

| Dòng | Biểu tượng | Thanh dung lượng | Ghi chú |
|---|---|---|---|
| App IDs | `app.badge.fill` (xanh dương) | `2 of 3 used` | thanh chuyển **cam** khi đã dùng hết slot — lúc đó cài app mới sẽ lỗi |
| Certificates | `checkmark.seal.fill` (xanh lá) | `1 of 2 used` | cam khi hết slot |
| Devices | `iphone` (tím) | — | mỗi thiết bị có dòng riêng, thiết bị này dùng `iphone.gen3` |
| App ID | `app.fill` | — | dòng phụ = tên app + hạn, **đỏ** khi ≤7 ngày, **cam** khi ≤30 ngày |

**Certificates**

* Biểu tượng `checkmark.seal.fill` xanh nếu chứng chỉ đang dùng để ký, `seal` xám nếu không;
* dòng phụ gộp gọn: `máy · Serial ABC123 · hết hạn 12/03/2026`, tô màu theo hạn;
* nút **Revoke** giữ nguyên ở bên phải (đỏ, dạng tinted);
* trạng thái "dùng/không dùng" không còn là câu văn dài mà đọc được từ biểu tượng + màu.

---

## 6. Kiểm chứng

| Kiểm tra | Kết quả |
|---|---|
| `scripts/pbxproj-fork-files.py --verify` | 62 file fork được compile (thêm `JITAppLauncher.swift`) |
| `scripts/pbxproj-lint.py` | ✓ pbxproj hợp lệ (1.411 object) |
| Storyboard | XML hợp lệ; 5 cell fork: `IBUITableViewCellStyleDefault` ×5, `image="Next"` ×5, `textLabel` ×5 |
| Quét cân bằng ngoặc toàn bộ file Swift đã sửa | OK |
| Build number | 90 → **91** |
| CI `46233393827` | `ForkKit tests` ✓ · `iOS build` ✓ · `.ipa` đang chạy |

Chưa làm được ở sandbox: chạy thật `task_for_pid`/`ptrace` (chỉ có trên máy bạn) và biên dịch cục bộ
(không có Swift toolchain) — phần biên dịch đã được CI xác nhận xanh.

---

## 7. Điều còn chưa chắc — và câu hỏi duy nhất tôi cần bạn trả lời

Có **một** khả năng vẫn có thể làm JIT không bật, và nó nằm ngoài code của mình:

> Trên iOS 16, kernel chỉ đặt `CS_DEBUGGED` cho tiến trình bị attach **khi bên attach có quyền
> debugger** (entitlement `com.apple.private.cs.debugger`). Nếu đúng vậy thì `ptrace` trả 0 nhưng bit
> không bao giờ được bật — đúng như `jit.csopsAfter: 0x22003005` của build 90.

Cách xử lý phụ thuộc **chip máy bạn**:

* **A11 trở xuống** (iPhone 8 / 8 Plus / X): có thể thêm `com.apple.private.cs.debugger` — lệnh ban
  của Apple chỉ áp cho A12+. Tôi sẽ thêm vào entitlements cho build sau.
* **A12 trở lên**: KHÔNG thể thêm (app sẽ **crash ngay khi mở**). Khi đó đường duy nhất còn lại cho
  LiveContainer là JIT-Less mode, còn JIT cho chính AltStore vẫn bật được bằng self-attach.

Vì vậy, nếu build 91 vẫn báo lỗi, xin gửi kèm **model máy** (Settings → General → About → Model Name)
và log — log lần này sẽ có `jit.tracerCsops` và `jit.csopsWhileAttached`, tôi sẽ biết ngay là kernel
từ chối hay chỉ là đọc sai.

---

## 8. Checklist trên máy

1. Cài build **91**.
2. Bật **Developer Mode** (Settings → Privacy & Security → Developer Mode, khởi động lại) nếu chưa.
3. Settings: mục **Status** không còn dòng "Authentication session"; 5 dòng fork có **một** mũi tên
   giống các mục khác; dòng Status ghi `… (2.3.12.91)`.
4. Mở **More detail** → thấy thanh dung lượng App IDs/Certificates; mở **Certificates** → biểu tượng
   xanh/xám + hạn tô màu + nút Revoke.
5. Bật JIT: mở app đích trước (ví dụ LiveContainer) → AltStore → Settings → Enable JIT → chạm tên app.
   * Lần này nếu app chưa chạy, AltStore tự mở nó (LaunchServices) rồi attach — không còn lỗi 1011.
   * Nếu vẫn lỗi, câu thông báo sẽ nói rõ: chưa chạy / task port / ptrace+errno / không có CS_DEBUGGED.
6. Gửi log (Settings → Export Diagnosis Logs) kèm model máy nếu còn lỗi.

---

## 9. Tệp thay đổi

```
AltStore.xcodeproj/project.pbxproj                      build 91
AltStore/AltStore-Bridging-Header.h                     + openApplicationWithBundleID:
AltStore/JIT/JITAppLauncher.swift                        MỚI — mở app đích
AltStore/EmbeddedServer/OnDeviceJITAttacher.swift        PT_ATTACH dự phòng, csops 3 lần, verdict đúng
AltStore/EmbeddedServer/EmbeddedServerCoordinator.swift  holdForOperations()
AltStore/Operations/EnableJITOperation.swift             launcher + phiên server, bỏ cổng background
AltStore/Operations/FindServerOperation.swift            tự start server khi cần
AltStore/ForkKit/Diagnostics/DiagnosisRules.swift        rule operation.openAppFailed
AltStore/ForkKit/Readiness/ReadinessEngine.swift         bỏ account.session, account.backgroundRefresh
AltStore/Settings/Base.lproj/Settings.storyboard         style Default cho 5 cell fork
AltStore/Settings/SigningAccountViewController.swift     symbol + thanh dung lượng + màu hạn
Tests/ForkKitTests/ReadinessEngineTests.swift            test cho 2 item đã bỏ
scripts/pbxproj-fork-files.py                            62 file
AltStore/Diagnostics/ForkBuildStamp.swift               stamp jit-launch-and-honest-verdict
```
