# Báo cáo đợt 18 — AltServer tự cấp JIT, bỏ TrollStore, dọn UI Settings

**Ngày:** 2026-11-27 (giờ máy bạn) · commit `df410de`
**Repo:** `jsjsjwieje658-spec/AltStoreTroll` (nhánh `main`)
**Build:** 89 → **90** · fork stamp `2026-11-29-server-jit-attach`
**Máy đích:** iOS 16.7.16 (20H392), cài qua TrollStore

---

## 0. Tóm tắt

| Yêu cầu của bạn | Đã làm gì | Trạng thái |
|---|---|---|
| "Xoá cơ chế bật JIT qua TrollStore" | Xoá nhánh hand-off `apple-magnifier://` khỏi `EnableJITOperation`, `JITController`, `JITSupport`, `Info.plist`, màn Enable JIT | Xong |
| "Chỉnh sửa AltServer để nó cấp quyền cho JIT" | Embedded AltServer **tự attach**: `task_for_pid` + `ptrace(PT_ATTACHEXC)` + `PT_DETACH`, trả lời `EnableUnsignedCodeExecutionRequest` bằng success/failure thật | Xong (code), chờ máy bạn xác nhận |
| "Fix lỗi UI ở các mục mới thêm" | 5 dòng của fork: một dòng chữ, `boldSystem 17`, cao 51, không còn chú thích phụ | Xong |
| "Bỏ chú thích bên dưới tên các mục" | Xoá toàn bộ `detailTextLabel` của 5 dòng đó | Xong |
| "Có tận 2 cái `>`" | Bỏ `accessoryType = .disclosureIndicator`; chỉ còn mũi tên `Next` của storyboard | Xong |
| "Xoá 2 mục Background Refresh và refresh bằng Siri, không để lại chỗ thừa" | Xoá **cả section** "App Refresh" (2 cell + header/footer + enum + outlet + action) | Xong |
| "Chỉnh các chức năng hoạt động trên iOS 16" | Refresh qua Shortcuts (đường iOS 16) giữ nguyên và đã có phiên server từ đợt 17; refresh nền mặc định **tắt** | Xong |

Trạng thái CI: commit `df410de` đã push, run **46231854442**: job `iOS build (AltStore target)`
**xanh** (chứng minh toàn bộ code mới — attacher, handler, VC, Settings — biên dịch được), job
`ForkKit tests (Linux)` **đỏ** vì một lỗi **trong file test** (sai thứ tự tham số khi gọi
`JITCapability(...)`), đã sửa trong commit kế tiếp cùng báo cáo này (§6).

---

## 1. Điều log của bạn nói (và nó đổi hướng sửa)

Report bạn gửi lúc `2026-11-29T05:49:59Z` có `fork.build = 2026-11-28-jit-trollstore-path
(2.3.12.89)` — tức **build 89 đã cài đúng**, nhưng lỗi vẫn là:

```
domain: AltServer.ServerError   code: 11
error:  "AltServer does not support this request."
Rule:   altserver.jitNotAvailableInProcess
```

Đây là thông tin quan trọng nhất của cả đợt: **đợt 17 đã thêm đường TrollStore nhưng trên máy nó
chưa từng được chạy.** Nếu chạy, thông báo sẽ là câu của đợt 17 ("TrollStore is not answering the
apple-magnifier:// link…"), và report sẽ có các trường `jit.schemeRegistered`, `jit.preferredBackend`.
Report không có trường `jit.*` nào ⇒ `EnableJITOperation` đã đi nhánh **server** ⇒
`JITCapability.isJITAvailable == false` trên máy bạn.

Vì vậy lần này không sửa "cách bật JIT" nữa, mà sửa đúng chỗ bạn chỉ: **để chính AltServer cấp JIT**,
và xoá hẳn nhánh TrollStore.

---

## 2. JIT: AltServer tự attach (cơ chế thật, không phải debugserver)

### 2.1 Vì sao trước đây server từ chối

Code cũ coi "Enable JIT" là việc của **debugserver** — một tiến trình riêng do máy tính/AltJIT khởi
chạy. Điều đó đúng với AltServer trên macOS, nhưng **sai** với thực tế trên máy: TrollStore cũng
không dùng debugserver. Nó làm đúng ba lời gọi trong `RootHelper/jit.m`:

```c
int pid = <pid của app đích>;
ptrace(PT_ATTACHEXC, pid, 0, 0);   // kernel đánh dấu app đích là "đang bị debug"
usleep(100000);
ptrace(PT_DETACH, pid, 0, 0);      // tháo ra, nhưng CS_DEBUGGED **vẫn còn**
```

`CS_DEBUGGED` là bit duy nhất quyết định `mprotect(PROT_EXEC)` / `MAP_JIT` có được phép hay không.
Nó gắn với **tiến trình**, không gắn với debugger, nên sau khi detach JIT vẫn bật tới khi app bị
thoát. Đó chính là "cấp quyền JIT" mà bạn muốn.

### 2.2 Code mới

`AltStore/EmbeddedServer/OnDeviceJITAttacher.swift` (mới):

1. Liệt kê tiến trình bằng `sysctl(KERN_PROC_ALL)` → `[JITSupport.ProcessCandidate]`.
2. Chọn đúng tiến trình: `JITSupport.matchProcess(name:pid:candidates:)` — ưu tiên pid, rồi so tên
   chính xác (không phân biệt hoa thường), rồi so phần bị cắt còn 15 ký tự (`p_comm` chỉ giữ 15).
   **Không** so mờ kiểu "Delta" khớp "DeltaEmulator": attach nhầm app là điều không được phép xảy ra.
3. `task_for_pid(mach_task_self_, pid, &port)` — nếu kernel từ chối ⇒ báo `jit.reason=task_for_pid`
   + `jit.kernReturn`.
4. `ptrace(PT_ATTACHEXC)`, chờ 150 ms, `ptrace(PT_DETACH)` — lỗi ⇒ `jit.reason=ptrace` + `jit.errno`.
5. Đọc lại `csops(CS_OPS_STATUS)` của app đích để **kiểm chứng** `CS_DEBUGGED` (`jit.csopsBefore`,
   `jit.csopsAfter`). Nếu vẫn không có bit đó ⇒ báo thất bại thật, không báo thành công cho có.

`EmbeddedServerRequestHandler.handleEnableUnsignedCodeExecutionRequest` giờ **thực hiện** request
này (trước đây nó trả `.unknownRequest`), chạy trên queue nền và trả `EnableUnsignedCodeExecutionResponse`
khi thành công.

### 2.3 Quyền cần có — và quyền **cố ý không dùng**

`AltStore/AltStore-TrollStore.entitlements` thêm:

```xml
<key>task_for_pid-allow</key>
<true/>
```

Đây là key kernel kiểm tra khi lấy task port. TrollStore giữ nguyên key này khi ký (đó là một trong
các tính năng của nó), còn app ký bằng Apple ID thì không bao giờ có.

**Cố ý KHÔNG dùng `com.apple.private.cs.debugger`** — dù đó là entitlement "chuẩn" của debugger:
README TrollStore xếp nó vào nhóm **bị ban trên iOS 15 A12+** (app ký entitlement đó **crash ngay khi
mở**). Đánh đổi một app không mở được để lấy JIT là không chấp nhận, nên nó không có trong file.

### 2.4 Báo lỗi giờ nói đúng chỗ sai

Giao thức chỉ mang được `ALTServerError`, và câu của `.unknownRequest` chính là "AltServer does not
support this request." — câu đã làm mất ba đợt. Vì client và server nằm trong cùng một tiến trình,
lý do thật được đưa qua `JITAttachReportStore` và gắn vào lỗi hiển thị:

* `"LiveContainer is not running. Open the app first, then enable JIT for it."`
* `"iOS refused the task port for pid 1234 (kern_return 5). The app needs task_for_pid-allow (TrollStore install) and Developer Mode (iOS 16)."`
* `"ptrace(PT_ATTACHEXC) on pid 1234 failed with errno 1 (EPERM: the kernel does not allow this build to attach)."`
* `"The attach succeeded but pid 1234 is still not CS_DEBUGGED (flags 0x…)."`

Cùng các thông tin đó vào report với tiền tố `jit.` nên lần sau log tự trả lời được câu hỏi
"dừng ở bước nào".

### 2.5 Đã xoá những gì của cơ chế TrollStore

| Chỗ | Trước | Sau |
|---|---|---|
| `Info.plist` | `apple-magnifier` trong `LSApplicationQueriesSchemes` | đã xoá |
| `JITSupport` | `trollStoreScheme`, `enableJITURL`, `isEnableJITURL`, `trollStoreRequirements` | đã xoá |
| `JITBackend` | `.trollStoreURLScheme` | đã xoá, còn `.serverAttach`, `.selfAttach`, `.unavailable` |
| `JITController` | `enableJITThroughTrollStore`, `trollStoreSchemeIsRegistered` | đã xoá |
| `EnableJITOperation` | nhánh TrollStore + kiểm `canOpenURL` | đã xoá, chỉ còn đường server |
| Màn Enable JIT | dòng "TrollStore link (apple-magnifier://)" | đã xoá; thay bằng 2 dòng `task_for_pid-allow` / `get-task-allow` |
| `DiagnosisRules` | khuyên "dùng Settings → Enable JIT / TrollStore" | viết lại theo cơ chế attach của server |

---

## 3. UI Settings

### 3.1 "Bỏ chú thích bên dưới tên các mục"

5 cell của fork (`Status`, `More detail`, `Certificates`, `Export Signing Certificate…`, `Enable JIT`)
được dựng lại thành **một dòng** giống hệt các row gốc: `boldSystem 17`, chiều cao **51** (trước là
66 vì có 2 dòng), `layoutMargins` trái 30, mũi tên `Next` 18×18. Không còn label phụ, nên cũng không
còn chỗ cho font lệch — lỗi "chữ lồng" của đợt 17 (hai bộ label vẽ chồng) mất luôn khả năng tái diễn.

`configure(forkCell:at:)` giờ chỉ đặt `textLabel`:

```swift
cell.accessoryType = .none
cell.textLabel?.font = .boldSystemFont(ofSize: 17)
cell.textLabel?.textColor = .white
```

Riêng dòng Status gộp trạng thái vào chính tiêu đề: `"Status — Ready"`.

### 3.2 "Có tận 2 cái `>`"

Nguyên nhân: storyboard đã có `imageView` tên `Next` (mũi tên của mọi row), mà code lại đặt thêm
`cell.accessoryType = .disclosureIndicator` ⇒ hai mũi tên. Giờ chỉ còn mũi tên của storyboard, đúng
như các row phía trên.

### 3.3 Xoá hẳn Background Refresh và Add to Siri…

Đã xoá **toàn bộ section** "REFRESHING APPS", không để lại khoảng trống hay header rỗng:

* storyboard: section `2dM-lg-cRI` (2 cell, header + footer) — xoá, và xoá luôn outlet
  `backgroundRefreshSwitch` (nếu để lại, app sẽ crash khi mở Settings vì outlet trỏ vào switch
  không còn tồn tại);
* `SettingsViewController`: `Section.appRefresh`, `AppRefreshRow`, `@IBOutlet backgroundRefreshSwitch`,
  `toggleIsBackgroundRefreshEnabled(_:)`, `addRefreshAppsShortcut()`, và toàn bộ nhánh
  `case .appRefresh` trong data source/delegate;
* **Background Refresh mặc định chuyển sang `false`** (`UserDefaults+AltStore.swift`). Vì đã không
  còn công tắc, để mặc định `true` nghĩa là app vẫn hẹn giờ refresh nền — việc mà trên iOS 16 với
  fork này không thể thành công (server bị dừng khi vào nền).

Shortcut refresh **vẫn dùng được**: nó nằm ở app Shortcuts (SiriKit), không phụ thuộc row vừa xoá.

---

## 4. iOS 16 — cái gì chạy, cái gì không

| Chức năng | Trạng thái trên iOS 16.7.16 |
|---|---|
| Refresh qua Shortcuts / Siri | Đường iOS 16 (`IntentHandler`) đã có phiên server từ đợt 17: intent mở server, refresh, xong thì tắt. Row trong Settings đã xoá theo yêu cầu, shortcut vẫn chạy từ app Shortcuts. |
| Refresh nền (Background Refresh) | **Đã tắt mặc định** và không còn công tắc — đúng như yêu cầu xoá mục. Về mặt kỹ thuật, iOS 16 không cho app giữ server chạy nền lâu hơn ~30 s, nên cơ chế cũ chưa từng hoạt động đúng. |
| Enable JIT | Cơ chế mới của đợt này (server attach). Cần Developer Mode trên iOS 16. |
| Cài app qua TrollStore | Không thay đổi. |

---

## 5. Kiểm chứng tự động trong sandbox

| Kiểm tra | Kết quả |
|---|---|
| `Settings.storyboard` | XML hợp lệ; 11 section (trước 12); không còn `Background Refresh`, `Add to Siri…`, `backgroundRefreshSwitch` |
| Outlet trong storyboard | mọi `textLabel=` trỏ tới id tồn tại; không còn `detailTextLabel` ở 5 cell của fork |
| `scripts/pbxproj-fork-files.py --verify` | "AltStore target verified: **61** fork source files are compiled" (thêm `OnDeviceJITAttacher.swift`) |
| `scripts/pbxproj-lint.py` | ✓ project.pbxproj hợp lệ (1.409 object) |
| `Info.plist` / entitlements | parse OK; `apple-magnifier` đã xoá; `task_for_pid-allow = true` |
| Quét cân bằng ngoặc toàn bộ file Swift đã sửa | OK (script tự viết, bỏ qua comment/string) |
| Build number | 89 → **90** (Debug + Release) |

**Chưa kiểm chứng được ở sandbox:** biên dịch Swift (sandbox không có Swift toolchain/Xcode) và
tất nhiên là không chạy được `task_for_pid` trên Linux. Vì vậy:

* phần biên dịch do CI chứng minh (§6);
* phần JIT chỉ máy bạn mới chứng minh được — nhưng lần này nếu sai, log sẽ ghi **đúng bước sai và
  đúng errno**, không còn câu "does not support this request".

Một lưu ý trung thực: `scripts/verify-fork-targets.sh` báo lỗi AltSign gitlink trong sandbox này vì
thư mục submodule không tồn tại (snapshot không giữ chúng); `git ls-tree HEAD Dependencies/AltSign`
vẫn là `d882f6b00d8fd434429e0df2074026109d25a687` đúng như đã pin, và CI có checkout submodule.

---

## 6. Build 90 và CI

* Commit `df410de` — 17 tệp (thêm `OnDeviceJITAttacher.swift`).
* Run **46231854442** (push): `iOS build (AltStore target)` **success**; `ForkKit tests (Linux)`
  **failure** — không phải lỗi code app mà là lỗi trong chính file test mới:

  ```
  JITSupportTests.swift:116:40: error: argument 'isDebugged' must precede argument 'hasTaskForPidAllow'
  ```

  Đã sửa (đảo đúng thứ tự tham số) trong commit kèm báo cáo này; sửa xong mới push **một** lần, vì
  `concurrency.cancel-in-progress` sẽ huỷ chính job đang build ipa.
* Run đợt 17 (`46206168557`, build 89) đã **xanh 3/3** — nhưng build 89 vẫn lỗi JIT trên máy bạn,
  đúng như §1 giải thích.
* Khi có kết quả, cần đọc: job `ForkKit tests (Linux)` (bộ test JIT mới), job
  `iOS build (AltStore target)` (chứng minh biên dịch), job `TrollStore .ipa` (artifact để cài).
* **Chưa tạo release.** Chỉ tạo `dot18-2.3.12.90` sau khi CI xanh **và** đã kiểm `CFBundleVersion`
  = 90 trong ipa.

---

## 7. Checklist trên máy (đúng thứ tự)

1. Cài đè bản build 90 (TrollStore → Install IPA).
2. **Settings → Privacy & Security → Developer Mode → ON**, khởi động lại máy. (iOS 16 bắt buộc;
   thiếu bước này `task_for_pid` sẽ bị từ chối.)
3. Mở AltStore → Settings:
   * 11 nhóm, **không còn** "REFRESHING APPS";
   * 5 dòng của fork: một dòng chữ, **một** mũi tên `>`;
   * dòng `Status — …` phải hiện build `… server-jit-attach (2.3.12.90)`.
4. Mở app đích trước (ví dụ **LiveContainer**) rồi quay lại AltStore — server chỉ attach được vào
   tiến trình **đang chạy**.
5. Settings → **Enable JIT** → mục "OTHER APPS" → chạm vào app:
   * Thành công: "The embedded AltServer attached to LiveContainer…", và trong LiveContainer JIT
     hoạt động (các app con của LiveContainer thừa hưởng).
   * Thất bại: câu thông báo nói đúng bước (task port / ptrace / chưa CS_DEBUGGED) kèm mã lỗi.
6. Nếu vẫn thất bại: Settings → **Export Diagnosis Logs** gửi lại. Lần này report có
   `jit.attach`, `jit.reason`, `jit.errno` / `jit.kernReturn`, `jit.csopsBefore/After`,
   `jit.taskForPidAllow` — đủ để biết chính xác kernel chặn ở đâu.

---

## 8. Rủi ro và điều chưa chắc (nói thẳng)

1. **`task_for_pid` có thể vẫn bị từ chối.** Nếu kernel trả `KERN_FAILURE` dù đã có
   `task_for_pid-allow`, thì trên máy đó không có đường nào từ trong app cho app khác — khi đó báo
   cáo sẽ ghi `jit.kernReturn`, và các lựa chọn còn lại là: (a) LiveContainer dùng JIT-Less mode,
   (b) nếu máy là chip **A11 trở xuống** (iPhone 8/X) thì có thể thêm `com.apple.private.cs.debugger`
   vì lệnh ban chỉ áp cho A12+ — tôi cần biết model máy bạn trước khi làm, vì với A12+ entitlement
   đó làm app **crash khi mở**.
2. **Attach có thể làm app đích khựng ~150 ms.** Đó là bản chất của `PT_ATTACHEXC`; TrollStore cũng
   vậy.
3. **JIT mất khi app bị thoát.** iOS không giữ `CS_DEBUGGED` qua lần chạy sau.
4. **App cài bằng Apple ID** không có `get-task-allow` ⇒ không đường nào bật JIT cho nó từ trong máy.
   Không có cách vòng qua.

---

## 9. Việc tiếp theo (đợt 19, chờ bạn chọn)

1. Cài build 90, thử Enable JIT cho LiveContainer, gửi log nếu lỗi — **đây là bước quyết định**.
2. Nếu `task_for_pid` bị chặn: cho tôi biết **model máy** (Settings → General → About → Model Name)
   để tôi quyết định có dùng `cs.debugger` (chỉ an toàn với A11 trở xuống) hay chuyển hướng
   LiveContainer JIT-Less.
3. Nếu JIT đã chạy: giữ nguyên và chuyển sang việc khác bạn muốn.

---

## 10. Danh sách tệp thay đổi trong đợt này

```
AltStore.xcodeproj/project.pbxproj                      build 90
AltStore/AltStore-TrollStore.entitlements               + task_for_pid-allow
AltStore/EmbeddedServer/OnDeviceJITAttacher.swift        MỚI — task_for_pid + ptrace attach
AltStore/EmbeddedServer/EmbeddedServerRequestHandler.swift  thực hiện request JIT, evidence jit.*
AltStore/ForkKit/JIT/JITSupport.swift                   bỏ TrollStore, thêm matchProcess + store
AltStore/ForkKit/Diagnostics/DiagnosisRules.swift        rule JIT viết lại
AltStore/JIT/JITController.swift                        bỏ hand-off, thêm task_for_pid-allow + csops(pid:)
AltStore/JIT/JITViewController.swift                    bỏ dòng TrollStore, liệt kê app để attach
AltStore/Operations/EnableJITOperation.swift            chỉ còn đường server + lý do lỗi thật
AltStore/Managing Apps/AppManager.swift                 findServer bắt buộc lại
AltStore/Settings/Base.lproj/Settings.storyboard        xoá section App Refresh, 5 cell một dòng
AltStore/Settings/SettingsViewController.swift           bỏ subtitle/accessoryType, xoá AppRefreshRow
AltStore/Info.plist                                     bỏ apple-magnifier
AltStoreCore/Extensions/UserDefaults+AltStore.swift     background refresh mặc định false
Tests/ForkKitTests/JITSupportTests.swift                 test mới cho matchProcess/backend/ptrace
scripts/pbxproj-fork-files.py                           61 file fork
AltStore/Diagnostics/ForkBuildStamp.swift               stamp server-jit-attach
```
