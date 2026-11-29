# Báo cáo đợt 17 — JIT, Shortcuts refresh, font lồng

**Ngày:** 2026-11-27 (giờ máy bạn) / commit `89cb9a1`
**Repo:** `jsjsjwieje658-spec/AltStoreTroll` (nhánh `main`)
**Build:** 88 → **89** (fork stamp `2026-11-28-jit-trollstore-path`)
**Máy đích:** iPhone iOS 16.7.16 (20H392), cài qua TrollStore

---

## 0. Tóm tắt

Ba lỗi bạn nêu đã được sửa trong code, không phải chẩn đoán suông. Mỗi lỗi đều truy được nguyên nhân
tới một dòng cụ thể trong repo hoặc trong log bạn gửi:

| # | Lỗi bạn nêu | Nguyên nhân thật | Trạng thái |
|---|---|---|---|
| 1 | "chữ của các mục bổ sung bị lồng giữa font chữ mới và cũ" | 5 cell thêm ở đợt 15 khai báo `textLabel=`/`detailTextLabel=` trỏ tới id **không tồn tại**, nên UIKit tự tạo label của style Subtitle và vẽ **chồng** lên 2 label có sẵn của storyboard (semibold 17 chồng boldSystem 17). Thêm nữa các cell đó **không có một constraint nào**. | Đã dựng lại toàn bộ 5 cell + ghim font trong code |
| 2 | Shortcuts refresh không tự chạy/tắt server | Intent chạy ở background → `applicationDidEnterBackground` gọi `EmbeddedServer.stop()` **ngay**; `FindServerOperation` chờ 1 s rồi thấy `isRunning == false` → `serverNotFound` | Thêm `EmbeddedServerCoordinator` (đếm phiên, `beginBackgroundTask`, `suspendIfIdle`) và nối vào cả 4 đường intent |
| 3 | "JIT vẫn chưa bật được" | 4 report trong log đều là `AltServer.ServerError` code 11 *"AltServer does not support this request."* — vì My Apps → Enable JIT vẫn gửi `EnableUnsignedCodeExecutionRequest` qua server, mà server embedded **không có debugserver** | `EnableJITOperation` chuyển sang đường TrollStore, kiểm `canOpenURL` trước khi mở, báo đúng lý do khi thiếu |

Trạng thái build: commit `89cb9a1` đã push, CI run **46206168557** (workflow_dispatch) đang chạy.
Báo cáo này ghi trung thực là **CI chưa xong ở thời điểm viết**; phần §6 nói rõ cách đọc kết quả và
tôi sẽ cập nhật khi có (xem cuối §6).

---

## 1. Trước hết: log bạn gửi là của **build 87**, không phải build 88

Đây là điều phải nói trước, vì nó quyết định phạm vi kết luận.

Trong mọi bản ghi của `reports.jsonl` (log bạn gửi), trường `fork.build` là:

```
fork.build = 2026-11-28-apple-signed-first (2.3.12.87)
```

`ForkBuildStamp.description` lấy số build **tại thời điểm chạy** từ `CFBundleVersion`
(`AltStore/Diagnostics/ForkBuildStamp.swift:70`), nên `2.3.12.87` nghĩa là **app đang cài trên máy là
bản 87**, không phải bản 88 mà đợt 16 đã tạo release. Hai khả năng: bạn cài artifact của CI từ commit
`c89c02c` (vẫn là 87), hoặc cài từ một lần tải trước đó.

Hệ quả:

* Kết luận về JIT **vẫn đúng về bản chất** — đường `EnableJITOperation` mà log phản ánh là code cũ,
  và đúng là code đó vẫn nằm nguyên trong build 88 (đợt 16 không sửa nó; đợt 16 chỉ thêm màn
  Settings → Enable JIT). Nhưng câu "bản 88 vẫn lỗi JIT" **chưa được chứng minh bằng log**, vì log
  không phải của 88.
* Kết luận về font cũng vậy: đó là lỗi **đọc được trong file storyboard hiện tại**, không phụ thuộc
  số build — nên chắc chắn bản 88 và 89 đều có, và đợt này sửa thẳng trong file.

Từ đợt này, mỗi log sẽ tự khai build; nếu lần sau `fork.build` vẫn ghi 88 thì biết ngay là chưa cài
bản mới.

---

## 2. Lỗi 1 — "chữ bị lồng giữa font mới và font cũ"

### 2.1 Nguyên nhân (không phải chuyện chọn sai font)

Đợt 15 thêm vào `AltStore/Settings/Base.lproj/Settings.storyboard` một section `fk14-sec-t0p` gồm 5
cell, mỗi cell là `IBUITableViewCellStyleSubtitle` với **hai label tự vẽ** trong `contentView`. Muốn
`cell.textLabel` / `cell.detailTextLabel` trỏ vào hai label đó thì cell phải khai:

```xml
<tableViewCell ... textLabel="fkT-tl-001" detailTextLabel="fkT-dl-001"
               style="IBUITableViewCellStyleSubtitle" id="OKO-ok-Lbl" ...>
```

Nhưng id thật của các label trong cell lại **không phải** những id đó. Kết quả khi quét cả file:

```
detailTextLabel="fkT-dl-001"  ×1
detailTextLabel="fkT-dl-002"  ×3     ← 3 cell khác nhau cùng trỏ một id
detailTextLabel="fkT-dl-004"  ×1
```

và không có phần tử nào trong toàn bộ storyboard có `id="fkT-tl-002"` hay `id="fkT-dl-002"`. Kiểm tra
bằng script: **19/19 outlet `textLabel`/`detailTextLabel` trong file đều trỏ tới id tồn tại — trừ
đúng 5 outlet của section này.**

Với một cell `IBUITableViewCellStyleSubtitle` mà outlet không nối được, UIKit làm đúng việc của nó:
**tạo label riêng** cho `textLabel`/`detailTextLabel`. Nên trên màn hình có:

* label do storyboard tạo (semibold 17 + system 13, **frame cố định**), và
* label do UIKit tạo (boldSystem 17 + system 13, **đặt theo layout của style Subtitle**),

hai bộ **vẽ chồng lên nhau** với nội dung khác nhau → đúng cái bạn thấy: chữ nhòe/lồng, nửa đậm nửa
mảnh, dòng phụ bị cắt.

Phần "frame cố định" là lỗi thứ hai trong cùng chỗ: 5 cell đó **không có block `<constraints>` nào**,
trong khi mọi cell gốc của Settings đều có (ví dụ cell "Add to Siri…"). Label phụ khai
`numberOfLines="2"` nhưng cao 18 pt ở y=35 ⇒ dòng thứ hai luôn bị cắt.

### 2.2 Đã sửa gì

1. **Dựng lại cả 5 cell** trong `fk14-sec-t0p` bằng script sinh XML (id mới, không trùng):
   * title: `boldSystem 17` — **cùng font với mọi row gốc** (trước là `system semibold 17`, đó là
     nửa còn lại của chữ "lồng");
   * subtitle: `system 13`, `numberOfLines=2`, màu trắng alpha 0.6;
   * mũi tên `Next` 18×18 ở mép phải như các row gốc;
   * **constraint đầy đủ**: title top = contentView.top + 12, leading = `leadingMargin`,
     subtitle.top = title.bottom + 1, subtitle trái/phải theo margin và không chạm mũi tên,
     `bottom >= subtitle.bottom + 12`;
   * `rowHeight=66` giữ nguyên (row gốc 51; 66 là cần thiết vì có 2 dòng — nếu ép 51 thì dòng phụ bị
     cắt lại), `layoutMargins` trái 30 khớp row gốc, `separatorInset` 30, `isSelectable=YES`,
     `style` runtime giữ đúng 1/2/2/2/3 như cũ.
2. **Ghim typography trong code** — `SettingsViewController.configure(forkCell:at:)`:

   ```swift
   cell.textLabel?.font = .boldSystemFont(ofSize: 17)
   cell.detailTextLabel?.font = .systemFont(ofSize: 13)
   cell.detailTextLabel?.numberOfLines = 2
   cell.detailTextLabel?.textColor = Self.forkDetailColor   // trắng 0.6
   ```

   để một lần sửa storyboard sau này không thể làm lệch font lần nữa.
3. **Sửa luôn một lỗi màu**: code cũ đặt `detailTextLabel?.textColor = nil` cho các row "More
   detail", "Certificates", "Export…". `nil` **không** phải "màu mặc định của storyboard" — UILabel
   hiểu `nil` là **đen**, tức chữ đen trên nền tối. Nay dùng `Self.forkDetailColor` (trắng alpha
   0.6); riêng row "Status" vẫn tô màu theo kết quả readiness.

### 2.3 Cách bạn kiểm tra trên máy

Settings → cuộn xuống nhóm thêm của fork. Kỳ vọng:

* 5 dòng: **Status / More detail / Certificates / Export Signing Certificate… / Enable JIT**;
* chữ tiêu đề **đậm, cùng cỡ, cùng độ đậm** với "Background Refresh", "Show Dock…" phía trên;
* mỗi dòng chỉ có **một** dòng tiêu đề và **một** dòng phụ, không chồng chữ, không bị cắt;
* dòng phụ màu xám nhạt, đọc được trên nền tối (trước đây vài dòng gần như vô hình).

---

## 3. Lỗi 2 — Shortcut refresh: server phải tự chạy rồi tự tắt

### 3.1 Chuỗi lỗi cũ (đọc được từ code, không phải phỏng đoán)

```
Shortcuts gọi intent
  └─ iOS mở AltStore ở background
      ├─ application(_:didFinishLaunching…) → EmbeddedServer.shared.start()   ✔ server bật
      └─ applicationDidEnterBackground  → EmbeddedServer.shared.stop()        ✘ server TẮT ngay
            (quy tắc của fork: "server chỉ sống khi app đang mở")
  └─ RefreshAppOperation → FindServerOperation
        └─ chờ 1 s → EmbeddedServer.shared.isRunning == false
              → OperationError.serverNotFound  → refresh thất bại
```

Điểm làm lỗi này khó thấy: server **có** bật, rồi bị chính app tắt 0,1 giây sau đó; log chỉ ghi
"server not found", không nói ai tắt.

### 3.2 Cách sửa: phiên (session) đếm được

File mới `AltStore/EmbeddedServer/EmbeddedServerCoordinator.swift`:

| API | Việc nó làm |
|---|---|
| `beginExternalWork(reason:completion:)` | tăng `sessions`, nhớ **có phải phiên này bật server** (`startedBySession`), giữ `beginBackgroundTask` (tên = reason, để log iOS hiện đúng), `EmbeddedServer.start()` nếu chưa chạy, rồi poll tới khi listening (timeout 5 s) mới trả `completion` — nghĩa là refresh không còn chạy đua với lúc server đang `starting` |
| `endExternalWork()` | giảm `sessions`; **chỉ khi đây là phiên cuối**, app đang **không** ở foreground và server **do phiên bật** thì `EmbeddedServer.stop()`; luôn `endBackgroundTask` |
| `suspendIfIdle()` | thay cho `EmbeddedServer.shared.stop()` ở các chỗ "app vào background": có phiên thì **giữ** server, không có thì tắt như cũ |

Mọi bước ghi journal với phase `server-session`, nên log lần sau đọc được nguyên chuỗi:

```
server-session  Shortcuts: Refresh App: begin (wasRunning=false)
server-session  listening=true
server-session  end (remaining=0)
server-session  server stopped after refresh
```

Nếu bạn thấy `begin` mà **không** có `end`, nghĩa là operation không bao giờ kết thúc (treo) — khác
hẳn với "server not found". Đây là lý do đợt này thêm journal thay vì chỉ sửa im lặng.

### 3.3 Đã nối vào những đâu

| File | Thay đổi |
|---|---|
| `AltStore/AppDelegate.swift:133` | `EmbeddedServer.stop()` → `EmbeddedServerCoordinator.shared.suspendIfIdle()` |
| `AltStore/SceneDelegate.swift:65` | như trên (đường scene của iOS 13+) |
| `AltStore/Intents/Legacy/IntentHandler.swift` | `refreshApps` (đường **iOS 16 / SiriKit cũ**) mở phiên trước, đóng sau |
| `AltStore/Intents/App Intents/RefreshAppIntent.swift` | mở phiên trước khi refresh 1 app; đóng ở **cả** nhánh thành công và nhánh lỗi |
| `AltStore/Intents/App Intents/RefreshAllAppsIntent.swift` | mở phiên; đóng trong `operation.completionBlock` (chạy đúng một lần, sau khi operation kết thúc) |
| `scripts/pbxproj-fork-files.py` | đăng ký file mới ⇒ **60** file fork được compile (đã verify) |

Điểm quan trọng cho máy bạn: iOS **16.7.16** không có App Intents, nên đường bạn thực sự dùng là
`IntentHandler` (SiriKit cũ). Đường đó **đã** được sửa; hai file `*AppIntent.swift` là cho iOS 17+
(máy khác), vẫn sửa cho đồng bộ.

### 3.4 Kỳ vọng khi chạy thật

1. Khoá máy hoặc để AltStore ở background.
2. Chạy shortcut refresh.
3. Kỳ vọng: không báo "server not found"; app được refresh; **sau khi xong, server tự tắt** (bạn mở
   Settings → Status ngay sau đó sẽ thấy "Server: stopped", và journal có dòng `server stopped after
   refresh`).
4. Giới hạn trung thực: iOS chỉ cho app chạy nền ~30 s cho mỗi `beginBackgroundTask`. Nếu refresh
   của bạn lâu hơn (nhiều app, mạng chậm), iOS sẽ gọi handler hết hạn — journal ghi
   `background task expired` và phiên vẫn được đóng đúng khi operation kết thúc, nhưng refresh có
   thể bị iOS tạm dừng giữa đường. Đây là giới hạn của hệ điều hành, không phải của app.

---

## 4. Lỗi 3 — JIT

### 4.1 Log nói gì (nguyên văn)

4 bản ghi `operation: enableJIT` trong `reports.jsonl`, cả 4 giống nhau:

| Trường | Giá trị |
|---|---|
| `domain` / `code` | `AltServer.ServerError` / `11` |
| `error` (raw) | *"AltServer does not support this request."* |
| `rootCause` | `altserver.jitNotAvailableInProcess` |
| `jit.processName` | `Dopamine` / `LiveContainer` |
| `jit.processID` | `unknown` |
| `jit.reason` | *"The embedded server has no debugserver; use JIT-Less mode …"* |

`stderr.log` (1.017 dòng) **không có** dòng nào chứa `jit`/`trollstore`/`magnifier`, và
`operation-journal.jsonl` hiện tại (71 dòng) **không có phase JIT** — chỉ file
`operation-journal.previous.jsonl` có `EnableJITOperation…Context_` begin/end. Nói cách khác: lần bật
JIT ấy chạy qua **operation**, không qua màn Settings mới của đợt 16.

### 4.2 Vì sao đường cũ không thể chạy

`EnableJITOperation` cũ gửi `EnableUnsignedCodeExecutionRequest(udid:processName:)` tới AltServer.
Server phải tự chạy một **debugserver** để attach vào tiến trình app rồi bật `CS_DEBUGGED`. Trong
fork này, "AltServer" là một server **nhúng trong chính app** (`AltStore/EmbeddedServer/*`) — nó
không có, và không thể có, debugserver: debugserver là tiến trình riêng do
`lockdownd`/`MobileDevice` trên **máy tính** khởi chạy. Đường duy nhất trong repo dùng được
debugserver thật là `AltJIT/` — một **CLI trên macOS** (pymobiledevice3 + lldb), không nằm trong app.

Vì vậy thông báo cũ "AltServer does not support this request." là **đúng** — nhưng vô dụng với người
dùng: nó không nói rằng trên máy có TrollStore thì **có** một đường khác chạy được.

### 4.3 Đường chạy được trên máy bạn

Điều kiện (đã chốt từ các đợt trước, và code kiểm tra đúng như vậy):

* app đích có entitlement `get-task-allow` (mọi app **TrollStore cài** từ build này đều có), và
* máy có TrollStore **≥ 2.0.12** (bản thêm "Open with JIT"), và
* **TrollStore → Settings → "URL Scheme" = ON** (khi bật, TrollStore nhận scheme
  `apple-magnifier://`; tắt thì link đó mở app Magnifier của Apple, hoặc không mở gì).

Cơ chế: AltStore mở

```
apple-magnifier://enable-jit?bundle-id=<bundle id>
```

TrollStore nhận, attach vào app đích, bật JIT, rồi tự detach. JIT sống tới khi app đích bị thoát —
AltStore không cần chạy trong lúc đó.

### 4.4 Đã sửa gì trong code

1. **`AltStore/Operations/EnableJITOperation.swift` — thay ruột.** `main()` giờ rẽ nhánh:

   ```swift
   if capability.isJITAvailable, let installedApp = self.context.installedApp {
       self.enableJIT(withTrollStore: installedApp, capability: capability)   // đường máy
       return
   }
   if let error = self.context.error { self.finish(.failure(error)); return }
   self.enableJIT(withServer: capability)                                       // dự phòng, giữ nguyên
   ```

   Chú ý thứ tự: **kiểm tra đường cục bộ trước** `context.error`. Bản cũ chết ngay ở
   `context.error` (server không tìm thấy) trước khi kịp thử bất cứ thứ gì — đó là "chưa bật được"
   mà không có bước nào được thử.
2. **Kiểm tra trước khi mở link** — `JITController.trollStoreSchemeIsRegistered` dùng `canOpenURL`
   (cần `apple-magnifier` trong `LSApplicationQueriesSchemes`; đã thêm vào `AltStore/Info.plist`,
   nếu thiếu thì `canOpenURL` **luôn** trả `NO`). Nhờ vậy thay vì "im lặng không có gì xảy ra", bạn
   nhận được thông báo đúng:

   > *"TrollStore is not answering the apple-magnifier:// link. Open TrollStore → Settings → "URL
   > Scheme" and turn it on, then try again."*

   và trường hợp còn lại:

   > *"TrollStore did not take over the request. Make sure TrollStore 2.0.12 or newer is installed."*
3. **Thêm cấu trúc hỗ trợ** (đúng yêu cầu "thêm các cấu trúc"):
   * `OperationError.jitUnavailable(name:reason:)` — lỗi JIT giờ mang **lý do** thay vì một câu
     chung. `OperationError` trước đây chỉ có `openAppFailed(name:)` không có chỗ đặt lý do.
   * `DiagnosisRecorder.shared.record(..., extraEvidence: JITController.shared.evidence)` — mọi lần
     thất bại ghi kèm bằng chứng: `jit.processName`, `jit.hasGetTaskAllow`, `jit.isSandboxed`,
     `jit.trollstore`, `jit.preferredBackend` và **`jit.schemeRegistered`** (mới). Lần sau log tự
     trả lời được "URL Scheme có bật không" — câu hỏi mà log đợt này không trả lời được.
   * Journal phase `enableJIT` ghi: đi đường nào, backend nào, `schemeRegistered`, và kết quả
     (`handed <bundle-id> to TrollStore` / `failed: <lý do>`).
   * Màn Settings → Enable JIT: thêm dòng **"TrollStore link (apple-magnifier://)"** hiện
     `Registered` / `Not registered — …` để bạn thấy ngay trên máy.
4. **`AppManager.enableJIT(for:)`** không còn bắt buộc `FindServerOperation` khi máy đã có đường cục
   bộ:

   ```swift
   let needsServer = !JITController.shared.capability.isJITAvailable
   let findServerOperation = needsServer ? self.findServer(context: context) { _ in } : nil
   ```

   Trước đây operation luôn phụ thuộc `findServer`, nên mất thêm 1 s chờ rồi mới thất bại —
   giờ chỉ chờ khi thật sự cần server (máy không có TrollStore).
5. Đường server cũ **giữ nguyên**, chỉ thêm một dòng journal nói rõ vì sao không có đường cục bộ
   (`no on-device path: <reason>` lấy từ `JITSupport.unavailableReason`).

### 4.5 Kỳ vọng trên máy bạn

1. TrollStore → Settings → **URL Scheme: ON**. (Nếu mục này không có, TrollStore của bạn cũ hơn
   2.0.12 → cập nhật.)
2. AltStore → Settings → nhóm fork → dòng "TrollStore link" phải ghi **Registered — TrollStore will
   take over.**
3. My Apps → chọn app (ví dụ app bạn muốn JIT) → **Enable JIT**.
   * Kỳ vọng: TrollStore hiện bảng "Open with JIT"/tự mở lại app, app chạy với JIT; AltStore hiện
     thông báo *"Enabling JIT for <app>…"*.
   * Nếu không: đọc câu thông báo — giờ nó nói đúng lý do (scheme tắt / TrollStore cũ / thiếu
     `get-task-allow`).
4. Kiểm chứng JIT thật: trong chính AltStore, Settings → Enable JIT hiện *"JIT in this process:
   enabled (CS_DEBUGGED)"* sau khi TrollStore attach — đây là bằng chứng kernel-level, không phải
   lời hứa của app.

### 4.6 Giới hạn phải nói rõ (không tô hồng)

* App cài bằng **chứng chỉ Apple** (Apple ID free/paid) **không** có `get-task-allow` ⇒ **không**
  bật JIT bằng đường này được, và cũng không bằng đường server (server cần debugserver trên máy
  tính). Với những app đó, chỉ có AltJIT trên macOS hoặc AltServer trên máy tính. Không có cách nào
  vòng qua điều này từ trong app.
* Nếu app đích đã bị iOS kill hoặc đang chạy dưới LiveContainer, TrollStore vẫn attach được, nhưng
  JIT chỉ áp cho tiến trình nó attach — LiveContainer cần bật JIT cho **chính nó** rồi app con thừa
  hưởng (xem README của LiveContainer). Đây là lý do các report cũ ghi `jit.processName =
  LiveContainer` nhưng `processID = unknown`.
* `apple-magnifier` là scheme **dùng chung tên với app Magnifier của Apple**: nếu TrollStore tắt URL
  Scheme, iOS sẽ mở Magnifier. Đó chính là "bấm Enable JIT mà không thấy gì xảy ra" — và là lý do
  bước `canOpenURL` được thêm vào đợt này.

---

## 5. Kiểm chứng tự động đã chạy trong sandbox

| Kiểm tra | Kết quả |
|---|---|
| `Settings.storyboard` parse bằng XML parser | OK |
| Outlet `textLabel`/`detailTextLabel` trong toàn storyboard | 19/19 trỏ tới id **tồn tại** (trước: 5 outlet gãy) |
| Section `fk14-sec-t0p` sau khi dựng lại | 10 label, 5 imageView, 45 constraint, 0 outlet gãy |
| `scripts/pbxproj-fork-files.py --verify` | "AltStore target verified: **60** fork source files are compiled" |
| `scripts/verify-fork-targets.sh` | OK: all fork sources are compiled by the AltStore target (AltSign pin `d882f6b` ✓, `libcorecrypto-ios.tbd` ✓) |
| `scripts/pbxproj-lint.py` | ✓ project.pbxproj hợp lệ (1.407 object) |
| `AltStore/Info.plist` parse | OK, `apple-magnifier` có trong `LSApplicationQueriesSchemes` |
| Build number | 88 → **89** (2 chỗ: Debug + Release của target AltStore) |

Điều **chưa** kiểm chứng được ở sandbox: **biên dịch Swift**. Sandbox này không có Swift toolchain
(đã mất sau turn trước) và không có UIKit/Xcode ⇒ chỉ CI (macOS) mới chứng minh được code biên dịch.
Đây là lý do §6 quan trọng và tại sao tôi không nói "đã chắc chắn chạy" trước khi CI xanh.

---

## 6. Build 89 và CI

* Commit: `89cb9a1` — *"đợt 17: JIT đi đường TrollStore, server sống theo phiên Shortcuts, sửa font
  lồng"* (17 file đổi, +387/−105, thêm 1 file mới).
* Push lên `origin` (`jsjsjwieje658-spec/AltStoreTroll`, nhánh `main`) — **thành công**.
* CI run **46206168557** (workflow_dispatch trên `89cb9a1`) — **đang chạy** lúc viết báo cáo.
  (Run `46206166916` do push tự kích hoạt đã bị `concurrency.cancel-in-progress` huỷ, đúng thiết kế.)
* Repo private ⇒ macOS runner bị tính ×10 phút ⇒ một lượt ~2 giờ. Tôi **không** push commit docs
  ngay, vì `cancel-in-progress` sẽ huỷ chính lượt build đang chạy; docs sẽ push sau khi CI xong.

Khi CI xong, cần đọc:

```
GET /repos/jsjsjwieje658-spec/AltStoreTroll/actions/runs/46206168557/jobs
GET /repos/jsjsjwieje658-spec/AltStoreTroll/actions/runs/46206168557/check-runs   # annotations
```

Ba job kỳ vọng xanh: `ForkKit tests (Linux)`, `iOS build (AltStore target)`, `TrollStore .ipa (device,
unsigned)`. Nếu đỏ, annotation chỉ đúng file/dòng — sửa rồi push lại (mỗi lượt lại ~2 giờ, nên tôi sẽ
đọc kỹ trước khi push).

**Trạng thái release:** chưa tạo. Chỉ tạo `dot17-2.3.12.89` **sau khi** có artifact `.ipa` từ run
xanh và đã kiểm `Info.plist` bên trong ipa ghi `CFBundleVersion = 89` (đúng cách đã làm ở đợt 16 —
đợt 16 đã suýt phát hành một ipa vẫn là build 87).

---

## 7. Checklist trên máy (làm đúng thứ tự)

1. Tải artifact `AltStore-trollstore-ipa` của run xanh (hoặc file trong release `dot17`).
2. TrollStore → cài đè lên bản cũ (không cần xoá; dữ liệu giữ nguyên).
3. Mở AltStore → Settings → xuống nhóm fork:
   * dòng **Status** phải hiện `fork.build = …jit-trollstore-path (2.3.12.89)` ⇒ đúng bản mới;
   * 5 dòng font đồng nhất, không chồng chữ (§2.3);
   * dòng **TrollStore link** = `Registered`.
4. Shortcuts: chạy shortcut refresh khi AltStore đang ở background ⇒ app được refresh, rồi server tự
   tắt (§3.4).
5. My Apps → app đích → **Enable JIT** ⇒ TrollStore attach, app chạy JIT (§4.5).
6. Nếu có gì sai: Settings → **Export Diagnosis Log** rồi gửi lại. Log lần này sẽ có: `fork.build`
   đúng build, phase `server-session` cho Shortcuts, phase `enableJIT` với `schemeRegistered`, và 4
   trường `jit.*` trong mọi report lỗi.

---

## 8. Việc tiếp theo (đợt 18, đề xuất — chờ bạn chọn)

1. **Đọc log của build 89** để xác nhận 3 lỗi đã hết (cần bạn cài và gửi log mới). Đây là bước quan
   trọng nhất; mọi kết luận trên mới là "sửa đúng nguyên nhân", chưa phải "đã thấy chạy".
2. Nếu Shortcuts vẫn hỏng: thêm đường "refresh không cần server" (tải + cài trực tiếp trong app,
   không qua kết nối loopback) — hiện `FindServerOperation` là bắt buộc trong `backgroundRefresh`.
3. Nếu JIT vẫn hỏng: đọc `jit.schemeRegistered` + `jit.hasGetTaskAllow` trong log mới, rồi quyết định
   giữa (a) self-attach cho app không sandbox, (b) hướng dẫn LiveContainer đúng cách.
4. Đổi repo sang **public** để CI nhanh (~13 phút thay vì ~2 giờ) — tôi vẫn chờ bạn quyết, chưa đổi
   quyền repo.

---

## 9. Danh sách file đã đổi trong đợt này

```
AltStore.xcodeproj/project.pbxproj                     build 89
AltStore/AppDelegate.swift                             suspendIfIdle()
AltStore/Info.plist                                    + apple-magnifier (LSApplicationQueriesSchemes)
AltStore/Diagnostics/ForkBuildStamp.swift               stamp jit-trollstore-path
AltStore/EmbeddedServer/EmbeddedServerCoordinator.swift MỚI — phiên Shortcuts
AltStore/Intents/App Intents/RefreshAllAppsIntent.swift phiên cho Refresh All
AltStore/Intents/App Intents/RefreshAppIntent.swift    phiên cho Refresh 1 app
AltStore/Intents/Legacy/IntentHandler.swift            phiên cho đường iOS 16 (SiriKit)
AltStore/JIT/JITController.swift                       trollStoreSchemeIsRegistered + evidence
AltStore/JIT/JITViewController.swift                   dòng trạng thái link TrollStore
AltStore/Managing Apps/AppManager.swift                không chờ findServer khi có đường cục bộ
AltStore/Operations/EnableJITOperation.swift           đường TrollStore + lý do lỗi rõ ràng
AltStore/Operations/Errors/OperationError.swift        jitUnavailable(name:reason:)
AltStore/SceneDelegate.swift                           suspendIfIdle()
AltStore/Settings/Base.lproj/Settings.storyboard        dựng lại 5 cell của fork
AltStore/Settings/SettingsViewController.swift         ghim font + màu phụ
scripts/pbxproj-fork-files.py                          60 file fork
```
