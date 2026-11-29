# Báo cáo đợt 21 — JIT: đọc chữ ký của *app đích*, tự kiểm tra cơ chế, và chevron thật

Build **93** · stamp `2026-11-29-target-signature-audit-and-selftest` · `2.3.12.93`

---

## 0. Tóm tắt một đoạn

Log của build 92 đã trả lời "attach có chạy không" (`attachexc=0`) nhưng không trả lời được câu hỏi
quan trọng hơn: **ai từ chối** — iOS hay chính app đích. Đợt này làm hai việc để trả lời câu đó bằng
dữ liệu, không bằng phỏng đoán:

1. **Đọc chữ ký của app đích ngay trong máy** (`JITTargetAudit`): AMFI quyết định có bỏ qua
   `CS_DEBUGGED` hay không dựa trên entitlement của **process bị attach**, nên báo cáo giờ ghi
   `jit.target.amfi = allows|refuses` cùng ba khoá `get-task-allow` / `run-invalid-allow` /
   `run-unsigned-code` đọc từ Mach-O của app đó.
2. **Tự kiểm tra cơ chế** (Settings → Enable JIT → **Test JIT mechanism**): spawn một bản sao dùng
   một lần của chính AltStore (chữ ký đã biết là tốt), attach y như đường thật, đọc `csops` của con.
   Kết quả tách đôi được hai khả năng: "app này không thể được đánh dấu debug" hay "firmware này từ
   chối mọi attach".

Kèm theo: `JailbreakBridge` thôi báo sai (`available` trong khi cùng báo cáo ghi `no jailbreak`),
Settings → Server Alt thành console kiểu terminal có nút Back, và **chevron `>`** ở 5 hàng fork đã
sửa đúng nguyên nhân (cell storyboard khai báo `IBUITableViewCellStyleDefault` nên chevron của
storyboard không bao giờ được layout).

---

## 1. Vì sao JIT vẫn lỗi — chuỗi nhân quả đầy đủ

Log build 92 (`uploads/AltStore-Diagnosis-1795936104.txt`), máy iOS 16.7.16 (20H392):

```
jit.pid            2435          (Dopamine)
jit.attempts       attachexc=0, attach=-1 errno=45
jit.csopsAfter     0x22003005
jit.tracerCsops    0x36003005
jit.reason         amfiRefusedInvalidCode
jit.jailbreak      available      ← sai
jit.jailbreakReason no jailbreak  ← mâu thuẫn với dòng trên
```

Đọc `xnu`:

* `bsd/kern/mach_process.c`, nhánh `PT_ATTACH` / `PT_ATTACHEXC`: attach xong kernel gọi
  `cs_allow_invalid()` cho process đích.
* `bsd/kern/kern_cs.c`, `cs_allow_invalid()` bắt đầu bằng:

  ```c
  if (0 != mac_proc_check_run_cs_invalid(p)) return 0;   /* im lặng */
  ...
  p->p_csflags |= CS_DEBUGGED;
  p->p_csflags &= ~(CS_KILL | CS_HARD);
  ```

  Nghĩa là khi AMFI nói "không", `ptrace` **vẫn trả 0**, không có `CS_DEBUGGED`, không có log —
  đúng những gì log ghi.
* AMFI (`proc_check_run_cs_invalid`, bản decompile) hỏi lần lượt: `get-task-allow` →
  `run-invalid-allow` → `run-unsigned-code` → `_permitUnrestrictedDebugging()`. Hết cả bốn thì
  trả 1. **Đây là entitlement của process đích**, không phải của AltStore; và
  `com.apple.private.cs.debugger` là khoá duy nhất chắc chắn đổi được câu trả lời đó — khoá mà
  TrollStore cấm trên iOS 15+/A12+ (crash khi mở app), nên nó không nằm trong phương án.

`0x22003005` có `CS_GET_TASK_ALLOW` (0x4) và `CS_VALID` (0x1) nhưng **không** có `CS_DEBUGGED`
(0x10000000). Tức là app đích *có* `get-task-allow` mà vẫn không được đánh dấu. Có ba khả năng, và
đợt này được thiết kế để phân biệt chúng bằng số liệu chứ không bằng suy luận:

| Khả năng | Dữ liệu nào trong build 93 trả lời |
| --- | --- |
| App đích thiếu entitlement mà AMFI cần | `jit.target.amfi`, `jit.target.getTaskAllow/…` |
| Chính firmware này từ chối mọi attach | `jit.selftest.debugged = false` |
| Cơ chế chạy được, chỉ app đó (Dopamine) là ngoại lệ | `jit.selftest.debugged = true` + `jit.target.*` |

Nói thẳng giới hạn: nếu dòng thứ hai xảy ra (self-test `false`) thì **không có đường nào trong
userland** sửa được trên firmware đó — chỉ jailbreak hoặc debugger của Apple. Đó là lý do phải có
self-test: để không hứa điều không làm được.

---

## 2. `JITTargetAudit` — đọc chữ ký của app đích

File mới `AltStore/JIT/JITTargetAudit.swift`:

* `proc_pidpath(pid, …)` (`@_silgen_name`, libproc) lấy đường dẫn executable của process đang chạy.
* `MachOEntitlements.entitlements(inExecutableAt:)` — code sẵn có của fork, dùng cho fakesign —
  đọc blob `LC_CODE_SIGNATURE`, parse bằng `PropertyListSerialization`.
* Không đọc được thì ghi `unreadable`, **không** ghi "không có entitlement": hai thứ đó khác nhau.

Ghi vào báo cáo (khi Enable JIT thất bại) và vào Server Alt:

```
jit.target.pid            2435
jit.target.executable     Dopamine
jit.target.entitlements   12
jit.target.getTaskAllow   true
jit.target.runInvalidAllow false
jit.target.runUnsignedCode false
jit.target.amfi           refuses
```

Màn Settings → Enable JIT thêm hàng **Last JIT target** hiển thị đúng kết luận đó bằng một câu.

---

## 3. Test JIT mechanism — biến "JIT không chạy" thành một câu trả lời

`OnDeviceJITAttacher.runSelfTest()` (Sections trong Settings → Enable JIT):

1. `posix_spawn` một bản sao executable của chính AltStore với biến môi trường
   `ALTSTORE_JIT_PROBE_CHILD=1`. Bản sao đó, trong `AppDelegate` (rất sớm, trước UIKit), gọi
   `JITController.performJITProbeIfNeeded()` và chỉ `sleep` — nó tồn tại để bị attach.
2. Chờ 400 ms, đọc entitlement của con (chữ ký đã biết: `get-task-allow`, `platform-application`,
   không sandbox).
3. `task_for_pid` → `ptrace(PT_ATTACHEXC)` → 150 ms → `csops` → `PT_DETACH` → 100 ms → `csops`
   — **đúng chuỗi** của đường thật, không phải một bản mô phỏng.
4. `SIGKILL` + `waitpid` con (luôn luôn, kể cả khi lỗi — nhờ `defer`).
5. Ghi `jit.selftest.*` và một câu kết luận vào journal + Server Alt, hiện alert.

Vì sao dùng chính AltStore làm đích: trên máy không jailbreak, **không có** process nào khác mà ta
biết chắc chữ ký. Dùng app của người dùng thì kết quả lại phụ thuộc chữ ký của app đó — đúng cái
biến số cần loại bỏ.

Rủi ro: `posix_spawn` cần bản TrollStore (không sandbox). Nếu bị chặn, kết quả là
`jit.selftest.spawned = false` kèm errno — vẫn là thông tin, không phải im lặng.

---

## 4. `JailbreakBridge`: thôi báo "available" khi không có jailbreak

Build 92 in ra **cả hai** dòng mâu thuẫn trong một báo cáo. Nguyên nhân: `isAvailable` chỉ kiểm tra
`dlsym("jbclient_platform_set_process_debugged")` — mà trên máy từng cài Dopamine, bản libjailbreak
nằm sẵn trên đĩa (kể cả trong bundle app) vẫn `dlopen` được dù máy đã reboot, không còn daemon nào.

Sửa thành ba trạng thái: `available` (có library **và** có jailbreak root), `inactive` (có library,
không có `/var/jb` hay biến môi trường roothide), `missing`. `isAvailable` chỉ đúng khi
`available`; hàng "Jailbreak bridge" trong Settings nói rõ *"Not usable … Ignore this line: JIT does
not need it"*, để không ai còn nghĩ phải jailbreak mới có JIT.

Đồng thời hạ nó khỏi đường chính: nó vẫn là rung cuối trong thang attach, nhưng **không** điều kiện
gì của JIT phụ thuộc vào nó (đúng yêu cầu "không liên quan tới jailbreak").

---

## 5. Chevron `>` — lần này là nguyên nhân, không phải triệu chứng

Lần trước đặt `accessoryType`/`UIImage(named: "Next")` mà vẫn không thấy chevron, vì 5 cell
`fk18c-8YE / K4w / fJG / bI9 / XCK` trong `Settings.storyboard` khai báo:

```xml
<tableViewCell … style="IBUITableViewCellStyleDefault" textLabel="…" imageView="…"/>
```

`IBUITableViewCellStyleDefault` bảo Interface Builder dựng **textLabel do UIKit tạo**; khi cell
được load từ nib kiểu đó, `imageView` của storyboard không được layout/không được dùng — nên chevron
có ảnh cũng không hiện, còn `accessoryType` thì bị chính style đó xử lý theo cách khác.

Đã làm:

* Xoá `style="IBUITableViewCellStyleDefault"` và `textLabel="…"` khỏi **5 cell** → cell thuần, mọi
  subview do storyboard sở hữu.
* `SettingsViewController`: `titleLabel(in:)` (tìm label của chính cell, không dựa `cell.textLabel`),
  `chevronImageView(in:)`, `verifyChevron(on:)` — gọi từ `tableView(_:willDisplay:forRowAt:)`, tức
  **sau khi hàng đã layout**: nếu image view có ảnh thì thôi, nếu không có ảnh view nào thì mới
  fallback `accessoryType = .disclosureIndicator` (không bao giờ cả hai).
* `configure(forkCell:at:)` lấy label qua `Self.titleLabel(in:)` — nên chữ và chevron nằm cùng một
  hàng, giống các hàng gốc của Settings.

---

## 6. Server Alt — console kiểu terminal, có nút Back

Viết lại `AltServerConsoleViewController`:

* nền gần đen `#0D0D0D`, chữ mono **xanh lá** 11.5 pt, `UITextView` chọn/copy được;
* dòng mở đầu `alt-server console — embedded AltServer activity only` + `$ altserver --status`;
* mỗi entry một dòng `HH:mm:ss.SSS  category  message`; con trỏ khối `█` nhấp nháy khi đang theo dõi;
* toolbar: **Clear** · **Pause/Resume** · **Back**, và nút **‹ Settings** ở góc trái trên — hai
  đường thoát rõ ràng (bản trước đã thay nút back bằng "Pause");
* nguồn log vẫn **chỉ** `ServerActivityLog` (embedded server ghi), không lẫn log cài đặt / báo cáo.

---

## 7. Những gì đã kiểm tra được, và những gì không

Đã kiểm tra trong sandbox:

* `scripts/pbxproj-fork-files.py` → **66** file nguồn fork được compile; `--verify` ✓
* `scripts/pbxproj-lint.py` → `✓ valid old-style plist (1419 objects, 33273 tokens)`
* `scripts/ios16-audit.py` → đúng 3 mục cũ (AltWidget `containerBackground`, 2 file MarketplaceKit),
  không phát sinh mục mới
* cân bằng ngoặc/ngoặc vuông/ngoặc nhọn trên 12 file đã sửa ✓

**Không** kiểm tra được trong sandbox: biên dịch Swift thật (`swiftc` cho iOS không có ở đây), chạy
trên máy thật. Nếu build CI đỏ, lỗi sẽ nằm ở các điểm viết mới: `posix_spawn` (chữ ký tham số),
`@_silgen_name("proc_pidpath")`, và chỗ nối `willDisplay` → `verifyChevron`.

---

## 8. Cần gì ở lượt sau (dữ liệu, không phải code)

1. Cài build **93** qua TrollStore.
2. Settings → Enable JIT → **Test JIT mechanism** → chụp/ghi lại câu kết luận (và
   `jit.selftest.*` trong log).
3. Mở **một app do TrollStore cài bình thường** (Delta / UTM / LiveContainer), giữ nó đang chạy,
   rồi Enable JIT cho nó; sau đó xuất Diagnosis Log.
4. Gửi log. Ba khoá sẽ quyết định bước tiếp theo: `jit.selftest.debugged`, `jit.target.amfi`,
   `jit.csopsAfter`.

Nếu `jit.selftest.debugged = true` và `jit.target.amfi = allows` mà vẫn không có `CS_DEBUGGED` thì
kết luận là kernel của 16.7.16 chặn ở tầng khác (không phải AMFI entitlement) — lúc đó hướng đúng
là đọc thêm `kauth_authorize_process`/`P_TRACED` trong log và thử `PT_ATTACH` + `PT_CONTINUE` thay
cho `PT_ATTACHEXC`, chứ không phải thêm entitlement.
