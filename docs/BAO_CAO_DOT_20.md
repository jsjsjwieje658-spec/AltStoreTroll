# Báo cáo đợt 20 — JIT: tìm ra đúng cơ chế chặn, thêm 2 đường không cần entitlement, UI theo đúng tên bạn đưa

Build: **2.3.12.92** — stamp `2026-11-29-amfi-jailbreak-rung-and-server-console`
Commit nền: `c64f723` (đợt 19) → commit đợt 20 (bên dưới)
Log dùng để chẩn đoán: `uploads/AltStore-Diagnosis-1795934276.txt` (build 91, iOS 16.7.16 / 20H392)

---

## 1. Log build 91 nói gì, và tôi đã đi tới đâu

Trong log có đúng 3 loại sự kiện JIT:

| Lần bấm | Kết quả trong log |
|---|---|
| Enable JIT cho **Dopamine** (`com.opa334.Dopamine-roothide`) | `jit.pid: 1949`, `jit.attempts: attachexc=0, attach=-1 errno=45`, `jit.csopsAfter: 0x22003005`, `jit.tracerCsops: 0x36003005`, `jit.reason: notDebugged` |
| 2 lần sau, cùng app | `OperationError 1011` — “AltStore was denied permission to launch Dopamine.” |
| 2 lần bấm cho **chính AltStore** | `jit.reason: targetIsSelf` |

Đợt 19 tôi đoán “kernel đòi entitlement debugger”. Đợt này tôi đọc thẳng mã nguồn XNU để kiểm tra, và **đoán đó đúng về mặt cơ chế nhưng sai về chỗ đặt điều kiện** — điều này đổi hẳn cách sửa.

### 1.1 `ptrace` trả 0 mà app không được đánh dấu — vì sao

`bsd/kern/mach_process.c` (nhánh `PT_ATTACH`/`PT_ATTACHEXC`), sau khi `kauth_authorize_process(KAUTH_PROCESS_CANTRACE)` cho phép:

```c
SET(t->p_lflag, P_LTRACED);
t->p_oppid = t->p_ppid;
proc_unlock(t);
cs_allow_invalid(t);      /* <-- đây mới là chỗ đặt CS_DEBUGGED */
cs_allow_invalid(p);
```

`cs_allow_invalid()` trong `bsd/kern/kern_cs.c` mở đầu bằng:

```c
if (0 != mac_proc_check_run_cs_invalid(p)) {
    /* "CODE SIGNING: cs_allow_invalid() not allowed: pid %d" */
    return 0;                       /* im lặng, không set gì cả */
}
...
flags = proc_getcsflags(p) & ~(CS_KILL | CS_HARD);
if (flags & CS_VALID) { flags |= CS_DEBUGGED; }
proc_csflags_update(p, flags);
vm_map_cs_wx_enable(proc_map);      /* bật W^X cho task */
```

Nghĩa là: **attach thành công (nên `ptrace` trả 0), nhưng AMFI từ chối `mac_proc_check_run_cs_invalid()` cho app đích, nên kernel bỏ qua `CS_DEBUGGED` mà không báo lỗi.** Đó chính là `attachexc=0` + `csopsAfter 0x22003005` (thiếu bit `0x10000000`) trong log. Không phải lỗi của code ta, và cũng **không thể sửa bằng cách tăng sleep/retry/ptrace kiểu khác** — tôi đã bỏ hẳn hướng đó.

Entitlement làm AMFI đổi câu trả lời là `com.apple.private.cs.debugger`. Đó là thứ bạn đã loại (và TrollStore README ghi rõ nó bị ban trên iOS 15+ A12+, ký vào là app crash lúc mở). Vì vậy đợt này tôi **không dùng** nó, mà thêm hai đường khác không cần entitlement.

### 1.2 Hai đường mới (đều không cần `cs.debugger`)

**Đường A — `PT_TRACE_ME` cho chính AltStore.** Nhánh `PT_TRACE_ME` trong XNU gọi `cs_allow_invalid(p)` **và** `cs_allow_invalid(pproc)` — tức là tự xin bị trace, kernel mới là bên đánh dấu. Đây là lý do 2 lần bấm “Enable JIT cho AltStore” trước đây là ngõ cụt (`targetIsSelf`): process không thể `ptrace` chính nó. Giờ trường hợp đó được xử lý riêng, không đi qua server, và **có kiểm chứng bằng `csops`** chứ không tin lời gọi syscall.

**Đường B — cầu libjailbreak (chỉ khi máy đã jailbreak).** Dopamine có `libjailbreak` với hàm công khai:

```c
int jbclient_platform_set_process_debugged(uint64_t pid, bool fullyDebugged);
```

Nó nhờ daemon của jailbreak chạy đúng `cs_allow_invalid(proc, true)` trong kernel — tức là đúng ba dòng kernel chạy sau khi debugger attach, nhưng do tiến trình được phép sửa `p_csflags` thực hiện. Trong app tôi `dlopen` `/var/jb/usr/lib/libjailbreak.dylib` (và biến thể roothide qua `JB_ROOT_PATH`/`JBROOT`, và `dlsym` trên `RTLD_DEFAULT` nếu thư viện đã nằm trong tiến trình), rồi gọi hàm đó cho pid đích. Không link lúc build ⇒ máy không jailbreak vẫn chạy bình thường, chỉ là bậc thang này báo “missing”.

### 1.3 Thang JIT trong build 92 (theo thứ tự, có kiểm chứng từng bậc)

1. App đã có `CS_DEBUGGED` từ trước → xong.
2. Gọi là chính AltStore → `PT_TRACE_ME` (đường A) → đọc lại `csops`.
3. `task_for_pid` + `ptrace(PT_ATTACHEXC)`, đọc `csops` **trong lúc đang attach**, `PT_DETACH`, đọc lại → nếu có `CS_DEBUGGED` thì xong.
4. Nếu không: gọi cầu libjailbreak (đường B) → đọc lại `csops` → nếu có thì xong.
5. Nếu vẫn không: **báo đúng sự thật**, `jit.reason: amfiRefusedInvalidCode`, kèm `jit.path`, `jit.csopsAfter`, `jit.tracerCsops`, `jit.jailbreak`, `jit.jailbreakReason`. Không còn câu “kernel chỉ set cho tracer có entitlement” mơ hồ nữa.

Mỗi lần JIT thành công, log ghi thêm `jit.path` = `alreadyDebugged` / `selfAttach` / `attach` / `jailbreakBridge` — lần sau nhìn log là biết bậc nào đã cứu.

### 1.4 Lỗi `1011` khi mở app (Dopamine)

`LSApplicationWorkspace openApplicationWithBundleID:` bị từ chối trên máy bạn (2 lần trong log). Đợt này:

1. App đang chạy → **không mở gì cả** (trước đây vẫn thử mở rồi fail).
2. `LSApplicationWorkspace` như cũ.
3. **Đọc `CFBundleURLSchemes` trong `Info.plist` của chính app đích** (app này không bị sandbox nên đọc được `/var/containers/Bundle/Application/<uuid>/<tên>.app/Info.plist`) rồi `UIApplication.open` bằng scheme thật của app đó — đúng thứ một cú tap link sẽ làm.
4. Scheme `altstore-<bundle id>://` (chỉ có với app do AltStore cài).
5. Cùng đường thì báo `needsManualLaunch`: “mở app bằng tay, quay lại bấm lại” — thay cho `1011` cũ.

### 1.5 Điều tôi phải nói thẳng

- Nếu log build 92 vẫn ra `jit.reason: amfiRefusedInvalidCode` với `jit.jailbreak: missing`, thì trên **máy đó, iOS 16.7.16, app đó**, không còn đường nào trong giới hạn bạn đặt ra: không `cs.debugger`, không TrollStore URL, không jailbreak. Lúc đó hai lựa chọn thật là: (a) thử một app thường (LiveContainer / UTM / Delta) thay vì Dopamine, (b) dùng đường jailbreak nếu máy bạn jailbreak (bạn đang có app Dopamine roothide trong danh sách).
- **Dopamine là app jailbreak** — loại app được ký để *không* bị debug; nó là mục tiêu tệ nhất để thử JIT. Nếu bạn muốn JIT cho LiveContainer/UTM thì đó mới là phép thử đúng.

---

## 2. UI — đúng từng chữ bạn yêu cầu

| Yêu cầu | Đã làm |
|---|---|
| Thêm `>` cho các mục còn thiếu | Fork row **tự set chevron lúc chạy**: tìm `UIImageView` trong cell, gán `UIImage(named: "Next")` nếu ảnh nil, bỏ ẩn/alpha; nếu cell không có image view thì mới dùng `accessoryType = .disclosureIndicator`. Không bao giờ 2 chevron (accessory luôn `.none` khi đã có image view). |
| `Status - unknown` → **Alt Status** | Row đổi tên thành `Alt Status — <trạng thái>` (giữ chữ trạng thái vì đó là lý do row tồn tại). |
| `View Error Log` → **View Diagnosis Log** | Đổi trong `Settings.storyboard`. |
| Thêm **Server Alt** | Row mới ngay dưới “View Diagnosis Log”, mở **console log** monospaced, chỉ chứa hoạt động của embedded AltServer (`ServerActivityLog`): listening/starting/stopping, accept/close connection, session begin/end, request `enableJIT`, kết quả JIT, launch LS/scheme. Có nút **Clear** (thùng rác) và **Pause/Resume** để đọc log khi nó đang chạy. |

Không thêm dòng chú thích dưới tên mục, không thêm lại “Background Refresh”/“Add to Siri…”.

---

## 3. Thay đổi kỹ thuật (file nào, làm gì)

**Mới**
- `AltStore/JIT/JailbreakBridge.swift` — `dlopen`/`dlsym` `jbclient_platform_set_process_debugged`, dò `/var/jb/usr/lib/libjailbreak.dylib` + roothide (`JB_ROOT_PATH`, `JBROOT`, `JailbreakRoot`) + `RTLD_DEFAULT`; có `isAvailable`/`origin` cho UI và log.
- `AltStore/ForkKit/Diagnostics/ServerActivityLog.swift` — ring buffer 600 dòng, Foundation-only (test được trên Linux), NotificationCenter để console cập nhật live.
- `AltStore/Diagnostics/AltServerConsoleViewController.swift` — màn console của **Server Alt**.
- `Tests/ForkKitTests/ServerActivityLogTests.swift` — 4 test: cắt dòng cũ nhất, mỗi entry một dòng, cắt theo `maximumEntries`, `clear()`.

**Sửa**
- `AltStore/EmbeddedServer/OnDeviceJITAttacher.swift` — thang JIT 5 bậc như §1.3, `Outcome.via`/`jailbreakOrigin`, `Failure.selfAttachFailed`, `Failure.attachSucceededButNotDebugged` mang thêm lý do jailbreak; đọc `csops` **trong lúc attach** rồi mới detach.
- `AltStore/EmbeddedServer/EmbeddedServer.swift`, `EmbeddedServerCoordinator.swift`, `EmbeddedServerRequestHandler.swift` — ghi `ServerActivityLog` (chỉ log của server), `jit` entries cho request/kết quả.
- `AltStore/JIT/JITAppLauncher.swift` — thang mở app 5 bước (§1.4), đọc URL scheme từ Info.plist của app đích, cache có khoá.
- `AltStore/Operations/EnableJITOperation.swift` — trường hợp “Enable JIT cho chính AltStore” chạy `PT_TRACE_ME` tại chỗ; `needsManualLaunch` thành thông báo hành động được.
- `AltStore/ForkKit/JIT/JITSupport.swift` — backend `.jailbreakBridge`, `JITCapability.hasJailbreakBridge`, `jailbreakBridgeLine(...)`.
- `AltStore/JIT/JITController.swift` — đưa `hasJailbreakBridge` + `jit.jailbreak`/`jit.jailbreakOrigin` vào evidence.
- `AltStore/JIT/JITViewController.swift` — row “Jailbreak bridge” (Available/`đường dẫn` hoặc Missing).
- `AltStore/Settings/SettingsViewController.swift` — `Alt Status`, `ensureChevron`, `TechyThingsRow.altServerConsole`.
- `AltStore/Settings/Base.lproj/Settings.storyboard` — “View Diagnosis Log”, cell **Server Alt** (style middle, chevron `Next`).
- `AltStore/ForkKit/Diagnostics/DiagnosisRules.swift` — root cause `altserver.jitNotAvailableInProcess` viết lại theo đúng cơ chế AMFI, thêm hướng xử lý “thử app thường / dùng đường jailbreak”.
- `AltStore/Diagnostics/ForkBuildStamp.swift` — stamp mới + mô tả đợt.
- `AltStore.xcodeproj/project.pbxproj` — `CURRENT_PROJECT_VERSION` 91 → **92** (2 chỗ).
- `scripts/pbxproj-fork-files.py` — thêm 3 file mới; `--verify` báo **65 file** (đợt 19: 62).

**Kiểm tra đã chạy**
- `python3 scripts/pbxproj-fork-files.py` → `AltStore target patched: 65 fork source files are compiled.`
- `python3 scripts/pbxproj-fork-files.py --verify` → `verified: 65 ...`
- `python3 scripts/pbxproj-lint.py` → `✓ valid old-style plist (1417 objects, 33161 tokens)`
- `python3 scripts/ios16-audit.py` → vẫn 3 mục cũ (AltWidget `.containerBackground`, 2 file AltMarketplace iOS 17.4) — không thêm mục mới.
- CI run `46233393827` (commit `c64f723`, build 91): **success** — job `.ipa` của đợt 19 đã xong (trước đó còn `in_progress`).

---

## 4. Bạn cần thử gì trên máy (theo thứ tự)

1. Cài build **92** (TrollStore).
2. Mở Settings → kiểm tra 3 việc UI: fork row có `>`, row tên **Alt Status**, row **Server Alt** mở console (vào xem có dòng `listen listening in-process` / `session … began` không).
3. Settings → **Enable JIT** → bấm cho **một app thường** đang chạy (LiveContainer / UTM / Delta), **không** phải Dopamine. Rồi xem Settings → **View Diagnosis Log** xuất ra `jit.path`.
4. Nếu vẫn lỗi: gửi log mới. Tôi cần đúng 4 dòng: `jit.path`, `jit.reason`, `jit.csopsAfter`, `jit.jailbreak`. Với 4 dòng đó tôi biết chắc bậc nào chạy và AMFI/JB nói gì.

## 5. Việc tiếp theo (đợt 21, chưa làm)

- Nếu log build 92 cho thấy `jit.jailbreak: available` nhưng vẫn `amfiRefusedInvalidCode` ⇒ đọc thêm nhánh `cs_allow_invalid(proc, fullyDebugged)` của Dopamine để gọi đúng tham số (`fullyDebugged=false` vs `true`) cho roothide.
- Nếu `jit.jailbreak: missing` mà máy đúng là jailbreak ⇒ thêm đường gọi `jbctl`/XPC trực tiếp thay vì `dlopen` (roothide đổi đường dẫn ngẫu nhiên).
- Nếu app thường đã lên JIT: chuyển sang làm cho **My Apps → Enable JIT** tự chọn đúng tiến trình (hiện khớp theo tên tiến trình, app có tên tiến trình khác tên hiển thị vẫn có thể trượt).
