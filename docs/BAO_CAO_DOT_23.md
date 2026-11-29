# Báo cáo đợt 23 — JIT: thiếu **quyền root**, không phải thiếu entitlement

Build **95** · stamp `2026-11-29-trollstore-root-helper-jit` · `2.3.12.95`

---

## 0. Log build 94 nói gì (và nó lật lại giả thuyết cũ)

Bạn gửi `AltStore-Diagnosis-1795939486.txt`. Hai dòng quyết định:

```
jit.target.amfi:      allows          ← app đích (Dopamine) *có* get-task-allow
jit.target.getTaskAllow: true
jit.csopsAfter:       0x22003005      ← vẫn không có CS_DEBUGGED

self-test:  debugged=false attach=0 csops=0x26003005
            (AltStore của chính nó: 0x36003005 — có CS_DEBUGGED)
```

Đọc đúng thì:

* `ptrace` **thành công** (`attach=0`), kể cả với một bản sao AltStore — process chắc chắn có
  `get-task-allow`, `platform-application`, không sandbox;
* `csops` sau đó vẫn **thiếu đúng một bit**: `0x10000000` (`CS_DEBUGGED`), phần còn lại giống hệt
  process cha;
* nghĩa là: syscall đúng, chữ ký đích đúng, và **AMFI vẫn trả lời "không"** rồi `cs_allow_invalid()`
  im lặng return 0 (`bsd/kern/kern_cs.c`).

Vậy biến số còn thiếu **không phải** entitlement của app đích, cũng không phải của AltStore — mà là
**quyền của process gọi `ptrace`**.

---

## 1. Cách TrollStore làm được (đọc mã nguồn, không đoán)

TrollStore cũng **không** bật JIT từ process app. Trong `TrollStore/TSApplicationsManager.m`:

```objc
- (int)enableJITForBundleID:(NSString *)appId
{
    return spawnRoot(rootHelperPath(), @[@"enable-jit", appId], nil, nil);
}
```

và `Shared/TSUtil.m`:

```objc
int spawnRoot(NSString* path, NSArray* args, NSString** stdOut, NSString** stdErr)
{
    ...
    posix_spawnattr_set_persona_np(&attr, 99, POSIX_SPAWN_PERSONA_FLAGS_OVERRIDE);
    posix_spawnattr_set_persona_uid_np(&attr, 0);
    posix_spawnattr_set_persona_gid_np(&attr, 0);
    ...
    posix_spawn(..., &attr, ...);
}
```

Helper (`RootHelper/main.m`) có chốt:

```objc
if(getuid() != 0) { NSLog(@"ERROR: trollstorehelper has to be run as root."); return -1; }
```

và `RootHelper/jit.m` — đúng ba syscall mà fork đã làm từ đợt 18:

```objc
int ret = ptrace(PT_ATTACHEXC, pid, 0, 0);  usleep(100000);  ptrace(PT_DETACH, pid, 0, 0);
```

Khác biệt duy nhất: **process gọi `ptrace` là uid 0**, do `posix_spawn` với persona override.
Root đi qua nhánh "unrestricted debugging" của AMFI — đó là lý do "Open with JIT" của TrollStore
chạy được trên máy không jailbreak trong khi cùng ba syscall gọi từ app thì không.

Ba điểm cần nói rõ, vì chúng là ràng buộc của bạn:

* **không dùng URL scheme** `apple-magnifier://enable-jit` — fork gọi thẳng binary helper;
* **không cần jailbreak** — helper là tiến trình root do hệ thống/TrollStore cài, không có `/var/jb`;
* **không dùng entitlement bị cấm** (`com.apple.private.cs.debugger`, `dynamic-codesigning`,
  `skip-library-validation`).

---

## 2. Đã làm

### 2.1 `TrollStoreJIT` (file mới)

`AltStore/JIT/TrollStoreJIT.swift`:

* tìm `TrollStore.app/trollstorehelper` (dùng lại `TrollStoreHelperRunner.locateHelper()`);
* `posix_spawn` helper với **persona 99 / uid 0 / gid 0**
  (`posix_spawnattr_set_persona_np`, `…_persona_uid_np`, `…_persona_gid_np`, khai báo bằng
  `@_silgen_name` vì là SPI của libsystem);
* argv: `trollstorehelper enable-jit <bundle id>`, stdout/stderr vào file tạm để log của helper vào
  được báo cáo;
* trả `exitCode` + `output` + `helperPath`; `exit -1` có nghĩa "không chạy được as root" hoặc
  "helper là bản embedded đã biên dịch mất lệnh JIT" (`RootHelper/jit.m` chỉ bật `enableJIT` khi
  **không** có `EMBEDDED_ROOT_HELPER`) — thông điệp nói đúng như vậy.

### 2.2 Thang JIT mới

`OnDeviceJITAttacher.enableJIT`:

```
0. đã debugged?                      → xong
1. TrollStore helper enable-jit       ← MỚI, chạy trước
   → chờ 150 ms → csops; có CS_DEBUGGED ⇒ jit.path = trollstoreHelper
2. in-process: task_for_pid + PT_ATTACHEXC/PT_ATTACH + PT_DETACH (như cũ, làm fallback)
3. PT_TRACE_ME cho chính AltStore (như cũ)
4. jailbreak bridge (như cũ, không bắt buộc)
```

Áp dụng cho **cả AltStore lẫn app khác**: nhánh "target là chính mình" giờ thử helper trước (helper
attach vào chính AltStore theo bundle id), rồi mới đến self-attach nặng hơn.

Báo cáo có thêm: `jit.helper.exit`, `jit.helper.path`, `jit.helper.error`, và
`jit.attempts` chứa `helper=<exit>`.

### 2.3 Test JIT mechanism giờ đo cả helper

`runSelfTest()` chạy rồi ghi:

```
jit.selftest.helperExit      0 | -1 | not-run
jit.selftest.helperDebugged  true | false
jit.selftest.debugged        true nếu *bất kỳ* rung nào thành công
```

Kết quả `helperDebugged = true` là bằng chứng dương tính duy nhất có thể có trên máy này — và nó
cũng là thứ chứng minh JIT đã bật cho chính AltStore.

### 2.4 Entitlement mới

`AltStore-TrollStore.entitlements` thêm:

```xml
<key>com.apple.private.persona-mgmt</key>
<true/>
```

Đây chính là key mà **TrollStore.app** mang (xem `TrollStore/entitlements.plist`), và không nằm
trong danh sách entitlement bị TrollStore coi là "crash on launch". Không có nó, persona override bị
từ chối và helper thoát `-1` trước khi kịp attach.

### 2.5 UI tab Settings (bằng code, không sửa storyboard)

Đợt 22 đã chứng minh: sửa 5 cell fork trong storyboard ⇒ văng tab Settings. Nên đợt này **toàn bộ**
phần nhìn là code:

* mỗi hàng fork có **SF Symbol** nhỏ ở đầu dòng (`waveform.path.ecg` / `person.text.rectangle` /
  `checkmark.seal` / `square.and.arrow.up` / `bolt.horizontal.fill`) — vẽ bằng `NSTextAttachment`
  nằm trong chính text của label, không phải view thứ hai;
* **Alt Status** hiện trạng thái bằng chữ **có màu**: xanh (Ready), vàng (Needs attention), đỏ
  (Blocked), xám (Unknown);
* chevron `>` là `.disclosureIndicator` của UIKit, `tintColor` trắng mờ 0.45 cho hợp với asset
  `Next` của các hàng gốc;
* vẫn một dòng, một chevron, không chú thích dưới tên mục.

### 2.6 An toàn crash (rút bài học build 93)

* không đụng `Settings.storyboard` (đã lùi về bản build 92 ở đợt 22, đợt này không sửa);
* mọi thứ mới đều là Swift thuần + `guard` (`indexPath.row < ForkRow.allCases.count` từ đợt 22);
* nếu app vẫn chết, nhật ký đọc được ngay từ
  **Files → On My iPhone → AltStore → AltStore-Diagnostics** (đợt 22), không cần vào Settings.

---

## 3. Kiểm tra

* `scripts/pbxproj-fork-files.py` → **68** file fork được compile; `--verify` ✓
* `scripts/pbxproj-lint.py` ✓ 1423 object / 33357 token
* `scripts/ios16-audit.py` → đúng 3 mục cũ, không phát sinh
* cân bằng ngoặc 6 file đã sửa ✓

---

## 4. Điều cần thử sau khi cài build 95

1. Settings → Enable JIT → **Test JIT mechanism**: câu trả lời bây giờ phải là *"TrollStore's root
   helper works here…"*; nếu không, log ghi `jit.selftest.helperExit` (`-1` = helper không chạy
   được as root, `not-run` = không tìm thấy helper).
2. Mở Delta/UTM, giữ nó đang chạy, rồi Enable JIT → xuất Diagnosis Log. Dòng cần xem:
   `jit.path: trollstoreHelper` + `jit.csopsAfter` có `0x10000000`.

Nếu `jit.path` vẫn là `attach` và `helper=-1`, nghĩa là:
* hoặc bản `trollstorehelper` trong `TrollStore.app` là bản `EMBEDDED_ROOT_HELPER` (một số build
  TrollStore Lite như vậy) — khi đó cần helper độc lập mà TrollStore cài vào hệ thống;
* hoặc `com.apple.private.persona-mgmt` không được giữ lúc cài — kiểm tra bằng
  Settings → Diagnosis (`entitlements.*`) và cài lại IPA qua TrollStore.

Cả hai trường hợp đều đọc được từ log, không phải đoán.
