# Báo cáo đợt 26 — Cơ chế JIT root trực tiếp trong AltStore (`--altstore-jit-helper`), chẩn đoán Dopamine `Allow JIT in Apps`, và log thao tác thành công / thất bại thống nhất

Build **98** · stamp `2026-11-29-inapp-root-jit-and-action-log` · `2.3.12.98`
Commit nền: `71e59b7` (`jsjsjwieje658-spec/AltStoreTroll`)

---

## 1. Phân tích log thiết bị Build 97 (`uploads/văn bản.txt`)

Trên iPhone 8 (`arm64`, iOS 16.7.16, `Dopamine-roothide` + `TrollStoreLite`):
- Lúc `18:05:24` và `18:06:32`, `jit-selftest` đã báo chính xác `jit.selftest.selfHookMasked = "true"` (`jit.csopsRaw = 0x36003005`, `jit.csopsLibc = 0x26003005`): cờ `CS_DEBUGGED` ở kernel đã bật nhưng `systemhook` của `Dopamine-roothide` đang che cờ này trong userland `csops(getpid())` vì tuỳ chọn **`Dopamine → Settings → Allow JIT in Apps`** đang tắt (`gFullyDebugged == false`).
- Lúc `18:06:46`–`18:07:53`, các yêu cầu Enable JIT cho `PojavLauncher` (`com.ncs.gbox.5D6S67DU8Z`, `pid 2195` và `pid 2660`) đã cấp `CS_DEBUGGED` ở kernel (`csops 0x32003005`), nhưng phía `Server Alt` chỉ ghi `"JIT on for PojavLauncher"` mà không hiển thị cảnh báo `systemhook`, trong khi `PojavLauncher` (`LauncherNavigationController.invokeAfterJITEnabled:`) kiểm tra vòng lặp `csops(getpid()) & CS_DEBUGGED` ở userland.
- Ngoài ra, kiểm tra mã nguồn cho thấy hai điểm cần hoàn thiện:
  1. `SetPersonaNP` trong `TrollStoreJIT.swift` khai báo sai 6 tham số thay vì chuẩn 3 tham số (`posix_spawnattr_set_persona_np(attr, 99, 1)` theo `xnu/libsyscall/wrappers/spawn/spawn_private.h` và `TrollStore/Shared/TSUtil.m`).
  2. `TrollStoreJIT` trước đây phụ thuộc vào binary `trollstorehelper` ngoài (`TrollStore.app` / `TrollStoreLite.app`), dù `AltStore-TrollStore.entitlements` đã mang đầy đủ `com.apple.private.persona-mgmt`, `platform-application`, `no-sandbox`, `task_for_pid-allow`.

---

## 2. Những thay đổi trong Build 98

### 2.1. Cơ chế JIT root ngay trong AltStore (`--altstore-jit-helper` + `AltStore/main.swift`)
- Chuyển điểm khởi chạy ứng dụng sang **`AltStore/main.swift`** (gỡ `@UIApplicationMain` khỏi `AltStore/AppDelegate.swift`) để xử lý 3 chế độ tiến trình con trước khi `UIApplicationMain`, Core Data hay `OperationJournalRecorder` khởi động:
  1. `--altstore-jit-helper`: helper root nội bộ chạy với persona `99` (`POSIX_SPAWN_PERSONA_FLAGS_OVERRIDE = 1`, `uid 0` / `gid 0`), phân giải PID đích qua `sysctl(KERN_PROC_ALL)` + `proc_pidpath` (và fallback `RBSProcessPredicate` động), gọi `ALTPtrace(ALT_PT_ATTACHEXC /* 14 */)` → `usleep(100_000)` → `ALTPtrace(ALT_PT_DETACH /* 11 */)` qua `dlsym(RTLD_DEFAULT, "ptrace")` trong `AltStore-Bridging-Header.h` (không cần `<sys/ptrace.h>` vốn không có trong iPhoneOS SDK).
  2. `ALTSTORE_SELF_JIT_DEBUGPROXY_CHILD`: helper tự attach `debugserver` / `DebugProxy`.
  3. `ALTSTORE_JIT_PROBE_CHILD`: tiến trình probe tự thoát nếu `getppid() <= 1` hoặc quá 30 giây.
- **Thứ tự Cơ chế 1 trong `TrollStoreJIT.swift`:** ưu tiên chạy in-app root JIT (`--altstore-jit-helper`), nếu không khả dụng hoặc thất bại mới fallback sang `trollstorehelper` / `trollstorehelper_lite` (với `SetPersonaNP` đã sửa đúng ABI 3 tham số + plain `posix_spawn` fallback), rồi đến Cơ chế 2 (`debugserver` / `DebugProxy`).
- **Tách riêng cold probe cho `runSelfTest()`:** Cơ chế 1 và Cơ chế 2 đều kiểm tra trên từng probe child lạnh mới tinh độc lập (`ALTCSOpsRaw` trước/sau attach), không dùng lại tiến trình đã dính `CS_DEBUGGED`.
- **Readiness & Entitlements:** thêm `personaMgmt` (`com.apple.private.persona-mgmt`) và `taskForPIDAllow` (`task_for_pid-allow`) vào `ReadinessEntitlements`, `EntitlementReader`, `ReadinessEngine`, và evidence của `DiagnosisRecorder`.

### 2.2. Cảnh báo chính xác `Dopamine → Settings → Allow JIT in Apps`
- Cập nhật tên tuỳ chọn thực tế trong `Dopamine-roothide` (`Allow JIT in Apps` thay cho `"Apps JIT"`) và gỡ nhãn cũ `"Jailbreak Bridge"` còn sót trong `JITViewController.swift`, `JITSupport.swift`, `DiagnosisRules.swift`.
- Thêm `selfHookMasked` vào `OnDeviceJITAttacher.Outcome` và `JITAttachReportStore` (`recordSuccess`), cảnh báo rõ ràng trên `ServerActivityLog`, `DiagnosisRecorder`, thông báo kết quả của `EnableJITOperation`, `MyAppsViewController`, và `JITViewController` khi `systemhook` đang che `csops(getpid())`.

### 2.3. Log thao tác thành công & thất bại thống nhất trong `DiagnosisRecorder` (`Diagnosis Log`)
- Giữ nguyên **`ServerActivityLog` (`Settings → Server Alt`) chỉ dành riêng cho embedded AltServer** (không trộn log UI/cài đặt khác).
- Mở rộng `DiagnosisRecorder` (`recordActionSuccess` / `recordActionFailure`, tự bỏ qua user cancellation), thêm các `DiagnosisStage` (`.jit`, `.sources`, `.settings`) và tô màu trạng thái trong `DiagnosisLogViewController` (`Success` xanh lá, `Warning` cam, `Critical` đỏ).
- Ghi nhận cả thành công và thất bại (tránh trùng lặp giữa UI và `AppManager` / `EmbeddedServerRequestHandler`) cho mọi thao tác người dùng: cài đặt / cập nhật / làm mới / kích hoạt / vô hiệu hoá / sao lưu / khôi phục / xoá app / Enable JIT (kể cả qua AltKit ngoài) / mở app / sideload `.ipa` / dọn cache / thêm-xoá-làm mới Source / đăng nhập-đăng xuất Apple ID / thu hồi chứng chỉ / xuất `.p12` / cấu hình & test JIT / Server Status / Patreon / đổi icon / Shortcuts intents.

---

## 3. Kiểm chứng

- `swift test` (Linux `AltStoreForkKitTests`).
- `python3 scripts/pbxproj-fork-files.py --verify`, `python3 scripts/pbxproj-lint.py`, `python3 scripts/ios16-audit.py --root AltStore`, `bash scripts/verify-fork-targets.sh`.
- Kiểm tra toàn bộ 3 job GitHub Actions (`ForkKit tests`, `iOS build`, `TrollStore .ipa`) sau khi push lên `jsjsjwieje658-spec/AltStoreTroll` `main`.
