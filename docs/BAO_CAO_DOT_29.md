# Báo Cáo Đợt 29 — Build 101 (`2.3.12.101` · `2026-11-30-jit-ui-filter-and-csops-clarity`)

## 1. Kết quả kiểm chứng Build 100 trên máy thật (`iOS 16.7.16 · 20H392`)

Từ `uploads/Log.txt` và `uploads/AltStore-Diagnosis-1796051102.txt`:

1. **`Test JIT mechanism` (AltStore) và `PojavLauncher` (`com.ncs.gbox.5D6S67DU8Z` [AltStore]):**
   - `Test JIT mechanism` đạt **6/6**: `inAppRootHelper (persona 99, euid=0)` attach & detach sạch (`P_TRACED=0`), kernel `SYS_csops` = `0x36003005` (`CS_DEBUGGED=1`, userland `libc` `0x26003005`), thực thi ARM64 `MOVZ W0; RET` + repatch `RX->RW->RX` thành công (`6478, 10856 -> 24024`).
   - `PojavLauncher` (`PID 5300` và `PID 5377`) đạt **7/7** cả qua thao tác thủ công và `EnableUnsignedCodeExecutionRequest`, kernel `CS_DEBUGGED=1` (`0x32003005`), remote `targetTask` `vm_map` W^X xác nhận, và phát hiện **6 vùng JIT đang hoạt động (`96 KB`)**.

2. **Ba vấn đề thực tế bộc lộ từ `Log.txt` + giải mã nguyên nhân PojavLauncher treo `"Kiểm tra cho JIT"`:**
   - **Vấn đề 1 — Lọc sai danh sách app & lộ chính `AltStore` (`PID 5297`):**
     - `DeviceApps.installed()` chỉ lấy `applicationType == "User"` (bỏ sót app TrollStore đăng ký `"System"`, đồng thời kéo theo toàn bộ app App Store như CapCut, Discord, Gmail, Drive, Free Fire VN… mang nhãn `[Unknown]`).
     - `JITTargetAudit.classifyOrigin` chưa kiểm tra metadata App Store (`SC_Info/` và `../iTunesMetadata.plist`), đồng thời `JITTargetAudit` dùng `plist.keys.sorted()` khiến nhị phân App Store khai báo `<key>get-task-allow</key><false/>` (như `Bem / com.heygo.bem`, `CS_GET_TASK_ALLOW=0`) bị hiểu nhầm là có `get-task-allow`.
     - `JITViewController` chỉ kiểm tra `Bundle.main.bundleIdentifier` (`io.altstore.AltStore`) trên nhánh chính, bỏ qua `AltStoreBundleIdentifier.isAltStore` và dòng `com.rileytestut.AltStore` cũ trong Core Data, nên AltStore tự match vào tiến trình của chính nó (`PID 5297`).
   - **Vấn đề 2 — Layer 4 báo `FAIL` giả khi app iOS bị RunningBoard đưa về nền (`suspend=1`):**
     - Khi chạy `Verify Running JIT Apps`, `PojavLauncher` (`PID 5300`) và `ESign` (`PID 5248`) đang ở nền nên iOS RunningBoard tăng `task_suspend_count = 1` trong khi `stopped_threads = 0` và `P_TRACED = 0`. Layer 4 đòi `taskSuspendCount == 0` tuyệt đối nên báo `FAIL` (`6/7`) oan.
   - **Vấn đề 3 — Cách hiển thị `userland csops` và bố cục UI `Settings → Enable JIT`:**
     - `AltStore` thực tế đã cấp `CS_DEBUGGED=1` trong kernel cho `PojavLauncher`, nhưng `POSTATTACH` trên `getpid()` (`raw=0x36003005`, `libc=0x26003005`) cho thấy `userland libc csops(getpid())` bị che bit `CS_DEBUGGED`. Vì `PojavLauncher` gọi `csops(getpid(), ...)` qua `libc` trong `viewDidLoad` và vòng lặp `invokeAfterJITEnabled`, màn hình `"Kiểm tra cho JIT"` của nó có thể vẫn báo chưa có JIT dù kernel đã bật trừ khi bỏ qua hook `csops` hoặc bật tùy chọn bỏ qua chờ JIT trong PojavLauncher.
     - Ngoài ra, nhãn `[masked]` xuất hiện trên dòng cross-PID (`Target PID != getpid()`) dễ gây hiểu nhầm (một số hook tự thân luôn ẩn `CS_DEBUGGED` khi tra cứu `pid != getpid()`), và màn hình `JITViewController` đang dàn trải quá nhiều dòng chi tiết thô.

---

## 2. Thay đổi trong Build 101

1. **Lọc chuẩn nguồn cài & loại bỏ App Store + AltStore khỏi danh sách đích:**
   - `MachOEntitlements.activeEntitlementKeys(fromPlistData:)` (`AltStore/ForkKit/Support/MachOEntitlements.swift`): tách key có giá trị `<false/>` (như `<key>get-task-allow</key><false/>` trên app App Store) khỏi danh sách entitlement kích hoạt, vẫn giữ đúng `totalEntitlementCount`.
   - `JITTargetInstallOrigin.classify(...)` + `isSideloadedJITOrigin` (`AltStore/ForkKit/JIT/JITVerification.swift`) và `JITTargetAudit.hasStoreMetadata(bundleURL:)` (`AltStore/JIT/JITTargetAudit.swift`): kiểm tra `_TrollStore`/`_TrollStoreLite`, `embedded.mobileprovision`, đường dẫn hệ thống, `SC_Info`/`../iTunesMetadata.plist`, và fallback đọc Mach-O entitlements đang bật.
   - `DeviceApps.sideloadedApps()` (`AltStore/Intents/DeviceApps.swift`) + `JITAppLauncher.swift`: quét cả `"User"` và `"System"` trong LaunchServices, loại bỏ `com.apple.*`, `AltStoreBundleIdentifier.isAltStore(...)`, `Bundle.main.bundleURL`, chỉ giữ `.trollStore` và `.altStoreOrDevSigned`.
   - `JITViewController.swift`: lọc chặt theo `DeviceApps.sideloadedApps()`, `AltStoreBundleIdentifier.isAltStore(...)`, `Bundle.main.bundleURL`, và `proc.pid != getpid()` (kể cả trên fallback đồng bộ từ Core Data và `runVerifyAllRunningApps()`).

2. **Sửa Layer 4 `iOS bg-suspended` & chuẩn hóa báo cáo `userland libc csops(getpid())`:**
   - `JITTargetVerifier.evaluate(_:)` (`AltStore/ForkKit/JIT/JITVerification.swift`):
     - Layer 4 chấp nhận `taskSuspendCount > 0` khi `stoppedThreads == 0 && !traced` và ghi rõ `(iOS bg-suspended)`; vẫn báo `FAIL` nếu có thread bị dừng (`stoppedThreads > 0`) hoặc `P_TRACED == 1`.
     - Layer 3 ghi nhãn trung tính `cross-pid libc=` thay cho `[masked]` khi kiểm tra tiến trình khác PID.
   - `JITController.swift` (`isSelfUserlandCSOpsMasked`, `selfUserlandMaskExplanation`) & `OnDeviceJITAttacher.swift`:
     - Chỉ đối chiếu `raw` vs `libc` trên chính `getpid()`; khi kernel `CS_DEBUGGED=1` mà `libc csops(getpid())` thiếu bit này, phát `jit.selfUserlandCSOpsMasked` / `jit.userlandCSOpsNote` và giải thích rõ tại sao app tự kiểm tra `libc csops(getpid())` (như PojavLauncher) vẫn có thể báo chưa thấy JIT.

3. **Làm gọn giao diện `Settings → Enable JIT` (`AltStore/JIT/JITViewController.swift`):**
   - Nhóm `ALTSTORE JIT` gọn: trạng thái JIT Engine, nút `Enable JIT for AltStore` (khi chưa debugged), `Test JIT mechanism`, dòng tóm tắt `Last Self-Test (6/6)` (chạm để mở popup 6 lớp), `Verify Running JIT Apps`, và dòng ghi chú `Userland libc csops Masked` (chỉ hiện khi thực sự phát hiện trên `getpid()`).
   - Nhóm `LAST VERIFICATION` thu gọn còn 1 dòng có disclosure indicator (chạm để mở chi tiết 7 lớp).
   - Nhóm `APPS (ALTSTORE & TROLLSTORE)` chỉ hiện app sideload; nhóm `ADVANCED` thu gọn mặc định ở cuối và bỏ khối chữ `HOW IT WORKS`.

---

## 3. Kiểm tra tự động

- `swift test` (`AltStoreForkKitTests`): **347/347** test pass (gồm 2 test mới kiểm chứng `JITTargetInstallOrigin.classify`, `<key>get-task-allow</key><false/>`, Layer 4 `iOS bg-suspended` vs `stoppedThreads`, Layer 3 `cross-pid libc=`, và `AltStoreBundleIdentifier`).
- `swiftc -parse` toàn bộ các tệp Swift sửa/thêm trong `AltStore/`: pass.
- `scripts/pbxproj-fork-files.py --verify`, `scripts/pbxproj-lint.py`, `scripts/ios16-audit.py --root AltStore`: pass.
- `CURRENT_PROJECT_VERSION` nâng từ `100` lên `101`; `ForkBuildStamp.identifier` = `"2026-11-30-jit-ui-filter-and-csops-clarity"`.
