# Báo Cáo Đợt 28 — Build 100 (`2.3.12.100` · `2026-11-30-deep-target-jit-verify`)

## 1. Phân tích log Build 99 trên máy thật (`iOS 16.7.16 · 20H392`)

Từ `uploads/Logserveralt.txt` và `uploads/AltStore-Diagnosis-1796044742.txt`:

1. **AltStore tự kiểm tra (`Test JIT mechanism` — 6/6 lớp):**
   - Cả hai lần chạy (`20:15:11Z` khi còn pairing/DDI và `20:17:24Z` sau khi `jitClearPairing` với `hasPairing=false`, `ddiMounted=false`) đều **thực sự chạy được JIT 100%**:
     - `inAppRootHelper (persona 99, euid=0)` attach & detach sạch (`P_TRACED=0`).
     - Kernel `SYS_csops`: `0x36003005` (`CS_DEBUGGED=1`, không `CS_KILL`/`CS_HARD`, `userland libc` bị hook che còn `0x26003005`).
     - `vm_region_64`: `cur_prot=0x5` (`R|X`, bỏ `W`), `max_prot=0x7` (`R|W|X`).
     - Thực thi mã máy ARM64 `MOVZ W0, #nonce; RET` trả về đúng nonce ngẫu nhiên (`1291, 12664` và `2494, 16771`) và repatch `RX->RW->RX` đổi kết quả tại chỗ (`1291 -> 22233` và `2494 -> 22878`).
2. **`LiveContainer` (`com.kdt.livecontainer.5D6S67DU8Z`, cài qua AltStore):**
   - `inAppRootHelper` (uid 0) attach & detach thành công trên PID `4029` (`13:15:54Z`: `0x32003004 -> 0x32003005`) và PID `4052` (`13:17:59Z`: `0x32003004 -> 0x32003005`), `P_TRACED=0`.
   - **Khoảng trống phát hiện ở Build 99:**
     - `csopsBefore` (`0x32003004`) đã có sẵn bit `0x10000000` (`CS_DEBUGGED`) trên thiết bị trước khi attach (nhưng thiếu bit `CS_VALID=0x1` cho tới khi attach khôi phục `0x32003005`).
     - `JITTargetVerifier` ở Build 99 mới kiểm tra **4 lớp** (`Mach-O entitlements`, `attach/detach`, `csops`, `alive + P_TRACED=0`), **chưa tự chứng minh bên trong Mach VM (`targetTask`) của chính app đích** rằng `vm_map` của app cài qua AltStore thực sự cho phép cấp phát & chuyển trang `RW->RX` / `RX->RW->RX`, **chưa đếm vùng JIT đang hoạt động**, và **chưa phân biệt nguồn cài (`[TrollStore]` vs `[AltStore]`)** hay liệt kê app cài qua TrollStore trong `Settings → Enable JIT`.
     - Ngoài ra, `enableJIT` bị gắn nhãn nhầm `Stage: Installation (installd)` thay vì `Stage: JIT [jit]`.

---

## 2. Khác biệt bảo mật giữa app cài qua TrollStore và app cài qua AltStore

- **App cài qua TrollStore (như AltStore hoặc app bên thứ 3 cài bằng TrollStore):**
  - Có marker `_TrollStore` / `_TrollStoreLite` cạnh `.app`, dùng CoreTrust fakesign nên kernel có thể nới lỏng ràng buộc chứng chỉ Apple Developer hoặc cho phép `platform-application` / `no-sandbox` / `persona-mgmt`.
- **App cài qua AltStore (`embedded.mobileprovision`):**
  - Chạy trong App Sandbox chuẩn và ký bằng Apple Development certificate + `get-task-allow`. Việc nhìn mỗi bit `CS_DEBUGGED=1` trong `csops` có thể gây dương tính giả nếu sandbox, AMFI hoặc TXM vẫn chặn `vm_protect(..., VM_PROT_READ | VM_PROT_EXECUTE)` trên vùng nhớ của chính app đó.

---

## 3. Các nâng cấp cốt lõi trong Build 100

### A. Probe C xuyên tiến trình 7 lớp (`AltStore/JIT/JITRuntimeProbe.{h,c}`)
Bổ sung `ALTJITProbeInspectTargetPID` & `ALTJITProbeEmitTargetReportLine` (chạy dưới quyền **UID 0** ngay trong `--altstore-jit-helper` sau `PT_DETACH`, hoặc chạy trực tiếp chế độ kiểm tra sống `--verify-target` không làm gián đoạn app):

1. **Layer 1 · Install Origin & Entitlements:** Phân loại `[TrollStore]` (`_TrollStore`/`_TrollStoreLite`) vs `[AltStore / Dev-Signed]` (`embedded.mobileprovision`) vs `[System/Store]`, đọc `CS_OPS_ENTITLEMENTS_BLOB`, `CS_OPS_IDENTITY`, `CS_OPS_TEAMID`, `CS_OPS_CDHASH` và Mach-O (`get-task-allow`, `run-invalid-allow`, `run-unsigned-code`, `dynamic-codesigning`, `no-sandbox`).
2. **Layer 2 · Root Attach & Clean Detach (hoặc `LIVE` Verify-Only):** Xác nhận helper UID 0 attach/detach sạch không treo `EBUSY`.
3. **Layer 3 · Kernel `SYS_csops` & `P_TRACED`:** Giải mã toàn bộ bitmask `CS_SIGNED`, `CS_DEBUGGED`, `CS_GET_TASK_ALLOW`, `CS_ENFORCEMENT`, `CS_REQUIRE_LV`, `CS_VALID`, phát hiện `userland libc` bị mask, xác nhận `P_TRACED == 0`.
4. **Layer 4 · Mach Task Port & Running Threads:** Gọi `task_for_pid` + `pid_for_task` + `task_info(MACH_TASK_BASIC_INFO)` + `task_threads`/`thread_info(THREAD_BASIC_INFO)`, xác nhận `suspend_count == 0`, có thread đang chạy (`running_threads > 0`), không có thread kẹt ở `TH_STATE_STOPPED`.
5. **Layer 5 · Remote `targetTask` `vm_map` JIT W^X & Live Repatch:** Ngay bên trong không gian địa chỉ Mach VM của **app đích** (`targetTask`):
   - `vm_allocate` trang bộ nhớ mới tách biệt → `vm_write` mã ARM64 `MOVZ W0, #nonce1; RET` → `vm_protect(R|X)` (fallback thử `RWX->RX` nếu policy đòi hỏi) → `vm_region_64` xác nhận `cur_prot == 0x5` (đã bỏ `W`) → `vm_read_overwrite` đối chiếu từng byte opcode → repatch `RX -> RW -> ghi nonce2 -> RX` và đọc kiểm tra lại → `vm_deallocate` dọn sạch.
   - **Nếu app cài qua AltStore bị kernel/sandbox từ chối `vm_protect(R|X)` dù `CS_DEBUGGED=1`, Layer 5 sẽ báo FAIL rõ mã `kern_return_t` ngay lập tức.**
6. **Layer 6 · Live Target `vm_map` JIT Memory Scan:** Quét toàn bộ `vm_region_64` của `targetTask` đếm `vm_exec_regions`, `vm_rwx_regions`, vùng JIT ẩn danh (`max_prot` có `W`, `external_pager == 0`, hiện `ACTIVE` + số vùng & `KB`) và vùng `VM_MEMORY_JAVASCRIPT_JIT_EXECUTABLE_ALLOCATOR` / `WebAssembly`, phân biệt rõ app đã map sẵn code JIT đang chạy vs đã sẵn sàng JIT (`READY`).
7. **Layer 7 · Sustained Post-Probe Liveness:** Chờ `120 ms` sau probe, kiểm tra lại `kill(pid, 0)`, `P_TRACED == 0` và `CS_DEBUGGED == 1` (`CS_KILLED == 0`) đảm bảo app đích không bị AMFI kill ngầm.

### B. Danh sách app TrollStore & AltStore + Log chi tiết toàn diện
- `AltStore-Bridging-Header.h` + `DeviceApps.swift` + `JITAppLauncher.swift`: đọc đủ danh sách app cài qua **TrollStore** và **AltStore** qua `LSApplicationWorkspace`, hỗ trợ khớp Team-ID suffix khi mở app qua LaunchServices.
- `JITViewController.swift` (`Settings → Enable JIT`):
  - Hiển thị nút **`Verify Running JIT Apps`** quét và verify 7 lớp toàn bộ app AltStore & TrollStore đang chạy mà không pause tiến trình.
  - Hiển thị section **`LAST TARGET JIT VERIFICATION`** với từng dòng `[PASS]/[ACTIVE]/[READY]/[FAIL]`.
  - Hiển thị section **`APPS (ALTSTORE & TROLLSTORE)`** gắn nhãn `[TrollStore]` / `[AltStore]` + trạng thái chạy (`Running PID ... · CS_DEBUGGED=1`). Chạm vào app cho phép **Enable & Verify JIT (7 Layers)** hoặc **Verify Live JIT Status Only**.
- `EmbeddedServerRequestHandler.swift`, `AppManager.swift`, `JITController.swift`, `MyAppsViewController.swift`:
  - Sửa `stage` của toàn bộ tác vụ JIT sang `.jit` (`Stage: JIT [jit]`).
  - Ghi đầy đủ nguồn cài, decoded `CS_FLAGS`, kết quả 7 lớp và thống kê vùng nhớ JIT vào `ServerActivityLog`, `OperationJournalRecorder`, `DiagnosisRecorder`, và hiển thị toast kết quả verify ngay trên màn hình My Apps.
- Bất biến giữ nguyên: `TrollStoreHelperRunner` chỉ phục vụ cài IPA (`LocalAppInstaller.swift`).
