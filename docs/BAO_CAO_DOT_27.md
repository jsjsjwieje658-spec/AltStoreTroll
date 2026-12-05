# Báo cáo đợt 27 — JIT tự chủ hoàn toàn trong AltStore (3 tầng `ptrace` không phụ thuộc app ngoài) và xác minh thực thi 6 lớp ARM64 W^X

Build **99** · stamp `2026-11-29-self-contained-verified-jit` · `2.3.12.99`
Commit nền: `9e1c385` (`jsjsjwieje658-spec/AltStoreTroll`)

---

## 1. Phân tích log thực tế Build 98 (`uploads/văn bản-2.txt` & `uploads/AltStore-Diagnosis-1796040779.txt`)

Trên iPhone 8 (`arm64`, iOS 16.7.16):
- Cơ chế `--altstore-jit-helper` (persona `99`, `uid 0`) đã bật **`CS_DEBUGGED` ở kernel** (`csopsRaw = 0x36003005`, `P_TRACED = 0`) cho cả tiến trình probe và các ứng dụng đích (`PojavLauncher`, `DolphiniOS`), đồng thời gỡ `trollstorehelper` khỏi hoàn toàn luồng JIT (chỉ giữ lại cho cài đặt `.ipa`).
- Tuy nhiên, `systemhook` trong userland đã che bit `0x10000000` khỏi `csops(getpid())` (`0x26003005`), dẫn tới Build 98 vẫn phát cảnh báo vàng giả về `Allow JIT in Apps` dù kernel đã mở quyền cấp trang mã động (`VM_PROT_READ | VM_PROT_EXECUTE`) bình thường.
- Việc chỉ kiểm tra bit cờ `csops` hoặc mã thoát `0` của helper chưa đủ để khẳng định kernel thực sự cho phép cấp phát, nạp mã máy ARM64, làm mất hiệu lực I-cache, và thực thi trang nhớ không thể ghi (`W^X`).

---

## 2. Kiến trúc Build 99

### 2.1. Động cơ JIT tự chủ 3 tầng trong `AltStore/JIT/TrollStoreJIT.swift`
Không dùng `trollstorehelper` hoặc app ngoài cho JIT:
1. **Rung 1 — `inAppRootHelper` (`--altstore-jit-helper`):** `posix_spawnattr_set_persona_np(&attr, 99, 1)` + `uid 0` / `gid 0`, phân giải PID đích qua `sysctl(KERN_PROC_ALL)` + `proc_pidpath` + khớp `CFBundleIdentifier` chuẩn Team-ID (`bundleIdentifiersMatch`), attach `PT_ATTACHEXC` (`14`) — đợi tiến trình dừng (`waitpid` / `P_TRACED` polling) — detach `PT_DETACH` (`11`) có retry khi `EBUSY`.
2. **Rung 2 — `inAppDirectPtrace`:** Khi `task_for_pid-allow` và `no-sandbox` khả dụng, gọi `ptrace(PT_ATTACHEXC)` → đợi dừng → `ptrace(PT_DETACH)` trực tiếp (qua `dlsym` và fallback `syscall(SYS_ptrace=26)`).
3. **Rung 3 — `inAppSelfTraceMe` (`--altstore-self-traceme`):** Cơ chế tự cấp `CS_DEBUGGED` cho chính AltStore không cần `persona-mgmt`, spawn chính binary gọi `PT_TRACE_ME` (`0`), cha đợi `WUNTRACED`, detach `PT_DETACH` (`11`) rồi kết thúc tiến trình con.

### 2.2. Thăm dò & xác minh JIT 6 lớp thực thụ (`AltStore/JIT/JITRuntimeProbe.{h,c}` + `AltStore/ForkKit/JIT/JITVerification.swift`)
Thay vì chỉ nhìn `waitStatus == 0`, `runSelfTest()` sử dụng tiến trình con lạnh hai ống pipe (`STDIN` / `STDOUT`) độc lập (`ALTJITProbeInteractiveChildMain()`):
1. **Lớp 1 — Baseline trước attach:** `SYS_csops(CS_OPS_STATUS)` chưa bật `CS_DEBUGGED`, chưa bật `CS_KILL`, `P_TRACED == 0`, chưa được phép W^X.
2. **Lớp 2 — Attacher thành công:** Helper root hoàn thành `PT_ATTACHEXC` + `PT_DETACH`.
3. **Lớp 3 — Trạng thái kernel sau attach:** `SYS_csops` xác nhận `CS_DEBUGGED = 1`, `CS_KILL = 0`, `CS_KILLED = 0`.
4. **Lớp 4 — Thoát debugger sạch (`P_TRACED == 0`):** Xác nhận `PT_DETACH` đã hoàn tất để tiến trình không bị treo ở `SSTOP` hoặc mang `SIGSTOP` kẹt lại.
5. **Lớp 5 — Kiểm tra vùng nhớ `vm_region_64` W^X:** Xác nhận vùng cấp phát thực sự mang `PROT_READ | PROT_EXEC` và **không** mang `PROT_WRITE` (`!PROT_WRITE`).
6. **Lớp 6 — Thực thi mã máy ARM64 trực tiếp có bảo vệ tín hiệu (`sigaltstack` + `sigsetjmp`):** Sinh các lệnh `MOVZ W0, #<nonce>; RET` với **3 nonce ngẫu nhiên khác nhau**, kiểm tra `sys_icache_invalidate`, gọi thực thi trả đúng từng nonce, và thử repatch trực tiếp `RX -> RW -> RX` (kèm xử lý `arm64e` `ptrauth` nếu có).

Đối với ứng dụng đích bên thứ 3 (`JITTargetVerifier` + `JITTargetAudit.swift`), AltStore kiểm tra đủ **4 lớp**:
1. Tiền kiểm Mach-O (`get-task-allow` / `Info.plist`).
2. `SYS_csops` của tiến trình đích trước khi attach (kèm tái sử dụng ngay nếu đã `CS_DEBUGGED`).
3. Kết quả attach + retry `PT_DETACH` của helper.
4. `SYS_csops(targetPID)` sau attach xác nhận `CS_DEBUGGED == true` & `P_TRACED == false`.

### 2.3. Gỡ bỏ hoàn toàn cảnh báo Dopamine & làm gọn giao diện `Settings → Enable JIT`
- Gỡ bỏ mọi cảnh báo giả `"Allow JIT in Apps"` / `selfHookMasked` / toast cảnh báo vàng trên `JITViewController`, `EmbeddedServerRequestHandler`, `EnableJITOperation`, `AppManager`, `MyAppsViewController`, và `DiagnosisRules`.
- `JITViewController` ưu tiên hiển thị trạng thái **Self-contained JIT**, kernel `csops`, và kết quả **6 lớp `Run JIT Self-Test`**, đồng thời gom phần pairing / VPN / Debugserver thành mục thu gọn **Legacy Debugserver Fallback** mặc định đóng.

---

## 3. Kiểm chứng tại sandbox trước khi push

- `gcc -std=c11 -Wall -Wextra -Werror` biên dịch `JITRuntimeProbe.c` + chạy test pipe `fork()` kiểm tra `BASELINE` / `INSPECT` / `VERIFY` / `STRAT` / `DONE` và `ALTJITProbeVerifySelfNonFatal`.
- `swift test` (`AltStoreForkKitTests`): **344/344** test pass (gồm `JITSupportTests`, `DiagnosisRulesTests`, và 7 test mới trong `JITVerificationTests` phủ đủ 6 lớp self-test & 4 lớp target verification).
- `swiftc -parse` toàn bộ các file Swift đã chỉnh sửa/tạo mới.
- `python3 scripts/pbxproj-fork-files.py --verify` (`74` file fork trong target `AltStore`), `python3 scripts/pbxproj-lint.py`, và `python3 scripts/ios16-audit.py --root AltStore`.
