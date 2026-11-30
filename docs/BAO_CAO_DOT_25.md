# Báo cáo đợt 25 — Loại bỏ false positive `alreadyDebugged` và chuẩn hoá JIT về đúng 2 cơ chế thật (`TrollStoreJIT` + `debugserver`)

Build **97** · stamp `2026-11-29-jit-two-mechanism-fix` · `2.3.12.97`
Commit nền: `0036e79` (`jsjsjwieje658-spec/AltStoreTroll`)

---

## 1. Nguyên nhân gốc rễ xác minh từ mã nguồn `Dopamine-roothide`, `LiveContainer`, `PojavLauncher_iOS`, `TrollStore`

1. **False positive `alreadyDebugged` ở Build 96 (`OnDeviceJITAttacher.swift`):**
   - Trên thiết bị `arm64` (như iPhone 8 iOS 16.7.16 chạy `Dopamine-roothide`), hàm `cs_allow_invalid()` trong `Dopamine-roothide` (`kernel.c`) tự bật bit kernel `CS_DEBUGGED` (`0x10000000` -> `0x32003005`) cho các tiến trình ngay khi khởi chạy, **ngay cả khi `gFullyDebugged == false`** (`Dopamine Settings → Apps JIT` tắt) khiến `systemhook` (`csops_hook` trong `systemhook/src/main.c`) tiếp tục xoá `CS_DEBUGGED` về `0x22003005` khi `LiveContainer` hoặc `PojavLauncher` gọi `csops(getpid(), ...)`.
   - Trong Build 96, nhánh early-return `alreadyDebugged` ở đầu `OnDeviceJITAttacher.enableJIT` và `enableJITForSelf` nhìn thấy `0x32003005` từ `ALTCSOpsRaw` và trả về `.success(via: "alreadyDebugged")` ngay lập tức — **bỏ qua hoàn toàn cả `TrollStoreJIT` lẫn `debugserver`**.
2. **Loại bỏ cơ chế thứ 3 (`JailbreakBridge`):**
   - `JailbreakBridge` (`jbclient_platform_set_process_debugged` trong `libjailbreak.dylib`) chỉ tác động vào `cs_allow_invalid` phía kernel và không thay đổi trạng thái `systemhook` (`gFullyDebugged`) hay thực sự attach qua `ptrace`/`debugserver`.
   - Theo kiến trúc của dự án, JIT chỉ dùng đúng **2 cơ chế**:
     1. **Cơ chế 1 (`TrollStoreJIT`):** `trollstorehelper` / `trollstorehelper_lite enable-jit <bundleID>` (không cần pairing).
     2. **Cơ chế 2 (`debugserver` / `DebugProxy` via `IDevice`):** Lockdown TCP (`DVTSecureSocketProxy` + OpenSSL `LockdownDebugSession`) trên iOS 14–16, `CoreDeviceProxy` trên iOS 17.0–17.3, `RemotePairing` trên iOS 17.4–26+.

---

## 2. Đã sửa

1. **Xoá hoàn toàn `alreadyDebugged` early return (`AltStore/EmbeddedServer/OnDeviceJITAttacher.swift`):**
   - Xoá khỏi `enableJIT`, `enableJITForSelf`, và gỡ `wasAlreadyDebugged` khỏi `Outcome` cũng như nhánh kiểm tra `runSelfTest()`.
   - Khi bấm Enable JIT, AltStore luôn chạy Cơ chế 1 (`TrollStoreJIT`) trước (nếu có và không bật `txmMode`), sau đó rơi xuống Cơ chế 2 (`debugserver`) nếu Cơ chế 1 không khả dụng hoặc thất bại.
   - Bỏ điều kiện `afterFlags != tracerFlags` ở cuối `attachViaLockdownTCP` và `executeRSDDebugProxySession` để không bỏ sót trường hợp đích không debug được trên iOS gốc (nơi cả AltStore lẫn đích đều có cờ `0x22003005`).
   - Ghi lại `stderr`/`stdout` của helper tự attach (`spawnDetachedSelfHelper`) và giữ đủ lỗi cả `primary(Host)` lẫn `fallback(Root+TLS1.2)` trong `withDebugSessionFallback`.
   - `runSelfTest()` thực thi thật cả `TrollStoreJIT.enableJIT` (với bundle ID của AltStore) lẫn `debugserver` trên probe child.
2. **Gỡ bỏ hoàn toàn `JailbreakBridge`:**
   - Xoá `AltStore/JIT/JailbreakBridge.swift` và cập nhật `scripts/pbxproj-fork-files.py` + `AltStore.xcodeproj/project.pbxproj` (`71` file fork được biên dịch).
   - Xoá `JITBackend.jailbreakBridge` và `JITCapability.hasJailbreakBridge` trong `JITSupport.swift`, cập nhật `JITController.swift`, `JITViewController.swift`, `DiagnosisRules.swift`, và `Tests/ForkKitTests/JITSupportTests.swift`.
3. **Phát hiện `systemhook` che `csops(getpid())` và hỗ trợ `trollstorehelper_lite`:**
   - `JITController.codeSigningFlags(of:)` tách rõ: dùng `libc csops` cho `getpid()` (`self`) và `ALTCSOpsRaw` (`SYS_csops`) cho tiến trình khác (`pid != getpid()`). Thêm `isSelfHookMasked` + evidence `jit.csopsRaw` / `jit.csopsLibc` / `jit.selfHookMasked` và cảnh báo trong `JITViewController` / `SelfTest` / journal nếu Dopamine `systemhook` đang che `CS_DEBUGGED` ở userland (`Dopamine → Settings → Apps JIT`).
   - `TrollStoreHelperPlan`, `TrollStoreHelperRunner`, và `TrollStoreJIT` bổ sung `trollstorehelper_lite` (`allCandidateHelperPaths`) bên cạnh `trollstorehelper`, giữ nguyên `candidateHelperPaths` cũ.
4. **Cập nhật phiên bản & build stamp:**
   - `CURRENT_PROJECT_VERSION = 97` (`2.3.12.97`).
   - `ForkBuildStamp.identifier = "2026-11-29-jit-two-mechanism-fix"`.

---

## 3. Kiểm chứng tĩnh tại chỗ

- `python3 scripts/pbxproj-fork-files.py --verify` → `71 fork source files are compiled`.
- `python3 scripts/pbxproj-lint.py` → `valid old-style plist`.
- `python3 scripts/ios16-audit.py --root AltStore` → `No unguarded iOS 17-only API usage found`.
- `python3 scripts/audit-appgroup-unwraps.py` & `python3 scripts/audit-ldid-usage.py` & `python3 scripts/gen-corecrypto-tbd.py --check` → OK.
- `bash scripts/verify-fork-targets.sh` (chạy trên bản checkout đầy đủ `/tmp/check-repo`) và `swift test` / biên dịch iOS trên GitHub Actions sau khi push.
