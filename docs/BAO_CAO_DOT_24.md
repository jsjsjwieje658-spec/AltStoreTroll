# Báo cáo đợt 24 — Sửa 4 cụm lỗi JIT & Self-Test trên iOS 16.7.16 (Lockdown TLS, csops hook, Bundle ID, LaunchServices)

Build **96** · stamp `2026-11-29-jit-selftest-tls-csops-fix` · `2.3.12.96`
Commit nền: `51a4a23` (`jsjsjwieje658-spec/AltStoreTroll`)
Log dùng để chẩn đoán: `uploads/AltStore-Diagnosis-1796013377.txt` (build **95**, iOS **16.7.16 / 20H392**, `arm64`, máy có `Dopamine-roothide` / `Palera1n-roothide`)

---

## 0. Log build 95 nói gì (4 cụm lỗi thật)

Từ `uploads/AltStore-Diagnosis-1796013377.txt`:

1. **`csops` bị `systemhook` che `CS_DEBUGGED`:** `JailbreakBridge` trả `rc=0`, nhưng ngay sau đó `csops` cho PID đích (`Dopamine` pid `1425`) vẫn đọc `0x22003005` (thiếu `0x10000000`), trong khi `AltStore` (`pid 1271`, `getpid()`) là `0x36003005`.
   - Đối chiếu mã nguồn `roothide/Dopamine-roothide` (`systemhook/src/main.c`): trên `arm64` (non-`arm64e`), `systemhook` hook `csops` / `csops_audittoken` bằng `litehook_hook_function` để xoá `CS_DEBUGGED` khi `pid != getpid()`, trong khi bên trong nó gọi `syscall(SYS_csops, ...)`.
2. **`trollstoreHelper` thoát `3` (`ESRCH`) & `OperationError 1011` che mất lỗi thật:**
   - `EnableJITOperation` truyền `installedApp.bundleIdentifier` (bundle ID gốc, không phải `bundle.bundleIdentifier` / `resignedBundleIdentifier`), chưa gửi `bundleIdentifier` qua `EnableUnsignedCodeExecutionRequest`, và `JITTargetAudit` gọi `deletingLastPathComponent()` 2 lần nên không đọc được `Info.plist` của `<App>.app/<Binary>`.
   - `AltStore-TrollStore.entitlements` thiếu các quyền launch (`com.apple.springboard.launchapplications`, `com.apple.frontboard.launchapplications`, `com.apple.springboard.opensensitiveurl`), nên `LSApplicationWorkspace` bị từ chối.
   - `JITAppLauncher.bundleURL(for:)` chỉ quét dạng `<root>/<uuid>/<app>.app`, bỏ qua `.app` trực tiếp dưới `/Applications`, `/var/jb/Applications` và `.jbroot-*/Applications`.
   - `OperationError.errorFailureReason` cho `.openAppFailed` (`1011`) bỏ qua `_failureReason` và `EnableJITOperation.attachError` dùng `OperationError.jitUnavailable` (tức `.openAppFailed`), khiến mọi lỗi `debugserver` sau khi app đã chạy bị hiện sai thành `"AltStore was denied permission to launch …"`.
3. **Lockdown `debugserver` lỗi `SSL_read failed.` ở `11.58s` & `ddiMounted` báo sai:**
   - `LockdownHeartbeatSession.start` giải phóng handle `lockdown` ngay sau `heartbeat_new`, và `attachViaLockdownTCP` mở nhiều `LockdownClient` rời rạc cho AMFI / DDI / `debugserver`.
   - `LockdownDebugSession` thiếu các thiết lập OpenSSL `1.1.1l` chuẩn của `libimobiledevice` / `idevice` / `pymobiledevice3` (`@SECLEVEL=0`, `TLS1_VERSION`, `SSL_OP_LEGACY_SERVER_CONNECT`, SNI `"Device"`, `RootCertificate` vào store/chain + fallback `RootCertificate`/`RootPrivateKey` + TLS 1.2), timeout socket chỉ `10s`, và gửi `"++"` + `QStartNoAckMode` (khác chuẩn RSP trên iOS 16 `DVTSecureSocketProxy`).
   - `runSelfTest()` gán `ddiMounted = true` ngay cả khi lỗi nằm ở `.pairingMissing` / `.endpointUnreachable` / `.developerModeDisabled`.
4. **Probe child cho self-test:** nếu child thoát sớm trước khi kịp attach hoặc ghi nhầm vào journal/stderr của process chính (do `AppDelegate` khởi chạy `OperationJournalRecorder.shared.start()` trước các entrypoint con), kết quả self-test bị nhiễu.

---

## 1. Đã sửa

### 1.1 Đọc `csops` cấp kernel (`ALTCSOpsRaw`)
- `AltStore/AltStore-Bridging-Header.h`: thêm `ALTCSOpsRaw(pid_t, uint32_t, void *, size_t)` gọi `(int)syscall(SYS_csops, ...)` (`SYS_csops = 169`) kèm `#pragma clang diagnostic ignored "-Wdeprecated-declarations"`.
- `AltStore/JIT/JITController.swift`: thêm `codeSigningFlagsRaw(of:)`, `codeSigningFlagsLibc(of:)`, và `codeSigningFlagsComparison(of:)` (trả cả `raw`, `libc`, `hookMasked`). `codeSigningFlags(of:)` ưu tiên `ALTCSOpsRaw` rồi fallback `csops` libc.
- `AltStore/EmbeddedServer/OnDeviceJITAttacher.swift`: `enableJIT` và `runSelfTest()` dùng `codeSigningFlagsComparison(of:)` và ghi log khi phát hiện hook userspace che dấu bit (`raw != libc`).

### 1.2 Khớp Bundle ID, LaunchServices & báo đúng lỗi
- `AltStore/AltStore-TrollStore.entitlements`: thêm `com.apple.springboard.launchapplications`, `com.apple.frontboard.launchapplications`, `com.apple.springboard.opensensitiveurl` (không đụng 3 entitlement bị A12+ iOS 15+ cấm).
- `AltStore/ForkKit/JIT/JITSupport.swift` & `AltStore/JIT/JITTargetAudit.swift`: thêm `JITSupport.bundleIdentifier(forExecutableURL:fileManager:)` đọc đúng `Info.plist` của `.app` / `.appex`; `JITTargetAudit.Report.evidence` thêm `jit.target.bundleID`.
- `Shared/Server Protocol/ServerProtocol.swift`, `AltStore/Operations/EnableJITOperation.swift`, `AltStore/EmbeddedServer/EmbeddedServerRequestHandler.swift`: truyền `bundleIdentifier` (`bundle.bundleIdentifier ?? installedApp.resignedBundleIdentifier`) qua `EnableUnsignedCodeExecutionRequest` vào `OnDeviceJITAttacher.enableJIT`; ưu tiên `targetAudit?.bundleIdentifier` khi đã có PID sống và thử `trollstoreHelper` thêm một lần với `fallbackBundleID` nếu khác nhau.
- `AltStore/JIT/JITAppLauncher.swift`: quét thêm `/var/jb/Applications` và `<applicationContainerRoot>/.jbroot-*/Applications`, hỗ trợ cả `*.app` trực tiếp lẫn lồng trong container UUID.
- `AltStore/Operations/Errors/OperationError.swift` & `AltStore/Operations/EnableJITOperation.swift`: `.openAppFailed` trả về `_failureReason` nếu có; `attachError` trả về `OperationError.forbidden(failureReason:)` thay cho `.openAppFailed` (`1011`).

### 1.3 Lockdown `debugserver` TLS & session liên tục (OpenSSL 1.1.1l)
- `AltStore/ForkKit/JIT/JITProtocolSupport.swift`: `PairingFileClassifier.extractLockdownIdentityMaterial(from:)` trả `LockdownIdentityMaterial` gồm `hostCertificatePEM`, `hostPrivateKeyPEM`, `rootCertificatePEM?`, `rootPrivateKeyPEM?`.
- `AltStore/JIT/DeveloperDiskImageService.swift`: thêm `ensureLegacyMounted(using:host:pairingBytes:osMajor:osMinor:progressHandler:)` để dùng chung một `LockdownClient`.
- `AltStore/EmbeddedServer/OnDeviceJITAttacher.swift`:
  - `LockdownHeartbeatSession` giữ handle `lockdown` gốc tới khi `stop()` / `deinit`.
  - `attachViaLockdownTCP` giữ một `controlLockdown` xuyên suốt AMFI check → Legacy DDI → `startLockdownDebugServerService`.
  - `LockdownDebugSession.upgradeToTLS`: `SSL_CTX_set_security_level(ctx, 0)`, `SSL_CTRL_SET_MIN_PROTO_VERSION = TLS1_VERSION`, `SSL_OP_LEGACY_SERVER_CONNECT`, `ALL:!aNULL:!eNULL:@SECLEVEL=0`, SNI `"Device"`, nạp `RootCertificate` vào `X509_STORE` + `SSL_CTRL_EXTRA_CHAIN_CERT`, `SSL_VERIFY_NONE`, timeout socket `30s`, bỏ `"++"` và `QStartNoAckMode`, chi tiết hoá `lastOpenSSLError` (`SSL_get_error`, `errno`, TLS version, cipher, queue OpenSSL), và retry 1 lần với `(RootCertificate/RootPrivateKey, TLS1_2_VERSION)` nếu handshake hoặc gói RSP đầu tiên gặp lỗi transport (không retry sau khi đã nhận packet hoặc khi timeout).

### 1.4 Cô lập child probe & test
- `AltStore/AppDelegate.swift`: chạy `JITController.performSelfJITHelperIfNeeded()` và `JITController.performJITProbeIfNeeded()` **trước** `OperationJournalRecorder.shared.start()`.
- `AltStore/EmbeddedServer/OnDeviceJITAttacher.swift`: kiểm tra `waitpid(..., WNOHANG) == 0` trong `spawnSelfTestProbeChild()`, sửa nhánh phân loại lỗi `runSelfTest()`, và log đầy đủ `evidence` + `notes`.
- `Tests/ForkKitTests/JITProtocolTests.swift` & `Tests/ForkKitTests/JITSupportTests.swift`: thêm unit test cho `LockdownIdentityMaterial` (đủ và thiếu `RootPrivateKey`) và `JITSupport.bundleIdentifier(forExecutableURL:)`.

---

## 2. Kiểm chứng

- `python3 scripts/pbxproj-fork-files.py --verify` → ✓ (`72 fork source files are compiled`)
- `python3 scripts/pbxproj-lint.py` → ✓
- `python3 scripts/ios16-audit.py --root AltStore` → ✓ (`No unguarded iOS 17-only API usage found`)
- `python3 scripts/audit-appgroup-unwraps.py` → ✓ (`273` file Swift)
- `python3 scripts/audit-ldid-usage.py` → ✓ (`269` file Swift)
- `python3 scripts/gen-corecrypto-tbd.py --check` → ✓
- `bash scripts/verify-fork-targets.sh` (trên bản checkout đủ `.git`) → kiểm tra cả 6/6 mục (gồm `AltSign` gitlink `d882f6b00d8fd434429e0df2074026109d25a687`).
- **Giới hạn môi trường sandbox:** không có `swift` / `swiftc` / Xcode SDK nên `swift test` (Linux) và biên dịch iOS thực tế phải chạy trên GitHub Actions sau khi push.

---

## 3. Cần kiểm tra sau khi cài build 96

1. Chạy **Settings → Enable JIT → Test JIT mechanism**, xuất Diagnosis Log: kiểm tra `jit.selftest.evidence` (`ddiMounted`, `probeDebugged`, `jailbreakBridgeWorked`, `notes`, và thông điệp `SSL_get_error`/cipher nếu vẫn có lỗi TLS).
2. Thử **Enable JIT** cho một app ngoài AltStore (ví dụ Delta / UTM / Dopamine): kiểm tra `jit.bundleIdentifier`, `trollstoreHelper`, `raw` vs `libc` `csops`, và kết quả `lockdownDebugServer`.
