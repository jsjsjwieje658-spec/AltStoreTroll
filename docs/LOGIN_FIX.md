# Sửa lỗi đăng nhập Apple ID trên iOS 16.7.16 (20H392)

Tài liệu này ghi lại ca lỗi thật, bằng chứng, root cause và bản sửa — để lần sau không
phải suy luận lại từ đầu.

## 1. Triệu chứng (báo cáo Server Status trên máy thật)

| Mục | Giá trị |
| --- | --- |
| iOS | 16.7.16 (20H392), fork 2.3.3 |
| Embedded server | `listening`, `connections = 0` |
| Entitlements | `platform-application`, `no-sandbox`, `mobileinstall` → **present** |
| Signing certificate | No certificate stored |
| Apple ID | Not signed in |
| TrollStore | **Not detected** |
| Profile directory | `/var/MobileDevice/ProvisioningProfiles` — "not writable" |
| Lỗi khi đăng nhập | **"Failed to Log In — Failed to perform authentication handshake with server."** |

## 2. Root cause

### 2.1 Lỗi đăng nhập = `ALTAppleAPIErrorAuthenticationHandshakeFailed` (code 20)

Chuỗi gọi: `AuthenticationOperation.signIn` → `authenticate(appleID:password:)` →
`FetchAnisetteDataOperation` → loopback `AnisetteDataRequest` → `LocalAnisetteProvider`
→ `ALTAppleAPI.authenticate(...)` (GSA `init`/`complete`, SRP).

`AltSign/Apple API/ALTAppleAPI+Authentication.m` ném code 20 ở **mọi** nhánh hỏng:
`ALTPBKDF2SRP` nil, `ccsrp_client_process_challenge != 0`, `verify_session` false,
`np` nil / HMAC sai, `ALTDecryptDataCBC` nil. Message người dùng thấy vì thế **không**
cho biết là lỗi mạng, lỗi mật khẩu hay lỗi danh tính anisette. Bản chỉ có AuthKit
không có nhánh thứ hai, nên khi GSA từ chối header AuthKit thì đăng nhập hỏng mà
không có cách nào tiến tiếp.

**Bản sửa:** `AuthenticationOperation` bắt (domain, code) = (`com.rileytestut.ALTAppleAPI`, 20),
bật cờ `authKitRejected` (lưu bền), rồi thử lại **một lần** qua anisette-v3.

### 2.2 "TrollStore: Not detected" là báo sai

`EntitlementReader.isLikelyTrollStoreInstalled` đòi `platform-application` **và** một
trong các path `/var/mobile/Library/TrollStore`, `/private/preboot/trollstore`, `/var/jb`.
TrollStore 2.x trên iOS 16 không-jailbreak không tạo path nào trong số đó, và có thể bị
xoá sau khi đã cài app → app cài bằng TrollStore bị báo "Not detected" dù entitlements
đủ (đúng như JSON báo cáo).

**Bản sửa:** nhận diện bằng dấu hiệu fakesign thật sự — có `platform-application` +
`no-sandbox` **và** bundle không có `embedded.mobileprovision`. App do Apple ký luôn có
profile nhúng; app fakesign thì không.

### 2.3 "Profile directory: not writable" là báo sai

`AppReadinessEnvironment` dùng `FileManager.isWritableFile(atPath:)`. Hàm này trả
**false khi path chưa tồn tại**, mà `/var/MobileDevice/ProvisioningProfiles` chỉ được
installd tạo ở lần cài profile đầu tiên. Trên máy mới, thư mục chưa có → UI báo đỏ dù
việc ghi hoàn toàn có thể làm được.

**Bản sửa:** luôn chạy probe thật (`createDirectory(withIntermediateDirectories:)` +
ghi/xoá 1 byte), và khi thất bại thì hiển thị **lý do POSIX** kèm path
(`profilesDirectoryProbeError`).

### 2.4 Diagnosis map sai hướng

Trước đây lỗi này rơi vào rule TLS (`network.tls`, -1200/-1202/-9802) — tức là đổ lỗi
cho mạng/proxy trong khi request **đã tới** Apple và bị từ chối. Đã thêm
`DiagnosisRules.resolveAppleIDError` cho domain `com.rileytestut.ALTAppleAPI`
(codes 2, 3, 4, 13, 18, 19, 20 + mặc định), đứng **trước** các rule mạng.

## 3. Thay đổi trong code

| File | Thay đổi |
| --- | --- |
| `AltStore/ForkKit/Anisette/AnisetteV3Protocol.swift` | Wire format anisette-v3 (identifier 16B, event/request JSON, header response, endpoint, lookup plist, header Apple) — thuần Foundation, test trên Linux |
| `AltStore/ForkKit/Anisette/AnisetteSHA256.swift` | SHA-256 portable (CryptoKit không có trên Linux) |
| `AltStore/EmbeddedServer/AnisetteV3Client.swift` | HTTP + `URLSessionWebSocketTask`: lookup → provisioning session → `adi_pb` → `get_headers`; retry khi `-45061` |
| `AltStore/EmbeddedServer/LocalAnisetteProvider.swift` | 2 provider + `markAuthKitRejected()` / `resetPreference()` / `lastProvider` |
| `AltStore/Operations/AuthenticationOperation.swift` | `performAuthentication(...)`: retry đúng một lần sau code 20 |
| `AltStore/Diagnostics/EntitlementReader.swift` | Nhận diện TrollStore bằng fakesign |
| `AltStore/EmbeddedServer/LocalAppInstaller.swift` | Probe thư mục profile + lưu lý do lỗi POSIX |
| `AltStore/Diagnostics/AppReadinessEnvironment.swift` | Luôn probe, đưa provider + probe error vào environment |
| `AltStore/ForkKit/Readiness/{ReadinessEnvironment,ReadinessEngine}.swift` | Field mới `anisetteProvider`, `anisetteFallbackProvisioned`, `profilesDirectoryProbeError`; item anisette nói rõ provider nào đã chạy |
| `AltStore/Diagnostics/SelfTestRunner.swift` | Bỏ semaphore chặn 20 s (không đủ cho provisioning), dựng environment trên main queue (Core Data) |
| `AltStore/Diagnostics/EmbeddedServerStatusViewController.swift` | Hành động **Reset anisette** |
| `AltStore/ForkKit/Diagnostics/DiagnosisRules.swift` | Rule cho `ALTAppleAPIErrorDomain` |

## 4. Kiểm chứng

```bash
swift test                                  # 109 test, trong đó 24 test mới cho anisette-v3 + rule Apple ID
python3 scripts/pbxproj-fork-files.py --verify   # 29 file fork được compile
bash scripts/verify-fork-targets.sh
python3 scripts/ios16-audit.py --root AltStore
```

Trên máy: Settings → Server Status → self-test phải cho thấy
`On-device anisette — Working` kèm provider (`AuthKit` hoặc `anisette-v3`), và
`TrollStore — Detected` với ghi chú "fakesigned install". Sau khi đăng nhập Apple ID
thành công, mục *Provisioning profile directory* mới có ý nghĩa (installd tạo thư mục
ở lần cài app đầu tiên); nếu vẫn đỏ, câu detail chứa lý do POSIX cụ thể.
