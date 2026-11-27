# Nhúng AltServer vào AltStore — cơ chế, chứng cứ, và phần "AltDaemonModern chưa có"

Tài liệu này giải thích **tại sao** fork này hoạt động, không chỉ **cái gì** đã viết. Mọi đường dẫn file là file thật trong repo.

---

## 1. AltDaemonModern thực chất làm gì

`ichitaso/AltDaemonModern` (fork của `SideStore/AltDaemon`) **không** nhúng server vào AltStore. Nó giữ nguyên kiến trúc XPC của AltServer:

```
AltStore (app, sandbox)  --XPC-->  AltDaemon (launchd job, ngoài sandbox)  --private SPI-->  installd
        │                                   ▲
        └── com.rileytestut.AltServer mach service (đăng ký trong plist)
```

Thành phần:

| Thành phần | Vai trò |
| --- | --- |
| `AltDaemon/main.swift` | `NSXPCListener(machServiceName: "com.rileytestut.AltServer")`, accept loop |
| `DaemonRequestHandler` | Cài lại `RequestHandler` của AltServer (prepareApp, beginInstallation, installProfile, removeApp, anisette…) |
| `AppManager` | Dùng `LSApplicationWorkspace.defaultWorkspace().installApplication(url, withOptions: ["CFBundleIdentifier":…, "AllowInstallLocalProvisioned": true])` |
| Anisette | AuthKit `AKAppleIDSession` (chính) + anisette-v3 qua `URLSessionWebSocketTask` (fallback tự động khi Apple từ chối) |
| Debian package | `launchd` plist + `DEBIAN/postinst` để chạy daemon sau khi cài bằng Sileo/Zebra |

Ba giới hạn cốt lõi:

1. **Bắt buộc jailbreak.** Daemon là binary riêng, cài bằng dpkg, chạy dưới launchd với quyền root. Không jailbreak ⇒ không có launchd job ⇒ không có XPC listener.
2. **Phải có tweak/patch để AltStore biết đường nói chuyện với daemon.** AltStore upstream luôn coi "server" là một *thiết bị khác* (Mac/PC) và chỉ có `Server.ConnectionType.local` (kết nối loopback tới AltServer trên Mac) hoặc `network`. Không có khái niệm "server nằm trong chính app".
3. **Cơ chế -22410 không được xử lý ở tầng app.** Khi iOS 26 đổi `installApplication:withOptions:error:` thành stub trả `unimpErr` (-4), AltDaemonModern thêm nhánh `IXAppInstallCoordinator`, nhưng nếu thiếu entitlement của `installcoordinationd` thì lỗi vẫn nổ ra dưới dạng số và người dùng chỉ thấy "installation failed".

> Chính maintainer của AltDaemonModern xác nhận trên r/jailbreak: "iOS 26 rejects the legacy `LSApplicationWorkspace` installation method with OSStatus error `-4`" và "the previous build was missing the entitlement required by installcoordinationd" ([nguồn](https://www.reddit.com/r/jailbreak/comments/1viskl6/altstore_dopamine_automatic_refresh_without_pc_or/)). Đồng thời AppSync 116 ghi rõ: "iOS 26 turned `-[LSApplicationWorkspace installApplication:withOptions:error:]` into a stub that always fails with unimpErr" ([nguồn](https://github.com/10/AppSync/releases/tag/116.0%2Bcrowbar1)).

## 2. Ba thứ AltDaemonModern **chưa có** (và fork này bổ sung)

### 2.1 Server chạy *trong* app, không cần daemon/tweak

Fork thay XPC bằng **loopback transport trong cùng process**:

* `AltStore/EmbeddedServer/LoopbackConnection.swift` — một `ALTConnection` (protocol Objective-C của AltSign) mà hai đầu nói chuyện bằng `LoopbackChannel` (in-memory, có framing giống `NetworkConnection`: 4 byte length + payload). Nhờ vậy **không phải sửa một dòng nào** trong `FetchAnisetteDataOperation`, `InstallAppOperation`, `RefreshAppOperation`…: chúng vẫn gọi `connection.sendRequest(_:)` như cũ.
* `AltStore/EmbeddedServer/EmbeddedServer.swift` — `EmbeddedServer.shared.start()` tạo listener, nhận request, dispatch sang `EmbeddedServerRequestHandler`. Trạng thái (`state`, `lastErrorDescription`, `numberOfActiveConnections`) được publish qua `NotificationCenter` để UI Settings đọc.
* `AltStore/Server/Server.swift` có thêm `ConnectionType.embedded`, `ServerManager.connectToEmbeddedServer(...)`, và `FindServerOperation` **ưu tiên embedded** trước `local`/`network`. Nghĩa là mọi operation cũ tự động dùng server trong app — không có đường code riêng, không có nhánh chết.

### 2.2 Vòng đời "chỉ khi foreground, khởi động ngay"

Yêu cầu: server chỉ sống khi app đang foreground, và vào app là chạy ngay.

* `AppDelegate.application(_:didFinishLaunchingWithOptions:)` → `EmbeddedServer.shared.start()` **trước** khi UI xuất hiện.
* `applicationWillEnterForeground` → `start()` (idempotent); `applicationDidEnterBackground` → `stop()`.
* `SceneDelegate.sceneWillConnectTo` / `sceneDidEnterBackground` → `start()` / `stop()` cho đường scene-based.
* Khi `stop()`, mọi `LoopbackConnection` đang mở bị `close()` để operation đang chờ nhận lỗi ngay, không treo tới timeout.
* Không bật background mode riêng cho server: `UIBackgroundModes` của upstream (`fetch`, `remote-notification`) vẫn giữ nguyên phục vụ background refresh của app; server nhúng **không** hứa chạy khi app bị treo.

Hệ quả được nói rõ với người dùng trong Settings: nếu app không foreground, `ReadinessEngine` báo *server stopped* và việc cài app sẽ fail-fast với diagnosis `embeddedServer.notRunning` thay vì timeout 60s.

### 2.3 Phân phối bằng TrollStore + entitlements thay cho dpkg

* `AltStore/AltStore-TrollStore.entitlements`: hợp của `AltDaemon.entitlements` (mobileinstall SPI, InstallCoordination, authkit) và `AltStore.entitlements` (app group, keychain), thêm `platform-application`, `com.apple.private.security.no-sandbox`, `com.apple.private.security.container-required=false`.
* `scripts/build-trollstore.sh`: build unsigned → `ldid -S<entitlements>` → zip `Payload/` → `.ipa`. TrollStore giữ nguyên entitlements tuỳ ý khi re-sign ([nguồn](https://github.com/opa334/TrollStore)). Lưu ý từ chính TrollStore: `platform-application` khiến một số phần sandbox *chặt hơn*, nên cần thêm private entitlement bù — đây là lý do file entitlements có cả `no-sandbox` và `storage.*`.
* Vì TrollStore chỉ hỗ trợ tới **17.0** (14.0b2 → 16.6.1, 16.7 RC, 17.0), mục (d) "hạ về iOS 16" không phải cosmetic: **iOS 16 là vùng TrollStore phủ tốt nhất**.

## 3. Luồng cài một app, đọc từ code

```
AppManager.installAsync
  └─ InstallAppOperation (AltStore/Operations/InstallAppOperation.swift)
       └─ ServerManager.connect (→ embedded)
            └─ FetchAnisetteDataOperation        → LocalAnisetteProvider (AuthKit trong app)
            └─ PrepareAppRequest (fileURL)       → EmbeddedServerRequestHandler.handlePrepareAppRequest
                 └─ EmbeddedServerRequestHandler gửi lại BeginInstallationRequest (cùng connection)
                      └─ LocalAppInstaller.installApp(at:bundleIdentifier:activeProfiles:)
                           ├─ iOS < 26: LSApplicationWorkspace.installApplication(withOptions: AllowInstallLocalProvisioned)
                           └─ iOS >= 26 / -4: ALTBeginInstallWithInstallCoordination (IXAppInstallCoordinator)
                      └─ progress 1.0 → InstallAppOperation hoàn tất
```

Điểm quan trọng: `SendAppOperation` được sửa để gửi **file URL** (không phải bytes) khi `connectionType == .local || .embedded`. Với `network` vẫn gửi bytes vì "server" là máy khác. Đây là thay đổi bắt buộc, nếu không embedded server không bao giờ nhận được IPA.

### Tự cài lại chính AltStore (self-install)

Refresh AltStore = thay thế process đang chạy. Xử lý:

1. `isAltStoreBundleIdentifier` (nay nằm ở `AltStore/ForkKit/Support/AltStoreBundleIdentifier.swift`, có unit test) nhận `io.altstore.AltStore`, `com.rileytestut.AltStore`, và biến thể re-sign `com.<TEAMID>.…`.
2. IPA được **stage** vào app group `group.io.altstore.AltStore/io.altstore.self-install-staging` (tồn tại qua lần thay bundle; fallback `temporaryDirectory`), có kiểm tra dung lượng/kích thước và dọn file cũ (`SelfInstallStager`, có test).
3. Trả `progress = 1.0` ngay để client ghi DB và đóng UI, sau đó `DispatchQueue.main.asyncAfter(2s)` mới gọi installd → tránh việc app tự kill mình giữa lúc đang trả lời request.

## 4. Anisette on-device (2 provider, có fallback)

`AltStore/EmbeddedServer/LocalAnisetteProvider.swift` chạy **hai** provider theo thứ tự, và thứ tự này là một phần của bản sửa lỗi đăng nhập:

1. **AuthKit (mặc định)** — `dlopen` AuthKit → `AKAppleIDSession(idmsIdentifier: "com.apple.gs.xcode.auth")` → header cho `developerservices2.apple.com/services/QH65B2/listTeams.action?clientId=XABBG36SBA`; bù `X-Apple-I-MD-LU` bằng `SHA-256(deviceUniqueID)` hex; rewrite `com.apple.dt.Xcode/<ver>` → `com.apple.akd/1.0`.
2. **anisette-v3** (`AltStore/EmbeddedServer/AnisetteV3Client.swift` + wire format thuần Swift ở `AltStore/ForkKit/Anisette/`) — provisioning qua WebSocket `wss://<provider>/v3/provisioning_session` (`GiveIdentifier` → `GiveStartProvisioningData` → `GiveEndProvisioningData` → `ProvisioningSuccess`), `adi_pb` lưu lại, rồi `POST /v3/get_headers` để lấy `X-Apple-I-MD / -MD-M / -MD-RINFO`. Provider mặc định: `ani.sidestore.io`, `.app`, `.zip` (failover theo thứ tự). Không dùng Starscream: `URLSessionWebSocketTask` đã có từ iOS 13.

### Vì sao phải có fallback (đây là root cause của "Failed to perform authentication handshake with server")

Mọi nhánh thất bại trong `ALTAppleAPI+Authentication.m` của AltSign đều ném **cùng một** `ALTAppleAPIErrorAuthenticationHandshakeFailed` (code 20): anisette header Apple không chấp nhận, SRP verify sai, `np`/HMAC sai… Vì thế thông báo người dùng thấy **không phân biệt** được lỗi mạng và lỗi danh tính. Trên iOS 16 AuthKit có thể trả một bộ header mà GSA từ chối → bản chỉ-AuthKit không còn gì để thử → đăng nhập hỏng vĩnh viễn.

Bản sửa gồm ba mắt xích:

* `AuthenticationOperation.performAuthentication(...)` bắt code 20 (so khớp `domain == "com.rileytestut.ALTAppleAPI"` + `code == 20`), gọi `LocalAnisetteProvider.markAuthKitRejected()` rồi thử đăng nhập **đúng một lần** nữa — lần này qua anisette-v3.
* Lựa chọn được **lưu lại** (`fork.anisette.authKitRejected`), nên các lần refresh/cài app sau đó cũng dùng provider đã chứng minh hoạt động trên máy này.
* Server Status có hành động **Reset anisette** (xoá cờ + xoá `adi_pb` đã cache) để người dùng quay lại AuthKit hoặc provision lại từ đầu.

### Dữ liệu nhạy cảm

Provisioning gửi tới provider bên thứ ba: identifier 16 byte ngẫu nhiên (do app sinh, lưu trong `UserDefaults`) và `adi_pb`. Không gửi Apple ID, mật khẩu hay UDID thật. Đây là cùng cơ chế SideStore/AltDaemonModern dùng; nó chỉ chạy khi AuthKit bị Apple từ chối (hoặc khi người dùng bấm Reset rồi self-test).

## 5. Những gì **không** làm (và vì sao)

| Không làm | Lý do |
| --- | --- |
| JIT / `enableUnsignedCode` | Cần `debugserver` + quyền hạ process khác; nằm ngoài phạm vi "cài & refresh app". Handler trả `.unknownRequest` **có chủ đích** và diagnosis ghi rõ "JIT belongs to AltJIT". |
| Chạy server khi app ở background | Yêu cầu của đề bài là foreground-only; iOS cũng không cho giữ socket/loopback vô hạn khi bị suspend. |
| Coi anisette-v3 là provider **chính** | AuthKit là local, không cần mạng và không lộ gì cho bên thứ ba. Provider ngoài chỉ là fallback sau khi Apple từ chối AuthKit. |
| `MARKETPLACE` (MarketplaceKit) trên iOS 16 | MarketplaceKit là iOS 17.4+, xem `IOS16_COMPAT.md`. |

## 6. Cách kiểm chứng

```bash
# 1. Mọi file của fork thật sự được compile (không dead code)
scripts/verify-fork-targets.sh

# 2. Luật diagnosis + tầng thuần Swift (chạy được trên Linux)
swift test          # 109 test, 0 failure

# 3. Build .ipa TrollStore (cần macOS + Xcode)
scripts/build-trollstore.sh
```

Sau khi cài, mở **Settings → Diagnosis**: nếu server không chạy được vì thiếu entitlement, màn hình sẽ ghi đúng entitlement thiếu (đọc bằng `SecTask`), không phải "installation failed (Error 0)".

## Install/refresh failures are recorded (2026-11-27)

`RefreshGroup.set(_:forAppWithBundleIdentifier:)` and `RefreshGroup.finish()` — the only
two funnels every install/refresh result passes through — now write to
`DiagnosisRecorder`. Previously a failed install produced an empty log, which is why the
second on-device report contained nothing but server lifecycle events.
