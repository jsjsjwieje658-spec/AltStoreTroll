# Build & CI — làm sao để repo này compile được thật

Tài liệu này ghi lại **mọi lỗi build thật** gặp phải khi đưa fork lên GitHub Actions và cách sửa, vì mỗi lỗi ở đây là một giả định sai đã bị compiler bác bỏ.

## 1. Workflow

`.github/workflows/build.yml` có 3 job:

| Job | Runner | Việc |
| --- | --- | --- |
| `ForkKit tests (Linux)` | `ubuntu-latest` + container `swift:6.0` | `swift test` — 109 test cho Diagnosis/Readiness/Loopback/Staging/Anisette-v3 |
| `iOS build (AltStore target)` | `macos-26` (Xcode 26.6) | `xcodebuild` **Debug, iOS Simulator, không ký** + 3 bước kiểm tra tĩnh |
| `TrollStore .ipa (device, unsigned)` | `macos-26` | `xcodebuild` **Release, generic/platform=iOS** → nhúng entitlements bằng `ldid` → zip `Payload/` → artifact `.ipa` |

Nguyên tắc: **không có `|| true`**. Trước đây job từng xanh giả vì pipeline `xcodebuild | tee | grep … || true` che mất exit code — đã bỏ.

Artifact của lần chạy xanh gần nhất: `AltStore-trollstore-ipa` (~47 MB) gồm
`AltStore-trollstore-unsigned.ipa` và `embedded-entitlements.plist` (đã assert có
`platform-application` và `com.apple.private.mobileinstall.allowedSPI`).

## 2. Mười lỗi đã gặp và cách sửa (theo thứ tự xuất hiện)

| # | Triệu chứng | Nguyên nhân thật | Cách sửa |
| --- | --- | --- | --- |
| 1 | `xcodebuild: error: Unable to read project 'AltStore.xcodeproj'` (nhưng job vẫn xanh) | `name = Fork Additions;` — plist kiểu OpenStep **không cho phép giá trị có dấu cách mà không quote**; đồng thời `\|\| true` che lỗi | quote `"Fork Additions"`; viết `scripts/pbxproj-lint.py` (parser plist thật) + bỏ `\|\| true` |
| 2 | `Missing package product 'AltSign-Static'` | AltSign là **local package ở cấp workspace** (`AltStore.xcworkspace`), không phải ở project | build bằng `-workspace`, không phải `-project` |
| 3 | `'AppVersion' is only available in application extensions for iOS 17.4` | target `AltMarketplace` (MarketplaceKit app-extension) kế thừa min 16.0 | đặt `IPHONEOS_DEPLOYMENT_TARGET = 17.4` **riêng** cho target đó |
| 4 | `cannot find 'RefreshAllAppsIntent' in scope` | truyền `SWIFT_ACTIVE_COMPILATION_CONDITIONS=DEBUG` trên command line **áp cho mọi target**, xoá `WIDGET_EXTENSION` của widget | tắt `MARKETPLACE` trong **project** thay vì CLI |
| 5 | `None of the input catalogs contained … 'AppIcon'` | app icon là `AppIcon.icon` (Icon Composer) → cần **Xcode 26** | `runs-on: macos-26` |
| 6 | `cannot find type 'ALTProvisioningProfile'`, `'MarketplaceKitError' is only available in iOS 17.4` | thiếu `import AltSign`; extension/conformance chưa gate availability | thêm import; thêm `@available(iOS 17.4, *)` cho extension + conformance; audit script kiểm theo **declaration** |
| 7 | `'StoreApp' has no member 'publicAltStoreAppID'` | hằng này nằm trong `#if MARKETPLACE` của AltStoreCore | đưa ra ngoài `#if` (dùng chung cho cả hai bản build) |
| 8 | `EntitlementReader`, `SelfTestRunner`, `ReadinessReport` errors | API thật khác giả định: `CFRelease` không nhận `OpaquePointer`; `SelfTestRunner.run` trả `ReadinessReport` trực tiếp; phải `ReadinessEngine().evaluate(...)` | sửa theo API thật, thêm helper C `ALTSecTaskRelease` |
| 9 | `'fill(_:style:)'`, `'withAnimation(_:completionCriteria:_:completion:)'`, `spring(duration:bounce:)`, `Text.foregroundStyle` chỉ có từ iOS 17 | API SwiftUI iOS 17 lọt qua audit heuristic | thay bằng overlay-stroke, `withAnimation` + completion trì hoãn, `spring(response:dampingFraction:)`, `foregroundColor` |
| 10 | `Undefined symbols: _ALTSecTaskCreateFromSelf/_ALTSecTaskCopyValueForEntitlement` | symbol SPI không tồn tại với tên ALT- | resolve bằng `dlsym("SecTaskCreateFromSelf")`, trả NULL nếu thiếu (EntitlementReader báo "unknown" chứ không crash) |
| 11 | `Undefined symbols: _fragmentzip_*` (chỉ device) | project chỉ đặt `LIBRARY_SEARCH_PATHS`, không truyền `-lfragmentzip`; code patch app là **device-only** nên simulator không lộ ra | `"OTHER_LDFLAGS[sdk=iphoneos*]"` = `-lfragmentzip -lcurl -lz` (device-only để không phá build simulator x86_64) |
| 12 | `ld: 64-bit mach-o member 'libcurl_la-gskit.o' not 8-byte aligned` | archive prebuilt tạo bằng `ar` cũ; linker Xcode 26 từ chối, `ar x` cũng không đọc được | `scripts/ar_extract.py` (parser BSD/GNU/fat) + `libtool -static` từng slice + `lipo -create` |

## 3. Kiểm tra tĩnh chạy trước khi build (bắt lỗi rẻ hơn nhiều)

```bash
python3 scripts/pbxproj-lint.py          # plist OpenStep hợp lệ + không có tham chiếu treo
python3 scripts/ios16-audit.py --root AltStore
bash    scripts/verify-fork-targets.sh   # file phải nằm trong Sources phase + swiftc -parse
swift test                               # ForkKit, chạy được cả trên Linux
```

## 4. Build TrollStore .ipa ở máy local

```bash
brew install ldid
scripts/build-trollstore.sh          # repack lib + build + ldid + zip
```

Trên CI, `.ipa` được build ở cấu hình **Release** và **không ký** (không có certificate);
entitlements được nhúng bằng `ldid -S`, TrollStore sẽ giữ nguyên khi cài.

## 5. Điều chưa kiểm chứng được (nói rõ)

* Chưa chạy app trên thiết bị thật: chưa xác nhận được `SecTask` trả đúng entitlement, anisette on-device, và đường `IXAppInstallCoordinator` trên iOS 26.
* `.ipa` trong artifact là **unsigned** — cài qua TrollStore (nó ký lại), không cài được bằng AltStore/Finder.
* Repo là **private**: GitHub Actions tính phút macOS ×10 (gói free ~200 phút macOS/tháng). Chuyển sang public nếu cần build nhiều.

## libcorecrypto stub (2026-11-27)

The `ios-build` job runs `python3 scripts/gen-corecrypto-tbd.py --check` before the
build, and `scripts/verify-fork-targets.sh` fails if the stub is missing, stale, not
linked by the app target, or if `Dependencies/AltSign` is pinned to a commit whose
`Package.swift` defines `MARKETPLACE` (SRP compiled out → sign-in fails with 3020 before
any request). The stub is generated from the submodule's own headers, so a submodule
bump that changes corecrypto fails the check until it is regenerated.
