# Hỗ trợ iOS 16 — đã làm gì, kiểm chứng tới đâu

Upstream AltStore 2.3.3 đặt `IPHONEOS_DEPLOYMENT_TARGET = 17.4` và dùng API iOS 17 ở nhiều nơi.
Mục tiêu của fork: **một .ipa chạy từ iOS 16.x đến 26.x**, giữ nguyên các tính năng mới (embedded server, diagnosis, readiness).

Vì sao iOS 16 là mốc đúng: TrollStore (kênh phân phối của fork) chỉ phủ **14.0b2 – 16.6.1, 16.7 RC, 17.0** ([nguồn](https://github.com/opa334/TrollStore)). Một bản build cần iOS 17.4+ sẽ không cài được trên gần như toàn bộ máy TrollStore.

---

## 1. Trạng thái hiện tại

| Hạng mục | Trạng thái | Kiểm chứng |
| --- | --- | --- |
| `IPHONEOS_DEPLOYMENT_TARGET` 17.4 → **16.0** | ✅ xong | `grep` trong `project.pbxproj`; `scripts/pbxproj-fork-files.py --verify` assert `16.0` |
| `@Observable` → `ObservableObject` (`FediverseInteractionsView`, `AppTracker`) | ✅ xong | `scripts/ios16-audit.py` sạch |
| `ContentUnavailableView` → `AltContentUnavailableView` | ✅ xong | file mới `AltStore/Components/AltContentUnavailableView.swift` |
| `onChange(of:) { old, new in }` (iOS 17) → một tham số | ✅ xong | audit sạch |
| MarketplaceKit (iOS 17.4+) | ✅ có guard | `AppMarketplace` vẫn `@available(iOS 17.4, *)`; 3 call site không guard đã bọc `#available`; `PendingAppInstall`/`InstallationError` được annotate |
| Luật diagnosis/readiness thuần Swift | ✅ có test chạy được | `swift test` → 109 test, 0 failure |
| **Compile app-target thật** | ⚠️ **chưa** | môi trường làm việc là Linux, không có iOS SDK. Phải chạy `xcodebuild` trên macOS (xem §4) |

Nói thẳng: phần Swift thuần (ForkKit) đã được compiler thật và test thật. Phần UIKit/app-target mới được **kiểm tra tĩnh** bằng hai script (`ios16-audit.py`, `verify-fork-targets.sh`) + đọc API thật của từng lớp được gọi (`CollapsingTextView.isCollapsed/maximumNumberOfLines`, `ErrorLogTableViewCell` outlets, segue `showErrorLog`/`showErrorDetails`, action `clearLoggedErrors:`/`exportDetailedLog:`). Không có lời hứa "đã build thành công" nào trong tài liệu này.

## 2. Delta cụ thể và cách xử lý

### 2.1 Observation framework

| File | Trước | Sau | Ghi chú |
| --- | --- | --- | --- |
| `AltStore/Managing Apps/AppTracker.swift` | `@Observable class AppTracker`, `@State private(set) var tracker`, `.environment(tracker)`, `@Environment(AppTracker.self)` | `@available(iOS 17.4, *) class AppTracker: ObservableObject`, `@ObservedObject`, `.environmentObject(tracker)`, `@EnvironmentObject` | `AppLibrary` bản thân đã 17.4+, nên giữ gate; chỉ đổi cơ chế quan sát |
| `AltStore/Components/FediverseInteractionsView.swift` | `@Observable class …: UIView`, `.environment(self)`, `@Environment(FediverseInteractionsView.self)` | `ObservableObject`, `.environmentObject(self)`, `@EnvironmentObject` | View này không publish property nào; con chỉ đọc → ngữ nghĩa không đổi. Nếu sau này cần thay đổi observable, phải thêm `@Published` |

Vì sao không chỉ "nâng min lên 17": `@Observable` là macro mới, không có shim; mọi generic `@Environment(Type.self)` sẽ không compile ở 16.

### 2.2 SwiftUI iOS 17 API

* `ContentUnavailableView` (2 chỗ ở `FediverseLikesView`): thay bằng `AltContentUnavailableView` (VStack + SF Symbol + title/message, có `accessibilityElement(children: .combine)`).
* `onChange(of:)` 2 tham số: đổi về closure 1 tham số (API iOS 14+). Không mất chức năng vì code không dùng `oldValue`.
* `containerBackground` (AltWidget): đã nằm trong `#available(iOS 17, *)`; widget target kế thừa 16.0 nên guard đó vẫn đúng.
* `uniformAcrossSiblings` (`FeaturedViewController`): thuộc `UICollectionLayoutSectionOrthogonalScrollingBehavior`, iOS 17+; đã nằm trong nhánh `if #available(iOS 17, *)`, nhánh còn lại dùng `.paging`.

### 2.3 MarketplaceKit

`MARKETPLACE` là compilation condition ở cấp project (`SWIFT_ACTIVE_COMPILATION_CONDITIONS = "DEBUG MARKETPLACE"`). MarketplaceKit chỉ có trên iOS 17.4+, và chính upstream hard-fail:

```swift
guard #available(iOS 17.4, *) else { fatalError("MARKETPLACE builds don't support iOS versions prior to 17.4") }
```

Quyết định: **bản phân phối TrollStore không định nghĩa `MARKETPLACE`** (`scripts/build-trollstore.sh` truyền `SWIFT_ACTIVE_COMPILATION_CONDITIONS=` rỗng). Nhờ vậy:

* toàn bộ nhánh Marketplace (`AppMarketplace`, `AppTracker`, `CommissionManager`, `InstallMarketplaceAppViewController`) không được dùng trên iOS 16;
* nhưng file vẫn **có mặt trong target và vẫn compile** (vì đã annotate `@available(iOS 17.4, *)`), nên không có "dead file" và bản build cho iOS 17.4+ vẫn dùng được;
* 3 call site từng thiếu guard đã được bọc: `SceneDelegate.redeemPALPromo` (báo "PAL promos require iOS 17.4 or later"), `MyAppsViewController` (bỏ refresh marketplace), `AppBannerView` (bỏ nhánh giá BR).

## 3. Cách kiểm tra tĩnh (chạy được ngay trên Linux)

```bash
python3 scripts/ios16-audit.py --root AltStore     # API iOS 17 không guard → exit 1
scripts/verify-fork-targets.sh                     # file fork phải nằm trong Sources phase
```

`ios16-audit.py` là heuristic có chủ đích bảo thủ: nó chỉ chấp nhận `#if MARKETPLACE`, `#available(iOS 17/18/26…)`, `@available(iOS 17/18/26…)` trong cùng scope, và **không** chấp nhận `#available(iOS 15, *)` (một guard 15 không nói gì về nhánh 17). Vì vậy nó bắt được đúng lỗi thật ban đầu (12 chỗ) và hiện tại sạch.

Giới hạn đã biết: heuristic không hiểu `#if canImport`, không phân tích availability của từng method (ví dụ gọi method `@available(iOS 17)` trên type 16), không thay thế được compiler.

## 4. Việc còn lại (cần máy macOS)

```bash
xcodebuild -project AltStore.xcodeproj -scheme AltStore -destination 'generic/platform=iOS' \
  -derivedDataPath build CODE_SIGNING_ALLOWED=NO SWIFT_ACTIVE_COMPILATION_CONDITIONS= build
```

Checklist khi build lần đầu trên macOS (theo thứ tự dự kiến sẽ lỗi):

1. Bridging header: `AltStore/AltStore-Bridging-Header.h` đã thêm `LSApplicationWorkspace`, `ALTBeginInstallWithInstallCoordination`, `SecTask` SPI. Nếu Xcode báo trùng khai báo với header khác trong `Dependencies/`, xoá bản trong bridging header.
2. `#if MARKETPLACE` bật: kiểm tra `AppTracker`/`AppMarketplace` cùng tồn tại (đã annotate).
3. Storyboard: scene `g8a-Rf-zWa` → `DiagnosisLogViewController`, `xB2-Se-VVg` → `DiagnosisReportViewController`; outlet `textView`, `clearLogButton`, `exportLogButton`; action `clearLoggedErrors:`, `exportDetailedLog:`, unwind `unwindFromErrorDetails:` (tất cả đã có sẵn trong storyboard gốc).
4. `SettingsViewController` gắn `SettingsReadinessHeaderView` làm `tableHeaderView` trong `viewDidLoad` (đã code) — nếu header cao bất thường, kiểm tra `fittingHeight(forWidth:)`.

## 5. Rủi ro đã biết (không giấu)

* `LoopbackConnection` gọi `inbound.onClose { … }`; API này được giả định là có trên `LoopbackChannel` (thuần Swift, **đã compile và test trên Linux** ⇒ an toàn).
* `EntitlementReader` phụ thuộc `ALTSecTaskCreateFromSelf`/`ALTSecTaskCopyValueForEntitlement` khai báo trong bridging header; nếu linker báo thiếu, thay bằng `SecTaskCreateFromSelf` (có trong Security.framework, không cần SPI).
* iOS 16 chưa có `IXAppInstallCoordinator` mới: nhánh InstallCoordination chỉ chạy khi `LSApplicationWorkspace` trả `-4`, và trên iOS 16 đường cũ vẫn hoạt động bình thường ⇒ không hồi quy.
* Trên iOS 16, `UIDevice.isJailbroken` và `MarketplaceKit` không ảnh hưởng; nhưng **`Info.plist` vẫn khai `UIBackgroundModes`** cho refresh của app — không liên quan server nhúng (foreground-only).

## Private libcorecrypto on iOS 16

AltSign's Apple ID SRP exchange calls Apple's private `libcorecrypto`
(`/usr/lib/system/libcorecrypto.dylib`, present in the dyld shared cache since iOS 13
and re-exported by libSystem). The iOS SDK has no linker stub for it, so the fork ships
`Dependencies/libcorecrypto-ios.tbd` (generated by `scripts/gen-corecrypto-tbd.py`) and
links it **weakly**. At runtime `CorecryptoProbe` verifies the five SRP symbols and the
diagnosis reports `corecrypto.available` / `corecrypto.srpSymbols`; if a future iOS build
drops them, the app still launches and the Diagnosis screen says so instead of trapping.
