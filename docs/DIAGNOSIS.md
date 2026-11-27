# Kiến trúc Diagnosis — thay "log lỗi quá lỏ" bằng nguyên nhân gốc + vị trí lỗi

Vấn đề của log cũ (`LoggedError` + `ErrorLogViewController`): mỗi dòng chỉ có `domain`, `code`, `localizedDescription`. Với AltStore điều đó gần như vô dụng, vì:

* Cùng một `code` xuất hiện ở nhiều tầng: `ALTServerError.installationFailed` (8) do thiếu entitlement, do hồ sơ hết hạn, do bundle ID trùng, do đĩa đầy…
* Lỗi thật thường nằm ở `NSUnderlyingErrorKey` **nhiều tầng** (AltServer wrap → AltSign wrap → Security.framework), mà UI cũ chỉ hiển thị tầng ngoài.
* Người dùng không biết "vị trí lỗi": anisette? chữ ký? profile? installd? server?

---

## 1. Luồng dữ liệu

```
Error (bất kỳ)
   │
   ├─ AppManager.log(error, operation:, app:) ─┐   ← điểm vào DUY NHẤT của log lỗi cũ
   ├─ EmbeddedServerRequestHandler.fail(...)  ─┤
   └─ SelfTestRunner.run()                    ─┘
                    │
                    ▼
        DiagnosisRecorder.record(...)                    (AltStore/Diagnostics/DiagnosisRecorder.swift)
                    │  • flatten(NSError): NSUnderlyingErrorKey + NSMultipleUnderlyingErrorsKey, sâu 4 tầng
                    │  • thu evidence: ios.version, altstore.version, embeddedServer.state/connections,
                    │    anisette.result, 4 entitlement (đọc thật bằng SecTask), profiles.directory
                    │  • stageOverride từ call site (AppManager.diagnosisStage(for:))
                    ▼
        DiagnosisEngine.diagnose(FailureInput) → DiagnosisReport    (AltStore/ForkKit/Diagnostics/DiagnosisEngine.swift)
                    │  • DiagnosisRules: bảng luật (domain, code, text) → DiagnosisCause
                    │  • DiagnosisStageInference: suy ra stage khi không có override
                    │  • sắp xếp: rootCause + contributingCauses, severity
                    ▼
        DiagnosisLogStore (JSONL: Library/Diagnosis/reports.jsonl, có redaction)   (ForkKit)
                    │
                    ▼
        UI: DiagnosisLogViewController → DiagnosisReportViewController
            Settings: SettingsReadinessHeaderView (card trạng thái) + SelfTestRunner
```

## 2. `DiagnosisReport` gồm gì

| Trường | Ý nghĩa |
| --- | --- |
| `stage: DiagnosisStage` | **Vị trí lỗi**: `environment`, `transport`, `anisette`, `authentication`, `download`, `verification`, `resigning`, `provisioningProfile`, `installation`, `selfInstallation`, `database`, `unknown` |
| `rootCause: DiagnosisCause` | Nguyên nhân gốc: `title`, `explanation` (tại sao), `remediation` (làm gì), `severity`, `isTransient` |
| `contributingCauses` | Các nguyên nhân phụ (ví dụ: server stopped **và** profile sắp hết hạn) |
| `evidence` | Bằng chứng đo được tại thời điểm lỗi (không phải suy đoán) |
| `underlying` | Chuỗi lỗi gốc đã flatten |
| `ruleID` | Luật đã khớp — dùng để viết test và để báo lỗi chính xác |
| `rawDescription`, `rawFailureReason` | Giữ nguyên bản gốc, không bao giờ mất thông tin |

`textRepresentation()` cho ra bản copy-paste được (dùng cho nút "Copy Diagnosis").

## 3. Luật (rules) — ví dụ thật

`DiagnosisRules` là dữ liệu, không phải if-else rải rác, nên test được từng luật:

| Khớp | Stage | Nguyên nhân gốc |
| --- | --- | --- |
| `ALTServerError` −22410 / `unimpErr` −4 | `installation` | installd từ chối; trên iOS 26 phải đi đường `IXAppInstallCoordinator`; thiếu `com.apple.private.InstallCoordination.allowed` |
| `ALTServerError` 9 (`maximumFreeAppLimit`) | `provisioningProfile` | Hết slot app miễn phí; gợi ý xoá app không dùng |
| `ALTServerError` 13 (`invalidAnisetteData`) | `anisette` | Anisette sai/hết hạn; chạy self-test |
| `ALTServerError` 1/2 (`connectionFailed`/`lostConnection`) | `transport` | Embedded server không chạy (foreground-only!) |
| `NSURLErrorDomain` −1009 | `download` | Mất mạng khi tải IPA |
| `NSPOSIXErrorDomain` `EACCES`/`EPERM` | `environment` | Sandbox chặn đường dẫn (thiếu `no-sandbox`) |
| `SecTrust`/`-9807` | `verification` | Chứng chỉ không tin cậy |

Mỗi luật có test trong `Tests/ForkKitTests/DiagnosisRulesTests.swift` (chạy được trên Linux).

## 4. Tại sao "không dead code"

* `DiagnosisRecorder.record` được gọi từ `AppManager.log` — hàm này là hàm log lỗi duy nhất của app, mọi lỗi của install/refresh/activate/backup đều đi qua nó.
* `AppManager.diagnosisStage(for:)` truyền stage từ call site để không phải suy đoán từ text.
* UI (`DiagnosisLogViewController`) thay đúng scene `g8a-Rf-zWa` trong `Settings.storyboard` và dùng lại prototype cell `ErrorLogTableViewCell` → có đường chạy thật từ Settings, không phải màn hình mồ côi.
* `scripts/verify-fork-targets.sh` assert mọi file `.swift` của fork nằm trong Sources phase của target `AltStore`; nếu ai đó thêm file mà quên target, CI fail.

## 5. Quyền riêng tư

`DiagnosisRedactor` (ForkKit, có test) xoá: Apple ID email, mật khẩu app-specific, `dsid`, token, UDID dạng dài, đường dẫn tuyệt đối chứa UUID container. Log lỗi **không** chứa credential; certificate chỉ được ghi dạng "có/không + tên team".

## 6. Đọc nhanh khi debug

1. Settings → Diagnosis → chọn dòng có stage trùng lúc lỗi.
2. Đọc `rootCause.remediation` trước, `evidence` sau.
3. Nếu `evidence["entitlements.platform-application"] = missing` ⇒ bạn đang chạy bản build thường (Xcode Run) chứ không phải bản TrollStore: dùng `scripts/build-trollstore.sh`.

## Rule cho Apple ID (AltSign)

`ALTAppleAPIErrorDomain` = `com.rileytestut.ALTAppleAPI`, được xử lý trong
`DiagnosisRules.resolveAppleIDError` **trước** các rule mạng, vì thông báo của AltSign
("Failed to perform authentication handshake with server") nghe như lỗi kết nối trong khi
request đã tới Apple và bị từ chối.

| Code | Rule | Ý nghĩa |
| --- | --- | --- |
| 20 | `appleID.anisetteHandshake` | Apple từ chối danh tính anisette (mọi nhánh SRP hỏng đều trả code này) → tự chuyển sang anisette-v3 rồi thử lại |
| 2 | `appleID.incorrectCredentials` | Sai Apple ID / mật khẩu |
| 3 | `appleID.appSpecificPassword` | Cần app-specific password (đã bật 2FA) |
| 4 | `appleID.noTeams` | Apple ID chưa có team |
| 13 | `appleID.appIDLimit` | Chạm giới hạn App ID của tài khoản free (stage: provisioningProfile) |
| 18 | `appleID.twoFactorRequired` | Cần mã 2FA |
| 19 | `appleID.incorrectVerificationCode` | Mã 2FA bị từ chối |
| khác | `appleID.other` | Giữ nguyên code để còn tra tiếp |

Code lấy theo thứ tự khai báo `NS_ERROR_ENUM` trong
`AltSign/Categories/NSError+ALTErrors.h` (bắt đầu từ 0), được pin bằng
`Tests/ForkKitTests/AppleIDDiagnosisTests.swift`.

## Device identity in every report (2026-11-27)

Every record now carries `device.udid`, `device.udidSource` (`mobilegestalt` /
`pairing-record` / `manual-override` / `info-plist` / `none`), `device.udidHardware`
and — when a candidate was rejected — `device.udidRejected`. Without these, an install
failure caused by signing for another iPhone's UDID (upstream's Info.plist value) looked
identical to any other installd rejection. See docs/DEVICE_UDID.md.
