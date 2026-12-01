# BÁO CÁO ĐỢT 32 — Logic log & diagnosis cho kernel exploit

Ngày: 2026-12-01. Commit: `27bc71c` (nhánh `main`, repo `jsjsjwieje658-spec/AltStoreTroll`).

Phạm vi đợt này: **viết thêm logic log/diagnosis cho exploit**, push lên repo, rồi quan sát
GitHub Actions và sửa đến khi build xanh. Không thay đổi cơ chế khai thác lỗ hổng.

---

## Phần A — Vấn đề thực sự cần giải quyết

Một kernel exploit hỏng theo những cách mà một dòng "error" không mô tả được:

| Tình huống | Bản chất | Lời khuyên đúng |
|---|---|---|
| Bị chặn ở gate (opt-in tắt, bản build đã có quyền, iOS ngoài dải, chưa có offset verified) | **Hành vi đúng đắn**, không phải lỗi | Không làm gì |
| Thua race vài trăm lần | Bình thường (race xác suất) | Thử lại, giảm tải máy |
| Thắng race nhưng không overlap | Bố cục bộ cấp phát trang | Thử lại; chỉ nghi geometry khi lặp lại có hệ thống |
| Overlap nhưng không thấy marker | **Offset/spray thật sự đáng nghi** | Kiểm tra lại offset nhánh đó |
| Chết giữa lúc ghi kernel | **Kernel panic** — process không còn để báo lỗi | Khởi động lại, xác minh lại offset |
| Bị jetsam giết | Hết bộ nhớ, **không phải panic** | Giải phóng bộ nhớ; offset không bị liên đới |

Điểm mấu chốt: **ba tình huống cuối trông giống hệt nhau** nếu chỉ nhìn "app biến mất".
Gộp chúng lại là cách khiến người dùng đi "sửa" những offset vốn không hề sai.

---

## Phần B — Các module mới (ForkKit thuần, test được trên Linux)

Năm file trong `AltStore/ForkKit/KernelExploit/`, không chứa code khai thác, không UIKit:

### 1. `KernelExploitTelemetry.swift`
- `ExploitStage`: **21 stage có thứ tự** (4 gate → setup → race/primitive → post-exploit → verify).
  Raw value là journal phase ổn định (`kexp.<stage>`), nên log build cũ vẫn đọc được ở build mới.
- `writesKernel`: **11 stage** được đánh dấu là có ghi bộ nhớ kernel. Đây là cơ sở để phân biệt
  "bị gián đoạn vô hại" với "nghi panic".
- `ExploitRunRecorder`: tích luỹ một run, có `NSLock`, buffer **có giới hạn** (mặc định 400)
  để vòng lặp race 500 lần không làm phình heap.
- `ExploitRunReport`: `unfinishedStages`, `probableKernelPanic`, `refusedAtGate`, `didEscalate`,
  `progressFraction`, `diagnosisEvidence`, `textRepresentation()`.

**Tính chất an toàn quan trọng nhất**: một stage *có ghi kernel* đã `started` mà không có
outcome cuối ⇒ `probableKernelPanic == true`. Đây là bằng chứng mạnh nhất còn lại được khi
process đã chết.

### 2. `ExploitFailure.swift`
**35 failure mode**, mỗi cái có: `stage`, `code` (đóng băng), `severity`, `title`,
`explanation`, `remediation`, và các cờ `isGateRefusal` / `mayHaveCorruptedKernel` /
`isRetryable` / `isInferred`.

Mã lỗi **đóng băng theo dải**, không dùng index của `allCases` (reorder sẽ đổi nghĩa âm thầm):

| Dải | Nhóm | Ví dụ |
|---|---|---|
| 1xx | Gate | 100 opt-in tắt, 103 legacy chưa verify, 104 thiếu offset |
| 2xx | Setup | 204 IOSurface không với tới, 207 không mở được socket ICMPv6 |
| 3xx | Race/primitive | 300 chưa thắng race, 306 krw self-test fail, **309 engine fail không rõ bước** |
| 4xx | Post-exploit | 401 vá csflags fail, 406 quyền không thực sự có hiệu lực |
| 5xx | Vòng đời | 500 chết giữa lúc ghi, 501 máy reboot, 503 hết thời gian |

Hai quyết định đáng chú ý:

- **Gate refusal = `.info`, không phải `.error`.** Từ chối chạy là hành vi đúng; đổ lỗi đỏ
  cho nó sẽ tập cho người dùng phớt lờ lỗi thật.
- **`engineFailedUnspecified` (309)**: `clearsword_run()` trả về khác 0 nhưng engine C
  **không báo bước con**. Thay vì bịa ra "thua race", ta ghi đúng là *không rõ bước*, đặt
  `isInferred = true` và `mayHaveCorruptedKernel = true` (theo nghĩa chữ "may": không thể
  loại trừ đã hỏng socket). Đây là lựa chọn trung thực và an toàn hơn.

### 3. `ExploitRaceAnalyzer.swift`
Cơ chế đo: kernel đã vá thêm `if (!(upl_flags & UPL_PHYS_CONTIG)) error = EINVAL;` **sau**
`vm_map_get_upl`. Nên **EINVAL không phải lỗi để retry mù — nó là oracle báo đã thắng race**.

`RaceStatistics` đếm won / lostCompleted / lostOtherErrno / notAttempted / overlap / marker /
identified. `notAttempted` **bị loại khỏi mẫu số** của win rate; win rate là `nil` khi chưa
thử lần nào (báo 0% sẽ sai lệch).

`RaceVerdict` và hai cờ then chốt:

| Verdict | `implicatesOffsets` | `shouldRetry` |
|---|---|---|
| `neverWon` | **false** | true |
| `insufficientSamples` (< 20 lần) | false | true |
| `wonWithoutOverlap` | false | true |
| `overlapWithoutMarker` | **true** | true |
| `identifiedButStalled` | true | false |
| `primitiveBuilt` | false | false |

`shouldAbort` dừng ngay khi ≥ 8 lần thắng mà 0 overlap, hoặc ≥ 8 overlap mà 0 marker —
thêm lần thử chỉ thêm rủi ro.

### 4. `ExploitCrashForensics.swift`
Phân biệt số phận của run trước chỉ bằng thứ còn sống sót: journal, signal, boot time.

- **Reboot sau khi stage bắt đầu** + stage có ghi kernel ⇒ `probableKernelPanic`.
- **SIGKILL, không reboot** ⇒ `killedNoReboot` (jetsam/watchdog). Chuỗi này map 8 cửa sổ tìm
  kiếm lớn — đúng thứ jetsam trừng phạt.
- **SIGILL/TRAP/ABRT/FPE/BUS/SEGV** ⇒ `userlandCrash` (lỗi code exploit, kernel có thể chưa bị đụng).
- **Không đọc được boot time** ⇒ **không khẳng định panic**. Bảo thủ, và ghi rõ vào `notes`.

Thứ tự ưu tiên: reboot thắng signal, vì sau panic journal có thể còn giữ signal cũ của một
crash không liên quan.

### 5. `ExploitPreflight.swift`
Chuỗi gate **fail-closed, có thứ tự**, rẻ nhất và an toàn nhất trước:

`opt-in → install-origin → version (+legacy) → offsets verified → xác nhận sau panic → probe khả năng`

Thứ tự là một phần của thiết kế: nếu kiểm "thiếu offset" trước "người dùng chưa bật", mọi
bản build thường sẽ ghi một thông báo kernel đáng sợ cho một tính năng chỉ đơn giản là đang tắt.

Probe khả năng (`iosurfaceReachable`, `icmpv6SocketAllowed`) là **optional**: `nil` = *chưa
probe* ⇒ `skipped`, **không** phải từ chối; `false` dứt khoát ⇒ từ chối. Log phân biệt được
"bị chặn" với "chưa kiểm".

---

## Phần C — Nối vào pipeline diagnosis có sẵn

- **`DiagnosisStage.kernelExploit`** mới + `localizedTitle`. Đã rà **toàn bộ** switch/list:
  chỉ `localizedTitle` là exhaustive; `SettingsViewController` switch theo `ReadinessStatus`
  (không liên quan); không có `DiagnosisStage.allCases` hay mảng stage hardcode nào ⇒ thêm
  case không vỡ build.
- **`DiagnosisRules.resolveKernelExploitError` chạy ĐẦU TIÊN.** Bắt buộc, vì text lỗi exploit
  chứa "sandbox"/"entitlement"/"signature" — các rule sau sẽ phân loại sai thành
  environment/resigning. Rule này còn thêm cause phụ: `kernelStateUnknown` (critical),
  `inferredConclusion` (warning), `probabilisticRace` (info).
- **`DiagnosisStageInference`** nhận diện domain/`kexp.` **trước** khi xét "sandbox".
- **`JournalAnalysis.stage(forPhase:)`** nhận diện tiền tố `kexp.` ⇒ stage mới (thêm stage
  sau này không cần sửa switch).
- **`KernelExploitDiagnostics`** (app target): cầu nối tới 3 sink, theo thứ tự
  **journal fsync TRƯỚC → live buffer → report bền vững**. Nếu ghi kernel làm sập máy, dòng
  journal đã nằm trên đĩa.
- **Ring buffer riêng**, không dùng `ServerActivityLog.shared`: màn Server Alt đã được yêu
  cầu *chỉ* hiện hoạt động của server, trộn log khác vào là thất hứa.
- **`AppDelegate`** gọi `reportPreviousRunAtLaunch()` ngay sau khi phục hồi journal; boot time
  lấy từ `systemUptime`. Latch cờ panic vào `UserDefaults`, cần xác nhận tường minh mới chạy lại.
- **`ESignLaunchEscalator` + `ESignEnvironment`** giờ dùng **chung một** chuỗi gate đã test,
  nên chữ hiện ở Settings không thể lệch với gate thực thi.

---

## Phần D — Đã kiểm chứng / Suy luận / Giả định

### ĐÃ KIỂM CHỨNG (chạy thật trong sandbox này)
- Swift **6.0.3** trên Linux: `swift build` sạch, **420 XCTest pass** (`swift test --parallel`,
  exit 0), trong đó **62 test mới** của `KernelExploitDiagnosticsTests`.
- `pbxproj-fork-files.py --verify`: **83 fork file** được biên dịch; `pbxproj-lint`:
  plist hợp lệ, 1456 object; `verify-fork-targets.sh`: OK toàn bộ.
- `ios16-audit`, `audit-appgroup-unwraps`, `audit-ldid-usage`, `gen-corecrypto-tbd --check`: OK.
- `kernel-exploit-check.py`: **ALL CHECKS PASSED** (C test 37/37, offset Swift↔C khớp, csflags,
  gating opt-in).
- `swiftc -parse` sạch cho cả file app-only và file opt-in.
- Không trùng tên type nào trong app target; `SWIFT_VERSION = 5.0`.

### SUY LUẬN (có cơ sở từ mã nguồn đã đọc, chưa chạy trên máy)
- EINVAL là oracle thắng race; marker `0x0000ffffffffffff`; đường đi kernel base
  `pcbinfo → ipi_zone → zv_name`; cleanup `so_usecount/so_retaincnt += 0x0000100100001001`.
- Reboot giữa lúc ghi kernel ⇒ nghi panic. Đây là **suy luận từ bằng chứng gián tiếp**, và
  code gắn nhãn `isInferred` đúng như vậy.

### GIẢ ĐỊNH / CHƯA KIỂM CHỨNG
- **Chưa chạy trên iOS thật.** Không có tuyên bố "đã test trên device".
- Offset nhánh legacy 16.7.16/A11 vẫn `isLegacyUnverified = true` ⇒ gate từ chối.
- IOSurface/`__proc_info` có bị sandbox chặn hay chưa **chưa xác minh**; vì thế preflight để
  `nil` (chưa probe) thay vì đoán.
- `engineFailedUnspecified` tồn tại chính vì engine C không báo bước con — muốn chính xác hơn
  phải instrument chuỗi vendored.

---

## Phần E — CI

Workflow `.github/workflows/build.yml`, 3 job: `forkkit-tests` (swift:6.0),
`ios-build` (macos-26, static checks + xcodebuild Simulator), `trollstore-ipa` (Release device + IPA).

Kết quả quan sát được ghi ở mục Request 32 trong `WORKLOG.md`. Nguyên tắc giữ nguyên:
**không nuốt lỗi build** — không `|| true`, exit status của xcodebuild là exit status của job.
