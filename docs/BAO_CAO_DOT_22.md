# Báo cáo đợt 22 — Settings crash ngay khi mở tab, và cách đọc được crash đó

Build **94** · stamp `2026-11-29-settings-crash-revert-and-documents-journal` · `2.3.12.94`

---

## 0. Chuyện gì đã xảy ra

Build 93 văng ngay khi sang tab **Settings**, và **không có `.ips`** trong
Settings → Privacy & Security → Analytics Data. Đây là tình huống tệ nhất có thể gặp trong fork này,
vì đường duy nhất để đọc nhật ký crash là **Settings → View Diagnosis Log** — đúng cái màn hình đang
chết. Không có log thì mọi bản sửa chỉ là phỏng đoán, nên đợt này làm hai việc song song:

1. **Sửa nguyên nhân khả dĩ nhất bằng cách lùi đúng file đã đổi** (storyboard Settings) và làm lại
   chevron theo cách **không phụ thuộc storyboard** nữa.
2. **Làm cho lần sau đọc được**: nhật ký được chép vào `Documents/AltStore-Diagnostics` ở mỗi lần
   mở app, và bật chia sẻ tệp — xem được bằng app **Files** hoặc **Filza**, không cần vào Settings.

---

## 1. Khoanh vùng: build 93 đổi những gì trên đường đi của tab Settings

So sánh `fb3d47c` (build 92, Settings dùng được) với `5e3529f` (build 93):

| File | Có chạy khi mở tab Settings? |
| --- | --- |
| `AltStore/Settings/Base.lproj/Settings.storyboard` | **Có** — chính là file bị sửa (bỏ `style="IBUITableViewCellStyleDefault"` + `textLabel="…"` ở 5 cell `fk18c-*`) |
| `AltStore/Settings/SettingsViewController.swift` | **Có** — thêm `willDisplay`, đổi `configure(forkCell:)` sang `titleLabel(in:)` |
| `JailbreakBridge.swift` | Có (qua `JITController.capability` → hàng *Alt Status*), nhưng chỉ thêm `FileManager.fileExists` — không thể trap |
| `ForkBuildStamp.swift`, `DiagnosisRules.swift`, `JITSupport.swift` | Không (chỉ chuỗi / chỉ khi mở log JIT) |
| `JITViewController`, `OnDeviceJITAttacher`, `JITController`, `AltServerConsoleViewController`, `EmbeddedServerRequestHandler` | Không nằm trên đường đi của tab Settings |
| `AppDelegate.swift` | Thêm `performJITProbeIfNeeded()`, trả `false` ngay khi không có biến môi trường ⇒ không đổi gì |

Vậy thủ phạm gần như chắc chắn là **storyboard**. Lý do kỹ thuật: 5 cell đó là **static cell** của
`UITableViewController`; `IBUITableViewCellStyleDefault` + `textLabel="fk18t-…"` không chỉ là "kiểu
hiển thị" mà là cách Interface Builder **ràng label của cell vào outlet `textLabel`** và cách
`UITableView` dựng cell static khi giải nén. Bỏ hai attribute đó ⇒ cell không còn khớp với layout mà
`ibtool` đã biên dịch cho bảng static. `ibtool` vẫn biên dịch xong (CI xanh), nhưng lúc chạy màn hình
chết trước khi vẽ — đúng hiện tượng "văng ngay lập tức".

Nói thẳng: **tôi không có call stack** để chứng minh 100% (không `.ips`, không log). Kết luận trên là
suy ra từ việc khoanh vùng đúng file duy nhất thay đổi hành vi trên màn hình đó — và vì thế đợt này
còn thêm đường đọc log (mục 3) để lần sau không phải suy đoán nữa.

---

## 2. Sửa

### 2.1 Storyboard lùi về đúng bản build 92

```
git checkout fb3d47c -- AltStore/Settings/Base.lproj/Settings.storyboard
```

Không còn khác biệt nào so với bản đã chạy được.

### 2.2 Chevron `>` làm bằng accessory của UIKit

Trước đây (đợt 19 → 21) chevron là **ảnh `Next` trong storyboard**; mọi nỗ lực làm nó hiện ra đều
đụng vào storyboard, và đợt 21 đã đi quá xa. Nay:

```swift
private static func ensureChevron(on cell: UITableViewCell)
{
    for subview in cell.contentView.subviews where subview is UIImageView { subview.isHidden = true }
    cell.accessoryView = nil
    cell.accessoryType = .disclosureIndicator
}
```

* `.disclosureIndicator` do `UITableView` tự vẽ trong **accessory area** — vùng mà layout của cell
  không thể che, không phụ thuộc asset name, không phụ thuộc storyboard;
* ảnh `Next` của storyboard bị **ẩn** ⇒ không bao giờ có hai chevron;
* bỏ `willDisplay` + `verifyChevron` + `titleLabel(in:)` của đợt 21 (đường code mới, không cần nữa);
* thêm một chốt an toàn: `guard indexPath.row < ForkRow.allCases.count` — nếu storyboard và enum lệch
  nhau thì hàng trống, **không trap cả màn hình**.

Đánh đổi: chevron hệ thống mảnh hơn ảnh `Next` một chút. Nhưng nó **luôn** hiện, và đúng yêu cầu
"giống các mục khác" ở ý nghĩa: một dòng, một chevron, bấm được.

---

## 3. Lần sau crash sẽ đọc được (không cần Settings)

* File mới `AltStore/Diagnostics/ForkDiagnosticsExport.swift`: mỗi lần mở app, chép
  `Library/Diagnosis/{operation-journal.jsonl, operation-journal.previous.jsonl, stderr.log,
  reports.jsonl}` sang **`Documents/AltStore-Diagnostics/`**, kèm `README.txt` ghi build, phiên bản
  iOS, thời điểm chép và **crash của lần mở trước** (nếu có).
* `Info.plist`: `UIFileSharingEnabled = true`, `LSSupportsOpeningDocumentsInPlace = true`
  ⇒ đường dẫn lấy log:

  ```
  Files → On My iPhone → AltStore → AltStore-Diagnostics → operation-journal.jsonl
  ```

  (hoặc Filza: `/var/mobile/Containers/Data/Application/<AltStore>/Documents/AltStore-Diagnostics/`)

* Nhật ký được ghi bằng `fsync` **trước khi** handler tái phát signal, nên dòng cuối cùng của
  `operation-journal.jsonl` chính là bước app chết.

Về `.ips`: handler của fork **tái phát** signal (`signal(signo, SIG_DFL); raise(signo)`) nên iOS vẫn
phải ghi `.ips`. Không thấy `.ips` thường có nghĩa một trong hai: (a) tiến trình không chết vì
signal mà bị `exit()` từ trong handler/chỗ khác, hoặc (b) bị watchdog/jetsam giết. Cả hai trường hợp
journal đều ghi lại phase — nên journal là thứ cần gửi.

---

## 4. Đã kiểm tra

* `scripts/pbxproj-fork-files.py` → **67** file fork được compile; `--verify` ✓
* `scripts/pbxproj-lint.py` → `✓ valid old-style plist (1421 objects, 33315 tokens)`
* `Info.plist` đọc lại bằng `plistlib` → `UIFileSharingEnabled True`, `LSSupportsOpeningDocumentsInPlace True`
* `git diff fb3d47c -- Settings.storyboard` → **rỗng** (đúng bản build 92)
* không còn tham chiếu tới `verifyChevron` / `chevronImageView(in:)` / `titleLabel(in:)` đã xoá

---

## 5. Nếu build 94 vẫn văng ở Settings

Không cần làm gì trong app: mở **Files → On My iPhone → AltStore → AltStore-Diagnostics**, gửi
`operation-journal.jsonl` + `stderr.log`. Hai file đó ghi phase cuối và (nếu là trap) cả stack qua
`_Unwind_Backtrace`, đủ để chỉ đúng dòng gây chết — lúc đó mới sửa, không đoán.

Song song, nếu Settings mở được thì trong Settings → Enable JIT vẫn còn **Test JIT mechanism** của
build 93 (dữ liệu `jit.selftest.*` vẫn cần cho việc JIT).
