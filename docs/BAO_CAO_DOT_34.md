# Báo cáo đợt 34 — Mục Kernel Exploit: xem log, thông số, và chạy exploit thật

Yêu cầu của bạn: *"Vẫn chưa thoát khỏi no sandbox lỗi và không có bất kỳ log exploit nào,
thêm mục exploitkernel để có thể xem log và các thông số xem đã exploit đc chưa."*
Bạn chọn: **compile cả engine và cho chạy thật**, và **không dùng jailbreak hay TrollStore**.

---

## Phần A — Vì sao không có bất kỳ log exploit nào

Không phải "exploit chạy rồi thất bại". **Exploit chưa từng nằm trong file IPA.**

Bằng chứng, grep trên `AltStore.xcodeproj/project.pbxproj` ở commit `a4bab06`:

| File | Số tham chiếu trong pbxproj |
|---|---|
| `ESignLaunchEscalator.swift` | **0** |
| `ESignEnvironment.swift` | **0** |
| `KernelOffsetProfile.swift` | **0** |
| engine C `ClearSword/*.c` | **0** |
| `KernelExploitDiagnostics.swift` | 4 (có biên dịch) |

Ba file Swift đó còn bị bọc trong `#if ALTSTORE_KERNEL_EXPLOIT`, và **không build
configuration nào định nghĩa cờ đó**. Nên phần thực thi bị loại hai lần.

Phần chẩn đoán (`KernelExploitDiagnostics`) có được biên dịch, nhưng:
- `AppDelegate` chỉ gọi `reportPreviousRunAtLaunch()` — hàm này **return ngay** nếu journal
  không có dữ liệu, mà journal không bao giờ có vì không gì chạy.
- **Không có màn hình nào** để xem `activityLog` của nó.

Kết quả: báo cáo bạn gửi có 0 dòng `kernel`/`exploit`, đúng như dự đoán từ mã nguồn.

### Một phát hiện phụ: nhãn build không phân biệt được

`fork.build` trong báo cáo của bạn là `2026-11-30-jit-ui-filter-and-csops-clarity`.
Đây **vẫn là nhãn ở HEAD** — nó chưa được đổi suốt các đợt 30–33. Nên không thể dùng
`fork.build` để biết máy đang chạy bản nào. Đợt 34 đổi nhãn thành
`2026-12-02-kernel-exploit-observable`, và ghi quy tắc: mỗi đợt phải đổi nhãn.

---

## Phần B — Vì sao "no sandbox" không hết: rào cản phiên bản

Máy bạn: **iPhone10,5 (iPhone 8 Plus, A11), iOS 16.7.16 (20H392)**.

Bảng tương thích chính thức của TrollStore ghi dải `16.7 → 16.7.16` là **Unsupported**
cho cả A9–A11 và A12+; chỉ **16.7 RC (20H18)** được hỗ trợ. Apple vá lỗi CoreTrust
(CVE-2023-41991) trong 16.7 bản chính thức.

Hệ quả đúng như báo cáo của bạn: cả 5 quyền đều `absent`
(`platform-application`, `no-sandbox`, `mobileinstall`, `persona-mgmt`, `task_for_pid-allow`).
IPA cài bằng sideload **luôn** bị tước các quyền này. Đây không phải bug sửa được trong code.

Bạn chọn không jailbreak/TrollStore ⇒ con đường còn lại là **tự leo quyền bằng lỗ hổng
kernel**, tức đúng phần engine của fork. Đợt 34 làm phần đó chạy được và quan sát được.

---

## Phần C — Đã làm gì

### C1. Engine vào binary

- Bỏ `#if ALTSTORE_KERNEL_EXPLOIT` khỏi 3 file Swift.
- Thêm **16 file** vào pbxproj (85 → **101** fork file): 3 file escalator, 2 file UI/controller,
  `KernelOffsetDiscovery.swift`, `ke_glue.c`, `post_exploit.c`, và 8 file ClearSword.
- Link `IOSurface`.
- Engine **loại khỏi bản simulator** bằng `EXCLUDED_SOURCE_FILE_NAMES[sdk=iphonesimulator*]`;
  `ke_glue.c` cung cấp stub từ chối cho 3 symbol Swift còn tham chiếu
  (`clearsword_run`, `ke_krw_is_live`, `ke_post_exploit`) nên job simulator vẫn build được.

**Compile ≠ tự chạy.** Không gì chạy lúc khởi động. `AppDelegate` chỉ gắn log sink và
đánh giá cổng (chỉ đọc). Audit `kernel-exploit-check.py` canh đúng bất biến này.

### C2. Mục Kernel Exploit (Settings → Alt Status → Kernel Exploit)

Màn hình viết **bằng code**, không thêm cell vào `Settings.storyboard` — đợt 21 sửa các
static cell đó và tab Settings chết trên máy, không có `.ips`.

Các khối, theo đúng thứ tự câu hỏi:

| Khối | Nội dung |
|---|---|
| **RESULT** | Kết luận một câu: chưa chạy / bị từ chối / thất bại / kernel r/w LIVE / đã leo quyền |
| **ACTIONS** | Run probe · Run + escalate · Re-check gates · Export report |
| **CONSENT** | 2 công tắc: Opt-in, và Accept unverified offsets (có alert xác nhận riêng) |
| **PREFLIGHT GATES** | Từng cổng với ✅/⛔️/ và evidence — thấy được *dừng ở đâu* |
| **PARAMETERS** | máy, iOS + build, nguồn cài, entitlement, opt-in, nhánh offset, profile, pid, uid, **cs_flags thật từ csops**, kernel_base/slide, self_proc/task/pmap, thời gian probe, offset dò được |
| **PATCH PLAN** | cs_flags trước → sau, việc gì được ghi, việc gì bị từ chối và vì sao |
| **Log** (nút trên navbar) | Console riêng: log engine + log escalation, Copy / Clear / Share |

Log dùng `ServerActivityLog(capacity: 400)` **riêng của escalation**, không trộn vào
`ServerActivityLog.shared` — console Server Alt vẫn chỉ chứa log server, như bạn yêu cầu từ đợt 20.

### C3. Hai chế độ chạy, rủi ro khác nhau

- **probe** — chạy ClearSword, lấy kernel r/w, báo base/slide/proc/task/pmap.
  **Không ghi một byte nào** vào proc/ucred. Trả lời câu "exploit có work không?".
- **escalate** — thêm bước dò offset rồi ghi `cs_flags` + `uid`.

### C4. Dò offset từ kernel sống, thay vì đoán

Đây là phần tháo nút thắt: trước đây post-exploit cần `KernelOffsetProfile.json` đã có
người kiểm chứng trên đúng máy, mà máy bạn không có ⇒ không bao giờ chạy được.

Nhưng tiến trình **đã biết** ba sự thật về chính nó, thấy được trong `struct proc`:

| Sự thật | Lấy từ |
|---|---|
| pid | `getpid()` |
| cs_flags | `csops(CS_OPS_STATUS)` — syscall thô |
| uid | `getuid()`, qua `proc → p_ucred` |

Nên thay vì bảng offset, ta **quét và đòi giá trị đã biết xuất hiện ĐÚNG MỘT LẦN**:

- khớp 1 lần → dùng được;
- khớp ≥2 lần → `ambiguous`, **từ chối**;
- không khớp → `not-found`, **từ chối**;
- **bất kỳ lệnh đọc nào lỗi → cấm toàn bộ lệnh ghi**, không chỉ trường đó.

`cs_flags` chỉ được ghi khi `p_pid` **cũng** khớp duy nhất (đó là bằng chứng đang nhìn
đúng proc của mình). Con trỏ chỉ được dereference khi có dạng địa chỉ kernel
(24 bit cao đều 1) **và** canh lề 8 byte, và số lần dereference bị chặn cứng.

**Sandbox MAC slot không bao giờ ghi.** `cr_label` trỏ tới struct mà tiến trình không có
giá trị nào biết trước để đối chiếu, nên mọi ứng viên đều là đoán. UI nói thẳng điều này
thay vì hứa suông. Muốn clear sandbox vẫn cần profile đã kiểm chứng.

Toàn bộ logic này nằm ở ForkKit và **được test trên Linux** với ảnh kernel tổng hợp,
gồm cả các ca từ chối — chính là những ca sẽ thành kernel panic trên máy thật.

### C5. Một lỗi nguy hiểm trong engine vendored, đã sửa

`early_kread()` của ClearSword, khi `setsockopt`/`getsockopt` lỗi, gọi **`while (1);`**.
Với PoC chạy một lần thì chấp nhận được; với app thì **treo vĩnh viễn** tới khi watchdog
giết. Việc dò offset đọc hàng trăm địa chỉ ⇒ không thể dùng hàm đó.

`ke_glue.c` viết lại đúng thao tác socket ấy nhưng **trả mã lỗi**. Đây là lý do lớn nhất
file glue tồn tại.

### C6. Ba thay đổi để link được (đã ghi vào `ClearSword/SOURCE.md`)

1. `common.h`: `LOG`/`LOG_ERR`/`LOG_DEBUG` đi qua `ke_log_emit()` — vẫn giữ stderr, đồng
   thời chuyển tiếp sang Swift. Trước đây log engine chỉ ra stderr, app sandbox không
   export được ⇒ console trống.
2. `IOSurfacePrefetchPages` → `dlsym`. Gọi extern trực tiếp tạo tham chiếu link-time mà
   `IOSurface.tbd` của SDK có thể không export ⇒ **hỏng build cả app**. Fork đã học bài
   này với `SecTaskCreateFromSelf`. Không resolve được → không trả surface, ghi log.
3. `__proc_info` → `dlsym`, cùng lý do. Không có → spray trả `UINT64_MAX` sau khi giải
   phóng fileport, thay vì âm thầm ghi gencnt 0 cho mọi socket.

Không sửa logic exploit, offset, hay hành vi race.

### C7. Log exploit luôn có trong báo cáo export

`DiagnosisRecorder.makeEvidence` giờ thêm các khoá **trên mọi báo cáo**:
`kexp.engineCompiled`, `kexp.optIn`, `kexp.unverifiedAccepted`, `kexp.installOrigin`,
`kexp.offsetBranch`, `kexp.branchVerified`, `kexp.verifiedProfile`, `kexp.gateRefusal`,
`kexp.verdict`, và khi đã probe: `kexp.krw`, `kexp.kernelBase`, `kexp.selfProc`.

Nên lần sau bạn gửi file chẩn đoán, sẽ thấy ngay exploit đang ở trạng thái nào.

---

## Phần D — Rủi ro, nói thẳng

Bạn đã chọn chạy exploit thật. Tôi làm đúng, và giữ cổng an toàn mặc định tắt. Nhưng:

- Nhánh offset cho 16.7.16 là `legacy(<17.1)`, và **chính tác giả ClearSword** ghi
  *"TODO: check / changes a lot per device"*. Nó **chưa được kiểm chứng** cho máy bạn.
- Chạy probe có thể **kernel panic**, máy tự khởi động lại. Bản ghi journal được fsync
  **trước** mỗi bước, nên lần mở app sau sẽ nói được bước nào đang chạy khi máy chết.
- Sau một lần nghi panic, cổng chặn lại và **đòi xác nhận mới** — không tự thử lại mỗi lần mở app.
- `cs_flags` thêm `CS_PLATFORM_BINARY` có thể khiến AMFI giết tiến trình. Đó là rủi ro
  thật, không phải cảnh báo hình thức.
- Kể cả khi thành công, **sandbox policy chưa được clear**. Bạn sẽ có platform binary +
  CS_DEBUGGED + uid 0, nhưng chưa chắc ghi được ngoài container. Tôi không tuyên bố
  "đã thoát sandbox" khi chưa đo được.

**Hãy backup máy trước khi bấm.**

---

## Phần E — Kiểm chứng

| Mục | Kết quả |
|---|---|
| XCTest (Linux) | **465 pass** (437 → +18 discovery, +10 preflight override) |
| `ke_math` C test | 37 checks, 0 failures |
| `kernel-exploit-check.py` | ALL PASSED (bước 4 viết lại theo hợp đồng mới) |
| `pbxproj --verify` | 101 fork file |
| `pbxproj-lint` | valid, 1492 objects |
| 7 audit khác + `verify-fork-targets.sh` | OK |
| `swiftc -parse` 8 file app-target mới/sửa | OK |

Hai test "đóng băng" (`ExploitStage.allCases.count`, số stage ghi kernel) đã cập nhật
**có chủ đích** vì thêm stage `offset-discovery`, kèm giải thích trong test.

Audit bước 4 trước đây khẳng định "exploit KHÔNG được compile" — quyết định đợt 30,
nay bị yêu cầu của bạn đảo lại. Tôi **viết lại** nó thành hợp đồng mới: *được compile,
nhưng không thể tự chạy* (12 kiểm tra mới), thay vì xoá cho xanh. Cũng sửa một kiểm tra
cũ **pass rỗng**: nó tìm chuỗi `#if ALTSTORE_KERNEL_EXPLOIT` bất kỳ, nên khớp cả trong
comment; giờ nó chỉ đếm directive ở đầu dòng.

### Điều CHƯA chứng minh được

- **Chưa chạy trên iPhone thật.** Máy này không có Xcode/thiết bị iOS.
- Chưa biết ClearSword có thắng race trên 16.7.16/A11 hay không.
- Chưa biết việc dò offset có cho khớp duy nhất trên máy bạn hay không.
- Sandbox chưa được clear trong mọi trường hợp ở đợt này.

CI chỉ chứng minh **biên dịch + đóng gói + test logic**. Kết quả exploit phải do bạn
chạy và gửi lại log.
---

## Phần F — Kết quả CI thật

**Run [46824886206](https://github.com/jsjsjwieje658-spec/AltStoreTroll/actions/runs/46824886206)
(commit `24c7fc0`): SUCCESS 3/3, xanh ngay lần đầu.**

| Job | Kết quả | Lúc (UTC) |
|---|---|---|
| ForkKit tests (Linux) | **success** | 06:29:32 |
| iOS build (Simulator) | **success** | 06:36:21 |
| TrollStore .ipa (device, Release) | **success** | 06:41:54 |

Tổng: 06:28:21 → 06:41:53 (**13 phút 32 giây**).

### Bằng chứng engine ĐÃ vào binary

Trích log job device — 10 file C được `CompileC`:

```
free_thread.o  ke_glue.o  kmem.o  krw.o  phys_oob.o
poc.o  post_exploit.o  socket.o  surface.o  utils.o
```

Bốn file Swift mới cũng được biên dịch: `KernelExploitController`,
`KernelExploitViewController`, `KernelOffsetDiscovery`, `ESignLaunchEscalator`.

- Số dòng `error:` trong log device: **0**
- `BUILD SUCCEEDED`: có
- `-framework IOSurface`: có trong lệnh link

### Bằng chứng việc loại khỏi simulator hoạt động

Log job simulator: `poc.o` xuất hiện **0** lần (engine bị loại đúng), còn `ke_glue.o`
**có** (bản stub). Nên cả hai nền tảng đều build được mà không cần `#if` rải trong Swift.

### Artifact

| Tên | Kích thước | Hết hạn |
|---|---|---|
| `AltStore-trollstore-ipa` | 51,1 MB | 2026-12-16 |
| `ios-build-log` | 0,2 MB | 2026-12-09 |
| `ios-device-build-log` | 0,1 MB | 2026-12-09 |

---

## Phần G — Cách dùng trên máy bạn

1. Tải `AltStore-trollstore-ipa` từ trang run ở trên, cài bằng cách sideload như bạn vẫn làm.
2. Mở app → **Settings → Alt Status → Kernel Exploit**.
3. Xem khối **PARAMETERS** và **PREFLIGHT GATES** trước. Nó sẽ nói máy bạn đang bị chặn
   ở cổng nào (ban đầu: `Opt-in` tắt).
4. Bật **Opt in to kernel escalation**.
5. Bật **Accept unverified offsets** — sẽ có alert nêu rõ nguy cơ panic. Đọc rồi xác nhận.
6. Bấm **Run exploit — probe only** trước. Chế độ này **không ghi gì**, chỉ trả lời
   "ClearSword có lấy được kernel r/w trên máy này không".
7. Bấm nút **Log** trên navbar để xem log engine trực tiếp; **Share** để xuất toàn bộ.
8. Nếu probe báo `Kernel read/write LIVE`, mới thử **Run exploit + escalate**.
9. Gửi tôi file export (nút **Export report…**), hoặc file chẩn đoán như lần trước —
   lần này nó sẽ có các khoá `kexp.*`.

**Backup máy trước bước 6.** Nếu máy khởi động lại giữa lúc chạy, lần mở app sau sẽ
có mục nói rõ bước nào đang chạy khi máy chết (journal được fsync trước mỗi bước),
và cổng sẽ đòi bạn xác nhận lại trước khi cho thử lần nữa.

Kết quả tôi cần biết để đi tiếp: `kexp.krw` là `live` hay `dead`, và nếu live thì
`kexp.disc.csflags` / `kexp.disc.ucred` là `0x…` (khớp duy nhất) hay `ambiguous`/`not-found`.
