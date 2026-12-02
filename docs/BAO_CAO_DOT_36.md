# Báo cáo đợt 36 — Sửa lỗi do chính đợt 35 gây ra + tự động dò offset cho mọi máy

Build stamp: **`2026-12-02-kernel-exploit-auto-offsets`**
Nguồn: `uploads/văn bản-2.txt` (export ngày 2026-12-02T08:30:34Z, iPhone10,5 / 16.7.16 / 20H392)

---

## A. Tin tốt trước: exploit của bạn ĐÃ CHẠY THÀNH CÔNG

Log mới chứng minh race **thắng** và tìm được kernel:

```
[i] found control_socket at idx: 0x1fb4
[i] highiest_success_idx: 498
[i] success_read_count: 239
[i] kernel_base: 0xfffffff018e78000
[i] kernel_slide: 0x11e74000
[i] Time taken for KRW: 7144.627 ms
```

**Không còn reboot.** Nhưng rồi:

```
[err] refusing kernel WRITE at 0xffffffdfeedcbde4 — not an aligned kernel address
[err] find_self_proc: inpcb.inp_socket = 0 not a kernel pointer (offset 0x40)
[err] clearsword_run() failed rc=5
Verdict: Exploit failed (rc -102) — no kernel read/write
```

**Lỗi này là của tôi, không phải máy bạn.** Tôi đã thêm 3 ràng buộc sai ở đợt 35.

### A.1 Ràng buộc align 8 là SAI

Primitive ghi là `setsockopt(IPPROTO_ICMPV6, ICMP6_FILTER, buf, 32)`. Kernel thực hiện
**memcpy** vào vùng lưu icmp6 filter — **không phải lệnh store của CPU**, nên **không có
yêu cầu align 8**.

Địa chỉ bị từ chối `0xffffffdfeedcbde4` là `socket + so_count (0x22c)` — lệch 4 byte là
**đúng**, vì `so_usecount`/`so_retaincnt` là các trường 32-bit. Đây là lệnh ghi giữ cho
socket r/w sống. Tôi đã chặn chính nó.

`0x...de4 % 8 = 4`, `% 4 = 0`. Sửa: dùng `ke_kaddr_plausible_word` (align **4**).

### A.2 Cờ fault "dính" biến một lần từ chối thành hỏng toàn bộ

Đợt 35, khi từ chối một địa chỉ tôi set `g_ke_krw_faulted = true`. Mà `early_kread` có
`if (g_ke_krw_faulted) return;` với buffer đã zero. Nên **mọi lần đọc sau đó trả 0** →
`inp_socket = 0` → walk thất bại. Đó chính là chuỗi trong log của bạn.

Sửa: **từ chối địa chỉ ≠ primitive chết**. Chỉ lỗi socket thật mới set cờ. Người gọi nhận
0 và tự validate — thế là đủ.

### A.3 Walk phụ thất bại lại vứt luôn KRW đang sống

Upstream ghi rõ walk này *"not part of the original exploit"*. Đợt 35 tôi cho nó là fatal
→ `ret = KERN_FAILURE` → mất primitive tốt chỉ vì một offset sai.

Sửa: walk thất bại chỉ log, **KRW vẫn sống**, và bộ dò offset tiếp quản.

> **Bài học chung:** một guard phải ràng buộc đúng cái cơ chế thực sự đòi hỏi, không phải
> cái trông gọn gàng. Over-constrain đã biến một exploit thành công thành thất bại.

---

## B. Tự động dò offset cho mọi máy ClearSword support

Ba module mới, tất cả đều test được trên Linux bằng **kernel giả**.

### B.1 `KernelOffsetPriors.swift` — giả thuyết có xuất xứ, không phải bảng tin cậy

Mỗi nhánh iOS có một prior kèm **evidence** ghi rõ số lấy từ đâu:

| Nhánh | Nguồn |
|---|---|
| 16.x | `xnu-8796.141.3 proc_ro.h` (csflags@0x1c, ucred@0x20) + đo trên 16.7.12/A11 (`t_ro@0x350`, `tr_proc@0x10`, `so_bg_thread@0x288`, `p_pid@0x60`, `cr_uid@0x18`) |
| 15.2+ | có split; `t_ro` là **giả thuyết**, bắt buộc verify |
| 17.1–17.3 | nhánh upstream + offset proc_ro mang từ 16, bắt buộc verify |
| 18.x | nhánh upstream; `p_ucred` là giả thuyết |
| 26.0.x | `proc_ro` grew: csflags@0x24, ucred@0x28 |

Prior **không phải nguồn sự thật** — nó chỉ làm trường hợp thường gặp nhanh và giữ vùng
tìm kiếm nhỏ. `merged(with:)` nhận prior từ JSON nên **một máy dò được có thể dạy máy khác
mà không cần build lại**.

### B.2 `KernelChainResolver.swift` — verify bằng sự thật đã biết

Chuỗi từ một địa chỉ kernel tốt tới một sự thật kiểm chứng được:

```
inpcb --inp_socket--> socket --so_background_thread--> thread
      --t_ro--> thread_ro --tr_proc--> proc
```

và `proc.p_pid` **phải bằng `getpid()`**. Thêm 2 sự thật độc lập qua `proc_ro`:
`p_csflags == csops()` và `ucred.cr_uid == getuid()`.

Một equality 32-bit đã mạnh hơn mọi bảng offset; **ba** equality độc lập qua chuỗi 5 hop
thì xác suất trùng ngẫu nhiên là không đáng kể.

**Quy trình 2 giai đoạn:**

- **A — thử prior nguyên vẹn.** Verify cả 3 invariant → chấp nhận ngay, **không đọc dò
  đoán**. Đây vừa là đường nhanh nhất vừa là đường **an toàn nhất**: mỗi lần dereference
  suy đoán là một cơ hội fault.
- **B — chỉ khi A thất bại:** xác định **hop nào** hỏng (log nêu tên + offset), rồi tìm trong
  lân cận **±0x40, bước 8** quanh hop đó. Mỗi ứng viên chỉ được nhận khi **cả chuỗi**
  verify. Thứ tự hop: `t_ro` → `so_background_thread` → `inp_socket` → `tr_proc` → `p_pid`.

**Hàng rào an toàn:**

| Ràng buộc | Lý do |
|---|---|
| `(v>>40)==0xFFFFFF` | phải là kernel VA (địa chỉ panic `0x7000000008` bị loại) |
| `v % 8 == 0` | zalloc cấp object align 8 → "con trỏ object" lệch không phải object. **Lưu ý:** đây là về *con trỏ object*, khác với *primitive ghi* chỉ cần align 4 — đợt 35 đã nhầm hai thứ này |
| trong `zoneWindow` ±32 GiB quanh anchor | zone map máy bạn là 0xffffffddb0cfc000–0xffffffe3b0cfc000 (24 GiB); ràng buộc này loại phần lớn giá trị rác |
| `readBudget` 4096 | dò không bao giờ thành treo |
| **không ghi** | dò chỉ đọc |
| **unique** | 2 bộ offset cùng thoả mọi invariant → `.ambiguous`, từ chối |

Anchor là `rw_socket_pcb` — địa chỉ inpcb **thật** mà race tìm được, nay đã expose qua
`ke_probe_result`. Không có anchor → `.refused`, không dò.

**Trung thực về rủi ro còn lại:** đọc *bên trong* object đã cấp phát là an toàn; *theo* một
con trỏ ứng viên vào trang chưa map vẫn có thể fault. Các ràng buộc trên thu hẹp rất nhiều
nhưng **không** làm việc dereference kernel tuỳ ý trở nên an toàn, và code không tuyên bố
điều đó.

### B.3 `KernelOffsetProfileStore.swift` — học một lần, dùng lại

Chuỗi đã verify được lưu theo khoá **(iOS build, machine)** — cả hai đều cần, vì cùng build
trên chip khác có thể khác layout (pointer-auth, zone config).

- Lần đầu trên build mới → dò, verify, lưu.
- Lần sau trên build đó → **tức thì, không tìm kiếm**.
- Máy khác cùng build → **import JSON** đã export → bỏ qua tìm kiếm.
- Build mới thật → dò lại, và kết quả export dạy máy tiếp theo.

Profile lưu **không phải giấy phép ghi**. Nó chỉ nói "offset đã verify trên build này".
Ghi được hay không là câu hỏi riêng của `KernelCredentialLayout` — trên iOS 16 credential
nằm trong zone read-only, và offset đúng cũng không đổi điều đó.

Import **từ chối** profile không có evidence — đó chính là vấn đề "bảng tin cậy" mà đợt này
loại bỏ. Load từ storage cũng **re-validate**.

### B.4 Đã nối vào app

- Sau khi KRW live, controller **tự động** gọi resolver, ghi log từng dòng, lưu profile.
- Nếu engine walk trả 0 nhưng resolver tìm được → dùng `selfProc` của resolver.
- `KernelOffsetProfile.current()` ưu tiên file JSON thủ công, rồi tới profile đã học.
- UI: mục **AUTOMATIC OFFSET DISCOVERY** (trạng thái, offset đã verify, proc/proc_ro/ucred,
  log resolver) + **Export / Import / Forget offset profile**.
- Export report + `DiagnosisRecorder` thêm khoá `kexp.resolver.*`.

---

## C. Kiểm chứng

| Hạng mục | Kết quả |
|---|---|
| `swift test --parallel` | **534/534** (495 + 39 mới) |
| `test_ke_kaddr.c` (-Werror) | **49/0** (39 + 10 ca align mới) |
| `test_ke_math.c` (-Werror) | **41/0** |
| `kernel-exploit-check.py` | **ALL PASSED** (thêm assert round 36) |
| pbxproj | **106** fork file |
| `pbxproj-lint`, `ios16-audit`, `app-bridge-typecheck` | OK |
| `swiftc -parse` 8 file app | 0 error |

### C.1 Test tái hiện đúng lỗi của bạn

- `testSearchCorrectsTheOffsetThatRebootedTheDevice` — đặt `0x7000000008` (giá trị trong
  panic log) vào slot sai `0x358`, prior sai `0x358`; resolver phải **tìm ra 0x350**.
- `testThePanicAddressIsNeverDereferenced` — khẳng định resolver **không bao giờ** đọc
  `0x7000000008`.
- `testARefusedReadDoesNotStopTheSearch` — vài lần đọc bị từ chối, dò vẫn tiếp tục và tìm
  được. Đây là bài học A.2.
- `test_write_alignment_is_four_not_eight` (C) — pin **đúng 2 địa chỉ** log bạn bị từ chối
  (`0xffffffdfeedcbde4`, `0xffffffdfee838514`) phải được **chấp nhận**.
- `testTwoValidSolutionsAreReportedAmbiguous` — 2 nghiệm nhất quán → từ chối.
- `testMatchingPidButWrongCsFlagsIsRejected`, `...WrongUidIsRejected` — mỗi invariant độc
  lập đều bị cưỡng chế.
- `testLearnedProfileResolvesWithoutSpeculativeReads` — profile đã học → <20 read, không dò.
- `testImportRefusesAProfileWithNoEvidence` — chặn profile không evidence.

### C.2 Một test đã sửa vì phát hiện vấn đề thiết kế thật

`testTwoValidSolutionsAreReportedAmbiguous` ban đầu fail: khi prior đã verify thì Stage A
chấp nhận ngay nên không thấy nghiệm thứ 2. Tôi **không** làm test xanh bằng cách nới
resolver; tôi làm rõ hợp đồng: **ambiguity chi phối giai đoạn SEARCH**, còn prior đã verify
3 invariant + có xuất xứ thì chấp nhận không dò đoán (vừa nhanh vừa an toàn hơn). Thêm
`testAVerifiedPriorIsAcceptedWithoutExploringAlternatives` để pin hành vi đó.

---

## D. Điều vẫn chưa đạt

**Thoát sandbox trọn vẹn trên 16.7.16/A11 vẫn chưa được** — không đổi so với đợt 35, và
không phải vì offset: `p_csflags`/`p_ucred` ở zone read-only (5 và 7), A11 không PPL nên
không có alias ghi, primitive vật lý bị `pe()` tháo. Cần giữ physical OOB sống hoặc sửa PTE
qua `self_pmap`. Cả hai là việc lớn có rủi ro panic riêng.

Nhưng khác biệt lớn của đợt này: **kernel r/w của bạn giờ giữ được**, và offset được **dò
tự động + verify + lưu**, nên khi có đường ghi RO thì phần còn lại đã sẵn sàng.

---

## E. CI — và một lỗ hổng trong kiểm tra local đã bịt

| Commit | Run | Kết quả |
|---|---|---|
| `3669455` | 46844675190 | ForkKit SUCCESS, **ios-build FAIL**, ipa skipped |
| `956e1cc` | **46846503803** | **3/3 SUCCESS** |
| `084928a` (docs) | 46850646105 | lần 1: device **cancelled**; sau re-run: **3/3 SUCCESS** |
| `16c08b2` (docs) | **46857598678** | **3/3 SUCCESS** |

Lỗi: `KernelExploitController.swift:485: invalid redeclaration of 'snapshot'` — tôi viết
`var snapshot = snapshot` trong cùng scope, Swift không cho.

**Vì sao local không bắt được:** `swiftc -parse` chỉ **parse**, không phân tích ngữ nghĩa.
Redeclaration là lỗi ngữ nghĩa. Đây là lần thứ hai chính file này làm hỏng CI (đợt 32 gọi
method không tồn tại, đợt 36 redeclaration) — cả hai đều lọt qua `-parse`.

**Đã bịt:** mở rộng `app-bridge-typecheck.py` để **type-check thật** cả
`KernelExploitController.swift` và `KernelOffsetProfile.swift` trên Linux. Controller
import UIKit nhưng **không dùng symbol UIKit nào**, nên bỏ dòng import đó là type-check
được với source ForkKit thật + stub cho bề mặt app/C.

Trong lúc làm phát hiện và sửa 2 lỗi của chính stub:
- `ReadinessEntitlements` **đã có thật** trong ForkKit → stub trùng gây "ambiguous use of
  operator '!='". Bỏ stub, dùng source thật.
- `ke_log_set_callback` nhận closure **1 tham số**, stub viết 2.

**Đã kiểm chứng check bắt được lỗi thật:** tạm đưa lại `var snapshot = snapshot` →
`CONTROLLER FAILED … invalid redeclaration of 'snapshot'` trong ~18 giây, thay vì 6 phút
ở job macOS. Rồi khôi phục và xác nhận OK.

### E.1 Kết quả CI thật

**Run mới nhất đã kiểm: `16c08b2` / 46857598678 — 3/3 SUCCESS.**
Code của đợt 36 nằm ở `956e1cc` (run 46846503803, cũng 3/3 SUCCESS); các commit sau chỉ đổi
tài liệu, không đổi binary.

| Job | Kết quả |
|---|---|
| ForkKit tests (Linux) | **success** — 534 XCTest, 90 C check, audit, + type-check controller mới |
| iOS build (AltStore target) | **success** |
| TrollStore .ipa (device, unsigned) | **success** |

Đã tải log job device của **cả ba** run xanh và kiểm tra trực tiếp, không suy từ màu xanh
(kết quả giống nhau ở cả ba):

- **0 dòng `error:`** trong toàn bộ log device.
- **10 file C** của engine biên dịch cho arm64 thật: `ke_glue.c`, `kmem.c`, `krw.c`,
  `phys_oob.c`, `poc.c`, `post_exploit.c`, `socket.c`, `surface.c`, `utils.c`, `free_thread.c`.
- Cả 3 module mới (`KernelChainResolver`, `KernelOffsetPriors`, `KernelOffsetProfileStore`)
  xuất hiện trong log build ⇒ **đã vào binary**, không bị loại khỏi target.

Artifact:

| Tên | Kích thước | Hết hạn |
|---|---|---|
| `AltStore-trollstore-ipa` | **51,2 MB** | 2026-12-16 |
| `ios-build-log` | 0,2 MB | 2026-12-09 |
| `ios-device-build-log` | 0,1 MB | 2026-12-09 |

### E.2 Một lần "CI đỏ" không phải do code — và cách phân biệt

Ở commit docs `084928a`, lần chạy đầu job device báo **cancelled** sau 15 phút, làm cả run
 thành `failure`. Nếu chỉ nhìn màu đỏ thì sẽ kết luận sai là code hỏng.

Đọc API job cho thấy sự thật:

- `steps`: **rỗng** — job **chưa chạy một bước nào**.
- `started_at` 09:36:18 → `completed_at` 09:51:19: đúng 15 phút **xếp hàng** chờ runner.
- Label `macos-26` — chính label đã build device **success** với **10 steps** ở `956e1cc`.

⇒ Hết runner macOS của GitHub, không phải lỗi biên dịch. Đã re-run job hỏng; lần này device
chạy đủ `Build for device` → `Embed entitlements and package .ipa` → **success**, và log
tải về lại cho **0 `error:`** + đủ **10 file C**.

> Quy tắc rút ra: job `cancelled` với **0 step** là hết runner; chỉ job có step
> `Build …` thất bại mới là lỗi code. Đừng sửa code để chữa một vấn đề hạ tầng.

> **Điều CI xanh KHÔNG chứng minh:** nó chứng minh code biên dịch và logic thuần đúng trên
> kernel giả. Nó **không** chứng minh resolver dò đúng trên iPhone10,5 thật — chỉ có log
> từ máy bạn mới xác nhận được. Xem mục F.

---

## F. Việc cần bạn làm để xác nhận trên máy thật

Cài bản `956e1cc` (stamp **`2026-12-02-kernel-exploit-auto-offsets`**), chạy exploit, rồi
export log. Ba thứ tôi cần đọc, theo thứ tự quan trọng:

1. **Không còn dòng `refusing kernel WRITE … not an aligned kernel address`** cho
   `0x…de4` / `0x…514`. Nếu còn ⇒ bản cài chưa phải bản mới (so stamp).
2. **`inp_socket` khác 0.** Đây là bằng chứng cờ fault không còn "dính" — tức sửa A.2 có
   tác dụng thật trên máy bạn.
3. **Các dòng `kexp.resolver.*`** trong log: resolver nhận anchor nào, Stage A có verify
   được prior không, nếu phải sang Stage B thì hop nào lệch và nó tìm ra giá trị nào.

Kỳ vọng trung thực: **kernel r/w giữ được và offset tự dò ra**. Còn `p_csflags`/`p_ucred`
vẫn sẽ báo read-only trên 16.7.16/A11 — đó là mục D, không phải lỗi mới.

Nếu resolver báo `.ambiguous` hoặc `.refused`, **đừng chạy lại liên tục**: gửi tôi log, vì
điều đó nghĩa là có nhiều hơn một bộ offset thoả invariant và tôi cần dữ liệu thật để phân
xử, không nên đoán. Circuit breaker vẫn persist trước khi chạm kernel nên auto-run không
tự lặp vô hạn.
