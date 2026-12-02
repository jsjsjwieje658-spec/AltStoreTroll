# Báo cáo đợt 40 — Chín hop "fail" thật ra là MỘT field, và cách làm nó tự giải thích

Commit: **`3d2ed0e`**, trên `8e6ea4f`. Đã push; CI xanh 3/3 job ngay attempt 1 (xem G.1).
Nguồn: XNU `xnu-8796.141.3` (`proc_ro.h`), và log máy thật `Logexploit.txt` ngày 2026-12-02
(iPhone10,5 / 16.7.16 / 20H392, pid 624, uid 501).

> **ĐÍNH CHÍNH (đợt 41, 2026-12-02).** Mục B dưới đây nói *"một con trỏ sai không thoả cả
> hai bằng may mắn"*. Điều đó **SAI tại offset prior 0x18**. `ke_glue.c` suy ra `self_task`
> bằng `task_from_proc()`, tức `*(*(proc + 0x18) + 0x8)` — đi **qua chính con trỏ đang được
> kiểm**. Nên tại 0x18, phép so `pr_task == self_task` là `X == X`, không phải nhân chứng thứ
> hai. Chỉ `pr_proc == self_proc` là độc lập. Xem `BAO_CAO_DOT_41.md`. Các chỗ bị ảnh hưởng
> bên dưới đã được sửa tại chỗ và ghi rõ.

---

## A. Kết luận ngắn — đọc lại log cho đúng

Log mới in ra chín dòng giống nhau:

```
proc_ro.p_csflags: no candidate in ±0x40 verified
thread.t_ro: no candidate in ±0x40 verified
socket.so_background_thread: no candidate in ±0x40 verified
inpcb.inp_socket: no candidate in ±0x40 verified
thread_ro.tr_proc: no candidate in ±0x40 verified
proc.p_pid: no candidate in ±0x40 verified
proc.p_proc_ro: no candidate in ±0x40 verified
proc_ro.p_ucred: no candidate in ±0x40 verified
ucred.cr_uid: no candidate in ±0x40 verified
```

Đọc thoáng qua thì như chín offset cùng sai. **Không phải.** Đếm số read chứng minh điều đó:

- `walk()` thực hiện **7** read: `inp_socket`, `so_background_thread`, `t_ro`, `tr_proc`,
  `p_pid`, `p_proc_ro`, `p_csflags`.
- `firstFailingHop()` đi lại đúng chuỗi đó: **7** read nữa.
- Tổng **14** — đúng con số log ghi: *"prior chain failed at proc_ro.p_csflags after 14 reads"*.

⇒ Chuỗi đã đi **qua** sáu hop đầu. Nghĩa là:

| Hop | Trạng thái thật |
|---|---|
| `inpcb.inp_socket` | **ĐÚNG** — đọc ra socket hợp lệ |
| `socket.so_background_thread` | **ĐÚNG** |
| `thread.t_ro` = 0x350 | **ĐÚNG** |
| `thread_ro.tr_proc` = 0x10 | **ĐÚNG**, và `proc == self_proc` khớp exact |
| `proc.p_pid` = 0x60 | **ĐÚNG** — pid 624 khớp |
| `proc.p_proc_ro` = 0x18 | **ĐÚNG** — trỏ tới một kernel object hợp lệ |
| `proc_ro.p_csflags` = 0x1c | **lệch** — giá trị không bằng `0x22003305` |

Mọi thử nghiệm một-hop về sau **vẫn phải thoả đúng phép so sánh đang hỏng đó**, nên tất cả
fail như một **hệ quả**. Chín dòng kia là một nguyên nhân, không phải chín.

**Đây là điểm sửa lại cách đọc log đợt 37.** Đợt 37 đã thêm "search the failing hop first"
và nó hoạt động đúng — nhưng log vẫn không nói được *vì sao* hop đó fail.

---

## B. Cái thiếu: resolver không biết nó đang nhìn object nào

Resolver kiểm `proc_ro` bằng **một phép so sánh 32-bit** (`p_csflags == csops`). Khi phép đó
fail, nó chỉ nói "no candidate verified". Nó **không** cho biết:

1. Object nó vừa đọc có thật là `proc_ro` của ta không?
2. Bên trong object đó thực sự có gì?

Hai câu hỏi đó phân biệt hai bệnh rất khác nhau:

- **Offset đã dịch** → giá trị mong đợi vẫn có trong object, nhưng ở vị trí khác. Sửa: đổi offset.
- **Giá trị bất đồng** → giá trị mong đợi **không có** trong object. Sửa: xem lại chính cái
  giá trị `csops` chụp được, không phải offset.

Cùng một dòng log cho cả hai. Đó là lỗ chẩn đoán thật sự.

---

## C. Phép kiểm mạnh hơn, có sẵn trong source và engine đã cấp đủ dữ kiện

`osfmk/bsd/proc_ro.h`:

```c
struct proc_ro {
    struct proc *pr_proc;   // +0x00  ← phải == self_proc
    struct task *pr_task;   // +0x08  ← phải == self_task
    __xnu_struct_group(proc_ro_data, proc_data, {
        uint64_t p_uniqueid;      // +0x10
        int      p_idversion;     // +0x18
        uint32_t p_csflags;       // +0x1c
        struct ucred *p_ucred;    // +0x20
        ...
```

**Back-reference 64-bit** về đúng địa chỉ engine đã in ra trong log:

```
self_proc: 0xffffffdfec50d640
self_task: 0xffffffdfec50dd70
```

**[ĐÍNH CHÍNH đợt 41]** Bản đầu của mục này nói "một con trỏ sai không thoả cả hai bằng may
mắn". Thực tế chỉ **một** trong hai là bằng chứng độc lập:

- `pr_proc == self_proc` **ĐỘC LẬP**. `find_self_proc()` đi
  inpcb → `inp_socket` → `so_background_thread` → `t_ro` → `tr_proc`, **không hề** dereference
  `proc_ro`. Khớp exact 64-bit với địa chỉ đó là bằng chứng mạnh, tự đứng được.
- `pr_task == self_task` **KHÔNG độc lập tại 0x18**. `task_from_proc()` đọc
  `*(*(proc + proc_p_ro) + proc_ro_task)` — đúng word mà probe vừa đọc lại. `proc_ro` là bộ
  nhớ chỉ đọc nên nó còn không thể đổi. Đó là một lần **đọc lại để kiểm nhất quán**, không
  phải nhân chứng thứ hai. Ở offset **khác** 0x18 thì nó mới độc lập thật.

Điều vẫn đúng và là giá trị chính của probe: nó **không phụ thuộc** `cs_flags`, nên dùng được
ngay khi `cs_flags` là thứ đang hỏng. Nhân chứng độc lập thứ hai thực sự là
`p_ucred → cr_uid == getuid()`, vì uid đến từ userland chứ không từ chuỗi đọc kernel.

`KernelProcRoIdentityProbe` làm đúng việc đó:

1. Dò `proc + 0x18 ± 0x40` (prior trước, bước 8).
2. Với mỗi ứng viên là kernel object hợp lệ: đọc `+0x00` phải == `self_proc`, `+0x08` phải == `self_task`.
3. Khớp ⇒ **object là `proc_ro`**, neo trên `pr_proc` độc lập. Dừng ngay (rẻ hơn resolver).
   Finding ghi `taskBackrefIndependent` để biết `pr_task` là nhân chứng hay chỉ là đọc lại.
4. Dump `0x40` byte đầu, rồi báo:
   - giá trị **thật** tại offset `p_csflags` prior (observed) so với csops (expected),
   - **mọi** offset trong object chứa giá trị mong đợi,
   - trường con trỏ nào dẫn tới `ucred` có `cr_uid` khớp uid.

Kết quả đọc được ngay trong UI, không cần xuất log.

### C.1 Vì sao không cần opt-in riêng

Probe thực hiện **đúng lớp read** mà resolver vừa thực hiện vài mili-giây trước: kernel VA,
align 8, lân cận zone của một anchor đã biết tốt, budget chặn. Nó **rẻ hơn** — dừng ở object
đầu tiên khớp back-reference `pr_proc`. Opt-in escalation đã bao trùm lần chạy này. Nó **không ghi gì** và
**không** cấp dữ liệu cho đường ghi: một finding ở đây là bằng chứng cho lần chạy sau, không
giấy phép để patch.

---

## D. Hai lỗi của chính tôi, đều bị test bắt

1. **`observedCSFlags` luôn `nil`.** Dump bước 8 byte nên các offset là 0x00/08/10/18/20/28/30/38
   — **không có 0x1c**. Code tra `dump.first { $0.offset == 0x1c }` nên không bao giờ thấy,
   và việc so sánh observed-vs-expected — **toàn bộ mục đích của probe** — âm thầm bị vô hiệu.
   Sửa: đọc word chứa nó (`p_csflags & ~7`) rồi chọn nửa đúng (`(off % 8) * 8`), tổng quát cho
   mọi vị trí 4-byte. Test `testReportsTheObservedCsFlagsAtThePriorOffset` khoá lại.
2. **Một test rỗng.** `testTheLogStatesItIsReadOnly` tạo probe **thứ hai chưa chạy** rồi đọc
   log của nó ⇒ log trống, assert không nói gì. Sửa: đọc log của chính probe đã chạy. Audit
   nay kiểm điều kiện này bằng static check.

---

## E. Hai assert của audit cũng sai, đã sửa

1. `check_round39` khớp chuỗi cứng `".offsetDiscovery, .apertureProbe:"`. Đợt 40 thêm
   `.procRoIdentity` vào cùng danh sách ⇒ dấu `:` dịch chỗ ⇒ FAIL oan. Sửa: kiểm **thành viên**
   trong nhánh TRUE của `writesKernel`, không kiểm kề nhau. Đây là cùng lớp lỗi "substring
   giòn" đã gặp ở đợt 39 — một assert phải kiểm bản chất, không kiểm hình thức văn bản.
2. Assert mới tìm `"value disagreement, not a moved offset"` trong **source**, nhưng câu đó
   được ghép từ **hai** literal Swift nên chỉ liền ở **runtime**. Test Swift kiểm runtime là
   đúng; audit phải kiểm mảnh thực sự có trong source.

---

## F. Đã thêm vào máy chẩn đoán

- Stage `procRoIdentity = "proc-ro-identity"`, ngay **sau** `offsetDiscovery`, **trước**
  `selfProc` và trước mọi patch. `writesKernel = true` (đọc unmapped cũng fault),
  `isGate = false`. Đếm mới: stage **24**, kernel-touching **14**.
- Controller gọi probe ở **cả hai** đường `notFound` và `ambiguous`; ghi journal
  begin/succeed/fail/skip; log từng dòng vào activityLog.
- Hai thông điệp phân biệt rõ:
  - *"the object IS ours (pr_proc == self_proc), but the cs_flags value csops reported
    is not in it … a value disagreement, not a moved offset"*
  - *"p_csflags has MOVED — the expected value sits at 0x… instead of 0x1c"*
- UI: `proc_ro identified`, `cs_flags in kernel` (xanh khi khớp, cam khi lệch/vắng),
  `Expected cs_flags at`, `ucred`, và `proc_ro dump` mở được.
- **Đường ghi vẫn ĐÓNG**: `KE_ERR_READONLY`, `refused_read_only`, `hasPhysicalWrite: false`
  nguyên vẹn; audit khoá.

---

## G. Kiểm chứng thật

| Bộ | Kết quả |
|---|---|
| `swift test` | **594 / 0** (18 test proc_ro mới) |
| C `test_ke_physmap` | **122 / 0** |
| C `test_ke_kaddr` | **49 / 0** |
| C `test_ke_math` | **41 / 0** |
| `kernel-exploit-check.py` | **ALL PASSED — 293 ok** |
| `pbxproj-fork-files.py --verify` | **108 file** |
| `app-bridge-typecheck.py` | OK (49 ForkKit + Controller) |

**Non-vacuity**: chèn 3 lỗi (bỏ yêu cầu `pr_task`, quay lại tra `0x1c`, không chạy probe ở
đường `notFound`) ⇒ **3 CHECK FAILED đúng tên** ⇒ khôi phục ALL PASSED.

### G.1 CI

Run **46923268678** — `3d2ed0e`. **Cả 3 job success ngay attempt 1**, không cần rerun:
ForkKit tests (Linux), iOS build (AltStore target), TrollStore `.ipa`. Artifact
`AltStore-trollstore-ipa` **51.2 MiB**.

Ba commit trước đó, để đối chiếu: `33380b9` xanh ở attempt 2, `fc8b14b` xanh ở attempt 1,
`8e6ea4f` xanh ở attempt 2. Hai lần phải rerun đều vì **hết runner macOS** — job bị
`cancelled` với **0 step** và `runner_name` rỗng sau đúng 15 phút chờ, tức là chưa từng chạy.
Không sửa code cho một lỗi biên dịch không tồn tại.

**CI xanh ≠ đúng trên máy thật.** Engine C là device-only; CI chỉ chứng minh nó biên dịch và
các bất biến logic giữ nguyên. Giá trị của đợt 40 nằm ở chỗ lần chạy probe kế tiếp trên máy
sẽ **in ra** object nào là `proc_ro` và field nào lệch.

---

## H. Việc cần làm trên máy để đợt 41 có số

Chạy lại **probe mode** như lần vừa rồi (không cần bật gì thêm). Khi resolver fail, log sẽ có
thêm mục `proc_ro:`. Ba khả năng, ba hướng khác nhau:

| Log nói | Nghĩa là | Việc kế tiếp |
|---|---|---|
| `IDENTIFIED … pr_proc matches self_proc` + `cs_flags at the prior offset matches csops` | `proc_ro` đúng, `cs_flags` đúng ⇒ chỗ hỏng nằm ở `p_ucred`/`cr_uid` | đọc mục `ucred` trong dump |
| `IDENTIFIED …` + `p_csflags has MOVED … sits at 0x…` | offset dịch trên build `8796.142.1` | nạp offset đó vào prior/profile |
| `IDENTIFIED …` + `appears NOWHERE … value disagreement` | object đúng nhưng giá trị `csops` khác trong kernel | đối chiếu `csFlagsObserved`; **không** đổi offset |
| `no object … carried the required back-references` | `p_proc_ro` lệch ngoài ±0x40, hoặc `self_task` bất đồng | số `matched pr_proc but not pr_task` phân biệt hai ca — nhưng chỉ có nghĩa ở offset **khác** 0x18; tại 0x18 phép so đó là `X == X` |

Cả bốn đều là dữ liệu **đo được**, không phải phỏng đoán. Đó là mục tiêu của đợt này.

---

## I. Còn nợ

1. ~~**Ba offset aperture** vẫn chưa đo.~~ **ĐÍNH CHÍNH đợt 43**: `task.map`/`vm_map.pmap`
   đã được engine đọc thành công trên máy; chỉ `task.tasks` (0x30) chưa. Probe aperture vẫn
   opt-in OFF và log xác nhận nó bị SKIP đúng như thiết kế. Xem `BAO_CAO_DOT_43.md`.
2. Nối `ke_kaddr.h` cho máy large-memory: cố ý hoãn.
3. Đường ghi: vẫn đóng, không mở trước khi có read-back khớp trên máy thật.
4. Nhánh XNU đúng (`8796.142.1.703.8`) không công bố; đối chiếu struct từ `8796.141.3`.

---

## J. Bài học

- **Đếm số read là một phép chẩn đoán.** Con số 14 trong log xác định chính xác chuỗi đã đi
  tới đâu, và biến "chín offset sai" thành "một field lệch". Trước khi tìm thêm khả năng,
  hãy đọc cho hết dữ liệu đã có.
- **Một assert phải kiểm bản chất, không kiểm hình thức.** Hai audit FAIL của đợt này đều là
  assert giòn (kề nhau trong một danh sách; một câu bị ngắt qua hai literal). Code đúng,
  assert sai — và một assert sai còn tệ hơn không có, vì nó tạo tiếng ồn che lỗi thật.
- **Neo vào địa chỉ đã biết mạnh hơn neo vào giá trị.** `pr_proc`/`pr_task` là hai phép khớp
  64-bit với dữ kiện engine đã cấp; `cs_flags` là một giá trị 32-bit có thể bất đồng vì lý do
  hoàn toàn hợp lệ. Khi thứ đang hỏng là giá trị, đừng dùng chính nó làm thước đo.
