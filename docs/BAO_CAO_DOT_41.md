# Báo cáo đợt 41 — Nhân chứng thứ hai của tôi là `X == X`

Ngày: 2026-12-02. Commit **`4d14a03`**, trên `5c42348`; đã push, CI xanh 3/3 ngay attempt 1
(xem E.4). Loại việc: **đính chính một tuyên bố sai của chính đợt 40**, không thêm tính năng.
Nguồn: `AltStore/KernelExploit/ClearSword/kmem.c`, `utils.c`, `ke_glue.c`.

---

## A. Chuyện gì đã xảy ra

Đợt 40 tôi viết, trong code, trong log, trong UI và trong báo cáo:

> "Two EXACT 64-bit back-references… **A wrong pointer cannot satisfy both by luck.**"

Câu đó nghe rất chắc. Nó **sai một nửa**, và nửa sai nằm đúng ở trường hợp quan trọng nhất:
offset prior `0x18`, tức là đường mà máy thật sẽ đi.

Tôi phát hiện khi làm việc mà Nguyên tắc 5 bắt buộc: audit lại đợt 40 **trước khi** nhờ user
chạy máy lần nữa. Câu hỏi tự đặt: *"selfTask từ đâu ra? Nó có độc lập với thứ đang được kiểm
không?"` Tôi đã không hỏi câu đó ở đợt 40.

---

## B. Bằng chứng, đọc từ source chứ không từ trí nhớ

`ke_glue.c:280` nạp snapshot:

```c
out->self_proc = find_self_proc();
out->self_task = task_from_proc(out->self_proc);
```

`kmem.c:46` — `task_from_proc()`:

```c
uint64_t proc_ro = early_kread64(proc + g_ctx.offsets.proc_p_ro);   // proc + 0x18
...
uint64_t task    = early_kread64(proc_ro + g_ctx.offsets.proc_ro_task);  // proc_ro + 0x8
```

`utils.c:68–69`: `proc_p_ro = 0x18`, `proc_ro_task = 0x8`.

⇒ **`self_task = *(*(proc + 0x18) + 0x8)`**.

Probe của tôi, tại offset prior, đọc `*(proc + 0x18)` rồi so `*(candidate + 0x8)` với
`self_task`. Đó là **so một word với chính nó**. `X == X`. Nó không thể sai — và `proc_ro` là
bộ nhớ **chỉ đọc**, nên nó còn không thể đổi giữa hai lần đọc.

**Không phải nhân chứng thứ hai. Là một lần đọc lại.**

Ngược lại, `find_self_proc()` (`kmem.c:8`) đi:

```
inpcb.inp_socket → socket.so_background_thread → thread.t_ro → thread_ro.tr_proc
```

**Không hề** dereference `proc_ro`. Nên `pr_proc == self_proc` là bằng chứng **độc lập thật**,
exact 64-bit, và tự đứng được. Đó vẫn là một mỏ neo mạnh hơn nhiều phép so `cs_flags` 32-bit.

### Mức độ thật của phép kiểm, nói cho đúng

| Offset tìm được | `pr_proc == self_proc` | `pr_task == self_task` |
|---|---|---|
| `0x18` (prior, đường máy thật sẽ đi) | độc lập, mạnh | **`X == X`**, vô giá trị chứng minh |
| khác `0x18` | độc lập, mạnh | **độc lập thật** — engine chưa từng đọc word này |

Nhân chứng độc lập thứ hai **có thật** và probe đã tính sẵn: `p_ucred → cr_uid == getuid()`.
`uid` đến từ **userland**, không từ chuỗi đọc kernel, nên nó độc lập theo một đường khác.

---

## C. Vì sao đây là lỗi đáng sửa, không phải chuyện chữ nghĩa

Log máy sắp tới sẽ in `IDENTIFIED … and pr_task matches self_task`. Người đọc — kể cả tôi ở
đợt sau — sẽ đếm **hai** bằng chứng và tin object chắc gấp đôi. Đó là **niềm tin đặt sai chỗ**,
đúng loại lỗi mà cả đợt 40 được tạo ra để chống.

Nếu `pr_proc` khớp nhưng object vẫn không phải `proc_ro`, tôi cần biết mình chỉ có **một** mỏ
neo, để đi tìm thêm bằng chứng thay vì tuyên bố chắc chắn. Một probe chẩn đoán mà nói quá về
độ chắc của chính nó thì phá luôn mục đích của nó.

---

## D. Đã sửa những gì

Không đổi hành vi đọc, không đổi ngân sách, không đổi đường ghi. Chỉ làm cho phát biểu
**đúng bằng cấu trúc**:

- `KernelProcRoIdentityConfig.selfTaskSourceOffset` (mặc định `0x18`) — offset **engine** dùng
  để suy ra `self_task`. Không hardcode: nếu engine đổi, phát biểu đổi theo.
- `let taskIndependent = off != cfg.selfTaskSourceOffset` — tính, không giả định.
- `KernelProcRoIdentityFinding.taskBackrefIndependent` — tách khỏi `taskBackrefChecked`
  ("có đọc" ≠ "có giá trị chứng minh"). Đưa vào `evidence` của journal.
- Log nói rõ cả hai chiều, kèm **lý do**: `pr_task is NOT independent evidence here … proc_ro
  is read-only, so it cannot disagree … Identification rests on pr_proc == self_proc, which
  the engine reached without touching proc_ro.`
- Dòng `IDENTIFIED` đổi thành `pr_task re-reads the engine's own word (consistency, not
  independent)` khi circular, và `(independent at this offset)` khi thật.
- Chứng cứ ucred được ghi rõ `independent of the kernel walk`.
- **UI** không còn chuỗi cố định `(both back-references match)`: nó chọn
  `(pr_proc anchor; pr_task re-read)` hay `(pr_proc anchor + independent pr_task)` theo finding.
- Câu `weaker than two back-references` (khi `self_task == 0`) cũng sai vì hàm ý "hai độc lập";
  đổi thành `pr_proc is the only back-reference checked (no task cross-check)`.

Đã quét và sửa **mọi** nơi lặp lại tuyên bố: probe, telemetry, Controller, ViewController,
test, audit, và `BAO_CAO_DOT_40.md` (có banner ĐÍNH CHÍNH ở đầu để không ai đọc mục B đứng
một mình rồi tin). `grep` xác nhận không còn `both back-references match` trong code.

---

## E. Kiểm chứng thật

| Kiểm | Kết quả |
|---|---|
| `swift test` | **599 / 0** (23 test proc_ro, 5 test mới) |
| C `test_ke_physmap` | **122 / 0** |
| C `test_ke_kaddr` | **49 / 0** |
| C `test_ke_math` | **41 / 0** |
| `kernel-exploit-check.py` | **ALL PASSED — 320 ok** (`check_round41` góp 27) |
| `pbxproj-fork-files.py --verify` | **108 file** |
| `app-bridge-typecheck.py` | OK (49 ForkKit + Controller) |

Diff: 7 file, **+287 / −35**.

### E.1 Một test cũ đã vỡ — đúng chỗ cần vỡ

`testWithoutSelfTaskOnlyPrProcIsCheckedAndItSaysSo` khoá câu
`weaker than two back-references`. Phát biểu mới làm nó vỡ. Đó là **tín hiệu tốt**: test đang
bảo vệ một câu sai, và nó buộc tôi sửa có ý thức thay vì âm thầm.

### E.2 Non-vacuity

Chèn 3 lỗi: (1) `taskIndependent = true` — đúng lỗi lý luận của đợt 40; (2) bỏ lý do
`so it cannot disagree`; (3) UI quay lại chuỗi cố định `(both back-references match)`.
⇒ **4 CHECK FAILED đúng tên** (lỗi UI bị 2 assert bắt) ⇒ khôi phục ⇒ ALL PASSED.

Một lần chèn lỗi **hỏng giữa đường** (assert `count == 0` vì tôi đoán chuỗi thay vì đọc nó).
Script dừng trước khi ghi, nên audit "PASSED" ngay sau đó là chạy trên **code sạch**, không
phải bằng chứng non-vacuity. Tôi đã grep xác nhận file chưa bị sửa, tìm chuỗi thật, rồi làm
lại. Ghi lại để không tự lừa mình bằng một kết quả xanh vô nghĩa.

### E.3 `check_round41` kiểm cả **tiền đề**, không chỉ kết luận

Audit đọc `kmem.c`/`utils.c` để xác nhận chuỗi C thật sự như mô tả, và tách thân
`find_self_proc` để kiểm nó **không** chứa `proc_p_ro`. Nếu engine đổi cách suy ra `self_task`,
audit vỡ và buộc xem lại phát biểu — thay vì để một đính chính dựa trên tiền đề đã cũ.

### E.4 CI

Run **46932817517** — `4d14a03`. **Cả 3 job success ngay attempt 1**, không cần rerun:
ForkKit tests (Linux), iOS build (AltStore target), TrollStore `.ipa`. Artifact
`AltStore-trollstore-ipa` **51.2 MiB**.

Đối chiếu bốn commit trước: `33380b9` xanh attempt 2, `fc8b14b` attempt 1, `8e6ea4f` attempt 2,
`3d2ed0e` attempt 1, `5c42348` attempt 2. Ba lần phải rerun đều vì **hết runner macOS** — job
bị `cancelled` với **0 step** và `runner_name` rỗng sau đúng 15 phút chờ, tức chưa từng chạy.
Không sửa code cho một lỗi biên dịch không tồn tại.

**CI xanh ≠ đúng trên máy thật.** Đợt này chỉ đổi *phát biểu* về độ chắc, không đổi hành vi
đọc, nên CI xanh là điều mong đợi — nó không xác nhận điều gì về `cs_flags`. Giá trị của đợt
nằm ở chỗ log máy sắp tới sẽ không khiến người đọc đếm hai bằng chứng khi chỉ có một.

---

## F. Điều này KHÔNG đổi kết luận của đợt 40

Phần phân tích đáng giá nhất của đợt 40 vẫn đứng nguyên, vì nó dựa trên **đếm read**, không
dựa trên backref:

- `walk()` 7 read + `firstFailingHop()` 7 read = **14**, đúng số log in.
- ⇒ Sáu hop đầu đã **đi qua**: `inp_socket`, `so_background_thread`, `t_ro`, `tr_proc`
  (khớp `self_proc` exact), `p_pid` (khớp pid), `p_proc_ro`.
- ⇒ Chỉ `p_csflags` lệch. Chín dòng "no candidate verified" là **hệ quả của MỘT field**.

Bốn hướng đọc log máy ở mục H của báo cáo 40 vẫn dùng được; chỉ cần nhớ dòng
`matched pr_proc but not pr_task` **chỉ có nghĩa ở offset khác 0x18**.

---

## G. Còn nợ

- ~~Ba offset aperture chưa đo trên `8796.142.1`.~~ **ĐÍNH CHÍNH đợt 43**: ghi quá rộng —
  `task.map`/`vm_map.pmap` đã được engine đọc thành công trên máy; chỉ `task.tasks` chưa.
  Đợt 43 cũng tìm ra ca `X == X` thứ ba trong `discoverMapOffsets()` và hai prior Swift sai.
  Probe aperture vẫn **OFF** đúng thiết kế. Xem `BAO_CAO_DOT_43.md`.
- `ke_kaddr.h` giữ `(address >> 40) == 0xFFFFFF` (A11-only) — hoãn có chủ ý.
- **Đường ghi vẫn ĐÓNG**: `KE_ERR_READONLY`, `refused_read_only`, `hasPhysicalWrite: false`.
- Nhánh XNU đúng (`8796.142.1.703.8`) không công bố; mọi layout vẫn đối chiếu `8796.141.3`.
- Chưa có log máy nào chạy probe proc_ro. Mọi kết luận về `cs_flags` vẫn là **chờ đo**.

---

## H. Bài học

**Một phép kiểm chỉ mạnh bằng mức độc lập của dữ kiện nó so với.** Tôi đã lấy một giá trị do
engine suy ra **qua chính con trỏ đang được kiểm**, rồi coi nó là bằng chứng độc lập về con
trỏ đó. Vòng tròn này rất dễ gặp trong chẩn đoán kernel, vì mọi "ground truth" đều do cùng
một primitive đọc ra.

Câu hỏi phải hỏi mỗi lần thêm một phép kiểm: **"Dữ kiện này đến từ đâu, và đường đi của nó có
đi qua thứ mình đang kiểm không?"** Nếu có, nó là nhất quán, không phải xác nhận.

Việc bắt được lỗi này trước khi tốn một lượt chạy máy của user là kết quả tốt nhất của đợt.
