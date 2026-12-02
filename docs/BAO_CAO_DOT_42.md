# Báo cáo đợt 42 — Quét hết các phép kiểm, và khoá một tiền đề tình cờ

Ngày: 2026-12-02. Commit **`8f482f9`**, trên `57cfc51`; đã push, CI xanh 3/3 ngay attempt 1
(xem F.2). Loại việc: **áp dụng bài học đợt 41 một cách hệ thống**, không thêm tính năng.
Nguồn: `ClearSword/kmem.c`, `poc.c`, `socket.c`, `KernelChainResolver.swift`.

---

## A. Vì sao có đợt này

Đợt 41 bắt được một phép kiểm là `X == X`. Phản ứng đúng không phải sửa một chỗ rồi thôi,
mà là hỏi: **còn phép kiểm nào khác cũng vòng tròn không?** Đợt này hỏi câu đó cho toàn bộ
ba chỗ chấp nhận dữ liệu trong fork.

---

## B. Kết quả quét

| Phép kiểm | Độc lập? | Căn cứ |
|---|---|---|
| probe `pr_task == self_task` @0x18 | **KHÔNG** | `self_task` suy ra qua chính word đó — đã sửa đợt 41 |
| resolver `proc == selfProc` | **CÓ** | hai anchor khác nhau (mục C) |
| aperture `aliasWord == zoneWord` | **CÓ** | hai **địa chỉ** khác nhau; alias sinh từ page-table walk, không phải từ giá trị |

Hai trong ba độc lập thật. Nhưng cái thứ hai độc lập **vì một lý do không được ghi ở đâu**,
và đó là phần việc của đợt này.

---

## C. Nghi vấn của tôi bị bác — và đó là kết quả tốt

Tôi nghi `proc == selfProc` cũng vòng tròn, vì resolver đi **cùng 4 hop, cùng offset** như
engine. Nếu đúng, phép kiểm mạnh nhất của resolver là vô giá trị.

Đọc source thì **không phải**:

```
engine    find_self_proc()  bắt đầu từ g_ctx.control_socket_pcb   (kmem.c:16)
resolver  walk()            bắt đầu từ inv.rwSocketPcb            (Swift)
poc.c:311 control_socket_pcb = early_kread64(g_ctx.rw_socket_pcb + 0x20)
socket.c:286 rw_socket_pcb   = inp_list_next_pointer
```

`rw_socket_pcb` là inpcb **kế tiếp** trong danh sách; `control_socket_pcb` là một inpcb
**khác**, đọc ra từ nó. Hai object khởi đầu khác nhau, mỗi bên tự đi tới `proc`. Cùng khớp
một địa chỉ 64-bit ⇒ **xác nhận thật**, không phải tautology.

Ghi lại trung thực: tôi đã nghi sai, và kiểm bằng source trước khi kết luận. Nếu tôi sửa
theo nghi vấn, tôi đã làm yếu một phép kiểm đang đúng.

---

## D. Điểm mỏng thật sự: tiền đề này **tình cờ**

Tính độc lập ở mục C không được thiết kế có chủ ý — nó là hệ quả của việc exploit dùng hai
socket khác nhau. Không có comment nào nói ra. Không có test nào khoá.

Nghĩa là một refactor "cho gọn" — truyền `control_socket_pcb` cho resolver, hoặc cho engine
đi từ `rw_socket_pcb` — sẽ biến phép kiểm mạnh nhất thành `X == X` **mà trông vẫn mạnh**,
và không gì phát hiện. Đúng lớp lỗi đợt 41, chỉ khác là lần này nó **chưa** xảy ra.

Đợt này đóng cửa đó trước khi nó mở.

---

## E. Đã thêm

Không đổi hành vi. Chỉ ghi tiền đề xuống và khoá nó:

- **`walk()`**: comment giải thích vì sao độc lập, dẫn `kmem.c:16` / `poc.c:311`, và cảnh báo
  trực tiếp `IF YOU EVER UNIFY THESE ANCHORS … this comparison collapses into X == X`.
- **`KernelChainInvariants.selfProc`**: doc nói rõ tính độc lập phụ thuộc hai anchor khác nhau.
- **3 test mới** (resolver 35 → 38):
  - `testTheResolverWalksFromTheRwAnchorNotTheControlAnchor` — assert **read đầu tiên** là
    `rw_socket_pcb + 0x40`, và resolver **không** đọc `+0x20` để tự suy ra control anchor.
  - `testTwoDistinctAnchorsAgreeingOnProcIsGenuineCorroboration` — mô hình đúng đồ thị thật:
    hai inpcb khác nhau cùng dẫn tới một `proc`; resolver phải đi đường của nó, không đi
    đường của engine.
  - `testADisagreeingEngineProcIsStillRejected` — phép kiểm còn răng: `selfProc` lệch
    `0x1000` vẫn bị từ chối.
- **`check_round42()`** (14 assert) đọc **C** để khoá tiền đề: `find_self_proc` phải bắt đầu
  từ `control_socket_pcb` và **không** chứa `rw_socket_pcb`; `poc.c` phải còn
  `= *(rw_socket_pcb + 0x20)`; `socket.c` còn gán `inp_list_next_pointer`; resolver không
  được nhắc `control_socket_pcb`. Cộng assert cho comment cảnh báo và 3 test.

`check_round42` cũng assert phép tính độc lập của đợt 41 **vẫn còn** — đợt này tổng quát hoá,
không vô tình hoàn tác.

---

## F. Kiểm chứng thật

| Kiểm | Kết quả |
|---|---|
| `swift test` | **602 / 0** (resolver 38 test, 3 mới) |
| C `test_ke_physmap` | **122 / 0** |
| C `test_ke_kaddr` | **49 / 0** |
| C `test_ke_math` | **41 / 0** |
| `kernel-exploit-check.py` | **ALL PASSED — 334 ok** (`check_round42` góp 14) |
| `pbxproj-fork-files.py --verify` | **108 file** |
| `app-bridge-typecheck.py` | OK (49 ForkKit + Controller) |

Diff: 3 file, **+160 / −0**. Không sửa dòng hành vi nào.

### F.1 Non-vacuity — chèn đúng lỗi cần bắt

Chèn 3 lỗi: (1) `find_self_proc` đi từ `rw_socket_pcb`; (2) `control_socket_pcb = rw_socket_pcb`
(tức **thống nhất anchor** — đúng refactor "cho gọn" mà đợt này phòng); (3) xoá comment cảnh báo.

⇒ **4 CHECK FAILED đúng tên**:

```
- find_self_proc starts from control_socket_pcb
- find_self_proc does NOT start from rw_socket_pcb (that would make it circular)
- control_socket_pcb = *(rw_socket_pcb + 0x20) — two distinct inpcbs
- walk() warns that unifying the anchors makes the check X == X
```

⇒ khôi phục ⇒ ALL PASSED, 602/0.

### F.2 CI

Run **46935304883** — `8f482f9`. **Cả 3 job success ngay attempt 1**, không cần rerun:
ForkKit tests (Linux), iOS build (AltStore target), TrollStore `.ipa`. Artifact
`AltStore-trollstore-ipa` **51.2 MiB**.

Đối chiếu các commit trước: `33380b9` xanh attempt 2, `fc8b14b` attempt 1, `8e6ea4f` attempt 2,
`3d2ed0e` attempt 1, `5c42348` attempt 2, `4d14a03` attempt 1, `57cfc51` attempt 1. Ba lần phải
rerun đều vì **hết runner macOS** — job `cancelled` với **0 step**, `runner_name` rỗng, sau
đúng 15 phút chờ, tức chưa từng chạy. Không sửa code cho lỗi biên dịch không tồn tại.

**CI xanh ≠ đúng trên máy thật.** Đợt này không đổi một dòng hành vi nào (+160/−0, chỉ
comment, test, audit), nên CI xanh là điều mong đợi. Giá trị của nó nằm ở chỗ **audit sẽ vỡ**
nếu ai thống nhất hai anchor — kể cả khi người đó không đọc comment.

---

## G. Điều này KHÔNG đổi kết luận đợt 40/41

- Đếm read vẫn đứng: `walk()` 7 + `firstFailingHop()` 7 = **14** đúng số log in ⇒ sáu hop đầu
  đã qua, chỉ `p_csflags` lệch, chín dòng "no candidate verified" là hệ quả **MỘT** field.
- Đính chính đợt 41 vẫn đứng: `pr_task` tại 0x18 là đọc lại, không phải nhân chứng thứ hai.
- Đợt này còn **củng cố** đợt 40: `proc == selfProc` là xác nhận độc lập thật, nên việc
  `tr_proc` và `p_pid` khớp trong log đáng tin hơn tôi tưởng.

---

## H. Còn nợ

- ~~Ba offset aperture chưa đo trên `8796.142.1` (`task.tasks`, `task.map`, `vm_map.pmap`).~~
  **ĐÍNH CHÍNH (đợt 43): phát biểu này GHI QUÁ RỘNG.** Log máy có
  `self_pmap = 0xffffffdfeab8fa10` ≠ 0, mà `pmap_from_task()` (`kmem.c:61–76`) chỉ trả về
  giá trị đó sau khi **cả hai** phép đọc `*(task + 0x28)` và `*(map + 0x40)` vượt
  `ke_kaddr_plausible`. Vậy `task.map` và `vm_map.pmap` **đã được engine đọc thành công
  trên máy**; chỉ `task.tasks` là chưa từng được bất kỳ phép đọc nào chạm tới (engine
  không dùng nó, probe aperture OFF). Đợt 43 còn tính lại layout từ header và tìm ra
  **hai prior Swift sai** (`vm_map.pmap` 0x20 → **0x40**, `task.tasks` 0x38 → **0x30**),
  cùng ca `X == X` thứ ba trong `discoverMapOffsets()`. Xem `BAO_CAO_DOT_43.md`.
  Probe aperture vẫn **OFF** đúng thiết kế.
- `ke_kaddr.h` giữ `(address >> 40) == 0xFFFFFF` (A11-only) — hoãn có chủ ý.
- **Đường ghi vẫn ĐÓNG**: `KE_ERR_READONLY`, `refused_read_only`, `hasPhysicalWrite: false`.
- Nhánh XNU đúng (`8796.142.1.703.8`) không công bố; layout vẫn đối chiếu `8796.141.3`.
- **Chưa có log máy nào chạy probe proc_ro.** Mọi kết luận về `cs_flags` vẫn là chờ đo.

---

## I. Bài học

Đợt 41 dạy: *một phép kiểm chỉ mạnh bằng mức độc lập của dữ kiện nó so với.* Đợt này thêm
một hệ quả: **khi một phép kiểm độc lập nhờ một tiền đề tình cờ, tiền đề đó phải được viết
xuống và khoá lại** — nếu không, nó sẽ mất trong một refactor vô hại và không ai biết.

Và một điều về phương pháp: nghi vấn của tôi ở mục C **sai**. Kiểm bằng source trước khi sửa
đã ngăn tôi làm yếu một phép kiểm đang đúng. Đa nghi có phương pháp nghĩa là đa nghi cả với
chính giả thuyết đa nghi của mình.
