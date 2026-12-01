# BÁO CÁO ĐỢT 31 — ClearSword (CVE-2025-43520): phân tích sâu theo từng phiên bản + test khi build

> Nguồn sơ cấp: write-up chính thức của tác giả
> https://therealclarity.github.io/blog/clearsword/ ("Into the Dark — DarkSword Kernel Exploit Writeup", cập nhật 25-07-2026)
> và mã nguồn https://github.com/TheRealClarity/ClearSword (commit a50244a, đã vendor vào `AltStore/KernelExploit/ClearSword/`).
> Đối chiếu: apple/darwin-xnu; Google GTIG DarkSword blog; 8ksec.
> Nhãn: **[KC]** đã kiểm chứng (mã nguồn/write-up), **[SL]** suy luận có cơ sở, **[GĐ]** giả định.
> Môi trường: sandbox Linux có `gcc/cc` + `python3`, KHÔNG swift/Xcode/iOS. Test C đã CHẠY thật tại đây; test Swift chờ `swift test` trên CI/Mac.

---

## PHẦN A — Lỗ hổng: TOCTOU trên UPL_PHYS_CONTIG

### A.1 Bối cảnh UPL
**[KC]** UPL (Universal Page List) mô tả một tập trang vật lý của một vùng object/map. Cờ `UPL_PHYS_CONTIG`
báo các trang **liền kề trong bộ nhớ vật lý**. Khi cờ này bật, VFS dùng chiến lược `cluster_write_contig`/
`cluster_read_contig`: lấy địa chỉ vật lý trang ĐẦU (`src_paddr`) rồi cộng offset cho các trang sau — **giả định**
mọi trang kế tiếp nhau vật lý.

### A.2 Bug + bản vá
**[KC]** Call chain (write-up, symbolicate từ panic log iPhone 17 Pro Max iOS 26.0.1):
```
vn_write → VNOP_WRITE → apfs_vnop_write → cluster_write → cluster_write_ext
        → cluster_io_type (vm_map_get_upl #1, UPL_QUERY_OBJECT_TYPE → quyết định IO_CONTIG)
        → cluster_write_contig (vm_map_get_upl #2, tạo UPL thật)
        → cluster_align_phys_io → bcopy_phys_internal → memmove   ← OOB
```
`cluster_io_type` chọn `IO_CONTIG` nếu `upl_flags & UPL_PHYS_CONTIG` (lần gọi #1). Nhưng giữa lần #1 và lần #2,
**mapping tại cùng địa chỉ ảo có thể bị thay** bằng mapping KHÔNG liền kề vật lý. Bản vá thêm ngay sau lần #2:
```c
if (!(upl_flags & UPL_PHYS_CONTIG)) { error = EINVAL; goto wait_for_creads; }
```
→ Bug = kiểm tra contiguity MỘT lần sớm, không kiểm lại khi tạo UPL thật → thao tác trên trang vật lý KHÔNG liên quan (OOB).

### A.3 Vòng lặp OOB + oracle errno
**[KC]** `devblocksize=0x1000`, `mem_alignment_mask=0xfff`. Thiết lập: `uio_offset=0x3f00`, `io_size=0x1000` (0x100+0xf00),
`iov_base=buffer+0x3f00`, `src_paddr=phys(trang đầu)+0x3f00`.
- Vòng 1: offset lệch (0x3f00&0xfff=0xf00) → `head_size=0x100` → copy 0x100 tại 0x3f00.
- Vòng 2: offset=0x4000 (aligned), `io_size=0xf00<0x1000` → `head_size=0xf00` → **đọc/ghi 0xf00 byte tại trang vật lý KẾ TIẾP**
  (sau race = trang OOB không liên quan).
- Hết vòng (io_size=0). Sau đó `iov_base & mem_alignment_mask` ≠ 0 → `error=EINVAL` trả về userland.
→ **Oracle: `pwritev/preadv` trả -1 errno=EINVAL = race đã xảy ra** (OOB đã thực hiện dù syscall báo lỗi).
**[KC]** Ngược đời: `pwritev` = primitive ĐỌC (ghi từ buffer OOB ra fd rồi pread về), `preadv` = primitive GHI.

---

## PHẦN B — ClearSword: dựng kernel r/w (map từng bước vào file C)

| Bước | File C | Nội dung |
| --- | --- | --- |
| Setup | `utils.c::init_target_file` | 2 file tạm (read_fd/write_fd), `remove` ngay, `fcntl(F_NOCACHE,1)` (bắt buộc để chọn IO_CONTIG). |
| Mapping liền kề | `surface.c` | IOSurface 2 trang trong **PurpleGfxMem** → `mach_vm_map` → `pc_address`. Marker ngẫu nhiên. |
| Search mappings | `poc.c` | 1 GiB = 8×128 MiB `mach_vm_allocate(ANYWHERE\|RANDOM_ADDR)`; fault từng trang; spray socket xen kẽ. |
| Oracle socket | `socket.c::spray_socket` | socket ICMPv6 với `QOS_CLASS_BACKGROUND` (để `so_background_thread`→proc sau này); `fileport_makeport`; `__proc_info` lấy `insi_gencnt` tại socket_info+**0x110**. |
| Race | `free_thread.c` + `phys_oob.c` | `pwritev(read_fd, iov, 1, 0x3f00)`; free_thread `mach_vm_map(FIXED\|OVERWRITE, search_mapping)` thay 2 trang PurpleGfxMem giữa 2 lần vm_map_get_upl. |
| Tìm inpcb OOB | `socket.c::find_and_corrupt_socket` | `memmem` tìm tên executable (`inp_last_proc_name`), `reverse_memmem` tìm marker `0x0000ffffffffffff` (cksum=-1,hops=-1) → `pcb_start = filter_offset-(inpcb_icmp6filt+8)`. |
| Identify | nt | `inp_gencnt` tại pcb+**0x78** so với gencnt đã lưu → đúng socket của ta. |
| Corruption | nt | `inp_list.le_prev` tại pcb+**0x28** − **0x20** = inpcb kế (mới hơn) = rw_socket. Ghi đè `control.inp6_icmp6filt` → `rw_pcb+inpcb_icmp6filt`. |
| Arbitrary R/W | `krw.c` | `setsockopt(control, ICMP6_FILTER, &where)` đặt con trỏ filter của rw → địa chỉ tuỳ ý; `getsockopt/setsockopt(rw, ICMP6_FILTER)` đọc/ghi **32 byte** tại `where`. |
| Kernel base | `poc.c` | pcb+**0x38**→inpcbinfo; +**0x68**→ipi_zone; +**0x10**→zv_name (string __TEXT); page-align rồi lùi tìm magic `0x100000cfeedfacf` + hdr `0xCC0000002`. slide = base − **0xfffffff007004000**. |
| Cleanup | `socket.c::krw_sockets_leak_forever` | `so_usecount`/`so_retaincnt` += `0x0000100100001001` → socket không bị free → primitive sống mãi. |
| self proc | `kmem.c::find_self_proc` | control_socket→`inp_socket`(+0x40)→`so_background_thread`→`thread_t_ro`→`thread_ro_proc`. task=`proc_p_ro`(0x18)→`proc_ro_task`(0x8). pmap=`task_map`(0x28)→+0x40. |

**[KC] TFP0 đã chết** (iOS 14+): không còn `task_for_pid(0)`; phải dựng arbitrary R/W từ OOB tương đối như trên.

---

## PHẦN C — Logic THEO TỪNG PHIÊN BẢN (trọng tâm yêu cầu)

### C.1 Bảng offset exploit-stage (`utils.c::offsets_init`, mirror tại `ClearSwordVersionOffsets.swift`)
**[KC]** `OS_VERSION_AT_LEAST(M,m) = major>M || (major==M && minor>=m)`. Chuỗi if/else:

| Nhánh | Điều kiện | icmp6filt | so_count | so_bg_thread | thread_t_ro | thread_ro_proc | Kiểm chứng |
| --- | --- | --- | --- | --- | --- | --- | --- |
| (unsupported) | ≥26.1 | — | — | — | — | — | trả -1 |
| 26.0 | ≥26.0 | 0x148 | 0x23c | 0x298 | 0x390 | 0x18 | tested 26.0.1; thread_t_ro TODO per-device |
| 18.x | ≥18.0 | 0x148 | 0x254 | 0x2b0 | 0x378 | 0x18 | thread_t_ro đổi theo 18.1/18.4/18.6 |
| 17.4+ | ≥17.4 | 0x148 | 0x254 | 0x2b0 | 0x3a0 | 0x18 | thread_t_ro TODO per-device |
| 17.1–17.3 | ≥17.1 | 0x148 | 0x24c | 0x2a8 | 0x368 | 0x18 | thread_t_ro TODO per-device |
| **legacy** | **<17.1 (15/16/17.0)** | **0x150** | **0x22c** | **0x288** | **0x358** | **0x10** | **"TODO: check / changes a lot per device"** |

Chung mọi bản: `inpcb_inp_socket=0x40`, `proc_p_ro=0x18`, `proc_ro_task=0x8`, `task_map=0x28`.
**[KC] 16.7.16 rơi vào nhánh legacy** → offset CHƯA được tác giả xác minh (ghi TODO). `thread_ro_proc` khác (0x10 vs 0x18).

### C.2 Hai sửa lỗi của ClearSword khiến iOS 15/16 chạy được (write-up "Open questions")
**[KC]** Bản DarkSword gốc có 2 bug khiến nó KHÔNG chạy trên 15/16:
1. **Biên search mapping:** gốc `while (seeking_offset < search_mapping_size)` cố map 2 trang ở trang cuối → free_thread lỗi → terminate.
   ClearSword sửa: `while (seeking_offset <= search_mapping_size - contiguous_mapping_size)` (poc.c#L180).
2. **Giả định inpcb ở biên 0x400:** gốc mask offset `& 0x3ff` rồi cộng offset filter → SAI trên iOS 15/16.
   ClearSword dùng `memmem`/`reverse_memmem` tìm oracle + marker thay vì giả định biên (socket.c).
→ Đây là lý do ClearSword "tested 15→26.0.1" còn chain gốc chỉ 18.4–18.7. **[SL]** Nhưng "tested" ≠ mọi build; nhánh legacy vẫn TODO.

### C.3 Hằng số hardcoded nhạy phiên bản (cần bring-up)
**[KC]** `socket_info+0x110` (gencnt, "may need to check various versions"), `pcb+0x78` (gencnt), `pcb+0x28` (inp_list),
`le_prev−0x20`, `pcb+0x38` (pcbinfo), `pcbinfo+0x68` (ipi_zone), `zone+0x10` (zv_name), `task_map+0x40` (pmap),
kernel static base `0xfffffff007004000`, hdr `0xCC0000002`. Các giá trị này có thể đổi theo build/chip → phải xác minh.
(Đã liệt kê trong `ClearSwordVersionOffsets.ChainConstants`.)

### C.4 Post-exploit (sau kernel r/w) — ClearSword KHÔNG làm, ta tự viết
**[KC]** ClearSword chỉ dừng ở kernel r/w + tìm self_proc/task/pmap. Để no-sandbox/đủ quyền cần patch proc kiểu Dopamine:
`p_csflags` (platform/debugged/get-task-allow/installer, bỏ kill/hard/restrict/LV/enforcement), `cr_uid=0`, NULL sandbox MAC slot.
→ `AltStore/KernelExploit/post_exploit.c` + `ke_math.h`, **FAIL-CLOSED** theo `KernelOffsetProfile` (proc/ucred/label offset đã verify on-device).
**[KC] Đã sửa bug đợt 30:** `KE_CS_INSTALLER` từng nhầm 0x4000 (=CS_ENTITLEMENTS_VALIDATED); đúng XNU = **0x8**. Test C bắt được.

---

## PHẦN D — Test KHI BUILD (đã viết + đã chạy phần C)

### D.1 Test C chạy thật trên Linux (đã CHẠY, 37/37 pass)
`Tests/KernelExploitC/test_ke_math.c` include `ke_math.h` (logic thuần post_exploit.c dùng), mô phỏng bộ nhớ kernel giả:
- word read32/write32 (nửa thấp/cao, giữ hàng xóm), read-modify-write trên buffer (csflags + neighbour).
- Hằng số csflags khớp XNU (bắt lỗi INSTALLER 0x8).
- Transform csflags: set/clear đúng bit, giữ bit lạ, idempotent.
- Fail-closed: NULL/unverified/zero-required bị từ chối.
Chạy: `cc -std=c11 -Wall -Wextra -Werror -I AltStore/KernelExploit Tests/KernelExploitC/test_ke_math.c -o /tmp/t && /tmp/t` → **37 checks, 0 failures**.

### D.2 Test Swift (chạy `swift test` trên CI/Mac — chờ xác nhận)
`Tests/ForkKitTests/KernelExploitTests.swift` (mirror logic trong `AltStore/ForkKit/KernelExploit/`):
- Version support + branch selection (15/16.7/17.0/17.1/17.3/17.4/18/26.0/26.1/27) đúng chuỗi C.
- Giá trị từng nhánh khớp offsets_init; nhánh legacy `isLegacyUnverified==true` (ca 16.7.16).
- csflags transform + hằng số; word math; fail-closed `KernelPostOffsets.isValid`.

### D.3 Script cross-check chạy khi build (đã CHẠY, ALL PASSED)
`scripts/kernel-exploit-check.py`:
1. Biên dịch + chạy test C (-Werror).
2. Đối chiếu bảng offset Swift ↔ C `offsets_init` (5 nhánh × 5 field) — chống drift.
3. Đối chiếu hằng số csflags Swift ↔ C.
4. Kiểm gating: exploit opt-in (`#if ALTSTORE_KERNEL_EXPLOIT`), C KHÔNG trong pbxproj mặc định; ForkKit thuần CÓ trong build.
→ **Đã chạy tại sandbox: ALL CHECKS PASSED** (C 37/37; mirror khớp; gating đúng). Tích hợp vào CI: thêm bước gọi script này trước build.

### D.4 Tích hợp CI đề xuất
```
python3 scripts/pbxproj-fork-files.py --verify
python3 scripts/pbxproj-lint.py
python3 scripts/kernel-exploit-check.py     # MỚI: test C + cross-check + gating
swift test                                   # ForkKitTests (gồm KernelExploitTests)
scripts/verify-fork-targets.sh               # membership + swiftc -parse
```

---

## PHẦN E — Khả thi 16.7.16/A11 + cảnh báo
- **[KC]** ClearSword có nhánh legacy cho 16.x nhưng offset TODO; `thread_ro_proc=0x10`, `thread_t_ro=0x358` chưa xác minh cho 20H392/A11.
- **[SL]** Cần bring-up: xác minh từng offset bằng đọc giá trị已知 qua early_kread64 TRƯỚC khi ghi; chỉ bật ghi khi khớp.
- **[GĐ]** IOSurface/PurpleGfxMem + `__proc_info` fileport có thể bị sandbox chặn trên bản ESign → phải kiểm trên máy.
- Rủi ro: sai offset/race hụt → **kernel panic**. Chỉ chạy máy CỦA user, đã backup.
- **Khuyến nghị [SL]:** A11 (iPhone 8/X) iOS 16.7 → **palera1n (checkm8)** ổn định hơn exploit userspace; jailbreak xong cài bản TrollStore là đủ quyền, không cần exploit trong app.

## PHẦN F — File đã thêm/sửa đợt 31
- MỚI: `AltStore/KernelExploit/ke_math.h`, `Tests/KernelExploitC/test_ke_math.c`, `scripts/kernel-exploit-check.py`,
  `AltStore/ForkKit/KernelExploit/{ClearSwordVersionOffsets,KernelPostExploitLogic}.swift`, `Tests/ForkKitTests/KernelExploitTests.swift`, `docs/BAO_CAO_DOT_31.md`.
- SỬA: `post_exploit.{h,c}` (dùng ke_math.h; sửa CS_INSTALLER 0x8), `ESignEnvironment.swift` (uỷ quyền version gate cho ForkKit),
  `scripts/pbxproj-fork-files.py` (thêm 2 file ForkKit), `AltStore.xcodeproj/project.pbxproj` (77 fork files).
- Kiểm chứng: C test 37/37 (đã chạy); cross-check ALL PASSED (đã chạy); pbxproj valid; Swift balance OK. Swift test + build iOS: chờ Mac/thiết bị.
