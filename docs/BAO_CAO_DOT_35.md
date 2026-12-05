# Báo cáo đợt 35 — Sửa lỗi reboot khi exploit + tự động exploit khi vào app

Build stamp: **`2026-12-02-kernel-exploit-no-reboot-autorun`**
Thiết bị báo lỗi: **iPhone10,5 (A11 / T8015), iOS 16.7.16 (20H392), xnu-8796.142.1.703.8**

---

## A. Nguyên nhân reboot — đọc từ panic log, không đoán

Nguồn: `panic-full-2026-12-02-134630.0002.ips.json` bạn gửi.

```
panic(cpu 4 caller 0xfffffff0282ce9c0):
  copy_validate(0x16fed2778, 0x7000000008, 8) - kaddr not in kernel @copyio.c:194
Panicked task 0xffffffe198405038: pid 1604: AltStore
Kernel slide 0x20fc4000, text base 0xfffffff027fc8000
Zone map 0xffffffddb0cfc000–0xffffffe3b0cfc000
```

Đọc từng thành phần:

| Dữ kiện | Ý nghĩa |
|---|---|
| `copy_validate(..., 8)` | một lệnh copyout **8 byte** = đúng một `early_kread64` |
| `0x7000000008` | địa chỉ nguồn. **Không phải địa chỉ kernel** |
| `0x16fed2778` | đích là stack userspace (`0ro: 0x16fed30e0`) → đúng chiều kernel→app |
| `pid 1604: AltStore` | chính app ta gây panic |
| text base `0xfffffff027fc8000` | kernel thật nằm ở `0xfffffff0…`, không phải `0x70…` |

**Điểm mấu chốt:** `copy_validate` trong XNU 8796 **panic**, không trả lỗi. Nên
`ke_read64_safe` / `ke_write64_safe` (vốn chỉ chống lỗi socket) **không hề** ngăn được
reboot. Một con trỏ rác đi vào socket primitive là máy sập.

### A.1 Offset sai cụ thể

Đối chiếu với nguồn đo trên **iOS 16.7.12 / iPhone X (20H364)** — cùng A11 T8015, cùng
nhánh xnu-8796 ([reversesociety.co](https://blog.reversesociety.co/blog/2026/kernel-rw-not-enough-extract-offsets-from-xnu-kernelcaches), Phase 7, dịch `_current_proc`):

| Trường | Đo được | ClearSword legacy | |
|---|---|---|---|
| `socket.so_background_thread` | `0x288` | `0x288` | đúng |
| **`thread.t_ro`** | **`0x350`** | **`0x358`** | **sai 8 byte** |
| `thread_ro.tr_proc` | `0x10` | `0x10` | đúng |

`0x358` đọc lệch 8 byte → `thread_ro` là rác → hop kế tiếp dereference rác → panic.
Đã sửa `0x358 → 0x350` ở cả `ClearSword/utils.c` và bản mirror Swift.

### A.2 Lỗi thứ hai, nghiêm hơn: ghi vào vùng READ-ONLY

Lấy **ground truth** từ `apple-oss-distributions/xnu`, tag **`xnu-8796.141.3`**,
`bsd/sys/proc_ro.h`:

```c
struct proc_ro {
    struct proc *pr_proc;    // +0x00
    struct task *pr_task;    // +0x08
    uint64_t p_uniqueid;     // +0x10
    int      p_idversion;    // +0x18
    uint32_t p_csflags;      // +0x1c   <-- KHÔNG nằm trong struct proc
    struct ucred *p_ucred;   // +0x20   <-- KHÔNG nằm trong struct proc
};
```

`bsd/sys/proc_internal.h` xác nhận `p_proc_ro` ở `+0x18` (sau `p_list` 16 byte + `p_pptr` 8).

Phân vùng zone (đo trên 16.7.12, từ các lệnh `zone_id_require_ro_panic`):

| Zone | Struct | Bảo vệ |
|---|---|---|
| 3 | `thread_ro` | read-only |
| **5** | **`proc_ro`** | **read-only** |
| **7** | **`ucred`** | **read-only** |
| 0x17 | `proc` | zalloc thường (ghi được) |

Engine cũ ghi `self_proc + proc_p_csflags` — sai cả vị trí **và** nếu đúng vị trí thì
ghi vào trang read-only. Trên máy **non-PPL như A11**, mã XNU ghi rõ:
*"For non-PPL devices, it simply makes all virtual mappings RO"* — không có alias ghi
được. Ghi vào đó là **kernel data abort → reboot lần nữa**.

Ngoài ra primitive vật lý (`physical_oob_write_mo`) **đã chết** khi `pe()` return: nó
`close(read_fd/write_fd)`, dừng race thread, `pthread_join`. Chỉ còn socket KRW.

---

## B. Đã sửa gì

### B.1 Chặn địa chỉ trước MỌI lần đọc/ghi (fix chính chống reboot)

File mới **`AltStore/KernelExploit/ke_kaddr.h`**: `ke_kaddr_plausible()` —
`(addr >> 40) == 0xFFFFFF`, khác 0; bản `_aligned` thêm `% 8 == 0`.

Gắn vào **toàn bộ** đường vào kernel:

| File | Trước | Sau |
|---|---|---|
| `ke_glue.c` `ke_target` | không validate | validate trước khi trỏ socket |
| `ke_glue.c` `ke_write64_safe` | không validate | bắt buộc aligned + plausible |
| `krw.c` `set_target_kaddr` | nhận mọi giá trị | trả `false` nếu không phải kaddr |
| `krw.c` `early_kread/32bytes` | ghi/đọc bất chấp | zero-fill + fault flag, không ghi bừa |
| `kmem.c` 4 hop `find_self_proc` | dereference thẳng | validate **từng hop**, log rõ hop nào sai |
| `kmem.c` `task_from_proc`, `pmap_from_task` | dereference thẳng | validate từng hop |
| `poc.c` chuỗi dò kernel_base | dereference thẳng | validate 4 hop |
| `socket.c` trước khi ghi refcount | chỉ check `== 0` | validate cả 2 con trỏ |
| `post_exploit.c` mọi read/write | không validate | validate + fault flag |

Đường `ke_target` là quan trọng nhất: Swift `KernelOffsetDiscovery` gọi nó **hàng trăm
lần** khi quét offset. Trước đây chỉ một ứng viên xấu là đủ sập máy.

### B.2 Bỏ mọi vòng treo/vô hạn

| Chỗ | Trước | Sau |
|---|---|---|
| `poc.c` dò kernel_base | `while(true)` trừ dần page, **không biên** | biên 64 MiB + sàn dải kernel, thất bại có mã |
| `poc.c` vòng spray socket | chỉ dừng khi hết RAM | ngân sách **64 round**, hết thì trả `KERN_RESOURCE_SHORTAGE` |
| `krw.c` lỗi setsockopt/getsockopt | `while(1);` | log + fault flag + return |
| `socket.c` không tìm được socket | `while(1);` | log + return |
| `phys_oob.c` ×3 | `while(1);` | abort flag + break/return |
| `free_thread.c` | `while(1);` + 3 vòng đợi không lối thoát | thêm `abort_race` vào shared, mọi vòng đợi thoát được |

Treo vô hạn còn tệ hơn crash: nó khoá **cả** worker và caller đang đợi `race_sync`, app
đơ đến khi watchdog giết, **không ghi được diagnosis**.

### B.3 Cổng chặn read-only (fail-closed)

`post_exploit.h` thêm `proc_p_proc_ro`, `proc_ro_p_csflags`, `proc_ro_p_ucred`,
`capability_flags` với `KE_OF_READONLY_CREDS` / `KE_OF_RO_WRITE_CAPABLE`, và 2 mã mới
`KE_ERR_READONLY = 5`, `KE_ERR_KADDR = 6`.

`ke_post_exploit` giờ: resolve `proc_ro` → tính địa chỉ thật → **nếu RO mà không có
primitive ghi vật lý thì trả `KE_ERR_READONLY`, không ghi một byte nào**.

Module mới **`KernelCredentialLayout.swift`** mã hoá layout theo nguồn XNU, và
**không suy diễn chéo phiên bản**: iOS 17/18/26 biết là có split nhưng offset = 0,
`offsetsVerified = false` → fail closed.

`ExploitFailure` thêm **407 `readOnlyCredentials`**, **408 `kernelAddressRejected`**,
kèm giải thích + remediation. Controller chặn **trước** mọi write.

### B.4 Tự động exploit khi vào app

`AppDelegate` gọi **`KernelExploitController.shared.autoRunOnLaunch()`**.
Module mới **`KernelExploitAutoRun.swift`** quyết định thuần (test được):

- Opt-in tắt → skip. Simulator → skip.
- **Probe** (chỉ đọc) là mặc định; **escalate** chỉ khi có profile verified **và**
  credential ghi được.
- **Circuit breaker**: đếm attempt **ghi xuống disk TRƯỚC khi chạm kernel**. Panic giết
  app trước khi kịp ghi kết quả, nên attempt "chưa hoàn tất" = nghi panic. **2 lần → dừng
  hẳn**, không lặp launch/panic/reboot.
- Cooldown **300 s** giữa các lần tự động.
- Cờ probable-panic chặn đến khi user acknowledge.
- Thành công trên build nào thì không chạy lại trên build đó.

Thứ tự ghi-trước-chạy là **bản chất** của fix: ghi sau sẽ không bao giờ xảy ra sau panic.

UI: mục **AUTOMATIC RUN AT LAUNCH** (số attempt, cờ panic, credential có ghi được không)
+ nút **Re-arm automatic run** (thủ công, có chủ đích — để user đọc log trước).

### B.5 Viết lại audit, không xoá

`scripts/kernel-exploit-check.py` từng assert *"AppDelegate không auto-run"*. Hợp đồng đã
đảo, nên audit được **viết lại** thành tập assert cho hành vi mới: auto-run tồn tại, đi
qua cùng gate chain, **ghi attempt trước khi chạy**, có breaker/cooldown, offset đã sửa,
mọi hop được validate, không còn spin chết, include đúng đường dẫn.

Cũng sửa lỗi audit bắt substring trong **comment** (ghi chú fix trích lại code cũ
`while(1);` làm audit báo lỗi giả) → thêm `c_code()` bóc comment.

**118 assertion, ALL PASSED.**

---

## C. Kiểm chứng

| Hạng mục | Kết quả |
|---|---|
| `swift test --parallel` | **495/495 pass** (465 + 30 mới) |
| `test_ke_math.c` (-Wall -Wextra -Werror) | **37 checks, 0 failures** |
| `test_ke_kaddr.c` (mới) | **39 checks, 0 failures** |
| `kernel-exploit-check.py` | **118 ok, ALL PASSED** |
| `pbxproj-fork-files.py --verify` | **103 fork file** compiled |
| `pbxproj-lint`, `ios16-audit`, `app-bridge-typecheck` | OK |
| `swiftc -parse` 6 file Swift sửa | 0 error |

`test_ke_kaddr.c` **pin đúng địa chỉ trong panic log của bạn**: `0x7000000008` phải bị
từ chối, còn text base `0xfffffff027fc8000`, zone map `0xffffffddb0cfc000` /
`0xffffffe3b0cfc000`, task `0xffffffe198405038` phải được nhận. Đây là regression test
cho chính lỗi đã xảy ra.

Hai test C trước đây **chỉ chạy tay**; đã đưa vào CI (`forkkit-tests`) cùng audit,
nên regression không thể lọt qua nữa.

### C.1 Hai test đóng băng đã viết lại (không xoá)

- `testLegacyBranchValuesAndUnverifiedFlag`: đóng băng `0x358` — chính giá trị gây panic.
  Viết lại thành `0x350` + `XCTAssertNotEqual(0x358)`, kèm lý do. Vẫn giữ
  `isLegacyUnverified = true` vì chỉ `t_ro` được đo, các offset khác vẫn là phỏng đoán.
- `testFailureCodesAreUniqueAndFrozen`: 35 → **37** mã. Các mã cũ vẫn assert nguyên vẹn
  (100/300/306/401/500) nên format log export không đổi.

---

## D. Điều vẫn CHƯA làm được — nói thẳng

**Thoát sandbox trọn vẹn trên iOS 16.7.16 / A11 vẫn chưa đạt**, và đây là **bảo vệ của
kernel**, không phải offset thiếu:

1. `p_csflags` và `p_ucred` nằm trong **zone read-only** (5 và 7).
2. A11 **không có PPL**, mọi virtual mapping của trang đó đều RO → không có alias ghi.
3. Primitive vật lý OOB **bị tháo** khi giai đoạn KRW hoàn tất.

Nên trên máy này, auto-run sẽ: **dựng kernel r/w → probe đọc được struct → từ chối ghi
credential**, và báo rõ lý do. Không reboot.

Muốn ghi được cần **một trong hai** (chưa làm, không đoán):
- giữ primitive physical OOB sống sau `pe()` và ghi qua trang vật lý; hoặc
- dùng `self_pmap` sửa PTE của trang RO thành ghi được, ghi, rồi phục hồi.

Cả hai đều là thay đổi lớn, mỗi cái có rủi ro panic riêng. Tôi **không** ship chúng ở
trạng thái chưa kiểm chứng — đúng bài học của đợt này: một offset đoán sai = một lần sập máy.

Cũng lưu ý: gate `version-unverified-legacy` **vẫn chặn** như trong export của bạn
(8/8 lần FAILED). Export đó cho thấy gate hoạt động **đúng**; panic đến từ **session
khác** (pid 1604, 06:46:30Z) trước log đầu tiên (pid 246, 06:46:41Z).

---

## E. Nguồn đã đọc

| Nguồn | Dùng để |
|---|---|
`xnu-8796.141.3` `bsd/sys/proc_ro.h`, `proc_internal.h`, `osfmk/kern/thread.h` | layout thật `proc_ro`, vị trí `p_proc_ro`, xác nhận `t_tro` tồn tại |
| reversesociety.co — *You Have a Kernel Read/Write. Not Enough!* (đo trên 16.7.12/A11) | `thread.t_ro = 0x350`, `tr_proc = 0x10`, `so_background_thread = 0x288`, `p_pid = 0x60`, bảng zone RO 3/5/7/0x17 |
| `osfmk/arm/pmap/pmap.c` (newosxbook) | *"For non-PPL devices, it simply makes all virtual mappings RO"* → không có alias ghi |
| CVE-2025-43520 (NVD, OpenCVE, Google GTIG, Broadcom, runZero) | iOS < 18.7.2 và < 26.1 bị ảnh hưởng ⇒ 16.7.16 trong dải; cơ chế TOCTOU `cluster_*_contig` |
| opa334/darksword-kexploit | bản reimpl tham chiếu, **untested trên > iOS 17** |

---

## F. CI — kết quả thật

| Commit | Run | Kết quả |
|---|---|---|
| `fb04d6e` | [46832355783](https://github.com/jsjsjwieje658-spec/AltStoreTroll/actions/runs/46832355783) | ForkKit **FAIL** — 495 test Swift pass, step C test mới chết `cc: not found` (exit 127) |
| `2d3caa7` | [46832658751](https://github.com/jsjsjwieje658-spec/AltStoreTroll/actions/runs/46832658751) | **SUCCESS 3/3** |
| **`ea7da0e`** (HEAD) | [46836583980](https://github.com/jsjsjwieje658-spec/AltStoreTroll/actions/runs/46836583980) | **SUCCESS 3/3** |

Lỗi `cc: not found`: image `swift:6.0` có `clang`/`gcc` nhưng **không có alias `cc`**.
Đã sửa: workflow tự chọn compiler tồn tại rồi export `CC`; audit resolve bằng
`shutil.which` và fallback khi `$CC` không dùng được. Cả 2 test C giờ build với
`-Wall -Wextra -Werror`.

### F.1 Job device xác nhận engine compile thật

Job `TrollStore .ipa (device, unsigned)` — id 143297381102, log 2,2 MB:

- `CompileC` đủ **9 file** engine: `poc.o`, `krw.o`, `kmem.o`, `phys_oob.o`,
  `socket.o`, `free_thread.o`, `utils.o`, `post_exploit.o`, `ke_glue.o`
- **`error:` = 0**
- Warning duy nhất trong engine là `syscall deprecated` ở `ke_glue.c:122` — có sẵn từ
  đợt 34 (csops raw syscall 169), không phải mới.

Artifact **`AltStore-trollstore-ipa` 51,2 MB**, hết hạn 2026-12-16, tải tại trang run trên.

### F.2 Tinh chỉnh sau đó

`ke_offsets_valid` trước đây luôn đòi `proc_p_csflags`/`proc_p_ucred` inline non-zero —
kể cả trên build split, nơi hai trường đó **không tồn tại**. Điều đó buộc caller điền
giá trị bịa cho trường không có thật, mà bịa offset chính là thứ làm sập máy. Đã sửa
thành **validate đúng đường sẽ dùng**: khi `proc_p_proc_ro != 0` thì bắt buộc
`proc_ro_p_csflags` + `proc_ro_p_ucred`. `test_ke_math.c` **37 → 41 checks, 0 failures**.

Đã push và CI xanh: run **46836583980** (`ea7da0e`) **3/3 SUCCESS** — ios-build
143306416148, forkkit 143306416500, device 143310099554. Log device: **9/9** file engine
compile, **`error:` = 0**. Artifact `AltStore-trollstore-ipa` **51,2 MB**, hết hạn
2026-12-16.

### F.3 Trạng thái cuối

`HEAD = ea7da0e = origin/main`, tree sạch, không còn thay đổi chưa commit.

| Kiểm chứng | Kết quả |
|---|---|
| Swift tests | **495/495** |
| `test_ke_math` (-Werror) | **41/0** |
| `test_ke_kaddr` (-Werror) | **39/0** |
| Audit hợp đồng | **118 ok, ALL PASSED** |
| pbxproj | **103** fork file |
| CI (3 job) | **SUCCESS** |
| Engine C trên device | **9/9 compile, 0 error** |
