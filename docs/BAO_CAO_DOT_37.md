# Báo cáo đợt 37 — Vì sao "exploit OK" mà vẫn không thoát sandbox

Commit: `e14afdb` (sửa 2 lỗi) · `06862e4` (ground truth `self_proc`) · trên `c255097`
Nguồn phân tích: `uploads/văn bản-3.txt`, `uploads/panic-full-2026-12-02-163817.000.ips.json`,
`uploads/AltStore-Diagnosis-1796214331.txt`, mã nguồn XNU `xnu-8796.141.3`.

---

## A. Kết luận ngắn

Tôi tìm ra **hai lỗi thật, cả hai đều do tôi tạo ra ở các đợt trước**, và cả hai đều có
bằng chứng trực tiếp trong log của bạn. Đã sửa, đã có test tái hiện, đã kiểm chứng.

Nhưng nói thẳng: **hai lỗi này KHÔNG phải nguyên nhân cuối cùng khiến bạn không thoát
sandbox.** Chúng chặn đường *trước* đó. Nguyên nhân cuối cùng là một bức tường cứng của
XNU, mục D giải thích bằng mã nguồn. Đợt 37 **chưa** làm bạn thoát sandbox.

---

## B. Hai lỗi thật đã sửa

### B.1 — Resolver đi tìm sai chỗ (lỗi nặng nhất)

Log của bạn:

```
resolver: prior chain failed at credential cross-check through proc_ro after 12 reads
resolver: thread.t_ro: no candidate in ±0x40 verified
resolver: socket.so_background_thread: no candidate in ±0x40 verified
resolver: inpcb.inp_socket: no candidate in ±0x40 verified
resolver: thread_ro.tr_proc: no candidate in ±0x40 verified
resolver: proc.p_pid: no candidate in ±0x40 verified
resolver: 275 reads, 0 refused
```

Đọc kỹ dòng đầu: engine **đã đi qua được** `inpcb → socket → thread → thread_ro → proc`
và **pid khớp 1400**. Nghĩa là 5 hop đầu **ĐÃ ĐÚNG**. Chỗ gãy nằm ở phía sau:
`proc.p_proc_ro → proc_ro.p_csflags → proc_ro.p_ucred → ucred.cr_uid`.

Nhưng `hopOrder` của tôi chỉ liệt kê đúng 5 hop đầu. Tôi cho nó đi tìm lại 5 chỗ đã đúng,
còn chỗ hỏng thì không nằm trong không gian tìm kiếm. **Bảo đảm thất bại**, không phải
"xui". 275 lần đọc vô ích là hệ quả tất yếu.

Tệ hơn: chuỗi `"credential cross-check through proc_ro"` là một **fall-through** — nó được
trả về khi cả 5 hop PASS, và nó không gọi tên hop nào để bộ tìm kiếm hành động.

**Đã sửa:**

| Sửa | Nội dung |
|---|---|
| Gọi tên từng hop | Bỏ chuỗi mơ hồ, thay bằng `proc.p_proc_ro`, `proc_ro.p_csflags`, `proc_ro.p_ucred`, `ucred.cr_uid` |
| Mở rộng không gian tìm | Thêm cả 4 hop credential vào `hopOrder` + `value(of:)` + 4 hàm `with()` |
| Tìm hop hỏng TRƯỚC | Sắp xếp lại theo bằng chứng, không đoán |
| Bước dò theo loại field | 4 byte cho field 32-bit (`p_pid`, `p_csflags`, `cr_uid`), 8 byte cho con trỏ |
| Stage C | `p_csflags` và `p_ucred` là 2 field **kề nhau** của cùng `proc_ro_data`; khi struct này lớn lên giữa các build, chúng **dịch cùng nhau** → dò một delta chung (17 lần thử) |

Về bước dò: với bước cố định 8, một prior `0x1c` chỉ tới được `0x14 / 0x24 / 0x0c…`,
**không bao giờ tới `0x18` hay `0x20`**. Một nửa vị trí hợp lệ của field 32-bit là bất khả
đạt. Đây là lỗi thứ hai nằm trong lỗi thứ nhất.

### B.2 — Hai vòng lặp vô biên còn sót

Ràng buộc của bạn là "mọi vòng lặp phải có biên". Tôi đã sót 2 chỗ:

- `ClearSword/socket.c` — `while (true)` chờ corruption icmp6filter → nay **64 lần**, hết
  thì báo lỗi và bỏ ứng viên đó.
- `ClearSword/phys_oob.c` — `physical_oob_read_mo_with_retry` "retry until success" → nay
  **32 lần**, hết thì trả buffer zero + bật cờ fault.

Một lần thua race là app treo tới khi watchdog giết — bạn thấy nó như "đứng máy".

### B.3 — Panic của bạn: đã giải thích được bằng mã nguồn

Panic: `0xffffffdfeedcbde4 not in expected zone data.kalloc.32[33], but found in socket[489]`
tại `zalloc.c:790`.

Chuỗi nhân quả, đọc từ XNU:

```
rip6_detach()                              (raw_ip6.c:1024)
  └─ kfree_type(struct icmp6_filter, inp->in6p_icmp6filt)
       └─ zone_require(kalloc.32, địa_chỉ_đó)   → PANIC nếu sai zone
```

Primitive hoạt động bằng cách trỏ `in6p_icmp6filt` vào một địa chỉ bất kỳ. Sau mỗi lần
đọc/ghi, field đó giữ một con trỏ **ngoại lai**. Khi socket bị giải phóng, XNU đem con trỏ
đó đi `kfree_type` → `zone_require` → panic.

`0xffffffdfeedcbde4` chính là `socket + 0x22c` (`so_count`) — **đúng địa chỉ mà guard
đợt 35 của tôi đã từ chối ghi** (`refusing kernel WRITE at 0xffffffdfeedcbde4`). Việc ghi
refcount ở đó (`leak_forever`) không phải "dọn dẹp": nó là **thứ duy nhất** giữ socket
không bị free, để `rip6_detach` không bao giờ chạy. Guard đợt 35 đòi align 8, địa chỉ này
align 4 → từ chối → socket không được leak → panic lúc thoát.

Đợt 36 đã nới về align 4 và log mới của bạn **không còn panic**. Đợt 37 bổ sung: **đọc lại
kiểm tra** việc bump refcount có thật sự vào không, thay vì giả định.

*Lưu ý trung thực:* file panic này khác boot với log mới (slide `0x13ad8000` vs
`0x12e10000`, 09:38Z vs 12:24Z, pid 974 vs 1400). Cơ chế thì chứng minh được từ mã nguồn,
nhưng tôi **không** khẳng định nó là cùng một lần chạy với log mới.

---

### B.4 — Dùng `self_proc` engine đã tìm ra làm ground truth

Log của bạn có dòng này ngay từ đầu:

```
self_proc 0xffffffdf0085a590   (source=engine offsets)
```

Engine **đã tìm ra** `proc` bằng chuỗi walk đã tự kiểm chứng của nó. Vậy mà resolver của
tôi vẫn đi tìm lại chính địa chỉ đó qua 5 offset, mỗi cái đều có thể sai. **Tìm lại một
địa chỉ đã biết, thông qua những hop chưa biết, là dở hơn hẳn so với bắt đầu từ địa chỉ
đã biết.**

Đã sửa (`06862e4`):

- `KernelChainInvariants` thêm `selfProc` (0 = engine chưa xác lập, nên code và test cũ
  không bị ảnh hưởng).
- **Stage A2**: khi biết `self_proc`, dò thẳng 4 hop credential từ đó. Vẫn bắt buộc
  `cs_flags` **và** `uid` cùng khớp, và sau đó **walk lại toàn chain** — không chấp nhận
  khớp một phần. Nhiều hơn một bộ offset thoả mọi bất biến thì vẫn báo `ambiguous`.
- `walk` giờ còn so proc nó tới được với ground truth. Điều này làm resolver **chặt hơn,
  không lỏng hơn**: pid là giá trị 32-bit mà một offset sai vẫn có thể tình cờ khớp, còn
  địa chỉ chính xác của object thì không.
- Controller truyền `snapshot.selfProc` vào resolver.

---

## C. Giải thích từng dòng UI bạn hỏi

Đây là các dòng bạn trích. Chúng **không phải lỗi** — phần lớn là "chưa kiểm tra".

### C.1 `ios 16.7.16 risk=offsets unverified for this device; may panic / unverifiedBranchAccepted=yes`

Cổng **version ĐÃ QUA**. Bảng offset cho nhánh `< 17.1` có sẵn trong ClearSword upstream
nhưng chưa từng được xác minh trên máy bạn. Vì bạn bật "chấp nhận nhánh chưa xác minh",
nó cho chạy và **ghi lại rủi ro vào bằng chứng** để báo cáo không bao giờ nói quá.
`unverifiedBranchAccepted=yes` = chính bạn đã chấp nhận. Đây là nhãn trung thực, không phải lỗi.

### C.2 `Verified kernel offset profile → probe-only run: no post-exploit offsets required  mode=probe-only`

**SKIPPED, không phải FAILED.** Ở chế độ **Probe**, app chỉ lấy kernel read/write rồi báo
cáo, **không ghi vào bất kỳ field proc/ucred nào**. Không ghi qua offset thì không cần
profile offset. Nên cổng này được bỏ qua — và cố tình báo SKIPPED chứ không báo "đạt",
để bạn không nhầm là đã xác minh.

### C.3 `Physically contiguous IOSurface (PurpleGfxMem) → IOSurface reachability not probed`

**SKIPPED = chưa thăm dò.** Giá trị đầu vào là `nil` (chưa đo), không phải `false` (bị
chặn). Preflight không tự đo khả năng này; nó chỉ ghi nhận nếu nơi khác đã đo. Thực tế
exploit của bạn **đã dùng được IOSurface** (KRW LIVE), nên năng lực này có thật — chỉ là
preflight không phải chỗ chứng minh nó.

### C.4 `ICMPv6 socket spray + gencnt oracle → ICMPv6 socket capability not probed`

Giống hệt C.3: `nil` = chưa thăm dò. Socket spray thực tế đã chạy được (tìm thấy control
socket idx `0x3ae8` và `0x10fc`).

> **Quy tắc đọc UI:** `SKIPPED` = chưa kiểm tra / không áp dụng. `FAILED` = đã kiểm tra và
> bị chặn. Ba dòng C.2–C.4 đều là loại thứ nhất. Đừng đọc chúng như lỗi.

### C.5 `Verified kernel offset profile → No verified kernel offsets for this device ios=16.7.16`
### C.6 `A gate refuses this run: No verified kernel offsets for this device`

**Đây mới là lỗi thật, và nó là hệ quả trực tiếp của B.1.** Chuỗi nhân quả:

```
Resolver thất bại (B.1 — tìm sai không gian)
   └─ không có profile nào được lưu  → log: savedProfile none
        └─ KernelOffsetProfile.current() == nil
             └─ hasVerifiedOffsetProfile = false
                  └─ chế độ Escalate cần profile (requiresPostExploit = true)
                       └─ cổng gate.offsets FAILED (offsets-unavailable)
                            └─ "A gate refuses this run: …"   ← bạn thấy 7 lần
```

Bạn bấm Escalate 7 lần, cả 7 lần đều bị chặn ở đúng cổng này, vì resolver chưa bao giờ
tạo ra profile. Sửa B.1 là sửa đúng mắt xích đầu của chuỗi này.

Cổng này **cố tình fail-closed**: một offset đoán sai là một lần panic. Thà từ chối còn
hơn reboot máy bạn.

---

## D. Vì sao VẪN chưa thoát sandbox — bức tường cứng

Đây là phần quan trọng nhất và tôi phải nói thẳng.

Kể cả khi resolver thành công và có profile xác minh, việc ghi credential **vẫn bị từ
chối**, vì `csflags` và `ucred` nằm trong **read-only zone**. Đã xác minh bằng mã nguồn:

**1. Cả hai zone đều nằm trong dải RO** (`zalloc.h:1571–1588`):

```
ZONE_ID_THREAD_RO      = 3   ← ZONE_ID__FIRST_RO
ZONE_ID_MAC_LABEL      = 4
ZONE_ID_PROC_RO        = 5   ← p_csflags, p_ucred
ZONE_ID_PROC_SIGACTS_RO= 6
ZONE_ID_KAUTH_CRED     = 7   ← cr_uid, cr_label
...
ZONE_ID__LAST_RO       = 13
```

**2. RO submap bị đặt `VM_PROT_NONE`** (`zalloc.c:9808–9811`):

```c
if (idx == Z_SUBMAP_IDX_READ_ONLY) {
    zone_info.zi_ro_range.min_address = submap_start;
    zone_info.zi_ro_range.max_address = submap_end;
    prot_max = prot = VM_PROT_NONE;
}
```

**Điều này KHÔNG phụ thuộc PPL.** Máy bạn là A11 (T8015), không có PPL, nhưng
`ZSECURITY_CONFIG_READ_ONLY` vẫn `ON` (chỉ tắt khi KASAN). Nên "A11 không có PPL thì ghi
được" là **sai** — trang vẫn không có quyền ghi.

**3. XNU ghi RO zone bằng cách đi qua aperture vật lý** (`pmap.c:11819–11836`):

```c
pmap_ro_zone_memcpy_internal(...) {
    const pmap_paddr_t pa = kvtophys_nofail(va + offset);
    pmap_ro_zone_validate_element(...);
    pmap_ro_zone_lock_phy_page(pa, va, new_data_size);
    memcpy((void*)phystokv(pa), (void*)new_data, new_data_size);   // ← alias VẬT LÝ
    pmap_ro_zone_unlock_phy_page(pa, va, new_data_size);
}
```

Tức là: muốn ghi RO zone, phải ghi qua **`phystokv(pa)`**, không qua địa chỉ ảo.

**3b. Đã kiểm tra giả thuyết "A11 không PPL nên chỉ read-only về logic" — và nó SAI.**

Tôi đã nghi ngờ chính lệnh từ chối của mình là over-constraint thứ ba, nên đi tìm xem
trang RO có thật bị hạ quyền trong page table hay không. Câu trả lời là **CÓ**, và chuỗi
bằng chứng khép kín:

```c
// pmap.c:5882 — pmap_enter_options()
if ((pmap == kernel_pmap) && zone_spans_ro_va(v, v + pt_attr_page_size(pt_attr))) {
    if (prot != VM_PROT_READ) {
        panic("attempt to map RO zone VA 0x%llx with prot 0x%x", v, prot);
    }
    ro_va = true;
}
...
// pmap.c:6314
if (ro_va && kr == KERN_SUCCESS) {
    pmap_phys_write_disable(v);
}

// pmap.c:11938 — chú thích của chính Apple:
//   "For non-PPL devices, it simply makes all virtual mappings RO."
static void pmap_phys_write_disable(vm_address_t va) {
#if XNU_MONITOR
    pmap_ppl_lockdown_page(va, PVH_FLAG_LOCKDOWN_RO, true);
#else
    pmap_page_protect(atop_kernel(kvtophys(va)), VM_PROT_READ);   // ← A11 đi đường này
#endif
}

// pmap_page_protect_options_with_flush_range() — hạ quyền PTE thật:
if (pmap == kernel_pmap) {
    tmplate = ((spte & ~ARM_PTE_APMASK) | ARM_PTE_AP(AP_RONA));   // read-only, no-access
}
```

Nghĩa là trên A11, PTE của trang RO được ghi lại thành `AP_RONA` — **chống ghi ở phần
cứng**, không phải quy ước phần mềm. Một `memcpy` của kernel tới địa chỉ ảo đó sẽ fault.
`KE_ERR_READONLY` là **đúng**, không phải over-constraint. Giả thuyết của tôi bị bác bỏ.

Còn vì sao XNU vẫn ghi được qua `phystokv(pa)`: physical aperture là **static mapping**
(bằng chứng: `pmap_pin_kernel_pages` panic `"attempt to pin static mapping"` khi
`ckva == phystokv(pa)`), được dựng lúc boot và không nằm trong danh sách PV mà
`pmap_page_protect` đi qua. Nên aperture vẫn ghi được trong khi zone VA đã thành RO.
Đó chính là lý do XNU chọn đường aperture — và cũng là đường duy nhất còn lại cho ta.

**4. Primitive của ta ghi qua địa chỉ ảo, và primitive vật lý đã bị tháo.**
`setsockopt(ICMP6_FILTER)` là một `memcpy` của kernel tới địa chỉ ảo → gặp trang
`VM_PROT_NONE` là fault. Còn primitive OOB vật lý thì bị tháo ở cuối `pe()`
(`poc.c:299–306`: `pthread_join`, `close(write_fd)`, `close(read_fd)`), và controller
truyền cứng `hasPhysicalWrite: false` (`KernelExploitController.swift:672`).

**Kết luận:** `KE_ERR_READONLY` là **đúng đắn**, không phải bug. Muốn thoát sandbox trên
16.7.16/A11 cần ghi qua `phystokv`. Đó là việc thật, chưa làm, và tôi không tuyên bố đã làm.

> **ĐÃ SỬA Ở ĐỢT 38 — xem `BAO_CAO_DOT_38.md`.** Câu gốc ở đây viết rằng cần *"giữ một
> primitive ghi vật lý sống sót qua `pe()`"*. **Nửa đó SAI.** Aperture alias là một địa chỉ
> ảo *khác* của cùng trang và vẫn ghi được, nên primitive socket hiện có (ghi tới VA bất kỳ)
> đã đủ — không cần primitive vật lý sống qua `pe()`. Cái thiếu là **một phép dịch địa chỉ**,
> không phải một khả năng ghi mới. Phần "PTE bị hạ quyền thật, `KE_ERR_READONLY` đúng" vẫn
> đúng nguyên.

---

## E. Kiểm chứng đã chạy thật

| Hạng mục | Kết quả |
|---|---|
| XCTest ForkKit | **546/546**, 0 failure (534 cũ + **12 test mới**) |
| C `test_ke_kaddr` | **49 checks, 0 failures** |
| C `test_ke_math` | **41 checks, 0 failures** |
| `kernel-exploit-check.py` | **ALL CHECKS PASSED**, gồm **24 kiểm tra mới đợt 37** |
| `pbxproj-fork-files.py --verify` | **106** file fork được compile |
| `app-bridge-typecheck.py` | **OK** — 47 file ForkKit + Controller |

**6 test tái hiện lỗi** máy bạn: `p_ucred` sai, `p_csflags` lệch 4 byte, `proc_ro_data`
dịch cùng nhau, hop hỏng được gọi tên và tìm trước, cả 4 hop credential đều dò được, và
**pid sai vẫn phải bị từ chối** (mở rộng tìm kiếm không làm yếu bất biến).

**6 test ground truth** (mục B.4): sửa được hop credential từ `self_proc`, tốn **ít read
hơn** dò mù, **từ chối** chain đi tới proc khác, pid sai vẫn chết, `selfProc=0` không ràng
buộc gì, và read budget vẫn được tôn trọng.

Audit được kiểm chứng là **không "pass rỗng"**: chèn lại 2 lỗi resolver/loop → `2 CHECK(S)
FAILED` đúng tên; chèn lại 2 lỗi ground truth (controller ngừng truyền, walk ngừng cưỡng
chế) → `2 CHECK(S) FAILED` đúng tên. Khôi phục → ALL PASSED.

### Chưa kiểm chứng được

- **CI chưa chạy.** Sandbox bị tạo lại giữa lượt, làm mất `~/.git-credentials`. Tôi đã khôi
  phục `.git` (clone lại repo public), toolchain Swift 6.0.3, và submodules; nhưng **không
  có PAT nên không push được**. Commit `e14afdb` mới chỉ ở máy này. Cần bạn cấp lại PAT để
  push và chạy CI. **Tôi không tuyên bố CI xanh.**
- **Chưa chạy trên máy thật.** Mọi kết quả trên là test mô phỏng + audit tĩnh. Test xanh
  không đồng nghĩa đúng trên thiết bị.

---

## F. Còn nợ

1. **Thoát sandbox thật**: cần ghi qua `phystokv`. Chưa làm. Đây là việc lớn, không phải vá
   vài dòng. *(Đợt 38 sửa: KHÔNG cần primitive vật lý sống qua `pe()` — xem
   `BAO_CAO_DOT_38.md`; đã có toán dịch địa chỉ + 96 test, đường ghi vẫn đóng.)*
2. **Push + CI**: chờ PAT.
3. ~~`self_proc` làm ground truth~~ — **ĐÃ LÀM** (`06862e4`, mục B.4). Còn `selfTask` và
   `selfPmap` chưa dùng tới; chúng chỉ cần khi làm việc với pmap/page table. *(Đợt 38 chỉ ra
   chính xác chúng cần cho việc gì: `selfPmap` cho bias aperture, `selfTask` cho đường tới
   `kernel_pmap`.)*
4. **Nhánh XNU đúng**: máy bạn là `8796.142.1.703.8`, Apple chỉ công bố `8796.141.3`. Các
   prior vẫn từ nhánh khác. Không thể đối chiếu struct đúng nhánh bằng source; phải đo
   trên máy.

---

## G. Bài học

- **Một chuỗi lỗi mơ hồ là một lỗi thiết kế.** `"credential cross-check through proc_ro"`
  không gọi tên hop nào, nên bộ tìm kiếm không thể hành động. Thông báo lỗi phải chỉ đúng
  vào thứ có thể sửa được.
- **Không gian tìm kiếm phải chứa chỗ hỏng.** Tìm lại 5 hop đã đúng trong khi chỗ gãy ở
  hop thứ 6–9 là công cốc có bảo đảm. Đọc log phải đọc *thứ tự* hop, không chỉ đọc "failed".
- **Bước dò phải theo loại field.** Field 32-bit dịch 4 byte; ép bước 8 làm một nửa vị trí
  hợp lệ thành bất khả đạt.
- **Field kề nhau trong cùng struct thì dịch cùng nhau.** Dò từng hop một không bao giờ
  verify được cả chuỗi khi cả cụm cùng lệch.
- **"Không có PPL" không có nghĩa là "ghi được".** RO zone là `VM_PROT_NONE` độc lập với
  PPL, và trên A11 PTE còn bị hạ thật thành `AP_RONA` qua `pmap_phys_write_disable`. Phải
  đọc code tạo submap **và** code enter PTE, đừng suy từ phần cứng.
- **Đi tìm bằng chứng để bác bỏ chính mình.** Tôi nghi lệnh từ chối của mình là
  over-constraint thứ ba và đã đào tới PTE để kiểm tra. Kết quả bác bỏ giả thuyết đó.
  Một lệnh từ chối được xác minh là đúng cũng là một kết quả có giá trị — nó chặn đứng
  một hướng sửa sai sẽ panic máy bạn.
- **Một guard phải ràng buộc đúng thứ cơ chế đòi hỏi.** Guard align-8 đợt 35 không chỉ làm
  hỏng exploit — nó tắt đúng cái ghi đang giữ máy khỏi panic.
