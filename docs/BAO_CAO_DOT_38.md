# Báo cáo đợt 38 — Sửa kết luận sai của đợt 37 về bức tường read-only

Commit: `ce27048`, trên `f2c8d5c`. Nguồn: XNU `xnu-8796.141.3` (`pmap.c`, `pmap.h`, `lowglobals.h`,
`proc_reg.h`, `task.c`, `task.h`, `vm_map.h`, `kern_proc.c`, `proc_ro.h`).

---

## A. Kết luận ngắn — tôi đã kết luận sai một nửa ở đợt 37

Đợt 37 kết luận: *"muốn thoát sandbox trên 16.7.16/A11 cần **giữ một primitive ghi vật lý
sống sót qua `pe()`** rồi ghi qua `phystokv`"*.

**Nửa đầu của câu đó SAI.** Primitive vật lý không cần thiết. Đợt 38 chứng minh bằng mã
nguồn rằng primitive socket hiện có — thứ ghi được vào **một địa chỉ ảo kernel bất kỳ** —
đã đủ, nếu ta trỏ nó vào **đúng địa chỉ ảo**.

Phần đúng của đợt 37 vẫn đúng: trang RO zone bị hạ quyền **thật trong page table**
(`AP_RONA`), kể cả trên A11 không PPL. `KE_ERR_READONLY` không phải over-constraint.

Cái thiếu **không phải khả năng ghi, mà là một phép dịch địa chỉ.** Đợt 38 đã viết xong
phép dịch đó dưới dạng toán thuần, có 96 kiểm tra chạy trên Linux. **Đường ghi vẫn ĐÓNG**
— chưa có caller nào, và đó là quyết định có chủ ý, được audit khoá lại.

---

## B. Vì sao primitive vật lý là không cần thiết

Chuỗi bằng chứng, tất cả đều từ source:

```c
// pmap.c:11819 — CHÍNH XNU ghi vào đối tượng RO bằng cách nào:
pmap_ro_zone_memcpy_internal() {
    memcpy((void *)phystokv(pa), new_data, new_data_size);   // ← aperture VA
}
```

`phystokv(pa)` là một **địa chỉ ảo khác** của cùng trang vật lý. Aperture là static mapping
dựng lúc boot, **không nằm trong danh sách PV** mà `pmap_page_protect` đi qua:

```c
// pmap.c:11435 — bằng chứng aperture là static mapping:
panic("attempt to pin static mapping");   // khi ckva == phystokv(pa)
```

⇒ Hạ quyền zone VA **không** hạ quyền aperture alias của cùng trang đó.

⇒ Primitive socket của ta (`setsockopt(ICMP6_FILTER)` = `memcpy` tới VA bất kỳ) ghi được
vào aperture VA, vì aperture VA **vẫn ghi được**. Không cần primitive OOB vật lý sống qua
`pe()`, không cần giữ `write_fd`/`read_fd`, không cần đổi `hasPhysicalWrite`.

**Đây là điểm sửa lại kết luận đợt 37.** Việc còn lại là tính ra aperture VA đó.

---

## C. Phép dịch: hai nguồn độc lập, phải khớp nhau

### C.1 Nguồn 1 — lowglo (hằng số kiến trúc, không phải offset đoán)

`osfmk/arm64/lowglobals.h`, `#pragma pack(8)`:

| Trường | Offset | Ý nghĩa |
|---|---|---|
| `lgLayoutMagic` | `0x2080` | phải = `0xC0DEC0DE` |
| `lgPageShift` | `0x20C8` | phải = 14 (16 KiB) |
| `lgVmFirstPhys` | `0x20D0` | PA quản lý đầu (inclusive) |
| `lgVmLastPhys` | `0x20D8` | PA quản lý cuối (exclusive) |
| `lgPhysMapBase` | `0x20E0` | VA aperture đầu |
| `lgPhysMapEnd` | `0x20E8` | VA aperture cuối |

Base: `pmap.h:227/229` = `0xfffffe0000000000` (ARM_LARGE_MEMORY) hoặc
`0xfffffff000000000`. Alias: `pmap.c:1273/1275` = base + `0x4000` khi trang 16K.
⇒ Reader phải thử cả hai base và cả alias.

### C.2 Nguồn 2 — pmap của chính task ta (rẻ hơn, và đã có sẵn)

Đây là phát hiện mới của đợt 38, và nó dùng `self_pmap` mà log đã in ra:

```c
// pmap.h:329 — hai thành viên ĐẦU của struct pmap:
struct pmap { tt_entry_t *tte;    // +0x00: VA của root table
              pmap_paddr_t ttep;  // +0x08: PA của root table
// pmap.c:3401 — pmap_tt1_allocate() trả về:
return (tt_entry_t *) phystokv(pa);
// pmap.c:2947 — và pmap_create ghi:
p->ttep = ml_static_vtop((vm_offset_t)p->tte);
```

⇒ `tte` **chính là** aperture VA của trang root table, `ttep` **chính là** PA của nó.
⇒ `phystokv(pa) == pa + (tte - ttep)`.

Đây là **hiệu chuẩn lấy từ một phép dịch kernel đã thật sự làm**, không phải đoán, không
cần đọc lowglo, không cần offset symbol. Log máy bạn đã có `self_pmap
0xffffffe0ce95b718` ⇒ đọc `+0` và `+8` là có bias.

### C.3 Hai nguồn phải khớp

`ke_physmap_sources_agree()` so `(base - first_phys)` của lowglo với bias từ pmap root.
Lệch ⇒ ít nhất một lần đọc sai ⇒ **không ghi gì**.

---

## D. Mắt xích còn hở, và nó ĐÃ đóng được về mặt lý thuyết

Bias cho ta `PA → aperture VA`. Nhưng muốn có PA của `proc_ro` thì phải **walk page table
của kernel**, và root của nó là `kernel_pmap->tte`, **không phải** pmap của task:

```c
// pmap.c:2951–2953 — root của user pmap bị XOÁ SẠCH:
for (i = 0; i < tte_index_max; i++) { p->tte[i] = ARM_TTE_TYPE_FAULT; }
```

⇒ Root của task **không** chứa entry kernel. Không thể dùng nó để walk VA kernel.

Đường tới `kernel_pmap` — đã tìm ra trong `task.c`:

```c
// task.c:1010 — kernel_task được tạo như task ĐẦU TIÊN, qua cùng đường mọi task:
task_create_internal(..., kernel_task);
// task.c:1808 — và mọi task đi qua đường đó đều vào queue toàn cục:
queue_enter(&tasks, new_task, task_t, tasks);
// task.c:1026 — map của kernel_task là kernel_map:
kernel_task->map = kernel_map;
// vm_map.h:491 — và vm_map trỏ tới pmap:
pmap_t pmap;
// pmap.c:2157 — nhận diện được kernel_pmap bằng trường type:
kernel_pmap->type = PMAP_TYPE_KERNEL;   // = 1, pmap.h:451/454 (uint8_t)
```

⇒ Từ `self_task` (log đã có) đi queue `tasks` → gặp task có `map->pmap->type == 1` →
đó là `kernel_pmap` → đọc `tte`/`ttep` → walk L0/L1/L2/L3 (shift 47/36/25/14) → PA của
trang `proc_ro` → aperture VA → **đọc lại qua cả hai VA, phải khớp** → mới được ghi.

**Mức kiểm chứng: SUY LUẬN CÓ CƠ SỞ từ source, CHƯA kiểm chứng runtime.** Nó cần các offset
chưa biết trên nhánh `8796.142.1`: `task.tasks`, `task.map`, `vm_map.pmap`, `pmap.type`.
Bốn offset đó phải đo trên máy, không được đoán. Đó là việc thật còn nợ.

---

## E. Một hướng khác đã bị BÁC bằng source

Ý tưởng: `proc` nằm ở zone **ghi được**, `p_ro` chỉ là con trỏ — vậy trỏ `p_ro` sang một
`proc_ro` giả nằm ở vùng ghi được?

**Không được.** `kern_proc.c:4984` chặn bằng **hai** lớp độc lập:

```c
proc_ro_t proc_get_ro(proc_t p) {
    proc_ro_t ro = p->p_proc_ro;
    zone_require_ro(ZONE_ID_PROC_RO, sizeof(struct proc_ro), ro);   // ← phải ở đúng zone RO
    if (__improbable(proc_ro_proc(ro) != p)) {
        panic_proc_ro_proc_backref_mismatch(p, ro);                 // ← backref phải khớp
    }
    return ro;
}
```

Con trỏ tới vùng nhớ thường ⇒ `zone_require_ro` panic. Kể cả đặt được vào đúng zone thì
`pr_proc` (offset `+0x00`, `proc_ro.h`) phải trỏ ngược lại đúng `p`. Đổi con trỏ là panic.

---

## F. Đã làm trong đợt 38 — và mức kiểm chứng

| Thứ | Trạng thái |
|---|---|
| `AltStore/KernelExploit/ke_physmap.h` | **ĐÃ VIẾT** — toán thuần, chỉ `stdint`/`stdbool` |
| `Tests/KernelExploitC/test_ke_physmap.c` | **96 checks, 0 failures** (chạy thật trên Linux) |
| CI `build.yml` | **đã nối** — compile `-Werror` + chạy |
| `kernel-exploit-check.py` `check_round38()` | **15 kiểm tra mới**, ALL PASSED (tổng **175 ok**) |
| XCTest ForkKit | **546/546**, 0 failure |
| `app-bridge-typecheck.py` | **OK** (47 ForkKit + Controller) |
| `pbxproj-fork-files.py --verify` | **106** |
| **Đường ghi aperture** | **CHƯA MỞ — không có caller nào** |

Header không vào pbxproj vì nó là header thuần, không phải file compile của target — đúng
như `ke_math.h`/`ke_kaddr.h` hiện có.

### Audit chứng minh KHÔNG "pass rỗng"

Chèn 2 lỗi thật: (1) bỏ guard "hai word 0 không phải bằng chứng" trong header, (2) đổi
`hasPhysicalWrite: false` → `true` trong Controller. Kết quả: **3 CHECK(S) FAILED** đúng
tên (gồm cả test C fail theo). Khôi phục → ALL PASSED.

Test C cũng tự bắt một **giả định sai của chính tôi**: tôi tưởng cặp `(tte, ttep)` sai nhưng
cùng align sẽ bị validator cấu trúc loại. Nó **không** bị loại — bias vẫn align và lọt mọi
kiểm tra cấu trúc. Test đã được sửa để ghi đúng sự thật đó, và đó chính là lý do bắt buộc
có đối chiếu chéo hai nguồn (C.3) **và** read-back khớp (mục G) trước khi ghi.

---

## G. Cổng an toàn: không có "bằng chứng" thì không ghi

`ke_physmap_alias_proven()` đòi **tất cả**:

- map hợp lệ (magic đúng, page shift 14, range không đảo, align, base là kernel VA);
- alias khác 0, **khác zone VA** (bằng zone VA ⇒ ghi vào trang RO ⇒ panic);
- alias nằm trong aperture, là kernel VA, align 8;
- `zone_word != 0` — **hai word 0 KHÔNG phải bằng chứng**, vì đọc hỏng cũng trả 0;
- `zone_word == alias_word` — đọc qua hai VA phải cho **cùng một word**.

Một word khớp không chứng minh tuyệt đối, nhưng một word **lệch** chứng minh chắc chắn là
dịch sai, và giá chỉ một lần đọc. Mọi đường sai đều trả 0 / `false`, không trả con trỏ quăn.

---

## H. Còn nợ

1. ~~**Bốn offset chưa biết** trên `8796.142.1`.~~ **ĐÍNH CHÍNH đợt 43**: `pmap.type` bỏ
   được (đợt 39); `task.map` **0x28** và `vm_map.pmap` **0x40** nay dẫn được từ header và đã
   được engine đọc thành công trên máy; còn `task.tasks` **0x30** vẫn chưa phép đọc nào chạm
   tới. Nguyên tắc "không đoán" vẫn giữ — đợt 43 thay phỏng đoán bằng **phép tính layout**.
   Xem `BAO_CAO_DOT_43.md`.
2. **Reader lowglo + walk page table** trong engine C: chưa viết. Chỉ có toán thuần.
3. **Nối đường ghi**: chưa làm, và **không nên làm** trước khi (1) và (2) xong và read-back
   khớp trên máy thật. Audit hiện **chủ động fail** nếu có caller xuất hiện sớm.
4. **Push + CI**: vẫn chờ PAT. **Tôi không tuyên bố CI xanh** cho `e14afdb`…`f2c8d5c` hay
   commit đợt 38.
5. Nhánh XNU đúng (`8796.142.1.703.8`) không công bố; mọi đối chiếu struct là từ
   `8796.141.3`.

---

## I. Bài học

- **"Không ghi được" và "không có đường ghi tới đúng chỗ" là hai chuyện khác nhau.** Đợt 37
  gộp chúng lại và kết luận cần một primitive mới. Thật ra chỉ cần một phép dịch. Trước khi
  đòi thêm khả năng, phải hỏi: khả năng hiện có đã đủ nếu trỏ đúng chỗ chưa?
- **Một hằng số kiến trúc rẻ hơn một offset đoán.** `tte - ttep` lấy từ pmap của chính ta
  cho bias mà không cần lowglo, không cần symbol, và nó là phép dịch kernel đã thật sự làm.
- **Test phải được phép bác bỏ tôi.** Test đợt 38 bắt một giả định sai của chính tôi về
  validator. Sửa test cho đúng sự thật, rồi ghi rõ giới hạn đó — không sửa validator cho
  khớp với kỳ vọng của mình.
