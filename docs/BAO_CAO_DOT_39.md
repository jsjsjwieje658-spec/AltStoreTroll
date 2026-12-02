# Báo cáo đợt 39 — Probe aperture CHỈ ĐỌC, và câu trả lời cho nghi vấn `pteMask`

Commit: **`33380b9`** (probe chỉ đọc) → **`fc8b14b`** (điều kiện tiên quyết bit 12–13),
trên `ce27048`/`bc712d5`. Cả hai đã push; CI xanh (xem F.1).
Nguồn: XNU `xnu-8796.141.3` (`pmap.c`, `pmap.h`, `proc_reg.h`, `lowglobals.h`, `arm_vm_init.c`,
`task.c`, `vm_map.h`, `proc_ro.h`, `kern_proc.c`).

---

> **ĐÍNH CHÍNH (đợt 43, commit `f7842a1`).** Bảng ở mục B nói phép khớp
> `task.map`/`vm_map.pmap` là "khớp exact 64-bit, không phải heuristic". Điều đó **không
> đúng cho một cặp**: `self_pmap` do engine đọc ra qua `*(*(task + 0x28) + 0x40)`, nên cặp
> `(0x28, 0x40)` khớp **theo cấu trúc** — `X == X`, không thể trượt. Chỉ những cặp **khác**
> mới là bằng chứng. Hai prior nêu trong đợt này cũng sai: `vm_map.pmap` 0x20 → **0x40**,
> `task.tasks` 0x38 → **0x30** (tính từ header). Phép chứng minh alias qua **hai địa chỉ**
> thì vẫn độc lập, không bị ảnh hưởng. Xem `BAO_CAO_DOT_43.md`.

---

## A. Kết luận ngắn

Đợt 38 chứng minh cái thiếu là **một phép dịch địa chỉ**, không phải một primitive mới, và
viết xong phép dịch đó dưới dạng toán thuần C. Đợt 39 làm hai việc:

1. **Đưa phép dịch lên máy thật để ĐO** — `KernelApertureProbe.swift`, một probe **chỉ đọc**,
   opt-in, có caller thật trong Controller và một section trong UI. Nó không ghi một byte nào.
   Sản phẩm của nó là **bằng chứng**, không phải một bản vá.
2. **Đóng nghi vấn `pteMask`** mà đợt 38 ghi là "chưa đối chiếu". Câu trả lời: hằng số của ta
   **đúng**, nhưng chú thích của Apple đi kèm một **điều kiện tiên quyết** mà code ta chưa kiểm.
   Đã kiểm, ở cả C và Swift, và ở **cả cấp table** — chỗ hở nguy hiểm hơn cấp lá.

**Đường ghi vẫn ĐÓNG.** Không có `#include ke_physmap.h` ở bất kỳ đâu, `KE_ERR_READONLY` +
`refused_read_only` còn nguyên, `hasPhysicalWrite: false` còn nguyên. Audit khoá tất cả.

---

## B. Probe chỉ đọc — nó chứng minh điều gì, và bằng cách nào

Mọi chấp nhận đều neo vào một sự thật engine **đã** thiết lập, không neo vào phỏng đoán:

| Bước | Neo vào đâu | Vì sao không phải đoán |
|---|---|---|
| Bias aperture | `pmap.tte − pmap.ttep` của **chính task ta** | `pmap_tt1_allocate` trả `phystokv(pa)` (`pmap.c:3401`); `ttep = ml_static_vtop(tte)` (`pmap.c:2947`) ⇒ `phystokv(pa) = pa + (tte − ttep)`. Đây là phép dịch kernel **đã thật sự làm**. |
| `task.map`, `vm_map.pmap` | đi từ `selfTask` phải tới **đúng** địa chỉ `selfPmap` engine đã in | khớp **exact 64-bit** — nhưng **ĐÍNH CHÍNH đợt 43**: chỉ đúng cho cặp khác đường engine; cặp `(0x28, 0x40)` khớp theo cấu trúc (`X == X`) |
| `task.tasks` | `next.prev == self` | bất biến danh sách hai chiều; nhiều offset thoả được, nên bước cuối phân định |
| **Phép chứng minh** | `proc_ro.pr_proc` (+0x00) là backref về proc ta (`proc_ro.h`) | word ở `proc_ro+0` phải = `selfProc`, **và** word đọc qua alias cũng phải = `selfProc`. Hai lần đọc độc lập của cùng một ô vật lý, cùng khớp một giá trị 64-bit đã biết. |

Một phép dịch sai không lọt qua cửa cuối bằng may mắn.

### B.1 Vì sao không cần `pmap.type`

Đợt 38 liệt `pmap.type` vào 4 offset phải đo. Đợt 39 **bỏ được** nó: root của user pmap bị
xoá sạch (`pmap.c:2951–2953`, mọi entry = `ARM_TTE_TYPE_FAULT`) nên không chứa mapping kernel.
Walk một VA kernel qua root user sẽ **dừng ngay ở descriptor đầu**, an toàn — bản thân trang
root là một allocation thật, đọc nó không sao. Chỉ root kernel đi hết được. Vậy probe thử
pmap của từng task và **để phép chứng minh quyết định**, thay vì đoán offset `pmap.type` trên
một nhánh kernel Apple không công bố.

### B.2 Vì sao lowglo mặc định TẮT

`LOW_GLOBAL_BASE_ADDRESS` là `0xfffffe0000000000` (ARM_LARGE_MEMORY) hoặc `0xfffffff000000000`
(`pmap.h:227/229`), cộng alias `+0x4000` trên trang 16K (`pmap.c:1273/1275`). Đọc **sai** một
trong các base đó là đọc một địa chỉ kernel có thể unmapped — fault **y như** một cú ghi sai.
Bias từ pmap của chính ta không cần lowglo, nên đường chính tránh hẳn nó. Lowglo chỉ là
cross-check cho một lần chạy có giám sát, và file nói thẳng điều đó.

### B.3 Giới hạn nói thẳng

Đọc **bên trong** một object đã cấp phát là an toàn. Đi theo một con trỏ ứng viên vào trang
unmapped thì vẫn fault. Nên mọi dereference bị ràng buộc: phải là kernel VA, phải align, và
(với zone object) phải nằm trong lân cận một địa chỉ đã biết tốt. Điều đó **thu hẹp** rủi ro
rất nhiều; nó **không** làm cho việc đọc kernel tuỳ ý trở nên an toàn. Đó là lý do probe opt-in.

---

## C. Nghi vấn `pteMask` — đã đối chiếu, và nó lộ ra một lỗ thật

Đợt 38 ghi nợ: probe dùng `0x0000fffffffff000`, còn `ARM_PTE_MASK` của 16K là
`0x0000ffffffffc000`. Nghi là lệch. **Đối chiếu source:**

```c
// proc_reg.h — HAI mask, và chúng khác nhau:
#ifdef __ARM_16K_PG__
#define ARM_PTE_MASK       0x0000ffffffffc000ULL
#else
#define ARM_PTE_MASK       0x0000fffffffff000ULL
#endif

/* This mask works for both 16K and 4K pages because bits 12-13 will be zero in 16K pages */
#define ARM_PTE_PAGE_MASK  0x0000FFFFFFFFF000ULL
```

Và kernel trích địa chỉ trang bằng **cái thứ hai**:

```c
// pmap.h:305
#define pte_to_pa(p)   ((p) & ARM_PTE_PAGE_MASK)
```

Mọi caller trong `pmap.c` dùng `pte_to_pa()`. ⇒ **`0x...f000` của ta đúng**, không phải hằng
số 4K sót lại. Đã ghi chú thích truy vết được ở cả C và Swift, và audit fail nếu ai "sửa" nó
thành `0x...c000`.

**Nhưng chú thích của Apple là một ĐIỀU KIỆN TIÊN QUYẾT, không phải tính chất của bộ nhớ tuỳ
ý.** Bit 12–13 bằng 0 trong một PTE 16K **đúng dạng**. Mask `0x...f000` **không kiểm** điều đó
— nó mang thẳng hai bit ấy vào kết quả. Một entry hỏng sẽ cho ra "page PA" **không align**,
rồi lan âm thầm vào alias.

Đã thêm kiểm tra tường minh, hai cấp:

- **Cấp lá** — `ke_pte_pa()` từ chối PTE có bit 12/13 set; Swift walk cũng vậy.
- **Cấp table** — `ke_tte_next_pa()` và Swift walk yêu cầu `nextPA` page-aligned. **Đây là chỗ
  hở nguy hiểm hơn**: một descriptor lệch 0x1000 gửi lần đọc kế tiếp vào **sai trang**, thay
  vì chỉ trả một kết quả sai.

---

## D. Bốn lỗi của chính tôi, và cách chúng bị bắt

1. **Walk dừng ở L2.** Bản đầu dùng `startLevel..<3`, coi L2 là lá ⇒ trả địa chỉ **table** đã
   mask như một PTE, không hề đọc PTE thật. Sửa thành `...3`. Test
   `testProvesTheAliasThroughAFullFourLevelWalk` + `aliasIfStoppedAtL2` khoá lại.
2. **Nhánh `proven.count > 1` không thể tới.** Code đã `break` mọi vòng ở proof đầu, nên nhánh
   đó là một tuyên bố an toàn mà cấu trúc không thực hiện được. Đã bỏ; chấp nhận proof đầu là
   semantic đúng (một VA có một mapping kernel).
3. **`(v >> 40) == 0xFFFFFF` là A11-only.** Trên máy large-memory, base `0xfffffe0000000000`
   có top-24 là `0xFFFFFE` ⇒ một địa chỉ kernel **hợp lệ** bị từ chối oan. Test bắt. Đổi thành
   `>= 0xfffffe0000000000` (hợp của cả hai layout). **`ke_kaddr.h` giữ guard hẹp có chủ ý**:
   nó bảo vệ đường ghi A11, nới nó sẽ biến một refusal thành một fault.
4. **Vòng dò offset không early-exit.** Cross product 33×33 ngốn hết `readBudget` trước khi
   walk, nên báo "unproven" trên một máy **provable**. Thêm `maxPairs = 4` + labeled `outer:`.

### D.1 Và một lỗi thứ năm: test rỗng của chính tôi

Test Swift đầu tiên cho bit 12–13 **passed cả khi đã gỡ guard**. Non-vacuity lộ ra. Nguyên
nhân: trang sai trong fake để **trống**, nên walk đọc 0 rồi thất bại — test không phân biệt
được "guard chặn" với "tình cờ không có gì ở đó". Đã viết lại: **đặt một leaf PTE HOẠT ĐỘNG
vào đúng trang sai**, nên không có guard thì probe **PROVE** một phép dịch đi qua descriptor
hỏng. Gỡ guard ⇒ **4 FAIL đúng tên**. Audit nay kiểm cả điều kiện non-vacuity này bằng static
check, để test không thoái hoá về dạng rỗng lần nữa.

---

## E. Đã thêm vào máy chẩn đoán

- Stage `apertureProbe = "aperture-probe"` — order ngay sau `selfProc`, **trước** mọi patch.
  `writesKernel = true` vì **đọc** unmapped cũng fault; `isGate = false`.
- Failure **409** `apertureBiasUncalibrated`, **410** `apertureAliasUnproven`; cả hai
  `mayHaveCorruptedKernel = false`, `isInferred = false`.
- Đếm mới: stage **23**, kernel-touching **13**, failure **39**.
- Controller: opt-in `fork.esign.apertureProbeEnabled`, **mặc định OFF**; consent riêng trong
  UI (`confirmApertureProbe()`); outcome `.proven/.unproven/.refused`; evidence `written: "none"`.
- UI: section "APERTURE ALIAS (READ-ONLY)" + toggle + `showApertureLog()`.

---

## F. Kiểm chứng thật

| Bộ | Kết quả |
|---|---|
| `swift test` | **576 / 0** (30 test probe) |
| C `test_ke_physmap` | **122 / 0** |
| C `test_ke_kaddr` | **49 / 0** |
| C `test_ke_math` | **41 / 0** |
| `kernel-exploit-check.py` | **ALL PASSED — 247 ok** |
| `pbxproj-fork-files.py --verify` | **107 file** |
| `app-bridge-typecheck.py` | OK (48 ForkKit + Controller) |

**Non-vacuity** (mỗi lần một lỗi, rồi khôi phục):
- Probe: bỏ proof gate / walk `..<3` / opt-in `guard true` ⇒ **3 FAILED đúng tên**.
- Bit 12–13: gỡ guard C ⇒ **5 FAIL**; gỡ guard table Swift ⇒ **4 FAIL**.
- Audit: đổi mask sang `0x...c000` ⇒ **2 FAILED đúng tên**.
- Audit đợt 39: **1 FAILED** oan (`no engine caller yet` khớp cả comment Swift) ⇒ đã sửa chính
  regex của `check_round38` để chỉ đếm `#include` thật trong file C-family.

### F.1 CI

**Run 46902156053 — `33380b9` (probe).** Attempt 1: Linux tests **success**, iOS build
**success**, job `.ipa` **cancelled với 0 step** và `runner_name` rỗng sau đúng 15 phút chờ.
Đối chiếu lần chạy trước (`c255097`): job đó có runner thật + 10 step. ⇒ **Hết runner macOS,
không phải lỗi biên dịch** — job chưa từng chạy. Xử lý đúng là `rerun-failed-jobs`, **không
sửa code**. Attempt 2: **cả 3 job success**, artifact `AltStore-trollstore-ipa` **51.2 MiB**.

**Run 46910781028 — `fc8b14b` (điều kiện bit 12–13).** **Cả 3 job success ngay attempt 1**,
không cần rerun: ForkKit tests (Linux), iOS build (AltStore target), TrollStore `.ipa`.
Artifact `AltStore-trollstore-ipa` **51.2 MiB**. Đây là commit cuối của đợt 39.

**CI xanh ≠ đúng trên máy thật.** Engine C là device-only; CI chỉ chứng minh nó biên dịch và
các bất biến toán/logic giữ nguyên.

---

## G. Còn nợ

1. ~~**Ba offset chưa đo** trên `8796.142.1`: `task.tasks`, `task.map`, `vm_map.pmap`.~~
   **ĐÍNH CHÍNH đợt 43**: `task.map` 0x28 và `vm_map.pmap` 0x40 **đã được engine đọc thành
   công trên máy** (`self_pmap ≠ 0` trong log) và nay khớp layout tính từ header; chỉ
   `task.tasks` (**0x30**, không phải 0x38) là chưa phép đọc nào chạm tới. Câu "probe là
   công cụ đo" cũng cần dè dặt: với cặp của chính engine, phép dò **không đo gì**.
   (`pmap.type` đã bỏ được, xem B.1.) Xem `BAO_CAO_DOT_43.md`.
2. **Nối `ke_kaddr.h` cho máy large-memory**: cố ý hoãn. Guard hẹp ở đó là bảo vệ đường ghi
   A11; nới nó cần một quyết định riêng, không phải một sửa đổi tình cờ.
3. **Đường ghi**: vẫn đóng, và **không nên mở** trước khi (1) xong và read-back khớp trên máy
   thật. Audit chủ động fail nếu có caller xuất hiện sớm.
4. Nhánh XNU đúng (`8796.142.1.703.8`) không công bố; mọi đối chiếu struct là từ `8796.141.3`.

---

## H. Bài học

- **Một chú thích "cái này luôn đúng" thường là một điều kiện tiên quyết.** Apple viết mask
  `0x...f000` dùng được cho cả hai granule *vì* bit 12–13 bằng 0. Đọc như một bảo đảm thì mất
  kiểm tra; đọc như một tiền đề thì thêm kiểm tra. Cùng một dòng comment, hai kết quả.
- **Chỗ hở nguy hiểm nhất không nằm ở chỗ nghi vấn chỉ vào.** Nghi vấn là mask của **lá**; lỗ
  thật sự đáng lo nằm ở **cấp table**, nơi một bit bẩn gửi lần đọc kế tiếp vào sai trang.
- **Test phải được phép bác bỏ tôi, và phải kiểm chính test đó.** Một test pass khi guard bị
  gỡ là một test không nói gì. Đặt dữ liệu sao cho **không có guard thì nó thành công** — đó
  là cách duy nhất để assert mang nội dung.
- **Phân biệt "build lỗi" với "runner hết".** Job 0 step, runner rỗng, chờ đúng 15 phút rồi
  cancelled: nó chưa chạy. Sửa code cho một lỗi không tồn tại là thêm rủi ro, không phải sửa.
