# BÁO CÁO ĐỢT 50 — Gốc rễ thật sự: độ rộng index L1 của bảng trang

Máy: iPhone10,5 / iOS 16.7.16 / 20H392 (A11). Log phân tích: `uploads/văn bản-4.txt` (bản 49).
Môi trường làm việc: Linux + Swift 6.0.3. **Chưa hề chạy trên iOS.**

---

## 1. Kết luận một câu

Suốt các đợt 46–49, phép dịch địa chỉ **đọc sai chỗ ngay từ entry đầu tiên**: code dùng index L1
**11 bit**, còn kernel máy này dùng index L1 **3 bit**. Root của máy chỉ dài **64 byte** nằm giữa
một trang 16 KiB, nên index 11 bit nhảy vọt ra **hẳn một trang phía sau** root — đọc phải bộ nhớ
vật lý không liên quan. Đó là lý do log in ra những "descriptor" như `0xaa1803e2aa1903e1`: đó là
**lệnh ARM64**, không phải mục bảng trang.

Không phải bias sai. Không phải offsets sai. Không phải queue sai. **Sai hình học bảng trang.**

---

## 2. ĐÃ KIỂM CHỨNG — bằng chứng nguồn XNU `xnu-8796.141.3`

| Nguồn | Nội dung |
|---|---|
| `osfmk/arm64/proc_reg.h:1201-1206` | `#if __ARM64_PMAP_SUBPAGE_L1__ && __ARM_16K_PG__` → `ARM_16K_TT_L1_INDEX_MASK = 0x0000007000000000` (**3 bit → 8 entry**); `#else` → `0x00007ff000000000` (**11 bit → 2048 entry**) |
| `proc_reg.h:940-948` | `T0SZ_BOOT = 25` khi SUBPAGE_L1 (VA **39 bit**, mỗi TTBR 512 GiB); `= 17` khi không (VA 47 bit, 128 TiB) |
| `osfmk/arm64/pmap.c:250` | `pmap_pt_attr_16k.pta_root_level = PMAP_TT_L1_LEVEL` → **root là L1, không phải L0** |
| `pmap.c:2823` | `pmap_root_alloc_size = ((index_mask >> shift) + 1) * sizeof(tt_entry_t)` = `(7+1)*8` = **64 byte** |
| `pmap.c` `pmap_tt1_allocate` | khi `size < PAGE_SIZE`: `for (va = phystokv(pa) + size; va < phystokv(pa) + PAGE_SIZE; va += size)` → root **không bao giờ vượt trang**, và offset luôn là **bội số của size** |

Hai bất biến cuối là mấu chốt: chúng cho phép **loại hình học sai mà không tốn một lượt đọc nào**.

## 3. ĐÃ KIỂM CHỨNG — bằng chứng số độc lập từ máy

Ba phép đo root trong log các đợt 48/49, không phụ thuộc gì vào code của tôi:

| Lần đo | `pmap.tte` (root VA) | Offset trong trang | ÷ 64 | Offset mod 16384 |
|---|---|---|---|---|
| Đợt 49 | `0xfffffff05faff4c0` | `0x34c0` = 13504 | **211** dư 0 | 13504 ≠ 0 |
| Đợt 48 | `0xfffffff058929e40` | `0x1e40` = 7744 | **121** dư 0 | 7744 ≠ 0 |
| Đợt 48 (log khác) | `0xfffffff05892a340` | `0x2340` = 9024 | **141** dư 0 | 9024 ≠ 0 |

Nếu root là 16 KiB (giả định 11 bit) thì nó **bắt buộc page-aligned**, offset phải bằng 0.
Cả ba đều khác 0 **và** đều chia hết chính xác cho 64. Đây là bằng chứng độc lập rằng máy này
thuộc cấu hình `__ARM64_PMAP_SUBPAGE_L1__`, root 8 entry.

Với `proc_ro = 0xffffffe125e4e700` và root `0xfffffff05faff4c0`:

```
ĐÚNG   (3 bit): index = (proc_ro & 0x7000000000) >> 36 = 6     → root+0x30   = 0xfffffff05faff4f0  (trong root)
SAI    (11 bit): index = (proc_ro >> 36) & 0x7FF        = 2046  → root+0x3ff0 → offset 0x74b0       (ngoài trang)
```

## 4. Những gì các đợt trước làm ĐÚNG (giữ nguyên, không phá)

- **Đợt 48 — bias**: `ttep = ml_static_vtop(tte)` giữ nguyên offset trang, nên `tte − ttep` vẫn là
  bias thẳng hàng trang dù root nằm giữa trang. Log 49 cho `0xffffffe84e000000` — **đúng**.
  Kết luận "sub-page root là hợp lệ" của đợt 48 cũng đúng; đợt 48 chỉ thiếu bước hỏi *vì sao* nó
  sub-page, và chính câu hỏi đó mới dẫn tới độ rộng index.
- **Đợt 49 — queue head**: máy xác nhận `0xfffffff018c0c4f8 is the tasks QUEUE HEAD … Wrapping to
  the FIRST task` → 566 task được thăm thay vì dừng ngay. Hoạt động đúng như thiết kế.
- **Đợt 49 — MAC slot**: `~0ULL` = trống, element 32 byte ⇒ 3 slot. Không liên quan lỗi này.

## 5. Đã sửa gì

1. **`KernelApertureWalkGeometry`** thành khái niệm hạng nhất: `rootLevel`, `levelShifts`,
   `indexMasks`, `rootSize`. Hai ứng viên `subPageL1-16k` và `fullL1-16k`; **không giả định cái nào**,
   phép proof backref quyết định — đúng nguyên tắc đã dùng cho bias.
2. **Hai phép kiểm 0-read** trong walk, chạy trước khi đọc bất kỳ entry nào:
   - offset trang của root phải là bội số của `rootSize` (`pmap_tt1_allocate`);
   - index tại root không được đọc vượt trang (bất biến thứ nhất hàm ý điều này; giữ cả hai để
     không bất biến nào âm thầm biến mất khi refactor sau).
3. **Writer dùng đúng geometry đã tạo ra proof** (`finding.geometry`), không tự chọn lại.
4. **Log hình học**: một dòng/lần chạy, thuần số học, nói rõ geometry nào dùng được root này.
5. **`finding.geometry`** được ghi lại và in ra, để log máy tự khai nó đã dịch bằng hình học nào.

## 6. ĐÃ KIỂM CHỨNG — kiểm thử trong môi trường này

- `swift test`: **700 test, 0 fail** (nền 689 + 11 test mới).
- `scripts/kernel-exploit-check.py`: **608 check, ALL CHECKS PASSED**.
- `scripts/app-bridge-typecheck.py`: OK (51 file ForkKit + Controller).
- `scripts/pbxproj-fork-files.py`: 110 file (đã checkout lại để tránh nhiễu dòng trắng).

**Audit non-vacuity** — bơm lại từng lỗi, đo số test đỏ, rồi khôi phục:

| Lỗi bơm vào | Số test đỏ |
|---|---|
| F1: mask L1 về `0x7FF` (**đúng lỗi đợt 49**) | **1724** |
| F2: nới guard biên trang root | 3 |
| F3: `rootLevel = 0` (nhầm L0) | 23 |
| F4: writer phớt lờ geometry đã proof | 3 |
| F5: bỏ bất biến bội số `rootSize` | 5 |
| Khôi phục | **0** |

## 7. Bài học sâu nhất của đợt này

**689 test xanh suốt nhiều đợt mà vẫn sai**, vì các "device world" giả trong test được dựng bằng
**chính giả định sai** của code (`(va >> 36) & 0x7FF`, root L0). Test chỉ chứng minh code đồng ý
với chính nó. Đợt 50 đã dựng lại các world đó **từ nguồn** (`proc_reg.h:1203`, `pmap.c:250`) và
ghim thẳng các con số máy đo được. Từ nay một world giả phải trích được file:dòng, không được
suy ra từ code đang được kiểm thử.

## 8. SUY LUẬN CÓ CƠ SỞ — dự đoán kiểm chứng được trên máy

Bản 50 khi chạy sẽ in, trước cả khi đọc bảng trang:

```
geometry subPageL1-16k: root L1 index 6 → root+0x30 — inside the root's page;
    64-byte root allocation matches the page offset
geometry fullL1-16k: root L1 index 2046 → root+0x3ff0 — PAST the root's page, unusable;
    16384-byte root allocation does NOT divide the page offset
```

và walk sẽ đi tiếp tới **L2/L3** thay vì chết ở L1. Nếu nó vẫn dừng, điểm dừng sẽ là L2 hoặc L3
với một descriptor thật — tức blocker kế tiếp (nếu có) nằm ở mask PA hoặc bias, **không còn** ở
hình học. Đây là dự đoán có thể bác bỏ, không phải lời hứa.

## 9. GIẢ ĐỊNH / còn nợ — chưa kiểm chứng

- **Chưa chạy trên iOS.** Mọi kết quả trên là Linux + nguồn XNU. CI xanh cũng không phải máy thật.
- `task.map = 0x28` / `vm_map.pmap = 0x40` **vẫn chưa có bằng chứng độc lập** (log 49: 0 independent).
  Chúng chỉ được xác nhận gián tiếp nếu một walk hoàn tất và proof backref khớp.
- **Sandbox chưa thoát.** `sandboxSlot` vẫn `nil`; s1 mới là *ứng viên* (trống ở pid 680/624/346),
  chưa xác nhận. Bước ghi sandbox vẫn bị bỏ qua đúng như thiết kế.
- Survey vẫn `maxProcs 160 / readBudget 2048`, chưa chạm pid 0/1.
- Vẫn còn bug in nguyên văn `pid=\(verifiedPid)` trong log resolver.
- Chưa động tới `cr_label` swap (rủi ro ucred dùng chung + AMFI).

## 10. Sự cố môi trường trong đợt này

Snapshot workspace đã làm mất `.git`, `.github` và toolchain Swift (nằm trong vùng bị loại trừ).
Đã khôi phục: cài lại Swift 6.0.3, clone lại repo (public) ở đúng HEAD `3f43fa2` rồi phục hồi
`.git` + `.github`. Mã nguồn và tài liệu không mất mát gì.

---

**Tóm lại**: đợt 50 không thêm một lớp vá nào lên trên. Nó sửa chính con số sai đã khiến bốn đợt
trước đọc nhầm bộ nhớ, và bổ sung hai bất biến lấy từ nguồn để lỗi loại này không thể lặng lẽ
quay lại. Việc thoát sandbox vẫn **chưa** đạt, và chưa được tuyên bố là đạt.

---

## 11. Phụ lục CI — đợt 50

Commit **`5e5a420`** đẩy lên `main` (`3f43fa2..5e5a420`). Run **47110041667**:

| Job | Kết quả |
|---|---|
| ForkKit tests (Linux) — swift test, bridge type-check, kernel C safety, contract audit | **success** |
| iOS build (AltStore target, iOS Simulator, no signing) | **success** |
| TrollStore .ipa (device, unsigned) | **success** (sau khi chạy lại) |

Artifact: `AltStore-trollstore-ipa` **51.3 MiB**.

**Sự cố và phân tích (không phải lỗi biên dịch).** Ở attempt 1, job .ipa bị `cancelled` đúng
15 phút sau khi vào hàng (13:05:30 → 13:20:31) và **không có step nào chạy**. Đã loại trừ:
- không phải lỗi code — hai job kia xanh, kể cả job iOS build vốn fail ở đợt 49;
- không phải `concurrency.cancel-in-progress` — không có run nào mới hơn cho cùng ref;
- không có bước nào được thực thi ⇒ job chưa từng nhận runner.

Kết luận: **hết runner macOS**, hạ tầng GitHub Actions. Xử lý bằng `rerun-failed-jobs` (HTTP 201),
attempt 2 nhận runner và xanh cả ba job. Không sửa code để "chữa" một sự cố hạ tầng.

**Nhắc lại**: CI xanh **không** đồng nghĩa đã chạy trên máy thật. Bản 50 vẫn **chưa** được test
trên iOS; dự đoán ở mục 8 là thứ cần log máy kế tiếp xác nhận hoặc bác bỏ.

## 12. Khuyến nghị bảo mật

PAT dùng để push đợt này đã xuất hiện trong hội thoại. Nên **thu hồi** nó và tạo token mới với
phạm vi tối thiểu (`repo`), hoặc chuyển sang deploy key / fine-grained token chỉ cho một repo.
