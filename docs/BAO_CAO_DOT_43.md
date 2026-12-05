# Báo cáo đợt 43 — Ca `X == X` thứ ba, và hai prior Swift sai mà source xử được

Ngày: 2026-12-02 (theo timestamp CI). Commit **`f7842a1`**, trên `d74b1a1`; đã push, CI
**xanh 3/3 ở attempt 2** (attempt 1 hết runner macOS — xem F.2).
Loại việc: **audit lại một phát biểu nợ của chính mình** — và phát biểu đó sai, nhưng theo
cách ngược lại với dự đoán: nó vừa **ghi quá rộng**, vừa **che hai lỗi thật**.
Nguồn: `ClearSword/kmem.c`, `utils.c`, `KernelApertureProbe.swift`, và 7 header XNU
`xnu-8796.141.3` tải mới trong đợt này.

---

## A. Vì sao có đợt này

Đợt 42 để lại một dòng nợ: *"Ba offset aperture chưa đo trên `8796.142.1` (`task.tasks`,
`task.map`, `vm_map.pmap`)."* Nguyên tắc 5 buộc tôi audit lại chính dòng đó. Nghi vấn đầu
tiên rất đơn giản: **log máy có `self_pmap = 0xffffffdfeab8fa10` khác 0**, vậy engine đã
đọc `task.map` và `map.pmap` thành công rồi — sao lại gọi là "chưa đo"?

Đi kiểm tra nghi vấn đó thì tìm ra hai thứ nặng hơn cả dòng nợ sai.

---

## B. Phát hiện 1 — ca `X == X` thứ ba, chỗ đợt 42 quét thiếu

Chuỗi trong engine (`kmem.c:61–76`, `utils.c:70`):

```
pmap_from_task(task):
    task_map = early_kread64(task + g_ctx.offsets.task_map)   // task_map = 0x28
    pmap     = early_kread64(task_map + 0x40)                 // 0x40 HARDCODE
    return pmap                                               // → self_pmap
```

Còn `discoverMapOffsets()` trong Swift chấp nhận một cặp `(mapOff, pmapOff)` khi:

```swift
guard let map  = read64(cfg.selfTask + mapOff), … else { continue }
guard let pmap = read64(map + pmapOff), pmap == cfg.selfPmap else { continue }
```

**`cfg.selfPmap` chính là giá trị engine đọc ra qua `(0x28, 0x40)`.** Cặp đó nằm trong tập
ứng viên (prior `task.map` 0x28, prior `vm_map.pmap` 0x20, `searchRadius` 0x80, bước 8 ⇒
0x40 là ứng viên thứ 8). Vậy cặp `(0x28, 0x40)` **được bảo đảm khớp, không thể trượt**.
Đọc lại nó rồi so với chính nó là `X == X` — đúng lớp lỗi `pr_task` của đợt 41.

Hệ quả kéo theo: `guard !mapPairs.isEmpty` gần như **không bao giờ cháy**, nên câu
"task.map / vm_map.pmap could not be verified" trong log tạo cảm giác có một bước kiểm
đã vượt qua, trong khi bước đó không kiểm gì.

Đợt 42 đã quét ba phép kiểm nhưng **dừng ở tầng chấp nhận giá trị**, không xuống tầng
**khám phá offset**. Đó là chỗ lọt.

### Fake kernel cũng che lỗi này

`FakeApertureKernel.populate()` cấy `selfPmap` tại `map + 0x20` — tức một thế giới mà
engine **không thể** tạo ra `selfPmap` bằng đường của nó. nên 30 test cũ chạy xanh mà
không hề chạm ca vòng tròn. Đây là lý do 602/0 không phải bằng chứng cho tính đúng.

---

## C. Phát hiện 2 — hai prior Swift SAI, và source xử được dứt điểm

Trong cây có một mâu thuẫn nằm im: Swift nói `vm_map.pmap = 0x20`, engine đọc `0x40`.
**Hai giá trị không thể cùng đúng.** Thay vì chọn theo đa số, tôi tải header thật và tính
layout (release: `DEVELOPMENT`/`DEBUG` và `OS_REFCNT_DEBUG` tắt).

### `struct _vm_map` → `pmap`

| Thành phần | Kích thước | Offset | Nguồn |
|---|---|---|---|
| `lck_rw_t lock` | 16 | 0x00 | `lock_rw.h:61–67` (ghi rõ *arm64: 16*) |
| `hdr.links` | 32 | 0x10 | `vm_map_store.h:71–76` (4 × 8) |
| `hdr.nentries` | 4 | 0x30 | `vm_map_store.h:91` |
| `hdr.page_shift` | 2 | 0x34 | `vm_map_store.h:92` |
| `hdr.entries_pageable:1 + __padding:15` | 2 | 0x36 | `vm_map_store.h:93–94` |
| `hdr.rb_head_store` | 8 | 0x38 | `vm_map_store.h:95–97`; `VM_MAP_STORE_USE_RB` **bật mặc định** (:32–33), `RB_HEAD` = 1 con trỏ |
| **`pmap`** | 8 | **0x40** | `vm_map.h:491` |

⇒ **engine đúng (0x40), prior Swift sai (0x20).**

### `struct task` → `map`, `tasks`

| Thành phần | Kích thước | Offset | Nguồn |
|---|---|---|---|
| `lck_mtx_t lock` | 16 | 0x00 | `lock_mtx.h:69–74` (4 + 4 + union 8) |
| `os_refcnt_t ref_count` | 4 | 0x10 | `refcnt_internal.h:4–9` (release) |
| 4 × `bool` | 4 | 0x14 | `task.h:173–176` |
| `uint32 vtimers` | 4 | 0x18 | `task.h:179` |
| `uint32 loadTag` | 4 | 0x1c | `task.h:180` |
| `uint64 task_uniqueid` | 8 | 0x20 | `task.h:183` |
| **`vm_map_t map`** | 8 | **0x28** | `task.h:186` |
| **`queue_chain_t tasks`** | 16 | **0x30** | `task.h:187`, `queue.h:201–208` |

⇒ `task.map = 0x28` **khớp engine**; `map` và `tasks` **liền kề** nên `tasks = map + 8 = 0x30`,
**prior 0x38 sai 8 byte**. Bất biến liền kề này còn mạnh hơn một con số: nó đúng bất kể
kích thước các khoá phía trước.

### Mức kiểm chứng

- **ĐÃ KIỂM CHỨNG**: số học layout từ header `xnu-8796.141.3` (7 file tải trong đợt, lưu ở
  `research/xnu/`); engine đọc `task_map` rồi `+0x40` trong `kmem.c`; log máy có `self_pmap ≠ 0`.
- **SUY LUẬN CÓ CƠ SỞ**: layout này áp cho nhánh máy `8796.142.1.703.8` (không công bố) và
  cho build release của Apple. Cùng nhánh 8796, nhưng **chưa đo trực tiếp**.
- **GIẢ ĐỊNH**: không thêm giả định mới.

---

## D. Đính chính nợ đợt 42

Phát biểu cũ "ba offset chưa đo" **ghi quá rộng**. Sự thật phân tầng:

| Offset | Trạng thái thật |
|---|---|
| `task.map` 0x28 | **Engine ĐÃ đọc thành công trên máy** (`self_pmap ≠ 0`, và `pmap_from_task` chỉ trả giá trị sau khi **cả hai** phép đọc vượt `ke_kaddr_plausible`). Nay khớp thêm layout source. |
| `vm_map.pmap` 0x40 | Như trên. Prior Swift 0x20 chưa từng được máy xác nhận — và nay biết là sai. |
| `task.tasks` 0x30 | **Chưa phép đọc nào chạm tới**: engine không dùng, probe aperture OFF. Chỉ có source. |

Đã sửa §H báo cáo 42 ngay trong commit `f7842a1` (gạch ngang phát biểu cũ + giải thích),
không xoá im lặng.

**Cẩn thận về mức bằng chứng**: "engine đọc thành công" nghĩa là chuỗi cho ra một con trỏ
kernel hợp lệ, **không** tự nó chứng minh đó đúng field. Cái nâng nó lên thành kết luận
layout chính là phần C, không phải cái log.

---

## E. Đã sửa gì

1. **`KernelApertureConfig`** thêm `selfPmapSourceTaskMap` (0x28) và
   `selfPmapSourceVmMapPmap` (0x40): mô tả **đường engine thật sự đọc**, lấy từ C.
2. **`discoverMapOffsets()`** phân loại từng cặp khớp: độc lập hay là đọc lại đường engine;
   log ghi rõ `N independent, M re-read`, và khi **không có** cặp độc lập nào thì nói thẳng
   *"produced NO independent evidence"*.
3. **Ưu tiên cặp độc lập**: partition (không `sort`, để thứ tự xác định) đưa cặp độc lập lên
   trước, nên offset báo cáo trong finding mang bằng chứng thật khi có.
4. **`KernelApertureFinding.mapOffsetsIndependent`** + evidence
   `"yes"` / `"no (the engine's own path)"`, tính từ cặp **thực sự dùng**.
5. **Hai prior sửa về giá trị source**: `priorVmMapPmap` 0x20 → **0x40**, `priorTaskTasks`
   0x38 → **0x30**, kèm toàn bộ phép tính trong comment.
6. **Nhánh phòng lệch**: nếu caller khai một đường engine khác prior, log ghi `DIVERGENT`.
7. **`kmem.c`**: chỉ thêm comment dẫn phép tính 0x40 (7 dòng, **không đổi hành vi**) để
   người sau không "sửa cho khớp" sang 0x20.
8. **`check_round43()`**: **29 assert**, đọc **cả C lẫn Swift**, gồm kiểm bất biến liền kề
   `tasks == map + 8`, đối chiếu prior với hardcode của C, và khoá việc đính chính phải
   có mặt ở báo cáo đã **đưa ra** tuyên bố sai (39), không chỉ ở báo cáo nhắc lại (42).
9. **Đính chính lan truyền**: báo cáo **39** (banner + dòng bảng mục B + nợ G.1), **38**,
   **40**, **41** (các dòng nợ) — gạch ngang phát biểu cũ, không xoá im lặng.

Diff: **5 file, +336/−11**.

### Phân biệt hai loại "bằng chứng" trong probe

`mapOffsetsIndependent = false` **không** làm yếu bằng chứng aperture. Bằng chứng alias
(`aliasWord == zoneWord` qua hai địa chỉ khác nhau, alias sinh từ page-table walk) vẫn độc
 lập như đợt 42 kết luận. Cờ mới chỉ nói: **riêng bước khám phá offset** không đóng góp gì.

---

## F. Kiểm chứng

- `swift test`: **610/0** (602 + 8 test mới; riêng aperture **38 test**).
- Audit tĩnh: **ALL PASSED — 363 ok** (`check_round43` góp **29**).
- Test C: physmap **122/0**, kaddr **49/0**, math **41/0**.
- `pbxproj-fork-files.py`: **108** file fork; `app-bridge-typecheck.py`: **OK** (49 ForkKit
  + Controller). Dòng trắng thừa do script sinh ra trong `project.pbxproj` đã revert.

### F.1 Non-vacuity — cả hai tầng đều bắt

Chèn 4 lỗi (mỗi chuỗi `assert count == 1` **trước khi** ghi — bài học đợt 41):
prior về 0x20; `tasks` về 0x38; bỏ phân loại (`if true`); bỏ partition ưu tiên.
⇒ audit **4 CHECK FAILED đúng tên**:

```
FAIL priorVmMapPmap == 0x40 from the header layout (0x20 was wrong)
FAIL priorTaskTasks == task.map + 8: map and tasks are adjacent (0x38 was wrong)
FAIL discoverMapOffsets classifies each pair against the engine's own path
FAIL an independently corroborated pair is preferred over the guaranteed re-read
```

Lần chạy Swift với 4 lỗi đó **không ra kết quả test** (nhiều khả năng lỗi biên dịch do
`if true` / `out = out`) ⇒ **không dùng làm bằng chứng**. Tôi chèn lại **chỉ 2 lỗi giá trị
prior** (chắc chắn biên dịch được) ⇒ Swift **5 failures**, đúng
`testThePriorsMatchTheSourceDerivedLayout`. Vậy cả audit lẫn test đều không rỗng.
Restore ⇒ **363 ok**, **610/0**.

### F.2 CI

Run **46947335100** / `f7842a1`: **3/3 success ở attempt 2**. Artifact AltStore-trollstore-ipa **51.2 MiB**.

Diễn biến đầy đủ, kể cả phần lỗi của tôi:

1. Sau khi push, **không thấy run nào** cho `f7842a1` trong ~8 phút. Tôi kiểm `runs?head_sha=`
   (0 kết quả), workflow vẫn `active`, không có `paths` filter, commit message không có
   `[skip ci]`. Events API thì trả dữ liệu cũ (không có cả push đợt 41/42) ⇒ không dùng được.
2. Tôi `POST /dispatches` (**HTTP 204**) ⇒ run **46946565003** chạy. Job Linux **success**,
   job iOS build đang chạy thì **cancelled**.
3. Nguyên nhân **không phải hết runner**: run push **46947335100** xuất hiện lúc **19:06:01Z**,
   tức **trễ ~4 phút** so với dispatch (19:02:20Z). `concurrency.cancel-in-progress: true`
   theo nhóm `Build-refs/heads/main` ⇒ run push mới **huỷ run dispatch của tôi** lúc 19:06:29.
   **Tôi đã dispatch quá sớm và tự làm hỏng một lượt CI.**
4. Run push (chính danh) attempt 1: Linux **success**, iOS build **success**, job `.ipa`
   **queued 15 phút rồi cancelled, steps=0, runner rỗng** ⇒ run `failure`. Đây đúng khuôn mẫu
   **hết runner macOS** đã gặp 3 lần trước, **không phải lỗi code**.
5. `POST /rerun-failed-jobs` (**HTTP 201**), **không sửa code** ⇒ attempt 2 có runner
   `1000001168`, job `.ipa` chạy đủ 9 step ⇒ **success 3/3**.

**Bài học vận hành**: run-level API có thể trễ nhiều phút; đừng dispatch vội. Và vì
`cancel-in-progress` theo ref, **không push commit mới khi run đang chạy** — nó sẽ huỷ run đó.

**CI xanh không phải kết quả trên thiết bị.** Nó chứng minh code biên dịch và test logic
chạy đúng trên Linux/macOS runner; probe aperture vẫn OFF và **chưa chạy trên máy nào**.

---

## G. Không đổi

- **Đường ghi vẫn ĐÓNG**: `refused_read_only` + `KE_ERR_READONLY` (`post_exploit.c:123–126`),
  `hasPhysicalWrite: false`, không include `ke_physmap.h`. Audit khoá lại mỗi lần chạy.
- Aperture vẫn **opt-in OFF**; mọi thay đổi nằm trong nhánh chẩn đoán đang tắt.
- Kết luận đợt 40/41/42 giữ nguyên. Đợt 42 vẫn đúng: resolver độc lập vì hai anchor khác
  nhau. Đợt này **không** lật lại bảng đó, chỉ thêm một hàng ở tầng thấp hơn.
- Đếm read 7+7=14 của log máy và kết luận "chỉ `p_csflags` lệch" không bị ảnh hưởng.

---

## H. Còn nợ (đã viết lại cho đúng mức)

- **`task.tasks` = 0x30**: chỉ có source, **chưa phép đọc nào trên máy**. Đây là offset duy
  nhất trong ba cái còn thật sự "chưa đo".
- **Chưa log máy nào chạy probe aperture** (OFF) ⇒ toàn bộ chuỗi page-table, bias, alias
  vẫn **chờ đo**. Sửa prior đúng không thay thế được việc đo.
- Layout dẫn từ `8796.141.3`; nhánh máy `8796.142.1.703.8` không công bố ⇒ khác biệt nhỏ
  vẫn có thể tồn tại (mức: suy luận có cơ sở).
- `ke_kaddr.h` giữ `(address >> 40) == 0xFFFFFF` (A11-only) — hoãn có chủ ý.
- **Chưa có log máy nào chạy probe proc_ro** ⇒ kết luận `cs_flags` vẫn chờ đo.
- **Run-level API trễ tới ~4 phút** (F.2): push **có** trigger CI, chỉ hiện muộn. Tôi đã
  dispatch quá sớm và tự làm một run bị `cancel-in-progress` huỷ. Chưa rõ độ trễ này là
  nhất thời hay thường xuyên ⇒ các đợt sau **chờ đủ lâu trước khi dispatch**, và **không
  push khi run đang chạy**.

---

## I. Bài học

1. **Một dòng nợ sai cũng là một lỗi, và nó có thể che lỗi thật.** "Chưa đo cả ba" nghe
   khiêm tốn nên không ai nghi; chính nó làm tôi không đi đọc `pmap_from_task`, nơi có
   ca vòng tròn và hai prior sai.
2. **Quét theo câu hỏi phải quét hết các tầng.** Đợt 42 hỏi "phép chấp nhận giá trị này có
   vòng tròn không?" và trả lời cho ba chỗ — nhưng **bước khám phá offset** cũng là một
   phép chấp nhận, và nó bị bỏ qua vì nằm trong file khác, dưới một tầng.
3. **Test xanh không phải bằng chứng khi fake sai hình dạng.** Fake cấy `selfPmap` ở nơi
   engine không đọc ⇒ 30 test không thể thấy lỗi. Fake phải mô phỏng **đường thật**, không
   chỉ một thế giới nhất quán nội bộ.
4. **Khi hai nguồn trong cùng cây đánh nhau, đừng chọn theo đa số — tính từ source.**
   0x20 vs 0x40 nằm im nhiều đợt; bảy header tải về xử dứt điểm trong một buổi, và còn
   lòi ra prior thứ hai sai nhờ bất biến liền kề.
5. **Non-vacuity phải kiểm ở đúng tầng mình tuyên bố.** Lần chèn 4 lỗi làm hỏng biên dịch;
   nếu tôi ghi "Swift test cũng bắt được" thì đã là một tuyên bố khống. Phải chèn lại
   loại lỗi biên dịch được rồi mới kết luận.
