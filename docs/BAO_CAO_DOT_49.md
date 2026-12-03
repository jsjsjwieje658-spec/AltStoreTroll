# Đợt 49 — Vì sao walk không tới được kernel_task, và vì sao "slot 3" là ảo

**Ngày**: 2026-12-01 · **Máy**: iPhone10,5 / iOS 16.7.16 / 20H392 · **Log**: bản 48

---

## 1. Log mới xác nhận đợt 48 ĐÚNG

| Việc | Bằng chứng trong log |
|---|---|
| Chấp nhận root sub-page | `root table sits at page offset 0x1e40 — a SUB-PAGE root allocation ... which is valid` |
| Bias đúng | `tte=0xfffffff058929e40, ttep=0x80a929e40 → candidate bias 0xffffffe84e000000` |
| Survey hết cảnh 0/24 | **`160/160 processes identified (160 via l_owner == 0, the credential path)`** |
| Offset `cr_label` chốt | `offset hits candidate[0]:160` ⇒ **`+0x78` đúng trên build này** |

Vậy hai fix đợt 48 đã chạy đúng trên máy thật. Phần còn lại mắc **ba lỗi khác**, đều là phép kiểm/đếm sai của tôi.

---

## 2. Gốc rễ A — `tasks` là queue có **sentinel**, không phải danh sách task thuần

### Log nói gì

```
bias: testing candidate 0xffffffe84e000000 ... against the backref proof
bias: ... structurally plausible bias but no proof
reads: 389 performed, 0 refused (budget 2048); nothing written
```

Bias đúng, nhưng **không có root nào dịch được `proc_ro`**. Chỉ `kernel_pmap` mới ánh xạ địa chỉ kernel; root của pmap người dùng bị zero ở vùng kernel.

### Vì sao không tới được kernel_task (ĐÃ KIỂM CHỨNG trên source)

- **`osfmk/kern/queue.h:752-767`** — `queue_enter`: `(elt)->field.next = head;` và `(head)->prev = elt;`
  ⇒ phần tử **cuối cùng** trỏ `.next` về **chính queue head**, không về task khác.
- **`queue.h:201-204`** — `struct queue_entry { next@0x00, prev@0x08 }`; `queue_head_t` chính là struct này, đứng **độc lập** trong kernel image.
- **`task.c:1808`** — `queue_enter(&tasks, new_task, task_t, tasks)`.
- **`task.c:1005-1010`** — `kernel_task` được tạo **ĐẦU TIÊN**, nên nó nằm ở đầu queue.

### Số học trên đúng máy này

| | |
|---|---|
| `selfTask` | `0xffffffe33cea0518` |
| `kernel_base` (vùng chứa `&tasks`) | `0xfffffff016714000` |
| khoảng cách | **`0xcd9873ae8`** ≈ 51 GiB |
| `zoneWindow` đợt 48 dùng | `0x800000000` = 32 GiB |

⇒ sentinel **nằm ngoài cửa sổ**, nên `isZoneObject(next, near: selfTask)` **từ chối** và `break`. Walk dừng lại, **không bao giờ thăm kernel_task**. Đúng con số 389 reads rồi thất bại.

### Đã sửa

- `advanceTask(...)`: khi `next` ra ngoài vùng zone, kiểm **`head.prev == task vừa đến từ`** (`queue.h:767`). Chỉ khi khớp mới lấy `head.next` làm task đầu tiên. Sai một chữ là vẫn dừng — **không nới lỏng**, chỉ đọc đúng cấu trúc.
- `discoverTasksOffsets` cũng nhận sentinel, **cùng sức mạnh back-reference**.
- `maxTasks` 48 → **512** (máy có ~200 task), `readBudget` 2048 → **4096**.
- **Lỗi tôi tự bắt khi viết test**: ban đầu tôi đọc `head.prev` tại `next + tasksOff + 8`. Sai — head là struct độc lập, phải là `next + 8`. Đã sửa và có test riêng ghim lại.

### Chẩn đoán (hai đợt trước đều "did not prove" mà không nói gì)

`KernelAperturePageWalk.walk(...)` trả về **cấp dừng lại + descriptor + lý do**; `pagePA` **delegate** sang nó nên đường ghi và probe không thể lệch nhau. Log giờ có `QUEUE HEAD`, `N task(s) visited`, `deepest translation reached L…`, `Furthest attempt …`.

---

## 3. Gốc rễ B — `0xffffffffffffffff` là slot **TRỐNG**, không phải "set"

- **`security/mac_label.c:43`** — `#define MAC_LABEL_NULL_SLOT (void *)~0ULL`
- **`mac_label.c:184`** — `mac_label_slot_decode`: `(p == NULL_SLOT) ? 0 : p`

Tôi đếm `ptr != 0` là "set" ⇒ báo **slot 2 "set everywhere"** trong khi nó **trống ở mọi tiến trình**. Đã sửa: cả `0` và `~0ULL` đều là trống, và log ghi rõ `empty(NULL_SLOT)`.

---

## 4. Gốc rễ C — "slot 3" **không tồn tại**: nó là `l_owner` của phần tử kế tiếp

Từ chính log máy, các label liền kề:

```
pid 568 → 0xffffffe125fc1440
pid 576 → 0xffffffe125fc1460     cách 0x20
pid 626 → 0xffffffe125e0e700
pid 624 → 0xffffffe125e0e720     cách 0x20
pid 627 → 0xffffffe125e0e740     cách 0x20
```

**Mọi** khoảng cách đều là bội số của `0x20`, **không** phải `0x28`. Vậy `sizeof(struct label) = 32 = 8 + 3×8` ⇒ **`MAC_MAX_SLOTS = 3`** (`_label.h:70-84`, `CONFIG_VNGUARD` tắt trên build này).

⇒ Slot 3 (offset `0x20`) đọc **sang phần tử kế tiếp**, đúng bằng trường `l_owner` của nó. Đó là lý do "s3" trông như con trỏ vùng proc (`0xffffffe33…`) và "vary". **Ứng viên Sandbox slot 3 của đợt 47b/48 là ảo — sai hai lần chồng nhau.**

Đã sửa: suy `sizeof(label)` từ **khoảng cách thật** giữa các label, chỉ đếm slot nằm trong phần tử, và **báo rõ** slot nào bị loại vì ngoài biên. Chỉ nhận kích thước khi thấy **hai phần tử liền kề** đúng khoảng đó; không đủ bằng chứng thì nói **"NOT determined"** thay vì đoán.

---

## 5. Vậy slot Sandbox thật là gì? (SUY LUẬN CÓ CƠ SỞ — chưa xác nhận)

Đọc lại 160 tiến trình với hai fix B/C:

| Slot | Giá trị trên máy | Kết luận |
|---|---|---|
| **s0** | luôn là con trỏ `0xffffffe50be4xxxx` | set ở mọi tiến trình → giống **AMFI** |
| **s1** | con trỏ `0xffffffe1729fxxxx`, **trống ở pid 680, 624, 346** | **VARIES → ứng viên Sandbox** |
| **s2** | `~0ULL` ở **mọi** tiến trình | trống khắp nơi → không dùng cho cred |
| ~~s3~~ | ngoài struct | **đã loại** |

Ứng viên chuyển từ **slot 3 (ảo)** sang **slot 1 (có thật)**.

**Vẫn chưa chốt.** Sandbox và AMFI đều là kext đóng, không có source công khai gán chỉ số slot. Nên bản này mang về **bằng chứng quyết định**: với mỗi slot trống ở một số tiến trình, controller phân giải **tên tiến trình ở userspace** bằng `proc_name` (libproc — **không đọc kernel, không ghi gì**), kèm pid của chính app để đối chiếu. Nếu pid 680/624/346 là những tiến trình **không bị Sandbox giam**, slot 1 được xác nhận bằng bằng chứng, không phải đoán.

`sandboxSlot` vẫn `nil`, bước sandbox vẫn `skipped`.

---

## 6. ĐÃ KIỂM CHỨNG (trong môi trường Linux này)

| Hạng mục | Kết quả |
|---|---|
| `swift test` | **689 test, 0 fail** |
| `kernel-exploit-check.py` | **581 ok**, ALL CHECKS PASSED |
| `pbxproj-fork-files.py` | 110 file |
| `app-bridge-typecheck.py` | OK (có stub `proc_name` mới, đối chiếu chữ ký thật) |

Test mới dựng **đúng topology máy**: task của ta là task mới nhất, `.next` = queue head trong kernel image, `head.prev` = ta, `head.next` = kernel_task. Có test end-to-end: proof → `cs_flags` written → `cr_uid` written → **uid 0** đọc lại qua zone VA, **không ghi zone VA nào**.

### Audit non-vacuity

| Lỗi tiêm lại | Test đỏ |
|---|---|
| Bỏ wrap sentinel (dùng lại cửa zone cũ) | **3** |
| Đọc `head.prev` tại `tasksOff+8` (lỗi tôi tự bắt) | **2** |
| Coi `~0ULL` là "set" | **7** |
| Bỏ phát hiện số slot thật, đếm cả slot ngoài biên | **6** |
| Hoàn nguyên | **689 / 0** |

---

## 7. GIẢ ĐỊNH / còn nợ

- **Chưa test trên iOS.** Môi trường này là Linux, không Xcode. **CI xanh ≠ máy thật.**
- Source đối chiếu **8796.141.3**; máy chạy **8796.142.1.703.8**. Các bất biến dùng (queue sentinel, `MAC_LABEL_NULL_SLOT`, layout `struct label`) là cấu trúc, nhưng vẫn là suy luận cho tới khi log máy xác nhận.
- **Slot Sandbox chưa xác nhận** ⇒ chưa thoát sandbox. Bản này nhắm tới việc **chốt được nó ở lượt tới**.
- Chưa rõ vì sao `pid ≤ 1` không được thăm (survey đi 160 proc rồi chạm trần). Tương quan pid vì thế báo **"correlation unavailable"** — trung thực, không giả vờ có kết quả.

---

## 8. Lượt máy tới: ba dòng quyết định

1. `walk: 0x… is the tasks QUEUE HEAD … Wrapping to the FIRST task 0x…` rồi `PROVEN` → aperture mở.
2. `p_csflags … both addresses read back the new value` và `cr_uid` → uid 0.
3. `survey: sizeof(label)=32B … 3 real slots` + `slot 1 is EMPTY for pid(s) …` + `MAC slot naming evidence … 680=… 624=… 346=…` → chốt slot Sandbox.

Nếu vẫn chưa proof, dòng `deepest translation reached L… / Furthest attempt … entry 0x…` sẽ nói **chính xác** walk chết ở cấp nào, descriptor nào — đủ để sửa tiếp mà không đoán.

---

## 9. Phụ lục 49b — CI đỏ một lần, và cách sửa

Run **47074302144** đỏ ở bước *Build AltStore (iOS Simulator, no signing)*:

```
KernelExploitController.swift:1036:21: error: cannot find 'proc_name' in scope
```

**Phân tích trước khi sửa**: `libproc.h` **không có trong iPhoneOS SDK**, và overlay Darwin của Swift cũng **không** phơi `proc_name`. Đáng chú ý: chính bridging header của repo đã ghi chú khoảng trống SDK này từ trước, và đã giải quyết đúng vấn đề đó cho `proc_pidpath` bằng `ALTProcPidPath` → `dlsym(RTLD_DEFAULT, ...)`.

**Cách sửa**: thêm `ALTProcName` **theo đúng pattern có sẵn** trong cùng header, controller gọi nó. Không đổi hành vi: vẫn tra tên ở userspace, không đọc kernel, không ghi; thiếu symbol thì trả `?` chứ không làm hỏng lượt chạy.

Stub cho Linux type-check được đổi sang **chữ ký C thật** (pid, buffer, size, out errno) để phép kiểm vẫn nói lên điều gì đó về call site. Helper được biên dịch riêng với `-Wall -Wextra -Werror` và chạy thử trên Linux — nơi `dlsym` trả NULL một cách hợp lệ: nó trả `-1` **không crash**, đúng nhánh dự phòng.

**Kết quả**: commit `8b16cbe`, run **47075683060** — **3/3 success** (iOS build ✓, ForkKit tests ✓, TrollStore .ipa ✓).

> Bài học ghi lại: một API "hiển nhiên có trên Darwin" vẫn có thể không tồn tại trong module Swift. Lần sau, với API libproc, đi thẳng qua bridging header + `dlsym` như repo đã làm.
