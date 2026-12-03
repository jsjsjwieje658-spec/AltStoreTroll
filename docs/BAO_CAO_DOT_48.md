# Đợt 48 — Sửa cốt lõi: vì sao vẫn chưa thoát sandbox

**Ngày**: 2026-12-01 · **Máy báo cáo**: iPhone10,5 (iPhone 8 Plus, A11) / iOS 16.7.16 / 20H392
**Kết luận ngắn**: hướng đi **không sai**. Hai thứ chặn đều là **phép kiểm sai trong repo này**, không phải giới hạn của thiết bị. Cả hai đã được sửa, và đều truy được về mã nguồn XNU.

---

## 1. Trả lời trực tiếp câu hỏi "hướng đi ngay từ đầu đã sai?"

Không. Bằng chứng: chính log máy của bản 47b cho thấy chuỗi resolver **VERIFIED**, kernel đọc/ghi **sống**, và cặp root của pmap **hợp lệ**. Cái chặn là hai điều kiện kiểm tra do tôi viết ra ở các đợt trước, cả hai đều **không đúng với XNU**. Khi bãi bỏ chúng, đường ghi vật lý chạy được **trên đúng các con số của máy** (kiểm chứng bằng test, mục 5).

Điều đáng nói: đây là lỗi **của tôi**, lặp hai đợt. Đợt 47 tôi đã ghi trong báo cáo rằng có "mâu thuẫn giữa source và máy" về offset `map+0x40`. **Mâu thuẫn đó là giả** — nó do phép kiểm alignment sai tạo ra. Offset `0x40` trong source **đúng**, và máy xác nhận điều đó.

---

## 2. Gốc rễ thứ nhất — bảng dịch gốc (root table) được cấp phát NHỎ HƠN một trang

### Log máy nói gì

```
tte  = 0xfffffff05892a340
ttep = 0x80a92a340
"not an aligned root pair"  → probe dừng → credential write bị từ chối
```

### Số học của cặp đó

| Đại lượng | Giá trị |
|---|---|
| `tte & 0x3FFF` | `0x2340` |
| `ttep & 0x3FFF` | `0x2340` (khớp) |
| `tte − ttep` (bias) | **`0xffffffe84e000000`** |
| `bias & 0x3FFF` | `0` — thẳng hàng 16 KiB |
| `ttep + bias` | `= tte` — tức `phystokv(ttep) == tte` |

Một cặp (VA, PA) **hoàn hảo**. Chỉ có điều nó **không nằm ở đầu trang**.

### Vì sao XNU lại như vậy (ĐÃ KIỂM CHỨNG trên source)

`xnu-8796.141.3`:

- **`osfmk/arm64/pmap.c:2818`** — `pmap_root_alloc_size()` trả về
  `((index_mask >> shift) + 1) * sizeof(tt_entry_t)`, tức **có thể nhỏ hơn `PAGE_SIZE`**.
- **`pmap.c:2938`** — `p->tte = pmap_tt1_allocate(p, pmap_root_alloc_size(p), ...)`: root được cấp theo kích thước đó, không phải cả trang.
- **`pmap.c:2947`** — `p->ttep = ml_static_vtop((vm_offset_t)p->tte)`: PA suy **từ chính VA đó**.
- **`pmap.c:3486`** — `pmap_tt_allocate` chia một trang thành nhiều bảng con qua `pmap->tt_entry_free`, nên bảng dịch **nằm giữa trang là chuyện bình thường**.
- **`arm_vm_init.c:370`** (`phystokv`) và **`:411`** (`ml_static_vtop`) — hai hàm đi qua **cùng** `ptov_table` / `gPhysBase` / `gVirtBase`, là nghịch đảo của nhau.

⇒ Bất biến đúng nằm ở **HIỆU** (`tte − ttep` phải thẳng hàng trang), **không** ở từng địa chỉ. Đợt 47 đòi cả hai thẳng hàng trang, nên đã **loại oan một cặp hợp lệ** và vứt bias thật.

### Đã sửa

`KernelApertureProbe.swift`, `biasFromPmap`: bỏ điều kiện thẳng hàng từng địa chỉ; giữ `isKernelVA(tte)`, `ttep != 0`, `tte > ttep`, và **`bias & pageMask == 0`**. Khi root nằm giữa trang, log **nói rõ** đó là cấp phát sub-page hợp lệ (kèm trích dẫn source), thay vì im lặng chấp nhận.

---

## 3. Gốc rễ thứ hai, sâu hơn — bias bị **chốt trước khi chứng minh**

Đây là lỗi kiến trúc mà việc nới alignment ở mục 2 **lộ ra**: một cặp con trỏ **không liên quan** cũng có thể có hiệu thẳng hàng trang. Bộ test của tôi có sẵn đúng cái bẫy đó (`0xffffffe198600111 / 0x811000111`).

Đợt 47: `calibrateBias()` trả về bias **đầu tiên hợp cấu trúc** rồi cả lượt chạy dùng nó. Nếu bias đó sai, toàn bộ lượt chạy đi chứng minh một thứ không tồn tại — và cặp thật không bao giờ được thử.

### Đã sửa: cấu trúc chỉ **lọc**, chứng minh mới **chọn**

- Thêm `BiasCandidate`; `engineBiasCandidate()` và `gridBiasCandidates()` **liệt kê** giả thuyết (khử trùng lặp theo bias).
- `run()` chạy `candidateLoop`: mỗi ứng viên được đưa tới **proof backref** (dịch `proc_ro` qua bảng trang thật, đọc lại `self_proc` tại alias). Ứng viên đầu tiên **chứng minh được** mới thắng, và log ghi `CONFIRMED`.
- Ứng viên của engine vẫn thử trước (rẻ, và đúng trên phần lớn build); lưới 9×9 **chỉ** chạy khi giả thuyết đó không chứng minh được — máy khỏe không tốn thêm lượt đọc nào.
- `lowglo` bất đồng thì **loại ứng viên đó**, không hủy cả lượt chạy.

---

## 4. Gốc rễ thứ ba — MAC survey 0/24: credential label **không có owner**

Đợt 47b đòi `l_owner == &ucred.cr_label`, viện dẫn `mac_label.c:169`. Bất biến đó thuộc về label **có owner**, mà credential **không phải loại đó**:

- **`security/mac_process.c:94`** — `mac_cred_label_alloc()` gọi `mac_labelzone_alloc(MAC_WAITOK)`.
- **`security/mac_label.c:74`** — `mac_labelzone_alloc` → `zalloc_ro_update_elem(..., &empty_label)`.
- **`mac_label.c:48`** — `empty_label` **không** khởi tạo `.l_owner` ⇒ **`l_owner == 0`**.
- **`mac_label.c:87`** — `mac_labelzone_alloc_for_owner` mới là hàm đặt `l_owner`, và `mac_cred_label_init` (`mac_process.c:107`) **không dùng nó**.

⇒ `l_owner == 0` là giá trị **ĐÚNG** của credential label. Đòi back-reference thì **không bao giờ** khớp — đó là lý do 0/24 trên một máy hoàn toàn bình thường, không phải "máy lạ".

### Đã sửa + tăng bằng chứng

- Chấp nhận **cả hai** dạng (`l_owner == 0` hoặc `== &cr_label`), và **ghi lại** dạng nào đã khớp (`ownerZero`).
- **`offsetHits`**: histogram theo offset ứng viên (`0x78 / 0x70 / 0x80`) — đây là thứ cho biết offset nào đúng trên build **không có symbol**.
- Con trỏ không hợp chuẩn (ví dụ PAC-signed trên arm64e) được **báo nguyên văn**, không tự ý cắt bit. `ucred.h:118` khai `cr_label` là `OS_PTRAUTH_SIGNED_PTR_AUTH_NULL`; **máy báo cáo là A11, không có PAC**, nên ở máy này giá trị lạ nghĩa là **offset sai**.
- **Tương quan theo pid** (`sandboxCandidatesByPid`): slot **trống ở mọi pid ≤ 1** (kernel_proc, launchd — không bị Sandbox giam) và **có giá trị ở app** là ứng viên Sandbox **mạnh hơn** tiêu chí "varies" cũ. Tầm quét mở rộng (`maxProcs 160`, `readBudget 2048`) để **thực sự chạm tới** pid 0/1; nếu không chạm tới, log nói rõ **"correlation unavailable"** thay vì trả về danh sách trống trông như "không có ứng viên".

**Vẫn không đoán slot**: `sandboxSlot` mặc định `nil`, bước sandbox vẫn `skipped`. Tương quan là **ứng viên**, không phải giấy phép ghi.

---

## 5. ĐÃ KIỂM CHỨNG (trong môi trường này)

| Hạng mục | Kết quả |
|---|---|
| `swift test` | **677 test, 0 fail** |
| `kernel-exploit-check.py` | **539 ok**, ALL CHECKS PASSED |
| `pbxproj-fork-files.py` | 110 file ForkKit được biên dịch |
| `app-bridge-typecheck.py` | OK (diagnostics + controller) |

### Test dùng ĐÚNG con số của máy

`Tests/ForkKitTests/KernelSubPageRootRegressionTests.swift` dựng lại thế giới máy thật: `tte/ttep` như log, root sub-page ở offset `0x2340`, root của kernel ở offset **khác** (`0x180`) để một lời giải "ăn may vì trùng offset" bị bắt.

Quan trọng nhất — **test end-to-end** `testTheDeviceBiasUnlocksThePhysicalWriteEndToEnd`:

- probe **proven**, bias đúng `0xffffffe84e000000`;
- `cs_flags` **written** qua alias đã chứng minh;
- `cr_uid` **written**, đọc lại qua **zone VA** cho thấy **uid = 0** và `cr_svuid = 0`;
- **không** địa chỉ zone VA nào bị ghi;
- sandbox vẫn **skipped** khi slot chưa verified;
- một lượt đọc hỏng vẫn **phủ quyết** mọi ghi.

### Audit non-vacuity (tiêm lại lỗi cũ, test PHẢI đỏ)

| Lỗi tiêm lại | Số test đỏ |
|---|---|
| Khôi phục cổng alignment từng địa chỉ (đợt 47) | **11** |
| Chốt bias đầu tiên, không tìm tiếp | **5** |
| Khôi phục cổng `l_owner == &cr_label` (đợt 47b) | **7** |
| Sau khi hoàn nguyên | **677 / 0** |

⇒ Test mới **không hề rỗng**: chúng bắt đúng ba lỗi đã sửa.

---

## 6. SUY LUẬN CÓ CƠ SỞ (chưa kiểm trên máy)

- Với cặp root của máy giờ được chấp nhận, probe **sẽ** chứng minh được alias của `proc_ro`, và `performPhysicalEscalation` **sẽ** chạy (đường dây `apertureFinding → credLayout.refusalReason(hasPhysicalWrite:) → performPhysicalEscalation` đã có sẵn từ đợt 46, đã đọc lại và xác nhận thứ tự gọi).
- `cs_flags` và `cr_uid` nằm trong `proc_ro`/`ucred` mà alias đã chứng minh ⇒ ghi được như test end-to-end mô phỏng.
- Sandbox sẽ **vẫn còn** cho tới khi slot được xác định: bản này mang về **bằng chứng** (offset histogram + tương quan pid) để chốt slot ở lượt sau.

## 7. GIẢ ĐỊNH / còn nợ

- **Chưa test trên iOS.** Môi trường này là Linux, không Xcode/Simulator. **CI xanh ≠ máy thật chạy được.**
- Source đối chiếu là **8796.141.3** công khai; máy chạy **8796.142.1.703.8**. Các bất biến dùng ở đây (root sub-page, `phystokv`/`ml_static_vtop` nghịch đảo, cred label không owner) là **cấu trúc**, ổn định giữa hai bản, nhưng vẫn là suy luận cho tới khi log máy xác nhận.
- **Slot Sandbox chưa được xác định** ⇒ chưa thoát sandbox hoàn toàn. Đây là nợ lớn nhất còn lại.
- `cr_uid = 0` trên một ucred **dùng chung** có thể ảnh hưởng tiến trình khác (`kauth_cred_find`) — đã ghi rõ trong code, không giấu.

---

## 8. Việc cần làm ở lượt máy tới

1. Chạy bản này, gửi log. Ba dòng quyết định:
   - `bias: ... → candidate bias 0xffffffe84e000000 ... SUB-PAGE ...` rồi `CONFIRMED`;
   - `p_csflags: ... both addresses read back the new value` và `cr_uid`;
   - `MAC label survey: N/N identified (... via l_owner == 0 ...) ; offset hits ...; empty for pid<=1 and set for apps ...`.
2. Nếu survey vẫn 0, dòng `+0x78=0x...` sẽ cho biết **offset sai** hay **con trỏ bị ký** — đủ để chốt, không cần đoán.
3. Chỉ khi slot Sandbox được xác nhận bằng bằng chứng mới bật ghi slot đó.
