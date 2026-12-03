# Báo cáo đợt 47 — sửa đúng hai lỗi máy thật vừa báo

Ngày: 2026-12-03 · Căn cứ: `uploads/Log.txt` (log máy 2026-12-03T06:52Z)
Máy: iPhone10,5 (A11) · iOS 16.7.16 / 20H392

---

## 1. Log mới nói gì — KHÔNG phải lỗi cũ

Log này **đã có bản vá đợt 44** (dòng `cs_flags: accepted with runtime-mutable bits ignored
(0x1000 differed…)`), và **gate offsets đã SUCCEEDED**. Tức là bức tường cũ đã sập.
Nhưng chạy vẫn không ghi được gì, vì **hai bức tường mới, nằm trước nó**:

### Lỗi 1 — escalate vứt bỏ chain đã verify rồi tự làm khó mình

```
offset resolver: VERIFIED — proc=0xffffffdfe6b7f0b0 proc_ro=0xffffffdd34b4d600
                 ucred=0xffffffdd34b6ee90; saved for this build   (9 reads, 0 refused)
proc->p_pid: ambiguous(0x28,0x44,0x60)
proc->p_csflags: not-found
✗ Derive post-exploit offsets — Could not resolve this process in the kernel
```

Resolver vừa xác nhận **pid + cs_flags + uid** qua chuỗi 9 hop. Ngay sau đó escalate
**bỏ hết** và dò lại bằng cách quét `struct proc` tìm giá trị pid — một phương pháp yếu hơn.
Trên máy có proc_ro tách rời, cách quét đó **không thể duy nhất**: pid trùng ở 0x28/0x44/0x60,
còn `p_csflags` vốn **không nằm trong struct proc**. Kết quả: `ambiguous` → dừng, **trước cả
khi tới đường ghi vật lý** (đường đó chỉ cần đúng chain mà nó đã có sẵn).

Đây đúng là lớp lỗi của đợt 46 lặp lại: **có bằng chứng mạnh nhưng không dùng**.

### Lỗi 2 — probe chết ngay bước đầu vì tin `self_pmap` chưa kiểm chứng

```
aperture: anchor: proc_ro.pr_proc == self_proc … OK
aperture: bias: self_pmap root pair is not page-aligned
aperture: reads: 3 performed, 0 refused; nothing written
✗ aperture-bias-uncalibrated
```

Probe đọc `self_pmap + 0x00` (tte) và `+0x08` (ttep) rồi đòi cả hai thẳng hàng 16 KiB.
Engine lấy `self_pmap = *(*(task + 0x28) + 0x40)`. Nếu **một trong hai offset sai cho build
này**, giá trị đó là object khác — và probe chết ở bước 1, **không bao giờ chạy tới phần dò
offset vốn có thể tự sửa**. Chỉ 3 lệnh đọc rồi bỏ cuộc.

---

## 2. Một mâu thuẫn tôi KHÔNG giải được bằng source, và không đoán bừa

Đối chiếu mã nguồn `xnu-8796.141.3`:

| Mục | Nguồn | Kết quả |
|---|---|---|
| `struct pmap` bắt đầu bằng tte/ttep | `pmap.h:326-331` | **0x00 / 0x08 đúng** |
| `lck_rw_t` trên arm64 | `lock_rw.h:67` (comment "arm64: 16") | 16 B |
| `vm_map_links` | `vm_map_store.h:71-76` | 0x20 |
| `vm_map_header` + `rb_head` | `vm_map_store.h:89-98`, cờ RB bật vô điều kiện (:32) | 0x30 |
| ⇒ `vm_map.pmap` | 0x10 + 0x30 | **0x40 — đúng như engine dùng** |
| `task.map` / `task.tasks` | `task.h:163-187`, `lck_mtx_t` 16 B | **0x28 / 0x30 đúng** |
| `self_task` lấy từ đâu | `kmem.c:46 task_from_proc` → `proc_ro.pr_task` (`proc_ro.h:61`) | **từ chain đã verify ⇒ đáng tin** |

Vậy **source nói 0x40 đúng, máy nói nó không phải pmap**. Hai khả năng còn lại:
kernel chạy trên máy (`8796.142.1.703.8`) khác bản công bố (`8796.141.3`) ở struct này,
hoặc còn một trường/cờ biên dịch khác. **Tôi chưa phân định được**, và sẽ không đoán một
offset mới rồi hardcode — đó chính là kiểu đoán đã gây ra lỗi này.

---

## 3. Cách sửa: không đoán offset, mà DÒ + KIỂM CHỨNG CẤU TRÚC

### Fix A — chain đã verify thắng phép quét

`KernelOffsetDiscoveryResult.fromVerifiedChain(chain, failedReads:)`:
- Offset lấy từ chain ⇒ **duy nhất theo cấu trúc**, planner đi tiếp được.
- Đánh dấu `credentialBaseIsProcRo = true`: các offset này là **relative với proc_ro**,
  không phải proc. Đường ghi cũ (`selfProc + offset`) nay **kiểm tra cờ này và từ chối**,
  nếu không sẽ ghi nhầm object khác.
- `failedReads` **truyền vào từ phép đo thật** của lần chạy, không giả định bằng 0.
  Một lệnh đọc hỏng vẫn phủ quyết mọi lệnh ghi.
- Chain thiếu bất kỳ offset nào (bằng 0) → trả `nil`, không phải giấy phép ghi.
- Phép quét vẫn chạy: nó là bằng chứng độc lập và là thước đo độ tin cậy của primitive.
  Nếu nó **bất đồng** với chain về p_pid, log nói rõ bất đồng, không giấu.

### Fix B — bias được dò, không được giả định

- Vẫn thử `self_pmap` của engine trước (rẻ, và đúng trên đa số build).
- Nếu hỏng: **dò** `task.map × vm_map.pmap` (9×9 cặp, trong ngân sách đọc), chấp nhận cặp
  nào cho ra **(VA kernel, PA) thẳng hàng 16 KiB**.
- Neo nhận diện `vm_map` thật: `hdr.page_shift == 14` tại 0x34 — nằm **trước** `rb_head`
  tuỳ chọn, nên **không phụ thuộc cờ VM_MAP_STORE_USE_RB** đang gây tranh cãi ở trên.
  Hai lượt: lượt 1 đòi neo này, lượt 2 nới ra nếu build khác.
- Cặp dò được **ghi nhớ và dẫn đầu** danh sách dùng cho việc duyệt task list.
- **Log in ra giá trị tte/ttep thật** — thông báo cũ chỉ nói "not page-aligned", không cho
  biết số, khiến cả một đợt phải đoán.
- Bằng chứng backref bắt buộc ở cuối **không đổi**: một cặp thẳng-hàng-nhưng-sai vẫn
  không thể cho phép ghi bất cứ thứ gì.

---

## 4. Kiểm chứng (máy build — KHÔNG phải iPhone)

| Hạng mục | Kết quả |
|---|---|
| `swift test` | **651 test, 0 failure** (+11 test mới) |
| `kernel-exploit-check.py` | **ALL PASSED — 473 ok** (+`check_round47`) |
| `pbxproj --verify` | 109 file |
| `app-bridge-typecheck` | OK |
| Non-vacuity (chèn 4 lỗi) | **10 swift failure + 1 audit FAIL đúng tên** → restore → xanh |

Hai test mới **tái hiện đúng số liệu máy thật**: `procPID: .ambiguous([0x28,0x44,0x60])`,
và một thế giới giả lập nơi `map+0x40` trỏ vào object lạ còn pmap thật nằm ở `0x38`.
Test buộc probe **vẫn chứng minh được alias** trong thế giới đó — tức nó không còn chết
vì con trỏ của engine.

---

## 5. Phân loại bằng chứng

**ĐÃ KIỂM CHỨNG:** hai điểm đứt nằm ở đâu trong code (đối chiếu log với source);
`struct pmap` bắt đầu bằng tte/ttep; `self_task` đến từ `proc_ro.pr_task` đã verify;
651 test + 473 assert xanh; chèn lỗi thì đỏ đúng chỗ.

**SUY LUẬN CÓ CƠ SỞ:** offset `vm_map.pmap` trên build này khác 0x40 (vì máy nói cặp root
không thẳng hàng, trong khi source nói 0x40 đúng) — **chưa biết nó là bao nhiêu**, và bản
vá cố tình không đoán.

**GIẢ ĐỊNH / CHƯA BIẾT:** việc dò sẽ tìm ra cặp đúng trên máy; alias aperture có ghi được
thật hay không; csops/getuid có phản ánh quyền mới sau khi ghi.

---

## 6. Còn nợ — nói thẳng, không tô hồng

1. **Sandbox vẫn CHƯA thoát được**, kể cả khi mọi thứ trên chạy tốt. Slot MAC của Sandbox
   cần tên policy trong `mac_policy_list` — một biến toàn cục cần offset ký hiệu của 20H392,
   nhánh `8796.142.1.703.8` không công bố. Đoán slot 0 có thể xoá nhãn **AMFI** thay vì
   sandbox. Bản vá này giữ nguyên: không verify thì **SKIP**.
2. **Chưa chạy trên iPhone** lần nào sau đợt 47. Mọi con số trên là máy build.
3. Nếu dò không tìm được cặp root nào, probe vẫn báo `unproven` — nhưng lần này log sẽ
   **in ra giá trị tte/ttep thật**, đủ để đợt sau chốt offset bằng bằng chứng thay vì đoán.
4. Đường C lúc launch app vẫn từ chối ghi RO (cố ý — engine C ghi zone VA).

**Việc cần bạn làm:** chạy lại bản build mới, rồi gửi log. Hai dòng cần tìm:
`bias: the working pair is task+0x… → map+0x…` (cho biết offset thật) và
`physical: … both addresses read back the new value` (cho biết đã ghi thật).

---

## 7. Bổ sung 47b — thu bằng chứng để CHỐT slot Sandbox (chỉ đọc)

Mỗi lần chạy exploit trên máy là một lần có nguy cơ panic. Vì vậy mỗi lần chạy phải mang
về **nhiều bằng chứng nhất có thể**. Thêm `KernelMacLabelSurvey`:

- Duyệt danh sách tiến trình qua `proc.p_list` (`proc_internal.h:260`, le_next ở 0x00).
  Chính header này cũng **xác nhận độc lập** `p_proc_ro` ở **0x18** — khớp chain đã verify.
- Với mỗi proc: `proc_ro.pr_proc` **phải trỏ ngược đúng proc đó** mới đọc sâu hơn.
  Sai một con trỏ ⇒ tốn 1 lệnh đọc, không đi lạc vào vùng nhớ khác.
- Nhận diện `cr_label` bằng bất biến `l_owner` (XNU tự panic nếu sai, `mac_label.c:169`).
- Ghi lại **slot nào có / slot nào rỗng** cho từng proc, kèm pid để đọc log dễ đối chiếu.

**Bộ phân biệt (GIẢ THUYẾT, không phải kết luận):** AMFI gắn nhãn cho hầu hết mọi tiến
trình; Sandbox chỉ gắn cho tiến trình thật sự có profile. Nên slot **có chỗ có, chỗ rỗng**
là **ứng viên** Sandbox; slot **luôn có** thì không.

Đây là giả thuyết về hành vi policy, **không** là sự thật đã kiểm chứng của build này.
Kiểu dữ liệu của survey **chỉ nhận reader**, không có đường ghi — nó không thể ghi dù có
muốn. Đường ghi vẫn đòi `sandboxSlotVerified`. Survey chạy **cả khi aperture thất bại và
cả ở chế độ probe**, nên một lần chạy không ghi được vẫn mang dữ liệu về.

**Kiểm chứng 47b**: swift **659/0** (+8 test), audit **486 ok**, pbxproj **110 file**,
typecheck OK (51 file ForkKit). Non-vacuity: vô hiệu hoá cổng backref ⇒ **3 test FAIL đúng
tên** ("it read a label pointer through an unproven proc_ro") ⇒ restore ⇒ xanh.

**Log lần chạy tới sẽ có các dòng:**
- `bias: the working pair is task+0x… → map+0x…` → offset thật của build này.
- `MAC label survey: … slots that vary (Sandbox CANDIDATES, not verified): …` → ứng viên slot.
- `physical: … both addresses read back the new value` → đã ghi thật qua alias.
