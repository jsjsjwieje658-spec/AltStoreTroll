# DarkSword — cơ chế exploit kernel & thoát sandbox (bản viết lại)

> Trạng thái trung thực: **engine + logic đã được kiểm chứng mức logic/CI; CHƯA chạy
> trên máy thật sau khi viết lại.** Mọi con số cấu trúc trong file này trích từ nguồn
> XNU hoặc từ log máy thật của các đợt trước (docs/BAO_CAO_DOT_35..50). Một kernel
> write sai địa chỉ = reboot. Hãy sao lưu trước khi thử.

## 1. Nó thay thế cái gì

Toàn bộ tầng cũ đã XOÁ: vendored ClearSword + `post_exploit.c` cũ + ~5.900 dòng
ForkKit "tự khám phá offset" (KernelOffsetDiscovery / KernelChainResolver /
KernelApertureProbe / KernelMacLabelSurvey / KernelProcRoIdentity / telemetry /
forensics) + UI Kernel Exploit cũ. Lý do không giữ lại: kiến trúc "phát hiện mọi thứ
từ đầu mỗi lần chạy" sau 50 đợt vẫn chưa hoàn tất một lượt chạy trên máy thật
(log đợt 50: sandbox slot vẫn `nil`, csflags chưa ghi được, geometry mới sửa xong).

Bản viết lại giữ nguyên trigger DarkSword (đã thắng race thật trên máy — log đợt 36:
`kernel_base` tìm thấy, primitive sống) và thay phần sau bằng một chuỗi ngắn, mỗi mắt
xích được **kiểm chứng bằng bất biến của kernel** trước khi dùng.

## 2. Kiến trúc

```
ds_run()  (engine/ds_api.c — một entry, một report, thread-safe, simulator refuse)
 ├─ 1. Trigger   ds_race.c  — CVE-2025-43520: race cluster_read/write_contig với
 │                mach_vm_map(VM_FLAGS_OVERWRITE) + PurpleGfxMem + ICMPv6 PCB.
 │                Port từ opa334/darksword-kexploit + DarkSword-RCE gốc (JS), giữ
 │                toàn bộ sửa chữa on-device các đợt 34–37 (bounded loops, spray
 │                budget, 4-byte alignment, refcount leak_forever).
 ├─ 2. Primitive ds_krw.c   — kread/kwrite 32 byte qua icmp6_filter
 │                (setsockopt/getsockopt). Không hang: mọi lỗi trả về.
 ├─ 3. Chuỗi     ds_chain.c — socket → so_background_thread → thread.t_ro →
 │                thread_ro.proc (candidates + invariant getpid()) →
 │                proc_ro (back-ref pr_proc == self_proc) → task (0x28, task.h) →
 │                pmap (tte/ttep tự nhất quán) → kernel_task qua tasks queue
 │                (sentinel: head.prev == task hiện tại — thuật toán đợt 49).
 ├─ 4. Aperture  ds_physmap.c — VA→PA bằng page-table walk, PA→alias bằng bias
 │                (tte − ttep). Geometry quyết định bằng 2 bất biến 0-read
 │                (subPageL1 3-bit vs fullL1 11-bit — đúng root cause đợt 50).
 │                MỌI write vào zone read-only đi qua alias, và chỉ sau khi
 │                ds_physmap_proven_word() PASS (đọc cùng 1 word qua CẢ hai địa
 │                chỉ, phải bằng nhau và khác 0).
 └─ 5. Post      ds_post.c  — csflags (proc_ro+0x1c) → uid (ucred+0x18/0x1c/0x20)
                  → SANDBOX: tìm slot bằng PROBE-AND-VERIFY (zero từng slot ứng
                  viên qua alias → hỏi libSandbox sandbox_check() → không đúng thì
                  RESTORE, đúng thì giữ) — không đoán chỉ số slot nữa.
```

## 3. Tại sao ghi được vào zone read-only (phần 50 đợt trước kẹt)

iOS 15.2+ giữ `p_csflags`/`p_ucred` trong zone READ-ONLY; pmap đánh dấu AP_RONA mọi
virtual mapping (xnu-8796 pmap.c:11938 — cả máy không PPL). Ghi trực tiếp = panic
(đúng như panic-full-2026-12-02 đã ghi). Nhưng kernel TỰ ghi các object này qua
**physical aperture**: `zalloc_ro_mut → pmap_ro_zone_memcpy → memcpy(phystokv(pa))`
(zalloc.c:7002 → pmap.c:11819), và aperture là mapping tĩnh lúc boot KHÔNG nằm trong
PV lists (bằng chứng: `pmap_pin_kernel_pages` panic "attempt to pin static mapping").
⇒ ghi alias = ghi đúng storage kernel ghi, không phải bypass.

## 4. Slot Sandbox — cải tiến quyết định so với 50 đợt trước

Các đợt trước KHÔNG BAO GIỜ xác nhận được slot (log 49: s1 là "ứng viên", s0 giống
AMFI, s3 là ảo). Bản mới không cần profile người kiểm chứng nữa:

1. Lấy `cr_label` bằng bất biến `l_owner == ucred + offset` (kernel tự panic khi sai
   — mac_label.c:169), nên label luôn đúng.
2. Với từng slot giữ pointer thật (khác 0, khác `~0` = MAC_LABEL_NULL_SLOT):
   zero qua alias → gọi `sandbox_check(getpid(), "process-fork", 0)` và
   `sandbox_check(getpid(), "file-write*", 1, "/private/var/mobile/Library")` —
   sandbox app iOS chặn cả hai, process không sandbox cho phép cả hai. **Cả hai
   phải flip** mới kết luận slot đó là Sandbox.
3. Sai → restore giá trị cũ (cửa sổ micro-giây; slot rỗng là trạng thái mọi mac_policy
   hook xử lý được), thử slot kế. Đúng → giữ 0, cache chỉ số slot cho lần chạy sau.

## 5. Auto-run ngay khi mở app (yêu cầu của bạn)

`AppDelegate.application(_:didFinishLaunchingWithOptions:)` →
`DarkSwordController.shared.autoRunOnLaunch()` chạy background queue ngay lập tức.
Không cần opt-in nữa. Có hai thời hạn hợp lý giữ lại:

- **Circuit breaker sống qua reboot**, ghi disk TRƯỚC khi đụng kernel (thứ tự duy
  nhất đúng khi failure mode là "process và OS chết cùng nhau"): 2 lần chạy chưa
  hoàn tất = ngưng; re-arm thủ công từ Settings → Server Alt → DarkSword.
- Cooldown 5 phút giữa các lần tự chạy.

Chạy nhanh: lần chạy đầu thắng race (vài giây) + chuỗi đã được rút còn ~40 đọc;
profile đã biết (branch/geometry/slot) được cache vào Application Support để lần sau
bỏ qua các candidate đã loại.

## 6. Quyền đạt được sau escalation (và giới hạn thật)

| Quyền | Có được qua | Ghi chú |
|---|---|---|
| Thoát sandbox | slot Seatbelt = 0 | đầy đủ, như TrollStore build |
| CS_PLATFORM_BINARY/CS_DEBUGGED/GET_TASK_ALLOW/INSTALLER | proc_ro alias write | platform hoá process |
| uid/gid/svuid = 0 | ucred alias write | root thật (ucred có thể dùng chung — có guard đọc `cr_uid == getuid()` trước khi ghi) |
| Entitlements (mobileinstall SPI…) | **KHÔNG có** | entitlements nằm trong code signature, AMFI xác thực từ CD — không thể tự cấp mà không có PPL bypass. Cài app vẫn đi đường `.appleSigned`/LSApplicationWorkspace như fork đã làm; sandbox-tự-do + root là phần lớn quyền TrollStore build thực sự dùng |
| AMFI patch / trustcache | **KHÔNG** | cần PPL bypass (A12+); ngoài phạm vi chuỗi này |

## 7. Phạm vi iOS

Trigger: các branch offset socket theo bảng wh1te4ver (vendored trước đây) —
15.0→26.0.x, branch 15.x/16.x có `thread_t_ro` thay đổi theo thiết bị → danh sách
candidate + invariant `getpid()` quyết định, không đoán. A18 path (pe_v2) chưa có ở
tất cả các nguồn (cả repo opa334 để `TODO`) — N/A.

## 8. Kiểm chứng đã làm (và chưa làm)

- ✅ `Tests/DarkSwordC/test_ds_physmap.c` — 5 test logic thuần chạy thật (Linux CI):
  geometry selection 0-read, alias translation end-to-end, proof từ chối
  mismatch/zero-word, csflags transform (giá trị cs_blobs.h), word32 endianness.
- ✅ `scripts/darksword-check.py` — 63 assertions về contract (auto-run, alias-only
  writes, leak_forever còn nguyên, verify-before-success ở JIT, wiring…).
- ❌ **Chưa chạy trên thiết bị thật sau khi viết lại.** Lượt máy đầu tiên sẽ in đầy đủ
  log `[ds/...]` theo từng giai đoạn; export từ Settings → Server Alt → DarkSword →
  Export log.
