# Báo cáo đợt 46 — mở đường ghi thật qua physical aperture

Ngày: 2026-12-03 · Máy mục tiêu: iPhone10,5 (A11) · iOS 16.7.16 / 20H392
Nhánh XNU đối chiếu: `xnu-8796.141.3` (mã nguồn Apple công bố)

---

## 1. Kết quả kiểm chứng trên máy build (KHÔNG phải máy iPhone)

| Hạng mục | Kết quả |
|---|---|
| `swift test` | **640 test, 0 failure** (đợt 45: 620 → thêm 20 test mới) |
| `scripts/kernel-exploit-check.py` | **ALL CHECKS PASSED — 443 ok** (đợt 45: 394) |
| `scripts/pbxproj-fork-files.py --verify` | **109 file** được biên dịch vào target AltStore |
| `scripts/app-bridge-typecheck.py` | **OK** — Controller + KernelOffsetProfile type-check với 50 file ForkKit |
| Non-vacuity (chèn 4 lỗi thật) | **9 swift failure + 3 audit FAIL đúng tên** → restore → xanh lại |
| CI của commit đợt 44–45 (`bc03604`) | **3/3 job success**, run 47046632901 |

> CI xanh ≠ đã chạy trên iPhone. Chưa có lần chạy nào của đợt 46 trên thiết bị.

---

## 2. Phát hiện nghiên cứu quyết định (ĐÃ KIỂM CHỨNG bằng mã nguồn)

Câu hỏi mở từ đợt 37: *vùng nhớ chỉ-đọc (RO zone) có thật sự không ghi được trên A11?*
Câu trả lời năm nay đọc thẳng đường ghi của **chính XNU**:

```
zalloc_internal.h:447   ZSECURITY_CONFIG(READ_ONLY) = ON, trừ KASAN_CLASSIC
                        ⇒ KHÔNG phụ thuộc PPL/XNU_MONITOR
zalloc.c:7002           zalloc_ro_mut → pmap_ro_zone_memcpy
pmap.c:11804            #if XNU_MONITOR → bản _ppl ; #else →
pmap.c:11819            pmap_ro_zone_memcpy_internal:
                            pa = kvtophys_nofail(va + offset)
                            pmap_ro_zone_validate_element(...)
                            pmap_ro_zone_lock_phy_page(pa, ...)
                            memcpy((void *)phystokv(pa), new_data, size)
                            pmap_ro_zone_unlock_phy_page(pa, ...)
pmap.c:11730            ..._lock_phy_page, nhánh không-XNU_MONITOR: chỉ pvh_lock + pin,
                        KHÔNG đổi quyền trang nào
```

**Kết luận:** kernel tự sửa các field "chỉ đọc" này bằng **một địa chỉ ảo thứ hai của cùng
trang vật lý** — physical aperture. Trang bị khoá ghi ở *zone VA*, không phải ở aperture.
Ghi vào aperture không phải "vượt qua kiểm tra toàn vẹn": đó đúng là chỗ XNU ghi.

Hai phát hiện phụ, cũng từ source:

- `security/_label.h:81` — `struct label { struct label **l_owner; void *l_perpolicy[]; }`
  ⇒ `l_perpolicy` ở **0x08**; `MAC_MAX_SLOTS` trên iOS là **3** (4 nếu `CONFIG_VNGUARD`).
- `security/mac_label.c:98` gán `l_owner = labelp`, và `:169` **panic** nếu khác.
  ⇒ `*label == ucred + offset` là một **neo tự kiểm chứng chính xác**, dùng để nhận diện
  `cr_label` mà không cần ký hiệu kernel.
- `bsd/sys/ucred.h:91–118` — `cr_rw` 0x00, `cr_unused` 0x08, `cr_ref` 0x10, `cr_posix` 0x18
  ⇒ `cr_uid` **0x18** (khớp log máy đọc được 501), `cr_ruid` 0x1c, `cr_svuid` 0x20,
  `cr_ngroups` 0x24 (u_short), `cr_label` **0x78** — *không phải 0x70 như phỏng đoán trước*.

### Một câu SAI trong thông báo cũ đã bị sửa

`KernelCredentialLayout.refusalReason` từng nói: *"No writable alias exists on non-PPL
hardware"*. Source ở trên chứng minh **điều ngược lại**. Câu đó đã được thay bằng lời dẫn
`pmap.c:11819` và nói đúng bản chất: alias tồn tại, cái thiếu là **bằng chứng** cho lần chạy này.

---

## 3. Phần nợ lớn nhất đã trả: kết quả probe không còn bị bỏ rơi

Đợt 39/43 dựng probe chứng minh alias ghi được. Đợt 45 chỉ ra escalate vẫn dừng ở
`refusalReason(hasPhysicalWrite: false)` — **finding được in ra rồi bỏ**. Đợt 46 nối dây:

```
probe .proven(finding)
  → controller: physicalFinding = apertureFinding
  → refusalReason(hasPhysicalWrite: physicalFinding != nil)   ← không còn literal false
  → performPhysicalEscalation(...)
  → KernelPhysicalCredentialWriter.run()
```

`KernelPhysicalWritePath.swift` (mới, ForkKit) làm đúng các bước, mỗi field một bằng chứng:

1. **Neo lại từ đầu**: đọc `proc_ro.pr_proc` qua zone VA và qua alias, cả hai phải bằng
   `self_proc`. Finding cũ không tự động cho phép ghi.
2. **cs_flags**: word 0x18 (`p_idversion | p_csflags<<32`) phải đọc khớp qua hai địa chỉ và
   khác 0 → ghi nửa cao, **giữ nguyên `p_idversion`**.
3. **ucred**: là object khác, trang khác ⇒ **dịch và chứng minh riêng**. Thêm bất biến:
   `cr_uid` đọc được phải đúng uid tiến trình đang chạy, nếu không → từ chối (cred người khác).
   Ghi `cr_uid`/`cr_ruid` = 0; `cr_svuid` = 0 nhưng **giữ `cr_ngroups`** cùng word.
4. **Đọc lại sau ghi qua CẢ HAI địa chỉ**: qua alias chứng minh lệnh ghi ăn; qua zone VA
   chứng minh hai địa chỉ đúng là một trang vật lý.
5. Không bao giờ ghi zone VA. Mọi lệnh ghi đi qua alias đã chứng minh.

`walkPageTable` được chuyển thành **một hàm dùng chung** (`KernelAperturePageWalk`), probe
và đường ghi gọi cùng một mã — hai bản dịch khác nhau sẽ là lỗi tệ nhất của hệ thống này.

### Probe chuyển thành BƯỚC DỊCH, mặc định BẬT

Trước đây probe là "chẩn đoán chỉ-đọc, opt-in, mặc định tắt" ⇒ trên máy thật escalate luôn
dừng trước khi ghi. Nay nó là bước dịch bắt buộc của đường ghi nên mặc định bật; lựa chọn
đã lưu của người dùng vẫn được tôn trọng (tắt được).

**Rủi ro không đổi và không bị che:** bước dò vẫn thực hiện các lệnh **đọc suy đoán** trong
kernel; đọc một địa chỉ chưa map có thể làm máy panic y như ghi sai. Consent là opt-in
escalate đã bật để chạy exploit.

---

## 4. Sandbox: đã tiến được một bước, vẫn CHƯA xoá được

Đã làm được: nhận diện `cr_label` bằng neo `l_owner` (bất biến XNU tự panic), giới hạn slot
trong `MAC_MAX_SLOTS`, in ra **toàn bộ con trỏ slot** vào log máy để nhận diện về sau, và
ghi slot **nếu** một profile đã verify chỉ số đó.

Còn thiếu, và lý do vật lý: **tên** của policy ("Sandbox") nằm ở `mac_policy_list`, một biến
toàn cục kernel cần offset ký hiệu cho build 20H392 — nhánh `8796.142.1.703.8` không công bố.
Slot được gán theo thứ tự đăng ký policy, không header nào chốt. Đoán slot 0 có thể xoá
nhãn của **AMFI** thay vì sandbox — một thay đổi bảo mật khác hẳn yêu cầu.

Vì vậy: `sandboxSlotVerified` được thêm vào profile. Profile *learned* luôn là `false`
(nó điền 0 cho đủ chỗ), chỉ JSON có khoá `label_sandbox_slot` mới là `true`. Không có verify
⇒ bước sandbox **SKIP**, ghi rõ trong log, không đoán.

---

## 5. Phân loại bằng chứng

**ĐÃ KIỂM CHỨNG (đọc source / chạy test):**
- Đường ghi RO của XNU qua `phystokv`, và nhánh không-monitor không đổi quyền trang.
- Layout `ucred`, `label`, `MAC_MAX_SLOTS`, bất biến `l_owner`.
- 640 test xanh; 443 assert audit xanh; chèn lỗi thì đỏ đúng chỗ.
- CI của `bc03604` xanh 3/3.

**SUY LUẬN CÓ CƠ SỞ (chưa đo trên máy):**
- Máy đang chạy kernel **arm64, không arm64e**: `task.map` là `XNU_PTRAUTH_SIGNED_PTR`, nhưng
  engine đọc nó và vượt `ke_kaddr_plausible` (`>>40 == 0xFFFFFF`) ⇒ không có bit PAC.
- Áp layout `8796.141.3` cho `8796.142.1.703.8`: cùng nhánh 16.7, đã khớp 3 bất biến trên máy
  (pid, uid, cs_flags) — vẫn là suy luận.
- Alias aperture **ghi được** trên máy này: đúng theo source, nhưng chưa lần nào ghi thật.

**GIẢ ĐỊNH / CHƯA BIẾT:**
- Chỉ số slot Sandbox của build này.
- Kết quả thật của probe trên máy (chưa log nào chạy probe).
- Việc `csops`/`getuid` phản ánh quyền mới sau khi ghi (đo bằng chính chúng, không suy từ giá trị đã ghi).

---

## 6. Còn nợ, nói thẳng

1. **Chưa chạy trên iPhone lần nào** cho đợt 46. Mọi kết quả trên là máy build.
2. **Sandbox chưa xoá được** khi chưa có slot verified (§4).
3. **Đường C lúc launch app** (`ESignLaunchEscalator` → `ke_post_exploit`) vẫn từ chối ghi RO,
   và **cố ý giữ vậy**: engine C ghi zone VA, bật cờ `KE_OF_RO_WRITE_CAPABLE` cho nó khi chưa
   có dịch alias sẽ panic máy. Đường aperture hiện chỉ có ở đường Swift.
4. `task.tasks 0x30` đã có test bất biến `next.prev == self`, nhưng **chưa phép đọc nào trên máy**.
5. Rủi ro còn lại của bước dò: đọc suy đoán có thể panic. Không thể loại bỏ, chỉ ràng buộc
   (kernel VA, alignment, vùng zone, ngân sách đọc) — đã làm, không phải đã hết.

---

## 7. Thay đổi trong commit

- Mới: `AltStore/ForkKit/KernelExploit/KernelPhysicalWritePath.swift`
- Mới: `Tests/ForkKitTests/KernelPhysicalWritePathTests.swift` (20 test)
- `KernelApertureProbe.swift`: walk uỷ quyền cho hàm dùng chung
- `KernelExploitController.swift`: nhận finding, `performPhysicalEscalation`, `KernelMemoryWriter`,
  probe mặc định bật
- `KernelExploitViewController.swift`: chữ trong UI nói đúng vai trò mới + rủi ro
- `KernelCredentialLayout.swift`: sửa câu sai về alias
- `KernelOffsetProfile.swift`: `sandboxSlotVerified`
- `scripts/kernel-exploit-check.py`: `check_round46` + đổi 6 assert cũ sang dạng **mạnh hơn**
  (`physical_write_is_proof_gated`: không claim vô điều kiện + có proof + không proof thì từ chối)
- `scripts/pbxproj-fork-files.py` + `project.pbxproj`: đăng ký file mới (109 file)
