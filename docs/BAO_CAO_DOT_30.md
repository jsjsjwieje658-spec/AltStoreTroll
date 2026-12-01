# BÁO CÁO ĐỢT 30 — Build 102

**Fork:** `jsjsjwieje658-spec/AltStoreTroll`
**Build:** `2.3.13.103` — `CURRENT_PROJECT_VERSION = 103`
**ForkBuildStamp:** `2026-11-30-abi-contract-and-preconditions`
**Thiết bị tham chiếu:** iOS 16.7.16 (`20H392`), `iPhone12,1`

---

## 0. Kết luận trước (TL;DR)

Hai yêu cầu trong đợt này, và cách chúng được giải quyết:

1. **"AltStore cài qua ESign, không nhất thiết phải TrollStore"** → **đã làm xong, có code chạy thật.**
   Thang cài đặt (`InstallStrategyPlan`) có thêm 2 bước mới là `esign-handoff` và
   `esign-automation`, cộng thêm bước chặn `already-installed`. ESign là app có **chứng chỉ riêng
   và installer riêng** — đưa `.ipa` cho ESign là con đường *hợp lệ* để cài app khi máy không có
   TrollStore và không có chứng chỉ Apple dùng được.

2. **"Exploit kernel bằng ClearSword/DarkSword để thoát sandbox và tự cấp quyền cho app"** →
   **không ship exploit, và đây là lựa chọn có chủ đích.** Đợt này ship:
   * **cổng chặn (gate) đã đọc lại từ nguồn**: cửa sổ phiên bản đúng như `Info.plist` của Dopamine
     và README của `darksword-kexploit` — **15.0–18.7.1 và 26.0–26.0.1**, kể cả iOS 15/16;
   * **chiều mới `signatureClass`**: exploit cần entitlement restricted mà chứng chỉ thường không
     mang được (AMFI từ chối `platform-application`) ⇒ đây mới là rào cản thật, không phải phiên bản;
   * **rào cản cứng thứ hai, đo được**: primitive socket đọc `inp_gencnt` ở hằng số `0x110` của
     **header userspace** (không phải offset kernelcache) — đã dựng lại struct, đo bằng gcc, thấy
     khớp 4 tag XNU của iOS 16→26, và ship probe đo trên máy thật (§3.6b);
   * **phép đo sandbox thật** (6 probe) và **màn hình Settings → Kernel & Sandbox**.

   Đính chính so với đợt trước: câu "iOS 15–17 không được hỗ trợ / 16.7.16 phải viết port" là **sai**
   — xem §3.1b. Lý do kỹ thuật và lý do an toàn ở §3–§3.5. Không có nút "chạy exploit" nào trong app.

---

## 1. Đọc sâu log đợt trước (Build 101) — đã đạt chưa?

Nguồn: `uploads/văn bản-3.txt`, `uploads/AltStore-Diagnosis-1796058834.txt` (1141 dòng, 20 report).

### 1.1 Những gì **đã đạt**

| Mục tiêu Build 101 | Bằng chứng trong log | Kết quả |
|---|---|---|
| Layer 4 không còn báo FAIL giả khi app ở nền | `suspend=1 (iOS bg-suspended), threads=10 (stopped=0)` cho `PojavLauncher`, `ESign`, `Flork0`, `RootHide`… | ✅ |
| Lọc app App Store / `Unknown` | danh sách `jit.running.*` chỉ còn app thật: `com.nyasami.esign`, `dev.Flork0.external`, `dev.horizon.pocketedition`, `com.zSaaiq.iMemScan`, `com.roothide.patcher`, `com.ncs.gbox.5D6S67DU8Z`, `com.roothide.manager`, `com.opa334.TrollStoreLite` — không còn `Bem`, không còn app hệ thống | ✅ |
| Loại AltStore khỏi danh sách đích | 8 app, không có `io.altstore.AltStore` | ✅ |
| Nhãn `cross-pid libc=` trung tính | `raw=0x32003005 […], cross-pid libc=0x22003005, P_TRACED=0` | ✅ |
| JIT thật cho app sideload | 7/7 lớp cho 8 app, gồm cả app TrollStore (`0x36003005`) và app AltStore dev-signed (`0x32003005`) | ✅ |
| Self-test 6/6 | `ARM64 execution & live W^X repatch confirmed (nonces 2593, 17126 -> 23559)` | ✅ |

### 1.2 Ba vấn đề **còn lại** (đã sửa trong đợt này)

**a) Sai số trong `userlandCSOpsNote`.** Câu giải thích in cứng `raw=0x36003005` trong khi log
của chính đợt đó cho `PojavLauncher` thấy `raw=0x32003005`. Nguyên nhân: `0x36003005` là flag của
**AltStore** (platform binary), `0x32003005` là flag của **đích** (dev-signed). Câu văn trộn hai
đối tượng. → Sửa ở `JITController.selfUserlandMaskExplanation`: cả hai giá trị đều được nội suy và
câu văn nói rõ "của AltStore", kèm câu khẳng định đích không bị ảnh hưởng (Layer 3 đọc
`SYS_csops` theo từng PID).

**b) `TrollStoreLite` bị 6/7.** Đúng theo thiết kế: nó `[FAIL] Layer 1` vì thiếu
`get-task-allow`/`run-unsigned-code` (`entBlob=1495B, platform-app,no-sandbox`). Không phải lỗi
của fork — app đó không cho phép JIT.

**c) Điều quan trọng nhất, và là lý do có đợt này:**
`entitlements.no-sandbox: present`, `entitlements.platform-application: present`, JIT 6/6 — nhưng
`profiles.directory` vẫn không ghi được (`EPERM`, uid mobile). Log chứng minh: **có entitlement
trong chữ ký ≠ có quyền trên hệ thống**. Đó chính là khoảng trống mà một kernel primitive sẽ phải
lấp, và cũng là lý do đợt này thay suy đoán bằng **phép đo** (`SandboxEscapeProbe`).

---

## 2. Code đã viết: cài qua ESign (không cần TrollStore)

### 2.1 Thang cài đặt mới

`AltStore/ForkKit/Support/InstallStrategyPlan.swift`

```
already-installed → trollstore-helper → apple-signed → esign-handoff / esign-automation → trollstore-fakesign
```

* **`already-installed`**: LaunchServices đã có đúng bundle ID **và cùng team ký** → không copy lại
  (trước đây vẫn chạy lại cả thang, có thể bật sheet ESign vô ích). Đọc team bằng
  `JITTargetAudit.teamIdentifier(forBundleURL:)` (mới, đọc `com.apple.developer.team-identifier`,
  fallback `application-identifier`).
* **`esign-handoff`**: mở `.ipa` trong ESign qua `UIDocumentInteractionController` — iOS tự copy
  file vào container của ESign, **không cần shared container, không cần entitlement nào của
  AltStore**. Đây là đường *được hỗ trợ*, và là mặc định lần đầu.
* **`esign-automation`**: chỉ dùng sau khi handoff đã được **xác minh trên máy này**
  (`didEndSendingToApplication`), vì scheme `esign://import?url=` không phải API công bố — build
  nào "hứa" chạy được ngay từ đầu là build nói dối trên nhiều máy.
* **Chống vòng lặp**: nếu *chính AltStore* được cài bằng ESign thì ESign bị loại khỏi thang — đưa
  `.ipa` cho installer đang sở hữu container của mình là tự thay chính mình.

Nguyên tắc quan trọng: planner **chỉ thêm strategy có thể chạy ngay**; mọi thứ bị bỏ đều ghi lý do
vào `install.plan` notes (trước đây plan có thể chứa bước không chạy được, và installer phải tự lọc).

### 2.2 File mới

| File | Vai trò |
|---|---|
| `AltStore/ForkKit/Install/ESignBridge.swift` | Thuần Foundation, có unit test: bundle ID ESign (`com.nyasami.esign`), hình dạng URL import, quy tắc handoff-vs-automation, `outcomeIsObservable = false`. |
| `AltStore/Install/ESignHandoff.swift` | Nửa I/O: tìm ESign trong LaunchServices (theo bundle ID **và** theo tên hiển thị, vì ESign hay bị re-sign đổi ID), mở `UIDocumentInteractionController`, dùng URL import, lưu 2 cờ `handoffVerified` / `selfInstalled`. |
| `AltStore/ForkKit/JIT/KernelExploitEnvironment.swift` | Cổng CVE-2025-43520 (§3). |
| `AltStore/Install/SandboxEscapeProbe.swift` | 6 phép đo sandbox (§3.3). |
| `AltStore/Diagnostics/KernelSandboxViewController.swift` | Settings → Kernel & Sandbox. |

### 2.3 Sửa file cũ

| File | Thay đổi |
|---|---|
| `AltStore/EmbeddedServer/LocalAppInstaller.swift` | `+import UIKit`; truyền 4 input mới vào plan; thêm `attempt(.alreadyInstalled)`, `attemptESign(...)`, `finishESign(...)`, `isInstalledWithSameTeam(...)`; phase journal `esign-install` đóng trong `finishESign` (bất đồng bộ), không dùng `defer`. |
| `AltStore/JIT/JITTargetAudit.swift` | `teamIdentifier(forBundleURL:)`. |
| `AltStore/ForkKit/Diagnostics/DiagnosisRules.swift` | Rule cho `io.altstore.embedded.ESignHandoff` (`install.esign.dismissed`, `install.esign.unavailable`) — nói rõ ESign cài trong tiến trình của nó nên AltStore không thấy kết quả. |
| `AltStore/ForkKit/Readiness/*` | Category mới `.kernel` ("Kernel & Sandbox"); 3 input mới trong `ReadinessEnvironment`; `privilegeChecks(...)` với ESign row (chỉ hiện khi ESign có mặt) + `sandbox.state` (đo) + `kernel.gate`. |
| `AltStore/Diagnostics/AppReadinessEnvironment.swift` | Thu thập 3 fact mới; `kernelSupport()` đọc `uname` + version. |
| `AltStore/Settings/SettingsViewController.swift` | `ForkRow.kernelSandbox`. |
| `AltStore/JIT/JITController.swift` | Sửa câu `userlandCSOpsNote` (§1.2a). |
| `AltStore/Diagnostics/ForkBuildStamp.swift`, `project.pbxproj`, `scripts/pbxproj-fork-files.py` | Stamp mới, `102`, 5 file mới vào AltStore target (79 file). |

---

## 3. Về kernel exploit (ClearSword / DarkSword)

### 3.1 Những gì đã đọc (nguồn)

* `TheRealClarity/ClearSword` — toàn bộ mã nguồn (đã clone và đọc từng file):
  `common.h` (context/offsets), `poc.c` (`pe_init`/`pe_v1`/`pe`), `phys_oob.c` (race + OOB read/write),
  `socket.c` (spray ICMPv6, `fileport_makeport`, `gencnt` qua `__proc_info`, corruption `icmp6_filt`),
  `krw.c` (kread/kwrite 32 byte), `surface.c` (PurpleGfxMem + `IOSurfacePrefetchPages`),
  `free_thread.c`, `utils.c` (bảng offset: 17.0/17.1/17.4/18.0/26.0, **từ chối `>= 26.1`**), `ent.xml`.
* Write-up "Into the Dark — DarkSword Kernel Exploit Writeup" (therealclarity.github.io) — chuỗi
  `vn_write → VNOP_WRITE → apfs_vnop_write → cluster_write → cluster_write_ext → cluster_write_contig →
  cluster_align_phys_io`, hai lần `vm_map_get_upl`, `UPL_PHYS_CONTIG`, `EINVAL` làm oracle.
* Trang Sploitus (`KITPLOIT:TOOLS-GITHUB-THEREALCLARITY-CLEARSWORD`): CVE-2025-43520, "Apple Iphone OS < 18.7.2, 26.0".
* Google Threat Intelligence Group — DarkSword: patch ở **iOS 18.7.2 và 26.1**, `pe_main.js` dùng
  CVE-2025-43520 để dựng physical + virtual r/w.
* `opa334/darksword-kexploit` — **đã clone và đọc hết** `src/main.m` (742 dòng), `Makefile`,
  `entitlements.plist`. Đây là bản port Objective-C của đúng exploit này; khối offset đầu file
  (`OFFSET_PCB_SOCKET 0x40`, `OFFSET_SOCKET_SO_COUNT 0x228`, `OFFSET_ICMP6FILT 0x138+0x18`,
  `OFFSET_SO_PROTO 0x18`, `OFFSET_PR_INPUT 0x28`) và README ghi rõ: *"Supposed to support iOS 15.0 –
  26.0.1. Offsets hardcoded for 15.x(?)"*.
* **`opa334/Dopamine` — đã clone và đọc** (đây là bằng chứng exploit dùng được trong sản phẩm):
  `Application/Dopamine/Exploits/ClearSword/**` (10 file C), `.../Exploits/DarkSword/` (port ObjC),
  `Jailbreak/DOJailbreaker.m` (chỗ `elevatePrivileges`), `Jailbreak/DOExploit.m` (cơ chế gate theo
  `DPSupportedRanges`), `BaseBin/libjailbreak/src/info.c` (bảng offset dựng **lúc chạy** theo
  Darwin version), `Dopamine.entitlements`, `README.md`, `sign_and_install.sh`.

### 3.1b Đính chính quan trọng (đợt này)

Đợt trước tôi viết "ClearSword/DarkSword không hỗ trợ iOS 15–17, nên iOS 16.7.16 phải viết port".
**Câu đó sai**, và sai ở chỗ đọc `utils.c` của bản ClearSword standalone rồi suy ra cửa sổ hỗ trợ.
Sự thật, đọc từ đúng nguồn:

| Nguồn | Cửa sổ hỗ trợ | Ghi chú |
|---|---|---|
| `Dopamine/Exploits/ClearSword/Info.plist` | `DPSupportedRanges` = **15.0 – 18.7.1** và **19.0 – 26.0.1** | 19.0 là số nội bộ của iOS 26; iOS 19–25 không tồn tại. `DPExploitType = Kernel`, `DPExploitRequirements = [contiguousMapping]` |
| `Dopamine/Exploits/DarkSword/Info.plist` | y hệt (15.0 – 18.7.1, 19.0 – 26.0.1) | xác nhận hai exploit độc lập cùng window |
| `Dopamine/README.md` (dòng 5) | "iOS 15.0 – 17.3.1 (arm64e), 15.0 – 18.7.1, 26.0 – 26.0.1 (A12/A13) và 15.0 – 18.7.1 (arm64)" | arm64e 15.0–17.3.1 cần thêm PAC/PPL bypass, không phải kernel exploit khác |
| `darksword-kexploit/README.md` | "Supposed to support iOS 15.0 – 26.0.1" | là *tuyên bố*, không phải đo; offset hardcode 15.x |
| `TheRealClarity/ClearSword` (bản standalone) | bảng offset chỉ 17.0 / 17.1+ / 17.4+ / 18.0+ / 26.0 | **không** phải cửa sổ hỗ trợ — chỉ là các mốc bảng offset của bản đó |

Cơ chế khác nhau, và đây mới là điều quyết định:

* **ClearSword standalone**: bảng offset rời, key theo phiên bản ⇒ giữa các mốc phải rơi về nhánh
  `else` (có `// TODO: check`).
* **Dopamine**: **không** dùng bảng theo phiên bản. Offset đọc qua
  `koffsetof(x, y)` = `gSystemInfo.kernelStruct.x.y`, được dựng trong `info.c` từ chuỗi Darwin
  (`21.0.0` → iOS 15, `21.2.0` → 15.2, `22.0.0` → 16, `24.4.0` → 18.4) và nạp động bằng
  `jbinfo_initialize_dynamic_offsets()`. Những offset mà primitive socket cần — `inpcb.socket = 0x40`,
  `inpcb.icmp6filt = 0x138 + 0x18`, `socket.usecount = 0x228`, `inpcb.list_next = 0x20` — **giống
  nhau cho cả cửa sổ 15.0+**, đúng như `darksword-kexploit` hardcode. Đó là lý do cùng một exploit
  chạy được trên 15 → 18.

⇒ Kết luận đúng: **iOS 16.7.16 nằm trong cửa sổ**; thứ cần xác minh không phải "có exploit không"
mà là **bộ offset của đúng build đó**. Code đã đổi theo hướng này (§3.5).

### 3.2 Chuỗi kỹ thuật tóm tắt (đúng như mã nguồn)

1. Tạo IOSurface 2 trang trong `PurpleGfxMem` → mapping vật lý liên tục; đặt marker; một thread
   phụ chờ "race window".
2. Cấp 1 GiB (8 × 128 MiB) "search mapping", chạm từng trang để có backing page thật; spray ~0x5800
   socket ICMPv6, chuyển mỗi fd thành fileport và lấy `inp_gencnt` qua `__proc_info`.
3. Với mỗi page offset: `pwritev(read_fd, iov{base = pc+0x3f00, len = 0x100+0xf00}, off=0x3f00)`,
   trong lúc đó thread phụ `mach_vm_map(..., VM_FLAGS_FIXED|OVERWRITE, ...)` đè mapping liên tục bằng
   mapping không liên tục → kernel copy 0xf00 byte với page vật lý **không liên quan**; syscall trả
   `-1 errno = EINVAL` ⇒ đọc OOB thành công (marker đổi).
4. Quét buffer OOB tìm tên executable (oracle) → lùi tìm `0x0000ffffffffffff` (icmp6_filt mặc định)
   → `pcb_start_offset`; so `gencnt` để biết socket nào; `inp_list.le_prev` cho ra PCB kế tiếp.
5. Ghi đè con trỏ `icmp6_filt` của control socket trỏ vào `icmp6_filt` của rw socket → `getsockopt`
   đọc 32 byte ở địa chỉ tuỳ ý, `setsockopt` ghi 32 byte ⇒ **kread/kwrite**.
6. `control_socket_pcb + 0x20`… tìm `pcbinfo → ipi_zone → zone name` → lùi page tìm
   `0x100000cfeedfacf` ⇒ `kernel_base`, `kernel_slide`.

### 3.3 Vì sao không biên dịch exploit vào AltStore

* **Không thể "tự cấp quyền" bằng code Swift trong app**: cần offset theo từng bản iOS **và** kernel
  image/primitive để sửa `sandbox` + credential của tiến trình; ClearSword chỉ làm được điều đó khi
  chạy như một app độc lập đã có KRW ổn định.
* **Rủi ro hỏng dữ liệu là thật**: exploit ghi qua fd đã `unlink` trong `/private/var/mobile/tmp`;
  thua race ở thời điểm xấu là hỏng page vật lý bất kỳ — không chấp nhận được trong một app cài ứng
  dụng cho người dùng.
* **Sai đạo đức nghề nghiệp**: một app cài đặt mà âm thầm escalate kernel đúng là định nghĩa malware.
  Yêu cầu của bạn là "cấp quyền cần cho app" — điều đó chỉ nên xảy ra khi người dùng **biết** và
  **chọn**. Và trên máy iOS 16.7.16 còn một rào cản cứng hơn: **chữ ký** (xem §3.4).

### 3.4 Rào cản thật: chữ ký, không phải phiên bản

Đây là phát hiện quan trọng nhất của đợt này, và nó giải thích vì sao "cài qua ESign rồi exploit để
lấy quyền" **không thể** là cùng một đường:

* `darksword-kexploit/entitlements.plist` yêu cầu: `platform-application`,
  `com.apple.private.security.no-sandbox`, `com.apple.private.mobileinstall.allowedSPI`,
  `com.apple.private.persona-mgmt`, `com.apple.private.tcc.allow`,
  `security.storage-exempt.heritable`, `security.AppBundles`, IOKit user-client exceptions
  (AGX*, IOSurfaceRoot*, AppleJPEGDriverUserClient, H11ANEInDirectPathClient),
  `kernel.extended-virtual-addressing`, `kernel.increased-memory-limit` — và `Makefile` ký bằng
  **`ldid -Sentitlements.plist`**, tức là dành cho binary platform/TrollStore.
* `Dopamine/Dopamine.entitlements` yêu cầu **đúng tập đó** (thêm `IOMobileFramebuffer*`). Đường cài
  chính thức của Dopamine là **TrollStore**; `sign_and_install.sh` chỉ dùng để phát triển, và
  `DOEnvironmentManager` chặn phần việc preboot/root bằng `isInstalledThroughTrollStore || getuid() == 0`.
* **AMFI chỉ cho phép entitlement restricted nếu provisioning profile cho phép nó**, và
  `platform-application` **không** profile của bên thứ ba nào cấp được. Binary ký bằng chứng chỉ bình
  thường mà mang key này sẽ bị `SIGKILL` ngay khi launch (`mac_vnode_check_signature`, exit 137).
  Chỉ trust cache hoặc một bug CoreTrust (tức TrollStore) mới cấp được.
* Các entitlement còn lại cũng thuộc nhóm restricted: `no-sandbox`, `mobileinstall.allowedSPI`,
  `persona-mgmt`, `task_for_pid-allow`.

**Hệ quả thực tế cho máy của bạn (iOS 16.7.16):**

1. Nếu cài bằng **ESign / chứng chỉ Apple**: exploit *có* cửa sổ (16.7.x nằm trong 15.0–18.7.1),
   nhưng kể cả khi chiếm được kernel, trạng thái no-sandbox **không sống qua lần chạy lại** vì blob
   entitlement không hợp lệ. Không có "quyền vĩnh viễn" cho app.
2. Nếu cài bằng **TrollStore**: đây là đường duy nhất mà binary mang được entitlement restricted —
   nhưng khi đã có TrollStore thì **không cần** exploit để cài app nữa (helper đã lo).
3. Vì vậy exploit không mở ra đường mới nào cho mục tiêu "cài app"; nó chỉ là đường *tự cấp quyền cho
   chính app*, và trên một máy ký thường thì nó không giữ được kết quả.

Đó là lý do cổng chặn đợt này thêm chiều **`signatureClass`** — một chiều *độc lập* với phiên bản iOS.

### 3.5 Cổng chặn đã ship (`KernelExploitEnvironment`) — đã sửa lại theo nguồn

```
classify(ios) = 26.0.0–26.0.1 → supported        (26.1+ / 26.0.2+ → patched)
                18.0–18.7.1   → supported        (18.7.2+ / 18.8+ → patched)
                15.0–17.4     → supported nếu là mốc bảng (x.0, 17.1, 17.4)
                                ngược lại → supportedWithCaveat   ← iOS 16.7.16 ở đây
                < 15.0        → unknown
support   = patched / MTE-hardware thắng trước (iPhone17,x · iPhone18,x · iPad17,x)
offsetSource = versionedTable (ClearSword) | runtimeDerived (kiểu Dopamine info.c)

mayCarryRestrictedEntitlements = (signatureClass == .trollStore)
isEligibleForKernelStage = support.isInPublishedWindow && mayCarryRestrictedEntitlements
canRelyOnSandboxEscape   = isEligible && sandboxAttested      // sandboxAttested chỉ true khi ĐO được
```

Bốn điểm thay đổi so với bản trước:

1. Nhánh `earlierVersionNeedsPort` **bị xoá** — nó mâu thuẫn với cả `Info.plist` của Dopamine lẫn
   README của `darksword-kexploit`.
2. Thêm `supportedWithCaveat`: trong cửa sổ nhưng phải xác minh offset cho đúng build. Ánh xạ sang
   `offsetSource.runtimeDerived`.
3. Thêm `signatureClass` (`trollStore` / `normalCertificate` / `adHoc` / `unknown`) + danh sách
   `restrictedEntitlements` là **dữ liệu**, không phải comment.
4. `AppReadinessEnvironment.kernelEnvironment(sandboxProbe:)` là **một** chỗ dựng input, dùng chung
   cho readiness card và màn hình Settings ⇒ hai chỗ không thể lệch nhau.

`reportText` in: phiên bản, phần cứng, page size, **signature class**, cửa sổ như đã công bố, phán
quyết, 2 câu tách biệt, 4 bước chuỗi exploit, 3 lý do gated, danh sách entitlement restricted + danh
sách đầy đủ. Có unit test cho từng dòng (`KernelExploitGateTests`, 16 test).

### 3.6b Rào cản cứng thứ hai — và lần này **đo được** (`KernelExploitABI`)

Rào cản thứ nhất (§3.4) là chữ ký: không sửa được bằng code. Rào cản thứ hai tôi mới tìm ra
đợt này, và nó **đo được**:

Primitive socket của chuỗi không chỉ cần offset kernel. Nó cần đọc `inp_gencnt` từ
`proc_pidfileportinfo(PROC_PIDFILEPORTSOCKETINFO)` để biết inpcb nào thuộc socket nào:

```c
// ClearSword exploit/socket.c:64-68
__proc_info(PROC_INFO_CALL_PIDFILEPORTINFO, getpid(),
            PROC_PIDFILEPORTSOCKETINFO, output_socket_port, socket_info, 0x400);
memcpy(&inp_gencnt, socket_info + 0x110, sizeof(inp_gencnt));   // ← hằng số cứng
```

`0x110` **không phải** offset kernelcache. Nó là tổng của hai layout trong **header userspace**:

```
struct socket_fdinfo { struct proc_fileinfo pfi; struct socket_info psi; };
sizeof(proc_fileinfo)                          = 0x18   (u32,u32,off_t,i32,u32)
offsetof(socket_info, soi_proto.pri_in.insi_gencnt) = 0xF8
  0x88 (vinfo_stat)  +  0x88 soi_so  +  0x90 soi_pcb
+ 0x98..0xA0 (type, protocol, family) + 0xA4..0xB0 (7 short)
+ 0xB0..0xB8 (error, oobmark) + 0xB8..0xE8 (rcv, snd)
+ 0xE8..0xF0 (kind, rfu) + 0xF0 fport + 0xF4 lport → 0xF8 gencnt
⇒ 0x18 + 0xF8 = 0x110   ✔ khớp đúng hằng số của port
```

Tôi **không** suy luận bằng mắt: đã tải `bsd/sys/proc_info.h` của 4 tag XNU mà các bản iOS
16 → 26 dùng (`xnu-8020.121.3`, `xnu-10002.1.13`, `xnu-11215.1.10`, `xnu-12377.1.9`), thấy
`vinfo_stat` / `socket_info` / `in_sockinfo` **giống nhau từng byte**, rồi biên dịch lại struct
bằng `gcc` và đo:

```
proc_fileinfo.size   = 0x18
&psi - &fdinfo       = 0x18
gencnt               = 0xf8
READ OFFSET          = 0x18 + 0xf8 = 0x110   ← khớp chính xác
```

**Vì sao đây là rào cản cứng:** nếu offset này trôi, port sẽ so `gencnt` rác với danh sách socket
đã spray → không bao giờ khớp → chain chết **trước khi** race được thử, với triệu chứng "không tìm
thấy socket" chứ không phải một lỗi rõ ràng. Và vì nó là layout header chứ không phải offset kernel,
nó **không** kiểm được bằng cách so bảng offset kernelcache.

**Fix đã ship (an toàn, 3 syscall, không spray/không race/không ghi gì ngoài tiến trình):**

* `AltStore/ForkKit/JIT/KernelExploitABI.swift` — mã hoá contract (0x18 / 0xF8 / 0x110,
  `sizeof(socket_info) = 0x168`, syscall 336 / call 6 / flavor 3 / buf 0x400), hàm `verify(buffer:)`
  thuần (testable offline) trả về `matches` / `drifted` / `unexpected` / `notMeasured`.
* `AltStore/Install/SocketABIProbe.swift` — đo thật: `socket(AF_INET6, SOCK_DGRAM, IPPROTO_ICMPV6)`
  → `fileport_makeport` → `syscall(336, 6, getpid(), 3, port, buf, 0x400)` → đọc tại `0x110` →
  đóng fd + deallocate port. Sandbox chặn bước nào thì trả `notMeasured` (không hề "đoán là đúng").
* `KernelExploitPreconditions` — liệt kê **đủ 5** điều kiện tiên quyết, giữ riêng điều kiện
  **không thể biết trước** (`raceOutcome`) thay vì giả vờ nó là một bước kiểm tra:
  `signatureClass` · `fileportABI` · `contiguousMapping` · `offsets` · `raceOutcome`.
* Gate/report/readiness đều hiển thị: `kernel.abi.readOffset=0x110`, `kernel.abi.measured=…`,
  và dòng "not knowable in advance" cho race.

Lưu ý trung thực: `offsets` **luôn** là `nil` (chưa xác minh cho bất kỳ máy nào), nên
`measurableChecksPass` vẫn **false** — đúng như thiết kế fail-closed. ABI khớp chỉ **bỏ đi một lý
do có thể sai**, không làm kernel stage chạy được.

### 3.6 Phép đo sandbox (`SandboxEscapeProbe`)

| Probe | Ý nghĩa |
|---|---|
| `list /Applications`, `/var/mobile/Library/Preferences`, `/var/containers/Bundle/Application` | sandbox chặn `file-read-data` ngoài container |
| ghi file trong `/var/mobile/Library/AltStore` (tạo rồi xoá) | quyền ghi ngoài container |
| `open("/dev/disk0", O_RDONLY)` | cần sandbox operation `disk-image` |
| `geteuid()` | 0 chỉ sau khi patch credential |
| `SYS_csops` vs libc `csops` trên `getpid()` | phát hiện hook csops userland (đúng hiện tượng log Build 101) |

Kết quả được lưu vào readiness (`sandbox.state`), Server Alt log, và report. **Không** dùng để "bật"
đường cài đặc quyền — chỉ để nói sự thật.

---

## 4. Kiểm chứng

| Kiểm tra | Kết quả |
|---|---|
| `swift test` (ForkKit, Linux) | **396/396 pass** (Build 101: 347 → 102 v1: 378 → v2: 383 → 103: 396) |
| `swiftc -parse` toàn bộ file sửa/mới | pass (`SWIFTC_PARSE_DONE`) |
| `scripts/pbxproj-fork-files.py --verify` | 81 file trong AltStore target |
| `scripts/pbxproj-lint.py` | valid old-style plist, 1452 objects |
| `scripts/ios16-audit.py --root AltStore` | không có API iOS 17-only không guard |
| `scripts/verify-fork-targets.sh` | 5/6 nhóm pass; nhóm 6 (AltSign gitlink) **không kiểm được trong sandbox** vì `Dependencies/AltSign` là submodule và workspace không có `.git` — sẽ pass trên CI |

Test mới:

* `Tests/ForkKitTests/ESignBridgeTests.swift` (17 test): identity, quy tắc action, URL import
  (decode round-trip), `outcomeIsObservable == false`, thứ tự trong thang, chống vòng lặp, đã cài sẵn.
* `Tests/ForkKitTests/KernelExploitABITests.swift` (13 test): phép cộng `0x18 + 0xF8 = 0x110` khớp
  hằng số của port; layout lệch ⇒ `matchesOpenSource == false`; `gencnt` đúng chỗ ⇒ `matches` kèm
  giá trị; `gencnt` trôi sang chỗ khác ⇒ `drifted`; buffer rỗng ⇒ `unexpected` (khác `drifted`);
  buffer ngắn không đọc tràn; chỉ `matches` mới `isSatisfied`; precondition: thiếu/`false`/đủ, và
  `raceOutcome` **không** bao giờ là điều kiện "đã kiểm"; report/evidence chứa đủ dữ kiện.
* `Tests/ForkKitTests/KernelExploitGateTests.swift` (16 test): cửa sổ iOS 26 (kể cả 26.0.2 → patched)
  và iOS 18 (18.7.1 vs 18.7.2); **iOS 15/16 nằm trong cửa sổ** (`supported` / `supportedWithCaveat`);
  không phiên bản nào trong cửa sổ bị từ chối; `offsetSource` theo phiên bản; loại trừ MTE;
  **`signatureClass` = normalCertificate ⇒ không eligible** dù phiên bản đúng; TrollStore trong cửa
  sổ ⇒ eligible nhưng vẫn chưa privileged; "eligible ≠ escaped"; "patched không thể attested";
  evidence/report chứa đủ dữ kiện và cả danh sách `restrictedEntitlements`.

---

## 5. Việc còn lại / đề xuất đợt sau

1. **Push + CI**: đợt này **chưa push** (workspace không có `.git`); cần token như các đợt trước để
   `git clone → sync → swift test → push` và chạy `Build` workflow (3 job). Bản Build 101 đã xanh
   3/3 sau 3 lần rerun; runner `macos-26` đợt đó có lúc bị huỷ khi đang queue.
2. **ESign handoff trên máy thật**: cần 1 lần chạy thật để `handoffVerified` = true. Nếu ESign không
   hiện trong sheet "Open in…", xem `install.plan` + `esign=[…]` trong log để biết nó có được
   LaunchServices thấy không.
3. **Nếu bạn vẫn muốn nhánh exploit** (tôi không khuyến nghị trên máy này, lý do ở §3.4): trình tự
   đúng là (a) cài AltStore bằng **TrollStore** — điều kiện duy nhất để binary mang được entitlement
   restricted; (b) dựng bộ offset cho **đúng build 20H392** (theo kiểu `info.c` của Dopamine: dựng
   lúc chạy từ Darwin version, không dùng bảng cứng); (c) port `Exploits/ClearSword` thành một module
   **riêng, có màn hình xác nhận** trước khi chạy; (d) chỉ khi nó **đo được** thoát sandbox thì
   `sandboxAttested` mới được đặt và `canRelyOnSandboxEscape` mới bật. Lưu ý (a) đã làm cho (c)
   không còn cần thiết cho mục tiêu cài app.
