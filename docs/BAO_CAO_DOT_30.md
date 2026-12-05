# BÁO CÁO ĐỢT 30 — Phân tích sâu kiến trúc, gốc rễ JIT, và đường ESign/exploit

> Môi trường kiểm chứng: sandbox Linux, chỉ `python3`. KHÔNG Xcode/macOS/thiết bị iOS.
> Mọi khẳng định dưới đây gắn nhãn **[KC]** (đã kiểm chứng bằng mã nguồn/nguồn sơ cấp),
> **[SL]** (suy luận có cơ sở), **[GĐ]** (giả định). Không có khẳng định "đã chạy trên iOS".
> Nguyên tắc: không tin report trước; mỗi kết luận đều đối chiếu nguồn sơ cấp.

---

## PHẦN A — Kiến trúc fork: vì sao nó chạy được không cần PC

### A.1 Bản chất
AltStore upstream coi "server" là **một máy khác** (Mac/PC chạy AltServer) nói chuyện qua USB/Wi-Fi
(`Server.ConnectionType.local/network`). Fork này nhúng chính AltServer **vào trong app** và nói chuyện
qua **loopback trong cùng process** — nên không cần PC, không cần daemon jailbreak.

```
AltStore app (TrollStore build: no-sandbox + platform + task_for_pid-allow + mobileinstall SPI)
 ├─ EmbeddedServer (in-process, foreground-only)
 │    ├─ LoopbackConnection / LoopbackChannelPair   (ALTConnection, framing 4-byte length + payload)
 │    ├─ EmbeddedServerRequestHandler               (cùng request set với AltDaemon XPC)
 │    │    ├─ Anisette        → LocalAnisetteProvider (AuthKit trong app → fallback anisette-v3)
 │    │    ├─ PrepareApp/BeginInstallation → LocalAppInstaller
 │    │    ├─ Install/RemoveProvisioningProfiles, RemoveApp
 │    │    └─ EnableUnsignedCodeExecution → OnDeviceJITAttacher
 │    └─ ServerManager.connect(to: .embedded)  ← FindServerOperation ưu tiên embedded
 └─ UI: AppManager / JITViewController / Settings
```

**[KC]** Điểm mấu chốt khiến mọi operation cũ chạy lại được mà không sửa: `SendAppOperation` gửi **file URL**
(thay vì bytes) khi `connectionType == .local || .embedded`; `PrepareAppRequest.fileURL` là authoritative vì
client và server chia sẻ filesystem. (docs/EMBEDDED_SERVER.md §3; EmbeddedServerRequestHandler.)

### A.2 Cài app — thang chiến lược quyết theo ARTEFACT, không theo thiết bị
**[KC]** `InstallStrategyPlan.plan(profile:helperAvailable:fakeSignAvailable:)`:
1. `trollstore-helper` — khi có trollstorehelper (ldid + CoreTrust bypass, nhận MỌI ipa, không Apple ID, không hết hạn).
2. `apple-signed` — khi ipa có `embedded.mobileprovision` (hoặc unknown): `LSApplicationWorkspace installApplication:withOptions:[AllowInstallLocalProvisioned]`.
   installd tự cài profile trong bundle (`_installEmbeddedProfileInBundle`), KHÔNG cần ghi `/var/MobileDevice/ProvisioningProfiles`.
3. `trollstore-fakesign` — chót cùng, chỉ khi có CoreTrust bypass; nếu không → `0xe800801c`.

Bài học log.zip-8 (2026-11-28): bản cũ chọn mode theo THIẾT bị → fake-sign mọi ipa kể cả ipa Apple đã ký → 0xe800801c.
Bản hiện tại chọn theo ARTEFACT (IPAZipIndex: embedded/absent/unknown). iOS 26 `LSApplicationWorkspace` trả `-4` (unimpErr)
→ nhánh `IXAppInstallCoordinator` (chỉ appleSigned). **[KC]** (InstallStrategyPlan.swift, LocalAppInstaller.swift.)

### A.3 Anisette, self-install, vòng đời
- **[KC]** Anisette: AuthKit (`AKAppleIDSession`, local, không lộ gì) → khi Apple từ chối (code 20) fallback anisette-v3
  (WebSocket provisioning, `adi_pb`), lưu cờ `fork.anisette.authKitRejected`. (LocalAnisetteProvider, AnisetteV3Client.)
- **[KC]** Self-install (refresh chính AltStore): stage ipa vào app group `group.io.altstore.AltStore/io.altstore.self-install-staging`
  (sống qua thay bundle) → trả progress 1.0 → delay 2s → installd (tránh tự kill giữa lúc trả lời). (SelfInstallStager.)
- **[KC]** Server chỉ chạy foreground; background → `EmbeddedServerCoordinator.suspendIfIdle`; external-work session
  (Shortcuts refresh / Enable JIT) giữ server tới khi xong. `setState` post notification trên main (fix crash autolayout off-main).

### A.4 Vì sao bản TrollStore có đủ quyền
**[KC]** `AltStore-TrollStore.entitlements`: `get-task-allow`, `task_for_pid-allow`, `platform-application`,
`com.apple.private.persona-mgmt`, `com.apple.private.security.no-sandbox`/`no-container`, mobileinstall SPI,
InstallCoordination, authkit.private, springboard/frontboard.launchapplications… TrollStore giữ nguyên entitlement tuỳ ý
khi re-sign (CoreTrust bypass). **KHÔNG** có `dynamic-codesigning`/`cs.debugger` (banned iOS15+/A12+). Đây là nền tảng
để JIT pairing-free và cài app không cần PC. Bản ESign (ký thường) KHÔNG có các entitlement này → bị sandbox → Phần C.

---

## PHẦN B — JIT: gốc rễ thật, đối chiếu XNU

### B.1 Cơ chế kernel của JIT (nguồn sơ cấp apple/darwin-xnu)
JIT trên iOS = cho phép process chạy trang nhớ self-modified (W^X). Kernel chỉ放行 khi process bị "debug".
Cờ quyết định là `CS_DEBUGGED = 0x10000000` trong `p_csflags`.

**[KC] `cs_allow_invalid()` (bsd/kern/kern_cs.c):**
```c
if (0 != mac_proc_check_run_cs_invalid(p)) return 0;   // AMFI: target cần get-task-allow/run-unsigned
p->p_csflags &= ~(CS_KILL | CS_HARD);
if (p->p_csflags & CS_VALID) p->p_csflags |= CS_DEBUGGED;  // CHỈ set khi CS_VALID
vm_map_cs_debugged_set(get_task_map(p->task), TRUE);      // cho phép W^X trong vm_map
```
→ Điều kiện CẦN để DEBUGGED được đặt: (1) AMFI cho phép chạy cs-invalid (entitlement của TARGET), (2) `CS_VALID`.

**[KC] `ptrace(PT_ATTACHEXC)` (bsd/kern/mach_process.c:243→275):** sau khi `kauth_authorize_process(CANTRACE)` pass:
```c
cs_allow_invalid(t);   // target
cs_allow_invalid(p);   // tracer (AltStore)
proc_reparentlocked(t, p, ...); psignal(t, SIGSTOP);
```
→ Attach của fork ĐÚNG là đặt DEBUGGED lên target ngay lúc attach (nếu AMFI cho). Detach sau đó không xoá DEBUGGED.

**[KC] `ptrace(PT_TRACE_ME)` (mach_process.c:208):** `cs_allow_invalid(p)` (child) + `cs_allow_invalid(pproc)` (parent).
→ Self-JIT bằng child PT_TRACE_ME đặt DEBUGGED cho CẢ AltStore (parent) lẫn child. Đúng như comment trong TrollStoreJIT.

**[KC] `csops(CS_OPS_STATUS)` (bsd/kern/kern_proc.c::csops_internal):**
```c
retflags = pt->p_csflags;
if (cs_process_enforcement(pt)) retflags |= CS_ENFORCEMENT;
if (csproc_get_platform_binary(pt)) retflags |= CS_PLATFORM_BINARY;
... // KHÔNG có nhánh nào che CS_DEBUGGED, kể cả forself
copyout(&retflags, uaddr, sizeof(uint32_t));
```
→ **KHÔNG có "libc mask CS_DEBUGGED".** libc `csops` = wrapper syscall 169. Mọi process đọc csops của CHÍNH pid mình
đều thấy đúng `p_csflags`. **Lý thuyết "libc mask" trong BAO_CAO_DOT_29 là SAI** (đã dẫn các đợt trước đi sai hướng).
Khác biệt raw 0x36003005 vs "libc" 0x26003005 = chênh đúng bit DEBUGGED → gần như chắc chắn là **hai lần đọc khác thời điểm**
(trước attach = chưa DEBUGGED, sau attach = có), bị ngộ nhận thành mask. [SL]

### B.2 App đích kiểm JIT thế nào (PojavLauncher — nguồn sơ cấp)
**[KC]** `Natives/utils.m`:
```c
BOOL isJITEnabled(BOOL checkCSFlags) {
    if (!checkCSFlags && (getEntitlementValue(@"dynamic-codesigning") || isJailbroken)) return YES;
    int flags; csops(getpid(), 0, &flags, sizeof(flags));
    return (flags & CS_DEBUGGED) != 0;   // gọi với true → chỉ cần CS_DEBUGGED trên pid của chính nó
}
```
**[KC]** `Natives/JavaLauncher.m`: JVM chạy **IN-PROCESS** — `dlopen(libjli)` → `dlsym("JLI_Launch")` → gọi thẳng
`pJLI_Launch(...)`; env `HACK_IGNORE_START_ON_FIRST_THREAD=1` ("Runs JVM in a separate thread"). KHÔNG spawn tiến trình JVM riêng.
→ **CS_DEBUGGED trên pid Pojav LÀ ĐỦ** cho Java JIT. Không có "app con cần bật JIT riêng".

### B.3 Verifier của fork có "gian" không? — KHÔNG
**[KC]** `JITTargetVerifier.evaluate` (ForkKit/JIT/JITVerification.swift):
- L3 `csOK = hasDebugged && !CS_KILL && !CS_HARD && !CS_KILLED && !P_TRACED` — bắt buộc DEBUGGED trên CHÍNH pid target.
- L7 `sustainedOK = postAlive && postNotTraced && postHasDebugged`.
- `passed = (passedCount == totalCount)` (7/7).
→ Nếu báo 7/7 thì pid đó THẬT SỰ có DEBUGGED tại lúc verify và sau probe. Không có cửa false-success trong verifier.
`TrollStoreJIT.attachDetachAndVerify` cũng chỉ `succeeded` khi `csDebugged && !csUnsafe && detachedCleanly`. Chặt.

### B.4 Vậy vì sao "báo thành công nhưng vào app không có JIT"? — GỐC RỄ [SL]
Vì verifier chặt + Pojav chỉ cần DEBUGGED trên pid nó + csops không mask, nên mâu thuẫn chỉ có thể là **VÒNG ĐỜI/ĐỒNG NHẤT PID**:
1. **Relaunch sau verify (khả dĩ nhất):** JIT là per-process, mất khi exec/relaunch. Nếu app đích được launch→attach→verify
   rồi sau đó relaunch (user tắt/mở lại, SpringBoard/RunningBoard khởi động lại, hoặc chính app respawn), pid mới KHÔNG có DEBUGGED
   → Pojav "Checking for JIT". Thông báo "JIT stays on until you quit the app" là đúng, nhưng người dùng thường relaunch mà không biết.
2. **Attach nhầm pid / pid stale:** `enableJIT` resolve pid lúc bắt đầu; nếu app vừa launch chưa vào process list, hoặc resolve theo
   executable-name trùng, có thể attach một pid không phải pid foreground người dùng thấy.
3. **Report trước đo nhầm tiến trình:** "7/7" có thể là self-JIT của AltStore hoặc probe child, không phải Pojav thật (không log đối chứng). [GĐ]
4. **AMFI từ chối target thiếu get-task-allow:** khi đó `cs_allow_invalid` không set DEBUGGED → helper FAIL (không false-success).
   Trường hợp này báo lỗi đúng, không phải "thành công giả". IPA re-sign kiểu `com.ncs.gbox.*` có thể thiếu get-task-allow. [SL]

**Kết luận hướng sửa đúng:** không phải "sửa verifier" (nó đã đúng), mà là **giữ JIT sống theo vòng đời app**:
theo dõi pid foreground của app đích, tự re-attach khi relaunch (trong lúc AltStore foreground), cho "verify live" trên đúng
pid đang chạy, và thông báo trung thực theo từng lần chạy. → `JITLiveSession` (mới).

### B.5 Hai đường JIT theo yêu cầu
- **Pairing-free (tự thân kiểu TrollStore):** `TrollStoreJIT` — root helper persona 99 → direct `ptrace(PT_ATTACHEXC)`→SSTOP sync→`PT_DETACH`;
  hoặc in-process `ALTPtrace`; self thì `PT_TRACE_ME` child. Không cần file pairing, không app ngoài. **[KC] đúng cơ chế XNU.**
- **Pairing (debugserver):** `OnDeviceJITAttacher.attachViaDebugServer` — iOS≤16 lockdown TCP (Marco/Polo, DDI, DVTSecureSocketProxy→debugserver);
  17.0–17.3 CoreDeviceProxy→RSD; ≥17.4 RPPairing tunnel→RSD→DDI→DebugProxy. Cần pairing file + DDI. Giữ nguyên (cơ chế AltServer chuẩn).
- **TXM (iOS26 A12+):** brk 0xf00d/0x69 cần debugserver tại chỗ; pairing-free ptrace KHÔNG đủ trên TXM → phải pairing. [KC] comment mã.

---

## PHẦN C — Đường ESign + exploit kernel ("clearsword"/Dopamine)

### C.1 ESign là gì trong fork
**[KC]** Cài IPA ký thường (ESign/SideStore/AltStore ký bằng cert Apple + embedded.mobileprovision) = strategy `.appleSigned` ĐÃ CÓ.
Cài được. NHƯNG app ESign chạy **sandboxed**, KHÔNG có `no-sandbox`/`task_for_pid-allow`/`platform-application`/mobileinstall SPI
→ embedded server không đủ quyền cài app khác, không bật JIT pairing-free, không đọc keychain sync… Đây là lý do bản TrollStore
khác bản ESign. Yêu cầu user: vào app ESign → exploit kernel → no-sandbox + đủ quyền → mọi chức năng chạy thật.

### C.2 ClearSword — nguồn sơ cấp (TheRealClarity/ClearSword)
**[KC]** CVE-2025-43520 "DarkSword": race trong `cluster_write_contig`/`cluster_read_contig` (tầng cluster IO vnode).
Core C ~1634 dòng. Primitive: chồng lấn `inpcb->icmp6filt` của socket ICMPv6 → đọc/ghi kernel tuỳ ý qua
`getsockopt/setsockopt(IPPROTO_ICMPV6, ICMP6_FILTER)` (`early_kread64`/`early_kwrite64`, chunk 32B).
`clearsword_run()` → `offsets_init()` → `pe()` (phys_oob + free_thread + socket) → kernel_base/slide → `find_self_proc`/`task_from_proc`/`pmap_from_task`.
**[KC] Hỗ trợ phiên bản:** `offsets_init` chặn ≥26.1; có nhánh 26.0 / 18.x / 17.4 / 17.1 / **else (<17.1, gồm 16.x)**.
Nhánh else: `inpcb_icmp6filt=0x150, socket_so_count=0x22c, socket_so_background_thread=0x288 (TODO: check), thread_t_ro=0x358 (changes a lot per device), thread_ro_proc=0x10`.
→ **16.7.16/A11 nằm trong nhánh else nhưng offset CHƯA được tác giả xác minh** (ghi TODO). Không có gì đảm bảo chạy đúng trên máy user.
**[KC] ClearSword KHÔNG làm post-exploit** (không patch sandbox/csflags/ucred). ViewController chỉ gọi `clearsword_run()` rồi báo "done".
→ Muốn no-sandbox/đủ quyền phải tự viết post-exploit (như Dopamine).

### C.3 Dopamine làm post-exploit thế nào (mô hình tham khảo)
**[SL]** (từ cấu trúc Dopamine + kiến thức XNU): sau khi có kernel r/w, Dopamine:
1. Tìm `proc` của chính mình (duyệt `allproc` hoặc từ thread→proc như ClearSword).
2. `p_csflags`: set `CS_PLATFORM_BINARY | CS_DEBUGGED | CS_GET_TASK_ALLOW | CS_INSTALLER`, xoá `CS_KILL | CS_HARD | CS_RESTRICT | CS_REQUIRE_LV | CS_ENFORCEMENT`.
3. Sandbox escape: gỡ `p_ucred->cr_label`/sandbox slot (đặt về kernel sandbox / NULL) để process thoát container.
4. `p_ucred->cr_uid = 0` (root) nếu cần; cấp task port (`task_for_pid` access), `itk_self`/`itk_sself`.
5. Nạp trustcache / patch AMFI / platformize để các chức năng khác chạy.
Tất cả phụ thuộc **offset struct proc/ucred/task/pmap THEO BUILD + CHIP**. Dopamine dùng **XPF (XNU Patch Finder)** để dò offset lúc chạy.
Không có XPF/offset xác minh → phải **FAIL-CLOSED** (từ chối chạy), tuyệt đối không đoán offset (đoán sai = kernel panic).

### C.4 Thiết kế tích hợp trung thực (scaffold trong repo)
Nguyên tắc: **không phá build hiện tại**, **mặc định TẮT**, **fail-closed**, **ghi rõ CHƯA kiểm chứng on-device**.
- `AltStore/KernelExploit/ClearSword/` — vendor core C gốc (giữ nguyên, ghi nguồn TheRealClarity/ClearSword, MIT/theapplewiki).
- `AltStore/KernelExploit/post_exploit.{h,c}` — post-exploit TỔNG QUÁT theo offset (nhận bảng offset, không hardcode đoán):
  patch p_csflags, sandbox escape, cr_uid, task port. Trả lỗi nếu offset = 0 (chưa xác minh).
- `AltStore/KernelExploit/KernelOffsetProfile.swift` — bảng offset theo (iOS build, chip); 16.7.16/A11 = `nil` (chưa bring-up) → fail-closed.
- `AltStore/KernelExploit/ESignLaunchEscalator.swift` — hook lúc launch (chỉ bản ESign), gated sau `#if ALTSTORE_KERNEL_EXPLOIT`
  + user opt-in + kiểm tra version/chip + offset profile. Mặc định KHÔNG biên dịch vào target.
- `AltStore/KernelExploit/README.md` — hướng dẫn bring-up, cảnh báo panic, checklist xác minh trên thiết bị.
- Cài đặt: `.appleSigned` đã hỗ trợ ESign; thêm `ESignEnvironment` nhận biết app bị sandbox để hiện tuỳ chọn escalation.

### C.5 Cảnh báo & phạm vi trung thực
- **[KC]** Không thể biên dịch/chạy exploit trong sandbox (không clang-arm64/Xcode/thiết bị). Code exploit là SCAFFOLD logic, CHƯA kiểm chứng.
- **[GĐ]** Offset 16.7.16/A11 chưa xác minh → module fail-closed cho tới khi bring-up trên thiết bị thật.
- Rủi ro: exploit kernel sai offset → **kernel panic / treo máy**; chỉ chạy trên máy CỦA USER, đã sao lưu, chấp nhận rủi ro.
- Khuyến nghị: với iPhone A11 iOS 16.7, **palera1n (checkm8)** là đường jailbreak ổn định hơn nhiều so với exploit kernel userspace;
  sau jailbreak, cài AltStore bản TrollStore/daemon là đủ quyền, KHÔNG cần exploit trong app. [SL]

---

## PHẦN D — Việc đã sửa trong đợt này
1. `AltStore/JIT/JITLiveSession.swift` (MỚI): theo dõi pid foreground app đích, tự re-attach khi relaunch, verify-live, thông báo trung thực.
2. `AltStore/Operations/EnableJITOperation.swift`: khởi động JITLiveSession sau khi bật thành công; thông điệp theo từng lần chạy.
3. `AltStore/KernelExploit/*` (MỚI): scaffold ClearSword + post-exploit + offset-profile fail-closed + ESign escalator (mặc định TẮT).
4. `docs/BAO_CAO_DOT_30.md` (file này) + `/home/user/WORKLOG.md`.

## PHẦN E — Còn nợ / cần user
- Xác nhận model + chip + iOS chính xác (16.7.16? A11?).
- Log máy thật (Diagnosis export) nếu có để đối chứng pid nào được verify.
- Bring-up offset kernel trên thiết bị (không đoán); hoặc chọn palera1n cho A11.
- Build + test trên macOS/Xcode/thiết bị (ngoài khả năng sandbox).
