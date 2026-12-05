# JIT — viết lại 2 nhánh (TrollStore-style / SideStore-style)

> Toàn bộ JIT cũ đã XOÁ: `AltStore/JIT` cũ (11 file ~7.5k dòng: TrollStoreJIT,
> JITRuntimeProbe 6-layer verification, JITLiveSession, JITEndpointDiscovery,
> DeveloperDiskImageService, JITAppLauncher…), `ForkKit/JIT` (JITVerification
> 1.5k dòng), `OnDeviceJITAttacher`, `EnableJITOperation` cũ, `AltJIT` probe children,
> 2 test file. Lý do: cơ chế cũ báo "success" hết các lớp nhưng app cần JIT vẫn
> không có JIT — vì không lớp nào thực sự kiểm chứng flag trên pid ĐANG CHẠY của
> target, và cơ chế tự-attach phức tạp nhiều tầng đã sai từ gốc.

## 0. Cơ chế thật của JIT trên iOS (nền tảng của cả hai nhánh)

Một debugger attach vào process sẽ set `CS_DEBUGGED` cho process đó, và flag
**tồn tại sau khi detach** → process được `mmap(MAP_JIT)`. Hai bằng chứng nguồn:

1. **TrollStore** (`RootHelper/jit.m`, gọi qua `apple-magnifier://enable-jit`):
   ```objc
   pid = [RBSProcessHandle handleForPredicate:
          [RBSProcessPredicate predicateMatchingBundleIdentifier:bundleID]].rbs_pid;
   ptrace(PT_ATTACHEXC, pid, 0, 0);
   usleep(100000);
   ptrace(PT_DETACH, pid, 0, 0);
   ```
2. **SideStore** (minimuxer `debugApp`): pairing file → lockdown → Apple's
   debugserver attach → cùng trạng thái CS_DEBUGGED.

Lưu ý nguồn TrollStore README: entitlement `dynamic-codesigning` (và
`com.apple.private.cs.debugger`) **bị ban trên iOS 15+/A12+** — app mang entitlement
đó crash lúc launch. Vì vậy "JIT qua entitlement" là đường KHÔNG TỒN TẠI cho TrollStore
build, chứ đừng nói build ký thường. Cả hai nhánh dưới đây đều đi qua attach — đúng
như TrollStore/SideStore làm.

## 1. Nhánh A — TrollStore-style (không cần pairing, không app ngoài)

`AltStore/JIT/JITBranchA.swift` — chuỗi y hệt jit.m của TrollStore, chạy ngay trong
process:

1. Resolve pid TẠI THỜI ĐIỂM attach bằng `RBSProcessPredicate`/`RBSProcessHandle`
   (không cache pid — JIT là per-process, target restart là mất flag).
2. `ptrace(PT_ATTACHEXC, pid)` → `usleep(100_000)` → `ptrace(PT_DETACH, pid)`.
3. **Verifier (thay cho 6-layer theatre cũ):** `csops(SYS_csops=169, CS_OPS_STATUS)`
   trên pid đó PHẢI thấy `CS_DEBUGGED` sau attach. Không thấy = báo lỗi thật, không
   bao giờ báo success.

Context đặc quyền, thử theo thứ tự:
- TrollStore build (no-sandbox + platform-application);
- build bất kỳ SAU KHI DarkSword escalation thành công (root + unsandboxed);
- fallback: **persona-root child** — `posix_spawnattr_set_persona_np(99)` + uid/gid 0
  (đúng `spawnRoot` của TrollStore `Shared/TSUtil.m`, cần entitlement
  `com.apple.private.persona-mgmt` mà TrollStore entitlements của fork đã có). Child
  re-exec chính binary với `--ds-jit-child <pid>`; `main.swift` dispatch trước UIKit,
  child attach→detach→verify→`_exit`.

## 2. Nhánh B — SideStore-style (pairing file)

`AltStore/JIT/JITBranchB.swift` + `JITPairing.swift`:

1. Import file pairing (`.mobiledevicepairing`) — validate bằng
   `idevice_pairing_file_from_bytes` trước khi ghi đĩa.
2. Lockdown session loopback TCP 62078: `idevice_new_tcp_socket → lockdownd_new →
   lockdownd_start_session(pairing)` — đúng mô hình minimuxer của SideStore.
3. `lockdownd_start_service(client, "com.apple.debugserver", &port, &ssl)`.
4. GDB RSP: `$vAttach;<pid>` (debugserver attach, CS_DEBUGGED) → `$D` detach →
   verify csops như nhánh A.

**Giới hạn trung thực:** khi `ssl=true` (mọi iOS hiện đại), stream debugserver cần
TLS với host identity trong pairing record. Bundled idevice 0.1.68 KHÔNG phơi API
TLS cho service connection (adapter chỉ tạo được từ CoreDevice tunnel iOS 17+).
Nhánh B chạy trọn vẹn đường non-SSL và trả về lỗi RÕ RÀNG cho đường SSL kèm chỉ dẫn
(embed minimuxer của SideStore, hoặc nâng idevice). Đây là bring-up item, không phải
failure bị giấu.

## 3. Điều phối

`JITController.swift`: capability (TrollStore build? DarkSword escalated? có pairing?)
→ thử nhánh A → fail thì nhánh B → chỉ success khi verifier Pass. Entry points giữ
nguyên cho UI cũ: context menu "Enable JIT" ở My Apps → `AppManager.enableJIT` →
`JITController`; embedded server request `enable-jit` → cùng đường; Settings →
Enable JIT → màn hình mới (capability + import pairing + log).

## 4. JIT cho AltStore itself

Sau escalation, patch csflags đã đặt `CS_DEBUGGED` cho chính AltStore ⇒ self-JIT là
câu hỏi capability, không cần attach (không thể ptrace chính mình — build 91 cũ đã
chứng minh). `JITController.selfJITState()` phản ánh trạng thái thật qua csops.

## 5. Kiểm chứng

- ✅ `scripts/darksword-check.py`: attach phải có verify csops, 100ms delay đúng,
  persona fallback, RSP vAttach/D, pairing flow, child entrypoint trước UIKit.
- ✅ `scripts/app-bridge-typecheck.py` (Linux CI): type-check controller + branch A
  + JITSupport/JITTarget; Branch B được pin bằng regex bề mặt FFI idevice.
- ❌ Chưa chạy trên thiết bị thật sau khi viết lại.
