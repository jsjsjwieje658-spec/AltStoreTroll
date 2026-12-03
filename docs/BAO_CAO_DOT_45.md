# Báo cáo đợt 45 — Bản vá đợt 44 có thật tới được gate không? Và bức tường kế tiếp tên gì

Ngày: 2026-12-03. Loại việc: **audit lại chính bản vá đợt 44** (Nguyên tắc 3 + 5), không thêm
tính năng. Kết quả: chuỗi nhân quả **đã kiểm chứng bằng chạy thật**, và bức tường kế tiếp đã
có tên chính xác.

> **Trạng thái push: VẪN CHƯA PUSH.** Môi trường không còn `~/.git-credentials` (xem đợt 44).
> Commit nằm local.

---

## A. Vì sao phải audit

Đợt 44 sửa một phép so sánh **bên trong resolver**. Nhưng triệu chứng user thấy là:

```
Preflight (escalate): refused — No verified kernel offsets for this device
kexp.gate.offsets  FAILED  offsets-unavailable
```

Dòng này xuất hiện ở **preflight, trước khi bất kỳ run nào chạy**. Vậy sửa resolver chỉ có
ích nếu **mọi mắt xích phía sau** đều thông. Đợt 44 đã **ngầm giả định** điều đó. Đợt này
đi kiểm từng mắt xích, không tin giả định.

## B. Chuỗi nhân quả — ĐÃ KIỂM CHỨNG

| Mắt xích | Ở đâu | Trạng thái |
|---|---|---|
| resolver trả `.resolved(chain)` | `KernelChainResolver.resolve()` | đợt 44 sửa |
| dựng `KernelLearnedProfile(chain:)` | `KernelExploitController.swift:618` | có |
| lưu vào store | `:625` `Self.profileStore.remember(profile)` | có, **điều kiện `isUsable`** |
| `isUsable` | `KernelOffsetProfileStore.swift:50` — cần build/machine khác rỗng, `verifiedAt > 0`, prior usable, `procRoPCSFlags != 0`, `procRoPUcred != 0` | chain máy thật (0x1c / 0x20) **thoả** |
| đọc lại theo build+machine | `store.profile(build:machine:)` — kiểm lại `isUsable` + khớp build + khớp machine | có |
| `KernelOffsetProfile.current()` | `KernelOffsetProfile.swift:113–119` — file JSON trước, **rồi learned store** | **có** (đây là mắt xích tôi ngờ nhất) |
| vào preflight | `KernelExploitController.swift:366` `hasVerifiedOffsetProfile: KernelOffsetProfile.current() != nil` | có |
| gate 4 | `ExploitPreflight.swift:163` `guard input.hasVerifiedOffsetProfile` | có |

⇒ **Đợt 44 thật sự mở được `kexp.gate.offsets`**, với điều kiện: **một lần chạy probe phải
resolve thành công trước** để học profile. Escalate không tự nhiên mà qua.

### Đã chứng minh bằng chạy thật, không chỉ đọc code

`Tests/ForkKitTests/KernelEscalateGateChainTests.swift` — 4 test chạy toàn bộ đoạn ForkKit
của chuỗi, dùng đúng số của máy user (iPhone10,5 / 20H392, kernel `0x22002305` vs csops
`0x22003305`):

1. `testTheVolatileBitFixReachesTheOffsetsGate` — resolve → `isUsable` → `remember` → đọc lại
   → preflight **`mayRun == true`**, `refusal == nil`.
2. `testANonVolatileDifferenceStillLeavesTheGateShut` — **đối chứng**: lệch bit `CS_VALID`
   → không resolve → không profile → gate từ chối đúng `.offsetsUnavailable` với title
   đúng câu user thấy. Không có đối chứng này, test 1 có thể xanh vì lý do khác.
3. `testEscalateRefusesUntilAProbeHasLearnedAProfile` — chưa học thì escalate từ chối,
   nhưng **probe vẫn được chạy** (`requiresPostExploit: false`) để đi học.
4. `testALearnedProfileDoesNotOpenTheGateForAnotherBuildOrMachine` — profile của build khác
   hoặc chip khác **không** mở gate máy này (layout khác nhau → tin sai là panic).

## C. Bức tường kế tiếp — có tên, không phải "chưa rõ"

Mở gate **không** phải sandbox escape. Ngay sau gate, escalate chạy tới:

```
KernelExploitController.swift:833
    if let refusal = credLayout.refusalReason(hasPhysicalWrite: false) {
        diagnostics.fail(.postCSFlags, .readOnlyCredentials, ...)
        diagnostics.skip(.postCredentials, reason: "read-only zone — refused before writing")
        diagnostics.skip(.postSandbox,     reason: "read-only zone — refused before writing")
        return
    }
```

Với iOS 16, `KernelCredentialLayout.resolve(major: 16, …)` trả
`credentialsAreReadOnly: true, offsetsVerified: true` (`:107–113`). Nên **máy user chắc chắn
rơi vào nhánh này**.

Thêm nữa, `fromLearned` (`KernelOffsetProfile.swift`) cố ý đặt
`ucred_cr_label: 0, label_perpolicy: 0, label_sandbox_slot: 0` và `hasPhysicalWrite: false`:
**profile học được không bao giờ mang slot MAC của sandbox**, nên kể cả khi bỏ stop trên,
đường xoá sandbox vẫn không có địa chỉ để ghi. Muốn có thì cần một
`KernelOffsetProfile.json` do người kiểm chứng, đặt tay.

⇒ Dự đoán cho lần chạy tới của user, **suy luận có cơ sở từ code** (chưa đo trên máy):
gate offsets **PASS**, rồi verdict đổi thành
*"Credential writes refused: p_csflags/p_ucred are in read-only zones on iOS 16.7.
Nothing written; no reboot risk taken."*
Đây là **tiến bộ thật** (hết lỗi gate) nhưng **không** phải escape sandbox.

## D. Khoá lại bằng audit

`check_round45()` — **15 assert**, đọc cả ForkKit lẫn app target:
6 assert cho chuỗi mắt xích, 5 assert cho bức tường RO (`label_sandbox_slot: 0`,
`hasPhysicalWrite: false`, `refusalReason`, `.readOnlyCredentials`,
`credentialsAreReadOnly: true`), 4 assert cho test.

## E. Kiểm chứng

- `swift test`: **620/0** (616 + 4 test mới).
- Audit: **ALL PASSED — 394 ok** (`check_round45` góp **15**).
- `pbxproj-fork-files.py`: **108** (file test mới không vào app target — đúng).
- `app-bridge-typecheck.py`: **OK** (49 ForkKit + Controller).
- Non-vacuity: chèn 2 lỗi — bỏ fallback learned store trong `current()`; `remember()` không
  lưu ⇒ audit **1 FAIL đúng tên**, Swift **15 failures** ⇒ restore ⇒ 620/0, PASSED.

**Chưa kiểm chứng**: không chạy trên thiết bị. Kết quả trên máy user: **chờ user xác nhận**.

## F. Còn nợ

- **Chưa push** (mất credential). Hai commit local: `3d24013` (đợt 44) và commit đợt 45.
- Sandbox MAC slot **không dò được** ⇒ xoá sandbox cần profile người kiểm chứng, hoặc một
  hướng nghiên cứu khác. Đây là nợ thật, không phải thủ tục.
- Alias ghi được của RO zone: aperture probe **chưa chạy lần nào** trên máy.
- `task.tasks` 0x30 chưa phép đọc nào trên máy (nợ đợt 43).

## G. Bài học

**Sửa đúng một chỗ không có nghĩa là triệu chứng hết.** Đợt 44 sửa resolver và tôi nói
"gate sẽ hết FAILED" — đó là **suy luận**, chưa kiểm. Đợt này đi đọc từng mắt xích và viết
test chạy thật qua chúng; may mắn là chuỗi thông, nhưng mắt xích `current()` đọc learned
store **hoàn toàn có thể** đã không tồn tại, và khi đó bản vá đúng vẫn vô dụng.

Và: **đối chứng bắt buộc**. Test "gate mở" chỉ có ý nghĩa khi có test "gate vẫn đóng nếu
không có bản vá". Nếu không, một gate luôn-mở cũng làm test xanh.
