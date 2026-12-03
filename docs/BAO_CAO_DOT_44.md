# Báo cáo đợt 44 — Gate từ chối escalate là một CUỘC ĐUA, không phải thiếu offset

Ngày: 2026-12-03. Loại việc: **sửa lỗi thật từ log máy mới**
(`uploads/Logexploit có phần chế độ readonly .txt`).
Nguồn: `kern_proc.c`, `kern_cs.c`, `kern_fork.c`, `zalloc.h` @ `xnu-8796.141.3`.

> **Trạng thái push: CHƯA PUSH.** Sandbox bị reset giữa phiên: mất `.git`, mất
> `~/.git-credentials`, mất toolchain Swift, và `.github/workflows/build.yml` cùng 38 file
> khác bị xoá/lệch. Đã khôi phục: `git init` + fetch lại `origin/main` (repo public nên
> fetch không cần auth), khôi phục 38 file từ git objects, tải lại Swift 6.0.3 (748 MB).
> Commit nằm **local**. Push cần credential mà môi trường này không còn.

---

## A. Triệu chứng

```
Preflight (escalate): refused — No verified kernel offsets for this device
kexp.gate.offsets  FAILED  offsets-unavailable  ios=16.7.16
```

Trong khi cùng phiên đó: **kernel r/w LIVE**, `self_proc`/`self_task`/`self_pmap` đủ,
`pr_proc == self_proc`, `cr_uid == uid 501`. Tức exploit chạy được, chỉ bước xác minh
offset là trượt.

## B. Nguyên nhân thật — lệch ĐÚNG MỘT BIT

Dump máy:

```
proc_ro+0x18 = 0x22002305000002f8
               └─ p_csflags = 0x22002305   (offset 0x1c)
                  p_idversion = 0x2f8      (offset 0x18)
csops báo:      0x22003305
XOR:            0x00001000  = CS_ENFORCEMENT
```

Layout **đúng**. Đối chiếu source:

| Sự thật | Nguồn |
|---|---|
| `csops` đọc **cùng field** đó | `kern_proc.c:1724` `proc_getcsflags(p) = proc_get_ro(p)->p_csflags` |
| Giá trị bị **sửa tại chỗ lúc chạy** | `kern_proc.c:1741` `proc_csflags_update` → `zalloc_ro_update_field(..., p_csflags, ...)` |
| Ai sửa | `kern_proc.c:1752/1758` `proc_csflags_set` / `proc_csflags_clear` |
| Ví dụ cụ thể | `kern_cs.c:763` `csproc_disable_enforcement` **xoá** `CS_ENFORCEMENT`; `:751–753` xoá platform; `:780` đặt `CS_INVALID_ALLOWED` |

⇒ So sánh `cs == inv.csFlags` giữa **snapshot csops lúc T1** và **đọc kernel lúc T2** là
một cuộc đua. Resolver báo "no candidate ±0x40 verified" cho **cả 9 hop**, rồi gate kết
luận "không có offset đã kiểm chứng" — **trong khi mọi offset đều đúng**. 977 read, 0
refused: nó đọc được hết, chỉ tự từ chối.

## C. Đã sửa

`csFlagsMatches(_:)` thay `==` ở **cả 3 chỗ** (`walk`, `firstFailingHop`,
`credentialPriorsFromGroundTruth`):

- Khớp tuyệt đối → nhận ngay.
- Lệch → chỉ nhận khi **mọi** bit lệch đều thuộc `csFlagsVolatileMask`.
- Mask **hẹp**, gồm đúng các bit XNU sửa trên tiến trình đang chạy: `CS_ENFORCEMENT`,
  `CS_GET_TASK_ALLOW`, `CS_INVALID_ALLOWED`, `CS_DEBUGGED`, `CS_PLATFORM_BINARY`.
- **Không** mask: `CS_VALID`, `CS_SIGNED`, `CS_HARD`, `CS_KILL`, `CS_RESTRICT`,
  `CS_REQUIRE_LV` ⇒ vẫn phân biệt được offset sai. Đây **không** phải "bỏ kiểm cs_flags".
- Bit bị bỏ qua được **ghi vào log**, không nuốt im lặng.
- `pid`, `uid`, `selfProc` **giữ nguyên** so sánh tuyệt đối.

### Lỗi trong chính bản vá, do test của tôi bắt được

Bản đầu đặt dòng log ở cuối `resolve()`. Nhưng Stage A **return sớm** khi thành công, nên
đường phổ biến nhất không bao giờ báo bit bị bỏ qua. Test
`testResolvesWhenCsFlagsDifferOnlyByTheEnforcementBit` fail đúng chỗ đó ⇒ chuyển việc báo
vào trong helper. Đây là lý do không bỏ test.

## D. Một cái bẫy đã tránh

`proc_ro+0x10 = 0x10d = 269 = pid`. Trông như một invariant độc lập tuyệt vời.
**Không phải**: `kern_fork.c:983` `proc_ro_data.p_uniqueid = ++nextuniqueid` — bộ đếm
**riêng**, không phải pid. Bằng nhau ở boot này là **trùng hợp**. Đã thêm test khẳng định
resolver **không đọc** `proc_ro+0x10`.

## E. Vì sao KHÔNG mở đường ghi (trả lời yêu cầu "escape sandbox luôn")

Bỏ gate **không** tạo ra sandbox escape. Nó tạo ra **panic**. Căn cứ source, không phỏng đoán:

1. `proc_ro` nằm trong **RO zone**. `kern_proc.c:4988` `proc_get_ro()` gọi
   `zone_require_ro(ZONE_ID_PROC_RO, ...)`, và `:4990` panic nếu backref lệch. Trỏ
   `p_proc_ro` sang một object vùng ghi được → **panic có tên**, không phải thành công.
2. Chính XNU không ghi thường vào đó: nó dùng `zalloc_ro_mut`
   (`zalloc.h:806`, qua macro `zalloc_ro_update_field` :841) — một đường **đặc quyền**.
   Primitive ghi theo kernel VA của engine không phải đường đó.
3. Muốn ghi `cs_flags` thì cần **alias ghi được** của cùng trang vật lý. Đó chính là điều
   probe aperture phải chứng minh — và nó **chưa chạy lần nào** (log: SKIPPED). Chưa có
   bằng chứng, ghi là đánh cược.
4. Trong `uploads/` đã có **2 file panic** (`panic-full-2026-12-02-134630`,
   `...-163817`). Thiết bị này đã sập thật.

Vì vậy đợt 44 sửa **phép so sánh**, không sửa guard. `refused_read_only` +
`KE_ERR_READONLY` + `hasPhysicalWrite: false` còn nguyên, và audit khoá lại điều đó.

**Đường thực tế cho iPhone10,5 / 16.7.16**: `palera1n` (checkm8, A8–A11) cho jailbreak thật
với sandbox escape và chạy code chưa ký, không cần dò offset. Điều kiện: **A11 trên iOS 16
phải tắt passcode**, và nếu đã từng đặt passcode thì **phải erase** trước khi jailbreak lần
đầu; SEP (Touch ID/Apple Pay) không dùng được khi jailbreak. Semi-tethered: mỗi lần reboot
phải chạy lại từ máy tính. Nguồn: ios.cfw.guide/installing-palera1n, docs.palera.in.

## F. Kiểm chứng

- `swift test`: **616/0** (610 + 6 test mới; resolver **44 test**).
- Audit: **ALL PASSED — 379 ok** (`check_round44` góp **16**).
- Non-vacuity: chèn 2 lỗi (trả một chỗ về `==`; nới mask thành `0xFFFFFFFF`) ⇒ audit
  **2 FAIL đúng tên**, Swift **7 failures** ⇒ restore ⇒ 616/0, PASSED.
- Test C chạy lại trong audit (physmap/kaddr/math) — đều qua.

**Chưa kiểm chứng**: không chạy trên thiết bị. Kết quả trên máy user: **chờ user xác nhận**.
Kỳ vọng có cơ sở: resolver sẽ verify với `cs_flags` lệch 0x1000, nên `kexp.gate.offsets`
không còn FAILED vì lý do này. Nhưng **escalate vẫn dừng trước khi ghi**, đúng thiết kế.

## G. Còn nợ

- **Chưa push** (mất credential). Commit local, cần push từ máy có quyền.
- Sandbox reset làm mất `.git`/toolchain; đã khôi phục nhưng **cần kiểm lại** cây nguồn
  trước khi tin các phiên sau.
- Probe aperture vẫn OFF, **chưa log máy nào chạy** ⇒ alias ghi được vẫn chưa chứng minh.
- `task.tasks` 0x30 vẫn chưa phép đọc nào trên máy (nợ đợt 43).
- Nhánh `8796.142.1.703.8` không công bố; layout đối chiếu `8796.141.3`.

## H. Bài học

**Một phép so sánh sai có thể trông giống một bức tường bảo mật.** Gate nói "không có
offset đã kiểm chứng", nghe như thiếu dữ liệu; thật ra nó có đủ dữ liệu và tự từ chối vì
so một giá trị **đang thay đổi** với một snapshot cũ. Đọc log đến từng bit (XOR = 0x1000)
rẻ hơn nhiều so với 43 đợt dò offset.

Và: **`p_uniqueid == pid` là trùng hợp**. Một invariant "trông đúng trong log" vẫn phải
truy về source gán giá trị trước khi dùng.
