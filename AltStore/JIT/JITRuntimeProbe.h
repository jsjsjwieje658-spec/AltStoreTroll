//
//  JITRuntimeProbe.h
//  AltStore
//
//  Multi-layer runtime JIT verification probe (native C):
//    - Layer A: Kernel cs_flags (SYS_csops) vs userland libc csops, P_TRACED (sysctl KERN_PROC_PID),
//               kernel entitlement blob (CS_OPS_ENTITLEMENTS_BLOB), and SecTask entitlements.
//    - Layer B: Isolated child ARM64 machine-code generation + sys_icache_invalidate +
//               mprotect W^X drop + vm_region_64 protection check + guarded execution with
//               distinct runtime nonces + live in-place W^X repatching under sigaltstack + sigsetjmp.
//
//  Designed to be imported into Swift via AltStore-Bridging-Header.h using only scalars and
//  flat C strings/buffers (no large fixed-size char arrays inside structs).
//

#ifndef ALT_JIT_RUNTIME_PROBE_H
#define ALT_JIT_RUNTIME_PROBE_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#if !defined(__clang__)
#  ifndef _Nonnull
#    define _Nonnull
#  endif
#  ifndef _Nullable
#    define _Nullable
#  endif
#endif

#ifdef __cplusplus
extern "C" {
#endif

#define ALT_JIT_STRATEGY_COUNT 5

typedef enum {
    ALT_JIT_OUTCOME_UNTRIED = 0,
    ALT_JIT_OUTCOME_PASS = 1,
    ALT_JIT_OUTCOME_MAP_FAILED = 2,
    ALT_JIT_OUTCOME_PREPARE_FAILED = 3,
    ALT_JIT_OUTCOME_WRITE_FAULTED = 4,
    ALT_JIT_OUTCOME_SIGNALLED = 5,
    ALT_JIT_OUTCOME_WRONG_VALUE = 6,
    ALT_JIT_OUTCOME_UNSUPPORTED_ARCH = 7
} ALTJITProbeOutcome;

typedef struct {
    int32_t pid;
    int32_t ppid;
    uint32_t uid;
    uint32_t euid;
    int64_t page_size;

    bool cs_raw_readable;
    uint32_t cs_raw_flags;
    bool cs_libc_readable;
    uint32_t cs_libc_flags;

    bool cs_debugged;
    bool cs_valid;
    bool cs_hard;
    bool cs_kill;
    bool cs_killed;
    bool cs_get_task_allow;
    bool cs_platform_binary;

    bool traced_readable;
    bool traced;

    bool ent_blob_readable;
    uint32_t ent_blob_length;

    // -1 = unavailable, 0 = absent, 1 = true, 2 = present (non-true)
    int32_t sec_get_task_allow;
    int32_t sec_persona_mgmt;
    int32_t sec_no_sandbox;
    int32_t sec_platform_app;
    int32_t sec_task_for_pid;
} ALTJITProbeSnapshot;

/// Inspects kernel/userland cs_flags, P_TRACED, kernel entitlement blob, and SecTask on self.
void ALTJITProbeInspectSelf(ALTJITProbeSnapshot * _Nonnull outSnapshot);

/// Runs the interactive pipe protocol for the isolated cold probe child (`ALTSTORE_JIT_PROBE_CHILD=1`).
/// Emits BASELINE, reads `VERIFY <n1> <n2> <n3>` / `EXIT` on stdin, emits STAGE / POSTATTACH / STRAT / DONE.
int32_t ALTJITProbeInteractiveChildMain(void);

/// Non-fatal verification helper (call ONLY when kernel CS_DEBUGGED is set and CS_KILL/CS_HARD are off).
/// Returns 0 on success (RWX->RX + live repatch executed with matching nonces), nonzero otherwise.
int32_t ALTJITProbeVerifySelfNonFatal(uint16_t nonce1,
                                      uint16_t nonce2,
                                      uint16_t nonce3,
                                      char * _Nullable outSummary,
                                      size_t outSummaryLen);

typedef struct {
    int32_t target_pid;
    uint32_t verifier_uid;
    uint32_t verifier_euid;
    int64_t page_size;

    bool process_alive;
    bool cs_raw_readable;
    uint32_t cs_raw_flags;
    bool cs_libc_readable;
    uint32_t cs_libc_flags;

    bool cs_debugged;
    bool cs_valid;
    bool cs_adhoc;
    bool cs_get_task_allow;
    bool cs_hard;
    bool cs_kill;
    bool cs_killed;
    bool cs_enforcement;
    bool cs_require_lv;
    bool cs_entitlements_validated;
    bool cs_platform_binary;
    bool cs_signed;

    bool ent_blob_readable;
    uint32_t ent_blob_length;
    bool traced_readable;
    bool traced;

    // Layer 4: Mach task port & live threads
    int32_t task_for_pid_kr;
    bool task_port_valid;
    int32_t pid_for_task_kr;
    bool pid_for_task_matches;
    int32_t task_suspend_count;
    uint64_t resident_kb;
    uint64_t virtual_kb;
    uint32_t thread_count;
    uint32_t running_threads;
    uint32_t stopped_threads;

    // Layer 5: Remote Mach VM W^X JIT capability proof inside targetTask
    int32_t remote_alloc_kr;
    int32_t remote_rw_rx_kr;
    int32_t remote_rwx_rx_kr;
    int32_t remote_repatch_kr;
    uint32_t remote_cur_prot;
    uint32_t remote_max_prot;
    bool remote_wx_verified;
    bool remote_repatch_verified;
    bool remote_bytes_verified;

    // Layer 6: Live target vm_map JIT region scan
    uint32_t vm_total_regions;
    uint32_t vm_exec_regions;
    uint32_t vm_rwx_regions;
    uint32_t vm_jit_capable_regions;
    uint64_t vm_jit_capable_kb;
    uint32_t vm_js_jit_regions;

    // Layer 7: Sustained post-probe liveness (~120ms later)
    bool post_alive;
    bool post_traced_readable;
    bool post_traced;
    bool post_cs_readable;
    uint32_t post_cs_flags;
} ALTJITTargetInspectResult;

/// Deep multi-layer verification of an external target PID:
///   - Kernel SYS_csops, CS_OPS_ENTITLEMENTS_BLOB, IDENTITY, TEAMID, CDHASH + userland csops
///   - sysctl KERN_PROC_PID P_TRACED & process liveness
///   - task_for_pid + MACH_TASK_BASIC_INFO + task_threads / thread_info
///   - Remote targetTask vm_allocate + ARM64 code write + RW->RX / RX->RW->RX W^X verification + vm_read_overwrite
///   - Live target vm_map scan for active anonymous/RWX/JSC JIT pages
///   - 120ms post-probe sustained liveness check
/// Returns 0 on completion (see fields inside outResult for per-layer pass/fail).
int32_t ALTJITProbeInspectTargetPID(int32_t target_pid,
                                    uint16_t nonce1,
                                    uint16_t nonce2,
                                    ALTJITTargetInspectResult * _Nonnull outResult,
                                    char * _Nullable outIdentity,
                                    size_t outIdentityLen,
                                    char * _Nullable outTeamID,
                                    size_t outTeamIDLen,
                                    char * _Nullable outCDHash,
                                    size_t outCDHashLen);

/// Formats a pipe-delimited `TARGET_PROBE|...` line for the given target inspection result.
int32_t ALTJITProbeFormatTargetReportLine(const ALTJITTargetInspectResult * _Nonnull result,
                                          const char * _Nullable identity,
                                          const char * _Nullable teamID,
                                          const char * _Nullable cdhash,
                                          char * _Nonnull outLine,
                                          size_t outLineLen);

/// Inspects `target_pid` and emits a `TARGET_PROBE|...` line to stderr (used by `--altstore-jit-helper`).
int32_t ALTJITProbeEmitTargetReportLine(int32_t target_pid, uint16_t nonce1, uint16_t nonce2);

#ifdef __cplusplus
}
#endif

#endif /* ALT_JIT_RUNTIME_PROBE_H */
