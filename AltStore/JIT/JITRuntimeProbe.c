//
//  JITRuntimeProbe.c
//  AltStore
//
//  Native ARM64 / Mach VM / BSD signal-guarded JIT verification probe.
//
//  Why this exists:
//    Checking `csops & CS_DEBUGGED` or `mprotect() == 0` alone is not enough on iOS:
//      1. A stale/pre-existing CS_DEBUGGED flag or userland hook does not prove pages can execute.
//      2. `mprotect()` on XNU silently intersects with the mapping's original `max_protection`
//         and returns 0 even when PROT_EXEC is missing, which later faults on jump.
//    This probe allocates anonymous pages, encodes real ARM64 functions using runtime-supplied
//    nonces (`MOVZ W0, #nonce; RET`), invalidates instruction cache (`sys_icache_invalidate`),
//    steps down to W^X (`PROT_READ | PROT_EXEC`), verifies `vm_region_64` `cur_prot`/`max_prot`,
//    executes under `sigaltstack` + `sigsetjmp`, and performs an in-place W^X repatch (`RW->patch->RX`).
//

#ifndef __APPLE__
#  ifndef _XOPEN_SOURCE
#    define _XOPEN_SOURCE 700
#  endif
#endif

#include "JITRuntimeProbe.h"

#include <arpa/inet.h>
#include <dlfcn.h>
#include <errno.h>
#include <poll.h>
#include <pthread.h>
#include <setjmp.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/types.h>
#include <time.h>
#include <unistd.h>

#ifdef __APPLE__
#  include <CoreFoundation/CoreFoundation.h>
#  include <libkern/OSCacheControl.h>
#  include <sys/sysctl.h>
#  include <sys/syscall.h>
#  if __has_include(<mach/mach.h>) && __has_include(<mach/vm_region.h>)
#    include <mach/mach.h>
#    include <mach/vm_region.h>
#    define ALT_HAVE_VM_REGION 1
#  else
#    define ALT_HAVE_VM_REGION 0
#  endif
#  if defined(__arm64e__) && __has_include(<ptrauth.h>)
#    include <ptrauth.h>
#    define ALT_SIGN_CODE_PTR(p) ptrauth_sign_unauthenticated((p), ptrauth_key_function_pointer, 0)
#  else
#    define ALT_SIGN_CODE_PTR(p) (p)
#  endif
#else
#  define ALT_HAVE_VM_REGION 0
#  define ALT_SIGN_CODE_PTR(p) (p)
#endif

#ifndef ALT_MAP_JIT
#  ifdef MAP_JIT
#    define ALT_MAP_JIT MAP_JIT
#  else
#    define ALT_MAP_JIT 0x0800
#  endif
#endif

#ifndef SYS_csops
#  define SYS_csops 169
#endif

#define ALT_CS_OPS_STATUS             0u
#define ALT_CS_OPS_CDHASH             5u
#define ALT_CS_OPS_ENTITLEMENTS_BLOB  7u
#define ALT_CS_OPS_IDENTITY           11u
#define ALT_CS_OPS_TEAMID             14u

#define ALT_CS_VALID                  0x00000001u
#define ALT_CS_ADHOC                  0x00000002u
#define ALT_CS_GET_TASK_ALLOW         0x00000004u
#define ALT_CS_HARD                   0x00000100u
#define ALT_CS_KILL                   0x00000200u
#define ALT_CS_ENFORCEMENT            0x00001000u
#define ALT_CS_REQUIRE_LV             0x00002000u
#define ALT_CS_ENTITLEMENTS_VALIDATED 0x00004000u
#define ALT_CS_KILLED                 0x01000000u
#define ALT_CS_PLATFORM_BINARY        0x04000000u
#define ALT_CS_DEBUGGED               0x10000000u
#define ALT_CS_SIGNED                 0x20000000u

#define ALT_P_TRACED                  0x00000800

static inline void alt_encode_target_probe_pair(uint16_t imm16, uint32_t out_insns[2]) __attribute__((unused));
static inline void alt_encode_target_probe_pair(uint16_t imm16, uint32_t out_insns[2]) {
    out_insns[0] = 0x52800000u | (((uint32_t)imm16) << 5);
    out_insns[1] = 0xD65F03C0u;
}

// ===========================================================================
// ARM64 code generation (runtime nonces)
// ===========================================================================

#if defined(__arm64__) || defined(__aarch64__)
static inline uint32_t alt_encode_movz_w0(uint16_t imm16) {
    // MOVZ W0, #imm16, LSL #0  (sf=0, opc=10, 100101, hw=00, imm16, Rd=0)
    return 0x52800000u | (((uint32_t)imm16) << 5);
}

static const uint32_t ALT_ARM64_RET = 0xD65F03C0u;

static void alt_flush_icache(void *addr, size_t len) {
#ifdef __APPLE__
    sys_icache_invalidate(addr, len);
#else
    __builtin___clear_cache((char *)addr, (char *)addr + len);
#endif
}

static void alt_write_dual_arm64(void *page, uint16_t nonce1, uint16_t nonce2) {
    uint32_t *code = (uint32_t *)page;
    code[0] = alt_encode_movz_w0(nonce1);
    code[1] = ALT_ARM64_RET;
    code[2] = alt_encode_movz_w0(nonce2);
    code[3] = ALT_ARM64_RET;
    alt_flush_icache(page, 4 * sizeof(uint32_t));
}

static void alt_patch_first_arm64(void *page, uint16_t nonce3) {
    uint32_t *code = (uint32_t *)page;
    code[0] = alt_encode_movz_w0(nonce3);
    code[1] = ALT_ARM64_RET;
    alt_flush_icache(page, 2 * sizeof(uint32_t));
}
#endif

// ===========================================================================
// csops / sysctl / SecTask inspection
// ===========================================================================

static int alt_csops_raw(pid_t pid, uint32_t ops, void *addr, size_t size) {
#ifdef __APPLE__
#  pragma clang diagnostic push
#  pragma clang diagnostic ignored "-Wdeprecated-declarations"
    return (int)syscall(SYS_csops, pid, ops, addr, size);
#  pragma clang diagnostic pop
#else
    (void)pid; (void)ops; (void)addr; (void)size;
    errno = ENOSYS;
    return -1;
#endif
}

static int alt_csops_libc(pid_t pid, uint32_t ops, void *addr, size_t size) {
    typedef int (*csops_fn_t)(pid_t, unsigned int, void *, size_t);
    static csops_fn_t fn = NULL;
    static bool resolved = false;
    if (!resolved) {
        fn = (csops_fn_t)dlsym(RTLD_DEFAULT, "csops");
        resolved = true;
    }
    if (fn == NULL) {
        errno = ENOSYS;
        return -1;
    }
    return fn(pid, ops, addr, size);
}

#ifdef __APPLE__
typedef struct __SecTask *alt_SecTaskRef;
typedef alt_SecTaskRef (*alt_sectask_create_fn)(CFAllocatorRef);
typedef CFTypeRef (*alt_sectask_copy_fn)(alt_SecTaskRef, CFStringRef, CFErrorRef *);

static int32_t alt_sectask_query(alt_sectask_copy_fn copy_fn, alt_SecTaskRef task, const char *key) {
    CFStringRef cf_key = CFStringCreateWithCString(NULL, key, kCFStringEncodingUTF8);
    if (cf_key == NULL) {
        return -1;
    }
    CFErrorRef err = NULL;
    CFTypeRef val = copy_fn(task, cf_key, &err);
    CFRelease(cf_key);
    if (err != NULL) {
        CFRelease(err);
    }
    if (val == NULL) {
        return 0;
    }
    int32_t res = 2;
    if (CFGetTypeID(val) == CFBooleanGetTypeID()) {
        res = CFBooleanGetValue((CFBooleanRef)val) ? 1 : 2;
    }
    CFRelease(val);
    return res;
}
#endif

void ALTJITProbeInspectSelf(ALTJITProbeSnapshot *outSnapshot) {
    if (outSnapshot == NULL) {
        return;
    }
    memset(outSnapshot, 0, sizeof(*outSnapshot));
    outSnapshot->pid = (int32_t)getpid();
    outSnapshot->ppid = (int32_t)getppid();
    outSnapshot->uid = (uint32_t)getuid();
    outSnapshot->euid = (uint32_t)geteuid();
    long ps = sysconf(_SC_PAGESIZE);
    outSnapshot->page_size = ps > 0 ? (int64_t)ps : 16384;
    outSnapshot->sec_get_task_allow = -1;
    outSnapshot->sec_persona_mgmt = -1;
    outSnapshot->sec_no_sandbox = -1;
    outSnapshot->sec_platform_app = -1;
    outSnapshot->sec_task_for_pid = -1;

    uint32_t raw_flags = 0;
    if (alt_csops_raw(getpid(), ALT_CS_OPS_STATUS, &raw_flags, sizeof(raw_flags)) == 0) {
        outSnapshot->cs_raw_readable = true;
        outSnapshot->cs_raw_flags = raw_flags;
    }

    uint32_t libc_flags = 0;
    if (alt_csops_libc(getpid(), ALT_CS_OPS_STATUS, &libc_flags, sizeof(libc_flags)) == 0) {
        outSnapshot->cs_libc_readable = true;
        outSnapshot->cs_libc_flags = libc_flags;
    }

    uint32_t effective_flags = outSnapshot->cs_raw_readable ? raw_flags : libc_flags;
    if (outSnapshot->cs_raw_readable || outSnapshot->cs_libc_readable) {
        outSnapshot->cs_debugged = (effective_flags & ALT_CS_DEBUGGED) != 0;
        outSnapshot->cs_valid = (effective_flags & ALT_CS_VALID) != 0;
        outSnapshot->cs_hard = (effective_flags & ALT_CS_HARD) != 0;
        outSnapshot->cs_kill = (effective_flags & ALT_CS_KILL) != 0;
        outSnapshot->cs_killed = (effective_flags & ALT_CS_KILLED) != 0;
        outSnapshot->cs_get_task_allow = (effective_flags & ALT_CS_GET_TASK_ALLOW) != 0;
        outSnapshot->cs_platform_binary = (effective_flags & ALT_CS_PLATFORM_BINARY) != 0;
    }

#ifdef __APPLE__
    struct kinfo_proc kinfo;
    size_t kinfo_sz = sizeof(kinfo);
    int mib[4] = { CTL_KERN, KERN_PROC, KERN_PROC_PID, getpid() };
    memset(&kinfo, 0, sizeof(kinfo));
    if (sysctl(mib, 4, &kinfo, &kinfo_sz, NULL, 0) == 0 && kinfo_sz > 0) {
        outSnapshot->traced_readable = true;
        outSnapshot->traced = (kinfo.kp_proc.p_flag & ALT_P_TRACED) != 0;
    }

    struct { uint32_t magic; uint32_t length; } ent_hdr;
    memset(&ent_hdr, 0, sizeof(ent_hdr));
    errno = 0;
    if (alt_csops_raw(getpid(), ALT_CS_OPS_ENTITLEMENTS_BLOB, &ent_hdr, sizeof(ent_hdr)) == 0) {
        outSnapshot->ent_blob_readable = true;
        outSnapshot->ent_blob_length = 0;
    } else if (errno == ERANGE) {
        uint32_t len = ntohl(ent_hdr.length);
        if (len > sizeof(ent_hdr) && len <= (1u << 20)) {
            outSnapshot->ent_blob_readable = true;
            outSnapshot->ent_blob_length = len;
        }
    }

    alt_sectask_create_fn st_create = (alt_sectask_create_fn)dlsym(RTLD_DEFAULT, "SecTaskCreateFromSelf");
    alt_sectask_copy_fn st_copy = (alt_sectask_copy_fn)dlsym(RTLD_DEFAULT, "SecTaskCopyValueForEntitlement");
    if (st_create != NULL && st_copy != NULL) {
        alt_SecTaskRef task = st_create(NULL);
        if (task != NULL) {
            outSnapshot->sec_get_task_allow = alt_sectask_query(st_copy, task, "get-task-allow");
            outSnapshot->sec_persona_mgmt = alt_sectask_query(st_copy, task, "com.apple.private.persona-mgmt");
            outSnapshot->sec_no_sandbox = alt_sectask_query(st_copy, task, "com.apple.private.security.no-sandbox");
            outSnapshot->sec_platform_app = alt_sectask_query(st_copy, task, "platform-application");
            outSnapshot->sec_task_for_pid = alt_sectask_query(st_copy, task, "task_for_pid-allow");
            CFRelease(task);
        }
    }
#endif
}

// ===========================================================================
// Signal guard & Mach VM inspection
// ===========================================================================

typedef struct {
    int index;
    const char *name;
    ALTJITProbeOutcome outcome;
    const char *failed_call;
    int failed_errno;
    int caught_signal;
    unsigned int cur_prot;
    unsigned int max_prot;
    bool vm_readable;
    int ret1;
    int ret2;
    int ret3;
} ALTJITStrategyRun;

static const char *alt_outcome_name(ALTJITProbeOutcome outcome) {
    switch (outcome) {
    case ALT_JIT_OUTCOME_UNTRIED: return "untried";
    case ALT_JIT_OUTCOME_PASS: return "pass";
    case ALT_JIT_OUTCOME_MAP_FAILED: return "map_failed";
    case ALT_JIT_OUTCOME_PREPARE_FAILED: return "prepare_failed";
    case ALT_JIT_OUTCOME_WRITE_FAULTED: return "write_faulted";
    case ALT_JIT_OUTCOME_SIGNALLED: return "signalled";
    case ALT_JIT_OUTCOME_WRONG_VALUE: return "wrong_value";
    case ALT_JIT_OUTCOME_UNSUPPORTED_ARCH: return "unsupported_arch";
    }
    return "unknown";
}

#if defined(__arm64__) || defined(__aarch64__)
static sigjmp_buf            g_alt_jmp;
static volatile sig_atomic_t g_alt_armed = 0;
static volatile sig_atomic_t g_alt_sig = 0;
static char                 *g_alt_stack = NULL;

static const int ALT_TRAPPED_SIGNALS[] = { SIGBUS, SIGSEGV, SIGILL, SIGTRAP };
#define ALT_TRAPPED_COUNT ((int)(sizeof(ALT_TRAPPED_SIGNALS) / sizeof(ALT_TRAPPED_SIGNALS[0])))
static struct sigaction g_alt_saved_actions[ALT_TRAPPED_COUNT];

static void alt_probe_sig_handler(int sig, siginfo_t *info, void *uap) {
    (void)info;
    (void)uap;
    if (!g_alt_armed) {
        struct sigaction dfl;
        memset(&dfl, 0, sizeof(dfl));
        dfl.sa_handler = SIG_DFL;
        sigemptyset(&dfl.sa_mask);
        sigaction(sig, &dfl, NULL);
        return;
    }
    g_alt_armed = 0;
    g_alt_sig = sig;
    siglongjmp(g_alt_jmp, 1);
}

static void alt_install_sig_handlers(void) {
    size_t stack_sz = (size_t)SIGSTKSZ * 2u;
    if (stack_sz < 65536u) {
        stack_sz = 65536u;
    }
    if (g_alt_stack == NULL) {
        g_alt_stack = (char *)malloc(stack_sz);
    }
    if (g_alt_stack != NULL) {
        stack_t ss;
        memset(&ss, 0, sizeof(ss));
        ss.ss_sp = g_alt_stack;
        ss.ss_size = stack_sz;
        ss.ss_flags = 0;
        (void)sigaltstack(&ss, NULL);
    }

    struct sigaction sa;
    memset(&sa, 0, sizeof(sa));
    sa.sa_sigaction = alt_probe_sig_handler;
    sa.sa_flags = SA_SIGINFO | SA_ONSTACK;
    sigemptyset(&sa.sa_mask);
    for (int i = 0; i < ALT_TRAPPED_COUNT; ++i) {
        sigaction(ALT_TRAPPED_SIGNALS[i], &sa, &g_alt_saved_actions[i]);
    }
}

static void alt_restore_sig_handlers(void) {
    for (int i = 0; i < ALT_TRAPPED_COUNT; ++i) {
        sigaction(ALT_TRAPPED_SIGNALS[i], &g_alt_saved_actions[i], NULL);
    }
}

static void alt_query_vm_prot(const void *addr,
                              size_t len,
                              bool *outReadable,
                              unsigned int *outCurProt,
                              unsigned int *outMaxProt) {
    *outReadable = false;
    *outCurProt = 0;
    *outMaxProt = 0;
#if ALT_HAVE_VM_REGION
    vm_address_t region = (vm_address_t)addr;
    vm_size_t region_size = 0;
    vm_region_basic_info_data_64_t info;
    mach_msg_type_number_t count = VM_REGION_BASIC_INFO_COUNT_64;
    mach_port_t obj = MACH_PORT_NULL;
    memset(&info, 0, sizeof(info));
    kern_return_t kr = vm_region_64(mach_task_self(), &region, &region_size,
                                    VM_REGION_BASIC_INFO_64,
                                    (vm_region_info_t)&info, &count, &obj);
    if (obj != MACH_PORT_NULL) {
        mach_port_deallocate(mach_task_self(), obj);
    }
    if (kr != KERN_SUCCESS) {
        return;
    }
    if (region > (vm_address_t)addr || (vm_address_t)addr + len > region + region_size) {
        return;
    }
    *outReadable = true;
    *outCurProt = (unsigned int)info.protection;
    *outMaxProt = (unsigned int)info.max_protection;
#else
    (void)addr;
    (void)len;
#endif
}

static bool alt_protected_write_dual(void *page, uint16_t n1, uint16_t n2, int *outSig) {
    static void *volatile s_page;
    static volatile uint16_t s_n1, s_n2;
    s_page = page;
    s_n1 = n1;
    s_n2 = n2;

    g_alt_sig = 0;
    alt_install_sig_handlers();
    if (sigsetjmp(g_alt_jmp, 1) == 0) {
        g_alt_armed = 1;
        alt_write_dual_arm64(s_page, s_n1, s_n2);
        g_alt_armed = 0;
    }
    g_alt_armed = 0;
    alt_restore_sig_handlers();
    *outSig = (int)g_alt_sig;
    return g_alt_sig == 0;
}

static bool alt_protected_patch_first(void *page, uint16_t n3, int *outSig) {
    static void *volatile s_page;
    static volatile uint16_t s_n3;
    s_page = page;
    s_n3 = n3;

    g_alt_sig = 0;
    alt_install_sig_handlers();
    if (sigsetjmp(g_alt_jmp, 1) == 0) {
        g_alt_armed = 1;
        alt_patch_first_arm64(s_page, s_n3);
        g_alt_armed = 0;
    }
    g_alt_armed = 0;
    alt_restore_sig_handlers();
    *outSig = (int)g_alt_sig;
    return g_alt_sig == 0;
}

static bool alt_guarded_call_pair(void *page, int *outR1, int *outR2, int *outSig) {
    static void *volatile s_page;
    static volatile int s_r1, s_r2;
    s_page = page;
    s_r1 = -1;
    s_r2 = -1;

    g_alt_sig = 0;
    alt_install_sig_handlers();
    if (sigsetjmp(g_alt_jmp, 1) == 0) {
        g_alt_armed = 1;
        union { void *ptr; int (*fn)(void); } f1, f2;
        f1.ptr = ALT_SIGN_CODE_PTR(s_page);
        f2.ptr = ALT_SIGN_CODE_PTR((void *)((char *)s_page + 8));
        s_r1 = f1.fn();
        s_r2 = f2.fn();
        g_alt_armed = 0;
    }
    g_alt_armed = 0;
    alt_restore_sig_handlers();
    *outR1 = s_r1;
    *outR2 = s_r2;
    *outSig = (int)g_alt_sig;
    return g_alt_sig == 0;
}

static bool alt_guarded_call_single(void *page, int *outR, int *outSig) {
    static void *volatile s_page;
    static volatile int s_r;
    s_page = page;
    s_r = -1;

    g_alt_sig = 0;
    alt_install_sig_handlers();
    if (sigsetjmp(g_alt_jmp, 1) == 0) {
        g_alt_armed = 1;
        union { void *ptr; int (*fn)(void); } f1;
        f1.ptr = ALT_SIGN_CODE_PTR(s_page);
        s_r = f1.fn();
        g_alt_armed = 0;
    }
    g_alt_armed = 0;
    alt_restore_sig_handlers();
    *outR = s_r;
    *outSig = (int)g_alt_sig;
    return g_alt_sig == 0;
}

static void alt_emit_stage(int index, const char *name, const char *phase, bool emitPipe) {
    if (!emitPipe) {
        return;
    }
    fprintf(stdout, "STAGE|%d|%s|%s\n", index, name, phase);
    fflush(stdout);
}
#endif // __arm64__ || __aarch64__

static ALTJITStrategyRun alt_run_strategy(int index,
                                          size_t page_len,
                                          uint16_t n1,
                                          uint16_t n2,
                                          uint16_t n3,
                                          bool emitPipe) {
    static const char *const kNames[ALT_JIT_STRATEGY_COUNT] = {
        "rwx_drop_wx",
        "rw_to_rx",
        "rx_rw_rx",
        "live_repatch",
        "map_jit"
    };

    ALTJITStrategyRun run;
    memset(&run, 0, sizeof(run));
    run.index = index;
    run.name = (index >= 0 && index < ALT_JIT_STRATEGY_COUNT) ? kNames[index] : "unknown";
    run.ret1 = -1;
    run.ret2 = -1;
    run.ret3 = -1;

#if !(defined(__arm64__) || defined(__aarch64__))
    (void)page_len; (void)n1; (void)n2; (void)n3; (void)emitPipe;
    run.outcome = ALT_JIT_OUTCOME_UNSUPPORTED_ARCH;
    run.failed_call = "arch";
    return run;
#else
    void *page = MAP_FAILED;
    errno = 0;
    switch (index) {
    case 0: // rwx_drop_wx
    case 3: // live_repatch
        page = mmap(NULL, page_len, PROT_READ | PROT_WRITE | PROT_EXEC, MAP_PRIVATE | MAP_ANON, -1, 0);
        break;
    case 1: // rw_to_rx
        page = mmap(NULL, page_len, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANON, -1, 0);
        break;
    case 2: // rx_rw_rx
        page = mmap(NULL, page_len, PROT_READ | PROT_EXEC, MAP_PRIVATE | MAP_ANON, -1, 0);
        break;
    case 4: // map_jit
        page = mmap(NULL, page_len, PROT_READ | PROT_WRITE | PROT_EXEC, MAP_PRIVATE | MAP_ANON | ALT_MAP_JIT, -1, 0);
        break;
    default:
        run.outcome = ALT_JIT_OUTCOME_UNTRIED;
        return run;
    }

    if (page == MAP_FAILED) {
        run.outcome = ALT_JIT_OUTCOME_MAP_FAILED;
        run.failed_call = "mmap";
        run.failed_errno = errno;
        return run;
    }

    if (index == 2) {
        errno = 0;
        if (mprotect(page, page_len, PROT_READ | PROT_WRITE) != 0) {
            run.outcome = ALT_JIT_OUTCOME_PREPARE_FAILED;
            run.failed_call = "mprotect(RW)";
            run.failed_errno = errno;
            munmap(page, page_len);
            return run;
        }
    }

    alt_emit_stage(index, run.name, "write", emitPipe);
    int writeSig = 0;
    if (!alt_protected_write_dual(page, n1, n2, &writeSig)) {
        run.outcome = ALT_JIT_OUTCOME_WRITE_FAULTED;
        run.failed_call = "write";
        run.caught_signal = writeSig;
        munmap(page, page_len);
        return run;
    }

    if (index != 4) {
        errno = 0;
        if (mprotect(page, page_len, PROT_READ | PROT_EXEC) != 0) {
            run.outcome = ALT_JIT_OUTCOME_PREPARE_FAILED;
            run.failed_call = "mprotect(RX)";
            run.failed_errno = errno;
            munmap(page, page_len);
            return run;
        }
    }

    alt_query_vm_prot(page, page_len, &run.vm_readable, &run.cur_prot, &run.max_prot);

    alt_emit_stage(index, run.name, "jump", emitPipe);
    int callSig = 0;
    if (!alt_guarded_call_pair(page, &run.ret1, &run.ret2, &callSig)) {
        run.outcome = ALT_JIT_OUTCOME_SIGNALLED;
        run.failed_call = "jump";
        run.caught_signal = callSig;
        munmap(page, page_len);
        return run;
    }

    if (run.ret1 != (int)n1 || run.ret2 != (int)n2) {
        run.outcome = ALT_JIT_OUTCOME_WRONG_VALUE;
        run.failed_call = "verify_pair";
        munmap(page, page_len);
        return run;
    }

    if (index == 3) {
        // Phase 2: flip back to RW, patch code[0] with nonce3, flush icache, flip back to RX, re-execute!
        errno = 0;
        if (mprotect(page, page_len, PROT_READ | PROT_WRITE) != 0) {
            run.outcome = ALT_JIT_OUTCOME_PREPARE_FAILED;
            run.failed_call = "repatch_mprotect(RW)";
            run.failed_errno = errno;
            munmap(page, page_len);
            return run;
        }

        alt_emit_stage(index, run.name, "repatch_write", emitPipe);
        int patchWriteSig = 0;
        if (!alt_protected_patch_first(page, n3, &patchWriteSig)) {
            run.outcome = ALT_JIT_OUTCOME_WRITE_FAULTED;
            run.failed_call = "repatch_write";
            run.caught_signal = patchWriteSig;
            munmap(page, page_len);
            return run;
        }

        errno = 0;
        if (mprotect(page, page_len, PROT_READ | PROT_EXEC) != 0) {
            run.outcome = ALT_JIT_OUTCOME_PREPARE_FAILED;
            run.failed_call = "repatch_mprotect(RX)";
            run.failed_errno = errno;
            munmap(page, page_len);
            return run;
        }

        alt_query_vm_prot(page, page_len, &run.vm_readable, &run.cur_prot, &run.max_prot);

        alt_emit_stage(index, run.name, "repatch_jump", emitPipe);
        int patchCallSig = 0;
        if (!alt_guarded_call_single(page, &run.ret3, &patchCallSig)) {
            run.outcome = ALT_JIT_OUTCOME_SIGNALLED;
            run.failed_call = "repatch_jump";
            run.caught_signal = patchCallSig;
            munmap(page, page_len);
            return run;
        }

        if (run.ret3 != (int)n3) {
            run.outcome = ALT_JIT_OUTCOME_WRONG_VALUE;
            run.failed_call = "verify_repatch";
            munmap(page, page_len);
            return run;
        }
    }

    run.outcome = ALT_JIT_OUTCOME_PASS;
    munmap(page, page_len);
    return run;
#endif
}

// ===========================================================================
// Interactive pipe child & non-fatal self-check
// ===========================================================================

static void alt_print_snapshot(const char *tag, const ALTJITProbeSnapshot *s) {
    fprintf(stdout,
            "%s|pid=%d|ppid=%d|uid=%u|euid=%u|raw=0x%x|libc=0x%x|raw_ok=%d|libc_ok=%d"
            "|debugged=%d|valid=%d|hard=%d|kill=%d|killed=%d|traced=%d|traced_ok=%d"
            "|ent_blob=%d|ent_len=%u|sec_get_task_allow=%d|sec_persona=%d|sec_no_sandbox=%d"
            "|sec_platform=%d|sec_tfp=%d|pagesize=%lld\n",
            tag,
            s->pid, s->ppid, s->uid, s->euid,
            s->cs_raw_flags, s->cs_libc_flags,
            s->cs_raw_readable ? 1 : 0, s->cs_libc_readable ? 1 : 0,
            s->cs_debugged ? 1 : 0, s->cs_valid ? 1 : 0,
            s->cs_hard ? 1 : 0, s->cs_kill ? 1 : 0, s->cs_killed ? 1 : 0,
            s->traced ? 1 : 0, s->traced_readable ? 1 : 0,
            s->ent_blob_readable ? 1 : 0, s->ent_blob_length,
            s->sec_get_task_allow, s->sec_persona_mgmt, s->sec_no_sandbox,
            s->sec_platform_app, s->sec_task_for_pid,
            (long long)s->page_size);
    fflush(stdout);
}

int32_t ALTJITProbeInteractiveChildMain(void) {
    ALTJITProbeSnapshot baseline;
    ALTJITProbeInspectSelf(&baseline);
    alt_print_snapshot("BASELINE", &baseline);

    char line[256];
    size_t pos = 0;
    int idleTicks = 0;

    while (idleTicks < 60) { // up to 30 seconds (60 * 500ms)
        if (getppid() <= 1) {
            return 0;
        }
        struct pollfd pfd;
        pfd.fd = STDIN_FILENO;
        pfd.events = POLLIN;
        pfd.revents = 0;
        int rc = poll(&pfd, 1, 500);
        if (rc < 0) {
            if (errno == EINTR) {
                continue;
            }
            return 1;
        }
        if (rc == 0) {
            idleTicks++;
            continue;
        }
        idleTicks = 0;

        char ch = 0;
        ssize_t n = read(STDIN_FILENO, &ch, 1);
        if (n <= 0) {
            // EOF (parent closed pipe) or read error
            break;
        }
        if (ch == '\r') {
            continue;
        }
        if (ch != '\n') {
            if (pos + 1 < sizeof(line)) {
                line[pos++] = ch;
            }
            continue;
        }

        line[pos] = '\0';
        pos = 0;

        if (strcmp(line, "EXIT") == 0) {
            return 0;
        }

        if (strcmp(line, "INSPECT") == 0) {
            ALTJITProbeSnapshot cur;
            ALTJITProbeInspectSelf(&cur);
            alt_print_snapshot("INSPECT", &cur);
            continue;
        }

        unsigned int n1 = 0, n2 = 0, n3 = 0;
        if (sscanf(line, "VERIFY %u %u %u", &n1, &n2, &n3) == 3) {
            ALTJITProbeSnapshot post;
            ALTJITProbeInspectSelf(&post);
            alt_print_snapshot("POSTATTACH", &post);

            size_t page_len = post.page_size > 0 ? (size_t)post.page_size : 16384u;
            int passedCount = 0;
            bool execOK = false;
            bool repatchOK = false;

            for (int idx = 0; idx < ALT_JIT_STRATEGY_COUNT; ++idx) {
                ALTJITStrategyRun run = alt_run_strategy(idx,
                                                         page_len,
                                                         (uint16_t)(n1 & 0xFFFFu),
                                                         (uint16_t)(n2 & 0xFFFFu),
                                                         (uint16_t)(n3 & 0xFFFFu),
                                                         true);
                fprintf(stdout,
                        "STRAT|%d|%s|%d|%s|0x%x|0x%x|%d|%d|%d|%d|%d|%d|%s\n",
                        run.index,
                        run.name,
                        (int)run.outcome,
                        alt_outcome_name(run.outcome),
                        run.cur_prot,
                        run.max_prot,
                        run.vm_readable ? 1 : 0,
                        run.caught_signal,
                        run.failed_errno,
                        run.ret1,
                        run.ret2,
                        run.ret3,
                        run.failed_call ? run.failed_call : "-");
                fflush(stdout);

                if (run.outcome == ALT_JIT_OUTCOME_PASS) {
                    passedCount++;
                    if (idx <= 4) {
                        execOK = true;
                    }
                    if (idx == 3) {
                        repatchOK = true;
                    }
                }
            }

            fprintf(stdout, "DONE|passed=%d|exec_ok=%d|repatch_ok=%d\n",
                    passedCount, execOK ? 1 : 0, repatchOK ? 1 : 0);
            fflush(stdout);
            return 0;
        }
    }

    return 0;
}

int32_t ALTJITProbeVerifySelfNonFatal(uint16_t nonce1,
                                      uint16_t nonce2,
                                      uint16_t nonce3,
                                      char *outSummary,
                                      size_t outSummaryLen) {
    static pthread_mutex_t s_verify_mutex = PTHREAD_MUTEX_INITIALIZER;
    pthread_mutex_lock(&s_verify_mutex);

    ALTJITProbeSnapshot snap;
    ALTJITProbeInspectSelf(&snap);

    if (!snap.cs_debugged || snap.cs_hard || snap.cs_kill || snap.cs_killed) {
        if (outSummary && outSummaryLen > 0) {
            snprintf(outSummary, outSummaryLen,
                     "skipped-unsafe-csflags(0x%x)", snap.cs_raw_readable ? snap.cs_raw_flags : snap.cs_libc_flags);
        }
        pthread_mutex_unlock(&s_verify_mutex);
        return -2;
    }

    size_t page_len = snap.page_size > 0 ? (size_t)snap.page_size : 16384u;
    ALTJITStrategyRun repatch = alt_run_strategy(3, page_len, nonce1, nonce2, nonce3, false);
    if (repatch.outcome == ALT_JIT_OUTCOME_PASS) {
        if (outSummary && outSummaryLen > 0) {
            snprintf(outSummary, outSummaryLen,
                     "self-exec-ok(live_repatch cur=0x%x max=0x%x r=%d,%d->%d)",
                     repatch.cur_prot, repatch.max_prot, repatch.ret1, repatch.ret2, repatch.ret3);
        }
        pthread_mutex_unlock(&s_verify_mutex);
        return 0;
    }

    ALTJITStrategyRun rwx = alt_run_strategy(0, page_len, nonce1, nonce2, nonce3, false);
    if (rwx.outcome == ALT_JIT_OUTCOME_PASS) {
        if (outSummary && outSummaryLen > 0) {
            snprintf(outSummary, outSummaryLen,
                     "self-exec-ok(rwx_drop_wx cur=0x%x max=0x%x r=%d,%d)",
                     rwx.cur_prot, rwx.max_prot, rwx.ret1, rwx.ret2);
        }
        pthread_mutex_unlock(&s_verify_mutex);
        return 0;
    }

    if (outSummary && outSummaryLen > 0) {
        snprintf(outSummary, outSummaryLen,
                 "self-exec-failed(%s sig=%d errno=%d)",
                 alt_outcome_name(rwx.outcome), rwx.caught_signal, rwx.failed_errno);
    }
    pthread_mutex_unlock(&s_verify_mutex);
    return -1;
}

// ===========================================================================
// Cross-process target PID multi-layer JIT verification
// ===========================================================================

static void alt_sanitize_field(const char *src, char *dst, size_t dst_len) {
    if (!dst || dst_len == 0) {
        return;
    }
    if (!src || src[0] == '\0') {
        snprintf(dst, dst_len, "-");
        return;
    }
    size_t j = 0;
    for (size_t i = 0; src[i] != '\0' && j + 1 < dst_len; ++i) {
        unsigned char c = (unsigned char)src[i];
        if (c == '|' || c == '\n' || c == '\r' || c == '=') {
            dst[j++] = '_';
        } else if (c >= 0x20 && c < 0x7F) {
            dst[j++] = (char)c;
        }
    }
    dst[j] = '\0';
    if (j == 0) {
        snprintf(dst, dst_len, "-");
    }
}

#ifdef __APPLE__
static void alt_read_cs_utf8_blob(pid_t pid, uint32_t op, char *outBuf, size_t outBufLen) {
    if (!outBuf || outBufLen == 0) {
        return;
    }
    outBuf[0] = '\0';
    struct {
        uint32_t magic;
        uint32_t length;
        char payload[256];
    } blob;
    memset(&blob, 0, sizeof(blob));
    if (alt_csops_raw(pid, op, &blob, sizeof(blob)) == 0) {
        uint32_t total = ntohl(blob.length);
        if (total > 8u) {
            size_t copyLen = (size_t)(total - 8u);
            if (copyLen >= sizeof(blob.payload)) {
                copyLen = sizeof(blob.payload) - 1u;
            }
            if (copyLen >= outBufLen) {
                copyLen = outBufLen - 1u;
            }
            memcpy(outBuf, blob.payload, copyLen);
            outBuf[copyLen] = '\0';
        }
    }
}

static void alt_read_cs_cdhash_hex(pid_t pid, char *outHex, size_t outHexLen) {
    if (!outHex || outHexLen == 0) {
        return;
    }
    outHex[0] = '\0';
    uint8_t cdhash[20];
    memset(cdhash, 0, sizeof(cdhash));
    if (alt_csops_raw(pid, ALT_CS_OPS_CDHASH, cdhash, sizeof(cdhash)) == 0) {
        size_t pos = 0;
        for (size_t i = 0; i < sizeof(cdhash) && pos + 2 < outHexLen; ++i) {
            snprintf(outHex + pos, outHexLen - pos, "%02x", cdhash[i]);
            pos += 2;
        }
        outHex[pos] = '\0';
    }
}
#endif

static void alt_decode_cs_flags_fields(uint32_t flags, ALTJITTargetInspectResult *res) {
    res->cs_debugged = (flags & ALT_CS_DEBUGGED) != 0;
    res->cs_valid = (flags & ALT_CS_VALID) != 0;
    res->cs_adhoc = (flags & ALT_CS_ADHOC) != 0;
    res->cs_get_task_allow = (flags & ALT_CS_GET_TASK_ALLOW) != 0;
    res->cs_hard = (flags & ALT_CS_HARD) != 0;
    res->cs_kill = (flags & ALT_CS_KILL) != 0;
    res->cs_killed = (flags & ALT_CS_KILLED) != 0;
    res->cs_enforcement = (flags & ALT_CS_ENFORCEMENT) != 0;
    res->cs_require_lv = (flags & ALT_CS_REQUIRE_LV) != 0;
    res->cs_entitlements_validated = (flags & ALT_CS_ENTITLEMENTS_VALIDATED) != 0;
    res->cs_platform_binary = (flags & ALT_CS_PLATFORM_BINARY) != 0;
    res->cs_signed = (flags & ALT_CS_SIGNED) != 0;
}

int32_t ALTJITProbeInspectTargetPID(int32_t target_pid,
                                    uint16_t nonce1,
                                    uint16_t nonce2,
                                    ALTJITTargetInspectResult *outResult,
                                    char *outIdentity,
                                    size_t outIdentityLen,
                                    char *outTeamID,
                                    size_t outTeamIDLen,
                                    char *outCDHash,
                                    size_t outCDHashLen) {
    if (!outResult) {
        return -1;
    }
    (void)nonce1;
    (void)nonce2;
    memset(outResult, 0, sizeof(*outResult));
    outResult->target_pid = target_pid;
    outResult->verifier_uid = (uint32_t)getuid();
    outResult->verifier_euid = (uint32_t)geteuid();
    long ps = sysconf(_SC_PAGESIZE);
    outResult->page_size = ps > 0 ? (int64_t)ps : 16384;
    outResult->task_for_pid_kr = -1;
    outResult->pid_for_task_kr = -1;
    outResult->remote_alloc_kr = -1;
    outResult->remote_rw_rx_kr = -1;
    outResult->remote_rwx_rx_kr = -1;
    outResult->remote_repatch_kr = -1;

    if (outIdentity && outIdentityLen > 0) {
        outIdentity[0] = '\0';
    }
    if (outTeamID && outTeamIDLen > 0) {
        outTeamID[0] = '\0';
    }
    if (outCDHash && outCDHashLen > 0) {
        outCDHash[0] = '\0';
    }

    if (target_pid <= 0) {
        return -1;
    }

    errno = 0;
    outResult->process_alive = (kill((pid_t)target_pid, 0) == 0 || errno == EPERM);

    uint32_t raw_flags = 0;
    if (alt_csops_raw((pid_t)target_pid, ALT_CS_OPS_STATUS, &raw_flags, sizeof(raw_flags)) == 0) {
        outResult->cs_raw_readable = true;
        outResult->cs_raw_flags = raw_flags;
    }
    uint32_t libc_flags = 0;
    if (alt_csops_libc((pid_t)target_pid, ALT_CS_OPS_STATUS, &libc_flags, sizeof(libc_flags)) == 0) {
        outResult->cs_libc_readable = true;
        outResult->cs_libc_flags = libc_flags;
    }
    if (outResult->cs_raw_readable || outResult->cs_libc_readable) {
        alt_decode_cs_flags_fields(outResult->cs_raw_readable ? raw_flags : libc_flags, outResult);
    }

#ifdef __APPLE__
    struct { uint32_t magic; uint32_t length; } ent_hdr;
    memset(&ent_hdr, 0, sizeof(ent_hdr));
    errno = 0;
    if (alt_csops_raw((pid_t)target_pid, ALT_CS_OPS_ENTITLEMENTS_BLOB, &ent_hdr, sizeof(ent_hdr)) == 0) {
        outResult->ent_blob_readable = true;
        outResult->ent_blob_length = 0;
    } else if (errno == ERANGE) {
        uint32_t len = ntohl(ent_hdr.length);
        if (len > sizeof(ent_hdr) && len <= (1u << 20)) {
            outResult->ent_blob_readable = true;
            outResult->ent_blob_length = len;
        }
    }

    alt_read_cs_utf8_blob((pid_t)target_pid, ALT_CS_OPS_IDENTITY, outIdentity, outIdentityLen);
    alt_read_cs_utf8_blob((pid_t)target_pid, ALT_CS_OPS_TEAMID, outTeamID, outTeamIDLen);
    alt_read_cs_cdhash_hex((pid_t)target_pid, outCDHash, outCDHashLen);

    struct kinfo_proc kinfo;
    size_t kinfo_sz = sizeof(kinfo);
    int mib[4] = { CTL_KERN, KERN_PROC, KERN_PROC_PID, target_pid };
    memset(&kinfo, 0, sizeof(kinfo));
    if (sysctl(mib, 4, &kinfo, &kinfo_sz, NULL, 0) == 0 && kinfo_sz > 0) {
        outResult->traced_readable = true;
        outResult->traced = (kinfo.kp_proc.p_flag & ALT_P_TRACED) != 0;
    }

#  if ALT_HAVE_VM_REGION
    typedef kern_return_t (*alt_tfp_fn_t)(mach_port_name_t, int, mach_port_name_t *);
    typedef kern_return_t (*alt_pft_fn_t)(mach_port_name_t, int *);
    alt_tfp_fn_t tfp_fn = (alt_tfp_fn_t)dlsym(RTLD_DEFAULT, "task_for_pid");
    alt_pft_fn_t pft_fn = (alt_pft_fn_t)dlsym(RTLD_DEFAULT, "pid_for_task");

    mach_port_name_t target_task = MACH_PORT_NULL;
    if (tfp_fn != NULL) {
        kern_return_t tfp_kr = tfp_fn(mach_task_self(), (int)target_pid, &target_task);
        outResult->task_for_pid_kr = (int32_t)tfp_kr;
        if (tfp_kr == KERN_SUCCESS && target_task != MACH_PORT_NULL) {
            outResult->task_port_valid = true;

            if (pft_fn != NULL) {
                int resolved_pid = 0;
                kern_return_t pft_kr = pft_fn(target_task, &resolved_pid);
                outResult->pid_for_task_kr = (int32_t)pft_kr;
                outResult->pid_for_task_matches = (pft_kr == KERN_SUCCESS && resolved_pid == target_pid);
            }

            mach_task_basic_info_data_t basic_info;
            mach_msg_type_number_t basic_cnt = MACH_TASK_BASIC_INFO_COUNT;
            if (task_info(target_task, MACH_TASK_BASIC_INFO, (task_info_t)&basic_info, &basic_cnt) == KERN_SUCCESS) {
                outResult->task_suspend_count = (int32_t)basic_info.suspend_count;
                outResult->resident_kb = (uint64_t)(basic_info.resident_size / 1024u);
                outResult->virtual_kb = (uint64_t)(basic_info.virtual_size / 1024u);
            }

            thread_act_array_t thread_list = NULL;
            mach_msg_type_number_t thread_cnt = 0;
            if (task_threads(target_task, &thread_list, &thread_cnt) == KERN_SUCCESS) {
                outResult->thread_count = (uint32_t)thread_cnt;
                uint32_t running = 0;
                uint32_t stopped = 0;
                for (mach_msg_type_number_t i = 0; i < thread_cnt; ++i) {
                    thread_basic_info_data_t tb_info;
                    mach_msg_type_number_t tb_cnt = THREAD_BASIC_INFO_COUNT;
                    if (thread_info(thread_list[i], THREAD_BASIC_INFO, (thread_info_t)&tb_info, &tb_cnt) == KERN_SUCCESS) {
                        if (tb_info.run_state == TH_STATE_STOPPED || tb_info.run_state == TH_STATE_HALTED) {
                            stopped++;
                        } else {
                            running++;
                        }
                    }
                    mach_port_deallocate(mach_task_self(), thread_list[i]);
                }
                if (thread_list != NULL && thread_cnt > 0) {
                    vm_deallocate(mach_task_self(),
                                  (vm_address_t)thread_list,
                                  (vm_size_t)thread_cnt * sizeof(thread_act_t));
                }
                outResult->running_threads = running;
                outResult->stopped_threads = stopped;
            }

            // Layer 5: Remote targetTask vm_map JIT W^X proof & live repatch check
            vm_size_t page_sz = outResult->page_size > 0 ? (vm_size_t)outResult->page_size : 16384u;
            vm_address_t remote_addr = 0;
            kern_return_t alloc_kr = vm_allocate(target_task, &remote_addr, page_sz, VM_FLAGS_ANYWHERE);
            outResult->remote_alloc_kr = (int32_t)alloc_kr;
            if (alloc_kr == KERN_SUCCESS && remote_addr != 0) {
                uint32_t insns1[2];
                uint32_t insns2[2];
                alt_encode_target_probe_pair(nonce1, insns1);
                alt_encode_target_probe_pair(nonce2, insns2);

                kern_return_t write1_kr = vm_write(target_task,
                                                   remote_addr,
                                                   (vm_offset_t)insns1,
                                                   (mach_msg_type_number_t)sizeof(insns1));
                kern_return_t rwrx_kr = KERN_FAILURE;
                if (write1_kr == KERN_SUCCESS) {
                    rwrx_kr = vm_protect(target_task,
                                         remote_addr,
                                         page_sz,
                                         FALSE,
                                         VM_PROT_READ | VM_PROT_EXECUTE);
                } else {
                    rwrx_kr = write1_kr;
                }
                outResult->remote_rw_rx_kr = (int32_t)rwrx_kr;

                if (rwrx_kr != KERN_SUCCESS) {
                    // Fallback check: allocate RWX->write->RX
                    vm_deallocate(target_task, remote_addr, page_sz);
                    remote_addr = 0;
                    if (vm_allocate(target_task, &remote_addr, page_sz, VM_FLAGS_ANYWHERE) == KERN_SUCCESS && remote_addr != 0) {
                        kern_return_t mk_rwx = vm_protect(target_task,
                                                          remote_addr,
                                                          page_sz,
                                                          FALSE,
                                                          VM_PROT_READ | VM_PROT_WRITE | VM_PROT_EXECUTE);
                        if (mk_rwx == KERN_SUCCESS &&
                            vm_write(target_task,
                                     remote_addr,
                                     (vm_offset_t)insns1,
                                     (mach_msg_type_number_t)sizeof(insns1)) == KERN_SUCCESS) {
                            outResult->remote_rwx_rx_kr = (int32_t)vm_protect(target_task,
                                                                               remote_addr,
                                                                               page_sz,
                                                                               FALSE,
                                                                               VM_PROT_READ | VM_PROT_EXECUTE);
                        } else {
                            outResult->remote_rwx_rx_kr = (int32_t)mk_rwx;
                        }
                    }
                }

                if (remote_addr != 0 &&
                    (outResult->remote_rw_rx_kr == KERN_SUCCESS || outResult->remote_rwx_rx_kr == KERN_SUCCESS)) {
                    vm_address_t q_addr = remote_addr;
                    vm_size_t q_size = 0;
                    vm_region_basic_info_data_64_t q_info;
                    mach_msg_type_number_t q_cnt = VM_REGION_BASIC_INFO_COUNT_64;
                    mach_port_t q_obj = MACH_PORT_NULL;
                    if (vm_region_64(target_task,
                                     &q_addr,
                                     &q_size,
                                     VM_REGION_BASIC_INFO_64,
                                     (vm_region_info_t)&q_info,
                                     &q_cnt,
                                     &q_obj) == KERN_SUCCESS &&
                        q_addr <= remote_addr &&
                        remote_addr < q_addr + q_size) {
                        outResult->remote_cur_prot = (uint32_t)q_info.protection;
                        outResult->remote_max_prot = (uint32_t)q_info.max_protection;
                    }
                    if (q_obj != MACH_PORT_NULL) {
                        mach_port_deallocate(mach_task_self(), q_obj);
                    }

                    uint32_t read_back[2] = {0, 0};
                    vm_size_t read_sz = 0;
                    bool bytes1_ok = (vm_read_overwrite(target_task,
                                                        remote_addr,
                                                        sizeof(read_back),
                                                        (vm_address_t)read_back,
                                                        &read_sz) == KERN_SUCCESS &&
                                      read_sz == sizeof(read_back) &&
                                      memcmp(read_back, insns1, sizeof(insns1)) == 0);
                    outResult->remote_bytes_verified = bytes1_ok;

                    bool rx_prot_ok = ((outResult->remote_cur_prot & (VM_PROT_READ | VM_PROT_EXECUTE)) == (VM_PROT_READ | VM_PROT_EXECUTE)) &&
                                      ((outResult->remote_cur_prot & VM_PROT_WRITE) == 0);
                    outResult->remote_wx_verified = rx_prot_ok && bytes1_ok;

                    // Test remote RX -> RW -> patch nonce2 -> RX
                    kern_return_t rw_kr = vm_protect(target_task,
                                                     remote_addr,
                                                     page_sz,
                                                     FALSE,
                                                     VM_PROT_READ | VM_PROT_WRITE);
                    if (rw_kr == KERN_SUCCESS) {
                        kern_return_t w2_kr = vm_write(target_task,
                                                       remote_addr,
                                                       (vm_offset_t)insns2,
                                                       (mach_msg_type_number_t)sizeof(insns2));
                        if (w2_kr == KERN_SUCCESS) {
                            kern_return_t rx2_kr = vm_protect(target_task,
                                                              remote_addr,
                                                              page_sz,
                                                              FALSE,
                                                              VM_PROT_READ | VM_PROT_EXECUTE);
                            outResult->remote_repatch_kr = (int32_t)rx2_kr;
                            if (rx2_kr == KERN_SUCCESS) {
                                uint32_t read_back2[2] = {0, 0};
                                vm_size_t read_sz2 = 0;
                                vm_address_t q2_addr = remote_addr;
                                vm_size_t q2_size = 0;
                                vm_region_basic_info_data_64_t q2_info;
                                mach_msg_type_number_t q2_cnt = VM_REGION_BASIC_INFO_COUNT_64;
                                mach_port_t q2_obj = MACH_PORT_NULL;
                                bool prot2_ok = false;
                                if (vm_region_64(target_task,
                                                 &q2_addr,
                                                 &q2_size,
                                                 VM_REGION_BASIC_INFO_64,
                                                 (vm_region_info_t)&q2_info,
                                                 &q2_cnt,
                                                 &q2_obj) == KERN_SUCCESS &&
                                    q2_addr <= remote_addr) {
                                    prot2_ok = ((q2_info.protection & (VM_PROT_READ | VM_PROT_EXECUTE)) == (VM_PROT_READ | VM_PROT_EXECUTE)) &&
                                               ((q2_info.protection & VM_PROT_WRITE) == 0);
                                }
                                if (q2_obj != MACH_PORT_NULL) {
                                    mach_port_deallocate(mach_task_self(), q2_obj);
                                }
                                bool bytes2_ok = (vm_read_overwrite(target_task,
                                                                    remote_addr,
                                                                    sizeof(read_back2),
                                                                    (vm_address_t)read_back2,
                                                                    &read_sz2) == KERN_SUCCESS &&
                                                  read_sz2 == sizeof(read_back2) &&
                                                  memcmp(read_back2, insns2, sizeof(insns2)) == 0);
                                outResult->remote_repatch_verified = prot2_ok && bytes2_ok;
                            }
                        } else {
                            outResult->remote_repatch_kr = (int32_t)w2_kr;
                        }
                    } else {
                        outResult->remote_repatch_kr = (int32_t)rw_kr;
                    }
                }

                if (remote_addr != 0) {
                    vm_deallocate(target_task, remote_addr, page_sz);
                }
            }

            // Layer 6: Scan live target vm_map for active dynamic JIT pages
            vm_address_t scan_addr = 0;
            uint32_t iter = 0;
            while (iter < 8192u) {
                vm_size_t scan_size = 0;
                vm_region_basic_info_data_64_t binfo;
                mach_msg_type_number_t bcnt = VM_REGION_BASIC_INFO_COUNT_64;
                mach_port_t obj = MACH_PORT_NULL;
                kern_return_t rkr = vm_region_64(target_task,
                                                 &scan_addr,
                                                 &scan_size,
                                                 VM_REGION_BASIC_INFO_64,
                                                 (vm_region_info_t)&binfo,
                                                 &bcnt,
                                                 &obj);
                if (obj != MACH_PORT_NULL) {
                    mach_port_deallocate(mach_task_self(), obj);
                }
                if (rkr != KERN_SUCCESS || scan_size == 0) {
                    break;
                }
                outResult->vm_total_regions++;
                if ((binfo.protection & VM_PROT_EXECUTE) != 0) {
                    outResult->vm_exec_regions++;
                    if ((binfo.protection & (VM_PROT_WRITE | VM_PROT_EXECUTE)) == (VM_PROT_WRITE | VM_PROT_EXECUTE)) {
                        outResult->vm_rwx_regions++;
                    }
                    vm_address_t ext_addr = scan_addr;
                    vm_size_t ext_size = 0;
                    vm_region_extended_info_data_t einfo;
                    mach_msg_type_number_t ecnt = VM_REGION_EXTENDED_INFO_COUNT;
                    mach_port_t eobj = MACH_PORT_NULL;
                    bool ext_ok = (vm_region_64(target_task,
                                                &ext_addr,
                                                &ext_size,
                                                VM_REGION_EXTENDED_INFO,
                                                (vm_region_info_t)&einfo,
                                                &ecnt,
                                                &eobj) == KERN_SUCCESS &&
                                   ext_addr == scan_addr);
                    if (eobj != MACH_PORT_NULL) {
                        mach_port_deallocate(mach_task_self(), eobj);
                    }
                    if (ext_ok && (einfo.user_tag == 64u || einfo.user_tag == 63u)) {
                        outResult->vm_js_jit_regions++;
                    }
                    bool is_jit_capable = ((binfo.protection & VM_PROT_WRITE) != 0) ||
                        (ext_ok && (einfo.user_tag == 64u || einfo.user_tag == 63u)) ||
                        (((binfo.max_protection & VM_PROT_WRITE) != 0) &&
                         ext_ok && einfo.external_pager == 0 && einfo.share_mode != SM_EMPTY);
                    if (is_jit_capable) {
                        outResult->vm_jit_capable_regions++;
                        outResult->vm_jit_capable_kb += (uint64_t)(scan_size / 1024u);
                    }
                }
                if (scan_addr > (vm_address_t)(UINTPTR_MAX - scan_size)) {
                    break;
                }
                scan_addr += scan_size;
                iter++;
            }

            mach_port_deallocate(mach_task_self(), target_task);
        }
    }
#  endif
#endif

    // Layer 7: Sustained post-probe liveness (~120 ms settle)
    struct timespec settle_ts = { 0, 120 * 1000 * 1000 };
    nanosleep(&settle_ts, NULL);

    errno = 0;
    outResult->post_alive = (kill((pid_t)target_pid, 0) == 0 || errno == EPERM);

    uint32_t post_cs = 0;
    if (alt_csops_raw((pid_t)target_pid, ALT_CS_OPS_STATUS, &post_cs, sizeof(post_cs)) == 0) {
        outResult->post_cs_readable = true;
        outResult->post_cs_flags = post_cs;
    }

#ifdef __APPLE__
    struct kinfo_proc post_kinfo;
    size_t post_sz = sizeof(post_kinfo);
    int post_mib[4] = { CTL_KERN, KERN_PROC, KERN_PROC_PID, target_pid };
    memset(&post_kinfo, 0, sizeof(post_kinfo));
    if (sysctl(post_mib, 4, &post_kinfo, &post_sz, NULL, 0) == 0 && post_sz > 0) {
        outResult->post_traced_readable = true;
        outResult->post_traced = (post_kinfo.kp_proc.p_flag & ALT_P_TRACED) != 0;
    }
#endif

    return 0;
}

int32_t ALTJITProbeFormatTargetReportLine(const ALTJITTargetInspectResult *result,
                                          const char *identity,
                                          const char *teamID,
                                          const char *cdhash,
                                          char *outLine,
                                          size_t outLineLen) {
    if (!result || !outLine || outLineLen == 0) {
        return -1;
    }
    char safe_id[128];
    char safe_team[64];
    char safe_cd[48];
    alt_sanitize_field(identity, safe_id, sizeof(safe_id));
    alt_sanitize_field(teamID, safe_team, sizeof(safe_team));
    alt_sanitize_field(cdhash, safe_cd, sizeof(safe_cd));

    int n = snprintf(outLine, outLineLen,
        "TARGET_PROBE|pid=%d|vuid=%u|veuid=%u|alive=%d|"
        "cs_raw=%d|raw=0x%x|cs_libc=%d|libc=0x%x|"
        "cs_dbg=%d|cs_valid=%d|cs_adhoc=%d|cs_gta=%d|cs_hard=%d|cs_kill=%d|cs_killed=%d|"
        "cs_enf=%d|cs_lv=%d|cs_entval=%d|cs_plat=%d|cs_signed=%d|"
        "ent_ok=%d|ent_len=%u|traced_ok=%d|traced=%d|"
        "tfp_kr=%d|task_ok=%d|pft_kr=%d|pft_ok=%d|susp=%d|"
        "res_kb=%llu|virt_kb=%llu|threads=%u|running=%u|stopped=%u|"
        "alloc_kr=%d|rwrx_kr=%d|rwxrx_kr=%d|repatch_kr=%d|"
        "rem_cur=0x%x|rem_max=0x%x|rem_wx=%d|rem_repatch=%d|rem_bytes=%d|"
        "vm_reg=%u|vm_exec=%u|vm_rwx=%u|vm_jit=%u|vm_jit_kb=%llu|vm_js=%u|"
        "post_alive=%d|post_traced_ok=%d|post_traced=%d|post_cs_ok=%d|post_cs=0x%x|"
        "id=%s|team=%s|cdhash=%s",
        result->target_pid,
        result->verifier_uid,
        result->verifier_euid,
        result->process_alive ? 1 : 0,
        result->cs_raw_readable ? 1 : 0,
        result->cs_raw_flags,
        result->cs_libc_readable ? 1 : 0,
        result->cs_libc_flags,
        result->cs_debugged ? 1 : 0,
        result->cs_valid ? 1 : 0,
        result->cs_adhoc ? 1 : 0,
        result->cs_get_task_allow ? 1 : 0,
        result->cs_hard ? 1 : 0,
        result->cs_kill ? 1 : 0,
        result->cs_killed ? 1 : 0,
        result->cs_enforcement ? 1 : 0,
        result->cs_require_lv ? 1 : 0,
        result->cs_entitlements_validated ? 1 : 0,
        result->cs_platform_binary ? 1 : 0,
        result->cs_signed ? 1 : 0,
        result->ent_blob_readable ? 1 : 0,
        result->ent_blob_length,
        result->traced_readable ? 1 : 0,
        result->traced ? 1 : 0,
        result->task_for_pid_kr,
        result->task_port_valid ? 1 : 0,
        result->pid_for_task_kr,
        result->pid_for_task_matches ? 1 : 0,
        result->task_suspend_count,
        (unsigned long long)result->resident_kb,
        (unsigned long long)result->virtual_kb,
        result->thread_count,
        result->running_threads,
        result->stopped_threads,
        result->remote_alloc_kr,
        result->remote_rw_rx_kr,
        result->remote_rwx_rx_kr,
        result->remote_repatch_kr,
        result->remote_cur_prot,
        result->remote_max_prot,
        result->remote_wx_verified ? 1 : 0,
        result->remote_repatch_verified ? 1 : 0,
        result->remote_bytes_verified ? 1 : 0,
        result->vm_total_regions,
        result->vm_exec_regions,
        result->vm_rwx_regions,
        result->vm_jit_capable_regions,
        (unsigned long long)result->vm_jit_capable_kb,
        result->vm_js_jit_regions,
        result->post_alive ? 1 : 0,
        result->post_traced_readable ? 1 : 0,
        result->post_traced ? 1 : 0,
        result->post_cs_readable ? 1 : 0,
        result->post_cs_flags,
        safe_id,
        safe_team,
        safe_cd);
    return (n > 0 && (size_t)n < outLineLen) ? 0 : -1;
}

int32_t ALTJITProbeEmitTargetReportLine(int32_t target_pid, uint16_t nonce1, uint16_t nonce2) {
    ALTJITTargetInspectResult res;
    char identity[128];
    char teamID[64];
    char cdhash[48];
    if (ALTJITProbeInspectTargetPID(target_pid, nonce1, nonce2, &res,
                                    identity, sizeof(identity),
                                    teamID, sizeof(teamID),
                                    cdhash, sizeof(cdhash)) != 0) {
        return -1;
    }
    char line[2048];
    if (ALTJITProbeFormatTargetReportLine(&res, identity, teamID, cdhash, line, sizeof(line)) != 0) {
        return -1;
    }
    fprintf(stderr, "%s\n", line);
    fflush(stderr);
    return 0;
}

