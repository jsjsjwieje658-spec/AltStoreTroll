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

#define ALT_CS_OPS_STATUS            0u
#define ALT_CS_OPS_ENTITLEMENTS_BLOB 7u

#define ALT_CS_VALID           0x00000001u
#define ALT_CS_GET_TASK_ALLOW  0x00000004u
#define ALT_CS_HARD            0x00000100u
#define ALT_CS_KILL            0x00000200u
#define ALT_CS_KILLED          0x01000000u
#define ALT_CS_PLATFORM_BINARY 0x04000000u
#define ALT_CS_DEBUGGED        0x10000000u

#define ALT_P_TRACED           0x00000800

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
