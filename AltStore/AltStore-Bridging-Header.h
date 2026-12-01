//
//  Use this file to import your target's public headers that you would like to expose to Swift.
//

#import "NSAttributedString+Markdown.h"
#import "ALTAppPatcher.h"

// C++ boundary around the vendored ldid (fork). ldid reports every failure by throwing a
// C++ exception, which Swift cannot catch — the process dies in std::terminate instead.
// This entry point does the try/catch in C++ and hands back a status plus the reason.
#import "EmbeddedServer/LdidCallGuard.h"

#include "fragmentzip.h"

// ---------------------------------------------------------------------------
// Embedded AltServer support (fork)
//
// The embedded server installs already-signed apps from inside the app, exactly
// like AltDaemon does from its launchd job. The declarations below mirror
// AltDaemon/AltDaemon-Bridging-Header.h from AltDaemonModern so the iOS 26
// fallback path is byte-for-byte the same logic that is known to work there.
// ---------------------------------------------------------------------------

#import <Foundation/Foundation.h>
#import <dlfcn.h>
#import <objc/message.h>
#import <objc/runtime.h>

// LaunchServices (private). Any app may *reference* the class; calling it only
// works when the process holds the mobileinstall entitlement.
NS_ASSUME_NONNULL_BEGIN

@interface LSApplicationWorkspace : NSObject

@property (class, readonly) LSApplicationWorkspace *defaultWorkspace;

- (BOOL)installApplication:(NSURL *)fileURL withOptions:(nullable NSDictionary<NSString *, id> *)options error:(NSError *_Nullable *)error;
- (BOOL)uninstallApplication:(NSString *)bundleIdentifier withOptions:(nullable NSDictionary *)options;

// Round 15 (tasks 4 + 5): the Shortcuts inventory.
//
// AltStore's own database only knows the apps *it* installed. Everything else on the device —
// including every app TrollStore installed — was invisible to Shortcuts, which is why the
// refresh shortcut and the app picker looked empty on a TrollStore setup.
// `allInstalledApplications` returns LSApplicationProxy objects; only `.applicationType` and the
// two identifier fields are needed here, so the class is declared minimally.
- (NSArray *)allInstalledApplications;

// Round 19: -[LSApplicationWorkspace openApplicationWithBundleID:].
//
// Why it is needed for JIT: "Enable JIT" has to attach to a *running* process. The fork used to
// launch the target with AltStore's own `altstore-<bundle id>://` URL scheme, which only exists for
// apps AltStore installed itself — for an app installed by TrollStore that scheme is absent, so
// `UIApplication.open` answered false and the operation failed with `OperationError 1011
// (openAppFailed)` before the attach was ever attempted (two such reports in the round-19 log).
- (BOOL)openApplicationWithBundleID:(NSString *)bundleIdentifier;

@end

@interface LSApplicationProxy : NSObject

@property (nonatomic, readonly, nullable) NSString *applicationIdentifier;
@property (nonatomic, readonly, nullable) NSString *localizedName;
@property (nonatomic, readonly, nullable) NSString *applicationType;
@property (nonatomic, readonly, nullable) NSString *shortVersionString;
@property (nonatomic, readonly, nullable) NSURL *bundleURL;
@property (nonatomic, readonly, nullable) NSString *bundleExecutable;

@end

NS_ASSUME_NONNULL_END

typedef void (^ALTInstallCoordinationCompletion)(id _Nullable identity, NSError *_Nullable error);

// MIInstallOptions is private API, so describe only the initializer we use and
// resolve the class at runtime. This avoids a hard link against MobileInstallation
// while still giving ARC the correct Objective-C ownership semantics.
@protocol ALTMIInstallOptionsRuntime <NSObject>
- (instancetype _Nonnull)initWithLegacyOptionsDictionary:(NSDictionary<NSString *, id> * _Nonnull)dictionary;
@end

// On iOS 26, -[LSApplicationWorkspace installApplication:withOptions:error:]
// returns unimpErr (-4). This is the runtime fallback used by AltDaemonModern
// (AltDaemon/AltDaemon-Bridging-Header.h); the comments below are copied from
// there because the reasons documented in that file are the reasons this code
// exists at all.
static inline BOOL ALTBeginInstallWithInstallCoordination(NSURL * _Nonnull fileURL,
                                                          NSDictionary<NSString *, id> * _Nonnull options,
                                                          ALTInstallCoordinationCompletion _Nonnull completion)
{
    static void *installCoordinationHandle = NULL;
    static void *mobileInstallationHandle = NULL;
    static dispatch_once_t onceToken;
    dispatch_once(&onceToken, ^{
        installCoordinationHandle = dlopen("/System/Library/PrivateFrameworks/InstallCoordination.framework/InstallCoordination",
                                           RTLD_LAZY | RTLD_LOCAL);
        mobileInstallationHandle = dlopen("/System/Library/PrivateFrameworks/MobileInstallation.framework/MobileInstallation",
                                          RTLD_LAZY | RTLD_LOCAL);
    });

    if (installCoordinationHandle == NULL || mobileInstallationHandle == NULL)
    {
        return NO;
    }

    Class coordinatorClass = objc_getClass("IXAppInstallCoordinator");
    Class installOptionsClass = objc_getClass("MIInstallOptions");
    SEL selector = sel_registerName("_beginInstallForURL:forPersonaUniqueString:consumeSource:options:progressBlock:completionWithIdentity:");
    SEL optionsInitializer = sel_registerName("initWithLegacyOptionsDictionary:");
    if (coordinatorClass == Nil || installOptionsClass == Nil ||
        ![(id)coordinatorClass respondsToSelector:selector] ||
        ![installOptionsClass instancesRespondToSelector:optionsInitializer])
    {
        return NO;
    }

    typedef void (*ALTBeginInstallFunction)(id, SEL, NSURL *, NSString *_Nullable, BOOL, id, id _Nullable, ALTInstallCoordinationCompletion);
    @try
    {
        // The private iOS 26 entry point expects MIInstallOptions, not the legacy
        // NSDictionary accepted by LSApplicationWorkspace. Passing the dictionary
        // directly causes an asynchronous unrecognized-selector exception.
        id<ALTMIInstallOptionsRuntime> allocatedOptions = (id<ALTMIInstallOptionsRuntime>)[installOptionsClass alloc];
        id installOptions = [allocatedOptions initWithLegacyOptionsDictionary:options];
        if (installOptions == nil)
        {
            NSDictionary *userInfo = @{
                NSLocalizedDescriptionKey: @"The installation options could not be created.",
            };
            completion(nil, [NSError errorWithDomain:@"io.altstore.embedded.InstallCoordination"
                                                 code:2
                                             userInfo:userInfo]);
            return YES;
        }

        // AltStore owns the temporary .ipa, so ask InstallCoordination to copy it
        // instead of consuming (deleting) the source asynchronously.
        ((ALTBeginInstallFunction)objc_msgSend)(coordinatorClass, selector, fileURL, nil, NO, installOptions, nil, completion);
    }
    @catch (NSException *exception)
    {
        NSDictionary *userInfo = @{
            NSLocalizedDescriptionKey: @"The installation service raised an exception.",
            NSLocalizedFailureReasonErrorKey: exception.reason ?: exception.name,
        };
        completion(nil, [NSError errorWithDomain:@"io.altstore.embedded.InstallCoordination"
                                             code:1
                                         userInfo:userInfo]);
    }

    return YES;
}

// ---------------------------------------------------------------------------
// Objective-C exception guard (fork)
//
// Several paths in the embedded server call private frameworks that raise
// NSException instead of returning an error: LSApplicationWorkspace
// -installApplication:withOptions:error:, MobileInstallation, and
// NSFileCoordinator on /var/MobileDevice/ProvisioningProfiles. Swift cannot catch
// those — the exception unwinds through the Swift frames and the process is killed
// on the spot, which looks like "the app just closed" with nothing in the log.
//
// These two helpers are the only place in the app where @try/@catch is used; they
// turn such an exception into a string so it can be reported by DiagnosisRecorder.
// ---------------------------------------------------------------------------

typedef BOOL (^ALTGuardedBOOLBlock)(void);
typedef void (^ALTGuardedVoidBlock)(void);

static inline BOOL ALTPerformGuardedBOOL(ALTGuardedBOOLBlock _Nonnull block,
                                         NSString * _Nullable * _Nullable exceptionDescription)
{
    @try
    {
        return block();
    }
    @catch (NSException *exception)
    {
        if (exceptionDescription != NULL)
        {
            *exceptionDescription = [NSString stringWithFormat:@"%@: %@", exception.name, exception.reason ?: @"(no reason)"];
        }
        return NO;
    }
}

static inline void ALTPerformGuarded(ALTGuardedVoidBlock _Nonnull block,
                                     NSString * _Nullable * _Nullable exceptionDescription)
{
    @try
    {
        block();
    }
    @catch (NSException *exception)
    {
        if (exceptionDescription != NULL)
        {
            *exceptionDescription = [NSString stringWithFormat:@"%@: %@", exception.name, exception.reason ?: @"(no reason)"];
        }
    }
}

// Security.framework SecTask SPI (used by EntitlementReader to report which
// entitlements the running binary actually has, instead of guessing).
//
// These functions are SPI: they exist in Security.framework on device and in the
// simulator, but are not declared in public headers. We resolve them with dlsym
// instead of declaring them as extern, because a link-time reference fails the
// build whenever the symbol is missing from the SDK's stub library
// ("Undefined symbols for architecture arm64: __ALTSecTaskCreateFromSelf").
typedef struct __SecTask *ALTSecTaskRef;

typedef ALTSecTaskRef _Nullable (*ALTSecTaskCreateFromSelfFunction)(CFAllocatorRef _Nullable);
typedef CFTypeRef _Nullable (*ALTSecTaskCopyValueForEntitlementFunction)(ALTSecTaskRef _Nonnull,
                                                                       CFStringRef _Nonnull,
                                                                       CFErrorRef _Nullable *_Nullable);

static inline void *ALTSecTaskSecurityHandle(void)
{
    static void *handle = NULL;
    static dispatch_once_t onceToken;
    dispatch_once(&onceToken, ^{
        // Try the dyld shared cache path first, then the on-disk framework.
        handle = dlopen("/System/Library/Frameworks/Security.framework/Security", RTLD_LAZY | RTLD_LOCAL);
        if (handle == NULL)
        {
            handle = dlopen("Security", RTLD_LAZY | RTLD_LOCAL);
        }
    });
    return handle;
}

static inline ALTSecTaskRef _Nullable ALTSecTaskCreateFromSelf(CFAllocatorRef _Nullable allocator)
{
    void *handle = ALTSecTaskSecurityHandle();
    if (handle == NULL) { return NULL; }

    ALTSecTaskCreateFromSelfFunction function = (ALTSecTaskCreateFromSelfFunction)dlsym(handle, "SecTaskCreateFromSelf");
    return function ? function(allocator) : NULL;
}

static inline CFTypeRef _Nullable ALTSecTaskCopyValueForEntitlement(ALTSecTaskRef _Nonnull task,
                                                                   CFStringRef _Nonnull entitlement,
                                                                   CFErrorRef _Nullable *_Nullable error)
{
    void *handle = ALTSecTaskSecurityHandle();
    if (handle == NULL) { return NULL; }

    ALTSecTaskCopyValueForEntitlementFunction function =
        (ALTSecTaskCopyValueForEntitlementFunction)dlsym(handle, "SecTaskCopyValueForEntitlement");
    return function ? function(task, entitlement, error) : NULL;
}

// CFRelease takes a class-constrained CFTypeRef, which Swift models as AnyObject;
// an OpaquePointer therefore cannot be passed directly. Release it in C instead.
static inline void ALTSecTaskRelease(ALTSecTaskRef _Nonnull task)
{
    CFRelease((CFTypeRef)task);
}

// Raw kernel csops(2) & ptrace(2) helpers:
//   - SYS_csops (169) reads the true kernel cs_flags even when userspace hooks modify libc csops().
//   - iPhoneOS SDK omits <sys/ptrace.h> and <libproc.h>, so constants match XNU
//     (bsd/kern/syscalls.master SYS_ptrace=26, bsd/sys/ptrace.h, bsd/sys/proc.h P_TRACED=0x800).
#import "JIT/JITRuntimeProbe.h"
#import <errno.h>
#import <stdint.h>
#import <sys/syscall.h>
#import <sys/sysctl.h>
#import <unistd.h>

#ifndef SYS_csops
#define SYS_csops 169
#endif

#ifndef ALT_SYS_ptrace
#define ALT_SYS_ptrace 26
#endif

static inline int ALTCSOpsRaw(pid_t pid, uint32_t ops, void * _Nullable useraddr, size_t usersize)
{
#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wdeprecated-declarations"
    return (int)syscall(SYS_csops, pid, ops, useraddr, usersize);
#pragma clang diagnostic pop
}

static const int32_t ALT_PT_TRACE_ME = 0;
static const int32_t ALT_PT_DETACH = 11;
static const int32_t ALT_PT_ATTACHEXC = 14;
static const int32_t ALT_P_TRACED = 0x00000800;

static inline int ALTDirectPtrace(int request, pid_t pid, void * _Nullable addr, int data, int * _Nullable outErrno)
{
#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wdeprecated-declarations"
    errno = 0;
    int rc = (int)syscall(ALT_SYS_ptrace, request, pid, addr, data);
    if (outErrno != NULL) { *outErrno = errno; }
    return rc;
#pragma clang diagnostic pop
}

static inline int ALTPtrace(int request, pid_t pid, void * _Nullable addr, int data, int * _Nullable outErrno)
{
    typedef int (*ALTPtraceFunction)(int, pid_t, void * _Nullable, int);
    ALTPtraceFunction fn = (ALTPtraceFunction)dlsym(RTLD_DEFAULT, "ptrace");
    if (fn != NULL)
    {
        errno = 0;
        int rc = fn(request, pid, addr, data);
        int savedErrno = errno;
        if (rc == 0)
        {
            if (outErrno != NULL) { *outErrno = 0; }
            return 0;
        }
        // If libc ptrace failed with ENOSYS, fall back directly to syscall(SYS_ptrace).
        if (savedErrno != ENOSYS)
        {
            if (outErrno != NULL) { *outErrno = savedErrno; }
            return rc;
        }
    }
    return ALTDirectPtrace(request, pid, addr, data, outErrno);
}

static inline int ALTProcessIsTraced(pid_t pid, int * _Nullable outTraced)
{
    struct kinfo_proc kinfo;
    size_t size = sizeof(kinfo);
    int mib[4] = { CTL_KERN, KERN_PROC, KERN_PROC_PID, pid };
    memset(&kinfo, 0, sizeof(kinfo));
    if (sysctl(mib, 4, &kinfo, &size, NULL, 0) != 0 || size == 0)
    {
        return -1;
    }
    if (outTraced != NULL)
    {
        *outTraced = (kinfo.kp_proc.p_flag & ALT_P_TRACED) ? 1 : 0;
    }
    return 0;
}

static inline int ALTProcPidPath(pid_t pid, char * _Nonnull buffer, uint32_t bufferSize, int * _Nullable outErrno)
{
    typedef int (*ALTProcPidPathFunction)(pid_t, void *, uint32_t);
    ALTProcPidPathFunction fn = (ALTProcPidPathFunction)dlsym(RTLD_DEFAULT, "proc_pidpath");
    if (fn == NULL)
    {
        if (outErrno != NULL) { *outErrno = ENOSYS; }
        return -1;
    }
    errno = 0;
    int len = fn(pid, buffer, bufferSize);
    if (outErrno != NULL) { *outErrno = errno; }
    return len;
}

// ---------------------------------------------------------------------------------------------
// fileport / proc_info ABI probe (ForkKit/JIT/KernelExploitABI.swift)
//
// The DarkSword/ClearSword socket primitive reads inp_gencnt from proc_pidfileportinfo at a
// hardcoded 0x110, which is a *userspace header* layout (sizeof(proc_fileinfo) 0x18 +
// offsetof(socket_info, insi_gencnt) 0xF8), not a kernelcache offset. Measuring it is the only
// way to know whether that constant holds on a given build, so the fork measures it — in C,
// because both symbols it needs are private:
//
//   * fileport_makeport() has no public declaration (ClearSword/darksword declare it themselves).
//     Its prototype is stable: int fileport_makeport(int fd, mach_port_t *port).
//   * __proc_info() is the syscall shim used by the ports; proc_info(2) is SYS_proc_info (336) and
//     PROC_INFO_CALL_PIDFILEPORTINFO is 0x6, PROC_PIDFILEPORTSOCKETINFO is 3 (bsd/sys/proc_info.h).
//
// Nothing here is declared extern: the helpers return ENOSYS when the symbol is absent, so this
// header stays compilable for the Simulator and for older SDKs. Three syscalls, no spray, no
// mapping, no write outside the caller's buffer.
#ifndef ALT_SYS_proc_info
#define ALT_SYS_proc_info 336
#endif

#ifndef ALT_PROC_INFO_CALL_PIDFILEPORTINFO
#define ALT_PROC_INFO_CALL_PIDFILEPORTINFO 0x6
#endif

#ifndef ALT_PROC_PIDFILEPORTSOCKETINFO
#define ALT_PROC_PIDFILEPORTSOCKETINFO 3
#endif

typedef int (*ALTFileportMakeportFunction)(int, mach_port_t *);

static inline int ALTFileportMakeport(int fd, mach_port_t * _Nonnull outPort, int * _Nullable outErrno)
{
    ALTFileportMakeportFunction fn = (ALTFileportMakeportFunction)dlsym(RTLD_DEFAULT, "fileport_makeport");
    if (fn == NULL)
    {
        if (outErrno != NULL) { *outErrno = ENOSYS; }
        return -1;
    }
    mach_port_t port = MACH_PORT_NULL;
    errno = 0;
    int rc = fn(fd, &port);
    int savedErrno = errno;
    if (rc != 0)
    {
        if (port != MACH_PORT_NULL) { mach_port_deallocate(mach_task_self(), port); }
        if (outErrno != NULL) { *outErrno = savedErrno; }
        return -1;
    }
    *outPort = port;
    return 0;
}

/// Asks XNU for the socket_fdinfo of a socket fileport, in exactly the shape the ports use.
/// Returns 0 only when the call succeeded *and* the kernel reported the full buffer size.
static inline int ALTProcInfoFileportSocketInfo(mach_port_t port,
                                               void * _Nonnull buffer,
                                               int bufferSize,
                                               int * _Nullable outErrno)
{
    errno = 0;
#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wdeprecated-declarations"
    int rc = (int)syscall(ALT_SYS_proc_info,
                          ALT_PROC_INFO_CALL_PIDFILEPORTINFO,
                          getpid(),
                          ALT_PROC_PIDFILEPORTSOCKETINFO,
                          port,
                          buffer,
                          (size_t)bufferSize);
#pragma clang diagnostic pop
    if (outErrno != NULL) { *outErrno = errno; }
    return rc;
}
