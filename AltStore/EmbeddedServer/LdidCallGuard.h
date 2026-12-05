//
//  LdidCallGuard.h
//  AltStore (fork: embedded AltServer)
//
//  A boundary around the vendored ldid's `main`, so an ldid assertion becomes a failed
//  install instead of a dead app.
//
//  ldid fails by throwing: with `__EXCEPTIONS` defined, `_assert` and `_syscall` do
//
//      throw std::runtime_error("ldid.cpp(3464): _assert(): flag_S");
//
//  Swift cannot catch that, and libc++abi's reaction to an uncaught C++ exception is
//  std::terminate → abort(). That is exactly the SIGABRT in
//  AltStore-2026-11-28-101915.ips (queue `io.altstore.embedded.installer`). Calling ldid
//  through this C entry point puts a C++ `catch` between ldid and Swift, so the same
//  assertion returns ALTLDID_CAUGHT_EXCEPTION plus the reason text.
//
//  Kept in plain C/C++ (no Objective-C) so the very same translation unit compiles with
//  g++/clang on any platform and can be tested outside Xcode.
//

#ifndef ALT_LDID_CALL_GUARD_H
#define ALT_LDID_CALL_GUARD_H

#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/// ldid's `main` returned a normal status code.
#define ALTLDID_STATUS_OK 0

/// There is no vendored ldid entry point in this build.
#define ALTLDID_UNAVAILABLE (-999)

/// ldid threw a C++ exception (its `_assert` / `_syscall` failure path); it was caught.
#define ALTLDID_CAUGHT_EXCEPTION (-1000)

/// Calls ldid's `main` inside a C++ `try` block.
///
/// - Parameters:
///   - function: `_Z9ldid_mainiPPc` resolved with dlsym, or NULL.
///   - argc / argv: the arguments, argv NULL-terminated.
///   - errorBuffer / errorBufferLength: receives the exception's `what()` when the return
///     value is ALTLDID_CAUGHT_EXCEPTION (always NUL-terminated; empty otherwise).
/// - Returns: ldid's exit status, ALTLDID_UNAVAILABLE, or ALTLDID_CAUGHT_EXCEPTION.
int32_t ALTLdidInvoke(void *function,
                      int32_t argc,
                      char **argv,
                      char *errorBuffer,
                      int32_t errorBufferLength);

#ifdef __cplusplus
}
#endif

#endif /* ALT_LDID_CALL_GUARD_H */
