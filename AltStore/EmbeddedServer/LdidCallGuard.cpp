//
//  LdidCallGuard.cpp
//  AltStore (fork: embedded AltServer)
//
//  See LdidCallGuard.h. Two details matter:
//
//  1. The `catch` has to be in the same call as ldid's `main`, i.e. between ldid and the
//     caller. A `catch` further up (in Swift) does not exist, and `catch` around a call
//     that already returned to libdispatch is too late — by then std::terminate has run.
//  2. Nothing here may throw itself: the buffer copy is bounded with strncpy and the
//     status codes are fixed, so a caught exception leaves the process in a sane state and
//     the install fails with a message instead of aborting.
//

#include "LdidCallGuard.h"

#include <cstring>
#include <exception>

namespace {

/// ldid's `main`, renamed by AltSign's alt_ldid.cpp.
using LdidMainFunction = int32_t (*)(int32_t, char **);

void ALTStoreError(char *buffer, int32_t length, const char *message)
{
    if (buffer == nullptr || length <= 0)
    {
        return;
    }

    if (message == nullptr)
    {
        message = "";
    }

    std::strncpy(buffer, message, static_cast<size_t>(length) - 1);
    buffer[length - 1] = '\0';

    // ldid's messages end with a newline, which would break a one-line diagnosis entry.
    size_t used = std::strlen(buffer);
    while (used > 0 && (buffer[used - 1] == '\n' || buffer[used - 1] == '\r'))
    {
        buffer[--used] = '\0';
    }
}

}  // namespace

extern "C" int32_t ALTLdidInvoke(void *function,
                                 int32_t argc,
                                 char **argv,
                                 char *errorBuffer,
                                 int32_t errorBufferLength)
{
    if (errorBuffer != nullptr && errorBufferLength > 0)
    {
        errorBuffer[0] = '\0';
    }

    if (function == nullptr)
    {
        ALTStoreError(errorBuffer, errorBufferLength, "no ldid entry point in this build");
        return ALTLDID_UNAVAILABLE;
    }

    LdidMainFunction ldid = reinterpret_cast<LdidMainFunction>(function);

    try
    {
        return ldid(argc, argv);
    }
    catch (const std::exception &exception)
    {
        ALTStoreError(errorBuffer, errorBufferLength, exception.what());
        return ALTLDID_CAUGHT_EXCEPTION;
    }
    catch (...)
    {
        ALTStoreError(errorBuffer, errorBufferLength, "ldid threw a non-std C++ exception");
        return ALTLDID_CAUGHT_EXCEPTION;
    }
}
