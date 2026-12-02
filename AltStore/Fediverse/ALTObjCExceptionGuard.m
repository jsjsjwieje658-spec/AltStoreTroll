//
//  ALTObjCExceptionGuard.m
//  AltStore (fork) — round 33. See the header for why this boundary exists.
//

#import "ALTObjCExceptionGuard.h"

@interface ALTObjCExceptionGuardResult ()
@property (nonatomic, strong, nullable) id value;
@property (nonatomic, assign) BOOL didThrow;
@property (nonatomic, copy, nullable) NSString *exceptionName;
@property (nonatomic, copy, nullable) NSString *exceptionReason;
@end

@implementation ALTObjCExceptionGuardResult
@end

@implementation ALTObjCExceptionGuard

+ (ALTObjCExceptionGuardResult *)catchingBlock:(id _Nullable (^_Nullable)(void))block
{
    ALTObjCExceptionGuardResult *result = [[ALTObjCExceptionGuardResult alloc] init];

    if (block == nil)
    {
        return result;
    }

    @try
    {
        result.value = block();
    }
    @catch (NSException *exception)
    {
        result.didThrow = YES;
        result.value = nil;
        result.exceptionName = exception.name;
        result.exceptionReason = exception.reason;
    }
    @catch (...)
    {
        // A non-NSException throwable. Still must not escape into Swift.
        result.didThrow = YES;
        result.value = nil;
        result.exceptionName = @"UnknownObjCException";
        result.exceptionReason = @"A non-NSException object was thrown.";
    }

    return result;
}

@end
