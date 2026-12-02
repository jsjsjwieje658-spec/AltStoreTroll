//
//  ALTObjCExceptionGuard.h
//  AltStore (fork) — an Objective-C @try/@catch boundary for Swift.
//  Round 33 (launch-crash fix).
//
//  Why this exists
//  ---------------
//  Swift's do/catch cannot catch an Objective-C NSException. When one escapes, the
//  runtime calls _objc_terminate → std::terminate → abort(). If it escapes from inside a
//  `dispatch_once` (which is what a `static let shared` initializer compiles to), the
//  process dies with SIGABRT and no Swift error handling runs at all.
//
//  That is exactly AltStore-2026-12-02-115855.ips: `CKContainer(identifier:)` raised a
//  CKException because the re-signed build had no iCloud entitlements, inside
//  `iCloudAPI.shared`'s one-time initializer.
//
//  This is the same idea as EmbeddedServer/LdidCallGuard.h, which puts a C++ `catch`
//  around ldid; here the boundary is an ObjC `@catch` around an arbitrary block.
//
//  IMPORTANT — this is the SECOND layer, not the first. On some OS versions CloudKit
//  does not throw but executes a hard trap (`brk`), which no @catch can intercept. The
//  primary protection is therefore to never call CloudKit without the entitlement
//  (see ForkKit/Support/CloudKitAvailability.swift). This guard covers the versions
//  that do throw, and any other ObjC exception a guarded block might raise.
//

#import <Foundation/Foundation.h>

NS_ASSUME_NONNULL_BEGIN

/// Outcome of a guarded block: either its value, or the exception that replaced it.
@interface ALTObjCExceptionGuardResult : NSObject

/// The block's return value, or nil when it threw (or returned nil itself).
@property (nonatomic, readonly, nullable) id value;

/// YES only when an Objective-C exception was caught.
@property (nonatomic, readonly) BOOL didThrow;

/// Exception name (e.g. "CKException"), or nil when nothing was thrown.
@property (nonatomic, readonly, nullable) NSString *exceptionName;

/// Exception reason, or nil when nothing was thrown. Never contains user credentials.
@property (nonatomic, readonly, nullable) NSString *exceptionReason;

@end

@interface ALTObjCExceptionGuard : NSObject

/// Runs `block` inside @try/@catch and never lets an Objective-C exception escape.
/// A nil block yields a result with value nil and didThrow NO.
///
/// NS_SWIFT_NAME is deliberate, not decoration. The clang importer applies Swift 3's
/// "omit needless words" rule and prunes the trailing "Block" because the parameter *is*
/// a block: `catchingBlock:` imports as `catching(_:)`, and the old spelling is marked
/// *obsoleted in Swift 3*, i.e. a hard error. CI run 46816118671 failed on exactly that:
///
///   iCloudAPI.swift:88:45: error: 'catchingBlock' has been renamed to 'catching(_:)'
///
/// Pinning the name here makes the Swift spelling explicit and independent of importer
/// heuristics. It matches what the importer would choose anyway, so the annotation and
/// the default can never disagree. Change both this and the call site together.
+ (ALTObjCExceptionGuardResult *)catchingBlock:(id _Nullable (^_Nullable)(void))block
    NS_SWIFT_NAME(catching(_:));

@end

NS_ASSUME_NONNULL_END
