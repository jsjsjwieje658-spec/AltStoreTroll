//
//  main.swift
//  AltStore
//
//  Pre-UIKit entry dispatcher.
//
//  Why AltStore uses an explicit `main.swift` instead of `@UIApplicationMain`:
//    1. In-app TrollStore-style root JIT (`--altstore-jit-helper`): `TrollStoreJIT` spawns
//       `Bundle.main.executablePath` with `posix_spawnattr_set_persona_np(99)` + `uid 0 / gid 0`.
//       That child process must resolve the target PID, call `ptrace(PT_ATTACHEXC)` / `PT_DETACH`,
//       and `_exit` immediately — without ever booting UIKit, Core Data, or `OperationJournalRecorder`.
//    2. Detached self-JIT debugserver helper (`ALTSTORE_SELF_JIT_DEBUGPROXY_CHILD=1`): attaches to the
//       parent `AltStore` process via `debugserver` / `DebugProxy` and `_exit`s before UIKit.
//    3. Mechanism self-test probe child (`ALTSTORE_JIT_PROBE_CHILD=1`): parks cleanly until attached
//       by the parent self-test (or exits automatically if orphaned via `getppid() <= 1`).
//

import Foundation
import UIKit

if CommandLine.arguments.contains(JITSupport.inAppRootJITArgument) {
    _exit(TrollStoreJIT.performInAppRootJITHelperMain(arguments: CommandLine.arguments))
}

if JITController.performSelfJITHelperIfNeeded() {
    _exit(0)
}

if JITController.performJITProbeIfNeeded() {
    _exit(0)
}

UIApplicationMain(CommandLine.argc,
                  CommandLine.unsafeArgv,
                  nil,
                  NSStringFromClass(AppDelegate.self))
