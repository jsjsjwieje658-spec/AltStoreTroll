//
//  main.swift
//  AltStore
//
//  Pre-UIKit entry dispatcher.
//
//  Why AltStore uses an explicit `main.swift` instead of `@UIApplicationMain`:
//    1. In-app TrollStore-style root JIT (`--altstore-jit-helper`): `TrollStoreJIT` spawns
//       `Bundle.main.executablePath` with `posix_spawnattr_set_persona_np(99)` + `uid 0 / gid 0`.
//       That child process must resolve the target PID, call `ptrace(PT_ATTACHEXC)` / wait for SSTOP /
//       `PT_DETACH`, verify kernel `SYS_csops`, and `_exit` immediately — without ever booting UIKit.
//    2. In-app Self-JIT `PT_TRACE_ME` (`--altstore-self-traceme`): pairing-free Self-JIT fallback
//       calling `ptrace(PT_TRACE_ME)` so XNU marks both child and parent `CS_DEBUGGED`.
//    3. Isolated multi-layer JIT probe child (`ALTSTORE_JIT_PROBE_CHILD=1`): interactive pipe child
//       reporting baseline kernel/SecTask flags, waiting to be JIT-enabled, and executing real
//       ARM64 W^X + live repatch payloads under `sigaltstack` / `vm_region_64`.
//    4. Optional legacy detached self-JIT debugserver helper (`ALTSTORE_SELF_JIT_DEBUGPROXY_CHILD=1`).
//

import Foundation
import UIKit

if CommandLine.arguments.contains(JITSupport.inAppRootJITArgument) {
    _exit(TrollStoreJIT.performInAppRootJITHelperMain(arguments: CommandLine.arguments))
}

if CommandLine.arguments.contains(JITSupport.inAppSelfTraceMeArgument) {
    _exit(TrollStoreJIT.performInAppSelfTraceMeChild())
}

if JITController.performJITProbeIfNeeded() {
    _exit(0)
}

if JITController.performSelfJITHelperIfNeeded() {
    _exit(0)
}

UIApplicationMain(CommandLine.argc,
                  CommandLine.unsafeArgv,
                  nil,
                  NSStringFromClass(AppDelegate.self))
