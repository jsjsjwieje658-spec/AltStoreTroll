//
//  main.swift
//  AltStore
//
//  Pre-UIKit entry dispatcher.
//
//  Why AltStore uses an explicit `main.swift` instead of `@UIApplicationMain`:
//  the persona-root JIT attach helper (`--ds-jit-child <pid>`, the TrollStore
//  spawnRoot pattern) must resolve the target, ptrace-attach/detach, verify
//  CS_DEBUGGED through the raw kernel csops, and `_exit` — without ever booting
//  UIKit. See JITBranchA.swift.
//

import Foundation
import UIKit

if CommandLine.arguments.contains(JITSupport.rootChildArgument) {
    _exit(JITRootChildMain(arguments: CommandLine.arguments))
}

UIApplicationMain(CommandLine.argc,
                  CommandLine.unsafeArgv,
                  nil,
                  NSStringFromClass(AppDelegate.self))
