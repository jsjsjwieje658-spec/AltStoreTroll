//
//  JITAppLauncher.swift
//  AltStore
//
//  Round 19 — starting the target app before the server attaches to it.
//
//  Why this exists: `EnableJITOperation` used `installedApp.openAppURL` (AltStore's own
//  `altstore-<bundle id>://` scheme). That scheme is injected at *install* time, so it only exists
//  for apps AltStore installed. For an app TrollStore installed — the only apps that can take JIT
//  from us — the scheme is missing, `UIApplication.open` returns false, and the operation failed
//  with `OperationError 1011 (openAppFailed)` before any attach happened. The round-19 log has two
//  of those, next to the two real attach attempts.
//
//  Order of attempts, cheapest first:
//    1. Already running? Nothing to launch (the attacher finds it by name).
//    2. `LSApplicationWorkspace -openApplicationWithBundleID:` — LaunchServices, works for every
//       app on the device, no URL scheme needed.
//    3. AltStore's `altstore-<bundle id>://` scheme, for apps that do register it.
//

import UIKit

struct JITAppLauncher {

    enum Result {
        case alreadyRunning
        case launched(api: String)
        case failed(reason: String)
    }

    /// Launch (or confirm) the app with this bundle identifier, then call `completion` on the main
    /// queue. `processName` is the executable name the attacher will look for.
    static func ensureRunning(bundleIdentifier: String,
                              processName: String,
                              openAppURL: URL,
                              completion: @escaping (Result) -> Void) {
        if OnDeviceJITAttacher.isRunning(processName: processName) {
            completion(.alreadyRunning)
            return
        }

        // 1. LaunchServices. `openApplicationWithBundleID:` is not documented but is what
        //    AltStore/SideStore and every TrollStore utility uses to start another app.
        if self.openWithLaunchServices(bundleIdentifier: bundleIdentifier) {
            OperationJournalRecorder.shared.note("enableJIT", "launched " + bundleIdentifier + " via LSApplicationWorkspace")
            self.waitUntilRunning(processName: processName, deadline: Date().addingTimeInterval(3.0)) { running in
                completion(running ? .launched(api: "LSApplicationWorkspace")
                                   : .failed(reason: "iOS accepted the launch request for \(bundleIdentifier), but its process never appeared. Open the app by hand, then try again."))
            }
            return
        }

        // 2. AltStore's own scheme.
        DispatchQueue.main.async {
            UIApplication.shared.open(openAppURL, options: [:]) { opened in
                guard opened else {
                    completion(.failed(reason: "AltStore could not start \(bundleIdentifier): LaunchServices refused it and the app has no AltStore URL scheme. Open it by hand, then try again."))
                    return
                }

                OperationJournalRecorder.shared.note("enableJIT", "launched " + bundleIdentifier + " via URL scheme")
                self.waitUntilRunning(processName: processName, deadline: Date().addingTimeInterval(3.0)) { running in
                    completion(running ? .launched(api: "URL scheme")
                                       : .failed(reason: "\(bundleIdentifier) opened but its process never appeared. Open the app by hand, then try again."))
                }
            }
        }
    }

    // MARK: - Private

    /// `-[LSApplicationWorkspace openApplicationWithBundleID:]`, behind the Objective-C exception
    /// guard: a raised NSException would kill the process.
    private static func openWithLaunchServices(bundleIdentifier: String) -> Bool {
        guard let workspaceClass = NSClassFromString("LSApplicationWorkspace") else { return false }
        let workspaceType = unsafeBitCast(workspaceClass, to: LSApplicationWorkspace.Type.self)

        var exceptionDescription: NSString?
        let opened = ALTPerformGuardedBOOL({
            workspaceType.default.openApplication(withBundleID: bundleIdentifier)
        }, &exceptionDescription)

        if let exceptionDescription {
            OperationJournalRecorder.shared.note("enableJIT",
                                                 "LSApplicationWorkspace raised: " + (exceptionDescription as String))
            return false
        }

        return opened
    }

    private static func waitUntilRunning(processName: String,
                                         deadline: Date,
                                         completion: @escaping (Bool) -> Void) {
        if OnDeviceJITAttacher.isRunning(processName: processName) {
            DispatchQueue.main.async { completion(true) }
            return
        }

        guard Date() < deadline else {
            DispatchQueue.main.async { completion(false) }
            return
        }

        DispatchQueue.global(qos: .userInitiated).asyncAfter(deadline: .now() + 0.15) {
            self.waitUntilRunning(processName: processName, deadline: deadline, completion: completion)
        }
    }
}
