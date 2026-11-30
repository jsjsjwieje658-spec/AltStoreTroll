//
//  JITAppLauncher.swift
//  AltStore
//
//  Round 19 — starting the target app before the server attaches to it.
//  Round 20 — and what to do when LaunchServices says no.
//
//  Why this exists: `EnableJITOperation` used `installedApp.openAppURL` (AltStore's own
//  `altstore-<bundle id>://` scheme). That scheme is injected at *install* time, so it only exists
//  for apps AltStore installed. For an app TrollStore installed — the only apps that can take JIT
//  from us — the scheme is missing.
//
//  Round 19 guessed that `LSApplicationWorkspace -openApplicationWithBundleID:` would cover that.
//  Build 91's log says it does not, on 16.7.16:
//
//      Rule: operation.openAppFailed   Error: AltStore.OperationError 1011
//      Original error: "AltStore was denied permission to launch Dopamine."   (twice)
//
//  So the launch is now a ladder, and none of the rungs is allowed to turn into a hard failure
//  while another rung can still work:
//
//    1. Already running? Nothing to launch — the attacher finds it by name.
//    2. `LSApplicationWorkspace -openApplicationWithBundleID:`.
//    3. The app's *own* URL schemes, read out of its Info.plist on disk (this app is unsandboxed, so
//       `/var/containers/Bundle/Application/<uuid>/<name>.app/Info.plist` is readable), opened with
//       `UIApplication.open`. A scheme the app itself declares is what a user tap on a link would
//       use, so it does not depend on any LaunchServices entitlement of ours.
//    4. AltStore's `altstore-<bundle id>://` scheme, for apps that do register it.
//    5. Give up *usefully*: `.needsManualLaunch`, whose message tells the user to open the app and
//       tap again — instead of the 1011 that said "AltStore was denied permission" and left them
//       with nothing to do.
//

import UIKit

struct JITAppLauncher {

    enum Result {
        case alreadyRunning
        case launched(api: String)
        /// The app is not running and every launch rung was refused. The caller turns this into
        /// "open it yourself, then tap again", never into `openAppFailed`.
        case needsManualLaunch(reason: String)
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
            ServerActivityLog.shared.append(category: "launch",
                                            message: "LSApplicationWorkspace opened " + bundleIdentifier)

            self.waitUntilRunning(processName: processName, deadline: Date().addingTimeInterval(3.0)) { running in
                if running {
                    completion(.launched(api: "LSApplicationWorkspace"))
                    return
                }
                self.launchWithOwnSchemes(bundleIdentifier: bundleIdentifier,
                                          processName: processName,
                                          openAppURL: openAppURL,
                                          completion: completion)
            }
            return
        }

        OperationJournalRecorder.shared.note("enableJIT", "LSApplicationWorkspace refused " + bundleIdentifier)
        ServerActivityLog.shared.append(category: "launch",
                                        message: "LSApplicationWorkspace refused " + bundleIdentifier)

        self.launchWithOwnSchemes(bundleIdentifier: bundleIdentifier,
                                  processName: processName,
                                  openAppURL: openAppURL,
                                  completion: completion)
    }

    // MARK: - Scheme rung

    private static func launchWithOwnSchemes(bundleIdentifier: String,
                                             processName: String,
                                             openAppURL: URL,
                                             completion: @escaping (Result) -> Void) {
        var urls: [URL] = []

        // The app's own schemes, in Info.plist order.
        for scheme in self.urlSchemes(for: bundleIdentifier).prefix(3) {
            if let url = URL(string: scheme + "://") {
                urls.append(url)
            }
        }

        // AltStore's own scheme last: it only exists for apps this AltStore installed.
        if !urls.contains(openAppURL) {
            urls.append(openAppURL)
        }

        self.open(urls: urls, processName: processName, bundleIdentifier: bundleIdentifier) { opened in
            guard opened else {
                completion(.needsManualLaunch(reason: "iOS did not let AltStore start \(bundleIdentifier) (LaunchServices refused it and none of the app's own URL schemes opened). Open \(processName) by hand, come back, and tap Enable JIT again."))
                return
            }

            self.waitUntilRunning(processName: processName, deadline: Date().addingTimeInterval(3.0)) { running in
                if running {
                    completion(.launched(api: "URL scheme"))
                } else {
                    completion(.needsManualLaunch(reason: "\(bundleIdentifier) was asked to open but its process never appeared. Open it by hand, come back, and tap Enable JIT again."))
                }
            }
        }
    }

    private static func open(urls: [URL],
                             processName: String,
                             bundleIdentifier: String,
                             completion: @escaping (Bool) -> Void) {
        guard let url = urls.first else {
            DispatchQueue.main.async { completion(false) }
            return
        }

        DispatchQueue.main.async {
            UIApplication.shared.open(url, options: [:]) { opened in
                ServerActivityLog.shared.append(category: "launch",
                                                message: "open " + url.absoluteString + " -> " + (opened ? "accepted" : "refused"))
                if opened {
                    completion(true)
                    return
                }

                // Next scheme, if there is one.
                self.open(urls: Array(urls.dropFirst()),
                          processName: processName,
                          bundleIdentifier: bundleIdentifier,
                          completion: completion)
            }
        }
    }

    // MARK: - Info.plist

    /// URL schemes the app declares for itself, read from its bundle on disk.
    ///
    /// `CFBundleURLTypes[*].CFBundleURLSchemes` is the same list iOS uses to route a URL to the app,
    /// so opening one of them is exactly what tapping a link would do.
    static func urlSchemes(for bundleIdentifier: String) -> [String] {
        guard let bundle = self.bundleURL(for: bundleIdentifier),
              let plist = NSDictionary(contentsOf: bundle.appendingPathComponent("Info.plist")),
              let types = plist["CFBundleURLTypes"] as? [[String: Any]] else {
            return []
        }

        var schemes: [String] = []
        for type in types {
            guard let declared = type["CFBundleURLSchemes"] as? [String] else { continue }
            for scheme in declared where !scheme.isEmpty && !schemes.contains(scheme) {
                schemes.append(scheme)
            }
        }
        return schemes
    }

    /// `/var/containers/Bundle/Application/<uuid>/<name>.app` for a bundle identifier.
    ///
    /// A directory scan rather than `LSApplicationProxy`: it needs no entitlement, it works for
    /// apps installed by TrollStore (which LaunchServices is exactly the thing refusing here), and
    /// the answer is cached because the scan touches a few hundred directories.
    static func bundleURL(for bundleIdentifier: String) -> URL? {
        self.cacheLock.lock()
        let cached = self.bundleCache[bundleIdentifier]
        self.cacheLock.unlock()

        if let cached {
            return cached
        }

        var roots = [
            TrollStoreHelperPlan.applicationContainerRoot,
            "/Applications",
            "/var/jb/Applications"
        ]
        let fileManager = FileManager.default
        if let containerEntries = try? fileManager.contentsOfDirectory(atPath: TrollStoreHelperPlan.applicationContainerRoot) {
            for entry in containerEntries.sorted() where TrollStoreHelperPlan.isRoothideJailbreakRootDirectoryName(entry) {
                roots.append("\(TrollStoreHelperPlan.applicationContainerRoot)/\(entry)/Applications")
            }
        }

        func inspectAppBundle(_ bundle: URL) -> URL? {
            guard let plist = NSDictionary(contentsOf: bundle.appendingPathComponent("Info.plist")),
                  let identifier = plist["CFBundleIdentifier"] as? String else { return nil }

            self.cacheLock.lock()
            self.bundleCache[identifier] = bundle
            self.cacheLock.unlock()

            return JITSupport.bundleIdentifiersMatch(identifier, bundleIdentifier) ? bundle : nil
        }

        for root in roots {
            guard let entries = try? fileManager.contentsOfDirectory(atPath: root) else { continue }

            for entry in entries {
                let entryURL = URL(fileURLWithPath: root).appendingPathComponent(entry)
                if entry.hasSuffix(".app") {
                    if let match = inspectAppBundle(entryURL) {
                        return match
                    }
                    continue
                }

                guard let contents = try? fileManager.contentsOfDirectory(atPath: entryURL.path) else { continue }
                for item in contents where item.hasSuffix(".app") {
                    if let match = inspectAppBundle(entryURL.appendingPathComponent(item)) {
                        return match
                    }
                }
            }
        }

        return nil
    }

    private static var bundleCache: [String: URL] = [:]
    private static let cacheLock = NSLock()

    // MARK: - LaunchServices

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
        if opened {
            return true
        }

        // Core Data `InstalledApp.bundleIdentifier` stores the pre-resign ID (e.g. `com.foo.app`),
        // whereas LaunchServices registers the Team-ID-suffixed ID (`com.foo.app.TEAMID`).
        if let installedMatch = DeviceApps.sideloadedApps().first(where: {
            $0.bundleIdentifier != bundleIdentifier && JITSupport.bundleIdentifiersMatch($0.bundleIdentifier, bundleIdentifier)
        }) {
            var retryException: NSString?
            let retryOpened = ALTPerformGuardedBOOL({
                workspaceType.default.openApplication(withBundleID: installedMatch.bundleIdentifier)
            }, &retryException)
            if retryOpened {
                OperationJournalRecorder.shared.note("enableJIT", "LSApplicationWorkspace opened matched Team-ID bundle \(installedMatch.bundleIdentifier)")
                return true
            }
        }

        return false
    }

    // MARK: - Waiting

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
