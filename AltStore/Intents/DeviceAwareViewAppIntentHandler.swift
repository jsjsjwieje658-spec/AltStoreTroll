//
//  DeviceAwareViewAppIntentHandler.swift
//  AltStore
//
//  Round 15 — task 4: "an app installed through TrollStore does not show up in Shortcuts".
//
//  `ViewAppIntentHandler` (AltStoreCore) answers the "View App" intent with the contents of
//  AltStore's own database. That list only contains apps *AltStore* installed, so on a
//  TrollStore setup — where apps are usually installed by TrollStore itself — the Shortcuts app
//  showed an empty or incomplete list.
//
//  This subclass is registered instead (AppDelegate → handlerForIntent:). It merges:
//    * everything LaunchServices reports as a user-installed app (`DeviceApps.installed()`),
//    * with the AltStore rows that still exist in Core Data (they keep AltStore's naming and are
//      also present when the bundle is missing).
//
//  Everything is copied into plain `App` intent objects before leaving the Core Data queue, so no
//  managed object crosses a thread.
//

import Foundation
import CoreData
import Intents

import AltStoreCore

final class DeviceAwareViewAppIntentHandler: ViewAppIntentHandler
{
    override func provideAppOptionsCollection(for intent: ViewAppIntent, with completion: @escaping (INObjectCollection<App>?, Error?) -> Void)
    {
        DatabaseManager.shared.start { error in
            if let error = error
            {
                print("Error starting AltStore database for the View App intent:", error)
            }

            var names: [String: String] = [:]

            if DatabaseManager.shared.isStarted
            {
                let context = DatabaseManager.shared.persistentContainer.newBackgroundContext()
                context.performAndWait {
                    let request = NSFetchRequest<InstalledApp>(entityName: "InstalledApp")
                    for app in (try? context.fetch(request)) ?? []
                    {
                        names[app.bundleIdentifier] = app.name
                    }
                }
            }

            // LaunchServices inventory first (this is the part that was missing), then anything
            // AltStore still tracks but the device no longer has installed.
            var ordered: [String] = []
            var displayNames: [String: String] = [:]

            for deviceApp in DeviceApps.installed()
            {
                ordered.append(deviceApp.bundleIdentifier)
                displayNames[deviceApp.bundleIdentifier] = names[deviceApp.bundleIdentifier] ?? deviceApp.name
            }

            for (bundleIdentifier, name) in names.sorted(by: { $0.value < $1.value }) where displayNames[bundleIdentifier] == nil
            {
                ordered.append(bundleIdentifier)
                displayNames[bundleIdentifier] = name
            }

            let apps = ordered.map { bundleIdentifier in
                App(identifier: bundleIdentifier, display: displayNames[bundleIdentifier] ?? bundleIdentifier)
            }

            completion(INObjectCollection(items: apps), nil)
        }
    }
}
