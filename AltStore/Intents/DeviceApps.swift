//
//  DeviceApps.swift
//  AltStore
//
//  Round 15 — tasks 4 and 5: make Shortcuts aware of what is actually installed.
//
//  Two separate problems, one cause:
//
//    * Task 4 — "an app installed through TrollStore does not show up in Shortcuts".
//      AltStore's `InstalledApp` table only contains apps that *AltStore* installed. Apps that
//      TrollStore installed on its own, and apps installed by this fork's TrollStore-helper path
//      before the database row was created, simply were not in the list the intent reads.
//    * Task 5 — "refresh an app from Shortcuts, like SideStore". SideStore lets you pick a
//      single app; AltStore only had "Refresh All Apps".
//
//  `DeviceApps.installed()` asks LaunchServices for the real inventory (allowed here because the
//  TrollStore build carries `com.apple.private.mobileinstall.allowedSPI` + `platform-application`),
//  and `SideloadedApp` merges that with Core Data when a row exists, so expiry dates still show.
//

import Foundation
import CoreData
import AppIntents

import AltStoreCore

struct DeviceApp
{
    var bundleIdentifier: String
    var name: String
    var version: String?
    var bundleURL: URL? = nil
    var executableName: String? = nil
    var installOrigin: JITTargetInstallOrigin = .unknown
}

enum DeviceApps
{
    /// Every user-installed app on the device, sorted by name.
    static func installed() -> [DeviceApp]
    {
        guard let workspaceClass = LocalAppInstaller.launchServicesWorkspaceClass() else { return [] }

        // iOS 15+ renames the class property `defaultWorkspace` to `default` in Swift.
        let workspace = workspaceClass.default
        guard let proxies = workspace.allInstalledApplications() as? [LSApplicationProxy] else { return [] }

        var apps: [DeviceApp] = []
        var seen = Set<String>()

        for proxy in proxies
        {
            guard let bundleIdentifier = proxy.applicationIdentifier, !bundleIdentifier.isEmpty else { continue }
            guard !bundleIdentifier.hasPrefix("com.apple.") else { continue }

            // "User" is the type LaunchServices gives to apps installed from a .ipa (TrollStore,
            // AltStore, Xcode). System/Internal bundles are skipped.
            if let type = proxy.applicationType, type != "User" { continue }
            guard seen.insert(bundleIdentifier).inserted else { continue }

            let bundleURL = proxy.bundleURL
            let origin: JITTargetInstallOrigin = bundleURL.map { JITTargetAudit.classifyOrigin(forBundleURL: $0) } ?? .unknown
            var execName = proxy.bundleExecutable
            if (execName == nil || execName?.isEmpty == true), let bundleURL {
                execName = JITSupport.executableName(inBundleAt: bundleURL)
            }

            apps.append(DeviceApp(bundleIdentifier: bundleIdentifier,
                                  name: proxy.localizedName ?? bundleIdentifier,
                                  version: proxy.shortVersionString,
                                  bundleURL: bundleURL,
                                  executableName: execName,
                                  installOrigin: origin))
        }

        return apps.sorted { $0.name.localizedCaseInsensitiveCompare($1.name) == .orderedAscending }
    }

    /// Returns only sideloaded / TrollStore apps (excluding App Store, Apple system apps, and AltStore itself).
    static func sideloadedApps() -> [DeviceApp]
    {
        guard let workspaceClass = LocalAppInstaller.launchServicesWorkspaceClass() else { return [] }

        let workspace = workspaceClass.default
        guard let proxies = workspace.allInstalledApplications() as? [LSApplicationProxy] else { return [] }

        let selfBundleID = Bundle.main.bundleIdentifier ?? ""
        let selfBundleURL = Bundle.main.bundleURL.standardizedFileURL

        var apps: [DeviceApp] = []
        var seen = Set<String>()

        for proxy in proxies
        {
            guard let bundleIdentifier = proxy.applicationIdentifier, !bundleIdentifier.isEmpty else { continue }
            guard !bundleIdentifier.hasPrefix("com.apple.") else { continue }

            // TrollStore can register apps as either "System" or "User" in LaunchServices.
            if let type = proxy.applicationType, type != "User", type != "System" { continue }

            guard !AltStoreBundleIdentifier.isAltStore(bundleIdentifier),
                  selfBundleID.isEmpty || !JITSupport.bundleIdentifiersMatch(bundleIdentifier, selfBundleID) else {
                continue
            }

            let bundleURL = proxy.bundleURL
            if let bundleURL, bundleURL.standardizedFileURL == selfBundleURL {
                continue
            }

            let origin: JITTargetInstallOrigin = bundleURL.map { JITTargetAudit.classifyOrigin(forBundleURL: $0) } ?? .unknown
            guard origin.isSideloadedJITOrigin else { continue }
            guard seen.insert(bundleIdentifier).inserted else { continue }

            var execName = proxy.bundleExecutable
            if (execName == nil || execName?.isEmpty == true), let bundleURL {
                execName = JITSupport.executableName(inBundleAt: bundleURL)
            }

            apps.append(DeviceApp(bundleIdentifier: bundleIdentifier,
                                  name: proxy.localizedName ?? bundleIdentifier,
                                  version: proxy.shortVersionString,
                                  bundleURL: bundleURL,
                                  executableName: execName,
                                  installOrigin: origin))
        }

        return apps.sorted { $0.name.localizedCaseInsensitiveCompare($1.name) == .orderedAscending }
    }

    /// Device inventory merged with AltStore's database.
    ///
    /// Returns plain values only: the returned `InstalledApp` rows are *not* handed back to the
    /// caller, because the Shortcuts entity query runs off the main thread and Core Data objects
    /// must not cross queues. Everything the picker needs (name, expiry) is copied here, inside
    /// the context's own queue.
    static func merged(with context: NSManagedObjectContext, now: Date = Date()) -> [MergedApp]
    {
        var managed: [MergedApp] = []

        context.performAndWait {
            let request = NSFetchRequest<InstalledApp>(entityName: "InstalledApp")
            request.sortDescriptors = [NSSortDescriptor(keyPath: \InstalledApp.name, ascending: true)]

            for app in (try? context.fetch(request)) ?? []
            {
                managed.append(MergedApp(bundleIdentifier: app.bundleIdentifier,
                                         name: app.name,
                                         expirationDate: app.expirationDate,
                                         isManagedByAltStore: true))
            }
        }

        var byBundleIdentifier: [String: MergedApp] = [:]
        for app in managed { byBundleIdentifier[app.bundleIdentifier] = app }

        var result: [MergedApp] = []
        var seen = Set<String>()

        // Everything LaunchServices reports, AltStore-managed or not.
        for deviceApp in self.installed()
        {
            seen.insert(deviceApp.bundleIdentifier)

            if var known = byBundleIdentifier[deviceApp.bundleIdentifier]
            {
                known.name = deviceApp.name.isEmpty ? known.name : deviceApp.name
                result.append(known)
            }
            else
            {
                result.append(MergedApp(bundleIdentifier: deviceApp.bundleIdentifier,
                                        name: deviceApp.name,
                                        expirationDate: nil,
                                        isManagedByAltStore: false))
            }
        }

        // Rows AltStore still tracks but LaunchServices no longer lists (uninstalled behind its
        // back) stay in the picker: refreshing one is how the user finds out.
        for app in managed where !seen.contains(app.bundleIdentifier)
        {
            result.append(app)
        }

        return result.sorted { $0.name.localizedCaseInsensitiveCompare($1.name) == .orderedAscending }
    }
}

/// One entry of the Shortcuts picker. Plain values only — no Core Data objects.
struct MergedApp
{
    var bundleIdentifier: String
    var name: String
    var expirationDate: Date?
    var isManagedByAltStore: Bool
}

#if !MARKETPLACE

@available(iOS 16, *)
struct SideloadedApp: AppEntity, Identifiable
{
    static var typeDisplayRepresentation = TypeDisplayRepresentation(name: "Installed App")
    static var defaultQuery = SideloadedAppQuery()

    /// Bundle identifier — stable across renames and re-installs.
    var id: String

    var name: String
    var expirationDescription: String?

    var displayRepresentation: DisplayRepresentation
    {
        if let expirationDescription
        {
            return DisplayRepresentation(title: "\(self.name)", subtitle: "\(expirationDescription)")
        }
        return DisplayRepresentation(title: "\(self.name)")
    }

    static func entities() -> [SideloadedApp]
    {
        let now = Date()
        var merged: [MergedApp] = []

        if DatabaseManager.shared.isStarted
        {
            let context = DatabaseManager.shared.persistentContainer.newBackgroundContext()
            merged = DeviceApps.merged(with: context, now: now)
        }
        else
        {
            // The intent asked for the list before the database came up (shortcut running from a
            // cold start): the LaunchServices inventory alone is still correct, just without
            // expiry dates.
            merged = DeviceApps.installed().map {
                MergedApp(bundleIdentifier: $0.bundleIdentifier, name: $0.name, expirationDate: nil, isManagedByAltStore: false)
            }
        }

        return merged.map { app in
            var expiration: String?

            if let expirationDate = app.expirationDate
            {
                let days = Int((expirationDate.timeIntervalSince(now) / 86_400).rounded(.down))
                expiration = expirationDate <= now
                    ? NSLocalizedString("expired — needs a refresh", comment: "")
                    : String(format: NSLocalizedString("expires in %d day(s)", comment: ""), max(0, days))
            }
            else
            {
                expiration = app.isManagedByAltStore
                    ? nil
                    : NSLocalizedString("not managed by AltStore", comment: "")
            }

            return SideloadedApp(id: app.bundleIdentifier, name: app.name, expirationDescription: expiration)
        }
    }

    /// The app that expires first — the one worth refreshing.
    static func soonestExpiring() -> SideloadedApp?
    {
        let entities = self.entities()

        let expiring = entities
            .filter { $0.expirationDescription?.hasPrefix("expired") == true || ($0.expirationDescription?.contains("day") == true) }
            .sorted { $0.name < $1.name }

        return expiring.first ?? entities.first
    }
}

@available(iOS 16, *)
struct SideloadedAppQuery: EntityQuery
{
    func entities(for identifiers: [String]) async throws -> [SideloadedApp]
    {
        let all = SideloadedApp.entities()
        return all.filter { identifiers.contains($0.id) }
    }

    func suggestedEntities() async throws -> [SideloadedApp]
    {
        SideloadedApp.entities()
    }

    func defaultResult() async -> SideloadedApp?
    {
        SideloadedApp.soonestExpiring()
    }
}

#endif
