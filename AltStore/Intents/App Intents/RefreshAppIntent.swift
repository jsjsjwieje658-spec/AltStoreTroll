//
//  RefreshAppIntent.swift
//  AltStore
//
//  Round 15 — task 5: "refresh one app from Shortcuts, like SideStore".
//
//  SideStore exposes `RefreshAppIntent` with an app parameter; AltStore only ever had
//  "Refresh All Apps". Refreshing a single app matters because:
//
//    * a free account can only hold a handful of profiles and a refresh that touches all of them
//      can hit Apple's rate limit,
//    * AltStore refreshes *itself* last and then quits, which is a bad surprise when the user
//      only wanted to extend one app,
//    * and the app picker here lists every app LaunchServices knows about (see `DeviceApps`), so
//      an app installed through TrollStore appears in Shortcuts at all.
//

import AppIntents
import WidgetKit
import CoreData

import AltStoreCore

#if !MARKETPLACE

// Round 15: iOS **16**, deliberately.
//
// `RefreshAllAppsIntent` is iOS 17-only because it conforms to `ForegroundContinuableIntent`
// (iOS 17+). The device in the logs runs iOS 16.7.16, where App Intents exist (iOS 16) but that
// protocol does not — so this intent leaves it out and shows up in the Shortcuts app on 16.x.
// The trade-off is that a refresh longer than the intent time limit is not continued in the
// foreground; one app per run keeps it well inside the limit.
@available(iOS 16.0, *)
struct RefreshAppIntent: AppIntent
{
    static var title: LocalizedStringResource = "Refresh App"
    static var description = IntentDescription("Refreshes one sideloaded app so it does not expire.")

    @Parameter(title: "App")
    var app: SideloadedApp

    static var parameterSummary: some ParameterSummary
    {
        Summary("Refresh \(\.$app)")
    }

    func perform() async throws -> some IntentResult & ProvidesDialog
    {
        if !DatabaseManager.shared.isStarted
        {
            try await withCheckedThrowingContinuation { (continuation: CheckedContinuation<Void, Error>) in
                DatabaseManager.shared.start { error in
                    if let error
                    {
                        continuation.resume(throwing: error)
                    }
                    else
                    {
                        continuation.resume()
                    }
                }
            }
        }

        let bundleIdentifier = self.app.id
        let context = DatabaseManager.shared.persistentContainer.newBackgroundContext()

        let installedApp = await context.perform { () -> InstalledApp? in
            let request = NSFetchRequest<InstalledApp>(entityName: "InstalledApp")
            request.predicate = NSPredicate(format: "%K == %@", #keyPath(InstalledApp.bundleIdentifier), bundleIdentifier)
            request.fetchLimit = 1
            return try? context.fetch(request).first
        }

        guard let installedApp else
        {
            // Honest answer instead of a silent no-op: an app that only TrollStore installed has
            // no Apple provisioning profile, so there is nothing that expires.
            DiagnosisRecorder.shared.recordActionSuccess(
                operation: "shortcutsRefreshApp",
                title: "Skipped Shortcuts refresh for \(self.app.name)",
                detail: "App was not installed by AltStore, so it has no expiring profile to refresh.",
                appName: self.app.name,
                bundleIdentifier: bundleIdentifier,
                stage: .installation
            )
            return .result(dialog: "\(self.app.name) was not installed by AltStore, so it has no expiring profile to refresh.")
        }

        // Round 16: start the embedded AltServer for the duration of the refresh and stop it
        // afterwards (see EmbeddedServerCoordinator). Without this, a refresh started from
        // Shortcuts ran in the background, where this fork stops the server by design.
        let startedBySession = await withCheckedContinuation { (continuation: CheckedContinuation<Bool, Never>) in
            EmbeddedServerCoordinator.shared.beginExternalWork(reason: "Shortcuts: Refresh App") { started in
                continuation.resume(returning: started)
            }
        }
        _ = startedBySession

        do
        {
            try await withCheckedThrowingContinuation { (continuation: CheckedContinuation<Void, Error>) in
                let operation = AppManager.shared.backgroundRefresh([installedApp], presentsNotifications: false) { result in
                    switch result
                    {
                    case .failure(let error):
                        continuation.resume(throwing: error)

                    case .success(let results):
                        // One app in, one result out.
                        if let appResult = results[bundleIdentifier]
                        {
                            switch appResult
                            {
                            case .failure(let error): continuation.resume(throwing: error)
                            case .success: continuation.resume()
                            }
                        }
                        else
                        {
                            continuation.resume()
                        }
                    }
                }
                operation.ignoresServerNotFoundError = false
            }

            EmbeddedServerCoordinator.shared.endExternalWork()
            return .result(dialog: "Refreshed \(self.app.name).")
        }
        catch
        {
            EmbeddedServerCoordinator.shared.endExternalWork()
            throw IntentError(error)
        }
    }
}

#endif
