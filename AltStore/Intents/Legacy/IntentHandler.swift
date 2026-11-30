//
//  IntentHandler.swift
//  AltStore
//
//  Created by Riley Testut on 7/6/20.
//  Copyright © 2020 Riley Testut. All rights reserved.
//

import Foundation

import AltStoreCore

class IntentHandler: NSObject, RefreshAllIntentHandling
{
    private let queue = DispatchQueue(label: "io.altstore.IntentHandler")
    
    private var completionHandlers = [RefreshAllIntent: (RefreshAllIntentResponse) -> Void]()
    private var queuedResponses = [RefreshAllIntent: RefreshAllIntentResponse]()
    
    private var operations = [RefreshAllIntent: BackgroundRefreshAppsOperation]()
    
    func confirm(intent: RefreshAllIntent, completion: @escaping (RefreshAllIntentResponse) -> Void)
    {
        // Refreshing apps usually, but not always, completes within alotted time.
        // As a workaround, we'll start refreshing apps in confirm() so we can
        // take advantage of some extra time before starting handle() timeout timer.

        self.completionHandlers[intent] = { (response) in
            if response.code != .ready
            {
                // Operation finished before confirmation "timeout".
                // Cache response to return it when handle() is called.
                self.queuedResponses[intent] = response
            }
            
            completion(RefreshAllIntentResponse(code: .ready, userActivity: nil))
        }
        
        // Give ourselves 9 extra seconds before starting handle() timeout timer.
        // 10 seconds or longer results in timeout regardless.
        self.queue.asyncAfter(deadline: .now() + 9.0) {
            self.finish(intent, response: RefreshAllIntentResponse(code: .ready, userActivity: nil))
        }
        
        if !DatabaseManager.shared.isStarted
        {
            DatabaseManager.shared.start() { (error) in
                if let error = error
                {
                    DiagnosisRecorder.shared.recordActionFailure(
                        error,
                        operation: "shortcutsRefreshAll",
                        stage: .database
                    )
                    self.finish(intent, response: RefreshAllIntentResponse.failure(localizedDescription: error.localizedDescription))
                }
                else
                {
                    self.refreshApps(intent: intent)
                }
            }
        }
        else
        {
            self.refreshApps(intent: intent)
        }
    }
    
    func handle(intent: RefreshAllIntent, completion: @escaping (RefreshAllIntentResponse) -> Void)
    {
        self.completionHandlers[intent] = { (response) in
            // Ignore .ready response from confirm() timeout.
            guard response.code != .ready else { return }
            completion(response)
        }

        if let response = self.queuedResponses[intent]
        {
            self.queuedResponses[intent] = nil
            self.finish(intent, response: response)
        }
        else
        {
            self.queue.asyncAfter(deadline: .now() + 7.0) {
                if let operation = self.operations[intent]
                {
                    // We took too long to finish and return the final result,
                    // so we'll now present a normal notification when finished.
                    operation.presentsFinishedNotification = true
                }
                
                self.finish(intent, response: RefreshAllIntentResponse(code: .inProgress, userActivity: nil))
            }
        }
    }
}

private extension IntentHandler
{
    func finish(_ intent: RefreshAllIntent, response: RefreshAllIntentResponse)
    {
        self.queue.async {
            if let completionHandler = self.completionHandlers[intent]
            {
                self.completionHandlers[intent] = nil
                completionHandler(response)
            }
            else if response.code != .ready && response.code != .inProgress
            {
                // Queue response in case refreshing finishes after confirm() but before handle().
                self.queuedResponses[intent] = response
            }
        }
    }
    
    func refreshApps(intent: RefreshAllIntent)
    {
        // Round 16: a Shortcuts refresh runs while AltStore is *in the background*, and this fork
        // used to stop the embedded AltServer on the first background transition — so the
        // operation failed with `serverNotFound` and the log looked like "no server at all".
        //
        // The session starts the server, keeps a background task alive, and stops the server
        // again once the refresh has finished (only when the session was the one that started it).
        EmbeddedServerCoordinator.shared.beginExternalWork(reason: "Shortcuts: Refresh All Apps") { _ in
            DatabaseManager.shared.persistentContainer.performBackgroundTask { (context) in
                let installedApps = InstalledApp.fetchAppsForRefreshingAll(in: context)
                let operation = AppManager.shared.backgroundRefresh(installedApps, presentsNotifications: false) { (result) in
                    do
                    {
                        let results = try result.get()

                        for (_, result) in results
                        {
                            guard case let .failure(error) = result else { continue }
                            throw error
                        }

                        self.finish(intent, response: RefreshAllIntentResponse(code: .success, userActivity: nil))
                    }
                    catch ~RefreshErrorCode.noInstalledApps
                    {
                        self.finish(intent, response: RefreshAllIntentResponse(code: .success, userActivity: nil))
                    }
                    catch let error as NSError
                    {
                        print("Failed to refresh apps in background.", error)
                        self.finish(intent, response: RefreshAllIntentResponse.failure(localizedDescription: error.localizedFailureReason ?? error.localizedDescription))
                    }

                    self.operations[intent] = nil

                    // Refresh finished (successfully or not) ⇒ let the server go.
                    EmbeddedServerCoordinator.shared.endExternalWork()
                }

                self.operations[intent] = operation
            }
        }
    }
}
