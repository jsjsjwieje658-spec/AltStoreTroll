//
//  RefreshGroup.swift
//  AltStore
//
//  Created by Riley Testut on 6/20/19.
//  Copyright © 2019 Riley Testut. All rights reserved.
//

import Foundation
import CoreData

import AltStoreCore
import AltSign

class RefreshGroup: NSObject
{
    let context: AuthenticatedOperationContext
    let progress = Progress.discreteProgress(totalUnitCount: 0)
    
    var completionHandler: (([String: Result<InstalledApp, Error>]) -> Void)?
    var beginInstallationHandler: ((InstalledApp) -> Void)?
        
    private(set) var results = [String: Result<InstalledApp, Error>]()
    
    // Keep strong references to managed object contexts
    // so they don't die out from under us.
    private(set) var _contexts = Set<NSManagedObjectContext>()
    
    private var isFinished = false
    
    private let dispatchGroup = DispatchGroup()
    private var operations: [Foundation.Operation] = []
    
    init(context: AuthenticatedOperationContext = AuthenticatedOperationContext())
    {
        self.context = context
        
        super.init()
    }
    
    /// Used to keep track of which operations belong to this group.
    /// This does _not_ add them to any operation queue.
    func add(_ operations: [Foundation.Operation])
    {
        for operation in operations
        {
            self.dispatchGroup.enter()
            
            operation.completionBlock = { [weak self] in
                self?.dispatchGroup.leave()
            }
        }
        
        if self.operations.isEmpty && !operations.isEmpty
        {
            self.dispatchGroup.notify(queue: .global()) { [weak self] in
                self?.finish()
            }
        }
        
        self.operations.append(contentsOf: operations)
    }
    
    func set(_ result: Result<InstalledApp, Error>, forAppWithBundleIdentifier bundleIdentifier: String)
    {
        self.results[bundleIdentifier] = result
        
        switch result
        {
        case .failure(let error):
            // Until now a failed install/refresh left nothing in the diagnosis log:
            // only the embedded server's lifecycle events were recorded, which is why
            // "cannot install / cannot refresh" reports were unanswerable.
            DiagnosisRecorder.shared.record(error,
                                            operation: "installOrRefresh",
                                            app: nil,
                                            extraEvidence: [
                                                DiagnosisEvidence(key: "app.bundleIdentifier", value: bundleIdentifier),
                                                DiagnosisEvidence(key: "server.state", value: EmbeddedServer.shared.state.lifecycle.rawValue),
                                                DiagnosisEvidence(key: "device.udidSource", value: DeviceIdentity.source?.rawValue ?? "none")
                                            ])
        case .success(let installedApp):
            guard let context = installedApp.managedObjectContext else { break }
            self._contexts.insert(context)
        }
    }
    
    func cancel()
    {
        self.operations.forEach { $0.cancel() }
    }
}

private extension RefreshGroup
{
    func finish()
    {
        guard !self.isFinished else { return }
        self.isFinished = true

        // Failures that never reached an app (sign-in expired, no server, connection
        // dropped) used to disappear here: the group surfaced them in the UI but wrote
        // nothing to the diagnosis log, so an exported log could not explain anything.
        if self.results.isEmpty, let error = self.context.error
        {
            DiagnosisRecorder.shared.record(error,
                                            operation: "operationGroup",
                                            app: nil,
                                            extraEvidence: [
                                                DiagnosisEvidence(key: "server.state", value: EmbeddedServer.shared.state.lifecycle.rawValue),
                                                DiagnosisEvidence(key: "group.operations", value: "\(self.operations.count)")
                                            ])
        }

        self.completionHandler?(self.results)
    }
}
