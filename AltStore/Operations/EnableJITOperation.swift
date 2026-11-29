//
//  EnableJITOperation.swift
//  EnableJITOperation
//
//  Created by Riley Testut on 9/1/21.
//  Copyright © 2021 Riley Testut. All rights reserved.
//
//  Round 18 — the request is no longer rejected, and no longer handed to TrollStore.
//
//  Timeline of this file, because three rounds guessed wrong in a row:
//
//   * Upstream: AltServer attaches with a debugserver over USB/Wi-Fi. Our embedded server has no
//     debugserver, so it answered `ALTServerError(.unknownRequest)` — the sentence
//     "AltServer does not support this request." that appears in the round-16/17 logs.
//   * Round 16: added a TrollStore URL hand-off as an alternative. It never ran on the device:
//     build 89's report still shows `AltServer.ServerError 11`, i.e. the operation went to the
//     server branch, so the hand-off was never attempted.
//   * Round 18 (this file): the *server* now performs the attach itself
//     (`OnDeviceJITAttacher`), so the client is back to the upstream shape — one request, one
//     response — and the only new thing here is that a failure says which syscall was refused
//     instead of repeating "does not support this request".
//

import UIKit
import Combine

import AltStoreCore

protocol EnableJITContext
{
    var server: Server? { get }
    var installedApp: InstalledApp? { get }
    
    var error: Error? { get }
}

class EnableJITOperation<Context: EnableJITContext>: ResultOperation<Void>, @unchecked Sendable
{
    let context: Context
    
    private var cancellable: AnyCancellable?
    
    init(context: Context)
    {
        self.context = context
    }
    
    override func main()
    {
        super.main()
        
        if let error = self.context.error
        {
            self.finish(.failure(error))
            return
        }
        
        guard let server = self.context.server, let installedApp = self.context.installedApp else { return self.finish(.failure(OperationError.invalidParameters)) }
        guard let udid = DeviceIdentity.udid else { return self.finish(.failure(OperationError.unknownUDID)) }
        
        Logger.altjit.notice("Enabling JIT for app \(installedApp.bundleIdentifier, privacy: .public)...")
        
        // Clear the previous attach result: otherwise a failure from an earlier attempt could be
        // reported for a successful one.
        JITAttachReportStore.shared.record(failure: nil)

        installedApp.managedObjectContext?.perform {
            guard let bundle = Bundle(url: installedApp.fileURL),
                  let processName = bundle.executableURL?.lastPathComponent
            else { return self.finish(.failure(OperationError.invalidApp)) }
            
            let appName = installedApp.name
            let openAppURL = installedApp.openAppURL
            
            ServerManager.shared.connect(to: server) { result in
                switch result
                {
                case .failure(let error):
                    self.finish(.failure(error))
                    
                case .success(let connection):
                    Logger.altjit.debug("Sending enable JIT request...")
                    
                    DispatchQueue.main.async {
                        
                        // Launch app to make sure it is running in foreground.
                        UIApplication.shared.open(openAppURL) { success in
                            guard success else { return self.finish(.failure(OperationError.openAppFailed(name: appName))) }
                            
                            // Combine immediately finishes if an error is thrown, but we want to wait at least until app enters background.
                            // As a workaround, we set error type to Never and use Result<Void, Error> as the value type instead.
                            let result = Future<Result<Void, Error>, Never> { promise in
                                let request = EnableUnsignedCodeExecutionRequest(udid: udid, processName: processName)
                                connection.send(request) { result in
                                    Logger.altjit.debug("Sent enable JIT request!")
                                    
                                    switch result
                                    {
                                    case .failure(let error): promise(.success(.failure(error)))
                                    case .success:
                                        Logger.altjit.debug("Waiting for enable JIT response...")
                                        connection.receiveResponse() { result in
                                            switch result
                                            {
                                            case .failure(let error):
                                                Logger.altjit.error("Failed to receive enable JIT response. \(error.localizedDescription, privacy: .public)")
                                                promise(.success(.failure(error)))
                                                
                                            case .success(.error(let response)):
                                                Logger.altjit.error("Failed to enable JIT. \(response.error.localizedDescription, privacy: .public)")
                                                promise(.success(.failure(self.attachError(from: response.error, appName: appName))))
                                                
                                            case .success(.enableUnsignedCodeExecution):
                                                Logger.altjit.notice("Successfully enabled JIT!")
                                                promise(.success(.success(())))
                                                
                                            case .success:
                                                Logger.altjit.notice("Received unknown enable JIT response.")
                                                promise(.success(.failure(ALTServerError(.unknownResponse))))
                                            }
                                        }
                                    }
                                }
                            }
                            
                            //TODO: Handle case where app does not enter background (e.g. iPad multitasking).
                            self.cancellable = result
                                .combineLatest(NotificationCenter.default.publisher(for: UIApplication.didEnterBackgroundNotification, object: nil))
                                .first()
                                .receive(on: DispatchQueue.main)
                                .sink { (result, _) in
                                    switch result
                                    {
                                    case .failure(let error):
                                        self.postResultNotification(success: false,
                                                                    title: String(format: NSLocalizedString("Could not enable JIT for %@", comment: ""), appName),
                                                                    body: error.localizedDescription)
                                        
                                    case .success:
                                        self.postResultNotification(success: true,
                                                                    title: String(format: NSLocalizedString("Enabled JIT for %@", comment: ""), appName),
                                                                    body: NSLocalizedString("JIT will remain enabled until you quit the app.", comment: ""))
                                    }
                                    
                                    self.finish(result)
                                }
                        }
                    }
                }
            }
        }
    }

    // MARK: - Errors

    /// The wire protocol can only carry an `ALTServerError`, whose text for `.unknownRequest` is
    /// the unhelpful "AltServer does not support this request.". The server records the real
    /// reason (which syscall, which errno) in `JITAttachReportStore`, so it is substituted here.
    private func attachError(from error: Error, appName: String) -> Error
    {
        guard let reason = JITAttachReportStore.shared.lastFailure else { return error }

        let capability = JITController.shared.capability
        let hint: String
        if !capability.hasTaskForPidAllow
        {
            hint = " " + (JITSupport.unavailableReason(capability: capability) ?? "")
        }
        else if !capability.isTrollStoreInstalled
        {
            hint = " Install AltStore through TrollStore: the attach needs its entitlements."
        }
        else
        {
            hint = ""
        }

        return OperationError.jitUnavailable(name: appName, reason: reason + hint)
    }

    // MARK: - Notifications

    private func postResultNotification(success: Bool, title: String, body: String)
    {
        let content = UNMutableNotificationContent()
        content.title = title
        content.body = body

        UIDevice.current.vibrate(pattern: success ? .success : .error)

        if UIApplication.shared.applicationState == .background
        {
            // For some reason, notification won't show up reliably unless we provide a trigger (as of iOS 15).
            let trigger = UNTimeIntervalNotificationTrigger(timeInterval: 0.1, repeats: false)

            let request = UNNotificationRequest(identifier: AppManager.enableJITResultNotificationID, content: content, trigger: trigger)
            UNUserNotificationCenter.current().add(request)
        }
    }
}
