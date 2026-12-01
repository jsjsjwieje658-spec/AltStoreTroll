//
//  EnableJITOperation.swift
//  EnableJITOperation
//
//  Created by Riley Testut on 9/1/21.
//  Copyright © 2021 Riley Testut. All rights reserved.
//
//  Round 19 — the client side of "AltServer grants JIT".
//
//  Timeline of this file, because three rounds guessed wrong in a row:
//
//   * Upstream: AltServer attaches with a debugserver over USB/Wi-Fi. Our embedded server has no
//     debugserver, so it answered `ALTServerError(.unknownRequest)` — "AltServer does not support
//     this request.", the sentence in the round-16/17 logs.
//   * Round 16: added a TrollStore URL hand-off. Build 89's report proved it never ran.
//   * Round 18: the embedded server attaches itself (`OnDeviceJITAttacher`). Build 90's report
//     showed the attach *was* attempted; two other attempts failed earlier with
//     `OperationError 1011 (openAppFailed)` and two with `connectionFailed`, both fixed here.
//   * Round 19 (this file):
//       - the target app is started with `JITAppLauncher` (LaunchServices first) instead of
//         AltStore's `altstore-<bundle id>://` scheme, which does not exist for apps TrollStore
//         installed — that is the whole cause of the 1011 failures;
//       - the embedded server is kept alive for the duration of the attempt with an
//         `EmbeddedServerCoordinator` session — that is the cause of the `connectionFailed` ones;
//       - the "wait for didEnterBackground" gate is gone. It was written for the upstream flow,
//         where AltStore had to be backgrounded before the *server* could attach. Our server
//         attaches whenever the process is running, so waiting for a background transition only
//         made the operation hang when the app was already in the foreground.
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
        guard let appContext = installedApp.managedObjectContext else { return self.finish(.failure(OperationError.invalidApp)) }

        // `InstalledApp` is a Core Data object: read it on its own queue, then continue on main.
        appContext.perform {
            guard let bundle = Bundle(url: installedApp.fileURL),
                  let processName = bundle.executableURL?.lastPathComponent
            else
            {
                DispatchQueue.main.async { self.finish(.failure(OperationError.invalidApp)) }
                return
            }

            let appName = installedApp.name
            let originalBundleIdentifier = installedApp.bundleIdentifier
            let targetBundleIdentifier = bundle.bundleIdentifier ?? installedApp.resignedBundleIdentifier
            let openAppURL = installedApp.openAppURL

            DispatchQueue.main.async {
                self.start(server: server,
                           udid: udid,
                           appName: appName,
                           bundleIdentifier: targetBundleIdentifier,
                           originalBundleIdentifier: originalBundleIdentifier,
                           openAppURL: openAppURL,
                           processName: processName)
            }
        }
    }

    private func start(server: Server,
                       udid: String,
                       appName: String,
                       bundleIdentifier: String,
                       originalBundleIdentifier: String,
                       openAppURL: URL,
                       processName: String)
    {
        Logger.altjit.notice("Enabling JIT for app \(bundleIdentifier, privacy: .public)...")

        // Clear the previous attach result: otherwise a failure from an earlier attempt could be
        // reported for a successful one.
        JITAttachReportStore.shared.record(failure: nil)

        // Round 20: "Enable JIT" for AltStore itself is not a server request at all. A process
        // cannot attach to itself (build 91's log has two `jit.reason: targetIsSelf` reports for
        // exactly this tap), and the kernel's PT_TRACE_ME path is the one written for it. Doing it
        // here instead of in the server also means it works without a listening server.
        if bundleIdentifier == Bundle.main.bundleIdentifier || originalBundleIdentifier == Bundle.main.bundleIdentifier
        {
            self.enableJITForThisProcess(name: appName)
            return
        }

        // Embedded AltServer debugserver attaches cleanly while AltStore stays alive (using a detached
        // helper process when enabling JIT on AltStore itself).
        OnDeviceJITAttacher.registerBundleHint(processName: processName, bundleIdentifier: bundleIdentifier)
        EmbeddedServerCoordinator.shared.beginExternalWork(reason: "Enable JIT") { [weak self] _ in
            guard let self else { return }

            JITAppLauncher.ensureRunning(bundleIdentifier: bundleIdentifier,
                                         processName: processName,
                                         openAppURL: openAppURL) { launchResult in
                switch launchResult
                {
                case .failed(let reason):
                    OperationJournalRecorder.shared.note("enableJIT", "launch failed: " + reason)
                    let error = OperationError.jitUnavailable(name: appName, reason: reason)
                    self.endSession()
                    self.postResultNotification(success: false,
                                                title: String(format: NSLocalizedString("Could not enable JIT for %@", comment: ""), appName),
                                                body: reason)
                    self.finish(.failure(error))
                    return

                case .needsManualLaunch(let reason):
                    // If a pairing-free Root JIT path or the embedded debugserver engine is configured,
                    // it can still find or launch the process even when local LaunchServices refused.
                    let capability = JITController.shared.makeCapability(checkEndpoint: false)
                    if capability.hasRootJITReady || capability.hasRequiredPairing
                    {
                        OperationJournalRecorder.shared.note("enableJIT", "local launch skipped; trying embedded JIT path directly")
                        self.sendAttachRequest(server: server,
                                               udid: udid,
                                               processName: processName,
                                               bundleIdentifier: bundleIdentifier,
                                               appName: appName)
                        return
                    }

                    OperationJournalRecorder.shared.note("enableJIT", "launch failed: " + reason)
                    let error = OperationError.jitUnavailable(name: appName, reason: reason)
                    self.endSession()
                    self.postResultNotification(success: false,
                                                title: String(format: NSLocalizedString("Could not enable JIT for %@", comment: ""), appName),
                                                body: reason)
                    self.finish(.failure(error))
                    return

                case .alreadyRunning, .launched(api: _):
                    self.sendAttachRequest(server: server,
                                           udid: udid,
                                           processName: processName,
                                           bundleIdentifier: bundleIdentifier,
                                           appName: appName)
                }
            }
        }
    }

    // MARK: - Self

    private func enableJITForThisProcess(name: String)
    {
        DispatchQueue.global(qos: .userInitiated).async {
            let failure = JITController.shared.enableJITThroughEmbeddedServer(recordDiagnosis: false)

            DispatchQueue.main.async {
                if let failure
                {
                    OperationJournalRecorder.shared.note("enableJIT", "self-jit failed: " + failure)
                    ServerActivityLog.shared.append(category: "jit", message: "self-jit failed: " + failure)

                    let error = OperationError.jitUnavailable(name: name, reason: failure)
                    self.postResultNotification(success: false,
                                                title: String(format: NSLocalizedString("Could not enable JIT for %@", comment: ""), name),
                                                body: failure)
                    self.finish(.failure(error))
                }
                else
                {
                    OperationJournalRecorder.shared.note("enableJIT", "self-jit ok")
                    ServerActivityLog.shared.append(category: "jit", message: "self-jit ok — CS_DEBUGGED verified on AltStore")

                    let body = NSLocalizedString("JIT stays on until you quit the app.", comment: "")
                    self.postResultNotification(success: true,
                                                title: String(format: NSLocalizedString("Enabled JIT for %@", comment: ""), name),
                                                body: body)
                    self.finish(.success(()))
                }
            }
        }
    }

    // MARK: - Request

    private func sendAttachRequest(server: Server,
                                   udid: String,
                                   processName: String,
                                   bundleIdentifier: String?,
                                   appName: String)
    {
        ServerManager.shared.connect(to: server) { [weak self] result in
            guard let self else { return }

            switch result
            {
            case .failure(let error):
                self.endSession()
                self.finish(.failure(error))

            case .success(let connection):
                Logger.altjit.debug("Sending enable JIT request...")

                let request = EnableUnsignedCodeExecutionRequest(udid: udid,
                                                                 processName: processName,
                                                                 bundleIdentifier: bundleIdentifier)
                connection.send(request) { result in
                    switch result
                    {
                    case .failure(let error):
                        self.endSession()
                        self.finish(.failure(error))

                    case .success:
                        Logger.altjit.debug("Waiting for enable JIT response...")
                        connection.receiveResponse { result in
                            // The server attaches off-main, so the result arrives on its queue.
                            DispatchQueue.main.async {
                                self.endSession()

                                switch result
                                {
                                case .failure(let error):
                                    Logger.altjit.error("Failed to receive enable JIT response. \(error.localizedDescription, privacy: .public)")
                                    let wrapped = self.attachError(from: error, appName: appName)
                                    self.postResultNotification(success: false,
                                                                title: String(format: NSLocalizedString("Could not enable JIT for %@", comment: ""), appName),
                                                                body: wrapped.localizedDescription)
                                    self.finish(.failure(wrapped))

                                case .success(.error(let response)):
                                    Logger.altjit.error("Failed to enable JIT. \(response.error.localizedDescription, privacy: .public)")
                                    let wrapped = self.attachError(from: response.error, appName: appName)
                                    self.postResultNotification(success: false,
                                                                title: String(format: NSLocalizedString("Could not enable JIT for %@", comment: ""), appName),
                                                                body: wrapped.localizedDescription)
                                    self.finish(.failure(wrapped))

                                case .success(.enableUnsignedCodeExecution):
                                    Logger.altjit.notice("Successfully enabled JIT!")

                                    // Round 30: JIT is per-process (CS_DEBUGGED is lost on relaunch).
                                    // Keep watching the app's LIVE pid so a relaunch self-heals the next
                                    // time AltStore is foreground, instead of silently going stale.
                                    if let bundleIdentifier = bundleIdentifier {
                                        let livePID = JITSupport.matchProcess(name: processName,
                                                                              pid: nil,
                                                                              candidates: OnDeviceJITAttacher.runningProcesses())?.pid ?? 0
                                        JITLiveSession.shared.beginTracking(appName: appName,
                                                                            bundleIdentifier: bundleIdentifier,
                                                                            executableName: processName,
                                                                            pid: livePID)
                                    }

                                    let body = NSLocalizedString("JIT is on for this launch. AltStore re-applies it if the app restarts while AltStore is open; if you fully quit the app, enable it again.", comment: "")
                                    self.postResultNotification(success: true,
                                                                title: String(format: NSLocalizedString("Enabled JIT for %@", comment: ""), appName),
                                                                body: body)
                                    self.finish(.success(()))

                                case .success:
                                    Logger.altjit.notice("Received unknown enable JIT response.")
                                    self.finish(.failure(ALTServerError(.unknownResponse)))
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    private func endSession()
    {
        EmbeddedServerCoordinator.shared.endExternalWork()
    }

    // MARK: - Errors

    /// The wire protocol can only carry an `ALTServerError`, whose text for `.unknownRequest` is
    /// the unhelpful "AltServer does not support this request.". The server records the real
    /// reason (which syscall, which errno) in `JITAttachReportStore`, so it is substituted here.
    private func attachError(from error: Error, appName: String) -> Error
    {
        guard let reason = JITAttachReportStore.shared.lastFailure else { return error }

        let capability = JITController.shared.makeCapability(checkEndpoint: false)
        let extraReason = JITSupport.unavailableReason(capability: capability)
            ?? (!capability.hasDebugserverReady ? JITSupport.debugserverUnavailableReason(capability: capability) : nil)
        let hint: String
        if let extraReason
        {
            hint = " " + extraReason
        }
        else
        {
            hint = ""
        }

        return OperationError.forbidden(failureReason: reason + hint)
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
