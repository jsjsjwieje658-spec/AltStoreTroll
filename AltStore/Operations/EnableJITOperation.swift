//
//  EnableJITOperation.swift
//  EnableJITOperation
//
//  Created by Riley Testut on 9/1/21.
//  Copyright © 2021 Riley Testut. All rights reserved.
//
//  Round 16 — "JIT vẫn chưa bật được".
//
//  Bằng chứng từ log của user (`reports.jsonl`, 4 bản ghi `operation: enableJIT`):
//
//      domain: AltServer.ServerError  code: 11  ("AltServer does not support this request.")
//      jit.processName: Dopamine      jit.processID: unknown
//      jit.reason: The embedded server has no debugserver; use JIT-Less mode …
//
//  Tức là: user bấm **đúng chỗ** (My Apps → app → Enable JIT), nhưng chỗ đó đi qua đường
//  `ALTServer` cũ — đường này cần một *debugserver* trong AltServer, và bản embedded trong fork
//  **không có** (AltJIT/Commands/EnableJIT.swift là CLI trên Mac, chạy pymobiledevice3 + lldb).
//  Màn Settings → Enable JIT của đợt 16 thì chạy được, nhưng nó nằm ở cuối Settings nên user
//  không dùng tới.
//
//  Vì vậy đợt này **thay ruột** operation này: nó không còn gọi server nữa mà dùng đúng cơ chế
//  duy nhất chạy được trên máy — TrollStore attach tạm thời (`apple-magnifier://enable-jit`),
//  với self-attach dự phòng. Đường server cũ được giữ lại nguyên vẹn nhưng chỉ dùng khi máy
//  **không** có TrollStore (ví dụ app ký bằng AltServer trên máy tính), và khi đó lỗi 11 vẫn được
//  giải thích đúng như trước.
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
        
        let capability = JITController.shared.capability

        // Round 16: path that actually works on a TrollStore device. It needs no server, so a
        // `findServer` failure in `context.error` must NOT block it any more (that was one of the
        // reasons "Enable JIT" could fail before anything was attempted).
        if capability.isJITAvailable, let installedApp = self.context.installedApp
        {
            self.enableJIT(withTrollStore: installedApp, capability: capability)
            return
        }

        if let error = self.context.error
        {
            self.finish(.failure(error))
            return
        }
        
        self.enableJIT(withServer: capability)
    }

    // MARK: - TrollStore path

    private func enableJIT(withTrollStore installedApp: InstalledApp, capability: JITCapability)
    {
        let bundleIdentifier = installedApp.bundleIdentifier
        let appName = installedApp.name

        OperationJournalRecorder.shared.note("enableJIT",
                                             "trollstore path: " + bundleIdentifier
                                             + " backend=" + capability.preferredBackend.rawValue
                                             + " schemeRegistered=" + String(JITController.shared.trollStoreSchemeIsRegistered))

        JITController.shared.enableJITThroughTrollStore(bundleIdentifier: bundleIdentifier) { [weak self] opened in
            guard let self else { return }

            DispatchQueue.main.async {
                if opened
                {
                    self.postResultNotification(success: true,
                                                title: String(format: NSLocalizedString("Enabling JIT for %@…", comment: ""), appName),
                                                body: NSLocalizedString("TrollStore is reopening the app with JIT. A “JIT” notification appears when it is done.", comment: ""))

                    OperationJournalRecorder.shared.note("enableJIT", "handed " + bundleIdentifier + " to TrollStore")
                    self.finish(.success(()))
                }
                else
                {
                    // The single most common cause, and the one the previous message never said:
                    // TrollStore's URL scheme is off, so `apple-magnifier://` opens Magnifier (or
                    // nothing) instead of TrollStore.
                    let reason: String
                    if !JITController.shared.trollStoreSchemeIsRegistered
                    {
                        reason = NSLocalizedString("TrollStore is not answering the apple-magnifier:// link. Open TrollStore → Settings → “URL Scheme” and turn it on, then try again.", comment: "")
                    }
                    else
                    {
                        reason = NSLocalizedString("TrollStore did not take over the request. Make sure TrollStore 2.0.12 or newer is installed.", comment: "")
                    }

                    let error = OperationError.jitUnavailable(name: appName, reason: reason)
                    OperationJournalRecorder.shared.note("enableJIT", "failed: " + reason)

                    DiagnosisRecorder.shared.record(error,
                                                    operation: "enableJIT",
                                                    app: installedApp,
                                                    stageOverride: .installation,
                                                    extraEvidence: JITController.shared.evidence.map { DiagnosisEvidence(key: $0.key, value: $0.value) })

                    self.postResultNotification(success: false,
                                                title: String(format: NSLocalizedString("Could not enable JIT for %@", comment: ""), appName),
                                                body: reason)

                    self.finish(.failure(error))
                }
            }
        }
    }

    // MARK: - AltServer path (unchanged behaviour)

    private func enableJIT(withServer capability: JITCapability)
    {
        guard let server = self.context.server, let installedApp = self.context.installedApp else { return self.finish(.failure(OperationError.invalidParameters)) }
        guard let udid = DeviceIdentity.udid else { return self.finish(.failure(OperationError.unknownUDID)) }
        
        Logger.altjit.notice("Enabling JIT for app \(installedApp.bundleIdentifier, privacy: .public)...")
        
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
                    // Round 16: say *why* on a device without TrollStore, instead of forwarding a
                    // bare AltServer error that reads like a network problem.
                    if let reason = JITSupport.unavailableReason(capability: capability)
                    {
                        OperationJournalRecorder.shared.note("enableJIT", "no on-device path: " + reason)
                    }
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
                                                promise(.success(.failure(response.error)))
                                                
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
