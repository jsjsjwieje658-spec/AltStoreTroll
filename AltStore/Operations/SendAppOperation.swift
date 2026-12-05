//
//  SendAppOperation.swift
//  AltStore
//
//  Created by Riley Testut on 6/7/19.
//  Copyright © 2019 Riley Testut. All rights reserved.
//

import Foundation
import Network

import AltStoreCore

@objc(SendAppOperation)
class SendAppOperation: ResultOperation<ServerConnection>, @unchecked Sendable
{
    let context: InstallAppOperationContext
    
    private let dispatchQueue = DispatchQueue(label: "com.altstore.SendAppOperation")
    
    private var serverConnection: ServerConnection?
    
    init(context: InstallAppOperationContext)
    {
        self.context = context
        
        super.init()
        
        self.progress.totalUnitCount = 1
    }
    
    override func main()
    {
        super.main()
        
        if let error = self.context.error
        {
            self.finish(.failure(error))
            return
        }
        
        guard let resignedApp = self.context.resignedApp, let server = self.context.server else { return self.finish(.failure(OperationError.invalidParameters)) }
        
        Logger.sideload.notice("Sending app \(self.context.bundleIdentifier, privacy: .public) to AltServer \(server.localizedName ?? "nil", privacy: .public)...")
        
        // self.context.resignedApp.fileURL points to the app bundle, but we want the .ipa.
        let app = AnyApp(name: resignedApp.name, bundleIdentifier: self.context.bundleIdentifier, url: resignedApp.fileURL, storeApp: nil)
        let fileURL = InstalledApp.refreshedIPAURL(for: app)
        
        // Connect to server.
        ServerManager.shared.connect(to: server) { (result) in
            switch result
            {
            case .failure(let error): self.finish(.failure(error))
            case .success(let serverConnection):
                self.serverConnection = serverConnection
                
                // Send app to server.
                self.sendApp(at: fileURL, via: serverConnection) { (result) in
                    switch result
                    {
                    case .failure(let error): self.finish(.failure(error))
                    case .success:
                        self.progress.completedUnitCount += 1
                        self.finish(.success(serverConnection))
                    }
                }
            }
        }
    }
}

private extension SendAppOperation
{
    func sendApp(at fileURL: URL, via connection: ServerConnection, completionHandler: @escaping (Result<Void, Error>) -> Void)
    {
        do
        {
            let sharesFileSystem = (connection.server.connectionType == .local || connection.server.connectionType == .embedded)

            // Only read the .ipa when it actually has to be streamed somewhere. An
            // in-process/XPC server reads the file itself, and loading a 50MB+ .ipa
            // into memory just to report its size is how an install dies on a phone
            // ("invalid app", or the app being killed for memory pressure) before
            // anything is even signed.
            let contentSize: Int
            let appData: Data?

            if sharesFileSystem
            {
                let values = try fileURL.resourceValues(forKeys: [.fileSizeKey])
                guard let fileSize = values.fileSize, fileSize > 0 else { throw OperationError.invalidApp }
                contentSize = fileSize
                appData = nil
            }
            else
            {
                guard let data = try? Data(contentsOf: fileURL) else { throw OperationError.invalidApp }
                contentSize = data.count
                appData = data
            }

            guard let udid = DeviceIdentity.udid else { throw OperationError.unknownUDID }
            
            var request = PrepareAppRequest(udid: udid, contentSize: contentSize)
            
            // Both the AltDaemon XPC service and the in-process server read the
            // .ipa straight from the file system: the daemon because of its ~6MB
            // memory cap (iOS 13.5+), the embedded server because streaming bytes
            // to itself would be pure overhead.
            if sharesFileSystem
            {
                request.fileURL = fileURL
            }
            
            connection.send(request) { (result) in
                switch result
                {
                case .failure(let error): completionHandler(.failure(error))
                case .success:
                    
                    if sharesFileSystem
                    {
                        // Sent file URL, so don't need to send any more.
                        completionHandler(.success(()))
                    }
                    else
                    {
                        Logger.sideload.debug("Sending app data (\(appData?.count ?? 0) bytes)...")
                        
                        guard let appData = appData else {
                            completionHandler(.failure(OperationError.invalidApp))
                            return
                        }

                        connection.send(appData, prependSize: false) { (result) in
                            switch result
                            {
                            case .failure(let error):
                                Logger.sideload.error("Failed to send app to AltServer \(connection.server.localizedName ?? "nil", privacy: .public). \(error.localizedDescription, privacy: .public)")
                                completionHandler(.failure(error))
                                
                            case .success:
                                Logger.sideload.notice("Finished sending app to AltServer \(connection.server.localizedName ?? "nil", privacy: .public)!")
                                completionHandler(.success(()))
                            }
                        }
                    }
                }
            }
        }
        catch
        {
            completionHandler(.failure(error))
        }
    }
}
