//
//  UIViewController+OpenApp.swift
//  AltStore
//
//  Created by Riley Testut on 3/5/24.
//  Copyright © 2024 Riley Testut. All rights reserved.
//

import UIKit

import AltStoreCore

extension UIViewController
{
    func open(_ installedApp: InstalledApp)
    {
        #if MARKETPLACE

        let marketplaceAppViewController = InstallMarketplaceAppViewController(action: .open(installedApp), isRedownload: false)
        
        let navigationController = UINavigationController(rootViewController: marketplaceAppViewController)
        self.present(navigationController, animated: true)
                
        #else

        var appName = ""
        var bundleID = ""
        if let moc = installedApp.managedObjectContext {
            moc.performAndWait {
                appName = installedApp.name
                bundleID = installedApp.bundleIdentifier
            }
        } else {
            appName = installedApp.name
            bundleID = installedApp.bundleIdentifier
        }

        UIApplication.shared.open(installedApp.openAppURL) { success in
            if success {
                DiagnosisRecorder.shared.recordActionSuccess(
                    operation: "openApp",
                    title: "Opened \(appName)",
                    appName: appName,
                    bundleIdentifier: bundleID,
                    stage: .installation
                )
                return
            }

            let error = OperationError.openAppFailed(name: appName)
            DiagnosisRecorder.shared.recordActionFailure(
                error,
                operation: "openApp",
                appName: appName,
                bundleIdentifier: bundleID,
                stage: .installation
            )
            let toastView = ToastView(error: error)
            toastView.show(in: self)
        }

        #endif
    }
}
