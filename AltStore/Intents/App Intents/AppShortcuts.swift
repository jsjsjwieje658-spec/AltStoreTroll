//
//  AppShortcuts.swift
//  AltStore
//
//  Created by Riley Testut on 8/23/22.
//  Copyright © 2022 Riley Testut. All rights reserved.
//

import AppIntents

#if !MARKETPLACE

@available(iOS 17, *)
public struct ShortcutsProvider: AppShortcutsProvider
{
    public static var appShortcuts: [AppShortcut] {
        AppShortcut(intent: RefreshAllAppsIntent(), 
                    phrases: [
                        "Refresh \(.applicationName)",
                        "Refresh \(.applicationName) apps",
                        "Refresh my \(.applicationName) apps",
                        "Refresh apps with \(.applicationName)",
                    ],
                    shortTitle: "Refresh All Apps",
                    systemImageName: "arrow.triangle.2.circlepath")
        
        // Round 15, task 5: one app at a time, the way SideStore does it. The phrase carries the
        // app parameter so the shortcut can be built without opening Settings first.
        AppShortcut(intent: RefreshAppIntent(),
                    phrases: [
                        "Refresh \(.applicationName) app",
                        "Refresh an app with \(.applicationName)",
                        "Refresh \(\.$app) with \(.applicationName)",
                    ],
                    shortTitle: "Refresh App",
                    systemImageName: "arrow.clockwise")
    }
    
    public static var shortcutTileColor: ShortcutTileColor {
        return .teal
    }
}

#endif
