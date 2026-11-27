//
//  PendingAppInstall.swift
//  AltStoreCore
//
//  Created by Riley Testut on 2/23/24.
//  Copyright © 2024 Riley Testut. All rights reserved.
//

import Foundation

import MarketplaceKit

// AppleItemID is a MarketplaceKit type (iOS 17.4+). This DTO is only used by the
// marketplace flow, so annotate it instead of dragging the whole file out of the
// iOS 16 build.
@available(iOS 17.4, *)
public struct PendingAppInstall: Codable
{
    public var appleItemID: AppleItemID
    public var adpURL: URL
    public var version: String
    public var buildVersion: String
    public var installVerificationToken: String
}
