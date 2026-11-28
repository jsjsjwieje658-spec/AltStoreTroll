//
//  Keychain.swift
//  AltStore
//
//  Created by Riley Testut on 6/4/19.
//  Copyright © 2019 Riley Testut. All rights reserved.
//

import Foundation
import KeychainAccess

import AltSign

import MarketplaceKit

@propertyWrapper
public struct KeychainItem<Value>
{
    public let key: String
    
    public var wrappedValue: Value? {
        get {
            switch Value.self
            {
            case is Data.Type: return Keychain.shared.data(forKey: self.key) as? Value
            case is String.Type: return Keychain.shared.string(forKey: self.key) as? Value
            case is Date.Type:
                guard #available(iOS 15, *), let dateString = Keychain.shared.string(forKey: self.key) else { return nil }
                
                let date = try? Date(dateString, strategy: .iso8601)
                return date as? Value
                
            default: return nil
            }
        }
        set {
            switch Value.self
            {
            case is Data.Type: Keychain.shared.setData(newValue as? Data, forKey: self.key)
            case is String.Type: Keychain.shared.setString(newValue as? String, forKey: self.key)
            case is Date.Type:
                guard #available(iOS 15, *) else { break }
                        
                let date = newValue as? Date
                Keychain.shared.setString(date?.formatted(.iso8601), forKey: self.key)
                
            default: break
            }
        }
    }
    
    public init(key: String)
    {
        self.key = key
    }
}

public class Keychain
{
    public static let shared = Keychain()
    
    #if MARKETPLACE
    fileprivate static let service = "io.altstore.AltStore"
    #else
    fileprivate static let service = "com.rileytestut.AltStore"
    #endif

    /// The original store: iCloud Keychain (`kSecAttrSynchronizable = true`).
    ///
    /// Round 15 (log 10). A TrollStore/ldid-signed build has no real Apple team, so iCloud
    /// Keychain queries answer `errSecMissingEntitlement (-34018)` or plain "not found", and
    /// `try?` swallowed it. Visible symptoms:
    ///   * `stderr.log` 14:02:28 — `OperationError 1004 "You are not signed in."` right after
    ///     launch, although the Core Data `Team` was still there (the Apple ID password could
    ///     not be read back, so silent authentication was impossible), and
    ///   * Settings → Status "Signing certificate" red forever, because
    ///     `signingCertificateSerialNumber` / `signingCertificatePrivateKey` read back as nil.
    fileprivate let keychain = KeychainAccess.Keychain(service: Keychain.service)
        .accessibility(.afterFirstUnlock)
        .synchronizable(true)

    /// Local, non-synchronizable mirror with the same service and keys. Builds that *can* use
    /// iCloud Keychain keep working exactly as before; builds that cannot still remember the
    /// Apple ID (and the signing certificate) across launches.
    fileprivate let localKeychain = KeychainAccess.Keychain(service: Keychain.service)
        .accessibility(.afterFirstUnlock)
        .synchronizable(false)

    // MARK: Two-store access

    public func string(forKey key: String) -> String? {
        if let value = self.keychain[key] { return value }
        return self.localKeychain[key]
    }

    public func data(forKey key: String) -> Data? {
        if let data = try? self.keychain.getData(key) { return data }
        return try? self.localKeychain.getData(key)
    }

    public func setString(_ value: String?, forKey key: String) {
        self.keychain[key] = value
        self.localKeychain[key] = value
    }

    public func setData(_ value: Data?, forKey key: String) {
        self.keychain[data: key] = value
        self.localKeychain[data: key] = value
    }

    /// True when the item exists in either store. The fork's Status screen uses this to say
    /// *which* credential is missing instead of a blanket "certificate error".
    public func contains(key: String) -> Bool {
        self.string(forKey: key) != nil || self.data(forKey: key) != nil
    }

    /// Copies items that only exist in the iCloud store into the local one. Idempotent; the one
    /// chance an already-installed app has to rescue credentials iCloud Keychain hides.
    public func mirrorSynchronizableItemsToLocalStore() {
        let stringKeys = ["appleIDEmailAddress", "appleIDPassword", "signingCertificateSerialNumber",
                          "signingCertificatePassword", "patreonAccessToken", "patreonRefreshToken",
                          "patreonCreatorAccessToken", "patreonAccountID", "stripeEmailAddress",
                          "palPromoExpiration", "mastodonAccessToken", "blueskyAccessToken",
                          "blueskyRefreshToken", "socialWebAccountID"]
        let dataKeys = ["signingCertificate", "signingCertificatePrivateKey"]

        for key in stringKeys where self.localKeychain[key] == nil {
            if let value = self.keychain[key] { self.localKeychain[key] = value }
        }
        for key in dataKeys where (try? self.localKeychain.getData(key)) == nil {
            if let data = try? self.keychain.getData(key) { self.localKeychain[data: key] = data }
        }
    }
    
    @KeychainItem(key: "appleIDEmailAddress")
    public var appleIDEmailAddress: String?
    
    @KeychainItem(key: "appleIDPassword")
    public var appleIDPassword: String?
    
    @KeychainItem(key: "signingCertificatePrivateKey")
    public var signingCertificatePrivateKey: Data?
    
    @KeychainItem(key: "signingCertificateSerialNumber")
    public var signingCertificateSerialNumber: String?
    
    @KeychainItem(key: "signingCertificate")
    public var signingCertificate: Data?
    
    @KeychainItem(key: "signingCertificatePassword")
    public var signingCertificatePassword: String?
    
    @KeychainItem(key: "patreonAccessToken")
    public var patreonAccessToken: String?
    
    @KeychainItem(key: "patreonRefreshToken")
    public var patreonRefreshToken: String?
    
    @KeychainItem(key: "patreonCreatorAccessToken")
    public var patreonCreatorAccessToken: String?
    
    @KeychainItem(key: "patreonAccountID")
    public var patreonAccountID: String?
    
    @KeychainItem(key: "stripeEmailAddress")
    public var stripeEmailAddress: String?
    
    @KeychainItem(key: "palPromoExpiration")
    public var palPromoExpiration: Date?
    
    
    // Open Social Web
    @KeychainItem(key: "mastodonAccessToken")
    public var mastodonAccessToken: String?
    
    @KeychainItem(key: "blueskyAccessToken")
    public var blueskyAccessToken: String?
    
    @KeychainItem(key: "blueskyRefreshToken")
    public var blueskyRefreshToken: String?
    
    @KeychainItem(key: "socialWebAccountID")
    public var socialWebAccountID: String?
    
    private init()
    {
    }
    
    public func reset()
    {
        self.appleIDEmailAddress = nil
        self.appleIDPassword = nil
        self.signingCertificatePrivateKey = nil
        self.signingCertificateSerialNumber = nil
        
        self.stripeEmailAddress = nil
        self.palPromoExpiration = nil
    }
}
