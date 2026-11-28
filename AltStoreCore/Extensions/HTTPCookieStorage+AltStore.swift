//
//  HTTPCookieStorage+AltStore.swift
//  AltStore
//
//  Created by Riley Testut on 2/5/25.
//  Copyright © 2025 Riley Testut. All rights reserved.
//

import Roxas

public extension HTTPCookieStorage
{
    /// Cookie storage shared by every AltStore URLSession.
    ///
    /// Upstream force-unwrapped `Bundle.main.altstoreAppGroup` here, with the comment
    /// "Should never crash for valid AltStore PAL + Classic builds". That assumption holds
    /// only for builds signed with a profile that actually provisions an application group
    /// container. This fork is installed by TrollStore, so the group container is never
    /// created — `altstoreAppGroup` (and/or the container URL) is nil, the `!` trapped, and
    /// because it ran inside this lazy global's `dispatch_once` the whole app died with
    /// EXC_BREAKPOINT/SIGTRAP on the first app install:
    ///
    ///     AltStoreCore  one-time initialization function for altstore
    ///      ← one-time initialization function for sharedCookies
    ///      ← NSURLSessionConfiguration.sharedCookies.unsafeMutableAddressor
    ///      ← DownloadAppOperation.init(app:destinationURL:context:)
    ///      ← AppManager._install(_:operation:group:…)
    ///
    /// (AltStore-2026-11-28-095910.ips, iPhone10,5 / iOS 16.7.16.)
    ///
    /// So: use the group container when it truly exists, otherwise degrade to the
    /// per-process cookie store instead of taking the app down. Cookies still work for the
    /// session; they just are not shared with AltStore's extensions, which a TrollStore
    /// install does not have anyway.
    static let altstore = makeCookieStorage()

    private static func makeCookieStorage() -> HTTPCookieStorage
    {
        if let appGroup = Bundle.main.altstoreAppGroup,
           FileManager.default.containerURL(forSecurityApplicationGroupIdentifier: appGroup) != nil
        {
            return HTTPCookieStorage.sharedCookieStorage(forGroupContainerIdentifier: appGroup)
        }

        Logger.main.notice("AltStore app group container unavailable; using the process-wide cookie storage.")
        return HTTPCookieStorage.shared
    }

    /// True when this build can actually persist cookies in the shared app group container.
    static var hasAppGroupCookieStorage: Bool
    {
        guard let appGroup = Bundle.main.altstoreAppGroup else { return false }
        return FileManager.default.containerURL(forSecurityApplicationGroupIdentifier: appGroup) != nil
    }

    class func migrateLocalPatreonCookiesIfNeeded()
    {
        guard UserDefaults.shared.cookiesMigrationDate == nil else { return }
        guard HTTPCookieStorage.hasAppGroupCookieStorage else { return }

        let cookies = HTTPCookieStorage.shared.cookies(for: URL(string: "https://www.patreon.com")!) ?? []
        for cookie in cookies
        {
            Logger.main.debug("Migrating Patreon cookie to shared container: \(cookie.name, privacy: .public): \(cookie.value, privacy: .private(mask: .hash)) (Expires: \(cookie.expiresDate?.description ?? "nil", privacy: .public))")
            HTTPCookieStorage.altstore.setCookie(cookie)
            HTTPCookieStorage.shared.deleteCookie(cookie)
        }

        UserDefaults.shared.cookiesMigrationDate = Date()
    }
}

public extension URLSessionConfiguration
{
    static let sharedCookies: URLSessionConfiguration = {
        let configuration = URLSessionConfiguration.default
        configuration.httpShouldSetCookies = true
        configuration.httpCookieStorage = .altstore
        return configuration
    }()
}

private extension UserDefaults
{
    @NSManaged var cookiesMigrationDate: Date?
}
