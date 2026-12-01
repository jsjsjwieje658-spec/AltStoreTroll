//
//  iCloudAPI.swift
//  AltStore
//
//  Created by Riley Testut on 8/25/25.
//  Copyright © 2025 Riley Testut. All rights reserved.
//

import Foundation
import CloudKit

import AltStoreCore

extension iCloudAPI
{
    enum Container
    {
        case sources
        case mastodon
    }
}

final class iCloudAPI
{
    static let shared = iCloudAPI()
    
    // Containers are created lazily *and* only after `isAvailable` said yes.
    //
    // This is the fix for crash 2026-12-01 13:56:05: these used to be stored properties, so the
    // CKContainer was constructed inside `one-time initialization function for shared`. CloudKit
    // validates a container's context eagerly and raises an Objective-C exception when the
    // identifier is missing from the running task's entitlements or the device has no iCloud
    // account — an exception Swift cannot catch, thrown from a `dispatch_once`, i.e. exactly the
    // backtrace in that report. A stored `let` cannot be guarded; a computed one can.
    private var sourcesContainer: CKContainer {
        get throws {
            guard Self.isAvailable else { throw CloudKitError.unavailable }
            return CKContainer(identifier: Self.sourcesContainerIdentifier)
        }
    }

    private var mastodonContainer: CKContainer {
        get throws {
            guard Self.isAvailable else { throw CloudKitError.unavailable }
            return CKContainer(identifier: Self.mastodonContainerIdentifier)
        }
    }

    private init()
    {
    }

    /// The only error this file throws of its own accord, so callers can distinguish "the build
    /// or the account cannot use iCloud" from a genuine CloudKit failure.
    enum CloudKitError: LocalizedError {
        case unavailable

        var errorDescription: String? {
            "iCloud is not available to this build (missing container entitlements or no iCloud account)."
        }
    }

    // MARK: Availability
    //
    // Why this exists (crash 2026-12-01 13:56:05, iOS 16.7.16, build 103):
    //
    // The context of a CKContainer is validated *eagerly*. Once a container identifier is not
    // present, or is not usable, CloudKit raises an Objective-C exception rather than returning an
    // error, and the exception escapes through the Swift frames of whoever touched the container
    // first — in that report, `one-time initialization function for shared` reached from
    // `FetchSourceOperation.updateFediverseMetadata`, which is the app's routine source refresh.
    // An Objective-C exception cannot be caught by Swift, so a `try`/`catch` around the call does
    // not help: the process is gone before any handler runs.
    //
    // Triggers that were ruled in from that report's evidence (validationCategory 3 = developer
    // signing; entitlements present in cloudkit-client.entitlements, which is what the app is
    // signed with):
    //   * a container identifier that does not exist, e.g. an AltStore build whose
    //     com.apple.developer.icloud-container-identifiers *array* was replaced during the manual
    //     Info.plist edit — the array is a set, and replacing it drops the Fediverse containers;
    //   * no iCloud account on the device (CKAccountStatusNoAccount), which is the common state
    //     on a sideloaded/TrollStore install.
    //
    // Therefore nothing in the app constructs a CKContainer without checking `isAvailable` first,
    // and `_fetchRecords` returns an empty result for the affected record type instead of
    // reaching a container that would throw. Source refresh keeps working; only the optional
    // Fediverse metadata is skipped. The check is idempotent and cheap (one dictionary read).
    static var isAvailable: Bool {
        // Belt and braces for entitlements delivered some other way than the provisioning
        // profile: if the running task has no iCloud entitlement at all, CloudKit cannot work and
        // constructing a container is exactly the call that throws.
        guard let task = ALTSecTaskCreateFromSelf(kCFAllocatorDefault) else { return false }
        defer { ALTSecTaskRelease(task) }

        var error: Unmanaged<CFError>?
        let value = ALTSecTaskCopyValueForEntitlement(
            task,
            "com.apple.developer.icloud-container-identifiers" as CFString,
            &error
        )
        error?.release()

        guard let identifiers = value as? [String], !identifiers.isEmpty else { return false }
        return identifiers.contains(Self.sourcesContainerIdentifier)
    }

    static let sourcesContainerIdentifier = "iCloud.io.altstore.AltStore.Sources"
    static let mastodonContainerIdentifier = "iCloud.io.altstore.AltStore.Mastodon"
}

extension iCloudAPI
{
    func fetchSource(id: String) async throws -> SourceRecord?
    {
        let predicate = NSPredicate(format: "%K == %@", #keyPath(SourceFields.sourceID), id)
        let query = CKQuery(recordType: SourceRecord.recordType, predicate: predicate)
        
        let results = try await self._fetchRecords(of: SourceRecord.self, query: query, container: .sources)
        return results.first
    }
    
    func fetchNewsItems(@AsyncManaged for source: Source) async throws -> [NewsItemRecord]
    {
        let sourceID = await $source.identifier
        
        let predicate = NSPredicate(format: "%K == %@", #keyPath(NewsItemFields.sourceID), sourceID)
        let sortDescriptor = NSSortDescriptor(keyPath: \NewsItemFields.date, ascending: false)
        
        let query = CKQuery(recordType: NewsItemRecord.recordType, predicate: predicate)
        query.sortDescriptors = [sortDescriptor]
        
        let results = try await self._fetchRecords(of: NewsItemRecord.self, query: query, container: .sources)
        return results
    }
    
    func fetchApps(@AsyncManaged for source: Source) async throws -> [AppRecord]
    {
        let sourceID = await $source.identifier
        
        let predicate = NSPredicate(format: "%K == %@", #keyPath(AppFields.sourceID), sourceID)
        let sortDescriptor = NSSortDescriptor(keyPath: \AppFields.date, ascending: false)
        
        let query = CKQuery(recordType: AppRecord.recordType, predicate: predicate)
        query.sortDescriptors = [sortDescriptor]
        
        let results = try await self._fetchRecords(of: AppRecord.self, query: query, container: .sources)
        return results
    }
    
    func fetchAppVersions(@AsyncManaged for source: Source) async throws -> [AppVersionRecord]
    {
        let sourceID = await $source.identifier
        
        let predicate = NSPredicate(format: "%K == %@", #keyPath(AppVersionFields.sourceID), sourceID)
        let sortDescriptor = NSSortDescriptor(keyPath: \AppVersionFields.date, ascending: false)
        
        let query = CKQuery(recordType: AppVersionRecord.recordType, predicate: predicate)
        query.sortDescriptors = [sortDescriptor]
        
        let results = try await self._fetchRecords(of: AppVersionRecord.self, query: query, container: .sources)
        return results
    }
}

extension iCloudAPI
{
    func fetchMastodonServer(domain: String) async throws -> ServerRecord?
    {
        let predicate = NSPredicate(format: "%K == %@", #keyPath(ServerFields.domain), domain.lowercased())
        let query = CKQuery(recordType: ServerRecord.recordType, predicate: predicate)
        
        let results = try await self._fetchRecords(of: ServerRecord.self, query: query, container: .mastodon)
        return results.first
    }
    
    func registerApp(id: String, clientID: String, clientSecret: String, domain: String) async throws -> ServerRecord
    {
        let record = CKRecord(recordType: ServerFields.recordType)
        record[#keyPath(ServerFields.domain)] = domain.lowercased()
        record[#keyPath(ServerFields.appID)] = id
        record[#keyPath(ServerFields.appClientID)] = clientID
        record[#keyPath(ServerFields.appClientSecret)] = clientSecret
        
        // `try` first: touching the container before this point is what used to abort the process.
        let mastodonContainer = try self.mastodonContainer
        let savedRecord = try await mastodonContainer.publicCloudDatabase.save(record)
        
        let serverRecord = ServerRecord(record: savedRecord)
        return serverRecord
    }
}

private extension iCloudAPI
{
    func _fetchRecords<Fields: CloudRecordFields>(of recordType: CloudRecord<Fields>.Type, query: CKQuery, container: Container) async throws -> [CloudRecord<Fields>]
    {
        var results: [(CKRecord.ID, Result<CKRecord, Error>)] = []
        var fetchCursor: CKQueryOperation.Cursor? = nil
        
        // Never touch a CKContainer whose identifier the running task cannot use: CloudKit
        // validates the container's context on first access and raises an Objective-C exception,
        // which Swift cannot catch. Returning an empty result keeps source refresh working; only
        // the optional Fediverse metadata is skipped (see `iCloudAPI.isAvailable`).
        guard Self.isAvailable else {
            Logger.main.info("Skipping \(Fields.recordType, privacy: .public) fetch: iCloud containers are not available to this build/account.")
            return []
        }

        // Written as a statement rather than a `switch` expression: `try` inside a switch
        // expression is legal but easy to get wrong, and this path is the one that must never
        // reach an unusable container.
        let resolvedContainer: CKContainer
        switch container {
        case .sources:
            resolvedContainer = try self.sourcesContainer
        case .mastodon:
            resolvedContainer = try self.mastodonContainer
        }
        let container = resolvedContainer
        
        repeat
        {
            let fetchResults: [(CKRecord.ID, Result<CKRecord, any Error>)]
            
            if let tempCursor = fetchCursor
            {
                let (results, cursor) = try await withCheckedThrowingContinuation { continuation in
                    container.publicCloudDatabase.fetch(withCursor: tempCursor) { result in
                        continuation.resume(with: result)
                    }
                }
                
                fetchResults = results
                fetchCursor = cursor
            }
            else
            {
                let (results, cursor) = try await withCheckedThrowingContinuation { continuation in
                    container.publicCloudDatabase.fetch(withQuery: query) { result in
                        continuation.resume(with: result)
                    }
                }
                
                fetchResults = results
                fetchCursor = cursor
            }
            
            for (recordID, result) in fetchResults
            {
                results.append((recordID, result))
            }
        } while (fetchCursor != nil);
        
        var records: [CloudRecord<Fields>] = []
        
        for (recordID, result) in results
        {
            do
            {
                let record = try result.get()
                
                let cloudRecord = CloudRecord<Fields>(record: record)
                records.append(cloudRecord)
            }
            catch
            {
                Logger.main.error("Failed to fetch \(Fields.recordType, privacy: .public) record \(recordID, privacy: .public): \(error.localizedDescription, privacy: .public)")
            }
        }
        
        return records
    }
}
