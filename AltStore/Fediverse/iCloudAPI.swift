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

/// Fediverse metadata is unavailable because this build may not construct a CloudKit
/// container. Thrown as a normal Swift error so callers' `do/catch` works — unlike the
/// Objective-C exception CKContainer itself raises, which cannot be caught in Swift.
enum iCloudAPIError: LocalizedError
{
    case containerUnavailable(identifier: String, verdict: CloudKitContainerVerdict)
    case containerThrew(identifier: String, name: String, reason: String)

    var errorDescription: String? {
        switch self {
        case .containerUnavailable(let identifier, let verdict):
            return CloudKitAvailability.cause(for: verdict, containerIdentifier: identifier).title
        case .containerThrew(let identifier, let name, let reason):
            return "CloudKit refused container \(identifier): \(name) — \(reason)"
        }
    }
}

final class iCloudAPI
{
    static let shared = iCloudAPI()

    static let sourcesContainerIdentifier = "iCloud.io.altstore.AltStore.Sources"
    static let mastodonContainerIdentifier = "iCloud.io.altstore.AltStore.Mastodon"

    /// Containers are resolved lazily and may be absent. They used to be *stored
    /// properties*, which ran `CKContainer(identifier:)` inside this type's
    /// `dispatch_once`. Without the iCloud entitlements that raises an uncatchable
    /// Objective-C exception and aborts the app — see CloudKitAvailability.swift for the
    /// crash this replaces. The initializer must never touch CloudKit.
    private var resolvedContainers: [String: CKContainer] = [:]
    private let containerLock = NSLock()

    /// Reported once per container per launch, so a source refresh does not spam the log.
    private var reportedVerdicts: Set<String> = []

    private init()
    {
    }

    /// Returns a usable container, or throws a Swift error the caller can handle.
    ///
    /// Two layers, in this order:
    ///  1. entitlement gate — never call CKContainer when it is not permitted. This is the
    ///     only protection on OS versions where CloudKit traps instead of throwing.
    ///  2. ObjC @try/@catch — for versions where it throws, and for any other refusal.
    func container(_ which: Container) throws -> CKContainer
    {
        self.containerLock.lock()
        defer { self.containerLock.unlock() }

        if let cached = self.resolvedContainers[which.identifier] { return cached }

        let identifier = which.identifier
        let input = CloudKitAvailabilityInput(containerIdentifier: identifier,
                                              entitledContainerIdentifiers: EntitlementReader.icloudContainerIdentifiers,
                                              icloudServices: EntitlementReader.icloudServices)
        let verdict = CloudKitAvailability.verdict(for: input)

        guard verdict.isAvailable else
        {
            self.reportUnavailableIfNeeded(which, input: input, verdict: verdict)
            throw iCloudAPIError.containerUnavailable(identifier: identifier, verdict: verdict)
        }

        // `catching`, not `catchingBlock`: the ObjC selector is pinned with
        // NS_SWIFT_NAME(catching(_:)) because the importer prunes the redundant "Block".
        let guarded = ALTObjCExceptionGuard.catching { CKContainer(identifier: identifier) }

        if guarded.didThrow
        {
            let name = guarded.exceptionName ?? "UnknownObjCException"
            let reason = guarded.exceptionReason ?? "no reason reported"
            self.reportThrowIfNeeded(which, identifier: identifier, name: name, reason: reason)
            throw iCloudAPIError.containerThrew(identifier: identifier, name: name, reason: reason)
        }

        guard let container = guarded.value as? CKContainer else
        {
            self.reportThrowIfNeeded(which, identifier: identifier, name: "CKContainerNil", reason: "CKContainer returned no object.")
            throw iCloudAPIError.containerThrew(identifier: identifier, name: "CKContainerNil", reason: "CKContainer returned no object.")
        }

        self.resolvedContainers[which.identifier] = container
        return container
    }

    private func reportUnavailableIfNeeded(_ which: Container,
                                           input: CloudKitAvailabilityInput,
                                           verdict: CloudKitContainerVerdict)
    {
        guard !self.reportedVerdicts.contains(which.identifier) else { return }
        self.reportedVerdicts.insert(which.identifier)

        let cause = CloudKitAvailability.cause(for: verdict, containerIdentifier: input.containerIdentifier)
        DiagnosisRecorder.shared.recordEvent(cause.title,
                                             stage: .environment,
                                             evidence: CloudKitAvailability.evidence(for: input, verdict: verdict))
    }

    private func reportThrowIfNeeded(_ which: Container, identifier: String, name: String, reason: String)
    {
        guard !self.reportedVerdicts.contains(which.identifier) else { return }
        self.reportedVerdicts.insert(which.identifier)

        DiagnosisRecorder.shared.recordEvent("CloudKit refused container \(identifier): \(name) — \(reason)",
                                             stage: .environment,
                                             evidence: [DiagnosisEvidence(key: "cloudkit.container", value: identifier),
                                                        DiagnosisEvidence(key: "cloudkit.exception", value: name),
                                                        DiagnosisEvidence(key: "cloudkit.reason", value: reason)])
    }
}

extension iCloudAPI.Container
{
    var identifier: String {
        switch self {
        case .sources: return iCloudAPI.sourcesContainerIdentifier
        case .mastodon: return iCloudAPI.mastodonContainerIdentifier
        }
    }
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
        
        let savedRecord = try await self.container(.mastodon).publicCloudDatabase.save(record)
        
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
        
        // Resolved through the entitlement gate + ObjC guard; throws a Swift error the
        // caller can handle instead of aborting the process.
        let ckContainer = try self.container(container)
        
        repeat
        {
            let fetchResults: [(CKRecord.ID, Result<CKRecord, any Error>)]
            
            if let tempCursor = fetchCursor
            {
                let (results, cursor) = try await withCheckedThrowingContinuation { continuation in
                    ckContainer.publicCloudDatabase.fetch(withCursor: tempCursor) { result in
                        continuation.resume(with: result)
                    }
                }
                
                fetchResults = results
                fetchCursor = cursor
            }
            else
            {
                let (results, cursor) = try await withCheckedThrowingContinuation { continuation in
                    ckContainer.publicCloudDatabase.fetch(withQuery: query) { result in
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
