//
//  CloudKitAvailabilityTests.swift
//  ForkKit tests — pins the gate that prevents the round-33 launch crash.
//
//  The crash: `iCloudAPI.shared` built CKContainer objects as stored properties, so the
//  first touch ran CloudKit inside a dispatch_once. On a re-signed sideload without the
//  iCloud entitlements that raises an uncatchable ObjC exception → std::terminate →
//  SIGABRT, ~2 s after launch (AltStore-2026-12-02-115855.ips).
//
//  These tests pin the decision that must happen BEFORE any CKContainer is constructed.
//

import XCTest
@testable import AltStoreForkKit

final class CloudKitAvailabilityTests: XCTestCase {

    private let sourcesID = "iCloud.io.altstore.AltStore.Sources"
    private let mastodonID = "iCloud.io.altstore.AltStore.Mastodon"

    private func entitled(_ identifier: String) -> CloudKitAvailabilityInput {
        CloudKitAvailabilityInput(containerIdentifier: identifier,
                                  entitledContainerIdentifiers: [sourcesID, mastodonID],
                                  icloudServices: ["CloudKit"])
    }

    // MARK: The crash scenario

    func testReSignedSideloadWithoutEntitlementsIsRefused() {
        // Exactly the crashing build: team SXZRE8S42M, no iCloud capability.
        let input = CloudKitAvailabilityInput(containerIdentifier: sourcesID,
                                              entitledContainerIdentifiers: [],
                                              icloudServices: [])
        let verdict = CloudKitAvailability.verdict(for: input)
        XCTAssertFalse(verdict.isAvailable)
        XCTAssertEqual(verdict, .missingCloudKitService)
        XCTAssertTrue(verdict.isDefinite)
    }

    func testMissingCloudKitServiceIsRefusedEvenWithContainersListed() {
        // The jianshu report: containers present, icloud-services absent → CKException.
        let input = CloudKitAvailabilityInput(containerIdentifier: sourcesID,
                                              entitledContainerIdentifiers: [sourcesID],
                                              icloudServices: [])
        XCTAssertEqual(CloudKitAvailability.verdict(for: input), .missingCloudKitService)
    }

    func testContainerNotListedIsRefused() {
        let input = CloudKitAvailabilityInput(containerIdentifier: mastodonID,
                                              entitledContainerIdentifiers: [sourcesID],
                                              icloudServices: ["CloudKit"])
        XCTAssertEqual(CloudKitAvailability.verdict(for: input), .containerNotEntitled)
        XCTAssertTrue(CloudKitAvailability.verdict(for: input).isDefinite)
    }

    func testOtherServicesDoNotImplyCloudKit() {
        let input = CloudKitAvailabilityInput(containerIdentifier: sourcesID,
                                              entitledContainerIdentifiers: [sourcesID],
                                              icloudServices: ["KeyValueStorage", "CloudDocuments"])
        XCTAssertEqual(CloudKitAvailability.verdict(for: input), .missingCloudKitService)
    }

    // MARK: Fail closed when unknown

    func testUnreadableEntitlementsFailClosedButAreNotCalledDefinite() {
        let bothNil = CloudKitAvailabilityInput(containerIdentifier: sourcesID,
                                                entitledContainerIdentifiers: nil,
                                                icloudServices: nil)
        XCTAssertEqual(CloudKitAvailability.verdict(for: bothNil), .entitlementsUnreadable)
        XCTAssertFalse(CloudKitAvailability.verdict(for: bothNil).isAvailable)
        // Must not claim a measured absence when nothing could be read.
        XCTAssertFalse(CloudKitAvailability.verdict(for: bothNil).isDefinite)

        let servicesOnly = CloudKitAvailabilityInput(containerIdentifier: sourcesID,
                                                     entitledContainerIdentifiers: nil,
                                                     icloudServices: ["CloudKit"])
        XCTAssertEqual(CloudKitAvailability.verdict(for: servicesOnly), .entitlementsUnreadable)

        let containersOnly = CloudKitAvailabilityInput(containerIdentifier: sourcesID,
                                                       entitledContainerIdentifiers: [sourcesID],
                                                       icloudServices: nil)
        XCTAssertEqual(CloudKitAvailability.verdict(for: containersOnly), .entitlementsUnreadable)
    }

    func testNilIsDifferentFromEmptyList() {
        let unreadable = CloudKitAvailabilityInput(containerIdentifier: sourcesID,
                                                   entitledContainerIdentifiers: nil,
                                                   icloudServices: nil)
        let empty = CloudKitAvailabilityInput(containerIdentifier: sourcesID,
                                              entitledContainerIdentifiers: [],
                                              icloudServices: [])
        XCTAssertNotEqual(CloudKitAvailability.verdict(for: unreadable),
                          CloudKitAvailability.verdict(for: empty))
    }

    func testEmptyIdentifierIsNeverAvailable() {
        let input = CloudKitAvailabilityInput(containerIdentifier: "",
                                              entitledContainerIdentifiers: [""],
                                              icloudServices: ["CloudKit"])
        XCTAssertEqual(CloudKitAvailability.verdict(for: input), .containerNotEntitled)
    }

    // MARK: The happy path must stay working

    func testProperlySignedBuildIsAvailable() {
        XCTAssertEqual(CloudKitAvailability.verdict(for: entitled(sourcesID)), .available)
        XCTAssertEqual(CloudKitAvailability.verdict(for: entitled(mastodonID)), .available)
        XCTAssertTrue(CloudKitAvailability.verdict(for: entitled(sourcesID)).isAvailable)
    }

    func testIdentifierMatchingIsExactNotPrefix() {
        let input = CloudKitAvailabilityInput(containerIdentifier: sourcesID,
                                              entitledContainerIdentifiers: [sourcesID + ".Extra"],
                                              icloudServices: ["CloudKit"])
        XCTAssertEqual(CloudKitAvailability.verdict(for: input), .containerNotEntitled)
    }

    // MARK: Plist shape tolerance

    func testStringArrayAcceptsTheShapesSecTaskReturns() {
        XCTAssertEqual(CloudKitAvailability.stringArray(["CloudKit"]), ["CloudKit"])
        XCTAssertEqual(CloudKitAvailability.stringArray(["CloudKit", 3] as [Any]), ["CloudKit"])
        // A single string instead of an array must not be read as "absent".
        XCTAssertEqual(CloudKitAvailability.stringArray("CloudKit"), ["CloudKit"])
        XCTAssertEqual(CloudKitAvailability.stringArray([String]()), [])
        XCTAssertNil(CloudKitAvailability.stringArray(nil))
        XCTAssertNil(CloudKitAvailability.stringArray(42))
    }

    // MARK: Diagnosis output

    func testEveryVerdictProducesAnActionableCause() {
        for verdict in CloudKitContainerVerdict.allCases {
            let cause = CloudKitAvailability.cause(for: verdict, containerIdentifier: sourcesID)
            XCTAssertEqual(cause.id, "cloudkit." + verdict.rawValue)
            XCTAssertEqual(cause.stage, .environment)
            XCTAssertFalse(cause.title.isEmpty)
            XCTAssertFalse(cause.explanation.isEmpty)
            XCTAssertFalse(cause.isTransient)

            if verdict.isAvailable {
                XCTAssertEqual(cause.severity, .info)
            } else {
                XCTAssertEqual(cause.severity, .warning, "Fediverse being off must not look like an install failure")
                XCTAssertFalse(cause.remediation.isEmpty)
                XCTAssertTrue(cause.remediation.contains { $0.contains("not an installation failure") })
            }
        }
    }

    func testEvidenceDistinguishesUnreadableFromEmpty() {
        let unreadable = CloudKitAvailabilityInput(containerIdentifier: sourcesID,
                                                   entitledContainerIdentifiers: nil,
                                                   icloudServices: nil)
        let evidence = CloudKitAvailability.evidence(for: unreadable, verdict: .entitlementsUnreadable)
        XCTAssertEqual(evidence.first { $0.key == "cloudkit.services" }?.value, "<unreadable>")
        XCTAssertEqual(evidence.first { $0.key == "cloudkit.containers" }?.value, "<unreadable>")
        XCTAssertEqual(evidence.first { $0.key == "cloudkit.container" }?.value, sourcesID)
        XCTAssertEqual(evidence.first { $0.key == "cloudkit.verdict" }?.value, "entitlementsUnreadable")

        let empty = CloudKitAvailabilityInput(containerIdentifier: sourcesID,
                                              entitledContainerIdentifiers: [],
                                              icloudServices: [])
        let emptyEvidence = CloudKitAvailability.evidence(for: empty, verdict: .missingCloudKitService)
        XCTAssertEqual(emptyEvidence.first { $0.key == "cloudkit.services" }?.value, "")
    }

    func testEntitlementKeyConstantsMatchAppleSpelling() {
        XCTAssertEqual(CloudKitAvailability.containerIdentifiersKey, "com.apple.developer.icloud-container-identifiers")
        XCTAssertEqual(CloudKitAvailability.servicesKey, "com.apple.developer.icloud-services")
        XCTAssertEqual(ReadinessEntitlements.icloudContainerIdentifiers, CloudKitAvailability.containerIdentifiersKey)
        XCTAssertEqual(ReadinessEntitlements.icloudServices, CloudKitAvailability.servicesKey)
    }

    /// The identifiers the app actually uses must be the ones the entitlements files list,
    /// otherwise a correctly signed build would still be refused.
    func testIdentifiersMatchTheEntitlementsFiles() throws {
        let root = URL(fileURLWithPath: #filePath)
            .deletingLastPathComponent()  // ForkKitTests
            .deletingLastPathComponent()  // Tests
            .deletingLastPathComponent()  // repo root

        for name in ["AltStore.entitlements", "AltStore-TrollStore.entitlements"] {
            let url = root.appendingPathComponent("AltStore").appendingPathComponent(name)
            let data = try Data(contentsOf: url)
            let plist = try XCTUnwrap(PropertyListSerialization.propertyList(from: data, format: nil) as? [String: Any])
            let identifiers = try XCTUnwrap(CloudKitAvailability.stringArray(plist[CloudKitAvailability.containerIdentifiersKey]))
            XCTAssertTrue(identifiers.contains(sourcesID), "\(name) must entitle \(sourcesID)")
            XCTAssertTrue(identifiers.contains(mastodonID), "\(name) must entitle \(mastodonID)")

            let services = try XCTUnwrap(CloudKitAvailability.stringArray(plist[CloudKitAvailability.servicesKey]))
            XCTAssertTrue(services.contains("CloudKit"), "\(name) must enable CloudKit")
        }
    }
}
