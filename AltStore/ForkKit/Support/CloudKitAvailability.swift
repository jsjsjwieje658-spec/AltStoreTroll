//
//  CloudKitAvailability.swift
//  ForkKit — decides whether a CloudKit container may be constructed at all.
//  Round 33 (launch-crash fix).
//
//  The crash this prevents
//  -----------------------
//  AltStore-2026-12-02-115855.ips: iPhone10,5 / iOS 16.7.16, AltStore 2.3.12 (101),
//  signed by team SXZRE8S42M (a re-signed sideload, not TrollStore). SIGABRT 2.1 s
//  after launch. The faulting thread:
//
//      abort ← std::terminate ← _objc_terminate ← _dispatch_once_callout
//            ← CloudKit (4 frames)
//            ← "one-time initialization function for shared"
//            ← closure #1 … FetchSourceOperation.updateFediverseMetadata
//
//  and three sibling threads parked in `_dispatch_once_wait` on closures #2/#3/#4 —
//  exactly the four `async let` child tasks in that method, all touching the same
//  `iCloudAPI.shared`.
//
//  `iCloudAPI` used to build its containers as *stored properties*:
//
//      static let shared = iCloudAPI()
//      private let sourcesContainer = CKContainer(identifier: "iCloud.io.altstore.…")
//
//  so the very first touch ran CKContainer inside a dispatch_once. Constructing a
//  CKContainer without the iCloud entitlements raises an **Objective-C exception**,
//  which Swift's do/catch cannot catch; inside a dispatch_once it goes straight to
//  std::terminate → abort. The `do { … } catch` in updateFediverseMetadata never had
//  a chance to run.
//
//  Confirmed independently:
//   * jianshu.com/p/72d1b39c6b62 — sideloaded IPA, "uncaught exception 'CKException',
//     reason: 'The application is missing required entitlement
//     com.apple.developer.icloud-services'", from containerWithIdentifier:.
//   * github.com/doublegate/RustyNES/pull/578 — "Without the container entitlement,
//     CKContainer.default() throws an uncatchable CKException, and
//     CKContainer(identifier:) traps too (measured)."
//   * github.com/shivams07/nomi-ios/pull/65 — "Constructing a CKContainer in a process
//     without the iCloud entitlement raises an uncatchable ObjC exception."
//
//  Why the decision lives here
//  ---------------------------
//  The second source measured a hard `brk` trap on a newer OS, which an ObjC
//  @try/@catch cannot intercept either. So the *only* portable protection is to never
//  call CKContainer when the entitlement is absent. That decision is pure logic, so it
//  is unit tested on Linux; the ObjC guard is a second layer for the versions that
//  throw rather than trap.
//
//  FAIL CLOSED: when entitlements cannot be read, the answer is "unavailable". Losing
//  Fediverse metadata is cosmetic; losing the whole app at launch is not.
//

import Foundation

public enum CloudKitContainerVerdict: String, Codable, CaseIterable, Sendable {
    /// The build carries both the CloudKit service and this exact container.
    case available
    /// `com.apple.developer.icloud-services` is missing or does not list CloudKit.
    case missingCloudKitService
    /// The container identifier is not in `icloud-container-identifiers`.
    case containerNotEntitled
    /// The entitlements could not be read at all, so nothing may be assumed.
    case entitlementsUnreadable

    public var isAvailable: Bool { self == .available }

    /// True when the answer came from a definite absence rather than an inability to
    /// read. The diagnosis wording differs: "your build lacks X" vs "X is unknown".
    public var isDefinite: Bool {
        switch self {
        case .missingCloudKitService, .containerNotEntitled: return true
        case .available, .entitlementsUnreadable: return false
        }
    }
}

public struct CloudKitAvailabilityInput: Equatable, Sendable {
    public var containerIdentifier: String
    /// nil means "could not read", which is NOT the same as "read an empty list".
    public var entitledContainerIdentifiers: [String]?
    public var icloudServices: [String]?

    public init(containerIdentifier: String,
                entitledContainerIdentifiers: [String]?,
                icloudServices: [String]?) {
        self.containerIdentifier = containerIdentifier
        self.entitledContainerIdentifiers = entitledContainerIdentifiers
        self.icloudServices = icloudServices
    }
}

public enum CloudKitAvailability {

    /// Both entitlement keys CloudKit needs. Kept here so the app adapter and the tests
    /// use one spelling.
    public static let containerIdentifiersKey = "com.apple.developer.icloud-container-identifiers"
    public static let servicesKey = "com.apple.developer.icloud-services"
    public static let cloudKitServiceName = "CloudKit"

    public static func verdict(for input: CloudKitAvailabilityInput) -> CloudKitContainerVerdict {
        // An empty identifier can never be entitled, and CKContainer rejects it outright.
        guard !input.containerIdentifier.isEmpty else { return .containerNotEntitled }

        // Unreadable entitlements: refuse rather than guess.
        guard let services = input.icloudServices,
              let identifiers = input.entitledContainerIdentifiers else {
            return .entitlementsUnreadable
        }

        guard services.contains(cloudKitServiceName) else { return .missingCloudKitService }
        guard identifiers.contains(input.containerIdentifier) else { return .containerNotEntitled }

        return .available
    }

    /// Convenience for the two arrays as they come out of a plist / SecTask, where a
    /// missing key, a wrong type, or a single string are all possible.
    public static func stringArray(_ value: Any?) -> [String]? {
        switch value {
        case let array as [String]: return array
        case let array as [Any]: return array.compactMap { $0 as? String }
        case let string as String: return [string]
        case .none: return nil
        default: return nil
        }
    }

    /// The diagnosis cause for a refusal, so the log says *why* Fediverse is off instead
    /// of silently doing nothing.
    public static func cause(for verdict: CloudKitContainerVerdict, containerIdentifier: String) -> DiagnosisCause {
        let explanation: String
        let title: String
        var remediation: [String]

        switch verdict {
        case .available:
            title = "CloudKit container is available"
            explanation = "This build is signed with the CloudKit service and the container \(containerIdentifier), so Fediverse metadata can be fetched."
            remediation = []
        case .missingCloudKitService:
            title = "Fediverse is unavailable: this build has no CloudKit entitlement"
            explanation = "The running binary does not carry \(servicesKey) listing CloudKit. Constructing a CKContainer in that state raises an Objective-C exception that Swift cannot catch, which terminates the app. AltStore therefore skips Fediverse metadata entirely. Installing and refreshing apps are unaffected."
            remediation = [
                "No action is needed to install or refresh apps.",
                "Fediverse (Mastodon/Bluesky) metadata requires a build signed with the iCloud/CloudKit capability for \(containerIdentifier).",
                "A re-signed sideload using another team's profile cannot carry AltStore's iCloud containers."
            ]
        case .containerNotEntitled:
            title = "Fediverse is unavailable: container not in this build's entitlements"
            explanation = "\(containerIdentifier) is not listed in \(containerIdentifiersKey). CloudKit refuses to construct a container the binary is not entitled to, and it reports that refusal as an uncatchable Objective-C exception. AltStore skips Fediverse metadata instead of crashing."
            remediation = [
                "No action is needed to install or refresh apps.",
                "To enable Fediverse, sign with a profile whose iCloud containers include \(containerIdentifier)."
            ]
        case .entitlementsUnreadable:
            title = "Fediverse is unavailable: entitlements could not be read"
            explanation = "AltStore could not read this process's entitlements, so it cannot prove the CloudKit container \(containerIdentifier) is permitted. It refuses to construct the container, because guessing wrong terminates the app at launch. This is a deliberate fail-closed choice, not a measured absence."
            remediation = [
                "No action is needed to install or refresh apps.",
                "If Fediverse is expected to work on this build, export the diagnosis log: it records which entitlement keys were readable."
            ]
        }

        if verdict != .available {
            remediation.append("This is not an installation failure; the app keeps working without Fediverse metadata.")
        }

        return DiagnosisCause(id: "cloudkit." + verdict.rawValue,
                              title: title,
                              explanation: explanation,
                              remediation: remediation,
                              severity: verdict == .available ? .info : .warning,
                              stage: .environment,
                              isTransient: false)
    }

    /// Evidence for the diagnosis report. Records what was actually seen, including
    /// "unreadable", so a future report can distinguish the two refusals.
    public static func evidence(for input: CloudKitAvailabilityInput,
                                verdict: CloudKitContainerVerdict) -> [DiagnosisEvidence] {
        [
            DiagnosisEvidence(key: "cloudkit.container", value: input.containerIdentifier),
            DiagnosisEvidence(key: "cloudkit.verdict", value: verdict.rawValue),
            DiagnosisEvidence(key: "cloudkit.services",
                              value: input.icloudServices?.joined(separator: ",") ?? "<unreadable>"),
            DiagnosisEvidence(key: "cloudkit.containers",
                              value: input.entitledContainerIdentifiers?.joined(separator: ",") ?? "<unreadable>")
        ]
    }
}
