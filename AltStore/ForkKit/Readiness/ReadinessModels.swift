//
//  Readiness/ReadinessModels.swift
//  AltStore (fork: embedded AltServer)
//
//  "Is everything this build needs actually available right now?" — modelled as
//  data so the Settings status screen and the unit tests share one source of
//  truth instead of the UI guessing.
//

import Foundation

public enum ReadinessStatus: String, Codable, CaseIterable, Sendable {
    case ready
    case warning
    case blocked
    case unknown

    public var sortWeight: Int {
        switch self {
        case .blocked: return 3
        case .warning: return 2
        case .unknown: return 1
        case .ready: return 0
        }
    }

    public var localizedTitle: String {
        switch self {
        case .ready: return "Ready"
        case .warning: return "Needs attention"
        case .blocked: return "Blocked"
        case .unknown: return "Unknown"
        }
    }
}

public enum ReadinessCategory: String, Codable, CaseIterable, Sendable {
    case server
    case permissions
    case installation
    case anisette
    case signing
    case account
    case storage
    case runtime
    /// Round 26: what the kernel side can and cannot do on this device (CVE-2025-43520), and
    /// whether the sandbox was actually measured as escaped. Sits after `.runtime` because it
    /// qualifies everything above it.
    case kernel

    public var localizedTitle: String {
        switch self {
        case .server: return "Embedded Server"
        case .permissions: return "Entitlements"
        case .installation: return "Installation"
        case .anisette: return "Anisette"
        case .signing: return "Signing"
        case .account: return "Account"
        case .storage: return "Storage"
        case .runtime: return "Runtime"
        case .kernel: return "Kernel & Sandbox"
        }
    }

    /// Display order in Settings → Server Status.
    public var order: Int {
        switch self {
        case .server: return 0
        case .permissions: return 1
        case .installation: return 2
        case .anisette: return 3
        case .signing: return 4
        case .account: return 5
        case .storage: return 6
        case .runtime: return 7
        case .kernel: return 8
        }
    }
}

public struct ReadinessItem: Codable, Equatable, Sendable, Identifiable {
    public var id: String
    public var title: String
    public var category: ReadinessCategory
    public var status: ReadinessStatus
    public var detail: String
    public var remediation: [String]

    public init(id: String,
                title: String,
                category: ReadinessCategory,
                status: ReadinessStatus,
                detail: String,
                remediation: [String] = []) {
        self.id = id
        self.title = title
        self.category = category
        self.status = status
        self.detail = detail
        self.remediation = remediation
    }
}

public struct ReadinessReport: Codable, Equatable, Sendable {
    public var generatedAt: Date
    public var items: [ReadinessItem]

    public init(generatedAt: Date = Date(), items: [ReadinessItem]) {
        self.generatedAt = generatedAt
        self.items = items
    }

    /// Blocked > warning > unknown > ready.
    public var overall: ReadinessStatus {
        self.items.map { $0.status }.max(by: { $0.sortWeight < $1.sortWeight }) ?? .unknown
    }

    public var blockedItems: [ReadinessItem] { self.items.filter { $0.status == .blocked } }
    public var warningItems: [ReadinessItem] { self.items.filter { $0.status == .warning } }

    /// One-line answer shown under the Settings header card.
    public var headline: String {
        switch self.overall {
        case .ready:
            return "Embedded server is ready: installs run on-device."
        case .warning:
            let names = self.warningItems.map { $0.title }.joined(separator: ", ")
            return "Working, but check: \(names)"
        case .blocked:
            let names = self.blockedItems.map { $0.title }.joined(separator: ", ")
            return "Blocked: \(names)"
        case .unknown:
            return "Status unknown — run the self-test."
        }
    }

    public func items(in category: ReadinessCategory) -> [ReadinessItem] {
        self.items.filter { $0.category == category }
    }

    public var categories: [ReadinessCategory] {
        ReadinessCategory.allCases
            .filter { category in self.items.contains(where: { $0.category == category }) }
            .sorted { $0.order < $1.order }
    }
}
