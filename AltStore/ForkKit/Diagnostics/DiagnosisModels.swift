//
//  DiagnosisModels.swift
//  AltStore (fork: embedded AltServer + diagnosis logging)
//
//  Platform-independent models for the diagnosis pipeline.
//  No UIKit / no Core Data / no AltSign here on purpose, so this file is
//  compiled by both the iOS app target and the SwiftPM test target that runs
//  on Linux (see Package.swift at the repository root).
//

import Foundation

public enum DiagnosisSeverity: String, Codable, CaseIterable, Sendable {
    case info
    case warning
    case error
    case critical

    public var sortWeight: Int {
        switch self {
        case .info: return 0
        case .warning: return 1
        case .error: return 2
        case .critical: return 3
        }
    }
}

/// Where in the install/refresh pipeline the failure happened.
/// The stage is what turns "an error" into "an error *at this step*", which is
/// the part the old Error Log never answered.
public enum DiagnosisStage: String, Codable, CaseIterable, Sendable {
    case environment
    case transport
    case anisette
    case authentication
    case download
    case verification
    case resigning
    case provisioningProfile
    case installation
    case selfInstallation
    case jit
    /// Opt-in ESign / ClearSword kernel privilege escalation (round 32). Kept as its
    /// own stage so a kernel-write failure is never grouped with ordinary JIT errors:
    /// the remediation for a probable panic ("reboot, re-verify offsets") is the
    /// opposite of the remediation for a JIT attach failure ("retry").
    case kernelExploit
    case sources
    case settings
    case database
    case unknown

    public var localizedTitle: String {
        switch self {
        case .environment: return "Environment / Entitlements"
        case .transport: return "Transport (server connection)"
        case .anisette: return "Anisette (device identity)"
        case .authentication: return "Apple ID Authentication"
        case .download: return "Download"
        case .verification: return "App Verification"
        case .resigning: return "Resigning"
        case .provisioningProfile: return "Provisioning Profiles"
        case .installation: return "Installation (installd)"
        case .selfInstallation: return "AltStore Self-Install"
        case .jit: return "JIT"
        case .kernelExploit: return "Kernel Exploit (privilege escalation)"
        case .sources: return "Sources"
        case .settings: return "Settings"
        case .database: return "Database"
        case .unknown: return "Unknown"
        }
    }
}

public struct DiagnosisEvidence: Codable, Equatable, Sendable {
    public var key: String
    public var value: String

    public init(key: String, value: String) {
        self.key = key
        self.value = value
    }
}

/// One link in the cause chain. The first cause in a report is the root cause.
public struct DiagnosisCause: Codable, Equatable, Sendable {
    public var id: String
    public var title: String
    public var explanation: String
    public var remediation: [String]
    public var severity: DiagnosisSeverity
    public var stage: DiagnosisStage
    public var isTransient: Bool

    public init(id: String,
                title: String,
                explanation: String,
                remediation: [String],
                severity: DiagnosisSeverity,
                stage: DiagnosisStage,
                isTransient: Bool = false) {
        self.id = id
        self.title = title
        self.explanation = explanation
        self.remediation = remediation
        self.severity = severity
        self.stage = stage
        self.isTransient = isTransient
    }
}

/// Flattened NSError chain entry (domain/code/description only).
public struct DiagnosisUnderlyingError: Codable, Equatable, Sendable {
    public var domain: String
    public var code: Int
    public var localizedDescription: String

    public init(domain: String, code: Int, localizedDescription: String) {
        self.domain = domain
        self.code = code
        self.localizedDescription = localizedDescription
    }
}

/// Everything the engine is allowed to look at when diagnosing a failure.
public struct FailureInput: Sendable {
    public var domain: String
    public var code: Int
    public var localizedDescription: String
    public var failureReason: String?
    public var underlyingErrors: [DiagnosisUnderlyingError]
    /// userInfo flattened to strings (already sanitized by the caller).
    public var userInfo: [String: String]
    public var stage: DiagnosisStage
    public var operation: String?
    public var appName: String?
    public var appBundleIdentifier: String?
    public var httpStatusCode: Int?
    /// Raw ALTServerError.Code when the domain is AltServerErrorDomain.
    public var serverErrorCode: Int?

    public init(domain: String,
                code: Int,
                localizedDescription: String,
                failureReason: String? = nil,
                underlyingErrors: [DiagnosisUnderlyingError] = [],
                userInfo: [String: String] = [:],
                stage: DiagnosisStage = .unknown,
                operation: String? = nil,
                appName: String? = nil,
                appBundleIdentifier: String? = nil,
                httpStatusCode: Int? = nil,
                serverErrorCode: Int? = nil) {
        self.domain = domain
        self.code = code
        self.localizedDescription = localizedDescription
        self.failureReason = failureReason
        self.underlyingErrors = underlyingErrors
        self.userInfo = userInfo
        self.stage = stage
        self.operation = operation
        self.appName = appName
        self.appBundleIdentifier = appBundleIdentifier
        self.httpStatusCode = httpStatusCode
        self.serverErrorCode = serverErrorCode
    }

    /// All userInfo values joined for cheap substring matching in rules.
    public var searchableText: String {
        var parts = [self.localizedDescription]
        if let failureReason { parts.append(failureReason) }
        parts.append(contentsOf: self.userInfo.values)
        parts.append(contentsOf: self.underlyingErrors.map { "\($0.domain) \($0.code) \($0.localizedDescription)" })
        return parts.joined(separator: " | ")
    }
}

public struct DiagnosisReport: Codable, Equatable, Identifiable, Sendable {
    public var id: UUID
    public var date: Date
    public var operation: String?
    public var appName: String?
    public var appBundleIdentifier: String?

    public var stage: DiagnosisStage
    public var domain: String
    public var code: Int
    public var ruleID: String

    /// One-line answer to "what actually broke?".
    public var summary: String
    public var rootCause: DiagnosisCause
    /// Secondary causes that make the root cause worse (e.g. entitlement missing *and* profile dir read-only).
    public var contributingCauses: [DiagnosisCause]
    public var evidence: [DiagnosisEvidence]

    public var rawDescription: String
    public var rawFailureReason: String?
    public var underlying: [DiagnosisUnderlyingError]

    public init(id: UUID = UUID(),
                date: Date = Date(),
                operation: String? = nil,
                appName: String? = nil,
                appBundleIdentifier: String? = nil,
                stage: DiagnosisStage,
                domain: String,
                code: Int,
                ruleID: String,
                summary: String,
                rootCause: DiagnosisCause,
                contributingCauses: [DiagnosisCause] = [],
                evidence: [DiagnosisEvidence] = [],
                rawDescription: String,
                rawFailureReason: String? = nil,
                underlying: [DiagnosisUnderlyingError] = []) {
        self.id = id
        self.date = date
        self.operation = operation
        self.appName = appName
        self.appBundleIdentifier = appBundleIdentifier
        self.stage = stage
        self.domain = domain
        self.code = code
        self.ruleID = ruleID
        self.summary = summary
        self.rootCause = rootCause
        self.contributingCauses = contributingCauses
        self.evidence = evidence
        self.rawDescription = rawDescription
        self.rawFailureReason = rawFailureReason
        self.underlying = underlying
    }

    public var severity: DiagnosisSeverity { self.rootCause.severity }

    /// Human-readable export used by "Copy" / "Export" in the diagnosis screen.
    public func textRepresentation() -> String {
        var lines: [String] = []
        lines.append("=== AltStore Diagnosis Report ===")
        lines.append("Date: \(ISO8601DateFormatter().string(from: self.date))")
        if let operation = self.operation { lines.append("Operation: \(operation)") }
        if let appBundleIdentifier = self.appBundleIdentifier {
            lines.append("App: \(self.appName ?? "unknown") (\(appBundleIdentifier))")
        }
        lines.append("Stage: \(self.stage.localizedTitle) [\(self.stage.rawValue)]")
        lines.append("Rule: \(self.ruleID)")
        lines.append("Error: \(self.domain) \(self.code)")
        lines.append("")
        lines.append("ROOT CAUSE: \(self.rootCause.title)")
        lines.append(self.rootCause.explanation)
        if !self.rootCause.remediation.isEmpty {
            lines.append("")
            lines.append("How to fix:")
            for (index, step) in self.rootCause.remediation.enumerated() {
                lines.append("  \(index + 1). \(step)")
            }
        }
        if !self.contributingCauses.isEmpty {
            lines.append("")
            lines.append("Contributing factors:")
            for cause in self.contributingCauses {
                lines.append("  - \(cause.title): \(cause.explanation)")
            }
        }
        if !self.evidence.isEmpty {
            lines.append("")
            lines.append("Evidence:")
            for item in self.evidence {
                lines.append("  - \(item.key): \(item.value)")
            }
        }
        lines.append("")
        lines.append("Original error: \(self.rawDescription)")
        if let reason = self.rawFailureReason, !reason.isEmpty {
            lines.append("Failure reason: \(reason)")
        }
        if !self.underlying.isEmpty {
            lines.append("Underlying errors:")
            for error in self.underlying {
                lines.append("  - \(error.domain) \(error.code): \(error.localizedDescription)")
            }
        }
        return lines.joined(separator: "\n")
    }
}
