//
//  DiagnosisEngine.swift
//  AltStore (fork: embedded AltServer + diagnosis logging)
//

import Foundation

public struct DiagnosisEngine: Sendable {
    public init() {}

    /// Builds a report from a raw failure. `evidence` and `contributingEnvironment`
    /// come from the caller (app adapter) so the engine stays deterministic and testable.
    public func diagnose(_ input: FailureInput,
                         evidence: [DiagnosisEvidence] = [],
                         environmentCauses: [DiagnosisCause] = []) -> DiagnosisReport {
        let resolution = DiagnosisRules.resolve(input)

        // Environment causes (missing entitlement, read-only profile dir, ...) are
        // appended after the resolved cause so the report reads "what broke" →
        // "what made it possible to break".
        var contributing = resolution.contributingCauses + environmentCauses

        // De-duplicate by cause id while preserving order.
        var seen = Set<String>()
        contributing = contributing.filter { cause in
            guard !seen.contains(cause.id) else { return false }
            seen.insert(cause.id)
            return true
        }

        let summary = Self.summary(for: resolution.rootCause, input: input)

        return DiagnosisReport(operation: input.operation,
                               appName: input.appName,
                               appBundleIdentifier: input.appBundleIdentifier,
                               stage: resolution.stageOverride ?? input.stage,
                               domain: input.domain,
                               code: input.code,
                               ruleID: resolution.ruleID,
                               summary: summary,
                               rootCause: resolution.rootCause,
                               contributingCauses: contributing,
                               evidence: evidence,
                               rawDescription: input.localizedDescription,
                               rawFailureReason: input.failureReason,
                               underlying: input.underlyingErrors)
    }

    static func summary(for cause: DiagnosisCause, input: FailureInput) -> String {
        var parts: [String] = []
        if let operation = input.operation, !operation.isEmpty {
            parts.append("\(operation.capitalized) failed")
        } else {
            parts.append("Failed")
        }
        if let bundleID = input.appBundleIdentifier, !bundleID.isEmpty {
            parts.append("for \(input.appName ?? bundleID)")
        }
        return parts.joined(separator: " ") + ": " + cause.title + " [\(cause.stage.rawValue)/\(input.domain) \(input.code)]"
    }
}
