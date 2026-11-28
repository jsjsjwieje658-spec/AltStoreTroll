//
//  DiagnosisRedactor.swift
//  AltStore (fork: embedded AltServer + diagnosis logging)
//
//  Anisette data is authentication material: X-Apple-I-MD / -MD-M / -MD-LU,
//  adi.pb, DSID, and Apple ID passwords must never reach the diagnosis log.
//  Rules are key-based so values are masked before they are ever written.
//

import Foundation

public enum DiagnosisRedactor {
    /// Keys containing any of these fragments are masked entirely.
    public static let sensitiveKeyFragments: [String] = [
        "x-apple-i-md",
        "adi",
        "password",
        "secret",
        "token",
        "authorization",
        "cookie",
        "dsid",
        "x-mme-device-id",
        "machineid",
        "oneTimePassword".lowercased(),
        "localuserid",
        "anisette"
    ]

    /// …but *which* anisette source produced the headers is metadata, not material, and it is
    /// the only evidence that identifies the -80046 class of failure. Masking `anisette.*`
    /// wholesale is why the on-device report showed `<redacted>` where the provider and the
    /// platform should have been, leaving the export impossible to act on. These fragments
    /// are therefore checked *before* the blocklist.
    public static let metadataKeyFragments: [String] = [
        "anisette.platform",
        "anisette.adiplatform",
        "anisette.clientmodel",
        "anisette.providerhost",
        "anisette.provider",
        "anisette.previousprovider",
        "anisette.providers",
        "anisette.step",
        "anisette.result",
        "anisette.authkitrejected",
        "anisette.fallbackprovisioned",
        "anisette.retriedwithmacadi"
    ]

    public static let mask = "<redacted>"

    public static func redact(key: String, value: String) -> String {
        let lowered = key.lowercased()
        for fragment in metadataKeyFragments where lowered.contains(fragment) {
            return truncate(value)
        }
        for fragment in sensitiveKeyFragments where lowered.contains(fragment) {
            return mask
        }
        return truncate(value)
    }

    public static func redact(userInfo: [String: Any]) -> [String: String] {
        var result: [String: String] = [:]
        for (key, value) in userInfo {
            result[key] = redact(key: key, value: Self.describe(value))
        }
        return result
    }

    public static func redact(evidence: [DiagnosisEvidence]) -> [DiagnosisEvidence] {
        evidence.map { DiagnosisEvidence(key: $0.key, value: redact(key: $0.key, value: $0.value)) }
    }

    /// Redacts a report in place (used right before persisting / exporting).
    public static func redact(_ report: DiagnosisReport) -> DiagnosisReport {
        var report = report
        report.evidence = redact(evidence: report.evidence)
        return report
    }

    static func describe(_ value: Any) -> String {
        switch value {
        case let string as String: return string
        case let number as NSNumber: return number.stringValue
        case let url as URL: return url.absoluteString
        case let error as NSError: return "\(error.domain) \(error.code): \(error.localizedDescription)"
        case let array as [Any]: return array.map { Self.describe($0) }.joined(separator: ", ")
        case let dictionary as [String: Any]:
            return dictionary.map { "\($0.key)=\(Self.describe($0.value))" }.sorted().joined(separator: ", ")
        default: return String(describing: value)
        }
    }

    /// Keeps logs bounded but preserves the beginning (which carries the cause).
    public static func truncate(_ value: String, limit: Int = 2048) -> String {
        guard value.count > limit else { return value }
        let endIndex = value.index(value.startIndex, offsetBy: limit)
        return String(value[value.startIndex..<endIndex]) + "…[truncated \(value.count - limit) chars]"
    }
}
