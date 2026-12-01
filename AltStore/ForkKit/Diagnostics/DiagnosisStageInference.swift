//
//  Diagnostics/DiagnosisStageInference.swift
//  AltStore (fork: embedded AltServer + diagnosis logging)
//
//  When an error reaches AppManager the pipeline stage is not carried in the
//  NSError. Rather than guessing inside the UI, the stage is inferred here with
//  explicit, testable rules, and the caller may always override it.
//

import Foundation

public enum DiagnosisStageInference {
    public static func infer(from domain: String, code: Int, text: String) -> DiagnosisStage {
        let lowered = text.lowercased()

        // Kernel-escalation errors MUST be classified before anything else: their text
        // contains "sandbox", "entitlement" and "signature", which the rules below would
        // otherwise file as environment / resigning. The remediation differs completely.
        if domain == DiagnosisRules.kernelExploitErrorDomain
            || lowered.contains(DiagnosisRules.kernelExploitErrorDomain.lowercased())
            || lowered.contains("kexp.") {
            return .kernelExploit
        }

        // Installation-layer errors carry their own domain.
        if domain == DiagnosisRules.miInstallerErrorDomain || domain == DiagnosisRules.ixErrorDomain {
            return .installation
        }
        if domain == DiagnosisRules.osStatusErrorDomain && code == -4 {
            return .installation
        }

        if lowered.contains("provision") || lowered.contains("profile") {
            return .provisioningProfile
        }
        if lowered.contains("anisette") || lowered.contains("adi.pb") || lowered.contains("machineid") {
            return .anisette
        }
        if lowered.contains("sign in") || lowered.contains("apple id") || lowered.contains("authenticat")
            || lowered.contains("401") || lowered.contains("403") || lowered.contains("2fa") {
            return .authentication
        }
        if lowered.contains("resign") || lowered.contains("signature") || lowered.contains("certificate") {
            return .resigning
        }
        if lowered.contains("download") || lowered.contains("http") {
            return .download
        }
        if domain == DiagnosisRules.urlErrorDomain {
            return .authentication
        }
        if lowered.contains("verify") || lowered.contains("ipa") {
            return .verification
        }
        if lowered.contains("database") || lowered.contains("core data") || lowered.contains("sqlite") {
            return .database
        }
        if domain == DiagnosisRules.cocoaErrorDomain && (code == 4097 || code == 4099) {
            return .transport
        }
        if lowered.contains("permission") || lowered.contains("entitlement") || lowered.contains("sandbox") {
            return .environment
        }

        return .unknown
    }
}
