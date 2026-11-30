//
//  SigningCertificateExporter.swift
//  AltStore
//
//  Round 14 / task 4: "Import certificate from AltStore" in LiveContainer does nothing,
//  because nothing in this fork has ever written a certificate anywhere LiveContainer looks.
//
//  Where LiveContainer looks (read from LiveContainer@main, not guessed)
//  --------------------------------------------------------------------
//  1. `LCSettingsView.swift` → built-in-store branch: keychain, service `com.kdt.livecontainer`,
//     accounts `signingCertificate` / `signingCertificatePassword`.
//  2. `LCSettingsView.importCertificate()` → file branch: a `.p12` the user picks, copied into
//     the shared app group as `LCCertificateData` + `LCCertificatePassword` (+
//     `LCCertificateUpdateDate`) through `LCUtils.appGroupUserDefault`.
//  3. `LCSharedUtils.m` → `appGroupID` = `group.com.SideStore.SideStore.<teamID>` or
//     `group.com.rileytestut.AltStore.<teamID>`; the cached value lives in LiveContainer's own
//     defaults under `LCAppGroupID`.
//
//  This file implements (2) on the user's behalf — write the `.p12`, share it, and pre-seed the
//  app-group defaults so LiveContainer's "Refresh Certificate" has something to read. It is
//  deliberately best-effort: if the app group cannot be reached, the `.p12` plus password is
//  still a complete manual path (LiveContainer imports it with no entitlement at all).
//

import UIKit

import AltStoreCore
import AltSign

enum LiveContainerCertificateHandoff
{
    struct Result
    {
        var usesAppGroup: Bool
        var appGroupIdentifier: String?
        var writtenDefaultsURLs: [URL]
        var failureReason: String?
    }

    /// App-group containers live here on iOS; each one carries a metadata plist naming it.
    static let appGroupContainersDirectory = URL(fileURLWithPath: "/private/var/mobile/Containers/Shared/AppGroup", isDirectory: true)
    static let metadataFileName = ".com.apple.mobile_container_manager.metadata.plist"
    static let metadataIdentifierKey = "MCMMetadataIdentifier"

    /// Every app-group container on disk, as (containerURL, identifier).
    static func installedAppGroupContainers() -> [(url: URL, identifier: String)]
    {
        let fileManager = FileManager.default
        guard let containerURLs = try? fileManager.contentsOfDirectory(at: self.appGroupContainersDirectory,
                                                                      includingPropertiesForKeys: nil,
                                                                      options: [.skipsHiddenFiles]) else { return [] }

        return containerURLs.compactMap { containerURL in
            let metadataURL = containerURL.appendingPathComponent(self.metadataFileName)
            guard let data = try? Data(contentsOf: metadataURL),
                  let plist = try? PropertyListSerialization.propertyList(from: data, options: [], format: nil) as? [String: Any],
                  let identifier = plist[self.metadataIdentifierKey] as? String else { return nil }
            return (containerURL, identifier)
        }
    }

    /// Writes the same defaults LiveContainer's file import writes, into whichever AltStore/SideStore
    /// app group actually exists for this team.
    static func write(p12Data: Data, password: String, teamIdentifier: String?, now: Date = Date()) -> Result
    {
        let candidateIdentifiers = LiveContainerInterop.appGroupIdentifiers(teamIdentifier: teamIdentifier)
        let containers = self.installedAppGroupContainers()

        // Prefer a container that already has LiveContainer's `Apps/` folder — that is exactly how
        // `LCSharedUtils` picks between the two group bases.
        let matches = containers.filter { candidateIdentifiers.contains($0.identifier) }
        guard !matches.isEmpty else {
            let message = candidateIdentifiers.isEmpty
                ? "No AltStore/SideStore app group exists on this device."
                : "None of \(candidateIdentifiers.joined(separator: ", ")) exists on this device."
            return Result(usesAppGroup: false,
                          appGroupIdentifier: nil,
                          writtenDefaultsURLs: [],
                          failureReason: message + " " + LiveContainerInterop.appGroupHandoffCaveat)
        }

        let ordered = matches.sorted { lhs, rhs in
            let lhsHasApps = FileManager.default.fileExists(atPath: lhs.url.appendingPathComponent("Apps").path)
            let rhsHasApps = FileManager.default.fileExists(atPath: rhs.url.appendingPathComponent("Apps").path)
            return lhsHasApps && !rhsHasApps
        }

        var writtenURLs: [URL] = []
        var lastError: String?

        for container in ordered
        {
            let preferencesDirectory = LiveContainerInterop.defaultsPlistURL(groupContainer: container.url,
                                                                            groupIdentifier: container.identifier)
                .deletingLastPathComponent()

            do
            {
                try FileManager.default.createDirectory(at: preferencesDirectory,
                                                        withIntermediateDirectories: true)

                let plistURL = LiveContainerInterop.defaultsPlistURL(groupContainer: container.url,
                                                                    groupIdentifier: container.identifier)
                var defaults: [String: Any] = [:]
                if let existingData = try? Data(contentsOf: plistURL),
                   let existing = (try? PropertyListSerialization.propertyList(from: existingData, options: [], format: nil)) as? [String: Any]
                {
                    defaults = existing
                }

                defaults[LiveContainerInterop.certificateDataKey] = p12Data
                defaults[LiveContainerInterop.certificatePasswordKey] = password
                defaults[LiveContainerInterop.certificateUpdateDateKey] = now

                let data = try PropertyListSerialization.data(fromPropertyList: defaults,
                                                             format: .binary,
                                                             options: 0)
                try data.write(to: plistURL, options: .atomic)
                writtenURLs.append(plistURL)
            }
            catch
            {
                lastError = error.localizedDescription
            }
        }

        // `LCAppGroupID` is the local cache LiveContainer consults first (`LCSharedUtils`), so
        // remember whichever group we just wrote. It lives in LiveContainer's own defaults, which
        // this app cannot write; writing it to ours documents the choice and is what the export
        // sheet tells the user to expect.
        if let identifier = ordered.first?.identifier
        {
            UserDefaults.standard.set(identifier, forKey: LiveContainerInterop.cachedAppGroupKey)
        }

        OperationJournalRecorder.shared.note("liveContainerHandoff",
                                             "groups=" + ordered.map { $0.identifier }.joined(separator: ",")
                                             + " written=" + String(writtenURLs.count)
                                             + (lastError.map { " error=" + $0 } ?? ""))

        return Result(usesAppGroup: !writtenURLs.isEmpty,
                      appGroupIdentifier: ordered.first?.identifier,
                      writtenDefaultsURLs: writtenURLs,
                      failureReason: lastError)
    }
}

enum SigningCertificateExporter
{
    /// Presents the share sheet for the current signing certificate, after seeding LiveContainer's
    /// app-group defaults. Returns false (and explains why) when there is nothing to export.
    @discardableResult
    static func present(from viewController: UIViewController) -> Bool
    {
        let keychain = Keychain.shared

        guard let p12Data = keychain.signingCertificate else
        {
            DiagnosisRecorder.shared.recordActionFailure(
                NSError(domain: "io.altstore.SigningCertificateExporter",
                        code: 1,
                        userInfo: [NSLocalizedDescriptionKey: "No signing certificate is stored in AltStore's keychain."]),
                operation: "exportCertificate",
                stage: .resigning
            )
            let alert = UIAlertController(title: NSLocalizedString("No certificate yet", comment: ""),
                                          message: NSLocalizedString("AltStore has no signing certificate in its keychain. Sign in (Settings → Sign In) or install/refresh an app once, then try again.", comment: ""),
                                          preferredStyle: .alert)
            alert.addAction(UIAlertAction(title: NSLocalizedString("OK", comment: ""), style: .default))
            viewController.present(alert, animated: true)
            return false
        }

        let password = keychain.signingCertificatePassword ?? ""
        let teamIdentifier = SigningAccountSnapshotStore().load()?.teamIdentifier

        let fileName = LiveContainerInterop.exportedCertificateFileName(bundleIdentifier: Bundle.main.bundleIdentifier ?? "AltStore")
        let fileURL = FileManager.default.urls(for: .documentDirectory, in: .userDomainMask)[0].appendingPathComponent(fileName)

        do
        {
            try p12Data.write(to: fileURL, options: [.atomic, .completeFileProtectionUntilFirstUserAuthentication])
        }
        catch
        {
            DiagnosisRecorder.shared.recordActionFailure(
                error,
                operation: "exportCertificate",
                stage: .resigning
            )
            let alert = UIAlertController(title: NSLocalizedString("Could not write the certificate", comment: ""),
                                          message: error.localizedDescription,
                                          preferredStyle: .alert)
            alert.addAction(UIAlertAction(title: NSLocalizedString("OK", comment: ""), style: .default))
            viewController.present(alert, animated: true)
            return false
        }

        let handoff = LiveContainerCertificateHandoff.write(p12Data: p12Data,
                                                           password: password,
                                                           teamIdentifier: teamIdentifier)

        OperationJournalRecorder.shared.note("exportCertificate",
                                             "wrote " + fileName + " handoff=" + (handoff.usesAppGroup ? "app-group" : "manual"))
        DiagnosisRecorder.shared.recordActionSuccess(
            operation: "exportCertificate",
            title: "Exported signing certificate (\(fileName))",
            detail: handoff.usesAppGroup
                ? "Written to Documents and shared app group \(handoff.appGroupIdentifier ?? "")."
                : "Written to Documents for manual import.",
            stage: .resigning
        )

        var message = NSLocalizedString("Certificate password: ", comment: "") + (password.isEmpty ? NSLocalizedString("(none)", comment: "") : password)
        message += "\n\n"

        if handoff.usesAppGroup, let identifier = handoff.appGroupIdentifier
        {
            message += String(format: NSLocalizedString("Also written to LiveContainer's shared storage (%@). Open LiveContainer → Settings → Import/Refresh Certificate from AltStore.", comment: ""), identifier)
        }
        else
        {
            message += NSLocalizedString("Automatic hand-off was not possible, so use the file:", comment: "") + "\n"
            message += LiveContainerInterop.manualImportSteps.enumerated()
                .map { "\($0.offset + 1). \($0.element)" }
                .joined(separator: "\n")
            if let reason = handoff.failureReason
            {
                message += "\n\n" + reason
            }
        }

        let activityViewController = UIActivityViewController(activityItems: [fileURL, message], applicationActivities: nil)
        activityViewController.popoverPresentationController?.sourceView = viewController.view
        activityViewController.popoverPresentationController?.sourceRect = CGRect(x: viewController.view.bounds.midX,
                                                                                y: viewController.view.bounds.midY,
                                                                                width: 1,
                                                                                height: 1)
        viewController.present(activityViewController, animated: true)

        return true
    }
}
