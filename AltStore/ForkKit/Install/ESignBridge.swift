//
//  ESignBridge.swift
//  ForkKit
//
//  "Install this .ipa through ESign instead of TrollStore."
//
//  The problem this solves
//  -----------------------
//  `InstallStrategyPlan` can only offer installd three things: TrollStore's helper (CoreTrust
//  bypass), an Apple-signed bundle plus its embedded profile, or an in-process ldid signature.
//  On a device that has neither TrollStore nor a usable Apple signing identity, all three
//  fail — the first because it is missing, the third with 0xe800801c. But the device may still
//  have ESign (`com.nyasami.esign`), which carries its *own* certificate and its *own*
//  installer: an .ipa handed to ESign can be signed and installed there, which is exactly what
//  the user asked for ("AltStore cài qua ESign, không nhất thiết phải Troll").
//
//  What this type is, and is not
//  -----------------------------
//  This is the *decision* layer: bundle IDs, URL shapes, path encoding, and the rule that
//  decides handoff versus automation. It performs no UI and no I/O, so it is unit-tested on
//  Linux. The part that talks to `UIApplication` lives in `AltStore/Install/ESignHandoff.swift`.
//
//  Why "handoff" is the default and automation is the exception
//  ------------------------------------------------------------
//  ESign's import scheme is not part of any published API. Versions in the wild accept a file
//  path or a document URL under `/private/var/mobile/Containers/Shared/AppGroup/…`; the exact
//  host name differs between builds and some versions ignore the parameter completely. A
//  build that *claims* to automate ESign would therefore be lying on many devices — which is
//  the one thing this fork does not do. So:
//
//    * `esign-handoff` (always available when ESign is installed): put the .ipa in front of
//      ESign with `UIDocumentInteractionController` / share sheet. ESign's own "sign and
//      install" flow takes it from there. No private API, no entitlement of ours, no guess.
//    * `esign-automation` (only after a handoff has been verified on this device): open
//      `esign://import?url=<percent-encoded file URL>`. If ESign documents that it accepted
//      the file, later installs can skip the sheet.
//
//  Both paths are honest about one thing: the *result* of an ESign install cannot be observed
//  from inside AltStore (the install runs in ESign's process). `outcomeIsObservable` is false,
//  and the installer reports "handed to ESign" rather than "installed".
//

import Foundation

public enum ESignBridge {

    // MARK: Published facts

    /// ESign's bundle identifier, as it appears in LaunchServices on the user's device
    /// (`com.nyasami.esign`, seen in the device log's JIT inventory with team `SXZRE8S42M`).
    public static let bundleIdentifiers = ["com.nyasami.esign"]

    /// Display name used when ESign is installed under a different bundle ID but the same name.
    public static let displayName = "ESign"

    /// URL scheme ESign registers for its own file import.
    ///
    /// Not documented by the vendor: it is the shape ESign's IPA-installer flow uses, and the
    /// fork treats it as "may work" — see `canUseAutomation`.
    public static let importScheme = "esign"

    /// Host component of the automation URL.
    public static let importHost = "import"

    /// Query item that carries the document.
    public static let importQueryItem = "url"

    /// MIME type ESign's document picker accepts. `.ipa` has no registered UTI on iOS, so the
    /// generic archive type is the one every file provider reports.
    public static let contentType = "application/octet-stream"

    // MARK: Identity

    public static func isESign(bundleIdentifier: String?) -> Bool {
        guard let bundleIdentifier, !bundleIdentifier.isEmpty else { return false }
        return self.bundleIdentifiers.contains { $0.caseInsensitiveCompare(bundleIdentifier) == .orderedSame }
    }

    // MARK: URL shapes

    /// `esign://import?url=file%3A%2F%2F%2F…%2FApp.ipa`
    ///
    /// Percent-encoding is applied to the *whole* file URL, because ESign parses the value as a
    /// URL string; leaving `:`/`/` unescaped makes some versions stop at the scheme.
    public static func importURL(forFileAt fileURL: URL) -> URL? {
        var components = URLComponents()
        components.scheme = self.importScheme
        components.host = self.importHost
        components.queryItems = [URLQueryItem(name: self.importQueryItem, value: fileURL.absoluteString)]

        // `URLComponents` percent-encodes the *value* exactly once, which is what ESign's parser
        // expects; a second pass would turn `%20` into `%2520` and break the path it reads.
        guard let url = components.url, url.scheme == self.importScheme else { return nil }
        return url
    }

    /// True when `url` is one of our own import URLs (used to refuse redirect loops).
    public static func isImportURL(_ url: URL) -> Bool {
        url.scheme?.caseInsensitiveCompare(self.importScheme) == .orderedSame
            && (url.host?.caseInsensitiveCompare(self.importHost) == .orderedSame)
    }

    // MARK: Decision

    /// What the installer does with ESign for one install.
    public enum Action: String, Equatable, Sendable {
        /// ESign is not installed — no ESign path at all.
        case unavailable
        /// ESign installed, no verified handoff yet: open the .ipa in ESign.
        case handoff
        /// A handoff was verified before: use ESign's import URL directly.
        case automate

        public var strategy: InstallStrategy? {
            switch self {
            case .unavailable: return nil
            case .handoff: return .esignHandoff
            case .automate: return .esignAutomation
            }
        }
    }

    /// The rule. Every input is a fact; nothing is inferred.
    ///
    /// - Parameters:
    ///   - eSignInstalled: `com.nyasami.esign` is installed.
    ///   - handoffVerified: a previous handoff reached ESign on this device (persisted flag).
    ///   - selfInstalledByESign: this AltStore build was installed by ESign.
    public static func action(eSignInstalled: Bool,
                              handoffVerified: Bool,
                              selfInstalledByESign: Bool) -> Action {
        guard eSignInstalled, !selfInstalledByESign else { return .unavailable }
        return handoffVerified ? .automate : .handoff
    }

    /// The ESign install cannot be observed from inside AltStore: the copy, the signature and
    /// the final `installd` call all happen in ESign's process. The installer therefore reports
    /// "handed to ESign", never "installed".
    public static let outcomeIsObservable = false

    /// One-line explanation used in the install journal and the Diagnosis report.
    public static func explanation(for action: Action) -> String {
        switch action {
        case .unavailable:
            return "ESign is not used for this install."
        case .handoff:
            return "ESign is installed: the .ipa is opened in ESign, which signs it with its own certificate and installs it. AltStore cannot observe ESign's own progress, so the result is reported as \"handed to ESign\"."
        case .automate:
            return "ESign accepted a file handoff on this device before, so the import URL is used directly; ESign signs with its own certificate and installs the result."
        }
    }

    /// Where the .ipa has to live for ESign to be able to read it.
    ///
    /// ESign runs in its own container: a file inside AltStore's `Documents`/`Library` is not
    /// readable by it unless it is copied into a shared location and opened through the
    /// document picker. `UIDocumentInteractionController` copies on the way in, which is why
    /// the handoff path works without any shared container — this hint is only used by the
    /// automation path, where ESign must read the path we put in the URL.
    public static let automationRequiresReadableLocation = "The automation path needs the .ipa inside a location ESign can read (its own Documents folder, or a shared app-group container). The handoff path copies the file for you."

    /// File name ESign shows in its own list. Kept short and without spaces so the URL encoding
    /// stays readable in the journal.
    public static func stagedFileName(for originalName: String) -> String {
        var base = originalName.replacingOccurrences(of: " ", with: "-").lowercased()
        if !base.hasSuffix(".ipa") { base += ".ipa" }
        return base
    }
}
