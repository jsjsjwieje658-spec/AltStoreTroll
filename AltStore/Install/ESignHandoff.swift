//
//  ESignHandoff.swift
//  AltStore (fork: embedded AltServer)
//
//  The I/O half of the ESign path. `ForkKit/Install/ESignBridge.swift` decides *what* to do;
//  this file does it:
//
//    * locates ESign in LaunchServices (`com.nyasami.esign`);
//    * hands it an .ipa with `UIDocumentInteractionController` (the supported way — iOS copies
//      the file into ESign's own container on the way in, so no shared container and no
//      entitlement of ours is involved);
//    * optionally uses ESign's import URL, but only after a handoff has been verified on this
//      device, because that scheme is not a published API (see `ESignBridge`);
//    * remembers the two facts the planner needs (`handoff verified`, `installed by ESign`).
//
//  Why a document interaction controller and not `UIApplication.open`
//  -----------------------------------------------------------------
//  ESign is a *document-based* importer: it accepts .ipa files through the standard
//  `UIDocumentInteractionController` / share-sheet route, and its own "Import" button opens the
//  Files picker. `UIApplication.open(url:)` with a `file://` URL does nothing on iOS (the system
//  only opens registered schemes), and `openApplication(withBundleID:)` merely puts ESign in the
//  foreground without telling it which file to look at. The controller is therefore the only
//  mechanism that both delivers the file and works without private API. It is also the only one
//  whose "success" is observable at all: `documentInteractionController(_:didEndSendingToApplication:)`
//  fires when the receiving app finished importing, which is what sets `handoffVerified`.
//
//  What this file deliberately does not do
//  ---------------------------------------
//  It does not claim the app was installed. ESign installs in its own process; AltStore can only
//  know that the file was handed over. `ESignBridge.outcomeIsObservable == false` says so, and
//  the install report repeats it.
//

import UIKit
import Foundation
import os.log

import AltStoreCore

final class ESignHandoff: NSObject {

    static let shared = ESignHandoff()

    // MARK: Persisted facts

    private enum Keys {
        static let handoffVerified = "io.altstore.esign.handoffVerified"
        static let handoffVerifiedDate = "io.altstore.esign.handoffVerifiedDate"
        static let installCount = "io.altstore.esign.installCount"
    }

    private let defaults: UserDefaults

    init(defaults: UserDefaults = .standard) {
        self.defaults = defaults
        super.init()
    }

    /// True once a handoff reached ESign on this device. Only then may the import URL be used.
    var hasVerifiedHandoff: Bool {
        self.defaults.bool(forKey: Keys.handoffVerified)
    }

    var verifiedHandoffDate: Date? {
        let interval = self.defaults.double(forKey: Keys.handoffVerifiedDate)
        return interval > 0 ? Date(timeIntervalSince1970: interval) : nil
    }

    /// How many .ipas were handed to ESign (for the Settings row summary).
    var handedOffCount: Int {
        self.defaults.integer(forKey: Keys.installCount)
    }

    private func recordVerifiedHandoff() {
        self.defaults.set(true, forKey: Keys.handoffVerified)
        self.defaults.set(Date().timeIntervalSince1970, forKey: Keys.handoffVerifiedDate)
        self.defaults.set(self.defaults.integer(forKey: Keys.installCount) + 1, forKey: Keys.installCount)
    }

    // MARK: ESign discovery

    /// The LaunchServices bundle identifier for ESign, if it is installed.
    ///
    /// Identity is checked against the published bundle IDs first and then against the display
    /// name, because ESign is re-signed by third parties with modified identifiers surprisingly
    /// often; a renamed copy still installs .ipas and is still what the user wants to use.
    func installedBundleIdentifier() -> String? {
        if let proxy = self.proxy(matching: { ESignBridge.isESign(bundleIdentifier: $0.applicationIdentifier) }) {
            return proxy.applicationIdentifier
        }

        let byName = self.proxy { proxy in
            (proxy.localizedName ?? "").caseInsensitiveCompare(ESignBridge.displayName) == .orderedSame
        }
        return byName?.applicationIdentifier
    }

    var isInstalled: Bool { self.installedBundleIdentifier() != nil }

    private func proxy(matching predicate: (LSApplicationProxy) -> Bool) -> LSApplicationProxy? {
        guard let workspaceClass = LocalAppInstaller.launchServicesWorkspaceClass() else { return nil }
        // `defaultWorkspace` is an Objective-C class property, so Swift imports it as
        // `LSApplicationWorkspace.default` — a property, not a call. Calling it with `()` is
        // "argument passed to call that takes no arguments" at compile time.
        guard let proxies = workspaceClass.default.allInstalledApplications() as? [LSApplicationProxy] else { return nil }
        return proxies.first(where: predicate)
    }

    /// True when *this* build was installed by ESign.
    ///
    /// The observable signal is the container layout: an installer copies every app it installs
    /// into the *same* Applications directory, so ESign's own bundle sitting next to ours means
    /// ESign installed us (and would replace us on the next handoff). No guessing from the
    /// absence of `embedded.mobileprovision` — a TrollStore-lite install looks the same from
    /// there, and getting this wrong in either direction is worse than not detecting it:
    /// a false positive disables a working path, a false negative lets AltStore hand an .ipa to
    /// the installer that owns its container.
    var selfWasInstalledByESign: Bool {
        if self.defaults.bool(forKey: "io.altstore.esign.selfInstalled") { return true }

        let siblings = (try? FileManager.default.contentsOfDirectory(
            at: Bundle.main.bundleURL.deletingLastPathComponent(),
            includingPropertiesForKeys: nil,
            options: []
        )) ?? []

        // NB: the guard's exit is `return false` (the closure's value), not `return` — a
        // non-void closure cannot exit through a bare return.
        let eSignIsOurSibling = siblings.contains { url -> Bool in
            guard url.pathExtension.caseInsensitiveCompare("app") == .orderedSame else { return false }
            let identifier = Bundle(url: url)?.bundleIdentifier
                ?? url.appendingPathComponent("Info.plist").path // fall through to the name check
            return ESignBridge.isESign(bundleIdentifier: identifier)
                || url.deletingPathExtension().lastPathComponent
                    .caseInsensitiveCompare(ESignBridge.displayName) == .orderedSame
        }

        if eSignIsOurSibling {
            self.defaults.set(true, forKey: "io.altstore.esign.selfInstalled")
        }
        return eSignIsOurSibling
    }

    // MARK: Handing the .ipa over

    enum HandoffError: LocalizedError {
        case eSignNotInstalled
        case controllerUnavailable
        case cancelledByUser
        case noPresenter

        var errorDescription: String? {
            switch self {
            case .eSignNotInstalled:
                return "ESign is not installed on this device."
            case .controllerUnavailable:
                return "iOS refused to create a document interaction controller for this .ipa."
            case .cancelledByUser:
                return "The handoff to ESign was dismissed before ESign received the file."
            case .noPresenter:
                return "There is no view controller to present ESign from."
            }
        }
    }

    private var activeController: UIDocumentInteractionController?
    private var completion: ((Result<Void, Error>) -> Void)?

    /// Opens `ipaURL` in ESign.
    ///
    /// Completes **success** when iOS reports that ESign finished receiving the file
    /// (`didEndSendingToApplication`), which is the only observable signal. Completes
    /// **failure** when the controller is dismissed without a handoff, or when ESign is not
    /// installed at all — in that case the ladder moves on to its next strategy.
    ///
    /// Must be called on the main thread: it presents UI.
    func handOff(ipaURL: URL,
                 presenter: UIViewController,
                 completion: @escaping (Result<Void, Error>) -> Void) {
        assert(Thread.isMainThread, "ESignHandoff presents UI and must run on the main thread")

        guard let bundleIdentifier = self.installedBundleIdentifier() else {
            completion(.failure(HandoffError.eSignNotInstalled))
            return
        }

        OperationJournalRecorder.shared.note("install",
                                             "esign-handoff: opening " + ipaURL.lastPathComponent
                                             + " in " + bundleIdentifier)

        // `UIDocumentInteractionController(url:)` is a non-failable initializer (it only returns
        // nil when the URL is not a file URL, which cannot happen here because the caller has
        // already staged the file), so there is nothing to unwrap. Unavailability is detected
        // below through `presentOpenInMenu` returning false — that is the real signal.
        let controller = UIDocumentInteractionController(url: ipaURL)
        controller.delegate = self
        controller.uti = ESignBridge.contentType
        controller.name = ipaURL.lastPathComponent
        self.activeController = controller
        self.completion = completion

        let presented = controller.presentOpenInMenu(from: presenter.view.bounds,
                                                     in: presenter.view,
                                                     animated: true)
        if !presented {
            // `presentOpenInMenu` returns false when no application claims the document. ESign
            // declares `.ipa` handling through its document types, so this means it is not a
            // candidate for this file — report it instead of pretending the sheet appeared.
            self.finish(.failure(HandoffError.controllerUnavailable))
        }
    }

    /// Opens ESign's import URL. Only legal after `hasVerifiedHandoff`.
    ///
    /// The result is *not* observable: success here means "iOS accepted the URL", not
    /// "ESign imported the file". The caller must report it as a handoff, never as an install.
    func automate(ipaURL: URL, completion: @escaping (Result<Void, Error>) -> Void) {
        guard self.hasVerifiedHandoff else {
            completion(.failure(HandoffError.controllerUnavailable))
            return
        }
        guard let url = ESignBridge.importURL(forFileAt: ipaURL) else {
            completion(.failure(HandoffError.controllerUnavailable))
            return
        }

        OperationJournalRecorder.shared.note("install", "esign-automation: " + url.absoluteString)
        UIApplication.shared.open(url, options: [:]) { opened in
            if opened {
                OperationJournalRecorder.shared.note("install", "esign-automation: iOS opened the import URL")
                completion(.success(()))
            } else {
                completion(.failure(HandoffError.eSignNotInstalled))
            }
        }
    }

    private func finish(_ result: Result<Void, Error>) {
        let completion = self.completion
        self.completion = nil
        self.activeController = nil
        completion?(result)
    }
}

// MARK: - UIDocumentInteractionControllerDelegate

extension ESignHandoff: UIDocumentInteractionControllerDelegate {

    func documentInteractionControllerViewControllerForPreview(_ controller: UIDocumentInteractionController) -> UIViewController {
        // The controller is only used for the "Open in…" menu, so this is never asked for a
        // preview. Returning the top-most presented controller keeps it valid if it ever is.
        UIApplication.shared.alt_topMostViewController ?? UIViewController()
    }

    /// ESign received the document: this is the one observable success signal, and the only
    /// place `handoffVerified` may be set.
    func documentInteractionController(_ controller: UIDocumentInteractionController,
                                       didEndSendingToApplication application: String?) {
        OperationJournalRecorder.shared.note("install",
                                             "esign-handoff: ESign received the file"
                                             + (application.map { " (\($0))" } ?? ""))
        self.recordVerifiedHandoff()
        DiagnosisRecorder.shared.recordActionSuccess(
            operation: "esignHandoff",
            title: "Handed the .ipa to ESign",
            detail: "ESign accepted the file. ESign signs it with its own certificate and installs it; AltStore cannot observe the result, because the install runs in ESign's process.",
            stage: .installation
        )
        self.finish(.success(()))
    }

    /// The sheet was dismissed without ESign taking the file (user cancelled, or no app
    /// claimed it). Reported as a failure so the ladder can continue.
    func documentInteractionControllerDidDismissOpenInMenu(_ controller: UIDocumentInteractionController) {
        guard self.completion != nil else { return }
        self.finish(.failure(HandoffError.cancelledByUser))
    }
}

// MARK: - Presenter lookup

private extension UIApplication {

    /// Key-window root, walking the presentation chain. Used only to anchor the open-in sheet.
    var alt_topMostViewController: UIViewController? {
        let scene = self.connectedScenes
            .compactMap { $0 as? UIWindowScene }
            .first { $0.activationState == .foregroundActive }

        var top = (scene?.windows.first { $0.isKeyWindow } ?? self.windows.first)?.rootViewController
        while let presented = top?.presentedViewController {
            top = presented
        }
        return top
    }
}
