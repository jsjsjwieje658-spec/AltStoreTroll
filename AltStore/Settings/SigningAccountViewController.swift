//
//  SigningAccountViewController.swift
//  AltStore
//
//  Round 14 / task 2 + 3: the "Apple ID" and "Certificates" rows of Settings.
//
//  Why a new screen instead of more storyboard cells
//  -------------------------------------------------
//  Settings.storyboard uses *static* cells, so it cannot grow rows at runtime. Round 14
//  therefore replaced the tall `SettingsReadinessHeaderView` card with four ordinary rows in a
//  code-built section, and this controller is what two of them push.
//
//  What it answers (the questions that were impossible to answer from inside the app):
//    * how many App IDs this Apple ID has registered (free team: 10),
//    * how many certificates exist (free team: 2) and when they expire,
//    * which device UDIDs are registered and whether *this* iPhone is one of them,
//    * when the earliest profile expires (the thing that forces a 7-day refresh),
//    * and — in `.certificates` mode — revoke a certificate to free a slot.
//
//  Everything numeric/label-like comes from `SigningAccountSnapshot` (ForkKit), which is unit
//  tested without a device; this file only fetches and renders.
//

import UIKit

import CoreData
import AltStoreCore
import AltSign

final class SigningAccountViewController: UITableViewController
{
    enum Mode
    {
        /// Round 15 — "More detail": only the three numbers the user asked for
        /// (App IDs / certificates / devices) plus the lists behind them.
        case moreDetail
        /// Round 15 — "Certificates": *only* certificate information, nothing else.
        case certificates

        var title: String
        {
            switch self
            {
            case .moreDetail: return NSLocalizedString("More detail", comment: "")
            case .certificates: return NSLocalizedString("Certificates", comment: "")
            }
        }
    }

    /// One rendered line.
    ///
    /// Round 19 — the user asked for these two screens to *show* their content instead of listing
    /// grey sentences ("viết lại ui visual ... hiển thị nội dung trực quan dễ hiểu"). So a row now
    /// carries an SF Symbol, an optional capacity bar and a colour, and `cellForRowAt` renders them
    /// with a normal `UIListContentConfiguration` — no custom cell class, so Dynamic Type, dark
    /// mode and the inset-grouped look keep working exactly as before.
    private struct Row
    {
        var title: String
        var detail: String?
        var detailColor: UIColor = .secondaryLabel
        var showsDisclosure = false
        /// SF Symbol name, e.g. `checkmark.seal.fill`.
        var symbol: String?
        var symbolColor: UIColor = .secondaryLabel
        /// 0…1 for "2 of 3 used" rows; nil hides the bar.
        var capacity: Double?
        var capacityColor: UIColor = .systemBlue
        /// Non-nil for certificate rows: the serial number to revoke.
        var revokeSerialNumber: String?
    }

    private struct SectionModel
    {
        var title: String?
        var footer: String?
        var rows: [Row]
    }

    private let mode: Mode

    private var team: ALTTeam?
    private var session: ALTAppleAPISession?
    private var snapshot: SigningAccountSnapshot?
    private var sections: [SectionModel] = []
    private var isLoading = false
    private var didLoadOnce = false

    /// Round 15 crash fix (ips 2026-11-28-140251 / -204003).
    ///
    /// `AppManager.authenticate` finishes on a Core Data queue and on the operations queue, so
    /// `finish(error:)` used to build a `ToastView` and add it as a subview **from a background
    /// thread** (`-[RSTToastView showInView:duration:]` → `_addSubview:positioned:relativeTo:` des
    /// NSISLinExpReplaceVarWithVarPlusDelta — a UIKit exception). Every callback below goes
    /// through this helper, so no code path can reach UIKit off-main again.
    private func onMain(_ block: @escaping () -> Void)
    {
        if Thread.isMainThread
        {
            block()
        }
        else
        {
            DispatchQueue.main.async(execute: block)
        }
    }

    /// The Cancel button of the Apple ID sheet is not an error worth a toast: it produced
    /// `OperationError.cancelled` (1002 / `CancellationError`) and the toast that followed is the
    /// crash in the two .ips files attached to round 15.
    private static func isUserCancellation(_ error: Error) -> Bool
    {
        if error is CancellationError { return true }
        if let operationError = error as? OperationError, operationError.code.rawValue == 1002 { return true }

        let nsError = error as NSError
        return nsError.code == NSUserCancelledError
            || (nsError.domain == "com.apple.AuthenticationServices.WebAuthenticationSession" && nsError.code == 1)
    }

    init(mode: Mode)
    {
        self.mode = mode
        super.init(style: .insetGrouped)
        self.title = mode.title
    }

    required init?(coder: NSCoder)
    {
        fatalError("SigningAccountViewController is created in code (Settings rows).")
    }

    override func viewDidLoad()
    {
        super.viewDidLoad()

        self.tableView.register(UITableViewCell.self, forCellReuseIdentifier: "Row")

        let refreshControl = UIRefreshControl()
        refreshControl.addTarget(self, action: #selector(SigningAccountViewController.refresh), for: .primaryActionTriggered)
        self.refreshControl = refreshControl

        // Show the last saved numbers immediately, then refresh from Apple.
        if let cached = SigningAccountSnapshotStore().load()
        {
            self.snapshot = cached
            self.rebuildSections()
        }
        else
        {
            self.renderLoading()
        }
    }

    override func viewWillAppear(_ animated: Bool)
    {
        super.viewWillAppear(animated)

        if !self.didLoadOnce
        {
            self.didLoadOnce = true

            // Round 15, task 2: opening this screen used to run `authenticate`, which — when the
            // keychain looked empty — *presented the Apple ID sheet again*, even though the user
            // was signed in everywhere else in the app. Now the screen only refreshes by itself
            // when there is a stored password to authenticate silently with; otherwise it shows
            // a row that starts the sign-in when (and only when) the user taps it.
            if Keychain.shared.appleIDPassword != nil
            {
                self.refresh()
            }
            else
            {
                self.renderSignInPrompt()
            }
        }
    }

    // MARK: - Fetching

    @objc func refresh()
    {
        guard !self.isLoading else { return }
        self.isLoading = true

        if self.snapshot == nil
        {
            self.renderLoading()
        }

        // `authenticate` reuses the cached ALTAppleAPISession when it is still valid, so this
        // does not re-prompt for the password on every visit.
        _ = AppManager.shared.authenticate(presentingViewController: self) { [weak self] result in
            switch result
            {
            case .failure(let error):
                self?.finish(error: error)

            case .success(let (team, signingCertificate, session)):
                self?.fetchAppleData(team: team, signingCertificate: signingCertificate, session: session)
            }
        }
    }

    private func fetchAppleData(team: ALTTeam, signingCertificate: ALTCertificate, session: ALTAppleAPISession)
    {
        self.team = team
        self.session = session

        var certificates: [ALTCertificate]?
        var devices: [ALTDevice]?
        var appIDs: [ALTAppID]?
        var firstError: Error?

        let group = DispatchGroup()
        let lock = NSLock()

        func done()
        {
            group.leave()
        }

        group.enter()
        ALTAppleAPI.shared.fetchCertificates(for: team, session: session) { result, error in
            lock.lock(); certificates = result; if let error, firstError == nil { firstError = error }; lock.unlock()
            done()
        }

        group.enter()
        ALTAppleAPI.shared.fetchDevices(for: team, types: [.iphone, .ipad], session: session) { result, error in
            lock.lock(); devices = result; if let error, firstError == nil { firstError = error }; lock.unlock()
            done()
        }

        group.enter()
        ALTAppleAPI.shared.fetchAppIDs(for: team, session: session) { result, error in
            lock.lock(); appIDs = result; if let error, firstError == nil { firstError = error }; lock.unlock()
            done()
        }

        group.notify(queue: .main) { [weak self] in
            guard let self else { return }

            let localSerialNumber = Keychain.shared.signingCertificateSerialNumber
                ?? ALTCertificate(p12Data: Keychain.shared.signingCertificate ?? Data(), password: nil)?.serialNumber
            let signingSerialNumber = localSerialNumber ?? signingCertificate.serialNumber
            let thisDeviceUDID = DeviceUDID.normalize(Bundle.main.object(forInfoDictionaryKey: DeviceUDID.infoPlistKey) as? String)

            let snapshot = SigningAccountSnapshot(
                appleIDEmail: Keychain.shared.appleIDEmailAddress,
                teamName: team.name,
                teamIdentifier: team.identifier,
                isFreeAccount: team.type == .free,
                certificates: (certificates ?? []).map { certificate in
                    SigningCertificateSummary(name: certificate.name,
                                              serialNumber: certificate.serialNumber,
                                              machineName: certificate.machineName,
                                              isActive: certificate.serialNumber == signingSerialNumber,
                                              // `ALTCertificate` carries no expiry date (checked against
                                              // AltSign d882f6b: name/serial/machineName/data/p12Data
                                              // only), so it is read from the DER certificate when Apple
                                              // returned one. nil, not a guess, when it did not.
                                              expirationDate: Self.expirationDate(of: certificate))
                },
                devices: (devices ?? []).map { device in
                    SigningDeviceSummary(name: device.name,
                                         identifier: device.identifier,
                                         typeName: device.type.osName ?? "iOS",
                                         isThisDevice: thisDeviceUDID.map { $0 == device.identifier.uppercased() } ?? false)
                },
                appIDs: (appIDs ?? []).map { appID in
                    SigningAppIDSummary(name: appID.name,
                                        bundleIdentifier: appID.bundleIdentifier,
                                        expirationDate: appID.expirationDate)
                },
                profiles: self.installedProfileSummaries(),
                capturedAt: Date(),
                lastErrorDescription: firstError?.localizedDescription
            )

            SigningAccountSnapshotStore().save(snapshot)
            self.snapshot = snapshot
            self.isLoading = false
            self.refreshControl?.endRefreshing()
            self.rebuildSections()

            if let error = firstError, !Self.isUserCancellation(error)
            {
                DiagnosisRecorder.shared.recordActionFailure(
                    error,
                    operation: "fetchSigningAccount",
                    stage: .authentication
                )
                // Numbers are still shown (Apple answered at least one list), so this is a
                // banner-grade problem, not a blocking one.
                self.onMain {
                    let toastView = ToastView(error: error)
                    toastView.show(in: self)
                }
            }
        }
    }

    /// NotAfter of a certificate Apple returned.
    ///
    /// `ALTCertificate` has no expiry (AltSign `d882f6b`) and `SecCertificateCopyValues` is not
    /// exported to Swift on iOS, so the date is read from the DER blob by `X509Validity`
    /// (ForkKit, unit-tested). nil when Apple returned no certificate data — the row then simply
    /// shows no date instead of guessing one.
    static func expirationDate(of certificate: ALTCertificate) -> Date?
    {
        guard let data = certificate.data else { return nil }
        return X509Validity.validity(ofDERCertificate: data)?.notAfter
    }

    /// Profiles that are currently on this device, i.e. the ones with a 7-day clock.
    private func installedProfileSummaries() -> [SigningProfileSummary]
    {
        let context = DatabaseManager.shared.persistentContainer.viewContext
        let request = NSFetchRequest<InstalledApp>(entityName: "InstalledApp")
        request.sortDescriptors = [NSSortDescriptor(keyPath: \InstalledApp.name, ascending: true)]

        guard let apps = try? context.fetch(request) else { return [] }

        return apps.map { app in
            SigningProfileSummary(bundleIdentifier: app.bundleIdentifier,
                                  name: app.name,
                                  expirationDate: app.expirationDate)
        }
    }

    private func finish(error: Error)
    {
        self.onMain { [weak self] in
            guard let self else { return }

            self.isLoading = false
            self.refreshControl?.endRefreshing()

            // Cancelling the Apple ID sheet is a normal outcome, not a failure: show the prompt
            // row again and stop. This is the exact case that crashed in round 14.
            if Self.isUserCancellation(error)
            {
                if self.snapshot == nil
                {
                    self.renderSignInPrompt()
                }
                return
            }

            if self.snapshot == nil
            {
                self.renderMessage(error.localizedDescription)
            }

            DiagnosisRecorder.shared.recordActionFailure(
                error,
                operation: "fetchSigningAccount",
                stage: .authentication
            )
            let toastView = ToastView(error: error)
            toastView.show(in: self)
        }
    }

    // MARK: - Rendering

    private func renderLoading()
    {
        self.sections = [SectionModel(title: nil, footer: nil, rows: [
            Row(title: NSLocalizedString("Checking with Apple…", comment: ""),
                detail: NSLocalizedString("Fetching App IDs, certificates and devices for the signed-in Apple ID.", comment: ""))
        ])]
        self.tableView.reloadData()
    }

    private func renderMessage(_ message: String)
    {
        self.sections = [SectionModel(title: nil, footer: nil, rows: [
            Row(title: NSLocalizedString("Could not load the account", comment: ""), detail: message, detailColor: .systemRed)
        ])]
        self.tableView.reloadData()
    }

    private func rebuildSections()
    {
        guard let snapshot = self.snapshot else { return }

        let now = Date()
        var sections: [SectionModel] = []

        switch self.mode
        {
        case .certificates:
            // Round 15, task 8: this screen shows *certificate information only*. No account
            // rows, no App IDs, no devices, no profiles — those live in "More detail".
            let rows = snapshot.certificates.map { certificate -> Row in
                var parts: [String] = []
                if let machineName = certificate.machineName, !machineName.isEmpty
                {
                    parts.append(machineName)
                }
                parts.append(NSLocalizedString("Serial ", comment: "") + certificate.shortSerialNumber)
                if let expiration = certificate.expirationDate
                {
                    parts.append(snapshot.expirationDescription(for: expiration, now: now))
                }

                return Row(title: certificate.displayName,
                           detail: parts.joined(separator: " · "),
                           // The colour answers the only question this screen is opened for:
                           // "is this certificate still good, and is it the one signing apps?"
                           detailColor: Self.expirationColor(for: certificate.expirationDate, now: now)
                               ?? (certificate.isActive ? .label : .secondaryLabel),
                           showsDisclosure: false,
                           symbol: certificate.isActive ? "checkmark.seal.fill" : "seal",
                           symbolColor: certificate.isActive ? .systemGreen : .secondaryLabel,
                           capacity: nil,
                           revokeSerialNumber: certificate.serialNumber)
            }

            if rows.isEmpty
            {
                sections.append(SectionModel(title: nil,
                                             footer: nil,
                                             rows: [Row(title: NSLocalizedString("No certificate", comment: ""),
                                                        detail: NSLocalizedString("Apple has no development certificate for this Apple ID. AltStore creates one the next time it signs an app.", comment: ""),
                                                        symbol: "seal",
                                                        symbolColor: .systemOrange)]))
            }
            else
            {
                sections.append(SectionModel(title: NSLocalizedString("CERTIFICATES", comment: ""),
                                             footer: String(format: NSLocalizedString("Free Apple IDs can have %d certificates. Revoking one frees a slot, but apps signed with it stop launching until they are signed again.", comment: ""), SigningAccountSnapshot.freeCertificateLimit),
                                             rows: rows))
            }

        case .moreDetail:
            // Round 15, task 9: three numbers, then the lists behind them.
            // "2 of 3 used" as a bar, because the number is the only thing this screen is about:
            // a free Apple ID is limited to 3 App IDs and 2 certificates, and when the limit is
            // reached installs start failing — the bar shows how close that is at a glance.
            let appIDUsage = Self.capacity(count: snapshot.appIDs.count, limit: SigningAccountSnapshot.freeAppIDLimit)
            let certificateUsage = Self.capacity(count: snapshot.certificates.count, limit: SigningAccountSnapshot.freeCertificateLimit)

            let counts: [Row] = [
                Row(title: NSLocalizedString("App IDs", comment: ""),
                    detail: String(format: NSLocalizedString("%d of %d used", comment: ""), snapshot.appIDs.count, SigningAccountSnapshot.freeAppIDLimit),
                    symbol: "app.badge.fill",
                    symbolColor: .systemBlue,
                    capacity: appIDUsage,
                    capacityColor: appIDUsage >= 1 ? .systemOrange : .systemBlue),
                Row(title: NSLocalizedString("Certificates", comment: ""),
                    detail: String(format: NSLocalizedString("%d of %d used", comment: ""), snapshot.certificates.count, SigningAccountSnapshot.freeCertificateLimit),
                    symbol: "checkmark.seal.fill",
                    symbolColor: .systemGreen,
                    capacity: certificateUsage,
                    capacityColor: certificateUsage >= 1 ? .systemOrange : .systemGreen),
                Row(title: NSLocalizedString("Devices", comment: ""),
                    detail: String(format: NSLocalizedString("%d registered", comment: ""), snapshot.devices.count),
                    symbol: "iphone",
                    symbolColor: .systemPurple)
            ]

            sections.append(SectionModel(title: NSLocalizedString("THIS APPLE ID", comment: ""),
                                         footer: self.ageFooter(now: now),
                                         rows: counts))

            if !snapshot.devices.isEmpty
            {
                let rows = snapshot.devices.map { device in
                    Row(title: device.name,
                        detail: device.typeName + " · " + device.identifier + (device.isThisDevice ? NSLocalizedString(" · this iPhone", comment: "") : ""),
                        detailColor: device.isThisDevice ? .label : .secondaryLabel,
                        symbol: device.isThisDevice ? "iphone.gen3" : "iphone",
                        symbolColor: device.isThisDevice ? .systemPurple : .secondaryLabel)
                }
                sections.append(SectionModel(title: NSLocalizedString("DEVICES", comment: ""), footer: nil, rows: rows))
            }

            if !snapshot.appIDs.isEmpty
            {
                let rows = snapshot.appIDs.map { appID in
                    Row(title: appID.bundleIdentifier,
                        detail: appID.name + (appID.expirationDate.map { " · " + snapshot.expirationDescription(for: $0, now: now) } ?? ""),
                        detailColor: Self.expirationColor(for: appID.expirationDate, now: now) ?? .secondaryLabel,
                        symbol: "app.fill",
                        symbolColor: .systemBlue)
                }
                sections.append(SectionModel(title: NSLocalizedString("APP IDS", comment: ""),
                                             footer: NSLocalizedString("App IDs are created when an app is installed and deleted when it is removed.", comment: ""),
                                             rows: rows))
            }
        }

        self.sections = sections
        self.tableView.reloadData()
    }

    /// Round 15, task 2: shown instead of presenting Apple's sign-in sheet behind the user's back.
    private func renderSignInPrompt()
    {
        let row = Row(title: NSLocalizedString("Sign in to load App IDs, certificates and devices", comment: ""),
                      detail: NSLocalizedString("AltStore is not signed in on this build, or the Apple ID password is not in the keychain yet.", comment: ""),
                      showsDisclosure: true)

        self.sections = [SectionModel(title: nil, footer: nil, rows: [row])]
        self.tableView.reloadData()
    }

    private func ageFooter(now: Date) -> String
    {
        guard let snapshot = self.snapshot else { return "" }

        let formatter = DateFormatter()
        formatter.dateStyle = .short
        formatter.timeStyle = .medium

        var footer = String(format: NSLocalizedString("Last checked %@.", comment: ""), formatter.string(from: snapshot.capturedAt))
        if let error = snapshot.lastErrorDescription
        {
            footer += " " + String(format: NSLocalizedString("Apple only returned part of the data: %@", comment: ""), error)
        }
        return footer
    }

    // MARK: - UITableViewDataSource / Delegate

    override func numberOfSections(in tableView: UITableView) -> Int
    {
        self.sections.count
    }

    override func tableView(_ tableView: UITableView, numberOfRowsInSection section: Int) -> Int
    {
        self.sections[section].rows.count
    }

    override func tableView(_ tableView: UITableView, titleForHeaderInSection section: Int) -> String?
    {
        self.sections[section].title
    }

    override func tableView(_ tableView: UITableView, titleForFooterInSection section: Int) -> String?
    {
        self.sections[section].footer
    }

    override func tableView(_ tableView: UITableView, cellForRowAt indexPath: IndexPath) -> UITableViewCell
    {
        let cell = tableView.dequeueReusableCell(withIdentifier: "Row", for: indexPath)
        let row = self.sections[indexPath.section].rows[indexPath.row]

        var content = UIListContentConfiguration.subtitleCell()
        content.text = row.title
        content.secondaryText = row.detail
        content.secondaryTextProperties.color = row.detailColor
        content.textProperties.numberOfLines = 0
        content.secondaryTextProperties.numberOfLines = 0

        if let symbol = row.symbol
        {
            content.image = UIImage(systemName: symbol)
            content.imageProperties.tintColor = row.symbolColor
            content.imageProperties.maximumSize = CGSize(width: 28, height: 24)
            content.imageProperties.reservedLayoutSize = CGSize(width: 28, height: 24)
        }

        cell.contentConfiguration = content

        cell.textLabel?.numberOfLines = 0
        cell.detailTextLabel?.numberOfLines = 0

        if let capacity = row.capacity
        {
            cell.accessoryView = Self.capacityView(value: capacity, tint: row.capacityColor)
            cell.accessoryType = .none
            cell.selectionStyle = .none
            return cell
        }

        if self.mode == .certificates, row.revokeSerialNumber != nil
        {
            cell.accessoryType = .none
            cell.selectionStyle = .default
            var buttonConfiguration = UIButton.Configuration.tinted()
            buttonConfiguration.title = NSLocalizedString("Revoke", comment: "")
            buttonConfiguration.baseForegroundColor = .systemRed
            buttonConfiguration.cornerStyle = .medium
            let button = UIButton(configuration: buttonConfiguration,
                                  primaryAction: UIAction { [weak self] _ in
                                      self?.confirmRevoke(serialNumber: row.revokeSerialNumber, title: row.title)
                                  })
            button.sizeToFit()
            cell.accessoryView = button
        }
        else
        {
            cell.accessoryView = nil
            cell.accessoryType = row.showsDisclosure ? .disclosureIndicator : .none
            // Round 15: the sign-in prompt row must be tappable; informational rows must not
            // look tappable.
            cell.selectionStyle = row.showsDisclosure ? .default : .none
        }

        return cell
    }

    override func tableView(_ tableView: UITableView, didSelectRowAt indexPath: IndexPath)
    {
        tableView.deselectRow(at: indexPath, animated: true)

        let row = self.sections[indexPath.section].rows[indexPath.row]
        guard row.showsDisclosure else { return }

        // The only selectable row is the sign-in prompt: the user asked for it, so presenting the
        // Apple ID sheet here is expected (and `finish` swallows a cancel without a toast).
        self.refresh()
    }

    // MARK: - Visual helpers

    /// Fraction of a free-Apple-ID limit that is used, clamped to 0…1.
    private static func capacity(count: Int, limit: Int) -> Double {
        guard limit > 0 else { return 0 }
        return min(1.0, max(0.0, Double(count) / Double(limit)))
    }

    /// A 56×4 pt bar in the accessory slot: the "2 of 3 used" number as a picture.
    private static func capacityView(value: Double, tint: UIColor) -> UIView {
        let container = UIView(frame: CGRect(x: 0, y: 0, width: 56, height: 12))
        let bar = UIProgressView(progressViewStyle: .default)
        bar.translatesAutoresizingMaskIntoConstraints = false
        bar.progress = Float(value)
        bar.progressTintColor = tint
        bar.trackTintColor = UIColor.white.withAlphaComponent(0.15)
        container.addSubview(bar)
        NSLayoutConstraint.activate([
            bar.leadingAnchor.constraint(equalTo: container.leadingAnchor),
            bar.trailingAnchor.constraint(equalTo: container.trailingAnchor),
            bar.centerYAnchor.constraint(equalTo: container.centerYAnchor)
        ])
        return container
    }

    /// Red once expired or within a week, orange within a month, otherwise no opinion
    /// (the caller falls back to its own colour).
    private static func expirationColor(for date: Date?, now: Date) -> UIColor? {
        guard let date else { return nil }
        let days = date.timeIntervalSince(now) / (24 * 60 * 60)
        if days <= 0 { return .systemRed }
        if days <= 7 { return .systemRed }
        if days <= 30 { return .systemOrange }
        return nil
    }

    // MARK: - Revoke

    private func confirmRevoke(serialNumber: String?, title: String)
    {
        guard let serialNumber, let snapshot = self.snapshot else { return }
        guard let certificate = snapshot.certificates.first(where: { $0.serialNumber == serialNumber }) else { return }

        let isActive = certificate.isActive

        let alert = UIAlertController(title: NSLocalizedString("Revoke certificate?", comment: ""),
                                      message: String(format: NSLocalizedString("“%@” will be deleted from Apple. This cannot be undone, and AltStore will create a new certificate the next time it signs an app.", comment: ""), title),
                                      preferredStyle: .alert)
        alert.addAction(UIAlertAction(title: NSLocalizedString("Cancel", comment: ""), style: .cancel))

        if isActive
        {
            // Second step only for the certificate AltStore itself is using: this is the one
            // that can break already-installed apps until they are re-signed.
            alert.message = (alert.message ?? "") + "\n\n" + NSLocalizedString("This is the certificate AltStore is signing with right now. Apps installed with it stop launching until they are refreshed.", comment: "")
        }

        alert.addAction(UIAlertAction(title: NSLocalizedString("Revoke", comment: ""), style: .destructive) { [weak self] _ in
            self?.revoke(serialNumber: serialNumber)
        })

        self.present(alert, animated: true)
    }

    private func revoke(serialNumber: String)
    {
        guard let team, let session, let snapshot else { return }
        guard let certificate = snapshot.certificates.first(where: { $0.serialNumber == serialNumber }) else { return }

        // ALTAppleAPI wants an ALTCertificate, and only the serial number is meaningful here.
        let altCertificate = ALTCertificate()
        altCertificate.serialNumber = serialNumber
        altCertificate.name = certificate.name

        OperationJournalRecorder.shared.note("revokeCertificate", "revoking " + certificate.shortSerialNumber + " (active=" + String(certificate.isActive) + ")")

        ALTAppleAPI.shared.revoke(altCertificate, for: team, session: session) { [weak self] success, error in
            DispatchQueue.main.async {
                guard let self else { return }

                if let error, !success
                {
                    OperationJournalRecorder.shared.note("revokeCertificate", "failed: " + error.localizedDescription)
                    DiagnosisRecorder.shared.recordActionFailure(
                        error,
                        operation: "revokeCertificate",
                        stage: .authentication,
                        extraEvidence: [DiagnosisEvidence(key: "certificate.serial", value: certificate.shortSerialNumber)]
                    )
                    let toastView = ToastView(error: error)
                    toastView.show(in: self)
                    return
                }

                OperationJournalRecorder.shared.note("revokeCertificate", "revoked " + certificate.shortSerialNumber)
                DiagnosisRecorder.shared.recordActionSuccess(
                    operation: "revokeCertificate",
                    title: "Revoked certificate \(certificate.displayName)",
                    detail: "Serial \(certificate.shortSerialNumber) (wasActive=\(certificate.isActive))",
                    stage: .authentication
                )
                self.forgetLocalCertificateIfNeeded(certificate)
                self.refresh()
            }
        }
    }

    /// If the revoked certificate is the one in the keychain, drop it: keeping it makes the
    /// next install fail with "no certificate" instead of transparently requesting a new one.
    private func forgetLocalCertificateIfNeeded(_ certificate: SigningCertificateSummary)
    {
        let keychain = Keychain.shared
        guard keychain.signingCertificateSerialNumber == certificate.serialNumber || certificate.isActive else { return }

        keychain.signingCertificate = nil
        keychain.signingCertificatePassword = nil
        keychain.signingCertificateSerialNumber = nil
        keychain.signingCertificatePrivateKey = nil

        OperationJournalRecorder.shared.note("revokeCertificate", "cleared the local keychain certificate")
    }
}
