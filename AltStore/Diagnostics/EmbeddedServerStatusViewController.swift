//
//  EmbeddedServerStatusViewController.swift
//  AltStore (fork: embedded AltServer)
//
//  Settings → Server Status. Shows, for every requirement the embedded server
//  has, whether it is satisfied — and what to do when it is not.
//

import UIKit

import AltStoreCore

final class EmbeddedServerStatusViewController: UITableViewController {

    private var report: ReadinessReport?
    private var isRunningSelfTest = false

    private enum ReuseID {
        static let status = "StatusCell"
        static let overall = "OverallCell"
    }

    // MARK: Lifecycle

    override func viewDidLoad() {
        super.viewDidLoad()

        self.title = NSLocalizedString("Server Status", comment: "")

        self.tableView.register(UITableViewCell.self, forCellReuseIdentifier: ReuseID.status)
        self.tableView.register(UITableViewCell.self, forCellReuseIdentifier: ReuseID.overall)

        self.refreshControl = UIRefreshControl()
        self.refreshControl?.addTarget(self, action: #selector(refresh(_:)), for: .valueChanged)

        self.navigationItem.rightBarButtonItem = UIBarButtonItem(title: NSLocalizedString("Self-Test", comment: ""),
                                                                 style: .plain,
                                                                 target: self,
                                                                 action: #selector(runSelfTestTapped))

        self.reload()
        self.runSelfTest(userInitiated: false)
    }

    // MARK: Actions

    @objc private func refresh(_ sender: Any?) {
        self.reload()
        self.refreshControl?.endRefreshing()
    }

    @objc private func runSelfTestTapped() {
        self.runSelfTest(userInitiated: true)
    }

    private func runSelfTest(userInitiated: Bool) {
        guard !self.isRunningSelfTest else { return }
        self.isRunningSelfTest = true
        self.navigationItem.rightBarButtonItem?.isEnabled = false

        SelfTestRunner.shared.run { [weak self] report in
            guard let self else { return }
            self.isRunningSelfTest = false
            self.navigationItem.rightBarButtonItem?.isEnabled = true

            self.report = report
            self.tableView.reloadData()

            if userInitiated {
                let severity: DiagnosisSeverity = report.overall == .ready ? .info : .warning
                DiagnosisRecorder.shared.recordActionSuccess(
                    operation: "serverSelfTest",
                    title: "Server readiness self-test: \(report.overall.localizedTitle)",
                    detail: report.headline,
                    stage: .environment,
                    severity: severity
                )
            }
        }
    }

    @objc private func toggleServer() {
        let wasRunning = EmbeddedServer.shared.isRunning
        if wasRunning {
            EmbeddedServer.shared.stop()
            DiagnosisRecorder.shared.recordActionSuccess(
                operation: "toggleServer",
                title: "Stopped embedded AltServer",
                stage: .environment
            )
        } else {
            EmbeddedServer.shared.start()
        }

        // Give the lifecycle queue a moment before re-reading the state.
        DispatchQueue.main.asyncAfter(deadline: .now() + 0.3) {
            self.reload()
        }
    }

    private func reload() {
        self.report = ReadinessEngine().evaluate(AppReadinessEnvironment.make(includeProbes: false))
        self.tableView.reloadData()
    }

    // MARK: Table view

    private var rows: [(category: ReadinessCategory, items: [ReadinessItem])] {
        guard let report = self.report else { return [] }
        return report.categories.map { ($0, report.items(in: $0)) }
    }

    override func numberOfSections(in tableView: UITableView) -> Int {
        return self.rows.count + 1
    }

    override func tableView(_ tableView: UITableView, numberOfRowsInSection section: Int) -> Int {
        guard section > 0 else { return 1 }
        return self.rows[section - 1].items.count
    }

    override func tableView(_ tableView: UITableView, titleForHeaderInSection section: Int) -> String? {
        guard section > 0 else { return nil }
        return self.rows[section - 1].category.localizedTitle
    }

    override func tableView(_ tableView: UITableView, titleForFooterInSection section: Int) -> String? {
        guard section == 0 else { return nil }
        return NSLocalizedString("The embedded server only runs while AltStore is open. It stops as soon as the app goes to the background.", comment: "")
    }

    override func tableView(_ tableView: UITableView, cellForRowAt indexPath: IndexPath) -> UITableViewCell {
        if indexPath.section == 0 {
            let cell = tableView.dequeueReusableCell(withIdentifier: ReuseID.overall, for: indexPath)
            var content = cell.defaultContentConfiguration()

            let overall = self.report?.overall ?? .unknown
            content.text = "\(Self.symbol(for: overall))  \(overall.localizedTitle)"
            content.secondaryText = self.report?.headline ?? NSLocalizedString("Collecting…", comment: "")
            content.secondaryTextProperties.numberOfLines = 0
            cell.contentConfiguration = content
            cell.accessoryType = .none
            cell.selectionStyle = .none
            return cell
        }

        let item = self.rows[indexPath.section - 1].items[indexPath.row]
        let cell = tableView.dequeueReusableCell(withIdentifier: ReuseID.status, for: indexPath)

        var content = cell.defaultContentConfiguration()
        content.text = "\(Self.symbol(for: item.status))  \(item.title)"
        content.secondaryText = item.remediation.isEmpty ? item.detail : "\(item.detail)\n→ \(item.remediation.joined(separator: "\n→ "))"
        content.secondaryTextProperties.numberOfLines = 0
        content.secondaryTextProperties.color = .secondaryLabel

        cell.contentConfiguration = content
        cell.selectionStyle = .none
        cell.accessoryType = .none

        return cell
    }

    override func tableView(_ tableView: UITableView, viewForFooterInSection section: Int) -> UIView? {
        return nil
    }

    override func tableView(_ tableView: UITableView, didSelectRowAt indexPath: IndexPath) {
        tableView.deselectRow(at: indexPath, animated: true)

        guard indexPath.section > 0 else {
            self.toggleServer()
            return
        }

        let item = self.rows[indexPath.section - 1].items[indexPath.row]
        let message = ([item.detail] + item.remediation).joined(separator: "\n\n")

        let alertController = UIAlertController(title: "\(item.title) — \(item.status.localizedTitle)",
                                                message: message,
                                                preferredStyle: .alert)
        alertController.addAction(.ok)

        if item.id == "runtime.udid" {
            // Every install/refresh failure in the second on-device round traced back
            // to signing for a UDID that was not this iPhone's. When neither
            // MobileGestalt nor the pairing records answer, let the user paste it
            // instead of leaving them stuck.
            alertController.addTextField { textField in
                textField.placeholder = "00008130-001A2C3D0EF8401E"
                textField.text = DeviceIdentity.udid
                textField.autocapitalizationType = .allCharacters
                textField.autocorrectionType = .no
            }

            alertController.addAction(UIAlertAction(title: NSLocalizedString("Save UDID", comment: ""),
                                                    style: .default) { [weak self, weak alertController] _ in
                let rawUDID = alertController?.textFields?.first?.text
                DeviceIdentity.setOverride(rawUDID)
                DiagnosisRecorder.shared.recordActionSuccess(
                    operation: "saveDeviceUDID",
                    title: (rawUDID?.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty ?? true)
                        ? "Cleared custom device UDID override"
                        : "Saved custom device UDID override",
                    stage: .environment
                )
                self?.reload()
                self?.runSelfTest(userInitiated: false)
            })
        }

        if item.id == "anisette.state" {
            // The remediation text tells users to reset anisette, so the action has
            // to exist: it clears the persisted "AuthKit was rejected" flag and the
            // cached anisette-v3 provisioning blob, then re-probes.
            alertController.addAction(UIAlertAction(title: NSLocalizedString("Reset anisette", comment: ""),
                                                    style: .destructive) { [weak self] _ in
                self?.resetAnisette()
            })
        }

        self.present(alertController, animated: true)
    }

    private func resetAnisette() {
        LocalAnisetteProvider.shared.resetPreference()
        DiagnosisRecorder.shared.recordActionSuccess(
            operation: "resetAnisette",
            title: "Reset anisette identity & fallback cache",
            stage: .anisette
        )
        self.reload()
        self.runSelfTest(userInitiated: false)
    }

    private static func symbol(for status: ReadinessStatus) -> String {
        switch status {
        case .ready: return "🟢"
        case .warning: return "🟠"
        case .blocked: return "🔴"
        case .unknown: return "⚪️"
        }
    }
}
