//
//  DarkSwordViewController.swift
//  AltStore (fork)
//
//  Minimal diagnostics screen: status, run log, run-now / re-arm / export. Replaces
//  the old KernelExploitViewController (1,270-line controller + 708-line VC pair that
//  drove the discovery machinery).
//

import UIKit

final class DarkSwordViewController: UITableViewController {

    private enum Section: Int, CaseIterable {
        case status
        case actions
        case log
    }

    private var logSnapshot: [String] = []

    override func viewDidLoad() {
        super.viewDidLoad()
        self.title = NSLocalizedString("DarkSword", comment: "")
        self.tableView.rowHeight = UITableView.automaticDimension
        self.tableView.estimatedRowHeight = 44
        NotificationCenter.default.addObserver(self, selector: #selector(self.logChanged),
                                               name: Notification.Name("DarkSwordLogChanged"),
                                               object: nil)
    }

    @objc private func logChanged() {
        self.logSnapshot = DarkSwordController.shared.recentLog
        if self.viewIfLoaded?.window != nil {
            self.tableView.reloadData()
        }
    }

    override func viewWillAppear(_ animated: Bool) {
        super.viewWillAppear(animated)
        self.logChanged()
    }

    // MARK: Table

    override func numberOfSections(in tableView: UITableView) -> Int {
        Section.allCases.count
    }

    override func tableView(_ tableView: UITableView, numberOfRowsInSection section: Int) -> Int {
        switch Section(rawValue: section)! {
        case .status: return 2
        case .actions: return 3
        case .log: return max(1, self.logSnapshot.count)
        }
    }

    override func tableView(_ tableView: UITableView, titleForHeaderInSection section: Int) -> String? {
        switch Section(rawValue: section)! {
        case .status: return NSLocalizedString("STATUS", comment: "")
        case .actions: return NSLocalizedString("ACTIONS", comment: "")
        case .log: return NSLocalizedString("ENGINE LOG", comment: "")
        }
    }

    override func tableView(_ tableView: UITableView, cellForRowAt indexPath: IndexPath) -> UITableViewCell {
        let cell = tableView.dequeueReusableCell(withIdentifier: "cell")
            ?? UITableViewCell(style: .subtitle, reuseIdentifier: "cell")

        switch Section(rawValue: indexPath.section)! {
        case .status:
            cell.textLabel?.text = indexPath.row == 0
                ? DarkSwordController.shared.status == .running
                    ? NSLocalizedString("Running…", comment: "")
                    : DarkSwordController.statusLabel(DarkSwordController.shared.status)
                : DarkSwordController.shared.lastReportSummary.isEmpty
                    ? NSLocalizedString("No run this session yet.", comment: "")
                    : DarkSwordController.shared.lastReportSummary
            cell.textLabel?.numberOfLines = 0
            cell.detailTextLabel?.text = indexPath.row == 0
                ? "\(DarkSwordController.currentMachine()) / \(DarkSwordController.currentBuild())"
                : nil

        case .actions:
            switch indexPath.row {
            case 0:
                cell.textLabel?.text = NSLocalizedString("Run now", comment: "")
                cell.detailTextLabel?.text = NSLocalizedString(
                    "Runs the full pipeline: exploit → verified chain → csflags + root + sandbox escape.", comment: "")
            case 1:
                cell.textLabel?.text = NSLocalizedString("Re-arm circuit breaker", comment: "")
                cell.detailTextLabel?.text = NSLocalizedString(
                    "Needed after a probable panic or two unfinished attempts. Review the log first.", comment: "")
            default:
                cell.textLabel?.text = NSLocalizedString("Export log", comment: "")
                cell.detailTextLabel?.text = NSLocalizedString(
                    "Writes the engine log into Documents so it can leave the device.", comment: "")
            }

        case .log:
            if self.logSnapshot.isEmpty {
                cell.textLabel?.text = NSLocalizedString("(no engine output yet)", comment: "")
            } else {
                cell.textLabel?.text = self.logSnapshot[indexPath.row]
            }
            cell.textLabel?.font = .monospacedSystemFont(ofSize: 11, weight: .regular)
            cell.textLabel?.numberOfLines = 0
        }
        return cell
    }

    override func tableView(_ tableView: UITableView, didSelectRowAt indexPath: IndexPath) {
        tableView.deselectRow(at: indexPath, animated: true)
        guard Section(rawValue: indexPath.section) == .actions else { return }

        switch indexPath.row {
        case 0:
            DarkSwordController.shared.runNow { [weak self] _ in
                DispatchQueue.main.async { self?.logChanged() }
            }
            self.logChanged()
        case 1:
            let alert = UIAlertController(
                title: NSLocalizedString("Re-arm?", comment: ""),
                message: NSLocalizedString("Only re-arm after you understand why the previous attempt failed. A wrong kernel write reboots the device.", comment: ""),
                preferredStyle: .alert)
            alert.addAction(UIAlertAction(title: NSLocalizedString("Re-arm", comment: ""), style: .destructive) { _ in
                DarkSwordController.shared.rearm()
                self.logChanged()
            })
            alert.addAction(UIAlertAction(title: NSLocalizedString("Cancel", comment: ""), style: .cancel))
            self.present(alert, animated: true)
        default:
            self.exportLog()
        }
    }

    private func exportLog() {
        let lines = DarkSwordController.shared.recentLog
        let text = "DarkSword log — \(DarkSwordController.currentMachine()) / \(DarkSwordController.currentBuild())\n\n"
            + lines.joined(separator: "\n")
        let url = FileManager.default.urls(for: .documentDirectory, in: .userDomainMask)[0]
            .appendingPathComponent("DarkSwordLog.txt")
        try? text.write(to: url, atomically: true, encoding: .utf8)
        let alert = UIAlertController(title: NSLocalizedString("Exported", comment: ""),
                                      message: url.lastPathComponent,
                                      preferredStyle: .alert)
        alert.addAction(UIAlertAction(title: "OK", style: .cancel))
        self.present(alert, animated: true)
    }
}
