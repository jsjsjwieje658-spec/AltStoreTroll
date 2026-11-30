//
//  DiagnosisLogViewController.swift
//  AltStore (fork: embedded AltServer + diagnosis logging)
//
//  Replaces ErrorLogViewController. Same screen slot in Settings ("Error Log"),
//  but every row is now a diagnosis: root cause first, then stage, remediation
//  and evidence — instead of a bare NSError dump.
//
//  The storyboard scene keeps its prototype cell (ErrorLogTableViewCell) and its
//  outlets, so the table layout is unchanged; only the data source and the class
//  name changed.
//

import UIKit
import QuickLook

import AltStoreCore

final class DiagnosisLogViewController: UITableViewController {

    private static let cellReuseIdentifier = "Cell"

    private var reports: [DiagnosisReport] = []
    private var expandedReportIDs = Set<UUID>()
    private var isScrolling = false

    @IBOutlet private var exportLogButton: UIBarButtonItem!
    @IBOutlet private var clearLogButton: UIBarButtonItem!

    private var _exportedLogURL: URL?

    private lazy var timeFormatter: DateFormatter = {
        let dateFormatter = DateFormatter()
        dateFormatter.dateStyle = .none
        dateFormatter.timeStyle = .short
        return dateFormatter
    }()

    private lazy var sectionDateFormatter: DateFormatter = {
        let dateFormatter = DateFormatter()
        dateFormatter.dateStyle = .long
        dateFormatter.timeStyle = .none
        return dateFormatter
    }()

    override func viewDidLoad() {
        super.viewDidLoad()

        self.title = NSLocalizedString("Diagnosis Log", comment: "")

        self.tableView.dataSource = self
        self.tableView.delegate = self

        self.exportLogButton?.activityIndicatorView.color = .white

        self.refreshControl = UIRefreshControl()
        self.refreshControl?.addTarget(self, action: #selector(reloadReports), for: .valueChanged)

        NotificationCenter.default.addObserver(self,
                                               selector: #selector(reloadReports),
                                               name: DiagnosisRecorder.didRecordReportNotification,
                                               object: nil)

        self.reloadReports()
    }

    @objc private func reloadReports() {
        // DiagnosisRecorder posts from a utility queue; reloading a table view there is the
        // same off-main UIKit mutation that killed the app from the readiness header.
        guard !MainThread.deferToMainIfNeeded({ [weak self] in self?.reloadReports() }) else { return }

        self.reports = DiagnosisRecorder.shared.reports()
        self.tableView.reloadData()
        self.refreshControl?.endRefreshing()
    }

    // MARK: Actions

    @IBAction private func unwindFromErrorDetails(_ segue: UIStoryboardSegue) {}

    @IBAction private func clearLoggedErrors(_ sender: UIBarButtonItem) {
        let alertController = UIAlertController(title: NSLocalizedString("Clear Diagnosis Log?", comment: ""),
                                                message: NSLocalizedString("This deletes every recorded diagnosis on this device.", comment: ""),
                                                preferredStyle: .alert)
        alertController.addAction(UIAlertAction(title: NSLocalizedString("Clear", comment: ""), style: .destructive) { _ in
            DiagnosisRecorder.shared.clear()
            self.reloadReports()
        })
        alertController.addAction(UIAlertAction(title: NSLocalizedString("Cancel", comment: ""), style: .cancel))
        self.present(alertController, animated: true)
    }

    @IBAction private func exportDetailedLog(_ sender: UIBarButtonItem) {
        let text = DiagnosisRecorder.shared.exportText()

        let fileURL = FileManager.default.temporaryDirectory
            .appendingPathComponent("AltStore-Diagnosis-\(Int(Date().timeIntervalSince1970)).txt")

        do {
            try text.write(to: fileURL, atomically: true, encoding: .utf8)
            self._exportedLogURL = fileURL
        } catch {
            DiagnosisRecorder.shared.record(error,
                                            operation: "exportDiagnosis",
                                            app: nil,
                                            stageOverride: .database)
            return
        }

        let activityViewController = UIActivityViewController(activityItems: [fileURL], applicationActivities: nil)
        activityViewController.popoverPresentationController?.barButtonItem = sender
        self.present(activityViewController, animated: true)
    }

    override func prepare(for segue: UIStoryboardSegue, sender: Any?) {
        guard let report = sender as? DiagnosisReport, segue.identifier == "showErrorDetails" else { return }
        guard let navigationController = segue.destination as? UINavigationController else { return }
        guard let detailViewController = navigationController.viewControllers.first as? DiagnosisReportViewController else { return }

        detailViewController.report = report
    }

    // MARK: Scrolling

    override func scrollViewWillBeginDragging(_ scrollView: UIScrollView) {
        self.isScrolling = true
    }

    override func scrollViewDidEndDecelerating(_ scrollView: UIScrollView) {
        self.isScrolling = false
    }

    override func scrollViewDidEndDragging(_ scrollView: UIScrollView, willDecelerate decelerate: Bool) {
        if !decelerate { self.isScrolling = false }
    }
}

// MARK: - Data source

extension DiagnosisLogViewController {

    private var sections: [(title: String, reports: [DiagnosisReport])] {
        let grouped = Dictionary(grouping: self.reports) { report -> String in
            self.sectionDateFormatter.string(from: report.date)
        }

        return grouped
            .map { (title: $0.key, reports: $0.value.sorted { $0.date > $1.date }) }
            .sorted { lhs, rhs in
                guard let lhsDate = lhs.reports.first?.date, let rhsDate = rhs.reports.first?.date else { return false }
                return lhsDate > rhsDate
            }
    }

    override func numberOfSections(in tableView: UITableView) -> Int {
        return self.sections.count
    }

    override func tableView(_ tableView: UITableView, numberOfRowsInSection section: Int) -> Int {
        return self.sections[section].reports.count
    }

    override func tableView(_ tableView: UITableView, titleForHeaderInSection section: Int) -> String? {
        return self.sections[section].title
    }

    override func tableView(_ tableView: UITableView, cellForRowAt indexPath: IndexPath) -> UITableViewCell {
        let report = self.sections[indexPath.section].reports[indexPath.row]

        let cell = tableView.dequeueReusableCell(withIdentifier: Self.cellReuseIdentifier, for: indexPath)
        guard let cell = cell as? ErrorLogTableViewCell else { return cell }

        cell.dateLabel.text = self.timeFormatter.string(from: report.date)
        cell.errorFailureLabel.text = report.rootCause.title
        if report.code == 0 && (report.domain == DiagnosisRecorder.successDomain || report.domain == DiagnosisRecorder.eventDomain) {
            if report.rootCause.severity == .warning {
                cell.errorCodeLabel.text = "\(report.stage.localizedTitle) · Warning"
                cell.errorCodeLabel.textColor = .systemOrange
            } else if report.domain == DiagnosisRecorder.successDomain {
                cell.errorCodeLabel.text = "\(report.stage.localizedTitle) · Success"
                cell.errorCodeLabel.textColor = .systemGreen
            } else {
                cell.errorCodeLabel.text = "\(report.stage.localizedTitle) · Event"
                cell.errorCodeLabel.textColor = .systemTeal
            }
        } else {
            cell.errorCodeLabel.text = "\(report.stage.localizedTitle) · \(report.domain) \(report.code)"
            cell.errorCodeLabel.textColor = (report.rootCause.severity == .critical) ? .systemRed : .secondaryLabel
        }

        var description = report.rootCause.explanation
        if !report.rootCause.remediation.isEmpty {
            description += "\n\n" + report.rootCause.remediation.map { "→ \($0)" }.joined(separator: "\n")
        }
        cell.errorDescriptionTextView.text = description
        cell.errorDescriptionTextView.maximumNumberOfLines = 6
        cell.errorDescriptionTextView.isCollapsed = !self.expandedReportIDs.contains(report.id)

        cell.appIconImageView?.isHidden = true

        let menu = UIMenu(title: "", children: [
            UIAction(title: NSLocalizedString("Copy Diagnosis", comment: ""), image: UIImage(systemName: "doc.on.doc")) { _ in
                UIPasteboard.general.string = report.textRepresentation()
            },
            UIAction(title: NSLocalizedString("Copy Root Cause", comment: ""), image: UIImage(systemName: "doc.on.doc")) { _ in
                UIPasteboard.general.string = report.rootCause.title
            },
            UIAction(title: NSLocalizedString("View Full Report", comment: ""), image: UIImage(systemName: "ellipsis.circle")) { [weak self] _ in
                self?.performSegue(withIdentifier: "showErrorDetails", sender: report)
            }
        ])

        cell.menuButton?.menu = menu
        cell.menuButton?.showsMenuAsPrimaryAction = !self.isScrolling

        return cell
    }

    override func tableView(_ tableView: UITableView, didSelectRowAt indexPath: IndexPath) {
        tableView.deselectRow(at: indexPath, animated: true)

        let report = self.sections[indexPath.section].reports[indexPath.row]
        self.performSegue(withIdentifier: "showErrorDetails", sender: report)
    }

    override func tableView(_ tableView: UITableView, trailingSwipeActionsConfigurationForRowAt indexPath: IndexPath) -> UISwipeActionsConfiguration? {
        let report = self.sections[indexPath.section].reports[indexPath.row]

        let copyAction = UIContextualAction(style: .normal, title: NSLocalizedString("Copy", comment: "")) { _, _, completionHandler in
            UIPasteboard.general.string = report.textRepresentation()
            completionHandler(true)
        }
        copyAction.image = UIImage(systemName: "doc.on.doc")

        return UISwipeActionsConfiguration(actions: [copyAction])
    }
}
