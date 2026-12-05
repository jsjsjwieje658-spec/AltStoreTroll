//
//  JITViewController.swift
//  AltStore (fork) — JIT rewrite.
//
//  Replaces the old 1,362-line JITViewController + its 6-layer verification theatre.
//  Three sections: capability summary, per-branch status, actions (enable for a
//  running app by entering its bundle id is unnecessary — the My Apps screen passes
//  it; here we expose self-JIT state, pairing import, and the honest per-branch log).
//

import UIKit
import UniformTypeIdentifiers

final class JITViewController: UITableViewController, UIDocumentPickerDelegate {

    private enum Section: Int, CaseIterable {
        case capability
        case actions
        case log
    }

    private var logSnapshot: [String] = []

    override func viewDidLoad() {
        super.viewDidLoad()
        self.title = NSLocalizedString("Enable JIT", comment: "")
        self.tableView.rowHeight = UITableView.automaticDimension
        self.tableView.estimatedRowHeight = 44
    }

    override func viewWillAppear(_ animated: Bool) {
        super.viewWillAppear(animated)
        self.logSnapshot = DarkSwordController.shared.recentLog.filter { $0.contains("[jit") || $0.contains("[ds/") }
        self.tableView.reloadData()
    }

    override func numberOfSections(in tableView: UITableView) -> Int { Section.allCases.count }

    override func tableView(_ tableView: UITableView, numberOfRowsInSection section: Int) -> Int {
        switch Section(rawValue: section)! {
        case .capability: return 5
        case .actions: return 2
        case .log: return max(1, self.logSnapshot.count)
        }
    }

    override func tableView(_ tableView: UITableView, titleForHeaderInSection section: Int) -> String? {
        switch Section(rawValue: section)! {
        case .capability: return NSLocalizedString("CAPABILITY", comment: "")
        case .actions: return NSLocalizedString("ACTIONS", comment: "")
        case .log: return NSLocalizedString("JIT LOG", comment: "")
        }
    }

    override func tableView(_ tableView: UITableView, cellForRowAt indexPath: IndexPath) -> UITableViewCell {
        let cell = tableView.dequeueReusableCell(withIdentifier: "cell")
            ?? UITableViewCell(style: .subtitle, reuseIdentifier: "cell")

        switch Section(rawValue: indexPath.section)! {
        case .capability:
            let cap = JITController.shared.capability
            let rows: [(String, String)] = [
                (NSLocalizedString("TrollStore build", comment: ""), cap.isTrollStoreBuild ? "✓" : "✗"),
                (NSLocalizedString("DarkSword escalated (root + unsandboxed)", comment: ""), cap.darkSwordEscalated ? "✓" : "✗"),
                (NSLocalizedString("Branch A — ptrace (no pairing)", comment: ""), cap.branchAReady ? "ready" : "needs TrollStore or DarkSword"),
                (NSLocalizedString("Branch B — pairing file", comment: ""), cap.branchBReady ? "ready" : "import a pairing file"),
                (NSLocalizedString("JIT for AltStore itself", comment: ""), JITController.shared.selfJITState()),
            ]
            cell.textLabel?.text = rows[indexPath.row].0
            cell.detailTextLabel?.text = rows[indexPath.row].1
            cell.textLabel?.numberOfLines = 0

        case .actions:
            if indexPath.row == 0 {
                cell.textLabel?.text = NSLocalizedString("Import pairing file…", comment: "")
                cell.detailTextLabel?.text = NSLocalizedString(
                    "Export the device's pairing record from a computer (Finder → device → Wi-Fi Sync, or SideStore's guide) and import it here. Used by branch B.", comment: "")
            } else {
                cell.textLabel?.text = NSLocalizedString("How JIT is enabled here", comment: "")
                cell.detailTextLabel?.text = NSLocalizedString(
                    "A debugger attach (ptrace or Apple's debugserver) marks the target CS_DEBUGGED; the flag persists after detach and MAP_JIT becomes possible — the mechanism TrollStore and SideStore both use. JIT is per process: re-enable after the target relaunches.", comment: "")
            }

        case .log:
            cell.textLabel?.text = self.logSnapshot.isEmpty
                ? NSLocalizedString("(no JIT activity yet)", comment: "")
                : self.logSnapshot[indexPath.row]
            cell.textLabel?.font = .monospacedSystemFont(ofSize: 11, weight: .regular)
            cell.textLabel?.numberOfLines = 0
        }
        return cell
    }

    override func tableView(_ tableView: UITableView, didSelectRowAt indexPath: IndexPath) {
        tableView.deselectRow(at: indexPath, animated: true)
        guard Section(rawValue: indexPath.section) == .actions, indexPath.row == 0 else { return }

        let picker = UIDocumentPickerViewController(forOpeningContentTypes: [UTType(filenameExtension: "mobiledevicepairing") ?? UTType.plainText,
                                                                            UTType.plainText, UTType.xml],
                                                    asCopy: true)
        picker.delegate = self
        self.present(picker, animated: true)
    }

    func documentPicker(_ controller: UIDocumentPickerViewController, didPickDocumentsAt urls: [URL]) {
        guard let url = urls.first, let data = try? Data(contentsOf: url) else { return }
        do {
            try JITPairing.shared.importData(data)
            let alert = UIAlertController(title: NSLocalizedString("Pairing imported", comment: ""),
                                          message: NSLocalizedString("Branch B is ready. Enable JIT again from an app's context menu.", comment: ""),
                                          preferredStyle: .alert)
            alert.addAction(UIAlertAction(title: "OK", style: .cancel))
            self.present(alert, animated: true)
        } catch {
            let alert = UIAlertController(title: NSLocalizedString("Invalid pairing file", comment: ""),
                                          message: error.localizedDescription,
                                          preferredStyle: .alert)
            alert.addAction(UIAlertAction(title: "OK", style: .cancel))
            self.present(alert, animated: true)
        }
        self.viewWillAppear(true)
    }
}
