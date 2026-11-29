//
//  JITViewController.swift
//  AltStore
//
//  Round 18 — the "Enable JIT" screen behind Settings, without TrollStore's URL scheme.
//
//  Design constraints that came out of the round-14 crashes:
//    * no row-level table updates (plain `reloadData` only),
//    * every callback that touches UIKit is dispatched to the main thread,
//    * Core Data is read on the view context, never on a background queue that then builds cells.
//

import UIKit
import CoreData

import AltStoreCore

final class JITViewController: UITableViewController
{
    private struct Section
    {
        var title: String?
        var footer: String?
        var rows: [Row]
    }

    private enum Row
    {
        case status(title: String, detail: String)
        case enableSelf
        case selfTest
        case enableForApp(name: String, bundleIdentifier: String)
        case note(String)
    }

    private var sections: [Section] = []
    private var installedApps: [InstalledApp] = []

    init()
    {
        super.init(style: .insetGrouped)
        self.title = NSLocalizedString("Enable JIT", comment: "")
    }

    required init?(coder: NSCoder)
    {
        fatalError("JITViewController is created in code (Settings row).")
    }

    override func viewDidLoad()
    {
        super.viewDidLoad()

        self.tableView.register(UITableViewCell.self, forCellReuseIdentifier: "Cell")
        self.rebuild()
    }

    override func viewWillAppear(_ animated: Bool)
    {
        super.viewWillAppear(animated)
        self.rebuild()
    }

    // MARK: - Building

    private func rebuild()
    {
        let controller = JITController.shared
        let capability = controller.capability
        let flags = controller.codeSigningFlags.map { "0x" + String($0, radix: 16) } ?? NSLocalizedString("unavailable", comment: "")

        var sections: [Section] = []

        var processRows: [Row] = [
            .status(title: NSLocalizedString("JIT in this process", comment: ""),
                    detail: JITSupport.statusLine(capability: capability)),
            .status(title: NSLocalizedString("Code-signing flags (csops)", comment: ""), detail: flags),
            // Round 18: the two facts that decide whether the server can attach at all. They are
            // the first things a diagnosis log is read for now.
            .status(title: NSLocalizedString("task_for_pid-allow", comment: ""),
                    detail: capability.hasTaskForPidAllow
                        ? NSLocalizedString("Present — the embedded AltServer can attach.", comment: "")
                        : NSLocalizedString("Missing — this build cannot attach. Install through TrollStore.", comment: "")),
            .status(title: NSLocalizedString("get-task-allow", comment: ""),
                    detail: capability.hasGetTaskAllow
                        ? NSLocalizedString("Present.", comment: "")
                        : NSLocalizedString(" Missing — this build cannot be debugged, so no JIT.", comment: "")),
            // Round 20: the jails. AMFI decides, silently, whether another app may run invalid
            // pages (`mac_proc_check_run_cs_invalid`), and on a device where it says no the attach
            // returns success and changes nothing. This is the only remaining path there.
            // Round 23: the rung that works on a stock device — TrollStore's own root helper.
            // It is listed above the jailbreak line because it is not optional: root is the only
            // privilege AMFI accepts when it decides whether a process may be marked debugged.
            .status(title: NSLocalizedString("TrollStore helper", comment: ""),
                    detail: TrollStoreJIT.isAvailable
                        ? NSLocalizedString("Present — Enable JIT asks it first (`enable-jit <bundle id>` run as root). Works without a jailbreak.", comment: "")
                        : NSLocalizedString("Not found — TrollStore.app/trollstorehelper is missing, so Enable JIT can only try the in-process attach.", comment: "")),
            .status(title: NSLocalizedString("Jailbreak bridge", comment: ""),
                    detail: JITSupport.jailbreakBridgeLine(available: capability.hasJailbreakBridge,
                                                           origin: JailbreakBridge.origin,
                                                           inactive: JailbreakBridge.isInactive))
        ]

        if !capability.isDebugged, capability.preferredBackend == .selfAttach
        {
            processRows.append(.enableSelf)
        }

        // Round 21: the target's signature is what AMFI consults, so show what the last attempt
        // found — and give the mechanism a test that does not depend on any installed app.
        if let audit = OnDeviceJITAttacher.lastAudit
        {
            processRows.append(.status(title: NSLocalizedString("Last JIT target", comment: ""),
                                       detail: (audit.bundleIdentifier ?? audit.executablePath ?? "?")
                                           + " — AMFI " + audit.amfiVerdict
                                           + ", " + String(audit.entitlements.count) + " entitlements"))
        }

        processRows.append(.selfTest)

        if let reason = JITSupport.unavailableReason(capability: capability)
        {
            processRows.append(.note(reason))
        }

        sections.append(Section(title: NSLocalizedString("THIS APP", comment: ""),
                                footer: JITSupport.provisioningProfileLimitation,
                                rows: processRows))

        // Every installed app, so JIT can be turned on for LiveContainer / Delta / GBox from here:
        // the request goes to the embedded AltServer, which attaches and detaches.
        self.installedApps = self.fetchInstalledApps()

        if !self.installedApps.isEmpty
        {
            let rows = self.installedApps.map { app in
                Row.enableForApp(name: app.name, bundleIdentifier: app.bundleIdentifier)
            }
            sections.append(Section(title: NSLocalizedString("OTHER APPS", comment: ""),
                                    footer: NSLocalizedString("Sends an Enable JIT request to the embedded AltServer, which attaches to the app for a moment. The app must be running — tap Enable JIT after opening it.", comment: ""),
                                    rows: rows))
        }

        sections.append(Section(title: NSLocalizedString("REQUIREMENTS", comment: ""),
                                footer: nil,
                                rows: JITSupport.attachRequirements.map { Row.note("• " + $0) }))

        self.sections = sections
        self.tableView.reloadData()
    }

    private func fetchInstalledApps() -> [InstalledApp]
    {
        let context = DatabaseManager.shared.persistentContainer.viewContext
        let request = NSFetchRequest<InstalledApp>(entityName: "InstalledApp")
        request.sortDescriptors = [NSSortDescriptor(keyPath: \InstalledApp.name, ascending: true)]

        return (try? context.fetch(request)) ?? []
    }

    // MARK: - Actions

    private func enableJITForThisApp()
    {
        if let reason = JITController.shared.enableJITThroughSelfAttach()
        {
            self.showAlert(message: reason)
        }
        self.rebuild()
    }

    private func enableJIT(for app: InstalledApp)
    {
        let name = app.name

        AppManager.shared.enableJIT(for: app) { [weak self] result in
            DispatchQueue.main.async {
                guard let self else { return }

                switch result
                {
                case .success:
                    self.showAlert(message: String(format: NSLocalizedString("The embedded AltServer attached to %@. JIT stays on until the app is quit.", comment: ""), name))

                case .failure(let error):
                    self.showAlert(message: error.localizedDescription)
                }

                self.rebuild()
            }
        }
    }

    /// Round 21 — measures the attach mechanism with a target whose signature we control, so a
    /// failure can be attributed to the app or to the system instead of "JIT doesn't work".
    private func runSelfTest()
    {
        let alert = UIAlertController(title: NSLocalizedString("Test JIT mechanism", comment: ""),
                                      message: NSLocalizedString("Starting a test process…", comment: ""),
                                      preferredStyle: .alert)
        alert.addAction(UIAlertAction(title: NSLocalizedString("Cancel", comment: ""), style: .cancel))
        self.present(alert, animated: true)

        DispatchQueue.global(qos: .userInitiated).async {
            let test = OnDeviceJITAttacher.runSelfTest()

            OperationJournalRecorder.shared.note("jit-selftest", test.verdict)

            DispatchQueue.main.async { [weak self] in
                guard let self else { return }

                alert.dismiss(animated: true)

                let result = UIAlertController(title: test.succeeded
                                                ? NSLocalizedString("Mechanism works", comment: "")
                                                : NSLocalizedString("Mechanism refused", comment: ""),
                                               message: test.verdict,
                                               preferredStyle: .alert)
                result.addAction(UIAlertAction(title: NSLocalizedString("OK", comment: ""), style: .default))
                self.present(result, animated: true)

                self.rebuild()
            }
        }
    }

    private func showAlert(message: String)
    {
        let alert = UIAlertController(title: NSLocalizedString("JIT", comment: ""), message: message, preferredStyle: .alert)
        alert.addAction(UIAlertAction(title: NSLocalizedString("OK", comment: ""), style: .default))
        self.present(alert, animated: true)
    }

    // MARK: - Table view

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
        let cell = tableView.dequeueReusableCell(withIdentifier: "Cell", for: indexPath)
        let row = self.sections[indexPath.section].rows[indexPath.row]

        var content = UIListContentConfiguration.subtitleCell()
        cell.accessoryType = .none
        cell.selectionStyle = .none

        switch row
        {
        case .status(let title, let detail):
            content.text = title
            content.secondaryText = detail
            content.secondaryTextProperties.numberOfLines = 0

        case .enableSelf:
            content.text = NSLocalizedString("Enable JIT for AltStore", comment: "")
            content.secondaryText = NSLocalizedString("Spawns a short-lived copy of AltStore so the kernel marks both processes debuggable.", comment: "")
            content.secondaryTextProperties.numberOfLines = 0
            cell.accessoryType = .disclosureIndicator
            cell.selectionStyle = .default

        case .selfTest:
            content.text = NSLocalizedString("Test JIT mechanism", comment: "")
            content.secondaryText = NSLocalizedString("Attaches to a throwaway copy of AltStore and reports whether this device marks it debuggable. Changes nothing else.", comment: "")
            content.secondaryTextProperties.numberOfLines = 0
            cell.accessoryType = .disclosureIndicator
            cell.selectionStyle = .default

        case .enableForApp(let name, let bundleIdentifier):
            content.text = name
            content.secondaryText = bundleIdentifier
            cell.accessoryType = .disclosureIndicator
            cell.selectionStyle = .default

        case .note(let text):
            content.text = text
            content.textProperties.numberOfLines = 0
            content.textProperties.color = .secondaryLabel
        }

        cell.contentConfiguration = content
        return cell
    }

    override func tableView(_ tableView: UITableView, didSelectRowAt indexPath: IndexPath)
    {
        tableView.deselectRow(at: indexPath, animated: true)

        switch self.sections[indexPath.section].rows[indexPath.row]
        {
        case .enableSelf:
            self.enableJITForThisApp()

        case .selfTest:
            self.runSelfTest()

        case .enableForApp(_, let bundleIdentifier):
            if let app = self.installedApps.first(where: { $0.bundleIdentifier == bundleIdentifier })
            {
                self.enableJIT(for: app)
            }

        case .status, .note:
            break
        }
    }
}
