//
//  JITViewController.swift
//  AltStore
//
//  Round 15 — the "Enable JIT" screen behind Settings.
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

        let schemeRegistered = controller.trollStoreSchemeIsRegistered

        var processRows: [Row] = [
            .status(title: NSLocalizedString("JIT in this process", comment: ""),
                    detail: JITSupport.statusLine(capability: capability)),
            .status(title: NSLocalizedString("Code-signing flags (csops)", comment: ""), detail: flags),
            // Round 16: the single thing that made "Enable JIT" look like a no-op on the device —
            // without TrollStore's URL Scheme, `apple-magnifier://` is answered by nobody.
            .status(title: NSLocalizedString("TrollStore link (apple-magnifier://)", comment: ""),
                    detail: schemeRegistered
                        ? NSLocalizedString("Registered — TrollStore will take over.", comment: "")
                        : NSLocalizedString("Not registered — open TrollStore → Settings → “URL Scheme” and turn it on.", comment: ""))
        ]

        if !capability.isDebugged, capability.isJITAvailable
        {
            processRows.append(.enableSelf)
        }

        if let reason = JITSupport.unavailableReason(capability: capability)
        {
            processRows.append(.note(reason))
        }

        sections.append(Section(title: NSLocalizedString("THIS APP", comment: ""),
                                footer: JITSupport.provisioningProfileLimitation,
                                rows: processRows))

        // Every installed app, so JIT can be turned on for Delta / LiveContainer / GBox without
        // going through TrollStore by hand.
        self.installedApps = self.fetchInstalledApps()

        if capability.isTrollStoreInstalled, !self.installedApps.isEmpty
        {
            let rows = self.installedApps.map { app in
                Row.enableForApp(name: app.name, bundleIdentifier: app.bundleIdentifier)
            }
            sections.append(Section(title: NSLocalizedString("OTHER APPS", comment: ""),
                                    footer: NSLocalizedString("Opens the app through TrollStore, which attaches for a moment so the kernel grants JIT. TrollStore must have “URL Scheme” enabled.", comment: ""),
                                    rows: rows))
        }

        sections.append(Section(title: NSLocalizedString("REQUIREMENTS", comment: ""),
                                footer: nil,
                                rows: JITSupport.trollStoreRequirements.map { Row.note("• " + $0) }))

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

    private func enableJITForThisApp(using backend: JITBackend)
    {
        let bundleIdentifier = Bundle.main.bundleIdentifier ?? "io.altstore.AltStore"

        switch backend
        {
        case .trollStoreURLScheme, .unavailable:
            JITController.shared.enableJITThroughTrollStore(bundleIdentifier: bundleIdentifier) { [weak self] opened in
                DispatchQueue.main.async {
                    guard let self else { return }
                    if !opened
                    {
                        self.showFailure(NSLocalizedString("TrollStore did not take over the request. Check that TrollStore has “URL Scheme” enabled, then try again.", comment: ""))
                    }
                    self.rebuild()
                }
            }

        case .selfAttach:
            if let reason = JITController.shared.enableJITThroughSelfAttach()
            {
                self.showFailure(reason)
            }
            self.rebuild()
        }
    }

    private func enableJIT(for app: InstalledApp)
    {
        let bundleIdentifier = app.bundleIdentifier
        let name = app.name

        JITController.shared.enableJITThroughTrollStore(bundleIdentifier: bundleIdentifier) { [weak self] opened in
            DispatchQueue.main.async {
                guard let self else { return }
                let message = opened
                    ? String(format: NSLocalizedString("TrollStore is opening %@ with JIT.", comment: ""), name)
                    : String(format: NSLocalizedString("Could not hand %@ to TrollStore. Enable “URL Scheme” in TrollStore settings and try again.", comment: ""), name)
                self.showFailure(message)
            }
        }
    }

    private func showFailure(_ message: String)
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
            content.secondaryText = NSLocalizedString("Uses TrollStore’s hand-off when available, otherwise a self-attach.", comment: "")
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
            self.enableJITForThisApp(using: JITController.shared.capability.preferredBackend)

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
