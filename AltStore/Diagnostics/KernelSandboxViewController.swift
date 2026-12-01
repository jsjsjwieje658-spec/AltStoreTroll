//
//  KernelSandboxViewController.swift
//  AltStore (fork: embedded AltServer)
//
//  Settings → Kernel & Sandbox.
//
//  One screen that answers the three questions the install ladder depends on, in the order they
//  matter, with the *measured* answer rather than a slogan:
//
//    1. How is this build allowed to install? (TrollStore / signed profile / ESign / nothing)
//    2. Is the sandbox actually escaped on this device? (six probes, run on demand)
//    3. Is CVE-2025-43520 even applicable here? (version window + MTE hardware)
//
//  It deliberately does not offer a "run exploit" button. The kernel stage is a research path
//  (see ForkKit/JIT/KernelExploitEnvironment.swift for why), and a button that pretends otherwise
//  would be the worst kind of lie in a build whose whole value is that its reports are true.
//  What the screen *does* give is the full gate report, the probe results, and a copy button so
//  the numbers can go into a bug report.
//

import UIKit
import os.log

import AltStoreCore

final class KernelSandboxViewController: UITableViewController {

    private struct Section {
        var title: String?
        var footer: String?
        var rows: [Row]
    }

    private enum Row {
        case value(title: String, detail: String, badge: String?)
        case paragraph(String)
        case probe(title: String, detail: String)
        /// A row that exists to be tapped. Its own case, so the tap handler never has to compare
        /// localised strings to know what it is looking at.
        case copyReport
    }

    private var sections: [Section] = []
    private var environment: KernelExploitEnvironment?
    private var probeResult: SandboxEscapeProbe.Result?
    private var eSignBundleIdentifier: String?
    private var isProbing = false

    init() {
        super.init(style: .insetGrouped)
        self.title = NSLocalizedString("Kernel & Sandbox", comment: "")
    }

    required init?(coder: NSCoder) {
        fatalError("KernelSandboxViewController is created from Settings.")
    }

    override func viewDidLoad() {
        super.viewDidLoad()

        self.tableView.register(UITableViewCell.self, forCellReuseIdentifier: "Cell")
        self.title = NSLocalizedString("Kernel & Sandbox", comment: "")

        self.navigationItem.rightBarButtonItem = UIBarButtonItem(title: NSLocalizedString("Probe", comment: ""),
                                                                 style: .plain,
                                                                 target: self,
                                                                 action: #selector(runProbe))
        self.navigationItem.rightBarButtonItem?.accessibilityHint = NSLocalizedString(
            "Measures whether this process is outside its sandbox and refreshes the kernel gate.",
            comment: ""
        )

        self.rebuild()
        self.runProbe()
    }

    // MARK: Probing

    @objc private func runProbe() {
        guard !self.isProbing else { return }
        self.isProbing = true
        self.navigationItem.rightBarButtonItem?.isEnabled = false

        DispatchQueue.global(qos: .userInitiated).async { [weak self] in
            let result = SandboxEscapeProbe.shared.run()
            // Second, independent measurement: the proc_pidfileportinfo layout the socket
            // primitive depends on (one socket + one fileport + one syscall).
            _ = SocketABIProbe.shared.run()
            let eSign = ESignHandoff.shared.installedBundleIdentifier()

            DispatchQueue.main.async {
                guard let self else { return }
                self.isProbing = false
                self.navigationItem.rightBarButtonItem?.isEnabled = true
                self.probeResult = result
                self.eSignBundleIdentifier = eSign
                self.rebuild()
                self.tableView.reloadData()
            }
        }
    }

    // MARK: Building

    private func rebuild() {
        // One builder for both screens (AppReadinessEnvironment.kernelEnvironment), so the
        // Settings verdict and the readiness card cannot drift apart.
        let environment = AppReadinessEnvironment.kernelEnvironment(sandboxProbe: self.probeResult)
        self.environment = environment

        var sections: [Section] = []

        // 1. Verdict
        sections.append(Section(
            title: NSLocalizedString("Verdict", comment: ""),
            footer: environment.blockReason.map { "→ " + $0 },
            rows: [
                .value(title: NSLocalizedString("iOS version", comment: ""),
                       detail: "\(environment.versionString) · \(environment.hardwareIdentifier ?? "unknown hardware")",
                       badge: nil),
                .value(title: "\(KernelExploitEnvironment.cve) (\(KernelExploitEnvironment.exploitName))",
                       detail: "\(environment.support.localizedTitle) · \(environment.offsetSource.rawValue)",
                       badge: environment.isEligibleForKernelStage ? "ELIGIBLE" : "N/A"),
                .value(title: NSLocalizedString("Signature class", comment: ""),
                       detail: environment.mayCarryRestrictedEntitlements
                       ? NSLocalizedString("Trust-cache signed, so restricted entitlements can exist in this binary.", comment: "")
                       : NSLocalizedString("AMFI authorises a restricted entitlement only through a provisioning profile or a trust cache. A normally-signed build cannot carry platform-application, so an exploit could not keep its gains across a relaunch here.", comment: ""),
                       badge: environment.mayCarryRestrictedEntitlements ? "PLATFORM" : "LIMITED"),
                .value(title: NSLocalizedString("Socket ABI (proc_pidfileportinfo)", comment: ""),
                       detail: environment.isFileportABIVerified
                       ? String(format: NSLocalizedString("inp_gencnt is where the port expects it (0x%x), measured on this device. The offset comes from the userspace headers, not the kernelcache, and is identical in the XNU tags that ship iOS 16 through 26.", comment: ""), KernelExploitABI.openSourceReadOffset)
                       : NSLocalizedString("Not verified on this device. Both the derivation and the open-source port read inp_gencnt at 0x110 (sizeof(proc_fileinfo) 0x18 + offsetof 0xF8); a silent drift here would break the socket primitive before the race is ever attempted, so it must be measured before any port is attempted.", comment: ""),
                       badge: environment.fileportABI.localizedTitle.uppercased()),
                .value(title: NSLocalizedString("Kernel stage in this build", comment: ""),
                       detail: NSLocalizedString("Gated, never automatic, and not linked in: it needs an offset set verified against this exact build plus a kernel image, none of which can be shipped safely inside a signing client.", comment: ""),
                       badge: "GATED"),
                .value(title: NSLocalizedString("Privileged install paths", comment: ""),
                       detail: environment.canRelyOnSandboxEscape
                       ? NSLocalizedString("A sandbox escape was measured on this device, so paths that need a privileged process may be used.", comment: "")
                       : NSLocalizedString("Not used: without a measured escape the installer takes a signer installd trusts (TrollStore helper, a signed profile, or ESign).", comment: ""),
                       badge: environment.canRelyOnSandboxEscape ? "ON" : "OFF")
            ]))

        // 2. Sandbox probes
        if let result = self.probeResult {
            var probeRows: [Row] = [
                .value(title: NSLocalizedString("Measured state", comment: ""),
                       detail: result.summary,
                       badge: result.isEscaped ? "ESCAPED" : "SANDBOXED")
            ]
            for line in result.lines {
                let parts = line.split(separator: "=", maxSplits: 1)
                guard parts.count == 2 else { continue }
                probeRows.append(.probe(title: self.friendlyProbeName(String(parts[0])),
                                        detail: String(parts[1])))
            }
            sections.append(Section(
                title: NSLocalizedString("Sandbox", comment: ""),
                footer: NSLocalizedString("Probes only touch paths outside the app container; the write probe creates and removes a file in /var/mobile/Library/AltStore. Nothing is modified.", comment: ""),
                rows: probeRows))
        } else {
            sections.append(Section(
                title: NSLocalizedString("Sandbox", comment: ""),
                footer: nil,
                rows: [.value(title: NSLocalizedString("Measuring…", comment: ""), detail: "", badge: nil)]))
        }

        // 3. Signing / installing routes
        var routes: [Row] = []
        let trollStore = LocalAppInstaller.trollStoreEnvironment
        routes.append(.value(title: "TrollStore helper",
                             detail: trollStore.canInstallViaTrollStoreHelper
                             ? NSLocalizedString("Present — ldid + CoreTrust bypass + System registration.", comment: "")
                             : NSLocalizedString("Not installed. This is the only path that accepts an unsigned .ipa without a third-party app.", comment: ""),
                             badge: trollStore.canInstallViaTrollStoreHelper ? "READY" : "MISSING"))
        routes.append(.value(title: "ESign",
                             detail: self.eSignBundleIdentifier.map { identifier in
                                 ESignHandoff.shared.hasVerifiedHandoff
                                 ? String(format: NSLocalizedString("%@ is installed and a handoff was verified — installs use its import URL.", comment: ""), identifier)
                                 : String(format: NSLocalizedString("%@ is installed. The first install opens the .ipa in ESign, which signs it with its own certificate.", comment: ""), identifier)
                             } ?? NSLocalizedString("Not installed. ESign is what makes an install possible on a device with neither TrollStore nor a usable Apple signing identity.", comment: ""),
                             badge: self.eSignBundleIdentifier == nil
                                ? "MISSING"
                                : (ESignHandoff.shared.hasVerifiedHandoff ? "READY" : "FIRST RUN")))
        routes.append(.value(title: NSLocalizedString("Apple-signed profile", comment: ""),
                             detail: EntitlementReader.hasEntitlement(ReadinessEntitlements.mobileInstallSPI)
                             ? NSLocalizedString("The mobile-install SPI is present, so a signed .ipa can be installed directly by this process.", comment: "")
                             : NSLocalizedString("No mobile-install SPI: signed installs need the Apple path, which installs the profile that travels inside the bundle.", comment: ""),
                             badge: EntitlementReader.hasEntitlement(ReadinessEntitlements.mobileInstallSPI) ? "READY" : "LIMITED"))
        sections.append(Section(
            title: NSLocalizedString("How an install can happen", comment: ""),
            footer: NSLocalizedString("The install ladder tries these in order: already installed → TrollStore helper → Apple-signed bundle → ESign → in-process ldid.", comment: ""),
            rows: routes))

        // 4. What the kernel stage would need (report text, monospaced-ish)
        if let environment = self.environment {
            sections.append(Section(
                title: NSLocalizedString("Full gate report", comment: ""),
                footer: nil,
                rows: [.paragraph(environment.reportText)]))

            sections.append(Section(
                title: nil,
                footer: nil,
                rows: [.copyReport]))
        }

        self.sections = sections
    }

    private func friendlyProbeName(_ key: String) -> String {
        switch key {
        case "sandbox.probe.euid": return NSLocalizedString("Effective uid", comment: "")
        case "sandbox.probe.diskRead": return NSLocalizedString("Raw disk read (/dev/disk0)", comment: "")
        case "sandbox.probe.csRaw": return NSLocalizedString("Our CS flags (raw syscall)", comment: "")
        case "sandbox.probe.csLibc": return NSLocalizedString("Our CS flags (libc)", comment: "")
        case "sandbox.probe.csDebugged": return NSLocalizedString("CS_DEBUGGED on ourselves", comment: "")
        case "sandbox.probe.userlandMasked": return NSLocalizedString("Userland csops masking", comment: "")
        default:
            if key.hasPrefix("sandbox.probe.list[") {
                let path = key.replacingOccurrences(of: "sandbox.probe.list[", with: "")
                    .replacingOccurrences(of: "]", with: "")
                return String(format: NSLocalizedString("List %@", comment: ""), path)
            }
            if key.hasPrefix("sandbox.probe.write[") {
                return NSLocalizedString("Write outside the container", comment: "")
            }
            return key
        }
    }

    // MARK: Table view

    override func numberOfSections(in tableView: UITableView) -> Int {
        self.sections.count
    }

    override func tableView(_ tableView: UITableView, numberOfRowsInSection section: Int) -> Int {
        self.sections[section].rows.count
    }

    override func tableView(_ tableView: UITableView, titleForHeaderInSection section: Int) -> String? {
        self.sections[section].title
    }

    override func tableView(_ tableView: UITableView, titleForFooterInSection section: Int) -> String? {
        self.sections[section].footer
    }

    override func tableView(_ tableView: UITableView, cellForRowAt indexPath: IndexPath) -> UITableViewCell {
        let row = self.sections[indexPath.section].rows[indexPath.row]
        // Built directly rather than dequeued: this screen has no storyboard and does not register
        // a reuse identifier, so `dequeueReusableCell(withIdentifier:)` would trap at runtime with
        // "unable to dequeue a cell". `UITableViewCell(style:reuseIdentifier:)` is the same cell
        // UIKit would hand back.
        let cell = UITableViewCell(style: .subtitle, reuseIdentifier: nil)
        var content = cell.defaultContentConfiguration()

        switch row {
        case .value(let title, let detail, let badge):
            content.text = badge.map { "\(title)  ·  \($0)" } ?? title
            content.secondaryText = detail.isEmpty ? nil : detail

        case .probe(let title, let detail):
            content.text = title
            content.secondaryText = detail

        case .paragraph(let text):
            content.text = nil
            content.secondaryText = text

        case .copyReport:
            content.text = NSLocalizedString("Copy report", comment: "")
            content.secondaryText = NSLocalizedString("Puts the gate report and every probe line on the clipboard.", comment: "")
        }

        content.secondaryTextProperties.numberOfLines = 0
        content.secondaryTextProperties.color = .secondaryLabel
        cell.contentConfiguration = content
        cell.selectionStyle = .none
        return cell
    }

    override func tableView(_ tableView: UITableView, didSelectRowAt indexPath: IndexPath) {
        tableView.deselectRow(at: indexPath, animated: true)

        guard let environment = self.environment else { return }
        let row = self.sections[indexPath.section].rows[indexPath.row]
        // The copy row is identified by its row kind, not by comparing localised strings: a
        // string comparison breaks the moment the title is localised, and `.value` alone does not
        // distinguish it from every other row on the screen.
        if case .copyReport = row {
            UIPasteboard.general.string = environment.reportText
                + "\n\n--- probes ---\n"
                + (self.probeResult?.lines.joined(separator: "\n") ?? "not run")
            DiagnosisRecorder.shared.recordActionSuccess(
                operation: "copyKernelGateReport",
                title: "Copied the kernel gate report",
                stage: .environment
            )
            return
        }

        if case .value(let title, let detail, _) = row, !detail.isEmpty {
            let alert = UIAlertController(title: title, message: detail, preferredStyle: .alert)
            alert.addAction(.ok)
            self.present(alert, animated: true)
        }
    }
}
