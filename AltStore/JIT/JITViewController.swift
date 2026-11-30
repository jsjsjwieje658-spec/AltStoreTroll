//
//  JITViewController.swift
//  AltStore
//
//  Settings → Enable JIT screen:
//    * live kernel CS_DEBUGGED status & active self-contained JIT backend
//    * 6-layer runtime JIT verification self-test (entitlements, root attach/detach, SYS_csops,
//      Mach VM W^X, ARM64 codegen execution, and dynamic W^X repatch)
//    * per-app Enable JIT launcher
//    * collapsible Advanced Legacy Debugserver section (hidden by default when self-contained
//      JIT is ready)
//

import UIKit
import CoreData
import UniformTypeIdentifiers

import AltStoreCore

final class JITViewController: UITableViewController, UIDocumentPickerDelegate {

    private struct Section {
        var title: String?
        var footer: String?
        var rows: [Row]
    }

    private enum Row {
        case status(title: String, detail: String)
        case toggleLegacySection(expanded: Bool)
        case pairOnDevice
        case importPairing
        case endpointOverride(detail: String)
        case prepareDDI(detail: String)
        case clearPairing
        case enableSelf
        case txmToggle
        case selfTest
        case enableForApp(name: String, bundleIdentifier: String)
        case note(String)
    }

    private var sections: [Section] = []
    private var installedApps: [InstalledApp] = []
    private var cachedEndpointReachable: Bool?
    private var endpointProbeGeneration = 0
    private var showLegacyFallback = false
    private var activePairingSession: JITOnDevicePairingSession?
    private weak var activePairingAlert: UIAlertController?

    init() {
        super.init(style: .insetGrouped)
        self.title = NSLocalizedString("Enable JIT", comment: "")
    }

    required init?(coder: NSCoder) {
        fatalError("JITViewController is created in code (Settings row).")
    }

    deinit {
        NotificationCenter.default.removeObserver(self)
        self.activePairingSession?.cancel()
    }

    override func viewDidLoad() {
        super.viewDidLoad()
        self.tableView.register(UITableViewCell.self, forCellReuseIdentifier: "Cell")
        NotificationCenter.default.addObserver(self,
                                               selector: #selector(self.pairingOrConfigDidChange),
                                               name: JITPairingStore.didChangeNotification,
                                               object: nil)
        self.rebuild(probeEndpoint: true)
    }

    override func viewWillAppear(_ animated: Bool) {
        super.viewWillAppear(animated)
        self.rebuild(probeEndpoint: true)
    }

    @objc private func pairingOrConfigDidChange() {
        DispatchQueue.main.async { [weak self] in
            self?.cachedEndpointReachable = nil
            self?.rebuild(probeEndpoint: true)
        }
    }

    // MARK: - Building

    private func refreshEndpointReachabilityInBackground(strategy: JITTransportStrategy) {
        self.endpointProbeGeneration &+= 1
        let generation = self.endpointProbeGeneration

        DispatchQueue.global(qos: .userInitiated).async { [weak self] in
            let reachable = JITEndpointDiscovery.shared.hasAnyReachableEndpoint(for: strategy)
            DispatchQueue.main.async { [weak self] in
                guard let self, self.endpointProbeGeneration == generation else { return }
                if self.cachedEndpointReachable != reachable {
                    self.cachedEndpointReachable = reachable
                    self.rebuild(probeEndpoint: false)
                }
            }
        }
    }

    private func rebuild(probeEndpoint: Bool = false) {
        let controller = JITController.shared
        var capability = controller.makeCapability(checkEndpoint: false)
        capability.hasReachableEndpoint = self.cachedEndpointReachable ?? false
        let selfDiag = controller.codeSigningFlagsComparison(of: getpid())
        let flags: String
        if let raw = selfDiag.raw, let libc = selfDiag.libc, raw != libc {
            flags = "kernel=0x\(String(raw, radix: 16)) (userland=0x\(String(libc, radix: 16)))"
        } else {
            flags = controller.codeSigningFlags.map { "0x" + String($0, radix: 16) } ?? NSLocalizedString("unavailable", comment: "")
        }

        let selfContainedSummary: String
        if TrollStoreJIT.canUseInAppRootHelper {
            selfContainedSummary = NSLocalizedString("Ready — built-in Root JIT (persona 99, pairing-free, no external app)", comment: "")
        } else if TrollStoreJIT.canUseSelfTraceMe {
            selfContainedSummary = NSLocalizedString("Ready — built-in PT_TRACE_ME Self-JIT (pairing-free)", comment: "")
        } else {
            selfContainedSummary = NSLocalizedString("Entitlements missing (requires TrollStore persona-mgmt / no-sandbox)", comment: "")
        }

        var sections: [Section] = []

        // 1. THIS APP
        var statusRows: [Row] = [
            .status(title: NSLocalizedString("JIT in this process", comment: ""),
                    detail: JITSupport.statusLine(capability: capability)),
            .status(title: NSLocalizedString("Kernel csops flags", comment: ""), detail: flags),
            .status(title: NSLocalizedString("Self-contained JIT engine", comment: ""), detail: selfContainedSummary)
        ]

        if let report = controller.lastVerificationReport {
            statusRows.append(.status(
                title: String(format: NSLocalizedString("Last multi-layer verification (%d/%d)", comment: ""),
                              report.passedLayerCount,
                              report.totalLayerCount),
                detail: report.summaryLine
            ))
            for layer in report.layers {
                statusRows.append(.status(
                    title: "[\(layer.status.badge)] \(layer.id.displayName)",
                    detail: layer.detail
                ))
            }
        }

        if let audit = OnDeviceJITAttacher.lastAudit {
            statusRows.append(.status(
                title: NSLocalizedString("Last JIT target", comment: ""),
                detail: (audit.bundleIdentifier ?? audit.executablePath ?? "?")
                    + " — AMFI " + audit.amfiVerdict
                    + ", " + String(audit.entitlements.count) + " entitlements"
            ))
        }

        if !capability.isDebugged && capability.isJITAvailable {
            statusRows.append(.enableSelf)
        }

        statusRows.append(.selfTest)

        if let reason = JITSupport.unavailableReason(capability: capability) {
            statusRows.append(.note(reason))
        }

        sections.append(Section(
            title: NSLocalizedString("THIS APP", comment: ""),
            footer: NSLocalizedString("Self-contained JIT runs entirely inside AltStore with no external helper app and no pairing file. The test spawns an isolated probe process and verifies 6 layers including live ARM64 code execution.", comment: ""),
            rows: statusRows
        ))

        // 2. ADVANCED: LEGACY DEBUGSERVER FALLBACK (auto-shown only if self-contained JIT unavailable,
        // or pairing/TXM configured, or user explicitly expands it)
        let shouldExpandLegacy = self.showLegacyFallback
            || !capability.hasSelfContainedJIT
            || capability.hasLockdownPairing
            || capability.hasRPPairing
            || JITPairingStore.shared.txmModeEnabled

        if shouldExpandLegacy {
            let debugserverDetail: String
            if self.cachedEndpointReachable == nil && capability.hasRequiredPairing {
                debugserverDetail = NSLocalizedString("Checking reachable Lockdown / VPN endpoint…", comment: "")
            } else {
                debugserverDetail = JITSupport.debugserverStatusLine(capability: capability)
            }

            let pairingSummary: String
            switch capability.transportStrategy {
            case .remotePairing:
                if capability.hasRPPairing {
                    let label = JITPairingStore.shared.pairedDeviceName ?? NSLocalizedString("Paired device", comment: "")
                    pairingSummary = "\(label) (RPPairing ready)"
                } else {
                    pairingSummary = NSLocalizedString("Not paired (optional legacy fallback)", comment: "")
                }
            case .lockdownTCP, .coreDeviceProxy:
                if capability.hasLockdownPairing {
                    pairingSummary = NSLocalizedString("Lockdown pairing file (.mobiledevicepairing) ready", comment: "")
                } else {
                    pairingSummary = NSLocalizedString("Not paired (optional legacy fallback)", comment: "")
                }
            }

            let endpointDetail: String
            if let manualHost = JITPairingStore.shared.manualHost {
                let portPart = JITPairingStore.shared.manualPort.map { ":\($0)" } ?? ""
                endpointDetail = "Manual: \(manualHost)\(portPart)"
            } else if let lastHost = JITPairingStore.shared.lastConnectedHost {
                let portPart = JITPairingStore.shared.lastConnectedPort.map { ":\($0)" } ?? ""
                endpointDetail = "Auto (last: \(lastHost)\(portPart))"
            } else {
                endpointDetail = capability.hasReachableEndpoint
                    ? NSLocalizedString("Auto-detected reachable endpoint", comment: "")
                    : NSLocalizedString("Auto (tap to override IP/port)", comment: "")
            }

            let ddiManifest = DeveloperDiskImageService.shared.currentManifest()
            let ddiDetail = DeveloperDiskImageService.shared.areFilesCached(for: ddiManifest)
                ? "\(ddiManifest.strategy.localizedTitle) — Cached locally"
                : "\(ddiManifest.strategy.localizedTitle) — Not downloaded yet (tap to download)"

            var setupRows: [Row] = []
            if capability.hasSelfContainedJIT {
                setupRows.append(.toggleLegacySection(expanded: true))
            }
            setupRows.append(.status(title: NSLocalizedString("Legacy debugserver status", comment: ""), detail: debugserverDetail))
            setupRows.append(.status(title: NSLocalizedString("Transport strategy", comment: ""), detail: capability.transportStrategy.localizedTitle))
            setupRows.append(.status(title: NSLocalizedString("Pairing status", comment: ""), detail: pairingSummary))
            setupRows.append(.pairOnDevice)
            setupRows.append(.importPairing)
            setupRows.append(.endpointOverride(detail: endpointDetail))
            setupRows.append(.prepareDDI(detail: ddiDetail))
            setupRows.append(.txmToggle)

            if JITPairingStore.shared.hasLockdownPairing || JITPairingStore.shared.hasRPPairing {
                setupRows.append(.clearPairing)
            }

            sections.append(Section(
                title: NSLocalizedString("LEGACY DEBUGSERVER FALLBACK (OPTIONAL)", comment: ""),
                footer: JITSupport.txmGuidance,
                rows: setupRows
            ))
        } else {
            sections.append(Section(
                title: NSLocalizedString("ADVANCED", comment: ""),
                footer: NSLocalizedString("Pairing files and VPN endpoints are not needed when Self-Contained Root JIT is active. Expand only for iOS 26 TXM mode or unentitled sideload fallbacks.", comment: ""),
                rows: [.toggleLegacySection(expanded: false)]
            ))
        }

        // 3. OTHER APPS
        self.installedApps = self.fetchInstalledApps()
        if !self.installedApps.isEmpty {
            let appRows = self.installedApps.map { app in
                Row.enableForApp(name: app.name, bundleIdentifier: app.bundleIdentifier)
            }
            sections.append(Section(
                title: NSLocalizedString("OTHER APPS", comment: ""),
                footer: NSLocalizedString("Grants JIT directly via AltStore's self-contained root JIT engine (with multi-layer kernel verification).", comment: ""),
                rows: appRows
            ))
        }

        // 4. REQUIREMENTS
        let reqLines = JITSupport.attachRequirements(forOSMajor: capability.osMajorVersion,
                                                     minor: capability.osMinorVersion,
                                                     hasSelfContainedJIT: capability.hasSelfContainedJIT)
        sections.append(Section(
            title: NSLocalizedString("HOW IT WORKS", comment: ""),
            footer: nil,
            rows: reqLines.map { Row.note("• " + $0) }
        ))

        self.sections = sections
        self.tableView.reloadData()

        if probeEndpoint && shouldExpandLegacy && capability.hasRequiredPairing {
            self.refreshEndpointReachabilityInBackground(strategy: capability.transportStrategy)
        }
    }

    private func fetchInstalledApps() -> [InstalledApp] {
        let context = DatabaseManager.shared.persistentContainer.viewContext
        let request = NSFetchRequest<InstalledApp>(entityName: "InstalledApp")
        request.sortDescriptors = [NSSortDescriptor(keyPath: \InstalledApp.name, ascending: true)]
        return (try? context.fetch(request)) ?? []
    }

    // MARK: - Actions

    private func dismissPresentedAlert(_ alert: UIAlertController, then completion: @escaping () -> Void) {
        if self.presentedViewController === alert {
            self.dismiss(animated: true, completion: completion)
        } else if alert.presentingViewController != nil {
            alert.dismiss(animated: true, completion: completion)
        } else {
            completion()
        }
    }

    private func enableJITForThisApp() {
        let spinner = UIAlertController(title: NSLocalizedString("Enable JIT for AltStore", comment: ""),
                                        message: NSLocalizedString("Enabling JIT via self-contained engine…", comment: ""),
                                        preferredStyle: .alert)
        self.present(spinner, animated: true)

        DispatchQueue.global(qos: .userInitiated).async {
            let failure = JITController.shared.enableJITThroughEmbeddedServer()
            DispatchQueue.main.async { [weak self] in
                guard let self else { return }
                self.dismissPresentedAlert(spinner) {
                    if let failure {
                        self.showAlert(message: failure)
                    } else {
                        self.showAlert(message: NSLocalizedString("JIT enabled and verified for AltStore (CS_DEBUGGED active until quit).", comment: ""))
                    }
                    self.rebuild()
                }
            }
        }
    }

    private func enableJIT(for app: InstalledApp) {
        let name = app.name
        AppManager.shared.enableJIT(for: app) { [weak self] result in
            DispatchQueue.main.async {
                guard let self else { return }
                switch result {
                case .success:
                    self.showAlert(message: String(format: NSLocalizedString("Enabled and verified JIT for %@. JIT stays active until the app exits.", comment: ""), name))
                case .failure(let error):
                    self.showAlert(message: error.localizedDescription)
                }
                self.rebuild()
            }
        }
    }

    private func startOnDevicePairing() {
        let ver = ProcessInfo.processInfo.operatingSystemVersion
        let strategy = JITTransportStrategy.forOSVersion(major: ver.majorVersion, minor: ver.minorVersion)

        if strategy != .remotePairing {
            let alert = UIAlertController(
                title: NSLocalizedString("Lockdown Pairing Required (iOS 14–17.3)", comment: ""),
                message: NSLocalizedString("iOS 14–17.3 requires a USB-created .mobiledevicepairing file with Wi-Fi Sync enabled in Finder or Apple Devices. Stock iOS lockdownd resets new pairing attempts over TCP/VPN/loopback (ECONNRESET 54).", comment: ""),
                preferredStyle: .alert
            )
            alert.addAction(UIAlertAction(title: NSLocalizedString("Import Pairing File…", comment: ""), style: .default) { [weak self] _ in
                self?.presentPairingFilePicker()
            })
            alert.addAction(UIAlertAction(title: NSLocalizedString("Try TCP Pair (Advanced)", comment: ""), style: .default) { [weak self] _ in
                self?.runLockdownTCPPairing()
            })
            alert.addAction(UIAlertAction(title: NSLocalizedString("Cancel", comment: ""), style: .cancel))
            self.present(alert, animated: true)
            return
        }

        self.activePairingSession?.cancel()
        let session = JITOnDevicePairingSession()
        self.activePairingSession = session

        let alert = UIAlertController(
            title: NSLocalizedString("Pair This Device", comment: ""),
            message: NSLocalizedString("Advertising on-device pairing host (_remotepairing-pairable-host._tcp)… Make sure LocalDevVPN / StosVPN is connected, or approve the Trust / Pairing Code prompt.", comment: ""),
            preferredStyle: .alert
        )
        alert.addAction(UIAlertAction(title: NSLocalizedString("Cancel", comment: ""), style: .cancel) { [weak self] _ in
            self?.activePairingSession?.cancel()
            self?.activePairingSession = nil
            self?.activePairingAlert = nil
        })
        self.activePairingAlert = alert
        self.present(alert, animated: true)

        session.onPhaseChanged = { [weak self] phase in
            guard let self else { return }
            switch phase {
            case .waitingForConnection:
                self.activePairingAlert?.message = NSLocalizedString("Waiting for iOS RemotePairing connection…", comment: "")
            case .verifying:
                self.activePairingAlert?.message = NSLocalizedString("Handshake connected — waiting for pairing confirmation…", comment: "")
            case .pin(let code):
                self.activePairingAlert?.message = String(format: NSLocalizedString("Pairing code: %@\nEnter or confirm this code if iOS prompts you.", comment: ""), code)
            case .succeeded(let name, let model):
                DiagnosisRecorder.shared.recordActionSuccess(
                    operation: "jitPairDevice",
                    title: "Paired device \(name) (\(model))",
                    detail: "Saved on-device RPPairing file.",
                    stage: .jit
                )
                let dismissTarget = self.activePairingAlert
                self.activePairingSession = nil
                self.activePairingAlert = nil
                if let dismissTarget {
                    self.dismissPresentedAlert(dismissTarget) {
                        self.showAlert(message: String(format: NSLocalizedString("Paired with %@ (%@). RPPairing file saved.", comment: ""), name, model))
                        self.rebuild()
                    }
                } else {
                    self.showAlert(message: String(format: NSLocalizedString("Paired with %@ (%@). RPPairing file saved.", comment: ""), name, model))
                    self.rebuild()
                }
            case .failed(let message):
                DiagnosisRecorder.shared.recordActionFailure(
                    NSError(domain: "io.altstore.JIT.Pairing", code: -1, userInfo: [NSLocalizedDescriptionKey: message]),
                    operation: "jitPairDevice",
                    stage: .jit
                )
                let dismissTarget = self.activePairingAlert
                self.activePairingSession = nil
                self.activePairingAlert = nil
                if let dismissTarget {
                    self.dismissPresentedAlert(dismissTarget) {
                        self.showAlert(message: message)
                        self.rebuild()
                    }
                } else {
                    self.showAlert(message: message)
                    self.rebuild()
                }
            }
        }
        session.start()
    }

    private func runLockdownTCPPairing() {
        let progress = UIAlertController(title: NSLocalizedString("Pairing…", comment: ""),
                                         message: NSLocalizedString("Searching for reachable lockdownd endpoint and starting TCP pair…", comment: ""),
                                         preferredStyle: .alert)
        self.present(progress, animated: true)

        DispatchQueue.global(qos: .userInitiated).async {
            let host = JITEndpointDiscovery.shared.discoverLockdownEndpoint(timeout: 0.6)
                ?? JITPairingStore.shared.manualHost
                ?? EndpointDiscoveryPlanner.defaultLocalVPNHost

            DispatchQueue.main.async {
                progress.message = String(format: NSLocalizedString("Connecting to lockdownd at %@:62078. Tap Trust on the iOS prompt if shown.", comment: ""), host)
            }

            do {
                try JITPairingStore.shared.pairLockdownOverTCP(host: host)
                DiagnosisRecorder.shared.recordActionSuccess(
                    operation: "jitLockdownTCPPair",
                    title: "Lockdown TCP pairing succeeded (\(host))",
                    stage: .jit
                )
                DispatchQueue.main.async { [weak self] in
                    guard let self else { return }
                    self.dismissPresentedAlert(progress) {
                        self.showAlert(message: String(format: NSLocalizedString("Lockdown pairing succeeded (%@) and saved.", comment: ""), host))
                        self.cachedEndpointReachable = nil
                        self.rebuild(probeEndpoint: true)
                    }
                }
            } catch {
                DiagnosisRecorder.shared.recordActionFailure(
                    error,
                    operation: "jitLockdownTCPPair",
                    stage: .jit,
                    extraEvidence: [DiagnosisEvidence(key: "jit.host", value: host)]
                )
                DispatchQueue.main.async { [weak self] in
                    guard let self else { return }
                    self.dismissPresentedAlert(progress) {
                        self.showAlert(message: error.localizedDescription)
                        self.rebuild()
                    }
                }
            }
        }
    }

    private func presentPairingFilePicker() {
        var types: [UTType] = [.propertyList, .xml, .data]
        if let pairingType = UTType(filenameExtension: "mobiledevicepairing") {
            types.insert(pairingType, at: 0)
        }
        let picker = UIDocumentPickerViewController(forOpeningContentTypes: types, asCopy: true)
        picker.delegate = self
        picker.allowsMultipleSelection = false
        self.present(picker, animated: true)
    }

    func documentPicker(_ controller: UIDocumentPickerViewController, didPickDocumentsAt urls: [URL]) {
        guard let url = urls.first else { return }
        do {
            let inspection = try JITPairingStore.shared.importPairingFile(at: url)
            DiagnosisRecorder.shared.recordActionSuccess(
                operation: "jitImportPairing",
                title: "Imported \(inspection.kind.localizedTitle)",
                detail: url.lastPathComponent,
                stage: .jit
            )
            self.showAlert(message: String(format: NSLocalizedString("Imported %@ successfully.", comment: ""), inspection.kind.localizedTitle))
            self.cachedEndpointReachable = nil
            self.rebuild(probeEndpoint: true)
        } catch {
            DiagnosisRecorder.shared.recordActionFailure(error, operation: "jitImportPairing", stage: .jit)
            self.showAlert(message: error.localizedDescription)
        }
    }

    private func promptEndpointOverride() {
        let alert = UIAlertController(
            title: NSLocalizedString("Endpoint Override", comment: ""),
            message: NSLocalizedString("Leave blank for automatic discovery (LocalDevVPN 10.7.0.1 / Wi-Fi / Bonjour _remotepairing._tcp). CIDR suffixes like /32 are stripped automatically.", comment: ""),
            preferredStyle: .alert
        )
        alert.addTextField { field in
            field.placeholder = "Host IP (e.g. 10.7.0.1)"
            field.text = JITPairingStore.shared.manualHost
            field.keyboardType = .decimalPad
        }
        alert.addTextField { field in
            field.placeholder = "Optional Port (e.g. 49152)"
            field.text = JITPairingStore.shared.manualPort.map(String.init)
            field.keyboardType = .numberPad
        }
        alert.addAction(UIAlertAction(title: NSLocalizedString("Save", comment: ""), style: .default) { [weak self] _ in
            let rawHost = alert.textFields?[0].text ?? ""
            let portText = alert.textFields?[1].text?.trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
            let normalizedHost = EndpointDiscoveryPlanner.normalizeHost(rawHost)
            let parsedPort = UInt16(portText)
            JITPairingStore.shared.manualHost = normalizedHost
            JITPairingStore.shared.manualPort = parsedPort
            DiagnosisRecorder.shared.recordActionSuccess(
                operation: "jitEndpointOverride",
                title: normalizedHost != nil ? "Saved JIT endpoint override" : "Cleared JIT endpoint override",
                detail: normalizedHost.map { "\($0)\(parsedPort.map { ":\($0)" } ?? "")" } ?? "Auto discovery",
                stage: .jit
            )
            self?.cachedEndpointReachable = nil
            self?.rebuild(probeEndpoint: true)
        })
        alert.addAction(UIAlertAction(title: NSLocalizedString("Reset to Auto", comment: ""), style: .destructive) { [weak self] _ in
            JITPairingStore.shared.manualHost = nil
            JITPairingStore.shared.manualPort = nil
            DiagnosisRecorder.shared.recordActionSuccess(
                operation: "jitEndpointOverride",
                title: "Reset JIT endpoint to Auto",
                stage: .jit
            )
            self?.cachedEndpointReachable = nil
            self?.rebuild(probeEndpoint: true)
        })
        alert.addAction(UIAlertAction(title: NSLocalizedString("Cancel", comment: ""), style: .cancel))
        self.present(alert, animated: true)
    }

    private func prepareDDI() {
        let manifest = DeveloperDiskImageService.shared.currentManifest()
        let alert = UIAlertController(
            title: manifest.strategy.localizedTitle,
            message: NSLocalizedString("Downloading Developer Disk Image files…", comment: ""),
            preferredStyle: .alert
        )
        self.present(alert, animated: true)

        DispatchQueue.global(qos: .userInitiated).async {
            do {
                _ = try DeveloperDiskImageService.shared.ensureFilesDownloaded(
                    for: manifest,
                    forceRedownload: DeveloperDiskImageService.shared.areFilesCached(for: manifest),
                    progressHandler: { _, status in
                        DispatchQueue.main.async {
                            alert.message = status
                        }
                    }
                )
                DiagnosisRecorder.shared.recordActionSuccess(
                    operation: "jitDownloadDDI",
                    title: "Downloaded \(manifest.strategy.localizedTitle)",
                    stage: .jit
                )
                DispatchQueue.main.async { [weak self] in
                    guard let self else { return }
                    self.dismissPresentedAlert(alert) {
                        self.showAlert(message: String(format: NSLocalizedString("%@ is cached and ready to mount.", comment: ""), manifest.strategy.localizedTitle))
                        self.rebuild()
                    }
                }
            } catch {
                DiagnosisRecorder.shared.recordActionFailure(error, operation: "jitDownloadDDI", stage: .jit)
                DispatchQueue.main.async { [weak self] in
                    guard let self else { return }
                    self.dismissPresentedAlert(alert) {
                        self.showAlert(message: error.localizedDescription)
                        self.rebuild()
                    }
                }
            }
        }
    }

    private func runSelfTest() {
        let alert = UIAlertController(
            title: NSLocalizedString("Test JIT mechanism", comment: ""),
            message: NSLocalizedString("Spawning isolated probe process and verifying 6 JIT layers (entitlements, attach/detach, kernel csops, Mach VM W^X, live ARM64 execution, and dynamic W^X repatch)…", comment: ""),
            preferredStyle: .alert
        )
        alert.addAction(UIAlertAction(title: NSLocalizedString("Cancel", comment: ""), style: .cancel))
        self.present(alert, animated: true)

        DispatchQueue.global(qos: .userInitiated).async {
            let test = OnDeviceJITAttacher.runSelfTest()
            let evidence = test.evidence
                .sorted(by: { $0.key < $1.key })
                .map { DiagnosisEvidence(key: $0.key, value: $0.value) }
            DiagnosisRecorder.shared.recordActionSuccess(
                operation: "jitSelfTest",
                title: test.succeeded ? "JIT verification self-test passed" : "JIT verification self-test failed",
                detail: test.verdict,
                stage: .jit,
                severity: test.succeeded ? .info : .warning,
                remediation: [],
                extraEvidence: evidence
            )
            DispatchQueue.main.async { [weak self] in
                guard let self else { return }
                self.dismissPresentedAlert(alert) {
                    let result = UIAlertController(
                        title: test.succeeded
                            ? NSLocalizedString("JIT Verified", comment: "")
                            : NSLocalizedString("JIT Verification Failed", comment: ""),
                        message: test.verdict,
                        preferredStyle: .alert
                    )
                    result.addAction(UIAlertAction(title: NSLocalizedString("OK", comment: ""), style: .default))
                    self.present(result, animated: true)
                    self.rebuild()
                }
            }
        }
    }

    @objc private func txmSwitchChanged(_ sender: UISwitch) {
        JITPairingStore.shared.txmModeEnabled = sender.isOn
        DiagnosisRecorder.shared.recordActionSuccess(
            operation: "jitToggleTXM",
            title: "TXM Breakpoint Mode \(sender.isOn ? "enabled" : "disabled")",
            stage: .jit
        )
    }

    private func showAlert(message: String) {
        let alert = UIAlertController(title: NSLocalizedString("JIT", comment: ""), message: message, preferredStyle: .alert)
        alert.addAction(UIAlertAction(title: NSLocalizedString("OK", comment: ""), style: .default))
        self.present(alert, animated: true)
    }

    // MARK: - Table view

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
        let cell = tableView.dequeueReusableCell(withIdentifier: "Cell", for: indexPath)
        let row = self.sections[indexPath.section].rows[indexPath.row]

        var content = UIListContentConfiguration.subtitleCell()
        cell.accessoryView = nil
        cell.accessoryType = .none
        cell.selectionStyle = .none

        switch row {
        case .status(let title, let detail):
            content.text = title
            content.secondaryText = detail
            content.secondaryTextProperties.numberOfLines = 0

        case .toggleLegacySection(let expanded):
            content.text = expanded
                ? NSLocalizedString("Hide Legacy Debugserver Options", comment: "")
                : NSLocalizedString("Show Legacy Debugserver / Pairing Options", comment: "")
            content.secondaryText = expanded
                ? NSLocalizedString("Collapse optional pairing/VPN fallback rows.", comment: "")
                : NSLocalizedString("Optional for iOS 26 TXM mode or non-TrollStore builds.", comment: "")
            content.secondaryTextProperties.numberOfLines = 0
            cell.accessoryType = .disclosureIndicator
            cell.selectionStyle = .default

        case .pairOnDevice:
            content.text = NSLocalizedString("Pair This Device", comment: "")
            content.secondaryText = NSLocalizedString("iOS 17.4+: pair on-device via RemotePairing. iOS 14–17.3: import USB .mobiledevicepairing.", comment: "")
            content.secondaryTextProperties.numberOfLines = 0
            cell.accessoryType = .disclosureIndicator
            cell.selectionStyle = .default

        case .importPairing:
            content.text = NSLocalizedString("Import Pairing File…", comment: "")
            content.secondaryText = NSLocalizedString("Load a .mobiledevicepairing or RPPairing .plist from Files.", comment: "")
            content.secondaryTextProperties.numberOfLines = 0
            cell.accessoryType = .disclosureIndicator
            cell.selectionStyle = .default

        case .endpointOverride(let detail):
            content.text = NSLocalizedString("Debugserver Endpoint", comment: "")
            content.secondaryText = detail
            content.secondaryTextProperties.numberOfLines = 0
            cell.accessoryType = .disclosureIndicator
            cell.selectionStyle = .default

        case .prepareDDI(let detail):
            content.text = NSLocalizedString("Developer Disk Image", comment: "")
            content.secondaryText = detail
            content.secondaryTextProperties.numberOfLines = 0
            cell.accessoryType = .disclosureIndicator
            cell.selectionStyle = .default

        case .clearPairing:
            content.text = NSLocalizedString("Clear Saved Pairing Files", comment: "")
            content.textProperties.color = .systemRed
            cell.selectionStyle = .default

        case .enableSelf:
            content.text = NSLocalizedString("Enable JIT for AltStore", comment: "")
            content.secondaryText = NSLocalizedString("Runs the self-contained JIT engine and verifies kernel CS_DEBUGGED.", comment: "")
            content.secondaryTextProperties.numberOfLines = 0
            cell.accessoryType = .disclosureIndicator
            cell.selectionStyle = .default

        case .txmToggle:
            content.text = NSLocalizedString("TXM Breakpoint Mode (iOS 26+)", comment: "")
            content.secondaryText = NSLocalizedString("Keep DebugProxy attached briefly to handle brk #0xf00d / brk #0x69 page preparation.", comment: "")
            content.secondaryTextProperties.numberOfLines = 0
            let toggle = UISwitch()
            toggle.isOn = JITPairingStore.shared.txmModeEnabled
            toggle.addTarget(self, action: #selector(self.txmSwitchChanged(_:)), for: .valueChanged)
            cell.accessoryView = toggle

        case .selfTest:
            content.text = NSLocalizedString("Test JIT mechanism", comment: "")
            content.secondaryText = NSLocalizedString("Verifies all 6 layers: entitlements, root attach/detach, SYS_csops, Mach VM W^X, ARM64 code execution, and live repatch.", comment: "")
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

    override func tableView(_ tableView: UITableView, didSelectRowAt indexPath: IndexPath) {
        tableView.deselectRow(at: indexPath, animated: true)

        switch self.sections[indexPath.section].rows[indexPath.row] {
        case .toggleLegacySection(let expanded):
            self.showLegacyFallback = !expanded
            self.rebuild(probeEndpoint: !expanded)
        case .pairOnDevice:
            self.startOnDevicePairing()
        case .importPairing:
            self.presentPairingFilePicker()
        case .endpointOverride:
            self.promptEndpointOverride()
        case .prepareDDI:
            self.prepareDDI()
        case .clearPairing:
            JITPairingStore.shared.clearPairingFiles()
            DiagnosisRecorder.shared.recordActionSuccess(
                operation: "jitClearPairing",
                title: "Cleared saved JIT pairing files",
                stage: .jit
            )
            self.cachedEndpointReachable = nil
            self.rebuild(probeEndpoint: true)
        case .enableSelf:
            self.enableJITForThisApp()
        case .selfTest:
            self.runSelfTest()
        case .enableForApp(_, let bundleIdentifier):
            if let app = self.installedApps.first(where: { $0.bundleIdentifier == bundleIdentifier }) {
                self.enableJIT(for: app)
            }
        case .status, .txmToggle, .note:
            break
        }
    }
}
