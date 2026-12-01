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

    private struct JITAppTarget {
        var name: String
        var bundleIdentifier: String
        var executableName: String
        var installOrigin: JITTargetInstallOrigin
        var installedApp: InstalledApp?
        var runningPID: Int32?
        var runningCSDebugged: Bool?

        var subtitle: String {
            if let pid = self.runningPID {
                let jitTag = (self.runningCSDebugged == true) ? "Kernel JIT ON" : "JIT off"
                return "[\(self.installOrigin.shortTag)] · Running (PID \(pid)) · \(jitTag)"
            }
            return "[\(self.installOrigin.shortTag)] · \(self.bundleIdentifier) · Not running"
        }
    }

    private enum Row {
        case status(title: String, detail: String)
        case selfTestReport(title: String, detail: String)
        case targetReport(title: String, detail: String)
        case userlandMaskNote(title: String, detail: String)
        case toggleLegacySection(expanded: Bool)
        case pairOnDevice
        case importPairing
        case endpointOverride(detail: String)
        case prepareDDI(detail: String)
        case clearPairing
        case enableSelf
        case txmToggle
        case selfTest
        case verifyRunningApps
        case enableForApp(index: Int)
        case note(String)
    }

    private var sections: [Section] = []
    private var installedApps: [InstalledApp] = []
    private var appTargets: [JITAppTarget] = []
    private var cachedEndpointReachable: Bool?
    private var endpointProbeGeneration = 0
    private var targetsProbeGeneration = 0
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
        if let raw = selfDiag.raw {
            flags = "0x" + String(raw, radix: 16)
        } else {
            flags = controller.codeSigningFlags.map { "0x" + String($0, radix: 16) } ?? NSLocalizedString("unavailable", comment: "")
        }

        let engineState: String
        if TrollStoreJIT.canUseInAppRootHelper {
            engineState = capability.isDebugged
                ? "JIT active · Root JIT (persona 99, \(flags))"
                : "Ready — Root JIT (persona 99, pairing-free, \(flags))"
        } else if TrollStoreJIT.canUseSelfTraceMe {
            engineState = capability.isDebugged
                ? "JIT active · PT_TRACE_ME (\(flags))"
                : "Ready — PT_TRACE_ME Self-JIT (\(flags))"
        } else {
            engineState = NSLocalizedString("Entitlements missing (requires TrollStore persona-mgmt / no-sandbox)", comment: "")
        }

        var sections: [Section] = []

        // 1. ALTSTORE JIT
        var statusRows: [Row] = [
            .status(title: NSLocalizedString("JIT Engine", comment: ""), detail: engineState)
        ]

        if !capability.isDebugged && capability.isJITAvailable {
            statusRows.append(.enableSelf)
        }

        statusRows.append(.selfTest)

        if let report = controller.lastVerificationReport {
            statusRows.append(.selfTestReport(
                title: String(format: NSLocalizedString("Last Self-Test (%d/%d)", comment: ""),
                              report.passedLayerCount,
                              report.totalLayerCount),
                detail: "\(report.summaryLine) · Tap for 6-layer report"
            ))
        }

        statusRows.append(.verifyRunningApps)

        if let maskNote = controller.selfUserlandMaskExplanation {
            statusRows.append(.userlandMaskNote(
                title: NSLocalizedString("Userland libc csops Masked", comment: ""),
                detail: maskNote
            ))
        }

        if let reason = JITSupport.unavailableReason(capability: capability) {
            statusRows.append(.note(reason))
        }

        sections.append(Section(
            title: NSLocalizedString("ALTSTORE JIT", comment: ""),
            footer: NSLocalizedString("Self-contained Root JIT runs inside AltStore with no external helper or pairing file. Verification runs a 6-layer ARM64 W^X test on AltStore and 7-layer live audits on sideloaded apps.", comment: ""),
            rows: statusRows
        ))

        // 1B. LAST TARGET VERIFICATION (compact single disclosure row; tap to open 7 layers)
        if let tv = JITAttachReportStore.shared.lastTargetVerification {
            let jitDetail: String
            if !tv.passed {
                jitDetail = tv.failureReason ?? "Verification failed"
            } else if tv.hasActiveJITPages {
                jitDetail = "\(tv.activeJITRegionCount) JIT region(s) (\(tv.activeJITMemoryKB) KB) · W^X OK"
            } else if tv.remoteWXProven {
                jitDetail = "Remote vm_map W^X & repatch OK"
            } else {
                jitDetail = "Verified"
            }
            sections.append(Section(
                title: NSLocalizedString("LAST VERIFICATION", comment: ""),
                footer: nil,
                rows: [
                    .targetReport(
                        title: "\(tv.appName.isEmpty ? tv.bundleID : tv.appName) [\(tv.installOrigin.shortTag)] — \(tv.layersPassed)/\(tv.totalLayers)",
                        detail: "\(jitDetail) · Tap for 7-layer report"
                    )
                ]
            ))
        }

        let shouldExpandLegacy = self.showLegacyFallback
            || !capability.hasSelfContainedJIT
            || capability.hasLockdownPairing
            || capability.hasRPPairing
            || JITPairingStore.shared.txmModeEnabled

        // 2. APPS (AltStore-installed + TrollStore-installed only; excludes App Store & AltStore itself)
        self.installedApps = self.fetchInstalledApps()
        let selfBundleID = Bundle.main.bundleIdentifier ?? ""
        let selfBundleURL = Bundle.main.bundleURL.standardizedFileURL
        let isSelfID: (String) -> Bool = { id in
            AltStoreBundleIdentifier.isAltStore(id)
                || (!selfBundleID.isEmpty && JITSupport.bundleIdentifiersMatch(id, selfBundleID))
        }

        if self.appTargets.isEmpty && !self.installedApps.isEmpty {
            self.appTargets = self.installedApps
                .filter { !isSelfID($0.bundleIdentifier) && ($0.resignedBundleIdentifier.isEmpty || !isSelfID($0.resignedBundleIdentifier)) }
                .map { app in
                    let effectiveID = app.resignedBundleIdentifier.isEmpty ? app.bundleIdentifier : app.resignedBundleIdentifier
                    return JITAppTarget(
                        name: app.name,
                        bundleIdentifier: effectiveID,
                        executableName: app.name,
                        installOrigin: .altStoreOrDevSigned,
                        installedApp: app,
                        runningPID: nil,
                        runningCSDebugged: nil
                    )
                }
        }
        if !self.appTargets.isEmpty {
            let appRows = self.appTargets.indices.map { Row.enableForApp(index: $0) }
            sections.append(Section(
                title: NSLocalizedString("APPS (ALTSTORE & TROLLSTORE)", comment: ""),
                footer: NSLocalizedString("Shows AltStore and TrollStore apps only. Tap any app to enable & verify JIT across 7 layers.", comment: ""),
                rows: appRows
            ))
        } else {
            sections.append(Section(
                title: NSLocalizedString("APPS (ALTSTORE & TROLLSTORE)", comment: ""),
                footer: nil,
                rows: [.note(NSLocalizedString("No other AltStore or TrollStore apps found.", comment: ""))]
            ))
        }

        // 3. ADVANCED: LEGACY DEBUGSERVER FALLBACK (auto-shown only if self-contained JIT unavailable,
        // or pairing/TXM configured, or user explicitly expands it)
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

        _ = selfBundleURL

        self.sections = sections
        self.tableView.reloadData()

        if probeEndpoint {
            self.refreshAppTargetsInBackground()
        }

        if probeEndpoint && shouldExpandLegacy && capability.hasRequiredPairing {
            self.refreshEndpointReachabilityInBackground(strategy: capability.transportStrategy)
        }
    }

    private func refreshAppTargetsInBackground() {
        self.targetsProbeGeneration &+= 1
        let generation = self.targetsProbeGeneration
        let coreDataApps = self.fetchInstalledApps()
        let selfBundleID = Bundle.main.bundleIdentifier ?? "io.altstore.AltStore"
        let selfBundleURL = Bundle.main.bundleURL.standardizedFileURL
        let selfPID = getpid()

        let managedMeta: [(name: String, bundleID: String, resignedID: String, app: InstalledApp)] = coreDataApps.map { app in
            var n = ""
            var bid = ""
            var rbid = ""
            if let moc = app.managedObjectContext {
                moc.performAndWait {
                    n = app.name
                    bid = app.bundleIdentifier
                    rbid = app.resignedBundleIdentifier
                }
            } else {
                n = app.name
                bid = app.bundleIdentifier
                rbid = app.resignedBundleIdentifier
            }
            return (n, bid, rbid, app)
        }

        DispatchQueue.global(qos: .userInitiated).async { [weak self] in
            let sideloadedApps = DeviceApps.sideloadedApps()
            let processes = OnDeviceJITAttacher.runningProcesses().filter { $0.pid != selfPID && $0.pid > 1 }
            let controller = JITController.shared

            func isSelfBundle(_ id: String) -> Bool {
                AltStoreBundleIdentifier.isAltStore(id)
                    || JITSupport.bundleIdentifiersMatch(id, selfBundleID)
            }

            var runningByBundle: [String: (pid: Int32, debugged: Bool)] = [:]
            for proc in processes {
                guard let path = JITTargetAudit.executablePath(for: proc.pid) else { continue }
                let exeURL = URL(fileURLWithPath: path)
                if let bid = JITSupport.bundleIdentifier(forExecutableURL: exeURL), !isSelfBundle(bid) {
                    let flags = controller.codeSigningFlags(of: proc.pid)
                    let dbg = flags.map { JITSupport.isDebugged(csFlags: $0) } ?? false
                    runningByBundle[bid] = (proc.pid, dbg)
                }
            }

            func findRunning(bundleID: String, executableName: String) -> (pid: Int32, debugged: Bool)? {
                if let exact = runningByBundle[bundleID] { return exact }
                if let matchedKey = runningByBundle.keys.first(where: { JITSupport.bundleIdentifiersMatch($0, bundleID) }) {
                    return runningByBundle[matchedKey]
                }
                if let p = JITSupport.matchProcess(name: executableName, pid: nil, candidates: processes), p.pid != selfPID {
                    let flags = controller.codeSigningFlags(of: p.pid)
                    return (p.pid, flags.map { JITSupport.isDebugged(csFlags: $0) } ?? false)
                }
                return nil
            }

            var merged: [JITAppTarget] = []
            var coveredBundleIDs: [String] = []

            for dev in sideloadedApps {
                guard !isSelfBundle(dev.bundleIdentifier) else { continue }
                if let url = dev.bundleURL, url.standardizedFileURL == selfBundleURL { continue }
                let managedMatch = managedMeta.first {
                    JITSupport.bundleIdentifiersMatch($0.bundleID, dev.bundleIdentifier)
                    || (!($0.resignedID.isEmpty) && JITSupport.bundleIdentifiersMatch($0.resignedID, dev.bundleIdentifier))
                }
                let exeName = dev.executableName ?? managedMatch?.name ?? dev.name
                let runInfo = findRunning(bundleID: dev.bundleIdentifier, executableName: exeName)
                coveredBundleIDs.append(dev.bundleIdentifier)
                if let managedMatch {
                    coveredBundleIDs.append(managedMatch.bundleID)
                    if !managedMatch.resignedID.isEmpty {
                        coveredBundleIDs.append(managedMatch.resignedID)
                    }
                }
                merged.append(JITAppTarget(
                    name: dev.name.isEmpty ? (managedMatch?.name ?? dev.bundleIdentifier) : dev.name,
                    bundleIdentifier: dev.bundleIdentifier,
                    executableName: exeName,
                    installOrigin: dev.installOrigin,
                    installedApp: managedMatch?.app,
                    runningPID: runInfo?.pid,
                    runningCSDebugged: runInfo?.debugged
                ))
            }

            for item in managedMeta {
                guard !isSelfBundle(item.bundleID),
                      (item.resignedID.isEmpty || !isSelfBundle(item.resignedID)) else { continue }
                if coveredBundleIDs.contains(where: {
                    JITSupport.bundleIdentifiersMatch($0, item.bundleID)
                    || (!item.resignedID.isEmpty && JITSupport.bundleIdentifiersMatch($0, item.resignedID))
                }) {
                    continue
                }
                let lookupID = item.resignedID.isEmpty ? item.bundleID : item.resignedID
                let resolvedURL = JITAppLauncher.bundleURL(for: lookupID) ?? JITAppLauncher.bundleURL(for: item.bundleID)
                if let resolvedURL, resolvedURL.standardizedFileURL == selfBundleURL {
                    continue
                }
                let exeName = resolvedURL.flatMap { JITSupport.executableName(inBundleAt: $0) } ?? item.name
                let origin = resolvedURL.map { JITTargetAudit.classifyOrigin(forBundleURL: $0) } ?? .altStoreOrDevSigned
                guard origin.isSideloadedJITOrigin else { continue }
                let runInfo = findRunning(bundleID: lookupID, executableName: exeName)
                merged.append(JITAppTarget(
                    name: item.name,
                    bundleIdentifier: lookupID,
                    executableName: exeName,
                    installOrigin: origin,
                    installedApp: item.app,
                    runningPID: runInfo?.pid,
                    runningCSDebugged: runInfo?.debugged
                ))
            }

            merged.sort { lhs, rhs in
                let lRun = lhs.runningPID != nil
                let rRun = rhs.runningPID != nil
                if lRun != rRun { return lRun && !rRun }
                return lhs.name.localizedCaseInsensitiveCompare(rhs.name) == .orderedAscending
            }

            DispatchQueue.main.async { [weak self] in
                guard let self, self.targetsProbeGeneration == generation else { return }
                self.appTargets = merged
                self.rebuild(probeEndpoint: false)
            }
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
                    } else if let tv = JITAttachReportStore.shared.lastTargetVerification {
                        self.showAlert(message: tv.detailedReport)
                    } else {
                        self.showAlert(message: NSLocalizedString("JIT enabled and verified for AltStore (CS_DEBUGGED active until quit).", comment: ""))
                    }
                    self.rebuild(probeEndpoint: true)
                }
            }
        }
    }

    private func handleTap(on target: JITAppTarget) {
        if let pid = target.runningPID {
            let sheet = UIAlertController(
                title: "\(target.name) [\(target.installOrigin.shortTag)]",
                message: "PID \(pid) · \(target.bundleIdentifier)",
                preferredStyle: .actionSheet
            )
            sheet.addAction(UIAlertAction(title: NSLocalizedString("Enable & Verify JIT (7 Layers)", comment: ""), style: .default) { [weak self] _ in
                self?.enableJIT(for: target)
            })
            sheet.addAction(UIAlertAction(title: NSLocalizedString("Verify Live JIT Status Only", comment: ""), style: .default) { [weak self] _ in
                self?.verifyLiveJITOnly(for: target, pid: pid)
            })
            sheet.addAction(UIAlertAction(title: NSLocalizedString("Cancel", comment: ""), style: .cancel))
            if let popover = sheet.popoverPresentationController {
                popover.sourceView = self.view
                popover.sourceRect = CGRect(x: self.view.bounds.midX, y: self.view.bounds.midY, width: 1, height: 1)
            }
            self.present(sheet, animated: true)
        } else {
            self.enableJIT(for: target)
        }
    }

    private func enableJIT(for target: JITAppTarget) {
        if let installedApp = target.installedApp {
            let name = target.name
            AppManager.shared.enableJIT(for: installedApp) { [weak self] result in
                DispatchQueue.main.async {
                    guard let self else { return }
                    switch result {
                    case .success:
                        let detail = JITAttachReportStore.shared.lastTargetVerification?.detailedReport
                            ?? JITAttachReportStore.shared.lastSuccessSummary
                            ?? String(format: NSLocalizedString("Enabled and verified JIT for %@. JIT stays active until the app exits.", comment: ""), name)
                        self.showAlert(message: detail)
                    case .failure(let error):
                        self.showAlert(message: error.localizedDescription)
                    }
                    self.rebuild(probeEndpoint: true)
                }
            }
            return
        }

        let spinner = UIAlertController(
            title: String(format: NSLocalizedString("Enable JIT · %@", comment: ""), target.name),
            message: "[\(target.installOrigin.rawValue)] Launching/attaching and running 7-layer JIT verification…",
            preferredStyle: .alert
        )
        self.present(spinner, animated: true)

        let attachAndVerify: (Int32?) -> Void = { [weak self] knownPID in
            DispatchQueue.global(qos: .userInitiated).async {
                let result = OnDeviceJITAttacher.enableJIT(processName: target.executableName,
                                                           processID: knownPID,
                                                           bundleIdentifier: target.bundleIdentifier)
                DispatchQueue.main.async { [weak self] in
                    guard let self else { return }
                    self.dismissPresentedAlert(spinner) {
                        switch result {
                        case .success(let outcome):
                            let tv = outcome.targetVerification
                            let summary = tv?.summary ?? "JIT enabled for \(target.name) (pid \(outcome.pid)) via \(outcome.via)"
                            JITAttachReportStore.shared.recordSuccess(
                                summary: summary,
                                evidence: outcome.evidence,
                                verification: tv
                            )
                            // Round 30: keep JIT on the app's LIVE pid across relaunches.
                            JITLiveSession.shared.beginTracking(appName: target.name,
                                                                bundleIdentifier: target.bundleIdentifier,
                                                                executableName: target.executableName,
                                                                pid: outcome.pid)
                            let extra = outcome.evidence
                                .sorted(by: { $0.key < $1.key })
                                .map { DiagnosisEvidence(key: $0.key, value: $0.value) }
                            DiagnosisRecorder.shared.recordActionSuccess(
                                operation: "enableJIT",
                                title: "Enabled JIT for \(target.name) [\(target.installOrigin.shortTag)]",
                                detail: tv?.detailedReport ?? summary,
                                appName: target.name,
                                bundleIdentifier: target.bundleIdentifier,
                                stage: .jit,
                                severity: .info,
                                remediation: [],
                                extraEvidence: extra
                            )
                            var displayMessage = tv?.detailedReport ?? summary
                            if let maskNote = JITController.shared.selfUserlandMaskExplanation {
                                displayMessage += "\n\nNote: \(maskNote)"
                            }
                            self.showAlert(message: displayMessage)

                        case .failure(let failure):
                            let msg = failure.errorDescription ?? "Failed to enable JIT."
                            var extra = failure.evidence
                                .sorted(by: { $0.key < $1.key })
                                .map { DiagnosisEvidence(key: $0.key, value: $0.value) }
                            extra.append(DiagnosisEvidence(key: "jit.target.origin", value: target.installOrigin.rawValue))
                            if let audit = OnDeviceJITAttacher.lastAudit {
                                for (k, v) in audit.evidence.sorted(by: { $0.key < $1.key }) {
                                    extra.append(DiagnosisEvidence(key: k, value: v))
                                }
                            }
                            DiagnosisRecorder.shared.recordActionFailure(
                                failure,
                                operation: "enableJIT",
                                appName: target.name,
                                bundleIdentifier: target.bundleIdentifier,
                                stage: .jit,
                                extraEvidence: extra
                            )
                            self.showAlert(message: msg)
                        }
                        self.rebuild(probeEndpoint: true)
                    }
                }
            }
        }

        if let pid = target.runningPID, pid > 1, (kill(pid, 0) == 0 || errno == EPERM) {
            attachAndVerify(pid)
            return
        }

        let fallbackURL = URL(string: "altstore-\(target.bundleIdentifier)://") ?? URL(string: "about:blank")!
        JITAppLauncher.ensureRunning(bundleIdentifier: target.bundleIdentifier,
                                     processName: target.executableName,
                                     openAppURL: fallbackURL) { [weak self] launchResult in
            guard let self else { return }
            switch launchResult {
            case .needsManualLaunch(let reason), .failed(let reason):
                self.dismissPresentedAlert(spinner) {
                    DiagnosisRecorder.shared.recordActionFailure(
                        NSError(domain: "io.altstore.JIT.Launch", code: 1, userInfo: [NSLocalizedDescriptionKey: reason]),
                        operation: "enableJIT",
                        appName: target.name,
                        bundleIdentifier: target.bundleIdentifier,
                        stage: .jit,
                        extraEvidence: [DiagnosisEvidence(key: "jit.target.origin", value: target.installOrigin.rawValue)]
                    )
                    self.showAlert(message: reason)
                    self.rebuild(probeEndpoint: true)
                }
            case .alreadyRunning, .launched:
                attachAndVerify(target.runningPID)
            }
        }
    }

    private func verifyLiveJITOnly(for target: JITAppTarget, pid: Int32) {
        let spinner = UIAlertController(
            title: String(format: NSLocalizedString("Verifying Live JIT · %@", comment: ""), target.name),
            message: "Inspecting PID \(pid) [\(target.installOrigin.shortTag)] across 7 verification layers (no ptrace pause)…",
            preferredStyle: .alert
        )
        self.present(spinner, animated: true)

        DispatchQueue.global(qos: .userInitiated).async {
            let tv = OnDeviceJITAttacher.verifyRunningTargetJIT(
                appName: target.name,
                bundleIdentifier: target.bundleIdentifier,
                processID: pid
            )
            var evidenceMap: [String: String] = [
                "jit.verifyOnly": "true",
                "jit.targetVerify.score": "\(tv.layersPassed)/\(tv.totalLayers)",
                "jit.targetVerify.origin": tv.installOrigin.rawValue,
                "jit.targetVerify.remoteWX": String(tv.remoteWXProven),
                "jit.targetVerify.activeJIT": tv.hasActiveJITPages
                    ? "\(tv.activeJITRegionCount) regions (\(tv.activeJITMemoryKB) KB)"
                    : "0 active pages"
            ]
            for line in tv.evidence {
                let parts = line.split(separator: "=", maxSplits: 1)
                if parts.count == 2 {
                    evidenceMap[String(parts[0])] = String(parts[1])
                }
            }
            if tv.passed, let maskNote = JITController.shared.selfUserlandMaskExplanation {
                evidenceMap["jit.selfUserlandCSOpsMasked"] = "true"
                evidenceMap["jit.userlandCSOpsNote"] = maskNote
            }
            if tv.passed {
                JITAttachReportStore.shared.recordSuccess(summary: tv.summary, evidence: evidenceMap, verification: tv)
            } else {
                JITAttachReportStore.shared.record(failure: tv.failureReason ?? tv.summary, verification: tv)
            }
            let extra = evidenceMap.sorted(by: { $0.key < $1.key }).map { DiagnosisEvidence(key: $0.key, value: $0.value) }
            DiagnosisRecorder.shared.recordActionSuccess(
                operation: "jitVerifyTarget",
                title: "Live JIT check for \(target.name) [\(tv.installOrigin.shortTag)]: \(tv.layersPassed)/\(tv.totalLayers)",
                detail: tv.detailedReport,
                appName: target.name,
                bundleIdentifier: target.bundleIdentifier,
                stage: .jit,
                severity: tv.passed ? .info : .warning,
                remediation: [],
                extraEvidence: extra
            )

            DispatchQueue.main.async { [weak self] in
                guard let self else { return }
                self.dismissPresentedAlert(spinner) {
                    var msg = tv.detailedReport
                    if tv.passed, let maskNote = JITController.shared.selfUserlandMaskExplanation {
                        msg += "\n\nNote: \(maskNote)"
                    }
                    self.showAlert(message: msg)
                    self.rebuild(probeEndpoint: true)
                }
            }
        }
    }

    private func runVerifyAllRunningApps() {
        let selfPID = getpid()
        let selfBundleID = Bundle.main.bundleIdentifier ?? "io.altstore.AltStore"
        let runningTargets = self.appTargets.compactMap { t -> (JITAppTarget, Int32)? in
            guard let pid = t.runningPID, pid != selfPID else { return nil }
            guard !AltStoreBundleIdentifier.isAltStore(t.bundleIdentifier),
                  !JITSupport.bundleIdentifiersMatch(t.bundleIdentifier, selfBundleID) else { return nil }
            return (t, pid)
        }

        let progress = UIAlertController(
            title: NSLocalizedString("Verify Running JIT Apps", comment: ""),
            message: runningTargets.isEmpty
                ? NSLocalizedString("Scanning running sideloaded apps…", comment: "")
                : String(format: NSLocalizedString("Auditing %d running app(s) across 7 layers…", comment: ""), runningTargets.count),
            preferredStyle: .alert
        )
        self.present(progress, animated: true)

        DispatchQueue.global(qos: .userInitiated).async {
            var targetsToInspect = runningTargets
            if targetsToInspect.isEmpty {
                let processes = OnDeviceJITAttacher.runningProcesses().filter { $0.pid != selfPID && $0.pid > 1 }
                for dev in DeviceApps.sideloadedApps() {
                    if AltStoreBundleIdentifier.isAltStore(dev.bundleIdentifier)
                        || JITSupport.bundleIdentifiersMatch(dev.bundleIdentifier, selfBundleID) {
                        continue
                    }
                    let exeName = dev.executableName ?? dev.name
                    if let p = JITSupport.matchProcess(name: exeName, pid: nil, candidates: processes), p.pid != selfPID {
                        let t = JITAppTarget(
                            name: dev.name,
                            bundleIdentifier: dev.bundleIdentifier,
                            executableName: exeName,
                            installOrigin: dev.installOrigin,
                            installedApp: nil,
                            runningPID: p.pid,
                            runningCSDebugged: nil
                        )
                        targetsToInspect.append((t, p.pid))
                    }
                }
            }

            guard !targetsToInspect.isEmpty else {
                DispatchQueue.main.async { [weak self] in
                    guard let self else { return }
                    self.dismissPresentedAlert(progress) {
                        self.showAlert(message: NSLocalizedString("No other running AltStore or TrollStore apps found. Open a sideloaded app first, then verify again.", comment: ""))
                    }
                }
                return
            }

            var reports: [JITTargetVerificationResult] = []
            for (target, pid) in targetsToInspect {
                let tv = OnDeviceJITAttacher.verifyRunningTargetJIT(
                    appName: target.name,
                    bundleIdentifier: target.bundleIdentifier,
                    processID: pid
                )
                reports.append(tv)
            }

            if let last = reports.last {
                if last.passed {
                    JITAttachReportStore.shared.recordSuccess(summary: last.summary, evidence: [:], verification: last)
                } else {
                    JITAttachReportStore.shared.record(failure: last.failureReason ?? last.summary, verification: last)
                }
            }

            let summaryLines = reports.map { tv -> String in
                let jitState = tv.passed
                    ? (tv.hasActiveJITPages ? "JIT ACTIVE (\(tv.activeJITRegionCount) regions, \(tv.activeJITMemoryKB) KB)" : "JIT READY (W^X verified, 0 active pages yet)")
                    : "JIT OFF/BLOCKED (\(tv.failureReason ?? "check layers"))"
                return "• \(tv.appName) [\(tv.installOrigin.shortTag)] PID \(tv.pid) — \(tv.layersPassed)/\(tv.totalLayers): \(jitState)"
            }
            var fullReport = summaryLines.joined(separator: "\n\n")
            if reports.contains(where: { $0.passed }),
               let maskNote = JITController.shared.selfUserlandMaskExplanation {
                fullReport += "\n\nNote: \(maskNote)"
            }
            var extra: [DiagnosisEvidence] = []
            for tv in reports {
                extra.append(DiagnosisEvidence(
                    key: "jit.running.\(tv.bundleID)",
                    value: "[\(tv.installOrigin.shortTag)] pid=\(tv.pid) score=\(tv.layersPassed)/\(tv.totalLayers) wx=\(tv.remoteWXProven) activeRegions=\(tv.activeJITRegionCount) activeKB=\(tv.activeJITMemoryKB)"
                ))
            }
            DiagnosisRecorder.shared.recordActionSuccess(
                operation: "jitVerifyRunning",
                title: "Verified \(reports.count) running app(s) for active JIT",
                detail: reports.map { $0.detailedReport }.joined(separator: "\n---\n"),
                stage: .jit,
                severity: .info,
                remediation: [],
                extraEvidence: extra
            )

            DispatchQueue.main.async { [weak self] in
                guard let self else { return }
                self.dismissPresentedAlert(progress) {
                    self.showAlert(message: fullReport)
                    self.rebuild(probeEndpoint: true)
                }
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

        case .selfTestReport(let title, let detail),
             .targetReport(let title, let detail),
             .userlandMaskNote(let title, let detail):
            content.text = title
            content.secondaryText = detail
            content.secondaryTextProperties.numberOfLines = 0
            cell.accessoryType = .disclosureIndicator
            cell.selectionStyle = .default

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

        case .verifyRunningApps:
            content.text = NSLocalizedString("Verify Running JIT Apps", comment: "")
            content.secondaryText = NSLocalizedString("Inspects running AltStore & TrollStore apps across 7 layers (remote vm_map W^X proof + active JIT memory scan).", comment: "")
            content.secondaryTextProperties.numberOfLines = 0
            cell.accessoryType = .disclosureIndicator
            cell.selectionStyle = .default

        case .enableForApp(let index):
            if self.appTargets.indices.contains(index) {
                let target = self.appTargets[index]
                content.text = target.name
                content.secondaryText = target.subtitle
            } else {
                content.text = NSLocalizedString("App", comment: "")
            }
            content.secondaryTextProperties.numberOfLines = 0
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
        case .verifyRunningApps:
            self.runVerifyAllRunningApps()
        case .enableForApp(let index):
            if self.appTargets.indices.contains(index) {
                self.handleTap(on: self.appTargets[index])
            }
        case .selfTestReport:
            if let report = JITController.shared.lastVerificationReport {
                let lines = report.layers.map { "[\($0.status.badge)] \($0.id.displayName)\n\($0.detail)" }
                self.showAlert(message: "\(report.summaryLine)\n\n" + lines.joined(separator: "\n\n"))
            }
        case .targetReport:
            if let tv = JITAttachReportStore.shared.lastTargetVerification {
                var msg = tv.detailedReport
                if let maskNote = JITController.shared.selfUserlandMaskExplanation {
                    msg += "\n\nNote: \(maskNote)"
                }
                self.showAlert(message: msg)
            }
        case .userlandMaskNote(_, let detail):
            self.showAlert(message: detail)
        case .status, .txmToggle, .note:
            break
        }
    }
}
