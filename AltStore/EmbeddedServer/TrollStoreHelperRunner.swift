//
//  TrollStoreHelperRunner.swift
//  AltStore (fork: embedded AltServer)
//
//  Spawns TrollStore's own setuid helper so that a fake-signed app actually becomes
//  installable. `TrollStoreHelperPlan` (ForkKit) explains *why* this exists — in short:
//  ldid alone produces an ad-hoc signature that installd cannot evaluate
//  (`0xe800801c No code signature found`), while TrollStore signs the bundle with a fake
//  root certificate through the AMFI/CoreTrust multi-signer bug and, with its default
//  "custom" method, registers the app as a **System** app so FrontBoard will launch it.
//
//  Both of those need root and the fake CA material, so they cannot be done in-process.
//
//  Why posix_spawn and not NSTask: the helper is setuid root (TrollStore installs it that
//  way) and has to inherit nothing but a clean argv; `posix_spawn` lets us redirect
//  stdout/stderr into a temp file so the helper's own log reaches the diagnosis report.
//  `NSTask` is unavailable on iOS anyway.
//
//  The exit status is TrollStore's error code (see `TrollStoreHelperPlan.meaning(ofExitCode:)`),
//  which is what makes a failed install readable: 173 means "install ldid inside TrollStore",
//  180 means "the main binary is FairPlay-encrypted", 185 means "the CoreTrust bypass failed".
//

import Darwin
import Foundation
import os.log

final class TrollStoreHelperRunner {

    /// Domain for the errors this file produces. `DiagnosisRules` matches on it.
    /// The constant lives in ForkKit (`TrollStoreHelperPlan`) so the rule table and the
    /// runner cannot drift apart.
    static let errorDomain = TrollStoreHelperPlan.errorDomain

    /// Codes that are ours rather than TrollStore's (negative ⇒ no collision with 166…185).
    typealias OwnCode = TrollStoreHelperPlan.OwnCode

    struct Outcome {
        let exitCode: Int32
        let output: String
        let helperPath: String

        var isSuccess: Bool { self.exitCode == 0 }
        var isWarning: Bool { TrollStoreHelperPlan.isWarningExitCode(self.exitCode) }
        var meaning: String { TrollStoreHelperPlan.meaning(ofExitCode: self.exitCode) }
    }

    enum RunError: LocalizedError {
        case helperMissing(triedPaths: [String])
        case launchFailed(code: Int32, reason: String, helperPath: String)
        case failed(Outcome)

        var errorDescription: String? {
            switch self {
            case .helperMissing(let tried):
                return "TrollStore's helper is not installed, so this app cannot be signed with the "
                    + "fake root certificate that installd requires. Looked for: "
                    + tried.joined(separator: ", ")

            case .launchFailed(let code, let reason, let helperPath):
                return "Could not start TrollStore's helper at \(helperPath) (\(reason), errno \(code))."

            case .failed(let outcome):
                return "TrollStore's helper failed with status \(outcome.exitCode): \(outcome.meaning)"
            }
        }

        var errorCode: Int {
            switch self {
            case .helperMissing: return Int(OwnCode.helperMissing.rawValue)
            case .launchFailed: return Int(OwnCode.launchFailed.rawValue)
            case .failed(let outcome): return Int(outcome.exitCode)
            }
        }
    }

    private static let log = OSLog(subsystem: "io.altstore.AltStore", category: "TrollStoreHelper")

    // MARK: Locating

    /// Finds `TrollStore.app/trollstorehelper`.
    ///
    /// TrollStore.app lives in `/Applications` on iOS 14 installs and in
    /// `/var/containers/Bundle/Application/<UUID>/TrollStore.app` everywhere else, so the
    /// container root is scanned for a bundle whose Info.plist names one of TrollStore's
    /// identifiers. The scan is cheap (one directory listing, one plist read per app) and
    /// runs only when an install needs it.
    static func locateHelper(fileManager: FileManager = .default) -> URL? {
        let candidates = self.candidateHelperPaths(fileManager: fileManager)

        for path in candidates where fileManager.isExecutableFile(atPath: path) {
            return URL(fileURLWithPath: path)
        }

        return nil
    }

    static func candidateHelperPaths(fileManager: FileManager = .default) -> [String] {
        let discovery = self.trollStoreDiscoveryPaths(fileManager: fileManager)
        return TrollStoreHelperPlan.allCandidateHelperPaths(
            applicationBundlePaths: discovery.bundlePaths,
            roothideRootPaths: discovery.roothideRootPaths
        )
    }

    /// TrollStore.app / TrollStoreLite.app bundles and Dopamine-roothide jailbreak roots
    /// discovered in container roots or jailbreak env vars.
    private static func trollStoreDiscoveryPaths(fileManager: FileManager) -> (bundlePaths: [String], roothideRootPaths: [String]) {
        var paths: [String] = []
        var roothideRoots: [String] = []
        var seen = Set<String>()
        var seenRoots = Set<String>()

        func considerBundleDirectory(_ bundlePath: String) {
            guard !seen.contains(bundlePath),
                  let info = self.infoPlist(at: bundlePath, fileManager: fileManager),
                  TrollStoreHelperPlan.isTrollStoreApp(infoPlist: info) else {
                return
            }
            seen.insert(bundlePath)
            paths.append(bundlePath)
        }

        func recordRoothideRoot(_ rootPath: String) {
            guard !rootPath.isEmpty, !seenRoots.contains(rootPath) else { return }
            seenRoots.insert(rootPath)
            roothideRoots.append(rootPath)
        }

        // Check env-provided roothide / rootless root paths first when present.
        let env = ProcessInfo.processInfo.environment
        for key in ["JB_ROOT_PATH", "JBROOT", "JailbreakRoot"] {
            if let jbRoot = env[key], !jbRoot.isEmpty {
                recordRoothideRoot(jbRoot)
                let appsDir = (jbRoot as NSString).appendingPathComponent("Applications")
                if let items = try? fileManager.contentsOfDirectory(atPath: appsDir) {
                    for item in items.sorted() where item.hasSuffix(".app") {
                        considerBundleDirectory(appsDir + "/" + item)
                    }
                }
            }
        }

        let root = TrollStoreHelperPlan.applicationContainerRoot
        if let containers = try? fileManager.contentsOfDirectory(atPath: root) {
            for container in containers.sorted() {
                let containerPath = root + "/" + container

                if TrollStoreHelperPlan.isRoothideJailbreakRootDirectoryName(container) {
                    recordRoothideRoot(containerPath)
                    let appsDir = containerPath + "/Applications"
                    if let apps = try? fileManager.contentsOfDirectory(atPath: appsDir) {
                        for item in apps.sorted() where item.hasSuffix(".app") {
                            considerBundleDirectory(appsDir + "/" + item)
                        }
                    }
                    continue
                }

                guard let contents = try? fileManager.contentsOfDirectory(atPath: containerPath) else { continue }
                for item in contents where item.hasSuffix(".app") {
                    considerBundleDirectory(containerPath + "/" + item)
                }
            }
        }

        return (paths, roothideRoots)
    }

    private static func infoPlist(at bundlePath: String, fileManager: FileManager) -> [String: Any]? {
        let plistPath = bundlePath + "/Info.plist"
        guard let data = fileManager.contents(atPath: plistPath) else { return nil }
        return (try? PropertyListSerialization.propertyList(from: data, format: nil)) as? [String: Any]
    }

    // MARK: Running

    /// Runs the helper synchronously. Callers are already on a background queue
    /// (`LocalAppInstaller.installQueue`); this can take seconds to a minute for a large IPA.
    static func install(_ plan: TrollStoreHelperPlan, fileManager: FileManager = .default) throws -> Outcome {
        let outputURL = fileManager.temporaryDirectory
            .appendingPathComponent("trollstore-helper-\(UUID().uuidString).log")
        defer { try? fileManager.removeItem(at: outputURL) }

        OperationJournalRecorder.shared.note("trollstore-install", "helper: \(plan.helperURL.path)")
        OperationJournalRecorder.shared.note("trollstore-install", "args: \(plan.journalDescription)")

        let exitCode: Int32
        do {
            exitCode = try self.spawn(path: plan.helperURL.path,
                                      arguments: plan.arguments,
                                      redirectingOutputTo: outputURL)
        } catch let error as RunError {
            throw error
        } catch {
            throw RunError.launchFailed(code: Int32((error as NSError).code),
                                         reason: error.localizedDescription,
                                         helperPath: plan.helperURL.path)
        }

        let output = self.tail(of: outputURL, maxBytes: 4096, fileManager: fileManager)
        let outcome = Outcome(exitCode: exitCode, output: output, helperPath: plan.helperURL.path)

        if !output.isEmpty {
            OperationJournalRecorder.shared.note("trollstore-install", "output: \(output)")
        }
        OperationJournalRecorder.shared.note("trollstore-install",
                                             "exit: \(exitCode) (\(outcome.meaning))")

        if outcome.isSuccess || outcome.isWarning {
            return outcome
        }

        throw RunError.failed(outcome)
    }

    /// posix_spawn + waitpid. Returns the helper's exit status.
    private static func spawn(path: String, arguments: [String], redirectingOutputTo outputURL: URL) throws -> Int32 {
        var fileActions: posix_spawn_file_actions_t?
        posix_spawn_file_actions_init(&fileActions)
        defer { posix_spawn_file_actions_destroy(&fileActions) }

        let outputFD = open(outputURL.path, O_WRONLY | O_CREAT | O_TRUNC, 0o644)
        guard outputFD >= 0 else {
            throw RunError.launchFailed(code: errno,
                                         reason: "could not create the helper log (\(String(cString: strerror(errno))))",
                                         helperPath: path)
        }
        defer { close(outputFD) }

        posix_spawn_file_actions_adddup2(&fileActions, outputFD, STDOUT_FILENO)
        posix_spawn_file_actions_adddup2(&fileActions, outputFD, STDERR_FILENO)

        // The environment is rebuilt from ProcessInfo rather than read from `environ`:
        // `_NSGetEnviron()` is not exported to Swift on iOS ("cannot find '_NSGetEnviron' in
        // scope", CI run 46108848268), and posix_spawn must never be handed a NULL envp.
        var argv: [UnsafeMutablePointer<CChar>?] = arguments.map { strdup($0) }
        var envp: [UnsafeMutablePointer<CChar>?] = ProcessInfo.processInfo.environment.map {
            strdup("\($0.key)=\($0.value)")
        }
        defer {
            argv.forEach { free($0) }
            envp.forEach { free($0) }
        }
        argv.append(nil)
        envp.append(nil)

        var pid: pid_t = 0
        let spawnStatus = argv.withUnsafeMutableBufferPointer { argvBuffer in
            envp.withUnsafeMutableBufferPointer { envpBuffer in
                posix_spawn(&pid, path, &fileActions, nil, argvBuffer.baseAddress, envpBuffer.baseAddress)
            }
        }

        guard spawnStatus == 0 else {
            throw RunError.launchFailed(code: spawnStatus,
                                         reason: String(cString: strerror(spawnStatus)),
                                         helperPath: path)
        }

        var status: Int32 = 0
        var waited: pid_t

        repeat {
            waited = waitpid(pid, &status, 0)
        } while waited == -1 && errno == EINTR

        guard waited == pid else {
            throw RunError.launchFailed(code: errno,
                                         reason: "waitpid failed (\(String(cString: strerror(errno))))",
                                         helperPath: path)
        }

        // WIFEXITED / WEXITSTATUS without the C macros (not imported into Swift).
        let signal = status & 0x7f
        if signal != 0 {
            throw RunError.failed(Outcome(exitCode: OwnCode.killedBySignal.rawValue,
                                          output: "the helper was killed by signal \(signal)",
                                          helperPath: path))
        }

        return (status >> 8) & 0xff
    }

    /// Last `maxBytes` of the helper's log, with NULs and stray newlines cleaned up.
    private static func tail(of url: URL, maxBytes: Int, fileManager: FileManager) -> String {
        guard let handle = try? FileHandle(forReadingFrom: url) else { return "" }
        defer { try? handle.close() }

        let size = (try? handle.seekToEnd()) ?? 0
        let offset = size > UInt64(maxBytes) ? size - UInt64(maxBytes) : 0

        try? handle.seek(toOffset: offset)
        let data = (try? handle.readToEnd()) ?? Data()

        let text = String(decoding: data, as: UTF8.self)
            .replacingOccurrences(of: "\0", with: "")
            .trimmingCharacters(in: .whitespacesAndNewlines)

        return text
    }
}
