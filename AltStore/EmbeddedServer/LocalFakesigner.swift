//
//  LocalFakesigner.swift
//  AltStore (fork: embedded AltServer)
//
//  Fake-signs an app bundle in-process, the way TrollStore does, so that installs do not
//  depend on Apple signing or on `/var/MobileDevice/ProvisioningProfiles` (which this app
//  can never write — see ForkKit/Support/TrollStoreEnvironment.swift for the evidence).
//
//  How the signer is reached
//  -------------------------
//  AltSign vendors rileytestut/ldid and compiles `ldid.cpp` into a separate target whose
//  entry point is renamed with `#define main ldid_main` (AltSign/ldid/alt_ldid.cpp). The
//  symbol therefore exists in the app process already — `AltStoreCore.framework` contains
//  `_Z9ldid_mainiPPc` and the ldid type-info strings. This file resolves it with dlsym at
//  runtime instead of linking against it, because:
//
//    * a hard reference would fail the build if a future AltSign pin drops the symbol;
//    * dlsym keeps the capability *probeable* (`isAvailable`) so Server Status can show
//      whether fakesigning is possible before anything is attempted.
//
//  ldid's own failure mode is nasty: `_assert`/`_syscall` call `fprintf(stderr, …)` and
//  `exit(-1)` when C++ exceptions are off, which would kill the app mid-install. That is
//  why every call here is wrapped in an OperationJournal phase, and why stderr is captured
//  to Library/Diagnosis/stderr.log (see OperationJournalRecorder): the reason survives.
//

import Darwin
import Foundation
import os.log

final class LocalFakesigner {

    static let shared = LocalFakesigner()

    enum FakesignError: LocalizedError {
        case toolUnavailable
        case noExecutable(String)
        case failed(code: Int32, reason: String)

        var errorDescription: String? {
            switch self {
            case .toolUnavailable:
                return "The bundled ldid is not available in this build, so the app cannot fake-sign."
            case .noExecutable(let bundle):
                return "No executable found to sign in \(bundle)."
            case .failed(let code, let reason):
                return "ldid failed (\(code)): \(reason)"
            }
        }
    }

    private let log = OSLog(subsystem: "io.altstore.AltStore", category: "Fakesign")
    private let queue = DispatchQueue(label: "io.altstore.fakesigner", qos: .userInitiated)

    /// ldid's `main`, renamed by AltSign. C++-mangled, hence the explicit symbol name.
    private typealias LdidMain = @convention(c) (Int32, UnsafeMutablePointer<UnsafeMutablePointer<CChar>?>?) -> Int32

    private lazy var ldidMain: LdidMain? = {
        // RTLD_DEFAULT covers everything already loaded (AltStoreCore.framework). The
        // framework handle is tried as a fallback for two-level namespace builds.
        if let symbol = dlsym(UnsafeMutableRawPointer(bitPattern: -2), "_Z9ldid_mainiPPc") {
            return unsafeBitCast(symbol, to: LdidMain.self)
        }

        let handle = dlopen("@rpath/AltStoreCore.framework/AltStoreCore", RTLD_LAZY)
        defer { if handle != nil { dlclose(handle) } }
        if let symbol = dlsym(handle, "_Z9ldid_mainiPPc") {
            return unsafeBitCast(symbol, to: LdidMain.self)
        }

        return nil
    }()

    var isAvailable: Bool { self.ldidMain != nil }

    // MARK: Public

    /// Fake-signs every Mach-O inside `appBundleURL` with `entitlements`.
    /// Runs synchronously on a private queue; callers should already be off the main thread.
    func fakesign(appBundleURL: URL, entitlements: Data?) throws {
        guard let ldidMain = self.ldidMain else { throw FakesignError.toolUnavailable }

        var arguments = ["ldid", "-M"]

        if let entitlements = entitlements {
            let entitlementsURL = appBundleURL.deletingLastPathComponent()
                .appendingPathComponent(".altstore-entitlements.plist")
            try entitlements.write(to: entitlementsURL, options: .atomic)
            arguments.append("-S" + entitlementsURL.path)
        } else {
            arguments.append("-S")
        }

        arguments.append(appBundleURL.path)

        OperationJournalRecorder.shared.begin("fakesign", detail: "\(arguments.count) args")
        defer { OperationJournalRecorder.shared.end("fakesign") }

        let status = try self.invoke(ldidMain, arguments: arguments)
        guard status == 0 else {
            throw FakesignError.failed(code: status, reason: OperationJournalRecorder.stderrTail(maxCharacters: 600))
        }
    }

    /// Reads the entitlements already present in the bundle's executable (`ldid -e`), so a
    /// fakesigned app keeps exactly the entitlements the source shipped with — the same
    /// behaviour TrollStore has when the app already carries a fake signature.
    func entitlements(ofAppBundleAt appBundleURL: URL) -> Data? {
        guard let ldidMain = self.ldidMain else { return nil }

        let outputURL = FileManager.default.temporaryDirectory
            .appendingPathComponent("altstore-entitlements-\(UUID().uuidString).plist")

        // ldid writes entitlements to stdout, which this app redirects to its stderr log;
        // temporarily point fd 1 at our file instead.
        let savedStdout = dup(STDOUT_FILENO)
        let fd = open(outputURL.path, O_WRONLY | O_CREAT | O_TRUNC, 0o600)
        guard fd >= 0 else { return nil }

        dup2(fd, STDOUT_FILENO)
        let status = (try? self.invoke(ldidMain, arguments: ["ldid", "-e", appBundleURL.path])) ?? -1

        fflush(stdout)
        dup2(savedStdout, STDOUT_FILENO)
        close(savedStdout)
        close(fd)

        defer { try? FileManager.default.removeItem(at: outputURL) }

        guard status == 0, let data = try? Data(contentsOf: outputURL), !data.isEmpty else { return nil }
        return data
    }

    // MARK: Private

    private func invoke(_ function: LdidMain, arguments: [String]) throws -> Int32 {
        var argv: [UnsafeMutablePointer<CChar>?] = arguments.map { strdup($0) }
        defer { argv.forEach { free($0) } }
        argv.append(nil)

        return argv.withUnsafeMutableBufferPointer { buffer in
            function(Int32(arguments.count), buffer.baseAddress)
        }
    }
}
