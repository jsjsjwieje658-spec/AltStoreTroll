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
        case assertionFailed(String)
        case invalidPlan(String)

        var errorDescription: String? {
            switch self {
            case .toolUnavailable:
                return "The bundled ldid is not available in this build, so the app cannot fake-sign."
            case .noExecutable(let bundle):
                return "No executable found to sign in \(bundle)."
            case .failed(let code, let reason):
                return "ldid failed (\(code)): \(reason)"
            case .invalidPlan(let reason):
                return "The fake-signing step could not be prepared: \(reason)"

            case .assertionFailed(let reason):
                // ldid signals failures by throwing a C++ exception (its `_assert`/`_syscall`
                // macros). LdidCallGuard catches it, so the app keeps running and the reason
                // reaches the diagnosis report instead of killing the process.
                return "ldid refused to sign this app: \(reason)"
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

        // `FakesignPlan` owns the `-S<file>` entitlements file for as long as ldid needs it.
        // Writing it inline here used to delete it immediately (a `defer` scoped to the `if`
        // that wrote it), and ldid reports the resulting ENOENT without saying which path:
        // `ldid.cpp(1306): _assert(): errno=2`.
        let plan: FakesignPlan
        do {
            plan = try FakesignPlan(bundleURL: appBundleURL, entitlements: entitlements)
        } catch {
            throw FakesignError.invalidPlan(String(describing: error))
        }
        defer { plan.discardEntitlementsFile() }

        do {
            try plan.preflight()
        } catch {
            throw FakesignError.invalidPlan(String(describing: error))
        }

        OperationJournalRecorder.shared.begin("fakesign", detail: "\(plan.arguments.count) args")
        defer { OperationJournalRecorder.shared.end("fakesign") }

        // The exact argv, minus argv[0]: if ldid ever fails on a path again, the path it was
        // given is in the log instead of having to be guessed from `errno`.
        OperationJournalRecorder.shared.note("fakesign", "args: \(plan.journalDescription)")

        let status = try self.invoke(ldidMain, arguments: plan.arguments)
        guard status == 0 else {
            throw FakesignError.failed(code: status, reason: OperationJournalRecorder.stderrTail(maxCharacters: 600))
        }
    }

    /// Reads the entitlements already embedded in the bundle's executable, so a fakesigned
    /// app keeps exactly what the source shipped with.
    ///
    /// This used to shell out to `ldid -e` with the **bundle** path. ldid's `main` tests
    /// `S_ISDIR()` first, and the directory branch starts with `_assert(flag_S)`
    /// (ldid.cpp:3464); `-e` never sets `flag_S`, so ldid threw `std::runtime_error`, the
    /// exception was uncaught, and libc++abi terminated the app — the SIGABRT on queue
    /// `io.altstore.embedded.installer` in AltStore-2026-11-28-101915.ips. Passing the
    /// executable instead only moves the problem to `_assert(signature != NULL)`
    /// (ldid.cpp:3563), which fires for any unsigned binary. Parsing the signature blob is
    /// the only version that cannot assert at all.
    func entitlements(ofAppBundleAt appBundleURL: URL) -> Data? {
        guard let executableURL = Self.executableURL(inAppBundleAt: appBundleURL) else {
            OperationJournalRecorder.shared.note("fakesign", "no executable in \(appBundleURL.lastPathComponent)")
            return nil
        }

        do {
            let entitlements = try MachOEntitlements.entitlements(inExecutableAt: executableURL)
            let detail = entitlements.map { "\($0.count) bytes" } ?? "none embedded"
            OperationJournalRecorder.shared.note("fakesign", "entitlements: \(detail)")
            return entitlements
        } catch {
            OperationJournalRecorder.shared.note("fakesign", "entitlement read failed: \(error)")
            return nil
        }
    }

    /// `CFBundleExecutable` from the bundle's Info.plist, with the bundle name as fallback.
    static func executableURL(inAppBundleAt appBundleURL: URL) -> URL? {
        var name = appBundleURL.deletingPathExtension().lastPathComponent
        let infoPlistURL = appBundleURL.appendingPathComponent("Info.plist")
        if let data = try? Data(contentsOf: infoPlistURL),
           let plist = try? PropertyListSerialization.propertyList(from: data, format: nil) as? [String: Any],
           let executable = plist["CFBundleExecutable"] as? String,
           !executable.isEmpty
        {
            name = executable
        }

        let executableURL = appBundleURL.appendingPathComponent(name)
        return FileManager.default.fileExists(atPath: executableURL.path) ? executableURL : nil
    }

    // MARK: Private

    /// Calls ldid's `main` through `LdidCallGuard` (a C++ `catch` in AltStore/EmbeddedServer/
    /// LdidCallGuard.cpp). ldid reports every failure by throwing, and an uncaught C++
    /// exception cannot be caught from Swift: without this it is `std::terminate` → abort().
    private func invoke(_ function: LdidMain, arguments: [String]) throws -> Int32 {
        var argv: [UnsafeMutablePointer<CChar>?] = arguments.map { strdup($0) }
        defer { argv.forEach { free($0) } }
        argv.append(nil)

        var errorBuffer = [CChar](repeating: 0, count: 512)
        let status = errorBuffer.withUnsafeMutableBufferPointer { errorBuffer in
            argv.withUnsafeMutableBufferPointer { buffer in
                ALTLdidInvoke(unsafeBitCast(function, to: UnsafeMutableRawPointer.self),
                              Int32(arguments.count),
                              buffer.baseAddress,
                              errorBuffer.baseAddress,
                              Int32(errorBuffer.count))
            }
        }

        if status == ALTLDID_UNAVAILABLE {
            throw FakesignError.toolUnavailable
        }

        if status == ALTLDID_CAUGHT_EXCEPTION {
            let reason = String(cString: errorBuffer)
            OperationJournalRecorder.shared.note("fakesign", "ldid threw: \(reason)")
            throw FakesignError.assertionFailed(reason.isEmpty ? "an unknown C++ exception" : reason)
        }

        return status
    }
}
