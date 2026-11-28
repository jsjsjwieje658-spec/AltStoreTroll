//
//  FakesignPlan.swift
//  AltStore (fork: embedded AltServer)
//
//  The exact `ldid` invocation for a fakesign, plus the lifetime of the temporary
//  entitlements file it points at.
//
//  Why this is its own type
//  ------------------------
//  Build `2026-11-28-ldid-guard` failed every install with
//
//      ldid refused to sign this app: ldid.cpp(1306): _assert(): errno=2
//
//  errno 2 is ENOENT, and ldid.cpp:1306 is `File::open`'s `_syscall(::open(path, flags))`,
//  i.e. ldid could not open one of the paths it was given — here the entitlements file from
//  `-S<path>`. The cleanup that removed that file was written as
//
//      if let entitlements = entitlements {
//          try entitlements.write(to: entitlementsURL, ...)
//          defer { try? FileManager.default.removeItem(at: entitlementsURL) }   // ← runs at the
//          arguments.append("-S" + entitlementsURL.path)                        //   end of the
//      }                                                                        //   if-block
//
//  so the file was deleted the moment the block ended, before ldid ever ran. ldid's message
//  does not name the path, which is why this was worth a whole round trip.
//
//  Keeping the plan (paths + arguments) and the file lifetime together makes the ordering
//  explicit and, more importantly, testable off-device: a unit test asserts the file still
//  exists when the arguments are ready.
//

import Foundation

public struct FakesignPlan {

    public enum PlanningError: Error, Equatable, CustomStringConvertible {
        case bundleMissing(String)
        case entitlementsMissing(String)
        case entitlementsUnwritable(String)

        public var description: String {
            switch self {
            case .bundleMissing(let path):
                return "the app bundle to sign does not exist at \(path)"
            case .entitlementsMissing(let path):
                return "the entitlements file passed to ldid is gone: \(path)"
            case .entitlementsUnwritable(let path):
                return "the entitlements file could not be written: \(path)"
            }
        }
    }

    public let executable: String
    public let bundleURL: URL
    public let entitlementsURL: URL?

    /// Arguments for ldid's `main`, argv[0] included.
    public let arguments: [String]

    /// Writes the entitlements file (when there are entitlements) and builds the arguments.
    /// The file stays on disk until `discardEntitlementsFile()` is called — after ldid ran.
    public init(bundleURL: URL,
                entitlements: Data?,
                fileManager: FileManager = .default,
                uniqueIdentifier: UUID = UUID()) throws
    {
        self.executable = "ldid"
        self.bundleURL = bundleURL

        guard fileManager.fileExists(atPath: bundleURL.path) else {
            throw PlanningError.bundleMissing(bundleURL.path)
        }

        var arguments = ["ldid", "-M"]
        var entitlementsURL: URL?

        if let entitlements = entitlements, !entitlements.isEmpty {
            // Unique name: two installs can fakesign at the same time, and a fixed name would
            // let one delete the other's file mid-sign.
            let url = bundleURL.deletingLastPathComponent()
                .appendingPathComponent(".altstore-entitlements-\(uniqueIdentifier.uuidString).plist")

            guard fileManager.createFile(atPath: url.path, contents: entitlements) else {
                throw PlanningError.entitlementsUnwritable(url.path)
            }

            entitlementsURL = url
            arguments.append("-S" + url.path)
        } else {
            // ldid accepts a bare -S: sign with no entitlements.
            arguments.append("-S")
        }

        arguments.append(bundleURL.path)

        self.entitlementsURL = entitlementsURL
        self.arguments = arguments
    }

    /// Every path handed to ldid must exist *now*; ldid's own message on ENOENT does not say
    /// which path failed. Throws instead of calling into ldid when something is gone.
    public func preflight(fileManager: FileManager = .default) throws {
        guard fileManager.fileExists(atPath: self.bundleURL.path) else {
            throw PlanningError.bundleMissing(self.bundleURL.path)
        }

        if let entitlementsURL = self.entitlementsURL,
           !fileManager.fileExists(atPath: entitlementsURL.path)
        {
            throw PlanningError.entitlementsMissing(entitlementsURL.path)
        }
    }

    /// Removes the temporary entitlements file. Call after ldid has returned.
    public func discardEntitlementsFile(fileManager: FileManager = .default) {
        guard let entitlementsURL = self.entitlementsURL else { return }
        try? fileManager.removeItem(at: entitlementsURL)
    }

    /// One-line description for the journal: paths only, with the app name shortened.
    public var journalDescription: String {
        let arguments = self.arguments.dropFirst()  // argv[0] is always "ldid"
        return arguments.joined(separator: " ")
    }
}
