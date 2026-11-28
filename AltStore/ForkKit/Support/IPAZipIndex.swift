//
//  IPAZipIndex.swift
//  ForkKit
//
//  Reads the *entry names* of an .ipa without unzipping it, so the installer can tell
//  "this .ipa carries `Payload/App.app/embedded.mobileprovision`" (an Apple-signed
//  bundle, which installd can verify) from "this .ipa has no profile at all" (only a
//  fake signature is possible).
//
//  Why this exists (evidence, 2026-11-28, log.zip-8)
//  ------------------------------------------------
//  The fork used to decide *how* to install from the device environment alone
//  (`TrollStoreEnvironment.canInstallWithoutProvisioningProfile`) and therefore
//  fake-signed every .ipa, even the ones AltSign had just signed with the user's
//  certificate *and* a freshly fetched profile. Every such install failed with
//
//      0xe800801c (No code signature found.)   LibMISErrorNumber=-402620388
//
//  while the Apple-signed bundle sitting in the same .ipa was never offered to installd.
//  The decision belongs to the artefact: does it contain a profile, or not?
//
//  Implementation notes
//  --------------------
//  Only the ZIP central directory is read (end-of-central-directory record → central
//  file headers), never the payload, so a 500 MB .ipa costs a couple of MB of I/O. The
//  format is documented in PKWARE's APPNOTE.TXT §4.3.12 (central directory structure),
//  §4.3.16 (zip64 end of central directory) and §4.3.6 (end of central directory
//  record).
//

import Foundation

public struct IPAZipIndex: Equatable, Sendable {

    /// PK\x01\x02 — "central file header signature", APPNOTE §4.3.12.
    public static let centralFileHeaderSignature: UInt32 = 0x0201_4B50
    /// PK\x05\x06 — "end of central directory record", APPNOTE §4.3.6.
    public static let endOfCentralDirectorySignature: UInt32 = 0x0605_4B50
    /// PK\x06\x06 — zip64 end of central directory record, APPNOTE §4.3.14.
    public static let zip64EndOfCentralDirectorySignature: UInt32 = 0x0606_4B50
    /// PK\x06\x07 — zip64 end of central directory locator, APPNOTE §4.3.15.
    public static let zip64EndOfCentralDirectoryLocatorSignature: UInt32 = 0x0706_4B50

    /// The file AltSign writes into an app bundle (`ALTSigner.mm`, `prepareApp`).
    public static let embeddedProvisioningProfileName = "embedded.mobileprovision"

    /// Every entry name in the archive, in central-directory order.
    public let entryNames: [String]

    public init(entryNames: [String]) {
        self.entryNames = entryNames
    }

    public enum ReadError: Error, Equatable, CustomStringConvertible {
        case fileTooSmall(Int)
        case endOfCentralDirectoryNotFound
        case truncatedCentralDirectory(declaredSize: Int, available: Int)
        case unsupportedZip64Layout

        public var description: String {
            switch self {
            case .fileTooSmall(let size):
                return "the file is \(size) bytes, which is smaller than a ZIP end-of-central-directory record"
            case .endOfCentralDirectoryNotFound:
                return "no end-of-central-directory record was found in the last 64 KB"
            case .truncatedCentralDirectory(let declaredSize, let available):
                return "the central directory declares \(declaredSize) bytes but only \(available) are present (truncated download?)"
            case .unsupportedZip64Layout:
                return "the central directory is described by a ZIP64 record this reader cannot reach"
            }
        }
    }

    /// `Payload/App.app/embedded.mobileprovision` (and any nested extension bundle).
    public var embeddedProvisioningProfilePaths: [String] {
        self.entryNames.filter { name in
            (name as NSString).lastPathComponent == Self.embeddedProvisioningProfileName
        }
    }

    public var hasEmbeddedProvisioningProfile: Bool {
        !self.embeddedProvisioningProfilePaths.isEmpty
    }

    /// `["Payload/App.app/"]` — the top-level app bundles, for journal evidence only.
    public var appBundleRoots: [String] {
        var roots: [String] = []
        for name in self.entryNames where name.hasPrefix("Payload/") {
            guard let range = name.range(of: ".app/") else { continue }
            let root = String(name[name.startIndex..<range.upperBound])
            if !roots.contains(root) { roots.append(root) }
        }
        return roots
    }

    public var summary: String {
        let profile = self.hasEmbeddedProvisioningProfile
            ? "embedded profile: " + self.embeddedProvisioningProfilePaths.joined(separator: ",")
            : "no embedded profile"
        return "\(self.entryNames.count) entries, \(profile)"
    }

    // MARK: Parsing

    /// Parses an in-memory archive (used by the tests and by small files).
    public static func parse(_ data: Data) throws -> IPAZipIndex {
        let bytes = [UInt8](data)
        let directory = try self.locateCentralDirectory(in: bytes, absoluteBaseOffset: 0)
        return self.readEntryNames(in: bytes, directory: directory)
    }

    /// Reads only the two ranges that matter: the tail (end-of-central-directory record)
    /// and the central directory itself.
    public static func read(from url: URL, maximumCentralDirectorySize: Int = 64 << 20) throws -> IPAZipIndex {
        let handle = try FileHandle(forReadingFrom: url)
        defer { try? handle.close() }

        let size = Int(try handle.seekToEnd())
        guard size >= 22 else { throw ReadError.fileTooSmall(size) }

        // The record is 22 bytes plus an optional comment of up to 64 KB (APPNOTE 4.3.6),
        // and the zip64 locator sits immediately before it.
        let tailLength = min(size, 22 + 0xFFFF + 64)
        try handle.seek(toOffset: UInt64(size - tailLength))
        let tail = [UInt8](try handle.read(upToCount: tailLength) ?? Data())

        let tailDirectory = try self.locateCentralDirectory(in: tail, absoluteBaseOffset: size - tailLength)

        guard tailDirectory.directoryOffset >= 0,
              tailDirectory.directorySize >= 0,
              tailDirectory.directorySize <= maximumCentralDirectorySize else {
            throw ReadError.unsupportedZip64Layout
        }

        try handle.seek(toOffset: UInt64(tailDirectory.directoryOffset))
        let directoryBytes = [UInt8](try handle.read(upToCount: tailDirectory.directorySize) ?? Data())
        guard directoryBytes.count >= tailDirectory.directorySize else {
            throw ReadError.truncatedCentralDirectory(declaredSize: tailDirectory.directorySize,
                                                     available: directoryBytes.count)
        }

        let directory = CentralDirectory(entryCount: tailDirectory.entryCount,
                                         directoryOffset: 0,
                                         directorySize: directoryBytes.count)
        return self.readEntryNames(in: directoryBytes, directory: directory)
    }

    struct CentralDirectory {
        let entryCount: Int
        let directoryOffset: Int
        let directorySize: Int
    }

    static func locateCentralDirectory(in bytes: [UInt8], absoluteBaseOffset: Int) throws -> CentralDirectory {
        guard bytes.count >= 22 else { throw ReadError.fileTooSmall(bytes.count) }

        // Scan backwards: the record is the last structure in the file, but a comment can
        // follow it, and an archive may contain other PK signatures in its payload.
        var index = bytes.count - 22
        var recordOffset: Int?
        while index >= 0 {
            if self.uint32(bytes, index) == self.endOfCentralDirectorySignature {
                let commentLength = Int(self.uint16(bytes, index + 20))
                if index + 22 + commentLength <= bytes.count {
                    recordOffset = index
                    break
                }
            }
            index -= 1
        }

        guard let end = recordOffset else { throw ReadError.endOfCentralDirectoryNotFound }

        var entryCount = Int(self.uint16(bytes, end + 10))
        var directorySize = Int(self.uint32(bytes, end + 12))
        var directoryOffset = Int(self.uint32(bytes, end + 16))

        let needsZip64 = entryCount == 0xFFFF || directorySize == 0xFFFF_FFFF || directoryOffset == 0xFFFF_FFFF
        if needsZip64 {
            guard end >= 20,
                  self.uint32(bytes, end - 20) == self.zip64EndOfCentralDirectoryLocatorSignature else {
                throw ReadError.unsupportedZip64Layout
            }

            let zip64Offset = Int(self.uint64(bytes, end - 20 + 8)) - absoluteBaseOffset
            guard zip64Offset >= 0,
                  zip64Offset + 56 <= bytes.count,
                  self.uint32(bytes, zip64Offset) == self.zip64EndOfCentralDirectorySignature else {
                throw ReadError.unsupportedZip64Layout
            }

            entryCount = Int(self.uint64(bytes, zip64Offset + 32))
            directorySize = Int(self.uint64(bytes, zip64Offset + 40))
            directoryOffset = Int(self.uint64(bytes, zip64Offset + 48))
        }

        // `directoryOffset` stays absolute (file-relative). `absoluteBaseOffset` is only used
        // to translate the zip64 locator's file offset into a position inside `bytes`.
        return CentralDirectory(entryCount: entryCount,
                                directoryOffset: directoryOffset,
                                directorySize: directorySize)
    }

    static func readEntryNames(in bytes: [UInt8], directory: CentralDirectory) -> IPAZipIndex {
        var names: [String] = []
        var offset = directory.directoryOffset

        // The count is advisory: streaming archivers write 0, and zip64 counts can be
        // wrong in the wild. The signatures terminate the walk instead.
        while offset + 46 <= bytes.count,
              self.uint32(bytes, offset) == self.centralFileHeaderSignature {
            let nameLength = Int(self.uint16(bytes, offset + 28))
            let extraLength = Int(self.uint16(bytes, offset + 30))
            let commentLength = Int(self.uint16(bytes, offset + 32))

            let nameStart = offset + 46
            let nameEnd = nameStart + nameLength
            guard nameEnd <= bytes.count else { break }

            if let name = String(bytes: bytes[nameStart..<nameEnd], encoding: .utf8) {
                names.append(name)
            }

            offset = nameEnd + extraLength + commentLength
        }

        return IPAZipIndex(entryNames: names)
    }

    // MARK: Little-endian primitives

    static func uint16(_ bytes: [UInt8], _ offset: Int) -> UInt16 {
        guard offset + 1 < bytes.count else { return 0 }
        return UInt16(bytes[offset]) | (UInt16(bytes[offset + 1]) << 8)
    }

    static func uint32(_ bytes: [UInt8], _ offset: Int) -> UInt32 {
        guard offset + 3 < bytes.count else { return 0 }
        return UInt32(bytes[offset])
            | (UInt32(bytes[offset + 1]) << 8)
            | (UInt32(bytes[offset + 2]) << 16)
            | (UInt32(bytes[offset + 3]) << 24)
    }

    static func uint64(_ bytes: [UInt8], _ offset: Int) -> UInt64 {
        guard offset + 7 < bytes.count else { return 0 }
        var value: UInt64 = 0
        for index in (0..<8).reversed() {
            value = (value << 8) | UInt64(bytes[offset + index])
        }
        return value
    }
}
