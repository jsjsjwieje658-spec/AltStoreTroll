//
//  MachOEntitlements.swift
//  AltStore (fork: embedded AltServer)
//
//  Reads the entitlements already embedded in a signed Mach-O, in Swift, without
//  invoking anything that can terminate the process.
//
//  Why this exists
//  ---------------
//  The embedded installer used to ask the vendored ldid for them:
//
//      ldid -e /…/Payload/Foo.app
//
//  ldid's `main` dispatches on `stat()`: a directory takes the "sign the whole folder"
//  branch, which begins with `_assert(flag_S)` (ldid.cpp:3464). `-e` does not set
//  `flag_S`, so the assertion fires, ldid throws `std::runtime_error`, nothing in the
//  app can catch a C++ exception, and libc++abi terminates the process:
//
//      libc++abi: terminating due to uncaught exception of type std::runtime_error:
//      ldid.cpp(3464): _assert(): flag_S
//
//  That was the SIGABRT on queue `io.altstore.embedded.installer` in
//  AltStore-2026-11-28-101915.ips. Passing the executable instead of the bundle would
//  have dodged that one assertion and landed on the next one (`_assert(signature !=
//  NULL)`, ldid.cpp:3563) for an unsigned binary. Parsing the code signature here
//  removes the call entirely: pure Swift, bounds-checked, and testable off-device.
//
//  Layout reference: <mach-o/loader.h> (LC_CODE_SIGNATURE), <mach-o/fat.h>, and the
//  code-signing blob format (SuperBlob / CSSLOT_ENTITLEMENTS).
//

import Foundation

public enum MachOEntitlements {

    /// One architecture inside the file. Offsets are absolute, from the start of the file.
    public struct Slice: Equatable {
        public let offset: Int
        public let size: Int
        public let cpuType: UInt32

        public init(offset: Int, size: Int, cpuType: UInt32) {
            self.offset = offset
            self.size = size
            self.cpuType = cpuType
        }
    }

    public enum Failure: Error, Equatable, CustomStringConvertible {
        case notMachO(String)
        case truncated(String)
        case malformedCodeSignature(String)

        public var description: String {
            switch self {
            case .notMachO(let detail): return "not a Mach-O file: \(detail)"
            case .truncated(let detail): return "truncated Mach-O: \(detail)"
            case .malformedCodeSignature(let detail): return "malformed code signature: \(detail)"
            }
        }
    }

    // MARK: Constants

    private static let fatMagic: UInt32 = 0xCAFEBABE
    private static let fatMagicLittleEndian: UInt32 = 0xBEBAFECA
    private static let machMagic64: UInt32 = 0xFEEDFACF
    private static let machMagic32: UInt32 = 0xFEEDFACE

    private static let lcCodeSignature: UInt32 = 0x1D

    private static let superBlobMagic: UInt32 = 0xFADE0CC0
    private static let entitlementBlobMagic: UInt32 = 0xFADE7171
    private static let csslotEntitlements: UInt32 = 5

    /// Byte order and header width of a Mach-O slice.
    private struct Layout {
        let is64Bit: Bool
        let bigEndian: Bool
    }

    // MARK: Public

    /// Entitlements embedded in `data`, or nil when the file carries no code signature or
    /// its signature has no entitlements slot. Throws only when the file is not readable
    /// as Mach-O, which is worth reporting as an error.
    public static func entitlements(in data: Data) throws -> Data? {
        try entitlements(in: [UInt8](data))
    }

    public static func entitlements(inExecutableAt url: URL) throws -> Data? {
        let data = try Data(contentsOf: url, options: .mappedIfSafe)
        return try entitlements(in: data)
    }

    /// Parses an entitlements XML/binary plist and returns keys whose boolean value is not `false`,
    /// along with the total key count in the plist. Real App Store binaries often carry
    /// `<key>get-task-allow</key><false/>`, so raw key presence alone must never grant JIT trust.
    public static func activeEntitlementKeys(fromPlistData data: Data) -> (activeKeys: [String], totalKeyCount: Int) {
        guard !data.isEmpty,
              let object = try? PropertyListSerialization.propertyList(from: data, format: nil),
              let plist = object as? [String: Any] else {
            return ([], 0)
        }

        let active = plist.compactMap { key, value -> String? in
            if let boolValue = value as? Bool, !boolValue {
                return nil
            }
            return key
        }.sorted()

        return (active, plist.count)
    }

    /// The architectures in the file, in file order. A thin binary reports one slice.
    public static func slices(in data: Data) throws -> [Slice] {
        try slices(in: [UInt8](data))
    }

    // MARK: Slices

    private static func slices(in bytes: [UInt8]) throws -> [Slice] {
        guard bytes.count >= 8 else { throw Failure.notMachO("file is \(bytes.count) bytes") }

        let magic = readUInt32BigEndian(bytes, at: 0)

        if magic == fatMagic || magic == fatMagicLittleEndian {
            return try fatSlices(in: bytes, bigEndian: magic == fatMagic)
        }

        guard let layout = layoutOfSlice(in: bytes, at: 0) else {
            throw Failure.notMachO(String(format: "magic 0x%08X", magic))
        }

        let cpuType = try readUInt32(bytes, at: 4, bigEndian: layout.bigEndian)
        return [Slice(offset: 0, size: bytes.count, cpuType: cpuType)]
    }

    private static func fatSlices(in bytes: [UInt8], bigEndian: Bool) throws -> [Slice] {
        guard bytes.count >= 8 else { throw Failure.truncated("fat header") }

        let count = Int(try readUInt32(bytes, at: 4, bigEndian: bigEndian))
        guard count > 0, count < 64 else { throw Failure.truncated("fat_arch count \(count)") }

        var slices: [Slice] = []
        for index in 0 ..< count {
            let entry = 8 + index * 20
            guard entry + 20 <= bytes.count else { throw Failure.truncated("fat_arch[\(index)]") }

            let cpuType = try readUInt32(bytes, at: entry, bigEndian: bigEndian)
            let offset = Int(try readUInt32(bytes, at: entry + 8, bigEndian: bigEndian))
            let size = Int(try readUInt32(bytes, at: entry + 12, bigEndian: bigEndian))

            guard offset >= 0, size >= 28, offset + size <= bytes.count, layoutOfSlice(in: bytes, at: offset) != nil else {
                throw Failure.truncated("fat_arch[\(index)] offset \(offset) size \(size)")
            }

            slices.append(Slice(offset: offset, size: size, cpuType: cpuType))
        }
        return slices
    }

    /// Byte order and width from the magic at `offset`, or nil when it is not Mach-O.
    private static func layoutOfSlice(in bytes: [UInt8], at offset: Int) -> Layout? {
        let magic = readUInt32BigEndian(bytes, at: offset)
        switch magic {
        case machMagic64: return Layout(is64Bit: true, bigEndian: true)
        case machMagic32: return Layout(is64Bit: false, bigEndian: true)
        default:
            break
        }

        // A little-endian Mach-O (CF FA ED FE) reads back as CIGAM above.
        switch magic.byteSwapped {
        case machMagic64: return Layout(is64Bit: true, bigEndian: false)
        case machMagic32: return Layout(is64Bit: false, bigEndian: false)
        default: return nil
        }
    }

    // MARK: Load commands

    private static func entitlements(in bytes: [UInt8]) throws -> Data? {
        for slice in try slices(in: bytes) {
            guard let layout = layoutOfSlice(in: bytes, at: slice.offset) else { continue }
            if let entitlements = try entitlements(in: bytes, slice: slice, layout: layout) {
                return entitlements
            }
        }
        return nil
    }

    private static func entitlements(in bytes: [UInt8], slice: Slice, layout: Layout) throws -> Data? {
        let base = slice.offset
        let headerSize = layout.is64Bit ? 32 : 28
        guard base + headerSize <= bytes.count else { throw Failure.truncated("mach_header") }

        let commandCount = Int(try readUInt32(bytes, at: base + 16, bigEndian: layout.bigEndian))
        let commandBytes = Int(try readUInt32(bytes, at: base + 20, bigEndian: layout.bigEndian))
        if commandCount == 0, commandBytes == 0 {
            // Valid but empty table (some stubs look like this); nothing to sign in it.
            return nil
        }
        guard commandCount > 0, commandCount < 4096, commandBytes > 0 else {
            throw Failure.truncated("load command table (\(commandCount) commands, \(commandBytes) bytes)")
        }

        let limit = min(base + headerSize + commandBytes, base + slice.size, bytes.count)
        var cursor = base + headerSize

        for _ in 0 ..< commandCount {
            guard cursor + 8 <= limit else { throw Failure.truncated("load command at \(cursor - base)") }

            let command = try readUInt32(bytes, at: cursor, bigEndian: layout.bigEndian)
            let commandSize = Int(try readUInt32(bytes, at: cursor + 4, bigEndian: layout.bigEndian))
            guard commandSize >= 8, cursor + commandSize <= limit else {
                throw Failure.truncated("load command size \(commandSize)")
            }

            if command == lcCodeSignature {
                guard commandSize >= 16 else { throw Failure.truncated("LC_CODE_SIGNATURE") }

                let dataOffset = Int(try readUInt32(bytes, at: cursor + 8, bigEndian: layout.bigEndian))
                let dataSize = Int(try readUInt32(bytes, at: cursor + 12, bigEndian: layout.bigEndian))
                guard dataSize > 0, dataOffset >= 0, base + dataOffset + dataSize <= bytes.count else {
                    throw Failure.truncated("code signature blob at \(dataOffset), \(dataSize) bytes")
                }

                return try entitlements(inSuperBlob: bytes, at: base + dataOffset, size: dataSize)
            }

            cursor += commandSize
        }

        // No LC_CODE_SIGNATURE: an unsigned binary. Not an error, there is just nothing here.
        return nil
    }

    private static func entitlements(inSuperBlob bytes: [UInt8], at offset: Int, size: Int) throws -> Data? {
        guard size >= 12 else { throw Failure.malformedCodeSignature("superblob is \(size) bytes") }

        let magic = readUInt32BigEndian(bytes, at: offset)
        guard magic == superBlobMagic else {
            throw Failure.malformedCodeSignature(String(format: "superblob magic 0x%08X", magic))
        }

        // __SuperBlob is magic(0) length(4) count(8) index[](12).
        let count = Int(readUInt32BigEndian(bytes, at: offset + 8))
        guard count >= 0, count < 64 else { throw Failure.malformedCodeSignature("index count \(count)") }

        for index in 0 ..< count {
            let entry = offset + 12 + index * 8
            guard entry + 8 <= offset + size else { throw Failure.malformedCodeSignature("index[\(index)]") }

            let type = readUInt32BigEndian(bytes, at: entry)
            guard type == csslotEntitlements else { continue }

            let blobOffset = Int(readUInt32BigEndian(bytes, at: entry + 4))
            let blobStart = offset + blobOffset
            guard blobOffset >= 0, blobStart + 8 <= offset + size else {
                throw Failure.malformedCodeSignature("entitlements blob offset \(blobOffset)")
            }

            let blobMagic = readUInt32BigEndian(bytes, at: blobStart)
            guard blobMagic == entitlementBlobMagic else {
                throw Failure.malformedCodeSignature(String(format: "entitlements blob magic 0x%08X", blobMagic))
            }

            let length = Int(readUInt32BigEndian(bytes, at: blobStart + 4))
            guard length >= 8, blobStart + length <= offset + size else {
                throw Failure.malformedCodeSignature("entitlements blob length \(length)")
            }

            let start = blobStart + 8
            let end = blobStart + length
            guard end > start else { return nil }
            return Data(bytes[start ..< end])
        }

        return nil
    }

    // MARK: Byte helpers

    private static func readUInt32(_ bytes: [UInt8], at offset: Int, bigEndian: Bool) throws -> UInt32 {
        guard offset >= 0, offset + 4 <= bytes.count else { throw Failure.truncated("read at \(offset)") }
        let value = readUInt32BigEndian(bytes, at: offset)
        return bigEndian ? value : value.byteSwapped
    }

    private static func readUInt32BigEndian(_ bytes: [UInt8], at offset: Int) -> UInt32 {
        guard offset >= 0, offset + 4 <= bytes.count else { return 0 }
        return UInt32(bytes[offset]) << 24
            | UInt32(bytes[offset + 1]) << 16
            | UInt32(bytes[offset + 2]) << 8
            | UInt32(bytes[offset + 3])
    }
}
