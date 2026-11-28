//
//  IPAZipIndexTests.swift
//  ForkKitTests
//
//  The installer now decides whether an .ipa can be installed *Apple-signed* by looking for
//  `Payload/App.app/embedded.mobileprovision` inside the archive (see IPAZipIndex and
//  InstallStrategyPlan). These tests pin that reader down against
//
//    * a real archive produced by Python's zipfile (base64 fixture below) — the same
//      deflate/central-directory layout `zip -r` and Foundation's zipAppBundle write;
//    * hand-built archives whose end-of-central-directory record is at the very end, has a
//      comment after it, or declares a zip64 layout;
//    * truncated files, which must be reported as "unknown", never as "no profile"
//      (that distinction is what stops the installer from silently fake-signing).
//

import XCTest

@testable import AltStoreForkKit

final class IPAZipIndexTests: XCTestCase {

    // MARK: Helpers

    private func appendLE16(_ data: inout Data, _ value: UInt16) {
        data.append(UInt8(value & 0xFF))
        data.append(UInt8((value >> 8) & 0xFF))
    }

    private func appendLE32(_ data: inout Data, _ value: UInt32) {
        for shift in stride(from: 0, to: 32, by: 8) {
            data.append(UInt8((value >> UInt32(shift)) & 0xFF))
        }
    }

    /// Minimal stored-only archive: local headers, then the central directory, then the
    /// end-of-central-directory record (APPNOTE 4.3.6/4.3.7/4.3.12).
    private func makeArchive(entries: [String],
                             comment: String = "",
                             declaredEntryCount: UInt16? = nil) -> Data {
        var payload = Data()
        var central = Data()

        for name in entries {
            let nameBytes = Array(name.utf8)
            let localOffset = UInt32(payload.count)

            appendLE32(&payload, 0x0403_4B50)      // local file header
            appendLE16(&payload, 20)               // version needed
            appendLE16(&payload, 0)                // flags
            appendLE16(&payload, 0)                // method: stored
            appendLE16(&payload, 0)                // mod time
            appendLE16(&payload, 0)                // mod date
            appendLE32(&payload, 0)                // crc32 (not read by the index)
            appendLE32(&payload, 0)                // compressed size
            appendLE32(&payload, 0)                // uncompressed size
            appendLE16(&payload, UInt16(nameBytes.count))
            appendLE16(&payload, 0)                // extra length
            payload.append(contentsOf: nameBytes)

            appendLE32(&central, 0x0201_4B50)      // central file header
            appendLE16(&central, 20)               // version made by
            appendLE16(&central, 20)               // version needed
            appendLE16(&central, 0)                // flags
            appendLE16(&central, 0)                // method
            appendLE16(&central, 0)                // mod time
            appendLE16(&central, 0)                // mod date
            appendLE32(&central, 0)                // crc32
            appendLE32(&central, 0)                // compressed size
            appendLE32(&central, 0)                // uncompressed size
            appendLE16(&central, UInt16(nameBytes.count))
            appendLE16(&central, 0)                // extra length
            appendLE16(&central, 0)                // comment length
            appendLE16(&central, 0)                // disk number start
            appendLE16(&central, 0)                // internal attributes
            appendLE32(&central, 0)                // external attributes
            appendLE32(&central, localOffset)
            central.append(contentsOf: nameBytes)
        }

        let centralOffset = UInt32(payload.count)
        payload.append(central)

        let commentBytes = Array(comment.utf8)
        let count = declaredEntryCount ?? UInt16(entries.count)

        appendLE32(&payload, 0x0605_4B50)          // end of central directory
        appendLE16(&payload, 0)                    // this disk
        appendLE16(&payload, 0)                    // disk with central directory
        appendLE16(&payload, count)
        appendLE16(&payload, count)
        appendLE32(&payload, UInt32(central.count))
        appendLE32(&payload, centralOffset)
        appendLE16(&payload, UInt16(commentBytes.count))
        payload.append(contentsOf: commentBytes)

        return payload
    }

    private func temporaryFile(_ data: Data, name: String = "App.ipa") throws -> URL {
        let directory = FileManager.default.temporaryDirectory
            .appendingPathComponent("IPAZipIndexTests-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
        let url = directory.appendingPathComponent(name)
        try data.write(to: url)
        return url
    }

    // MARK: Real archive

    /// A real `zipfile.ZipFile` output: `Payload/`, main bundle files, `embedded.mobileprovision`
    /// in the app and in a nested `.appex`.
    func testParsesRealArchiveAndFindsBothProfiles() throws {
        let archive = try XCTUnwrap(Data(base64Encoded: Self.realArchiveBase64))

        let index = try IPAZipIndex.parse(archive)

        XCTAssertEqual(index.entryNames, [
            "Payload/",
            "Payload/App.app/Info.plist",
            "Payload/App.app/App",
            "Payload/App.app/embedded.mobileprovision",
            "Payload/App.app/PlugIns/Widget.appex/embedded.mobileprovision",
            "Payload/App.app/Assets.car"
        ])
        XCTAssertTrue(index.hasEmbeddedProvisioningProfile)
        XCTAssertEqual(index.embeddedProvisioningProfilePaths, [
            "Payload/App.app/embedded.mobileprovision",
            "Payload/App.app/PlugIns/Widget.appex/embedded.mobileprovision"
        ])
        XCTAssertEqual(index.appBundleRoots, ["Payload/App.app/"])
    }

    /// The same archive read from disk: the file variant must read the tail, then the central
    /// directory at its declared offset, and produce the identical result.
    func testReadsRealArchiveFromFile() throws {
        let archive = try XCTUnwrap(Data(base64Encoded: Self.realArchiveBase64))
        let url = try temporaryFile(archive)
        defer { try? FileManager.default.removeItem(at: url.deletingLastPathComponent()) }

        XCTAssertEqual(try IPAZipIndex.read(from: url), try IPAZipIndex.parse(archive))
    }

    // MARK: Synthetic archives

    func testArchiveWithoutProfile() throws {
        let archive = makeArchive(entries: ["Payload/App.app/App", "Payload/App.app/Info.plist"])

        let index = try IPAZipIndex.parse(archive)

        XCTAssertEqual(index.entryNames.count, 2)
        XCTAssertFalse(index.hasEmbeddedProvisioningProfile)
    }

    func testHonoursTrailingZipComment() throws {
        let archive = makeArchive(entries: ["Payload/App.app/embedded.mobileprovision"],
                                  comment: "built by ForkKitTests")

        let index = try IPAZipIndex.parse(archive)

        XCTAssertEqual(index.embeddedProvisioningProfilePaths, ["Payload/App.app/embedded.mobileprovision"])
    }

    func testDecodesNonASCIIEntryNames() throws {
        let name = "Payload/Ứng dụng.app/embedded.mobileprovision"
        let archive = makeArchive(entries: [name])

        XCTAssertEqual(try IPAZipIndex.parse(archive).embeddedProvisioningProfilePaths, [name])
    }

    func testManyEntriesStayInOrder() throws {
        let entries = (0..<500).map { "Payload/App.app/Resources/file-\($0).dat" }
            + ["Payload/App.app/embedded.mobileprovision"]
        let archive = makeArchive(entries: entries)
        let url = try temporaryFile(archive)
        defer { try? FileManager.default.removeItem(at: url.deletingLastPathComponent()) }

        let index = try IPAZipIndex.read(from: url)

        XCTAssertEqual(index.entryNames.count, 501)
        XCTAssertTrue(index.hasEmbeddedProvisioningProfile)
    }

    // MARK: Failures — must be distinguishable from "no profile"

    func testRejectsFileThatIsTooSmall() {
        XCTAssertThrowsError(try IPAZipIndex.parse(Data([0x50, 0x4B, 0x03, 0x04]))) { error in
            guard case IPAZipIndex.ReadError.fileTooSmall = error else {
                return XCTFail("expected fileTooSmall, got \(error)")
            }
        }
    }

    func testRejectsTruncatedArchive() {
        var archive = makeArchive(entries: ["Payload/App.app/embedded.mobileprovision"])
        archive.removeLast(40)   // drops the end-of-central-directory record

        XCTAssertThrowsError(try IPAZipIndex.parse(archive)) { error in
            guard case IPAZipIndex.ReadError.endOfCentralDirectoryNotFound = error else {
                return XCTFail("expected endOfCentralDirectoryNotFound, got \(error)")
            }
        }
    }

    /// An entry count of 0xFFFF without the zip64 locator is not a valid archive; the reader
    /// says so instead of returning a plausible-looking (and wrong) "no profile".
    func testRejectsZip64LayoutItCannotFollow() {
        let archive = makeArchive(entries: ["Payload/App.app/embedded.mobileprovision"],
                                  declaredEntryCount: 0xFFFF)

        XCTAssertThrowsError(try IPAZipIndex.parse(archive)) { error in
            guard case IPAZipIndex.ReadError.unsupportedZip64Layout = error else {
                return XCTFail("expected unsupportedZip64Layout, got \(error)")
            }
        }
    }

    func testSummaryNamesTheProfile() throws {
        let index = try IPAZipIndex.parse(makeArchive(entries: ["Payload/App.app/embedded.mobileprovision"]))

        XCTAssertEqual(index.summary,
                       "1 entries, embedded profile: Payload/App.app/embedded.mobileprovision")
    }

    // MARK: Fixture

    /// Produced once with Python 3's zipfile module:
    ///
    ///     with zipfile.ZipFile(buf, "w") as z:
    ///         z.writestr(zipfile.ZipInfo("Payload/"), b"")
    ///         z.writestr("Payload/App.app/Info.plist", b"<?xml version=\"1.0\"?><plist><dict/></plist>")
    ///         z.writestr("Payload/App.app/App", b"\xcf\xfa\xed\xfe" + b"\x00"*32, zipfile.ZIP_DEFLATED)
    ///         z.writestr("Payload/App.app/embedded.mobileprovision", b"0\x82\x01\x00" + b"\x30"*64)
    ///         z.writestr("Payload/App.app/PlugIns/Widget.appex/embedded.mobileprovision",
    ///                    b"0\x82\x01\x00" + b"\x30"*8)
    ///         z.writestr("Payload/App.app/Assets.car", b"x"*2000, zipfile.ZIP_DEFLATED)
    private static let realArchiveBase64 =
        "UEsDBBQAAAAAAAAAIQAAAAAAAAAAAAAAAAAIAAAAUGF5bG9hZC9QSwMEFAAAAAAAoCl8XTOOx0crAAAAKwAAABoAAABQYXls" +
        "b2FkL0FwcC5hcHAvSW5mby5wbGlzdDw/eG1sIHZlcnNpb249IjEuMCI/PjxwbGlzdD48ZGljdC8+PC9wbGlzdD5QSwMEFAAA" +
        "AAgAoCl8XQwwCRoJAAAAJAAAABMAAABQYXlsb2FkL0FwcC5hcHAvQXBwO//r7T8GAgAAUEsDBBQAAAAAAKApfF3/fnjkRAAA" +
        "AEQAAAAoAAAAUGF5bG9hZC9BcHAuYXBwL2VtYmVkZGVkLm1vYmlsZXByb3Zpc2lvbjCCAQAwMDAwMDAwMDAwMDAwMDAwMDAw" +
        "MDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwUEsDBBQAAAAAAKApfF1hRZkKDAAAAAwAAAA9" +
        "AAAAUGF5bG9hZC9BcHAuYXBwL1BsdWdJbnMvV2lkZ2V0LmFwcGV4L2VtYmVkZGVkLm1vYmlsZXByb3Zpc2lvbjCCAQAwMDAw" +
        "MDAwMFBLAwQUAAAACACgKXxdemUIKREAAADQBwAAGgAAAFBheWxvYWQvQXBwLmFwcC9Bc3NldHMuY2Fyq6gYBaNgFIyCUTAK" +
        "RsFQBwBQSwECFAMUAAAAAAAAACEAAAAAAAAAAAAAAAAACAAAAAAAAAAAAAAAgAEAAAAAUGF5bG9hZC9QSwECFAMUAAAAAACg" +
        "KXxdM47HRysAAAArAAAAGgAAAAAAAAAAAAAAgAEmAAAAUGF5bG9hZC9BcHAuYXBwL0luZm8ucGxpc3RQSwECFAMUAAAACACg" +
        "KXxdDDAJGgkAAAAkAAAAEwAAAAAAAAAAAAAAgAGJAAAAUGF5bG9hZC9BcHAuYXBwL0FwcFBLAQIUAxQAAAAAAKApfF3/fnjk" +
        "RAAAAEQAAAAoAAAAAAAAAAAAAACAAcMAAABQYXlsb2FkL0FwcC5hcHAvZW1iZWRkZWQubW9iaWxlcHJvdmlzaW9uUEsBAhQD" +
        "FAAAAAAAoCl8XWFFmQoMAAAADAAAAD0AAAAAAAAAAAAAAIABTQEAAFBheWxvYWQvQXBwLmFwcC9QbHVnSW5zL1dpZGdldC5h" +
        "cHBleC9lbWJlZGRlZC5tb2JpbGVwcm92aXNpb25QSwECFAMUAAAACACgKXxdemUIKREAAADQBwAAGgAAAAAAAAAAAAAAgAG0" +
        "AQAAUGF5bG9hZC9BcHAuYXBwL0Fzc2V0cy5jYXJQSwUGAAAAAAYABgDIAQAA/QEAAAAA"
}
