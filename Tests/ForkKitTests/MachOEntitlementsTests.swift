//
//  MachOEntitlementsTests.swift
//  AltStoreForkKitTests
//
//  Build `2026-11-28-appgroup-fallback` died with SIGABRT on queue
//  `io.altstore.embedded.installer`:
//
//      libc++abi: terminating due to uncaught exception of type std::runtime_error:
//      ldid.cpp(3464): _assert(): flag_S
//
//  i.e. `ldid -e SomeApp.app` — passing a *directory* takes ldid's "sign the folder"
//  branch, which asserts `flag_S`, and `-e` never sets it. These tests pin the replacement:
//  a Swift reader for the entitlements blob, built from synthetic Mach-O files so the
//  parser is exercised on Linux without a device.
//

import XCTest
@testable import AltStoreForkKit

final class MachOEntitlementsTests: XCTestCase {

    // MARK: Fixtures

    /// Little-endian 64-bit Mach-O with one LC_CODE_SIGNATURE pointing at `signature`.
    private func thin64(signature: [UInt8], cpuType: UInt32 = 0x0100000C) -> Data {
        var bytes: [UInt8] = []

        func appendUInt32(_ value: UInt32) {
            bytes.append(UInt8(value & 0xFF))
            bytes.append(UInt8((value >> 8) & 0xFF))
            bytes.append(UInt8((value >> 16) & 0xFF))
            bytes.append(UInt8((value >> 24) & 0xFF))
        }

        let headerSize = 32
        // An unsigned binary has no LC_CODE_SIGNATURE at all — that is the shape that would
        // have hit ldid's `_assert(signature != NULL)`.
        let commandCount: UInt32 = signature.isEmpty ? 0 : 1
        let commandSize = signature.isEmpty ? 0 : 16
        let signatureOffset = headerSize + commandSize

        appendUInt32(0xFEEDFACF)   // MH_MAGIC_64
        appendUInt32(cpuType)
        appendUInt32(0)            // cpusubtype
        appendUInt32(2)            // MH_EXECUTE
        appendUInt32(commandCount)
        appendUInt32(UInt32(commandSize))
        appendUInt32(0)            // flags
        appendUInt32(0)            // reserved

        if !signature.isEmpty {
            appendUInt32(0x1D)     // LC_CODE_SIGNATURE
            appendUInt32(UInt32(commandSize))
            appendUInt32(UInt32(signatureOffset))
            appendUInt32(UInt32(signature.count))
        }

        bytes.append(contentsOf: signature)
        return Data(bytes)
    }

    /// SuperBlob containing one CSSLOT_ENTITLEMENTS blob.
    private func signature(entitlements: [UInt8], extraSlots: [(UInt32, [UInt8])] = []) -> [UInt8] {
        func bigEndian(_ value: UInt32) -> [UInt8] {
            [UInt8((value >> 24) & 0xFF), UInt8((value >> 16) & 0xFF), UInt8((value >> 8) & 0xFF), UInt8(value & 0xFF)]
        }

        let blob = bigEndian(0xFADE7171) + bigEndian(UInt32(8 + entitlements.count)) + entitlements
        let slots = [(UInt32(5), blob)] + extraSlots.map { ($0.0, $0.1) }

        var index: [UInt8] = []
        var payload: [UInt8] = []
        var offset = UInt32(12 + slots.count * 8)
        for (type, data) in slots {
            index += bigEndian(type) + bigEndian(offset)
            payload += data
            offset += UInt32(data.count)
        }

        let total = UInt32(12 + index.count + payload.count)
        return bigEndian(0xFADE0CC0) + bigEndian(total) + bigEndian(UInt32(slots.count)) + index + payload
    }

    // MARK: Tests

    func testThinArm64EntitlementsAreExtracted() throws {
        let plist = Array("<plist><dict/></plist>".utf8)
        let data = self.thin64(signature: self.signature(entitlements: plist))

        let entitlements = try MachOEntitlements.entitlements(in: data)
        XCTAssertEqual(entitlements, Data(plist))
    }

    func testFatBinaryFindsTheSliceWithEntitlements() throws {
        let plist = Array("<plist><dict><key>platform-application</key><true/></dict></plist>".utf8)
        let arm64 = self.thin64(signature: self.signature(entitlements: plist))
        let unsigned = self.thin64(signature: [])

        // Fat header: big-endian, two 20-byte fat_arch entries, slices 0x1000-aligned.
        var bytes: [UInt8] = []
        func be(_ value: UInt32) -> [UInt8] {
            [UInt8((value >> 24) & 0xFF), UInt8((value >> 16) & 0xFF), UInt8((value >> 8) & 0xFF), UInt8(value & 0xFF)]
        }

        let firstOffset: UInt32 = 0x1000
        let secondOffset: UInt32 = 0x2000

        bytes += be(0xCAFEBABE) + be(2)
        bytes += be(0x0100000C) + be(0) + be(firstOffset) + be(UInt32(unsigned.count)) + be(12)
        bytes += be(0x0100000C) + be(1) + be(secondOffset) + be(UInt32(arm64.count)) + be(12)

        while bytes.count < Int(firstOffset) { bytes.append(0) }
        bytes += [UInt8](unsigned)
        while bytes.count < Int(secondOffset) { bytes.append(0) }
        bytes += [UInt8](arm64)

        let slices = try MachOEntitlements.slices(in: Data(bytes))
        XCTAssertEqual(slices.count, 2)
        XCTAssertEqual(slices[0].offset, Int(firstOffset))
        XCTAssertEqual(slices[1].offset, Int(secondOffset))

        let entitlements = try MachOEntitlements.entitlements(in: Data(bytes))
        XCTAssertEqual(entitlements, Data(plist))
    }

    func testUnsignedBinaryReturnsNilInsteadOfThrowing() throws {
        // No LC_CODE_SIGNATURE at all: this is the case that made `ldid -e` hit
        // `_assert(signature != NULL)` (ldid.cpp:3563) had we "fixed" the directory bug by
        // passing the executable instead.
        let data = self.thin64(signature: [])
        XCTAssertNil(try MachOEntitlements.entitlements(in: data))
    }

    func testSignatureWithoutEntitlementsSlotReturnsNil() throws {
        let entitlements = self.signature(entitlements: [], extraSlots: [(1, Array(repeating: 0, count: 16))])
        let data = self.thin64(signature: entitlements)
        XCTAssertNil(try MachOEntitlements.entitlements(in: data))
    }

    func testDirectoryOrGarbageIsRejectedNotCrashed() {
        let garbage = Data(repeating: 0xAB, count: 64)
        XCTAssertThrowsError(try MachOEntitlements.entitlements(in: garbage)) { error in
            guard case MachOEntitlements.Failure.notMachO = error else {
                return XCTFail("expected .notMachO, got \(error)")
            }
        }

        XCTAssertThrowsError(try MachOEntitlements.entitlements(in: Data()))
    }

    func testTruncatedCodeSignatureIsRejected() throws {
        var data = self.thin64(signature: self.signature(entitlements: Array("<plist/>".utf8)))
        data = data.prefix(data.count - 10)

        XCTAssertThrowsError(try MachOEntitlements.entitlements(in: data)) { error in
            guard case MachOEntitlements.Failure.truncated = error else {
                return XCTFail("expected .truncated, got \(error)")
            }
        }
    }

    /// A malformed superblob must be reported, not partially applied.
    func testWrongSuperBlobMagicIsRejected() throws {
        var blob = self.signature(entitlements: Array("<plist/>".utf8))
        blob[0] = 0x00

        let data = self.thin64(signature: blob)
        XCTAssertThrowsError(try MachOEntitlements.entitlements(in: data)) { error in
            guard case MachOEntitlements.Failure.malformedCodeSignature = error else {
                return XCTFail("expected .malformedCodeSignature, got \(error)")
            }
        }
    }
}
