//
//  KernelCredentialLayoutTests.swift
//  Round 35. Locks down the two findings from the recorded device panic:
//    1. credentials are behind proc_ro on iOS 15.2+, not inline in struct proc;
//    2. a read-only-zone write must be refused, not attempted.
//

import XCTest
@testable import AltStoreForkKit

final class KernelCredentialLayoutTests: XCTestCase {

    // MARK: The reporting device: iOS 16.7.16 / iPhone10,5 (A11, non-PPL)

    func testIOS16LayoutMatchesXNU8796Source() {
        let l = KernelCredentialLayout.resolve(major: 16, minor: 7)
        XCTAssertEqual(l.procPProcRo, 0x18)
        XCTAssertEqual(l.procRoPCSFlags, 0x1c)
        XCTAssertEqual(l.procRoPUcred, 0x20)
        XCTAssertTrue(l.credentialsAreReadOnly)
        XCTAssertTrue(l.offsetsVerified)
        XCTAssertTrue(l.evidence.contains("proc_ro.h"))
    }

    /// The bug that rebooted the phone: treating csflags as a struct proc field.
    func testIOS16DoesNotUseInlineProcCredentialPath() {
        let l = KernelCredentialLayout.resolve(major: 16, minor: 7)
        XCTAssertNotEqual(l.procPProcRo, 0, "iOS 16 must resolve through proc_ro")
        XCTAssertNotEqual(l.procRoPCSFlags, 0)
        XCTAssertNotEqual(l.procRoPUcred, 0)
    }

    func testReadOnlyCredentialsRefusePlainWrite() {
        let l = KernelCredentialLayout.resolve(major: 16, minor: 7)
        XCTAssertFalse(l.canWriteCredentials(hasPhysicalWrite: false))
        let reason = l.refusalReason(hasPhysicalWrite: false)
        XCTAssertNotNil(reason)
        XCTAssertTrue(reason!.contains("read-only"))
        XCTAssertTrue(reason!.contains("panic"))
    }

    func testReadOnlyCredentialsAllowPhysicalWrite() {
        let l = KernelCredentialLayout.resolve(major: 16, minor: 7)
        XCTAssertTrue(l.canWriteCredentials(hasPhysicalWrite: true))
        XCTAssertNil(l.refusalReason(hasPhysicalWrite: true))
    }

    func testCapabilityFlagsMatchCEngineConstants() {
        let l = KernelCredentialLayout.resolve(major: 16, minor: 7)
        XCTAssertEqual(l.capabilityFlags(hasPhysicalWrite: false), 1)  // KE_OF_READONLY_CREDS
        XCTAssertEqual(l.capabilityFlags(hasPhysicalWrite: true), 3)   // | KE_OF_RO_WRITE_CAPABLE
    }

    // MARK: Split boundary

    func testSplitIntroducedAt15_2() {
        XCTAssertFalse(KernelCredentialLayout.hasReadOnlySplit(major: 15, minor: 1))
        XCTAssertTrue(KernelCredentialLayout.hasReadOnlySplit(major: 15, minor: 2))
        XCTAssertTrue(KernelCredentialLayout.hasReadOnlySplit(major: 15, minor: 7))
        XCTAssertFalse(KernelCredentialLayout.hasReadOnlySplit(major: 14, minor: 8))
        XCTAssertTrue(KernelCredentialLayout.hasReadOnlySplit(major: 16, minor: 0))
        XCTAssertTrue(KernelCredentialLayout.hasReadOnlySplit(major: 26, minor: 1))
    }

    func testPreSplitLayoutIsWritableButStillNeedsPerBuildOffsets() {
        let l = KernelCredentialLayout.resolve(major: 15, minor: 0)
        XCTAssertEqual(l.procPProcRo, 0)
        XCTAssertFalse(l.credentialsAreReadOnly)
        // Inline does not mean "guess the offsets": still unverified.
        XCTAssertFalse(l.offsetsVerified)
        XCTAssertFalse(l.canWriteCredentials(hasPhysicalWrite: false))
    }

    // MARK: Never carry iOS 16 numbers to other lines

    func testIOS17And26DoNotReuseIOS16FieldOffsets() {
        for (major, minor) in [(17, 0), (17, 5), (18, 7), (26, 0)] {
            let l = KernelCredentialLayout.resolve(major: major, minor: minor)
            XCTAssertTrue(l.credentialsAreReadOnly, "\(major).\(minor) has the split")
            XCTAssertFalse(l.offsetsVerified, "\(major).\(minor) must not inherit 16.x offsets")
            XCTAssertEqual(l.procRoPCSFlags, 0)
            XCTAssertEqual(l.procRoPUcred, 0)
            XCTAssertFalse(l.canWriteCredentials(hasPhysicalWrite: true),
                           "even a physical write cannot use unverified offsets")
        }
    }

    func testUnverifiedRefusalMentionsVerification() {
        let l = KernelCredentialLayout.resolve(major: 18, minor: 0)
        XCTAssertTrue(l.refusalReason(hasPhysicalWrite: true)!.contains("unverified"))
    }

    // MARK: The corrected thread offset

    func testLegacyThreadTRoOffsetIsCorrected() {
        let o = ClearSwordVersionOffsets.offsets(major: 16, minor: 7)
        XCTAssertNotNil(o)
        XCTAssertEqual(o?.threadTRo, 0x350,
                       "0x358 read 8 bytes past t_ro and produced the panic's garbage pointer")
        XCTAssertEqual(o?.threadRoProc, 0x10)
        XCTAssertEqual(o?.socketSoBackgroundThread, 0x288)
        XCTAssertEqual(o?.procPRo, 0x18)
        XCTAssertEqual(o?.procRoTask, 0x8)
    }
}
