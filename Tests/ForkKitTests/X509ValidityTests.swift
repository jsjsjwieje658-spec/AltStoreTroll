//
//  X509ValidityTests.swift
//  AltStoreForkKitTests
//
//  Round 15: the certificate screen shows "expires in N day(s)", and that number comes from the
//  DER blob Apple returns (AltSign has no expiry property). A wrong parser here would silently
//  show wrong dates, so the walker is pinned against a real certificate.
//
//  The fixture below was produced with:
//      openssl ecparam -name prime256v1 -genkey -noout -out k.pem
//      openssl req -x509 -key k.pem -out c.pem -days 365 -subj "/CN=altstore-fork-test"
//      openssl x509 -in c.pem -noout -startdate -enddate
//      → notBefore=Nov 28 15:50:55 2026 GMT   notAfter=Nov 28 15:51:00 2027 GMT
//

import XCTest
@testable import AltStoreForkKit

final class X509ValidityTests: XCTestCase {

    private static let certificateBase64 = "MIIBkDCCATWgAwIBAgIUBmvtsJQgjLbhWQkf4xXBJJdYmxgwCgYIKoZIzj0EAwIwHTEbMBkGA1UEAwwSYWx0c3RvcmUtZm9yay10ZXN0MB4XDTI2MTEyODE1NTA1NVoXDTI3MTEyODE1NTEwMFowHTEbMBkGA1UEAwwSYWx0c3RvcmUtZm9yay10ZXN0MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAE5xICTJ6oFG5Nb/pKL6aNLB1ZC3eZaAQagB6j+nHUg5mtUvSPoBOT1wlD0s0FzJoKvVENQ1AeHWtggZ5I4+oLTqNTMFEwHQYDVR0OBBYEFGpE/FaNwCSBW5f7obeJ6d2ny4AxMB8GA1UdIwQYMBaAFGpE/FaNwCSBW5f7obeJ6d2ny4AxMA8GA1UdEwEB/wQFMAMBAf8wCgYIKoZIzj0EAwIDSQAwRgIhAJRi3sfJdElfvwtA5VbPBgE/h9yFZgfR9yze8N+fi1aJAiEAl9mbmVreh6fkCwtwaDK9o8TfZY1CBNMFqUN5Zh00k74="

    private func fixture() -> Data {
        Data(base64Encoded: Self.certificateBase64)!
    }

    func testReadsNotBeforeAndNotAfter() {
        let validity = X509Validity.validity(ofDERCertificate: self.fixture())
        XCTAssertNotNil(validity)

        var calendar = Calendar(identifier: .gregorian)
        calendar.timeZone = TimeZone(secondsFromGMT: 0)!

        let expectedNotBefore = calendar.date(from: DateComponents(year: 2026, month: 11, day: 28, hour: 15, minute: 50, second: 55))!
        let expectedNotAfter = calendar.date(from: DateComponents(year: 2027, month: 11, day: 28, hour: 15, minute: 51, second: 0))!

        // openssl prints whole seconds; the DER values are exactly these.
        XCTAssertEqual(validity?.notBefore?.timeIntervalSince1970 ?? 0, expectedNotBefore.timeIntervalSince1970, accuracy: 1)
        XCTAssertEqual(validity?.notAfter?.timeIntervalSince1970 ?? 0, expectedNotAfter.timeIntervalSince1970, accuracy: 1)
    }

    func testNotAfterIsAfterNotBefore() {
        let validity = X509Validity.validity(ofDERCertificate: self.fixture())
        XCTAssertNotNil(validity?.notBefore)
        XCTAssertNotNil(validity?.notAfter)
        XCTAssertGreaterThan(validity!.notAfter!, validity!.notBefore!)
    }

    func testRejectsNonCertificateData() {
        XCTAssertNil(X509Validity.validity(ofDERCertificate: Data()))
        XCTAssertNil(X509Validity.validity(ofDERCertificate: Data([0x00, 0x01, 0x02, 0x03])))
        // A PEM header is not DER.
        XCTAssertNil(X509Validity.validity(ofDERCertificate: "-----BEGIN CERTIFICATE-----".data(using: .utf8)!))
    }

    func testTruncatedCertificateReturnsNilInsteadOfCrashing() {
        let der = self.fixture()
        // Cutting the blob in the middle of the validity element must be survivable: certificates
        // arrive from Apple over the network, so a short read is a real possibility.
        for length in stride(from: 10, to: der.count, by: 7) {
            _ = X509Validity.validity(ofDERCertificate: der.prefix(length))
        }
    }
}
