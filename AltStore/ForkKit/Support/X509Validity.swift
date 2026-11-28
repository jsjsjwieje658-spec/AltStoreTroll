//
//  X509Validity.swift
//  ForkKit
//
//  Round 15, task 8 — "Certificates must show certificate information".
//
//  AltSign's `ALTCertificate` has no expiry date (checked against `d882f6b`:
//  name / serialNumber / identifier / machineName / machineIdentifier / data / privateKey only),
//  and the public Security API that reads validity (`SecCertificateCopyValues` +
//  `kSecOIDX509V1ValidityNotAfter`) is **not exported to Swift on iOS** — the build failed with
//  "cannot find 'SecCertificateCopyValues' in scope".
//
//  So the two dates are read straight from the DER blob Apple returns, with a deliberately small
//  walker instead of a full ASN.1 library:
//
//      Certificate ::= SEQUENCE { tbsCertificate, signatureAlgorithm, signatureValue }
//      TBSCertificate ::= SEQUENCE {
//          [0] version OPTIONAL, serialNumber INTEGER, signature AlgorithmIdentifier,
//          issuer Name, validity Validity, subject, subjectPublicKeyInfo, ...
//      }
//      Validity ::= SEQUENCE { notBefore Time, notAfter Time }
//      Time ::= UTCTime (tag 0x17) | GeneralizedTime (tag 0x18)
//
//  The walker does not hardcode "the 5th child": it takes the first SEQUENCE inside
//  tbsCertificate whose two children are both time values. That survives the optional version
//  field and Apple's occasionally different attribute order.
//

import Foundation

public enum X509Validity {

    public struct Validity: Equatable, Sendable {
        public var notBefore: Date?
        public var notAfter: Date?

        public init(notBefore: Date? = nil, notAfter: Date? = nil) {
            self.notBefore = notBefore
            self.notAfter = notAfter
        }
    }

    /// Dates of a DER-encoded X.509 certificate. `nil` when the blob is not a certificate.
    public static func validity(ofDERCertificate data: Data) -> Validity? {
        let bytes = [UInt8](data)

        guard let certificate = element(bytes, at: 0), certificate.tag == 0x30,
              let tbsCertificate = element(bytes, at: certificate.contentStart), tbsCertificate.tag == 0x30
        else { return nil }

        var index = tbsCertificate.contentStart
        while index < tbsCertificate.contentEnd {
            guard let child = element(bytes, at: index) else { return nil }

            if child.tag == 0x30, let validity = self.validityElement(bytes, in: child) {
                return validity
            }

            index = child.end
        }

        return nil
    }

    // MARK: Der

    private struct Element {
        var tag: UInt8
        var contentStart: Int
        var contentEnd: Int
        var end: Int
    }

    private static func element(_ bytes: [UInt8], at index: Int) -> Element? {
        guard index >= 0, index + 1 < bytes.count else { return nil }

        let tag = bytes[index]
        var cursor = index + 1
        var length = Int(bytes[cursor])
        cursor += 1

        if length & 0x80 != 0 {
            let byteCount = length & 0x7f
            guard byteCount > 0, byteCount <= 4, cursor + byteCount <= bytes.count else { return nil }

            length = 0
            for _ in 0..<byteCount {
                length = (length << 8) | Int(bytes[cursor])
                cursor += 1
            }
        }

        let contentStart = cursor
        let contentEnd = contentStart + length
        guard contentEnd <= bytes.count else { return nil }

        return Element(tag: tag, contentStart: contentStart, contentEnd: contentEnd, end: contentEnd)
    }

    private static func validityElement(_ bytes: [UInt8], in sequence: Element) -> Validity? {
        var children: [Element] = []
        var index = sequence.contentStart

        while index < sequence.contentEnd {
            guard let child = element(bytes, at: index) else { return nil }
            children.append(child)
            index = child.end
        }

        guard children.count == 2,
              self.isTime(children[0].tag), self.isTime(children[1].tag)
        else { return nil }

        return Validity(notBefore: self.date(bytes, children[0]),
                        notAfter: self.date(bytes, children[1]))
    }

    private static func isTime(_ tag: UInt8) -> Bool {
        tag == 0x17 || tag == 0x18
    }

    // MARK: Time

    /// UTCTime: `YYMMDDHHMMSSZ` (also seen as `YYMMDDHHMMZ`);
    /// GeneralizedTime: `YYYYMMDDHHMMSSZ`. Everything is GMT by definition.
    private static func date(_ bytes: [UInt8], _ element: Element) -> Date? {
        let characters = bytes[element.contentStart..<element.contentEnd]
            .map { Character(UnicodeScalar($0)) }

        let digits = characters.prefix { $0.isNumber }
        guard let zulu = characters.last, zulu == "Z" else { return nil }

        func number(_ range: Range<Int>) -> Int? {
            let slice = Array(digits)[range]
            guard slice.count == range.count else { return nil }
            return Int(String(slice))
        }

        var calendar = Calendar(identifier: .gregorian)
        calendar.timeZone = TimeZone(secondsFromGMT: 0) ?? .current

        var components = DateComponents()
        components.timeZone = TimeZone(secondsFromGMT: 0)

        if element.tag == 0x17 {
            // UTCTime: two-digit year, 1950…2049 window (RFC 5280 §4.1.2.5.1).
            guard digits.count == 12 || digits.count == 10, let shortYear = number(0..<2) else { return nil }
            components.year = shortYear < 50 ? 2000 + shortYear : 1900 + shortYear
        } else {
            guard digits.count >= 12, let year = number(0..<4) else { return nil }
            components.year = year
        }

        let offset = element.tag == 0x17 ? 2 : 4
        guard let month = number(offset..<(offset + 2)),
              let day = number((offset + 2)..<(offset + 4)),
              let hour = number((offset + 4)..<(offset + 6)),
              let minute = number((offset + 6)..<(offset + 8))
        else { return nil }

        let second = (offset + 9) < digits.count ? number((offset + 8)..<(offset + 10)) : 0

        components.month = month
        components.day = day
        components.hour = hour
        components.minute = minute
        components.second = second ?? 0

        return calendar.date(from: components)
    }
}
