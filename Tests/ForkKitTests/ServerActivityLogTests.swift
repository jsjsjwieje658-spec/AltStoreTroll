//
//  ServerActivityLogTests.swift
//  AltStoreForkKitTests
//
//  Round 20 — the ring buffer behind Settings → Server Alt. Three properties matter and nothing
//  else does: the newest entries survive, the rendering is one line per entry, and a clear really
//  empties it (the screen's trash button calls exactly that).
//

import XCTest

@testable import AltStoreForkKit

final class ServerActivityLogTests: XCTestCase {

    func testOldestEntriesAreDroppedFirst() {
        let log = ServerActivityLog(capacity: 3)

        for index in 1...5 {
            log.append(category: "test", message: String(index))
        }

        XCTAssertEqual(log.count, 3)
        XCTAssertEqual(log.entries.map(\.message), ["3", "4", "5"])
    }

    func testRenderingIsOneLinePerEntry() {
        let log = ServerActivityLog(capacity: 10)

        log.append(category: "listen", message: "listening in-process")
        log.append(category: "jit", message: "JIT on for Dopamine (pid 1949) via attach")

        let lines = log.text().split(separator: "\n", omittingEmptySubsequences: false)

        XCTAssertEqual(lines.count, 2)
        XCTAssertTrue(lines[0].hasSuffix("listening in-process"))
        XCTAssertTrue(lines[1].contains("JIT on for Dopamine"))
    }

    func testRenderingCanBeCapped() {
        let log = ServerActivityLog(capacity: 10)

        for index in 1...4 {
            log.append(category: "test", message: String(index))
        }

        let lines = log.text(maximumEntries: 2).split(separator: "\n")

        XCTAssertEqual(lines.count, 2)
        XCTAssertTrue(lines[1].hasSuffix("4"))
    }

    func testClearEmptiesTheBuffer() {
        let log = ServerActivityLog(capacity: 10)
        log.append(category: "test", message: "one")

        log.clear()

        XCTAssertEqual(log.count, 0)
        XCTAssertEqual(log.text(), "")
    }
}
