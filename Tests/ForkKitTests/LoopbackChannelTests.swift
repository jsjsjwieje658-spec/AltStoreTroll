import XCTest
@testable import AltStoreForkKit

final class LoopbackChannelTests: XCTestCase {

    func testReadParksUntilDataArrives() {
        let channel = LoopbackChannel()
        let expectation = expectation(description: "read completes")
        var received: Data?

        channel.read(expectedSize: 4) { result in
            received = try? result.get()
            expectation.fulfill()
        }
        XCTAssertEqual(channel.pendingReadCount, 1)

        XCTAssertTrue(channel.write(Data([1, 2, 3, 4])))
        wait(for: [expectation], timeout: 1)
        XCTAssertEqual(received, Data([1, 2, 3, 4]))
        XCTAssertEqual(channel.pendingReadCount, 0)
        XCTAssertEqual(channel.bufferedByteCount, 0)
    }

    func testPartialWriteKeepsReadParked() {
        let channel = LoopbackChannel()
        var completed = false
        channel.read(expectedSize: 4) { _ in completed = true }

        channel.write(Data([1, 2]))
        XCTAssertFalse(completed)
        XCTAssertEqual(channel.pendingReadCount, 1)
        XCTAssertEqual(channel.bufferedByteCount, 2)

        channel.write(Data([3, 4]))
        XCTAssertTrue(completed)
    }

    func testBufferedDataIsReturnedImmediately() {
        let channel = LoopbackChannel()
        channel.write(Data([9, 9, 9]))

        var received: Data?
        channel.read(expectedSize: 2) { received = try? $0.get() }
        XCTAssertEqual(received, Data([9, 9]))
        XCTAssertEqual(channel.bufferedByteCount, 1)
    }

    func testReadsAreServedInFIFOOrder() {
        let channel = LoopbackChannel()
        var order: [Int] = []

        channel.read(expectedSize: 1) { result in
            if let value = try? result.get(), let first = value.first { order.append(Int(first)) }
        }
        channel.read(expectedSize: 1) { result in
            if let value = try? result.get(), let first = value.first { order.append(Int(first)) }
        }

        channel.write(Data([1]))
        channel.write(Data([2]))
        XCTAssertEqual(order, [1, 2])
    }

    func testCloseFailsPendingReads() {
        let channel = LoopbackChannel()
        var error: LoopbackChannel.ChannelError?
        channel.read(expectedSize: 8) { result in
            if case .failure(let failure) = result { error = failure }
        }

        channel.close()
        XCTAssertEqual(error, .closed)
        XCTAssertTrue(channel.closed)
    }

    func testWriteAfterCloseIsRejected() {
        let channel = LoopbackChannel()
        channel.close()
        XCTAssertFalse(channel.write(Data([1])))
    }

    func testPairPropagatesCloseToBothEnds() {
        let pair = LoopbackChannelPair()
        pair.clientChannel.close()
        XCTAssertTrue(pair.serverChannel.closed)
    }

    func testZeroLengthReadCompletesImmediately() {
        let channel = LoopbackChannel()
        var received: Data?
        channel.read(expectedSize: 0) { received = try? $0.get() }
        XCTAssertEqual(received, Data())
    }
}
