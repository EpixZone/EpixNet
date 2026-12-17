// Standalone host coverage for NearbyRelay. No generated bindings or radio needed.
// swiftc -parse-as-library shells/ios/{EpixBrowser/NearbyRelay,tests/NearbyRelayTests}.swift -o /tmp/relay-tests && /tmp/relay-tests
import Foundation

struct NativeRadioRead: Sendable {
    let data: Data
    let closed: Bool
}

protocol NativeRadioStreamProtocol: AnyObject, Sendable {
    func disconnect()
    func read(maxBytes: UInt32, timeoutMs: UInt32) throws -> NativeRadioRead
    func write(bytes: Data, timeoutMs: UInt32) throws
}

private enum Failure: Error { case disconnected, read, write }

/// Blocking, full-duplex FFI stand-in. The condition protects both worker
/// directions and lets disconnect wake either of them during shutdown.
private final class Radio: NativeRadioStreamProtocol, @unchecked Sendable {
    private let condition = NSCondition()
    private var output: [NativeRadioRead] = []
    private var written: [Data] = []
    private var reads = 0
    private var attempts = 0
    private var stops = 0
    let failure: Failure?
    let blockWrites: Bool

    init(_ failure: Failure? = nil, blockWrites: Bool = false) {
        self.failure = failure
        self.blockWrites = blockWrites
    }

    var readCount: Int { condition.withLock { reads } }
    var writeCount: Int { condition.withLock { attempts } }
    var received: [Data] { condition.withLock { written } }
    var disconnects: Int { condition.withLock { stops } }

    func queue(_ data: Data, closed: Bool = false) {
        condition.withLock {
            output.append(NativeRadioRead(data: data, closed: closed))
            condition.broadcast()
        }
    }

    func disconnect() {
        condition.withLock {
            stops += 1
            condition.broadcast()
        }
    }

    func read(maxBytes: UInt32, timeoutMs: UInt32) throws -> NativeRadioRead {
        try condition.withLock {
            precondition(maxBytes > 0 && maxBytes <= 4096 && timeoutMs > 0 && timeoutMs <= 500)
            reads += 1
            if failure == .read { throw Failure.read }
            let deadline = Date(timeIntervalSinceNow: Double(timeoutMs) / 1000)
            while output.isEmpty && stops == 0 {
                if !condition.wait(until: deadline) { break }
            }
            if stops > 0 { throw Failure.disconnected }
            return output.isEmpty ? NativeRadioRead(data: Data(), closed: false) : output.removeFirst()
        }
    }

    func write(bytes: Data, timeoutMs: UInt32) throws {
        try condition.withLock {
            precondition(!bytes.isEmpty && timeoutMs > 0 && timeoutMs <= 5000)
            attempts += 1
            if failure == .write { throw Failure.write }
            let deadline = Date(timeIntervalSinceNow: Double(timeoutMs) / 1000)
            while blockWrites && stops == 0 {
                if !condition.wait(until: deadline) { throw Failure.write }
            }
            if stops > 0 { throw Failure.disconnected }
            written.append(bytes)
        }
    }
}

@MainActor private final class TestLink: MeshLink {
    var receive: ((Data) -> Void)?
    var closed: (() -> Void)?
    var sends: [Data] = []
    var completions: [(Bool) -> Void] = []
    var closes = 0

    func start(receive: @escaping (Data) -> Void, closed: @escaping () -> Void) {
        precondition(self.receive == nil, "Link must start once")
        self.receive = receive
        self.closed = closed
    }

    func send(_ data: Data, completion: @escaping (Bool) -> Void) {
        sends.append(data)
        completions.append(completion)
    }

    func close() {
        closes += 1
        closed?() // Closing the platform stream can reenter stop.
    }
}

@MainActor private final class Fixture {
    let link = TestLink()
    let radio: Radio
    var sent = 0
    var received = 0
    var ended = 0
    let chunk: UInt32
    lazy var relay = NearbyRelay(link: link, stream: radio, chunkSize: chunk,
        traffic: { [weak self] sent, received in
            self?.sent += sent
            self?.received += received
        }, ended: { [weak self] in self?.ended += 1 })

    init(chunk: UInt32 = 4096, _ radio: Radio = Radio()) {
        self.chunk = chunk
        self.radio = radio
    }

    func checkClosed() {
        precondition(ended == 1 && link.closes == 1 && radio.disconnects == 1)
    }
}

@main @MainActor struct NearbyRelayTests {
    static func main() async throws {
        let stalled = Fixture()
        stalled.radio.queue(Data([1]))
        stalled.relay.start()
        try await wait { stalled.link.sends.count == 1 }
        let started = ProcessInfo.processInfo.systemUptime
        try await duplex()
        try await failures()
        try await limits()
        try await wait(seconds: 14) { stalled.ended > 0 }
        precondition(ProcessInfo.processInfo.systemUptime - started >= 9)
        stalled.checkClosed()
        stalled.link.completions[0](true)
        precondition(stalled.sent == 0)
        print("Nearby relay checks passed")
    }

    private static func wait(seconds: Double = 3, until ready: () -> Bool) async throws {
        let end = ProcessInfo.processInfo.systemUptime + seconds
        while !ready() {
            precondition(ProcessInfo.processInfo.systemUptime < end, "Relay did not make progress")
            try await Task.sleep(nanoseconds: 5_000_000)
        }
    }

    private static func duplex() async throws {
        let f = Fixture(chunk: 8)
        let first = Data([3, 4])
        let second = Data([6, 7, 8])
        f.radio.queue(Data()) // Empty native poll is not EOF.
        f.radio.queue(first)
        f.radio.queue(second)
        f.relay.start()
        f.relay.start()
        try await wait { f.link.sends.count == 1 }
        f.link.receive?(Data())
        f.link.receive?(second)
        f.link.receive?(first)
        try await wait { f.received == 5 }
        precondition(f.radio.received == [second, first])
        precondition(f.link.sends == [first] && f.radio.readCount == 2 && f.sent == 0)
        f.link.completions[0](true)
        try await wait { f.link.sends.count == 2 }
        f.link.completions[0](false) // A stale callback must leave the new send alone.
        precondition(f.ended == 0 && f.sent == 2 && f.link.sends == [first, second])
        f.relay.stop()
        f.relay.stop()
        f.link.completions[1](true)
        f.link.receive?(first)
        f.link.closed?()
        f.relay.start()
        f.checkClosed()
        precondition(f.sent == 2 && f.received == 5 && f.radio.writeCount == 2)
    }

    private static func failures() async throws {
        for error in [Failure.read, .write] {
            let f = Fixture(Radio(error))
            f.relay.start()
            if error == .write { f.link.receive?(Data([1])) }
            try await wait { f.ended > 0 }
            f.checkClosed()
            precondition(f.sent == 0 && f.received == 0)
        }
        let rejected = Fixture()
        rejected.radio.queue(Data([1]))
        rejected.relay.start()
        try await wait { !rejected.link.completions.isEmpty }
        rejected.link.completions[0](false)
        rejected.checkClosed()
        precondition(rejected.sent == 0)

        let eof = Fixture()
        eof.radio.queue(Data(), closed: true)
        eof.relay.start()
        try await wait { eof.ended > 0 }
        eof.checkClosed()
        precondition(eof.link.sends.isEmpty)
    }

    private static func limits() async throws {
        let inbound = Fixture(chunk: 8)
        inbound.relay.start()
        inbound.link.receive?(Data(repeating: 0, count: 9))
        inbound.checkClosed()
        precondition(inbound.radio.writeCount == 0)
        let outbound = Fixture(chunk: 8)
        outbound.radio.queue(Data(repeating: 0, count: 9))
        outbound.relay.start()
        try await wait { outbound.ended > 0 }
        outbound.checkClosed()
        precondition(outbound.link.sends.isEmpty)

        // The first write remains in progress while the rest fill the queue.
        for (size, count) in [(4096, 16), (1, 64)] {
            let f = Fixture(Radio(blockWrites: true))
            f.relay.start()
            let chunk = Data(repeating: 1, count: size)
            f.link.receive?(chunk)
            try await wait { f.radio.writeCount == 1 }
            for _ in 1..<count { f.link.receive?(chunk) }
            precondition(f.ended == 0 && f.radio.writeCount == 1)
            f.link.receive?(Data([2]))
            f.checkClosed()
            precondition(f.received == 0 && f.radio.received.isEmpty)
        }
    }
}
