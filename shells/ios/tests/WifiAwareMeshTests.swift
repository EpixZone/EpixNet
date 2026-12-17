// Standalone tests for the production stream. No radios or pairing are required.
// swiftc -parse-as-library shells/ios/{EpixBrowser/WifiAwareMeshTransport,tests/WifiAwareMeshTests}.swift -o /tmp/aware-tests && /tmp/aware-tests
import Foundation

@MainActor protocol MeshLink: AnyObject {
    func start(receive: @escaping (Data) -> Void, closed: @escaping () -> Void)
    func send(_ data: Data, completion: @escaping (Bool) -> Void)
    func close()
}

@main @MainActor struct WifiAwareMeshTests {
    static func main() async {
        await delayedAdmission()
        await unexpectedPeer()
        await writes()
        await cancellation()
        await readFailure()
        print("Wi-Fi Aware mesh stream checks passed")
    }

    private static func waitFor(_ condition: () -> Bool) async {
        let deadline = ContinuousClock.now + .seconds(3)
        while !condition() {
            precondition(ContinuousClock.now < deadline, "Timed out waiting for stream callback")
            await Task.yield()
        }
    }

    private static func delayedAdmission() async {
        let data = [Data([0, 1]), Data(repeating: 2, count: 4096), Data([3])]
        var reads = 0
        var removed: [ObjectIdentifier] = []
        var received: [Data] = []
        var closed = 0
        let link = WifiAwareStream(peer: nil, read: {
            reads += 1
            return (data[reads - 1], reads == data.count)
        }, write: { _ in preconditionFailure() }, removed: { removed.append($0) })
        link.connect()
        link.connect()
        await waitFor { reads > 0 }
        link.send(Data([1])) { precondition(!$0) }
        precondition(!link.admitted && link.peer == nil)
        precondition(link.admit(42) && !link.admit(42))
        await Task.yield()
        precondition(reads == 1 && received.isEmpty && link.peer == 42)
        link.start(receive: { received.append($0) }, closed: { closed += 1 })
        await waitFor { closed > 0 }
        link.close()
        precondition(received == data && closed == 1 && removed == [ObjectIdentifier(link)])
    }

    private static func unexpectedPeer() async {
        var removed = 0
        var reads = 0
        let link = WifiAwareStream(peer: 1, read: {
            reads += 1
            return (Data([1]), false)
        }, write: { _ in preconditionFailure() }, removed: { _ in removed += 1 })
        link.connect()
        await waitFor { reads == 1 }
        precondition(!link.admit(2) && !link.admit(1) && removed == 1)
        var rejected = false
        link.start(receive: { _ in preconditionFailure() }, closed: { rejected = true })
        precondition(rejected)
    }

    private static func writes() async {
        var written = [Data]()
        var completed = [Bool]()
        var closed = false
        var removed = 0
        let chunk = Data(repeating: 1, count: 4096)
        let link = WifiAwareStream(peer: 1, read: {
            try await Task.sleep(for: .seconds(30))
            return (Data(), true)
        }, write: { bytes in
            if !written.isEmpty { throw CocoaError(.fileWriteUnknown) }
            written.append(bytes)
        }, removed: { _ in removed += 1 })
        link.connect()
        precondition(link.admit(1))
        link.start(receive: { _ in preconditionFailure() }, closed: { closed = true })
        let record: (Bool) -> Void = { completed.append($0) }
        link.send(Data(), completion: record)
        link.send(chunk + Data([1]), completion: record)
        link.send(chunk, completion: record)
        link.send(chunk, completion: record)
        precondition(completed == [false, false, false])
        await waitFor { completed.count == 4 }
        precondition(completed.last == true && written == [chunk])
        link.send(chunk, completion: record)
        await waitFor { closed }
        precondition(completed.count == 5 && completed.last == false && removed == 1)
    }

    private static func cancellation() async {
        var continuation: CheckedContinuation<Void, Never>?
        var finished = false
        var completed = [Bool]()
        var closed = 0
        let link = WifiAwareStream(peer: nil, read: { (Data([1]), false) }, write: { _ in
            await withCheckedContinuation { continuation = $0 }
            finished = true
        }, removed: { _ in closed += 1 })
        link.connect()
        precondition(link.admit(2))
        link.send(Data([0])) { completed.append($0) }
        await waitFor { continuation != nil }
        link.close()
        precondition(completed == [false])
        continuation?.resume()
        await waitFor { finished }
        link.close()
        precondition(closed == 1 && completed == [false])
    }

    private static func readFailure() async {
        var closed = 0
        let link = WifiAwareStream(peer: 1, read: { throw CocoaError(.fileReadUnknown) },
                                   write: { _ in preconditionFailure() }, removed: { _ in })
        link.connect()
        precondition(link.admit(1))
        link.start(receive: { _ in preconditionFailure() }, closed: { closed += 1 })
        await waitFor { closed == 1 }
        precondition(!link.admit(1))
    }
}
