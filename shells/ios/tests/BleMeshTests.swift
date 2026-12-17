// Standalone macOS tests for the production BLE transport. No manager is started.
// swiftc -parse-as-library shells/ios/{EpixBrowser/BleMeshTransport,tests/BleMeshTests}.swift -o /tmp/ble-tests && /tmp/ble-tests
import Foundation

@MainActor protocol MeshLink: AnyObject {
    func start(receive: @escaping (Data) -> Void, closed: @escaping () -> Void)
    func send(_ data: Data, completion: @escaping (Bool) -> Void)
    func close()
}

@main @MainActor struct BleMeshTests {
    static func main() {
        wire()
        roles()
        streams()
        fragmentedHello()
        rejection()
        print("BLE mesh protocol and stream checks passed")
    }

    private static func wire() {
        // Golden vector shared with Android BleMeshTests.kt.
        let ad = Data([1, 0, 0x81, 1, 2, 3, 4, 5, 6, 7, 8])
        let nonce: UInt64 = 0x0102030405060708
        let hint = BleMeshProtocol.Hint(psm: 129, nonce: nonce)
        precondition(hint?.data == ad && BleMeshProtocol.Hint(ad) == hint)
        for psm: UInt16 in [1, 128, 255, .max] {
            for n: UInt64 in [0, 1, 1 << 63, .max] {
                let record = BleMeshProtocol.Hint(psm: psm, nonce: n)!
                precondition(BleMeshProtocol.Hint(record.data) == record)
            }
        }
        for size in [0, 1, 10, 12, 31, 1000] {
            precondition(BleMeshProtocol.Hint(Data(repeating: 1, count: size)) == nil)
        }
        precondition(BleMeshProtocol.Hint(Data([2]) + ad.dropFirst()) == nil)
        precondition(BleMeshProtocol.Hint(Data([1,0,0]) + ad.dropFirst(3)) == nil)
        let hello = Data("EPIXBLE1".utf8) + ad.suffix(8)
        precondition(BleMeshProtocol.hello(nonce) == hello)
        precondition(BleMeshProtocol.readHello(hello) == nonce)
        precondition(BleMeshProtocol.readHello(hello.dropLast()) == nil)
        precondition(BleMeshProtocol.readHello(hello + Data([0])) == nil)
        precondition(BleMeshProtocol.readHello(Data(repeating: 0, count: 16)) == nil)
    }

    private static func roles() {
        let nonces: [UInt64] = [0, 1, 2, (1 << 63) - 1, 1 << 63, .max]
        for local in nonces {
            for remote in nonces {
                let ios = BleMeshProtocol.caller(local: local, remote: remote, android: false)
                precondition(ios == (local < remote ? local : nil))
                let android = BleMeshProtocol.caller(local: local, remote: remote, android: true)
                if remote == 0 || local == remote {
                    precondition(android == nil)
                } else {
                    precondition(android! < remote)
                    precondition(android == BleMeshProtocol.caller(local: local, remote: remote, android: true))
                }
            }
        }
    }

    private static func streams() {
        let payload = Data([0, 42, 255])
        let input = InputStream(data: BleMeshProtocol.hello(.max) + payload)
        let output = OutputStream.toMemory()
        var remote: UInt64?
        var ended = 0
        let link = BleMeshLink(input: input, output: output, caller: 42,
                               ready: { remote = $0 }, ended: { ended += 1 })
        link.open()
        link.stream(input, handle: .hasBytesAvailable)
        precondition(remote == nil, "Wait for the local hello to be written")
        link.stream(output, handle: .hasSpaceAvailable)
        precondition(remote == .max)
        link.stream(input, handle: .hasBytesAvailable)
        var received = Data()
        var closed = 0
        link.start(receive: { received.append($0) }, closed: { closed += 1 })
        link.stream(input, handle: .hasBytesAvailable)
        precondition(received == payload, "Preserve bytes after the hello until the bridge attaches")
        let frame = Data(repeating: 0x37, count: 4096)
        var completions: [Bool] = []
        link.send(frame) { completions.append($0) }
        link.send(payload) { completions.append($0) }
        link.stream(output, handle: .hasSpaceAvailable)
        let bytes = output.property(forKey: .dataWrittenToMemoryStreamKey) as? Data
        precondition(bytes == BleMeshProtocol.hello(42) + frame)
        precondition(completions == [false, true])
        link.send(frame + payload) { completions.append($0) }
        link.send(payload) { completions.append($0) }
        precondition(link.expired(at: ProcessInfo.processInfo.systemUptime + 11))
        link.stream(output, handle: .errorOccurred)
        link.close()
        precondition(closed == 1 && ended == 1 && completions == [false, true, false, false])
    }

    private static func rejection() {
        for invalid in [Data(repeating: 0, count: 16), BleMeshProtocol.hello(4).dropLast()] {
            let input = InputStream(data: invalid)
            let output = OutputStream.toMemory()
            var ended = 0
            let link = BleMeshLink(input: input, output: output, caller: 3,
                                   ready: { _ in preconditionFailure("Invalid hello accepted") },
                                   ended: { ended += 1 })
            link.open()
            link.stream(output, handle: .hasSpaceAvailable)
            link.stream(input, handle: .hasBytesAvailable)
            link.stream(input, handle: .endEncountered)
            precondition(ended == 1)
        }
    }

    private static func fragmentedHello() {
        var reader: InputStream?
        var sender: OutputStream?
        Stream.getBoundStreams(withBufferSize: 32, inputStream: &reader, outputStream: &sender)
        guard let reader, let sender else { preconditionFailure("Missing stream pair") }
        let output = OutputStream.toMemory()
        var callbacks = 0
        let link = BleMeshLink(input: reader, output: output, caller: 2,
                               ready: { remote in precondition(remote == 3); callbacks += 1 },
                               ended: {})
        sender.open()
        link.open()
        link.stream(output, handle: .hasSpaceAvailable)
        for byte in BleMeshProtocol.hello(3) {
            precondition(callbacks == 0)
            precondition(sender.write([byte], maxLength: 1) == 1)
            link.stream(reader, handle: .hasBytesAvailable)
        }
        precondition(callbacks == 1)
        link.close()
        sender.close()
    }
}
