// Standalone macOS tests for the production BLE transport. No manager is started.
// Run with tests/test-nearby-mesh.sh.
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
        wifiVectors()
        wifiRoutes()
        wifiSelection()
        fragmentedWifiOffer()
        print("BLE mesh and Wi-Fi upgrade checks passed")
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

@MainActor private final class TestWifiProbe: WifiProbe {
    let result: TimeInterval?
    var ready = false
    var permissionBlocked = false
    var attached = false
    var closed = false

    init(_ result: TimeInterval?) { self.result = result }
    func measure(key: Data, completion: @escaping (TimeInterval?) -> Void) {
        precondition(key == Data(0..<32))
        ready = result != nil
        completion(result)
    }
    func attach(to ble: BleMeshLink) {
        precondition(ready && !closed)
        attached = true
    }
    func start(receive: @escaping (Data) -> Void, closed: @escaping () -> Void) { preconditionFailure() }
    func send(_ data: Data, completion: @escaping (Bool) -> Void) { preconditionFailure() }
    func close() {
        closed = true
        ready = false
    }
}

private extension BleMeshTests {
    static let wifiNonce: UInt64 = 0xe941570405060708
    static let wifiOffer = Data(0..<32) + Data([2, 192,168,7,3,0x9c,0x40, 172,16,0,1,0xc3,0x50])
    nonisolated static let subnet = WifiSubnet(address: 0xc0a80702, mask: 0xffffff00)

    static func wifiVectors() {
        precondition(BleMeshProtocol.supportsWifi(wifiNonce, android: true))
        precondition(!BleMeshProtocol.supportsWifi(wifiNonce, android: false))
        precondition(!BleMeshProtocol.supportsWifi(wifiNonce ^ (1 << 40), android: true))
        let hello = Data("EPIXWIF1".utf8) + Data([0xe9,0x41,0x57,4,5,6,7,8])
        precondition(BleMeshProtocol.hello(wifiNonce, wifi: true) == hello)
        precondition(BleMeshProtocol.readHello(hello) == nil)
        let offer = WifiWire.Offer(wifiOffer)!
        precondition(offer.key == Data(0..<32))
        precondition(offer.endpoints == [
            .init(slot: 1, address: 0xc0a80703, port: 40000),
            .init(slot: 2, address: 0xac100001, port: 50000)
        ])
        precondition(WifiWire.Offer(wifiOffer.dropFirst()) == nil)
        precondition(WifiWire.Offer(wifiOffer + Data([0])) == nil)
        for count: UInt8 in [0, 1, 3, 255] {
            var invalid = wifiOffer
            invalid[32] = count
            precondition(WifiWire.Offer(invalid) == nil, "Reject invalid counts or nonzero padding")
        }

        func bytes(_ hex: String) -> Data {
            let chars = Array(hex)
            return Data(stride(from: 0, to: chars.count, by: 2).map {
                UInt8(String(chars[$0...($0 + 1)]), radix: 16)!
            })
        }
        let challenge = Data(0xa0...0xaf)
        let server = challenge + bytes("ac28bb80a695a0f1fc3d342366a930a4d52689739dbe37ff8f4f19c88b063f9b")
        let client = bytes("ff04a09636663af50416931e915af696539f3617aefd22fbc3b7968e34a3d0d5")
        precondition(WifiWire.reply(to: server, key: offer.key) == client)
        precondition(WifiWire.reply(to: server.dropLast(), key: offer.key) == nil)
        precondition(WifiWire.reply(to: challenge + client, key: offer.key) == nil)
        precondition(WifiWire.reply(to: server, key: Data(1...32)) == nil)
        for index in server.indices {
            var changed = server
            changed[index] ^= 1
            precondition(WifiWire.reply(to: changed, key: offer.key) == nil)
        }
    }

    static func wifiRoutes() {
        var wifi = subnet
        wifi.localAddresses.insert(0xc0a80709)
        for blocked: UInt32 in [0, 0xc0a80700, 0xc0a80702, 0xc0a80709, 0xc0a807ff, 0xc0a80801,
                                0xac100001, 0x08080808, 0x7f000001, 0xa9fe0101, 0xe0000001, .max] {
            precondition(!wifi.allows(blocked, port: 40000))
        }
        for port: UInt16 in [0, 1, 22, 443, 1023] {
            precondition(!wifi.allows(0xc0a80703, port: port))
        }
        for port: UInt16 in [1024, 32768, .max] {
            precondition(wifi.allows(0xc0a80703, port: port))
        }
        for mask: UInt32 in [0, 0xff00ff00, 0xfffffffe, .max] {
            precondition(!WifiSubnet(address: wifi.address, mask: mask).allows(0xc0a80703, port: 40000))
        }
        for ip: UInt32 in [0xac100001, 0xac1ffffd, 0x0a000001] {
            precondition(WifiSubnet(address: ip, mask: 0xffffff00).allows(ip + 1, port: 40000))
        }
        for ip: UInt32 in [0xac0f0001, 0xac200001, 0x08080801, 0x7f000001] {
            precondition(!WifiSubnet(address: ip, mask: 0xffffff00).allows(ip + 1, port: 40000))
        }
    }

    static func wifiSelection() {
        var sameLan = wifiOffer
        sameLan.replaceSubrange(39..<43, with: [192,168,7,4])
        // BLE sample takes 1 second on this clock. Race both candidates.
        exchange(sameLan, replies: [1: 0.3, 2: 0.1], selection: 2, confirm: 2)
        exchange(sameLan, replies: [1: 0.4], selection: 1, confirm: 0)
        exchange(sameLan, replies: [1: 1, 2: 2], selection: 0, confirm: 0)
        exchange(sameLan, replies: [:], selection: 0, confirm: 0)
        exchange(sameLan, replies: [1: 0.1], selection: 1, confirm: 2)
        exchange(wifiOffer, replies: [1: 0.1], selection: 1, confirm: 1)
        exchange(wifiOffer, replies: [:], selection: 0, confirm: 0, network: nil)
        exchange(Data(0..<32) + Data(repeating: 0, count: 13), replies: [:], selection: 0, confirm: 0)
    }

    static func fragmentedWifiOffer() {
        var reader: InputStream?
        var sender: OutputStream?
        Stream.getBoundStreams(withBufferSize: 128, inputStream: &reader, outputStream: &sender)
        guard let reader, let sender else { preconditionFailure("Missing stream pair") }
        let output = OutputStream.toMemory()
        var ended = 0
        let ble = BleMeshLink(input: reader, output: output, caller: 42, wifi: true,
                               ready: { precondition($0 == wifiNonce) }, ended: { ended += 1 })
        sender.open()
        ble.open()
        func feed(_ bytes: Data) {
            precondition(sender.write([UInt8](bytes), maxLength: bytes.count) == bytes.count)
            ble.stream(reader, handle: .hasBytesAvailable)
        }
        ble.stream(output, handle: .hasSpaceAvailable)
        feed(BleMeshProtocol.hello(wifiNonce))
        let probe = TestWifiProbe(0.1)
        let upgrade = WifiUpgrade(ble: ble, subnet: subnet, makeProbe: { _, _ in probe },
                                  ready: { _ in preconditionFailure("Corrupt sample was accepted") })
        upgrade.begin()
        for byte in wifiOffer {
            precondition(!probe.ready)
            feed(Data([byte]))
        }
        precondition(probe.ready)
        ble.stream(output, handle: .hasSpaceAvailable)
        for _ in 0..<16 { feed(Data(repeating: 0, count: 127)) }
        precondition(ended == 0)
        feed(Data(repeating: 1, count: 16))
        precondition(ended == 1 && probe.closed)
        sender.close()
    }

    static func exchange(_ offer: Data, replies: [UInt8: TimeInterval],
                         selection: UInt8, confirm: UInt8, network: WifiSubnet? = subnet) {
        let ids = WifiWire.Offer(offer)!.endpoints.compactMap { peer in
            network?.allows(peer.address, port: peer.port) == true ? peer.slot : nil
        }
        let sample = ids.isEmpty ? Data() : WifiWire.sample
        let payload = Data([0xc0,0x33,0x05])
        let input = InputStream(data: BleMeshProtocol.hello(wifiNonce) + offer + sample + Data([confirm]) + payload)
        let output = OutputStream.toMemory()
        var ended = 0
        let ble = BleMeshLink(input: input, output: output, caller: 42, wifi: true,
            ready: { precondition($0 == wifiNonce) }, ended: { ended += 1 })
        ble.open()
        func read() { ble.stream(input, handle: .hasBytesAvailable) }
        func write() { ble.stream(output, handle: .hasSpaceAvailable) }
        read()
        write()
        var link: MeshLink?
        var probes = [UInt8: TestWifiProbe]()
        var time: TimeInterval = 0
        let upgrade = WifiUpgrade(ble: ble, subnet: network, now: { time }, makeProbe: { endpoint, _ in
            let probe = TestWifiProbe(replies[endpoint.slot])
            probes[endpoint.slot] = probe
            return probe
        }, ready: { precondition(link == nil); link = $0 })
        upgrade.begin()
        read()
        precondition(probes.keys.sorted() == ids)
        if !ids.isEmpty {
            write()
            time = 1
            read()
        }
        write()
        precondition(link == nil, "Never expose Rust before BLE confirmation")
        let controls = ids.isEmpty ? Data([0]) : Data([0x7f, selection])
        let wire = output.property(forKey: .dataWrittenToMemoryStreamKey) as? Data
        precondition(wire == BleMeshProtocol.hello(42, wifi: true) + controls)
        read()
        if confirm == 0 {
            precondition(link === ble && ended == 0)
            var received = Data()
            ble.start(receive: { received.append($0) }, closed: {})
            read()
            precondition(received == payload, "Preserve the first payload after BLE fallback")
            precondition(!upgrade.needsReconnect(on: nil))
            precondition(upgrade.needsReconnect(on: subnet))
        } else if confirm == selection {
            precondition(link is FastWifiLink && link === probes[confirm])
            precondition(probes[confirm]?.attached == true)
            precondition(!upgrade.needsReconnect(on: network))
            precondition(upgrade.needsReconnect(on: nil))
        } else {
            precondition(link == nil && ended == 1)
        }
        for (index, probe) in probes where index != selection || confirm != selection {
            precondition(probe.closed)
        }
        upgrade.close()
        precondition(ended == 1 && probes.values.allSatisfy(\.closed))
    }
}
