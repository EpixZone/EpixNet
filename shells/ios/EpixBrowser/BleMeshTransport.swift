import CoreBluetooth
import Foundation

/// Android's BleMeshProtocol uses unsigned, big-endian fields. The nonce
/// identifies a discovery run, never a trusted peer. Rust owns authentication.
enum BleMeshProtocol {
    static let service = "5c228a51-e2d4-4c6e-9639-3f7cc62b7109"
    static let hintCharacteristic = "5c228a51-e2d4-4c6e-9639-3f7cc62b710a"
    static let helloSize = 16
    private static let magic = Data("EPIXBLE1".utf8)

    struct Hint: Equatable {
        let psm: UInt16
        let nonce: UInt64

        init?(psm: UInt16, nonce: UInt64) {
            guard psm != 0 else { return nil }
            self.psm = psm
            self.nonce = nonce
        }

        init?(_ bytes: Data) {
            guard bytes.count == 11, bytes.first == 1 else { return nil }
            let psm = bytes.dropFirst().prefix(2).reduce(UInt16(0)) { ($0 << 8) | UInt16($1) }
            self.init(psm: psm, nonce: BleMeshProtocol.nonce(bytes))
        }

        var data: Data {
            Data([1, UInt8(psm >> 8), UInt8(truncatingIfNeeded: psm)]) + BleMeshProtocol.encode(nonce)
        }
    }

    private static func encode(_ nonce: UInt64) -> Data {
        withUnsafeBytes(of: nonce.bigEndian) { Data($0) }
    }

    private static func nonce(_ bytes: Data) -> UInt64 {
        bytes.suffix(8).reduce(UInt64(0)) { ($0 << 8) | UInt64($1) }
    }

    static func hello(_ local: UInt64, wifi: Bool = false) -> Data {
        (wifi ? Data("EPIXWIF1".utf8) : magic) + encode(local)
    }

    static func supportsWifi(_ remote: UInt64, android: Bool) -> Bool {
        android && remote >> 40 == 0xE94157
    }

    static func readHello(_ bytes: Data) -> UInt64? {
        guard bytes.count == helloSize, bytes.starts(with: magic) else { return nil }
        return nonce(bytes)
    }

    static func caller(local: UInt64, remote: UInt64, android: Bool) -> UInt64? {
        guard local != remote, remote != 0 else { return nil }
        // Only iOS can dial across platforms. Android cannot discover a GATT
        // hint and accepts inbound hellos only from a lower unsigned nonce.
        // Map this run's random nonce into 0..<remote, stable across retries.
        if android { return local.multipliedFullWidth(by: remote).high }
        return local < remote ? local : nil
    }
}

/// An opt-in, main-queue transport. Creating the controller does not touch the
/// radio. Manager identity fences callbacks from an earlier start/stop cycle.
@MainActor final class BleMeshTransport: NSObject {
    private let onStatus: (String) -> Void
    private let onLink: (MeshLink) -> Void
    private let service = CBUUID(string: BleMeshProtocol.service)
    private let characteristic = CBUUID(string: BleMeshProtocol.hintCharacteristic)
    private var central: CBCentralManager?
    private var listener: CBPeripheralManager?
    private var published: CBL2CAPPSM?
    private var nonce: UInt64 = 0
    private var timer: DispatchSourceTimer?
    private var attempts: [UUID: TimeInterval] = [:]
    private var peers: [Peer] = []
    private let limit = 4
    private var canRetryPermission = true

    // A slot covers the whole connection, including GATT and the hello.
    private final class Peer {
        let peripheral: CBPeripheral?
        var advertised: BleMeshProtocol.Hint?
        var expected: BleMeshProtocol.Hint?
        var caller: UInt64
        var remote: UInt64?
        var channel: CBL2CAPChannel?
        var link: BleMeshLink?
        var supportsWifi = false
        var upgrade: WifiUpgrade?
        var retryPermissionAt = TimeInterval.infinity
        var deadline = ProcessInfo.processInfo.systemUptime + 15

        init(_ peripheral: CBPeripheral?, caller: UInt64) {
            self.peripheral = peripheral
            self.caller = caller
        }
    }

    init(onStatus: @escaping (String) -> Void, onLink: @escaping (MeshLink) -> Void) {
        self.onStatus = onStatus
        self.onLink = onLink
    }

    func start() {
        dispatchPrecondition(condition: .onQueue(.main))
        guard central == nil else { return }
        nonce = .random(in: .min ... .max)
        canRetryPermission = true
        central = CBCentralManager(delegate: self, queue: .main,
                                   options: [CBCentralManagerOptionShowPowerAlertKey: false])
        listener = CBPeripheralManager(delegate: self, queue: .main,
                                       options: [CBPeripheralManagerOptionShowPowerAlertKey: false])
        let clock = DispatchSource.makeTimerSource(queue: .main)
        clock.schedule(deadline: .now() + 1, repeating: 1)
        clock.setEventHandler { [weak self] in self?.expire() }
        timer = clock
        clock.resume()
        onStatus("Starting Bluetooth discovery…")
    }

    func stop() {
        dispatchPrecondition(condition: .onQueue(.main))
        timer?.cancel()
        timer = nil
        central?.delegate = nil
        listener?.delegate = nil
        if let central, central.state == .poweredOn { central.stopScan() }
        if let listener, listener.state == .poweredOn {
            listener.stopAdvertising()
            listener.removeAllServices()
            if let published { listener.unpublishL2CAPChannel(published) }
        }
        for peer in peers { release(peer) }
        attempts.removeAll()
        published = nil
        listener = nil
        central = nil
        nonce = 0
    }

    private func expire() {
        let now = ProcessInfo.processInfo.systemUptime
        let wifi = peers.contains(where: { $0.upgrade != nil }) ? WifiSubnet.current() : nil
        for peer in peers {
            if now >= peer.deadline || peer.link?.expired(at: now) == true {
                release(peer)
            } else if now >= peer.retryPermissionAt || peer.upgrade?.needsReconnect(on: wifi) == true {
                if let id = peer.peripheral?.identifier { attempts[id] = nil }
                release(peer)
            }
        }
    }

    private func release(_ peer: Peer) {
        guard let index = peers.firstIndex(where: { $0 === peer }) else { return }
        peers.remove(at: index)
        if let device = peer.peripheral {
            device.delegate = nil
            if central?.state == .poweredOn && device.state != .disconnected {
                central?.cancelPeripheralConnection(device)
            }
        }
        peer.upgrade?.close()
        peer.link?.close()
    }

    private func unavailable(_ state: CBManagerState) {
        switch state {
        case .unauthorized: onStatus("Allow Bluetooth for EpixNet in Settings.")
        case .unsupported: onStatus("Bluetooth mesh is unavailable on this device.")
        case .poweredOff: onStatus("Turn on Bluetooth to use nearby mesh.")
        default: onStatus("Waiting for Bluetooth…")
        }
    }

    private func outbound(_ peripheral: CBPeripheral) -> Peer? {
        peers.first { $0.peripheral === peripheral }
    }

    private func open(_ hint: BleMeshProtocol.Hint, for peer: Peer, android: Bool) {
        guard peer.expected == nil else { return }
        guard let caller = BleMeshProtocol.caller(local: nonce, remote: hint.nonce, android: android),
              !peers.contains(where: { $0.remote == hint.nonce }) else {
            release(peer)
            return
        }
        peer.caller = caller
        peer.expected = hint
        peer.remote = hint.nonce
        peer.supportsWifi = BleMeshProtocol.supportsWifi(hint.nonce, android: android)
        peer.peripheral?.openL2CAPChannel(hint.psm)
    }

    private func handshake(_ channel: CBL2CAPChannel, peer: Peer) {
        guard let input = channel.inputStream, let output = channel.outputStream else {
            channel.discard()
            release(peer)
            return
        }
        peer.channel = channel
        peer.deadline = ProcessInfo.processInfo.systemUptime + 10
        let link = BleMeshLink(input: input, output: output, caller: peer.caller, wifi: peer.supportsWifi,
            ready: { [weak self, weak peer] remote in
                guard let self, let peer else { return }
                self.admit(peer, remote: remote)
            }, ended: { [weak self, weak peer] in
                if let peer { self?.release(peer) }
            })
        peer.link = link
        link.open()
    }

    private func admit(_ peer: Peer, remote: UInt64) {
        let matches = peer.expected.map { $0.nonce == remote } ?? (remote < nonce)
        guard matches, let link = peer.link, peers.contains(where: { $0 === peer }),
              !peers.contains(where: { $0 !== peer && $0.remote == remote }) else {
            release(peer)
            return
        }
        peer.remote = remote
        guard peer.supportsWifi else {
            peer.deadline = .infinity
            onLink(link)
            return
        }
        peer.deadline = ProcessInfo.processInfo.systemUptime + 7
        let upgrade = WifiUpgrade(ble: link) { [weak self, weak peer] bearer in
            guard let self, let peer, self.peers.contains(where: { $0 === peer }) else {
                bearer.close()
                return
            }
            peer.deadline = .infinity
            // iOS may still be showing its Local Network prompt when
            // the initial TCP budget expires. Retry once per radio run.
            if !(bearer is FastWifiLink), peer.upgrade?.permissionBlocked == true {
                if self.canRetryPermission {
                    self.canRetryPermission = false
                    peer.retryPermissionAt = ProcessInfo.processInfo.systemUptime + 10
                }
                self.onStatus("Using Bluetooth. Allow Local Network access for faster Wi-Fi links.")
            }
            self.onLink(bearer)
        }
        peer.upgrade = upgrade
        upgrade.begin()
    }
}

private extension CBL2CAPChannel {
    func discard() {
        inputStream?.close()
        outputStream?.close()
    }
}

extension BleMeshTransport: @preconcurrency CBPeripheralManagerDelegate {
    func peripheralManagerDidUpdateState(_ peripheral: CBPeripheralManager) {
        guard peripheral === listener else { return }
        guard peripheral.state == .poweredOn else {
            published = nil
            for peer in peers where peer.peripheral == nil { release(peer) }
            unavailable(peripheral.state)
            return
        }
        // Match Android's unpaired CoC. All guest traffic is still framed by Rust.
        peripheral.publishL2CAPChannel(withEncryption: false)
    }

    func peripheralManager(_ peripheral: CBPeripheralManager, didPublishL2CAPChannel psm: CBL2CAPPSM,
                           error: Error?) {
        guard peripheral === listener, peripheral.state == .poweredOn else { return }
        guard error == nil, let hint = BleMeshProtocol.Hint(psm: psm, nonce: nonce) else {
            onStatus("Bluetooth scanning only. The nearby listener could not start.")
            return
        }
        published = psm
        let record = CBMutableService(type: service, primary: true)
        record.characteristics = [CBMutableCharacteristic(type: characteristic, properties: .read,
                                                            value: hint.data, permissions: .readable)]
        peripheral.add(record)
    }

    func peripheralManager(_ peripheral: CBPeripheralManager, didAdd service: CBService, error: Error?) {
        guard peripheral === listener, peripheral.state == .poweredOn, published != nil else { return }
        guard error == nil else {
            onStatus("Bluetooth scanning only. The nearby service is unavailable.")
            return
        }
        // CoreBluetooth allows service UUIDs but no custom service data here.
        peripheral.startAdvertising([CBAdvertisementDataServiceUUIDsKey: [self.service]])
    }

    func peripheralManagerDidStartAdvertising(_ peripheral: CBPeripheralManager, error: Error?) {
        guard peripheral === listener, peripheral.state == .poweredOn else { return }
        onStatus(error == nil ? "Looking for nearby Bluetooth devices…" :
            "Bluetooth scanning only. Advertising could not start.")
    }

    func peripheralManager(_ peripheral: CBPeripheralManager, didOpen channel: CBL2CAPChannel?, error: Error?) {
        guard let channel else { return }
        guard peripheral === listener, peripheral.state == .poweredOn, error == nil,
              channel.psm == published, peers.count < limit else {
            channel.discard()
            return
        }
        let peer = Peer(nil, caller: nonce)
        peers.append(peer)
        handshake(channel, peer: peer)
    }
}

extension BleMeshTransport: @preconcurrency CBCentralManagerDelegate {
    func centralManagerDidUpdateState(_ central: CBCentralManager) {
        guard central === self.central else { return }
        guard central.state == .poweredOn else {
            for peer in peers where peer.peripheral != nil { release(peer) }
            attempts.removeAll()
            unavailable(central.state)
            return
        }
        // Duplicates permit recovery after a disconnect and a later scan response.
        central.scanForPeripherals(withServices: [service],
                                   options: [CBCentralManagerScanOptionAllowDuplicatesKey: true])
        onStatus("Looking for nearby Bluetooth devices…")
    }

    func centralManager(_ central: CBCentralManager, didDiscover peripheral: CBPeripheral,
                        advertisementData: [String: Any], rssi RSSI: NSNumber) {
        guard central === self.central, central.state == .poweredOn else { return }
        let data = advertisementData[CBAdvertisementDataServiceDataKey] as? [CBUUID: Data]
        let hint = data?[service].flatMap(BleMeshProtocol.Hint.init)
        if data?[service] != nil && hint == nil { return }
        if let peer = outbound(peripheral) {
            if let hint, peer.expected == nil {
                peer.advertised = hint
                if peripheral.state == .connected { open(hint, for: peer, android: true) }
            }
            return
        }
        let now = ProcessInfo.processInfo.systemUptime
        let id = peripheral.identifier
        guard peers.count < limit, peripheral.state == .disconnected,
              now >= attempts[id, default: 0] else { return }
        if attempts.count >= 64, let oldest = attempts.min(by: { $0.value < $1.value }) {
            attempts.removeValue(forKey: oldest.key)
        }
        attempts[id] = now + 15
        let peer = Peer(peripheral, caller: nonce)
        peer.advertised = hint
        peers.append(peer)
        peripheral.delegate = self
        central.connect(peripheral)
    }

    func centralManager(_ central: CBCentralManager, didConnect peripheral: CBPeripheral) {
        guard central === self.central, let peer = outbound(peripheral) else { return }
        if let hint = peer.advertised { open(hint, for: peer, android: true) }
        else { peripheral.discoverServices([service]) }
    }

    func centralManager(_ central: CBCentralManager, didFailToConnect peripheral: CBPeripheral, error: Error?) {
        if central === self.central, let peer = outbound(peripheral) { release(peer) }
    }

    func centralManager(_ central: CBCentralManager, didDisconnectPeripheral peripheral: CBPeripheral, error: Error?) {
        if central === self.central, let peer = outbound(peripheral) { release(peer) }
    }
}

extension BleMeshTransport: @preconcurrency CBPeripheralDelegate {
    func peripheral(_ peripheral: CBPeripheral, didDiscoverServices error: Error?) {
        guard let peer = outbound(peripheral), peer.expected == nil else { return }
        guard error == nil, let found = peripheral.services?.first(where: { $0.uuid == service }) else {
            release(peer)
            return
        }
        peripheral.discoverCharacteristics([characteristic], for: found)
    }

    func peripheral(_ peripheral: CBPeripheral, didDiscoverCharacteristicsFor service: CBService, error: Error?) {
        guard let peer = outbound(peripheral), peer.expected == nil else { return }
        guard error == nil, let found = service.characteristics?.first(where: { $0.uuid == characteristic }) else {
            release(peer)
            return
        }
        peripheral.readValue(for: found)
    }

    func peripheral(_ peripheral: CBPeripheral, didUpdateValueFor characteristic: CBCharacteristic, error: Error?) {
        guard let peer = outbound(peripheral), peer.expected == nil else { return }
        guard error == nil, characteristic.uuid == self.characteristic,
              let value = characteristic.value, let hint = BleMeshProtocol.Hint(value) else {
            release(peer)
            return
        }
        open(hint, for: peer, android: false)
    }

    func peripheral(_ peripheral: CBPeripheral, didOpen channel: CBL2CAPChannel?, error: Error?) {
        guard let peer = outbound(peripheral), peer.link == nil else {
            channel?.discard()
            return
        }
        guard error == nil, let channel, channel.psm == peer.expected?.psm else {
            channel?.discard()
            release(peer)
            return
        }
        handshake(channel, peer: peer)
    }
}

/// Both stream delegates run on the main run loop. Read exactly one hello,
/// even when Rust payload immediately follows it in the same L2CAP packet.
@MainActor final class BleMeshLink: NSObject, MeshLink, @preconcurrency StreamDelegate {
    private let input: InputStream
    private let output: OutputStream
    private let ready: (UInt64) -> Void
    private let ended: () -> Void
    private var receive: ((Data) -> Void)?
    private var closed: (() -> Void)?
    private var sent: ((Bool) -> Void)?
    private var stopped = false
    private var admitted = false
    private var hello = Data()
    private var control = Data()
    private var controlLength = 0
    private var controlReady: ((Data) -> Void)?
    private var pending: Data
    private var offset = 0
    private var deadline = ProcessInfo.processInfo.systemUptime + 10
    private static let chunk = 4096

    init(input: InputStream, output: OutputStream, caller: UInt64, wifi: Bool = false,
         ready: @escaping (UInt64) -> Void, ended: @escaping () -> Void) {
        self.input = input
        self.output = output
        self.ready = ready
        self.ended = ended
        pending = BleMeshProtocol.hello(caller, wifi: wifi)
    }

    func open() {
        for stream in [input as Stream, output as Stream] {
            stream.delegate = self
            stream.schedule(in: .main, forMode: .common)
            stream.open()
        }
    }

    func start(receive: @escaping (Data) -> Void, closed: @escaping () -> Void) {
        guard !stopped, admitted, self.receive == nil, controlReady == nil else { closed(); return }
        self.receive = receive
        self.closed = closed
        deadline = .infinity
        // A payload may already be readable before the bridge attaches.
        DispatchQueue.main.async { [weak self] in self?.readAvailable() }
    }

    func send(_ data: Data, completion: @escaping (Bool) -> Void) {
        guard receive != nil else { completion(false); return }
        enqueue(data, completion: completion)
    }

    // Bounded, exact-length reads before Rust attaches. In particular, do
    // not consume a payload following the final confirmation byte.
    func readControl(_ count: Int, completion: @escaping (Data) -> Void) {
        guard !stopped, admitted, receive == nil, controlReady == nil,
              (1...Self.chunk).contains(count) else { close(); return }
        controlLength = count
        controlReady = completion
        DispatchQueue.main.async { [weak self] in self?.readAvailable() }
    }

    func sendControl(_ byte: UInt8, then next: @escaping () -> Void) {
        guard admitted, receive == nil else { close(); return }
        enqueue(Data([byte])) { [weak self] success in
            if success { next() } else { self?.close() }
        }
    }

    private func enqueue(_ data: Data, completion: @escaping (Bool) -> Void) {
        guard !stopped, pending.isEmpty, data.count <= Self.chunk else {
            completion(false)
            return
        }
        guard !data.isEmpty else { completion(true); return }
        pending = data
        sent = completion
        deadline = ProcessInfo.processInfo.systemUptime + 10
        // A previous hasSpaceAvailable event with nothing queued is not repeated.
        DispatchQueue.main.async { [weak self] in self?.writeAvailable() }
    }

    func expired(at now: TimeInterval) -> Bool { now >= deadline }

    func close() {
        guard !stopped else { return }
        stopped = true
        for stream in [input as Stream, output as Stream] {
            stream.delegate = nil
            stream.close()
            stream.remove(from: .main, forMode: .common)
        }
        let completion = sent
        let notify = closed
        receive = nil
        controlReady = nil
        control.removeAll()
        closed = nil
        sent = nil
        pending = Data()
        ended()
        completion?(false)
        notify?()
    }

    func stream(_ stream: Stream, handle event: Stream.Event) {
        guard !stopped else { return }
        if event.contains(.errorOccurred) || event.contains(.endEncountered) {
            close()
        } else if stream === input && event.contains(.hasBytesAvailable) {
            readAvailable()
        } else if stream === output && event.contains(.hasSpaceAvailable) {
            writeAvailable()
        }
    }

    private func finishHello() {
        guard !admitted, pending.isEmpty, hello.count == BleMeshProtocol.helloSize else { return }
        guard let remote = BleMeshProtocol.readHello(hello) else { close(); return }
        admitted = true
        ready(remote)
    }

    private func readAvailable() {
        guard !stopped, input.hasBytesAvailable else { return }
        let size: Int
        if receive != nil { size = Self.chunk }
        else if controlReady != nil { size = controlLength - control.count }
        else { size = BleMeshProtocol.helloSize - hello.count }
        guard size > 0 else { return }
        var buffer = [UInt8](repeating: 0, count: size)
        let n = input.read(&buffer, maxLength: size)
        guard n > 0 else { close(); return }
        if let receive {
            receive(Data(buffer.prefix(n)))
        } else if let ready = controlReady {
            control.append(contentsOf: buffer.prefix(n))
            if control.count == controlLength {
                let packet = control
                control = Data()
                controlReady = nil
                ready(packet)
            } else {
                DispatchQueue.main.async { [weak self] in self?.readAvailable() }
            }
        } else {
            hello.append(contentsOf: buffer.prefix(n))
            finishHello()
        }
    }

    private func writeAvailable() {
        while !stopped, !pending.isEmpty, output.hasSpaceAvailable {
            let n = pending.withUnsafeBytes { raw -> Int in
                guard let bytes = raw.bindMemory(to: UInt8.self).baseAddress else { return -1 }
                return output.write(bytes.advanced(by: offset), maxLength: min(1024, raw.count - offset))
            }
            guard n > 0 else { close(); return }
            offset += n
            guard offset == pending.count else { continue }
            offset = 0
            pending = Data()
            if let completion = sent {
                sent = nil
                deadline = .infinity
                completion(true)
            } else {
                finishHello()
            }
            return
        }
    }
}
