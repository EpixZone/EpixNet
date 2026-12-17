import CryptoKit
import Darwin
import Foundation
import Network

/// An upgraded Bluetooth session still occupies exactly one native mesh slot.
@MainActor protocol FastWifiLink: MeshLink {}

/// IPv4 values in this file are integers in host order, with the first
/// octet occupying the high byte. Only route directly to a LAN neighbour.
struct WifiSubnet: Equatable {
    let address: UInt32
    let mask: UInt32
    var localAddresses = Set<UInt32>()

    private static func isPrivate(_ ip: UInt32) -> Bool {
        ip >> 24 == 10 || ip >> 20 == 0xac1 || ip >> 16 == 0xc0a8
    }

    func allows(_ ip: UInt32, port: UInt16) -> Bool {
        let hosts = ~mask
        guard port >= 1024, mask != 0, hosts >= 3, hosts & (hosts &+ 1) == 0,
              Self.isPrivate(address), Self.isPrivate(ip),
              address & mask == ip & mask,
              ip != address, !localAddresses.contains(ip) else { return false }
        return ip & hosts != 0 && ip & hosts != hosts
    }

    static func current() -> WifiSubnet? {
        var first: UnsafeMutablePointer<ifaddrs>?
        guard getifaddrs(&first) == 0, let first else { return nil }
        defer { freeifaddrs(first) }
        var wifi: WifiSubnet?
        var local = Set<UInt32>()
        var next: UnsafeMutablePointer<ifaddrs>? = first
        while let entry = next?.pointee {
            next = entry.ifa_next
            guard let ip = entry.ifa_addr, ip.pointee.sa_family == AF_INET else { continue }
            let address = ipv4(ip)
            local.insert(address)
            guard String(cString: entry.ifa_name) == "en0",
                  entry.ifa_flags & UInt32(IFF_UP) != 0,
                  isPrivate(address), let mask = entry.ifa_netmask else { continue }
            wifi = WifiSubnet(address: address, mask: ipv4(mask))
        }
        wifi?.localAddresses = local
        return wifi
    }

    private static func ipv4(_ address: UnsafeMutablePointer<sockaddr>) -> UInt32 {
        address.withMemoryRebound(to: sockaddr_in.self, capacity: 1) {
            UInt32(bigEndian: $0.pointee.sin_addr.s_addr)
        }
    }
}

enum WifiWire {
    static let sample = Data(repeating: 0, count: 2048)
    static let offerSize = 45
    static let probe: UInt8 = 0x7f

    struct Endpoint: Equatable {
        let slot: UInt8
        let address: UInt32
        let port: UInt16
    }

    struct Offer {
        let key: Data
        var endpoints = [Endpoint]()

        init?(_ data: Data) {
            guard data.count == offerSize else { return nil }
            let bytes = [UInt8](data)
            let count = Int(bytes[32])
            guard count <= 2, bytes[(33 + count * 6)...].allSatisfy({ $0 == 0 }) else { return nil }
            key = Data(bytes.prefix(32))
            for index in 0..<count {
                let offset = 33 + index * 6
                let address = bytes[offset..<(offset + 4)].reduce(UInt32(0)) { ($0 << 8) | UInt32($1) }
                let port = UInt16(bytes[offset + 4]) << 8 | UInt16(bytes[offset + 5])
                endpoints.append(Endpoint(slot: UInt8(index + 1), address: address, port: port))
            }
        }
    }

    /// Bind this TCP peer to the one-time key received on this BLE channel.
    /// Never send a proof to a server that has not demonstrated possession.
    static func reply(to server: Data, key: Data) -> Data? {
        guard server.count == 48, key.count == 32 else { return nil }
        let secret = SymmetricKey(data: key)
        let challenge = server.prefix(16)
        let request = Data("epix-wifi-server-v1".utf8) + challenge
        guard HMAC<SHA256>.isValidAuthenticationCode(server.suffix(32), authenticating: request,
                                                       using: secret) else { return nil }
        let response = Data("epix-wifi-client-v1".utf8) + challenge
        return Data(HMAC<SHA256>.authenticationCode(for: response, using: secret))
    }
}

@MainActor protocol WifiProbe: FastWifiLink {
    var ready: Bool { get }
    var permissionBlocked: Bool { get }
    func measure(key: Data, completion: @escaping (TimeInterval?) -> Void)
    func attach(to ble: BleMeshLink)
}

/// The BLE channel owns the negotiation. Rust sees one stream only after
/// Android confirms the choice. Discard unselected TCP connections immediately.
@MainActor final class WifiUpgrade {
    private let ble: BleMeshLink
    private var subnet: WifiSubnet?
    private let now: () -> TimeInterval
    private let makeProbe: @MainActor (WifiWire.Endpoint, WifiSubnet) -> WifiProbe
    private let ready: (MeshLink) -> Void
    private var clients = [UInt8: WifiProbe]()
    private var waiting = Set<UInt8>()
    private var results = [UInt8: TimeInterval]()
    private var bleTime: TimeInterval?
    private var budget: Task<Void, Never>?
    private var selection: UInt8?
    private var active = false
    private var stopped = false
    private(set) var permissionBlocked = false

    init(ble: BleMeshLink, subnet: WifiSubnet? = WifiSubnet.current(),
         now: @escaping () -> TimeInterval = { ProcessInfo.processInfo.systemUptime },
         makeProbe: @escaping @MainActor (WifiWire.Endpoint, WifiSubnet) -> WifiProbe = {
             WifiSocket(endpoint: $0, subnet: $1)
         }, ready: @escaping (MeshLink) -> Void) {
        self.ble = ble
        self.subnet = subnet
        self.now = now
        self.makeProbe = makeProbe
        self.ready = ready
    }

    func begin() {
        ble.readControl(WifiWire.offerSize) { [weak self] in self?.offer($0) }
    }

    func needsReconnect(on current: WifiSubnet?) -> Bool {
        guard active, !stopped else { return false }
        // Losing Wi-Fi cannot break an already selected BLE bearer.
        guard let current else {
            subnet = nil
            return selection != 0
        }
        return current.address != subnet?.address || current.mask != subnet?.mask
    }

    private func offer(_ bytes: Data) {
        guard !stopped, let offer = WifiWire.Offer(bytes) else { close(); return }
        if let subnet {
            for endpoint in offer.endpoints where subnet.allows(endpoint.address, port: endpoint.port) {
                clients[endpoint.slot] = makeProbe(endpoint, subnet)
            }
        }
        guard !clients.isEmpty else { choose(0); return }
        let started = now()
        ble.sendControl(WifiWire.probe) { [weak self] in
            self?.ble.readControl(WifiWire.sample.count) { [weak self] sample in
                guard let self, !stopped else { return }
                guard sample == WifiWire.sample else { close(); return }
                bleTime = now() - started
                decide()
            }
        }
        waiting = Set(clients.keys)
        budget = Task { [weak self] in
            do { try await Task.sleep(nanoseconds: 3_000_000_000) } catch { return }
            guard let self, !Task.isCancelled else { return }
            for slot in waiting { measured(slot, time: nil) }
        }
        for (slot, client) in clients {
            client.measure(key: offer.key) { [weak self] time in self?.measured(slot, time: time) }
        }
    }

    private func measured(_ slot: UInt8, time: TimeInterval?) {
        guard !stopped, waiting.remove(slot) != nil else { return }
        if let time { results[slot] = time }
        else {
            let failed = clients.removeValue(forKey: slot)
            if failed?.permissionBlocked == true { permissionBlocked = true }
            failed?.close()
        }
        decide()
    }

    private func decide() {
        guard waiting.isEmpty, let bleTime, selection == nil else { return }
        let faster = results.filter { clients[$0.key]?.ready == true && $0.value < bleTime }
        choose(faster.min { ($0.value, $0.key) < ($1.value, $1.key) }?.key ?? 0)
    }

    private func choose(_ slot: UInt8) {
        budget?.cancel()
        selection = slot
        for (key, probe) in clients where key != slot {
            clients[key] = nil
            probe.close()
        }
        ble.sendControl(slot) { [weak self] in
            self?.ble.readControl(1) { [weak self] reply in self?.confirm(reply.first) }
        }
    }

    private func confirm(_ slot: UInt8?) {
        guard !stopped, let slot, slot == 0 || slot == selection else { close(); return }
        active = true
        selection = slot
        if slot == 0 {
            for probe in clients.values { probe.close() }
            clients.removeAll()
            ready(ble)
        } else if let chosen = clients[slot], chosen.ready {
            chosen.attach(to: ble)
            ready(chosen)
        } else {
            close()
        }
    }

    func close() {
        guard !stopped else { return }
        stopped = true
        budget?.cancel()
        for probe in clients.values { probe.close() }
        clients.removeAll()
        ble.close()
    }
}

/// Network.framework callbacks are queued on main, just like the BLE streams.
/// Read the exact proof and sample lengths so Rust bytes cannot be swallowed.
@MainActor private final class WifiSocket: WifiProbe {
    private let connection: NWConnection
    private var measured: ((TimeInterval?) -> Void)?
    private var receive: ((Data) -> Void)?
    private var sent: ((Bool) -> Void)?
    private var closed: (() -> Void)?
    private weak var ble: BleMeshLink?
    private var stopped = false
    private(set) var ready = false
    private(set) var permissionBlocked = false

    init(endpoint: WifiWire.Endpoint, subnet: WifiSubnet) {
        func host(_ number: UInt32) -> NWEndpoint.Host {
            withUnsafeBytes(of: number.bigEndian) { .ipv4(IPv4Address(Data($0))!) }
        }
        let parameters = NWParameters.tcp
        parameters.requiredInterfaceType = .wifi
        parameters.requiredLocalEndpoint = .hostPort(host: host(subnet.address), port: .any)
        connection = NWConnection(host: host(endpoint.address),
                                  port: NWEndpoint.Port(rawValue: endpoint.port)!, using: parameters)
    }

    func measure(key: Data, completion: @escaping (TimeInterval?) -> Void) {
        measured = completion
        connection.stateUpdateHandler = { [weak self] state in
            MainActor.assumeIsolated { [weak self] in
                guard let self, !stopped else { return }
                switch state {
                case .ready:
                    guard connection.currentPath?.usesInterfaceType(.wifi) == true else {
                        close()
                        return
                    }
                    verify(key)
                case .waiting(let error), .failed(let error):
                    permissionBlocked = connection.currentPath?.unsatisfiedReason == .localNetworkDenied
                        || error == .posix(.EACCES) || error == .posix(.EPERM)
                    if case .waiting = state, permissionBlocked && !ready { return }
                    close()
                case .cancelled: close()
                default: break
                }
            }
        }
        connection.viabilityUpdateHandler = { [weak self] viable in
            MainActor.assumeIsolated { [weak self] in
                if !viable && self?.ready == true { self?.close() }
            }
        }
        connection.start(queue: .main)
    }

    private func readExactly(_ count: Int, then: @escaping @MainActor @Sendable (Data) -> Void) {
        connection.receive(minimumIncompleteLength: count, maximumLength: count) {
            [weak self] data, _, eof, error in
            MainActor.assumeIsolated { [weak self] in
                guard let self, !stopped else { return }
                guard !eof, error == nil, let data, data.count == count else { close(); return }
                then(data)
            }
        }
    }

    private func verify(_ key: Data) {
        readExactly(48) { [weak self] challenge in
            guard let self else { return }
            guard let proof = WifiWire.reply(to: challenge, key: key) else { close(); return }
            let start = ProcessInfo.processInfo.systemUptime
            connection.send(content: proof, completion: .contentProcessed { [weak self] error in
                MainActor.assumeIsolated { [weak self] in
                    guard let self, !stopped else { return }
                    guard error == nil else { close(); return }
                    readExactly(1 + WifiWire.sample.count) { [weak self] response in
                        guard let self else { return }
                        guard response.first == 1, response.dropFirst() == WifiWire.sample else {
                            close()
                            return
                        }
                        ready = true
                        let callback = measured
                        measured = nil
                        callback?(ProcessInfo.processInfo.systemUptime - start)
                    }
                }
            })
        }
    }

    func attach(to ble: BleMeshLink) {
        self.ble = ble
        // After confirmation the control channel carries no mesh data.
        ble.start(receive: { [weak self] _ in self?.close() }, closed: { [weak self] in self?.close() })
    }

    func start(receive: @escaping (Data) -> Void, closed: @escaping () -> Void) {
        guard ready, ble != nil, self.receive == nil else { closed(); return }
        self.receive = receive
        self.closed = closed
        readNext()
    }

    private func readNext() {
        connection.receive(minimumIncompleteLength: 1, maximumLength: 4096) { [weak self] data, _, eof, error in
            MainActor.assumeIsolated { [weak self] in
                guard let self, !stopped else { return }
                if let data, !data.isEmpty { receive?(data) }
                if eof || error != nil { close() }
                else if !stopped { readNext() }
            }
        }
    }

    func send(_ data: Data, completion: @escaping (Bool) -> Void) {
        guard !stopped, receive != nil, sent == nil, !data.isEmpty, data.count <= 4096 else {
            completion(false)
            return
        }
        sent = completion
        connection.send(content: data, completion: .contentProcessed { [weak self] error in
            MainActor.assumeIsolated { [weak self] in
                guard let self, !stopped else { return }
                guard error == nil else { close(); return }
                let callback = sent
                sent = nil
                callback?(true)
            }
        })
    }

    func close() {
        guard !stopped else { return }
        stopped = true
        ready = false
        connection.stateUpdateHandler = nil
        connection.viabilityUpdateHandler = nil
        connection.cancel()
        let result = measured
        let completion = sent
        let notify = closed
        measured = nil
        sent = nil
        receive = nil
        closed = nil
        ble?.close()
        result?(nil)
        completion?(false)
        notify?()
    }
}
