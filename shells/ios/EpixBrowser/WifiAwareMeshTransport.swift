import Foundation
#if canImport(UIKit)
import UIKit

#if !EPIX_NO_WIFI_AWARE && canImport(WiFiAware) && canImport(DeviceDiscoveryUI)
import DeviceDiscoveryUI
import Network
import SwiftUI
import WiFiAware
#endif

/// The signed capability is optional for development profiles. Merely creating
/// this object must neither start discovery nor prompt to pair.
@MainActor final class WifiAwareMeshTransport {
    private let onStatus: (String) -> Void
    private let onLink: (MeshLink) -> Void
    private var presentPairing: ((UIViewController) -> Void)?
    private var stopSession: (() -> Void)?

    init(onStatus: @escaping (String) -> Void, onLink: @escaping (MeshLink) -> Void) {
        self.onStatus = onStatus
        self.onLink = onLink
    }

    static var unavailableReason: String? {
        #if !EPIX_NO_WIFI_AWARE && canImport(WiFiAware) && canImport(DeviceDiscoveryUI)
        guard #available(iOS 26, *) else { return "Wi-Fi Aware requires iOS 26 or later." }
        guard WACapabilities.supportedFeatures.contains(.wifiAware) else {
            return "This device does not support Wi-Fi Aware."
        }
        return nil
        #else
        return "Wi-Fi Aware is unavailable in this build."
        #endif
    }

    func start() {
        guard stopSession == nil else { return }
        if let reason = Self.unavailableReason { onStatus(reason); return }
        #if !EPIX_NO_WIFI_AWARE && canImport(WiFiAware) && canImport(DeviceDiscoveryUI)
        if #available(iOS 26, *) {
            guard let session = WifiAwareSession(onStatus: onStatus, onLink: onLink) else {
                onStatus("This build is missing the EpixNet Wi-Fi Aware service.")
                return
            }
            presentPairing = session.pair
            stopSession = session.stop
            session.start()
        }
        #endif
    }

    func stop() {
        let stop = stopSession
        stopSession = nil
        presentPairing = nil
        stop?()
    }

    func pair(from controller: UIViewController) {
        guard let presentPairing else {
            onStatus(Self.unavailableReason ?? "Enable Wi-Fi Aware before pairing.")
            return
        }
        presentPairing(controller)
    }
}

#if !EPIX_NO_WIFI_AWARE && canImport(WiFiAware) && canImport(DeviceDiscoveryUI)
@available(iOS 26, *)
private struct WifiAwarePairing: View {
    let published: WAPublishableService
    let subscribed: WASubscribableService
    let done: () -> Void

    var body: some View {
        NavigationStack {
            List {
                Section {
                    DevicePairingView(.wifiAware(.connecting(to: published, from: .userSpecifiedDevices)),
                                      access: .permanent) {
                        Label("Make this device discoverable", systemImage: "antenna.radiowaves.left.and.right")
                    } fallback: { Text("Advertising unavailable") }
                    DevicePicker(.wifiAware(.connecting(to: .userSpecifiedDevices, from: subscribed)),
                                 access: .permanent) { _ in
                        done()
                    } label: {
                        Label("Find a nearby device", systemImage: "magnifyingglass")
                    } fallback: { Text("Device picker unavailable") }
                } header: {
                    Text("Choose a different action on each device.")
                } footer: {
                    Text("Pair only with devices you trust. EpixNet can reconnect to paired devices when Wi-Fi Aware is enabled. Tap Done after pairing.")
                }
            }
            .navigationTitle("Pair over Wi-Fi Aware")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar { Button("Done", action: done) }
        }
    }
}

@available(iOS 26, *)
@MainActor private final class WifiAwareSession {
    private static let service = "_epixnet-mesh-v1._tcp"
    private let published: WAPublishableService
    private let subscribed: WASubscribableService
    private let onStatus: (String) -> Void
    private let onLink: (MeshLink) -> Void
    private var pairing: UIViewController?
    private var monitor: Task<Void, Never>?
    private var listener: Task<Void, Never>?
    private var browser: Task<Void, Never>?
    private var dial: Task<Void, Never>?
    private var generation = 0
    private var paired = Set<UInt64>()
    private var endpoints: [WAEndpoint] = []
    private var links: [ObjectIdentifier: WifiAwareStream] = [:]
    private var capacity: Int { min(4, WACapabilities.maximumConnectableDevices) }

    init?(onStatus: @escaping (String) -> Void, onLink: @escaping (MeshLink) -> Void) {
        guard let published = WAPublishableService.allServices[Self.service],
              let subscribed = WASubscribableService.allServices[Self.service] else { return nil }
        self.published = published
        self.subscribed = subscribed
        self.onStatus = onStatus
        self.onLink = onLink
    }

    func start() {
        monitor = Task { [weak self] in
            while !Task.isCancelled {
                do {
                    for try await devices in WAPairedDevice.allDevices {
                        guard !Task.isCancelled else { return }
                        self?.updatePeers(Set(devices.keys))
                    }
                } catch {
                    guard !Task.isCancelled else { return }
                    self?.updatePeers([])
                    self?.onStatus("Could not read paired Wi-Fi Aware devices. Retrying.")
                }
                try? await Task.sleep(for: .seconds(5))
            }
        }
    }

    deinit {
        monitor?.cancel()
        browser?.cancel()
        listener?.cancel()
        dial?.cancel()
    }

    func stop() {
        monitor?.cancel()
        monitor = nil
        pauseDiscovery()
        pairing?.presentingViewController?.dismiss(animated: false)
        pairing = nil
        paired.removeAll()
        for link in Array(links.values) { link.close() }
    }

    func pair(from controller: UIViewController) {
        guard pairing == nil, controller.presentedViewController == nil else { return }
        // The system picker uses the same service as network discovery.
        // Never publish it twice. Established byte streams can stay open.
        pauseDiscovery()
        let sheet = UIHostingController(rootView: WifiAwarePairing(
            published: published, subscribed: subscribed, done: { [weak self] in
                self?.pairing?.presentingViewController?.dismiss(animated: true) {
                    self?.finishPairing()
                }
            }))
        pairing = sheet
        sheet.modalPresentationStyle = .fullScreen
        controller.present(sheet, animated: true)
    }

    private func finishPairing() {
        pairing = nil
        discover()
    }

    private func updatePeers(_ devices: Set<UInt64>) {
        paired = devices
        for link in Array(links.values) {
            if devices.isEmpty || link.peer.map(devices.contains) == false { link.close() }
        }
        if devices.isEmpty {
            pauseDiscovery()
            onStatus("Pair a nearby Wi-Fi Aware device to connect.")
        } else {
            discover()
        }
    }

    private func pauseDiscovery() {
        generation &+= 1
        browser?.cancel()
        listener?.cancel()
        dial?.cancel()
        browser = nil
        listener = nil
        dial = nil
        endpoints.removeAll()
    }

    private func discover() {
        guard monitor != nil, pairing == nil, !paired.isEmpty, listener == nil else { return }
        // Only devices paired and made available to this app by iOS are eligible.
        let current = generation
        listener = Task { [weak self, published] in
            while !Task.isCancelled {
                do {
                    let server = try NetworkListener(
                        for: .wifiAware(.connecting(to: published, from: .allPairedDevices))
                    ) { TCP().noDelay(true) }
                    try await server.run { [weak self] connection in
                        guard self?.generation == current else { return }
                        self?.attach(connection, expected: nil)
                    }
                } catch {
                    guard !Task.isCancelled else { return }
                    self?.onStatus("Wi-Fi Aware listener unavailable. Retrying.")
                }
                try? await Task.sleep(for: .seconds(5))
            }
        }
        browser = Task { [weak self, subscribed] in
            while !Task.isCancelled {
                do {
                    let client = NetworkBrowser(
                        for: .wifiAware(.connecting(to: .allPairedDevices, from: subscribed))
                    )
                    try await client.run { [weak self] found in
                        guard self?.generation == current else { return }
                        self?.endpoints = found
                        self?.scheduleDial()
                    }
                } catch {
                    guard !Task.isCancelled else { return }
                    self?.onStatus("Wi-Fi Aware discovery unavailable. Retrying.")
                }
                guard !Task.isCancelled else { return }
                self?.endpoints.removeAll()
                try? await Task.sleep(for: .seconds(5))
            }
        }
        onStatus("Searching for paired Wi-Fi Aware devices.")
    }

    // Both sides can publish and browse. Stagger the outbound attempts and
    // suppress duplicates. A simultaneous open that loses both paths retries.
    private func scheduleDial() {
        guard dial == nil, !endpoints.isEmpty, links.count < capacity else { return }
        dial = Task { [weak self] in
            do { try await Task.sleep(for: .milliseconds(Int.random(in: 500...2500))) }
            catch { return }
            guard let self, !Task.isCancelled else { return }
            dial = nil
            for endpoint in endpoints.shuffled() where links.count < capacity {
                let id = endpoint.device.id
                guard paired.contains(id), !links.values.contains(where: { $0.peer == id }) else { continue }
                attach(NetworkConnection(to: endpoint) { TCP().noDelay(true).connectionTimeout(15) }, expected: id)
            }
        }
    }

    private func attach(_ connection: NetworkConnection<TCP>, expected: UInt64?) {
        guard monitor != nil, pairing == nil, !paired.isEmpty, links.count < capacity else { return }
        let link = WifiAwareStream(peer: expected, read: {
            let message = try await connection.receive(atMost: WifiAwareStream.chunkSize)
            return (message.content, message.metadata.endOfStream)
        }, write: { try await connection.send($0) }, removed: { [weak self] id in
            self?.links[id] = nil
            self?.scheduleDial()
        })
        links[ObjectIdentifier(link)] = link
        connection.onStateUpdate { [weak link, weak self] connection, state in
            switch state {
            case .ready:
                Task { @MainActor [weak link, weak self] in
                    let path = try? await connection.currentPath?.wifiAware
                    guard let self, let link else { return }
                    guard let id = path?.endpoint.device.id,
                          paired.contains(id),
                          !links.values.contains(where: { $0 !== link && $0.admitted && $0.peer == id }) else {
                        link.close()
                        return
                    }
                    if link.admit(id) { onLink(link) }
                }
            case .failed, .cancelled:
                link?.close()
            default:
                break
            }
        }
        link.connect()
    }
}
#endif
#endif

/// A receive starts the Network.framework TCP connection. Hold at most the
/// first chunk until the Wi-Fi Aware path is checked and Rust opens its pump.
@MainActor final class WifiAwareStream: MeshLink {
    static let chunkSize = 4096
    typealias Read = () async throws -> (Data, Bool)
    typealias Write = (Data) async throws -> Void

    private(set) var peer: UInt64?
    private(set) var admitted = false
    private var read: Read?
    private var write: Write?
    private let removed: (ObjectIdentifier) -> Void
    private var reader: Task<Void, Never>?
    private var writer: Task<Void, Never>?
    private var writeCompletion: ((Bool) -> Void)?
    private var timeout: Task<Void, Never>?
    private var receive: ((Data) -> Void)?
    private var closed: (() -> Void)?
    private var pending: (Data, Bool)?

    init(peer: UInt64?, read: @escaping Read, write: @escaping Write,
         removed: @escaping (ObjectIdentifier) -> Void) {
        self.peer = peer
        self.read = read
        self.write = write
        self.removed = removed
    }

    deinit {
        timeout?.cancel()
        reader?.cancel()
        writer?.cancel()
    }

    func connect() {
        guard read != nil, reader == nil else { return }
        timeout = Task { [weak self] in
            do { try await Task.sleep(for: .seconds(20)) } catch { return }
            guard !Task.isCancelled else { return }
            self?.close()
        }
        readNext()
    }

    func admit(_ device: UInt64) -> Bool {
        guard read != nil, !admitted else { return false }
        guard peer == nil || peer == device else { close(); return false }
        timeout?.cancel()
        peer = device
        admitted = true
        return true
    }

    func start(receive: @escaping (Data) -> Void, closed: @escaping () -> Void) {
        guard admitted, read != nil, self.receive == nil else { closed(); return }
        self.receive = receive
        self.closed = closed
        if let pending {
            self.pending = nil
            deliver(pending)
        }
    }

    private func readNext() {
        guard let read else { return }
        reader = Task { [weak self] in
            guard !Task.isCancelled else { return }
            do {
                let packet = try await read()
                guard !Task.isCancelled else { return }
                self?.deliver(packet)
            } catch { self?.close() }
        }
    }

    private func deliver(_ packet: (Data, Bool)) {
        guard let receive else { pending = packet; return }
        if !packet.0.isEmpty { receive(packet.0) }
        if packet.1 || packet.0.isEmpty { close() } else { readNext() }
    }

    func send(_ data: Data, completion: @escaping (Bool) -> Void) {
        guard admitted, writer == nil, let write, !data.isEmpty, data.count <= Self.chunkSize else {
            completion(false)
            return
        }
        writeCompletion = completion
        writer = Task { [weak self] in
            guard !Task.isCancelled else { return }
            do {
                try await write(data)
                self?.finishWrite(true)
            } catch { self?.close() }
        }
    }

    private func finishWrite(_ success: Bool) {
        let completion = writeCompletion
        writeCompletion = nil
        writer = nil
        completion?(success)
    }

    func close() {
        guard read != nil else { return }
        timeout?.cancel()
        reader?.cancel()
        writer?.cancel()
        read = nil
        write = nil
        pending = nil
        receive = nil
        removed(ObjectIdentifier(self))
        finishWrite(false)
        closed?()
        closed = nil
    }
}
