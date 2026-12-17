import SwiftUI
import UIKit

/// The node owns the persistent mesh policy. Permission to advertise on a
/// particular radio lasts only for this launch, while the app is foregrounded.
@MainActor final class NearbyMesh: NSObject, ObservableObject {
    private let node: EpixNode
    private let worker = DispatchQueue(label: "zone.epix.mesh.control", qos: .utility)
    private var poll: DispatchSourceTimer?
    private var refreshing = false
    private var epoch = 0
    private var foreground = true
    private var visible = false
    private var active = Set<NativeRadioKind>()
    private var pending: [UUID: (NativeRadioKind, MeshLink)] = [:]
    private var relays: [UUID: (NativeRadioKind, NearbyRelay)] = [:]
    private weak var panel: UIViewController?
    @Published private(set) var status: NativeRadioStatus?
    @Published private(set) var pendingPolicy: Bool?
    var saving: Bool { pendingPolicy != nil }
    @Published private(set) var error: String?
    @Published private(set) var requested = Set<NativeRadioKind>()
    @Published private(set) var messages: [NativeRadioKind: String] = [:]
    @Published private(set) var connections: [NativeRadioKind: Int] = [:]
    @Published private(set) var fastWifi = 0
    @Published private(set) var sent = 0
    @Published private(set) var received = 0

    private lazy var ble = BleMeshTransport(
        onStatus: { [weak self] in self?.messages[.ble] = $0 },
        onLink: { [weak self] in self?.attach($0, kind: .ble) })
    private lazy var aware = WifiAwareMeshTransport(
        onStatus: { [weak self] in self?.messages[.wifiAware] = $0 },
        onLink: { [weak self] in self?.attach($0, kind: .wifiAware) })

    init(node: EpixNode) {
        self.node = node
        super.init()
        let center = NotificationCenter.default
        center.addObserver(self, selector: #selector(pause), name: UIApplication.didEnterBackgroundNotification, object: nil)
        center.addObserver(self, selector: #selector(resume), name: UIApplication.willEnterForegroundNotification, object: nil)
    }

    func present(from presenter: UIViewController) {
        let host = UIHostingController(rootView: NearbyPanel(mesh: self))
        panel = host
        presenter.present(host, animated: true)
    }

    func pair() {
        if let panel, active.contains(.wifiAware) { aware.pair(from: panel) }
    }

    func observing(_ shown: Bool) {
        visible = shown
        updatePolling()
    }

    @objc private func pause() {
        epoch += 1
        foreground = false
        stopAll()
        updatePolling()
    }

    @objc private func resume() {
        foreground = true
        updatePolling()
    }

    private func updatePolling() {
        guard foreground, visible || !requested.isEmpty else {
            poll?.cancel()
            poll = nil
            return
        }
        guard poll == nil else { return }
        let timer = DispatchSource.makeTimerSource(queue: .main)
        timer.schedule(deadline: .now(), repeating: 2)
        timer.setEventHandler { [weak self] in self?.refresh() }
        poll = timer
        timer.resume()
    }

    private func refresh() {
        guard !refreshing, !saving else { return }
        refreshing = true
        let current = epoch
        worker.async { [weak self, node] in
            let result = node.nativeRadioStatus()
            DispatchQueue.main.async {
                guard let self else { return }
                self.refreshing = false
                if !self.saving, current == self.epoch { self.apply(result) }
            }
        }
    }

    func setMesh(_ enabled: Bool) {
        guard !saving else { return }
        epoch += 1
        pendingPolicy = enabled
        error = nil
        if !enabled {
            requested.removeAll()
            stopAll()
        }
        worker.async { [weak self, node] in
            let success = (try? node.setNativeMeshEnabled(enabled: enabled)) != nil
            let result = node.nativeRadioStatus()
            DispatchQueue.main.async {
                guard let self else { return }
                self.pendingPolicy = nil
                self.apply(result)
                if !success { self.error = "Could not save the mesh setting. Try again." }
            }
        }
    }

    private func apply(_ result: NativeRadioStatus) {
        if status != result {
            status = result
            error = nil
        }
        if result.state != .ready {
            if result.state != .starting { requested.removeAll() }
            stopAll()
        } else if foreground {
            for kind in requested.subtracting(active) { start(kind) }
        }
        updatePolling()
    }

    func request(_ kind: NativeRadioKind, enabled: Bool) {
        if enabled {
            guard !saving, foreground, status?.state == .ready else { return }
            requested.insert(kind)
            start(kind)
        } else {
            requested.remove(kind)
            stop(kind)
        }
        updatePolling()
    }

    private func start(_ kind: NativeRadioKind) {
        guard active.insert(kind).inserted else { return }
        if kind == .ble { ble.start() } else { aware.start() }
    }

    private func stopAll() {
        for kind in active { stop(kind) }
    }

    private func stop(_ kind: NativeRadioKind) {
        guard active.remove(kind) != nil else { return }
        for (id, item) in pending where item.0 == kind {
            pending.removeValue(forKey: id)
            item.1.close()
        }
        for (_, item) in relays where item.0 == kind { item.1.stop() }
        if kind == .ble { ble.stop() } else { aware.stop() }
        messages[kind] = nil
    }

    private func attach(_ link: MeshLink, kind: NativeRadioKind) {
        guard active.contains(kind), let status, status.state == .ready,
              pending.count + relays.count < status.maxLinks else { link.close(); return }
        let id = UUID()
        pending[id] = (kind, link)
        worker.async { [weak self, node] in
            let stream = try? node.openNativeRadio(kind: kind)
            DispatchQueue.main.async {
                guard let self, let (_, link) = self.pending.removeValue(forKey: id) else {
                    stream?.disconnect()
                    return
                }
                guard let stream else {
                    self.messages[kind] = "The mesh node declined this link. Retrying discovery."
                    link.close()
                    return
                }
                let usingWifi = link is FastWifiLink
                let relay = NearbyRelay(link: link, stream: stream, chunkSize: status.maxChunkBytes,
                    traffic: { [weak self] sent, received in
                        self?.sent += sent
                        self?.received += received
                    }, ended: { [weak self] in
                        guard let self else { return }
                        self.relays.removeValue(forKey: id)
                        self.connections[kind, default: 0] -= 1
                        if usingWifi { self.fastWifi -= 1 }
                    })
                self.relays[id] = (kind, relay)
                self.connections[kind, default: 0] += 1
                if usingWifi { self.fastWifi += 1 }
                relay.start()
            }
        }
    }
}

private struct NearbyPanel: View {
    @ObservedObject var mesh: NearbyMesh
    @Environment(\.dismiss) private var dismiss

    var body: some View {
        NavigationStack {
            Form {
                Section {
                    switch mesh.status?.state {
                    case .offline: Text("Turn off offline mode in Config to use mesh.")
                    case .featureUnavailable: Text("This node has no mesh support.")
                    case nil: Text("Checking mesh settings…")
                    default:
                        Toggle("Reticulum mesh", isOn: Binding(
                            get: { mesh.pendingPolicy ?? (mesh.status?.state != .meshDisabled) },
                            set: mesh.setMesh))
                            .disabled(mesh.saving)
                        if mesh.status?.state == .starting { Text("Starting mesh…") }
                    }
                    if let error = mesh.error { Text(error).foregroundStyle(.red) }
                } footer: {
                    if mesh.status?.state == .meshDisabled {
                        Text("Turn on mesh to connect without internet. Your device can relay encrypted traffic for other peers.")
                    } else if mesh.status?.state == .ready {
                        Text("Saved in Config. Turning this off disconnects all mesh links, including TCP.")
                    }
                }
                Section {
                    radio(.ble, "Bluetooth", "antenna.radiowaves.left.and.right")
                    let reason = WifiAwareMeshTransport.unavailableReason
                    radio(.wifiAware, "Wi-Fi Aware", "wifi").disabled(reason != nil)
                    if let reason {
                        Text(reason).font(.footnote).foregroundStyle(.secondary)
                    } else if mesh.requested.contains(.wifiAware) {
                        Button("Pair a device", action: mesh.pair)
                    }
                } header: {
                    Text("Nearby radios")
                } footer: {
                    Text("Bluetooth discovers peers and switches to shared Wi-Fi when faster. For offline use, join the Android hotspot in Settings. Nearby devices can see you during discovery. Radios pause in the background and reset on quit.")
                }
                .disabled(mesh.status?.state != .ready || mesh.saving)
                Section("Radio traffic this session") {
                    transfer("Sent", mesh.sent, "arrow.up")
                    transfer("Received", mesh.received, "arrow.down")
                }
            }
            .navigationTitle("Nearby mesh")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar { Button("Done") { dismiss() } }
            .onAppear { mesh.observing(true) }
            .onDisappear { mesh.observing(false) }
        }
    }

    private func transfer(_ name: String, _ bytes: Int, _ icon: String) -> some View {
        LabeledContent {
            Text(bytes.formatted(.byteCount(style: .file, spellsOutZero: false)))
                .monospacedDigit()
        } label: {
            Label(name, systemImage: icon)
        }
    }

    private func connectionLabel(_ kind: NativeRadioKind, count: Int) -> String {
        guard kind == .ble else { return count == 1 ? "1 device connected" : "\(count) devices connected" }
        let wifi = min(mesh.fastWifi, count)
        if wifi == 0 { return "\(count) via Bluetooth" }
        if wifi == count { return "\(wifi) via Wi-Fi" }
        return "\(wifi) via Wi-Fi · \(count - wifi) via Bluetooth"
    }

    private func radio(_ kind: NativeRadioKind, _ name: String, _ icon: String) -> some View {
        let count = mesh.connections[kind, default: 0]
        return Toggle(isOn: Binding(get: { mesh.requested.contains(kind) },
                                    set: { mesh.request(kind, enabled: $0) })) {
            Label {
                VStack(alignment: .leading, spacing: 4) {
                    Text(name)
                    if count > 0 {
                        Text(connectionLabel(kind, count: count))
                            .font(.footnote).foregroundStyle(.green)
                    } else if let message = mesh.messages[kind] {
                        Text(message).font(.footnote).foregroundStyle(.secondary)
                    }
                }
            } icon: {
                Image(systemName: icon).foregroundStyle(count > 0 ? Color.green : Color.secondary)
            }
        }
    }
}
