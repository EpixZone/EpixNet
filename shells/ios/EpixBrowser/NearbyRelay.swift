import Foundation

/// A transport owns discovery and setup. Only an admitted byte stream reaches Rust.
@MainActor protocol MeshLink: AnyObject {
    func start(receive: @escaping (Data) -> Void, closed: @escaping () -> Void)
    func send(_ data: Data, completion: @escaping (Bool) -> Void)
    func close()
}

/// Full-duplex bridge. One blocking UniFFI operation per direction at most.
/// Never discard individual bytes on overload: close the entire stream instead.
@MainActor final class NearbyRelay {
    private let link: MeshLink
    private let stream: NativeRadioStreamProtocol
    private let chunkSize: UInt32
    private let traffic: (Int, Int) -> Void
    private let ended: () -> Void
    private var inbound = [Data]()
    private var queuedBytes = 0
    private var started = false
    private var stopped = false
    private var pendingSend: DispatchSourceTimer?

    init(link: MeshLink, stream: NativeRadioStreamProtocol, chunkSize: UInt32,
         traffic: @escaping (Int, Int) -> Void, ended: @escaping () -> Void) {
        self.link = link
        self.stream = stream
        self.chunkSize = chunkSize
        self.traffic = traffic
        self.ended = ended
    }

    func start() {
        guard !started, !stopped else { return }
        started = true
        link.start(receive: { [weak self] in self?.receive($0) },
                   closed: { [weak self] in self?.stop() })
        readNext()
    }

    func stop() {
        guard !stopped else { return }
        stopped = true
        pendingSend?.cancel()
        pendingSend = nil
        inbound.removeAll()
        stream.disconnect()
        link.close()
        ended()
    }

    private func receive(_ bytes: Data) {
        guard !stopped, !bytes.isEmpty else { return }
        guard bytes.count <= chunkSize, inbound.count < 64,
              bytes.count <= 65536 - queuedBytes else { stop(); return }
        queuedBytes += bytes.count
        inbound.append(bytes)
        if inbound.count == 1 { writeNext() }
    }

    private func writeNext() {
        guard !stopped, let bytes = inbound.first else { return }
        DispatchQueue.global(qos: .utility).async { [weak self, stream] in
            let success = (try? stream.write(bytes: bytes, timeoutMs: 5000)) != nil
            DispatchQueue.main.async {
                guard let self, !self.stopped else { return }
                guard success else { self.stop(); return }
                self.queuedBytes -= self.inbound.removeFirst().count
                self.traffic(0, bytes.count)
                self.writeNext()
            }
        }
    }

    private func readNext() {
        guard !stopped else { return }
        DispatchQueue.global(qos: .utility).async { [weak self, stream, chunkSize] in
            let read = try? stream.read(maxBytes: chunkSize, timeoutMs: 500)
            DispatchQueue.main.async {
                guard let self, !self.stopped else { return }
                guard let read, !read.closed, read.data.count <= chunkSize else { self.stop(); return }
                if read.data.isEmpty { self.readNext() } else { self.send(read.data) }
            }
        }
    }

    private func send(_ data: Data) {
        let timeout = DispatchSource.makeTimerSource(queue: .main)
        timeout.schedule(deadline: .now() + 10)
        timeout.setEventHandler { [weak self] in self?.stop() }
        pendingSend = timeout
        timeout.resume()
        link.send(data) { [weak self] success in
            guard let self, !self.stopped, !timeout.isCancelled else { return }
            timeout.cancel()
            self.pendingSend = nil
            guard success else { self.stop(); return }
            self.traffic(data.count, 0)
            self.readNext()
        }
    }
}
