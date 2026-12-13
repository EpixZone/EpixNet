import BackgroundTasks
import Foundation
import UserNotifications

/// One node for both browser sessions and headless EVX wakes. Serializing boot
/// matters because start() also returns immediately when a boot is in progress.
final class NodeLifecycle {
    static let taskID = "zone.epix.EpixNet.evx"
    private static let budgetSeconds = 90
    private static let badgePreference = "evxBackgroundBadge"
    private static let retryMs: UInt64 = 15 * 60 * 1000
    let queue = DispatchQueue(label: "zone.epix.EpixNet.node", qos: .userInitiated)
    private let node: EpixNode
    private let lock = NSLock()
    private var running: (task: BGTask, generation: UInt64)?

    init(node: EpixNode) {
        self.node = node
    }

    /// Called by both paths on queue. A headless launch never opens a page
    /// or stages the wallet. Foregrounding later reuses the owned endpoints.
    func start(dataDir: String, target: String) throws {
        guard node.state() != .serving else { return }
        let config = { (uiAddr: String) in
            NodeConfig(
                dataDir: dataDir,
                target: target.components(separatedBy: "/")[0],
                uiAddr: uiAddr,
                torMode: "enable",
                version: Bundle.main.object(forInfoDictionaryKey: "CFBundleShortVersionString") as? String ?? "0.1.0"
            )
        }
        do {
            try node.start(config: config("127.0.0.1:42222"))
        } catch {
            // The simulator shares loopback with any desktop node.
            let text = node.lastError() ?? "\(error)"
            guard text.contains("bind") else { throw error }
            try node.start(config: config("127.0.0.1:0"))
        }
    }

    /// Opt-in only. App launch and the background worker never ask permission.
    var badgeEnabled: Bool {
        get { UserDefaults.standard.bool(forKey: Self.badgePreference) }
        set {
            UserDefaults.standard.set(newValue, forKey: Self.badgePreference)
            if !newValue { clearBadge() }
        }
    }

    /// Arm a silent reset before showing anything. It survives a process kill
    /// and never needs the app to be woken a second time for cleanup.
    private func showBadge(_ generation: UInt64) {
        guard badgeEnabled else { return }
        let content = UNMutableNotificationContent()
        content.badge = 0
        let trigger = UNTimeIntervalNotificationTrigger(
            timeInterval: Double(Self.budgetSeconds + 5), repeats: false)
        let request = UNNotificationRequest(
            identifier: Self.badgePreference, content: content, trigger: trigger)
        let center = UNUserNotificationCenter.current()
        center.add(request) { [weak self] error in
            guard let self, error == nil else { return }
            self.lock.withLock {
                guard self.running?.generation == generation, self.badgeEnabled else { return }
                center.setBadgeCount(1)
            }
        }
    }

    private func clearBadge() {
        let center = UNUserNotificationCenter.current()
        center.setBadgeCount(0) { [weak self] error in
            guard let self, error == nil else { return }
            self.lock.withLock {
                guard self.running == nil else { return }
                center.removePendingNotificationRequests(withIdentifiers: [Self.badgePreference])
            }
        }
    }

    /// Register on every launch before didFinishLaunching returns.
    func register() {
        if badgeEnabled { clearBadge() }
        let registered = BGTaskScheduler.shared.register(
            forTaskWithIdentifier: Self.taskID, using: .main
        ) { [weak self] task in
            guard let self else {
                task.setTaskCompleted(success: false)
                return
            }
            self.launch(task)
        }
        if !registered { NSLog("EVX background task registration failed") }
    }

    func enterBackground(completion: @escaping () -> Void) {
        node.evxSetForeground(active: false)
        queue.async {
            defer { DispatchQueue.main.async { completion() } }
            guard self.node.state() == .serving else { return }
            self.schedule(self.node.evxNextWakeMs())
        }
    }

    func cancelBackground() {
        if let generation = lock.withLock({ running?.generation }) {
            finish(generation, success: false, revoke: true)
        }
    }

    /// A request with the same identifier replaces the outstanding request.
    /// No eligible jobs means no polling and no future background launches.
    private func schedule(_ delayMs: UInt64?) {
        guard let delayMs else {
            BGTaskScheduler.shared.cancel(taskRequestWithIdentifier: Self.taskID)
            return
        }
        let request = BGProcessingTaskRequest(identifier: Self.taskID)
        request.requiresNetworkConnectivity = true
        request.earliestBeginDate = Date(timeIntervalSinceNow: Double(delayMs) / 1000)
        do {
            try BGTaskScheduler.shared.submit(request)
        } catch {
            NSLog("EVX background task submission failed: %@", error.localizedDescription)
        }
    }

    private func launch(_ task: BGTask) {
        let deadline = DispatchTime.now() + .seconds(Self.budgetSeconds)
        let generation = lock.withLock { () -> UInt64 in
            guard running == nil else { return 0 }
            let generation = node.beginEvxBackground()
            if generation != 0 { running = (task, generation) }
            return generation
        }
        guard generation != 0 else {
            task.setTaskCompleted(success: false)
            return
        }
        task.expirationHandler = { [weak self] in
            self?.finish(generation, success: false, revoke: true)
        }
        showBadge(generation)
        queue.async {
            // Re-arm before boot so a cold-start failure, suspension or expired
            // allowance doesn't silently discard all future schedules.
            self.schedule(Self.retryMs)
            guard self.isRunning(generation) else { return }
            do {
                let dataDir = FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask)[0].path
                try self.start(dataDir: dataDir, target: "dashboard.epix")
            } catch {
                self.finish(generation, success: false, revoke: true)
                return
            }

            let now = DispatchTime.now()
            guard now < deadline, self.isRunning(generation) else {
                self.finish(generation, success: false, revoke: true)
                return
            }
            // Network availability alone isn't a peer connection. Rust waits
            // for peers and finishes the admitted work before returning.
            let remainingMs = (deadline.uptimeNanoseconds - now.uptimeNanoseconds) / 1_000_000
            let success = self.node.runEvxBackground(generation: generation, timeoutMs: remainingMs)
            guard self.isRunning(generation) else { return }
            let delay = self.node.evxNextWakeMs()
            self.schedule(success ? delay : delay.map { max($0, Self.retryMs) })
            self.finish(generation, success: success)
        }
    }

    private func isRunning(_ generation: UInt64) -> Bool {
        lock.withLock { running?.generation == generation }
    }

    /// Expiration can race boot, the FFI call, or foregrounding. Revoke the
    /// exact generation immediately without waiting behind the work queue.
    private func finish(_ generation: UInt64, success: Bool, revoke: Bool = false) {
        let task = lock.withLock { () -> BGTask? in
            guard running?.generation == generation else { return nil }
            defer { running = nil }
            return running?.task
        }
        guard let task else { return }
        if revoke { node.cancelEvxBackground(generation: generation) }
        if badgeEnabled { clearBadge() }
        task.expirationHandler = nil
        task.setTaskCompleted(success: success)
    }
}
