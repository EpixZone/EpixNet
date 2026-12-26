#!/usr/bin/env python3
"""Compile production foreground, sync, mail and EVX scheduling with queued Swift platform doubles.

Requires swiftc. This executes lifecycle ordering without UIKit, a native node,
network access, or an iOS simulator. Queued work is drained explicitly so both
orders of first activation and node readiness are deterministic.
"""
import pathlib
import plistlib
import subprocess
import tempfile

root = pathlib.Path(__file__).resolve().parents[1]
source = (root / "EpixBrowser/AppDelegate.swift").read_text()
lifecycle = (root / "EpixBrowser/NodeLifecycle.swift").read_text()
ios = root.parents[1] / "ios"
info = plistlib.loads((ios / "EpixNet/Info.plist").read_bytes())
assert "processing" in info["UIBackgroundModes"]
assert "zone.epix.EpixNet.evx" in info["BGTaskSchedulerPermittedIdentifiers"]
assert "NodeLifecycle.swift in Sources" in (ios / "EpixNet.xcodeproj/project.pbxproj").read_text()


def method(name):
    starts = [source.find("    " + prefix + name + "(") for prefix in ("func ", "private func ")]
    matches = [index for index in starts if index >= 0]
    assert matches, name
    start = min(matches)
    end = source.index("\n    }", start) + len("\n    }")
    return source[start:end].replace("private func", "func", 1)


swift = r'''
import Foundation

final class DispatchQueue {
    enum QoS { case utility, userInitiated }
    static let main = DispatchQueue("main")
    static let utility = DispatchQueue("utility")
    static let userInitiated = DispatchQueue("userInitiated")
    static var current = "main"
    let lane: String
    var jobs: [() -> Void] = []
    init(_ lane: String) { self.lane = lane }
    convenience init(label: String, qos: QoS) { self.init("userInitiated") }
    static func global(qos: QoS) -> DispatchQueue {
        qos == .utility ? utility : userInitiated
    }
    func async(_ body: @escaping () -> Void) { jobs.append(body) }
    func drain() {
        while !jobs.isEmpty {
            Self.current = lane
            jobs.removeFirst()()
            Self.current = "main"
        }
    }
}
''' + (root / "tests/EVXTestScheduler.swift").read_text() + r'''
final class UserDefaults {
    static let standard = UserDefaults()
    var flags: [String: Bool] = [:]
    func bool(forKey key: String) -> Bool { flags[key] ?? false }
    func set(_ value: Bool, forKey key: String) { flags[key] = value }
}
enum Sound { case `default` }
enum Permission { case alert, sound }
enum UNAuthorizationStatus { case authorized, provisional, ephemeral, denied }
enum AlertSetting { case enabled, disabled }
struct NotificationSettings {
    var authorizationStatus = UNAuthorizationStatus.authorized
    var alertSetting = AlertSetting.enabled
    var notificationCenterSetting = AlertSetting.enabled
}
final class UNMutableNotificationContent {
    var badge: Int?
    var title = "", body = ""
    var sound: Sound?
}
struct UNTimeIntervalNotificationTrigger { let timeInterval: Double, repeats: Bool }
struct UNNotificationRequest {
    let identifier: String, content: UNMutableNotificationContent, trigger: UNTimeIntervalNotificationTrigger?
}
final class UNUserNotificationCenter {
    static let instance = UNUserNotificationCenter()
    static func current() -> UNUserNotificationCenter { instance }
    var changes: [Int] = []
    var reset: UNNotificationRequest?
    var onAdd: ((Error?) -> Void)?
    var alerts: [UNNotificationRequest] = []
    var onAlert: ((Error?) -> Void)?
    var prompts = 0
    var settings = NotificationSettings()
    func getNotificationSettings(_ completion: (NotificationSettings) -> Void) { completion(settings) }
    func requestAuthorization(options: [Permission], completion: @escaping (Bool, Error?) -> Void) {
        precondition(DispatchQueue.current == "main" && UIApplication.shared.applicationState == .active)
        precondition(options == [.alert, .sound])
        prompts += 1
        completion(false, nil)
    }
    func add(_ request: UNNotificationRequest, completion: @escaping (Error?) -> Void) {
        if request.trigger == nil {
            alerts.append(request)
            onAlert = completion
            return
        }
        reset = request
        onAdd = completion
    }
    func setBadgeCount(_ count: Int, completion: ((Error?) -> Void)? = nil) {
        changes.append(count)
        completion?(nil)
    }
    func removePendingNotificationRequests(withIdentifiers ids: [String]) {
        if let reset, ids.contains(reset.identifier) { self.reset = nil }
    }
}
struct UIColor { static let systemRed = Self() }
struct UIImage { let systemName: String }
final class UIButton {
    enum State { case normal }
    var symbol: String?
    var tintColor: UIColor?
    var accessibilityValue: String?
    func setImage(_ image: UIImage, for state: State) { symbol = image.systemName }
}
enum UIBackgroundTaskIdentifier { case invalid, active }
final class UIApplication {
    var expiration: (() -> Void)?
    var ended = 0
    func beginBackgroundTask(withName: String, expirationHandler: @escaping () -> Void) -> UIBackgroundTaskIdentifier {
        expiration = expirationHandler
        return .active
    }
    func endBackgroundTask(_ token: UIBackgroundTaskIdentifier) {
        precondition(DispatchQueue.current == "main" && token == .active)
        ended += 1
        expiration = nil
    }
    enum State { case active, inactive, background }
    static let shared = UIApplication()
    var applicationState = State.inactive
}
final class View {
    var removed = false
    func viewWithTag(_ tag: Int) -> View? { self }
    func removeFromSuperview() { removed = true }
}
enum AlertStyle { case alert, `default` }
struct UIAlertAction { let title: String, style: AlertStyle }
struct UIAlertController {
    let title: String, message: String, preferredStyle: AlertStyle
    func addAction(_ action: UIAlertAction) {}
}
final class Window { let rootViewController: Controller? = Controller() }
final class Controller {
    let view = View()
    var presentedViewController: UIAlertController?
    func present(_ alert: UIAlertController, animated: Bool) { presentedViewController = alert }
}
final class Label { var text: String? }
// The extracted boot method may prepare storage. These doubles never write.
final class FileManager {
    enum Directory { case applicationSupportDirectory }
    enum Domain { case userDomainMask }
    static let `default` = FileManager()
    func urls(for directory: Directory, in domain: Domain) -> [URL] {
        [URL(fileURLWithPath: "/unused-foreground-fixture")]
    }
    func createDirectory(atPath: String, withIntermediateDirectories: Bool) throws {}
}
final class Bundle {
    static let main = Bundle()
    func object(forInfoDictionaryKey key: String) -> Any? { nil }
}
struct NodeConfig {
    let dataDir: String, target: String, uiAddr: String, torMode: String, version: String
}
enum NodeState { case idle, starting, serving, failed }
struct BootFailure: Error {}
struct MobileWakeResult {
    let success: Bool, newMail: Bool, newActivity: Bool, nextSyncMs: UInt64?, notificationToken: UInt64
}
final class EpixNode {
    var foreground = false
    var generation: UInt64 = 0
    var runs: [UInt64] = [], cancellations: [UInt64] = []
    var nextWake: UInt64? = nil
    var successful = true
    var newMail = false
    var newActivity = false
    var notificationsEnabled = false
    var nextSync: UInt64?
    var notificationToken: UInt64 = 0
    var acknowledged: [UInt64] = []
    func acknowledgeMobileNotifications(token: UInt64) {
        precondition(DispatchQueue.current == "userInitiated", "notification acknowledgement belongs on the IO queue")
        acknowledged.append(token)
    }
    func mobileNotificationsEnabled() -> Bool { notificationsEnabled }
    var onStart: (() -> Void)?
    var onRun: (() -> Void)?
    func evxSetForeground(active: Bool) { foreground = active }
    func beginEvxBackground() -> UInt64 {
        guard !foreground else { return 0 }
        generation += 1
        return generation
    }
    func runMobileBackground(generation: UInt64, timeoutMs: UInt64) -> MobileWakeResult {
        precondition(DispatchQueue.current != "main")
        precondition(lifecycle == .serving && generation == self.generation && !foreground)
        precondition((1...90_000).contains(timeoutMs))
        runs.append(generation)
        onRun?()
        return MobileWakeResult(success: successful, newMail: newMail, newActivity: newActivity, nextSyncMs: nextSync, notificationToken: notificationToken)
    }
    func cancelEvxBackground(generation: UInt64) { cancellations.append(generation) }
    func evxNextWakeMs() -> UInt64? { nextWake }

    var lifecycle = NodeState.idle
    var wakes = 0, boots = 0, reads = 0
    var failStart = false
    func state() -> NodeState { reads += 1; return lifecycle }
    func networkChanged() {
        precondition(DispatchQueue.current == "utility", "wake must leave the UI thread")
        precondition(lifecycle == .serving)
        wakes += 1
    }
    func start(config: NodeConfig) throws {
        precondition(DispatchQueue.current == "userInitiated")
        precondition(config.torMode.isEmpty, "the node must resolve saved routing and its private default")
        boots += 1
        onStart?()
        if failStart { lifecycle = .failed; throw BootFailure() }
        lifecycle = .serving
    }
    func lastError() -> String? { "failed" }
    func uiUrl() -> String? { "http://127.0.0.1:42222/dashboard.epix/" }
    func torSocksPort() -> UInt16? { 42322 }
    func browserProxy() -> String? { "proxy" }
}
''' + lifecycle.replace("import BackgroundTasks", "").replace("import UserNotifications", "") + r'''
final class Shell {
    let node = EpixNode()
    lazy var lifecycle = NodeLifecycle(node: node)
    static let torBoot = UIColor(), torRouted = UIColor()
    let statusButton: UIButton? = UIButton()
    var window: Window?
    var browserStarts = 0
    func startBrowser() { browserStarts += 1; window = Window(); bootNode(target: bootTarget) }
    var walletVC: Controller? = Controller()
    var bootTarget = "dashboard.epix"
    var startupCompleted = 0
    var nodeBase = "http://127.0.0.1:42222"
    var nativeSocksPort: UInt16?
    static func trustedNodeBase(_ url: String?) -> String? { url == nil ? nil : "http://127.0.0.1:42222" }
    var browserProxy: String?
    var nodePageRequested = false
    var splashStatus: Label? = Label()
    var splashDetail: Label? = Label()
    var loaded = 0
    func stopStartupPolling() {}
    func startStartupPolling() {}
    func setStartupProgress(title: String, detail: String, completed: Int, total: Int) {}
    func writeBrowserSettings() {}
    func stageWalletUi(dataDir: String) {}
    func applyClearnetRouting() {}
    func load(display: String) { loaded += 1 }
    func showError(_ message: String) {}
'''
swift += "\n".join(method(name) for name in (
    "showNodeStatus", "requestNextWake", "applicationWillEnterForeground", "applicationDidBecomeActive", "wakeNodeForForeground", "offerNotificationPermission", "bootNode"))
swift += r'''
}
var checks = 0
func check(_ condition: Bool, _ message: String) {
    checks += 1
    precondition(condition, message)
}
func completeBoot(_ shell: Shell) {
    shell.lifecycle.queue.drain()
    DispatchQueue.main.drain()
    DispatchQueue.utility.drain()
}
let application = UIApplication.shared
application.applicationState = .active
let warm = Shell()
warm.node.lifecycle = .serving
warm.applicationDidBecomeActive(application)
check(warm.node.reads == 0 && warm.node.wakes == 0, "activation must enqueue FFI work")
DispatchQueue.utility.drain()
check(warm.node.wakes == 1 && warm.node.boots == 0, "same-network foreground wakes without boot")
check(warm.walletVC!.view.removed, "activation still removes the wallet privacy cover")
warm.applicationDidBecomeActive(application)
DispatchQueue.utility.drain()
check(warm.node.wakes == 2, "a later active callback also wakes")
for state in [NodeState.idle, .starting, .failed] {
    let shell = Shell()
    shell.node.lifecycle = state
    shell.applicationDidBecomeActive(application)
    DispatchQueue.utility.drain()
    check(shell.node.wakes == 0 && shell.node.boots == 0, "inactive node state must not wake or boot")
}
let cold = Shell()
cold.bootNode(target: "dashboard.epix")
check(cold.statusButton?.symbol == "hourglass", "node startup icon")
cold.applicationDidBecomeActive(application)
DispatchQueue.utility.drain()
check(cold.node.wakes == 0, "activation before startup cannot wake yet")
completeBoot(cold)
check(cold.statusButton?.symbol == "network" && cold.statusButton?.accessibilityValue == "Node running",
      "ready node has an accessible status icon")
check(cold.node.wakes == 1 && cold.loaded == 1, "successful foreground boot retains the early wake")
for state in [UIApplication.State.inactive, .background] {
    application.applicationState = state
    let shell = Shell()
    shell.bootNode(target: "dashboard.epix")
    completeBoot(shell)
    check(shell.node.wakes == 0, "boot while not active waits for activation")
    application.applicationState = .active
    shell.applicationDidBecomeActive(application)
    DispatchQueue.utility.drain()
    check(shell.node.wakes == 1, "activation after node readiness wakes")
}
let failed = Shell()
failed.node.failStart = true
failed.bootNode(target: "dashboard.epix")
completeBoot(failed)
check(failed.statusButton?.accessibilityValue == "Node unavailable", "failed boot clears running status")
check(failed.node.wakes == 0, "failed startup cannot wake")
failed.node.failStart = false
failed.bootNode(target: "dashboard.epix")
completeBoot(failed)
check(failed.node.wakes == 1 && failed.node.boots == 2, "successful explicit retry retains foreground wake")
check(warm.node.foreground, "a foreground app enables EVX")
let scheduler = BGTaskScheduler.shared
warm.node.nextWake = 120_000
warm.requestNextWake(application)
check(!warm.node.foreground, "backgrounding immediately disables foreground admission")
warm.lifecycle.queue.drain()
func dueIn(_ seconds: Double) -> Bool {
    guard let date = scheduler.pending?.earliestBeginDate else { return false }
    return abs(date.timeIntervalSinceNow - seconds) < 2
}
check(dueIn(120), "wake delay comes from the node in milliseconds")
DispatchQueue.main.drain()
check(application.ended == 1, "release the registration allowance after submission")
warm.node.nextWake = nil
warm.requestNextWake(application)
application.expiration!()
warm.lifecycle.queue.drain()
DispatchQueue.main.drain()
check(application.ended == 2, "an expired registration allowance is never released twice")
check(scheduler.pending == nil, "no eligible jobs cancels any outstanding request")

application.applicationState = .background
let headless = Shell()
headless.lifecycle.register()
headless.node.nextWake = 60_000
let task = BGTask()
scheduler.launch!(task)
let duplicate = BGTask()
scheduler.launch!(duplicate)
check(duplicate.results == [false], "overlapping deliveries are rejected")
check(headless.node.boots == 0 && task.results.isEmpty, "launch never blocks the main thread")
headless.node.onRun = {
    check(dueIn(900) && task.results.isEmpty, "arm a retry before asking Rust to run due jobs")
}
headless.lifecycle.queue.drain()
check(headless.node.boots == 1 && headless.node.runs == [1], "headless launch boots then runs once")
check(headless.loaded == 0 && headless.browserStarts == 0, "headless wake never loads a page")
check(task.results == [true] && task.expirationHandler == nil && dueIn(60),
      "completion installs the next eligible wake and releases the OS task")
headless.node.onRun = nil
headless.node.successful = false
headless.node.nextWake = 0
let offline = BGTask()
scheduler.launch!(offline)
headless.lifecycle.queue.drain()
check(headless.node.boots == 1 && headless.node.runs == [1, 2], "warm wake reuses the node")
check(offline.results == [false] && dueIn(900), "peer timeout backs off instead of spinning")
let interrupted = BGTask()
scheduler.launch!(interrupted)
let expire = interrupted.expirationHandler!
headless.node.onRun = { expire() }
headless.lifecycle.queue.drain()
check(interrupted.results == [false] && headless.node.cancellations == [3],
      "expiry while running revokes only the active generation and completes once")
let next = BGTask()
scheduler.launch!(next)
headless.node.successful = true
headless.node.nextWake = nil
headless.node.onRun = { expire() }
headless.lifecycle.queue.drain()
check(next.results == [true] && headless.node.cancellations == [3] && scheduler.pending == nil,
      "stale expiry cannot revoke a later task or leave an idle poll")

let duringBoot = Shell()
duringBoot.lifecycle.register()
let expiring = BGTask()
scheduler.launch!(expiring)
duringBoot.node.onStart = { expiring.expirationHandler!() }
duringBoot.lifecycle.queue.drain()
check(expiring.results == [false] && duringBoot.node.runs.isEmpty && dueIn(900),
      "expiry during cold startup prevents admission and keeps a retry")
let failedWake = Shell()
failedWake.lifecycle.register()
failedWake.node.failStart = true
let bootError = BGTask()
scheduler.launch!(bootError)
failedWake.lifecycle.queue.drain()
check(bootError.results == [false] && failedWake.node.runs.isEmpty &&
      failedWake.node.cancellations == [1] && dueIn(900), "boot failure revokes and retries")
let returning = BGTask()
headless.lifecycle.register()
scheduler.launch!(returning)
application.applicationState = .active
headless.applicationWillEnterForeground(application)
headless.applicationDidBecomeActive(application)
completeBoot(headless)
check(returning.results == [false] && headless.node.cancellations == [3, 5],
      "foregrounding revokes a queued wake before it can run")
check(headless.node.boots == 1 && headless.node.foreground && headless.loaded == 1,
      "the browser adopts the headless node without a second boot")
let center = UNUserNotificationCenter.current()
check(center.changes.isEmpty && center.reset == nil && center.alerts.isEmpty && center.prompts == 0,
      "no notifications or permission prompts without opt-in")
let mail = Shell()
mail.lifecycle.register()
mail.node.notificationsEnabled = true
mail.node.newMail = true
mail.node.notificationToken = 12
mail.node.successful = false
mail.node.nextWake = 0
mail.node.nextSync = 120_000
application.applicationState = .background
let received = BGTask()
scheduler.launch!(received)
mail.lifecycle.queue.drain()
check(center.alerts.count == 1 && center.prompts == 0 && received.results.isEmpty && dueIn(120) &&
      mail.node.acknowledged.isEmpty, "an EVX retry cannot postpone sync or acknowledge pending mail")
let message = center.alerts[0]
check(message.identifier == "newMail" && message.content.title == "New mail" &&
      message.content.body == "Open EpixNet to check your inbox." && message.content.badge == nil,
      "generic notification contains no mail metadata or badge override")
mail.node.notificationToken = 13
center.onAlert!(nil)
check(mail.node.acknowledged.isEmpty && received.results.isEmpty, "await the actual acknowledgement before release")
mail.lifecycle.queue.drain()
check(received.results == [false] && mail.node.acknowledged == [12],
      "acknowledge only the posted batch and preserve an independent EVX retry")
mail.node.successful = true
mail.node.nextSync = 0
let blocked = BGTask()
center.settings.authorizationStatus = .denied
scheduler.launch!(blocked)
mail.lifecycle.queue.drain()
check(center.alerts.count == 1 && blocked.results == [true] && mail.node.acknowledged == [12] && dueIn(60),
      "denied permission leaves mail pending and an overdue sync never busy-loops")
center.settings.authorizationStatus = .authorized
center.settings.alertSetting = .disabled
center.settings.notificationCenterSetting = .disabled
let suppressed = BGTask()
scheduler.launch!(suppressed)
mail.lifecycle.queue.drain()
check(suppressed.results == [true] && center.alerts.count == 1 && mail.node.acknowledged == [12],
      "badge-only authorization cannot mark mail delivered")
center.settings = NotificationSettings()
let denied = BGTask()
scheduler.launch!(denied)
mail.lifecycle.queue.drain()
center.onAlert!(BootFailure())
mail.lifecycle.queue.drain()
check(denied.results == [true] && mail.node.acknowledged == [12],
      "notification delivery failure leaves mail pending without repeating a completed sync")
let staleNotification = BGTask()
scheduler.launch!(staleNotification)
mail.lifecycle.queue.drain()
staleNotification.expirationHandler!()
center.onAlert!(nil)
mail.lifecycle.queue.drain()
check(mail.node.acknowledged == [12] && staleNotification.results == [false],
      "late notification callback cannot acknowledge an expired batch")
let expiredMail = BGTask()
mail.node.onRun = { expiredMail.expirationHandler!() }
scheduler.launch!(expiredMail)
mail.lifecycle.queue.drain()
check(center.alerts.count == 3 && expiredMail.results == [false], "expired wake cannot send new mail")
mail.offerNotificationPermission()
DispatchQueue.main.drain()
check(center.prompts == 0, "headless wake cannot request permission")
application.applicationState = .active
mail.window = Window()
mail.offerNotificationPermission()
mail.offerNotificationPermission()
DispatchQueue.main.drain()
check(center.prompts == 1 && mail.window?.rootViewController?.presentedViewController?.title == "Notifications are off",
      "foreground opt-in asks once and explains denied permission")
mail.window?.rootViewController?.presentedViewController = nil
mail.offerNotificationPermission()
DispatchQueue.main.drain()
check(center.prompts == 1, "declined notification permission is remembered")
let activity = Shell()
activity.lifecycle.register()
activity.node.newActivity = true
activity.node.notificationToken = 21
let firstActivity = BGTask()
scheduler.launch!(firstActivity)
activity.lifecycle.queue.drain()
check(center.alerts.count == 4 && center.alerts.last?.content.title == "New xite activity" &&
      center.alerts.last?.content.body == "Open EpixNet to see what’s new." && activity.node.acknowledged.isEmpty,
      "xite activity presents a single generic notification")
center.onAlert!(nil)
activity.lifecycle.queue.drain()
check(firstActivity.results == [true] && activity.node.acknowledged == [21], "activity delivery acknowledges its token")
activity.node.newMail = true
activity.node.notificationToken = 22
let together = BGTask()
scheduler.launch!(together)
activity.lifecycle.queue.drain()
check(center.alerts.count == 5 && center.alerts.last?.content.title == "New mail and xite activity" &&
      center.alerts.last?.content.body == "Open EpixNet to see what’s new.",
      "one combined notification covers both changes without exposing mail or xite details")
center.onAlert!(nil)
activity.lifecycle.queue.drain()
check(together.results == [true] && activity.node.acknowledged == [21, 22], "combined delivery acknowledges one token")
let optedIn = Shell()
optedIn.lifecycle.register()
optedIn.lifecycle.badgeEnabled = true
let badged = BGTask()
scheduler.launch!(badged)
check(center.changes.isEmpty && center.reset?.content.badge == 0 &&
      center.reset?.trigger?.timeInterval == 95 && center.reset?.trigger?.repeats == false,
      "arm a silent, one-shot cleanup before showing a badge")
center.onAdd!(nil)
check(center.changes == [1], "authorized wake shows the app icon badge")
optedIn.lifecycle.queue.drain()
check(center.changes == [1, 0] && center.reset == nil, "successful wake clears the badge and cleanup")
let stale = BGTask()
scheduler.launch!(stale)
stale.expirationHandler!()
center.onAdd!(nil)
check(center.changes == [1, 0, 0], "late permission callback cannot show a badge after expiry")
let noCleanup = BGTask()
scheduler.launch!(noCleanup)
center.onAdd!(BootFailure())
check(center.changes.last == 0, "failed reset scheduling cannot strand an active badge")
optedIn.lifecycle.queue.drain()
print("\(checks) iOS foreground, sync, mail and EVX background checks passed")
'''
with tempfile.TemporaryDirectory(prefix="epix-ios-foreground-") as directory:
    path = pathlib.Path(directory)
    (path / "main.swift").write_text(swift)
    subprocess.run(["swiftc", "-module-cache-path", str(path / "cache"),
                    str(path / "main.swift"), "-o", str(path / "regressions")], check=True)
    raise SystemExit(subprocess.run([str(path / "regressions")]).returncode)
