import UIKit

/// Only task delivery is simulated. The full Swift lifecycle, generated UniFFI,
/// Rust node, EDX connection, guest and durable schedule run in this process.
@main
final class FixtureApp: UIResponder, UIApplicationDelegate {
    var window: UIWindow?
    let lifecycle = NodeLifecycle(node: EpixNode())

    func application(_ application: UIApplication,
                     didFinishLaunchingWithOptions options: [UIApplication.LaunchOptionsKey: Any]?) -> Bool {
        let window = UIWindow(frame: UIScreen.main.bounds)
        window.rootViewController = UIViewController()
        window.makeKeyAndVisible()
        self.window = window
        let scheduler = BGTaskScheduler.shared
        lifecycle.register()
        let task = BGTask()
        task.onCompletion = { success in
            let result: [String: Any] = [
                "success": success,
                "rescheduled": scheduler.pending?.requiresNetworkConnectivity == true
            ]
            let documents = FileManager.default.urls(for: .documentDirectory, in: .userDomainMask)[0]
            do {
                try JSONSerialization.data(withJSONObject: result)
                    .write(to: documents.appendingPathComponent("wake.json"), options: .atomic)
            } catch {
                fatalError("Could not record wake completion: \(error)")
            }
        }
        scheduler.launch!(task)
        return true
    }
}
