// Deterministic task delivery for platforms without OS processing launches.
// This file is compiled only in the host and simulator test runners.
import Foundation

final class BGTask {
    var expirationHandler: (() -> Void)?
    var results: [Bool] = []
    var onCompletion: ((Bool) -> Void)?
    func setTaskCompleted(success: Bool) {
        results.append(success)
        onCompletion?(success)
    }
}
final class BGProcessingTaskRequest {
    let identifier: String
    var requiresNetworkConnectivity = false
    var earliestBeginDate: Date?
    init(identifier: String) { self.identifier = identifier }
}
final class BGTaskScheduler {
    static let shared = BGTaskScheduler()
    var launch: ((BGTask) -> Void)?
    var pending: BGProcessingTaskRequest?
    func register(forTaskWithIdentifier identifier: String, using queue: DispatchQueue?,
                  launchHandler: @escaping (BGTask) -> Void) -> Bool {
        precondition(identifier == "zone.epix.EpixNet.evx" && queue != nil)
        launch = launchHandler
        return true
    }
    func submit(_ request: BGProcessingTaskRequest) throws {
        precondition(request.identifier == NodeLifecycle.taskID && request.requiresNetworkConnectivity)
        pending = request
    }
    func cancel(taskRequestWithIdentifier identifier: String) {
        precondition(identifier == NodeLifecycle.taskID)
        pending = nil
    }
}
