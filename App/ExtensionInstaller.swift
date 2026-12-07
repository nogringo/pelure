import Foundation
import SystemExtensions

@MainActor
final class ExtensionInstaller: NSObject, @preconcurrency OSSystemExtensionRequestDelegate {
    static let proxy = "\(Bundle.main.bundleIdentifier!).extension"
    static let filter = "\(Bundle.main.bundleIdentifier!).filter"

    private var continuations: [String: CheckedContinuation<Void, Error>] = [:]
    private var onNeedsApproval: () -> Void = {}

    func activateAll(onNeedsApproval: @escaping () -> Void) async throws {
        self.onNeedsApproval = onNeedsApproval
        async let proxy: Void = activate(Self.proxy)
        async let filter: Void = activate(Self.filter)
        _ = try await (proxy, filter)
    }

    private func activate(_ identifier: String) async throws {
        try await withCheckedThrowingContinuation { continuation in
            continuations.updateValue(continuation, forKey: identifier)?.resume(throwing: CancellationError())
            let request = OSSystemExtensionRequest.activationRequest(
                forExtensionWithIdentifier: identifier, queue: .main)
            request.delegate = self
            OSSystemExtensionManager.shared.submitRequest(request)
        }
    }

    func requestNeedsUserApproval(_ request: OSSystemExtensionRequest) { onNeedsApproval() }

    func request(
        _ request: OSSystemExtensionRequest, actionForReplacingExtension existing: OSSystemExtensionProperties,
        withExtension ext: OSSystemExtensionProperties
    ) -> OSSystemExtensionRequest.ReplacementAction { .replace }

    func request(_ request: OSSystemExtensionRequest, didFinishWithResult result: OSSystemExtensionRequest.Result) {
        let continuation = continuations.removeValue(forKey: request.identifier)
        if result == .completed { continuation?.resume() } else { continuation?.resume(throwing: RestartRequired()) }
    }

    func request(_ request: OSSystemExtensionRequest, didFailWithError error: Error) {
        continuations.removeValue(forKey: request.identifier)?.resume(throwing: error)
    }

    struct RestartRequired: LocalizedError {
        var errorDescription: String? { String(localized: "Restart your Mac to finish installing the extension.") }
    }
}
