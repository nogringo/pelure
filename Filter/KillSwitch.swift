import Foundation
import Network

/// State shared by the two providers, which run in the same process.
final class KillSwitch: @unchecked Sendable {
    static let shared = KillSwitch()

    let proxy = ProxyStatusClient { NSXPCConnection(machServiceName: ProxyStatus.machServiceName) }
    private let identities = ProcessIdentityCache()
    private let lock = NSLock()
    private var policy = (source: Data(), value: RoutingPolicy())
    private var readConfiguration: () -> [String: Any]? = { nil }

    func followPolicy(in configuration: @escaping () -> [String: Any]?) {
        lock.withLock { readConfiguration = configuration }
    }

    /// Nil when the connection may be direct.
    func circuit(auditToken: Data?, signingIdentifier: String? = nil, name: String?, endpoint: Network.NWEndpoint?) -> String? {
        if let endpoint, endpoint.isLocal, endpoint.hostAndPort?.port != 53 { return nil }
        let process = auditToken.flatMap { identities[$0] }
        switch currentPolicy().route(signingIdentifier: signingIdentifier ?? process?.signingIdentifier ?? "", process: process) {
        case .direct: return nil
        case let .tor(circuit): return circuit
        case let .systemService(circuit): return AppleNetwork.contains(name: name, endpoint: endpoint) ? nil : circuit
        }
    }

    private func currentPolicy() -> RoutingPolicy {
        let configuration = lock.withLock { readConfiguration }()
        guard let source = configuration?[RoutingPolicy.configurationKey] as? Data else { return lock.withLock { policy.value } }
        return lock.withLock {
            if policy.source != source { policy = (source, RoutingPolicy.decode(configuration) ?? policy.value) }
            return policy.value
        }
    }
}
