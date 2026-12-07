import Network
import NetworkExtension
import OSLog

private let log = Logger(subsystem: "org.pelure.app", category: "filter")

/// Kill switch. Lets the apps that must use Tor reach the Internet only while the Tor extension, a separate
/// process, confirms that it is routing them.
final class FilterProvider: NEFilterDataProvider {
    private let identities = ProcessIdentityCache()
    private let proxy = ProxyStatusClient { NSXPCConnection(machServiceName: ProxyStatus.machServiceName) }
    private let lock = NSLock()
    private var policy = (source: Data(), value: RoutingPolicy())

    override func startFilter(completionHandler: @escaping (Error?) -> Void) {
        let everything = NENetworkRule(
            remoteNetworkEndpoint: nil, remotePrefix: 0, localNetworkEndpoint: nil, localPrefix: 0,
            protocol: .any, direction: .outbound)
        let settings = NEFilterSettings(
            rules: [NEFilterRule(networkRule: everything, action: .filterData)], defaultAction: .allow)
        apply(settings, completionHandler: completionHandler)
    }

    override func stopFilter(with reason: NEProviderStopReason, completionHandler: @escaping () -> Void) {
        completionHandler()
    }

    override func handleNewFlow(_ flow: NEFilterFlow) -> NEFilterNewFlowVerdict {
        let socket = flow as? NEFilterSocketFlow
        if socket?.remoteFlowEndpoint?.isRoutingProbe == true { return .allow() }
        guard let circuit = circuit(for: flow, socket), !staysOnLocalNetwork(socket) else { return .allow() }
        // The proxy never sees anything else, such as pings.
        if let socket, ![IPPROTO_TCP, IPPROTO_UDP].contains(socket.socketProtocol) { return .drop() }
        Task {
            let routing = await proxy.isRouting()
            // The flow only counts as paused once this method has returned.
            try? await Task.sleep(for: .milliseconds(5))
            if !routing { log.notice("blocked a connection from \(circuit, privacy: .public)") }
            resumeFlow(flow, with: routing ? NEFilterNewFlowVerdict.allow() : .drop())
        }
        return .pause()
    }

    /// Nil when the flow may connect directly.
    private func circuit(for flow: NEFilterFlow, _ socket: NEFilterSocketFlow?) -> String? {
        let process = flow.sourceAppAuditToken.flatMap { identities[$0] }
        switch currentPolicy().route(signingIdentifier: process?.signingIdentifier ?? "", process: process) {
        case .direct: return nil
        case let .tor(circuit): return circuit
        case let .systemService(circuit):
            return AppleNetwork.contains(name: socket?.remoteHostname, endpoint: socket?.remoteFlowEndpoint) ? nil : circuit
        }
    }

    private func currentPolicy() -> RoutingPolicy {
        let configuration = filterConfiguration.vendorConfiguration
        guard let source = configuration?[RoutingPolicy.configurationKey] as? Data else { return lock.withLock { policy.value } }
        return lock.withLock {
            if policy.source != source { policy = (source, RoutingPolicy.decode(configuration) ?? policy.value) }
            return policy.value
        }
    }

    private func staysOnLocalNetwork(_ socket: NEFilterSocketFlow?) -> Bool {
        guard let endpoint = socket?.remoteFlowEndpoint else { return false }
        return endpoint.isLocal && endpoint.hostAndPort?.port != 53
    }
}
