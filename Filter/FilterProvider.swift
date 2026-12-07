import Network
import NetworkExtension
import OSLog

private let log = Logger(subsystem: "org.pelure.app", category: "filter")

/// Kill switch. Lets the chosen apps reach the Internet only while the Tor extension, a separate
/// process, confirms that it is routing them.
final class FilterProvider: NEFilterDataProvider {
    private let identities = CodeIdentityCache()
    private let proxy = ProxyStatusClient { NSXPCConnection(machServiceName: ProxyStatus.machServiceName) }
    private let lock = NSLock()
    private var rules: (source: Data, apps: [AppRule]) = (Data(), [])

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
        guard let app = app(for: flow), !staysOnLocalNetwork(flow) else { return .allow() }
        Task {
            let routing = await proxy.isRouting()
            // The flow only counts as paused once this method has returned.
            try? await Task.sleep(for: .milliseconds(5))
            if !routing { log.notice("blocked a connection from \(app.id, privacy: .public)") }
            resumeFlow(flow, with: routing ? NEFilterNewFlowVerdict.allow() : .drop())
        }
        return .pause()
    }

    private func app(for flow: NEFilterFlow) -> AppRule? {
        guard let token = flow.sourceAppAuditToken, let identity = identities[token] else { return nil }
        return apps().first { $0.matches(signingIdentifier: identity.signingIdentifier, codePath: identity.path) }
    }

    private func apps() -> [AppRule] {
        let configuration = filterConfiguration.vendorConfiguration
        guard let source = configuration?["apps"] as? Data else { return lock.withLock { rules.apps } }
        return lock.withLock {
            if rules.source != source { rules = (source, AppRule.decodeList(configuration) ?? rules.apps) }
            return rules.apps
        }
    }

    private func staysOnLocalNetwork(_ flow: NEFilterFlow) -> Bool {
        guard let endpoint = (flow as? NEFilterSocketFlow)?.remoteFlowEndpoint else { return false }
        return endpoint.isLocal && endpoint.hostAndPort?.port != 53
    }
}
