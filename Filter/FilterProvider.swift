import Network
import NetworkExtension
import OSLog

let log = Logger(subsystem: "io.github.nogringo.pelure", category: "filter")

/// Kill switch. Lets the apps that must use Tor reach the Internet only while the Tor extension, a separate
/// process, confirms that it is routing them.
final class FilterProvider: NEFilterDataProvider {
    override func startFilter(completionHandler: @escaping (Error?) -> Void) {
        KillSwitch.shared.followPolicy { [weak self] in self?.filterConfiguration.vendorConfiguration }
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
        let endpoint = socket?.remoteFlowEndpoint
        if endpoint?.isRoutingProbe == true { return .allow() }
        guard let circuit = KillSwitch.shared.circuit(
            auditToken: flow.sourceAppAuditToken, name: socket?.remoteHostname, endpoint: endpoint) else { return .allow() }
        // The proxies never see anything else, such as pings.
        if let socket, ![IPPROTO_TCP, IPPROTO_UDP].contains(socket.socketProtocol) { return .drop() }
        Task {
            let routing = await KillSwitch.shared.proxy.isRouting()
            // The flow only counts as paused once this method has returned.
            try? await Task.sleep(for: .milliseconds(5))
            if !routing { log.notice("blocked a connection from \(circuit, privacy: .public)") }
            resumeFlow(flow, with: routing ? NEFilterNewFlowVerdict.allow() : .drop())
        }
        return .pause()
    }
}
