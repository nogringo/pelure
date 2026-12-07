import Network
import NetworkExtension

/// Refuses connections while the Tor extension is not routing. The filter alone is too late for TCP: macOS sends
/// the first packet before it has the filter's verdict. A connection left alone here goes on to the Tor extension.
final class BackupProxyProvider: NETransparentProxyProvider, NEAppProxyUDPFlowHandling {
    override func startProxy(options: [String: Any]? = nil) async throws {
        let settings = NETransparentProxyNetworkSettings(tunnelRemoteAddress: "127.0.0.1")
        settings.includedNetworkRules = [
            NENetworkRule(
                remoteNetworkEndpoint: nil, remotePrefix: 0, localNetworkEndpoint: nil, localPrefix: 0,
                protocol: .any, direction: .outbound)
        ]
        try await setTunnelNetworkSettings(settings)
    }

    override func stopProxy(with reason: NEProviderStopReason) async {}

    /// Tells the app whether the kill switch is open.
    override func handleAppMessage(_ message: Data) async -> Data? {
        let open = await KillSwitch.shared.proxy.isRouting()
        return try? JSONEncoder().encode(open)
    }

    override func handleNewFlow(_ flow: NEAppProxyFlow) -> Bool {
        refuseUnlessRouting(flow, to: (flow as? NEAppProxyTCPFlow)?.remoteFlowEndpoint)
    }

    func handleNewUDPFlow(_ flow: NEAppProxyUDPFlow, initialRemoteFlowEndpoint remoteEndpoint: Network.NWEndpoint) -> Bool {
        refuseUnlessRouting(flow, to: remoteEndpoint)
    }

    private func refuseUnlessRouting(_ flow: NEAppProxyFlow, to endpoint: Network.NWEndpoint?) -> Bool {
        if endpoint?.isRoutingProbe == true { return false }
        guard let circuit = KillSwitch.shared.circuit(
            auditToken: flow.metaData.sourceAppAuditToken, signingIdentifier: flow.metaData.sourceAppSigningIdentifier,
            name: flow.remoteHostname, endpoint: endpoint) else { return false }
        if KillSwitch.shared.proxy.waitForIsRouting() { return false }
        log.notice("refused a connection from \(circuit, privacy: .public)")
        flow.refuse()
        return true
    }
}
