import Network
import NetworkExtension

final class TransparentProxyProvider: NETransparentProxyProvider, NEAppProxyUDPFlowHandling {
    override func startProxy(options: [String: Any]? = nil) async throws {
        let configuration = (protocolConfiguration as? NETunnelProviderProtocol)?.providerConfiguration
        try Router.shared.start(policy: RoutingPolicy.decode(configuration))

        Router.shared.setProxyRunning(true)

        let settings = NETransparentProxyNetworkSettings(tunnelRemoteAddress: "127.0.0.1")
        settings.includedNetworkRules = [
            NENetworkRule(
                remoteNetworkEndpoint: nil, remotePrefix: 0, localNetworkEndpoint: nil, localPrefix: 0,
                protocol: .any, direction: .outbound)
        ]
        do {
            try await setTunnelNetworkSettings(settings)
        } catch {
            Router.shared.setProxyRunning(false)
            Router.shared.stop()
            throw error
        }
    }

    override func stopProxy(with reason: NEProviderStopReason) async {
        Router.shared.setProxyRunning(false)
        Router.shared.stop()
    }

    override func handleAppMessage(_ message: Data) async -> Data? {
        switch try? JSONDecoder().decode(ProviderRequest.self, from: message) {
        case .status: return Router.shared.status()
        case let .setPolicy(policy): Router.shared.setPolicy(policy)
        case let .newCircuit(app): Tor.newCircuit(app: app)
        case nil: break
        }
        return nil
    }

    override func handleNewFlow(_ flow: NEAppProxyFlow) -> Bool {
        Router.shared.connectionReceived()
        let endpoint = (flow as? NEAppProxyTCPFlow)?.remoteFlowEndpoint
        if endpoint?.isRoutingProbe == true {
            flow.refuse()
            return true
        }
        guard let circuit = Router.shared.circuit(for: flow, to: endpoint) else { return false }
        guard let flow = flow as? NEAppProxyTCPFlow else {
            flow.refuse()
            return true
        }
        // macOS offers DNS flows here before the DNS proxy, despite the NENetworkRule documentation.
        if flow.remoteFlowEndpoint.hostAndPort?.port == 53 {
            Task { await flow.answerDNS(circuit: circuit) }
            return true
        }
        guard !flow.remoteFlowEndpoint.isLocal else { return false }
        Task { await relay(flow, app: circuit) }
        return true
    }

    /// Tor carries no UDP other than DNS lookups. Refusing the rest makes browsers fall back from QUIC to TCP.
    func handleNewUDPFlow(_ flow: NEAppProxyUDPFlow, initialRemoteFlowEndpoint remoteEndpoint: Network.NWEndpoint) -> Bool {
        Router.shared.connectionReceived()
        guard let circuit = Router.shared.circuit(for: flow, to: remoteEndpoint) else { return false }
        if remoteEndpoint.hostAndPort?.port == 53 {
            Task { await flow.answerDNS(circuit: circuit) }
            return true
        }
        guard !remoteEndpoint.isLocal else { return false }
        flow.refuse()
        return true
    }

    private func relay(_ flow: NEAppProxyTCPFlow, app: String) async {
        guard let (address, port) = flow.remoteFlowEndpoint.hostAndPort else { return flow.refuse() }
        let name = flow.remoteHostname.map { $0.hasSuffix(".") ? String($0.dropLast()) : $0 }
        let host = name.flatMap { $0.isEmpty ? nil : $0 } ?? address

        let stream: TorStream
        do {
            stream = try await Tor.connect(app: app, host: host, port: port)
            try await flow.open(withLocalFlowEndpoint: nil)
        } catch {
            log.error("\(app, privacy: .public): \(error.localizedDescription, privacy: .public)")
            return flow.refuse()
        }

        await withTaskGroup(of: Void.self) { group in
            group.addTask {
                while let data = try? await flow.read(), !data.isEmpty {
                    guard (try? await stream.write(data)) != nil else { break }
                }
                stream.close()
            }
            group.addTask {
                while let data = try? await stream.read(), !data.isEmpty {
                    guard (try? await flow.write(data)) != nil else { break }
                }
                stream.close()
                flow.closeReadWithError(nil)
                flow.closeWriteWithError(nil)
            }
        }
    }
}

extension NEAppProxyFlow {
    func refuse() {
        let error = NSError(domain: NEAppProxyErrorDomain, code: NEAppProxyFlowError.refused.rawValue)
        closeReadWithError(error)
        closeWriteWithError(error)
    }
}

extension NEAppProxyTCPFlow {
    func read() async throws -> Data {
        try await withCheckedThrowingContinuation { continuation in
            readData { data, error in
                if let error { continuation.resume(throwing: error) } else { continuation.resume(returning: data ?? Data()) }
            }
        }
    }
}
