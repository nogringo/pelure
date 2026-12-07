import Network
import NetworkExtension

/// Sees the DNS queries that the transparent proxy leaves alone. Any that belongs to a Tor app is
/// still answered through Tor, the rest are forwarded to the resolver they were meant for.
final class DNSProxyProvider: NEDNSProxyProvider, NEAppProxyUDPFlowHandling {
    override func startProxy(options: [String: Any]? = nil) async throws {
        // Undocumented: macOS may nest the provider configuration under this key.
        let nested = options?["VendorData"] as? [String: Any]
        try Router.shared.start(policy: RoutingPolicy.decode(nested ?? options))
    }

    override func stopProxy(with reason: NEProviderStopReason) async {
        Router.shared.stop()
    }

    override func handleNewFlow(_ flow: NEAppProxyFlow) -> Bool {
        guard let flow = flow as? NEAppProxyTCPFlow else { return false }
        let route = Router.shared.dnsRoute(for: flow)
        Task {
            switch route {
            case .direct: await forward(flow)
            case let .tor(circuit), let .systemService(circuit): await flow.answerDNS(circuit: circuit)
            }
        }
        return true
    }

    func handleNewUDPFlow(_ flow: NEAppProxyUDPFlow, initialRemoteFlowEndpoint remoteEndpoint: Network.NWEndpoint) -> Bool {
        let route = Router.shared.dnsRoute(for: flow)
        Task {
            switch route {
            case .direct: await flow.serveDatagrams { await DNSForwarder.exchange($0, with: $1) }
            case let .tor(circuit): await flow.answerDNS(circuit: circuit)
            case let .systemService(circuit):
                await flow.serveDatagrams { query, resolver in
                    if let name = DNSQuestion.name(query), AppleNetwork.contains(name: name) {
                        return await DNSForwarder.exchange(query, with: resolver)
                    }
                    return try? await Tor.answerDNS(app: circuit, query: query)
                }
            }
        }
        return true
    }

    private func forward(_ flow: NEAppProxyTCPFlow) async {
        let connection = NWConnection(to: flow.remoteFlowEndpoint, using: .tcp)
        defer { connection.cancel() }
        guard await connection.connect(), (try? await flow.open(withLocalFlowEndpoint: nil)) != nil else {
            return flow.refuse()
        }
        await withTaskGroup(of: Void.self) { group in
            group.addTask {
                while let data = try? await flow.read(), !data.isEmpty {
                    guard await connection.transmit(data) else { break }
                }
                connection.cancel()
            }
            group.addTask {
                while let data = await connection.receiveChunk() {
                    guard (try? await flow.write(data)) != nil else { break }
                }
                flow.closeReadWithError(nil)
                flow.closeWriteWithError(nil)
            }
        }
    }
}

enum DNSForwarder {
    static func exchange(_ query: Data, with endpoint: Network.NWEndpoint) async -> Data? {
        let connection = NWConnection(to: endpoint, using: .udp)
        defer { connection.cancel() }
        let timeout = Task {
            try await Task.sleep(for: .seconds(5))
            connection.cancel()
        }
        defer { timeout.cancel() }
        guard await connection.connect(), await connection.transmit(query) else { return nil }
        return await withCheckedContinuation { continuation in
            connection.receiveMessage { data, _, _, _ in continuation.resume(returning: data) }
        }
    }
}

private extension NWConnection {
    func connect() async -> Bool {
        await withCheckedContinuation { continuation in
            nonisolated(unsafe) var pending: CheckedContinuation<Bool, Never>? = continuation
            stateUpdateHandler = { [weak self] state in
                switch state {
                case .ready:
                    pending?.resume(returning: true)
                    pending = nil
                case .waiting, .failed:
                    self?.cancel()
                case .cancelled:
                    pending?.resume(returning: false)
                    pending = nil
                default: break
                }
            }
            start(queue: DispatchQueue(label: "dns-forward"))
        }
    }

    func transmit(_ data: Data) async -> Bool {
        await withCheckedContinuation { continuation in
            send(content: data, completion: .contentProcessed { continuation.resume(returning: $0 == nil) })
        }
    }

    func receiveChunk() async -> Data? {
        await withCheckedContinuation { continuation in
            receive(minimumIncompleteLength: 1, maximumLength: 65536) { data, _, _, _ in
                continuation.resume(returning: data.flatMap { $0.isEmpty ? nil : $0 })
            }
        }
    }
}
