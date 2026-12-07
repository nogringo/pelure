import Foundation
import Network
import NetworkExtension
import OSLog

let log = Logger(subsystem: "io.github.nogringo.pelure", category: "extension")

/// State shared by the two providers, which run in the same process.
final class Router: @unchecked Sendable {
    static let shared = Router()

    private let lock = NSLock()
    private var policy = RoutingPolicy()
    private let identities = ProcessIdentityCache()
    private var users = 0
    private var proxyRunning = false
    private var routing = false

    var isRouting: Bool { lock.withLock { routing } }

    func start(policy: RoutingPolicy?) throws {
        if let policy { setPolicy(policy) } else { log.error("started without a policy") }
        let directory = URL.applicationSupportDirectory.appending(path: "Tor")
        try FileManager.default.createDirectory(
            at: directory, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
        try Tor.start(directory: directory)
        lock.withLock { users += 1 }
    }

    func stop() {
        let last = lock.withLock {
            users = max(0, users - 1)
            return users == 0
        }
        if last { Tor.stop() }
    }

    func setProxyRunning(_ value: Bool) {
        lock.withLock {
            proxyRunning = value
            routing = false
        }
    }

    /// macOS does not say when the proxy rules take effect: a first connection proves that they have.
    func connectionReceived() {
        lock.withLock { routing = proxyRunning }
    }

    func setPolicy(_ value: RoutingPolicy) {
        lock.withLock { policy = value }
    }

    func status() -> Data? {
        guard let json = Tor.statusJSON(), var status = try? JSONDecoder().decode(EngineStatus.self, from: json) else {
            return nil
        }
        status.routing = isRouting
        status.build = Bundle.main.object(forInfoDictionaryKey: "CFBundleVersion") as? String
        return try? JSONEncoder().encode(status)
    }

    /// Circuit for a flow, or nil when the transparent proxy must leave it alone.
    func circuit(for flow: NEAppProxyFlow, to endpoint: Network.NWEndpoint?) -> String? {
        switch route(for: flow) {
        case .direct: return nil
        case let .tor(circuit): return circuit
        case let .systemService(circuit):
            // The DNS proxy decides query by query.
            if endpoint?.hostAndPort?.port == 53 { return nil }
            return AppleNetwork.contains(name: flow.remoteHostname, endpoint: endpoint) ? nil : circuit
        }
    }

    func dnsRoute(for flow: NEAppProxyFlow) -> Route {
        let route = route(for: flow)
        let identifier = flow.metaData.sourceAppSigningIdentifier
        guard route == .direct, identifier.isEmpty || identifier.hasSuffix("mDNSResponder") else { return route }
        // Could be a lookup made for a Tor app: a slow answer is better than a leak.
        log.notice("DNS flow without a source app, sent through Tor")
        return .tor(circuit: "unattributed-dns")
    }

    private func route(for flow: NEAppProxyFlow) -> Route {
        let metadata = flow.metaData
        let process = metadata.sourceAppAuditToken.flatMap { identities[$0] }
        return lock.withLock { policy }.route(signingIdentifier: metadata.sourceAppSigningIdentifier, process: process)
    }
}
