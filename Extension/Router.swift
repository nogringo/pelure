import Foundation
import NetworkExtension
import OSLog

let log = Logger(subsystem: "org.pelure.app", category: "extension")

/// State shared by the two providers, which run in the same process.
final class Router: @unchecked Sendable {
    static let shared = Router()

    private let lock = NSLock()
    private var rules: [AppRule] = []
    private let identities = CodeIdentityCache()
    private var users = 0
    private var routing = false

    var isRouting: Bool { lock.withLock { routing } }

    func start(apps: [AppRule]?) throws {
        if let apps { setApps(apps) } else { log.error("started without an app list") }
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

    func setRouting(_ value: Bool) {
        lock.withLock { routing = value }
    }

    func setApps(_ apps: [AppRule]) {
        lock.withLock { rules = apps }
    }

    func rule(for flow: NEAppProxyFlow) -> AppRule? {
        let metadata = flow.metaData
        let path = metadata.sourceAppAuditToken.flatMap { identities[$0] }?.path
        return lock.withLock {
            rules.first { $0.matches(signingIdentifier: metadata.sourceAppSigningIdentifier, codePath: path) }
        }
    }

    /// Circuit for a DNS flow, or nil when it may use the normal resolver.
    func dnsCircuit(for flow: NEAppProxyFlow) -> String? {
        if let rule = rule(for: flow) { return rule.id }
        let identifier = flow.metaData.sourceAppSigningIdentifier
        guard identifier.isEmpty || identifier.hasSuffix("mDNSResponder") else { return nil }
        // Could be a lookup made for a Tor app: a slow answer is better than a leak.
        log.notice("DNS flow without a source app, sent through Tor")
        return "unattributed-dns"
    }
}
