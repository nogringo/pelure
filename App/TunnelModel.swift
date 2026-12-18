import AppKit
import Network
import NetworkExtension
import Observation
import ServiceManagement

@MainActor @Observable
final class TunnelModel {
    enum Phase: Equatable {
        case off, needsApproval, connecting(Double), connected, blocked, outdated, stopping

        var title: String {
            switch self {
            case .off: String(localized: "Off")
            case .needsApproval: String(localized: "Permission needed")
            case .connecting: String(localized: "Connecting to Tor")
            case .connected: String(localized: "Connected to Tor")
            case .blocked: String(localized: "Apps blocked")
            case .outdated: String(localized: "Update ready")
            case .stopping: String(localized: "Turning off")
            }
        }
    }

    enum SetupStep: Comparable { case extensions, configurations, tor }

    private(set) var phase = Phase.off
    /// True until Pelure connects for the first time, which is when macOS asks for every permission.
    private(set) var needsSetup = false
    private(set) var setupStep = SetupStep.extensions
    private(set) var mode = RoutingPolicy.Mode.allApps
    private(set) var excludedApps: [AppRule] = []
    private(set) var chosenApps: [AppRule] = []
    private(set) var streams: [String: Int] = [:]
    var error: String?

    private let installer = ExtensionInstaller()
    private var manager: NETransparentProxyManager?
    private var backupManager: NETransparentProxyManager?
    private var polling: Task<Void, Never>?
    private let network = NWPathMonitor()
    /// False until the installed extensions are known to match this version of the app.
    private var extensionsCurrent = false
    private let modeKey = "mode"
    private let excludedAppsKey = "excludedApps"
    private let chosenAppsKey = "apps"
    private let loginItemOfferedKey = "loginItemOffered"
    private let backupProxySignatureKey = "backupProxySignature"

    var opensAtLogin = SMAppService.mainApp.status == .enabled {
        didSet {
            guard opensAtLogin != oldValue else { return }
            do {
                if opensAtLogin { try SMAppService.mainApp.register() } else { try SMAppService.mainApp.unregister() }
            } catch {
                self.error = error.localizedDescription
            }
        }
    }

    init() {
        func apps(_ key: String) -> [AppRule] {
            UserDefaults.standard.data(forKey: key).flatMap { try? JSONDecoder().decode([AppRule].self, from: $0) } ?? []
        }
        mode = UserDefaults.standard.string(forKey: modeKey).flatMap(RoutingPolicy.Mode.init) ?? .allApps
        excludedApps = apps(excludedAppsKey)
        chosenApps = apps(chosenAppsKey)
        network.pathUpdateHandler = { [weak self] path in
            guard path.status == .satisfied else { return }
            Task { @MainActor in await self?.networkIsUp() }
        }
        network.start(queue: .main)
    }

    var canTurnOn: Bool { mode == .allApps || !chosenApps.isEmpty }

    private var policy: RoutingPolicy {
        RoutingPolicy(mode: mode, excludedApps: excludedApps, chosenApps: chosenApps)
    }

    /// Apps that used Tor since it was turned on, without macOS services.
    var torApps: [AppRule] {
        streams.keys
            .filter { $0.hasPrefix("/") && !SystemService.contains($0) }
            .map(Self.rule)
            .filter { app in !excludedApps.contains { $0.path == app.path } }
            .sorted { $0.name.localizedStandardCompare($1.name) == .orderedAscending }
    }

    private static func rule(path: String) -> AppRule {
        let name = FileManager.default.displayName(atPath: path).replacing(/\.app$/, with: "")
        return AppRule(id: Bundle(path: path)?.bundleIdentifier ?? path, name: name, path: path)
    }

    func load() async {
        guard manager == nil else { return }
        let managers = (try? await NETransparentProxyManager.loadAllFromPreferences()) ?? []
        func saved(for provider: String) -> NETransparentProxyManager? {
            managers.first { ($0.protocolConfiguration as? NETunnelProviderProtocol)?.providerBundleIdentifier == provider }
        }
        manager = saved(for: ExtensionInstaller.proxy)
        backupManager = saved(for: ExtensionInstaller.filter)
        needsSetup = manager == nil
        try? await NEFilterManager.shared().loadFromPreferences()
        let running = [.connected, .connecting, .reasserting].contains(manager?.connection.status)
        // An enabled kill switch means Pelure was never turned off: after a crash or a reboot, resume.
        if running || NEFilterManager.shared().isEnabled {
            poll(lastStart: .distantPast)
        } else {
            backupManager?.connection.stopVPNTunnel()
            try? await setDNSProxy(enabled: false)
        }
    }

    func toggle() async {
        if phase == .off { await connect() } else { await disconnect() }
    }

    func add(_ urls: [URL]) async {
        for url in urls where Bundle(url: url)?.bundleIdentifier != nil {
            append(Self.rule(path: url.resolvingSymlinksInPath().path))
        }
        await policyChanged()
    }

    func exclude(_ app: AppRule) async {
        append(app)
        await policyChanged()
    }

    func remove(_ app: AppRule) async {
        if mode == .allApps { excludedApps.removeAll { $0.id == app.id } } else { chosenApps.removeAll { $0.id == app.id } }
        if !canTurnOn, phase != .off, phase != .stopping {
            savePreferences()
            await disconnect()
        } else {
            await policyChanged()
        }
    }

    func setMode(_ mode: RoutingPolicy.Mode) async {
        self.mode = mode
        await policyChanged()
    }

    private func append(_ app: AppRule) {
        if mode == .allApps { excludedApps.addOrUpdate(app) } else { chosenApps.addOrUpdate(app) }
    }

    func newCircuit(_ app: AppRule) async {
        _ = await send(.newCircuit(app: app.path))
    }

    private func connect() async {
        error = nil
        phase = .connecting(0)
        setupStep = .extensions
        do {
            extensionsCurrent = false
            try await startProxies()
            poll(lastStart: Date())
            if !UserDefaults.standard.bool(forKey: loginItemOfferedKey) {
                UserDefaults.standard.set(true, forKey: loginItemOfferedKey)
                opensAtLogin = true
            }
        } catch is CancellationError {
            // Turned off while connecting.
        } catch {
            self.error = error.localizedDescription
            await disconnect()
        }
    }

    private func startProxies() async throws {
        if !extensionsCurrent {
            try await installer.activateAll { [weak self] in self?.phase = .needsApproval }
            try checkNotTurnedOff()
            if phase == .needsApproval { phase = .connecting(0) }
            extensionsCurrent = true
            setupStep = .configurations
            // The kill switch goes first, so the apps stay blocked until the proxy routes them.
            try await setKillSwitch(enabled: true)
        }
        try await setDNSProxy(enabled: true)
        let connection = try await saveManager().connection
        try await startBackupProxy()
        try checkNotTurnedOff()
        try connection.startVPNTunnel()
        setupStep = .tor
    }

    /// Keeps a pending change from enabling anything again after Pelure is turned off.
    private func checkNotTurnedOff() throws {
        if phase == .off || phase == .stopping { throw CancellationError() }
    }

    private func disconnect() async {
        polling?.cancel()
        phase = .stopping
        stopProxies()
        do {
            try await setDNSProxy(enabled: false)
            try await setKillSwitch(enabled: false)
        } catch { self.error = self.error ?? error.localizedDescription }
        streams = [:]
        phase = .off
    }

    private func stopProxies() {
        manager?.connection.stopVPNTunnel()
        backupManager?.connection.stopVPNTunnel()
    }

    private func savePreferences() {
        UserDefaults.standard.set(mode.rawValue, forKey: modeKey)
        UserDefaults.standard.set(try? JSONEncoder().encode(excludedApps), forKey: excludedAppsKey)
        UserDefaults.standard.set(try? JSONEncoder().encode(chosenApps), forKey: chosenAppsKey)
    }

    private func policyChanged() async {
        savePreferences()
        if phase != .off, phase != .outdated { await applyPolicy() }
    }

    private func applyPolicy() async {
        _ = await send(.setPolicy(policy))
        do {
            try await setKillSwitch(enabled: true)
            _ = try await saveManager()
            try await setDNSProxy(enabled: true)
        } catch is CancellationError {
        } catch { self.error = error.localizedDescription }
    }

    private func saveManager() async throws -> NETransparentProxyManager {
        try checkNotTurnedOff()
        let manager = self.manager ?? NETransparentProxyManager()
        self.manager = manager
        let configuration = NETunnelProviderProtocol()
        configuration.providerBundleIdentifier = ExtensionInstaller.proxy
        configuration.serverAddress = "Tor"
        configuration.providerConfiguration = policy.configuration
        manager.protocolConfiguration = configuration
        manager.localizedDescription = "Pelure"
        manager.isEnabled = true
        // While macOS starts a proxy on demand, new connections escape the kill switch.
        manager.isOnDemandEnabled = false
        try await manager.saveToPreferences()
        try await manager.loadFromPreferences()
        return manager
    }

    private func startBackupProxy() async throws {
        let manager = backupManager ?? NETransparentProxyManager()
        guard [.invalid, .disconnected].contains(manager.connection.status) else { return }
        if backupManager != nil { try await manager.loadFromPreferences() }
        try checkNotTurnedOff()
        backupManager = manager
        // A new manager already says that it is enabled.
        // macOS only starts a saved proxy for the signature that saved it, so a build signed differently saves it again.
        let signature = Self.signature
        let signatureChanged = UserDefaults.standard.string(forKey: backupProxySignatureKey) != signature
        if manager.protocolConfiguration == nil || !manager.isEnabled || signatureChanged {
            let configuration = NETunnelProviderProtocol()
            configuration.providerBundleIdentifier = ExtensionInstaller.filter
            configuration.serverAddress = "Pelure"
            manager.protocolConfiguration = configuration
            manager.localizedDescription = String(localized: "Pelure Kill Switch")
            manager.isEnabled = true
            try await manager.saveToPreferences()
            try await manager.loadFromPreferences()
            UserDefaults.standard.set(signature, forKey: backupProxySignatureKey)
            try checkNotTurnedOff()
        }
        try manager.connection.startVPNTunnel()
    }

    private static let signature: String? = {
        var code: SecCode?
        var staticCode: SecStaticCode?
        var requirement: SecRequirement?
        var text: CFString?
        guard SecCodeCopySelf([], &code) == errSecSuccess, let code,
              SecCodeCopyStaticCode(code, [], &staticCode) == errSecSuccess, let staticCode,
              SecCodeCopyDesignatedRequirement(staticCode, [], &requirement) == errSecSuccess, let requirement,
              SecRequirementCopyString(requirement, [], &text) == errSecSuccess else { return nil }
        return text as String?
    }()

    /// After a reboot, macOS refuses to start a proxy until there is a network, and that is when apps start to leak.
    private func networkIsUp() async {
        for _ in 0..<20 where extensionsCurrent && backupManager != nil {
            try? await startBackupProxy()
            try? await Task.sleep(for: .milliseconds(50))
        }
    }

    private func setDNSProxy(enabled: Bool) async throws {
        let dns = NEDNSProxyManager.shared()
        try await dns.loadFromPreferences()
        guard enabled || dns.isEnabled else { return }
        if enabled {
            try checkNotTurnedOff()
            let configuration = NEDNSProxyProviderProtocol()
            configuration.providerBundleIdentifier = ExtensionInstaller.proxy
            configuration.providerConfiguration = policy.configuration
            dns.providerProtocol = configuration
            dns.localizedDescription = "Pelure DNS"
        }
        dns.isEnabled = enabled
        try await dns.saveToPreferences()
    }

    private func setKillSwitch(enabled: Bool) async throws {
        let filter = NEFilterManager.shared()
        try await filter.loadFromPreferences()
        guard enabled || filter.isEnabled else { return }
        if enabled {
            try checkNotTurnedOff()
            let configuration = NEFilterProviderConfiguration()
            configuration.filterSockets = true
            configuration.filterDataProviderBundleIdentifier = ExtensionInstaller.filter
            configuration.vendorConfiguration = policy.configuration
            filter.providerConfiguration = configuration
            filter.localizedDescription = String(localized: "Pelure Kill Switch")
        }
        filter.isEnabled = enabled
        try await filter.saveToPreferences()
    }

    private func engineStatus() async -> EngineStatus? {
        await send(.status).flatMap { try? JSONDecoder().decode(EngineStatus.self, from: $0) }
    }

    private func killSwitchIsOpen() async -> Bool? {
        guard let backupManager else { return nil }
        return await send(.status, to: backupManager).flatMap { try? JSONDecoder().decode(Bool.self, from: $0) }
    }

    private func send(_ request: ProviderRequest, to target: NETransparentProxyManager? = nil) async -> Data? {
        guard let session = (target ?? manager)?.connection as? NETunnelProviderSession,
              let message = try? JSONEncoder().encode(request) else { return nil }
        return await withCheckedContinuation { continuation in
            var pending: CheckedContinuation<Data?, Never>? = continuation
            func finish(_ reply: Data?) {
                pending?.resume(returning: reply)
                pending = nil
            }
            do {
                try session.sendProviderMessage(message) { reply in Task { @MainActor in finish(reply) } }
            } catch {
                finish(nil)
            }
            // An extension that crashes mid-request may never reply.
            Task {
                try? await Task.sleep(for: .seconds(3))
                finish(nil)
            }
        }
    }

    private func probeRouting() {
        let connection = NWConnection(host: .init(RoutingProbe.address), port: 443, using: .tcp)
        connection.start(queue: .main)
        Task {
            try? await Task.sleep(for: .seconds(1))
            connection.cancel()
        }
    }

    private func poll(lastStart: Date) {
        polling?.cancel()
        phase = .connecting(0)
        var lastStart = lastStart
        polling = Task {
            while !Task.isCancelled {
                let connection = manager?.connection.status
                let stopped = connection == nil || connection == .disconnected || connection == .invalid
                if stopped, Date().timeIntervalSince(lastStart) > 3 {
                    phase = .blocked
                    streams = [:]
                    lastStart = Date()
                    do {
                        try await startProxies()
                        error = nil
                    } catch is CancellationError {
                    } catch { self.error = error.localizedDescription }
                    if Task.isCancelled, phase == .off || phase == .stopping {
                        // Turned off while restarting.
                        stopProxies()
                        try? await setDNSProxy(enabled: false)
                        try? await setKillSwitch(enabled: false)
                        return
                    }
                } else if extensionsCurrent {
                    try? await startBackupProxy()
                }
                if connection == .connected { await refresh() }
                try? await Task.sleep(for: .seconds(1))
            }
        }
    }

    private func refresh() async {
        let status = await engineStatus()
        let current = status?.build == Bundle.main.object(forInfoDictionaryKey: "CFBundleVersion") as? String
        let routing = status?.routing == true
        let open = current && routing ? await killSwitchIsOpen() : nil
        guard !Task.isCancelled else { return }
        guard let status else {
            // Without an answer from the Tor extension, the kill switch blocks the apps too.
            phase = .blocked
            streams = [:]
            return
        }
        if current, !routing { probeRouting() }
        if !current {
            phase = .outdated
        } else if open == false {
            phase = .blocked
        } else {
            phase = status.ready && open == true ? .connected : .connecting(status.progress)
        }
        if phase == .connected { needsSetup = false }
        streams = current ? status.streams : [:]
        if current, !extensionsCurrent {
            extensionsCurrent = true
            await applyPolicy()
        }
        error = if open == false {
            String(localized: "The kill switch cannot reach Tor, so it blocks your apps. Click the onion twice. If that does not help, restart your Mac.")
        } else if status.ready {
            nil
        } else {
            status.blocked.map { String(localized: "Tor seems to be blocked: \($0)") }
        }
    }
}

private extension [AppRule] {
    /// An app that moved keeps its identifier but needs its new path to be recognized.
    mutating func addOrUpdate(_ app: AppRule) {
        if let index = firstIndex(where: { $0.id == app.id }) { self[index] = app } else { append(app) }
    }
}
