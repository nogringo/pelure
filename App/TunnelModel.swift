import AppKit
import NetworkExtension
import Observation
import ServiceManagement

@MainActor @Observable
final class TunnelModel {
    enum Phase: Equatable {
        case off, needsApproval, connecting(Double), connected, blocked, stopping

        var title: String {
            switch self {
            case .off: String(localized: "Off")
            case .needsApproval: String(localized: "Permission needed")
            case .connecting: String(localized: "Connecting to Tor")
            case .connected: String(localized: "Connected to Tor")
            case .blocked: String(localized: "Apps blocked")
            case .stopping: String(localized: "Turning off")
            }
        }
    }

    private(set) var phase = Phase.off
    private(set) var apps: [AppRule] = []
    private(set) var streams: [String: Int] = [:]
    var error: String?

    private let installer = ExtensionInstaller()
    private var manager: NETransparentProxyManager?
    private var polling: Task<Void, Never>?
    private let appsKey = "apps"
    private let loginItemOfferedKey = "loginItemOffered"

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
        if let data = UserDefaults.standard.data(forKey: appsKey) {
            apps = (try? JSONDecoder().decode([AppRule].self, from: data)) ?? []
        }
    }

    func load() async {
        guard manager == nil else { return }
        manager = try? await NETransparentProxyManager.loadAllFromPreferences().first
        try? await NEFilterManager.shared().loadFromPreferences()
        let running = [.connected, .connecting, .reasserting].contains(manager?.connection.status)
        // An enabled kill switch means Pelure was never turned off: after a crash or a reboot, resume.
        if running || NEFilterManager.shared().isEnabled {
            poll(lastStart: .distantPast)
        } else {
            try? await setDNSProxy(enabled: false)
        }
    }

    func toggle() async {
        if phase == .off { await connect() } else { await disconnect() }
    }

    func add(_ urls: [URL]) async {
        for url in urls {
            guard let bundle = Bundle(url: url), let id = bundle.bundleIdentifier,
                  !apps.contains(where: { $0.id == id }) else { continue }
            let name = FileManager.default.displayName(atPath: url.path).replacing(/\.app$/, with: "")
            apps.append(AppRule(id: id, name: name, path: url.resolvingSymlinksInPath().path))
        }
        await appsChanged()
    }

    func remove(_ app: AppRule) async {
        apps.removeAll { $0.id == app.id }
        await appsChanged()
    }

    func newCircuit(_ app: AppRule) async {
        _ = await send(.newCircuit(app: app.id))
    }

    private func connect() async {
        error = nil
        phase = .connecting(0)
        do {
            try await installer.activateAll { [weak self] in self?.phase = .needsApproval }
            phase = .connecting(0)
            // The kill switch goes first, so the apps stay blocked until the proxy routes them.
            try await setKillSwitch(enabled: true)
            try await startProxies()
            poll(lastStart: Date())
            if !UserDefaults.standard.bool(forKey: loginItemOfferedKey) {
                UserDefaults.standard.set(true, forKey: loginItemOfferedKey)
                opensAtLogin = true
            }
        } catch {
            self.error = error.localizedDescription
            await disconnect()
        }
    }

    private func startProxies() async throws {
        try await setDNSProxy(enabled: true)
        try await saveManager().connection.startVPNTunnel()
    }

    private func disconnect() async {
        polling?.cancel()
        phase = .stopping
        manager?.connection.stopVPNTunnel()
        do {
            try await setDNSProxy(enabled: false)
            try await setKillSwitch(enabled: false)
        } catch { self.error = self.error ?? error.localizedDescription }
        streams = [:]
        phase = .off
    }

    private func appsChanged() async {
        UserDefaults.standard.set(try? JSONEncoder().encode(apps), forKey: appsKey)
        guard phase != .off else { return }
        _ = await send(.setApps(apps))
        do {
            try await setKillSwitch(enabled: true)
            _ = try await saveManager()
            try await setDNSProxy(enabled: true)
        } catch { self.error = error.localizedDescription }
    }

    private func saveManager() async throws -> NETransparentProxyManager {
        let manager = self.manager ?? NETransparentProxyManager()
        let configuration = NETunnelProviderProtocol()
        configuration.providerBundleIdentifier = ExtensionInstaller.proxy
        configuration.serverAddress = "Tor"
        configuration.providerConfiguration = AppRule.encodeList(apps)
        manager.protocolConfiguration = configuration
        manager.localizedDescription = "Pelure"
        manager.isEnabled = true
        try await manager.saveToPreferences()
        try await manager.loadFromPreferences()
        self.manager = manager
        return manager
    }

    private func setDNSProxy(enabled: Bool) async throws {
        let dns = NEDNSProxyManager.shared()
        try await dns.loadFromPreferences()
        guard enabled || dns.isEnabled else { return }
        if enabled {
            let configuration = NEDNSProxyProviderProtocol()
            configuration.providerBundleIdentifier = ExtensionInstaller.proxy
            configuration.providerConfiguration = AppRule.encodeList(apps)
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
            let configuration = NEFilterProviderConfiguration()
            configuration.filterSockets = true
            configuration.filterDataProviderBundleIdentifier = ExtensionInstaller.filter
            configuration.vendorConfiguration = AppRule.encodeList(apps)
            filter.providerConfiguration = configuration
            filter.localizedDescription = String(localized: "Pelure Kill Switch")
        }
        filter.isEnabled = enabled
        try await filter.saveToPreferences()
    }

    private func send(_ request: ProviderRequest) async -> Data? {
        guard let session = manager?.connection as? NETunnelProviderSession,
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
                    } catch { self.error = error.localizedDescription }
                    if Task.isCancelled, phase == .off || phase == .stopping {
                        // Turned off while restarting.
                        manager?.connection.stopVPNTunnel()
                        try? await setDNSProxy(enabled: false)
                        return
                    }
                }
                if connection == .connected, let data = await send(.status), !Task.isCancelled,
                   let status = try? JSONDecoder().decode(EngineStatus.self, from: data) {
                    phase = status.ready ? .connected : .connecting(status.progress)
                    streams = status.streams
                    error = status.ready ? nil : status.blocked.map { String(localized: "Tor seems to be blocked: \($0)") }
                }
                try? await Task.sleep(for: .seconds(1))
            }
        }
    }
}
