import Foundation

struct AppRule: Codable, Hashable, Identifiable {
    /// Bundle identifier, or the path of a tool that has none.
    let id: String
    let name: String
    /// Also names the Tor circuit the app is isolated on.
    let path: String

    func contains(_ program: String) -> Bool { program == path || program.hasPrefix(path + "/") }
}

struct RoutingPolicy: Codable, Equatable {
    enum Mode: String, Codable { case allApps, chosenApps }

    var mode = Mode.allApps
    /// The apps that connect directly in `allApps` mode, the only ones that use Tor in `chosenApps` mode.
    var apps: [AppRule] = []

    static let configurationKey = "policy"

    static func decode(_ configuration: [String: Any]?) -> RoutingPolicy? {
        guard let data = configuration?[configurationKey] as? Data else { return nil }
        return try? JSONDecoder().decode(RoutingPolicy.self, from: data)
    }

    var configuration: [String: Any] {
        [Self.configurationKey: (try? JSONEncoder().encode(self)) ?? Data()]
    }
}

extension RoutingPolicy {
    /// An empty `chosenApps` list would send everything direct, so `allApps` stays in force until it has an app.
    init(mode: Mode, excludedApps: [AppRule], chosenApps: [AppRule]) {
        if mode == .chosenApps, !chosenApps.isEmpty {
            self.init(mode: .chosenApps, apps: chosenApps)
        } else {
            self.init(mode: .allApps, apps: excludedApps)
        }
    }
}

enum SystemService {
    /// Folders that only macOS itself can write to. Apple's apps live elsewhere.
    static func contains(_ path: String) -> Bool {
        ["/System/Library/", "/usr/libexec/", "/usr/sbin/"].contains { path.hasPrefix($0) }
    }
}

/// The app connects here to check that macOS hands connections to the Tor extension, which refuses this one.
/// The address is reserved for documentation (RFC 5737), so nobody receives the connection if it does go out.
enum RoutingProbe {
    static let address = "192.0.2.1"
}

enum ProviderRequest: Codable {
    case status
    case setPolicy(RoutingPolicy)
    case newCircuit(app: String)
}

struct EngineStatus: Codable {
    var progress: Double
    var ready: Bool
    var blocked: String?
    /// Open connections per circuit, including the apps that have none left.
    var streams: [String: Int]
    /// Whether macOS hands connections to the extension, which is what opens the kill switch.
    var routing: Bool?
    /// Build number of the running extension.
    var build: String?
}
