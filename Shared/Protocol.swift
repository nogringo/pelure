import Foundation

struct AppRule: Codable, Hashable, Identifiable {
    /// Bundle identifier. Also names the Tor circuit the app is isolated on.
    let id: String
    let name: String
    let path: String

    static func decodeList(_ configuration: [String: Any]?) -> [AppRule]? {
        guard let data = configuration?["apps"] as? Data else { return nil }
        return try? JSONDecoder().decode([AppRule].self, from: data)
    }

    static func encodeList(_ rules: [AppRule]) -> [String: Any] {
        ["apps": (try? JSONEncoder().encode(rules)) ?? Data()]
    }

    func matches(signingIdentifier: String, codePath: String?) -> Bool {
        let identifier = signingIdentifier.replacing(/^[A-Z0-9]{10}\./, with: "")
        if identifier == id || identifier.hasPrefix(id + ".") { return true }
        guard let codePath else { return false }
        return codePath == path || codePath.hasPrefix(path + "/")
    }
}

enum ProviderRequest: Codable {
    case status
    case setApps([AppRule])
    case newCircuit(app: String)
}

struct EngineStatus: Codable {
    var progress: Double
    var ready: Bool
    var blocked: String?
    var streams: [String: Int]
}
