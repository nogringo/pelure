import Foundation
import Network

enum Route: Equatable {
    case direct
    case tor(circuit: String)
    /// A macOS service: direct to Apple's servers, through Tor to anyone else.
    case systemService(circuit: String)
}

extension RoutingPolicy {
    private static let pelure = Bundle.main.bundleIdentifier.map { ($0 as NSString).deletingPathExtension } ?? "io.github.nogringo.pelure"

    /// Anything that cannot be identified goes through Tor in `allApps` mode. A signing identifier is easy to
    /// forge, so it can send a program through Tor but never let it connect directly.
    func route(signingIdentifier: String, process: ProcessIdentity?) -> Route {
        let installedName = process?.installedName ?? ""
        // Tor's own connections.
        if installedName.hasPrefix(Self.pelure + ".") { return .direct }

        let identifier = signingIdentifier.replacing(/^[A-Z0-9]{10}\./, with: "")
        let owner = process?.owner
        if mode == .chosenApps {
            let app = apps.first { app in
                identifier == app.id || identifier.hasPrefix(app.id + ".") || owner.map(app.contains) == true
            }
            return app.map { .tor(circuit: $0.path) } ?? .direct
        }
        guard let owner else { return .tor(circuit: identifier.isEmpty ? "unknown" : identifier) }
        if apps.contains(where: { $0.contains(owner) || installedName == $0.id || installedName.hasPrefix($0.id + ".") }) {
            return .direct
        }
        // Shows the login page of public Wi-Fi networks, which comes before any Tor connection.
        if owner.hasPrefix("/System/Library/CoreServices/Captive Network Assistant.app/") { return .direct }
        return SystemService.contains(owner) ? .systemService(circuit: owner) : .tor(circuit: Self.enclosingApp(owner))
    }

    private static func enclosingApp(_ path: String) -> String {
        path.firstRange(of: ".app/").map { String(path[..<$0.upperBound].dropLast()) } ?? path
    }
}

enum AppleNetwork {
    private static let domains = [
        "apple.com", "icloud.com", "me.com", "icloud-content.com", "apple-cloudkit.com", "cdn-apple.com",
        "mzstatic.com", "itunes.com", "aaplimg.com", "apple-dns.net",
    ]

    static func contains(name: String) -> Bool {
        let name = name.lowercased().replacing(/\.$/, with: "")
        return domains.contains { name == $0 || name.hasSuffix("." + $0) }
    }

    static func contains(name: String?, endpoint: Network.NWEndpoint?) -> Bool {
        if let name, !name.isEmpty { return contains(name: name) }
        guard case let .hostPort(host, _) = endpoint else { return false }
        switch host {
        case let .name(name, _): return contains(name: name)
        case let .ipv4(address): return address.rawValue.first == 17
        case let .ipv6(address):
            if let ipv4 = address.asIPv4 { return ipv4.rawValue.first == 17 }
            return [[0x26, 0x20, 0x01, 0x49], [0x2a, 0x01, 0xb7, 0x40], [0x24, 0x03, 0x03, 0x00]]
                .contains([UInt8](address.rawValue.prefix(4)))
        @unknown default: return false
        }
    }
}

enum DNSQuestion {
    static func name(_ query: Data) -> String? {
        let bytes = [UInt8](query)
        var labels: [String] = []
        var index = 12
        while index < bytes.count, bytes[index] != 0 {
            let end = index + 1 + Int(bytes[index])
            guard bytes[index] < 64, end < bytes.count else { return nil }
            labels.append(String(decoding: bytes[(index + 1)..<end], as: UTF8.self))
            index = end
        }
        return labels.isEmpty ? nil : labels.joined(separator: ".")
    }
}
