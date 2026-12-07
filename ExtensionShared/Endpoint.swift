import Foundation
import Network

extension Network.NWEndpoint {
    var hostAndPort: (host: String, port: UInt16)? {
        guard case let .hostPort(host, port) = self else { return nil }
        switch host {
        case let .name(name, _): return (name, port.rawValue)
        case let .ipv4(address): return (address.rawValue.map(String.init).joined(separator: "."), port.rawValue)
        case let .ipv6(address):
            let text = "\(address)".split(separator: "%").first.map(String.init) ?? "\(address)"
            return (text, port.rawValue)
        @unknown default: return nil
        }
    }

    var isRoutingProbe: Bool { hostAndPort?.host == RoutingProbe.address }

    /// Loopback, private, shared (RFC 6598), link-local and multicast destinations, which Tor cannot reach.
    var isLocal: Bool {
        guard case let .hostPort(host, _) = self else { return false }
        switch host {
        case let .ipv4(address): return Self.isLocal(ipv4: [UInt8](address.rawValue))
        case let .ipv6(address):
            let bytes = [UInt8](address.rawValue)
            if let ipv4 = address.asIPv4 { return Self.isLocal(ipv4: [UInt8](ipv4.rawValue)) }
            return address.isLoopback || address.isAny || bytes[0] == 0xff || bytes[0] & 0xfe == 0xfc
                || (bytes[0] == 0xfe && bytes[1] & 0xc0 == 0x80)
        default: return false
        }
    }

    private static func isLocal(ipv4 b: [UInt8]) -> Bool {
        switch (b[0], b[1]) {
        case (0, _), (10, _), (100, 64...127), (127, _), (169, 254), (172, 16...31), (192, 168), (224..., _): true
        default: false
        }
    }
}
