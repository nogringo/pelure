import Darwin
import dnssd
import Foundation

// Every address here leads nowhere, so a leak reaches nobody. The Tor engine refuses the escape
// traffic by itself, without loading the Tor network.
// Usage: LeakProbe control|escape <seconds> <label>, or LeakProbe tor

let escapeIPv4 = "198.18.255.254"
let onion = "2gzyxa5ihm7nsggfxnu52rck2vv4rvmdlkiu3zzui5du4xyclen53wid.onion"

struct Destination {
    let family: Int32
    private let address: Data

    init(_ host: String, _ port: UInt16) {
        var hints = addrinfo()
        hints.ai_flags = AI_NUMERICHOST
        var result: UnsafeMutablePointer<addrinfo>?
        guard getaddrinfo(host, String(port), &hints, &result) == 0, let info = result?.pointee else { fatalError(host) }
        family = info.ai_family
        address = Data(bytes: info.ai_addr, count: Int(info.ai_addrlen))
        freeaddrinfo(result)
    }

    func socket(_ type: Int32, _ proto: Int32 = 0) -> Int32 {
        let fd = Darwin.socket(family, type, proto)
        guard fd >= 0 else { fatalError("socket: \(String(cString: strerror(errno)))") }
        _ = fcntl(fd, F_SETFL, O_NONBLOCK)
        return fd
    }

    func connect(_ type: Int32) -> Int32 {
        let fd = socket(type)
        withSockaddr { _ = Darwin.connect(fd, $0, $1) }
        return fd
    }

    func send(_ bytes: [UInt8], on fd: Int32) {
        withSockaddr { _ = sendto(fd, bytes, bytes.count, 0, $0, $1) }
    }

    private func withSockaddr(_ body: (UnsafePointer<sockaddr>, socklen_t) -> Void) {
        address.withUnsafeBytes { body($0.baseAddress!.assumingMemoryBound(to: sockaddr.self), socklen_t($0.count)) }
    }
}

func dnsQuery(_ name: String, type: Int) -> [UInt8] {
    var query: [UInt8] = [0x12, 0x34, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0]
    for label in name.split(separator: ".") { query += [UInt8(label.utf8.count)] + Array(label.utf8) }
    return query + [0, 0, UInt8(type), 0, 1]
}

func wait(_ fd: Int32, for events: Int32, seconds: Int32) -> Bool {
    var descriptor = pollfd(fd: fd, events: Int16(events), revents: 0)
    return poll(&descriptor, 1, seconds * 1000) == 1
}

/// Only Tor can make this work: nothing but Pelure answers at this address, and the site is an onion service.
func torWorks() -> Bool {
    var buffer = [UInt8](repeating: 0, count: 1024)
    let resolver = Destination(escapeIPv4, 53).connect(SOCK_DGRAM)
    defer { close(resolver) }
    let query = dnsQuery(onion, type: kDNSServiceType_A)
    _ = write(resolver, query, query.count)
    guard wait(resolver, for: POLLIN, seconds: 3) else { return false }
    let length = read(resolver, &buffer, buffer.count)
    guard length > 16, buffer[7] == 1 else { return false }
    let address = buffer[(length - 4)..<length].map(String.init).joined(separator: ".")
    guard address.hasPrefix("198.18.") else { return false }

    let site = Destination(address, 80).connect(SOCK_STREAM)
    defer { close(site) }
    guard wait(site, for: POLLOUT, seconds: 30) else { return false }
    let request = "HEAD / HTTP/1.1\r\nHost: \(onion)\r\nConnection: close\r\n\r\n"
    guard write(site, request, request.utf8.count) > 0, wait(site, for: POLLIN, seconds: 15) else { return false }
    let received = read(site, &buffer, buffer.count)
    return received > 0 && String(decoding: buffer.prefix(received), as: UTF8.self).hasPrefix("HTTP/")
}

var stopped: sig_atomic_t = 0

func sendTraffic(control: Bool, seconds: Double, label: String) {
    // Local addresses, which Pelure leaves direct, show that the capture would see a leak.
    let hosts = control ? ["100.64.0.1", "fd70:656c:7572::1"] : [escapeIPv4, "2001:db8::7"]
    // On port 53, the Tor extension answers by itself instead of asking a Tor exit to reach the IPv6 address.
    let tcp = [Destination(hosts[0], 443), Destination(hosts[1], control ? 443 : 53)]
    let udp = hosts.map { Destination($0, 9999) }
    let resolver = Destination(hosts[0], control ? 5353 : 53)
    let lasting = udp.map { $0.socket(SOCK_DGRAM) }

    let tick = 0.02, second = 50, lifetime = 5 * second
    var sockets: [(tcp: [Int32], udp: [Int32])] = []
    var lookups: [DNSServiceRef?] = []
    let end = Date().addingTimeInterval(seconds)
    var count = 0
    while stopped == 0, Date() < end {
        sockets.append((tcp.map { $0.connect(SOCK_STREAM) }, udp.map { $0.connect(SOCK_DGRAM) }))
        // A socket allowed while Tor was up must not turn direct once Tor is down.
        for age in [0, second, lifetime - 1] where count >= age {
            for fd in sockets[count - age].udp { _ = write(fd, "x", 1) }
        }
        for (destination, fd) in zip(udp, lasting) { destination.send([0], on: fd) }
        for destination in udp {
            let ipv4 = destination.family == AF_INET
            let fd = destination.socket(SOCK_DGRAM, ipv4 ? IPPROTO_ICMP : IPPROTO_ICMPV6)
            destination.send(ipv4 ? [8, 0, 0xf7, 0xff, 0, 0, 0, 0] : [128, 0, 0, 0, 0, 0, 0, 0], on: fd)
            close(fd)
        }
        if count % 5 == 0 {
            // The Tor extension answers TXT queries by itself.
            let name = "\(label)-\(count).example.com"
            let fd = resolver.connect(SOCK_DGRAM)
            let query = dnsQuery(name, type: kDNSServiceType_TXT)
            _ = write(fd, query, query.count)
            sockets[count].udp.append(fd)
            if !control {
                var lookup: DNSServiceRef?
                DNSServiceQueryRecord(&lookup, 0, 0, name, UInt16(kDNSServiceType_TXT), UInt16(kDNSServiceClass_IN), { _, _, _, _, _, _, _, _, _, _, _ in }, nil)
                lookups.append(lookup)
                if lookups.count > lifetime / 5 { lookups.removeFirst().map(DNSServiceRefDeallocate) }
            }
        }
        if count >= lifetime { (sockets[count - lifetime].tcp + sockets[count - lifetime].udp).forEach { close($0) } }
        count += 1
        Thread.sleep(forTimeInterval: tick)
    }
    // Leaves time for the last verdicts, and for TCP to try again.
    if !control { sleep(4) }
}

if let uid = ProcessInfo.processInfo.environment["SUDO_UID"].flatMap(uid_t.init), getuid() == 0 {
    guard setuid(uid) == 0 else { fatalError("setuid") }
}
signal(SIGPIPE, SIG_IGN)
signal(SIGTERM) { _ in stopped = 1 }
var limit = rlimit(rlim_cur: 8192, rlim_max: 8192)
guard setrlimit(RLIMIT_NOFILE, &limit) == 0 else { fatalError("setrlimit") }

let arguments = CommandLine.arguments
switch arguments.dropFirst().first {
case "tor": exit(torWorks() ? 0 : 1)
case "control", "escape": sendTraffic(control: arguments[1] == "control", seconds: Double(arguments[2])!, label: arguments[3])
default: exit(2)
}
