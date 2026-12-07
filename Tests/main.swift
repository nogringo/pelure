import Foundation

func httpGet(app: String, host: String, path: String = "/") async throws -> String {
    let stream = try await Tor.connect(app: app, host: host, port: 80)
    defer { stream.close() }
    try await stream.write(Data("GET \(path) HTTP/1.1\r\nHost: \(host)\r\nUser-Agent: curl/8\r\nConnection: close\r\n\r\n".utf8))
    var response = Data()
    while let chunk = try? await stream.read(), !chunk.isEmpty { response += chunk }
    return String(decoding: response, as: UTF8.self)
}

func exitIP(app: String) async throws -> String {
    let response = try await httpGet(app: app, host: "api.ipify.org")
    return response.components(separatedBy: "\r\n\r\n").last!.trimmingCharacters(in: .whitespacesAndNewlines)
}

func dnsQuery(_ name: String, type: UInt8 = 1) -> Data {
    var query = Data([0x12, 0x34, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0])
    for label in name.split(separator: ".") { query += [UInt8(label.utf8.count)] + Array(label.utf8) }
    return query + [0, 0, type, 0, 1]
}

func firstAddress(_ reply: Data) -> String? {
    reply[7] == 0 ? nil : reply.suffix(4).map(String.init).joined(separator: ".")
}

setvbuf(stdout, nil, _IOLBF, 0)
var failures = 0
func check(_ label: String, _ ok: Bool, _ detail: String = "") {
    print(ok ? "OK  " : "FAIL", label, detail)
    if !ok { failures += 1 }
}

let directory = URL(filePath: CommandLine.arguments[1])
let onion = "2gzyxa5ihm7nsggfxnu52rck2vv4rvmdlkiu3zzui5du4xyclen53wid.onion"

try Tor.start(directory: directory)
if CommandLine.arguments.dropFirst(2).first == "cold-start" {
    var seen: [String] = []
    for _ in 0..<4 { seen.append(try await exitIP(app: "app.a")) }
    check("exit is stable from a cold start", Set(seen).count == 1, seen.joined(separator: " "))
    exit(failures == 0 ? 0 : 1)
}
if CommandLine.arguments.dropFirst(2).first == "sites" {
    let sites = CommandLine.arguments.dropFirst(3)
    let began = Date()
    let errors = await withTaskGroup(of: String?.self) { group in
        for (index, site) in sites.enumerated() {
            group.addTask {
                do {
                    try await Tor.connect(app: "app.\(index % 8)", host: site, port: 443).close()
                    return nil
                } catch { return "\(site): \(error.localizedDescription)" }
            }
        }
        return await group.reduce(into: [String]()) { if let error = $1 { $0.append(error) } }
    }
    print("\(sites.count - errors.count)/\(sites.count) connected in \(Int(Date().timeIntervalSince(began)))s", errors)
    print(String(decoding: Tor.statusJSON() ?? Data(), as: UTF8.self))
    exit(0)
}
let began = Date()
let a = try await exitIP(app: "app.a")
print(String(format: "bootstrap + first request: %.1fs", Date().timeIntervalSince(began)))

let (exits, _) = try await URLSession.shared.data(from: URL(string: "https://check.torproject.org/torbulkexitlist")!)
let exitList = Set(String(decoding: exits, as: UTF8.self).split(separator: "\n").map(String.init))
check("A goes out through a listed Tor exit", exitList.contains(a), a)
var repeats = Set<String>()
for _ in 0..<8 { repeats.insert(try await exitIP(app: "app.a")) }
check("A keeps its exit over 8 connections", repeats == [a], repeats.joined(separator: " "))
let parallel = try await withThrowingTaskGroup(of: String.self) { group in
    for _ in 0..<10 { group.addTask { try await exitIP(app: "app.p") } }
    return try await group.reduce(into: Set<String>()) { $0.insert($1) }
}
check("10 simultaneous connections share one exit", parallel.count == 1, parallel.joined(separator: " "))
_ = try await Tor.answerDNS(app: "app.q", query: dnsQuery("torproject.org"))
let afterDNS = [try await exitIP(app: "app.q"), try await exitIP(app: "app.q")]
check("exit is stable after a DNS lookup", afterDNS[0] == afterDNS[1], afterDNS.joined(separator: " "))

var others: [String] = []
for app in ["app.b", "app.c", "app.d"] { others.append(try await exitIP(app: app)) }
check("other apps use other exits", others.contains { $0 != a }, others.joined(separator: " "))

Tor.newCircuit(app: "app.a")
print("     A after new circuit:", try await exitIP(app: "app.a"))

let resolved = firstAddress(try await Tor.answerDNS(app: "app.a", query: dnsQuery("torproject.org")))
check("DNS A through Tor", resolved != nil, resolved ?? "no answer")
let missing = try await Tor.answerDNS(app: "app.a", query: dnsQuery("does-not-exist.invalid"))
check("unknown name fails", missing[3] & 0x0f != 0, "rcode \(missing[3] & 0x0f)")
let ipv6 = try await Tor.answerDNS(app: "app.a", query: dnsQuery("torproject.org", type: 28))
check("AAAA is empty", ipv6[3] & 0x0f == 0 && ipv6[7] == 0)

let mapped = firstAddress(try await Tor.answerDNS(app: "app.a", query: dnsQuery(onion)))!
func connectRetrying(_ host: String) async throws -> TorStream {
    for _ in 0..<2 { if let stream = try? await Tor.connect(app: "app.a", host: host, port: 80) { return stream } }
    return try await Tor.connect(app: "app.a", host: host, port: 80)
}
let stream = try await connectRetrying(mapped)
try await stream.write(Data("HEAD / HTTP/1.1\r\nHost: \(onion)\r\nConnection: close\r\n\r\n".utf8))
let head = String(decoding: try await stream.read(), as: UTF8.self)
check(".onion through mapped address", head.hasPrefix("HTTP/1.1"), "\(mapped) -> \(head.prefix(15))")

Tor.stop()
do {
    _ = try await stream.read()
    check("open stream is cut on stop", false)
} catch { check("open stream is cut on stop", true, error.localizedDescription) }
do {
    _ = try await Tor.connect(app: "app.a", host: "example.com", port: 80)
    check("connect refused when stopped", false)
} catch { check("connect refused when stopped", true) }
try Tor.start(directory: directory)
let restarted = try await exitIP(app: "app.a")
check("restart works", exitList.contains(restarted), restarted)
print(String(decoding: Tor.statusJSON() ?? Data(), as: UTF8.self))
exit(failures == 0 ? 0 : 1)
