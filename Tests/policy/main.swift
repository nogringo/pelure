import Foundation
import Network

func rule(_ id: String, _ path: String) -> AppRule { AppRule(id: id, name: id, path: path) }
var failures = 0
func check(_ label: String, _ ok: Bool) {
    print(ok ? "OK  " : "FAIL", label)
    if !ok { failures += 1 }
}

let code = "/Applications/Visual Studio Code.app"
let firefox = "/Applications/Firefox.app"
let all = RoutingPolicy(mode: .allApps, apps: [rule("com.microsoft.VSCode", code), rule("ch.protonvpn.mac", "/Applications/ProtonVPN.app")])
let chosen = RoutingPolicy(mode: .chosenApps, apps: [rule("org.mozilla.firefox", firefox)])
func route(_ policy: RoutingPolicy, _ path: String?, from responsible: String? = nil, id: String = "") -> Route {
    policy.route(signingIdentifier: id, process: path.map { ProcessIdentity(path: $0, responsiblePath: responsible) })
}

check("default policy covers everything", RoutingPolicy() == RoutingPolicy(mode: .allApps, apps: []))
check("all: an app uses Tor", route(all, firefox + "/Contents/MacOS/firefox") == .tor(circuit: firefox))
check("all: a helper shares its app's circuit",
      route(all, firefox + "/Contents/MacOS/plugin-container.app/Contents/MacOS/plugin-container") == .tor(circuit: firefox))
check("all: an unknown process uses Tor", route(all, nil) == .tor(circuit: "unknown"))
check("all: an excluded app is direct", route(all, code + "/Contents/MacOS/Code") == .direct)
check("all: so is a command it launched", route(all, "/usr/bin/curl", from: code + "/Contents/MacOS/Code") == .direct)
check("all: and Xcode's git when it runs it",
      route(all, "/Applications/Xcode.app/Contents/Developer/usr/bin/git", from: code + "/Contents/MacOS/Code") == .direct)
check("all: but not an app it launched", route(all, firefox + "/Contents/MacOS/firefox", from: code + "/Contents/MacOS/Code") == .tor(circuit: firefox))
check("all: an excluded VPN's system extension is direct",
      route(all, "/Library/SystemExtensions/X/ch.protonvpn.mac.WireGuard-Extension.systemextension/Contents/MacOS/x") == .direct)
check("all: so is its privileged helper", route(all, "/Library/PrivilegedHelperTools/ch.protonvpn.mac.helper") == .direct)
check("all: but not another vendor's", route(all, "/Library/PrivilegedHelperTools/ch.protonvpn.macro") != .direct)
check("all: a forged identifier does not help", ["ch.protonvpn.mac", "ch.protonvpn.mac.x", "J6S6Q257EK.ch.protonvpn.mac.x", "io.github.nogringo.pelure", "io.github.nogringo.pelure.x"]
    .allSatisfy { route(all, "/tmp/x", id: $0) == .tor(circuit: "/tmp/x") && route(all, nil, id: $0) != .direct })
check("all: nor does a lookalike folder", ["/tmp/Library/SystemExtensions/X/io.github.nogringo.pelure.extension.systemextension/x", "/tmp/io.github.nogringo.pelure.x"]
    .allSatisfy { route(all, $0) != .direct })
check("all: a similar name is not excluded", route(all, "/Applications/Visual Studio Code.app2/x") != .direct)
check("all: macOS services are told apart", route(all, "/usr/libexec/timed") == .systemService(circuit: "/usr/libexec/timed"))
check("all: web views belong to their app",
      route(all, "/System/Library/Frameworks/WebKit.framework/com.apple.WebKit.Networking", from: "/Applications/A.app/Contents/MacOS/A")
          == .tor(circuit: "/Applications/A.app"))
check("all: the data volume is not macOS", route(all, "/System/Volumes/Data/x") == .tor(circuit: "/System/Volumes/Data/x"))
check("Tor's own connections are direct", [all, chosen].allSatisfy {
    route($0, "/Library/SystemExtensions/X/io.github.nogringo.pelure.extension.systemextension/Contents/MacOS/io.github.nogringo.pelure.extension") == .direct
})
check("chosen: a chosen app uses Tor", route(chosen, firefox + "/Contents/MacOS/firefox") == .tor(circuit: firefox))
check("chosen: an identifier is enough to use Tor", route(chosen, "/tmp/x", id: "43AQ936H96.org.mozilla.firefox.x") == .tor(circuit: firefox))
check("chosen: a forged identifier does not free a chosen app's command",
      route(chosen, "/tmp/x", from: firefox + "/Contents/MacOS/firefox", id: "io.github.nogringo.pelure.x") == .tor(circuit: firefox))
check("chosen: others are direct", route(chosen, "/usr/bin/curl") == .direct && route(chosen, nil) == .direct)

func settings(_ mode: RoutingPolicy.Mode, chosen apps: [AppRule]) -> RoutingPolicy {
    RoutingPolicy(mode: mode, excludedApps: all.apps, chosenApps: apps)
}
check("chosen: without any app, all apps mode stays in force", settings(.chosenApps, chosen: []) == all)
check("chosen: takes effect with the first app", settings(.chosenApps, chosen: chosen.apps) == chosen)
check("all: ignores the chosen apps", settings(.allApps, chosen: chosen.apps) == all)

check("Apple names", ["apple.com", "GDMF.apple.com.", "p1-imap.mail.me.com"].allSatisfy { AppleNetwork.contains(name: $0) })
check("other names", !["notapple.com", "apple.com.evil.org", "some.com", ""].contains { AppleNetwork.contains(name: $0) })
func apple(_ host: String) -> Bool { AppleNetwork.contains(name: nil, endpoint: .hostPort(host: .init(host), port: 443)) }
check("Apple addresses", apple("17.253.14.125") && apple("2620:149:a44::1") && !apple("8.8.8.8") && !apple("2001:4860:4860::8888"))
check("the name wins over the address",
      !AppleNetwork.contains(name: "example.com", endpoint: .hostPort(host: "17.1.1.1", port: 443)))

let query = Data([0, 1, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0, 4]) + Data("time".utf8) + [5] + Data("apple".utf8) + [3] + Data("com".utf8) + [0, 0, 1, 0, 1]
check("DNS question", DNSQuestion.name(query) == "time.apple.com")
check("truncated DNS question", DNSQuestion.name(query.prefix(20)) == nil && DNSQuestion.name(Data()) == nil)
exit(failures == 0 ? 0 : 1)
