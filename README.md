# Pelure

Tor for every app on your Mac, inspired by Tor VPN on Android. Each app gets its own Tor circuit.

- **All apps** (default): everything goes through Tor, except the apps you exclude. Commands run in a terminal or an editor follow that app.
- **Only chosen apps**: the apps you add go through Tor, and everything else keeps its normal connection.

This is a prototype. Do not rely on it if being identified would put you at risk.

## Installing

You need an Apple silicon Mac running macOS 15 or later.

1. Download the `.dmg` file from the [latest release](https://github.com/nogringo/pelure/releases/latest).
2. Open it and drag Pelure to Applications. macOS only loads Pelure's extensions from there.
3. Open Pelure and click the onion.
4. Allow the Pelure extensions in System Settings > General > Login Items & Extensions, then allow the network configurations macOS asks about.

Read the [known limitations](#known-limitations) before you rely on it.

## How it works

- [core/](core/): the Tor engine, written in Rust on top of Arti and exposed to Swift through a small C interface. A failed connection is retried on another circuit, up to three attempts.
- [Extension/](Extension/): a system extension with two providers. A transparent proxy carries TCP traffic and answers DNS lookups for the apps that use Tor. A DNS proxy handles the remaining lookups and forwards those of direct apps to their usual resolver.
- [Filter/](Filter/): the kill switch, in a second, independent system extension. An app that must use Tor can reach the Internet only while the Tor extension confirms that it is routing traffic, which it does once macOS has handed it a first connection. No answer means the connection is blocked. It has two providers: a content filter, and a backup transparent proxy that refuses connections while the Tor extension is down. The filter alone is not enough, because macOS sends the first TCP packet before it has the filter's verdict. Turning Pelure off by hand lifts the block.
- [App/](App/): the SwiftUI window and menu bar item.
- [ExtensionShared/Route.swift](ExtensionShared/Route.swift): the rules that decide what goes through Tor, shared by both extensions.
- [Tests/run.sh](Tests/run.sh): exercises the engine on the live Tor network, without the extensions. `Tests/run.sh policy` checks the routing rules.
- [Tests/leak.sh](Tests/leak.sh): looks for leaks on the installed app. `sudo Tests/leak.sh` captures network traffic while you change the list of apps, then while it kills the Tor extension five times. The test traffic goes to addresses that lead nowhere, so a leak does not show your IP address to any website.
- [Tests/boot.sh](Tests/boot.sh): does the same while the Mac starts. Run `sudo Tests/boot.sh`, restart, log in, then run it again for the result.

## Building

You need an Apple silicon Mac running macOS 15 or later, Xcode, Rust, XcodeGen and a paid Apple Developer team.

```sh
xcodegen
xcodebuild -project Pelure.xcodeproj -scheme Pelure -derivedDataPath build -allowProvisioningUpdates DEVELOPMENT_TEAM=<team> build
```

This registers the app's three bundle identifiers with your team. Identifiers are unique across Apple Developer accounts, so replace `io.github.nogringo.pelure` in `project.yml` with your own first.

Copy `build/Build/Products/Debug/Pelure.app` to `/Applications` before launching it: macOS refuses to load system extensions from anywhere else.

## Known limitations

- The kill switch does not protect you if its own extension crashes, or while the extensions are being updated.
- After a reboot, apps that must use Tor stay blocked for a few seconds, until Pelure launches at login and restarts Tor. If launch at login is off, they stay blocked until you open Pelure. In All apps mode, that is nearly the whole Mac. Until Pelure opens, the content filter works without the backup proxy: no data gets through, but the first packet of a TCP connection can, and it shows your real IP address to the server.
- Connections opened before Pelure was turned on stay direct. Relaunch the app to route them.
- In All apps mode, macOS services (updates, iCloud, the clock) still connect directly to Apple, which sees your real IP address. They reach every other server through Tor. The login window of public Wi-Fi networks is also direct.
- In All apps mode, a program can still connect directly by running or controlling an app you excluded, such as a terminal.
- Exclusions follow an app's location. If you move an excluded app, it goes through Tor until you exclude it again.
- Virtual machines that have their own network connection bypass Pelure.
- UDP is blocked for apps that use Tor, because Tor only carries TCP. Browsers fall back from QUIC to TCP. Audio and video calls work only in apps that can fall back to TCP, such as Signal.
- Apps that use Tor cannot resolve names that exist only on your local DNS server. Only IPv4 address lookups get an answer.
- The local network stays directly reachable.
- New connections move to a fresh circuit about every 10 minutes, as usual with Tor.
- Some websites block Tor and stay unreachable.
- There is no bridge support, so Pelure does not work where Tor is blocked.
- A regular browser can still be identified by its fingerprint and cookies. Use Tor Browser when you need anonymity.
