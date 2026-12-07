# Pelure

Per-app Tor routing for macOS, inspired by Tor VPN on Android. Each app you choose gets its own Tor circuit, and every other app keeps its normal connection.

This is a prototype. Do not rely on it if being identified would put you at risk.

## How it works

- [core/](core/): the Tor engine, written in Rust on top of Arti and exposed to Swift through a small C interface. A failed connection is retried on another circuit, up to three attempts.
- [Extension/](Extension/): a system extension with two providers. A transparent proxy carries the chosen apps' TCP traffic. A DNS proxy answers their lookups through Tor and forwards everyone else's to their usual resolver.
- [Filter/](Filter/): the kill switch, in a second, independent system extension. A chosen app can reach the Internet only while the Tor extension confirms that it is routing traffic. No answer means the connection is blocked. Turning Pelure off by hand lifts the block.
- [App/](App/): the SwiftUI window and menu bar item.
- [Tests/run.sh](Tests/run.sh): exercises the engine on the live Tor network, without the extensions.

## Building

You need an Apple silicon Mac running macOS 15 or later, Xcode, Rust, XcodeGen and a paid Apple Developer team.

```sh
xcodegen
xcodebuild -project Pelure.xcodeproj -scheme Pelure -derivedDataPath build -allowProvisioningUpdates DEVELOPMENT_TEAM=<team> build
```

This registers the app's three bundle identifiers with your team. Identifiers are unique across Apple Developer accounts, so replace `org.pelure.app` in `project.yml` with your own first.

Copy `build/Build/Products/Debug/Pelure.app` to `/Applications` before launching it: macOS refuses to load system extensions from anywhere else.

## Known limitations

- The kill switch does not protect you if its own extension crashes, or while the extensions are being updated.
- After a reboot, the chosen apps stay blocked for a few seconds, until Pelure launches at login and restarts Tor. If launch at login is off, they stay blocked until you open Pelure.
- Connections opened before Pelure was turned on stay direct. Relaunch the app to route them.
- UDP from the chosen apps is blocked, which affects QUIC and most audio and video calls. Tor only carries TCP.
- The local network stays directly reachable.
- New connections move to a fresh circuit about every 10 minutes, as usual with Tor.
- Some websites block Tor and stay unreachable.
- There is no bridge support, so Pelure does not work where Tor is blocked.
- A regular browser can still be identified by its fingerprint and cookies. Use Tor Browser when you need anonymity.
