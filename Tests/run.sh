#!/bin/sh
# Exercises the Tor engine on the live network, or the routing rules, without the system extensions.
# Usage: Tests/run.sh [policy | cold-start | sites <host>...]
set -e
cd "$(dirname "$0")/.."
out="${TMPDIR:-/tmp}/pelure-test"
mkdir -p "$out/data" && chmod 700 "$out/data"
export MACOSX_DEPLOYMENT_TARGET=15.0
if [ "$1" = policy ]; then
    swiftc -enable-bare-slash-regex -target arm64-apple-macos15.0 Shared/*.swift ExtensionShared/ProcessIdentity.swift ExtensionShared/Route.swift \
        Tests/policy/main.swift -o "$out/policy"
    exec "$out/policy"
fi
cargo build --quiet --release --target aarch64-apple-darwin --manifest-path core/Cargo.toml
swiftc -O -target arm64-apple-macos15.0 -I core/include Extension/Tor.swift Tests/main.swift \
    core/target/aarch64-apple-darwin/release/libtorcore.a \
    -framework Security -framework SystemConfiguration -liconv -o "$out/test"
exec "$out/test" "$out/data" "$@"
