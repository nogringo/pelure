#!/bin/bash
# Looks for traffic that escapes Tor while the settings of the installed Pelure change, then while its Tor
# extension is killed again and again.
# Pelure must be on. In "Only chosen apps" mode, add build/LeakProbe.app to the list first.
# Your Tor apps lose their connections during the test.
# Usage: sudo Tests/leak.sh [crashes]
cd "$(dirname "$0")/.." || exit 1
crashes=${1:-5}
app=build/LeakProbe.app/Contents
probe=$app/MacOS/LeakProbe
label=pelure$RANDOM$RANDOM
escaped="> (198\.1[89]\.|2001:db8:)|$label-escape"

die() {
    echo "FAIL $*"
    if [ -s "$out/events" ] && [ "$(leaks)" != 0 ]; then
        echo "The first leaked packets, after the time of each change and crash:"
        cat "$out/events"
        grep -E "$escaped" "$out/packets" | head -20
    fi
    exit 1
}
extension() { pgrep -f "/$identifier.systemextension/Contents/MacOS/"; }
leaks() { grep -cE "$escaped" "$out/packets"; }
seen() { grep -qE "$1" "$out/packets"; }
event() { echo "$(date +%T) $*" >>"$out/events"; }
listed_apps() {
    for key in excludedApps apps; do
        sudo -H -u "$SUDO_USER" defaults export "${identifier%.extension}" - | plutil -extract $key raw - 2>/dev/null | base64 -D
    done | grep -o '"path":' | wc -l
}

[ "$(id -u)" = 0 ] && [ -n "$SUDO_USER" ] || die "run it with sudo"
identifier=$(sed -n 's/.*PRODUCT_BUNDLE_IDENTIFIER: \(.*\.extension\)$/\1/p' project.yml)
pgrep -xq Pelure || die "Pelure is not running"
[ -n "$(extension)" ] || die "the Tor extension is not running"

sudo -H -u "$SUDO_USER" sh -ec "
    mkdir -p $app/MacOS
    plutil -create xml1 $app/Info.plist
    plutil -insert CFBundleIdentifier -string io.github.nogringo.leakprobe $app/Info.plist
    swiftc -O -swift-version 5 -target arm64-apple-macos15.0 Tests/leak/main.swift -o $probe
" || die "could not build LeakProbe"

out=$(mktemp -d)
trap 'pkill -P $$; rm -rf "$out"' EXIT
trap 'exit 1' INT TERM

# Only the test's own packets are kept, not the other DNS lookups of the Mac.
tcpdump -i any -nn -l "net 198.18.0.0/15 or net 2001:db8::/32 or host 100.64.0.1 or host fd70:656c:7572::1 or port 53 or port 5353" 2>"$out/errors" |
    grep --line-buffered -E "$escaped|> (100\.64\.0\.1|fd70:656c:7572::1)[.:]|$label" >"$out/packets" &
for _ in {1..50}; do grep -q "listening on" "$out/errors" && break; sleep 0.1; done
grep -q "listening on" "$out/errors" || die "tcpdump: $(cat "$out/errors")"

"$probe" control 1 "$label-control"
sleep 1
seen "> 100\.64\.0\.1\.443: Flags" || die "the capture misses direct TCP connections"
seen "> 100\.64\.0\.1\.9999: UDP" || die "the capture misses direct UDP packets"
seen "$label-control" || die "the capture misses DNS names"
echo "OK   the capture sees direct TCP, UDP and DNS"
seen "> 100\.64\.0\.1: ICMP echo request" || echo "SKIP pings: none gets out, even to a local address"
seen "> fd70:656c:7572::1" || echo "SKIP IPv6: this network has none"

"$probe" escape 3 "$label-escape"
[ "$(leaks)" = 0 ] || die "LeakProbe connects directly: is Pelure on, and does LeakProbe use Tor?"
"$probe" tor || "$probe" tor || die "Tor does not work"
echo "OK   everything goes through Tor"

"$probe" escape 86400 "$label-escape" &
traffic=$!
sleep 2

echo "     In Pelure, add any app to the list, then remove it. You have 2 minutes."
before=$(leaks)
listed=$(listed_apps)
changes=0
SECONDS=0
while [ $changes -lt 2 ] && [ $SECONDS -lt 120 ]; do
    now=$(listed_apps)
    if [ "$now" != "$listed" ]; then
        listed=$now
        changes=$((changes + 1))
        event "settings change $changes"
    fi
    sleep 0.2
done
if [ $changes = 2 ]; then
    # Leaves time for TCP to try again.
    sleep 5
    leaked=$(($(leaks) - before))
    echo "$([ $leaked = 0 ] && echo "OK  " || echo FAIL) settings: $leaked packets leaked"
    "$probe" tor || "$probe" tor || die "Tor does not work after the settings changed"
else
    echo "SKIP settings: the list did not change twice"
fi

for ((i = 1; i <= crashes; i++)); do
    old=$(extension)
    before=$(leaks)
    SECONDS=0
    kill -9 $old || die "could not kill the Tor extension"
    event "crash $i"
    until "$probe" tor; do
        [ $SECONDS -lt 120 ] || die "Tor is not back 2 minutes after crash $i"
        sleep 1
    done
    back=$SECONDS
    [ "$(extension)" != "$old" ] || die "the Tor extension survived crash $i"
    sleep 2
    leaked=$(($(leaks) - before))
    echo "$([ $leaked = 0 ] && echo "OK  " || echo FAIL) crash $i: $leaked packets leaked, Tor back after ${back}s"
done
kill -0 $traffic 2>/dev/null || die "LeakProbe stopped early"
kill $traffic
wait $traffic
sleep 1

total=$(leaks)
[ "$total" = 0 ] || die "$total packets leaked"
echo "OK   no leak"
