#!/bin/bash
# Looks for traffic that escapes Tor while the Mac starts, until Pelure opens and connects.
# Pelure must be on, with "All apps" selected, and open at login.
# Usage: sudo Tests/boot.sh, restart the Mac and log in, then sudo Tests/boot.sh again for the result.
# To give up before restarting: sudo Tests/boot.sh cancel
name=io.github.nogringo.boottest
# launchd cannot read the Desktop or Documents folders.
dir=/Library/$name
plist=/Library/LaunchDaemons/$name.plist
probe=$dir/LeakProbe.app/Contents/MacOS/LeakProbe
app=build/LeakProbe.app/Contents
result=build/boot-test
limit=300

die() { echo "FAIL $*"; exit 1; }
remove() {
    launchctl bootout "system/$name" 2>/dev/null
    rm -rf "$plist" "$dir"
}
started() { ps -axo lstart=,command= | grep -E "[0-9] +$1" | head -1 | cut -c1-24; }

record() {
    # Runs once, even if the Mac restarts again.
    rm -f "$plist"
    cd "$dir" || exit 1
    SUDO_UID=$(cat uid)
    export SUDO_UID LC_ALL=C
    label=$(cat label)
    date +%s >start
    tcpdump -i any -nn -tt -l "net 198.18.0.0/15 or net 2001:db8::/32 or host 100.64.0.1 or port 53 or port 5353" 2>errors |
        grep --line-buffered -E "> (198\.1[89]\.|2001:db8:|100\.64\.0\.1[.:])|$label" >packets &
    for _ in {1..50}; do grep -q "listening on" errors && break; sleep 0.1; done
    "$probe" escape $limit "$label-escape" &
    while :; do "$probe" control 0.1 "$label-control"; sleep 0.5; done &
    until "$probe" tor; do
        [ $SECONDS -lt $limit ] || break
        sleep 1
    done
    [ $SECONDS -ge $limit ] || date +%s >tor
    sleep 6
    started "/Applications/Pelure.app/" >pelure
    started "/Library/SystemExtensions/.*\.filter" >filter
    pkill -P $$
    touch done
}

# Leaves the plist for launchd to find at the next start.
install_plist() {
    plutil -create xml1 "$plist"
    plutil -insert Label -string "$name" "$plist"
    plutil -insert ProgramArguments -json "[\"/bin/bash\", \"$dir/boot.sh\", \"record\"]" "$plist"
    plutil -insert RunAtLoad -bool true "$plist"
    chmod 644 "$plist"
}

prepare() {
    pgrep -xq Pelure || die "Pelure is not running"
    sudo -H -u "$SUDO_USER" sh -ec "
        mkdir -p $app/MacOS
        plutil -create xml1 $app/Info.plist
        plutil -insert CFBundleIdentifier -string io.github.nogringo.leakprobe $app/Info.plist
        swiftc -O -swift-version 5 -target arm64-apple-macos15.0 Tests/leak/main.swift -o $app/MacOS/LeakProbe
    " || die "could not build LeakProbe"
    trap 'remove; exit 1' INT TERM
    remove
    mkdir "$dir" && cp -R build/LeakProbe.app Tests/boot.sh "$dir" || die "could not write to $dir"
    chown -R root:wheel "$dir"
    echo "$SUDO_UID" >"$dir/uid"
    echo "pelure$RANDOM$RANDOM" >"$dir/label"

    echo "Rehearsal, without restarting..."
    install_plist
    launchctl bootstrap system "$plist" || { remove; die "launchd refused the test"; }
    for _ in {1..90}; do [ -e "$dir/done" ] && break; sleep 1; done
    problem=
    [ -s "$dir/tor" ] || problem="Tor does not work"
    grep -qE "> (198\.1[89]\.|2001:db8:)|$(cat "$dir/label")-escape" "$dir/packets" && problem="LeakProbe connects directly"
    grep -q "> 100\.64\.0\.1\.443: Flags" "$dir/packets" || problem="the capture sees nothing: $(cat "$dir/errors")"
    [ -z "$problem" ] || { remove; die "$problem"; }
    launchctl bootout "system/$name" 2>/dev/null
    (cd "$dir" && rm -f start tor pelure filter errors packets "done")
    install_plist
    echo "OK   ready. Restart the Mac, log in, wait for \"Connected to Tor\", then run this again."
}

report() {
    [ -e "$dir/done" ] || die "still recording, try again in a minute (5 minutes at most if Tor does not connect)"
    rm -rf "$result"
    mkdir -p build && cp -R "$dir" "$result" && chown -R "$SUDO_USER" "$result" || die "could not copy the result"
    remove
    cd "$result" || exit 1
    export LC_ALL=C
    start=$(cat start)
    label=$(cat label)
    after() { [ -n "$1" ] && echo "$(($1 - start))s" || echo "never"; }
    epoch() { [ -s "$1" ] && date -j -f "%a %b %d %T %Y" "$(tr -s ' ' <"$1")" +%s; }
    first_packet() { head -1 | cut -d. -f1; }

    echo "Time since the test started, $((start - $(sysctl -n kern.boottime | sed 's/^{ sec = \([0-9]*\).*/\1/')))s after the Mac did:"
    echo "  kill switch started: $(after "$(epoch filter)")"
    echo "  network up:          $(after "$(grep "> 100\.64\.0\.1" packets | first_packet)")"
    echo "  Pelure opened:       $(after "$(epoch pelure)")"
    echo "  Tor works:           $(after "$(cat tor 2>/dev/null)")"
    grep -q "> 100\.64\.0\.1" packets || die "the capture saw nothing: $(cat errors)"
    grep -E "> (198\.1[89]\.|2001:db8:)|$label-escape" packets >leaks || { echo "OK   no leak"; exit; }
    awk -v start="$start" '
        /Flags \[S/ { kind = "TCP, first packet" }
        /Flags \[[^S]/ { kind = "TCP, other packets" }
        !/Flags/ { kind = /ICMP/ ? "pings" : /: UDP/ ? "UDP" : "DNS" }
        { if (!count[kind]++) first[kind] = $1; last[kind] = $1 }
        END { for (kind in count) printf "  %s: %d, from %.1fs to %.1fs\n", kind, count[kind], first[kind] - start, last[kind] - start }
    ' leaks
    die "$(wc -l <leaks | tr -d ' ') packets leaked, see $result/leaks"
}

[ "$(id -u)" = 0 ] || die "run it with sudo"
[ "$1" = record ] && { record; exit; }
cd "$(dirname "$0")/.." || exit 1
[ -n "$SUDO_USER" ] || die "run it with sudo"
if [ "$1" = cancel ]; then
    remove
    echo "OK   removed"
elif [ -e "$plist" ]; then
    die "restart the Mac first, or cancel with: sudo Tests/boot.sh cancel"
elif [ -e "$dir" ]; then
    report
else
    prepare
fi
