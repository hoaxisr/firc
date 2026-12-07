#!/bin/sh
set -eu

HELPER=${FIRC_ROUTECHECK:?set FIRC_ROUTECHECK to the firc-routecheck binary}

if [ -z "${FIRC_ROUTING_INSIDE:-}" ]; then
    if [ "$(id -u)" = 0 ]; then
        exec env FIRC_ROUTING_INSIDE=1 unshare -mn sh "$0" "$@"
    fi
    exec env FIRC_ROUTING_INSIDE=1 unshare -Urmn sh "$0" "$@"
fi

FAR=""
SRV=""
cleanup() {
    [ -n "$SRV" ] && kill "$SRV" 2>/dev/null || true
    [ -n "$FAR" ] && kill "$FAR" 2>/dev/null || true
}
trap cleanup EXIT

fail() {
    echo "FAIL: $*" >&2
    exit 1
}

IPT=${IPT_LEGACY:-iptables-legacy}
command -v "$IPT" >/dev/null || fail "$IPT is not installed"
mount -t tmpfs tmpfs /run

sysctl -qw net.ipv6.conf.all.disable_ipv6=1 net.ipv6.conf.default.disable_ipv6=1
sysctl -qw net.ipv4.conf.all.rp_filter=0 net.ipv4.conf.default.rp_filter=0

ip link set lo up
ip link add tun0 type veth peer name tun0p
ip link add wan0 type veth peer name wan0p
ip addr add 10.99.0.1/30 dev tun0
ip addr add 10.98.0.1/30 dev wan0
ip link set tun0 up
ip link set wan0 up
ip link set wan0p up
ip route add default via 10.98.0.2 dev wan0
ip route add default dev tun0 table 100
ip rule add fwmark 0x10000/0xff0000 lookup 100 priority 50

unshare -n sleep 600 &
FAR=$!
i=0
while [ "$(readlink /proc/$FAR/ns/net)" = "$(readlink /proc/self/ns/net)" ]; do
    i=$((i + 1))
    [ "$i" -lt 100 ] || fail "the far namespace never appeared"
    sleep 0.05
done
nsenter -t "$FAR" -n sysctl -qw net.ipv4.conf.all.arp_ignore=0 net.ipv4.conf.default.arp_ignore=0
ip link set tun0p netns "$FAR"
far() { nsenter -t "$FAR" -n "$@"; }
far ip link set lo up
far ip addr add 10.99.0.2/30 dev tun0p
far ip link set tun0p up
far ip addr add 9.9.9.9/32 dev lo
far ip route add default dev tun0p
# nsenter itself in the background, not far(): $! is then the server, which the cleanup kills.
nsenter -t "$FAR" -n "$HELPER" serve 9.9.9.9 53 &
SRV=$!
sleep 0.2

check() { # <label> <destination> <mark-hex> <want line>
    got=$("$HELPER" send "$2" 53 "$3")
    [ "$got" = "$4" ] || fail "$1: got \"$got\", want \"$4\""
    echo "ok: $1 ($got)"
}

check "a query with the group's mark leaves by the tunnel" 9.9.9.9 0x40010000 "src=10.99.0.1 reply=yes"
check "a query without a mark leaves by the WAN" 9.9.9.9 0 "src=10.98.0.1 reply=no"
check "another group's mark is not this group's table" 9.9.9.9 0x40020000 "src=10.98.0.1 reply=no"
check "the handled bit alone routes nothing" 9.9.9.9 0x40000000 "src=10.98.0.1 reply=no"

"$HELPER" xtnat output v4 2>/dev/null || fail "the DNAT rules for output could not be written"
check "a fake address with the handled bit is rewritten" 198.18.0.1 0x40010000 "src=10.99.0.1 reply=yes"
check "a fake address without the handled bit is not rewritten" 198.18.0.1 0x10000 "src=10.99.0.1 reply=no"
check "an unmarked fake address is not rewritten" 198.18.0.1 0 "src=10.98.0.1 reply=no"

"$IPT" -t nat -I OUTPUT 1 -d 198.18.0.1/32 || fail "the foreign rule could not be inserted"
w=$("$HELPER" xtnat full v4 2>&1) || fail "a write over a foreign rule without a target failed: $(printf '%s\n' "$w" | tail -n 3)"
"$IPT-save" -t nat | grep -A1 -xF -- '-A OUTPUT -d 198.18.0.1/32' | tail -n 1 | grep -qxF -- '-A OUTPUT -d 198.18.0.0/15 -j FIRC_DNAT' ||
    fail "the foreign rule lost its place before our jump: $("$IPT-save" -t nat | grep -- '-A OUTPUT')"
pkts() {
    n=$("$IPT-save" -c -t nat | sed -n 's|^\[\([0-9]*\):[0-9]*\] -A OUTPUT -d 198\.18\.0\.1/32$|\1|p')
    case $n in '' | *[!0-9]*) fail "no single counter for the foreign rule: \"$n\"" ;; esac
    echo "$n"
}
before=$(pkts)
check "a fake address behind a foreign rule without a target is rewritten" 198.18.0.1 0x40010000 "src=10.99.0.1 reply=yes"
after=$(pkts)
[ "$after" -gt "$before" ] || fail "the foreign rule counted $before packets before and $after after"
echo "ok: the foreign rule still counts ($before -> $after)"
echo "PASS: mark routing"
