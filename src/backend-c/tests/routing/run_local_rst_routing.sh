#!/bin/sh
set -eu

HELPER=${FIRC_ROUTECHECK:?set FIRC_ROUTECHECK to the firc-routecheck binary}
IPT=${IPT_LEGACY:-iptables-legacy}
IPT6=${IP6T_LEGACY:-ip6tables-legacy}
SAVE=${IPT_LEGACY_SAVE:-iptables-legacy-save}
SAVE6=${IP6T_LEGACY_SAVE:-ip6tables-legacy-save}

if [ -z "${FIRC_ROUTING_INSIDE:-}" ]; then
    if [ "$(id -u)" = 0 ]; then
        exec env FIRC_ROUTING_INSIDE=1 unshare -mn sh "$0" "$@"
    fi
    exec env FIRC_ROUTING_INSIDE=1 unshare -Urmn sh "$0" "$@"
fi

PIDS=""
T=$(mktemp -d)
cleanup() {
    for p in $PIDS; do kill "$p" 2>/dev/null || true; done
    rm -rf "$T"
}
trap cleanup EXIT

fail() {
    echo "FAIL: $*" >&2
    exit 1
}

for tool in "$IPT" "$IPT6" "$SAVE" "$SAVE6"; do command -v "$tool" >/dev/null || fail "$tool is not installed"; done

mount -t tmpfs tmpfs /run
sysctl -qw net.ipv4.conf.all.rp_filter=0 net.ipv4.conf.default.rp_filter=0
ip link set lo up

unshare -n sleep 600 >/dev/null 2>&1 &
FAR=$!
PIDS="$PIDS $FAR"
i=0
while [ "$(readlink /proc/$FAR/ns/net)" = "$(readlink /proc/self/ns/net)" ]; do
    i=$((i + 1))
    [ "$i" -lt 100 ] || fail "a namespace never appeared"
    sleep 0.05
done
in_far() { nsenter -t "$FAR" -n "$@"; }

in_far ip link set lo up
in_far sysctl -qw net.ipv4.conf.all.rp_filter=0 net.ipv4.conf.default.rp_filter=0
link() {
    ip link add "$1" type veth peer name "$2"
    ip link set "$2" netns "$FAR"
    ip addr add "$3.1/30" dev "$1"
    ip addr add "$4::1/64" dev "$1" nodad
    ip link set "$1" up
    in_far ip addr add "$3.2/30" dev "$2"
    in_far ip addr add "$4::2/64" dev "$2" nodad
    in_far ip link set "$2" up
}
link tun0 tun0p 10.99.0 fd99
link wan0 wan0p 10.98.0 fd98
in_far ip addr add 9.9.9.9/32 dev lo
in_far ip addr add 2001:db8:9::9/128 dev lo

ip route add 9.9.9.9/32 via 10.98.0.2 dev wan0
ip -6 route add 2001:db8:9::9/128 via fd98::2 dev wan0
ip route add default via 10.99.0.2 dev tun0 table 100
ip -6 route add default via fd99::2 dev tun0 table 100
ip -4 rule add pref 50 fwmark 0x10000/0xff0000 lookup 100
ip -6 rule add pref 50 fwmark 0x10000/0xff0000 lookup 100
i=0
while ip -6 addr | grep -q tentative || in_far ip -6 addr | grep -q tentative; do
    i=$((i + 1))
    [ "$i" -lt 100 ] || fail "IPv6 addresses stayed tentative"
    sleep 0.05
done

RESTORE='-A FIRC_LOCAL -m conntrack --ctdir ORIGINAL -m connmark --mark 0x40000000/0x40000000 -j CONNMARK'

resets() {
    $1 -t mangle -L POSTROUTING -v -x -n | awk -v d="$2" 'NR > 2 && $7 == d { s += $1 } END { print s + 0 }'
}

local_rst() {
    f=$1 ipt=$2 save=$3 far=$4 port=$5
    "$HELPER" localmark "$f" 2>"$T/w" || fail "$f: the chain was not written: $(cat "$T/w")"
    "$save" -t mangle > "$T/save" || fail "$save cannot read the table firc wrote"
    grep -q -- "^$RESTORE" "$T/save" || fail "$f: the restore is not as written: $(cat "$T/save")"
    [ "$(grep -m1 -- '^-A OUTPUT ' "$T/save")" = "-A OUTPUT -j FIRC_LOCAL" ] ||
        fail "$f: OUTPUT does not jump to the chain first: $(cat "$T/save")"
    in_far "$ipt" -t mangle -A PREROUTING -p tcp --tcp-flags RST RST -j DROP
    $ipt -t mangle -A POSTROUTING -o wan0 -p tcp --tcp-flags RST RST -j RETURN
    $ipt -t mangle -A POSTROUTING -o tun0 -p tcp --tcp-flags RST RST -j RETURN

    in_far "$HELPER" tcpserve "$far" "$port" >"$T/serve" 2>&1 &
    srv=$!
    PIDS="$PIDS $srv"
    i=0
    until grep -q listening "$T/serve"; do
        i=$((i + 1))
        [ "$i" -lt 100 ] || fail "$f: the far server never listened: $(cat "$T/serve")"
        sleep 0.05
    done
    "$HELPER" tcpreset "$far" "$port" 40010000 || fail "$f: the marked connection failed"
    i=0
    while kill -0 "$srv" 2>/dev/null; do
        i=$((i + 1))
        [ "$i" -lt 100 ] || fail "$f: the far server never finished"
        sleep 0.05
    done
    wan=$(resets "$ipt" wan0)
    tun=$(resets "$ipt" tun0)
    [ "$wan" -eq 0 ] || fail "$f: $wan resets after the close left by wan0 (tun0: $tun)"
    [ "$tun" -ge 2 ] || fail "$f: the kernel's resets after the close did not leave by tun0 (tun0: $tun)"
    echo "ok: $f: the kernel's resets for a closed marked connection follow its group ($tun by tun0)"
}

local_rst v4 "$IPT" "$SAVE" 9.9.9.9 8080
local_rst v6 "$IPT6" "$SAVE6" 2001:db8:9::9 8080
echo "PASS: local reset routing"
