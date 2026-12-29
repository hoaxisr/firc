#!/bin/sh
set -eu

HELPER=${FIRC_ROUTECHECK:?set FIRC_ROUTECHECK to the firc-routecheck binary}
IPT=${IPT_LEGACY:-iptables-legacy}
IPT6=${IP6T_LEGACY:-ip6tables-legacy}

if [ -z "${FIRC_ROUTING_INSIDE:-}" ]; then
    if [ "$(id -u)" = 0 ]; then
        exec env FIRC_ROUTING_INSIDE=1 unshare -mn sh "$0" "$@"
    fi
    exec env FIRC_ROUTING_INSIDE=1 unshare -Urmn sh "$0" "$@"
fi

PIDS=""
cleanup() {
    for p in $PIDS; do kill "$p" 2>/dev/null || true; done
}
trap cleanup EXIT

fail() {
    echo "FAIL: $*" >&2
    exit 1
}

for tool in "$IPT" "$IPT6"; do command -v "$tool" >/dev/null || fail "$tool is not installed"; done

mount -t tmpfs tmpfs /run
sysctl -qw net.ipv4.conf.all.rp_filter=0 net.ipv4.conf.default.rp_filter=0
sysctl -qw net.ipv4.ip_forward=1 net.ipv6.conf.all.forwarding=1
sysctl -qw net.ipv6.conf.all.accept_dad=0 net.ipv6.conf.default.accept_dad=0
ip link set lo up

netns() {
    unshare -n sleep 600 >/dev/null 2>&1 &
    p=$!
    i=0
    while [ "$(readlink /proc/$p/ns/net)" = "$(readlink /proc/self/ns/net)" ]; do
        i=$((i + 1))
        [ "$i" -lt 100 ] || fail "a namespace never appeared"
        sleep 0.05
    done
    nsenter -t "$p" -n sysctl -qw net.ipv6.conf.all.accept_dad=0 net.ipv6.conf.default.accept_dad=0
    echo "$p"
}
in_ns() {
    p=$1
    shift
    nsenter -t "$p" -n "$@"
}

FAR=$(netns); PIDS="$PIDS $FAR"
STRANGER=$(netns); PIDS="$PIDS $STRANGER"
DEVICE=$(netns); PIDS="$PIDS $DEVICE"

link() {
    ip link add "$2" type veth peer name "$2p"
    ip link set "$2p" netns "$1"
    ip addr add "$3.1/24" dev "$2"
    ip -6 addr add "$4::1/64" dev "$2"
    ip link set "$2" up
    in_ns "$1" ip link set lo up
    in_ns "$1" ip addr add "$3.2/24" dev "$2p"
    in_ns "$1" ip -6 addr add "$4::2/64" dev "$2p"
    in_ns "$1" ip link set "$2p" up
    in_ns "$1" ip route add default via "$3.1"
    in_ns "$1" ip -6 route add default via "$4::1"
}
serve() {
    ns=$1 tag=$2
    shift 2
    for a in "$@"; do
        nsenter -t "$ns" -n "$HELPER" serve "$a" 53 "$tag" &
        PIDS="$PIDS $!"
    done
}
link "$FAR" tun0 10.99.0 fd99
link "$STRANGER" wan0 10.98.0 fd98
link "$DEVICE" lana 10.10.1 fd10:1
for a in 10.10.1.2 10.77.1.1 fd10:1::2 2001:db8::1; do in_ns "$FAR" ip addr add "$a" dev lo; done
for a in 10.77.1.1 2001:db8::1; do in_ns "$STRANGER" ip addr add "$a" dev lo; done
serve "$FAR" tunnel 10.10.1.2 10.77.1.1 fd10:1::2 2001:db8::1
serve "$STRANGER" wan 10.77.1.1 2001:db8::1
serve "$DEVICE" device 10.10.1.2 fd10:1::2

ip route add default via 10.98.0.2 dev wan0
ip -6 route add default via fd98::2 dev wan0
ip route add default via 10.99.0.2 dev tun0 table 100
ip -6 route add default via fd99::2 dev tun0 table 100
ip rule add fwmark 0x50000/0xff0000 lookup 100 priority 50
ip -6 rule add fwmark 0x50000/0xff0000 lookup 100 priority 50

$IPT -t nat -A PREROUTING -i wan0 -d 10.98.0.1 -p udp --dport 8080 -j DNAT --to-destination 10.10.1.2:53
$IPT -A FORWARD -m conntrack --ctstate DNAT -j ACCEPT
for ipt in "$IPT" "$IPT6"; do
    $ipt -A FORWARD -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT
    $ipt -A FORWARD -i lana -j ACCEPT
    $ipt -P FORWARD DROP
done
in_ns "$FAR" "$IPT" -A INPUT -d 10.10.1.2 -p udp --dport 53
in_ns "$FAR" "$IPT6" -A INPUT -d fd10:1::2 -p udp --dport 53
sleep 0.2

ask() {
    got=$(in_ns "$2" "$HELPER" ask "$3" "$4") || fail "$1: the request could not be sent"
    [ "$got" = "from=$5" ] || fail "$1: got \"$got\", want \"from=$5\""
    echo "ok: $1"
}
arrived() {
    in_ns "$FAR" "$1" -vS INPUT | awk '$1 == "-A" { for (i = 1; i < NF; i++) if ($i == "-c") print $(i + 1) }'
}
refused() {
    $IPT6 -vS FORWARD | awk '$1 == "-P" { print $5 }'
}
count() {
    [ "$2" = "$3" ] || fail "$1: counted \"$2\", want \"$3\""
    echo "ok: $1"
}

"$HELPER" wanin 5 || fail "firc-routecheck wanin 5"
ask "no WAN named: the device answers the stranger's request to the port forward" "$STRANGER" 10.98.0.1 8080 device
ask "no WAN named: the tunnel answers the stranger's request to the device" "$STRANGER" 10.10.1.2 53 tunnel
count "no WAN named: that request arrived behind tun0" "$(arrived "$IPT")" 1
ask "no WAN named: the tunnel answers the stranger's IPv6 request to the device" "$STRANGER" fd10:1::2 53 tunnel
count "no WAN named: that IPv6 request arrived behind tun0" "$(arrived "$IPT6")" 1
count "no WAN named: the IPv6 firewall refused nothing" "$(refused)" 0

"$HELPER" wanin 5 wan0 || fail "firc-routecheck wanin 5 wan0"
ask "wan0 named: the device answers the stranger's request to the port forward" "$STRANGER" 10.98.0.1 8080 device
ask "wan0 named: nobody answers the stranger's request to the device" "$STRANGER" 10.10.1.2 53 none
count "wan0 named: no other request arrived behind tun0" "$(arrived "$IPT")" 1
ask "wan0 named: nobody answers the stranger's IPv6 request to the device" "$STRANGER" fd10:1::2 53 none
count "wan0 named: no other IPv6 request arrived behind tun0" "$(arrived "$IPT6")" 1
count "wan0 named: the IPv6 firewall refused that request" "$(refused)" 1
ask "wan0 named: the device's own request to 10.77.1.1 leaves by the tunnel" "$DEVICE" 10.77.1.1 53 tunnel
ask "wan0 named: the device's own request to 2001:db8::1 leaves by the tunnel" "$DEVICE" 2001:db8::1 53 tunnel
echo "PASS: a stranger's connection stays off the tunnel"
