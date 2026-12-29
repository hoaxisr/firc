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
NET=$(netns); PIDS="$PIDS $NET"
DEVA=$(netns); PIDS="$PIDS $DEVA"
DEVB=$(netns); PIDS="$PIDS $DEVB"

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
link "$NET" wan0 10.98.0 fd98
link "$DEVA" lana 10.10.1 fd10:1
link "$DEVB" lanb 10.10.2 fd10:2
for a in 10.10.2.2 10.77.1.1 fd10:2::2 2001:db8::1; do in_ns "$FAR" ip addr add "$a" dev lo; done
for a in 10.77.1.1 2001:db8::1; do in_ns "$NET" ip addr add "$a" dev lo; done
serve "$FAR" tunnel 10.10.2.2 10.77.1.1 fd10:2::2 2001:db8::1
serve "$NET" wan 10.77.1.1 2001:db8::1
serve "$DEVB" lanb 10.10.2.2 fd10:2::2

ip route add default via 10.98.0.2 dev wan0
ip -6 route add default via fd98::2 dev wan0
ip route add default via 10.99.0.2 dev tun0 table 100
ip -6 route add default via fd99::2 dev tun0 table 100
ip rule add fwmark 0x50000/0xff0000 lookup 100 priority 50
ip -6 rule add fwmark 0x50000/0xff0000 lookup 100 priority 50

$IPT -t nat -A PREROUTING -d 10.98.0.1 -p udp --dport 8080 -j DNAT --to-destination 10.10.2.2:53
$IPT -A FORWARD -m conntrack --ctstate DNAT -j ACCEPT
$IPT -t mangle -I PREROUTING 1 -m conntrack --ctdir ORIGINAL -m connmark --mark 0x40000000/0x40000000 \
    -j CONNMARK --restore-mark --nfmask 0x40ff0000 --ctmask 0x40ff0000
for ipt in "$IPT" "$IPT6"; do
    $ipt -A FORWARD -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT
    $ipt -A FORWARD -i lana -j ACCEPT
    $ipt -P FORWARD DROP
done
sleep 0.2

ask() {
    got=$(in_ns "$DEVA" "$HELPER" ask "$2" "$3") || fail "$1: the request could not be sent"
    [ "$got" = "from=$4" ] || fail "$1: got \"$got\", want \"from=$4\""
    echo "ok: $1"
}

"$HELPER" wanin 5 wan0 || fail "firc-routecheck wanin 5 wan0"
ask "networks unknown: /0 takes the other LAN segment into the tunnel" 10.10.2.2 53 tunnel
ask "networks unknown: ::/0 takes the other LAN segment into the tunnel" fd10:2::2 53 tunnel

"$HELPER" widelan 5 wan0 0.0.0.0/0 ::/0 || fail "firc-routecheck widelan 5 wan0 0.0.0.0/0 ::/0"
ask "/0: the other LAN segment answers itself" 10.10.2.2 53 lanb
ask "::/0: the other LAN segment answers itself" fd10:2::2 53 lanb
ask "/0: the port forward on the router's WAN address reaches the LAN host" 10.98.0.1 8080 lanb
ask "/0: the internet still goes by the tunnel" 10.77.1.1 53 tunnel
ask "::/0: the internet still goes by the tunnel" 2001:db8::1 53 tunnel

"$HELPER" widelan 5 wan0 0.0.0.0/0 ::/0 udp,10.10.2.0/24 udp,fd10:2::/64 ||
    fail "firc-routecheck widelan 5 wan0 0.0.0.0/0 ::/0 udp,10.10.2.0/24 udp,fd10:2::/64"
ask "a rule for the LAN network: it goes by the tunnel" 10.10.2.2 53 tunnel
ask "a rule for the IPv6 LAN network: it goes by the tunnel" fd10:2::2 53 tunnel
ask "a rule for the LAN network: the internet still goes by the tunnel" 10.77.1.1 53 tunnel
held() {
    got=$(in_ns "$DEVA" "$HELPER" ask 10.10.2.2 53 4053) || fail "$1: the request could not be sent"
    [ "$got" = "from=$2" ] || fail "$1: got \"$got\", want \"from=$2\""
    echo "ok: $1"
}
ip link set lanb down
"$HELPER" widelan 5 wan0 0.0.0.0/0 || fail "firc-routecheck widelan 5 wan0 0.0.0.0/0 with lanb down"
held "lanb down: its network is not ours, the flow goes by the tunnel" tunnel
ip link set lanb up
"$HELPER" widelan 5 wan0 0.0.0.0/0 || fail "firc-routecheck widelan 5 wan0 0.0.0.0/0 with lanb up"
held "lanb up: a flow routed by its connection's mark stays in the tunnel" tunnel
ended=$("$HELPER" widesweep 5 wan0 0.0.0.0/0) || fail "firc-routecheck widesweep 5 wan0 0.0.0.0/0"
[ "$ended" = "ended=3" ] || fail "the sweep ends the three flows the group took to 10.10.2.2: got \"$ended\""
held "after the sweep the same flow reaches the segment" lanb
echo "PASS: a wide subnet rule leaves the router's own networks alone"
