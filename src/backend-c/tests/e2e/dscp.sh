#!/bin/sh
set -u
HERE=$(cd "$(dirname "$0")" && pwd)
BE=$(cd "$HERE/../.." && pwd)

if [ "${FIRC_DSCP_E2E_INNER:-}" != 1 ]; then
    make -s -C "$BE" build/host/fircd >/dev/null || exit 1
    T=$(mktemp -d)
    mkdir -p "$T/up" "$T/work"
    FIRC_DSCP_E2E_INNER=1 unshare -Urmn sh -c "mount -t tmpfs tmpfs /run && \
        mount -t overlay overlay -o lowerdir=/etc,upperdir=$T/up,workdir=$T/work /etc && \
        exec sh '$HERE/dscp.sh'"
    rc=$?
    chmod -R u+rwx "$T" 2>/dev/null
    rm -rf "$T"
    exit $rc
fi

FIRCD=$BE/build/host/fircd
N=dlan R=dfar
W=$(mktemp -d)
export FIRC_TUNNELS_CACHE_DIR="$W/cache" FIRC_UPDATE_DIR="$W/update" FIRC_HWID_PATH="$W/hwid"
pass=0 fail=0
check() {
    if [ "$2" = "$3" ]; then pass=$((pass + 1)); echo "ok   $1"; else
        fail=$((fail + 1)); printf 'FAIL %s\n  expected: %s\n  actual:   %s\n' "$1" "$2" "$3"
    fi
}
FP= EP= DP=
cleanup() {
    [ -n "$FP" ] && kill "$FP" 2>/dev/null && wait "$FP" 2>/dev/null
    for p in $EP $DP; do kill "$p" 2>/dev/null; done
    ip netns del $N 2>/dev/null
    ip netns del $R 2>/dev/null
    [ "$fail" = 0 ] || tail -n 60 "$W/fircd.log"
    rm -rf "$W"
}
trap cleanup EXIT
trap 'exit 1' INT TERM

ip link set lo up
sysctl -qw net.ipv4.ip_forward=1 net.ipv4.conf.all.rp_filter=0
ip netns add $N
ip link add l0 type veth peer name l1 netns $N
ip addr add 10.77.0.1/24 dev l0
ip link set l0 up
for i in 2 3 4; do ip netns exec $N ip addr add 10.77.0.$i/24 dev l1; done
ip netns exec $N ip link set l1 up
ip netns exec $N ip route add default via 10.77.0.1
ip netns add $R
ip netns exec $R sysctl -qw net.ipv4.conf.all.arp_ignore=0 net.ipv4.conf.default.arp_ignore=0
ip netns exec $R ip link set lo up
ip netns exec $R ip addr add 10.82.0.5/32 dev lo
n=0
for i in a0 b0 d0 p0; do
    n=$((n + 1))
    ip link add $i type veth peer name r$i netns $R
    sysctl -qw net.ipv6.conf.$i.disable_ipv6=1 net.ipv4.conf.$i.rp_filter=0
    ip addr add 10.78.$n.2/24 dev $i
    ip link set $i up
    ip netns exec $R ip addr add 10.78.$n.1/24 dev r$i
    ip netns exec $R ip link set r$i up
done
ip route add default via 10.78.3.1 dev d0
ip route add default via 10.78.4.1 dev p0 table 989
ip rule add fwmark 0xffffaaa lookup 989 priority 90
iptables-legacy -t mangle -A PREROUTING -s 10.77.0.3 -j MARK --set-xmark 0xffffaaa/0xffffffff
for i in d0 p0; do iptables-legacy -t nat -A POSTROUTING -o $i -j MASQUERADE; done

mkdir -p /etc/firc
cat > /etc/firc/firc.conf <<EOF
configVersion: 0.7.0
app:
  httpWeb:
    enabled: false
  dnsProxy:
    host:
      address: "127.0.0.1"
      port: 13632
    upstream:
      address: 127.0.0.1
      port: 15353
    disableRemap53: true
  netfilter:
    iptables:
      chainPrefix: FIRC_
  link: [l0]
EOF
groups() {
    cat > /etc/firc/groups.yaml <<EOF
configVersion: 0.7.0
groups:
  - id: 0000aa01
    name: first
    interface: a0
    enable: true
    rules:
      - { id: 0000ab01, type: domain, rule: a.test, enable: true }
      - { id: 0000ab02, type: subnet, rule: 0.0.0.0/0, proto: udp, ports: "9998-9999", enable: true }
  - id: 0000bb01
    name: marked
    interface: b0
    enable: true
    devices: { deny: [10.77.0.4] }
    rules:
      - { id: 0000bb02, type: dscp, rule: "46", enable: $1 }
  - id: 0000cc01
    name: provider
    interface: d0
    enable: true
    rules:
      - { id: 0000cc02, type: dscp, rule: "10", enable: $1 }
EOF
}
lines() { iptables-legacy-save -t mangle | sed -n '/^[-:]/{s/ \[.*//;s/ --save-mark .*//;p;}'; }
reload() {
    kill -HUP "$FP"
    i=0
    while [ $i -lt 100 ] && [ "$(lines | grep -c -- '--dscp')" != "$1" ]; do
        sleep 0.1
        i=$((i + 1))
    done
}

python3 -c '
import socket, struct
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.bind(("127.0.0.1", 15353))
while True:
    q, peer = s.recvfrom(512)
    end = q.index(b"\0", 12) + 5
    a = q[end - 3] == 1
    head = q[:2] + b"\x81\x80\0\1" + struct.pack("!H", a) + bytes(4)
    s.sendto(head + q[12:end] + (b"\xc0\x0c\0\1\0\1\0\0\0\x3c\0\4\x0a\x52\0\5" if a else b""), peer)' &
DP=$!
ip netns exec $R python3 -c '
import select, socket, sys
exits = {"10.78.1.2": "a", "10.78.2.2": "b", "10.78.3.2": "d", "10.78.4.2": "p"}
socks = {}
for port in (9997, 9998, 9999):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind(("10.82.0.5", port))
    socks[s] = port
print("up", flush=True)
while True:
    for s in select.select(list(socks), [], [])[0]:
        data, peer = s.recvfrom(99)
        left = exits.get(peer[0], "?")
        print(data.decode(), left, flush=True)
        if socks[s] != 9998:
            s.sendto(left.encode(), peer)' > "$W/far" &
EP=$!
i=0
while [ $i -lt 100 ] && [ ! -s "$W/far" ]; do
    sleep 0.1
    i=$((i + 1))
done

talk() {
    ip netns exec $N python3 -c '
import socket, sys
src, dst, port, name = sys.argv[1:5]
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.bind((src, int(name)))
s.settimeout(1 if port != "9998" else 0.1)
got = ""
for value in sys.argv[5:]:
    s.setsockopt(socket.IPPROTO_IP, socket.IP_TOS, int(value) * 4)
    s.sendto(name.encode(), (dst, int(port)))
    try:
        got += s.recv(9).decode()
    except OSError:
        got += "-"
print(got)' "$@"
}
seen() { sed -n "s/^$1 //p" "$W/far" | tr -d '\n'; }

groups false
"$FIRCD" --config /etc/firc/firc.conf >> "$W/fircd.log" 2>&1 &
FP=$!
i=0
while [ $i -lt 100 ] && ! grep -q 'netfilter pass (full).* (ok)' "$W/fircd.log"; do
    sleep 0.1
    i=$((i + 1))
done
check "the daemon wrote its rules" 1 "$(grep -c -m1 'netfilter pass (full).* (ok)' "$W/fircd.log")"
FAKE=$(python3 -c '
import socket
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.settimeout(5)
s.sendto(b"\0\1\1\0\0\1\0\0\0\0\0\0\1a\4test\0\0\1\0\1", ("127.0.0.1", 13632))
print(socket.inet_ntoa(s.recv(512)[-4:]))')
check "the domain of the first group has a fake address" 198.18 "$(echo "$FAKE" | cut -d. -f1,2)"
lines > "$W/before"
check "rules switched off leave nothing of theirs in the table" 0 "$(grep -ciE 'dscp|CONFIRMED' "$W/before")"
check "without the rules a mark changes nothing" "a d p" \
    "$(talk 10.77.0.2 10.82.0.5 9999 41001 46) $(talk 10.77.0.2 10.82.0.5 9997 41002 46) $(talk 10.77.0.3 10.82.0.5 9997 41003 46)"

groups true
reload 3
check "the kernel holds the chain as written" "-A FIRC_DSCP -m conntrack --ctdir REPLY -j RETURN
-A FIRC_DSCP -m connmark --mark 0x40020000/0x40ff0000 -j FIRC_0000bb01D
-A FIRC_DSCP -m connmark --mark 0x40030000/0x40ff0000 -j MARK --set-xmark 0x40030000/0x40ff0000
-A FIRC_DSCP -m conntrack --ctstatus CONFIRMED -j RETURN
-A FIRC_DSCP -m conntrack --ctstate INVALID -j RETURN
-A FIRC_DSCP -i d0 -j RETURN
-A FIRC_DSCP -i p0 -j RETURN
-A FIRC_DSCP -m addrtype --dst-type LOCAL -j RETURN
-A FIRC_DSCP -m mark ! --mark 0x40000000/0x40000000 -m dscp --dscp 0x2e -j FIRC_0000bb01D
-A FIRC_DSCP -m mark ! --mark 0x40000000/0x40000000 -m dscp --dscp 0x0a -j MARK --set-xmark 0x40030000/0x40ff0000
-A FIRC_DSCP -m dscp --dscp 0x0a -j CONNMARK" \
    "$(lines | grep '^-A FIRC_DSCP ')"
check "and the groups after it" "-A FIRC_GROUPS -j FIRC_DSCP
-A FIRC_GROUPS -m mark --mark 0x40020000/0x40ff0000 -j RETURN
-A FIRC_GROUPS -m mark --mark 0x40030000/0x40ff0000 -j RETURN
-A FIRC_GROUPS -j FIRC_0000aa01
-A FIRC_GROUPS -j FIRC_0000bb01
-A FIRC_GROUPS -j FIRC_0000cc01" "$(lines | grep '^-A FIRC_GROUPS ')"
check "the IPv6 table holds it too" 3 "$(ip6tables-legacy-save -t mangle | grep -c -- '--dscp')"

check "connections older than the rules stay where they were" "aa dd pp" \
    "$(talk 10.77.0.2 10.82.0.5 9999 41001 46 46) $(talk 10.77.0.2 10.82.0.5 9997 41002 46 46) $(talk 10.77.0.3 10.82.0.5 9997 41003 46 46)"
check "a mark wins over a subnet rule of everything" b "$(talk 10.77.0.2 10.82.0.5 9999 41004 46)"
check "and over the router's policy" bb "$(talk 10.77.0.3 10.82.0.5 9997 41005 46 0)"
check "a mark sends to the provider past the same rule" dd "$(talk 10.77.0.2 10.82.0.5 9999 41006 10 0)"
check "a mark wins over a domain" "a b d" \
    "$(talk 10.77.0.2 "$FAKE" 9997 41007 0) $(talk 10.77.0.2 "$FAKE" 9997 41008 46) $(talk 10.77.0.2 "$FAKE" 9997 41009 10)"
check "packets without the mark stay in their connection" bbbb "$(talk 10.77.0.2 10.82.0.5 9999 41010 46 0 0 10)"
check "a mark in the middle moves nothing" "aaa ddd" \
    "$(talk 10.77.0.2 10.82.0.5 9999 41011 0 46 10) $(talk 10.77.0.2 10.82.0.5 9997 41012 0 46 10)"
talk 10.77.0.2 10.82.0.5 9998 41013 0 46 10 >/dev/null
talk 10.77.0.2 10.82.0.5 9998 41014 46 0 10 >/dev/null
check "nor in a connection nobody has answered" "aaa bbb" "$(seen 41013) $(seen 41014)"
check "a refused device's mark says nothing" "aa dd" \
    "$(talk 10.77.0.4 10.82.0.5 9999 41015 46 46) $(talk 10.77.0.4 10.82.0.5 9997 41016 46 46)"

groups false
reload 0
check "with the rules gone their connections start anew" "a a p" \
    "$(talk 10.77.0.2 10.82.0.5 9999 41004 46) $(talk 10.77.0.2 10.82.0.5 9999 41006 10) $(talk 10.77.0.3 10.82.0.5 9997 41005 46)"
check "and the table is what it was" "$(cat "$W/before")" "$(lines)"

echo "dscp e2e: $pass passed, $fail failed"
[ "$fail" = 0 ]
