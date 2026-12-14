#!/bin/sh
# Packet-level DNS capture test. All addresses and firewall rules live in disposable namespaces.
set -eu
HERE=$(cd "$(dirname "$0")" && pwd)
BE=$(cd "$HERE/../.." && pwd)
if [ "${FIRC_FORCE_DNS_INNER:-}" != 1 ]; then
    make -s -C "$BE" build/host/fircd
    T=$(mktemp -d)
    trap 'rm -rf "$T"' EXIT
    mkdir -p "$T/up" "$T/work"
    FIRC_FORCE_DNS_INNER=1 unshare -Urmn sh -c "mount -t tmpfs tmpfs /run &&
        mount -t overlay overlay -o lowerdir=/etc,upperdir='$T/up',workdir='$T/work' /etc &&
        exec sh '$HERE/force_dns.sh'"
    exit $?
fi

W=$(mktemp -d)
FP= UP= EP=
cleanup() {
    for pid in "$FP" "$UP" "$EP"; do [ -z "$pid" ] || kill "$pid" 2>/dev/null || true; done
    for ns in fc fe; do ip netns pids "$ns" 2>/dev/null | xargs -r kill 2>/dev/null || true; done
    cat "$W/fircd.log" 2>/dev/null | tail -n 8
    rm -rf "$W"
}
trap cleanup EXIT
export FIRC_TUNNELS_CACHE_DIR="$W/cache" FIRC_UPDATE_DIR="$W/update" FIRC_HWID_PATH="$W/hwid"
ip link set lo up
ip netns add fc
ip netns add fe
ip link add lan0 type veth peer name client0 netns fc
ip link add wan0 type veth peer name server0 netns fe
ip addr add 10.70.0.1/24 dev lan0
ip -6 addr add fd70::1/64 dev lan0 nodad
ip addr add 8.8.8.1/24 dev wan0
ip -6 addr add 2001:db8:8::1/64 dev wan0 nodad
ip link set lan0 up
ip link set wan0 up
ip -n fc link set lo up
ip -n fc addr add 10.70.0.2/24 dev client0
ip -n fc -6 addr add fd70::2/64 dev client0 nodad
ip -n fc link set client0 up
ip -n fc route add default via 10.70.0.1
ip -n fc -6 route add default via fd70::1
ip -n fe link set lo up
ip -n fe addr add 8.8.8.8/24 dev server0
ip -n fe addr add 8.8.4.4/32 dev lo
ip -n fe -6 addr add 2001:db8:8::8/64 dev server0 nodad
ip -n fe -6 addr add 2001:db8:4::4/128 dev lo nodad
ip -n fe link set server0 up
ip -n fe route add default via 8.8.8.1
ip -n fe -6 route add default via 2001:db8:8::1
ip route add 8.8.4.4/32 via 8.8.8.8
ip -6 route add 2001:db8:4::4/128 via 2001:db8:8::8
sysctl -qw net.ipv4.ip_forward=1 net.ipv6.conf.all.forwarding=1

cat > "$W/dns.py" <<'PY'
import socket, struct, sys, threading
port, last = map(int, sys.argv[1:])
def response(q):
    off = 12
    while q[off]: off += q[off] + 1
    end = off + 5
    return q[:2] + b'\x81\x80\x00\x01\x00\x01\x00\x00\x00\x00' + q[12:end] + b'\xc0\x0c\x00\x01\x00\x01' + struct.pack('!I', 30) + b'\x00\x04' + bytes([203, 0, 113, last])
def tcp_conn(c):
    with c:
        f = c.makefile('rb')
        n = f.read(2)
        if len(n) != 2: return
        q = f.read(struct.unpack('!H', n)[0])
        a = response(q)
        c.sendall(struct.pack('!H', len(a)) + a)
def tcp():
    s = socket.socket(socket.AF_INET6, socket.SOCK_STREAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 0)
    s.bind(('::', port)); s.listen()
    while True:
        c, _ = s.accept()
        threading.Thread(target=tcp_conn, args=(c,), daemon=True).start()
threading.Thread(target=tcp, daemon=True).start()
s = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM)
s.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 0)
s.bind(('::', port))
while True:
    q, addr = s.recvfrom(4096)
    s.sendto(response(q), addr)
PY
python3 "$W/dns.py" 15353 42 &
UP=$!
ip netns exec fe python3 "$W/dns.py" 53 77 &
EP=$!
mkdir -p /etc/firc
cat > /etc/firc/firc.conf <<'EOF'
configVersion: 0.7.0
app:
  httpWeb: {enabled: false}
  dnsProxy:
    host: {address: '[::]', port: 3553}
    upstream: {address: 127.0.0.1, port: 15353}
    forceRemap53: true
    forceRemap53Exclude: [8.8.4.4/32, '2001:db8:8::8/128']
  link: [lan0]
EOF
printf 'configVersion: 0.7.0\ngroups: []\n' > /etc/firc/groups.yaml
"$BE/build/host/fircd" --config /etc/firc/firc.conf > "$W/fircd.log" 2>&1 &
FP=$!
client() { ip netns exec fc dig +time=3 +tries=1 +short "$@" capture.example A; }
check() {
    if [ "$2" != "$3" ]; then
        printf 'FAIL %s: expected %s, got %s\n' "$1" "$2" "$3"
        ip6tables-legacy -nvL
        ip -6 route
        ip -n fe -6 route
        ip -6 neigh
        ip -n fe -6 neigh
        ip netns exec fe ss -lnt
        exit 1
    fi
    echo "ok $1"
}
i=0
until [ "$(client @1.1.1.1 2>/dev/null || true)" = 203.0.113.42 ]; do
    i=$((i + 1)); [ "$i" -lt 15 ] || exit 1
done
for server in 1.1.1.1 8.8.8.8 2606:4700:4700::1111 2001:4860:4860::8888; do
    check "UDP to $server reaches firc" 203.0.113.42 "$(client "@$server")"
    check "TCP to $server reaches firc" 203.0.113.42 "$(client +tcp "@$server")"
done
check 'router DNS keeps its ordinary remap' 203.0.113.42 "$(client @10.70.0.1)"
check 'IPv4 exception keeps the chosen resolver' 203.0.113.77 "$(client +tcp @8.8.4.4)"
check 'IPv6 exception keeps the chosen resolver' 203.0.113.77 "$(client +tcp @2001:db8:8::8)"
check 'router OUTPUT is not captured' 203.0.113.77 "$(dig +time=1 +tries=1 +short @8.8.8.8 capture.example A)"
iptables-legacy -t nat -F FIRC_DNSOR
i=0
until [ "$(client @8.8.8.8 2>/dev/null || true)" = 203.0.113.42 ]; do
    i=$((i + 1)); [ "$i" -lt 15 ] || exit 1
done
echo 'ok capture recovers after a firmware-style rule wipe'
kill "$FP"
wait "$FP"
FP=
check 'clean stop restores the original DNS path' 203.0.113.77 "$(client @8.8.8.8)"
echo 'PASS forced DNS packet tests'
