#!/bin/sh
set -u
HERE=$(cd "$(dirname "$0")" && pwd)
BE=$(cd "$HERE/../.." && pwd)

if [ "${FIRC_KEEPMARK_E2E_INNER:-}" != 1 ]; then
    make -s -C "$BE" build/host/fircd >/dev/null || exit 1
    T=$(mktemp -d)
    mkdir -p "$T/up" "$T/work"
    FIRC_KEEPMARK_E2E_INNER=1 unshare -Urmn sh -c "mount -t tmpfs tmpfs /run && \
        mount -t overlay overlay -o lowerdir=/etc,upperdir=$T/up,workdir=$T/work /etc && \
        exec sh '$HERE/keepmark.sh'"
    rc=$?
    chmod -R u+rwx "$T" 2>/dev/null
    rm -rf "$T"
    exit $rc
fi

FIRCD=$BE/build/host/fircd
N=klan R=kfar
HOTSPOT=_NDM_HOTSPOT_PREROUTING_MANGL
ALIAS=_NDM_HOTSPOT_PREROUTING_MANG
W=$(mktemp -d)
export FIRC_TUNNELS_CACHE_DIR="$W/cache" FIRC_UPDATE_DIR="$W/update" FIRC_HWID_PATH="$W/hwid"
pass=0 fail=0
check() {
    if [ "$2" = "$3" ]; then pass=$((pass + 1)); echo "ok   $1"; else
        fail=$((fail + 1)); printf 'FAIL %s\n  expected: %s\n  actual:   %s\n' "$1" "$2" "$3"
    fi
}
FP= EP=
cleanup() {
    [ -n "$FP" ] && kill -CONT "$FP" 2>/dev/null && kill "$FP" 2>/dev/null && wait "$FP" 2>/dev/null
    [ -n "$EP" ] && kill "$EP" 2>/dev/null
    ip netns del $N 2>/dev/null
    ip netns del $R 2>/dev/null
    [ "$fail" = 0 ] || tail -n 60 "$W/fircd.log"
    rm -rf "$W"
}
trap cleanup EXIT
trap 'exit 1' INT TERM

ip link set lo up
sysctl -qw net.ipv4.ip_forward=1
ip netns add $N
ip link add l0 type veth peer name l1 netns $N
ip addr add 10.77.0.1/24 dev l0
ip link set l0 up
ip netns exec $N ip addr add 10.77.0.2/24 dev l1
ip netns exec $N ip link set l1 up
ip netns exec $N ip route add default via 10.77.0.1
ip netns add $R
ip link add w0 type veth peer name w1 netns $R
ip netns exec $R ip addr add 10.78.0.1/24 dev w1
ip netns exec $R ip addr add 10.82.0.5/32 dev w1
ip netns exec $R ip link set w1 up
for i in p0 z0; do ip link add $i type dummy; done
for i in w0 p0 z0; do
    sysctl -qw net.ipv6.conf.$i.disable_ipv6=1
    ip link set $i up
done
ip addr add 10.78.0.2/24 dev w0
ip addr add 10.79.0.2/24 dev p0
ip addr add 10.80.0.2/24 dev z0
ip route add default dev p0
ip route add default dev z0 table 989
ip rule add fwmark 0x989 lookup 989 priority 90

iptables-legacy -t mangle -N $ALIAS
iptables-legacy -t mangle -A PREROUTING -d 10.84.0.5 -j MARK --set-xmark 0x989/0xffffffff
iptables-legacy -t mangle -A POSTROUTING -d 10.84.0.5 -j CONNMARK --set-xmark 0x40000000/0x40000000
iptables-legacy -t mangle -A $ALIAS -d 10.84.0.5 -j RETURN
iptables-legacy -t mangle -A $ALIAS -i l0 -j MARK --set-xmark 0xffffaaa/0xffffffff
iptables-legacy -t mangle -A $ALIAS -i l0 -j CONNMARK --save-mark
iptables-legacy -t mangle -A $ALIAS -i w0 -j CONNMARK --set-xmark 0xffffaaa/0xffffffff
iptables-legacy -t mangle -A PREROUTING -j $ALIAS
iptables-legacy -t mangle -A POSTROUTING -m mark ! --mark 0xf00faaa/0xbf00ffff -o w0 -p udp -j DROP
for i in w0 p0 z0; do iptables-legacy -t mangle -A POSTROUTING -o $i -p udp -j ACCEPT; done
python3 - "$ALIAS" "$HOTSPOT" <<'EOF' || exit 1
import ctypes, socket, struct, sys
old, new = (n.encode().ljust(30, b"\0") for n in sys.argv[1:])
libc = ctypes.CDLL(None, use_errno=True)
s = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_RAW)
info = bytearray(84)
info[:6] = b"mangle"
buf = (ctypes.c_char * 84).from_buffer(info)
size = ctypes.c_uint32(84)
assert libc.getsockopt(s.fileno(), 0, 64, buf, ctypes.byref(size)) == 0
hooks = bytes(info[32:76])
entries, length = struct.unpack("II", bytes(info[76:84]))
raw = bytearray(40 + length)
raw[:6] = b"mangle"
raw[32:36] = struct.pack("I", length)
buf = (ctypes.c_char * len(raw)).from_buffer(raw)
size = ctypes.c_uint32(len(raw))
assert libc.getsockopt(s.fileno(), 0, 65, buf, ctypes.byref(size)) == 0
blob = bytes(raw[40:])
assert blob.count(old) == 1
counters = ctypes.create_string_buffer(16 * entries)
head = b"mangle".ljust(32, b"\0") + hooks[:4] + struct.pack("II", entries, length) + hooks[4:]
head += struct.pack("=IQ", entries, ctypes.addressof(counters))
s.setsockopt(0, 64, head + blob.replace(old, new))
EOF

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
cat > /etc/firc/groups.yaml <<EOF
configVersion: 0.7.0
groups:
  - id: 0000aa01
    name: G0
    interface: w0
    enable: true
    rules:
      - { id: 0000ab01, type: subnet, rule: 10.82.0.0/24, enable: true }
  - id: 0000aa02
    name: G1
    interface: w0
    enable: true
    devices: { deny: [10.77.0.2] }
    rules:
      - { id: 0000ab02, type: subnet, rule: 10.85.0.0/24, enable: true }
EOF
"$FIRCD" --config /etc/firc/firc.conf >> "$W/fircd.log" 2>&1 &
FP=$!
i=0
while [ $i -lt 100 ] && ! grep -q 'netfilter pass (full).* (ok)' "$W/fircd.log"; do
    sleep 0.1
    i=$((i + 1))
done
check "the daemon wrote its rules" 1 "$(grep -c -m1 'netfilter pass (full).* (ok)' "$W/fircd.log")"

ip netns exec $R python3 -c '
import socket
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.bind(("10.82.0.5", 9999))
print(flush=True)
while True:
    s.sendto(*s.recvfrom(9))' > "$W/echo" &
EP=$!
i=0
while [ $i -lt 100 ] && [ ! -s "$W/echo" ]; do
    sleep 0.1
    i=$((i + 1))
done

send() {
    ip netns exec $N python3 -c '
import socket, sys
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.bind(("10.77.0.2", int(sys.argv[2])))
s.settimeout(0.3)
got = 0
for _ in range(5):
    s.sendto(b"x", (sys.argv[1], 9999))
    try:
        got += len(s.recv(9))
    except OSError:
        pass
print(got)' "$1" "$2"
}
hits() { iptables-legacy-save -c -t mangle | sed -n "s/^\[\([0-9]*\):[0-9]*\] -A $1 .*-j $2 .*/\1/p"; }
out() { iptables-legacy-save -c -t mangle | sed -n "s/^\[\([0-9]*\):[0-9]*\] -A POSTROUTING -o $1 -p udp -j ACCEPT\$/\1/p"; }

zero() { iptables-legacy -t mangle -Z; }

zero
check "every packet of a group's flow is answered" 5 "$(send 10.82.0.5 40000)"
check "the firmware's chain stamps only its first packet" 1 "$(hits "$HOTSPOT -i l0" CONNMARK)"
check "and none of the answers" 0 "$(hits "$HOTSPOT -i w0" CONNMARK)"
check "and every packet leaves by the group's interface with the policy's bits still in its mark" "5 0" "$(out w0) $(out p0)"

zero
send 10.83.0.5 40001 >/dev/null
check "a flow of no group is stamped on every packet" 5 "$(hits "$HOTSPOT -i l0" CONNMARK)"
check "and leaves by the default route" 5 "$(out p0)"

zero
send 10.84.0.5 40002 >/dev/null
check "a flow another program marked keeps the mark of its packets" 5 "$(out z0)"

iptables-legacy -t nat -A PREROUTING -d 10.77.0.1 -p udp --dport 9999 -j DNAT --to-destination 10.82.0.7
zero
send 10.77.0.1 40005 >/dev/null
check "a port forward into a group's subnet, asked by the router's own address, is not the group's" "0 5" "$(out w0) $(out p0)"

kill -STOP "$FP"
iptables-legacy -t mangle -F FIRC_0000aa01
iptables-legacy -t mangle -F FIRC_0000aa02
zero
send 10.82.0.5 40000 >/dev/null
check "with the marks gone a group's running flow is stopped" "0 0" "$(out w0) $(out p0)"
send 10.82.0.5 40003 >/dev/null
check "and so is a new one" "0 0" "$(out w0) $(out p0)"
send 10.83.0.5 40004 >/dev/null
check "while a flow of no group leaves by the default route" "0 5" "$(out w0) $(out p0)"
send 10.85.0.5 40006 >/dev/null
check "and one of a device the group does not take does too" "0 10" "$(out w0) $(out p0)"

iptables-legacy -t filter -F FIRC_0000aa01G
zero
send 10.82.0.5 40000 >/dev/null
check "a flow no group takes any more leaves by the default route" "0 5" "$(out w0) $(out p0)"

echo "keepmark e2e: $pass passed, $fail failed"
[ "$fail" = 0 ]
