#!/bin/sh
# shellcheck disable=SC2016,SC2086
set -u
skip() { echo "tun-loss: $1 — skipped"; exit 0; }
BIN="${TUNVLESS:-./out/tunvless}"
[ -x "$BIN" ] || skip "no binary $BIN (make)"
BIN="$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")"; export TUNVLESS="$BIN"
HERE="$(cd "$(dirname "$0")" && pwd)"
pass=0 fail=0
check() {
    if [ "$2" = "$3" ]; then pass=$((pass + 1)); echo "ok   $1"; else
        fail=$((fail + 1)); printf 'FAIL %s\n  expected: %s\n  actual:   %s\n' "$1" "$2" "$3"
    fi
}
wait_for() {
    i=0
    while [ $i -lt $(($2 * 10)) ]; do eval "$1" && return 0; sleep 0.1; i=$((i + 1)); done
    return 1
}
for t in ip tc python3 nsenter unshare awk sysctl; do command -v $t >/dev/null 2>&1 || skip "no $t"; done
if [ "${TUNLOSS_INNER:-}" != 1 ]; then
    [ "$(id -u)" = 0 ] || skip "needs root"
    unshare -nm true 2>/dev/null || skip "unshare -nm unavailable"
    TUNLOSS_INNER=1 exec unshare -nm sh "$0" "$@"
fi
mount --make-rprivate / 2>/dev/null
mount -t sysfs sysfs /sys 2>/dev/null || skip "cannot mount a private /sys"
ip link set lo up
tc qdisc add dev lo root netem delay 1ms 2>/dev/null || skip "netem unavailable (sch_netem)"
tc qdisc del dev lo root
sysctl -qw net.ipv4.ip_forward=1 net.ipv4.conf.all.rp_filter=0 net.ipv4.conf.default.rp_filter=0 \
    net.ipv6.conf.all.disable_ipv6=0 net.ipv6.conf.default.disable_ipv6=0 \
    net.ipv6.conf.all.forwarding=1 || skip "cannot turn forwarding on"

UUID=8f7d3b1a-2c4e-4f60-9a81-b5d7e6c30124
TARGET=203.0.113.7
TARGET6=2001:db8:9::9
tmp="$(mktemp -d)"
CPID="" NP="" MP="" CL=""
cleanup() {
    kill $CL $MP $NP $CPID 2>/dev/null
    if [ "$fail" != 0 ]; then echo "--- tunnel log (tail)"; tail -n 12 "$tmp/mod.log" 2>/dev/null; fi
    rm -rf "$tmp"
}
trap cleanup EXIT
trap 'exit 1' HUP INT TERM

unshare -n sleep 1800 & CPID=$!
wait_for '[ "$(readlink /proc/$CPID/ns/net)" != "$(readlink /proc/self/ns/net)" ]' 5 || skip "the client's namespace did not start"
C() { nsenter -t "$CPID" -n "$@"; }
tune() { C sysctl -qw "$1" || { fail=$((fail + 1)); echo "FAIL sysctl $1"; }; }
C sysctl -qw net.ipv4.tcp_congestion_control=cubic 2>/dev/null || skip "no CUBIC in the kernel (tcp_cubic)"
C sysctl -qw net.ipv4.tcp_congestion_control=bbr 2>/dev/null || skip "no BBR in the kernel (tcp_bbr)"
C sysctl -qw net.ipv6.conf.all.disable_ipv6=0 net.ipv6.conf.default.disable_ipv6=0
ip link add p0 type veth peer name c0 || skip "no veth"
ip link set c0 netns "$CPID"
ip link set p0 gso_max_segs 1 || skip "cannot limit a send to one segment"
C ip link set c0 gso_max_segs 1 || skip "cannot limit a send to one segment"
ip addr add 10.80.1.1/24 dev p0
ip -6 addr add fd00:80:1::1/64 dev p0 nodad
ip link set p0 up
C ip link set lo up
C ip addr add 10.80.1.2/24 dev c0
C ip -6 addr add fd00:80:1::2/64 dev c0 nodad
C ip link set c0 up
C ip route add default via 10.80.1.1
C ip -6 route add default via fd00:80:1::1
ip addr add 10.80.0.1/32 dev lo

python3 "$HERE/sigpipe-node.py" --bind 10.80.0.1 --port 10446 --uuid "$UUID" --answer-probes \
    >"$tmp/node.out" 2>>"$tmp/node.err" & NP=$!
if ! wait_for 'grep -q ready "$tmp/node.out"' 10; then
    fail=1; echo "FAIL the node did not start: $(tail -n 3 "$tmp/node.err")"; exit 1
fi
LINK="vless://$UUID@10.80.0.1:10446?security=none&type=tcp#node"
"$BIN" "$LINK" -d vl -r "$TARGET/32" >"$tmp/mod.log" 2>&1 & MP=$!
if ! wait_for 'ip route show "$TARGET/32" 2>/dev/null | grep -q "dev vl"' 20; then
    fail=1; echo "FAIL device vl or the route into it did not come up in 20 s"; exit 1
fi
ip -6 route replace "$TARGET6/128" dev vl
if ! wait_for 'grep -q "carries IPv6" "$tmp/mod.log"' 20; then
    fail=1; echo "FAIL the tunnel did not find IPv6 on the node in 20 s"; exit 1
fi

cat > "$tmp/up.py" <<'PY'
import array, signal, socket, struct, sys, time
host, size, limit = sys.argv[1], int(sys.argv[2]), int(sys.argv[3])
data = array.array("I", range(0, size, 4))
if sys.byteorder == "little":
    data.byteswap()
def late(*_):
    raise TimeoutError("cut after %d s" % limit)
signal.signal(signal.SIGALRM, late)
signal.alarm(limit)
s = socket.socket(socket.AF_INET6 if ":" in host else socket.AF_INET)
t0, done, why = time.monotonic(), size, ""
try:
    s.connect((host, 83))
    s.sendall(size.to_bytes(4, "big"))
    s.sendall(data)
    s.shutdown(socket.SHUT_WR)
    while s.recv(4096):
        pass
except OSError as e:
    done = struct.unpack_from("Q", s.getsockopt(socket.IPPROTO_TCP, socket.TCP_INFO, 256), 120)[0]
    why = " (%s)" % e
    s.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
print("%.1f%s" % (done * 8 / (time.monotonic() - t0) / 1e6, why))
PY

leg() {
    name="$1" ms="$2" fault="$3" size=$(($4 * 1000000)) min="$5" flows="$6" runs="$7"
    C tc qdisc replace dev c0 root netem delay "${ms}ms" $fault limit 100000 || fail=$((fail + 1))
    tc qdisc replace dev p0 root netem delay "${ms}ms" limit 100000 || fail=$((fail + 1))
    for host in "$TARGET" "$TARGET6"; do
        case $host in *:*) fam=IPv6 ;; *) fam=IPv4 ;; esac
        : >"$tmp/node.err"
        : >"$tmp/speeds"
        r=0
        while [ $r -lt "$runs" ]; do
            CL=""
            for i in $(seq "$flows"); do
                nsenter -t "$CPID" -n python3 "$tmp/up.py" "$host" "$size" $((size * 8 / min / 1000000 + 1)) \
                    >"$tmp/cl.$i" 2>&1 & CL="$CL $!"
            done
            wait $CL
            CL=""
            cat "$tmp"/cl.* >>"$tmp/speeds"
            rm -f "$tmp"/cl.*
            r=$((r + 1))
        done
        n=$((flows * runs))
        echo "  $fam, $name, Mbit/s: $(paste -sd ' ' "$tmp/speeds")"
        check "$fam, $name: $n x $size bytes arrive as sent" "$n x ok $size" \
            "$(grep -E '^(ok|bad) ' "$tmp/node.err" | sort | uniq -c | awk '{ printf "%s%s x %s %s", s, $1, $2, $3; s = ", " }')"
        check "$fam, $name: at least $min Mbit/s each" "$n of $n" \
            "$(awk -v m="$min" '$1 >= m && NF == 1 { n++ } END { print n + 0 }' "$tmp/speeds") of $n"
    done
}

leg "6 ms, 1% loss" 3 "loss 1%" 200 100 1 1
leg "6 ms, 1 ms jitter" 3 1ms 100 100 1 10
leg "84 ms, 0.5% loss" 42 "loss 0.5%" 20 10 1 1
tune net.ipv4.tcp_sack=0
leg "no SACK, 6 ms, 1 ms jitter" 3 1ms 100 50 1 1
tune net.ipv4.tcp_sack=1
leg "six at once, 6 ms, 1% loss" 3 "loss 1%" 50 20 6 1
tune net.ipv4.tcp_congestion_control=cubic
leg "CUBIC, 6 ms, 1 ms jitter" 3 1ms 100 50 1 3

echo "tun-loss: $pass ok, $fail fail"
[ "$fail" = 0 ]
