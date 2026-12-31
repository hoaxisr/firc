#!/bin/sh
set -u
skip() { echo "desync-dial: $1 — cannot run"; exit 77; }
HERE="$(cd "$(dirname "$0")" && pwd)"
BIN="${TUNVLESS:-$HERE/../out/tunvless}"
[ -x "$BIN" ] || skip "no binary $BIN"
BIN="$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")"
PRE="${DSYMEMPRE:-$HERE/../out/tests/dsymempre}"
[ -x "$PRE" ] || skip "no preload tool $PRE (make out/tests/dsymempre)"
PRE="$(cd "$(dirname "$PRE")" && pwd)/$(basename "$PRE")"

for t in ip tc python3 unshare mount iptables openssl; do command -v $t >/dev/null 2>&1 || skip "no $t"; done

if [ "${DSY_INNER:-}" != 1 ]; then
    NS=-mn
    [ "$(id -u)" = 0 ] || NS=-Urmn
    unshare $NS true 2>/dev/null || skip "unshare $NS unavailable"
    DSY_INNER=1 TUNVLESS="$BIN" DSYMEMPRE="$PRE" exec unshare $NS sh "$0" "$@"
fi
mount -t tmpfs none /run 2>/dev/null || skip "cannot mount tmpfs on /run"
ip link set lo up 2>/dev/null

tmp="$(mktemp -d)"
pass=0 fail=0
PP="" TP="" TUN_EXTRA=""
cleanup() {
    exec 7>&- 2>/dev/null
    [ -n "$TP" ] && kill "$TP" 2>/dev/null
    [ -n "$PP" ] && kill "$PP" 2>/dev/null
    [ -n "$PP2" ] && kill "$PP2" 2>/dev/null
    ip netns del dsd-c 2>/dev/null
    ip netns del dsd-r 2>/dev/null
    ip netns del dsd-s 2>/dev/null
    if [ "$fail" != 0 ]; then echo "--- tunvless log"; tail -n 40 "$tmp/tun.log" 2>/dev/null; fi
    rm -rf "$tmp"
}
trap cleanup EXIT
trap 'exit 1' INT TERM

check() {
    if [ "$2" = "$3" ]; then pass=$((pass + 1)); echo "ok   $1"; else
        fail=$((fail + 1)); printf 'FAIL %s\n  expected: %s\n  actual:   %s\n' "$1" "$2" "$3"
    fi
}
wait_in() {
    i=0
    while [ $i -lt 50 ] && ! grep -qF "$2" "$1" 2>/dev/null; do sleep 0.2; i=$((i + 1)); done
}

openssl req -x509 -newkey rsa:2048 -nodes -keyout "$tmp/k.pem" -out "$tmp/c.pem" -days 2 -subj /CN=dsd.test >/dev/null 2>&1 \
    || skip "openssl cert"

for n in c r s; do ip netns add dsd-$n || skip "netns add"; done
ip netns exec dsd-s tc qdisc add dev lo root netem delay 1ms || skip "netem"
ip netns exec dsd-s tc qdisc del dev lo root
ip link add vc type veth peer name vr1
ip link add vs type veth peer name vr2
ip link set vc netns dsd-c; ip link set vr1 netns dsd-r
ip link set vs netns dsd-s; ip link set vr2 netns dsd-r
ip netns exec dsd-c ip addr add 10.77.0.1/24 dev vc
ip netns exec dsd-c ip link set vc up
ip netns exec dsd-c ip link set lo up
ip netns exec dsd-c ip route add 198.18.0.0/15 via 10.77.0.2
ip netns exec dsd-r ip addr add 10.77.0.2/24 dev vr1
ip netns exec dsd-r ip addr add 10.78.0.1/24 dev vr2
ip netns exec dsd-r ip link set vr1 up
ip netns exec dsd-r ip link set vr2 up
ip netns exec dsd-r ip link set lo up
ip netns exec dsd-r sysctl -qw net.ipv4.ip_forward=1
ip netns exec dsd-s ip addr add 10.78.0.2/24 dev vs
ip netns exec dsd-s ip addr add 10.78.0.3/24 dev vs
ip netns exec dsd-s ip link set vs up
ip netns exec dsd-s ip link set lo up
ip netns exec dsd-r ip -6 addr add fd00:78::1/64 dev vr2 nodad 2>/dev/null
ip netns exec dsd-s ip -6 addr add fd00:78::2/64 dev vs nodad 2>/dev/null
ip netns exec dsd-r iptables -t nat -A PREROUTING -i vr1 -p tcp --dport 443 -j REDIRECT --to-ports 3600 \
    || skip "iptables REDIRECT"

mkfifo "$tmp/in"
EV="$tmp/ev"

start_peer() {
    [ -n "$PP" ] && { kill "$PP" 2>/dev/null; wait "$PP" 2>/dev/null; PP=""; }
    rm -f "$tmp/peer.out"
    ip netns exec dsd-s python3 -I "$HERE/desync-dpi-peer.py" "${2:-10.78.0.2}" 443 "$tmp/c.pem" "$tmp/k.pem" \
        "$1" vs 10.78.0.1 >"$tmp/peer.out" 2>"$tmp/peer.err" &
    PP=$!
    wait_in "$tmp/peer.out" READY
}

push_map() {
    before="$(grep -c '"type":"map"' "$EV" 2>/dev/null)"
    printf 'map\n%s\n\n' "$1" >&7
    i=0
    while [ $i -lt 30 ] && [ "$(grep -c '"type":"map"' "$EV" 2>/dev/null)" -le "$before" ]; do
        sleep 0.2
        i=$((i + 1))
    done
}

push_pins() {
    before="$(grep -c '"type":"pins"' "$EV" 2>/dev/null)"
    printf 'pinall\n%s\n\n' "$1" >&7
    i=0
    while [ $i -lt 30 ] && [ "$(grep -c '"type":"pins"' "$EV" 2>/dev/null)" -le "$before" ]; do
        sleep 0.2
        i=$((i + 1))
    done
}

stop_tun() {
    [ -n "$TP" ] && { kill "$TP" 2>/dev/null; wait "$TP" 2>/dev/null; TP=""; }
}

start_tun() {
    [ -n "$TP" ] && { kill "$TP" 2>/dev/null; wait "$TP" 2>/dev/null; TP=""; }
    : >"$EV"
    ip netns exec dsd-r "$BIN" --desync --desync-mem "$1" --control -d dsd0 -m "${2:-4660}" \
        --tcp-port 3600 --tcp-pool 198.18.0.0/15 $TUN_EXTRA <"$tmp/in" >"$EV" 2>>"$tmp/tun.log" &
    TP=$!
    wait_in "$EV" '"ready"'
    ip netns exec dsd-r ip route replace 198.18.0.0/15 dev dsd0 2>/dev/null
    printf 'map\n198.18.0.5 10.78.0.2\n\n' >&7
    wait_in "$EV" '"type":"map"'
}

exec 7<>"$tmp/in"

start_tun "$tmp/mem.bin"
check "nodeless desync tunnel reports ready" '{"type":"ready","proto":1,"version":"'"$("$BIN" -V | sed 's/^tunvless //')"'","dev":"dsd0","tcpPort":3600,"tcpPort6":0}' "$(grep '"ready"' "$EV" | head -1)"
check "the memory file is created at start" yes "$([ -s "$tmp/mem.bin" ] && echo yes || echo no)"
check "a map command is acknowledged" '{"type":"map","count":1}' "$(grep '"type":"map"' "$EV" | head -1)"

CLIENT='
import socket, ssl, sys
ctx = ssl.create_default_context()
ctx.check_hostname = False
ctx.verify_mode = ssl.CERT_NONE
s = socket.create_connection(("198.18.0.5", 443), 8)
t = ctx.wrap_socket(s, server_hostname="dsd.test")
msg = bytes(range(256)) * 800
t.sendall(msg)
got = b""
while len(got) < len(msg):
    d = t.recv(65536)
    if not d:
        break
    got += d
t.sendall(b"bye")
tail = t.recv(16)
print("OK" if got == msg and tail == b"bye" else "BAD %d %r" % (len(got), tail))
'
start_peer echo
check "a TLS flow through the redirect relays both ways" OK \
    "$(ip netns exec dsd-c timeout 20 python3 -I -c "$CLIENT" 2>&1 | tail -n 1)"
check "a second flow also relays" OK \
    "$(ip netns exec dsd-c timeout 20 python3 -I -c "$CLIENT" 2>&1 | tail -n 1)"

HOLD='
import socket, ssl, time
ctx = ssl.create_default_context()
ctx.check_hostname = False
ctx.verify_mode = ssl.CERT_NONE
t = ctx.wrap_socket(socket.create_connection(("198.18.0.5", 443), 8), server_hostname="dsd.test")
t.sendall(b"ping")
print("UP" if t.recv(16) == b"ping" else "BAD", flush=True)
time.sleep(4)
'
ip netns exec dsd-c timeout 20 python3 -I -c "$HOLD" >"$tmp/hold.out" 2>&1 &
HP=$!
wait_in "$tmp/hold.out" UP
printf 'flows 41\n' >&7
wait_in "$EV" '"type":"flowend","req":41'
check "flows: the open desync flow is named by its client and its strategy" 1 \
    "$(grep -cE '^flow 41 tcp 10\.77\.0\.1 [0-9]+ 198\.18\.0\.5 443 strategy [a-z0-9:_.-]+$' "$EV")"
check "flows: the list ends with its count" '{"type":"flowend","req":41,"count":1}' \
    "$(grep '"type":"flowend","req":41' "$EV")"
wait "$HP" 2>/dev/null

CLIENT_RAW='
import socket
s = socket.create_connection(("198.18.0.5", 443), 8)
msg = b"GET / HTTP/1.1\r\nHost: x.test\r\n\r\n"
s.sendall(msg)
got = b""
while len(got) < len(msg):
    d = s.recv(4096)
    if not d:
        break
    got += d
print("OK" if got == msg else "BAD %r" % got)
'
start_peer plain
check "passthrough_non_tls reaches the server verbatim" OK \
    "$(ip netns exec dsd-c timeout 20 python3 -I -c "$CLIENT_RAW" 2>&1 | tail -n 1)"

CLIENT_NOSNI='
import socket, struct
body = b"\x03\x03" + b"\x00" * 32 + b"\x00" + b"\x00\x02\x00\x2f" + b"\x01\x00" + b"\x00\x00"
hs = b"\x01" + struct.pack(">I", len(body))[1:] + body
rec = b"\x16\x03\x01" + struct.pack(">H", len(hs)) + hs
s = socket.create_connection(("198.18.0.5", 443), 8)
s.sendall(rec)
got = b""
while len(got) < len(rec):
    d = s.recv(4096)
    if not d:
        break
    got += d
print("OK" if got == rec else "BAD %r" % got)
'
start_peer plain
check "passthrough_no_sni reaches the server verbatim" OK \
    "$(ip netns exec dsd-c timeout 20 python3 -I -c "$CLIENT_NOSNI" 2>&1 | tail -n 1)"

CLIENT_SLOW='
import socket, time
s = socket.create_connection(("198.18.0.5", 443), 8)
s.sendall(b"\x16\x03\x01\x02\x00")
got = s.recv(64)
s.sendall(b"more")
echo = b""
deadline = time.time() + 3
while b"more" not in echo and time.time() < deadline:
    d = s.recv(64)
    if not d:
        break
    echo += d
print("OK" if got.startswith(b"HELLO") and b"more" in echo else "BAD %r %r" % (got, echo))
'
start_peer greet
check "passthrough_slow_hello (server speaks first) relays" OK \
    "$(ip netns exec dsd-c timeout 20 python3 -I -c "$CLIENT_SLOW" 2>&1 | tail -n 1)"

CLIENT_SINK='
import hashlib, socket, struct, sys
s = socket.create_connection((sys.argv[1], 443), 20)
msg = bytes(range(256)) * (int(sys.argv[2]) // 256)
s.sendall(struct.pack("!Q", len(msg)) + msg)
got = b""
while True:
    d = s.recv(4096)
    if not d:
        break
    got += d
want = ("%d %s\n" % (len(msg), hashlib.sha256(msg).hexdigest())).encode()
print("OK" if got == want else "BAD %r" % got)
'
start_peer slowsink
check "an upload to a server that reads slowly arrives whole" OK \
    "$(ip netns exec dsd-c timeout 20 python3 -I -c "$CLIENT_SINK" 198.18.0.5 8388608 2>&1 | tail -n 1)"
CLIENT_HALF='
import hashlib, socket, struct, threading
bad = []
def one(size):
    try:
        s = socket.create_connection(("198.18.0.5", 443), 20)
        msg = bytes(range(256)) * (size // 256)
        s.sendall(struct.pack("!Q", (1 << 64) - 1) + msg)
        s.shutdown(socket.SHUT_WR)
        got = b""
        while True:
            d = s.recv(4096)
            if not d:
                break
            got += d
        if got != ("%d %s\n" % (len(msg), hashlib.sha256(msg).hexdigest())).encode():
            bad.append(size)
    except Exception:
        bad.append(size)
ts = [threading.Thread(target=one, args=(k * 4096,)) for k in range(1, 65)]
for t in ts:
    t.start()
for t in ts:
    t.join()
print("OK" if not bad else "BAD %d of 64" % len(bad))
'
check "half-closed uploads to a server that reads slowly get the whole answer" OK \
    "$(ip netns exec dsd-c timeout 30 python3 -I -c "$CLIENT_HALF" 2>&1 | tail -n 1)"

check "no profile is recorded for the passthrough flows" 0 \
    "$(python3 -I "$HERE/dsymemdump.py" "$tmp/mem.bin" dsd.test total 2>/dev/null)"

"$PRE" "$tmp/memb.bin" dsd.test 6 || skip "preload memb"
start_tun "$tmp/memb.bin"
start_peer dpi
CLIENT_DPI='
import socket, ssl
ctx = ssl.create_default_context()
ctx.check_hostname = False
ctx.verify_mode = ssl.CERT_NONE
s = socket.create_connection(("198.18.0.5", 443), 10)
t = ctx.wrap_socket(s, server_hostname="dsd.test")
t.sendall(b"ping")
got = t.recv(16)
print("OK" if got == b"ping" else "BAD %r" % got)
'
check "opens_through_reset_dpi_one_attempt gets a server response" OK \
    "$(ip netns exec dsd-c timeout 20 python3 -I -c "$CLIENT_DPI" 2>&1 | tail -n 1)"
sleep 0.5
check "the DPI case makes exactly one upstream connection" 1 \
    "$(grep -c '^ACCEPT' "$tmp/peer.out" 2>/dev/null)"
stop_tun
check "dsymem records exactly one win on the winning profile" "6 2 2" \
    "$(python3 -I "$HERE/dsymemdump.py" "$tmp/memb.bin" dsd.test win 2>/dev/null)"

"$PRE" "$tmp/memc.bin" dsd.test 6 || skip "preload memc"
start_tun "$tmp/memc.bin"
start_peer alert
CLIENT_ALERT='
import socket, ssl
ctx = ssl.create_default_context()
ctx.check_hostname = False
ctx.verify_mode = ssl.CERT_NONE
s = socket.create_connection(("198.18.0.5", 443), 10)
try:
    ctx.wrap_socket(s, server_hostname="dsd.test")
    print("NOALERT")
except ssl.SSLError as e:
    print("ALERT" if "alert" in str(e).lower() else "SSLERR")
except Exception as e:
    print("ERR %r" % e)
'
check "alert_passed_not_retried delivers the alert to the client" ALERT \
    "$(ip netns exec dsd-c timeout 20 python3 -I -c "$CLIENT_ALERT" 2>&1 | tail -n 1)"
sleep 0.5
check "the alert case makes exactly one upstream connection" 1 \
    "$(grep -c '^ACCEPT' "$tmp/peer.out" 2>/dev/null)"
stop_tun
check "dsymem records the alert as a failure" "6 1 2" \
    "$(python3 -I "$HERE/dsymemdump.py" "$tmp/memc.bin" dsd.test fail 2>/dev/null)"

"$PRE" "$tmp/memv.bin" dsd.test 6 || skip "preload memv"
start_tun "$tmp/memv.bin"
start_peer echo fd00:78::2
push_map "198.18.0.6 fd00:78::2"
CLIENT_V6='
import socket, ssl
ctx = ssl.create_default_context()
ctx.check_hostname = False
ctx.verify_mode = ssl.CERT_NONE
s = socket.create_connection(("198.18.0.6", 443), 10)
t = ctx.wrap_socket(s, server_hostname="dsd.test")
t.sendall(b"v6ping")
got = t.recv(16)
print("OK" if got == b"v6ping" else "BAD %r" % got)
'
check "a v6-key TLS flow relays untouched even with a ranked profile" OK \
    "$(ip netns exec dsd-c timeout 20 python3 -I -c "$CLIENT_V6" 2>&1 | tail -n 1)"
sleep 0.5
check "the v6 flow is never played and records nothing" "6 1 1" \
    "$(python3 -I "$HERE/dsymemdump.py" "$tmp/memv.bin" dsd.test win 2>/dev/null)"

rm -f "$tmp/mem1.bin"
start_tun "$tmp/mem1.bin"
start_peer dpi
check "opens_through_reset_dpi (cold) gets a server response after a replay" OK \
    "$(ip netns exec dsd-c timeout 20 python3 -I -c "$CLIENT_DPI" 2>&1 | tail -n 1)"
sleep 0.5
A1="$(grep -c '^ACCEPT' "$tmp/peer.out" 2>/dev/null)"
check "the cold DPI flow makes a second connection (replay in the capture)" yes \
    "$([ "${A1:-0}" -ge 2 ] && echo yes || echo no)"
stop_tun
check "dsymem records the pass-through loss and one win after the cold replay" "1 2" \
    "$(python3 -I "$HERE/dsymemdump.py" "$tmp/mem1.bin" dsd.test sum 2>/dev/null)"

CLIENT_EXH='
import socket, ssl
ctx = ssl.create_default_context()
ctx.check_hostname = False
ctx.verify_mode = ssl.CERT_NONE
s = socket.create_connection(("198.18.0.5", 443), 10)
try:
    t = ctx.wrap_socket(s, server_hostname="dsd.test")
    t.sendall(b"ping")
    print("OK" if t.recv(16) == b"ping" else "BAD")
except Exception:
    print("RESET")
'

rm -f "$tmp/mem2.bin"
start_tun "$tmp/mem2.bin"
start_peer dpi
check "learns_then_reuses: the first flow opens (replay)" OK \
    "$(ip netns exec dsd-c timeout 20 python3 -I -c "$CLIENT_DPI" 2>&1 | tail -n 1)"
sleep 0.5
B2="$(grep -c '^ACCEPT' "$tmp/peer.out" 2>/dev/null)"
R2="$(ip netns exec dsd-c timeout 20 python3 -I -c "$CLIENT_DPI" 2>&1 | tail -n 1)"
sleep 0.5
A2="$(grep -c '^ACCEPT' "$tmp/peer.out" 2>/dev/null)"
check "learns_then_reuses: the second flow also opens" OK "$R2"
check "learns_then_reuses: the second flow opens in one attempt (no replay)" 1 "$((A2 - B2))"
stop_tun

rm -f "$tmp/mem6.bin"
start_tun "$tmp/mem6.bin"
start_peer dpi
check "save_and_reload: a cold flow learns a winner" OK \
    "$(ip netns exec dsd-c timeout 20 python3 -I -c "$CLIENT_DPI" 2>&1 | tail -n 1)"
sleep 0.5
stop_tun
start_tun "$tmp/mem6.bin"
B6="$(grep -c '^ACCEPT' "$tmp/peer.out" 2>/dev/null)"
R6="$(ip netns exec dsd-c timeout 20 python3 -I -c "$CLIENT_DPI" 2>&1 | tail -n 1)"
sleep 0.5
A6="$(grep -c '^ACCEPT' "$tmp/peer.out" 2>/dev/null)"
check "save_and_reload: the flow after reload opens" OK "$R6"
check "save_and_reload: the reloaded winner opens in one attempt" 1 "$((A6 - B6))"
stop_tun

rm -f "$tmp/mem3.bin"
start_tun "$tmp/mem3.bin"
start_peer rstall
check "exhaustion_resets_client: the client is reset, not hung" RESET \
    "$(ip netns exec dsd-c timeout 20 python3 -I -c "$CLIENT_EXH" 2>&1 | tail -n 1)"
sleep 0.5
check "exhaustion makes max_attempts upstream connections" 3 \
    "$(grep -c '^ACCEPT' "$tmp/peer.out" 2>/dev/null)"
stop_tun
check "exhaustion records the losses, the pass-through one too" "0 3" \
    "$(python3 -I "$HERE/dsymemdump.py" "$tmp/mem3.bin" dsd.test sum 2>/dev/null)"

rm -f "$tmp/mem3b.bin"
start_tun "$tmp/mem3b.bin"
start_peer rstall
cpids=""
for i in 1 2 3; do
    ip netns exec dsd-c timeout 20 python3 -I -c "$CLIENT_EXH" >"$tmp/c$i.out" 2>&1 &
    cpids="$cpids $!"
done
for p in $cpids; do wait "$p"; done
sleep 0.5
check "exhaustion: a non-probe flow (slots full) stops after one attempt" 7 \
    "$(grep -c '^ACCEPT' "$tmp/peer.out" 2>/dev/null)"
stop_tun

"$PRE" "$tmp/mem5.bin" dsd.test 6 || skip "preload mem5"
ip netns exec dsd-r iptables -t mangle -A OUTPUT -d 10.78.0.2 -p tcp --syn -m mark --mark 4660 -m comment --comment msyn \
    || skip "iptables mangle mark"
ip netns exec dsd-r iptables -t mangle -A OUTPUT -d 10.78.0.2 -p tcp ! --syn -m mark --mark 4660 -m comment --comment mdat
ip netns exec dsd-r iptables -t mangle -A OUTPUT -d 10.78.0.2 -p tcp --syn -m mark --mark 0 -m comment --comment usyn
ip netns exec dsd-r iptables -t mangle -A OUTPUT -d 10.78.0.2 -p tcp ! --syn -m mark --mark 0 -m comment --comment udat
mcount() { ip netns exec dsd-r iptables -t mangle -L OUTPUT -nvx 2>/dev/null | awk -v c="$1" 'index($0, c){print $1; exit}'; }

ip netns exec dsd-r iptables -t mangle -Z OUTPUT
start_tun "$tmp/mem5.bin" 4660
start_peer dpi
check "fakes_share_mark: the marked flow opens" OK \
    "$(ip netns exec dsd-c timeout 20 python3 -I -c "$CLIENT_DPI" 2>&1 | tail -n 1)"
sleep 0.5
stop_tun
ms="$(mcount msyn)"; md="$(mcount mdat)"; us="$(mcount usyn)"
check "fakes_share_mark: the real SYN carries the process mark" yes \
    "$([ "${ms:-0}" -ge 1 ] && echo yes || echo no)"
check "fakes_share_mark: the injected fakes carry the process mark" yes \
    "$([ "${md:-0}" -ge 2 ] && echo yes || echo no)"
check "fakes_share_mark: the marked flow sends nothing unmarked" 0 "${us:-x}"

ip netns exec dsd-r iptables -t mangle -Z OUTPUT
start_tun "$tmp/mem5.bin" 0
start_peer dpi
check "fakes_share_mark: the unmarked flow opens" OK \
    "$(ip netns exec dsd-c timeout 20 python3 -I -c "$CLIENT_DPI" 2>&1 | tail -n 1)"
sleep 0.5
stop_tun
us2="$(mcount usyn)"; ud2="$(mcount udat)"; ms2="$(mcount msyn)"
check "fakes_share_mark: the default flow leaves its SYN unmarked" yes \
    "$([ "${us2:-0}" -ge 1 ] && echo yes || echo no)"
check "fakes_share_mark: the default flow leaves its fakes unmarked" yes \
    "$([ "${ud2:-0}" -ge 2 ] && echo yes || echo no)"
check "fakes_share_mark: the default flow carries no process mark" 0 "${ms2:-x}"

CLIENT_B='
import socket, ssl
ctx = ssl.create_default_context()
ctx.check_hostname = False
ctx.verify_mode = ssl.CERT_NONE
s = socket.create_connection(("198.18.0.7", 443), 5)
t = ctx.wrap_socket(s, server_hostname="dsd.test")
t.sendall(b"bflow")
print("OK" if t.recv(16) == b"bflow" else "BAD")
'
rm -f "$tmp/mem4.bin"
start_tun "$tmp/mem4.bin"
push_map "198.18.0.7 10.78.0.3"
start_peer rstall
rm -f "$tmp/peerB.out"
ip netns exec dsd-s python3 -I "$HERE/desync-dpi-peer.py" 10.78.0.3 443 "$tmp/c.pem" "$tmp/k.pem" echo vs 10.78.0.1 \
    >"$tmp/peerB.out" 2>"$tmp/peerB.err" &
PP2=$!
wait_in "$tmp/peerB.out" READY
ip netns exec dsd-c timeout 30 python3 -I -c "$CLIENT_EXH" >"$tmp/a.out" 2>&1 &
APID=$!
wait_in "$tmp/peer.out" "ACCEPT 1"
ip netns exec dsd-r iptables -A OUTPUT -d 10.78.0.2 -p tcp --syn -j DROP
t0="$(date +%s.%N)"
RB="$(ip netns exec dsd-c timeout 10 python3 -I -c "$CLIENT_B" 2>&1 | tail -n 1)"
t1="$(date +%s.%N)"
sleep 1.5
AOUT="$(cat "$tmp/a.out" 2>/dev/null)"
AACC="$(grep -c '^ACCEPT' "$tmp/peer.out" 2>/dev/null)"
kill "$APID" 2>/dev/null
ip netns exec dsd-r iptables -D OUTPUT -d 10.78.0.2 -p tcp --syn -j DROP 2>/dev/null
check "retry_does_not_block_loop: flow B relays while A's retry hangs" OK "$RB"
check "retry_does_not_block_loop: flow B is not blocked by A" yes \
    "$(awk -v a="$t0" -v b="$t1" 'BEGIN{print (b-a < 2.0) ? "yes" : "no"}')"
check "retry_does_not_block_loop: A connected once then its retry is blackholed" 1 "${AACC:-x}"
check "retry_does_not_block_loop: A is still hung on its retry, not failed" "" "$AOUT"
stop_tun

"$PRE" "$tmp/memf.bin" dsd.test 6 0:f || skip "preload memf"
ip netns exec dsd-r sysctl -qw net.ipv4.tcp_timestamps=0
start_tun "$tmp/memf.bin"
start_peer rstcap
check "fail_closed_after_attempt: the client is reset, not relayed" RESET \
    "$(ip netns exec dsd-c timeout 20 python3 -I -c "$CLIENT_EXH" 2>&1 | tail -n 1)"
sleep 2
check "fail_closed_after_attempt: no plaintext hello reaches the server" 0 \
    "$(grep -c '^PLAIN1' "$tmp/peer.out" 2>/dev/null)"
stop_tun
ip netns exec dsd-r sysctl -qw net.ipv4.tcp_timestamps=1

CLIENT_FIN='
import socket, ssl
ctx = ssl.create_default_context()
ctx.check_hostname = False
ctx.verify_mode = ssl.CERT_NONE
inb, outb = ssl.MemoryBIO(), ssl.MemoryBIO()
b = ctx.wrap_bio(inb, outb, server_hostname="dsd.test")
try:
    b.do_handshake()
except ssl.SSLWantReadError:
    pass
hello = outb.read()
s = socket.create_connection(("198.18.0.5", 443), 10)
s.sendall(hello)
s.settimeout(20)
try:
    d = s.recv(64)
    print("FIN" if d == b"" else "DATA %r" % d)
except ConnectionResetError:
    print("RESET")
except Exception as e:
    print("OTHER %r" % e)
'
rm -f "$tmp/memfin.bin"
start_tun "$tmp/memfin.bin"
start_peer finclose
check "fail_closed_on_fin: a graceful upstream FIN still resets the client" RESET \
    "$(ip netns exec dsd-c timeout 25 python3 -I -c "$CLIENT_FIN" 2>&1 | tail -n 1)"
sleep 0.5
check "fail_closed_on_fin makes max_attempts upstream connections" 3 \
    "$(grep -c '^ACCEPT' "$tmp/peer.out" 2>/dev/null)"
stop_tun

ip netns exec dsd-s iptables -A INPUT -p tcp --dport 443 -m length --length 100:65535 -j REJECT --reject-with tcp-reset \
    || skip "iptables REJECT"
rm -f "$tmp/memrej.bin"
"$PRE" "$tmp/memrej.bin" dsd.test 62:f || skip "preload memrej"
: >"$tmp/tun.log"
start_tun "$tmp/memrej.bin"
start_peer finclose
check "reset_during_a_retry: the client is reset" RESET \
    "$(ip netns exec dsd-c timeout 25 python3 -I -c "$CLIENT_FIN" 2>&1 | tail -n 1)"
sleep 0.5
stop_tun
check "reset_during_a_retry: the second strategy was cut while it was played" 1 \
    "$(grep -m 2 'desync dsd.test: strategy' "$tmp/tun.log" | tail -n 1 | grep -c 'loss (play)')"
check "reset_during_a_retry still makes max_attempts upstream connections" 3 \
    "$(grep -c '^ACCEPT' "$tmp/peer.out" 2>/dev/null)"
ip netns exec dsd-s iptables -F INPUT

CLIENT_HOLDFIN='
import socket
s = socket.create_connection(("198.18.0.5", 443), 10)
s.sendall(b"\x16\x03\x01\x02\x00\x01\x00\x01\xfc\x03\x03")
s.settimeout(20)
try:
    d = s.recv(64)
    print("FIN" if d == b"" else "DATA %r" % d)
except ConnectionResetError:
    print("RESET")
except Exception as e:
    print("OTHER %r" % e)
'
rm -f "$tmp/memhold.bin"
start_tun "$tmp/memhold.bin"
start_peer holdfin
check "fail_closed_on_hold_fin: a FIN during hold still resets the client" RESET \
    "$(ip netns exec dsd-c timeout 25 python3 -I -c "$CLIENT_HOLDFIN" 2>&1 | tail -n 1)"
stop_tun

CLIENT_POST='
import socket, ssl, time
ctx = ssl.create_default_context()
ctx.check_hostname = False
ctx.verify_mode = ssl.CERT_NONE
inb, outb = ssl.MemoryBIO(), ssl.MemoryBIO()
b = ctx.wrap_bio(inb, outb, server_hostname="dsd.test")
try:
    b.do_handshake()
except ssl.SSLWantReadError:
    pass
hello = outb.read()
extra = b"post-hello-chunk-after-the-verdict"
s = socket.create_connection(("198.18.0.5", 443), 10)
s.sendall(hello)
time.sleep(0.4)
s.sendall(extra)
want = hello + extra
got = b""
s.settimeout(12)
try:
    while len(got) < len(want):
        d = s.recv(65536)
        if not d:
            break
        got += d
except Exception:
    pass
print("OK" if got == want else "BAD %d/%d" % (len(got), len(want)))
'
rm -f "$tmp/mempost.bin"
start_tun "$tmp/mempost.bin"
start_peer rst1echo
check "post_hello_bytes_survive_retry: winner gets hello+extra in order" OK \
    "$(ip netns exec dsd-c timeout 25 python3 -I -c "$CLIENT_POST" 2>&1 | tail -n 1)"
sleep 0.5
check "post_hello_bytes_survive_retry: the flow replayed" yes \
    "$([ "$(grep -c '^ACCEPT' "$tmp/peer.out" 2>/dev/null)" -ge 2 ] && echo yes || echo no)"
stop_tun

DUMP() { python3 -I "$HERE/dsymemdump.py" "$@" 2>/dev/null; }
dsy_of() { grep -F '"type":"dsy","key":"'"$1"'"' "$EV" 2>/dev/null; }
dsy_n() { dsy_of "$1" | grep -c .; }
dsy_won() { dsy_of "$1" | grep -c '"wins":[1-9]'; }
dsy_last_won() { dsy_of "$1" | grep '"wins":[1-9]' | tail -n 1; }
dsy_last() { dsy_of "$1" | tail -n 1 | sed 's/,"at":[0-9]*,"seen":[0-9]*,"keys":[0-9]*}$//; s/^{"type":"dsy","key":"[^"]*",//'; }
dsy_keys() { dsy_of "$1" | tail -n 1 | sed 's/.*,"keys":\([0-9]*\)}$/\1/'; }
dsy_at() { dsy_of "$1" | tail -n 1 | sed 's/.*"at":\([0-9]*\),"seen":[0-9]*,"keys":[0-9]*}$/\1/'; }
resets() { grep -cE '^\{"type":"dsy","reset":true,"keys":[0-9]+\}$' "$EV" 2>/dev/null; }
last_reset() { grep -F '"reset":true' "$EV" 2>/dev/null | tail -n 1; }
wait_count() {
    i=0
    while [ $i -lt 40 ] && [ "$(eval "$1")" -lt "$2" ]; do sleep 0.2; i=$((i + 1)); done
}
DSY_RE='^{"type":"dsy","key":"[a-z0-9.-]*","id":"[a-z0-9:_-]*","wins":[0-9]*,"losses":[0-9]*,"at":[0-9]*,"seen":[0-9]*,"keys":[0-9]*}$'

rm -f "$tmp/mems.bin"
start_tun "$tmp/mems.bin"
start_peer dpi
check "dsy_on_best_change: no dsy line before any flow" 0 "$(grep -c '"type":"dsy"' "$EV")"
t0="$(date +%s)"
check "dsy_on_best_change: a cold flow learns" OK \
    "$(ip netns exec dsd-c timeout 20 python3 -I -c "$CLIENT_DPI" 2>&1 | tail -n 1)"
wait_count 'dsy_won dsd.test' 1
t1="$(date +%s)"
check "dsy_on_best_change: one dsy line with a win for the learned host" 1 "$(dsy_won dsd.test)"
check "dsy_on_best_change: the line has the event shape" yes \
    "$([ "$(dsy_n dsd.test)" -ge 1 ] && ! dsy_of dsd.test | grep -vqx "$DSY_RE" && echo yes || echo no)"
AT="$(dsy_last_won dsd.test | sed 's/.*"at":\([0-9]*\),"seen":[0-9]*,"keys":[0-9]*}$/\1/')"
check "dsy_on_best_change: at is the time of the switch" yes \
    "$([ "${AT:-0}" -ge "$t0" ] && [ "${AT:-0}" -le "$t1" ] && echo yes || echo no)"
check "dsy_on_best_change: the line counts one name" 1 "$(dsy_keys dsd.test)"
W1="$(dsy_last_won dsd.test | sed 's/.*"wins":\([0-9]*\),.*/\1/')"
check "dsy_on_use: a reused winner flows" OK \
    "$(ip netns exec dsd-c timeout 20 python3 -I -c "$CLIENT_DPI" 2>&1 | tail -n 1)"
wait_count 'dsy_won dsd.test' 2
sleep 1.5
check "dsy_on_use: the reuse is emitted again" 2 "$(dsy_won dsd.test)"
check "dsy_on_use: its wins grew by one" "$((W1 + 1))" "$(dsy_last dsd.test | sed 's/.*"wins":\([0-9]*\),.*/\1/')"
check "dsy_on_use: at stays the switch time" "$AT" "$(dsy_at dsd.test)"
LAST="$(dsy_last dsd.test)"
stop_tun
check "dsy_on_use: the last line is the saved top with its counts" "$(DUMP "$tmp/mems.bin" dsd.test top)" "$LAST"

INO0="$(stat -c %i "$tmp/mems.bin")"
start_tun "$tmp/mems.bin"
check "restart_dumps_snapshot: an unchanged memory is not rewritten at start" "$INO0" "$(stat -c %i "$tmp/mems.bin")"
check "restart_dumps_snapshot: ready comes first" yes "$(head -n 1 "$EV" | grep -qF '"ready"' && echo yes || echo no)"
check "restart_dumps_snapshot: the learned host is dumped at ready" 1 "$(dsy_n dsd.test)"
check "restart_dumps_snapshot: the dump is the saved top" "$(DUMP "$tmp/mems.bin" dsd.test top)" "$(dsy_last dsd.test)"
check "restart_dumps_snapshot: the dump keeps the switch time" "$AT" "$(dsy_at dsd.test)"
check "restart_dumps_snapshot: the dump counts one name" 1 "$(dsy_keys dsd.test)"
check "restart_dumps_snapshot: the dump sits right after ready" yes \
    "$(sed -n 2p "$EV" | grep -qF '"key":"dsd.test"' && echo yes || echo no)"
stop_tun

DSY_AT=$(($(date +%s) + 1000000)) "$PRE" "$tmp/memf.bin" dsd.test 7 || skip "preload memf"
INO0="$(stat -c %i "$tmp/memf.bin")"
start_tun "$tmp/memf.bin"
check "boot_clock_keeps_memory: stamps ahead of the clock are dumped" '"id":"golden:7","wins":1,"losses":0' "$(dsy_last dsd.test)"
check "boot_clock_keeps_memory: the file is not rewritten at start" "$INO0" "$(stat -c %i "$tmp/memf.bin")"
stop_tun
check "boot_clock_keeps_memory: the stop keeps the entries" 2 "$(DUMP "$tmp/memf.bin" x entries)"

"$PRE" "$tmp/memk.bin" other.test 3 || skip "preload memk"
"$PRE" "$tmp/memk.bin" dsd.test 7 || skip "preload memk"
"$PRE" "$tmp/memsv.bin" dsd.test 46 || skip "preload memsv"
"$PRE" "$tmp/memsv.bin" dsd.test 7 || skip "preload memsv"
check "preload_keeps_a_silver_row: a second preload keeps the first one's Silver row" 2 \
    "$(DUMP "$tmp/memsv.bin" dsd.test total)"
start_tun "$tmp/memk.bin"
check "keys_counts_every_name: the dump counts both names" "2 2" "$(dsy_keys other.test) $(dsy_keys dsd.test)"
start_peer dpi
check "keys_counts_every_name: a flow for one name" OK \
    "$(ip netns exec dsd-c timeout 20 python3 -I -c "$CLIENT_DPI" 2>&1 | tail -n 1)"
wait_count 'dsy_n dsd.test' 2
check "keys_counts_every_name: a line for one name still counts both" 2 "$(dsy_keys dsd.test)"
stop_tun

"$PRE" "$tmp/memt.bin" dsd.test 0:f 0:f 0:f 7 8 || skip "preload memt"
start_tun "$tmp/memt.bin"
check "dsy_trailing_change_flushed: the preload dumps its top" '"id":"golden:7","wins":1,"losses":0' "$(dsy_last dsd.test)"
start_peer rst2echo
check "dsy_trailing_change_flushed: a flow opens on its third attempt" OK \
    "$(ip netns exec dsd-c timeout 25 python3 -I -c "$CLIENT_POST" 2>&1 | tail -n 1)"
check "dsy_trailing_change_flushed: three upstream attempts" 3 "$(grep -c '^ACCEPT' "$tmp/peer.out" 2>/dev/null)"
sleep 2.5
TLAST="$(dsy_last dsd.test)"
TN="$(dsy_n dsd.test)"
stop_tun
TTOP="$(DUMP "$tmp/memt.bin" dsd.test top)"
check "dsy_trailing_change_flushed: the top moved past both preloaded ids" yes \
    "$(case "$TTOP" in '"id":"golden:7",'*|'"id":"golden:8",'*|none) echo no;; *) echo yes;; esac)"
check "dsy_trailing_change_flushed: the last line is the final top" "$TTOP" "$TLAST"
check "dsy_trailing_change_flushed: the dump plus one to three switch lines" yes \
    "$([ "${TN:-0}" -ge 2 ] && [ "${TN:-0}" -le 4 ] && echo yes || echo no)"

start_tun "$tmp/mems.bin"
check "reset_after_clear: memory loaded before the clear" 1 "$(dsy_n dsd.test)"
printf 'clear\n' >&7
wait_count resets 1
check "reset_after_clear: a reset line follows the clear" 1 "$(resets)"
check "reset_after_clear: the reset counts no names" '{"type":"dsy","reset":true,"keys":0}' "$(last_reset)"
sleep 0.5
check "reset_after_clear: the file is rewritten empty at once" 0 "$(DUMP "$tmp/mems.bin" x entries)"
start_peer dpi
B="$(grep -c '^ACCEPT' "$tmp/peer.out" 2>/dev/null)"
check "reset_after_clear: a flow after the clear still opens" OK \
    "$(ip netns exec dsd-c timeout 20 python3 -I -c "$CLIENT_DPI" 2>&1 | tail -n 1)"
sleep 0.5
A="$(grep -c '^ACCEPT' "$tmp/peer.out" 2>/dev/null)"
check "reset_after_clear: the cleared winner is relearned by a replay" yes \
    "$([ $((A - B)) -ge 2 ] && echo yes || echo no)"
wait_count 'dsy_n dsd.test' 2
check "reset_after_clear: the relearned host is emitted again" yes "$([ "$(dsy_n dsd.test)" -ge 2 ] && echo yes || echo no)"
check "reset_after_clear: the process lives on" yes "$(kill -0 "$TP" 2>/dev/null && echo yes || echo no)"
stop_tun

rm -f "$tmp/meme.bin"
start_tun "$tmp/meme.bin"
printf 'epoch eth3\n' >&7
wait_count resets 1
check "reset_after_new_epoch: the first token bumps" 1 "$(resets)"
check "epoch_logged: the first token is logged at info" 1 "$(grep -cxF 'tunvless[info]: desync epoch: route token (none) -> eth3' "$tmp/tun.log")"
start_peer dpi
check "reset_after_new_epoch: a flow learns under eth3" OK \
    "$(ip netns exec dsd-c timeout 20 python3 -I -c "$CLIENT_DPI" 2>&1 | tail -n 1)"
wait_count 'dsy_n dsd.test' 1
printf 'epoch eth3\n' >&7
sleep 1
check "reset_after_new_epoch: the same token is no reset" 1 "$(resets)"
check "epoch_logged: the same token is logged at debug" 1 "$(grep -cxF 'tunvless[debug]: desync epoch: route token eth3 unchanged' "$tmp/tun.log")"
check "attempt_logged: the pass-through attempt is logged as a loss" yes \
    "$(grep -qE '^tunvless\[debug\]: desync dsd\.test: strategy none loss \([a-z]+\) in [0-9]+ ms$' "$tmp/tun.log" && echo yes || echo no)"
check "attempt_logged: the winning attempt is logged with its strategy" yes \
    "$(grep -qE '^tunvless\[debug\]: desync dsd\.test: strategy (golden|silver):[1-9][0-9]* win \(ok\) in [0-9]+ ms$' "$tmp/tun.log" && echo yes || echo no)"
printf 'epoch toolongtoken0123\nepoch\nepoch a b\n' >&7
sleep 1
check "reset_after_new_epoch: malformed tokens are ignored" 1 "$(resets)"
check "reset_after_new_epoch: the file holds the token at once" eth3 "$(DUMP "$tmp/meme.bin" x token)"
B="$(grep -c '^ACCEPT' "$tmp/peer.out" 2>/dev/null)"
check "reset_after_new_epoch: a flow on the same token opens" OK \
    "$(ip netns exec dsd-c timeout 20 python3 -I -c "$CLIENT_DPI" 2>&1 | tail -n 1)"
sleep 0.5
A="$(grep -c '^ACCEPT' "$tmp/peer.out" 2>/dev/null)"
check "reset_after_new_epoch: memory kept on the same token (one attempt)" 1 "$((A - B))"
printf 'epoch ppp0\n' >&7
wait_count resets 2
check "reset_after_new_epoch: a new token resets" 2 "$(resets)"
check "epoch_logged: a new token is logged with the old one" 1 "$(grep -cxF 'tunvless[info]: desync epoch: route token eth3 -> ppp0' "$tmp/tun.log")"
check "reset_after_new_epoch: an unknown route counts no names" '{"type":"dsy","reset":true,"keys":0}' "$(last_reset)"
sleep 0.5
check "reset_after_new_epoch: the new token is saved at once" ppp0 "$(DUMP "$tmp/meme.bin" x token)"
check "reset_after_new_epoch: the old route stays in the file" yes \
    "$(case "$(DUMP "$tmp/meme.bin" dsd.test top eth3)" in none|'') echo no;; *) echo yes;; esac)"
B="$(grep -c '^ACCEPT' "$tmp/peer.out" 2>/dev/null)"
check "reset_after_new_epoch: a flow on the new token opens" OK \
    "$(ip netns exec dsd-c timeout 20 python3 -I -c "$CLIENT_DPI" 2>&1 | tail -n 1)"
sleep 0.5
A="$(grep -c '^ACCEPT' "$tmp/peer.out" 2>/dev/null)"
check "reset_after_new_epoch: the new epoch relearns by a replay" yes "$([ $((A - B)) -ge 2 ] && echo yes || echo no)"
wait_count 'dsy_n dsd.test' 2
N0="$(grep -c . "$EV")"
printf 'epoch eth3\n' >&7
wait_count resets 3
sleep 0.5
check "token_return_revives: going back resets" 3 "$(resets)"
check "token_return_revives: the reset counts the old route's name" '{"type":"dsy","reset":true,"keys":1}' "$(last_reset)"
check "token_return_revives: the reset is followed by the old route's dump" yes \
    "$(sed -n "$((N0 + 2))p" "$EV" | grep -qF '"key":"dsd.test"' && echo yes || echo no)"
B="$(grep -c '^ACCEPT' "$tmp/peer.out" 2>/dev/null)"
check "token_return_revives: a flow back on eth3 opens" OK \
    "$(ip netns exec dsd-c timeout 20 python3 -I -c "$CLIENT_DPI" 2>&1 | tail -n 1)"
sleep 0.5
A="$(grep -c '^ACCEPT' "$tmp/peer.out" 2>/dev/null)"
check "token_return_revives: the old route's winner is used at once (one attempt)" 1 "$((A - B))"
stop_tun
start_tun "$tmp/meme.bin"
check "reset_after_new_epoch: the restart dumps only the current route" 1 "$(grep -c '"type":"dsy"' "$EV")"
printf 'epoch eth3\n' >&7
sleep 1
check "reset_after_new_epoch: a restart on the same token is no reset" 0 "$(resets)"
stop_tun

HELLO_SNI='
import socket, struct, sys, time
name = bytes.fromhex(sys.argv[1])
sni = struct.pack(">BH", 0, len(name)) + name
sni = struct.pack(">H", len(sni)) + sni
ext = struct.pack(">HH", 0, len(sni)) + sni
body = b"\x03\x03" + b"\x11" * 32 + b"\x00" + b"\x00\x02\x13\x01" + b"\x01\x00" + struct.pack(">H", len(ext)) + ext
hs = b"\x01" + struct.pack(">I", len(body))[1:] + body
rec = b"\x16\x03\x01" + struct.pack(">H", len(hs)) + hs
s = socket.create_connection(("198.18.0.5", 443), 10)
s.sendall(rec)
s.settimeout(12)
got = b""
try:
    while len(got) < len(rec):
        d = s.recv(65536)
        if not d:
            break
        got += d
except Exception:
    pass
print("OK" if got == rec else "BAD %d" % len(got))
'
sni_case() {
    rm -f "$tmp/memh.bin"
    start_tun "$tmp/memh.bin"
    start_peer rst1echo
    R="$(ip netns exec dsd-c timeout 25 python3 -I -c "$HELLO_SNI" "$1" 2>&1 | tail -n 1)"
    sleep 2.5
    N="$(grep '"type":"dsy"' "$EV" | grep -c '"wins":[1-9]')"
    stop_tun
    check "dsy_rejects_non_hostname_sni: the $2 flow opens after a replay" OK "$R"
    check "dsy_rejects_non_hostname_sni: the $2 flow learned a win after a pass-through loss" "1 2" \
        "$(DUMP "$tmp/memh.bin" "$(printf "$3")" sum)"
    check "dsy_rejects_non_hostname_sni: dsy lines for the $2 name" "$4" "$N"
    start_tun "$tmp/memh.bin"
    check "dsy_rejects_non_hostname_sni: dump lines for the $2 name" "$4" "$(grep -c '"type":"dsy"' "$EV")"
    stop_tun
}
sni_case 63746c2e74657374 hostname 'ctl.test' 1
sni_case 7122782e74657374 quote 'q"x.test' 0
sni_case 6301782e74657374 control-byte 'c\001x.test' 0
sni_case 68c3a92e74657374 high-byte 'h\303\251.test' 0

rm -f "$tmp/memi.bin"
start_tun "$tmp/memi.bin"
start_peer dpi
ip netns exec dsd-c timeout 25 python3 -I -c "$CLIENT_DPI" >"$tmp/inflight.out" 2>&1 &
IPID=$!
wait_in "$tmp/peer.out" "ACCEPT 1"
printf 'clear\n' >&7
wait_count resets 1
wait "$IPID"
check "clear_while_flow_in_flight: the reset came while the flow was open" 1 "$(resets)"
check "clear_while_flow_in_flight: the flow completes" OK "$(tail -n 1 "$tmp/inflight.out")"
check "clear_while_flow_in_flight: its verdict lands after the clear" yes \
    "$([ "$(grep -c '^ACCEPT' "$tmp/peer.out")" -ge 2 ] && echo yes || echo no)"
B="$(grep -c '^ACCEPT' "$tmp/peer.out" 2>/dev/null)"
check "clear_while_flow_in_flight: the next flow reuses that winner" OK \
    "$(ip netns exec dsd-c timeout 20 python3 -I -c "$CLIENT_DPI" 2>&1 | tail -n 1)"
sleep 0.5
A="$(grep -c '^ACCEPT' "$tmp/peer.out" 2>/dev/null)"
check "clear_while_flow_in_flight: in one attempt" 1 "$((A - B))"
stop_tun

ip netns exec dsd-c ip route add 10.78.0.0/24 via 10.77.0.2
ip netns exec dsd-r sysctl -qw net.ipv4.conf.all.rp_filter=0
ip netns exec dsd-r sysctl -qw net.ipv4.conf.default.rp_filter=0
ip netns exec dsd-r ip rule add iif vr1 lookup 100 priority 100
ip netns exec dsd-r iptables -t nat -I PREROUTING 1 -i vr1 -d 10.78.0.2 -p tcp --dport 443 -j RETURN
CLIENT_TUN='
import socket, ssl
ctx = ssl.create_default_context()
ctx.check_hostname = False
ctx.verify_mode = ssl.CERT_NONE
s = socket.create_connection(("10.78.0.2", 443), 10)
t = ctx.wrap_socket(s, server_hostname="tun.test")
t.sendall(b"tunping")
got = t.recv(16)
print("OK" if got == b"tunping" else "BAD %r" % got)
'
tun_case() {
    rm -f "$tmp/$1.bin"
    start_tun "$tmp/$1.bin" "$2"
    ip netns exec dsd-r sysctl -qw net.ipv4.conf.dsd0.rp_filter=0
    ip netns exec dsd-r ip route replace 10.78.0.0/24 dev dsd0 table 100
    start_peer dpi
    rx0="$(ip netns exec dsd-r cat /sys/class/net/dsd0/statistics/rx_packets)"
    R="$(ip netns exec dsd-c timeout 20 python3 -I -c "$CLIENT_TUN" 2>&1 | tail -n 1)"
    sleep 0.5
    rx1="$(ip netns exec dsd-r cat /sys/class/net/dsd0/statistics/rx_packets)"
    ACC="$(grep -c '^ACCEPT' "$tmp/peer.out" 2>/dev/null)"
    stop_tun
    check "$3: the flow through the TUN device opens past the DPI" OK "$R"
    check "$3: the client's packets entered the TUN device" yes \
        "$([ $((rx1 - rx0)) -ge 3 ] && echo yes || echo no)"
    check "$3: the flow was desynced (a replay after the plain hello was reset)" yes \
        "$([ "${ACC:-0}" -ge 2 ] && echo yes || echo no)"
    check "$3: the memory learned one win after a pass-through loss" "1 2" "$(DUMP "$tmp/$1.bin" tun.test sum)"
}
tun_case memtun 4660 tun_path_flow_desynced_and_learns
tun_case memtun0 0 tun_path_mark0

CLIENT_ONCE='
import socket, struct
sni = struct.pack(">BH", 0, 8) + b"tun.test"
sni = struct.pack(">H", len(sni)) + sni
ext = struct.pack(">HH", 0, len(sni)) + sni
body = b"\x03\x03" + b"\x11" * 32 + b"\x00" + b"\x00\x02\x13\x01" + b"\x01\x00" + struct.pack(">H", len(ext)) + ext
hs = b"\x01" + struct.pack(">I", len(body))[1:] + body
rec = b"\x16\x03\x01" + struct.pack(">H", len(hs)) + hs
s = socket.create_connection(("10.78.0.2", 443), 10)
s.sendall(rec)
s.settimeout(3)
got = b""
try:
    while True:
        d = s.recv(65536)
        if not d:
            break
        got += d
except Exception:
    pass
print("ONCE" if got == rec else "BAD %d of %d" % (len(got), len(rec)))
'
"$PRE" "$tmp/memonce.bin" tun.test 6 || skip "preload memonce"
: >"$tmp/tun.log"
start_tun "$tmp/memonce.bin"
ip netns exec dsd-r sysctl -qw net.ipv4.conf.dsd0.rp_filter=0
ip netns exec dsd-r ip route replace 10.78.0.0/24 dev dsd0 table 100
start_peer plain
ip netns exec dsd-r iptables -I OUTPUT -d 10.78.0.2 -p tcp --dport 443 -m length --length 90:65535 \
    -m statistic --mode nth --every 100000 --packet 0 -j DROP
check "a_failed_play_on_the_tun_path_sends_the_hello_once" ONCE \
    "$(ip netns exec dsd-c timeout 20 python3 -I -c "$CLIENT_ONCE" 2>&1 | tail -n 1)"
check "a_failed_play_on_the_tun_path_sends_the_hello_once: the first play did fail" 1 \
    "$(grep -c 'desync tun.test: strategy golden:6 loss (play)' "$tmp/tun.log")"
ip netns exec dsd-r iptables -F OUTPUT
stop_tun

rm -f "$tmp/memsink.bin"
start_tun "$tmp/memsink.bin"
ip netns exec dsd-r sysctl -qw net.ipv4.conf.dsd0.rp_filter=0
ip netns exec dsd-r ip route replace 10.78.0.0/24 dev dsd0 table 100
start_peer slowsink
check "an upload through the TUN device to a server that reads slowly arrives whole" OK \
    "$(ip netns exec dsd-c timeout 60 python3 -I -c "$CLIENT_SINK" 10.78.0.2 262144 2>&1 | tail -n 1)"
stop_tun

CLIENT_BIGHELD='
import socket, time
s = socket.create_connection(("10.78.0.2", 443), 10)
head = b"\x16\x03\x01\x40\x00\x01\x00\x3f\xfc" + bytes(7991)
rest = bytes((i * 7) & 255 for i in range(40000))
s.sendall(head)
time.sleep(0.3)
s.sendall(rest)
want = head + rest
got = b""
s.settimeout(5)
try:
    while len(got) < len(want):
        d = s.recv(65536)
        if not d:
            break
        got += d
except Exception:
    pass
print("OK" if got == want else "BAD %d of %d" % (len(got), len(want)))
'
rm -f "$tmp/membig.bin"
start_tun "$tmp/membig.bin"
ip netns exec dsd-r sysctl -qw net.ipv4.conf.dsd0.rp_filter=0
ip netns exec dsd-r ip route replace 10.78.0.0/24 dev dsd0 table 100
ip netns exec dsd-c ip route change 10.78.0.0/24 via 10.77.0.2 initcwnd 40
start_peer plain
check "a TUN batch past the held hello's buffer reaches the server whole" OK \
    "$(ip netns exec dsd-c timeout 20 python3 -I -c "$CLIENT_BIGHELD" 2>&1 | tail -n 1)"
ip netns exec dsd-c ip route change 10.78.0.0/24 via 10.77.0.2
stop_tun

: >"$tmp/tun.log"
start_tun "$tmp/nodir/mem.bin"
warns() { grep -c "desync memory not saved to $tmp/nodir/mem.bin" "$tmp/tun.log" 2>/dev/null; }
check "failed_save_warns: the start's save failure is logged" 1 "$(warns)"
printf 'clear\n' >&7
wait_count resets 1
wait_count warns 2
check "failed_save_warns: the clear's save failure is logged" 2 "$(warns)"
check "failed_save_warns: the process lives on" yes "$(kill -0 "$TP" 2>/dev/null && echo yes || echo no)"
stop_tun

UDPCAP='
import socket, struct, sys, time
s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(3))
s.bind(("dsd0", 0))
s.settimeout(0.3)
open(sys.argv[1], "w").write("READY\n")
end = time.time() + float(sys.argv[2])
stop = int(sys.argv[3]) if len(sys.argv) > 3 else 0
got = 0
out = open(sys.argv[1], "a")
seen = open(sys.argv[1] + ".in", "w")
while time.time() < end:
    try:
        p = s.recv(2048)
    except socket.timeout:
        continue
    if len(p) < 28 or p[0] >> 4 != 4:
        continue
    ihl = (p[0] & 15) * 4
    if p[9] == 17:
        print(struct.unpack(">H", p[ihl:ihl + 2])[0], file=seen, flush=True)
    if p[9] != 1:
        continue
    t, c = p[ihl], p[ihl + 1]
    q = p[ihl + 8:]
    qi = (q[0] & 15) * 4
    sport, dport = struct.unpack(">HH", q[qi:qi + 4])
    out.write("%d %d proto=%d dst=%s dport=%d len=%d sport=%d\n" % (
        t, c, q[9], socket.inet_ntoa(q[16:20]), dport, len(p), sport))
    out.flush()
    got += 1
    if stop and got >= stop:
        break
'
UDPSEND='
import socket, sys
n = int(sys.argv[1])
d = bytes.fromhex(open(sys.argv[2]).read().strip())
if len(sys.argv) > 3:
    for i in range(n):
        u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        u.bind(("10.77.0.1", 41000 + i))
        u.sendto(d, ("198.18.0.5", 443))
        u.close()
    print("SENT")
    sys.exit(0)
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.bind(("10.77.0.1", 40990))
s.settimeout(1)
s.connect(("198.18.0.5", 443))
for i in range(n):
    s.send(d)
try:
    s.recv(100)
    print("ANSWER")
except ConnectionRefusedError:
    print("REFUSED")
except socket.timeout:
    print("TIMEOUT")
'
UDPPKT='
import socket, struct, sys
s = socket.socket(socket.AF_PACKET, socket.SOCK_DGRAM, socket.htons(0x0800))
s.bind(("dsd0", 0x0800))
def csum(b):
    t = sum(struct.unpack(">%dH" % (len(b) // 2), b))
    while t >> 16:
        t = (t & 0xFFFF) + (t >> 16)
    return ~t & 0xFFFF
d = bytes.fromhex(open(sys.argv[1]).read().strip())
for src in sys.argv[2:]:
    udp = struct.pack(">HHHH", 40000, 443, 8 + len(d), 0) + d
    h = struct.pack(">BBHHHBBH4s4s", 0x45, 0, 20 + len(udp), 1, 0, 64, 17, 0, socket.inet_aton(src), socket.inet_aton("198.18.0.5"))
    h = h[:10] + struct.pack(">H", csum(h)) + h[12:]
    s.send(h + udp)
'
UDPRAW='
import socket, struct, sys
s = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_RAW)
d = bytes.fromhex(open(sys.argv[1]).read().strip())
for src in sys.argv[2:]:
    udp = struct.pack(">HHHH", 40000, 443, 8 + len(d), 0) + d
    ip = struct.pack(">BBHHHBBH4s4s", 0x45, 0, 20 + len(udp), 1, 0, 64, 17, 0, socket.inet_aton(src), socket.inet_aton("198.18.0.5"))
    s.sendto(ip + udp, ("198.18.0.5", 0))
'
own_of() { sed -n 's/^{"type":"dsyown","id":"user:'"$1"'",\(.*\)}$/\1/p' "$EV" 2>/dev/null; }
if ! python3 -I -c 'import cryptography' 2>/dev/null; then
    if [ -n "${CI:-}" ]; then
        check "quic_cases_run_on_ci: python3 cryptography is installed for the QUIC and UDP cases" yes no
    else
        echo "desync-dial: no python3 cryptography — QUIC and UDP cases not run"
    fi
else
QI="$HERE/quicinit.py"
check "quic_helper_matches_rfc9001_a2: the helper seals the RFC client Initial byte-exact" OK \
    "$(python3 -I "$QI" selftest "$HERE/qinit-rfc.h" 2>&1)"
python3 -I "$QI" gen q.test single >"$tmp/q.hex"
python3 -I "$QI" gen pq.test pq >"$tmp/pq.hex"
python3 -I "$QI" gen r.test single 1250 >"$tmp/r.hex"
python3 -I "$QI" gen rt.test single >"$tmp/rt.hex"
python3 -I "$QI" gen c.test single >"$tmp/c.hex"
python3 -I "$QI" gen ex.test single >"$tmp/ex.hex"
head -n 1 "$tmp/pq.hex" >"$tmp/pq1.hex"
python3 -I "$QI" gen p5.test pq 1200 300 >"$tmp/p5.hex"
python3 -I "$QI" gen m.test single >"$tmp/m.hex"
python3 -I "$QI" gen ic.test single >"$tmp/ic.hex"
printf 'not-a-quic-initial' | od -An -tx1 | tr -d ' \n' >"$tmp/raw.hex"
check "quic_split_hello_holds_two: the PQ hello spans two Initials" 2 "$(grep -c . "$tmp/pq.hex")"
QCLIENT='
import hashlib, socket, sys, time
lines = [l.strip() for l in open(sys.argv[1]) if l.strip()]
wait = float(sys.argv[2])
port = int(sys.argv[3]) if len(sys.argv) > 3 else 443
later = sys.argv[4].encode() if len(sys.argv) > 4 else None
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.connect(("198.18.0.5", port))
s.settimeout(wait)
for l in lines:
    d = bytes.fromhex(l)
    print("SENT h=%s t=%.6f" % (hashlib.sha256(d).hexdigest()[:16], time.time()))
    s.send(d)
def answer():
    try:
        r = s.recv(2048)
        return "RETRY" if r[0] & 0xF0 == 0xF0 else "REPLY %s" % r.decode("latin-1")
    except ConnectionRefusedError:
        return "REFUSED"
    except socket.timeout:
        return "TIMEOUT"
print(answer())
if later is not None:
    print("SENT h=%s t=%.6f" % (hashlib.sha256(later).hexdigest()[:16], time.time()))
    s.send(later)
    print(answer())
'
qpeer() {
    [ -n "$PP" ] && { kill "$PP" 2>/dev/null; wait "$PP" 2>/dev/null; PP=""; }
    rm -f "$tmp/peer.out"
    ip netns exec dsd-s env DSY_QHELLO=1 DSY_FIRST="${DSY_FIRST:-}" python3 -I "$HERE/desync-dpi-peer.py" --udp 10.78.0.2 443 "$@" >"$tmp/peer.out" 2>"$tmp/peer.err" &
    PP=$!
    wait_in "$tmp/peer.out" READY
}
qtun() {
    start_tun "$1" "${2:-4660}"
    ip netns exec dsd-r sysctl -qw net.ipv4.conf.dsd0.rp_filter=0
    ip netns exec dsd-r ip route replace 10.78.0.0/24 dev dsd0 table 100
}
qrun() { ip netns exec dsd-c timeout 20 python3 -I -c "$QCLIENT" "$@" 2>&1; }
qlog() { grep -cE "^tunvless\[debug\]: desync $1: quic strategy $2 $3 \(${4:-[a-z]+}\) in [0-9]+ ms$" "$tmp/tun.log"; }
ip netns exec dsd-r iptables -t nat -A PREROUTING -i vr1 -d 198.18.0.5 -p udp -j DNAT --to-destination 10.78.0.2 \
    || skip "iptables udp DNAT"
ip netns exec dsd-s iptables -A INPUT -p udp --dport 443 -m ttl --ttl-lt 4 -m comment --comment qfake \
    || skip "iptables ttl match"
ip netns exec dsd-r iptables -t mangle -A OUTPUT -d 10.78.0.2 -p udp --dport 443 -m mark --mark 4660 -m comment --comment qmark
ip netns exec dsd-r iptables -t mangle -A OUTPUT -d 10.78.0.2 -p udp --dport 443 -m mark --mark 0 -m comment --comment qumark
qfakes() { ip netns exec dsd-s iptables -L INPUT -nvx 2>/dev/null | awk 'index($0, "qfake"){print $1; exit}'; }

rm -f "$tmp/mq1.bin"
qtun "$tmp/mq1.bin"
qpeer
check "quic_plain_server_wins_on_none: the client gets the server's answer" "REPLY srv:q.test from 10.78.0.1" \
    "$(qrun "$tmp/q.hex" 3 | tail -n 1)"
check "quic_plain_server_wins_on_none: the first attempt is logged as a win on none" 1 "$(qlog 'q\.test' none win)"
stop_tun
check "quic_plain_server_wins_on_none: the memory records one QUIC win on id 0" "0 1 1" "$(DUMP --quic "$tmp/mq1.bin" q.test win)"
check "quic_plain_server_wins_on_none: nothing is recorded for TCP" 0 "$(DUMP "$tmp/mq1.bin" q.test total)"

rm -f "$tmp/mq2.bin"
ip netns exec dsd-s iptables -Z INPUT
ip netns exec dsd-r iptables -t mangle -Z OUTPUT
qtun "$tmp/mq2.bin"
qpeer --quic-dpi q.test
check "quic_dpi_opens_with_a_fake_row: the blocked name opens" "REPLY srv:q.test from 10.78.0.1" "$(qrun "$tmp/q.hex" 5 | tail -n 1)"
check "quic_dpi_opens_with_a_fake_row: the plain Initial was dropped by the DPI" yes \
    "$(grep -q '^DROP' "$tmp/peer.out" && echo yes || echo no)"
check "quic_every_attempt_leaves_from_a_port_of_its_own: nothing is sent from a port the DPI has cut off" "yes 0" \
    "$(grep -q '^DROP' "$tmp/peer.out" && echo yes) $(grep -c '^LOST' "$tmp/peer.out")"
check "quic_dpi_opens_with_a_fake_row: the silent attempt is logged as a loss" 1 "$(qlog 'q\.test' none loss)"
QF="$(qfakes)"
check "quic_dpi_opens_with_a_fake_row: TTL-3 fakes reached the server host" yes "$([ "${QF:-0}" -gt 0 ] && echo yes || echo no)"
check "quic_dpi_opens_with_a_fake_row: the fakes and the Initials carry the process mark" yes \
    "$(m="$(mcount qmark)"; [ "${m:-0}" -ge 3 ] && echo yes || echo no)"
check "quic_dpi_opens_with_a_fake_row: nothing leaves unmarked" 0 "$(mcount qumark)"
L2="$(grep -c 'quic strategy [a-z0-9:_-]* loss' "$tmp/tun.log")"
W2="$(grep -c 'quic strategy [a-z0-9:_-]* win' "$tmp/tun.log")"
check "quic_second_flow_uses_memory_first_attempt: a second flow opens" "REPLY srv:q.test from 10.78.0.1" "$(qrun "$tmp/q.hex" 5 | tail -n 1)"
check "quic_second_flow_uses_memory_first_attempt: no loss before its win" "$L2" "$(grep -c 'quic strategy [a-z0-9:_-]* loss' "$tmp/tun.log")"
check "quic_second_flow_uses_memory_first_attempt: one more win" "$((W2 + 1))" "$(grep -c 'quic strategy [a-z0-9:_-]* win' "$tmp/tun.log")"
stop_tun
QTOP="$(DUMP --quic "$tmp/mq2.bin" q.test top)"
check "quic_dpi_opens_with_a_fake_row: the memory's QUIC top is a row with a generated fake" yes \
    "$(case "$QTOP" in '"id":"quic:'[1-7]'","wins":2,'*|'"id":"quic:2'[0-2]'","wins":2,'*) echo yes;; *) echo "no $QTOP";; esac)"

rm -f "$tmp/mqg.bin"
: >"$tmp/tun.log"
qtun "$tmp/mqg.bin"
DSY_FIRST=1
qpeer --quic-dpi q.test
DSY_FIRST=""
check "a_decoy_for_google_opens_where_the_first_packet_decides: the blocked name opens" "REPLY srv:q.test from 10.78.0.1" \
    "$(qrun "$tmp/q.hex" 5 | tail -n 1)"
check "a_decoy_for_google_opens_where_the_first_packet_decides: the second attempt is the decoy and it wins" "1 1" \
    "$(qlog 'q\.test' none loss) $(qlog 'q\.test' quic:25 win)"
check "a_decoy_for_google_opens_where_the_first_packet_decides: six decoys before the hello" 6 "$(grep -c '^DECOY' "$tmp/peer.out")"
stop_tun

rm -f "$tmp/mq3.bin"
qtun "$tmp/mq3.bin"
qpeer
check "quic_split_hello_holds_two: the split hello is answered" "REPLY srv:pq.test from 10.78.0.1" "$(qrun "$tmp/pq.hex" 3 | tail -n 1)"
check "quic_split_hello_holds_two: both Initials reached the server" 2 "$(grep -c '^INIT' "$tmp/peer.out")"
stop_tun
check "quic_split_hello_holds_two: the name from the second Initial is learned" "0 1 1" "$(DUMP --quic "$tmp/mq3.bin" pq.test win)"

rm -f "$tmp/mq4.bin"
qtun "$tmp/mq4.bin"
qpeer
QO="$(qrun "$tmp/pq1.hex" 1.5)"
sleep 0.3
stop_tun
SH="$(echo "$QO" | sed -n 's/^SENT h=\([0-9a-f]*\) t=\([0-9.]*\)$/\1 \2/p')"
RH="$(sed -n 's/^INIT [0-9]* len=1200 ttl=[0-9]* frames=[0-9]* h=\([0-9a-f]*\) t=\([0-9.]*\)$/\1 \2/p' "$tmp/peer.out")"
check "quic_lone_first_initial_passes_after_50ms: the held Initial reaches the server byte-exact" "${SH% *}" "${RH% *}"
check "quic_lone_first_initial_passes_after_50ms: it is held at least 50 ms, then released" yes \
    "$(awk -v a="${SH#* }" -v b="${RH#* }" 'BEGIN{d=b-a; print (d >= 0.045 && d < 0.28) ? "yes" : "no " d}')"
check "quic_lone_first_initial_passes_after_50ms: nothing is recorded" 0 "$(DUMP "$tmp/mq4.bin" x entries)"

rm -f "$tmp/mq5.bin"
"$PRE" "$tmp/mq5.bin" r.test quic 13 || skip "preload mq5"
qtun "$tmp/mq5.bin"
qpeer
check "rewritten_initial_is_at_least_1200: the split row opens" "REPLY srv:r.test from 10.78.0.1" "$(qrun "$tmp/r.hex" 3 | tail -n 1)"
stop_tun
check "rewritten_initial_is_at_least_1200: the Initial was rewritten into more CRYPTO frames" yes \
    "$(grep '^INIT' "$tmp/peer.out" | grep -q 'frames=[2-9]' && echo yes || echo no)"
check "rewritten_initial_is_at_least_1200: every Initial the server opened keeps the client's 1250 bytes" yes \
    "$([ "$(grep -c '^INIT' "$tmp/peer.out")" -ge 1 ] && ! grep '^INIT' "$tmp/peer.out" | grep -qv ' len=1250 ' && echo yes || echo no)"
check "rewritten_initial_is_at_least_1200: the win lands on the split row" "13 2 2" "$(DUMP --quic "$tmp/mq5.bin" r.test win)"

rm -f "$tmp/mq6.bin"
qtun "$tmp/mq6.bin"
qpeer --retry
check "server_retry_counts_as_reply: the client gets the Retry" RETRY "$(qrun "$tmp/rt.hex" 3 | tail -n 1)"
stop_tun
check "server_retry_counts_as_reply: the Retry is a win" "0 1 1" "$(DUMP --quic "$tmp/mq6.bin" rt.test win)"

rm -f "$tmp/mq7.bin"
"$PRE" "$tmp/mq7.bin" c.test quic 0:f 1:f 2:f 3:f 4:f 5:f 6:f 7:f 8:f 9:f 10:f 11:f 12:f 13:f 14:f 15:f 16:f 17:f 18:f \
    19:f 20:f 21:f 22:f 23:f 24:f 25:f || skip "preload mq7"
qtun "$tmp/mq7.bin"
qpeer
ip netns exec dsd-r python3 -I -c "$UDPCAP" "$tmp/qicmp.cap" 3 &
CP=$!
wait_in "$tmp/qicmp.cap" READY
check "quic_closed_gets_icmp_and_no_wan_packet: the client sees a refusal" REFUSED "$(qrun "$tmp/c.hex" 2 | tail -n 1)"
wait "$CP" 2>/dev/null
check "quic_closed_gets_icmp_and_no_wan_packet: type 3 code 3 quoting the flow" \
    "3 3 proto=17 dst=10.78.0.2 dport=443 len=56" "$(grep -v READY "$tmp/qicmp.cap" | head -1 | sed 's/ sport=.*//')"
check "quic_closed_gets_icmp_and_no_wan_packet: the server host sees no datagram" 0 "$(grep -cE '^(RAW|INIT|FAKE)' "$tmp/peer.out")"
stop_tun

rm -f "$tmp/mq8.bin"
qtun "$tmp/mq8.bin"
qpeer --silent
ip netns exec dsd-r python3 -I -c "$UDPCAP" "$tmp/qicmp2.cap" 4 &
CP=$!
wait_in "$tmp/qicmp2.cap" READY
QO="$(qrun "$tmp/ex.hex" 1.5 443 later-datagram-after-exhaustion)"
wait "$CP" 2>/dev/null
stop_tun
check "quic_exhausted_flow_passes_without_icmp: the client gets silence, not a refusal" "TIMEOUT TIMEOUT" \
    "$(echo "$QO" | grep -v '^SENT' | tr '\n' ' ' | sed 's/ $//')"
check "quic_exhausted_flow_passes_without_icmp: no ICMP to the client" 0 "$(grep -vc READY "$tmp/qicmp2.cap")"
check "quic_exhausted_flow_passes_without_icmp: every attempt was silent" 3 "$(qlog 'ex\.test' '[a-z0-9:_-]+' loss silent)"
check "quic_window_is_400ms: consecutive attempts reach the server 0.36-0.6 s apart" "yes yes" \
    "$(awk '/^INIT/ && !seen[$2]++ { sub(/.* t=/, ""); print }' "$tmp/peer.out" | awk 'NR>1{d=$1-p; printf "%s%s", (NR>2?" ":""), (d>=0.36 && d<=0.6) ? "yes" : "no " d} {p=$1}')"
check "quic_exhausted_flow_passes_without_icmp: the later datagram reaches the server as is" \
    "$(echo "$QO" | sed -n 's/^SENT h=\([0-9a-f]*\) .*/\1/p' | tail -n 1)" \
    "$(sed -n 's/^RAW [0-9]* len=[0-9]* ttl=[0-9]* h=\([0-9a-f]*\) .*/\1/p' "$tmp/peer.out" | tail -n 1)"
check "quic_exhausted_flow_passes_without_icmp: the losses are recorded" "0 3" "$(DUMP --quic "$tmp/mq8.bin" ex.test sum)"

rm -f "$tmp/mq9.bin"
qtun "$tmp/mq9.bin"
ip netns exec dsd-s python3 -I -c '
import socket
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.bind(("10.78.0.2", 53))
print("READY", flush=True)
while True:
    d, a = s.recvfrom(4096)
    s.sendto(d, a)
' >"$tmp/echo53.out" 2>&1 &
EP=$!
wait_in "$tmp/echo53.out" READY
check "non_quic_udp_passes_through: a UDP/53 datagram is echoed" "REPLY dns-query-bytes" \
    "$(ip netns exec dsd-c timeout 10 python3 -I -c '
import socket
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.connect(("198.18.0.5", 53))
s.settimeout(3)
s.send(b"dns-query-bytes")
try:
    print("REPLY %s" % s.recv(100).decode())
except Exception as e:
    print("ERR %r" % e)
' 2>&1 | tail -n 1)"
kill "$EP" 2>/dev/null
wait "$EP" 2>/dev/null
stop_tun
rm -f "$tmp/mq10.bin"
qtun "$tmp/mq10.bin"
qpeer
QO="$(qrun "$tmp/p5.hex" 2)"
sleep 0.3
stop_tun
check "quic_hold_caps_at_four: the hello really needs five Initials" 5 "$(grep -c . "$tmp/p5.hex")"
check "quic_hold_caps_at_four: all five reach the server byte-exact, in order" \
    "$(echo "$QO" | sed -n 's/^SENT h=\([0-9a-f]*\) .*/\1/p' | tr '\n' ' ')" \
    "$(sed -n 's/^INIT .* h=\([0-9a-f]*\) .*/\1/p' "$tmp/peer.out" | tr '\n' ' ')"
check "quic_hold_caps_at_four: the fourth is released at once, not after the hold timer" yes \
    "$(awk -v a="$(echo "$QO" | sed -n 's/^SENT .* t=//p' | sed -n 4p)" -v b="$(sed -n 's/^INIT .* t=//p' "$tmp/peer.out" | sed -n 4p)" \
        'BEGIN{d=b-a; print (b != "" && d < 0.04) ? "yes" : "no " d}')"
check "quic_hold_caps_at_four: nothing is decided or recorded" "0 0" \
    "$(grep -c 'desync p5\.test: quic' "$tmp/tun.log") $(DUMP "$tmp/mq10.bin" x entries)"

rm -f "$tmp/mq11.bin"
qtun "$tmp/mq11.bin"
qpeer
QO="$(qrun "$tmp/raw.hex" 0.5)"
sleep 0.2
stop_tun
check "quic_non_initial_first_passes_at_once: the datagram reaches the server within 40 ms" yes \
    "$(awk -v a="$(echo "$QO" | sed -n 's/^SENT .* t=//p')" -v b="$(sed -n 's/^RAW .* t=//p' "$tmp/peer.out" | head -n 1)" \
        'BEGIN{d=b-a; print (b != "" && d < 0.04) ? "yes" : "no " d}')"

rm -f "$tmp/mq12.bin"
"$PRE" "$tmp/mq12.bin" m.test quic 12 || skip "preload mq12"
ip netns exec dsd-r ip route replace 10.78.0.2/32 dev vr2 mtu 1300
qtun "$tmp/mq12.bin"
qpeer
check "quic_resize_follows_path_mtu: the resized row opens" "REPLY srv:m.test from 10.78.0.1" "$(qrun "$tmp/m.hex" 3 | tail -n 1)"
stop_tun
ip netns exec dsd-r ip route del 10.78.0.2/32 dev vr2 mtu 1300
check "quic_resize_follows_path_mtu: the Initial grows only to the path MTU less 28" 1272 \
    "$(sed -n 's/^INIT [0-9]* len=\([0-9]*\) .*/\1/p' "$tmp/peer.out" | sort -u | tr '\n' ' ' | sed 's/ $//')"
check "quic_resize_follows_path_mtu: the win lands on the resize row" "12 2 2" "$(DUMP --quic "$tmp/mq12.bin" m.test win)"

rm -f "$tmp/mq13.bin"
qtun "$tmp/mq13.bin"
qpeer --icmp-once
check "quic_icmp_in_window_moves_on: the flow opens on the next row" "REPLY srv:ic.test from 10.78.0.1" "$(qrun "$tmp/ic.hex" 3 | tail -n 1)"
check "quic_icmp_in_window_moves_on: the server sent its unreachable" 1 "$(grep -c '^ICMP' "$tmp/peer.out")"
check "quic_icmp_in_window_moves_on: the refused attempt is a loss with reason icmp" 1 "$(qlog 'ic\.test' none loss icmp)"
stop_tun
check "quic_icmp_in_window_moves_on: one loss then one win" "1 2" "$(DUMP --quic "$tmp/mq13.bin" ic.test sum)"

rm -f "$tmp/mq14.bin"
"$PRE" "$tmp/mq14.bin" ic.test quic 8 || skip "preload mq14"
qtun "$tmp/mq14.bin"
qpeer --answers-fakes
: >"$tmp/tun.log"
QO="$(qrun "$tmp/ic.hex" 2)"
for _ in 1 2 3 4 5 6 7 8 9 10; do
    [ "$(qlog 'ic\.test' quic:8 loss)" = 1 ] && break
    sleep 0.1
done
check "answer_to_a_quic_fake_is_no_win: the server answered the fake" yes "$(grep -q '^FAKED' "$tmp/peer.out" && echo yes || echo no)"
check "answer_to_a_quic_fake_is_no_win: the row is a silent loss" "1 0" "$(qlog 'ic\.test' quic:8 loss silent) $(qlog 'ic\.test' quic:8 win)"
check "answer_to_a_quic_fake_is_no_win: no row wins" 0 "$(qlog 'ic\.test' '[a-z0-9:_-]+' win)"
stop_tun

qplog() { grep -cE "^tunvless\[debug\]: desync $1: pinned quic strategy $2 $3 \($4\) in [0-9]+ ms\$" "$tmp/tun.log"; }
qanswers() { echo "$1" | grep -v '^SENT' | tr '\n' ' ' | sed 's/ $//'; }
peer_lines() { printf '%s %s %s' "$(grep -c '^INIT' "$tmp/peer.out")" "$(grep -c '^DROP' "$tmp/peer.out")" "$(grep -c '^RAW' "$tmp/peer.out")"; }

rm -f "$tmp/mqp1.bin"
: >"$tmp/tun.log"
qtun "$tmp/mqp1.bin"
qpeer --quic-dpi q.test
push_pins 'q.test quic=quic:1'
check "pinned_quic_plays_once_and_records_nothing: the blocked name opens" "REPLY srv:q.test from 10.78.0.1" \
    "$(qrun "$tmp/q.hex" 3 | tail -n 1)"
check "pinned_quic_plays_once_and_records_nothing: one pinned win is logged" 1 "$(qplog 'q\.test' quic:1 win ok)"
check "pinned_quic_plays_once_and_records_nothing: no strategy line" 0 "$(qlog 'q\.test' '[a-z0-9:_-]+' '[a-z]+')"
check "pinned_quic_plays_once_and_records_nothing: one real Initial reached the server, none dropped" "1 0" \
    "$(grep -c '^INIT' "$tmp/peer.out") $(grep -c '^DROP' "$tmp/peer.out")"
sleep 1.5
check "pinned_quic_plays_once_and_records_nothing: no card row" 0 "$(dsy_n q.test)"
stop_tun
check "pinned_quic_plays_once_and_records_nothing: nothing is saved for the name" 0 "$(DUMP --quic "$tmp/mqp1.bin" q.test total)"

rm -f "$tmp/mqp2.bin"
: >"$tmp/tun.log"
qtun "$tmp/mqp2.bin"
qpeer --quic-dpi q.test
push_pins 'q.test quic=none'
QO="$(qrun "$tmp/q.hex" 1.5 443 later-datagram-after-pinned-loss)"
check "pinned_quic_none_loses_and_refuses: silence, then the next datagram is refused" "TIMEOUT REFUSED" "$(qanswers "$QO")"
check "pinned_quic_none_loses_and_refuses: one pinned silent loss is logged" 1 "$(qplog 'q\.test' none loss silent)"
check "pinned_quic_none_loses_and_refuses: no strategy line" 0 "$(qlog 'q\.test' '[a-z0-9:_-]+' '[a-z]+')"
check "pinned_quic_none_loses_and_refuses: one plain Initial dropped by the DPI and nothing more" "1 1 0" "$(peer_lines)"
stop_tun
check "pinned_quic_none_loses_and_refuses: nothing is saved for the name" 0 "$(DUMP --quic "$tmp/mqp2.bin" q.test total)"

rm -f "$tmp/mqp3.bin"
: >"$tmp/tun.log"
qtun "$tmp/mqp3.bin"
qpeer
push_pins 'q.test quic=quic:99'
check "unloaded_quic_pin_refuses_at_once: the client is refused within 100 ms" REFUSED "$(qrun "$tmp/q.hex" 0.1 | tail -n 1)"
sleep 0.3
check "unloaded_quic_pin_refuses_at_once: the server host sees no datagram" 0 "$(grep -c '^SEEN' "$tmp/peer.out")"
check "unloaded_quic_pin_refuses_at_once: one pinlost event" 1 \
    "$(grep -cxF '{"type":"pinlost","id":"quic:99","proto":"quic"}' "$EV")"
check "unloaded_quic_pin_refuses_at_once: the refusal is logged once" 1 \
    "$(grep -cxF 'tunvless[debug]: desync q.test: pinned quic strategy is not loaded, refused' "$tmp/tun.log")"
stop_tun

rm -f "$tmp/mqpc.bin"
: >"$tmp/tun.log"
qtun "$tmp/mqpc.bin"
qpeer
push_pins 'q.test quic=!'
check "a_quic_pin_two_groups_differ_on_refuses_at_once: the client is refused within 100 ms" REFUSED \
    "$(qrun "$tmp/q.hex" 0.1 | tail -n 1)"
sleep 0.3
check "a_quic_pin_two_groups_differ_on_refuses_at_once: the server host sees no datagram" 0 "$(grep -c '^SEEN' "$tmp/peer.out")"
check "a_quic_pin_two_groups_differ_on_refuses_at_once: no pinlost event" 0 "$(grep -c '"pinlost"' "$EV")"
check "a_quic_pin_two_groups_differ_on_refuses_at_once: the refusal names the clash" 1 \
    "$(grep -cxF 'tunvless[debug]: desync q.test: pinned differently by two groups, refused' "$tmp/tun.log")"
check "a_quic_pin_two_groups_differ_on_refuses_at_once: and not a strategy that is not loaded" 0 \
    "$(grep -c 'is not loaded' "$tmp/tun.log")"
stop_tun

rm -f "$tmp/mqp4.bin"
: >"$tmp/tun.log"
qtun "$tmp/mqp4.bin"
qpeer --quic-dpi q.test
push_pins 'q.test tcp=golden:1'
check "a_tcp_only_pin_leaves_quic_auto: the blocked name opens" "REPLY srv:q.test from 10.78.0.1" \
    "$(qrun "$tmp/q.hex" 5 | tail -n 1)"
check "a_tcp_only_pin_leaves_quic_auto: the race lost on none first" 1 "$(qlog 'q\.test' none loss)"
check "a_tcp_only_pin_leaves_quic_auto: then won on another row" 1 "$(qlog 'q\.test' '[a-z0-9:_-]+' win)"
check "a_tcp_only_pin_leaves_quic_auto: no pinned line" 0 "$(grep -c 'pinned' "$tmp/tun.log")"
stop_tun
QTOP="$(DUMP --quic "$tmp/mqp4.bin" q.test top)"
check "a_tcp_only_pin_leaves_quic_auto: the memory's QUIC row names a generated fake row" yes \
    "$(case "$QTOP" in '"id":"quic:'[1-7]'","wins":1,'*|'"id":"quic:2'[0-2]'","wins":1,'*) echo yes;; *) echo "no $QTOP";; esac)"

rm -f "$tmp/mqp5.bin"
: >"$tmp/tun.log"
qtun "$tmp/mqp5.bin"
qpeer
push_pins 'q.test quic=quic:1'
ip netns exec dsd-r iptables -A OUTPUT -d 10.78.0.2 -p udp --dport 443 -j DROP
QO="$(qrun "$tmp/q.hex" 1 443 later-datagram-after-pinned-play-failure)"
ip netns exec dsd-r iptables -D OUTPUT -d 10.78.0.2 -p udp --dport 443 -j DROP
check "a_pinned_quic_play_that_cannot_send_refuses: silence, then the next datagram is refused" "TIMEOUT REFUSED" \
    "$(qanswers "$QO")"
check "a_pinned_quic_play_that_cannot_send_refuses: one pinned play loss is logged" 1 "$(qplog 'q\.test' quic:1 loss play)"
check "a_pinned_quic_play_that_cannot_send_refuses: no strategy line" 0 "$(qlog 'q\.test' '[a-z0-9:_-]+' '[a-z]+')"
stop_tun
python3 -I -c '
import sys
sys.path.insert(0, sys.argv[1])
import quicinit as q
hs = q.client_hello("odd.test")
frame = b"\x06" + q.varint(0) + q.varint(len(hs)) + hs + b"\x1c\x00\x00\x00"
print(q.seal(q.V1, q.DCID, q.SCID, b"", 0, frame, 1200).hex())
' "$HERE" >"$tmp/odd.hex"
rm -f "$tmp/mqp6.bin"
: >"$tmp/tun.log"
qtun "$tmp/mqp6.bin"
qpeer
push_pins 'odd.test quic=quic:13'
QO="$(qrun "$tmp/odd.hex" 1 443 later-datagram-after-unbuildable-play)"
check "a_pinned_quic_profile_that_cannot_be_built_refuses: silence, then the next datagram is refused" "TIMEOUT REFUSED" \
    "$(qanswers "$QO")"
check "a_pinned_quic_profile_that_cannot_be_built_refuses: one pinned play loss is logged" 1 \
    "$(qplog 'odd\.test' quic:13 loss play)"
check "a_pinned_quic_profile_that_cannot_be_built_refuses: the server host sees no datagram" 0 \
    "$(grep -c '^SEEN' "$tmp/peer.out")"
stop_tun
mkdir -p "$tmp/quic"
printf '%s\n' '--filter-udp=443 --lua-desync=fake:blob=stun:repeats=6 --lua-desync=udplen:increment=8' >"$tmp/quic/decoy"
printf '%s\n' '--payload=quic_initial --lua-desync=send:ipfrag:ipfrag_pos_udp=88 --lua-desync=drop' >"$tmp/quic/pieces"
printf '%s\n' '--payload=quic_initial --lua-desync=send:ipfrag:ipfrag_pos_udp=88:ipfrag_disorder --lua-desync=drop' >"$tmp/quic/swapped"
printf '%s\n' '--lua-desync=multisplit:pos=7' >"$tmp/quic/seven"
FRAGCAP='
import socket, struct, sys, time
s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(0x0800))
s.bind(("vs", 0))
s.settimeout(3)
got = []
print("READY", flush=True)
end = time.monotonic() + 5
while len(got) < 2 and time.monotonic() < end:
    try:
        p = s.recv(2048)[14:]
    except socket.timeout:
        break
    at = struct.unpack(">H", p[6:8])[0]
    if p[9] == 17 and p[16:20] == socket.inet_aton("10.78.0.2") and at & 0x3fff:
        got.append(str((at & 0x1fff) * 8))
print(" ".join(got))
'
pieces_order() {
    ip netns exec dsd-s python3 -I -c "$FRAGCAP" >"$tmp/frag.cap" &
    FP=$!
    wait_in "$tmp/frag.cap" READY
    PIECES="$(qrun "$tmp/q.hex" 3 | tail -n 1)"
    wait "$FP"
}
quic_tun() {
    rm -f "$1"
    : >"$tmp/tun.log"
    TUN_EXTRA="--desync-strategies $tmp/quic"
    qtun "$1"
    TUN_EXTRA=""
}
quic_tun "$tmp/mqu1.bin"
qpeer --quic-dpi q.test
check "own_quic_strategy_opens_in_auto: the blocked name opens" "REPLY srv:q.test from 10.78.0.1" "$(qrun "$tmp/q.hex" 5 | tail -n 1)"
check "own_quic_strategy_opens_in_auto: the plain hello lost, then an own one won" "1 1" \
    "$(qlog 'q\.test' none loss) $(qlog 'q\.test' 'user:(decoy|pieces|swapped)' win)"
check "own_quic_strategy_opens_in_auto: no tls strategy was tried" 0 "$(grep -c 'user:seven' "$tmp/tun.log")"
sleep 2.5
check "own_quic_strategy_opens_in_auto: its stats name the site" '"tried":1,"won":1,"names":["q.test"]' "$(own_of decoy | tail -n 1)"
stop_tun

quic_tun "$tmp/mqu2.bin"
qpeer --quic-dpi q.test
push_pins 'q.test quic=user:decoy'
check "pinned_own_quic_strategy: the blocked name opens" "REPLY srv:q.test from 10.78.0.1" "$(qrun "$tmp/q.hex" 3 | tail -n 1)"
check "pinned_own_quic_strategy: one pinned win is logged" 1 "$(qplog 'q\.test' user:decoy win ok)"
check "pinned_own_quic_strategy: six decoys as long as the blob, at a full ttl" 6 "$(grep -cE '^RAW [0-9]+ len=100 ttl=6[34] ' "$tmp/peer.out")"
check "pinned_own_quic_strategy: one Initial, not dropped" "1 0" "$(grep -c '^INIT' "$tmp/peer.out") $(grep -c '^DROP' "$tmp/peer.out")"
stop_tun

quic_tun "$tmp/mqu3.bin"
qpeer
push_pins 'q.test quic=user:pieces'
for m in 4660 0; do
    ip netns exec dsd-r iptables -t mangle -I OUTPUT -d 10.78.0.2 -p udp -f -m mark --mark $m -m comment --comment "qtail$m"
done
pieces_order
check "quic_hello_in_ip_fragments: the server puts it together and answers" "REPLY srv:q.test from 10.78.0.1" "$PIECES"
check "quic_hello_in_ip_fragments: the first piece goes first" "0 88" "$(tail -n 1 "$tmp/frag.cap")"
check "quic_hello_in_ip_fragments: one pinned win is logged" 1 "$(qplog 'q\.test' user:pieces win ok)"
check "quic_hello_in_ip_fragments: the server saw the hello once" 1 "$(grep -c '^INIT' "$tmp/peer.out")"
check "quic_hello_in_ip_fragments: one second fragment left, with the process mark" "1 0" "$(mcount qtail4660) $(mcount qtail0)"
for m in 4660 0; do
    ip netns exec dsd-r iptables -t mangle -D OUTPUT -d 10.78.0.2 -p udp -f -m mark --mark $m -m comment --comment "qtail$m"
done
stop_tun

quic_tun "$tmp/mqu5.bin"
qpeer
push_pins 'q.test quic=user:swapped'
pieces_order
check "quic_pieces_in_the_other_order: the server puts them together and answers" "REPLY srv:q.test from 10.78.0.1" "$PIECES"
check "quic_pieces_in_the_other_order: the second piece goes first" "88 0" "$(tail -n 1 "$tmp/frag.cap")"
stop_tun

quic_tun "$tmp/mqu4.bin"
qpeer
push_pins 'q.test quic=user:seven'
check "quic_pin_of_a_tls_strategy_refuses_at_once: the client is refused" REFUSED "$(qrun "$tmp/q.hex" 0.1 | tail -n 1)"
check "quic_pin_of_a_tls_strategy_refuses_at_once: one pinlost event" 1 \
    "$(grep -cxF '{"type":"pinlost","id":"user:seven","proto":"quic"}' "$EV")"
stop_tun

vpeer() {
    [ -n "$PP" ] && { kill "$PP" 2>/dev/null; wait "$PP" 2>/dev/null; }
    rm -f "$tmp/voice.out"
    ip netns exec dsd-s python3 -I "$HERE/desync-voice-peer.py" serve 10.78.0.2 "${2:-50001}" "$1" >"$tmp/voice.out" 2>&1 &
    PP=$!
    wait_in "$tmp/voice.out" READY
}
vcall() { ip netns exec dsd-c timeout 20 python3 -I "$HERE/desync-voice-peer.py" call 198.18.0.5 "${VP:-50001}" "$@" 2>&1 | tr '\n' '|'; }
vlog() { sed -n "s/^tunvless\[debug\]: desync $1: voice strategy \([a-z0-9:_]* [a-z]* ([a-z]*)\) in [0-9]* ms\$/\1/p" "$tmp/tun.log" | tr '\n' '|'; }
vports() { sed -n 's/^GOT [0-9.]* \([0-9]*\) .*/\1/p' "$tmp/voice.out" | sort -u | grep -c .; }
rm -f "$tmp/mqv.bin"
qtun "$tmp/mqv.bin"
ip netns exec dsd-r iptables -t mangle -A OUTPUT -d 10.78.0.2 -p udp --dport 50001 -m mark --mark 0 -m comment --comment vumark

vpeer any
: >"$tmp/tun.log"
V="$(vcall discord ask=1 recv=2 recv=1 say=rtp recv=1)"
VPORT="$(echo "$V" | sed -n 's/^ANSWER 10\.78\.0\.1 \([0-9]*\)|.*/\1/p')"
check "voice_opens_with_the_first_decoy: the client gets the answer to its request, then the rest from the same port" \
    "ANSWER 10.78.0.1 $VPORT|ECHO $VPORT after|ECHO $VPORT rtp|" "$V"
check "voice_opens_with_the_first_decoy: it is logged" "zero64:6 win (ok)|" "$(vlog discord)"
check "voice_opens_with_the_first_decoy: six decoys, the request, the later datagram, one port" "6 1 1 1" \
    "$(grep -c 'len=64 other' "$tmp/voice.out") $(grep -c 'discord$' "$tmp/voice.out") $(grep -c 'len=3 other' "$tmp/voice.out") $(vports)"
check "voice_opens_with_the_first_decoy: nothing leaves unmarked" 0 "$(mcount vumark)"

vpeer any
check "other_udp_is_not_held: the echo comes at once" "ECHO" "$(vcall discord say=game recv=0.2 | cut -d' ' -f1)"
check "other_udp_is_not_held: one datagram reached the server" "1" "$(grep -c '^GOT' "$tmp/voice.out")"
vpeer any
check "a_request_later_in_a_flow_is_not_held: it is answered" "ECHO|ANSWER|" \
    "$(vcall discord say=game recv=0.5 ask=1 recv=0.5 | sed 's/ [^|]*//g')"
check "a_request_later_in_a_flow_is_not_held: it goes without a decoy" "2 1" \
    "$(grep -c '^GOT' "$tmp/voice.out") $(grep -c 'discord$' "$tmp/voice.out")"

vpeer small
: >"$tmp/tun.log"
check "voice_attempt_has_its_own_port: the third strategy opens" "ANSWER 0101|" "$(vcall stun ask=1 recv=3)"
check "voice_attempt_has_its_own_port: two silent losses before it" "quic_initial:6 loss (silent)|quic_initial:11 loss (silent)|stun:6 win (ok)|" "$(vlog stun)"
check "voice_attempt_has_its_own_port: three ports, nothing after a cut" "3 0" "$(vports) $(grep -c '^LOST' "$tmp/voice.out")"
: >"$tmp/tun.log"
check "the_winner_is_first_next_time: it opens" "ANSWER 0101|" "$(vcall stun ask=1 recv=0.35)"
check "the_winner_is_first_next_time: at the first attempt" "stun:6 win (ok)|" "$(vlog stun)"
check "the_winner_is_first_next_time: discord keeps its own" "zero64:6 loss (silent)|stun:6 win (ok)|" \
    "$(vcall discord ask=1 recv=3 >/dev/null; vlog discord)"

vpeer slow
: >"$tmp/tun.log"
check "a_newer_request_does_not_hide_a_late_answer: the client gets it" "ANSWER 0101|" "$(vcall stun ask=1 sleep=0.1 ask=1 recv=1)"
check "a_newer_request_does_not_hide_a_late_answer: at the first attempt" "stun:6 win (ok)|" "$(vlog stun)"

vpeer dead
: >"$tmp/tun.log"
V="$(vcall stun ask=1 recv=2.5 say=late sleep=0.3)"
check "after_every_strategy_the_flow_passes: silence, no refusal" "TIMEOUT|" "$V"
check "after_every_strategy_the_flow_passes: each strategy once, the last winner first" \
    "stun:6 loss (silent)|quic_initial:6 loss (silent)|quic_initial:11 loss (silent)|quic_initial:2 loss (silent)|none loss (silent)|" "$(vlog stun)"
check "after_every_strategy_the_flow_passes: the later datagram goes to the server" 1 "$(grep -c 'len=4 other' "$tmp/voice.out")"
ip netns exec dsd-r iptables -I OUTPUT -d 10.78.0.2 -p udp --dport 50001 -m length --length 48 -j DROP
: >"$tmp/tun.log"
vcall discord ask=1 recv=2.5 >/dev/null
check "a_strategy_that_cannot_be_sent_does_not_stop_the_rest" \
    "stun:6 loss (play)|zero64:6 loss (silent)|quic_initial:6 loss (silent)|quic_initial:11 loss (silent)|none loss (silent)|" "$(vlog discord)"
ip netns exec dsd-r iptables -D OUTPUT -d 10.78.0.2 -p udp --dport 50001 -m length --length 48 -j DROP
vpeer small
: >"$tmp/tun.log"
vcall stun ask=1 recv=1 >/dev/null
check "a_dead_server_does_not_move_the_winner" "stun:6 win (ok)|" "$(vlog stun)"

vpeer error
: >"$tmp/tun.log"
check "an_error_response_is_an_answer: the client gets it" "ANSWER 0111|" "$(vcall stun ask=1 recv=1)"
check "an_error_response_is_an_answer: and it is a win" "stun:6 win (ok)|" "$(vlog stun)"

vpeer any
: >"$tmp/tun.log"
check "wireguard_opens_with_zeros: the client gets the answer, then the rest" "ANSWER|ECHO|ECHO|" \
    "$(vcall wireguard ask=1 recv=1 recv=1 say=data recv=1 | sed 's/ [^|]*//g')"
check "wireguard_opens_with_zeros: it is logged" "zero64:6 win (ok)|" "$(vlog wireguard)"
check "wireguard_opens_with_zeros: six decoys, one handshake, one port, nothing of QUIC" "6 1 1 0" \
    "$(grep -c 'len=64 other' "$tmp/voice.out") $(grep -c 'wireguard$' "$tmp/voice.out") $(vports) $(grep -c 'len=1200' "$tmp/voice.out")"
vpeer slower
: >"$tmp/tun.log"
check "a_slow_wireguard_server_is_waited_for: the client gets the answer" "ANSWER wireguard|" "$(vcall wireguard ask=1 recv=2)"
check "a_slow_wireguard_server_is_waited_for: at the first attempt" "zero64:6 win (ok)|" "$(vlog wireguard)"
vpeer big
: >"$tmp/tun.log"
check "a_new_handshake_plays_the_next_strategy: the fourth opens" "TIMEOUT|TIMEOUT|TIMEOUT|ANSWER wireguard|" \
    "$(vcall wireguard ask=1 recv=0.6 ask=1 recv=0.6 ask=1 recv=0.6 ask=1 recv=1)"
check "a_new_handshake_plays_the_next_strategy: one for each handshake" \
    "zero64:6 loss (silent)|zero4:6 loss (silent)|stun:6 loss (silent)|quic_initial:6 win (ok)|" "$(vlog wireguard)"
check "a_new_handshake_plays_the_next_strategy: a port for each, no handshake twice" "4 4 0 0" \
    "$(vports) $(grep -c 'wireguard$' "$tmp/voice.out") $(grep -c '^REPLAY' "$tmp/voice.out") $(grep -c '^LOST' "$tmp/voice.out")"
: >"$tmp/tun.log"
check "the_wireguard_winner_is_first_next_time" "ANSWER wireguard|quic_initial:6 win (ok)|" \
    "$(vcall wireguard ask=1 recv=1)$(vlog wireguard)"
vpeer dead
: >"$tmp/tun.log"
vcall wireguard ask=1 sleep=0.1 ask=1 sleep=0.1 ask=1 sleep=0.1 ask=1 sleep=0.1 ask=1 sleep=0.1 ask=1 sleep=0.1 ask=1 sleep=0.3 >/dev/null
check "after_every_strategy_wireguard_starts_over: in the same order" \
    "quic_initial:6 loss (silent)|zero64:6 loss (silent)|zero4:6 loss (silent)|stun:6 loss (silent)|none loss (silent)|quic_initial:6 loss (silent)|" \
    "$(vlog wireguard)"
check "after_every_strategy_wireguard_starts_over: every handshake on a port of its own" "7 7 0" \
    "$(vports) $(grep -c 'wireguard$' "$tmp/voice.out") $(grep -c '^LOST' "$tmp/voice.out")"
kill "$PP" 2>/dev/null
wait "$PP" 2>/dev/null
PP=""
: >"$tmp/tun.log"
vcall wireguard ask=1 sleep=3 ask=1 recv=2 >"$tmp/wgr.out" &
VC=$!
sleep 1
vpeer any
wait "$VC"
check "a_closed_port_costs_wireguard_one_strategy: the next handshake opens" "ANSWER wireguard|" "$(cat "$tmp/wgr.out")"
check "a_closed_port_costs_wireguard_one_strategy: with the next decoy" "quic_initial:6 loss (silent)|zero64:6 win (ok)|" "$(vlog wireguard)"

VP=443
vpeer any 443
: >"$tmp/tun.log"
check "port_443_opens_like_any_other: stun" "ANSWER 0101|ECHO|" "$(vcall stun ask=1 recv=1 recv=1 | sed 's/ECHO [^|]*/ECHO/')"
check "port_443_opens_like_any_other: discord" ANSWER "$(vcall discord ask=1 recv=1 | cut -d' ' -f1)"
check "port_443_opens_like_any_other: wireguard, then its data" "ANSWER|ECHO|ECHO|" \
    "$(vcall wireguard ask=1 recv=1 recv=1 say=data recv=1 | sed 's/ [^|]*//g')"
check "port_443_opens_like_any_other: each with a decoy" "stun:6 win (ok)|stun:6 win (ok)|zero64:6 win (ok)|" \
    "$(vlog stun)$(vlog discord)$(vlog wireguard)"
vpeer any 443
check "other_udp_to_443_is_not_held: one datagram, one echo" "ECHO 1" "$(vcall stun say=game recv=0.5 | cut -d' ' -f1) $(grep -c '^GOT' "$tmp/voice.out")"
VP=""

SRCPORT='
import socket, sys
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.bind(("", int(sys.argv[1])))
s.settimeout(3)
for p in (50001, 50002):
    s.sendto(b"x", ("198.18.0.5", p))
    try:
        s.recvfrom(100)
        print("ECHO")
    except socket.timeout:
        print("TIMEOUT")
'
kill "$PP" 2>/dev/null
wait "$PP" 2>/dev/null
PP=""
rm -f "$tmp/ka.out" "$tmp/kb.out"
ip netns exec dsd-s python3 -I "$HERE/desync-voice-peer.py" serve 10.78.0.2 50001 any >"$tmp/ka.out" 2>&1 &
KA=$!
ip netns exec dsd-s python3 -I "$HERE/desync-voice-peer.py" serve 10.78.0.2 50002 any >"$tmp/kb.out" 2>&1 &
KB=$!
wait_in "$tmp/ka.out" READY
wait_in "$tmp/kb.out" READY
seen_port() { sed -n 's/^GOT [0-9.]* \([0-9]*\) .*/\1/p' "$1" | sort -u | tr '\n' ' '; }
check "one_source_keeps_one_port_to_two_addresses: both answer" "ECHO|ECHO|" \
    "$(ip netns exec dsd-c timeout 20 python3 -I -c "$SRCPORT" 41000 2>&1 | tr '\n' '|')"
check "one_source_keeps_one_port_to_two_addresses: both servers saw the client's own port" "41000 41000 " \
    "$(seen_port "$tmp/ka.out")$(seen_port "$tmp/kb.out")"
ip netns exec dsd-r python3 -I -c 'import socket,time
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.bind(("", 41001))
print("HELD", flush=True)
time.sleep(60)' >"$tmp/held.out" 2>&1 &
KH=$!
wait_in "$tmp/held.out" HELD
kill "$KA" "$KB" 2>/dev/null
wait "$KA" "$KB" 2>/dev/null
rm -f "$tmp/ka.out" "$tmp/kb.out"
ip netns exec dsd-s python3 -I "$HERE/desync-voice-peer.py" serve 10.78.0.2 50001 any >"$tmp/ka.out" 2>&1 &
KA2=$!
ip netns exec dsd-s python3 -I "$HERE/desync-voice-peer.py" serve 10.78.0.2 50002 any >"$tmp/kb.out" 2>&1 &
KB2=$!
wait_in "$tmp/ka.out" READY
wait_in "$tmp/kb.out" READY
check "a_taken_port_falls_back: the datagram still arrives and is answered" "ECHO|ECHO|" \
    "$(ip netns exec dsd-c timeout 20 python3 -I -c "$SRCPORT" 41001 2>&1 | tr '\n' '|')"
check "a_taken_port_falls_back: it came from another port" "yes" \
    "$(p="$(seen_port "$tmp/ka.out")"; [ -n "$p" ] && [ "$p" != "41001 " ] && echo yes || echo no)"
kill "$KH" "$KA2" "$KB2" 2>/dev/null
wait "$KH" "$KA2" "$KB2" 2>/dev/null

: >"$tmp/tun.log"
vcall stun ask=1 recv=0.5 >/dev/null
check "a_closed_port_ends_an_attempt_early" yes "$(vlog stun | grep -qE '^stun:6 loss [(](icmp|play)[)]' && echo yes || echo no)"
stop_tun
ip netns exec dsd-r iptables -t mangle -D OUTPUT -d 10.78.0.2 -p udp --dport 50001 -m mark --mark 0 -m comment --comment vumark
ip netns exec dsd-r iptables -t nat -D PREROUTING -i vr1 -d 198.18.0.5 -p udp -j DNAT --to-destination 10.78.0.2

ip netns exec dsd-r iptables -A OUTPUT -o dsd0 -p udp -m mark --mark 4660 -j DROP
"$PRE" "$tmp/udp-mem.bin" c.test quic 0:f 1:f 2:f 3:f 4:f 5:f 6:f 7:f 8:f 9:f 10:f 11:f 12:f 13:f 14:f 15:f 16:f 17:f \
    18:f 19:f 20:f 21:f 22:f 23:f 24:f 25:f || skip "preload udp-mem"
: >"$tmp/tun.log"
start_tun "$tmp/udp-mem.bin"
ip netns exec dsd-r ip addr add 10.99.0.1/24 dev dsd0
ip netns exec dsd-r ip route replace 239.0.0.0/8 dev dsd0
ip netns exec dsd-r ip route replace 255.255.255.255/32 dev dsd0
ip netns exec dsd-r python3 -I -c "$UDPCAP" "$tmp/mc.cap" 2 &
CP=$!
wait_in "$tmp/mc.cap" READY
ip netns exec dsd-r python3 -I -c '
import socket, sys
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.bind(("10.99.0.1", 0))
d = bytes.fromhex(open(sys.argv[1]).read().strip())
s.sendto(d, ("239.1.1.1", 443))
s.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
s.sendto(d, ("239.255.255.250", 443))
s.sendto(d, ("255.255.255.255", 443))
' "$tmp/c.hex" 2>&1
wait "$CP" 2>/dev/null
check "udp_multicast_gets_no_icmp: no ICMP error for a multicast destination" 0 "$(grep -vc READY "$tmp/mc.cap")"
check "udp_multicast_gets_no_icmp: the datagram is still refused and logged" 1 "$(grep -c 'desync refuses UDP' "$tmp/tun.log")"
ip netns exec dsd-r python3 -I -c "$UDPCAP" "$tmp/src.cap" 2 &
CP=$!
wait_in "$tmp/src.cap" READY
ip netns exec dsd-r python3 -I -c "$UDPRAW" "$tmp/c.hex" 255.255.255.255 224.0.0.1 2>&1
wait "$CP" 2>/dev/null
check "udp_non_unicast_source_gets_no_icmp: no ICMP error to broadcast or multicast sources" 0 "$(grep -vc READY "$tmp/src.cap")"
ip netns exec dsd-r python3 -I -c "$UDPCAP" "$tmp/src2.cap" 2 &
CP=$!
wait_in "$tmp/src2.cap" READY
ip netns exec dsd-r python3 -I -c "$UDPRAW" "$tmp/c.hex" 10.77.0.1 2>&1
wait "$CP" 2>/dev/null
ip netns exec dsd-r python3 -I -c "$UDPCAP" "$tmp/src3.cap" 2 &
CP=$!
wait_in "$tmp/src3.cap" READY
ip netns exec dsd-r python3 -I -c "$UDPPKT" "$tmp/c.hex" 0.0.0.0 2>&1
wait "$CP" 2>/dev/null
check "udp_zero_source_gets_no_icmp: a datagram injected into the TUN from 0.0.0.0 gets no ICMP" 0 "$(grep -vc READY "$tmp/src3.cap")"
ip netns exec dsd-r python3 -I -c "$UDPCAP" "$tmp/src4.cap" 2 &
CP=$!
wait_in "$tmp/src4.cap" READY
ip netns exec dsd-r python3 -I -c "$UDPPKT" "$tmp/c.hex" 10.77.0.1 2>&1
wait "$CP" 2>/dev/null
check "udp_zero_source_gets_no_icmp: the same injection from a client address gets one" 1 "$(grep -vc READY "$tmp/src4.cap")"
check "udp_non_unicast_source_gets_no_icmp: a unicast source of the same kind is answered" 1 "$(grep -vc READY "$tmp/src2.cap")"
stop_tun

: >"$tmp/tun.log"
start_tun "$tmp/udp-mem.bin"
ip netns exec dsd-r python3 -I -c "$UDPCAP" "$tmp/icmp.cap" 10 41 &
CP=$!
wait_in "$tmp/icmp.cap" READY
ip netns exec dsd-c python3 -I -c "$UDPSEND" 1 "$tmp/c.hex" >"$tmp/udp1.out" 2>&1
ip netns exec dsd-c python3 -I -c "$UDPSEND" 40 "$tmp/c.hex" u >"$tmp/udp40.out" 2>&1
wait "$CP" 2>/dev/null
check "udp_into_desync_gets_icmp_unreachable: the client sees a refusal" REFUSED "$(cat "$tmp/udp1.out")"
check "udp_into_desync_gets_icmp_unreachable: type 3 code 3 quoting the datagram" \
    "3 3 proto=17 dst=198.18.0.5 dport=443 len=56 sport=40990" "$(grep -v READY "$tmp/icmp.cap" | head -1)"
sort -u "$tmp/icmp.cap.in" >"$tmp/icmp.came"
sed -n 's/.* sport=//p' "$tmp/icmp.cap" | sort -u >"$tmp/icmp.answered"
check "udp_into_desync_gets_icmp_unreachable: the burst reached the tunnel" yes \
    "$([ "$(wc -l <"$tmp/icmp.came")" -ge 30 ] && echo yes || echo "$(wc -l <"$tmp/icmp.came") of 41")"
check "udp_into_desync_gets_icmp_unreachable: every datagram of a burst is answered, not only the first" "" \
    "$(comm -3 "$tmp/icmp.came" "$tmp/icmp.answered")"
check "udp_refusal_log_rate_limited: the burst of 40 datagrams was sent whole" SENT "$(cat "$tmp/udp40.out")"
check "udp_refusal_log_rate_limited: 41 refusals make one log line" 1 "$(grep -c 'desync refuses UDP' "$tmp/tun.log")"
stop_tun

fi

UDP6CAP='
import socket, sys, time
s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(3))
s.bind(("dsd0", 0))
s.settimeout(0.3)
open(sys.argv[1], "w").write("READY\n")
end = time.time() + float(sys.argv[2])
out = open(sys.argv[1], "a")
while time.time() < end:
    try:
        p = s.recv(2048)
    except socket.timeout:
        continue
    if len(p) < 48 or p[0] >> 4 != 6 or p[6] != 58:
        continue
    q = p[48:]
    out.write("%d %d nh=%d dst=%s dport=%d len=%d t=%.6f\n" % (
        p[40], p[41], q[6], socket.inet_ntop(socket.AF_INET6, q[24:40]), q[42] << 8 | q[43], len(p), time.monotonic()))
    out.flush()
'
UDP6SEND='
import socket, sys, time
d = b"x" * 32
if sys.argv[1] == "burst":
    u = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM)
    u.bind(("fd00:77::1", 40992))
    t0 = time.monotonic()
    for i in range(int(sys.argv[2])):
        u.sendto(d, ("fd00:78::2", 443))
    print("SENT %.6f" % (time.monotonic() - t0))
    sys.exit(0)
s = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM)
s.bind(("fd00:77::1", 40991))
s.settimeout(1)
s.connect(("fd00:78::2", 443))
s.send(d)
try:
    s.recv(100)
    print("ANSWER")
except ConnectionRefusedError:
    print("REFUSED")
except socket.timeout:
    print("TIMEOUT")
'
ip netns exec dsd-c ip -6 addr add fd00:77::1/64 dev vc nodad
ip netns exec dsd-c ip -6 route add fd00:78::/64 via fd00:77::2
ip netns exec dsd-r ip -6 addr add fd00:77::2/64 dev vr1 nodad
ip netns exec dsd-r sysctl -qw net.ipv6.conf.all.forwarding=1
ip netns exec dsd-r ip -6 rule add iif vr1 table 106
start_tun6() {
    start_tun "$tmp/u6-mem.bin"
    ip netns exec dsd-r ip -6 route replace fd00:78::/64 dev dsd0 table 106
}
: >"$tmp/tun.log"
start_tun6
ip netns exec dsd-r python3 -I -c "$UDP6CAP" "$tmp/u6.cap" 3 &
CP=$!
wait_in "$tmp/u6.cap" READY
u6="$(ip netns exec dsd-c timeout 10 python3 -I -c "$UDP6SEND" one 2>&1 | tail -n 1)"
wait "$CP" 2>/dev/null
check "udp6_gets_icmp6_port_unreachable: the client sees a refusal" REFUSED "$u6"
check "udp6_gets_icmp6_port_unreachable: type 1 code 4 quoting the datagram" \
    "1 4 nh=17 dst=fd00:78::2 dport=443 len=128" "$(grep -v READY "$tmp/u6.cap" | head -1 | sed 's/ t=.*//')"
check "udp6_gets_icmp6_port_unreachable: the refusal is logged" 1 "$(grep -c 'desync refuses UDP' "$tmp/tun.log")"
start_tun6
ip netns exec dsd-r python3 -I -c "$UDP6CAP" "$tmp/u6r.cap" 4 &
CP=$!
wait_in "$tmp/u6r.cap" READY
u6r="$(ip netns exec dsd-c timeout 10 python3 -I -c "$UDP6SEND" burst 200 2>&1 | tail -n 1)"
wait "$CP" 2>/dev/null
rate6="$(grep -v READY "$tmp/u6r.cap" | python3 -I -c '
import math, sys
ts = [float(l.rsplit("t=", 1)[1]) for l in sys.stdin if l.startswith("1 4 ")]
sent = sys.argv[1].split()
dur = float(sent[1]) if len(sent) == 2 and sent[0] == "SENT" else -1
span = ts[-1] - ts[0] if ts else 0
top = 50 + math.ceil(100 * max(span, dur)) + 5
n = len(ts)
print("yes" if dur >= 0 and 50 <= n <= top and n < 200 else "no n=%d span=%.3f send=%s top=%d" % (n, span, sent, top))
' "$u6r")"
check "icmp6_rate_is_limited: 200 datagrams get between 50 and 50 + 100/s of the burst's time" yes "$rate6"
stop_tun

CLIENT_TO='
import socket, ssl, sys
ctx = ssl.create_default_context()
ctx.check_hostname = False
ctx.verify_mode = ssl.CERT_NONE
s = socket.create_connection((sys.argv[1], 443), 5)
s.settimeout(30)
try:
    ctx.wrap_socket(s, server_hostname=sys.argv[2])
    print("OPEN")
except Exception:
    print("RESET")
'
lossms() { sed -n "s/^tunvless\[debug\]: desync $1: strategy $2 loss ($3) in \([0-9]*\) ms\$/\1/p" "$tmp/tun.log" | tail -n 1; }
export DSY_GATE="$tmp/gate"
[ -n "$PP2" ] && { kill "$PP2" 2>/dev/null; wait "$PP2" 2>/dev/null; PP2=""; }
ip netns exec dsd-s iptables -N DSYK 2>/dev/null
ip netns exec dsd-s iptables -A INPUT -d 10.78.0.3 -p tcp --dport 443 -j DSYK || skip "iptables in dsd-s"

rm -f "$tmp/memk.bin"
start_tun "$tmp/memk.bin"
push_map "198.18.0.8 10.78.0.3"
start_peer echo
check "tcp_blackholed_host_is_listed: a flow before it opens on the same tunnel" OPEN \
    "$(ip netns exec dsd-c timeout 20 python3 -I -c "$CLIENT_TO" 198.18.0.5 dsd.test 2>&1 | tail -n 1)"
ip netns exec dsd-s iptables -A DSYK -p tcp --syn -j DROP
KL0="$(wc -l <"$tmp/tun.log")"
check "tcp_blackholed_host_is_listed: the client is reset after the connect timeout" RESET \
    "$(ip netns exec dsd-c timeout 40 python3 -I -c "$CLIENT_TO" 198.18.0.8 Dead.Example 2>&1 | tail -n 1)"
wait_count 'dsy_n dead.example' 1
check "tcp_blackholed_host_is_listed: the card lists the host, wins 0, losses 1" '"id":"none","wins":0,"losses":1' \
    "$(dsy_last dead.example)"
KMS="$(lossms 'dead\.example' none timeout)"
check "tcp_blackholed_host_is_listed: the loss is logged as a timeout after the connect wait" yes \
    "$([ -n "$KMS" ] && [ "$KMS" -ge 7000 ] && echo yes || echo "no ($KMS)")"
check "tcp_blackholed_host_is_listed: a first dial is not logged as a retry dial" 0 \
    "$(tail -n +"$((KL0 + 1))" "$tmp/tun.log" | grep -c ': dial failed (')"
ip netns exec dsd-s iptables -F DSYK
check "tcp_blackholed_host_is_listed: a new host after it opens" OPEN \
    "$(ip netns exec dsd-c timeout 20 python3 -I -c "$CLIENT_TO" 198.18.0.5 fresh.example 2>&1 | tail -n 1)"
check "tcp_blackholed_host_is_listed: a new host still tries strategy none first" none \
    "$(sed -n 's/^tunvless\[debug\]: desync fresh\.example: strategy \([a-z0-9:_-]*\) .*/\1/p' "$tmp/tun.log" | head -n 1)"
stop_tun
check "tcp_blackholed_host_is_listed: the loss is saved" "0 1" "$(DUMP "$tmp/memk.bin" dead.example sum)"
ip netns exec dsd-s iptables -F DSYK

rm -f "$tmp/memr.bin" "$tmp/gate"
start_tun "$tmp/memr.bin"
push_map "198.18.0.8 10.78.0.3"
start_peer rstgate 10.78.0.3
ip netns exec dsd-c timeout 40 python3 -I -c "$CLIENT_TO" 198.18.0.8 retry.example >"$tmp/r.out" 2>&1 &
RPID=$!
wait_in "$tmp/peer.out" DATA
ip netns exec dsd-s iptables -A DSYK -p tcp --syn -j DROP
touch "$tmp/gate"
wait "$RPID"
check "tcp_retry_dial_failure_charges_no_strategy: the client is reset" RESET "$(tail -n 1 "$tmp/r.out")"
check "tcp_retry_dial_failure_charges_no_strategy: only the first SYN reached the peer" 1 \
    "$(grep -c '^ACCEPT' "$tmp/peer.out" 2>/dev/null)"
RMS="$(sed -n 's/^tunvless\[debug\]: desync retry\.example: dial failed (timeout) in \([0-9]*\) ms$/\1/p' "$tmp/tun.log" | tail -n 1)"
check "tcp_retry_dial_failure_charges_no_strategy: the retry's dial is logged as a timeout of its own length" yes \
    "$([ -n "$RMS" ] && [ "$RMS" -ge 7000 ] && [ "$RMS" -lt 10000 ] && echo yes || echo "no ($RMS)")"
check "tcp_retry_dial_failure_charges_no_strategy: the dial failure charges no strategy" 0 \
    "$(grep -cE '^tunvless\[debug\]: desync retry\.example: strategy [a-z0-9:_-]+ loss \((timeout|connect)\)' "$tmp/tun.log")"
stop_tun
check "tcp_retry_dial_failure_charges_no_strategy: only the triggering loss is saved" "0 1" \
    "$(DUMP "$tmp/memr.bin" retry.example sum)"
ip netns exec dsd-s iptables -F DSYK

mkdir -p "$tmp/guess"
printf '%s\n' '--lua-desync=fake:blob=fake_default_tls:ip_autottl=-2,3-20 --lua-desync=multisplit:pos=7' >"$tmp/guess/guess"
for extra in "--desync-strategies $tmp/guess" ""; do
note="${extra:+, a ttl is read}"
: >"$tmp/tun.log"
rm -f "$tmp/memq.bin" "$tmp/gate"
TUN_EXTRA="$extra"
start_tun "$tmp/memq.bin"
TUN_EXTRA=""
push_map "198.18.0.8 10.78.0.3"
start_peer rstgate 10.78.0.3
ip netns exec dsd-c timeout 40 python3 -I -c "$CLIENT_TO" 198.18.0.8 slot.example >"$tmp/q.out" 2>&1 &
RPID=$!
wait_in "$tmp/peer.out" DATA
ip netns exec dsd-s iptables -A DSYK -p tcp --syn -j REJECT --reject-with tcp-reset
touch "$tmp/gate"
wait "$RPID"
check "tcp_retry_refused_charges_no_strategy$note: the client is reset" RESET "$(tail -n 1 "$tmp/q.out")"
check "tcp_retry_refused_charges_no_strategy$note: the refused dial is logged as a connect failure" 1 \
    "$(grep -cE '^tunvless\[debug\]: desync slot\.example: dial failed \(connect\) in [0-9]+ ms$' "$tmp/tun.log")"
ip netns exec dsd-s iptables -F DSYK
done
start_peer rstall 10.78.0.3
cpids=""
for i in 1 2 3; do
    ip netns exec dsd-c timeout 30 python3 -I -c "$CLIENT_TO" 198.18.0.8 slot.example >"$tmp/s$i.out" 2>&1 &
    cpids="$cpids $!"
done
for p in $cpids; do wait "$p"; done
check "tcp_retry_refused_charges_no_strategy: the failed flow gave its probe slot back" 7 \
    "$(grep -c '^ACCEPT' "$tmp/peer.out" 2>/dev/null)"
stop_tun

CLIENT_SLOW_RACE='
import socket, ssl, sys, time
ctx = ssl.create_default_context()
ctx.check_hostname = False
ctx.verify_mode = ssl.CERT_NONE
s = socket.create_connection(("198.18.0.5", 443), 5)
s.settimeout(40)
t0 = time.monotonic()
try:
    ctx.wrap_socket(s, server_hostname=sys.argv[1])
    print("OPEN %.3f" % (time.monotonic() - t0))
except ConnectionResetError:
    print("RESET %.3f" % (time.monotonic() - t0))
except socket.timeout:
    print("TIMEOUT %.3f" % (time.monotonic() - t0))
except Exception as e:
    print("OTHER %s %.3f" % (type(e).__name__, time.monotonic() - t0))
'
in_window() { python3 -I -c 'import sys; a, lo, hi = sys.argv[1].split(), float(sys.argv[2]), float(sys.argv[3]); print("yes" if len(a) == 2 and a[0] == "RESET" and lo <= float(a[1]) <= hi else "no (%s)" % sys.argv[1])' "$1" "$2" "$3"; }
rm -f "$tmp/memz.bin"
start_tun "$tmp/memz.bin"
DSY_NAMES=quiet.test=silent-all
export DSY_NAMES
start_peer srv
unset DSY_NAMES
ZR="$(ip netns exec dsd-c timeout 45 python3 -I -c "$CLIENT_SLOW_RACE" quiet.test 2>&1 | tail -n 1)"
sleep 0.5
check "plain_race_ends_at_10s_after_two_silent_trials: the client is reset between 10.0 and 10.6 s" yes \
    "$(in_window "$ZR" 10.0 10.6)"
check "plain_race_ends_at_10s_after_two_silent_trials: exactly two upstream connections" 2 \
    "$(grep -c '^ACCEPT' "$tmp/peer.out" 2>/dev/null)"
stop_tun

rm -f "$tmp/memw.bin"
start_tun "$tmp/memw.bin"
DSY_NAMES=turn.test=silent-first:1
export DSY_NAMES
start_peer srv
unset DSY_NAMES
WR="$(ip netns exec dsd-c timeout 45 python3 -I -c "$CLIENT_SLOW_RACE" turn.test 2>&1 | tail -n 1)"
check "win_after_one_silent_trial_within_5_3s: the second id opens between 5.0 and 5.3 s" yes \
    "$(python3 -I -c 'import sys; a = sys.argv[1].split(); print("yes" if len(a) == 2 and a[0] == "OPEN" and 5.0 <= float(a[1]) <= 5.3 else "no (%s)" % sys.argv[1])' "$WR")"
check "win_after_one_silent_trial_within_5_3s: two upstream connections" 2 "$(grep -c '^ACCEPT' "$tmp/peer.out" 2>/dev/null)"
stop_tun

CLIENT_SRV='
import socket, ssl, sys
ctx = ssl.create_default_context()
ctx.check_hostname = False
ctx.verify_mode = ssl.CERT_NONE
if len(sys.argv) > 3:
    ctx.set_alpn_protocols(["%040d" % i for i in range(int(sys.argv[3]))])
for i in range(int(sys.argv[2])):
    try:
        s = socket.create_connection(("198.18.0.5", 443), 10)
        t = ctx.wrap_socket(s, server_hostname=sys.argv[1])
        t.settimeout(10)
        line = t.recv(64).decode(errors="replace").strip()
        t.close()
    except Exception as e:
        line = "ERR %s" % type(e).__name__
    if line.startswith("srv:"):
        print("%s after %d" % (line, i + 1))
        sys.exit(0)
print("NONE %s" % line)
'
rm -f "$tmp/memu.bin"
mkdir -p "$tmp/strategies"
printf '%s\n' '--lua-desync=multisplit:pos=7' >"$tmp/strategies/seven"
printf '%s\n' '--lua-desync=multisplit:pos=1:repeats=150' >"$tmp/strategies/big"
TUN_EXTRA="--desync-strategies $tmp/strategies"
start_tun "$tmp/memu.bin"
TUN_EXTRA=""
OWN0='"tried":0,"won":0,"names":[]'
OWN1='"tried":1,"won":1,"names":["cut7.test"]'
check "own_stats: every own strategy is reported at the start" "$OWN0 $OWN0" "$(own_of seven) $(own_of big)"
DSY_NAMES=cut7.test=cut:7,n1.test=cut:7,n2.test=cut:7,n3.test=cut:7,n4.test=cut:7,n5.test=cut:7,n6.test=cut:7,n7.test=cut:7,n8.test=cut:7,n9.test=cut:7
export DSY_NAMES
start_peer srv
unset DSY_NAMES
check "an_untried_own_strategy_goes_first: the first connect opens" "srv:cut7.test from 10.78.0.1 after 1" \
    "$(ip netns exec dsd-c timeout 30 python3 -I -c "$CLIENT_SRV" cut7.test 1 30 2>&1 | tail -n 1)"
sleep 2.5
check "tunnel_without_a_fallback_reports_too: tried on one name and it opened" "$OWN1" "$(own_of seven | tail -n 1)"
check "tunnel_without_a_fallback_reports_too: a strategy that was not played stays at zero" "$OWN0" "$(own_of big)"
check "auto_reaches_a_user_slot: the row names the user strategy as the winner" '"id":"user:seven","wins":1,"losses":0' \
    "$(dsy_last cut7.test)"
check "auto_reaches_a_user_slot: no built-in won" 0 "$(dsy_of cut7.test | grep -v '"id":"user:seven"' | grep -c '"wins":[1-9]')"
check "auto_reaches_a_user_slot: the journal names the winner by its id" 1 \
    "$(grep -cE '^tunvless\[debug\]: desync cut7\.test: strategy user:seven win \(ok\) in [0-9]+ ms$' "$tmp/tun.log")"
check "overflow_is_a_skip_not_a_loss: a strategy over the packet cap has no result" 0 "$(grep -cE 'user:big (win|loss)' "$tmp/tun.log")"
ULAST="$(dsy_last cut7.test)"
stop_tun
cp "$tmp/memu.bin" "$tmp/memo.bin"
TUN_EXTRA="--desync-strategies $tmp/strategies"
start_tun "$tmp/memo.bin"
TUN_EXTRA=""
check "loaded_memory_is_reported_after_a_start: once each" "$OWN1 $OWN0" "$(own_of seven) $(own_of big)"
check "loaded_memory_is_reported_after_a_start: again opens" "srv:cut7.test from 10.78.0.1 after 1" \
    "$(ip netns exec dsd-c timeout 30 python3 -I -c "$CLIENT_SRV" cut7.test 1 30 2>&1 | tail -n 1)"
sleep 2.5
check "unchanged_stats_are_not_sent: a second win on the same name sends nothing" "$OWN1" "$(own_of seven)"
t0="$(date +%s)"
for n in 1 2 3 4 5 6 7 8 9; do
    ip netns exec dsd-c timeout 30 python3 -I -c "$CLIENT_SRV" n$n.test 9 30 >/dev/null 2>&1
    sleep 1
done
t1="$(date +%s)"
sleep 2.5
check "own_stats_wait_two_seconds: the last line has every name, the latest first" \
    '"tried":10,"won":10,"names":["n9.test","n8.test","n7.test","n6.test","n5.test","n4.test","n3.test","n2.test","n1.test","cut7.test"]' "$(own_of seven | tail -n 1)"
check "own_stats_wait_two_seconds: not more than one line in two seconds" yes \
    "$([ $(($(own_of seven | wc -l) - 1)) -le $(((t1 - t0) / 2 + 2)) ] && echo yes || echo no)"
check "a_skipped_own_strategy_does_not_lead_for_ever: only the first new name tries the plain hello" 1 \
    "$(grep -cE '^tunvless\[debug\]: desync n[1-9]\.test: strategy none loss' "$tmp/tun.log")"
printf 'clear\n' >&7
wait_count resets 1
sleep 0.5
check "clear_reports_zero: the last line of the strategy" "$OWN0" "$(own_of seven | tail -n 1)"
check "clear_reports_zero: every strategy after the reset" 2 \
    "$(sed -n '/"reset":true/,$p' "$EV" | grep -c '"type":"dsyown"')"
printf 'epoch eth3\n' >&7
wait_count resets 2
sleep 0.5
check "a_new_route_reports_afresh: every strategy after the second reset" 4 \
    "$(sed -n '/"reset":true/,$p' "$EV" | grep -c '"type":"dsyown"')"
stop_tun
check "auto_reaches_a_user_slot: the saved top names the user strategy as the card does" "$ULAST" \
    "$(DUMP --users big,seven "$tmp/memu.bin" cut7.test top)"
printf '%s\n' '--lua-desync=multisplit:pos=5' >"$tmp/strategies/aaa"
TUN_EXTRA="--desync-strategies $tmp/strategies"
start_tun "$tmp/memu.bin"
TUN_EXTRA=""
DSY_NAMES=o1.test=cut:5,o2.test=cut:5,o3.test=cut:5,o4.test=cut:5
export DSY_NAMES
start_peer srv
unset DSY_NAMES
first_try() {
    grep -F "tunvless[debug]: desync $1: strategy " "$tmp/tun.log" | grep -vF ": strategy none " | grep -E ' (win|loss) ' |
        head -n 1 | cut -d' ' -f5
}
wait_count_log() {
    i=0
    while [ $i -lt 50 ] && [ "$(grep -cxF "$2" "$tmp/tun.log")" -lt "$1" ]; do
        sleep 0.2
        i=$((i + 1))
    done
}
printf 'aaa\n*\nseven\n' >"$tmp/strategies/.order"
printf 'order\n' >&7
wait_in "$tmp/tun.log" 'desync strategy order set'
check "the_order_line_reads_the_file_again: once" 1 "$(grep -cxF 'tunvless[debug]: desync strategy order set' "$tmp/tun.log")"
ip netns exec dsd-c timeout 30 python3 -I -c "$CLIENT_SRV" o1.test 1 30 >/dev/null 2>&1
ip netns exec dsd-c timeout 30 python3 -I -c "$CLIENT_SRV" o2.test 1 30 >/dev/null 2>&1
check "an_own_strategy_above_leads_on_every_new_name: the first name" user:aaa "$(first_try o1.test)"
check "an_own_strategy_above_leads_on_every_new_name: the next name too" user:aaa "$(first_try o2.test)"
printf 'aaa\naaa\n' >"$tmp/strategies/.order"
printf 'order\n' >&7
wait_in "$tmp/tun.log" 'desync strategy order not read'
check "a_file_that_is_no_order_is_automatic: one warning" 1 \
    "$(grep -cxF "tunvless[warn]: desync strategy order not read from $tmp/strategies/.order: Invalid argument; the order is automatic" "$tmp/tun.log")"
printf 'aaa\n*\nseven\n' >"$tmp/strategies/.order"
stop_tun
L="$(wc -l <"$tmp/tun.log")"
TUN_EXTRA="--desync-strategies $tmp/strategies"
start_tun "$tmp/memu.bin"
TUN_EXTRA=""
check "an_order_on_disk_is_read_at_the_start: once" 1 \
    "$(tail -n +$((L + 1)) "$tmp/tun.log" | grep -cxF 'tunvless[debug]: desync strategy order set')"
ip netns exec dsd-c timeout 30 python3 -I -c "$CLIENT_SRV" o3.test 1 30 >/dev/null 2>&1
check "an_order_on_disk_is_read_at_the_start: the own strategy above leads" user:aaa "$(first_try o3.test)"
printf '*\naaa\nseven\n' >"$tmp/strategies/.order"
printf 'order\n' >&7
wait_count_log 3 'tunvless[debug]: desync strategy order set'
ip netns exec dsd-c timeout 20 python3 -I -c "$CLIENT_SRV" o4.test 1 30 >/dev/null 2>&1
check "an_own_strategy_below_waits_for_the_built_ins: a built-in plays first" 1 \
    "$(first_try o4.test | grep -cE '^(golden|silver):')"
rm -f "$tmp/strategies/.order"
stop_tun
check "user_row_follows_its_strategy: a strategy sorted before it moves the remembered row with it" "$ULAST" \
    "$(DUMP --users aaa,big,seven "$tmp/memu.bin" cut7.test top)"
cp "$tmp/memu.bin" "$tmp/memk.bin"
TUN_EXTRA="--desync-strategies $tmp/strategies/seven"
start_tun "$tmp/memu.bin"
TUN_EXTRA=""
stop_tun
check "unreadable_strategies_keep_the_memory: the reason is logged once" 1 \
    "$(grep -cxF "tunvless[warn]: desync strategies not read from $tmp/strategies/seven: Not a directory; the memory file is left as it is" "$tmp/tun.log")"
check "unreadable_strategies_keep_the_memory: the file is not rewritten" same \
    "$(cmp -s "$tmp/memu.bin" "$tmp/memk.bin" && echo same || echo changed)"
check "unreadable_strategies_keep_the_memory: the user row is still there" "$ULAST" \
    "$(DUMP --users aaa,big,seven "$tmp/memu.bin" cut7.test top)"

cp "$tmp/memk.bin" "$tmp/memz.bin"
TUN_EXTRA="--desync-strategies $tmp/strategies/seven"
start_tun "$tmp/memz.bin"
TUN_EXTRA=""
printf 'clear\n' >&7
wait_count resets 1
stop_tun
TUN_EXTRA="--desync-strategies $tmp/strategies"
start_tun "$tmp/memz.bin"
TUN_EXTRA=""
check "a_clear_with_unreadable_strategies_lasts: no row after the next start" 0 "$(dsy_n cut7.test)"
check "a_clear_with_unreadable_strategies_lasts: nor in its stats" "$OWN0" "$(own_of seven)"
stop_tun

mv "$tmp/strategies/seven" "$tmp/seven"
printf '%s\n' '--lua-desync=fake:blob=own.bin:tcp_md5 --lua-desync=multisplit:pos=9' >"$tmp/strategies/seven"
TUN_EXTRA="--desync-strategies $tmp/strategies --desync-blobs $tmp/strategies/aaa"
start_tun "$tmp/memu.bin"
TUN_EXTRA=""
stop_tun
check "unreadable_files_keep_the_memory: the reason is logged once" 1 \
    "$(grep -cxF "tunvless[warn]: a desync strategy in $tmp/strategies or a file it names could not be read: Not a directory; the memory file is left as it is" "$tmp/tun.log")"
check "unreadable_files_keep_the_memory: the file is not rewritten" same \
    "$(cmp -s "$tmp/memu.bin" "$tmp/memk.bin" && echo same || echo changed)"
mv "$tmp/seven" "$tmp/strategies/seven"

rm -f "$tmp/strategies/aaa" "$tmp/strategies/big"
mkdir -p "$tmp/blobs"
pin_tun() {
    rm -f "$1"
    : >"$tmp/tun.log"
    TUN_EXTRA="--desync-strategies $tmp/strategies --desync-blobs $tmp/blobs"
    start_tun "$1"
    TUN_EXTRA=""
    DSY_NAMES="$2"
    export DSY_NAMES
    start_peer srv
    unset DSY_NAMES
}
srv_once() { ip netns exec dsd-c timeout 30 python3 -I -c "$CLIENT_SRV" "$1" 1 2>&1 | tail -n 1; }
accepts() { grep -c '^ACCEPT' "$tmp/peer.out" 2>/dev/null; }
pinned_lines() { grep -cE "^tunvless\[debug\]: desync $1: pinned strategy $2 \([a-z]+\) in [0-9]+ ms\$" "$tmp/tun.log"; }
auto_lines() { grep -cE "^tunvless\[debug\]: desync $1: strategy [a-z0-9:_-]+ (win|loss)" "$tmp/tun.log"; }

pin_tun "$tmp/memp.bin" "cut7.test=cut:7,Cut7.Test=cut:7"
push_pins 'cut7.test tcp=user:seven'
check "pinned_user_strategy_opens_once: the first connect opens" "srv:cut7.test from 10.78.0.1 after 1" "$(srv_once cut7.test)"
check "pinned_user_strategy_opens_once: one upstream connection" 1 "$(accepts)"
check "pinned_user_strategy_opens_once: one pinned win is logged" 1 "$(pinned_lines 'cut7\.test' 'user:seven win')"
check "pinned_user_strategy_opens_once: no strategy line" 0 "$(auto_lines 'cut7\.test')"
check "a_mixed_case_sni_takes_the_pin: the first connect opens" "srv:Cut7.Test from 10.78.0.1 after 1" "$(srv_once Cut7.Test)"
check "a_mixed_case_sni_takes_the_pin: one pinned win is logged under the name as sent" 1 \
    "$(pinned_lines 'Cut7\.Test' 'user:seven win')"
sleep 1.5
check "pinned_user_strategy_opens_once: no card row" 0 "$(dsy_n cut7.test)"
stop_tun
check "pinned_user_strategy_opens_once: nothing is saved for the name" 0 "$(DUMP --users seven "$tmp/memp.bin" cut7.test total)"

printf 'thirteen byte' >"$tmp/blobs/own.bin"
printf '%s\n' '--blob=x:@/any/dir/own.bin --lua-desync=fake:blob=x:tcp_md5 --lua-desync=multisplit:pos=7' >"$tmp/strategies/own"
pin_tun "$tmp/memw.bin" "cut7.test=cut:7"
push_pins 'cut7.test tcp=user:own'
ip netns exec dsd-s iptables -A INPUT -s 10.78.0.1 -p tcp --dport 443 -m length --length 85 -m comment --comment ownfile
check "a_strategy_plays_the_uploaded_file: the first connect opens" "srv:cut7.test from 10.78.0.1 after 1" "$(srv_once cut7.test)"
check "a_strategy_plays_the_uploaded_file: one decoy as long as the file" 1 \
    "$(ip netns exec dsd-s iptables -L INPUT -nvx 2>/dev/null | awk 'index($0, "ownfile"){print $1; exit}')"
check "a_strategy_plays_the_uploaded_file: one pinned win is logged" 1 "$(pinned_lines 'cut7\.test' 'user:own win')"
stop_tun
ip netns exec dsd-s iptables -D INPUT -s 10.78.0.1 -p tcp --dport 443 -m length --length 85 -m comment --comment ownfile
rm -f "$tmp/strategies/own"

pin_tun "$tmp/memq.bin" ""
check "a_mixed_case_sni_without_pins_is_auto_as_before: the first connect opens" "srv:Cut7.Test from 10.78.0.1 after 1" \
    "$(srv_once Cut7.Test)"
sleep 1.5
check "a_mixed_case_sni_without_pins_is_auto_as_before: the row is keyed in lower case" 1 "$(dsy_n cut7.test)"
stop_tun
check "a_mixed_case_sni_without_pins_is_auto_as_before: the win on none is saved under the lower-case name" "0 1 1" \
    "$(DUMP "$tmp/memq.bin" cut7.test win)"

pin_tun "$tmp/memg.bin" "cut7.test=cut:7"
push_pins 'cut7.test tcp=golden:1'
check "pinned_loss_without_fallback_resets_after_one_try: the client fails" "NONE ERR" \
    "$(srv_once cut7.test | cut -d' ' -f1-2)"
sleep 0.5
check "pinned_loss_without_fallback_resets_after_one_try: one upstream connection" 1 "$(accepts)"
check "pinned_loss_without_fallback_resets_after_one_try: one pinned loss is logged" 1 "$(pinned_lines 'cut7\.test' 'golden:1 loss')"
check "pinned_loss_without_fallback_resets_after_one_try: no strategy line" 0 "$(auto_lines 'cut7\.test')"
start_peer alert
check "a_pinned_alert_resets_instead_of_passing_the_alert: the client is reset" "NONE ERR ConnectionResetError" \
    "$(srv_once cut7.test)"
check "a_pinned_alert_resets_instead_of_passing_the_alert: one pinned alert loss is logged" 1 \
    "$(grep -cE '^tunvless\[debug\]: desync cut7\.test: pinned strategy golden:1 loss \(alert\) in [0-9]+ ms$' "$tmp/tun.log")"
stop_tun

pin_tun "$tmp/meml.bin" "cut7.test=cut:7"
push_pins 'cut7.test tcp=user:gone'
ip netns exec dsd-s iptables -A INPUT -s 10.78.0.1 -p tcp --dport 443 -m length --length 61:65535 -m comment --comment cdata
cdata() { ip netns exec dsd-s iptables -L INPUT -nvx 2>/dev/null | awk 'index($0, "cdata"){print $1; exit}'; }
LR="$(ip netns exec dsd-c timeout 45 python3 -I -c "$CLIENT_SLOW_RACE" cut7.test 2>&1 | tail -n 1)"
check "unloaded_pin_resets_the_client: the client is reset within 1 s" yes "$(in_window "$LR" 0 1.0)"
sleep 0.5
check "unloaded_pin_resets_the_client: one upstream connection, dialled before the hello" 1 "$(accepts)"
check "unloaded_pin_resets_the_client: the upstream gets no client byte" 0 "$(cdata)"
check "unloaded_pin_resets_the_client: one pinlost event" 1 \
    "$(grep -cxF '{"type":"pinlost","id":"user:gone","proto":"tcp"}' "$EV")"
check "unloaded_pin_resets_the_client: the reset is logged once" 1 \
    "$(grep -cxF 'tunvless[debug]: desync cut7.test: pinned tcp strategy is not loaded, reset' "$tmp/tun.log")"
check "unloaded_pin_resets_the_client: an unpinned name on the same stand opens" "srv:ctl.test from 10.78.0.1 after 1" \
    "$(srv_once ctl.test)"
check "unloaded_pin_resets_the_client: the counter sees the unpinned name's bytes" yes \
    "$([ "$(cdata)" -gt 0 ] && echo yes || echo no)"
ip netns exec dsd-s iptables -D INPUT -s 10.78.0.1 -p tcp --dport 443 -m length --length 61:65535 -m comment --comment cdata
stop_tun

pin_tun "$tmp/memc.bin" "cut7.test=cut:7"
push_pins 'cut7.test tcp=!'
check "a_tcp_pin_two_groups_differ_on_resets_the_client: the applied table is logged" 1 \
    "$(grep -cxF 'tunvless[debug]: pinall applied, rows: 1' "$tmp/tun.log")"
check "a_tcp_pin_two_groups_differ_on_resets_the_client: the client fails" "NONE ERR" \
    "$(srv_once cut7.test | cut -d' ' -f1-2)"
sleep 0.5
check "a_tcp_pin_two_groups_differ_on_resets_the_client: no pinlost event" 0 "$(grep -c '"pinlost"' "$EV")"
check "a_tcp_pin_two_groups_differ_on_resets_the_client: the reset names the clash" 1 \
    "$(grep -cxF 'tunvless[debug]: desync cut7.test: pinned differently by two groups, reset' "$tmp/tun.log")"
check "a_tcp_pin_two_groups_differ_on_resets_the_client: and not a strategy that is not loaded" 0 \
    "$(grep -c 'is not loaded' "$tmp/tun.log")"
stop_tun

pin_tun "$tmp/memt.bin" ""
push_pins 'nots.test tcp=golden:1'
ip netns exec dsd-s sysctl -qw net.ipv4.tcp_timestamps=0
ip netns exec dsd-s iptables -A INPUT -s 10.78.0.1 -p tcp --dport 443 -m length --length 61:65535 -m comment --comment cdata
check "a_pinned_strategy_that_cannot_run_resets: the client fails" "NONE ERR" "$(srv_once nots.test | cut -d' ' -f1-2)"
sleep 0.5
check "a_pinned_strategy_that_cannot_run_resets: one pinned play loss is logged" 1 \
    "$(grep -cE '^tunvless\[debug\]: desync nots\.test: pinned strategy golden:1 loss \(play\) in [0-9]+ ms$' "$tmp/tun.log")"
check "a_pinned_strategy_that_cannot_run_resets: the hello is not passed on" 0 "$(cdata)"
check "a_pinned_strategy_that_cannot_run_resets: one upstream connection" 1 "$(accepts)"
ip netns exec dsd-s iptables -D INPUT -s 10.78.0.1 -p tcp --dport 443 -m length --length 61:65535 -m comment --comment cdata
ip netns exec dsd-s sysctl -qw net.ipv4.tcp_timestamps=1
stop_tun

pin_tun "$tmp/memo.bin" "cut7.test=cut:7"
push_pins 'cut7.test quic=quic:1'
UR="$(ip netns exec dsd-c timeout 240 python3 -I -c "$CLIENT_SRV" cut7.test 40 2>&1 | tail -n 1)"
check "a_quic_only_pin_leaves_tcp_auto: repeated connects end opened" "srv:cut7.test from 10.78.0.1" "${UR% after *}"
sleep 2.5
check "a_quic_only_pin_leaves_tcp_auto: the row names the user strategy as the winner" '"id":"user:seven","wins":1,"losses":0' \
    "$(dsy_last cut7.test)"
stop_tun

pin_tun "$tmp/memf.bin" "cut7.test=cut:7"
push_pins 'cut7.test tcp=user:seven'
kill "$PP" 2>/dev/null; wait "$PP" 2>/dev/null; PP=""
ip netns exec dsd-s tc qdisc add dev vs root netem delay 200ms
check "a_pinned_name_whose_dial_fails_leaves_no_row: the client fails" "NONE ERR" "$(srv_once cut7.test | cut -d' ' -f1-2)"
sleep 1
stop_tun
check "a_pinned_name_whose_dial_fails_leaves_no_row: nothing is saved for the name" 0 \
    "$(DUMP --users seven "$tmp/memf.bin" cut7.test total)"
pin_tun "$tmp/memf2.bin" "cut7.test=cut:7"
kill "$PP" 2>/dev/null; wait "$PP" 2>/dev/null; PP=""
check "a_pinned_name_whose_dial_fails_leaves_no_row: without pins the client fails too" "NONE ERR" \
    "$(srv_once cut7.test | cut -d' ' -f1-2)"
wait_count 'dsy_n cut7.test' 1
stop_tun
ip netns exec dsd-s tc qdisc del dev vs root
check "a_pinned_name_whose_dial_fails_leaves_no_row: without pins one connect loss is saved on none" "0 0 1" \
    "$(DUMP --users seven "$tmp/memf2.bin" cut7.test win)"

CLIENT_LATE='
import socket, ssl, sys, time
ctx = ssl.create_default_context()
ctx.check_hostname = False
ctx.verify_mode = ssl.CERT_NONE
s = socket.create_connection(("198.18.0.5", 443), 10)
time.sleep(float(sys.argv[2]))
s.settimeout(20)
try:
    t = ctx.wrap_socket(s, server_hostname=sys.argv[1])
    print(t.recv(256).decode().strip())
except Exception as e:
    print("ERR %s" % type(e).__name__)
'
srv_late() { ip netns exec dsd-c timeout 40 python3 -I -c "$CLIENT_LATE" "$1" "$2" 2>&1 | tail -n 1; }

printf '%s\n' '--lua-desync=fake:blob=fake_default_tls:tcp_ts=-600 --lua-desync=multisplit:pos=7' >"$tmp/strategies/aged"
rm -f "$tmp/memn.bin" "$tmp/strategies/seven"
"$PRE" "$tmp/memn.bin" slow.test 0:f || skip "preload slow.test"
: >"$tmp/tun.log"
TUN_EXTRA="--desync-strategies $tmp/strategies --desync-blobs $tmp/blobs"
start_tun "$tmp/memn.bin"
TUN_EXTRA=""
start_peer srv
check "a_late_hello_does_not_cost_a_new_own_strategy_its_try: the client opens" "srv:slow.test from 10.78.0.1" "$(srv_late slow.test 1)"
wait_count 'own_of aged | wc -l' 2
check "a_late_hello_does_not_cost_a_new_own_strategy_its_try: it is the one that opened" "user:aged win" \
    "$(sed -nE 's/^tunvless\[debug\]: desync slow\.test: strategy ([^ ]+ (win|loss)).*/\1/p' "$tmp/tun.log")"
check "a_late_hello_does_not_cost_a_new_own_strategy_its_try: on the second connection" 2 "$(accepts)"
check "a_late_hello_does_not_cost_a_new_own_strategy_its_try: it has a result" '"tried":1,"won":1,"names":["slow.test"]' \
    "$(own_of aged | tail -n 1)"
stop_tun
rm -f "$tmp/strategies/aged"
printf '%s\n' '--lua-desync=multisplit:pos=7' >"$tmp/strategies/seven"

pin_tun "$tmp/memv.bin" ""
push_pins 'late.test tcp=golden:1'
for w in 1.6 5; do
    check "a_pin_survives_a_late_hello: $w s after the connect" "srv:late.test from 10.78.0.1" "$(srv_late late.test $w)"
done
sleep 0.5
check "a_pin_survives_a_late_hello: a second connection each time" 4 "$(accepts)"
check "a_pin_survives_a_late_hello: two pinned wins" 2 "$(pinned_lines 'late\.test' 'golden:1 win')"
check "a_pin_survives_a_late_hello: no loss" 0 "$(grep -c 'desync late\.test: .*loss' "$tmp/tun.log")"
check "a_pin_survives_a_late_hello: at once, on one connection" "srv:late.test from 10.78.0.1 5" \
    "$(srv_late late.test 0) $(accepts)"
ip netns exec dsd-c timeout 40 python3 -I -c "$CLIENT_LATE" late.test 2.5 >"$tmp/late.out" 2>&1 &
APID=$!
wait_in "$tmp/peer.out" "ACCEPT 6"
ip netns exec dsd-r iptables -A OUTPUT -d 10.78.0.2 -p tcp --syn -j REJECT --reject-with tcp-reset
wait "$APID"
ip netns exec dsd-r iptables -D OUTPUT -d 10.78.0.2 -p tcp --syn -j REJECT --reject-with tcp-reset
check "a_late_pin_whose_second_dial_fails: the client fails" ERR "$(cut -d' ' -f1 "$tmp/late.out")"
check "a_late_pin_whose_second_dial_fails: it is a failed dial" 1 "$(pinned_lines 'late\.test' 'golden:1 loss')"
check "a_late_pin_whose_second_dial_fails: not a failed play" 0 "$(grep -c 'golden:1 loss (play)' "$tmp/tun.log")"
stop_tun
check "a_pin_survives_a_late_hello: nothing is saved for the name" 0 "$(DUMP "$tmp/memv.bin" late.test total)"

rm -f "$tmp/memw.bin"
"$PRE" "$tmp/memw.bin" late.test 1:w || skip "preload memw"
: >"$tmp/tun.log"
start_tun "$tmp/memw.bin"
start_peer srv
check "a_learned_strategy_survives_a_late_hello: it opens" "srv:late.test from 10.78.0.1" "$(srv_late late.test 1.6)"
sleep 0.5
check "a_learned_strategy_survives_a_late_hello: on a second connection" 2 "$(accepts)"
check "a_learned_strategy_survives_a_late_hello: the learned one wins" 1 \
    "$(grep -cE '^tunvless\[debug\]: desync late\.test: strategy golden:1 win \(ok\) in [0-9]+ ms$' "$tmp/tun.log")"
check "a_learned_strategy_survives_a_late_hello: nothing else is played" 1 "$(auto_lines 'late\.test')"
stop_tun
rm -f "$tmp/memz.bin"
"$PRE" "$tmp/memz.bin" late.test 1 0:f || skip "preload memz"
: >"$tmp/tun.log"
start_tun "$tmp/memz.bin"
start_peer srv
check "a_race_goes_on_past_a_late_strategy: it opens" "srv:late.test from 10.78.0.1" "$(srv_late late.test 1.6)"
sleep 0.5
check "a_race_goes_on_past_a_late_strategy: on the same connection" 1 "$(accepts)"
check "a_race_goes_on_past_a_late_strategy: another strategy wins" 1 "$(auto_lines 'late\.test' | grep -v golden:1)"
stop_tun

printf '%s\n' '--lua-desync=fake:blob=fake_default_tls:ip_autottl=-2,3-20 --lua-desync=multisplit:pos=7' >"$tmp/strategies/guess"
rm -f "$tmp/strategies/seven"
ip netns exec dsd-s iptables -I INPUT -p tcp --dport 443 -m ttl --ttl-eq 6 -m comment --comment died -j DROP
died() { ip netns exec dsd-s iptables -L INPUT -nvx | awk 'index($0, "died") { print $1; exit }'; }
for ttl in 56 64; do
    rm -f "$tmp/memy.bin"
    "$PRE" "$tmp/memy.bin" hops$ttl.test 0:f || skip "preload hops$ttl.test"
    : >"$tmp/tun.log"
    TUN_EXTRA="--desync-strategies $tmp/strategies"
    start_tun "$tmp/memy.bin"
    TUN_EXTRA=""
    DSY_NAMES="$(for n in 1 2 3 4 5 6; do printf 'near%s.test=sni-dpi,' $n; done | sed 's/,$//')" DSY_TTL=$ttl start_peer srv
    ip netns exec dsd-s iptables -Z INPUT
    check "the_distance_to_the_server: $ttl, it opens" "srv:hops$ttl.test from 10.78.0.1" "$(srv_late hops$ttl.test 0)"
    sleep 0.5
    check "the_distance_to_the_server: $ttl, on one connection" 1 "$(accepts)"
    if [ $ttl = 56 ]; then
        check "the_distance_to_the_server: the decoy dies two hops before a far one" "user:guess win 1" \
            "$(sed -nE 's/^tunvless\[debug\]: desync hops56\.test: strategy ([^ ]+ (win|loss)).*/\1/p' "$tmp/tun.log") $(died)"
    else
        check "the_distance_to_the_server: another strategy goes to a near one" "silver:17 win 0" \
            "$(sed -nE 's/^tunvless\[debug\]: desync hops64\.test: strategy ([^ ]+ (win|loss)).*/\1/p' "$tmp/tun.log") $(died)"
        for n in 1 2 3 4 5 6; do srv_late near$n.test 0 >/dev/null; done
        sleep 0.5
        check "a_strategy_unfit_five_times_no_longer_leads: the plain hello goes first on four new names" 4 \
            "$(grep -cE '^tunvless\[debug\]: desync near[1-6]\.test: strategy none loss' "$tmp/tun.log")"
    fi
    stop_tun
done
ip netns exec dsd-s iptables -D INPUT 1
rm -f "$tmp/strategies/guess"
printf '%s\n' '--lua-desync=multisplit:pos=7' >"$tmp/strategies/seven"

pin_tun "$tmp/memn.bin" "other.test=cut:7"
push_pins 'cut7.test tcp=user:seven'
UR="$(ip netns exec dsd-c timeout 240 python3 -I -c "$CLIENT_SRV" other.test 40 2>&1 | tail -n 1)"
check "another_name_still_learns: repeated connects end opened" "srv:other.test from 10.78.0.1" "${UR% after *}"
sleep 2.5
check "another_name_still_learns: the name has a row" yes "$([ "$(dsy_n other.test)" -ge 1 ] && echo yes || echo no)"
stop_tun

CLIENT_FREEZE='
import socket, ssl, sys, time
name, idle, wait = sys.argv[1], float(sys.argv[2]), float(sys.argv[3])
more = int(sys.argv[4]) if len(sys.argv) > 4 else 0
ctx = ssl.create_default_context()
ctx.check_hostname = False
ctx.verify_mode = ssl.CERT_NONE
t = ctx.wrap_socket(socket.create_connection(("198.18.0.5", 443), 10), server_hostname=name)
t.sendall(b"a")
t.recv(1)
print("OPEN", flush=True)
time.sleep(idle)
t0 = time.time()
t.settimeout(wait)
try:
    t.sendall(bytes(1130))
    if more:
        time.sleep(0.1)
        t.sendall(bytes(more))
    n = 0
    while n < 1130 + more:
        d = t.recv(65536)
        if not d:
            raise ConnectionResetError
        n += len(d)
    print("ECHO")
except (socket.timeout, TimeoutError):
    print("SILENT")
except OSError:
    print("CLOSED %s" % ("soon" if 1 < time.time() - t0 < 8 else "late"))
'
CLIENT_CHAT='
import socket, ssl, time
ctx = ssl.create_default_context()
ctx.check_hostname = False
ctx.verify_mode = ssl.CERT_NONE
t = ctx.wrap_socket(socket.create_connection(("198.18.0.5", 443), 10), server_hostname="chat.test")
while True:
    t.sendall(b"a")
    t.recv(1)
    time.sleep(0.1)
'
fcall() { ip netns exec dsd-c timeout 60 python3 -I -c "$CLIENT_FREEZE" "$@" 2>&1 | tail -n 1; }
flog() { sed -n "s/^tunvless\[debug\]: desync $1: \(.* [a-z]* ([a-z]*)\) in [0-9]* ms\$/\1/p" "$tmp/tun.log" | tr '\n' '|'; }
freeze() { ip netns exec dsd-s iptables "$1" INPUT -p tcp --dport 443 -m length --length 1190:1220 -j DROP; }
rm -f "$tmp/memz.bin"
: >"$tmp/tun.log"
start_tun "$tmp/memz.bin"
start_peer echo
freeze -I
ip netns exec dsd-c timeout 60 python3 -I -c "$CLIENT_FREEZE" old.test 31 8 >"$tmp/old.out" 2>&1 &
OLD=$!
check "a_quiet_line_is_not_a_freeze: with nobody else heard the flow stays" SILENT "$(fcall quiet.test 0 8)"
check "a_quiet_line_is_not_a_freeze: no loss" "strategy none win (ok)|" "$(flog quiet.test)"
ip netns exec dsd-c timeout 120 python3 -I -c "$CLIENT_CHAT" >/dev/null 2>&1 &
CHAT=$!
sleep 0.5
check "a_freeze_after_the_answer_is_a_loss: the client is let go at once" "CLOSED soon" "$(fcall ice.test 0 20)"
check "a_freeze_after_the_answer_is_a_loss: the win is taken back" "strategy none win (ok)|strategy none loss (freeze)|" "$(flog ice.test)"
(sleep 1; freeze -D) &
check "a_short_loss_is_not_a_freeze: the data arrives" ECHO "$(fcall short.test 0 10)"
check "a_short_loss_is_not_a_freeze: no loss" "strategy none win (ok)|" "$(flog short.test)"
: >"$tmp/tun.log"
check "a_frozen_strategy_is_not_played_again: the next flow opens" ECHO "$(fcall ice.test 0 10)"
check "a_frozen_strategy_is_not_played_again: with another strategy" "strategy silver:17 win (ok)|" "$(flog ice.test)"
freeze -I
check "a_frozen_upload_is_seen: a full queue does not hide it" "CLOSED soon" "$(fcall load.test 0 20 16777216)"
push_pins 'pin.test tcp=none'
check "a_frozen_pin_is_left_alone: nothing is better for it" SILENT "$(fcall pin.test 0 8)"
check "a_frozen_pin_is_left_alone: the loss is logged" "pinned strategy none win (ok)|pinned strategy none loss (freeze)|" "$(flog pin.test)"
wait "$OLD"
check "an_old_flow_is_not_judged: it stays" SILENT "$(tail -n 1 "$tmp/old.out")"
check "an_old_flow_is_not_judged: no loss" 0 "$(flog old.test | grep -c loss)"
(sleep 2; printf 'epoch wan2\n' >&7) &
check "a_change_of_the_line_ends_the_judgment: the flow stays" SILENT "$(fcall roam.test 3 8)"
check "a_change_of_the_line_ends_the_judgment: no loss" "strategy none win (ok)|" "$(flog roam.test)"
fcall late.test 1 12 >"$tmp/late.out" &
LATE=$!
sleep 1.5
ip netns exec dsd-s iptables -I INPUT -p tcp --dport 443 -j DROP
sleep 5
ip netns exec dsd-s iptables -D INPUT -p tcp --dport 443 -j DROP
freeze -D
fcall fresh.test 0 10 >/dev/null
wait "$LATE"
check "an_outage_is_not_a_freeze: the flow waits for its next try" ECHO "$(cat "$tmp/late.out")"
check "an_outage_is_not_a_freeze: no loss" "strategy none win (ok)|" "$(flog late.test)"
kill "$CHAT" 2>/dev/null
wait "$CHAT" 2>/dev/null
stop_tun

echo "desync-dial: $pass passed, $fail failed"
[ "$fail" = 0 ] && echo "desync-dial: all checks passed"
[ "$fail" = 0 ]
