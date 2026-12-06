#!/bin/sh
set -eu
skip() { echo "desync-fallback: $1 — cannot run"; exit 77; }
HERE="$(cd "$(dirname "$0")" && pwd)"
BIN="${TUNVLESS:-$HERE/../out/tunvless}"
PRE="${DSYMEMPRE:-$HERE/../out/tests/dsymempre}"
[ -x "$BIN" ] || skip "no binary $BIN"
[ -x "$PRE" ] || skip "no preload tool $PRE"
BIN="$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")"
PRE="$(cd "$(dirname "$PRE")" && pwd)/$(basename "$PRE")"
for t in ip python3 unshare mount iptables openssl; do command -v "$t" >/dev/null 2>&1 || skip "no $t"; done
if [ "${DSY_INNER:-}" != 1 ]; then
    NS=-mn
    [ "$(id -u)" = 0 ] || NS=-Urmn
    unshare $NS true 2>/dev/null || skip "unshare $NS unavailable"
    DSY_INNER=1 TUNVLESS="$BIN" DSYMEMPRE="$PRE" exec unshare $NS sh "$0"
fi
mount -t tmpfs none /run 2>/dev/null || skip "cannot mount tmpfs on /run"
tmp="$(mktemp -d)"
TP="" PP=""
cleanup() {
    [ -z "$TP" ] || kill "$TP" 2>/dev/null || :
    [ -z "$PP" ] || kill "$PP" 2>/dev/null || :
    for n in c r s; do ip netns del dsf-$n 2>/dev/null || :; done
    cat "$tmp/tun.log" 2>/dev/null || :
    cat "$tmp/peer.log" 2>/dev/null || :
    rm -rf "$tmp"
}
trap cleanup EXIT
for n in c r s; do ip netns add dsf-$n; ip -n dsf-$n link set lo up; done
ip link add vc type veth peer name vr1
ip link add vs type veth peer name vr2
ip link add vfpeer type veth peer name vr3
ip link set vc netns dsf-c; ip link set vr1 netns dsf-r
ip link set vs netns dsf-s; ip link set vr2 netns dsf-r
ip link set vfpeer netns dsf-s; ip link set vr3 netns dsf-r
ip -n dsf-c addr add 10.77.0.1/24 dev vc
ip -n dsf-r addr add 10.77.0.2/24 dev vr1
ip -n dsf-r addr add 10.78.0.1/24 dev vr2
ip -n dsf-r addr add 10.79.0.1/24 dev vr3
ip -n dsf-s addr add 10.78.0.2/24 dev vs
ip -n dsf-s addr add 10.79.0.2/24 dev vfpeer
ip -n dsf-c link set vc up
for dev in vr1 vr2 vr3; do ip -n dsf-r link set "$dev" up; done
for dev in vs vfpeer; do ip -n dsf-s link set "$dev" up; done
ip -n dsf-c route add 198.18.0.0/15 via 10.77.0.2
ip -n dsf-r route add table 200 10.78.0.2/32 via 10.79.0.2 dev vr3 src 10.79.0.1
ip -n dsf-r rule add fwmark 2345 table 200
ip netns exec dsf-r sysctl -qw net.ipv4.conf.all.rp_filter=0
ip netns exec dsf-r sysctl -qw net.ipv4.conf.vr3.rp_filter=0
ip netns exec dsf-s sysctl -qw net.ipv4.conf.all.rp_filter=0
ip netns exec dsf-s sysctl -qw net.ipv4.conf.vfpeer.rp_filter=0
ip netns exec dsf-r iptables -t nat -A PREROUTING -i vr1 -p tcp --dport 443 -j REDIRECT --to-ports 3600
openssl req -x509 -newkey rsa:2048 -nodes -keyout "$tmp/k.pem" -out "$tmp/c.pem" -days 2 -subj /CN=dsf.test >/dev/null 2>&1
ip netns exec dsf-s python3 -u - "$tmp/c.pem" "$tmp/k.pem" >"$tmp/peer.log" 2>&1 <<'PY' &
import socket, ssl, threading, time, sys
ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
ctx.load_cert_chain(sys.argv[1], sys.argv[2])
def serve(c, addr):
    try:
        if addr[0] == "10.78.0.1":
            time.sleep(2.5)
        with ctx.wrap_socket(c, server_side=True) as tls:
            if tls.recv(100) == b"hello":
                tls.sendall(addr[0].encode())
    except (OSError, ssl.SSLError):
        pass
    finally:
        c.close()
s = socket.socket()
s.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1)
s.bind(("10.78.0.2",443))
s.listen()
print("READY")
while True:
    c, addr = s.accept()
    print(addr, flush=True)
    threading.Thread(target=serve,args=(c,addr),daemon=True).start()
PY
PP=$!
"$PRE" "$tmp/mem" exhausted.test tcp $(for i in $(seq 0 45); do printf "%s:f " "$i"; done)
mkfifo "$tmp/in"
exec 7<>"$tmp/in"
ip netns exec dsf-r "$BIN" --desync --desync-mem "$tmp/mem" --desync-fallback-mark 2345 --control -d dsf0 -m 1234 --tcp-port 3600 --tcp-pool 198.18.0.0/15 <"$tmp/in" >"$tmp/ev" 2>"$tmp/tun.log" &
TP=$!
i=0
while ! grep -q '"ready"' "$tmp/ev" || ! grep -q READY "$tmp/peer.log"; do
    i=$((i + 1)); [ "$i" -lt 50 ] || exit 1
    sleep .2
done
printf 'map\n198.18.0.5 10.78.0.2\n\n' >&7
sleep .2
client() {
    ip netns exec dsf-c timeout 10 python3 - "$1" <<'PY'
import socket, ssl, sys
ctx = ssl._create_unverified_context()
with ctx.wrap_socket(socket.create_connection(("198.18.0.5",443), 5), server_hostname=sys.argv[1]) as s:
    s.sendall(b"hello")
    print(s.recv(100).decode())
PY
}
first="$(client dsf.test)"
echo "first flow: $first"
[ "$first" = 10.79.0.1 ]
i=0
while ! grep -q 'background strategy .* win' "$tmp/tun.log"; do
    i=$((i + 1)); [ "$i" -lt 50 ] || exit 1
    sleep .2
done
second="$(client dsf.test)"
echo "second flow: $second"
[ "$second" = 10.78.0.1 ]
third="$(client exhausted.test)"
echo "exhausted flow: $third"
[ "$third" = 10.79.0.1 ]
! grep -q 'desync exhausted.test: background strategy' "$tmp/tun.log"
grep -q '"key":"dsf.test".*"fallback":true' "$tmp/ev"
grep '"key":"dsf.test"' "$tmp/ev" | tail -1 | grep -q '"wins":[1-9]'
! grep '"key":"dsf.test"' "$tmp/ev" | tail -1 | grep -q '"fallback":true'
grep -q '"key":"exhausted.test".*"fallback":true' "$tmp/ev"
echo "desync fallback: passed"
