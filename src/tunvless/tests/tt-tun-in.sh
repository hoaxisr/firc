#!/bin/sh
set -u
fails=0
ok() { echo "tt-tun: ok   $1"; }
bad() { echo "tt-tun: FAIL $1"; fails=$((fails + 1)); }
check() { if [ "$2" = "$3" ]; then ok "$1"; else bad "$1 (want $2, got $3)"; fi; }

ip link set lo up
unshare -n sh -c 'ip link set lo up; exec sleep 600' &
SRV=$!
sleep 0.3
S() { nsenter -t "$SRV" -n --preserve-credentials "$@"; }
ip link add vc type veth peer name vs netns "$SRV"
ip addr add 10.99.0.2/24 dev vc
ip link set vc up
S ip addr add 10.99.0.1/24 dev vs
S ip link set vs up
S ip addr add 10.99.1.1/32 dev lo
S ip addr add 1.1.1.1/32 dev lo
S ip addr add 8.8.8.8/32 dev lo

openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout key.pem -out cert.pem -days 7 \
    -subj "/CN=vpn.test.invalid" -addext "subjectAltName=DNS:vpn.test.invalid" \
    -addext "basicConstraints=critical,CA:FALSE" 2>/dev/null
cat > hosts.toml <<'EOF'
[[main_hosts]]
hostname = "vpn.test.invalid"
cert_chain_path = "cert.pem"
private_key_path = "key.pem"
EOF
conf() {
    cat > vpn.toml <<EOF
listen_address = "10.99.0.1:8443"
ipv6_available = false
allow_private_network_connections = true
tls_handshake_timeout_secs = 10
client_listener_timeout_secs = $1
connection_establishment_timeout_secs = 10
tcp_connections_timeout_secs = 604800
udp_connections_timeout_secs = 300
credentials_file = "credentials.toml"
rules_file = "rules.toml"

[listen_protocols]

[listen_protocols.http2]
initial_connection_window_size = 8388608
initial_stream_window_size = 131072
max_concurrent_streams = 1000
max_frame_size = 16384
header_table_size = 65536

[forward_protocol]
direct = {}
EOF
    cat > credentials.toml <<EOF
[[client]]
username = "demo"
password = "pass:word"
$2
EOF
}
EPID=
ep_start() {
    nsenter -t "$SRV" -n --preserve-credentials "$TTENDPOINT" vpn.toml hosts.toml >> ep.log 2>&1 &
    EPID=$!
    for i in $(seq 1 30); do S ss -Hltn "( sport = :8443 )" | grep -q . && break; sleep 0.2; done
}
ep_stop() { [ -n "$EPID" ] && kill "$EPID" 2>/dev/null; wait "$EPID" 2>/dev/null; EPID=; }

cat > srv.py <<'EOF'
import hashlib, socket, sys, threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
BIG = bytes((i * 7) & 255 for i in range(32 << 20))
class H(BaseHTTPRequestHandler):
    def log_message(self, *a): pass
    def do_GET(self):
        body = BIG if self.path == "/big" else b"hello through trusttunnel\n"
        self.send_response(200); self.send_header("Content-Length", str(len(body))); self.end_headers()
        self.wfile.write(body)
    def do_POST(self):
        n = int(self.headers["Content-Length"]); d = self.rfile.read(n)
        r = hashlib.sha256(d).hexdigest().encode()
        self.send_response(200); self.send_header("Content-Length", str(len(r))); self.end_headers()
        self.wfile.write(r)
def echo():
    s = socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1); s.bind(("10.99.1.1", 7)); s.listen(8)
    while True:
        c, _ = s.accept()
        threading.Thread(target=lambda c=c: [c.sendall(b) for b in iter(lambda: c.recv(4096), b"")], daemon=True).start()
threading.Thread(target=echo, daemon=True).start()
def uecho():
    u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); u.bind(("10.99.1.1", 5353))
    while True:
        d, a = u.recvfrom(65535); u.sendto(d, a)
threading.Thread(target=uecho, daemon=True).start()
for a in ("1.1.1.1", "8.8.8.8"):
    threading.Thread(target=ThreadingHTTPServer((a, 80), H).serve_forever, daemon=True).start()
ThreadingHTTPServer(("10.99.1.1", 8080), H).serve_forever()
EOF
nsenter -t "$SRV" -n --preserve-credentials python3 srv.py &
PY=$!
for i in $(seq 1 100); do [ "$(S ss -Hltn | grep -cE '10.99.1.1:(8080|7) |1.1.1.1:80 |8.8.8.8:80 ')" = 4 ] && S ss -Hlun | grep -q '10.99.1.1:5353 ' && break; sleep 0.2; done

: > rules.toml
conf 600 ""
ep_start
LINK=$(S "$TTENDPOINT" vpn.toml hosts.toml -c demo -a 10.99.0.1:8443 2>/dev/null | head -1)
case "$LINK" in tt://*) ok "the endpoint exports a link";; *) bad "the endpoint exports a link"; LINK=x;; esac

P=$("$TUNVLESS" --probe "$LINK" 2>&1 | tail -1)
case "$P" in *"	ok	"*) ok "the probe passes through the official endpoint";; *) bad "probe: $P";; esac
ADPI=$(python3 -c '
import base64, sys
l = sys.argv[1].split("?", 1)[1]
b = base64.urlsafe_b64decode(l + "=" * (-len(l) % 4)) + bytes([0x0A, 1, 1])
print("tt://?" + base64.urlsafe_b64encode(b).decode().rstrip("="))' "$LINK")
P=$("$TUNVLESS" --probe "$ADPI" 2>&1 | tail -1)
case "$P" in *"	ok	"*) ok "an anti_dpi link (first byte alone, the rest after 25 ms) passes";; *) bad "anti_dpi probe: $P";; esac

"$TUNVLESS" -d tt0 -r 10.99.1.0/24 --no-probe "$LINK" > tun.log 2>&1 &
TV=$!
for i in $(seq 1 30); do ip route get 10.99.1.1 2>/dev/null | grep -q tt0 && break; sleep 0.2; done
check "a page through the tunnel" "hello through trusttunnel" "$(curl -s -m 10 http://10.99.1.1:8080/)"
want=$(python3 -c 'import hashlib;print(hashlib.sha256(bytes((i*7)&255 for i in range(32<<20))).hexdigest())')
got=$(curl -s -m 60 http://10.99.1.1:8080/big | sha256sum | cut -d' ' -f1)
check "32 MiB down, byte for byte" "$want" "$got"
head -c 8388608 /dev/urandom > up.bin
want=$(sha256sum up.bin | cut -d' ' -f1)
got=$(curl -s -m 60 --data-binary @up.bin -H 'Content-Type: application/octet-stream' http://10.99.1.1:8080/up)
echo "tt-tun: info up $(curl -s -m 60 -o /dev/null -w %{speed_upload} -H Expect: --data-binary @up.bin http://10.99.1.1:8080/up) B/s, down $(curl -s -m 60 -o /dev/null -w %{speed_download} http://10.99.1.1:8080/big) B/s"
check "8 MiB up, byte for byte" "$want" "$got"

pids=
for i in $(seq 1 20); do curl -s -m 20 -o "par$i" http://10.99.1.1:8080/ & pids="$pids $!"; done
wait $pids
k=0
for i in $(seq 1 20); do [ "$(cat "par$i" 2>/dev/null)" = "hello through trusttunnel" ] && k=$((k + 1)); done
check "20 flows at once" 20 "$k"
echo "tt-tun: info tunvless $(grep VmRSS /proc/$TV/status | tr -s " \t" " ") with one node after 20 flows"
conns=$(S ss -Htn state established "( sport = :8443 )" | wc -l)
echo "tt-tun: info sessions to the endpoint: $conns"
r=$(python3 - <<'EOF'
import socket, time
s = socket.create_connection(("10.99.1.1", 7), 5); s.sendall(b"a"); a = s.recv(1); time.sleep(3); s.sendall(b"b"); print((a + s.recv(1)).decode())
EOF
)
check "an echo flow, a pause, more data" "ab" "$r"
r=$(python3 - <<'PY'
import os, socket
def one(n, k=3):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.settimeout(3)
    d = os.urandom(n)
    for _ in range(k):
        s.sendto(d, ("10.99.1.1", 5353))
        try:
            if s.recvfrom(65535)[0] == d: return 1
        except socket.timeout: pass
    return 0
print(one(32), one(1400), one(4000), sum(one(64) for _ in range(20)))
PY
)
check "UDP through the tunnel: 32, 1400 and 4000 bytes echoed, 20 flows" "1 1 1 20" "$r"
kill "$TV"; wait "$TV" 2>/dev/null

ep_stop
conf 600 'max_http2_conns = 1'
ep_start
"$TUNVLESS" -d tt0 -r 10.99.1.0/24 --no-probe "$LINK" > tun2.log 2>&1 &
TV=$!
for i in $(seq 1 30); do ip route get 10.99.1.1 2>/dev/null | grep -q tt0 && break; sleep 0.2; done
k=0
for i in $(seq 1 10); do [ "$(curl -s -m 10 http://10.99.1.1:8080/)" = "hello through trusttunnel" ] && k=$((k + 1)); done
check "max_http2_conns = 1: every request answered, the probe uses the live session" 10 "$k"
kill "$TV"; wait "$TV" 2>/dev/null

ep_stop
conf 600 'max_http2_conns = 3'
ep_start
"$TUNVLESS" -d tt0 -r 10.99.1.0/24 --no-probe "$LINK" > tun4.log 2>&1 &
TV=$!
for i in $(seq 1 30); do ip route get 10.99.1.1 2>/dev/null | grep -q tt0 && break; sleep 0.2; done
pids=
for i in $(seq 1 30); do curl -s -m 20 -o "m3$i" http://10.99.1.1:8080/ & pids="$pids $!"; done
wait $pids
k=0
for i in $(seq 1 30); do [ "$(cat "m3$i" 2>/dev/null)" = "hello through trusttunnel" ] && k=$((k + 1)); done
check "max_http2_conns = 3: 30 parallel flows answered" 30 "$k"
n=$(S ss -Htn state established "( sport = :8443 )" | wc -l)
check "max_http2_conns = 3: at most 3 sessions" 1 "$([ "$n" -ge 1 ] && [ "$n" -le 3 ] && echo 1 || echo 0)"
echo "tt-tun: info sessions for 30 flows: $n"
kill "$TV"; wait "$TV" 2>/dev/null

ep_stop
conf 40 ""
ep_start
"$TUNVLESS" -d tt0 -r 10.99.1.0/24 --no-probe "$LINK" > tun3.log 2>&1 &
TV=$!
for i in $(seq 1 30); do ip route get 10.99.1.1 2>/dev/null | grep -q tt0 && break; sleep 0.2; done
r=$(python3 - <<'EOF'
import socket, time
try:
    s = socket.create_connection(("10.99.1.1", 7), 5); s.sendall(b"a"); a = s.recv(1); time.sleep(50); s.sendall(b"b")
    s.settimeout(5); print((a + s.recv(1)).decode() or "closed")
except Exception as e:
    print(type(e).__name__)
EOF
)
check "an idle flow held 50 s past a 40 s client_listener_timeout (the session's _check keeps it)" "ab" "$r"
check "a new page after the session timeout" "hello through trusttunnel" "$(curl -s -m 10 http://10.99.1.1:8080/)"
kill "$TV"; wait "$TV" 2>/dev/null

ep_stop
conf 600 ""
printf '[[rule]]\nclient_random_prefix = "deadbeef"\naction = "allow"\n\n[[rule]]\ncidr = "0.0.0.0/0"\naction = "deny"\n' > rules.toml
ep_start
CRP=$(S "$TTENDPOINT" vpn.toml hosts.toml -c demo -a 10.99.0.1:8443 -r deadbeef 2>/dev/null | head -1)
P=$("$TUNVLESS" --probe "$CRP" 2>&1 | tail -1)
case "$P" in *"	ok	"*) ok "client_random prefix: a prefix link is let in";; *) bad "prefix link: $P";; esac
P=$("$TUNVLESS" --probe "$LINK" 2>&1 | tail -1)
case "$P" in *"	ok	"*) bad "client_random prefix: a link without it was let in";; *) ok "client_random prefix: a link without it is dropped";; esac
ep_stop
KEY=00112233445566778899aabbccddeeff
printf '[[rule]]\nclient_random_auth_key = "%s"\naction = "allow"\n\n[[rule]]\ncidr = "0.0.0.0/0"\naction = "deny"\n' "$KEY" > rules.toml
ep_start
CRK=$(S "$TTENDPOINT" vpn.toml hosts.toml -c demo -a 10.99.0.1:8443 --client-random-auth-key "$KEY" 2>/dev/null | head -1)
P=$("$TUNVLESS" --probe "$CRK" 2>&1 | tail -1)
case "$P" in *"	ok	"*) ok "client_random key: a key link is let in";; *) bad "key link: $P";; esac
CRK2=$(S "$TTENDPOINT" vpn.toml hosts.toml -c demo -a 10.99.0.1:8443 --client-random-auth-key ffeeddccbbaa99887766554433221100 2>/dev/null | head -1)
P=$("$TUNVLESS" --probe "$CRK2" 2>&1 | tail -1)
case "$P" in *"	ok	"*) bad "client_random key: a wrong key was let in";; *) ok "client_random key: a wrong key is dropped";; esac
ep_stop
: > rules.toml
sed -i 's/password = "pass:word"/password = "other"/' credentials.toml
ep_start
P=$("$TUNVLESS" --probe "$LINK" 2>&1 | tail -1)
case "$P" in *"407"*) ok "a wrong password reads as 407";; *) bad "wrong password: $P";; esac
ep_stop

kill "$PY" "$SRV" 2>/dev/null
if [ "$fails" -ne 0 ]; then
    for f in tun.log tun2.log tun3.log tun4.log ep.log; do echo "== $f"; tail -n 30 "$f"; done
    echo "tt-tun: FAIL ($fails)"
    exit 1
fi
echo "tt-tun: ok — tunvless carries TCP and UDP through the official TrustTunnel endpoint"
