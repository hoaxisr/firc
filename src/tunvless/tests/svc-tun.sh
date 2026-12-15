#!/bin/sh
set -u
cd "$(dirname "$0")/.." || exit 2
T=${TUNVLESS:-out/tunvless}
EP=${TTENDPOINT:-out/ttendpoint/release/trusttunnel_endpoint}
XRAY=${XRAY:-$(command -v xray 2>/dev/null || true)}

if [ -z "${SVC_IN:-}" ]; then
    [ -x "$T" ] || { echo "svc-tun: no binary $T (make)"; exit 2; }
    [ -x "$EP" ] || { echo "svc-tun: SKIPPED — no TrustTunnel endpoint at $EP (TTENDPOINT=...). Not a failure."; exit 0; }
    [ -n "$XRAY" ] && [ -x "$XRAY" ] || { echo "svc-tun: SKIPPED — no Xray-core (XRAY=/path/to/xray). Not a failure."; exit 0; }
    for c in unshare nsenter ip openssl python3 mount mkfifo timeout; do
        command -v $c >/dev/null 2>&1 || { echo "svc-tun: SKIPPED — needs $c. Not a failure."; exit 0; }
    done
    unshare -rmn true 2>/dev/null || { echo "svc-tun: SKIPPED — no user namespaces. Not a failure."; exit 0; }
    W=$(mktemp -d)
    trap 'rm -rf "$W"' EXIT
    rc=0
    SVC_IN=1 W="$W" TUNVLESS="$(readlink -f "$T")" TTENDPOINT="$(readlink -f "$EP")" XRAY="$(readlink -f "$XRAY")" \
        timeout -k 5 400 unshare -rmn sh "$(readlink -f "$0")" || rc=$?
    [ "$rc" = 0 ] || [ -z "${KEEP:-}" ] || cp -r "$W/." "$KEEP/" 2>/dev/null
    exit "$rc"
fi

cd "$W" || exit 2
fails=0
ok() { echo "svc-tun: ok   $1"; }
bad() { echo "svc-tun: FAIL $1"; fails=$((fails + 1)); }
check() { if [ "$2" = "$3" ]; then ok "$1"; else bad "$1 (want $2, got $3)"; fi; }

S_IP=10.98.0.1 C_IP=10.98.0.2 TGT=203.0.113.9 OUT_A=203.0.113.50
P_V=18450 P_H=18443 P_T=8443
URL=https://blocked.test/
UUID=$(cat /proc/sys/kernel/random/uuid)
PW="pw-$(od -An -N8 -tx1 /dev/urandom | tr -d ' \n')"
SNI=hy2.test

cp /etc/hosts hosts
echo "$TGT blocked.test" >> hosts
mount --bind "$W/hosts" /etc/hosts
printf 'passwd: files\ngroup: files\nhosts: files\n' > nsswitch.conf
mount --bind "$W/nsswitch.conf" /etc/nsswitch.conf

ip link set lo up
unshare -n sh -c 'ip link set lo up; exec sleep 600' &
SRV=$!
sleep 0.3
S() { nsenter -t "$SRV" -n --preserve-credentials "$@"; }
cleanup() {
    exec 7>&- 2>/dev/null || true
    for p in ${TV:-} ${CL:-}; do kill "$p" 2>/dev/null; done
    ns=$(readlink "/proc/$SRV/ns/net")
    for d in /proc/[0-9]*; do
        [ "$(readlink "$d/ns/net" 2>/dev/null)" = "$ns" ] && kill "${d#/proc/}" 2>/dev/null
    done
    wait 2>/dev/null
}
trap cleanup EXIT
trap 'exit 1' INT TERM
ip link add vc type veth peer name vs netns "$SRV"
ip addr add "$C_IP/24" dev vc
ip link set vc up
S ip addr add "$S_IP/24" dev vs
S ip link set vs up
for a in "$TGT" "$OUT_A" 1.1.1.1 8.8.8.8; do S ip addr add "$a/32" dev lo; done

printf '%s\n' '[ca]' 'basicConstraints=critical,CA:TRUE' 'keyUsage=critical,keyCertSign,cRLSign' 'subjectKeyIdentifier=hash' \
    '[leaf]' 'basicConstraints=critical,CA:FALSE' 'keyUsage=critical,digitalSignature' 'extendedKeyUsage=serverAuth' \
    'subjectKeyIdentifier=hash' 'authorityKeyIdentifier=keyid' "subjectAltName=DNS:$SNI,DNS:blocked.test" > x509.cnf
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 2 -keyout ca.key \
    -out ca.pem -subj "/CN=svc test ca" -config x509.cnf -extensions ca >/dev/null 2>&1
openssl req -new -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -keyout leaf.key \
    -subj "/CN=$SNI" -out leaf.csr >/dev/null 2>&1
openssl x509 -req -in leaf.csr -CA ca.pem -CAkey ca.key -set_serial 2 -days 2 \
    -extfile x509.cnf -extensions leaf -out leaf.pem >/dev/null 2>&1
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout tt.key -out tt.pem -days 7 \
    -subj "/CN=vpn.test.invalid" -addext "subjectAltName=DNS:vpn.test.invalid" \
    -addext "basicConstraints=critical,CA:FALSE" 2>/dev/null

cat > srv.py <<'PY'
import socket, ssl, sys, threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
tgt, out_a, leaf, key = sys.argv[1], sys.argv[2], sys.argv[3], sys.argv[4]
class Probe(BaseHTTPRequestHandler):
    def log_message(self, *a): pass
    def do_GET(self):
        self.send_response(204 if self.path == "/gen_204" else 200)
        self.send_header("Content-Length", "0"); self.end_headers()
class Svc(BaseHTTPRequestHandler):
    def log_message(self, *a): pass
    def handle(self):
        if self.connection.selected_alpn_protocol() == "h2":
            sys.stdout.write("%s h2\n" % self.client_address[0]); sys.stdout.flush()
            self.connection.sendall(bytes([0, 0, 0, 4, 0, 0, 0, 0, 0]))
            return
        BaseHTTPRequestHandler.handle(self)
    def do_GET(self):
        code = 403 if self.client_address[0] == out_a else 200
        sys.stdout.write("%s %s %s %d\n" % (self.client_address[0], self.headers.get("Host"), self.path, code))
        sys.stdout.flush()
        self.send_response(code); self.send_header("Content-Length", "0"); self.end_headers()
def echo():
    s = socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1); s.bind((tgt, 7007)); s.listen(8)
    while True:
        c, _ = s.accept()
        threading.Thread(target=lambda c=c: [c.sendall(b) for b in iter(lambda: c.recv(4096), b"")], daemon=True).start()
def uecho():
    u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); u.bind((tgt, 7008))
    while True:
        d, a = u.recvfrom(65535); u.sendto(a[0].encode(), a)
threading.Thread(target=echo, daemon=True).start()
threading.Thread(target=uecho, daemon=True).start()
for a in ("1.1.1.1", "8.8.8.8"):
    threading.Thread(target=ThreadingHTTPServer((a, 80), Probe).serve_forever, daemon=True).start()
ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
ctx.load_cert_chain(leaf, key)
ctx.set_alpn_protocols(["h2", "http/1.1"])
srv = ThreadingHTTPServer((tgt, 443), Svc)
srv.socket = ctx.wrap_socket(srv.socket, server_side=True)
srv.serve_forever()
PY
S python3 srv.py "$TGT" "$OUT_A" "$W/leaf.pem" "$W/leaf.key" >> srv.log 2>&1 &

FR='"finalRules":[{"action":"allow","ip":["203.0.113.0/24","1.1.1.1/32","8.8.8.8/32"]}]'
cat > xray.json <<JSON
{"log":{"loglevel":"warning"},
 "dns":{"hosts":{"blocked.test":"$TGT"}},
 "inbounds":[
  {"tag":"va","listen":"$S_IP","port":$P_V,"protocol":"vless","settings":{"clients":[{"id":"$UUID"}],"decryption":"none"},
   "streamSettings":{"network":"raw","security":"none"}},
  {"tag":"hb","listen":"$S_IP","port":$P_H,"protocol":"hysteria","settings":{"version":2,"clients":[{"auth":"$PW"}]},
   "streamSettings":{"network":"hysteria","security":"tls","tlsSettings":{"certificates":[{"certificateFile":"$W/leaf.pem","keyFile":"$W/leaf.key"}]},
   "hysteriaSettings":{"version":2,"auth":"$PW"}}}],
 "routing":{"rules":[{"inboundTag":["va"],"outboundTag":"a"},{"inboundTag":["hb"],"outboundTag":"direct"}]},
 "outbounds":[{"tag":"direct","protocol":"freedom","settings":{"domainStrategy":"UseIPv4",$FR}},
  {"tag":"a","protocol":"freedom","sendThrough":"$OUT_A","settings":{"domainStrategy":"UseIPv4",$FR}}]}
JSON
"$XRAY" run -test -c xray.json > xray-test.log 2>&1 || { echo "svc-tun: Xray refuses xray.json:"; tail -5 xray-test.log; exit 1; }
S "$XRAY" run -c xray.json > xray.log 2>&1 &

cat > hosts.toml <<'EOF'
[[main_hosts]]
hostname = "vpn.test.invalid"
cert_chain_path = "tt.pem"
private_key_path = "tt.key"
EOF
cat > vpn.toml <<EOF
listen_address = "$S_IP:$P_T"
ipv6_available = false
allow_private_network_connections = true
tls_handshake_timeout_secs = 10
client_listener_timeout_secs = 600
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
printf '%s\n' '[[client]]' 'username = "demo"' 'password = "pass:word"' > credentials.toml
: > rules.toml
S "$TTENDPOINT" vpn.toml hosts.toml > ep.log 2>&1 &

up=0
for _ in $(seq 1 100); do
    [ "$(S ss -Hltn | grep -cE "$TGT:(443|7007) |1.1.1.1:80 |8.8.8.8:80 |$S_IP:($P_V|$P_T) ")" = 6 ] &&
        [ "$(S ss -Hlun | grep -cE "$TGT:7008 |$S_IP:$P_H ")" = 2 ] && { up=1; break; }
    sleep 0.2
done
[ "$up" = 1 ] || { echo "svc-tun: the servers did not start"; tail -5 xray.log ep.log srv.log; exit 1; }

L_V="vless://$UUID@$S_IP:$P_V?encryption=none&type=tcp&security=none#A"
L_H="hysteria2://$PW@$S_IP:$P_H?sni=$SNI#H"
L_T=$(S "$TTENDPOINT" vpn.toml hosts.toml -c demo -a "$S_IP:$P_T" 2>/dev/null | head -1)
case "$L_T" in tt://*) ;; *) echo "svc-tun: the endpoint exported no link"; exit 1 ;; esac

cat > cl.py <<'PY'
import os, socket, sys, time
tgt = sys.argv[1]
dcid = os.urandom(8)
def initial():
    return bytes([0xc3]) + (1).to_bytes(4, "big") + bytes([8]) + dcid + bytes([0, 0, 0x44, 0x7e]) + os.urandom(0x47e)
def ask(u, d):
    for _ in range(3):
        u.sendto(d, (tgt, 7008))
        try:
            return u.recvfrom(2048)[0].decode()
        except socket.timeout:
            pass
    return "none"
t = socket.create_connection((tgt, 7007), 5)
t.settimeout(5)
t.sendall(b"x")
r = t.recv(1).decode() or "eof"
p = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
p.settimeout(2)
q = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
q.settimeout(2)
print("before", r, ask(p, b"plain"), ask(q, initial()), flush=True)
end = time.monotonic() + 120
while not os.path.exists("go") and time.monotonic() < end:
    time.sleep(0.1)
try:
    d = t.recv(1)
    tcp = "data" if d else "eof"
except ConnectionResetError:
    tcp = "reset"
except socket.timeout:
    tcp = "open"
print("after", tcp, ask(p, b"plain"), ask(q, initial()), flush=True)
PY

evwait() {
    for _ in $(seq 1 $(($2 * 5))); do
        grep -qF "$1" kev && return 0
        kill -0 "$TV" 2>/dev/null || return 1
        sleep 0.2
    done
    return 1
}
lineof() { grep -nF "$1" kev | head -1 | cut -d: -f1; }
waitfile() {
    for _ in $(seq 1 $(($3 * 5))); do
        grep -q "$2" "$1" 2>/dev/null && return 0
        sleep 0.2
    done
    return 1
}

run() {
    tag=$1
    shift
    rm -f kin go cl.out
    mkfifo kin
    : > kev
    "$TUNVLESS" --control --ca ca.pem -d vl -a 198.19.0.1/32 --interval 3600 < kin > kev 2> "tun-$tag.log" &
    TV=$!
    exec 7> kin
    printf '%s\n' "$@" '' >&7
    if ! evwait '"type":"ready"' 30; then
        bad "$tag: tunvless is ready"; tail -5 "tun-$tag.log"; stop; return
    fi
    ip route replace 203.0.113.0/24 dev vl
    evwait '"type":"active","nodes":["A"],"index":[0]' 30
    check "$tag: the VLESS node A is active first" 0 $?
    python3 cl.py "$TGT" > cl.out 2>&1 &
    CL=$!
    waitfile cl.out '^before' 30
    check "$tag: TCP, plain UDP and a QUIC Initial answer through A" "before x $OUT_A $OUT_A" "$(grep '^before' cl.out)"
    printf 'svc 300\n%s\n\n' "$URL" >&7
    f='"type":"svc","url":"'$URL'","ok":false'
    t='"type":"svc","url":"'$URL'","ok":true'
    m='"type":"active","nodes":["'$NEXT'"],"index":[1]'
    evwait "$m" 60
    check "$tag: the slot leaves A for node 1" 0 $?
    evwait "$t" 10
    check "$tag: the URL is reported passing after the move" 0 $?
    lm=$(lineof "$m") lt=$(lineof "$t")
    check "$tag: the move, then passing" yes \
        "$([ -n "$lm" ] && [ -n "$lt" ] && [ "$lm" -lt "$lt" ] && echo yes || echo no)"
    check "$tag: the URL is never reported failing while node 1 could still pass it" 0 "$(grep -cF "$f" kev)"
    check "$tag: the log names the move" 1 "$(grep -c "node A fails a service URL — new connections go through $NEXT instead" "tun-$tag.log")"
    check "$tag: the service saw A twice with 403" yes "$([ "$(grep -c "^$OUT_A blocked.test / 403" srv.log)" -ge 2 ] && echo yes || echo no)"
    check "$tag: the service saw node 1 twice with 200" yes \
        "$([ "$(grep -c " blocked.test / 200" srv.log)" -ge 2 ] && echo yes || echo no)"
    : > go
    waitfile cl.out '^after' 30
    check "$tag: the TCP flow is reset, plain UDP stays on A, the QUIC flow is cut and comes back elsewhere" \
        "after reset $OUT_A $TGT" "$(grep '^after' cl.out)"
    check "$tag: no service GET negotiated h2" 0 "$(grep -c " h2$" srv.log)"
    check "$tag: the same process carries on" yes "$(kill -0 "$TV" 2>/dev/null && echo yes || echo no)"
    stop
}
stop() {
    exec 7>&- 2>/dev/null || true
    [ -z "${CL:-}" ] || { kill "$CL" 2>/dev/null; wait "$CL" 2>/dev/null; CL=""; }
    kill "$TV" 2>/dev/null
    wait "$TV" 2>/dev/null
    TV=""
    ip link delete vl 2>/dev/null
    : > srv.log
}

NEXT=H run hy2 "$L_V" "$L_H" "$L_T"
L_TN=$("$TUNVLESS" --list "$L_T" 2>/dev/null | cut -f2 | head -1)
NEXT=$L_TN run tt "$L_V" "$L_T" "$L_H"

echo "svc-tun: $fails failed"
[ "$fails" = 0 ]
