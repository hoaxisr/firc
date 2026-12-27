#!/bin/sh
set -eu
cd "$(dirname "$0")/.."
BIN=${TUNVLESS:-./out/tunvless}
[ -x "$BIN" ] || { echo "socks-dst: no $BIN"; exit 2; }
for t in python3 openssl unshare ip; do
	command -v $t >/dev/null 2>&1 || { echo "socks-dst: SKIPPED, needs $t"; exit 0; }
done
[ -x "${XRAY:-}" ] || [ -x "${SINGBOX:-}" ] || {
	echo "socks-dst: SKIPPED, no servers (XRAY=/path/to/xray, SINGBOX=/path/to/sing-box)"; exit 0; }
[ -n "${SOCKS_DST_NS:-}" ] || exec env SOCKS_DST_NS=1 unshare -Urmn sh "$0"

W=$(mktemp -d)
trap 'kill $(jobs -p) 2>/dev/null || true; rm -rf "$W"' EXIT INT TERM
IP=10.75.0.1 IP6=fd75::1 U=00000000-0000-0000-0000-000000000001
ip link set lo up
ip link add d0 type dummy
ip addr add $IP/24 dev d0
ip addr add $IP6/64 dev d0 nodad
ip link set d0 up
printf '127.0.0.1 localhost\n%s alpha.test beta.test\n' $IP > "$W/hosts"
mount --bind "$W/hosts" /etc/hosts
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -keyout "$W/k.pem" -out "$W/c.pem" \
	-subj "/CN=test.example" -days 2 -addext "subjectAltName=DNS:test.example" 2>/dev/null
PCS=$(openssl x509 -in "$W/c.pem" -outform DER | openssl dgst -sha256 -binary | od -An -tx1 | tr -d ' \n')

NODES=""
vless() { echo "vless://$U@$IP:$1?type=tcp&security=tls&sni=test.example&pcs=$PCS${2:+&flow=$2}#n$1"; }
if [ -x "${XRAY:-}" ]; then
	TLS="\"tlsSettings\":{\"alpn\":[\"ALPN\"],\"certificates\":[{\"certificateFile\":\"$W/c.pem\",\"keyFile\":\"$W/k.pem\"}]}"
	H2=$(echo "$TLS" | sed 's/ALPN/h2/') H3=$(echo "$TLS" | sed 's/ALPN/h3/')
	cat > "$W/x.json" <<EOC
{"log":{"loglevel":"warning"},"inbounds":[
{"listen":"$IP","port":1001,"protocol":"vless","settings":{"clients":[{"id":"$U","flow":"xtls-rprx-vision"}],"decryption":"none"},"streamSettings":{"network":"tcp","security":"tls",$H2}},
{"listen":"$IP","port":1002,"protocol":"vless","settings":{"clients":[{"id":"$U"}],"decryption":"none"},"streamSettings":{"network":"tcp","security":"tls",$H2}},
{"listen":"$IP","port":1003,"protocol":"hysteria","settings":{"version":2,"clients":[{"auth":"$U"}]},"streamSettings":{"network":"hysteria","security":"tls",$H3,"hysteriaSettings":{"version":2,"auth":"$U"}}}],
"outbounds":[{"protocol":"freedom","settings":{"finalRules":[{"action":"allow"}]}}]}
EOC
	"$XRAY" run -c "$W/x.json" > "$W/x.log" 2>&1 &
	NODES="$NODES xray-vision=$(vless 1001 xtls-rprx-vision) xray-plain=$(vless 1002)"
	NODES="$NODES xray-hysteria2=hysteria2://$U@$IP:1003?sni=test.example&pinSHA256=$PCS#h"
fi
if [ -x "${SINGBOX:-}" ]; then
	T="\"tls\":{\"enabled\":true,\"server_name\":\"test.example\",\"certificate_path\":\"$W/c.pem\",\"key_path\":\"$W/k.pem\"}"
	cat > "$W/s.json" <<EOC
{"log":{"level":"warn"},"inbounds":[
{"type":"vless","tag":"a","listen":"$IP","listen_port":1011,"users":[{"uuid":"$U","flow":"xtls-rprx-vision"}],$T},
{"type":"vless","tag":"b","listen":"$IP","listen_port":1012,"users":[{"uuid":"$U"}],$T}],
"outbounds":[{"type":"direct","tag":"d"}]}
EOC
	"$SINGBOX" run -c "$W/s.json" > "$W/s.log" 2>&1 &
	NODES="$NODES singbox-vision=$(vless 1011 xtls-rprx-vision) singbox-plain=$(vless 1012)"
fi
sleep 2
mkfifo "$W/in"
"$BIN" --control -d tvsd0 -A 1 --interval 60 < "$W/in" > "$W/ev" 2> "$W/tun.log" &
exec 7> "$W/in"
first=""; port=1081; list=""; : > "$W/inb"
for n in $NODES; do
	link=${n#*=}
	[ -n "$first" ] || first=$link
	echo "$IP:$port - - $link" >> "$W/inb"
	list="$list ${n%%=*}=$port"
	port=$((port + 1))
done
printf '%s\n\n' "$first" >&7
i=0; until grep -q '"ready"' "$W/ev" || [ $i -ge 100 ]; do sleep 0.2; i=$((i + 1)); done
{ echo inbounds; cat "$W/inb"; echo; } >&7
i=0; until [ "$(grep -c '"state":"up"' "$W/ev")" -ge $((port - 1081)) ] || [ $i -ge 50 ]; do sleep 0.2; i=$((i + 1)); done

cat > "$W/t.py" <<'EOP'
import socket, struct, sys, threading
IP, IP6 = "10.75.0.1", "fd75::1"
def udp_echo(fam, addr):
    s = socket.socket(fam, socket.SOCK_DGRAM)
    s.bind((addr, 5353))
    while True:
        d, a = s.recvfrom(65535)
        s.sendto(b"echo:" + d, a)
def tcp_echo():
    s = socket.socket(socket.AF_INET6)
    s.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
    s.bind((IP6, 7000))
    s.listen(8)
    while True:
        c, a = s.accept()
        c.sendall(b"six:" + c.recv(100))
        c.close()
for f in (lambda: udp_echo(socket.AF_INET, IP), lambda: udp_echo(socket.AF_INET6, IP6), tcp_echo):
    threading.Thread(target=f, daemon=True).start()
def recvn(s, n):
    b = b""
    while len(b) < n:
        d = s.recv(n - len(b))
        if not d: raise OSError("EOF")
        b += d
    return b
def enc(host, port):
    p = struct.pack(">H", port)
    for t, f in ((1, socket.AF_INET), (4, socket.AF_INET6)):
        try: return bytes([t]) + socket.inet_pton(f, host) + p
        except OSError: pass
    return b"\x03" + bytes([len(host)]) + host.encode() + p
def socks(port, cmd, host, tport):
    s = socket.create_connection((IP, port), 5)
    s.settimeout(5)
    s.sendall(b"\x05\x01\x00")
    recvn(s, 2)
    s.sendall(b"\x05" + bytes([cmd]) + b"\x00" + enc(host, tport))
    r = recvn(s, 10)
    if r[1]: raise OSError("reply %d" % r[1])
    return s, struct.unpack(">H", r[8:10])[0]
def connect6(port):
    s, _ = socks(port, 1, IP6, 7000)
    s.sendall(b"hi")
    return recvn(s, 6) == b"six:hi"
def http6(port):
    s = socket.create_connection((IP, port), 5)
    s.settimeout(5)
    s.sendall(b"CONNECT [%s]:7000 HTTP/1.1\r\n\r\n" % IP6.encode())
    h = b""
    while b"\r\n\r\n" not in h: h += recvn(s, 1)
    s.sendall(b"hi")
    return b" 200" in h and recvn(s, 6) == b"six:hi"
def udp(port, hosts, rounds):
    s, relay = socks(port, 3, "0.0.0.0", 0)
    u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    u.bind((IP, 0))
    u.settimeout(5)
    for r in range(rounds):
        for h in hosts:
            head = b"\0\0\0" + enc(h, 5353)
            d = ("%s %d" % (h, r)).encode()
            u.sendto(head + d, (IP, relay))
            got = u.recv(65535)
            if got != head + b"echo:" + d: raise OSError("%s: got %r" % (h, got))
    return True
bad = 0
for a in sys.argv[1:]:
    name, port = a.split("=")
    port = int(port)
    for what, f in (("SOCKS CONNECT to an IPv6 address", lambda: connect6(port)),
                    ("HTTP CONNECT to an IPv6 address", lambda: http6(port)),
                    ("UDP to a name", lambda: udp(port, ["alpha.test"], 3)),
                    ("UDP to two names in turn", lambda: udp(port, ["alpha.test", "beta.test"], 5)),
                    ("UDP to an IPv6 address", lambda: udp(port, [IP6], 3)),
                    ("UDP to a name, IPv4 and IPv6 in turn", lambda: udp(port, ["alpha.test", IP, IP6], 5))):
        try: ok, why = f(), ""
        except OSError as e: ok, why = False, str(e)
        bad += not ok
        print("  %s %s: %s %s" % ("ok  " if ok else "FAIL", name, what, why))
sys.exit(1 if bad else 0)
EOP
if python3 "$W/t.py" $list; then echo "socks-dst: all checks passed"; else
	grep refused "$W/ev" || true; for f in "$W"/*.log; do tail -n 5 "$f"; done; echo "socks-dst: FAILED"; exit 1; fi
