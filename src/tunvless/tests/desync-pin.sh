#!/bin/sh
# Pinned Desync1 (--desync-pin) end-to-end tests: CLI, no-op/strategy slots,
# protocol matrix (QUIC != arbitrary UDP), fallback control, and the full
# no-memory/no-learner lifecycle. Run in a network namespace (unshare).
set -u
skip() { echo "desync-pin: $1 — cannot run"; exit 77; }
HERE="$(cd "$(dirname "$0")" && pwd)"
BIN="${TUNVLESS:-$HERE/../out/tunvless}"
[ -x "$BIN" ] || skip "no binary $BIN"
BIN="$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")"

for t in ip python3 unshare mount iptables openssl; do command -v $t >/dev/null 2>&1 || skip "no $t"; done

if [ "${PIN_INNER:-}" != 1 ]; then
    NS=-mn
    [ "$(id -u)" = 0 ] || NS=-Urmn
    unshare $NS true 2>/dev/null || skip "unshare $NS unavailable"
    PIN_INNER=1 TUNVLESS="$BIN" exec unshare $NS sh "$0" "$@"
fi
mount -t tmpfs none /run 2>/dev/null || skip "cannot mount tmpfs on /run"
if [ -d /etc/netns ]; then mount -t tmpfs none /etc/netns 2>/dev/null || skip "cannot mount tmpfs on /etc/netns"; fi
ip link set lo up 2>/dev/null

DFB=0xab0000
WAN_SRC=10.78.0.1
DFB_SRC=10.79.0.1
SRV=10.78.0.2

tmp="$(mktemp -d)"
pass=0 fail=0
PP="" QP="" TP="" CAP=""
LOG="$tmp/tun.log"
EV="$tmp/ev"
PIN_CWD="$tmp"
reap() {
    kill "$1" 2>/dev/null
    i=0
    while [ $i -lt 25 ] && kill -0 "$1" 2>/dev/null; do sleep 0.2; i=$((i + 1)); done
    kill -9 "$1" 2>/dev/null
    wait "$1" 2>/dev/null
}
cleanup() {
    exec 7>&- 2>/dev/null
    [ -n "$TP" ] && reap "$TP"
    [ -n "$PP" ] && reap "$PP"
    [ -n "$QP" ] && reap "$QP"
    [ -n "$CAP" ] && kill "$CAP" 2>/dev/null
    ip netns del dsd-c 2>/dev/null
    ip netns del dsd-r 2>/dev/null
    ip netns del dsd-s 2>/dev/null
    if [ "$fail" != 0 ]; then echo "--- tunvless log"; tail -n 60 "$LOG" 2>/dev/null; fi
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
python3 -I -c '
import ssl, sys
ctx = ssl.create_default_context()
ctx.check_hostname = False
ctx.verify_mode = ssl.CERT_NONE
inb, outb = ssl.MemoryBIO(), ssl.MemoryBIO()
b = ctx.wrap_bio(inb, outb, server_hostname="dsd.test")
try:
    b.do_handshake()
except ssl.SSLWantReadError:
    pass
open(sys.argv[1], "w").write(outb.read().hex() + "\n")
' "$tmp/hello.hex" || skip "python ssl hello"

for n in c r s; do ip netns add dsd-$n || skip "netns add"; done
ip link add vc type veth peer name vr1
ip link add vs type veth peer name vr2
ip link add fb1 type veth peer name fb2
ip link set vc netns dsd-c; ip link set vr1 netns dsd-r
ip link set vs netns dsd-s; ip link set vr2 netns dsd-r
ip link set fb1 netns dsd-r; ip link set fb2 netns dsd-s
ip netns exec dsd-c ip addr add 10.77.0.1/24 dev vc
ip netns exec dsd-c ip link set vc up
ip netns exec dsd-c ip link set lo up
ip netns exec dsd-c ip route add 198.18.0.0/15 via 10.77.0.2
ip netns exec dsd-r ip addr add 10.77.0.2/24 dev vr1
ip netns exec dsd-r ip addr add $WAN_SRC/24 dev vr2
ip netns exec dsd-r ip addr add $DFB_SRC/24 dev fb1
for d in vr1 vr2 fb1 lo; do ip netns exec dsd-r ip link set $d up; done
ip netns exec dsd-r sysctl -qw net.ipv4.ip_forward=1
ip netns exec dsd-r ip -6 addr add fd00:78::1/64 dev vr2 nodad 2>/dev/null
ip netns exec dsd-r ip link set vr2 up
for k in all default fb1; do ip netns exec dsd-r sysctl -qw net.ipv4.conf.$k.rp_filter=0; done
ip netns exec dsd-s ip addr add $SRV/24 dev vs
ip netns exec dsd-s ip addr add 10.79.0.2/24 dev fb2
ip netns exec dsd-s ip -6 addr add fd00:78::2/64 dev vs nodad 2>/dev/null
for d in vs fb2 lo; do ip netns exec dsd-s ip link set $d up; done
ip netns exec dsd-r ip rule add fwmark $DFB table 200 || skip "ip rule fwmark"
ip netns exec dsd-r ip route add default via 10.79.0.2 dev fb1 table 200 || skip "fallback table"
ip netns exec dsd-r iptables -t nat -A PREROUTING -i vr1 -p tcp --dport 443 -j REDIRECT --to-ports 3600 \
    || skip "iptables REDIRECT"

mkfifo "$tmp/in"
exec 7<>"$tmp/in"

start_peer() {
    [ -n "$PP" ] && { reap "$PP"; PP=""; }
    rm -f "$tmp/peer.out"
    ip netns exec dsd-s env DSY_NAMES="${2:-}" DSY_EXEMPT="$DFB_SRC" DSY_DUMP="${DSY_DUMP:-}" DSY_PROBE="${DSY_PROBE:-}" \
        python3 -I "$HERE/desync-dpi-peer.py" "$SRV" 443 "$tmp/c.pem" "$tmp/k.pem" "$1" vs $WAN_SRC \
        >"$tmp/peer.out" 2>"$tmp/peer.err" &
    PP=$!
    wait_in "$tmp/peer.out" READY
}
start_peer6() {
    [ -n "$PP" ] && { reap "$PP"; PP=""; }
    rm -f "$tmp/peer.out"
    ip netns exec dsd-s env DSY_NAMES="${2:-}" DSY_EXEMPT="$DFB_SRC" \
        python3 -I "$HERE/desync-dpi-peer.py" fd00:78::2 443 "$tmp/c.pem" "$tmp/k.pem" "$1" vs fd00:78::1 \
        >"$tmp/peer.out" 2>"$tmp/peer.err" &
    PP=$!
    wait_in "$tmp/peer.out" READY
}
start_qpeer() {
    [ -n "$QP" ] && { reap "$QP"; QP=""; }
    rm -f "$tmp/qpeer.out"
    ip netns exec dsd-s env DSY_NAMES="${1:-}" DSY_EXEMPT="$DFB_SRC" DSY_PROBE="${DSY_PROBE:-}" DSY_QHELLO=1 \
        python3 -I "$HERE/desync-dpi-peer.py" --udp $SRV 443 >"$tmp/qpeer.out" 2>"$tmp/qpeer.err" &
    QP=$!
    wait_in "$tmp/qpeer.out" READY
}

stop_tun() {
    [ -n "$TP" ] && { reap "$TP"; TP=""; }
}

start_pin() {
    stop_tun
    pin="$1" mark="$2"
    shift 2
    : >"$EV"
    : >"$LOG"
    ( cd "$PIN_CWD" && exec ip netns exec dsd-r "$BIN" --desync --desync-pin "$pin" --control -d dsd0 -m "$mark" \
        --tcp-port 3600 --tcp-pool 198.18.0.0/15 "$@" <"$tmp/in" >"$EV" 2>>"$LOG" ) &
    TP=$!
    wait_in "$EV" '"ready"'
    ip netns exec dsd-r ip route replace 198.18.0.0/15 dev dsd0 2>/dev/null
    printf 'map\n198.18.0.5 %s\n198.18.0.6 fd00:78::2\n\n' $SRV >&7
    wait_in "$EV" '"type":"map"'
}
start_auto() {
    stop_tun
    mem="$1" mark="$2"
    shift 2
    : >"$EV"
    : >"$LOG"
    ( cd "$PIN_CWD" && exec ip netns exec dsd-r "$BIN" --desync --desync-mem "$mem" --control -d dsd0 -m "$mark" \
        --tcp-port 3600 --tcp-pool 198.18.0.0/15 "$@" <"$tmp/in" >"$EV" 2>>"$LOG" ) &
    TP=$!
    wait_in "$EV" '"ready"'
    ip netns exec dsd-r ip route replace 198.18.0.0/15 dev dsd0 2>/dev/null
    printf 'map\n198.18.0.5 %s\n198.18.0.6 fd00:78::2\n\n' $SRV >&7
    wait_in "$EV" '"type":"map"'
}

qpath_on() {
    ip netns exec dsd-r iptables -t nat -A PREROUTING -i vr1 -d 198.18.0.5 -p udp --dport 443 -j DNAT --to-destination $SRV \
        || skip "iptables udp DNAT"
    ip netns exec dsd-r iptables -t nat -A PREROUTING -i vr1 -d 198.18.0.5 -p udp --dport 8443 -j DNAT --to-destination $SRV:8443
    ip netns exec dsd-r sysctl -qw net.ipv4.conf.dsd0.rp_filter=0
    ip netns exec dsd-r ip rule add iif vr1 to $SRV lookup 100 priority 100
    ip netns exec dsd-r ip route replace $SRV/32 dev dsd0 table 100
}
qpath_off() {
    ip netns exec dsd-r iptables -t nat -D PREROUTING -i vr1 -d 198.18.0.5 -p udp --dport 443 -j DNAT --to-destination $SRV 2>/dev/null
    ip netns exec dsd-r iptables -t nat -D PREROUTING -i vr1 -d 198.18.0.5 -p udp --dport 8443 -j DNAT --to-destination $SRV:8443 2>/dev/null
    ip netns exec dsd-r ip rule del iif vr1 to $SRV lookup 100 priority 100 2>/dev/null
    ip netns exec dsd-r ip route flush table 100 2>/dev/null
}

CLIENT='
import socket, ssl, sys
ctx = ssl.create_default_context()
ctx.check_hostname = False
ctx.verify_mode = ssl.CERT_NONE
s = socket.create_connection((sys.argv[1], 443), 10)
try:
    t = ctx.wrap_socket(s, server_hostname=sys.argv[2])
    print(t.recv(256).decode().strip())
except ConnectionResetError:
    print("ECONNRESET")
except (OSError, ssl.SSLError) as e:
    print("ERR %s" % (getattr(e, "errno", None) or type(e).__name__))
'
client() { ip netns exec dsd-c timeout 30 python3 -I -c "$CLIENT" 198.18.0.5 "$1" 2>&1 | tail -n 1; }
client_at() { ip netns exec dsd-c timeout 30 python3 -I -c "$CLIENT" "$1" "$2" 2>&1 | tail -n 1; }

QC='
import os, socket, sys, time
port = int(os.environ.get("QC_PORT", "443"))
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.connect(("198.18.0.5", port))
t0 = None
for step in sys.argv[1:]:
    k, v = step.split("=", 1)
    if k == "send":
        for l in open(v):
            if l.strip():
                if t0 is None:
                    t0 = time.monotonic()
                s.send(bytes.fromhex(l.strip()))
    elif k == "sleep":
        time.sleep(float(v))
    elif k == "recv":
        end = time.monotonic() + float(v)
        out = "TIMEOUT"
        while True:
            left = end - time.monotonic()
            if left <= 0:
                break
            s.settimeout(left)
            try:
                r = s.recv(4096)
            except ConnectionRefusedError:
                out = "REFUSED"
                break
            except socket.timeout:
                break
            if r[:4] == b"srv:":
                out = "REPLY " + r.decode("latin-1")
                break
        print("%.3f %s" % (time.monotonic() - t0, out), flush=True)
'
qc() { ip netns exec dsd-c timeout 30 python3 -I -c "$QC" "$@" 2>&1; }
qline() { printf '%s\n' "$1" | sed -n "${2}p" | cut -d' ' -f2-; }
qtime() {
    printf '%s\n' "$1" | sed -n "${2}p" | awk -v lo="$3" -v hi="$4" '{print ($1 >= lo && $1 <= hi) ? "yes" : "no " $1}'
}
qgen() {
    python3 -I -c '
import sys
sys.path.insert(0, sys.argv[1])
import quicinit as q
for d in q.initials(sys.argv[2], False, 1200, 1100, bytes.fromhex(sys.argv[3]), bytes.fromhex(sys.argv[4])):
    print(d.hex())
' "$HERE" "$1" "${3:-5a0e1f7c33a1d2b9}" "${4:-}" >"$2"
}
qhash() { python3 -I -c 'import hashlib, sys; print(hashlib.sha256(bytes.fromhex(open(sys.argv[1]).readline().strip())).hexdigest()[:16])' "$1"; }
seen_from() { grep -c "^SEEN $1 [0-9]* h=$2\$" "$tmp/qpeer.out" 2>/dev/null; }
seen_all() { grep -c "^SEEN $1 " "$tmp/qpeer.out" 2>/dev/null; }
qstrategies_of() { sed -n "s/^tunvless\[debug\]: desync $1: quic strategy \([0-9]* [a-z]* ([a-z]*)\) in [0-9]* ms\$/\1/p" "$LOG"; }
learner_lines() { grep -c 'desync .*: learner' "$LOG" 2>/dev/null; }

UP='
import socket, sys
port = int(sys.argv[1])
payload = sys.argv[2].encode() if len(sys.argv) > 2 else b"udp-probe"
wait = float(sys.argv[3]) if len(sys.argv) > 3 else 2.0
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.connect(("198.18.0.5", port))
s.send(payload)
s.settimeout(wait)
try:
    r = s.recv(4096)
    print("REPLY " + r.decode("latin-1"))
except ConnectionRefusedError:
    print("REFUSED")
except socket.timeout:
    print("TIMEOUT")
except OSError as e:
    print("ERR %s" % (e.errno if e.errno else type(e).__name__))
'
up() { ip netns exec dsd-c timeout 10 python3 -I -c "$UP" "$@" 2>&1 | tail -n 1; }

CAPPY='
import socket, struct, sys, time
outf, stopf, dur = sys.argv[1], sys.argv[2], float(sys.argv[3])
wan, srv = sys.argv[4], sys.argv[5]
s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(3))
s.bind(("vs", 0))
s.settimeout(0.2)
open(stopf, "w").write("READY\n")
end = time.time() + dur
segs = []
rev = False
while time.time() < end and not rev:
    try:
        p = s.recv(65535)
    except socket.timeout:
        continue
    if len(p) < 34 or p[12:14] != b"\x08\x00":
        continue
    ihl = (p[14] & 15) * 4
    if p[23] != 6:
        continue
    src = socket.inet_ntoa(p[26:30]); dst = socket.inet_ntoa(p[30:34])
    tcp = p[14 + ihl:]
    if len(tcp) < 20:
        continue
    doff = (tcp[12] >> 4) * 4
    if len(tcp) < doff:
        continue
    sport, dport = struct.unpack("!HH", tcp[:4])
    pl = len(tcp) - doff
    if src == wan and dst == srv and dport == 443:
        if pl:
            segs.append(tcp[doff:].hex())
    elif src == srv and dst == wan and sport == 443 and pl > 0:
        rev = True
open(outf, "w").write("\n".join(segs) + "\n")
'
cap_start() {
    rm -f "$tmp/$1.cap" "$tmp/$1.ready"
    ip netns exec dsd-s timeout 15 python3 -I -c "$CAPPY" "$tmp/$1.cap" "$tmp/$1.ready" "$2" $WAN_SRC $SRV &
    CAP=$!
    i=0
    while [ $i -lt 50 ] && [ ! -s "$tmp/$1.ready" ]; do sleep 0.1; i=$((i + 1)); done
}
cap_wait() { wait "$CAP" 2>/dev/null; CAP=""; }
cap_check() {
    python3 -I -c '
import sys
segs = [bytes.fromhex(l.strip()) for l in open(sys.argv[1]) if l.strip()]
hello = bytes.fromhex(open(sys.argv[2]).read().strip())
joined = b"".join(segs)
total = sum(len(s) for s in segs)
if sys.argv[3] == "same":
    print("same" if joined == hello and total == len(hello) else
          "diff total=%d hello=%d segs=%d joined=%d" % (total, len(hello), len(segs), len(joined)))
else:
    print("diff" if joined != hello or total != len(hello) else
          "same total=%d hello=%d segs=%d" % (total, len(hello), len(segs)))
' "$1" "$2" "$3" 2>&1
}
RAWHELLO='
import socket, sys, time
hello = bytes.fromhex(open(sys.argv[1]).read().strip())
s = socket.create_connection(("198.18.0.5", 443), 10)
s.sendall(hello)
s.settimeout(1.0)
try:
    s.recv(4096)
except Exception:
    pass
time.sleep(0.2)
'
rawhello() { ip netns exec dsd-c timeout 15 python3 -I -c "$RAWHELLO" "$1" >/dev/null 2>&1; }

threads_of() { find "/proc/$1/task" -mindepth 1 -maxdepth 1 2>/dev/null | wc -l | tr -d ' '; }
named_of() { cat "/proc/$1"/task/*/comm 2>/dev/null | grep -c "^$2\$"; }
fds_of() { find "/proc/$1/fd" -mindepth 1 -maxdepth 1 2>/dev/null | wc -l | tr -d ' '; }
files_of() { ( cd "$1" 2>/dev/null && ls -A 2>/dev/null | sort ); }
meta_of() { stat -c '%y %s' "$1" 3>/dev/null; sha256sum "$1" 2>/dev/null | cut -d' ' -f1; }

QUICOK=""
quic_ready() {
    if [ -z "$QUICOK" ]; then
        if python3 -I -c 'import cryptography' 2>/dev/null; then QUICOK=yes; else QUICOK=no; fi
        if [ "$QUICOK" = no ]; then
            if [ -n "${CI:-}" ]; then
                check "quic_cases_run_on_ci: python3 cryptography is installed for the QUIC cases" yes no
            else
                echo "desync-pin: no python3 cryptography — QUIC cases not run"
            fi
        fi
    fi
    [ "$QUICOK" = yes ]
}

case_cli() {
    "$BIN" --help >"$tmp/help" 2>&1
    check "cli: help lists --desync-pin" 1 "$(grep -c -- '--desync-pin PROTO:SLOT' "$tmp/help")"
    check "cli: help names the tcp range" 1 "$(grep -c -- 'tcp:0..45' "$tmp/help")"
    check "cli: help names the quic range" 1 "$(grep -c -- 'quic:0..24' "$tmp/help")"
    check "cli: help says no memory and no learning" 1 "$(grep -c -- 'no memory, no learning' "$tmp/help")"
    "$BIN" --desync-pin tcp:0 -d dsd9 >"$tmp/o" 2>&1
    check "cli: pin without --desync exits 2" 2 "$?"
    check "cli: pin without --desync names the reason" 1 "$(grep -c -- '--desync-pin needs --desync' "$tmp/o")"
    "$BIN" --desync --desync-pin tcp:0 --desync-mem "$tmp/x.mem" -d dsd9 >"$tmp/o" 2>&1
    check "cli: pin with --desync-mem exits 2" 2 "$?"
    check "cli: pin with --desync-mem names the conflict" 1 \
        "$(grep -c -- '--desync-pin cannot be used with --desync-mem' "$tmp/o")"
    "$BIN" --desync --desync-mem "$tmp/x.mem" --desync-pin quic:0 -d dsd9 >"$tmp/o" 2>&1
    check "cli: --desync-mem before pin also exits 2" 2 "$?"
    for v in tcp:46 tcp:100 tcp:-1 tcp:+1 tcp:01 tcp:00 quic:01 quic:25 quic:100 quic:-1 "tcp: 1" "tcp:1 " "tcp:" "quic:" udp:1 TCP:1 tcp:1x 1 ""; do
        "$BIN" --desync --desync-pin "$v" -d dsd9 >"$tmp/o" 2>&1
        check "cli: invalid pin [$v] exits 2" 2 "$?"
        check "cli: invalid pin [$v] names the range" 1 \
            "$(grep -c -- '--desync-pin must be tcp:0..45 or quic:0..24' "$tmp/o")"
    done
    for v in tcp:0 tcp:45 quic:0 quic:24; do
        "$BIN" --desync --desync-pin "$v" --no-retry --check-url http://127.0.0.1:1/ -d dsd9 >"$tmp/o" 2>&1
        check "cli: valid boundary pin [$v] parses past --desync-pin" 1 \
            "$(grep -c -- '--desync has no nodes to check: --check-url does not apply' "$tmp/o")"
    done
}

case_threads_and_argv() {
    start_pin tcp:0 4660
    wait_in "$LOG" " requested"
    sleep 0.5
    plain_t="$(threads_of "$TP")"
    plain_f="$(fds_of "$TP")"
    check "threads: pinned starts and reaches ready" 1 "$(grep -c '"type":"ready"' "$EV")"
    check "threads: pinned process argv has --desync-pin" 1 \
        "$(tr '\0' ' ' <"/proc/$TP/cmdline" | grep -c -- '--desync-pin tcp:0')"
    check "threads: pinned process argv has no --desync-mem" 0 \
        "$(tr '\0' ' ' <"/proc/$TP/cmdline" | grep -c -- '--desync-mem')"
    check "threads: pinned without fallback mark has no dsylearn threads" 0 "$(named_of "$TP" dsylearn)"
    stop_tun
    check "threads: pinned SIGTERM takes the graceful stop path" 1 "$(grep -c 'signal 15: stopping' "$LOG" 2>/dev/null)"
    start_pin tcp:0 4660 --desync-fallback-mark $DFB
    wait_in "$LOG" " requested"
    sleep 0.5
    check "threads: pinned with fallback mark has no dsylearn threads" 0 "$(named_of "$TP" dsylearn)"
    check "threads: pinned with fallback mark adds no learner threads" "$plain_t" "$(threads_of "$TP")"
    check "threads: pinned with fallback mark adds no learner fds" "$plain_f" "$(fds_of "$TP")"
    check "threads: pinned fallback mark does not log learner messages" 0 "$(learner_lines)"
    check "threads: pinned emits no dsy memory cards" 0 "$(grep -c '"type":"dsy"' "$EV" 2>/dev/null)"
    stop_tun
    PIN_CWD="$tmp"
    start_auto "$tmp/auto-learn.desync" 4660 --desync-fallback-mark $DFB
    wait_in "$LOG" " requested"
    sleep 0.5
    check "threads: auto with fallback mark still starts its two dsylearn threads" 2 "$(named_of "$TP" dsylearn)"
    stop_tun
}

case_tcp_noop_and_profile() {
    start_peer srv
    start_pin tcp:0 4660
    check "tcp pin 0: client reaches the server through the pinned tunnel" "srv:dsd.test from $WAN_SRC" "$(client dsd.test)"
    sleep 0.3
    check "tcp pin 0: the no-op attempt is logged" "0 win (ok)" \
        "$(sed -n "s/^tunvless\[debug\]: desync dsd\.test: strategy \([0-9]* [a-z]* ([a-z]*)\) in [0-9]* ms\$/\1/p" "$LOG" | head -n 1)"
    check "tcp pin 0: no learner was used" 0 "$(learner_lines)"
    stop_tun

    # Wire check: slot 0 sends the client's first flight byte-for-byte, while
    # slot 7 adds fake/split data on the wire.
    start_peer plain
    start_pin tcp:0 4660
    cap_start n0 5
    rawhello "$tmp/hello.hex"
    cap_wait
    check "tcp pin 0: the first flight on the wire is the client's hello unchanged" same \
        "$(cap_check "$tmp/n0.cap" "$tmp/hello.hex" same)"
    stop_tun
    start_peer plain
    start_pin tcp:7 4660
    cap_start n7 5
    rawhello "$tmp/hello.hex"
    cap_wait
    check "tcp pin 7: the slot modifies the first flight on the wire" diff \
        "$(cap_check "$tmp/n7.cap" "$tmp/hello.hex" diff)"
    stop_tun

    start_peer srv
    start_pin tcp:7 4660
    check "tcp pin 7: client reaches the server through the pinned slot" "srv:dsd.test from $WAN_SRC" "$(client dsd.test)"
    sleep 0.3
    check "tcp pin 7: only slot 7 is played and wins" "7 win (ok)" \
        "$(sed -n "s/^tunvless\[debug\]: desync dsd\.test: strategy \([0-9]* [a-z]* ([a-z]*)\) in [0-9]* ms\$/\1/p" "$LOG" | tr '\n' ' ' | sed 's/ $//')"
    check "tcp pin 7: no other strategy id is logged" 0 \
        "$(sed -n "s/^tunvless\[debug\]: desync dsd\.test: strategy \([0-9]*\) .*/\1/p" "$LOG" | grep -cv '^7$')"
    check "tcp pin 7: no learner was used" 0 "$(learner_lines)"
    stop_tun

    # A profile that needs TCP timestamps is not applicable: the original
    # flight is passed through untouched (not a loss, no fallback).
    ip netns exec dsd-s sysctl -qw net.ipv4.tcp_timestamps=0
    start_peer srv
    start_pin tcp:1 4660
    check "tcp pin 1 not_applicable: the untouched flight reaches the server" "srv:dsd.test from $WAN_SRC" "$(client dsd.test)"
    sleep 0.3
    check "tcp pin 1 not_applicable: nothing is recorded as a strategy loss" 0 \
        "$(grep -c 'desync dsd\.test: strategy' "$LOG")"
    check "tcp pin 1 not_applicable: no learner was used" 0 "$(learner_lines)"
    stop_tun
    ip netns exec dsd-s sysctl -qw net.ipv4.tcp_timestamps=1
}

case_tcp_failure() {
    start_peer srv "rst.test=rst-all"
    start_pin tcp:1 4660
    out="$(client rst.test)"
    check "tcp pin failure without fallback: the client is reset, not direct" ECONNRESET "$out"
    sleep 0.3
    check "tcp pin failure without fallback: exactly one attempt reaches the server" 1 "$(grep -c '^ACCEPT' "$tmp/peer.out" 2>/dev/null)"
    check "tcp pin failure without fallback: one slot-1 loss is logged" "1 loss (rst)" \
        "$(sed -n "s/^tunvless\[debug\]: desync rst\.test: strategy \([0-9]* [a-z]* ([a-z]*)\) in [0-9]* ms\$/\1/p" "$LOG" | head -n 1)"
    check "tcp pin failure without fallback: no second strategy attempt" 0 "$(grep -c 'desync rst\.test: strategy' "$LOG" | awk '{print ($1 > 1)}')"
    check "tcp pin failure without fallback: no learner was used" 0 "$(learner_lines)"
    stop_tun

    start_peer srv "rstfb.test=rst-all"
    start_pin tcp:1 4660 --desync-fallback-mark $DFB
    printf 'fallback up\n' >&7
    wait_in "$LOG" 'desync fallback up'
    check "tcp pin failure with fallback: the flow is answered by the fallback" "srv:rstfb.test from $DFB_SRC" "$(client rstfb.test)"
    sleep 0.3
    check "tcp pin failure with fallback: slot 1 lost first" 1 \
        "$(sed -n "s/^tunvless\[debug\]: desync rstfb\.test: strategy \([0-9]* [a-z]* ([a-z]*)\) in [0-9]* ms\$/\1/p" "$LOG" | grep -c '^1 loss (rst)$')"
    check "tcp pin failure with fallback: no learner was used" 0 "$(learner_lines)"
    stop_tun

    # A failed fallback dial in the pinned RP_FALL branch must not loop into
    # the race or return to a hidden direct: the client is reset promptly.
    ip netns exec dsd-r ip route replace blackhole default table 200 || skip "blackhole route"
    start_peer srv "rstloop.test=rst-all"
    start_pin tcp:1 4660 --desync-fallback-mark $DFB
    printf 'fallback up\n' >&7
    wait_in "$LOG" 'desync fallback up'
    t0="$(date +%s)"
    out="$(client rstloop.test)"
    t1="$(date +%s)"
    check "tcp pinned failed fallback dial: the client is reset" ECONNRESET "$out"
    check "tcp pinned failed fallback dial: no direct fallback loop hangs the client" yes "$([ $((t1 - t0)) -le 6 ] && echo yes || echo no)"
    check "tcp pinned failed fallback dial: one WAN attempt only" 1 "$(grep -c '^ACCEPT' "$tmp/peer.out" 2>/dev/null)"
    stop_tun
    ip netns exec dsd-r ip route replace default via 10.79.0.2 dev fb1 table 200
}

case_unsupported_tcp_pin_udp() {
    start_qpeer
    start_pin tcp:0 4660 --desync-fallback-mark $DFB
    qpath_on
    check "tcp pin + udp, fallback down: the datagram is refused with ICMP" REFUSED "$(up 443 hello-down)"
    check "tcp pin + udp, fallback down: nothing reached the server" 0 "$(grep -c '^SEEN ' "$tmp/qpeer.out" 2>/dev/null)"
    printf 'fallback up\n' >&7
    wait_in "$LOG" 'desync fallback up'
    check "tcp pin + udp, fallback up: the raw datagram leaves by the fallback (no answer)" TIMEOUT "$(up 443 hello-up 1)"
    sleep 0.3
    check "tcp pin + udp, fallback up: the server sees the fallback source" 1 "$(seen_all $DFB_SRC)"
    check "tcp pin + udp, fallback up: no client datagram reaches the WAN" 0 "$(seen_all $WAN_SRC)"
    printf 'fallback down\n' >&7
    wait_in "$LOG" 'desync fallback down'
    check "tcp pin + udp, fallback down again: the datagram is refused with ICMP" REFUSED "$(up 443 hello-down2)"
    sleep 0.2
    check "tcp pin + udp, fallback down again: the fallback count does not grow" 1 "$(seen_all $DFB_SRC)"
    check "tcp pin + udp, fallback down again: still nothing on the WAN" 0 "$(seen_all $WAN_SRC)"
    check "tcp pin + unsupported udp: no strategy card is emitted" 0 "$(grep -c '"type":"dsy"' "$EV" 2>/dev/null)"
    stop_tun
    qpath_off

    start_qpeer
    start_pin tcp:0 4660
    qpath_on
    check "tcp pin + udp without fallback mark: refused with ICMP" REFUSED "$(up 443 hello-nomark)"
    check "tcp pin + udp without fallback mark: nothing reaches the server" 0 "$(grep -c '^SEEN ' "$tmp/qpeer.out" 2>/dev/null)"
    stop_tun
    qpath_off
}

case_quic_pin_matrix() {
    start_qpeer
    start_pin quic:0 4660 --desync-fallback-mark $DFB
    qpath_on
    check "quic pin + arbitrary non-QUIC udp/443, fallback down: refused with ICMP" REFUSED "$(up 443 not-quic)"
    check "quic pin + arbitrary non-QUIC udp/443, fallback down: nothing reached the server" 0 \
        "$(grep -c '^SEEN ' "$tmp/qpeer.out" 2>/dev/null)"
    check "quic pin + udp/8443, fallback down: refused with ICMP" REFUSED "$(up 8443 not-quic-8443)"
    printf 'fallback up\n' >&7
    wait_in "$LOG" 'desync fallback up'
    check "quic pin + arbitrary non-QUIC udp, fallback up: raw fallback, no answer" TIMEOUT "$(up 443 not-quic-up 1)"
    sleep 0.3
    check "quic pin + arbitrary non-QUIC udp, fallback up: server sees the fallback source" 1 "$(seen_all $DFB_SRC)"
    check "quic pin + arbitrary non-QUIC udp, fallback up: not treated as QUIC on the WAN" 0 "$(seen_all $WAN_SRC)"
    printf 'fallback down\n' >&7
    wait_in "$LOG" 'desync fallback down'
    stop_tun
    qpath_off

    start_peer srv
    start_pin quic:0 4660
    out="$(client qpin.test)"
    check "quic pin + tcp without fallback: the client is reset, not direct" ECONNRESET "$out"
    check "quic pin + tcp without fallback: no TCP connection reaches the server" 0 "$(grep -c '^ACCEPT' "$tmp/peer.out" 2>/dev/null)"
    stop_tun

    start_peer srv
    start_pin quic:0 4660 --desync-fallback-mark $DFB
    printf 'fallback up\n' >&7
    wait_in "$LOG" 'desync fallback up'
    check "quic pin + tcp with fallback: the raw stream leaves by the fallback" "srv:qpin.test from $DFB_SRC" "$(client qpin.test)"
    sleep 0.3
    check "quic pin + tcp with fallback: no hidden direct connection" 1 "$(grep -c '^NAME qpin.test from '"$DFB_SRC"' ' "$tmp/peer.out" 2>/dev/null)"
    stop_tun
}

case_tcp_pin_ipv6_passthrough() {
    # IPv6 TCP is the existing D1 not_applicable passthrough. IPv6 UDP stays
    # rejected by the stack's unchanged DC_NO_UDP6/udp6_refuse before flow_open
    # (the pinned dialer does not alter stack capabilities).
    start_peer6 srv
    start_pin tcp:7 4660
    check "tcp pin ipv6 tcp: the flow relays untouched (not_applicable passthrough)" "srv:v6.test from fd00:78::1" \
        "$(client_at 198.18.0.6 v6.test)"
    sleep 0.3
    check "tcp pin ipv6 tcp: no strategy win is logged" 0 "$(grep -c 'desync v6\.test: strategy' "$LOG")"
    check "tcp pin ipv6 tcp: no learner was used" 0 "$(learner_lines)"
    stop_tun
}

case_quic_noop_and_profile() {
    quic_ready || return 0
    qgen qnoop.test "$tmp/qnoop.hex"
    start_pin quic:0 4660
    qpath_on
    start_qpeer
    out="$(qc send="$tmp/qnoop.hex" recv=3)"
    check "quic pin 0: the QUIC Initial is answered from the WAN" "REPLY srv:qnoop.test from $WAN_SRC" "$(qline "$out" 1)"
    sleep 0.3
    check "quic pin 0: the held datagram reaches the server byte-for-byte" 1 \
        "$(seen_from $WAN_SRC "$(qhash "$tmp/qnoop.hex")")"
    check "quic pin 0: not treated as fallback" 0 "$(seen_all $DFB_SRC)"
    check "quic pin 0: no strategy loss or learner is logged" "0 0" \
        "$(grep -c 'desync qnoop\.test: quic strategy.*loss' "$LOG") $(learner_lines)"
    check "quic pin 0: no memory card is emitted" 0 "$(grep -c '"type":"dsy"' "$EV" 2>/dev/null)"
    stop_tun
    qpath_off

    qgen qone.test "$tmp/qone.hex"
    start_pin quic:1 4660
    qpath_on
    start_qpeer
    out="$(qc send="$tmp/qone.hex" recv=3)"
    check "quic pin 1: the QUIC Initial is answered from the WAN" "REPLY srv:qone.test from $WAN_SRC" "$(qline "$out" 1)"
    sleep 0.3
    check "quic pin 1: slot 1 is the single logged attempt and wins" "1 win (ok)" \
        "$(qstrategies_of 'qone\.test' | tr '\n' ' ' | sed 's/ $//')"
    check "quic pin 1: no learner was used" 0 "$(learner_lines)"
    check "quic pin 1: no fallback datagram" 0 "$(seen_all $DFB_SRC)"
    stop_tun
    qpath_off

    qgen qfb.test "$tmp/qfb.hex"
    start_pin quic:1 4660 --desync-fallback-mark $DFB
    printf 'fallback up\n' >&7
    wait_in "$LOG" 'desync fallback up'
    qpath_on
    start_qpeer "qfb.test=silent-all"
    out="$(qc send="$tmp/qfb.hex" recv=3)"
    check "quic pin 1 failure with fallback: the fallback answers" "REPLY srv:qfb.test from $DFB_SRC" "$(qline "$out" 1)"
    check "quic pin 1 failure with fallback: the slot-1 loss is logged once" 1 \
        "$(qstrategies_of 'qfb\.test' | grep -c '^1 loss (silent)$')"
    check "quic pin 1 failure with fallback: no learner was used" 0 "$(learner_lines)"
    stop_tun
    qpath_off

    qgen qref.test "$tmp/qref.hex"
    start_pin quic:1 4660
    qpath_on
    start_qpeer "qref.test=silent-all"
    out="$(qc send="$tmp/qref.hex" recv=1)"
    check "quic pin 1 failure without fallback: the client is refused/timed out, not answered" TIMEOUT "$(qline "$out" 1)"
    check "quic pin 1 failure without fallback: the slot-1 loss is logged once" 1 \
        "$(qstrategies_of 'qref\.test' | grep -c '^1 loss (silent)$')"
    check "quic pin 1 failure without fallback: no learner was used" 0 "$(learner_lines)"
    check "quic pin 1 failure without fallback: no dsy memory card" 0 "$(grep -c '"type":"dsy"' "$EV" 2>/dev/null)"
    stop_tun
    qpath_off
}

case_lifecycle_files_control() {
    # Auto creates a real .desync file; its bytes and metadata are the baseline
    # that every pinned start/stop/control action must leave untouched.
    mkdir -p "$tmp/cache" "$tmp/fresh"
    PIN_CWD="$tmp/cache"
    start_auto "$tmp/cache/d.desync" 4660
    wait_in "$EV" '"ready"'
    stop_tun
    check "lifecycle: auto created the baseline .desync" yes "$([ -s "$tmp/cache/d.desync" ] && echo yes || echo no)"
    base_meta="$(meta_of "$tmp/cache/d.desync")"
    base_files="$(files_of "$tmp/cache")"

    # Fresh pinned run: no .desync, .policy or temporary files are created.
    PIN_CWD="$tmp/fresh"
    start_pin tcp:1 4660 --desync-fallback-mark $DFB
    wait_in "$LOG" " requested"
    printf 'epoch tok2\nclear\nfallback up\nfallback down\n' >&7
    sleep 0.4
    check "lifecycle: epoch/clear/fallback are accepted without memory" 0 \
        "$(grep -c 'unknown command' "$LOG" 2>/dev/null)"
    check "lifecycle: no dsy card or reset is emitted for pinned snapshot/epoch/clear" 0 \
        "$(grep -c '"type":"dsy"' "$EV" 2>/dev/null)"
    check "lifecycle: pinned logs no epoch change" 0 "$(grep -c 'desync epoch' "$LOG" 2>/dev/null)"
    check "lifecycle: pinned logs no memory save warnings" 0 "$(grep -c 'desync memory not saved' "$LOG" 2>/dev/null)"
    check "lifecycle: pinned leaves the fresh directory empty" "" "$(files_of "$tmp/fresh")"
    stop_tun
    check "lifecycle: graceful stop leaves no files behind" "" "$(files_of "$tmp/fresh")"

    # SIGKILL and restart create nothing either.
    start_pin tcp:1 4660 --desync-fallback-mark $DFB
    kill -9 "$TP" 2>/dev/null
    wait "$TP" 2>/dev/null
    TP=""
    start_pin tcp:1 4660 --desync-fallback-mark $DFB
    check "lifecycle: restart after SIGKILL reaches ready" 1 "$(grep -c '"type":"ready"' "$EV")"
    stop_tun
    check "lifecycle: SIGKILL/restart leaves the fresh directory empty" "" "$(files_of "$tmp/fresh")"

    # Existing auto .desync is untouched by pinned lifecycle/control/restart.
    PIN_CWD="$tmp/cache"
    start_peer srv
    start_pin tcp:1 4660 --desync-fallback-mark $DFB
    wait_in "$LOG" " requested"
    check "lifecycle: a pinned flow works with an existing .desync in the directory" "srv:dsd.test from $WAN_SRC" "$(client dsd.test)"
    printf 'epoch tok3\nclear\nfallback up\nfallback down\n' >&7
    sleep 0.4
    stop_tun
    check "lifecycle: pinned start/flow/control/stop leaves .desync bytes and mtime unchanged" "$base_meta" "$(meta_of "$tmp/cache/d.desync")"
    check "lifecycle: pinned creates no .policy or temp files in the cache directory" "$base_files" "$(files_of "$tmp/cache")"

    start_pin quic:0 4660 --desync-fallback-mark $DFB
    printf 'epoch tok4\nclear\n' >&7
    sleep 0.3
    kill -9 "$TP" 2>/dev/null
    wait "$TP" 2>/dev/null
    TP=""
    start_pin tcp:45 4660 --desync-fallback-mark $DFB
    stop_tun
    check "lifecycle: SIGKILL/restart and boundary pin tcp:45 leave .desync unchanged" "$base_meta" "$(meta_of "$tmp/cache/d.desync")"
    check "lifecycle: SIGKILL/restart and boundary pin tcp:45 leave the cache files unchanged" "$base_files" "$(files_of "$tmp/cache")"

    # Auto can still start from the same .desync after the pinned runs.
    start_auto "$tmp/cache/d.desync" 4660
    check "lifecycle: auto restarts with the untouched .desync" 1 "$(grep -c '"type":"ready"' "$EV")"
    stop_tun
    check "lifecycle: auto restart never deletes the .desync" yes "$([ -s "$tmp/cache/d.desync" ] && echo yes || echo no)"
    PIN_CWD="$tmp"
}

case_boundaries_and_quic24() {
    start_pin quic:24 4660
    check "cli boundary: quic:24 starts and reports ready" 1 "$(grep -c '"type":"ready"' "$EV")"
    stop_tun
    start_pin tcp:45 4660
    check "cli boundary: tcp:45 starts and reports ready" 1 "$(grep -c '"type":"ready"' "$EV")"
    stop_tun
}

case_cli
case_threads_and_argv
case_tcp_noop_and_profile
case_tcp_failure
case_unsupported_tcp_pin_udp
case_quic_pin_matrix
case_tcp_pin_ipv6_passthrough
case_quic_noop_and_profile
case_lifecycle_files_control
case_boundaries_and_quic24

echo "desync-pin: $pass passed, $fail failed"
[ "$fail" = 0 ] && echo "desync-pin: all checks passed"
[ "$fail" = 0 ]
