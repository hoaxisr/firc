#!/bin/sh
# shellcheck disable=SC2016
set -u
skip() { echo "desync-fallback: $1 — cannot run"; exit 77; }
HERE="$(cd "$(dirname "$0")" && pwd)"
BIN="${TUNVLESS:-$HERE/../out/tunvless}"
[ -x "$BIN" ] || skip "no binary $BIN"
BIN="$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")"
PRE="${DSYMEMPRE:-$HERE/../out/tests/dsymempre}"
[ -x "$PRE" ] || skip "no preload tool $PRE (make out/tests/dsymempre)"
PRE="$(cd "$(dirname "$PRE")" && pwd)/$(basename "$PRE")"

for t in ip tc python3 unshare mount iptables openssl; do command -v $t >/dev/null 2>&1 || skip "no $t"; done

if [ "${DFB_INNER:-}" != 1 ]; then
    NS=-mn
    [ "$(id -u)" = 0 ] || NS=-Urmn
    unshare $NS true 2>/dev/null || skip "unshare $NS unavailable"
    DFB_INNER=1 TUNVLESS="$BIN" DSYMEMPRE="$PRE" exec unshare $NS sh "$0" "$@"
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
PP="" P2="" QP="" TP="" LOG="$tmp/tun.log"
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
    [ -n "$P2" ] && reap "$P2"
    [ -n "$QP" ] && reap "$QP"
    ip netns del dsd-c 2>/dev/null
    ip netns del dsd-r 2>/dev/null
    ip netns del dsd-s 2>/dev/null
    if [ "$fail" != 0 ]; then echo "--- tunvless log"; tail -n 40 "$LOG" 2>/dev/null; fi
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
ip link add vc type veth peer name vr1
ip link add vs mtu 9000 type veth peer name vr2 mtu 9000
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
for k in all default fb1; do ip netns exec dsd-r sysctl -qw net.ipv4.conf.$k.rp_filter=0; done
ip netns exec dsd-s ip addr add $SRV/24 dev vs
ip netns exec dsd-s ip addr add 10.79.0.2/24 dev fb2
for d in vs fb2 lo; do ip netns exec dsd-s ip link set $d up; done
ip netns exec dsd-r ip rule add fwmark $DFB table 200 || skip "ip rule fwmark"
ip netns exec dsd-r ip route add default via 10.79.0.2 dev fb1 table 200 || skip "fallback table"
ip netns exec dsd-r iptables -t nat -A PREROUTING -i vr1 -p tcp --dport 443 -j REDIRECT --to-ports 3600 \
    || skip "iptables REDIRECT"

mkfifo "$tmp/in"
EV="$tmp/ev"
exec 7<>"$tmp/in"

start_peer() {
    [ -n "$PP" ] && { reap "$PP"; PP=""; }
    rm -f "$tmp/peer.out"
    ip netns exec dsd-s env DSY_NAMES="${2:-}" DSY_EXEMPT="$DFB_SRC" DSY_DUMP="${DSY_DUMP:-}" DSY_PROBE="${DSY_PROBE:-}" \
        python3 -I "$HERE/desync-dpi-peer.py" $SRV 443 "$tmp/c.pem" "$tmp/k.pem" "$1" vs $WAN_SRC \
        >"$tmp/peer.out" 2>"$tmp/peer.err" &
    PP=$!
    wait_in "$tmp/peer.out" READY
}

stop_tun() {
    [ -n "$TP" ] && { reap "$TP"; TP=""; }
}

start_tun() {
    stop_tun
    mem="$1" mark="$2"
    shift 2
    : >"$EV"
    : >"$LOG"
    ip netns exec dsd-r "$BIN" --desync --desync-mem "$mem" --control -d dsd0 -m "$mark" \
        --tcp-port 3600 --tcp-pool 198.18.0.0/15 "$@" <"$tmp/in" >"$EV" 2>>"$LOG" &
    TP=$!
    wait_in "$EV" '"ready"'
    ip netns exec dsd-r ip route replace 198.18.0.0/15 dev dsd0 2>/dev/null
    printf 'map\n198.18.0.5 %s\n\n' $SRV >&7
    wait_in "$EV" '"type":"map"'
}

DIRECT='
import socket, ssl, sys
mark, name, wait = int(sys.argv[1], 0), sys.argv[2], float(sys.argv[3])
ctx = ssl.create_default_context()
ctx.check_hostname = False
ctx.verify_mode = ssl.CERT_NONE
s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
if mark:
    s.setsockopt(socket.SOL_SOCKET, getattr(socket, "SO_MARK", 36), mark)
s.settimeout(wait)
try:
    s.connect((sys.argv[4], 443))
    t = ctx.wrap_socket(s, server_hostname=name)
    print(t.recv(256).decode().strip())
except socket.timeout:
    print("TIMEOUT")
except ConnectionResetError:
    print("ECONNRESET")
except (OSError, ssl.SSLError) as e:
    print("OTHER %s" % (getattr(e, "errno", None) or type(e).__name__))
'
direct() { ip netns exec dsd-r timeout 20 python3 -I -c "$DIRECT" "$1" "$2" "${3:-5}" $SRV 2>&1 | tail -n 1; }

CLIENT='
import socket, ssl, sys
ctx = ssl.create_default_context()
ctx.check_hostname = False
ctx.verify_mode = ssl.CERT_NONE
s = socket.create_connection(("198.18.0.5", 443), 10)
t = ctx.wrap_socket(s, server_hostname=sys.argv[1])
print(t.recv(256).decode().strip())
'
client() { ip netns exec dsd-c timeout 30 python3 -I -c "$CLIENT" "$1" 2>&1 | tail -n 1; }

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

threads_of() { find "/proc/$1/task" -mindepth 1 -maxdepth 1 2>/dev/null | wc -l | tr -d ' '; }
named_of() { cat "/proc/$1"/task/*/comm 2>/dev/null | grep -c "^$2\$"; }
workers_in() {
    t="$(sed -n 's/.*threads \([0-9][0-9]*\) of [0-9][0-9]* requested.*/\1/p' "$1" | head -n 1)"
    k="$(sed -n 's/.*kernel TCP workers: \([0-9][0-9]*\).*/\1/p' "$1" | head -n 1)"
    echo "$((${t:-0} + ${k:-1} - 1))"
}

case_option_refused_without_desync_and_zero() {
    ip netns exec dsd-r "$BIN" --desync-fallback-mark $DFB -d dsd9 x.txt >"$tmp/o1" 2>&1
    check "option_refused_without_desync_and_zero: no --desync exits 2" 2 "$?"
    check "option_refused_without_desync_and_zero: no --desync names the reason" 1 \
        "$(grep -c -- '--desync-fallback-mark needs --desync' "$tmp/o1")"
    ip netns exec dsd-r "$BIN" --desync --desync-fallback-mark 0 -d dsd9 >"$tmp/o2" 2>&1
    check "option_refused_without_desync_and_zero: a zero mark exits 2" 2 "$?"
    check "option_refused_without_desync_and_zero: a zero mark names the reason" 1 \
        "$(grep -c -- '--desync-fallback-mark must not be 0' "$tmp/o2")"
    for v in 0x100000000 4294967296 0xzz 12abc -4294967295 " 5" "+5" ""; do
        ip netns exec dsd-r timeout 5 "$BIN" --desync --desync-fallback-mark "$v" -d dsd9 >"$tmp/o3" 2>&1
        check "option_refused_without_desync_and_zero: [$v] exits 2" 2 "$?"
        check "option_refused_without_desync_and_zero: [$v] is a bad value" 1 \
            "$(grep -c -- "bad option value: $v\$" "$tmp/o3")"
    done
    start_tun "$tmp/opt.bin" 4660 --desync-fallback-mark $DFB
    check "option_refused_without_desync_and_zero: a nonzero hex mark with --desync starts" \
        '{"type":"ready","proto":1,"version":"'"$("$BIN" -V | sed 's/^tunvless //')"'","dev":"dsd0","tcpPort":3600,"tcpPort6":0}' "$(grep '"ready"' "$EV" | head -n 1)"
    stop_tun
    start_tun "$tmp/opt.bin" 4660 --desync-fallback-mark 11206656
    check "option_refused_without_desync_and_zero: a nonzero decimal mark with --desync starts" \
        '{"type":"ready","proto":1,"version":"'"$("$BIN" -V | sed 's/^tunvless //')"'","dev":"dsd0","tcpPort":3600,"tcpPort6":0}' "$(grep '"ready"' "$EV" | head -n 1)"
    stop_tun
}

case_off_is_inert() {
    start_tun "$tmp/inert.bin" 4660
    wait_in "$LOG" " requested"
    sleep 1
    n="$(workers_in "$LOG")"
    plain="$(threads_of "$TP")"
    check "off_is_inert: plain runs its workers, the stop waiter, the resolver and the stdin thread" "$((${n:-0} + 3))" "$plain"
    check "off_is_inert: plain runs no dsylearn thread" 0 "$(named_of "$TP" dsylearn)"
    stop_tun
    start_tun "$tmp/inert.bin" 4660 --desync-fallback-mark $DFB
    wait_in "$LOG" " requested"
    sleep 1
    check "off_is_inert: the option adds the two learner threads and nothing else" "$((plain + 2))" "$(threads_of "$TP")"
    check "off_is_inert: the option names both learner threads" 2 "$(named_of "$TP" dsylearn)"
    stop_tun
}

case_plain_marks_unchanged() {
    rm -f "$tmp/marks.bin"
    "$PRE" "$tmp/marks.bin" dsd.test 6 || skip "preload marks"
    ip netns exec dsd-r iptables -t mangle -F OUTPUT
    ip netns exec dsd-r iptables -t mangle -A OUTPUT -d $SRV -p tcp --syn -m mark --mark 4660 -m comment --comment msyn \
        || skip "iptables mangle mark"
    ip netns exec dsd-r iptables -t mangle -A OUTPUT -d $SRV -p tcp ! --syn -m mark --mark 4660 -m comment --comment mdat
    ip netns exec dsd-r iptables -t mangle -A OUTPUT -d $SRV -p tcp --syn -m mark --mark 0 -m comment --comment usyn
    ip netns exec dsd-r iptables -t mangle -A OUTPUT -d $SRV -p tcp ! --syn -m mark --mark 0 -m comment --comment udat
    ip netns exec dsd-r iptables -t mangle -A OUTPUT -d $SRV -p tcp -m mark --mark $DFB -m comment --comment dfbany
    mcount() { ip netns exec dsd-r iptables -t mangle -L OUTPUT -nvx 2>/dev/null | awk -v c="$1" 'index($0, c){print $1; exit}'; }

    ip netns exec dsd-r iptables -t mangle -Z OUTPUT
    start_tun "$tmp/marks.bin" 4660
    start_peer dpi
    check "plain_marks_unchanged: the marked flow opens" OK \
        "$(ip netns exec dsd-c timeout 20 python3 -I -c "$CLIENT_DPI" 2>&1 | tail -n 1)"
    sleep 0.5
    stop_tun
    ms="$(mcount msyn)"; md="$(mcount mdat)"; us="$(mcount usyn)"
    check "plain_marks_unchanged: the real SYN carries the process mark" yes "$([ "${ms:-0}" -ge 1 ] && echo yes || echo no)"
    check "plain_marks_unchanged: the injected fakes carry the process mark" yes "$([ "${md:-0}" -ge 2 ] && echo yes || echo no)"
    check "plain_marks_unchanged: the marked flow sends nothing unmarked" 0 "${us:-x}"
    check "plain_marks_unchanged: the marked flow sends nothing with the fallback mark" 0 "$(mcount dfbany)"

    ip netns exec dsd-r iptables -t mangle -Z OUTPUT
    start_tun "$tmp/marks.bin" 0
    start_peer dpi
    check "plain_marks_unchanged: the unmarked flow opens" OK \
        "$(ip netns exec dsd-c timeout 20 python3 -I -c "$CLIENT_DPI" 2>&1 | tail -n 1)"
    sleep 0.5
    stop_tun
    us2="$(mcount usyn)"; ud2="$(mcount udat)"; ms2="$(mcount msyn)"
    check "plain_marks_unchanged: the default flow leaves its SYN unmarked" yes "$([ "${us2:-0}" -ge 1 ] && echo yes || echo no)"
    check "plain_marks_unchanged: the default flow leaves its fakes unmarked" yes "$([ "${ud2:-0}" -ge 2 ] && echo yes || echo no)"
    check "plain_marks_unchanged: the default flow carries no process mark" 0 "${ms2:-x}"
    check "plain_marks_unchanged: the default flow sends nothing with the fallback mark" 0 "$(mcount dfbany)"
    ip netns exec dsd-r iptables -t mangle -F OUTPUT
}

case_stand_peer_modes() {
    start_peer srv "a.test=rst-all,b.test=silent-all,c.test=silent-first:1"
    check "stand_peer_modes: rst-all resets the WAN" ECONNRESET "$(direct 0 a.test)"
    check "stand_peer_modes: silent-all stays silent on the WAN" TIMEOUT "$(direct 0 b.test 2)"
    check "stand_peer_modes: silent-first:1 is silent once" TIMEOUT "$(direct 0 c.test 2)"
    check "stand_peer_modes: silent-first:1 answers the second" "srv:c.test from $WAN_SRC" "$(direct 0 c.test)"
    check "stand_peer_modes: a name without a rule is answered" "srv:d.test from $WAN_SRC" "$(direct 0 d.test)"
}

case_stand_fallback_route() {
    start_peer srv "a.test=rst-all,b.test=silent-all"
    check "stand_fallback_route: the dfb mark leaves by the fallback, exempt from rst-all" \
        "srv:a.test from $DFB_SRC" "$(direct $DFB a.test)"
    check "stand_fallback_route: the dfb mark leaves by the fallback, exempt from silent-all" \
        "srv:b.test from $DFB_SRC" "$(direct $DFB b.test)"
    check "stand_fallback_route: the uplink mark on a ruled name is reset by the WAN peer" ECONNRESET "$(direct 4660 a.test)"
    check "stand_fallback_route: the uplink mark leaves by the WAN" "srv:d.test from $WAN_SRC" "$(direct 4660 d.test)"
}

case_wan_flow_names_the_wan_source() {
    start_tun "$tmp/wan.bin" 4660
    start_peer srv
    check "wan_flow_names_the_wan_source: a plain desync flow reaches the peer from the WAN" \
        "srv:dsd.test from $WAN_SRC" "$(client dsd.test)"
    stop_tun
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
    printf '%s\n%s\n\n' "${2:-pinall}" "$1" >&7
    i=0
    while [ $i -lt 30 ] && [ "$(grep -c '"type":"pins"' "$EV" 2>/dev/null)" -le "$before" ]; do
        sleep 0.2
        i=$((i + 1))
    done
}

case_fallback_verb_reaches_the_dialer() {
    start_tun "$tmp/verb.bin" 4660 --desync-fallback-mark $DFB
    start_peer srv
    printf 'fallback up\nfallback up\n' >&7
    push_map "198.18.0.6 $SRV"
    check "fallback_verb_reaches_the_dialer: after up a new name goes by the fallback" "srv:verb1.test from $DFB_SRC" \
        "$(client verb1.test)"
    printf 'fallback down\n' >&7
    push_map "198.18.0.7 $SRV"
    check "fallback_verb_reaches_the_dialer: after down a new name goes by the WAN" "srv:verb2.test from $WAN_SRC" \
        "$(client verb2.test)"
    stop_tun
    start_tun "$tmp/verb.bin" 4660
    start_peer srv
    printf 'fallback up\n' >&7
    push_map "198.18.0.6 $SRV"
    check "fallback_verb_reaches_the_dialer: without the option the verb is ignored" "srv:verb3.test from $WAN_SRC" \
        "$(client verb3.test)"
    check "fallback_verb_reaches_the_dialer: without the option the verb is still known" 0 \
        "$(grep -c 'unknown command' "$LOG")"
    stop_tun
}

DUMP() { python3 -I "$HERE/dsymemdump.py" "$@" 2>/dev/null; }
dsy_of() { grep -F '"type":"dsy","key":"'"$1"'"' "$EV" 2>/dev/null; }
dsy_last() { dsy_of "$1" | tail -n 1 | sed 's/,"at":[0-9]*,"seen":[0-9]*//; s/,"keys":[0-9]*}$//; s/^{"type":"dsy","key":"[^"]*",//'; }
above_host() {
    python3 -I -c 'import sys; sys.path.insert(0, sys.argv[1]); import dsymemdump as d; v, e, t = d.parse(sys.argv[2]); print(sum(n for k, sl in e if not k.startswith("host:") for s, n, w in sl.values()))' \
        "$HERE" "$1"
}
fallback_down() {
    printf 'fallback down\n' >&7
    push_map "198.18.0.6 $SRV"
}
accepts() { grep -c '^ACCEPT' "$tmp/peer.out" 2>/dev/null; }

case_fallback_down_resetting_dpi_is_plain_desync() {
    rm -f "$tmp/rd1.bin"
    start_tun "$tmp/rd1.bin" 4660 --desync-fallback-mark $DFB
    fallback_down
    start_peer dpi
    check "fallback_down_resetting_dpi_is_plain_desync: the cold flow opens after a replay" OK \
        "$(ip netns exec dsd-c timeout 20 python3 -I -c "$CLIENT_DPI" 2>&1 | tail -n 1)"
    sleep 0.5
    check "fallback_down_resetting_dpi_is_plain_desync: the cold flow makes a second WAN connection" yes \
        "$([ "$(accepts)" -ge 2 ] && echo yes || echo no)"
    stop_tun
    check "fallback_down_resetting_dpi_is_plain_desync: the cold flow records the pass-through loss and one win" "1 2" \
        "$(DUMP "$tmp/rd1.bin" dsd.test sum)"
    rm -f "$tmp/rd2.bin"
    "$PRE" "$tmp/rd2.bin" dsd.test 6 || skip "preload rd2"
    start_tun "$tmp/rd2.bin" 4660 --desync-fallback-mark $DFB
    fallback_down
    start_peer dpi
    check "fallback_down_resetting_dpi_is_plain_desync: the ranked flow opens" OK \
        "$(ip netns exec dsd-c timeout 20 python3 -I -c "$CLIENT_DPI" 2>&1 | tail -n 1)"
    sleep 0.5
    check "fallback_down_resetting_dpi_is_plain_desync: the ranked flow makes exactly one WAN connection" 1 "$(accepts)"
    stop_tun
    check "fallback_down_resetting_dpi_is_plain_desync: one win on the ranked profile" "6 2 2" \
        "$(DUMP "$tmp/rd2.bin" dsd.test win)"
}

TIMED='
import socket, ssl, sys, time
ctx = ssl.create_default_context()
ctx.check_hostname = False
ctx.verify_mode = ssl.CERT_NONE
s = socket.create_connection((sys.argv[1], 443), 5)
s.settimeout(40)
t0 = time.monotonic()
try:
    time.sleep(float((sys.argv + ["0"])[3]))
    ctx.wrap_socket(s, server_hostname=sys.argv[2])
    print("OPEN %.3f" % (time.monotonic() - t0))
except ConnectionResetError:
    print("RESET %.3f" % (time.monotonic() - t0))
except socket.timeout:
    print("TIMEOUT %.3f" % (time.monotonic() - t0))
except Exception as e:
    print("OTHER %s %.3f" % (type(e).__name__, time.monotonic() - t0))
'
timed() { ip netns exec dsd-c timeout 45 python3 -I -c "$TIMED" "$@" 2>&1 | tail -n 1; }
in_window() {
    python3 -I -c 'import sys; a, lo, hi = sys.argv[1].split(), float(sys.argv[3]), float(sys.argv[4]); print("yes" if len(a) == 2 and a[0] == sys.argv[2] and lo <= float(a[1]) <= hi else "no (%s)" % sys.argv[1])' \
        "$1" "$2" "$3" "$4"
}

case_fallback_down_race_gets_three_silent_trials() {
    rm -f "$tmp/race.bin"
    start_tun "$tmp/race.bin" 4660 --desync-fallback-mark $DFB
    fallback_down
    start_peer srv "quiet.test=silent-all"
    r="$(timed 198.18.0.5 quiet.test)"
    sleep 0.5
    check "fallback_down_race_gets_three_silent_trials: the client is reset between 15.0 and 15.6 s" yes \
        "$(in_window "$r" RESET 15.0 15.6)"
    check "fallback_down_race_gets_three_silent_trials: three WAN connections" 3 "$(accepts)"
    check "fallback_down_race_gets_three_silent_trials: all three from the WAN" 3 \
        "$(grep -c "^NAME quiet.test from $WAN_SRC silent\$" "$tmp/peer.out")"
    stop_tun
}

POST='
import socket, struct, sys, time
host, port, name = sys.argv[1], int(sys.argv[2]), sys.argv[3].encode()
sn = b"\x00" + struct.pack(">H", len(name)) + name
ext = b"\x00\x00" + struct.pack(">H", len(sn) + 2) + struct.pack(">H", len(sn)) + sn
body = b"\x03\x03" + bytes(range(32)) + b"\x00" + b"\x00\x02\x13\x01" + b"\x01\x00" + struct.pack(">H", len(ext)) + ext
hs = b"\x01" + struct.pack(">I", len(body))[1:] + body
hello = b"\x16\x03\x01" + struct.pack(">H", len(hs)) + hs
tail = bytes((i * 7 + 3) % 251 for i in range(6000))
s = socket.create_connection((host, port), 10)
s.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
s.settimeout(10)
s.sendall(hello[:20])
time.sleep(0.15)
s.sendall(hello[20:])
for i in range(0, len(tail), 1500):
    s.sendall(tail[i:i + 1500])
    time.sleep(0.02)
want = hello + tail
got = b""
try:
    while len(got) < len(want):
        d = s.recv(65536)
        if not d:
            break
        got += d
    time.sleep(0.3)
    s.setblocking(False)
    try:
        extra = s.recv(65536)
    except BlockingIOError:
        extra = b""
except Exception as e:
    print("ERR %s %d" % (type(e).__name__, len(got)))
    sys.exit(0)
print("OK" if got == want and not extra else "BAD %d %d" % (len(got), len(extra)))
'

case_deferred_post_hello_bytes_arrive_once_in_order() {
    rm -f "$tmp/post.bin"
    start_tun "$tmp/post.bin" 4660 --desync-fallback-mark $DFB
    fallback_down
    start_peer plain
    check "deferred_post_hello_bytes_arrive_once_in_order: redirected port 443" OK \
        "$(ip netns exec dsd-c timeout 20 python3 -I -c "$POST" 198.18.0.5 443 post.test 2>&1 | tail -n 1)"
    check "deferred_post_hello_bytes_arrive_once_in_order: one WAN connection on 443" 1 "$(accepts)"
    ip netns exec dsd-c ip route replace $SRV/32 via 10.77.0.2
    ip netns exec dsd-r sysctl -qw net.ipv4.conf.dsd0.rp_filter=0
    ip netns exec dsd-r ip rule add iif vr1 to $SRV lookup 100 priority 100
    ip netns exec dsd-r ip route replace $SRV/32 dev dsd0 table 100
    rm -f "$tmp/p2.out"
    ip netns exec dsd-s python3 -I "$HERE/desync-dpi-peer.py" $SRV 8443 "$tmp/c.pem" "$tmp/k.pem" plain \
        >"$tmp/p2.out" 2>/dev/null &
    P2=$!
    wait_in "$tmp/p2.out" READY
    rx0="$(ip netns exec dsd-r cat /sys/class/net/dsd0/statistics/rx_packets)"
    check "deferred_post_hello_bytes_arrive_once_in_order: TUN port 8443" OK \
        "$(ip netns exec dsd-c timeout 20 python3 -I -c "$POST" $SRV 8443 post.test 2>&1 | tail -n 1)"
    rx1="$(ip netns exec dsd-r cat /sys/class/net/dsd0/statistics/rx_packets)"
    check "deferred_post_hello_bytes_arrive_once_in_order: the 8443 flow entered the TUN device" yes \
        "$([ $((rx1 - rx0)) -ge 5 ] && echo yes || echo no)"
    check "deferred_post_hello_bytes_arrive_once_in_order: one WAN connection on 8443" 1 \
        "$(grep -c '^ACCEPT' "$tmp/p2.out")"
    reap "$P2"
    P2=""
    ip netns exec dsd-r ip rule del iif vr1 to $SRV lookup 100 priority 100
    ip netns exec dsd-r ip route flush table 100
    ip netns exec dsd-c ip route del $SRV/32 via 10.77.0.2
    stop_tun
    check "deferred_post_hello_bytes_arrive_once_in_order: both flows won with strategy 0" "0 2 2" \
        "$(DUMP "$tmp/post.bin" post.test win)"
}

RAWECHO='
import socket, struct, sys
kind = sys.argv[1]
if kind == "nontls":
    msg = b"GET / HTTP/1.1\r\nHost: x.test\r\n\r\n"
elif kind == "nosni":
    body = b"\x03\x03" + b"\x00" * 32 + b"\x00" + b"\x00\x02\x00\x2f" + b"\x01\x00" + b"\x00\x00"
    hs = b"\x01" + struct.pack(">I", len(body))[1:] + body
    msg = b"\x16\x03\x01" + struct.pack(">H", len(hs)) + hs
else:
    name = b"big.test"
    sn = b"\x00" + struct.pack(">H", len(name)) + name
    ext = b"\x00\x00" + struct.pack(">H", len(sn) + 2) + struct.pack(">H", len(sn)) + sn
    ext += b"\x00\x15" + struct.pack(">H", 9000) + b"\x00" * 9000
    body = b"\x03\x03" + bytes(range(32)) + b"\x00" + b"\x00\x02\x13\x01" + b"\x01\x00" + struct.pack(">H", len(ext)) + ext
    hs = b"\x01" + struct.pack(">I", len(body))[1:] + body
    msg = b"\x16\x03\x01" + struct.pack(">H", len(hs)) + hs
s = socket.create_connection(("198.18.0.5", 443), 10)
s.settimeout(10)
s.sendall(msg)
got = b""
try:
    while len(got) < len(msg):
        d = s.recv(65536)
        if not d:
            break
        got += d
except Exception as e:
    print("ERR %s %d" % (type(e).__name__, len(got)))
    sys.exit(0)
print("OK" if got == msg else "BAD %d of %d" % (len(got), len(msg)))
'

STALLED='
import socket, time
s = socket.create_connection(("198.18.0.5", 443), 10)
s.settimeout(15)
t0 = time.monotonic()
s.sendall(b"\x16\x03\x01\x02\x00")
try:
    d = s.recv(64)
    print("%s %.3f" % ("ECHO" if d == b"\x16\x03\x01\x02\x00" else "BAD", time.monotonic() - t0))
except Exception as e:
    print("%s %.3f" % (type(e).__name__, time.monotonic() - t0))
'

case_unnamed_flows_with_fallback_pass_on_the_wan() {
    rm -f "$tmp/un.bin"
    ip netns exec dsd-s iptables -A INPUT -s $DFB_SRC -p tcp --dport 443 -m comment --comment viadfb \
        || skip "iptables counter"
    ip netns exec dsd-s iptables -A INPUT -s $WAN_SRC -p tcp --dport 443 --syn -m comment --comment viawan
    start_tun "$tmp/un.bin" 4660 --desync-fallback-mark $DFB
    fallback_down
    start_peer plain
    for k in nontls nosni bighello; do
        check "unnamed_flows_with_fallback_pass_on_the_wan: $k reaches the server verbatim" OK \
            "$(ip netns exec dsd-c timeout 20 python3 -I -c "$RAWECHO" $k 2>&1 | tail -n 1)"
    done
    r="$(ip netns exec dsd-c timeout 20 python3 -I -c "$STALLED" 2>&1 | tail -n 1)"
    check "unnamed_flows_with_fallback_pass_on_the_wan: a stalled partial hello is dialed at the 10 s hold timeout" yes \
        "$(in_window "$r" ECHO 9.9 11.1)"
    printf 'fallback up\n' >&7
    push_map "198.18.0.7 $SRV"
    for k in nontls nosni bighello; do
        check "unnamed_flows_with_fallback_pass_on_the_wan: $k with the fallback up reaches the server verbatim" OK \
            "$(ip netns exec dsd-c timeout 20 python3 -I -c "$RAWECHO" $k 2>&1 | tail -n 1)"
    done
    stop_tun
    cnt() { ip netns exec dsd-s iptables -L INPUT -nvx 2>/dev/null | awk -v c="$1" 'index($0, c){print $1; exit}'; }
    check "unnamed_flows_with_fallback_pass_on_the_wan: seven WAN connections" 7 "$(cnt viawan)"
    check "unnamed_flows_with_fallback_pass_on_the_wan: nothing by the fallback" 0 "$(cnt viadfb)"
    check "unnamed_flows_with_fallback_pass_on_the_wan: nothing played or recorded" 0 \
        "$(grep -c 'strategy [a-z0-9:_-]* \(win\|loss\)' "$LOG")"
    ip netns exec dsd-s iptables -F INPUT
}

GREETED='
import socket, time
s = socket.create_connection(("198.18.0.5", 443), 10)
s.settimeout(5)
t0 = time.monotonic()
try:
    d = s.recv(64)
    print("%s %.3f" % ("BANNER" if d.startswith(b"HELLO") else "BAD", time.monotonic() - t0))
except Exception as e:
    print("%s %.3f" % (type(e).__name__, time.monotonic() - t0))
'

case_server_first_with_fallback_opens_within_1s() {
    rm -f "$tmp/sf.bin"
    start_tun "$tmp/sf.bin" 4660 --desync-fallback-mark $DFB
    fallback_down
    start_peer greet
    r="$(ip netns exec dsd-c timeout 20 python3 -I -c "$GREETED" 2>&1 | tail -n 1)"
    check "server_first_with_fallback_opens_within_1s: the banner comes after the 500 ms wait, within 1 s" yes \
        "$(in_window "$r" BANNER 0.5 0.999)"
    check "server_first_with_fallback_opens_within_1s: one WAN connection" 1 "$(accepts)"
    stop_tun
}

case_wan_connect_failure_under_deferred_dial_is_recorded_on_the_host() {
    rm -f "$tmp/dead.bin"
    ip netns exec dsd-s ip addr add 10.78.0.3/24 dev vs 2>/dev/null
    ip netns exec dsd-s iptables -A INPUT -d 10.78.0.3 -p tcp --syn -j DROP || skip "iptables drop"
    start_tun "$tmp/dead.bin" 4660 --desync-fallback-mark $DFB
    fallback_down
    push_map "198.18.0.8 10.78.0.3"
    r="$(timed 198.18.0.8 www.Dead.Example)"
    check "wan_connect_failure_under_deferred_dial_is_recorded_on_the_host: the client is reset after the connect wait" yes \
        "$(in_window "$r" RESET 7.0 12.0)"
    i=0
    while [ $i -lt 20 ] && [ -z "$(dsy_of www.dead.example)" ]; do sleep 0.2; i=$((i + 1)); done
    ms="$(sed -n 's/^tunvless\[debug\]: desync www\.dead\.example: strategy none loss (timeout) in \([0-9]*\) ms$/\1/p' "$LOG" | tail -n 1)"
    check "wan_connect_failure_under_deferred_dial_is_recorded_on_the_host: strategy none loss (timeout) after the connect wait" yes \
        "$([ -n "$ms" ] && [ "$ms" -ge 7000 ] && echo yes || echo "no ($ms)")"
    check "wan_connect_failure_under_deferred_dial_is_recorded_on_the_host: logged once, not as a retry dial" "1 0" \
        "$(grep -c 'desync www\.dead\.example: strategy none loss (timeout)' "$LOG") $(grep -c ': dial failed (' "$LOG")"
    check "wan_connect_failure_under_deferred_dial_is_recorded_on_the_host: the card lists the host, wins 0, losses 1" \
        '"id":"none","wins":0,"losses":1' "$(dsy_last www.dead.example)"
    check "wan_connect_failure_under_deferred_dial_is_recorded_on_the_host: no parent entry" 0 \
        "$(dsy_of dead.example | grep -c .)"
    stop_tun
    check "wan_connect_failure_under_deferred_dial_is_recorded_on_the_host: the loss is saved on the host" "0 1" \
        "$(DUMP "$tmp/dead.bin" www.dead.example sum)"
    rm -f "$tmp/dead2.bin"
    "$PRE" "$tmp/dead2.bin" www.won.example 6 || skip "preload dead2"
    before="$(above_host "$tmp/dead2.bin")"
    start_tun "$tmp/dead2.bin" 4660 --desync-fallback-mark $DFB
    fallback_down
    push_map "198.18.0.8 10.78.0.3"
    r="$(timed 198.18.0.8 www.won.example)"
    check "wan_connect_failure_under_deferred_dial_is_recorded_on_the_host: a host that won before is reset after the connect wait" yes \
        "$(in_window "$r" RESET 7.0 12.0)"
    stop_tun
    check "wan_connect_failure_under_deferred_dial_is_recorded_on_the_host: a host that won before gets the loss on id 0" "1 2" \
        "$(DUMP "$tmp/dead2.bin" www.won.example sum)"
    check "wan_connect_failure_under_deferred_dial_is_recorded_on_the_host: the levels above the host are left as they were" \
        "2 2" "$before $(above_host "$tmp/dead2.bin")"
    ip netns exec dsd-s iptables -F INPUT
    ip netns exec dsd-s ip addr del 10.78.0.3/24 dev vs 2>/dev/null
}

LATE_DPI='
import socket, ssl, sys, time
ctx = ssl.create_default_context()
ctx.check_hostname = False
ctx.verify_mode = ssl.CERT_NONE
s = socket.create_connection((sys.argv[1], 443), 10)
time.sleep(float(sys.argv[3]))
s.settimeout(20)
try:
    t = ctx.wrap_socket(s, server_hostname=sys.argv[2])
    t.sendall(b"ping")
    got = t.recv(16)
    print("OK" if got == b"ping" else "BAD %r" % got)
except Exception as e:
    print("ERR %s" % type(e).__name__)
'

case_late_hello_with_fallback_down_is_raced() {
    rm -f "$tmp/late.bin"
    start_tun "$tmp/late.bin" 4660 --desync-fallback-mark $DFB
    fallback_down
    start_peer dpi
    check "late_hello_with_fallback_down_is_raced: a hello 700 ms after the handshake opens after a replay" OK \
        "$(ip netns exec dsd-c timeout 30 python3 -I -c "$LATE_DPI" 198.18.0.5 dsd.test 0.7 2>&1 | tail -n 1)"
    sleep 0.5
    check "late_hello_with_fallback_down_is_raced: a second WAN connection" yes \
        "$([ "$(accepts)" -ge 2 ] && echo yes || echo no)"
    stop_tun
    check "late_hello_with_fallback_down_is_raced: the pass-through loss and one win are recorded" "1 2" \
        "$(DUMP "$tmp/late.bin" dsd.test sum)"
}

FIN_FIRST='
import socket, time
s = socket.create_connection(("198.18.0.5", 443), 10)
s.shutdown(socket.SHUT_WR)
s.settimeout(12)
try:
    print("EOF" if s.recv(64) == b"" else "DATA")
except ConnectionResetError:
    print("RESET")
except Exception as e:
    print("ERR %s" % type(e).__name__)
'

case_client_fin_before_data_dials_nothing() {
    rm -f "$tmp/fin.bin"
    start_tun "$tmp/fin.bin" 4660 --desync-fallback-mark $DFB
    fallback_down
    start_peer plain
    r="$(ip netns exec dsd-c timeout 20 python3 -I -c "$FIN_FIRST" 2>&1 | tail -n 1)"
    check "client_fin_before_data_dials_nothing: the client is closed, not answered" yes \
        "$(case "$r" in EOF | RESET) echo yes ;; *) echo "no ($r)" ;; esac)"
    sleep 1
    check "client_fin_before_data_dials_nothing: no WAN connection" 0 "$(accepts)"
    stop_tun
}

case_late_hello_dial_failure_counts_its_own_dial() {
    rm -f "$tmp/lated.bin"
    ip netns exec dsd-s ip addr add 10.78.0.3/24 dev vs 2>/dev/null
    ip netns exec dsd-s iptables -A INPUT -d 10.78.0.3 -p tcp --syn -j REJECT --reject-with tcp-reset || skip "iptables reject"
    mv="$(ip netns exec dsd-s cat /sys/class/net/vs/address)"
    mr="$(ip netns exec dsd-r cat /sys/class/net/vr2/address)"
    ip netns exec dsd-r ip neigh replace 10.78.0.3 lladdr "$mv" dev vr2 nud permanent
    n1=$?
    ip netns exec dsd-s ip neigh replace $WAN_SRC lladdr "$mr" dev vs nud permanent
    n2=$?
    check "late_hello_dial_failure_counts_its_own_dial: both WAN neighbours are pinned" "0 0" "$n1 $n2"
    ip netns exec dsd-r tc qdisc add dev vr2 root netem delay 3000ms || skip "netem"
    start_tun "$tmp/lated.bin" 4660 --desync-fallback-mark $DFB
    fallback_down
    push_map "198.18.0.8 10.78.0.3"
    ip netns exec dsd-c timeout 30 python3 -I -c "$LATE_DPI" 198.18.0.8 late.example 0.7 >/dev/null 2>&1
    i=0
    while [ $i -lt 20 ] && ! grep -q 'desync late\.example: strategy none loss' "$LOG"; do sleep 0.2; i=$((i + 1)); done
    ms="$(sed -n 's/^tunvless\[debug\]: desync late\.example: strategy none loss (connect) in \([0-9]*\) ms$/\1/p' "$LOG" | tail -n 1)"
    check "late_hello_dial_failure_counts_its_own_dial: the loss counts the 3 s dial, not the 700 ms wait before it" yes \
        "$([ -n "$ms" ] && [ "$ms" -ge 3000 ] && [ "$ms" -le 3050 ] && echo yes || echo "no ($ms)")"
    stop_tun
    ip netns exec dsd-r tc qdisc del dev vr2 root
    ip netns exec dsd-r ip neigh del 10.78.0.3 dev vr2
    ip netns exec dsd-s ip neigh del $WAN_SRC dev vs
    ip netns exec dsd-s iptables -F INPUT
    ip netns exec dsd-s ip addr del 10.78.0.3/24 dev vs 2>/dev/null
}

REPLY='
import socket, ssl, sys, time
host, port, name, delay = sys.argv[1], int(sys.argv[2]), sys.argv[3], float(sys.argv[4])
ctx = ssl.create_default_context()
ctx.check_hostname = False
ctx.verify_mode = ssl.CERT_NONE
s = socket.create_connection((host, port), 10)
time.sleep(delay)
s.settimeout(40)
t0 = time.monotonic()
try:
    t = ctx.wrap_socket(s, server_hostname=name)
    line = t.recv(256).decode().strip()
    print("%.3f %s" % (time.monotonic() - t0, line))
except ConnectionResetError:
    print("%.3f RESET" % (time.monotonic() - t0))
except socket.timeout:
    print("%.3f TIMEOUT" % (time.monotonic() - t0))
except Exception as e:
    print("%.3f OTHER %s" % (time.monotonic() - t0, type(e).__name__))
'
reply() { ip netns exec dsd-c timeout 45 python3 -I -c "$REPLY" "$1" "$2" "$3" "${4:-0}" 2>&1 | tail -n 1; }
reply_is() {
    python3 -I -c '
import sys
r, want, lo, hi = sys.argv[1], sys.argv[2], float(sys.argv[3]), float(sys.argv[4])
a = r.split(" ", 1)
try:
    t = float(a[0])
except ValueError:
    t = -1.0
print("yes" if len(a) == 2 and a[1] == want and lo <= t <= hi else "no (%s)" % r)
' "$1" "$2" "$3" "$4"
}
syn_counters() {
    ip netns exec dsd-s iptables -F INPUT
    ip netns exec dsd-s iptables -A INPUT -s $WAN_SRC -p tcp --syn -m comment --comment wansyn || skip "iptables counter"
    ip netns exec dsd-s iptables -A INPUT -s $DFB_SRC -p tcp --syn -m comment --comment dfbsyn
}
scount() { ip netns exec dsd-s iptables -L INPUT -nvx 2>/dev/null | awk -v c="$1" 'index($0, c){print $1; exit}'; }
fb_silent() { ip netns exec dsd-s iptables -A INPUT -s $DFB_SRC -p tcp ! --syn -j DROP; }
fb_refuse() { ip netns exec dsd-s iptables -A INPUT -s $DFB_SRC -p tcp --syn -j REJECT --reject-with tcp-reset; }
fb_reset() {
    ip netns exec dsd-s iptables -A INPUT -s $DFB_SRC -p tcp ! --syn -m length --length 100:65535 \
        -j REJECT --reject-with tcp-reset
}
fallback_up() {
    printf 'fallback up\n' >&7
    push_map "198.18.0.7 $SRV"
}
strategies_of() { sed -n "s/^tunvless\[debug\]: desync $1: strategy \([a-z0-9:_-]* [a-z]* ([a-z-]*)\) in [0-9]* ms\$/\1/p" "$LOG"; }
learner_of() { sed -n "s/^tunvless\[debug\]: desync $1: learner strategy \([a-z0-9:_-]* [a-z]* ([a-z-]*)\) in [0-9]* ms\$/\1/p" "$LOG"; }
oneline() { tr '\n' ' ' | sed 's/ $//'; }
wait_for() {
    i=0
    while [ $i -lt $(($3 * 5)) ] && ! grep -q "$2" "$1" 2>/dev/null; do sleep 0.2; i=$((i + 1)); done
}
wait_lines() {
    i=0
    while [ $i -lt $(($3 * 5)) ] && [ "$(learner_of "$1" | wc -l)" -lt "$2" ]; do sleep 0.2; i=$((i + 1)); done
}
tun_path_on() {
    ip netns exec dsd-c ip route replace $SRV/32 via 10.77.0.2
    ip netns exec dsd-r sysctl -qw net.ipv4.conf.dsd0.rp_filter=0
    ip netns exec dsd-r ip rule add iif vr1 to $SRV lookup 100 priority 100
    ip netns exec dsd-r ip route replace $SRV/32 dev dsd0 table 100
    rm -f "$tmp/p2.out"
    ip netns exec dsd-s env DSY_EXEMPT="$DFB_SRC" \
        python3 -I "$HERE/desync-dpi-peer.py" $SRV 8443 "$tmp/c.pem" "$tmp/k.pem" srv >"$tmp/p2.out" 2>/dev/null &
    P2=$!
    wait_in "$tmp/p2.out" READY
}
tun_path_off() {
    reap "$P2"
    P2=""
    ip netns exec dsd-r ip rule del iif vr1 to $SRV lookup 100 priority 100
    ip netns exec dsd-r ip route flush table 100
    ip netns exec dsd-c ip route del $SRV/32 via 10.77.0.2
}

case_unlearned_name_goes_by_the_fallback() {
    rm -f "$tmp/ul.bin"
    syn_counters
    start_tun "$tmp/ul.bin" 4660 --desync-fallback-mark $DFB
    fallback_up
    start_peer srv
    check "unlearned_name_goes_by_the_fallback: the reply comes by the fallback" "srv:fresh.test from $DFB_SRC" \
        "$(client fresh.test)"
    wait_lines 'fresh\.test' 1 5
    stop_tun
    check "unlearned_name_goes_by_the_fallback: the only WAN SYN is the learner's plain dial" "1 none win (ok)" \
        "$(scount wansyn) $(learner_of 'fresh\.test' | oneline)"
    check "unlearned_name_goes_by_the_fallback: one fallback SYN" 1 "$(scount dfbsyn)"
    check "unlearned_name_goes_by_the_fallback: only the learner's win is recorded" "1 1" "$(DUMP "$tmp/ul.bin" fresh.test sum)"
    check "unlearned_name_goes_by_the_fallback: no live strategy played" 0 "$(strategies_of 'fresh\.test' | wc -l)"
    ip netns exec dsd-s iptables -F INPUT
}

case_dfb_socket_carries_only_the_dfb_mark() {
    rm -f "$tmp/dm.bin"
    ip netns exec dsd-r iptables -t mangle -F OUTPUT
    ip netns exec dsd-r iptables -t mangle -A OUTPUT -d $SRV -p tcp --syn -m mark --mark $DFB -m comment --comment dfbsyn \
        || skip "iptables mangle mark"
    ip netns exec dsd-r iptables -t mangle -A OUTPUT -d $SRV -p tcp --syn -m mark --mark 4660 -m comment --comment upsyn
    mcount() { ip netns exec dsd-r iptables -t mangle -L OUTPUT -nvx 2>/dev/null | awk -v c="$1" 'index($0, c){print $1; exit}'; }
    start_tun "$tmp/dm.bin" 4660 -b vr2 --desync-fallback-mark $DFB
    fallback_up
    start_peer srv
    check "dfb_socket_carries_only_the_dfb_mark: the flow leaves by the fallback, not bound to the uplink device" \
        "srv:mark.test from $DFB_SRC" "$(client mark.test)"
    wait_lines 'mark\.test' 1 5
    stop_tun
    check "dfb_socket_carries_only_the_dfb_mark: the fallback SYN carries the dfb mark" 1 "$(mcount dfbsyn)"
    check "dfb_socket_carries_only_the_dfb_mark: the one uplink-marked SYN is the learner's one dial" "1 1" \
        "$(mcount upsyn) $(learner_of 'mark\.test' | wc -l)"
    ip netns exec dsd-r iptables -t mangle -F OUTPUT
}

case_silent_fallback_returns_to_the_race_on_one_connection() {
    rm -f "$tmp/sf1.bin"
    syn_counters
    fb_silent
    start_tun "$tmp/sf1.bin" 4660 --desync-fallback-mark $DFB
    fallback_up
    start_peer srv
    check "silent_fallback_returns_to_the_race_on_one_connection: port 443 replies from the WAN after the 5 s trial" yes \
        "$(reply_is "$(reply 198.18.0.5 443 hush.test)" "srv:hush.test from $WAN_SRC" 5.0 5.3)"
    tun_path_on
    check "silent_fallback_returns_to_the_race_on_one_connection: port 8443 replies from the WAN after the 5 s trial" yes \
        "$(reply_is "$(reply $SRV 8443 hush2.test)" "srv:hush2.test from $WAN_SRC" 5.0 5.3)"
    tun_path_off
    stop_tun
    check "silent_fallback_returns_to_the_race_on_one_connection: one fallback SYN per flow" 2 "$(scount dfbsyn)"
    check "silent_fallback_returns_to_the_race_on_one_connection: one WAN SYN per flow and one per learner sweep" 4 \
        "$(scount wansyn)"
    ip netns exec dsd-s iptables -F INPUT
}

case_refused_fallback_returns_to_the_race() {
    rm -f "$tmp/rf.bin"
    syn_counters
    fb_refuse
    start_tun "$tmp/rf.bin" 4660 --desync-fallback-mark $DFB
    fallback_up
    start_peer srv
    check "refused_fallback_returns_to_the_race: the reply comes from the WAN within 1 s" yes \
        "$(reply_is "$(reply 198.18.0.5 443 refuse.test)" "srv:refuse.test from $WAN_SRC" 0 1.0)"
    wait_lines 'refuse\.test' 1 5
    stop_tun
    check "refused_fallback_returns_to_the_race: the fallback was tried" 1 "$(scount dfbsyn)"
    check "refused_fallback_returns_to_the_race: one WAN SYN and the learner's" 2 "$(scount wansyn)"
    ip netns exec dsd-s iptables -F INPUT
}

case_reset_fallback_returns_to_the_race() {
    rm -f "$tmp/rs.bin"
    syn_counters
    fb_reset
    start_tun "$tmp/rs.bin" 4660 --desync-fallback-mark $DFB
    fallback_up
    start_peer srv
    check "reset_fallback_returns_to_the_race: the reply comes from the WAN within 1 s" yes \
        "$(reply_is "$(reply 198.18.0.5 443 reset.test)" "srv:reset.test from $WAN_SRC" 0 1.0)"
    wait_lines 'reset\.test' 1 5
    stop_tun
    check "reset_fallback_returns_to_the_race: the fallback was tried" 1 "$(scount dfbsyn)"
    check "reset_fallback_returns_to_the_race: one WAN SYN and the learner's" 2 "$(scount wansyn)"
    ip netns exec dsd-s iptables -F INPUT
}

case_budget_across_paths() {
    rm -f "$tmp/bud.bin"
    syn_counters
    fb_silent
    start_tun "$tmp/bud.bin" 4660 --desync-fallback-mark $DFB
    fallback_up
    DSY_PROBE=answer
    start_peer srv "budget.test=silent-first:2"
    DSY_PROBE=""
    check "budget_across_paths: one connection replies from the WAN between 15.0 and 16.0 s" yes \
        "$(reply_is "$(reply 198.18.0.5 443 budget.test)" "srv:budget.test from $WAN_SRC" 15.0 16.0)"
    stop_tun
    check "budget_across_paths: three WAN connections and the learner's" 4 "$(scount wansyn)"
    check "budget_across_paths: one fallback connection" 1 "$(scount dfbsyn)"
    ip netns exec dsd-s iptables -F INPUT
}

case_budget_exhausted_resets_by_20s() {
    rm -f "$tmp/bx.bin"
    syn_counters
    fb_silent
    start_tun "$tmp/bx.bin" 4660 --desync-fallback-mark $DFB
    fallback_up
    DSY_PROBE=answer
    start_peer srv "exhaust.test=silent-all"
    DSY_PROBE=""
    check "budget_exhausted_resets_by_20s: the client is reset between 20.0 and 20.6 s" yes \
        "$(reply_is "$(reply 198.18.0.5 443 exhaust.test)" RESET 20.0 20.6)"
    stop_tun
    check "budget_exhausted_resets_by_20s: three WAN connections and the learner's" 4 "$(scount wansyn)"
    check "budget_exhausted_resets_by_20s: one fallback connection" 1 "$(scount dfbsyn)"
    ip netns exec dsd-s iptables -F INPUT
}

case_fallback_flows_hold_no_race_slot() {
    rm -f "$tmp/slot.bin"
    syn_counters
    fb_silent
    start_tun "$tmp/slot.bin" 4660 --desync-fallback-mark $DFB
    fallback_up
    start_peer srv "slot.test=silent-all"
    reply 198.18.0.5 443 slot.test >"$tmp/slot1" &
    b1=$!
    reply 198.18.0.5 443 slot.test >"$tmp/slot2" &
    b2=$!
    sleep 1
    fallback_down
    check "fallback_flows_hold_no_race_slot: the third flow gets a probe slot and reaches its third id" yes \
        "$(reply_is "$(reply 198.18.0.5 443 slot.test)" RESET 15.0 15.6)"
    wait $b1 $b2 2>/dev/null
    stop_tun
    check "fallback_flows_hold_no_race_slot: only the first two flows tried the fallback" 2 "$(scount dfbsyn)"
    ip netns exec dsd-s iptables -F INPUT
}

case_mid_flow_down_keeps_the_fallback_flow() {
    rm -f "$tmp/mid.bin"
    syn_counters
    start_tun "$tmp/mid.bin" 4660 --desync-fallback-mark $DFB
    fallback_up
    start_peer srv "slow.test=fb-delay:1.5"
    reply 198.18.0.5 443 slow.test >"$tmp/mid1" &
    b1=$!
    sleep 0.5
    fallback_down
    wait $b1 2>/dev/null
    check "mid_flow_down_keeps_the_fallback_flow: the reply still comes by the fallback, with no extra delay" yes \
        "$(reply_is "$(cat "$tmp/mid1")" "srv:slow.test from $DFB_SRC" 1.5 2.3)"
    stop_tun
    check "mid_flow_down_keeps_the_fallback_flow: the only WAN SYN is the learner's" "1 none win (ok)" \
        "$(scount wansyn) $(learner_of 'slow\.test' | oneline)"
    ip netns exec dsd-s iptables -F INPUT
}

case_learned_name_plays_its_strategy_on_the_wan() {
    rm -f "$tmp/ln.bin"
    "$PRE" "$tmp/ln.bin" learn.test 6:w || skip "preload ln"
    "$PRE" "$tmp/ln.bin" seed.test 6 || skip "preload ln"
    "$PRE" "$tmp/ln.bin" front.test 1 1 1 6:w || skip "preload ln"
    syn_counters
    start_tun "$tmp/ln.bin" 4660 --desync-fallback-mark $DFB
    fallback_up
    start_peer srv
    check "learned_name_plays_its_strategy_on_the_wan: a learned name replies from the WAN" \
        "srv:learn.test from $WAN_SRC" "$(client learn.test)"
    check "learned_name_plays_its_strategy_on_the_wan: its learned id wins first" "golden:6 win (ok)" \
        "$(strategies_of learn.test | head -n 1)"
    check "learned_name_plays_its_strategy_on_the_wan: no fallback SYN" "0 1" "$(scount dfbsyn) $(scount wansyn)"
    check "learned_name_plays_its_strategy_on_the_wan: a seeded but unlearned name goes by the fallback" \
        "srv:seed.test from $DFB_SRC" "$(client seed.test)"
    wait_lines 'seed\.test' 1 5
    check "learned_name_plays_its_strategy_on_the_wan: the unlearned name's only WAN SYN is the learner's" "1 2" \
        "$(scount dfbsyn) $(scount wansyn)"
    check "learned_name_plays_its_strategy_on_the_wan: a learned id ranked below a seeded one replies from the WAN" \
        "srv:front.test from $WAN_SRC" "$(client front.test)"
    check "learned_name_plays_its_strategy_on_the_wan: the learned id is played first" "golden:6 win (ok)" \
        "$(strategies_of front.test | head -n 1)"
    stop_tun
    ip netns exec dsd-s iptables -F INPUT
}

CLIENT_ECHO='
import socket, ssl, sys, time
ctx = ssl.create_default_context()
ctx.check_hostname = False
ctx.verify_mode = ssl.CERT_NONE
t = ctx.wrap_socket(socket.create_connection(("198.18.0.5", 443), 10), server_hostname=sys.argv[1])
size = int(sys.argv[2])
try:
    for _ in range(int(sys.argv[3])):
        t.sendall(bytes(size))
        n = 0
        while n < size:
            d = t.recv(65536)
            if not d:
                raise ConnectionResetError
            n += len(d)
        time.sleep(0.1)
    print("ECHO")
except (socket.timeout, TimeoutError):
    print("SILENT")
except OSError:
    print("CLOSED")
'
echo_client() { ip netns exec dsd-c timeout 60 python3 -I -c "$CLIENT_ECHO" "$@" 2>&1 | tail -n 1; }

case_a_frozen_name_is_learned_again() {
    rm -f "$tmp/fz.bin"
    "$PRE" "$tmp/fz.bin" ice.test 0:w || skip "preload fz"
    "$PRE" "$tmp/fz.bin" chat.test 0:w || skip "preload fz"
    start_tun "$tmp/fz.bin" 4660 --desync-fallback-mark $DFB
    start_peer echo
    qpath_on
    start_vpeer dead "$DFB_SRC"
    ip netns exec dsd-s iptables -I INPUT -i vs -p tcp --dport 443 -m length --length 1190:1220 -j DROP
    fallback_up
    echo_client by.test 1 400 >/dev/null &
    chat=$!
    sleep 0.5
    check "a_quiet_wan_is_not_a_freeze: a flow by the fallback does not prove the line" SILENT "$(echo_client ice.test 1130 1)"
    check "a_quiet_wan_is_not_a_freeze: no loss" "none win (ok)" "$(strategies_of ice.test | oneline)"
    kill "$chat" 2>/dev/null
    wait "$chat" 2>/dev/null
    vcall stun ask=1 recv=3 $(yes 'say=rtp recv=1 recv=0.1' | head -n 130) >"$tmp/fz.voice" &
    chat=$!
    sleep 2
    check "a_quiet_wan_is_not_a_freeze: nor does a call by the fallback" SILENT "$(echo_client ice.test 1130 1)"
    check "a_quiet_wan_is_not_a_freeze: still no loss" 0 "$(strategies_of ice.test | grep -c loss)"
    wait "$chat" 2>/dev/null
    check "a_quiet_wan_is_not_a_freeze: the call went on all the while" yes \
        "$([ "$(tr '|' '\n' <"$tmp/fz.voice" | grep -c '^ECHO')" -ge 100 ] && echo yes || echo no)"
    : >"$LOG"
    echo_client chat.test 1 400 >/dev/null &
    chat=$!
    sleep 0.5
    check "a_frozen_name_is_learned_again: the learned flow is let go" CLOSED "$(echo_client ice.test 1130 1)"
    check "a_frozen_name_is_learned_again: the plain hello lost its win" "none win (ok) none loss (freeze)" \
        "$(strategies_of ice.test | oneline)"
    wait_lines 'ice\.test' 1 5
    check "a_frozen_name_is_learned_again: the learner takes another strategy" "silver:17 win (ok)" \
        "$(learner_of 'ice\.test' | oneline)"
    check "a_frozen_name_is_learned_again: it freezes too" CLOSED "$(echo_client ice.test 1130 1)"
    wait_lines 'ice\.test' 2 5
    check "a_frozen_name_is_learned_again: the next is a third one" "silver:17 golden:1" \
        "$(learner_of 'ice\.test' | cut -d' ' -f1 | oneline)"
    kill "$chat" 2>/dev/null
    wait "$chat" 2>/dev/null
    stop_tun
    qpath_off
}

case_learned_loss_goes_to_the_fallback() {
    rm -f "$tmp/ll.bin"
    "$PRE" "$tmp/ll.bin" lost.test 6:w || skip "preload ll"
    syn_counters
    start_tun "$tmp/ll.bin" 4660 --desync-fallback-mark $DFB
    fallback_up
    DSY_PROBE=answer
    start_peer srv "lost.test=rst-all"
    DSY_PROBE=""
    check "learned_loss_goes_to_the_fallback: the reply comes by the fallback within 1.5 s" yes \
        "$(reply_is "$(reply 198.18.0.5 443 lost.test)" "srv:lost.test from $DFB_SRC" 0 1.5)"
    check "learned_loss_goes_to_the_fallback: the learned id lost on the WAN" "golden:6 loss (rst)" \
        "$(strategies_of lost.test | tr '\n' ' ' | sed 's/ $//')"
    wait_lines 'lost\.test' 1 5
    stop_tun
    check "learned_loss_goes_to_the_fallback: the re-learn dials the lost id first and wins" "golden:6 win (ok)" \
        "$(learner_of 'lost\.test' | oneline)"
    check "learned_loss_goes_to_the_fallback: one WAN, one learner and one fallback SYN" "2 1" "$(scount wansyn) $(scount dfbsyn)"
    check "learned_loss_goes_to_the_fallback: the loss and the re-learn are recorded on the learned id only" "6 2 3" \
        "$(DUMP "$tmp/ll.bin" lost.test win)"
    ip netns exec dsd-s iptables -F INPUT
}

case_learned_strategy_without_a_ttl_goes_to_the_fallback() {
    rm -f "$tmp/ln.bin"
    mkdir -p "$tmp/guess"
    printf '%s\n' '--lua-desync=fake:blob=fake_default_tls:ip_autottl=-2,3-20 --lua-desync=multisplit:pos=7' >"$tmp/guess/guess"
    DSY_STRATEGIES="$tmp/guess" "$PRE" "$tmp/ln.bin" near.test 66:w || skip "preload ln"
    syn_counters
    start_tun "$tmp/ln.bin" 4660 --desync-strategies "$tmp/guess" --desync-fallback-mark $DFB
    fallback_up
    start_peer srv
    check "learned_strategy_without_a_ttl_goes_to_the_fallback: the reply comes by it" "srv:near.test from $DFB_SRC" "$(client near.test)"
    stop_tun
    check "learned_strategy_without_a_ttl_goes_to_the_fallback: the journal says why" 1 \
        "$(grep -cxF 'tunvless[debug]: desync near.test: strategy user:guess skipped, the server answered with ttl 64' "$LOG")"
    check "learned_strategy_without_a_ttl_goes_to_the_fallback: nothing else is played" "" "$(strategies_of near.test)"
    check "learned_strategy_without_a_ttl_goes_to_the_fallback: one WAN and one fallback SYN" "1 1" "$(scount wansyn) $(scount dfbsyn)"
    ip netns exec dsd-s iptables -F INPUT
}

case_learned_loss_with_fallback_down_continues_the_race() {
    rm -f "$tmp/lc.bin"
    "$PRE" "$tmp/lc.bin" cont.test 1 1 1 6:w || skip "preload lc"
    syn_counters
    start_tun "$tmp/lc.bin" 4660 --desync-fallback-mark $DFB
    fallback_down
    start_peer srv "cont.test=silent-first:1"
    check "learned_loss_with_fallback_down_continues_the_race: the race replies from the WAN after the silent trial" yes \
        "$(reply_is "$(reply 198.18.0.5 443 cont.test)" "srv:cont.test from $WAN_SRC" 5.0 5.3)"
    check "learned_loss_with_fallback_down_continues_the_race: the learned id first, then the next ranked id" \
        "golden:6 loss (deadline) golden:1 win (ok)" "$(strategies_of cont.test | tr '\n' ' ' | sed 's/ $//')"
    wait_lines 'cont\.test' 1 5
    stop_tun
    check "learned_loss_with_fallback_down_continues_the_race: two live WAN SYNs and the re-learn's, none by the fallback" "3 0" \
        "$(scount wansyn) $(scount dfbsyn)"
    ip netns exec dsd-s iptables -F INPUT
}

case_fallback_connect_failure_records_nothing() {
    rm -f "$tmp/cf.bin"
    syn_counters
    fb_refuse
    start_tun "$tmp/cf.bin" 4660 --desync-fallback-mark $DFB
    fallback_up
    start_peer srv
    check "fallback_connect_failure_records_nothing: the race answers" "srv:nofb.test from $WAN_SRC" "$(client nofb.test)"
    wait_lines 'nofb\.test' 1 5
    stop_tun
    check "fallback_connect_failure_records_nothing: the fallback was refused once" 1 "$(scount dfbsyn)"
    check "fallback_connect_failure_records_nothing: only the race's and the learner's wins are recorded" "2 2" \
        "$(DUMP "$tmp/cf.bin" nofb.test sum)"
    check "fallback_connect_failure_records_nothing: no loss is logged" 0 "$(grep -c 'nofb\.test: strategy [a-z0-9:_-]* loss' "$LOG")"
    ip netns exec dsd-s iptables -F INPUT
}

case_late_hello_unlearned_goes_by_the_fallback() {
    rm -f "$tmp/lu.bin"
    syn_counters
    start_tun "$tmp/lu.bin" 4660 --desync-fallback-mark $DFB
    fallback_up
    start_peer srv
    check "late_hello_unlearned_goes_by_the_fallback: a hello 700 ms after the handshake goes by the fallback" yes \
        "$(reply_is "$(reply 198.18.0.5 443 tardy.test 0.7)" "srv:tardy.test from $DFB_SRC" 0 1.0)"
    sleep 0.3
    check "late_hello_unlearned_goes_by_the_fallback: the early WAN socket is closed at the hello" 1 \
        "$(grep -c "^NAME  from $WAN_SRC " "$tmp/peer.out")"
    wait_lines 'tardy\.test' 1 5
    check "late_hello_unlearned_goes_by_the_fallback: one early WAN SYN and the learner's" 2 "$(scount wansyn)"
    stop_tun
    check "late_hello_unlearned_goes_by_the_fallback: one fallback SYN" 1 "$(scount dfbsyn)"
    check "late_hello_unlearned_goes_by_the_fallback: only the learner's win is recorded" "1 1" "$(DUMP "$tmp/lu.bin" tardy.test sum)"
    ip netns exec dsd-s iptables -F INPUT
}

case_learned_connect_failure_goes_to_the_fallback() {
    rm -f "$tmp/lcf.bin"
    "$PRE" "$tmp/lcf.bin" refwan.test 6:w || skip "preload lcf"
    syn_counters
    ip netns exec dsd-s iptables -A INPUT -s $WAN_SRC -p tcp --syn -j REJECT --reject-with tcp-reset
    start_tun "$tmp/lcf.bin" 4660 --desync-fallback-mark $DFB
    fallback_up
    start_peer srv
    check "learned_connect_failure_goes_to_the_fallback: the reply comes by the fallback within 1 s" yes \
        "$(reply_is "$(reply 198.18.0.5 443 refwan.test)" "srv:refwan.test from $DFB_SRC" 0 1.0)"
    check "learned_connect_failure_goes_to_the_fallback: the refused dial is logged as a connect loss" "none loss (connect)" \
        "$(strategies_of refwan.test | tr '\n' ' ' | sed 's/ $//')"
    stop_tun
    check "learned_connect_failure_goes_to_the_fallback: one WAN and one fallback SYN" "1 1" "$(scount wansyn) $(scount dfbsyn)"
    check "learned_connect_failure_goes_to_the_fallback: one host loss beside the learned win" "1 2" \
        "$(DUMP "$tmp/lcf.bin" refwan.test sum)"
    ip netns exec dsd-s iptables -F INPUT
}

case_slow_fallback_connect_counts_against_its_trial() {
    rm -f "$tmp/sfc.bin"
    syn_counters
    fb_silent
    m1="$(ip netns exec dsd-r cat /sys/class/net/fb1/address)"
    m2="$(ip netns exec dsd-s cat /sys/class/net/fb2/address)"
    ip netns exec dsd-r ip neigh replace 10.79.0.2 lladdr "$m2" dev fb1 nud permanent
    n1=$?
    ip netns exec dsd-s ip neigh replace $DFB_SRC lladdr "$m1" dev fb2 nud permanent
    n2=$?
    check "slow_fallback_connect_counts_against_its_trial: both fallback neighbours are pinned" "0 0" "$n1 $n2"
    ip netns exec dsd-s tc qdisc add dev fb2 root netem delay 3000ms || skip "netem"
    start_tun "$tmp/sfc.bin" 4660 --desync-fallback-mark $DFB
    fallback_up
    start_peer srv
    check "slow_fallback_connect_counts_against_its_trial: the race replies 5 s after the hello, not 5 s after the connect" yes \
        "$(reply_is "$(reply 198.18.0.5 443 slowc.test)" "srv:slowc.test from $WAN_SRC" 5.0 5.3)"
    check "slow_fallback_connect_counts_against_its_trial: the fallback connected and its trial ran out" "loss (deadline)" \
        "$(sed -n 's/^tunvless\[debug\]: desync slowc\.test: fallback \([a-z]* ([a-z]*)\) in [0-9]* ms$/\1/p' "$LOG" | tr '\n' ' ' | sed 's/ $//')"
    stop_tun
    ip netns exec dsd-s tc qdisc del dev fb2 root
    ip netns exec dsd-r ip neigh del 10.79.0.2 dev fb1
    ip netns exec dsd-s ip neigh del $DFB_SRC dev fb2
    check "slow_fallback_connect_counts_against_its_trial: the fallback was tried" yes \
        "$([ "$(scount dfbsyn)" -ge 1 ] && echo yes || echo no)"
    check "slow_fallback_connect_counts_against_its_trial: one WAN SYN and the learner's" 2 "$(scount wansyn)"
    ip netns exec dsd-s iptables -F INPUT
}

case_learned_losses_onto_the_fallback_hold_no_race_slot() {
    rm -f "$tmp/lh.bin"
    "$PRE" "$tmp/lh.bin" held.test 6:w || skip "preload lh"
    syn_counters
    fb_silent
    start_tun "$tmp/lh.bin" 4660 --desync-fallback-mark $DFB
    fallback_up
    start_peer srv "held.test=rst-all"
    reply 198.18.0.5 443 held.test >"$tmp/held1" &
    b1=$!
    reply 198.18.0.5 443 held.test >"$tmp/held2" &
    b2=$!
    i=0
    while [ $i -lt 25 ] && [ "$(scount dfbsyn)" != 2 ]; do sleep 0.2; i=$((i + 1)); done
    check "learned_losses_onto_the_fallback_hold_no_race_slot: both learned flows lost onto the fallback" 2 "$(scount dfbsyn)"
    start_peer srv "held.test=silent-all"
    fallback_down
    check "learned_losses_onto_the_fallback_hold_no_race_slot: a third flow gets a probe slot and reaches its third id" yes \
        "$(reply_is "$(reply 198.18.0.5 443 held.test)" RESET 15.0 15.6)"
    wait $b1 $b2 2>/dev/null
    stop_tun
    ip netns exec dsd-s iptables -F INPUT
}

case_learned_loss_without_a_slot_tries_one_more_id() {
    rm -f "$tmp/ns.bin"
    "$PRE" "$tmp/ns.bin" one.test 6:w || skip "preload ns"
    syn_counters
    start_tun "$tmp/ns.bin" 4660 --desync-fallback-mark $DFB
    fallback_down
    start_peer srv "one.test=silent-first:3"
    reply 198.18.0.5 443 one.test >"$tmp/one1" &
    b1=$!
    reply 198.18.0.5 443 one.test >"$tmp/one2" &
    b2=$!
    sleep 1
    check "learned_loss_without_a_slot_tries_one_more_id: a learned flow with both slots held wins on its second id" yes \
        "$(reply_is "$(reply 198.18.0.5 443 one.test)" "srv:one.test from $WAN_SRC" 5.0 5.3)"
    wait $b1 $b2 2>/dev/null
    stop_tun
    check "learned_loss_without_a_slot_tries_one_more_id: nothing by the fallback" 0 "$(scount dfbsyn)"
    ip netns exec dsd-s iptables -F INPUT
}

case_late_hello_race_dial_failure_is_recorded() {
    rm -f "$tmp/lrd.bin"
    syn_counters
    fb_silent
    start_tun "$tmp/lrd.bin" 4660 --desync-fallback-mark $DFB
    fallback_up
    start_peer srv
    reply 198.18.0.5 443 lrd.test 0.7 >"$tmp/lrd1" &
    b1=$!
    sleep 2
    ip netns exec dsd-s iptables -A INPUT -s $WAN_SRC -p tcp --syn -j REJECT --reject-with tcp-reset
    wait $b1 2>/dev/null
    check "late_hello_race_dial_failure_is_recorded: the client is reset after the silent fallback" yes \
        "$(reply_is "$(cat "$tmp/lrd1")" RESET 5.0 5.3)"
    check "late_hello_race_dial_failure_is_recorded: the refused race dial is a connect loss" "none loss (connect)" \
        "$(strategies_of lrd.test | tr '\n' ' ' | sed 's/ $//')"
    stop_tun
    check "late_hello_race_dial_failure_is_recorded: the learner's earlier win and the loss are saved on the host" "1 2" \
        "$(DUMP "$tmp/lrd.bin" lrd.test sum)"
    ip netns exec dsd-s iptables -F INPUT
}

case_learner_learns_an_open_name_on_one_plain_dial() {
    rm -f "$tmp/lo.bin"
    syn_counters
    start_tun "$tmp/lo.bin" 4660 --desync-fallback-mark $DFB
    fallback_up
    start_peer srv
    check "learner_learns_an_open_name_on_one_plain_dial: the first flow goes by the fallback" \
        "srv:open.test from $DFB_SRC" "$(client open.test)"
    wait_lines 'open\.test' 1 5
    sleep 0.3
    check "learner_learns_an_open_name_on_one_plain_dial: the learner wins on a plain dial" "none win (ok)" \
        "$(learner_of 'open\.test' | oneline)"
    check "learner_learns_an_open_name_on_one_plain_dial: one learner SYN" 1 "$(scount wansyn)"
    check "learner_learns_an_open_name_on_one_plain_dial: the next flow goes by the WAN" \
        "srv:open.test from $WAN_SRC" "$(client open.test)"
    check "learner_learns_an_open_name_on_one_plain_dial: it plays the learned plain id" "none win (ok)" \
        "$(strategies_of 'open\.test' | oneline)"
    stop_tun
    check "learner_learns_an_open_name_on_one_plain_dial: two WAN SYNs, one fallback SYN" "2 1" \
        "$(scount wansyn) $(scount dfbsyn)"
    ip netns exec dsd-s iptables -F INPUT
}

case_learner_learns_a_blocked_name() {
    rm -f "$tmp/lb.bin"
    syn_counters
    start_tun "$tmp/lb.bin" 4660 --desync-fallback-mark $DFB
    fallback_up
    start_peer srv "blocked.test=sni-dpi"
    check "learner_learns_a_blocked_name: the first flow goes by the fallback" \
        "srv:blocked.test from $DFB_SRC" "$(client blocked.test)"
    wait_lines 'blocked\.test' 2 10
    sleep 0.3
    check "learner_learns_a_blocked_name: plain loses, the urgent byte wins" "none loss (rst) silver:17 win (ok)" \
        "$(learner_of 'blocked\.test' | oneline)"
    check "learner_learns_a_blocked_name: the next flow goes by the WAN" \
        "srv:blocked.test from $WAN_SRC" "$(client blocked.test)"
    check "learner_learns_a_blocked_name: it plays the learned id first" "silver:17 win (ok)" \
        "$(strategies_of 'blocked\.test' | oneline)"
    stop_tun
    check "learner_learns_a_blocked_name: two learner SYNs and one live" 3 "$(scount wansyn)"
    ip netns exec dsd-s iptables -F INPUT
}

case_learner_syns_carry_the_uplink_mark() {
    rm -f "$tmp/lm.bin"
    ip netns exec dsd-r iptables -t mangle -F OUTPUT
    ip netns exec dsd-r iptables -t mangle -A OUTPUT -d $SRV -p tcp --syn -o vr2 -m mark --mark 0x1234 -m comment --comment lsyn \
        || skip "iptables mangle mark"
    ip netns exec dsd-r iptables -t mangle -A OUTPUT -d $SRV -p tcp --syn -m mark --mark $DFB -m comment --comment dsyn
    ip netns exec dsd-r iptables -t mangle -A OUTPUT -d $SRV -p tcp --syn -m mark ! --mark 0x1234 -m mark ! --mark $DFB \
        -m comment --comment osyn
    ip netns exec dsd-r iptables -t mangle -A OUTPUT -d $SRV -p tcp --syn ! -o vr2 -m mark --mark 0x1234 -m comment --comment xsyn
    mcount() { ip netns exec dsd-r iptables -t mangle -L OUTPUT -nvx 2>/dev/null | awk -v c="$1" 'index($0, c){print $1; exit}'; }
    start_tun "$tmp/lm.bin" 0x1234 -b vr2 --desync-fallback-mark $DFB
    fallback_up
    start_peer srv
    check "learner_syns_carry_the_uplink_mark: the flow goes by the fallback" "srv:mark.test from $DFB_SRC" "$(client mark.test)"
    wait_lines 'mark\.test' 1 5
    stop_tun
    check "learner_syns_carry_the_uplink_mark: the learner won" "none win (ok)" "$(learner_of 'mark\.test' | oneline)"
    check "learner_syns_carry_the_uplink_mark: the learner SYN carries the uplink mark on the bound device" 1 "$(mcount lsyn)"
    check "learner_syns_carry_the_uplink_mark: the live SYN carries the dfb mark" 1 "$(mcount dsyn)"
    check "learner_syns_carry_the_uplink_mark: no SYN without either mark" 0 "$(mcount osyn)"
    check "learner_syns_carry_the_uplink_mark: no uplink-marked SYN off the bound device" 0 "$(mcount xsyn)"
    ip netns exec dsd-r iptables -t mangle -F OUTPUT
}

case_no_24h_trap() {
    rm -f "$tmp/trap.bin"
    "$PRE" "$tmp/trap.bin" trap.test 6:w || skip "preload trap"
    syn_counters
    start_tun "$tmp/trap.bin" 4660 --desync-fallback-mark $DFB
    fallback_up
    start_peer srv "trap.test=fakeseq:open.spotify.com"
    check "no_24h_trap: the learned id loses live and the flow ends on the fallback" yes \
        "$(reply_is "$(reply 198.18.0.5 443 trap.test)" "srv:trap.test from $DFB_SRC" 0 1.5)"
    check "no_24h_trap: the live loss is the learned id" "golden:6 loss (rst)" "$(strategies_of 'trap\.test' | oneline)"
    check "no_24h_trap: the loss queues a re-learn" 1 "$(grep -c 'desync trap\.test: learner queued' "$LOG")"
    wait_for "$LOG" 'desync trap\.test: learner strategy golden:9 win' 20
    check "no_24h_trap: the sweep dials the lost id first, then plain, then the untried ids up to the opening one" \
        "golden:6 loss (rst) none loss (rst) silver:17 loss (rst) golden:1 loss (rst) golden:2 loss (rst) golden:3 loss (rst) golden:4 loss (rst) golden:5 loss (rst) golden:7 loss (rst) golden:8 loss (rst) golden:9 win (ok)" \
        "$(learner_of 'trap\.test' | oneline)"
    check "no_24h_trap: the next flow plays the new id on the WAN" "srv:trap.test from $WAN_SRC" "$(client trap.test)"
    check "no_24h_trap: the new id wins first" "golden:9 win (ok)" "$(strategies_of 'trap\.test' | sed -n 2p)"
    stop_tun
    ip netns exec dsd-s iptables -F INPUT
}

case_probe_wins_client_loses_twice() {
    rm -f "$tmp/tw.bin"
    "$PRE" "$tmp/tw.bin" twice.test 6:w || skip "preload twice"
    syn_counters
    start_tun "$tmp/tw.bin" 4660 --desync-fallback-mark $DFB
    fallback_up
    start_peer srv "twice.test=probe-only"
    check "probe_wins_client_loses_twice: the first live loss ends on the fallback" "srv:twice.test from $DFB_SRC" \
        "$(client twice.test)"
    wait_lines 'twice\.test' 1 5
    check "probe_wins_client_loses_twice: the first sweep dials the lost id first and it wins" "golden:6 win (ok)" \
        "$(learner_of 'twice\.test' | oneline)"
    check "probe_wins_client_loses_twice: the second live loss ends on the fallback" "srv:twice.test from $DFB_SRC" \
        "$(client twice.test)"
    wait_lines 'twice\.test' 2 5
    check "probe_wins_client_loses_twice: both live flows played the learned id" "golden:6 loss (rst) golden:6 loss (rst)" \
        "$(strategies_of 'twice\.test' | oneline)"
    check "probe_wins_client_loses_twice: the second sweep does not dial it first" "none win (ok)" \
        "$(learner_of 'twice\.test' | sed -n 2p)"
    stop_tun
    ip netns exec dsd-s iptables -F INPUT
}

case_empty_sweep_backs_off_30_min() {
    rm -f "$tmp/es.bin"
    syn_counters
    start_tun "$tmp/es.bin" 4660 --desync-fallback-mark $DFB
    fallback_up
    start_peer srv "empty.test=rst-all"
    check "empty_sweep_backs_off_30_min: the flow goes by the fallback" "srv:empty.test from $DFB_SRC" "$(client empty.test)"
    wait_for "$LOG" 'desync empty\.test: learner found nothing' 40
    check "empty_sweep_backs_off_30_min: no id is skipped" 0 \
        "$(grep -c 'desync empty\.test: learner strategy [a-z0-9:_-]* skipped' "$LOG")"
    check "empty_sweep_backs_off_30_min: all 66 ids are dialed, the warm-up from two ports with two SYNs each" 69 "$(scount wansyn)"
    check "empty_sweep_backs_off_30_min: every dial is a loss" "65 1" \
        "$(learner_of 'empty\.test' | grep -c ' loss (rst)$') $(learner_of 'empty\.test' | grep -cxF 'silver:18 loss (warm-up)')"
    check "empty_sweep_backs_off_30_min: no win" 0 "$(learner_of 'empty\.test' | grep -c win)"
    check "empty_sweep_backs_off_30_min: the next sweep waits 1800 s" 1 \
        "$(grep -c 'desync empty\.test: learner found nothing, next sweep in 1800 s$' "$LOG")"
    before="$(scount wansyn)"
    check "empty_sweep_backs_off_30_min: a new flow still goes by the fallback" "srv:empty.test from $DFB_SRC" \
        "$(client empty.test)"
    sleep 1
    check "empty_sweep_backs_off_30_min: the new flow causes no learner dial" "$before" "$(scount wansyn)"
    check "empty_sweep_backs_off_30_min: and queues nothing" 1 "$(grep -c 'desync empty\.test: learner queued' "$LOG")"
    fallback_down
    fallback_up
    check "empty_sweep_backs_off_30_min: after a fallback down a new flow goes by the fallback" "srv:empty.test from $DFB_SRC" \
        "$(client empty.test)"
    check "empty_sweep_backs_off_30_min: and queues a sweep again" 2 "$(grep -c 'desync empty\.test: learner queued' "$LOG")"
    stop_tun
    ip netns exec dsd-s iptables -F INPUT
}

case_hopeless_names_do_not_hold_the_learner() {
    rm -f "$tmp/hl.bin"
    start_tun "$tmp/hl.bin" 4660 --desync-fallback-mark $DFB
    fallback_up
    start_peer srv "one.test=silent-all,two.test=silent-all"
    client one.test >/dev/null
    client two.test >/dev/null
    client open.test >/dev/null
    wait_lines 'open\.test' 1 25
    check "hopeless_names_do_not_hold_the_learner: another name is learned meanwhile" "none win (ok)" \
        "$(learner_of 'open\.test' | oneline)"
    wait_lines 'one\.test' 6 40
    wait_lines 'two\.test' 6 10
    check "hopeless_names_do_not_hold_the_learner: they go on from where they stopped" 0 \
        "$(for i in one two; do learner_of "$i\.test" | cut -d' ' -f1 | sort | uniq -d; done | wc -l)"
    check "hopeless_names_do_not_hold_the_learner: both of them" yes \
        "$([ "$(learner_of 'one\.test' | wc -l)" -ge 6 ] && [ "$(learner_of 'two\.test' | wc -l)" -ge 6 ] && echo yes || echo no)"
    stop_tun
}

case_two_connect_failures_end_a_sweep() {
    rm -f "$tmp/tc.bin"
    syn_counters
    ip netns exec dsd-s iptables -A INPUT -s $WAN_SRC -p tcp --syn -j REJECT --reject-with tcp-reset
    start_tun "$tmp/tc.bin" 4660 --desync-fallback-mark $DFB
    fallback_up
    start_peer srv
    check "two_connect_failures_end_a_sweep: the flow goes by the fallback" "srv:refused.test from $DFB_SRC" \
        "$(client refused.test)"
    wait_for "$LOG" 'desync refused\.test: learner found nothing' 5
    sleep 1
    check "two_connect_failures_end_a_sweep: exactly two learner SYNs" 2 "$(scount wansyn)"
    check "two_connect_failures_end_a_sweep: two refused dials logged" 2 \
        "$(grep -c 'desync refused\.test: learner dial failed (connect) in [0-9]* ms$' "$LOG")"
    check "two_connect_failures_end_a_sweep: the sweep backs off" 1 \
        "$(grep -c 'desync refused\.test: learner found nothing, next sweep in 1800 s$' "$LOG")"
    stop_tun
    check "two_connect_failures_end_a_sweep: the refusals are recorded on the host" "0 2" "$(DUMP "$tmp/tc.bin" refused.test sum)"
    ip netns exec dsd-s iptables -F INPUT
}

SYNCAP='
import socket, struct, sys, time
s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(0x0003))
s.bind((sys.argv[1], 0))
s.settimeout(0.2)
src = socket.inet_aton(sys.argv[2])
end = time.monotonic() + float(sys.argv[3])
print("READY", flush=True)
while time.monotonic() < end:
    try:
        d = s.recv(65535)
    except socket.timeout:
        continue
    if len(d) < 34 or d[12:14] != b"\x08\x00":
        continue
    ip = d[14:]
    ihl = (ip[0] & 15) * 4
    if ip[9] != 6 or ip[12:16] != src:
        continue
    if ip[ihl + 13] & 0x12 == 0x02:
        print("%.4f" % time.monotonic(), flush=True)
'

case_dial_rate_never_exceeds_the_bucket() {
    rm -f "$tmp/dr.bin" "$tmp/syns"
    start_tun "$tmp/dr.bin" 4660 --desync-fallback-mark $DFB
    fallback_up
    start_peer srv "rate1.test=rst-all,rate2.test=rst-all"
    ip netns exec dsd-s python3 -I -c "$SYNCAP" vs $WAN_SRC 12 >"$tmp/syns" &
    sc=$!
    wait_in "$tmp/syns" READY
    client rate1.test >/dev/null
    client rate2.test >/dev/null
    wait $sc
    stop_tun
    check "dial_rate_never_exceeds_the_bucket: the learner dialed both names" yes \
        "$([ "$(learner_of 'rate1\.test' | wc -l)" -gt 5 ] && [ "$(learner_of 'rate2\.test' | wc -l)" -gt 5 ] && echo yes || echo no)"
    check "dial_rate_never_exceeds_the_bucket: at least 30 learner SYNs in the window" yes \
        "$([ "$(grep -c '^[0-9]' "$tmp/syns")" -ge 30 ] && echo yes || echo no)"
    check "dial_rate_never_exceeds_the_bucket: no window [a, a+t] holds more than 8 + 4t SYNs" ok \
        "$(python3 -I -c '
import sys
t = [float(l) for l in open(sys.argv[1]) if l[0].isdigit()]
bad = [(i, j) for i in range(len(t)) for j in range(i, len(t)) if j - i + 1 > 8 + 4 * (t[j] - t[i] + 0.02)]
print("ok" if not bad else "over %r" % (bad[:3],))
' "$tmp/syns")"
}

case_stop_joins_within_1s() {
    rm -f "$tmp/sj.bin"
    syn_counters
    start_tun "$tmp/sj.bin" 4660 --desync-fallback-mark $DFB
    fallback_up
    start_peer srv "stop.test=rst-then-silent:2"
    check "stop_joins_within_1s: the flow goes by the fallback" "srv:stop.test from $DFB_SRC" "$(client stop.test)"
    wait_lines 'stop\.test' 2 5
    i=0
    while [ $i -lt 25 ] && [ "$(scount wansyn)" -lt 3 ]; do sleep 0.2; i=$((i + 1)); done
    sleep 0.5
    check "stop_joins_within_1s: the learner waits on its third dial" "3 none loss (rst) silver:17 loss (rst)" \
        "$(scount wansyn) $(learner_of 'stop\.test' | oneline)"
    t0="$(date +%s%N)"
    kill -TERM "$TP"
    i=0
    while [ $i -lt 300 ] && kill -0 "$TP" 2>/dev/null; do sleep 0.01; i=$((i + 1)); done
    t1="$(date +%s%N)"
    wait "$TP" 2>/dev/null
    TP=""
    ms=$(((t1 - t0) / 1000000))
    check "stop_joins_within_1s: the process is gone within 1.2 s" yes "$([ "$ms" -le 1200 ] && echo yes || echo "no ($ms ms)")"
    check "stop_joins_within_1s: the losses recorded before the signal are saved" "0 2" "$(DUMP "$tmp/sj.bin" stop.test sum)"
    ip netns exec dsd-s iptables -F INPUT
}

dropped_case() {
    name="$1" verb="$2" what="$3"
    rm -f "$tmp/dp.bin"
    syn_counters
    start_tun "$tmp/dp.bin" 4660 --desync-fallback-mark $DFB
    fallback_up
    start_peer srv "$name=wan-delay:1.5"
    check "$what: the flow goes by the fallback" "srv:$name from $DFB_SRC" "$(client "$name")"
    i=0
    while [ $i -lt 25 ] && [ "$(scount wansyn)" -lt 1 ]; do sleep 0.2; i=$((i + 1)); done
    sleep 0.3
    printf '%s\n' "$verb" >&7
    esc="$(printf '%s' "$name" | sed 's/\./\\./g')"
    wait_for "$LOG" "desync $esc: learner strategy none dropped" 5
    check "$what: the answer that came after it is dropped" 1 \
        "$(grep -c "desync $esc: learner strategy none dropped: the memory changed\$" "$LOG")"
    check "$what: nothing is learned from it" "" "$(learner_of "$esc" | oneline)"
    check "$what: no backoff follows" 0 "$(grep -c "desync $esc: learner found nothing" "$LOG")"
    check "$what: the next flow still goes by the fallback" "srv:$name from $DFB_SRC" "$(client "$name")"
    check "$what: and queues a new sweep" 2 "$(grep -c "desync $esc: learner queued" "$LOG")"
    stop_tun
    check "$what: the saved memory holds nothing for the name" "0 0" "$(DUMP "$tmp/dp.bin" "$name" sum)"
    ip netns exec dsd-s iptables -F INPUT
}

case_result_after_clear_is_dropped() { dropped_case clr.test clear result_after_clear_is_dropped; }
case_result_after_epoch_change_is_dropped() { dropped_case epo.test "epoch tok2" result_after_epoch_change_is_dropped; }

PSKHELLO='
import socket, struct, sys, time
name = sys.argv[1].encode()
def ext(t, b):
    return struct.pack(">HH", t, len(b)) + b
sn = b"\x00" + struct.pack(">H", len(name)) + name
exts = ext(0, struct.pack(">H", len(sn)) + sn)
exts += ext(0x2b, b"\x02\x03\x04")
exts += ext(0x0a, b"\x00\x02\x00\x1d")
exts += ext(0x33, struct.pack(">H", 36) + b"\x00\x1d\x00\x20" + b"K" * 32)
exts += ext(0x2d, b"\x01\x01")
exts += ext(0x2a, b"")
ident = b"TICKETMARKER" * 8
psk = struct.pack(">H", len(ident)) + ident + b"\x00\x00\x00\x01"
binder = b"\x20" + b"B" * 32
exts += ext(0x29, struct.pack(">H", len(psk)) + psk + struct.pack(">H", len(binder)) + binder)
body = b"\x03\x03" + b"CLIENTRANDOM" + b"R" * 20 + b"\x20" + b"S" * 32 + b"\x00\x02\x13\x01" + b"\x01\x00" + struct.pack(">H", len(exts)) + exts
hs = b"\x01" + struct.pack(">I", len(body))[1:] + body
s = socket.create_connection(("198.18.0.5", 443), 10)
s.sendall(b"\x16\x03\x01" + struct.pack(">H", len(hs)) + hs + b"EARLYDATAMARKER")
s.settimeout(3)
try:
    s.recv(4096)
except Exception:
    pass
time.sleep(0.5)
'

case_probe_carries_no_client_bytes() {
    rm -f "$tmp/pc.bin"
    start_tun "$tmp/pc.bin" 4660 --desync-fallback-mark $DFB
    fallback_up
    DSY_DUMP=1
    start_peer srv
    DSY_DUMP=""
    ip netns exec dsd-c timeout 20 python3 -I -c "$PSKHELLO" psk.test >/dev/null 2>&1
    wait_lines 'psk\.test' 1 5
    sleep 0.3
    stop_tun
    check "probe_carries_no_client_bytes: the learner won with its own hello" "none win (ok)" "$(learner_of 'psk\.test' | oneline)"
    check "probe_carries_no_client_bytes: the capture checks out" ok "$(python3 -I -c '
import struct, sys
fb, wan = sys.argv[2], sys.argv[3]
h = {fb: [], wan: []}
for l in open(sys.argv[1]):
    p = l.split()
    if len(p) == 3 and p[0] == "HELLO" and p[1] in h:
        h[p[1]].append(bytes.fromhex(p[2]))
def exts(b):
    p = 5 + 4 + 2 + 32
    p += 1 + b[p]
    p += 2 + struct.unpack(">H", b[p:p + 2])[0]
    p += 1 + b[p]
    end = p + 2 + struct.unpack(">H", b[p:p + 2])[0]
    p += 2
    out = {}
    while p + 4 <= end:
        t, n = struct.unpack(">HH", b[p:p + 4])
        out[t] = b[p + 4:p + 4 + n]
        p += 4 + n
    return out
errs = []
if len(h[fb]) != 1 or b"TICKETMARKER" not in h[fb][0] or b"EARLYDATAMARKER" not in h[fb][0]:
    errs.append("the client hello with its PSK and early data did not reach the fallback")
if len(h[wan]) != 1:
    errs.append("%d probes" % len(h[wan]))
for b in h[wan]:
    e = exts(b)
    for m in (b"TICKETMARKER", b"EARLYDATAMARKER", b"CLIENTRANDOM", b"K" * 32, b"S" * 32, b"B" * 32):
        if m in b:
            errs.append("probe carries %r" % m[:12])
    if 0x29 in e or 0x2a in e:
        errs.append("probe offers psk or early data")
    if e.get(0x23, b"x") != b"":
        errs.append("probe ticket not empty")
    if len(b) < 1700:
        errs.append("probe is %d bytes" % len(b))
print("ok" if not errs else "; ".join(errs))
' "$tmp/peer.out" "$DFB_SRC" "$WAN_SRC")"
}

QUICOK=""
quic_ready() {
    if [ -z "$QUICOK" ]; then
        if python3 -I -c 'import cryptography' 2>/dev/null; then QUICOK=yes; else QUICOK=no; fi
        if [ "$QUICOK" = no ]; then
            if [ -n "${CI:-}" ]; then
                check "quic_cases_run_on_ci: python3 cryptography is installed for the QUIC cases" yes no
            else
                echo "desync-fallback: no python3 cryptography — QUIC cases not run"
            fi
        fi
    fi
    [ "$QUICOK" = yes ]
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
QC='
import socket, sys, time
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.connect(("198.18.0.5", 443))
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
time.sleep(0.1)
'
qc() { ip netns exec dsd-c timeout 30 python3 -I -c "$QC" "$@" 2>&1; }
qline() { printf '%s\n' "$1" | sed -n "${2}p" | cut -d' ' -f2-; }
qtime() {
    printf '%s\n' "$1" | sed -n "${2}p" | awk -v lo="$3" -v hi="$4" '{print ($1 >= lo && $1 <= hi) ? "yes" : "no " $1}'
}
start_qpeer() {
    [ -n "$QP" ] && { reap "$QP"; QP=""; }
    rm -f "$tmp/qpeer.out"
    ip netns exec dsd-s env DSY_NAMES="${1:-}" DSY_EXEMPT="$DFB_SRC" DSY_PROBE="${DSY_PROBE:-}" DSY_QHELLO=1 \
        python3 -I "$HERE/desync-dpi-peer.py" --udp $SRV 443 >"$tmp/qpeer.out" 2>"$tmp/qpeer.err" &
    QP=$!
    wait_in "$tmp/qpeer.out" READY
}
qpath_on() {
    ip netns exec dsd-r iptables -t nat -A PREROUTING -i vr1 -d 198.18.0.5 -p udp -j DNAT --to-destination $SRV \
        || skip "iptables udp DNAT"
    ip netns exec dsd-r sysctl -qw net.ipv4.conf.dsd0.rp_filter=0
    ip netns exec dsd-r ip rule add iif vr1 to $SRV lookup 100 priority 100
    ip netns exec dsd-r ip route replace $SRV/32 dev dsd0 table 100
    ip netns exec dsd-s iptables -F INPUT
    ip netns exec dsd-s iptables -A INPUT -s $DFB_SRC -p udp -m comment --comment dfbudp
}
qpath_off() {
    ip netns exec dsd-r iptables -t nat -D PREROUTING -i vr1 -d 198.18.0.5 -p udp -j DNAT --to-destination $SRV
    ip netns exec dsd-r ip rule del iif vr1 to $SRV lookup 100 priority 100
    ip netns exec dsd-r ip route flush table 100
    ip netns exec dsd-s iptables -F INPUT
}
qstrategies_of() { sed -n "s/^tunvless\[debug\]: desync $1: quic strategy \([a-z0-9:_-]* [a-z]* ([a-z]*)\) in [0-9]* ms\$/\1/p" "$LOG"; }
qlearner_of() { sed -n "s/^tunvless\[debug\]: desync $1: learner quic strategy \([a-z0-9:_-]* [a-z]* ([a-z]*)\) in [0-9]* ms\$/\1/p" "$LOG"; }
wait_qlines() {
    i=0
    while [ $i -lt $(($3 * 5)) ] && [ "$(qlearner_of "$1" | wc -l)" -lt "$2" ]; do sleep 0.2; i=$((i + 1)); done
}
qcap_start() {
    rm -f "$1"
    ip netns exec dsd-r python3 -I -c '
import socket, struct, sys, time
s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(3))
s.bind(("dsd0", 0))
s.settimeout(0.3)
open(sys.argv[1], "w").write("READY\n")
end = time.time() + float(sys.argv[2])
stop = int(sys.argv[3]) if len(sys.argv) > 3 else 0
got = 0
out = open(sys.argv[1], "a")
while time.time() < end and not (stop and got >= stop):
    try:
        p = s.recv(2048)
    except socket.timeout:
        continue
    if len(p) < 28 or p[0] >> 4 != 4 or p[9] != 1:
        continue
    ihl = (p[0] & 15) * 4
    q = p[ihl + 8:]
    qi = (q[0] & 15) * 4
    out.write("%d %d proto=%d dst=%s dport=%d len=%d\n" % (p[ihl], p[ihl + 1], q[9], socket.inet_ntoa(q[16:20]),
                                                         struct.unpack(">H", q[qi + 2:qi + 4])[0], len(p)))
    out.flush()
    got += 1
' "$1" "$2" "${3:-0}" &
    CAP=$!
    wait_in "$1" READY
}
seen_from() { grep -c "^SEEN $1 [0-9]* h=$2\$" "$tmp/qpeer.out" 2>/dev/null; }
seen_all() { grep -c "^SEEN $1 " "$tmp/qpeer.out" 2>/dev/null; }

case_quic_unlearned_goes_by_the_fallback_and_stays() {
    quic_ready || return 0
    rm -f "$tmp/qu.bin"
    qgen qu.test "$tmp/qu.hex"
    qgen qu.test "$tmp/qu2.hex" 1111111111111111
    start_tun "$tmp/qu.bin" 4660 --desync-fallback-mark $DFB
    fallback_up
    qpath_on
    start_qpeer
    out="$(qc send="$tmp/qu.hex" recv=3 sleep=6 send="$tmp/qu.hex" recv=3)"
    check "quic_unlearned_goes_by_the_fallback_and_stays: the answer comes by the fallback" \
        "REPLY srv:qu.test from $DFB_SRC" "$(qline "$out" 1)"
    check "quic_unlearned_goes_by_the_fallback_and_stays: 6 s later the same flow still goes by the fallback" \
        "REPLY srv:qu.test from $DFB_SRC" "$(qline "$out" 2)"
    check "quic_unlearned_goes_by_the_fallback_and_stays: no live strategy was played" 0 "$(qstrategies_of 'qu\.test' | wc -l)"
    wait_qlines 'qu\.test' 1 5
    check "quic_unlearned_goes_by_the_fallback_and_stays: the learner won with its own Initials on one plain dial" \
        "none win (ok)" "$(qlearner_of 'qu\.test' | oneline)"
    check "quic_unlearned_goes_by_the_fallback_and_stays: one sweep was queued, none for TCP" 1 \
        "$(grep -c 'desync qu\.test: learner queued' "$LOG")"
    check "quic_unlearned_goes_by_the_fallback_and_stays: the learned name's next flow goes by the WAN" \
        "REPLY srv:qu.test from $WAN_SRC" "$(qline "$(qc send="$tmp/qu2.hex" recv=3)" 1)"
    check "quic_unlearned_goes_by_the_fallback_and_stays: with its learned id" "none win (ok)" \
        "$(qstrategies_of 'qu\.test' | oneline)"
    check "quic_unlearned_goes_by_the_fallback_and_stays: the client's first flow never reached the WAN" 0 \
        "$(seen_from $WAN_SRC "$(qhash "$tmp/qu.hex")")"
    stop_tun
    qpath_off
}

vcall() { ip netns exec dsd-c timeout 20 python3 -I "$HERE/desync-voice-peer.py" call 198.18.0.5 "${VP:-50001}" "$@" 2>&1 | tr '\n' '|'; }
start_vpeer() {
    [ -n "$QP" ] && { reap "$QP"; QP=""; }
    rm -f "$tmp/voice.out"
    ip netns exec dsd-s python3 -I "$HERE/desync-voice-peer.py" serve $SRV "${VP:-50001}" "$1" "${2:-}" >"$tmp/voice.out" 2>&1 &
    QP=$!
    wait_in "$tmp/voice.out" READY
}

case_voice_without_an_answer_goes_to_the_fallback() {
    rm -f "$tmp/vf.bin"
    start_tun "$tmp/vf.bin" 4660 --desync-fallback-mark $DFB
    fallback_up
    qpath_on
    start_vpeer dead "$DFB_SRC"
    out="$(vcall discord ask=1 recv=3 recv=1 say=rtp recv=1)"
    check "voice_without_an_answer_goes_to_the_fallback: the answer names the fallback's address" \
        "ANSWER $DFB_SRC" "$(echo "$out" | cut -d'|' -f1 | cut -d' ' -f1-2)"
    check "voice_without_an_answer_goes_to_the_fallback: the rest of the flow too" 1 \
        "$(grep -c "^GOT $DFB_SRC [0-9]* len=3 other" "$tmp/voice.out")"
    check "voice_without_an_answer_goes_to_the_fallback: after three strategies" 3 \
        "$(grep -cE '^tunvless\[debug\]: desync discord: voice strategy [a-z0-9:_]+ loss \(silent\)' "$LOG")"
    check "voice_without_an_answer_goes_to_the_fallback: no decoy goes there" 0 "$(grep -cE "^GOT $DFB_SRC [0-9]* len=(64|20|1200) " "$tmp/voice.out")"
    fallback_down
    start_vpeer dead "$DFB_SRC"
    check "voice_with_the_fallback_down_tries_every_strategy: silence" "TIMEOUT|" "$(vcall stun ask=1 recv=2.5)"
    check "voice_with_the_fallback_down_tries_every_strategy: five ports of the WAN" "5 0" \
        "$(sed -n "s/^GOT $WAN_SRC \([0-9]*\) .*/\1/p" "$tmp/voice.out" | sort -u | grep -c .) $(grep -c "^GOT $DFB_SRC" "$tmp/voice.out")"
    fallback_up
    ip netns exec dsd-r ip route replace blackhole default table 200
    start_vpeer dead "$DFB_SRC"
    : >"$LOG"
    check "voice_with_a_failed_fallback_goes_on: silence" "TIMEOUT|" "$(vcall stun ask=1 recv=2.5)"
    ip netns exec dsd-r ip route replace default via 10.79.0.2 dev fb1 table 200
    check "voice_with_a_failed_fallback_goes_on: the last two strategies follow it" \
        "strategy quic_initial:6 strategy quic_initial:11 strategy stun:6 fallback strategy quic_initial:2 strategy none" \
        "$(sed -n 's/^tunvless\[debug\]: desync stun: voice \(.*\) loss (.*/\1/p' "$LOG" | oneline)"
    stop_tun
    qpath_off
}

case_voice_on_443_with_a_fallback() {
    rm -f "$tmp/vq.bin"
    start_tun "$tmp/vq.bin" 4660 --desync-fallback-mark $DFB
    fallback_up
    qpath_on
    VP=443
    start_vpeer any
    check "voice_on_443_with_a_fallback: stun opens by the WAN" "ANSWER 0101|" "$(vcall stun ask=1 recv=1)"
    check "voice_on_443_with_a_fallback: at the first attempt, nothing by the fallback" "1 0" \
        "$(grep -c '^tunvless\[debug\]: desync stun: voice strategy quic_initial:6 win (ok)' "$LOG") $(grep -c "^GOT $DFB_SRC" "$tmp/voice.out")"
    start_vpeer dead "$DFB_SRC"
    check "wireguard_goes_to_the_fallback_after_three: the fourth handshake is answered" "ANSWER wireguard|" \
        "$(vcall wireguard ask=1 sleep=0.2 ask=1 sleep=0.2 ask=1 sleep=0.2 ask=1 recv=1)"
    check "wireguard_goes_to_the_fallback_after_three: three by the WAN, the last alone by the fallback" "3 1 0" \
        "$(grep -c "^GOT $WAN_SRC .*wireguard\$" "$tmp/voice.out") $(grep -c "^GOT $DFB_SRC" "$tmp/voice.out") $(grep -c '^REPLAY' "$tmp/voice.out")"
    start_vpeer dead
    : >"$LOG"
    vcall wireguard $(printf 'ask=1 sleep=0.2 %.0s' 1 2 3 4 5 6 7 8 9 10) >/dev/null
    check "a_silent_fallback_gives_wireguard_back: both paths in turn, every handshake once" \
        "wan wan wan dfb wan wan wan wan wan dfb" \
        "$(sed -n "s/^GOT $WAN_SRC .*wireguard\$/wan/p; s/^GOT $DFB_SRC .*wireguard\$/dfb/p" "$tmp/voice.out" | oneline)"
    check "a_silent_fallback_gives_wireguard_back: it is logged" 1 \
        "$(grep -c '^tunvless\[debug\]: desync wireguard: voice fallback loss (silent)' "$LOG")"
    VP=""
    stop_tun
    qpath_off
}

case_quic_silent_fallback_closes_the_name_with_icmp() {
    quic_ready || return 0
    rm -f "$tmp/qs.bin"
    qgen qs.test "$tmp/qs.hex"
    qgen qs.test "$tmp/qs2.hex" 2222222222222222
    qgen qs.test "$tmp/qs3.hex" 3333333333333333
    qgen qs.test "$tmp/qs4.hex" 4444444444444444
    qgen qw.test "$tmp/qw.hex"
    start_tun "$tmp/qs.bin" 4660 --desync-fallback-mark $DFB
    fallback_up
    qpath_on
    ip netns exec dsd-s iptables -A INPUT -s $DFB_SRC -p udp -j DROP
    start_qpeer "qs.test=silent-all,qw.test=silent-all"
    qcap_start "$tmp/qs.cap" 30 4
    out="$(qc send="$tmp/qs.hex" sleep=4.5 send="$tmp/qs.hex" recv=1.0 send="$tmp/qs.hex" recv=1.0)"
    check "quic_silent_fallback_closes_the_name_with_icmp: a datagram at 4.5 s still goes to the fallback" TIMEOUT \
        "$(qline "$out" 1)"
    check "quic_silent_fallback_closes_the_name_with_icmp: the first recv ends at 5.5 s" yes "$(qtime "$out" 1 5.4 5.8)"
    check "quic_silent_fallback_closes_the_name_with_icmp: the next datagram after the 5 s trial is refused" REFUSED \
        "$(qline "$out" 2)"
    out2="$(qc send="$tmp/qs2.hex" recv=1.0)"
    check "quic_silent_fallback_closes_the_name_with_icmp: a new flow of the name is refused" REFUSED "$(qline "$out2" 1)"
    check "quic_silent_fallback_closes_the_name_with_icmp: at once" yes "$(qtime "$out2" 1 0 0.3)"
    wait_for "$EV" '"key":"qs.test".*"proto":"quic","closed":true' 3
    check "quic_silent_fallback_closes_the_name_with_icmp: the card shows it closed with the fallback up" 1 \
        "$(dsy_of qs.test | grep '"proto":"quic"' | tail -n 1 | grep -c '"closed":true,"via":"fallback"')"
    check "quic_silent_fallback_closes_the_name_with_icmp: a flow silent for 5.5 s is closed by the timer alone" REFUSED \
        "$(qline "$(qc send="$tmp/qw.hex" sleep=5.5 send="$tmp/qw.hex" recv=1.0)" 1)"
    fallback_down
    check "quic_silent_fallback_closes_the_name_with_icmp: with the fallback down the name stays closed" REFUSED \
        "$(qline "$(qc send="$tmp/qs3.hex" recv=1.0)" 1)"
    fallback_up
    check "quic_silent_fallback_closes_the_name_with_icmp: a down-up edge opens it to the fallback again" TIMEOUT \
        "$(qline "$(qc send="$tmp/qs4.hex" recv=1.0)" 1)"
    wait "$CAP" 2>/dev/null
    q="3 3 proto=17 dst=$SRV dport=443 len=56"
    check "quic_silent_fallback_closes_the_name_with_icmp: each refusal is ICMP 3/3 quoting the flow" "$q|$q|$q|$q" \
        "$(grep -v READY "$tmp/qs.cap" | tr '\n' '|' | sed 's/|$//')"
    check "quic_silent_fallback_closes_the_name_with_icmp: the fallback got two, one and one datagrams" 4 \
        "$(ip netns exec dsd-s iptables -L INPUT -nvx | awk 'index($0, "dfbudp"){print $1; exit}')"
    check "quic_silent_fallback_closes_the_name_with_icmp: no client datagram reached the WAN" "0 0 0 0 0" \
        "$(for f in qs qs2 qs3 qs4 qw; do printf '%s ' "$(seen_from $WAN_SRC "$(qhash "$tmp/$f.hex")")"; done | sed 's/ $//')"
    check "quic_silent_fallback_closes_the_name_with_icmp: each silence is logged once" "1 1" \
        "$(grep -c 'desync qs\.test: fallback loss (silent)' "$LOG") $(grep -c 'desync qw\.test: fallback loss (silent)' "$LOG")"
    stop_tun
    qpath_off
}

case_quic_failed_fallback_returns_to_the_race() {
    quic_ready || return 0
    rm -f "$tmp/qf.bin"
    qgen qf.test "$tmp/qf.hex"
    qgen qi.test "$tmp/qi.hex"
    start_tun "$tmp/qf.bin" 4660 --desync-fallback-mark $DFB
    fallback_up
    qpath_on
    DSY_PROBE=silent
    start_qpeer
    DSY_PROBE=""
    ip netns exec dsd-r ip route replace blackhole default table 200
    out="$(qc send="$tmp/qf.hex" recv=3)"
    ip netns exec dsd-r ip route replace default via 10.79.0.2 dev fb1 table 200
    check "quic_failed_fallback_returns_to_the_race: a failed fallback dial answers from the WAN" \
        "REPLY srv:qf.test from $WAN_SRC" "$(qline "$out" 1)"
    check "quic_failed_fallback_returns_to_the_race: at once" yes "$(qtime "$out" 1 0 0.2)"
    check "quic_failed_fallback_returns_to_the_race: the dial is logged as the fallback's loss" 1 \
        "$(grep -c 'desync qf\.test: fallback loss (connect)' "$LOG")"
    check "quic_failed_fallback_returns_to_the_race: the race played id 0" "none win (ok)" "$(qstrategies_of 'qf\.test' | oneline)"
    ip netns exec dsd-s iptables -A INPUT -s $DFB_SRC -p udp -j REJECT --reject-with icmp-port-unreachable
    out="$(qc send="$tmp/qi.hex" recv=3)"
    check "quic_failed_fallback_returns_to_the_race: a refusing fallback answers from the WAN" \
        "REPLY srv:qi.test from $WAN_SRC" "$(qline "$out" 1)"
    check "quic_failed_fallback_returns_to_the_race: the refusal is logged as the fallback's loss" 1 \
        "$(grep -c 'desync qi\.test: fallback loss (icmp)' "$LOG")"
    check "quic_failed_fallback_returns_to_the_race: the name is not closed" 0 "$(grep -c 'desync qi\.test: quic closed' "$LOG")"
    stop_tun
    qpath_off
}

case_quic_fallback_down_unlearned_is_plain_desync() {
    quic_ready || return 0
    rm -f "$tmp/qp.bin"
    qgen qp.test "$tmp/qp.hex"
    start_tun "$tmp/qp.bin" 4660 --desync-fallback-mark $DFB
    fallback_down
    qpath_on
    start_qpeer
    check "quic_fallback_down_unlearned_is_plain_desync: the answer comes from the WAN" "REPLY srv:qp.test from $WAN_SRC" \
        "$(qline "$(qc send="$tmp/qp.hex" recv=3)" 1)"
    check "quic_fallback_down_unlearned_is_plain_desync: by the race's first id" "none win (ok)" \
        "$(qstrategies_of 'qp\.test' | oneline)"
    check "quic_fallback_down_unlearned_is_plain_desync: nothing is queued for the learner" 0 \
        "$(grep -c 'desync qp\.test: learner queued' "$LOG")"
    check "quic_fallback_down_unlearned_is_plain_desync: nothing went to the fallback" 0 "$(seen_all $DFB_SRC)"
    stop_tun
    qpath_off
}

case_quic_client_token_is_learned() {
    quic_ready || return 0
    rm -f "$tmp/qt.bin"
    qgen qt.test "$tmp/qt.hex" 5a0e1f7c33a1d2b9 746f6b656e2d66726f6d2d612d7265747279
    start_tun "$tmp/qt.bin" 4660 --desync-fallback-mark $DFB
    fallback_up
    qpath_on
    start_qpeer
    check "quic_client_token_is_learned: the tokened flow goes by the fallback" "REPLY srv:qt.test from $DFB_SRC" \
        "$(qline "$(qc send="$tmp/qt.hex" recv=3)" 1)"
    wait_qlines 'qt\.test' 1 5
    check "quic_client_token_is_learned: the learner learns the name" "none win (ok)" "$(qlearner_of 'qt\.test' | oneline)"
    check "quic_client_token_is_learned: the client's token reached the fallback" 1 \
        "$(grep -c "^TOKEN [0-9]* tok=18 src=$DFB_SRC\$" "$tmp/qpeer.out")"
    check "quic_client_token_is_learned: the learner's Initials carry no token" "1 1" \
        "$(grep -c '^PROBE ' "$tmp/qpeer.out") $(grep -c '^PROBE [0-9]* tok=0 len=1200$' "$tmp/qpeer.out")"
    check "quic_client_token_is_learned: the next tokened flow plays the learned id on the WAN" \
        "REPLY srv:qt.test from $WAN_SRC" "$(qline "$(qc send="$tmp/qt.hex" recv=3)" 1)"
    check "quic_client_token_is_learned: and wins" "none win (ok)" "$(qstrategies_of 'qt\.test' | oneline)"
    stop_tun
    qpath_off
}

case_quic_learned_loss_goes_to_the_fallback() {
    quic_ready || return 0
    rm -f "$tmp/ql.bin"
    "$PRE" "$tmp/ql.bin" ql.test quic 1 1 1 11:w || skip "preload ql"
    qgen ql.test "$tmp/ql.hex"
    start_tun "$tmp/ql.bin" 4660 --desync-fallback-mark $DFB
    fallback_up
    qpath_on
    DSY_PROBE=answer
    start_qpeer "ql.test=silent-all"
    DSY_PROBE=""
    out="$(qc send="$tmp/ql.hex" recv=3)"
    check "quic_learned_loss_goes_to_the_fallback: the answer comes by the fallback" "REPLY srv:ql.test from $DFB_SRC" \
        "$(qline "$out" 1)"
    check "quic_learned_loss_goes_to_the_fallback: after one 400 ms window" yes "$(qtime "$out" 1 0.38 0.65)"
    check "quic_learned_loss_goes_to_the_fallback: the learned id is played first and loses" "quic:11 loss (silent)" \
        "$(qstrategies_of 'ql\.test' | oneline)"
    wait_qlines 'ql\.test' 1 5
    check "quic_learned_loss_goes_to_the_fallback: the re-learn tries the lost id first and wins" "quic:11 win (ok)" \
        "$(qlearner_of 'ql\.test' | oneline)"
    check "quic_learned_loss_goes_to_the_fallback: the probe played id 11, its Initials grown by 64" 1 \
        "$(grep -c '^PROBE [0-9]* tok=0 len=1264$' "$tmp/qpeer.out")"
    stop_tun
    qpath_off
}

case_quic_learned_loss_with_fallback_down_continues_the_race() {
    quic_ready || return 0
    rm -f "$tmp/qd.bin"
    "$PRE" "$tmp/qd.bin" qd.test quic 1 1 1 11:w || skip "preload qd"
    qgen qd.test "$tmp/qd.hex"
    start_tun "$tmp/qd.bin" 4660 --desync-fallback-mark $DFB
    fallback_down
    qpath_on
    DSY_PROBE=answer
    start_qpeer "qd.test=silent-first:1"
    DSY_PROBE=""
    out="$(qc send="$tmp/qd.hex" recv=3)"
    check "quic_learned_loss_with_fallback_down_continues_the_race: the answer comes from the WAN" \
        "REPLY srv:qd.test from $WAN_SRC" "$(qline "$out" 1)"
    check "quic_learned_loss_with_fallback_down_continues_the_race: after one 400 ms window" yes \
        "$(qtime "$out" 1 0.38 0.65)"
    check "quic_learned_loss_with_fallback_down_continues_the_race: the learned id lost, the next id won" \
        "quic:11 loss (silent) quic:1 win (ok)" "$(qstrategies_of 'qd\.test' | oneline)"
    check "quic_learned_loss_with_fallback_down_continues_the_race: nothing went to the fallback" 0 "$(seen_all $DFB_SRC)"
    stop_tun
    qpath_off
}

QCLOSED="0:f 1:f 2:f 3:f 4:f 5:f 6:f 7:f 8:f 9:f 10:f 11:f 12:f 13:f 14:f 15:f 16:f 17:f 18:f 19:f 20:f 21:f 22:f 23:f 24:f 25:f"

case_quic_closed_with_fallback_up_goes_through_it() {
    quic_ready || return 0
    rm -f "$tmp/qcu.bin"
    # shellcheck disable=SC2086
    "$PRE" "$tmp/qcu.bin" qcu.test quic $QCLOSED || skip "preload qcu"
    qgen qcu.test "$tmp/qcu.hex"
    start_tun "$tmp/qcu.bin" 4660 --desync-fallback-mark $DFB
    fallback_up
    qpath_on
    start_qpeer
    check "quic_closed_with_fallback_up_goes_through_it: the closed name answers by the fallback" \
        "REPLY srv:qcu.test from $DFB_SRC" "$(qline "$(qc send="$tmp/qcu.hex" recv=3)" 1)"
    check "quic_closed_with_fallback_up_goes_through_it: it is not refused" 0 "$(grep -c 'desync qcu\.test: quic closed' "$LOG")"
    check "quic_closed_with_fallback_up_goes_through_it: no live strategy was played" 0 \
        "$(qstrategies_of 'qcu\.test' | wc -l)"
    stop_tun
    qpath_off
}

qrow_last() { dsy_of "$1" | grep '"proto":"quic"' | tail -n 1; }
qrow_is() {
    case "$(qrow_last "$1")" in
    *'"closed":true,"keys"'*) echo closed ;;
    *'"closed":true'*) echo "closed with a via" ;;
    *'"via":"fallback"'*) echo fallback ;;
    *) echo "no ($(qrow_last "$1"))" ;;
    esac
}
qrow_wait() {
    i=0
    while [ $i -lt $((${3:-5} * 5)) ] && [ "$(qrow_is "$1")" != "$2" ]; do sleep 0.2; i=$((i + 1)); done
    qrow_is "$1"
}
rows() { grep -c '"type":"dsy"' "$EV" 2>/dev/null; }
qrows_of() { dsy_of "$1" | grep -c '"proto":"quic"'; }
silent_qpeer() {
    DSY_PROBE=silent
    start_qpeer
    DSY_PROBE=""
}
preload_closed() {
    # shellcheck disable=SC2086
    "$PRE" "$1" "$2" quic $QCLOSED || skip "preload $2"
    [ -z "${3:-}" ] || "$PRE" "$1" "$2" "$3" || skip "preload $2"
}

case_quic_closed_with_tcp_learned_is_refused() {
    quic_ready || return 0
    rm -f "$tmp/qy.bin"
    preload_closed "$tmp/qy.bin" qy.test 1:w
    qgen qy.test "$tmp/qy.hex"
    start_tun "$tmp/qy.bin" 4660 --desync-fallback-mark $DFB
    fallback_up
    qpath_on
    silent_qpeer
    qcap_start "$tmp/qy.cap" 3
    out="$(qc send="$tmp/qy.hex" recv=2)"
    check "quic_closed_with_tcp_learned_is_refused: the client sees a refusal" REFUSED "$(qline "$out" 1)"
    check "quic_closed_with_tcp_learned_is_refused: at once" yes "$(qtime "$out" 1 0 0.3)"
    wait "$CAP" 2>/dev/null
    check "quic_closed_with_tcp_learned_is_refused: one ICMP 3/3 quoting the flow" "3 3 proto=17 dst=$SRV dport=443 len=56" \
        "$(grep -v READY "$tmp/qy.cap" | tr '\n' '|' | sed 's/|$//')"
    check "quic_closed_with_tcp_learned_is_refused: nothing went by the fallback" 0 "$(seen_all $DFB_SRC)"
    check "quic_closed_with_tcp_learned_is_refused: the row says closed, no via" closed "$(qrow_is qy.test)"
    stop_tun
    qpath_off
}

case_quic_with_an_empty_sweep_and_tcp_learned_is_refused() {
    quic_ready || return 0
    rm -f "$tmp/qe.bin"
    "$PRE" "$tmp/qe.bin" qe.test 1:w || skip "preload qe"
    "$PRE" "$tmp/qe.bin" qe.test quic 4 || skip "preload qe"
    qgen qe.test "$tmp/qe.hex"
    qgen qe.test "$tmp/qe2.hex" 2222222222222222
    start_tun "$tmp/qe.bin" 4660 --desync-fallback-mark $DFB
    fallback_up
    qpath_on
    DSY_PROBE=icmp
    start_qpeer
    DSY_PROBE=""
    check "quic_with_an_empty_sweep_and_tcp_learned_is_refused: before the sweep the name goes by the fallback" \
        "REPLY srv:qe.test from $DFB_SRC" "$(qline "$(qc send="$tmp/qe.hex" recv=3)" 1)"
    wait_for "$LOG" 'desync qe\.test: learner found nothing' 30
    check "quic_with_an_empty_sweep_and_tcp_learned_is_refused: all 26 strategies were tried and lost" "26 26" \
        "$(qlearner_of 'qe\.test' | wc -l) $(qlearner_of 'qe\.test' | grep -c ' loss (icmp)$')"
    check "quic_with_an_empty_sweep_and_tcp_learned_is_refused: a new flow is refused" REFUSED \
        "$(qline "$(qc send="$tmp/qe2.hex" recv=2)" 1)"
    check "quic_with_an_empty_sweep_and_tcp_learned_is_refused: the row says closed, no via" closed "$(qrow_wait qe.test closed)"
    stop_tun
    qpath_off
}

case_quic_with_a_sweep_that_tried_nothing_stays_on_the_fallback() {
    quic_ready || return 0
    rm -f "$tmp/qd.bin"
    "$PRE" "$tmp/qd.bin" qd.test 1:w || skip "preload qd"
    qgen qd.test "$tmp/qd.hex"
    qgen qd.test "$tmp/qd2.hex" 2222222222222222
    start_tun "$tmp/qd.bin" 4660 --desync-fallback-mark $DFB
    fallback_up
    qpath_on
    silent_qpeer
    ip netns exec dsd-r ip route add unreachable $SRV/32
    check "quic_with_a_sweep_that_tried_nothing_stays_on_the_fallback: the first flow goes by the fallback" \
        "REPLY srv:qd.test from $DFB_SRC" "$(qline "$(qc send="$tmp/qd.hex" recv=3)" 1)"
    wait_for "$LOG" 'desync qd\.test: learner found nothing' 10
    ip netns exec dsd-r ip route del unreachable $SRV/32
    check "quic_with_a_sweep_that_tried_nothing_stays_on_the_fallback: no strategy was tried" 0 "$(qlearner_of 'qd\.test' | wc -l)"
    sleep 1.5
    check "quic_with_a_sweep_that_tried_nothing_stays_on_the_fallback: the row shows the fallback and the next sweep" 1 \
        "$(qrow_last qd.test | grep -c '"proto":"quic","via":"fallback","retryAt":')"
    check "quic_with_a_sweep_that_tried_nothing_stays_on_the_fallback: so does a new flow" \
        "REPLY srv:qd.test from $DFB_SRC" "$(qline "$(qc send="$tmp/qd2.hex" recv=3)" 1)"
    check "quic_with_a_sweep_that_tried_nothing_stays_on_the_fallback: it queued nothing" 1 \
        "$(grep -c 'desync qd\.test: learner queued' "$LOG")"
    stop_tun
    qpath_off
}

case_quic_closed_asks_for_tcp_then_is_refused() {
    quic_ready || return 0
    rm -f "$tmp/qt.bin"
    preload_closed "$tmp/qt.bin" qt.test
    preload_closed "$tmp/qt.bin" qt2.test
    qgen qt.test "$tmp/qt.hex"
    qgen qt.test "$tmp/qtb.hex" 2222222222222222
    start_tun "$tmp/qt.bin" 4660 --desync-fallback-mark $DFB
    fallback_up
    qpath_on
    silent_qpeer
    start_peer srv
    rm -f "$tmp/qt.out"
    qc send="$tmp/qt.hex" recv=3 sleep=6 send="$tmp/qt.hex" recv=3 >"$tmp/qt.out" &
    qpid=$!
    wait_lines 'qt\.test' 1 5
    sleep 0.3
    check "quic_closed_asks_for_tcp_then_is_refused: the flow queued a TCP sweep, which won" "none win (ok)" \
        "$(learner_of 'qt\.test' | oneline)"
    check "quic_closed_asks_for_tcp_then_is_refused: a new flow is refused" REFUSED \
        "$(qline "$(qc send="$tmp/qtb.hex" recv=2)" 1)"
    check "quic_closed_asks_for_tcp_then_is_refused: the first flow is still open then" 1 "$(wc -l <"$tmp/qt.out")"
    wait $qpid
    check "quic_closed_asks_for_tcp_then_is_refused: the first flow was answered by the fallback" \
        "REPLY srv:qt.test from $DFB_SRC" "$(qline "$(cat "$tmp/qt.out")" 1)"
    check "quic_closed_asks_for_tcp_then_is_refused: and stays on it" \
        "REPLY srv:qt.test from $DFB_SRC" "$(qline "$(cat "$tmp/qt.out")" 2)"
    check "quic_closed_asks_for_tcp_then_is_refused: the row says closed, no via" closed "$(qrow_wait qt.test closed)"

    check "quic_closed_asks_for_tcp_then_is_refused: a name not visited yet shows the fallback" fallback "$(qrow_is qt2.test)"
    check "quic_closed_asks_for_tcp_then_is_refused: its TCP flow goes by the fallback" "srv:qt2.test from $DFB_SRC" \
        "$(client qt2.test)"
    wait_lines 'qt2\.test' 1 5
    check "quic_closed_asks_for_tcp_then_is_refused: after its TCP win alone the QUIC row says closed" closed \
        "$(qrow_wait qt2.test closed)"
    check "quic_closed_asks_for_tcp_then_is_refused: its QUIC was never tried" 0 "$(qlearner_of 'qt2\.test' | wc -l)"
    sleep 1.5
    n="$(dsy_of qt2.test | wc -l)"
    q="$(qrows_of qt2.test)"
    check "quic_closed_asks_for_tcp_then_is_refused: its next TCP flow leaves by the WAN" \
        "srv:qt2.test from $WAN_SRC" "$(client qt2.test)"
    dsy_more qt2.test "$n"
    sleep 1.5
    check "quic_closed_asks_for_tcp_then_is_refused: a second TCP win sends a TCP row alone" "$((n + 1)) $q" \
        "$(dsy_of qt2.test | wc -l) $(qrows_of qt2.test)"
    fallback_down
    sleep 2
    n="$(dsy_of qt2.test | wc -l)"
    q="$(qrows_of qt2.test)"
    check "quic_closed_asks_for_tcp_then_is_refused: with the fallback down its TCP leaves by the WAN" \
        "srv:qt2.test from $WAN_SRC" "$(client qt2.test)"
    dsy_more qt2.test "$n"
    sleep 1.5
    check "quic_closed_asks_for_tcp_then_is_refused: with the fallback down a TCP row comes alone" "$((n + 1)) $q" \
        "$(dsy_of qt2.test | wc -l) $(qrows_of qt2.test)"
    stop_tun
    qpath_off
}

case_quic_and_tcp_spent_stay_on_the_fallback() {
    quic_ready || return 0
    rm -f "$tmp/qb.bin"
    preload_closed "$tmp/qb.bin" qb.test
    qgen qb.test "$tmp/qb.hex"
    qgen qb.test "$tmp/qb2.hex" 2222222222222222
    qgen qb.test "$tmp/qb3.hex" 3333333333333333
    start_tun "$tmp/qb.bin" 4660 --desync-fallback-mark $DFB
    fallback_up
    qpath_on
    silent_qpeer
    start_peer srv "qb.test=rst-all"
    check "quic_and_tcp_spent_stay_on_the_fallback: the first flow goes by the fallback" "REPLY srv:qb.test from $DFB_SRC" \
        "$(qline "$(qc send="$tmp/qb.hex" recv=3)" 1)"
    wait_lines 'qb\.test' 66 60
    sleep 1
    check "quic_and_tcp_spent_stay_on_the_fallback: the TCP sweep lost all 66 ids" "65 1 0" \
        "$(learner_of 'qb\.test' | grep -c ' loss (rst)$') $(learner_of 'qb\.test' | grep -cxF 'silver:18 loss (warm-up)') $(learner_of 'qb\.test' | grep -c win)"
    check "quic_and_tcp_spent_stay_on_the_fallback: a new flow goes by the fallback" "REPLY srv:qb.test from $DFB_SRC" \
        "$(qline "$(qc send="$tmp/qb2.hex" recv=3)" 1)"
    check "quic_and_tcp_spent_stay_on_the_fallback: so does the next" "REPLY srv:qb.test from $DFB_SRC" \
        "$(qline "$(qc send="$tmp/qb3.hex" recv=3)" 1)"
    check "quic_and_tcp_spent_stay_on_the_fallback: none was refused" 0 "$(grep -c 'desync qb\.test: quic closed' "$LOG")"
    check "quic_and_tcp_spent_stay_on_the_fallback: one sweep per protocol was queued" 2 \
        "$(grep -c 'desync qb\.test: learner queued' "$LOG")"
    stop_tun
    qpath_off
}

case_quic_returns_to_the_fallback_when_tcp_is_lost() {
    quic_ready || return 0
    rm -f "$tmp/qr.bin"
    old=$(($(date +%s) - 72000))
    export DSY_AT=$old
    preload_closed "$tmp/qr.bin" qr.test 1:w
    unset DSY_AT
    qgen qr.test "$tmp/qr.hex"
    qgen qr.test "$tmp/qr2.hex" 2222222222222222
    start_tun "$tmp/qr.bin" 4660 --desync-fallback-mark $DFB
    fallback_up
    qpath_on
    silent_qpeer
    start_peer srv "qr.test=rst-all"
    check "quic_returns_to_the_fallback_when_tcp_is_lost: with TCP learned the flow is refused" REFUSED \
        "$(qline "$(qc send="$tmp/qr.hex" recv=2)" 1)"
    check "quic_returns_to_the_fallback_when_tcp_is_lost: the TCP flow ends on the fallback" "srv:qr.test from $DFB_SRC" \
        "$(client qr.test)"
    check "quic_returns_to_the_fallback_when_tcp_is_lost: its learned strategy lost" "golden:1 loss (rst)" \
        "$(strategies_of 'qr\.test' | oneline)"
    check "quic_returns_to_the_fallback_when_tcp_is_lost: a new QUIC flow goes by the fallback" \
        "REPLY srv:qr.test from $DFB_SRC" "$(qline "$(qc send="$tmp/qr2.hex" recv=3)" 1)"
    check "quic_returns_to_the_fallback_when_tcp_is_lost: the row shows the fallback" fallback "$(qrow_wait qr.test fallback)"
    last="$(dsy_of qr.test | grep -v '"proto"' | tail -n 1)"
    check "quic_returns_to_the_fallback_when_tcp_is_lost: the TCP row keeps the time of its win" "$old" \
        "$(printf '%s\n' "$last" | sed -n 's/.*"wins":1,.*"at":\([0-9]*\),.*/\1/p')"
    seen="$(printf '%s\n' "$last" | sed -n 's/.*"seen":\([0-9]*\),.*/\1/p')"
    check "quic_returns_to_the_fallback_when_tcp_is_lost: and says it was touched now" yes \
        "$([ "${seen:-0}" -ge $((old + 72000)) ] && echo yes || echo "no ($last)")"
    stop_tun
    qpath_off
}

case_a_quic_win_ends_the_refusal() {
    quic_ready || return 0
    rm -f "$tmp/qv.bin"
    preload_closed "$tmp/qv.bin" qv.test 1:w
    qgen qv.test "$tmp/qv.hex"
    qgen qv.test "$tmp/qv2.hex" 2222222222222222
    start_tun "$tmp/qv.bin" 4660 --desync-fallback-mark $DFB
    fallback_up
    qpath_on
    DSY_PROBE=answer
    start_qpeer
    DSY_PROBE=""
    check "a_quic_win_ends_the_refusal: the flow is refused" REFUSED "$(qline "$(qc send="$tmp/qv.hex" recv=2)" 1)"
    wait_qlines 'qv\.test' 1 5
    sleep 0.3
    check "a_quic_win_ends_the_refusal: it queued the QUIC learner, which won" 1 "$(qlearner_of 'qv\.test' | grep -c ' win (ok)$')"
    check "a_quic_win_ends_the_refusal: a new flow is answered from the WAN" "REPLY srv:qv.test from $WAN_SRC" \
        "$(qline "$(qc send="$tmp/qv2.hex" recv=3)" 1)"
    check "a_quic_win_ends_the_refusal: TCP was not queued" 0 "$(learner_of 'qv\.test' | wc -l)"
    stop_tun
    qpath_off
}

case_a_tcp_pin_counts_as_open() {
    quic_ready || return 0
    rm -f "$tmp/qp.bin"
    preload_closed "$tmp/qp.bin" qp.test
    preload_closed "$tmp/qp.bin" qp2.test 1:w
    qgen qp.test "$tmp/qp.hex"
    qgen qp.test "$tmp/qpb.hex" 2222222222222222
    qgen qp2.test "$tmp/qp2.hex"
    start_tun "$tmp/qp.bin" 4660 --desync-fallback-mark $DFB
    qpath_on
    silent_qpeer
    start_peer srv
    fallback_down
    sleep 1.5
    n="$(rows)"
    push_pins 'qp.test tcp=golden:1'
    sleep 1.5
    check "a_tcp_pin_counts_as_open: with the fallback down a pin sends no row" "$n" "$(rows)"
    push_pins 'qp.test -' pins
    fallback_up
    sleep 1.5
    check "a_tcp_pin_counts_as_open: the fallback edge sends each of the three rows once" "$((n + 3))" "$(rows)"
    check "a_tcp_pin_counts_as_open: without a pin the row shows the fallback" fallback "$(qrow_is qp.test)"
    push_pins 'qp.test tcp=golden:1'
    check "a_tcp_pin_counts_as_open: the pin alone turns the row to closed" closed "$(qrow_wait qp.test closed)"
    sleep 1.5
    check "a_tcp_pin_counts_as_open: and sends that row only" "$((n + 4))" "$(rows)"
    push_pins 'other.test tcp=golden:1' pins
    sleep 1.5
    check "a_tcp_pin_counts_as_open: a pin that changes no row sends none" "$((n + 4))" "$(rows)"
    check "a_tcp_pin_counts_as_open: and the flow is refused" REFUSED "$(qline "$(qc send="$tmp/qp.hex" recv=2)" 1)"

    check "a_tcp_pin_counts_as_open: a learned name without a pin shows closed" closed "$(qrow_is qp2.test)"
    push_pins 'qp2.test tcp=!' pins
    check "a_tcp_pin_counts_as_open: a pin two groups differ on is not open, learned or not" fallback \
        "$(qrow_wait qp2.test fallback)"
    push_pins 'qp2.test tcp=golden:1' pins
    check "a_tcp_pin_counts_as_open: a pin that resolves is" closed "$(qrow_wait qp2.test closed)"
    push_pins 'qp.test tcp=user:gone
qp2.test tcp=user:gone'
    check "a_tcp_pin_counts_as_open: a pin to no strategy is not" fallback "$(qrow_wait qp2.test fallback)"
    check "a_tcp_pin_counts_as_open: with a pin to no strategy the flow goes by the fallback" \
        "REPLY srv:qp.test from $DFB_SRC" "$(qline "$(qc send="$tmp/qpb.hex" recv=3)" 1)"
    check "a_tcp_pin_counts_as_open: also when TCP is learned" \
        "REPLY srv:qp2.test from $DFB_SRC" "$(qline "$(qc send="$tmp/qp2.hex" recv=3)" 1)"
    wait_qlines 'qp2\.test' 1 10
    check "a_tcp_pin_counts_as_open: only QUIC was queued for the pinned names" "1 1 0 0" \
        "$(grep -c 'desync qp\.test: learner queued' "$LOG") $(grep -c 'desync qp2\.test: learner queued' "$LOG") $(learner_of 'qp\.test' | wc -l) $(learner_of 'qp2\.test' | wc -l)"
    stop_tun
    qpath_off
}

case_a_quic_pin_is_not_refused() {
    quic_ready || return 0
    rm -f "$tmp/qo.bin"
    preload_closed "$tmp/qo.bin" qo.test 1:w
    qgen qo.test "$tmp/qo.hex"
    start_tun "$tmp/qo.bin" 4660 --desync-fallback-mark $DFB
    fallback_up
    qpath_on
    silent_qpeer
    check "a_quic_pin_is_not_refused: without a pin the row says closed" closed "$(qrow_is qo.test)"
    push_pins 'qo.test quic=none'
    check "a_quic_pin_is_not_refused: the pin takes closed off the row" fallback "$(qrow_wait qo.test fallback)"
    check "a_quic_pin_is_not_refused: the answer comes from the WAN" "REPLY srv:qo.test from $WAN_SRC" \
        "$(qline "$(qc send="$tmp/qo.hex" recv=3)" 1)"
    check "a_quic_pin_is_not_refused: by the pinned strategy" 1 \
        "$(grep -cE '^tunvless\[debug\]: desync qo\.test: pinned quic strategy none win \(ok\) in [0-9]+ ms$' "$LOG")"
    stop_tun
    qpath_off
}

case_quic_stays_on_the_fallback_when_tcp_froze() {
    quic_ready || return 0
    rm -f "$tmp/qx.bin"
    preload_closed "$tmp/qx.bin" qx.test 0:w
    "$PRE" "$tmp/qx.bin" chat.test 0:w || skip "preload chat"
    qgen qx.test "$tmp/qx.hex"
    qgen qx.test "$tmp/qx2.hex" 2222222222222222
    start_tun "$tmp/qx.bin" 4660 --desync-fallback-mark $DFB
    fallback_up
    qpath_on
    silent_qpeer
    start_peer echo
    ip netns exec dsd-s iptables -I INPUT -i vs -p tcp --dport 443 -m length --length 1190:1220 -j DROP
    check "quic_stays_on_the_fallback_when_tcp_froze: before the freeze the row says closed" closed "$(qrow_is qx.test)"
    echo_client chat.test 1 200 >/dev/null &
    chat=$!
    sleep 0.5
    check "quic_stays_on_the_fallback_when_tcp_froze: the TCP flow freezes" CLOSED "$(echo_client qx.test 1130 1)"
    kill "$chat" 2>/dev/null
    wait "$chat" 2>/dev/null
    wait_lines 'qx\.test' 1 5
    sleep 0.3
    check "quic_stays_on_the_fallback_when_tcp_froze: the learner wins with another strategy" "silver:17 win (ok)" \
        "$(learner_of 'qx\.test' | oneline)"
    check "quic_stays_on_the_fallback_when_tcp_froze: a new QUIC flow goes by the fallback" \
        "REPLY srv:qx.test from $DFB_SRC" "$(qline "$(qc send="$tmp/qx.hex" recv=3)" 1)"
    check "quic_stays_on_the_fallback_when_tcp_froze: the row shows the fallback" fallback "$(qrow_wait qx.test fallback)"
    wait_qlines 'qx\.test' 1 5
    check "quic_stays_on_the_fallback_when_tcp_froze: so does the next flow" \
        "REPLY srv:qx.test from $DFB_SRC" "$(qline "$(qc send="$tmp/qx2.hex" recv=3)" 1)"
    sleep 1
    check "quic_stays_on_the_fallback_when_tcp_froze: the learned TCP is not swept again" "silver:17 win (ok)" \
        "$(learner_of 'qx\.test' | oneline)"
    stop_tun
    qpath_off
}

case_quic_of_a_name_with_a_silent_fallback_keeps_its_row() {
    quic_ready || return 0
    rm -f "$tmp/qg.bin"
    preload_closed "$tmp/qg.bin" qg.test
    qgen qg.test "$tmp/qg.hex"
    qgen qg.test "$tmp/qg2.hex" 2222222222222222
    start_tun "$tmp/qg.bin" 4660 --desync-fallback-mark $DFB
    fallback_up
    qpath_on
    ip netns exec dsd-s iptables -A INPUT -s $DFB_SRC -p udp -j DROP
    silent_qpeer
    start_peer srv
    check "quic_of_a_name_with_a_silent_fallback_keeps_its_row: the fallback does not answer" TIMEOUT \
        "$(qline "$(qc send="$tmp/qg.hex" recv=2 sleep=4)" 1)"
    check "quic_of_a_name_with_a_silent_fallback_keeps_its_row: TCP is learned" "none win (ok)" \
        "$(learner_of 'qg\.test' | oneline)"
    check "quic_of_a_name_with_a_silent_fallback_keeps_its_row: the row says closed and names the fallback" \
        "closed with a via" "$(qrow_wait qg.test 'closed with a via')"
    check "quic_of_a_name_with_a_silent_fallback_keeps_its_row: a new flow is refused" REFUSED \
        "$(qline "$(qc send="$tmp/qg2.hex" recv=2)" 1)"
    stop_tun
    qpath_off
}

case_a_fallback_down_sends_the_recent_rows_only() {
    rm -f "$tmp/qw.bin"
    export DSY_AT=$(($(date +%s) - 1000))
    preload_closed "$tmp/qw.bin" qw.test 1:w
    unset DSY_AT
    i=0
    while [ $i -lt 32 ]; do
        "$PRE" "$tmp/qw.bin" n$i.test 1:w || skip "preload n$i"
        i=$((i + 1))
    done
    start_tun "$tmp/qw.bin" 4660 --desync-fallback-mark $DFB
    fallback_up
    start_peer srv
    sleep 1.5
    check "a_fallback_down_sends_the_recent_rows_only: an old name has no row" 0 "$(dsy_of qw.test | wc -l)"
    check "a_fallback_down_sends_the_recent_rows_only: its TCP leaves by the WAN" "srv:qw.test from $WAN_SRC" "$(client qw.test)"
    check "a_fallback_down_sends_the_recent_rows_only: the TCP win brings its QUIC row" closed "$(qrow_wait qw.test closed)"
    sleep 1.5
    n="$(rows)"
    q="$(qrows_of qw.test)"
    fallback_down
    sleep 1.5
    check "a_fallback_down_sends_the_recent_rows_only: 32 rows, the old QUIC one not among them" "$((n + 32)) $q" \
        "$(rows) $(qrows_of qw.test)"
    stop_tun
}

case_a_pin_change_reaches_an_old_row() {
    quic_ready || return 0
    rm -f "$tmp/qm.bin"
    export DSY_AT=$(($(date +%s) + 1000))
    i=0
    while [ $i -lt 32 ]; do
        "$PRE" "$tmp/qm.bin" n$i.test 1:w || skip "preload n$i"
        i=$((i + 1))
    done
    unset DSY_AT
    preload_closed "$tmp/qm.bin" qm.test 1:w
    preload_closed "$tmp/qm.bin" qm2.test 1:w
    qgen qm.test "$tmp/qm.hex"
    qgen qm.test "$tmp/qmb.hex" 2222222222222222
    qgen qm2.test "$tmp/qm2.hex"
    start_tun "$tmp/qm.bin" 4660 --desync-fallback-mark $DFB
    fallback_up
    qpath_on
    DSY_PROBE=icmp
    start_qpeer
    DSY_PROBE=""
    start_peer srv
    sleep 1.5
    check "a_pin_change_reaches_an_old_row: 32 newer names hide the row" 0 "$(dsy_of qm.test | wc -l)"
    check "a_pin_change_reaches_an_old_row: the flow is refused" REFUSED "$(qline "$(qc send="$tmp/qm.hex" recv=2)" 1)"
    wait_for "$LOG" 'desync qm\.test: learner found nothing' 30
    sleep 1.5
    check "a_pin_change_reaches_an_old_row: after the sweep the row says closed" closed "$(qrow_is qm.test)"
    n="$(rows)"
    push_pins 'qm.test tcp=user:gone'
    check "a_pin_change_reaches_an_old_row: a pin brings the row" fallback "$(qrow_wait qm.test fallback)"
    sleep 1.5
    check "a_pin_change_reaches_an_old_row: that one row" "$((n + 1))" "$(rows)"
    check "a_pin_change_reaches_an_old_row: the next flow goes by the fallback" "REPLY srv:qm.test from $DFB_SRC" \
        "$(qline "$(qc send="$tmp/qmb.hex" recv=3)" 1)"
    sleep 1.5
    check "a_pin_change_reaches_an_old_row: and brings none" "$((n + 1))" "$(rows)"

    check "a_pin_change_reaches_an_old_row: a TCP win of another old name" "srv:qm2.test from $WAN_SRC" \
        "$(client qm2.test)"
    check "a_pin_change_reaches_an_old_row: shows its QUIC closed" closed "$(qrow_wait qm2.test closed)"
    fallback_down
    check "a_pin_change_reaches_an_old_row: with the fallback down the first name is closed" closed "$(qrow_wait qm.test closed)"
    sleep 1.5
    n="$(rows)"
    check "a_pin_change_reaches_an_old_row: with the fallback down its QUIC is refused" REFUSED \
        "$(qline "$(qc send="$tmp/qm2.hex" recv=2)" 1)"
    push_pins 'other.test tcp=golden:1' pins
    sleep 1.5
    check "a_pin_change_reaches_an_old_row: and a pin sends no row" "$n" "$(rows)"
    stop_tun
    qpath_off
}

case_quic_returns_to_the_fallback_when_a_tcp_pin_freezes() {
    quic_ready || return 0
    rm -f "$tmp/qj.bin"
    preload_closed "$tmp/qj.bin" qj.test
    "$PRE" "$tmp/qj.bin" chat.test 0:w || skip "preload chat"
    qgen qj.test "$tmp/qj.hex"
    qgen qj.test "$tmp/qj2.hex" 2222222222222222
    start_tun "$tmp/qj.bin" 4660 --desync-fallback-mark $DFB
    fallback_up
    qpath_on
    silent_qpeer
    start_peer echo
    ip netns exec dsd-s iptables -I INPUT -i vs -p tcp --dport 443 -m length --length 1190:1220 -j DROP
    push_pins 'qj.test tcp=none'
    check "quic_returns_to_the_fallback_when_a_tcp_pin_freezes: with the pin the row says closed" closed "$(qrow_wait qj.test closed)"
    echo_client chat.test 1 200 >/dev/null &
    chat=$!
    sleep 0.5
    check "quic_returns_to_the_fallback_when_a_tcp_pin_freezes: the pinned flow is left alone" SILENT "$(echo_client qj.test 1130 1)"
    kill "$chat" 2>/dev/null
    wait "$chat" 2>/dev/null
    check "quic_returns_to_the_fallback_when_a_tcp_pin_freezes: its freeze is seen" 1 \
        "$(grep -c 'desync qj\.test: pinned strategy none loss (freeze)' "$LOG")"
    check "quic_returns_to_the_fallback_when_a_tcp_pin_freezes: the row shows the fallback within a minute" fallback \
        "$(qrow_wait qj.test fallback 65)"
    check "quic_returns_to_the_fallback_when_a_tcp_pin_freezes: a new QUIC flow goes by the fallback" \
        "REPLY srv:qj.test from $DFB_SRC" "$(qline "$(qc send="$tmp/qj.hex" recv=3)" 1)"
    check "quic_returns_to_the_fallback_when_a_tcp_pin_freezes: TCP was not queued" 0 "$(learner_of 'qj\.test' | wc -l)"
    push_pins 'qj.test tcp=golden:1'
    check "quic_returns_to_the_fallback_when_a_tcp_pin_freezes: another pin counts afresh" closed "$(qrow_wait qj.test closed)"
    check "quic_returns_to_the_fallback_when_a_tcp_pin_freezes: with it the flow is refused" REFUSED \
        "$(qline "$(qc send="$tmp/qj2.hex" recv=2)" 1)"
    push_pins 'qj.test tcp=none'
    check "quic_returns_to_the_fallback_when_a_tcp_pin_freezes: the frozen one is still remembered" fallback \
        "$(qrow_wait qj.test fallback)"
    stop_tun
    check "quic_returns_to_the_fallback_when_a_tcp_pin_freezes: nothing is saved for its TCP" 0 "$(DUMP "$tmp/qj.bin" qj.test total)"
    qpath_off
}

case_a_learned_alert_goes_to_the_fallback() {
    rm -f "$tmp/al.bin"
    for n in al al2 al3 al4; do "$PRE" "$tmp/al.bin" $n.test 6:w || skip "preload al"; done
    syn_counters
    start_tun "$tmp/al.bin" 4660 --desync-fallback-mark $DFB
    fallback_up
    DSY_PROBE=answer
    start_peer srv "al.test=alert-first:9,al2.test=alert-first:1,al3.test=alert-first:9,al4.test=alert-first:9"
    DSY_PROBE=""
    check "a_learned_alert_goes_to_the_fallback: the reply comes by the fallback within 1.5 s" yes \
        "$(reply_is "$(reply 198.18.0.5 443 al.test)" "srv:al.test from $DFB_SRC" 0 1.5)"
    check "a_learned_alert_goes_to_the_fallback: the learned strategy lost once" "golden:6 loss (alert)" \
        "$(strategies_of 'al\.test' | oneline)"
    fb_refuse
    check "a_learned_alert_goes_to_the_fallback: with the fallback refusing the flow races on" "srv:al2.test from $WAN_SRC" \
        "$(client al2.test)"
    check "a_learned_alert_goes_to_the_fallback: and the next strategy wins" "golden:6 loss (alert) win (ok)" \
        "$(strategies_of 'al2\.test' | sed '2s/^[^ ]* //' | oneline)"
    fallback_down
    syn_counters
    check "a_learned_alert_goes_to_the_fallback: with the fallback down the client gets the alert" "OTHER SSLError" \
        "$(reply 198.18.0.5 443 al3.test | cut -d' ' -f2-)"
    sleep 0.5
    check "a_learned_alert_goes_to_the_fallback: after one try" "golden:6 loss (alert)" "$(strategies_of 'al3\.test' | oneline)"
    check "a_learned_alert_goes_to_the_fallback: and no fallback SYN" 0 "$(scount dfbsyn)"
    stop_tun
    start_tun "$tmp/al.bin" 4660
    check "a_learned_alert_goes_to_the_fallback: without a fallback the client gets the alert" "OTHER SSLError" \
        "$(reply 198.18.0.5 443 al4.test | cut -d' ' -f2-)"
    check "a_learned_alert_goes_to_the_fallback: after one try there too" "golden:6 loss (alert)" \
        "$(strategies_of 'al4\.test' | oneline)"
    stop_tun
    ip netns exec dsd-s iptables -F INPUT
}

case_quic_closed_with_fallback_down_gets_icmp() {
    quic_ready || return 0
    rm -f "$tmp/qcd.bin"
    # shellcheck disable=SC2086
    "$PRE" "$tmp/qcd.bin" qcd.test quic $QCLOSED || skip "preload qcd"
    qgen qcd.test "$tmp/qcd.hex"
    start_tun "$tmp/qcd.bin" 4660 --desync-fallback-mark $DFB
    fallback_down
    qpath_on
    start_qpeer
    qcap_start "$tmp/qcd.cap" 3
    check "quic_closed_with_fallback_down_gets_icmp: the client sees a refusal" REFUSED \
        "$(qline "$(qc send="$tmp/qcd.hex" recv=2)" 1)"
    wait "$CAP" 2>/dev/null
    check "quic_closed_with_fallback_down_gets_icmp: ICMP 3/3 quoting the flow" "3 3 proto=17 dst=$SRV dport=443 len=56" \
        "$(grep -v READY "$tmp/qcd.cap" | tr '\n' '|' | sed 's/|$//')"
    check "quic_closed_with_fallback_down_gets_icmp: the server host sees no datagram" 0 "$(grep -c '^SEEN' "$tmp/qpeer.out")"
    stop_tun
    qpath_off
}

case_quic_junk_reply_is_not_a_win() {
    quic_ready || return 0
    rm -f "$tmp/qj.bin"
    qgen qj.test "$tmp/qj.hex"
    start_tun "$tmp/qj.bin" 4660 --desync-fallback-mark $DFB
    fallback_up
    qpath_on
    start_qpeer "qj.test=junk"
    check "quic_junk_reply_is_not_a_win: the flow goes by the fallback" "REPLY srv:qj.test from $DFB_SRC" \
        "$(qline "$(qc send="$tmp/qj.hex" recv=3)" 1)"
    wait_qlines 'qj\.test' 1 8
    stop_tun
    check "quic_junk_reply_is_not_a_win: the probe got text and a wrongly keyed Initial" yes \
        "$([ "$(grep -c '^JUNK' "$tmp/qpeer.out")" -ge 1 ] && echo yes || echo no)"
    check "quic_junk_reply_is_not_a_win: the learner waited the trial out and lost" "none loss (silent)" \
        "$(qlearner_of 'qj\.test' | head -n 1)"
    check "quic_junk_reply_is_not_a_win: nothing won" 0 "$(qlearner_of 'qj\.test' | grep -c win)"
    qpath_off
}

case_quic_open_name_with_udp_less_fallback_stays_open() {
    quic_ready || return 0
    rm -f "$tmp/qo.bin"
    qgen qo.test "$tmp/qo.hex"
    qgen qo.test "$tmp/qo2.hex" 6666666666666666
    start_tun "$tmp/qo.bin" 4660 --desync-fallback-mark $DFB
    fallback_up
    qpath_on
    ip netns exec dsd-s iptables -A INPUT -s $DFB_SRC -p udp -j DROP
    start_qpeer
    qcap_start "$tmp/qo.cap" 11
    out="$(qc send="$tmp/qo.hex" recv=6.5)"
    out2="$(qc send="$tmp/qo2.hex" recv=3)"
    wait "$CAP" 2>/dev/null
    check "quic_open_name_with_udp_less_fallback_stays_open: the learner learned the name" "none win (ok)" \
        "$(qlearner_of 'qo\.test' | oneline)"
    check "quic_open_name_with_udp_less_fallback_stays_open: the silent trial hands the flow to the race" \
        "REPLY srv:qo.test from $WAN_SRC" "$(qline "$out" 1)"
    check "quic_open_name_with_udp_less_fallback_stays_open: at 5 s" yes "$(qtime "$out" 1 4.9 5.6)"
    check "quic_open_name_with_udp_less_fallback_stays_open: a new flow of the name wins from the WAN" \
        "REPLY srv:qo.test from $WAN_SRC" "$(qline "$out2" 1)"
    check "quic_open_name_with_udp_less_fallback_stays_open: both by the learned id" "none win (ok) none win (ok)" \
        "$(qstrategies_of 'qo\.test' | oneline)"
    check "quic_open_name_with_udp_less_fallback_stays_open: no ICMP" 0 "$(grep -vc READY "$tmp/qo.cap")"
    check "quic_open_name_with_udp_less_fallback_stays_open: the name is never closed" 0 \
        "$(grep -c 'desync qo\.test: quic closed' "$LOG")"
    stop_tun
    qpath_off
}

case_quic_fallback_edge_mid_trial_keeps_the_name_open() {
    quic_ready || return 0
    rm -f "$tmp/qe.bin"
    qgen qe.test "$tmp/qe.hex"
    qgen qe.test "$tmp/qe2.hex" 7777777777777777
    qgen qn.test "$tmp/qn.hex"
    start_tun "$tmp/qe.bin" 4660 --desync-fallback-mark $DFB
    fallback_up
    qpath_on
    ip netns exec dsd-s iptables -A INPUT -s $DFB_SRC -p udp -j DROP
    DSY_PROBE=silent
    start_qpeer
    DSY_PROBE=""
    qc send="$tmp/qe.hex" recv=7 >"$tmp/qe.out" &
    qp=$!
    sleep 2
    fallback_down
    wait $qp
    out="$(cat "$tmp/qe.out")"
    check "quic_fallback_edge_mid_trial_keeps_the_name_open: a fallback down at 2 s leaves the flow to the race" \
        "REPLY srv:qe.test from $WAN_SRC" "$(qline "$out" 1)"
    check "quic_fallback_edge_mid_trial_keeps_the_name_open: at 5 s" yes "$(qtime "$out" 1 4.9 5.6)"
    check "quic_fallback_edge_mid_trial_keeps_the_name_open: the name stays open with the fallback down" \
        "REPLY srv:qe.test from $WAN_SRC" "$(qline "$(qc send="$tmp/qe2.hex" recv=3)" 1)"
    fallback_up
    qc send="$tmp/qn.hex" recv=7 >"$tmp/qn.out" &
    qp=$!
    sleep 1
    fallback_down
    sleep 1
    fallback_up
    wait $qp
    out="$(cat "$tmp/qn.out")"
    check "quic_fallback_edge_mid_trial_keeps_the_name_open: a down-up edge at 1-2 s leaves the flow to the race" \
        "REPLY srv:qn.test from $WAN_SRC" "$(qline "$out" 1)"
    check "quic_fallback_edge_mid_trial_keeps_the_name_open: at 5 s too" yes "$(qtime "$out" 1 4.9 5.6)"
    check "quic_fallback_edge_mid_trial_keeps_the_name_open: each trial ends in the fallback's loss" "1 1" \
        "$(grep -c 'desync qe\.test: fallback loss (silent)' "$LOG") $(grep -c 'desync qn\.test: fallback loss (silent)' "$LOG")"
    check "quic_fallback_edge_mid_trial_keeps_the_name_open: no name is closed" 0 "$(grep -c 'quic closed' "$LOG")"
    stop_tun
    qpath_off
}

case_quic_datagrams_after_the_hello_reach_the_fallback_in_order() {
    quic_ready || return 0
    rm -f "$tmp/qb.bin"
    qgen qb.test "$tmp/qb.hex"
    printf '40%s\n' "$(printf '7a%.0s' $(seq 1 60))" >>"$tmp/qb.hex"
    start_tun "$tmp/qb.bin" 4660 --desync-fallback-mark $DFB
    fallback_up
    qpath_on
    DSY_PROBE=silent
    start_qpeer
    DSY_PROBE=""
    check "quic_datagrams_after_the_hello_reach_the_fallback_in_order: the flow goes by the fallback" \
        "REPLY srv:qb.test from $DFB_SRC" "$(qline "$(qc send="$tmp/qb.hex" recv=3)" 1)"
    want="$(python3 -I -c 'import hashlib, sys; print(" ".join(hashlib.sha256(bytes.fromhex(l.strip())).hexdigest()[:16] for l in open(sys.argv[1]) if l.strip()))' "$tmp/qb.hex")"
    check "quic_datagrams_after_the_hello_reach_the_fallback_in_order: the Initial and the next datagram, in order" \
        "$want" "$(sed -n "s/^SEEN $DFB_SRC [0-9]* h=//p" "$tmp/qpeer.out" | oneline)"
    stop_tun
    qpath_off
}

case_quic_learned_extra_attempt_with_fallback_down() {
    quic_ready || return 0
    rm -f "$tmp/qx.bin"
    "$PRE" "$tmp/qx.bin" qx.test quic 1 1 1 11:w || skip "preload qx"
    qgen qx.test "$tmp/qx.hex"
    start_tun "$tmp/qx.bin" 4660 --desync-fallback-mark $DFB
    fallback_down
    qpath_on
    start_qpeer "qx.test=silent-first:4"
    out="$(qc send="$tmp/qx.hex" recv=3)"
    check "quic_learned_extra_attempt_with_fallback_down: the fourth play answers from the WAN" \
        "REPLY srv:qx.test from $WAN_SRC" "$(qline "$out" 1)"
    check "quic_learned_extra_attempt_with_fallback_down: the learned id and three race ids" \
        "quic:11 loss (silent) quic:1 loss (silent) none loss (silent) quic:25 win (ok)" "$(qstrategies_of 'qx\.test' | oneline)"
    stop_tun
    qpath_off
}

case_quic_learner_sweeps_26_ids() {
    quic_ready || return 0
    rm -f "$tmp/qz.bin"
    qgen qz.test "$tmp/qz.hex"
    start_tun "$tmp/qz.bin" 4660 --desync-fallback-mark $DFB
    fallback_up
    qpath_on
    DSY_PROBE=icmp
    start_qpeer
    DSY_PROBE=""
    check "quic_learner_sweeps_26_ids: the flow goes by the fallback" "REPLY srv:qz.test from $DFB_SRC" \
        "$(qline "$(qc send="$tmp/qz.hex" recv=3)" 1)"
    wait_qlines 'qz\.test' 27 15
    check "quic_learner_sweeps_26_ids: ids 0 to 25, each refused by ICMP" "$({ echo none; seq 1 25 | sed 's/^/quic:/'; } | sed 's/$/ loss (icmp)/' | sort | oneline)" \
        "$(qlearner_of 'qz\.test' | sort | oneline)"
    check "quic_learner_sweeps_26_ids: nothing skipped" 0 "$(grep -c 'desync qz\.test: learner quic strategy [a-z0-9:_-]* skipped' "$LOG")"
    stop_tun
    qpath_off
}

case_quic_closed_name_with_failed_fallback_dial_is_refused() {
    quic_ready || return 0
    rm -f "$tmp/qk.bin"
    # shellcheck disable=SC2086
    "$PRE" "$tmp/qk.bin" qk.test quic $QCLOSED || skip "preload qk"
    qgen qk.test "$tmp/qk.hex"
    start_tun "$tmp/qk.bin" 4660 --desync-fallback-mark $DFB
    fallback_up
    qpath_on
    start_qpeer
    ip netns exec dsd-r ip route replace blackhole default table 200
    out="$(qc send="$tmp/qk.hex" recv=1 send="$tmp/qk.hex" recv=1)"
    ip netns exec dsd-r ip route replace default via 10.79.0.2 dev fb1 table 200
    check "quic_closed_name_with_failed_fallback_dial_is_refused: the dial is logged as the fallback's loss" 1 \
        "$(grep -c 'desync qk\.test: fallback loss (connect)' "$LOG")"
    check "quic_closed_name_with_failed_fallback_dial_is_refused: the first burst gets nothing" TIMEOUT "$(qline "$out" 1)"
    check "quic_closed_name_with_failed_fallback_dial_is_refused: the next datagram is refused" REFUSED "$(qline "$out" 2)"
    check "quic_closed_name_with_failed_fallback_dial_is_refused: no client datagram reached the WAN" 0 \
        "$(seen_from $WAN_SRC "$(qhash "$tmp/qk.hex")")"
    stop_tun
    qpath_off
}

case_quic_fallback_down_before_the_trial_is_armed_keeps_the_name_open() {
    quic_ready || return 0
    command -v gdb >/dev/null 2>&1 || { echo "desync-fallback: no gdb — the arming-window case not run"; return 0; }
    rm -f "$tmp/qa.bin"
    qgen qa.test "$tmp/qa.hex"
    qgen qa.test "$tmp/qa2.hex" 8888888888888888
    start_tun "$tmp/qa.bin" 4660 --desync-fallback-mark $DFB
    fallback_up
    qpath_on
    ip netns exec dsd-s iptables -A INPUT -s $DFB_SRC -p udp -j DROP
    DSY_PROBE=silent
    start_qpeer
    DSY_PROBE=""
    printf '%s\n' 'set pagination off' 'set debuginfod enabled off' 'break dsy_dial if $edx != 0' 'commands' 'silent' \
        'call (void)desync_tunnel_fallback(0)' 'delete' 'detach' 'end' 'continue' >"$tmp/qa.gdbx"
    gdb -q -batch -p "$TP" -x "$tmp/qa.gdbx" >"$tmp/qa.gdb" 2>&1 &
    gp=$!
    wait_for "$tmp/qa.gdb" 'Breakpoint 1 at' 10
    out="$(qc send="$tmp/qa.hex" recv=6)"
    wait $gp 2>/dev/null
    check "quic_fallback_down_before_the_trial_is_armed_keeps_the_name_open: the down came between the choice and the arming" \
        "learner fallback" "$(sed -n 's/.*desync qa\.test: \(learner\) queued.*/\1/p; s/.*desync \(fallback\) down.*/\1/p' "$LOG" | oneline)"
    check "quic_fallback_down_before_the_trial_is_armed_keeps_the_name_open: the flow goes to the race at once" \
        "REPLY srv:qa.test from $WAN_SRC" "$(qline "$out" 1)"
    check "quic_fallback_down_before_the_trial_is_armed_keeps_the_name_open: within 0.5 s" yes "$(qtime "$out" 1 0 0.5)"
    check "quic_fallback_down_before_the_trial_is_armed_keeps_the_name_open: logged as the fallback's loss" 1 \
        "$(grep -c 'desync qa\.test: fallback loss (down)' "$LOG")"
    check "quic_fallback_down_before_the_trial_is_armed_keeps_the_name_open: the name stays open" \
        "REPLY srv:qa.test from $WAN_SRC" "$(qline "$(qc send="$tmp/qa2.hex" recv=3)" 1)"
    check "quic_fallback_down_before_the_trial_is_armed_keeps_the_name_open: no name is closed" 0 \
        "$(grep -c 'quic closed' "$LOG")"
    stop_tun
    qpath_off
}

case_card_rows_learning_then_desync() {
    rm -f "$tmp/cr.bin"
    ip netns exec dsd-s iptables -A INPUT -s $WAN_SRC -p tcp --syn -j DROP
    start_tun "$tmp/cr.bin" 4660 --desync-fallback-mark $DFB
    fallback_up
    start_peer srv
    check "card_rows_learning_then_desync: the flow goes by the fallback" "srv:card.test from $DFB_SRC" "$(client card.test)"
    wait_for "$EV" '"key":"card.test".*"learning":true' 3
    check "card_rows_learning_then_desync: the queued name is shown learning before any verdict" \
        '"id":"none","wins":0,"losses":0,"via":"fallback","learning":true' \
        "$(dsy_of card.test | head -n 1 | sed 's/^{"type":"dsy","key":"card.test",//; s/,"at":[0-9]*,"seen":[0-9]*//; s/,"keys":[0-9]*}$//')"
    ip netns exec dsd-s iptables -F INPUT
    wait_for "$EV" '"key":"card.test".*"via":"desync"' 15
    check "card_rows_learning_then_desync: the learned name is shown as desync with its win" 1 \
        "$(dsy_of card.test | tail -n 1 | grep -c '"wins":1,"losses":0,"at":[0-9]*,"seen":[0-9]*,"via":"desync","keys":[0-9]*}$')"
    check "card_rows_learning_then_desync: no row carries both" 0 "$(dsy_of card.test | grep -c 'desync.*learning')"
    n="$(dsy_of card.test | wc -l)"
    printf 'fallback down\n' >&7
    dsy_more card.test "$n"
    check "card_rows_learning_then_desync: a learned row keeps via desync with the fallback down" 1 \
        "$(dsy_of card.test | tail -n 1 | grep -c '"via":"desync","keys"')"
    stop_tun
}

case_the_learner_reports_own_strategies() {
    rm -f "$tmp/own.bin"
    mkdir -p "$tmp/own"
    printf '%s\n' --lua-desync=multisplit:pos=7 >"$tmp/own/seven"
    start_tun "$tmp/own.bin" 4660 --desync-strategies "$tmp/own" --desync-fallback-mark $DFB
    fallback_up
    start_peer srv "own.test=cut:7"
    check "the_learner_reports_own_strategies: the flow goes by the fallback" "srv:own.test from $DFB_SRC" "$(client own.test)"
    wait_for "$EV" '"type":"dsyown".*"tried":1' 20
    check "the_learner_reports_own_strategies: the plain hello, then the own strategy" "none loss (rst) user:seven win (ok)" \
        "$(learner_of 'own\.test' | oneline)"
    check "the_learner_reports_own_strategies: its stats" \
        '{"type":"dsyown","id":"user:seven","tried":1,"won":1,"names":["own.test"]}' "$(grep '"type":"dsyown"' "$EV" | tail -n 1)"
    stop_tun
}

own_syn_on() {
    mkdir -p "$tmp/syn"
    printf '%s\n' '--lua-desync=syndata --payload=tls_client_hello --lua-desync=multisplit:pos=7' >"$tmp/syn/syn"
    ip netns exec dsd-r sysctl -qw net.ipv4.tcp_timestamps=2 || skip "tcp_timestamps"
    ip netns exec dsd-r tc qdisc add dev vr2 root netem delay 3ms || skip "netem"
    ip netns exec dsd-s iptables -A INPUT -s $WAN_SRC -p tcp --syn --dport 443 -m length --length 76 -m comment --comment ownsyn
}
own_syn_off() {
    stop_tun
    ip netns exec dsd-s iptables -F INPUT
    ip netns exec dsd-r tc qdisc del dev vr2 root
    ip netns exec dsd-r sysctl -qw net.ipv4.tcp_timestamps=1
}

case_the_race_dials_again_for_its_own_syn() {
    rm -f "$tmp/sr.bin"
    own_syn_on
    start_tun "$tmp/sr.bin" 4660 --desync-strategies "$tmp/syn"
    start_peer srv "own.test=cut:7"
    for n in 1 2; do
        check "the_race_dials_again_for_its_own_syn: flow $n opens" "srv:own.test from $WAN_SRC" "$(client own.test)"
        check "the_race_dials_again_for_its_own_syn: flow $n, the early dial and its own" "$((n * 2)) $n" "$(accepts) $(scount ownsyn)"
    done
    check "the_race_dials_again_for_its_own_syn: nothing else is played" "none loss (rst) user:syn win (ok) user:syn win (ok)" \
        "$(strategies_of 'own\.test' | oneline)"
    own_syn_off
}

case_the_learner_opens_with_its_own_syn() {
    rm -f "$tmp/sl.bin"
    own_syn_on
    start_tun "$tmp/sl.bin" 4660 --desync-strategies "$tmp/syn" --desync-fallback-mark $DFB
    fallback_up
    start_peer srv "own.test=cut:7"
    check "the_learner_opens_with_its_own_syn: the flow goes by the fallback" "srv:own.test from $DFB_SRC" "$(client own.test)"
    wait_for "$LOG" 'own\.test: learner strategy user:syn win' 20
    check "the_learner_opens_with_its_own_syn: the plain hello, then the own strategy" "none loss (rst) user:syn win (ok)" \
        "$(learner_of 'own\.test' | oneline)"
    check "the_learner_opens_with_its_own_syn: one SYN of its own" 1 "$(scount ownsyn)"
    check "the_learner_opens_with_its_own_syn: the next flow plays it on the WAN" "srv:own.test from $WAN_SRC" "$(client own.test)"
    check "the_learner_opens_with_its_own_syn: with a SYN of its own" 2 "$(scount ownsyn)"
    own_syn_off
}

case_a_pin_opens_with_its_own_syn() {
    rm -f "$tmp/sp.bin"
    own_syn_on
    start_tun "$tmp/sp.bin" 4660 --desync-strategies "$tmp/syn" --desync-fallback-mark $DFB
    fallback_up
    start_peer srv "own.test=cut:7"
    push_pins 'own.test tcp=user:syn'
    check "a_pin_opens_with_its_own_syn: the first connect opens" "srv:own.test from $WAN_SRC" "$(client own.test)"
    check "a_pin_opens_with_its_own_syn: one connection, one SYN of its own" "1 1" "$(accepts) $(scount ownsyn)"
    own_syn_off
}

own_flow_dies() {
    ip netns exec dsd-s iptables -I INPUT -s $WAN_SRC -p tcp --syn --dport 443 -m length --length 76 -j DROP
    ip netns exec dsd-s iptables -I INPUT -s $WAN_SRC -p tcp --syn --dport 443 -m hashlimit --hashlimit-name own --hashlimit-mode srcip,srcport \
        --hashlimit-above 1/hour --hashlimit-burst 1 -j DROP || skip "iptables hashlimit"
}

case_a_failed_handshake_is_a_loss_of_its_own() {
    rm -f "$tmp/sf.bin"
    own_syn_on
    ip netns exec dsd-s iptables -A INPUT -s $WAN_SRC -p tcp --syn --dport 443 -m length --length 60 \
        -m statistic --mode nth --every 3 --packet 1 -j REJECT --reject-with tcp-reset || skip "iptables statistic"
    ip netns exec dsd-s iptables -A INPUT -s $WAN_SRC -p tcp --syn --dport 443 -m length --length 76 -j DROP
    start_tun "$tmp/sf.bin" 4660 --desync-strategies "$tmp/syn"
    start_peer srv "own.test=cut:1"
    check "a_failed_handshake_is_a_loss_of_its_own: the flow opens without it" "srv:own.test from $WAN_SRC" "$(client own.test)"
    check "a_failed_handshake_is_a_loss_of_its_own: the journal says why" 1 \
        "$(grep -cxF 'tunvless[debug]: desync own.test: strategy user:syn skipped, its handshake failed: connect' "$LOG")"
    check "a_failed_handshake_is_a_loss_of_its_own: the server answers without it, so it is a loss" \
        "none loss (rst) user:syn loss (connect) silver:17 loss (rst) golden:1 win (ok)" "$(strategies_of 'own\.test' | oneline)"
    own_syn_off
}

case_a_learned_handshake_that_stops_is_forgotten() {
    rm -f "$tmp/sg.bin"
    own_syn_on
    start_tun "$tmp/sg.bin" 4660 --desync-strategies "$tmp/syn"
    start_peer srv "own.test=cut:7"
    client own.test >/dev/null
    check "a_learned_handshake_that_stops_is_forgotten: learned" "none loss (rst) user:syn win (ok)" "$(strategies_of 'own\.test' | oneline)"
    own_flow_dies
    start_peer srv "own.test=cut:1,other.test=cut:1"
    check "a_learned_handshake_that_stops_is_forgotten: the first flow opens after one wait of 3 s" yes \
        "$(in_window "$(timed 198.18.0.5 own.test)" OPEN 3.0 4.0)"
    check "a_learned_handshake_that_stops_is_forgotten: the next one does not wait" yes \
        "$(in_window "$(timed 198.18.0.5 own.test)" OPEN 0 1.0)"
    check "a_learned_handshake_that_stops_is_forgotten: another name does not wait" yes \
        "$(in_window "$(timed 198.18.0.5 other.test)" OPEN 0 1.0)"
    check "a_learned_handshake_that_stops_is_forgotten: one loss" 1 "$(strategies_of 'own\.test' | grep -cxF 'user:syn loss (connect)')"
    own_syn_off
}

case_a_flow_waits_for_one_handshake() {
    rm -f "$tmp/sk.bin"
    own_syn_on
    own_flow_dies
    mkdir -p "$tmp/syn3"
    for n in 1 2 3; do printf '%s\n' "--lua-desync=syndata --payload=tls_client_hello --lua-desync=multisplit:pos=$((n + 7))" >"$tmp/syn3/s$n"; done
    start_tun "$tmp/sk.bin" 4660 --desync-strategies "$tmp/syn3"
    start_peer srv "own.test=cut:1"
    check "a_flow_waits_for_one_handshake: three strategies whose SYN is dropped cost 3 s" yes \
        "$(in_window "$(timed 198.18.0.5 own.test)" OPEN 3.0 4.0)"
    own_syn_off
}

case_a_learned_handshake_that_stops_goes_to_the_fallback() {
    rm -f "$tmp/sh.bin"
    own_syn_on
    start_tun "$tmp/sh.bin" 4660 --desync-strategies "$tmp/syn" --desync-fallback-mark $DFB
    fallback_up
    start_peer srv "own.test=cut:7"
    client own.test >/dev/null
    wait_for "$LOG" 'own\.test: learner strategy user:syn win' 20
    own_flow_dies
    start_peer srv "own.test=rst-all"
    check "a_learned_handshake_that_stops_goes_to_the_fallback: the first flow, after one wait of 3 s" yes \
        "$(in_window "$(timed 198.18.0.7 own.test)" OPEN 3.0 4.0)"
    wait_for "$LOG" 'own\.test: learner strategy user:syn loss (connect)' 20
    check "a_learned_handshake_that_stops_goes_to_the_fallback: the next one does not wait" yes \
        "$(in_window "$(timed 198.18.0.7 own.test)" OPEN 0 1.0)"
    check "a_learned_handshake_that_stops_goes_to_the_fallback: the learner takes the loss" "0 1" \
        "$(strategies_of 'own\.test' | grep -cxF 'user:syn loss (connect)') $(learner_of 'own\.test' | grep -cxF 'user:syn loss (connect)')"
    own_syn_off
}

case_a_direct_path_that_is_down_costs_no_strategy() {
    rm -f "$tmp/so.bin"
    own_syn_on
    start_tun "$tmp/so.bin" 4660 --desync-strategies "$tmp/syn" --desync-fallback-mark $DFB
    fallback_up
    start_peer srv "own.test=cut:7"
    client own.test >/dev/null
    wait_for "$LOG" 'own\.test: learner strategy user:syn win' 20
    ip netns exec dsd-s iptables -I INPUT -s $WAN_SRC -p tcp --syn --dport 443 -j DROP
    check "a_direct_path_that_is_down_costs_no_strategy: the flow goes by the fallback" "srv:own.test from $DFB_SRC" "$(client own.test)"
    wait_for "$LOG" 'own\.test: learner found nothing' 40
    ip netns exec dsd-s iptables -D INPUT -s $WAN_SRC -p tcp --syn --dport 443 -j DROP
    check "a_direct_path_that_is_down_costs_no_strategy: the next one opens with it" "srv:own.test from $WAN_SRC" "$(client own.test)"
    check "a_direct_path_that_is_down_costs_no_strategy: no loss of its own" "user:syn win (ok)" "$(strategies_of 'own\.test' | oneline)"
    own_syn_off
}

case_a_dead_server_costs_no_strategy() {
    rm -f "$tmp/si.bin"
    own_syn_on
    start_tun "$tmp/si.bin" 4660 --desync-strategies "$tmp/syn"
    start_peer srv "own.test=cut:7"
    client own.test >/dev/null
    ip netns exec dsd-s iptables -I INPUT -s $WAN_SRC -p tcp --syn --dport 443 -j DROP
    client own.test >/dev/null
    ip netns exec dsd-s iptables -D INPUT -s $WAN_SRC -p tcp --syn --dport 443 -j DROP
    check "a_dead_server_costs_no_strategy: the name still opens with it" "srv:own.test from $WAN_SRC" "$(client own.test)"
    check "a_dead_server_costs_no_strategy: no loss of its own" "none loss (rst) user:syn win (ok) user:syn win (ok)" \
        "$(strategies_of 'own\.test' | grep -v 'none loss (timeout)' | oneline)"
    own_syn_off
}

case_the_learner_counts_a_failed_handshake() {
    rm -f "$tmp/sj.bin"
    own_syn_on
    own_flow_dies
    start_tun "$tmp/sj.bin" 4660 --desync-strategies "$tmp/syn" --desync-fallback-mark $DFB
    fallback_up
    start_peer srv "own.test=cut:1"
    client own.test >/dev/null
    wait_for "$LOG" 'own\.test: learner strategy [a-z]*:[a-z0-9]* win' 20
    check "the_learner_counts_a_failed_handshake: a loss, then the next strategy wins" "none loss (rst) user:syn loss (connect) silver:17 loss (rst) golden:1 win (ok)" \
        "$(learner_of 'own\.test' | oneline)"
    own_syn_off
}

ECHO='
import hashlib, os, socket, ssl, sys
size = int(sys.argv[2])
ctx = ssl.create_default_context()
ctx.check_hostname = False
ctx.verify_mode = ssl.CERT_NONE
s = socket.create_connection(("198.18.0.5", 443), 10)
s.settimeout(20)
t = ctx.wrap_socket(s, server_hostname=sys.argv[1])
hello, body, got = t.recv(256), os.urandom(size), b""
for at in range(0, size, 65536):
    t.sendall(body[at:at + 65536])
    while len(got) < min(size, at + 65536):
        d = t.recv(65536)
        if not d:
            sys.exit("closed after %d" % len(got))
        got += d
same = hashlib.sha256(got).digest() == hashlib.sha256(body).digest()
print(hello.decode().strip(), len(got), "same" if same else "BROKEN")
'
echoed() { ip netns exec dsd-c timeout 40 python3 -I -c "$ECHO" "$1" 3145728 2>&1 | tail -n 1; }
GV=rr1---sn-x.googlevideo.com
GV_RE='rr1---sn-x\.googlevideo\.com'
files_of() { find "/proc/$TP/fd" -mindepth 1 2>/dev/null | wc -l; }
files_back_to() {
    n=0
    while [ "$(files_of)" != "$1" ] && [ $n -lt 50 ]; do
        sleep 0.1
        n=$((n + 1))
    done
    files_of
}
answers_to() { grep -c "^NAME $1 from $WAN_SRC answer$" "$tmp/peer.out"; }

case_a_warm_up_opens_a_closed_node() {
    rm -f "$tmp/wu.bin"
    start_tun "$tmp/wu.bin" 4660
    start_peer srv "$GV=window-dpi"
    was="$(files_of)"
    check "a_warm_up_opens_a_closed_node: 3 MB come back" "srv:$GV from $WAN_SRC 3145728 same" "$(echoed $GV)"
    check "a_warm_up_opens_a_closed_node: right after the zeros" "silver:19 loss (deadline) silver:18 win (ok)" \
        "$(strategies_of "$GV_RE" | oneline)"
    check "a_warm_up_opens_a_closed_node: two connections were answered" 2 "$(answers_to $GV)"
    echoed $GV >"$tmp/wu1" &
    J1=$!
    echoed $GV >"$tmp/wu2" &
    J2=$!
    wait $J1 $J2
    check "two_flows_warm_up_at_once: 3 MB come back to each" "srv:$GV from $WAN_SRC 3145728 same srv:$GV from $WAN_SRC 3145728 same" \
        "$(cat "$tmp/wu1" "$tmp/wu2" | oneline)"
    check "two_flows_warm_up_at_once: nothing else is played" "3 1 6" \
        "$(strategies_of "$GV_RE" | grep -cxF 'silver:18 win (ok)') $(strategies_of "$GV_RE" | grep -c loss) $(answers_to $GV)"
    check "a_warm_up_opens_a_closed_node: no descriptor is left" "$was" "$(files_back_to "$was")"
    stop_tun
}

case_a_failed_warm_up_is_a_loss_of_the_strategy() {
    rm -f "$tmp/wf.bin"
    "$PRE" "$tmp/wf.bin" $GV 63:w || skip "preload wf"
    start_tun "$tmp/wf.bin" 4660
    start_peer srv "$GV=silent-first:2"
    was="$(files_of)"
    check "a_failed_warm_up_is_a_loss_of_the_strategy: the flow opens without it after two waits of 1 s" yes \
        "$(in_window "$(timed 198.18.0.5 $GV)" OPEN 2.0 3.5)"
    check "a_failed_warm_up_is_a_loss_of_the_strategy" "silver:18 loss (warm-up) silver:19 win (ok)" "$(strategies_of "$GV_RE" | oneline)"
    check "a_failed_warm_up_is_a_loss_of_the_strategy: it was not skipped" 0 "$(grep -c "skipped" "$LOG")"
    check "a_failed_warm_up_is_a_loss_of_the_strategy: no descriptor is left" "$was" "$(files_back_to "$was")"
    stop_tun
}

case_the_learner_counts_a_failed_warm_up() {
    rm -f "$tmp/wl.bin"
    start_tun "$tmp/wl.bin" 4660 --desync-fallback-mark $DFB
    fallback_up
    start_peer srv "$GV=silent-first:4"
    check "the_learner_counts_a_failed_warm_up: the flow goes by the fallback" "srv:$GV from $DFB_SRC" "$(client $GV)"
    wait_for "$LOG" "$GV_RE: learner strategy silver:20 win" 20
    check "the_learner_counts_a_failed_warm_up" "none loss (silent) silver:19 loss (silent) silver:18 loss (warm-up) silver:20 win (ok)" \
        "$(learner_of "$GV_RE" | oneline)"
    stop_tun
}

case_the_learner_finds_a_warm_up() {
    rm -f "$tmp/wg.bin"
    start_tun "$tmp/wg.bin" 4660 --desync-fallback-mark $DFB
    fallback_up
    start_peer srv "$GV=window-dpi"
    check "the_learner_finds_a_warm_up: the flow goes by the fallback" "srv:$GV from $DFB_SRC" "$(client $GV)"
    wait_for "$LOG" "$GV_RE: learner strategy silver:18" 20
    check "the_learner_finds_a_warm_up" "none loss (silent) silver:19 loss (silent) silver:18 win (ok)" "$(learner_of "$GV_RE" | oneline)"
    check "the_learner_finds_a_warm_up: the next flow plays it" "srv:$GV from $WAN_SRC" "$(client $GV)"
    stop_tun
}

case_a_warm_up_without_a_connection_waits_for_the_address() {
    rm -f "$tmp/ww.bin"
    own_syn_on
    mkdir -p "$tmp/wsyn"
    printf '%s\n' '--lua-desync=wssize:wsize=1:scale=1:warm --lua-desync=syndata --payload=tls_client_hello --lua-desync=multisplit:pos=7' >"$tmp/wsyn/warm"
    DSY_STRATEGIES="$tmp/wsyn" "$PRE" "$tmp/ww.bin" $GV 66:w || skip "preload ww"
    start_tun "$tmp/ww.bin" 4660 --desync-strategies "$tmp/wsyn" --desync-fallback-mark $DFB
    fallback_up
    start_peer srv "$GV=window-dpi"
    ip netns exec dsd-s iptables -I INPUT -s $WAN_SRC -p tcp --syn --dport 443 -j DROP
    check "a_warm_up_without_a_connection_waits_for_the_address: the flow goes by the fallback" "srv:$GV from $DFB_SRC" "$(client $GV)"
    ip netns exec dsd-s iptables -D INPUT -s $WAN_SRC -p tcp --syn --dport 443 -j DROP
    check "a_warm_up_without_a_connection_waits_for_the_address: the next one opens with it" "srv:$GV from $WAN_SRC" "$(client $GV)"
    check "a_warm_up_without_a_connection_waits_for_the_address: no loss of it" "user:warm win (ok)" "$(strategies_of "$GV_RE" | oneline)"
    own_flow_dies
    start_peer srv "$GV=rst-all"
    check "a_warm_up_without_a_connection_waits_for_the_address: its SYN is dropped, the fallback after two waits of 1.5 s" yes \
        "$(in_window "$(timed 198.18.0.7 $GV)" OPEN 3.0 4.0)"
    wait_for "$LOG" "$GV_RE: learner strategy user:warm loss (warm-up)" 20
    check "a_warm_up_without_a_connection_waits_for_the_address: the learner takes the loss once the address answers" "0 1" \
        "$(strategies_of "$GV_RE" | grep -c 'warm-up') $(learner_of "$GV_RE" | grep -cxF 'user:warm loss (warm-up)')"
    own_syn_off
}

second_connections_hang() {
    ip netns exec dsd-s iptables -I INPUT -s $WAN_SRC -p tcp --syn --dport 443 -m hashlimit --hashlimit-name second --hashlimit-mode srcport \
        --hashlimit-above 1/hour --hashlimit-burst 2 -j DROP || skip "iptables hashlimit"
}

case_a_failed_warm_up_stays_inside_the_time_of_the_flow() {
    for down in "" "--desync-fallback-mark $DFB"; do
        what="a_failed_warm_up_stays_inside_the_time_of_the_flow${down:+, fallback down}"
        rm -f "$tmp/wd.bin"
        start_tun "$tmp/wd.bin" 4660 $down
        start_peer srv "$GV=window-dpi"
        second_connections_hang
        check "$what: 5 s for the zeros, 5 s for the warm-up, no third one" yes "$(in_window "$(timed 198.18.0.5 $GV)" RESET 9.9 12.5)"
        check "$what: both are losses" "silver:19 loss (deadline) silver:18 loss (warm-up)" "$(strategies_of "$GV_RE" | oneline)"
        check "$what: the journal says how long it took" 1 \
            "$(grep -cE "$GV_RE: strategy silver:18 loss \(warm-up\) in (49[0-9][0-9]|5[0-2][0-9][0-9]) ms" "$LOG")"
        ip netns exec dsd-s iptables -F INPUT
        stop_tun
    done
}

case_a_warm_up_that_cannot_end_in_time_is_not_started() {
    rm -f "$tmp/wn.bin"
    start_tun "$tmp/wn.bin" 4660
    start_peer srv "$GV=window-dpi"
    check "a_warm_up_that_cannot_end_in_time_is_not_started: a hello after 3 s, two strategies of 5 s" yes \
        "$(in_window "$(timed 198.18.0.5 $GV 3)" RESET 12.9 13.8)"
    check "a_warm_up_that_cannot_end_in_time_is_not_started" "silver:19 loss (deadline) silver:20 loss (deadline)" "$(strategies_of "$GV_RE" | oneline)"
    stop_tun
}

case_a_skipped_warm_up_leaves_the_turn_to_the_next() {
    rm -f "$tmp/wk.bin"
    own_syn_on
    start_tun "$tmp/wk.bin" 4660 --desync-strategies "$tmp/syn"
    start_peer srv "$GV=silent-first:1"
    check "a_skipped_warm_up_leaves_the_turn_to_the_next: a hello after 3 s opens after one wait of 5 s" yes \
        "$(in_window "$(timed 198.18.0.5 $GV 3)" OPEN 7.9 9.5)"
    check "a_skipped_warm_up_leaves_the_turn_to_the_next" "none loss (deadline) user:syn win (ok)" "$(strategies_of "$GV_RE" | oneline)"
    check "a_skipped_warm_up_leaves_the_turn_to_the_next: the journal says why" 1 \
        "$(grep -cE "desync $GV_RE: strategy silver:18 skipped, no time is left for its warm-up$" "$LOG")"
    own_syn_off
}

case_a_warm_up_without_a_ttl_says_so() {
    rm -f "$tmp/wa.bin"
    mkdir -p "$tmp/wttl"
    printf '%s\n' '--lua-desync=wssize:wsize=1:scale=1:warm --payload=tls_client_hello --lua-desync=fake:blob=fake_default_tls:ip_autottl=-2,3-20 --lua-desync=multisplit:pos=1' >"$tmp/wttl/far"
    DSY_STRATEGIES="$tmp/wttl" "$PRE" "$tmp/wa.bin" $GV 66:w || skip "preload wa"
    start_tun "$tmp/wa.bin" 4660 --desync-strategies "$tmp/wttl"
    start_peer srv
    check "a_warm_up_without_a_ttl_says_so: the flow opens without it" "srv:$GV from $WAN_SRC" "$(client $GV)"
    check "a_warm_up_without_a_ttl_says_so" "strategy user:far skipped, the server answered with ttl 64" \
        "$(sed -n "s/^tunvless\[debug\]: desync $GV_RE: \(.*skipped.*\)/\1/p" "$LOG")"
    push_pins "$GV tcp=user:far"
    client $GV >/dev/null
    check "a_warm_up_without_a_ttl_says_so: a pin" 1 "$(grep -c "$GV_RE: pinned strategy user:far loss (play) in " "$LOG")"
    stop_tun
    rm -f "$tmp/wa.bin"
    start_tun "$tmp/wa.bin" 4660 --desync-strategies "$tmp/wttl" --desync-fallback-mark $DFB
    fallback_up
    start_peer srv "far.test=sni-dpi"
    client far.test >/dev/null
    wait_for "$LOG" 'far\.test: learner strategy [a-z]*:[a-z0-9]* win' 20
    check "a_warm_up_without_a_ttl_says_so: the learner" "1 0" \
        "$(grep -cxF 'tunvless[debug]: desync far.test: learner strategy user:far skipped' "$LOG") $(grep -c 'learner dial failed' "$LOG")"
    stop_tun
}

case_a_warm_up_costs_the_learner_two_dials() {
    rm -f "$tmp/wt.bin"
    mkdir -p "$tmp/warm8"
    for n in 1 2 3 4 5 6 7 8; do
        printf '%s\n' "--lua-desync=wssize:wsize=1:scale=1:warm --payload=tls_client_hello --lua-desync=multisplit:pos=$((n + 1))" >"$tmp/warm8/w$n"
    done
    start_tun "$tmp/wt.bin" 4660 --desync-strategies "$tmp/warm8" --desync-fallback-mark $DFB
    fallback_up
    start_peer srv "rate.test=rst-all"
    t0="$(date +%s%3N)"
    client rate.test >/dev/null
    wait_lines 'rate\.test' 9 10
    took=$(($(date +%s%3N) - t0))
    check "a_warm_up_costs_the_learner_two_dials: the plain hello, then eight warm-ups" "none loss (rst) 8" \
        "$(learner_of 'rate\.test' | head -n 1) $(learner_of 'rate\.test' | sed -n 2,9p | grep -c '^user:w[1-8] loss (warm-up)$')"
    check "a_warm_up_costs_the_learner_two_dials: 17 dials, 8 at once and 4 a second" yes \
        "$([ "$took" -ge 2200 ] && [ "$took" -le 4000 ] && echo yes || echo "no: $took ms")"
    stop_tun
}

case_a_pinned_warm_up_that_fails_goes_to_the_fallback() {
    rm -f "$tmp/wp.bin"
    start_tun "$tmp/wp.bin" 4660 --desync-fallback-mark $DFB
    fallback_up
    push_pins 'pin.test tcp=silver:18'
    start_peer srv "pin.test=silent-first:2"
    check "a_pinned_warm_up_that_fails_goes_to_the_fallback" "srv:pin.test from $DFB_SRC" "$(client pin.test)"
    check "a_pinned_warm_up_that_fails_goes_to_the_fallback: the journal says why" 1 \
        "$(grep -c 'desync pin\.test: pinned strategy silver:18 loss (warm-up) in ' "$LOG")"
    check "a_pinned_warm_up_that_fails_goes_to_the_fallback: the next one opens with it" "srv:pin.test from $WAN_SRC" "$(client pin.test)"
    stop_tun
}

case_card_row_retry_at_after_empty_sweep() {
    rm -f "$tmp/ra.bin"
    start_tun "$tmp/ra.bin" 4660 --desync-fallback-mark $DFB
    fallback_up
    start_peer srv "retry.test=rst-all"
    check "card_row_retry_at_after_empty_sweep: the flow goes by the fallback" "srv:retry.test from $DFB_SRC" \
        "$(client retry.test)"
    wait_for "$LOG" 'desync retry\.test: learner found nothing' 40
    now="$(date +%s)"
    wait_for "$EV" '"key":"retry.test".*"retryAt"' 3
    last="$(dsy_of retry.test | tail -n 1)"
    at="$(printf '%s\n' "$last" | sed -n 's/.*"retryAt":\([0-9]*\),"keys":[0-9]*}$/\1/p')"
    check "card_row_retry_at_after_empty_sweep: the row waits by the fallback with 66 losses" 1 \
        "$(printf '%s\n' "$last" | grep -c '"wins":0,"losses":66,"at":[0-9]*,"seen":[0-9]*,"via":"fallback","retryAt":')"
    check "card_row_retry_at_after_empty_sweep: retryAt is 1800 s ahead" yes \
        "$([ -n "$at" ] && [ "$at" -ge $((now + 1795)) ] && [ "$at" -le $((now + 1805)) ] && echo yes || echo "no: $at vs $now")"
    n="$(dsy_of retry.test | wc -l)"
    printf 'fallback down\n' >&7
    dsy_more retry.test "$n"
    check "card_row_retry_at_after_empty_sweep: with the fallback down the row has no via" \
        '"id":"none","wins":0,"losses":66' "$(dsy_last retry.test | sed 's/"id":"[a-z0-9:_-]*",/"id":"none",/')"
    stop_tun
    ip netns exec dsd-s iptables -F INPUT
}

case_no_via_without_fallback() {
    rm -f "$tmp/nv.bin"
    start_tun "$tmp/nv.bin" 4660
    start_peer srv
    check "no_via_without_fallback: the flow goes by the WAN" "srv:novia.test from $WAN_SRC" "$(client novia.test)"
    wait_for "$EV" '"key":"novia.test"' 3
    check "no_via_without_fallback: the row is today's" '"id":"none","wins":1,"losses":0' "$(dsy_last novia.test)"
    check "no_via_without_fallback: no line names a via" 0 "$(grep -c '"via"' "$EV")"
    stop_tun
}

dsy_more() {
    i=0
    while [ $i -lt 25 ] && [ "$(dsy_of "$1" | wc -l)" -le "$2" ]; do sleep 0.2; i=$((i + 1)); done
}

case_closed_name_follows_the_fallback_edge() {
    rm -f "$tmp/ce.bin"
    # shellcheck disable=SC2086
    "$PRE" "$tmp/ce.bin" ce.test quic $QCLOSED || skip "preload ce"
    start_tun "$tmp/ce.bin" 4660 --desync-fallback-mark $DFB
    wait_for "$EV" '"key":"ce.test"' 3
    check "closed_name_follows_the_fallback_edge: before any verb the closed name shows closed" 1 \
        "$(dsy_of ce.test | tail -n 1 | grep -c '"proto":"quic","closed":true,"keys"')"
    n="$(dsy_of ce.test | wc -l)"
    printf 'fallback up\n' >&7
    dsy_more ce.test "$n"
    check "closed_name_follows_the_fallback_edge: with the fallback up it shows via fallback, not closed" 1 \
        "$(dsy_of ce.test | tail -n 1 | grep -c '"proto":"quic","via":"fallback","keys"')"
    n="$(dsy_of ce.test | wc -l)"
    printf 'fallback down\n' >&7
    dsy_more ce.test "$n"
    check "closed_name_follows_the_fallback_edge: after a down verb it shows closed again" 1 \
        "$(dsy_of ce.test | tail -n 1 | grep -c '"proto":"quic","closed":true,"keys"')"
    stop_tun
}

case_pinned_loss_goes_to_the_fallback() {
    rm -f "$tmp/pl.bin"
    syn_counters
    start_tun "$tmp/pl.bin" 4660 --desync-fallback-mark $DFB
    fallback_up
    start_peer srv "pin.test=rst-all"
    push_pins 'pin.test tcp=golden:1'
    check "pinned_loss_goes_to_the_fallback: the reply comes by the fallback within 1.5 s" yes \
        "$(reply_is "$(reply 198.18.0.5 443 pin.test)" "srv:pin.test from $DFB_SRC" 0 1.5)"
    check "pinned_loss_goes_to_the_fallback: the pinned strategy lost once on the WAN" 1 \
        "$(grep -cE '^tunvless\[debug\]: desync pin\.test: pinned strategy golden:1 loss \(rst\) in [0-9]+ ms$' "$LOG")"
    check "pinned_loss_goes_to_the_fallback: then the fallback won" 1 \
        "$(grep -cE '^tunvless\[debug\]: desync pin\.test: fallback win \(ok\) in [0-9]+ ms$' "$LOG")"
    sleep 1
    stop_tun
    check "pinned_loss_goes_to_the_fallback: the learner never queued the name" 0 \
        "$(grep -c 'desync pin\.test: learner queued' "$LOG")"
    check "pinned_loss_goes_to_the_fallback: one WAN and one fallback SYN" "1 1" "$(scount wansyn) $(scount dfbsyn)"
    check "pinned_loss_goes_to_the_fallback: nothing is saved for the name" 0 "$(DUMP "$tmp/pl.bin" pin.test total)"
    ip netns exec dsd-s iptables -F INPUT
}

case_a_pin_survives_a_late_hello_with_a_fallback() {
    rm -f "$tmp/ph.bin"
    syn_counters
    start_tun "$tmp/ph.bin" 4660 --desync-fallback-mark $DFB
    fallback_up
    start_peer srv
    push_pins 'pin.test tcp=golden:1'
    check "a_pin_survives_a_late_hello_with_a_fallback: the reply comes by the WAN" yes \
        "$(reply_is "$(reply 198.18.0.5 443 pin.test 1.6)" "srv:pin.test from $WAN_SRC" 0 1.5)"
    check "a_pin_survives_a_late_hello_with_a_fallback: one pinned win" 1 \
        "$(grep -cE '^tunvless\[debug\]: desync pin\.test: pinned strategy golden:1 win \(ok\) in [0-9]+ ms$' "$LOG")"
    stop_tun
    check "a_pin_survives_a_late_hello_with_a_fallback: the dial for a silent client, the second one, none to the fallback" "2 0" \
        "$(scount wansyn) $(scount dfbsyn)"
    ip netns exec dsd-s iptables -F INPUT
}

case_a_late_pin_dials_again_on_the_tun_path() {
    rm -f "$tmp/pt.bin"
    start_tun "$tmp/pt.bin" 4660
    push_pins 'pin.test tcp=golden:1'
    tun_path_on
    check "a_late_pin_dials_again_on_the_tun_path: the reply comes" yes \
        "$(reply_is "$(reply $SRV 8443 pin.test 1.6)" "srv:pin.test from $WAN_SRC" 0 1.5)"
    check "a_late_pin_dials_again_on_the_tun_path: a second connection" 2 "$(grep -c ACCEPT "$tmp/p2.out")"
    check "a_late_pin_dials_again_on_the_tun_path: one pinned win" 1 \
        "$(grep -cE '^tunvless\[debug\]: desync pin\.test: pinned strategy golden:1 win \(ok\) in [0-9]+ ms$' "$LOG")"
    tun_path_off
    stop_tun
}

case_pinned_fallback_loss_fails() {
    rm -f "$tmp/pf.bin"
    syn_counters
    fb_silent
    start_tun "$tmp/pf.bin" 4660 --desync-fallback-mark $DFB
    fallback_up
    start_peer srv "pin.test=rst-all"
    push_pins 'pin.test tcp=golden:1'
    check "pinned_fallback_loss_fails: the client is reset after the 5 s fallback trial" yes \
        "$(reply_is "$(reply 198.18.0.5 443 pin.test)" RESET 5.0 6.5)"
    check "pinned_fallback_loss_fails: the fallback loss is logged" 1 \
        "$(grep -cE '^tunvless\[debug\]: desync pin\.test: fallback loss \(deadline\) in [0-9]+ ms$' "$LOG")"
    check "pinned_fallback_loss_fails: no strategy is raced after it" 0 \
        "$(grep -cE '^tunvless\[debug\]: desync pin\.test: strategy [a-z0-9:_-]+' "$LOG")"
    sleep 0.5
    stop_tun
    check "pinned_fallback_loss_fails: one WAN and one fallback SYN" "1 1" "$(scount wansyn) $(scount dfbsyn)"
    ip netns exec dsd-s iptables -F INPUT
}

case_unloaded_pin_dials_nothing_with_a_fallback() {
    rm -f "$tmp/pu.bin"
    syn_counters
    start_tun "$tmp/pu.bin" 4660 --desync-fallback-mark $DFB
    fallback_up
    start_peer srv
    push_pins 'gone.test tcp=user:gone'
    check "unloaded_pin_dials_nothing_with_a_fallback: the client is reset within 1 s" yes \
        "$(reply_is "$(reply 198.18.0.5 443 gone.test)" RESET 0 1.0)"
    sleep 0.5
    stop_tun
    check "unloaded_pin_dials_nothing_with_a_fallback: no connection at the WAN peer or the fallback" 0 "$(accepts)"
    check "unloaded_pin_dials_nothing_with_a_fallback: no SYN at all" "0 0" "$(scount wansyn) $(scount dfbsyn)"
    ip netns exec dsd-s iptables -F INPUT
}

case_a_pin_two_groups_differ_on_dials_nothing_with_a_fallback() {
    rm -f "$tmp/pc.bin"
    syn_counters
    start_tun "$tmp/pc.bin" 4660 --desync-fallback-mark $DFB
    fallback_up
    start_peer srv
    push_pins 'clash.test tcp=!'
    check "a_pin_two_groups_differ_on_dials_nothing_with_a_fallback: the client is reset within 1 s" yes \
        "$(reply_is "$(reply 198.18.0.5 443 clash.test)" RESET 0 1.0)"
    sleep 0.5
    stop_tun
    check "a_pin_two_groups_differ_on_dials_nothing_with_a_fallback: no connection at the WAN peer or the fallback" 0 \
        "$(accepts)"
    check "a_pin_two_groups_differ_on_dials_nothing_with_a_fallback: no SYN at all" "0 0" \
        "$(scount wansyn) $(scount dfbsyn)"
    check "a_pin_two_groups_differ_on_dials_nothing_with_a_fallback: the reset names the clash" 1 \
        "$(grep -cxF 'tunvless[debug]: desync clash.test: pinned differently by two groups, reset' "$LOG")"
    ip netns exec dsd-s iptables -F INPUT
}

case_pinned_wan_connect_failure_under_deferred_dial() {
    ip netns exec dsd-s iptables -F INPUT
    ip netns exec dsd-s iptables -A INPUT -s $WAN_SRC -d $SRV -p tcp --syn -j DROP || skip "iptables drop"
    rm -f "$tmp/pdead.bin"
    start_tun "$tmp/pdead.bin" 4660 --desync-fallback-mark $DFB
    fallback_down
    start_peer srv
    push_pins 'www.dead.example tcp=golden:1'
    r="$(timed 198.18.0.5 www.dead.example)"
    check "pinned_wan_connect_failure_under_deferred_dial: the client is reset after the connect wait" yes \
        "$(in_window "$r" RESET 7.0 12.0)"
    check "pinned_wan_connect_failure_under_deferred_dial: one pinned timeout loss" 1 \
        "$(grep -cE '^tunvless\[debug\]: desync www\.dead\.example: pinned strategy golden:1 loss \(timeout\) in [0-9]+ ms$' "$LOG")"
    check "pinned_wan_connect_failure_under_deferred_dial: no strategy none loss" 0 \
        "$(grep -c 'desync www\.dead\.example: strategy none loss' "$LOG")"
    stop_tun
    check "pinned_wan_connect_failure_under_deferred_dial: nothing is saved for the name" "0 0" \
        "$(DUMP "$tmp/pdead.bin" www.dead.example sum)"
    rm -f "$tmp/pdead2.bin"
    start_tun "$tmp/pdead2.bin" 4660 --desync-fallback-mark $DFB
    fallback_up
    start_peer srv
    push_pins 'www.dead.example tcp=golden:1'
    check "pinned_wan_connect_failure_under_deferred_dial: with the fallback up the reply comes by it after the connect wait" yes \
        "$(reply_is "$(reply 198.18.0.5 443 www.dead.example)" "srv:www.dead.example from $DFB_SRC" 7.0 12.5)"
    check "pinned_wan_connect_failure_under_deferred_dial: with the fallback up one pinned timeout loss" 1 \
        "$(grep -cE '^tunvless\[debug\]: desync www\.dead\.example: pinned strategy golden:1 loss \(timeout\) in [0-9]+ ms$' "$LOG")"
    check "pinned_wan_connect_failure_under_deferred_dial: then the fallback won" 1 \
        "$(grep -cE '^tunvless\[debug\]: desync www\.dead\.example: fallback win \(ok\) in [0-9]+ ms$' "$LOG")"
    stop_tun
    check "pinned_wan_connect_failure_under_deferred_dial: with the fallback up nothing is saved" "0 0" \
        "$(DUMP "$tmp/pdead2.bin" www.dead.example sum)"
    ip netns exec dsd-s iptables -F INPUT
}

case_pinned_quic_loss_goes_to_the_fallback() {
    quic_ready || return 0
    rm -f "$tmp/pqf.bin"
    qgen qn.test "$tmp/qn.hex"
    start_tun "$tmp/pqf.bin" 4660 --desync-fallback-mark $DFB
    fallback_up
    qpath_on
    start_qpeer "qn.test=silent-all"
    push_pins 'qn.test quic=none'
    out="$(qc send="$tmp/qn.hex" recv=3)"
    check "pinned_quic_loss_goes_to_the_fallback: the answer comes by the fallback" "REPLY srv:qn.test from $DFB_SRC" \
        "$(qline "$out" 1)"
    check "pinned_quic_loss_goes_to_the_fallback: after the one 400 ms window" yes "$(qtime "$out" 1 0.36 1.2)"
    check "pinned_quic_loss_goes_to_the_fallback: the pinned strategy lost once on the WAN" 1 \
        "$(grep -cE '^tunvless\[debug\]: desync qn\.test: pinned quic strategy none loss \(silent\) in [0-9]+ ms$' "$LOG")"
    check "pinned_quic_loss_goes_to_the_fallback: then the fallback won" 1 \
        "$(grep -cE '^tunvless\[debug\]: desync qn\.test: fallback win \(ok\) in [0-9]+ ms$' "$LOG")"
    check "pinned_quic_loss_goes_to_the_fallback: the client's Initial reached the WAN once" 1 \
        "$(seen_from $WAN_SRC "$(qhash "$tmp/qn.hex")")"
    sleep 1
    stop_tun
    check "pinned_quic_loss_goes_to_the_fallback: the learner never queued the name" 0 \
        "$(grep -c 'desync qn\.test: learner queued' "$LOG")"
    check "pinned_quic_loss_goes_to_the_fallback: no strategy line" 0 "$(qstrategies_of 'qn\.test' | wc -l)"
    check "pinned_quic_loss_goes_to_the_fallback: nothing is saved for the name" 0 "$(DUMP --quic "$tmp/pqf.bin" qn.test total)"
    qpath_off
}

case_pinned_quic_fallback_silent_writes_no_memory() {
    quic_ready || return 0
    rm -f "$tmp/pqs.bin"
    qgen qn.test "$tmp/qn.hex"
    qgen qn.test "$tmp/qn2.hex" 2222222222222222
    start_tun "$tmp/pqs.bin" 4660 --desync-fallback-mark $DFB
    fallback_up
    qpath_on
    ip netns exec dsd-s iptables -A INPUT -s $DFB_SRC -p udp -j DROP
    start_qpeer "qn.test=silent-all"
    push_pins 'qn.test quic=none'
    out="$(qc send="$tmp/qn.hex" sleep=6 send="$tmp/qn.hex" recv=1.0)"
    check "pinned_quic_fallback_silent_writes_no_memory: after the silent fallback the next datagram is refused" REFUSED \
        "$(qline "$out" 1)"
    check "pinned_quic_fallback_silent_writes_no_memory: the fallback silence is logged once" 1 \
        "$(grep -c 'desync qn\.test: fallback loss (silent)' "$LOG")"
    check "pinned_quic_fallback_silent_writes_no_memory: no strategy is raced after it" 0 "$(qstrategies_of 'qn\.test' | wc -l)"
    push_pins 'qn.test -' pins
    out2="$(qc send="$tmp/qn2.hex" recv=1.0)"
    check "pinned_quic_fallback_silent_writes_no_memory: the unpinned name's next flow is not refused at once" TIMEOUT \
        "$(qline "$out2" 1)"
    stop_tun
    qpath_off
}

case_pinned_quic_wan_dial_failure_goes_to_the_fallback() {
    quic_ready || return 0
    rm -f "$tmp/pqd.bin"
    qgen qd.test "$tmp/qd.hex"
    qgen qd.test "$tmp/qd2.hex" 2222222222222222
    start_tun "$tmp/pqd.bin" 4660 --desync-fallback-mark $DFB
    fallback_up
    qpath_on
    start_qpeer
    push_pins 'qd.test quic=quic:1'
    ip netns exec dsd-r ip route add unreachable $SRV/32
    out="$(qc send="$tmp/qd.hex" recv=3)"
    check "pinned_quic_wan_dial_failure_goes_to_the_fallback: the answer comes by the fallback" \
        "REPLY srv:qd.test from $DFB_SRC" "$(qline "$out" 1)"
    check "pinned_quic_wan_dial_failure_goes_to_the_fallback: the dial is the pinned strategy's loss" 1 \
        "$(grep -cE '^tunvless\[debug\]: desync qd\.test: pinned quic strategy quic:1 loss \(connect\) in [0-9]+ ms$' "$LOG")"
    check "pinned_quic_wan_dial_failure_goes_to_the_fallback: then the fallback won" 1 \
        "$(grep -cE '^tunvless\[debug\]: desync qd\.test: fallback win \(ok\) in [0-9]+ ms$' "$LOG")"
    fallback_down
    out2="$(qc send="$tmp/qd2.hex" recv=1 send="$tmp/qd2.hex" recv=1)"
    ip netns exec dsd-r ip route del unreachable $SRV/32
    check "pinned_quic_wan_dial_failure_goes_to_the_fallback: with the fallback down the first burst gets nothing" TIMEOUT \
        "$(qline "$out2" 1)"
    check "pinned_quic_wan_dial_failure_goes_to_the_fallback: with the fallback down the next datagram is refused" REFUSED \
        "$(qline "$out2" 2)"
    check "pinned_quic_wan_dial_failure_goes_to_the_fallback: with the fallback down a second pinned loss" 2 \
        "$(grep -cE '^tunvless\[debug\]: desync qd\.test: pinned quic strategy quic:1 loss \(connect\) in [0-9]+ ms$' "$LOG")"
    check "pinned_quic_wan_dial_failure_goes_to_the_fallback: no strategy line" 0 "$(qstrategies_of 'qd\.test' | wc -l)"
    check "pinned_quic_wan_dial_failure_goes_to_the_fallback: the WAN source sent nothing" 0 "$(seen_all $WAN_SRC)"
    stop_tun
    check "pinned_quic_wan_dial_failure_goes_to_the_fallback: nothing is saved for the name" 0 \
        "$(DUMP --quic "$tmp/pqd.bin" qd.test total)"
    qpath_off
}

case_unloaded_quic_pin_dials_nothing_with_a_fallback() {
    quic_ready || return 0
    rm -f "$tmp/pqu.bin"
    qgen qu9.test "$tmp/qu9.hex"
    start_tun "$tmp/pqu.bin" 4660 --desync-fallback-mark $DFB
    fallback_up
    qpath_on
    start_qpeer
    push_pins 'qu9.test quic=quic:99'
    out="$(qc send="$tmp/qu9.hex" recv=1)"
    check "unloaded_quic_pin_dials_nothing_with_a_fallback: the client is refused" REFUSED "$(qline "$out" 1)"
    check "unloaded_quic_pin_dials_nothing_with_a_fallback: at once" yes "$(qtime "$out" 1 0 0.1)"
    sleep 0.3
    check "unloaded_quic_pin_dials_nothing_with_a_fallback: no datagram at the WAN peer or by the fallback" "0 0" \
        "$(seen_all $WAN_SRC) $(seen_all $DFB_SRC)"
    check "unloaded_quic_pin_dials_nothing_with_a_fallback: the refusal is logged once" 1 \
        "$(grep -cxF 'tunvless[debug]: desync qu9.test: pinned quic strategy is not loaded, refused' "$LOG")"
    stop_tun
    qpath_off
}

SHAPED='
import socket, ssl, sys
name, how = sys.argv[1], sys.argv[2]
ctx = ssl.create_default_context()
ctx.check_hostname = False
ctx.verify_mode = ssl.CERT_NONE
if how == "noid":
    ctx.options &= ~ssl.OP_ENABLE_MIDDLEBOX_COMPAT
s = socket.create_connection(("198.18.0.5", 443), 10)
i, o = ssl.MemoryBIO(), ssl.MemoryBIO()
t = ctx.wrap_bio(i, o, server_hostname=name)
sid = None
for act in t.do_handshake, lambda: t.read(256):
    while True:
        try:
            got = act()
            more = False
        except ssl.SSLWantReadError:
            more = True
        out = o.read()
        if sid is None:
            sid = out[43]
        s.sendall(out)
        if not more:
            break
        d = s.recv(65536)
        if not d:
            sys.exit("%d CLOSED" % sid)
        i.write(d)
print("%d %s" % (sid, got.decode().strip()))
'
shaped() { ip netns exec dsd-c timeout 30 python3 -I -c "$SHAPED" "$1" "${2:-id}" 2>&1 | tail -n 1; }

case_an_answer_to_the_decoy_is_a_loss() {
    rm -f "$tmp/ad.bin"
    start_tun "$tmp/ad.bin" 4660
    start_peer srv "decoy.test=decoy-first:1"
    check "an_answer_to_the_decoy_is_a_loss: the client gets the server's own answer" "srv:decoy.test from $WAN_SRC" \
        "$(client decoy.test)"
    check "an_answer_to_the_decoy_is_a_loss: the answer to the decoy is a loss, the next strategy wins" \
        "none loss (decoy) win (ok)" "$(strategies_of decoy.test | oneline | sed 's/ [a-z]*:[0-9]* win/ win/')"
    check "an_answer_to_the_decoy_is_a_loss: two connections" 2 "$(accepts)"
    stop_tun
    check "an_answer_to_the_decoy_is_a_loss: the memory holds one loss and one win" "1 2" \
        "$(DUMP "$tmp/ad.bin" decoy.test sum)"
}

case_an_answer_to_the_decoy_moves_a_learned_name_to_the_fallback() {
    rm -f "$tmp/al.bin"
    "$PRE" "$tmp/al.bin" decoy.test 6:w || skip "preload al"
    start_tun "$tmp/al.bin" 4660 --desync-fallback-mark $DFB
    fallback_up
    start_peer srv "decoy.test=decoy-first:2"
    check "an_answer_to_the_decoy_moves_a_learned_name_to_the_fallback: the reply comes by the fallback" \
        "srv:decoy.test from $DFB_SRC" "$(client decoy.test)"
    check "an_answer_to_the_decoy_moves_a_learned_name_to_the_fallback: the learned strategy lost" "golden:6 loss (decoy)" \
        "$(strategies_of decoy.test | oneline)"
    wait_lines 'decoy\.test' 2 8
    stop_tun
    check "an_answer_to_the_decoy_moves_a_learned_name_to_the_fallback: the learner loses it too and wins with the next" \
        "golden:6 loss (decoy) win (ok)" "$(learner_of 'decoy\.test' | oneline | sed 's/ [a-z]*:*[0-9]* win/ win/')"
}

case_an_answer_to_the_decoy_fails_a_pin() {
    rm -f "$tmp/ap.bin"
    start_tun "$tmp/ap.bin" 4660
    start_peer srv "decoy.test=decoy-first:9"
    push_pins 'decoy.test tcp=golden:1'
    check "an_answer_to_the_decoy_fails_a_pin: the client is reset and gets nothing of the answer" yes \
        "$(reply_is "$(reply 198.18.0.5 443 decoy.test)" RESET 0 1.5)"
    check "an_answer_to_the_decoy_fails_a_pin: the pinned strategy lost" 1 \
        "$(grep -cE '^tunvless\[debug\]: desync decoy\.test: pinned strategy golden:1 loss \(decoy\) in [0-9]+ ms$' "$LOG")"
    stop_tun
}

case_an_answer_to_our_hello_is_a_win() {
    rm -f "$tmp/ao.bin"
    start_tun "$tmp/ao.bin" 4660
    start_peer srv "plain.test=as:tls13,noid.test=as:tls13,ticket.test=as:tls12,newid.test=as:tls12-id,noid12.test=as:tls12-id,\
retry.test=as:retry,slow.test=as:slow,crumbs.test=as:crumbs,crumbs2.test=as:crumbs,\
left.test=as:slow,right.test=as:slow"
    for c in "plain.test id 32 32 13 hello" "noid.test noid 0 0 13 hello" "ticket.test id 32 0 c0 hello" \
        "newid.test id 32 32 c0 hello" "noid12.test noid 0 32 c0 hello" "retry.test id 32 32 13 retry" "slow.test id 32 32 13 hello" \
        "crumbs.test id 32 32 13 hello"; do
        set -- $c
        n="$(grep -c '^SH' "$tmp/peer.out")"
        check "an_answer_to_our_hello_is_a_win: $1 opens" "$3 srv:$1 from $WAN_SRC" "$(shaped "$1" "$2")"
        check "an_answer_to_our_hello_is_a_win: $1 got the answer meant here" "SH $4 $5 $6" \
            "$(grep '^SH' "$tmp/peer.out" | tail -n +$((n + 1)) | oneline)"
        check "an_answer_to_our_hello_is_a_win: $1 wins on the first strategy" "none win (ok)" "$(strategies_of "$1" | oneline)"
    done
    export STEER_KERNEL_TCP_WORKERS=1
    start_tun "$tmp/ao.bin" 4660
    unset STEER_KERNEL_TCP_WORKERS
    shaped left.test > "$tmp/left.out" &
    shaped right.test > "$tmp/right.out"
    wait $!
    check "an_answer_to_our_hello_is_a_win: two slow answers at once in one worker do not mix" \
        "32 srv:left.test from $WAN_SRC 32 srv:right.test from $WAN_SRC" "$(cat "$tmp/left.out" "$tmp/right.out" | oneline)"
    start_tun "$tmp/ao.bin" 4660 --desync-fallback-mark $DFB
    fallback_up
    check "an_answer_to_our_hello_is_a_win: the name in crumbs goes by the fallback" "32 srv:crumbs2.test from $DFB_SRC" \
        "$(shaped crumbs2.test)"
    wait_lines 'crumbs2\.test' 1 8
    check "an_answer_to_our_hello_is_a_win: the learner takes an answer in crumbs" "none win (ok)" \
        "$(learner_of 'crumbs2\.test' | oneline)"
    stop_tun
}

UPLOADING='
import socket, ssl, sys, time
ctx = ssl.create_default_context()
ctx.check_hostname = False
ctx.verify_mode = ssl.CERT_NONE
i, o = ssl.MemoryBIO(), ssl.MemoryBIO()
t = ctx.wrap_bio(i, o, server_hostname=sys.argv[1])
try:
    t.do_handshake()
except ssl.SSLWantReadError:
    pass
s = socket.create_connection(("198.18.0.5", 443), 10)
s.sendall(o.read())
time.sleep(0.5)
s.sendall(bytes(int(sys.argv[2])))
s.settimeout(8)
got = b""
try:
    while True:
        d = s.recv(65536)
        if not d:
            break
        got += d
except OSError as e:
    print(type(e).__name__)
print("SENT " + got.hex())
'

case_a_held_answer_reaches_a_client_that_uploads() {
    rm -f "$tmp/hu.bin"
    start_tun "$tmp/hu.bin" 4660
    start_peer srv "small.test=halves,large.test=halves,end.test=half"
    for c in "small.test 100 87" "large.test 17000 87" "end.test 17000 40"; do
        set -- $c
        got="$(ip netns exec dsd-c timeout 30 python3 -I -c "$UPLOADING" "$1" "$2" 2>&1 | oneline)"
        check "a_held_answer_reaches_a_client_that_uploads: $1 sends $3 bytes" $((5 + 2 * $3)) "$(grep '^SENT' "$tmp/peer.out" | tail -n 1 | tr -d '\n' | wc -c)"
        check "a_held_answer_reaches_a_client_that_uploads: $1 gives the client every byte" "$(grep '^SENT' "$tmp/peer.out" | tail -n 1)" "$got"
    done
    stop_tun
}

KEPT='
import ctypes, os, socket, sys
pid, host = int(sys.argv[1]), sys.argv[2]
libc = ctypes.CDLL(None, use_errno=True)
p = os.pidfd_open(pid)
for f in sorted(map(int, os.listdir("/proc/%d/fd" % pid))):
    if not os.readlink("/proc/%d/fd/%d" % (pid, f)).startswith("socket:"):
        continue
    n = libc.syscall(438, p, f, 0)
    if n < 0:
        sys.exit("pidfd_getfd: " + os.strerror(ctypes.get_errno()))
    s = socket.socket(fileno=n)
    try:
        if s.getpeername()[0] != host:
            continue
    except OSError:
        continue
    t = socket.IPPROTO_TCP
    print(s.getsockopt(socket.SOL_SOCKET, socket.SO_KEEPALIVE), *[s.getsockopt(t, o) for o in
          (socket.TCP_KEEPIDLE, socket.TCP_KEEPINTVL, socket.TCP_KEEPCNT)] if s.getsockopt(socket.SOL_SOCKET, socket.SO_KEEPALIVE) else "")
'
IDLE='
import socket, ssl, sys, time
ctx = ssl.create_default_context()
ctx.check_hostname = False
ctx.verify_mode = ssl.CERT_NONE
t = ctx.wrap_socket(socket.create_connection(("198.18.0.5", 443), 10), server_hostname=sys.argv[1])
t.settimeout(5)
t.recv(256)
print("OPEN", flush=True)
time.sleep(9)
t.sendall(b"again")
print(t.recv(16).decode())
'
idle_flow() {
    ip netns exec dsd-c timeout 30 python3 -I -c "$IDLE" "$1" >"$tmp/idle.out" 2>&1 &
    IP=$!
    wait_in "$tmp/idle.out" OPEN
    sleep 0.5
    check "$2: the options of its socket" "$3" "$(ip netns exec dsd-r python3 -I -c "$KEPT" "$TP" $SRV 2>&1)"
    ip netns exec dsd-s iptables -I INPUT -s $WAN_SRC -p tcp --dport 443 --tcp-flags ALL ACK -m comment --comment probe
    sleep 7
    check "$2: packets to the server in 7 idle seconds" "$4" "$(scount probe)"
    ip netns exec dsd-s iptables -D INPUT 1
    wait $IP
    check "$2: the flow goes on" "OPEN again" "$(oneline <"$tmp/idle.out")"
}

case_only_an_old_acknowledgment_keeps_the_flow_awake() {
    mkdir -p "$tmp/keep"
    printf '%s\n' --lua-desync=fake:blob=fake_default_tls:tcp_ack=-66000 --lua-desync=multisplit:pos=1 >"$tmp/keep/first"
    printf '%s\n' --lua-desync=fake:blob=fake_default_tls:tcp_md5 --lua-desync=fake:blob=fake_default_tls:tcp_ack=-66000 \
        --lua-desync=multisplit:pos=1 >"$tmp/keep/second"
    printf '%s\n' --lua-desync=fake:blob=fake_default_tls:tcp_md5 --lua-desync=multisplit:pos=1 >"$tmp/keep/digest"
    pins='first.test tcp=user:first
second.test tcp=user:second
digest.test tcp=user:digest'
    start_peer srv
    for how in "dialled first" "dialled after the hello"; do
        set -- --desync-strategies "$tmp/keep"
        [ "$how" = "dialled first" ] || set -- "$@" --desync-fallback-mark $DFB
        start_tun "$tmp/keep.bin" 4660 "$@"
        push_pins "$pins"
        idle_flow first.test "an_old_acknowledgment_keeps_the_flow_awake, $how" "1 5 5 127" 1
        idle_flow digest.test "a_digest_does_not_keep_the_flow_awake, $how" 0 0
    done
    idle_flow second.test "an_old_acknowledgment_in_the_second_stage" "1 5 5 127" 1
    stop_tun
}

case_an_answer_cut_short_is_a_loss() {
    rm -f "$tmp/cs.bin"
    start_tun "$tmp/cs.bin" 4660
    start_peer srv "cut.test=cut-first:1"
    check "an_answer_cut_short_is_a_loss: the client gets the server's own answer" "srv:cut.test from $WAN_SRC" "$(client cut.test)"
    check "an_answer_cut_short_is_a_loss: a close after a part of the answer is a loss, the next strategy wins" \
        "none loss (rst) win (ok)" "$(strategies_of cut.test | oneline | sed 's/ [a-z]*:[0-9]* win/ win/')"
    check "an_answer_cut_short_is_a_loss: two connections" 2 "$(accepts)"
    stop_tun
}

CASES="option_refused_without_desync_and_zero off_is_inert plain_marks_unchanged stand_peer_modes stand_fallback_route"
CASES="$CASES wan_flow_names_the_wan_source fallback_verb_reaches_the_dialer"
CASES="$CASES fallback_down_resetting_dpi_is_plain_desync fallback_down_race_gets_three_silent_trials"
CASES="$CASES deferred_post_hello_bytes_arrive_once_in_order unnamed_flows_with_fallback_pass_on_the_wan"
CASES="$CASES server_first_with_fallback_opens_within_1s wan_connect_failure_under_deferred_dial_is_recorded_on_the_host"
CASES="$CASES late_hello_with_fallback_down_is_raced client_fin_before_data_dials_nothing"
CASES="$CASES late_hello_dial_failure_counts_its_own_dial"
CASES="$CASES unlearned_name_goes_by_the_fallback dfb_socket_carries_only_the_dfb_mark"
CASES="$CASES silent_fallback_returns_to_the_race_on_one_connection refused_fallback_returns_to_the_race"
CASES="$CASES reset_fallback_returns_to_the_race budget_across_paths budget_exhausted_resets_by_20s"
CASES="$CASES fallback_flows_hold_no_race_slot mid_flow_down_keeps_the_fallback_flow"
CASES="$CASES learned_name_plays_its_strategy_on_the_wan learned_loss_goes_to_the_fallback"
CASES="$CASES learned_strategy_without_a_ttl_goes_to_the_fallback"
CASES="$CASES learned_loss_with_fallback_down_continues_the_race fallback_connect_failure_records_nothing"
CASES="$CASES late_hello_unlearned_goes_by_the_fallback learned_connect_failure_goes_to_the_fallback"
CASES="$CASES slow_fallback_connect_counts_against_its_trial learned_losses_onto_the_fallback_hold_no_race_slot"
CASES="$CASES learned_loss_without_a_slot_tries_one_more_id late_hello_race_dial_failure_is_recorded"
CASES="$CASES learner_learns_an_open_name_on_one_plain_dial learner_learns_a_blocked_name learner_syns_carry_the_uplink_mark"
CASES="$CASES no_24h_trap probe_wins_client_loses_twice empty_sweep_backs_off_30_min two_connect_failures_end_a_sweep"
CASES="$CASES dial_rate_never_exceeds_the_bucket stop_joins_within_1s result_after_clear_is_dropped"
CASES="$CASES result_after_epoch_change_is_dropped probe_carries_no_client_bytes"
CASES="$CASES quic_unlearned_goes_by_the_fallback_and_stays quic_silent_fallback_closes_the_name_with_icmp"
CASES="$CASES quic_client_token_is_learned quic_learned_loss_goes_to_the_fallback"
CASES="$CASES quic_learned_loss_with_fallback_down_continues_the_race quic_closed_with_fallback_up_goes_through_it"
CASES="$CASES quic_closed_with_fallback_down_gets_icmp quic_junk_reply_is_not_a_win"
CASES="$CASES quic_closed_with_tcp_learned_is_refused quic_with_an_empty_sweep_and_tcp_learned_is_refused"
CASES="$CASES quic_closed_asks_for_tcp_then_is_refused quic_and_tcp_spent_stay_on_the_fallback"
CASES="$CASES quic_returns_to_the_fallback_when_tcp_is_lost a_quic_win_ends_the_refusal"
CASES="$CASES a_tcp_pin_counts_as_open a_quic_pin_is_not_refused quic_stays_on_the_fallback_when_tcp_froze"
CASES="$CASES quic_of_a_name_with_a_silent_fallback_keeps_its_row a_learned_alert_goes_to_the_fallback"
CASES="$CASES a_fallback_down_sends_the_recent_rows_only a_pin_change_reaches_an_old_row quic_returns_to_the_fallback_when_a_tcp_pin_freezes"
CASES="$CASES quic_with_a_sweep_that_tried_nothing_stays_on_the_fallback"
CASES="$CASES quic_failed_fallback_returns_to_the_race quic_fallback_down_unlearned_is_plain_desync"
CASES="$CASES quic_open_name_with_udp_less_fallback_stays_open quic_fallback_edge_mid_trial_keeps_the_name_open"
CASES="$CASES quic_datagrams_after_the_hello_reach_the_fallback_in_order quic_learned_extra_attempt_with_fallback_down"
CASES="$CASES quic_learner_sweeps_26_ids quic_closed_name_with_failed_fallback_dial_is_refused"
CASES="$CASES quic_fallback_down_before_the_trial_is_armed_keeps_the_name_open"
CASES="$CASES card_rows_learning_then_desync the_learner_reports_own_strategies card_row_retry_at_after_empty_sweep no_via_without_fallback"
CASES="$CASES closed_name_follows_the_fallback_edge voice_without_an_answer_goes_to_the_fallback voice_on_443_with_a_fallback"
CASES="$CASES the_race_dials_again_for_its_own_syn the_learner_opens_with_its_own_syn a_pin_opens_with_its_own_syn"
CASES="$CASES a_failed_handshake_is_a_loss_of_its_own a_learned_handshake_that_stops_is_forgotten"
CASES="$CASES a_flow_waits_for_one_handshake"
CASES="$CASES a_learned_handshake_that_stops_goes_to_the_fallback a_direct_path_that_is_down_costs_no_strategy a_dead_server_costs_no_strategy the_learner_counts_a_failed_handshake"
CASES="$CASES a_warm_up_opens_a_closed_node a_failed_warm_up_is_a_loss_of_the_strategy the_learner_counts_a_failed_warm_up"
CASES="$CASES the_learner_finds_a_warm_up a_warm_up_without_a_connection_waits_for_the_address a_warm_up_costs_the_learner_two_dials a_failed_warm_up_stays_inside_the_time_of_the_flow a_warm_up_that_cannot_end_in_time_is_not_started a_warm_up_without_a_ttl_says_so a_skipped_warm_up_leaves_the_turn_to_the_next a_pinned_warm_up_that_fails_goes_to_the_fallback"
CASES="$CASES a_pin_survives_a_late_hello_with_a_fallback a_late_pin_dials_again_on_the_tun_path"
CASES="$CASES pinned_loss_goes_to_the_fallback pinned_fallback_loss_fails unloaded_pin_dials_nothing_with_a_fallback"
CASES="$CASES a_pin_two_groups_differ_on_dials_nothing_with_a_fallback"
CASES="$CASES pinned_wan_connect_failure_under_deferred_dial"
CASES="$CASES pinned_quic_loss_goes_to_the_fallback pinned_quic_fallback_silent_writes_no_memory"
CASES="$CASES an_answer_to_the_decoy_is_a_loss an_answer_to_the_decoy_moves_a_learned_name_to_the_fallback"
CASES="$CASES an_answer_to_the_decoy_fails_a_pin an_answer_to_our_hello_is_a_win"
CASES="$CASES a_held_answer_reaches_a_client_that_uploads an_answer_cut_short_is_a_loss"
CASES="$CASES only_an_old_acknowledgment_keeps_the_flow_awake"
CASES="$CASES a_frozen_name_is_learned_again hopeless_names_do_not_hold_the_learner"
CASES="$CASES pinned_quic_wan_dial_failure_goes_to_the_fallback unloaded_quic_pin_dials_nothing_with_a_fallback"
for c in ${CASE:-$CASES}; do
    case " $CASES " in
    *" $c "*) "case_$c" ;;
    *) fail=$((fail + 1)); echo "FAIL no case $c" ;;
    esac
done

echo "desync-fallback: $pass passed, $fail failed"
[ "$fail" = 0 ] && [ "$pass" -gt 0 ]
