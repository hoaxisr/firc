#!/bin/sh
set -u
skip() { echo "desync-hs: $1 — cannot run"; exit 77; }
HERE="$(cd "$(dirname "$0")" && pwd)"
DRIVER="${DSYPLAY:-$HERE/../out/tests/dsyplay}"
[ -x "$DRIVER" ] || skip "no driver $DRIVER (make out/tests/dsyplay)"
DRIVER="$(cd "$(dirname "$DRIVER")" && pwd)/$(basename "$DRIVER")"
for t in ip tc python3 unshare mount iptables openssl; do command -v $t >/dev/null 2>&1 || skip "no $t"; done

if [ "${DSY_INNER:-}" != 1 ]; then
    NS=-mn
    [ "$(id -u)" = 0 ] || NS=-Urmn
    unshare $NS true 2>/dev/null || skip "unshare $NS unavailable"
    DSY_INNER=1 DSYPLAY="$DRIVER" exec unshare $NS sh "$0" "$@"
fi
mount -t tmpfs none /run 2>/dev/null || skip "cannot mount tmpfs on /run"

tmp="$(mktemp -d)"
pass=0 fail=0
PIDS=""
cleanup() {
    [ -z "$PIDS" ] || kill $PIDS 2>/dev/null
    for n in c r s; do ip netns del dsh-$n 2>/dev/null; done
    rm -rf "$tmp"
}
trap cleanup EXIT
trap 'exit 1' INT TERM

setup() {
    for n in c r s; do
        ip netns del dsh-$n 2>/dev/null
        ip netns add dsh-$n || skip "netns add"
        ip netns exec dsh-$n ip link set lo up
        ip netns exec dsh-$n sysctl -qw net.ipv4.tcp_timestamps=2 || skip "tcp_timestamps"
    done
    ip link add vc type veth peer name vr1 || skip "veth"
    ip link add vs type veth peer name vr2 || skip "veth"
    ip link set vc netns dsh-c; ip link set vr1 netns dsh-r
    ip link set vs netns dsh-s; ip link set vr2 netns dsh-r
    ip netns exec dsh-c ip addr add 10.77.0.1/24 dev vc
    ip netns exec dsh-r ip addr add 10.77.0.2/24 dev vr1
    ip netns exec dsh-r ip addr add 10.78.0.1/24 dev vr2
    ip netns exec dsh-s ip addr add 10.78.0.2/24 dev vs
    ip netns exec dsh-c ip link set vc up
    ip netns exec dsh-r ip link set vr1 up
    ip netns exec dsh-r ip link set vr2 up
    ip netns exec dsh-s ip link set vs up
    ip netns exec dsh-r tc qdisc add dev vr2 root netem delay 5ms || skip "netem"
    ip netns exec dsh-r sysctl -qw net.ipv4.ip_forward=1
    ip netns exec dsh-c ip route add default via 10.77.0.2
    ip netns exec dsh-s ip route add default via 10.78.0.1
}

wait_ready() {
    i=0
    while [ $i -lt 50 ] && ! grep -q READY "$1" 2>/dev/null; do i=$((i + 1)); sleep 0.1; done
}

up_to_six() {
    once="$1"
    shift
    for again in 1 2 3 4 5 6; do
        "$once" "$@"
        [ "$r" != OK ] || break
    done
    if [ "$r" = OK ]; then pass=$((pass + 1)); echo "ok   $name"; else
        fail=$((fail + 1)); printf 'FAIL %s: %s\n' "$name" "$r"
    fi
}

nth=0
LOSE="" REFUSE="" URGENT="" COOKIES=1 REPLY=5 DIAL=5000 SACK=1
try_run() {
    name="$1" prof="$2"
    nth=$((nth + 1))
    d="$tmp/$nth"
    mkdir "$d"
    setup
    ip netns exec dsh-c sysctl -qw net.ipv4.tcp_sack="$SACK"
    [ -z "$LOSE" ] || ip netns exec dsh-r iptables -A FORWARD -p tcp --syn -m limit --limit 1/hour --limit-burst "$LOSE" -j DROP || skip "iptables limit"
    [ -z "$REFUSE" ] || ip netns exec dsh-r iptables -A FORWARD -p tcp --syn -j REJECT --reject-with tcp-reset || skip "iptables reject"
    [ -z "$URGENT" ] || ip netns exec dsh-r iptables -A FORWARD -p tcp --tcp-flags URG URG -m limit --limit 1/hour --limit-burst 1 -j DROP || skip "iptables limit"
    ip netns exec dsh-s sysctl -qw net.ipv4.tcp_syncookies="$COOKIES" || skip "tcp_syncookies"
    PIDS=""
    for at in "c vc client" "s vs server"; do
        set -- $at
        ip netns exec dsh-$1 python3 -I "$HERE/desync-hs-peer.py" sniff $2 "$d/$3.json" >"$d/$3.out" 2>&1 &
        PIDS="$PIDS $!"
        wait_ready "$d/$3.out"
    done
    : >"$d/app"
    ip netns exec dsh-s python3 -I "$HERE/desync-hs-peer.py" serve 255 "$REPLY" "$d/app" >"$d/serve.out" 2>&1 &
    SRV=$!
    wait_ready "$d/serve.out"
    DSY_DIAL_MS="$DIAL" DSY_REPLY="$REPLY" DSY_FLIGHT_OUT="$d/flight" ip netns exec dsh-c "$DRIVER" 10.78.0.2 443 "$prof" 0 >"$d/drv" 2>&1
    grep -q '^rc=0' "$d/drv" || kill "$SRV" 2>/dev/null
    wait "$SRV" 2>/dev/null
    kill $PIDS 2>/dev/null
    wait $PIDS 2>/dev/null
    PIDS=""
    r="$(python3 -I -c "$CHECK" "$d" "$name" "$REPLY" 2>&1)"
}

run() { up_to_six try_run "$@"; }

CHECK='
import json, sys
tmp, name, reply = sys.argv[1:]
read = lambda x: open(tmp + "/" + x).read()
client, server = json.loads(read("client.json")), json.loads(read("server.json"))
drv, app, flight = read("drv").split(), read("app"), open(tmp + "/flight", "rb").read().hex()
SYN, ACK, URG = 2, 16, 32
up = [f for f in client if f["up"]]
syns = [f for f in up if f["flags"] & 0x17 == SYN]
arrived = [f for f in server if f["up"]]
def fail(m, *a):
    print(m % a if a else m); sys.exit(0)
def two(first, second):
    if len(syns) != 2: fail("%d SYNs, wanted ours and the kernel one: %r", len(syns), syns)
    a, b = syns
    if a["seq"] != b["seq"] or a["sport"] != b["sport"]: fail("another connection: %r", syns)
    if not a["seq"]: fail("the number is zero")
    for f, want in ((a, first), (b, second)):
        for k, v in want.items():
            if f[k] != v: fail("%s of a SYN is %r, wanted %r", k, f[k], v)
    if [f for f in up if f["flags"] & 4 and f["seq"] == a["seq"] + 1]: fail("the kernel reset the connection: %r", up)
    if a["ttl"] != 57 or b["ttl"] != 57: fail("SYN ttl %d %d", a["ttl"], b["ttl"])
def works():
    if "rc=0" not in drv: fail("driver: %r", drv)
    if app != flight: fail("the server read %d bytes of %d: %s", len(app) // 2, len(flight) // 2, app)
    if "reply=" + reply not in drv: fail("the reply was cut: %r", drv)
    if "ttl=57" not in drv: fail("the socket is left with %r", drv)
    wrong = [f["ttl"] for f in up if f["data"] and not f["flags"] & SYN and f["ttl"] != 57]
    if wrong: fail("data with a ttl of %r", wrong)
def before_the_hello(frames):
    n = next((i for i, f in enumerate(frames) if f["data"] and not f["flags"] & SYN), None)
    if n is None: fail("no data at all: %r", drv)
    return [f for f in frames[:n] if not f["flags"] & SYN], frames[n]
def hidden():
    early, _ = before_the_hello(arrived)
    if early: fail("empty ACKs reached the server before the hello: %r", early)
    shown = [f for f in before_the_hello(up)[0] if f["ttl"] != 1]
    if shown: fail("empty ACKs a DPI sees: %r", shown)
name = name.split("/")[0]
if name == "our_syn_goes_first_with_the_same_number":
    two({"data": "1603"}, {"data": ""})
    a, b = ({k: v for k, v in f["opts"].items() if k != "8"} for f in syns)
    if a != b or ("8" in syns[0]["opts"]) != ("8" in syns[1]["opts"]): fail("options %r", syns)
    if syns[0]["win"] != 29200: fail("window %d", syns[0]["win"])
    works()
elif name == "a_second_syn_carries_md5":
    two({"data": ""}, {"data": ""})
    if "19" not in syns[0]["opts"] or "19" in syns[1]["opts"]: fail("options %r", syns)
    works()
elif name == "no_empty_ack_leaves_before_the_hello":
    if len(syns) != 1: fail("%d SYNs", len(syns))
    hidden()
    works()
elif name == "wssize_server_sends_small_pieces":
    two({"win": 1}, {})
    if int(syns[0]["opts"]["3"], 16) != 6: fail("scale %r", syns[0]["opts"])
    sent = [len(f["data"]) // 2 for f in client if not f["up"] and f["data"]]
    if not sent or sent[0] > 64: fail("the server sent %r", sent[:5])
    if max(sent) < 1000: fail("the server never got its window back: %r", sent)
    early, hello = before_the_hello(arrived)
    if hello["win"] != 1: fail("the hello has a window of %d", hello["win"])
    if [f["win"] for f in early] != [1]: fail("ACKs before the hello: %r", early)
    works()
elif name == "a_server_with_cookies_keeps_the_scale":
    hidden()
    sent = [len(f["data"]) // 2 for f in client if not f["up"] and f["data"]]
    if max(sent) < 1000: fail("small pieces to the end: %r", sent[:20])
    works()
elif name == "an_ack_with_a_larger_ttl_leaves_at_once":
    early = [f["ttl"] for f in before_the_hello(up)[0]]
    if early != [5]: fail("ACKs before the hello: %r", early)
    works()
elif name == "an_own_narrow_ack_has_the_ttl_asked_for":
    early = [(f["ttl"], f["win"]) for f in before_the_hello(arrived)[0]]
    if early != [(4, 1)]: fail("ACKs that reached the server: %r", early)
    works()
elif name == "a_lost_oob_byte_stays_out_of_the_stream":
    if [f for f in arrived if f["flags"] & URG and f["seq"] == before_the_hello(up)[1]["seq"]] == []: fail("no urgent retransmit: %r", arrived)
    works()
elif name == "oob_byte_is_not_in_the_servers_stream":
    if len(syns) != 1: fail("%d SYNs", len(syns))
    first = before_the_hello(arrived)[1]
    if not first["flags"] & URG or len(first["data"]) != len(flight) + 2: fail("the hello went as %r", first)
    works()
elif name == "a_lost_syn_comes_back_from_the_kernel":
    if [f["ttl"] for f in syns] != [57, 57]: fail("SYNs %r", syns)
    hidden()
    works()
elif name == "a_server_that_is_silent_is_a_connect_failure":
    if drv != ["connect-fail", "110"]: fail("driver: %r", drv)
    if arrived: fail("the server saw %r", arrived)
elif name == "a_server_that_refuses_is_a_connect_failure":
    if drv != ["connect-fail", "111"]: fail("driver: %r", drv)
    if arrived: fail("the server saw %r", arrived)
elif name == "plain_strategies_connect_as_before":
    if len(syns) != 1: fail("%d SYNs", len(syns))
    works()
else: fail("no such check")
print("OK")
'

D=--lua-desync=
FAKE="--payload=tls_client_hello ${D}fake:blob=fake_default_tls:tcp_md5"
run our_syn_goes_first_with_the_same_number "${D}syndata:blob=0x1603 --payload=tls_client_hello ${D}multisplit:pos=1"
SACK=0
run our_syn_goes_first_with_the_same_number/sack "${D}syndata:blob=0x1603 --payload=tls_client_hello ${D}multisplit:pos=1"
SACK=1
run a_second_syn_carries_md5 "$FAKE --payload=empty --out-range=<s1 ${D}send:tcp_md5"
run no_empty_ack_leaves_before_the_hello "$FAKE --payload=empty --out-range=s1<d1 ${D}pktmod:ip_ttl=1"
run no_empty_ack_leaves_before_the_hello/cut "--payload=tls_client_hello ${D}multisplit:pos=1,midsld --payload=empty --out-range=s1<d1 ${D}pktmod:ip_ttl=1"
REPLY=60000
run wssize_server_sends_small_pieces "${D}wssize:wsize=1:scale=6"
run wssize_server_sends_small_pieces/cut "${D}wssize:wsize=1:scale=6 --payload=tls_client_hello ${D}multisplit:pos=1,midsld"
REPLY=5
for urp in b e 2 midsld; do run "oob_byte_is_not_in_the_servers_stream/$urp" "--in-range=-s1 ${D}oob:urp=$urp"; done
URGENT=1
for urp in b e midsld; do run "a_lost_oob_byte_stays_out_of_the_stream/$urp" "--in-range=-s1 ${D}oob:urp=$urp"; done
URGENT=""
run an_ack_with_a_larger_ttl_leaves_at_once "$FAKE --payload=empty --out-range=s1<d1 ${D}pktmod:ip_ttl=5"
run an_own_narrow_ack_has_the_ttl_asked_for "${D}wssize:wsize=1:scale=6 --payload=empty --out-range=s1<d1 ${D}pktmod:ip_ttl=5"
REPLY=60000 COOKIES=2
run a_server_with_cookies_keeps_the_scale "--payload=tls_client_hello ${D}multisplit:pos=1,midsld --payload=empty --out-range=s1<d1 ${D}pktmod:ip_ttl=1"
run wssize_server_sends_small_pieces/cookies "${D}wssize:wsize=1:scale=6"
REPLY=5 COOKIES=1
LOSE=1
run a_lost_syn_comes_back_from_the_kernel "$FAKE --payload=empty --out-range=s1<d1 ${D}pktmod:ip_ttl=1"
LOSE=50 DIAL=1500
run a_server_that_is_silent_is_a_connect_failure "${D}syndata"
LOSE="" DIAL=5000 REFUSE=1
run a_server_that_refuses_is_a_connect_failure "$FAKE --payload=empty --out-range=s1<d1 ${D}pktmod:ip_ttl=1"
run a_server_that_refuses_is_a_connect_failure/syndata "${D}syndata"
REFUSE=""
run plain_strategies_connect_as_before 23

openssl req -x509 -newkey rsa:2048 -nodes -keyout "$tmp/k.pem" -out "$tmp/c.pem" -days 2 -subj /CN=dsh.test >/dev/null 2>&1 \
    || skip "openssl cert"

filtered() {
    nth=$((nth + 1))
    d="$tmp/$nth"
    mkdir "$d"
    setup
    ip netns exec dsh-s env DSY_NAMES="rutracker.org=$1" python3 -I "$HERE/desync-dpi-peer.py" 0.0.0.0 443 "$tmp/c.pem" "$tmp/k.pem" srv vs 10.77.0.1 \
        >"$d/peer.out" 2>&1 &
    PIDS="$!"
    wait_ready "$d/peer.out"
}

unfiltered() {
    kill $PIDS 2>/dev/null
    wait $PIDS 2>/dev/null
    PIDS=""
}

late_syn() {
    ip netns exec dsh-c tc qdisc add dev vc root handle 1: prio &&
        ip netns exec dsh-c tc qdisc add dev vc parent 1:3 netem delay ${LATE}ms &&
        ip netns exec dsh-c tc filter add dev vc parent 1: prio 1 u32 match u16 1 0xffff at 34 flowid 1:1 &&
        ip netns exec dsh-c tc filter add dev vc parent 1: prio 2 u32 match u8 2 0xff at 33 flowid 1:3 || skip "tc filter"
}

try_warm() {
    name="$1" prof="$2" shape="$3" result="$4" files="$5" least="$6" most="$7"
    filtered "$RULE"
    [ -z "$REFUSE" ] || ip netns exec dsh-s iptables -A INPUT -p tcp --syn $REFUSE || skip "iptables refuse"
    [ -z "$LATE" ] || late_syn
    ip netns exec dsh-c python3 -I "$HERE/desync-hs-peer.py" sniff vc "$d/client.json" >"$d/client.out" 2>&1 &
    PIDS="$PIDS $!"
    wait_ready "$d/client.out"
    t0="$(date +%s%3N)"
    DSY_REPLY=600 DSY_FLIGHT_OUT="$d/flight" ip netns exec dsh-c "$DRIVER" 10.78.0.2 443 "$prof" 0 >"$d/drv" 2>&1
    took=$(($(date +%s%3N) - t0))
    unfiltered
    r="$(python3 -I -c "$WARM_CHECK" "$d" "$name" "$shape" "$result" "$files" 2>&1)"
    [ "$r" != OK ] || { [ "$took" -ge "$least" ] && [ "$took" -le "$most" ]; } || r="it took $took ms"
}

warm() { up_to_six try_warm "$@"; }

WARM_CHECK='
import json, sys
d, name, shape, result, files = sys.argv[1:]
drv, flight = open(d + "/drv").read().split(), open(d + "/flight", "rb").read().hex()
up = [f for f in json.load(open(d + "/client.json")) if f["up"]]
def fail(m, *a):
    print(m % a if a else m); sys.exit(0)
conns, ports = [], []
for f in up:
    if f["flags"] & 0x17 == 2:
        if not conns or (conns[-1][0]["sport"], conns[-1][0]["seq"]) != (f["sport"], f["seq"]): conns.append([])
        if f["sport"] not in ports: ports.append(f["sport"])
    conns[-1].append(f)
def kind(c):
    syn = c[0]
    if (syn["win"], syn["opts"].get("3")) == (1, "01"): return "-"
    return "+" if syn["win"] >= 14600 and syn["opts"].get("3") == conns[0][1]["opts"]["3"] != "01" else "?"
seen = " ".join("abcd"[ports.index(c[0]["sport"])] + kind(c) for c in conns)
if seen != shape: fail("connections %s, wanted %s", seen, shape)
for a, b in zip(conns, conns[1:]):
    if a[0]["sport"] == b[0]["sport"] and not a[-1]["flags"] & 4: fail("the first connection was not reset: %r", a[-1])
    if a[0]["sport"] == b[0]["sport"] and b[0]["at"] - a[-1]["at"] < 5: fail("the SYN left %.1f ms after the RST", b[0]["at"] - a[-1]["at"])
if drv[0] != "files=" + files: fail("descriptors: %r", drv)
reply = int(([w[6:] for w in drv if w.startswith("reply=")] or ["0"])[0])
if result == "won" and reply < 600: fail("no answer: %r", drv)
if result == "silent" and reply != -1: fail("an answer: %r", drv)
if result.startswith("fail") and " ".join(drv[1:]) != result.replace("fail", "alive=1 connect-fail") and " ".join(drv[1:]) != result: fail("driver: %r", drv)
name = name.split("/")[-1]
if name == "a_silent_server_is_asked_from_another_port" and not conns[0][-1]["flags"] & 4: fail("the silent connection was not reset: %r", conns[0][-1])
if name == "one_piece":
    data = [f["data"] for f in conns[-1] if f["data"]]
    if data[0] != flight: fail("the second hello went in pieces: %r", data)
if name == "in_pieces":
    data = [f for f in conns[-1] if f["data"]]
    if len(data) != 3 or data[0]["seq"] <= data[-1]["seq"] or len(data[-1]["data"]) != 2: fail("the second hello: %r", data)
if name == "tail":
    def sent(c):
        got = {}
        for f in c:
            if f["data"]: got[f["seq"] - c[0]["seq"] - 1] = bytes.fromhex(f["data"])
        out = b""
        for at in sorted(got): out = out[:at] + got[at]
        return out.hex()
    if sent(conns[0]) != flight[:-120]: fail("the first connection got %s", sent(conns[0]))
    if sent(conns[1]) != flight: fail("the second connection got %s", sent(conns[1]))
if name == "ttl":
    fakes = [sorted({f["ttl"] for f in c if f["data"] and "19" in f["opts"]}) for c in conns]
    if fakes != [[7], [11]]: fail("decoys with a ttl of %r", fakes)
print("OK")
'

WARM="${D}wssize:wsize=1:scale=1:warm"
REFUSE="" RULE=window-dpi LATE=""
LATE=15 RULE=window-ack warm the_second_answer_passes_before_the_hello 63 "a- a+" won 1 0 4000
warm the_filter_is_opened_from_the_same_port/in_pieces 63 "a- a+" won 1 0 4000
warm the_filter_is_opened_from_the_same_port/one_piece "$WARM" "a- a+" won 1 0 4000
DSY_TAIL=60 warm what_follows_the_hello_is_sent_once/tail 63 "a- a+" won 1 0 4000
DSY_TAIL=60 warm what_follows_the_hello_is_sent_once/tail "$WARM" "a- a+" won 1 0 4000
DSY_ONE_BYTE=1 warm one_byte_of_an_answer_opens_nothing "$WARM" "a- a+" silent 1 6000 7500
warm a_window_for_a_record_header_opens_nothing "${D}wssize:wsize=3:scale=1:warm" "a? b?" "fail 110" 0 2000 3500
DSY_TTL=56 DSY_TTL_THEN=52 warm the_second_connection_reads_a_ttl_of_its_own/ttl \
    "$WARM --payload=tls_client_hello ${D}fake:blob=fake_default_tls:ip_autottl=-2,3-20:tcp_md5 ${D}multisplit:pos=1,midsld" "a- a+" won 1 0 4000
RULE=window-dpi:1
warm a_silent_server_is_asked_from_another_port 63 "a- b- b+" won 1 1000 2500
RULE=silent-all
warm a_server_silent_twice_is_a_loss 63 "a- b-" "fail 110" 0 2000 3500
RULE=rst-all
warm a_server_that_resets_twice_is_a_loss 63 "a- b-" "fail 104" 0 0 4000
RULE=window-dpi
DSY_BIND_FAILS=1 warm a_port_refused_once_is_the_one_retry 63 "a- b- b+" won 1 0 4000
DSY_BIND_FAILS=9 warm a_port_refused_twice_is_a_loss 63 "a- b-" "fail 104" 0 0 4000
DSY_SECOND_FAILS=99 warm a_port_in_use_at_the_second_connect_is_a_loss 63 "a- b-" "fail 104" 0 0 4000
DSY_SECOND_FAILS=105 warm a_second_connection_without_memory_is_no_loss 63 "a- b-" "fail 105" 0 0 4000
warm a_warm_up_without_a_ttl_is_not_tried_twice "$WARM --payload=tls_client_hello ${D}fake:blob=fake_default_tls:ip_autottl=-2,3-20 ${D}multisplit:pos=1" "a-" "fail -8" 0 0 4000
REFUSE="-m statistic --mode nth --every 100 --packet 2 -j REJECT --reject-with tcp-reset"
warm a_second_connection_refused_once_is_the_one_retry 63 "a- a+ b- b+" won 1 0 4000
REFUSE="-m hashlimit --hashlimit-name second --hashlimit-mode srcport --hashlimit-above 1/hour --hashlimit-burst 2 -j REJECT --reject-with tcp-reset"
warm a_second_connection_refused_twice_is_a_loss 63 "a- a+ b- b+" "fail 111" 0 0 4000
REFUSE="-m hashlimit --hashlimit-name second --hashlimit-mode srcport --hashlimit-above 1/hour --hashlimit-burst 2 -j DROP"
warm a_second_connection_that_hangs_ends_in_8_s 63 "a- a+ b- b+" "fail 110" 0 6000 8500
DSY_DIAL_MS=5000 warm a_second_connection_that_hangs_ends_in_the_time_given 63 "a- a+ b- b+" "fail 110" 0 4990 5900
REFUSE="-j DROP"
warm a_server_nobody_hears_is_no_loss_of_the_strategy 63 "a- b-" "alive=0 connect-fail 110" 0 3000 4000
REFUSE="-j REJECT --reject-with tcp-reset"
warm a_server_that_refuses_is_no_loss_of_the_strategy 63 "a- b-" "alive=0 connect-fail 111" 0 0 4000
REFUSE=""

try_built_ins() {
    name="$3"
    filtered "$1"
    n=1 JOBS=""
    while [ $n -le 65 ]; do
        [ $n != 63 ] || n=64
        DSY_REPLY=600 ip netns exec dsh-c "$DRIVER" 10.78.0.2 443 $n 0 >"$d/$n.drv" 2>&1 &
        JOBS="$JOBS $!"
        [ $((n % 12)) != 0 ] || { wait $JOBS; JOBS=""; }
        n=$((n + 1))
    done
    wait $JOBS
    unfiltered
    got="$(grep -lE "$2" "$d"/*.drv | wc -l)"
    [ "$got" = 64 ] && r=OK || r="$got of 64"
}
up_to_six try_built_ins answer "^reply=([6-9]|[1-9][0-9])[0-9][0-9]" "every_other_built_in_opens_a_plain_server"
up_to_six try_built_ins window-dpi "^reply=-1$" "every_other_built_in_loses_to_the_filter"

echo "desync-hs: $pass passed, $fail failed"
[ "$fail" = 0 ]
