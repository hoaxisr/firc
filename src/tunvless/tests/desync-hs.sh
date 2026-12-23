#!/bin/sh
set -u
skip() { echo "desync-hs: $1 — cannot run"; exit 77; }
HERE="$(cd "$(dirname "$0")" && pwd)"
DRIVER="${DSYPLAY:-$HERE/../out/tests/dsyplay}"
[ -x "$DRIVER" ] || skip "no driver $DRIVER (make out/tests/dsyplay)"
DRIVER="$(cd "$(dirname "$DRIVER")" && pwd)/$(basename "$DRIVER")"
for t in ip tc python3 unshare mount iptables; do command -v $t >/dev/null 2>&1 || skip "no $t"; done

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

nth=0
LOSE="" REFUSE="" URGENT="" COOKIES=1 REPLY=5 DIAL=5000 SACK=1
run() {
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
    if [ "$r" = OK ]; then pass=$((pass + 1)); echo "ok   $name"; else
        fail=$((fail + 1)); printf 'FAIL %s: %s\n' "$name" "$r"
    fi
}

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

echo "desync-hs: $pass passed, $fail failed"
[ "$fail" = 0 ]
