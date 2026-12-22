#!/bin/sh
set -u
skip() { echo "desync-tcp: $1 — cannot run"; exit 77; }
HERE="$(cd "$(dirname "$0")" && pwd)"
DRIVER="${DSYPLAY:-$HERE/../out/tests/dsyplay}"
[ -x "$DRIVER" ] || skip "no driver $DRIVER (make out/tests/dsyplay)"
DRIVER="$(cd "$(dirname "$DRIVER")" && pwd)/$(basename "$DRIVER")"

for t in ip python3 unshare mount; do command -v $t >/dev/null 2>&1 || skip "no $t"; done

if [ "${DSY_INNER:-}" != 1 ]; then
    NS=-mn
    [ "$(id -u)" = 0 ] || NS=-Urmn
    unshare $NS true 2>/dev/null || skip "unshare $NS unavailable"
    DSY_INNER=1 DSYPLAY="$DRIVER" exec unshare $NS sh "$0" "$@"
fi
mount -t tmpfs none /run 2>/dev/null || skip "cannot mount tmpfs on /run"
ip link set lo up 2>/dev/null

tmp="$(mktemp -d)"
pass=0 fail=0
PP=""
cleanup() {
    [ -n "$PP" ] && kill "$PP" 2>/dev/null
    ip netns del dsy-c 2>/dev/null
    ip netns del dsy-s 2>/dev/null
    rm -rf "$tmp"
}
trap cleanup EXIT
trap 'exit 1' INT TERM

check() {
    if [ "$2" = "pass" ]; then pass=$((pass + 1)); echo "ok   $1"; else
        fail=$((fail + 1)); printf 'FAIL %s: %s\n' "$1" "$3"
    fi
}

setup() {
    mtu="$1"; sts="$2"
    ip netns del dsy-c 2>/dev/null; ip netns del dsy-s 2>/dev/null
    ip netns add dsy-c || skip "netns add"
    ip netns add dsy-s || skip "netns add"
    ip link add vc mtu "$mtu" type veth peer name vs mtu "$mtu" || skip "veth"
    ip link set vc netns dsy-c
    ip link set vs netns dsy-s
    ip netns exec dsy-c ip addr add 10.77.0.1/24 dev vc
    [ -z "$UPLOAD" ] || ip netns exec dsy-c ip link set vc gso_max_segs 1
    ip netns exec dsy-c ip link set vc up
    [ -z "$INITCWND" ] || ip netns exec dsy-c ip route change 10.77.0.0/24 dev vc initcwnd "$INITCWND"
    ip netns exec dsy-c ip link set lo up
    ip netns exec dsy-s ip addr add 10.77.0.2/24 dev vs
    ip netns exec dsy-s ip link set vs up
    ip netns exec dsy-s ip link set lo up
    ip netns exec dsy-c sysctl -qw net.ipv4.tcp_timestamps=1
    ip netns exec dsy-c sysctl -qw net.ipv4.tcp_rmem="4096 50001 6291456"
    ip netns exec dsy-s sysctl -qw net.ipv4.tcp_timestamps="$sts"
}

LOSE=""
UPLOAD=""
INITCWND=""
WAIT_MS=0
OLD_KERNEL=
run() {
    name="$1"; prof="$2"; lng="$3"; sts="$4"; expect="$5"; mtu="$6"
    setup "$mtu" "$sts"
    [ -z "$LOSE" ] || ip netns exec dsy-s iptables -A INPUT -i vs -p tcp -m length --length "$LOSE" \
        -m limit --limit 1/hour --limit-burst 1 -j DROP || skip "iptables limit"
    js="$tmp/$name.json"
    ip netns exec dsy-s python3 -I "$HERE/desync-peer.py" vs 10.77.0.2 443 10.77.0.1 "$expect" "$js" \
        >"$tmp/$name.peer" 2>"$tmp/$name.peererr" &
    PP=$!
    i=0
    while [ $i -lt 40 ]; do grep -q READY "$tmp/$name.peer" 2>/dev/null && break; i=$((i + 1)); sleep 0.1; done
    env ${OLD_KERNEL:+DSY_OLD_KERNEL=1} DSY_WAIT_MS="$WAIT_MS" DSY_UPLOAD="$UPLOAD" DSY_FLIGHT_OUT="$tmp/$name.flight" ip netns exec dsy-c "$DRIVER" 10.77.0.2 443 "$prof" "$lng" \
        >"$tmp/$name.drv" 2>"$tmp/$name.drverr"
    wait "$PP" 2>/dev/null; PP=""
    rc="$(sed -n 's/^rc=//p' "$tmp/$name.drv")"
    echo "$rc" >"$tmp/$name.rc"
    sed -n 's/^reply=//p' "$tmp/$name.drv" >"$tmp/$name.reply"
    sed -n 's/^ttl=//p' "$tmp/$name.drv" >"$tmp/$name.ttl"
}

fixture_hex() {
    python3 -I -c "import re;print(open('$HERE/dsy-hello.h').read().count('0x'))" >/dev/null 2>&1
    python3 -I - "$HERE/dsy-hello.h" <<'PY'
import re, sys
b = bytes(int(x, 16) for x in re.findall(r'0x([0-9a-fA-F]{2})', open(sys.argv[1]).read()))
assert len(b) == 255, len(b)
print(b.hex())
PY
}

FHEX="$(fixture_hex)"

assert() {
    name="$1"; kind="$2"
    r="$(python3 -I -c "$CHECK" "$tmp/$name.json" "$tmp/$name.rc" "$tmp/$name.flight" "$FHEX" "$kind" "$tmp/$name.reply" "$tmp/$name.ttl" 2>&1)"
    if [ "$r" = "OK" ]; then check "$name" pass; else check "$name" fail "$r"; fi
}

CHECK='
import json, sys
js, rcf, flightf, fhex = sys.argv[1], sys.argv[2], sys.argv[3], sys.argv[4]
kind = sys.argv[5]
reply = open(sys.argv[6]).read().strip()
rc = open(rcf).read().strip()
ttl = open(sys.argv[7]).read().strip()
d = json.load(open(js))
segs = d["segs"]
pays = [s for s in segs]
def fail(m):
    print(m); sys.exit(0)
if ttl != "57": fail("the socket is left with a TTL of %s, it had 57" % ttl)
def frames(n):
    ids = [s["id"] for s in segs[:n]]
    if 0 in ids or any(b != a % 65535 + 1 for a, b in zip(ids, ids[1:])): fail("ids %r" % ids)
if kind == "profile1":
    if rc != "0": fail("rc=%s want 0" % rc)
    if len(pays) < 4: fail("segs=%d want>=4 %r" % (len(pays), pays))
    f, a, b, c = pays[0], pays[1], pays[2], pays[3]
    if not (f["rel"] == 0 and f["len"] == 680): fail("fake seg %r" % f)
    if not (a["rel"] == 0 and a["len"] == 1): fail("seg1 %r" % a)
    if not (b["rel"] == 1 and b["len"] == 112): fail("seg2 %r" % b)
    if not (c["rel"] == 113 and c["len"] == 142): fail("seg3 %r" % c)
    frames(4)
    T = a["ts"]
    if T is None or f["ts"] is None: fail("ts missing")
    if (f["ts"] - T) & 0xffffffff != (-1000) & 0xffffffff: fail("fake ts %d real %d" % (f["ts"], T))
    if any(s["rel"] == 0 and s["len"] == 255 for s in segs): fail("resent full hello")
    if d["app_hex"] != fhex: fail("app %d != fixture" % d["app_len"])
    if reply != "5": fail("reply=%s want 5" % reply)
elif kind == "profile6":
    if rc != "0": fail("rc=%s" % rc)
    if pays[0]["rel"] != 1000000: fail("first rel %r" % pays[0]["rel"])
    if d["app_hex"] != fhex: fail("app mismatch")
elif kind == "profile23":
    if rc != "0": fail("rc=%s" % rc)
    if not any(s["md5"] for s in segs): fail("no md5 decoy")
    if d["app_hex"] != fhex: fail("app mismatch")
elif kind == "profile21":
    if rc != "0": fail("rc=%s" % rc)
    if d["app_hex"] != fhex: fail("app mismatch")
elif kind == "enots":
    if rc != "-3": fail("rc=%s want -3" % rc)
    if len(segs) != 0: fail("payload captured %r" % segs)
elif kind in ("skipped", "late"):
    want = "-4" if kind == "skipped" else "-6"
    if rc != want: fail("rc=%s want %s" % (rc, want))
    if len(segs) != 0: fail("payload captured %r" % segs)
elif kind == "md5nots":
    if rc != "0": fail("rc=%s" % rc)
    if d["app_hex"] != fhex: fail("app mismatch")
elif kind == "long":
    if rc != "0": fail("rc=%s" % rc)
    biggest = max(s["len"] for s in segs)
    if biggest != 1000 - 40 - 12: fail("largest segment %d" % biggest)
    flight = open(flightf, "rb").read().hex()
    if d["app_hex"] != flight: fail("app %d != flight %d" % (d["app_len"], len(flight)//2))
elif kind in ("p14", "fakeonly"):
    if rc != "0": fail("rc=%s" % rc)
    want = [(0, 2), (2, 678), (0, 1), (1, 112), (113, 142)] if kind == "p14" else [(0, 680), (0, 255)]
    decoys = 2 if kind == "p14" else 1
    got = [(s["rel"], s["len"]) for s in segs]
    if got != want: fail("segments %r want %r" % (got, want))
    late = [(s["ts"] - segs[decoys]["ts"] + 2**31) % 2**32 - 2**31 for s in segs]
    if any(not -1050 <= t <= -1000 for t in late[:decoys]): fail("decoy ts %r" % late)
    if any(not 0 <= t <= 50 for t in late[decoys:]): fail("real ts %r" % late)
    if d["app_hex"] != fhex: fail("app %d != fixture" % d["app_len"])
    if reply != "5": fail("reply=%s want 5" % reply)
elif kind == "lost":
    if rc != "0": fail("rc=%s" % rc)
    got = [(s["rel"], s["len"]) for s in segs]
    if got[:3] != [(0, 1), (1, 112), (113, 142)]: fail("segments %r" % got)
    if not any(r == 0 for r, n in got[3:]): fail("no retransmission %r" % got)
    if d["app_hex"] != fhex: fail("app %d != fixture" % d["app_len"])
    if reply != "5": fail("reply=%s want 5" % reply)
elif kind in ("decoynodrop", "realnodrop"):
    if rc != "0": fail("rc=%s" % rc)
    total = 680 if kind == "decoynodrop" else 255
    shift = -1000 if kind == "decoynodrop" else 0
    want = [(0, 1), (1, total - 1), (0, 255)]
    got = [(s["rel"], s["len"]) for s in segs[:3]]
    if got != want: fail("segments %r want %r" % (got, want))
    frames(2)
    wins = [s["win"] for s in segs[:3]]
    if len(set(wins)) != 1 or wins[0] == 502: fail("windows %r, the kernel sends the last one" % wins)
    late = [(s["ts"] - segs[2]["ts"] + 2**31) % 2**32 - 2**31 for s in segs[:2]]
    if any(not shift - 50 <= t <= shift for t in late): fail("ts %r" % late)
    if d["app_hex"] != fhex: fail("app %d != fixture" % d["app_len"])
    if reply != "5": fail("reply=%s want 5" % reply)
elif kind == "shape":
    if rc != "0": fail("rc=%s" % rc)
    if any(s["rel"] == 0 and s["len"] == 255 for s in segs) and len(segs) > 1: fail("the plain hello went out as well %r" % segs)
    if d["app_hex"] != fhex: fail("app %d != fixture" % d["app_len"])
    if reply != "5": fail("reply=%s want 5" % reply)
elif kind == "odd":
    if rc != "0": fail("rc=%s" % rc)
    if [(s["rel"], s["len"]) for s in segs[:3]] != [(0, 680), (0, 1), (1, 254)]: fail("segments %r" % segs)
    if d["app_hex"] != fhex: fail("app %d != fixture" % d["app_len"])
    if reply != "5": fail("reply=%s want 5" % reply)
elif kind == "upload":
    if rc != "0": fail("rc=%s" % rc)
    flight, app = open(flightf, "rb").read(), bytes.fromhex(d["app_hex"])
    if not any(s["rel"] >= 10000 and s["len"] == 680 for s in segs[:1]): fail("no decoy ahead %r" % segs[:1])
    if app != flight: fail("%d bytes read, wrong at %r" % (len(app), [i for i, (a, b) in enumerate(zip(app, flight)) if a != b][:1]))
elif kind == "unseen":
    if rc != "0": fail("rc=%s" % rc)
    if [(s["rel"], s["len"]) for s in segs[:3]] != [(0, 680), (0, 1), (1, 254)]: fail("segments %r" % segs)
    probes = [e for e in d["empty"] if e["rel"] == 2**32 - 1]
    if [e["after"] for e in probes] != [0, 2]: fail("the kernel was to send two window probes: %r" % d["empty"])
    if any(e["ttl"] != 1 for e in probes + d["empty"][1:] if e in probes or e["after"] == 0): fail("empty ACKs a DPI sees: %r" % d["empty"])
    if d["app_hex"] != fhex: fail("app %d != fixture" % d["app_len"])
    if reply != "5": fail("reply=%s want 5" % reply)
elif kind == "zeroid":
    if rc != "0": fail("rc=%s" % rc)
    if [s["id"] for s in segs[:3]] != [0, 0, 0]: fail("ids %r" % [s["id"] for s in segs])
    if d["app_hex"] != fhex: fail("app mismatch")
elif kind == "push":
    if rc != "0": fail("rc=%s" % rc)
    if [s["push"] for s in segs[:4]] != [0, 0, 0, 0]: fail("push %r" % [s["push"] for s in segs])
elif kind == "overlap":
    flight = open(flightf, "rb").read()
    app = bytes.fromhex(d["app_hex"])
    if app and app != flight: fail("the server reads a damaged hello, name %r" % app[-13:])
    if rc != "-5" or segs: fail("rc=%s want -5, %d segments" % (rc, len(segs)))
print("OK")
'

run p1 1 0 1 255 1500;      assert p1 profile1
run p6 6 0 1 255 1500;      assert p6 profile6
run p23 23 0 1 255 1500;    assert p23 profile23
run p21 21 0 1 255 1500;    assert p21 profile21
run enots 1 0 0 255 1500;   assert enots enots
run md5nots 23 0 0 255 1500; assert md5nots md5nots
run long 1 1 1 1800 1000;   assert long long
run decoynodrop --lua-desync=multisplit:blob=fake_default_tls:tcp_ts=-1000:pos=1:nodrop 0 1 255 1500
assert decoynodrop decoynodrop
run realnodrop --lua-desync=multisplit:pos=1:nodrop 0 1 255 1500
assert realnodrop realnodrop
run nodrop_then_split_does_not_write_the_hello_twice 14 0 1 255 1500
assert nodrop_then_split_does_not_write_the_hello_twice p14
run fake_only_sends_the_fake_then_the_hello --lua-desync=fake:blob=fake_default_tls:tcp_ts=-1000 0 1 255 1500
assert fake_only_sends_the_fake_then_the_hello fakeonly
D=--lua-desync=
nth=0
for shape in fakedsplit:pos=midsld:pattern=fake_default_tls:tcp_ts=-1000:repeats=2 \
    fakeddisorder:pos=midsld:seqovl=midsld-1:seqovl_pattern=fake_default_tls:tcp_ts=-1000 \
    hostfakesplit:midhost=midsld:disorder_after:tcp_ts=-1000 \
    multidisorder:pos=1,midsld:seqovl=sniext:seqovl_pattern=0x4142 \
    multidisorder:pos=midsld:seqovl=midsld-1:seqovl_pattern=0x4142 \
    multisplit:pos=2:seqovl=681:seqovl_pattern=fake_default_tls:tcp_ts_up \
    "tcpseg:pos=0,-1:seqovl=1 ${D}drop"; do
    nth=$((nth + 1))
    run "shape$nth" "$D$shape" 0 1 255 1500
    assert "shape$nth" shape
done
nth=0
for odd in badsum tcp_ack=-66000 tcp_ack=1 tcp_flags_set=SYN tcp_flags_unset=ACK tcp_flags_set=SYN,FIN:tcp_flags_unset=ACK \
    tcp_flags_set=PSH,URG:badsum; do
    for sts in 1 0; do
        nth=$((nth + 1))
        run "real_flow_survives_each_kind_$nth" "${D}fake:blob=fake_default_tls:$odd ${D}multisplit:pos=1" 0 $sts 255 1500
        assert "real_flow_survives_each_kind_$nth" odd
    done
    for shape in hostfakesplit:midhost=midsld fakedsplit:pos=midsld:pattern=fake_default_tls fakeddisorder:pos=midsld:pattern=fake_default_tls; do
        nth=$((nth + 1))
        run "real_flow_survives_each_kind_$nth" "$D$shape:tcp_ts_up:$odd" 0 1 255 1500
        assert "real_flow_survives_each_kind_$nth" shape
    done
done
if command -v iptables >/dev/null 2>&1; then
    LOSE=53
    run lost_first_segment_comes_back_plain --lua-desync=multisplit:pos=1,midsld 0 1 255 1500
    LOSE=""
    assert lost_first_segment_comes_back_plain lost
fi
run push --lua-desync=multisplit:pos=1,midsld:repeats=2 1 1 1800 1500
assert push push
OLD_KERNEL=1
run no_empty_ack_passes_the_first_hop "${D}fake:blob=fake_default_tls:tcp_ts=-1000 ${D}multisplit:pos=1" 0 1 255 1500
OLD_KERNEL=
assert no_empty_ack_passes_the_first_hop unseen
UPLOAD=120000
for at in 1000000 10000:tcp_md5; do
    run "upload_past_a_decoy_at_$at" "--lua-desync=fake:blob=fake_default_tls:tcp_seq=$at ${D}multisplit:pos=1" 0 1 120255 1500
    assert "upload_past_a_decoy_at_$at" upload
done
UPLOAD=""
run zero_id_stays_zero --lua-desync=multisplit:pos=1,midsld:ip_id=zero 0 1 255 1500
assert zero_id_stays_zero zeroid
WAIT_MS=500
run a_decoy_older_than_the_connect_is_sent 1 0 1 255 1500
assert a_decoy_older_than_the_connect_is_sent profile1
WAIT_MS=1500
run a_decoy_newer_than_the_connect_is_not_sent 1 0 1 255 1500
assert a_decoy_newer_than_the_connect_is_not_sent late
WAIT_MS=0
INITCWND=1
run nodrop_past_the_first_window_is_not_sent --lua-desync=multisplit:pos=1:nodrop 1 1 1800 1000
assert nodrop_past_the_first_window_is_not_sent skipped
INITCWND=2
run nodrop_inside_the_first_window_is_sent --lua-desync=multisplit:pos=1:nodrop 1 1 1800 1000
assert nodrop_inside_the_first_window_is_sent long
INITCWND=""
run overlap --lua-desync=multidisorder:pos=midsld:seqovl=255 2 1 1710 1500
assert overlap overlap

echo "desync-tcp: $pass passed, $fail failed"
[ "$fail" = 0 ] && echo "desync-tcp: all checks passed"
[ "$fail" = 0 ]
