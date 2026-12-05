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
    ip netns exec dsy-c ip link set vc up
    ip netns exec dsy-c ip link set lo up
    ip netns exec dsy-s ip addr add 10.77.0.2/24 dev vs
    ip netns exec dsy-s ip link set vs up
    ip netns exec dsy-s ip link set lo up
    ip netns exec dsy-c sysctl -qw net.ipv4.tcp_timestamps=1
    ip netns exec dsy-s sysctl -qw net.ipv4.tcp_timestamps="$sts"
}

run() {
    name="$1"; prof="$2"; lng="$3"; sts="$4"; expect="$5"; mtu="$6"
    setup "$mtu" "$sts"
    js="$tmp/$name.json"
    ip netns exec dsy-s python3 -I "$HERE/desync-peer.py" vs 10.77.0.2 443 10.77.0.1 "$expect" "$js" \
        >"$tmp/$name.peer" 2>"$tmp/$name.peererr" &
    PP=$!
    i=0
    while [ $i -lt 40 ]; do grep -q READY "$tmp/$name.peer" 2>/dev/null && break; i=$((i + 1)); sleep 0.1; done
    DSY_FLIGHT_OUT="$tmp/$name.flight" ip netns exec dsy-c "$DRIVER" 10.77.0.2 443 "$prof" "$lng" \
        >"$tmp/$name.drv" 2>"$tmp/$name.drverr"
    wait "$PP" 2>/dev/null; PP=""
    rc="$(sed -n 's/^rc=//p' "$tmp/$name.drv")"
    echo "$rc" >"$tmp/$name.rc"
    sed -n 's/^reply=//p' "$tmp/$name.drv" >"$tmp/$name.reply"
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
    r="$(python3 -I -c "$CHECK" "$tmp/$name.json" "$tmp/$name.rc" "$tmp/$name.flight" "$FHEX" "$kind" "$tmp/$name.reply" 2>&1)"
    if [ "$r" = "OK" ]; then check "$name" pass; else check "$name" fail "$r"; fi
}

CHECK='
import json, sys
js, rcf, flightf, fhex = sys.argv[1], sys.argv[2], sys.argv[3], sys.argv[4]
kind = sys.argv[5]
reply = open(sys.argv[6]).read().strip()
rc = open(rcf).read().strip()
d = json.load(open(js))
segs = d["segs"]
pays = [s for s in segs]
def fail(m):
    print(m); sys.exit(0)
if kind == "profile1":
    if rc != "0": fail("rc=%s want 0" % rc)
    if len(pays) < 4: fail("segs=%d want>=4 %r" % (len(pays), pays))
    f, a, b, c = pays[0], pays[1], pays[2], pays[3]
    if not (f["rel"] == 0 and f["len"] == 680): fail("fake seg %r" % f)
    if not (a["rel"] == 0 and a["len"] == 1): fail("seg1 %r" % a)
    if not (b["rel"] == 1 and b["len"] == 112): fail("seg2 %r" % b)
    if not (c["rel"] == 113 and c["len"] == 142): fail("seg3 %r" % c)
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
elif kind == "md5nots":
    if rc != "0": fail("rc=%s" % rc)
    if d["app_hex"] != fhex: fail("app mismatch")
elif kind == "long":
    if rc != "0": fail("rc=%s" % rc)
    big = [s["len"] for s in segs if s["len"] > 920]
    if big: fail("oversized %r" % big)
    flight = open(flightf, "rb").read().hex()
    if d["app_hex"] != flight: fail("app %d != flight %d" % (d["app_len"], len(flight)//2))
print("OK")
'

run p1 1 0 1 255 1500;      assert p1 profile1
run p6 6 0 1 255 1500;      assert p6 profile6
run p23 23 0 1 255 1500;    assert p23 profile23
run p21 21 0 1 255 1500;    assert p21 profile21
run enots 1 0 0 255 1500;   assert enots enots
run md5nots 23 0 0 255 1500; assert md5nots md5nots
run long 1 1 1 1800 1000;   assert long long

echo "desync-tcp: $pass passed, $fail failed"
[ "$fail" = 0 ] && echo "desync-tcp: all checks passed"
[ "$fail" = 0 ]
