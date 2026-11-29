#!/bin/sh
# The node speed test end to end: fircd, tunvless and iperf3 against Xray-core nodes, each in a network namespace of
# its own, the router's way out counted by an "internet" namespace between them. XRAY= the xray binary; skipped
# without it or without iperf3.
set -u
HERE=$(cd "$(dirname "$0")" && pwd)
BE=$(cd "$HERE/../.." && pwd)
TV=$(cd "$BE/../tunvless" && pwd)

if [ "${FIRC_ST_E2E_INNER:-}" != 1 ]; then
    [ -n "${XRAY:-}" ] && [ -x "$XRAY" ] || { echo "speedtest: XRAY is not set — skipped"; exit 0; }
    [ -x /usr/bin/iperf3 ] || { echo "speedtest: no /usr/bin/iperf3 — skipped"; exit 0; }
    command -v iptables >/dev/null 2>&1 || { echo "speedtest: no iptables — skipped"; exit 0; }
    make -s -C "$BE" build/host/fircd >/dev/null || exit 1
    make -s -C "$TV" >/dev/null || exit 1
    T=$(mktemp -d)
    mkdir -p "$T/up" "$T/work"
    FIRC_ST_E2E_INNER=1 unshare -Urmn sh -c "mount -t tmpfs tmpfs /run && \
        mount -t overlay overlay -o lowerdir=/etc,upperdir=$T/up,workdir=$T/work /etc && \
        exec sh '$HERE/speedtest.sh'"
    rc=$?
    chmod -R u+rwx "$T" 2>/dev/null
    rm -rf "$T"
    exit $rc
fi

UUID=2f0c8a51-77d4-4b9e-a1c3-5e6f708192a3
PORT=10800
R=10.80.0.2 RGW=10.80.0.1
A=10.81.0.2 AGW=10.81.0.1
B=10.82.0.2 BGW=10.82.0.1
S=10.83.0.2 SGW=10.83.0.1
SV=1.0.0.1
KA=0000000a:A KB=0000000b:B
SOCK=/run/firc/firc.sock
W=$(mktemp -d)
export FIRC_TUNNELS_CACHE_DIR="$W/cache"
export FIRC_HWID_PATH="$W/hwid"
pass=0 fail=0
check() {
    if [ "$2" = "$3" ]; then pass=$((pass + 1)); echo "ok   $1"; else
        fail=$((fail + 1)); printf 'FAIL %s\n  expected: %s\n  actual:   %s\n' "$1" "$2" "$3"
    fi
}
cleanup() {
    [ -n "${FP:-}" ] && kill "$FP" 2>/dev/null && wait "$FP" 2>/dev/null
    for ns in stin sta stb sts; do
        ip netns pids "$ns" 2>/dev/null | xargs -r kill 2>/dev/null
        ip netns del "$ns" 2>/dev/null
    done
    if [ "$fail" != 0 ]; then
        echo "--- fircd log (tail)"; tail -n 60 "$W/fircd.log" 2>/dev/null
        echo "--- phases"; cat "$W/phases" 2>/dev/null
    fi
    rm -rf "$W"
}
trap cleanup EXIT
trap 'exit 1' INT TERM

IN() { ip netns exec stin "$@"; }
ip link set lo up
sysctl -qw net.ipv4.conf.all.rp_filter=0 net.ipv4.conf.default.rp_filter=0
for ns in stin sta stb sts; do ip netns add $ns; ip netns exec $ns ip link set lo up; done
IN sysctl -qw net.ipv4.ip_forward=1
ip link add v0 type veth peer name ir netns stin
ip addr add $R/24 dev v0
ip link set v0 up
ip route add default via $RGW
IN ip addr add $RGW/24 dev ir
IN ip link set ir up
leaf() {
    ip link add l0 netns "$1" type veth peer name "i$4" netns stin
    ip netns exec "$1" ip addr add "$2/24" dev l0
    ip netns exec "$1" ip link set l0 up
    ip netns exec "$1" ip route add default via "$3"
    IN ip addr add "$3/24" dev "i$4"
    IN ip link set "i$4" up
}
leaf sta $A $AGW a
leaf stb $B $BGW b
leaf sts $S $SGW s
# tunvless checks a node by a GET to 1.1.1.1 through it: the stand's internet answers it from the server's namespace.
ip netns exec sts ip addr add 1.1.1.1/32 dev lo
IN ip route add 1.1.1.1/32 via $S
# the iperf3 server on a public address too: Xray's freedom outbound does not dial private ones
ip netns exec sts ip addr add $SV/32 dev lo
IN ip route add $SV/32 via $S
ip netns exec sts python3 -m http.server 80 --bind 1.1.1.1 > /dev/null 2>&1 &

# What crosses the "internet": the test's iperf3 port from and to each node, and anything between the router and the
# server directly (a leak past the tunnels).
for r in "-s $SV -d $A -p tcp --sport 5201" "-s $A -d $SV -p tcp --dport 5201" \
         "-s $SV -d $B -p tcp --sport 5201" "-s $B -d $SV -p tcp --dport 5201" \
         "-s $R -d $SV" "-s $SV -d $R"; do
    # shellcheck disable=SC2086
    IN iptables -A FORWARD $r -j ACCEPT || { echo "speedtest: iptables refused a counter — skipped"; exit 0; }
done
ctr() { IN iptables -nvxL FORWARD | awk -v s="$1" -v d="$2" -v x="${3:-}" '$8 == s && $9 == d && (x == "" || index($0, x)) { print $2; exit }'; }
snap() {
    printf '%s %s %s %s %s %s\n' "$(ctr $SV $A spt:5201)" "$(ctr $A $SV dpt:5201)" "$(ctr $SV $B spt:5201)" \
        "$(ctr $B $SV dpt:5201)" "$(ctr $R $SV)" "$(ctr $SV $R)" > "$W/ctr.$1"
}
# field N of the difference between two snapshots: 1 srv>A, 2 A>srv, 3 srv>B, 4 B>srv, 5 router>srv, 6 srv>router
delta() { paste -d ' ' "$W/ctr.$1" "$W/ctr.$2" | awk -v n="$3" '{ print $(n + 6) - $n }'; }

xray_up() {
    cat > "$W/$3.json" <<EOF
{"log":{"loglevel":"warning"},"inbounds":[{"listen":"$2","port":$PORT,"protocol":"vless",
 "settings":{"clients":[{"id":"$UUID"}],"decryption":"none"},"streamSettings":{"network":"tcp","security":"none"}}],
 "outbounds":[{"protocol":"freedom"}]}
EOF
    ip netns exec "$1" "$XRAY" run -c "$W/$3.json" > "$W/$3.log" 2>&1 &
    eval "X_$3=\$!"
}
xray_up sta $A A
xray_up stb $B B
ip netns exec sts iperf3 -s -B $SV -p 5201 -J --logfile "$W/srv.json" > /dev/null 2>&1 &
ip netns exec sts iperf3 -s -B $SV -p 5202 -J --logfile "$W/prod-srv.json" > /dev/null 2>&1 &

mkdir -p /etc/firc
cat > /etc/firc/firc.conf <<EOF
configVersion: 0.7.0
app:
  httpWeb:
    enabled: false
  dnsProxy:
    host:
      address: "127.0.0.1"
      port: 13598
    upstream:
      address: 127.0.0.1
      port: 53
    disableRemap53: true
  netfilter:
    iptables:
      chainPrefix: FIRC_
  link: []
  speedtest:
    host: $SV
    port: 5201
EOF
cat > /etc/firc/tunnels.yaml <<EOF
tunnels:
  - id: t0
    device: tunvless0
    enable: true
    uplink: auto
    sources:
      - id: 0000000a
        link: "vless://$UUID@$A:$PORT?security=none&type=tcp#A"
      - id: 0000000b
        link: "vless://$UUID@$B:$PORT?security=none&type=tcp#B"
    active: 1
    interval: 5s
    advanced: { timeout: 3s }
EOF
sleep 1
cp /etc/firc/firc.conf "$W/firc.conf.before"
FIRC_TUNVLESS_BIN="$TV/out/tunvless" "$BE/build/host/fircd" --config /etc/firc/firc.conf > "$W/fircd.log" 2>&1 &
FP=$!
i=0
while [ $i -lt 50 ] && [ ! -S "$SOCK" ]; do sleep 0.2; i=$((i + 1)); done
if [ ! -S "$SOCK" ]; then
    echo "speedtest: fircd did not open $SOCK"; cat "$W/fircd.log"; fail=1; exit 1
fi

api() {
    if [ $# -ge 3 ]; then
        curl -s --unix-socket "$SOCK" -X "$1" -H 'Content-Type: application/json' -d "$3" "http://firc/api/v1$2"
    else
        curl -s --unix-socket "$SOCK" -X "$1" "http://firc/api/v1$2"
    fi
}
status() { curl -s -o /dev/null -w '%{http_code}' --unix-socket "$SOCK" -X POST -H 'Content-Type: application/json' -d "$1" "http://firc/api/v1/tunnels/speedtest"; }
jq_() { python3 -I -c "import json,sys; d=json.load(sys.stdin); print($1)"; }
phase() { api GET /tunnels/speedtest | jq_ '(d.get("running") or {}).get("phase", "idle")'; }
active() { api GET /tunnels/state | jq_ '",".join(d["tunnels"][0]["active"])'; }
tv_pid() {
    for p in /proc/[0-9]*; do
        [ "$(cat "$p/comm" 2>/dev/null)" = tunvless ] || continue
        tr '\0' ' ' < "$p/cmdline" 2>/dev/null | grep -q -- "-d $1 " && echo "${p#/proc/}"
    done
}
leftovers() {
    n=0
    for p in /proc/[0-9]*; do
        tr '\0' ' ' < "$p/cmdline" 2>/dev/null | grep -q -- "fircspeed0" && n=$((n + 1))
    done
    ip link show fircspeed0 > /dev/null 2>&1 && n=$((n + 1))
    echo $n
}
# Waits for the running test to end, its phases in $W/phases, a snapshot at the start of the upload.
run_to_end() {
    : > "$W/phases"
    last=
    i=0
    while [ $i -lt 500 ]; do
        ph=$(phase 2>/dev/null)
        [ -n "$ph" ] || { echo "speedtest: no answer from fircd"; tail -n 20 "$W/fircd.log"; return 1; }
        if [ "$ph" != "$last" ]; then
            echo "$ph" >> "$W/phases"
            [ "$ph" = upload ] && snap mid
            [ -n "${KILL_IN:-}" ] && [ "$ph" = "$KILL_IN" ] && { kill "$KILL_PID"; wait "$KILL_PID" 2>/dev/null; }
            [ -n "${CANCEL_IN:-}" ] && [ "$ph" = "$CANCEL_IN" ] && api DELETE /tunnels/speedtest > /dev/null
            last=$ph
        fi
        [ "$ph" = idle ] && return 0
        sleep 0.2
        i=$((i + 1))
    done
    return 1
}
last_of() { api GET /tunnels/speedtest | jq_ "d['last']['$1']"; }
speed_of() {
    api GET /tunnels | python3 -I -c "import json,sys; t=json.load(sys.stdin)['tunnels'][0]; print(json.dumps({'tunnel': t}))" > "$W/draft"
    api POST /tunnels/preview "$(cat "$W/draft")" | python3 -I -c "
import json,sys
rows={r['key']: r for r in json.load(sys.stdin)['nodes']}
s=rows['$1'].get('speed')
print('none' if s is None else '%s %s' % (s['down'], s['up']))"
}
# The iperf3 server's own record of each test, in order: its client, which way it ran, and the rate it saw.
server_tests() {
    python3 -I - "$1" <<'EOF'
import json, sys
text = open(sys.argv[1]).read()
dec, at, out = json.JSONDecoder(), 0, []
while True:
    while at < len(text) and text[at] != "{":
        at += 1
    if at >= len(text):
        break
    obj, at = dec.raw_decode(text, at)
    if "start" not in obj or not obj["start"].get("connected"):
        continue
    host = obj["start"]["connected"][0]["remote_host"]
    rev = obj["start"]["test_start"]["reverse"]
    # the server's own count: what it sent in a reverse run, what it received in a normal one
    bps = obj.get("end", {}).get("sum_sent" if rev else "sum_received", {}).get("bits_per_second", 0)
    out.append("%s %d %.1f" % (host, rev, bps / 1e6))
print("\n".join(out))
EOF
}
tests_n() { server_tests "$W/srv.json" | grep -c . ; }

i=0
while [ $i -lt 100 ] && [ "$(active 2>/dev/null)" != A ]; do sleep 0.2; i=$((i + 1)); done
# catches: a stand where the tunnel never came up, so nothing below proves anything
check "tunvless0 is up with A active" A "$(active)"
P0=$(tv_pid tunvless0)
ip -4 route show table all > "$W/routes.before"
ip -4 rule show > "$W/rules.before"
api GET /system/events?since=0 > "$W/ev.before"
ACT0=$(grep -o '"source":"tunvless0","message":"active' "$W/ev.before" | wc -l)

# 1. The reserve node B, while a connection through the active node A runs.
iperf3 -c $SV -p 5202 -4 --bind-dev tunvless0 -t 45 -b 2M -J > "$W/prod.json" 2>&1 &
PROD=$!
sleep 2
snap 0
# catches: a test of a saved, enabled, reserve node refused
check "a test of reserve node B starts" 202 "$(status "{\"id\":\"t0\",\"key\":\"$KB\"}")"
run_to_end
snap 1
# catches: the upload run first, or a test that never reaches its upload
check "it runs its download, then its upload, then ends" yes \
    "$(tr '\n' ' ' < "$W/phases" | grep -qE 'download upload .*idle$|download upload idle' && echo yes || echo no)"
# catches: a reserve node measured with no result, or a result not on its row
check "B's test is done" done "$(last_of outcome)"
SB=$(speed_of $KB)
check "B's row has a download and an upload" yes \
    "$(echo "$SB" | awk '$1 > 1 && $2 > 1 { print "yes"; exit } { print "no" }')"
server_tests "$W/srv.json" > "$W/tests"
# catches: the test leaving through the active node, the router itself, or in one direction only
check "the iperf3 server saw two tests, both from node B: download first, then upload" "$B 1 $B 0" \
    "$(awk '{ printf "%s%s %s", (NR > 1 ? " " : ""), $1, $2 }' "$W/tests")"
DOWN=$(echo "$SB" | cut -d' ' -f1)
UP=$(echo "$SB" | cut -d' ' -f2)
SRV_DOWN=$(sed -n 1p "$W/tests" | cut -d' ' -f3)
SRV_UP=$(sed -n 2p "$W/tests" | cut -d' ' -f3)
# catches: the sender's count reported, or download and upload swapped
check "download is what the server sent (±10%)" yes \
    "$(awk -v a="$DOWN" -v b="$SRV_DOWN" 'BEGIN { print (a > b * 0.9 && a < b * 1.1) ? "yes" : "no" }')"
check "upload is what the server received (±10%)" yes \
    "$(awk -v a="$UP" -v b="$SRV_UP" 'BEGIN { print (a > b * 0.9 && a < b * 1.1) ? "yes" : "no" }')"
# catches: directions swapped on the wire: in the download the server sends to B, in the upload B sends to it
check "download: srv>B carries the bulk" yes "$([ "$(delta 0 mid 3)" -gt $((20 * $(delta 0 mid 4) + 100000)) ] && echo yes || echo no)"
check "upload: B>srv carries the bulk" yes "$([ "$(delta mid 1 4)" -gt $((20 * $(delta mid 1 3) + 100000)) ] && echo yes || echo no)"
check "nothing of the test through node A" "0 0" "$(delta 0 1 1) $(delta 0 1 2)"
check "nothing between the router and the server directly" "0 0" "$(delta 0 1 5) $(delta 0 1 6)"
# catches: the running tunnel restarted, switched or its connection dropped by the test
check "tunvless0 keeps its process" "$P0" "$(tv_pid tunvless0)"
check "A is still the only active node" A "$(active)"
api GET /system/events?since=0 > "$W/ev.after"
check "no new active line for tunvless0 in the journal" "$ACT0" \
    "$(grep -o '"source":"tunvless0","message":"active' "$W/ev.after" | wc -l)"
wait "$PROD"
check "the connection through tunvless0 ran its 45 s without an error" "0 none" \
    "$? $(python3 -I -c "import json; d=json.load(open('$W/prod.json')); print(d.get('error', 'none'))")"
check "that connection left by node A" "$A" "$(server_tests "$W/prod-srv.json" | cut -d' ' -f1 | sort -u)"
# catches: the test tunnel, its device or a child left behind, or a route or rule changed
check "nothing of the test is left" 0 "$(leftovers)"
ip -4 route show table all > "$W/routes.after"
ip -4 rule show > "$W/rules.after"
check "IPv4 routes and rules are as they were" "" "$(diff "$W/routes.before" "$W/routes.after"; diff "$W/rules.before" "$W/rules.after")"

# 2. B down before the test: it fails at once, and nothing goes another way.
kill "$X_B"; wait "$X_B" 2>/dev/null
N0=$(tests_n)
snap 2
sleep 3
check "a test of B, now down, starts" 202 "$(status "{\"id\":\"t0\",\"key\":\"$KB\"}")"
run_to_end
snap 3
check "it fails" failed "$(last_of outcome)"
WHY=$(last_of why)
echo "     (why: $WHY)"
check "iperf3 never reached the server" "$N0" "$(tests_n)"
check "no fallback to A, to the router's own way out" "0 0 0 0" "$(delta 2 3 1) $(delta 2 3 2) $(delta 2 3 5) $(delta 2 3 6)"
check "B's row shows the failure" "None None" "$(speed_of $KB)"
check "nothing left after the failure" 0 "$(leftovers)"

# 3. B dies in the middle of its download.
xray_up stb $B B
sleep 4
snap 4
check "a test of B, back up, starts" 202 "$(status "{\"id\":\"t0\",\"key\":\"$KB\"}")"
KILL_IN=download KILL_PID=$X_B run_to_end
KILL_IN=
snap 5
check "the test does not succeed" yes "$(last_of outcome | grep -qE '^(failed|partial)$' && echo yes || echo no)"
check "no byte of it through A or around the tunnels" "0 0 0 0" "$(delta 4 5 1) $(delta 4 5 2) $(delta 4 5 5) $(delta 4 5 6)"
check "nothing left after the node died" 0 "$(leftovers)"
xray_up stb $B B

# 4. The active node A, cancelled in its download, then measured whole.
sleep 4
check "a test of active node A starts" 202 "$(status "{\"id\":\"t0\",\"key\":\"$KA\"}")"
CANCEL_IN=download run_to_end
CANCEL_IN=
check "a cancel ends it" cancelled "$(last_of outcome)"
check "nothing left after the cancel" 0 "$(leftovers)"
check "a cancelled test keeps no result" none "$(speed_of $KA)"
sleep 3
N1=$(tests_n)
snap 6
check "A's test starts again" 202 "$(status "{\"id\":\"t0\",\"key\":\"$KA\"}")"
run_to_end
snap 7
check "A's test is done" done "$(last_of outcome)"
server_tests "$W/srv.json" | tail -n +$((N1 + 1)) > "$W/tests.a"
check "both of A's runs came from node A" "$A $A" "$(cut -d' ' -f1 "$W/tests.a" | tr '\n' ' ' | sed 's/ $//')"
check "nothing of it through B or around the tunnels" "0 0 0 0" "$(delta 6 7 3) $(delta 6 7 4) $(delta 6 7 5) $(delta 6 7 6)"
check "tunvless0 still the same process" "$P0" "$(tv_pid tunvless0)"

# 5. One test at a time; the results live in memory only.
sleep 3
check "another test starts" 202 "$(status "{\"id\":\"t0\",\"key\":\"$KB\"}")"
check "a second test while one runs is refused" 409 "$(status "{\"id\":\"t0\",\"key\":\"$KA\"}")"
run_to_end
check "firc.conf is not written by a test" "" "$(diff "$W/firc.conf.before" /etc/firc/firc.conf)"
check "no result on disk" 0 "$(grep -rl "$KA\|\"down\"" /etc/firc "$W/cache" 2>/dev/null | wc -l)"
check "no link or UUID in fircd's log or journal" 0 "$(cat "$W/fircd.log" "$W/ev.after" | grep -c "vless://\|$UUID")"
kill "$FP"; wait "$FP" 2>/dev/null
check "fircd stops with nothing of the test left" 0 "$(leftovers)"
FIRC_TUNVLESS_BIN="$TV/out/tunvless" "$BE/build/host/fircd" --config /etc/firc/firc.conf >> "$W/fircd.log" 2>&1 &
FP=$!
i=0
while [ $i -lt 100 ] && [ "$(active 2>/dev/null)" != A ]; do sleep 0.2; i=$((i + 1)); done
check "after a restart of fircd no result is left" "none none" "$(speed_of $KA) $(speed_of $KB)"

# 6. fircd killed outright in the middle of a test: the test tunnel goes with it (its parent-death signal), the device
# with the tunnel, and iperf3, whose socket is bound to that device, ends on its own; nothing leaves another way.
sleep 3
snap 8
check "a test of B starts before the crash" 202 "$(status "{\"id\":\"t0\",\"key\":\"$KB\"}")"
i=0
while [ $i -lt 100 ] && [ "$(phase)" != download ]; do sleep 0.2; i=$((i + 1)); done
kill -9 "$FP"; wait "$FP" 2>/dev/null; FP=
i=0
while [ $i -lt 25 ] && ip link show fircspeed0 > /dev/null 2>&1; do sleep 0.2; i=$((i + 1)); done
check "fircspeed0 is gone within 5 s of fircd's death" 1 "$(ip link show fircspeed0 > /dev/null 2>&1; echo $?)"
check "the test tunnel is gone" "" "$(tv_pid fircspeed0)"
i=0
while [ $i -lt 100 ] && [ "$(leftovers)" != 0 ]; do sleep 0.2; i=$((i + 1)); done
check "iperf3 ends on its own within 20 s" 0 "$(leftovers)"
snap 9
check "nothing of it through A or around the tunnels" "0 0 0 0" "$(delta 8 9 1) $(delta 8 9 2) $(delta 8 9 5) $(delta 8 9 6)"

echo "speedtest: $pass passed, $fail failed"
[ "$fail" = 0 ]
