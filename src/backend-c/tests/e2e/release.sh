#!/bin/sh
set -u
HERE=$(cd "$(dirname "$0")" && pwd)
BE=$(cd "$HERE/../.." && pwd)

if [ "${FIRC_RELEASE_E2E_INNER:-}" != 1 ]; then
    make -s -C "$BE" build/host/fircd >/dev/null || exit 1
    T=$(mktemp -d)
    mkdir -p "$T/up" "$T/work"
    FIRC_RELEASE_E2E_INNER=1 unshare -Urmn sh -c "mount -t tmpfs tmpfs /run && \
        mount -t overlay overlay -o lowerdir=/etc,upperdir=$T/up,workdir=$T/work /etc && \
        exec sh '$HERE/release.sh'"
    rc=$?
    chmod -R u+rwx "$T" 2>/dev/null
    rm -rf "$T"
    exit $rc
fi

FIRCD=$BE/build/host/fircd
N=rlan
RUN=/run/firc
W=$(mktemp -d)
export FIRC_TUNNELS_CACHE_DIR="$W/cache" FIRC_UPDATE_DIR="$W/update" FIRC_HWID_PATH="$W/hwid"
pass=0 fail=0
check() {
    if [ "$2" = "$3" ]; then pass=$((pass + 1)); echo "ok   $1"; else
        fail=$((fail + 1)); printf 'FAIL %s\n  expected: %s\n  actual:   %s\n' "$1" "$2" "$3"
    fi
}
FP=
cleanup() {
    [ -n "$FP" ] && kill "$FP" 2>/dev/null && wait "$FP" 2>/dev/null
    ip netns del $N 2>/dev/null
    [ "$fail" = 0 ] || tail -n 60 "$W/fircd.log"
    rm -rf "$W"
}
trap cleanup EXIT
trap 'exit 1' INT TERM

ip link set lo up
sysctl -qw net.ipv4.ip_forward=1
ip netns add $N
ip link add l0 type veth peer name l1 netns $N
ip addr add 10.77.0.1/24 dev l0
ip link set l0 up
ip netns exec $N ip addr add 10.77.0.2/24 dev l1
ip netns exec $N ip link set l1 up
ip netns exec $N ip route add default via 10.77.0.1
ip link add w0 type dummy
ip addr add 10.78.0.2/24 dev w0
ip link set w0 up

mkdir -p /etc/firc
cat > /etc/firc/firc.conf <<EOF
configVersion: 0.7.0
app:
  httpWeb:
    enabled: false
  dnsProxy:
    host:
      address: "127.0.0.1"
      port: 13631
    upstream:
      address: 127.0.0.1
      port: 15353
    disableRemap53: true
  netfilter:
    iptables:
      chainPrefix: FIRC_
  link: [l0]
EOF
cat > /etc/firc/groups.yaml <<EOF
configVersion: 0.7.0
groups:
  - id: 0000aa01
    name: G0
    interface: w0
    enable: true
    rules:
      - { id: 0000ab01, type: subnet, rule: 10.82.0.0/24, enable: true }
EOF

cat > "$W/ct.py" <<'EOF'
import socket, struct
s = socket.socket(socket.AF_NETLINK, socket.SOCK_RAW, 12)
s.sendto(struct.pack("=IHHII", 20, 0x101, 0x301, 1, 0) + bytes([socket.AF_INET, 0, 0, 0]), (0, 0))
n, done = 0, False
while not done:
    b = s.recv(65536)
    while len(b) >= 16:
        size, kind = struct.unpack_from("=IH", b)
        if kind == 2:
            raise SystemExit("conntrack dump refused")
        if kind == 3:
            done = True
            break
        a, at = b[20:size], 0
        while at + 4 <= len(a):
            alen, atype = struct.unpack_from("=HH", a, at)
            if atype & 0x3fff == 8 and a[at + 4:at + 8] != bytes(4):
                n += 1
            at += (alen + 3) & ~3
        b = b[(size + 3) & ~3:]
print(n)
EOF
chains() {
    for t in filter mangle nat; do iptables-legacy-save -t $t; ip6tables-legacy-save -t $t; done 2>/dev/null |
        grep -cE "FIRC_|OTHER_"
}
rules() { { ip rule; ip -6 rule; } | grep -cE '^(48|49|50|51):'; }
guards() { ip rule | grep -c '^51:.*fwmark 0x400.0000/0x40ff0000 blackhole'; }
routes() { { ip route show table all; ip -6 route show table all; } | grep -cE 'proto 102( |$)'; }
flows() { python3 "$W/ct.py"; }
state() { echo "$([ "$(chains)" -gt 0 ] && echo chains) $([ "$(rules)" -gt 0 ] && echo rules) $([ "$(routes)" -gt 0 ] && echo routes) $([ "$(flows)" -gt 0 ] && echo flows)"; }
full() { echo "$(chains) $(rules) $(routes) $(flows)"; }
files() { ls "$RUN" | tr '\n' ' '; }
send() {
    ip netns exec $N python3 -c '
import socket
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.bind(("10.77.0.2", 40000))
s.sendto(b"x", ("10.82.0.5", 9999))'
}
start() {
    : > "$W/fircd.log"
    "$FIRCD" --config /etc/firc/firc.conf >> "$W/fircd.log" 2>&1 &
    FP=$!
    i=0
    while [ $i -lt 100 ] && ! grep -q 'netfilter pass (full).* (ok)' "$W/fircd.log"; do
        sleep 0.1; i=$((i + 1))
    done
    send
}
release() { "$FIRCD" --config /etc/firc/firc.conf --release >> "$W/fircd.log" 2>&1; echo $?; }

"$FIRCD" --purge --release >/dev/null 2>&1
check "--release does not mix with --purge" 2 $?
start
check "the daemon steers a flow" "chains rules routes flows" "$(state)"
check "and guards nothing while it runs" 0 "$(guards)"
BEFORE=$(full)
check "a release under a running fircd is refused" 1 "$(release)"
check "and touches nothing" "$BEFORE" "$(full)"

kill -9 "$FP"
wait "$FP" 2>/dev/null
FP=
check "a killed daemon leaves everything" "$BEFORE" "$(full)"
rm -f "$RUN/firc.sock"
mv "$RUN/fircd.lock" "$W/fircd.lock"
mkdir "$RUN/fircd.lock"
check "a release without the lock is refused" 1 "$(release)"
check "and touches nothing without the lock" "$BEFORE" "$(full)"
rmdir "$RUN/fircd.lock"
mv "$W/fircd.lock" "$RUN/fircd.lock"
KEPT=$(files)
check "a release after a kill succeeds" 0 "$(release)"
check "and leaves nothing in the kernel" "0 0 0 0" "$(full)"
check "and keeps the state files" "$KEPT" "$(files)"
check "a second release succeeds" 0 "$(release)"

start
check "the daemon starts again after a release" "$BEFORE" "$(full)"
kill "$FP"
wait "$FP" 2>/dev/null
FP=
check "a stopped daemon leaves its barrier, its guard and its flows" "chains rules routes flows" "$(state)"
check "the guard is its one rule" "1 1" "$(guards) $(rules)"
check "a release after a stop succeeds" 0 "$(release)"
check "and leaves nothing in the kernel after a stop" "0 0 0 0" "$(full)"

prefix() { sed -i "s/chainPrefix: .*/chainPrefix: $1/" /etc/firc/firc.conf; }
start
kill -9 "$FP"
wait "$FP" 2>/dev/null
FP=
prefix OTHER_
check "a release after the prefix changed succeeds" 0 "$(release)"
check "and leaves nothing under either prefix" "0 0 0 0" "$(full)"
start
kill "$FP"
wait "$FP" 2>/dev/null
prefix FIRC_
start
kill "$FP"
wait "$FP" 2>/dev/null
FP=
start
check "a start after a stop takes the guard away" "0 $BEFORE" "$(guards) $(full)"
kill "$FP"
wait "$FP" 2>/dev/null
FP=
check "a start takes the barrier of the old prefix" 0 "$(iptables-legacy-save -t filter | grep -c OTHER_)"
prefix OTHER_
start
kill -9 "$FP"
wait "$FP" 2>/dev/null
FP=
cp /etc/firc/firc.conf "$W/firc.conf"
printf 'configVersion: [\n' > /etc/firc/firc.conf
check "a release with a broken config succeeds" 0 "$(release)"
check "and leaves nothing under the prefix that config had" "0 0 0 0" "$(full)"
mv /etc/firc "$W/firc"
check "a release without a configuration succeeds" 0 "$(release)"
check "and creates none" no "$([ -e /etc/firc ] && echo yes || echo no)"
mv "$W/firc" /etc/firc
cp "$W/firc.conf" /etc/firc/firc.conf
prefix FIRC_

ip route add unreachable 198.18.0.0/15 metric 4096 table 4096 proto boot
check "a release finds a copy written after the last one" 0 "$(release)"
check "and removes it" "" "$(ip route show table 4096 2>/dev/null)"

purge() { "$FIRCD" --config /etc/firc/firc.conf --purge >> "$W/fircd.log" 2>&1; echo $?; }
start
SET=FIRC_0000aa01S4
iptables-legacy -A INPUT -m set --match-set "$SET" src -j ACCEPT
check "a foreign rule holds a set of ours" 1 "$(iptables-legacy-save -t filter | grep -c -- "-A INPUT")"
kill -9 "$FP"
wait "$FP" 2>/dev/null
prefix OTHER_
start
check "a set held under the old prefix does not stop the start" yes "$(grep -q 'netfilter pass (full).* (ok)' "$W/fircd.log" && echo yes)"
kill "$FP"
wait "$FP" 2>/dev/null
FP=
check "a release says the set is still there" 1 "$(release)"
check "a purge says so" 1 "$(purge)"
check "and a second purge too" 1 "$(purge)"
iptables-legacy -F INPUT
check "a purge without the foreign rule succeeds" 0 "$(purge)"
check "and leaves no run directory" no "$([ -e "$RUN" ] && echo yes || echo no)"

prefix FIRC_
start
kill "$FP"
wait "$FP" 2>/dev/null
FP=
prefix FIRC_X_
ip route flush proto 102
ip route add 198.18.0.0/15 dev w0 metric 4096
"$FIRCD" --config /etc/firc/firc.conf >> "$W/fircd.log" 2>&1
check "a start that cannot protect the pool ends" 1 $?
ip route del 198.18.0.0/15 dev w0 metric 4096
check "and an old prefix that begins the new one leaves the new barrier" 1 "$(iptables-legacy-save -t filter | grep -c -- '-j FIRC_X_POOLREJECT')"
prefix FIRC_

start
kill -9 "$FP"
wait "$FP" 2>/dev/null
stdbuf -oL ip monitor rule > "$W/rules" &
MON=$!
sleep 0.5
start
kill "$MON"
wait "$MON" 2>/dev/null
check "a start after a kill puts the guard before it takes the group's rule" "guard rule" \
    "$(awk '/^51:.*blackhole/ && !g { g = 1; printf "guard " } /^Deleted 50:/ && !r { r = 1; printf "rule" }' "$W/rules")"
check "a start after a kill leaves nothing of the killed daemon" "$BEFORE" "$(full)"
kill -9 "$FP"
wait "$FP" 2>/dev/null
FP=
"$FIRCD" --config /etc/firc/firc.conf --purge >> "$W/fircd.log" 2>&1
check "a purge takes the flows too" "0 0 0 0 0" "$? $(full)"
check "and the run directory" no "$([ -e "$RUN" ] && echo yes || echo no)"

echo "release e2e: $pass passed, $fail failed"
[ "$fail" = 0 ]
