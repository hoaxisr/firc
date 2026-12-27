#!/bin/sh
# UDP through the tunnel on a local test bed: no real node and no internet.
#
# run-tunnel.sh covers TCP (synthesis, retransmission, recovery after loss). UDP has none of
# that and fails in other ways. This checks what can break silently:
#
#   1. datagram boundaries. VLESS carries datagrams in a stream with a two-byte length, and the
#      TLS record knows nothing of them: one datagram may span two records, and one record may
#      bring one and a half datagrams. A reassembly bug looks like "works, but sometimes the data is
#      wrong", so the CONTENT of every answer is compared, not only their count. The server
#      echoes in pieces cut between the length bytes and inside datagrams (fake-vless.py,
#      echo_in_pieces), so these records come every time, not by chance;
#   2. sizes at the edges: 1 byte, exactly the MTU, and above the MTU (that one reaches the
#      client in fragments, and its stack must reassemble them);
#   3. no ICMP refusal. If the tunnel answered UDP with "port unreachable", the client would
#      decide the port is closed, and QUIC would fail even with datagrams carried correctly.
#
# Usage: tests/run-udp.sh
set -eu
cd "$(dirname "$0")/.."

BIN="${TUNVLESS:-./out/tunvless}"
[ -x "$BIN" ] || { echo "no binary: $BIN (make)"; exit 2; }

NS=tunvless-udp
UUID=8f7d3b1a-2c4e-4f60-9a81-b5d7e6c30124
PORT=10800
# Not in 127.0.0.0/8: such a node is rejected as one with no peer (sublink.c).
NODE=10.66.0.1
WORK="$(mktemp -d)"

down() {
    [ -n "${SRV_PID:-}" ] && kill "$SRV_PID" 2>/dev/null || true
    [ -n "${TUN_PID:-}" ] && kill "$TUN_PID" 2>/dev/null || true
    SRV_PID= TUN_PID=
    ip netns pids "$NS" 2>/dev/null | xargs -r kill 2>/dev/null || true
    ip netns delete "$NS" 2>/dev/null || true
}
cleanup() {
    down
    rm -rf "$WORK"
}
trap cleanup EXIT INT TERM

LINK="vless://$UUID@$NODE:$PORT?security=none&type=tcp#local"

up() {
    SUB=$1; shift
    mkdir -p "$WORK/$SUB"
    ip netns delete "$NS" 2>/dev/null || true
    ip netns add "$NS"
    ip netns exec "$NS" ip link set lo up
    ip netns exec "$NS" ip addr add "$NODE/32" dev lo

    ip netns exec "$NS" python3 tests/fake-vless.py --port "$PORT" --uuid "$UUID" --mb 1 --bind "$NODE" "$@" \
        > "$WORK/$SUB/srv.log" 2>&1 &
    SRV_PID=$!
    sleep 1

    ip netns exec "$NS" env STEER_TUN_STATS=1 "$BIN" "$LINK" -d vl -r 203.0.113.0/24 \
        > "$WORK/$SUB/tun.log" 2>&1 &
    TUN_PID=$!

    for _ in $(seq 50); do
        ip netns exec "$NS" ip route show 203.0.113.0/24 2>/dev/null | grep -q 'dev vl' && break
        sleep 0.2
    done
    if ! ip netns exec "$NS" ip route show 203.0.113.0/24 2>/dev/null | grep -q 'dev vl'; then
        echo "device vl or the route into it did not come up:"; sed 's/^/  /' "$WORK/$SUB/tun.log"; exit 1
    fi
}

cat > "$WORK/client.py" <<'PY'
import re, socket, sys, time

MODE, SRV_LOG, TUN_LOG = sys.argv[1:4]
TARGET_A, TARGET_B = "203.0.113.7", "203.0.113.9"
fails = []

def check(name, ok, detail=""):
    print("%-46s %s%s" % (name, "ok" if ok else "FAIL", ("  " + detail) if detail else ""))
    if not ok:
        fails.append(name)

icmp = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_ICMP)
icmp.setblocking(False)

def drain(sock):
    n = 0
    while True:
        try:
            sock.recvfrom(65535)
            n += 1
        except BlockingIOError:
            return n


def recv(sock, timeout):
    end = time.time() + timeout
    while time.time() < end:
        try:
            return sock.recvfrom(65535)
        except BlockingIOError:
            time.sleep(0.02)
    return None, None


def echo(sock, host, port, payload, timeout=6.0):
    drain(sock)
    sock.sendto(payload, (host, port))
    return recv(sock, timeout)


def verdict(r, src, p, host, port):
    if r == p and src == (host, port):
        return True, ""
    return False, "got %s from %s" % (None if r is None else len(r), src)


def client():
    c = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    c.setblocking(False)
    c.bind(("", 0))
    return c


def pair(sock, port_a, port_b, name):
    drain(sock)
    pa, pb = b"aaaa-to-A" * 10, b"bbbb-to-B" * 10
    sock.sendto(pa, (TARGET_A, port_a))
    sock.sendto(pb, (TARGET_B, port_b))
    got = {}
    for _ in range(2):
        r, src = recv(sock, 6)
        if r is None:
            break
        got[r] = src
    check(name, got == {pa: (TARGET_A, port_a), pb: (TARGET_B, port_b)},
          "" if len(got) == 2 else "got %d of 2" % len(got))


def streams():
    log = open(SRV_LOG).read()
    plain = sorted(re.findall(r"UDP stream to (\S+):(\d+)$", log, re.M))
    mux = len(re.findall(r"UDP mux stream$", log, re.M))
    dests = sorted(set(re.findall(r"UDP mux datagram to (\S+):(\d+)$", log, re.M)))
    return plain, mux, dests


def no_unreachable():
    unreach = 0
    try:
        while True:
            data = icmp.recv(2048)
            if len(data) >= 21 and data[20] == 3:
                unreach += 1
    except BlockingIOError:
        pass
    check("vless_udp_unchanged: a UDP flow opens and gets no ICMP unreachable", unreach == 0, "got %d" % unreach)


if MODE == "named":
    s = client()
    p = b"quic-ish-initial-" + bytes(range(200))
    check("217-byte datagram echoed unchanged", *verdict(*echo(s, TARGET_A, 5004, p), p, TARGET_A, 5004))

    for n in (1, 1472, 3000):
        p = bytes((i * 37 + n) % 251 for i in range(n))
        check("%d-byte datagram echoed unchanged" % n,
              *verdict(*echo(s, TARGET_A, 5004, p), p, TARGET_A, 5004))

    drain(s)
    sent = [bytes([i]) * (100 + i) for i in range(8)]
    for p in sent:
        s.sendto(p, (TARGET_A, 5004))
    got = []
    while len(got) < len(sent):
        r, src = recv(s, 8)
        if r is None:
            break
        got.append((r, src))
    check("burst of 8: all echoed unchanged",
          sorted(got) == sorted((p, (TARGET_A, 5004)) for p in sent),
          "got %d of %d" % (len(got), len(sent)))

    pair(s, 5004, 5004, "two targets of one port did not mix")

    p = b"wireguard-keepalive"
    check("another port of one address is answered by it",
          *verdict(*echo(s, TARGET_A, 51820, p), p, TARGET_A, 51820))

    s2 = client()
    p = b"second-client-port"
    check("a second client port is answered by its target",
          *verdict(*echo(s2, TARGET_B, 5004, p), p, TARGET_B, 5004))

    s3 = client()
    pair(s3, 443, 443, "port 443 targets did not mix")
    p = b"dns-ish"
    check("port 53 echoed unchanged", *verdict(*echo(s3, TARGET_A, 53, p), p, TARGET_A, 53))

    no_unreachable()

    plain, mux, dests = streams()
    want = sorted([(TARGET_A, "443"), (TARGET_B, "443"), (TARGET_A, "53")])
    check("ports 53 and 443 got a stream per address and port", plain == want,
          "" if plain == want else "streams: %s" % plain)
    check("each client port got one stream for the rest", mux == 2, "mux streams: %d" % mux)
    want = sorted([(TARGET_A, "5004"), (TARGET_B, "5004"), (TARGET_A, "51820")])
    check("the node was asked every shared destination", dests == want,
          "" if dests == want else "destinations: %s" % dests)
else:
    s = client()
    for host in (TARGET_A, TARGET_B):
        p = b"first-" + host.encode()
        check("%s answered while the sender is unnamed" % host,
              *verdict(*echo(s, host, 5004, p), p, host, 5004))
    for i in range(3):
        for host in (TARGET_A, TARGET_B):
            p = b"later-%d-" % i + host.encode()
            check("%s answered under its own address (%d)" % (host, i),
                  *verdict(*echo(s, host, 5004, p), p, host, 5004))
    pair(s, 5004, 5004, "two targets of one port did not mix")

    no_unreachable()

    said = len(re.findall(r"a node does not name the senders of UDP answers", open(TUN_LOG).read()))
    check("the client said the node does not name senders, once", said == 1, "said %d" % said)
    plain, mux, dests = streams()
    want = sorted([(TARGET_A, "5004"), (TARGET_B, "5004")])
    check("after the change-over a stream per address", plain == want,
          "" if plain == want else "streams: %s" % plain)
    check("one shared stream before it", mux == 1, "mux streams: %d" % mux)

print("\nfailures: %d" % len(fails))
sys.exit(1 if fails else 0)
PY

rc=0
run() {
    SUB=$1; shift
    up "$SUB" "$@"
    echo "  [$SUB]"
    r=0
    ip netns exec "$NS" python3 "$WORK/client.py" "$SUB" "$WORK/$SUB/srv.log" "$WORK/$SUB/tun.log" \
        > "$WORK/$SUB/out.txt" 2>&1 || r=$?
    sed 's/^/  /' "$WORK/$SUB/out.txt"
    if [ "$r" -ne 0 ] || ! grep -q "^failures: 0" "$WORK/$SUB/out.txt"; then
        echo "  --- tunnel log:"
        grep -iE "warn|datagram|udp" "$WORK/$SUB/tun.log" | tail -10 | sed 's/^/    /' || true
        echo "  --- server log:"
        tail -8 "$WORK/$SUB/srv.log" | sed 's/^/    /' || true
        rc=1
    fi
    down
}

run named
run unnamed --mux-unnamed
exit "$rc"
