#!/bin/sh
# Starts the real fircd with and without the package's disabled flag: the flag
# present at startup must leave the updater uncreated and refuse self-restart,
# and a later create/remove must not change the decision until the next start.
# Needs root, iptables and /run/firc, like run_http_diff.sh.
set -eu
DIR="$(cd "$(dirname "$0")" && pwd)"
BACKEND_C_DIR="$(cd "$DIR/../.." && pwd)"
OUT="$DIR/out"
mkdir -p "$OUT"

PORT=18096
DNS_PORT=13596
SOCK=/run/firc/firc.sock
CFG="$OUT/disabled_daemon_config.yaml"
FLAG="$OUT/disabled-daemon.flag"
LOG="$OUT/disabled_daemon.log"
BODY="$OUT/disabled_daemon.body"
C_PID=

cleanup() {
    [ -n "$C_PID" ] && kill "$C_PID" 2>/dev/null || true
    [ -n "$C_PID" ] && wait "$C_PID" 2>/dev/null || true
    rm -f "$FLAG" "$CFG" "$LOG" "$BODY"
    rm -rf "$OUT/disabled-tunnels-cache" "$OUT/disabled-update"
    rm -rf /run/firc 2>/dev/null || true
}
trap cleanup EXIT

cat > "$CFG" <<EOF
configVersion: 0.7.0
app:
  httpWeb:
    enabled: true
    host:
      address: "127.0.0.1"
      port: $PORT
  dnsProxy:
    host:
      address: "127.0.0.1"
      port: $DNS_PORT
    upstream:
      address: 127.0.0.1
      port: 53
    disableRemap53: true
    disableDropAAAA: false
    maxIdleConns: 10
    maxConcurrent: 100
    timeout: 5s
  netfilter:
    iptables:
      chainPrefix: FIRC_
    ipset:
      tablePrefix: firc_
      additionalTTL: 1h0m0s
    disableIPv4: false
    disableIPv6: false
    startMarkTableIndex: 1718186595
  link: [lo]
groups: []
EOF

echo "== building C daemon"
( cd "$BACKEND_C_DIR" && make build/host/fircd >/dev/null )
C_BIN="$BACKEND_C_DIR/build/host/fircd"

wait_for_port() {
    i=0
    while [ "$i" -lt 100 ]; do
        if curl -s -o /dev/null "http://127.0.0.1:$PORT/api/v1/auth"; then return 0; fi
        i=$((i + 1))
        sleep 0.1
    done
    return 1
}

start_daemon() {
    rm -rf /run/firc 2>/dev/null || true
    rm -f "$SOCK"
    rm -rf "$OUT/disabled-tunnels-cache" "$OUT/disabled-update"
    printf '0123456789abcdef\n' > "$OUT/disabled-hwid"
    : > "$LOG"
    FIRC_DISABLED="$FLAG" FIRC_HWID_PATH="$OUT/disabled-hwid" FIRC_TUNNELS_PATH="$OUT/disabled-tunnels.yaml" \
        FIRC_TUNNELS_CACHE_DIR="$OUT/disabled-tunnels-cache" FIRC_UPDATE_DIR="$OUT/disabled-update" \
        FIRC_TUNVLESS_BIN="$BACKEND_C_DIR/tests/unit/fixtures/fake_tunvless.sh" \
        "$C_BIN" --config "$CFG" > "$LOG" 2>&1 &
    C_PID=$!
    if ! wait_for_port; then
        echo "fircd failed to start:" >&2
        cat "$LOG" >&2
        exit 1
    fi
}

stop_daemon() {
    kill "$C_PID" 2>/dev/null || true
    wait "$C_PID" 2>/dev/null || true
    C_PID=
}

unix_code() {
    curl -s --unix-socket "$SOCK" -o "$BODY" -w '%{http_code}' -X "$1" "http://localhost$2"
}

check_code() {
    what="$1"
    got="$2"
    want="$3"
    if [ "$got" != "$want" ]; then
        echo "   $what: got $got, want $want: $(cat "$BODY" 2>/dev/null)" >&2
        exit 1
    fi
    echo "   $what: $got"
}

echo "== fircd started with the disabled flag"
rm -f "$FLAG"
: > "$FLAG"
start_daemon
if ! grep -q "disabled flag .* is present: self-update and self-restart are disabled" "$LOG"; then
    echo "   the startup log does not name the disabled decision" >&2
    exit 1
fi
check_code "Unix /system/update" "$(unix_code GET /api/v1/system/update)" 503
check_code "Unix /system/restart" "$(unix_code POST /api/v1/system/restart)" 403

echo "== removing the flag while running does not enable self-management"
rm -f "$FLAG"
check_code "Unix /system/update after rm" "$(unix_code GET /api/v1/system/update)" 503
check_code "Unix /system/restart after rm" "$(unix_code POST /api/v1/system/restart)" 403
stop_daemon

echo "== fircd started without the flag"
rm -f "$FLAG"
start_daemon
check_code "Unix /system/update without flag" "$(unix_code GET /api/v1/system/update)" 200

echo "== creating the flag while running does not disable self-management"
: > "$FLAG"
check_code "Unix /system/update after touch" "$(unix_code GET /api/v1/system/update)" 200
stop_daemon

echo "ok"
