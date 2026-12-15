#!/bin/sh
# Comparative DoT vs DoH benchmark against encdnsstub (apples-to-apples TLS + cert).
# Works rootlessly via `interface: dns` groups + netfilter disabled; supports FIRCD_WRAPPER (e.g. qemu-mips-static).
set -eu

REPO="$(cd "$(dirname "$0")/../.." && pwd)"
BENCH_BIN_DIR="${BENCH_BIN_DIR:-$REPO/.build/bench}"
FIRCD_BIN="${FIRCD_BIN:-$REPO/src/backend-c/build/host/fircd}"
FIRCD_WRAPPER="${FIRCD_WRAPPER:-}"
RESULTS_DIR="${1:-$REPO/.build/bench/dot-vs-doh}"

LOAD_SEC="${LOAD_SEC:-6}"
REPEATS="${REPEATS:-3}"
LOAD_PROTO="${LOAD_PROTO:-udp}"
DOH_PORT="${DOH_PORT:-18443}"
DOT_PORT="${DOT_PORT:-18853}"
METRICS_PORT="${METRICS_PORT:-18099}"
PROXY_PORT="${PROXY_PORT:-13553}"
WEB_PORT="${WEB_PORT:-18080}"
STUB_DELAY="${STUB_DELAY:-0s}"
KEY_TYPE="${KEY_TYPE:-ecdsa}"
CA_INSTALL_CMD="${CA_INSTALL_CMD:-}"

mkdir -p "$RESULTS_DIR" "$BENCH_BIN_DIR"
WORK_DIR="$(mktemp -d "${TMPDIR:-/tmp}/firc-dot-bench.XXXXXX")"
CA_PEM="$WORK_DIR/ca.pem"
RESULTS="$RESULTS_DIR/results.jsonl"
SUMMARY="$RESULTS_DIR/summary.md"
: > "$RESULTS"

STUB_PID=""
COLD_STUB_PID=""
DAEMON_PID=""

cleanup() {
    [ -n "$DAEMON_PID" ] && kill -9 "$DAEMON_PID" 2>/dev/null || true
    [ -n "$STUB_PID" ] && kill -9 "$STUB_PID" 2>/dev/null || true
    [ -n "$COLD_STUB_PID" ] && kill -9 "$COLD_STUB_PID" 2>/dev/null || true
    rm -rf "$WORK_DIR"
}
trap cleanup EXIT INT TERM

if [ ! -x "$BENCH_BIN_DIR/encdnsstub" ] || [ ! -x "$BENCH_BIN_DIR/dnsload" ]; then
    ( cd "$REPO/tools/bench" && go build -o "$BENCH_BIN_DIR/encdnsstub" ./encdnsstub \
      && go build -o "$BENCH_BIN_DIR/dnsload" ./dnsload )
fi

if [ ! -x "$FIRCD_BIN" ]; then
    echo "error: fircd binary not found or not executable at $FIRCD_BIN" >&2
    exit 1
fi

{
    echo "date_utc: $(date -u +%Y-%m-%dT%H:%M:%SZ)"
    echo "kernel: $(uname -sr)"
    echo "arch: $(uname -m)"
    echo "fircd: $FIRCD_BIN"
    echo "fircd_wrapper: ${FIRCD_WRAPPER:-(native)}"
    echo "fircd_bytes: $(stat -c %s "$FIRCD_BIN" 2>/dev/null || stat -f %z "$FIRCD_BIN")"
    echo "git_commit: $(cd "$REPO" && git rev-parse --short HEAD)"
    echo "load_sec: $LOAD_SEC repeats: $REPEATS proto: $LOAD_PROTO key_type: $KEY_TYPE delay: $STUB_DELAY"
} > "$RESULTS_DIR/environment.txt"

proc_rss_kb() { awk '/^VmRSS:/{print $2}' "/proc/$1/status" 2>/dev/null || echo 0; }
proc_hwm_kb() { awk '/^VmHWM:/{print $2}' "/proc/$1/status" 2>/dev/null || echo 0; }
proc_anon_kb() { awk '/^RssAnon:/{print $2}' "/proc/$1/status" 2>/dev/null || echo 0; }
proc_threads() { awk '/^Threads:/{print $2}' "/proc/$1/status" 2>/dev/null || echo 0; }
proc_fds() { ls "/proc/$1/fd" 2>/dev/null | wc -l | tr -d ' '; }
proc_cpu_ticks() { awk '{print $14+$15}' "/proc/$1/stat" 2>/dev/null || echo 0; }

write_config() {
    MODE="$1"
    CFG_DIR="$WORK_DIR/cfg-$MODE"
    mkdir -p "$CFG_DIR"
    SERVER_LINE=""
    GROUP_BLOCK="groups: []"
    if [ "$MODE" = "doh" ]; then
        SERVER_LINE="https://127.0.0.1:$DOH_PORT/dns-query"
    elif [ "$MODE" = "dot" ]; then
        SERVER_LINE="tls://127.0.0.1:$DOT_PORT"
    fi
    cat > "$CFG_DIR/firc.conf" <<EOF
configVersion: 0.7.0
app:
  httpWeb:
    enabled: false
    auth:
      enabled: false
    host:
      address: "127.0.0.1"
      port: $WEB_PORT
    skin: default
  dnsProxy:
    host:
      address: "127.0.0.1"
      port: $PROXY_PORT
    upstream:
      address: 127.0.0.1
      port: $PROXY_PORT
    disableRemap53: true
    disableDropAAAA: false
    maxIdleConns: 10
    maxConcurrent: 128
    timeout: 5s
  netfilter:
    iptables:
      chainPrefix: FIRCB_
    ipset:
      tablePrefix: fircb_
      additionalTTL: 1h0m0s
    disableIPv4: true
    disableIPv6: true
    startMarkTableIndex: 1718186595
  link: []
EOF
    if [ -n "$SERVER_LINE" ]; then
        cat > "$CFG_DIR/groups.yaml" <<EOF
configVersion: 0.7.0
groups:
  - id: aa000001
    name: EncBench
    color: '#ffffff'
    interface: dns
    enable: true
    resolve:
      server: '$SERVER_LINE'
      fallback: false
    rules:
      - id: 10000001
        name: bench
        type: namespace
        rule: 'bench.example.com'
        enable: true
EOF
    else
        cat > "$CFG_DIR/groups.yaml" <<EOF
configVersion: 0.7.0
groups: []
EOF
    fi
    echo "$CFG_DIR/firc.conf"
}

start_stub() {
    EXTRA_FLAGS="${1:-}"
    rm -f "$CA_PEM"
    # shellcheck disable=SC2086
    "$BENCH_BIN_DIR/encdnsstub" \
        -doh-listen "127.0.0.1:$DOH_PORT" \
        -dot-listen "127.0.0.1:$DOT_PORT" \
        -metrics-listen "127.0.0.1:$METRICS_PORT" \
        -ca-out "$CA_PEM" \
        -key-type "$KEY_TYPE" \
        -ttl 0 \
        -delay "$STUB_DELAY" \
        $EXTRA_FLAGS > "$WORK_DIR/stub.log" 2>&1 &
    STUB_PID=$!
    WAIT_I=0
    while [ ! -s "$CA_PEM" ] && [ "$WAIT_I" -lt 40 ]; do
        sleep 0.1
        WAIT_I=$((WAIT_I + 1))
    done
    [ -s "$CA_PEM" ] || { echo "encdnsstub failed to write CA PEM" >&2; cat "$WORK_DIR/stub.log" >&2; exit 1; }
    if [ -n "$CA_INSTALL_CMD" ]; then
        CA_PEM="$CA_PEM" sh -c "$CA_INSTALL_CMD"
    fi
}

stop_stub() {
    [ -n "$STUB_PID" ] && kill -9 "$STUB_PID" 2>/dev/null || true
    wait "$STUB_PID" 2>/dev/null || true
    STUB_PID=""
}

start_fircd() {
    CFG_FILE="$1"
    mkdir -p "$WORK_DIR/cache" "$WORK_DIR/update"
    if [ -n "$FIRCD_WRAPPER" ]; then
        # shellcheck disable=SC2086
        FIRC_TUNNELS_CACHE_DIR="$WORK_DIR/cache" \
        FIRC_UPDATE_DIR="$WORK_DIR/update" \
        FIRC_HWID_PATH="$WORK_DIR/hwid" \
        SSL_CERT_FILE="$CA_PEM" $FIRCD_WRAPPER "$FIRCD_BIN" --config "$CFG_FILE" > "$WORK_DIR/fircd.log" 2>&1 &
    else
        FIRC_TUNNELS_CACHE_DIR="$WORK_DIR/cache" \
        FIRC_UPDATE_DIR="$WORK_DIR/update" \
        FIRC_HWID_PATH="$WORK_DIR/hwid" \
        SSL_CERT_FILE="$CA_PEM" "$FIRCD_BIN" --config "$CFG_FILE" > "$WORK_DIR/fircd.log" 2>&1 &
    fi
    DAEMON_PID=$!
    sleep 0.6
    if ! kill -0 "$DAEMON_PID" 2>/dev/null; then
        echo "fircd exited prematurely:" >&2
        cat "$WORK_DIR/fircd.log" >&2
        exit 1
    fi
}

stop_fircd() {
    if [ -n "$DAEMON_PID" ]; then
        kill "$DAEMON_PID" 2>/dev/null || true
        sleep 0.3
        kill -9 "$DAEMON_PID" 2>/dev/null || true
        wait "$DAEMON_PID" 2>/dev/null || true
        DAEMON_PID=""
    fi
}

probe_ready() {
    "$BENCH_BIN_DIR/dnsload" -mode probe -proto "$LOAD_PROTO" -server "127.0.0.1:$PROXY_PORT" -pattern "d%06d.bench.example.com." >/dev/null
}

reset_stub_metrics() {
    python3 -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:$METRICS_PORT/reset', data=b'')" >/dev/null
}

fetch_stub_proto_json() {
    PROTO_KEY="$1"
    python3 -c "
import json, urllib.request
data = json.loads(urllib.request.urlopen('http://127.0.0.1:$METRICS_PORT/metrics').read())
print(json.dumps(data['$PROTO_KEY']))
"
}

run_load_phase() {
    SCENARIO="$1"
    MODE="$2"
    CONC="$3"
    DUR="$4"
    REP="$5"
    CFG_FILE="$6"

    start_fircd "$CFG_FILE"
    if [ "$MODE" != "baseline" ]; then
        probe_ready
        # Warmup outside timed window
        "$BENCH_BIN_DIR/dnsload" -server "127.0.0.1:$PROXY_PORT" -proto "$LOAD_PROTO" -concurrency 4 -duration 1s -ndomains 100 >/dev/null
    fi
    reset_stub_metrics
    T0=$(proc_cpu_ticks "$DAEMON_PID")
    HZ=$(getconf CLK_TCK)
    LOAD_JSON=$("$BENCH_BIN_DIR/dnsload" -server "127.0.0.1:$PROXY_PORT" -proto "$LOAD_PROTO" \
        -concurrency "$CONC" -duration "${DUR}s" -ndomains 500 -timeout 3s -label "$SCENARIO")
    T1=$(proc_cpu_ticks "$DAEMON_PID")
    RSS=$(proc_rss_kb "$DAEMON_PID")
    HWM=$(proc_hwm_kb "$DAEMON_PID")
    ANON=$(proc_anon_kb "$DAEMON_PID")
    THR=$(proc_threads "$DAEMON_PID")
    FDS=$(proc_fds "$DAEMON_PID")
    STUB_JSON=$(fetch_stub_proto_json "$MODE")
    stop_fircd

    python3 - <<PY >> "$RESULTS"
import json
load = json.loads('''$LOAD_JSON''')
stub = json.loads('''$STUB_JSON''')
dticks = max(0, int($T1) - int($T0))
hz = float($HZ)
dur = float(load['duration_sec']) or 1.0
ok = max(1, int(load['ok']))
cpu_ms = (dticks / hz) * 1000.0
load.update({
    'scenario': '$SCENARIO',
    'mode': '$MODE',
    'rep': int($REP),
    'rss_kb': int($RSS),
    'hwm_kb': int($HWM),
    'anon_kb': int($ANON),
    'threads': int($THR),
    'fds': int($FDS),
    'cpu_pct': round((dticks / hz) / dur * 100.0, 2),
    'cpu_ms_per_1k': round(cpu_ms / (ok / 1000.0), 3),
    'tcp_accepts': stub['tcp_accepts'],
    'tls_handshakes': stub['tls_handshakes'],
    'tls_resumed': stub['tls_resumed'],
    'stub_queries': stub['queries_served'],
    'h2_queries': stub.get('h2_queries', 0),
    'h1_queries': stub.get('h1_queries', 0),
})
print(json.dumps(load))
PY
}

# Start main persistent stub for S0, S2, S3
start_stub ""

# S0: Idle Footprint (baseline vs doh vs dot after warmup + 2s pause)
for MODE in baseline doh dot; do
    CFG=$(write_config "$MODE")
    start_fircd "$CFG"
    if [ "$MODE" != "baseline" ]; then
        probe_ready
        "$BENCH_BIN_DIR/dnsload" -server "127.0.0.1:$PROXY_PORT" -proto "$LOAD_PROTO" -concurrency 4 -duration 1s -ndomains 100 >/dev/null
    fi
    sleep 2
    T0=$(proc_cpu_ticks "$DAEMON_PID"); sleep 2; T1=$(proc_cpu_ticks "$DAEMON_PID")
    HZ=$(getconf CLK_TCK)
    RSS=$(proc_rss_kb "$DAEMON_PID")
    HWM=$(proc_hwm_kb "$DAEMON_PID")
    ANON=$(proc_anon_kb "$DAEMON_PID")
    THR=$(proc_threads "$DAEMON_PID")
    FDS=$(proc_fds "$DAEMON_PID")
    stop_fircd
    python3 - <<PY >> "$RESULTS"
import json
dt = max(0, int($T1) - int($T0))
print(json.dumps({
    'scenario': 'S0_idle',
    'mode': '$MODE',
    'rep': 0,
    'rss_kb': int($RSS),
    'hwm_kb': int($HWM),
    'anon_kb': int($ANON),
    'threads': int($THR),
    'fds': int($FDS),
    'cpu_pct': round((dt / float($HZ)) / 2.0 * 100.0, 2),
}))
PY
done

# S2 (c=1) and S3 (c=10, c=64) across doh vs dot
for MODE in doh dot; do
    CFG=$(write_config "$MODE")
    REP=0
    while [ "$REP" -lt "$REPEATS" ]; do
        run_load_phase "S2_seq_c1" "$MODE" 1 "$LOAD_SEC" "$REP" "$CFG"
        run_load_phase "S3_burst_c10" "$MODE" 10 "$LOAD_SEC" "$REP" "$CFG"
        run_load_phase "S3_burst_c64" "$MODE" 64 "$LOAD_SEC" "$REP" "$CFG"
        REP=$((REP + 1))
    done
done

stop_stub

# S1: Cold Connect & TLS Session Resumption (-close-after -http1 so both DoH and DoT reconnect per query)
start_stub "-close-after -http1"
for MODE in doh dot; do
    CFG=$(write_config "$MODE")
    start_fircd "$CFG"
    probe_ready
    reset_stub_metrics
    T0=$(proc_cpu_ticks "$DAEMON_PID")
    HZ=$(getconf CLK_TCK)
    LOAD_JSON=$("$BENCH_BIN_DIR/dnsload" -server "127.0.0.1:$PROXY_PORT" -proto "$LOAD_PROTO" \
        -concurrency 1 -duration 3s -ndomains 200 -timeout 3s -label "S1_cold_resumption")
    T1=$(proc_cpu_ticks "$DAEMON_PID")
    RSS=$(proc_rss_kb "$DAEMON_PID")
    HWM=$(proc_hwm_kb "$DAEMON_PID")
    THR=$(proc_threads "$DAEMON_PID")
    STUB_JSON=$(fetch_stub_proto_json "$MODE")
    stop_fircd
    python3 - <<PY >> "$RESULTS"
import json
load = json.loads('''$LOAD_JSON''')
stub = json.loads('''$STUB_JSON''')
dt = max(0, int($T1) - int($T0))
ok = max(1, int(load['ok']))
dur = float(load['duration_sec']) or 1.0
load.update({
    'scenario': 'S1_resumption',
    'mode': '$MODE',
    'rep': 0,
    'rss_kb': int($RSS),
    'hwm_kb': int($HWM),
    'anon_kb': 0,
    'threads': int($THR),
    'fds': 0,
    'cpu_pct': round((dt / float($HZ)) / dur * 100.0, 2),
    'cpu_ms_per_1k': round(((dt / float($HZ)) * 1000.0) / (ok / 1000.0), 3),
    'tcp_accepts': stub['tcp_accepts'],
    'tls_handshakes': stub['tls_handshakes'],
    'tls_resumed': stub['tls_resumed'],
    'stub_queries': stub['queries_served'],
    'h2_queries': stub.get('h2_queries', 0),
    'h1_queries': stub.get('h1_queries', 0),
})
print(json.dumps(load))
PY
done
stop_stub

python3 - <<PY > "$SUMMARY"
import json, statistics

rows = [json.loads(line) for line in open('$RESULTS') if line.strip()]
by_key = {}
for r in rows:
    by_key.setdefault((r['scenario'], r['mode']), []).append(r)

print("# DoT vs DoH Benchmark Summary")
print("")
print("| Scenario | Mode | RPS | p50 (ms) | p95 (ms) | p99 (ms) | CPU % | CPU ms/1k | VmRSS (KiB) | VmHWM (KiB) | Threads | TCP Accepts | TLS Resumed | H2 / H1 | Errors |")
print("|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|")

def med(xs, k, d=0):
    vals = [x.get(k, d) for x in xs]
    return statistics.median(vals) if vals else d

order = [
    ('S0_idle', 'baseline'), ('S0_idle', 'doh'), ('S0_idle', 'dot'),
    ('S1_resumption', 'doh'), ('S1_resumption', 'dot'),
    ('S2_seq_c1', 'doh'), ('S2_seq_c1', 'dot'),
    ('S3_burst_c10', 'doh'), ('S3_burst_c10', 'dot'),
    ('S3_burst_c64', 'doh'), ('S3_burst_c64', 'dot'),
]
for key in order:
    xs = by_key.get(key)
    if not xs:
        continue
    sc, md = key
    print(f"| {sc} | {md} | {med(xs,'rps'):.1f} | {med(xs,'p50_ms'):.2f} | {med(xs,'p95_ms'):.2f} | {med(xs,'p99_ms'):.2f} | {med(xs,'cpu_pct'):.1f} | {med(xs,'cpu_ms_per_1k'):.2f} | {int(med(xs,'rss_kb'))} | {int(med(xs,'hwm_kb'))} | {int(med(xs,'threads'))} | {int(med(xs,'tcp_accepts'))} | {int(med(xs,'tls_resumed'))} | {int(med(xs,'h2_queries'))}/{int(med(xs,'h1_queries'))} | {int(sum(x.get('errors',0)+x.get('timeouts',0) for x in xs))} |")
PY

cat "$SUMMARY"
echo "Results saved to $RESULTS" >&2
