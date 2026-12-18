#!/bin/sh
# Desync2 (PR-5) privileged raw manual end-to-end netns harness.
#
# Usage:
#   run-raw-netns.sh [selftest|flow|raw|all]...
#   CASE=raw,flow run-raw-netns.sh
#
# Default case is "all" (flow + raw).  "selftest" needs no root/network/binary.
# "flow" runs a focused flow-only D2 regression (split TLS, HTTP, D1 pinned
# coexistence) using d2_flow.snap.  "raw" runs the PR-5 privileged raw matrix
# using the new executable raw-consuming fixture d2_raw_exec.snap: real
# tunvless raw execution with AF_PACKET wire capture and checksum/seq/TS/
# fake-before-original/window-probe assertions, passthrough cases (TLS port
# mismatch and IPv6 raw-required flow, no raw socket), raw-fd watcher,
# negative startup cases (corrupt snapshot, non-consuming fake-only fixture,
# small reserve, dropped capabilities) with D1 pinned coexistence and no TUN/
# ready on refusal.
#
# Env:
#   TUNVLESS        path to the tunvless binary (default ../../out/tunvless)
#   D2_ARTIFACT_DIR artifact directory (default ../../out-desync2/artifacts/raw-<case>)
#   CASE            comma/space separated cases when no argv is given
#
# Exit codes: 0 pass, 1 fail, 77 skip (unavailable environment/prerequisite or
# binary without integrated PR-5 raw support).
set -u

HERE=$(cd "$(dirname "$0")" && pwd)
SELF="$HERE/$(basename "$0")"
TESTS_DIR=$(cd "$HERE/.." && pwd)
REPO_ROOT=$(cd "$HERE/../../../.." 2>/dev/null && pwd || printf '%s' "$HERE")
PYBIN=${PYTHON:-python3}
BIN=${TUNVLESS:-$HERE/../../out/tunvless}
FIXDIR="$TESTS_DIR/fixtures"
D2FIX="$HERE/fixtures"

D2_FLOW_ID=d2:576731815bd93a9821df09fdc2fe73c71bbe824e2cde85ef33ffba5d960039bd
D2_RAW_ID=d2:bf5c94cbc78edabeda3780588f7ca0eae63220cb7b8723c7365833bb078a8a87
D2_RAW_EXEC_ID=d2:2f8684c8b881bc8e63b9ef48819cd7ad557245458cbef8fe21004a43d4867b9d
D2_TLSREC_ID=d2:0e11c5f0606d3a05aa99e5975017f0a867f6c8a526a4c6a12f11c303793abce5
FLOW_SNAP="$FIXDIR/d2_flow.snap"
RAW_SNAP="$FIXDIR/d2_raw.snap"
RAW_EXEC_SNAP="$FIXDIR/d2_raw_exec.snap"
TLSREC_SNAP="$D2FIX/d2_tlsrec.snap"

# Fixed upper-bound reservation grant (>= estimate for the ~14 KiB fixture,
# <= 4 MiB supervisor maximum) used only when --desync2-reserve is supported.
RAW_EXEC_RESERVE=1048576

SRV=10.78.0.2
WAN_SRC=10.78.0.1
DFB_SRC=10.79.0.1
CLI_V4=10.77.0.1
RTR_CL_V4=10.77.0.2
SRV_V6=fd00:78::2
WAN_SRC_V6=fd00:78::1
DFB=0xab0000

RAW_CASES="${D2_CASES:-${*:-${CASE:-all}}}"
CASES=$(printf '%s' "$RAW_CASES" | tr ',' ' ')
for _c in $CASES; do
  case "$_c" in
    raw|flow|all|selftest) ;;
    *) echo "run-raw-netns: unknown case '$_c' (use selftest flow raw all)" >&2; exit 2 ;;
  esac
done

# ---------------------------------------------------------------------------
# selftest (no root, no netns, no binary)
# ---------------------------------------------------------------------------
run_selftest() {
  _rc=0
  for _f in d2netlib.py peer.py client.py verify.py rawcap.py raw_golden_ref.py; do
    PYTHONDONTWRITEBYTECODE=1 "$PYBIN" -I -B -c 'import ast,sys; ast.parse(open(sys.argv[1]).read(), filename=sys.argv[1])' "$HERE/$_f" || _rc=1
  done
  PYTHONDONTWRITEBYTECODE=1 "$PYBIN" -I -B "$HERE/d2netlib.py" --selftest || _rc=1
  PYTHONDONTWRITEBYTECODE=1 "$PYBIN" -I -B "$HERE/peer.py" --selftest || _rc=1
  PYTHONDONTWRITEBYTECODE=1 "$PYBIN" -I -B "$HERE/client.py" --selftest || _rc=1
  PYTHONDONTWRITEBYTECODE=1 "$PYBIN" -I -B "$HERE/rawcap.py" selftest || _rc=1
  PYTHONDONTWRITEBYTECODE=1 "$PYBIN" -I -B - "$FIXDIR/manifest.txt" "$FIXDIR" "$D2FIX/manifest.txt" "$D2FIX" "$D2_RAW_EXEC_ID" <<'PY' || _rc=1
import hashlib, os, sys
ok = True
raw_exec_seen = False
for manifest, base in ((sys.argv[1], sys.argv[2]), (sys.argv[3], sys.argv[4])):
    if not os.path.exists(manifest):
        print("missing manifest", manifest)
        ok = False
        continue
    for line in open(manifest):
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        parts = line.split()
        if len(parts) < 2:
            continue
        sha, name = parts[0], parts[1]
        path = os.path.join(base, name)
        if not os.path.exists(path):
            print("missing fixture", path)
            ok = False
            continue
        got = hashlib.sha256(open(path, "rb").read()).hexdigest()
        if got != sha:
            print("fixture sha256 mismatch", name, got, sha)
            ok = False
        else:
            print("fixture ok", name, got)
        if name == "d2_raw_exec.snap":
            raw_exec_seen = True
            if ("d2_id=" + sys.argv[5]) not in line:
                print("d2_raw_exec.snap manifest id mismatch", line)
                ok = False
if not raw_exec_seen:
    print("d2_raw_exec.snap missing from manifest")
    ok = False
sys.exit(0 if ok else 1)
PY
  if [ "$_rc" = 0 ]; then
    echo "run-raw-netns selftest: ok"
  else
    echo "run-raw-netns selftest: FAILED"
  fi
  return "$_rc"
}

if [ "$CASES" = "selftest" ]; then
  run_selftest
  exit $?
fi

# ---------------------------------------------------------------------------
# artifact and result plumbing
# ---------------------------------------------------------------------------
ART=${D2_ARTIFACT_DIR:-$HERE/../../out-desync2/artifacts/raw-$(printf '%s' "$CASES" | tr ' ' '_')}
if ! mkdir -p "$ART" 2>/dev/null; then
  echo "run-raw-netns: SKIP: cannot create artifact directory $ART" >&2
  exit 77
fi
ART=$(cd "$ART" && pwd)
WORK="$ART/work"
mkdir -p "$WORK" 2>/dev/null || { echo "run-raw-netns: SKIP: cannot create $WORK" >&2; exit 77; }
: > "$WORK/checks.tsv"
: > "$WORK/skips.txt"
: > "$ART/stdout.log"
: > "$ART/stderr.log"
: > "$ART/tun.log"
: > "$ART/peer.log"
: > "$WORK/capture.log"
: > "$WORK/fdwatch.log"
export PYTHONDONTWRITEBYTECODE=1

PASS=0
FAIL=0
SKIP=0
RESULT_WRITTEN=0
INTERRUPTED=0
SKIP_REASON=""
CURRENT_CASE=""
D2_INNER=${D2_INNER:-0}
HAVE_IPV6=0
RESERVE_SUPPORTED=no
RAW_CAPS_OK=0
RAW_CAPS_REASON=""
RAW_BINARY_FLOW_ONLY=0
RAW_SKIPPED=0
RAW_SKIP_REASON=""
TP=""
PP=""
D1P=""
CAPP=""
FDP=""
MONP=""
BPID=""
TUN_N=0
BAD_WRAP=""
BAD_WRAP_SCRIPT=""

say() { printf '%s\n' "$*"; printf '%s\n' "$*" >> "$ART/stdout.log"; }
say_err() { printf '%s\n' "$*" >&2; printf '%s\n' "$*" >> "$ART/stderr.log"; printf '%s\n' "$*" >> "$ART/stdout.log"; }
pass_check() { PASS=$((PASS + 1)); say "ok   $1"; printf '%s\tpass\t-\n' "$1" >> "$WORK/checks.tsv"; }
fail_check() {
  FAIL=$((FAIL + 1))
  _detail=$(printf '%s' "${2:-failed}" | tr '\n\t' '  ')
  say "FAIL $1${_detail:+ — $_detail}"
  printf '%s\tfail\t%s\n' "$1" "$_detail" >> "$WORK/checks.tsv"
}
skip_check() {
  SKIP=$((SKIP + 1))
  _detail=$(printf '%s' "${2:-}" | tr '\n\t' '  ')
  say "skip $1${_detail:+ — $_detail}"
  printf '%s\tskip\t%s\n' "$1" "$_detail" >> "$WORK/checks.tsv"
  printf '%s: %s\n' "$1" "$_detail" >> "$WORK/skips.txt"
}
check_eq() {
  if [ "$2" = "$3" ]; then pass_check "$1"; else fail_check "$1" "expected [$2] actual [$3]"; fi
}
check_py() {
  _cname=$1; _ccode=$2; shift 2
  _cout=$(PYTHONDONTWRITEBYTECODE=1 timeout 20 "$PYBIN" -I -B -c "$_ccode" "$@" 2>&1); _crc=$?
  if [ "$_crc" = 0 ]; then pass_check "$_cname"; else fail_check "$_cname" "${_cout:-python check rc=$_crc}"; fi
}
verify_case() {
  _vname=$1; shift
  _vout=$(PYTHONDONTWRITEBYTECODE=1 timeout 20 "$PYBIN" -I -B "$HERE/verify.py" "$@" 2>&1); _vrc=$?
  if [ "$_vrc" = 0 ]; then pass_check "$_vname"; else fail_check "$_vname" "${_vout:-verify rc=$_vrc}"; fi
}
verify_raw() {
  _vname=$1; shift
  _vout=$(PYTHONDONTWRITEBYTECODE=1 timeout 20 "$PYBIN" -I -B "$HERE/rawcap.py" verify-wire "$@" 2>&1); _vrc=$?
  if [ "$_vrc" = 0 ]; then pass_check "$_vname"; else fail_check "$_vname" "${_vout:-rawcap verify rc=$_vrc}"; fi
}
sha256_of() {
  PYTHONDONTWRITEBYTECODE=1 "$PYBIN" -I -B -c 'import hashlib,sys; print(hashlib.sha256(open(sys.argv[1],"rb").read()).hexdigest())' "$1"
}
help_has_flag() { "$BIN" --help 2>&1 | grep -qF -e "$1"; }

write_result() { # status reason
  RESULT_WRITTEN=1
  PYTHONDONTWRITEBYTECODE=1 "$PYBIN" -I -B - "$WORK/checks.tsv" "$ART/result.json" "$1" "${2:-}" "$CASES" "$PASS" "$FAIL" "$SKIP" <<'PY' 2>/dev/null || true
import json, os, sys
tsv, out, status, reason, cases, p, f, s = sys.argv[1:9]
checks = []
if os.path.exists(tsv):
    for line in open(tsv):
        line = line.rstrip("\n")
        if not line:
            continue
        parts = line.split("\t")
        while len(parts) < 3:
            parts.append("-")
        checks.append({"name": parts[0], "result": parts[1],
                       "detail": "" if parts[2] == "-" else parts[2]})
obj = {"schema": 1, "case": cases, "status": status, "reason": reason,
       "pass": int(p), "fail": int(f), "skip": int(s), "checks": checks}
tmp = out + ".tmp"
with open(tmp, "w") as fh:
    json.dump(obj, fh, indent=2, sort_keys=True)
    fh.write("\n")
os.replace(tmp, out)
PY
}

skip_now() {
  SKIP_REASON="$1"
  say_err "run-raw-netns: SKIP: $1"
  write_result skip "$1"
  exit 77
}

die_fail() {
  say_err "run-raw-netns: FAIL: $1"
  write_result fail "$1"
  exit 1
}

aggregate_frames() {
  [ -d "$WORK" ] || return 0
  PYTHONDONTWRITEBYTECODE=1 "$PYBIN" -I -B - "$WORK" "$ART/frames.json" <<'PY' 2>/dev/null || true
import glob, json, os, sys
work, out = sys.argv[1], sys.argv[2]
caps = []
for path in sorted(glob.glob(os.path.join(work, "frames-*.json"))):
    try:
        with open(path) as f:
            data = json.load(f)
    except Exception as e:
        data = {"error": str(e)}
    caps.append({"test": os.path.basename(path)[len("frames-"):-len(".json")], "capture": data})
with open(out + ".tmp", "w") as f:
    json.dump({"schema": 1, "note": "PR-5 raw harness detailed AF_PACKET captures on the server veth", "captures": caps}, f, indent=2, sort_keys=True)
    f.write("\n")
os.replace(out + ".tmp", out)
PY
}

cleanup() {
  _rc=$?
  trap - EXIT INT TERM
  exec 7>&- 2>/dev/null || true
  for _p in ${MONP:-} ${FDP:-} ${CAPP:-} ${BPID:-} ${TP:-} ${PP:-} ${D1P:-}; do
    [ -n "$_p" ] && kill "$_p" 2>/dev/null || true
  done
  for _p in ${FDP:-} ${CAPP:-} ${MONP:-} ${BPID:-} ${TP:-} ${PP:-} ${D1P:-}; do
    [ -n "$_p" ] || continue
    _i=0
    while [ $_i -lt 20 ] && kill -0 "$_p" 2>/dev/null; do sleep 0.1; _i=$((_i + 1)); done
    kill -9 "$_p" 2>/dev/null || true
    wait "$_p" 2>/dev/null || true
  done
  if [ "$D2_INNER" = 1 ]; then
    for _n in d2c d2r d2s; do ip netns del "$_n" 2>/dev/null || true; done
    for _l in vcl vr1 vs vr2 fb1 fb2; do ip link del "$_l" 2>/dev/null || true; done
  fi
  aggregate_frames
  if [ "$RESULT_WRITTEN" != 1 ]; then
    if [ "$INTERRUPTED" = 1 ]; then
      write_result fail "interrupted"
    elif [ -n "${SKIP_REASON:-}" ]; then
      write_result skip "$SKIP_REASON"
    elif [ "$FAIL" -gt 0 ]; then
      write_result fail "failed checks"
    elif [ "$PASS" -gt 0 ]; then
      write_result pass ""
    else
      write_result fail "no checks ran (rc=$_rc)"
    fi
  fi
  exit "$_rc"
}

# ---------------------------------------------------------------------------
# outer prerequisites
# ---------------------------------------------------------------------------
command -v "$PYBIN" >/dev/null 2>&1 || { echo "run-raw-netns: no python3" >&2; exit 77; }
[ -x "$BIN" ] || skip_now "no binary $BIN"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
for _t in ip python3 iptables timeout; do
  command -v "$_t" >/dev/null 2>&1 || skip_now "no $_t"
done
[ -c /dev/net/tun ] || skip_now "no /dev/net/tun"

"$BIN" --help >"$WORK/help.txt" 2>&1 || true
if ! grep -qF -e '--desync2-id' "$WORK/help.txt"; then
  skip_now "binary has no --desync2-id yet (manual D2 S5 CLI not built)"
fi
help_has_flag --desync2-reserve && RESERVE_SUPPORTED=yes || RESERVE_SUPPORTED=no

if [ "${D2_INNER:-0}" != 1 ]; then
  _ns=-mn
  [ "$(id -u)" = 0 ] || _ns=-Urmn
  unshare "$_ns" true 2>/dev/null || skip_now "unshare $_ns unavailable"
  export TUNVLESS="$BIN" D2_ARTIFACT_DIR="$ART" D2_CASES="$CASES" D2_INNER=1
  exec unshare "$_ns" sh "$SELF" "$@"
fi

trap cleanup EXIT
trap 'INTERRUPTED=1; exit 130' INT
trap 'INTERRUPTED=1; exit 143' TERM

# ---------------------------------------------------------------------------
# inner namespace: private /run and topology
# ---------------------------------------------------------------------------
mount -t tmpfs none /run 2>/dev/null || skip_now "cannot mount tmpfs on /run"
if [ -d /etc/netns ]; then
  mount -t tmpfs none /etc/netns 2>/dev/null || skip_now "cannot mount tmpfs on /etc/netns"
fi
ip link set lo up 2>/dev/null || skip_now "cannot bring up loopback in private netns"

fixture_check() {
  _fc_path=$1; _fc_manifest=$2
  _fc_name=$(basename "$_fc_path")
  _fc_want=$(sed -n "s/^\([0-9a-f]\{64\}\)[[:space:]][[:space:]]*$_fc_name[[:space:]].*/\1/p" "$_fc_manifest" 2>/dev/null | head -1)
  [ -n "$_fc_want" ] || die_fail "fixture $_fc_name missing from $_fc_manifest"
  _fc_got=$(sha256_of "$_fc_path")
  [ "$_fc_got" = "$_fc_want" ] || die_fail "fixture $_fc_name sha256 $_fc_got != manifest $_fc_want"
}
[ -f "$FLOW_SNAP" ] || die_fail "missing fixture $FLOW_SNAP"
[ -f "$RAW_SNAP" ] || die_fail "missing fixture $RAW_SNAP"
[ -f "$RAW_EXEC_SNAP" ] || die_fail "missing fixture $RAW_EXEC_SNAP"
[ -f "$TLSREC_SNAP" ] || die_fail "missing fixture $TLSREC_SNAP"
fixture_check "$FLOW_SNAP" "$FIXDIR/manifest.txt"
fixture_check "$RAW_SNAP" "$FIXDIR/manifest.txt"
fixture_check "$RAW_EXEC_SNAP" "$FIXDIR/manifest.txt"
fixture_check "$TLSREC_SNAP" "$D2FIX/manifest.txt"
_manifest_exec_id=$(awk '$2 == "d2_raw_exec.snap" { print $6 }' "$FIXDIR/manifest.txt" 2>/dev/null | sed 's/^d2_id=//')
[ "$_manifest_exec_id" = "$D2_RAW_EXEC_ID" ] || die_fail "d2_raw_exec.snap manifest id $_manifest_exec_id != $D2_RAW_EXEC_ID"

setup_topology() {
  for _n in d2c d2r d2s; do
    ip netns add "$_n" 2>/dev/null || skip_now "ip netns add $_n failed (CAP_SYS_ADMIN/CAP_NET_ADMIN?)"
  done
  ip link add vcl type veth peer name vr1 2>/dev/null || skip_now "veth add vcl/vr1 failed"
  ip link add vs type veth peer name vr2 2>/dev/null || skip_now "veth add vs/vr2 failed"
  ip link add fb1 type veth peer name fb2 2>/dev/null || skip_now "veth add fb1/fb2 failed"
  ip link set vcl netns d2c 2>/dev/null || skip_now "veth move to d2c failed"
  ip link set vr1 netns d2r 2>/dev/null || skip_now "veth move to d2r failed"
  ip link set vs netns d2s 2>/dev/null || skip_now "veth move to d2s failed"
  ip link set vr2 netns d2r 2>/dev/null || skip_now "veth move to d2r failed"
  ip link set fb1 netns d2r 2>/dev/null || skip_now "veth move to d2r failed"
  ip link set fb2 netns d2s 2>/dev/null || skip_now "veth move to d2s failed"

  ip netns exec d2c ip link set lo up 2>/dev/null || skip_now "d2c lo up failed"
  ip netns exec d2c ip addr add "$CLI_V4/24" dev vcl 2>/dev/null || skip_now "d2c addr failed"
  ip netns exec d2c ip link set vcl up 2>/dev/null || skip_now "d2c vcl up failed"
  ip netns exec d2c ip route add 10.78.0.0/24 via "$RTR_CL_V4" 2>/dev/null || skip_now "d2c route failed"

  ip netns exec d2r ip link set lo up 2>/dev/null || skip_now "d2r lo up failed"
  ip netns exec d2r ip addr add "$RTR_CL_V4/24" dev vr1 2>/dev/null || skip_now "d2r vr1 addr failed"
  ip netns exec d2r ip addr add "$WAN_SRC/24" dev vr2 2>/dev/null || skip_now "d2r vr2 addr failed"
  ip netns exec d2r ip addr add "$DFB_SRC/24" dev fb1 2>/dev/null || skip_now "d2r fb1 addr failed"
  for _d in vr1 vr2 fb1; do
    ip netns exec d2r ip link set "$_d" up 2>/dev/null || skip_now "d2r $_d up failed"
  done
  ip netns exec d2r sysctl -qw net.ipv4.ip_forward=1 2>/dev/null || skip_now "d2r ip_forward failed"
  for _k in all default vr1 vr2 fb1; do
    ip netns exec d2r sysctl -qw "net.ipv4.conf.$_k.rp_filter=0" 2>/dev/null || skip_now "d2r rp_filter $_k failed"
  done

  ip netns exec d2s ip link set lo up 2>/dev/null || skip_now "d2s lo up failed"
  ip netns exec d2s ip addr add "$SRV/24" dev vs 2>/dev/null || skip_now "d2s vs addr failed"
  ip netns exec d2s ip addr add "10.79.0.2/24" dev fb2 2>/dev/null || skip_now "d2s fb2 addr failed"
  for _d in vs fb2; do
    ip netns exec d2s ip link set "$_d" up 2>/dev/null || skip_now "d2s $_d up failed"
  done

  ip netns exec d2r ip rule add fwmark "$DFB" table 200 2>/dev/null || skip_now "d2r fwmark rule failed"
  ip netns exec d2r ip route add default via 10.79.0.2 dev fb1 table 200 2>/dev/null || skip_now "d2r fallback table failed"

  ip netns exec d2r iptables -t nat -A PREROUTING -i vr1 -p tcp --dport 443 -j REDIRECT --to-ports 3600 2>/dev/null \
    || skip_now "iptables REDIRECT 443 unavailable"
  ip netns exec d2r iptables -t nat -A PREROUTING -i vr1 -p tcp --dport 8443 -j REDIRECT --to-ports 3600 2>/dev/null \
    || skip_now "iptables REDIRECT 8443 unavailable"
  ip netns exec d2r iptables -t nat -A PREROUTING -i vr1 -p tcp --dport 444 -j REDIRECT --to-ports 3601 2>/dev/null \
    || skip_now "iptables REDIRECT 444 unavailable"
  ip netns exec d2r iptables -t nat -A PREROUTING -i vr1 -p tcp --dport 445 -j REDIRECT --to-ports 3602 2>/dev/null \
    || skip_now "iptables REDIRECT 445 unavailable"

  # Optional IPv6 addressing/routing; the IPv6 raw-passthrough check skips if
  # the kernel lacks it.
  if ip netns exec d2c ip -6 addr add fd00:77::1/64 dev vcl nodad 2>/dev/null \
     && ip netns exec d2r ip -6 addr add fd00:77::2/64 dev vr1 nodad 2>/dev/null \
     && ip netns exec d2r ip -6 addr add "$WAN_SRC_V6/64" dev vr2 nodad 2>/dev/null \
     && ip netns exec d2s ip -6 addr add "$SRV_V6/64" dev vs nodad 2>/dev/null \
     && ip netns exec d2c ip -6 route add fd00:78::/64 via fd00:77::2 2>/dev/null \
     && ip netns exec d2r sysctl -qw net.ipv6.conf.all.forwarding=1 2>/dev/null; then
    HAVE_IPV6=1
  else
    HAVE_IPV6=0
    echo "ipv6 setup unavailable on this kernel; ipv6 checks will skip" >> "$ART/stdout.log"
  fi
}

# Runtime raw capability probe inside the router namespace (same kernel
# semantics as d2_caps_probe: AF_INET raw + IP_HDRINCL, loopback TCP_REPAIR
# ON + SEND queue/TCP_QUEUE_SEQ, exit strictly with TCP_REPAIR_OFF_NO_WP).
probe_raw_caps() {
  rm -f "$WORK/caps.json"
  ip netns exec d2r "$PYBIN" -I -B "$HERE/rawcap.py" probe-caps --out "$WORK/caps.json" \
      > "$WORK/caps-probe.out" 2>&1
  _pc_rc=$?
  if [ "$_pc_rc" = 0 ] && [ -s "$WORK/caps.json" ]; then
    RAW_CAPS_OK=1
    RAW_CAPS_REASON="ok"
  else
    RAW_CAPS_OK=0
    RAW_CAPS_REASON=$(PYTHONDONTWRITEBYTECODE=1 "$PYBIN" -I -B - "$WORK/caps.json" <<'PY' 2>/dev/null || true
import json, sys
try:
    d = json.load(open(sys.argv[1]))
    print("bits=0x%x errors=%s" % (d.get("bits", 0), "; ".join(d.get("errors") or [])))
except Exception as e:
    print("probe rc failure: %s" % e)
PY
)
    [ -n "$RAW_CAPS_REASON" ] || RAW_CAPS_REASON="raw capability probe failed (rc=$_pc_rc)"
  fi
}

write_meta() {
  {
    echo "case: $CASES"
    echo "artifact_dir: $ART"
    echo "cmdline: $0 $*"
    echo "env: TUNVLESS=$BIN D2_ARTIFACT_DIR=$ART D2_CASES=$CASES D2_INNER=$D2_INNER CASE=${CASE:-}"
    echo "git_commit: $(git -C "$REPO_ROOT" rev-parse HEAD 2>/dev/null || echo unknown)"
    echo "git_branch: $(git -C "$REPO_ROOT" rev-parse --abbrev-ref HEAD 2>/dev/null || echo unknown)"
    echo "git_status: $(git -C "$REPO_ROOT" status --porcelain 2>/dev/null | head -5 | tr '\n' ';' || true)"
    echo "uname: $(uname -a 2>/dev/null || true)"
    echo "proc_version: $(cat /proc/version 2>/dev/null || true)"
    echo "uid: $(id 2>/dev/null || true)"
    echo "unshare_mode: ${_ns:-inner}"
    echo "capability: ipv6=$HAVE_IPV6 tun=$([ -c /dev/net/tun ] && echo yes || echo no) reserve_arg=$RESERVE_SUPPORTED raw_caps=$RAW_CAPS_OK"
    echo "raw_caps_probe: $RAW_CAPS_REASON"
    [ -s "$WORK/caps.json" ] && echo "raw_caps_json: $(tr '\n' ' ' < "$WORK/caps.json")"
    echo "tunvless_version: $("$BIN" --version 2>&1 | head -1)"
    echo "tunvless_help_has_desync2_id: $(help_has_flag --desync2-id && echo yes || echo no)"
    echo "tunvless_help_has_desync2_reserve: $(help_has_flag --desync2-reserve && echo yes || echo no)"
    echo "ip_version: $(ip -V 2>&1 | head -1)"
    echo "iptables_version: $(iptables --version 2>&1 | head -1)"
    echo "python3_version: $("$PYBIN" --version 2>&1 | head -1)"
    echo "fixtures:"
    for _f in "$FLOW_SNAP" "$RAW_SNAP" "$RAW_EXEC_SNAP" "$TLSREC_SNAP" "$FIXDIR/d2_set512.snap"; do
      [ -f "$_f" ] && echo "  $(sha256_of "$_f")  $_f"
    done
  } > "$ART/meta.txt" 2>/dev/null || true
}

# Exec a command with a snapshot fixture inherited verbatim at FD 198.
# POSIX sh (dash) cannot express redirections above fd 9, so a tiny Python
# program opens the file and duplicates it to 198 before exec.  Callers use
# `exec "$PYBIN" -I -B -c "$FD198_EXEC" ...` directly inside their background
# subshell so $! is the tunvless PID itself (not a wrapper shell).
FD198_EXEC='import os, sys
fd = os.open(sys.argv[1], os.O_RDONLY)
if fd != 198:
    os.dup2(fd, 198)
    os.close(fd)
os.set_inheritable(198, True)
os.execvp(sys.argv[2], sys.argv[2:])'

# ---------------------------------------------------------------------------
# process helpers
# ---------------------------------------------------------------------------
reap() {
  _rp=$1
  [ -n "$_rp" ] || return 0
  kill "$_rp" 2>/dev/null || true
  _ri=0
  while [ $_ri -lt 25 ] && kill -0 "$_rp" 2>/dev/null; do sleep 0.1; _ri=$((_ri + 1)); done
  kill -9 "$_rp" 2>/dev/null || true
  wait "$_rp" 2>/dev/null || true
}

wait_event() {
  _we_file=$1; _we_needle=$2; _we_tries=${3:-100}; _we_i=0
  while [ $_we_i -lt "$_we_tries" ]; do
    grep -qF -e "$_we_needle" "$_we_file" 2>/dev/null && return 0
    sleep 0.1; _we_i=$((_we_i + 1))
  done
  return 1
}

wait_file_nonempty() {
  _wf_file=$1; _wf_tries=${2:-100}; _wf_i=0
  while [ $_wf_i -lt "$_wf_tries" ]; do
    [ -s "$_wf_file" ] && return 0
    sleep 0.1; _wf_i=$((_wf_i + 1))
  done
  return 1
}

peer_start() { # tag mode bind port out [args...]
  _ptag=$1; _pmode=$2; _pbind=$3; _pport=$4; _pout=$5; shift 5
  rm -f "$_pout" "$WORK/peer.$_ptag.ready"
  printf '\n=== peer tag=%s mode=%s bind=%s port=%s args=%s ===\n' \
      "$_ptag" "$_pmode" "$_pbind" "$_pport" "$*" >> "$ART/peer.log"
  ip netns exec d2s timeout 70 "$PYBIN" -I -B "$HERE/peer.py" --mode "$_pmode" --bind "$_pbind" \
      --port "$_pport" --out "$_pout" --ready-file "$WORK/peer.$_ptag.ready" "$@" >> "$ART/peer.log" 2>&1 &
  STARTED_PID=$!
  if ! wait_file_nonempty "$WORK/peer.$_ptag.ready" 100; then
    fail_check "peer $_ptag ready" "$(tail -n 5 "$ART/peer.log" 2>/dev/null | tr '\n' ' ')"
    reap "$STARTED_PID"; STARTED_PID=""
    return 1
  fi
  return 0
}

peer_finish() { # pid out label
  _pf_pid=$1; _pf_out=$2; _pf_label=$3
  _pf_i=0
  while [ $_pf_i -lt 300 ] && [ ! -s "$_pf_out" ]; do
    kill -0 "$_pf_pid" 2>/dev/null || break
    sleep 0.1; _pf_i=$((_pf_i + 1))
  done
  if [ ! -s "$_pf_out" ]; then
    fail_check "peer $_pf_label produced result" "missing $_pf_out"
    reap "$_pf_pid"
    return 1
  fi
  wait "$_pf_pid" 2>/dev/null || true
  return 0
}

client_run() { # tag out args...
  _ctag=$1; _cout=$2; shift 2
  rm -f "$_cout"
  ip netns exec d2c timeout 50 "$PYBIN" -I -B "$HERE/client.py" --out "$_cout" "$@" \
      > "$WORK/client.$_ctag.log" 2>&1
  _crc=$?
  if [ "$_crc" != 0 ] || [ ! -s "$_cout" ]; then
    fail_check "client $_ctag produced result" "rc=$_crc: $(tail -n 5 "$WORK/client.$_ctag.log" 2>/dev/null | tr '\n' ' ')"
    return 1
  fi
  return 0
}

stop_d2() { if [ -n "${TP:-}" ]; then reap "$TP"; TP=""; fi; }
stop_d1() { if [ -n "${D1P:-}" ]; then reap "$D1P"; D1P=""; fi; }

start_capture() { # tag server-ip port
  # Keep helper temporaries distinct from caller variables (_cout/_pout/_cap):
  # POSIX sh has no local scoping and clobbering _cout wrote the client result
  # into frames-<tag>.json only for stop_capture to overwrite it.
  _cap_tag=$1; _cap_srv=$2; _cap_port=$3
  stop_capture
  _cap_out="$WORK/frames-$_cap_tag.json"
  _cap_rd="$WORK/cap.$_cap_tag.ready"
  rm -f "$_cap_out" "$_cap_rd"
  printf '\n=== capture tag=%s iface=vs server=%s port=%s ===\n' "$_cap_tag" "$_cap_srv" "$_cap_port" >> "$ART/stdout.log"
  ip netns exec d2s "$PYBIN" -I -B "$HERE/rawcap.py" capture --iface vs \
      --server-ip "$_cap_srv" --port "$_cap_port" --out "$_cap_out" --ready-file "$_cap_rd" --timeout 70 \
      >> "$WORK/capture.log" 2>&1 &
  CAPP=$!
  if ! wait_file_nonempty "$_cap_rd" 100; then
    fail_check "raw capture $_cap_tag ready" "$(tail -n 5 "$WORK/capture.log" 2>/dev/null | tr '\n' ' ')"
    stop_capture
    return 1
  fi
  return 0
}

stop_capture() {
  if [ -n "${CAPP:-}" ]; then
    kill -TERM "$CAPP" 2>/dev/null || true
    _i=0
    while [ $_i -lt 30 ] && kill -0 "$CAPP" 2>/dev/null; do sleep 0.1; _i=$((_i + 1)); done
    kill -9 "$CAPP" 2>/dev/null || true
    wait "$CAPP" 2>/dev/null || true
    CAPP=""
  fi
}

start_fd_watch() { # tag
  stop_fd_watch
  _ftag=$1
  _fout="$WORK/fdwatch-$_ftag.json"
  rm -f "$_fout"
  "$PYBIN" -I -B "$HERE/rawcap.py" watch-fds --pid "$TP" --out "$_fout" \
      --interval 0.005 --duration 60 >> "$WORK/fdwatch.log" 2>&1 &
  FDP=$!
  sleep 0.05
  return 0
}

stop_fd_watch() {
  if [ -n "${FDP:-}" ]; then
    kill -TERM "$FDP" 2>/dev/null || true
    _i=0
    while [ $_i -lt 30 ] && kill -0 "$FDP" 2>/dev/null; do sleep 0.1; _i=$((_i + 1)); done
    kill -9 "$FDP" 2>/dev/null || true
    wait "$FDP" 2>/dev/null || true
    FDP=""
  fi
}

check_raw_fd_watch() { # label file mode(max1|zero)
  _wl=$1; _wf=$2; _wmode=$3
  if [ ! -s "$_wf" ]; then
    fail_check "$_wl: fd watcher result" "missing $_wf"
    return
  fi
  if [ "$_wmode" = zero ]; then
    check_py "$_wl: no raw fd opened for passthrough flow" \
        'import json,sys; d=json.load(open(sys.argv[1])); assert d["error"] is None and d["samples"]>0 and d["max_raw_fds"]==0, d' "$_wf"
  else
    check_py "$_wl: raw fd count <= 1 per active attempt (process cap 8)" \
        'import json,sys; d=json.load(open(sys.argv[1])); assert d["error"] is None and d["samples"]>0 and d["max_raw_fds"]<=1, d' "$_wf"
  fi
  check_py "$_wl: no raw socket fd remains after relay" \
      'import json,sys; d=json.load(open(sys.argv[1])); assert d["final_raw_fds"]==0 and d["final_raw_inode_count"]==0, d' "$_wf"
}

start_d2_common() { # fixture id [extra args...]
  _sfix=$1; _sid=$2; shift 2
  stop_d2
  TUN_N=$((TUN_N + 1))
  EV="$WORK/d2-events-$TUN_N.log"
  : > "$EV"
  printf '\n=== d2 start #%s fixture=%s id=%s args=%s ===\n' "$TUN_N" "$(basename "$_sfix")" "$_sid" "$*" >> "$ART/tun.log"
  (
    cd "$WORK" || exit 1
    exec "$PYBIN" -I -B -c "$FD198_EXEC" "$_sfix" ip netns exec d2r "$BIN" --desync --desync2-id "$_sid" --desync2-snapshot-fd 198 \
        --control -d d20 -a 203.0.113.1/32 --tcp-port 3600 --tcp-pool 198.18.0.0/15 "$@" \
        < "$CTL_FIFO" > "$EV" 2>> "$ART/tun.log"
  ) &
  TP=$!
}

wait_d2_ready() { # label fixture
  _wl=$1; _wfix=$2
  _i=0
  _ready=0
  while [ $_i -lt 120 ]; do
    if grep -qF '"type":"ready"' "$EV" 2>/dev/null; then _ready=1; break; fi
    if ! kill -0 "$TP" 2>/dev/null; then break; fi
    sleep 0.1; _i=$((_i + 1))
  done
  if [ "$_ready" != 1 ]; then
    _ev_txt=$(cat "$EV" 2>/dev/null || true)
    if ! kill -0 "$TP" 2>/dev/null; then
      wait "$TP" 2>/dev/null; _rc=$?
      TP=""
      if printf '%s' "$_ev_txt" | grep -qiE 'flow-only|raw execution'; then
        RAW_BINARY_FLOW_ONLY=1
        skip_check "$_wl" "binary refuses raw strategies (flow-only build; PR-5 S8 not integrated)"
        return 2
      fi
      fail_check "$_wl" "exited rc=$_rc before ready; events: $(printf '%s' "$_ev_txt" | tr '\n' ' ' | cut -c1-300) log: $(tail -n 8 "$ART/tun.log" 2>/dev/null | tr '\n' ' ')"
      return 1
    fi
    fail_check "$_wl" "no ready event; log tail: $(tail -n 10 "$ART/tun.log" 2>/dev/null | tr '\n' ' ')"
    stop_d2
    return 1
  fi
  _si=0
  while [ $_si -lt 60 ] && ! ip netns exec d2r ip link show d20 >/dev/null 2>&1; do sleep 0.05; _si=$((_si + 1)); done
  if ! ip netns exec d2r ip link show d20 >/dev/null 2>&1; then
    fail_check "$_wl device d20 exists" "d20 not found after ready"
    stop_d2
    return 1
  fi
  pass_check "$_wl: $(basename "$_wfix")"
  return 0
}

start_d2() { # fixture id [extra args...]
  _sfix=$1; _sid=$2; shift 2
  start_d2_common "$_sfix" "$_sid" "$@"
  wait_d2_ready "d2 manual tunnel ready" "$_sfix"
}

start_d2_raw() { # fixture id [extra args...]
  _sfix=$1; _sid=$2; shift 2
  start_d2_common "$_sfix" "$_sid" "$@"
  wait_d2_ready "raw manual tunnel ready" "$_sfix"
}

start_d1() { # auto|pin dev port
  _d1mode=$1; _d1dev=$2; _d1port=$3
  stop_d1
  _d1ev="$WORK/d1-events-$_d1port.log"
  : > "$_d1ev"
  printf '\n=== d1 %s start dev=%s port=%s ===\n' "$_d1mode" "$_d1dev" "$_d1port" >> "$ART/tun.log"
  if [ "$_d1mode" = pin ]; then
    (
      cd "$WORK" || exit 1
      exec ip netns exec d2r "$BIN" --desync --desync-pin tcp:0 --control -d "$_d1dev" \
          -a 203.0.113.2/32 --tcp-port "$_d1port" --tcp-pool 198.18.0.0/15 \
          < /dev/null > "$_d1ev" 2>> "$ART/tun.log"
    ) &
  else
    rm -f "$WORK/auto.desync"
    (
      cd "$WORK" || exit 1
      exec ip netns exec d2r "$BIN" --desync --desync-mem "$WORK/auto.desync" --control \
          -d "$_d1dev" -a 203.0.113.3/32 --tcp-port "$_d1port" --tcp-pool 198.18.0.0/15 \
          < /dev/null > "$_d1ev" 2>> "$ART/tun.log"
    ) &
  fi
  D1P=$!
  if ! wait_event "$_d1ev" '"type":"ready"' 120; then
    fail_check "d1 $_d1mode ready" "no ready event; tail: $(tail -n 8 "$ART/tun.log" 2>/dev/null | tr '\n' ' ')"
    stop_d1
    return 1
  fi
  pass_check "d1 $_d1mode tunnel ready"
  return 0
}

# ---------------------------------------------------------------------------
# flow helpers (focused regression using existing peer/client/verify)
# ---------------------------------------------------------------------------
run_split_tls_case() { # tag label expected-source reply-size reply-seed [client args...]
  _stag=$1; _slabel=$2; _ssrc=$3; _srs=$4; _rsd=$5; shift 5
  _spout="$WORK/peer-$_stag.json"
  _scout="$WORK/client-$_stag.json"
  peer_start "$_stag" stream "$SRV" 443 "$_spout" --reply-size "$_srs" --reply-seed "$_rsd" || return 1
  PP=$STARTED_PID
  if client_run "$_stag" "$_scout" --mode tls-raw --host "$SRV" --port 443 --sni www.example.com \
      --reply-size "$_srs" --reply-seed "$_rsd" "$@"; then
    if peer_finish "$PP" "$_spout" "$_stag"; then
      PP=""
      verify_case "$_slabel" split-tls "$_scout" "$_spout" "$_ssrc"
    else
      PP=""
    fi
  else
    reap "$PP"; PP=""
  fi
}

run_http_case() { # tag label method expected-source [client args...]
  _htag=$1; _hlabel=$2; _hmethod=$3; _hsrc=$4; shift 4
  _hpout="$WORK/peer-$_htag.json"
  _hcout="$WORK/client-$_htag.json"
  peer_start "$_htag" stream "$SRV" 443 "$_hpout" --reply-size 80 --reply-seed 12 || return 1
  PP=$STARTED_PID
  if client_run "$_htag" "$_hcout" --mode http --host "$SRV" --port 443 --method "$_hmethod" \
      --reply-size 80 --reply-seed 12 "$@"; then
    if peer_finish "$PP" "$_hpout" "$_htag"; then
      PP=""
      verify_case "$_hlabel" http "$_hcout" "$_hpout" "$_hsrc" "$_hmethod"
    else
      PP=""
    fi
  else
    reap "$PP"; PP=""
  fi
}

run_d1_baseline() { # tag label port peer-port
  _dtag=$1; _dlabel=$2; _dport=$3; _dpport=$4
  _dpout="$WORK/peer-$_dtag.json"
  _dcout="$WORK/client-$_dtag.json"
  peer_start "$_dtag" stream "$SRV" "$_dpport" "$_dpout" --reply-size 64 --reply-seed 81 || return 1
  PP=$STARTED_PID
  if client_run "$_dtag" "$_dcout" --mode http --host "$SRV" --port "$_dpport" --method GET \
      --path /d1 --reply-size 64 --reply-seed 81; then
    if peer_finish "$PP" "$_dpout" "$_dtag"; then
      PP=""
      verify_case "$_dlabel" http "$_dcout" "$_dpout" "$WAN_SRC" GET
    else
      PP=""
    fi
  else
    reap "$PP"; PP=""
  fi
}

# ---------------------------------------------------------------------------
# raw test helpers
# ---------------------------------------------------------------------------
run_raw_exec_case() {
  _tag=raw-exec
  _pout="$WORK/peer-$_tag.json"; _cout="$WORK/client-$_tag.json"
  peer_start "$_tag" stream "$SRV" 443 "$_pout" --reply-size 96 --reply-seed 41 \
      --save-raw "$WORK/raw-$_tag.bin" || { PP=""; return 1; }
  PP=$STARTED_PID
  if ! start_capture "$_tag" "$SRV" 443; then
    reap "$PP"; PP=""; return 1
  fi
  start_fd_watch "$_tag"
  if client_run "$_tag" "$_cout" --mode tls-raw --host "$SRV" --port 443 --sni www.example.com \
      --suffix-size 512 --suffix-seed 91 --reply-size 96 --reply-seed 41 --timeout 15; then
    if peer_finish "$PP" "$_pout" "$_tag"; then
      PP=""
      stop_fd_watch
      stop_capture
      verify_case "raw exec: server stream byte-exact (ClientHello + suffix)" split-tls \
          "$_cout" "$_pout" "$WAN_SRC"
      _cap="$WORK/frames-$_tag.json"
      if [ ! -s "$_cap" ]; then
        fail_check "raw exec: capture frames JSON produced" "missing $_cap"
      fi
      verify_raw "raw exec: wire fake-first/seq/ack/TS/checksum, no original prefix/window probe" \
          --mode raw-exec --capture "$_cap" --client "$_cout" --peer "$_pout" \
          --sni www.example.com --suffix-size 512 --suffix-seed 91 \
          --server-ip "$SRV" --port 443 --expected-source "$WAN_SRC" \
          --out "$WORK/verify-wire-$_tag.json"
      check_raw_fd_watch "raw exec" "$WORK/fdwatch-$_tag.json" max1
    else
      PP=""
      stop_fd_watch; stop_capture
    fi
  else
    reap "$PP"; PP=""
    stop_fd_watch; stop_capture
  fi
}

run_raw_passthrough_case() { # tag port suffix-size suffix-seed reply-size reply-seed
  _tag=$1; _port=$2; _ss=$3; _sd=$4; _rs=$5; _rd=$6
  _pout="$WORK/peer-$_tag.json"; _cout="$WORK/client-$_tag.json"
  peer_start "$_tag" stream "$SRV" "$_port" "$_pout" --reply-size "$_rs" --reply-seed "$_rd" \
      --save-raw "$WORK/raw-$_tag.bin" || { PP=""; return 1; }
  PP=$STARTED_PID
  if ! start_capture "$_tag" "$SRV" "$_port"; then
    reap "$PP"; PP=""; return 1
  fi
  start_fd_watch "$_tag"
  if client_run "$_tag" "$_cout" --mode tls-raw --host "$SRV" --port "$_port" \
      --sni www.example.com --suffix-size "$_ss" --suffix-seed "$_sd" \
      --reply-size "$_rs" --reply-seed "$_rd" --timeout 15; then
    if peer_finish "$PP" "$_pout" "$_tag"; then
      PP=""
      stop_fd_watch; stop_capture
      verify_case "raw passthrough: TLS on port $_port unchanged (profile port mismatch)" passthrough-tls \
          "$_cout" "$_pout" "$WAN_SRC"
      _cap="$WORK/frames-$_tag.json"
      [ -s "$_cap" ] || fail_check "raw passthrough: capture frames JSON produced" "missing $_cap"
      verify_raw "raw passthrough: no fake frame/raw replacement on wire (port $_port)" \
          --mode passthrough --capture "$_cap" --client "$_cout" --peer "$_pout" \
          --sni www.example.com --suffix-size "$_ss" --suffix-seed "$_sd" \
          --server-ip "$SRV" --port "$_port" --expected-source "$WAN_SRC" --ip-version 4 \
          --out "$WORK/verify-wire-$_tag.json"
      check_raw_fd_watch "raw passthrough port $_port" "$WORK/fdwatch-$_tag.json" zero
    else
      PP=""; stop_fd_watch; stop_capture
    fi
  else
    reap "$PP"; PP=""
    stop_fd_watch; stop_capture
  fi
}

run_raw_ipv6_passthrough_case() {
  _tag=ipv6-passthrough
  if [ "$HAVE_IPV6" != 1 ]; then
    skip_check "raw ipv6 passthrough: host/kernel IPv6 setup unavailable" \
        "could not configure fd00::/64 veth addresses/forwarding"
    return 0
  fi
  ip netns exec d2r sysctl -qw net.ipv6.conf.d20.disable_ipv6=0 2>/dev/null || true
  ip netns exec d2r ip -6 addr add fd00:20::1/64 dev d20 nodad 2>/dev/null || true
  if ! ip netns exec d2r ip -6 route replace "${SRV_V6}/128" dev d20 table 101 2>/dev/null; then
    skip_check "raw ipv6 passthrough: cannot add IPv6 route into d20" "route replace failed"
    return 0
  fi
  ip netns exec d2r ip -6 rule add iif vr1 to "$SRV_V6" lookup 101 priority 101 2>/dev/null || true
  _pout="$WORK/peer-$_tag.json"; _cout="$WORK/client-$_tag.json"
  if peer_start "$_tag" stream "$SRV_V6" 443 "$_pout" --reply-size 64 --reply-seed 62 \
      --save-raw "$WORK/raw-$_tag.bin"; then
    PP=$STARTED_PID
    if start_capture "$_tag" "$SRV_V6" 443; then
      start_fd_watch "$_tag"
      if client_run "$_tag" "$_cout" --mode tls-raw --host "$SRV_V6" --port 443 \
          --sni www.example.com --suffix-size 512 --suffix-seed 61 --reply-size 64 \
          --reply-seed 62 --timeout 15; then
        if peer_finish "$PP" "$_pout" "$_tag"; then
          PP=""
          stop_fd_watch; stop_capture
          verify_case "raw ipv6: raw-required strategy passthrough unchanged, no raw mutation" passthrough-tls \
              "$_cout" "$_pout" "$WAN_SRC_V6"
          _cap="$WORK/frames-$_tag.json"
          [ -s "$_cap" ] || fail_check "raw ipv6: capture frames JSON produced" "missing $_cap"
          verify_raw "raw ipv6: no fake/raw frame on wire, exact byte stream" \
              --mode passthrough --capture "$_cap" --client "$_cout" --peer "$_pout" \
              --sni www.example.com --suffix-size 512 --suffix-seed 61 \
              --server-ip "$SRV_V6" --port 443 --expected-source "$WAN_SRC_V6" --ip-version 6 \
              --out "$WORK/verify-wire-$_tag.json"
          check_raw_fd_watch "raw ipv6 passthrough" "$WORK/fdwatch-$_tag.json" zero
        else
          PP=""; stop_fd_watch; stop_capture
        fi
      else
        reap "$PP"; PP=""
        stop_fd_watch; stop_capture
      fi
    else
      reap "$PP"; PP=""
    fi
  fi
  ip netns exec d2r ip -6 rule del iif vr1 to "$SRV_V6" lookup 101 priority 101 2>/dev/null || true
  ip netns exec d2r ip -6 route flush table 101 2>/dev/null || true
}

# ---------------------------------------------------------------------------
# bad-config startup tests (raw negative cases) with D1 coexistence
# ---------------------------------------------------------------------------
badcfg_run() { # tag fixture desc [argv...]
  _btag=$1; _bfix=$2; _bdesc=$3; shift 3
  _bevent="$WORK/bad-$_btag.events"
  _bmon="$WORK/bad-$_btag.monitor"
  : > "$_bevent"; : > "$_bmon"
  ip netns exec d2r ip monitor link > "$_bmon" 2>&1 &
  MONP=$!
  sleep 0.05
  printf '\n=== badcfg %s (%s) wrap=[%s%s] args=%s ===\n' "$_btag" "$_bdesc" \
      "${BAD_WRAP:-}" "${BAD_WRAP_SCRIPT:+script:$BAD_WRAP_SCRIPT}" "$*" >> "$ART/tun.log"
  (
    cd "$WORK" || exit 1
    if [ -n "${BAD_WRAP_SCRIPT:-}" ]; then
      exec "$PYBIN" -I -B -c "$FD198_EXEC" "$_bfix" timeout 10 ip netns exec d2r "$BAD_WRAP_SCRIPT" "$BIN" --desync --control -d d20 \
          -a 203.0.113.1/32 --tcp-port 3600 --tcp-pool 198.18.0.0/15 "$@" \
          < /dev/null > "$_bevent" 2>> "$ART/tun.log"
    elif [ -n "${BAD_WRAP:-}" ]; then
      exec "$PYBIN" -I -B -c "$FD198_EXEC" "$_bfix" timeout 10 ip netns exec d2r $BAD_WRAP "$BIN" --desync --control -d d20 -a 203.0.113.1/32 \
          --tcp-port 3600 --tcp-pool 198.18.0.0/15 "$@" < /dev/null > "$_bevent" 2>> "$ART/tun.log"
    else
      exec "$PYBIN" -I -B -c "$FD198_EXEC" "$_bfix" timeout 10 ip netns exec d2r "$BIN" --desync --control -d d20 -a 203.0.113.1/32 \
          --tcp-port 3600 --tcp-pool 198.18.0.0/15 "$@" < /dev/null > "$_bevent" 2>> "$ART/tun.log"
    fi
  ) &
  BPID=$!
  wait "$BPID" 2>/dev/null
  _brc=$?
  BPID=""
  sleep 0.2
  kill "$MONP" 2>/dev/null || true
  wait "$MONP" 2>/dev/null || true
  MONP=""
  check_eq "badcfg $_btag: exits 2 ($_bdesc)" 2 "$_brc"
  if grep -qF '"type":"ready"' "$_bevent" 2>/dev/null; then
    fail_check "badcfg $_btag: no ready event" "ready event found in $_bevent"
  else
    pass_check "badcfg $_btag: no ready event"
  fi
  if grep -q 'd20' "$_bmon" 2>/dev/null; then
    fail_check "badcfg $_btag: no TUN d20 created" "ip monitor saw: $(grep 'd20' "$_bmon" | head -1)"
  else
    pass_check "badcfg $_btag: no TUN d20 created"
  fi
  if ip netns exec d2r ip link show d20 >/dev/null 2>&1; then
    fail_check "badcfg $_btag: d20 absent afterwards" "d20 still exists"
  else
    pass_check "badcfg $_btag: d20 absent afterwards"
  fi
  if grep -qF '"type":"bad_config"' "$_bevent" 2>/dev/null; then
    if PYTHONDONTWRITEBYTECODE=1 "$PYBIN" -I -B -c \
        'import json,sys
for line in open(sys.argv[1]):
    line=line.strip()
    if line: json.loads(line)' "$_bevent" 2>/dev/null; then
      pass_check "badcfg $_btag: bad_config event is valid JSON"
    else
      fail_check "badcfg $_btag: bad_config event is valid JSON" "malformed event output"
    fi
  else
    fail_check "badcfg $_btag: bad_config event emitted" "no bad_config line in $_bevent"
  fi
}

run_badcfg_suite() {
  # corrupt raw_exec snapshot (flip a byte in the serialized body)
  PYTHONDONTWRITEBYTECODE=1 "$PYBIN" -I -B - "$RAW_EXEC_SNAP" "$WORK/raw-corrupt.snap" <<'PY'
import sys
data = bytearray(open(sys.argv[1], "rb").read())
data[len(data) // 2] ^= 0xFF
open(sys.argv[2], "wb").write(data)
PY
  badcfg_run corrupt "$WORK/raw-corrupt.snap" "corrupt raw_exec snapshot" \
      --desync2-id "$D2_RAW_EXEC_ID" --desync2-snapshot-fd 198
  badcfg_run fake_only "$RAW_SNAP" "fake-only non-consuming raw fixture refused" \
      --desync2-id "$D2_RAW_ID" --desync2-snapshot-fd 198
  if [ "$RESERVE_SUPPORTED" = yes ]; then
    badcfg_run small_reserve "$RAW_EXEC_SNAP" "reserve smaller than snapshot estimate" \
        --desync2-id "$D2_RAW_EXEC_ID" --desync2-snapshot-fd 198 --desync2-reserve 1
  else
    skip_check "badcfg small_reserve: --desync2-reserve not listed in --help" \
        "option absent; raw startup without reserve is exercised"
  fi

  # Missing raw capabilities: run the raw strategy as an unprivileged user
  # (nobody) inside the router netns when a helper can drop uid/caps.  Startup
  # must refuse with bad_config exit 2 before TUN/ready and never fall back.
  # Util-linux setpriv is preferred; BusyBox setpriv has no --reuid, so as
  # root fall back to a tiny Python setuid wrapper (capability drop via uid
  # transition clears permitted/effective caps just like setpriv).
  if [ "$RAW_CAPS_OK" = 1 ] && command -v setpriv >/dev/null 2>&1 && \
     ip netns exec d2r setpriv --reuid=65534 --regid=65534 --clear-groups --no-new-privs true 2>/dev/null; then
    ip netns exec d2r setpriv --reuid=65534 --regid=65534 --clear-groups --no-new-privs \
        "$PYBIN" -I -B "$HERE/rawcap.py" probe-caps > "$WORK/caps-nobody.out" 2>&1
    _nrc=$?
    if [ "$_nrc" = 77 ]; then
      BAD_WRAP="setpriv --reuid=65534 --regid=65534 --clear-groups --no-new-privs"
      badcfg_run no_caps "$RAW_EXEC_SNAP" "raw strategy with dropped capabilities refused before TUN" \
          --desync2-id "$D2_RAW_EXEC_ID" --desync2-snapshot-fd 198
      BAD_WRAP=""
    else
      skip_check "badcfg raw_caps_missing: capability drop probe" \
          "dropped-caps probe rc=$_nrc (expected 77 raw unavailable): $(tail -n 2 "$WORK/caps-nobody.out" 2>/dev/null | tr '\n' ' ')"
    fi
  elif [ "$RAW_CAPS_OK" = 1 ] && [ "$(id -u)" = 0 ]; then
    cat > "$WORK/drop_priv.py" <<'PY'
import os, sys
os.setgroups([])
os.setgid(65534)
os.setuid(65534)
if os.getuid() != 65534 or os.geteuid() != 65534:
    sys.exit(126)
os.execvp(sys.argv[1], sys.argv[1:])
PY
    cat > "$WORK/drop_priv.sh" <<EOF
#!/bin/sh
exec "$PYBIN" -I -B "$WORK/drop_priv.py" "\$@"
EOF
    chmod 0755 "$WORK/drop_priv.sh"
    if ip netns exec d2r "$WORK/drop_priv.sh" true 2>/dev/null; then
      ip netns exec d2r "$WORK/drop_priv.sh" "$PYBIN" -I -B "$HERE/rawcap.py" probe-caps \
          > "$WORK/caps-nobody.out" 2>&1
      _nrc=$?
      if [ "$_nrc" = 77 ]; then
        BAD_WRAP_SCRIPT="$WORK/drop_priv.sh"
        badcfg_run no_caps "$RAW_EXEC_SNAP" "raw strategy with dropped capabilities refused before TUN" \
            --desync2-id "$D2_RAW_EXEC_ID" --desync2-snapshot-fd 198
        BAD_WRAP_SCRIPT=""
      else
        skip_check "badcfg raw_caps_missing: capability drop probe" \
            "dropped-caps probe rc=$_nrc (expected 77 raw unavailable): $(tail -n 2 "$WORK/caps-nobody.out" 2>/dev/null | tr '\n' ' ')"
      fi
    else
      skip_check "badcfg raw_caps_missing: capability drop unavailable" \
          "setuid helper cannot switch to nobody in this namespace"
    fi
  else
    skip_check "badcfg raw_caps_missing: capability drop unavailable" \
        "no usable uid/capability drop helper or caps probe not usable"
  fi
}

# ---------------------------------------------------------------------------
# cases
# ---------------------------------------------------------------------------
case_flow() {
  CURRENT_CASE=flow
  say "== case flow =="
  start_d2 "$FLOW_SNAP" "$D2_FLOW_ID" || return 1
  run_split_tls_case flow-split \
      "flow split: single-record ClientHello byte-exact end-to-end" "$WAN_SRC" 64 11 \
      --suffix-size 1024 --suffix-seed 22
  run_http_case flow-http "flow split: HTTP GET byte-exact end-to-end" GET "$WAN_SRC" --path /index.html
  # D1 pinned coexistence smoke while the flow-only D2 tunnel is running.
  start_d1 pin d10 3601 || { stop_d2; return 1; }
  run_d1_baseline d1-flow "flow: D1 pinned tcp:0 HTTP byte-exact alongside D2" 3601 444
  stop_d1
  stop_d2
}

case_raw() {
  CURRENT_CASE=raw
  say "== case raw =="
  if [ "$RAW_CAPS_OK" != 1 ]; then
    RAW_SKIPPED=1
    RAW_SKIP_REASON="raw: capability probe failed (CAP_NET_RAW/CAP_NET_ADMIN/NO_WP): $RAW_CAPS_REASON"
    skip_check "raw: capability probe failed (CAP_NET_RAW/CAP_NET_ADMIN/NO_WP)" "$RAW_CAPS_REASON"
    return 0
  fi

  _raw_extra=""
  if [ "$RESERVE_SUPPORTED" = yes ]; then
    _raw_extra="--desync2-reserve $RAW_EXEC_RESERVE"
  fi
  # shellcheck disable=SC2086
  start_d2_raw "$RAW_EXEC_SNAP" "$D2_RAW_EXEC_ID" $_raw_extra
  _src=$?
  if [ "$_src" = 2 ]; then
    RAW_SKIPPED=1
    RAW_SKIP_REASON="raw manual tunnel ready: binary refuses raw strategies (flow-only build; PR-5 S8 not integrated)"
    return 0
  fi
  if [ "$_src" != 0 ]; then
    return 1
  fi
  check_py "raw: capability probe reports raw_usable bits=0x0f" \
      'import json,sys; d=json.load(open(sys.argv[1])); assert d.get("raw_usable") is True and d.get("bits")==15, d' "$WORK/caps.json"

  # smoke: direct manual raw process argv/threads/files and no host-network mutation
  _cmd=$(tr '\0' ' ' < "/proc/$TP/cmdline" 2>/dev/null || true)
  check_eq "raw argv: snapshot FD 198 passed" 1 "$(printf '%s' "$_cmd" | grep -cF -e '--desync2-snapshot-fd 198')"
  check_eq "raw argv: direct mode without supervisor --desync2-await-start" 0 "$(printf '%s' "$_cmd" | grep -cF -e '--desync2-await-start')"
  check_eq "raw argv: no D1 --desync-mem" 0 "$(printf '%s' "$_cmd" | grep -cF -e '--desync-mem')"
  check_eq "raw argv: no D1 --desync-pin" 0 "$(printf '%s' "$_cmd" | grep -cF -e '--desync-pin')"
  if [ -e "/proc/$TP/fd/198" ]; then
    fail_check "raw: inherited snapshot FD 198 closed after load" "fd 198 still open in tunvless"
  else
    pass_check "raw: inherited snapshot FD 198 closed after load"
  fi
  check_eq "raw: manual D2 starts no dsylearn threads" 0 "$(cat "/proc/$TP"/task/*/comm 2>/dev/null | grep -c '^dsylearn$')"
  check_eq "raw: manual D2 creates no .desync/.policy files" 0 \
      "$(find "$WORK" -maxdepth 1 -type f \( -name '*.desync' -o -name '*.policy' \) 2>/dev/null | wc -l | tr -d ' ')"
  check_eq "raw: host namespace has no d20/veth left" 0 \
      "$(ip -o link show 2>/dev/null | grep -cE 'd20|vcl|vr1|vr2|vs@|fb1|fb2' || true)"

  run_raw_exec_case
  run_raw_passthrough_case raw-port-mismatch 8443 333 72 64 15
  run_raw_ipv6_passthrough_case

  check_eq "raw: manual D2 left no .desync/.policy files in cwd" 0 \
      "$(find "$WORK" -maxdepth 1 -type f \( -name '*.desync' -o -name '*.policy' \) 2>/dev/null | wc -l | tr -d ' ')"
  stop_d2

  # bad-config raw refusals with a running D1 pinned tunnel untouched
  start_d1 pin d10 3601 || return 1
  run_d1_baseline d1-before "d1 pinned baseline: HTTP through tunnel byte-exact" 3601 444
  _d1_pid=$D1P
  run_badcfg_suite
  if kill -0 "$_d1_pid" 2>/dev/null; then
    pass_check "badcfg: running D1 tunnel still alive"
  else
    fail_check "badcfg: running D1 tunnel still alive" "D1 pid $_d1_pid exited"
  fi
  if ip netns exec d2r ip link show d10 >/dev/null 2>&1; then
    pass_check "badcfg: D1 TUN d10 still exists"
  else
    fail_check "badcfg: D1 TUN d10 still exists" "d10 missing"
  fi
  _pids=$(ip netns pids d2r 2>/dev/null | tr '\n' ' ')
  _foreign=""
  for _p in $_pids; do
    [ "$_p" = "$_d1_pid" ] || _foreign="$_foreign $_p"
  done
  check_eq "badcfg: no leftover D2 processes in d2r (only D1 pid)" "" "$_foreign"
  run_d1_baseline d1-after "badcfg: D1 pinned still serves HTTP after failed raw starts" 3601 444
  stop_d1
}

# ---------------------------------------------------------------------------
# main (inner namespace)
# ---------------------------------------------------------------------------
setup_topology
probe_raw_caps
write_meta "$@"
CTL_FIFO="$WORK/ctl.fifo"
rm -f "$CTL_FIFO"
mkfifo "$CTL_FIFO" || die_fail "cannot create control fifo"
exec 7<> "$CTL_FIFO"

for _case in $CASES; do
  case "$_case" in
    flow) case_flow ;;
    raw) case_raw ;;
    all)
      case_flow
      case_raw
      ;;
  esac
done

if [ "$FAIL" -gt 0 ]; then
  write_result fail ""
  stop_d2; stop_d1
  say "run-raw-netns: $PASS passed, $FAIL failed, $SKIP skipped"
  exit 1
fi
if [ "$RAW_SKIPPED" = 1 ]; then
  write_result skip "$RAW_SKIP_REASON"
  say "run-raw-netns: SKIP: $RAW_SKIP_REASON ($PASS other checks passed, $SKIP skipped)"
  stop_d2; stop_d1
  exit 77
fi
if [ "$PASS" -gt 0 ]; then
  write_result pass ""
  say "run-raw-netns: $PASS passed, $FAIL failed, $SKIP skipped"
  stop_d2; stop_d1
  exit 0
fi
if [ "$SKIP" -gt 0 ]; then
  _reason=$(head -n 1 "$WORK/skips.txt" 2>/dev/null || true)
  write_result skip "$_reason"
  say "run-raw-netns: SKIP: $_reason"
  stop_d2; stop_d1
  exit 77
fi
write_result fail "no checks ran"
exit 1
