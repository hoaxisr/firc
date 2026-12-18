#!/bin/sh
# Desync2 (PR-4) flow-only manual end-to-end netns harness.
#
# Usage:
#   run-netns.sh [flow|ipv6|d1|all|selftest]...
#   CASE=flow,ipv6 run-netns.sh
#
# Default case is "all" (flow + ipv6 + d1).  "flow" runs the PR-4 S5/N1/F4
# matrix: split/tlsrec byte-exact streams, real TLS, passthrough for
# non-matching/bad-TLS/no-SNI/unknown flows, server-first protocols, UDP/QUIC
# refusal, bad-config startup (no TUN/ready, D1 tunnel unaffected) and a D1
# pinned regression smoke.  "ipv6" is the optional IPv6 TCP flow-only check;
# "d1" is a separate D1 auto/pinned smoke.  "selftest" needs no root/network.
#
# Env:
#   TUNVLESS        path to the tunvless binary (default ../../out/tunvless)
#   D2_ARTIFACT_DIR artifact directory (default ../../out-desync2/artifacts/<case>)
#   CASE            comma/space separated cases when no argv is given
#
# Exit codes: 0 pass, 1 fail, 77 skip (unavailable environment/prerequisite).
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
D2_TLSREC_ID=d2:0e11c5f0606d3a05aa99e5975017f0a867f6c8a526a4c6a12f11c303793abce5
FLOW_SNAP="$FIXDIR/d2_flow.snap"
RAW_SNAP="$FIXDIR/d2_raw.snap"
TLSREC_SNAP="$D2FIX/d2_tlsrec.snap"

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
    flow|ipv6|d1|all|selftest) ;;
    *) echo "run-netns: unknown case '$_c' (use flow ipv6 d1 all selftest)" >&2; exit 2 ;;
  esac
done

# ---------------------------------------------------------------------------
# selftest (no root, no netns, no binary)
# ---------------------------------------------------------------------------
run_selftest() {
  _rc=0
  for _f in d2netlib.py peer.py client.py verify.py; do
    PYTHONDONTWRITEBYTECODE=1 "$PYBIN" -I -B -c 'import ast,sys; ast.parse(open(sys.argv[1]).read(), filename=sys.argv[1])' "$HERE/$_f" || _rc=1
  done
  PYTHONDONTWRITEBYTECODE=1 "$PYBIN" -I -B "$HERE/d2netlib.py" --selftest || _rc=1
  PYTHONDONTWRITEBYTECODE=1 "$PYBIN" -I -B "$HERE/peer.py" --selftest || _rc=1
  PYTHONDONTWRITEBYTECODE=1 "$PYBIN" -I -B "$HERE/client.py" --selftest || _rc=1
  PYTHONDONTWRITEBYTECODE=1 "$PYBIN" -I -B - "$FIXDIR/manifest.txt" "$FIXDIR" "$D2FIX/manifest.txt" "$D2FIX" <<'PY' || _rc=1
import hashlib, os, sys
ok = True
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
sys.exit(0 if ok else 1)
PY
  if [ "$_rc" = 0 ]; then
    echo "run-netns selftest: ok"
  else
    echo "run-netns selftest: FAILED"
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
ART=${D2_ARTIFACT_DIR:-$HERE/../../out-desync2/artifacts/$(printf '%s' "$CASES" | tr ' ' '_')}
if ! mkdir -p "$ART" 2>/dev/null; then
  echo "run-netns: SKIP: cannot create artifact directory $ART" >&2
  exit 77
fi
ART=$(cd "$ART" && pwd)
WORK="$ART/work"
mkdir -p "$WORK" 2>/dev/null || { echo "run-netns: SKIP: cannot create $WORK" >&2; exit 77; }
: > "$WORK/checks.tsv"
: > "$WORK/skips.txt"
: > "$ART/stdout.log"
: > "$ART/stderr.log"
: > "$ART/tun.log"
: > "$ART/peer.log"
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
TP=""
PP=""
D1P=""
AUXP=""
MONP=""
TUN_N=0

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
  say_err "run-netns: SKIP: $1"
  write_result skip "$1"
  exit 77
}

die_fail() {
  say_err "run-netns: FAIL: $1"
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
    json.dump({"schema": 1, "note": "informational server-veth capture; wire segmentation is never asserted", "captures": caps}, f, indent=2, sort_keys=True)
    f.write("\n")
os.replace(out + ".tmp", out)
PY
}

cleanup() {
  _rc=$?
  trap - EXIT INT TERM
  exec 7>&- 2>/dev/null || true
  for _p in ${MONP:-} ${TP:-} ${PP:-} ${D1P:-} ${AUXP:-}; do
    [ -n "$_p" ] && kill "$_p" 2>/dev/null || true
  done
  for _p in ${MONP:-} ${TP:-} ${PP:-} ${D1P:-} ${AUXP:-}; do
    [ -n "$_p" ] || continue
    _i=0
    while [ $_i -lt 15 ] && kill -0 "$_p" 2>/dev/null; do sleep 0.1; _i=$((_i + 1)); done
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
command -v "$PYBIN" >/dev/null 2>&1 || { echo "run-netns: no python3" >&2; exit 77; }
[ -x "$BIN" ] || skip_now "no binary $BIN"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
for _t in ip python3 iptables timeout openssl; do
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
[ -f "$TLSREC_SNAP" ] || die_fail "missing fixture $TLSREC_SNAP"
fixture_check "$FLOW_SNAP" "$FIXDIR/manifest.txt"
fixture_check "$RAW_SNAP" "$FIXDIR/manifest.txt"
fixture_check "$TLSREC_SNAP" "$D2FIX/manifest.txt"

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

  # Optional IPv6 addressing/routing; the ipv6 case skips if the kernel lacks it.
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
    echo "capability: ipv6=$HAVE_IPV6 tun=$([ -c /dev/net/tun ] && echo yes || echo no) reserve_arg=$RESERVE_SUPPORTED"
    echo "tunvless_version: $("$BIN" --version 2>&1 | head -1)"
    echo "tunvless_help_has_desync2_id: $(help_has_flag --desync2-id && echo yes || echo no)"
    echo "tunvless_help_has_desync2_reserve: $(help_has_flag --desync2-reserve && echo yes || echo no)"
    echo "ip_version: $(ip -V 2>&1 | head -1)"
    echo "iptables_version: $(iptables --version 2>&1 | head -1)"
    echo "python3_version: $("$PYBIN" --version 2>&1 | head -1)"
    echo "openssl_version: $(openssl version 2>&1 | head -1)"
    echo "fixtures:"
    for _f in "$FLOW_SNAP" "$RAW_SNAP" "$TLSREC_SNAP" "$FIXDIR/d2_set512.snap"; do
      [ -f "$_f" ] && echo "  $(sha256_of "$_f")  $_f"
    done
  } > "$ART/meta.txt" 2>/dev/null || true
}

# certificate for the real TLS server fixture
make_cert() {
  openssl req -x509 -newkey rsa:2048 -nodes -keyout "$WORK/key.pem" -out "$WORK/cert.pem" \
      -days 2 -subj /CN=www.example.com >/dev/null 2>&1 \
    || skip_now "openssl temporary certificate generation failed"
}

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
      --port "$_pport" --out "$_pout" --ready-file "$WORK/peer.$_ptag.ready" \
      --frames-out "$WORK/frames-$_ptag.json" "$@" >> "$ART/peer.log" 2>&1 &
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

stop_d2() { if [ -n "${TP:-}" ]; then reap "$TP"; TP=""; fi; }
stop_d1() { if [ -n "${D1P:-}" ]; then reap "$D1P"; D1P=""; fi; }

start_d2() { # fixture id [extra args...]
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
  if ! wait_event "$EV" '"type":"ready"' 120; then
    fail_check "d2 tunnel ready ($(basename "$_sfix"))" \
        "no ready event; log tail: $(tail -n 10 "$ART/tun.log" 2>/dev/null | tr '\n' ' ')"
    stop_d2
    return 1
  fi
  _si=0
  while [ $_si -lt 60 ] && ! ip netns exec d2r ip link show d20 >/dev/null 2>&1; do sleep 0.05; _si=$((_si + 1)); done
  if ! ip netns exec d2r ip link show d20 >/dev/null 2>&1; then
    fail_check "d2 tunnel device d20 exists ($(basename "$_sfix"))" "d20 not found after ready"
    stop_d2
    return 1
  fi
  pass_check "d2 manual tunnel ready: $(basename "$_sfix")"
  return 0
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
# flow test helpers
# ---------------------------------------------------------------------------
run_split_tls_case() { # tag label expected-source reply-size reply-seed [client args...]
  _stag=$1; _slabel=$2; _ssrc=$3; _srs=$4; _rsd=$5; shift 5
  _spout="$WORK/peer-$_stag.json"
  _scout="$WORK/client-$_stag.json"
  peer_start "$_stag" stream "$SRV" 443 "$_spout" --reply-size "$_srs" --reply-seed "$_rsd" --iface vs || return 1
  PP=$STARTED_PID
  if client_run "$_stag" "$_scout" --mode tls-raw --host "$SRV" --port 443 --sni www.example.com \
      --reply-size "$_srs" --reply-seed "$_rsd" "$@"; then
    if peer_finish "$PP" "$_spout" "$_stag"; then
      verify_case "$_slabel" split-tls "$_scout" "$_spout" "$_ssrc"
    fi
  else
    reap "$PP"
  fi
  PP=""
}

run_http_case() { # tag label method expected-source [client args...]
  _htag=$1; _hlabel=$2; _hmethod=$3; _hsrc=$4; shift 4
  _hpout="$WORK/peer-$_htag.json"
  _hcout="$WORK/client-$_htag.json"
  peer_start "$_htag" stream "$SRV" 443 "$_hpout" --reply-size 80 --reply-seed 12 --iface vs || return 1
  PP=$STARTED_PID
  if client_run "$_htag" "$_hcout" --mode http --host "$SRV" --port 443 --method "$_hmethod" \
      --reply-size 80 --reply-seed 12 "$@"; then
    if peer_finish "$PP" "$_hpout" "$_htag"; then
      verify_case "$_hlabel" http "$_hcout" "$_hpout" "$_hsrc" "$_hmethod"
    fi
  else
    reap "$PP"
  fi
  PP=""
}

run_tlsrec_case() { # tag label chunks minors suffix-size suffix-seed
  _rtag=$1; _rlabel=$2; _rchunks=$3; _rminors=$4; _rss=$5; _rsd=$6
  _rpout="$WORK/peer-$_rtag.json"
  _rcout="$WORK/client-$_rtag.json"
  _rraw="$WORK/raw-$_rtag.bin"
  peer_start "$_rtag" stream "$SRV" 443 "$_rpout" --reply-size 96 --reply-seed 41 \
      --save-raw "$_rraw" --iface vs || return 1
  PP=$STARTED_PID
  if client_run "$_rtag" "$_rcout" --mode tls-raw --host "$SRV" --port 443 --sni www.example.com \
      --record-chunks "$_rchunks" --record-minors "$_rminors" --suffix-size "$_rss" \
      --suffix-seed "$_rsd" --expected-tlsrec --reply-size 96 --reply-seed 41; then
    if peer_finish "$PP" "$_rpout" "$_rtag"; then
      verify_case "$_rlabel" tlsrec "$_rcout" "$_rpout" "$WAN_SRC"
    fi
  else
    reap "$PP"
  fi
  PP=""
}

run_passthrough_tls_case() { # tag label stream-args...
  _ptag=$1; _plabel=$2; shift 2
  _ppout="$WORK/peer-$_ptag.json"
  _ppcout="$WORK/client-$_ptag.json"
  peer_start "$_ptag" stream "$SRV" 443 "$_ppout" --reply-size 64 --reply-seed 13 --iface vs || return 1
  PP=$STARTED_PID
  if client_run "$_ptag" "$_ppcout" --mode tls-raw --host "$SRV" --port 443 --reply-size 64 \
      --reply-seed 13 "$@"; then
    if peer_finish "$PP" "$_ppout" "$_ptag"; then
      verify_case "$_plabel" passthrough-tls "$_ppcout" "$_ppout" "$WAN_SRC"
    fi
  else
    reap "$PP"
  fi
  PP=""
}

run_tls_real_case() { # tag label port
  _ttag=$1; _tlabel=$2; _tport=${3:-443}
  _tpout="$WORK/peer-$_ttag.json"
  _tcout="$WORK/client-$_ttag.json"
  peer_start "$_ttag" tls-server "$SRV" "$_tport" "$_tpout" --cert "$WORK/cert.pem" \
      --key "$WORK/key.pem" --reply-size 512 --reply-seed 51 || return 1
  PP=$STARTED_PID
  if client_run "$_ttag" "$_tcout" --mode tls-real --host "$SRV" --port "$_tport" \
      --servername www.example.com --message hello-d2-tls --reply-size 512 --reply-seed 51 --timeout 15; then
    if peer_finish "$PP" "$_tpout" "$_ttag"; then
      verify_case "$_tlabel" tls-real "$_tcout" "$_tpout" "$WAN_SRC" hello-d2-tls
    fi
  else
    reap "$PP"
  fi
  PP=""
}

# ---------------------------------------------------------------------------
# bad-config startup tests (F4) and D1 coexistence
# ---------------------------------------------------------------------------
badcfg_run() { # tag fixture desc [argv...]
  _btag=$1; _bfix=$2; _bdesc=$3; shift 3
  _bevent="$WORK/bad-$_btag.events"
  _bmon="$WORK/bad-$_btag.monitor"
  : > "$_bevent"; : > "$_bmon"
  ip netns exec d2r ip monitor link > "$_bmon" 2>&1 &
  MONP=$!
  sleep 0.05
  printf '\n=== badcfg %s (%s) args=%s ===\n' "$_btag" "$_bdesc" "$*" >> "$ART/tun.log"
  (
    cd "$WORK" || exit 1
    exec "$PYBIN" -I -B -c "$FD198_EXEC" "$_bfix" timeout 10 ip netns exec d2r "$BIN" --desync --control -d d20 -a 203.0.113.1/32 \
        --tcp-port 3600 --tcp-pool 198.18.0.0/15 "$@" < /dev/null > "$_bevent" 2>> "$ART/tun.log"
  ) &
  BPID=$!
  wait "$BPID" 2>/dev/null
  _brc=$?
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
  fi
}

run_badcfg_suite() {
  # corrupt snapshot (flip a byte in the serialized body)
  PYTHONDONTWRITEBYTECODE=1 "$PYBIN" -I -B - "$FLOW_SNAP" "$WORK/corrupt.snap" <<'PY'
import sys
data = bytearray(open(sys.argv[1], "rb").read())
data[len(data) // 2] ^= 0xFF
open(sys.argv[2], "wb").write(data)
PY
  # truncated snapshot
  PYTHONDONTWRITEBYTECODE=1 "$PYBIN" -I -B - "$FLOW_SNAP" "$WORK/truncated.snap" <<'PY'
import sys
data = open(sys.argv[1], "rb").read()
open(sys.argv[2], "wb").write(data[:128])
PY
  # oversized snapshot (> 2 MiB transport limit)
  PYTHONDONTWRITEBYTECODE=1 "$PYBIN" -I -B - "$WORK/oversized.snap" <<'PY'
import sys
open(sys.argv[1], "wb").write(b"FIRCSN01" + b"\x00" * (2 * 1024 * 1024 + 64))
PY
  _missing_id="d2:$(printf '%064d' 0)"

  badcfg_run corrupt "$WORK/corrupt.snap" "corrupt snapshot" \
      --desync2-id "$D2_FLOW_ID" --desync2-snapshot-fd 198
  badcfg_run truncated "$WORK/truncated.snap" "truncated snapshot" \
      --desync2-id "$D2_FLOW_ID" --desync2-snapshot-fd 198
  badcfg_run oversized "$WORK/oversized.snap" "oversized snapshot (>2 MiB)" \
      --desync2-id "$D2_FLOW_ID" --desync2-snapshot-fd 198
  badcfg_run missing_id "$FLOW_SNAP" "valid-format ID absent from snapshot" \
      --desync2-id "$_missing_id" --desync2-snapshot-fd 198
  badcfg_run malformed_id "$FLOW_SNAP" "malformed D2 ID" \
      --desync2-id "d2:not-a-valid-id" --desync2-snapshot-fd 198
  badcfg_run missing_fd "$FLOW_SNAP" "manual D2 ID without snapshot FD" \
      --desync2-id "$D2_FLOW_ID"
  if [ "$RESERVE_SUPPORTED" = yes ]; then
    badcfg_run small_reserve "$FLOW_SNAP" "reserve smaller than estimate" \
        --desync2-id "$D2_FLOW_ID" --desync2-snapshot-fd 198 --desync2-reserve 1
  else
    skip_check "badcfg small_reserve: --desync2-reserve not listed in --help" \
        "option absent; unknown-option exit 2 checked below"
    badcfg_run reserve_unknown "$FLOW_SNAP" "unknown reserve option still exits 2" \
        --desync2-id "$D2_FLOW_ID" --desync2-snapshot-fd 198 --desync2-reserve 1
  fi
  badcfg_run raw_required "$RAW_SNAP" "raw-required strategy refused in flow-only build" \
      --desync2-id "$D2_RAW_ID" --desync2-snapshot-fd 198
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
      verify_case "$_dlabel" http "$_dcout" "$_dpout" "$WAN_SRC" GET
    fi
  else
    reap "$PP"
  fi
  PP=""
}

# ---------------------------------------------------------------------------
# cases
# ---------------------------------------------------------------------------
case_flow() {
  CURRENT_CASE=flow
  say "== case flow =="
  start_d2 "$FLOW_SNAP" "$D2_FLOW_ID" || return 1

  # smoke: process argv/threads/files and no host-network mutation
  _cmd=$(tr '\0' ' ' < "/proc/$TP/cmdline" 2>/dev/null || true)
  check_eq "flow argv: snapshot FD 198 passed" 1 "$(printf '%s' "$_cmd" | grep -cF -e '--desync2-snapshot-fd 198')"
  check_eq "flow argv: no supervisor-only --desync2-await-start" 0 "$(printf '%s' "$_cmd" | grep -cF -e '--desync2-await-start')"
  check_eq "flow argv: no D1 --desync-mem" 0 "$(printf '%s' "$_cmd" | grep -cF -e '--desync-mem')"
  check_eq "flow argv: no D1 --desync-pin" 0 "$(printf '%s' "$_cmd" | grep -cF -e '--desync-pin')"
  if [ -e "/proc/$TP/fd/198" ]; then
    fail_check "flow: inherited snapshot FD 198 closed after load" "fd 198 still open in tunvless"
  else
    pass_check "flow: inherited snapshot FD 198 closed after load"
  fi
  check_eq "flow: manual D2 starts no dsylearn threads" 0 "$(cat "/proc/$TP"/task/*/comm 2>/dev/null | grep -c '^dsylearn$')"
  check_eq "flow: manual D2 creates no .desync/.policy files" 0 \
      "$(find "$WORK" -maxdepth 1 -type f \( -name '*.desync' -o -name '*.policy' \) 2>/dev/null | wc -l | tr -d ' ')"
  check_eq "flow: host namespace has no d20/veth left" 0 \
      "$(ip -o link show 2>/dev/null | grep -cE 'd20|vcl|vr1|vr2|vs@|fb1|fb2' || true)"

  run_split_tls_case split-single \
      "flow split: single-record ClientHello byte-exact end-to-end" "$WAN_SRC" 64 11 \
      --suffix-size 4096 --suffix-seed 21
  run_split_tls_case split-multi \
      "flow split: ClientHello across 3 TLS records byte-exact end-to-end" "$WAN_SRC" 64 11 \
      --record-chunks 2,1 --record-minors 01,03,01 --suffix-size 1024 --suffix-seed 22
  run_http_case http-get "flow split: HTTP GET byte-exact end-to-end" GET "$WAN_SRC" --path /index.html
  run_http_case http-post "flow split: HTTP POST with body byte-exact end-to-end" POST "$WAN_SRC" \
      --path /submit --body-size 2000 --body-seed 5
  run_http_case http-connect "flow split: HTTP CONNECT proxy request byte-exact" CONNECT "$WAN_SRC"
  run_passthrough_tls_case unknown-raw \
      "flow passthrough: unknown SSH-like payload unchanged (collector not_applicable)" \
      --raw-text "SSH-2.0-D2Test\r\nunknown-payload-0123456789\r\n"
  run_split_tls_case relay-2mib \
      "flow relay: 2 MiB post-flight stream and 128 KiB reply byte-exact" "$WAN_SRC" 131072 32 \
      --suffix-size 2097152 --suffix-seed 31 --timeout 30
  # server-first protocol: banner arrives before the client sends any byte
  _sfpout="$WORK/peer-server-first.json"; _sfc_out="$WORK/client-server-first.json"
  if peer_start server-first server-first "$SRV" 443 "$_sfpout" --reply-size 64 --reply-seed 14; then
    PP=$STARTED_PID
    if client_run server-first "$_sfc_out" --mode server-first --host "$SRV" --port 443 \
        --message hello-after-banner --timeout 6; then
      if peer_finish "$PP" "$_sfpout" server-first; then
        verify_case "flow server-first: banner and echo relay without hold" server-first \
            "$_sfc_out" "$_sfpout" "$WAN_SRC" hello-after-banner
      fi
    else
      reap "$PP"
    fi
    PP=""
  fi
  run_tls_real_case tls-real-split "flow split: real TLS handshake and app data via Python ssl" 443

  # ---- UDP/QUIC must never be dialed directly ----
  if ip netns exec d2r ip rule add iif vr1 to "$SRV" lookup 100 priority 100 2>/dev/null \
     && ip netns exec d2r ip route replace "$SRV/32" dev d20 table 100 2>/dev/null; then
    ip netns exec d2r sysctl -qw net.ipv4.conf.d20.rp_filter=0 2>/dev/null || true
    if peer_start udp443 udp "$SRV" 443 "$WORK/udp443.json" --udp-duration 3.0; then
      AUXP=$STARTED_PID
      if peer_start tcp443 stream "$SRV" 443 "$WORK/tcp443.json" --listen-only-ms 3000; then
        PP=$STARTED_PID
        if client_run udp-generic "$WORK/client-udp-generic.json" --mode udp --host "$SRV" --port 443 \
            --payload generic --seed 1 --wait 0.8; then
          verify_case "flow udp: generic UDP/443 refused/dropped, never direct" udp-client \
              "$WORK/client-udp-generic.json"
        fi
        if client_run udp-quic "$WORK/client-udp-quic.json" --mode udp --host "$SRV" --port 443 \
            --payload quic --seed 1 --wait 0.8; then
          verify_case "flow udp: QUIC Initial/443 refused/dropped, never direct" udp-client \
              "$WORK/client-udp-quic.json"
          _qreal=$(PYTHONDONTWRITEBYTECODE=1 "$PYBIN" -I -B -c \
              'import json,sys; print("yes" if json.load(open(sys.argv[1])).get("quic_real") else "no")' \
              "$WORK/client-udp-quic.json" 2>/dev/null)
          if [ "$_qreal" = yes ]; then
            pass_check "flow udp: real QUIC Initial generated (tests/quicinit.py)"
          else
            check_py "flow udp: quic client fields present" 'import json,sys; d=json.load(open(sys.argv[1])); assert d["payload_kind"]=="quic" and d["sent_len"]>0' "$WORK/client-udp-quic.json"
            skip_check "flow udp: real QUIC Initial generated" "python3 cryptography/quicinit unavailable; deterministic QUIC-shaped datagram used"
          fi
        fi
        if peer_finish "$PP" "$WORK/tcp443.json" tcp443; then PP=""; else PP=""; fi
        if peer_finish "$AUXP" "$WORK/udp443.json" udp443; then AUXP=""; else AUXP=""; fi
        verify_case "flow udp: no TCP connector opened for UDP" listen-only "$WORK/tcp443.json"
        verify_case "flow udp: no UDP datagram reached server from WAN (fallback only)" \
            udp-peer "$WORK/udp443.json" "$DFB_SRC" "$WAN_SRC"
      else
        peer_finish "$AUXP" "$WORK/udp443.json" udp443 || true
        AUXP=""
      fi
    fi
    if peer_start udp8443 udp "$SRV" 8443 "$WORK/udp8443.json" --udp-duration 2.0; then
      AUXP=$STARTED_PID
      if client_run udp-8443 "$WORK/client-udp-8443.json" --mode udp --host "$SRV" --port 8443 \
          --payload generic --seed 2 --wait 0.8; then
        verify_case "flow udp: generic UDP/8443 refused/dropped, never direct" udp-client \
            "$WORK/client-udp-8443.json"
      fi
      peer_finish "$AUXP" "$WORK/udp8443.json" udp8443 || true
      AUXP=""
      verify_case "flow udp: no UDP datagram on 8443 reached server from WAN" \
          udp-peer "$WORK/udp8443.json" "$DFB_SRC" "$WAN_SRC"
    fi
    ip netns exec d2r ip rule del iif vr1 to "$SRV" lookup 100 priority 100 2>/dev/null || true
    ip netns exec d2r ip route flush table 100 2>/dev/null || true
  else
    skip_check "flow udp: policy route into d20 unavailable" "could not add iif vr1 -> 10.78.0.2 table 100"
  fi
  stop_d2

  # ---- TLSREC strategy from the external fixture ----
  start_d2 "$TLSREC_SNAP" "$D2_TLSREC_ID" || return 1
  run_tlsrec_case tlsrec-single \
      "flow tlsrec: single-record ClientHello reframed, handshake bytes preserved" "" "03" 1000 42
  run_tlsrec_case tlsrec-multi \
      "flow tlsrec: ClientHello spanning 3 TLS records reframed and preserved" "2,1" "01,03,01" 512 43
  run_tls_real_case tls-real-tlsrec "flow tlsrec: real TLS handshake and app data via Python ssl" 443
  # no-SNI valid ClientHello: anchored-only positions yield no cuts -> passthrough
  run_passthrough_tls_case no-sni \
      "flow passthrough: TLS ClientHello without SNI unchanged (no anchored cuts)" \
      --no-sni --suffix-size 333 --suffix-seed 71
  # bad TLS prefix: malformed handshake -> not_applicable passthrough
  run_passthrough_tls_case bad-tls \
      "flow passthrough: malformed TLS ClientHello unchanged" --bad-tls
  # payload mismatch: HTTP on 443 with a TLS-only profile -> passthrough
  run_http_case http-mismatch \
      "flow passthrough: HTTP request not matching TLS-only profile unchanged" GET "$WAN_SRC" --path /nomatch
  # port mismatch: TLS to 8443 with a port-443-only profile -> passthrough
  _pmpout="$WORK/peer-port-mismatch.json"; _pmcout="$WORK/client-port-mismatch.json"
  if peer_start port-mismatch stream "$SRV" 8443 "$_pmpout" --reply-size 64 --reply-seed 15 --iface vs; then
    PP=$STARTED_PID
    if client_run port-mismatch "$_pmcout" --mode tls-raw --host "$SRV" --port 8443 \
        --sni www.example.com --suffix-size 777 --suffix-seed 72 --reply-size 64 --reply-seed 15; then
      if peer_finish "$PP" "$_pmpout" port-mismatch; then
        verify_case "flow passthrough: TLS on 8443 not matching port-443 profile unchanged" \
            passthrough-tls "$_pmcout" "$_pmpout" "$WAN_SRC"
      fi
    else
      reap "$PP"
    fi
    PP=""
  fi
  stop_d2

  check_eq "flow: manual D2 left no .desync/.policy files in cwd" 0 \
      "$(find "$WORK" -maxdepth 1 -type f \( -name '*.desync' -o -name '*.policy' \) 2>/dev/null | wc -l | tr -d ' ')"

  # ---- bad config startup must leave a running D1 tunnel untouched ----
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
  run_d1_baseline d1-after "badcfg: D1 pinned still serves HTTP after failed D2 starts" 3601 444
  stop_d1
}

case_ipv6() {
  CURRENT_CASE=ipv6
  say "== case ipv6 =="
  if [ "$HAVE_IPV6" != 1 ]; then
    skip_check "ipv6: host/kernel IPv6 setup unavailable" "could not configure fd00::/64 veth addresses/forwarding"
    return 0
  fi
  start_d2 "$FLOW_SNAP" "$D2_FLOW_ID" || return 1
  ip netns exec d2r sysctl -qw net.ipv6.conf.d20.disable_ipv6=0 2>/dev/null || true
  ip netns exec d2r ip -6 addr add fd00:20::1/64 dev d20 nodad 2>/dev/null || true
  if ! ip netns exec d2r ip -6 route replace "${SRV_V6}/128" dev d20 table 101 2>/dev/null; then
    skip_check "ipv6: cannot add IPv6 route into d20" "route replace failed"
    stop_d2
    return 0
  fi
  ip netns exec d2r ip -6 rule add iif vr1 to "$SRV_V6" lookup 101 priority 101 2>/dev/null || true

  _v6pout="$WORK/peer-ipv6.json"; _v6cout="$WORK/client-ipv6.json"
  if peer_start ipv6-tls stream "$SRV_V6" 443 "$_v6pout" --reply-size 64 --reply-seed 62 --iface vs; then
    PP=$STARTED_PID
    if client_run ipv6-tls "$_v6cout" --mode tls-raw --host "$SRV_V6" --port 443 \
        --sni www.example.com --suffix-size 512 --suffix-seed 61 --reply-size 64 --reply-seed 62 --timeout 15; then
      if peer_finish "$PP" "$_v6pout" ipv6-tls; then
        verify_case "ipv6 flow: flow-only D2 split relays TLS stream byte-exact" split-tls \
            "$_v6cout" "$_v6pout" "$WAN_SRC_V6"
      fi
    else
      reap "$PP"
    fi
    PP=""
  fi
  ip netns exec d2r ip -6 rule del iif vr1 to "$SRV_V6" lookup 101 priority 101 2>/dev/null || true
  ip netns exec d2r ip -6 route flush table 101 2>/dev/null || true
  stop_d2
}

case_d1() {
  CURRENT_CASE=d1
  say "== case d1 =="
  start_d1 pin d10 3601 || return 1
  run_d1_baseline d1-pin "d1 pinned tcp:0: HTTP through tunnel byte-exact" 3601 444
  stop_d1

  start_d1 auto d11 3602 || return 1
  run_d1_baseline d1-auto "d1 auto: HTTP through tunnel byte-exact" 3602 445
  check_eq "d1 auto: creates its .desync memory file" "yes" "$([ -s "$WORK/auto.desync" ] && echo yes || echo no)"
  stop_d1
}

# ---------------------------------------------------------------------------
# main (inner namespace)
# ---------------------------------------------------------------------------
setup_topology
write_meta "$0" "$@"
make_cert
CTL_FIFO="$WORK/ctl.fifo"
rm -f "$CTL_FIFO"
mkfifo "$CTL_FIFO" || die_fail "cannot create control fifo"
exec 7<> "$CTL_FIFO"

for _case in $CASES; do
  case "$_case" in
    flow) case_flow ;;
    ipv6) case_ipv6 ;;
    d1) case_d1 ;;
    all)
      case_flow
      case_ipv6
      case_d1
      ;;
  esac
done

if [ "$FAIL" -gt 0 ]; then
  write_result fail ""
  stop_d2; stop_d1
  exit 1
fi
if [ "$PASS" -gt 0 ]; then
  write_result pass ""
  say "run-netns: $PASS passed, $FAIL failed, $SKIP skipped"
  stop_d2; stop_d1
  exit 0
fi
if [ "$SKIP" -gt 0 ]; then
  _reason=$(head -n 1 "$WORK/skips.txt" 2>/dev/null || true)
  write_result skip "$_reason"
  stop_d2; stop_d1
  exit 77
fi
write_result fail "no checks ran"
exit 1
