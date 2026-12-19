#!/bin/sh
# desync2 PR-7 device scenario runner / orchestrator.
#
#   run_scenario.sh <label> -- <command...>
#
# Wraps one workload while sampling matching router processes.  Typical use on the router:
#   - "run_scenario.sh steady-1 -- sleep 60" while an EXTERNAL host drives iperf3/peer traffic
#     through the router (the router-side sampler measures the router; load generation is
#     external), or
#   - "run_scenario.sh steady-1 -- iperf3 -c <server> -t 55 -P 1" when the router itself runs
#     the client tool (box CPU then also includes the wrapped driver; prefer external load).
#   - idle after ready: "run_scenario.sh idle-after-ready -- sleep 120" with no traffic.
#
# Steps:
#   1. Creates ARTIFACT_ROOT/<UTC timestamp>-<sanitized-label>/ (unique -N suffix on collision)
#      and prints "artifact_dir=<path>" to stdout.
#   2. Writes scenario.txt and calls manifest.sh (recording provenance; MANIFEST_BINARIES is
#      passed as whitespace-separated binary paths).
#   3. If COUNTERS_CMD is non-empty, runs it via `sh -c` before the workload, capturing
#      stdout+stderr to counters-before.txt and its exit status to counters-before.exit.
#   4. Starts sampler.sh in the background writing samples.tsv, per-pid.tsv, summary.txt,
#      sampler.log and sampler.exit, waits up to 5s for the first sample row.
#   5. Runs the workload:
#      - direct mode (PR0_DESYNC_RESOURCES unset/empty): runs <command...> with stdout+stderr
#        redirected to command.log.
#      - PR-0 mode (PR0_DESYNC_RESOURCES is an executable file): runs the external PR-0
#        desync_resources.sh as "$PR0_DESYNC_RESOURCES" <label> <command...>, capturing its
#        stdout to pr0-resources.txt and stderr to pr0-resources.stderr.  The PR-0 script
#        wraps the command (and its command stdout also lands in pr0-resources.txt, since
#        PR-0 does not separate command stdio); no command.log is created in this mode.
#   6. Stops the sampler with SIGTERM and waits for it; runs COUNTERS_CMD again into
#      counters-after.txt / counters-after.exit (normal completion only); writes exit.txt.
#
# Environment:
#   ARTIFACT_ROOT          default ./desync2-artifacts
#   PR0_DESYNC_RESOURCES   optional path to external executable PR-0 desync_resources.sh
#                          (never copied/modified; its hash is recorded by manifest.sh)
#   COUNTERS_CMD           optional short counter/snapshot hook command run via `sh -c` before
#                          and after the workload.  It is NOT a load driver: use it to dump
#                          policy/registry/ledger/API counters (e.g. an operator-provided
#                          command querying the router API or metrics); no web call is baked
#                          into this harness.  Hook failures are recorded in .exit files and
#                          do not change the scenario exit code.
#   MANIFEST_BINARIES      optional whitespace-separated binary paths passed to manifest.sh
#                          (paths with whitespace are not supported in this list).
#   SAMPLE_INTERVAL        positive integer seconds (default 1); validated here and passed to
#                          sampler.sh.  MAX_SAMPLES and DURATION are cleared for the sampler
#                          so only the wrapped workload ends sampling.
#   SAMPLER_SELECTOR, PROCESS_SELECTORS, PROC_ROOT, CONFIG_PATHS, DEVICE_LABEL, TMPDIR,
#   SAMPLER_CLK_TCK        inherited and honored by sampler.sh / manifest.sh as documented
#                          there.
#
# Artifacts in the artifact dir:
#   artifact_dir=... printed to stdout; scenario.txt, manifest.txt, samples.tsv, per-pid.tsv,
#   summary.txt, sampler.log, sampler.exit, exit.txt, command.log (direct mode) or
#   pr0-resources.txt + pr0-resources.stderr (PR-0 mode), counters-before.txt/.exit and
#   counters-after.txt/.exit when COUNTERS_CMD is set.
#   exit.txt is key=value: label, mode, command_exit, pr0_resources_exit, sampler_exit,
#   signal (none|INT|TERM), interrupted (0|1), exit.  Unavailable values are "unset".
#
# Exit status:
#   - the wrapped workload's exit code (direct command, or PR-0 script which returns the
#     command's exit code) when the scenario completes normally; also written to exit.txt;
#   - 2 for usage/config errors before artifacts/command: bad args (need <label> -- <cmd...>),
#     invalid SAMPLE_INTERVAL, missing harness scripts, PR0_DESYNC_RESOURCES not executable,
#     cannot create ARTIFACT_ROOT/artifact dir;
#   - 125 for a harness failure after the artifact dir exists: manifest.sh failed, or the
#     sampler died / produced no first sample before the workload started (command not run);
#   - 130/143 if run_scenario itself receives SIGINT/SIGTERM: children are sent SIGTERM,
#     waited for, sampler stopped, exit.txt recorded.  A sampler failure after the workload
#     started is recorded in sampler_exit/exit.txt but does not replace the command exit code.
#   No root is required; the harness only reads /proc and writes the artifact directory.
set -u

usage() {
    echo "usage: $0 <label> -- <command...>" >&2
    exit 2
}

syntax_error() {
    echo "$0: $*" >&2
    exit 2
}

if [ "$#" -lt 3 ] || [ "$2" != "--" ]; then
    usage
fi
label=$1
[ -n "$label" ] || syntax_error "label must not be empty"
shift 2

case "$0" in
    */*) _sd=${0%/*} ;;
    *) _sd=. ;;
esac
script_dir=$( (unset CDPATH; cd "$_sd" 2>/dev/null && pwd) ) || {
    echo "$0: cannot resolve script directory" >&2
    exit 2
}

for _script in manifest.sh sampler.sh; do
    [ -x "$script_dir/$_script" ] || syntax_error "missing executable $script_dir/$_script"
done

sample_interval=${SAMPLE_INTERVAL:-1}
case "$sample_interval" in
    ''|0*|*[!0-9]*) syntax_error "SAMPLE_INTERVAL must be a positive integer" ;;
esac

pr0=${PR0_DESYNC_RESOURCES:-}
mode='direct'
if [ -n "$pr0" ]; then
    if [ ! -f "$pr0" ] || [ ! -x "$pr0" ]; then
        syntax_error "PR0_DESYNC_RESOURCES is not an executable file: $pr0"
    fi
    mode='pr0-resources'
fi

artifact_root=${ARTIFACT_ROOT:-./desync2-artifacts}
mkdir -p "$artifact_root" 2>/dev/null || syntax_error "cannot create ARTIFACT_ROOT=$artifact_root"
[ -d "$artifact_root" ] || syntax_error "ARTIFACT_ROOT is not a directory: $artifact_root"

stamp=$(date -u '+%Y%m%dT%H%M%SZ' 2>/dev/null) || stamp=
if [ -z "$stamp" ]; then
    stamp=$(date '+%Y%m%dT%H%M%S' 2>/dev/null) || stamp=
fi
[ -n "$stamp" ] || stamp=unknown-time

safe_label=$(printf '%s' "$label" | tr -c 'A-Za-z0-9._-' '_' 2>/dev/null) || safe_label=
case "$safe_label" in
    ''|*/*) safe_label=scenario ;;
esac

artifact_dir=
_n=1
while [ "$_n" -le 1000 ]; do
    if [ "$_n" -eq 1 ]; then
        _cand="$artifact_root/$stamp-$safe_label"
    else
        _cand="$artifact_root/$stamp-$safe_label-$_n"
    fi
    if mkdir "$_cand" 2>/dev/null; then
        artifact_dir=$_cand
        break
    fi
    _n=$((_n + 1))
done
[ -n "$artifact_dir" ] || syntax_error "cannot create artifact directory under $artifact_root"
printf 'artifact_dir=%s\n' "$artifact_dir"

counters_cmd=${COUNTERS_CMD:-}

{
    printf 'label=%s\n' "$label"
    printf 'mode=%s\n' "$mode"
    printf 'command='
    _first=1
    for _arg in "$@"; do
        if [ "$_first" = 1 ]; then
            printf '%s' "$_arg"
            _first=0
        else
            printf ' %s' "$_arg"
        fi
    done
    printf '\n'
    printf 'sample_interval_s=%s\n' "$sample_interval"
    printf 'artifact_dir=%s\n' "$artifact_dir"
    printf 'started_utc=%s\n' "$stamp"
    if [ "$mode" = pr0-resources ]; then
        printf 'pr0_desync_resources=%s\n' "$pr0"
    else
        printf 'pr0_desync_resources=unset\n'
    fi
    if [ -n "$counters_cmd" ]; then
        printf 'counters_cmd=%s\n' "$counters_cmd"
    else
        printf 'counters_cmd=unset\n'
    fi
} > "$artifact_dir/scenario.txt" 2>/dev/null || echo "$0: cannot write scenario.txt" >&2

sampler_pid=
cmd_pid=
interrupted=0
interrupt_sig=
command_exit='unset'
pr0_exit='unset'
sampler_exit='unset'
final_exit=125
wait_rc=0

write_exit_txt() {
    {
        printf 'label=%s\n' "$label"
        printf 'mode=%s\n' "$mode"
        printf 'command_exit=%s\n' "$command_exit"
        printf 'pr0_resources_exit=%s\n' "$pr0_exit"
        printf 'sampler_exit=%s\n' "$sampler_exit"
        printf 'signal=%s\n' "${interrupt_sig:-none}"
        printf 'interrupted=%s\n' "$interrupted"
        printf 'exit=%s\n' "$final_exit"
    } > "$artifact_dir/exit.txt" 2>/dev/null || echo "$0: cannot write exit.txt" >&2
    return 0
}

# wait_for_pid PID: waits until PID is reaped, re-waiting if a trapped signal interrupted
# an earlier wait while the child was still alive.  Sets wait_rc.
wait_for_pid() {
    _wf_pid=$1
    wait "$_wf_pid" 2>/dev/null
    wait_rc=$?
    while [ "$wait_rc" -gt 128 ] && kill -0 "$_wf_pid" 2>/dev/null; do
        wait "$_wf_pid" 2>/dev/null
        wait_rc=$?
    done
    return 0
}

stop_sampler() {
    if [ -n "$sampler_pid" ]; then
        kill "$sampler_pid" 2>/dev/null || true
        wait_for_pid "$sampler_pid"
        sampler_exit=$wait_rc
        sampler_pid=
        printf 'exit=%s\n' "$sampler_exit" > "$artifact_dir/sampler.exit" 2>/dev/null || true
    fi
    return 0
}

# shellcheck disable=SC2329
on_signal() {
    _os_sig=$1
    interrupted=1
    interrupt_sig=$_os_sig
    if [ -n "$cmd_pid" ]; then
        kill "$cmd_pid" 2>/dev/null || true
    fi
    if [ -n "$sampler_pid" ]; then
        kill "$sampler_pid" 2>/dev/null || true
    fi
    return 0
}

# shellcheck disable=SC2329
on_exit() {
    if [ -n "$cmd_pid" ]; then
        kill "$cmd_pid" 2>/dev/null || true
        wait "$cmd_pid" 2>/dev/null || true
        cmd_pid=
    fi
    if [ -n "$sampler_pid" ]; then
        kill "$sampler_pid" 2>/dev/null || true
        wait "$sampler_pid" 2>/dev/null || true
        sampler_pid=
    fi
    return 0
}

trap 'on_signal INT' INT
trap 'on_signal TERM' TERM
trap on_exit EXIT

# Step 2: provenance manifest.
if [ -n "${MANIFEST_BINARIES:-}" ]; then
    set -f
    # shellcheck disable=SC2086
    "$script_dir/manifest.sh" "$artifact_dir" ${MANIFEST_BINARIES:-}
    _mrc=$?
    set +f
else
    "$script_dir/manifest.sh" "$artifact_dir"
    _mrc=$?
fi
if [ "$_mrc" -ne 0 ] || [ ! -s "$artifact_dir/manifest.txt" ]; then
    echo "$0: manifest.sh failed (rc=$_mrc)" >&2
    final_exit=125
    command_exit='unset'
    pr0_exit='unset'
    sampler_exit='unset'
    write_exit_txt
    exit 125
fi

# Step 3: optional counters hook before the workload.
if [ -n "$counters_cmd" ]; then
    sh -c "$counters_cmd" > "$artifact_dir/counters-before.txt" 2>&1
    _crc=$?
    printf 'exit=%s\n' "$_crc" > "$artifact_dir/counters-before.exit" 2>/dev/null || true
fi

if [ "$interrupted" = 1 ]; then
    if [ "$interrupt_sig" = INT ]; then final_exit=130; else final_exit=143; fi
    write_exit_txt
    exit "$final_exit"
fi

# Step 4: start sampler in background; wait briefly for the first sample baseline row.
SAMPLES_FILE="$artifact_dir/samples.tsv" \
PER_PID_FILE="$artifact_dir/per-pid.tsv" \
SUMMARY_FILE="$artifact_dir/summary.txt" \
SAMPLE_INTERVAL="$sample_interval" \
MAX_SAMPLES='' \
DURATION='' \
"$script_dir/sampler.sh" > "$artifact_dir/sampler.log" 2>&1 &
sampler_pid=$!

ready=0
waited=0
while [ "$waited" -lt 5 ]; do
    if [ "$interrupted" = 1 ]; then
        break
    fi
    if ! kill -0 "$sampler_pid" 2>/dev/null; then
        break
    fi
    if [ -s "$artifact_dir/samples.tsv" ]; then
        ready=1
        break
    fi
    sleep 1
    waited=$((waited + 1))
done

if [ "$interrupted" = 1 ] || [ "$ready" != 1 ]; then
    if [ "$interrupted" = 0 ]; then
        echo "$0: sampler failed to produce a first sample (see $artifact_dir/sampler.log)" >&2
    fi
    stop_sampler
    if [ "$interrupted" = 1 ]; then
        if [ "$interrupt_sig" = INT ]; then final_exit=130; else final_exit=143; fi
    else
        final_exit=125
    fi
    command_exit='unset'
    pr0_exit='unset'
    write_exit_txt
    exit "$final_exit"
fi

# Step 5: run the workload (background + wait so INT/TERM traps run immediately).
if [ "$mode" = pr0-resources ]; then
    "$pr0" "$label" "$@" > "$artifact_dir/pr0-resources.txt" 2> "$artifact_dir/pr0-resources.stderr" &
else
    "$@" > "$artifact_dir/command.log" 2>&1 &
fi
cmd_pid=$!

wait "$cmd_pid" 2>/dev/null
_cmd_rc=$?
if [ "$interrupted" = 1 ]; then
    kill "$cmd_pid" 2>/dev/null || true
    wait_for_pid "$cmd_pid"
    cmd_pid=
    stop_sampler
    command_exit=$_cmd_rc
    if [ "$mode" = pr0-resources ]; then pr0_exit=$_cmd_rc; else pr0_exit='unset'; fi
    if [ "$interrupt_sig" = INT ]; then final_exit=130; else final_exit=143; fi
    write_exit_txt
    exit "$final_exit"
fi
cmd_pid=

command_exit=$_cmd_rc
if [ "$mode" = pr0-resources ]; then pr0_exit=$_cmd_rc; else pr0_exit='unset'; fi

# Step 6: stop sampler (TERM then wait), counters-after, exit.txt.
stop_sampler
if [ "$interrupted" = 1 ]; then
    if [ "$interrupt_sig" = INT ]; then final_exit=130; else final_exit=143; fi
    write_exit_txt
    exit "$final_exit"
fi

if [ -n "$counters_cmd" ]; then
    sh -c "$counters_cmd" > "$artifact_dir/counters-after.txt" 2>&1
    _crc=$?
    printf 'exit=%s\n' "$_crc" > "$artifact_dir/counters-after.exit" 2>/dev/null || true
fi

if [ "$interrupted" = 1 ]; then
    if [ "$interrupt_sig" = INT ]; then final_exit=130; else final_exit=143; fi
else
    final_exit=$_cmd_rc
fi
write_exit_txt
exit "$final_exit"
