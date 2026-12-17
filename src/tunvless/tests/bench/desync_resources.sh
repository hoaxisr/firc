#!/bin/sh
# Run one workload and report the summed resources of all matching processes (default: every
# tunvless on the box) plus total box CPU. Linux /proc only; a router with BusyBox sh/awk is enough.
#
#   desync_resources.sh <label> <command> [args...]
#
# Environment:
#   PROCESS_NAME=tunvless      process comm to sum; all matching PIDs are included
#   SAMPLE_INTERVAL=1          seconds between /proc samples (positive integer)
#   SAMPLES_FILE=path          optional copy of the raw TSV samples
#
# The processes are expected to stay alive from before the command starts until it ends. A process
# that exits mid-run has its earlier CPU/RSS samples counted, but its ticks cannot be carried into
# the last-to-first delta; restart/exit scenarios need a per-PID sampler or an external harness.
#
# Output is key=value; CPU percentages use 100 = one hardware thread. Box CPU includes the
# sampler and the wrapped command, so drive load from another host when measuring the router.
set -u

if [ "$#" -lt 2 ]; then
    echo "usage: $0 <label> <command> [args...]" >&2
    exit 2
fi

label=$1
shift
name=${PROCESS_NAME:-tunvless}
interval=${SAMPLE_INTERVAL:-1}
case "$interval" in
    ''|*[!0-9]*|0)
        echo "$0: SAMPLE_INTERVAL must be a positive integer" >&2
        exit 2
        ;;
esac
if [ ! -r /proc/stat ] || [ ! -r /proc/uptime ]; then
    echo "$0: Linux /proc is not available" >&2
    exit 2
fi

tmp=${TMPDIR:-/tmp}/desync-resources.$$.tsv
rcfile=${TMPDIR:-/tmp}/desync-resources.$$.rc
: > "$tmp" || exit 1
: > "$rcfile" || { rm -f "$tmp"; exit 1; }
cmd_pid=
# Invoked by the EXIT/INT/TERM traps below.
# shellcheck disable=SC2329
cleanup() {
    if [ -n "$cmd_pid" ]; then
        kill "$cmd_pid" 2>/dev/null || true
    fi
    rm -f "$tmp" "$rcfile"
}
trap cleanup EXIT
trap 'exit 130' INT TERM

sample() {
    read -r _ user nice system idle iowait irq softirq steal rest < /proc/stat || return 1
    total=$((user + nice + system + idle + iowait + irq + softirq + steal))
    idle_all=$((idle + iowait))
    read -r uptime _ < /proc/uptime || return 1

    pticks=0
    rss_kb=0
    hwm_kb=0
    nproc=0
    for dir in /proc/[0-9]*; do
        [ -r "$dir/comm" ] || continue
        read -r comm 2>/dev/null < "$dir/comm" || continue
        [ "$comm" = "$name" ] || continue
        [ -r "$dir/stat" ] || continue
        read -r line 2>/dev/null < "$dir/stat" || continue
        rest_stat=${line##*) }
        # Field split is intentional: utime/stime are positions 12 and 13 after the comm field.
        # shellcheck disable=SC2086
        set -- $rest_stat
        [ "$#" -ge 13 ] || continue
        pticks=$((pticks + ${12} + ${13}))
        nproc=$((nproc + 1))
        while read -r key value _; do
            case "$key" in
                VmRSS:) rss_kb=$((rss_kb + ${value:-0})) ;;
                VmHWM:) hwm_kb=$((hwm_kb + ${value:-0})) ;;
            esac
        done 2>/dev/null < "$dir/status"
    done
    printf '%s\t%s\t%s\t%s\t%s\t%s\t%s\n' \
        "$uptime" "$total" "$idle_all" "$pticks" "$rss_kb" "$hwm_kb" "$nproc"
}

sample >> "$tmp" || exit 1
( "$@"; printf '%s\n' "$?" > "$rcfile" ) &
cmd_pid=$!
while [ ! -s "$rcfile" ]; do
    sleep "$interval"
    [ -s "$rcfile" ] && break
    sample >> "$tmp" || break
done
wait "$cmd_pid" 2>/dev/null || true
cmd_pid=
sample >> "$tmp" || true
rc=$(cat "$rcfile" 2>/dev/null || echo 125)

if [ -n "${SAMPLES_FILE:-}" ]; then
    cp "$tmp" "$SAMPLES_FILE" || echo "$0: cannot write SAMPLES_FILE=$SAMPLES_FILE" >&2
fi

hz=$(getconf CLK_TCK 2>/dev/null || echo 100)
cpus=$(getconf _NPROCESSORS_ONLN 2>/dev/null || getconf _NPROCESSORS_CONF 2>/dev/null || echo 1)

printf 'label=%s\n' "$label"
printf 'process_name=%s\n' "$name"
printf 'sample_interval_s=%s\n' "$interval"
printf 'exit=%s\n' "$rc"
awk -F '\t' -v hz="$hz" -v cpus="$cpus" '
NR == 1 { up0 = $1; total0 = $2; idle0 = $3; pt0 = $4 }
{
    up = $1; total = $2; idle = $3; pt = $4
    if ($5 > peak_rss) peak_rss = $5
    if ($6 > peak_hwm) peak_hwm = $6
    if ($7 > max_processes) max_processes = $7
    if ($7 > 0) seen = 1
    samples++
}
END {
    elapsed = up - up0
    if (elapsed < 0) elapsed = 0
    denom = elapsed * hz
    proc_delta = pt - pt0
    box_total = total - total0
    box_idle = idle - idle0
    box_busy = box_total - box_idle
    printf "samples=%d\n", samples
    printf "elapsed_s=%.3f\n", elapsed
    printf "max_processes=%d\n", max_processes + 0
    printf "seen_process=%d\n", seen + 0
    printf "peak_rss_sum_kb=%d\n", peak_rss + 0
    printf "peak_hwm_sum_kb=%d\n", peak_hwm + 0
    printf "process_cpu_ticks=%d\n", proc_delta + 0
    if (denom > 0) {
        printf "process_cpu_s=%.3f\n", proc_delta / hz
        printf "process_cpu_pct_one_core=%.2f\n", proc_delta * 100 / denom
        printf "box_cpu_pct_one_core=%.2f\n", box_busy * 100 / denom
        printf "box_cpu_pct_all_cores=%.2f\n", box_busy * 100 / (denom * cpus)
    } else {
        printf "process_cpu_s=0.000\n"
        printf "process_cpu_pct_one_core=0.00\n"
        printf "box_cpu_pct_one_core=0.00\n"
        printf "box_cpu_pct_all_cores=0.00\n"
    }
    printf "box_cpus=%s\n", cpus
}' "$tmp"
exit "$rc"
