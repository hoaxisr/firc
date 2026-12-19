#!/bin/sh
# desync2 PR-7 per-PID/per-thread Linux /proc resource sampler.
#
#   sampler.sh
#
# Samples matching processes until SIGINT/SIGTERM (or an optional MAX_SAMPLES/DURATION bound)
# and prints key=value summary lines.  Reads only $PROC_ROOT (default /proc).  POSIX sh +
# POSIX/BusyBox awk; no bashisms, no python, no root required.
#
# Selector (who is sampled):
#   default: "tunvless:--desync,fircd:"
#     = comm "tunvless" whose argv contains the exact flag "--desync" (e.g. the Desync child
#       launched by fircd; ordinary VLESS tunvless children and --desync2-* flags do not match)
#       plus comm "fircd".
#   SAMPLER_SELECTOR="comm[:exact_argflag],..." overrides.  PROCESS_SELECTORS is accepted as
#   an alias when SAMPLER_SELECTOR is unset (SAMPLER_SELECTOR wins if both are set).
#   Each comma-separated entry is a comm matched exactly (stat comm field, spaces/parens safe);
#   if the optional ":flag" part is non-empty, argv must contain that exact argument.  Empty
#   flag part ("fircd:") matches comm only.
#
# Environment:
#   PROC_ROOT        /proc  (override for selftest fake proc trees only)
#   SAMPLE_INTERVAL  1      positive integer seconds between samples
#   SAMPLES_FILE     path   optional raw per-sample TSV output (truncated at start)
#   PER_PID_FILE     path   optional per-process/per-thread TSV output (truncated at start)
#   SUMMARY_FILE     path   optional key=value summary file (same text as stdout)
#   MAX_SAMPLES      N      optional positive integer: stop after N samples
#   DURATION         S      optional positive integer: stop when elapsed >= S seconds
#   SAMPLER_CLK_TCK  HZ     optional USER_HZ override (else getconf CLK_TCK, else 100)
#   TMPDIR           dir    parent for the mktemp -d state directory (removed on exit)
#
# SAMPLES_FILE columns (tab-separated, no header row, one row per sample):
#   1 sample                1-based sample index
#   2 uptime                seconds (PROC_ROOT/uptime first field; date +%s fallback)
#   3 box_available         1 if PROC_ROOT/stat "cpu " line was read, else 0
#   4 box_total             box jiffies total (0 when box_available=0)
#   5 box_idle              box idle+iowait jiffies (0 when box_available=0)
#   6 nproc                 live matching processes in this sample
#   7 rss_sum_kb            sum of VmRSS over live matching processes (kB)
#   8 hwm_sum_kb            sum of VmHWM over live matching processes (kB)
#   9 threads_sum           sum of thread counts over live matching processes
#  10 fds_sum               sum of open fd counts over live matching processes
#  11 rss_max_kb            max single-process VmRSS in this sample (kB)
#  12 hwm_max_kb            max single-process VmHWM in this sample (kB)
#  13 threads_max           max single-process thread count in this sample
#  14 fds_max               max single-process fd count in this sample
#  15 ticks_sum             sum of utime+stime over live matching processes (jiffies)
#  16 lifetime_delta_ticks  sum of per-lifetime tick deltas in this sample (baseline = 0)
#
# PER_PID_FILE columns (tab-separated, no header row, same sample index as SAMPLES_FILE):
#   1 sample  2 uptime  3 kind(proc|thread)  4 pid  5 tid(0 for proc)  6 starttime(field 22)
#   7 comm    8 state   9 rss_kb  10 hwm_kb  11 threads  12 fds  13 ticks  14 delta_ticks
#   "proc" rows carry the process RSS/HWM/threads/fds/ticks and the tick delta for
#   (pid,starttime).  "thread" rows come from /proc/PID/task/TID/stat (utime+stime ticks and
#   delta keyed by pid+tid+task starttime); their rss/hwm/threads/fds fields are 0 so process
#   and thread rows never double-count.  Thread rows require PER_PID_FILE to be set.
#
# Summary key=value output (stdout, and SUMMARY_FILE when set):
#   selector, proc_root, sample_interval_s, clk_tck, uptime_source, stop_reason, samples,
#   elapsed_s, seen_process, max_processes, peak_rss_sum_kb, peak_hwm_sum_kb,
#   peak_rss_process_kb, peak_hwm_process_kb, threads_max_sum, threads_max_process,
#   fds_max_sum, fds_max_process, process_cpu_ticks, process_cpu_s,
#   process_cpu_pct_one_core, box_cpu_available, box_cpus, box_cpu_pct_one_core,
#   box_cpu_pct_all_cores, exit.
#
# Semantics / notes:
#   - CPU is accounted per process lifetime keyed by PID+starttime (field 22 of
#     /proc/PID/stat).  The first observation of a lifetime is the baseline (delta 0); each
#     later observation adds (ticks - last_ticks).  When a process exits, its accumulated
#     ticks remain in the total.  A reused PID with a new starttime is a new lifetime, so it
#     never produces a giant bogus delta.  process_cpu_ticks = sum(lifetime deltas).
#   - RSS/HWM sums, max_processes, threads and fds are per-sample sums/maxima over live
#     matching processes; summary peaks are maxima of those per-sample values.
#   - CPU percentages use 100 = one hardware thread.  Box CPU is derived from the first and
#     last samples' PROC_ROOT/stat deltas and includes the sampler and any wrapped workload,
#     so drive load from another host when measuring the router.  When PROC_ROOT/stat is not
#     readable, box_cpu_available=0 and box_cpu_pct_* / box_cpus are NA.
#   - stat's comm is parsed with ${line#* (} / ${tmp%) *} and the remainder with ${line##*) },
#     so comm values with spaces or parentheses do not shift fields.  utime/stime are fields
#     14/15 (positions 12/13 after comm) and starttime is field 22 (position 20).
#   - Unreadable/malformed /proc entries are ignored (a matching process whose status cannot
#     be read is skipped for that sample).  An unreadable or missing fd directory counts as 0
#     fds without error; missing Threads falls back to counting task/[0-9]* directories.
#   - SIGINT/SIGTERM stop cleanly, still emit the summary, and exit 0 with stop_reason=signal.
#     MAX_SAMPLES/DURATION stop with stop_reason=max_samples|duration and exit 0.
#     Usage/config errors exit 2 before sampling.  A mid-run samples/state write failure
#     stops with stop_reason=io_error and summary exit=1.
#   - RSS/HWM are reported in kB as printed by /proc/PID/status (VmRSS/VmHWM).
set -u

usage_error() {
    echo "$0: $*" >&2
    exit 2
}

is_pos_int() {
    case "$1" in
        ''|0*|*[!0-9]*) return 1 ;;
    esac
    return 0
}

# Resolve effective selector: non-empty SAMPLER_SELECTOR > non-empty PROCESS_SELECTORS > default.
if [ -n "${SAMPLER_SELECTOR:-}" ]; then
    selectors=$SAMPLER_SELECTOR
elif [ -n "${PROCESS_SELECTORS:-}" ]; then
    selectors=$PROCESS_SELECTORS
else
    selectors='tunvless:--desync,fircd:'
fi

interval=${SAMPLE_INTERVAL:-1}
is_pos_int "$interval" || usage_error "SAMPLE_INTERVAL must be a positive integer"
max_samples=${MAX_SAMPLES:-}
if [ -n "$max_samples" ]; then
    is_pos_int "$max_samples" || usage_error "MAX_SAMPLES must be a positive integer"
else
    max_samples=0
fi
duration=${DURATION:-}
if [ -n "$duration" ]; then
    is_pos_int "$duration" || usage_error "DURATION must be a positive integer (seconds)"
else
    duration=0
fi

if [ -n "${SAMPLER_CLK_TCK:-}" ]; then
    hz=$SAMPLER_CLK_TCK
    is_pos_int "$hz" || usage_error "SAMPLER_CLK_TCK must be a positive integer"
else
    hz=
    if command -v getconf >/dev/null 2>&1; then
        hz=$(getconf CLK_TCK 2>/dev/null) || hz=
    fi
    if ! is_pos_int "${hz:-}"; then
        hz=100
    fi
fi

proc_root=${PROC_ROOT:-/proc}
while [ "$proc_root" != / ] && [ "${proc_root%/}" != "$proc_root" ]; do
    proc_root=${proc_root%/}
done
[ -d "$proc_root" ] || usage_error "PROC_ROOT is not a directory: $proc_root"

samples_file=${SAMPLES_FILE:-}
per_pid_file=${PER_PID_FILE:-}
summary_file=${SUMMARY_FILE:-}

if [ -n "$samples_file" ]; then
    : > "$samples_file" 2>/dev/null || usage_error "cannot write SAMPLES_FILE=$samples_file"
fi
if [ -n "$per_pid_file" ]; then
    : > "$per_pid_file" 2>/dev/null || usage_error "cannot write PER_PID_FILE=$per_pid_file"
fi

umask 077
tmpdir=
sleep_pid=
stop=0
stop_reason=signal
io_error=0
sample_idx=0
uptime=
uptime_source='proc'

# Invoked by the EXIT/INT/TERM traps.
# shellcheck disable=SC2329
cleanup() {
    if [ -n "${sleep_pid:-}" ]; then
        kill "$sleep_pid" 2>/dev/null || true
    fi
    if [ -n "${tmpdir:-}" ]; then
        rm -rf "$tmpdir" 2>/dev/null || true
    fi
}
trap cleanup EXIT

# shellcheck disable=SC2329
on_signal() {
    stop=1
    stop_reason=signal
    if [ -n "${sleep_pid:-}" ]; then
        kill "$sleep_pid" 2>/dev/null || true
    fi
    return 0
}
trap 'on_signal' INT TERM

tmpdir=$(mktemp -d "${TMPDIR:-/tmp}/desync2-sampler.XXXXXX") || {
    echo "$0: cannot create temp directory under ${TMPDIR:-/tmp}" >&2
    exit 1
}
state_dir=$tmpdir/state
mkdir "$state_dir" 2>/dev/null || {
    echo "$0: cannot create state directory" >&2
    exit 1
}

work_samples=$samples_file
if [ -z "$work_samples" ]; then
    work_samples=$tmpdir/samples.tsv
    : > "$work_samples" 2>/dev/null || {
        echo "$0: cannot create temporary samples file" >&2
        exit 1
    }
fi

# Choose uptime source once so elapsed stays in one clock domain.
if [ -r "$proc_root/uptime" ]; then
    _probe_up=$(awk 'NR == 1 { print $1; exit }' "$proc_root/uptime" 2>/dev/null) || _probe_up=
    case "$_probe_up" in
        ''|*[!0-9.]*) uptime_source='date' ;;
    esac
else
    uptime_source='date'
fi

read_uptime() {
    _ru=
    if [ "$uptime_source" = proc ]; then
        _ru=$(awk 'NR == 1 { print $1; exit }' "$proc_root/uptime" 2>/dev/null) || _ru=
        case "$_ru" in
            ''|*[!0-9.]*) _ru= ;;
        esac
    fi
    if [ -z "$_ru" ]; then
        _ru=$(date +%s 2>/dev/null) || _ru=0
        case "$_ru" in
            ''|*[!0-9]*) _ru=0 ;;
        esac
    fi
    printf '%s\n' "$_ru"
}

# Sets _box_ok, _box_total, _box_idle for one sample.
read_box_stat() {
    _box_ok=0
    _box_total=0
    _box_idle=0
    [ -r "$proc_root/stat" ] || return 0
    _bs=$(awk '/^cpu / { printf "%.0f %.0f\n", $2+$3+$4+$5+$6+$7+$8+$9, $5+$6; exit }' "$proc_root/stat" 2>/dev/null) || _bs=
    [ -n "$_bs" ] || return 0
    # shellcheck disable=SC2086
    set -- $_bs
    [ "$#" -ge 2 ] || return 0
    case "$1$2" in
        *[!0-9]*) return 0 ;;
    esac
    _box_total=$1
    _box_idle=$2
    _box_ok=1
    return 0
}

# Returns 0 if stat comm ($1) matches any selector entry, reading cmdline in dir $2.
match_selector() {
    _ms_comm=$1
    _ms_dir=$2
    _ms_rest=$selectors
    while [ -n "$_ms_rest" ]; do
        case "$_ms_rest" in
            *,*) _ms_entry=${_ms_rest%%,*}; _ms_rest=${_ms_rest#*,} ;;
            *) _ms_entry=$_ms_rest; _ms_rest= ;;
        esac
        [ -n "$_ms_entry" ] || continue
        _ms_want=${_ms_entry%%:*}
        case "$_ms_entry" in
            *:*) _ms_flag=${_ms_entry#*:} ;;
            *) _ms_flag= ;;
        esac
        [ "$_ms_comm" = "$_ms_want" ] || continue
        if [ -z "$_ms_flag" ]; then
            return 0
        fi
        if [ -r "$_ms_dir/cmdline" ] &&
            tr '\0' '\n' 2>/dev/null < "$_ms_dir/cmdline" |
            grep -Fx -e "$_ms_flag" >/dev/null 2>&1; then
            return 0
        fi
    done
    return 1
}

emit_per_pid_row() {
    [ -n "$per_pid_file" ] || return 0
    if ! printf '%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n' "$@" \
        >> "$per_pid_file" 2>/dev/null; then
        io_error=1
        stop_reason=io_error
    fi
    return 0
}

# Reads the first line of stat ($1) into _st_line, comm into _st_comm, rest into _st_rest.
# Returns 1 if the file is unreadable or not in "pid (comm) ..." shape.
read_stat_head() {
    _st_file=$1
    _st_line=
    [ -r "$_st_file" ] || return 1
    read -r _st_line 2>/dev/null < "$_st_file" || [ -n "$_st_line" ] || return 1
    case "$_st_line" in
        *') '*) ;;
        *) return 1 ;;
    esac
    _st_tmp=${_st_line#* (}
    _st_comm=${_st_tmp%) *}
    _st_rest=${_st_line##*) }
    return 0
}

# Accounts one /proc/PID directory.  Updates the per-sample globals set by take_sample().
account_process() {
    _ap_dir=$1
    _ap_pid=${_ap_dir##*/}
    case "$_ap_pid" in
        ''|*[!0-9]*) return 0 ;;
    esac
    read_stat_head "$_ap_dir/stat" || return 0
    # shellcheck disable=SC2086
    set -- $_st_rest
    [ "$#" -ge 20 ] || return 0
    _ap_state=$1
    _ap_utime=${12}
    _ap_stime=${13}
    _ap_start=${20}
    case "$_ap_utime$_ap_stime$_ap_start" in
        *[!0-9]*) return 0 ;;
    esac
    _ap_comm=$_st_comm
    match_selector "$_ap_comm" "$_ap_dir" || return 0

    [ -r "$_ap_dir/status" ] || return 0
    _ap_rss=0
    _ap_hwm=0
    _ap_threads=0
    _ap_have_threads=0
    while read -r _ap_k _ap_v _; do
        case "$_ap_k" in
            VmRSS:)
                case "$_ap_v" in
                    ''|*[!0-9]*) ;;
                    *) _ap_rss=$_ap_v ;;
                esac
                ;;
            VmHWM:)
                case "$_ap_v" in
                    ''|*[!0-9]*) ;;
                    *) _ap_hwm=$_ap_v ;;
                esac
                ;;
            Threads:)
                case "$_ap_v" in
                    ''|*[!0-9]*) ;;
                    *) _ap_threads=$_ap_v; _ap_have_threads=1 ;;
                esac
                ;;
        esac
    done 2>/dev/null < "$_ap_dir/status"

    if [ "$_ap_have_threads" = 0 ]; then
        _ap_threads=0
        for _ap_t in "$_ap_dir"/task/[0-9]*; do
            [ -d "$_ap_t" ] || continue
            _ap_threads=$((_ap_threads + 1))
        done
    fi

    # Unreadable/missing fd dirs expand to a literal glob that fails -L/-e: count 0, no error.
    _ap_fds=0
    for _ap_f in "$_ap_dir"/fd/*; do
        if [ -L "$_ap_f" ] || [ -e "$_ap_f" ]; then
            _ap_fds=$((_ap_fds + 1))
        fi
    done

    _ap_ticks=$((_ap_utime + _ap_stime))
    _ap_delta=0
    _ap_tick_file=$state_dir/p.${_ap_pid}.${_ap_start}
    if [ -r "$_ap_tick_file" ]; then
        _ap_prev=
        read -r _ap_prev 2>/dev/null < "$_ap_tick_file" || [ -n "$_ap_prev" ] || _ap_prev=
        case "$_ap_prev" in
            ''|*[!0-9]*) ;;
            *)
                if [ "$_ap_ticks" -ge "$_ap_prev" ]; then
                    _ap_delta=$((_ap_ticks - _ap_prev))
                fi
                ;;
        esac
    fi
    if ! printf '%s\n' "$_ap_ticks" > "$_ap_tick_file" 2>/dev/null; then
        io_error=1
        stop_reason=io_error
    fi

    _nproc=$((_nproc + 1))
    _rss_sum=$((_rss_sum + _ap_rss))
    _hwm_sum=$((_hwm_sum + _ap_hwm))
    _threads_sum=$((_threads_sum + _ap_threads))
    _fds_sum=$((_fds_sum + _ap_fds))
    _ticks_sum=$((_ticks_sum + _ap_ticks))
    _lifetime_delta=$((_lifetime_delta + _ap_delta))
    if [ "$_ap_rss" -gt "$_rss_max" ]; then _rss_max=$_ap_rss; fi
    if [ "$_ap_hwm" -gt "$_hwm_max" ]; then _hwm_max=$_ap_hwm; fi
    if [ "$_ap_threads" -gt "$_threads_max" ]; then _threads_max=$_ap_threads; fi
    if [ "$_ap_fds" -gt "$_fds_max" ]; then _fds_max=$_ap_fds; fi

    emit_per_pid_row "$sample_idx" "$uptime" proc "$_ap_pid" 0 "$_ap_start" \
        "$_ap_comm" "$_ap_state" "$_ap_rss" "$_ap_hwm" "$_ap_threads" "$_ap_fds" \
        "$_ap_ticks" "$_ap_delta"

    if [ -n "$per_pid_file" ]; then
        for _ap_tdir in "$_ap_dir"/task/[0-9]*; do
            [ -d "$_ap_tdir" ] || continue
            _ap_tid=${_ap_tdir##*/}
            case "$_ap_tid" in
                ''|*[!0-9]*) continue ;;
            esac
            read_stat_head "$_ap_tdir/stat" || continue
            # shellcheck disable=SC2086
            set -- $_st_rest
            [ "$#" -ge 20 ] || continue
            _ap_tstate=$1
            _ap_tu=${12}
            _ap_ts=${13}
            _ap_tstart=${20}
            case "$_ap_tu$_ap_ts$_ap_tstart" in
                *[!0-9]*) continue ;;
            esac
            _ap_tticks=$((_ap_tu + _ap_ts))
            _ap_tdelta=0
            _ap_ttick_file=$state_dir/t.${_ap_pid}.${_ap_tid}.${_ap_tstart}
            if [ -r "$_ap_ttick_file" ]; then
                _ap_tprev=
                read -r _ap_tprev 2>/dev/null < "$_ap_ttick_file" || [ -n "$_ap_tprev" ] || _ap_tprev=
                case "$_ap_tprev" in
                    ''|*[!0-9]*) ;;
                    *)
                        if [ "$_ap_tticks" -ge "$_ap_tprev" ]; then
                            _ap_tdelta=$((_ap_tticks - _ap_tprev))
                        fi
                        ;;
                esac
            fi
            if ! printf '%s\n' "$_ap_tticks" > "$_ap_ttick_file" 2>/dev/null; then
                io_error=1
                stop_reason=io_error
            fi
            emit_per_pid_row "$sample_idx" "$uptime" thread "$_ap_pid" "$_ap_tid" \
                "$_ap_tstart" "$_st_comm" "$_ap_tstate" 0 0 0 0 "$_ap_tticks" "$_ap_tdelta"
        done
    fi
    return 0
}

take_sample() {
    sample_idx=$1
    uptime=$(read_uptime)
    read_box_stat
    _nproc=0
    _rss_sum=0
    _hwm_sum=0
    _threads_sum=0
    _fds_sum=0
    _rss_max=0
    _hwm_max=0
    _threads_max=0
    _fds_max=0
    _ticks_sum=0
    _lifetime_delta=0
    for _ts_dir in "$proc_root"/[0-9]*; do
        [ -d "$_ts_dir" ] || continue
        account_process "$_ts_dir"
    done
    if ! printf '%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n' \
        "$sample_idx" "$uptime" "$_box_ok" "$_box_total" "$_box_idle" \
        "$_nproc" "$_rss_sum" "$_hwm_sum" "$_threads_sum" "$_fds_sum" \
        "$_rss_max" "$_hwm_max" "$_threads_max" "$_fds_max" \
        "$_ticks_sum" "$_lifetime_delta" >> "$work_samples" 2>/dev/null; then
        io_error=1
        stop_reason=io_error
        return 1
    fi
    return 0
}

have_start_up=0
start_up_int=0
while :; do
    if [ "$stop" = 1 ]; then
        stop_reason=signal
        break
    fi
    if [ "$io_error" = 1 ]; then
        break
    fi
    sample_idx=$((sample_idx + 1))
    take_sample "$sample_idx" || break
    if [ "$io_error" = 1 ]; then
        break
    fi
    if [ "$stop" = 1 ]; then
        stop_reason=signal
        break
    fi
    if [ "$max_samples" -gt 0 ] && [ "$sample_idx" -ge "$max_samples" ]; then
        stop_reason=max_samples
        break
    fi
    if [ "$duration" -gt 0 ]; then
        _up_int=${uptime%%.*}
        case "$_up_int" in
            ''|*[!0-9]*) _up_int=0 ;;
        esac
        if [ "$have_start_up" = 0 ]; then
            start_up_int=$_up_int
            have_start_up=1
        fi
        if [ $((_up_int - start_up_int)) -ge "$duration" ]; then
            stop_reason=duration
            break
        fi
    fi
    sleep "$interval" &
    sleep_pid=$!
    wait "$sleep_pid" 2>/dev/null || true
    sleep_pid=
done

# Online CPU count: count "cpuN" lines in proc stat; fall back to getconf, then 1.
cpus=0
if [ -r "$proc_root/stat" ]; then
    cpus=$(awk '/^cpu[0-9]+/ { n++ } END { print n + 0 }' "$proc_root/stat" 2>/dev/null) || cpus=0
fi
case "$cpus" in
    ''|*[!0-9]*) cpus=0 ;;
esac
if [ "$cpus" -le 0 ]; then
    if command -v getconf >/dev/null 2>&1; then
        cpus=$(getconf _NPROCESSORS_ONLN 2>/dev/null || getconf _NPROCESSORS_CONF 2>/dev/null) || cpus=
    fi
fi
case "$cpus" in
    ''|*[!0-9]*) cpus=1 ;;
esac
if [ "$cpus" -le 0 ]; then
    cpus=1
fi

final_exit=0
if [ "$io_error" = 1 ]; then
    final_exit=1
fi

summary=$(awk -v selector="$selectors" -v proc_root="$proc_root" -v interval="$interval" \
    -v hz="$hz" -v up_src="$uptime_source" -v reason="$stop_reason" \
    -v cpus="$cpus" -v exit_code="$final_exit" '
BEGIN { FS = "\t" }
{
    samples++
    if (samples == 1) {
        up0 = $2 + 0
        b0 = $3 + 0
        t0 = $4 + 0
        i0 = $5 + 0
    }
    upN = $2 + 0
    bN = $3 + 0
    tN = $4 + 0
    iN = $5 + 0
    if ($6 + 0 > max_proc) max_proc = $6 + 0
    if ($7 + 0 > peak_rss) peak_rss = $7 + 0
    if ($8 + 0 > peak_hwm) peak_hwm = $8 + 0
    if ($9 + 0 > th_sum) th_sum = $9 + 0
    if ($10 + 0 > fd_sum) fd_sum = $10 + 0
    if ($11 + 0 > rss_proc) rss_proc = $11 + 0
    if ($12 + 0 > hwm_proc) hwm_proc = $12 + 0
    if ($13 + 0 > th_proc) th_proc = $13 + 0
    if ($14 + 0 > fd_proc) fd_proc = $14 + 0
    if ($6 + 0 > 0) seen = 1
    ticks += $16 + 0
}
END {
    elapsed = upN - up0
    if (samples == 0 || elapsed < 0) elapsed = 0
    denom = elapsed * hz
    printf "selector=%s\n", selector
    printf "proc_root=%s\n", proc_root
    printf "sample_interval_s=%s\n", interval
    printf "clk_tck=%s\n", hz
    printf "uptime_source=%s\n", up_src
    printf "stop_reason=%s\n", reason
    printf "samples=%.0f\n", samples
    printf "elapsed_s=%.3f\n", elapsed
    printf "seen_process=%.0f\n", seen + 0
    printf "max_processes=%.0f\n", max_proc + 0
    printf "peak_rss_sum_kb=%.0f\n", peak_rss + 0
    printf "peak_hwm_sum_kb=%.0f\n", peak_hwm + 0
    printf "peak_rss_process_kb=%.0f\n", rss_proc + 0
    printf "peak_hwm_process_kb=%.0f\n", hwm_proc + 0
    printf "threads_max_sum=%.0f\n", th_sum + 0
    printf "threads_max_process=%.0f\n", th_proc + 0
    printf "fds_max_sum=%.0f\n", fd_sum + 0
    printf "fds_max_process=%.0f\n", fd_proc + 0
    printf "process_cpu_ticks=%.0f\n", ticks + 0
    printf "process_cpu_s=%.3f\n", ticks / hz
    if (denom > 0) {
        printf "process_cpu_pct_one_core=%.2f\n", ticks * 100 / denom
    } else {
        printf "process_cpu_pct_one_core=0.00\n"
    }
    if (samples > 0 && b0 == 1 && bN == 1) {
        busy = (tN - t0) - (iN - i0)
        if (busy < 0) busy = 0
        printf "box_cpu_available=1\n"
        printf "box_cpus=%.0f\n", cpus + 0
        if (denom > 0) {
            printf "box_cpu_pct_one_core=%.2f\n", busy * 100 / denom
            printf "box_cpu_pct_all_cores=%.2f\n", busy * 100 / (denom * cpus)
        } else {
            printf "box_cpu_pct_one_core=0.00\n"
            printf "box_cpu_pct_all_cores=0.00\n"
        }
    } else {
        printf "box_cpu_available=0\n"
        printf "box_cpus=NA\n"
        printf "box_cpu_pct_one_core=NA\n"
        printf "box_cpu_pct_all_cores=NA\n"
    }
    printf "exit=%s\n", exit_code
}' "$work_samples") || {
    echo "$0: failed to summarize $work_samples" >&2
    exit 1
}

if [ -n "$summary_file" ]; then
    if ! printf '%s\n' "$summary" > "$summary_file" 2>/dev/null; then
        echo "$0: cannot write SUMMARY_FILE=$summary_file" >&2
        final_exit=1
    fi
fi
printf '%s\n' "$summary"
exit "$final_exit"
