#!/bin/sh
# Self-contained selftest for the desync2 PR-7 measurement harness.
#
#   sh selftest.sh
#
# No root, no target device, no real tunvless/fircd binary and no real /proc dependency: the
# sampler is exercised against synthetic PROC_ROOT fixtures (fake /proc/stat, /proc/uptime,
# /proc/PID/{comm,cmdline,stat,status,fd/,task/}) created under a private mktemp directory,
# manifest.sh against fake /proc cpuinfo/meminfo, and run_scenario.sh against a fixture proc
# root, a temporary PR-0 stub executable (not a copy of the PR-0 script) and a temporary
# executable "binary" path.  All fixtures/artifacts are removed by the EXIT/INT/TERM trap.
#
# Environment:
#   SELFTEST_SHELL   shell used to launch sampler.sh/manifest.sh/run_scenario.sh (default sh;
#                    set to dash, or run under BusyBox sh, to exercise that shell).
#
# Prints TAP-style "ok N - ..." / "not ok N - ..." lines, a final "selftest: PASS=<n>
# FAIL=<m>" line and exits nonzero if any check failed.  This validates only the harness
# mechanics on synthetic data; it is not a measurement or target-device acceptance claim.
set -u

case "$0" in
    */*) _sd=${0%/*} ;;
    *) _sd=. ;;
esac
script_dir=$( (unset CDPATH; cd "$_sd" 2>/dev/null && pwd) ) || {
    echo "selftest: cannot resolve script directory" >&2
    exit 1
}
harness_sh=${SELFTEST_SHELL:-sh}
if ! command -v "$harness_sh" >/dev/null 2>&1; then
    echo "selftest: SELFTEST_SHELL not found: $harness_sh" >&2
    exit 1
fi
for _s in sampler.sh manifest.sh run_scenario.sh; do
    [ -x "$script_dir/$_s" ] || {
        echo "selftest: missing executable $script_dir/$_s" >&2
        exit 1
    }
done

umask 077
tmp=$(mktemp -d "${TMPDIR:-/tmp}/desync2-selftest.XXXXXX") || {
    echo "selftest: cannot create temp directory under ${TMPDIR:-/tmp}" >&2
    exit 1
}
bg_pids=

# shellcheck disable=SC2329
cleanup() {
    for _cp in $bg_pids; do
        kill "$_cp" 2>/dev/null || true
    done
    rm -rf "$tmp" 2>/dev/null || true
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

test_no=0
pass=0
fail=0

ok() {
    test_no=$((test_no + 1))
    pass=$((pass + 1))
    printf 'ok %d - %s\n' "$test_no" "$1"
}

bad() {
    test_no=$((test_no + 1))
    fail=$((fail + 1))
    printf 'not ok %d - %s\n' "$test_no" "$1"
    if [ -n "${2:-}" ]; then
        printf '#   %s\n' "$2"
    fi
    return 0
}

check_eq() {
    if [ "$2" = "$3" ]; then
        ok "$1"
    else
        bad "$1" "expected [$3], got [$2]"
    fi
}

check_file() {
    if [ -f "$2" ]; then
        ok "$1"
    else
        bad "$1" "missing file $2"
    fi
}

check_nonempty_file() {
    if [ -s "$2" ]; then
        ok "$1"
    else
        bad "$1" "missing or empty file $2"
    fi
}

check_absent() {
    if [ -e "$2" ]; then
        bad "$1" "unexpected path $2"
    else
        ok "$1"
    fi
}

check_no_stderr() {
    if [ -s "$2" ]; then
        bad "$1" "unexpected stderr in $2: $(awk 'NR == 1 { print; exit }' "$2" 2>/dev/null)"
    else
        ok "$1"
    fi
}

check_line() {
    if [ ! -f "$2" ]; then
        bad "$1" "missing file $2"
    elif grep -F -x -q -e "$3" "$2" 2>/dev/null; then
        ok "$1"
    else
        bad "$1" "missing exact line [$3] in $2"
    fi
}

check_absent_line() {
    if [ ! -f "$2" ]; then
        bad "$1" "missing file $2"
    elif grep -F -x -q -e "$3" "$2" 2>/dev/null; then
        bad "$1" "unexpected exact line [$3] in $2"
    else
        ok "$1"
    fi
}

check_contains() {
    if [ ! -f "$2" ]; then
        bad "$1" "missing file $2"
    elif grep -F -q -e "$3" "$2" 2>/dev/null; then
        ok "$1"
    else
        bad "$1" "missing substring [$3] in $2"
    fi
}

check_re() {
    if [ ! -f "$2" ]; then
        bad "$1" "missing file $2"
    elif grep -E -q -e "$3" "$2" 2>/dev/null; then
        ok "$1"
    else
        bad "$1" "missing pattern /$3/ in $2"
    fi
}

check_dir_empty() {
    _cde_desc=$1
    _cde_dir=$2
    set -- "$_cde_dir"/*
    if [ ! -e "$1" ] && [ ! -L "$1" ]; then
        ok "$_cde_desc"
    else
        bad "$_cde_desc" "unexpected leftover entry $1"
    fi
}

line_count() {
    if [ -f "$1" ]; then
        awk 'END { print NR + 0 }' "$1" 2>/dev/null || echo 0
    else
        echo 0
    fi
}

# Waits until file $1 has at least $2 lines, polling once per second up to $3 tries.
wait_lines() {
    _wl=0
    while [ "$_wl" -lt "$3" ]; do
        if [ "$(line_count "$1")" -ge "$2" ]; then
            return 0
        fi
        sleep 1
        _wl=$((_wl + 1))
    done
    [ "$(line_count "$1")" -ge "$2" ]
}

# Waits for background PID $1 (already started) with a watchdog of $2 seconds; sets job_rc.
wait_job() {
    _wj_pid=$1
    _wj_timeout=$2
    (
        sleep "$_wj_timeout"
        kill "$_wj_pid" 2>/dev/null || true
    ) >/dev/null 2>&1 &
    _wj_wd=$!
    wait "$_wj_pid" 2>/dev/null
    job_rc=$?
    kill "$_wj_wd" 2>/dev/null || true
    wait "$_wj_wd" 2>/dev/null || true
    return 0
}

write_stat() {
    printf '%s (%s) %s 1 1 1 0 -1 4194304 0 0 0 0 %s %s 0 0 20 0 6 0 %s 1000000 100 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0\n' \
        "$1" "$2" "$3" "$4" "$5" "$6"
}

set_cmdline() {
    _sc_file=$1
    shift
    : > "$_sc_file" || return 1
    for _sc_arg in "$@"; do
        printf '%s\000' "$_sc_arg" >> "$_sc_file" || return 1
    done
    return 0
}

write_uptime() {
    printf '%s 0.00\n' "$2" > "$1/uptime"
}

# Writes a two-CPU fake /proc/stat where the "cpu " line sums to TOTAL with IDLE idle jiffies
# (user = TOTAL - IDLE), matching real /proc/stat field layout.
write_proc_stat() {
    _wps_total=$2
    _wps_idle=$3
    _wps_ht=$((_wps_total / 2))
    _wps_hi=$((_wps_idle / 2))
    _wps_busy=$((_wps_total - _wps_idle))
    _wps_hb=$((_wps_ht - _wps_hi))
    {
        printf 'cpu  %s 0 0 %s 0 0 0 0 0 0\n' "$_wps_busy" "$_wps_idle"
        printf 'cpu0 %s 0 0 %s 0 0 0 0 0 0\n' "$_wps_hb" "$_wps_hi"
        printf 'cpu1 %s 0 0 %s 0 0 0 0 0 0\n' "$_wps_hb" "$_wps_hi"
    } > "$1/stat"
}

# make_proc_dir ROOT PID COMM STATE UTIME STIME STARTTIME RSS HWM THREADS FDS
make_proc_dir() {
    _mp_root=$1
    _mp_pid=$2
    _mp_comm=$3
    _mp_state=$4
    _mp_ut=$5
    _mp_st=$6
    _mp_start=$7
    _mp_rss=$8
    _mp_hwm=$9
    shift 9
    _mp_threads=$1
    _mp_fds=$2
    _mp_dir="$_mp_root/$_mp_pid"
    rm -rf "$_mp_dir"
    mkdir -p "$_mp_dir/task" "$_mp_dir/fd" || return 1
    printf '%s\n' "$_mp_comm" > "$_mp_dir/comm"
    write_stat "$_mp_pid" "$_mp_comm" "$_mp_state" "$_mp_ut" "$_mp_st" "$_mp_start" > "$_mp_dir/stat"
    {
        printf 'Name:\t%s\n' "$_mp_comm"
        printf 'State:\t%s (fake)\n' "$_mp_state"
        printf 'VmRSS:\t%s kB\n' "$_mp_rss"
        printf 'VmHWM:\t%s kB\n' "$_mp_hwm"
        printf 'Threads:\t%s\n' "$_mp_threads"
    } > "$_mp_dir/status"
    _i=0
    while [ "$_i" -lt "$_mp_fds" ]; do
        : > "$_mp_dir/fd/$_i"
        _i=$((_i + 1))
    done
    _i=0
    _tid=$_mp_pid
    while [ "$_i" -lt "$_mp_threads" ]; do
        mkdir -p "$_mp_dir/task/$_tid"
        printf '%s\n' "$_mp_comm" > "$_mp_dir/task/$_tid/comm"
        if [ "$_i" -eq 0 ]; then
            write_stat "$_tid" "$_mp_comm" "$_mp_state" "$_mp_ut" "$_mp_st" "$_mp_start" > "$_mp_dir/task/$_tid/stat"
        else
            write_stat "$_tid" "$_mp_comm" "$_mp_state" 0 0 "$_mp_start" > "$_mp_dir/task/$_tid/stat"
        fi
        _tid=$((_tid + 1))
        _i=$((_i + 1))
    done
    return 0
}

# ---------------------------------------------------------------------------
# 1. Sampler main scenario: selection, deltas, exit/restart, RSS/HWM/threads/fds, box CPU
# ---------------------------------------------------------------------------
echo "# sampler main scenario (4 samples, interval 2, fake PROC_ROOT)"
main_fixture=$tmp/proc-main
mkdir -p "$main_fixture"
write_uptime "$main_fixture" 1000.00
write_proc_stat "$main_fixture" 10000 9000

make_proc_dir "$main_fixture" 100 tunvless R 10 5 500 1000 1500 3 4
set_cmdline "$main_fixture/100/cmdline" tunvless --desync --desync-policy /tmp/p.policy
make_proc_dir "$main_fixture" 200 fircd S 7 3 400 2000 2500 2 5
set_cmdline "$main_fixture/200/cmdline" /usr/sbin/fircd -c /etc/fircd.yaml

# Excluded: tunvless argv has --desync2-* flags but no exact --desync flag.
make_proc_dir "$main_fixture" 300 tunvless S 900 99 300 9000 9000 6 20
set_cmdline "$main_fixture/300/cmdline" tunvless --desync2-id d2:abc --desync2-snapshot-fd 198
# Excluded: comm is not in selector, even though argv contains --desync.
make_proc_dir "$main_fixture" 400 other S 888 88 310 8000 8000 5 15
set_cmdline "$main_fixture/400/cmdline" other --desync
# Excluded: comm with spaces/parens + --desync argv (parser robustness).
make_proc_dir "$main_fixture" 450 "odd (comm)" S 777 77 320 7000 7000 4 10
set_cmdline "$main_fixture/450/cmdline" odd --desync

# Malformed/unreadable entries.
mkdir -p "$main_fixture/701"
ln -s nowhere "$main_fixture/701/stat"
set_cmdline "$main_fixture/701/cmdline" tunvless --desync
mkdir -p "$main_fixture/702"
printf 'tunvless\n' > "$main_fixture/702/comm"
write_stat 702 tunvless R 500 0 100 > "$main_fixture/702/stat"
ln -s nowhere "$main_fixture/702/cmdline"
mkdir -p "$main_fixture/703"
printf 'tunvless\n' > "$main_fixture/703/comm"
write_stat 703 tunvless R 600 0 100 > "$main_fixture/703/stat"
set_cmdline "$main_fixture/703/cmdline" tunvless --desync
mkdir -p "$main_fixture/704"
printf 'not a valid stat line\n' > "$main_fixture/704/stat"
set_cmdline "$main_fixture/704/cmdline" tunvless --desync
mkdir -p "$main_fixture/705"
printf 'tunvless\n' > "$main_fixture/705/comm"
ln -s /dev/null "$main_fixture/705/stat"
set_cmdline "$main_fixture/705/cmdline" tunvless --desync

out1=$tmp/run1
mkdir -p "$out1"
(
    unset SAMPLER_SELECTOR PROCESS_SELECTORS
    PROC_ROOT="$main_fixture" SAMPLE_INTERVAL=2 MAX_SAMPLES=4 \
        SAMPLES_FILE="$out1/samples.tsv" PER_PID_FILE="$out1/per-pid.tsv" \
        SUMMARY_FILE="$out1/summary.txt" SAMPLER_CLK_TCK=100 \
        "$harness_sh" "$script_dir/sampler.sh"
) > "$out1/stdout.txt" 2> "$out1/stderr.txt" &
m_pid=$!
bg_pids="$m_pid"

# After sample 1: PID 100 ticks 15->40 (+25), threads 3->4, fds 4->5, rss 1000->1300,
# hwm 1500->1600; PID 200 ticks 10->17 (+7), rss 2000->2100, fds stay 5.
wait_lines "$out1/samples.tsv" 1 12 || true
write_uptime "$main_fixture" 1002.00
write_proc_stat "$main_fixture" 10200 9100
make_proc_dir "$main_fixture" 100 tunvless R 25 15 500 1300 1600 4 5
set_cmdline "$main_fixture/100/cmdline" tunvless --desync --desync-policy /tmp/p.policy
make_proc_dir "$main_fixture" 200 fircd S 12 5 400 2100 2500 2 5
set_cmdline "$main_fixture/200/cmdline" /usr/sbin/fircd -c /etc/fircd.yaml

# After sample 2: PID 100 exits (its 25 ticks stay in the total); PID 200 ticks 17->27
# (+10), threads 2->1, rss 2100->900, hwm 2500->2600, fd dir missing -> 0 fds; new PID 150
# (fircd, starttime 700) appears with 8 ticks (baseline delta 0).
wait_lines "$out1/samples.tsv" 2 12 || true
write_uptime "$main_fixture" 1004.00
write_proc_stat "$main_fixture" 10400 9200
rm -rf "$main_fixture/100"
make_proc_dir "$main_fixture" 200 fircd S 17 10 400 900 2600 1 0
set_cmdline "$main_fixture/200/cmdline" /usr/sbin/fircd -c /etc/fircd.yaml
rm -rf "$main_fixture/200/fd"
make_proc_dir "$main_fixture" 150 fircd S 5 3 700 1200 1300 2 2
set_cmdline "$main_fixture/150/cmdline" /usr/sbin/fircd -c /etc/fircd.yaml

# After sample 3: PID 200 exits and restarts with a new starttime 950 and 30 ticks (deliberately
# > its old lifetime's last 27 ticks: new-lifetime baseline delta must be 0, whereas keying only
# by PID would produce a bogus delta of 3); PID 150 ticks 8->18 (+10), fds 2->3.
wait_lines "$out1/samples.tsv" 3 12 || true
write_uptime "$main_fixture" 1006.00
write_proc_stat "$main_fixture" 10600 9300
rm -rf "$main_fixture/200"
make_proc_dir "$main_fixture" 150 fircd S 11 7 700 1400 1400 2 3
set_cmdline "$main_fixture/150/cmdline" /usr/sbin/fircd -c /etc/fircd.yaml
make_proc_dir "$main_fixture" 200 fircd S 20 10 950 500 600 1 1
set_cmdline "$main_fixture/200/cmdline" /usr/sbin/fircd -c /etc/fircd.yaml

wait_job "$m_pid" 25
bg_pids=
rc1=$job_rc
check_eq "main sampler exits 0 (MAX_SAMPLES=4)" "$rc1" "0"
check_no_stderr "main sampler stderr empty" "$out1/stderr.txt"
check_file "main summary.txt written" "$out1/summary.txt"
check_file "main per-pid.tsv written" "$out1/per-pid.tsv"
check_eq "main samples.tsv has 4 rows" "$(line_count "$out1/samples.tsv")" "4"
check_line "summary also printed on stdout" "$out1/stdout.txt" "peak_rss_sum_kb=3400"
check_eq "summary.txt has 26 key=value lines" "$(line_count "$out1/summary.txt")" "26"
check_line "stdout carries exit line of summary" "$out1/stdout.txt" "exit=0"

check_line "summary selector" "$out1/summary.txt" "selector=tunvless:--desync,fircd:"
check_line "summary proc_root" "$out1/summary.txt" "proc_root=$main_fixture"
check_line "summary sample_interval_s" "$out1/summary.txt" "sample_interval_s=2"
check_line "summary clk_tck" "$out1/summary.txt" "clk_tck=100"
check_line "summary uptime_source" "$out1/summary.txt" "uptime_source=proc"
check_line "summary stop_reason" "$out1/summary.txt" "stop_reason=max_samples"
check_line "summary samples" "$out1/summary.txt" "samples=4"
check_line "summary elapsed_s" "$out1/summary.txt" "elapsed_s=6.000"
check_line "summary seen_process" "$out1/summary.txt" "seen_process=1"
check_line "summary max_processes" "$out1/summary.txt" "max_processes=2"
check_line "summary peak_rss_sum_kb" "$out1/summary.txt" "peak_rss_sum_kb=3400"
check_line "summary peak_hwm_sum_kb" "$out1/summary.txt" "peak_hwm_sum_kb=4100"
check_line "summary peak_rss_process_kb" "$out1/summary.txt" "peak_rss_process_kb=2100"
check_line "summary peak_hwm_process_kb" "$out1/summary.txt" "peak_hwm_process_kb=2600"
check_line "summary threads_max_sum" "$out1/summary.txt" "threads_max_sum=6"
check_line "summary threads_max_process" "$out1/summary.txt" "threads_max_process=4"
check_line "summary fds_max_sum" "$out1/summary.txt" "fds_max_sum=10"
check_line "summary fds_max_process" "$out1/summary.txt" "fds_max_process=5"
check_line "summary process_cpu_ticks across exits/restart" "$out1/summary.txt" "process_cpu_ticks=52"
check_line "summary process_cpu_s" "$out1/summary.txt" "process_cpu_s=0.520"
check_line "summary process_cpu_pct_one_core" "$out1/summary.txt" "process_cpu_pct_one_core=8.67"
check_line "summary box_cpu_available" "$out1/summary.txt" "box_cpu_available=1"
check_line "summary box_cpus" "$out1/summary.txt" "box_cpus=2"
check_line "summary box_cpu_pct_one_core" "$out1/summary.txt" "box_cpu_pct_one_core=50.00"
check_line "summary box_cpu_pct_all_cores" "$out1/summary.txt" "box_cpu_pct_all_cores=25.00"
check_line "summary exit" "$out1/summary.txt" "exit=0"

check_line "samples row 1 exact" "$out1/samples.tsv" \
    "$(printf '1\t1000.00\t1\t10000\t9000\t2\t3000\t4000\t5\t9\t2000\t2500\t3\t5\t25\t0')"
check_line "samples row 2 exact" "$out1/samples.tsv" \
    "$(printf '2\t1002.00\t1\t10200\t9100\t2\t3400\t4100\t6\t10\t2100\t2500\t4\t5\t57\t32')"
check_line "samples row 3 exact" "$out1/samples.tsv" \
    "$(printf '3\t1004.00\t1\t10400\t9200\t2\t2100\t3900\t3\t2\t1200\t2600\t2\t2\t35\t10')"
check_line "samples row 4 exact" "$out1/samples.tsv" \
    "$(printf '4\t1006.00\t1\t10600\t9300\t2\t1900\t2000\t3\t4\t1400\t1400\t2\t3\t48\t10')"

check_eq "per-pid.tsv has 25 rows (8 proc + 17 thread)" "$(line_count "$out1/per-pid.tsv")" "25"
check_line "per-pid proc row: PID 100 baseline delta 0" "$out1/per-pid.tsv" \
    "$(printf '1\t1000.00\tproc\t100\t0\t500\ttunvless\tR\t1000\t1500\t3\t4\t15\t0')"
check_line "per-pid proc row: PID 100 delta 25" "$out1/per-pid.tsv" \
    "$(printf '2\t1002.00\tproc\t100\t0\t500\ttunvless\tR\t1300\t1600\t4\t5\t40\t25')"
check_line "per-pid proc row: surviving PID 200 delta 10" "$out1/per-pid.tsv" \
    "$(printf '3\t1004.00\tproc\t200\t0\t400\tfircd\tS\t900\t2600\t1\t0\t27\t10')"
check_line "per-pid proc row: restarted PID 200 new starttime baseline 0" "$out1/per-pid.tsv" \
    "$(printf '4\t1006.00\tproc\t200\t0\t950\tfircd\tS\t500\t600\t1\t1\t30\t0')"
check_line "per-pid thread row: new tid 103" "$out1/per-pid.tsv" \
    "$(printf '2\t1002.00\tthread\t100\t103\t500\ttunvless\tR\t0\t0\t0\t0\t0\t0')"
excluded_proc_rows=$(awk 'BEGIN { FS = "\t" } $3 == "proc" && ($4 == 300 || $4 == 400 || $4 == 450 || $4 == 701 || $4 == 702 || $4 == 703 || $4 == 704 || $4 == 705) { n++ } END { print n + 0 }' "$out1/per-pid.tsv")
check_eq "excluded/malformed PIDs absent from per-pid rows" "$excluded_proc_rows" "0"

# ---------------------------------------------------------------------------
# 2. Sampler custom selector + comm with spaces/parens
# ---------------------------------------------------------------------------
echo "# sampler custom selector and odd comm (spaces/parens)"
fix_b=$tmp/proc-b
mkdir -p "$fix_b"
write_uptime "$fix_b" 500.00
write_proc_stat "$fix_b" 2000 1500
make_proc_dir "$fix_b" 600 "odd (comm)" R 20 13 700 700 800 1 1
set_cmdline "$fix_b/600/cmdline" prog --desync
make_proc_dir "$fix_b" 601 "odd (comm)" R 99 1 701 9000 9000 1 1
set_cmdline "$fix_b/601/cmdline" prog --other
make_proc_dir "$fix_b" 602 tunvless R 88 1 702 8000 8000 1 1
set_cmdline "$fix_b/602/cmdline" tunvless --desync

out_b=$tmp/run-b
mkdir -p "$out_b"
SAMPLER_SELECTOR='odd (comm):--desync' SAMPLE_INTERVAL=1 MAX_SAMPLES=1 \
    PROC_ROOT="$fix_b" SAMPLES_FILE="$out_b/samples.tsv" SUMMARY_FILE="$out_b/summary.txt" \
    SAMPLER_CLK_TCK=100 "$harness_sh" "$script_dir/sampler.sh" \
    > "$out_b/stdout.txt" 2> "$out_b/stderr.txt"
rc_b=$?
check_eq "custom-selector sampler exits 0" "$rc_b" "0"
check_no_stderr "custom-selector sampler stderr empty" "$out_b/stderr.txt"
check_line "custom selector recorded" "$out_b/summary.txt" "selector=odd (comm):--desync"
check_line "custom selector samples=1" "$out_b/summary.txt" "samples=1"
check_line "custom selector elapsed_s=0.000" "$out_b/summary.txt" "elapsed_s=0.000"
check_line "custom selector stop_reason" "$out_b/summary.txt" "stop_reason=max_samples"
check_line "custom selector max_processes=1" "$out_b/summary.txt" "max_processes=1"
check_line "custom selector peak_rss_sum_kb=700" "$out_b/summary.txt" "peak_rss_sum_kb=700"
check_line "custom selector peak_hwm_sum_kb=800" "$out_b/summary.txt" "peak_hwm_sum_kb=800"
check_line "custom selector seen_process=1" "$out_b/summary.txt" "seen_process=1"
check_line "custom selector zero-sample CPU" "$out_b/summary.txt" "process_cpu_ticks=0"
check_line "custom selector box_cpu_available=1" "$out_b/summary.txt" "box_cpu_available=1"
check_line "custom selector box_cpu_pct_one_core=0.00" "$out_b/summary.txt" "box_cpu_pct_one_core=0.00"
check_line "custom selector samples row" "$out_b/samples.tsv" \
    "$(printf '1\t500.00\t1\t2000\t1500\t1\t700\t800\t1\t1\t700\t800\t1\t1\t33\t0')"

# ---------------------------------------------------------------------------
# 3. Sampler SIGTERM stop, missing /proc/stat -> NA box CPU, temp cleanup, stdout summary
# ---------------------------------------------------------------------------
echo "# sampler SIGTERM stop, missing stat, temp cleanup"
fix_c=$tmp/proc-c
mkdir -p "$fix_c"
write_uptime "$fix_c" 1234.00
make_proc_dir "$fix_c" 800 fircd S 5 5 800 111 222 1 1
set_cmdline "$fix_c/800/cmdline" fircd
tmp_c=$tmp/tmpdir-c
mkdir -p "$tmp_c"
out_c=$tmp/run-c
mkdir -p "$out_c"
TMPDIR="$tmp_c" PROC_ROOT="$fix_c" SAMPLE_INTERVAL=1 SAMPLES_FILE="$out_c/samples.tsv" \
    SUMMARY_FILE="$out_c/summary.txt" "$harness_sh" "$script_dir/sampler.sh" \
    > "$out_c/stdout.txt" 2> "$out_c/stderr.txt" &
sc_pid=$!
bg_pids="$sc_pid"
wait_lines "$out_c/samples.tsv" 1 12 || true
kill "$sc_pid" 2>/dev/null || true
wait_job "$sc_pid" 12
bg_pids=
rc_c=$job_rc
check_eq "SIGTERM sampler exits 0" "$rc_c" "0"
check_no_stderr "SIGTERM sampler stderr empty" "$out_c/stderr.txt"
check_line "SIGTERM summary stop_reason=signal" "$out_c/summary.txt" "stop_reason=signal"
check_line "SIGTERM summary exit=0" "$out_c/summary.txt" "exit=0"
check_re "SIGTERM summary samples >= 1" "$out_c/summary.txt" '^samples=[1-9][0-9]*$'
check_line "missing stat: box_cpu_available=0" "$out_c/summary.txt" "box_cpu_available=0"
check_line "missing stat: box_cpus=NA" "$out_c/summary.txt" "box_cpus=NA"
check_line "missing stat: box_cpu_pct_one_core=NA" "$out_c/summary.txt" "box_cpu_pct_one_core=NA"
check_line "missing stat: box_cpu_pct_all_cores=NA" "$out_c/summary.txt" "box_cpu_pct_all_cores=NA"
check_line "missing stat: fircd RSS observed" "$out_c/summary.txt" "peak_rss_sum_kb=111"
check_line "missing stat: fircd HWM observed" "$out_c/summary.txt" "peak_hwm_sum_kb=222"
check_line "stdout summary matches SUMMARY_FILE" "$out_c/stdout.txt" "box_cpu_pct_one_core=NA"
check_dir_empty "sampler temp dir cleaned up" "$tmp_c"

# ---------------------------------------------------------------------------
# 4. Sampler DURATION bound
# ---------------------------------------------------------------------------
echo "# sampler DURATION bound"
fix_d=$tmp/proc-d
mkdir -p "$fix_d"
write_uptime "$fix_d" 2000.00
write_proc_stat "$fix_d" 4000 3000
make_proc_dir "$fix_d" 900 fircd S 5 5 900 123 234 1 1
set_cmdline "$fix_d/900/cmdline" fircd
out_d=$tmp/run-d
mkdir -p "$out_d"
PROC_ROOT="$fix_d" SAMPLE_INTERVAL=1 DURATION=1 SAMPLES_FILE="$out_d/samples.tsv" \
    SUMMARY_FILE="$out_d/summary.txt" "$harness_sh" "$script_dir/sampler.sh" \
    > "$out_d/stdout.txt" 2> "$out_d/stderr.txt" &
sd_pid=$!
bg_pids="$sd_pid"
wait_lines "$out_d/samples.tsv" 1 12 || true
write_uptime "$fix_d" 2005.00
wait_job "$sd_pid" 12
bg_pids=
rc_d=$job_rc
check_eq "DURATION sampler exits 0" "$rc_d" "0"
check_no_stderr "DURATION sampler stderr empty" "$out_d/stderr.txt"
check_line "DURATION summary stop_reason=duration" "$out_d/summary.txt" "stop_reason=duration"
check_line "DURATION summary elapsed_s=5.000" "$out_d/summary.txt" "elapsed_s=5.000"
check_re "DURATION summary samples >= 2" "$out_d/summary.txt" '^samples=[2-9][0-9]*$'
check_line "DURATION summary exit=0" "$out_d/summary.txt" "exit=0"

# ---------------------------------------------------------------------------
# 5. Manifest tests
# ---------------------------------------------------------------------------
echo "# manifest.sh provenance output"
mfix=$tmp/proc-manifest
mkdir -p "$mfix"
printf 'model name\t: Fake ARM Cortex-A73\nprocessor\t: 0\nBogoMIPS\t: 100.00\nFeatures\t: fp asimd\n' > "$mfix/cpuinfo"
printf 'MemTotal:        2048000 kB\nMemFree:          100 kB\n' > "$mfix/meminfo"

pr0_stub=$tmp/pr0-stub.sh
cat > "$pr0_stub" <<'STUB'
#!/bin/sh
# Selftest stub for PR-0 desync_resources.sh; not a copy of the PR-0 script.
label=$1
shift
printf 'stub_label=%s\n' "$label"
printf 'stub_arg_count=%s\n' "$#"
i=0
for a in "$@"; do
    printf 'stub_arg.%s=%s\n' "$i" "$a"
    i=$((i + 1))
done
"$@"
rc=$?
printf 'stub_command_exit=%s\n' "$rc"
exit "$rc"
STUB
chmod +x "$pr0_stub"
fake_bin=$tmp/fake-tunvless
printf '#!/bin/sh\nexit 0\n' > "$fake_bin"
chmod +x "$fake_bin"
fake_cfg=$tmp/fircd.conf
printf 'fake-config=1\n' > "$fake_cfg"
miss_bin=$tmp/missing-bin
missing_cfg=$tmp/missing.conf

mout=$tmp/manifest-out
DEVICE_LABEL='' PR0_DESYNC_RESOURCES="$pr0_stub" \
    CONFIG_PATHS="$fake_cfg $missing_cfg" \
    SAMPLER_SELECTOR='tunvless:--desync,fircd:' SAMPLE_INTERVAL=2 PROC_ROOT="$mfix" \
    "$harness_sh" "$script_dir/manifest.sh" "$mout" "$fake_bin" "$miss_bin" sh \
    > "$tmp/manifest.stdout.txt" 2> "$tmp/manifest.stderr.txt"
rc_m=$?
check_eq "manifest.sh exits 0" "$rc_m" "0"
check_no_stderr "manifest.sh stderr empty" "$tmp/manifest.stderr.txt"
check_file "manifest.txt written" "$mout/manifest.txt"
mfile=$mout/manifest.txt
check_re "manifest UTC date" "$mfile" '^date_utc=[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z$'
check_re "manifest hostname" "$mfile" '^hostname=.+'
check_re "manifest uname_a" "$mfile" '^uname_a=.+'
check_re "manifest uname_m/arch" "$mfile" '^arch=.+'
check_re "manifest endianness" "$mfile" '^endianness=(little|big|unknown)$'
check_re "manifest kernel" "$mfile" '^kernel=.+'
check_re "manifest git head or unavailable" "$mfile" '^git=([0-9a-f]{40}|unavailable)$'
check_line "manifest proc_root" "$mfile" "proc_root=$mfix"
check_line "manifest mem_total_kb parsed" "$mfile" "mem_total_kb=2048000"
check_contains "manifest cpuinfo model line" "$mfile" "Fake ARM Cortex-A73"
check_contains "manifest cpuinfo features line" "$mfile" "fp asimd"
check_re "manifest script hash sampler" "$mfile" '^script=sampler\.sh hash=(sha256:[0-9a-f]+|cksum:[0-9]+_[0-9]+)$'
check_re "manifest script hash manifest" "$mfile" '^script=manifest\.sh hash=(sha256:[0-9a-f]+|cksum:[0-9]+_[0-9]+)$'
check_re "manifest script hash run_scenario" "$mfile" '^script=run_scenario\.sh hash=(sha256:[0-9a-f]+|cksum:[0-9]+_[0-9]+)$'
check_re "manifest script hash selftest" "$mfile" '^script=selftest\.sh hash=(sha256:[0-9a-f]+|cksum:[0-9]+_[0-9]+)$'
check_line "manifest PR0 path" "$mfile" "PR0_DESYNC_RESOURCES=$pr0_stub"
check_re "manifest PR0 hash" "$mfile" '^PR0_DESYNC_RESOURCES_SHA256=(sha256:[0-9a-f]+|cksum:[0-9]+_[0-9]+)$'
check_line "manifest SAMPLER_SELECTOR" "$mfile" "SAMPLER_SELECTOR=tunvless:--desync,fircd:"
check_line "manifest selector source" "$mfile" "SAMPLER_SELECTOR_SOURCE=SAMPLER_SELECTOR"
check_line "manifest SAMPLE_INTERVAL" "$mfile" "SAMPLE_INTERVAL=2"
check_line "manifest CONFIG_PATHS" "$mfile" "CONFIG_PATHS=$fake_cfg $missing_cfg"
check_re "manifest config hash" "$mfile" "^config=$fake_cfg hash=(sha256:[0-9a-f]+|cksum:[0-9]+_[0-9]+)\$"
check_line "manifest missing config recorded" "$mfile" "config=$missing_cfg hash=missing"
check_re "manifest binary hash" "$mfile" "^binary=$fake_bin path=$fake_bin hash=(sha256:[0-9a-f]+|cksum:[0-9]+_[0-9]+)\$"
check_line "manifest missing binary recorded" "$mfile" "binary=$miss_bin path=$miss_bin hash=missing"
check_re "manifest PATH binary lookup" "$mfile" '^binary=sh path=/.* hash=(sha256:[0-9a-f]+|cksum:[0-9]+_[0-9]+)$'
check_line "manifest DEVICE_LABEL unset" "$mfile" "DEVICE_LABEL=unset"
check_line "manifest target_device_acceptance=false" "$mfile" "target_device_acceptance=false"

mout2=$tmp/manifest-out2
DEVICE_LABEL='NC-1812-selftest' PR0_DESYNC_RESOURCES='' CONFIG_PATHS='' \
    SAMPLER_SELECTOR='' PROCESS_SELECTORS='fircd:' SAMPLE_INTERVAL='' \
    PROC_ROOT="$mfix" "$harness_sh" "$script_dir/manifest.sh" "$mout2" \
    > "$tmp/manifest2.stdout.txt" 2> "$tmp/manifest2.stderr.txt"
rc_m2=$?
check_eq "manifest.sh (label set, no binaries) exits 0" "$rc_m2" "0"
check_no_stderr "manifest.sh (label set) stderr empty" "$tmp/manifest2.stderr.txt"
check_line "manifest label recorded" "$mout2/manifest.txt" "DEVICE_LABEL=NC-1812-selftest"
check_line "manifest label run does not infer acceptance" "$mout2/manifest.txt" "target_device_acceptance=not_inferred"
check_absent_line "manifest never claims target_device_acceptance=true" "$mout2/manifest.txt" "target_device_acceptance=true"
check_line "manifest PROCESS_SELECTORS alias" "$mout2/manifest.txt" "SAMPLER_SELECTOR=fircd:"
check_line "manifest alias source" "$mout2/manifest.txt" "SAMPLER_SELECTOR_SOURCE=PROCESS_SELECTORS"
check_line "manifest default SAMPLE_INTERVAL" "$mout2/manifest.txt" "SAMPLE_INTERVAL=1"
check_line "manifest PR0 unset" "$mout2/manifest.txt" "PR0_DESYNC_RESOURCES=unset"
check_line "manifest PR0 hash unset" "$mout2/manifest.txt" "PR0_DESYNC_RESOURCES_SHA256=unset"
check_line "manifest binaries=none" "$mout2/manifest.txt" "binaries=none"

mout3=$tmp/manifest-out3
PROC_ROOT="$tmp/no-such-proc" PR0_DESYNC_RESOURCES='' CONFIG_PATHS='' \
    "$harness_sh" "$script_dir/manifest.sh" "$mout3" \
    > "$tmp/manifest3.stdout.txt" 2> "$tmp/manifest3.stderr.txt"
rc_m3=$?
check_eq "manifest.sh tolerates missing PROC_ROOT" "$rc_m3" "0"
check_line "manifest missing cpuinfo recorded" "$mout3/manifest.txt" "cpuinfo=unavailable"
check_line "manifest missing meminfo recorded" "$mout3/manifest.txt" "mem_total_kb=unavailable"

# ---------------------------------------------------------------------------
# 6. run_scenario.sh direct mode, COUNTERS_CMD hook, PR-0 stub mode, failure paths
# ---------------------------------------------------------------------------
echo "# run_scenario.sh direct mode, counters hook, PR-0 stub, failure paths"
scfix=$tmp/proc-scenario
mkdir -p "$scfix"
write_uptime "$scfix" 3000.00
write_proc_stat "$scfix" 6000 5000
make_proc_dir "$scfix" 210 fircd S 4 6 100 400 500 2 4
set_cmdline "$scfix/210/cmdline" /usr/sbin/fircd
make_proc_dir "$scfix" 211 tunvless R 9 1 200 600 700 3 5
set_cmdline "$scfix/211/cmdline" tunvless --desync --desync-policy /tmp/p.policy

art_root=$tmp/artifacts
countlog=$tmp/counter-hits.log
sc_out=$tmp/scenario1.stdout.txt
counters_hook="printf 'counter-hit\\n' >> '$countlog'; echo counters-output"
PROC_ROOT="$scfix" SAMPLE_INTERVAL=1 ARTIFACT_ROOT="$art_root" \
    COUNTERS_CMD="$counters_hook" MANIFEST_BINARIES="$fake_bin" \
    "$harness_sh" "$script_dir/run_scenario.sh" selftest-direct -- \
    sh -c 'echo scenario-stdout; echo scenario-stderr >&2; exit 7' \
    > "$sc_out" 2> "$tmp/scenario1.stderr.txt"
rc_dir=$?
check_eq "direct scenario returns command exit code 7" "$rc_dir" "7"
check_no_stderr "direct scenario stderr empty" "$tmp/scenario1.stderr.txt"
adir1=$(awk -F= '/^artifact_dir=/ { sub(/^artifact_dir=/, ""); print; exit }' "$sc_out")
check_eq "direct scenario prints one artifact_dir line" "$(grep -c '^artifact_dir=' "$sc_out")" "1"
if [ -n "$adir1" ] && [ -d "$adir1" ]; then
    ok "direct artifact dir exists"
else
    bad "direct artifact dir exists" "artifact_dir=[$adir1]"
fi
check_re "direct artifact dir basename timestamp-label" "$sc_out" "^artifact_dir=.*/[0-9]{8}T[0-9]{6}Z-selftest-direct\$"
check_file "direct manifest.txt" "$adir1/manifest.txt"
check_file "direct scenario.txt" "$adir1/scenario.txt"
check_line "direct manifest target_device_acceptance=false" "$adir1/manifest.txt" "target_device_acceptance=false"
check_contains "direct manifest binary entry from MANIFEST_BINARIES" "$adir1/manifest.txt" "binary=$fake_bin path=$fake_bin hash="
check_line "direct scenario.txt label" "$adir1/scenario.txt" "label=selftest-direct"
check_line "direct scenario.txt mode" "$adir1/scenario.txt" "mode=direct"
check_contains "direct scenario.txt command" "$adir1/scenario.txt" "command=sh -c"
check_line "direct command.log stdout" "$adir1/command.log" "scenario-stdout"
check_line "direct command.log stderr" "$adir1/command.log" "scenario-stderr"
check_file "direct exit.txt" "$adir1/exit.txt"
check_line "direct exit.txt mode" "$adir1/exit.txt" "mode=direct"
check_line "direct exit.txt label" "$adir1/exit.txt" "label=selftest-direct"
check_line "direct exit.txt command_exit" "$adir1/exit.txt" "command_exit=7"
check_line "direct exit.txt pr0_resources_exit unset" "$adir1/exit.txt" "pr0_resources_exit=unset"
check_line "direct exit.txt sampler_exit=0" "$adir1/exit.txt" "sampler_exit=0"
check_line "direct exit.txt signal=none" "$adir1/exit.txt" "signal=none"
check_line "direct exit.txt interrupted=0" "$adir1/exit.txt" "interrupted=0"
check_line "direct exit.txt exit=7" "$adir1/exit.txt" "exit=7"
check_nonempty_file "direct samples.tsv non-empty" "$adir1/samples.tsv"
check_nonempty_file "direct per-pid.tsv non-empty" "$adir1/per-pid.tsv"
check_nonempty_file "direct summary.txt non-empty" "$adir1/summary.txt"
check_file "direct sampler.log" "$adir1/sampler.log"
check_line "direct sampler.exit exit=0" "$adir1/sampler.exit" "exit=0"
check_line "direct summary exit=0" "$adir1/summary.txt" "exit=0"
check_line "direct summary seen_process=1" "$adir1/summary.txt" "seen_process=1"
check_line "direct summary peak_rss_sum_kb=1000" "$adir1/summary.txt" "peak_rss_sum_kb=1000"
check_line "direct summary peak_hwm_sum_kb=1200" "$adir1/summary.txt" "peak_hwm_sum_kb=1200"
check_line "direct summary threads_max_sum=5" "$adir1/summary.txt" "threads_max_sum=5"
check_line "direct summary fds_max_sum=9" "$adir1/summary.txt" "fds_max_sum=9"
check_line "direct summary box_cpu_available=1" "$adir1/summary.txt" "box_cpu_available=1"
check_line "direct summary box_cpu_pct_one_core=0.00" "$adir1/summary.txt" "box_cpu_pct_one_core=0.00"
check_absent "direct pr0-resources.txt absent" "$adir1/pr0-resources.txt"
check_line "direct counters-before.txt ran hook" "$adir1/counters-before.txt" "counters-output"
check_line "direct counters-before.exit 0" "$adir1/counters-before.exit" "exit=0"
check_line "direct counters-after.txt ran hook" "$adir1/counters-after.txt" "counters-output"
check_line "direct counters-after.exit 0" "$adir1/counters-after.exit" "exit=0"
check_eq "COUNTERS_CMD ran twice (before + after)" "$(line_count "$countlog")" "2"

# PR-0 stub mode (label with a space also checks artifact-dir sanitization).
sc2_out=$tmp/scenario2.stdout.txt
PR0_DESYNC_RESOURCES="$pr0_stub" PROC_ROOT="$scfix" SAMPLE_INTERVAL=1 \
    ARTIFACT_ROOT="$art_root" \
    "$harness_sh" "$script_dir/run_scenario.sh" 'selftest pr0' -- \
    sh -c 'echo from-stub-command; exit 3' \
    > "$sc2_out" 2> "$tmp/scenario2.stderr.txt"
rc_pr0=$?
check_eq "PR-0 stub scenario returns command exit code 3" "$rc_pr0" "3"
check_no_stderr "PR-0 stub scenario stderr empty" "$tmp/scenario2.stderr.txt"
adir2=$(awk -F= '/^artifact_dir=/ { sub(/^artifact_dir=/, ""); print; exit }' "$sc2_out")
check_re "PR-0 artifact dir sanitizes label space" "$sc2_out" "^artifact_dir=.*/[0-9]{8}T[0-9]{6}Z-selftest_pr0\$"
if [ -n "$adir2" ] && [ -d "$adir2" ]; then
    ok "PR-0 artifact dir exists"
else
    bad "PR-0 artifact dir exists" "artifact_dir=[$adir2]"
fi
check_file "PR-0 manifest.txt" "$adir2/manifest.txt"
check_line "PR-0 manifest records path" "$adir2/manifest.txt" "PR0_DESYNC_RESOURCES=$pr0_stub"
check_re "PR-0 manifest records hash" "$adir2/manifest.txt" '^PR0_DESYNC_RESOURCES_SHA256=(sha256:[0-9a-f]+|cksum:[0-9]+_[0-9]+)$'
check_file "PR-0 pr0-resources.txt" "$adir2/pr0-resources.txt"
check_file "PR-0 pr0-resources.stderr" "$adir2/pr0-resources.stderr"
check_line "PR-0 stub got label" "$adir2/pr0-resources.txt" "stub_label=selftest pr0"
check_line "PR-0 stub got 3 command args" "$adir2/pr0-resources.txt" "stub_arg_count=3"
check_line "PR-0 stub arg 0" "$adir2/pr0-resources.txt" "stub_arg.0=sh"
check_line "PR-0 stub arg 1" "$adir2/pr0-resources.txt" "stub_arg.1=-c"
check_line "PR-0 stub arg 2" "$adir2/pr0-resources.txt" "stub_arg.2=echo from-stub-command; exit 3"
check_line "PR-0 stub ran wrapped command" "$adir2/pr0-resources.txt" "from-stub-command"
check_line "PR-0 stub exit marker" "$adir2/pr0-resources.txt" "stub_command_exit=3"
check_absent "PR-0 mode creates no command.log" "$adir2/command.log"
check_file "PR-0 exit.txt" "$adir2/exit.txt"
check_line "PR-0 exit.txt mode" "$adir2/exit.txt" "mode=pr0-resources"
check_line "PR-0 exit.txt label" "$adir2/exit.txt" "label=selftest pr0"
check_line "PR-0 exit.txt command_exit" "$adir2/exit.txt" "command_exit=3"
check_line "PR-0 exit.txt pr0_resources_exit" "$adir2/exit.txt" "pr0_resources_exit=3"
check_line "PR-0 exit.txt sampler_exit=0" "$adir2/exit.txt" "sampler_exit=0"
check_line "PR-0 exit.txt signal=none" "$adir2/exit.txt" "signal=none"
check_line "PR-0 exit.txt interrupted=0" "$adir2/exit.txt" "interrupted=0"
check_line "PR-0 exit.txt exit=3" "$adir2/exit.txt" "exit=3"
check_nonempty_file "PR-0 samples.tsv non-empty" "$adir2/samples.tsv"
check_line "PR-0 summary peak_rss_sum_kb=1000" "$adir2/summary.txt" "peak_rss_sum_kb=1000"
check_line "PR-0 summary exit=0" "$adir2/summary.txt" "exit=0"
check_absent "PR-0 mode without COUNTERS_CMD has no counters-before" "$adir2/counters-before.txt"

# Usage / config errors.
"$harness_sh" "$script_dir/run_scenario.sh" badlabel cmd >/dev/null 2>&1
check_eq "run_scenario missing separator exits 2" "$?" "2"
PR0_DESYNC_RESOURCES="$tmp/no-such-pr0" ARTIFACT_ROOT="$art_root" \
    "$harness_sh" "$script_dir/run_scenario.sh" bad-pr0 -- true >/dev/null 2>&1
check_eq "run_scenario non-executable PR0 path exits 2" "$?" "2"
SAMPLE_INTERVAL=0 ARTIFACT_ROOT="$art_root" \
    "$harness_sh" "$script_dir/run_scenario.sh" bad-interval -- true >/dev/null 2>&1
check_eq "run_scenario invalid SAMPLE_INTERVAL exits 2" "$?" "2"

# Sampler failure before first sample -> harness code 125, command not run.
sc3_out=$tmp/scenario3.stdout.txt
PROC_ROOT="$tmp/no-such-proc" SAMPLE_INTERVAL=1 ARTIFACT_ROOT="$art_root" \
    "$harness_sh" "$script_dir/run_scenario.sh" selftest-sampler-fail -- \
    sh -c 'echo should-not-run' > "$sc3_out" 2> "$tmp/scenario3.stderr.txt"
rc_sf=$?
check_eq "sampler start failure returns 125" "$rc_sf" "125"
adir3=$(awk -F= '/^artifact_dir=/ { sub(/^artifact_dir=/, ""); print; exit }' "$sc3_out")
check_file "sampler-fail exit.txt" "$adir3/exit.txt"
check_line "sampler-fail exit.txt exit=125" "$adir3/exit.txt" "exit=125"
check_line "sampler-fail exit.txt sampler_exit=2" "$adir3/exit.txt" "sampler_exit=2"
check_line "sampler-fail exit.txt command_exit unset" "$adir3/exit.txt" "command_exit=unset"
check_absent "sampler-fail command not run (no command.log)" "$adir3/command.log"

# ---------------------------------------------------------------------------
printf '\nselftest: PASS=%d FAIL=%d\n' "$pass" "$fail"
if [ "$fail" -ne 0 ]; then
    exit 1
fi
exit 0
