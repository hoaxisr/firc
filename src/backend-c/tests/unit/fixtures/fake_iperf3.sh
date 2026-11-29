#!/bin/sh
# iperf3 -J: argv and pid appended, then FAKE_IPERF_MODE (FAKE_IPERF_UP instead for an upload, when set).
printf '%s\n' "$*" >> "${FAKE_IPERF_ARGV:-/dev/null}"
echo "$$" >> "${FAKE_IPERF_PIDS:-/dev/null}"
rev=0
for a in "$@"; do [ "$a" = -R ] && rev=1; done
mode=${FAKE_IPERF_MODE:-ok}
[ "$rev" = 0 ] && [ -n "${FAKE_IPERF_UP:-}" ] && mode=$FAKE_IPERF_UP
bps=184200000
[ "$rev" = 1 ] && bps=218400000
case "$mode" in
ok)
    echo 'iperf3: a warning on stderr' >&2
    printf '{\n\t"start":\t{"test_start": {"protocol": "TCP", "num_streams": 1, "reverse": %d}},\n' "$rev"
    printf '\t"end":\t{"sum_sent": {"bytes": 1, "bits_per_second": 999000000},\n'
    printf '\t\t"sum_received": {"seconds": 10.0, "bytes": 273000000, "bits_per_second": %s}}\n}\n' "$bps" ;;
busy) printf '{\n\t"start":\t{},\n\t"end":\t{},\n\t"error":\t"the server is busy running a test. try again later"\n}\n'
    exit 1 ;;
garbage) echo 'iperf3: unrecognized option --bind-dev' >&2; exit 1 ;;
hang) exec sleep 3600 ;;
esac
