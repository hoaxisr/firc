#!/bin/sh
printf '%s\n' "$*" >> "${FAKE_IPERF_ARGV:-/dev/null}"
echo "$$" >> "${FAKE_IPERF_PIDS:-/dev/null}"
rev=0
port=
prev=
for a in "$@"; do
    [ "$a" = -R ] && rev=1
    [ "$prev" = -p ] && port=$a
    prev=$a
done
bps=184200000
[ "$rev" = 1 ] && bps=218400000
mode=${FAKE_IPERF_MODE:-ok}
pad=
[ "$mode" = long ] && mode=ok && pad=$(printf '%50000s' '')
[ "$rev" = 0 ] && [ -n "${FAKE_IPERF_UP:-}" ] && mode=$FAKE_IPERF_UP
case " ${FAKE_IPERF_BUSY:-} " in *" $port "*) mode=busy ;; esac
case "$mode" in
ok)
    echo 'iperf3: a warning on stderr' >&2
    printf '{\n\t"start":\t{"test_start": {"protocol": "TCP", "num_streams": 1, "reverse": %d}},\n' "$rev"
    printf '%s' "$pad"
    printf '\t"end":\t{"sum_sent": {"bytes": 1, "bits_per_second": 999000000},\n'
    printf '\t\t"sum_received": {"seconds": 10.0, "bytes": 273000000, "bits_per_second": %s}}\n}\n' "$bps" ;;
garbage) printf '%s\n' "$0: unrecognized option '--bind-dev'" 'Usage: iperf3 [-s|-c host] [options]' >&2; exit 1 ;;
busy) printf '{"start": {}, "end": {}, "error": "the server is busy running a test. try again later"}\n'; exit 1 ;;
hang) exec sleep 3600 ;;
chatty) exec yes nothing ;;
esac
