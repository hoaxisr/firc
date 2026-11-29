#!/bin/sh
# tunvless --control for the speed test: argv, pid and the links on stdin recorded, then FAKE_TV_MODE.
printf '%s\n' "$@" > "${FAKE_TV_ARGV:-/dev/null}"
echo "$$" > "${FAKE_TV_PID:-/dev/null}"
: > "${FAKE_TV_STDIN:-/dev/null}"
while IFS= read -r l; do
    [ -z "$l" ] && break
    printf '%s\n' "$l" >> "${FAKE_TV_STDIN:-/dev/null}"
done
UP='{"type":"ready","dev":"fircspeed0","tcpPort":0}
{"type":"active","nodes":["A"],"index":[0],"v6":[false]}'
case "${FAKE_TV_MODE:-ok}" in
ok) printf '%s\n' "$UP" ;;
stubborn) printf '%s\n' "$UP"; trap '' TERM ;;
down) printf '%s\n' '{"type":"ready","dev":"fircspeed0","tcpPort":0}' \
    '{"type":"node_down","node":"A","index":0,"why":"connection refused"}' ;;
exit) echo 'tunvless[error]: a.example.invalid does not resolve' >&2; exit 1 ;;
die) printf '%s\n' "$UP"; sleep "${FAKE_TV_LIFE:-0.3}"; exit 1 ;;
esac
exec sleep 3600
