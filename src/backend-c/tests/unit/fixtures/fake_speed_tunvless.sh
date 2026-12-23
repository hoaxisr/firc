#!/bin/sh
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
later) printf '%s\n' "$UP"; sleep 0.3
    printf '%s\n' '{"type":"node_down","node":"A","index":0,"why":"connection reset"}' ;;
die) printf '%s\n' "$UP"; echo 'tunvless[warn]: no IPv6 route' >&2; sleep 0.3; exit 1 ;;
chatty) printf '%s\n' "$UP"; exec yes nothing ;;
dielast) printf '%s\n' "$UP"; sleep 0.3
    awk 'BEGIN { for (i = 0; i < 900; i++) print "a line of fifty bytes that means nothing to anyone" }'
    echo 'tunvless[error]: out of memory' >&2; exit 1 ;;
deaf) printf '%s\n' "$UP"; exec > /dev/null 2>&1 ;;
esac
exec sleep 3600
