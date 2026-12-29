#!/bin/sh
printf '%s\n' "$@" > "${FAKE_ARGV_OUT:-/dev/null}"
if [ -n "${FAKE_STARTS_OUT:-}" ]; then
    exec 9>> "$FAKE_STARTS_OUT"
    flock 9
    printf '%s %s\n' "$3" "$$" >&9
    exec 9>&-
fi
[ -n "${FAKE_PID_DIR:-}" ] && printf '%s\n' "$$" > "$FAKE_PID_DIR/$3.pid"
[ "$3" = "${FAKE_STUBBORN_DEV:-}" ] && trap '' TERM
[ "$1" = "--probe" ] && [ "${FAKE_MODE:-ok}" = ok ] && FAKE_MODE=probe
case "${FAKE_MODE:-ok}" in
noread) exec sleep 3600 ;;
probenone) exit 0 ;;
chatty) exec yes nothing ;;
probelast)
    awk 'BEGIN { for (i = 0; i < 900; i++) print "a line of fifty bytes that means nothing to anyone" }'
    printf '0\tA\tok\thandshake 10 ms, first byte 20 ms\n'
    exit 0 ;;
closein) exec sleep 3600 <&- ;;
stubborn) trap '' TERM; exec sleep 3600 ;;
fds) ls -l /proc/self/fd > "${FAKE_FDS_OUT:-/dev/null}"; exec sleep 3600 ;;
probe | probeslow)
    i=0
    while IFS= read -r l; do
        [ -z "$l" ] && break
        printf '%s\n' "$l" >> "${FAKE_STDIN_OUT:-/dev/null}"
        n=${l##*#}
        case "$l" in
        *fail*) printf '%d\t%s\tfailed\ttcp_refused\t\tconnection refused\n' "$i" "$n" ;;
        *url403*) printf '%d\t%s\tfailed\tcheck_url\t403\tthe check URL answered 403, not 204\n' "$i" "$n" ;;
        *badcode*) printf '%d\t%s\tfailed\tTls\t\tx\n' "$i" "$n" ;;
        *short*) printf '%d\t%s\tfailed\tonly a why\n' "$i" "$n" ;;
        *) printf '%d\t%s\tok\thandshake %d ms, first byte %d ms\n' "$i" "$n" $((10 + i)) $((20 + i)) ;;
        esac
        [ "$FAKE_MODE" = probeslow ] && [ "$i" = 0 ] && exec sleep 3600
        i=$((i + 1))
    done
    exit 0 ;;
esac
nl='
'
SEEN=$nl
NEXT=0
desync=
for a in "$@"; do [ "$a" = --desync ] && desync=1; done
begin() { lines=0; refused=0; count=0; CMD=$nl; }
refuse() {
    [ -n "${FAKE_REFUSE:-}" ] || return 1
    case "$1" in *"$FAKE_REFUSE"*) ;; *) return 1 ;; esac
    refused=$((refused + 1))
    [ "$refused" -le 4096 ] || return 0
    printf '{"type":"refused","line":%d,"code":"unusable","why":"fake"}\n' "${FAKE_REFUSE_AT:-$lines}"
}
number() {
    case "$SEEN" in *"$nl$1$nl"*) return ;; esac
    SEEN=$SEEN$1$nl
    NEXT=$((NEXT + 1))
}
node_line() {
    lines=$((lines + 1))
    [ "$lines" != "${FAKE_REFUSE_SILENT_LINE:-0}" ] || { refused=$((refused + 1)); return; }
    refuse "$1" && return
    number "$1"
    case "$CMD" in *"$nl$1$nl"*) return ;; esac
    CMD=$CMD$1$nl
    count=$((count + 1))
}
inbound_line() {
    lines=$((lines + 1))
    refuse "$1" && return
    count=$((count + 1))
    link=${1#* * * }
    case "$link" in - | '*') ;; *) number "$link" ;; esac
}
ack() { printf '{"type":"%s","lines":%d,"count":%d,"refused":%d,"next":%d}\n' "$1" "${FAKE_ACK_LINES:-$lines}" "$count" "$refused" "${FAKE_ACK_NEXT:-$NEXT}"; }
IN=${FAKE_STDIN_OUT:-/dev/null}
[ -n "${FAKE_STDIN_DIR:-}" ] && IN=$FAKE_STDIN_DIR/$3
[ -n "${FAKE_STDIN_APPEND:-}" ] || : > "$IN"
begin
while IFS= read -r l; do
    printf '%s\n' "$l" >> "$IN"
    [ -z "$l" ] && break
    [ -n "$desync" ] || node_line "$l"
done
[ -n "$desync" ] || ack nodes
answer() {
    first=1
    ib=0
    while IFS= read -r l; do
        case "$l" in 'epoch '* | clear | order | net | 'fallback '*) printf '%s\n' "$l" >> "$IN"; continue ;; esac
        case "$l" in
        'list '* | 'forget '* | 'flows '*)
            printf '%s\n' "$l" >> "$IN"
            r=${l#* }
            r=${r%% *}
            eval "ev=\${FAKE_ASK_$r:-}"
            while IFS= read -r x; do
                case "$x" in
                die) exit 1 ;;
                'rows '*) awk -v r="$r" -v c="${x#rows }" 'BEGIN { for (i = 0; i < c; i++)
                    printf "{\"type\":\"dsyrow\",\"req\":%d,\"key\":\"n%d.a-usual-length.example\",\"id\":\"golden:7\",\"wins\":%d,\"losses\":1,\"at\":1700000000,\"seen\":1700000600,\"via\":\"desync\"}\n", r, i, i }' ;;
                'flows '*) awk -v r="$r" -v a="${x#flows }" 'BEGIN { split(a, p, " "); for (i = 0; i < p[1]; i++)
                    printf "flow %d tcp 192.168.1.10 %d 198.18.0.5 443 node %d\n", r, 1000 + i, p[2] }' ;;
                ?*) printf '%s\n' "$x" ;;
                esac
            done <<EOF
$ev
EOF
            continue ;;
        'svc '*)
            printf '%s\n' "$l" >> "$IN"
            while IFS= read -r x; do
                printf '%s\n' "$x" >> "$IN"
                [ -z "$x" ] && break
            done
            continue ;;
        esac
        case "$l" in nodes | map | mapall | close | inbounds | wake | first | pins | pinall) ;; *) continue ;; esac
        printf '%s\n' "$l" >> "$IN"
        n=0
        begin
        while IFS= read -r x; do
            printf '%s\n' "$x" >> "$IN"
            [ -z "$x" ] && break
            n=$((n + 1))
            case "$l" in nodes) node_line "$x" ;; inbounds) inbound_line "$x" ;; esac
        done
        if [ "$l" = first ] && [ -n "${FAKE_FIRST_EVENTS:-}" ]; then
            printf '%s\n' "$FAKE_FIRST_EVENTS"
            FAKE_FIRST_EVENTS=
        fi
        case "$l" in wake | first) continue ;; esac
        case "${FAKE_NOACK:-}" in '') noack= ;; inbounds) noack=; [ "$l" != inbounds ] || noack=1 ;; *) noack=1 ;; esac
        if [ -z "$noack" ]; then
            case "$l" in
            nodes) ack nodes ;;
            inbounds) ack inbounds ;;
            close) printf '{"type":"close","count":%d}\n' "${FAKE_CLOSED:-$n}" ;;
            pins | pinall) printf '{"type":"pins","count":%d}\n' "${FAKE_PINCOUNT:-$n}" ;;
            *) printf '{"type":"map","count":%d}\n' "${FAKE_MAPCOUNT:-$n}" ;;
            esac
        fi
        [ "$l" != inbounds ] || ib=$((ib + 1))
        if [ "$ib" -ge 2 ] && [ "$l" = inbounds ] && [ -n "${FAKE_IB_AGAIN:-}" ]; then
            printf '%s\n' "$FAKE_IB_AGAIN"
        elif [ -n "${FAKE_AFTER:-}" ]; then
            printf '%s\n' "$FAKE_AFTER"
        fi
        [ -z "$first" ] || [ -z "${FAKE_MISS:-}" ] || printf '%s\n' "$FAKE_MISS"
        first=
    done
    exec sleep 3600
}
case "${FAKE_MODE:-ok}" in
ok) printf '{"type":"ready","dev":"%s"}\n{"type":"active","nodes":["A"]}\n' "$3"; echo 'tunvless[info]: up' >&2; answer ;;
nodes)
    sleep "${FAKE_SLEEP:-0}"
    printf '{"type":"ready","dev":"%s"}\n' "$3"
    if [ -n "${FAKE_EVENTS:-}" ]; then printf '%s\n' "$FAKE_EVENTS"; else printf '{"type":"active","nodes":["A"]}\n'; fi
    answer ;;
early)
    printf '%s\n' "$FAKE_EVENTS"
    printf '{"type":"ready","dev":"%s"}\n{"type":"active","nodes":["A"]}\n' "$3"
    answer ;;
ktcp)
    sleep "${FAKE_SLEEP:-0}"
    port=0
    port6=0
    prev=
    for a in "$@"; do
        [ "$prev" = --tcp-port ] && port=$a
        [ "$a" = --tcp-pool6 ] && port6=$port
        prev=$a
    done
    printf '{"type":"ready","dev":"%s","tcpPort":%s,"tcpPort6":%s}\n{"type":"active","nodes":["A"]}\n' "$3" \
        "${FAKE_TCPPORT:-$port}" "${FAKE_TCPPORT6:-$port6}"
    answer ;;
desync)
    sleep "${FAKE_SLEEP:-0}"
    port=0
    prev=
    for a in "$@"; do
        [ "$prev" = --tcp-port ] && port=$a
        prev=$a
    done
    printf '{"type":"ready","dev":"%s","tcpPort":%s}\n' "$3" "${FAKE_TCPPORT:-$port}"
    [ -z "${FAKE_EVENTS:-}" ] || printf '%s\n' "$FAKE_EVENTS"
    answer ;;
desyncsave)
    printf '{"type":"ready","dev":"%s","tcpPort":0}\n' "$3"
    trap 'printf x > "$FAKE_TERM_TOUCH" && printf x > "$FAKE_TERM_MARK"; exit 0' TERM
    while :; do sleep 0.1; done ;;
closeafter) exec 0<&-; printf '{"type":"ready","dev":"%s"}\n' "$3"; exec sleep 3600 ;;
pins)
    printf '{"type":"ready","dev":"%s"}\n' "$3"
    [ "$(wc -l < "$FAKE_STARTS_OUT")" = 1 ] && printf '{"type":"pins_full"}\n'
    answer ;;
runs)
    k=$(($(wc -l < "$FAKE_STARTS_OUT")))
    eval "ev=\${FAKE_DEV_$3:-}"
    while [ "$k" -gt 0 ] && [ -z "$ev" ]; do
        eval "ev=\${FAKE_RUN_$k:-}"
        k=$((k - 1))
    done
    while IFS= read -r l; do
        case "$l" in
        'sleep '*)
            [ "$3" = "${FAKE_STUBBORN_DEV:-}" ] || trap 'kill $! 2>/dev/null; trap - TERM; kill -TERM $$' TERM
            sleep "${l#sleep }" &
            wait $!
            [ "$3" = "${FAKE_STUBBORN_DEV:-}" ] || trap - TERM ;;
        'hold '*)
            while [ ! -e "${l#hold }" ]; do sleep 0.05; done ;;
        'exit '*) exit "${l#exit }" ;;
        *) printf '%s\n' "$l" ;;
        esac
    done <<EOF
$ev
EOF
    answer ;;
crash) printf '{"type":"ready","dev":"%s"}\n' "$3"; exit 1 ;;
late) sleep "${FAKE_SLEEP:-1}" </dev/null >/dev/null 2>&1; exit 1 ;;
badconf) echo 'tunvless[warn]: bad option' >&2; exit 2 ;;
warnsp)
    echo "tunvless[warn] tunnel: device $3 was not created" >&2
    echo 'tunvless[warn]ing: not a warn tag' >&2
    echo 'tunvless[error]: no usable node' >&2
    echo 'tunvless[debug] tun: rx 40' >&2
    echo 'tunvless: by hand' >&2
    exec sleep 3600 ;;
flood) head -c 5000 /dev/zero | tr '\0' x; printf '\n{"type":"active","nodes":["B"]}\n'; exec sleep 3600 ;;
flood2) head -c 5000 /dev/zero | tr '\0' y >&2; echo >&2; head -c 5000 /dev/zero | tr '\0' x; echo; exec sleep 3600 ;;
down) printf '{"type":"ready","dev":"%s"}\n{"type":"active","nodes":["A"]}\n{"type":"node_down","node":"B","why":"x"}\n' "$3"; answer ;;
emptyev) printf '{"type":"active","nodes":["A"]}\n{"type":"ready","dev":""}\n{"type":"node_down","node":"","why":"x"}\n{"type":"node_up","node":""}\n' ; exec sleep 3600 ;;
esac
