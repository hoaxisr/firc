#!/bin/sh
printf '%s\n' "$@" > "${FAKE_ARGV_OUT:-/dev/null}"
[ -n "${FAKE_STARTS_OUT:-}" ] && printf '%s %s\n' "$3" "$$" >> "$FAKE_STARTS_OUT"
[ -n "${FAKE_PID_DIR:-}" ] && printf '%s\n' "$$" > "$FAKE_PID_DIR/$3.pid"
[ "$3" = "${FAKE_STUBBORN_DEV:-}" ] && trap '' TERM
[ "$1" = "--probe" ] && [ "${FAKE_MODE:-ok}" = ok ] && FAKE_MODE=probe
case "${FAKE_MODE:-ok}" in
noread) exec sleep 3600 ;;
probenone) exit 0 ;;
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
d2=
d2_await=
policy=
policy_sent=
for a in "$@"; do
    [ "$a" = --desync ] && desync=1
    [ "$a" = --desync2-id ] && d2=1
    [ "$a" = --desync2-await-start ] && { d2=1; d2_await=1; }
    [ "$a" = --desync-policy ] && policy=1
done
print_policy_event() {
    [ -n "$policy" ] || return 0
    [ -z "$policy_sent" ] || return 0
    if [ -n "${FAKE_POLICY_EVENTS:-}" ]; then
        printf '%s\n' "$FAKE_POLICY_EVENTS"
    else
        printf '{"type":"policy","state":"%s","path":"%s","durableGen":%s,"lastSaveError":"%s"}\n' "${FAKE_POLICY_STATE:-active}" "${FAKE_POLICY_PATH:-d.policy}" "${FAKE_POLICY_GEN:-1}" "${FAKE_POLICY_SAVE_ERROR:-}"
    fi
    policy_sent=1
}
start_no=0
[ -n "${FAKE_STARTS_OUT:-}" ] && start_no=$(( $(wc -l < "$FAKE_STARTS_OUT" 2>/dev/null || echo 0) ))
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
: > "$IN"
begin
if [ -z "$d2" ]; then
    while IFS= read -r l; do
        printf '%s\n' "$l" >> "$IN"
        [ -z "$l" ] && break
        [ -n "$desync" ] || node_line "$l"
    done
    [ -n "$desync" ] || ack nodes
fi
CR=$(printf '\r')
d2_read_snapshot() {
    if [ -n "${FAKE_D2_FD_OUT:-}" ]; then
        # POSIX sh (dash) has no redirection syntax for fd numbers above 9;
        # open the inherited descriptor through the platform fd namespace.
        if [ -e /proc/self/fd/198 ]; then
            cat /proc/self/fd/198 > "$FAKE_D2_FD_OUT" 2>/dev/null || printf 'FD_READ_FAILED\n' > "$FAKE_D2_FD_OUT"
        elif [ -e /dev/fd/198 ]; then
            cat /dev/fd/198 > "$FAKE_D2_FD_OUT" 2>/dev/null || printf 'FD_READ_FAILED\n' > "$FAKE_D2_FD_OUT"
        else
            printf 'FD_READ_FAILED\n' > "$FAKE_D2_FD_OUT"
        fi
    fi
}
d2_wait_start() {
    while IFS= read -r l; do
        printf '%s\n' "$l" >> "$IN"
        case "$l" in d2start | d2start"$CR") break ;; esac
    done
}
d2_check_started() {
    if [ -n "${FAKE_D2_START_RESULT:-}" ]; then
        p=
        [ -f "${FAKE_D2_GONE_PID_FILE:-}" ] && p=$(cat "$FAKE_D2_GONE_PID_FILE" 2>/dev/null)
        if [ -n "$p" ] && kill -0 "$p" 2>/dev/null; then
            echo alive >> "$FAKE_D2_START_RESULT"
        else
            echo gone >> "$FAKE_D2_START_RESULT"
        fi
    fi
}
answer() {
    first=1
    ib=0
    while IFS= read -r l; do
        case "$l" in
        'clear '*)
            printf '%s\n' "$l" >> "$IN"
            [ -z "${FAKE_POLICY_CLEAR_DELAY:-}" ] || sleep "$FAKE_POLICY_CLEAR_DELAY"
            seq=${l#* }
            case "${FAKE_POLICY_CLEAR_MODE:-ok}" in
            ok) printf '{"type":"policy_op","op":"clear","seq":%s,"ok":true,"error":"","errorKind":""}\n' "$seq" ;;
            io_failed) printf '{"type":"policy_op","op":"clear","seq":%s,"ok":false,"error":"%s","errorKind":"io_failed"}\n' "$seq" "${FAKE_POLICY_CLEAR_ERROR:-POLICY_IO_FAILED: simulated io failure (old file is intact)}" ;;
            durability_unknown) printf '{"type":"policy_op","op":"clear","seq":%s,"ok":false,"error":"%s","errorKind":"durability_unknown"}\n' "$seq" "${FAKE_POLICY_CLEAR_ERROR:-POLICY_IO_DURABILITY_UNKNOWN: simulated dir fsync failure}" ;;
            other) printf '{"type":"policy_op","op":"clear","seq":%s,"ok":false,"error":"%s","errorKind":"other"}\n' "$seq" "${FAKE_POLICY_CLEAR_ERROR:-POLICY_IO_FAILED: simulated other failure}" ;;
            nokind) printf '{"type":"policy_op","op":"clear","seq":%s,"ok":false,"error":"%s"}\n' "$seq" "${FAKE_POLICY_CLEAR_ERROR:-POLICY_IO_DURABILITY_UNKNOWN: legacy child without kind}" ;;
            wrongseq) printf '{"type":"policy_op","op":"clear","seq":%s,"ok":true,"error":""}\n' "$((seq + 1))" ;;
            silent | noack) ;;
            exit) exit 1 ;;
            esac
            continue ;;
        'epoch '* | clear | 'fallback '*) printf '%s\n' "$l" >> "$IN"; continue ;;
        esac
        case "$l" in
        'svc '*)
            printf '%s\n' "$l" >> "$IN"
            while IFS= read -r x; do
                printf '%s\n' "$x" >> "$IN"
                [ -z "$x" ] && break
            done
            continue ;;
        esac
        case "$l" in nodes | map | mapall | close | inbounds | wake) ;; *) continue ;; esac
        printf '%s\n' "$l" >> "$IN"
        n=0
        begin
        while IFS= read -r x; do
            printf '%s\n' "$x" >> "$IN"
            [ -z "$x" ] && break
            n=$((n + 1))
            case "$l" in nodes) node_line "$x" ;; inbounds) inbound_line "$x" ;; esac
        done
        [ "$l" != wake ] || continue
        case "${FAKE_NOACK:-}" in '') noack= ;; inbounds) noack=; [ "$l" != inbounds ] || noack=1 ;; *) noack=1 ;; esac
        if [ -z "$noack" ]; then
            case "$l" in
            nodes) ack nodes ;;
            inbounds) ack inbounds ;;
            close) printf '{"type":"close","count":%d}\n' "${FAKE_CLOSED:-$n}" ;;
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
if [ -n "$d2" ]; then
    d2_fail="${FAKE_D2_FAIL:-}"
    if [ -n "${FAKE_D2_FAIL_RUN:-}" ] && [ "$start_no" != "$FAKE_D2_FAIL_RUN" ]; then d2_fail=; fi
    if [ -n "${FAKE_D2_FAIL_MIN_RUN:-}" ] && [ "$start_no" -lt "$FAKE_D2_FAIL_MIN_RUN" ]; then d2_fail=; fi
    case "$d2_fail" in
    bad_config)
        d2_read_snapshot
        printf '{"type":"bad_config","kind":"%s","why":"%s"}\n' "${FAKE_D2_KIND:-doc_limit}" "${FAKE_D2_WHY:-doc limit exceeded}"
        exit 2 ;;
    exit2) d2_read_snapshot; exit 2 ;;
    crash_early) d2_read_snapshot; exit 1 ;;
    hang_before_prepared) exec sleep 3600 ;;
    early_ready)
        d2_read_snapshot
        printf '{"type":"ready","dev":"%s"}\n' "$3"
        printf '{"type":"d2_prepared"}\n'
        d2_wait_start ;;
    after_prepared_bad_config)
        d2_read_snapshot
        printf '{"type":"d2_prepared"}\n'
        d2_wait_start
        printf '{"type":"bad_config","kind":"%s","why":"%s"}\n' "${FAKE_D2_KIND:-other}" "${FAKE_D2_WHY:-bad after prepared}"
        exit 2 ;;
    after_prepared_crash)
        d2_read_snapshot
        printf '{"type":"d2_prepared"}\n'
        d2_wait_start
        exit 1 ;;
    hang_prepared)
        d2_read_snapshot
        printf '{"type":"d2_prepared"}\n'
        exec sleep 3600 ;;
    hang_after_start)
        d2_read_snapshot
        printf '{"type":"d2_prepared"}\n'
        d2_wait_start
        exec sleep 3600 ;;
    *)
        if [ -n "${FAKE_D2_HOLD_PREPARED:-}" ]; then
            while [ ! -e "$FAKE_D2_HOLD_PREPARED" ]; do sleep 0.02; done
        fi
        d2_read_snapshot
        print_policy_event
        printf '{"type":"d2_prepared"}\n'
        d2_wait_start
        d2_check_started ;;
    esac
fi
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
    prev=
    for a in "$@"; do
        [ "$prev" = --tcp-port ] && port=$a
        prev=$a
    done
    printf '{"type":"ready","dev":"%s","tcpPort":%s}\n{"type":"active","nodes":["A"]}\n' "$3" "${FAKE_TCPPORT:-$port}"
    answer ;;
desync)
    port=0
    prev=
    for a in "$@"; do
        [ "$prev" = --tcp-port ] && port=$a
        prev=$a
    done
    printf '{"type":"ready","dev":"%s","tcpPort":%s}\n' "$3" "${FAKE_TCPPORT:-$port}"
    print_policy_event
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
