#!/bin/sh
# Manual Desync2 child boot/CLI/control tests (no TUN, no netns, no root).
# Exercises argument validation, structured bad_config for snapshot/ID/reserve
# failures, raw-strategy refusal (fake-only non-consuming fixture), snapshot FD
# closure and the d2_prepared /
# d2start supervisor handshake failures before any TUN/ready.
set -u
skip() { echo "desync2-boot: $1 — cannot run"; exit 77; }
HERE="$(cd "$(dirname "$0")" && pwd)"
BIN="${TUNVLESS:-$HERE/../out/tunvless}"
[ -x "$BIN" ] || skip "no binary $BIN"
BIN="$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")"
FIX="$HERE/fixtures"
[ -r "$FIX/d2_flow.snap" ] && [ -r "$FIX/d2_raw.snap" ] || skip "no fixtures"

FLOW_ID="d2:576731815bd93a9821df09fdc2fe73c71bbe824e2cde85ef33ffba5d960039bd"
RAW_ID="d2:bf5c94cbc78edabeda3780588f7ca0eae63220cb7b8723c7365833bb078a8a87"
MISSING_ID="d2:0000000000000000000000000000000000000000000000000000000000000000"

tmp="$(mktemp -d)" || skip "mktemp"
pass=0 fail=0
cleanup() { rm -rf "$tmp"; }
trap cleanup EXIT
trap 'exit 1' INT TERM

check() {
    if [ "$2" = "$3" ]; then pass=$((pass + 1)); echo "ok   $1"; else
        fail=$((fail + 1)); printf 'FAIL %s\n  expected: %s\n  actual:   %s\n' "$1" "$2" "$3"
    fi
}

wait_exit() {
    p="$1"
    i=0
    while kill -0 "$p" 2>/dev/null && [ "$i" -lt 100 ]; do sleep 0.1; i=$((i + 1)); done
    if kill -0 "$p" 2>/dev/null; then kill -9 "$p" 2>/dev/null; wait "$p" 2>/dev/null; return 124; fi
    wait "$p"
}

wait_file() {
    f="$1"
    i=0
    while [ "$i" -lt 100 ] && ! grep -qF "$2" "$f" 2>/dev/null; do sleep 0.1; i=$((i + 1)); done
}

# ---- CLI validation ---------------------------------------------------------------------
case_cli() {
    "$BIN" --help >"$tmp/help" 2>&1
    check "cli: help lists --desync2-id" 1 "$(grep -c -- '--desync2-id ID' "$tmp/help")"
    check "cli: help lists --desync2-await-start" 1 "$(grep -c -- '--desync2-await-start' "$tmp/help")"

    "$BIN" --desync2-id "$FLOW_ID" -d d2t >"$tmp/o" 2>&1
    check "cli: id without --desync exits 2" 2 "$?"
    check "cli: id without --desync names reason" 1 "$(grep -c -- '--desync2-id needs --desync' "$tmp/o")"

    "$BIN" --desync --desync2-id "$FLOW_ID" -d d2t >"$tmp/o" 2>&1
    check "cli: id without snapshot-fd exits 2" 2 "$?"
    check "cli: id without snapshot-fd names reason" 1 "$(grep -c -- '--desync2-id needs --desync2-snapshot-fd' "$tmp/o")"

    "$BIN" --desync --desync2-id "$FLOW_ID" --desync2-snapshot-fd 8 --desync-mem "$tmp/x" -d d2t \
        8<"$FIX/d2_flow.snap" >"$tmp/o" 2>&1
    check "cli: id with --desync-mem exits 2" 2 "$?"
    check "cli: id with --desync-mem names conflict" 1 "$(grep -c -- '--desync2-id cannot be used with --desync-mem' "$tmp/o")"

    "$BIN" --desync --desync2-id "$FLOW_ID" --desync2-snapshot-fd 8 --desync-pin tcp:0 -d d2t \
        8<"$FIX/d2_flow.snap" >"$tmp/o" 2>&1
    check "cli: id with --desync-pin exits 2" 2 "$?"
    check "cli: id with --desync-pin names conflict" 1 "$(grep -c -- '--desync2-id cannot be used with --desync-pin' "$tmp/o")"

    "$BIN" --desync --desync2-id "$FLOW_ID" --desync2-snapshot-fd 8 --list -d d2t \
        8<"$FIX/d2_flow.snap" >"$tmp/o" 2>&1
    check "cli: id with --list exits 2" 2 "$?"
    check "cli: id with --list takes no nodes" 1 "$(grep -c -- '--desync takes no nodes' "$tmp/o")"

    "$BIN" --desync --desync2-id "$FLOW_ID" --desync2-snapshot-fd 8 --no-retry \
        --check-url http://127.0.0.1:1/ -d d2t 8<"$FIX/d2_flow.snap" >"$tmp/o" 2>&1
    check "cli: id with --check-url exits 2" 2 "$?"
    check "cli: id with --check-url names reason" 1 \
        "$(grep -c -- '--desync has no nodes to check: --check-url does not apply' "$tmp/o")"

    "$BIN" --desync2-snapshot-fd 8 -d d2t 8<"$FIX/d2_flow.snap" >"$tmp/o" 2>&1
    check "cli: snapshot-fd without id exits 2" 2 "$?"
    check "cli: snapshot-fd without id names reason" 1 "$(grep -c -- '--desync2-snapshot-fd needs --desync2-id' "$tmp/o")"

    "$BIN" --desync2-reserve 10 -d d2t >"$tmp/o" 2>&1
    check "cli: reserve without id exits 2" 2 "$?"
    check "cli: reserve without id names reason" 1 "$(grep -c -- '--desync2-reserve needs --desync2-id' "$tmp/o")"

    "$BIN" --desync2-await-start -d d2t >"$tmp/o" 2>&1
    check "cli: await-start without id exits 2" 2 "$?"
    check "cli: await-start without id names reason" 1 "$(grep -c -- '--desync2-await-start needs --desync2-id' "$tmp/o")"

    "$BIN" --desync --desync2-id "$FLOW_ID" --desync2-snapshot-fd 8 --desync2-await-start -d d2t \
        8<"$FIX/d2_flow.snap" >"$tmp/o" 2>&1
    check "cli: await-start without --control exits 2" 2 "$?"
    check "cli: await-start without --control names reason" 1 \
        "$(grep -c -- '--desync2-await-start needs --control' "$tmp/o")"

    for v in "" "d2:" "d2:abc" "d1:0000000000000000000000000000000000000000000000000000000000000000" \
             "d2:576731815bd93a9821df09fdc2fe73c71bbe824e2cde85ef33ffba5d960039bD" \
             "d2:576731815bd93a9821df09fdc2fe73c71bbe824e2cde85ef33ffba5d960039bd0" \
             "d2:576731815bd93a9821df09fdc2fe73c71bbe824e2cde85ef33ffba5d960039b"; do
        "$BIN" --desync --desync2-id "$v" --desync2-snapshot-fd 8 -d d2t \
            8<"$FIX/d2_flow.snap" >"$tmp/o" 2>&1
        check "cli: invalid id [$v] exits 2" 2 "$?"
        check "cli: invalid id [$v] names format" 1 \
            "$(grep -c -- '--desync2-id must be d2: followed by 64 lowercase hex digits' "$tmp/o")"
    done

    for v in 0 1 2 -3 +3 3x "" 2147483648 999999999999999999999; do
        "$BIN" --desync --desync2-id "$FLOW_ID" --desync2-snapshot-fd "$v" -d d2t >"$tmp/o" 2>&1
        check "cli: invalid snapshot-fd [$v] exits 2" 2 "$?"
        check "cli: invalid snapshot-fd [$v] names reason" 1 \
            "$(grep -c -- '--desync2-snapshot-fd must be a decimal fd > 2' "$tmp/o")"
    done

    for v in -1 +1 1x "" 184467440737095516160; do
        "$BIN" --desync --desync2-id "$FLOW_ID" --desync2-snapshot-fd 8 --desync2-reserve "$v" -d d2t \
            8<"$FIX/d2_flow.snap" >"$tmp/o" 2>&1
        check "cli: invalid reserve [$v] exits 2" 2 "$?"
        check "cli: invalid reserve [$v] names bad value" 1 "$(grep -c -- 'bad option value' "$tmp/o")"
    done

    "$BIN" --desync --desync2-id "$FLOW_ID" --desync2-id "$FLOW_ID" --desync2-snapshot-fd 8 -d d2t \
        8<"$FIX/d2_flow.snap" >"$tmp/o" 2>&1
    check "cli: duplicate id exits 2" 2 "$?"
    check "cli: duplicate id names reason" 1 "$(grep -c -- 'duplicate --desync2-id' "$tmp/o")"
    "$BIN" --desync --desync2-id "$FLOW_ID" --desync2-snapshot-fd 8 --desync2-snapshot-fd 7 -d d2t \
        8<"$FIX/d2_flow.snap" >"$tmp/o" 2>&1
    check "cli: duplicate snapshot-fd exits 2" 2 "$?"
    check "cli: duplicate snapshot-fd names reason" 1 "$(grep -c -- 'duplicate --desync2-snapshot-fd' "$tmp/o")"
}

# ---- boot failures with --control: structured bad_config, exit 2, no ready -------------
run_bad() {
    label="$1"; snap="$2"; id="$3"; kind="$4"; shift 4
    out="$tmp/out.$label"; err="$tmp/err.$label"
    : >"$out"; : >"$err"
    ( exec 8<"$snap"; exec "$BIN" --desync --desync2-id "$id" --desync2-snapshot-fd 8 \
        --control -d d2bad "$@" </dev/null >"$out" 2>"$err" )
    rc=$?
    check "boot $label: exits 2" 2 "$rc"
    check "boot $label: one bad_config line" 1 "$(grep -c '"type":"bad_config"' "$out")"
    check "boot $label: kind $kind" 1 "$(grep -c "\"type\":\"bad_config\",\"kind\":\"$kind\",\"why\":\"[^\"]" "$out")"
    check "boot $label: no ready" 0 "$(grep -c '"type":"ready"' "$out")"
    check "boot $label: no d2_prepared" 0 "$(grep -c '"type":"d2_prepared"' "$out")"
    check "boot $label: no tunnel start log" 0 "$(grep -c ' -> desync2' "$err")"
}

case_boot_errors() {
    flow="$FIX/d2_flow.snap"
    raw="$FIX/d2_raw.snap"
    head -c 100 "$flow" >"$tmp/trunc.snap"
    cp "$flow" "$tmp/trail.snap"; printf 'X' >>"$tmp/trail.snap"
    : >"$tmp/empty.snap"
    dd if=/dev/zero of="$tmp/big.snap" bs=1024 count=1 seek=2048 >/dev/null 2>&1 || skip "dd sparse"
    run_bad missing_id "$flow" "$MISSING_ID" other
    run_bad raw_strategy "$raw" "$RAW_ID" other
    run_bad empty_snapshot "$tmp/empty.snap" "$FLOW_ID" doc_limit
    run_bad truncated_snapshot "$tmp/trunc.snap" "$FLOW_ID" doc_limit
    run_bad trailing_snapshot "$tmp/trail.snap" "$FLOW_ID" doc_limit
    run_bad oversize_snapshot "$tmp/big.snap" "$FLOW_ID" set_limit
    run_bad reserve_short "$flow" "$FLOW_ID" set_limit --desync2-reserve 1
    run_bad reserve_zero "$flow" "$FLOW_ID" set_limit --desync2-reserve 0
    run_bad reserve_over "$flow" "$FLOW_ID" set_limit --desync2-reserve 9999999
    check "boot raw strategy why mentions non-consuming" 1 \
        "$(grep -c 'non-consuming' "$tmp/err.raw_strategy")"

    # Without --control a boot failure still exits 2 and writes no control events.
    ( exec 8<"$flow"; exec "$BIN" --desync --desync2-id "$MISSING_ID" --desync2-snapshot-fd 8 \
        -d d2bad </dev/null >"$tmp/out.direct" 2>"$tmp/err.direct" )
    check "boot direct: exits 2" 2 "$?"
    check "boot direct: no stdout control" 0 "$(wc -c <"$tmp/out.direct" | tr -d ' ')"
}

# ---- prepared/handshake: d2_prepared before stdin, snapshot FD already closed -----------
start_await() {
    label="$1"; snap="$2"; fifo="$tmp/fifo.$label"
    mkfifo "$fifo" || return 1
    exec 7<>"$fifo"
    out="$tmp/out.$label"; err="$tmp/err.$label"
    : >"$out"; : >"$err"
    ( exec 8<"$snap"; exec "$BIN" --desync --desync2-id "$FLOW_ID" --desync2-snapshot-fd 8 \
        --desync2-await-start --control -d d2bad <"$fifo" >"$out" 2>"$err" ) &
    pid=$!
    wait_file "$out" '"type":"d2_prepared"'
}

case_handshake() {
    flow="$FIX/d2_flow.snap"

    # Other non-empty line before d2start: aborted/refused after prepared, exit 2.
    start_await bad_line "$flow"
    check "handshake bad_line: d2_prepared exact" 1 \
        "$(grep -c '^{"type":"d2_prepared"}$' "$tmp/out.bad_line")"
    check "handshake bad_line: no bad_config yet" 0 "$(grep -c '"type":"bad_config"' "$tmp/out.bad_line")"
    if [ -d "/proc/$pid/fd" ]; then
        check "handshake bad_line: snapshot fd closed after boot" 0 "$([ -e "/proc/$pid/fd/8" ] && echo 1 || echo 0)"
    fi
    printf 'not-start\n' >&7
    wait_exit "$pid"; rc=$?
    exec 7>&-
    check "handshake bad_line: exits 2" 2 "$rc"
    check "handshake bad_line: bad_config other" 1 \
        "$(grep -c '"type":"bad_config","kind":"other","why":"[^"]' "$tmp/out.bad_line")"
    check "handshake bad_line: prepared before bad_config" 1 \
        "$(awk '/d2_prepared/{p=NR} /bad_config/{b=NR} END{print (p && b && p < b) ? 1 : 0}' "$tmp/out.bad_line")"
    check "handshake bad_line: no ready" 0 "$(grep -c '"type":"ready"' "$tmp/out.bad_line")"

    # EOF before d2start: same structured refusal, no TUN/ready.
    start_await eof "$flow"
    check "handshake eof: d2_prepared exact" 1 \
        "$(grep -c '^{"type":"d2_prepared"}$' "$tmp/out.eof")"
    if [ -d "/proc/$pid/fd" ]; then
        check "handshake eof: snapshot fd closed after boot" 0 "$([ -e "/proc/$pid/fd/8" ] && echo 1 || echo 0)"
    fi
    exec 7>&-
    wait_exit "$pid"; rc=$?
    check "handshake eof: exits 2" 2 "$rc"
    check "handshake eof: bad_config other" 1 \
        "$(grep -c '"type":"bad_config","kind":"other","why":"[^"]' "$tmp/out.eof")"
    check "handshake eof: no ready" 0 "$(grep -c '"type":"ready"' "$tmp/out.eof")"
    check "handshake eof: no tunnel start log" 0 "$(grep -c ' -> desync2' "$tmp/err.eof")"

    # Empty lines are skipped before the refusal: a leading blank pair does not stop the
    # reader, and the following non-empty line still refuses without a TUN/ready.
    start_await blanks "$flow"
    printf '\n\r\nbogus\n' >&7
    wait_exit "$pid"; rc=$?
    exec 7>&-
    check "handshake blanks skipped: exits 2" 2 "$rc"
    check "handshake blanks skipped: bad_config other" 1 \
        "$(grep -c '"type":"bad_config","kind":"other","why":"[^"]' "$tmp/out.blanks")"
    check "handshake blanks skipped: no ready" 0 "$(grep -c '"type":"ready"' "$tmp/out.blanks")"
}

case_cli
case_boot_errors
case_handshake
echo "desync2-boot: $pass passed, $fail failed"
[ "$fail" = 0 ] && echo "desync2-boot: all checks passed"
[ "$fail" = 0 ]
