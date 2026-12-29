#!/bin/sh
set -eu

HERE="$(cd "$(dirname "$0")" && pwd)"
WORK="$(mktemp -d)"
INIT="$WORK/init"
SOCK="$WORK/run/firc.sock"

halt() {
    [ ! -f "$WORK/S99firc" ] || sh "$WORK/S99firc" stop > /dev/null 2>&1 || true
    return 0
}
trap 'halt; rm -rf "$WORK"' EXIT
mkdir "$WORK/bin" "$WORK/run"

cat > "$WORK/bin/fircd" <<SH
#!/bin/sh
[ "\${1:-}" = --version ] && { echo test; exit 0; }
[ "\${1:-}" = --release ] && { echo release >> "$WORK/releases"; exit 0; }
rm -f "$SOCK"
echo \$\$ > "$WORK/fircd.pid"
echo launched >> "$WORK/launches"
[ ! -e "$WORK/broken" ] || exit 1
python3 -c 'import socket, sys; socket.socket(socket.AF_UNIX).bind(sys.argv[1])' "$SOCK"
exec sleep 300
SH
cat > "$WORK/bin/pidof" <<SH
#!/bin/sh
p=\$(cat "$WORK/fircd.pid" 2>/dev/null) && kill -0 "\$p" 2>/dev/null && echo "\$p"
SH
cat > "$WORK/bin/socat" <<SH
#!/bin/sh
case "\$*" in
    *"UNIX-CONNECT:$SOCK,"*) [ -S "$SOCK" ] && [ -n "\$(pidof fircd)" ] ;;
    *) exit 1 ;;
esac
SH
cat > "$WORK/bin/logger" <<SH
#!/bin/sh
printf '%s\n' "\$*" >> "$WORK/logger.log"
[ "\$*" != "-t fircd" ] || exec cat > /dev/null
SH
chmod +x "$WORK/bin/"*

script() {
    sed -e "s|^PATH=.*|PATH=$WORK/bin:$PATH|" \
        -e "s|^RUNDIR=.*|RUNDIR=$WORK/run|" \
        -e "s|^INITDIR=.*|INITDIR=$INIT|" \
        -e "s|^DISABLED=.*|DISABLED=$WORK/disabled|" \
        -e "s|^TUNNELS=.*|TUNNELS=$WORK/tunnels.yaml|" \
        -e "s|^UPTIME_MAX_BORDER=.*|UPTIME_MAX_BORDER=$1|" \
        -e "s|^DEATHS_SPAN=.*|DEATHS_SPAN=$2|" \
        "$HERE/../../../../files/entware_kn/etc/init.d/S99firc" > "$WORK/S99firc"
}

fail=0
ok() { echo "   $1: OK"; }
bad() {
    echo "   REGRESSION in $1 (launches $(count launches), releases $(count releases))"
    cat "$WORK/said" "$WORK/logger.log" 2>/dev/null || true
    fail=1
}
init() {
    rc=0
    sh "$WORK/S99firc" "$1" > "$WORK/said" 2>&1 || rc=$?
}
fresh() {
    halt
    rm -rf "$INIT" "$WORK/disabled" "$WORK/broken" "$WORK/fircd.pid" "$WORK/launches" "$WORK/releases" "$WORK/logger.log"
}
count() { cat "$WORK/$1" 2>/dev/null | wc -l | tr -d ' '; }
running() { [ -n "$("$WORK/bin/pidof")" ]; }
die() { kill -9 "$(cat "$WORK/fircd.pid")"; }
launched() {
    n=0
    while [ "$(count launches)" -lt "$1" ] && [ "$n" -lt 100 ]; do
        sleep 0.1
        n=$((n + 1))
    done
    sleep 0.3
    [ "$(count launches)" = "$1" ]
}

echo "== S99firc: a daemon that ends by itself"
script -1 600

fresh
init start
die
if launched 2 && running && [ "$(count releases)" = 0 ]; then ok "it is started again"; else bad "it is started again"; fi

die
launched 3 || true
die
launched 4 || true
die
sleep 3
if [ "$(count launches)" = 4 ] && ! running && [ "$(count releases)" = 1 ]; then
    ok "the fourth end in ten minutes: no more starts, the rules are removed"
else
    bad "the fourth end in ten minutes"
fi
init start
if [ "$rc" = 0 ] && running; then ok "  a start by hand brings it back"; else bad "  a start by hand"; fi
die
if launched 6; then ok "  and it is kept running again"; else bad "  and it is kept running again"; fi

script -1 2
fresh
init start
for k in 2 3 4 5; do
    sleep 3
    die
    launched "$k" || true
done
if [ "$(count launches)" = 5 ] && running && [ "$(count releases)" = 0 ]; then
    ok "ends far apart are not added up"
else
    bad "ends far apart"
fi

script -1 600
for how in stop restart; do
    fresh
    init start
    init "$how"
    sleep 3
    want=1
    [ "$how" = stop ] || want=2
    if [ "$rc" = 0 ] && [ "$(count launches)" = "$want" ] && [ "$(count releases)" = 0 ]; then
        ok "$how is not taken for an end"
    else
        bad "$how is not taken for an end"
    fi
done

fresh
init start
die
sleep 0.4
init stop
sleep 3
if [ "$(count launches)" = 1 ] && ! running; then ok "a stop right after the end holds"; else bad "a stop right after the end"; fi

fresh
init start
touch "$WORK/disabled"
die
sleep 3
if [ "$(count launches)" = 1 ] && [ "$(count releases)" = 0 ]; then ok "the disabled flag holds"; else bad "the disabled flag"; fi

fresh
touch "$WORK/broken"
init start
sleep 3
if [ "$rc" = 255 ] && [ "$(count launches)" = 1 ] && [ "$(count releases)" = 1 ]; then
    ok "a start that fails: one try, the rules are removed"
else
    bad "a start that fails (rc $rc)"
fi

script 100000000 600
fresh
init start
sleep 1
die
if launched 2 && sleep 8 && [ "$(count launches)" = 2 ] && running; then
    ok "in the boot window the boot loop alone starts it"
else
    bad "in the boot window"
fi

if [ "$fail" -ne 0 ]; then
    echo "FAILED"
    exit 1
fi
echo "ok"
