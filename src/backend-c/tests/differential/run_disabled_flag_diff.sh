#!/bin/sh
set -eu

HERE="$(cd "$(dirname "$0")" && pwd)"
FILES="$HERE/../../../../files"
WORK="$(mktemp -d)"
FLAG="$WORK/disabled"
INIT="$WORK/init"
SOCK="$WORK/run/firc.sock"

halt() {
    lp=$(cut -d' ' -f1 "$INIT/startup_loop.pid" 2>/dev/null) && kill "$lp" 2>/dev/null || true
    dp=$(cat "$WORK/fircd.pid" 2>/dev/null) && kill "$dp" 2>/dev/null || true
    return 0
}
trap 'halt; rm -rf "$WORK"' EXIT
mkdir "$WORK/bin" "$WORK/run"

cat > "$WORK/bin/fircd" <<SH
#!/bin/sh
[ "\${1:-}" = --version ] && { echo test; exit 0; }
echo \$\$ > "$WORK/fircd.pid"
echo launched >> "$WORK/launches"
rm -f "$SOCK"
python3 -c 'import socket, sys; socket.socket(socket.AF_UNIX).bind(sys.argv[1])' "$SOCK"
exec sleep 300
SH
cat > "$WORK/bin/pidof" <<SH
#!/bin/sh
p=\$(cat "$WORK/fircd.pid" 2>/dev/null) && kill -0 "\$p" 2>/dev/null && echo "\$p"
SH
cat > "$WORK/bin/socat" <<SH
#!/bin/sh
printf '%s\n' "\$*" >> "$WORK/socat.log"
case "\$*" in
    -t10*)
        cat > /dev/null
        printf 'HTTP/1.0 200 OK\r\nContent-Type: application/json\r\n\r\n'
        printf '%s' '{"webUi":{"port":666,"movedFrom":0,"lanAddress":"192.168.1.1"}}'
        ;;
    *"UNIX-CONNECT:$SOCK,"*) [ -S "$SOCK" ] && [ -n "\$(pidof fircd)" ] ;;
    *) exit 1 ;;
esac
SH
cat > "$WORK/bin/logger" <<SH
#!/bin/sh
printf '%s\n' "\$*" >> "$WORK/logger.log"
SH
chmod +x "$WORK/bin/"*

sed -e "s|^PATH=.*|PATH=$WORK/bin:$PATH|" \
    -e "s|^RUNDIR=.*|RUNDIR=$WORK/run|" \
    -e "s|^INITDIR=.*|INITDIR=$INIT|" \
    -e "s|^DISABLED=.*|DISABLED=$FLAG|" \
    -e "s|^TUNNELS=.*|TUNNELS=$WORK/tunnels.yaml|" \
    "$FILES/entware_kn/etc/init.d/S99firc" > "$WORK/S99firc"

mkdir -p "$WORK/opt/etc/init.d"
printf '#!/bin/sh\necho "$*" >> "%s/init.log"\n' "$WORK" > "$WORK/opt/etc/init.d/S99firc"
chmod +x "$WORK/opt/etc/init.d/S99firc"
sed "s|/opt/|$WORK/opt/|g" "$FILES/entware/_ipk/control/postinst" > "$WORK/postinst"
sed -e "s|/opt/|$WORK/opt/|g" -e "s|/tmp/firc-init|$WORK/firc-init|g" "$FILES/entware/_ipk/control/prerm" > "$WORK/prerm"

fail=0
ok() { echo "   $1: OK"; }
bad() { echo "   REGRESSION in $1"; [ -f "$WORK/said" ] && cat "$WORK/said"; fail=1; }
fresh() {
    halt
    sleep 1
    rm -rf "$INIT" "$FLAG" "$WORK/fircd.pid" "$WORK/launches" "$WORK/socat.log" "$WORK/init.log"
}
init() {
    rc=0
    sh "$WORK/S99firc" "$1" > "$WORK/said" 2>&1 || rc=$?
}
launches() { cat "$WORK/launches" 2>/dev/null | wc -l | tr -d ' '; }
running() { [ -n "$("$WORK/bin/pidof")" ]; }

echo "== S99firc: the disabled flag"

fresh
init start
if [ "$rc" = 0 ] && [ "$(launches)" = 1 ] && running; then ok "start without the flag"; else bad "start without the flag (rc $rc)"; fi

fresh
touch "$FLAG"
init start
if [ "$rc" = 0 ] && [ "$(launches)" = 0 ] && ! running &&
    grep -qxF "firc is disabled: remove $FLAG to start" "$WORK/said" &&
    [ ! -e "$INIT/startup_loop.pid" ]; then
    ok "start with the flag"
else
    bad "start with the flag (rc $rc, launches $(launches))"
fi

fresh
init start
touch "$FLAG"
init restart
if [ "$rc" = 0 ] && [ "$(launches)" = 1 ] && ! running &&
    grep -qxF "firc is disabled: remove $FLAG to start" "$WORK/said"; then
    ok "restart with the flag stops and does not start"
else
    bad "restart with the flag (rc $rc, launches $(launches))"
fi

fresh
init start
init stop
plain_rc=$rc
cp "$WORK/said" "$WORK/said.plain"
fresh
init start
touch "$FLAG"
init stop
if [ "$rc" = "$plain_rc" ] && [ "$rc" = 0 ] && ! running && cmp -s "$WORK/said" "$WORK/said.plain"; then
    ok "stop with the flag"
else
    bad "stop with the flag (rc $rc, without it $plain_rc)"
fi

fresh
init start
# The loop claims its pid file from the background: give it a moment.
n=0
while [ ! -e "$INIT/startup_loop.pid" ] && [ "$n" -lt 50 ]; do
    sleep 0.1
    n=$((n + 1))
done
if [ -e "$INIT/startup_loop.pid" ]; then
    touch "$FLAG"
    kill "$(cat "$WORK/fircd.pid")"
    n=0
    while [ -e "$INIT/startup_loop.pid" ] && [ "$n" -lt 20 ]; do
        sleep 1
        n=$((n + 1))
    done
    if [ ! -e "$INIT/startup_loop.pid" ] && [ "$(launches)" = 1 ] && ! running; then
        ok "the boot loop leaves once the flag appears"
    else
        bad "the boot loop with the flag (launches $(launches))"
    fi
else
    bad "the boot loop did not start"
fi

echo "== postinst: the disabled flag"

pi() {
    rc=0
    PATH="$WORK/bin:$PATH" FIRC_CONF="$WORK/firc.conf" FIRC_SOCK="$WORK/postinst.sock" FIRC_DISABLED="$FLAG" \
        sh "$WORK/postinst" configure > "$WORK/said" 2>&1 || rc=$?
}

fresh
touch "$FLAG"
pi
if [ "$rc" = 0 ] && [ "$(cat "$WORK/said")" = "firc: installed, disabled by $FLAG; not started" ] &&
    [ ! -s "$WORK/socat.log" ] && [ "$(cat "$WORK/init.log")" = restart ]; then
    ok "postinst with the flag"
else
    bad "postinst with the flag (rc $rc)"
fi

fresh
pi
if [ "$rc" = 0 ] && [ "$(cat "$WORK/said")" = "firc: WebUI at http://192.168.1.1:666" ] &&
    [ "$(cat "$WORK/init.log")" = restart ]; then
    ok "postinst without the flag"
else
    bad "postinst without the flag (rc $rc)"
fi

echo "== prerm: the disabled flag"

rm -f "$WORK/said"
touch "$FLAG"
PATH="$WORK/bin:$PATH" FIRC_DISABLED="$FLAG" sh "$WORK/prerm" upgrade
if [ -e "$FLAG" ]; then ok "prerm upgrade keeps the flag"; else bad "prerm upgrade"; fi

PATH="$WORK/bin:$PATH" FIRC_DISABLED="$FLAG" sh "$WORK/prerm" remove
if [ ! -e "$FLAG" ]; then ok "prerm remove drops the flag"; else bad "prerm remove"; fi

if [ "$fail" -ne 0 ]; then
    echo "FAILED"
    exit 1
fi
echo "ok"
