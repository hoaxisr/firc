#!/bin/sh
set -u
skip() { echo "desync-check: $1 — cannot run"; exit 77; }
HERE="$(cd "$(dirname "$0")" && pwd)"
BIN="${TUNVLESS:-$HERE/../out/tunvless}"
[ -x "$BIN" ] || skip "no binary $BIN"
BIN="$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")"

for t in ip tc ss python3 unshare mount iptables openssl setpriv; do command -v $t >/dev/null 2>&1 || skip "no $t"; done

if [ "${DCK_INNER:-}" != 1 ]; then
    NS=-mn
    [ "$(id -u)" = 0 ] || NS=-Urmn
    unshare $NS true 2>/dev/null || skip "unshare $NS unavailable"
    DCK_INNER=1 TUNVLESS="$BIN" exec unshare $NS sh "$0" "$@"
fi
mount -t tmpfs none /run 2>/dev/null || skip "cannot mount tmpfs on /run"
if [ -d /etc/netns ]; then mount -t tmpfs none /etc/netns 2>/dev/null || skip "cannot mount tmpfs on /etc/netns"; fi

CLI=10.76.0.1
RESET=10.76.0.3
tmp="$(mktemp -d)"
pass=0 fail=0
PP="" CP="" QP=""
cleanup() {
    [ -n "$CP" ] && kill -9 "$CP" 2>/dev/null
    [ -n "$PP" ] && kill -9 "$PP" 2>/dev/null
    [ -n "$QP" ] && kill -9 "$QP" 2>/dev/null
    ip netns del dck-c 2>/dev/null
    ip netns del dck-s 2>/dev/null
    rm -rf "$tmp"
}
trap cleanup EXIT
trap 'exit 1' INT TERM

check() {
    if [ "$2" = "$3" ]; then pass=$((pass + 1)); echo "ok   $1"; else
        fail=$((fail + 1)); printf 'FAIL %s\n  expected: %s\n  actual:   %s\n' "$1" "$2" "$3"
    fi
}
within() { if [ "$2" -ge "$1" ] && [ "$2" -le "$3" ]; then echo yes; else echo "no: $2"; fi; }
now_ms() { date +%s%3N; }

openssl req -x509 -newkey rsa:2048 -nodes -keyout "$tmp/k.pem" -out "$tmp/c.pem" -days 2 -subj /CN=dck.test >/dev/null 2>&1 \
    || skip "openssl cert"
ip netns add dck-c || skip "netns add"
ip netns add dck-s || skip "netns add"
ip link add vc mtu 9000 type veth peer name vs mtu 9000 || skip "veth"
ip link set vc netns dck-c
ip link set vs netns dck-s
ip netns exec dck-c ip addr add $CLI/24 dev vc
for d in vc lo; do ip netns exec dck-c ip link set $d up; done
for a in 10.76.0.2 $RESET; do ip netns exec dck-s ip addr add $a/24 dev vs; done
for a in 104.21.32.39 142.251.152.4; do ip netns exec dck-s ip addr add $a/32 dev vs; done
for d in vs lo; do ip netns exec dck-s ip link set $d up; done
ip netns exec dck-c ip route add default via 10.76.0.2
ip netns exec dck-s iptables -A INPUT -d $RESET -p tcp --dport 443 -m length --length 100: -j REJECT --reject-with tcp-reset \
    || skip "iptables REJECT"

start_peer() {
    [ -n "$PP" ] && { kill "$PP"; wait "$PP" 2>/dev/null; PP=""; }
    : >"$tmp/peer.out"
    ip netns exec dck-s env DSY_NAMES="$1" python3 -I "$HERE/desync-dpi-peer.py" 0.0.0.0 443 "$tmp/c.pem" "$tmp/k.pem" srv vs $CLI \
        >"$tmp/peer.out" 2>"$tmp/peer.err" &
    PP=$!
    i=0
    while [ $i -lt 50 ] && ! grep -q READY "$tmp/peer.out"; do sleep 0.2; i=$((i + 1)); done
}
accepted() { grep -c '^ACCEPT' "$tmp/peer.out"; }

mkdir -p "$tmp/w/blobs"
printf 'thirteen byte' >"$tmp/w/blobs/own.bin"
seen_files() { (cd "$tmp/w" && find . -printf '%p %s %T@\n' | sort); }
WAS="$(seen_files)"

start_check() {
    (
        cd "$tmp/w" || exit
        HOME="$tmp/w" TMPDIR="$tmp/w" exec timeout "${LIMIT:-60}" ip netns exec dck-c ${CAPS:+setpriv --bounding-set "$CAPS"} "$BIN" --desync-check --desync-blobs "$tmp/w/blobs" "$@"
    ) <"$tmp/in" >"$tmp/out" 2>"$tmp/err"
    RC=$?
}
start_behind() {
    rm -f "$tmp/rc"
    { start_check; echo "$RC" >"$tmp/rc"; } &
    J=$!
}
child() { ip netns pids dck-c | while read -r p; do case "$(readlink "/proc/$p/exe")" in "$BIN") echo "$p" ;; esac; done; }
built() { printf 'builtin %d %s\n' "$1" "$2"; }
line() { printf 'strategy %d %d\n%s\n' "$1" "${#2}" "$2"; }
by_cell() { awk '{ k = $1 == "cell" ? $2 "/" $3 : $1 "/" $2; print k "\t" $0 }' "$1" | sort -s -t "$(printf '\t')" -k1,1 | cut -f2-; }
CAPS=""
SPLIT="--lua-desync=multisplit:pos=1,midsld"

start_peer "rutracker.org=sni-dpi,youtube.com=decoy-first:2"
cp "$HERE/desync-check.in" "$tmp/in"
start_check
check "transcript: exit" 0 "$RC"
check "transcript: every cell goes as written" "$(by_cell "$HERE/desync-check.out")" "$(by_cell "$tmp/out")"
check "transcript: done comes last" "done" "$(tail -n 1 "$tmp/out")"
check "transcript: no cell before the site is closed" "" \
    "$(awk '$1 == "site" && $3 == "closed" { c[$2] = 1 } $1 == "cell" && !c[$3]' "$tmp/out")"
check "transcript: an open site gets no strategy" 3 "$(grep -c '^NAME youtube.com ' "$tmp/peer.out")"

{ echo "site rutracker.org 104.21.32.39"; line 2 "--lua-desync=multidisorder:pos=1,midsld"; built 5 silver:20; built 6 golden:45; echo end; } >"$tmp/in"
start_check
check "a_built_in_strategy_plays_by_its_id" "0 cell 2 rutracker.org end 3 3 cell 5 rutracker.org end 3 3" \
    "$RC $(grep '^cell [25] .* end' "$tmp/out" | sort | paste -sd ' ')"
check "a_built_in_strategy_plays_by_its_id: another one plays too" 1 "$(grep -cE '^cell 6 rutracker.org end [0-3] [13]$' "$tmp/out")"

{ echo "site reset.test $RESET"; line 7 "--lua-desync=fake:blob=fake_default_tls:tcp_md5 $SPLIT"; line 8 "$SPLIT"; echo end; } >"$tmp/in"
start_check
check "reset_in_the_middle_is_a_loss" "cell 7 reset.test end 0 1
cell 8 reset.test end 0 1" "$(grep '^cell' "$tmp/out" | sort)"

for lost in -net_raw -net_admin; do
    { echo "site rutracker.org 104.21.32.39"; line 1 "$SPLIT"; line 2 "--lua-desync=multisplit:pos=2"; echo end; } >"$tmp/in"
    CAPS=$lost
    start_check
    CAPS=""
    check "every_cell_is_unsent without ${lost#-}" "cell 1 rutracker.org unsent 0 0
cell 2 rutracker.org unsent 0 0" "$(grep '^cell' "$tmp/out" | sort)"
    check "every_cell_is_unsent: the site without ${lost#-}" "site rutracker.org closed 0 3" "$(grep closed "$tmp/out")"
done

{ echo "site reset.test $RESET"; n=1; while [ $n -le 17 ]; do line $n "--lua-desync=multisplit:pos=$n"; n=$((n + 1)); done; echo end; } >"$tmp/in"
t0="$(now_ms)"
start_behind
i=0 most=0
while [ $i -lt 300 ] && [ ! -e "$tmp/rc" ]; do
    [ -n "$CP" ] || CP="$(child)"
    n="$(ls "/proc/${CP:-none}/fd" 2>/dev/null | wc -l)"
    [ "$n" -gt $most ] && most=$n
    sleep 0.05
    i=$((i + 1))
done
CP=""
wait $J
took=$(($(now_ms) - t0))
check "twenty_resets_keep_no_descriptors: 6 of its own and 2 an attempt at most, $most" yes "$(within 6 "$most" 14)"
check "twenty_resets_take_3_s_or_more: attempts" 20 "$(grep -c '^[sc]' "$tmp/out")"
check "twenty_resets_take_3_s_or_more: $took ms" yes "$(within 3000 $took 20000)"

{ echo "site rutracker.org 104.21.32.39"; echo "site gone.test 10.76.0.2"; echo "site far.test 10.76.0.9"; line 1 "--blob=x:@/any/dir/own.bin --lua-desync=fake:blob=x:tcp_md5 $SPLIT"
    line 2 "--lua-desync=multisplit:pos=1:repeats=150"; line 3 "--lua-desync=fake:blob=fake_default_tls:tcp_ts=-1000 $SPLIT"; echo end; } >"$tmp/in"
ip netns exec dck-s iptables -I INPUT -d 10.76.0.2 -p tcp --syn --dport 443 -j REJECT --reject-with tcp-reset
ip netns exec dck-s iptables -A INPUT -d 104.21.32.39 -p tcp --dport 443 --tcp-option 19 -m length --length 85 -m comment --comment ownfile
ip netns exec dck-c iptables -A OUTPUT -p tcp --dport 443 -m length --length 53: -m mark ! --mark 0x70000 -m comment --comment unmarked
start_check -m 0x70000
ip netns exec dck-s iptables -D INPUT 1
check "a_site_without_a_connection_is_silent" "site gone.test silent 0 0" "$(grep 'gone.test' "$tmp/out" | tail -n 1)"
check "a_site_without_a_connection_is_silent: three attempts" 3 "$(grep -c 'gone.test' "$tmp/out")"
check "a_site_nobody_answers_for_is_silent" "site far.test silent 0 0" "$(grep 'far.test' "$tmp/out" | tail -n 1)"
check "a_strategy_plays_an_uploaded_file" "cell 1 rutracker.org end 3 3" "$(grep '^cell 1 ' "$tmp/out" | tail -n 1)"
check "a_strategy_that_does_not_fit_the_hello_is_unsent" "cell 2 rutracker.org unsent 0 0" "$(grep '^cell 2 ' "$tmp/out")"
check "an_old_timestamp_is_played" "cell 3 rutracker.org end 3 3" "$(grep '^cell 3 ' "$tmp/out" | tail -n 1)"
count() { ip netns exec "$1" iptables -L "$2" -nvx | awk -v c="$3" 'index($0, c) { print $1; exit }'; }
check "a_strategy_plays_an_uploaded_file: a decoy of its length each time" 3 "$(count dck-s INPUT ownfile)"
check "every_packet_carries_the_mark" 0 "$(count dck-c OUTPUT unmarked)"

start_peer "shut.test=rst-all,aged.test=as:tls12,old.test=as:tls12,retry.test=as:retry,crumbs.test=as:crumbs,slow.test=as:slow"
{ echo "site shut.test 10.76.0.2"; line 1 "--lua-desync=hostfakesplit:ip_ttl=1"
    line 2 "--lua-desync=fake:blob=fake_default_tls:tls_mod=rnd,dupsid:ip_ttl=1 $SPLIT"
    line 3 "--lua-desync=hostfakesplit:host=aged.test:ip_ttl=1"; echo end; } >"$tmp/in"
start_check
check "an_answer_to_a_decoy_opens_nothing" "cell 1 shut.test end 0 1
cell 2 shut.test end 0 1
cell 3 shut.test end 0 1" "$(grep '^cell' "$tmp/out" | sort)"
check "an_answer_to_a_decoy_opens_nothing: a TLS 1.2 site answered one" 1 "$(grep -c '^NAME aged.test ' "$tmp/peer.out")"
check "an_answer_to_a_decoy_opens_nothing: the site heard both decoys" 2 "$(grep '^NAME' "$tmp/peer.out" | grep -c ' answer$')"
{ for h in old retry crumbs slow; do echo "site $h.test 10.76.0.2"; done; line 1 "$SPLIT"; echo end; } >"$tmp/in"
start_check
for h in old retry crumbs slow; do
    check "a_site_with_another_first_answer_is_open: $h" "site $h.test open" "$(grep "^site $h.test " "$tmp/out" | tail -n 1 | cut -d' ' -f1-3)"
done

start_peer "quiet.test=silent-all,rutracker.org=sni-dpi"
AUTO="--lua-desync=fake:blob=fake_default_tls:ip_autottl=-2,3-20 $SPLIT"
{ echo "site rutracker.org 104.21.32.39"; line 1 "$AUTO"; line 2 "$AUTO --lua-desync=multisplit:pos=2"
    line 3 "--lua-desync=fake:blob=fake_default_tls:ip_autottl=-2,3-20:tcp_md5 $SPLIT"; echo end; } >"$tmp/in"
start_check
check "a_near_site_gets_no_guessed_ttl" "cell 1 rutracker.org unsent 0 0
cell 2 rutracker.org unsent 0 0
cell 3 rutracker.org end 3 3" "$(grep '^cell' "$tmp/out" | sort | grep 'unsent\|end')"
DSY_TTL=56 start_peer "quiet.test=silent-all,rutracker.org=sni-dpi"
ip netns exec dck-s iptables -I INPUT -p tcp --dport 443 -m ttl --ttl-eq 6 -m comment --comment died -j DROP
line 1 "$AUTO" | { echo "site rutracker.org 104.21.32.39"; cat; echo end; } >"$tmp/in"
start_check
check "a_decoy_dies_two_hops_before_the_site" "cell 1 rutracker.org end 3 3" "$(grep '^cell 1 ' "$tmp/out" | tail -n 1)"
check "a_decoy_dies_two_hops_before_the_site: one each time" 3 "$(count dck-s INPUT died)"
ip netns exec dck-s iptables -D INPUT 1
start_peer "quiet.test=silent-all,rutracker.org=sni-dpi"

ip netns exec dck-s iptables -I INPUT -p tcp --syn --dport 443 -m length --length 76 -j DROP
ip netns exec dck-s iptables -I INPUT -p tcp --syn --dport 443 -m hashlimit --hashlimit-name own --hashlimit-mode srcip,srcport \
    --hashlimit-above 1/hour --hashlimit-burst 1 -j DROP || skip "iptables hashlimit"
{ echo "site rutracker.org 104.21.32.39"; line 1 "--lua-desync=syndata $SPLIT"; line 2 "$SPLIT"; echo end; } >"$tmp/in"
start_check
check "a_site_that_drops_our_syn_is_not_opened_by_it" "cell 1 rutracker.org end 0 1" "$(grep '^cell 1 ' "$tmp/out" | tail -n 1)"
check "a_site_that_drops_our_syn_is_not_opened_by_it: it answers the next strategy" "cell 2 rutracker.org end" \
    "$(grep '^cell 2 ' "$tmp/out" | tail -n 1 | cut -d' ' -f1-4)"
for n in 1 2; do ip netns exec dck-s iptables -D INPUT 1; done

{ echo "site quiet.test 10.76.0.2"; line 1 "$SPLIT"; echo end; } >"$tmp/in"
for sig in TERM INT HUP; do
    start_behind
    i=0
    while [ $i -lt 50 ] && [ "$(grep -c '^NAME quiet.test' "$tmp/peer.out")" -lt 2 ]; do sleep 0.1; i=$((i + 1)); done
    CP="$(child)"
    t0="$(now_ms)"
    kill -$sig "$CP"
    i=0
    while [ $i -lt 100 ] && [ -e "/proc/$CP" ]; do sleep 0.05; i=$((i + 1)); done
    check "a_signal_ends_it_at_once: SIG$sig" yes "$(within 0 $(($(now_ms) - t0)) 2000)"
    CP=""
    wait $J
    check "a_signal_ends_it_at_once: SIG$sig, exit" 1 "$(cat "$tmp/rc")"
    check "a_signal_ends_it_at_once: SIG$sig, nothing is told" "" "$(cat "$tmp/out" "$tmp/err")"
    sleep 0.3
    check "a_signal_ends_it_at_once: SIG$sig, no connection hangs at the site" 0 \
        "$(ip netns exec dck-s ss -Htn state established | wc -l)"
    start_peer "quiet.test=silent-all,rutracker.org=sni-dpi"
done

{ echo "site rutracker.org 104.21.32.39"; echo "site quiet.test 10.76.0.2"; line 1 "$SPLIT"; echo end; } >"$tmp/in"
t0="$(now_ms)"
first="$({ start_check_pipe() { cd "$tmp/w" && ip netns exec dck-c "$BIN" --desync-check --desync-blobs "$tmp/w/blobs" <"$tmp/in" 2>"$tmp/err"; echo $? >"$tmp/rc"; }; start_check_pipe; } | head -n 1)"
took=$(($(now_ms) - t0))
check "a_closed_stdout_ends_it: the first line" "site rutracker.org wait 0 1" "$first"
check "a_closed_stdout_ends_it: $took ms" yes "$(within 0 $took 4000)"
check "a_closed_stdout_ends_it: exit" 1 "$(cat "$tmp/rc")"

start_peer "md5.test=md5-first,open.test=answer,quiet.test=silent-all"
mkdir -p "$tmp/saved"
SAVED="--lua-desync=fake:blob=0x00000000:tcp_md5 --lua-desync=multidisorder:pos=midsld"
printf '%s\n' "$SAVED" >"$tmp/saved/own"
printf 'find quick\nsite md5.test 10.76.0.2\nend\n' >"$tmp/in"
ip netns exec dck-c iptables -Z OUTPUT
t0="$(now_ms)"
LIMIT=180 start_check --desync-strategies "$tmp/saved" -m 0x70000
took=$(($(now_ms) - t0))
at_least=$((($(accepted) - 5) * 200))
grep '^found ' "$tmp/out" >"$tmp/found"
n="$(wc -l <"$tmp/found")"
echo "     $n finds in $((took / 1000)) s, $(grep '^done' "$tmp/out"), $(grep '^progress' "$tmp/out" | tail -n 1)"
check "a_search_finds_what_the_site_opens_for: exit" 0 "$RC"
check "a_search_finds_what_the_site_opens_for: ten and the saved one, or one more in the other slot" yes "$(within 11 "$n" 12)"
check "a_search_finds_what_the_site_opens_for: every one carries tcp_md5" "$n" "$(cut -d' ' -f8- "$tmp/found" | grep -c 'tcp_md5')"
check "a_search_finds_what_the_site_opens_for: the lines are whole" "$n" \
    "$(awk '$2 == NR' "$tmp/found" | grep -cE '^found [0-9]+ [0-9]+ (new|known) [23] [23] [0-9]+ --lua-desync=')"
check "a_search_finds_what_the_site_opens_for: the saved one alone is known" "$SAVED" \
    "$(grep ' known ' "$tmp/found" | cut -d' ' -f8-)"
check "a_search_tells_how_far_it_is: it counts first" "progress 0 0" "$(head -n 1 "$tmp/out")"
check "a_search_tells_how_far_it_is: then the whole set" 1 "$(sed -n 2p "$tmp/out" | grep -cE '^progress 0 [1-9][0-9]{2}$')"
check "a_search_tells_how_far_it_is: once a second at most" yes "$(within 4 "$(grep -c '^progress' "$tmp/out")" $((took / 1000 + 3)))"
check "a_search_tells_the_site_first" "site md5.test closed 0 3" "$(grep '^site' "$tmp/out" | tail -n 1)"
check "a_search_ends_with_a_word" "done enough" "$(tail -n 1 "$tmp/out")"
check "a_search_opens_five_connections_a_second_at_most: $took ms" yes "$(within $at_least $took 180000)"
check "a_search_opens_five_connections_a_second_at_most: there were many" yes "$(within 4000 $at_least 180000)"
check "every_packet_of_a_search_carries_the_mark" 0 "$(count dck-c OUTPUT unmarked)"

start_peer "window.test=window-dpi,shut.test=window-rst,quiet.test=silent-all"
WARM="--lua-desync=wssize:wsize=1:scale=1:warm"
{ echo "site window.test 10.76.0.2"; echo "site quiet.test 10.76.0.2"
    line 1 "$WARM --payload=tls_client_hello --lua-desync=multidisorder:pos=1,midsld"; line 2 "$WARM"; line 3 "$SPLIT"; echo end; } >"$tmp/in"
start_check
check "a_check_warms_the_filter_up" "cell 1 window.test end 3 3
cell 2 window.test end 3 3
cell 3 window.test end 0 1" "$(grep '^cell . window.test end' "$tmp/out" | sort)"
check "a_warm_up_that_nobody_answers_is_a_loss" "cell 1 quiet.test end 0 1
cell 2 quiet.test end 0 1" "$(grep '^cell [12] quiet.test end' "$tmp/out" | sort)"
cp "$tmp/in" "$tmp/warm.in"
{ echo "site quiet.test 10.76.0.2"; line 1 "$WARM"; echo end; } >"$tmp/in"
before="$(grep -c '^NAME quiet.test' "$tmp/peer.out")"
start_behind
i=0
while [ $i -lt 400 ] && [ "$(grep -c '^NAME quiet.test' "$tmp/peer.out")" -lt $((before + 4)) ]; do sleep 0.05; i=$((i + 1)); done
CP="$(child)"
t0="$(now_ms)"
kill -TERM "$CP"
i=0
while [ $i -lt 100 ] && [ -e "/proc/$CP" ]; do sleep 0.02; i=$((i + 1)); done
took=$(($(now_ms) - t0))
CP=""
wait $J
check "a_signal_ends_a_warm_up_at_once: $took ms" "yes 1" "$(within 0 $took 500) $(cat "$tmp/rc")"
check "a_signal_ends_a_warm_up_at_once: it was under way" "site quiet.test closed 0 3" "$(tail -n 1 "$tmp/out")"
cp "$tmp/warm.in" "$tmp/in"
CAPS=-net_raw
start_check
CAPS=""
check "a_warm_up_that_cannot_be_sent_is_no_loss" "cell 1 window.test unsent 0 0
cell 2 window.test unsent 0 0" "$(grep '^cell [12] window.test' "$tmp/out" | sort)"
printf 'find quick\nsite shut.test 10.76.0.2\nend\n' >"$tmp/in"
ip netns exec dck-c sysctl -qw net.ipv4.tcp_timestamps=2 || skip "tcp_timestamps"
ip netns exec dck-s tc qdisc add dev vs root netem delay 100ms || skip "netem"
LIMIT=300 start_check
ip netns exec dck-s tc qdisc del dev vs root
ip netns exec dck-c sysctl -qw net.ipv4.tcp_timestamps=1
check "a_search_finds_the_warm_up" "0 1" "$RC $(grep '^found ' "$tmp/out" | cut -d' ' -f5- | grep -cE "^[23] [23] [0-9]+ $WARM --lua-desync=multidisorder:pos=midsld\$")"
echo "     $(grep -c '^found ' "$tmp/out") finds, $(tail -n 2 "$tmp/out" | paste -sd ' ')"
check "a_search_finds_the_warm_up: nothing else opens it" 0 "$(grep '^found ' "$tmp/out" | grep -vc ':warm')"
check "the_time_of_a_find_counts_its_warm_up: 100 ms for each SYN and each first answer" yes "$(within 400 "$(sed -n 's/^found [0-9]* [0-9]* new [23] [23] \([0-9]*\) .*/\1/p' "$tmp/out")" 2000)"

start_peer "md5.test=md5-first,open.test=answer,quiet.test=silent-all"
printf 'site open.test 10.76.0.2\nfind full\nend\n' >"$tmp/in"
start_check
check "an_open_site_needs_no_search" "0 done none 0" "$RC $(tail -n 1 "$tmp/out") $(grep -c '^found' "$tmp/out")"
check "an_open_site_needs_no_search: the site" 1 "$(grep '^site' "$tmp/out" | tail -n 1 | grep -cE '^site open.test open [1-3] [1-3]$')"

ip netns exec dck-s iptables -I INPUT -d 10.76.0.2 -p tcp --syn --dport 443 -j REJECT --reject-with tcp-reset
start_check
ip netns exec dck-s iptables -D INPUT 1
check "a_search_without_a_connection_is_silent" "0 site open.test silent 0 0 done silent" \
    "$RC $(grep -v '^progress' "$tmp/out" | tail -n 2 | paste -sd ' ')"

CAPS=-net_raw
printf 'find quick\nsite md5.test 10.76.0.2\nend\n' >"$tmp/in"
start_check
CAPS=""
check "a_search_that_cannot_send_says_so" "0 done unsent" "$RC $(tail -n 1 "$tmp/out")"
check "a_search_tells_its_last_count_before_the_word: ten, or one more in the other slot" yes \
    "$(within 10 "$(tail -n 2 "$tmp/out" | head -n 1 | sed -n 's/^progress \([0-9]*\) .*/\1/p')" 11)"

printf 'find full\nsite quiet.test 10.76.0.2\nend\n' >"$tmp/in"
start_behind
i=0
while [ $i -lt 100 ] && ! grep -q '^NAME quiet.test' "$tmp/peer.out"; do sleep 0.1; i=$((i + 1)); done
sleep 1
check "a_search_opens_two_connections_at_once" 2 "$(grep -c '^NAME quiet.test' "$tmp/peer.out")"
check "a_full_search_plays_the_full_set" 1 "$(grep -cE '^progress 0 [1-9][0-9]{3}$' "$tmp/out")"
CP="$(child)"
t0="$(now_ms)"
kill -TERM "$CP"
i=0
while [ $i -lt 100 ] && [ -e "/proc/$CP" ]; do sleep 0.05; i=$((i + 1)); done
check "a_signal_ends_a_search_at_once" yes "$(within 0 $(($(now_ms) - t0)) 2000)"
CP=""
wait $J
check "a_signal_ends_a_search_at_once: exit" "1 0" "$(cat "$tmp/rc") $(grep -c '^done' "$tmp/out")"

start_peer "turns.test=open-between:4:12"
printf 'find full\nsite turns.test 10.76.0.2\nend\n' >"$tmp/in"
t0="$(now_ms)"
(LIMIT=150 start_check; echo "$RC" >"$tmp/rc"; times >"$tmp/times")
took=$(($(now_ms) - t0))
cpu="$(tail -n 1 "$tmp/times")"
check "a_site_that_turns_ends_a_search" "0 done turned" "$(cat "$tmp/rc") $(tail -n 1 "$tmp/out")"
check "a_site_that_turns_ends_a_search: it opened for one before" yes "$(within 1 "$(grep -c '^found' "$tmp/out")" 4)"
check "a_search_waits_30_s_before_it_calls_a_site_turned: $took ms" yes \
    "$(within $((($(accepted) - 5) * 200 + 30000)) $took 150000)"
check "a_search_sleeps_while_it_waits: cpu $cpu" 1 "$(echo "$cpu" | grep -c '^0m[0-9]\.[0-9]*s 0m[0-9]\.')"

stopped_reader() {
    ip netns exec dck-c python3 -I -c '
import fcntl, os, select, subprocess, sys, time
lines, cmd = int(sys.argv[1]), sys.argv[2:]
r, w = os.pipe()
fcntl.fcntl(w, 1031, 4096)
if not lines:
    os.write(w, bytes(4096))
p = subprocess.Popen(cmd, stdout=w)
os.close(w)
for _ in range(lines):
    os.read(r, 4096)
select.select([r], [], [], 10)
time.sleep(1)
waits = p.poll() is None
p.terminate()
try:
    print("waits" if waits else "gone", "exit", p.wait(2))
except subprocess.TimeoutExpired:
    p.kill()
    print("hangs")
' "$1" "$BIN" --desync-check --desync-blobs "$tmp/w/blobs" <"$tmp/in" 2>"$tmp/err"
}
{ echo "site reset.test $RESET"; line 1 "$SPLIT"; echo end; } >"$tmp/in"
check "a_signal_ends_it_when_nobody_reads: a full pipe" "waits exit 1" "$(stopped_reader 0)"
check "a_signal_ends_it_when_nobody_reads: only done is left" "waits exit 1" "$(stopped_reader 3)"
check "a_signal_ends_it_when_nobody_reads: no reason is made up" "" "$(cat "$tmp/err")"

before="$(accepted)"
refused() {
    start_check
    check "bad_input_plays_nothing: $1, exit" 2 "$RC"
    check "bad_input_plays_nothing: $1" "" "$(cat "$tmp/out")"
    check "bad_input_plays_nothing: $1, the reason" 1 "$(grep -cF -- "$2" "$tmp/err")"
}
GOOD="site rutracker.org 104.21.32.39"
{ echo "$GOOD"; line 1 "$SPLIT"; } >"$tmp/in"
refused "no end" 'the input ends before "end"'
{ echo "$GOOD"; line 1 "$SPLIT"; line 42 "--lua-desync=nosuch"; echo end; } >"$tmp/in"
refused "a strategy that does not parse" "strategy 42: "
{ echo "$GOOD"; line 5 "--lua-desync=fake:blob=missing.bin:tcp_md5 $SPLIT"; echo end; } >"$tmp/in"
refused "a file nobody uploaded" "strategy 5: "
{ echo "$GOOD"; line 6 "$SPLIT"; line 6 "--lua-desync=multisplit:pos=2"; echo end; } >"$tmp/in"
refused "a number twice" "a strategy number comes twice"
{ echo "$GOOD"; line 6 "$SPLIT"; built 6 silver:1; echo end; } >"$tmp/in"
refused "a number of a text for a built-in one" "a strategy number comes twice"
for id in none silver:21 golden:0 quic:26 user:own silver; do
    { echo "$GOOD"; built 3 $id; echo end; } >"$tmp/in"
    refused "the built-in $id" "strategy 3: no built-in strategy $id"
done
{ echo "find quick"; echo "$GOOD"; built 1 silver:1; echo end; } >"$tmp/in"
refused "a search with a built-in strategy" "find takes one site and no strategy"
{ echo "$GOOD"; printf 'strategy 1 20\n%s\n' "$SPLIT"; echo end; } >"$tmp/in"
refused "a wrong length" "strategy 1: the text is not 20 bytes and a newline"
{ echo "$GOOD"; printf 'strategy 1 99\n%s\nend\n' "$SPLIT"; } >"$tmp/in"
refused "a text cut short" "strategy 1: the text is not 99 bytes and a newline"
{ echo "$GOOD"; printf 'strategy 1 16385\n%s\nend\n' "$SPLIT"; } >"$tmp/in"
refused "a text over the limit" "a strategy has a bad number or length"
{ echo "$GOOD"; printf 'strategy 129 36\n%s\nend\n' "$SPLIT"; } >"$tmp/in"
refused "a number over the limit" "a strategy has a bad number or length"
for h in 'a_b.test' 'a..test' "$(printf 'a\ttest')"; do
    { echo "site $h 10.76.0.2"; line 1 "$SPLIT"; echo end; } >"$tmp/in"
    refused "the name $h" "a site has a bad name"
done
{ echo "$GOOD"; echo "$GOOD"; line 1 "$SPLIT"; echo end; } >"$tmp/in"
refused "a site twice" "a site comes twice"
{ echo "site rutracker.org 104.21.32"; line 1 "$SPLIT"; echo end; } >"$tmp/in"
refused "a bad address" "a site has a bad address"
{ for i in 1 2 3 4 5 6; do echo "site s$i.test 10.76.0.2"; done; line 1 "$SPLIT"; echo end; } >"$tmp/in"
refused "six sites" "too many sites"
{ line 1 "$SPLIT"; echo end; } >"$tmp/in"
refused "no site" "no site or no strategy"
{ echo "$GOOD"; echo end; } >"$tmp/in"
refused "no strategy" "no site or no strategy"
{ echo "$GOOD extra"; line 1 "$SPLIT"; echo end; } >"$tmp/in"
refused "a word too many" 'a line is neither a site, a strategy, a built-in one, find nor "end"'
{ echo "find all"; echo "$GOOD"; echo end; } >"$tmp/in"
refused "a set nobody knows" "find takes quick, full or quic"
{ echo "find quick"; echo "find full"; echo "$GOOD"; echo end; } >"$tmp/in"
refused "two searches" "find comes twice"
{ echo "find quick"; echo "$GOOD"; echo "site reset.test $RESET"; echo end; } >"$tmp/in"
refused "a search on two sites" "find takes one site and no strategy"
{ echo "find quick"; echo end; } >"$tmp/in"
refused "a search on no site" "find takes one site and no strategy"
{ echo "find quick"; echo "$GOOD"; line 1 "$SPLIT"; echo end; } >"$tmp/in"
refused "a search with a strategy" "find takes one site and no strategy"
{ echo "$GOOD"; line 1 "$SPLIT"; echo end; } >"$tmp/in"
for o in "-b lo" "-d tun9" "-t 5" "-A 1" "--desync-mem x" "--tcp-port 3600" "--desync" "--control" "--list" "--probe" "--insecure" "node"; do
    start_check $o
    check "no_other_option_goes_with_it: $o" "2 1" "$RC $(grep -cF -- '--desync-check takes --desync-blobs, --desync-strategies and --mark only' "$tmp/err")"
done
check "bad_input_plays_nothing: no connection" "$before" "$(accepted)"

if python3 -I -c 'import cryptography' 2>/dev/null; then
    start_quic() {
        [ -n "$QP" ] && { kill "$QP"; wait "$QP" 2>/dev/null; QP=""; }
        : >"$tmp/quic.out"
        ip netns exec dck-s env DSY_QHELLO=1 "$@" python3 -I "$HERE/desync-dpi-peer.py" --udp 10.76.0.2 443 --quic-dpi q.test >"$tmp/quic.out" 2>&1 &
        QP=$!
        i=0
        while [ $i -lt 50 ] && ! grep -q READY "$tmp/quic.out"; do sleep 0.2; i=$((i + 1)); done
    }
    start_peer "q.test=sni-dpi,free.test=answer"
    start_quic
    DECOY="--filter-udp=443 --lua-desync=fake:blob=stun:repeats=6"
    { echo "site q.test 10.76.0.2"; echo "site free.test 10.76.0.2"; echo "site shut.test $RESET"; line 1 "$DECOY"
        line 2 "--payload=quic_initial --lua-desync=udplen:increment=8"; line 3 "$SPLIT"; echo end; } >"$tmp/in"
    ip netns exec dck-c iptables -A OUTPUT -p udp --dport 443 -m mark ! --mark 0x70000 -m comment --comment plainudp
    start_check -m 0x70000
    last_of() { grep "^$1 " "$tmp/out" | tail -n 1; }
    check "each_kind_has_its_own_baseline: q.test" "site q.test closed 0 3
qsite q.test closed 0 3" "$(last_of 'site q.test'; last_of 'qsite q.test')"
    check "each_kind_has_its_own_baseline: free.test" "site free.test open|qsite free.test open" \
        "$(last_of 'site free.test' | cut -d' ' -f1-3)|$(last_of 'qsite free.test' | cut -d' ' -f1-3)"
    check "a_port_without_quic_is_silent" "qsite shut.test silent 0 0" "$(last_of 'qsite shut.test')"
    check "a_quic_strategy_opens_the_site" "cell 1 q.test end 3 3" "$(last_of 'cell 1 q.test')"
    check "a_quic_strategy_that_changes_the_length_alone_loses" "cell 2 q.test end 0 1" "$(last_of 'cell 2 q.test')"
    check "a_tls_strategy_is_not_played_over_quic" "cell 3 q.test end 3 3" "$(last_of 'cell 3 q.test')"
    check "a_quic_strategy_is_not_played_over_tcp: cells" "q.test q.test q.test shut.test" \
        "$(grep '^cell' "$tmp/out" | awk '{ print $2, $3 }' | sort -u | cut -d' ' -f2 | tr '\n' ' ' | sed 's/ $//')"
    check "a_quic_strategy_opens_the_site: every datagram carries the mark" 0 "$(count dck-c OUTPUT plainudp)"
    before="$(accepted)"
    { echo "site q.test 10.76.0.2"; line 1 "$DECOY"; echo end; } >"$tmp/in"
    start_check
    check "quic_alone_leaves_tcp_alone" "0 cell 1 q.test end 3 3 done" "$RC $(tail -n 2 "$tmp/out" | tr '\n' ' ' | sed 's/ $//')"
    check "quic_alone_leaves_tcp_alone: no connection and no line" "$before 0" "$(accepted) $(grep -c '^site' "$tmp/out")"

    start_quic DSY_FIRST=1 DSY_HOLD_MS=30
    { echo "site q.test 10.76.0.2"; built 1 quic:25; n=2; while [ $n -le 25 ]; do built $n quic:$((n - 1)); n=$((n + 1)); done; echo end; } >"$tmp/in"
    start_check
    check "a_built_in_quic_strategy_plays_by_its_id" "0 cell 1 q.test end 3 3" "$RC $(last_of 'cell 1 q.test')"
    check "a_built_in_quic_strategy_plays_by_its_id: every one had its turn" 25 "$(grep -E ' (end|unsent) ' "$tmp/out" | grep -c '^cell')"
    check "a_built_in_quic_strategy_plays_by_its_id: some of the table open, some do not" "yes yes" \
        "$(grep '^cell' "$tmp/out" | grep -v '^cell 1 ' | awk '/ end 3 3$/ { w = 1 } / end 0 1$/ { l = 1 } END { print (w ? "yes" : "no"), (l ? "yes" : "no") }')"

    printf 'find quic\nsite q.test 10.76.0.2\nend\n' >"$tmp/in"
    ip netns exec dck-c iptables -Z OUTPUT
    t0="$(now_ms)"
    LIMIT=400 start_check -m 0x70000
    grep '^found ' "$tmp/out" >"$tmp/found"
    n="$(wc -l <"$tmp/found")"
    echo "     $n finds in $((($(now_ms) - t0) / 1000)) s, $(grep '^done' "$tmp/out"), $(grep '^progress' "$tmp/out" | tail -n 1)"
    check "a_quic_search_finds_what_opens" "0 1" "$RC $(tail -n 1 "$tmp/out" | grep -cE '^done (none|enough|turned)$')"
    check "a_quic_search_finds_what_opens: at least one" yes "$(within 1 "$n" 105)"
    check "a_quic_search_finds_what_opens: every one is for quic" "$n" \
        "$(grep -cE '^found [0-9]+ [0-9]+ (new|known) [23] [23] [0-9]+ --filter-udp=443 --lua-desync=' "$tmp/found")"
    check "a_quic_search_finds_what_opens: it was closed without one" "qsite q.test closed 0 3" "$(last_of 'qsite q.test')"
    check "a_quic_search_finds_what_opens: no line about tcp and no connection" "0 $before" "$(grep -c '^site' "$tmp/out") $(accepted)"
    check "a_quic_search_finds_what_opens: the whole set" "progress 0 105" "$(sed -n 2p "$tmp/out")"
    check "a_quic_search_finds_what_opens: every datagram carries the mark" 0 "$(count dck-c OUTPUT plainudp)"
    check "the_time_of_a_quic_try_is_measured" "$n" "$(awk '$7 >= 30 && $7 < 1000' "$tmp/found" | wc -l)"
    check "the_built_in_quic_strategy_is_known" "--filter-udp=443 --lua-desync=fake:blob=quic_initial:repeats=6" \
        "$(grep ' known ' "$tmp/found" | cut -d' ' -f8-)"

    printf 'find quic\nsite shut.test %s\nend\n' "$RESET" >"$tmp/in"
    start_check
    check "a_port_without_quic_ends_silent" "0 qsite shut.test silent 0 0 done silent" \
        "$RC $(grep -v '^progress' "$tmp/out" | tail -n 2 | paste -sd ' ')"
    kill "$QP" 2>/dev/null
    wait "$QP" 2>/dev/null
    QP=""
elif [ -n "${CI:-}" ]; then
    check "quic_cases_run_on_ci: python3 cryptography is installed for the QUIC cases" yes no
fi

check "no_file_is_written" "$WAS" "$(seen_files)"

echo "desync-check: $pass passed, $fail failed"
[ "$fail" = 0 ] && [ "$pass" -gt 0 ]
