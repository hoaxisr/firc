#!/bin/sh
set -u
REPO="$(cd "$(dirname "$0")/../.." && pwd)"
BACKEND="$REPO/src/backend-c"
ARCH="${ARCH:-host}"
OUT="${OUT:-$REPO/.build/pinbench-$ARCH}"
CROSS="${CROSS:-$HOME/.cache/firc-cross}"
SDK_DL="${SDK_DL:-$HOME/.cache/firc-sdk/entware-sdk-mipsel-3.4_gcc-8.4.0_glibc-2.27.Linux-x86_64/dl}"
NAMES="${NAMES:-20000}"
RUNS="${RUNS:-30}"

SRCS="$REPO/tools/bench/pinbench.c"
for f in tunnels/tpins.c rules/snapshot.c rules/match.c rules/wildcard.c rules/hosts.c rules/hostsval.c \
    rules/devices.c fakeip/pool.c fakeip/addr.c fakeip/cfrange.c fakeip/ula.c config/models.c config/id.c \
    util/err.c logging/log.c logging/logrep.c logging/events.c util/rand.c util/utf8.c tunnels/tunproto.c \
    util/ifacename.c util/atomic_write.c dns/resolver_addr.c; do
    SRCS="$SRCS $BACKEND/src/$f"
done
INC="-I$BACKEND/include -I$BACKEND/../tunvless/src/proto/vless -I$BACKEND/../tunvless/src/desync"
mkdir -p "$OUT" || exit 1

if [ "$ARCH" = host ]; then
    CC="${CC:-cc}"
    $CC -std=c11 -O2 -D_POSIX_C_SOURCE=200809L $INC -o "$OUT/pinbench" $SRCS -lpcre2-8 -lcjson -lpthread || exit 1
    RUN=""
else
    CC="$CROSS/bin/$ARCH-linux-gnu-gcc"
    DEPS="$OUT/deps"
    if [ ! -d "$DEPS/pcre2-10.47" ]; then
        mkdir -p "$DEPS" && tar -C "$DEPS" -xjf "$SDK_DL/pcre2-10.47.tar.bz2" && tar -C "$DEPS" -xzf "$SDK_DL/cJSON-1.7.19.tar.gz" || exit 1
        (cd "$DEPS/pcre2-10.47/src" && cp config.h.generic config.h && cp pcre2.h.generic pcre2.h &&
            cp pcre2_chartables.c.dist pcre2_chartables.c) || exit 1
        mkdir -p "$DEPS/inc/cjson" && cp "$DEPS/cJSON-1.7.19/cJSON.h" "$DEPS/inc/cjson/" || exit 1
    fi
    P="$DEPS/pcre2-10.47/src"
    PSRC=""
    for f in auto_possess chartables chkdint compile compile_cgroup compile_class config context convert dfa_match \
        error extuni find_bracket maketables match match_data match_next newline pattern_info script_run \
        ord2utf serialize string_utils study substitute substring tables ucd valid_utf xclass; do
        PSRC="$PSRC $P/pcre2_$f.c"
    done
    $CC -std=c11 -O2 -D_POSIX_C_SOURCE=200809L -DHAVE_CONFIG_H -DSUPPORT_UNICODE -DPCRE2_CODE_UNIT_WIDTH=8 -DPCRE2_STATIC \
        $INC -I"$P" -I"$DEPS/inc" -o "$OUT/pinbench" $SRCS $PSRC "$DEPS/cJSON-1.7.19/cJSON.c" \
        -lpthread || exit 1
    RUN="$CROSS/bin/qemu-$ARCH -L $CROSS/root/usr/$ARCH-linux-gnu"
fi

echo "# $ARCH, $($CC --version | head -1)"
for rules in 1 8; do
    $RUN "$OUT/pinbench" "$NAMES" "$rules" "$RUNS" || exit 1
done
