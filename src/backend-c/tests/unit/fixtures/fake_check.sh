#!/bin/sh
printf '%s\n' "$@" >"$FAKE_CHECK_DIR/argv"
ls -l /proc/self/fd >"$FAKE_CHECK_DIR/fds"
cat >"$FAKE_CHECK_DIR/stdin"
echo $$ >>"$FAKE_CHECK_DIR/pids"
. "$FAKE_CHECK_DIR/say"
