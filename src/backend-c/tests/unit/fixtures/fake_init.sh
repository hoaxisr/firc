#!/bin/sh
r=no
m=no
[ -e "$FAKE_INIT_DIR/result" ] && r=yes
[ -e "$FAKE_INIT_DIR/installing" ] && m=yes
printf '%s result=%s marker=%s cwd=%s\n' "$*" "$r" "$m" "$PWD" >> "$FAKE_INIT_LOG"
