#!/bin/sh
set -eu
T=${TTLINKMATCH:-out/tests/ttlinkmatch}
H=${TTHARNESS:-}
if [ -z "$H" ]; then
    command -v cargo >/dev/null 2>&1 || { echo "tt-links: SKIPPED — no TTHARNESS and no cargo. Not a failure."; exit 0; }
    TD=${TTHARNESS_TARGET:-out/ttharness}
    cargo build --release -q --manifest-path tests/ttharness/Cargo.toml --target-dir "$TD" ||
        { echo "tt-links: SKIPPED — the harness did not build (network?). Not a failure."; exit 0; }
    H="$TD/release/ttharness"
fi
command -v python3 >/dev/null 2>&1 || { echo "tt-links: SKIPPED — needs python3. Not a failure."; exit 0; }
W=$(mktemp -d)
trap 'rm -rf "$W"' EXIT
python3 tests/ttlink-gen.py "$H" tests/ttlink-exported.txt > "$W/vectors.h"
if ! diff -u tests/ttlink-vectors.h "$W/vectors.h"; then
    echo "tt-links: FAIL — tests/ttlink-vectors.h no longer matches the official decoder"
    exit 1
fi
"$T" > "$W/match.log" 2>&1 || { tail -20 "$W/match.log"; echo "tt-links: FAIL — ttlinkmatch"; exit 1; }
tail -1 "$W/match.log"
echo "tt-links: ok — the vectors match the official decoder and ttlinkmatch passes"
