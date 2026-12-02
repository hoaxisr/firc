#!/bin/sh
set -eu
T=${TUNVLESS:-out/tunvless}
EP=${TTENDPOINT:-out/ttendpoint/release/trusttunnel_endpoint}
[ -x "$EP" ] || { echo "tt-tun: SKIPPED — no TrustTunnel endpoint at $EP (TTENDPOINT=...). Not a failure."; exit 0; }
for c in unshare nsenter ip openssl python3 curl; do
    command -v $c >/dev/null 2>&1 || { echo "tt-tun: SKIPPED — needs $c. Not a failure."; exit 0; }
done
unshare -rn true 2>/dev/null || { echo "tt-tun: SKIPPED — no user namespaces. Not a failure."; exit 0; }
W=$(mktemp -d)
trap 'rm -rf "$W"' EXIT
T=$(readlink -f "$T")
EP=$(readlink -f "$EP")
cp tests/tt-tun-in.sh "$W/in.sh"
cd "$W"
TUNVLESS=$T TTENDPOINT=$EP unshare -rn sh "$W/in.sh"
