#!/bin/sh
# opkg for the iperf3 install: its arguments appended, then FAKE_OPKG_MODE; a good install creates FAKE_IPERF3_PATH.
printf '%s\n' "$*" >> "${FAKE_OPKG_LOG:-/dev/null}"
case "$1/${FAKE_OPKG_MODE:-ok}" in
update/offline) echo ' * opkg_download: Failed to download http://bin.entware.net/mipselsf-k3.4/Packages.gz'; exit 1 ;;
update/*) echo 'Updated list of available packages'; exit 0 ;;
install/ok) echo 'Installing iperf3 (3.22-1) to root...'
    printf '#!/bin/sh\n' > "$FAKE_IPERF3_PATH"; chmod +x "$FAKE_IPERF3_PATH"; exit 0 ;;
install/nospace) echo ' * wfopen: /opt/lib/libiperf.so.0: No space left on device.' >&2; exit 255 ;;
install/offline) echo ' * opkg_install_cmd: Cannot install package iperf3.' >&2; exit 255 ;;
install/quiet) exit 0 ;;
install/hold) exec sleep 3600 ;;
esac
exit 1
