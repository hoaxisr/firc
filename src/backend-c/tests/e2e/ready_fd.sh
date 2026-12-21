#!/bin/sh
set -u
HERE=$(cd "$(dirname "$0")" && pwd)
BE=$(cd "$HERE/../.." && pwd)
SAN=address,undefined,float-cast-overflow

if [ "${FIRC_READY_E2E_INNER:-}" != 1 ]; then
    make -s -C "$BE" BUILD=sanitize OPT="-O1 -g -fsanitize=$SAN -fno-omit-frame-pointer" \
        LDFLAGS="-fsanitize=$SAN" build/sanitize/fircd >/dev/null || exit 1
    T=$(mktemp -d)
    mkdir -p "$T/up" "$T/work"
    FIRC_READY_E2E_INNER=1 unshare -Urmn sh -c "mount -t tmpfs tmpfs /run && \
        mount -t overlay overlay -o lowerdir=/etc,upperdir=$T/up,workdir=$T/work /etc && \
        exec sh '$HERE/ready_fd.sh'"
    rc=$?
    chmod -R u+rwx "$T" 2>/dev/null
    rm -rf "$T"
    exit $rc
fi

FIRCD=$BE/build/sanitize/fircd
export UBSAN_OPTIONS=halt_on_error=1:print_stacktrace=1
W=$(mktemp -d)
export FIRC_TUNNELS_CACHE_DIR="$W/cache" FIRC_UPDATE_DIR="$W/update" FIRC_HWID_PATH="$W/hwid"

cleanup() {
    rm -rf "$W"
}
trap cleanup EXIT
trap 'exit 1' INT TERM

ip link set lo up
mkdir -p /etc/firc
cat > /etc/firc/firc.conf <<EOF
configVersion: 0.7.0
app:
  httpWeb:
    enabled: false
  dnsProxy:
    host:
      address: "127.0.0.1"
      port: 13621
    upstream:
      address: 127.0.0.1
      port: 15353
    disableRemap53: true
  netfilter:
    iptables:
      chainPrefix: FIRC_
  link: [lo]
EOF
cat > /etc/firc/groups.yaml <<EOF
configVersion: 0.7.0
groups: []
EOF
printf 'configVersion: [\n' > /etc/firc/bad.conf

python3 - "$FIRCD" <<'PY'
import os
import select
import signal
import socket
import subprocess
import sys
import time

FIRCD = sys.argv[1]
CONFIG = "/etc/firc/firc.conf"
SOCK = "/run/firc/firc.sock"


def spawn(config=CONFIG, extra=()):
    read_end, write_end = os.pipe()
    argv = [FIRCD, "--config", config, "--ready-fd", str(write_end), *extra]
    proc = subprocess.Popen(
        argv,
        pass_fds=(write_end,),
        stdin=subprocess.DEVNULL,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    os.close(write_end)
    return proc, read_end


def read_until_eof(fd, timeout=30):
    end = time.monotonic() + timeout
    data = b""
    while True:
        left = end - time.monotonic()
        if left <= 0:
            raise AssertionError("timed out waiting for readiness or EOF")
        ready, _, _ = select.select([fd], [], [], left)
        if not ready:
            raise AssertionError("timed out waiting for readiness or EOF")
        chunk = os.read(fd, 16)
        if chunk == b"":
            return data
        data += chunk


def wait_http(proc, timeout=30):
    end = time.monotonic() + timeout
    while time.monotonic() < end:
        if proc.poll() is not None:
            return False
        try:
            sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            sock.settimeout(1)
            sock.connect(SOCK)
            sock.sendall(b"GET /api/v1/system/settings HTTP/1.1\r\nHost: firc\r\nConnection: close\r\n\r\n")
            answer = sock.recv(64)
            sock.close()
            if answer.startswith(b"HTTP/1.1 200"):
                return True
        except OSError:
            pass
        time.sleep(0.1)
    return False


def stop(proc):
    if proc.poll() is None:
        proc.send_signal(signal.SIGTERM)
    try:
        return proc.wait(timeout=15)
    except subprocess.TimeoutExpired:
        proc.kill()
        return proc.wait()


def kill_leftover(proc):
    if proc.poll() is None:
        proc.kill()
        proc.wait()


# Success: one byte '1', then EOF, and only then the daemon serves its API.
proc, ready_fd = spawn()
try:
    data = read_until_eof(ready_fd, 30)
    assert data == b"1", f"expected one readiness byte, got {data!r}"
    assert wait_http(proc, 30), "daemon did not serve its API after readiness"
    rc = stop(proc)
    assert rc == 0, f"clean stop expected 0, got {rc}"
finally:
    os.close(ready_fd)
    kill_leftover(proc)

# Fatal startup error before readiness: fd closes without a byte and the process exits non-zero.
proc, ready_fd = spawn(config="/etc/firc/bad.conf")
try:
    data = read_until_eof(ready_fd, 30)
    assert data == b"", f"fatal startup must not send readiness, got {data!r}"
    rc = proc.wait(timeout=30)
    assert rc > 0, f"fatal startup expected a non-zero exit, got {rc}"
finally:
    os.close(ready_fd)
    kill_leftover(proc)

# A closed read end produces EPIPE: the daemon must survive (no SIGPIPE death) and keep serving.
proc, ready_fd = spawn()
os.close(ready_fd)
try:
    assert wait_http(proc, 30), "daemon died or did not start after the readiness write failed"
    assert proc.poll() is None
    rc = stop(proc)
    assert rc == 0, f"clean stop after readiness write failure expected 0, got {rc}"
finally:
    kill_leftover(proc)

# CLI validation: malformed or closed descriptors and the one-shot --purge are rejected with exit 2.
for bad in ("abc", "999999"):
    result = subprocess.run(
        [FIRCD, "--config", CONFIG, "--ready-fd", bad],
        stdin=subprocess.DEVNULL,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        timeout=30,
    )
    assert result.returncode == 2, f"--ready-fd {bad}: expected exit 2, got {result.returncode}"

read_end, write_end = os.pipe()
try:
    proc = subprocess.Popen(
        [FIRCD, "--purge", "--ready-fd", str(write_end)],
        pass_fds=(write_end,),
        stdin=subprocess.DEVNULL,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    os.close(write_end)
    write_end = -1
    assert read_until_eof(read_end, 30) == b"", "--purge must not report readiness"
    assert proc.wait(timeout=30) == 2, "--purge with --ready-fd expected exit 2"
finally:
    if write_end >= 0:
        os.close(write_end)
    os.close(read_end)

print("ready_fd e2e: ok")
PY
