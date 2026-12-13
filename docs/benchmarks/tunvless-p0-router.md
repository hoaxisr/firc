# tunvless P0 router A/B

The experimental Entware packages ship both candidate paths. They use the
buffered relay and a single kernelTcp owner by default. Use a test router and
a LAN client that is separate from the router. Keep the REALITY node, HTTPS
origin and traffic generator fixed for the entire comparison.

## Choose a package

Use the IPK whose architecture matches the active Entware feed. Run
`uname -a` and `opkg print-architecture` on the router. The package matrix
covers `mips-3.4_kn`, `mipsel-3.4_kn` and `aarch64-3.10_kn`. Save a matching
baseline IPK and a copy of `/opt/etc/firc` before installation. Verify the
SHA-256 of both IPKs against the build's checksums. Install the selected IPK
with `opkg install /tmp/<filename>.ipk` and verify `fircd --version` and
`tunvless --version`. The package's post-install hook restarts FIRC.

## Isolate the variables

Configure one REALITY Vision node and enable kernelTcp on the tested tunnel.
Use the same destination routing and node selection throughout. Keep
`STEER_TUN_THREADS=1` for every variant. Set these environment variables on a
manual service restart.

| Variant | `STEER_VISION_SPLICE` | `STEER_KERNEL_TCP_WORKERS` |
| --- | ---: | ---: |
| Baseline | 0 | 1 |
| Vision splice | 1 | 1 |
| Multicore | 0 | 4 |
| Both | 1 | 4 |

```sh
STEER_TUN_THREADS=1 STEER_VISION_SPLICE=1 STEER_KERNEL_TCP_WORKERS=4 \
  /opt/etc/init.d/S99firc restart
```

Check the options on the tested tunnel process. Find its PID from
`ps` or `pidof tunvless` and match its device name in `/proc/PID/cmdline`.
Only export the following keys when collecting results.

```sh
tr '\000' '\n' < "/proc/$pid/environ" |
  grep -E '^STEER_(TUN_THREADS|VISION_SPLICE|KERNEL_TCP_WORKERS)='
```

For baseline use the upstream-built IPK first, then repeat with the
experimental IPK and both options disabled to check dormant overhead. Run
each variant at least three times, rotating the order. Record the router
model, kernel, CPU frequency or governor, temperature where available,
firmware, package versions, link speed and offload configuration.

## Generate the same HTTPS workload

On a WAN host reachable through the REALITY node, use the repository's
[Vision test origin](../../src/tunvless/tests/vision-origin.py) with a certificate
for the test hostname. Pass the corresponding CA file to curl on the LAN client.

```sh
python3 src/tunvless/tests/vision-origin.py 0.0.0.0 8443 origin.crt origin.key
```

On a Linux LAN client set `ORIGIN_ADDR` to that WAN host's IPv4 address and
`ORIGIN_HOST` to the certificate hostname. Keep the same random body across
restarts. Repeat this block for each worker setting and stream count. Each run
starts one download and one upload per stream and verifies the byte counts and
the upload digest.

```bash
set -euo pipefail
streams=4
bytes=$((32 * 1024 * 1024))
[ -e body.bin ] || dd if=/dev/urandom of=body.bin bs=1048576 count=32
digest=$(sha256sum body.bin | cut -d ' ' -f1)
output=$(mktemp -d)
url="https://$ORIGIN_HOST:8443/?bytes=$bytes"
curl_args=(--silent --show-error --fail --noproxy '*' --http1.1 --tlsv1.3
  --cacert origin-ca.crt --resolve "$ORIGIN_HOST:8443:$ORIGIN_ADDR" --max-time 120)
pids=()
start=$(date +%s%N)
for ((i = 1; i <= streams; i++)); do
  curl "${curl_args[@]}" -o /dev/null -w '%{size_download} %{time_total}\n' \
    "$url" > "$output/down-$i" &
  pids+=("$!")
  curl "${curl_args[@]}" -H 'Expect: 100-continue' -T body.bin -o "$output/digest-$i" \
    -w '%{size_upload} %{time_total}\n' "$url" > "$output/up-$i" &
  pids+=("$!")
done
failed=0
for pid in "${pids[@]}"; do wait "$pid" || failed=1; done
end=$(date +%s%N)
((failed == 0))
for ((i = 1; i <= streams; i++)); do
  read -r downloaded _ < "$output/down-$i"
  read -r uploaded _ < "$output/up-$i"
  [[ $downloaded == "$bytes" && $uploaded == "$bytes" ]]
  [[ $(< "$output/digest-$i") == "$digest" ]]
done
awk -v bytes="$((bytes * streams))" -v ns="$((end - start))" \
  'BEGIN { printf "Throughput per direction %.1f Mbit/s\n", bytes * 8000 / ns }'
printf '%s\n' "$output"
```

## Measure

- Drive TLS 1.3 HTTPS upload, download and simultaneous upload and download
  from the LAN client. Use the same files at 1, 4, 8 and 16 concurrent
  connections. Check the HTTPS status, exact byte counts and upload digest.
  Use an independent WAN host or bridge for any netem settings. Record the
  configured RTT, loss, bandwidth and queue limit.
- To test sustained encrypted TCP, use iperf3 through the same route. For
  simultaneous load, run a forward client and a reverse client on two local
  server ports. Keep the two JSON reports and preserve failed native
  `--bidir` attempts separately. Plain iperf3 carries no inner TLS and tests
  the encrypted relay rather than the Vision direct path.
- At start and end, record the tested PID's `stat` CPU deltas and
  `VmRSS`/`VmHWM` from `status`, the total host system and softirq deltas
  from `/proc/stat`, and the retransmission deltas from `/proc/net/snmp`.
  Divide process CPU seconds by total received application GiB. Keep
  per-direction rates, plus p50/p95/p99 from repeated small HTTPS requests
  with an explicitly stated workload and sample count.
- During the transfer, sample the descriptor count under `/proc/PID/fd`
  and classify pipes via `readlink`. On cgroup-v2 systems, place only the
  tunnel in a dedicated memory-enabled subtree before it starts and sample
  `memory.stat` (`kernel`, `sock`, `slab`) and `memory.peak`. On older
  Keenetic kernels, record `/proc/meminfo` and `/proc/net/sockstat` with
  the router otherwise idle. Those counters describe the whole router.
  Keep process RSS and kernel charges in separate columns.

Check FakeIP, failover, short connections, long idle connections, mixed
UDP/IPv6 traffic and clean restart under each tested setting before comparing
resource usage. To restore an older baseline package at the end of the session,
use `opkg install --force-downgrade /tmp/<baseline>.ipk` and restart with the
original environment.
