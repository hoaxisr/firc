# Node selection

Selection modes, URL checks, check cadence, bandwidth ranking, connection resets, and idle pause for tunnels in fircd and tunvless.

## Multi-URL probing

A tunnel with one check URL of up to 256 bytes on a domain or IPv4 host and no custom status filter stays on the single-URL probe path. Strict HTTP(S) probing handles multiple URLs, status filters, URLs longer than 256 bytes, and IPv6 literal hosts.

| what | where | value | behavior |
|---|---|---|---|
| URL count | `urlcheck.c` | 1 to 8 | deduplicated in order and probed in parallel |
| URL format in config | `tconfig.c` | up to 512 bytes, ASCII | http:// or https:// only; rejects spaces, control bytes, credentials, and fragments; domain, IPv4, or `[IPv6]`; optional port 1 to 65 535 |
| accepted statuses | `urlcheck.c` | `*`, 100 to 599, or ranges | separated by `,` or `/` |
| request shape | `urlcheck.c` | HEAD, no redirects | sends `Connection: close` and `Accept-Encoding: identity` |
| per-URL timeout | `urlcheck.c` | tunnel timeout | each URL has its own budget; the first failure cancels sibling probes |
| reported timing | `urlcheck.c` | max across URLs | delay is at least 1 ms; handshake is -1 when unavailable |

## Latency mode and quality window

The default mode keeps list order with failback enabled and an 8 s probe timeout. Latency mode ranks reachable nodes by a smoothed delay window instead of list position.

| what | where | value | when it applies |
|---|---|---|---|
| failback | `tconfig.c` | false (cannot be true) | latency mode |
| probe timeout | `tconfig.c`, `pool.c` | 5 s default, 1 to 60 s | startup probes, active checks, reserve rounds, and TCP pre-checks (capped at 3 s) |
| idle pause | `tconfig.c`, `pool.h` | 1 800 s in latency mode, 0 in order mode | 0 disables; otherwise at least interval (set explicitly when interval exceeds 1 800 s in latency mode) |
| switch margin | `pool.h`, `pool.c` | 50 ms default, 0 to 10 000 ms | challenger must beat the active node by more than this |
| sample window | `pool_qual.h` | 6 samples | kept per candidate |
| hard sample | `pool_qual.c` | failure or delay >= timeout / 2 | counts as both hard and bad |
| bad sample | `pool_qual.c` | hard, or >= max(3 * baseline, baseline + 4 * margin) | two bad samples mark a candidate unstable |
| baseline update | `pool_qual.c` | 0.875 * baseline + 0.125 * delay | updated on good samples only |
| auto-rebase | `pool_qual.c` | 6/6 bad, 0 hard, max < 2 * min, median > baseline | adopts a steady latency shift and clears bad marks |
| recovery | `pool_qual.c` | 0 bad with at least 2 samples | clears the unstable flag |

The candidate score drops the single worst sample when at least two exist, then takes mean plus twice the mean absolute deviation rounded to milliseconds.

Rebalancing ranks candidates by group check URL health first (fewer failing group checks wins), then quality tier (stable reachable, unstable reachable, unprobed or unreachable), then score. When both the active node and a challenger are unstable, the required margin widens to the larger of the configured margin and half the best score so shared degradation does not cause flapping. Rebalancing only swaps nodes with equal group check URL health; moving off a node that fails a group check waits for verification of the replacement first.

## Split check cadence

Setting an active check interval shorter than the main interval checks active slots on the shorter period and probes reserves in rounds on the main interval. IPv6 reachability checks stay on the main interval.

After a failure on an active slot, the pool pauses 1 s and sends one confirmation probe if that node was previously reachable or another live reserve exists. During a total outage with no live candidates left, the pool runs one full sweep and then backs off until the next main interval, a network change, a wake event, or a selection change.

When an active node becomes unstable and a stable reserve is free, the pool tests up to three candidates. A replacement must pass two stable probes 1 s apart, and the pool rechecks candidate availability, slot state, and group check health after each wait. A network change bypasses cached reserve freshness (half the main interval) once so post-handoff latency is measured right away.

## Bandwidth selection

Background bandwidth ranking downloads a bounded byte range over HTTP(S) from a static file or CDN, independently of manual iperf3 tests. Setting a bandwidth URL requires latency mode (explicit order mode is rejected) and uses the same 512-byte ASCII URL rules as custom check URLs.

| what | where | value | behavior |
|---|---|---|---|
| strategy | `tconfig.c`, `pool_bw.c` | `throughput` (default) or `qualify` | corridor ranking by latency, or minimum Mbps gate |
| speed corridor | `tconfig.c`, `pool_bw.c` | 20% default, 1 to 100% | throughput floor is `best / (1 + percent / 100)` |
| minimum speed | `tconfig.c`, `pool_bw.c` | optional in `throughput` (0 off); 50 Mbps default, 1 to 10 000 in `qualify` | minimum Mbps to pass admission |
| sweep interval | `tconfig.c`, `pool_bw.c` | 21 600 s default, 300 to 86 400 s | verdicts expire after twice this interval |
| probe timeout | `tconfig.c`, `bwtest.c` | 10 s default, 1 to 60 s | per-node download limit |
| sample size | `tconfig.c`, `bwtest.c` | 32 MiB default, 1 to 256 MiB | byte cap per probe via HTTP Range GET |
| confirmations | `tconfig.c`, `pool_bw.c` | 2 default, 1 to 5 | probes for initial admission or demotion |
| active recheck period | `tconfig.c`, `pool_bw.c` | 600 s default, 60 s to sweep interval | used when adaptive rechecks are enabled |

Probes run one at a time per process with a 1 s pause before each request, no redirects, and no compression. A sample succeeds on HTTP 200 or 206 with at least 1 MiB received. Hitting the per-node timeout after 1 MiB still records a valid sample from received bytes and elapsed time; cancelling the tunnel discards the probe.

HTTP 429 is inconclusive. It stops further confirmation attempts for that node while the outer sweep continues, preserving any prior verdict and its original expiry timestamp. If the node had no prior verdict, the pool records the timestamp at 0 Mbps so expiry runs from that point.

First sweeps probe newly added nodes up to the confirmation count; later sweeps take 1 probe per reachable node and skip nodes without latency history. Changing the node list aborts stale in-flight sweeps while keeping verdicts for surviving nodes.

Under throughput, candidates inside the speed corridor are ranked by latency quality tier and switch margin; after the first full sweep finishes, measured speed still governs ranking even if every node falls below an optional minimum. Under qualify, only admitted nodes above the minimum remain eligible and are ranked by latency.

When adaptive rechecks are enabled, the pool remeasures active nodes on the active recheck period and tracks each node's cycle peak. A node enters confirmation after a probe error, a speed below the minimum, a drop below the corridor relative to the fastest other node in throughput mode, or a drop below half its cycle peak.

After consecutive failing probes equal to the confirmation count, recovery tests up to three live reserves, re-picking the best untested candidate after each probe (including challengers for other slots when multiple nodes are active and the corridor shifts), then runs one rebalance pass. If the degraded node still wins without error, its peak resets to the current speed so recovery does not repeat every cycle.

## Connection reset

The interrupt policy controls existing client flows when a node leaves an active slot. Packet header inspection distinguishes QUIC from plain UDP, so non-QUIC UDP on port 443 follows the UDP column rather than the QUIC column.

| condition | off | dead (default) | degraded | all |
|---|---|---|---|---|
| live node, moderate jitter or switch inside corridor | kept | kept | kept | all reset |
| live node, slow and jittery without severe lag | kept | kept | kept | all reset |
| live node, latency-only storm (every node unstable) | kept | kept | kept | all reset |
| live node, fresh non-429 bandwidth drop, error, or lost admission | kept | kept | TCP, QUIC reset; UDP kept | all reset |
| live node, severely unstable (2 or more hard samples), replaced by a stable node | kept | kept | TCP, QUIC reset; UDP kept | all reset |
| live node, failing group check URL | kept | TCP, QUIC reset; UDP kept | TCP, QUIC reset; UDP kept | all reset |
| dead active node | kept | all reset | all reset | all reset |
| removed node | kept | kept | kept | all reset |

Internal pool references stay intact under off and on moves that reset no client flows, and reset on moves that drop TCP and QUIC or on unrecorded slot failures.

## Idle pause

When an idle pause is configured, background checks stop after that many seconds without traffic. Outgoing and incoming traffic, including spliced TCP flows, refreshes a cached monotonic second without per-packet syscalls.

If traffic resumes after at least one main interval of sleep, active slots and reserve rounds become due immediately. Pending confirmation checks and expired deferred group check reports finish before the pool sleeps.

## Load on mipsel

Startup probing in latency mode runs 10 workers by default (-j overrides 1 to 64); lowering -j caps peak memory from concurrent TLS handshakes on small routers. Order mode and standalone probes default to 1 worker.

Inside an encrypted tunnel, plain HTTP URLs for checks and bandwidth probes avoid nested TLS handshakes on CPUs without hardware crypto. On metered subscriptions, lower the sample size (for example 4 to 8 MiB) and raise the sweep interval (for example 21 600 to 43 200 s).

To measure bandwidth-probe CPU and RSS, run tunvless in control mode with one node link, a blank line, and the bwtest command, wait for the bw event with running set to false on stdout, and stop the process with SIGINT or SIGTERM (control mode stays alive on stdin EOF):

```sh
printf '%s\n\nbwtest\n' '<node-link>' | \
  /usr/bin/time -v ./tunvless --control -d tunvless0 -a 192.0.2.1/30 \
  --select latency --bw-url http://cdn.example.com/probe.bin --bw-sample-mib 4 --bw-timeout 10
printf '%s\n\nbwtest\n' '<node-link>' | \
  /usr/bin/time -v ./tunvless --control -d tunvless0 -a 192.0.2.1/30 \
  --select latency --bw-url https://cdn.example.com/probe.bin --bw-sample-mib 4 --bw-timeout 10
```
