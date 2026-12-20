# Node selection

Selection modes, URL checks, check cadence, and idle pause for tunnels in fircd and tunvless.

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

## Idle pause

When an idle pause is configured, background checks stop after that many seconds without traffic. Outgoing and incoming traffic, including spliced TCP flows, refreshes a cached monotonic second without per-packet syscalls.

If traffic resumes after at least one main interval of sleep, active slots and reserve rounds become due immediately. Pending confirmation checks and expired deferred group check reports finish before the pool sleeps.

## Load on mipsel

Startup probing in latency mode runs 10 workers by default (-j overrides 1 to 64); lowering -j caps peak memory from concurrent TLS handshakes on small routers. Order mode and standalone probes default to 1 worker.

Inside an encrypted tunnel, plain HTTP check URLs avoid nested TLS handshakes on CPUs without hardware crypto.
