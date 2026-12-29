# Limits

Every hard cap in `fircd`, with its value and what happens when it is reached.

## The pool

At the shipped defaults these bite in table order; a group takes another chunk when its first fills.

| what | where | value | when it is reached |
|---|---|---|---|
| groups with a chunk | `FIRC_MARK_MAX_GROUPS`, `mark.h` | 255 | the mark field is eight bits: enabling another group fails with `FIRC_ERR_LIMIT`, and it stays out of the kernel |
| live entries (a name holds up to 8, one per real address) | `maxNames`, config | 65 536 | a new name is answered with the blackhole address, never with the real one; an extra entry of a known name is left out of the answer |
| addresses | pool and chunk size, config | 129 794 (v4 `198.18.0.0/15` in 511 usable `/24` chunks of 254) | the group's chunks are full and no chunk is free: same as above |
| a name's idle life | derived: twice `ttlClamp`, at least 1 h | 1 h | the mapping is reclaimed and its address can be reused |
| TTL handed to clients | `ttlClamp`, config | 5 min | longer TTLs are clamped to it |
| v6 chunks | generated ULA `/48`, `/64` chunks | 65 535 | not reachable before the limits above |

## conntrack

A flush bounds its allocation and its time on the DNS thread.

| what | where | value | when it is reached |
|---|---|---|---|
| entries deleted per family, per flush | `FIRC_CT_MAX_HITS`, `conntrack.c` | 4 096 | the rest wait for the next group flush or full rebuild pass; the startup stale-mark sweep leaves them |
| one dump datagram | `FIRC_CT_RECVBUF`, `conntrack.c` | 32 KiB | the dump is abandoned, drained and reported; nothing is deleted from a partial read |
| one delete request | `FIRC_CT_REQBUF`, `conntrack.c` | 1 KiB | that entry is skipped |
| a flow's original tuple | `FIRC_CT_TUPLE_MAX`, `conntrack.c` | 128 B | counted as an overflow, not as "not ours" |
| a flush's own requests and answers | `FIRC_CT_FLUSH_BUDGET_MS`, `conntrack.c` | 1 s | the flush stops and reports it did not finish; deletions so far stay |
| draining an abandoned dump | `FIRC_CT_DRAIN_BUDGET_MS`, `conntrack.c` | 500 ms | the drain gives up; the next flush may get `EBUSY` until the kernel finishes |
| a flush, wall clock | the two above | 1.5 s | the drain is charged after the budget, not out of it |

## The API

Applies to both the HTTP port and the Unix socket.

| what | where | value | when it is reached |
|---|---|---|---|
| concurrent connections | `FIRC_HTTPD_MAX_CONNS`, `httpd.h` | 64 | a new connection is closed at once |
| request headers | `FIRC_HTTPD_MAX_HEADER_BYTES`, `httpd.h` / `FIRC_HTTPD_MAX_REQ_HEADERS`, `httpd.c` | 8 KiB / 32 | 431 / later headers are ignored |
| request body | `FIRC_HTTPD_MAX_BODY_BYTES`, `httpd.h` | 1 MiB | 413 |
| routes, path segments, query params | `httpd.c` | 64 / 8 / 16 | route registration fails / longer paths do not match / later params are ignored |
| JWT token, subject, issuer | `jwt.h` | 1 KiB / 256 B / 64 B | longer claims are truncated |

## The DNS path

| what | where | value | when it is reached |
|---|---|---|---|
| in-flight queries | `maxConcurrent`, config | 100 | further queries are dropped, with a warning every 10 s; a query holds its slot until answered or timed out, so the ceiling is `maxConcurrent` / `timeout` queries per second while the upstream stalls (100 and 5 s: 20) |
| idle upstream connections | `maxIdleConns`, config | 10 | a new connection is opened instead |
| one message | `FIRC_DNS_MAX_MSG`, `dnswire.h` | 65 535 | the DNS wire limit |
| DoT servers / worker | `FIRC_DOT_SLOTS`, `FIRC_DOT_WORKER_STACK`, `dot.c` | 63 active URLs / lazy `256 KiB` worker | excess DoT URLs are dropped; when no `tls://` entry is configured, 0 worker threads and 0 `SSL_CTX` objects exist |
| DoT connection pool | `FIRC_DOT_MAX_CONNS` / `FIRC_DOT_MAX_TOTAL_CONNS` / `FIRC_DOT_MAX_INFLIGHT` / `FIRC_DOT_IDLE_MS`, `dot.c` | 4 TLS connections per `(url, mark)`, 8 with draining ones / 64 pipelined queries per conn / 60 s idle | extra queries wait in the pool queue up to query deadline; idle connections close after 60 s while keeping the session ticket |
| regex match / recursion | `FIRC_REGEX_MATCH_LIMIT` / `DEPTH_LIMIT`, `match.c` | 10^6 / 10^4 | PCRE2 gives up and the rule does not match |

## Elsewhere

| what | where | value | when it is reached |
|---|---|---|---|
| addresses a device selector considers for one host | `FIRC_DEVSEL_MAX_DEVICE_ADDRS`, `devices.h` | 64 | further addresses are not considered |
| ECMP next hops per route | `FIRC_NL_WATCHER_MAX_NEXTHOPS`, `netlink_watcher.h` | 8 | further next hops are not named |
| interface names pending a debounced refresh | `refresh_ifaces[8]`, `main.c` | 8 | everything is refreshed |
| captured `iptables` stderr | `FIRC_IPT_STDERR_CAP`, `executable_real.c` | 256 KiB | the rest is not kept |
| list body / redirects | `FIRC_SUB_FETCH_MAX_BODY_BYTES` / `FIRC_SUB_FETCH_MAX_REDIRECTS`, `sub_fetch.h` | 8 MiB / 5 | the fetch fails |
| one log line | `FIRC_LOG_LINE_MAX`, `log.c` | 1 KiB | the line is truncated silently |
| mark-field hint table | `hints[FIRC_MARK_MAX_GROUPS]`, `rtnl.c` | 255 | same ceiling as the groups |

## The node speed test

One iperf3 test at a time (`speedtest.c`): 20 s for the node's own tunnel to come up, 25 s per direction, iperf3's output capped at 256 KiB, the last 32 results kept in memory only.

## Node selection

How `tunvless` checks a tunnel's nodes (`urlcheck.c`, `pool.c`, `pool_qual.c`). Order mode is the default; latency mode is `select: latency`.

| what | where | value | when it is reached |
|---|---|---|---|
| check URLs of a tunnel | `checkUrls`, `FIRC_TUN_MAX_CHECK_URLS` in `tunnels.h`, `URLCHECK_MAX_URLS` in `urlcheck.h` | 8, up to 512 bytes each | the save is refused |
| accepted HTTP codes | `checkStatus`, `tconfig.c` | `*`, or up to 16 codes and ranges in under 64 bytes; unset: 200-299 | the save is refused |
| one check URL, no `checkStatus` | `opts.c` | a domain or IPv4 host, up to 256 bytes | checked as the global check URL is: http passes only on 204, https on any TLS answer; a longer URL or an `[IPv6]` host takes the multi-URL rules |
| one node check | `timeout`, `urlcheck.c` | 5 s in latency mode (1 to 60 s), 8 s in order mode | the check fails, however many URLs it has; one deadline covers every URL, and the first failing URL stops the rest; a first TLS hello with no answer is sent once more in a short form with a fresh timeout, so such a check can take twice as long |
| URLs asked at once in one check | `URLCHECK_PAR`, `urlcheck.h` | 4 | the rest wait their turn inside the same deadline |
| a multi-URL request | `urlcheck.c` | `HEAD`, no redirect followed | a code outside the accepted ones fails the URL; the check's delay is the slowest URL's |
| reserve checks per round, latency mode | `PL_LAT_ROUND_MAX`, `PL_LAT_ROUND_DEAD`, `pool.c` | 8, of them at most 2 nodes that do not answer; one of the 8 is kept for such a node when its retry is due | the rest wait for the next round; the next round starts one interval after this one ends |
| age of a measurement a move may use | `pool.c` | (interval + the last round's length) × max(2, ceil(live / 8) + 1); 7 in place of 8 while a reserve node does not answer | an older node is measured again before it can take a slot; a network change makes every measurement old |
| startup checks at once, latency mode | `POOL_LAT_JOBS`, `pool.h` | 4 | a finished check makes room for the next node; the tunnel starts as soon as `active` nodes passed, the results of the checks still running are dropped, and the first rounds measure the rest |
| quality window | `PL_QUAL_WIN`, `PL_QUAL_DEMOTE`, `pool_qual.h` | the last 6 checks of each node | older checks drop out; 2 bad checks in the window make the node unstable; a window of 2 or more checks with none bad makes it stable again |
| switch margin | `tolerance`, `pool.c` | 50 ms (0 to 10 000) | a reserve node takes a slot only when it is faster by more than this; when both are unstable, by more than half the reserve's score |
| idle pause | `idleTimeout`, `pool_idle_default` in `pool.c` | latency mode: the larger of 1 800 s and the interval; order mode: off | background checks stop until traffic returns; 0 turns the pause off, any other value is at least the interval |

A check is bad when it fails, takes half the timeout or more, or takes at least the larger of three times the node's
baseline and the baseline plus four times the margin. A node's score is the mean of its window without the worst
check, plus twice the mean absolute deviation.
Moves in latency mode go one per pool step, each after one IPv6 check of the new node (`PL_TIMEOUT6_S`, 4 s).

### Bandwidth check

Set by a tunnel's `bandwidth.url`; it needs latency mode (`tconfig.c`, `pool_bw.c`, `bwtest.c`).

| what | where | value | when it is reached |
|---|---|---|---|
| download sample | `sampleMiB` | 8 MiB (1 to 256) | the download stops there; a shorter one counts from 1 MiB |
| download time | `timeout` | 10 s (1 to 60 s) | with 1 MiB or more received the speed so far counts, with less the check fails |
| daily budget | `budgetMiB` | 256 MiB (8 to 16 384, at least one sample) | every byte received counts, headers and broken downloads too; no check starts that may go over it until the next UTC day |
| full sweep | `interval` | 21 600 s (300 to 86 400 s), or longer: a day times the answering nodes, divided by the samples the budget holds | a node is measured again when its result is this old; a node without a result goes first, and a result is dropped after two of these intervals |
| active node recheck | `selectedInterval`, only with `adaptive` | 600 s, or `interval` when that is shorter (60 s to `interval`); or longer: a day times the active nodes, divided by a quarter of the samples | the active nodes are measured again; the sweep leaves this quarter to them, and a budget below 4 samples has no rechecks |
| check under user load | `pool_bw.c` `BW_BUSY_MIN` | an eighth of the bytes the check got, at least 128 KiB | a slower or failed check with more user traffic than this leaves the old result while that is valid, but its bytes count |
| checks to drop an active node | `confirmations` | 2 (1 to 5) | the node changes state after this many bad results in a row; one check decides for any other node |
| kept results | `<id>.bw`, `bwmem.h` `BWMEM_MAX` | 512 nodes, 10 778 bytes | the oldest result is forgotten; a file that cannot be read stops the checks until the next UTC day |
| writes of that file | `pool_bw.c` `BW_AHEAD_SHARE` | one per 1/32 of the budget and one per run of checks | at the defaults about 60 a day at most, with 1 MiB samples and the largest budget about 3500 |
| speed corridor, `throughput` | `speedTolerance` | 20 % (1 to 100) | a slower node ranks after every node in the corridor |
| minimum speed | `minMbps` | `throughput`: none (0 to 10 000 Mbps); `qualify`: 50 Mbps (1 to 10 000) | a slower node is not accepted |

### Connection resets

`interrupt` says which open connections are reset when a slot changes its node; `dead` is the default.

| the slot's old node | `off` | `dead` | `degraded` | `all` |
|---|---|---|---|---|
| answers, a better one took its place | kept | kept | kept | reset |
| lost its speed, or has 2 failed or very slow checks in the window and a stable node replaced it | kept | kept | TCP and QUIC reset | reset |
| fails a group's check URL | kept | TCP and QUIC reset | TCP and QUIC reset | reset |
| does not answer | kept | reset | reset | reset |
| left the list | kept | kept | kept | reset |

## Control mode

`tunvless --control`, as fircd runs it (`docs/control.md`).

| what | where | value | when it is reached |
|---|---|---|---|
| active nodes | `CTL_ACTIVE_MAX`, `opts.h` | 8 (64 without `--control`) | exit 2 |
| one node list or `nodes` command | `VLESS_CTL_NODES_MAX`, `vlink.h` | 4 MiB of lines | the later lines are refused `too_long` |
| `refused` events per list or command | `CTLN_REFUSED_MAX`, `ctlnodes.h` | 4096 | the rest are not sent; the ack's count stays exact |
| node numbers per process | `NODES_CHUNK` × `NODES_CHUNKS`, `nodes.c` | 1 048 576 | refused `no_room`; numbers are never freed |
| resolved host names per process | `PIN_MAX`, `trdial.c` | 1024 | one `pins_full`; nodes with new names are left out until a restart |
| inbounds | `IB_MAX`, `ctlinb.h` | 16 | refused `limit` |
| inbound user and password | `ctlinb.c` | 255 bytes each, decoded | refused `malformed`, as is a line with only one of them |
| lines of one `inbounds` command | `IB_LINES`, `ctlinb.c` | 4096 | refused `too_long` |
| check URLs | `URLCHECK_MAX_URLS`, `urlcheck.h` | 8 | exit 2 |
| one event line | `control.c` | 1024 bytes with the newline | strings are cut first (names to 100 bytes on input, a code's arg to 63, `refused.why` to 127, others to 255, then each JSON string to about 300 bytes); a line still too long is not sent |

## Subnet rules

| what | where | value | when it is reached |
|---|---|---|---|
| subnet rules without a protocol (prefix length 1 or more) | one `hash:net` set per group and family, `setnl.c` | about 30 bytes a prefix in the kernel (0.70 MB at 23 300, 2.92 MB at 100 000); no per-packet cost that grows with the count | a kernel without `ip_set`, `hash:net` or the `set` match refuses the group: it is left out of netfilter and has no chain; its names still get fake addresses and die on the pool's unreachable route, while traffic to its real prefixes is not marked and takes the main route, as for any group the kernel refuses |
| subnet rules with a protocol, and `/0` | two `mangle` rules each (one jump for a group with a selector) | about 0.4 us a rule per packet on MT7621, walked by every forwarded packet | keep them to hundreds |

### Measured on the bench unit

MT7621, 254 MB, kernel `4.9-ndm-5`; 23 300 IPv4 prefixes of eight lengths in a scratch `mangle` chain, jumped
from `PREROUTING` only while `ping -c 20 127.0.0.1` ran; the cost per packet is half the RTT gain. Script:
`tools/bench/run_subnet_sets.sh`. Rules were loaded by `iptables-restore --noflush` and the set by `ipset restore`, not by fircd. "Lines in the chain" is the line count of `iptables -S` on the scratch chain: it includes the `-N` line and leaves out B2's sub-chain, which is why C reads 3.

| shape | lines in the chain | kernel table | load | a foreign `iptables -N` | per packet |
|---|---|---|---|---|---|
| A: MARK and CONNMARK rule per prefix | 46 601 | 17.73 MB | 7.0 s, 39 MB RSS | 1.2-1.5 s | +18.7 ms |
| B: MARK per prefix, one CONNMARK at the end | 23 302 | 9.33 MB | 4.0 s, 22 MB RSS | 0.66 s | +10.9 ms |
| B2: `-d <cidr> -j <sub-chain>` per prefix | 23 301 | 3.54 MB | 2.2 s, 10 MB RSS | 0.36 s | +9.7 ms |
| C: one `hash:net` set and two rules | 3 | set 0.47 MB | 1.4 s set + 0.05 s | 0.02 s | within noise (+0.01 ms) |

At 2 000 prefixes: A +1.65 ms, B +0.86 ms, B2 +0.68 ms, C +0.04 ms. The walk is linear in the rule count. Not
measured in that run: IPv6, aarch64 and big-endian mips.

The daemon itself on the same unit, a group whose list holds the prefixes (lengths /22 to /32), beside four
other groups with sets:

| | no such group | 23 300 prefixes | 100 000 prefixes |
|---|---|---|---|
| lines in `mangle` | 219 | 224 | 224 |
| the set | - | 0.70 MB | 2.92 MB |
| list request to the set in the kernel | - | 1.7 s | 6.0 s |
| `fircd` VmHWM / VmRSS | 12.9 / 12.9 MB | 26.2 / 21.4 MB | 66.4 / 36.8 MB |
| `ping -c 20 127.0.0.1`, avg | 0.50 ms | 0.50 ms | 0.52 ms |

A restart brings every group back, the 23 000-prefix one included, 1.4 s after the start. While the
100 000-line list was applied one API request waited 2.3 s. The daemon keeps about 200 bytes a subnet rule in
its own memory, which is the peak above.

## Not bounded

Bounded only indirectly, by a cap above.

| what | where | value | when it is reached |
|---|---|---|---|
| rules per group | `FIRC_HTTPD_MAX_BODY_BYTES`, `httpd.h` | 1 MiB of JSON per `PUT /groups` | 413 |
| a list rule's length | `firc_rule_is_usable` | none | a long rule is cut off in log lines that quote it |
| a list's rules | `FIRC_SUB_FETCH_MAX_BODY_BYTES`, `sub_fetch.h` | 8 MiB of list text | the fetch fails |
