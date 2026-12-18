# Desync2 flow-only netns e2e harness (PR-4)

`run-netns.sh` implements the manual, flow-only Desync2 topology from the
PR-4/5 plan §5.3.  The harness adds only new files under `tests/desync2/`;
Makefile/CI hooks are additive, and existing D1 fixtures/scripts and
production `tunvless`/backend C are not modified by the harness.

## Files

| File | Purpose |
| --- | --- |
| `run-netns.sh` | dispatcher, netns/veth/iptables topology, test cases, teardown, artifacts |
| `peer.py` | server-side fixtures: raw stream/TLS ClientHello parser, real `tls-server`, `server-first`, UDP collector, informational AF_PACKET capture |
| `client.py` | client-side fixtures: deterministic TLS ClientHello (single/multi-record, with/without SNI), HTTP GET/POST/CONNECT, real TLS via Python `ssl`, server-first, UDP/QUIC probe |
| `d2netlib.py` | deterministic TLS/HTTP builders and independent frozen-semantics parser/expected-tlsrec calculator (selftest) |
| `verify.py` | assertions over client/peer JSON results |
| `fixtures/d2_tlsrec.snap` | additional flow-only snapshot fixture (71 D1 + 1 D2 `tlsrec` strategy); see `fixtures/README.md` |
| `run-raw-netns.sh` | PR-5 privileged raw netns harness (`selftest`/`flow`/`raw`/`all`); uses the same topology and helpers as `run-netns.sh` plus raw capture/fd-watcher checks |
| `rawcap.py` | PR-5 raw helper: `selftest`, runtime raw/repair capability probe, detailed AF_PACKET frame capture (checksums/seq/ack/flags/options/payload), `/proc` raw-fd watcher, independent raw-plan reference and `verify-wire` assertions |
| `tests/fixtures/d2_raw_exec.snap` | executable consuming raw snapshot fixture (71 D1 + 1 D2 `fake`+`multisplit` strategy); see `../fixtures/README.md` |

## Usage

```sh
sh src/tunvless/tests/desync2/run-netns.sh selftest          # no root/network/binary
sudo sh src/tunvless/tests/desync2/run-netns.sh flow         # S5/N1/F4 flow matrix
sudo sh src/tunvless/tests/desync2/run-netns.sh ipv6         # optional IPv6 TCP flow check
sudo sh src/tunvless/tests/desync2/run-netns.sh d1           # D1 pinned + auto smoke
sudo sh src/tunvless/tests/desync2/run-netns.sh all          # flow + ipv6 + d1
TUNVLESS=out-desync2/tunvless D2_ARTIFACT_DIR=/tmp/art sh src/tunvless/tests/desync2/run-netns.sh flow
```

Without root the script re-execs itself in `unshare -Urmn` when available;
as root it uses `unshare -mn` so `/run` and the network namespace (and thus
`ip netns` names/links) are private and never touch the host network state.
If the environment lacks tools, user namespaces, `/dev/net/tun`, iptables
REDIRECT, or the binary lacks the manual D2 CLI (`--desync2-id`), the script
exits **77** with a clear `SKIP` reason and writes a `skip` result.  It also
never treats a skip as a pass when run from CI (`desync2_netns` job fails on
77).

Frozen CLI invocation used for direct manual D2 (no supervisor; no
`--desync2-await-start`):

```sh
tunvless --desync --desync2-id <d2:id> --desync2-snapshot-fd 198 --control \
  -d d20 -a 203.0.113.1/32 --tcp-port 3600 --tcp-pool 198.18.0.0/15
```

The snapshot fixture is passed verbatim through inherited read-only FD 198
(`198<fixture.snap` in a subshell).  Bad-config tests add `--desync2-reserve 1`
only when `--help` lists that option (otherwise an explicit skip check records
it, and the unknown option is still asserted to exit 2).

## Topology

```
d2c (client)                    d2r (router, tunvless)                 d2s (server)
 lo up                           lo up; TUN d20 / d10 / d11             lo up
 vcl 10.77.0.1/24  -- veth --   vr1 10.77.0.2/24   -- veth --            vs 10.78.0.2/24
 route 10.78.0.0/24 via .2       vr2 10.78.0.1/24 (WAN)                 fb2 10.79.0.2/24
                                 fb1 10.79.0.1/24 + fwmark 0xab0000 table 200
                                 iptables nat PREROUTING -i vr1 -p tcp \
                                   --dport 443/8443 -j REDIRECT --to-ports 3600
                                   --dport 444 -j REDIRECT --to-ports 3601 (D1)
                                   --dport 445 -j REDIRECT --to-ports 3602 (D1)
 IPv6: fd00:77::1/64 on vcl <> fd00:77::2/64 vr1; fd00:78::1/64 vr2 <> fd00:78::2/64 vs
```

`--tcp-port` REDIRECT lets the kernel TCP worker path accept the client flow and
dial the original destination `10.78.0.2:<port>` from the WAN.  UDP redirection
is not used: the UDP case adds `ip rule iif vr1 to 10.78.0.2 lookup 100` +
`ip route 10.78.0.2/32 dev d20 table 100` so UDP reaches the tunvless TUN stack
and must be refused/dropped (or routed only by an explicit fallback source
`10.79.0.1`), never dialed directly from `10.78.0.1`.  The IPv6 case routes
`fd00:78::2` from vr1 into TUN table 101 and binds the peer on `fd00:78::2:443`.

## Case coverage

`flow` (manual D2, `tests/fixtures/d2_flow.snap`, `tests/desync2/fixtures/d2_tlsrec.snap`):

- **split** (`1,midsld`, all TCP): single-record TLS ClientHello, ClientHello
  spread across 3 records (mixed record minor versions), HTTP GET, HTTP POST with
  2000-byte body, HTTP CONNECT, unknown SSH-like payload (collector
  `not_applicable`), and 2 MiB post-flight upload + 128 KiB reply.  Verified
  server-side complete stream SHA-256/length, TLS handshake/record parse,
  suffix hash, client reply hash, and exactly one server connection from the
  router WAN source.  Wire segmentation is captured on `vs` (AF_PACKET) into
  `frames.json` but never asserted.
- **server-first**: server banner arrives before any client byte; banner
  latency asserted only with a generous bound (3 s), echo round-trip verified.
- **real TLS**: Python `ssl` client/server handshake and application data
  through both the split and tlsrec strategies using an `openssl`-generated
  temp certificate.
- **tlsrec** (`sni+1,midsld`, port 443, `tls_client_hello` only): single-record
  and 3-record ClientHello leave the handshake bytes identical while new TLS
  record headers are emitted with the first record's version bytes; expected
  record lengths and full server stream hash are computed independently from
  the frozen d2flight semantics.  Real TLS also completes through `tlsrec`.
- **passthrough** (clean `not_applicable`, byte-identical server stream, one
  connection, no D1 fallback): valid ClientHello without SNI (anchored cuts
  unresolved), malformed TLS ClientHello, HTTP request with a TLS-only profile
  (payload mismatch), TLS to port 8443 with a port-443-only profile (port
  mismatch), and unknown binary payload.
- **UDP/QUIC**: generic UDP/443, real QUIC Initial/443 (`tests/quicinit.py` when
  `python3-cryptography` is present, else deterministic shape with a recorded
  skip check), generic UDP/8443.  A TCP listen-only peer on 443 asserts no
  connector socket opened; UDP peers assert no datagram from WAN `10.78.0.1`
  (fallback source `10.79.0.1` allowed); client outcome must be refusal/drop,
  never a reply.
- **sanity**: snapshot FD 198 closed after load; argv contains no
  `--desync2-await-start`/`--desync-mem`/`--desync-pin`; no `dsylearn` threads;
  no `.desync`/`.policy` files created.
- **F4 bad config + D1 coexistence**: corrupt/truncated/oversized (>2 MiB)
  snapshot, absent valid-format ID, malformed ID, missing snapshot FD,
  undersized/unknown reserve, raw-required strategy fixture (`d2_raw.snap`).
  Each must exit 2, emit no control `ready`, create no TUN `d20` (observed with
  `ip monitor link` and post-check).  A D1 pinned `tcp:0` tunnel stays alive
  with its `d10` device, no leftover D2 process remains in `d2r`, and the D1
  tunnel serves HTTP before and after the failed starts.

`ipv6`: flow-only split TLS stream over IPv6 from the client to `fd00:78::2`
through TUN, verifying byte-exact stream and reply with source `fd00:78::1`.
The whole case is skipped if the kernel cannot configure the IPv6 addresses or
forwarding; it does not fail when IPv6 setup is unavailable.

`d1`: D1 pinned `tcp:0` and D1 auto (`--desync-mem`) smoke through the same
router topology (HTTP byte-exact).  Existing `make e2e` suites remain untouched.

## Artifacts

`D2_ARTIFACT_DIR` (default `src/tunvless/out-desync2/artifacts/<case>`; CI uses
`$RUNNER_TEMP`) contains: `meta.txt` (commit/uname/tool versions/help capability/
fixture SHA-256), `stdout.log`, `stderr.log`, `tun.log`, `peer.log`, `result.json`
(`pass|fail|skip`, counts, per-check results), `frames.json` (aggregated
informational capture on the server veth), and `work/` (per-test client/peer
JSON, saved raw TLS streams, TLSREC raw streams, cert, bad-config control
events and `ip monitor` logs).

## Boundaries

- `run-netns.sh` is flow-only: raw strategies are only tested there for
  startup refusal.  Privileged raw tests live in the separate additive
  `run-raw-netns.sh` harness described below; none of the existing PR-4 flow
  scripts/helpers were changed by the raw harness.
- The harness is written against the frozen S5 CLI/behavior; it skips (77) if
  the binary has no `--desync2-id`, and fails clearly once the option exists
  but behavior is missing/wrong.
- `capture.pcap` is not produced (tcpdump is not required); `frames.json` holds
  normalized AF_PACKET information and is never used for pass/fail on segment
  boundaries.
- Bad-config inherited-FD closure is enforced by process exit and verified for
  a successful tunnel start (`/proc/<pid>/fd/198` absent after load); no
  ptrace/strace dependency is used for the failing-start cases.
- IPv6 TCP (`ipv6` case) skips cleanly if the kernel cannot configure the IPv6
  addresses/forwarding; it is exercised against the integrated PR-4 binary
  alongside `flow` and `d1` when the namespace has IPv6 enabled.
- `selftest` needs no binary or root. The full `flow`/`ipv6`/`d1` cases are
  intended for the integrated S5 `--desync2-id` binary and are run by the
  `desync2_netns` CI job / `make desync2-e2e`; `selftest` validates helper
  syntax, manifest hashes and netlib selftests independently.

# Desync2 privileged raw netns harness (PR-5)

`run-raw-netns.sh` is an additive PR-5 harness for the manual raw-execution
path.  It reuses the same netns topology, addresses and peer/client fixtures as
`run-netns.sh` (copied setup patterns; no PR-4 script edits) and adds the raw
fixture `tests/fixtures/d2_raw_exec.snap` (71 D1 + 1 executable consuming D2
raw strategy: `fake` blob with `tcp_seq=-1000` + consuming `multisplit`
positions `1,midsld`, TLS ClientHello on port 443, requirements `0x0f`).

## Usage

```sh
sh src/tunvless/tests/desync2/run-raw-netns.sh selftest     # no root/netns/binary
sudo sh src/tunvless/tests/desync2/run-raw-netns.sh flow    # focused flow-only D2 + D1 pinned regression
sudo sh src/tunvless/tests/desync2/run-raw-netns.sh raw     # privileged raw matrix
sudo sh src/tunvless/tests/desync2/run-raw-netns.sh all     # flow + raw
TUNVLESS=out-desync2/tunvless D2_ARTIFACT_DIR=/tmp/art sh src/tunvless/tests/desync2/run-raw-netns.sh raw
```

Requirements for `raw`: Linux with `ip`, `iptables` NAT REDIRECT, `python3`,
`timeout`, `/dev/net/tun`, and runtime raw capabilities probed in the router
namespace before any check: `CAP_NET_RAW` (`AF_INET` raw socket + `IP_HDRINCL`)
and `CAP_NET_ADMIN` + kernel TCP_REPAIR SEND-queue/`TCP_REPAIR_OFF_NO_WP`
success (no `TCP_REPAIR_OFF` fallback).  Without root the script re-execs in
`unshare -Urmn` when possible; as root it uses `unshare -mn` with a private
`/run`, private netns names and traps; host network state is never touched.
If tools/caps/kernel probe fail the raw case is skipped with exit 77 when it is
the only requested case (never counted as a pass in `result.json`).

The harness is written against the frozen `--desync2-id` CLI and PR-5 raw
semantics (direct mode, no `--desync2-await-start`):

```sh
tunvless --desync --desync2-id <d2:id> --desync2-snapshot-fd 198 \
  [--desync2-reserve 1048576] --control -d d20 -a 203.0.113.1/32 \
  --tcp-port 3600 --tcp-pool 198.18.0.0/15
```

`--desync2-reserve 1048576` is added only when `--help` advertises the option
(fixed upper bound >= the fixture estimate and <= 4 MiB).  Snapshot bytes are
passed verbatim through inherited read-only FD 198.

## Raw case coverage

- **Capability probe & startup**: independent `rawcap.py probe-caps` in `d2r`
  must report `raw_usable` bits `0x0f`; the manual raw tunnel must emit
  `ready` and create TUN `d20` (unlike flow-only builds raw startup requires
  raw caps, no fallback).  Process sanity: argv has FD 198/no await-start/no
  D1 flags, FD 198 closed after load, no `dsylearn` threads, no
  `.desync`/`.policy` files, host namespace free of `d20`/veth.
- **Raw execution (`d2_raw_exec.snap`)**: client sends a real deterministic
  TLS ClientHello (`sni www.example.com`) plus 512-byte suffix; peer receives
  the byte-exact stream and reply; `verify.py split-tls` checks server stream,
  handshake/suffix hashes and reply.  Simultaneously `rawcap.py capture` on
  server veth `vs` records detailed IPv4/TCP frames and `rawcap.py verify-wire
  --mode raw-exec` asserts:
  - first client→server data frame is the deterministic 36-byte fake blob at
    `seq = snd_nxt - 1000` (fake before any original prefix; original
    ClientHello record prefix never appears as a frame on the wire);
  - the three real replacement slices (`[0,1)`, `[1,midsld)`,
    `[midsld,len)`) follow in order at their expected sequence offsets and
    reassemble the exact original ClientHello, followed by suffix frames at
    the consumed prefix end;
  - every raw frame has valid IPv4/TCP checksums, IHL 5, DF=1, IP ID 0,
    inherited TTL/source/destination/ports, flags `PSH|ACK`, window 502,
    ack = server `rcv_nxt` (`SYN-ACK seq+1`), urgent 0, TS option iff
    timestamps were negotiated by SYN/SYN-ACK (constant TSval, TSecr 0), no
    MD5 option; no window-probe packet at `seq base-1` (NO_WP check);
  - fake/suffix handling never duplicates or omits stream bytes.
  A `/proc` watcher samples `pid/net/raw` inodes vs `/proc/pid/fd` during the
  attempt and after relay: active raw fds <= 1, zero raw fds/sockets left
  after relay, no per-connection fd growth.  (The 8-fd/512 KiB quotas and
  concurrent-attempt limits are unit-tested in `tests/d2rawmatch.c`; this e2e
  run observes one active attempt.)
- **Passthrough non-applicability**: TLS to port 8443 (profile port mismatch)
  and IPv6 TCP with SNI (raw-required strategy on IPv6) must pass through
  byte-exact with no fake/raw replacement frame on the wire and zero raw fds
  opened by the passthrough attempt (`verify.py passthrough-tls` +
  `rawcap.py verify-wire --mode passthrough` + fd watcher).  IPv6 setup skips
  cleanly if the kernel cannot configure `fd00::/64`.
- **Negative startup cases with D1 pinned coexistence**: a D1 pinned `tcp:0`
  tunnel on `d10` serves HTTP before and after the failing raw starts; corrupt
  `d2_raw_exec.snap`, the fake-only non-consuming `d2_raw.snap`, an undersized
  `--desync2-reserve 1` (when supported), and a raw startup with capabilities
  dropped to `nobody` via util-linux `setpriv` (or the root setuid helper on
  BusyBox systems whose `setpriv` lacks `--reuid`; skipped when the namespace
  cannot switch uid) must each exit 2, emit no control `ready`, emit a valid
  JSON `bad_config` event, and create no TUN `d20` (observed via `ip monitor
  link` and post-check); no leftover D2 process remains in `d2r`.
- **Flow case**: focused flow-only regression on `d2_flow.snap` (split TLS +
  HTTP GET byte-exact) plus D1 pinned HTTP coexistence while the D2 tunnel is
  running.

## Raw artifacts and limitations

`D2_ARTIFACT_DIR` (default `src/tunvless/out-desync2/artifacts/raw-<case>`)
contains the same `meta.txt` (now including raw cap probe JSON), `stdout.log`,
`stderr.log`, `tun.log`, `peer.log`, `result.json`, `frames.json`
(aggregated detailed captures) and `work/` (per-test `frames-*.json` with
full parsed TCP/IP fields/payload hashes, `verify-wire-*.json`,
`fdwatch-*.json`, `caps*.json`, bad-config events/logs).

Limitations / notes:

- **S8 integration**: the PR-5 S8 raw execution path is integrated in the
  tunvless production build (`d2boot`/`d2engine`/`d2dial`/`d2raw`/`d2caps`),
  and the privileged raw netns case runs against that binary.  If the harness
  is pointed at an older flow-only binary, raw startup refuses with a
  `flow-only` `bad_config` reason and the raw case skips with exit 77 (distinct
  from missing caps: the independent caps probe must have succeeded first).
- **Same-profile tlsrec/split + raw gap**: PR-5 S7 deliberately rejects a
  single profile mixing flow stages (`tlsrec`/`split`) with raw stages as
  `UNSUPPORTED`; `d2_raw_exec.snap` is raw-only and avoids this undefined
  contract.  No mixed-profile fixture is generated; this remains a documented
  PR-5/S8 scope gap.
- **RST/failure injection**: the deterministic raw happy-path capture/wire
  assertions and startup refusals are covered; a server RST mid-raw-plan and
  old-kernel/no-NO_WP live behavior are not deterministically injected by this
  netns script (RST/abort/lease cleanup are unit-tested with fake I/O in
  `d2rawmatch`; kernel probe covers NO_WP availability).
- **Mark/SO_BIND route inheritance**: raw frames are checked for inherited
  source/destination/TTL/ports and same interface path (`vs`); explicit
  `SO_MARK`/fallback-table mark routing is not asserted end-to-end here (unit
  vectors cover `d2_raw_attrs_read`/`d2_raw_sock_open` inheritance).
- The raw harness requires the new fixture manifest SHA (`d2_raw_exec.snap`);
  `selftest` validates all manifest hashes and the fixture ID without root.
