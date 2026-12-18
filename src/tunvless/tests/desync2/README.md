# Desync2 flow-only netns e2e harness (PR-4)

`run-netns.sh` implements the manual, flow-only Desync2 topology from the
PR-4/5 plan §5.3.  It uses only new files under `tests/desync2/`; production
`tunvless`/backend C, D1 fixtures/scripts and the Makefile are not touched.

## Files

| File | Purpose |
| --- | --- |
| `run-netns.sh` | dispatcher, netns/veth/iptables topology, test cases, teardown, artifacts |
| `peer.py` | server-side fixtures: raw stream/TLS ClientHello parser, real `tls-server`, `server-first`, UDP collector, informational AF_PACKET capture |
| `client.py` | client-side fixtures: deterministic TLS ClientHello (single/multi-record, with/without SNI), HTTP GET/POST/CONNECT, real TLS via Python `ssl`, server-first, UDP/QUIC probe |
| `d2netlib.py` | deterministic TLS/HTTP builders and independent frozen-semantics parser/expected-tlsrec calculator (selftest) |
| `verify.py` | assertions over client/peer JSON results |
| `fixtures/d2_tlsrec.snap` | additional flow-only snapshot fixture (71 D1 + 1 D2 `tlsrec` strategy); see `fixtures/README.md` |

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

- PR-4 is flow-only: raw strategies are only tested for startup refusal.  No
  CAP_NET_RAW/raw repair netns tests or privileged raw script are included.
- The harness is written against the frozen S5 CLI/behavior; it skips (77) if
  the binary has no `--desync2-id`, and fails clearly once the option exists
  but behavior is missing/wrong.
- `capture.pcap` is not produced (tcpdump is not required); `frames.json` holds
  normalized AF_PACKET information and is never used for pass/fail on segment
  boundaries.
- Bad-config inherited-FD closure is enforced by process exit and verified for
  a successful tunnel start (`/proc/<pid>/fd/198` absent after load); no
  ptrace/strace dependency is used for the failing-start cases.
- IPv6 TCP (`ipv6` case) was not exercised end-to-end without the S5 manual D2
  binary; the case skips cleanly if the kernel cannot configure the IPv6
  addresses/forwarding.
- The S5 `--desync2-id` binary was not available while this harness was added.
  `selftest`, shell syntax, topology setup, helper fixtures, bad-config/F4 flow,
  UDP refusal setup/detection, D1 containment/coexistence and artifact
  generation were exercised with a scratch relay stub outside the repository;
  the D1 pinned/auto smoke (`d1` case) was additionally exercised against the
  branch's real D1 `tunvless` build in a Linux netns VM.
