# Desync2 PR-5: raw execution contract and design record

This document records the implemented PR-5 behavior at branch `desync2/pr-5-raw`,
behavior HEAD `dabb3fb03a714677d59d39f2caee9de5c9d863f2`.  It is a docs-only
actualization: the code, tests, fixture, harness, and workflow were finalized
at `dabb3fb`; this update adds this contract and `PR-5-TEST-MATRIX.md` and
refreshes `PR-5-RAW-PROVENANCE.md` without changing behavior.  Reported check
counts are recorded separately in the test matrix as source-level/reported
context, not as rerun results by this documentation update.

Commit lineage from the PR-4 follow-up base through final PR-5 code:

`b264e0a -> 4c568db -> 4d6d40b -> 2b3d44b -> a411ff6 -> 95fd1b4 -> 363cd89 -> dabb3fb`

- `b264e0a` — PR-4 follow-up base (`fix(desync2): wake relay backpressure and clear tunvless warnings`), itself after PR-4 docs/cleanup `3da2b85`.
- `4c568db` — PR-5 S7 raw core (`d2caps`, `d2raw`, unit tests).
- `4d6d40b` — PR-5 S7 audit blockers (frozen raw semantics, golden reference script, tests).
- `2b3d44b` — PR-5 S8 tunvless raw execution wiring (`d2boot`, `d2engine`, `d2dial`, `d2flight`, tests).
- `a411ff6` — PR-5 backend static compatibility acceptance and test updates.
- `95fd1b4` — PR-5 `d2_raw_exec.snap` fixture, raw netns harness, `rawcap.py`, docs.
- `363cd89` — PR-5 CI raw netns job and qemu cross test list wiring.
- `dabb3fb` — PR-5 raw harness capture-clobber fix and strict/tidy/frame hardening.

## 1. Scope and PR-5 boundary

### 1.1 What PR-5 adds

PR-5 adds manual **IPv4 raw** Desync2 execution for an explicitly selected D2
strategy ID.  It extends the existing manual Desync2 path from PR-4 rather than
introducing a second bootstrap or supervision path:

- the same frozen PR-1 `FIRCSN01` snapshot bytes decoded by the JSON-free
  registry (`d2registry`), the same manual ID validation and requirement
  derivation, the same single inherited read-only snapshot FD **198**,
  `--desync2-id`, `--desync2-snapshot-fd`, optional `--desync2-reserve`, and
  `--desync2-await-start` supervisor contract;
- the same post-boot `d2_prepared`/`d2start` child handshake, the same 1 MiB
  process first-flight pool, one TCP fd per attempt, first-flight collection,
  plan-before-mutation discipline, relay ownership, and one-shot result model;
- the same supervisor B-4 reservation/single-flight/cache/rollback path in
  `fircd`; PR-5 changes no supervisor source.  Reservation accounting still
  comes from the PR-1 snapshot estimate; raw capability probing is strictly a
  child startup check.

PR-5 implements the S7 raw core (`d2caps.[ch]`, `d2raw.[ch]`) and wires it into
production `tunvless` (`d2boot`, `d2flight`, `d2engine`, `d2dial`, `main.c`
comment/description cleanup, `Makefile`).  Supported raw operations are
`fake`, `multisplit`, and `multidisorder`, with their PR-1 fields (`blob_asset`,
`pattern_asset`, positions, `seqovl`, `NODROP`, `repeats`, `delay_ms`,
`tcp_seq`, `tcp_ts`, `tcp_md5`).  Raw execution uses inherited IPv4/TCP route
attributes, a lazy AF_INET raw socket, TCP_REPAIR fixation with a single
original-prefix queue write and strict `TCP_REPAIR_OFF_NO_WP` exit, raw IPv4/TCP
frame construction with checksums, and the bounded nonblocking raw sender.

PR-5 also updates backend static compatibility (`strategy_compat.[ch]`,
`tunnel_strategy.[ch]`, `compat.c`, `tunnel_strategy.c`) so `fircd` accepts
every valid Desync2 entry whose requirements derivation succeeds, including
raw-required and mixed-profile strategies.  It is still static build-level
compatibility only: `fircd` performs no sockets, getsockopt probes, uname
checks, or privilege checks.

**Supersession:** PR-5 supersedes the PR-4 flow-only boundary wherever a raw
strategy is accepted.  `PR-4-CONTRACT.md`, `PR-4-PROVENANCE.md`, and
`PR-4-TEST-MATRIX.md` remain historical records of PR-4 behavior at
`64ddf65` / `3da2b85`; they are not re-labeled as PR-5 behavior.

### 1.2 Non-goals and explicit boundaries

- **Manual D2 only.**  No Auto D2 strategy selection, learner, policy, or
  candidate admission is added.  Auto remains the legacy Desync1 behavior
  (`--desync-mem`); D2 Auto/policy/frontend integration is PR-6 or later.
- **IPv4 raw only.**  No raw IPv6, UDP, or QUIC execution exists.  UDP/QUIC
  inputs are refused before socket/session/pool work by the existing dialer
  and registry paths.  A whole-IR raw-required strategy on an IPv6 flow is a
  clean `not_applicable` passthrough *before* any raw attribute read, plan,
  raw socket, or lease work (`d2_raw_strategy_passthrough_ipv6`).
- **No socket-only fallback.**  If a raw-required strategy lacks raw
  capabilities or its raw IR is non-consuming/unsupported/malformed, startup
  refuses with structured `bad_config`; it never skips raw stages or degrades
  to flow-only or a socket-only send.
- **Same-profile flow + raw remains an architecture gap.**  A single profile
  combining `tlsrec`/`split` with any raw stage (`fake`, `multisplit`,
  `multidisorder`) is rejected as `UNSUPPORTED` by `d2_raw_ir_check` at boot
  and by both planners before commit.  The byte-stream replacement length
  would differ from the original repair-queue prefix length (`consumed`), and
  the raw model has no rewritten TLS header store.  ENGINE task 5.5 (`tlsrec`
  before raw operations in one profile) is **not claimed complete** by PR-5.
- **Mixed IRs with separate profiles are supported.**  An IR may contain
  flow-only profiles (`{split}`, `{tlsrec}`, `{tlsrec, split}`) plus
  raw-consuming profiles.  Because whole-IR requirements include raw whenever
  any profile has raw stages, runtime raw capabilities are required at boot
  for the entire strategy.  On IPv4 the selected profile decides execution:
  flow-only profiles route to the flow planner; raw-only profiles route to the
  raw engine; same-profile flow+raw or unknown profiles are clean
  `LOCAL_ERROR_CLEAN`.  On IPv6 a mixed IR is also whole-IR raw-required and
  therefore takes clean `not_applicable` passthrough before mutation.
- **Raw stages are never silently skipped.**  A raw profile that structurally
  can never consume (for example fake-only or NODROP-only chains) causes
  `d2_raw_ir_check` to return `NON_CONSUMING` and is rejected at boot and
  cleanly refused/ignored before commit; the checked-in `d2_raw.snap` fixture
  is retained as that non-consuming refusal fixture.
- **Legacy D1 is unchanged.**  D1 manual/auto paths, argv, pinned slots, and
  e2e scripts are not modified by PR-5.  PR-4 flow-only profiles remain
  behaviorally unchanged and are covered by the unchanged flow engine tests
  and the focused netns flow regression.

### 1.3 Profile/strategy taxonomy

| Strategy/IR shape | Static backend compat (`fircd`) | Boot (`d2boot`, child) | IPv4 engine | IPv6 engine | Raw planner |
| --- | --- | --- | --- | --- | --- |
| Flow-only IR (`split`/`tlsrec`/`tlsrec+split` profiles only) | Compatible when valid + requirements derive OK | Accepted; never probes or consults raw caps | Selected flow profile goes to `d2flight`; no raw path | Normal flow behavior (existing IPv6 flow support) | N/A (`d2_raw_ir_check` OK, raw builder returns `NOT_APPLICABLE`) |
| Raw-only IR (raw stages only) | Compatible when valid + requirements derive OK | `d2_raw_ir_check` must be OK; one-shot caps probe must satisfy all required bits (flow + raw mask) | Selected raw profile goes to raw path | Whole-IR raw-required -> clean `not_applicable` before attrs/socket | Raw plan or clean `UNSUPPORTED`/`TOO_LARGE`/`INVAL`/`NON_CONSUMING`/`NO_TS` |
| Mixed IR: flow-only profile(s) + raw-only profile(s) | Compatible when valid + requirements derive OK | Whole-IR requirements include raw; `d2_raw_ir_check` OK; raw caps required | Selected profile classified explicitly: flow profile -> flow planner; raw profile -> raw path; no match -> clean NA | Whole-IR raw-required -> clean NA before mutation | Raw builder returns `NOT_APPLICABLE` for selected flow-only profile; plans selected raw profile |
| Same profile combining flow + raw stages | Compatible statically if PR-1 IR and derive succeed (build-level only) | Rejected at boot: `d2_raw_ir_check` -> `UNSUPPORTED`, structured `OTHER`/`strategy` refusal | Rejected before commit: selected profile classification returns unsupported -> `LOCAL_ERROR_CLEAN`; flow planner also `D2_PLAN_UNSUPPORTED` | Whole-IR raw-required -> clean NA before mutation | Builder rejects selected mixed profile `UNSUPPORTED` |
| Raw-required strategy on IPv6 flow | Compatible statically | Accepted if caps satisfied (caps are host/build-level check, not per-flow) | N/A | Clean `not_applicable` passthrough before attrs/peer/plan/socket/lease | Helper `d2_raw_strategy_passthrough_ipv6` is true for any raw bit |
| Raw-required strategy with non-consuming raw profile | Compatible statically if derive OK | Rejected `NON_CONSUMING` before pool/TUN/ready | N/A (same startup rejection) | N/A | `d2_raw_ir_check` `NON_CONSUMING` |
| Auto tunnel (`strategyMode` auto) | Legacy D1 behavior, no catalog needed | Existing D1 `--desync-mem` path | Legacy D1 | Legacy D1 | N/A (PR-6) |

## 2. Constants, limits, budgets, and storage

### 2.1 Engine and raw constants

| Constant | Value | Source | Meaning |
| --- | --- | --- | --- |
| `FIRC_D2_SNAPSHOT_FD` | `198` | `d2.h` | Inherited read-only snapshot FD for manual D2 (unchanged) |
| `D2_POOL_BYTES` | `1 MiB` | `d2.h` | Process first-flight pool (`d2_boot` allocates after all startup checks) |
| `D2_FLIGHT_MAX` | `64 KiB` | `d2.h` | Per-attempt first-flight/data quota; raw suffix also bounded by accepted length |
| `D2_PLAN_MAX` | `16 KiB` | `d2.h` | Per-attempt plan quota; raw plan metadata must fit |
| `D2_STEPS_MAX` | `256` | `d2.h` | Maximum flow plan steps and raw plan frames |
| `D2_QUANTUM_FRAMES` | `16` | `d2.h` | Maximum raw frames sent per `d2_raw_send_step`/attempt step pass |
| `D2_QUANTUM_BYTES` | `32 KiB` | `d2.h` | Maximum suffix bytes written per committed raw attempt step pass |
| `D2_RAW_ATTEMPT_DEADLINE_MS` | `1000 ms` | `d2.h` | Raw sender deadline added at the commit pass (`now_ms + 1000`); `d2_raw_send_step` checks it before each `sendto` |
| `D2_RAW_LEASE_BYTES` | `512 KiB` | `d2.h` | Process raw repair-prefix lease byte budget |
| `D2_RAW_LEASES` | `8` | `d2.h` | Process raw lease count cap |
| `D2_RAW_FDS` | `8` | `d2.h` | Process raw socket fd cap |
| `D2_COLLECT_TIMEOUT_MS` | `250 ms` | `d2.h` | Existing first-flight collection window from first accepted byte |
| `D2_ADMIT_WAIT_MS` / `D2_ADMIT_RETRY_MS` | `1000 ms` / `50 ms` | `d2.h` | Existing bounded planning admission wait and retry granularity |
| `D2_BOOT_RESERVE_MAX` | `4 MiB` | `d2boot.h` | Manual reservation upper bound (same as supervisor ledger maximum) |
| `D2_RAW_MAX_FRAME_DATA` | `1120` | `d2raw.h` | Maximum payload bytes per raw frame |
| `D2_RAW_IPV4_HDR_LEN` / `D2_RAW_TCP_HDR_LEN` | `20` / `20` | `d2raw.h` | Fixed IPv4 and TCP header lengths |
| `D2_RAW_TS_OPT_LEN` / `D2_RAW_MD5_OPT_LEN` | `12` / `20` | `d2raw.h` | Maximum option bytes (TS + decoy MD5) |
| `D2_RAW_MAX_HDR_LEN` | `72` | `d2raw.h` | 20 + 20 + 32 maximum headers used for PMTU chunk calculation |
| `D2_RAW_FRAME_MAX` | `1192` | `d2raw.h` | Maximum wire frame: 72-byte max headers + 1120-byte payload |
| `D2_RAW_DEFAULT_PMTU` | `1500` | `d2raw.h` | PMTU used when TCP_INFO reports `tcpi_pmtu == 0` |
| `D2_RAW_WINDOW` | `502` | `d2raw.h` | Fixed raw TCP window field |
| `D2_RAW_TCP_FLAGS` | `0x18` (`PSH/ACK`) | `d2raw.h` | Fixed raw TCP flags |
| `D2_RAW_BIND_DEV_MAX` | `16` | `d2raw.h` | Maximum inherited SO_BINDTODEVICE name buffer |
| `D2_RAW_RETRY_MIN_MS` / `D2_RAW_RETRY_MAX_MS` | `10` / `100` | `d2raw.h` | EAGAIN/ENOBUFS exponential backoff cap (10, 20, 40, 80, 100, ... ms) |
| `D2_RAW_EINTR_RETRIES` | `16` | `d2raw.h` | Same-frame immediate EINTR retries (17th consecutive fails local) |

### 2.2 Budgets and ownership

| Resource | Limit | Owner/ledger | Notes |
| --- | --- | --- | --- |
| Process first-flight pool | 1 MiB (`D2_POOL_BYTES`) | `d2_boot_t.pool` | Allocated only after registry, static, ID, raw IR, and capability checks succeed; freed on all failures |
| Attempt data quota | 64 KiB (`D2_FLIGHT_MAX`) | `d2_attempt_t.data_q` over pool | One `buf` per attempt; grown to 64 KiB before raw commit; released on clean-owned release or terminal path |
| Attempt plan quota | 16 KiB (`D2_PLAN_MAX`) | `d2_attempt_t.plan_q` over pool | One flow plan or one `d2_raw_plan_t`; raw plan metadata `meta_bytes <= D2_PLAN_MAX`; `_Static_assert(sizeof(d2_raw_plan_t) <= D2_PLAN_MAX)` |
| Raw lease bytes | 512 KiB (`D2_RAW_LEASE_BYTES`) | Process ledger in `d2dial_ctx_t.raw_ledger`; per-attempt local ledger when engine opened without shared ledger | Lease bytes = original repair prefix length (`plan.consumed`, `1..D2_FLIGHT_MAX`) |
| Raw leases | 8 (`D2_RAW_LEASES`) | Same ledger | Acquired before SO_SNDBUF/repair; released once after confirmed restore or TCP fd close |
| Raw fds | 8 (`D2_RAW_FDS`) | Same ledger | Lazy raw socket owns one fd token; closed on apply/abort; raw fd is never exposed or added to epoll |
| Raw quantum | 16 frames or 32 KiB suffix per step | Engine/step scheduler | One `d2_raw_send_step` pass or one suffix write pass per `d2_attempt_step`; no spin loop |
| Raw attempt deadline | 1000 ms | `d2_raw_sender_t.deadline_ms` | Absolute monotonic deadline for the raw frames stage; checked before `sendto`; expiry is `D2_RAW_SEND_DEADLINE` -> `LOCAL_ABORT`; suffix uses nonblocking owner writability and restore runs at completion |
| Attempt storage | Frame scratch inline; test-enforced `sizeof(d2_attempt_t) <= 4096` | `d2_attempt_t.raw_frame[D2_RAW_FRAME_MAX]` | Frame scratch (1192 bytes) is inside the pool-allocated attempt, never on the stack; `tests/d2_raw_enginematch.c` checks the struct size and field bounds (it is a compile-time `sizeof` check in the unit test, not a header `_Static_assert`) |
| VLA / alloca / large stack frames | None in raw/engine/plan code | — | Frame buffers are caller scratch (`raw_frame`) or test globals; fixed-width integer arithmetic and explicit byte stores |

### 2.3 Non-Linux stubs

`d2_caps_sys` (`d2caps.c`) and `d2_raw_ops_sys` (`d2raw.c`) are real Linux
syscall tables when `__linux__` is defined; on non-Linux hosts every callback
is a clean `ENOSYS` stub.  Probe logic is portable and fake-ops tested on all
hosts.  On non-Linux, the probe reports only `FLOW_STREAM`, raw is unusable,
and `d2capsmatch` adds `test_nonlinux_stub` checks.  Flow-only builds/tests
continue to work cross-platform; raw execution requires Linux capabilities at
runtime.

## 3. Startup, CLI, snapshot FD, reservation, capability probe, and boot

### 3.1 Unchanged manual CLI and supervisor handoff

PR-5 does not change the PR-4 CLI syntax or semantics:

- `--desync2-id <d2:id>` (exactly `d2:` + 64 lowercase hex digits), paired with
  `--desync2-snapshot-fd <fd>` (`> 2`), optional `--desync2-reserve <bytes>`,
  optional supervisor `--desync2-await-start` (requires `--control`), and the
  existing conflicts with `--desync-mem`, `--desync-pin`, `--list`,
  `--check-url`, duplicate flags, and D1-only options.
- Snapshot bytes are inherited on FD **198** in the supervisor path and read
  exactly once by the JSON-free registry.  The FD is closed on every outcome
  (success or failure, including argument/null-output cases once supplied).
- `--desync2-reserve` numeric zero is not the "no reservation" sentinel; a
  supplied grant must be nonzero, `<= D2_BOOT_RESERVE_MAX` (4 MiB), and at
  least the PR-1 snapshot estimate, otherwise structured `SET_LIMIT`.
- `--desync2-await-start` keeps the existing behavior: the child completes
  boot (including raw checks/probe) and emits `d2_prepared` before reading the
  exact `d2start` line from stdin; EOF/bad line/overlong line produces
  structured `bad_config` (`OTHER`) before TUN/ready.  Blank lines are skipped.
- Manual D2 still never falls back to D1, never reads/writes `.desync` or
  `.policy`, spawns no `dsylearn` threads, and owns exactly one TCP fd per
  attempt plus (only during a committed raw attempt) one internal raw socket.
- The supervisor B-4 code is unchanged: reservation, gate/temp budget,
  content-keyed snapshot cache, overlap/rollback rules, and structured
  `bad_config` mapping are the PR-4/PR-5 frozen contract.  Static backend
  updates only make raw/mixed D2 entries statically compatible so manual
  tunnels can launch; the child still reports runtime capability refusal as
  `bad_config` with `kind: "other"` and a stable `why`.

### 3.2 Boot sequence (`d2boot.c`)

`d2_boot_load` is implemented as `d2_boot_load_with_caps(..., caps_override =
NULL)`; `d2_boot_load_with_caps` and `d2_boot_attach_view` are the unit-test
seams that inject an immutable `d2_caps_t` without probing the host.  On every
path the snapshot FD is closed and failure zeroes/frees partial boot state.

Normal manual boot order:

1. Clear structured error; validate output/boot pointer, FD, ID syntax, and
   reserve presence/nonzero/`<= 4 MiB` (structural `SET_LIMIT` for bad grant;
   `OTHER` for invalid arguments; FD closed on every early exit).
2. Load and decode the snapshot from the inherited FD through `d2registry`
   (PR-1 JSON-free decode; exact reservation grant or sentinel self-check).
3. Validate the manual ID and obtain a borrowed pointer-only `d2_entry_view_t`.
4. In `boot_prepare_view`: require non-NULL entry/IR, entry statically
   compatible, `FLOW_STREAM` present, and no unknown requirement bits above
   `FIRC_D2_REQ_KNOWN_MASK`; otherwise structured `OTHER` refusal with field
   `strategy` (or defaults) and reason.
5. If `view->requirements & FIRC_D2_REQ_RAW_MASK` is nonzero (raw-only or
   mixed IR, whole-IR requirement): run `d2_raw_ir_check(view->ir)` **before**
   probing capabilities or allocating the pool:
   - `NON_CONSUMING` -> `OTHER`/`strategy`, why
     `"manual Desync2 raw strategy is non-consuming (raw profile has no consuming stage; raw stages are never skipped)"`;
   - `UNSUPPORTED` -> `OTHER`/`strategy`, why
     `"manual Desync2 raw strategy is unsupported (raw stages combined with tlsrec/split in one profile or unsupported raw fields)"`;
   - `INVAL` -> `OTHER`/`strategy`, why
     `"manual Desync2 raw strategy has an invalid raw IR"`;
   - other non-OK -> `OTHER`/`strategy`, why
     `"manual Desync2 raw strategy cannot be planned"`.
6. If caps override is NULL, call `d2_caps_process_once(&d2_caps_sys)` once per
   process; otherwise use the injected `d2_caps_t`.  Require
   `d2_caps_satisfy(caps, view->requirements)` over the whole-IR requirement
   mask (`FLOW_STREAM | RAW_IPV4 | TCP_REPAIR_SENDQ | REPAIR_NO_WP` for a
   consuming raw IR).  Failure is `OTHER`/`capabilities`:
   - unavailable probe -> `"runtime capability probe unavailable for raw execution"`;
   - missing bits -> `"manual Desync2 strategy requires raw execution: missing capabilities: <bit names>"`.
   Store immutable caps in `boot->caps` / `boot->caps_valid = true`.
   Raw is never downgraded to a socket-only fallback.
7. Flow-only strategies (`(requirements & RAW_MASK) == 0`) **never** call or
   consult the capability probe (even a supplied caps override is ignored) and
   continue with the unchanged PR-4 flow path.
8. Only after all checks pass, allocate the 1 MiB pool arena and initialize the
   pool.  The pool is not allocated on any refusal.  TUN creation and `ready`
   still occur later in `main.c` after boot succeeds.

Failure ordering is deterministic even on a privileged host: the checked-in
fake-only `d2_raw.snap` fixture is rejected as `NON_CONSUMING` before the probe
runs, while `d2_raw_exec.snap` with missing caps is rejected as
`OTHER`/`capabilities` before pool allocation with the FD closed.

### 3.3 Runtime capability probe (`d2caps.[ch]`)

`d2caps` is the only source of truth for tunvless runtime raw/repair support.
It lives only in tunvless production sources (`DESYNC2_CORE_SRC`); it is not in
`fircd` or backend-c, no fircd probe symbols exist, and fircd never performs
runtime socket/getsockopt/uname/privilege checks.

Probe steps with injected syscall ops (production table = Linux syscalls;
every socket created by the probe is closed on every path, no raw fd is
retained or exposed; user sockets are never touched):

1. **Raw API step:** `socket(AF_INET, SOCK_RAW, IPPROTO_TCP)` then
   `setsockopt(IPPROTO_IP, IP_HDRINCL, 1)`; close immediately.  Success sets
   `raw_socket_ok` and `D2_CAP_RAW_IPV4` (also certifies IPv4 raw family
   support).
2. **TCP repair SEND-queue/NO_WP step:** create an ephemeral loopback IPv4 TCP
   listening socket, bind port 0, listen, getsockname, connect a client,
   accept a server; close the listener once accepted; set `TCP_REPAIR_ON`;
   select `TCP_SEND_QUEUE` and read `TCP_QUEUE_SEQ` (must return 4 bytes) to
   set `repair_sendq_ok`/`D2_CAP_TCP_REPAIR_SENDQ`; exit strictly with
   `TCP_REPAIR_OFF_NO_WP` (`-1`) to set `repair_no_wp_ok`/`D2_CAP_REPAIR_NO_WP`.
   Ordinary `TCP_REPAIR_OFF` (`0`) is **never** attempted as fallback or
   success; if NO_WP fails, probe sockets are simply closed.  All created fds
   are closed on success and on every failure path.

Capability result details:

- `d2_caps_t` is a tiny immutable bitmask (`_Static_assert(sizeof <= 16)`);
  `bits` shares the PR-1 `FIRC_D2_REQ_*` values (`FLOW_STREAM`, `RAW_IPV4`,
  `TCP_REPAIR_SENDQ`, `REPAIR_NO_WP`) so matching is a single mask test.
  `d2_caps_probe` starts `bits = FLOW_STREAM` and adds successful bits.
- `d2_caps_raw_usable(caps)` is true iff `RAW_IPV4 && TCP_REPAIR_SENDQ &&
  REPAIR_NO_WP` are all present.
- `d2_caps_satisfy(caps, req)` requires non-NULL caps, `req != 0`, no unknown
  bits outside `D2_CAP_KNOWN_MASK`, and every requested bit present.
- `d2_caps_missing_bits` returns `req & ~caps->bits`; `d2_caps_missing_reason`
  formats stable lower-case bit names in fixed order
  (`flow_stream, raw_ipv4, tcp_repair_sendq, repair_no_wp`), `"ok"` on
  success, `"missing capabilities: ..."` on missing bits, and
  `"unsupported requirements 0x..."` for unknown bits.
- `d2_caps_process_once(ops)` caches the first valid probe result for the
  process; subsequent calls ignore `ops`, perform no syscalls, and return the
  same pointer.  It is called from the single startup thread before TUN/ready;
  there is no hot re-probe API.
- Invalid ops/out return `D2_ERR_INVAL` and zero `out`; `d2_caps_probe`
  returns `0` on completion even when capabilities are absent.

### 3.4 Boot refusal summary

| Condition | Kind / field | Why shape | Pool allocated | Caps probed | Snapshot FD closed |
| --- | --- | --- | --- | --- | --- |
| Invalid ID / missing ID / malformed snapshot | PR-1/PR-4 registry mapping | existing PR-1/PR-4 reason | No | No | Yes |
| Reserve zero / > 4 MiB / smaller than estimate | `SET_LIMIT` (`reserve` or registry) | PR-4 reason | No | No | Yes |
| Entry incompatible / no IR / no `FLOW_STREAM` / unknown requirement bits | `OTHER` / `strategy` | stable boot reason | No | No | Yes |
| Raw profile fake-only/NODROP-only (e.g. `d2_raw.snap`) | `OTHER` / `strategy` | `"manual Desync2 raw strategy is non-consuming ..."` | No | No (IR check first) | Yes |
| Same-profile raw+flow or malformed raw fields | `OTHER` / `strategy` | `"manual Desync2 raw strategy is unsupported ..."` | No | No | Yes |
| Raw-required strategy missing any required cap | `OTHER` / `capabilities` | `"manual Desync2 strategy requires raw execution: missing capabilities: ..."` | No | Yes (once per process) | Yes |
| Probe unavailable (NULL override / probe error) | `OTHER` / `capabilities` | `"runtime capability probe unavailable for raw execution"` | No | Yes | Yes |
| Flow-only with any caps override | Succeeds | — | Yes after checks | Never | Yes |

## 4. Raw planning and engine lifecycle (`d2engine`, `d2dial`, `d2raw`)

### 4.1 Path selection and mixed-profile rules

`d2_attempt_open` initializes the attempt, raw hooks/ops/ledger/RNG, and
64 KiB data + 16 KiB plan quotas.  `d2_attempt_cfg_t` raw hooks are optional:
`raw_ops` NULL selects `d2_raw_ops_sys`; `raw_ledger` NULL creates a
per-attempt local ledger (production `d2dial` passes its shared ledger);
`rng` NULL selects the OS RNG wrapper (`os_rand_seed`) for MD5 decoy bytes.
`raw_sock.fd` is initialized to `-1`.  Flow-only attempts never touch raw
hooks (tests assert zero raw ops/socket/lease activity).

At the first planning step after collection completes:

1. **IPv6 whole-IR raw rule first:** if
   `d2_raw_strategy_passthrough_ipv6(ir, ipv6)` is true (flow is IPv6 and
   whole-IR requirements include any raw bit), finish clean
   `NOT_APPLICABLE` before attribute read/plan/peer/socket/lease work.  The
   owned original bytes remain available for passthrough.
2. **Raw-required IR check:** if requirements include raw bits and
   `d2_raw_ir_check(ir)` is not `OK` (`NON_CONSUMING`, `UNSUPPORTED`, `INVAL`,
   etc.), finish clean `LOCAL_ERROR_CLEAN` before any raw work.
3. **Selected-profile classification:** select the matching profile with
   `d2_select_profile(ir, dport, payload_bit)` (PR-4 rule: document order, TCP,
   port range contains dport with count 0 = all, payload mask contains ALL or
   classified payload bit).  If no profile matches -> clean `NOT_APPLICABLE`.
   Otherwise `classify_selected_profile` inspects that profile's stages:
   - flow-only stages (`split`/`tlsrec`) -> flow path;
   - raw-only stages (`fake`/`multisplit`/`multidisorder`) -> raw path;
   - same-profile flow+raw or unknown stage -> clean `LOCAL_ERROR_CLEAN`
     (never inferred from `d2_raw_plan_build`'s `NOT_APPLICABLE` status).
   Flow-only IRs bypass raw checks and go directly to the flow path.
4. **Flow planner mixed awareness:** `d2_plan_build_flow` no longer rejects an
   IR merely because whole-IR requirements contain raw bits.  It requires
   `FLOW_STREAM` and selects the matching profile; a selected flow-only
   profile (`{split}`, `{tlsrec}`, `{tlsrec, split}`) plans normally even in a
   mixed IR, while a selected profile with raw stages or an unsupported stage
   combination is rejected `D2_PLAN_UNSUPPORTED`; limits/overflow are
   `D2_PLAN_TOO_LARGE`; all are clean pre-commit results.

### 4.2 Pre-commit raw planning (no socket mutation)

For a selected raw profile, `try_plan_raw` runs entirely before any raw
socket, lease, or repair state exists:

1. Allocate `d2_raw_plan_t` from the attempt 16 KiB plan quota (`plan_q`).  If
   the block cannot be allocated, arm bounded `plan_wait` (50 ms retry until
   the existing 1000 ms admission deadline from first accepted byte); expiry is
   clean `LOCAL_ERROR_CLEAN`.
2. **Read inherited attributes read-only** with `d2_raw_attrs_read` on the
   pristine TCP fd.  Any failure (`INVAL`, `IO`, `FAMILY`, `ADDR`, `MARK`,
   `BINDDEV`, `TTL`, `TCP_INFO`, `TS`) releases the plan block and returns
   clean `LOCAL_ERROR_CLEAN`; the owned bytes and TCP fd are untouched.  Exact
   order and fail-closed rules are in §4.7 item 12.
3. **Build the raw plan** with `d2_raw_plan_build(ir, buf, accepted_len, dport,
   &flight_view, raw_attrs.pmtu, raw_attrs.ts_ok != 0, raw_plan)`:
   - `NOT_APPLICABLE` (selected flow-only profile, no matching profile, zero
     frames) or `NO_TS` (a frame's `tcp_ts` is nonzero but timestamps were not
     negotiated) -> clean `NOT_APPLICABLE` (passthrough);
   - `UNSUPPORTED` (same-profile flow+raw or malformed raw fields),
     `TOO_LARGE` (frame count/meta/plan limits), `INVAL` (bad args/pmtu/
     malformed TLS flight), `NON_CONSUMING` -> clean `LOCAL_ERROR_CLEAN`.
   The plan is zeroed on every non-OK status; the allocated plan block is
   released.
4. Validate plan magic/`consumed`: `magic == D2_RAW_PLAN_MAGIC`,
   `consumed != 0`, `consumed <= accepted_len`, and
   `consumed == flight_view.flight_len`; otherwise clean
   `LOCAL_ERROR_CLEAN`.
5. **Peer check before mutation:** `d2_raw_peer_check` performs one
   `recv(tcp_fd, &byte, 1, MSG_PEEK|MSG_DONTWAIT)`.  `DATA` or `EOF` means the
   server already spoke (or closed) before commit -> clean `NOT_APPLICABLE`
   passthrough.  Any other status (including `ERR`/`INVAL`) is clean
   `LOCAL_ERROR_CLEAN`.
6. Grow the data buffer to `D2_FLIGHT_MAX` (64 KiB) if needed.  Failure releases
   the plan block, arms bounded `plan_wait` (50 ms retry; attributes, plan,
   peer check are rerun from scratch on retry until the 1000 ms admission
   deadline), and eventually clean `LOCAL_ERROR_CLEAN`.  No raw socket, lease,
   or repair state exists during waiting.
7. Enter `READY_TO_COMMIT`.  Only now can the next step commit.

### 4.3 Commit boundary and TCP_REPAIR preparation

The raw commit executes on a `D2_PHASE_READY_TO_COMMIT` step:

1. Recheck plan validity (`raw_plan != NULL`, magic, `consumed` nonzero and
   `<= accepted_len`/`<= D2_FLIGHT_MAX`); otherwise clean
   `LOCAL_ERROR_CLEAN`.
2. **Open the lazy raw socket** through `d2_raw_sock_open`: acquire one fd
   quota token from the process ledger, create
   `AF_INET/SOCK_RAW|SOCK_NONBLOCK|SOCK_CLOEXEC/IPPROTO_TCP`, set
   `IP_HDRINCL=1`, apply inherited `SO_MARK` when `has_mark`, and apply
   inherited `SO_BINDTODEVICE` when `has_bind_dev`.  Any failure closes the
   fd, releases the fd token, leaves the socket closed, and returns clean
   `LOCAL_ERROR_CLEAN` (no TCP fd mutation, no lease yet).  The raw socket
   handle stays internal to the attempt/repair; its fd is never returned by
   `d2_attempt_fd`/dialer ops and never added to epoll.
3. Initialize a fresh `d2_repair_t` and attach the raw socket so committed
   aborts close the raw fd first.  Call `d2_repair_prepare(prefix =
   raw_plan.consumed)`.  **Successful `TCP_REPAIR_ON` inside prepare is the
   commit boundary.**  Prepare order:
   - acquire a repair lease of exactly `prefix_len` bytes from the ledger
     (`LIMIT` is clean if no socket mutation occurred);
   - read effective `SO_SNDBUF`; if effective `< prefix_len`, request
     `ceil(prefix_len / 2)` (Linux doubles the buffer) and verify read-back
     effective `>= prefix_len` (`ATTR` errors before repair ON);
   - set `TCP_REPAIR_ON` (`REPAIR_ON` if rejected, before repair ON);
   - select SEND queue and read `TCP_QUEUE_SEQ` (`snd_nxt`), then select RECV
     queue and read `TCP_QUEUE_SEQ` (`rcv_nxt`); failure is committed
     `SNAPSHOT` and aborts internally;
   - SO_SNDBUF is restored on pre-repair-ON failures only when read-back
     equals the original effective value (or no change was made);
   - if pre-repair-ON failure occurs and restoration is **not confirmed**, the
     phase becomes `D2_REPAIR_SNDBUF_UNCONFIRMED` (committed=false,
     sndbuf_changed=true, sndbuf_restore_failed=true, lease_active=true, TCP
     fd open).
4. **Prepare result handling in engine:**
   - If prepare fails with phase `IDLE`, not committed, and no active lease
     (confirmed restore or unchanged SO_SNDBUF), it is a **clean pre-commit
     refusal**: call the abort wrapper (which closes only the raw socket and
     never closes the TCP fd in IDLE), and finish clean
     `LOCAL_ERROR_CLEAN` with pristine fd and original owned bytes.
   - Otherwise (`committed`, phase != `IDLE`, or `lease_active`, including
     `SNDBUF_UNCONFIRMED` and committed `SNAPSHOT` errors), no clean rollback
     is safe: mark phase `COMMITTED`/committed and abort via
     `raw_abort_committed`, yielding `LOCAL_ABORT` (never clean/passthrough).
   - Prepare `OK`: set phase `COMMITTED`, `committed = true`; queue the
     original prefix with `d2_repair_queue` (select SEND queue, one write of
     the whole prefix; short/failed write aborts immediately, never retries or
     tops up as normal data); exit repair with `d2_repair_exit` using **only**
     `TCP_REPAIR_OFF_NO_WP (-1)` (failure aborts; ordinary `TCP_REPAIR_OFF(0)`
     is never attempted).  Any queue/exit failure maps to `LOCAL_ABORT` via
     the abort wrapper.
5. Build the frame tuple from inherited attrs + repair `snd_nxt`/`rcv_nxt`
   (`d2_raw_tuple_from_attrs`), initialize the sender at `now_ms` with deadline
   `now_ms + D2_RAW_ATTEMPT_DEADLINE_MS` (1000 ms) and the attempt RNG, set the
   raw stage to frames, and run the first committed pass.

Abort wrapper semantics (`d2_raw_attempt_abort`/`raw_abort_committed`):
close attached raw socket first (releasing its fd token), abortively close the
TCP fd with `SO_LINGER {1,0}` + `close` when repair is committed/queued/exited/
in-repair or in pre-commit `SNDBUF_UNCONFIRMED`, release the lease exactly once
after the TCP fd is closed, release plan/data blocks, clear fin/stage/lease
flags, and set one terminal result.  In `IDLE` it closes only the raw socket
and never closes the TCP fd; in `SNDBUF_UNCONFIRMED` or committed phases with a
negative/unclosed TCP fd it returns `STATE` instead of releasing while the fd is
open.  It is idempotent and never closes/releases twice.

### 4.4 Raw send, suffix, completion, and `due` scheduling

- **Raw frames stage:** each `d2_attempt_step` in `COMMITTED` for a raw attempt
  calls `d2_raw_send_step` once with the attempt's inline frame scratch
  (`raw_frame[D2_RAW_FRAME_MAX]`, 1192 bytes).  One pass sends at most
  `D2_QUANTUM_FRAMES` (16) frames; it never sleeps/blocks and never calls
  `sendto` before `retry_at_ms`/`not_before_ms` or at/after `deadline_ms`.
  - `MORE`/`WAIT`: return to owner; `due` computes the next wake.
  - `TRANSPORT_ERROR`: abort wrapper, result `TRANSPORT_FAILURE`.
  - `DEADLINE`, `LOCAL_ERROR`, `INVAL`: abort wrapper, result `LOCAL_ABORT`.
    After commit there is no clean result and original/suffix bytes are never
    resent.
  - `OK`: close the raw socket (releasing fd token) **before** any suffix write
    (`d2_raw_sock_close` failure -> committed abort `LOCAL_ABORT`), then enter
    the suffix stage.
  - The 1000 ms deadline is enforced inside `d2_raw_send_step` before each
    `sendto` during the frames stage; suffix writes are nonblocking
    partial/EAGAIN work driven by owner writability (`due` 0), and the
    post-suffix completion path performs shutdown/restore directly.
- **Suffix stage:** normal TCP send of `buf[consumed..accepted_len]` through
  the attempt `d2_io_ops->send`, at most `D2_QUANTUM_BYTES` (32 KiB) per step
  loop.  Partial writes accumulate (`suffix_sent`) and are never resent.  On
  EAGAIN/partial no-progress, return so the owner waits for TCP writability;
  `due` returns 0.  EINTR/retryable send handling follows the existing engine
  send path; other errors map to transport/local classification and use the
  abort wrapper (`TRANSPORT_FAILURE` or `LOCAL_ABORT`), never clean.
- **Completion (`raw_finalize_applied`):**
  - If `fin_pending` (raw committed `finish()` deferred `SHUT_WR`), perform
    shutdown once now (failure -> abort by errno class).
  - Call `d2_repair_restore_sendbuf` to restore original SO_SNDBUF.  Confirmed
    read-back equality (or unchanged sndbuf) clears changed/restore-failed
    flags and releases the repair lease once.  Unconfirmed restore leaves
    `sndbuf_changed`/`sndbuf_restore_failed` set and the lease active.
  - `d2_repair_lease_take` transfers any still-active lease token into the
    attempt (`raw_lease_token`, `raw_lease_held`).  The engine transitions
    `COMMITTED -> RELAY`, releases plan and data blocks, clears `fd_active`,
    and delivers result `APPLIED`; the TCP fd stays open and belongs to the
    owner, while the raw socket has already been closed.  The attempt-owned
    lease token is now subject to the owner handoff contract below.
- **Raw frame sender (`d2_raw_send_step`):**
  - Builds one frame per successful `sendto(..., MSG_DONTWAIT)` to the peer
    `sockaddr_in` derived from tuple `dst`/`dport`, via the plan frame builder.
  - EAGAIN/EWOULDBLOCK/ENOBUFS schedule bounded exponential retry at absolute
    `retry_at_ms`: backoff 10, 20, 40, 80, 100, 100... ms capped at 100 ms;
    no `sendto` call before due; a successful send resets backoff (`retry_at_ms
    = 0`, `backoff = 0`).  `WAIT` is returned until due.
  - EINTR retries the same `sendto` immediately up to 16 times per frame
    attempt (the 17th consecutive EINTR is `LOCAL_ERROR`); the counter resets
    when the next frame starts.
  - Deadline is checked before any send (`now_ms >= deadline_ms` ->
    `DEADLINE` sticky, no syscall); delay is an absolute `not_before_ms` per
    frame/group, no sleep.
  - A short `sendto` return (`n != flen`, including 0 <= n < flen) is
    `LOCAL_ERROR` and never retried.  Other errno values are classified as
    transport (same transport list as `d2engine`: ECONNRESET, EPIPE,
    ETIMEDOUT, ECONNABORTED, ENOTCONN, EHOSTUNREACH, ENETUNREACH, ENETDOWN,
    EHOSTDOWN, ECONNREFUSED) or local; terminal statuses are sticky.
  - MD5 option bytes are generated once per frame through the injected rng
    (cached across retries; calls counted) and freshly for each next frame;
    missing rng with an MD5 plan is `INVAL`.
  - Frame payload bytes come from plan sources without copying: input slices,
    immutable IR asset slices, or zero fill.  Raw fd is never in epoll and no
    function in `d2raw` sleeps, blocks, or spawns threads.
- **Pacing and `due()`:** for raw committed frames, `d2_attempt_due` calls
  `d2_raw_sender_next_ms`: 0 when ready now or when waiting for a ready-now
  raw pass/socket writability (owner wakes via EPOLLOUT; raw fd is not
  epoll-registered), positive milliseconds for the earliest delay/backoff/
  deadline wake, and -2 when terminal; the engine maps a negative hint to 0
  while the attempt is still active.  Suffix stage returns 0.  Collection uses
  the 250 ms deadline; planning `plan_wait` uses
  `min(retry_at_ms, admit_deadline_ms)` positive (never 0 busy-spin); terminal/
  open/relay return -2.  `d2_attempt_due` itself advances at most one step,
  matching the one-pass quantum rule.

### 4.5 Errors, abort, finish/cancel/close, and lease handoff

- **Clean pre-commit results** (`NOT_APPLICABLE`, `LOCAL_ERROR_CLEAN`) are
  possible only before commit: selected-flow/mixed classification, IPv6 raw
  passthrough, attr read failure, plan status mapping, peer DATA/EOF, planning
  admission timeout, or prepare failure when repair is `IDLE` with confirmed
  restore/unchanged sndbuf and no active lease.  They return the pristine TCP
  fd and an owned buffer containing every accepted byte in original order for
  passthrough (no raw frame, no rewritten copy, no raw socket/lease).
- **Any failure after commit** (queue/exit/snapshot, SNDBUF_UNCONFIRMED,
  sender DEADLINE/LOCAL/INVAL/TRANSPORT, suffix error, shutdown error, cancel,
  close/cancel of a committed attempt) uses the abort wrapper: close raw fd,
  `SO_LINGER {1,0}` + close TCP fd, release lease exactly once, release
  plan/data, terminal result `LOCAL_ABORT`/`TRANSPORT_FAILURE`/`CANCELLED`.
  It is never converted to a clean/passthrough result and never resends
  original or suffix bytes.  Committed raw cancel returns `CANCELLED` through
  the abort wrapper.
- **finish:** before commit returns clean `NOT_APPLICABLE` with accepted bytes
  and opens no raw socket; while raw committed it sets `fin_pending` and
  defers `SHUT_WR` until `APPLIED` (after frames + suffix); after `APPLIED` it
  performs `shutdown(SHUT_WR)` directly and idempotently.  For raw suffix
  finish, the frame raw close precedes suffix send precedes shutdown.
- **Lease handoff (engine -> owner):**
  - `d2_attempt_raw_lease_active(att)` is true after `APPLIED` iff the raw
    repair lease was not confirmed restored.
  - The owner MUST call `d2_attempt_take_raw_lease(att, &token)` before
    `d2_attempt_close`.  `take` succeeds only for `APPLIED` with a held token,
    moves it out, zeroes the attempt copy, and clears the hold; a second call
    returns false and zeroes the output.
  - `d2_attempt_close` on `APPLIED` with an untaken active lease returns
    `D2_ERR_STATE` and frees nothing (no silent ledger token leak).  Once
    taken, close releases owned bytes/plan/data and marks the attempt closed
    without closing the owner's TCP fd.
  - Owner releases the token via `d2_raw_lease_release(ledger, &token)` strictly
    after closing the TCP fd, exactly once; double/foreign release is rejected
    by the pool ledger without underflow.
- **Dialer session integration (`d2dial.[ch]`):**
  - `d2dial_ctx_t` owns the process `raw_ledger` initialized once in
    `d2dial_ctx_init` (512 KiB / 8 leases / 8 fds) plus optional `raw_ops`/RNG
    test hooks; production defaults are `d2_raw_ops_sys` and engine OS RNG.
  - `struct d2d_sess` stays `<= 128` bytes with a compact raw lease token
    (`raw_lease_owner`, `raw_lease_bytes`, `raw_lease_id`,
    `raw_lease_active`).  `d2d_engine_release_locked` takes the attempt token
    before calling `d2_attempt_close`; `d2d_close_fd_only` closes the TCP fd
    first and then calls `d2d_release_raw_lease` (also when the fd was already
    `-1`).  `d2d_flow_open` rejects a session with an active raw lease;
    defensive `d2d_take` refuses source sessions with `raw_lease_active`.
  - `d2d_describe` now returns `"desync2"` (no longer
    `"desync2 (flow-only)"`); D2 log/control behavior otherwise unchanged.
  - Relay after `APPLIED` uses direct nonblocking send/recv with no D2 copy,
    allocation, timer, or pool accounting; raw fd was already closed and TCP
    fd remains owner-owned.

### 4.6 Flow-only and mixed-profile regression behavior

Flow-only IRs retain the PR-4 behavior: no caps probe/consult at boot, same
flow collection/plan/commit/relay path, same results/timeouts/errors.  The
only flow engine change is the mixed-aware gate in `d2_plan_build_flow` (§4.1):
whole-IR raw bits no longer cause an early `UNSUPPORTED` for a selected
flow-only profile; a selected raw or same-profile mixed profile is still clean
`UNSUPPORTED`.  Whole-IR raw capability enforcement remains at boot, so a
mixed strategy still requires raw caps even when a given flow selects a
flow-only profile.  The 2 new raw dialer tests plus all unchanged flow tests
cover this regression.

### 4.7 Raw core frozen semantics summary (`d2raw.h` §1–15)

`d2raw.h` is the normative header for the frozen raw plan/frame/repair/sender
rules; `tests/d2rawmatch.c` exercises them byte-for-byte.  Concise map:

1. **Profile shapes and IR check (§1):** profiles are classified per profile,
   not per IR: flow-only profiles contain only `{tlsrec, split}` and are left
   to `d2flight`/`d2engine` (raw builder returns `NOT_APPLICABLE`); raw profiles
   contain only raw stages `{fake, multisplit, multidisorder}` (1..16 stages);
   a single profile mixing flow-only and raw stages is rejected `UNSUPPORTED`
   (known gap, task 5.5 not claimed).  Mixed IRs (flow-only profiles + raw
   profiles) are allowed; whole-IR requirements include raw if any profile has
   raw stages.  `d2_raw_ir_check` returns `OK` for flow-only or mixed with all
   raw profiles structurally supported and consuming, `UNSUPPORTED` for any
   same-profile raw+flow or invalid raw fields, `NON_CONSUMING` if any raw
   profile can never consume, `INVAL` for NULL/derive failure.
2. **Profile selection and consumed prefix (§2):** first TCP profile in
   document order whose port ranges contain dport (count 0 = all) and payload
   mask contains ALL or the classified payload bit; replaced stream is
   `input[0 .. flight->flight_len)`; `plan.consumed == flight_len` is the exact
   repair send-queue prefix length and suffix starts at `consumed`.
3. **Positions and cuts (§3):** stream coordinates `0..flight_len`; numeric
   tokens positive absolute or negative relative to flight_len; TLS anchors use
   the raw ClientHello anchors from `d2_tls_anchors_raw` (SNI/MIDSLD/SNIEXT/
   ENDHOST/EXTLEN + delta); HTTP has no anchors so anchored tokens skip; cuts
   at 0, at flight_len, or out of range are dropped; remaining cuts sorted
   ascending and deduplicated; zero effective cuts emit no real range frames.
4. **Payload sources and PMTU chunks (§4):** frames reference `INPUT` slices,
   immutable `ASSET` slices, or `ZERO` fill without copying; a frame never
   spans two sources; contiguous runs chunk at PMTU `chunk_max = min(1120,
   pmtu - 72)`, with `pmtu == 0` -> default 1500 and `pmtu <= 72` -> `INVAL`;
   payload per frame is `<= pmtu - max headers`; IP fragmentation is never
   used (DF=1, ID=0).
5. **Stage order, consumption, NODROP, frame rules (§5):** emission in chain
   order; a stage without `NODROP` resolving >=1 cut is consuming and stops the
   chain (later stages not emitted); a multi* stage with `NODROP` continues the
   chain; a stage with zero effective cuts is a no-op for consumption; `fake`
   never consumes.  If any emitted stage has `tcp_ts != 0` while `ts_ok` is
   false, plan fails `NO_TS`.  Zero frames -> `NOT_APPLICABLE`; frames with no
   consuming stage (fake-only or NODROP-only) -> `NON_CONSUMING` (caller must
   not mutate); startup `d2_raw_ir_check` rejects structurally never-consuming
   raw profiles.
6. **Emission groups and repeats (§6):** for `fake` (or a multi* stage's
   `blob_asset` fake part) each repeat copy of the blob is one group; for a
   multi* real piece each repeat copy of that piece (overlap prefix + real
   range) is one group.  With `blob_asset`, repeats apply per logical unit in
   order: fake blob part then real pieces in operation order, each repeated
   `repeats` times consecutively with identical seq/ts offsets (wire
   retransmission, not duplicated stream bytes).  Fake frames are never placed
   in the repair queue.
7. **`blob_asset` and fake frames (§7):** optional multi* fake part emits its
   entire asset first as FAKE frames with `seq_off = tcp_seq + chunk_offset`,
   then real ranges; `fake` frames always source the stage `blob_asset` chunked
   from offset 0 with fake sequence range base + `tcp_seq` + chunk offset.
8. **Overlap, seqovl, multidisorder (§8):** `multisplit` emits real ranges
   ascending `[0,c1)`, `[c1,c2)`, ..., `[cn,len)`; if `seqovl=N>0`, P0 is
   prefixed with N overlap bytes at sequence start `snd_nxt + tcp_seq - N`
   (overlap payload is pattern asset cycled from offset 0 when
   `pattern_asset >= 0`, else N zero bytes).  `multidisorder` emits ranges in
   reverse order; its overlap follows the D1 cut rule: if `N>0 && N<c1`,
   range P1 (`[c1,c2-or-len)`) is prefixed with N overlap bytes at sequence
   offset `c1 - N`; otherwise no overlap bytes are emitted.  Overlap frames are
   real (non-FAKE) frames carrying the stage md5/ts modifiers and count as part
   of the replacement range.
9. **Modifiers (§9):** `repeats` (1..16) duplicate frames in place with
   identical offsets; `tcp_seq`/`tcp_ts` (int32) add modulo 2^32 (wrap-safe)
   to frame sequence/timestamp; `tcp_md5` adds the 20-byte decoy option (kind
   19 len 18 + 16 injected random bytes + `NOP,NOP`) to every fake and real
   frame of the stage; `blob_asset`/`pattern_asset` reference PR-1 assets
   without copy.
10. **Delay (§10):** each stage's `delay_ms` is the gap before every emission
    group after the very first emitted group of the whole plan; first frame of
    each such group carries delay_ms, continuation frames carry 0, and the very
    first group of the whole plan always carries 0 (no sleep before any send;
    chunking a group is atomic).  The scheduler implements delay as an absolute
    monotonic deadline counted against the attempt deadline; no sleep/blocking
    call.
11. **Frame wire format and checksums (§11):** `d2_ipv4_tcp_frame` writes
    explicit network-order bytes: IPv4 20 B with version/IHL 0x45, TOS 0,
    total length, IP ID 0, DF set (0x4000), fragment offset 0, TTL from
    inherited `IP_TTL`, protocol 6, valid IPv4 header checksum, inherited
    src/dst addresses; TCP 20 B + ordered options: inherited ports, seq, ack =
    repair RECV snapshot (`rcv_nxt`), data offset words, flags PSH|ACK (0x18),
    window 502, valid TCP checksum over pseudo-header + TCP segment, urgent 0;
    TS option `{NOP,NOP,kind 8,len 10, TSval = base + ts_delta mod 2^32, TSecr
    0}` only when timestamps are negotiated, then MD5 `{kind 19,len 18, 16
    random bytes, NOP,NOP}` only when frame flag `MD5`.  Frame length = 40 +
    options + payload, payload `<= 1120`.  All multi-byte fields use explicit
    byte stores; no struct casts, packed structs, VLAs, or floating point.
    IPv4 and TCP checksums fold 16-bit words; TCP checksum returns 0 for
    `len > 65535` (API safety; raw frames are <=1192).
12. **Route attribute inheritance (§12):** `d2_raw_attrs_read` is read-only,
    fail-closed, exact order: `getsockname`, `getpeername` (both must be
    AF_INET with nonzero ports; never substitute a family), `SO_MARK` (must be
    readable; 0 = unset, otherwise inherited), `SO_BINDTODEVICE` (must be
    readable; empty = unbound), `IP_TTL` (must be readable and 1..255; never
    defaulted to 64), `TCP_INFO` (zeroed struct, full size passed, returned
    length checked; `tcpi_options` offset 5 and `tcpi_pmtu` offset 60
    long-standing Linux ABI; a short old-kernel result covering options but not
    pmtu yields pmtu 0 -> default 1500; shorter than options byte is an error),
    and `TCP_TIMESTAMP` only when `TCPI_OPT_TIMESTAMPS` is set (must succeed
    with a 4-byte value).  Any unreadable/invalid attribute is a clean
    pre-commit refusal and zeroes the output.
13. **Fixation/repair (§13):** acquire lease of `prefix_len` bytes
    (1..`D2_FLIGHT_MAX`; 512 KiB/8 leases), read SO_SNDBUF; if effective <
    prefix_len request `ceil(prefix_len/2)` and verify read-back `>=
    prefix_len`; enter `TCP_REPAIR_ON` (commit boundary), select SEND queue and
    read `TCP_QUEUE_SEQ` (`snd_nxt`), select RECV queue and read
    `TCP_QUEUE_SEQ` (`rcv_nxt`).  Any failure before `TCP_REPAIR_ON` attempts
    to restore SO_SNDBUF when changed; restoration is confirmed only when
    read-back effective value equals `original_sndbuf`.  On confirmed restore
    or unchanged SO_SNDBUF, lease is released, `queue_len` is cleared, phase
    stays `IDLE`, and the structured error (`ATTR`/`REPAIR_ON`) is clean (TCP
    fd open/protocol untouched).  If restore cannot be confirmed (setsockopt/
    read-back failure or odd original value that cannot round-trip), the same
    structured error is returned with phase `SNDBUF_UNCONFIRMED`,
    committed=false, sndbuf_changed=true, sndbuf_restore_failed=true,
    lease_active=true, TCP fd open; caller must retry restore (confirmed retry
    -> IDLE, `queue_len` cleared, lease released) or terminate by closing the
    TCP fd via abort/owner handoff.  After `TCP_REPAIR_ON`, any error
    immediately aborts: close attached raw socket, SO_LINGER {1,0},
    close(TCP fd), release lease, phase `ABORTED`.  `d2_repair_queue` selects
    SEND queue and does exactly one write of the whole prefix (short/failed
    write aborts immediately; never tops up partial queue as normal data,
    never retries).  `d2_repair_exit` uses `TCP_REPAIR_OFF_NO_WP (-1)` only;
    failure aborts and `TCP_REPAIR_OFF (0)` is never attempted.  Raw socket is
    opened lazily before fixation and closed before relay/abort; never exposed
    or added to epoll.
14. **Lease lifecycle (§14):** lease acquired before SO_SNDBUF/repair, active
    through fixation and relay until confirmed original SO_SNDBUF restore
    (read-back equality) or TCP fd close.  Unconfirmed restore in `EXITED` or
    pre-commit `SNDBUF_UNCONFIRMED` keeps sndbuf_changed=true,
    sndbuf_restore_failed=true, and lease active/accounted; never freed merely
    because the userspace plan is discarded.  In `EXITED`/`APPLIED` the
    repair-held token transfers via `d2_repair_lease_take` to the owning
    session, released exactly once after closing the TCP fd with
    `d2_raw_lease_release`; same handoff allowed in pre-commit
    `SNDBUF_UNCONFIRMED`.  `d2_repair_abort` never releases a held lease while
    TCP fd remains open: in `IDLE` with held lease/changed sndbuf returns
    `STATE` without mutation; in `SNDBUF_UNCONFIRMED` closes tcp_fd (and
    attached raw fd) then releases, or returns `STATE` if tcp_fd negative and
    not already closed.  Double/foreign releases are rejected by the pool
    ledger without underflow.
15. **Raw send scheduler (§15):** `d2_raw_send_step` builds one frame per
    successful `sendto(..., MSG_DONTWAIT)` from the plan, up to
    `D2_QUANTUM_FRAMES=16` frames per call (returns `MORE` if frames remain).
    EAGAIN/EWOULDBLOCK/ENOBUFS schedule bounded exponential retry via absolute
    `retry_at_ms` (10,20,40,80,100,100.. ms capped at 100) without calling
    `sendto` before due and without spinning; a successful send resets backoff.
    EINTR retries the same `sendto` immediately up to 16 times per frame
    attempt (17th consecutive fails `LOCAL_ERROR`; budget resets when next
    frame starts).  Caller-supplied absolute `deadline_ms` is checked before
    any send; expiry returns `DEADLINE` (no syscall after deadline).  A short
    sendto return (0 <= n < frame length) is local error, never retried.  Other
    errno values are local vs transport (same transport list as engine).  MD5
    option bytes generated once per frame through injected rng (stable across
    retries) and freshly for each next frame.  All terminal statuses sticky;
    raw fd never in epoll; no function sleeps or blocks.

**Audit fixes folded into the final S7 core (4d6d40b, including the B1/B2
findings):** clean pre-commit
recovery clears `queue_len` when returning to `IDLE` (confirmed restore or no
change path); pre-commit unconfirmed SO_SNDBUF restore is represented as the
distinct non-clean `SNDBUF_UNCONFIRMED` state with the lease still held and
explicit retry/abort/owner-handoff rules; mixed-profile policy is per-profile
with explicit selected-profile classification in S8 (status alone is not used
to infer flow vs raw); same-profile raw+flow is `UNSUPPORTED`; and golden
frame vectors come from the independent Python reference script
(`raw_golden_ref.py`) plus an independent in-test sweep.

## 5. Backend static compatibility and boundary

`fircd` static compatibility is build-level only; runtime capability
availability is never probed or encoded there:

- `src/backend-c/include/firc/strategy_compat.h`: removed
  `FIRC_STRATEGY_D2_RAW_UNAVAILABLE_REASON`; documents that `engine` available
  is static (Desync1 + Desync2 including raw from PR-5) and that valid D2
  entries are compatible when the engine is statically available, IR is
  present, and requirements derivation succeeds, including raw-required and
  mixed flow/raw profiles.  Runtime capability availability is probed only by
  `tunvless` before TUN/ready and never encoded in catalog compatibility;
  missing caps cause a manual child `bad_config` refusal (or future Auto local
  candidate exclusion).  Invalid entries are never compatible and retain a
  static reason; NULL-safe; applies only to `compatible` and
  `unavailable_reason`, never copying/mutating model/strings/IR/ID/order.
- `src/backend-c/src/strategies/compat.c`: engine `FIRC_ENGINE_DESYNC2` still
  returns true with empty why; `firc_strategy_apply_static_compat` accepts
  valid D1 and valid D2 after `firc_d2_requirements_derive` succeeds, with the
  previous raw-mask rejection branch deleted.  Derive failure keeps the
  derive reason (`req_why` or fallback); missing IR keeps
  `"desync2 strategy has no IR"`; invalid/wrong engine/source keep existing
  static reasons; snapshot overlay applies entry-by-entry.
- `src/backend-c/include/firc/tunnel_strategy.h` and
  `src/backend-c/src/strategies/tunnel_strategy.c`: manual D2 means external
  D2, TCP, non-NULL IR, and successful requirements derivation; flow-only,
  raw-required, and mixed profiles are all statically accepted (including
  same-profile IRs allowed by PR-1 because static compat is build-level).
  Defense in depth still checks engine availability, entry validity/static
  compatibility/source/engine/protocol/IR/derive even if a snapshot entry was
  artificially marked compatible; it no longer rejects raw bits.  Runtime
  capability probing happens only in tunvless; `/state` and why report the
  child refusal (future Auto excludes the candidate).
- No fircd probe symbols exist: `d2caps.c`/`d2raw.c` are only in
  `tunvless/Makefile` `DESYNC2_CORE_SRC`, not in backend-c sources or build.
  `tunvless` and all D2 tests still link only the JSON-free PR-1 subset + D1
  descriptor provider + generated descriptors; no cJSON, libyaml, or strategy
  compiler enters `tunvless`.
- Backend tests updated to expect raw-required/mixed/same-profile D2
  compatible with empty reason and static-compat refusal only for invalid/
  derive-fail entries.  `test_strategy_compat` adds mixed, same-profile, and
  derive-fail assertions; `test_tunnel_strategy` now verifies raw D2 accepted
  for manual launch with resolved entry/engine/protocol shape and defense-in-
  depth refusal on incompatible/bad-derive entries; API/runner tests updated
  for manual PUT/strategyInfo/manual launch raw acceptance while preserving
  snapshot FD requirement and D1 behavior.

## 6. Fixture, privileged netns harness, and CI wiring

### 6.1 Executable raw fixture `d2_raw_exec.snap`

`src/backend-c/tools/gen_snapshot_fixture.c` now compiles and writes a fourth
deterministic snapshot in addition to unchanged `d2_flow.snap`, `d2_raw.snap`,
and `d2_set512.snap`:

| Property | Value |
| --- | --- |
| File | `src/tunvless/tests/fixtures/d2_raw_exec.snap` |
| Bytes | `13590` |
| Entries | `72` (71 built-in D1 + 1 D2) |
| D2 documents | `1` |
| D2 ID | `d2:2f8684c8b881bc8e63b9ef48819cd7ad557245458cbef8fe21004a43d4867b9d` |
| SHA-256 | `a3b9d50d0369faa0e33ae99b804d4cc735b179c07eb0c7d408b2ea27a0298d66` |
| Strategy metadata | name `Fixture Raw Exec`, description `PR-5 executable raw fixture: fake + multisplit`, tags `["fixture","raw","exec"]` |
| Profile | one TCP profile, ports `443`, payload `tls_client_hello` |
| Asset | one deterministic 36-byte fake TLS ClientHello record blob (`160303001f0100001b0303f0f1...000000`) |
| Stage 1 | `fake`, blob asset, `tcp_seq=-1000` (non-consuming; fake frame outside server receive window so passive observer sees it first, real stream unaffected) |
| Stage 2 | `multisplit`, positions `1,midsld`, NODROP clear -> consuming stage that stops the chain and replaces the ClientHello prefix |
| Modifiers | no `tcp_ts`, `tcp_md5`, `delay`, `repeats`, `seqovl`, or pattern asset -> timestamps not required and plan deterministic |
| Requirements | `FLOW_STREAM / RAW_IPV4 / TCP_REPAIR_SENDQ / REPAIR_NO_WP` (`0x0f`) |
| Plan | `d2_raw_ir_check` OK; `d2_raw_plan_build` OK consuming; single-record `HELLO_WWW` (82 B) -> 4 frames (1 fake asset + 3 slices at 1 and midsld, consumed=82); `d2netlib` 76-byte ClientHello -> 3 slices 1/67/8; plan metadata 128 B `<= 16 KiB`, no `NEEDS_TS` |

The generator validates the compiled IR shape before writing (requirements
`0x0f`, raw-only profile shape/ports/payload, fake fields, consuming
multisplit fields, positions NUM:1 + MIDSLD:0, exact 36-byte asset bytes,
stage/position counts, worst-case frame bound).  Generator is deterministic
and reproduces the existing flow/raw/set512 fixture bytes and manifest lines
unchanged; `manifest.txt` and `tests/fixtures/README.md` document the new
fixture.  `d2_raw.snap` (fake-only, requirements raw, 71 D1 + 1 non-consuming
D2) remains unchanged as the startup refusal fixture and is never made
executable.  `d2_tlsrec.snap` remains the flow harness fixture.

### 6.2 Privileged raw netns harness and `rawcap.py`

Additive files (existing `run-netns.sh` and Python helpers are not modified):

- `src/tunvless/tests/desync2/run-raw-netns.sh` — `selftest`, `flow`, `raw`,
  `all` cases; reuses the PR-4 topology (client/router/server netns, veths,
  NAT REDIRECT, IPv4/IPv6 addresses) and helpers.  `selftest` needs no
  root/network/binary: parses Python files, runs existing helper selftests and
  `rawcap.py selftest`, validates both fixture manifests and the
  `d2_raw_exec.snap` ID/hash.  `raw` requires Linux `ip`, `iptables` NAT
  REDIRECT, `python3`, `timeout`, `/dev/net/tun`, and root/user-namespace
  privileges; it probes raw capabilities independently in `d2r` before checks
  (`rawcap.py probe-caps`, expecting raw_usable bits `0x0f`) and skips raw
  with exit 77 when unavailable (when only raw is requested; never counted as
  pass in `result.json`).  As root it re-execs in `unshare -mn` with private
  `/run`, private netns names, and traps; host network state is never touched.
- Raw case coverage:
  - startup sanity: independent caps probe `raw_usable`/`bits==0x0f`, manual
    raw `ready` + TUN `d20` exists, argv has FD 198/direct mode/no await-start/
    no D1 flags, FD 198 closed after load, no `dsylearn` threads, no
    `.desync`/`.policy` files, host namespace free of harness links;
  - raw execution with `d2_raw_exec.snap`: deterministic TLS ClientHello
    (SNI `www.example.com`) + 512-byte suffix; peer stream/reply byte-exact
    (`verify.py split-tls`); detailed AF_PACKET capture on server veth `vs`
    verified by `rawcap.py verify-wire --mode raw-exec`: first client->server
    data frame is the 36-byte fake blob at `seq = snd_nxt - 1000`, original
    ClientHello record prefix is never sent, three real slices follow in order
    at expected seq offsets and reassemble the exact ClientHello, suffix
    follows at consumed end; every raw frame has valid IPv4/TCP checksums,
    IHL 5, DF=1, IP ID 0, inherited TTL/src/dst/ports, flags PSH|ACK, window
    502, ack = server rcv_nxt, urgent 0, TS option iff timestamps were
    negotiated (constant TSval, TSecr 0), no MD5 option, no window-probe
    packet at `seq base-1` (NO_WP check); fake/suffix never duplicate/omit
    stream bytes;
  - `/proc` watcher (`rawcap.py watch-fds --interval 0.005 --duration 60`):
    samples `pid/net/raw` inodes vs `/proc/pid/fd`; active raw fds `<= 1` for
    raw exec, zero raw fds/sockets after relay, and zero raw fds for
    passthrough flows.  This is observational of one active attempt; the
    8-fd/512 KiB quotas and concurrent-attempt rules are unit-tested in
    `d2rawmatch`/`d2_raw_enginematch`;
  - passthrough non-applicability: TLS to port 8443 (profile port mismatch)
    and IPv6 TCP with SNI (raw-required strategy on IPv6) pass through
    byte-exact with no fake/raw replacement frame and zero raw fds opened
    (`verify.py passthrough-tls` + `verify-wire --mode passthrough` + fd
    watcher); IPv6 setup skips cleanly if kernel cannot configure `fd00::/64`;
  - negative startup cases with a running D1 pinned `tcp:0` tunnel on `d10`
    (HTTP byte-exact before/after): corrupt `d2_raw_exec.snap`, fake-only
    non-consuming `d2_raw.snap`, undersized `--desync2-reserve 1` (when
    advertised), and raw startup with capabilities dropped to `nobody` via
    util-linux `setpriv` or a root setuid fallback on BusyBox when
    `setpriv --reuid` is unsupported (skipped when namespace cannot switch
    uid) must exit 2, emit no `ready`, emit a valid JSON `bad_config` event,
    create no TUN `d20` (observed with `ip monitor link` and post-check), and
    leave no leftover D2 process in `d2r`; D1 stays alive and keeps serving;
  - flow case: focused flow-only regression on `d2_flow.snap` (split TLS +
    HTTP GET byte-exact) plus D1 pinned HTTP coexistence while D2 runs.
- `rawcap.py` — stdlib-only independent helper with subcommands: `selftest`
  (parser/checksum/raw-plan reference/verify-wire synthetic checks including
  mutation cases for original-prefix-before-fake, swapped real slices, bad
  checksum, window probe, wrong window, passthrough with/without fake),
  `probe-caps` (same raw/TCP_REPAIR/NO_WP semantics in Python),
  `capture` (AF_PACKET detailed parsed IPv4/TCP fields/options/checksum
  validity/payload hashes), `watch-fds` (`/proc` raw inode/fd sampler),
  `verify-wire --mode raw-exec|passthrough` (independent frozen raw-plan
  reference for the fixture; asserts wire semantics).  It has no dependency on
  production C.  `raw_golden_ref.py` is the independent Python RFC 791/793
  frame/checksum reference used by `d2rawmatch.c` golden vectors.
- Artifacts (`D2_ARTIFACT_DIR`, default `.../artifacts/raw-<case>`):
  `meta.txt` including raw cap probe JSON, `stdout.log`, `stderr.log`,
  `tun.log`, `peer.log`, `result.json` (`pass|fail|skip`, counts, per-check
  results), `frames.json` aggregated detailed captures, `work/` with per-test
  `frames-*.json`, `verify-wire-*.json`, `fdwatch-*.json`, `caps*.json`,
  bad-config events/logs.
- Harness boundaries/limitations: no server-RST-mid-plan or old-kernel/no-NO_WP
  live injection in the netns script (unit fake I/O covers RST/abort/lease
  cleanup; kernel probe covers NO_WP availability); explicit `SO_MARK`/
  fallback-table mark routing is not asserted end-to-end (unit vectors cover
  attrs read/open inheritance); same-profile raw+flow gap intentionally
  untested/unclaimed; harness supports older pre-PR-5 flow-only binaries by
  exit-77 skip, which is compatibility behavior for old binaries, not a PR-5
  state claim.

### 6.3 Build and CI wiring

- `src/tunvless/Makefile`: production `DESYNC2_CORE_SRC` now includes
  `d2caps.c` and `d2raw.c` (non-Linux stubs compiled in), so `tunvless`
  production links raw core + S8 wiring; `UNIT` includes `d2_bootmatch`,
  `d2_dialmatch`, `d2capsmatch`, `d2rawmatch`, `d2_raw_enginematch` (all D2
  tests in `make test`); test link lines use JSON-free subsets
  (`DESYNC2_BOOT_SRC`, `DESYNC2_CORE_SRC`, `PR1_JSONFREE_SRC`,
  `D2_D1_DESC_SRC`, control/ckcode where needed, `osrand.c` and `-lpthread`
  for engine/dialer/raw engine tests).  New additive target
  `desync2-raw-e2e` runs `run-raw-netns.sh all`; existing `desync2-e2e`,
  `desync2-boot-test`, and `e2e` targets remain.
- `.github/workflows/check-c.yml`: new `desync2_raw_netns` job (ubuntu-24.04,
  timeout 30 min) gates on presence of `run-raw-netns.sh`, `d2raw.c`,
  `--desync2-id` in `main.c`, and `run-raw-netns.sh` in Makefile; installs
  iproute2/iptables/python3/python3-cryptography/openssl/curl, fetches
  wolfSSL, builds `tunvless` with `CFLAGS_EXTRA=-Werror`, runs
  `run-raw-netns.sh selftest`, runs privileged `run-raw-netns.sh raw` under
  `sudo`, treats exit 77 as a CI failure with annotation, and uploads artifact
  `desync2-netns-raw` (always, retention 7 days).  Existing `tunvless` job
  runs `make CFLAGS_EXTRA=-Werror test` (now includes new D2 unit tests),
  interop build, ASan `make test`, and existing e2e; backend `build_test` runs
  backend `make test` + sanitizers/TSan/static_analysis/fuzz; existing
  `desync2_netns` flow job unchanged.
- `tunvless_cross` qemu test list adds `d2_bootmatch`, `d2capsmatch`,
  `d2rawmatch`, `d2_raw_enginematch` (on top of existing
  `d2_registrymatch d2poolmatch d2_flightmatch d2_enginematch d2_dialmatch`);
  qemu runs on aarch64/mipsel/mips user-mode with existing skip list only
  `tunnelmatch` for mips.  These are cross-built unit/portability checks only,
  not raw runtime execution on MIPS/old kernels.

## 7. Known limitations, audit notes, and residual boundaries

- **Same-profile flow+raw gap remains open and unclaimed:** `tlsrec`/`split`
  combined with raw stages in one profile is `UNSUPPORTED` at boot and
  planners; ENGINE task 5.5 is not claimed.  Mixed IRs with separate flow-only
  and raw-only profiles are supported and require whole-IR raw caps.
- **IPv6/UDP/QUIC boundaries:** raw is IPv4-only; raw-required/mixed strategies
  on IPv6 flow are clean `not_applicable` passthrough before mutation; UDP and
  QUIC never enter D2 raw/dialer paths; no raw IPv6/UDP/QUIC support is
  claimed.
- **Auto/frontend/PR-6/PR-7:** Auto remains legacy D1; D2 Auto/policy/learner,
  frontend D2 UI, full staging/runtime API integration, and PR-7/later
  acceptance gates remain outside PR-5 and unclaimed.  S9 acceptance,
  shared-vector manifest/sanitizer/static-analysis authoritative artifacts,
  and target-device CPU/RSS/perf measurements remain pending S9/PR-6/PR-7,
  not claimed by PR-5.
- **Harness limitations:** the `/proc` fd watcher is a 5 ms observational
  sampler (`--interval 0.005 --duration 60`) over one active attempt; it does
  not prove absence of sub-5 ms transient fds or exercise the 8-fd/512 KiB
  concurrent-attempt limits (unit tests do).  The raw netns case requires a
  privileged Linux environment (root or user namespaces with CAP_NET_RAW/
  CAP_NET_ADMIN/TCP_REPAIR/NO_WP); inability to probe/run skips with exit 77,
  which CI treats as failure.  The netns script does not inject server RST
  mid-plan, old-kernel/no-NO_WP behavior, or end-to-end mark/bind routing;
  those are covered by fake-I/O unit tests and the runtime kernel probe.
- **No local old-kernel/MIPS raw runtime claim:** PR-5 verification did not
  establish an old-kernel or real MIPS/be raw runtime test, and no
  QEMU-system/MIPS raw runtime or device performance/memory claim is made.
  CI `tunvless_cross` runs cross-built unit tests under qemu-user only;
  `d2capsmatch`/`d2rawmatch`/`d2_raw_enginematch` fake-I/O/portable logic
  coverage crosses architectures without requiring raw capabilities.
  `d2capsmatch` non-Linux host adds only the ENOSYS stub test.
- **Documentation state:** PR-4 docs (`PR-4-CONTRACT.md`, `PR-4-PROVENANCE.md`,
  `PR-4-TEST-MATRIX.md`) are historical at `64ddf65`/`3da2b85` and describe
  the flow-only boundary; this PR-5 contract/provenance/matrix records the
  final PR-5 behavior at `dabb3fb` and supersedes PR-4 where raw is accepted.
  The PR-5 docs contain no obsolete pre-integration or S8-placeholder wording.
- **Audit closures reflected here:** S7 audit blockers were resolved in
  `4d6d40b` and later hardening: `queue_len` clearing on clean recovery,
  distinct `SNDBUF_UNCONFIRMED` non-clean state and lease handoff, per-profile
  mixed policy with explicit selected-profile classification, independent
  golden vectors/provenance, strict/tidy/frame-safe fixture/test layout,
  hardened raw harness capture temporary naming (client result JSON no longer
  clobbered), BusyBox setuid capability-drop fallback, and added raw fixture
  boot refusal/success coverage in `d2_bootmatch`.
