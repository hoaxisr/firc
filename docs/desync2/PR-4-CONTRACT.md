# Desync2 PR-4: frozen contract and design record

This document records the integrated PR-4 contract on branch
`desync2/pr-4-engine` at final PR-4 HEAD
`b264e0a93d7eb0dcec128d360501330a8be65ec8` (code/fix baseline through
`b264e0a`, plus this docs-only commit on top; at the time of this docs update,
Pre-CI Gate rerun and CI results are not yet available). Completed history:
S5/S6 integration and behavior landed through `64ddf65`; docs/audit/CI
cleanup followed at `a1d1d92`/`3da2b85`/`33c99d2`; PR-4 test clang-tidy
cleanup `717df4c`; backend pre-CI cleanups `c7d7d85`; final relay
backpressure wakeup and tunvless production warning cleanup `b264e0a`. The
existing D1 `e2e` target is untouched (the dedicated `desync2-e2e` target and
separate `desync2_netns` CI job remain additive). This is a documentation-only
update of the three PR-4 docs; no production code, tests, build files,
workflow, or plan files are changed by this record, and no test run result or
Pre-CI/CI pass count is claimed here. Authoritative run results belong in the
audit/CI artifacts.

PR-4 remains **flow-only**. The PR-5 raw preparation branch
`desync2/pr-5-raw-prep` (commit `929f31f0`, S7 audit fixes) is a separate
branch and is **not** included in PR-4; its S7 prep re-audit recorded GO with
B1/B2 non-blocking notes.

Status vocabulary used below:

- **Implemented at b264e0a** — present in the tracked source, test, fixture,
  script, build, or workflow files at the final PR-4 code baseline above
  (including the completed fix/cleanup history through `b264e0a`).
- **Residual / pending S9 or PR-5/PR-6** — genuinely remaining work, clearly
  labeled (shared-vector provenance, raw core/raw-in-engine, runtime capability
  probe, Auto/policy/learner integration, acceptance/CI results).
- Coverage statements in this document are static source-level descriptions;
  see `PR-4-TEST-MATRIX.md` for the source-to-invariant mapping and the
  explicit non-claim of unrun results.

Primary design/planning inputs (read-only): `PR-4-5_IMPLEMENTATION_PLAN.md`
(G1–G12, S0–S9, §3–§6, §7), `DESYNC2_ENGINE_DESIGN.md` §7–§8 and §11.12,
`DESYNC2_POLICY_DESIGN.md` §8.1.1–8.1.2 and §10.6, and
`DESYNC2_UI_API_DESIGN.md` §2.6–2.7 and §3.3–3.5.

## 1. Scope and PR-4 flow-only boundary

**Implemented at b264e0a**

- PR-4 implements the **flow-only** Desync2 path:
  - JSON-free PR-1 bootstrap/registry and snapshot decoding
    (`src/tunvless/src/desync2/d2registry.[ch]`, `d2io.[ch]`, PR-1 JSON-free
    strategy subset);
  - process first-flight pool, flight planner, flow engine
    (`d2pool.[ch]`, `d2flight.[ch]`, `d2engine.[ch]`);
  - manual flow-only child boot/CLI/control events and `d2start` handshake
    (`d2boot.[ch]`, `src/tunvless/src/main.c`, `src/tunvless/src/control.[ch]`);
  - manual flow-only dialer/relay adapter (`d2dial.[ch]`, `desync_dialer2`);
  - pure B-4 supervisor modules (`tunadmit.[ch]`, `tunsnap.[ch]`, retained
    snapshot bytes in `strategy_snapshot_host`) **and** their supervisor
    integration in `tunsup.c`, `tunrun.[ch]`, `tunproto.[ch]`, `main.c`,
    `compat.c`/`strategy_compat.h`, `tunnel_strategy.[ch]`;
  - flow-only static compatibility, CLI/control events, fake-child integration
    tests, `desync2-boot.sh`, the netns e2e harness `tests/desync2/`, and CI
    wiring in `.github/workflows/check-c.yml`.
- Supported flow profile shapes are exactly `{split}`, `{tlsrec}`, and
  `{tlsrec, split}` (in that order; `tlsrec` first, optional `split` last).
  `split` alone has exactly one stage. Anything else is rejected before commit
  with `D2_PLAN_UNSUPPORTED` (clean pre-commit result; see §3.5).
- Raw-requirement strategies (`fake`, `multisplit`, `multidisorder` anywhere in
  any profile/stage) are rejected cleanly in PR-4 at every layer:
  - static compatibility (`compat.c`) marks a valid flow-only D2 entry
    compatible and a raw-requirement D2 entry incompatible with the exact
    reason `FIRC_STRATEGY_D2_RAW_UNAVAILABLE_REASON`
    (`"desync2 raw operations are not available in this flow-only build"`),
    derived from `firc_d2_requirements_derive()`;
  - manual tunnel strategy resolution (`tunnel_strategy.c`) accepts flow-only
    Desync2 and refuses raw-required Desync2 with the same exact reason as
    defense in depth even if a snapshot entry was artificially marked
    compatible;
  - child startup (`d2_boot_load`) refuses a raw-requirement manual ID before
    TUN/ready with structured `bad_config` kind `other` and a why mentioning
    raw execution is unsupported in this flow-only build;
  - the flow plan builder rejects any requirement mask containing raw bits
    with `D2_PLAN_UNSUPPORTED`, which the engine turns into a clean pre-commit
    `LOCAL_ERROR_CLEAN`.
  There is no raw plan, raw frame builder, raw socket, repair queue, lease
  wiring, capability probe, or raw distribution in `tunvless` at `b264e0a`.
  The shared requirements helper sets `FIRC_D2_REQ_RAW_MASK` for those
  operations.
- Flow-only stages with non-zero stage flags
  (`FIRC_D2_STAGE_FLAG_NODROP`, `FIRC_D2_STAGE_FLAG_TCP_MD5`), non-default
  `repeats` (must be 1), non-zero `seqovl`/`tcp_seq`/`tcp_ts`, or any
  `blob_asset`/`pattern_asset` (must be -1) are rejected as unsupported by the
  flow planner. `tlsrec` additionally requires `delay_ms == 0`.
- **No cJSON, libyaml, JSON parser, strategy compiler, or built-in strategy
  assets enter the production `tunvless` link.** `src/tunvless/Makefile` links
  `DESYNC2_BOOT_SRC` (`d2io.c`, `d2registry.c`), `DESYNC2_CORE_SRC`
  (`d2pool.c`, `d2flight.c`, `d2engine.c`), `DESYNC2_D2BOOT_SRC`
  (`d2boot.c`), `DESYNC2_DIAL_SRC` (`d2dial.c`), the JSON-free
  `PR1_JSONFREE_SRC` list (`strategy_error.c`, `requirements.c`, `limits.c`,
  `metadata.c`, `ir.c`, `snapshot.c`, `d1_provider.c`, `crypto/sha256.c`,
  `util/utf8.c`, `util/err.c`), and the generated `d1_descriptors.c` table.
  `json_strict.c`, `d2.c`, `catalog.c`, `snapshot_encode.c`, and libyaml are
  linked only into `fircd`/backend-c tools. Unit tests `d2_*match` link the
  same JSON-free subset (`d2_bootmatch` also links `src/control.c` and
  `src/lib/ckcode.c`) and read the checked-in `.snap` fixtures as raw binary
  bytes. An explicit `nm`/CI symbol gate for this split is still residual
  S9/N10.
- **D1 behavior is unchanged.** The PR-4 core commits (`d58a94e`, `04eed35`,
  `268f6f8`, `94592cd`) do not modify
  `src/tunvless/src/desync/*`, `src/tunvless/src/tunnel/*`,
  `src/tunvless/src/main.c`, or `src/tunvless/src/control.[ch]`. The S5/S6
  commits (`a8410f9` through `64ddf65`) touch `main.c`/`control.[ch]` additively
  for the manual Desync2 path/events (and bound the existing `check`/`svc`
  control-line formatting), while leaving the D1 dial/desync memory/fallback
  paths, argv forms, and D1 files intact. The intervening commit `1363cfa`
  (`fix(tunnels): reject missing derived-id source text`) is an unrelated
  `tunnels/tconfig.c` validation fix. Manual D2 never reads `.desync`/`.policy`
  files, never starts `dsylearn`, never sends D1 node/inbound/wake/service
  commands, and never falls back to D1 (`ctl_start_map_d2` uses no-op hooks;
  `update_nodes` copies only config fields for manual D2; `d2dial` has one TCP
  socket, no spare/re-dial). D1 auto and D1 manual/pinned children keep their
  existing argv (`--desync-pin`/`--desync-mem`) and acquire no B-4 resources.
- **Snapshot transport at the child-registry layer** is one inherited read-only
  FD (agreed child number `198`: `FIRC_D2_SNAPSHOT_FD` and
  `FIRC_TUNSNAP_CHILD_FD`), read once into a transient `2 MiB + 1` byte buffer,
  closed on every outcome, decoded into the process-lifetime `d2_registry`, and
  the transport buffer is freed immediately after decode. No path, envelope,
  JSON, second channel, or concurrent pipe writer is used. The child CLI/FD
  exemption, supervisor export/dup2, and handshake are implemented (see §2.4,
  §2.5, §4.2, §4.5).
- PR-5 raw preparation is separate: branch `desync2/pr-5-raw-prep` commit
  `929f31f0` is not part of PR-4; S7–S9 raw core/raw-in-engine/acceptance
  remain pending.

Stages at `b264e0a`:

| Stage | Status |
| --- | --- |
| S0 contract closure | JSON-free decode split, requirements helper, fixture generator, local G10 semantics/tests, static compat wiring and CLI/FD/supervisor decisions complete; shared-vector provenance remains S9/PR-5. |
| S1 snapshot/registry boot | Implemented (`d2io`, `d2registry`, fixtures; `D2_REGISTRY_GRANT_NONE` sentinel and bounded read-once FD load). |
| S2 pool/lifecycle | Implemented (`d2pool`, result/phase constants, exact pool/quota/lease/fd ledger primitives). |
| S3 first-flight/plans | Implemented (`d2flight`, tests; zero-cut `tlsrec` no-op/split fallback and trailing-byte doc closure). |
| S4 flow execution/relay | Implemented (`d2engine`, tests; mandatory `d2_io_ops` validation, clean zero-accept/relay fixes; bounded lazy relay tail lives in the S5 adapter). |
| S5 manual dialer/CLI/e2e | **Implemented at b264e0a**: `d2dial.[ch]`, `d2boot.[ch]`, `--desync2-*` CLI flags, control events, `d2start` handshake, `ctl_close_inherited_fds_except`, teardown ownership lock, `d2_bootmatch`/`d2_dialmatch`, `desync2-boot.sh`, `desync2-boot-test`/`desync2-e2e` targets, `tests/desync2/` netns harness + `d2_tlsrec.snap`, CI `desync2_netns` job. |
| S6 supervisor B-4 | **Implemented at b264e0a**: single cache/admit ledger owner in `tunsup.c`; exact handle bytes/estimate; argv/FD 198 export+dup2; child events/generation binding; G8 option A overlap + rollback/stop-reap-first/refusal paths; `tunrun`/`tunproto`/`main`/`compat`/`tunnel_strategy` wiring; fake-child integration tests in `test_tunsup` and updated strategy/API tests. |
| S7–S9 raw core, raw-in-engine, acceptance | Pending PR-5/S9; PR-5 raw-prep branch is separate and not included. |

## 2. Constants, limits, and budgets

### 2.1 Engine constants (`src/tunvless/src/desync2/d2.h`)

| Constant | Value | Meaning / status |
| --- | --- | --- |
| `FIRC_D2_SNAPSHOT_FD` | `198` | Agreed child snapshot FD number; also `FIRC_TUNSNAP_CHILD_FD` in `tunsnap.h`. Supervisor argv passes `--desync2-snapshot-fd 198` and `posix_spawn` dup2 places the exported FD at 198; child `--desync2-snapshot-fd` parses any decimal fd > 2. |
| `D2_FLIGHT_MAX` | `64 KiB` | First-flight stream data cap per flow; collection/after-flight quota limit. |
| `D2_PLAN_MAX` | `16 KiB` | Plan metadata quota; `d2flight.c` has `_Static_assert(sizeof(d2_flow_plan_t) <= D2_PLAN_MAX, ...)`. |
| `D2_STEPS_MAX` | `256` | Maximum plan steps per flow; exceeding it is clean `D2_PLAN_TOO_LARGE`. |
| `D2_STEP_LITERAL_MAX` | `5` | Literal prefix bytes per step (a TLS record header). |
| `D2_POOL_BYTES` | `1 MiB` | Process first-flight pool arena maximum (caller-owned buffer; tests may use smaller overrides). Manual boot allocates one 1 MiB arena only after all registry/ID/capability checks pass. |
| `D2_RAW_LEASE_BYTES` | `512 KiB` | Raw lease byte budget; PR-4 only provides ledger primitives/tests. |
| `D2_RAW_LEASES` | `8` | Raw lease count budget; ledger primitives only until PR-5. |
| `D2_RAW_FDS` | `8` | Raw fd count budget; ledger primitives only until PR-5. |
| `D2_QUANTUM_BYTES` | `32 KiB` | Maximum payload bytes handed to `send` in one `step`/`due` pass. |
| `D2_QUANTUM_FRAMES` | `16` | Reserved/tested constant for PR-5 raw frame quantum; not used by flow engine at `b264e0a`. |
| `D2_ADMIT_WAIT_MS` | `1000` | Admission/resource wait deadline from the first accepted byte; not reset. |
| `D2_COLLECT_TIMEOUT_MS` | `250` | Collection window from the first accepted byte. |
| `D2_ADMIT_RETRY_MS` | `50` | Planning/resource-wait retry granularity (poll wake, no busy loop). |
| `D2_ATTEMPT_EINTR_RETRIES` (`d2engine.h`) | `16` | `send`/`shutdown` EINTR retry bound. |

Per-attempt quotas (`d2_attempt_open`): data quota `64 KiB` (`D2_FLIGHT_MAX`),
plan quota `16 KiB` (`D2_PLAN_MAX`). Pool block headers/alignment are counted
in pool `used_bytes`/`peak_bytes`; quota `used_bytes` counts requested payload
bytes. The pool is caller-owned, non-global, single-threaded per owner context
(in the manual dialer, one `pthread_mutex_t` in `d2dial_ctx_t` serializes
attempt/pool operations across stack threads).

### 2.2 PR-1 registry/snapshot limits (`strategy_limits.h`)

| Limit | Value | Behavior |
| --- | --- | --- |
| Serialized snapshot wire | `2 MiB` (`FIRC_STRATEGY_SERIALIZED_MAX_BYTES`) | Child read cap is `2 MiB + 1` byte; over-limit is structured `SET_LIMIT`. |
| Entries | `103` total (`71` D1 + up to `32` D2) | `SET_LIMIT`; snapshot wire header is `56` bytes, magic `"FIRCSN01"`, ABI version 1. |
| D2 documents | `32` (`FIRC_STRATEGY_MAX_D2_DOCUMENTS`) | `SET_LIMIT`. |
| Resident per D2 strategy | `64 KiB` | Structured `DOC_LIMIT` (`FIRC_STRATEGY_ERROR_DOC_LIMIT`). |
| Resident D2 set/snapshot part | `512 KiB` (`FIRC_D2_SET_RESIDENT_MAX_BYTES`) | Structured `SET_LIMIT`; `d2_resident_bytes` (includes the unified `2048`-byte container accounting and may exceed `resident_bytes` for metadata-heavy D2 sets). |
| Full decoded snapshot resident | **not capped at 512 KiB** | Checked against the PR-1 `reserve.resident_bytes` estimate (and optional non-zero grant); may exceed 512 KiB within a valid 32-D2 set/reservation (`04eed35`, `d2_set512.snap` has 524,288 D2 bytes and 551,280 full resident bytes per fixtures README). |
| Decode workspace | `0` (`FIRC_STRATEGY_DECODE_WORKSPACE_MAX_BYTES`) | Preflight validates without allocation; decode allocates returned objects only. |
| Strategy ID | `67` chars: `d2:` + 64 lowercase hex (D1 `d1:`) | Manual D2 validation requires exact syntax, source D2, engine D2, `valid == true`, IR present, derivable requirements, and (in boot) static-compatible plus flow-only requirements. |
| IR wire | `"FIRCIR01"`, 92-byte header, ABI 1, schema 1, LE; max `64 KiB + 256` bytes | Decoded/validated by PR-1; `d2_req_from_ir` / `firc_d2_requirements_derive` uses PR-1 accessors only. |
| Schema bounds | 32 profiles, 16 stages, 16 positions, 64 port ranges, 64 assets, 60,000 asset bytes, 10,000 ms max delay, repeats 1..16 | Enforced by PR-1; flow planner further restricts to the PR-4 shapes above. |
| Grant sentinel | `D2_REGISTRY_GRANT_NONE` (`(size_t)SIZE_MAX`, `d2registry.h`) | Only value meaning "no supervisor reservation supplied" (self-check of estimate/limits only). Any other value, including **0**, is a real grant and must satisfy `resident_bytes <= granted_reserve`; short/zero grants fail `SET_LIMIT` with field `"reserve"`. |

Registry accounting note (G3): `d2_registry` embeds the decoded
`firc_snapshot_t` directly and adds no heap lookup/order/requirement tables;
`d2_registry_view_at` is pointer-only. The small caller-owned `d2_registry_t`
control header and allocator metadata are **not** included in PR-1's
`reserve.resident_bytes`. Never claim `RSS <= reservation`.

### 2.3 Supervisor B-4 limits (`tunadmit.h`, `tunsnap.h`)

Every `firc_tunsup_t` owns exactly one `firc_tunsnap_cache_t` and one
`firc_admit_t`, created in `firc_tunsup_new()` and released in
`firc_tunsup_free()` after `firc_admit_shutdown()`; `tunsup` does not create a
second ledger or cache. `firc_tunsup_set_strategy_host()` supplies both the
decoded snapshot view (`strategies`) and the exact retained PR-1 bytes needed
for handle acquisition/export; `firc_tunrun_set_strategy_host()` forwards the
`main.c` `strategy_host`.

| Constant | Value | Meaning |
| --- | --- | --- |
| `FIRC_ADMIT_REGISTRY_BUDGET` | `4 MiB` | Sum of `resident_bytes` reservations of live + launched-not-confirmed-reaped child launches. |
| `FIRC_ADMIT_D2_SET_MAX` | `512 KiB` | Per-snapshot D2 set check in admission (validated independently of `resident_bytes`). |
| `FIRC_ADMIT_D2_STRATEGY_MAX` | `64 KiB` | Documented per-strategy limit; enforcement comes from PR-1 `DOC_LIMIT` mapping (`firc_admit_refusal_from_strategy_error`); the constant itself is not referenced by `tunadmit.c` logic (residual reserved constant). |
| `FIRC_ADMIT_TRANSPORT_MAX` | `2 MiB` | Temporary launch transport budget (separate from the 4 MiB resident ledger). |
| Workspace | `<= workspace_limit` | Supervisor passes `estimate.resident_bytes` as `workspace_limit` and `workspace_bytes` to `firc_admit_temp_enter`, with `transport_bytes = handle_len` (the serialized snapshot bytes); separate from the resident ledger. |
| Cache generations | `2` (`FIRC_TUNSNAP_CACHE_MAX_GENERATIONS`) | Max live immutable snapshot handles; third generation refused before allocation. |
| Serialized cache | `4 MiB` (`FIRC_TUNSNAP_CACHE_MAX_BYTES`) | Sum of live handle bytes; per handle max `2 MiB` (`FIRC_TUNSNAP_MAX_BYTES`). |
| `FIRC_ADMIT_MAX_RECORDS` / `FIRC_ADMIT_MAX_TUNNELS` | `64` / `64` | Fixed launch record table (reaped tombstones reusable) and tunnel generation table. |
| `FIRC_ADMIT_MAX_WAITERS` | `8` | Fixed single-flight gate wait queue capacity. |
| `FIRC_ADMIT_GATE_WAIT_MAX_MS` | `60000` | Maximum `wait_ms` accepted by `gate_acquire`; longer is `FIRC_ERR_INVAL` / `GATE_ERROR`. |
| `FIRC_ADMIT_TUNNEL_ID_MAX` / `CODE_MAX` / `WHY_MAX` | `16` / `40` / `192` | Bounded IDs/diagnostics. |
| Child snapshot FD | `198` | `FIRC_TUNSNAP_CHILD_FD` / `FIRC_D2_SNAPSHOT_FD`; exported to child FD 198 via `posix_spawn` dup2. |
| Supervisor defaults | gate wait `5000 ms`, launch timeout `30000 ms` | `firc_tunsup_new()` defaults; test setters clamp gate wait to `FIRC_ADMIT_GATE_WAIT_MAX_MS`. |

### 2.4 Implemented child startup, CLI, FD, events, and handshake contract

**Implemented at b264e0a.**

- **Child CLI flags** (internal supervisor-generated arguments; also accepted
  for direct netns harness runs):
  - `--desync2-id <d2:64-hex>` — manual D2 selection. Requires `--desync`;
    rejects `--desync-mem`, `--desync-pin`, duplicate `--desync2-id`, and the
    existing `--desync` node/list/check exclusions; syntax is exact
    `d2:` + 64 lowercase hex; errors exit 2 before loading a snapshot. Manual
    D2 never reads `.desync`/`.policy`, never invokes policy/learner/fallback,
    and uses the JSON-free boot path.
  - `--desync2-snapshot-fd <n>` — inherited read-only snapshot FD number.
    Required with `--desync2-id`, forbidden without it, duplicate rejected;
    strict decimal parser (`d2_boot_parse_snapshot_fd`) accepts only digits,
    no sign/suffix, `> 2`, `<= INT_MAX`, otherwise exit 2. No path/filename is
    accepted. The supervisor always passes `198` and dup2s its exported FD to
    child FD 198.
  - `--desync2-reserve <bytes>` — optional granted reservation from the
    supervisor (`estimate.resident_bytes`). Strict decimal `size_t` parser
    (`d2_boot_parse_reserve`; no sign/suffix/overflow, else exit 2 "bad option
    value"); duplicate or presence without `--desync2-id` rejected. If the
    flag is present, numeric `0` is rejected as `SET_LIMIT` ("granted
    reservation is zero"), values `> D2_BOOT_RESERVE_MAX` (4 MiB) are rejected
    as `SET_LIMIT`, and the positive value is passed as the real grant to
    `d2_registry_load_fd` (must fit the estimate). If the flag is omitted the
    child passes the explicit `D2_REGISTRY_GRANT_NONE` sentinel (self-check of
    estimate/limits only, no grant comparison). `--desync2-reserve 0` is never
    a "no reservation" sentinel.
  - `--desync2-await-start` — enables the two-phase G8 option A handshake;
    requires `--desync2-id` and `--control` (flag is idempotent; no duplicate
    check). After snapshot read/decode, registry validation, manual-ID
    requirement/capability checks and pool initialization (and the dialer
    context init), but **before** TUN creation/`stack_run`/`stop_on_signals`,
    the child emits `d2_prepared` and blocks reading stdin for `d2start\n`.
  - Additional internal/existing options used by the manual D2 argv:
    `--control`, `-d <dev>`, `-a <addr>`, optional `-m <hex mark>`, optional
    `--tcp-port <port>` plus optional `--tcp-pool <cidr>` when the pool prefix
    is non-zero, `--desync`, optional `--desync-fallback-mark <hex>`.
- **Exact supervisor argv** (`d2_build_argv`, asserted for a fresh launch by
  `test_tunsup.c:d2_manual_launch_argv_fd_handshake_and_ledger`): binary,
  `--control`, `-d`, dev, `-a`, addr, (`-m`, mark when non-zero),
  (`--tcp-port`, port when non-zero; `--tcp-pool`, pool when port non-zero
  and pool length non-zero), `--desync`, `--desync2-id`, strategy ID,
  `--desync2-snapshot-fd`, `198`, `--desync2-reserve`, decimal
  `estimate.resident_bytes`, `--desync2-await-start`,
  (`--desync-fallback-mark`, mark when non-zero). No `--desync-mem`,
  `--desync-pin`, node list, or path argument is passed. The reserve value is
  computed by `firc_strategy_snapshot_estimate()` over the exact retained
  handle bytes (`firc_tunsnap_handle_bytes()`), never synthesized by the
  supervisor.
- **FD 198 + inherited-FD exemption:**
  - `ctl_close_inherited_fds_except(keep_fd)` in `control.c` preserves one
    keep FD while closing every other fd > 2 (same `/proc/self/fd` scan and
    fallback loop as `ctl_close_inherited_fds`). `main.c` calls it with
    `g.desync2_snapshot_fd` when `--control` is set and a snapshot FD was
    supplied, otherwise calls `ctl_close_inherited_fds()` unchanged.
  - `main.c` closes the snapshot FD on parse-argument errors and on the
    `getppid() == 1` exit path; `run_desync2()` clears
    `g.desync2_snapshot_fd_set` and transfers ownership to `d2_boot_load()`,
    which closes the supplied non-negative FD on every outcome (null boot, bad
    ID, bad reserve, read error/limit, estimate/decode error, missing/invalid
    ID, raw refusal, incompatible strategy, pool allocation failure, and
    success; a negative fd is rejected without I/O).
    No path is ever passed to argv, and no second transport is used.
  - Supervisor export (`firc_tunsnap_export_fd_sys()` or test hook) returns a
    fresh read-only FD at offset 0 over exact handle bytes; `start_child()`
    places it at child FD `FIRC_TUNSNAP_CHILD_FD` (198) via
    `posix_spawn_file_actions_adddup2`, closes the parent's transient FD after
    `posix_spawn` on both success and failure, and handles `src == 198`: if
    the exported FD number already equals 198, it clears `FD_CLOEXEC` on the
    transient fd before spawn (because `adddup2(198,198)` may be a no-op and
    exec would otherwise lose the fd), and the parent still closes it right
    after spawn. `test_tunsup.c:d2_fd198_source_fd_guard_passes_snapshot_to_child`
    exercises the source==198 path and asserts parent FD 198 is EBADF after
    spawn and the child read exact bytes.
- **Read-once bounded snapshot:** `d2_registry_load_fd_ops()` reads the FD
  once into a `FIRC_STRATEGY_SERIALIZED_MAX_BYTES + 1` (2 MiB + 1) transient
  buffer, closes the FD through `io->close` on every outcome (including
  read/estimate/decode errors, invalid op table, bad/negative FD edge cases,
  and null output), runs `firc_strategy_snapshot_estimate()` and grant/D2-set
  checks, decodes into the process-lifetime `d2_registry`, and frees the
  transport buffer immediately after decode (also before returning estimate/
  decode errors). `FIRC_ERR_LIMIT` on over-2 MiB maps to structured
  `SET_LIMIT` field `"snapshot"`; decode/format errors map to `DOC_LIMIT`/
  `OTHER` per PR-1. `d2_boot_load()` zeroes `*boot` on failure so it is safe
  to pass to `d2_boot_free()`.
- **Structured control events** (exact single-line JSON on stdout only when
  `--control` is enabled; no cJSON in `tunvless`, emitter in `control.c`):
  - `d2_prepared`: exact `{"type":"d2_prepared"}\n` emitted after successful
    boot/dialer init and before waiting for `d2start` (only with
    `--desync2-await-start`).
  - `bad_config`:
    `{"type":"bad_config","kind":"doc_limit|set_limit|admission|busy|other","why":"..."}\n`.
    `why` is JSON-escaped and truncated into a bounded buffer (why buffer 300
    bytes, line buffer 512, single line). Child boot maps PR-1 error kind
    `DOC_LIMIT` → `doc_limit`, `SET_LIMIT` → `set_limit`, everything else
    (including raw-required manual ID, missing/malformed ID, dialect/dialer
    init failure) → `other`. `d2_boot_load()` failures emit one `bad_config`
    with the PR-1 why (or a fallback limit/refusal text) and exit 2 without
    starting the dialer, TUN, or `ready`; a failed `d2start` handshake emits
    `bad_config` kind `other` with `"Desync2 start handshake aborted or
    refused before d2start"`, releases boot/dialer/registry/pool, and exits 2.
    Without `--control` no stdout event is written but the child still exits 2.
    The emitter enum/proto supports all five kinds; the supervisor also uses
    the same kind vocabulary for its own admission/gate/snapshot refusals and
    state `why` diagnostics.
  - `ready` remains the existing event (`{"type":"ready","dev":...}`), emitted
    only after TUN setup and `desync2_ready()`; supervisor confirms it only
    after `d2_prepared` + `d2start` + launch identity checks.
- **`d2start` handshake (`d2_boot_await_start`):** reads stdin one byte at a
  time so bytes after the accepted line remain available to the later
  control-map reader; skips empty lines (`\n` or `\r\n`); accepts exactly
  `d2start\n` (7 characters + LF) and returns 0; rejects EOF, read errors,
  CR before LF (`d2start\r\n`), any other non-empty line, and overlong lines
  (>15 bytes) with -1. The supervisor sends `d2start\n` through the child's
  stdin pipe in `d2_send_start_primary()`: immediately upon `d2_prepared` for
  fresh, stop-first, rollback, and promoted primary launches; for overlap
  option A it waits until old is confirmed reaped (`d2_promote_secondary()`
  then sends `d2start`). The write is buffered through the normal nonblocking
  stdin writer so pending bytes remain ordered. If delivery cannot be armed,
  the supervisor records a failure and terminates the child.
- **Control stdin/events validation:** `tunproto.c` parses `d2_prepared` as
  `FIRC_TEV_D2_PREPARED` and `bad_config` as `FIRC_TEV_BAD_CONFIG` with
  `bad_kind` restricted to `doc_limit|set_limit|admission|busy|other` and
  optional string `why` copied into `why` (malformed kind/missing non-string
  why/trailing garbage → `FIRC_TEV_BAD`). `tunsup.c` ignores events from
  terminating/secondary-before-handoff children as appropriate; a child
  `ready` cannot confirm a launch before `d2_prepared` and `d2start` (see
  §4.5).

### 2.5 Implemented manual flow-only dialer/relay adapter (`d2dial.[ch]`)

**Implemented at b264e0a**

- `desync_dialer2`: `.name = "desync2"`, `.caps = DC_NO_UDP6` (no
  `DC_PRECONNECT`, `DC_UDP_OWN`, `DC_ACK_PACED`), session struct
  `<= 128` bytes containing only control state (`fd`, ctx/attempt pointers,
  clean-drain pointer, lazy relay tail pointer, port/address/phase/flags);
  attempt data/plans live in the caller-owned 1 MiB process pool. One
  established nonblocking TCP fd per flow; no second connection, no spare/
  preconnect session, no re-dial (`SEND_REDIAL` is never returned), and no
  D1 fallback/`.desync`/`.policy` interaction.
- `d2dial_ctx_init()` requires a caller-owned `d2_pool_t` and `firc_d2_ir_t`,
  selects `d2_io_sys` when `io == NULL`, stores optional `prepare_sock` and
  `now_ms` (NULL → `CLOCK_MONOTONIC` in ms), and initializes one
  `pthread_mutex_t` that serializes pool allocation and active-attempt
  operations in the context (no global malloc hooks, no global allocator
  state). `d2dial_ctx_destroy()` destroys the mutex and zeroes the context.
- **UDP/QUIC refusal before socket:** `d2d_flow_open()` refuses `udp || quic`,
  non-`IPPROTO_TCP` flows, NULL/ctx-less arguments, and invalid state before
  touching the session/socket/pool; `d2d_dgram_frame()` returns 0;
  `d2d_deliver()` refuses `udp`; stack IPv6 UDP is also refused via
  `DC_NO_UDP6`. The test `d2_dialmatch.c:test_metadata_and_refusals` exercises
  UDP/QUIC combinations for ports 53/443/8443 and IPv6 and asserts no
  prepare/send/recv/close/pool activity. No D1 fallback path exists in the
  adapter.
- **Connect:** `d2d_connect()` requires phase `OPENED`, `prepare_sock != NULL`
  (NULL returns `EPERM`, refusing unmarked dialing), and a positive timeout
  (defaults to 1 s). It creates AF_INET/AF_INET6 `SOCK_STREAM`, sets
  `FD_CLOEXEC`, calls `prepare_sock(fd)` (production `tr_sock_prepare`), sets
  `SO_SNDTIMEO` and `TCP_NODELAY`, performs the blocking connect (converts
  `EINPROGRESS`/`EAGAIN` to `ETIMEDOUT`), then sets `O_NONBLOCK`; every
  failure closes the fd. No raw/UDP socket is created.
- **Pool/attempt lifecycle:** the first client data on a linked TCP flow
  allocates one `d2_attempt_t` from the process pool (`d2_pool_alloc`) and
  opens it with the session fd, d2dial ctx I/O table, pool, IR, destination
  port and `ipv6` flag; the engine owns attempt buffers within the 64 KiB
  data + 16 KiB plan quotas. Clean, applied, abort, killed, and closed paths
  release the attempt and its owned bytes exactly once; after clean/APPLIED
  the pool is empty (tests assert `used_bytes == 0`, `live_blocks == 0`,
  `release_rejects == 0`). The context mutex guards attempt creation/send/
  due/read/finish/close; post-APPLIED direct relay uses no pool allocation,
  copy, timer, or accounting.
- **Direct relay + bounded 64 KiB lazy tail (`d2dial.c`):** the stack send
  contract is all-or-nothing per call (`SEND_OK` owns all `n` bytes;
  `SEND_AGAIN` owns none). `d2d_relay_send()` keeps the whole-write fast path
  zero-copy and allocation-free. Any nonblocking relay send that hits
  EAGAIN/EWOULDBLOCK or zero progress — **including at offset 0** — is
  adopted into the per-session tail: the unwritten bytes (`d + off`, `n -
  off`) are appended into a lazily `malloc`'d `D2D_RELAY_TAIL_MAX = 64 KiB`
  buffer (allocated lazily on the first EAGAIN) and the call returns
  `SEND_OK` because the adapter now owns the whole call; stack
  `upstream_send` then calls `due()`, which flushes the tail and returns
  `next_ms = 0` to arm EPOLLOUT. If a tail already exists and an append
  cannot fit (tail full or append would exceed 64 KiB, including a >64 KiB
  call while pending), the call returns `SEND_AGAIN` without writing new
  bytes; if that refused call is stack-sized (`n <= D2D_UP_WRITE_MAX =
  16 KiB`), the session sets the `relay_blocked` flag. `d2d_due()` returns
  `next_ms = 0` while the pending tail remains; after the tail drains (and
  any deferred shutdown is done), `relay_blocked` produces one one-shot
  `next_ms = 0` writable wakeup for the stack early buffer and is cleared,
  then `due()` returns `-1`. `relay_blocked` is cleared when a later append
  succeeds, on a successful fast-path send, on reset, and after the one-shot
  due wake. A single >64 KiB relay call with no pending tail returns
  `SEND_FATAL` before writing. `up_write()` returns
  `D2D_UP_WRITE_MAX = 16 KiB` so stack send calls are bounded well below the
  tail cap. The tail is freed on drain (`d2d_tail_free()`), close, relay
  dead, clean failure/refusal/finish, applied/abort settle, and attempt
  kill/cancel paths; `d2d_finish()` sets `fin_want` and defers
  `shutdown(SHUT_WR)` until the pending tail drains (when
  `d2d_do_shutdown()` succeeds it sets `shutdown_done`; failures
  close/dead), with the `D2D_ACTIVE` branch logic simplified equivalently
  in `b264e0a`; `d2d_close()` frees a pending tail and closes the fd once.
  `d2dialmatch` tests cover partial-EAGAIN backpressure, append while
  pending, full/oversize tail `SEND_AGAIN`, deferred finish tail, close frees
  tail, and a 2 MiB partial-EAGAIN relay stream byte-exact. Fix/audit
  context for `b264e0a` (not a Pre-CI Gate or CI rerun result): adopting the
  offset-0 EAGAIN write into the tail plus the `relay_blocked` one-shot wake
  fixes an observed ~1 s stall of the stack early buffer caused by a missing
  loop wakeup; reported verification in that fix context was 120/120 relay
  stress, non-root 5x flow + 3x all, and root/sudo 5x flow + all.
- **`due` semantics in the adapter:** active phase forwards the engine's
  `next_ms` (positive collection/admission/delay timer, `0` wait for socket
  writability, `-2` terminal) and then settles clean/APPLIED/abort results;
  clean-drain pending returns `next_ms = 0`; relay phase flushes a pending
  tail, returns `next_ms = 0` while bytes remain pending, performs deferred
  shutdown, then returns one-shot `next_ms = 0` if `relay_blocked` was set
  (and clears it), else `-1` (not `-2`) so the stack's `no_due` flag stays
  clear and a later partial relay write can arm EPOLLOUT through `due()`.
  Abort/dead returns `SEND_FATAL`. Tests assert `due` commits on
  READY_TO_COMMIT, `due` returns 0 for pending tail/drain, `-1` after the
  relay/clean drain completes, and `SEND_FATAL` from dead state; the
  one-shot `relay_blocked` wakeup is part of the `b264e0a` fix context above.
- **Clean result passthrough + zero-accept refusal:**
  - On a pre-commit clean result (`NOT_APPLICABLE` or `LOCAL_ERROR_CLEAN`),
    `d2d_settle_clean_locked()` exposes the engine's owned bytes (in original
    accepted order, never a rewritten copy) and enters `CLEAN_DRAIN`; if
    owned bytes exist, `d2d_flush_clean_locked()` writes them directly
    (EINTR retried, EAGAIN returns pending; new client bytes while draining
    return `SEND_AGAIN` without copy/send; `due` with next_ms=0 retries the
    drain), then releases owned bytes/attempt and moves to direct `RELAY`
    (performing a deferred shutdown if `fin_want` was set). If no bytes were
    held it finishes clean immediately into `RELAY`.
  - **Zero-accept refusal:** when `d2_attempt_send()` returns a clean result
    for a call with `n > 0` but the newly owned buffer length does not equal
    `before + n` (e.g. collecting overflow on the extra byte, or a clean
    termination that did not hold the presented bytes), or the first send/
    attempt allocation fails, `d2d_refuse_clean_locked()` (or the
    attempt-creation failure path) releases owned bytes/attempt, closes the
    fd once, marks the session `DEAD`, and returns `SEND_FATAL`. Subsequent
    `send`/`due` return `SEND_FATAL`, nothing is sent, and the flow never
    enters passthrough on retry. Tests cover overflow mismatch, first-byte
    no-pool, and first-send data-alloc failure.
  - Server-first: `send(n=0)` while `LINKED` enters `RELAY` immediately with
    no attempt/pool allocation; a `read()` arriving before any send in
    `LINKED` also switches to `RELAY`; a `read()` while `ACTIVE` and the
    engine is not yet `COMMITTED`/`RELAY` calls `d2_attempt_finish()` and
    settles clean/passthrough (never holds a server banner).
- **Read/EOF and relay errors:** `d2d_read()` retries EINTR; returns 0 with
  `*got = 0` for EAGAIN/EWOULDBLOCK and `cap == 0`; returns **`READ_CLOSED`**
  (`-34`, defined in `tunnel/dialer.h`) when `recv` returns 0 (server EOF),
  and -1 for API/recv errors; on data returns 0 with `*data = buf`, `*got = r`
  (pointer identity). `d2d_deliver()` forwards the pointer/length to `emit`
  (refusing `udp`, empty `d`, or missing `emit`). Post-commit abort results
  from the engine (`LOCAL_ABORT`/`TRANSPORT_FAILURE`/`CANCELLED`) settle to
  `DEAD` without double-closing the fd (the engine already closed it
  abortively with linger) and free any tail; `SEND_FATAL` from relay closes
  the fd and frees the tail; `d2d_close()` is idempotent and frees
  attempt/owned bytes/tail/fd exactly once. Real loopback `d2_io_sys` tests
  cover APPLIED/relay/FIN/clean middle EOF as `READ_CLOSED`.

### 2.6 Teardown ownership lock in the manual child (`main.c`)

**Implemented at b264e0a**

- `run_desync2()` boot/dialer/TUN lifecycle is coordinated by
  `g_d2_life_mu` (`pthread_mutex_t`), `g_d2_live`, and `g_d2_signal_stop`:
  - `d2_set_live(1)` marks boot + dialer context live only after
    `d2_boot_load()` and `d2dial_ctx_init()` succeed.
  - `d2_release_all()` atomically claims ownership (reads and clears
    `g_d2_live` under the mutex) and only the claimant destroys
    `g_d2_dctx` and frees `g_d2_boot` (pool arena, registry), so main's return
    path and the handshake-failure path cannot free concurrently or twice.
  - `d2_stop_hook()` is installed as `g_stop_hook` before `stop_on_signals()`.
    `stop_waiter()` runs after `stack_stop(200)`'s bounded wait (not after
    connector threads are joined); destroying ctx/pool/registry there could
    race worker/connector threads. The hook under `g_d2_life_mu` sets
    `g_d2_signal_stop = 1` and clears `g_d2_live = 0` (claiming ownership so
    main's return cleanup cannot free concurrently), skips destruction, and
    lets the process `_exit(0)` release memory.
  - A normal `stack_run()` return joins its worker loops/connector jobs; if
    `!g_d2_signal_stop`, the returning thread calls `d2_release_all()`. If a
    signal stop won ownership, main does not free under unwinding threads.
- The snapshot FD is not part of the live ctx cleanup: it is closed by
  `d2_boot_load()` on every outcome (and `main` closes it on parse/PDEATHSIG
  exits before boot ownership transfer). The manual D2 path does not touch
  D1's `.desync`/`.policy` memory or installs D1 desync hooks
  (`ctl_start_map_d2` uses `noop_select`/`noop_ack`, only shares map ack).

## 3. G10 frozen flow semantics as implemented at b264e0a

Files: `src/tunvless/src/desync2/d2flight.[ch]`, `d2engine.[ch]`, `d2pool.[ch]`,
`d2registry.[ch]`, `d2io.[ch]`, and tests `src/tunvless/tests/d2_flightmatch.c`,
`d2_enginematch.c`, `d2poolmatch.c`, `d2_registrymatch.c`. `d2_io_ops_t` and
the engine commit/error rules were tightened in `df93c5b` (see §3.4 and
§4.7).

### 3.1 Collection and classification

- **Collection window:** `D2_COLLECT_TIMEOUT_MS = 250 ms` from the first
  accepted byte (`first_ms` set on the first `d2_flight_feed`/`d2_attempt_send`
  with `n > 0`). Repeated feeds/retransmits do not reset the deadline.
  Expiry at `now_ms >= first_ms + 250` yields `D2_FLIGHT_NOT_APPLICABLE`
  (engine clean `D2_RESULT_NOT_APPLICABLE`, returning accepted bytes unchanged).
- **Byte-stream collector, not message parser:** chunks are copied into the
  attempt-owned stream buffer (initially the first chunk's size, doubled up to
  `D2_FLIGHT_MAX` via quota grow, then grown to `64 KiB` when planning; see
  growth peak note in §3.4). Complete classification happens as soon as the
  TLS ClientHello or HTTP header terminator is complete; remaining bytes after
  the classified flight (`record_end` or header terminator) are suffix bytes
  preserved in order and never transformed. Reaching `D2_FLIGHT_MAX` (64 KiB)
  without completion returns `D2_FLIGHT_NEED_MORE`; the next overflowing feed
  (or the 250 ms timeout) returns `D2_FLIGHT_NOT_APPLICABLE` (clean passthrough
  with existing accepted bytes). A smaller collector cap returns
  `D2_FLIGHT_NO_ROOM` (engine backpressure).
  `send(n=0)` in `OPEN` is the server-first signal: clean `NOT_APPLICABLE`
  immediately, no bytes held.
- **First-byte resource failure:** if accepting the first byte cannot allocate
  from the pool, the engine returns clean `D2_RESULT_LOCAL_ERROR_CLEAN`
  immediately (no admission timer and no bytes to return). In the manual
  adapter this becomes `SEND_FATAL` + single fd close (zero-accept refusal,
  §2.5).
- **TLS reassembly:** a first flight starting with byte `0x16` is parsed as
  consecutive TLS handshake records. Each record requires content type `0x16`,
  version major `0x03` (any minor byte, even mixed across records), 5-byte
  header, non-zero 16-bit length `<= D2_FLIGHT_MAX - 5`. Payload bytes are
  reassembled across record boundaries; the first handshake byte must be
  `0x01` (ClientHello), the 3-byte handshake length plus the 4-byte handshake
  header must be `<= D2_FLIGHT_MAX`. Completion occurs at the end of the TLS
  record containing the last ClientHello handshake byte:
  - `hs_len` = `4 + handshake_len` (ClientHello handshake bytes in reassembled
    payload coordinates);
  - `payload_len` = sum of payload bytes of records through that completing
    record (`>= hs_len` when the completing record carries trailing payload);
  - `record_end` = raw byte offset one past that completing record; `consumed`
    / `flight_len` = `record_end`;
  - later accepted bytes after `record_end` are suffix.
  Malformed TLS after a recognised prefix (bad type/major, zero length, record
  or handshake length over 64 KiB, non-ClientHello first byte, malformed
  ClientHello/SNI body, truncated data reaching timeout or cap) returns
  `NOT_APPLICABLE` clean, never loss.
- **TLS anchors** (computed against the raw stream with record headers
  included, and in reassembled handshake-payload coordinates excluding record
  headers):
  - `extlen`: offset of the 2-byte extensions-length field; `hs_extlen` in
    handshake coordinates. It remains resolvable even when no SNI extension is
    present.
  - `host` (normalized from `host` to `SNI` by PR-1; code consumes
    `FIRC_D2_POS_SNI`): first SNI `host_name` byte (`raw_host`/`hs_host`).
  - `host_end` (`FIRC_D2_POS_ENDHOST`): one past the last host_name byte.
  - `sniext` (`FIRC_D2_POS_SNIEXT`): first byte of SNI extension data
    (server_name_list length field) after its 4-byte extension header.
  - `midsld` (`FIRC_D2_POS_MIDSLD`): exact D1 `dsyhello.c` formula over the SNI
    host string: track dots; when a dot is seen after the first, `ps = ld + 1`;
    `ld = i`; `dots++`; after the host, if a dot exists, `plen = ld - ps`,
    `mid_idx = ps + plen/2 + (plen == 1 ? 1 : 0)`; single-label/no-dot hosts
    have unresolved `midsld`. Only the first SNI host_name entry is used.
  - `hs_*` variants are the same anchors in reassembled payload coordinates.
  - No SNI: ClientHello still completes; `has_host == false`,
    `extlen` remains resolvable, SNI-dependent anchors (`sni`, `midsld`,
    `sniext`, `endhost`) are unresolved and skipped per cut rules. **Note:**
    this differs from the planning prose in `PR-4-5_IMPLEMENTATION_PLAN.md`
    §4.1 ("missing SNI => not_applicable"); see §7.
- **HTTP:** plausible method prefixes are the case-sensitive list `GET`,
  `POST`, `HEAD`, `PUT`, `DELETE`, `OPTIONS`, `PATCH`, `CONNECT`, `TRACE`
  followed by a single space. Matching is incremental; an exact method at the
  end of a feed waits for the next byte (must be space); an unknown or
  non-matching first byte/method returns `NOT_APPLICABLE` immediately.
  Collection waits for `\r\n\r\n` in header bytes; `flight_len` is up to and
  including the terminator; later bytes are suffix. Timeout or 64 KiB without
  terminator returns `NOT_APPLICABLE`. HTTP has no SNI anchors, so anchored-only
  position sets resolve to zero effective cuts.
- **UNKNOWN payload:** the collector never produces it; `d2_select_profile`
  accepts `FIRC_D2_PAYLOAD_UNKNOWN` only when called directly with an
  explicitly classified unknown payload.

### 3.2 Positions, cuts, profiles, and payload mask

- **Position tokens** (PR-1 canonical bases): `NUM`, `SNI`, `MIDSLD`, `SNIEXT`,
  `ENDHOST`, `EXTLEN`. Values are signed 32-bit deltas/offsets.
  - `NUM`: positive is an absolute coordinate offset; negative is
    `coord_len + value`.
  - Anchored tokens: `anchor_offset + value`.
  - A resolved position is dropped unless `0 < pos < coord_len` (so `0`,
    coordinate end, negative-before-start, and out-of-range are dropped, as are
    unresolved anchors/unknown bases). HTTP anchor lookups see `anchors == NULL`
    / empty and are skipped.
  - Resolved cuts are sorted ascending and deduplicated; arithmetic is checked
    in `int64_t` / guarded against overflow. `POS_MAX = FIRC_D2_MAX_POS = 16`;
    stages must have `pos_count` 1..16.
- **Zero effective cuts:** an empty resolved cut set has no effect:
  - split-only profile → `D2_PLAN_NOT_APPLICABLE` (clean passthrough);
  - `tlsrec`-only profile with zero cuts → `D2_PLAN_NOT_APPLICABLE`;
  - `[tlsrec, split]` where `tlsrec` resolves zero cuts → the `tlsrec`
    stage is a no-op rewrite and the `split` stage alone applies to the
    original raw flight (`SPLIT`-only flags, `consumed = rewritten_len =
    flight_len`, raw TLS anchors, split delay/parts; stage index 1);
    if `split` resolves zero cuts too the whole plan is
    `D2_PLAN_NOT_APPLICABLE`;
  - `[tlsrec, split]` where `tlsrec` has cuts and `split` resolves to zero
    cuts → `split` is ignored (no extra split stage, no split delay, no
    `D2_PLAN_FLAG_SPLIT`); the `tlsrec` plan still applies.
  The `[tlsrec, split]` zero-cut fallback and both-zero plan-clearing are
  covered by `d2_flightmatch.c:test_plan_zero_cut_tlsrec_split` (audit closure
  `df93c5b`).
- **Profile selection:** first profile in document order whose `network` is
  `FIRC_D2_NET_TCP`, whose sorted/disjoint destination port ranges contain
  `dport` (`port_range_count == 0` matches all ports; inclusive first..last; host
  order), and whose `payload_mask` contains `FIRC_D2_PAYLOAD_ALL` or the flow's
  payload bit (`TLS_CLIENT_HELLO` or `HTTP_REQ`). No match → `NOT_APPLICABLE`.
- **Plan-time validation:** profile must be TCP, payload mask must be `ALL` or
  non-zero subset of the non-ALL mask (`0x0e`), stage layout must be one of the
  supported shapes, and stage common fields must be defaults (`flags=0`,
  `repeats=1`, `seqovl=0`, `tcp_seq=0`, `tcp_ts=0`, `blob_asset=-1`,
  `pattern_asset=-1`). `tlsrec` requires zero delay. Invalid/unlisted combos
  yield `D2_PLAN_UNSUPPORTED` (clean pre-commit error in engine) rather than
  being ignored.
- **Requirements gate:** before profile selection, `d2_plan_build_flow`
  derives requirements via `firc_d2_requirements_derive()`. Any raw bit or
  missing `FIRC_D2_REQ_FLOW_STREAM` yields `D2_PLAN_UNSUPPORTED`; any
  requirements-derivation failure also yields `D2_PLAN_UNSUPPORTED`. A flow
  payload that is not TLS ClientHello or HTTP is `D2_PLAN_NOT_APPLICABLE`.
  `tlsrec` selected for an HTTP flow is `D2_PLAN_NOT_APPLICABLE`.
- **Split-only coordinate system:** coordinates are the raw collected flight
  (`0..flight_len`): `record_end` for TLS (record headers included; raw TLS
  anchors apply, matching D1 `dsy_cuts` semantics) or header terminator length
  for HTTP. Output steps emit sequential ranges `(offset, len)` in ascending
  order, preserving the entire flight byte stream; kernel segmentation is not
  guaranteed (flow-only contract guarantees byte-stream content only). Steps
  reference input offsets directly; no payload bytes are copied.
- **Delay:** `split` stage `delay_ms` (PR-1 range 0..10000) is the gap between
  consecutive parts; it is stored on the first step of every part after the
  first (and `0` on the first part). `tlsrec` has no delay. The engine converts
  the step delay to an **absolute deadline** when the previous step completes
  (`delay_until = completion_now + delay_ms`); `due` returns remaining
  milliseconds and repeated calls/retransmits never reset it; no sleep.

### 3.3 `tlsrec` coordinate/content semantics

- **Input coordinate:** cuts are resolved in reassembled ClientHello handshake
  coordinates `0..hs_len` (handshake bytes excluding TLS record headers;
  negative offsets relative to `hs_len`; anchors are `hs_*`). `tlsrec` on
  non-TLS is `NOT_APPLICABLE`.
- **Rewrite:** the original TLS records' payload bytes are segmented at the
  sorted/deduped cuts, then each segment is split into chunks of at most
  `D2_TLS_RECORD_MAX_PAYLOAD = 16384` bytes. For each new record the planner
  emits a 5-byte literal header `{0x16, input[1], input[2], be16(chunk_len)}`
  — content type `0x16` and the major/minor version bytes copied from the
  original **first** TLS record — followed by payload slices referencing the
  original input (`d2_step_t.offset/len`; literals are at most 5 bytes per
  step). Original `tlsrec` cuts are in handshake payload coordinates, so each
  new record header is emitted as whole literal bytes; a later `split` stage
  resolves in rewritten coordinates and may cut inside a rewritten header, in
  which case the planner emits partial literal steps (up to 5 bytes each) and
  matching payload slices. Payloads are never copied into the plan.
- **Bytes-preserving trailing tail:** all original payload bytes through
  `payload_len` are preserved. If the completing original TLS record carries
  trailing bytes after `hs_len`, those bytes remain in the last rewritten
  TLS record payload (bytes preserve order; framing changes). Test
  `d2_flightmatch.c` `test_plan_tlsrec` ("tail" case) asserts `payload_len=80`,
  `flight_len=tail_flen`, two rewritten records of payload 10 and 70, and the
  trailing bytes `de ad be` preserved at the end of the second payload. The
  `d2flight.h` item 2 documentation was corrected in `df93c5b` to state that
  trailing payload bytes in the completing record are part of the consumed
  flight and preserved in the last rewritten record; only accepted bytes after
  `record_end` are suffix bytes sent unchanged. See §4.7/§7.
- **Record cap:** `RW_RECS_MAX = 32` rewritten records maximum; exceeding it
  returns `D2_PLAN_TOO_LARGE`. Exceeding `D2_STEPS_MAX = 256` or plan quota
  likewise returns `D2_PLAN_TOO_LARGE`. `rewritten_len` counts all new 5-byte
  headers plus payload bytes; `consumed` remains the original `record_end`.
  Steps beyond the flight: suffix starting at `record_end` is emitted unchanged
  by the engine after plan steps.
- **Split after `tlsrec`:** cuts for the `split` stage resolve in the rewritten
  raw stream coordinate `0..out_total` (new record headers included). TLS
  anchors are mapped from handshake coordinates through the rewritten record
  table (`map_anchors_rewritten`/`rw_map_hs`); stale pre-rewrite raw offsets
  are never reused. If `extlen` does not map into a rewritten record range it
  stays zero/unresolved; failure to map present host/sniext/host_end/mid
  anchors returns `D2_PLAN_INVAL`. Split parts partition the rewritten output
  at mapped cuts; each part after the first carries `split->delay_ms` on its
  first step. If split cuts are empty (zero cuts), see §3.2: no split
  stage/flags/delay; `tlsrec` still applies.
- **Zero-cut `tlsrec`:** a zero-effective-cut `tlsrec` stage is a no-op
  rewrite: `tlsrec` only returns `D2_PLAN_NOT_APPLICABLE`, while in
  `[tlsrec, split]` a following `split` stage applies alone to the original
  raw flight (raw anchors/coordinates, `SPLIT`-only flags,
  `consumed = rewritten_len = flight_len`, split delay/parts). If both stages
  have zero effective cuts the whole plan is `D2_PLAN_NOT_APPLICABLE`.
  Covered by `d2_flightmatch` (`test_plan_zero_cut_tlsrec_split`);
  shared-vector provenance remains residual S9/PR-5 (§3.5).
- **Plan magic/flags:** successful plan has `D2_FLOW_PLAN_MAGIC` (`"D2PL"`),
  `payload_bit`, `consumed`, `rewritten_len`, `flags`
  (`D2_PLAN_FLAG_TLSREC=0x01`, `D2_PLAN_FLAG_SPLIT=0x02`; split flag only when
  split actually produced cuts in `[tlsrec, split]`), and `step_count`. Plan
  build clears the plan on any failure.

### 3.4 Engine: phases, commit boundary, results, relay, ownership, errors

Files: `d2engine.c/.h`; fake-I/O tests: `d2_enginematch.c`.

- **States:** `OPEN -> COLLECTING -> PLANNING -> READY_TO_COMMIT -> COMMITTED
  -> RELAY` (strict forward transition table; illegal transitions rejected).
  Terminal results: `NOT_APPLICABLE`, `LOCAL_ERROR_CLEAN`, `APPLIED`,
  `LOCAL_ABORT`, `TRANSPORT_FAILURE`, `CANCELLED`.
  Result legality: clean results (`NOT_APPLICABLE`, `LOCAL_ERROR_CLEAN`) only
  in `OPEN`/`COLLECTING`/`PLANNING`/`READY_TO_COMMIT`; `LOCAL_ABORT` and
  `TRANSPORT_FAILURE` only in `COMMITTED`; `APPLIED` in `COMMITTED`/`RELAY`;
  `CANCELLED` in `OPEN`..`COMMITTED` (not after `RELAY`). Result is one-shot:
  `d2_attempt_result()` returns `D2_ERR_NOENT` on a second call.
- **Clean result / commit boundary:** no socket mutation happens before
  commit. Commit occurs when stepping from `READY_TO_COMMIT` to `COMMITTED`
  (`d2_attempt_step` or `d2_attempt_due`, which calls `step` internally) and
  `write_pass` attempts the first send of the flow plan. Before commit, a
  terminal clean result releases the plan, leaves the fd open and returned to
  the owner, and retains an owned buffer with all accepted bytes in original
  order (never a rewritten `tlsrec` copy) while `accepted_len > 0`; if no bytes
  were accepted, the buffer is released. Normal-flow `NOT_APPLICABLE` paths
  include unknown/non-TLS/non-HTTP, no profile match, zero cuts, timeout,
  64 KiB overflow, `send(n=0)` server-first, and `finish` before commit.
  `LOCAL_ERROR_CLEAN` paths include first-byte pool exhaustion, plan
  build/unsupported/too-large/error, plan/pool wait expiry, and allocation
  failure while planning.
- **Plan waiting / admission deadline:** planning allocates the plan block
  (≤16 KiB quota), builds the plan, then grows the data buffer to 64 KiB
  before `READY_TO_COMMIT`. If plan allocation or data growth fails, the
  attempt enters bounded wait (`plan_wait`), retries on `send`/`step`/`due`
  every `D2_ADMIT_RETRY_MS = 50 ms`, and expires at
  `first_ms + D2_ADMIT_WAIT_MS (1000 ms)` with clean
  `D2_RESULT_LOCAL_ERROR_CLEAN`. Timeout/retry deadlines are absolute from the
  first accepted byte and are not reset by retransmits or repeated calls. The
  test `test_plan_wait_and_raw_clean` asserts the 50 ms retry, positive due
  timers, bounded call count (no busy spin), expiry at 3000 ms for a 2000 ms
  start, no sends, and returned original bytes.
- **Byte-stream execution:** `write_pass` walks plan steps in order (literal
  prefix bytes first, then input slices) and then the suffix from
  `plan->consumed` to `accepted_len`. Partial `send` advances the exact step/
  suffix offset; `EINTR` is retried up to `D2_ATTEMPT_EINTR_RETRIES`, then
  treated as no-progress; `EAGAIN`/`EWOULDBLOCK`/zero send return without error
  and are retried only on a later step/event (one `step`/`due` performs at most
  `D2_QUANTUM_BYTES = 32 KiB` of accepted sends; `write_pass` stops at the
  quantum boundary or on delay/EAGAIN). Already written bytes are never
  resent. After-flight bytes accepted while planning/ready/committed are
  queued within the same 64 KiB data quota (committed phase cannot grow, so
  `SEND_AGAIN` if the need exceeds capacity); suffix bytes are emitted after
  the plan steps. `APPLIED` requires all plan steps and all suffix bytes to be
  handed to the kernel.
- **Delays in execution:** `delay_ms` on a step is armed as an absolute
  deadline from the completion of the previous step (`arm_step_delay`);
  `due` reports remaining time, `write_pass` refuses to send before the
  deadline, and repeated `due`/`send` calls do not move the deadline. Delays
  are only between split parts (or first step of a part after the first);
  flow-only `tlsrec` delay is rejected. Deadline arithmetic saturates.
- **Due semantics:** `d2_attempt_due()` **calls `d2_attempt_step()` first**,
  then computes `next_ms`: `0` = wait for socket writability (EPOLLOUT, e.g.
  `READY_TO_COMMIT`/`COMMITTED` without an armed delay/after step); `> 0` =
  timer (collection remaining, plan retry/deadline remaining, delay
  remaining); `-2` = nothing will wait (open/terminal/relay, closed, or
  attempt result set). In `READY_TO_COMMIT`, calling `due` therefore commits
  and performs up to one send quantum. Test `test_quantum_and_delays` asserts
  32 KiB quantum boundaries, exact 25 ms delay deadlines (100→125→150), no
  reset at the same timestamp, byte-exact output, and pool release.
- **Mandatory I/O table:** `d2_attempt_open()` requires a non-NULL `io` table
  with `send`, `recv`, `close`, `shutdown`, and `setsockopt` all present
  (validated in `df93c5b`; missing any op returns `D2_ERR_INVAL` before any
  attempt state/fd is touched). `shutdown` backs `finish(SHUT_WR)`;
  `setsockopt` backs post-commit `SO_LINGER{1,0}` abortive close and is never
  optional or degraded to normal close; `read`/`getsockopt` are optional and
  unused by the flow engine. `d2_enginematch.c:test_open_io_requirements`
  checks each missing op and complete custom/`d2_io_sys` open with no fd
  syscalls on rejection.
- **Clean vs abort error classification:** after commit, a send/`shutdown`
  error with errno in `{ECONNRESET, EPIPE, ETIMEDOUT, ECONNABORTED, ENOTCONN,
  EHOSTUNREACH, ENETUNREACH, ENETDOWN, EHOSTDOWN, ECONNREFUSED}` becomes
  `D2_RESULT_TRANSPORT_FAILURE`; other send/`shutdown`/state errors become
  `D2_RESULT_LOCAL_ABORT` (except `d2_attempt_finish` after `APPLIED`, which
  returns `D2_ERR_IO` on shutdown failure without changing `APPLIED`). Any
  post-commit error performs abortive close: `io->setsockopt` sets
  `SO_LINGER {1, 0}` then `io->close(fd)`; custom providers must implement
  `setsockopt` (mandatory since `df93c5b`). After abort, the fd is set to
  `-1`, plan/data quotas are released, no suffix or original bytes are
  resent, and the result is terminal. The engine never converts post-commit
  failure into clean/passthrough and never opens a second connection.
- **Finish / cancel / close:**
  - `d2_attempt_finish`: before commit → clean `NOT_APPLICABLE` with accepted
    bytes returned (does not start strategy); in `COMMITTED` → sets
    `fin_pending`, deferring `shutdown(SHUT_WR)` until all accepted bytes are
    handed to the kernel (executed in `finalize_applied` before `APPLIED`);
    shutdown failure there becomes abort/transport failure and abortive close,
    not `APPLIED`; after `APPLIED` → performs `shutdown(SHUT_WR)` once
    (idempotent in `fin_done`); repeated calls are no-ops.
  - `d2_attempt_cancel`: before commit closes fd normally (no linger), in
    `COMMITTED` closes abortively with linger, releases plan/data, sets
    `CANCELLED`; after a result already exists returns `D2_ERR_STATE`; second
    cancel rejected.
  - `d2_attempt_close`: idempotent; if no result, cancels (normal pre-commit,
    abortive in committed); after clean/`APPLIED` releases any pending owned
    buffer; never closes a fd already returned to the owner.
- **Relay ownership:** `finalize_applied` releases plan and data buffers,
  transitions to `RELAY` and sets `APPLIED`; the fd stays open and belongs to
  the owner (`fd_active=false`). `d2_attempt_relay_send`/`relay_recv` are direct
  nonblocking `io->send`/`io->recv` calls preserving pointer identity, with no
  D2 allocation, copy, timer, or pool accounting (test
  `test_no_io_after_relay_and_cleanup` asserts no pool alloc/release and
  direct send/recv; `d2_attempt_due` returns `-2`; `step`/`send` reject).
  Clean-result owned bytes are exposed by `d2_attempt_owned_bytes()` and
  released exactly once by `d2_attempt_owned_bytes_release()` or `close()`;
  double release is rejected.
- **Pool grow peak note:** `d2_quota_grow()` allocates a new block before
  releasing the old block, copies `min(copy_bytes, old_bytes, new_bytes)`, then
  releases the old. Therefore transient pool peak includes old+new blocks
  (for example a 32 KiB→64 KiB stream growth or plan+64 KiB data preparation),
  even though steady per-attempt quota use is bounded by 64 KiB data + 16 KiB
  plan. `d2_pool` uses first-fit free-list reuse, coalesces adjacent free
  blocks, reclaims a trailing free block back to the bump region, counts block
  headers/alignment in pool `used_bytes`, tracks peaks, rejects
  zero-size/over-capacity/foreign/double/quota-mismatched releases, and has no
  global state or locks (owner-serialized context; manual dialer serializes
  with its context mutex). `d2_lease_ledger_t` primitives enforce 512 KiB / 8
  leases and 8 fds with exact-once tokens for PR-5; they are not wired to raw
  I/O yet.
- **IPv6/raw at b264e0a:** `d2_attempt_cfg.ipv6` is stored in the attempt
  but is not otherwise used by flow execution; flow behaviour is identical for
  IPv4/IPv6 (manual dialer uses AF_INET6 connect/socket plumbing and tests
  IPv6 flow-only). A raw-requirement strategy on any flow, including IPv6, is
  rejected by the flow planner and becomes clean `LOCAL_ERROR_CLEAN` (not
  `NOT_APPLICABLE`); no raw socket/fallback is attempted. Manual startup also
  refuses raw-required IDs before TUN (`d2_boot_load`) and static compat marks
  them incompatible. **PR-5 S8 must implement/test the
  `d2_raw_strategy_passthrough_ipv6` `not_applicable` semantics** for a raw
  strategy on an IPv6 flow, plus raw capability probing; PR-4 does not claim
  raw IPv6 support or that passthrough rule. See §4.7/§7.
- **`d2_io_ops_t`** exposes `read`, `close`, `send`, `recv`, `shutdown`,
  `setsockopt`, `getsockopt`; `d2_io_sys` wraps the libc calls. Raw
  `sendto`/`socket`/repair options are pending PR-5.

### 3.5 PR-4-local frozen assumptions requiring shared-vector provenance in S9/PR-5

The following behaviours are fixed by PR-4 code (and covered by PR-4 unit
tests where noted), but are not yet recorded as shared golden vectors with
independent provenance:

1. **G10 flow vectors** — the handcrafted `HELLO_WWW`, multi-record/mixed-minor
   records, tail payload case, long-hello framing (>16 KiB), HTTP methods and
   CRLFCRLF cases in `d2_flightmatch.c`/`d2_enginematch.c`. They are original
   PR-4 test data, not yet a shared vector manifest with SHA-256/provenance.
2. **`tlsrec` trailing payload bytes** — trailing bytes in the completing TLS
   record are consumed into the flight and preserved in the last rewritten
   record (implementation + `test_plan_tlsrec` tail case). `d2flight.h` item 2
   was corrected in `df93c5b` and now documents this behavior; shared vectors
   still need to pin it.
3. **Zero-cut rules** — split-only zero cuts → `NOT_APPLICABLE`; zero-cut
   `tlsrec` alone → `NOT_APPLICABLE`; zero-cut `tlsrec` in `[tlsrec, split]`
   is a no-op rewrite so `split` alone applies on the original raw flight
   (`SPLIT` only), and zero cuts in both stages → `NOT_APPLICABLE`; zero-cut
   `split` after non-zero-cut `tlsrec` → split ignored, `tlsrec` applies with
   no split delay/flag. Implemented and covered by
   `test_plan_zero_cut_tlsrec_split`; these still need shared vector
   confirmation.
4. **Anchors / `midsld` / missing SNI** — exact D1 formula and first-SNI-only
   selection; missing SNI still completes the ClientHello and numeric/extlen
   cuts can apply, with SNI anchors skipped (differs from plan §4.1 prose).
5. **TLS record version copy** — every rewritten record copies bytes 1..2 of
   the original **first** TLS record, even when later source records had
   different minor versions.
6. **Rewrite cap 32 records** and **plan caps 256 steps / 16 KiB** — returning
   `D2_PLAN_TOO_LARGE`; shared vectors should pin boundary tests.
7. **`[tlsrec, split]` delay placement** — delay attaches to the first step of
   each part after the first in rewritten output coordinates; parts split
   headers/literals as needed.
8. **Commit boundary and error mapping** — entering `COMMITTED` in `step`/`due`
   is the irreversible boundary; mandatory `d2_io_ops` (including
   `setsockopt`) for RST; `due` performs a step quantum; post-commit shutdown
   failure is abort/transport failure, not `APPLIED`.
9. **Relay backpressure tail adoption and `relay_blocked` wake** — `b264e0a`
   adopts any EAGAIN/EWOULDBLOCK/zero-progress relay write (including at
   offset 0) into the lazy bounded 64 KiB per-session tail and returns
   `SEND_OK` so stack `upstream_send` calls `due()`, which returns
   `next_ms = 0` to arm EPOLLOUT; the whole-write fast path stays zero-copy/no
   alloc. A full-tail refused stack-sized (`<= 16 KiB`) call returns
   `SEND_AGAIN` without writing new bytes and sets `relay_blocked`; after the
   pending tail drains, `due()` returns one-shot `next_ms = 0` for the stack
   early buffer then `-1`; larger/overflow rules are unchanged. The tail
   (`malloc` heap) is freed on drain/close/dead/clean/finish/abort. These
   semantics are fixed in PR-4 code and await shared-vector provenance
   (S9/PR-5).
10. **Raw/IPv6 flow handling** — raw requirements are rejected as
   `D2_PLAN_UNSUPPORTED` → clean `LOCAL_ERROR_CLEAN`; `ipv6` flag unused in
   flow planner; PR-5 must provide raw vectors, capability probe, and the
   `d2_raw_strategy_passthrough_ipv6` `not_applicable` rule (S8).
11. **Collection timeout 250 ms / admission 1000 ms / retry 50 ms** — frozen
    in `d2.h` and tests; plan G10 proposed these values; final shared vector
    provenance is pending S9/PR-5.

## 4. B-4 supervisor semantics at b264e0a and S5/S6 integration

### 4.1 Immutable snapshot handles and cache (`tunsnap.[ch]`, `strategy_snapshot_host.[ch]`)

**Implemented at b264e0a** (pure core from the PR-4 S6 foundation; supervisor
ownership/static-compat wiring from `94a7c8e`/`64ddf65`).

- `firc_tunsnap_cache_t` owns up to `2` embedded handle slots
  (`FIRC_TUNSNAP_CACHE_MAX_GENERATIONS`), total serialized bytes `<= 4 MiB`
  (`FIRC_TUNSNAP_CACHE_MAX_BYTES`), each handle `<= 2 MiB`
  (`FIRC_TUNSNAP_MAX_BYTES`, length 1..2 MiB). `firc_tunsnap_cache_acquire()`
  computes SHA-256 over the input bytes as content key; identical content
  (same length, digest, and byte comparison) dedupes to the same handle with
  `refcount++` and no copy/new generation. Otherwise a new generation is
  created (monotonic, never reused) with one exact copy of bytes; a third live
  generation or byte-budget violation is refused with `FIRC_ERR_LIMIT` /
  `FIRC_STRATEGY_ERROR_SET_LIMIT` before allocation/state change.
  `malloc` failure returns `FIRC_ERR_NOMEM` / `OTHER`.
- Handle contents are immutable (caller mutation does not affect stored bytes);
  `retain`/`release` require matching non-zero `expected_generation` and reject
  foreign/stale/inactive/double releases without underflow. Release frees bytes
  and marks the slot inactive when `refcount` reaches 0; `live_bytes` and
  `live_generations` decrement deterministically. Cache is not internally
  locked (supervisor loop or `tunadmit` lock); cache must outlive every
  `firc_admit_t` retaining refs. In `tunsup`, `firc_tunsup_new()` creates one
  cache and one admit controller per supervisor; `firc_tunsup_stop()` calls
  `firc_admit_shutdown()`, and `firc_tunsup_free()` runs shutdown then frees
  the admit controller and then the cache.
- `firc_tunsnap_cache_acquire_host()` takes the exact serialized PR-1 bytes
  retained by `firc_strategy_snapshot_host` (no re-encode/repack; only SHA-256
  key computed). `snapshot_host.c` keeps the encode buffer after decode
  (`firc_strategy_snapshot_host_bytes()`), so bytes are exact catalog encode.
  The supervisor gets this host through `firc_tunsup_set_strategy_host()`
  (also setting `strategies` to the host snapshot, or NULL when host is NULL)
  and `firc_tunrun_set_strategy_host()`; `main.c` passes `d.strategy_host` to
  the tunnel runner.
- **Static compatibility ordering:** the host publishes
  `firc_strategy_snapshot_apply_static_compat(decode(bytes))`; wire bytes carry
  catalog compatibility fields, and a consumer decoding retained bytes must
  apply the same static-compat overlay before trusting `compatible`. The test
  `handle_from_host_matches_published_static_compat_snapshot` decodes bytes and
  verifies decode+overlay equals the published host snapshot. At `b264e0a`,
  `compat.c` reports `firc_strategy_engine_available(FIRC_ENGINE_DESYNC2)`
  true with empty `why`, marks valid flow-only D2 entries compatible, and marks
  raw-required D2 entries incompatible with the exact
  `FIRC_STRATEGY_D2_RAW_UNAVAILABLE_REASON`
  (`"desync2 raw operations are not available in this flow-only build"`);
  compatibility is requirement-derived through
  `firc_d2_requirements_derive()`, missing IR yields
  `"desync2 strategy has no IR"`, derivation failures carry the requirement
  error text, and invalid/unrelated-source entries are incompatible with a
  static reason. `FIRC_STRATEGY_D2_UNAVAILABLE_REASON` is retained as a
  historical source-compat token only. `tunnel_strategy.c` performs the same
  flow-only/raw requirement check as defense in depth for manual tunnel
  resolution, accepting D2 only as external D2, TCP, with IR and derivable
  flow-only requirements.
- **Stale handle pointer caveat (residual):** handles are embedded in the
  cache's slot array, so a pointer remains a valid address while the cache
  lives, but after a release and later acquire it may refer to a new generation
  in the same slot. Always carry and pass the generation obtained from
  acquire/retain; never dereference a handle after `firc_tunsnap_cache_free()`;
  the returned `last_good` handle from `firc_admit_last_good_get()` is borrowed
  while the controller holds its ref. `tunsup` always records `handle_gen` and
  checks/releases with it; rollback obtains a fresh retain of the last-good
  handle by `(handle, handle_generation)` before spawning.

### 4.2 FD export (`tunsnap.c`) and supervisor handoff (`tunsup.c`)

**Implemented at b264e0a**

- `firc_tunsnap_export_fd()`/`_sys()` creates a fresh read-only FD view at
  offset 0 for each call (independent offsets; handles never share a file
  offset and bytes are never modified):
  - **Primary memfd:** `memfd_create("firc-d2-snapshot",
    MFD_CLOEXEC|MFD_ALLOW_SEALING)`, verify/set `FD_CLOEXEC`, write all bytes
    (`EINTR` retried, short writes looped, zero/overlong write error), apply
    all seals `F_SEAL_SHRINK|F_SEAL_GROW|F_SEAL_WRITE|F_SEAL_SEAL`, `lseek(0)`,
    return FD.
  - **Fallback** (on any `memfd_create` failure, saving `memfd_errno` in the
    result): `fallback_dir` used if non-NULL/non-empty, otherwise library
    default `"/tmp"`; temp template `"%s/firc-d2-snap-XXXXXX"` via `mkstemp`
    (0600), `FD_CLOEXEC`, `fchmod 0600`, write all bytes, `fchmod 0400`,
    `lseek(writer,0)`, open `O_RDONLY|O_CLOEXEC|O_NOFOLLOW`, set `FD_CLOEXEC`,
    `fstat` both fds to verify same device/inode and size == length, `unlink`
    immediately, close writer, `lseek(rofd,0)`, return read-only fd with
    `fallback_used=true`. No path is returned or passed to argv; no pipe or
    concurrent writer is used.
  - **Failure cleanup:** every failure path closes all opened FDs (including
    injected ops) and unlinks any still-linked temp path; returns `FIRC_ERR_IO`
    with `OTHER` error kind and diagnostic stage/errnos; handle remains valid.
    `firc_tunsnap_fd_close()` closes a returned FD.
- Result fields: `fd` (-1 on failure), `memfd`, `fallback_used`, `memfd_errno`,
  `bytes`, `handle_generation`, `digest`.
- **Supervisor fallback directory:** `d2_spawn_child_proc()` passes
  `s->snap_fallback_dir` if set (test-setter seam
  `firc_tunsup_set_snapshot_fallback_dir_for_test()`, currently not exercised
  by a committed test), otherwise `d2_default_fallback_dir()`, which returns
  `FIRC_APP_RUN_DIR` (`"/run/firc"` on the default/Linux build, `"/tmp/firc"`
  in the Entware build per `paths.h`) when `access(FIRC_APP_RUN_DIR, W_OK |
  X_OK) == 0`, else `NULL`
  (so the export library default `"/tmp"` applies). Fallback is attempted on
  any memfd error when possible; there is no path/argv leak.
- **Parent/child FD action (`start_child()`):** `firc_tunsnap_export_fd_sys()`
  (or injected test hook) supplies the transient FD; `posix_spawn_file_actions`
  maps stdin/stdout/stderr pipes and adds `dup2(src, FIRC_TUNSNAP_CHILD_FD)`
  (198) when present. If `src == 198`, the code clears `FD_CLOEXEC` on the
  transient procedural FD before spawn (since `adddup2(198,198)` may be a
  no-op and would leave CLOEXEC causing exec loss), then spawns. The parent
  closes the transient snapshot FD via `close_snap_fd()` after `posix_spawn`
  returns for both success and failure, and on early pipe/setup failures.
  No unrelated FD is made inheritable. Test
  `d2_fd198_source_fd_guard_passes_snapshot_to_child` forces the export hook to
  return FD 198, then verifies the child read exact snapshot bytes and the
  parent has FD 198 EBADF after spawn.
- **Export failure handling:** `d2_spawn_child_proc()` formats a structured
  refusal kind `set_limit`, code `snapshot_fd` ("Desync2 launch refused:
  SET_LIMIT/snapshot_fd: <why> [reserved=… budget=… free=…]") when export
  fails; fresh launch becomes `BAD_CONFIG` with reservation/gate/temp released,
  overlap failure leaves the old child serving and its ledger untouched
  (`test_tunsup.c:d2_export_failure_fresh_and_overlap_cleanup`).

### 4.3 Admission ledger and reservation lifecycle (`tunadmit.[ch]`)

**Implemented at b264e0a** (pure module from the PR-4 S6 foundation;
integration in `tunsup.c` from `94a7c8e`; grant/identifier fixes in
`64ddf65`). The module
owns no processes/threads/sockets/TUN/timers; one short internal
`pthread_mutex_t` per operation, no callbacks/blocking waits/I/O):

- One `firc_admit_t` per supervisor process over one `firc_tunsnap_cache_t`
  (cache must outlive controller). Budget `4 MiB` covers sum of reservations of
  all non-reaped records; each reservation equals `estimate.resident_bytes`
  (full registry estimate from PR-1); D2 part limited to `512 KiB`. The pure
  ledger has no legacy D1 special case: every `launch_acquire` requires an
  active handle and estimate; integration keeps legacy D1/no-snapshot launches
  outside this D2 admission path (they acquire no reservation; test
  `d2_d1_auto_and_pinned_do_not_use_b4_resources` asserts zero reserved
  records/bytes and zero cache generations/refs).
- `firc_admit_launch_acquire()` validates: valid tunnel id (<16 chars), role
  in {OLD,NEW,ROLLBACK}, active handle, estimate shape (`serialized_bytes > 0`,
  `resident_bytes > 0`, `serialized <= 2 MiB`, `d2_resident_bytes <= 512 KiB`;
  metadata-heavy `d2_resident_bytes > resident_bytes` is allowed since PR-1
  D2-set accounting counts unified metadata conservatively twice), exact
  handle length match (`serialized_bytes == firc_tunsnap_handle_len(handle)`),
  uid/record/tunnel capacity (64 records incl. reusable REAPED tombstones; 64
  tunnel entries), optional gate ticket binding (if non-zero must be current
  gate owner and not already bound to another active record), restart placement
  (fresh or overlap `others + old + new <= 4 MiB`), retains one cache ref,
  records a `RESERVED` launch with uid (monotonic), per-tunnel generation
  (monotonic), role, estimate, reservation bytes, `pid=0`, handle ref, gate
  ownership. No state is changed on refusal.
- Lifecycle transitions:
  - `launch_spawned(uid, generation, pid>0)`: `RESERVED -> SPAWNED`, records
    pid, keeps reservation/handle/gate.
  - `launch_spawn_failed(uid, generation)`: only `RESERVED` (no PID) → releases
    reservation immediately, releases launch handle ref, releases bound
    gate/temp, state `REAPED`, increments `spawn_failures`; double/foreign/stale
    rejected.
  - `launch_ready(uid, generation, pid)`: only `SPAWNED` with matching pid →
    `READY`; retains a **new** handle ref and sets tunnel last-good (replaces
    previous last-good ref, releasing it only after the new retain succeeds);
    releases bound gate/temp; reservation remains held. Wrong pid or
    reaped/other state rejected without side effects.
  - `launch_terminate` (`SPAWNED`/`READY -> TERMINATING`, idempotent in
    `TERMINATING`), `launch_reaping` (`SPAWNED`/`READY`/`TERMINATING ->
    REAPING`, idempotent in `REAPING`): require positive matching pid; **never
    release** reservation/handle/gate.
  - `launch_confirm_reap(uid, generation, pid)`: allowed from `SPAWNED`,
    `READY`, `TERMINATING`, `REAPING` with matching pid; requires non-RESERVED
    pid; releases only this launch's reservation, launch handle ref, bound
    gate/temp; state `REAPED`. Double/foreign/stale/pid-mismatch/RESERVED/no-PID
    calls rejected without underflow/double accounting.
  - `tunnel_forget(tunnel_id)`: refuses (`FIRC_ERR_STATE`/admission
    `tunnel_busy`) while a non-reaped record exists for the tunnel; otherwise
    releases last-good ref and clears tunnel generation table entry (idempotent
    when no last-good).
  - `shutdown()`: refuses (`live_reservations`) while any non-reaped launch
    remains; otherwise releases all last-good refs, clears waiters/gate/temp/
    tunnel table and returns clean.
  - `firc_admit_free()` releases any still-retained launch/last-good refs as a
    leak backstop; `firc_admit_is_clean()` checks zero reservations, no gate,
    no temp, no waiters, no launch/last-good handle refs. `firc_tunsup_stop()`
    calls `firc_admit_shutdown()` and logs a warning if not clean; normal
    supervisor shutdown after all children are confirmed reaped is clean and
    tests assert `firc_tunsup_b4_cache_clean_for_test()`.
- Ledger snapshot exposes budget/total/free/peak/counters, active/reserved/ready
  record counts, gate/temp state and peaks, last-good ref count. Record readout
  exposes uid, generation, tunnel id, role, reservation bytes, estimate counts,
  pid, state, handle/generation, gate ownership. Refusal/result structs carry
  structured kind/code/why and ledger/record/plan fields; diagnostics
  `old_uid`, `old_generation`, `new_uid`, `generation` are populated by
  `fill_refusal_ids_locked()` for `plan_restart`/`launch_acquire` refusals
  (`64ddf65`, see header comment and `test_tunadmit.c`): `old_uid`/`old_generation`
  identify the named old record when it exists, `new_uid`/`generation` are the
  proposed next acquisition identifiers (`next_uid + 1`, tunnel
  `next_generation + 1`) or 0 when unavailable/exhausted; a refused call never
  consumes them and logic must not branch on them.
- `firc_admit_check_grant()` validates conservative estimate shape and requires
  `granted >= resident_bytes`: returns `DOC_LIMIT/estimate_invalid` for zero
  serialized/zero resident, `SET_LIMIT/serialized_limit` for
  `serialized > 2 MiB`, `SET_LIMIT/d2_set_limit` for `d2 > 512 KiB`, and
  `SET_LIMIT/grant_insufficient` for `granted < resident_bytes` (including
  `granted == 0`, which is a real zero/short grant, not "no reservation").
  Metadata-heavy `d2_resident_bytes > resident_bytes` is accepted (PR-1 D2-set
  accounting counts unified metadata conservatively twice; test
  `est(100 KiB, 200 KiB)` with grant `100 KiB` is OK). The `tunadmit.h`
  comment was aligned in `64ddf65` to this behavior.
  `firc_admit_refusal_from_strategy_error()` maps PR-1 `DOC_LIMIT` →
  `DOC_LIMIT/strategy_doc_limit`, `SET_LIMIT` →
  `SET_LIMIT/strategy_set_limit`, otherwise `ADMISSION/strategy_error` without
  parsing text.
- Child-side grant contract: `d2_registry_load_fd*`/`load_bytes` use
  `D2_REGISTRY_GRANT_NONE` (`SIZE_MAX`) as the only "no reservation" sentinel;
  any other value including **0** is checked against `reserve.resident_bytes`
  and fails `SET_LIMIT` field `"reserve"` when short. `d2_boot_load()` passes
  the sentinel when `--desync2-reserve` is omitted, rejects explicit reserve 0
  or `> D2_BOOT_RESERVE_MAX` (4 MiB) as `SET_LIMIT`, and passes the positive
  grant through on explicit reserve. `d2_bootmatch`/`d2_registrymatch` cover
  zero-grant rejection (bytes and FD), exact/short/oversize grants, and sentinel
  acceptance/truncation errors.

### 4.4 Single-flight gate, temporary budget, and restart pre-check

**Implemented at b264e0a** (pure gate/temp/restart from the PR-4 S6
foundation; supervisor driving from `94a7c8e`):

- **Single-flight D2 decode gate:** one gate host-wide; `gate_acquire(now,
  wait_ms)`:
  - `wait_ms > 60000` → `FIRC_ERR_INVAL` / `GATE_ERROR`.
  - free gate and no queued waiters → `ACQUIRED` immediately with monotonic
    ticket.
  - otherwise `wait_ms == 0` → `FIRC_ERR_AGAIN` / `BUSY` code `gate_busy`, no
    state change; or bounded queue slot among 8 waiters (fixed array; full →
    `FIRC_ERR_AGAIN`/`BUSY` `wait_queue_full`), `WAITING` with `retry_ms =
    wait_ms`, ticket, FIFO `seq`, absolute deadline `now + wait_ms`.
  - `gate_poll(ticket, now)` purges expired waiters (expired → `FIRC_ERR_TIMEOUT`
    / `BUSY` `wait_timeout`, consumed once; also counted in
    `gate_timeout_count`); returns `ACQUIRED` if owner or if gate free and
    ticket is earliest unexpired waiter (grants gate); else `WAITING` with
    remaining ms; unknown/invalid ticket → NOENT/STATE error.
  - `gate_release(ticket)` only current owner; foreign/double rejected; clears
    temp budget owned by that ticket and clears `owns_gate` on bound records.
  - A bound launch's gate/temp is released automatically on `ready`,
    `spawn_failed`, or `confirm_reap` (not held for post-ready child lifetime).
- **Temporary budget:** `temp_enter(gate_ticket, transport_bytes,
  workspace_bytes, workspace_limit)` requires current gate owner ticket;
  refuses if a temp set is already active (`temp_busy`), if `transport_bytes >
  2 MiB` (`temp_transport_limit`), if `workspace_bytes > workspace_limit`
  (`temp_workspace_limit`), or on `transport+workspace` size overflow.
  Otherwise books one active set (separate from `total_reserved_bytes`, tracked
  with peaks). `temp_leave` only matching owner; double/foreign leave rejected.
  Gate release/spawn failure/ready/reap clears owned temp. Caller passes
  `estimate.resident_bytes` as `workspace_limit`; supervisor books
  `transport_bytes = handle_len` and `workspace_bytes = estimate.resident_bytes`
  for launch/rollback (test `d2_gate_wait_busy_timeout_and_temp_budget` asserts
  `temp_transport_bytes == blen`, `temp_workspace_bytes == resident`, and total
  separate from the resident ledger).
- **Restart pre-check (`firc_admit_plan_restart`, pure/no mutation):**
  - `tunnel_id` invalid or `new_reserve_bytes == 0` → REFUSED
    `FIRC_ERR_INVAL` / admission `invalid_reservation`.
  - `old_uid != 0` must resolve to a live/non-reaped record of the same
    tunnel; otherwise REFUSED `FIRC_ERR_NOENT` / `old_not_found` with
    `old_found=false`.
  - `others = total_reserved - old_reserve` (old reserve 0 for fresh);
    `overlap_total = others + old + new`; `stop_total = others + max(old,
    new)`; `overlap_fits = overlap_total <= 4 MiB`; `stop_fits = stop_total <=
    4 MiB`.
  - fresh (`old_uid == 0`): `FRESH` if budget fits, else REFUSED
    `SET_LIMIT/budget`.
  - old present: `OVERLAP` if `overlap_fits`; else `STOP_REAP_FIRST` if
    `stop_fits`; else REFUSED `SET_LIMIT/budget` **before stopping old**
    (refusal why contains `"restart refused before stopping old: ..."` and
    includes others/old/new/needed/budget/ledger and proposed identifiers).
  - `launch_acquire()` atomically re-checks fresh/overlap placement
    (`restart_old_uid != 0` requires the old live record of same tunnel and
    `needed = others+old+new <= 4 MiB`; refuses `SET_LIMIT/budget`).
    `STOP_REAP_FIRST` execution (stop old, confirm reap, release reservation,
    then acquire replacement with a fresh separate reservation) is caller
    sequencing; `launch_acquire` does not stop/kill processes.
- **Supervisor driving of the gate:** `firc_tunsup_new()` defaults
  `d2_gate_wait_ms = 5000` (bounded; setter clamps to `FIRC_ADMIT_GATE_WAIT_MAX_MS`)
  and `d2_launch_timeout_ms = 30000`. `d2_try_launch()` calls
  `firc_admit_gate_acquire(now, s->d2_gate_wait_ms)`; `ACQUIRED` enters
  `d2_launch_with_gate()` immediately; `WAITING` enters `D2_TX_GATE_WAIT` and
  arms a short (10 ms) timer that calls `firc_admit_gate_poll()` until
  acquired/timeout/refusal (bounded nonblocking wait; no busy loop); busy
  (`wait_ms == 0`) or timeout produces a structured refusal via
  `d2_fill_refusal_defaults` and surfaces `busy/gate_busy` or
  `busy/wait_timeout` in state `why`/log. `d2_tx_cancel_waiter()` cancels a
  queued ticket by polling with `UINT64_MAX` (expires/consumes it) and
  releases if it was already granted.
- **Supervisor rollback/stop-first sequencing:** pure planner may return
  `OVERLAP` while the old launch record is not `READY` (e.g. old still
  starting); supervisor downgrades that to `STOP_REAP_FIRST`. After old is
  confirmed reaped, `d2_resume_stop_first()` calls
  `d2_acquire_spawn_primary()` which re-runs `plan_restart(..., old_uid=0, ...)`
  and `launch_acquire(restart_old_uid=0)` so the replacement gets a fresh
  separate reservation; rollback similarly calls `plan_restart(old_uid=0)` and
  a fresh reservation by retaining the immutable last-good handle.

### 4.5 G8 option A and supervisor launch/restart transactions (implemented)

**Implemented at b264e0a** (`tunsup.c` D2 transaction state machine; fake-child
coverage in `test_tunsup.c`).

- **Chosen model (A) integrated:** launch milestones are `prepared` (snapshot
  read/decode/registry/probe/requirements/pool/dialer-context before TUN) and
  `ready` (TUN/address/routes/service up). Overlap allows a new launch to
  coexist with the old serving process while new reads/decodes/validates/probes
  and holds its own separate reservation/gate/temp. On new `d2_prepared`, the
  supervisor transitions to `D2_TX_HANDOFF_WAIT_OLD`, requests old stop
  (`terminate(sl)`), waits for confirmed reap (old's launch reservation released
  in `exit_one`/`d2_primary_reaped` only after waitpid), then
  `d2_promote_secondary()` moves the prepared secondary's fds/state into the
  primary slot and sends `d2start\n` so new can create TUN and reach `ready`.
  Old keeps serving and is reported by `firc_tunrun_applied`/`firc_tunsup_applied`
  until confirmed reaped; new is not confirmed ready before handoff.
- **Launch identity and ready binding:** `d2_spawn_primary()`/`secondary()`
  record uid, per-tunnel generation, handle generation, pid, role, and arm a
  `d2_launch_timeout_ms` timer (also a prepared/start timer for the secondary,
  armed by `d2new_start_arm()`). `d2_confirm_ready()` rejects
  terminating/already-ready launches, requires non-zero `d2_uid`, positive
  `d2_pid == sl->pid`, `d2_prepared` and `d2_start_sent`, then calls
  `firc_admit_launch_ready(admit, uid, gen, pid)`; a refused ledger response
  logs and does not confirm ready. A secondary `ready` event before handoff is
  ignored. `d2_handle_event()` accepts `d2_prepared` only for the primary
  when not terminating, `run_d2`, non-zero uid, not already prepared; it sets
  prepared and sends `d2start` via `d2_send_start_primary()`, terminating with
  a recorded failure if delivery cannot be armed. `bad_config` for primary is
  stored as `d2_bad_config`/kind/why; from non-D2 slots it is treated as
  warning only.
- **Reap binding and lifecycle hooks:** `exit_one()`/`reap_now()`/
  `d2new_reaped()`/`firc_tunsup_stop()` confirm reaping through
  `firc_admit_launch_reaping` + `firc_admit_launch_confirm_reap(uid, gen,
  pid)` with the waitpid-confirmed pid; `exit_one` logs and ignores a stale
  reap pid mismatch rather than releasing a wrong launch. Spawn failures call
  `firc_admit_launch_spawn_failed` (immediate release only when no PID
  exists). `d2_crash_after_ready_releases_reservation_on_reap_and_keeps_last_good`
  covers crash-after-ready: reservation released only on confirmed reap,
  last-good handle/ID remains, then a later clean shutdown/cache-clean.
- **Failure handling under A:**
  - *Before `d2_prepared` in overlap (`D2_TX_NEW_SECONDARY`)*: failure
    kills/reaps only new, releases only new reservation/handle/gate/temp,
    old stays alive with its existing reservation and applied state; no
    restart and no second old reservation (the failure reason is logged; old
    remains ready). `d2new_reaped()` confirms new's reap via ledger before
    `d2_new_failed()` clears the transaction; if old is still alive the
    transaction is cleared and no rollback/new launch loop is started while
    old serves (a later config change can trigger a new launch).
  - *After `d2_prepared` but while old was being stopped*
    (`D2_TX_HANDOFF_WAIT_OLD`/new prepared failure, or post-handoff
    `D2_TX_NEW_PRIMARY` failure after old reaped, including TUN/ready
    failure): supervisor waits for old's confirmed reap, then rolls back
    from immutable last-good: `d2_schedule_rollback()` acquires the bounded
    gate (nonblocking acquire or `D2_TX_GATE_WAIT`), `d2_rollback_with_gate()`
    reads `firc_admit_last_good_get()`, retains a fresh cache ref on the
    last-good `(handle, handle_generation)`, recomputes the PR-1 estimate
    from the exact handle bytes (`firc_strategy_snapshot_estimate()`),
    checks `firc_admit_check_grant(&est, est.resident_bytes)`, enters the
    temp budget with that ticket, and calls `d2_acquire_spawn_primary(...,
    role=ROLLBACK, branch=tx->branch)` which re-checks
    `plan_restart(old_uid=0)` and acquires a **fresh separate reservation**
    (space guaranteed by `others + max(old,new) <= 4 MiB`). The rollback
    strategy ID is the stored last-good ID (works even if the current host
    snapshot changed and no longer contains the old ID); the rollback uses
    the saved last-good dev/marks. If new had already become ready
    (`d2_confirm_ready` succeeded), its handle became last-good and any
    later failure is an ordinary restart from new last-good, not rollback to
    the previous snapshot.
  - *Rollback failure:* `rollback_attempted` ensures at most one rollback
    attempt; failure transitions to `BAD_CONFIG` with why `"rollback failed:
    …"`, releases ledger/gate/temp, and does not retry in a loop
    (`d2_rollback_failure_stops_without_loop`). Rollback success becomes the
    new ready primary and last-good; tests assert handle/refcounts and clean
    cache at stop. Last-good stays immutable across host snapshot changes
    (`d2_overlap_rollback_uses_immutable_last_good_across_host_change`).
  - *Stop/reap-first branch (`D2_TX_STOP_FIRST_WAIT`)*: used when overlap
    does not fit but stop-first fits, or when old record is not READY. A
    live old child with no D2 ledger record (`old_uid == 0`, `old_pid > 0`,
    e.g. a manual D1 child being replaced by a manual D2 target) also uses
    `D2_TX_STOP_FIRST_WAIT`, with branch `FRESH` and `old_legacy=true`, and a
    fresh D2 launch happens after old exits. Old is terminated and confirmed
    reaped (ledger released for D2 old; legacy old has no ledger record) before
    `d2_resume_stop_first()` acquires the fresh separate reservation/spawns
    new. If new fails after prepared (old already reaped), rollback to
    last-good runs with a fresh reservation (`d2_budget...` Part A).
  - *Refusal before stopping old:* when `plan_restart` refuses (e.g.
    `others + max(old,new) > 4 MiB`), the supervisor releases the gate/temp
    and handle, leaves old live/ready with its existing reservation and
    applied strategy, records the structured refusal in state `why`/logs
    (`Desync2 restart refused: SET_LIMIT/budget: restart refused before
    stopping old: ... [reserved=… budget=… free=…]`), and never sends
    SIGTERM to old. Test
    `d2_budget_overlap_stop_first_and_refusal_before_old_stop` Part B uses a
    real 4 MiB ledger built from real max-metadata snapshots and asserts old
    remains ready, no new starts, and all other tunnels stay up.
  - *Timeout/abort:* `d2_launch_timeout_cb()` marks timeout ("Desync2 launch
    timed out before ready") and terminates the primary; reservation/gate/
    temp stay held until confirmed reap, then release cleanly
    (`d2_timeout_keeps_reservation_until_confirmed_reap_and_releases_gate`).
    Stop-first timer expiry releases gate/temp/pending handle and leaves old
    to be reaped (`d2_abort_on_reap`, no forced double-release); handoff timer
    expiry aborts new (`abort_no_rollback=true`, `FAILED_WAIT_OLD`) and
    terminates new if needed without looping; rollback failure stops as
    above. `d2_new_failed()` pre-prepared overlap failure releases
    gate/temp/pending handle then clears the transaction (or triggers a
    pending relaunch) while old serves.
- **Manual vs D1 paths:** `spawn_at()`/`d2_try_launch()` route only manual
  D2 (strategy check engine `FIRC_ENGINE_DESYNC2`) through B-4; manual D1
  (pinned) and D1 auto (`--desync-mem`) continue through `spawn_past()` with
  existing argv, including `--desync-pin` for D1 pinned and `--desync-mem`
  for auto; the D2 argv test asserts no `--desync-mem`/`--desync-pin`, and
  the D1 auto/pinned B-4 isolation test asserts no `--desync2-*` args and
  zero ledger/cache use for D1 paths. `tunrun_desync_clear` refuses clearing manual
  D2 without touching files/control (`FIRC_ERR_INVAL`); `tunsup` refuses
  node-list/service/inbound/wake data for manual D2 and `tunrun` host tests
  verify pre-existing `.desync`/`.policy` files are left in place (not
  deleted/cleared) and clear is refused for manual D2. Manual D2
  receives the snapshot host via `firc_tunrun_set_strategy_host` from
  `main.c`.

### 4.6 Structured refusal kinds/codes and child `bad_config` mapping

**Implemented at b264e0a**

- Refusal kinds: `FIRC_ADMIT_REFUSE_{NONE,DOC_LIMIT,SET_LIMIT,ADMISSION,BUSY}`
  with strings `"none"`, `"DOC_LIMIT"`, `"SET_LIMIT"`, `"admission"`, `"busy"`;
  result error codes include `FIRC_OK`, `FIRC_ERR_INVAL`, `FIRC_ERR_NOENT`,
  `FIRC_ERR_STATE`, `FIRC_ERR_LIMIT`, `FIRC_ERR_AGAIN`, `FIRC_ERR_TIMEOUT`.
  Stable refusal codes emitted include `estimate_invalid`, `serialized_limit`,
  `d2_set_limit`, `grant_insufficient`, `budget`, `ledger_full`,
  `tunnel_table_full`, `old_not_found`, `invalid_argument`, `invalid_reservation`,
  `invalid_pid`, `estimate_mismatch`, `invalid_record`, `gate_not_owned`, `gate_already_bound`,
  `gate_busy`, `wait_queue_full`, `wait_timeout`, `gate_ticket_exhausted`,
  `unknown_gate_ticket`, `invalid_gate_ticket`, `double_gate_release`,
  `foreign_gate_release`, `temp_busy`, `temp_transport_limit`,
  `temp_workspace_limit`, `temp_not_active`, `temp_foreign_owner`,
  `foreign_release`, `stale_generation`, `pid_mismatch`, `double_release`,
  `invalid_state`, `tunnel_busy`, `live_reservations`, `handle_retain_failed`,
  `handle_release_failed`, `strategy_doc_limit`, `strategy_set_limit`,
  `strategy_error`.
- All refusals carry a diagnostic `why` with numbers plus ledger; logic must
  branch only on kind/error/code, never parse `why`. No HTTP fields are added
  by `tunadmit` itself. Refusal diagnostics also carry populated identifiers
  (`old_uid`/`old_generation`/`new_uid`/`generation`) as described in §4.3.
- **Supervisor display/mapping:** `d2_kind_for_refusal()` maps refusal kind to
  `doc_limit`/`set_limit`/`busy`/`admission`/`other`;
  `d2_set_why_from_refusal()`/`d2_set_refusal_old()` format state `why` and
  logs as `<prefix>: <KIND>/<code>: <why-truncated>` plus `[reserved=…
  budget=… free=…]` when budget is non-zero. `d2_fill_refusal_defaults()`
  fills missing kind from error code (`LIMIT→SET_LIMIT`, `AGAIN→BUSY`, else
  `ADMISSION`), default code/why, budget/ledger snapshot. If an old child is
  live, `d2_surface_refusal()` writes the refusal into `st.why` and logs
  without stopping old; otherwise it calls `d2_final_failure()` (BAD_CONFIG,
  `rejected=true`, no restart). Export failure maps
  `SET_LIMIT/snapshot_fd`; cache/estimate/grant/acquire failures map through
  `firc_admit_refusal_from_strategy_error()`/`d2_fill_refusal_defaults()`.
- **Child `bad_config` -> supervisor state:** child emits
  `{"type":"bad_config","kind":"doc_limit"|"set_limit"|"admission"|"busy"|"other","why":"..."}`
  (event/JSON rules in §2.4). The supervisor stores the child's kind and why
  and maps it without parsing text:
  - fresh/primary child `bad_config` before ready (or structured event after
    `d2_prepared`/`d2start`) → status `BAD_CONFIG` with `why` set to the child
    `why` when non-empty (test asserts exact why e.g. `"strategy document too
    large"`/`"tun open refused"` and no child/spawn-loop);
  - overlap secondary `bad_config` before prepared → logged, old stays alive
    and serving, no new reservation; post-prepared → triggers last-good
    rollback path above;
  - child exit code 2 with no structured event → `other` / `"configuration
    refused (exit 2)"` (or `"Desync2 child exited before ready (code N)"` for
    other codes); timeout → `"Desync2 launch timed out before ready"`; bad
    handoff/old-not-exiting/rollback failures → typed why with `"rollback
    failed: …"` prefix where applicable.
  - Missing/malformed/oversized `bad_config` JSON in `tunproto` is
    `FIRC_TEV_BAD` (ignored with the existing bad-line warning) rather than
    trusting unvalidated kinds.

### 4.7 Audit closures and residual notes (behavior/fixes through b264e0a)

**Closed in `df93c5b`/`64ddf65` (code/test evidence), `3da2b85` (cleanup),
`717df4c` (test tidy), `c7d7d85` (backend pre-CI fixes), and `b264e0a`
(relay/backpressure + tunvless warning cleanup):**

1. **`d2flight.h` trailing-bytes doc:** item 2 corrected to say trailing bytes
   after the ClientHello within the completing record are part of the
   consumed flight and preserved in the last rewritten record; only bytes
   after `record_end` are suffix. Test `test_plan_tlsrec` tail case pins the
   behavior.
2. **Zero-cut `tlsrec` in `[tlsrec, split]`:** implemented as no-op rewrite
   falling back to split-only on the original raw coordinates/anchors, with
   `SPLIT`-only flags and `consumed = rewritten_len = flight_len`; both stages
   zero cuts → `D2_PLAN_NOT_APPLICABLE` and plan cleared. Covered by
   `d2_flightmatch.c:test_plan_zero_cut_tlsrec_split`; `d2flight.h` updated.
3. **Mandatory `d2_io_ops_t`:** `d2_attempt_open()` now rejects NULL `send`,
   `recv`, `close`, `shutdown`, or `setsockopt` with `D2_ERR_INVAL` before any
   state/fd change; `d2io.h`/`d2engine.h` document all five mandatory and
   `read`/`getsockopt` optional/unused. `d2_enginematch.c:test_open_io_requirements`
   covers each missing op and complete custom/`d2_io_sys`.
4. **`D2_REGISTRY_GRANT_NONE` sentinel:** zero is no longer "no reservation".
   Any non-sentinel value (including 0) is a real grant and fails
   `SET_LIMIT` field `"reserve"` when below `resident_bytes`; only the
   explicit `D2_REGISTRY_GRANT_NONE` sentinel skips grant comparison.
   `d2_boot_load()` passes the sentinel when `--desync2-reserve` is omitted,
   rejects explicit 0/over-4 MiB as `SET_LIMIT`; `d2registry.h` updated.
   Tests: `d2_registrymatch` (zero-grant bytes/FD, sentinel accepted even for
   truncated/limit checks, short/exact/larger), `d2_bootmatch` (exact/short/
   zero/oversize/omitted reserve).
5. **`tunadmit` grant doc/accounting:** `tunadmit.h` aligned to actual
   `granted == 0 → SET_LIMIT/grant_insufficient`; `check_grant` and
   `launch_acquire` allow metadata-heavy `d2_resident_bytes > resident_bytes`
   while enforcing the 512 KiB D2 set cap; tests updated
   (`grant_checks_estimate_validation_and_strategy_error_mapping` covers
   `est(100 KiB, 200 KiB)` accepted, `d2_set_limit` for `>512 KiB`).
6. **Refusal identifiers populated:** `fill_refusal_ids_locked()` fills
   `old_uid`/`old_generation` (when old exists) and proposed next
   `new_uid`/`generation` on `plan_restart`/`launch_acquire` refusals without
   consuming them; header comment and `test_tunadmit.c` assertions updated
   (including unknown old uid/generation cases: `old_uid` preserved,
   `old_generation` 0 when not found).
7. **Fallback directory integration:** supervisor default prefers
   `FIRC_APP_RUN_DIR` when `access(W_OK|X_OK)==0`, with a test setter
   `firc_tunsup_set_snapshot_fallback_dir_for_test`; library export still
   defaults to `"/tmp"` when given NULL (so if `FIRC_APP_RUN_DIR` is not
   accessible/creatable the library default applies). Residual: no committed
   test sets the override or asserts the `FIRC_APP_RUN_DIR` selection; fallback
   is attempted on any memfd failure (including resource-exhaustion errnos).
8. **Static compatibility wiring / stale comment:** `compat.c` now reports
   engine DESYNC2 available (empty why), requirement-derived flow-only D2
   compatible, raw D2 incompatible with exact
   `FIRC_STRATEGY_D2_RAW_UNAVAILABLE_REASON`; `strategy_compat.h` comment
   updated; `tunnel_strategy.c` accepts flow-only D2 and refuses raw with the
   same reason; `strategy_compat`/`tunnel_strategy`/`strategies_api`/
   `tunnels_api`/`tunrun` tests updated for flow-only acceptance and exact
   raw/invalid reasons.
9. **CI and build wiring:** `.github/workflows/check-c.yml` adds
   `desync2_netns` job gated on `tests/desync2/run-netns.sh` +
   `--desync2-id` in `main.c` (install tools, fetch wolfSSL, build with
   `-Werror`, harness selftest, flow e2e under sudo with artifact dir, exit
   77 treated as CI failure, uploads `desync2-netns-flow` artifact); cross
   qemu test list adds `d2_registrymatch d2poolmatch d2_flightmatch
   d2_enginematch d2_dialmatch`; `src/tunvless/Makefile` adds
   `DESYNC2_D2BOOT_SRC`/`DESYNC2_DIAL_SRC`, `d2_bootmatch`/`d2_dialmatch` to
   `UNIT`, the additive `desync2-boot-test` target (`desync2-boot.sh`) and
   `desync2-e2e` target (`run-netns.sh all`); the existing `e2e` target is
   left untouched so the existing D1 `sudo make e2e` job stays separate and
   avoids missing-tools/root-mode coupling (`3da2b85` removed the previously
   added flow-harness line from `e2e`). `src/backend-c/Makefile` continues to
   auto-discover unit tests and provides `fixtures` (`gen_snapshot_fixture`).
10. **Supervisor/e2e integration test gap closed:** closed by the S5/S6
    files above — `fake_tunvless.sh` supports D2 fake-child modes
    (`bad_config`, `exit2`, `crash_early`, `hang_before_prepared`,
    `early_ready`, `after_prepared_bad_config/crash`, `hang_prepared`,
    `hang_after_start`, snapshot FD read on 198, `d2start` wait, started
    check), `test_tunsup.c` has 16 D2/B4 tests (argv/FD/ledger, D1 isolation,
    bad_config, gate/temp, timeout/reap, overlap/handoff, pre-prepared failure,
    post-prepared rollback, immutable last-good, rollback failure no-loop,
    export failure, FD198 source guard, spawn failure, crash after ready,
    cache limits, full-ledger stop-first/refusal), and `tests/desync2/` adds
    the flow/ipv6/d1 netns harness with selftest/fixture SHA checks. Test
    results are not claimed here; authoritative runs live in audit/CI
    artifacts.
11. **Comment/CI/harness README cleanup (`3da2b85`):** `tunadmit.h` intro now
    says `tunsup`/`tunrun` wires the real spawn/reap/ready events and
    `tunsnap` FD export; `tunsnap.h` documents `FIRC_TUNSNAP_CHILD_FD` as
    used by supervisor integration (`firc_tunsup`);
    `src/tunvless/tests/desync2/README.md` says the harness adds new files
    under `tests/desync2` with additive Makefile/CI hooks, drops the earlier
    binary-availability/IPv6 limitation notes, and states `selftest` needs no
    binary/root while full `flow`/`ipv6`/`d1` run against the integrated S5
    binary via `desync2_netns` CI or `make desync2-e2e`; the CI gate
    else-notice now says the manual Desync2 CLI is not present in this
    revision (the prior pending-integration placeholder was removed).
12. **Relay backpressure wakeup / harness recv timeout (`b264e0a`):**
    `d2d_relay_send()` adopts any EAGAIN/zero-progress relay write (including
    at offset 0) into the lazy bounded 64 KiB per-session tail (heap `malloc`,
    freed on drain/close/dead/clean/finish/abort) and returns `SEND_OK` so
    stack `upstream_send` calls `due()` and gets `next_ms = 0` to arm
    EPOLLOUT; the whole-write fast path remains zero-copy and allocation-free.
    `relay_blocked` records a stack-sized (`<= 16 KiB`) call refused by a full
    tail: `SEND_AGAIN` without writing new bytes, then after pending tail
    drains `due()` returns a one-shot `next_ms = 0` writable wakeup for the
    stack early buffer and clears the flag, then `-1`; larger/overflow rules
    are unchanged. `d2d_finish()` branch logic is simplified equivalently.
    This fixes an observed EAGAIN-at-offset-0 stall where the stack early
    buffer waited ~1 s for a loop timeout instead of a writable wakeup.
    `tests/desync2/client.py` `recv_until_close()` now continues through idle
    per-recv (~1 s) socket timeouts until the overall `--timeout` deadline
    rather than breaking on the first timeout and reporting early `timed_out`.
    Reported fix/audit context (not a Pre-CI Gate rerun or CI result):
    120/120 relay stress, non-root 5x flow + 3x all, root/sudo 5x flow + all.
13. **Post-audit static-analysis/test cleanup (`717df4c`, `c7d7d85`,
    `b264e0a`):** Tunvless production changed-line clang-tidy warnings are 0;
    cppcheck production changed files have 0 real findings (`main.c
    choose_node()` `int out[...] = {0}` init removes a pre-existing uninitvar
    warning; `d2pool.c` cast cleanup uses `uintptr_t`; `d2dial.c`/`d2engine.c`
    branch clones collapsed; `control.c` adds explicit NUL after changed
    memcpy paths and removes a dead store/initializer; `main.c` braces); strict
    frame audit unchanged except pre-existing `main.c` 2784 B. Backend
    production: `tunadmit.c` defensive `rec == NULL` guard yields 0 analyzer
    errors (`FIRC_ERR_STATE`/ADMISSION code `invalid_record`), `tunproto.c`
    braces, `tunsup.c` branch clones restructured; all 8 new PR-4 `tunsup.c`
    functions now have GCC stack frames `<= 2048 B` (largest
    `d2_spawn_child_proc` 1840 B; previously 13,216/13,248 B) via loop-thread
    scratch in `slot_t` and `noinline` splitting with no semantic changes;
    only pre-existing base frames above budget. Tests (`717df4c`): all 6 new
    tunvless test files have 0 clang-tidy diagnostics (198 -> 0); changed
    backend test files have 0 diagnostics on changed/new lines (remaining
    pre-existing unchanged-line/header warnings only); cppcheck
    `test_tunnels_api` memleaks fixed; test counts unchanged. These are
    source/fix facts and reported audit context; no Pre-CI rerun/CI result is
    claimed here (see `PR-4-TEST-MATRIX.md` for recorded counts).

**Residual / non-blocking notes (at PR-4 HEAD `b264e0a`):**

1. **Caller-supplied estimate trust in pure `tunadmit`:** `launch_acquire`/
   `check_grant` still validate shape/limits/exact handle length but do not
   recompute `firc_strategy_snapshot_estimate()` inside `tunadmit`. The
   supervisor computes the estimate once from the exact handle bytes and
   passes it (fresh and rollback paths); `test_tunadmit` uses synthetic
   `est()` values while `test_tunsup` uses real snapshot hosts/estimates.
2. **Gate binding is optional by pure API:** `launch_acquire` treats
   `gate_ticket == 0` as "no gate bound"; the supervisor always acquires a
   gate and passes its ticket for fresh/overlap/stop-first/rollback launches
   (and tests assert gate held/busy/timeout/temp separate), but the pure module
   allows unbound launches for other callers. `firc_admit_result_t.owns_gate`
   reflects ownership.
3. **Reserved constants/fields:** `d2_attempt_cfg.ipv6`,
   `d2_attempt_t.ipv6`/`data_started`/`first_ms` are stored without later
   flow-logic reads (`ipv6` is plumbing/family flag for the adapter; flow
   behavior identical v4/v6, raw IPv6 rule pending PR-5 S8);
   `D2_QUANTUM_FRAMES` and `FIRC_ADMIT_D2_STRATEGY_MAX` are reserved/tested
   but not exercised by PR-4 flow/supervisor logic (`DOC_LIMIT` enforcement
   comes from PR-1; frame quantum is PR-5).
4. **Stale handle pointer caveat:** handles are embedded in cache slots; after
   release/reuse a stale pointer refers to the slot but is rejected only via
   the `expected_generation` check. Callers must retain and pass the generation
   from acquire/retain, must not use handles after `cache_free`, and
   `last_good_get` is borrowed only while the controller holds its ref. (See
   §4.1.)
5. **Raw strategy on IPv6 flow vs plan:** in PR-4 flow-only, raw-requirement
   strategies are rejected by the flow planner as `D2_PLAN_UNSUPPORTED` →
   clean `LOCAL_ERROR_CLEAN` for IPv4 and IPv6 alike; `cfg.ipv6` has no
   not_applicable branch. `PR-4-5_IMPLEMENTATION_PLAN.md` §3.3/§4.5 expects
   an IPv6 flow selecting a raw profile to be `not_applicable` passthrough
   during execution, and raw-required manual strategies to fail at startup
   when caps are missing. PR-4 implements startup refusal of raw IDs, but
   **PR-5 S8 must implement/test the
   `d2_raw_strategy_passthrough_ipv6` `not_applicable` semantics and runtime
   capability probe**; do not claim raw IPv6 support.
6. **Missing SNI wording vs implementation:** plan §4.1 says "missing SNI =>
   not_applicable"; implementation completes a ClientHello without SNI and
   resolves numeric/`extlen` cuts, with SNI anchors unresolved (zero-cut
   fallback). `d2flight.h`/tests document implemented behavior; shared vectors
   (S9/PR-5) must pin it.
7. **Fallback directory library default:** when `FIRC_APP_RUN_DIR` is not
   accessible/writable and no test/override dir is set, the export library
   still defaults to `"/tmp"` (`mkstemp`/0600→0400/unlink/`O_NOFOLLOW`/identity
   checks); fallback is attempted for any memfd failure including
   resource-exhaustion errnos. Residual test seam noted above.
8. **No PR-5/PR-6 scope in PR-4:** no raw core/raw-in-engine/repair/lease
   wiring, no `d2caps` runtime probe, no Auto D2/policy/learner integration,
   no shared golden vector provenance with PR-1/PR-5, no S9 acceptance/CI
   pass results claimed. PR-5 raw prep branch `desync2/pr-5-raw-prep` commit
   `929f31f0` (S7 audit fixes) is separate and not included.

## 5. G1–G12 disposition at b264e0a

| Gate | Disposition | Evidence at b264e0a |
| --- | --- | --- |
| **G1** JSON-free decoder/D1 provider/no cJSON in tunvless | **Resolved in S0; link set extended by S5** | `d58a94e`: `strategy_error.c` moved out of `json_strict.c`; `d1_provider.c` + generated table; `snapshot.c`/`snapshot_encode.c` split; backend-c `STRATEGY_CORE_SRCS` split; tunvless `PR1_JSONFREE_SRC`/`D2_D1_GEN_SRC`; `tunvless/Makefile` production link includes `DESYNC2_BOOT_SRC`, `DESYNC2_CORE_SRC`, `DESYNC2_D2BOOT_SRC`, `DESYNC2_DIAL_SRC`, `PR1_JSONFREE_SRC`, generated `d1_descriptors.c`; `d2_bootmatch`/`d2_dialmatch` and other `d2_*match` link JSON-free subsets and read binary fixtures; no cJSON/libyaml/compiler in `tunvless`. Explicit `nm`/CI symbol gate remains residual S9/N10. |
| **G2** Requirements derivation | **Resolved and wired to static compat** | `strategy_requirements.[ch]` + `test_strategy_requirements.c` (3 TESTs); `compat.c` derives requirements: valid flow-only D2 compatible, raw-required D2 incompatible with exact `FIRC_STRATEGY_D2_RAW_UNAVAILABLE_REASON`, missing IR/derive failures structured reasons; `tunnel_strategy.c` accepts D2 only external/TCP/IR/derivable flow-only and refuses raw as defense in depth; `d2registry` views/validation, `d2flight` plan gate, `d2_boot_load` flow/raw capability checks all use helper; tests updated/added in `test_strategy_compat`, `test_tunnel_strategy`, `test_strategies_api`, `test_tunnels_api`, `test_strategy_requirements`. |
| **G3** Registry estimate/accounting | **Done with documented control-header caveat** | `d2registry.[ch]`: decoded `firc_snapshot_t` used in place, views pointer-only, no extra heap; `d2_registry_load_bytes/fd` read-once 2 MiB+1 cap, check estimate/actual against optional grant and D2 set ≤512 KiB; `04eed35` removed full-snapshot 512 KiB cap; `D2_REGISTRY_GRANT_NONE` sentinel contract (`64ddf65`/`df93c5b`); `d2_registrymatch` tests accounting equality/pointer identity/set512 full resident >512 KiB/zero-grant/sentinel; control header/allocator metadata outside reservation documented (never claim RSS≤reserve). |
| **G4** Reservation argv/channel | **Closed** | Child CLI `--desync2-reserve` parsed strictly (`d2_boot_parse_reserve`), explicit 0/over-4 MiB refused `SET_LIMIT`, positive exact grant passed to registry, omitted flag passes `D2_REGISTRY_GRANT_NONE`; registry rejects any non-sentinel short/zero grant `SET_LIMIT` field `"reserve"`; `firc_admit_check_grant`/`launch_acquire` enforce grant/ledger and metadata-heavy accounting; supervisor passes `estimate.resident_bytes` computed by `firc_strategy_snapshot_estimate` over exact handle bytes (fresh and rollback) and `test_tunsup` asserts exact argv reserve + readiness; tests `d2_bootmatch`, `d2_registrymatch`, `test_tunadmit`. |
| **G5** Snapshot FD exempt from inherited-FD close | **Closed** | `ctl_close_inherited_fds_except(keep_fd)` added in `control.[ch]`; `main.c` uses it with the snapshot fd when `--control` and snapshot fd set, otherwise unchanged close-all; `d2_boot_load` closes snapshot fd on every outcome (parse/PDEATHSIG exits close too); `d2_bootmatch.c:test_fd_except` verifies keep-one vs close-all; `desync2-boot.sh` checks `/proc/$pid/fd/8` closed after boot in the prepared/handshake cases; netns harness sanity checks FD 198 closed after load. |
| **G6** FD 198 guard / posix_spawn FD action | **Closed** | Supervisor `start_child()` adds `posix_spawn_file_actions_adddup2(src, FIRC_TUNSNAP_CHILD_FD)` (198), clears `FD_CLOEXEC` on transient when `src == 198` (guard for no-op adddup2), closes parent transient FD after spawn on success/failure/early errors; exported FD is fresh read-only (memfd or unlinked fallback); tests `d2_fd198_source_fd_guard_passes_snapshot_to_child` (source==198, parent EBADF, child bytes exact), `d2_manual_launch_argv_fd_handshake_and_ledger` (child reads exact bytes from 198), `test_tunsnap` (offsets/read-only/fault cleanup). |
| **G7** Structured `bad_config`/why and startup handshake | **Closed** | Child emits exact `{"type":"d2_prepared"}` and `{"type":"bad_config","kind":"<kind>","why":"..."}` where kind is one of `doc_limit`, `set_limit`, `admission`, `busy`, `other` (bounded/escaped, no cJSON) before any TUN/ready on boot/handshake failures and exits 2; `d2start\n` read byte-at-a-time skipping blank lines and preserving trailing stdin; `tunproto` parses `FIRC_TEV_D2_PREPARED`/`FIRC_TEV_BAD_CONFIG` with kind validation; `tunsup` binds ready to prepared+start+uid/gen/pid and maps child kind/why plus exit-2/timeout/rollback diagnostics; tests `d2_bootmatch` (events/parsers/handshake/boot failures), `desync2-boot.sh` (CLI/bad_config/handshake), `test_tunproto`, `test_tunsup` (`d2_bad_config_structured_kind_why_and_exit2` etc), `tests/desync2/` badcfg suite source. |
| **G8** Overlap/TUN semantics | **Closed — option A implemented** | G8-A integrated in `tunsup.c`: old serves until new `d2_prepared`; overlap triggers old stop/reap before `d2start`/TUN; failure before prepared leaves old untouched; post-prepared/TUN failure waits old reap then rolls back from immutable last-good handle bytes/ID with fresh gate+temp+reservation (`plan_restart(old_uid=0)`), once only; stop/reap-first path for non-fitting overlap; refusal before stopping old surfaces structured budget why and leaves old serving/reservation unchanged; launch/prepared/handoff timers and reap-confirmed reservation release; tests `test_tunsup.c` 16 D2 tests (overlap/pre-prepared/post-prepared/immutable rollback/rollback failure/export/fd198/spawn failure/timeout/crash-after-ready/cache/budget) + `test_tunadmit` matrix + netns harness source. |
| **G9** Immutable snapshot bytes/handle | **Done — core + supervisor wiring** | `tunsnap.[ch]` content-keyed handles/refcounts/2-gen/4 MiB cache/FD export (real memfd/unlinked fallback/fault injection); `snapshot_host` retains exact serialized bytes; `compat`/host static-compat ordering test updated; supervisor owns single cache/admit (`firc_tunsup_new`/`set_strategy_host`/`free`), `tunrun`/`main` carry host; `test_tunsnap` (6 TESTs), `test_tunadmit` (14 TESTs), `test_tunsup` cache/content-dedupe/generations/limits and ledger-clean after stop tests. |
| **G10** Flow/plan semantics frozen vectors | **Local freeze + audit closures done; shared provenance residual S9/PR-5** | `d2.h`, `d2flight.[ch]`, `d2engine.[ch]`, tests `d2_flightmatch` (10 functions incl. `test_plan_zero_cut_tlsrec_split`), `d2_enginematch` (12 incl. `test_open_io_requirements`), `d2_dialmatch` (19 incl. adapter/relay); `d2flight.h` trailing-byte doc and zero-cut fallback corrected (`df93c5b`); mandatory `d2_io_ops` (`df93c5b`); G4/G5/G6/G7/G8 closed, G8 A implemented; assumptions listed §3.5; shared golden vector files/provenance and final raw/IPv6/seqovl/nodrop contract remain S9/PR-5. |
| **G11** Snapshot fixtures | **Done — main 3 fixtures + harness `d2_tlsrec` fixture** | `tools/gen_snapshot_fixture.c`, backend-c `make fixtures`, `src/tunvless/tests/fixtures/{README.md,manifest.txt,d2_flow.snap,d2_raw.snap,d2_set512.snap}` with SHA-256 verified by `d2_registrymatch` and harness selftest; new `src/tunvless/tests/desync2/fixtures/{README.md,manifest.txt,d2_tlsrec.json,d2_tlsrec.snap}` documented in its README (generated from `d2_tlsrec.json` with same PR-1 catalog/compiler/encoder; scratch generator not committed; re-verified with registry load/validate per README; harness selftest + `run-netns.sh` verify manifest SHA-256). Fixtures consumed as binary files only. |
| **G12** Portability/probes/cross gates | **Flow code portable; flow CI cross/netns wiring added; post-audit static-analysis/stack cleanups done; raw runtime probe still PR-5 separate; S9 acceptance/CI results remaining** | Flow code uses fixed-width ints, no float/NEON/SSE/alloca/VLA/large stack arrays in D2 modules, no threads in `desync2` core (adapter uses existing pthread mutex + stack threads), injectable clock/I/O; `D2_RAW_*`/quantum frames reserved PR-5; CI `tunvless_cross` test list adds `d2_registrymatch d2poolmatch d2_flightmatch d2_enginematch d2_dialmatch` under qemu aarch64/mipsel/mips and `desync2_netns` job added; `desync2-e2e`/`desync2-boot-test` targets + new `d2_tlsrec` fixture; follow-up cleanups `717df4c`/`c7d7d85`/`b264e0a` cleared changed-line/test analyzer findings and reduced the eight new PR-4 `tunsup.c` frames to `<= 2048 B` (largest 1840 B; see §4.7.13); no `d2caps`/`d2raw` raw runtime probe, no explicit cJSON/libyaml symbol gate/device RSS/HWM/perf acceptance yet (existing sanitize/tsan/static_analysis jobs continue), no Pre-CI rerun/CI test results claimed here. PR-5 raw-prep branch separate and not included. |

## 6. Known limitations and out-of-scope at b264e0a

- Flow-only PR-4 deliberately does **not** guarantee wire TCP segment boundaries
  or packet-level split timing; it guarantees byte-stream integrity and TLS
  record framing for `tlsrec` through the kernel socket. Raw operations
  (`fake`, `multisplit`, `multidisorder`, `seqovl`, `nodrop`, raw repair,
  `tcp_md5`, raw delays/repeats/frames) are not available; they are rejected
  cleanly at static compat/tunnel strategy/manual boot and by the flow planner.
- No raw core/raw-in-engine/raw preparation from PR-5: branch
  `desync2/pr-5-raw-prep` commit `929f31f0` (S7 audit fixes) is separate and
  not included; no
  `d2caps` runtime capability probe, no `d2raw` helper, no raw lease/fd I/O
  wiring, no `d2_raw_strategy_passthrough_ipv6` not_applicable semantics yet
  (PR-5 S8). PR-4 does not claim raw IPv6 passthrough/support.
- No Auto D2/policy/`pol_candidate_desc` integration (PR-6): manual D2 is
  supported; policy/learner/fallback remain untouched and manual D2 never
  touches `.desync`/`.policy`/policy/learner/fallback. The D2 registry
  view/iteration/requirements helper are the intended seams.
- No shared golden vector provenance with PR-1/PR-5 yet (G10 local vectors are
  fixed in unit tests; plan G10 §3.5 assumptions await shared vectors/S9).
  Missing-SNI semantics differ from plan §4.1 prose as documented in §4.7.6.
- Pure `tunadmit` limitations remain: caller-supplied estimate is trusted for
  shape/limit checks inside the pure module (supervisor computes it from exact
  handle bytes), gate binding is optional by API (supervisor always binds),
  and `test_tunadmit` uses synthetic estimates while `test_tunsup` uses real
  hosts. Stale embedded handle pointers require explicit generation checks.
  `FIRC_ADMIT_D2_STRATEGY_MAX` and `D2_QUANTUM_FRAMES` remain reserved
  constants.
- E2E/netns harness `tests/desync2/` and CI `desync2_netns` job are present in
  source, with additive `desync2-e2e`/`desync2-boot-test` Make targets and
  cross qemu test list additions; the existing `e2e` target is left untouched
  (dedicated `desync2-e2e` target invokes `run-netns.sh all`; the separate
  `desync2_netns` CI job runs `selftest` + `flow`); **no e2e/CI pass counts or
  individual test run results are claimed by this docs update**. Authoritative
  results live in audit/CI artifacts. `run-netns.sh` exits 77 on unavailable
  environment/prerequisite and the CI job treats 77 as failure.
- `compat.c`/`strategy_compat.h` now statically include both D1 and D2 engines
  (engine DESYNC2 available, flow-only D2 compatible, raw-required D2
  incompatible with exact raw reason); static compatibility is build-level
  only, and runtime capability checks are child-start checks, with the raw
  runtime capability probe still pending PR-5. D1 sources/argv/e2e
  (`desync-pin.sh`) are unchanged.
- No S9 acceptance results, explicit `nm` cJSON/libyaml symbol gate, shared
  vector manifests, device RSS/CPU measurements, or PR-5 raw privilege/probe
  tests are claimed here.

## 7. Documentation/header inaccuracies: closed and residual

Resolved by follow-up commits through `b264e0a` (verified in current source):

1. `src/tunvless/src/desync2/d2flight.h` item 2 previously said trailing bytes
   in the completing record were suffix; corrected to match implementation
   (trailing payload bytes are consumed/preserved in the rewrite; only bytes
   after `record_end` are suffix). See §3.3.
2. `src/backend-c/include/firc/tunadmit.h` `firc_admit_check_grant` comment
   previously said `granted == 0 -> DOC_LIMIT/estimate_invalid`; corrected to
   `SET_LIMIT/grant_insufficient` for any `granted < resident_bytes`
   (including 0), and documents metadata-heavy `d2_resident_bytes >
   resident_bytes` acceptance with the 512 KiB cap. Implementation and tests
   match (`64ddf65`).
3. `src/backend-c/include/firc/strategy_compat.h` comment previously said
   "until PR-4 enables the engine" while compat still marked all D2
   unavailable; updated with PR-4 flow-only engine availability and the exact
   raw-unavailable reason (`94a7c8e`, doc headers updated).
4. Zero-cut `tlsrec` in `[tlsrec, split]` and grant/IO-op audit notes closed
   as listed in §4.7 (the previously noted header-comment/audit gaps are now
   closed in code/tests, not outstanding).
5. Stale comments/CI wording and `e2e` separation (`3da2b85`):
   `tunadmit.h` intro, `tunsnap.h` `FIRC_TUNSNAP_CHILD_FD` comment, and
   `src/tunvless/tests/desync2/README.md` boundaries/usage were refreshed;
   the CI gate else-notice now says the manual Desync2 CLI is not present in
   this revision; the existing `e2e` target no longer invokes the flow netns
   harness (kept separate from the D1 `sudo make e2e` job) while additive
   `desync2-e2e`, `desync2-boot-test`, and the separate `desync2_netns` CI
   job remain.
6. Relay backpressure wakeup, harness recv timeout, and post-audit
   static-analysis/test cleanups (`717df4c`, `c7d7d85`, `b264e0a`) are
   closed as recorded in §4.7.12–13; no stale pre-CI warning/frame/relay
   tail wording remains in the PR-4 docs.

Residual non-blocking notes (planning prose not in this worktree and fixture
generation provenance):

1. `PR-4-5_IMPLEMENTATION_PLAN.md` §4.1 says missing SNI in TLS ClientHello is
   `not_applicable`; implemented PR-4 completes the ClientHello with unresolved
   SNI anchors (numeric/`extlen` cuts can still apply). Shared vectors
   (S9/PR-5) should pin implemented behavior.
2. `PR-4-5_IMPLEMENTATION_PLAN.md` §3.3/§4.5 says a raw-required strategy on an
   IPv6 flow is `not_applicable` passthrough during execution; at `b264e0a`
   raw requirements are rejected pre-commit with `D2_PLAN_UNSUPPORTED` → clean
   `LOCAL_ERROR_CLEAN` on all families, `ipv6` is unused in flow logic, and
   manual raw IDs fail at startup. PR-5 S8 must implement/test
   `d2_raw_strategy_passthrough_ipv6` `not_applicable` semantics and the raw
   runtime capability probe.
3. `tunadmit.h` lists `FIRC_ADMIT_D2_STRATEGY_MAX` and `d2.h` lists
   `D2_QUANTUM_FRAMES`; both are reserved/tested constants not used by PR-4
   flow/supervisor logic (`DOC_LIMIT` enforcement comes from PR-1; frame
   quantum is PR-5).
4. `tests/desync2/fixtures/README.md` documents `d2_tlsrec.snap` as generated
   from `d2_tlsrec.json` by a scratch generator compiled from the same PR-1
   sources (not committed); the committed verification is the manifest SHA/ID
   check in harness selftest/`run-netns.sh` plus the README-recorded manual
   registry load/validate re-verification, not a committed generator target or
   `d2_registrymatch` entry. No overclaim of automated generation provenance.
