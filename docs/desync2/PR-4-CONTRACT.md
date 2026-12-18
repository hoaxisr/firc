# Desync2 PR-4: frozen contract and design record

This document records the PR-4 contract as implemented in the repository at
`94592cd968169f6344ae1d37c89c264ceeeb8ffa` (`feat(desync2): add supervisor B-4
snapshot handles and admission ledger`) and the interface decisions frozen for
the not-yet-merged S5/S6 integration and PR-5 work. It is a documentation-only
deliverable; no production code, tests, build files, or CI configuration are
changed by this record. No test run is claimed here unless explicitly marked as
a static assertion from the test source.

Status vocabulary used below:

- **Implemented at 94592cd** — present in the tracked source and test files at
  that commit.
- **Frozen integration contract (pending S5/S6 or PR-5)** — agreed interface
  that is not implemented at `94592cd`; it must be updated here when merged.
- **PR-4-local frozen assumption (pending S9/PR-5 shared-vector provenance)** —
  a behaviour fixed in PR-4 code and PR-4 tests that still needs shared golden
  vectors/provenance with PR-1/PR-5 before the final acceptance gate.

Primary design/planning inputs (read-only): `PR-4-5_IMPLEMENTATION_PLAN.md`
(G1–G12, S0–S9, §3–§6, §7), `DESYNC2_ENGINE_DESIGN.md` §7–§8 and §11.12,
`DESYNC2_POLICY_DESIGN.md` §8.1.1–8.1.2 and §10.6, and
`DESYNC2_UI_API_DESIGN.md` §2.6–2.7 and §3.3–3.5.

## 1. Scope and PR-4 flow-only boundary

**Implemented at 94592cd**

- PR-4 implements the **flow-only** Desync2 path in `src/tunvless/src/desync2/`
  plus the pure supervisor B-4 foundation in `src/backend-c/{include,src}/…/`
  (`tunadmit`, `tunsnap`, and retained snapshot bytes in `strategy_snapshot_host`).
- Supported flow profile shapes are exactly `{split}`, `{tlsrec}`, and
  `{tlsrec, split}` (in that order; `tlsrec` first, optional `split` last).
  `split` alone has exactly one stage. Anything else is rejected before commit
  with `D2_PLAN_UNSUPPORTED` (clean pre-commit result; see §3.5).
- Raw-requirement strategies (`fake`, `multisplit`, `multidisorder` anywhere in
  any profile/stage) are rejected cleanly in PR-4. There is no raw plan, raw
  frame builder, raw socket, repair queue, lease wiring, or probe in
  `tunvless` at `94592cd`. The shared requirements helper sets
  `FIRC_D2_REQ_RAW_MASK` for those operations; the flow plan builder rejects
  any requirement mask containing raw bits with `D2_PLAN_UNSUPPORTED`.
- Flow-only stages with non-zero stage flags (`FIRC_D2_STAGE_FLAG_NODROP`,
  `FIRC_D2_STAGE_FLAG_TCP_MD5`), non-default `repeats` (must be 1), non-zero
  `seqovl`/`tcp_seq`/`tcp_ts`, or any `blob_asset`/`pattern_asset` (must be -1)
  are rejected as unsupported by the flow planner. `tlsrec` additionally
  requires `delay_ms == 0`.
- **No cJSON, libyaml, JSON parser, strategy compiler, or built-in strategy
  assets enter the production `tunvless` link.** `src/tunvless/Makefile` links
  `DESYNC2_BOOT_SRC`, `DESYNC2_CORE_SRC`, the JSON-free `PR1_JSONFREE_SRC` list
  (`strategy_error.c`, `requirements.c`, `limits.c`, `metadata.c`, `ir.c`,
  `snapshot.c`, `d1_provider.c`, `crypto/sha256.c`, `util/utf8.c`, `util/err.c`)
  and the generated `d1_descriptors.c` table. `json_strict.c`, `d2.c`,
  `catalog.c`, `snapshot_encode.c`, and libyaml are linked only into
  `fircd`/backend-c tools. The checked-in `.snap` fixtures are read as binary
  bytes by `tunvless` tests.
- **D1 is untouched by PR-4 code commits.** Commits `d58a94e`, `04eed35`,
  `268f6f8`, and `94592cd` do not modify `src/tunvless/src/desync/*`,
  `src/tunvless/src/tunnel/*`, `src/tunvless/src/main.c`, or
  `src/tunvless/src/control.[ch]`. The intervening commit `1363cfa` in the same
  branch range is an unrelated `tunnels/tconfig.c` validation fix. The D1
  registry descriptors come from the same build-time generated table helper
  introduced in PR-1; no D1 profile text/blob content is copied into the
  snapshot.
- **Snapshot transport at the child-registry layer** is one inherited read-only
  FD (agreed number 198: `FIRC_D2_SNAPSHOT_FD` and `FIRC_TUNSNAP_CHILD_FD`),
  read once into a transient `2 MiB + 1` byte buffer, closed on every outcome,
  decoded into the process-lifetime `d2_registry`, and the transport buffer is
  freed immediately after decode. No path, envelope, JSON, second channel, or
  concurrent pipe writer is used. The child CLI/FD-exemption and supervisor
  spawn wiring are still pending (see §2.4).

Stages at `94592cd`:

| Stage | Status |
| --- | --- |
| S0 contract closure | JSON-free decode split, requirements helper, fixture generator, local G10 semantics and tests present (`d58a94e`, `04eed35`); shared-vector provenance and CLI/FD/supervisor integration decisions remain pending as noted in §7. |
| S1 snapshot/registry boot | Implemented (`d2io`, `d2registry`, fixtures). |
| S2 pool/lifecycle | Implemented (`d2pool`, result/phase constants). |
| S3 first-flight/plans | Implemented (`d2flight`, tests). |
| S4 flow execution/relay | Implemented (`d2engine`, tests). |
| S5 manual dialer/CLI/e2e | Not implemented at `94592cd` (no `d2dial`, no `--desync2-*` options, no `d2boot`, no netns e2e). |
| S6 supervisor B-4 | Pure `tunadmit`/`tunsnap`/handle core implemented (`94592cd`); wiring into `tunsup.c`/`tunrun.c`/`tunproto`/control events pending. |
| S7–S9 raw core, raw-in-engine, acceptance | Pending PR-5/S9. |

## 2. Constants, limits, and budgets

### 2.1 Engine constants (`src/tunvless/src/desync2/d2.h`)

| Constant | Value | Meaning / status |
| --- | --- | --- |
| `FIRC_D2_SNAPSHOT_FD` | `198` | Agreed child FD number; also `FIRC_TUNSNAP_CHILD_FD` in `tunsnap.h`. Spawn/dup2 wiring pending S5/S6. |
| `D2_FLIGHT_MAX` | `64 KiB` | First-flight stream data cap per flow; collection/after-flight quota limit. |
| `D2_PLAN_MAX` | `16 KiB` | Plan metadata quota; `d2flight.c` has `_Static_assert(sizeof(d2_flow_plan_t) <= D2_PLAN_MAX, ...)`. |
| `D2_STEPS_MAX` | `256` | Maximum plan steps per flow; exceeding it is clean `D2_PLAN_TOO_LARGE`. |
| `D2_STEP_LITERAL_MAX` | `5` | Literal prefix bytes per step (a TLS record header). |
| `D2_POOL_BYTES` | `1 MiB` | Process first-flight pool arena maximum (caller-owned buffer; tests may use smaller overrides). |
| `D2_RAW_LEASE_BYTES` | `512 KiB` | Raw lease byte budget; PR-4 only provides ledger primitives/tests. |
| `D2_RAW_LEASES` | `8` | Raw lease count budget; ledger primitives only until PR-5. |
| `D2_RAW_FDS` | `8` | Raw fd count budget; ledger primitives only until PR-5. |
| `D2_QUANTUM_BYTES` | `32 KiB` | Maximum payload bytes handed to `send` in one `step`/`due` pass. |
| `D2_QUANTUM_FRAMES` | `16` | Reserved/tested constant for PR-5 raw frame quantum; not used by flow engine at `94592cd`. |
| `D2_ADMIT_WAIT_MS` | `1000` | Admission/resource wait deadline from the first accepted byte; not reset. |
| `D2_COLLECT_TIMEOUT_MS` | `250` | Collection window from the first accepted byte. |
| `D2_ADMIT_RETRY_MS` | `50` | Planning/resource-wait retry granularity (poll wake, no busy loop). |
| `D2_ATTEMPT_EINTR_RETRIES` (`d2engine.h`) | `16` | `send`/`shutdown` EINTR retry bound. |

Per-attempt quotas (`d2_attempt_open`): data quota `64 KiB` (`D2_FLIGHT_MAX`),
plan quota `16 KiB` (`D2_PLAN_MAX`). Pool block headers/alignment are counted
in pool `used_bytes`/`peak_bytes`; quota `used_bytes` counts requested payload
bytes. The pool is caller-owned, non-global, single-threaded per owner context.

### 2.2 PR-1 registry/snapshot limits (`strategy_limits.h`)

| Limit | Value | Behavior |
| --- | --- | --- |
| Serialized snapshot wire | `2 MiB` (`FIRC_STRATEGY_SERIALIZED_MAX_BYTES`) | Child read cap is `2 MiB + 1` byte; over-limit is structured `SET_LIMIT`. |
| Entries | `103` total (`71` D1 + up to `32` D2) | `SET_LIMIT`; snapshot wire header is `56` bytes, magic `"FIRCSN01"`, ABI version 1. |
| D2 documents | `32` (`FIRC_STRATEGY_MAX_D2_DOCUMENTS`) | `SET_LIMIT`. |
| Resident per D2 strategy | `64 KiB` | Structured `DOC_LIMIT` (`FIRC_STRATEGY_ERROR_DOC_LIMIT`). |
| Resident D2 set/snapshot part | `512 KiB` (`FIRC_D2_SET_RESIDENT_MAX_BYTES`) | Structured `SET_LIMIT`; `d2_resident_bytes` (includes the unified `2048`-byte container accounting). |
| Full decoded snapshot resident | **not capped at 512 KiB** | Checked against the PR-1 `reserve.resident_bytes` estimate (and optional non-zero grant); may exceed 512 KiB within a valid 32-D2 set/reservation (`04eed35`, `d2_set512.snap` has 524,288 D2 bytes and 551,280 full resident bytes per fixtures README). |
| Decode workspace | `0` (`FIRC_STRATEGY_DECODE_WORKSPACE_MAX_BYTES`) | Preflight validates without allocation; decode allocates returned objects only. |
| Strategy ID | `67` chars: `d2:` + 64 lowercase hex (D1 `d1:`) | Manual D2 validation requires exact syntax, source D2, engine D2, `valid == true`, IR present, derivable requirements. |
| IR wire | `"FIRCIR01"`, 92-byte header, ABI 1, schema 1, LE; max `64 KiB + 256` bytes | Decoded/validated by PR-1; `d2_req_from_ir` / `firc_d2_requirements_derive` uses PR-1 accessors only. |
| Schema bounds | 32 profiles, 16 stages, 16 positions, 64 port ranges, 64 assets, 60,000 asset bytes, 10,000 ms max delay, repeats 1..16 | Enforced by PR-1; flow planner further restricts to the PR-4 shapes above. |

Registry accounting note (G3): `d2_registry` embeds the decoded
`firc_snapshot_t` directly and adds no heap lookup/order/requirement tables;
`d2_registry_view_at` is pointer-only. The small caller-owned `d2_registry_t`
control header and allocator metadata are **not** included in PR-1's
`reserve.resident_bytes`. Never claim `RSS <= reservation`.

### 2.3 Supervisor B-4 limits (`tunadmit.h`, `tunsnap.h`)

| Constant | Value | Meaning |
| --- | --- | --- |
| `FIRC_ADMIT_REGISTRY_BUDGET` | `4 MiB` | Sum of `resident_bytes` reservations of live + launched-not-confirmed-reaped child launches. |
| `FIRC_ADMIT_D2_SET_MAX` | `512 KiB` | Per-snapshot D2 set check in admission. |
| `FIRC_ADMIT_D2_STRATEGY_MAX` | `64 KiB` | Documented per-strategy limit; enforcement comes from PR-1 `DOC_LIMIT` mapping (`firc_admit_refusal_from_strategy_error`); the constant itself is not referenced by `tunadmit.c` logic. |
| `FIRC_ADMIT_TRANSPORT_MAX` | `2 MiB` | Temporary launch transport budget (separate from the 4 MiB resident ledger). |
| Workspace | `<= workspace_limit` | Caller passes `estimate.resident_bytes` as `workspace_limit` to `firc_admit_temp_enter`; separate from the resident ledger. |
| Cache generations | `2` (`FIRC_TUNSNAP_CACHE_MAX_GENERATIONS`) | Max live immutable snapshot handles; third generation refused before allocation. |
| Serialized cache | `4 MiB` (`FIRC_TUNSNAP_CACHE_MAX_BYTES`) | Sum of live handle bytes; per handle max `2 MiB` (`FIRC_TUNSNAP_MAX_BYTES`). |
| `FIRC_ADMIT_MAX_RECORDS` / `FIRC_ADMIT_MAX_TUNNELS` | `64` / `64` | Fixed launch record table (reaped tombstones reusable) and tunnel generation table. |
| `FIRC_ADMIT_MAX_WAITERS` | `8` | Fixed single-flight gate wait queue capacity. |
| `FIRC_ADMIT_GATE_WAIT_MAX_MS` | `60000` | Maximum `wait_ms` accepted by `gate_acquire`; longer is `FIRC_ERR_INVAL` / `GATE_ERROR`. |
| `FIRC_ADMIT_TUNNEL_ID_MAX` / `CODE_MAX` / `WHY_MAX` | `16` / `40` / `192` | Bounded IDs/diagnostics. |
| Child snapshot FD | `198` | `FIRC_TUNSNAP_CHILD_FD` / `FIRC_D2_SNAPSHOT_FD`. |

### 2.4 Frozen child startup/handoff contract (pending S5/S6)

Not present at `94592cd`: `main.c` has no `--desync2-*` options, `control.c`
still closes every fd > 2 via `ctl_close_inherited_fds()` before `run_desync()`
when `--control` is set, and `tunproto`/`tunsup` have no `bad_config` event or
launch-generation binding. The following contract is frozen for the S5/S6
integration branch and must be implemented and tested there before being marked
implemented here:

- **Child CLI flags** (internal supervisor-generated arguments):
  - `--desync2-id <d2:64-hex>` — manual D2 selection; excludes D1 mode,
    `--desync-mem`, `--desync-pin`, and non-`--desync` modes. Manual D2 never
    reads `.desync`/`.policy` and never invokes policy/learner/fallback.
  - `--desync2-snapshot-fd <n>` — inherited read-only snapshot FD number (the
    supervisor duplicates its FD view to child FD `198`; no path/filename).
  - `--desync2-reserve <bytes>` — granted reservation from the supervisor
    (`estimate.resident_bytes`); child checks `granted >= estimate.resident_bytes`
    and passes it to `d2_registry_load_fd` (a zero value is **not** a valid
    supervisor grant; see §4.7).
  - `--desync2-await-start` — enable the two-phase G8 option A handshake:
    after snapshot read/decode, registry validation, requirement/capability
    check and pool readiness (before TUN creation/`stack_run`), child emits a
    `d2_prepared` event and waits for the supervisor's `d2start\n` line before
    creating TUN and proceeding to the existing `ready` callback.
- **Events**:
  - `d2_prepared` — structured child event after decode/probe/pre-TUN
    preparation and before TUN creation; supervisor uses it as the end of
    overlap for G8 option A (stop/reap old, then send `d2start\n`; or abort
    new in overlap failure branch).
  - `d2start\n` — supervisor-to-child start line (stdin/control channel to be
    fixed in S5/S6) releasing the child from the prepared wait.
  - `bad_config` — structured child startup failure event with `kind` and
    `why` (before exit code 2, no TUN, no `ready`), covering `DOC_LIMIT`,
    `SET_LIMIT`, admission/`busy`/other startup failures without parsing
    human text.
- **G5/G6/G7 integration obligations**: load/exempt FD 198 before
  `ctl_close_inherited_fds()` or add an exempt-FD helper; always close the
  snapshot FD on all parse/read/decode/boot outcomes; `posix_spawn` dup2 to
  child FD 198 (handle source fd == 198 by duplicating to a different
  temporary first or ensuring source != 198, so `FD_CLOEXEC` is cleared on the
  child target), parent closes only its transient FD after successful spawn;
  bind `ready`/`d2_prepared`/`bad_config` to launch uid/generation/pid so a
  stale old-generation event cannot confirm a new launch; emit/handle the
  event through `tunproto`/`tunsup` and map PR-1 structured errors without
  string-parsing logic. These items remain **pending** until merged.

## 3. G10 frozen flow semantics as implemented at 94592cd

Files: `src/tunvless/src/desync2/d2flight.[ch]`, `d2engine.[ch]`, `d2pool.[ch]`,
`d2registry.[ch]`, `d2io.[ch]`, and tests `src/tunvless/tests/d2_flightmatch.c`,
`d2_enginematch.c`, `d2poolmatch.c`, `d2_registrymatch.c`.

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
  immediately (no admission timer and no bytes to return; manual-adapter
  mapping is pending S5).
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
    flight_len`, raw TLS anchors, split delay/parts); if `split` resolves
    zero cuts too the whole plan is `D2_PLAN_NOT_APPLICABLE`;
  - `[tlsrec, split]` where `tlsrec` has cuts and `split` resolves to zero
    cuts → `split` is ignored (no extra split stage, no split delay, no
    `D2_PLAN_FLAG_SPLIT`); the `tlsrec` plan still applies.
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
  trailing bytes `de ad be` preserved at the end of the second payload.
  **Header comment to fix:** `d2flight.h` item 2 currently says trailing bytes
  in the completing record are suffix bytes sent unchanged; implementation and
  `d2flight.h` item 4 keep them in the consumed/rewritten flight. See §7.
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
  shared-vector provenance remains (§3.5).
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
  then computes `next_ms`: `0` = wait for socket writability (EPOLLOUT);
  `> 0` = timer (collection remaining, plan retry/deadline remaining, delay
  remaining); `-2` = nothing will wait (open/terminal/relay). In
  `READY_TO_COMMIT`, calling `due` therefore commits and performs up to one
  send quantum. Test `test_quantum_and_delays` asserts 32 KiB quantum
  boundaries, exact 25 ms delay deadlines (100→125→150), no reset at the same
  timestamp, byte-exact output, and pool release.
- **Clean vs abort error classification:** after commit, a send/`shutdown`
  error with errno in `{ECONNRESET, EPIPE, ETIMEDOUT, ECONNABORTED, ENOTCONN,
  EHOSTUNREACH, ENETUNREACH, ENETDOWN, EHOSTDOWN, ECONNREFUSED}` becomes
  `D2_RESULT_TRANSPORT_FAILURE`; other send/`shutdown`/state errors become
  `D2_RESULT_LOCAL_ABORT` (except `d2_attempt_finish` after `APPLIED`, which
  returns `D2_ERR_IO` on shutdown failure without changing `APPLIED`). Any
  post-commit error performs abortive close: if `io->setsockopt` is non-NULL,
  set `SO_LINGER {1, 0}` then `io->close(fd)`; **custom `d2_io_ops_t` providers
  must supply `setsockopt` to obtain RST semantics** (open only requires
  `send` and `close`; `setsockopt` NULL is tolerated but skips linger). After
  abort, the fd is set to `-1`, plan/data quotas are released, no suffix or
  original bytes are resent, and the result is terminal. The engine never
  converts post-commit failure into clean/passthrough and never opens a second
  connection.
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
  global state or locks (owner-serialized context). `d2_lease_ledger_t`
  primitives enforce 512 KiB / 8 leases and 8 fds with exact-once tokens for
  PR-5; they are not wired to raw I/O yet.
- **IPv6/raw at `94592cd`:** `d2_attempt_cfg.ipv6` is stored in the attempt
  but not otherwise used by flow execution; flow behaviour is identical for
  IPv4/IPv6. A raw-requirement strategy on any flow, including IPv6, is
  rejected by the flow planner and becomes clean `LOCAL_ERROR_CLEAN` (not
  `NOT_APPLICABLE`); no raw socket/fallback is attempted. PR-5 must reconcile
  this with the design/plan expectation that a raw strategy on an IPv6 flow is
  `not_applicable` passthrough during execution (see §4.7 and §7).
- **`d2_io_ops_t`** currently exposes `read`, `close`, `send`, `recv`,
  `shutdown`, `setsockopt`, `getsockopt`; `d2_io_sys` wraps the libc calls.
  Raw `sendto`/`socket`/repair options are pending PR-5.

### 3.5 PR-4-local frozen assumptions requiring shared-vector provenance in S9/PR-5

The following behaviours are fixed by PR-4 code and PR-4 unit tests, but are
not yet recorded as shared golden vectors with independent provenance:

1. **G10 flow vectors** — the handcrafted `HELLO_WWW`, multi-record/mixed-minor
   records, tail payload case, long-hello framing (>16 KiB), HTTP methods and
   CRLFCRLF cases in `d2_flightmatch.c`/`d2_enginematch.c`. They are original
   PR-4 test data, not yet a shared vector manifest with SHA-256/provenance.
2. **`tlsrec` trailing payload bytes** — trailing bytes in the completing TLS
   record are consumed into the flight and preserved in the last rewritten
   record (implementation + `test_plan_tlsrec` tail case); `d2flight.h` item 2
   contradicts this and must be corrected in a code-doc follow-up (docs-only
   PR-4 leaves code untouched).
3. **Zero-cut rules** — split-only zero cuts → `NOT_APPLICABLE`; zero-cut
   `tlsrec` alone → `NOT_APPLICABLE`; zero-cut `tlsrec` in `[tlsrec, split]`
   is a no-op rewrite so `split` alone applies on the original raw flight
   (`SPLIT` only), and zero cuts in both stages → `NOT_APPLICABLE`; zero-cut
   `split` after non-zero-cut `tlsrec` → split ignored, `tlsrec` applies with
   no split delay/flag. These need shared vector confirmation.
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
   is the irreversible boundary; custom I/O ops need `setsockopt` for RST;
   `due` performs a step quantum; post-commit shutdown failure is
   abort/transport failure, not `APPLIED`.
9. **Raw/IPv6 flow handling** — raw requirements are rejected as
   `D2_PLAN_UNSUPPORTED` → clean `LOCAL_ERROR_CLEAN`; `ipv6` flag unused; PR-5
   must provide raw vectors and final IPv6 semantics.
10. **Collection timeout 250 ms / admission 1000 ms / retry 50 ms** — frozen
    in `d2.h` and tests; plan G10 proposed these values; final shared vector
    provenance is pending S9/PR-5.

## 4. B-4 pure supervisor semantics at 94592cd and frozen integration contract

### 4.1 Immutable snapshot handles and cache (`tunsnap.[ch]`, `strategy_snapshot_host.[ch]`)

**Implemented at 94592cd:**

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
  `firc_admit_t` retaining refs.
- `firc_tunsnap_cache_acquire_host()` takes the exact serialized PR-1 bytes
  retained by `firc_strategy_snapshot_host` (no re-encode/repack; only SHA-256
  key computed). `snapshot_host.c` now keeps the encode buffer after decode
  (`firc_strategy_snapshot_host_bytes()`), so bytes are exact catalog encode.
  **Static compatibility ordering:** the host publishes
  `firc_strategy_snapshot_apply_static_compat(decode(bytes))`; wire bytes carry
  catalog compatibility fields, and a consumer decoding retained bytes must
  apply the same static-compat overlay before trusting `compatible`. The test
  `handle_from_host_matches_published_static_compat_snapshot` decodes bytes and
  verifies decode+overlay equals the published host snapshot (D2 remains
  statically unavailable in `compat.c` at `94592cd` with
  `FIRC_STRATEGY_D2_UNAVAILABLE_REASON`, while raw wire bytes show D2
  compatible/empty reason). PR-2/PR-3 static compatibility wiring to the shared
  requirements helper remains pending.
- **Stale handle pointer caveat:** handles are embedded in the cache's slot
  array, so a pointer remains a valid address while the cache lives, but after
  a release and later acquire it may refer to a new generation in the same
  slot. Always carry and pass the generation obtained from acquire/retain;
  never dereference a handle after `firc_tunsnap_cache_free()`; the returned
  `last_good` handle from `firc_admit_last_good_get()` is borrowed while the
  controller holds its ref.

### 4.2 FD export (`tunsnap.c`)

**Implemented at 94592cd:**

- `firc_tunsnap_export_fd()`/`_sys()` creates a fresh read-only FD view at
  offset 0 for each call (independent offsets; handles never share a file
  offset and bytes are never modified):
  - **Primary memfd:** `memfd_create("firc-d2-snapshot",
    MFD_CLOEXEC|MFD_ALLOW_SEALING)`, verify/set `FD_CLOEXEC`, write all bytes
    (`EINTR` retried, short writes looped, zero/overlong write error), apply
    all seals `F_SEAL_SHRINK|F_SEAL_GROW|F_SEAL_WRITE|F_SEAL_SEAL`, `lseek(0)`,
    return FD.
  - **Fallback** (on any `memfd_create` failure, saving `memfd_errno` in the
    result): `fallback_dir` used if non-NULL/non-empty, otherwise default
    `"/tmp"`; temp template `"%s/firc-d2-snap-XXXXXX"` via `mkstemp` (0600),
    `FD_CLOEXEC`, `fchmod 0600`, write all bytes, `fchmod 0400`,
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
- **Default directory note:** fallback defaults to `"/tmp"` when
  `fallback_dir` is NULL/empty; integration should pass a private runtime
  directory (see §4.7). Fallback is attempted on any memfd error (including
  `ENOSYS`, `EPERM`, or FD exhaustion) when possible.

### 4.3 Admission ledger and reservation lifecycle (`tunadmit.[ch]`)

**Implemented at 94592cd** (pure module; no processes/sockets/TUN/timers; one
short internal `pthread_mutex_t` per operation, no callbacks/blocking waits/I/O):

- One `firc_admit_t` per supervisor process over one `firc_tunsnap_cache_t`
  (cache must outlive controller). Budget `4 MiB` covers sum of reservations of
  all non-reaped records; each reservation equals
  `estimate.resident_bytes` (full registry estimate from PR-1); D2 part limited
  to `512 KiB`. The pure ledger has no legacy D1 special case: every
  `launch_acquire` requires an active handle and estimate; integration must
  keep legacy D1/no-snapshot launches outside this D2 admission path (they
  acquire no reservation).
- `firc_admit_launch_acquire()` validates: valid tunnel id (<16 chars), role
  in {OLD,NEW,ROLLBACK}, active handle, estimate shape (`serialized_bytes > 0`,
  `resident_bytes > 0`, `d2_resident_bytes <= resident_bytes`, `serialized <=
  2 MiB`, `d2 <= 512 KiB`), exact handle length match
  (`serialized_bytes == firc_tunsnap_handle_len(handle)`), uid/record/tunnel
  capacity (64 records incl. reusable REAPED tombstones; 64 tunnel entries),
  optional gate ticket binding (if non-zero must be current gate owner and not
  already bound to another active record), restart placement (fresh or overlap
  `others + old + new <= 4 MiB`), retains one cache ref, records a `RESERVED`
  launch with uid (monotonic), per-tunnel generation (monotonic), role,
  estimate, reservation bytes, `pid=0`, handle ref, gate ownership. No state is
  changed on refusal.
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
    no temp, no waiters, no launch/last-good handle refs.
- Ledger snapshot exposes budget/total/free/peak/counters, active/reserved/ready
  record counts, gate/temp state and peaks, last-good ref count. Record readout
  exposes uid, generation, tunnel id, role, reservation bytes, estimate counts,
  pid, state, handle/generation, gate ownership. Refusal/result structs carry
  structured kind/code/why and ledger/record/plan fields (`old_uid`, `new_uid`,
  generation, others/old/new/needed/budget/total/free bytes). `check_grant`
  validates conservative estimate shape and `granted >= resident_bytes`; returns
  `DOC_LIMIT/estimate_invalid` for zero serialized/zero resident/`d2>resident`,
  `SET_LIMIT/serialized_limit` for `serialized > 2 MiB`,
  `SET_LIMIT/d2_set_limit` for `d2 > 512 KiB`, and
  `SET_LIMIT/grant_insufficient` for `granted < resident_bytes` (including
  `granted == 0`). `firc_admit_refusal_from_strategy_error()` maps PR-1
  `DOC_LIMIT` → `DOC_LIMIT/strategy_doc_limit`, `SET_LIMIT` →
  `SET_LIMIT/strategy_set_limit`, otherwise `ADMISSION/strategy_error` without
  parsing text.

### 4.4 Single-flight gate, temporary budget, and restart pre-check

**Implemented at 94592cd:**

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
    `spawn_failed`, or `confirm_reap` (not held for post-ready child
    lifetime).
- **Temporary budget:** `temp_enter(gate_ticket, transport_bytes,
  workspace_bytes, workspace_limit)` requires current gate owner ticket;
  refuses if a temp set is already active (`temp_busy`), if `transport_bytes >
  2 MiB` (`temp_transport_limit`), if `workspace_bytes > workspace_limit`
  (`temp_workspace_limit`), or on `transport+workspace` size overflow.
  Otherwise books one active set (separate from `total_reserved_bytes`, tracked
  with peaks). `temp_leave` only matching owner; double/foreign leave rejected.
  Gate release/spawn failure/ready/reap clears owned temp. Caller passes
  `estimate.resident_bytes` as `workspace_limit`.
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
    (refusal includes others/old/new/needed/budget/ledger and reason).
  - `launch_acquire()` atomically re-checks fresh/overlap placement
    (`restart_old_uid != 0` requires the old live record of same tunnel and
    `needed = others+old+new <= 4 MiB`; refuses `SET_LIMIT/budget`).
    `STOP_REAP_FIRST` execution (stop old, confirm reap, release reservation,
    then acquire replacement with a fresh separate reservation) is caller
    sequencing; `launch_acquire` does not stop/kill processes.

### 4.5 G8 option A semantics (chosen; integration pending S5/S6)

- **Chosen model (A):** split launch milestones into
  `prepared` (snapshot read/decode/registry/probe/pool before TUN) and `ready`
  (TUN/address/routes/service up). Overlap is defined through the prepared
  phase: a new launch may coexist with the old process while old serves and
  new reads/decodes/validates/probes/reserves (separate reservations). Before
  new creates TUN (`stack_run`/`tun_open`), supervisor stops/reaps old and
  confirms its reservation release; then sends the frozen start handshake
  (`d2start\n`) / permits TUN creation. `ready` still means full TUN-ready.
- **Failure handling under A:** failure before `d2_prepared` in the overlap
  branch kills/reaps only new, releases only new reservation/handle/gate/temp;
  old stays alive with its existing reservation and applied state, no restart,
  no second old reservation. A TUN/ready failure **after old stop** uses the
  stop/reap-first recovery path: new is reaped/released and old is reacquired
  from immutable last-good with a fresh separate reservation (space guaranteed
  by `others+max(old,new) <= 4 MiB` pre-check). After new `ready`, its handle
  becomes last-good; old handle ref is released when refcount hits 0 and old
  PID is confirmed reaped. A later failure after ready is an ordinary restart
  from new last-good, not catalog rollback.
- **Binding/verification pending:** `tunadmit` enforces uid/generation/pid on
  ready/reap/terminate APIs and pure tests cover stale/foreign pid/uid/generation
  rejection; actual supervisor launch-generation event binding and the
  `d2_prepared`/`d2start` handshake are pending S5/S6 integration. `tunadmit`
  supports both styles explicitly; it does not itself stop processes or create
  TUN.

### 4.6 Structured refusal kinds and codes (`tunadmit.[ch]`)

- Refusal kinds: `FIRC_ADMIT_REFUSE_{NONE,DOC_LIMIT,SET_LIMIT,ADMISSION,BUSY}`
  with strings `"none"`, `"DOC_LIMIT"`, `"SET_LIMIT"`, `"admission"`, `"busy"`;
  result error codes include `FIRC_OK`, `FIRC_ERR_INVAL`, `FIRC_ERR_NOENT`,
  `FIRC_ERR_STATE`, `FIRC_ERR_LIMIT`, `FIRC_ERR_AGAIN`, `FIRC_ERR_TIMEOUT`.
  Stable refusal codes emitted include `estimate_invalid`, `serialized_limit`,
  `d2_set_limit`, `grant_insufficient`, `budget`, `ledger_full`,
  `tunnel_table_full`, `old_not_found`, `invalid_argument`, `invalid_reservation`,
  `invalid_pid`, `estimate_mismatch`, `gate_not_owned`, `gate_already_bound`,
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
  by this module.

### 4.7 Known non-blocking notes from independent audits (to close in S5/S6/PR-5)

1. **Caller-supplied estimate trust:** `launch_acquire`/`check_grant` trust the
   caller's `firc_snapshot_reserve_t` except shape checks, `serialized <= 2 MiB`,
   `d2 <= 512 KiB`, and `serialized == handle_len`; they do not recompute
   `firc_strategy_snapshot_estimate()` over the handle bytes. Integration must
   compute the estimate once from the exact handle bytes and pass it; consider
   adding a defensive recompute/guard in a later change. The test suite feeds
   synthetic `est()` values (length 8 fixture strings) and does not exercise
   real snapshot estimates in `test_tunadmit`.
2. **Gate binding is optional by API:** `launch_acquire` treats
   `gate_ticket == 0` as "no gate bound"; only a non-zero ticket is verified
   against the current owner and checked for duplicate binding. Integration
   must always acquire a gate ticket and pass it for D2 launches (single-flight
   requirement); the pure module currently allows unbound launches for any
   caller. `firc_admit_result_t.owns_gate` reflects this.
3. **`granted == 0` documentation mismatch:** `tunadmit.h` says `granted == 0
   -> DOC_LIMIT/estimate_invalid`, but `firc_admit_check_grant()` actually
   returns `FIRC_ERR_LIMIT` / `SET_LIMIT` / `"grant_insufficient"` when
   `granted < estimate.resident_bytes` (verified by
   `grant_checks_estimate_validation_and_strategy_error_mapping`);
   `d2registry.h` separately defines `granted_reserve == 0` as "no supervisor
   reservation supplied" and accepts it (no grant check when zero). Fix the
   `tunadmit.h` comment or enforce non-zero at the integration boundary; child
   `--desync2-reserve` must pass the nonzero supervisor grant.
4. **Unused/reserved fields/constants:** `d2_attempt_cfg.ipv6` and
   `d2_attempt_t.ipv6`/`data_started`/`first_ms` are stored without later reads
   in flow logic (`ipv6` awaits PR-5 semantics); `D2_QUANTUM_FRAMES` and
   `FIRC_ADMIT_D2_STRATEGY_MAX` are defined/tested/reserved but not exercised
   in PR-4 flow/supervisor logic (raw PR-5 / mapped via PR-1 `DOC_LIMIT`
   respectively). No behaviour depends on them at `94592cd`; clean up or wire
   in integration.
5. **Fallback directory default:** FD export defaults `fallback_dir` to
   `"/tmp"` when NULL/empty. The fallback uses `mkstemp`/0600→0400/unlink/
   `O_NOFOLLOW`/identity checks, but integration should pass a private runtime
   directory rather than relying on world-writable `/tmp`; also note fallback
   is attempted for any memfd failure, including resource-exhaustion errnos.
6. **Stale handle pointer caveat:** handles are embedded in cache slots; after
   release/reuse a stale pointer refers to the slot but is rejected only via
   the `expected_generation` check. Callers must retain and pass the generation
   from acquire/retain, must not use handles after `cache_free`, and
   `last_good_get` is borrowed only while the controller holds its ref.
7. **S2–S4 audit — raw strategy on IPv6 flow vs plan:** at `94592cd` the flow
   planner rejects any raw-requirement IR with `D2_PLAN_UNSUPPORTED`, which the
   engine turns into clean `LOCAL_ERROR_CLEAN` for IPv4 and IPv6 alike;
   `cfg.ipv6` is unused. `PR-4-5_IMPLEMENTATION_PLAN.md` §3.3/§4.5 expected an
   IPv6 flow selecting a raw profile to be `not_applicable` passthrough during
   execution (and raw-required manual strategies to fail at startup before
   `ready` when caps are missing). PR-5 must implement startup capability probe
   refusal and the IPv6-flow `not_applicable` rule with tests; do not claim raw
   IPv6 support.
8. **Missing SNI wording vs implementation (S2–S4 audit):** plan §4.1 listed
   "missing SNI => not_applicable"; implementation completes a ClientHello
   without SNI and resolves numeric/`extlen` cuts, with SNI anchors unresolved
   (zero-cut fallback). `d2flight.h`/tests document the implemented behaviour;
   shared vectors must pin it.
9. **Header/doc contradictions to fix in code follow-up (not edited by this
   docs-only change):** `d2flight.h` item 2 trailing-byte/suffix contradiction
   (§3.3); `tunadmit.h` `granted == 0` doc mismatch (§4.7.3);
   `strategy_compat.h` comment "until PR-4 enables the engine" is stale while
   `compat.c` still marks all D2 statically unavailable (PR-2/PR-3 wiring
   pending). `d2flight.h` item 4/tail tests are consistent with implementation.
10. **No integration tests yet for real processes/TUN/netns:** `tunadmit` tests
    use fake lifecycle calls and 8-byte synthetic snapshot strings; no real
    `fake_child.c`, no `posix_spawn` FD-198 handoff, no control event parsing,
    no netns/e2e tests, no CI additions at `94592cd`.

## 5. G1–G12 disposition at 94592cd

| Gate | Disposition | Evidence at `94592cd` |
| --- | --- | --- |
| **G1** JSON-free decoder/D1 provider/no cJSON in tunvless | **Resolved in S0** | `d58a94e`: `strategy_error.c` moved out of `json_strict.c`; `d1_provider.c` + generated table; `snapshot.c`/`snapshot_encode.c` split; backend-c `STRATEGY_CORE_SRCS` split; tunvless `PR1_JSONFREE_SRC`/`D2_D1_GEN_SRC`; existing full PR-1 backend unit tests remain in backend-c build; `d2_registrymatch` links JSON-free subset. No explicit `nm`/CI symbol gate yet (pending S9/N10). |
| **G2** Requirements derivation | **Helper done; static-compat wiring pending** | `d58a94e` + `04eed35`: `strategy_requirements.[ch]`, `test_strategy_requirements.c` (3 TESTs covering flow-only/raw/unsupported/NULL/schema), used by `d2registry` views/validation and `d2flight` plan gate. `src/strategies/compat.c` still only engine-available (D2 unavailable); PR-2/PR-3/PR-6 must consume requirements for static compatibility. |
| **G3** Registry estimate/accounting | **Done with documented control-header caveat** | `d2registry.[ch]`: decoded `firc_snapshot_t` used in place, views pointer-only, no extra heap; `d2_registry_load_bytes/fd` check `actual <= reserve` and D2 set ≤512 KiB; `04eed35` removed full-snapshot 512 KiB cap; `d2_registrymatch` tests accounting equality/pointer identity/set512 full resident >512 KiB; pointer/control header outside reservation documented (never claim RSS≤reserve). |
| **G4** Reservation argv/channel | **Child/admit grant checks done; CLI pending S5** | `d2_registry_load_fd*`/`load_bytes` accept `granted_reserve` (nonzero must be ≥ estimate; zero = no reservation supplied); `firc_admit_check_grant` checks `granted >= resident` (0 → `grant_insufficient` per §4.7); `d2_registrymatch` tests short/exact/larger grants; `--desync2-reserve` parsing not implemented yet. |
| **G5** Snapshot FD exempt from inherited-FD close | **Pending S5/S6 integration** | `FIRC_D2_SNAPSHOT_FD 198` defined (`d2.h`); `d2registry_load_fd` always closes fd on every outcome; `main.c`/`control.c` unchanged: `ctl_close_inherited_fds()` still closes every fd > 2 before `run_desync()` when `--control` is set. Must load before close or add exempt helper. |
| **G6** FD 198 guard / posix_spawn FD action | **Pending S5/S6 integration** | `FIRC_TUNSNAP_CHILD_FD 198` / `FIRC_D2_SNAPSHOT_FD 198` agreed; `tunadmit` has no spawn hook; `tunsup.c` unchanged. Must dup2 to 198 in child, handle source==198 edge, parent closes transient FD after successful spawn. |
| **G7** Structured `bad_config`/why and startup handshake | **Protocol frozen; pending S5/S6 integration** | Pure `tunadmit` maps PR-1 DOC/SET/OTHER to structured refusals; frozen CLI/events documented in §2.4 (`--desync2-id`, `--desync2-snapshot-fd`, `--desync2-reserve`, `--desync2-await-start`, `d2_prepared`, `d2start\n`, `bad_config` kind/why). No `tunvless` control emitter, `tunproto` parser, or `tunsup` launch generation/why wiring exists yet. |
| **G8** Overlap/TUN semantics | **A chosen; pure support done; integration pending** | Option A documented in `tunadmit.h` and §4.5; `tunadmit` implements pure overlap/stop-reap-first/refusal and stale-pid/uid/generation rejection, tested with fake process lifecycle; no real TUN/process handoff, `d2_prepared`/`d2start`, or `tunsup` integration yet. |
| **G9** Immutable snapshot bytes/handle | **Done in S6 core** | `94592cd`: `tunsnap.[ch]` content-keyed handles/refcounts/2-gen/4 MiB cache/FD export; `snapshot_host` retains exact serialized bytes; `test_tunsnap` (6 TESTs) and `test_tunadmit` (14 TESTs) cover cache/FD faults/lifecycle; supervisor wiring pending. |
| **G10** Flow/plan semantics frozen vectors | **Local freeze done; shared provenance pending S9/PR-5** | `d2.h`, `d2flight.[ch]`, `d2engine.[ch]` and tests `d2_flightmatch`/`d2_enginematch` freeze implemented semantics; assumptions listed §3.5; shared vector files/provenance, header comment fixes, and final raw/IPv6/`tlsrec`/seqovl/nodrop contract pending S9/PR-5. |
| **G11** Snapshot fixtures | **Done** | `tools/gen_snapshot_fixture.c`, backend-c `make fixtures`, `src/tunvless/tests/fixtures/{README.md,manifest.txt,d2_flow.snap,d2_raw.snap,d2_set512.snap}`; SHA-256s verified against `manifest.txt`/README; `d2_registrymatch` verifies manifest SHA-256/limits/entries; fixtures consumed as binary files only. |
| **G12** Portability/probes/cross gates | **Pending PR-5/S9 (flow code portable but gates not wired)** | Flow code uses fixed-width ints, no floating point/NEON/SSE/alloca/VLA/large stack arrays in D2 modules, no threads/atomics in `desync2` (single-threaded owner), `d2_io_ops` injectable clock; `D2_RAW_*`/quantum frames reserved for PR-5; no `d2caps`/raw probe, no cross/QEMU additions, sanitizer/stack/alloc CI gates, or device RSS measurements at `94592cd`. |

## 6. Known limitations and out-of-scope at 94592cd

- Flow-only PR-4 deliberately does **not** guarantee wire TCP segment boundaries
  or packet-level split timing; it guarantees byte-stream integrity and TLS
  record framing for `tlsrec` through the kernel socket. Raw operations
  (`fake`, `multisplit`, `multidisorder`, `seqovl`, `nodrop`, raw repair,
  `tcp_md5`, raw delays/repeats/frames) are not available; they are rejected
  cleanly by the flow planner.
- No `d2dial`, `d2boot`, `d2caps`, `d2raw`, manual dialer adapter, CLI options,
  control `bad_config`, netns/QEMU/e2e scripts, or `fake_child` at `94592cd`.
  No `SEND_REDIAL`/second connection behavior; engine never opens sockets.
- No production Auto D2/policy/`pol_candidate_desc` integration (PR-6). The
  `d2_registry` view/iteration and requirements helper are the intended seams;
  policy and learner are untouched.
- No supervisor wiring in `tunsup.c`/`tunrun.c`/`tunproto.c`/`tunrun` ledger
  integration; B-4 exists only as pure modules and tests. Real overlap,
  FD-198 handoff, launch generation/ready binding, rollback, and multi-tunnel
  e2e remain pending.
- No probe/capability checks, no raw leases/fds wired, no IPv6-specific raw
  passthrough semantics, no shared golden vector provenance, no CI job updates
  (netns, cross, sanitizer, stack/alloc checks), no RSS/HWM/perf results.
- `compat.c` continues to mark all Desync2 strategies statically unavailable
  (PR-2/PR-3 wiring pending); D1 and existing `fircd` behavior are not changed
  by PR-4 commits.
- No test run is claimed by this document; test references are source-level
  assertions at `94592cd`.

## 7. Existing documentation/header inaccuracies found during this record

These are not edited by this docs-only PR-4 record (they would modify code or
existing plan files) and should be corrected in the integration/code follow-up:

1. `src/tunvless/src/desync2/d2flight.h` item 2 says "any trailing bytes in
   that record and any later accepted bytes are suffix bytes sent unchanged
   after the flight, never transformed". Implementation sets `consumed =
   record_end` and tlsrec rewrites all `payload_len` bytes, keeping trailing
   bytes of the completing record inside the last new TLS record; item 4 and
   the `test_plan_tlsrec` tail case confirm the bytes-preserving semantics.
   Correct item 2 (trailing bytes after `hs_len` in the completing record are
   included in the consumed flight and preserved in the rewrite; only bytes
   after `record_end` are suffix).
2. `src/backend-c/include/firc/tunadmit.h` `firc_admit_check_grant` comment
   says `granted == 0 -> DOC_LIMIT/estimate_invalid`, but implementation returns
   `FIRC_ERR_LIMIT` / `SET_LIMIT` / code `grant_insufficient` for any granted
   `< resident_bytes`, including 0 (asserted by
   `test_tunadmit.c:grant_checks_estimate_validation_and_strategy_error_mapping`).
   Align the comment or enforce the intended non-zero contract at integration.
3. `PR-4-5_IMPLEMENTATION_PLAN.md` §4.1 says missing SNI in TLS ClientHello is
   `not_applicable`; implemented PR-4 completes the ClientHello with unresolved
   SNI anchors (numeric/`extlen` cuts can still apply). Align plan/shared
   vectors with the implemented behaviour.
4. `PR-4-5_IMPLEMENTATION_PLAN.md` §3.3/§4.5 says a raw-required strategy on an
   IPv6 flow is `not_applicable` passthrough during execution; at `94592cd`
   raw requirements are rejected pre-commit with `D2_PLAN_UNSUPPORTED` →
   clean `LOCAL_ERROR_CLEAN` on all families, and `ipv6` is unused. PR-5 must
   implement/verify the final IPv6 raw-flow rule and manual startup refusal.
5. `src/backend-c/include/firc/strategy_compat.h` comment still says "until
   PR-4 enables the engine", while `compat.c` at `94592cd` still returns D2
   unavailable; update when static compatibility is wired to requirements
   (PR-2/PR-3/PR-6) and do not claim D2 is statically available before then.
6. `tunadmit.h` lists `FIRC_ADMIT_D2_STRATEGY_MAX` and `d2.h` lists
   `D2_QUANTUM_FRAMES`; both are reserved/tested constants not used by PR-4
   logic (`DOC_LIMIT` enforcement comes from PR-1; frame quantum is PR-5).
   Either wire them in PR-5 or note reserved status.
