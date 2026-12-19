# Desync2 PR-6: unified Auto policy contract and design record

This document records the integrated PR-6 contract as implemented through
final production HEAD `940e01f9259044eef30495865d7b70ab804cc393`
(`fix(desync2): defer D2 pool arena free to runtime teardown`), one file
(`dsypolicy_rt.c`) on top of `f6ac34ae735c705acd272d4e65c0ef2481fc42d9`
(test-only glibc portability; production code identical to
`905aa58aa0ac84051ed3566c915b23edd506d021`).  The integration lineage is
`... d8d4046 (WP4) -> f07ea63 (audit fixes) -> 019a4da (docs cherry-pick of
4e06ac0) -> 699567a (stack due re-arm) -> 905aa58 (FIN/post bytes + test
hardening) -> f6ac34a (test-only glibc portability) -> 940e01f (D2 pool arena
free deferral)`.  The follow-up documentation commits on `desync2/pr-6-docs`
(stage 1 `11ba8b3` and this stage-2 refresh, both on top of `4e06ac0`) change
only `docs/desync2/PR-6-CONTRACT.md`, `PR-6-TEST-MATRIX.md`, and
`PR-6-PROVENANCE.md`; they change no production source, test, fixture,
Makefile, README, swagger, workflow, or plan file, and they ran no test,
harness, or CI job.  Reported test/verification counts are recorded in
`PR-6-TEST-MATRIX.md` as source-level/actual-VM/verifier-reported evidence,
not as reruns by this docs update.

Status vocabulary used below:

- **Implemented at 940e01f** — present in the tracked source/tests through
  final production HEAD `940e01f` (including `d8d4046` WP4 live D2,
  `f07ea63` audit fixes, `699567a` stack due re-arm, `905aa58` FIN/post-byte
  fixes, test-only `f6ac34a` portability changes, and `940e01f` D2 pool arena
  teardown deferral).
- **Non-production switch** — behavior reachable only when the `fircd`
  environment sets `FIRC_DESYNC_POLICY=1`; default Auto remains legacy Desync1
  and is unchanged.
- **PR-7 / unverified / gap** — genuinely remaining work or unmeasured items,
  explicitly labeled.

PR-6 commit chain (the provenance record with original pre-rebase SHAs is in
`PR-6-PROVENANCE.md`):

`dabb3fb -> 1c4e6a3 (WP1) -> d2ccc79 (WP2) -> 62482a1 (frontend prep) ->
5b56978 -> af2ef14 -> 33c53a3 -> 760585b -> 4269866 -> e864cd8 -> d26489b ->
8f801bd (T1) -> 4956c42 (B1) -> a554697 (test UAF fix) -> 0722762 (policy
state/sweep fix) -> d8d4046 (WP4 live D2) -> f07ea63 (audit fixes) ->
019a4da (docs cherry-pick) -> 699567a (stack due re-arm) -> 905aa58 (FIN/post
bytes + test hardening) -> f6ac34a (test-only glibc portability) -> 940e01f
(D2 pool arena teardown deferral)`

The commits `5b56978` through `d26489b` are the PR-5 docs finalization and
PR-4/5 CI portability/supervisor-test follow-ups that sit between frontend
prep and T1 on this branch; they are not PR-6 policy behavior.

Primary design inputs (read-only): `DESYNC2_POLICY_DESIGN.md` (§4–§11,
R-01/R-10/X-04), `DESYNC2_UI_API_DESIGN.md` (§0.7, §2.6–2.7, §3.3–3.5),
and `PR-6-7_IMPLEMENTATION_MAP.md` (§1–§4).

## 1. Scope and PR-6 boundary

**Implemented at 940e01f (behind `FIRC_DESYNC_POLICY=1` unless noted).**

PR-6 adds the unified Auto policy path for D1 and live D2 candidates while
keeping the legacy Desync1 Auto path as the default:

- pure policy/memory/lease/intro/row core (`dsypolicy.[ch]`, WP1 commit
  `1c4e6a3`);
- `.policy` v1 codec/streaming reader/canonical encoder/COW saver thread,
  shared TOMBSTONE constants/writer, and additive strict read-only `.desync`
  import (`dsypolicy_io.[ch]`, `dsymem.[ch]`, `policy_file.h`, `tunpolicy.[ch]`,
  WP2 commit `d2ccc79`);
- frontend contract prep for X-04 D2 rows, policy status and durable clear
  (`src/frontend/**`, commit `62482a1`);
- D1 policy adapter classification, generalized learner provider, policy
  runtime/control/rows/clear/epoch/fallback, D2 candidate views, and the
  non-production `--desync-policy` child mode (`dsyadapter_d1.[ch]`,
  `dsypolicy_rt.[ch]`, `dsydial.c`, `dsylearn.c`, `d2policy_adapter.[ch]`,
  `main.c`, `control.[ch]`, `ctlnodes.[ch]`, T1 commit `8f801bd`);
- backend policy-mode Auto launch through the existing B-4 D2 supervisor
  transaction machinery, `policy`/`policy_op` event parsing, X-04 mixed D1/D2
  rows and API serialization, optional policy status fields, deferred
  sequenced durable clear and stopped tombstone, policy file/tmp removal
  cleanup, README and swagger updates (B1 commit `4956c42`; test UAF fix
  `a554697`; promoted policy-state and deferred orphan sweep fix `0722762`);
- WP4 live D2 execution inside policy Auto (`dsydial.c` WP4 state machine,
  `dsypolicy_rt.c` per-process 1 MiB D2 pool + shared raw lease/fd ledger,
  `d2policy_adapter.[ch]` CAN_PLAY flags and live wiring, commit `d8d4046`);
- independent-audit fixes (`f07ea63`): streaming `.policy` load directly into
  the policy core (`pol_io_read_stream_file`/`POL_IO_READ_SINK`), policy
  signal/main teardown ownership and concurrent-shutdown wait, clear
  retry after saver snapshot cap pressure, wall-clock cooldown/verdict
  timestamps, removal of the deferred-redial window, and deferred client FIN
  preservation through passthrough/continuation paths (see §3.2, §3.5, §5.2,
  §6.2, §7.3);
- WP4 re-audit fixes: `699567a` re-arms the stack's due watch after a dialer
  redial (`stack.c conn_redial`: `c->no_due = 0; c->fm_wait =
  g_dl->ops->due ? 2 : 0` after successful `conn_submit`, with `tunnelmatch`
  regression `t_due_redial_rearms_loop_watch`); `905aa58` defers client FIN
  behind held post bytes in non-`PH_D2` `dsy_finish`, flushes held post bytes
  before checking `fin_want` in `PH_PASS`/`PH_PLAYED`/`PH_RELAY`/`PH_SEAL`,
  closes the D1 continuation half-close-with-buffered-post-bytes defect, and
  hardens WP4 tests (`fin-applied`/`fin-retry`/`fin-na-post`, injected
  `d2_io` close tracking via `fd_closed_via_tio`); `f6ac34a` is a test-only
  glibc `-Werror` portability fix (production code identical to `905aa58`;
  see §7.3, §7.4); `940e01f` defers the D2 pool backing-arena `free()` to
  `dsypolicy_rt_free` (shutdown still destroys `d2_pool` under `d2_mu` when
  `live_blocks == 0`, but no longer frees `d2_arena`, so a signal-owned stop
  that `_exit(0)`s after bounded `stack_stop` leaves the arena valid until
  process exit; normal teardown frees it once after `stack_run` joins; see
  §3.5, §7.2).

**Non-production switch `FIRC_DESYNC_POLICY=1`:**

- `firc_tunnel_policy_enabled()` (`tconfig.c`) reads `getenv("FIRC_DESYNC_POLICY")`
  on every call and is true only for the exact value `1`; unset or any other
  value keeps the legacy path.
- With the switch off (or unset), Auto launches are byte-for-byte the legacy
  path: supervisor argv `--desync --desync-mem <cache>/<id>.desync`, no
  `--desync-policy`, no snapshot FD/reservation/await-start, no B-4 resources,
  no `.policy` file or policy fields, old immediate `clear\n` behavior and old
  stopped `unlink(.desync)` clear.  Manual D1 pinned and manual D2 argv/clear
  are also unchanged.
- Policy-mode Auto is selected only for `desync: true`,
  `strategyMode: auto`, and the switch enabled (`policy_auto_cfg`).  If the
  switch is turned off before a launch, the D2 launch path refuses with
  `"policy-mode Auto is disabled"`; it does not silently spawn a legacy child.
- The switch is a `fircd` environment switch, not a `tunnels.yaml`/API/UI
  field.  Production default Auto remains legacy Desync1 until the mandatory
  PR-7 probe-only and device/RSS/HWM gates pass (§10).

## 2. Policy Auto launch, CLI, snapshot and handshake

### 2.1 Supervisor launch contract

Policy-mode Auto uses the same PR-4/5 B-4 D2 supervisor transaction path as
manual D2, with an empty strategy ID selecting policy Auto
(`policy_auto_strategy`).  `d2_build_argv` emits, in order:

1. binary, `--control`, `-d <dev>`, `-a <addr>`;
2. `-m <mark>` if `mark != 0`;
3. `--tcp-port <port>` if the tunnel has a TCP port, and `--tcp-pool <cidr>`
   when that port is non-zero and the pool prefix is non-zero;
4. `--desync`;
5. `--desync-mem <cache>/<id>.desync` then `--desync-policy
   <cache>/<id>.policy`;
6. `--desync2-snapshot-fd 198`, `--desync2-reserve <estimate.resident_bytes>`,
   `--desync2-await-start`;
7. `--desync-fallback-mark <mark>` if `fallback_mark != 0`.

There is no `--desync2-id`, `--desync2-pin`, `--desync-pin`, node list, or
strategy path argument.  `.desync` is the legacy read-only import candidate
(`firc_tunnel_desync_path`) and `.policy` is `<cache>/<id>.policy`
(`firc_tunnel_policy_path`, added in `tconfig.c`/`tunnels.h`).

B-4 behavior inherited unchanged from PR-4/5 (all inside the same
`firc_tunsup_t` ledger/cache owner):

- single 4 MiB registry-resident ledger, launch reservation from the PR-1
  estimate computed over exact retained snapshot handle bytes;
- single-flight gate and separate temporary transport budget;
- snapshot cache (content-key dedupe, refcounts, 2 generations, 4 MiB
  serialized, 2 MiB per handle) and FD export to child FD 198 with the
  source-FD==198 `FD_CLOEXEC` guard and dup2;
- overlap and stop-reap-first restart branches, refusal before stopping the
  old child, immutable last-good rollback, and `bad_config` mapping;
- policy-mode last-good is recorded with the empty strategy marker
  (`d2_lg_policy`): rollback relaunches policy Auto with an empty strategy and
  refuses rollback if the stored policy last-good has a non-empty strategy
  (and vice versa for manual D2);
- FD 198 read once/closed on every outcome by
  `d2policy_registry_load_fd` → `d2_registry_load_fd_ops`;
- the overlap child's startup `policy` event is held in `d2new` and copied to
  the slot on `d2_promote_secondary`, so promotion does not lose
  `/state` policy fields (`0722762`).

### 2.2 Child CLI `--desync-policy` and conflicts

`parse_args` in `src/tunvless/src/main.c`:

- `--desync-policy <path>`: required argument; duplicate or empty path is exit
  2; requires `--desync`; conflicts with `--desync2-id` and `--desync-pin`
  (exit 2); requires `--desync2-snapshot-fd` (exit 2).
- `--desync-mem <path>` is allowed with `--desync-policy` and names the
  read-only legacy `.desync` import path.
- `--desync2-snapshot-fd <n>`, optional `--desync2-reserve <bytes>`, and
  `--desync2-await-start` are accepted with `--desync-policy` (previously they
  required `--desync2-id`); `--desync2-await-start` still requires
  `--control` (exit 2).  Duplicate/invalid snapshot FD or reserve parsing is
  the unchanged PR-4 strict parser (FD decimal `> 2`, no sign/suffix; reserve
  decimal `size_t`, no sign/suffix/overflow).
- `--desync-policy` is internal/non-production; it does not alter usage of
  `--desync` without it, `--desync-pin`, or `--desync2-id`.

Reserve semantics in `d2policy_registry_load_fd`:

- reserve flag present with numeric `0` is a real zero-byte grant and is
  rejected as `SET_LIMIT` field `reserve` (`"granted reservation is zero"`);
- reserve `> D2_BOOT_RESERVE_MAX` (4 MiB) is rejected as `SET_LIMIT` field
  `reserve` (`"granted reservation exceeds the per-launch registry budget"`);
- an omitted reserve passes the explicit `D2_REGISTRY_GRANT_NONE` sentinel
  (self-check of estimate/limits only); supervisor launches always pass the
  real estimate;
- a negative/invalid FD is `OTHER`/`snapshot` `"snapshot fd is invalid"`; the
  FD is closed on every outcome (including reserve/FD rejection and any
  registry read/decode/estimate error).

### 2.3 Startup, structured errors and handshake order

`run_desync_policy()` (after the shared `main.c` control setup keeps the
snapshot FD via `ctl_close_inherited_fds_except` and closes other inherited
FDs):

1. `d2policy_registry_load_fd` loads the PR-1 snapshot from FD 198 through the
   same JSON-free `d2_registry` decoder (no manual ID validation).  Failure
   emits one `bad_config` with `d2_bad_kind(&err)` (`doc_limit`/`set_limit`/
   `other`), reason text, and exits 2 before TUN/ready.
2. `dsypolicy_rt_init` builds candidate views in frozen runtime order, opens
   the policy context, loads `.policy` via streaming
   `pol_io_read_stream_file` directly into the policy core (one header/entry/
   intro at a time; unknown IDs filtered inline with diagnostics; §3.2) or
   performs strict `.desync` import or starts empty, starts the single saver
   thread, and **waits for the initial forced save** before returning.  Any
   load/import/initial-save failure (including `POL_IO_READ_SINK`, initial
   `POLICY_IO_FAILED` or `POLICY_IO_DURABILITY_UNKNOWN`) emits `bad_config`
   kind `other` with the reason text, frees the registry and exits 2 before
   TUN/ready.  A corrupt `.policy` or corrupt import `.desync` never
   overwrites `.policy` and never falls back to import.
3. Emits `{"type":"policy","state":"active","path":"<policy path>",
   "durableGen":N,"lastSaveError":""}` (`dsypolicy_rt_emit_policy`).
4. If `--desync2-await-start`: emits `{"type":"d2_prepared"}` and blocks in
   `d2_boot_await_start(STDIN_FILENO)` for exact `d2start\n` from stdin.  EOF,
   read error, CRLF, bad/overlong line emits `bad_config` kind `other`
   (`"Desync2 start handshake aborted or refused before d2start"`), releases
   runtime/registry and exits 2 without TUN/ready.
5. Installs the policy stop-begin/stop hooks (`policy_stop_begin` via
   `g_stop_begin` before `stack_stop`, `policy_stop_hook` via `g_stop_hook`
   after `stack_stop`; `run_desync_policy` owns normal teardown and
   `desync_tunnel_run_policy` no longer performs an inner stop) and calls
   `desync_tunnel_run_policy` → `stack_run`: TUN setup, then the ready
   callback emits `{"type":"ready","dev":...,"tcpPort":...}`, emits recent
   memory rows (`desync_tunnel_snapshot` → `dsypolicy_rt_emit_recent`), and
   starts the stdin control/echo thread with policy hooks
   (`ctl_start_map_policy`: seq clear hook, epoch, fallback; no legacy bare
   `clear` hook).  Signal/main teardown ownership is single-owner (§3.5):
   if a signal begins the stop, the stop waiter runs final shutdown and
   `_exit(0)` while main does not free rt/registry and waits; if main is
   already tearing down, the waiter waits for main_done before `_exit(0)`.

Handshake order is therefore: policy event → `d2_prepared` → `d2start` → TUN →
`ready` → memory rows.  The supervisor sends `d2start\n` on `d2_prepared`
(or after old-child reap in the overlap branch), as in PR-4.

## 3. `.policy` lifecycle, codec, import, saver and tombstone

### 3.1 Format and limits

Wire v1 (`dsypolicy_io.h`, `policy_file.h`), all integers little-endian,
trailing CRC32 (IEEE reflected `0xEDB88320`, init/final xor `0xFFFFFFFF`, same
as legacy `.desync`):

- magic `"DSPL"` (4 bytes), version `u16 = 1`, flags `u16`:
  bit0 `CLEARED` (`0x0001`), bit1 `TOMBSTONE` (`0x0002`); other bits reject;
  `TOMBSTONE` requires `CLEARED` and completely empty token/baseline/entries/
  intro;
- `token_len u8` (0..15) + token bytes (no NUL);
- `baseline_n u16` (≤256) + `{id_len u8(1..128) + id}` strictly ascending by
  ID; real PR-1 IDs are 67 bytes (`d1:`/`d2:` + 64 lowercase hex);
- `entries_n u32` (≤1024), `intro_n u32` (≤128);
- entries strictly ascending by key: `key_len u16` (1..288 incl. NUL bound)
  + key without NUL, `updated u64`, `switched u64`, `hosts_n u8` (≤8) + host
  entries (`host_len u8` 1..95, no NUL, order preserved, no duplicates),
  `stats_n u16` (1..1024 wire structural bound; policy core bound is 256) +
  stats each `{id_len u8(1..128)+id, s u32, n u32 (n>0, s<=n), ewma_u32 u32,
  reason_len u8 (<24)+reason}` strictly ascending by stat ID; EWMA is encoded
  as `(uint32)(ewma_ms * 1000.0 + 0.5)` saturated to `0xFFFFFFFF` and decoded
  as `ewma_us / 1000.0`, matching legacy v3 rounding;
- intro entries canonical-sorted by `(proto, route, host)`: `proto u8` (0 TCP,
  1 QUIC), `route_len u8` (≤15) + route, `host_len u8` (1..253) + host,
  `tried_n u16` (≤32) + strictly ascending unique `u64` ID fingerprints;
- file size cap `FIRC_POLICY_FILE_MAX = 16 MiB`; no full-file allocation in
  the strict reader.

### 3.2 Strict streaming reader and unknown-ID filtering

Both readers (child runtime and codec tests/encoder) use the same strict
two-pass validation; the runtime uses the streaming variant so load memory
does not retain a full decoded document:

- **Runtime streaming reader `pol_io_read_stream_file`** (new in `f07ea63`,
  `dsypolicy_io.[ch]`): opens `O_RDONLY|O_CLOEXEC`, requires a regular file of
  size ≥ 23 and ≤ 16 MiB; pass 1 validates magic/version/flags/header bounds,
  size, whole-file CRC32, EOF/trailing bytes and `fstat`/path stat
  fingerprint with one fixed `POLICY_IO_BUF = 16 KiB` buffer; pass 2 with one
  fixed 16 KiB buffer validates every structure/order/bound and rechecks body
  CRC/trailer and `fstat`/path stat/EOF so a file changed during read fails.
  It emits callbacks one item at a time through `pol_io_stream_ops_t`
  (`header` → one `entry` per entry → one `intro` per intro → `finish`) into
  a transient per-item staging arena bounded by `opts->staging_cap` (default
  `POLICY_IO_STAGING_CAP = 4 MiB`; one valid entry/item is far below that,
  and an oversized single item fails with `TOO_LARGE`); pointers passed to a
  callback are valid only for that callback and the arena is reset between
  items.  A non-zero callback return stops the read preserving its `why` and
  yields the new result `POL_IO_READ_SINK`.  Result enum: `OK`, `MISSING`
  (ENOENT/ENOTDIR), `IO`, `TOO_LARGE`, `BAD`, `OOM`, `SINK`, `INVAL`.
  Startup memory peak is the policy live pool plus one transient item
  staging arena plus the 16 KiB read buffer (and small fixed comparison
  state), not full-document staging plus a live deep copy.
- **Runtime load callbacks** (`rt_stream_header/entry/intro/finish` in
  `dsypolicy_rt.c`; `rt_load_policy_doc` removed): the header callback filters
  unknown baseline IDs and calls `pol_load_begin`; the entry callback drops
  unknown stat IDs, counts diagnostics, skips entries left with zero stats
  and calls `pol_load_entry`; the intro callback calls `pol_load_intro`; the
  finish callback calls `pol_load_finish` after the reader's final
  CRC/EOF/fstat validation.  Diagnostics are logged once with
  `(baseline/stats/entries)` counts; unknown IDs are not corruption;
  TOMBSTONE/empty documents remain valid and next save writes the cleaned
  state.
- **Legacy/in-memory reader `pol_io_read_file`** is retained for codec tests
  and the encoder/tests (not used by the runtime load path): it reads the
  same format into a full `pol_io_doc_t` bounded by the full-document staging
  cap (`POLICY_IO_STAGING_CAP = 4 MiB` default), and callers may apply
  `pol_io_doc_filter_unknown` afterward.  On failure staging is freed and
  output zeroed.
- The streaming path removes the old full-document-staging cap asymmetry that
  failed reload for large live states: `dsypolicyrtmatch`'s
  `test_large_policy_reload_roundtrip` saves and reloads 600 hosts × 46 TCP
  D1 candidates (reported live 2,092,824 B, `.policy` file 2,338,031 B) with
  matching entries/live bytes/baseline 71.

### 3.3 Load, import and lifecycle matrix

| Situation | Implemented child/backend behavior |
| --- | --- |
| Valid `.policy` exists (normal, empty, or TOMBSTONE) | Strict streaming `pol_io_read_stream_file` + inline unknown-ID filter callbacks + `pol_load_begin/entry/intro/finish` one item at a time; `.desync` is never opened.  TOMBSTONE is accepted as valid empty: baseline is rebuilt from the current 71 D1 descriptors (NULL baseline → default D1 baseline), the TOMBSTONE bit is cleared in memory while CLEARED remains, and the initial save before ready writes a normal file with baseline 71 and no TOMBSTONE flag. |
| `.policy` missing, valid legacy `.desync` present | `dsymem_import_read` strictly imports `.desync` read-only (see §3.4); slot→D1 candidate ID mapping includes slot 0 and drops unknown/out-of-range slots with diagnostics; token/updated/switched/hosts/s/n/ewma/reason are copied; TTL-expired entries are dropped; unknown slots drop; entries with no stats are not retained; `.desync` bytes and mtime are unchanged (normal kernel reads may update atime); initial durable save creates valid `.policy` with baseline 71 before ready. |
| `.policy` missing, `.desync` corrupt/unsupported/wrong version/non-regular/oversize/changed during read | Import fails; startup fails `bad_config` kind `other` with the import reason; `.policy` is not created or changed; `.desync` is never modified; no fallback to empty or legacy state. |
| Neither file exists (or `.desync` missing ENOENT/ENOTDIR) | Starts empty with the default 71-ID D1 baseline; initial save creates a valid `.policy` before ready (marks initialization so later `.desync` is not imported). |
| `.policy` exists corrupt/too large/OOM/IO error | Startup fails `bad_config` kind `other` with `"policy file corrupt: <why>"`, `"policy file too large: <why>"`, `"policy file read failed: <why>"`, `"policy file out of memory: <why>"`, or `"policy file invalid: <why>"`; the file is not renamed/overwritten/deleted; `.desync` is not imported; manual/legacy tunnels are unaffected. |
| Every subsequent policy start | Always uses `.policy`; `.desync` changes by an old binary (downgrade) are ignored; clear→downgrade→re-upgrade does not resurrect `.desync`. |
| Running Auto clear | See §5/§6: sequenced `clear <seq>` → `pol_clear_begin` (wipe entries/stats/intro/unavailability, keep token and active lease counters, gen++, CLEARED flag, learner queue/backoff/changes dropped) → saver clear barrier waits for durable save of gen ≥ clear_gen → `policy_op ok:true` only after fsync(dir) success; child emits `dsy reset` before waiting the barrier (behavior note §10). |
| Stopped policy Auto clear | Backend writes the canonical 23-byte TOMBSTONE `.policy` atomically (no child, never parses old file, never unlinks `.policy`/`.desync`); success only after dir fsync; see §6. |
| Save error during periodic/final save | Pre-rename `POLICY_IO_FAILED` or post-rename `POLICY_IO_DURABILITY_UNKNOWN` is reported in `policy` events/status and `policyError`; dirty is retained; retry repeats full cycle; tunnel stays up; initial save failure instead aborts startup before ready. |
| Mode switch/disable/manual | `.policy` and `.desync` are preserved; manual D1/D2 never opens/creates/deletes/changes either file, never starts saver/learner, and manual clear is 409 with no file/command action. |
| Tunnel removal | `<id>.policy` and stale `<id>.policy.tmp.<pid>.<tid>` are removed only after tunnel id is absent from the whole configuration and its child is gone/reaped (see §3.6); `.desync`/`.desync.tmp.*` cleanup remains as before. Admin deletion of `.policy` is the only way to re-enable `.desync` import. |

### 3.4 Strict read-only `.desync` import (`dsymem_import_read`)

Additive API in `dsymem.[ch]`; legacy `dsymem_load`/`slurp`/`decode` and all old
behavior (including corrupt `.desync` loading empty in legacy mode) are
unchanged and not called by the policy path:

- opens only `O_RDONLY|O_CLOEXEC`; no temp/rename/chmod/utimes and no writes;
- file size checked `< DSYMEM_IMPORT_FILE_MAX` (32 MiB), regular file, header
  entry count ≤ 1024; two passes over the same fd using a fixed 16 KiB I/O
  buffer plus an 8 KiB duplicate-key index (one 24 KiB work block, independent
  of file size), with `fstat` + path-stat fingerprint checks and final EOF
  recheck;
- pass 1 validates magic `"DSYM"`, version 3, header bounds, size, whole-file
  CRC32 and EOF before invoking any visitor; pass 2 does full structural
  validation and streams visitor callbacks `token` (always, even empty), then
  per non-expired entry `entry`, `slot` (raw 0..45 with proto from key prefix
  `quic|` → QUIC else TCP), `entry_end`; TTL-expired entries call `dropped`;
  `end(dropped_any)` runs once only after all checks;
- returns `OK`, `MISSING` (ENOENT/ENOTDIR), `IO`, `TOO_LARGE`, `UNSUPPORTED`,
  `INVALID`, `CORRUPT`, `ABORTED`; on any non-OK the caller discards staged
  state;
- `dsymem.h` import hooks (`alloc/free/between_passes/after_decode`) exist for
  deterministic tests.

### 3.5 Saver thread, durability results and shutdown

- One bounded saver thread per policy Auto process only (manual and legacy Auto
  never create it), requested stack attr `POLICY_SAVER_STACK_ATTR = 60 KiB`
  under hard cap `POLICY_SAVER_STACK = 64 KiB` (observed stack size reported by
  `pol_io_saver_stack_bytes`), one fixed 16 KiB streaming buffer
  (`POLICY_IO_BUF`), bounded path/temp metadata, and no per-save heap
  allocation.  COW immutable snapshots are owned by the policy provider and
  charged against `POLICY_SNAPSHOT_CAP = 1 MiB`; cap pressure can cancel an
  in-flight pre-rename save.
- Requests are O(1) wake/flag operations; saves are serialized off-lock;
  concurrent requests coalesce; non-forced saves obey `POLICY_SAVE_INTERVAL_S
  = 600 s`; forced saves run immediately.  The event loop never encodes, CRCs,
  fsyncs, renames, or waits; only the startup/control/worker threads call the
  blocking `wait_initial`/`wait_gen`/`stop`.
- Save sequence: encode through a streaming writer with incremental CRC into
  `<path>.tmp.<pid>.<tid>` (0600, `O_WRONLY|O_CREAT|O_EXCL|O_CLOEXEC`), enforce
  total ≤ 16 MiB before rename, `fsync(temp)`, check `close`, `rename(temp,
  path)`, open parent dir (`O_RDONLY|O_DIRECTORY|O_CLOEXEC`) and `fsync(dir)`
  (EINTR retried), checking both fsync results.
- Result distinction (`firc_policy_io_result_t`):
  - `FIRC_POLICY_IO_OK`: all steps succeeded, durable generation advances;
  - `FIRC_POLICY_IO_FAILED`: any pre-rename failure (open/write/encode/size/
    fsync temp/close) or rename failure; temp is unlinked if created and the
    existing target file is unchanged; dirty remains; formatted text starts
    `POLICY_IO_FAILED: `;
  - `FIRC_POLICY_IO_DURABILITY_UNKNOWN`: rename succeeded but dir open or
    dir fsync failed; the new file is already visible at `path`, the old inode
    is replaced and must not be assumed recoverable; never rename back or
    delete the new file; dirty remains; retry repeats the full
    temp+fsync+rename+fsync(dir) cycle; formatted text starts
    `POLICY_IO_DURABILITY_UNKNOWN: `;
  - `FIRC_POLICY_IO_INVAL`: bad args/path, no I/O attempted.
- Clear barrier: `pol_io_saver_clear_barrier(clear_gen)` discards any snapshot
  with `gen < clear_gen`, aborts an in-flight stale pre-rename write with temp
  cleanup, forces a save of a snapshot with `gen >= clear_gen`; `wait_gen`
  returns OK only after a save with `gen >= clear_gen` completed dir fsync.
- Snapshot-cap clear retry (`f07ea63`): `dsypolicy_rt_clear` retries a
  `POL_ERR_CAP` clear up to 3 tries; after each cap failure it calls
  `pol_io_saver_cancel()` and waits (1 s per try, 1 ms poll) until
  `pol_accounting().snapshots == 0` before retrying the learner/policy wipe,
  so a saver COW snapshot pinning > 1 MiB does not cause a spurious clear
  error.  The `dsy reset` event is emitted only when a try's `pol_clear_begin`
  succeeds.
- Initial save: `dsypolicy_rt_init` starts the saver and waits for it before
  returning; any non-OK result fails child startup before `d2_prepared`/ready
  (an initial `POLICY_IO_DURABILITY_UNKNOWN` fails startup even though the
  renamed new file may already be visible at `path`, per the result contract).
  The saver thread is created with SIGINT/SIGTERM/SIGHUP blocked so process
  stop reaches `stop_waiter` and the final flush/join instead of terminating
  the saver abruptly.
- Periodic/stop save errors: surfaced via `policy` event/`policyError`; stop
  performs final forced save (`pol_shutdown` → hooks shutdown → saver
  `stop(final_save=1)` join) and logs a warning on failure.
- Shutdown ownership (`f07ea63` + `940e01f`): `dsypolicy_rt_shutdown` uses a
  state machine 0/1/2 plus `shutdown_cv`: `state 2` returns immediately;
  `state 1` (a concurrent caller, e.g. signal stop waiter vs main teardown)
  waits on `shutdown_cv` until the first shutdown completes before returning;
  the owner performs final save, stops learner, finalizes saver/policy, then
  sets state 2 and broadcasts.  D2 pool teardown under `d2_mu`: when
  `d2_pool_inited && d2_pool.live_blocks == 0` shutdown calls
  `d2_pool_destroy(&rt->d2_pool)` and sets `d2_pool_inited = 0` (normal
  teardown closes sessions first), but **`940e01f` keeps the backing
  `d2_arena` allocated until `dsypolicy_rt_free`** (removed
  `free(rt->d2_arena)`/NULL from shutdown): a signal-owned stop runs shutdown
  after bounded `stack_stop(200)` and `_exit(0)`s without free, so the arena
  stays valid until `_exit`; normal teardown calls `dsypolicy_rt_free` after
  `stack_run` joins and frees the arena once; post-shutdown pool stats remain
  `-1` and init-failure paths free the arena normally.  In `main.c`
  `policy_stop_begin` runs before `stack_stop(200)`; if a signal begins the
  stop, `policy_stop_hook` after `stack_stop` owns `desync_tunnel_stop()`
  and `_exit(0)` while main waits without freeing rt/registry; if main is
  already tearing down, the waiter waits for `g_pol_main_done` before
  `_exit(0)`; main sets `g_pol_main_done` after shutdown/free/registry
  release.  `desync_tunnel_run_policy` no longer calls an inner stop on
  return.  `dsypolicy_rt_free` is called after completed shutdown and releases
  policy, saver, candidate arrays, arena/pool, `shutdown_cv` and mutexes
  (never frees the borrowed registry).  `dsypolicyrtmatch` covers this with
  `test_concurrent_shutdown_waits` (second caller waits >= 30 ms while a
  learner-stop stub delays the first by 80 ms).

### 3.6 File ownership, mode switch and removal cleanup

- `.policy` is policy Auto's file; legacy `.desync` is never written by policy
  Auto (only read once at first import when `.policy` is missing).
- Switching auto↔manual, disabling a tunnel, or clearing never deletes either
  file (`tunsubs` `policy_kept` keeps `<id>.policy` for any configured tunnel
  id, enabled or not, any mode).
- Admin deletion of `.policy` is the only supported way to start fresh and
  re-import `.desync`; clear writes a TOMBSTONE instead of deleting.
- When a tunnel id disappears from the whole configuration, `tunsubs` sweep
  removes `<id>.policy` and stale `<id>.policy.tmp.<pid>.<tid>` (stale temp
  requires dead/absent pid; `.policy` removal requires id absent).  The apply
  sweep and `on_reap` call `firc_tunsubs_sweep_live(..., keep_live_policy, t)`;
  `keep_live_policy` uses `firc_tunsup_has_child(sup, id)` so a removed tunnel's
  `.policy` is retained while its child is still alive/terminating/awaiting
  reap and is removed on the later sweep after reap (`0722762`).

## 4. Policy core and D1 equivalence

### 4.1 WP1 pure core (`dsypolicy.[ch]`)

- One context per policy Auto process; no globals/cross-tunnel state, no
  files, no sockets, no engine/registry ownership, no threads; a single
  short-lived internal mutex guards state/leases/COW operations; no callback,
  I/O, engine call, network or blocking wait runs under it; all time values
  are passed in (`now_s`/`now_ms`).
- Candidates are borrowed pointer-only views (`struct pol_candidate_desc`:
  borrowed ID bytes, borrowed strategy name, engine, proto mask, legacy slot +
  has_legacy_slot (only D1), flags PLAIN/CAN_PLAY/CAN_PROBE, opaque handle);
  the policy never copies IDs/names/IR, never derives requirements, never
  generates strategy IDs or hashes, never parses JSON/IR.
- D1 formulas (key normalization, parent/host/global keys, weights, host
  score, rank, learned, sweep, record, level suppression, live loser/pending,
  `fb_silent`, TTL 86400 s, eviction, epoch/clear/fallback, concurrency table)
  are implemented independently in `dsypolicy.c` and bitwise-equivalent to the
  legacy D1 contract for D1-only inputs (`dsypolicyd1match`,
  `dsypolicyrefmatch`).
- Constants: `POLICY_LIVE_CAP` 4 MiB, `POLICY_SNAPSHOT_CAP` 1 MiB,
  `POLICY_MAX_ENTRIES` 1024, `POLICY_MAX_INTRO_KEYS` 128,
  `POLICY_MAX_INTRO_IDS` 32, `POLICY_MAX_BASELINE` 256, `POLICY_ID_MAX` 128,
  `POLICY_KEY_MAX` 288, `POLICY_HOST_MAX` 253, `POLICY_HOSTS_MAX` 8,
  `POLICY_HOSTKEY_MAX` 96 (core; wire host key 1..95), `POLICY_TOKEN_MAX` 15,
  `POLICY_REASON_MAX` 24, `POLICY_MAX_LEVELS` 3, `POLICY_MAX_CONCURRENT` 2
  per (proto + lowercased host), `POLICY_ACT_GLOBAL` 32 permits,
  `POLICY_ACT_MAX` 64 slots, `POLICY_LOCAL_COOLDOWN_MS` 60000 ms,
  `POLICY_TTL_S` 86400 s.
- Sparse entries are immutable/refcounted COW blocks; snapshots are acquired
  lock-free after handoff and released under the short lock; snapshot memory
  and retired entry versions are charged against `POLICY_SNAPSHOT_CAP`.
  Stream leases carry `lease_id`, `gen`, attempts/tried/current/order; stale
  generation returns `POL_STALE` without mutating stats/leases/intro; reset is
  idempotent.  Intro ledger is bounded (128 keys × 32 fingerprints, LRU);
  runtime local unavailability cooldown is not persisted.  P0 live-intro
  placement exists in the core (`POL_OPEN_NO_LIVE_INTRO` flag,
  `pol_set_p0_live_intro`), but production `run_desync_policy` passes
  `p0_live_intro = 0` (§10).
- Staging load API (`pol_load_begin/entry/intro/finish`) is used by both
  WP2 `.policy` load and `.desync` import; TOMBSTONE load clears the TOMBSTONE
  bit and uses default D1 baseline.

### 4.2 D1 adapter and learner provider

- `dsyadapter_d1.[ch]` maps legacy D1 engine results to `struct pol_result`
  (`outcome` `POL_WIN`/`POL_TRANSPORT_FAIL`/`POL_NOT_APPLICABLE`/
  `POL_LOCAL_ERROR`, `mutated`, `retry_scope`, `latency_ms`, short `reason`):
  - skip codes `rc == -2`, `rc == DSY_ENOTS`, or `rc == -1 && errno ==
    EMSGSIZE` → `POL_NOT_APPLICABLE`, `mutated=0`, no stats;
  - any other play failure → `POL_TRANSPORT_FAIL` reason `"play"`,
    `mutated=1`, `retry_scope=NONE` (D1 compatibility exception: even local
    causes on play keep loss `"play"` as in legacy D1);
  - first server byte `0x15` → loss `"alert"`; any other first byte → win
    reason `"ok"` with latency; read failures → loss reason as legacy
    (`rst`, `deadline`, ...);
  - probe reply verdict map (`dsyl_tls_verdict`/QUIC reply): win/loss/need
    more; probe verdicts are checked against policy generation inside
    `pol_probe_verdict`, stale drop changes nothing;
  - local dial failure with no network reason (`NULL` from `dsy_ad1_dial_reason`)
    stays outside strategy verdicts: learner returns `won=-1`, no stats, no
    backoff change; live logs only; network connect errors keep legacy plain
    host loss on slot 0 via `pol_record_plain_host_loss` (host-only, current
    gen) in D1-compatible live/provider paths (`timeout`/`connect`);
  - fallback flow win/loss never records strategy stats (logs/transitions only);
  - slot 0 no-op is a real candidate: live play flushes original flight and
    arms; QUIC path uses `dsy_qpass`; learner probe sends control hello directly
    without `dsyl_play_bounded`; slot 0 rows keep numeric `id:0`/legacy slot.
- Live integration in `dsydial.c`: policy-mode helpers centralize stream begin
  (lowercased SNI, release previous stream lease), verdict application
  (`dsy_pol_verdict_call` passes wall-clock `now_s` and `now_s * 1000` to
  `pol_stream_verdict`; WP4 local errors pass wall-clock `now_s * 1000` to
  `pol_local_unavailable`, matching policy selection's wall-clock conversion,
  `f07ea63`), and idempotent release on close/take/clear/fallback/new race; `dsy_play_current_policy`
  uses `pol_stream_next` and drains D1 candidates plus D2 live candidates;
  policy results apply via `pol_stream_verdict`; stale verdicts log and
  release; `dsy_relearn` submits learner jobs only as legacy; `dsy_tick`
  calls `dsypolicy_rt_tick` (request save, reflect saver status, emit changed
  rows) at most once per second; `desync_tunnel_save` is a forced O(1) save
  request; `desync_tunnel_snapshot` emits recent rows;
  `desync_tunnel_epoch`/`clear`/`fallback` delegate to runtime helpers; pinned
  D1 branches remain early/unchanged and never touch policy.
- Learner provider seam in `dsylearn.[ch]`: existing 2 workers
  (`DSYL_WORKERS=2`), 128 KiB stacks (`DSYL_STACK`), queue 16
  (`DSYL_JOBS=16`), dedupe by proto+name, token bucket burst 8000 mt / 1000 mt
  per probe / 4 mt per ms, 30 min→8 h backoff (`DSYL_BACKOFF_FIRST_MS` /
  `DSYL_BACKOFF_MAX_MS`), `DSYL_TRIAL_MS=5000`, hello cap 4096, 128 changed
  names are preserved.  Legacy `dsylearn_start(mem, mark)` leaves the provider
  empty and runs the unchanged `sweep`; `dsylearn_start_provider(&prov, mark)`
  runs `sweep_provider` with callbacks `generation`, `sweep_plan`,
  `record_plain_loss`, `probe_verdict`; `dsylearn_policy_epoch`/
  `dsylearn_policy_clear` call policy under the learner lock and drop
  queue/backoff/changes on change/success; `dsylearn_fallback_down` resets
  backoff and records changed names without bumping gen so in-flight probes
  finish; new configured-fallback probes are suppressed while fallback is down
  by the policy/dialer gate.  `dsypolicy_rt_learner_start` is called from
  `desync_tunnel_run_policy` only when a fallback mark is configured; D1-only
  legacy `pol_needs_probe_worker` is false; no lazy worker start exists in PR-6
  (PR-7).
- Legacy `dsymemmatch`, `dsycatmatch`, `dsylearnmatch` tests, D1 engine files
  (`dsyflow`, `dsyplan`, `dsyblob`, `dsyhello`, `dsyquic`, `dsyqgold`,
  `dsyqplay`, `dsycat`, etc.), and D1 pinned/auto scripts are not modified;
  `dsymem.c` receives only the additive import API, and `dsylearn.c`/
  `dsydial.c` keep their legacy branches (legacy `dsylearn_start(mem, mark)`
  path and pinned D1 branches unchanged).  Combined PR-0 oracle evidence
  (source files live on the separate PR-0 branch) is recorded in
  `PR-6-TEST-MATRIX.md` and `PR-6-PROVENANCE.md`.
- Fresh D1 policy-mode profile note: the policy runtime's `keys` value in
  `dsy` rows is `pol_accounting.entries` (live policy entry count), whereas
  legacy D1 `dsymem_keys` counts entries passing `listed()`; stats/decisions
  are equivalent, but the displayed/`keys` count can differ in a fresh policy
  profile (`§10`).

## 5. Policy events, commands, X-04 rows and backend parsing

### 5.1 Control events `policy` and `policy_op`

All control JSON is single-line on stdout only when `--control` is enabled;
strings use `ctl_json_str_trunc` (JSON escaping of `"`/`\`/control chars as
`\u00xx`, UTF-8-safe truncation at a codepoint boundary, bounded line buffers
≤1024).

- `policy` exact shape:
  `{"type":"policy","state":"active","path":"<path>","durableGen":<uint64>,"lastSaveError":"<text>"}\n`
  - `state` is `active`, `error`, or `manual` (emitter/parser accept all
    three; the PR-6 policy runtime emits `active` or `error`; manual tunnels
    have no policy runtime so no `manual` event is emitted by `tunvless` in
    PR-6);
  - `path` is the policy path; `durableGen` is the last durable generation
    (`rt->durable_gen`); `lastSaveError` is empty or formatted
    `POLICY_IO_FAILED: ...` / `POLICY_IO_DURABILITY_UNKNOWN: ...`;
  - emitted once after the initial durable save before `d2_prepared`/ready,
    and on later status/gen changes from tick/clear/final-save paths.
- `policy_op` exact shape:
  `{"type":"policy_op","op":"clear","seq":<uint64>,"ok":true|false,"error":"<text>","errorKind":"io_failed|durability_unknown|other"}\n`
  - `op` is always `"clear"`; `seq` echoes the child command's seq; `error`
    is empty on `ok:true` and the server error text on failure; `errorKind` is
    `io_failed` for `POLICY_IO_FAILED`, `durability_unknown` for
    `POLICY_IO_DURABILITY_UNKNOWN`, `other` otherwise;
  - emitted by `dsypolicy_rt_clear` after `pol_clear_begin` + saver clear
    barrier: `ok:true` only when the durable clear save reached OK (fsync(dir)
    success); on `pol_clear_begin` failure emits `ok:false`, error
    `"POLICY_IO_FAILED: policy memory could not be reset"`, kind `other`;
    on saver failure emits formatted prefix and mapped kind;
  - the child emits `{"type":"dsy","reset":true,"keys":N}` after a successful
    in-memory wipe (`pol_clear_begin`) and **before** waiting for the saver
    barrier/policy_op result (behavior note §10).

### 5.2 `clear <seq>`, epoch, fallback

- `ctlnodes.c` `parse_seq` is strict decimal uint64: digits only, rejects
  empty, sign, suffix, non-digits and overflow; accepts `0`, leading zeros and
  `UINT64_MAX`.  `clear <seq>` calls the process-global clear-seq hook set
  only in policy mode (`ctlnodes_set_clear_seq_hook(desync_tunnel_clear_seq)`).
  In policy mode the bare `clear` command has no hook (`h.clear == NULL`) and
  is ignored; legacy mode keeps `clear` → `desync_tunnel_clear` and no seq
  hook.  `ctlnodesseqmatch` covers the parser.
- Backend per-slot request sequence is monotonic `uint32`:
  `seq = policy_clear_seq + 1u`, wrapping `0 → 1` (0 is never a request seq);
  it writes `clear <seq>\n` through the existing nonblocking FIFO control
  stdin/backpressure path.  A pending clear tracks the exact seq; a
  `policy_op` with mismatched/foreign seq or op is ignored.  Child parser
  echoes the full uint64 seq.
- The child's `dsypolicy_rt_clear` runs on the stdin control thread (off the
  stack event loop); the blocking saver barrier wait is therefore off the
  network event loop.  On `POL_ERR_CAP` from snapshot pins it retries up to 3
  times, canceling the saver and waiting up to 1 s per try for
  `pol_accounting().snapshots == 0` before retrying (§3.5); `dsy reset` is
  emitted only after a retry/wipe succeeds.
- `epoch <token>` (token 1..15 printable excluding space/slash) calls
  `dsypolicy_rt_epoch`: under learner lock invokes `pol_epoch_token`; if the
  token changed, policy gen++/save_gen++, clears `fb_silent`/marks pending,
  learner queue/backoff/changed are dropped, child emits `dsy reset` + recent
  rows, and requests a forced save; unchanged/invalid token does nothing.
- `fallback up|down` updates the dialer fallback-up atomic/gen and calls
  `dsypolicy_rt_fallback`: `pol_fallback_set` (up resets all `fb_silent` and
  marks pending), on down `dsylearn_fallback_down()` (records changed backoff
  names/resets backoff without gen bump so in-flight probes complete), then
  emits recent rows.  Fallback flow stats remain excluded (adapter/coordinator).

### 5.3 X-04 `dsy` rows (child → backend → API)

Child policy mode uses `ctl_emit_dsy_row` (legacy `ctl_emit_dsy` remains for
legacy Auto paths); identity is `(key, proto, engine, strategyId)`.

- D1 row (including slot 0 no-op) exact shape (tested in `dsypolicyctlmatch`):
  `{"type":"dsy","key":"<host>","id":<slot>,"legacySlot":<slot>,"engine":"desync1","strategyId":"d1:<64hex>","strategyName":"<name>","wins":N,"losses":N,"at":N,"proto":"tcp|quic","closed":true|false,"keys":N}`
  with optional fallback fields `,"via":"fallback","learning":true` or
  `,"via":"fallback","retryAt":N` or `,"via":"desync"`.  Numeric `id` is the
  D1 legacy slot (0 is the no-op); `legacySlot` is emitted for D1 wire rows and
  accepted by the backend parser only when equal to `id` (optional for old
  rows).  D1 rows with a bad slot are suppressed at emit.
- D2 row exact shape:
  `{"type":"dsy","key":"<host>","engine":"desync2","strategyId":"d2:<64hex>","strategyName":"<name>","wins":N,"losses":N,"at":N,"proto":"tcp","closed":false,"keys":N}`
  with optional fallback fields as above.  D2 rows have **no** `id` and **no**
  `legacySlot` keys (never `id:0`); engine must be `desync2`, strategyId
  non-empty, proto `tcp`, closed `false`.  Emitter suppresses D2 rows missing
  strategyId or carrying a legacy slot; `strategyName` may be empty and is
  UTF-8-safely truncated; output line is bounded ≤1024.
- `reset` row: `{"type":"dsy","reset":true,"keys":N}` clears stored rows and
  sets `keys`.
- Backend `tunproto.c` parsing strictness:
  - `parse_dsy_engine`: absent defaults to `desync1` (old D1 rows); accepts
    only exact `"desync1"`/`"desync2"`; wrong type/unknown value → BAD.
  - `parse_dsy_d1`: requires host key `[a-z0-9.-]` length 1..253, numeric
    `id` uint32 ≤45, `wins`/`losses`/`at`/`keys` uint32; optional `legacySlot`
    must equal `id`; optional `strategyId` bounded string (<68 bytes) and
    `strategyName` UTF-8-clamped string; optional `proto` absent/tcp/quic;
    optional `closed` bool (true only allowed for quic); `via`/`learning`/
    `retryAt` rules as before (learning/retryAt only with `via:"fallback"`).
    Note: `parse_dsy_d1` accepts QUIC slot IDs 25..45 because the bound is
    `FIRC_DSY_ID_MAX=45` independent of proto; the child never emits such QUIC
    slots (§10).
  - `parse_dsy_d2`: rejects presence of `id` or `legacySlot` in any form
    (including 0/null); requires host key, non-empty bounded `strategyId`,
    uint32 `wins`/`losses`/`at`; optional `keys` uint32; `strategyName`
    optional UTF-8-clamped string; optional `proto` must be `"tcp"`; optional
    `closed` must be boolean false; `via`/`learning`/`retryAt` same rules;
    sets `dsy_has_legacy_slot=false`, `dsy_id=0` internally but never
    serialized as an id; unknown extra JSON fields are ignored by cJSON
    lookups.
  - `parse_dsy_reset`: requires `reset:true` and numeric `keys`; `reset:false`
    or non-boolean reset is BAD.
  - `keep_dsy`: 32-row `FIRC_TUN_DSY_KEEP`; identity match
    (`dsy_same`) is `(key, quic, engine)` plus `strategyId` for new D1 rows
    (legacy D1 rows without strategyId keep old replace-by-key+proto) and D2;
    only a D1 slot-0 win row not via fallback is a "none" row
    (`dsy_entry_none`), D2 rows are never none; oldest-none eviction then
    FIFO slot reuse; `at` older than 86400 s clears `closed` in snapshot.
- Backend API `/api/v1/tunnels/{id}/desync`:
  - D1 rows keep numeric `id` (including `id:0`) and gain
    `engine:"desync1"`, `strategyId`, `strategyName` from the catalog
    snapshot, or from the row's own identity fields when no catalog snapshot is
    available; old D1 rows without identity keep their old shape.  Public
    JSON never includes `legacySlot`.
  - D2 rows always carry `engine:"desync2"`, `strategyId`, `strategyName`
    (catalog lookup fills an empty name if the ID is known) and never an `id`
    key.  If a stored D2 row has an empty `strategyId`, the API handler skips
    it without a diagnostic log; strict parser/child make that unreachable
    from conforming children (§10).
  - top-level `keys` array is in supervisor snapshot order (none rows last,
    recent first within group); `groups` matching unchanged; optional
    `policyState`/`policyError`/`policyDurableGen` appended at top level when
    the slot has policy status (§6.1).
  - `keys` count from child (`dsy.keys`) is the policy accounting entry count
    in policy mode (§4.2 fresh-profile note).

## 6. API, durable clear and UI contract

### 6.1 Optional policy status fields

- `/api/v1/tunnels/state` (each desync tunnel object) and
  `/api/v1/tunnels/{id}/desync` (top level) optionally add
  `policyState` (`"active"|"error"|"manual"`), `policyError` (verbatim server
  text) and `policyDurableGen` (uint64 number) via the same helper
  `put_policy_values`; absent/empty fields are omitted so old responses and
  legacy/manual tunnels are unchanged.  `/state` reads
  `firc_tun_state_t` from the supervisor slot; `/desync` reads
  `firc_tunrun_policy_status` from the same slot (manual branch also calls the
  helper, but manual slots normally have no policy status).
- `policy` events update the slot: state copied; error cleared on non-error
  states unless a new error is present; `durableGen` advances only from
  reported values; `error` state logs a warning.  Promoted overlap children
  carry held startup policy state into the slot (`0722762`).
- `policy_op` failure updates slot state to `error` and `policyError` to the
  server error; confirmed `ok:true` clears error, sets state `active`, and
  clears stored rows/keys.

### 6.2 Clear POST (`/api/v1/tunnels/{id}/desync/clear`)

- Manual tunnel: 409 `"a manual tunnel has no strategy memory"`; no command,
  no file/temp operation (`.desync`/`.policy` untouched).
- Legacy default Auto (switch off and not a running policy-auto child): old
  behavior unchanged — with a ready child sends legacy `clear\n` and answers
  204 immediately; without a child unlinks `.desync` (204, or 500 `"the memory
  file cannot be removed"`), never touches `.policy`.  Starting/stopping 503
  plain; not running 503 plain; send failure 500 plain.
- Policy-mode Auto with a live ready child:
  - `firc_tunrun_desync_clear_begin` → `firc_tunsup_policy_clear`: allocates
    next monotonic slot seq, queues `clear <seq>\n` FIFO, sets pending and a
    timeout (`CLEAR_TIMEOUT_S = 5 s` default × `second_ms`, test seam) and
    returns `FIRC_DESYNC_CLEAR_QUEUED`; the child clear path retries cap
    pressure after saver cancel/snapshot release (up to 3 tries, §3.5) before
    reporting failure/`dsy reset`;
  - HTTP handler calls `firc_http_res_defer(res, clear_call_client_left,
    call)`; the deferred response stays open until the matching
    `policy_op` (op clear, same seq) arrives, timeout, child exit/stop or
    client disconnect; no 202 is produced;
  - matching `ok:true`: slot rows/keys cleared, slot state `active`/no error,
    deferred response finished **204 with empty body**; only confirmed durable
    success returns 204;
  - matching failure: `errorKind:"durability_unknown"` (or legacy child with
    absent kind and error text starting exact `POLICY_IO_DURABILITY_UNKNOWN`
    followed by NUL/`:`/space) → **503** JSON
    `{"error":"<verbatim>","field":"policy","tunnel":"<id>","durabilityUnknown":true}`;
    other `io_failed`/`other` error → **500** JSON with
    `durabilityUnknown:false`; missing error text is filled with the standard
    `POLICY_IO_FAILED:` / `POLICY_IO_DURABILITY_UNKNOWN:` message; slot state
    becomes `error` with that error text;
  - timeout or child exit/stop after the clear was queued completes pending as
    failure with `durabilityUnknown=true` and error text
    `"POLICY_IO_DURABILITY_UNKNOWN: timed out waiting for the tunnel to confirm
    the clear"` / `"POLICY_IO_DURABILITY_UNKNOWN: the tunnel exited before
    confirming the clear"` / `"…the tunnel is stopping before confirming the
    clear"` / `"…the tunnel stopped before confirming the clear"` → 503 JSON
    `durabilityUnknown:true` (never 204);
  - a second/concurrent clear while one is pending returns `FIRC_ERR_AGAIN` →
    **503** JSON `{error:"a clear is already in progress for this tunnel",
    field:"policy", tunnel, durabilityUnknown:false}`;
  - stale/foreign seq or op in `policy_op` is ignored and does not touch the
    pending request;
  - client disconnect invokes the deferred cancel callback
    (`clear_call_client_left`): `firc_tunrun_desync_clear_cancel` forgets the
    pending op without calling `done`, unlinks the call and drops the
    deferred response; no double finish;
  - queued write failure before pending is returned maps to STATE/NOENT/ERR
    plain responses; if deferred allocation fails the pending clear is
    cancelled and 500 is returned; `firc_tunrun_desync_clear_begin` can also
    return `FIRC_DESYNC_CLEAR_STATE`/`NOENT` plain 503 for starting/stopping or
    no slot.
- Policy-mode Auto with no child (stopped/disabled):
  - requires the policy switch enabled at request time; otherwise the legacy
    branch unlinks `.desync` (legacy switch-off clear unchanged);
  - writes the canonical 23-byte TOMBSTONE to `<cache>/<id>.policy` via
    `firc_policy_write_tombstone_ops` (shared WP2 encoder/CRC):
    `4453504c01000300000000000000000000000022b7bac7` (23 bytes; flags
    `TOMBSTONE|CLEARED`, empty token/baseline/entries/intro, CRC32 body
    `0xc7bab722` stored little-endian as `22 b7 ba c7`);
  - temp `<path>.tmp.<pid>.<tid>` (0600, `O_CREAT|O_EXCL|O_CLOEXEC`), write,
    fsync(temp), close, rename, open dir + fsync(dir); both fsync results
    checked; never unlinks `.policy` or `.desync`; never parses an existing
    corrupt `.policy` (tombstone replaces it); `.desync` is untouched so a
    later downgrade still sees legacy memory;
  - synchronously in this HTTP request/loop path:
    - `OK` (dir fsync succeeded) → **204**;
    - pre-rename failure (open/write/fsync/close/rename or temp unlink issue)
      → **500** JSON `{"error":"POLICY_IO_FAILED: <why>", "field":"policy",
      "tunnel":"<id>", "durabilityUnknown":false}`; old `.policy` intact, temp
      unlinked best-effort;
    - post-rename dir open/fsync failure → **503** JSON
      `{"error":"POLICY_IO_DURABILITY_UNKNOWN: <why>", "field":"policy",
      "tunnel":"<id>", "durabilityUnknown":true}`; new tombstone file is
      visible; retry repeats full temp+rename+fsync cycle;
    - `INVAL` path too long → 500 `POLICY_IO_FAILED:` JSON; the tombstone
      writer is synchronous (blocking fsyncs in the loop thread, §10).
  - test seam `firc_tunrun_set_policy_fs_for_test` injects a filesystem table
    for deterministic fault tests.

### 6.3 Frontend prep (commit `62482a1`)

Assumptions frozen by frontend types/mocks/tests/UI:

- `PolicyState = "active"|"error"|"manual"`; optional `policyState`,
  `policyError`, `policyDurableGen` on `TunnelState` and `/desync` response;
  `normalizePolicyFields` ignores absent/invalid values; `/state` is the
  primary source for status/error and `/desync` top-level copy only fills when
  `/state` has none; `policyDurableGen` falls back independently; server error
  text is shown verbatim, with generic `"Configuration error"` only for a bare
  error state.  A policy error does not hide the memory table.
- D2 row normalization (`desync.ts`): `isD2Row` recognizes `engine:"desync2"`
  or missing engine + `d2:` strategyId; `normalizeDesyncRows` drops any `id`
  key from D2 rows and sets `engine:"desync2"`, `strategyId`, `strategyName`;
  row list key `desyncRowIdentity` is `(key, proto, engine, strategyId, id)`
  so D1 and D2 rows for the same name/protocol coexist; D1 slot 0 keeps its
  localized "none" label while D2 never uses "none".
- Clear flow: no table clear/success toast before the POST resolves; rows
  clear only on HTTP success (204); spinner/disabled/`aria-busy` while
  clearing; on error rows stay and server error is shown verbatim; a clear
  error body with `durabilityUnknown` boolean is rendered with
  `data-desync-clear-error` / durability warning when true; 404/409 keep old
  "no longer a desync tunnel" warning; legacy busy/not-running 503 handling
  stays for body-less errors.  No 202 handling exists; backend never sends 202
  for clear.
- `SELECTABLE_ENGINES` includes both `desync1` and `desync2` (static selection
  guard only; runtime availability/refusals remain `/state` `strategyApplyState`
  + verbatim `why`).  New locale key only:
  `"Durability is not guaranteed: the change may be lost after a restart"`
  in `ru.json`; other labels reuse existing strings.
- Mock scenarios add D2 rows, policy-error state, clear `failed` (500 JSON
  `durabilityUnknown:false`), `durability-unknown` (503 JSON
  `durabilityUnknown:true`), configurable delay and policy `durableGen`
  increments; E2E/unit tests cover the above UI/state assumptions.

## 7. WP4 live D2 execution in policy Auto

### 7.1 Candidate views, flags and runtime order

`d2policy_adapter.[ch]` builds borrowed pointer-only candidate descriptors from
the process-lifetime `d2_registry_t`:

- includes valid + statically compatible built-in D1 entries with protocol
  coverage: TCP slots 0..45 then QUIC slots 0..24 (both slot 0 no-ops carry
  `POL_CAND_PLAIN` + PLAY + PROBE), then valid + statically compatible external
  D2 entries whose protocol covers TCP, in snapshot/ID order (bytewise);
- D1 candidates: `POL_CAND_CAN_PLAY|POL_CAND_CAN_PROBE` (PLAIN added for slot
  0), legacy slot 0..45/0..24, has_legacy_slot=1; D2 candidates:
  `proto_mask = TCP`, `legacy_slot = -1`, `has_legacy_slot = 0`, engine D2;
- D2 local classification (`enum d2policy_local`):
  - requirements missing `FLOW_STREAM` or having unknown bits →
    `D2POLICY_LOCAL_UNSUPPORTED` (reason "D2 strategy requirements are
    unsupported");
  - flow-only (`requirements & RAW_MASK == 0`) → `D2POLICY_LOCAL_OK`;
  - raw-required → `d2_raw_ir_check(view->ir)` first; non-OK → `RAW_UNSUPPORTED`
    (unsupported/non-consuming); otherwise one-shot runtime raw probe
    (`d2_caps_process_once`, or injected `caps_override`) and
    `d2_caps_satisfy(caps, requirements)`; missing caps → `RAW_NO_CAPS`,
    success → `LOCAL_OK`.  The probe runs only when at least one structurally
    valid raw-required D2 candidate exists; flow-only snapshots never probe;
  - flags for D2: `POL_CAND_CAN_PLAY` iff `LOCAL_OK`; `POL_CAND_CAN_PROBE`
    is clear for **every** D2 candidate (active D2 probing is PR-7); raw
    missing-caps/unsupported and unsupported candidates remain in the
    candidate array with flags `0` (unselectable), never silently dropped;
  - diagnostics track registry entries/included D1+D2/skipped
    invalid/incompatible/unsupported/duplicate/unknown, D1 noop count, D2
    flow/raw ok/missing-caps/unsupported, `d2_live_adapter_pending` (always 0
    after WP4), raw probe performed.
- Runtime base order per protocol is frozen: D1 by legacy slot (0..45 TCP,
  0..24 QUIC) then D2 bytewise by ID (`pol_candidate_order`), including slot
  0; policy computes LEGACY membership from the baseline ID set (71 D1
  IDs including both no-ops); no candidate cap beyond registry count (arrays
  sized from actual registry); `pol_candidate_desc` holds only borrowed
  registry pointers (no ID/name/IR copies; handle = `const d2_entry_view_t *`).
- `d2policy_registry_load_fd` is the shared policy/manual snapshot load helper
  with the reserve rules in §2.2 (FD closed on every outcome).

### 7.2 Runtime D2 resources and ownership

`struct dsypolicy_rt` owns, separate from policy/saver/learner arenas and
registry:

- one `D2_POOL_BYTES` (1 MiB) caller-allocated arena (`malloc(D2_POOL_BYTES)`)
  initialized with `d2_pool_init`; process D2 attempt pool for
  `d2_attempt_t` and attempt data (64 KiB) / plan (16 KiB) quotas;
- one shared `d2_lease_ledger_t` for D2 raw repair: 512 KiB bytes, 8 leases,
  8 fds (`D2_RAW_LEASE_BYTES`, `D2_RAW_LEASES`, `D2_RAW_FDS`), initialized with
  `d2_lease_ledger_init`;
- a short `d2_mu` mutex serializing pool/ledger access and per-attempt engine
  calls across stack worker/connector threads; injectable `d2_io`,
  `d2_raw_ops` (defaults `d2_io_sys`/`d2_raw_ops_sys`), `d2_raw_rng` (default
  engine OS RNG), optional `d2_test_dport` for tests;
- pool stats accessor (`dsypolicy_rt_d2_pool_stats`), raw ledger accessor,
  hook setters; D2 context is torn down on shutdown/free after sessions close
  attempts.  Shutdown under `d2_mu` calls `d2_pool_destroy` and clears
  `d2_pool_inited` when `live_blocks == 0`, while `940e01f` defers freeing the
  backing `d2_arena` to `dsypolicy_rt_free` so a signal-owned stop that
  `_exit(0)`s after `stack_stop` leaves the arena valid until process exit
  and normal teardown frees it once after `stack_run` joins; runtime holds no
  registry ownership.

### 7.3 Live D2 attempt lifecycle and result mapping (`dsydial.c`)

A D2 candidate is eligible only on a TCP policy stream (`!udp`, exactly TCP
proto mask, no legacy slot, CAN_PLAY set); UDP/QUIC/malformed descriptors are
skipped as `NOT_APPLICABLE` and QUIC streams never execute D2 (QUIC remains
D1-only).

- **First flight preparation** (`dsy_d2_prepare_flight`): the coordinator's
  saved flight is normalized to the TLS ClientHello boundary recorded at
  `dsy_run_play` (`flight_hello_n`, from parsed ClientHello `end`).  Any bytes
  in the same send after the ClientHello are moved to the session's post-first-
  flight buffer (bounded by `DSY_FLIGHT_CAP`); they are never handed to the
  D2 engine.  `d2_replayable` is true only when the whole saved flight equals
  the ClientHello boundary, first byte is `0x16` (TLS), and there are no post
  bytes/offsets; HTTP requests and any extra user bytes make it non-replayable.
- **Begin** (`dsy_d2_begin`): requires active policy runtime, non-UDP, open fd,
  valid borrowed view/IR, no active attempt; prepares flight; sets
  `d2_flow=1`; under `d2_mu` allocates one `d2_attempt_t` from the runtime pool
  (pool exhaustion is treated as a pre-mutation local error, §below), opens
  attempt with fd `s->fd`, runtime pool/io/raw_ops/raw_ledger/rng, IR, flow
  port (or test dport), ipv6 flag; calls `d2_attempt_send(flight, flight_n)`
  and enters `PH_D2` on `D2_SEND_OK`.  `D2_SEND_FATAL` releases attempt and
  processes its result; unexpected `AGAIN/INVAL` cancels/releases attempt and
  is treated as a mutated local abort.
- **Running** (`dsy_due_core`/`dsy_d2_step_once`, also driven from `dsy_read`):
  while `PH_D2`, generation is checked (`pol_generation != stream gen` →
  `dsy_d2_stale_cancel`: cancel/release attempt, close fd if still owned,
  release stream lease, dead; no stats, no writes).  Each step calls
  `d2_attempt_due` once under `d2_mu` (one nonblocking step, no wait); active
  forwards next timer (`next_ms`, clamped) through `dsy_due`; terminal results
  are released and classified.  The former deferred-redial window
  (`d2_fm_armed`/`d2_redial_pending` and the 0 ms `due` kick) was removed in
  `f07ea63`: `dsy_send`, `dsy_due` and `dsy_read` return `SEND_REDIAL`
  directly (transport-retry test calls one `ops->due` and expects
  `SEND_REDIAL` immediately).
- **Release** (`dsy_d2_release_attempt`): under `d2_mu`, peeks result; on
  `D2_RESULT_APPLIED`, if client FIN was seen calls `d2_attempt_finish`,
  records `d2_fin_failed` on failure and clears `fin_want` on success; then
  `d2_attempt_take_raw_lease` is
  called **before** `d2_attempt_close` and any still-active token is copied
  into the compact session fields (`raw_lease_owner/bytes/id/active`); closes
  attempt, syncs `s->fd` from `d2_attempt_fd` (engine-closed fd sets -1),
  releases pool block on OK close, clears `d2att`.
- **Result mapping** (`dsy_d2_process_result`):
  - `D2_RESULT_APPLIED`: engine already transmitted the first flight; never
    resend (`out_off=out_end=flight_n`), arm trial/play phase `PH_PLAYED` and
    wait for the first server byte: first byte `0x15` is a TLS alert loss
    `"alert"`; other data is a win `"ok"` with latency; read error/EOF/timeout
    records loss (`"rst"`/`"deadline"`); on loss, retry/fallback is allowed
    only if `d2_replayable` (saved first flight is ClientHello-only and no post
    bytes were released) and the legacy FSM yields `SEND_REDIAL`; then the
    mutated fd is closed (if still open) and the legacy FSM proceeds on a new
    connection with the saved first flight (learned-path fallback when fallback
    is up; otherwise the next policy-stream candidate); if not replayable,
    close/fatal and never retry/resend.  Success returns the fd to
    the coordinator for relay; held post bytes are flushed by the
    due/relay path (`dsy_flush_post`) after the reply/win, exactly once, and
    never replayed on another connection.
  - `D2_RESULT_NOT_APPLICABLE` (clean pre-mutation): record
    `POL_NOT_APPLICABLE` for the D2 candidate (no stats/tried/loss); if client
    FIN was seen (`fin_want`), pass the original saved flight through
    immediately and let the deferred FIN close the write side; otherwise try
    the next policy candidate on the same pristine fd; if stream stale/error
    or exhausted without any tried attempts, pass the original saved flight
    through untouched (`dsy_passthru_d2`); if candidates were tried and all
    failed, the existing FSM failure/redial path applies.
  - `D2_RESULT_LOCAL_ERROR_CLEAN` (pre-mutation): record `POL_LOCAL_ERROR`
    with `mutated=0` (no stats), apply `pol_local_unavailable` with wall-clock
    `now_s * 1000` (60 s runtime cooldown; this matches policy selection's
    wall-clock `now_s → ms` conversion and cooled D2 is skipped on the next
    stream), stop candidate iteration and pass the original saved flight
    through on the pristine fd (`PH_PASS`); later server data does not record
    D1/D2 stats for that flow.
  - `D2_RESULT_LOCAL_ABORT` (post-mutation local failure): record
    `POL_LOCAL_ERROR` with `mutated=1` (no stats + cooldown), close any still
    owned fd/raw token, mark dead/fatal.
  - `D2_RESULT_TRANSPORT_FAILURE`: record `POL_TRANSPORT_FAIL` reason `"rst"`,
    `mutated=1`, latency from `arm_ms` (0 if unarmed), `retry_scope =
    NEW_CONN_FLIGHT` iff `d2_replayable` else `NONE`; stale/generation or
    verdict error closes and aborts; if non-replayable, close/fatal (never
    retry/replay post data); if replayable, invoke legacy `dsy_after_loss`
    (new connection via `SEND_REDIAL` or fatal after closing mutated fd).
  - `D2_RESULT_CANCELLED`/other: close any owned fd/raw token, release stream
    lease, dead/fatal, no stats.
- **Server-first before commit** (`dsy_d2_server_first`): if server data is
  readable while the engine phase is neither `COMMITTED` nor `RELAY`, the
  coordinator forces clean pre-commit finish (`d2_attempt_finish`), releases
  the attempt, records an honest `NOT_APPLICABLE` (or handles
  `LOCAL_ERROR_CLEAN` via local-error path), and passes the saved flight
  through on the pristine fd; any other result closes/fatal.
- **Attempt pointer validation failures / pool exhaustion / open/send
  failures** route through `dsy_d2_apply_local_error` (no stats; pre-mutation
  stops iteration + passthrough; mutated closes dead); `pol_local_unavailable`
  is applied when the policy verdict is accepted.
- **FIN/read/close/clear/take**:
  - `dsy_finish` while `PH_D2`: records `fin_want`; calls engine finish only
    when phase is `COMMITTED` (post-commit deferred SHUT_WR until APPLIED);
    failure is fatal; on APPLIED release calls finish if `fin_want` was set,
    clears `fin_want` on success and a failure aborts; after APPLIED/relay,
    shutdown goes through `dsy_shutdown_write` (runtime D2 io table when in
    policy D2 mode).
  - Deferred client FIN preservation (`f07ea63` + `905aa58`,
    `dsy_shutdown_write` + `dsy_flush_fin_if_idle`): if the client
    half-closed (FIN) during a D2 attempt and the flow leaves `PH_D2` without
    an APPLIED engine finish (passthrough, `LOCAL_ERROR_CLEAN`,
    `NOT_APPLICABLE`, or D1/fallback continuation after replay), `fin_want`
    remains pending until all queued first-flight/post bytes have been
    flushed, then `shutdown(fd, SHUT_WR)` is sent exactly once and `fin_want`
    is cleared; `dsy_passthru_d2`, D1/slot-0/fallback play paths and
    `dsy_due_core` invoke `dsy_flush_fin_if_idle`.  `905aa58` applies the same
    deferral to all non-`PH_D2` `dsy_finish` calls: `dsy_finish` records
    `fin_want = 1` and calls `dsy_flush_fin_if_idle()` (sends `SHUT_WR`
    immediately when no `out`/post bytes are pending, defers otherwise);
    `dsy_due_core` flushes held post bytes in `PH_RELAY`/`PH_SEAL` first and
    then checks `fin_want` in `PH_PASS`, `PH_PLAYED`, `PH_RELAY`, and
    `PH_SEAL` (active `PH_D2` engine finish on APPLIED unchanged).  This also
    fixes the previously pre-existing D1 continuation half-close defect where
    buffered post bytes could be dropped/EOF sent early.  WP4 loopback
    scenarios `fin-local`, `fin-na` (`SC_D2_FIN`), `fin-applied`, `fin-retry`
    and `fin-na-post`: `fin-applied` verifies deferred `SHUT_WR` while an
    attempt is active and one APPLIED engine finish -> server flight+EOF,
    one shutdown, no duplicate on close, clean pool/ledger; `fin-retry`
    verifies FIN active + transport failure direct `SEND_REDIAL`, old fd
    closed, D2 row 1 win/1 loss, new connection D1 slot-0 replay flight+EOF,
    server reply after half-close, D1 win, one shutdown total; `fin-na-post`
    verifies NA->D1 continuation with held post bytes, no early SHUT_WR/EOF/
    post before reply, reply + due flushes post bytes exactly once then
    `SHUT_WR` once and EOF, D1 win, D2 preseed stat unchanged (`s=1 n=1`).
    Tests inject `d2_io` (`inject_io=true` for stale cases too) and use
    `fd_closed_via_tio(ops, sess, oldfd, closes_before)` asserting close-count
    delta +1, `last_close_fd == oldfd`, `last_close_rc == 0`, and
    `ops->fd(sess) == -1` instead of a bare `fcntl(oldfd)` (a saver thread may
    reuse the freed fd number for a policy temp file, which caused an
    intermittent ASan-only `fd_is_closed` flake).
  - `dsy_read` while `PH_D2`: stale generation cancels; server-first handled
    before commit; otherwise advances one due step and then reads/classifies
    the first reply; stale win/alert verdict after clear closes the mutated fd
    and aborts without recording.
  - Post-first-flight bytes sent while `PH_D2` or D2 `PH_PLAYED` are buffered
    in the coordinator post region (never sent before APPLIED/win; overflow
    returns `SEND_AGAIN` for D2), set `d2_replayable=0`, and are flushed after
    the reply/win via `dsy_flush_post`; no second copy is sent.
  - Raw lease handoff: session holds a compact token only after `APPLIED`;
    `dsy_close_fd` closes TCP fd first (using runtime D2 `io->close`) and
    then releases the handed-off raw lease token exactly once under
    `d2_mu`; `dsy_drop_fd`/`dsy_clear`/`dsy_close`/`dsy_take`/fallback paths
    release idempotently; `dsy_take` transfers fd + token to destination and
    releases the source stream lease; `dsy_clear` cancels/releases any active
    attempt/token, closes fd if needed, frees flight/q, resets all D2 flags and
    stream state; double close/clear is safe and backends report zero
    release rejects in tests.
  - Stale/clear/verdict stale on active attempts cancels without further
    writes (mutated fd closed abortively by engine/cancel path where
    applicable); session `d2_flow`/`d2_replayable`/`fin_want`/
    `d2_fin_failed` reset on flow open/clear/close.
- **D1 policy/manual/legacy untouched**: D1 candidates continue through the
  same policy stream/adapter; manual D1 pinned and manual D2 paths never set
  `g_rt`/policy mode and keep their own ownership/argv/no-policy behavior;
  legacy Auto without the switch never enters policy code.

### 7.4 Stack/dialer redial re-arm contract (`699567a`)

WP4 re-audit on `f07ea63` found that returning `SEND_REDIAL` directly from
`due` on a fresh connection with no due watch (`c->fm_wait == 0`) left the
replayed connection with no timer armed after the connector replayed the
first flight, so a `PH_PLAYED` trial/retry/fallback deadline or further
raw/D2 attempt steps could stall.  `699567a` fixes this in
`src/tunvless/src/tunnel/stack.c` (`conn_redial`): after successful
`conn_submit`, it clears `c->no_due = 0` and sets
`c->fm_wait = g_dl->ops->due ? 2 : 0`.  Thus a redial from `due`/read/send
re-arms the loop's due watch once the connector finishes and the live loop
calls the dialer's `due` again (e.g. `next_ms = 40` then clearing when due
reports no timer).  The committed `tunnelmatch` regression
`t_due_redial_rearms_loop_watch` uses copied tk ops with a custom `due`
(send→due returns `SEND_REDIAL` with `fm_wait == 0` before the fix) and
asserts `fm_wait == 2` immediately after redial, due calls 1→2→3, the 40 ms
re-arm/clear behavior and no extra calls; the old stack fails that check
(`due calls 1 phase 1 pending 0 fd 34 fm_wait 0`) and the fixed stack passes
it.  `tunnelmatch` reported 1142 checks ok plus one known pre-existing
Alpine-only failure (`no connector threads: SYN refused, no SYN-ACK sent`);
all other stack/due/redial checks pass (see `PR-6-TEST-MATRIX.md`).

## 8. Memory budgets and caps (actual constants at 940e01f)

These are structural/accounted limits, not RSS measurements; allocator
metadata, small control headers, TLS/pthread runtime overhead and kernel
socket buffers are outside the accounted numbers.  Never claim
`RSS <= reservation`.

Startup policy load uses `pol_io_read_stream_file` with one-item transient
staging bounded by `staging_cap` (default `POLICY_IO_STAGING_CAP = 4 MiB`;
one valid entry/item is far smaller) plus one fixed `POLICY_IO_BUF = 16 KiB`
read buffer and small fixed comparison state, so the peak during reload is the
policy live pool plus one transient item rather than a full-document staging
copy plus a live deep copy.  `test_large_policy_reload_roundtrip` in
`f07ea63` saves/reloads 600 hosts × 46 TCP D1 candidates (reported live
2,092,824 B; `.policy` file 2,338,031 B) successfully.

| Component | Constant / bound | Value | Source |
| --- | --- | --- | --- |
| Policy live pool | `POLICY_LIVE_CAP` | 4 MiB | `dsypolicy.h` |
| Retained COW/saver snapshots | `POLICY_SNAPSHOT_CAP` | 1 MiB | `dsypolicy.h`, `dsypolicy_io.h` |
| Policy entries / intro keys / intro IDs per key | `POLICY_MAX_ENTRIES`, `POLICY_MAX_INTRO_KEYS`, `POLICY_MAX_INTRO_IDS` | 1024 / 128 / 32 | `dsypolicy.h` |
| Baseline IDs / opaque ID max / key / token / reason | `POLICY_MAX_BASELINE`, `POLICY_ID_MAX`, `POLICY_KEY_MAX`, `POLICY_TOKEN_MAX`, `POLICY_REASON_MAX` | 256 / 128 / 288 / 15 / 24 (incl. NUL) | `dsypolicy.h` |
| Hosts per entry / core hostkey | `POLICY_HOSTS_MAX`, `POLICY_HOSTKEY_MAX` (core) | 8 / 96 (wire 1..95) | `dsypolicy.h`, `dsypolicy_io.h` |
| Concurrency / local cooldown / TTL | `POLICY_MAX_CONCURRENT`, `POLICY_ACT_GLOBAL`, `POLICY_ACT_MAX`, `POLICY_LOCAL_COOLDOWN_MS`, `POLICY_TTL_S` | 2 per key / 32 global / 64 slots / 60 s / 86400 s | `dsypolicy.h` |
| Policy file max / strict read buffer / staging cap | `FIRC_POLICY_FILE_MAX`, `POLICY_IO_BUF`, `POLICY_IO_STAGING_CAP` | 16 MiB / 16 KiB / 4 MiB (one-item transient staging in runtime streaming reader; full-doc staging only in retained `pol_io_read_file` for codec tests/encoder) | `policy_file.h`, `dsypolicy_io.h` |
| Wire stats per entry | `POLICY_FORMAT_MAX_STATS` (io.h) vs core (dsypolicy.h) | 1024 wire structural / 256 core | `dsypolicy_io.h`, `dsypolicy.h` |
| Saver thread stack | `POLICY_SAVER_STACK`, `POLICY_SAVER_STACK_ATTR` | hard 64 KiB / attr 60 KiB | `dsypolicy_io.h` |
| Saver save interval | `POLICY_SAVE_INTERVAL_S` | 600 s | `dsypolicy_io.h` |
| `.desync` import work block / max file / entries | `DSYMEM_IMPORT_BUF` + 8 KiB dup index; `DSYMEM_IMPORT_FILE_MAX`; `DSYMEM_IMPORT_MAX_ENTRIES` | 16 KiB + 8 KiB = 24 KiB; 32 MiB; 1024 | `dsymem.h` |
| Learner workers / stacks / queue / backoff names | `DSYL_WORKERS`, `DSYL_STACK`, `DSYL_JOBS`, `DSYL_BACKOFF_NAMES` | 2 / 128 KiB each / 16 / 128 | `dsylearn.h`, `dsylearn.c` |
| Learner token bucket / trial / hello / provider plan | `DSYL_BURST_MT`, `DSYL_TOKEN_MT`, `DSYL_RATE_MT_PER_MS`, `DSYL_TRIAL_MS`, `DSYL_HELLO_CAP`, `DSYL_POLICY_PLAN_MAX` | 8000 mt / 1000 mt / 4 mt per ms / 5000 ms / 4096 B / 128 items | `dsylearn.c`, `dsylearn.h` |
| Learner total PR-6 budget | design/PR-6 gate (no single compile cap) | ≤ 512 KiB (2×128 KiB stacks + state/hello/etc.) | design/PR-6 report |
| D2 policy attempt pool | `D2_POOL_BYTES` | 1 MiB, separate from policy/saver/learner | `d2.h`, `dsypolicy_rt.c` |
| D2 attempt quotas / steps / quantum | `D2_FLIGHT_MAX`, `D2_PLAN_MAX`, `D2_STEPS_MAX`, `D2_QUANTUM_BYTES`, `D2_QUANTUM_FRAMES` | 64 KiB / 16 KiB / 256 / 32 KiB / 16 | `d2.h` |
| D2 raw lease bytes / leases / fds | `D2_RAW_LEASE_BYTES`, `D2_RAW_LEASES`, `D2_RAW_FDS` | 512 KiB / 8 / 8 | `d2.h` |
| D2 collect/admission/raw deadline | `D2_COLLECT_TIMEOUT_MS`, `D2_ADMIT_WAIT_MS`, `D2_ADMIT_RETRY_MS`, `D2_RAW_ATTEMPT_DEADLINE_MS` | 250 ms / 1000 ms / 50 ms / 1000 ms | `d2.h` |
| Supervisor registry ledger | `FIRC_ADMIT_REGISTRY_BUDGET` | 4 MiB sum of live/launch-not-reaped reservations | `tunadmit.h` |
| Supervisor D2 set / transport / cache | `FIRC_ADMIT_D2_SET_MAX`, `FIRC_ADMIT_TRANSPORT_MAX`, `FIRC_TUNSNAP_CACHE_MAX_BYTES`, `FIRC_TUNSNAP_MAX_BYTES`, `FIRC_TUNSNAP_CACHE_MAX_GENERATIONS` | 512 KiB / 2 MiB / 4 MiB / 2 MiB / 2 generations | `tunadmit.h`, `tunsnap.h` |
| PR-1 registry snapshot limits | entries / D2 docs / serialized wire / per-D2 strategy | 103 / 32 / 2 MiB / 64 KiB | `strategy_limits.h` |
| Control row / policy text buffers | `FIRC_TUN_LINE_MAX`, `FIRC_POLICY_TEXT_MAX`, `FIRC_TUN_DSY_KEEP` | 1024 B / 240 B / 32 rows | `tunproto.h`, `tunsup.h` |

## 9. Relationship to PR-4/PR-5 documents

`PR-4-CONTRACT.md`/`PR-4-TEST-MATRIX.md`/`PR-4-PROVENANCE.md` remain the
historical PR-4 flow-only record at `64ddf65`/`3da2b85`, and
`PR-5-CONTRACT.md`/`PR-5-TEST-MATRIX.md`/`PR-5-RAW-PROVENANCE.md` remain the
raw-execution record at `dabb3fb`.  PR-6 is additive and non-production:
manual D2 uses the frozen PR-4/5 CLI/snapshot/B-4/engine contracts, legacy
Auto remains the PR-4/5/PR-3 D1 `.desync` behavior, and PR-6's policy mode
reuses the same snapshot FD 198 decoder, engine/raw attempt contract, and
supervisor B-4 ledger/last-good machinery without changing them.

## 10. Explicit limitations and gaps (honest, not claims of completion)

- **D2 active probing / PR-7:** there is no D2 probe adapter; every D2
  candidate has `POL_CAND_CAN_PROBE` clear; `rt_prov_sweep_plan` keeps only
  D1 candidates; lazy learner worker start does not exist (learners still
  start only when a fallback mark is configured); IPv6 probe targets are not
  implemented.  Mandatory P1 probe-only fairness, no-fallback D2 probing,
  and D2 probe scratch/IPv6 target decisions are PR-7.  The PR-6 P0 live-intro
  placement exists in the policy core and is unit-tested, but production
  `run_desync_policy` passes `p0_live_intro = 0` (NO_LIVE_INTRO): fresh
  policy-mode Auto has no active mechanism to try a new D2 candidate after
  slot 0; D2 live execution runs when policy stats/learned state (for example
  imported `.policy` stats or observed wins) place a D2 candidate in the
  stream.  `dsypolicyd2livematch` demonstrates the live D2 path with a
  preselected D2 win.
- **Production default Auto:** remains legacy Desync1 behind the
  non-production `FIRC_DESYNC_POLICY=1` switch until mandatory PR-7
  probe-only and target-device RSS/HWM/CPU/cycle gates pass (R-10/M5/M9/M10);
  no default-switch commit exists in PR-6.
- **PR-5 same-profile architecture gap:** a single D2 profile mixing
  `tlsrec`/`split` with raw stages (`fake`/`multisplit`/`multidisorder`)
  remains `UNSUPPORTED` from PR-5.  In PR-6 it is rejected by
  `d2_raw_ir_check` and marked `D2POLICY_LOCAL_RAW_UNSUPPORTED` (candidate
  flag 0, unselectable) in the policy view; it is not executed live.
- **Fresh-profile `keys` accounting difference:** policy-mode `dsy` rows emit
  `keys = pol_accounting.entries` (live policy table entry count), while
  legacy D1 emits `dsymem_keys()` (entries passing `listed()`/TTL filter).
  Decisions/stats mirror D1, but the displayed `keys` number can differ in a
  fresh policy profile.
- **Clear failure reset ordering:** on a running policy clear, after
  `pol_clear_begin` succeeds the child emits `dsy reset` before waiting on the
  saver clear barrier; if the durable save later fails, the backend has
  already cleared stored rows on `dsy reset` and then reports the clear error
  (`policy_op` false + `policyError`), and `policy_clear_finish` only clears
  rows/keys on ok (rows are cleared by either confirmed `ok:true` or a child
  `dsy reset`).  Swagger/README state rows clear on confirmed ok or child
  `dsy reset`; this ordering is a behavior note, not a guarantee that a failed
  clear preserves rows.
- **Stopped tombstone fsync is synchronous in the HTTP loop path:** the
  stopped policy Auto clear calls `firc_policy_write_tombstone_ops` directly
  from `handle_desync_clear` on the loop thread; slow/blocked filesystems can
  block the daemon loop for the duration of temp write/fsync/rename/dir fsync.
  Running-child clearing is asynchronous/deferred, but the child’s saver
  barrier wait runs on the stdin control thread (off the stack event loop).
- **Conservative clear timeout/child death:** timeout (5 s default), child
  exit, tunnel stop, or stop during a queued clear all report
  `durabilityUnknown:true` and never 204 because the child may have renamed
  before vanishing; this is intentionally conservative and may report unknown
  even when no rename happened.
- **Parser acceptances not produced by the child:** `parse_dsy_d1` accepts
  QUIC slot IDs 25..45 (bound is global `FIRC_DSY_ID_MAX=45`), while the child
  emits only TCP 0..45 and QUIC 0..24.  The backend API drops a stored D2 row
  with an empty `strategyId` without a diagnostic log; strict
  `parse_dsy_d2` requires non-empty `strategyId` and the child emitter
  suppresses empty IDs, so this is unreachable from conforming PR-6 children.
- **Repeated clears increment generation:** clearing an already cleared/empty
  policy still runs `pol_clear_begin` (`gen++`/`save_gen++`, CLEARED flag) and
  produces a new durable generation; each repeated clear is a full durable
  write and increments `policyDurableGen`.
- **`policy` state “manual”:** accepted by the emitter/parser/API docs, but
  the PR-6 child policy runtime emits only `active`/`error`; manual tunnels
  have no policy runtime and normally omit all policy fields.
- **Combined PR-0 oracle:** `dsyautoref.c`, `desync1-auto-ref.txt`,
  `dsymemgolden.c`, `desync1-memory-v3.bin`, and `desync1-baseline.txt` live
  only on the separate-history `desync2/pr-0-baseline` branch (not in the PR-6
  tree and not merged); combined verification injects those files unchanged
  into a scratch copy.  `dsypolicyrefmatch` in-tree uses an independent
  reference implementation, not the PR-0 files.
- **`.desync` import atime:** import opens `O_RDONLY|O_CLOEXEC` and does not
  write bytes or mtime; normal kernel reads may update atime on some mounts.
- **Platforms/sanitizers/CI:** physical NC-1812 ARM64/MIPS router RSS/HWM/CPU
  and peak-decode measurements are unverified locally; big-endian MIPS runtime
  raw/full e2e is unverified locally (qemu-user cross is not a performance or
  device claim).  In the verification environment used for the reports,
  backend B1 ASan/TSan could not run in the Alpine VM (musl caveats include
  pre-existing `proxy.c` warnings; sanitizers unavailable there).  Verifier
  runs reported tunvless `dsypolicyd2livematch` 429/0 gcc + 2× clang
  ASan/LSan 429/0 (0 leaks/flakes), `dsypolicymemmatch` 649/0 + ASan 0 leaks,
  and on `940e01f` delta clang ASan+LSan rt 182/0, d2live 429/0, mem 649/0
  with no leaks.  New PR-6 tunvless tests are in `UNIT`/`make test` but were
  not added to the `tunvless_cross` qemu test list in
  `.github/workflows/check-c.yml` at `940e01f`.
- **Final verifier on `f6ac34a` + delta on `940e01f` (reported, not rerun by
  docs):** `f6ac34a` strict tunvless build 0 warnings (compat shim scratch
  only), production hashes identical to `905aa58`; `-Werror -Wvla` clean;
  `-Wframe-larger-than=2048` has only pre-existing >2048 frames (`worker_loop`
  56592, `ib_apply` 8672, `sock_soft_close` 4160, `dsy_tick` 18000,
  epoch/fallback/snapshot ~9K, main 2976; policy io/rt 0) and no new >2048
  functions; `ldd`/readelf musl-only; `nm` 0 cJSON/yaml symbols; real policy
  Auto e2e 74/0 with rebuilt `fircd`+`tunvless` (argv/FD198/reserve/await,
  `/state` `policyState` active gen1, D1 row id0/engine/strategy fields,
  running clear 204 durableGen 1→3 cleared `.policy` 4851 B flags=1
  baseline=71 entries=0 CRC `d7d9e4ef`, stopped 23 B tombstone CRC
  `c7bab722`, switch-back/legacy unchanged).  `940e01f` delta: strict
  tunvless build clean (`out/tunvless`; backend unchanged), `dsypolicyrtmatch`
  182/0, `dsypolicyd2livematch` 429/0, `dsypolicymemmatch` 649/0,
  `dsypolicy_rt.c` `-Werror -Wvla -Wframe-larger-than=2048` clean with 0
  >2048 functions, clang ASan+LSan rt 182/d2live 429/mem 649 all no leaks,
  real policy Auto e2e 74/0 unchanged, musl-only/JSON-free.  Verifier logs
  reported at `/tmp/pr6-int-verify/logs-f6ac34a/` and delta logs for
  `940e01f`; no test was rerun by this docs update.
- **CI status:** CI run `50424642404` on `019a4da` finished **FAILURE with
  10/11 jobs SUCCESS**: Build/test/sanitize (host), Desync2 flow-only netns
  e2e, Desync2 PR-5 raw netns e2e, Unit tests big-endian mips (qemu-user),
  tunvless cross (aarch64/mipsel/mips), Differential/regression, API
  reference, and Cross-build skeleton (mipsel) all succeeded.  The only
  failure was the `tunvless` job at unit-test compile due glibc `-Werror`
  warnings in `dsymemimportmatch.c` (`(void)truncate` `warn_unused_result`
  and `char p[256]` snprintf), which skipped its ASan/e2e steps; `f6ac34a`
  fixes those test warnings and affected tests pass.  **A new final CI run on
  `940e01f` + docs has NOT YET BEEN RUN — PENDING (not yet dispatched on
  final HEAD + docs).**  No final CI green claim is made.
- **Audit status:** all follow-up audits are **GO**: T1+B1 independent audit
  follow-up on `f07ea63`/`019a4da` is **GO** (all four prior blockers fixed;
  scratch repros/differential 5167 checks ASan+UBSan+LSan clean; residual
  notes: no committed direct streaming-reader tests beyond runtime tests
  (non-blocking), signal-owned main parks on stop_waiter `_exit` safe,
  failed running clear emits `dsy reset` before durability documented, WP4
  signal-owned shutdown D2 pool/arena note checked separately).  WP4/stack
  follow-up audit on `905aa58` is **GO** (all blockers closed: stack due
  rearm sound across all `SEND_REDIAL` paths and new test catches old code;
  FIN deferral/applied/retry/na-post sound and tests exercise deferred
  `fin_want`; flake fix sound; signal-owned shutdown D2 pool arena assessed
  non-blocking and hardening applied).  Delta re-audit on `940e01f` is
  **GO** (signal path arena valid until `_exit`, post-shutdown pool NULL/stats
  -1 preserved, normal free once, init failures free, no leak/double-free;
  rt 182/0, d2live 429/0, mem 649/0).  `11ba8b3` and this stage-2 docs
  refresh are not yet cherry-picked into integration at doc time; final CI is
  pending.
- **Fixes landed since `f07ea63` (not open limitations):** `699567a` stack
  `conn_redial` due-watch re-arm (`t_due_redial_rearms_loop_watch`), `905aa58`
  client FIN deferral behind held post bytes in non-`PH_D2` `dsy_finish` and
  due ordering (`fin-applied`/`fin-retry`/`fin-na-post`; closes D1
  continuation buffered-post-bytes half-close defect) plus injected-`d2_io`
  close tracking (`fd_closed_via_tio`) eliminating the ASan stale-fd flake,
  test-only `f6ac34a` glibc `-Werror` portability fixes, and `940e01f`
  deferring D2 pool backing-arena free to `dsypolicy_rt_free` (shutdown still
  destroys the pool under `d2_mu` when empty; signal-owned `_exit` path keeps
  arena valid until exit; normal teardown frees once).  Remaining
  PR-7/device/final-CI gates above still apply.
