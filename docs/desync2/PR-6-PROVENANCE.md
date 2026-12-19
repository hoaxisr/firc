# Desync2 PR-6: provenance, commit lineage and fixture record

This record covers the PR-6 unified Auto policy implementation, tests,
frontend prep, backend/API integration, WP4 live D2 execution, and the
subsequent independent-audit and WP4 follow-up fixes on branch
`desync2/pr-6-policy` at final production HEAD
`940e01f9259044eef30495865d7b70ab804cc393`
(`fix(desync2): defer D2 pool arena free to runtime teardown`), a one-file
`dsypolicy_rt.c` change on top of
`f6ac34ae735c705acd272d4e65c0ef2481fc42d9` (test-only glibc `-Werror`
portability; production code identical to
`905aa58aa0ac84051ed3566c915b23edd506d021`).  The integration lineage is
`... d8d4046 -> f07ea63 -> 019a4da (docs cherry-pick of 4e06ac0) -> 699567a
-> 905aa58 -> f6ac34a -> 940e01f`.  The stage-1/stage-2 docs commits on
`desync2/pr-6-docs` (`11ba8b3` and this refresh, on top of `4e06ac0`) change
only `docs/desync2/PR-6-CONTRACT.md`, `PR-6-TEST-MATRIX.md`, and this file;
they change no code, test, fixture, Makefile, README, swagger, workflow, or
plan file.  Behavioral statements and reported counts below refer to
`940e01f` and `f6ac34a` (or the historical `d8d4046`/`f07ea63` facts where
explicitly labeled) and reported verification notes, not to a rerun by the
docs update.

## 1. Commit lineage

PR-6 starts from behavior base `dabb3fb03a714677d59d39f2caee9de5c9d863f2`
(PR-5 raw behavior HEAD).  The linear chain on this branch is:

`dabb3fb -> 1c4e6a3 -> d2ccc79 -> 62482a1 -> 5b56978 -> af2ef14 -> 33c53a3 ->
760585b -> 4269866 -> e864cd8 -> d26489b -> 8f801bd -> 4956c42 -> a554697 ->
0722762 -> d8d4046 -> f07ea63 -> 019a4da -> 699567a -> 905aa58 -> f6ac34a ->
940e01f`

The original documentation-only commits are `4e06ac0` on `desync2/pr-6-docs`
(initial PR-6 docs) and its integration cherry-pick `019a4da` on
`desync2/pr-6-policy`; stage-1 docs `11ba8b3` and this stage-2 refresh sit on
`4e06ac0` in the docs worktree and were not yet cherry-picked into
integration at doc time.

| Commit | Role | Notes |
| --- | --- | --- |
| `dabb3fb03a714677d59d39f2caee9de5c9d863f2` | PR-5 raw behavior base | PR-5 raw execution record; not modified by PR-6 except shared additive surfaces below. |
| `1c4e6a3d4b9e964c88cf402e5c450541acf9a7c1` | PR-6 WP1 pure policy core | `dsypolicy.[ch]`, `dsypolicymemmatch.c`, `dsypolicyrefmatch.c`, Makefile wiring. |
| `d2ccc798ddd0139d051b1b3da54935f4bfed68cf` | PR-6 WP2 policy codec/import/saver/tombstone | `.policy` codec/reader/saver, shared tombstone constants/writer, additive `.desync` import, tests. |
| `62482a1f8f0d3e23db14cb902b6ff3023ad12e15` | PR-6 frontend prep | D2 rows/policy status/durable clear types, UI, mock, unit/E2E tests; locale key. |
| `5b56978f25a75a931c210438b9e8b2ca4bd2913a` | PR-5 docs finalization | Docs-only PR-5 contract/matrix/provenance commit placed in this chain after frontend prep. |
| `af2ef14c1361cc2d5b913707bd93961728facef7` | PR-4/5 CI portability fix | Shell harness, `tunsup`, `fake_tunvless.sh`, `test_tunsnap`; not PR-6 policy behavior. |
| `33c53a3db748edc425de9bb0974623eb7e7a2159` | Raw netns harness POSIX-sh FD 198 fix | `run-raw-netns.sh` only. |
| `760585ba7d663f13cfd8f98b812621a9fcb9c4e6` | Run-netns helper exec so harness PID is tunvless | `run-netns.sh` only. |
| `426986603ed8489b23bbfd970f6fa200885343fb` | Raw netns helper exec so harness PID is tunvless | `run-raw-netns.sh` only. |
| `e864cd82b410baf829634ac31fab237488ef8125` | TCP queue macro collision fix | `d2caps.[ch]`, `d2raw.c`, `d2capsmatch.c`, `d2rawmatch.c`. |
| `d26489b45fa4d1e30db81fa36edc4fb951c21cb3` | Stabilize supervisor tests on qemu-user/host GCC | `tunsup.[ch]`, `test_tunrun.c`, `test_tunsup.c`. |
| `8f801bd4d9f8dd577a398cb55a3749f3a0ee3a64` | PR-6 T1 tunvless integration | D1 policy Auto adapter/learner provider/runtime/control/rows/D2 candidate views; original pre-rebase commit `3730ca252758ec837d3f76b90d2316f06ce8a0e7` (child of `62482a1`). |
| `4956c42509d088d76108bf2c21219c8b15309113` | PR-6 B1 backend integration | Policy Auto launch, events parsing, X-04 rows/API fields, deferred durable clear/tombstone, cleanup, README/swagger, backend tests; original pre-rebase commit `a028f05d3b1d05d12068cb38154c33ef7de7536f` (child of `62482a1`). |
| `a554697f60b5eeb8d4b701566dfa4730a1e06119` | Strategy test UAF fix | One-line ordering fix in `test_tunnel_strategy.c` for sanitizer cleanliness. |
| `07227624e4850d7467cb64bc85c28d13a5e66d50` | PR-6 defect fix | Preserve promoted overlap policy state and defer orphan `.policy` sweep until child gone/reaped; tests/fake child. |
| `d8d4046adb016f347bd0caf2e60afe4e6b1455d9` | PR-6 WP4 live D2 Auto | Live D2 execution in policy Auto, separate D2 pool + shared raw ledger, CAN_PLAY flags, loopback D2 live test; original pre-rebase commit `e8a8bbc3f6168c2a6932483c7d0ca46b30f7495c` (on `desync2/pr-6-tunvless`, child of `8f801bd`). |
| `f07ea6353081e6836a997ee09b99b7a86d539f9e` | PR-6 audit fixes | Child of `d8d4046`: streaming policy load (`pol_io_read_stream_file`/`POL_IO_READ_SINK`), signal/main shutdown ownership + concurrent shutdown wait, clear cap retry with snapshot release, `pol_free` leak fix, WP4 wall-clock cooldown, deferred-redial removal, deferred client FIN preservation; tests extended. |
| `019a4daf04a3923ed6f15cca623380aaf1458415` | Initial PR-6 docs cherry-pick | Child of `f07ea63`: cherry-pick of docs commit `4e06ac0` (`PR-6-CONTRACT.md`, `PR-6-TEST-MATRIX.md`, `PR-6-PROVENANCE.md` only); fork branch `desync2/pr-6-policy` pushed here initially. |
| `699567a4e3510a7c1eb1ef0130a46f0ed0fe7022` | WP4 re-audit fix: stack due re-arm | Child of `019a4da` (code only): `stack.c conn_redial` clears `c->no_due` and sets `c->fm_wait = g_dl->ops->due ? 2 : 0` after successful `conn_submit`; `tunnelmatch` regression `t_due_redial_rearms_loop_watch`. |
| `905aa58aa0ac84051ed3566c915b23edd506d021` | FIN deferral behind held post bytes + test hardening | Child of `699567a` (code + tests): non-`PH_D2` `dsy_finish` records `fin_want` and calls `dsy_flush_fin_if_idle`; `dsy_due_core` flushes post bytes then FIN in `PH_PASS`/`PH_PLAYED`/`PH_RELAY`/`PH_SEAL`; closes D1 continuation buffered-post half-close defect; adds `fin-applied`/`fin-retry`/`fin-na-post` and injected `d2_io` close tracking `fd_closed_via_tio` (ASan flake fix). |
| `f6ac34ae735c705acd272d4e65c0ef2481fc42d9` | Test-only glibc `-Werror` portability | Child of `905aa58`; production code identical to `905aa58`.  Fixes `(void)truncate` `warn_unused_result` and `char p[256]` snprintf in `dsymemimportmatch.c`/`dsypolicyiomatch.c` plus `p[512]` in `dsypolicylearnmatch.c`. |
| `940e01f9259044eef30495865d7b70ab804cc393` | D2 pool arena teardown deferral (final production HEAD) | Child of `f6ac34a`, one file (`src/tunvless/src/desync/dsypolicy_rt.c`, +5/-4): shutdown under `d2_mu` still calls `d2_pool_destroy`/`d2_pool_inited=0` when `live_blocks == 0`, but removes `free(rt->d2_arena)`/NULL so the backing arena is freed only in `dsypolicy_rt_free` (skipped on signal-owned `_exit` path; normal teardown frees once after `stack_run` joins). |
| this docs commit | PR-6 docs stage-2 refresh | On top of stage-1 `11ba8b3` (itself on `4e06ac0`) on `desync2/pr-6-docs`; updates only the three PR-6 docs for `940e01f`/`f6ac34a`/`699567a`/`905aa58`/verifier/CI/audit facts; no code/test/fixture/build changes; stage-1/stage-2 docs not yet cherry-picked into integration at doc time. |

### 1.1 Original/side-branch commits and base anomalies

- `3730ca2` (T1) and `a028f05` (B1) were produced on top of `62482a1`,
  before the PR-5 docs/portability follow-up chain (`5b56978`..`d26489b`).
  The integrated T1 `8f801bd` and B1 `4956c42` sit on the rebased chain
  (`d26489b` parent) and include the integrated state; original `a028f05` is
  still referenced by branch `desync2/pr-6-backend`.  `3730ca2` is reachable
  as a commit object but not contained in the rebased branch chain.
- WP4 original `e8a8bbc` sits on `desync2/pr-6-tunvless` as a child of
  `8f801bd` (before B1 `4956c42`, UAF fix and `0722762`); integrated WP4
  `d8d4046` is a child of `0722762` and includes backend policy tests/fixes
  in the same tree.  `f07ea63` is a child of `d8d4046`; docs cherry-pick
  `019a4da` is a child of `f07ea63`; `699567a` is a child of `019a4da`,
  `905aa58` is a child of `699567a`, `f6ac34a` is a child of `905aa58`
  (production tree identical to `905aa58`), and `940e01f` is a child of
  `f6ac34a` (one-file `dsypolicy_rt.c` change); the docs worktree stage-1
  `11ba8b3` and this stage-2 commit sit on `4e06ac0` on
  `desync2/pr-6-docs`.
- **PR-0 baseline is a separate history line.**  `desync2/pr-0-baseline` is
  at `743eff32b69763525c57c6ad89f45d6b5d751fd0`; `git merge-base --is-ancestor
  desync2/pr-0-baseline 940e01f` is false.  PR-0 files (`dsyautoref.c`,
  `desync1-auto-ref.txt`, `dsymemgolden.c`, `desync1-memory-v3.bin`,
  `desync1-baseline.txt`) are not in this tree and are not merged/pushed into
  PR-6.  Combined PR-0 oracle verification injected those files unchanged
  into a scratch combined tree (reported on `d8d4046`, not rerun on
  `f6ac34a`/`940e01f`); outputs/hashes are listed below and in
  `PR-6-TEST-MATRIX.md` §4.2.
- `5b56978` is a docs-only PR-5 docs finalization commit placed after PR-6
  frontend prep in this branch's commit order; PR-5 behavior remains at
  `dabb3fb`.  The subsequent six commits (`af2ef14`..`d26489b`) are
  portability/supervisor-test fixes shared with PR-4/5; they are carried in
  this chain so the PR-6 tree builds/tests on the current CI hosts.
- Snapshot fixtures are inherited unchanged from PR-4/5 (hashes below); PR-6
  adds no new snapshot fixture.  Test fixtures for PR-6 are generated in test
  temp dirs or built in-memory (`.policy`/TOMBSTONE tests, fake child, loopback
  sockets).

## 2. License, originality and dependencies

FIRC is licensed under GPLv3; nothing in PR-6 changes the license or adds a
new production runtime dependency.

- All PR-6 policy, IO/codec/saver, import, adapter, runtime, backend, API,
  frontend, test, tool and documentation files were written as original FIRC
  implementation for PR-6 (or are existing FIRC files modified for PR-6).
- Desync1 formula behavior in `dsypolicy.c` was derived from the existing
  FIRC Desync1 sources (`dsymem.c`/`dsycat.c`/`dsylearn.c`) and design
  documents, but implemented independently without referencing or linking
  `dsymem` internals/record/rank/sweep functions from the policy core; the
  legacy Desync1 engine/tables/blobs were not changed.
- No source code, presets, blobs, assets, test vectors or files were copied
  from awgm-box, sing-box, Zapster/Zapret, Flowseal or any other external
  project; no upstream project name is used as FIRC branding.
- `tunvless` remains JSON-free: `src/tunvless/Makefile` adds the policy
  sources (`dsypolicy.c`, `dsypolicy_io.c`, `dsypolicy_rt.c`,
  `dsyadapter_d1.c`) and `DESYNC2_POLICY_SRC` (`d2policy_adapter.c`) to the
  production source list and unit tests; no cJSON, libyaml, or D2 JSON
  compiler (`d2.c`, `catalog.c`, `json_strict.c`) enters `tunvless`.
  Backend `fircd` continues to use its existing cJSON; `policy_file.h` /
  `tunpolicy.c` are plain C (no cJSON).  WP4's `ldd`/`nm` JSON-free tunvless
  check was reported by the WP4 agent; no committed `nm`/symbol gate exists.

## 3. File inventory by work package

### 3.1 WP1 pure policy core (`1c4e6a3`)

- `src/tunvless/src/desync/dsypolicy.h` — public policy constants, candidate
  descriptor, result types, open/load/stream/learner/rows/COW snapshot
  contracts.
- `src/tunvless/src/desync/dsypolicy.c` — independent D1-compatible policy
  core: sparse entries, keys/normalization, weights/rank/learned/sweep/
  record/levels/eviction/TTL, streams/leases/generation/stale, intro ledger,
  local cooldown, COW snapshots/accounting, load staging, epoch/clear/
  fallback/save hooks, rows.
- `src/tunvless/tests/dsypolicymemmatch.c` — core unit suite (reported 649).
- `src/tunvless/tests/dsypolicyrefmatch.c` — independent reference
  differential suite (reported 2736); notes PR-0 oracle files are on the
  separate branch and not vendored.
- `src/tunvless/Makefile` — adds core/test build rules.

### 3.2 WP2 codec, import, saver and tombstone (`d2ccc79`)

- `src/backend-c/include/firc/policy_file.h` — shared `.policy` v1
  constants, result enum, TOMBSTONE encoder/writer prototype.
- `src/backend-c/src/tunnels/tunpolicy.h`, `tunpolicy.c` — minimal shared
  TOMBSTONE encoder/CRC/atomic writer with injectable fs table; added to
  `src/backend-c/Makefile` `TUNNELS_SRCS`.
- `src/backend-c/tests/unit/test_policy_file.c` — 10 tombstone writer tests.
- `src/tunvless/src/desync/dsypolicy_io.h`, `dsypolicy_io.c` — `.policy`
  wire format/limits, streaming writer/canonical encoder, strict two-pass
  reader, unknown-ID filter, EWMA helpers, CRC, COW saver thread with clear
  barrier/cancel/initial/final saves and error distinctions.  `f07ea63` adds
  the runtime streaming reader `pol_io_read_stream_file`,
  `pol_io_stream_ops_t`, and `POL_IO_READ_SINK` here while retaining
  `pol_io_read_file` for codec tests/encoder (see §3.8).
- `src/tunvless/src/desync/dsymem.h`, `dsymem.c` — additive strict read-only
  `.desync` v3 import API (`dsymem_import_read`, visitor/hooks; legacy code
  above untouched, only new code appended).
- `src/tunvless/tests/dsypolicyiomatch.c` (reported 368),
  `dsypolicyiofaultmatch.c` (377), `dsymemimportmatch.c` (301) — codec,
  saver fault and import tests.
- `src/tunvless/Makefile` — links IO/import tests and new unit entries.

### 3.3 Frontend prep (`62482a1`)

- `src/frontend/src/types.ts` — `PolicyState`, `PolicyFields`,
  `TunnelState` optional policy fields, `DesyncClearErrorBody`.
- `src/frontend/src/modules/tunnels/desync.ts` — D2 row normalization,
  row identity, D2 detection/engine helpers.
- `src/frontend/src/modules/tunnels/strategies.ts` — `normalizePolicyFields`,
  `policyStatusOf` (`/state` primary, `/desync` fallback), `policyErrorText`,
  `SELECTABLE_ENGINES` includes `desync2`.
- `src/frontend/src/modules/tunnels/tunnels.svelte.ts` — deferred clear
  handling (no early table clear, spinner state, error body/durability
  warning, mock validation), `/desync` policy status capture.
- `src/frontend/src/modules/tunnels/components/DesyncSection.svelte` — D2 row
  attributes/keying, policy error alert, clear spinner/aria-busy, clear error
  and durability warning, retry after failure.
- `src/frontend/src/locales/ru.json` — one new durability-warning key.
- `src/frontend/dev/backend-mock.ts` — D2 rows, policy status/error scenarios,
  clear failed/durability-unknown/delay scenarios, durableGen updates.
- `src/frontend/tests/unit/{desync,tunnels-store,tunnels-strategies}.test.ts`,
  `src/frontend/tests/e2e/tunnels-desync.spec.ts`,
  `src/frontend/tests/e2e/pages/TunnelsPage.ts` — unit/E2E prep coverage.

### 3.4 T1 tunvless integration (`8f801bd`, orig `3730ca2`)

- `src/tunvless/src/desync/dsyadapter_d1.[ch]` — D1 result/observation
  classification helpers.
- `src/tunvless/src/desync/dsypolicy_rt.[ch]` — policy runtime init/load/
  import/initial save wait/status events/rows/control helpers/learner
  provider hooks/shutdown; extended in WP4 with D2 pool/ledger/hooks, in
  `f07ea63` with streaming load callbacks, shutdown state/cv, and clear cap
  retry, and in `940e01f` with D2 pool backing-arena free deferred to
  `dsypolicy_rt_free` (see §3.8, §3.9).
- `src/tunvless/src/desync/dsydial.c`, `dsydial.h` — policy-mode stream
  lifecycle, D1 adapter integration, row/tick/save/epoch/clear/fallback/
  shutdown delegation, policy runner (`desync_tunnel_run_policy`,
  `desync_tunnel_clear_seq`), D2 live execution (WP4 additions later).
- `src/tunvless/src/desync/dsylearn.c`, `dsylearn.h` — provider seam
  (`dsyl_provider`, `dsyl_probe_item`, `dsylearn_start_provider`,
  `dsylearn_policy_epoch`, `dsylearn_policy_clear`), provider sweep, legacy
  start retained.
- `src/tunvless/src/desync2/d2policy_adapter.[ch]` — registry FD load helper
  and D2/D1 candidate view builder, local classification, diagnostics; WP4
  later sets CAN_PLAY and wires live D2.
- `src/tunvless/src/main.c` — `--desync-policy` parsing/conflicts/usage,
  `run_desync_policy`, policy ready/map-policy hooks, snapshot FD handling.
- `src/tunvless/src/control.[ch]` — `ctl_emit_dsy_row`, `ctl_emit_policy`,
  `ctl_emit_policy_op_clear`, `ctl_dsy_row` struct, row truncation/escaping.
- `src/tunvless/src/ctlnodes.[ch]` — clear-seq hook, `clear <seq>` strict
  uint64 parser, `ctlnodes_set_clear_seq_hook`.
- `src/tunvless/Makefile` — policy runtime/adapter sources, unit suites,
  test link rules.
- New tests: `ctlnodesseqmatch.c` (7), `d2policy_adaptermatch.c` (86),
  `dsyadapter_d1match.c` (95), `dsypolicyctlmatch.c` (26),
  `dsypolicyd1match.c` (167), `dsypolicylearnmatch.c` (21),
  `dsypolicylivematch.c` (30), `dsypolicyrtmatch.c` (151 at T1; 182 after
  `f07ea63` additions).

### 3.5 B1 backend integration (`4956c42`, orig `a028f05`)

- `src/backend-c/include/firc/tunnels.h` — `firc_tunnel_policy_path`,
  `firc_tunnel_policy_enabled`.
- `src/backend-c/include/firc/tunnels_api.h` — `tun_clear_call_t *clear` in
  API context.
- `src/backend-c/include/firc/tunproto.h`, `src/backend-c/src/tunnels/tunproto.c`
  — `FIRC_TEV_POLICY`/`FIRC_TEV_POLICY_OP`, policy/policy_op fields,
  X-04 `dsy` engine/strategy/legacy-slot fields, strict D1/D2 parsers.
- `src/backend-c/include/firc/tunrun.h`, `src/backend-c/src/tunnels/tunrun.c`
  — `firc_desync_clear_rc_t`/`firc_desync_clear_result_t`,
  `firc_tunrun_desync_clear_begin/cancel`, policy auto running/status,
  tombstone path, test seams for policy fs/clear timeout, on_reap sweep
  (later `0722762`).
- `src/backend-c/include/firc/tunsup.h`, `src/backend-c/src/tunnels/tunsup.c`
  — policy auto launch branch/argv/empty strategy marker, policy event
  state/error/gen storage, overlap child policy state hold/promotion,
  `firc_tunsup_policy_clear/cancel/auto_child/status`, seq allocation/ack/
  timeout/child-exit handling, clear test seam; `firc_tunsup_has_child` used
  by sweep guard.
- `src/backend-c/include/firc/tunsubs.h`, `src/backend-c/src/tunnels/tunsubs.c`
  — `.policy`/`.policy.tmp.<pid>.<tid>` stale cleanup; `sweep_live` with
  policy keep callback (later `0722762`).
- `src/backend-c/src/tunnels/tconfig.c` — `firc_tunnel_policy_path`,
  `firc_tunnel_policy_enabled` (`FIRC_DESYNC_POLICY` exact `"1"`).
- `src/backend-c/src/api/tunnels.c` — optional policy fields helper,
  deferred `firc_http_res_defer` clear call state, `write_policy_clear_error`/
  `policy_clear_error_body`, client-left cancel, manual/legacy/policy clear
  branching, stopped tombstone mapping, `/desync` mixed D1/D2 row
  serialization and enrichment, `/state` policy fields.
- `src/backend-c/tests/unit/fixtures/fake_tunvless.sh` — policy flags/events,
  clear seq ack/error-kind modes, overlap/prepared holds, policy state env
  vars.
- Tests: `test_policy_file.c` (new, 10); `test_tunproto.c` (+4 policy/D1/D2
  tests to 59), `test_tunsubs.c` (+2 to 44), `test_tconfig.c` (+1 to 126),
  `test_tunrun.c` (to 205), `test_tunnels_api.c` (to 107), `test_tunsup.c`
  (to 209, incl. policy-auto and overlap/rollback/clear tests).
- `README.md`, `docs/swagger.yaml` — policy-mode Auto behavior, `.policy`
  lifecycle/downgrade/clear/removal, optional policy fields, X-04 rows,
  `PolicyClearErrorRes`, 204/500/503 documentation.

### 3.6 Test UAF fix (`a554697`) and defect fix (`0722762`)

- `a554697`: `src/backend-c/tests/unit/test_tunnel_strategy.c` moves
  `firc_strategy_snapshot_host_free(host)` after its last use (test only).
- `0722762`:
  - `tunsup.c`: overlap child `d2_new_t` carries `policy_state/policy_error/
    policy_has_durable_gen/policy_durable_gen`; `d2new_on_out_line` captures
    `FIRC_TEV_POLICY` before `d2_prepared`; `d2_promote_secondary` copies held
    state into the slot.
  - `tunsubs.c/.h`: `firc_tunsubs_sweep_live(s, all, keep_policy, ud)` and
    `firc_tunsubs_policy_keep_fn`; `policy_stale` consults keep callback for
    orphan `.policy`.
  - `tunrun.c`: `keep_live_policy` uses `firc_tunsup_has_child`; both
    `on_reap` and `apply` sweep use `sweep_live` with the guard so a removed
    tunnel's `.policy` survives until the child is gone/reaped.
  - `test_tunrun.c` (`removed_policy_child_keeps_policy_until_reaped`) and
    `test_tunsup.c` (`policy_auto_overlap_promotion_keeps_policy_state`) cover
    both fixes; fake child extended.

### 3.7 WP4 live D2 Auto (`d8d4046`, orig `e8a8bbc`)

- `src/tunvless/src/desync2/d2policy_adapter.h/.c` — D2 locally available
  candidates get `POL_CAND_CAN_PLAY`; `POL_CAND_CAN_PROBE` stays clear (PR-7);
  raw missing-caps/unsupported remain viewable with flags 0;
  `d2_live_adapter_pending` always 0; candidate builder/order unchanged.
- `src/tunvless/src/desync/dsypolicy_rt.h/.c` — runtime-owned 1 MiB D2 pool
  arena + `d2_pool_t`, shared `d2_lease_ledger_t` (512 KiB/8 leases/8 fds),
  `d2_mu`, injectable `d2_io`/`d2_raw_ops`/`d2_raw_rng` hooks via
  `dsypolicy_rt_init_ex`/`dsypolicy_rt_d2_set_hooks`, pool/ledger accessors,
  pool stats, pool teardown on shutdown/free (since `940e01f`, shutdown
  destroys the pool under `d2_mu` when empty but the backing arena is freed
  only in `dsypolicy_rt_free`, i.e. skipped on the signal-owned `_exit` path;
  see §3.9).
- `src/tunvless/src/desync/dsydial.c` — WP4 live D2 state in `struct dsy_sess`
  (`d2att`, compact raw lease token fields, `flight_hello_n`, `d2_flow`,
  `d2_replayable`, `fin_want`, `d2_fin_failed`; the original
  `d2_fm_armed`/`d2_redial_pending` fields were later removed by `f07ea63`),
  `dsy_release_raw_lease`, `dsy_close_fd` (TCP fd close before raw lease
  release), `dsy_d2_prepare_flight`/`release_attempt`/`apply_local_error`/
  `process_result`/`begin`/`server_first`/`applied_fail`/`stale_cancel`/
  `step_once`, D2 candidate selection in `dsy_play_current_policy`,
  post-first-flight buffering/replayability rules in `dsy_send_core`, FIN
  handling, stale checks, read/due integration, cleanup in
  take/close/clear, D2 io shutdown use.
- `src/tunvless/Makefile` — links `dsypolicyd2livematch`, includes
  `d2policy_adapter` in policy test links and `d2_raw`/`d2caps` deps.
- `src/tunvless/tests/dsypolicyd2livematch.c` — new 10-scenario real-loopback
  policy D2 live suite at WP4 (reported 287/0; extended by `f07ea63` to 12
  scenarios incl. `fin-local`/`fin-na`, reported 337/0; extended by `905aa58`
  to 15 scenarios incl. `fin-applied`/`fin-retry`/`fin-na-post` and injected
  close tracking, reported 429/0); `d2policy_adaptermatch.c` updated flags
  expectations; `dsypolicyrtmatch.c` adds D2 pool/ledger checks and the
  `f07ea63` large-reload/shutdown/clear-cap tests.

### 3.8 Independent-audit fixes (`f07ea63`)

`f07ea63` modifies only `dsydial.c`, `dsypolicy_io.[ch]`, `dsypolicy_rt.c`,
`main.c`, `dsypolicyd2livematch.c`, `dsypolicymemmatch.c`, and
`dsypolicyrtmatch.c`:

- **Streaming `.policy` load + memory (`dsypolicy_io.[ch]`, `dsypolicy_rt.c`):**
  adds `pol_io_read_stream_file`/`pol_io_stream_ops_t`/`POL_IO_READ_SINK`
  with the same two-pass validation/CRC/fstat/EOF/hooks, emitting header,
  one entry, one intro and finish callbacks from a transient per-item staging
  arena bounded by `staging_cap` (pointers valid only during the callback).
  `pol_io_read_file` remains for codec tests/encoder.  `dsypolicy_rt.c`
  replaces full-document staging + live deep copy (`rt_load_policy_doc`
  removed) with `rt_stream_header/entry/intro/finish` callbacks filtering
  unknown baseline IDs/stats/entries inline with diagnostics; startup peak is
  policy live pool + one transient item staging arena + 16 KiB read buffer
  instead of full staging + live deep copy, fixing the old staging-cap
  asymmetry that failed reload for large live states.  New
  `test_large_policy_reload_roundtrip` saves/reloads 600 hosts × 46 TCP D1
  entries (reported live 2,092,824 B, `.policy` file 2,338,031 B; entries/live
  bytes/baseline 71 matched).
- **Shutdown ownership (`dsypolicy_rt.c`, `main.c`):** `dsypolicy_rt_shutdown`
  has state 0/1/2 + `shutdown_cv`: a concurrent second caller waits for the
  first caller to complete shutdown before returning; the owner finalizes
  saver/policy, stops learner, frees D2 pool when empty, then sets state 2
  and broadcasts.  `main.c` policy lifecycle adds `g_pol_life_mu/cv`,
  `g_stop_begin`/`policy_stop_begin` before `stack_stop(200)`,
  `policy_stop_hook` after `stack_stop` (signal owner runs
  `desync_tunnel_stop()`/`_exit(0)`; main waits without freeing; if main owns
  teardown the waiter waits for `g_pol_main_done` before `_exit(0)`; main
  broadcasts `g_pol_main_done` after shutdown/free/registry release);
  `desync_tunnel_run_policy` no longer calls an inner stop.
  `test_concurrent_shutdown_waits` (learner stub delayed 80 ms, second caller
  wait >= 30 ms) covers the wait.
- **Clear under snapshot cap pressure (`dsypolicy_rt.c`):**
  `dsypolicy_rt_clear` retries `POL_ERR_CAP` up to 3 tries, canceling the
  saver and waiting up to 1 s per try for `pol_accounting().snapshots == 0`
  before retrying the learner/policy wipe; `dsy reset` only emitted after a
  successful try.  `test_clear_waits_for_snapshot_release` (800 hosts × 8 D1,
  > 1 MiB live, held snapshot released by a thread) verifies the wait and
  `ok:true`.
- **Leak fix (`dsypolicymemmatch.c`):** frees the first `pol_ctx` before
  reopening in `test_streams_leases_stale` (ASan/LSan cleanliness).
- **WP4 live edge fixes (`dsydial.c`):**
  - cooldown/verdict timestamps use wall clock (`dsy_pol_verdict_call` passes
    `now_s`, `now_s * 1000`; `dsy_d2_apply_local_error` passes
    `now_s * 1000` to `pol_local_unavailable`); tests use `wall_ms_now()` and
    assert cooled D2 is skipped on the next stream;
  - removed `d2_fm_armed`/`d2_redial_pending` and the deferred-redial window
    in `dsy_send`/`dsy_due`/`dsy_read_redial`; direct `SEND_REDIAL` is
    returned (transport-retry test calls one `ops->due` expecting
    `SEND_REDIAL`);
  - added `dsy_shutdown_write` + `dsy_flush_fin_if_idle` deferred client FIN
    after queued first-flight/post bytes for passthrough/local-clean/NA/D1/
    fallback paths; on APPLIED `d2_attempt_finish` sends and clears
    `fin_want`; new `SC_D2_FIN` scenarios `fin-local` and `fin-na` verify
    server flight+EOF, one shutdown, stats unchanged, clean pool/ledger.

### 3.9 Final follow-up fixes (`699567a`, `905aa58`, `f6ac34a`, `940e01f`)

- **`699567a` stack due re-arm (`stack.c`, `tunnelmatch.c`):** WP4 re-audit
  on `f07ea63` found that direct `SEND_REDIAL` from `due` on a fresh
  connection with `c->fm_wait == 0` left no due watch after connector replay
  (trial/retry/fallback timers or further raw/D2 attempt steps could stall).
  `conn_redial` now clears `c->no_due = 0` and sets `c->fm_wait =
  g_dl->ops->due ? 2 : 0` after successful `conn_submit`.  New committed
  `tunnelmatch` regression `t_due_redial_rearms_loop_watch` (copied tk ops
  with custom due) fails on the old stack (`due calls 1 phase 1 pending 0 fd
  34 fm_wait 0`) and passes fixed; `tunnelmatch` reported 1142 checks ok plus
  one known pre-existing Alpine-only failure (`no connector threads: SYN
  refused, no SYN-ACK sent`), all other stack/due/redial checks pass.
- **`905aa58` FIN deferral/post flush + test hardening (`dsydial.c`,
  `dsypolicyd2livematch.c`):** non-`PH_D2` `dsy_finish` now records
  `fin_want = 1` and calls `dsy_flush_fin_if_idle()` (sends `SHUT_WR`
  immediately when nothing pending, defers while held post/out bytes remain);
  `dsy_due_core` flushes held post bytes in `PH_RELAY`/`PH_SEAL` first, then
  checks `fin_want` in `PH_PASS`/`PH_PLAYED`/`PH_RELAY`/`PH_SEAL` (active
  `PH_D2` engine finish on APPLIED unchanged).  This closes the previously
  pre-existing D1 continuation half-close-with-buffered-post-bytes defect
  (post bytes dropped/EOF early).  New WP4 scenarios `fin-applied`,
  `fin-retry`, `fin-na-post` cover FIN active + APPLIED, FIN active +
  transport retry on new D1 connection, and NA→D1 continuation with held
  post bytes (no early SHUT_WR/EOF/post before reply, post bytes exact once,
  then SHUT_WR once + EOF).  Tests now inject `d2_io` (`inject_io=true` for
  stale cases too), record `last_close_fd`/`last_close_rc` in `tio_close`,
  and use `fd_closed_via_tio(ops, sess, oldfd, closes_before)` (close delta
  +1, `last_close_fd == oldfd`, `last_close_rc == 0`, `ops->fd(sess) == -1`)
  instead of bare `fcntl(oldfd)`; this fixes an intermittent clang ASan
  stale-fd flake where the saver thread reused the freed fd number for a
  temp file.  Old `dsydial.c` at `019a4da` with the new test fails 7 `finNP`
  checks (422/7); fixed passes 429/0; verifier reported 429/0 gcc + 2× clang
  ASan/LSan 429/0, 0 leaks/flakes (5× ASan+LSan clean reported).
- **`f6ac34a` test-only glibc `-Werror` portability
  (`dsymemimportmatch.c`, `dsypolicyiomatch.c`, `dsypolicylearnmatch.c`):**
  fixes `(void)truncate` `warn_unused_result` warnings with checked
  `truncate() != 0` returns and `char p[512]` snprintf buffers (including
  `/proc/self/task/%s/comm`).  Production code is identical to `905aa58`;
  affected tests pass import 301/0, io 368/0, learn 21/0.
- **`940e01f` D2 pool arena teardown deferral (`dsypolicy_rt.c`, one file,
  +5/-4):** the WP4/stack follow-up audit on `905aa58` returned **GO**
  (all blockers closed: stack due rearm sound across all `SEND_REDIAL` paths
  and the new test catches old code; FIN deferral/applied/retry/na-post
  sound and tests exercise deferred `fin_want`; flake fix sound;
  signal-owned shutdown D2 pool arena assessed non-blocking and hardening
  applied).  To harden the signal-owned shutdown path, `dsypolicy_rt_shutdown`
  now keeps `d2_pool_destroy`/`d2_pool_inited = 0` under `d2_mu` when
  `live_blocks == 0` but removes `free(rt->d2_arena)`/NULL from shutdown, so
  the backing arena is freed only in `dsypolicy_rt_free`: the signal-owned
  path `_exit(0)`s after bounded `stack_stop` with the arena valid until
  process exit, while normal teardown frees it once after `stack_run` joins;
  init failures still free normally, post-shutdown pool NULL/stats `-1`
  preserved.
  Delta re-audit on `940e01f` is **GO** (signal path arena valid until
  `_exit`, post-shutdown pool NULL/stats `-1` preserved, normal free once,
  init failures free, no leak/double-free).  Verifier delta on `940e01f`
  reported strict tunvless build clean (`out/tunvless`; backend unchanged),
  `dsypolicyrtmatch` 182/0, `dsypolicyd2livematch` 429/0,
  `dsypolicymemmatch` 649/0, `dsypolicy_rt.c` `-Werror -Wvla
  -Wframe-larger-than=2048` clean with 0 >2048 functions, clang ASan+LSan
  rt 182/d2live 429/mem 649 all no leaks, real policy Auto e2e 74/0
  unchanged, and musl-only/JSON-free.

### 3.10 Documentation files

- `docs/desync2/PR-6-CONTRACT.md` — this contract.
- `docs/desync2/PR-6-TEST-MATRIX.md` — coverage/evidence and non-claims.
- `docs/desync2/PR-6-PROVENANCE.md` — this provenance record.

`PR-4-*` and `PR-5-*` docs remain historical records at their own commits;
PR-6 does not rewrite them.

## 4. Fixtures, hashes and constants

### 4.1 PR-6 TOMBSTONE and `.policy`

| Item | Value / evidence |
| --- | --- |
| Minimal canonical TOMBSTONE | 23 bytes: `4453504c01000300000000000000000000000022b7bac7` (`"DSPL"`, version 1, flags `TOMBSTONE` + `CLEARED` = `0x0003`, empty token/baseline/entries/intro, CRC32 little-endian). |
| TOMBSTONE CRC | CRC32 of the 19 header bytes = `0xc7bab722`, stored LE as `22 b7 ba c7` (`dsypolicyiomatch`, `test_policy_file`, shared encoder/CRC in `policy_file.h`/`tunpolicy.c`). |
| Initial fresh policy baseline | 71 built-in D1 IDs (46 TCP slots 0..45 + 25 QUIC slots 0..24, including both slot-0 no-ops); reported integration verifier observed valid pre-ready `.policy` size 4851 bytes in its e2e-policy scratch run on `d8d4046` (pre-f07ea63).  Size is a runtime/serialization observation, not a fixed format constant. |
| Large-state policy reload test | Reported actual VM run on `f07ea63`: 600 hosts × 46 TCP D1 entries, live 2,092,824 B, `.policy` file 2,338,031 B, saved/reloaded successfully with entries/live bytes/baseline 71 matched (temp test-generated file, not a committed fixture). |
| Policy format limits | `FIRC_POLICY_FILE_MAX = 16 MiB`, `POLICY_IO_BUF = 16 KiB`, `POLICY_IO_STAGING_CAP = 4 MiB` (one-item transient staging bound in runtime streaming reader; full-doc staging only in retained `pol_io_read_file` for codec tests/encoder), `POLICY_SNAPSHOT_CAP = 1 MiB`, `POLICY_SAVER_STACK = 64 KiB` (`POLICY_SAVER_STACK_ATTR = 60 KiB`), `POLICY_SAVE_INTERVAL_S = 600`. |

### 4.2 Snapshot fixtures inherited unchanged from PR-4/5

Manifest records (`src/tunvless/tests/fixtures/manifest.txt`,
`src/tunvless/tests/desync2/fixtures/manifest.txt`) and checked file hashes at
`f07ea63` (unchanged since PR-4/5 through `940e01f`):

| File | Bytes | Entries | D2 docs | SHA-256 |
| --- | --- | --- | --- | --- |
| `d2_flow.snap` | 13403 | 72 | 1 | `7c87b89b7fc1e1b414226696d96ebf084ae1754fe9c74d8af28702aca44930a4` |
| `d2_raw.snap` | 13467 | 72 | 1 | `75f3b35efac886b2031a6ae9b92c0a38f7c28605ec836042272856f3a982275f` |
| `d2_raw_exec.snap` | 13590 | 72 | 1 | `a3b9d50d0369faa0e33ae99b804d4cc735b179c07eb0c7d408b2ea27a0298d66` |
| `d2_set512.snap` | 519578 | 103 | 32 | `3a2454c4267f334fb3c60316a4d06b0b9c4d2d57a4ca8029d2adfabef45f768a` |
| `d2_tlsrec.snap` (tests/desync2/fixtures, PR-4 harness fixture) | 13427 | 72 | 1 | `e733923d805b1e5c825186da30bd860779ab03d088d9ec45d38d3c1909496095` |

`d2_flow.snap` D2 ID is
`d2:576731815bd93a9821df09fdc2fe73c71bbe824e2cde85ef33ffba5d960039bd`;
`d2_tlsrec.snap` D2 ID is
`d2:0e11c5f0606d3a05aa99e5975017f0a867f6c8a526a4c6a12f11c303793abce5`.
Fixture determinism/provenance remains as documented in PR-4/5 fixture
READMEs (`static` generator `gen_snapshot_fixture.c` for the four
`tests/fixtures/*.snap`; `d2_tlsrec.snap` generated from `d2_tlsrec.json`).
PR-6 did not regenerate or modify these fixtures.

### 4.3 PR-0 oracle files (separate branch `desync2/pr-0-baseline` @ `743eff3`)

These files are **not** in the PR-6 tree; hashes were computed from the PR-0
branch commit for provenance and for the scratch combined verification:

| File (on PR-0 branch) | Bytes | SHA-256 |
| --- | --- | --- |
| `src/tunvless/tests/dsyautoref.c` | 20218 | `3115a57843c1b4a7f3afe4edb00f9e368b5a319bafa4ed260c8b92e1e949d353` |
| `src/tunvless/tests/desync1-auto-ref.txt` | 7345 | `12772ae1564d0e481ed1e8c6d59c0877601a852d98cbef09588cf04d1323be1b` |
| `src/tunvless/tests/dsymemgolden.c` | 12265 | `469a4bc6b1e4a824e395f490f97afa98b6c0c1498d640632a57647cc3d606c5a` |
| `src/tunvless/tests/desync1-memory-v3.bin` | 1196 | `5a3aed79dda4ae9cfbdf37f071d5873e2403fb6416bed4e7a7ec2135f5a47c99` |
| `src/tunvless/tests/desync1-baseline.txt` | 38426 | `9bbee5734eec0e477380c75cf9d209b3ecb0f81742dbc6cc8195f87d6bbe1fc2` |

Combined verification facts reported by the integration verifier on
`d8d4046` (scratch tree with PR-0 files injected unchanged; pre-f07ea63 and
not rerun on `f07ea63`):

| Oracle check | Reported result | Output / fixture hash |
| --- | --- | --- |
| `dsyautoref --emit` | 1 / 0 checks | 7345 B, SHA-256 `12772ae1564d0e481ed1e8c6d59c0877601a852d98cbef09588cf04d1323be1b` (matches `desync1-auto-ref.txt`) |
| `dsymemgolden` | 38 / 0 checks | 1196 B fixture, SHA-256 `5a3aed79dda4ae9cfbdf37f071d5873e2403fb6416bed4e7a7ec2135f5a47c99` |
| `dsybaseline` | 4 / 0 checks | 38426 B baseline, SHA-256 `9bbee5734eec0e477380c75cf9d209b3ecb0f81742dbc6cc8195f87d6bbe1fc2` |

In-tree `dsypolicyrefmatch.c` implements its own independent reference
model (not the PR-0 files) and states the PR-0 oracle is on the separate
branch.  No PR-0 fixture/oracle file was modified or vendored.

## 5. Verification artifacts and evidence locations

- Verification artifacts (unit logs, ASan logs, policy e2e script/artifacts,
  direct CLI transcripts, combined PR-0 scratch tree, repro scripts) were
  produced in scratch/non-committed locations (session temp workspace and
  verifier scratch directories); none are committed on this branch.
- `PR-6-TEST-MATRIX.md` records the reported counts/facts with their source
  labels (WP1/WP2/T1/B1/WP4/T1-prep source reports; actual VM runs on
  `f07ea63`; verifier facts on `f6ac34a` with logs reported at
  `/tmp/pr6-int-verify/logs-f6ac34a/` and delta verifier facts on final
  production HEAD `940e01f`; historical integration verifier facts on
  `d8d4046`, pre-f07ea63).
- Reported verifier results on `f6ac34a` (not rerun by docs):
  `dsypolicyd2livematch` 429/0 gcc + 2× clang ASan/LSan 429/0 (0 leaks/flakes;
  5× ASan+LSan clean reported for the hardening), `dsypolicyrtmatch` 182/0,
  `dsypolicymemmatch` 649/0 + ASan 0 leaks, `dsypolicylivematch` 30/0,
  `dsypolicylearnmatch` 21/0, `dsypolicyd1match` 167/0,
  `d2policy_adaptermatch` 86/0, `dsypolicyiomatch` 368/0,
  `dsypolicyiofaultmatch` 377/0, `dsymemimportmatch` 301/0; legacy smoke
  `dsylearnmatch` 255, `dsycatmatch` 718, `dsymemmatch` 512, `d2_dialmatch`
  458, `d2_enginematch` 561 all 0 failed; `tunnelmatch` 1142 checks ok plus
  one known pre-existing Alpine-only failure (`no connector threads: SYN
  refused, no SYN-ACK sent`) with the new due-redial regression passing;
  backend `test_tunsup` 209 tests / 2883 asserts (208 pass / 1 root-only skip
  / 0 fail), `test_tunrun` 205/0 (1514), `test_tunnels_api` 107/0 (1151),
  `test_tunproto` 59/0 (662), `test_tunsubs` 44/0 (486),
  `test_tunnel_strategy` 8/0 (739); strict tunvless build 0 warnings (compat
  shim scratch only), production hashes identical to `905aa58`,
  `-Werror -Wvla` clean, `-Wframe-larger-than=2048` only pre-existing >2048
  frames (none new; policy io/rt 0), musl-only and 0 cJSON/yaml symbols; real
  policy Auto e2e 74/0 with rebuilt `fircd`+`tunvless` (argv/FD198/reserve/
  await, `/state` `policyState` active gen1, D1 row id0/engine/strategy
  fields, running clear 204 durableGen 1→3 cleared `.policy` 4851 B flags=1
  baseline=71 entries=0 CRC `d7d9e4ef`, stopped 23 B tombstone CRC
  `c7bab722`, switch-back/legacy unchanged).
- Reported verifier delta on `940e01f` (not rerun by docs): strict tunvless
  build clean (`out/tunvless`; backend unchanged), `dsypolicyrtmatch` 182/0,
  `dsypolicyd2livematch` 429/0, `dsypolicymemmatch` 649/0, `dsypolicy_rt.c`
  `-Werror -Wvla -Wframe-larger-than=2048` clean with 0 >2048 functions,
  clang ASan+LSan rt 182/d2live 429/mem 649 all no leaks, real policy Auto
  e2e 74/0 unchanged, musl-only/JSON-free.
- Audit status: T1+B1 independent audit follow-up on `f07ea63`/`019a4da`
  **GO** (all four prior blockers fixed; scratch repros/differential 5167
  checks ASan+UBSan+LSan clean; non-blocking residual notes: no committed
  direct streaming-reader tests beyond runtime tests, signal-owned main parks
  on stop_waiter `_exit` safe, failed running clear emits `dsy reset` before
  durability documented, WP4 signal-owned shutdown D2 pool/arena note checked
  separately); WP4/stack follow-up audit on `905aa58` **GO** (all blockers
  closed: stack due rearm sound across all `SEND_REDIAL` paths and new test
  catches old code; FIN deferral/applied/retry/na-post sound and tests
  exercise deferred `fin_want`; flake fix sound; signal-owned shutdown D2
  pool arena assessed non-blocking and hardening applied); delta re-audit on
  `940e01f` **GO** (signal path arena valid until `_exit`, post-shutdown pool
  NULL/stats -1 preserved, normal free once, init failures free, no
  leak/double-free; rt 182/0, d2live 429/0, mem 649/0).
- Branch `desync2/pr-6-policy` was pushed to the fork at `019a4da` and locally
  advanced to final production HEAD `940e01f`; CI run `50424642404` on
  `019a4da` finished **FAILURE with 10/11 jobs SUCCESS** — the only failed
  job was `tunvless`, at unit-test compile due glibc `-Werror` warnings in
  `dsymemimportmatch.c` (`(void)truncate` `warn_unused_result`, `char p[256]`
  snprintf), skipping its ASan/e2e steps; all other jobs (host
  Build/test/sanitize, Desync2 flow-only netns e2e, PR-5 raw netns e2e,
  big-endian mips qemu-user, tunvless cross aarch64/mipsel/mips,
  Differential/regression, API reference, Cross-build skeleton mipsel)
  succeeded.  `f6ac34a` fixes those test warnings (affected tests import
  301/0, io 368/0, learn 21/0 pass).  **A new final CI run on `940e01f` +
  docs has NOT YET BEEN RUN — PENDING (not yet dispatched on final HEAD +
  docs)**; no final CI green result is claimed.
- The docs update itself ran only static checks (`git diff --check`,
  `git show --check`, markdown table consistency); it did not rerun tests,
  harnesses, sanitizers, static analyzers, or the swagger route checker.

## 6. Known limitations and unverified items

The full contract limitations are in `PR-6-CONTRACT.md` §10 and the
not-run/unverified rows are in `PR-6-TEST-MATRIX.md` §7.  Summary:

- Audit blockers are no longer open.  `f07ea63` fixed runtime streaming
  `.policy` load with one-item transient staging (large-state reload test),
  signal/main shutdown single ownership + concurrent-shutdown wait, clear
  retry after snapshot cap pressure, first-context leak fix, WP4 wall-clock
  cooldown/verdict times, deferred-redial window removal, and deferred client
  FIN preservation for passthrough/continuation flows (`SC_D2_FIN`).
  Follow-ups fixed `699567a` stack due-watch re-arm after `conn_redial`
  (`t_due_redial_rearms_loop_watch`), `905aa58` client FIN deferral behind
  held post bytes in non-`PH_D2` `dsy_finish` and due ordering
  (`fin-applied`/`fin-retry`/`fin-na-post`; closes the pre-existing D1
  continuation buffered-post-bytes half-close defect) plus injected `d2_io`
  close tracking (`fd_closed_via_tio`) eliminating the ASan stale-fd flake,
  `f6ac34a` test-only glibc `-Werror` portability, and `940e01f` D2 pool
  arena free deferral to `dsypolicy_rt_free` (signal-owned `_exit` path keeps
  arena valid until exit; normal teardown frees once).  T1+B1 audit, WP4/stack
  follow-up on `905aa58`, and delta re-audit on `940e01f` are all **GO**.
- Non-blocking audit residual notes remain: no committed direct
  streaming-reader tests beyond runtime tests; signal-owned main parks on
  stop_waiter `_exit` safe; failed running clear emits `dsy reset` before
  durability documented; stopped tombstone fsync synchronous in HTTP loop.
- D2 active probing / mandatory P1 probe-only / lazy learner worker start /
  IPv6 probe targets are PR-7; D2 candidates have CAN_PROBE clear and
  production policy Auto passes `p0_live_intro=0`; fresh Auto has no active
  D2 trial until PR-7 or policy stats/imported/learned entries place D2 in the
  stream.
- Production default Auto stays legacy D1 behind `FIRC_DESYNC_POLICY=1` until
  PR-7 probe-only + device/RSS/HWM gates and a separate default-switch
  commit.
- PR-5 same-profile raw+flow (`tlsrec`/`split` with raw stages) gap remains
  `UNSUPPORTED` and unselectable in policy views.
- Fresh-profile `keys` uses policy accounting entry count vs legacy listed
  count; clear failure emits `dsy reset` before `policy_op` durability result;
  stopped tombstone fsync is synchronous in the HTTP loop path; timeout/child
  death clear is conservatively `durabilityUnknown:true`; repeated clear
  increments generation; `parse_dsy_d1` accepts QUIC slot 25..45 though the
  child never emits it; D2 row with empty strategyId is dropped in API
  without diagnostic log (unreachable via strict parser/child); `policy`
  state `manual` is accepted/documented but not emitted by the PR-6 child.
- PR-0 oracle files remain on a separate history branch and were only
  injected unchanged into scratch for combined verification; `.desync`
  import may update atime on normal mounts while bytes/mtime stay unchanged.
- Physical NC-1812 ARM64/MIPS router measurements, peak `.policy` decode,
  big-endian MIPS runtime raw/full e2e, and QEMU-system/device performance
  are unverified locally; full live D2-selected policy Auto netns e2e through
  real tunnel devices is not claimed (verifier real policy Auto e2e 74/0
  covers argv/FD198/reserve/await, `/state` policyState, D1 row, running clear
  204/durableGen/CRC, stopped tombstone, switch-back/legacy; WP4 D2 live
  execution is in-process real-loopback `dsypolicyd2livematch` with fake raw
  ops for raw-lease); backend ASan/TSan were not run in the Alpine VM
  (musl/pre-existing `proxy.c` warnings, sanitizers unavailable); tunvless
  sanitizer results reported by the verifier are clang ASan/LSan
  `dsypolicyd2livematch` 429/0 (2×, 0 leaks/flakes), `dsypolicymemmatch`
  649/0 + ASan 0 leaks on `f6ac34a`, and delta `940e01f` clang ASan+LSan
  rt 182/d2live 429/mem 649 all no leaks (earlier 287/0/d8d4046 and 337/0/
  f07ea63 counts are superseded historical reports); new PR-6 tunvless
  suites are not in the `tunvless_cross` qemu list at `940e01f`.
- Final production HEAD is `940e01f` on local branch
  `desync2/pr-6-policy` (fork ref was last pushed at `019a4da`); audit
  follow-ups and the delta re-audit are **GO** as above.  CI run
  `50424642404` on `019a4da` was FAILURE 10/11 jobs (only the `tunvless` job
  failed at unit-test compile due glibc `-Werror` warnings, fixed in
  test-only `f6ac34a`; all other jobs SUCCESS).  **A new final CI run on
  `940e01f` + docs is pending (not yet dispatched on final HEAD + docs)**;
  no CI green result is claimed.  Stage-1 `11ba8b3` and this stage-2 docs
  commit are not yet cherry-picked into integration at doc time.
