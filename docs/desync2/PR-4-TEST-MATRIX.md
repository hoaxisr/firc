# Desync2 PR-4: test coverage matrix at PR-4 HEAD b264e0a

This matrix maps the §6 invariants of `PR-4-5_IMPLEMENTATION_PLAN.md` to the
test, script, harness, and CI sources present on branch `desync2/pr-4-engine`
at final PR-4 HEAD `b264e0a93d7eb0dcec128d360501330a8be65ec8` (code/fix
baseline through `b264e0a`, plus this docs-only commit on top; at the time of
this docs update, Pre-CI Gate rerun and CI results are not yet available).
Completed history: S5/S6 behavior/integration landed through `64ddf65`;
docs/audit/CI cleanup `a1d1d92`/`3da2b85`; docs sync `33c99d2`; test
clang-tidy cleanup `717df4c`; backend pre-CI fixes `c7d7d85`; relay
backpressure wakeup, harness client timeout, and tunvless production warning
cleanup `b264e0a`. The behavior includes the S5 manual flow-only
dialer/CLI/e2e integration and S6 B-4 supervisor integration; cleanup
`3da2b85` keeps the existing `e2e` target untouched (dedicated `desync2-e2e`
is additive), refreshes comments/CI gate else-notice wording and the harness
README, and adds no test behavior. This matrix records **source-level test
coverage and wiring only**: no test was run as part of preparing this
documentation-only update, and no pass/fail count or Pre-CI rerun result is
claimed here. Prior independent audits and follow-up commits (`9f1ae8e`,
`df93c5b`, `64ddf65`, plus S5/S6 integration `94a7c8e`, harness/CI `e67422c`,
docs `a1d1d92`/`33c99d2`, cleanup `3da2b85`, test tidy `717df4c`, backend
fixes `c7d7d85`, relay/warning fixes `b264e0a`) are tracked in test comments
and the contract; the Pre-CI Gate rerun/CI results and authoritative CI/e2e
run results belong in the audit/CI artifacts, not in this document. Entries
marked **pending/residual** describe remaining S9/PR-5/PR-6 gates; the
previous S5/S6 placeholders have been replaced with the implemented test
sources listed below.

## Test source inventory (static counts, not run results)

### Tunvless tests and harness

| File | Structure / coverage source |
| --- | --- |
| `src/tunvless/tests/d2_registrymatch.c` | Single `main()` `check`/`check_ok` suite: JSON-free snapshot load/estimate/accounting/views/limits/runtime order/manual ID/FD transport (temp file, Linux memfd, fork-writer pipe, independent offsets)/fixture SHA-256 checks; `D2_REGISTRY_GRANT_NONE` sentinel, zero-grant bytes/FD rejection, short/exact/larger grants. |
| `src/tunvless/tests/d2poolmatch.c` | Single `main()` `check`/`check_ok` suite: first-fit/coalesce/tail reclaim, pool/quota peak/accounting, release validation matrix, lease/fd exact-once token primitives. |
| `src/tunvless/tests/d2_flightmatch.c` | 10 test functions: `test_collector_tls`, `test_collector_tls_records`, `test_collector_errors_http`, `test_positions_and_profiles`, `test_plan_split`, `test_plan_tlsrec`, `test_plan_tlsrec_split`, `test_plan_zero_cut_tlsrec_split` (audit closure), `test_limits_and_raw`, `test_fixtures`. |
| `src/tunvless/tests/d2_enginematch.c` | 12 test functions: `test_transition_table`, `test_open_empty_and_timeout`, `test_first_byte_no_pool_and_backpressure`, `test_plan_wait_and_raw_clean`, `test_split_execution_partial_eagain_eintr`, `test_quantum_and_delays`, `test_tlsrec_execution_and_clean_original`, `test_after_flight_queue_and_finish`, `test_commit_failures_and_abort_paths`, `test_cancel_close_and_finish`, `test_open_io_requirements` (audit closure), `test_no_io_after_relay_and_cleanup`. |
| `src/tunvless/tests/d2_bootmatch.c` | 5 test functions: `test_parsers`, `test_handshake`, `test_control_events`, `test_fd_except`, `test_boot` (manual boot/CLI/control/handshake/FD closure/raw refusal/zero-grant/oversize/null output). |
| `src/tunvless/tests/d2_dialmatch.c` | 19 test functions: metadata/refusals (UDP/QUIC before socket, prepare failure), applied relay zero-alloc, committed EAGAIN after-flight, clean passthrough drain, local-error clean, collecting overflow zero-accept refusal, timeout due, server-first, post-commit abort, finish pre-commit/committed deferred, first-byte no-pool, first-send data-alloc failure, relay backpressure tail (final adapter adopts any EAGAIN/zero-progress relay write, including offset 0, into the lazy bounded 64 KiB tail and returns SEND_OK; full tail refuses stack-sized calls with SEND_AGAIN plus one-shot `relay_blocked` due wake; tests cover partial EAGAIN, finish deferred tail, close frees pending tail, 2 MiB partial-EAGAIN stream), real loopback `d2_io_sys` + `READ_CLOSED` EOF, IPv6 flow-only. |
| `src/tunvless/tests/desync2-boot.sh` | Shell test (TUN-less/root-less; exits 77 without binary/fixtures): CLI validation (help flags, conflicts, bad ID/fd/reserve values, duplicates), boot failures with `--control` checking exact `bad_config` kind/format/exit 2/no `ready`/no `d2_prepared`/no start log, short/zero/oversize reserve, raw-strategy refusal why mentions flow-only, no-control failure emits no stdout; prepared/`d2start` handshake bad-line/EOF/blanks checks, order prepared-before-bad_config, snapshot FD closure where `/proc` exists. |
| `src/tunvless/tests/desync2/run-netns.sh` + `d2netlib.py`/`client.py`/`peer.py`/`verify.py` | Selftest (no root/network/binary): AST-parse four Python files, run `d2netlib`/`peer`/`client --selftest`, verify SHA-256 of both fixture manifests (`tests/fixtures/manifest.txt` and `tests/desync2/fixtures/manifest.txt`, including `d2_tlsrec.snap`). Netns `flow`/`ipv6`/`d1`/`all` cases with topology setup, fixture `fixture_check`, artifacts, `--desync2-id` capability skip (exit 77), flow split/tlsrec/real TLS/passthrough/server-first/UDP-QUIC/badcfg+D1/sanity checks, optional IPv6 flow, D1 pinned/auto smoke. `client.py recv_until_close()` continues waiting through idle per-recv (~1 s) socket timeouts until the overall `--timeout` deadline instead of breaking on the first timeout and reporting early `timed_out` (`b264e0a`). README refreshed at `3da2b85`: harness adds only new files under `tests/desync2`, Makefile/CI hooks are additive, `selftest` needs no binary/root, and full `flow`/`ipv6`/`d1` are intended for the integrated S5 binary and run by `desync2_netns` CI / `make desync2-e2e`. |
| `src/tunvless/tests/desync-pin.sh` | Existing D1 pinned regression script, unchanged by PR-4; still invoked by the `e2e` Make target (and PR-4's D1 isolation tests check no B-4 use). No result claimed here. |

### Backend tests and fixtures

| File | Structure / coverage source |
| --- | --- |
| `src/backend-c/tests/unit/test_strategy_requirements.c` | 3 greatest `TEST`s: `flow_only_strategies_require_flow_stream_only`, `raw_stage_operations_require_raw_bits`, `unsupported_combinations_are_rejected_safely`. |
| `src/backend-c/tests/unit/test_tunadmit.c` | 14 greatest `TEST`s: `full_lifecycle_budget_retention_and_reap_release`, `budget_exact_boundaries_mixed_sizes_and_variable_registries`, `variable_small_registries_fit_more_and_hold_at_budget`, `spawn_failure_immediate_release_and_double_reject`, `double_foreign_stale_pid_and_reserved_release_matrix`, `single_flight_two_launches_wait_busy_timeout_and_release_rules`, `gate_wait_queue_bounded_and_ready_auto_release`, `temp_budget_separate_accounted_limits_and_release`, `restart_matrix_overlap_stop_first_refusal_and_boundaries`, `restart_overlap_failure_old_stays_and_success_last_good_refcounts`, `restart_stop_reap_first_rollback_and_success_last_good`, `restart_stop_first_success_commits_new_last_good`, `grant_checks_estimate_validation_and_strategy_error_mapping` (updated metadata-heavy `d2 > resident` + `d2_set_limit` + populated refusal identifiers), `tunnel_forget_shutdown_and_tombstone_slot_reuse`. |
| `src/backend-c/tests/unit/test_tunsnap.c` | 6 greatest `TEST`s: `cache_content_key_dedupe_refcount_and_generation_safety`, `cache_limits_two_generations_four_mib_and_serialized_cap`, `export_real_memfd_and_unlinked_fallback_offsets_readonly`, `export_injected_fallback_path_modes_and_readonly`, `export_fault_injection_closes_fds_and_cleans_up`, `handle_from_host_matches_published_static_compat_snapshot` (updated: flow-only D2 compatible/empty reason; conditional on `#ifndef FIRC_TUNSNAP_TEST_MINIMAL`, included by default). |
| `src/backend-c/tests/unit/test_tunsup.c` | 201 greatest `TEST`s total (from `grep -c RUN_TEST`), including **16 D2/B4 integration tests** using the extended fake child `tests/unit/fixtures/fake_tunvless.sh`: `d2_manual_launch_argv_fd_handshake_and_ledger`, `d2_d1_auto_and_pinned_do_not_use_b4_resources`, `d2_bad_config_structured_kind_why_and_exit2`, `d2_gate_wait_busy_timeout_and_temp_budget`, `d2_timeout_keeps_reservation_until_confirmed_reap_and_releases_gate`, `d2_overlap_old_serves_until_prepared_and_applied_state_delays`, `d2_overlap_pre_prepared_failure_keeps_old_untouched`, `d2_overlap_post_prepared_failure_rolls_back_old`, `d2_overlap_rollback_uses_immutable_last_good_across_host_change`, `d2_rollback_failure_stops_without_loop`, `d2_export_failure_fresh_and_overlap_cleanup`, `d2_fd198_source_fd_guard_passes_snapshot_to_child`, `d2_spawn_failure_releases_reservation_immediately`, `d2_crash_after_ready_releases_reservation_on_reap_and_keeps_last_good`, `d2_cache_content_dedupe_generations_and_limits`, `d2_budget_overlap_stop_first_and_refusal_before_old_stop`. |
| `src/backend-c/tests/unit/test_tunproto.c` | Adds `tunproto_parses_d2_prepared_and_bad_config` (prepared exact, trailing garbage rejected, all five kinds + why optional/empty, unknown/non-string kind, missing kind, non-string why). |
| `src/backend-c/tests/unit/test_strategy_compat.c` | Updated: engine DESYNC2 available with empty why/pure repeated calls; flow-only D2 compatible; raw D2 incompatible with exact `FIRC_STRATEGY_D2_RAW_UNAVAILABLE_REASON`; missing IR reason; invalid/unrelated entries; snapshot-level overlay. |
| `src/backend-c/tests/unit/test_tunnel_strategy.c` | Updated `d2_flow_only_accepted_and_invalid_raw_rejected`: flow-only D2 accepted with resolved entry/engine/protocols/slot; raw D2 statically incompatible exact reason and defense-in-depth rejection even if artificially compatible; invalid source/protocol/IR/valid cases; D2 missing from D1-only catalog. |
| `src/backend-c/tests/unit/test_strategies_api.c` | Updated static compat/limits expectations for flow-only D2 compatible/empty reason and raw reason in catalog/strategy API tests (unchanged PR-1 allocator/limit tests). |
| `src/backend-c/tests/unit/test_tunnels_api.c` | Updated manual PUT accepts flow-only D2, rejects incompatible D2 with exact reason; strategy info reports flow-only D2 compatible/empty reason; attaches `firc_tunrun_set_strategy_host`. |
| `src/backend-c/tests/unit/test_tunrun.c` | Adds `manual_d2_clear_is_refused_and_launches_with_host` (manual D2 launches with host through tunrun, clear refused, pre-existing `.desync`/`.policy` files left in place, disable returns OFF and clear still refused); stabilizes two fallback retarget tests against child-ready ordering; existing D1/D2 API tests. |
| `src/backend-c/tests/unit/fixtures/fake_tunvless.sh` | Extended fake child: D2 modes `bad_config`, `exit2`, `crash_early`, `hang_before_prepared`, `early_ready`, `after_prepared_bad_config`, `after_prepared_crash`, `hang_prepared`, `hang_after_start`, default prepared/`d2start` wait/FD 198 read/started check. |
| `src/tunvless/tests/fixtures/` | `README.md`, `manifest.txt`, `d2_flow.snap`, `d2_raw.snap`, `d2_set512.snap`; generated by backend-c `make fixtures`/`gen_snapshot_fixture.c`; fixture SHA-256 checks in `d2_registrymatch` and harness selftest. |
| `src/tunvless/tests/desync2/fixtures/` | `README.md`, `manifest.txt`, `d2_tlsrec.json`, `d2_tlsrec.snap`; tlsrec flow-only fixture provenance in README; manifest SHA-256 checked by harness selftest/`run-netns.sh` (not by `d2_registrymatch`). |

Build/CI wiring at PR-4 HEAD `b264e0a` (code baseline through `b264e0a`):

- `src/tunvless/Makefile`: production `SRC` adds `DESYNC2_D2BOOT_SRC` and
  `DESYNC2_DIAL_SRC`; `UNIT` adds `d2_bootmatch` and `d2_dialmatch` (all six
  `d2_*match` tests in `make test`); tests link JSON-free subsets + control.c
  for bootmatch, binary fixtures only; additive targets `desync2-boot-test`
  (`TUNVLESS=$(O)/tunvless sh tests/desync2-boot.sh`) and `desync2-e2e`
  (`D2_ARTIFACT_DIR=$(O)/artifacts/all TUNVLESS=$(O)/tunvless sh
  tests/desync2/run-netns.sh all`). The existing `e2e` target is left
  untouched (no Desync2 flow-harness line), keeping the existing D1
  `sudo make e2e` job separate and avoiding missing-tools/root-mode coupling;
  cleanup `3da2b85` removed the previously added line while `desync2-e2e`
  remains additive and `desync2_netns` CI remains separate.
- `src/backend-c/Makefile`: auto-discovers `tests/unit/*.c` with generic test
  rule and `test` target; `fixtures` target builds `gen_snapshot_fixture`;
  `TUNNELS_SRCS` includes `tunadmit.c`/`tunsnap.c`.
- `.github/workflows/check-c.yml`: `build_test` runs backend `make
  CFLAGS_EXTRA=-Werror test` (and existing sanitize/tsan/static_analysis/fuzz
  steps); `tunvless` job runs `make test` (all UNIT including d2_bootmatch +
  d2_dialmatch), ASan `make O=out-asan SANITIZE=address test`, and the
  untouched existing `make e2e` (D1/tunnel suites, not the Desync2 flow
  harness); `tunvless_cross` qemu test list adds `d2_registrymatch
  d2poolmatch d2_flightmatch d2_enginematch d2_dialmatch` (not
  `d2_bootmatch`); separate `desync2_netns` job checks for
  `tests/desync2/run-netns.sh` and `--desync2-id` in `main.c` (gate emits
  `present=true` at HEAD; gate else-notice updated at `3da2b85` to say the
  manual Desync2 CLI is not present in this revision), installs
  tools/fetches wolfSSL/builds with `-Werror`, runs harness `selftest` and
  `flow` under sudo with `D2_ARTIFACT_DIR`, treats exit 77 as a CI failure,
  and uploads the `desync2-netns-flow` artifact. Existing `mips_be_tests`
  (big-endian mips qemu) and `differential` jobs are unchanged by PR-4. No CI
  job result or pass count is claimed here.

## Post-audit static-analysis, test-hygiene, and relay cleanup facts

These are source/fix facts and reported audit context from the follow-up
commits; they are **not** a Pre-CI Gate rerun or a CI execution result:

- `717df4c` (tests): all 6 new tunvless test files have 0 clang-tidy
  diagnostics (198 -> 0); changed backend test files have 0 diagnostics on
  changed/new lines (remaining pre-existing unchanged-line/header warnings
  only); cppcheck `test_tunnels_api` memleaks fixed; test counts/assertions
  unchanged (recorded reported counts: `d2_registrymatch` 138 Linux,
  `d2poolmatch` 162, `d2_flightmatch` 314, `d2_enginematch` 561,
  `d2_bootmatch` 74, `d2_dialmatch` 415; backend `test_tunadmit` 14 tests /
  1651 checks, `test_tunproto` 55/540, `test_tunsup` 200 pass + 1 skip /
  2631, `test_tunrun` 200/1429, `test_tunnels_api` 100/944,
  `test_strategies_api` 10/3432, `test_tunsnap` 6/1402,
  `test_tunnel_strategy` 8/725, `test_strategy_compat` 2/38,
  `test_strategy_requirements` 3/49).
- `c7d7d85` (backend production): `tunadmit.c` defensive `rec == NULL` guard
  gives 0 analyzer errors (returns `FIRC_ERR_STATE`/ADMISSION code
  `invalid_record`); `tunproto.c` braces; `tunsup.c` branch clones
  restructured; all 8 new PR-4 `tunsup.c` functions reduced to `<= 2048 B`
  GCC stack frames (largest `d2_spawn_child_proc` 1840 B; previously
  13,216/13,248 B) using `slot_t` loop-thread scratch and `noinline` split
  helpers, with no semantic changes; only pre-existing base frames exceed
  budget.
- `b264e0a` (tunvless production + harness client): changed-line clang-tidy
  warnings 0; cppcheck production changed files 0 real findings (`main.c
  choose_node()` `int out[...] = {0}` init removes a pre-existing uninitvar
  warning; `d2pool.c` cast cleanup uses `uintptr_t`; `d2dial.c`/`d2engine.c`
  branch clones collapsed; `control.c` explicit NUL after changed memcpy paths
  and dead store removed; `main.c` braces); strict frame audit unchanged
  except pre-existing `main.c` 2784 B. Relay/tail final behavior: any
  EAGAIN/zero-progress relay write (including offset 0) is adopted into the
  lazy bounded 64 KiB tail and returns `SEND_OK` so stack `due()` returns
  `next_ms = 0` and arms EPOLLOUT (whole-write fast path remains
  zero-copy/no alloc); `relay_blocked` records a stack-sized (`<= 16 KiB`)
  call refused by a full tail (`SEND_AGAIN` without writing new bytes) and
  yields one-shot `due()` `next_ms = 0` after the pending tail drains, then
  `-1`; larger/overflow rules unchanged; tail heap freed on
  drain/close/dead/clean/finish/abort. This fixes an observed
  EAGAIN-at-offset-0 stall where the stack early buffer waited ~1 s for a
  loop timeout wakeup; `client.py recv_until_close()` now honors the full
  `--timeout` deadline across idle per-recv socket timeouts. Reported
  fix/audit context (not Pre-CI/CI rerun results): 120/120 relay stress,
  non-root 5x flow + 3x all, root/sudo 5x flow + all.

## Matrix (§6 invariants to PR-4 test sources at b264e0a)

Statuses describe source coverage and whether a gate is wired; they are not
run results. "Residual S9/PR-5/PR-6" items remain genuinely pending.

| ID | Coverage at b264e0a | Status / residual gates |
| --- | --- | --- |
| O1 no hidden copies / registry views | `d2_registrymatch`: accounting equality (`decoded_accounted == estimate.resident_bytes`), views pointer identity, D2 survives input free/mutation, double free/NULL accessors. `d2_bootmatch`: boot registry/pool/view assertions, atomic zeroed failure, pool empty after free. | Source-level coverage present (unit). Malloc-failure-every-point/ASan zero-allocation wrapper for PR-4 paths remains residual S9. |
| O2 ownership/exact pool counters | `d2poolmatch`: pool/quota exact accounting, coalescing, reject double/foreign/quota mismatch, lease/fd exact-once tokens. `d2_dialmatch`: pool empty after APPLIED/clean/abort/relay and no pool activity during direct relay/2 MiB stream. Single context mutex in `d2dial` serializes pool/attempt across existing stack threads; no new global allocator/threads in `desync2` core. | Unit/integration coverage present; multi-thread TSan/static grep gate for the dialer context remains residual S9. |
| O3 single supervisor ledger | `test_tunadmit`: 4 MiB boundaries, mixed sizes, 64 launch/tunnel slots, exact ledger snapshot. `test_tunsup`: one cache/admit owner per supervisor; `d2_manual_launch...` asserts one reserved record/resident bytes/gate-temp/refcounts; `d2_d1_auto_and_pinned_do_not_use_b4_resources` asserts D1 paths acquire zero ledger/cache resources; `d2_gate_wait...` asserts single reserved record and temp separate; `d2_budget...` fills a real 4 MiB ledger across multiple tunnels with real snapshots; clean ledger/cache after stop. No second budget module in PR-4. | Pure + fake-child integration coverage present; live multi-tunnel relay/netns D2 concurrency and PR-6 Auto/policy integration remain residual S9/PR-6. |
| O4 immutable handles/dedupe/refcount/cache limits | `test_tunsnap`: content-key dedupe/refcounts, stale/foreign/double release, 2 generations/4 MiB/2 MiB-per-handle limits, slot reuse generation; `test_tunadmit`: launch/last-good refcount matrices; `test_tunsup`: content dedupe/generations/limits, live gen/ref counts through overlap/rollback/crash-after-ready, cache clean after stop; `d2_tunsnap` host static-compat ordering expectation updated for flow-only D2. | Pure + supervisor integration coverage present; ASan/leak CI run results remain in audit/CI artifacts (not claimed here). |
| O5 independent FD offset/closure/no leak | `test_tunsnap`: fresh offset 0 per export, read-only/write-refused, memfd/fallback fault cleanup, all created FDs closed; `d2_registrymatch`: FD closed after success/error/offset/short-read, pipe/temp/memfd paths; `d2_bootmatch`: snapshot FD closed on every boot outcome (success, grant/ID/raw/snapshot failures, null output), `ctl_close_inherited_fds_except` keeps only keep_fd and closes others; `test_tunsup`: export failure fresh/overlap cleanup, FD 198 source guard (parent EBADF, child exact bytes), child reads exact bytes from 198, cache clean after stop; `desync2-boot.sh`: snapshot FD closure via `/proc` during handshake; netns harness sanity checks `/proc/<pid>/fd/198` absent after successful load (source). | Unit/script/fake-child integration + e2e source present; e2e run results not claimed; exhaustive all-failure-point child FD leak sweep remains residual S9. |
| O6 policy const views | `d2_registrymatch`: pointer-only view/iteration, requirements derived from helper; `d2_bootmatch`: borrowed view into registry from manual ID validation. | Interface present; PR-6 policy tests pending. |
| F1 one inherited FD/no path | `d2_registrymatch`: temp-file FD, Linux memfd, fork-writer pipe, independent offsets, no filename argument in registry API; `test_tunsup`: exact fresh D2 argv contains `--desync2-snapshot-fd 198`/reserve/await-start and no `--desync-mem`/`--desync-pin`, child reads exact bytes from FD 198; `d2_bootmatch`: CLI requires snapshot fd with ID and rejects fd-only/duplicates; `desync2-boot.sh`: help/CLI/conflicts; netns harness source: argv checks (FD 198, no await-start/mem/pin), no `.desync`/`.policy`, no dsylearn threads. | Registry + CLI/supervisor + fake-child + script/e2e source coverage present; netns/CI run results not claimed; explicit no-envelope/strace child check remains residual S9 (harness uses argv/threads/files and `/proc` checks). |
| F2 read once/2 MiB+1/EOF/short/extra/close always | `d2_registrymatch`: empty FD, truncated header/body, trailing byte, bad magic/hash, entry-count limit, over-2 MiB buffer, fake EINTR/short-chunk read, read error, decode error, FD closed/out zeroed, offset test; `d2_bootmatch`: empty/truncated/trailing snapshot DOC_LIMIT, >2 MiB SET_LIMIT, FD closed, atomic zeroed, null-output close; `d2registry` fixed 2 MiB+1 cap and closes always; `desync2-boot.sh`/harness corrupt/truncated/oversized snapshots. | Selected boundaries unit/script/e2e-source coverage present; full truncation-offset sweep/fault injection remains residual S9/e2e. |
| F3 structured DOC/SET, atomic reject | `test_strategy_requirements`: flow/raw/unsupported/ABI/schema/NULL; `d2_registrymatch`: `d2_set512` boundary/D2-set limit/short/zero/sentinel grants/limits rejection/atomic registry zero; `d2_bootmatch`: boot failures atomic/zeroed/FD closed, zero reserve SET_LIMIT, raw OTHER; `desync2-boot.sh`: exact `bad_config` JSON kind/why, exit 2, no ready/prepared, raw why mentions flow-only, reserve short/zero/over; `test_tunproto`: `d2_prepared`/`bad_config` parse/kind validation; `test_tunsup`: structured bad_config kind/why surfaced in state, exit-2 generic why, prepared-then-bad_config; `tunadmit` strategy-error mapping tests. | Child emission, proto parser, supervisor mapping, script and fake-child tests present; netns badcfg suite source present (not run here); residual e2e results/S9. |
| F4 no TUN/ready before decode/probe; bad-config cleanup | `d2_bootmatch`: boot failure zeroed/no pool, control events, handshake failures; `desync2-boot.sh`: `bad_config` before ready/prepared, no `desync2 (flow-only)` start log, prepared->bad_config order, handshake failures emit bad_config other; `d2_dialmatch`: no TUN/ready path, first-byte failures fatal; `test_tunsup`: D2 ready confirms only after `d2_prepared`+`d2start`+identity, early secondary ready ignored, bad_config/exit2/handshake tests no child/loop; `fake_tunvless.sh` modes; netns flow badcfg suite verifies no `d20` TUN, no ready, D1 tunnel stays alive/no leftover D2 process (source). | Unit/fake-child/script + e2e source coverage present; live netns run results not claimed; raw startup capability probe remains PR-5 (PR-4 startup refuses raw ID at boot). |
| F5 memfd + immutable unlinked fallback | `test_tunsnap`: real memfd and unlinked fallback, injected fallback path/modes/read-only/offset, fault injection across stages (memfd seal, temp write/chmod/open/unlink/lseek, FD exhaustion), no leftovers; host bytes/static-compat test; `test_tunsup`: real export through launch tests, export-failure cleanup, FD 198 guard; `d2_default_fallback_dir()` prefers `FIRC_APP_RUN_DIR` if accessible/writable with test setter `firc_tunsup_set_snapshot_fallback_dir_for_test`. | Library + supervisor export integration coverage present; explicit committed test of the fallback-dir override/`FIRC_APP_RUN_DIR` selection (and a NULL-dir `/tmp` library default path) remains a residual gap (seam exists, not asserted in committed tests); e2e run results not claimed. |
| F6 ready generation/FD/gate binding | `test_tunadmit`: wrong/stale pid/uid/generation/double release rejected, ready only from SPAWNED/matching pid, stale ready after reaped ignored, gate held through failure/reap and auto-released on ready/spawn-fail/reap. `test_tunsup`: primary ready binding requires prepared+start_sent+matching uid/gen/pid and calls `launch_ready`, secondary ready ignored before handoff; stale reap pid ignored; d2_prepared -> stop/reap old -> d2start ordering and applied-state delay (`d2_overlap_old_serves_until_prepared_and_applied_state_delays`); bad_config/exit-2/timeout tests; gate/temp release/timeout tests. | Pure + fake-child integration coverage present; live netns multi-process handoff run results not claimed; PR-6 Auto pending. |
| B1 single estimate/reservation/accounting | `test_tunadmit`: `check_grant`/`launch_acquire` estimate validation, grant checks including `granted==0` → `grant_insufficient`, metadata-heavy `d2_resident_bytes > resident_bytes` accepted with 512 KiB cap (`d2_set_limit` for over-512 KiB), exact synthetic limits; `test_tunsup`: computes estimate from exact host/handle bytes (`firc_strategy_snapshot_estimate`), asserts argv reserve == estimate.resident_bytes, modifies real snapshots/budget; `d2_registrymatch`: accounting equality, short/exact/larger grants, `d2_set512` full resident >512 KiB, zero/sentinel grants; `d2_bootmatch`: exact/short/zero/oversize/omitted reserve; existing PR-1 `test_strategy_alloc`/`test_strategy_snapshot` remain in backend build. | Module + supervisor integration coverage present; allocator-counter D1-only/32-D2/BE MIPS cross gate and CI run results remain residual S9 (not claimed here). |
| B2 reservation lifecycle | `test_tunadmit`: acquire before spawn, spawn failure immediate release, ready retains, terminate/reaping never release, confirm_reap only release, normal exit after reap, double/foreign/stale/pid reject. `test_tunsup`: real spawn/ready/reap hooks; spawn failure releases reservation immediately (`d2_spawn_failure...`); timeout keeps reservation/gate/temp until confirmed reap (`d2_timeout_keeps...`); crash after ready releases reservation on reap and keeps last-good (`d2_crash_after_ready...`); stop cleans ledger/cache. | Pure + fake-child integration coverage present; live netns run results not claimed. |
| B3 structured refusal before spawn, no impact | `test_tunadmit`: exact budget/+1 refusal with reason/ledger, running old unaffected in pure restart matrix; `test_tunsup`: `d2_export_failure_fresh_and_overlap_cleanup` (old untouched, reservation intact, no extra start), `d2_budget_overlap_stop_first_and_refusal_before_old_stop` Part B (real 4 MiB ledger refusal before stopping old, old stays UP/ready, no starts, why contains `SET_LIMIT/budget` and `restart refused before stopping old`); netns badcfg suite D1 coexistence source. | Pure + fake-child integration coverage present; live two-tunnel netns/D1 relay run results not claimed; PR-6 Auto integration pending. |
| B4 single-flight/temp budget | `test_tunadmit`: two launches wait/busy/timeout, FIFO grant/foreign/double gate release, bounded 8-waiter queue, gate held through kill/reap and released on ready/fail, temp budget separate 2 MiB/workspace limits/one active set/release. `test_tunsup`: `d2_gate_wait_busy_timeout_and_temp_budget` (two D2 tunnels: second waits with bounded 150ms timeout → BAD_CONFIG `busy/wait_timeout`; immediate `wait_ms=0` → `busy/gate_busy`; one reserved record; temp transport=handle len/workspace=resident separate and active during hang; gate/temp released on stop; no spawn for refused), fake child integration. | Pure + fake-child integration coverage present; real second-launch child/Auto-class network e2e remains residual S9/PR-6. |
| B5 restart pre-check matrix | `test_tunadmit`: overlap exact 4 MiB, stop/reap-first exact boundary, +1 refusal before old stop, unknown/stale old uid, overlap failure old stays with reservation, last-good swap/refcounts/third generation refusal, stop-first rollback fresh reservation, stop-first success last-good, populated refusal identifiers. `test_tunsup`: overlap old serves until prepared and applied delay, pre-prepared overlap failure old untouched, post-prepared failure rolls back old, rollback uses immutable last-good across host change, rollback failure stops without loop, full-ledger stop/reap-first + rollback + refusal before old stop, export failure overlap cleanup, timeout/crash-after-ready, spawn failure. | Pure + fake-child integration coverage present; live helper/TUN handoff and netns multi-tunnel rollback tests remain residual S9 (not run here). |
| B6 last-good deterministic lifecycle | `test_tunsnap` cache tests + `test_tunadmit`: commit/failure/reap/remove/shutdown last-good refs, refcount identity, cache byte/generation totals, tombstone reuse; `test_tunsup`: crash-after-ready keeps last-good/releases on reap, rollback retains immutable last-good across host snapshot change, rollback failure leaves last-good ref until stop then clean, cache clean after stop, generations/limits. | Pure + supervisor integration coverage present; ASan/leak CI results and multi-tunnel live integration remain residual S9. |
| B7 three transactions DOC/SET separation | `test_strategy_requirements` + existing PR-1 catalog/snapshot/strategy tests (in backend build, not run here); `test_tunadmit` runtime replacement refusal/rollback preserves old last-good; `test_tunsup` real-snapshot budget refusal before stopping old and rollback paths; `test_strategy_compat`/`test_tunnel_strategy` flow-only vs raw DOC/SET compat expectations. | Pure/PR-1/static-compat/fake-child coverage present; full staging/runtime API integration and Auto pending PR-6; run results not claimed. |
| B8 no global thread/traffic/cgroup arbiter | `tunadmit` uses only a short internal mutex per pure operation, no callbacks/waits/I/O; `tunsup` supervisor loop thread owns one ledger/cache; `d2dial` has one context mutex for pool/attempt (no global allocator hooks/arbiter); `test_tunsup` multi-tunnel ledger/gate/temp fake-child tests. | Static/source review + pure + fake-child multi-tunnel integration present; live-tunnel concurrency/TSan e2e remains residual S9. |
| N1 byte-exact flow segmentation/plan vectors | `d2_flightmatch`: `HELLO_WWW` anchors, multi-record/mixed-minor, split/tlsrec/split+tlsrec plans, delay placement, tail payload, >16 KiB record framing, zero-cut fallback, limits/overflow; `d2_enginematch`: tlsrec golden bytes, quantum/delay byte-exact sends, after-flight suffix; `d2_dialmatch`: applied/relay exact bytes, 2 MiB stream, real loopback; netns harness source verifies server stream/TLS parse/expected tlsrec with independent `d2netlib` and `verify.py` (split/tlsrec/real TLS/HTTP/2 MiB upload). | Local vectors + harness source present; netns/TLS-server/real chunking e2e run results not claimed; shared golden vector provenance remains residual S9/PR-5. |
| N2 positions/ports/payload/repeats/delay/raw fields | `d2_flightmatch`: NUM/anchors/negative/drop/duplicate-cut dedupe/unknown base, profile order/port ranges/payload masks/HTTP anchors, zero-cut/raw/multi-raw rejection; `d2_enginematch`: delay/quantum; `d2_dialmatch`: split/tlsrec IRs via test builder; `d2flight.h` documents supported shapes/zero-cut/delay. `seqovl`/`nodrop`/`repeats` raw semantics not executed (PR-5). | Flow fields covered in unit source; raw fields/vectors/provenance pending PR-5/S9. |
| N3 no double send/replay/terminal one-shot | `d2_enginematch`: partial send/EAGAIN/EINTR no resend, commit error no suffix/no extra sends, result one-shot, close idempotent, clean/abort terminal; `d2_dialmatch`: single TCP session/no second connection/no `SEND_REDIAL`/no spare, relay tail no duplicate/byte-exact 2 MiB partial stream, clean drain no resend/new bytes SEND_AGAIN, post-commit abort no double close, zero-accept clean refusal SEND_FATAL/close; final adapter adopts any EAGAIN/zero-progress relay write including offset 0 into lazy bounded 64 KiB tail and returns SEND_OK, full tail refuses stack-sized calls with SEND_AGAIN + one-shot `relay_blocked` due wake (source; fix-context 120/120 stress not a Pre-CI rerun); `d2_manual...` asserts no pin/mem args. | Engine + adapter unit/integration source coverage present; PR-5 raw paths pending. |
| N4 error/fallback classification/clean bytes | `d2_enginematch`: not-applicable/HTTP/SSH/timeout/64 KiB/first-byte no-pool/plan wait/raw clean vs commit errors abortive linger+close; clean owned bytes exact/original, double release rejected; `d2_flightmatch`: tlsrec finish clean returns original bytes; `d2_dialmatch`: clean passthrough drain, local-error clean, overflow zero-accept fatal/close, timeout due, server-first responses, post-commit abort RST/linger, finish deferred; `d2_bootmatch`: raw strategy refusal; netns passthrough/server-first source. | Engine + adapter unit/integration + script/e2e source coverage present; netns run results not claimed; raw error classification/PR-5 pending. |
| N5 timeouts/no busy-loop/admission wait | `d2_enginematch`: 250 ms collection from first byte (not reset), 1000 ms admission deadline, 50 ms retry, bounded retry calls, first-byte no-pool immediate clean, EAGAIN one call per step, delay absolute no reset; `d2_dialmatch`: timeout due at 250/remaining 1/expiry, relay tail due=0, clean drain due; `b264e0a` adapter adds one-shot `relay_blocked` due `next_ms=0` after pending tail drain then `-1` (fix context); `test_tunsup`: bounded gate wait 150ms timeout / 0 busy, launch timeout reservation held until confirmed reap; netns harness 2 MiB upload/reply and backpressure source. | Flow + adapter + supervisor fake-child timeouts covered; netns backpressure run results and raw retry/backoff remain residual S9/PR-5. |
| N6 UDP/QUIC refusal/separation | `d2_registrymatch`: runtime iter refuses UDP/multi/zero protocol bits; `d2_dialmatch`: `flow_open` refuses UDP or QUIC inputs (`udp`/`quic` flags) and non-TCP before touching session/socket/pool for ports 53/443/8443 and IPv6, caps test (no PRECONNECT/UDP_OWN/ACK_PACED, `DC_NO_UDP6`), `dgram_frame` returns 0, `deliver` rejects udp; netns flow UDP/QUIC source (generic UDP/443, real QUIC Initial when crypto available else deterministic shape with recorded skip, UDP/8443, no TCP connector opened, no UDP datagram from WAN except allowed fallback source, client refusal/drop never direct); README/flow harness. | Dialer refusal unit + netns e2e source present; no run results claimed. |
| N7 IPv6 flow/raw behavior | `d2_dialmatch`: `test_ipv6_flow_only` (loopback ::1 skip only if unavailable; split applied/relay exact/pool released); `d2_enginematch`: `ipv6` stored unused for flow planning; raw-req strategy returns clean `LOCAL_ERROR_CLEAN` on generic flow; netns `ipv6` case source (optional skip if kernel IPv6 addresses/forwarding unavailable). PR-4 has no IPv6-specific raw `not_applicable` branch; manual raw IDs fail startup. | Flow-only IPv6 adapter test + netns case source present (not run here); **PR-5 S8** must implement/test `d2_raw_strategy_passthrough_ipv6` `not_applicable` semantics and raw probes; contract §4.7.5/§7.2. |
| N8 handshake/proxy compatibility | Parser tests include all 9 HTTP methods including `CONNECT` and CRLFCRLF/suffix; `d2_dialmatch` server-first SSH/SMTP banners, read-first banner, relay response; netns harness source real TLS via Python `ssl` + `openssl` temp cert for split and tlsrec, HTTP GET/POST/CONNECT, server-first with latency bound, passthrough cases; 2 MiB upload/reply. | Unit parser/adapter + harness source present; netns/real-server run results not claimed. |
| N9 raw wire semantics | `d2poolmatch`: lease/fd ledger limits primitives only; `d2_flightmatch`/`d2_enginematch`/`d2_dialmatch` only test raw rejection/clean behavior; no raw plan/frame/checksum/repair/send/probe. | **Pending PR-5** (raw core/raw-in-engine/golden vectors/privileged netns; PR-5 branch separate and not included). |
| N10 no cJSON/libyaml/compiler in tunvless | `src/tunvless/Makefile` links JSON-free subset + generated D1 descriptors + D2 boot/core/d2boot/d2dial; `d2_bootmatch`/`d2_dialmatch` and other `d2_*match` link JSON-free subsets (`d2_bootmatch` adds control/ckcode for emitter tests); fixtures binary only; `d2boot.c`/`d2dial.c` contain no JSON/yaml/compiler; harness README notes tunvless never parses JSON. | Static split/link source present; explicit `nm`/CI symbol/link gate remains residual S9/N10. |
| N11 no D1 regression | PR-4 core commits `d58a94e`/`04eed35`/`268f6f8`/`94592cd` do not modify D1 sources/stack/main/control; S5/S6 add manual D2 branch/events only, leave D1 dial paths/argv unchanged; `desync-pin.sh` unchanged and still in `e2e`; `test_tunsup` includes D1 auto/pinned B-4 isolation, auto desync argv unchanged with snapshot, manual D1 argv tests, manual catalog reasons/recovery; `test_tunrun` manual D2 clear/launch host test; `test_strategy_compat`/`test_tunnel_strategy` D1 cases; netns `d1` case source; README d1 smoke. | Unit/integration/source coverage present and e2e/netns wiring includes D1 scripts; no D1 run result claimed here; combined-tree `make test`/sanitizer/e2e results remain in CI/audit artifacts. |
| N12 portability/stack/alloc/FD leak | D2 modules use fixed-width ints, no float/NEON/SSE/alloca/VLA/large stack arrays, no threads in `desync2` core (adapter uses existing pthread mutex/stack threads), injectable clock/I/O; constant checks in `d2poolmatch`; FD cleanup tests in `d2_registrymatch`/`d2_bootmatch`/`test_tunsnap`/`test_tunsup` and scripts/harness; CI `tunvless_cross` qemu test list adds five `d2_*match` tests (aarch64/mipsel/mips), `desync2_netns` job added; `desync2-e2e`/`desync2-boot-test` targets and new fixture; post-audit cleanup `c7d7d85`/`b264e0a` reduces the 8 new PR-4 `tunsup.c` frames to `<= 2048 B` (largest 1840 B) and clears changed-line production analyzer findings (reported facts; see cleanup section). | Cross/netns/sanitizer jobs are wired in workflow/source; no Pre-CI rerun/run results claimed here; raw runtime probe (`d2caps`/`d2raw`), explicit symbol gate, device RSS/HWM measurements and target-device perf remain residual PR-5/S9. |

## Residual gaps and pending gates after PR-4 HEAD b264e0a

- **S5 manual flow e2e (source present; results not claimed):** CLI
  `--desync2-id`/`--desync2-snapshot-fd`/`--desync2-reserve`/
  `--desync2-await-start` tests in `d2_bootmatch.c`/`desync2-boot.sh`; adapter
  split/tlsrec/relay/clean/server-first/UDP-QUIC/real-loopback/IPv6 tests in
  `d2_dialmatch.c`; netns harness `run-netns.sh` flow/ipv6/d1 + `selftest`
  with `d2_tlsrec` fixture and manifest SHA checks, additive `desync2-e2e`
  and `desync2-boot-test` targets (existing `e2e` target left untouched), and
  the separate `desync2_netns` CI job (runs `selftest` + `flow`, rejects exit
  77 as failure, and uploads artifacts). Run/pass results are authoritative
  only in audit/CI artifacts; Pre-CI Gate rerun results were not available
  while this doc was updated (final PR-4 HEAD `b264e0a`). The `b264e0a`
  relay-tail adoption + `relay_blocked` wakeup and `client.py` full-timeout
  `recv_until_close()` fix address an EAGAIN-at-offset-0 stack early-buffer
  stall; reported fix/audit context (not a Pre-CI rerun/CI result) was 120/120
  relay stress, non-root 5x flow + 3x all, root/sudo 5x flow + all. Note the
  `desync2-boot-test` target exists, while CI's `build_test`/`tunvless` unit
  jobs run the `d2_bootmatch` unit test via `make test`; `desync2_netns` runs
  `selftest` + `flow` (not `desync2-boot.sh`). The gate else-notice was
  updated at `3da2b85` to say the manual Desync2 CLI is not present in this
  revision (the gate passes at HEAD because `--desync2-id` is present).
- **S6 supervisor B-4 integration (source present; results not claimed):**
  `test_tunsup.c` 16 D2/B4 tests and extended `fake_tunvless.sh` modes cover
  FD 198/argv/ledger/handshake, D1 auto/pinned isolation, structured
  bad_config kind/why/exit-2, gate wait/busy/timeout + separate temp,
  reservation held through timeout until confirmed reap, overlap old serves
  until prepared/applied delays, pre-prepared failure old untouched,
  post-prepared rollback, immutable last-good across host change, rollback
  failure no-loop, export failure cleanup, FD 198 source guard, spawn failure
  release, crash-after-ready reap release/last-good, cache
  dedupe/generations/limits, full-ledger stop/reap-first + refusal before old
  stop. Updated `test_tunproto`/`test_tunrun`/`test_tunnels_api`/
  `test_strategies_api`/`test_strategy_compat`/`test_tunnel_strategy` and
  `test_tunadmit`/`test_tunsnap` cover event parsing, host forwarding,
  flow-only/raw compat, metadata-heavy grants, and refusal identifiers.
  Missing explicit committed assertion for the `snapshot_fallback_dir`
  override/`FIRC_APP_RUN_DIR` selection seam and live netns multi-tunnel
  handoff/rollback remain residual gaps (not failures; simply not asserted in
  committed tests).
- **PR-5/S9 raw and acceptance (genuinely pending; PR-5 branch
  `desync2/pr-5-raw-prep` commit `929f31f0`, S7 audit fixes, is separate and
  not included):**
  raw privilege/probe tests, golden raw frame vectors across
  x86_64/aarch64/mipsel/MIPS be, privileged raw netns captures, repair/RST/
  lease/fd quotas, `d2_raw_strategy_passthrough_ipv6` not_applicable S8
  semantics, shared golden vector provenance with PR-1 (G10 §3.5), explicit
  cJSON/libyaml symbol checks, sanitizer/stack/alloc/ASan/TSan/static-analysis
  run results, qemu-user functional runs/optional QEMU-system tests,
  target-device RSS/CPU measurements, and S9 acceptance results.
- **PR-6 (genuinely pending):** Auto D2/policy/learner/`pol_candidate_desc`,
  full staging/runtime API integration for B7, and related policy tests.
- **Documentation/CI cleanup (`3da2b85`, closed) and post-audit cleanup
  (`717df4c`/`c7d7d85`/`b264e0a`, closed):** the previously noted stale
  comments in `tunadmit.h`/`tunsnap.h`, outdated `tests/desync2/README.md`
  boundary text, and the CI gate else-notice pending-integration placeholder
  were refreshed in cleanup commit `3da2b85`; the existing `e2e` target was
  kept separate from the flow harness so the D1 `sudo make e2e` job is
  untouched. Test clang-tidy diagnostics, changed-line/backend analyzer
  findings, the eight large new PR-4 `tunsup.c` stack frames, and the relay
  offset-0 backpressure wakeup/client timeout behavior were addressed in
  `717df4c`/`c7d7d85`/`b264e0a` (see cleanup section; reported counts
  unchanged). No stale wording or pending pre-CI fix items remain in the PR-4
  docs/code/comments; remaining gates are the genuinely pending S9/PR-5/PR-6
  items above.
