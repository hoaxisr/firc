# Desync2 PR-5: test coverage matrix at HEAD dabb3fb

This matrix maps the raw execution, startup, backend, fixture, harness, and CI
coverage of PR-5 to the source files present on branch `desync2/pr-5-raw` at
behavior HEAD `dabb3fb03a714677d59d39f2caee9de5c9d863f2`.  It is a docs-only
actualization: the sources and reported verification notes were reviewed
without changing code, tests, fixtures, harness, or workflow, and the PR-5
contract/matrix/provenance docs are the only files changed by this update.

The PR-4 lineage base is `b264e0a` (PR-4 follow-up after docs cleanup
`3da2b85`); PR-5 commit chain is:

`b264e0a -> 4c568db -> 4d6d40b -> 2b3d44b -> a411ff6 -> 95fd1b4 -> 363cd89 -> dabb3fb`

This matrix records **source-level coverage, wiring, and the reported check
counts from PR-5 verification notes**: no test, harness, or CI job was run as
part of preparing this docs-only update, and no new pass/fail or CI result is
claimed here.  The reported counts below are context from those notes, not
authoritative CI artifacts.  Statuses marked residual/pending describe S9,
PR-6, PR-7, local-environment, and audit/CI-artifact gates that remain outside
this documentation update.

## 1. Test source inventory

### 1.1 Tunvless unit tests and shell scripts

| File | Structure / PR-5 coverage source |
| --- | --- |
| `src/tunvless/tests/d2_raw_enginematch.c` | 17 test functions using fake `d2_raw_ops_t`/`d2_io_ops_t`, fake lease ledger, fake clock, injected/fake RNG and synthetic IRs (`d2_testir.h`): `test_flow_and_ipv6`, `test_mixed_profiles_execution`, `test_attrs_order_and_failures`, `test_plan_statuses_and_peer`, `test_pmtu_and_ts_plan_fields`, `test_socket_open_failures`, `test_happy_path_full`, `test_suffix_and_afterflight`, `test_sender_progress`, `test_deadline_and_send_errors`, `test_repair_clean_failures`, `test_repair_unconfirmed_and_committed_failures`, `test_restore_unconfirmed_lease_handoff`, `test_finish_cancel_close`, `test_planning_wait_and_pool_accounting`, `test_md5_rng_deltas_and_clean_suffix`, `test_relay_zero_copy_after_raw`. Covers flow/raw path classification, mixed profiles, IPv6 clean passthrough before mutation, attrs read order, raw plan statuses/peer peek, PMTU/TS tuple/frame fields, lazy raw socket open-failure matrix, full commit/repair/queue/NO_WP/wire/suffix flow, EAGAIN/ENOBUFS/EINTR/delay/deadline, clean vs committed abort, `SNDBUF_UNCONFIRMED` and lease handoff/close guard, finish/cancel/close, bounded plan wait/pool accounting, attempt struct size/scratch bound (`sizeof(d2_attempt_t) <= 4096` and contains `raw_frame`), local ledger/default ops/RNG, MD5/pattern/deltas, flow unchanged, post-raw zero-copy relay. |
| `src/tunvless/tests/d2rawmatch.c` | 23 test functions with fake raw syscall table, fake pool/ledger and independent reference frame/checksum builder: `test_fake_attempt_seam`, `test_frame_golden`, `test_frame_edges`, `test_attrs`, `test_peer_check`, `test_raw_sock`, `test_plan_basic_golden`, `test_plan_positions_and_delay_chunks`, `test_plan_overlap_disorder`, `test_plan_nodrop_blob_repeats`, `test_plan_fixtures`, `test_mixed_profiles_policy`, `test_plan_limits_and_errors`, `test_repair_happy`, `test_repair_clean_failures`, `test_repair_committed_failures`, `test_repair_lease_lifecycle`, `test_repair_sndbuf_unconfirmed`, `test_repair_budget_limits`, `test_sender_quantum_and_golden`, `test_sender_retries`, `test_sender_deadline_delay_rng`, `test_sender_invalid`. Covers golden wire constants (from `raw_golden_ref.py`) and 96-case independent sweep, frame edges/max frame, attrs read order/fail-closed/inheritance, peer peek statuses, raw socket fd quota/attrs/cleanup, plan semantics for positions/chunks/overlap/disorder/NODROP/blob/repeats/delay/deltas, fixture-based planning (`d2_flow.snap`, `d2_raw.snap`, `d2_raw_exec.snap`), mixed-profile policy and same-profile `UNSUPPORTED`, plan limits/errors, repair happy/clean/committed/lease/SNDBUF_UNCONFIRMED/budget paths, sender quantum/retries/deadline/delay/RNG/invalid. |
| `src/tunvless/tests/d2capsmatch.c` | 7 test functions (non-Linux stub test conditional): `test_success`, `test_raw_failures`, `test_repair_failures`, `test_loopback_failures`, `test_enosys_and_invalid`, `test_process_once`, plus `test_nonlinux_stub` when `!__linux__`. Uses fake ops to assert raw socket + IP_HDRINCL close, loopback connected-pair repair ON/SEND queue/QUEUE_SEQ/NO_WP order, no ordinary `TCP_REPAIR_OFF` fallback, failure-path fd cleanup/close errors, ENOSYS/invalid argument behavior, bit names/missing reason formatting, raw-usable exact 3-bit intersection, one-shot `d2_caps_process_once` cache/no extra syscalls, non-Linux ENOSYS sys table behavior. |
| `src/tunvless/tests/d2_bootmatch.c` | 6 test functions (`test_parsers`, `test_handshake`, `test_control_events`, `test_fd_except`, `test_boot`, `test_boot_raw_caps`). PR-5 adds `test_boot_raw_caps`: flow-only ignores caps override/no `caps_valid`; fake-only `d2_raw.snap` rejected `NON_CONSUMING` both with caps override and production entry before probing; `d2_raw_exec.snap` missing caps rejected `OTHER`/`capabilities` before pool with FD closed/zeroed boot, full caps 0x0f succeeds with stored caps/pool/FD closed; synthetic consuming raw view missing each of flow/raw/sendq/no_wp rejected with exact missing bit, NULL override fails safely, all caps succeeds and can open an attempt; synthetic flow view ignores zero caps; synthetic fake-only/NODROP-only non-consuming and same-profile tlsrec+multisplit unsupported refused. Existing tests cover CLI parsers/control events/handshake/FD closure/zero-grant/oversize/null output/raw refusal. |
| `src/tunvless/tests/d2_dialmatch.c` | 21 test functions: 19 existing flow/adapter/loopback tests plus `test_raw_dialer_handoff_and_abort` and `test_raw_dialer_ipv6_passthrough`. Raw tests assert context-owned raw ledger defaults (512 KiB/8 leases/8 fds) and sys ops/RNG defaults, raw apply/relay with zero normal bytes sent during apply, lease handed to session after `APPLIED` while fd stays open, `d2d_flow_open`/take guards, close closes TCP fd first then releases lease exactly once (idempotent, no double release), post-commit transport failure aborts raw+TCP RST+lease once with fd closed/pool released, raw-required IPv6 clean passthrough exact bytes/zero raw calls/untouched ledger/pool. Existing flow tests remain coverage for `describe`/relay/clean/abort/finish/2 MiB/real loopback/IPv6 flow. |
| `src/tunvless/tests/d2_flightmatch.c` | 10 test functions; `test_limits_and_raw` adds mixed-IR assertions: mixed flow-only profile + raw profile whole-IR requirements include raw, selected flow profile on port 443 plans 2 steps, selected raw profile on 8443 yields `D2_PLAN_UNSUPPORTED`, unmatched port yields `D2_PLAN_NOT_APPLICABLE`. Existing collector/positions/split/tlsrec/zero-cut/limits coverage unchanged. |
| `src/tunvless/tests/d2_enginematch.c` | 12 test functions, unchanged source. Links updated `DESYNC2_CORE_SRC` (including raw core) and `osrand.c`/pthread; retains flow engine transition/open/timeout/first-byte/plan-wait/raw-clean/split/quantum/tlsrec/after-flight/commit-failure/cancel/close/IO-requirement/no-IO-after-relay coverage as flow regression. |
| `src/tunvless/tests/desync2-boot.sh` | Shell test (TUN-less/root-less, exits 77 without binary/fixtures): CLI validation (help flags, conflicts, ID/fd/reserve values/duplicates), boot failures with exact `bad_config` kinds/exit 2/no `ready`/no `d2_prepared`/no `-> desync2` start log, reserve short/zero/over; raw fixture refusal now expects `non-consuming`; direct no-control failure emits no stdout; `d2_prepared`/`d2start` bad-line/EOF/blank lines/order/FD closure via `/proc` where visible. |
| `src/tunvless/tests/desync2/raw_golden_ref.py` | Standalone Python 3 RFC 791/793 reference for the 7 golden frame constants; no dependency on C sources; also used for provenance hashes. |

### 1.2 Backend unit tests and helpers

| File | Structure / PR-5 coverage source |
| --- | --- |
| `src/backend-c/tests/unit/strategy_test_util.h` | Adds `STRAT_TEST_D2_RAW_DOC` (fake-only raw D2 document) used by backend raw compatibility tests. |
| `src/backend-c/tests/unit/test_strategy_compat.c` | 2 greatest `TEST`s: `engine_availability_is_static_and_exact`, `static_compat_flow_raw_mixed_and_invalid`. Verifies engine DESYNC2 static availability, flow-only/raw/mixed/same-profile-raw+flow D2 compatible with empty reason, missing IR/derive-fail/invalid/source-or-engine/static-incompatible reasons, snapshot overlay; engine stays pure/no probes. |
| `src/backend-c/tests/unit/test_tunnel_strategy.c` | 8 greatest `TEST`s; updated `d2_flow_and_raw_accepted_and_invalid_rejected` verifies flow and raw D2 accepted for manual tunnels with entry/engine/protocol/slot shape, static reason preserved, defense-in-depth rejection for artificially compatible entry with derive failure, and re-acceptance on valid IR. |
| `src/backend-c/tests/unit/test_strategies_api.c` | 10 greatest `TEST`s; updated static compatibility expectations for raw D2 in loader/JSON/catalog/DOC-limit boundary tests (valid raw entry compatible with empty reason), plus unchanged PR-1/limit tests. |
| `src/backend-c/tests/unit/test_tunnels_api.c` | 100 greatest `TEST`s; manual PUT accepts raw-required D2 without runtime probe, `/desync` strategyInfo reports flow and raw D2 compatible with empty reason, snapshot FD/host behavior unchanged. |
| `src/backend-c/tests/unit/test_tunsup.c` | 201 greatest `TEST`s including PR-4's 16 D2/B4 integration tests and `manual_catalog_reasons_are_exact` updated for both raw and flow D2 passing static validation but requiring retained host snapshot bytes for launch (refused before spawn with `snapshot_unavailable` and no child). D1 isolation/B4 lifecycle tests unchanged. |
| `src/backend-c/tests/unit/test_tunrun.c` | 200 greatest `TEST`s; updated inherited/manual D2 launch test (`manual_d2_clear_is_refused_and_launches_with_host`) and unchanged flow/fallback/tunnel API tests; PR-5 adds no runner source change beyond static compat expectations. |
| `src/backend-c/tests/unit/test_strategy_requirements.c`, `test_tunproto.c`, `test_tunadmit.c`, `test_tunsnap.c` | Existing PR-1/PR-4 tests remain in backend build, unchanged by PR-5; provide requirements derivation, structured `d2_prepared`/`bad_config`, B-4 ledger/cache/rollback, and static host snapshot coverage. |

### 1.3 Fixture generator, fixtures, harness, and tools

| File | Coverage source |
| --- | --- |
| `src/backend-c/tools/gen_snapshot_fixture.c` | Deterministic generator for all four `tests/fixtures/*.snap`; adds `build_raw_exec_doc` + `raw_exec_validate` + `make_raw_exec_fixture` validating requirements `0x0f`, profile/ports/payload, stages/positions, 36-byte asset, stage/position counts, worst-case frame bound, encoding/estimate/entry accounting; writes `d2_raw_exec.snap` and manifest line; reproduces existing flow/raw/set512 bytes unchanged. |
| `src/tunvless/tests/fixtures/d2_raw_exec.snap` | Executable consuming raw fixture (13590 bytes, 72 entries, 1 D2, ID `d2:2f8684...67b9d`, SHA-256 `a3b9d50d...98d66`): TLS ClientHello on TCP 443, fake 36-byte blob `tcp_seq=-1000` + consuming `multisplit` `1,midsld`, requirements `0x0f`. |
| `src/tunvless/tests/fixtures/{README.md,manifest.txt}` | Document/record `d2_raw_exec.snap` hash/ID/contents/validation and unchanged `d2_flow.snap`, `d2_raw.snap` (fake-only refusal fixture), `d2_set512.snap`; manifest consumed by unit/harness checks. |
| `src/tunvless/tests/desync2/README.md`, `desync2/fixtures/README.md` | Document raw harness usage/cases/artifacts/limitations, fixture relationship, unchanged PR-4 flow harness (`run-netns.sh`), same-profile gap, and older-binary compatibility skip behavior. |
| `src/tunvless/tests/desync2/rawcap.py` | Stdlib-only helper: `selftest` (parser/checksums/independent raw-plan reference/verify-wire plus negative mutation cases), `probe-caps`, `capture`, `watch-fds`, `verify-wire --mode raw-exec/passthrough`; no production C dependency. |
| `src/tunvless/tests/desync2/run-raw-netns.sh` | Additive privileged harness: `selftest` (Python AST/selftests, both manifests including `d2_raw_exec.snap` hash/ID), `flow` (focused split TLS + HTTP + D1 pinned coexistence), `raw` (capability probe, startup sanity/FD 198 closure/threads/files/host), raw exec wire+capture+fd watcher, port-mismatch passthrough, IPv6 raw-required passthrough (skip cleanly if IPv6 unavailable), bad-config suite (corrupt/fake-only/small reserve/no caps with D1 pinned coexistence and no TUN/ready/leftover processes), artifacts/result.json/exit 77 skip. |
| `src/tunvless/tests/desync2/run-netns.sh`, `d2netlib.py`, `peer.py`, `client.py`, `verify.py` | Existing PR-4 flow-only harness/helpers unchanged; provide flow regression, shared topology patterns, deterministic ClientHello/TLS/HTTP fixtures, and verification used by the raw harness. |
| `src/tunvless/tests/desync2/fixtures/d2_tlsrec.snap` | Existing flow harness fixture unchanged (71 D1 + 1 flow-only tlsrec D2); manifest/hash validated by flow selftest. |

## 2. Reported check counts (source-level/reported, not rerun)

The numbers in this table are **reported from PR-5 verification notes** and
recorded as context; this docs-only update did not execute them and does not
claim authoritative CI or Pre-CI results.  Counts for greatest suites are
shown as reported tests/checks (or pass/fail/skip as noted).  Run/CI artifacts
remain the authority for execution results.

| Suite / source | Reported count | Notes |
| --- | --- | --- |
| `d2_raw_enginematch` | 1551 checks | New S8 raw engine fake-I/O suite (17 test functions) |
| `d2rawmatch` | 849 checks | S7 raw core suite (23 test functions, fake syscalls + independent reference) |
| `d2capsmatch` | 166 Linux / 170 host | Host adds 4 `test_nonlinux_stub` checks under `!__linux__` |
| `d2_bootmatch` | 103 checks | Includes new `test_boot_raw_caps` and `d2_raw_exec.snap` refusal/success coverage |
| `d2_dialmatch` | 458 checks | Includes 2 new raw dialer tests plus 19 existing flow/adapter tests |
| `d2_flightmatch` | 321 checks | Includes mixed-profile planner assertions in `test_limits_and_raw` |
| `d2_enginematch` | 561 checks | Unchanged flow engine regression suite |
| Shell scripts (`desync2-boot.sh` and helper/selftest checks) | 141/143 checks reported | Reported script check counts; `desync2-boot.sh` contains two `/proc`-conditional snapshot-FD-closure checks, so host visibility can change the count.  Source-level script tests only; not wired as a dedicated CI step (manual target `desync2-boot-test`). |
| `test_strategy_compat` (backend) | 2 tests / 57 checks | greatest tests/assertions as reported |
| `test_tunnel_strategy` (backend) | 8 tests / 739 checks | greatest tests/assertions as reported |
| `test_strategies_api` (backend) | 10 tests / 3433 checks | greatest tests/assertions as reported |
| `test_tunnels_api` (backend) | 100 tests / 969 checks | greatest tests/assertions as reported |
| `test_tunsup` (backend) | 200 pass / 1 skip / 2639 checks | 201 greatest tests total; skip is existing environment-dependent test as reported |
| `test_tunrun` (backend) | 200 tests / 1429 checks | greatest tests/assertions as reported |
| `run-raw-netns.sh raw` (privileged netns) | 49 pass / 0 fail / 0 skip | Reported root/sudo raw matrix run (wire assertions, passthrough, fd watcher, badcfg/D1 coexistence); not run by docs update |
| `run-raw-netns.sh all` (privileged netns) | 54 pass / 0 fail / 0 skip | Reported root/sudo combined run count from verification notes |
| Flow netns harness (`run-netns.sh flow` / focused flow regression) | 78 pass / 0 fail | Reported flow regression run context |
| Strict build, clang-tidy, cppcheck, frame budget, JSON-free link/symbol checks | Reported clean for PR-5 changed files | Includes `dabb3fb` frame/tidy fixes (fixture helper `noinline` keeping main frame under 2048 bytes; static snapshot entries; collapsed seqovl branch clone; test casts/fseek diagnostics).  No independent rerun by this docs update; see §4. |

## 3. Plan §4.4 / §6 trace matrix

### 3.1 Plan §4.4 raw startup/execution requirements

Statuses describe source coverage and whether a gate is wired; they are not
run results.

| ID / requirement area | Behavior asserted | Test sources | Harness / CI | Status / residual |
| --- | --- | --- | --- | --- |
| R1 raw requirements derive + `d2_raw_ir_check` | Raw bit presence from whole-IR requirements; profile shape (flow-only, raw-only, same-profile raw+flow `UNSUPPORTED`, mixed allowed); malformed raw fields unsupported; non-consuming raw profile `NON_CONSUMING`; flow-only accepted/untouched | `d2rawmatch` (`test_ir_check` paths inside `test_plan_limits_and_errors`, `test_mixed_profiles_policy`), `d2_bootmatch` (`test_boot_raw_caps`, `test_boot`), `d2_flightmatch` (`test_limits_and_raw`), `d2_raw_enginematch` (`test_flow_and_ipv6`, `test_plan_statuses_and_peer`) | Boot/unit via `make test`; raw netns badcfg fake-only case | Source present; unit/fake + boot coverage; same-profile gap intentionally unclaimed |
| R2 startup capability probe (`d2_caps_process_once`) | Probe raw AF_INET/IP_HDRINCL + loopback TCP_REPAIR ON/SEND queue/QUEUE_SEQ/NO_WP; no ordinary `TCP_REPAIR_OFF(0)`; every probe fd closed; once-per-process cache; bits share PR-1 requirements; raw usable iff 3-bit mask; missing reason formatting | `d2capsmatch` all tests; `d2_bootmatch` (`test_boot_raw_caps`) | `d2capsmatch` in `make test` + qemu cross list; raw harness selftest + independent `rawcap.py probe-caps` | Source present; reported counts §2; no live raw probe on non-Linux/cross hosts |
| R3 CLI/FD 198/reservation/await-start/bad_config/no fallback | Same `--desync2-id`, `--desync2-snapshot-fd`, `--desync2-reserve` max 4 MiB/zero/estimate, `--desync2-await-start` `d2_prepared`/`d2start` handshake, conflicts/duplicates, FD closed every outcome, structured `bad_config` kind/why/exit 2, no TUN/ready/fallback | `d2_bootmatch` parsers/handshake/control/fd_except/boot; `d2_boot_caps` raw refusal; `desync2-boot.sh` CLI/boot/handshake; `test_tunproto`/`test_tunsup`/`test_tunadmit` unchanged B-4 mappings | `desync2-boot-test` target (manual, not a dedicated CI step); unit tests in `make test`; raw netns startup/badcfg with D1 coexistence | Source present; script check counts reported §2; no dedicated CI shell step for `desync2-boot.sh` (residual) |
| R4 raw fixtures (`d2_raw_exec.snap`, fake-only `d2_raw.snap`) | Deterministic raw exec fixture ID/SHA/size/requirements `0x0f`/4-frame plan; fake-only fixture refused non-consuming deterministically before probe/pool; generator validates IR and preserves other fixtures; manifests hashes/IDs | `gen_snapshot_fixture.c`; `d2_rawmatch` (`test_plan_fixtures`); `d2_bootmatch` (`test_boot_raw_caps`, `test_boot`); `desync2-boot.sh` raw strategy why; `rawcap.selftest` manifest check; `run-raw-netns.sh selftest` | Unit + harness selftest in CI (`desync2_raw_netns`), badcfg raw netns | Source present; fixture hashes verified by tests/selftest; no generator rerun by docs |
| R5 mixed profiles + selected-profile classification + same-profile gap | Whole-IR raw bits require raw caps; IPv4 selected flow-only profile routes flow planner even in mixed IR; selected raw profile routes raw path; no matching profile clean NA; same-profile flow+raw/unknown clean `LOCAL_ERROR_CLEAN`/`UNSUPPORTED`; `d2_raw_ir_check` rejects same-profile raw+flow | `d2_flightmatch` (`test_limits_and_raw`), `d2rawmatch` (`test_mixed_profiles_policy`, plan/limits tests), `d2_raw_enginematch` (`test_flow_and_ipv6`, `test_mixed_profiles_execution`, `test_plan_statuses_and_peer`), `d2_bootmatch` (`test_boot_raw_caps`), backend `test_strategy_compat`/`test_tunnel_strategy` | `make test` + qemu cross list + backend tests; no mixed-profile netns fixture (documented) | Source present; same-profile gap documented unclaimed (task 5.5) |
| R6 IPv6 raw-required clean passthrough/no raw IPv6/UDP/QUIC | `d2_raw_strategy_passthrough_ipv6` true for any raw bit + IPv6; clean `NOT_APPLICABLE` before attrs/peer/plan/socket/lease; original bytes pristine; mixed IPv6 same; UDP/QUIC/TCP-only refusals unchanged | `d2_raw_enginematch` (`test_flow_and_ipv6`, `test_mixed_profiles_execution`), `d2_dialmatch` (`test_raw_dialer_ipv6_passthrough`, `test_ipv6_flow_only`, metadata/refusals), `d2rawmatch` (`test_mixed_profiles_policy`), `d2_flightmatch` IPv6/flow tests | Raw netns IPv6 passthrough (skip if IPv6 setup unavailable), flow netns UDP/QUIC regression | Source present; raw netns IPv6 can skip in restricted env; no raw IPv6 execution claimed |
| R7 attrs read-only order/fail-closed/inheritance | Exact order getsockname/getpeername/SO_MARK/SO_BINDTODEVICE/IP_TTL/TCP_INFO/TCP_TIMESTAMP(conditional); AF_INET nonzero ports; unreadable/invalid fail clean; SO_MARK/binddev/TTL/PMTU/ts_ok passed to raw socket/frames/tuple; old-kernel short TCP_INFO pmtu default rules | `d2rawmatch` (`test_attrs`, `test_raw_sock`, `test_frame_*`), `d2_raw_enginematch` (`test_attrs_order_and_failures`, `test_pmtu_and_ts_plan_fields`, `test_socket_open_failures`, `test_happy_path_full`) | Unit/fake only; netns harness asserts inherited src/dst/TTL/ports on wire, not explicit SO_MARK/bind route (documented limitation) | Source present; mark/bind e2e residual/not claimed |
| R8 plan statuses/PMTU/TS/peer/precommit clean vs local | `NOT_APPLICABLE`/`NO_TS` clean NA; `UNSUPPORTED`/`TOO_LARGE`/`INVAL`/`NON_CONSUMING` clean `LOCAL_ERROR_CLEAN`; PMTU `min(1120,pmtu-72)`/0->1500/<=72 INVAL; zero frames NA/NO_TS; peer `MSG_PEEK` DATA/EOF NA, ERR local; bounded plan-wait/retry with no socket/lease; buffer grown to 64 KiB | `d2rawmatch` (`test_plan_basic_golden`, `test_plan_positions_and_delay_chunks`, `test_plan_overlap_disorder`, `test_plan_nodrop_blob_repeats`, `test_plan_limits_and_errors`, `test_peer_check`), `d2_raw_enginematch` (`test_plan_statuses_and_peer`, `test_pmtu_and_ts_plan_fields`, `test_planning_wait_and_pool_accounting`, `test_happy_path_full`) | Unit/fake; raw netns passthrough cases (port mismatch/IPv6) and raw exec happy path | Source present; unit/fake covers peer/server-already-spoke paths; netns does not inject all plan failures |
| R9 raw wire frame/checksums/golden vectors/modifiers/delay/overlap | Frozen d2raw.h §1–15 plan/frame semantics; explicit network byte stores, IPv4/TCP checksums, IPv4 20 B + TCP 20 B + ordered TS/MD5 options, DF=1/IP ID 0, flags/window/ack/urgent/TTL/ports; sources INPUT/ASSET/ZERO; chunking; cuts/sorting/dedupe; NODROP/consuming/fake; repeats/blob_asset/seqovl/multidisorder; `tcp_seq`/`tcp_ts` mod 2^32; `tcp_md5` decoy; delay group rules; 7 golden constants + independent Python reference + independent C sweep | `d2rawmatch` (`test_frame_golden`, `test_frame_edges`, `test_plan_*`, `test_sender_quantum_and_golden`), `desync2/raw_golden_ref.py`; `d2_raw_enginematch` (`test_happy_path_full`, `test_md5_rng_deltas_and_clean_suffix`, `test_pmtu_and_ts_plan_fields`) | Unit/independent reference; raw netns capture `rawcap.py verify-wire --mode raw-exec` asserts fake-first/slices/suffix/TS/checksum/seq/ack/window/NO_WP on live fixture | Source present; fixture covers fake+multisplit subset; unit covers full frozen semantics; no live netns for seqovl/multidisorder/MD5/delay/repeats (unit only) |
| R10 repair/fixation/SNDBUF/NO_WP/lease | Lease acquire LIMIT; SO_SNDBUF read/increase/verify; pre-repair-ON clean refusal only with confirmed restore/unchanged + `queue_len` cleared + lease released; unconfirmed -> `SNDBUF_UNCONFIRMED` non-clean with lease/fd held, retry/abort/owner handoff; `TCP_REPAIR_ON` commit boundary; SEND/RECV seq snapshots; one full prefix write; `TCP_REPAIR_OFF_NO_WP(-1)` only; committed abort closes raw+TCP(RST)+lease once; no double close/release | `d2rawmatch` (`test_repair_happy`, `test_repair_clean_failures`, `test_repair_committed_failures`, `test_repair_lease_lifecycle`, `test_repair_sndbuf_unconfirmed`, `test_repair_budget_limits`), `d2_raw_enginematch` (`test_repair_clean_failures`, `test_repair_unconfirmed_and_committed_failures`, `test_restore_unconfirmed_lease_handoff`, `test_happy_path_full`, `test_socket_open_failures`) | Unit/fake; raw netns capture verifies live NO_WP/no window probe; fd watcher cleanup; no live RST/old-kernel injection (documented) | Source present; live old-kernel/no-NO_WP and mid-plan RST not deterministic in netns (residual/local env) |
| R11 sender scheduling | One frame per successful `sendto(MSG_DONTWAIT)`; `<=16` frames/pass; EAGAIN/EWOULDBLOCK/ENOBUFS backoff 10..100 ms absolute `retry_at_ms`, no early send/spin; EINTR immediate retry up to 16 per frame; absolute deadline checked before syscall no syscall at/after; delay absolute; short send local error no retry; local vs transport errno; MD5 RNG once per frame cached across retries; sticky terminal statuses; invalid args/plan/rng; no epoll/sleep/block | `d2rawmatch` (`test_sender_quantum_and_golden`, `test_sender_retries`, `test_sender_deadline_delay_rng`, `test_sender_invalid`), `d2_raw_enginematch` (`test_sender_progress`, `test_deadline_and_send_errors`, `test_happy_path_full`) | Unit/fake in `make test` + qemu cross list | Source present; reported counts §2; no live netns backpressure/timeout injection for raw sender (unit only) |
| R12 suffix/relay/due/completion | Raw fd closed before suffix normal send; suffix `<=32 KiB`/step partial/EAGAIN/EINTR no resend; raw commit `due next_ms` from `d2_raw_sender_next_ms` (0 ready, positive delay/backoff/deadline, terminal/relay -2), suffix 0; deferred shutdown; SO_SNDBUF restore confirmed release or unconfirmed token handoff; APPLIED releases plan/data, phase RELAY, fd stays owner; direct relay no pool/raw ops/copy | `d2_raw_enginematch` (`test_suffix_and_afterflight`, `test_deadline_and_send_errors`, `test_restore_unconfirmed_lease_handoff`, `test_finish_cancel_close`, `test_relay_zero_copy_after_raw`), `d2_dialmatch` (`test_raw_dialer_handoff_and_abort`, existing relay/2 MiB/finish tests) | Unit/fake; raw netns live wire suffix byte-exact and fd watcher zero after relay; flow netns 2 MiB regression | Source present; live 2 MiB only on flow path; raw suffix live fixture covers 512 B suffix |
| R13 lease handoff / close guard / dialer release / abort once | `d2_attempt_raw_lease_active`; `d2_attempt_take_raw_lease` only APPLIED+held, zeroes output, second false; `d2_attempt_close` untaken returns `STATE` no free; owner `d2_raw_lease_release` after TCP fd close exactly once, double/foreign reject no underflow; dialer ctx shared ledger defaults, session token `<=128`, take before close, close fd then release, idempotent, open/take reject active lease, committed cancel/error abort raw+RST+lease once | `d2rawmatch` (`test_repair_lease_lifecycle`, `test_repair_sndbuf_unconfirmed`), `d2_raw_enginematch` (`test_restore_unconfirmed_lease_handoff`, `test_finish_cancel_close`, `test_repair_unconfirmed_and_committed_failures`), `d2_dialmatch` (`test_raw_dialer_handoff_and_abort`, `test_raw_dialer_ipv6_passthrough`), `d2poolmatch` existing ledger tests | Unit/fake; raw netns fd watcher observes max 1 active raw fd, zero after relay; 8-fd/512 KiB concurrent quotas unit only | Source present; concurrency quotas unit-only (documented) |
| R14 budgets/pool/quota/storage/portability | Pool 1 MiB only after checks, data 64 KiB, plan 16 KiB, lease 512 KiB/8 leases/8 fds, plan frame max 256/meta/plan `_Static_assert`, attempt scratch 1192 inline + test-enforced `sizeof <= 4096`, no VLA/alloca/large stack frames, non-Linux ENOSYS stubs, fixed-width explicit byte stores | `d2_raw_enginematch` (`test_planning_wait_and_pool_accounting`, `test_socket_open_failures`, `test_happy_path_full`), `d2rawmatch` (`test_repair_budget_limits`, `test_raw_sock`), `d2capsmatch` (`test_nonlinux_stub`, success/failures), `d2_bootmatch` pool checks | `make test`, ASan job, qemu cross list (aarch64/mipsel/mips); reported strict/tidy/cppcheck/frame checks | Source present; no QEMU-system/MIPS raw runtime/perf claim; sanitizer/static-analysis authoritative CI artifacts not claimed here |
| R15 backend static compat + child-only runtime caps | Valid D1/D2 flow/raw/mixed/same-profile IR with derive success compatible empty reason; missing IR/derive fail/invalid/static incompatibility reasons; no raw-mask rejection; manual tunnel accepts raw/mixed with resolved shape; snapshot-only launch structurally refused before spawn (host bytes required); no probe symbols/fircd runtime probe; engine static exact | `test_strategy_compat` (2 tests), `test_tunnel_strategy` (8), `test_strategies_api` (10), `test_tunnels_api` (100), `test_tunsup` (201 incl. D2/B4), `test_tunrun` (200), `test_strategy_requirements` unchanged | Backend `make test` CI job + sanitize/tsan/static_analysis/fuzz existing; no dedicated raw-netns backend job | Source present; reported counts §2; no Auto/local-candidate policy claim (PR-6) |
| R16 fixture/harness selftest/wire/fd/badcfg/D1 | `selftest` parses/selftests Python, verifies both manifests including raw_exec hash/ID; raw probe caps 0x0f; raw exec live wire/fake-first/order/checksum/TS/ack/window/NO_WP/no-prefix/suffix exact; port-mismatch + IPv6 passthrough byte-exact/no raw frames; fd watcher active `<=1`, final 0, passthrough 0; badcfg corrupt/fake-only/small-reserve/no-caps exit 2/no ready/no TUN/valid JSON/no leftover D2; D1 pinned alive/serves before-after; no `dsylearn`/`.desync`/`.policy`; host netns untouched; artifacts/result.json/exit 77 skip semantics | `run-raw-netns.sh`, `rawcap.py`, `verify.py`, `peer.py`, `client.py`, `d2netlib.py`, fixture manifests; `desync2/README.md` | CI `desync2_raw_netns` job runs selftest + privileged `raw` (fails on 77) and uploads `desync2-netns-raw`; manual `desync2-raw-e2e`; reported counts §2 | Source present/wired; privileged CI result not claimed; 5 ms watcher observational; mark/bind route and live RST/old-kernel gaps documented |
| R17 flow-only/mixed regression + D1/supervisor B-4 unchanged | Flow-only boot never probes caps; flow planner mixed-aware; flow engine flow/quantum/tlsrec/relay/cancel unchanged; raw dialer IPv6 passthrough preserves bytes; D1 pinned/auto behavior unchanged; B-4 ledger/gate/cache/rollback/handoff unchanged; structured bad_config mapping unchanged | `d2_flightmatch` (321 reported), `d2_enginematch` (561), `d2_dialmatch` flow tests (within 458), `d2raw_enginematch` flow/mixed/ipv6 tests, `d2_bootmatch` flow ignores caps, `test_tunsup`/`test_tunrun`/`test_tunadmit`/`test_tunsnap` unchanged D1/B-4; raw netns flow case + D1 baseline/badcfg coexistence; netns `desync-pin.sh` untouched | `make test`, ASan, qemu cross list; `desync2_netns` existing flow job; raw netns flow/D1/badcfg; existing `e2e` D1 unchanged | Source present; reported counts §2; flow netns reported 78/0 context; no D1 regression claimed from docs update |
| R18 JSON-free link + cross qemu unit wiring | `tunvless` production/tests link JSON-free PR-1 subset + D1 generated descriptors + D2 boot/core/d2boot/d2dial; fixtures read as binary; no cJSON/libyaml/compiler; `d2_bootmatch`/`d2_dialmatch`/`d2_raw_enginematch` link control/ckcode/osrand/pthread as needed; `d2capsmatch` links only `d2caps.c`; cross list includes `d2_bootmatch d2capsmatch d2rawmatch d2_raw_enginematch`; JSON-free no new runtime deps | `src/tunvless/Makefile` `PR1_JSONFREE_SRC`, `DESYNC2_*_SRC`, `UNIT`/test rules; `tests/fixtures` binary snapshots; workflow `tunvless`/`tunvless_cross` | CI `tunvless` `make test` + ASan; `tunvless_cross` qemu builds/runs added tests; reported JSON-free link/symbol check | Source/wiring present; explicit committed nm symbol gate remains residual S9; no cJSON/libyaml/compiler code in tunvless sources |

### 3.2 Relationship to `PR-4-TEST-MATRIX.md` plan §6 IDs

The PR-4 matrix remains the historical flow-only record at `64ddf65`/`3da2b85`.
The following plan §6 IDs are materially extended or resolved by PR-5 tests:

| Plan §6 ID | PR-4 status at 64ddf65 | PR-5 coverage added/updated |
| --- | --- | --- |
| N9 raw wire semantics | Pending PR-5 | Now implemented and covered by `d2rawmatch` frame/plan/attrs/repair/sender tests, `raw_golden_ref.py`, `d2_raw_enginematch` full commit/suffix/abort/handoff tests, `rawcap.py` independent wire verifier, and privileged raw netns capture. |
| N7 IPv6 flow/raw | PR-4 flow-only; raw passthrough not implemented in PR-4 | `d2_raw_strategy_passthrough_ipv6` clean NA before mutation covered in `d2_raw_enginematch`/`d2_dialmatch`/`d2rawmatch`; raw netns IPv6 passthrough with no raw frames/fds; raw IPv6 execution not claimed. |
| N2 positions/ports/payload/repeats/delay/raw fields | PR-4 flow fields only; raw fields not implemented in PR-4 | Raw profile selection/positions/cuts/PMTU/chunks/NODROP/blob/seqovl/repeats/delay/tcp_seq/tcp_ts/tcp_md5/mixed/same-profile policy covered in `d2rawmatch`/`d2_raw_enginematch`/`d2_flightmatch`. |
| N3 no double send/replay/terminal one-shot | Flow/engine/dialer only | Raw sender sticky statuses/no early retries/no resend, suffix partial/EAGAIN no resend, cancel/close/finish idempotence, lease release exact-once covered in `d2rawmatch`/`d2_raw_enginematch`/`d2_dialmatch`. |
| N4 error/fallback classification/clean bytes | Flow-only clean/raw rejection | Raw clean precommit mapping (`NOT_APPLICABLE`/`NO_TS` vs `UNSUPPORTED`/`TOO_LARGE`/`INVAL`/`NON_CONSUMING`/attrs/peer, clean prepare only IDLE+confirmed restore), committed abort never clean, UDP/QUIC/no fallback preserved in unit/script/netns. |
| N5 timeouts/no busy-loop/admission wait | Flow + adapter + supervisor | Raw sender deadline/backoff/EINTR/delay/quantum `due` hints, bounded plan-wait/admission retry, 1000 ms raw attempt deadline covered in `d2rawmatch`/`d2_raw_enginematch`; no raw live netns timeout injection (unit). |
| F3 structured DOC/SET/atomic reject | PR-4 snapshot/bad_config mapping | Raw boot refusal kinds/fields/why (non-consuming/unsupported/missing caps/probe unavailable) covered in `d2_bootmatch`/`desync2-boot.sh`; raw netns badcfg corrupt/fake-only/small-reserve/no-caps with valid JSON/exit 2/no ready/no TUN. |
| F4 no TUN/ready before decode/probe; bad-config cleanup | PR-4 flow boot refusal; raw probe pending PR-5 | Boot checks IR -> caps -> pool ordering and flow-only never probes covered in `d2_bootmatch`/`d2_raw_enginematch`; raw netns checks ready/TUN positive and refusal no TUN/ready/leftover process, D1 stays alive, no socket-only fallback. |
| O2 ownership/exact pool counters | PR-4 flow pool/quota | Raw/flow attempt pool quotas (1 MiB pool, 64 KiB data, 16 KiB plan), raw lease/fd ledger exact-once, plan/data release, no pool activity in relay, local-ledger/default hooks covered in `d2rawmatch`/`d2_raw_enginematch`/`d2_dialmatch`; multi-thread TSan/residual S9 still applies. |
| O5 independent FD offset/closure/no leak | PR-4 snapshot FD/attempt drain | Raw fd quota/cleanup after apply/abort/open failures, raw fd never exposed/epoll, FD 198 closed on boot outcomes, raw netns `/proc` watcher active `<=1`/final zero/passthrough zero; exhaustive child leak sweep remains residual S9. |
| N10 no cJSON/libyaml/compiler in tunvless | PR-4 JSON-free split/link | PR-5 adds `d2caps`/`d2raw` to JSON-free `DESYNC2_CORE_SRC`; no JSON/yaml/compiler in new sources; fixtures binary; reported JSON-free link/symbol check; explicit committed nm gate remains residual S9. |
| N11 no D1 regression | PR-4 D1 isolation/scripts | PR-5 changes only static compat acceptance and raw path wiring; D1 code/argv/e2e scripts unchanged; D1 coexistence covered by raw netns flow/badcfg and existing `test_tunsup`/`test_tunrun`/`desync-pin.sh`; reported flow/netns counts context. |
| N12 portability/stack/alloc/FD leak | PR-4 fixed-width/no VLA/cross list | Raw core/engine fixed-width, explicit byte stores, no VLA/alloca/large stack frames, inline 1192 frame scratch + test-enforced attempt struct bound, non-Linux ENOSYS stubs, `d2capsmatch`/`d2rawmatch`/`d2_raw_enginematch` added to qemu cross list; no MIPS raw runtime/perf or sanitizer result claimed. |
| B4/PR-6 Auto | Supervisor B-4 flow, Auto pending PR-6 | B-4 source unchanged and existing tests remain; static compat raw acceptance only affects manual gate/why mapping; no Auto D2/policy/learner/candidate/frontend work claimed. |

## 4. Static analysis, JSON-free, and CI job status

### 4.1 Reported build/static/JSON-free verification context

The PR-5 verification notes report clean strict builds (`CFLAGS_EXTRA=-Werror`
for backend/tunvless), clang-tidy, cppcheck, the 2048-byte frame-size gate, and
JSON-free link/symbol auditing.  Commit `dabb3fb` records the concrete
frame/tidy fixes that closed those checks: the fixture generator raw-exec
helper is marked `noinline` to keep the main frame under 2048 bytes; the compat
test uses static snapshot entries to reduce stack frame; the `d2raw` seqovl
branch clone is collapsed; test casts/narrowing/fseek diagnostics and
test-only padding annotations are cleaned up.  These are **reported
source-level/verification notes**; no clang-tidy/cppcheck/frame/JSON-free
command was rerun by this docs-only update, and CI static-analysis artifacts
remain authoritative.  There is no committed `nm`-based no-cJSON/no-libyaml
symbol gate in the workflow; the JSON-free property is maintained by the
Makefile source split, binary fixtures, and reported link/symbol audits, with
an explicit committed symbol gate still an S9 residual item.

`tunvless` production and D2 unit tests link only:
`DESYNC2_BOOT_SRC` (`d2io.c`, `d2registry.c`),
`DESYNC2_CORE_SRC` (`d2pool.c`, `d2flight.c`, `d2engine.c`, `d2caps.c`,
`d2raw.c`), `DESYNC2_D2BOOT_SRC` (`d2boot.c`), `DESYNC2_DIAL_SRC`
(`d2dial.c`), `PR1_JSONFREE_SRC` (`strategy_error.c`, `requirements.c`,
`limits.c`, `metadata.c`, `ir.c`, `snapshot.c`, `d1_provider.c`, `sha256.c`,
`utf8.c`, `err.c`), and generated D1 descriptor sources (`gen_d1_descriptors.c`,
`d1_fingerprint.c`, `dsygolden.c`, `dsyqgold.c`, `dsyblob.c`, `dsyhello.c`)
plus `control.c`/`ckcode.c`/`osrand.c` as needed by individual tests.  No
cJSON, libyaml, D2 JSON compiler (`d2.c`, `catalog.c`, `json_strict.c`), or
production JSON parser is linked; snapshots are read as binary bytes.

### 4.2 CI workflow wiring and gates

| Job / target | What is wired at `dabb3fb` | Result claim |
| --- | --- | --- |
| Backend `build_test` | Existing `make CFLAGS_EXTRA=-Werror`, Keenetic build, API/unit tests `make CFLAGS_EXTRA=-Werror test` (includes updated compat/API/tunsup/tunrun tests), sanitize/tsan/static_analysis/fuzz steps; PR-5 updates test expectations only, no backend build-target changes needed beyond source/test updates | Wired; no CI result or Pre-CI run result claimed by this matrix |
| Tunvless `tunvless` job | Existing fetch wolfSSL, `make CFLAGS_EXTRA=-Werror test` (now builds/runs `d2_bootmatch`, `d2_dialmatch`, `d2capsmatch`, `d2rawmatch`, `d2_raw_enginematch` in addition to existing D2 tests), interop probes build, ASan `make O=out-asan SANITIZE=address test`, existing D1 `e2e` | Wired; reported counts §2 are not authoritative CI results |
| `desync2_netns` (PR-4 flow) | Existing flow-only job gated on `run-netns.sh` + `--desync2-id`, installs tools, builds `-Werror`, runs `run-netns.sh selftest` + privileged `flow`, fails on 77, uploads `desync2-netns-flow`; script/helpers unchanged | Wired since PR-4; PR-5 docs do not claim a rerun for this job |
| `desync2_raw_netns` (PR-5 new) | Gates on `run-raw-netns.sh`, `d2raw.c`, `--desync2-id` in `main.c`, `run-raw-netns.sh` in Makefile; installs tools; fetch/build `-Werror`; runs `run-raw-netns.sh selftest`; runs privileged `run-raw-netns.sh raw` under sudo with `D2_ARTIFACT_DIR`; exit 77 fails CI with annotation; uploads `desync2-netns-raw` always (retention 7 days) | Wired in workflow; no CI run result claimed here; requires privileged Ubuntu 24.04 env |
| `tunvless_cross` | Matrix aarch64/mipsel/mips cross builds with `-Werror`; static TLS bound; Desync2 IR/ID byte-order test; qemu-user test list adds `d2_bootmatch d2capsmatch d2rawmatch d2_raw_enginematch` to existing D2 list; only `tunnelmatch` skipped on mips | Wired; cross qemu is unit/portability coverage only, not raw runtime or device/perf testing |
| `mips_be_tests` / `differential` / `api_reference` | Existing jobs unchanged; PR-5 does not add raw runtime coverage there | Unchanged; no new results claimed |

Manual additive targets at `dabb3fb`: `make -C src/tunvless desync2-boot-test`
runs `tests/desync2-boot.sh` (not a dedicated CI workflow step);
`make -C src/tunvless desync2-raw-e2e` runs `run-raw-netns.sh all`;
`make -C src/tunvless desync2-e2e` remains PR-4 flow harness; existing `e2e`
target remains D1/tunnel suites untouched.  The raw harness `selftest` runs in
`desync2_raw_netns`; `desync2-boot.sh` source counts in §2 are reported from
manual/verification runs, not CI artifacts.

## 5. Residual gaps and non-claims (S9 / PR-6 / PR-7 / local environment)

- **S9 acceptance and artifacts:** shared-vector manifest with PR-1/S9
  acceptance, authoritative sanitizer/TSan/static-analysis/fuzz/CI artifacts,
  exhaustive child FD leak sweeps, explicit committed `nm` cJSON/libyaml
  symbol gate, device RSS/HWM/CPU/throughput measurements, and target-device
  performance remain pending S9 and are not claimed by this matrix.
- **PR-6 Auto/policy/frontend:** Auto remains legacy D1; D2 Auto candidate
  selection, policy/learner, `pol_candidate_desc`, full staging/runtime API
  integration, and frontend D2 UI are PR-6 or later.  PR-5 adds no policy
  evaluation, Auto strategy selection, or frontend behavior.
- **PR-7:** later integration/acceptance gates beyond PR-5/PR-6 are not claimed
  or implied by the PR-5 test sources.
- **Same-profile gap:** a single profile mixing `tlsrec`/`split` with raw
  stages remains `UNSUPPORTED` and unclaimed (ENGINE task 5.5 not complete).
  Mixed flow-only + raw profile IRs are supported but require whole-IR raw
  caps; no mixed-profile netns fixture is generated, so mixed execution is
  covered by unit/fake tests and boot/planner tests only.
- **Local-environment limits of the evidence:** the privileged raw netns
  harness requires a Linux environment with root/user namespaces and
  CAP_NET_RAW/CAP_NET_ADMIN/TCP_REPAIR/NO_WP; unavailable environments skip
  exit 77 and CI treats that as failure.  The `/proc` fd watcher samples every
  5 ms and observes one active attempt; it is not a proof against sub-5 ms
  transient fds, and 8-fd/512 KiB concurrent-attempt quotas are unit-tested
  only.  The netns script does not inject server RST mid-plan, old-kernel/
  no-NO_WP behavior, or end-to-end SO_MARK/bind-device routing; those are
  covered by fake-I/O unit tests and the capability probe.  No local
  old-kernel or MIPS/MIPSEL big/little-endian raw runtime test, QEMU-system
  raw test, or device performance/memory measurement is claimed; qemu cross
  CI is unit-only.  This docs-only update did not execute tests, harness, or
  CI; reported counts in §2 are not rerun claims.
- **PR-4 historical docs:** `PR-4-CONTRACT.md`, `PR-4-PROVENANCE.md`, and
  `PR-4-TEST-MATRIX.md` remain at `64ddf65`/`3da2b85` and describe the PR-4
  flow-only boundary.  The PR-5 contract/provenance/matrix supersede PR-4
  where raw is accepted; no obsolete S8-placeholder wording remains in the
  PR-5 docs.
