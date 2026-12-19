# Desync2 PR-6: test coverage and evidence matrix at f07ea63

This matrix maps PR-6 policy, IO/import/saver, D1 equivalence, learner,
backend/API/clear, X-04 rows, frontend prep, cleanup, WP4 live D2 coverage,
and the `f07ea63` independent-audit fixes to the sources present through
integration HEAD `f07ea6353081e6836a997ee09b99b7a86d539f9e` on branch
`desync2/pr-6-policy` (docs cherry-pick `019a4daf04a3923ed6f15cca623380aaf1458415`).
The follow-up docs commit on `desync2/pr-6-docs` (on top of `4e06ac0`) adds
only documentation changes to `PR-6-CONTRACT.md`, `PR-6-TEST-MATRIX.md`, and
`PR-6-PROVENANCE.md`; it changes no production code, test, fixture, Makefile,
README, swagger, workflow, or plan file, and it ran no unit test, e2e harness,
sanitizer, static analyzer, or CI job.

PR-6 commit chain (full SHAs and original pre-rebase commits in
`PR-6-PROVENANCE.md`):

`dabb3fb -> 1c4e6a3 (WP1) -> d2ccc79 (WP2) -> 62482a1 (frontend prep) ->
5b56978 -> af2ef14 -> 33c53a3 -> 760585b -> 4269866 -> e864cd8 -> d26489b ->
8f801bd (T1) -> 4956c42 (B1) -> a554697 (UAF fix) -> 0722762 (defect fix) ->
d8d4046 (WP4 live D2) -> f07ea63 (audit fixes) -> 019a4da (docs cherry-pick)`

**Report-count status:** the counts below are **reported results from
actual VM/agent/verifier runs**, not rerun results by this docs update.
Rows marked **Actual VM run on f07ea63** are counts/results reported in the
follow-up verification notes after `f07ea63`; rows marked **Integration
verifier (d8d4046)** are facts reported by the integration verifier on the
earlier `d8d4046` behavior HEAD (before the `f07ea63` audit fixes; not rerun
on `f07ea63`); all other counts are **Source report** counts from
WP1/WP2/T1/B1/WP4/T1-prep notes.  No CI pass or final GO is claimed.
Artifacts from verification runs live in scratch/non-committed locations (see
`PR-6-PROVENANCE.md`), not in this branch.  At documentation time branch
`desync2/pr-6-policy` was pushed to the fork at `019a4da`; CI run
`50424642404` was dispatched and in progress, and independent audit
follow-ups/verifier were pending.

## 1. Evidence vocabulary and checks performed by this docs update

| Label | Meaning |
| --- | --- |
| Actual VM run on f07ea63 | Count/result reported in the follow-up verification notes as run in the VM on `f07ea63`; not rerun by this docs update. |
| Integration verifier (d8d4046) | Fact reported by the integration verifier on `d8d4046`, before the `f07ea63` audit fixes; scratch/non-committed e2e artifacts; not rerun on `f07ea63` or by this docs update. |
| Source report | Historical count/result reported in an earlier implementation agent's verification notes (WP1/WP2/T1/B1/WP4/T1-prep) for the named suite/check; not independently rerun or re-verified by this docs update. |
| Not run / unverified | Explicitly not executed or not claimed in the available environment/reports. |

Docs-update validation only: static source/test/docs inspection, `git diff
--check`, `git show --check`, and a markdown table consistency check on the
three PR-6 docs.  No unit test/harness/CI/swagger checker was run by this docs
update; the swagger route checker requires PyYAML, which was unavailable in
the docs environment (the B1-reported 65-route result is recorded as a source
report below).

## 2. Tunvless unit and script evidence

### 2.1 Tunvless unit suites (reported counts)

| Suite | Reported count | Evidence source | Coverage notes |
| --- | --- | --- | --- |
| `dsypolicyd2livematch` | 337 / 0 | **Actual VM run on f07ea63**; earlier WP4 source report at d8d4046 was 287/0 with clang ASan 287/0 no leaks (not re-reported for 337) | Real-loopback policy D2 live cases: `winloss`, `post`, `na-next`, `local-clean`, `transport-retry` (single `ops->due` directly expects `SEND_REDIAL`; no deferred-redial window), `no-post-replay`, `raw-lease`, `stale-active`, `stale-verdict`, `pool-full`, plus `fin-local` and `fin-na` (`SC_D2_FIN`: server gets exact flight + EOF, one shutdown, unchanged stats, clean pool/ledger).  `local-clean`/`pool-full` use wall-clock cooldown (`wall_ms_now`) and assert cooled D2 is skipped on the next stream. |
| `dsypolicyrtmatch` | 182 / 0 | **Actual VM run on f07ea63**; earlier T1 source report at d8d4046 was 151 | Policy runtime lifecycle plus `f07ea63` tests: `test_large_policy_reload_roundtrip` (600 hosts × 46 TCP D1 entries; reported live 2,092,824 B, `.policy` file 2,338,031 B; save/reload entries/live bytes/baseline 71), `test_concurrent_shutdown_waits` (learner-stop stub delays first shutdown 80 ms; second caller waits >= 30 ms), `test_clear_waits_for_snapshot_release` (800 hosts × 8 D1 > 1 MiB live with held snapshot released by thread; clear waits, succeeds, `ok:true`).  Existing coverage: fresh empty/initial event/baseline 71/D2 pool+ledger stats, `.desync` import priority/bytes+mtime unchanged/unknown slot drop, `.policy` priority over corrupt `.desync`, TOMBSTONE normalization, corrupt/impossible files, initial save failure, clear/epoch/rows/shutdown, clear failure kinds, unknown-ID filter. |
| `d2policy_adaptermatch` | 86 | Source report (T1/WP4; unchanged source; not re-reported on f07ea63) | Candidate builder order (D1 TCP 0..45, QUIC 0..24, D2 ID order), slot 0 PLAIN + PLAY/PROBE flags, D2 flow CAN_PLAY only / CAN_PROBE clear, raw fake non-consuming / raw missing caps / raw with caps classification, unselectable flags 0, registry FD load + reserve rules. |
| `dsypolicylivematch` | 30 | **Actual VM run on f07ea63** (unchanged count; earlier T1 source report 30) | Real loopback policy Auto D1 flow: slot 0 no-op win (row), take releases policy stream lease, alert `0x15` loss, final save persists win+alert stats to `.policy`. |
| `dsypolicylearnmatch` | 21 | **Actual VM run on f07ea63** (unchanged count; earlier T1 source report 21) | Provider learner over real `dsylearn.c`: D1-only `pol_needs_probe_worker` false, 2 `dsylearn` workers, queue/via/changed, control hello (no user bytes), probe win recorded into policy D1 slot 0, epoch/clear wrappers keep 2 threads, shutdown stops learner threads. |
| `dsypolicyd1match` | 167 | **Actual VM run on f07ea63** (unchanged count; earlier WP1/T1 source report 167) | Differential D1 legacy `dsymem` vs policy core over synthetic 71-D1 candidate descriptors: rank/peek bitwise/learned/sweep orders, stream outcomes, lease idempotence. |
| `dsypolicyctlmatch` | 26 | Source report (T1; unchanged source; not re-reported on f07ea63) | Exact control JSON: D1 slot 0/QUIC closed/fallback retryAt, D2 no id/legacySlot, escaping, UTF-8-safe truncation, long bounded line, suppression of D2 with legacy slot or missing id and D1 bad slot, policy active/error/manual exact, policy_op ok/io_failed/durability_unknown/unknown kind, disabled control emits nothing. |
| `ctlnodesseqmatch` | 7 | Source report (T1; unchanged source; not re-reported on f07ea63) | `clear <seq>` strict decimal uint64 parser: `clear` bare ignored by seq hook, 42, 0, UINT64_MAX, leading zeros `007`, overflow/sign/suffix/blank rejected, NULL hook ignores. |
| `dsyadapter_d1match` | 95 | Source report (T1; unchanged source; not re-reported on f07ea63) | D1 adapter result helpers, skip mapping (`-2`/`DSY_ENOTS`/`EMSGSIZE` -> NOT_APPLICABLE), play failure -> TRANSPORT_FAIL `"play"`, first byte `0x15` alert loss/other win, read fail reasons, TLS reply verdict map, dial reason network/local mapping. |
| `dsypolicymemmatch` | 649 | **Actual VM run on f07ea63** (same count; WP1 source report 649) | Pure policy core: fixture candidates/baseline 71/no fixed cap, open validation, formulas, eviction/rows, streams/leases/stale, intro fairness, P0 live intro enable/disable/flag, rows/load, COW snapshots/accounting caps, hooks/clear, edges.  `f07ea63` adds the missing `pol_free(p)` before reopening in `test_streams_leases_stale` (leak fix for ASan/LSan). |
| `dsypolicyrefmatch` | 2736 | Source report (WP1; unchanged source; not re-reported on f07ea63) | Independent reference implementation differential: golden-like trace, eviction/TTL, stream decisions, random trace differential incl. bitwise double comparisons; notes PR-0 oracle files are on separate branch and not used in-tree. |
| `dsypolicyiomatch` | 368 | **Actual VM run on f07ea63** (same count; WP2 source report 368) | Golden `.policy` encode/decode/roundtrip, 23-byte TOMBSTONE bytes/CRC, EWMA rules, streaming writer equivalence, canonical encoder rejects, strict decoder negatives (magic/version/flags/tombstone inconsistencies/CRC/trailing/limits/order/NUL/duplicates/change hooks), unknown-ID filter, real 71-ID baseline roundtrip.  `pol_io_read_file` retained for codec tests/encoder; runtime streaming reader is exercised via `dsypolicyrtmatch` and the strict reader code. |
| `dsypolicyiofaultmatch` | 377 | **Actual VM run on f07ea63** (same count; WP2 source report 377) | Saver: startup/stack/stop, initial failure matrix, pre-rename fault matrix (temp cleanup/old intact), post-rename dir fsync durability-unknown + retry, coalescing/interval/force, clear barrier stale-drop, cancel/retained cap, nonblocking/concurrent shutdown, temp cleanup. |
| `dsymemimportmatch` | 301 | **Actual VM run on f07ea63** (same count; WP2 source report 301) | Strict `.desync` import vs legacy: legacy roundtrip fixture, empty/missing, valid full/limits builder, corrupt/truncated/wrong-version/oversize/non-regular/trailing/duplicate/change negatives, hooks, read-only/no-write and atime/mtime/bytes checks. |
| `dsymemmatch` | 512 | Reported regression source (not re-reported on f07ea63) | Legacy D1 memory suite unchanged; legacy `dsymem_load` corrupt->empty semantics preserved. |
| `dsycatmatch` | 718 | Reported regression source (not re-reported on f07ea63) | Legacy D1 `dsycat` suite unchanged. |
| `dsylearnmatch` | 255 | Reported regression source (not re-reported on f07ea63) | Legacy D1 learner suite unchanged (legacy `dsylearn_start(mem, mark)` path preserved). |
| `d2_registrymatch` | 138 | PR-4/5 regression source (not re-reported on f07ea63) | Registry/snapshot/order/FD/reserve tests unchanged. |
| `d2poolmatch` | 162 | PR-4/5 regression source (not re-reported on f07ea63) | Pool/quota/lease/fd ledger primitives unchanged. |
| `d2_flightmatch` | 321 | PR-4/5 regression source (not re-reported on f07ea63) | Flow planner/collector/zero-cut/mixed-profile unchanged. |
| `d2_enginematch` | 561 | PR-4/5 regression source (not re-reported on f07ea63) | Flow engine regression unchanged. |
| `d2_bootmatch` | 103 | PR-4/5 regression source (not re-reported on f07ea63) | Manual boot/CLI/handshake/FD 198/caps unchanged. |
| `d2_dialmatch` | 458 | PR-4/5 regression source (not re-reported on f07ea63) | Manual flow/raw dialer adapter regression unchanged. |
| `d2capsmatch` | 166 | PR-4/5 regression source (not re-reported on f07ea63) | Runtime caps probe tests unchanged. |
| `d2rawmatch` | 849 | PR-4/5 regression source (not re-reported on f07ea63) | Raw core plan/frame/repair/sender tests unchanged. |
| `d2_raw_enginematch` | 1551 | PR-4/5 regression source (not re-reported on f07ea63) | Raw engine fake-I/O integration tests unchanged. |

Additional tunvless build/verification notes:

- **Actual VM run on f07ea63:** full tunvless build with `-Werror` reported
  clean; `dsypolicyrtmatch` 182/0, `dsypolicyd2livematch` 337/0, and the
  other policy suites listed above were reported run.
- Earlier WP4 agent notes on `d8d4046` (pre-f07ea63): full tunvless unit suite
  reported passing except the pre-existing Alpine `tunnelmatch` check; strict
  production compile with `-Werror -Wvla -Wframe-larger-than=2048` reported
  clean; clang AddressSanitizer run of `dsypolicyd2livematch` reported 287/0
  with no leaks (not re-reported for the 337-check `f07ea63` suite);
  `ldd`/`nm` inspection reported `tunvless` JSON-free (no cJSON/libyaml/
  compiler symbols; no committed `nm` gate exists in CI).
- Legacy `dsymemmatch`, `dsycatmatch`, `dsylearnmatch` sources are unchanged
  by PR-6 (`git diff dabb3fb..f07ea63` shows only additive `.desync` import
  code in `dsymem.c`; `dsycat.c` and those test files are untouched).
- `tunvless/Makefile` adds all PR-6 policy unit suites and
  `ctlnodesseqmatch` to `UNIT` (built/run by `make test` and the ASan
  `make test` job when CI runs).  The `.github/workflows/check-c.yml`
  `tunvless_cross` qemu test list was **not** extended for the new PR-6 suites
  at `f07ea63` (it still ends at `d2_raw_enginematch`).

### 2.2 Shell and netns/e2e script evidence (pre-f07ea63 reports)

| Script / run | Reported count | Evidence source | Notes |
| --- | --- | --- | --- |
| `tests/desync2-boot.sh` | 141 | Reported script count (PR-4/5/6 context) | `/proc`-conditional snapshot FD-closure checks can change host count; source-level script not rerun by docs. |
| `tests/desync-pin.sh` | 143 | Reported script count (WP4/e2e note) | Existing D1 pinned regression (manual pinned untouched); not rerun by docs. |
| `tests/desync-dial.sh` | 229 | Reported script count (WP4/e2e note) | Existing D1 dial/auto regression; not rerun by docs. |
| `tests/desync-fallback.sh` | 330 | Reported script count (WP4/e2e note) | Existing D1 fallback regression; not rerun by docs. |
| `tests/desync2/run-netns.sh flow` (manual D2 flow netns) | 78 | Reported netns flow run (WP4/e2e note) | Manual D2 flow-only netns coverage, not policy Auto/D2-Auto. |
| Integration verifier `e2e-policy` (scratch, not committed) | 74 / 74 | **Integration verifier (d8d4046)** (pre-f07ea63) | Real policy Auto e2e facts in §4.1; not rerun on f07ea63 or by docs. |

## 3. Backend unit test evidence

Counts are greatest `RUN_TEST` counts at `f07ea63`; reported results for the
listed suites are actual VM runs on `f07ea63` from the follow-up verification
notes (earlier analysis context is from B1 notes); not rerun by docs.

| Suite | Reported tests / result | Coverage notes |
| --- | --- | --- |
| `test_tunsup` | 209 RUN_TEST; reported 207 pass / 1 skip / 0 fail (actual VM run on f07ea63) | Skip is root-only `real_tunvless_runs_a_desync_slot`.  PR-6 adds policy-auto argv/FD/handshake/ledger, bad_config+policy state events, gate busy refusal, overlap failure rollback to policy last-good, overlap promotion preserving policy state (`0722762`), clear seq ack/rows reset, clear error kinds + legacy prefix fallback, clear busy/timeout/wrong seq/child exit; plus existing PR-4/5 D2/B4 tests. |
| `test_tunrun` | 205 / 0 (actual VM run on f07ea63) | PR-6 adds policy path/switch helpers, running clear queues seq/clears on ack, clear starting returns state, stopped clear tombstone faults/legacy unchanged, removal cleanup only for absent id, removed policy child keeps policy until reaped (`0722762`). |
| `test_tunnels_api` | 107 / 0 (actual VM run on f07ea63) | PR-6 adds X-04 rows + policy fields on `/state` and `/desync`, policy state/error fields, durable clear running success/errors, timeout/wrong seq/child exit, concurrent busy/client close, stopped tombstone/faults, legacy stopped clear removes only `.desync`. |
| `test_tunproto` | 59 / 0 (actual VM run on f07ea63) | PR-6 adds policy event parsing, policy_op parsing, D1 identity fields, D2 row strictness (no id/legacySlot, TCP/closed rules). |
| `test_tunsubs` | 44 / 0 (actual VM run on f07ea63) | PR-6 adds sweep keeps `.policy` for configured tunnels in any mode, removes orphan/dead `.policy.tmp`. |
| `test_tconfig` | 126 / 0 (actual VM run on f07ea63) | PR-6 adds policy path + `FIRC_DESYNC_POLICY=1` switch helper test. |
| `test_policy_file` | 10 / 0 (actual VM run on f07ea63) | New WP2 shared tombstone writer/CRC tests: golden bytes, success real fs, ops order/flags, pre-rename faults preserve old, short/second write temp cleanup, post-rename dir fsync durability unknown, dir open/close, invalid paths no IO, real read-only dir + retry, repeated no fd leak. |
| `test_tunsnap` | 6 | Existing PR-4/5 cache/export/limits regression unchanged. |
| `test_tunadmit` | 14 | Existing PR-4/5 ledger/gate/temp/restart regression unchanged. |
| `test_tunnel_strategy` | 8 | Existing strategy checks; `a554697` fixed a test use-after-free (`host` freed after later use) for sanitizer cleanliness. |
| `test_strategies_api` | 10 | Existing PR-1/2/5 catalog API regression unchanged. |
| `test_strategy_compat` | 2 | Existing PR-5 static compat regression unchanged. |
| `test_oom` | 18 | Existing OOM coverage unchanged. |
| `test_tunwatch` | 5 | Existing watch tests unchanged. |
| `test_tunnet` | 23 | Existing net tests unchanged. |
| `test_tunnodes` | 48 | Existing node list tests unchanged. |
| `test_tunaddr` | 10 | Existing address tests unchanged. |
| `test_tunprobe` | 12 | Existing probe tests unchanged. |

Reported backend build/analysis context (B1 source report, not rerun by docs):

- strict compile of changed files reported clean; clang-tidy and cppcheck
  reported 0 changed-line findings / 0 findings (source report; no local or
  CI artifact attached here);
- swagger route checker reported **65 routes** matching route registrations
  (B1 report; the checker could not be rerun by this docs update because
  PyYAML is not installed in the docs environment);
- VM/musl environment caveats: pre-existing `proxy.c` warnings and sanitizers
  unavailable in the Alpine VM; B1 backend ASan/TSan were **not run** in that
  VM (T1/WP4 tunvless clang ASan was reported separately in §2).

## 4. Integration verifier evidence on d8d4046 (pre-f07ea63)

These facts are reported by the integration verifier on the earlier behavior
HEAD `d8d4046`, **before** the `f07ea63` audit fixes; the verification
script/artifacts were scratch/non-committed and were not rerun on `f07ea63`
or by this docs update.  Independent audit follow-ups/verifier on `f07ea63`
were pending at documentation time.

### 4.1 Real policy Auto e2e: 74 / 74 checks (reported on d8d4046)

| Area | Reported fact verified on d8d4046 |
| --- | --- |
| Launch/argv/FD/handshake | Policy Auto child argv has `--desync --desync-mem ... --desync-policy ... --desync2-snapshot-fd 198 --desync2-reserve ... --desync2-await-start` with no `--desync2-id`/`--desync2-pin`; FD 198 read/closed; await-start/`d2_prepared`/`d2start` ordering; ready emitted after TUN. |
| Initial `.policy` | Valid `.policy` exists before ready, observed size 4851 B with baseline 71 (integration verifier scratch fact on d8d4046, not committed fixture). |
| API policy fields | `/state` and `/desync` carry optional `policyState`/`policyError`/`policyDurableGen` when the slot has policy status; old/legacy responses unchanged. |
| X-04 D1 row | D1 row has numeric id `0`, `engine:"desync1"`, `strategyId`, `strategyName`, and no `legacySlot` in public API JSON. |
| Running clear | `POST /desync/clear` deferred; 204 only after `policy_op ok:true`; observed durable gen `1 -> 3`; `.policy` flags `CLEARED` and CRC valid; second clear works and increments generation. |
| Stopped clear | Stopped policy Auto clear returns 204 and writes valid 23-byte TOMBSTONE `.policy`; works even with a corrupt pre-existing `.policy` (replaced without parsing). |
| Mode switch/clear lifecycle | Manual lock returns 409; switch-back preserves tombstone; `.desync` is not resurrected after tombstone/downgrade/upgrade. |
| Removal cleanup | Removed tunnel id `.policy`/stale tmp cleanup after child gone/reaped; configured ids keep `.policy`. |
| Legacy default unchanged | With `FIRC_DESYNC_POLICY` unset, legacy Auto argv/clear behavior unchanged (including stopped `.desync` unlink and untouched `.policy`). |
| Child startup failures | Child corrupt `.policy` and corrupt `.desync` import fail startup with structured `bad_config` and exit 2 before TUN/ready; no overwrite/import. |

### 4.2 Direct child CLI, repros and combined PR-0 oracle (on d8d4046)

| Check | Reported result | Evidence source / details |
| --- | --- | --- |
| Direct child CLI checks | 11 / 11 | **Integration verifier (d8d4046)**: `policy` event and `d2_prepared`/`ready` ordering before `d2start`, clear seq 42/43 ack behavior. |
| Overlap-restart policy-state repro | Passed | **Integration verifier (d8d4046)**: promoted overlap policy Auto child keeps startup policy state fields (matches `0722762` fix). |
| Sweep-race repro | Passed | **Integration verifier (d8d4046)**: removed tunnel's `.policy` retained while child alive/unreaped and removed after reap (`0722762`). |
| Combined PR-0 oracle `dsyautoref` | 1 / 0; `--emit` 7345 B, SHA-256 `12772ae1564d0e481ed1e8c6d59c0877601a852d98cbef09588cf04d1323be1b` | **Integration verifier (d8d4046)** scratch combined run with PR-0 files injected unchanged from `desync2/pr-0-baseline`; output matches checked-in `desync1-auto-ref.txt` bytes/hash. |
| Combined PR-0 oracle `dsymemgolden` | 38 / 0; fixture 1196 B, SHA-256 `5a3aed79dda4ae9cfbdf37f071d5873e2403fb6416bed4e7a7ec2135f5a47c99` | **Integration verifier (d8d4046)** scratch combined run; PR-0 file unchanged. |
| Combined PR-0 oracle `dsybaseline` | 4 / 0; baseline 38426 B, SHA-256 `9bbee5734eec0e477380c75cf9d209b3ecb0f81742dbc6cc8195f87d6bbe1fc2` | **Integration verifier (d8d4046)** scratch combined run; PR-0 file unchanged. |

### 4.3 f07ea63 audit-fix verification reported (actual VM runs)

| Check | Reported result on f07ea63 | Notes |
| --- | --- | --- |
| Full tunvless `-Werror` build | Clean (actual VM run) | Reported follow-up verification on `f07ea63`. |
| `dsypolicyrtmatch` | 182 / 0 (actual VM run) | Includes large policy reload roundtrip (600 hosts × 46 TCP D1; reported live 2,092,824 B, file 2,338,031 B), concurrent shutdown waiter (>= 30 ms wait while first shutdown delayed 80 ms), clear cap retry waiting for held snapshot release then `ok:true` (800 hosts × 8 D1 > 1 MiB). |
| `dsypolicyd2livematch` | 337 / 0 (actual VM run) | Includes `fin-local`/`fin-na` deferred FIN, wall-clock cooldown + cooled D2 skipped, direct `SEND_REDIAL` from a single `due` call. |
| `dsypolicymemmatch` | 649 (actual VM run) | Includes first-`pol_ctx` `pol_free` leak fix before reopening. |
| Other policy suites run on f07ea63 | `dsypolicylivematch` 30, `dsypolicylearnmatch` 21, `dsypolicyd1match` 167, `dsypolicyiomatch` 368, `dsypolicyiofaultmatch` 377, `dsymemimportmatch` 301 | Actual VM runs reported; counts unchanged from prior reports. |
| Backend suites on f07ea63 | `test_tunsup` 207 pass / 1 skip / 0 fail; `test_tunrun` 205/0; `test_tunnels_api` 107/0; `test_tunproto` 59/0; `test_tunsubs` 44/0; `test_tconfig` 126/0; `test_policy_file` 10/0 | Reported actual VM runs; counts unchanged per follow-up notes. |
| Branch push / CI | Fork `desync2/pr-6-policy` @ `019a4da`; CI run `50424642404` dispatched | In progress at documentation time; no CI pass claimed.  Independent audit follow-ups/verifier pending. |

## 5. Frontend prep evidence (T1 prep source report)

Reported for commit `62482a1` preparation (T1 prep notes; not rerun by this
docs update; frontend files unchanged by `f07ea63`):

| Check | Reported result | Notes |
| --- | --- | --- |
| Frontend unit tests | 242 / 1032 | Vitest unit tests/checks reported for `desync.test.ts`, `tunnels-store.test.ts`, `tunnels-strategies.test.ts` and existing suites. |
| Typecheck / build / i18n | Clean (reported) | No typecheck/build/i18n errors reported for the prep changes. |
| Playwright | 74 / 144 / 200 | Reported Playwright totals/checks from T1 prep; includes D2 row rendering/no `id`, policy status from `/state` primary + `/desync` fallback, clear spinner/no-early-clear/204-then-empty, failed clear rows kept + verbatim error, `durabilityUnknown` warning, mock D2/policy/clear scenarios. |

## 6. PR-6 / R-10 requirement trace matrix

Statuses describe source coverage and the reported evidence above; they are
not CI pass claims or final GO claims.

| ID / requirement area | Implemented behavior / asserted invariant | Test / evidence sources | Status / residual |
| --- | --- | --- | --- |
| R10-1 Policy IO / streaming load / import / corrupt / TOMBSTONE | Strict `.policy` two-pass streaming read/CRC/canonical encode/roundtrip; runtime uses `pol_io_read_stream_file` one item at a time (header/entry/intro/finish, transient per-item staging bounded by staging_cap, `POL_IO_READ_SINK`) with inline unknown-ID filtering; `pol_io_read_file` retained for codec tests/encoder; large-state save/reload (600 hosts × 46 TCP D1, reported 2,092,824 B live / 2,338,031 B file) succeeds; EWMA v3 rounding, 23-byte golden TOMBSTONE (`4453504c01000300000000000000000000000022b7bac7`, CRC body `0xc7bab722`), tombstone normalized to baseline 71, `.desync` read-only import strictness/corrupt fails without creating `.policy`, `.policy` priority over `.desync`, no overwrite on corrupt `.policy`, `.desync` bytes/mtime unchanged | `dsypolicyiomatch` (368), `dsypolicyiofaultmatch` (377), `dsymemimportmatch` (301), `dsypolicyrtmatch` (182 incl. `test_large_policy_reload_roundtrip`), `test_policy_file` (10), integration e2e-policy stopped/corrupt/import facts (d8d4046, pre-f07ea63) | Source present; actual VM runs on f07ea63 reported; integration e2e facts were d8d4046 (pre-f07ea63); not rerun by docs |
| R10-2 Saver faults / bounded thread / clear barrier / shutdown ownership | Single saver, 64 KiB stack cap (60 KiB attr), 16 KiB buffer, 1 MiB snapshot cap, temp+fsync+rename+fsync(dir), `POLICY_IO_FAILED` vs `POLICY_IO_DURABILITY_UNKNOWN` semantics, initial failure aborts startup, periodic errors surface without crash, stale snapshot cancel/drop, final flush/join, nonblocking event loop; `f07ea63` shutdown state 0/1/2 + `shutdown_cv` concurrent caller waits, main signal/main teardown single-owner (`g_pol_life_mu/cv`, `policy_stop_begin` before `stack_stop`, `policy_stop_hook`/main_done), no inner stop in `desync_tunnel_run_policy`; clear cap retry up to 3 tries with saver cancel + wait snapshots==0 (1 s each) | `dsypolicyiofaultmatch` (377), `dsypolicyiomatch` (368), `dsypolicyrtmatch` (182 incl. `test_concurrent_shutdown_waits`, `test_clear_waits_for_snapshot_release`), `test_tunsup` clear error/exit/timeout, integration e2e 74/74 (d8d4046) | Source present; actual VM runs on f07ea63 reported; R-10 sanitizer/stress gates for full production default remain PR-7/CI |
| R10-3 D1 equivalence / combined oracle | WP1 formulas bitwise-equivalent, D1 adapter skip/play/alert/local/plain/fallback/slot0/no-op mappings, legacy tests unchanged, PR-0 oracle byte-identical in scratch combined run | `dsypolicyd1match` (167), `dsypolicyrefmatch` (2736), `dsyadapter_d1match` (95), `dsypolicylivematch` (30), `dsymemmatch` (512), `dsycatmatch` (718), `dsylearnmatch` (255), integration verifier combined oracle `dsyautoref` 1/0 (7345 B), `dsymemgolden` 38/0 (1196 B), `dsybaseline` 4/0 (38426 B) on d8d4046 | Source present; combined oracle reported on d8d4046 (pre-f07ea63, not rerun on f07ea63); PR-0 files on separate branch injected unchanged |
| R10-4 Lease / generation / stale / clear / epoch / fallback | Policy stream leases idempotent, stale gen cancels without stats/writes, clear wipes entries/stats/intro/unavailability/learner queue while keeping token/active counts and increments gen, cap-pressure clear retries after saver cancel/wait for snapshots==0 (up to 3 tries) before `ok:true`, epoch token bump/drop/save, fallback up resets fb_silent/down resets backoff without in-flight cancel, repeated clear increments gen | `dsypolicymemmatch` (649), `dsypolicylivematch` (30), `dsypolicyrtmatch` (182 incl. clear snapshot-release test), `dsypolicylearnmatch` (21), `dsypolicyd2livematch` stale/raw-lease cases (337), `test_tunsup`/`test_tunrun` clear tests, integration e2e gen 1->3/second clear (d8d4046) | Source present; actual VM runs on f07ea63 reported; integration e2e facts reported on d8d4046 |
| R10-5 Learner provider / queue / bucket / backoff | Same 2 workers/128 KiB stacks, queue 16, dedupe, token bucket 8000/1000/4 per ms, 30 min->8 h backoff, trial 5 s, hello 4096, D1 probe skip/win/loss/plain loss, epoch/clear/fallback-down, in-flight probe completion, legacy `dsylearn_start` unchanged | `dsypolicylearnmatch` (21), `dsylearnmatch` (255), `dsyadapter_d1match` (95), `dsypolicyrtmatch` (182 concurrent shutdown learner-stop coverage) | Source present; PR-7 lazy worker start, probe-only fairness, D2 probe adapter and IPv6 probe targets **not implemented** (PR-7) |
| R10-6 WP4 D2 live ownership / retry / raw lease / stale / FIN | CAN_PLAY for local D2, CAN_PROBE clear; flow-only local OK, raw caps check/unselectable; 1 MiB separate pool + shared 512 KiB/8/8 raw ledger; APPLIED wait reply, NA try-next/passthrough, LOCAL_ERROR_CLEAN no stats/cooldown/stop/passthrough, transport retry only new conn replayable ClientHello, post bytes held/no replay, mutated fd closed, raw lease handoff before close and release after TCP fd close once, stale/clear/idempotent cleanup, D1/manual/legacy untouched; `f07ea63`: wall-clock verdict/cooldown (`now_s`, `now_s*1000`) + cooled D2 skipped on next stream, no deferred-redial window (direct `SEND_REDIAL`), deferred client FIN after queued flight/post bytes through passthrough/NA/local-clean/D1/fallback (`fin-local`/`fin-na` server flight+EOF, one shutdown) | `dsypolicyd2livematch` (337/0 actual VM run on f07ea63; earlier 287/0 + clang ASan 287/0 on d8d4046), `d2policy_adaptermatch` (86), `dsypolicyrtmatch` (182), `dsypolicymemmatch` (649), `test_tunsup` policy auto launch/overlap/rollback tests | Source present; actual VM runs on f07ea63 reported; in-process/loopback only; full fircd+tunvless live D2-Auto netns e2e **not run**; production passes `p0_live_intro=0` (no D2 probe until PR-7) |
| R10-7 API / rows / clear / deferred / timeout / concurrent | `policy`/`policy_op` exact events, bounded escaping/UTF-8 truncation, X-04 D1/D2 exact rows and strict parser/dedupe identity, `/state`+`/desync` optional policy fields, deferred read-only-clear 204 only on ok, 500/503 JSON shape/mapping, timeout/child exit conservative 503 durabilityUnknown=true, concurrent busy 503 false, stale seq ignored, client disconnect cancel, stopped tombstone sync 204/500/503, legacy switch-off clear unchanged, manual 409 no files | `dsypolicyctlmatch` (26), `ctlnodesseqmatch` (7), `test_tunproto` (59/0), `test_tunsup` (209, 207 pass/1 skip/0), `test_tunrun` (205/0), `test_tunnels_api` (107/0), `test_tconfig` (126/0), `test_policy_file` (10/0) — backend actual VM runs on f07ea63; integration e2e-policy 74/74 + direct CLI 11/11 on d8d4046 | Source present; backend actual VM runs on f07ea63 reported; clear failure emits `dsy reset` before policy_op result (behavior note contract §10); stopped tombstone fsync synchronous in HTTP loop (limitation) |
| R10-8 Removal cleanup / mode switch / manual preservation | `.policy` kept for configured ids in any mode; removed id `.policy` + stale tmp swept only after child gone/reaped via `sweep_live`/`keep_live_policy`/`firc_tunsup_has_child`; mode switch/disable/manual preserves both files; manual clear 409 no files/commands | `test_tunsubs` (44/0), `test_tunrun` (205/0; incl. `removed_policy_child_keeps_policy_until_reaped`), `test_tunsup` overlap promotion policy state, integration e2e removal/mode-switch facts on d8d4046, sweep-race repro on d8d4046 | Source present; 0722762 fix covered by backend tests and d8d4046 integration repro; f07ea63 actual VM backend suites reported |
| R10-9 Legacy default / manual pinned unchanged | Switch off: legacy Auto argv/clear/unlink `.desync` unchanged; no `.policy`/policy fields; manual D1 pinned and manual D2 unchanged; legacy unit/script regressions | `test_tunsup` legacy tests, `test_tunrun`, `dsymemmatch` (512), `dsycatmatch` (718), `dsylearnmatch` (255), `desync-boot.sh` 141, `desync-pin.sh` 143, `desync-dial.sh` 229, `desync-fallback.sh` 330, manual D2 netns flow 78, integration e2e legacy switch-off fact on d8d4046 | Source/report present; not rerun by docs; no CI result claimed |
| R10-10 UI / frontend prep | D2 rows normalized no `id`, row identity mixed D1/D2, `/state` primary + `/desync` fallback policy status, error verbatim, no early clear before 204, clear failure keeps rows + durabilityUnknown warning, mock/E2E/unit scenarios, one ru locale key | Frontend unit report 242/1032, typecheck/build/i18n clean, Playwright 74/144/200 (T1 prep source report), commit `62482a1` tests/mocks | Source present; reported counts; not rerun by docs; frontend unchanged by f07ea63 |
| R10-11 Policy Auto B-4 launch / last-good / overlap / clear | Same B-4 ledger/gate/temp/FD 198/dup2/overlap/stop-first/last-good rollback; policy last-good marker empty strategy; bad_config pre-TUN; initial save before ready; promoted policy state preserved; main/waiter shutdown single ownership; clear cap retry before durable ack | `test_tunsup` policy auto tests (8 incl. overlap promotion), `test_tunrun`, integration e2e argv/FD/await + overlap-restart repro on d8d4046, `dsypolicyrtmatch` 182 (initial save failure, concurrent shutdown, snapshot-release clear) | Source present; actual VM runs on f07ea63 reported; integration verifier e2e/repro facts on d8d4046 (pre-f07ea63) |
| R10-12 Build / JSON-free / portability / CI | Full tunvless `-Werror` build clean on f07ea63; earlier strict changed-file compile `-Werror -Wvla -Wframe-larger-than=2048` clean; tunvless JSON-free (`ldd`/`nm` reported on d8d4046, no committed symbol gate); policy modules self-contained with no cJSON/libyaml | WP4/T1/B1 reports; f07ea63 actual VM full build report; PR-4/5 unit regressions; Makefile source split | Source present; branch pushed fork @019a4da, CI run 50424642404 dispatched/in progress at doc time; qemu cross list not updated for new PR-6 suites at f07ea63; big-endian MIPS runtime raw/full e2e and device perf unverified locally; independent audit follow-ups/verifier pending; no CI pass/final GO claimed |

## 7. Not run / unverified / pending (explicit non-claims)

| Item | Status / reason |
| --- | --- |
| Physical NC-1812 ARM64 and MIPS router measurements (RSS/HWM/CPU, peak `.policy` decode, steady memory) | **Not run/unverified locally**; PR-7 device/benchmark gate (M5/M9/M10); no measurement is claimed. |
| D2 active probe adapter, mandatory P1 probe-only (incl. no-fallback), lazy learner worker start, IPv6 probe targets | **Not implemented**; PR-7 scope.  PR-6 D2 candidates have CAN_PROBE clear and production passes `p0_live_intro=0`; no D2 probing fairness result is claimed. |
| Full `fircd` + real `tunvless` live D2-Auto netns e2e | **Not run/claimed.**  e2e-policy 74/74 facts are an integration verifier scratch report on `d8d4046` (pre-f07ea63); WP4 D2 live coverage is in-process real loopback (`dsypolicyd2livematch`, with fake raw ops for the raw-lease case); the committed netns harness reports manual D2 flow (78) only. |
| Integration verifier rerun / independent audit follow-ups on f07ea63 | **Pending** at documentation time.  `f07ea63` audit-fix unit runs were reported actual VM results (§4.3); integration e2e/direct CLI/oracle facts in §4 are from `d8d4046` and were not rerun on `f07ea63`; no final audit result or GO is claimed. |
| Backend B1 ASan/TSan in VM | **Not run**: sanitizers unavailable in the Alpine VM; musl caveats include pre-existing `proxy.c` warnings.  T1/WP4 tunvless clang ASan `dsypolicyd2livematch` 287/0 no leaks was reported on d8d4046 (not re-reported for the 337-check f07ea63 suite). |
| Remote fork CI for PR-6 | Branch `desync2/pr-6-policy` pushed to fork at `019a4da`; CI run `50424642404` **dispatched and in progress** at documentation time; no CI pass result is claimed.  New PR-6 tunvless suites are in `UNIT`/`make test` but not in `tunvless_cross` qemu list at f07ea63. |
| Final independent audit of PR-6 | `f07ea63` fixes the reported T1+B1 and WP4 audit blockers; **independent audit follow-ups/verifier were pending** at documentation time; this record reflects code/reports through `f07ea63`/`019a4da` and should be updated after final audit/CI if required. |
| Big-endian MIPS runtime raw/full e2e and QEMU-system/device performance | **Not verified locally**; qemu-user cross is unit/portability only, not a runtime/performance claim. |
| Swagger route checker rerun by docs update | **Not run** (PyYAML unavailable in docs environment); B1-reported 65 routes is recorded as a source report; `f07ea63` did not modify README/swagger. |
| Production default Auto switch to policy | **Not enabled** by design; requires PR-7 probe-only + R-10/device gates and a separate default-switch commit. |
| `.desync` import atime exactness / old-kernel raw / SO_MARK/bind e2e / mixed-profile live netns | Existing PR-5/design boundaries remain; strict import verifies bytes/mtime read-only (atime may change on normal mounts); raw/device paths remain PR-5/PR-7 scope. |
