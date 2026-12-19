# Desync2 PR-6: test coverage and evidence matrix at 940e01f

This matrix maps PR-6 policy, IO/import/saver, D1 equivalence, learner,
backend/API/clear, X-04 rows, frontend prep, cleanup, WP4 live D2 coverage,
and the follow-up fixes through final production HEAD
`940e01f9259044eef30495865d7b70ab804cc393` on branch `desync2/pr-6-policy`.
`940e01f` is a one-file `dsypolicy_rt.c` change (defer D2 pool arena free to
runtime teardown) on top of `f6ac34ae735c705acd272d4e65c0ef2481fc42d9`
(test-only glibc `-Werror` portability; production code identical to
`905aa58aa0ac84051ed3566c915b23edd506d021`), which follows `699567a` (stack
due-watch re-arm), `905aa58` (FIN/post-byte fix + WP4 test hardening) and
`f07ea63` audit fixes + docs cherry-pick `019a4da`.
The docs commits `4e06ac0`/`11ba8b3` and this stage-2 refresh on
`desync2/pr-6-docs` change only `PR-6-CONTRACT.md`, `PR-6-TEST-MATRIX.md`,
and `PR-6-PROVENANCE.md`; they change no production code, test, fixture,
Makefile, README, swagger, workflow, or plan file, and they ran no unit test,
e2e harness, sanitizer, static analyzer, or CI job.  The stage-1/stage-2 docs
commits on `desync2/pr-6-docs` are not yet cherry-picked into integration at
doc time.

PR-6 commit chain (full SHAs and original pre-rebase commits in
`PR-6-PROVENANCE.md`):

`dabb3fb -> 1c4e6a3 (WP1) -> d2ccc79 (WP2) -> 62482a1 (frontend prep) ->
5b56978 -> af2ef14 -> 33c53a3 -> 760585b -> 4269866 -> e864cd8 -> d26489b ->
8f801bd (T1) -> 4956c42 (B1) -> a554697 (UAF fix) -> 0722762 (defect fix) ->
d8d4046 (WP4 live D2) -> f07ea63 (audit fixes) -> 019a4da (docs cherry-pick
of 4e06ac0) -> 699567a -> 905aa58 -> f6ac34a -> 940e01f`

**Report-count status:** the counts below are **reported results from
verifier/actual-VM/agent runs**, not rerun results by this docs update.
Rows marked **Verifier (f6ac34a)** are facts reported by the verifier on
`f6ac34a` (superseded by the **Verifier delta (940e01f)** rows where final
HEAD `940e01f` was rechecked); rows marked **Actual VM run on f07ea63** are
earlier follow-up VM counts on `f07ea63`; rows marked **Integration verifier
(d8d4046)** are historical facts from `d8d4046` before the `f07ea63`+ fixes;
other counts are **Source report** counts from WP1/WP2/T1/B1/WP4/T1-prep
notes.  T1+B1 audit, WP4/stack follow-up on `905aa58`, and delta re-audit on
`940e01f` are **GO**; no final CI green claim is made because the new final
CI run on `940e01f` + docs has **not yet been run** (pending, not yet
dispatched).

## 1. Evidence vocabulary and checks performed by this docs update

| Label | Meaning |
| --- | --- |
| Verifier (f6ac34a) | Fact/count reported by the verifier on `f6ac34a` (logs reported at `/tmp/pr6-int-verify/logs-f6ac34a/`); not rerun by this docs update. |
| Verifier delta (940e01f) | Fact/count reported by the verifier delta on final production HEAD `940e01f` (one-file `dsypolicy_rt.c` arena-free deferral); not rerun by this docs update. |
| Actual VM run on f07ea63 | Count/result reported as run in the VM on `f07ea63` (superseded where verifier f6ac34a numbers are listed); not rerun by this docs update. |
| Integration verifier (d8d4046) | Historical fact reported by the integration verifier on `d8d4046` before the `f07ea63`/later fixes; scratch/non-committed e2e artifacts; not rerun by this docs update. |
| Source report | Historical count/result from an earlier implementation agent's verification notes (WP1/WP2/T1/B1/WP4/T1-prep); not independently rerun by this docs update. |
| Not run / unverified / pending | Explicitly not executed, pending, or not claimed. |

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
| `dsypolicyd2livematch` | **429 / 0** | **Verifier (f6ac34a)** + **Verifier delta (940e01f)** (429/0; clang ASan+LSan 429 no leaks): gcc 429/0 + 2× clang ASan/LSan 429/0, 0 leaks/flakes; 5× clang ASan+LSan 429/0, 0 leaks/flakes reported for the test hardening | 15 real-loopback policy D2 scenarios: `winloss`, `post`, `na-next`, `local-clean`, `transport-retry` (single `ops->due` directly expects `SEND_REDIAL`; no deferred-redial window), `no-post-replay`, `raw-lease`, `stale-active`, `stale-verdict`, `pool-full`, `fin-local`, `fin-na`, `fin-applied` (finish active defers SHUT_WR, APPLIED engine finish → server flight+EOF once, one shutdown, no duplicate on close, clean pool/ledger), `fin-retry` (finish active + transport failure direct `SEND_REDIAL`, old fd closed, D2 row wins1/losses1, new conn D1 slot0 replay flight+EOF, reply after half-close, D1 win, one shutdown total), `fin-na-post` (NA→D1 continuation with held post bytes, no early SHUT_WR/EOF/post before reply, reply + due flushes post bytes exact once then SHUT_WR once + EOF, D1 win, D2 preseed stat s1/n1 unchanged).  `local-clean`/`pool-full` use wall-clock cooldown (`wall_ms_now`) and assert cooled D2 is skipped on the next stream.  Old `dsydial.c` at `019a4da` with the new test failed 7 `finNP` checks (422/7); fixed passes 429/0.  Close tracking injects `d2_io` (`inject_io=true` for stale cases too) and `fd_closed_via_tio` verifies close-count delta/+1, `last_close_fd`, `last_close_rc == 0`, `ops->fd(sess) == -1` (fixes an ASan-only stale-fd flake where saver thread reused freed fd number). |
| `dsypolicyrtmatch` | 182 / 0 | **Verifier (f6ac34a)** + **Verifier delta (940e01f)** (182/0; clang ASan+LSan 182 no leaks); earlier f07ea63 actual VM 182/0; old T1 report at d8d4046 was 151 | Policy runtime lifecycle: fresh empty/initial event/baseline 71/D2 pool+ledger stats, `.desync` import priority/bytes+mtime unchanged/unknown slot drop, `.policy` priority over corrupt `.desync`, TOMBSTONE normalization, corrupt/impossible files, initial save failure, clear/epoch/rows/shutdown, clear failure kinds, unknown-ID filter; `f07ea63` adds `test_large_policy_reload_roundtrip` (600 hosts × 46 TCP D1, reported live 2,092,824 B, file 2,338,031 B, save/reload entries/live bytes/baseline 71), `test_concurrent_shutdown_waits` (learner-stop stub delayed 80 ms; second caller waits >= 30 ms), `test_clear_waits_for_snapshot_release` (800 hosts × 8 D1 > 1 MiB live, held snapshot released by thread, clear waits/succeeds/`ok:true`). |
| `dsypolicymemmatch` | 649 / 0 (+ ASan 0 leaks) | **Verifier (f6ac34a)** + **Verifier delta (940e01f)** (649/0; clang ASan+LSan 649 no leaks); earlier WP1 source report 649; f07ea63 actual VM 649 | Pure policy core: fixture candidates/baseline 71/no fixed cap, open validation, formulas, eviction/rows, streams/leases/stale, intro fairness, P0 live intro enable/disable/flag, rows/load, COW snapshots/accounting caps, hooks/clear, edges.  `f07ea63` adds missing `pol_free(p)` before reopening in `test_streams_leases_stale` (LSan leak fix). |
| `dsypolicylivematch` | 30 / 0 | **Verifier (f6ac34a)** (earlier T1/f07ea63 report 30) | Real loopback policy Auto D1 flow: slot 0 no-op win (row), take releases policy stream lease, alert `0x15` loss, final save persists win+alert stats to `.policy`. |
| `dsypolicylearnmatch` | 21 / 0 | **Verifier (f6ac34a)**; `f6ac34a` glibc portability fix (`char p[512]` for `/proc/self/task/%s/comm`) | Provider learner over real `dsylearn.c`: D1-only `pol_needs_probe_worker` false, 2 `dsylearn` workers, queue/via/changed, control hello (no user bytes), probe win recorded into policy D1 slot 0, epoch/clear wrappers keep 2 threads, shutdown stops learner threads. |
| `dsypolicyd1match` | 167 / 0 | **Verifier (f6ac34a)** (earlier WP1/T1/f07ea63 report 167) | Differential D1 legacy `dsymem` vs policy core over synthetic 71-D1 candidate descriptors: rank/peek bitwise/learned/sweep orders, stream outcomes, lease idempotence. |
| `d2policy_adaptermatch` | 86 / 0 | **Verifier (f6ac34a)** (earlier T1/WP4 report 86) | Candidate builder order (D1 TCP 0..45, QUIC 0..24, D2 ID order), slot 0 PLAIN + PLAY/PROBE flags, D2 flow CAN_PLAY only / CAN_PROBE clear, raw fake non-consuming / raw missing caps / raw with caps classification, unselectable flags 0, registry FD load + reserve rules. |
| `dsypolicyiomatch` | 368 / 0 | **Verifier (f6ac34a)**; `f6ac34a` glibc portability (`truncate()!=0` return check, `p[512]`) | Golden `.policy` encode/decode/roundtrip, 23-byte TOMBSTONE bytes/CRC, EWMA rules, streaming writer equivalence, canonical encoder rejects, strict decoder negatives, unknown-ID filter, real 71-ID baseline roundtrip; `pol_io_read_file` retained for codec tests/encoder. |
| `dsypolicyiofaultmatch` | 377 / 0 | **Verifier (f6ac34a)** (earlier WP2/f07ea63 report 377) | Saver: startup/stack/stop, initial failure matrix, pre-rename fault matrix, post-rename dir fsync durability-unknown + retry, coalescing/interval/force, clear barrier stale-drop, cancel/retained cap, nonblocking/concurrent shutdown, temp cleanup. |
| `dsymemimportmatch` | 301 / 0 | **Verifier (f6ac34a)**; `f6ac34a` glibc portability (`truncate()!=0`, `p[512]`) | Strict `.desync` import vs legacy: legacy roundtrip fixture, empty/missing, valid full/limits builder, corrupt/truncated/wrong-version/oversize/non-regular/trailing/duplicate/change negatives, hooks, read-only/no-write and atime/mtime/bytes checks. |
| `dsypolicyctlmatch` | 26 | Source report (T1; unchanged source; not re-reported in verifier summary) | Exact control JSON: D1 slot 0/QUIC closed/fallback retryAt, D2 no id/legacySlot, escaping, UTF-8-safe truncation, long bounded line, suppression of D2 with legacy slot or missing id and D1 bad slot, policy active/error/manual exact, policy_op ok/io_failed/durability_unknown/unknown kind, disabled control emits nothing. |
| `ctlnodesseqmatch` | 7 | Source report (T1; unchanged source; not re-reported in verifier summary) | `clear <seq>` strict decimal uint64 parser: `clear` bare ignored by seq hook, 42, 0, UINT64_MAX, leading zeros `007`, overflow/sign/suffix/blank rejected, NULL hook ignores. |
| `dsyadapter_d1match` | 95 | Source report (T1; unchanged source; not re-reported in verifier summary) | D1 adapter result helpers, skip mapping (`-2`/`DSY_ENOTS`/`EMSGSIZE` -> NOT_APPLICABLE), play failure -> TRANSPORT_FAIL `"play"`, first byte `0x15` alert loss/other win, read fail reasons, TLS reply verdict map, dial reason network/local mapping. |
| `dsypolicyrefmatch` | 2736 | Source report (WP1; unchanged source; not re-reported in verifier summary) | Independent reference implementation differential: golden-like trace, eviction/TTL, stream decisions, random trace differential incl. bitwise double comparisons; notes PR-0 oracle files are on separate branch and not used in-tree. |
| `dsylearnmatch` | 255 | **Verifier (f6ac34a)** legacy/D2 smoke (0 failed); earlier source report 255 | Legacy D1 learner suite unchanged (legacy `dsylearn_start(mem, mark)` path preserved). |
| `dsycatmatch` | 718 | **Verifier (f6ac34a)** legacy/D2 smoke (0 failed); earlier source report 718 | Legacy D1 `dsycat` suite unchanged. |
| `dsymemmatch` | 512 | **Verifier (f6ac34a)** legacy/D2 smoke (0 failed); earlier source report 512 | Legacy D1 memory suite unchanged; legacy `dsymem_load` corrupt->empty semantics preserved. |
| `d2_dialmatch` | 458 | **Verifier (f6ac34a)** legacy/D2 smoke (0 failed); earlier PR-4/5 report 458 | Manual flow/raw dialer adapter regression unchanged. |
| `d2_enginematch` | 561 | **Verifier (f6ac34a)** legacy/D2 smoke (0 failed); earlier PR-4/5 report 561 | Flow engine regression unchanged. |
| `d2_registrymatch` | 138 | PR-4/5 regression source (not individually listed in verifier smoke) | Registry/snapshot/order/FD/reserve tests unchanged. |
| `d2poolmatch` | 162 | PR-4/5 regression source (not individually listed in verifier smoke) | Pool/quota/lease/fd ledger primitives unchanged. |
| `d2_flightmatch` | 321 | PR-4/5 regression source (not individually listed in verifier smoke) | Flow planner/collector/zero-cut/mixed-profile unchanged. |
| `d2_bootmatch` | 103 | PR-4/5 regression source (not individually listed in verifier smoke) | Manual boot/CLI/handshake/FD 198/caps unchanged. |
| `d2capsmatch` | 166 | PR-4/5 regression source (not individually listed in verifier smoke) | Runtime caps probe tests unchanged. |
| `d2rawmatch` | 849 | PR-4/5 regression source (not individually listed in verifier smoke) | Raw core plan/frame/repair/sender tests unchanged. |
| `d2_raw_enginematch` | 1551 | PR-4/5 regression source (not individually listed in verifier smoke) | Raw engine fake-I/O integration tests unchanged. |
| `tunnelmatch` | 1142 checks ok + 1 known pre-existing Alpine-only failure | **Verifier (f6ac34a)** | Known failure is `no connector threads: SYN refused, no SYN-ACK sent` (pre-existing Alpine-only).  `699567a` adds committed regression `t_due_redial_rearms_loop_watch`: copied tk ops with custom due; send→due returns `SEND_REDIAL` with `fm_wait == 0` before the fix; after connector replay the live loop calls due again with `next_ms = 40` then clears; expects `fm_wait == 2` immediately after redial, due calls 1→2→3, no extra calls.  Old stack fails (`due calls 1 phase 1 pending 0 fd 34 fm_wait 0`); fixed stack passes; all other stack/due/redial checks pass. |

Additional tunvless build/verifier notes on `f6ac34a` (reported, not rerun by
docs; delta rechecks on final production HEAD `940e01f` are in §4.3):

- Strict tunvless build 0 warnings (compat shim scratch only); production
  hashes identical to `905aa58`; `-Werror -Wvla` clean.
- `-Wframe-larger-than=2048` reports only pre-existing >2048 frames
  (`worker_loop` 56592, `ib_apply` 8672, `sock_soft_close` 4160, `dsy_tick`
  18000, epoch/fallback/snapshot ~9K, main 2976); policy io/rt frames are 0
  and there are no new >2048 functions.
- `ldd`/readelf musl-only; `nm` 0 cJSON/yaml symbols (no committed `nm`
  symbol gate exists in CI).
- Verifier logs reported at `/tmp/pr6-int-verify/logs-f6ac34a/`.
- `f6ac34a` is test-only glibc `-Werror` portability: `(void)truncate` in
  `dsymemimportmatch.c`/`dsypolicyiomatch.c` replaced by checked
  `truncate() != 0` returns and `char p[512]` buffers (including
  `dsypolicylearnmatch.c` `/proc/self/task/%s/comm`); affected tests pass
  import 301/0, io 368/0, learn 21/0; production code identical to `905aa58`.
- Earlier WP4 agent notes on `d8d4046` (pre-f07ea63): full tunvless unit suite
  passed except the pre-existing Alpine `tunnelmatch` check; strict
  production compile with `-Werror -Wvla -Wframe-larger-than=2048` reported
  clean; clang ASan `dsypolicyd2livematch` reported 287/0 no leaks.  Those
  counts are superseded by the verifier's `f6ac34a` results above
  (`dsypolicyd2livematch` 429/0 gcc + 2× clang ASan/LSan 429/0, 0 leaks).
- Legacy `dsymemmatch`, `dsycatmatch`, `dsylearnmatch` sources are unchanged
  by PR-6 (`git diff dabb3fb..940e01f` shows only additive `.desync` import
  code in `dsymem.c`; `dsycat.c` and those test files are untouched).
- `tunvless/Makefile` adds all PR-6 policy unit suites and
  `ctlnodesseqmatch` to `UNIT` (built/run by `make test` and the ASan
  `make test` job when CI runs).  The `.github/workflows/check-c.yml`
  `tunvless_cross` qemu test list was **not** extended for the new PR-6 suites
  at `940e01f` (it still ends at `d2_raw_enginematch`).

### 2.2 Shell and netns/e2e script evidence (historical reports)

| Script / run | Reported count | Evidence source | Notes |
| --- | --- | --- | --- |
| `tests/desync2-boot.sh` | 141 | Reported script count (PR-4/5/6 context) | `/proc`-conditional snapshot FD-closure checks can change host count; source-level script not rerun by docs. |
| `tests/desync-pin.sh` | 143 | Reported script count (WP4/e2e note) | Existing D1 pinned regression (manual pinned untouched); not rerun by docs. |
| `tests/desync-dial.sh` | 229 | Reported script count (WP4/e2e note) | Existing D1 dial/auto regression; not rerun by docs. |
| `tests/desync-fallback.sh` | 330 | Reported script count (WP4/e2e note) | Existing D1 fallback regression; not rerun by docs. |
| `tests/desync2/run-netns.sh flow` (manual D2 flow netns) | 78 | Reported netns flow run (WP4/e2e note) | Manual D2 flow-only netns coverage, not policy Auto/D2-Auto. |
| Integration verifier `e2e-policy` (scratch, not committed) | 74 / 74 | **Integration verifier (d8d4046)** (pre-f07ea63 historical) | Real policy Auto e2e facts in §4.1; superseded for final facts by verifier `f6ac34a`/`940e01f` 74/0 in §4.3. |

## 3. Backend unit test evidence

Counts are greatest `RUN_TEST` counts at `f6ac34a` (backend sources unchanged
by `f6ac34a`..`940e01f`).  Reported final verifier results on `f6ac34a` are
listed with assertion counts where reported; not rerun by docs.

| Suite | Reported tests / result | Coverage notes |
| --- | --- | --- |
| `test_tunsup` | 209 tests / 2883 asserts: 208 pass / 1 skip / 0 fail (Verifier f6ac34a) | Skip is root-only `real_tunvless_runs_a_desync_slot`.  PR-6 adds policy-auto argv/FD/handshake/ledger, bad_config+policy state events, gate busy refusal, overlap failure rollback to policy last-good, overlap promotion preserving policy state (`0722762`), clear seq ack/rows reset, clear error kinds + legacy prefix fallback, clear busy/timeout/wrong seq/child exit; plus existing PR-4/5 D2/B4 tests. |
| `test_tunrun` | 205 / 0, 1514 asserts (Verifier f6ac34a) | PR-6 adds policy path/switch helpers, running clear queues seq/clears on ack, clear starting returns state, stopped clear tombstone faults/legacy unchanged, removal cleanup only for absent id, removed policy child keeps policy until reaped (`0722762`). |
| `test_tunnels_api` | 107 / 0, 1151 asserts (Verifier f6ac34a) | PR-6 adds X-04 rows + policy fields on `/state` and `/desync`, policy state/error fields, durable clear running success/errors, timeout/wrong seq/child exit, concurrent busy/client close, stopped tombstone/faults, legacy stopped clear removes only `.desync`. |
| `test_tunproto` | 59 / 0, 662 asserts (Verifier f6ac34a) | PR-6 adds policy event parsing, policy_op parsing, D1 identity fields, D2 row strictness (no id/legacySlot, TCP/closed rules). |
| `test_tunsubs` | 44 / 0, 486 asserts (Verifier f6ac34a) | PR-6 adds sweep keeps `.policy` for configured tunnels in any mode, removes orphan/dead `.policy.tmp`. |
| `test_tconfig` | 126 / 0 (actual VM run on f07ea63; unchanged) | PR-6 adds policy path + `FIRC_DESYNC_POLICY=1` switch helper test. |
| `test_policy_file` | 10 / 0 (actual VM run on f07ea63; unchanged) | New WP2 shared tombstone writer/CRC tests: golden bytes, success real fs, ops order/flags, pre-rename faults preserve old, short/second write temp cleanup, post-rename dir fsync durability unknown, dir open/close, invalid paths no IO, real read-only dir + retry, repeated no fd leak. |
| `test_tunnel_strategy` | 8 / 0, 739 asserts (Verifier f6ac34a) | Existing strategy checks; `a554697` fixed a test use-after-free (`host` freed after later use) for sanitizer cleanliness. |
| `test_tunsnap` | 6 | Existing PR-4/5 cache/export/limits regression unchanged. |
| `test_tunadmit` | 14 | Existing PR-4/5 ledger/gate/temp/restart regression unchanged. |
| `test_strategies_api` | 10 | Existing PR-1/2/5 catalog API regression unchanged. |
| `test_strategy_compat` | 2 | Existing PR-5 static compat regression unchanged. |
| `test_oom` | 18 | Existing OOM coverage unchanged. |
| `test_tunwatch` | 5 | Existing watch tests unchanged. |
| `test_tunnet` | 23 | Existing net tests unchanged. |
| `test_tunnodes` | 48 | Existing node list tests unchanged. |
| `test_tunaddr` | 10 | Existing address tests unchanged. |
| `test_tunprobe` | 12 | Existing probe tests unchanged. |

Reported backend build/analysis context (B1 source report / verifier, not
rerun by docs):

- strict compile of changed files reported clean; clang-tidy and cppcheck
  reported 0 changed-line findings / 0 findings (B1 source report; no local
  or CI artifact attached here);
- swagger route checker reported **65 routes** matching route registrations
  (B1 report; the checker could not be rerun by this docs update because
  PyYAML is not installed in the docs environment);
- VM/musl environment caveats: pre-existing `proxy.c` warnings and sanitizers
  unavailable in the Alpine VM; B1 backend ASan/TSan were **not run** in that
  VM.  Tunvless sanitizer results on `f6ac34a`: 2× clang ASan/LSan
  `dsypolicyd2livematch` 429/0 (0 leaks/flakes) and `dsypolicymemmatch`
  649/0 + ASan 0 leaks were reported by the verifier.

## 4. Integration and verifier evidence

### 4.1 Historical: real policy Auto e2e 74 / 74 on d8d4046

These facts are reported by the earlier integration verifier on `d8d4046`,
before the `f07ea63`+ fixes; scratch/non-committed, not rerun by docs.  They
are retained as historical context; final `940e01f` e2e facts are in §4.3.

| Area | Reported fact on d8d4046 |
| --- | --- |
| Launch/argv/FD/handshake | Policy Auto child argv has `--desync --desync-mem ... --desync-policy ... --desync2-snapshot-fd 198 --desync2-reserve ... --desync2-await-start` with no `--desync2-id`/`--desync2-pin`; FD 198 read/closed; await-start/`d2_prepared`/`d2start` ordering; ready emitted after TUN. |
| Initial `.policy` | Valid `.policy` exists before ready, observed size 4851 B with baseline 71 (not committed fixture). |
| API policy fields | `/state` and `/desync` carry optional `policyState`/`policyError`/`policyDurableGen` when the slot has policy status; old/legacy responses unchanged. |
| X-04 D1 row | D1 row has numeric id `0`, `engine:"desync1"`, `strategyId`, `strategyName`, and no `legacySlot` in public API JSON. |
| Running clear | `POST /desync/clear` deferred; 204 only after `policy_op ok:true`; durable gen `1 -> 3`; `.policy` flags `CLEARED`/CRC valid; second clear works and increments generation. |
| Stopped clear | Stopped policy Auto clear returns 204 and writes valid 23-byte TOMBSTONE `.policy`; works even with a corrupt pre-existing `.policy`. |
| Mode switch/clear lifecycle | Manual lock 409; switch-back preserves tombstone; `.desync` not resurrected after tombstone/downgrade/upgrade. |
| Removal cleanup | Removed tunnel id `.policy`/stale tmp cleanup after child gone/reaped; configured ids keep `.policy`. |
| Legacy default unchanged | With `FIRC_DESYNC_POLICY` unset, legacy Auto argv/clear unchanged (stopped `.desync` unlink, `.policy` untouched). |
| Child startup failures | Child corrupt `.policy` and corrupt `.desync` import fail startup with structured `bad_config` and exit 2 before TUN/ready; no overwrite/import. |

### 4.2 Historical: direct child CLI, repros and combined PR-0 oracle on d8d4046

| Check | Reported result | Evidence source / details |
| --- | --- | --- |
| Direct child CLI checks | 11 / 11 | **Integration verifier (d8d4046)**: `policy` event and `d2_prepared`/`ready` ordering before `d2start`, clear seq 42/43 ack behavior. |
| Overlap-restart policy-state repro | Passed | **Integration verifier (d8d4046)**: promoted overlap policy Auto child keeps startup policy state fields (`0722762`). |
| Sweep-race repro | Passed | **Integration verifier (d8d4046)**: removed tunnel's `.policy` retained while child alive/unreaped and removed after reap (`0722762`). |
| Combined PR-0 oracle `dsyautoref` | 1 / 0; `--emit` 7345 B, SHA-256 `12772ae1564d0e481ed1e8c6d59c0877601a852d98cbef09588cf04d1323be1b` | **Integration verifier (d8d4046)** scratch combined run with PR-0 files injected unchanged; matches `desync1-auto-ref.txt`. |
| Combined PR-0 oracle `dsymemgolden` | 38 / 0; fixture 1196 B, SHA-256 `5a3aed79dda4ae9cfbdf37f071d5873e2403fb6416bed4e7a7ec2135f5a47c99` | **Integration verifier (d8d4046)** scratch combined run; PR-0 file unchanged. |
| Combined PR-0 oracle `dsybaseline` | 4 / 0; baseline 38426 B, SHA-256 `9bbee5734eec0e477380c75cf9d209b3ecb0f81742dbc6cc8195f87d6bbe1fc2` | **Integration verifier (d8d4046)** scratch combined run; PR-0 file unchanged. |

### 4.3 Final verifier on f6ac34a + delta on 940e01f

Facts reported by the verifier on `f6ac34a` (code identical to `905aa58`) and
the delta verifier on final production HEAD `940e01f` (one-file
`dsypolicy_rt.c` arena-free deferral), not rerun by docs.  Logs for the
`f6ac34a` run reported at `/tmp/pr6-int-verify/logs-f6ac34a/`.

| Check | Reported result on f6ac34a / delta on 940e01f | Details |
| --- | --- | --- |
| Strict tunvless build / portability | 0 warnings (compat shim scratch only); production hashes identical to `905aa58` | `-Werror -Wvla` clean; `-Wframe-larger-than=2048` only pre-existing >2048 frames (`worker_loop` 56592, `ib_apply` 8672, `sock_soft_close` 4160, `dsy_tick` 18000, epoch/fallback/snapshot ~9K, main 2976; policy io/rt 0) and no new >2048 functions; `ldd`/readelf musl-only; `nm` 0 cJSON/yaml. |
| Backend tests | `test_tunsup` 209 tests/2883 asserts 208 pass/1 skip/0 fail; `test_tunrun` 205/0 (1514); `test_tunnels_api` 107/0 (1151); `test_tunproto` 59/0 (662); `test_tunsubs` 44/0 (486); `test_tunnel_strategy` 8/0 (739) | Skip in `test_tunsup` is root-only `real_tunvless_runs_a_desync_slot`. |
| Tunvless policy tests | `dsypolicyd2livematch` 429/0 gcc + 2× clang ASan/LSan 429/0 (0 leaks/flakes; 5× ASan+LSan clean reported for hardening); `dsypolicyrtmatch` 182/0; `dsypolicymemmatch` 649/0 (+ ASan 0 leaks); `dsypolicylivematch` 30/0; `dsypolicylearnmatch` 21/0; `dsypolicyd1match` 167/0; `d2policy_adaptermatch` 86/0; `dsypolicyiomatch` 368/0; `dsypolicyiofaultmatch` 377/0; `dsymemimportmatch` 301/0 | `f6ac34a` test-only portability fix affects import 301/0, io 368/0, learn 21/0, all passing. |
| Tunvless legacy/D2 smoke | `dsylearnmatch` 255, `dsycatmatch` 718, `dsymemmatch` 512, `d2_dialmatch` 458, `d2_enginematch` 561: all 0 failed | Existing regressions unchanged. |
| `tunnelmatch` | 1142 checks ok + 1 known Alpine-only failure (`no connector threads: SYN refused, no SYN-ACK sent`); new due-redial check ok | `t_due_redial_rearms_loop_watch` passes fixed stack, old stack fails (`due calls 1 phase 1 pending 0 fd 34 fm_wait 0`). |
| Real policy Auto e2e | 74 / 0 with rebuilt `fircd`+`tunvless` (unchanged on 940e01f) | argv/FD198/reserve/await; `/state` `policyState` active gen1; D1 row id0/engine/strategy fields; running clear 204 durableGen 1→3, cleared `.policy` 4851 B flags=1 baseline=71 entries=0 CRC `d7d9e4ef`; stopped 23 B tombstone CRC `c7bab722`; switch-back/legacy unchanged. |
| Delta verifier on 940e01f | Strict tunvless build clean (`out/tunvless`; backend unchanged); `dsypolicyrtmatch` 182/0; `dsypolicyd2livematch` 429/0; `dsypolicymemmatch` 649/0; `dsypolicy_rt.c` `-Werror -Wvla -Wframe-larger-than=2048` clean with 0 >2048 functions; clang ASan+LSan rt 182/d2live 429/mem 649 all no leaks; real policy Auto e2e 74/0 unchanged; musl-only/JSON-free | Final production HEAD `940e01f` = `f6ac34a` + one-file `dsypolicy_rt.c` arena-free deferral; no backend changes. |

### 4.4 CI run 50424642404 on 019a4da and pending final CI

| Item | Reported status |
| --- | --- |
| CI run `50424642404` on `019a4da` | **FAILURE: 10/11 jobs SUCCESS.**  All other jobs SUCCESS: Build/test/sanitize (host), Desync2 flow-only netns e2e, Desync2 PR-5 raw netns e2e, Unit tests big-endian mips (qemu-user), tunvless cross build/tests under qemu (aarch64, mipsel, mips), Differential/regression suites, API reference, Cross-build skeleton (mipsel). |
| Only failed job | `tunvless` job FAILED at unit-test compile due glibc `-Werror` warnings in `dsymemimportmatch.c` (`(void)truncate` `warn_unused_result` and `char p[256]` snprintf); ASan/e2e steps were skipped by the compile failure.  Fixed in `f6ac34a` (test-only); affected tests import 301/0, io 368/0, learn 21/0 pass. |
| New final CI run on `940e01f` + docs | **NOT YET RUN — PENDING** (not yet dispatched on final HEAD + docs).  No final CI green result is claimed. |

### 4.5 Audit status

| Audit | Status |
| --- | --- |
| T1+B1 independent audit follow-up on `f07ea63`/`019a4da` | **GO.**  All four prior blockers fixed: streaming `.policy` loader parity/memory/large reload; shutdown state condvar + main/stop-waiter ownership; memmatch LSan leak; clear CAP snapshot retry.  Scratch repros/differential 5167 checks ASan+UBSan+LSan clean.  Residual notes: no committed direct streaming-reader tests beyond runtime tests (non-blocking), signal-owned main parks on stop_waiter `_exit` safe, failed running clear emits `dsy reset` before durability documented, WP4 signal-owned shutdown D2 pool/arena note checked separately. |
| WP4/stack follow-up audit on `905aa58` | **GO.**  All blockers closed: stack due rearm sound across all `SEND_REDIAL` paths and new test catches old code; FIN deferral/applied/retry/na-post sound and tests exercise deferred `fin_want`; flake fix sound; signal-owned shutdown D2 pool arena assessed non-blocking and hardening applied.  Prior re-audit on `f07ea63` was NO-GO because of the stack due-redial blocker (fixed `699567a`) and non-blocking FIN/flake notes (addressed `905aa58`). |
| Delta re-audit on `940e01f` | **GO.**  Signal path arena valid until `_exit`; post-shutdown pool NULL/stats `-1` preserved; normal free once; init failures free; no leak/double-free; rt 182/0, d2live 429/0, mem 649/0.  Final production HEAD `940e01f` keeps `d2_pool_destroy`/`d2_pool_inited=0` under `d2_mu` when `live_blocks==0` and frees `d2_arena` only in `dsypolicy_rt_free`. |

## 5. Frontend prep evidence (T1 prep source report)

Reported for commit `62482a1` preparation (T1 prep notes; not rerun by this
docs update; frontend files unchanged by `f07ea63`..`940e01f`):

| Check | Reported result | Notes |
| --- | --- | --- |
| Frontend unit tests | 242 / 1032 | Vitest unit tests/checks reported for `desync.test.ts`, `tunnels-store.test.ts`, `tunnels-strategies.test.ts` and existing suites. |
| Typecheck / build / i18n | Clean (reported) | No typecheck/build/i18n errors reported for the prep changes. |
| Playwright | 74 / 144 / 200 | Reported Playwright totals/checks from T1 prep; includes D2 row rendering/no `id`, policy status from `/state` primary + `/desync` fallback, clear spinner/no-early-clear/204-then-empty, failed clear rows kept + verbatim error, `durabilityUnknown` warning, mock D2/policy/clear scenarios. |

## 6. PR-6 / R-10 requirement trace matrix

Statuses describe source coverage and reported evidence above; they do not
claim a final CI green result (new final CI on `940e01f` + docs is pending).

| ID / requirement area | Implemented behavior / asserted invariant | Test / evidence sources | Status / residual |
| --- | --- | --- | --- |
| R10-1 Policy IO / streaming load / import / corrupt / TOMBSTONE | Strict `.policy` two-pass streaming read/CRC/canonical encode/roundtrip; runtime uses `pol_io_read_stream_file` one item at a time (header/entry/intro/finish, transient per-item staging bounded by staging_cap, `POL_IO_READ_SINK`) with inline unknown-ID filtering; `pol_io_read_file` retained for codec tests/encoder; large-state save/reload (600 hosts × 46 TCP D1, reported 2,092,824 B live / 2,338,031 B file) succeeds; EWMA v3 rounding, 23-byte golden TOMBSTONE (`4453504c01000300000000000000000000000022b7bac7`, CRC body `0xc7bab722`), tombstone normalized to baseline 71, `.desync` read-only import strictness/corrupt fails without creating `.policy`, `.policy` priority over `.desync`, no overwrite on corrupt `.policy`, `.desync` bytes/mtime unchanged; `f6ac34a` test-only glibc fixes | `dsypolicyiomatch` 368/0, `dsypolicyiofaultmatch` 377/0, `dsymemimportmatch` 301/0, `dsypolicyrtmatch` 182/0, `test_policy_file` 10/0; verifier f6ac34a + delta 940e01f; integration e2e historical d8d4046 | Source present; verifier f6ac34a/delta 940e01f runs reported; integration e2e facts d8d4046 historical; T1+B1 audit GO on f07ea63/019a4da; not rerun by docs |
| R10-2 Saver faults / bounded thread / clear barrier / shutdown ownership | Single saver, 64 KiB stack cap (60 KiB attr), 16 KiB buffer, 1 MiB snapshot cap, temp+fsync+rename+fsync(dir), `POLICY_IO_FAILED` vs `POLICY_IO_DURABILITY_UNKNOWN`, initial failure aborts startup, periodic errors surface without crash, stale snapshot cancel/drop, final flush/join, nonblocking event loop; `f07ea63` shutdown state 0/1/2 + `shutdown_cv` concurrent caller wait, main signal/main teardown single-owner, no inner stop in `desync_tunnel_run_policy`; clear cap retry up to 3 tries with saver cancel + wait snapshots==0 (1 s each); `dsypolicymemmatch` leak fix | `dsypolicyiofaultmatch` 377/0, `dsypolicyiomatch` 368/0, `dsypolicyrtmatch` 182/0, `dsypolicymemmatch` 649/0 (+ASan 0 leaks), `test_tunsup`/`test_tunrun` clear tests; verifier f6ac34a + delta 940e01f | Source present; verifier f6ac34a/delta 940e01f reported; T1+B1 GO, WP4/stack follow-up 905aa58 GO, delta 940e01f GO; R-10 sanitizer/stress gates for full production default remain PR-7/CI |
| R10-3 D1 equivalence / combined oracle | WP1 formulas bitwise-equivalent, D1 adapter skip/play/alert/local/plain/fallback/slot0/no-op mappings, legacy tests unchanged, PR-0 oracle byte-identical in scratch combined run | `dsypolicyd1match` 167/0, `dsypolicyrefmatch` 2736 (source report), `dsyadapter_d1match` 95 (source report), `dsypolicylivematch` 30/0, `dsymemmatch` 512, `dsycatmatch` 718, `dsylearnmatch` 255 (verifier f6ac34a smoke 0 failed), combined oracle on d8d4046 (pre-f07ea63) | Source present; combined oracle historical on d8d4046, T1+B1 audit scratch differential clean; PR-0 files separate branch injected unchanged; not rerun on f6ac34a |
| R10-4 Lease / generation / stale / clear / epoch / fallback | Policy stream leases idempotent, stale gen cancels without stats/writes, clear wipes entries/stats/intro/unavailability/learner queue while keeping token/active counts and increments gen, cap-pressure clear retries after saver cancel/wait snapshots==0 (up to 3 tries) before `ok:true`, epoch token bump/drop/save, fallback up resets fb_silent/down resets backoff without in-flight cancel, repeated clear increments gen | `dsypolicymemmatch` 649/0 (+ASan 0 leaks), `dsypolicylivematch` 30/0, `dsypolicyrtmatch` 182/0, `dsypolicylearnmatch` 21/0, `dsypolicyd2livematch` 429/0 stale/raw-lease cases, `test_tunsup`/`test_tunrun` clear tests; verifier e2e f6ac34a clear 204/CRC + delta 940e01f | Source present; verifier f6ac34a/delta 940e01f reported; T1+B1 GO; running clear failure reset ordering remains documented behavior note |
| R10-5 Learner provider / queue / bucket / backoff | Same 2 workers/128 KiB stacks, queue 16, dedupe, token bucket 8000/1000/4 per ms, 30 min->8 h backoff, trial 5 s, hello 4096, D1 probe skip/win/loss/plain loss, epoch/clear/fallback-down, in-flight probe completion, legacy `dsylearn_start` unchanged | `dsypolicylearnmatch` 21/0, `dsylearnmatch` 255, `dsyadapter_d1match` 95 (source report), `dsypolicyrtmatch` 182/0 | Source present; PR-7 lazy worker start, probe-only fairness, D2 probe adapter and IPv6 probe targets **not implemented** (PR-7) |
| R10-6 WP4 D2 live ownership / retry / raw lease / stale / FIN / post bytes | CAN_PLAY for local D2, CAN_PROBE clear; flow-only local OK, raw caps check/unselectable; 1 MiB separate pool + shared 512 KiB/8/8 raw ledger; APPLIED wait reply, NA try-next/passthrough, LOCAL_ERROR_CLEAN no stats/cooldown/stop/passthrough, transport retry only new conn replayable ClientHello, post bytes held/no replay, mutated fd closed, raw lease handoff before close and release after TCP fd close once, stale/clear/idempotent cleanup, D1/manual/legacy untouched; `f07ea63` wall-clock cooldown/direct `SEND_REDIAL`; `905aa58` non-PH_D2 `dsy_finish` FIN deferral behind held post bytes, due flushes post then FIN in PH_PASS/PLAYED/RELAY/SEAL, closes D1 continuation post-byte half-close defect; injected close tracking `fd_closed_via_tio`; `fin-applied`/`fin-retry`/`fin-na-post` | `dsypolicyd2livematch` 429/0 gcc + 2× clang ASan/LSan 429/0 0 leaks/flakes (verifier f6ac34a; old dsydial at 019a4da failed 7 finNP checks 422/7), `dsypolicyrtmatch` 182/0, `d2policy_adaptermatch` 86/0, `dsypolicymemmatch` 649/0; old stack failed due-redial regression, fixed 699567a passes | Source present; verifier f6ac34a + delta 940e01f reported; in-process loopback only; T1+B1 GO, WP4/stack follow-up on 905aa58 GO, delta re-audit on 940e01f GO; production passes `p0_live_intro=0` (no D2 probe until PR-7) |
| R10-7 API / rows / clear / deferred / timeout / concurrent | `policy`/`policy_op` exact events, bounded escaping/UTF-8 truncation, X-04 D1/D2 exact rows and strict parser/dedupe identity, `/state`+`/desync` optional policy fields, deferred read-only-clear 204 only on ok, 500/503 JSON shape/mapping, timeout/child exit conservative 503 durabilityUnknown=true, concurrent busy 503 false, stale seq ignored, client disconnect cancel, stopped tombstone sync 204/500/503, legacy switch-off clear unchanged, manual 409 no files | `dsypolicyctlmatch` 26, `ctlnodesseqmatch` 7 (source reports), `test_tunproto` 59/0 (662), `test_tunsup` 209/2883 asserts 208 pass/1 skip/0, `test_tunrun` 205/0 (1514), `test_tunnels_api` 107/0 (1151), `test_tconfig` 126/0, `test_policy_file` 10/0; verifier e2e 74/0 f6ac34a + historical d8d4046 | Source present; backend verifier f6ac34a reported; clear failure emits `dsy reset` before policy_op result (behavior note); stopped tombstone fsync synchronous in HTTP loop (limitation) |
| R10-8 Removal cleanup / mode switch / manual preservation | `.policy` kept for configured ids in any mode; removed id `.policy` + stale tmp swept only after child gone/reaped via `sweep_live`/`keep_live_policy`/`firc_tunsup_has_child`; mode switch/disable/manual preserves both files; manual clear 409 no files/commands | `test_tunsubs` 44/0 (486), `test_tunrun` 205/0 (incl. `removed_policy_child_keeps_policy_until_reaped`), `test_tunsup` overlap promotion policy state, historical d8d4046 removal/mode-switch e2e + sweep-race repro; verifier f6ac34a stopped tombstone/switch-back/legacy | Source present; backend verifier f6ac34a reported; 0722762 fix covered |
| R10-9 Legacy default / manual pinned unchanged | Switch off: legacy Auto argv/clear/unlink `.desync` unchanged; no `.policy`/policy fields; manual D1 pinned and manual D2 unchanged; legacy unit/script regressions | `test_tunsup` legacy tests, `test_tunrun`, `dsymemmatch` 512, `dsycatmatch` 718, `dsylearnmatch` 255, `d2_dialmatch` 458, `d2_enginematch` 561 (verifier f6ac34a smoke 0 failed); scripts boot 141/pin 143/dial 229/fallback 330/manual D2 netns flow 78 (reported context); verifier e2e legacy unchanged | Source/report present; not rerun by docs; no CI green claim |
| R10-10 UI / frontend prep | D2 rows normalized no `id`, row identity mixed D1/D2, `/state` primary + `/desync` fallback policy status, error verbatim, no early clear before 204, clear failure keeps rows + durabilityUnknown warning, mock/E2E/unit scenarios, one ru locale key | Frontend unit report 242/1032, typecheck/build/i18n clean, Playwright 74/144/200 (T1 prep source report), commit `62482a1` tests/mocks | Source present; reported counts; not rerun by docs; frontend unchanged by f07ea63..940e01f |
| R10-11 Policy Auto B-4 launch / last-good / overlap / clear / handshake | Same B-4 ledger/gate/temp/FD 198/dup2/overlap/stop-first/last-good rollback; policy last-good marker empty strategy; bad_config pre-TUN; initial save before ready; promoted policy state preserved; main/waiter shutdown single ownership; clear cap retry before durable ack | `test_tunsup` policy auto tests (8 incl. overlap promotion), `test_tunrun`, verifier f6ac34a real policy Auto e2e 74/0 (argv/FD198/reserve/await, `/state` policyState active gen1, clear 204 durableGen 1→3 cleared `.policy` 4851 B flags=1 baseline=71 entries=0 CRC `d7d9e4ef`, stopped 23 B tombstone CRC `c7bab722`), `dsypolicyrtmatch` 182/0 | Source present; verifier f6ac34a + delta 940e01f reported; historical d8d4046 e2e retained; T1+B1 GO; WP4/stack follow-up 905aa58 GO; delta 940e01f GO |
| R10-12 Build / JSON-free / portability / CI | Strict tunvless build 0 warnings on f6ac34a (compat shim scratch only), prod hashes identical 905aa58; delta `940e01f` strict build clean (`out/tunvless`), `dsypolicy_rt.c` `-Werror -Wvla -Wframe-larger-than=2048` 0 >2048 functions; `-Werror -Wvla` clean; frame check only pre-existing >2048 frames, policy io/rt 0; ldd/readelf musl-only, nm 0 cJSON/yaml; `f6ac34a` test-only glibc portability; earlier strict changed-file compile clean | Verifier f6ac34a + delta 940e01f build/checks; `f6ac34a` test fixes import/io/learn; WP4/T1/B1 reports; PR-4/5 unit regressions; Makefile source split | CI run 50424642404 on 019a4da FAILURE 10/11 (only tunvless job compile failure from glibc warnings, fixed f6ac34a; all other jobs SUCCESS); **new final CI run on 940e01f+docs NOT YET RUN — PENDING (not yet dispatched)**; qemu cross list still not updated for new PR-6 suites at 940e01f; big-endian MIPS runtime raw/full e2e and device perf unverified locally; no CI green claim |
| R10-13 Stack due-redial re-arm / test hardening | `stack.c conn_redial` after successful `conn_submit` sets `c->no_due = 0` and `c->fm_wait = g_dl->ops->due ? 2 : 0` so direct `SEND_REDIAL` from due/send/read re-arms loop due watch and next due call runs (trial/retry/fallback/raw/D2 steps do not stall); committed `t_due_redial_rearms_loop_watch`; `905aa58` injected-close tracking `fd_closed_via_tio` avoids ASan fd reuse flake | `tunnelmatch` 1142 checks ok + known Alpine-only failure (new due-redial check ok; old stack fails `due calls 1 phase 1 pending 0 fd 34 fm_wait 0`); `dsypolicyd2livematch` 429/0 gcc + 2× clang ASan/LSan 429/0 0 leaks/flakes; old dsydial at 019a4da + new test 422/7 -> 429/0 | Source present; verifier f6ac34a + delta 940e01f reported; WP4/stack follow-up GO on 905aa58; delta re-audit GO on 940e01f |
| R10-14 D2 pool arena teardown deferral (`940e01f`) | One-file `dsypolicy_rt.c` change: shutdown under `d2_mu` calls `d2_pool_destroy` and `d2_pool_inited=0` only when `live_blocks == 0`, removes `free(rt->d2_arena)`/NULL from shutdown; arena freed only in `dsypolicy_rt_free` (skipped on signal-owned `_exit` path, normal teardown frees once after `stack_run` joins; init failures free; post-shutdown pool stats -1 preserved) | Delta verifier 940e01f: strict tunvless build clean (`out/tunvless`; backend unchanged), rt 182/0, d2live 429/0, mem 649/0, `dsypolicy_rt.c` `-Werror -Wvla -Wframe-larger-than=2048` clean 0 >2048 funcs, clang ASan+LSan rt 182/d2live 429/mem 649 no leaks, e2e 74/0 unchanged, musl-only/JSON-free | Source present; delta re-audit GO on 940e01f; production HEAD final |

## 7. Not run / unverified / pending (explicit non-claims)

| Item | Status / reason |
| --- | --- |
| Physical NC-1812 ARM64 and MIPS router measurements (RSS/HWM/CPU, peak `.policy` decode, steady memory) | **Not run/unverified locally**; PR-7 device/benchmark gate (M5/M9/M10); no measurement is claimed. |
| D2 active probe adapter, mandatory P1 probe-only (incl. no-fallback), lazy learner worker start, IPv6 probe targets | **Not implemented**; PR-7 scope.  PR-6 D2 candidates have CAN_PROBE clear and production passes `p0_live_intro=0`; no D2 probing fairness result is claimed. |
| Audit status (GO, no pending follow-up) | T1+B1 independent audit follow-up on `f07ea63`/`019a4da` **GO**; WP4/stack follow-up audit on `905aa58` **GO** (stack due rearm sound across all `SEND_REDIAL` paths and new test catches old code; FIN deferral/applied/retry/na-post sound and tests exercise deferred `fin_want`; flake fix sound; signal-owned shutdown D2 pool arena assessed non-blocking and hardening applied); delta re-audit on `940e01f` **GO** (signal path arena valid until `_exit`, post-shutdown pool NULL/stats -1 preserved, normal free once, init failures free, no leak/double-free).  Residual notes remain non-blocking: no committed direct streaming-reader tests beyond runtime tests, signal-owned main parks on stop_waiter `_exit` safe, failed running clear emits `dsy reset` before durability documented. |
| New final CI run on `940e01f` + docs | **NOT YET RUN — PENDING (not yet dispatched on final HEAD + docs).**  CI run `50424642404` on `019a4da` was FAILURE 10/11: only `tunvless` job failed at unit-test compile due glibc `-Werror` warnings in `dsymemimportmatch.c` (ASan/e2e steps skipped), fixed in test-only `f6ac34a`; all other jobs SUCCESS.  No CI green claim; new PR-6 tunvless suites remain outside `tunvless_cross` qemu list at `940e01f`. |
| Full live D2-selected policy Auto netns e2e through real tunnel devices | **Not run/claimed.**  Verifier real policy Auto e2e 74/0 on `f6ac34a` (unchanged on `940e01f` delta) rebuilt `fircd`+`tunvless` covers argv/FD198/reserve/await, `/state` policyState active gen1, D1 row id0/engine/strategy fields, running clear 204 durableGen 1→3/CRC, stopped tombstone, switch-back/legacy unchanged; WP4 D2 live execution is covered by in-process real-loopback `dsypolicyd2livematch` (with fake raw ops for raw-lease), not a live netns D2-selected Auto run. |
| Backend B1 ASan/TSan in VM | **Not run**: sanitizers unavailable in the Alpine VM; musl caveats include pre-existing `proxy.c` warnings.  Tunvless clang ASan/LSan 429/0 2× (0 leaks/flakes) and memmatch ASan 0 leaks were reported by verifier on `f6ac34a`; delta `940e01f` clang ASan+LSan rt 182/d2live 429/mem 649 all no leaks. |
| Independent audit residual notes | T1+B1 GO records non-blocking residual notes: no committed direct streaming-reader tests beyond runtime tests; signal-owned main parks on stop_waiter `_exit` safe; failed running clear emits `dsy reset` before durability documented; WP4 signal-owned shutdown D2 pool/arena note was assessed non-blocking and hardening was applied (`940e01f`).  These remain notes, not additional fixes claimed here. |
| Big-endian MIPS runtime raw/full e2e and QEMU-system/device performance | **Not verified locally**; qemu-user cross is unit/portability only, not a runtime/performance claim. |
| Swagger route checker rerun by docs update | **Not run** (PyYAML unavailable in docs environment); B1-reported 65 routes is recorded as a source report; README/swagger unchanged by `f07ea63`..`940e01f`. |
| Production default Auto switch to policy | **Not enabled** by design; requires PR-7 probe-only + R-10/device gates and a separate default-switch commit. |
| `.desync` import atime exactness / old-kernel raw / SO_MARK/bind e2e / mixed-profile live netns | Existing PR-5/design boundaries remain; strict import verifies bytes/mtime read-only (atime may change on normal mounts); raw/device paths remain PR-5/PR-7 scope. |
| Stage-1/stage-2 docs commits (`11ba8b3` and this refresh) cherry-pick into integration | **Not done at doc time**; `019a4da` is the prior cherry-pick of `4e06ac0` on `940e01f`'s ancestry; integration docs cherry-pick remains for later. |
