# Desync2 PR-4: provenance and licensing record

This record covers the new and modified PR-4 code, headers, tests, fixtures,
scripts, harness files, build files, workflow, and docs on branch
`desync2/pr-4-engine` at final PR-4 HEAD
`b264e0a93d7eb0dcec128d360501330a8be65ec8` (code/fix baseline through
`b264e0a`, plus this docs-only commit on top; at the time of this docs update,
Pre-CI Gate rerun and CI results are not yet available; relative to base
`b8875df`, with the three PR-4 docs first added at `9f1ae8e`). Completed
history: PR-4 integration/behavior through `64ddf65`; docs/audit/CI cleanup
`a1d1d92`/`3da2b85`; docs sync `33c99d2`; test clang-tidy cleanup `717df4c`;
backend pre-CI fixes `c7d7d85`; relay backpressure wakeup and tunvless
production warning cleanup `b264e0a`. Cleanup `3da2b85` refreshes comments,
the CI gate else-notice, and the harness README, and keeps the existing `e2e`
target untouched (it removes the flow-harness line from `e2e` so the existing
D1 `sudo make e2e` job stays separate; dedicated `desync2-e2e` and
`desync2_netns` CI remain additive). All follow-up commits after `64ddf65`
touch existing files only and add no new files. FIRC is licensed under GPLv3.
Nothing in PR-4 changes that license or introduces a new production runtime
dependency.

The intervening commit `1363cfa` (`fix(tunnels): reject missing derived-id
source text`) is an unrelated `src/backend-c/src/tunnels/tconfig.c` validation
fix in the branch history; it adds no third-party content and is not part of
the Desync2 PR-4 modules recorded here. The PR-5 raw preparation branch
`desync2/pr-5-raw-prep` (commit `929f31f0`, S7 audit fixes) is a separate
branch and is **not** included in PR-4; PR-4 remains flow-only.

## Original independent implementation

All PR-4 source, header, test, tool, harness, and fixture files were written
independently for FIRC. The complete PR-4 file set (new plus modified) from
`git diff --name-status b8875df..64ddf65`, grouped by area (all files touched
by later cleanup/fix commits `3da2b85`, `717df4c`, `c7d7d85`, and `b264e0a`
are already in this set; no new files were added after `64ddf65` except the
docs):

### Docs (new)

- `docs/desync2/PR-4-CONTRACT.md`
- `docs/desync2/PR-4-PROVENANCE.md`
- `docs/desync2/PR-4-TEST-MATRIX.md`

### Backend/catalog/requirements, PR-1 split, B-4 core and S6 wiring

New backend files:

- `src/backend-c/include/firc/strategy_requirements.h`
- `src/backend-c/include/firc/tunadmit.h`
- `src/backend-c/include/firc/tunsnap.h`
- `src/backend-c/src/strategy/requirements.c`
- `src/backend-c/src/strategy/strategy_error.c`
- `src/backend-c/src/strategy/d1_provider.c`
- `src/backend-c/src/strategy/snapshot_encode.c`
- `src/backend-c/src/tunnels/tunadmit.c`
- `src/backend-c/src/tunnels/tunsnap.c`
- `src/backend-c/tools/gen_snapshot_fixture.c`
- `src/backend-c/tests/unit/test_strategy_requirements.c`
- `src/backend-c/tests/unit/test_tunadmit.c`
- `src/backend-c/tests/unit/test_tunsnap.c`

Modified backend build/core files:

- `src/backend-c/Makefile` (split `STRATEGY_CORE_SRCS`/`STRATEGY_SRCS`, add
  `tunadmit.c`/`tunsnap.c` to `TUNNELS_SRCS`, add `fixtures` target and
  `gen_snapshot_fixture` host tool)
- `src/backend-c/src/strategy/catalog.c` (built-in descriptor accessors moved
  out so the JSON-free provider can link without catalog/cJSON)
- `src/backend-c/src/strategy/json_strict.c` (error helpers moved to
  `strategy_error.c`)
- `src/backend-c/src/strategy/snapshot.c` (encode implementation split to
  `snapshot_encode.c`; decode remains JSON-free)
- `src/backend-c/include/firc/strategy_snapshot_host.h` and
  `src/backend-c/src/strategies/snapshot_host.c` (retain exact serialized
  snapshot bytes and expose them for content-keyed handle acquisition/export
  without re-encoding)

S6 supervisor integration modified backend files (from `94a7c8e`, with
`64ddf65` tunadmit diagnostic/doc fixes):

- `src/backend-c/include/firc/strategy_compat.h`
- `src/backend-c/src/strategies/compat.c`
- `src/backend-c/include/firc/tunnel_strategy.h`
- `src/backend-c/src/strategies/tunnel_strategy.c`
- `src/backend-c/include/firc/tunproto.h`
- `src/backend-c/src/tunnels/tunproto.c`
- `src/backend-c/include/firc/tunrun.h`
- `src/backend-c/src/tunnels/tunrun.c`
- `src/backend-c/include/firc/tunsup.h`
- `src/backend-c/src/tunnels/tunsup.c`
- `src/backend-c/src/main/main.c` (pass `strategy_host` to `tunrun`)

Modified backend tests/helpers:

- `src/backend-c/tests/unit/fixtures/fake_tunvless.sh` (D2 fake-child modes,
  FD 198 read, `d2_prepared`/`d2start`/bad_config handshake, start checks)
- `src/backend-c/tests/unit/test_strategy_compat.c`
- `src/backend-c/tests/unit/test_tunnel_strategy.c`
- `src/backend-c/tests/unit/test_strategies_api.c`
- `src/backend-c/tests/unit/test_tunnels_api.c`
- `src/backend-c/tests/unit/test_tunproto.c`
- `src/backend-c/tests/unit/test_tunrun.c`
- `src/backend-c/tests/unit/test_tunadmit.c` (64ddf65 identifier/grant
  assertions)
- `src/backend-c/tests/unit/test_tunsnap.c` (static-compat expectation
  updated for flow-only D2)
- `src/backend-c/tests/unit/test_tunsup.c` (16 D2/B4 integration tests)

### Tunvless Desync2 core, bootstrap, manual boot/CLI and dialer

New tunvless source/headers:

- `src/tunvless/src/desync2/d2.h`
- `src/tunvless/src/desync2/d2io.c` / `d2io.h`
- `src/tunvless/src/desync2/d2registry.c` / `d2registry.h`
- `src/tunvless/src/desync2/d2pool.c` / `d2pool.h`
- `src/tunvless/src/desync2/d2flight.c` / `d2flight.h`
- `src/tunvless/src/desync2/d2engine.c` / `d2engine.h`
- `src/tunvless/src/desync2/d2boot.c` / `d2boot.h`
- `src/tunvless/src/desync2/d2dial.c` / `d2dial.h`

Modified tunvless build/CLI/control files:

- `src/tunvless/Makefile` (JSON-free PR-1 subset, generated D1 descriptor
  provider, D2 boot/core/d2boot/d2dial production sources, unit test targets
  including `d2_bootmatch`/`d2_dialmatch`, additive `desync2-boot-test` and
  `desync2-e2e` targets; existing `e2e` target left untouched by cleanup
  `3da2b85`; no cJSON/libyaml/compiler in `tunvless`)
- `src/tunvless/src/control.c` / `control.h` (exempt-FD close
  `ctl_close_inherited_fds_except`, `d2_prepared`/`bad_config` JSON emitters;
  bounded append for existing `check`/`svc` event formatting)
- `src/tunvless/src/main.c` (manual D2 `--desync2-id`,
  `--desync2-snapshot-fd`, `--desync2-reserve`, `--desync2-await-start`,
  JSON-free boot, FD 198 exemption/ownership, `d2_prepared`/`d2start`
  handshake, teardown ownership lock, no D1 fallback/`.desync`; D1 paths
  unchanged)

### Tunvless tests, scripts, fixtures, and netns harness

New unit tests and shared test header:

- `src/tunvless/tests/d2_registrymatch.c`
- `src/tunvless/tests/d2poolmatch.c`
- `src/tunvless/tests/d2_flightmatch.c`
- `src/tunvless/tests/d2_enginematch.c`
- `src/tunvless/tests/d2_bootmatch.c`
- `src/tunvless/tests/d2_dialmatch.c`
- `src/tunvless/tests/d2_testir.h` (in-test compact PR-1 IR builder; no JSON
  or compiler)

New boot/CLI shell test and e2e harness:

- `src/tunvless/tests/desync2-boot.sh` (no TUN/root; CLI validation,
  bad_config kinds/exit 2/no ready/no prepared, raw-strategy refusal,
  prepared/d2start handshake failures, snapshot FD closure where `/proc` is
  available, blank-line skipping)
- `src/tunvless/tests/desync2/README.md` (refreshed at `3da2b85` to state the
  harness adds only new files under `tests/desync2`, Makefile/CI hooks are
  additive, `selftest` needs no binary/root, and full `flow`/`ipv6`/`d1` are
  intended for the integrated S5 binary and run by `desync2_netns` CI /
  `make desync2-e2e`; no outdated binary/IPv6 limitation text)
- `src/tunvless/tests/desync2/run-netns.sh` (selftest/flow/ipv6/d1/all;
  fixture manifest SHA checks, topology, cases, artifacts, exit 77 skip)
- `src/tunvless/tests/desync2/d2netlib.py` (deterministic TLS/HTTP builders,
  independent frozen-semantics parser/tlsrec calculator, selftest)
- `src/tunvless/tests/desync2/client.py`
- `src/tunvless/tests/desync2/peer.py`
- `src/tunvless/tests/desync2/verify.py`
- `src/tunvless/tests/desync2/fixtures/README.md`
- `src/tunvless/tests/desync2/fixtures/d2_tlsrec.json`
- `src/tunvless/tests/desync2/fixtures/d2_tlsrec.snap`
- `src/tunvless/tests/desync2/fixtures/manifest.txt`

Main snapshot fixtures (used by JSON-free tunvless tests):

- `src/tunvless/tests/fixtures/README.md`
- `src/tunvless/tests/fixtures/manifest.txt`
- `src/tunvless/tests/fixtures/d2_flow.snap`
- `src/tunvless/tests/fixtures/d2_raw.snap`
- `src/tunvless/tests/fixtures/d2_set512.snap`

CI workflow (modified):

- `.github/workflows/check-c.yml` (adds the separate `desync2_netns` job
  gated on `tests/desync2/run-netns.sh` + `--desync2-id` in `main.c`,
  installs tools, builds `tunvless` with `-Werror`, runs harness `selftest`
  and `flow` under sudo, treats exit 77 as CI failure, uploads
  `desync2-netns-flow` artifacts; the gate else-notice updated at `3da2b85`
  to say the manual Desync2 CLI is not present in this revision; adds
  `d2_registrymatch d2poolmatch d2_flightmatch d2_enginematch d2_dialmatch`
  to the `tunvless_cross` qemu test list; existing D1 e2e job unchanged).

No existing Desync1 executor/profile files were modified by the PR-4 core
commits `d58a94e`, `04eed35`, `268f6f8`, or `94592cd` (`src/tunvless/src/desync/*`,
`src/tunvless/src/tunnel/*`, `main.c`, `control.[ch]` are unchanged by those
commits relative to `d58a94e^`). The S5/S6 commits `a8410f9` through `64ddf65`
add the manual D2 path/events to `main.c`/`control.[ch]` and statically enable
flow-only D2 in `compat.c`/`tunnel_strategy.c`; cleanup `3da2b85` only
refreshes comments/CI gate wording/harness README and keeps existing `e2e`
separate for D1, and the later `717df4c`/`c7d7d85`/`b264e0a` commits only
adjust existing test/backend/tunvless source (analyzer cleanups, relay
backpressure wakeup, client timeout handling) without new files. D1 behavior
and D1 test scripts (including `src/tunvless/tests/desync-pin.sh`, unchanged
and still run by the untouched `make e2e`) are not changed.
`d2_manual_launch_argv_fd_handshake_and_ledger` and
`d2_d1_auto_and_pinned_do_not_use_b4_resources` cover the D1/D2 boundary.

The Desync2 external format, IR, requirements rule, flow-plan semantics, and
limits follow the FIRC design/audit documents (`DESYNC2_ARCHITECTURE_PLAN.md`,
`DESYNC2_ENGINE_DESIGN.md`, `DESYNC2_POLICY_DESIGN.md`,
`DESYNC2_UI_API_DESIGN.md`, `PR-4-5_IMPLEMENTATION_PLAN.md`). Semantic
operation names (`split`, `tlsrec`, `fake`, `multisplit`, `multidisorder`) and
structural limits were informed by the plan's discussion of `hoaxisr/awgm-box`
(commit `86824717d8a4db30945dc420f73e50e6618dc9fa`, GPLv3 with an additional
naming condition), consistent with `PR-1-PROVENANCE.md`; no source code,
comments, presets, blobs, assets, test vectors, or other files were copied from
awgm-box, sing-box, Flowseal, Zapret, or any other external project. No
upstream project name is used as FIRC branding. The netns harness Python files
are original FIRC test tooling using only the Python standard library (optional
`python3-cryptography` for real QUIC Initial generation per the harness
README); they import no production `tunvless` code and vendor no third-party
code.

## Dependencies and link boundaries

- **No new production runtime or build dependencies.** PR-4 uses existing FIRC
  code (`crypto/sha256.c`, `util/err.c`, `util/utf8.c`, PR-1 snapshot/IR/
  limits/metadata/strategy-error/D1-provider objects, existing greatest.h/
  unit.h test harnesses, existing libc/pthread APIs in backend-c and
  tunvless). `tunadmit.c` uses the existing POSIX `pthread_mutex_t` (no new
  library); `d2dial.c` uses the existing pthread mutex and libc sockets;
  `d2boot.c` uses libc malloc/read/close; `tunsnap.c` uses libc
  `memfd_create` via `syscall`/`fcntl`/`mkstemp`/`open`/`write`/`unlink` on
  Linux with existing POSIX headers and portable fallbacks. The boot/CLI
  script and netns harness add only shell/Python test tooling (Python 3
  standard library; harness tools `iproute2`/`iptables`/`openssl` already
  installed in CI, with `python3-cryptography` optional/existing in the
  tunvless CI job).
- **Existing tunvless dependencies unchanged:** wolfSSL, zlib, brotli, zstd,
  and ngtcp2 remain the existing tunvless build dependencies as before PR-4;
  PR-4 adds no include or library to them.
- **No cJSON/libyaml/compiler in production `tunvless`:** the Makefile links
  only `DESYNC2_BOOT_SRC`, `DESYNC2_CORE_SRC`, `DESYNC2_D2BOOT_SRC`,
  `DESYNC2_DIAL_SRC`, `PR1_JSONFREE_SRC`, and the generated `d1_descriptors.c`
  into `tunvless`. `cJSON`, libyaml, `d2.c`, `catalog.c`, `json_strict.c`,
  and `snapshot_encode.c` remain confined to `fircd` and backend-c host tools
  (including `gen_snapshot_fixture`). `d2_*match` tests link the same
  JSON-free subset (`d2_bootmatch` also links `src/control.c` and
  `src/lib/ckcode.c`) and read committed `.snap` files as binary data; no
  cJSON/yaml/compiler object is linked into `tunvless` or its D2 unit tests.
  An explicit `nm`/CI symbol gate is still pending (S9/N10).
- The `gen_snapshot_fixture` tool is a backend-c host generator only; it is
  never linked into `tunvless` or its tests. `d2boot.c`/`d2dial.c` contain no
  JSON parser and do not link cJSON or libyaml.

## Source-derived Desync1 descriptor generation

`tools/gen_d1_descriptors.c` (PR-1) runs at build time in both backend-c and
the `tunvless` Makefile and reads the real existing FIRC sources
`src/tunvless/src/desync/dsygolden.c`, `dsyqgold.c`, `dsyblob.c`,
`dsyhello.c`. It emits only protocol, legacy slot, and a 32-byte SHA-256
digest into a build-directory table; it does not copy D1 profile text, stages,
blobs, or operation tables into `fircd` or `tunvless`. The PR-4 file
`src/backend-c/src/strategy/d1_provider.c` is the JSON-free accessor over that
generated table, allowing snapshot decode and `tunvless` to link without
`catalog.c`, cJSON, or the compiler. `gen_snapshot_fixture.c` also adds the 71
built-in D1 descriptors through the same provider; fixtures contain descriptor
identity metadata only, not D1 profile content.

## Snapshot fixture provenance and determinism

### Main tunvless fixtures (`src/tunvless/tests/fixtures/`)

The three checked-in `.snap` fixtures are verbatim PR-1 `FIRCSN01` snapshot
bytes generated once from this repository's full PR-1 catalog/D2 compiler by:

```sh
make -C src/backend-c fixtures
```

(`src/backend-c/tools/gen_snapshot_fixture.c`, writing the fixtures and
`manifest.txt` into `src/tunvless/tests/fixtures`).

Generator provenance and determinism:

- Fixture inputs are fixed in the generator source: `FLOW_DOC` (one flow-only
  D2 strategy, `split` with positions `1,midsld`), `RAW_DOC` (one
  raw-requirement D2 strategy, `fake` with blob `hex:1603010001`), and 32
  deterministic `fake` documents for `d2_set512.snap` (asset bytes formula
  `x = i*131 + idx*73 + 0x5a + (i>>8)` per 15,413-byte asset; tuned for LP64
  PR-1 accounting). Each fixture also includes the 71 built-in D1 descriptors.
- The generator uses the full PR-1 `firc_strategy_catalog_add_d2_json()` +
  `firc_strategy_snapshot_encode()` path and emits exact encoded bytes plus
  `manifest.txt` lines (SHA-256, file name, bytes, entries, D2 document count,
  first D2 ID for `d2_set512.snap`). There are no timestamps, random bytes, or
  host-dependent ordering choices; output is deterministic for a fixed PR-1
  wire/descriptor implementation and LP64 host struct sizing.
- `d2_set512.snap` is the S1 boundary regression fixture: generator asserts
  catalogue count `103`, D2 count `32`, `firc_strategy_catalog_d2_resident_bytes()
  == 524288` (`512 KiB`), and estimate `resident_bytes > 512 KiB`; the README
  records full decoded snapshot resident `551,280` bytes for LP64. On ILP32 the
  same bytes remain valid within the set limit (accounting structs are smaller)
  but are not exactly at the 512 KiB boundary; the generator requires LP64
  host struct sizes for the boundary tune. Regenerate and re-commit all fixture
  files and `manifest.txt` only after an intentional PR-1 wire/descriptor/D1
  change; do not hand-edit the manifest.

Recorded values (README and `manifest.txt`; fixtures unchanged at PR-4 HEAD
`b264e0a`):

| File | Bytes | Entries | D2 docs | SHA-256 | D2 ID(s) |
| --- | --- | --- | --- | --- | --- |
| `d2_flow.snap` | 13,403 | 72 | 1 | `7c87b89b7fc1e1b414226696d96ebf084ae1754fe9c74d8af28702aca44930a4` | `d2:576731815bd93a9821df09fdc2fe73c71bbe824e2cde85ef33ffba5d960039bd` |
| `d2_raw.snap` | 13,467 | 72 | 1 | `75f3b35efac886b2031a6ae9b92c0a38f7c28605ec836042272856f3a982275f` | `d2:bf5c94cbc78edabeda3780588f7ca0eae63220cb7b8723c7365833bb078a8a87` |
| `d2_set512.snap` | 519,578 | 103 | 32 | `3a2454c4267f334fb3c60316a4d06b0b9c4d2d57a4ca8029d2adfabef45f768a` | first `d2:0777228f3348d62b138e240799924337b7841c4077efc97df8717266daca4ca6`; last `d2:fc336dcad195f11656c1cf8c5e9685938b2c3f6fd73943c6e9d7e9be3dd95375` |

`d2_registrymatch.c` verifies each fixture's manifest SHA-256 entry,
entry/D2 counts, limit accounting, and the `d2_set512` full-resident > 512 KiB
regression; `d2_flightmatch.c`/`d2_enginematch.c` load the fixtures as raw
binary snapshot files. No fixture content is compiled from JSON text into
`tunvless`.

### Harness fixture (`src/tunvless/tests/desync2/fixtures/`)

`d2_tlsrec.snap` is a verbatim PR-1 `FIRCSN01` snapshot consumed only by the
netns flow harness (`run-netns.sh`, via inherited FD 198) and never read by
production `tunvless` (which does not parse JSON or link the compiler). Per
`tests/desync2/fixtures/README.md`:

- The snapshot was generated from the checked-in `d2_tlsrec.json` (one
  flow-only `tlsrec` D2 strategy, port `443`, payload `tls_client_hello`,
  positions `sni+1,midsld`, plus all 71 built-in D1 descriptors) using the same
  PR-1 catalog/D2 compiler/snapshot encoder path as the main fixtures
  (`firc_strategy_catalog_new()` →
  `firc_strategy_catalog_add_builtin_d1()` →
  `firc_strategy_catalog_add_d2_json()` with the exact JSON document →
  `firc_strategy_snapshot_encode()` byte-for-byte).
- The scratch generator was compiled from the same sources as the backend
  `build/host/gen/gen_snapshot_fixture` target and was **not committed** (no
  production/backend C was modified to add it, and there is no committed
  `make fixtures` rule or generator for this extra fixture). The README
  records that the committed snapshot was re-verified with
  `d2_registry_load_bytes()` / `d2_registry_validate_manual_id()`: 72 entries,
  1 D2 document, requirements `FLOW_STREAM` (`0x1`, flow-only), profile
  payload `tls_client_hello`, port `443`, one `tlsrec` stage with positions
  `sni+1,midsld`. Do not overclaim an automated generation target for this
  fixture; the committed automated check is its `manifest.txt` SHA-256
  verification by the harness selftest/`run-netns.sh`
  (`run_selftest()` checks both fixture manifests; `run-netns.sh` calls
  `fixture_check` for flow/raw/tlsrec). `d2_registrymatch` still verifies the
  three main fixtures, not `d2_tlsrec`.
- Recorded `d2_tlsrec.snap` value (README/`manifest.txt`): 13,427 bytes, 72
  entries, 1 D2 document, D2 ID
  `d2:0e11c5f0606d3a05aa99e5975017f0a867f6c8a526a4c6a12f11c303793abce5`,
  SHA-256
  `e733923d805b1e5c825186da30bd860779ab03d088d9ec45d38d3c1909496095`.
  Its manifest line records `bytes=13427 entries=72 d2_documents=1 d2_id=…`.

## Tests and test vectors

All PR-4 tests, fake-child helpers, and harness files are original FIRC work:

- `src/tunvless/tests/d2_registrymatch.c` — JSON-free snapshot
  bootstrap/FD transport/estimate/accounting/manual ID/runtime-order tests;
  fixture SHA-256/limit checks; `D2_REGISTRY_GRANT_NONE` sentinel and
  zero-grant rejection (bytes and FD), short/exact/larger grants.
- `src/tunvless/tests/d2poolmatch.c` — pool/quota/lease/fd-ledger accounting
  and release validation.
- `src/tunvless/tests/d2_flightmatch.c` — handcrafted TLS ClientHello
  (`HELLO_WWW` and generated ClientHello variants), multiple record
  fragmentations, mixed minor versions, SNI/host/midsld anchors, HTTP methods
  and CRLFCRLF, positions/cuts, split/tlsrec/tlsrec+split plans, zero-cut
  `[tlsrec, split]` no-op/split-only fallback and both-zero NA, tail payload,
  >16 KiB record splitting, overflow/limits/raw rejection, fixture plan checks.
- `src/tunvless/tests/d2_enginematch.c` — fake `d2_io_ops_t`, fake clock,
  transition table, collection timeout, plan wait/admission deadline, clean
  vs abort error classification, partial/EAGAIN/EINTR sends, quantum/delays,
  tlsrec execution, after-flight suffix queue/finish, cancel/close, mandatory
  IO-op open validation (`test_open_io_requirements`), relay
  no-allocation/direct I/O.
- `src/tunvless/tests/d2_bootmatch.c` — strict CLI parsers (ID syntax,
  snapshot FD, reserve), `d2start` handshake byte-at-a-time/trailing-stdin/
  blank lines/rejections, control event exact JSON/escaping/bounds/disabled
  mode, `ctl_close_inherited_fds_except` child test, boot success/failure
  (exact/short/zero/oversize/omitted reserve, missing/malformed ID, raw
  refusal, empty/truncated/trailing/over-2 MiB snapshot, null output, FD
  closure, atomic zeroed failure and pool 1 MiB empty).
- `src/tunvless/tests/d2_dialmatch.c` — dialer metadata/refusal (UDP/QUIC
  before socket, prepare_sock failure), APPLIED relay zero-copy/no pool,
  committed EAGAIN after-flight, clean passthrough drain, LOCAL_ERROR_CLEAN
  passthrough, collecting overflow zero-accept refusal (SEND_FATAL + close),
  timeout due, server-first send(0)/read-first, post-commit abort linger,
  finish pre-commit/deferred, first-byte no-pool and data-alloc failure,
  relay backpressure tail (final adapter adopts any EAGAIN/zero-progress relay
  write, including offset 0, into the lazy bounded 64 KiB per-session tail and
  returns SEND_OK; full tail refuses stack-sized calls with SEND_AGAIN plus
  one-shot `relay_blocked` due wake; tests cover partial EAGAIN, finish
  deferred, close free, and 2 MiB partial-EAGAIN stream byte-exact), real
  loopback `d2_io_sys` with clean EOF `READ_CLOSED`, IPv6 flow-only (skips
  only if `::1` unavailable).
- `src/tunvless/tests/desync2-boot.sh` — TUN-less/root-less CLI validation,
  structured `bad_config` kinds/exit 2/no ready/no prepared/no tunnel start
  log, raw-strategy refusal, snapshot FD closure where `/proc` is available,
  `d2_prepared` before stdin and `d2start` handshake refusal/blank-line
  handling; exits 77 if binary/fixtures are unavailable.
- `src/tunvless/tests/desync2/run-netns.sh` + `d2netlib.py`/`client.py`/
  `peer.py`/`verify.py` — no-root `selftest` (syntax parse, helper selftests,
  fixture manifest SHA-256 verification for both fixture dirs) and netns
  harness for `flow`/`ipv6`/`d1`/`all` (split/tlsrec/real TLS/HTTP/CONNECT/
  passthrough/server-first/UDP QUIC refusal/bad-config + D1 coexistence,
  optional IPv6 flow, D1 pinned/auto smoke, artifacts); exits 77 on
  unavailable environment/prerequisite. `client.py` `recv_until_close()`
  continues waiting through idle per-recv (~1 s) socket timeouts until the
  overall `--timeout` deadline instead of breaking on the first timeout and
  reporting early `timed_out` (`b264e0a`). No pass result is claimed here.
- `src/backend-c/tests/unit/test_strategy_requirements.c` — requirements
  derivation for flow-only/raw/unsupported inputs.
- `src/backend-c/tests/unit/test_tunadmit.c` — 14 tests: fake process
  lifecycle/ledger, budget boundaries, spawn failure, release matrix,
  single-flight gate/wait queue, temp budget, restart matrix/overlap/
  stop-first/rollback/last-good, grant/estimate validation with
  metadata-heavy `d2 > resident` acceptance, populated refusal identifiers,
  strategy error mapping, forget/shutdown/tombstone reuse.
- `src/backend-c/tests/unit/test_tunsnap.c` — 6 tests: content-key
  dedupe/refcounts, generation safety, 2-generation/4 MiB/serialized limits,
  real memfd and unlinked fallback export, injected fallback/fault paths, host
  bytes/static compat ordering (updated for flow-only D2 compatible).
- `src/backend-c/tests/unit/test_tunsup.c` — 201 tests including 16 D2/B4
  integration tests with `fake_tunvless.sh` D2 modes: exact argv/FD
  198/handshake/ledger, D1 auto/pinned no B4 resources, structured bad_config
  kind/why/exit 2, gate wait/busy/timeout and separate temp budget, timeout
  reservation held until confirmed reap and gate release, overlap old serves
  until prepared/applied state, pre-prepared failure old untouched,
  post-prepared rollback, immutable last-good across host change, rollback
  failure no loop, export failure cleanup, FD 198 source guard, spawn failure
  immediate release, crash-after-ready reap release/last-good, cache content
  dedupe/generations/limits, full-ledger stop/reap-first + refusal before old
  stop; plus existing tunvless/tunrun/tunproto/strategy API tests updated for
  flow-only D2/raw reason and `tunrun_set_strategy_host`.
- Modified backend tests: `test_strategy_compat.c`, `test_tunnel_strategy.c`,
  `test_strategies_api.c`, `test_tunnels_api.c`, `test_tunproto.c`,
  `test_tunrun.c`, `test_tunadmit.c`, `test_tunsnap.c`, `test_tunsup.c`, and
  `fake_tunvless.sh`; existing PR-1 strategy tests remain in the backend build.

### Post-audit static-analysis, test-hygiene, and relay fixes

These follow-up commits changed existing files only, added no dependencies or
fixtures, and are recorded as source-level/fix facts (not a Pre-CI Gate or CI
rerun):

- `717df4c` (tests): PR-4 backend and tunvless test clang-tidy cleanups
  (analyzer leaks/null derefs, fseek/errno checks, narrowing casts, braces,
  uninitialized reads) without changing assertions or test counts; all 6 new
  tunvless test files reach 0 clang-tidy diagnostics (198 -> 0), changed
  backend test files have 0 diagnostics on changed/new lines (remaining
  pre-existing unchanged-line/header warnings only), and cppcheck
  `test_tunnels_api` memleaks are fixed.
- `c7d7d85` (backend production): `tunadmit.c` defensive `rec == NULL` guard
  (0 analyzer errors; `FIRC_ERR_STATE`/ADMISSION code `invalid_record`),
  `tunproto.c` braces, `tunsup.c` branch-clone restructuring and stack-frame
  reduction (all 8 new PR-4 functions `<= 2048 B` GCC frames, largest
  `d2_spawn_child_proc` 1840 B; previously 13,216/13,248 B) with no semantic
  changes and only pre-existing base frames above budget.
- `b264e0a` (relay + tunvless production warnings + harness client):
  `d2dial.c` adopts any EAGAIN/zero-progress relay write (including offset 0)
  into the lazy bounded 64 KiB per-session tail (heap `malloc`, freed on
  drain/close/dead/clean/finish/abort) and returns `SEND_OK` so stack
  `upstream_send` calls `due()` and gets `next_ms = 0` to arm EPOLLOUT; adds
  `relay_blocked` for a stack-sized (`<= 16 KiB`) call refused by a full tail
  (`SEND_AGAIN` without writing new bytes, then one-shot `due()` `next_ms = 0`
  after tail drain, then `-1`; larger/overflow rules unchanged); `d2d_finish()`
  branch logic simplified equivalently. This fixes an observed
  EAGAIN-at-offset-0 stall where the stack early buffer waited ~1 s for a loop
  timeout wakeup. Reported fix/audit context (not Pre-CI/CI rerun): 120/120
  relay stress, non-root 5x flow + 3x all, root/sudo 5x flow + all.
  Tunvless production changed-line clang-tidy warnings 0 and cppcheck
  production changed files 0 real findings (`main.c choose_node()` `int
  out[...] = {0}` init removes a pre-existing uninitvar warning; `d2pool.c`
  uses a `uintptr_t` cast cleanup; `d2dial.c`/`d2engine.c` branch clones
  collapsed; `control.c` explicit NUL after changed memcpy paths and dead
  store removed; `main.c` braces); strict frame audit unchanged except
  pre-existing `main.c` 2784 B. `tests/desync2/client.py` `recv_until_close()`
  now honors the full `--timeout` deadline across idle per-recv socket
  timeouts instead of reporting `timed_out` after the first 1 s timeout.

The embedded TLS/HTTP/strategy bytes and test fixtures are original test data
created for FIRC (standard protocol structures and deterministic filler bytes,
not copied from external projects). `d2_tlsrec.json`/`d2_tlsrec.snap` likewise
are original FIRC deterministic fixture data; their generation/verification
provenance is recorded in `tests/desync2/fixtures/README.md` as described
above. No awgm-box test vectors or other third-party licenses are
redistributed.

## Upcoming changes that must extend this record

The following are **not present at PR-4 HEAD `b264e0a`** and will extend this
provenance record when merged:

- PR-5 raw preparation branch `desync2/pr-5-raw-prep` commit `929f31f0`
  (S7 audit fixes; S7 prep re-audit recorded GO with B1/B2 non-blocking notes;
  separate branch, not included in PR-4), plus PR-5 S7–S9 raw core,
  raw-in-engine, raw vectors/frames/repair/lease/fd wiring,
  `d2_raw_strategy_passthrough_ipv6` `not_applicable` semantics (S8), runtime
  capability probe (`d2caps`/`d2raw`), and privileged raw netns/QEMU tests.
- Shared-vector provenance with PR-1/PR-5 (G10 local assumptions listed in
  `PR-4-CONTRACT.md` §3.5), explicit `nm`/CI symbol gate for
  cJSON/libyaml/compiler exclusion, S9 acceptance/CI results (Pre-CI Gate
  results not yet available at this docs update) and any device/RSS/
  measurement artifacts.
- PR-6 Auto D2/policy/learner/`pol_candidate_desc` integration and any API/
  staging/runtime tests for it.
- Any committed generator target for `d2_tlsrec.snap` if the scratch
  generator documented in `tests/desync2/fixtures/README.md` is later
  committed (would need to extend this record and the fixture README).
- Any external Desync2 strategies/blobs (must carry author/origin/license/
  SHA-256 in the provenance manifest before acceptance). Any new dependency,
  generated fixture, or externally sourced asset must be added here with its
  license and SHA-256.
