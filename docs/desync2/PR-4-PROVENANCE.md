# Desync2 PR-4: provenance and licensing record

This record covers the new PR-4 code, headers, tests, fixtures, and modified
build files at commit `94592cd968169f6344ae1d37c89c264ceeeb8ffa` (branch
`desync2/pr-4-docs`, docs-only changes on top of the PR-4 commits `d58a94e`,
`04eed35`, `268f6f8`, `94592cd`). FIRC is licensed under GPLv3. Nothing in PR-4
changes that license or introduces a new runtime dependency.

The intervening commit `1363cfa` (`fix(tunnels): reject missing derived-id
source text`) is in the same branch range but only modifies
`src/backend-c/src/tunnels/tconfig.c`; it is unrelated to the Desync2 PR-4
modules recorded here and adds no third-party content.

## Original independent implementation

All PR-4 source, header, test, tool, and fixture files were written
independently for FIRC:

### Backend/catalog/requirements and PR-1 split (`d58a94e`, `04eed35`, `94592cd`)

- `src/backend-c/include/firc/strategy_requirements.h`
- `src/backend-c/src/strategy/requirements.c`
- `src/backend-c/src/strategy/strategy_error.c`
- `src/backend-c/src/strategy/d1_provider.c`
- `src/backend-c/src/strategy/snapshot_encode.c`
- `src/backend-c/tools/gen_snapshot_fixture.c`
- `src/backend-c/include/firc/tunadmit.h`
- `src/backend-c/include/firc/tunsnap.h`
- `src/backend-c/src/tunnels/tunadmit.c`
- `src/backend-c/src/tunnels/tunsnap.c`
- `src/backend-c/tests/unit/test_strategy_requirements.c`
- `src/backend-c/tests/unit/test_tunadmit.c`
- `src/backend-c/tests/unit/test_tunsnap.c`

Modified existing PR-1/PR-2 backend files:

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
  `src/backend-c/src/strategies/snapshot_host.c` (retain the exact serialized
  snapshot bytes and expose them for content-keyed handle acquisition without
  re-encoding)

### Tunvless Desync2 core and bootstrap (`d58a94e`, `268f6f8`)

- `src/tunvless/src/desync2/d2.h`
- `src/tunvless/src/desync2/d2io.c` / `d2io.h`
- `src/tunvless/src/desync2/d2registry.c` / `d2registry.h`
- `src/tunvless/src/desync2/d2pool.c` / `d2pool.h`
- `src/tunvless/src/desync2/d2flight.c` / `d2flight.h`
- `src/tunvless/src/desync2/d2engine.c` / `d2engine.h`
- `src/tunvless/Makefile` (JSON-free PR-1 subset, generated D1 descriptor
  provider, D2 core sources and unit test targets; no cJSON/libyaml/compiler in
  `tunvless`)

### Tests and fixtures (`d58a94e`, `04eed35`, `268f6f8`, `94592cd`)

- `src/tunvless/tests/d2_registrymatch.c`
- `src/tunvless/tests/d2poolmatch.c`
- `src/tunvless/tests/d2_flightmatch.c`
- `src/tunvless/tests/d2_enginematch.c`
- `src/tunvless/tests/d2_testir.h` (in-test compact PR-1 IR builder; no JSON
  or compiler)
- `src/tunvless/tests/fixtures/README.md`
- `src/tunvless/tests/fixtures/manifest.txt`
- `src/tunvless/tests/fixtures/d2_flow.snap`
- `src/tunvless/tests/fixtures/d2_raw.snap`
- `src/tunvless/tests/fixtures/d2_set512.snap`

No existing Desync1 executor/profile files were modified by the PR-4 commits
`d58a94e`, `04eed35`, `268f6f8`, or `94592cd`; `main.c`, `control.[ch]`,
`tunnel/stack.c`, `tunnel/pool.c`, and `src/tunvless/src/desync/*` are
unchanged by those commits (relative to `d58a94e^`, the base immediately before
the PR-4 series).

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
upstream project name is used as FIRC branding.

## Dependencies and link boundaries

- **No new runtime or build dependencies.** PR-4 uses existing FIRC code
  (`crypto/sha256.c`, `util/err.c`, `util/utf8.c`, PR-1 snapshot/IR/limits/
  metadata/strategy-error/D1-provider objects, existing greatest.h/unit.h test
  harnesses, existing libc/pthread APIs in backend-c). `tunadmit.c` uses the
  existing POSIX `pthread_mutex_t` (no new library); `tunsnap.c` uses libc
  `memfd_create` via `syscall`/`fcntl`/`mkstemp`/`open`/`write`/`unlink` on
  Linux with existing POSIX headers and portable fallbacks.
- **Existing tunvless dependencies unchanged:** wolfSSL, zlib, brotli, zstd,
  and ngtcp2 remain the existing tunvless build dependencies as before PR-4;
  PR-4 adds no include or library to them.
- **No cJSON/libyaml/compiler in production `tunvless`:** the PR-4 Makefile
  links only `PR1_JSONFREE_SRC`, `DESYNC2_*_SRC`, and the generated
  `d1_descriptors.c` into `tunvless`. `cJSON`, libyaml, `d2.c`, `catalog.c`,
  `json_strict.c`, and `snapshot_encode.c` remain confined to `fircd` and
  backend-c host tools (including `gen_snapshot_fixture`). `d2_*match` tests
  link the same JSON-free subset and read committed `.snap` files as binary
  data. An explicit `nm`/CI symbol gate is still pending (S9/N10).
- The `gen_snapshot_fixture` tool is a backend-c host generator only; it is
  never linked into `tunvless` or its tests.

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

The three checked-in `.snap` fixtures under
`src/tunvless/tests/fixtures/` are verbatim PR-1 `FIRCSN01` snapshot bytes
generated once from this repository's full PR-1 catalog/D2 compiler by:

```sh
make -C src/backend-c fixtures
```

(`src/backend-c/tools/gen_snapshot_fixture.c`, writing the fixtures and
`manifest.txt` into `src/tunvless/tests/fixtures`).

Generator provenance and determinism:

- Fixture inputs are fixed in the generator source: `FLOW_DOC` (one flow-only
  D2 strategy, `split` with positions `1,midsld`), `RAW_DOC` (one raw-requirement
  D2 strategy, `fake` with blob `hex:1603010001`), and 32 deterministic `fake`
  documents for `d2_set512.snap` (asset bytes formula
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

Recorded fixture values (README and `manifest.txt`, SHA-256s re-checked with
`shasum -a 256` at `94592cd`):

| File | Bytes | Entries | D2 docs | SHA-256 | D2 ID(s) |
| --- | --- | --- | --- | --- | --- |
| `d2_flow.snap` | 13,403 | 72 | 1 | `7c87b89b7fc1e1b414226696d96ebf084ae1754fe9c74d8af28702aca44930a4` | `d2:576731815bd93a9821df09fdc2fe73c71bbe824e2cde85ef33ffba5d960039bd` |
| `d2_raw.snap` | 13,467 | 72 | 1 | `75f3b35efac886b2031a6ae9b92c0a38f7c28605ec836042272856f3a982275f` | `d2:bf5c94cbc78edabeda3780588f7ca0eae63220cb7b8723c7365833bb078a8a87` |
| `d2_set512.snap` | 519,578 | 103 | 32 | `3a2454c4267f334fb3c60316a4d06b0b9c4d2d57a4ca8029d2adfabef45f768a` | first `d2:0777228f3348d62b138e240799924337b7841c4077efc97df8717266daca4ca6`; last `d2:fc336dcad195f11656c1cf8c5e9685938b2c3f6fd73943c6e9d7e9be3dd95375` |

`d2_registrymatch.c` verifies each fixture's manifest SHA-256 entry, entry/D2
counts, limit accounting, and the `d2_set512` full-resident > 512 KiB
regression; `d2_flightmatch.c`/`d2_enginematch.c` load the fixtures as raw
binary snapshot files. No fixture content is compiled from JSON text into
`tunvless`.

## Tests and test vectors

All PR-4 tests are original FIRC work:

- `src/tunvless/tests/d2_registrymatch.c` — JSON-free snapshot bootstrap/FD
  transport/estimate/accounting/manual ID/runtime-order tests; fixture SHA-256
  and limit checks.
- `src/tunvless/tests/d2poolmatch.c` — pool/quota/lease/fd-ledger accounting
  and release validation.
- `src/tunvless/tests/d2_flightmatch.c` — handcrafted TLS ClientHello
  (`HELLO_WWW` and generated ClientHello variants), multiple record
  fragmentations, mixed minor versions, SNI/host/midsld anchors, HTTP methods
  and CRLFCRLF, positions/cuts, split/tlsrec/tlsrec+split plans, tail payload,
  >16 KiB record splitting, overflow/limits/raw rejection, fixture plan checks.
- `src/tunvless/tests/d2_enginematch.c` — fake `d2_io_ops_t`, fake clock,
  transition table, collection timeout, plan wait/admission deadline, clean
  vs abort error classification, partial/EAGAIN/EINTR sends, quantum/delays,
  tlsrec execution, after-flight suffix queue/finish, cancel/close, relay
  no-allocation/direct I/O.
- `src/backend-c/tests/unit/test_strategy_requirements.c` — requirements
  derivation for flow-only/raw/unsupported inputs.
- `src/backend-c/tests/unit/test_tunadmit.c` — fake process lifecycle/ledger,
  budget boundaries, spawn failure, release matrix, single-flight gate/wait
  queue, temp budget, restart matrix/overlap/stop-first/rollback/last-good,
  grant/estimate validation, strategy error mapping, forget/shutdown/tombstone
  reuse.
- `src/backend-c/tests/unit/test_tunsnap.c` — content-key dedupe/refcounts,
  generation safety, 2-generation/4 MiB/serialized limits, real memfd and
  unlinked fallback export, injected fallback/fault paths, host bytes/static
  compat ordering.

The embedded TLS/HTTP/strategy bytes and test fixtures are original test data
created for FIRC (standard protocol structures and deterministic filler bytes,
not copied from external projects). No awgm-box test vectors or other
third-party licenses are redistributed.

## Upcoming changes that must extend this record

The following are **not present at `94592cd`** and will extend this provenance
record when merged: S5 manual dialer/CLI/e2e files (`d2dial`,
`d2caps`, `d2raw`, CLI/control/main/boot glue, `tests/desync2/*`, helper
children, netns/QEMU scripts/fixtures), S6 supervisor wiring in
`tunsup.c`/`tunrun.c`/`tunproto.[ch]` and any integration tests, B-4
snapshot-handle/last-good wiring, PR-5 raw vectors/fixtures/frames,
shared-vector provenance with PR-1, and any external Desync2 strategies/blobs
(which must carry author/origin/license/SHA-256 in the provenance manifest
before acceptance). Any new dependency, generated fixture, or externally
sourced asset must be added here with its license and SHA-256.
