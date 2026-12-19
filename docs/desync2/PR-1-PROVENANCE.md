# Desync2 PR-1: provenance and licensing record

This record covers the new PR-1 code, headers, tests and fixtures under `src/backend-c/`.
FIRC is licensed under GPLv3. Nothing in PR-1 changes that license or introduces a new
runtime dependency.

## Original implementation

All PR-1 source files were written independently for FIRC:

- `src/backend-c/include/firc/strategy.h`
- `src/backend-c/include/firc/strategy_ir.h`
- `src/backend-c/include/firc/strategy_snapshot.h`
- `src/backend-c/src/strategy/json_strict.[ch]`
- `src/backend-c/src/strategy/d2.c`
- `src/backend-c/src/strategy/ir.c`
- `src/backend-c/src/strategy/catalog.c`
- `src/backend-c/src/strategy/snapshot.c`
- `src/backend-c/src/strategy/d1_fingerprint.[ch]`
- `src/backend-c/tools/gen_d1_descriptors.c`
- `src/backend-c/tests/unit/test_strategy_*.c`
- `src/backend-c/tests/fuzz/fuzz_d2_strategy.c`

The Desync2 external format and IR were designed for FIRC from the architecture plan and
the audit requirements (including findings R-03, R-04, R-06, R-14 and R-18). Semantic
operation names (`split`, `tlsrec`, `fake`, `multisplit`, `multidisorder`) and the
structural limits were informed by the plan's discussion of awgm-box
(`hoaxisr/awgm-box`, commit `86824717d8a4db30945dc420f73e50e6618dc9fa`, GPLv3 with an
additional naming condition), but no source code, comments, presets, blobs, assets, test
vectors or other files were copied from awgm-box, sing-box, Flowseal, Zapret or any other
external project. No upstream project name is used as FIRC branding.

## Built-in Desync1 descriptors

`tools/gen_d1_descriptors.c` runs at build time and reads the existing FIRC sources
`src/tunvless/src/desync/dsygolden.c`, `dsyqgold.c`, `dsyblob.c` and `dsyhello.c`. These
are already part of this GPLv3 repository. The generator emits only protocol, legacy slot
and a 32-byte SHA-256 digest into the build directory; it does not copy Desync1 profile
text, stages, blobs or operation tables into `fircd` or into external files.

`src/backend-c/tests/unit/desync1-descriptors.golden.txt` is a test manifest of the 71
generated descriptors (including TCP/QUIC no-op slot 0). It is not a catalog source: the
generator derives every descriptor from the FIRC Desync1 tables, and the CI unit test
compares the generated table against this manifest so a change to the sources is visible
and intentional.

## Test vectors and fixtures

`tests/fuzz/seeds/fuzz_d2_strategy/minimal.json` and all Desync2 golden IDs, canonical
digests, IR bytes and snapshot tests in PR-1 were derived independently from this
implementation for FIRC. No awgm-box test vectors or licenses are redistributed.

## Existing dependencies

The implementation uses the existing cJSON dependency for strict JSON parsing in
`fircd` only. `strategy_ir.h` and `strategy_snapshot.h` are pointer-free/wire-only headers
with no cJSON dependency, and no `tunvless` source or build file links cJSON or the new
backend strategy catalog/compiler.
