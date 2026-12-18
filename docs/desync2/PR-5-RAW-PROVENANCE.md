# Desync2 PR-5: raw execution provenance and golden-vector record

This record covers the final PR-5 raw execution implementation, tests,
fixtures, harness, build/CI wiring, and documentation on branch
`desync2/pr-5-raw` at behavior HEAD
`dabb3fb03a714677d59d39f2caee9de5c9d863f2`.  The docs-only actualization
commit that adds `PR-5-CONTRACT.md` and `PR-5-TEST-MATRIX.md` and replaces
this file changes no code, tests, fixtures, harness, or workflow; all
behavioral statements and reported counts below refer to `dabb3fb` and the
reported verification notes, not to a rerun by the docs update.

## Commit lineage

PR-4 docs/cleanup ancestry reaches `3da2b85`; the PR-4 lineage follow-up base
and PR-5 commit chain recorded for this branch is:

`b264e0a -> 4c568db -> 4d6d40b -> 2b3d44b -> a411ff6 -> 95fd1b4 -> 363cd89 -> dabb3fb`

| Commit | Role |
| --- | --- |
| `b264e0a` | PR-4 follow-up base (`fix(desync2): wake relay backpressure and clear tunvless warnings`) |
| `4c568db` | PR-5 S7 raw core: `d2caps.[ch]`, `d2raw.[ch]`, `d2capsmatch.c`, `d2rawmatch.c` |
| `4d6d40b` | PR-5 S7 audit blockers: frozen raw semantics, golden reference script, extended tests, initial provenance |
| `2b3d44b` | PR-5 S8 tunvless raw execution: `d2boot`, `d2flight`, `d2engine`, `d2dial`, `main.c`, `Makefile`, unit/boot tests |
| `a411ff6` | PR-5 backend static compatibility accepts raw/mixed D2 and tests updated |
| `95fd1b4` | PR-5 executable fixture `d2_raw_exec.snap`, fixture generator, raw netns harness, `rawcap.py`, docs |
| `363cd89` | PR-5 CI raw netns job (`desync2_raw_netns`) and qemu cross test list wiring |
| `dabb3fb` | PR-5 harness capture clobber fix, BusyBox capability-drop fallback, raw fixture boot coverage, strict/tidy/frame hardening |

## License, originality, and dependencies

FIRC is licensed under GPLv3.  All PR-5 source, header, test, tool, fixture,
script, harness, workflow, and documentation files were written as original
FIRC implementation for PR-5 (S7 raw core, S7 audit fixes, S8 wiring, backend
static compatibility, fixture/harness, CI, and docs).  Nothing in PR-5 changes
the license or adds a new production runtime dependency.

Semantic operation names (`fake`, `multisplit`, `multidisorder`, `seqovl`,
`nodrop`, etc.), wire-format conventions, and requirement masks were derived
from the FIRC plan documents and PR-1 IR headers.  No source code, test
vectors, presets, blobs, or files were copied from awgm-box, sing-box, Zapret,
Flowseal, or any other external project, and no upstream project name is used
as FIRC branding.  The Python helpers (`raw_golden_ref.py`, `rawcap.py`) use
only the Python standard library and are independent of production C; the
raw frame layout/checksums implement RFC 791/793 directly from the frozen
`d2raw.h` contract.

### JSON-free boundary

`tunvless` production and all D2 tests remain JSON-free: they link the PR-1
JSON-free subset (`PR1_JSONFREE_SRC`), the generated Desync1 descriptor
provider/table (`D2_D1_GEN_SRC`, `D2_D1_DESC_SRC`), and the Desync2 modules
(`d2caps.c`/`d2raw.c` are part of `DESYNC2_CORE_SRC`).  No cJSON, libyaml, or
D2 JSON compiler (`d2.c`, `catalog.c`, `json_strict.c`) enters `tunvless`;
snapshot fixtures are read as binary bytes only.  `raw_golden_ref.py` and
`rawcap.py` are test/harness tools and do not become runtime dependencies.
Backend `fircd` does not compile or link `d2caps`/`d2raw` and contains no
runtime capability-probe symbols; static compatibility is build-level only,
while capability probing is child-only in `tunvless`.

## PR-5 file inventory

### S7 raw core and S7 audit fixes (`4c568db`, `4d6d40b`)

New files (original FIRC implementation, GPLv3):

- `src/tunvless/src/desync2/d2caps.[ch]` — runtime capability probe
  (AF_INET raw + IP_HDRINCL; loopback TCP_REPAIR ON/SEND queue/QUEUE_SEQ/
  `TCP_REPAIR_OFF_NO_WP`), one-shot process cache, missing-capability reason
  formatting, ENOSYS non-Linux syscall stubs.
- `src/tunvless/src/desync2/d2raw.[ch]` — frozen raw-plan/profile semantics,
  IPv4/TCP frame builder + checksums, route attribute inheritance, peer peek,
  lazy raw socket + fd quota, TCP_REPAIR fixation/queue/exit/abort and lease
  lifecycle, raw send scheduler, non-Linux ENOSYS raw ops stubs.
- `src/tunvless/tests/d2capsmatch.c` — fake-ops probe/caching/failure/non-Linux
  stub tests.
- `src/tunvless/tests/d2rawmatch.c` — raw core tests with fake syscall table,
  independent C frame/checksum reference, golden constants, plan/attrs/repair/
  sender fixtures.
- `src/tunvless/tests/desync2/raw_golden_ref.py` — standalone independent
  Python RFC 791/793 golden frame/checksum calculator.

S7 audit fixes in `4d6d40b` updated `d2raw.[ch]`, `d2rawmatch.c`, and
`raw_golden_ref.py` to freeze/resolve the audit blockers: clearing `queue_len`
on clean return to IDLE, the non-clean `SNDBUF_UNCONFIRMED` state/lease rules,
per-profile mixed-profile policy with explicit classification in S8,
same-profile raw+flow `UNSUPPORTED`, and independent golden vectors.

### Final PR-5 files beyond S7 (`2b3d44b`, `a411ff6`, `95fd1b4`, `363cd89`, `dabb3fb`)

S8 tunvless raw execution (`2b3d44b`, plus hardening in `dabb3fb`):

- `src/tunvless/src/desync2/d2.h` — adds
  `D2_RAW_ATTEMPT_DEADLINE_MS = 1000` (raw attempt deadline comment) and keeps
  shared engine budgets/constants.
- `src/tunvless/src/desync2/d2boot.[ch]` — raw requirement/IR structural
  check and one-shot capability probe before pool/TUN/ready; flow-only never
  probes; injectable caps seam; boot refusal `bad_config` mapping.
- `src/tunvless/src/desync2/d2flight.[ch]` — mixed-profile-aware flow planner
  (whole-IR raw bits no longer reject a selected flow-only profile; raw/
  same-profile mixed selected profiles stay cleanly `UNSUPPORTED`).
- `src/tunvless/src/desync2/d2engine.[ch]` — raw planning/path selection,
  IPv6 whole-IR raw passthrough, attrs -> plan -> peer -> buffer growth before
  commit, lazy raw socket + repair commit/queue/NO_WP exit, sender deadline/
  quantum/due, raw close before suffix, SO_SNDBUF restore and lease token
  handoff, committed abort wrapper, finish/cancel/close, raw frame scratch in
  pool-allocated attempt.
- `src/tunvless/src/desync2/d2dial.[ch]` — context-owned process raw lease/fd
  ledger, compact session lease token released exactly once after TCP fd close,
  injectable raw ops/RNG hooks, `describe` returns `"desync2"`.
- `src/tunvless/src/main.c` — manual Desync2 description comment updated
  (behavior unchanged).
- `src/tunvless/Makefile` — adds `d2caps.c`/`d2raw.c` to production
  `DESYNC2_CORE_SRC`; adds `d2capsmatch`/`d2rawmatch`/`d2_raw_enginematch` to
  `UNIT` and test link rules; existing `d2_bootmatch`/`d2_dialmatch`/
  `d2_enginematch` link updated for raw core/osrand/pthread; adds additive
  `desync2-raw-e2e`; no cJSON/libyaml/compiler in tunvless.
- `src/tunvless/tests/d2_raw_enginematch.c` — new S8 deterministic raw engine
  tests (fake raw/io ops, fake ledger, clock, RNG, synthetic IRs).
- `src/tunvless/tests/d2_bootmatch.c`, `d2_dialmatch.c`, `d2_flightmatch.c`,
  `d2rawmatch.c`, `desync2-boot.sh` — raw boot/caps, dialer handoff/abort,
  mixed planner, fixture/mixed policy, raw refusal `non-consuming` coverage.

Backend static compatibility (`a411ff6`, hardening in `dabb3fb`):

- `src/backend-c/include/firc/strategy_compat.h`,
  `src/backend-c/include/firc/tunnel_strategy.h`,
  `src/backend-c/src/strategies/compat.c`,
  `src/backend-c/src/strategies/tunnel_strategy.c` — accept valid derive-success
  D2 flow/raw/mixed/same-profile IR statically; remove
  `FIRC_STRATEGY_D2_RAW_UNAVAILABLE_REASON`; no runtime probe in fircd.
- `src/backend-c/tests/unit/strategy_test_util.h`,
  `test_strategy_compat.c`, `test_tunnel_strategy.c`, `test_strategies_api.c`,
  `test_tunnels_api.c`, `test_tunsup.c` — updated/add raw/mixed/same-profile
  static compat, manual PUT/strategyInfo, snapshot-required launch, and
  defense-in-depth expectations.

Fixture and raw netns harness (`95fd1b4`, hardening in `dabb3fb`):

- `src/backend-c/tools/gen_snapshot_fixture.c` — deterministic generator adds
  `d2_raw_exec.snap` with compiled-IR validation before writing; preserves
  existing `d2_flow.snap`, `d2_raw.snap`, `d2_set512.snap` bytes unchanged;
  manifest updated.
- `src/tunvless/tests/fixtures/d2_raw_exec.snap`,
  `src/tunvless/tests/fixtures/manifest.txt`,
  `src/tunvless/tests/fixtures/README.md`,
  `src/tunvless/tests/desync2/fixtures/README.md` — new executable consuming
  raw fixture and documentation/manifest record.
- `src/tunvless/tests/desync2/run-raw-netns.sh` — additive privileged raw
  harness (`selftest`/`flow`/`raw`/`all`), capture/wire/fd-watch/badcfg/D1
  coexistence checks, root/sudo namespace isolation, artifacts/result.json.
- `src/tunvless/tests/desync2/rawcap.py` — stdlib-only independent probe,
  detailed AF_PACKET capture, `/proc` raw-fd watcher, independent raw-plan
  reference/wire verifier, selftest.
- `src/tunvless/tests/desync2/README.md` — raw harness usage/cases/artifacts/
  limitations and boundary refresh; no PR-4 script edits.
- `src/tunvless/tests/desync2/fixtures/README.md` and `fixtures/README.md` —
  cross-references to the new executable fixture; `d2_raw.snap` remains the
  fake-only non-consuming refusal fixture.

CI wiring (`363cd89`, Makefile/pin updates across commits):

- `.github/workflows/check-c.yml` — new `desync2_raw_netns` job (gate,
  tools/wolfSSL/build `-Werror`, selftest, privileged raw run failing on exit
  77, artifact upload `desync2-netns-raw`); `tunvless_cross` test list adds
  `d2_bootmatch d2capsmatch d2rawmatch d2_raw_enginematch`.
- `src/tunvless/Makefile` — `desync2-raw-e2e` target remains additive.

### Documentation files

- `docs/desync2/PR-5-CONTRACT.md` — new PR-5 frozen contract/design record
  (this docs commit).
- `docs/desync2/PR-5-TEST-MATRIX.md` — new PR-5 coverage/trace matrix with
  reported counts (this docs commit).
- `docs/desync2/PR-5-RAW-PROVENANCE.md` — this refreshed final PR-5 record
  (first added at `4d6d40b`, expanded in `2b3d44b`/`dabb3fb`, finalized here).

PR-4 docs (`PR-4-CONTRACT.md`, `PR-4-PROVENANCE.md`, `PR-4-TEST-MATRIX.md`)
remain historical records at `64ddf65`/`3da2b85`; PR-5 supersedes PR-4 where
raw strategies are accepted.

## Fixture determinism, hashes, and IDs

`src/backend-c/tools/gen_snapshot_fixture.c` builds fixed strict
`firc.strategy/v1` documents through the PR-1 catalog/IR compiler and encodes
them with `firc_strategy_snapshot_encode()`.  The generator is deterministic
and `make -C src/backend-c fixtures` writes all four fixtures plus
`manifest.txt` into `src/tunvless/tests/fixtures/`.  The PR-5 fixture addition
was verified in the fixture README to regenerate existing `d2_flow.snap`,
`d2_raw.snap`, and `d2_set512.snap` bytes unchanged.

| File | Bytes | Entries | D2 docs | D2 ID | SHA-256 |
| --- | --- | --- | --- | --- | --- |
| `d2_flow.snap` | 13403 | 72 | 1 | `d2:576731815bd93a9821df09fdc2fe73c71bbe824e2cde85ef33ffba5d960039bd` | `7c87b89b7fc1e1b414226696d96ebf084ae1754fe9c74d8af28702aca44930a4` |
| `d2_raw.snap` | 13467 | 72 | 1 | `d2:bf5c94cbc78edabeda3780588f7ca0eae63220cb7b8723c7365833bb078a8a87` | `75f3b35efac886b2031a6ae9b92c0a38f7c28605ec836042272856f3a982275f` |
| `d2_raw_exec.snap` | 13590 | 72 | 1 | `d2:2f8684c8b881bc8e63b9ef48819cd7ad557245458cbef8fe21004a43d4867b9d` | `a3b9d50d0369faa0e33ae99b804d4cc735b179c07eb0c7d408b2ea27a0298d66` |
| `d2_set512.snap` | 519578 | 103 | 32 | first `d2:0777228f3348d62b138e240799924337b7841c4077efc97df8717266daca4ca6`; last `d2:fc336dcad195f11656c1cf8c5e9685938b2c3f6fd73943c6e9d7e9be3dd95375` | `3a2454c4267f334fb3c60316a4d06b0b9c4d2d57a4ca8029d2adfabef45f768a` |

`d2_raw_exec.snap` contents (original FIRC test fixture authored for PR-5):

- metadata name `Fixture Raw Exec`, description
  `PR-5 executable raw fixture: fake + multisplit`, tags
  `["fixture","raw","exec"]`;
- one deterministic 36-byte asset forming a fake TLS ClientHello record:
  `160303001f0100001b0303f0f1f2f3f4f5f6f7f8f9fafbfcfdfeff000002130101000000`;
- one TCP profile: port `443`, payload `tls_client_hello`; HTTP on 443 and TLS
  on other ports are clean `not_applicable` passthrough;
- stage 1: `{"kind":"fake","blob":"blob","tcp_seq":-1000}` (non-consuming;
  negative sequence offset keeps the fake frame outside the real server's
  initial receive window so it never corrupts reassembled stream bytes while an
  observer sees it first);
- stage 2: `{"kind":"multisplit","pos":"1,midsld"}` (NODROP clear -> consuming
  stage replacing the ClientHello prefix and stopping the chain);
- no `tcp_ts`, `tcp_md5`, `delay`, `repeats`, `seqovl`, or pattern asset, so
  timestamps are not required and the plan is deterministic;
- whole-IR requirements `FLOW_STREAM | RAW_IPV4 | TCP_REPAIR_SENDQ |
  REPAIR_NO_WP == 0x0f`; `d2_raw_ir_check()` returns `OK` (consuming);
  single-record ClientHello with SNI `www.example.com` yields a 4-frame plan
  (1 fake asset frame + 3 input slices at cuts `1` and `midsld`; e.g.
  `HELLO_WWW` 82 bytes -> slices 1/67/14 consumed=82, or `d2netlib` 76-byte
  ClientHello -> slices 1/67/8 consumed=76), plan metadata 128 bytes
  (`<= 16 KiB`) and no `NEEDS_TS` flag.

The fixture was generated with the same scratch-built generator as the other
fixtures (backend-c `FIXTURE_GEN` sources compiled in an Alpine aarch64 Linux
VM scratch directory), validated with a scratch JSON-free C program linked
against `d2registry`/`d2flight`/`d2raw` (`d2_registry_load_bytes` decodes 72
entries with accounting equal to estimate; manual ID validation requirements
`0x0f`; `d2_raw_ir_check()` `D2_RAW_PLAN_OK`; `d2_raw_plan_build()` consuming
`D2_RAW_PLAN_OK` for both frozen `HELLO_WWW` and `d2netlib` ClientHello on 443,
`NOT_APPLICABLE` for port 8443/HTTP).  The generator itself validates the IR
shape before writing.  The fake-only `d2_raw.snap` fixture is unchanged and
remains the non-consuming startup-refusal fixture.  `d2_tlsrec.snap` (PR-4
harness fixture) is unchanged; its provenance remains in
`tests/desync2/fixtures/README.md`.

## Independently computed golden frame vectors

The seven checked-in golden hex constants in `tests/d2rawmatch.c` are **not**
produced by the C frame builder.  They are generated by the standalone Python
reference script `src/tunvless/tests/desync2/raw_golden_ref.py`, which
implements the frozen frame layout (`d2raw.h` §11: IPv4 header 20 B, TCP header
20 B, options, payload, IPv4 and TCP ones'-complement checksums over the TCP
pseudo-header) from RFC 791/793 directly in Python.  The script has no
dependency on the C sources and can be run with any Python 3:

```sh
python3 src/tunvless/tests/desync2/raw_golden_ref.py
```

The test compares the C builder's output byte-for-byte against these
constants and also has an in-test independent C reference builder/checksum
(`ref_frame`/`ref_checksums_valid`) for deterministic 96-case sweep coverage.
On big-endian MIPS/MIPSEL the expected byte strings are unchanged because all
fields are written with explicit network-order byte stores.

| Constant | Bytes | Input summary | SHA-256 |
| --- | --- | --- | --- |
| `GOLDEN_PLAIN` | 43 | `192.0.2.10:12345 -> 198.51.100.20:8443`, seq `01020304`, ack `0a0b0c0d`, ttl 57, no options, payload `abc` | `1cdcd3c2371fe1c93a1b57536f3f681f5ca0c3db2841fbc39e6ab47582beebb7` |
| `GOLDEN_TS` | 57 | `10.0.0.1:40000 -> 10.0.0.2:443`, tsval `ffffff00`, ttl 7, TS option, payload `hello` | `d3f81570ac311cdca1dff1fee567b5b254a4eb6f9b12aebd9662dee0a6630fa5` |
| `GOLDEN_MD5` | 61 | `203.0.113.9:1 -> 203.0.113.10:65535`, ttl 255, MD5 decoy bytes `00..0f`, payload `ff` | `3d0816ace856b2fe4d0afa458a9231396a4b84e4d71234298f5cf80458bab62f` |
| `GOLDEN_TS_MD5` | 136 | `172.16.0.1:5555 -> 172.16.0.2:80`, seq `12345678`, ack `9abcdef0`, tsval `0badf00d`, TS + MD5 bytes `10..1f`, payload `00..3f` | `8a76d8d831b930427cd9476f6d68912958190ea42ad4875a1d0a205866810dbb` |
| `GOLDEN_ZERO_PAYLOAD` | 52 | `10.0.0.1:40000 -> 10.0.0.2:443`, seq 5, tsval 1000, TS option, empty payload | `0d3ecb637ce3af88a53f73b68e6d0471a0540c23783ebd1ccdd0920351a290a0` |
| `GOLDEN_PLAN_FRAME` | 75 | planned frame input: `10.1.2.3:40001 -> 10.4.5.6:443`, seq `ffffffeb`, ack `11223344`, tsval 0, TS `00000000`, MD5 `00..0f`, payload `abc` | `30cb7e3ef79e31ae38be6a93d48dc18641ec8685442d5d96f74403dcd95e7389` |
| `GOLDEN_FAKE_FRAME0` | 76 | same planned tuple as above, payload `AHOV` (pattern bytes `0x41 + i*7`, i=0..3) | `c78a40937d5bfd707b9939326431293cdeb386d5f498e48787485a8507862d36` |

`GOLDEN_PLAN_FRAME` / `GOLDEN_FAKE_FRAME0` exercise the plan-to-frame path:
`d2_raw_plan_frame()` applies the stage deltas (`tcp_seq=-5`, `tcp_ts=-1000`),
MD5 option bytes injected from the test RNG, and produces bytes identical to
the Python reference.  The C test also checks independent IPv4/TCP checksum
folding over valid frames and the 1192-byte maximum frame (both options +
1120-byte payload) against the reference builder.

## Other test fixtures and reference data provenance

- `HELLO_WWW` (82-byte TLS ClientHello, SNI `www.example.com`) is the frozen
  PR-4 golden fixture already committed in `tests/d2_flightmatch.c` (original
  FIRC PR-4 test data, GPLv3); `tests/d2rawmatch.c`, `d2_raw_enginematch.c`,
  and the raw fixture validation reuse those bytes.
- `HTTP_REQ` (`GET / HTTP/1.1\r\nHost: example.com\r\n\r\n`) and `SUFFIX_STR`
  in `d2_raw_enginematch.c` / `d2rawmatch.c` are original FIRC test data.
- All fake syscall tables, synthetic IR layouts (`rir_*`, `d2_testir.h`
  builders), deterministic assets (`tag + i*7` patterns and the 36-byte raw
  exec blob), expected state values, and fake raw/io/ledger/clock/RNG harness
  code in `tests/d2rawmatch.c`, `tests/d2capsmatch.c`,
  `tests/d2_raw_enginematch.c`, and harness Python files were authored for
  FIRC PR-5.
- `rawcap.py`'s raw-plan reference and wire verifier are independent Python
  implementations of the frozen `d2raw.h` rules for `d2_raw_exec.snap`
  (fake blob, `tcp_seq=-1000`, multisplit `1,midsld`, chunk 1120, window 502,
  flags PSH|ACK, inherited TTL/addresses/ports, TS option iff negotiated); no
  production C is imported.  Its selftest includes synthetic positive and
  negative mutation cases (original prefix before fake, swapped real slices,
  bad checksum, window probe, wrong window, passthrough with/without fake).
- `tests/fixtures/manifest.txt` is the machine-readable record checked by
  unit/harness tests (computed SHA-256 of each fixture must match; selftest
  also checks `d2_raw_exec.snap` manifest ID).  Regenerate and re-commit all
  fixture files and manifest only after an intentional PR-1 wire/descriptor/D1
  change (the generator requires LP64 host struct sizes for the `d2_set512`
  boundary tune).

## Known scope gap (not claimed complete)

The raw plan model deliberately rejects a single profile that combines
`tlsrec`/`split` with raw stages (`UNSUPPORTED`) because the plan model has no
rewritten TLS header store and the repair-queue prefix/replacement length
contract for that case is not defined.  ENGINE task 5.5 mentions `tlsrec`
before raw operations and complex PR-1 strategies may combine them; that
remains an open architecture gap and is **not claimed complete** by PR-5.
Mixed IRs with separate flow-only and raw-only profiles are supported, but
whole-IR raw capabilities are required and IPv6 raw-required/mixed flows take
clean `not_applicable` passthrough before mutation.  No raw UDP/QUIC/IPv6
execution, Auto D2/policy/learner/frontend behavior, or PR-6/PR-7/S9
acceptance/performance claim is made here.

## Documentation and stale-claim cleanup

This refresh replaces the earlier S7/S8-only partial status wording with the
final PR-5 state: the raw core is wired into production
`tunvless`, the backend statically accepts raw/mixed D2, the executable
fixture and privileged raw netns harness are present and wired into CI, and
the reported verification counts are recorded in `PR-5-TEST-MATRIX.md` as
reported/source-level context rather than rerun claims.  The three PR-5 docs
are the only files changed by the final docs-only commit; the code/test/
fixture/harness/workflow tree remains at `dabb3fb`.
