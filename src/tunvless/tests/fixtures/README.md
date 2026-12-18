# Desync2 snapshot test fixtures (PR-4/5 S1)

These are verbatim PR-1 `FIRCSN01` snapshot bytes consumed by the JSON-free
`tunvless` Desync2 bootstrap tests (`tests/d2_registrymatch.c`).  `tunvless`
and its tests never compile or link cJSON, libyaml or the strategy compiler;
they only read these committed binary files.

## Provenance

Generated once from the full PR-1 catalog/D2 compiler by
`src/backend-c/tools/gen_snapshot_fixture.c`:

```sh
make -C src/backend-c fixtures
```

The generator:

- adds all 71 built-in Desync1 descriptors from the build-time generated D1
  provider (real `dsy_golden`/`dsy_qgolden` sources, no D1 profile/blob text in
  the table);
- compiles fixed strict `firc.strategy/v1` D2 documents through the PR-1
  catalog (`src/backend-c/src/strategy/{d2,ir,catalog,snapshot_encode,...}.c`);
- calls `firc_strategy_snapshot_encode()` and writes the exact encoded bytes
  plus `manifest.txt` containing each file's SHA-256, byte size, entry counts
  and D2 strategy ID (for `d2_set512.snap` the first of its 32 deterministic
  D2 IDs);
- validates the `d2_raw_exec.snap` fixture's compiled IR before writing it
  (requirements `0x0f`, raw-only TCP/TLS-ClientHello port-443 profile, fake
  blob asset + consuming `multisplit` positions `1,midsld`).  The generator is
  deterministic; regenerating all four fixtures reproduces the existing
  `d2_flow.snap`, `d2_raw.snap` and `d2_set512.snap` bytes unchanged.
  `make -C src/backend-c fixtures` writes all fixtures into
  `src/tunvless/tests/fixtures/`.

Fixtures:

| File | Contents | D2 ID(s) | SHA-256 |
| --- | --- | --- | --- |
| `d2_flow.snap` | 71 D1 entries + one flow-only D2 strategy (`split`) | `d2:576731815bd93a9821df09fdc2fe73c71bbe824e2cde85ef33ffba5d960039bd` | `7c87b89b7fc1e1b414226696d96ebf084ae1754fe9c74d8af28702aca44930a4` |
| `d2_raw.snap` | 71 D1 entries + one raw-requirement D2 strategy (`fake` with small blob) | `d2:bf5c94cbc78edabeda3780588f7ca0eae63220cb7b8723c7365833bb078a8a87` | `75f3b35efac886b2031a6ae9b92c0a38f7c28605ec836042272856f3a982275f` |
| `d2_raw_exec.snap` | 71 D1 entries + one executable consuming raw D2 strategy (TLS ClientHello on port 443: `fake` blob with `tcp_seq=-1000` + `multisplit` positions `1,midsld`) | `d2:2f8684c8b881bc8e63b9ef48819cd7ad557245458cbef8fe21004a43d4867b9d` | `a3b9d50d0369faa0e33ae99b804d4cc735b179c07eb0c7d408b2ea27a0298d66` |
| `d2_set512.snap` | 103 entries: 71 D1 + 32 D2 `fake` strategies; D2 set exactly 524,288 bytes (512 KiB), full decoded snapshot resident 551,280 bytes (>512 KiB) | first: `d2:0777228f3348d62b138e240799924337b7841c4077efc97df8717266daca4ca6`; last: `d2:fc336dcad195f11656c1cf8c5e9685938b2c3f6fd73943c6e9d7e9be3dd95375` | `3a2454c4267f334fb3c60316a4d06b0b9c4d2d57a4ca8029d2adfabef45f768a` |

`d2_raw_exec.snap` is the PR-5 executable raw fixture used by the privileged
raw netns harness (`tests/desync2/run-raw-netns.sh`) and manual raw boot
checks.  It has 72 entries (71 D1 + 1 D2), 13,590 bytes, manifest SHA-256
`a3b9d50d0369faa0e33ae99b804d4cc735b179c07eb0c7d408b2ea27a0298d66`.  Its D2
strategy:

- metadata name `Fixture Raw Exec`, tags `["fixture","raw","exec"]`;
- one deterministic 36-byte asset (`hex:160303001f0100001b0303f0f1...000000`)
  forming a fake TLS ClientHello record;
- one authoritative TCP profile: port `443`, payload `tls_client_hello`
  (HTTP on 443 and TLS on other ports are clean `not_applicable` passthrough);
- stages: `{"kind":"fake","blob":"blob","tcp_seq":-1000}` (non-consuming,
  fake frame sequence offset `-1000` keeps it outside the real server's
  initial receive window so it never corrupts the reassembled stream while a
  passive observer sees it first) followed by `{"kind":"multisplit",
  "pos":"1,midsld"}` (NODROP clear -> consuming stage that replaces the
  ClientHello prefix and stops the chain);
- no `tcp_ts`, `tcp_md5`, `delay`, `repeats`, `seqovl`, `blob` on multisplit
  or pattern assets, so TCP timestamps are not required by the plan and the
  outcome is deterministic;
- whole-IR requirements are `FLOW_STREAM | RAW_IPV4 | TCP_REPAIR_SENDQ |
  REPAIR_NO_WP == 0x0f`; `d2_raw_ir_check()` returns OK (consuming); a
  single-record ClientHello with SNI `www.example.com` yields a 4-frame plan
  (1 fake asset frame + 3 input slices at cuts `1` and `midsld`, e.g.
  `HELLO_WWW` 82 bytes -> slices 1/67/14 and `consumed=82`, or the
  `d2netlib` 76-byte ClientHello -> slices 1/67/8 and `consumed=76`), with
  plan metadata 128 bytes (`<= 16 KiB`) and no `NEEDS_TS` flag.

The fixture was generated with the same scratch-built generator as the other
fixtures (compiled with the backend-c `FIXTURE_GEN` source list in an Alpine
aarch64 Linux VM scratch directory) and validated with a scratch JSON-free C
program linked against `d2registry`/`d2flight`/`d2raw`: `d2_registry_load_bytes`
decodes 72 entries with all accounting equal to the estimate, manual-ID
validation reports requirements `0x0f`, `d2_raw_ir_check()` returns
`D2_RAW_PLAN_OK`, and `d2_raw_plan_build()` returns `D2_RAW_PLAN_OK` with a
consuming prefix for both the frozen `HELLO_WWW` and the `d2netlib` ClientHello
on port 443 (and `NOT_APPLICABLE` for port 8443 or HTTP payloads).  The
`d2_raw.snap` fake-only fixture remains the non-consuming startup-refusal
fixture and is unchanged.

`d2_set512.snap` is the PR-4/5 S1 boundary regression fixture: PR-1 caps the
accounted D2 set at 512 KiB and each D2 strategy at 64 KiB, not the full decoded
snapshot resident bytes (which include D1 descriptors/containers/overhead).
The generator asserts `firc_strategy_catalog_d2_resident_bytes()` is exactly
524,288 and that the encoded snapshot estimate has 103 entries, 32 D2 documents,
`d2_resident_bytes == 524288`, and `resident_bytes > 512 KiB`.  Its asset length
(15,413 hex bytes per strategy) is tuned for LP64 PR-1 accounting; on ILP32 the
same bytes remain valid within the set limit (accounting structs are smaller)
but are not exactly at the 512 KiB boundary.

`manifest.txt` is the machine-readable record checked by the unit test
(computed SHA-256 of each fixture must match).  Regenerate and re-commit all
fixture files and manifest only after an intentional PR-1 wire/descriptor/D1
change (the generator requires LP64 host struct sizes for the boundary tune).
