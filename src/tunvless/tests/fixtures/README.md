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
  D2 IDs).

Fixtures:

| File | Contents | D2 ID(s) | SHA-256 |
| --- | --- | --- | --- |
| `d2_flow.snap` | 71 D1 entries + one flow-only D2 strategy (`split`) | `d2:576731815bd93a9821df09fdc2fe73c71bbe824e2cde85ef33ffba5d960039bd` | `7c87b89b7fc1e1b414226696d96ebf084ae1754fe9c74d8af28702aca44930a4` |
| `d2_raw.snap` | 71 D1 entries + one raw-requirement D2 strategy (`fake` with small blob) | `d2:bf5c94cbc78edabeda3780588f7ca0eae63220cb7b8723c7365833bb078a8a87` | `75f3b35efac886b2031a6ae9b92c0a38f7c28605ec836042272856f3a982275f` |
| `d2_set512.snap` | 103 entries: 71 D1 + 32 D2 `fake` strategies; D2 set exactly 524,288 bytes (512 KiB), full decoded snapshot resident 551,280 bytes (>512 KiB) | first: `d2:0777228f3348d62b138e240799924337b7841c4077efc97df8717266daca4ca6`; last: `d2:fc336dcad195f11656c1cf8c5e9685938b2c3f6fd73943c6e9d7e9be3dd95375` | `3a2454c4267f334fb3c60316a4d06b0b9c4d2d57a4ca8029d2adfabef45f768a` |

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
