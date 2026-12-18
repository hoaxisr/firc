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
- compiles one fixed strict `firc.strategy/v1` D2 document through the PR-1
  catalog (`src/backend-c/src/strategy/{d2,ir,catalog,snapshot_encode,...}.c`);
- calls `firc_strategy_snapshot_encode()` and writes the exact encoded bytes
  plus `manifest.txt` containing each file's SHA-256, byte size, entry counts
  and D2 strategy ID.

Fixtures:

| File | Contents | D2 ID | SHA-256 |
| --- | --- | --- | --- |
| `d2_flow.snap` | 71 D1 entries + one flow-only D2 strategy (`split`) | `d2:576731815bd93a9821df09fdc2fe73c71bbe824e2cde85ef33ffba5d960039bd` | `7c87b89b7fc1e1b414226696d96ebf084ae1754fe9c74d8af28702aca44930a4` |
| `d2_raw.snap` | 71 D1 entries + one raw-requirement D2 strategy (`fake` with small blob) | `d2:bf5c94cbc78edabeda3780588f7ca0eae63220cb7b8723c7365833bb078a8a87` | `75f3b35efac886b2031a6ae9b92c0a38f7c28605ec836042272856f3a982275f` |

`manifest.txt` is the machine-readable record checked by the unit test
(computed SHA-256 of each fixture must match).  Regenerate and re-commit all
three files only after an intentional PR-1 wire/descriptor/D1 change.
