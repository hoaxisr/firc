# Desync2 netns harness snapshot fixture (`d2_tlsrec.snap`)

`d2_tlsrec.snap` is a verbatim PR-1 `FIRCSN01` snapshot consumed only by the
netns flow harness (`tests/desync2/run-netns.sh`, via inherited FD 198).  It is
not read by production `tunvless`, which never parses JSON or links the
strategy compiler.

The fixture is generated from `d2_tlsrec.json` (shown in this directory) by
the same PR-1 catalog/D2 compiler/snapshot encoder used for
`tests/fixtures/*.snap` (`src/backend-c/tools/gen_snapshot_fixture.c`):

1. `firc_strategy_catalog_new()`
2. `firc_strategy_catalog_add_builtin_d1()` (all 71 built-in Desync1 descriptors)
3. `firc_strategy_catalog_add_d2_json()` with the exact JSON document
4. `firc_strategy_snapshot_encode()` written byte-for-byte

The scratch generator was compiled from the same sources as the backend
`build/host/gen/gen_snapshot_fixture` target and was not committed (no
production/backend C was modified).  The committed snapshot was re-verified
with `d2_registry_load_bytes()` / `d2_registry_validate_manual_id()`:
72 entries, 1 D2 document, D2 strategy requirement `FLOW_STREAM` (`0x1`,
flow-only), profile payload `tls_client_hello`, port range `443`, one `tlsrec`
stage with positions `sni+1,midsld`.

| File | Bytes | Entries | D2 docs | D2 ID | SHA-256 |
| --- | --- | --- | --- | --- | --- |
| `d2_tlsrec.snap` | 13427 | 72 | 1 | `d2:0e11c5f0606d3a05aa99e5975017f0a867f6c8a526a4c6a12f11c303793abce5` | `e733923d805b1e5c825186da30bd860779ab03d088d9ec45d38d3c1909496095` |

Why this strategy:

- `tlsrec` with anchored-only positions (`sni+1,midsld`) resolves to two cuts
  for a ClientHello whose SNI has a dot (`www.example.com`), producing three
  valid TLS records whose reassembled handshake bytes equal the original
  ClientHello (and whose record version bytes are copied from the first
  original record).
- With no SNI, neither anchored token resolves, so there are zero cuts and the
  flow is clean `not_applicable` passthrough (observable because the original
  record framing is preserved).
- Restricting the profile to port 443 and payload `tls_client_hello` makes
  HTTP requests on 443 or TLS on 8443 clean "no matching profile" passthrough
  cases.

`tests/fixtures/d2_flow.snap` (split `1,midsld`, all TCP) and
`tests/fixtures/d2_raw.snap` (raw-requirement `fake`) remain unmodified and are
used for split/relay/passthrough/bad-config tests.
