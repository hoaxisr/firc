#ifndef FIRC_STRATEGY_SNAPSHOT_H
#define FIRC_STRATEGY_SNAPSHOT_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "firc/err.h"
#include "firc/strategy.h"
#include "firc/strategy_ir.h"
#include "firc/strategy_limits.h"

/*
 * Versioned binary snapshot contract for passing the unified strategy catalog
 * and compiled Desync2 IR from fircd to tunvless (transport is PR-2/PR-4).
 *
 * There are three independent versions / identities:
 *   - strategy ID (d1:/d2: + SHA-256 of canonical semantic definition):
 *     permanent; used for config and policy memory keys;
 *   - IR schema version (FIRC_D2_IR_SCHEMA_VERSION): semantic schema;
 *   - snapshot transport ABI (FIRC_STRATEGY_SNAPSHOT_ABI_VERSION) and
 *     IR wire ABI (FIRC_D2_IR_ABI_VERSION): packaging only.  Repackaging an
 *     entry without changing its behavior/ID must not change its strategy ID
 *     or invalidate learned statistics.
 *
 * All multi-byte integers are little-endian.  Entries are sorted strictly by
 * ID.  Resource limits come from firc/strategy_limits.h: <= 103 entries,
 * <= 32 external D2 documents, <= 2 MiB total serialized snapshot bytes,
 * <= 64 KiB resident per D2 strategy and <= 512 KiB resident for the D2 set in
 * each decoded snapshot.  Errors (including limit exhaustion and allocation
 * failure) are atomic and free all partial state.
 *
 * Header (56 bytes):
 *   0..7   "FIRCSN01"
 *   8..9   u16 snapshot ABI version (1)
 *   10..11 u16 flags (0)
 *   12..15 u32 total length including header
 *   16..19 u32 entry count
 *   20..23 u32 external D2 document count
 *   24..55 SHA-256 of the body (bytes after the 56-byte header)
 *
 * Body entries, in strictly ascending ID order:
 *   u8 source (1 builtin-d1, 2 external-d2)
 *   u8 engine (1 desync1, 2 desync2)
 *   u8 valid (0/1)
 *   u8 compatible (0/1)
 *   u32 protocols bitmask
 *   u8 id_len (must be 67) + id bytes
 *   u8 id_digest[32]
 *   u16 unavailable_len + bytes
 *   u16 name_len + bytes
 *   u16 description_len + bytes
 *   u8 tag_count + repeated { u16 tag_len + bytes }
 *   D1: u8 d1_protocols, u8 d1_slot
 *   D2: u32 canonical_len + canonical bytes, u32 ir_len + encoded IR bytes
 */

#define FIRC_STRATEGY_SNAPSHOT_MAGIC "FIRCSN01"
#define FIRC_STRATEGY_SNAPSHOT_MAGIC_LEN 8u
#define FIRC_STRATEGY_SNAPSHOT_ABI_VERSION 1u
#define FIRC_STRATEGY_SNAPSHOT_HEADER_LEN 56u

typedef struct firc_snapshot_entry {
    char id[FIRC_STRATEGY_ID_BUF];
    uint8_t id_digest[32];
    firc_strategy_engine_t engine;
    firc_strategy_source_t source;
    uint32_t protocols;
    bool valid;
    bool compatible;
    char unavailable_reason[FIRC_STRATEGY_UNAVAILABLE_MAX];
    char *name;
    char *description;
    size_t n_tags;
    char **tags;
    firc_d1_descriptor_t d1; /* valid when source == FIRC_SOURCE_BUILTIN_D1 */
    uint8_t *canonical;      /* D2 only, exact-size malloc'd */
    size_t canonical_len;
    firc_d2_ir_t *ir;        /* D2 only, compact malloc'd IR */
} firc_snapshot_entry_t;

typedef struct firc_snapshot {
    uint16_t abi_version;
    size_t count;
    firc_snapshot_entry_t *entries;
} firc_snapshot_t;

/*
 * Serializes a catalog immutable snapshot into an exact-size malloc'd buffer
 * (caller frees).  Optional err receives the structured reason on failure
 * (DOC_LIMIT for malformed/catalog/entry/per-strategy errors, SET_LIMIT for
 * count/D2-set/serialized aggregate limits); *out is NULL and *out_len is 0
 * on failure.  Size/limit validation happens before the single exact output
 * allocation; no temporary full-snapshot copy or workspace is allocated.
 */
firc_err_t firc_strategy_snapshot_encode(const firc_strategy_catalog_t *catalog,
                                         uint8_t **out, size_t *out_len,
                                         firc_strategy_error_t *err);

/*
 * Strictly decodes and validates a snapshot (magic/ABI/length/hash, ordering,
 * metadata, ID/digest consistency, compact IR decode/re-validation, canonical
 * definition match and resident/serialized limits).  A zero-allocation
 * preflight validates structure and the aggregate 512 KiB accounted D2-set
 * budget before any output allocation; decode then allocates only the returned
 * objects (bounded decode workspace, FIRC_STRATEGY_DECODE_WORKSPACE_MAX_BYTES).
 * On failure *out is zeroed and all partial allocations are freed.  On success
 * release with firc_snapshot_free.
 */
firc_err_t firc_strategy_snapshot_decode(const uint8_t *data, size_t len,
                                         firc_snapshot_t *out,
                                         firc_strategy_error_t *err);

void firc_snapshot_free(firc_snapshot_t *snapshot);

/* Conservative accounted resident bytes of decoded snapshot / unified D2 set. */
size_t firc_snapshot_d2_resident_bytes(const firc_snapshot_t *snapshot);
size_t firc_snapshot_resident_bytes(const firc_snapshot_t *snapshot);

/*
 * Zero-allocation reservation estimate for a serialized PR-1 snapshot.
 * Validates the snapshot with the same preflight as decode and reports the
 * conservative accounted resident bytes of the decoded registry (`resident_bytes`
 * and unified `d2_resident_bytes`), counts and serialized length.  This is the
 * single PR-1 reserve-estimate primitive for fircd/supervisor admission
 * (B-4) before spawn/decode; returns FIRC_ERR_LIMIT with kind SET_LIMIT for
 * aggregate exceedance and kind DOC_LIMIT for per-entry/schema failures.
 */
typedef struct firc_snapshot_reserve {
    size_t resident_bytes;
    size_t d2_resident_bytes;
    size_t entries;
    size_t d2_documents;
    size_t serialized_bytes;
} firc_snapshot_reserve_t;

firc_err_t firc_strategy_snapshot_estimate(const uint8_t *data, size_t len,
                                           firc_snapshot_reserve_t *out,
                                           firc_strategy_error_t *err);

#endif /* FIRC_STRATEGY_SNAPSHOT_H */
