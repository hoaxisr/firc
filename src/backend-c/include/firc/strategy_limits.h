#ifndef FIRC_STRATEGY_LIMITS_H
#define FIRC_STRATEGY_LIMITS_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/*
 * Central resource contract for the Desync2 strategy registry.
 *
 * All modules must use the check functions below rather than open-coding
 * comparisons against these constants.
 */

/* Catalog composition. */
#define FIRC_STRATEGY_MAX_D1_ENTRIES 71u
#define FIRC_STRATEGY_MAX_D2_DOCUMENTS 32u
#define FIRC_STRATEGY_MAX_ENTRIES 103u

/* Serialized data (JSON input, canonical definition, IR wire, snapshot wire)
 * and catalog metadata. */
#define FIRC_STRATEGY_SERIALIZED_MAX_BYTES ((size_t)2u * 1024u * 1024u)

/* Resident heap representation (requested allocation bytes and capacities). */
#define FIRC_D2_STRATEGY_RESIDENT_MAX_BYTES ((size_t)64u * 1024u)
#define FIRC_D2_SET_RESIDENT_MAX_BYTES ((size_t)512u * 1024u)
#define FIRC_STRATEGY_SNAPSHOT_RESIDENT_MAX_BYTES ((size_t)512u * 1024u)

/*
 * Unified conservative resident-accounting model (PR-1).
 *
 * Every public resident byte count uses the same upper-bound model:
 *   - one compiled D2 strategy is accounted as
 *       sizeof(firc_d2_strategy_t)
 *     + max(sizeof(firc_strategy_entry_t), sizeof(firc_snapshot_entry_t))
 *     + 2 * metadata_alloc_bytes   (strategy copy + catalog entry copy)
 *     + canonical_len + compact IR resident bytes;
 *     the catalog/metadata duplication is counted conservatively so the same
 *     per-strategy number bounds compile, catalog and decoded-snapshot
 *     representations without undercounting any representation;
 *   - a non-empty D2 set is accounted as the sum of its per-strategy accounted
 *     bytes plus FIRC_D2_SET_CONTAINER_ACCOUNT_BYTES once, covering registry
 *     root structs, pointer arrays/alignments on 32-bit and 64-bit ABIs.
 * The 64 KiB per-strategy limit and the 512 KiB D2-set limit are checked
 * against these unified counts in compile, catalog add/load, snapshot
 * encode/decode and the zero-allocation snapshot estimate.
 */
#define FIRC_D2_SET_CONTAINER_ACCOUNT_BYTES ((size_t)2048u)

/*
 * Bounded transient workspace: snapshot/IR decode validate structure and the
 * aggregate resident budget in a zero-allocation pass before allocating the
 * returned objects, encode/canonicalization write directly into their exact
 * output buffer, and IR canonicalization to a digest allocates nothing.
 * No attacker-sized temporary decode workspace exists.
 */
#define FIRC_STRATEGY_DECODE_WORKSPACE_MAX_BYTES ((size_t)0u)

/* Exact canonical/IR wire upper bounds derived from the schema limits. */
#define FIRC_D2_CANONICAL_MAX_BYTES ((size_t)96u * 1024u)
#define FIRC_D2_IR_WIRE_MAX_BYTES ((size_t)64u * 1024u + 256u)

/* Desync2 schema structural bounds. */
#define FIRC_D2_MAX_PROFILES 32u
#define FIRC_D2_MAX_STAGES 16u
#define FIRC_D2_MAX_POS 16u
#define FIRC_D2_MAX_PORT_RANGES 64u
#define FIRC_D2_MAX_ASSETS 64u
#define FIRC_D2_MAX_ASSET_BYTES 60000u
#define FIRC_D2_MAX_JSON_DEPTH 32u
#define FIRC_D2_MAX_DELAY_MS 10000u
#define FIRC_D2_MAX_REPEATS 16u
#define FIRC_D2_MAX_POS_VALUE 65535
#define FIRC_D2_MAX_TCP_SEQ_TS 2147483647
#define FIRC_D2_DEFAULT_REPEATS 1u

/* Metadata, error and display buffers. */
#define FIRC_STRATEGY_NAME_MAX 128u
#define FIRC_STRATEGY_DESCRIPTION_MAX 1024u
#define FIRC_STRATEGY_TAGS_MAX 16u
#define FIRC_STRATEGY_TAG_MAX 32u
#define FIRC_STRATEGY_ASSET_NAME_MAX 32u
#define FIRC_STRATEGY_UNAVAILABLE_MAX 192u
#define FIRC_STRATEGY_ERR_FIELD_MAX 96u
#define FIRC_STRATEGY_ERR_WHY_MAX 192u

bool firc_strategy_limits_d1_entries_ok(size_t count);
bool firc_strategy_limits_d2_documents_ok(size_t count);
bool firc_strategy_limits_entries_ok(size_t count);
bool firc_strategy_limits_serialized_ok(size_t bytes);
bool firc_strategy_limits_strategy_resident_ok(size_t bytes);
bool firc_strategy_limits_d2_set_resident_ok(size_t bytes);
bool firc_strategy_limits_snapshot_resident_ok(size_t bytes);

bool firc_d2_limits_profiles_ok(size_t count);
bool firc_d2_limits_stages_ok(size_t count);
bool firc_d2_limits_positions_ok(size_t count);
bool firc_d2_limits_ports_ok(size_t count);
bool firc_d2_limits_assets_ok(size_t count);
bool firc_d2_limits_asset_bytes_ok(size_t bytes);
bool firc_d2_limits_tags_ok(size_t count);
bool firc_d2_limits_canonical_bytes_ok(size_t bytes);
bool firc_d2_limits_ir_wire_bytes_ok(size_t bytes);

#endif /* FIRC_STRATEGY_LIMITS_H */
