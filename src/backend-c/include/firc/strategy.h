#ifndef FIRC_STRATEGY_H
#define FIRC_STRATEGY_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "firc/err.h"
#include "firc/strategy_ir.h"
#include "firc/strategy_limits.h"

/* External Desync2 document identity. */
#define FIRC_STRATEGY_FORMAT "firc.strategy/v1"
#define FIRC_STRATEGY_ENGINE_DESYNC2 "desync2"
#define FIRC_D2_SCHEMA "desync2/v1"

#define FIRC_STRATEGY_ID_PREFIX_D1 "d1:"
#define FIRC_STRATEGY_ID_PREFIX_D2 "d2:"
#define FIRC_STRATEGY_ID_LEN 67u /* 3-byte prefix + 64 hex digits */
#define FIRC_STRATEGY_ID_BUF (FIRC_STRATEGY_ID_LEN + 1u)

typedef enum firc_strategy_engine {
    FIRC_ENGINE_DESYNC1 = 1,
    FIRC_ENGINE_DESYNC2 = 2
} firc_strategy_engine_t;

typedef enum firc_strategy_source {
    FIRC_SOURCE_BUILTIN_D1 = 1,
    FIRC_SOURCE_EXTERNAL_D2 = 2
} firc_strategy_source_t;

/*
 * Structured failure classification carried by every PR-1 error result.
 *
 *   DOC_LIMIT  per-document error: D2 schema/structural errors, malformed
 *              JSON/metadata, per-strategy 64 KiB resident limit, per-document
 *              serialized/canonical/IR limits, or a malformed snapshot entry.
 *   SET_LIMIT  aggregate set/snapshot limit: >32 D2 documents, >103 entries,
 *              >512 KiB accounted D2 set, >2 MiB aggregate serialized/metadata,
 *              or admission/set-level exceedance.
 *   DUPLICATE  duplicate ID or identity/canonical collision (single add or
 *              batch load).  Per-source in batch results.
 *   OTHER      allocation failure, invalid API argument, or internal integrity
 *              error not attributable to document vs set limits.
 *
 * Callers must branch on this enum (or the firc_err_t code) and never parse
 * `why`; `field`/`why` remain human-readable diagnostics.
 */
typedef enum firc_strategy_error_kind {
    FIRC_STRATEGY_ERROR_NONE = 0,
    FIRC_STRATEGY_ERROR_DOC_LIMIT = 1,
    FIRC_STRATEGY_ERROR_SET_LIMIT = 2,
    FIRC_STRATEGY_ERROR_DUPLICATE = 3,
    FIRC_STRATEGY_ERROR_OTHER = 4
} firc_strategy_error_kind_t;

typedef struct firc_strategy_error {
    firc_strategy_error_kind_t kind;
    char field[FIRC_STRATEGY_ERR_FIELD_MAX];
    char why[FIRC_STRATEGY_ERR_WHY_MAX];
} firc_strategy_error_t;

/* Clears kind/field/why; safe with NULL. */
void firc_strategy_error_clear(firc_strategy_error_t *err);

/* Sets kind/field/why from sanitized C strings; safe with NULL. */
void firc_strategy_error_set(firc_strategy_error_t *err, firc_strategy_error_kind_t kind,
                             const char *field, const char *why);

/* Stable machine-readable name of an error kind ("none", "doc_limit", ...). */
const char *firc_strategy_error_kind_str(firc_strategy_error_kind_t kind);

/*
 * Compact built-in Desync1 descriptor.  Only identity/protocol/slot live here;
 * the Desync1 profile text, stages and blobs stay in the tunvless sources and
 * are never copied into fircd or into external files.
 */
typedef struct firc_d1_descriptor {
    uint8_t protocols;  /* FIRC_PROTO_TCP or FIRC_PROTO_QUIC */
    uint8_t slot;       /* 0 no-op, 1..45 TCP; 0 no-op, 1..24 QUIC */
    uint8_t digest[32]; /* SHA-256 of canonical Desync1 definition + protocol */
} firc_d1_descriptor_t;

/* Build-time generated Desync1 descriptor provider. */
size_t firc_d1_builtin_count(void);
const firc_d1_descriptor_t *firc_d1_builtin_at(size_t index);

/*
 * Exact protocol applicability for one flow kind (pass one single bit:
 * FIRC_PROTO_TCP, FIRC_PROTO_UDP or FIRC_PROTO_QUIC).  QUIC-only strategies do
 * not match generic UDP and generic UDP strategies do not match QUIC.
 */
bool firc_strategy_protocol_covers(uint32_t strategy_protocols, uint32_t flow_protocol_bit);

/* Full metadata validation before any use of name/description/tags. */
bool firc_strategy_metadata_valid(const char *name, const char *description,
                                  char *const *tags, size_t n_tags);

/*
 * Compiled external Desync2 strategy.
 *
 * All owned allocations are exact-sized; the IR is one compact allocation.
 * canonical/canonical_len are the exact canonical semantic bytes hashed into
 * id_digest; metadata and local asset names are absent.
 * firc_d2_strategy_resident_bytes() reports the unified conservative accounted
 * bytes (see firc/strategy_limits.h) used by compile, catalog and snapshots.
 */
typedef struct firc_d2_strategy {
    char id[FIRC_STRATEGY_ID_BUF];
    uint8_t id_digest[32];
    uint32_t protocols;
    char *name;
    char *description;
    size_t n_tags;
    char **tags;
    uint8_t *canonical;
    size_t canonical_len;
    firc_d2_ir_t *ir;
} firc_d2_strategy_t;

/*
 * Strictly validates and compiles one firc.strategy/v1 JSON document.
 * Input length is checked against the serialized limit before copying or cJSON
 * DOM allocation; the JSON/asset/build workspace is bounded by that limit and
 * builder growth is rejected against the per-strategy resident budget before
 * allocation.  The unified accounted per-strategy bytes are checked before
 * allocating the canonical bytes and strategy object.
 * FIRC_ERR_INVAL/FIRC_ERR_LIMIT/FIRC_ERR_NOMEM on failure with err filled.
 * Document schema/parse/structural/per-document limit failures carry kind
 * FIRC_STRATEGY_ERROR_DOC_LIMIT; allocation failures (NOMEM) carry
 * FIRC_STRATEGY_ERROR_OTHER; invalid API arguments (out == NULL, or
 * body == NULL with any len) return FIRC_ERR_INVAL with kind OTHER.  A
 * non-NULL zero-length body is an empty JSON document (DOC_LIMIT/INVAL).
 * Failures stay atomic (no partial outputs/leaks).
 * On success *out is malloc'd and must be released with firc_d2_strategy_free.
 */
firc_err_t firc_d2_strategy_compile(const char *body, size_t len, firc_d2_strategy_t **out,
                                    firc_strategy_error_t *err);

/*
 * Integrity check for a compiled strategy: metadata, ID string, resident
 * limit, canonical bytes/IR match, and IR validation.
 * FIRC_ERR_PROTO with why on mismatch.
 */
firc_err_t firc_d2_strategy_verify(const firc_d2_strategy_t *strategy, char *why, size_t why_cap);
void firc_d2_strategy_free(firc_d2_strategy_t *strategy);

/*
 * Unified conservative resident accounting (see firc/strategy_limits.h).
 *
 * firc_d2_metadata_alloc_bytes: exact requested allocation bytes for one owned
 * metadata copy (name/description NUL-terminated strings, tag pointer array
 * when n_tags>0, and tag strings).
 * firc_d2_strategy_accounted_bytes: conservative per-strategy accounted bytes
 * from metadata/canonical/IR sizes; used identically by compile, catalog,
 * snapshot encode/decode and the snapshot reserve estimate.
 * firc_d2_set_accounted_bytes: unified D2-set accounting for d2_count
 * strategies (0 when d2_count==0; adds the documented container/pointer-array
 * allowance once otherwise).
 * firc_strategy_entry_overhead_bytes: max catalog/snapshot entry struct size
 * used by the per-strategy accounting formula.
 * firc_d2_strategy_resident_bytes: accounted per-strategy bytes of a compiled
 * strategy (upper bound of its requested allocations; counts metadata twice
 * and includes entry overhead so it is representation-independent).
 */
size_t firc_d2_metadata_alloc_bytes(const char *name, const char *description,
                                    char *const *tags, size_t n_tags);
size_t firc_d2_strategy_accounted_bytes(size_t metadata_alloc_bytes, size_t canonical_len,
                                        size_t ir_resident_bytes);
size_t firc_d2_set_accounted_bytes(size_t d2_count, size_t strategy_accounted_sum);
size_t firc_strategy_entry_overhead_bytes(void);
size_t firc_d2_strategy_resident_bytes(const firc_d2_strategy_t *strategy);

/*
 * Unified read-only catalog over built-in Desync1 descriptors and external
 * Desync2 documents.  Entries are immutable and sorted by ID, so iteration is
 * deterministic and independent of document insertion/file order.
 *
 * Resource contract (see firc/strategy_limits.h): 71 D1 entries, 32 external
 * D2 documents, 103 entries total, 64 KiB resident per D2 strategy, 512 KiB
 * resident D2 set, 2 MiB serialized catalog/snapshot data and metadata.
 * Limit errors and allocation failures are atomic: the catalog keeps its
 * previous valid state, and failed additions publish nothing.
 *
 * entry->handle:
 *   FIRC_SOURCE_BUILTIN_D1 -> const firc_d1_descriptor_t * (catalog-owned static)
 *   FIRC_SOURCE_EXTERNAL_D2 -> const firc_d2_strategy_t * (catalog-owned)
 */
typedef struct firc_strategy_entry {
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
    const void *handle;
} firc_strategy_entry_t;

typedef struct firc_strategy_catalog firc_strategy_catalog_t;

firc_strategy_catalog_t *firc_strategy_catalog_new(void);
void firc_strategy_catalog_free(firc_strategy_catalog_t *catalog);

/* Adds all 71 built-in Desync1 descriptors atomically (rolls back on failure). */
firc_err_t firc_strategy_catalog_add_builtin_d1(firc_strategy_catalog_t *catalog,
                                                firc_strategy_error_t *err);

/*
 * Adds one compiled external D2 strategy.  On success the catalog takes
 * ownership of strategy; on failure the caller keeps ownership and the catalog
 * is unchanged.  A duplicate ID returns FIRC_ERR_EXIST for identical content
 * and FIRC_ERR_PROTO for an integrity/collision failure.
 */
firc_err_t firc_strategy_catalog_add_d2(firc_strategy_catalog_t *catalog, firc_d2_strategy_t *strategy,
                                        const char *source_name, firc_strategy_error_t *err);

/* Compiles and adds one external D2 JSON document; catalog owns it on success. */
firc_err_t firc_strategy_catalog_add_d2_json(firc_strategy_catalog_t *catalog, const char *body,
                                             size_t len, const char *source_name,
                                             firc_strategy_error_t *err);

size_t firc_strategy_catalog_count(const firc_strategy_catalog_t *catalog);
const firc_strategy_entry_t *firc_strategy_catalog_at(const firc_strategy_catalog_t *catalog, size_t index);
const firc_strategy_entry_t *firc_strategy_catalog_find(const firc_strategy_catalog_t *catalog,
                                                        const char *id);

/*
 * Conservative accounted resident bytes:
 *   d2_resident_bytes: unified D2-set accounting (same value as the decoded
 *     snapshot of the same D2 content; bounded by 512 KiB);
 *   resident_bytes: upper bound of the whole catalog's requested allocations
 *     (root struct + pointer array capacity + all D1/D2 entries, including
 *     duplicated entry metadata and D2 strategy accounting).
 */
size_t firc_strategy_catalog_d2_resident_bytes(const firc_strategy_catalog_t *catalog);
size_t firc_strategy_catalog_resident_bytes(const firc_strategy_catalog_t *catalog);

/*
 * Ordered external D2 source list for atomic full catalog load (PR-1 contract).
 * `source_name` is an optional diagnostic label and never affects ordering.
 */
typedef struct firc_strategy_d2_source {
    const char *body;
    size_t len;
    const char *source_name;
} firc_strategy_d2_source_t;

/* Per-source result of firc_strategy_catalog_load_d2_batch(). */
typedef struct firc_strategy_source_result {
    firc_err_t error;                   /* FIRC_OK if this source compiled */
    firc_strategy_error_kind_t kind;    /* NONE on OK; DOC_LIMIT/DUPLICATE/... */
    bool valid;                         /* compiled successfully */
    bool staged;                        /* published by a successful batch load */
    char id[FIRC_STRATEGY_ID_BUF];      /* resolved D2 ID when valid */
    char field[FIRC_STRATEGY_ERR_FIELD_MAX];
    char why[FIRC_STRATEGY_ERR_WHY_MAX];
} firc_strategy_source_result_t;

/*
 * Atomic full catalog load from an ordered list of D2 JSON documents.
 *
 * All sources are compiled and staged in private memory before publication.
 * results (optional, source_count entries) receives an explicit per-source
 * classification for every source; errors are never silently skipped.
 * Duplicate/collision groups are detected on staged strategies sorted by
 * ID/digest, so diagnostics and the overall outcome do not depend on source
 * order.  If any source has a per-document error (schema/DOC_LIMIT/DUPLICATE/
 * collision), or any aggregate limit is exceeded (SET_LIMIT: 32 D2 documents,
 * 103 entries, 512 KiB accounted D2 set, 2 MiB aggregate metadata/serialized),
 * the load fails with kind DOC_LIMIT/DUPLICATE/SET_LIMIT respectively and the
 * catalog is left completely unchanged (existing D1 and prior state remain).
 * On FIRC_OK all staged strategies are merged atomically and owned by catalog;
 * results[i].staged is true for each published source.
 */
firc_err_t firc_strategy_catalog_load_d2_batch(firc_strategy_catalog_t *catalog,
                                               const firc_strategy_d2_source_t *sources,
                                               size_t source_count,
                                               firc_strategy_source_result_t *results,
                                               firc_strategy_error_t *err);

#endif /* FIRC_STRATEGY_H */
