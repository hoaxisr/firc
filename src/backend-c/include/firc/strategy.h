#ifndef FIRC_STRATEGY_H
#define FIRC_STRATEGY_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "firc/err.h"
#include "firc/strategy_ir.h"

/* External Desync2 document identity. */
#define FIRC_STRATEGY_FORMAT "firc.strategy/v1"
#define FIRC_STRATEGY_ENGINE_DESYNC2 "desync2"
#define FIRC_D2_SCHEMA "desync2/v1"

#define FIRC_STRATEGY_ID_PREFIX_D1 "d1:"
#define FIRC_STRATEGY_ID_PREFIX_D2 "d2:"
#define FIRC_STRATEGY_ID_LEN 67u /* 3-byte prefix + 64 hex digits */
#define FIRC_STRATEGY_ID_BUF (FIRC_STRATEGY_ID_LEN + 1u)

#define FIRC_STRATEGY_NAME_MAX 128u
#define FIRC_STRATEGY_DESCRIPTION_MAX 1024u
#define FIRC_STRATEGY_TAGS_MAX 16u
#define FIRC_STRATEGY_TAG_MAX 32u
#define FIRC_STRATEGY_ASSET_NAME_MAX 32u
#define FIRC_STRATEGY_UNAVAILABLE_MAX 192u
#define FIRC_STRATEGY_ERR_FIELD_MAX 96u
#define FIRC_STRATEGY_ERR_WHY_MAX 192u

/*
 * Hard structural limits (safety bounds, not measured performance promises).
 * D1 has 71 descriptors: 45 TCP + 1 TCP no-op + 24 QUIC + 1 QUIC no-op.
 */
#define FIRC_STRATEGY_MAX_D1_ENTRIES 71u
#define FIRC_STRATEGY_MAX_D2_DOCUMENTS 32u
#define FIRC_STRATEGY_MAX_ENTRIES (FIRC_STRATEGY_MAX_D1_ENTRIES + FIRC_STRATEGY_MAX_D2_DOCUMENTS)
#define FIRC_STRATEGY_CATALOG_MAX_BYTES ((size_t)2u * 1024u * 1024u)
#define FIRC_STRATEGY_CANONICAL_MAX_BYTES ((size_t)256u * 1024u)

typedef enum firc_strategy_engine {
    FIRC_ENGINE_DESYNC1 = 1,
    FIRC_ENGINE_DESYNC2 = 2
} firc_strategy_engine_t;

typedef enum firc_strategy_source {
    FIRC_SOURCE_BUILTIN_D1 = 1,
    FIRC_SOURCE_EXTERNAL_D2 = 2
} firc_strategy_source_t;

typedef struct firc_strategy_error {
    char field[FIRC_STRATEGY_ERR_FIELD_MAX];
    char why[FIRC_STRATEGY_ERR_WHY_MAX];
} firc_strategy_error_t;

/* Fills field/why with a sanitized message; safe with NULL. */
void firc_strategy_error_clear(firc_strategy_error_t *err);

/*
 * Compact built-in Desync1 descriptor.  Only identity/protocol/slot live here;
 * the Desync1 profile text, stages and blobs stay in the tunvless sources and
 * are never copied into fircd or into external files.
 */
typedef struct firc_d1_descriptor {
    uint8_t protocols;  /* FIRC_PROTO_TCP or FIRC_PROTO_QUIC */
    uint8_t slot;       /* 1..45 for TCP, 1..24 for QUIC */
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

/*
 * Compiled external Desync2 strategy.
 *
 * canonical/canonical_len are the exact canonical semantic bytes hashed into
 * id_digest; metadata and local asset names are absent.  The typed IR contains
 * only fixed-width fields and no pointers, paths or command strings.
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
    firc_d2_ir_t ir;
} firc_d2_strategy_t;

/*
 * Strictly validates and compiles one firc.strategy/v1 JSON document.
 * FIRC_ERR_INVAL (with err filled), FIRC_ERR_LIMIT or FIRC_ERR_NOMEM on failure.
 * On success *out is malloc'd and must be released with firc_d2_strategy_free.
 */
firc_err_t firc_d2_strategy_compile(const char *body, size_t len, firc_d2_strategy_t **out,
                                    firc_strategy_error_t *err);

/*
 * Integrity check for a compiled strategy: ID string matches digest, canonical
 * bytes hash to the ID, canonical bytes match the IR, and IR validates.
 * FIRC_ERR_PROTO with why on mismatch.
 */
firc_err_t firc_d2_strategy_verify(const firc_d2_strategy_t *strategy, char *why, size_t why_cap);
void firc_d2_strategy_free(firc_d2_strategy_t *strategy);

/*
 * Unified read-only catalog over built-in Desync1 descriptors and external
 * Desync2 documents.  Entries are immutable and sorted by ID, so iteration is
 * deterministic and independent of document insertion/file order.
 *
 * Hard limits: at most 71 D1 entries, 32 external D2 documents, 103 entries
 * total, and 2 MiB accounted catalog bytes (metadata + canonical + IR wire).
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

/* Adds all 45 TCP and 24 QUIC built-in Desync1 descriptors. */
firc_err_t firc_strategy_catalog_add_builtin_d1(firc_strategy_catalog_t *catalog,
                                                firc_strategy_error_t *err);

/*
 * Adds one compiled external D2 strategy.  On success the catalog takes
 * ownership of strategy; on failure the caller keeps ownership.
 * A duplicate ID returns FIRC_ERR_EXIST for identical content and
 * FIRC_ERR_PROTO for an integrity/collision failure.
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

#endif /* FIRC_STRATEGY_H */
