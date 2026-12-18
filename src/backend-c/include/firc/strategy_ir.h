#ifndef FIRC_STRATEGY_IR_H
#define FIRC_STRATEGY_IR_H

#include <stddef.h>
#include <stdint.h>

#include "firc/err.h"
#include "firc/strategy_limits.h"

/*
 * Compact typed, pointer-free IR for Desync2 TCP strategies.
 *
 * The in-memory IR is ONE exact-sized allocation containing a small header and
 * compact pools addressed by byte offsets / indices.  Its size is proportional
 * to the actual profiles/stages/positions/ports/assets of the strategy; there
 * are no fixed 220 KiB arrays and no large stack objects.  There are no
 * pointers, paths or command strings inside the IR: offsets are relative to
 * the start of the firc_d2_ir_t allocation.
 *
 * The wire encoding is unchanged (version 1, little-endian, explicit fields),
 * so semantic IDs and golden IR bytes are stable across architectures/ABIs.
 */

#define FIRC_D2_IR_ABI_VERSION 1u
#define FIRC_D2_IR_SCHEMA_VERSION 1u
#define FIRC_D2_IR_MAGIC "FIRCIR01"
#define FIRC_D2_IR_MAGIC_LEN 8u
#define FIRC_D2_IR_HEADER_LEN 92u

/* Profile network values (schema v1 supports TCP only). */
enum firc_d2_network {
    FIRC_D2_NET_TCP = 1
};

/* Stage operations in Desync2 schema v1. */
enum firc_d2_op {
    FIRC_D2_OP_SPLIT = 1,
    FIRC_D2_OP_TLSREC = 2,
    FIRC_D2_OP_FAKE = 3,
    FIRC_D2_OP_MULTISPLIT = 4,
    FIRC_D2_OP_MULTIDISORDER = 5
};

/* Position token kinds.  "host" is an alias of "sni" and canonicalizes to SNI. */
enum firc_d2_pos_base {
    FIRC_D2_POS_NUM = 1,
    FIRC_D2_POS_SNI = 2,
    FIRC_D2_POS_MIDSLD = 3,
    FIRC_D2_POS_SNIEXT = 4,
    FIRC_D2_POS_ENDHOST = 5,
    FIRC_D2_POS_EXTLEN = 6
};

/* Profile payload filter bits. */
#define FIRC_D2_PAYLOAD_ALL 0x01u
#define FIRC_D2_PAYLOAD_TLS_CLIENT_HELLO 0x02u
#define FIRC_D2_PAYLOAD_HTTP_REQ 0x04u
#define FIRC_D2_PAYLOAD_UNKNOWN 0x08u
#define FIRC_D2_PAYLOAD_NON_ALL_MASK 0x0Eu

/* Stage flags. */
#define FIRC_D2_STAGE_FLAG_NODROP 0x01u
#define FIRC_D2_STAGE_FLAG_TCP_MD5 0x02u
#define FIRC_D2_STAGE_FLAG_MASK 0x03u

/*
 * Protocol bitmask shared by the catalog and IR.
 *
 * These bits are independent: FIRC_PROTO_TCP is TCP transport, FIRC_PROTO_UDP
 * is generic UDP transport (future Desync2 UDP profiles), and FIRC_PROTO_QUIC
 * means applicability to QUIC Initial flows only.  QUIC is not inferred from
 * UDP and UDP is not inferred from QUIC; a caller must match the exact flow
 * kind it has.  Desync2 schema v1 IR supports TCP only.
 */
#define FIRC_PROTO_TCP 0x01u
#define FIRC_PROTO_UDP 0x02u
#define FIRC_PROTO_QUIC 0x04u
#define FIRC_PROTO_KNOWN_MASK (FIRC_PROTO_TCP | FIRC_PROTO_UDP | FIRC_PROTO_QUIC)

typedef struct firc_d2_pos {
    uint8_t base;   /* enum firc_d2_pos_base */
    int32_t value;  /* literal for NUM, delta for anchored tokens */
} firc_d2_pos_t;

typedef struct firc_d2_port_range {
    uint16_t first;
    uint16_t last;
} firc_d2_port_range_t;

/* Compact records; variable-length pools live after the IR header. */
typedef struct firc_d2_stage {
    uint8_t kind;          /* enum firc_d2_op */
    uint8_t flags;         /* FIRC_D2_STAGE_FLAG_* */
    uint8_t repeats;       /* canonical 1..FIRC_D2_MAX_REPEATS */
    uint8_t pos_count;     /* 0 for fake, 1..16 otherwise */
    uint16_t delay_ms;     /* 0..FIRC_D2_MAX_DELAY_MS */
    uint16_t seqovl;       /* 0..65535 */
    int32_t tcp_seq;
    int32_t tcp_ts;
    int32_t blob_asset;    /* -1 when absent, else index into assets pool */
    int32_t pattern_asset; /* -1 when absent, else index into assets pool */
    uint32_t pos_first;    /* index into positions pool */
} firc_d2_stage_t;

typedef struct firc_d2_profile {
    uint8_t network;               /* enum firc_d2_network */
    uint8_t stage_count;           /* 1..FIRC_D2_MAX_STAGES */
    uint16_t port_range_count;     /* 0 means every port */
    uint32_t payload_mask;         /* FIRC_D2_PAYLOAD_* */
    uint32_t stage_first;          /* index into stages pool */
    uint32_t port_first;           /* index into ports pool */
} firc_d2_profile_t;

typedef struct firc_d2_asset {
    uint32_t offset; /* byte offset into the IR asset_data pool */
    uint32_t len;
    uint8_t sha256[32];
} firc_d2_asset_t;

typedef struct firc_d2_ir {
    uint16_t abi_version;
    uint16_t schema_version;
    uint32_t protocols;
    uint16_t profile_count;
    uint16_t asset_count;
    uint32_t asset_data_len;
    uint8_t id_digest[32]; /* SHA-256 of canonical definition, without "d2:" */
    uint32_t total_size;   /* exact allocation size of this IR block */
    uint32_t stage_count;
    uint32_t position_count;
    uint32_t port_count;
    uint32_t profiles_off;
    uint32_t stages_off;
    uint32_t positions_off;
    uint32_t ports_off;
    uint32_t assets_off;
    uint32_t asset_data_off;
} firc_d2_ir_t;

/*
 * Wire format (unchanged version 1; all integers little-endian):
 *   header, 92 bytes:
 *     0..7   "FIRCIR01"
 *     8..9   u16 ABI version (1)
 *     10..11 u16 schema version (1)
 *     12..15 u32 total length including header
 *     16..19 u32 protocol mask
 *     20..21 u16 profile count
 *     22..23 u16 asset count
 *     24..27 u32 asset data length
 *     28..59 SHA-256 of the canonical definition (also the strategy ID digest)
 *     60..91 SHA-256 of the body (all bytes after the header)
 *   body:
 *     assets[]:    u32 len, u32 offset, u8 sha256[32]
 *     profiles[]:  u8 network, u8 stage_count, u16 port_range_count,
 *                  u32 payload_mask, ports[] {u16 first, u16 last},
 *                  stages[] { u8 kind, u8 flags, u8 repeats, u8 pos_count,
 *                             u16 delay_ms, u16 seqovl,
 *                             u32 tcp_seq, u32 tcp_ts,
 *                             u32 blob_asset, u32 pattern_asset,
 *                             pos[] {u8 base, u32 value} }
 *     asset_data[asset_data_len] raw bytes
 */

/* Compact pool accessors; all bounds-checked and NULL for invalid indices. */
const firc_d2_profile_t *firc_d2_ir_profile(const firc_d2_ir_t *ir, uint32_t profile_index);
const firc_d2_stage_t *firc_d2_ir_stage(const firc_d2_ir_t *ir, uint32_t profile_index,
                                        uint32_t stage_index);
const firc_d2_pos_t *firc_d2_ir_pos(const firc_d2_ir_t *ir, uint32_t profile_index,
                                    uint32_t stage_index, uint32_t pos_index);
const firc_d2_port_range_t *firc_d2_ir_port(const firc_d2_ir_t *ir, uint32_t profile_index,
                                            uint32_t port_index);
const firc_d2_asset_t *firc_d2_ir_asset(const firc_d2_ir_t *ir, uint32_t asset_index);
const uint8_t *firc_d2_ir_asset_data(const firc_d2_ir_t *ir);

/* Exact allocation size of a compact IR block (0 for NULL). */
size_t firc_d2_ir_resident_bytes(const firc_d2_ir_t *ir);
void firc_d2_ir_free(firc_d2_ir_t *ir);

/* Re-checks every field, bound, layout offset, stage rule, asset ref and digest. */
firc_err_t firc_d2_ir_validate(const firc_d2_ir_t *ir, char *why, size_t why_cap);

/*
 * Serializes the canonical semantic definition (not metadata, not local asset
 * names, not asset table order) and returns its SHA-256 in digest_out, with
 * *canonical_len set to the exact canonical byte length when non-NULL.
 * When canonical_out is non-NULL, *canonical_out receives a single exact-sized
 * malloc'd copy of the exact bytes hashed (caller frees); when canonical_out is
 * NULL the digest/length preflight allocates nothing.  Canonical bytes are
 * bounded by FIRC_D2_CANONICAL_MAX_BYTES.
 */
firc_err_t firc_d2_ir_canonicalize(const firc_d2_ir_t *ir, uint8_t digest_out[32],
                                   uint8_t **canonical_out, size_t *canonical_len);

/* Deterministic little-endian encoding; validates and computes the exact size
 * first, then allocates one exact-size output buffer (no temporary copy).
 * On failure *out is NULL and *out_len is 0. Caller frees *out. */
firc_err_t firc_d2_ir_encode(const firc_d2_ir_t *ir, uint8_t **out, size_t *out_len);

/* Strictly decodes and re-validates an encoded IR into one compact allocation.
 * On success *out must be released with firc_d2_ir_free(); on failure *out is NULL.
 * Performs zero-allocation structural/limit validation before allocating the
 * single exact-size compact IR block; no other heap workspace is used. */
firc_err_t firc_d2_ir_decode(const uint8_t *data, size_t len, firc_d2_ir_t **out,
                             char *why, size_t why_cap);

/*
 * Zero-allocation preflight: validates wire magic/ABI/schema/total length/body
 * hash, counts, structural bounds, asset table bounds and compact layout, and
 * returns the exact compact in-memory IR resident bytes in *resident_bytes
 * (NULL allowed).  Used by snapshot decode/reserve estimate before any
 * allocation and shareable by PR-4/PR-5 callers.  No heap allocations.
 */
firc_err_t firc_d2_ir_inspect_wire(const uint8_t *data, size_t len,
                                   size_t *resident_bytes, char *why, size_t why_cap);

#endif /* FIRC_STRATEGY_IR_H */
