#ifndef FIRC_STRATEGY_IR_H
#define FIRC_STRATEGY_IR_H

#include <stddef.h>
#include <stdint.h>

#include "firc/err.h"

/*
 * Typed, pointer-free IR for Desync2 TCP strategies.
 *
 * The in-memory struct is deliberately made only of fixed-width integers and
 * fixed-size arrays.  It is never copied to the wire as raw memory: the wire
 * format below is byte-oriented and little-endian, so it is identical on
 * 32-bit, 64-bit, little-endian and big-endian machines.
 */

#define FIRC_D2_IR_ABI_VERSION 1u
#define FIRC_D2_IR_SCHEMA_VERSION 1u
#define FIRC_D2_IR_MAGIC "FIRCIR01"
#define FIRC_D2_IR_MAGIC_LEN 8u
#define FIRC_D2_IR_HEADER_LEN 92u
#define FIRC_D2_IR_MAX_BYTES ((size_t)256u * 1024u)

#define FIRC_D2_MAX_PROFILES 32u
#define FIRC_D2_MAX_STAGES 16u
#define FIRC_D2_MAX_POS 16u
#define FIRC_D2_MAX_PORT_RANGES 64u
#define FIRC_D2_MAX_ASSETS 64u
#define FIRC_D2_MAX_ASSET_BYTES 60000u
#define FIRC_D2_MAX_TOTAL_ASSET_BYTES ((size_t)131072u)
#define FIRC_D2_MAX_JSON_BYTES ((size_t)256u * 1024u)
#define FIRC_D2_MAX_JSON_DEPTH 32u
#define FIRC_D2_MAX_DELAY_MS 10000u
#define FIRC_D2_MAX_REPEATS 16u
#define FIRC_D2_MAX_POS_VALUE 65535
#define FIRC_D2_MAX_TCP_SEQ_TS 2147483647
#define FIRC_D2_DEFAULT_REPEATS 1u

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

typedef struct firc_d2_pos {
    uint8_t base;   /* enum firc_d2_pos_base */
    int32_t value;  /* literal for NUM, delta for anchored tokens */
} firc_d2_pos_t;

typedef struct firc_d2_stage {
    uint8_t kind;          /* enum firc_d2_op */
    uint8_t flags;         /* FIRC_D2_STAGE_FLAG_* */
    uint8_t repeats;       /* canonical 1..FIRC_D2_MAX_REPEATS */
    uint8_t pos_count;     /* 0 for fake, 1..16 otherwise */
    uint16_t delay_ms;     /* 0..FIRC_D2_MAX_DELAY_MS */
    uint16_t seqovl;       /* 0..65535 */
    int32_t tcp_seq;
    int32_t tcp_ts;
    int32_t blob_asset;    /* -1 when absent, else index into ir->assets */
    int32_t pattern_asset; /* -1 when absent, else index into ir->assets */
    firc_d2_pos_t pos[FIRC_D2_MAX_POS];
} firc_d2_stage_t;

typedef struct firc_d2_port_range {
    uint16_t first;
    uint16_t last;
} firc_d2_port_range_t;

typedef struct firc_d2_profile {
    uint8_t network;               /* enum firc_d2_network */
    uint8_t stage_count;           /* 1..FIRC_D2_MAX_STAGES */
    uint16_t port_range_count;     /* 0 means every port */
    uint32_t payload_mask;         /* FIRC_D2_PAYLOAD_* */
    firc_d2_port_range_t ports[FIRC_D2_MAX_PORT_RANGES];
    firc_d2_stage_t stages[FIRC_D2_MAX_STAGES];
} firc_d2_profile_t;

typedef struct firc_d2_asset {
    uint32_t offset;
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
    firc_d2_asset_t assets[FIRC_D2_MAX_ASSETS];
    firc_d2_profile_t profiles[FIRC_D2_MAX_PROFILES];
    uint8_t asset_data[FIRC_D2_MAX_TOTAL_ASSET_BYTES];
} firc_d2_ir_t;

/*
 * Wire format (all integers little-endian):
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

/* Re-checks every field, bound, stage rule, asset reference and asset digest. */
firc_err_t firc_d2_ir_validate(const firc_d2_ir_t *ir, char *why, size_t why_cap);

/*
 * Serializes the canonical semantic definition (not metadata, not local asset
 * names, not asset table order) and returns its SHA-256 in digest_out.  When
 * canonical_out is non-NULL, *canonical_out receives a malloc'd copy of the
 * exact bytes hashed and *canonical_len its length.  Caller frees it.
 */
firc_err_t firc_d2_ir_canonicalize(const firc_d2_ir_t *ir, uint8_t digest_out[32],
                                   uint8_t **canonical_out, size_t *canonical_len);

/* Deterministic little-endian encoding; validates the IR first. Caller frees *out. */
firc_err_t firc_d2_ir_encode(const firc_d2_ir_t *ir, uint8_t **out, size_t *out_len);

/* Strictly decodes and re-validates an encoded IR. On failure *out is zeroed. */
firc_err_t firc_d2_ir_decode(const uint8_t *data, size_t len, firc_d2_ir_t *out,
                             char *why, size_t why_cap);

#endif /* FIRC_STRATEGY_IR_H */
