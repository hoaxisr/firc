#include "firc/strategy_ir.h"

#include <stdarg.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "firc/bytebuf.h"
#include "firc/hash.h"

static firc_err_t ir_inval(char *why, size_t cap, const char *fmt, ...)
    __attribute__((format(printf, 3, 4)));

static firc_err_t ir_inval(char *why, size_t cap, const char *fmt, ...) {
    if (why != NULL && cap > 0) {
        va_list ap;
        va_start(ap, fmt);
        vsnprintf(why, cap, fmt, ap);
        va_end(ap);
    }
    return FIRC_ERR_INVAL;
}

static bool bytes_all_zero(const uint8_t *p, size_t n) {
    for (size_t i = 0; i < n; i++) {
        if (p[i] != 0) { return false; }
    }
    return true;
}

static bool pos_before(const firc_d2_pos_t *a, const firc_d2_pos_t *b) {
    if (a->base != b->base) { return a->base < b->base; }
    return a->value < b->value;
}

static firc_err_t validate_positions(const firc_d2_stage_t *s, const char *where, char *why,
                                     size_t why_cap) {
    if (s->pos_count > FIRC_D2_MAX_POS) {
        return ir_inval(why, why_cap, "%s: position count exceeds %u", where,
                        (unsigned)FIRC_D2_MAX_POS);
    }
    for (unsigned i = 0; i < s->pos_count; i++) {
        const firc_d2_pos_t *p = &s->pos[i];
        if (p->base < FIRC_D2_POS_NUM || p->base > FIRC_D2_POS_EXTLEN) {
            return ir_inval(why, why_cap, "%s: invalid position token kind", where);
        }
        if (p->base == FIRC_D2_POS_NUM) {
            if (p->value == 0 || p->value < -FIRC_D2_MAX_POS_VALUE ||
                p->value > FIRC_D2_MAX_POS_VALUE) {
                return ir_inval(why, why_cap, "%s: numeric position out of bounds", where);
            }
        } else if (p->value < -FIRC_D2_MAX_POS_VALUE || p->value > FIRC_D2_MAX_POS_VALUE) {
            return ir_inval(why, why_cap, "%s: position offset out of bounds", where);
        }
        if (i > 0 && !pos_before(&s->pos[i - 1], p)) {
            return ir_inval(why, why_cap, "%s: positions must be sorted and unique", where);
        }
    }
    return FIRC_OK;
}

static firc_err_t validate_ir(const firc_d2_ir_t *ir, bool require_digest, char *why,
                              size_t why_cap) {
    if (ir == NULL) { return ir_inval(why, why_cap, "IR is null"); }
    if (ir->abi_version != FIRC_D2_IR_ABI_VERSION) {
        return ir_inval(why, why_cap, "unsupported IR ABI %u", (unsigned)ir->abi_version);
    }
    if (ir->schema_version != FIRC_D2_IR_SCHEMA_VERSION) {
        return ir_inval(why, why_cap, "unsupported schema version %u", (unsigned)ir->schema_version);
    }
    if (ir->protocols != FIRC_PROTO_TCP) {
        return ir_inval(why, why_cap, "schema v1 IR supports TCP only");
    }
    if (ir->profile_count < 1 || ir->profile_count > FIRC_D2_MAX_PROFILES) {
        return ir_inval(why, why_cap, "profile count %u out of range",
                        (unsigned)ir->profile_count);
    }
    if (ir->asset_count > FIRC_D2_MAX_ASSETS) {
        return ir_inval(why, why_cap, "asset count %u out of range", (unsigned)ir->asset_count);
    }
    if (ir->asset_data_len > FIRC_D2_MAX_TOTAL_ASSET_BYTES) {
        return ir_inval(why, why_cap, "asset data exceeds %u bytes",
                        (unsigned)FIRC_D2_MAX_TOTAL_ASSET_BYTES);
    }
    if (require_digest && bytes_all_zero(ir->id_digest, sizeof ir->id_digest)) {
        return ir_inval(why, why_cap, "strategy digest is empty");
    }

    uint32_t expected_offset = 0;
    for (unsigned i = 0; i < ir->asset_count; i++) {
        const firc_d2_asset_t *a = &ir->assets[i];
        if (a->len < 1 || a->len > FIRC_D2_MAX_ASSET_BYTES) {
            return ir_inval(why, why_cap, "asset %u length out of range", i);
        }
        if (a->offset != expected_offset || a->offset > ir->asset_data_len ||
            a->len > ir->asset_data_len - a->offset) {
            return ir_inval(why, why_cap, "asset %u offset/length out of bounds", i);
        }
        uint8_t sha[FIRC_SHA256_DIGEST_LEN];
        firc_sha256(ir->asset_data + a->offset, a->len, sha);
        if (memcmp(sha, a->sha256, sizeof sha) != 0) {
            return ir_inval(why, why_cap, "asset %u digest mismatch", i);
        }
        for (unsigned j = 0; j < i; j++) {
            if (memcmp(ir->assets[j].sha256, a->sha256, sizeof sha) == 0) {
                return ir_inval(why, why_cap, "asset %u duplicates an earlier asset", i);
            }
        }
        expected_offset += a->len;
    }
    if (expected_offset != ir->asset_data_len) {
        return ir_inval(why, why_cap, "asset table does not cover asset data");
    }

    for (unsigned pi = 0; pi < ir->profile_count; pi++) {
        const firc_d2_profile_t *p = &ir->profiles[pi];
        char where[64];
        snprintf(where, sizeof where, "profile %u", pi);
        if (p->network != FIRC_D2_NET_TCP) {
            return ir_inval(why, why_cap, "%s: unsupported network", where);
        }
        if (p->stage_count < 1 || p->stage_count > FIRC_D2_MAX_STAGES) {
            return ir_inval(why, why_cap, "%s: stage count out of range", where);
        }
        if (p->payload_mask != FIRC_D2_PAYLOAD_ALL &&
            (p->payload_mask == 0 || (p->payload_mask & ~FIRC_D2_PAYLOAD_NON_ALL_MASK) != 0)) {
            return ir_inval(why, why_cap, "%s: invalid payload mask", where);
        }
        if (p->port_range_count > FIRC_D2_MAX_PORT_RANGES) {
            return ir_inval(why, why_cap, "%s: port range count out of range", where);
        }
        for (unsigned ri = 0; ri < p->port_range_count; ri++) {
            const firc_d2_port_range_t *r = &p->ports[ri];
            if (r->first < 1 || r->last < r->first) {
                return ir_inval(why, why_cap, "%s: invalid port range", where);
            }
            if (ri > 0) {
                const firc_d2_port_range_t *prev = &p->ports[ri - 1];
                if ((uint32_t)r->first <= (uint32_t)prev->last + 1u) {
                    return ir_inval(why, why_cap, "%s: port ranges must be sorted and disjoint", where);
                }
            }
        }
        if (p->port_range_count == 1 && p->ports[0].first == 1 && p->ports[0].last == 65535) {
            return ir_inval(why, why_cap, "%s: all-port range must be represented by count 0", where);
        }
        for (unsigned si = 0; si < p->stage_count; si++) {
            const firc_d2_stage_t *s = &p->stages[si];
            char swhere[128];
            snprintf(swhere, sizeof swhere, "%s stage %u", where, si);
            if (s->kind < FIRC_D2_OP_SPLIT || s->kind > FIRC_D2_OP_MULTIDISORDER) {
                return ir_inval(why, why_cap, "%s: invalid operation", swhere);
            }
            if ((s->flags & ~FIRC_D2_STAGE_FLAG_MASK) != 0) {
                return ir_inval(why, why_cap, "%s: invalid flags", swhere);
            }
            if (s->repeats < 1 || s->repeats > FIRC_D2_MAX_REPEATS) {
                return ir_inval(why, why_cap, "%s: repeats out of range", swhere);
            }
            if (s->delay_ms > FIRC_D2_MAX_DELAY_MS) {
                return ir_inval(why, why_cap, "%s: delay out of range", swhere);
            }
            if (s->blob_asset < -1 || s->blob_asset >= (int32_t)ir->asset_count) {
                return ir_inval(why, why_cap, "%s: blob asset reference out of range", swhere);
            }
            if (s->pattern_asset < -1 || s->pattern_asset >= (int32_t)ir->asset_count) {
                return ir_inval(why, why_cap, "%s: pattern asset reference out of range", swhere);
            }
            firc_err_t perr = validate_positions(s, swhere, why, why_cap);
            if (perr != FIRC_OK) { return perr; }

            switch (s->kind) {
            case FIRC_D2_OP_FAKE:
                if (s->pos_count != 0) {
                    return ir_inval(why, why_cap, "%s: fake must not have positions", swhere);
                }
                if (s->blob_asset < 0) {
                    return ir_inval(why, why_cap, "%s: fake requires a blob", swhere);
                }
                if (s->pattern_asset != -1 || s->seqovl != 0) {
                    return ir_inval(why, why_cap, "%s: fake does not support seqovl", swhere);
                }
                if ((s->flags & FIRC_D2_STAGE_FLAG_NODROP) != 0) {
                    return ir_inval(why, why_cap, "%s: fake does not support nodrop", swhere);
                }
                break;
            case FIRC_D2_OP_SPLIT:
                if (si + 1u != (unsigned)p->stage_count) {
                    return ir_inval(why, why_cap, "%s: split must be last", swhere);
                }
                if (s->pos_count < 1) {
                    return ir_inval(why, why_cap, "%s: split requires positions", swhere);
                }
                if (s->blob_asset != -1 || s->pattern_asset != -1 || s->seqovl != 0 ||
                    s->flags != 0 || s->repeats != 1 || s->tcp_seq != 0 || s->tcp_ts != 0) {
                    return ir_inval(why, why_cap, "%s: split has unsupported fields", swhere);
                }
                break;
            case FIRC_D2_OP_TLSREC:
                if (si != 0) {
                    return ir_inval(why, why_cap, "%s: tlsrec must be first", swhere);
                }
                if (s->pos_count < 1) {
                    return ir_inval(why, why_cap, "%s: tlsrec requires positions", swhere);
                }
                if (s->blob_asset != -1 || s->pattern_asset != -1 || s->seqovl != 0 ||
                    s->flags != 0 || s->repeats != 1 || s->tcp_seq != 0 || s->tcp_ts != 0 ||
                    s->delay_ms != 0) {
                    return ir_inval(why, why_cap, "%s: tlsrec has unsupported fields", swhere);
                }
                break;
            case FIRC_D2_OP_MULTISPLIT:
            case FIRC_D2_OP_MULTIDISORDER:
                if (s->pos_count < 1) {
                    return ir_inval(why, why_cap, "%s: operation requires positions", swhere);
                }
                if (s->seqovl == 0 && s->pattern_asset != -1) {
                    return ir_inval(why, why_cap, "%s: pattern requires seqovl", swhere);
                }
                break;
            default:
                return ir_inval(why, why_cap, "%s: invalid operation", swhere);
            }
        }
    }
    return FIRC_OK;
}

firc_err_t firc_d2_ir_validate(const firc_d2_ir_t *ir, char *why, size_t why_cap) {
    return validate_ir(ir, true, why, why_cap);
}

static firc_err_t bb_u8(firc_bytebuf_t *b, uint8_t v) {
    return firc_bytebuf_append_byte(b, v);
}

static firc_err_t bb_u16be(firc_bytebuf_t *b, uint16_t v) {
    uint8_t d[2] = {(uint8_t)(v >> 8), (uint8_t)v};
    return firc_bytebuf_append(b, d, sizeof d);
}

static firc_err_t bb_u32be(firc_bytebuf_t *b, uint32_t v) {
    uint8_t d[4] = {(uint8_t)(v >> 24), (uint8_t)(v >> 16), (uint8_t)(v >> 8), (uint8_t)v};
    return firc_bytebuf_append(b, d, sizeof d);
}

static firc_err_t bb_i32be(firc_bytebuf_t *b, int32_t v) {
    uint32_t u;
    if (v >= 0) {
        u = (uint32_t)v;
    } else {
        uint32_t mag = (uint32_t)(-(v + 1)) + 1u;
        u = 0u - mag;
    }
    return bb_u32be(b, u);
}

static firc_err_t bb_u32le(firc_bytebuf_t *b, uint32_t v) {
    uint8_t d[4] = {(uint8_t)v, (uint8_t)(v >> 8), (uint8_t)(v >> 16), (uint8_t)(v >> 24)};
    return firc_bytebuf_append(b, d, sizeof d);
}

static firc_err_t bb_u16le(firc_bytebuf_t *b, uint16_t v) {
    uint8_t d[2] = {(uint8_t)v, (uint8_t)(v >> 8)};
    return firc_bytebuf_append(b, d, sizeof d);
}

static firc_err_t bb_i32le(firc_bytebuf_t *b, int32_t v) {
    uint32_t u;
    if (v >= 0) {
        u = (uint32_t)v;
    } else {
        uint32_t mag = (uint32_t)(-(v + 1)) + 1u;
        u = 0u - mag;
    }
    return bb_u32le(b, u);
}

static firc_err_t bb_str(firc_bytebuf_t *b, const char *s) {
    size_t n = strlen(s);
    firc_err_t err = bb_u32be(b, (uint32_t)n);
    if (err != FIRC_OK) { return err; }
    return firc_bytebuf_append(b, s, n);
}

firc_err_t firc_d2_ir_canonicalize(const firc_d2_ir_t *ir, uint8_t digest_out[32],
                                   uint8_t **canonical_out, size_t *canonical_len) {
    if (digest_out == NULL) { return FIRC_ERR_INVAL; }
    if (canonical_out != NULL) { *canonical_out = NULL; }
    if (canonical_len != NULL) { *canonical_len = 0; }
    char why[96] = "";
    firc_err_t err = validate_ir(ir, false, why, sizeof why);
    if (err != FIRC_OK) { return err; }
    firc_bytebuf_t b;
    firc_bytebuf_init_bounded(&b, FIRC_D2_MAX_JSON_BYTES * 2u);
#define CAN_APPEND(expr)                     \
    do {                                     \
        err = (expr);                        \
        if (err != FIRC_OK) { goto fail; }   \
    } while (0)
    CAN_APPEND(bb_str(&b, "firc.desync2.canonical/v1"));
    CAN_APPEND(bb_u32be(&b, ir->protocols));
    CAN_APPEND(bb_u16be(&b, ir->profile_count));
    for (unsigned pi = 0; pi < ir->profile_count; pi++) {
        const firc_d2_profile_t *p = &ir->profiles[pi];
        CAN_APPEND(bb_u8(&b, p->network));
        CAN_APPEND(bb_u8(&b, p->stage_count));
        CAN_APPEND(bb_u16be(&b, p->port_range_count));
        CAN_APPEND(bb_u32be(&b, p->payload_mask));
        for (unsigned ri = 0; ri < p->port_range_count; ri++) {
            CAN_APPEND(bb_u16be(&b, p->ports[ri].first));
            CAN_APPEND(bb_u16be(&b, p->ports[ri].last));
        }
        for (unsigned si = 0; si < p->stage_count; si++) {
            const firc_d2_stage_t *s = &p->stages[si];
            CAN_APPEND(bb_u8(&b, s->kind));
            CAN_APPEND(bb_u8(&b, s->flags));
            CAN_APPEND(bb_u8(&b, s->repeats));
            CAN_APPEND(bb_u8(&b, s->pos_count));
            CAN_APPEND(bb_u16be(&b, s->delay_ms));
            CAN_APPEND(bb_u16be(&b, s->seqovl));
            CAN_APPEND(bb_i32be(&b, s->tcp_seq));
            CAN_APPEND(bb_i32be(&b, s->tcp_ts));
            for (int which = 0; which < 2; which++) {
                int32_t ref = which == 0 ? s->blob_asset : s->pattern_asset;
                CAN_APPEND(bb_u8(&b, (uint8_t)(ref >= 0 ? 1u : 0u)));
                if (ref >= 0) {
                    const firc_d2_asset_t *a = &ir->assets[(unsigned)ref];
                    CAN_APPEND(bb_u32be(&b, a->len));
                    CAN_APPEND(firc_bytebuf_append(&b, a->sha256, sizeof a->sha256));
                }
            }
            for (unsigned k = 0; k < s->pos_count; k++) {
                CAN_APPEND(bb_u8(&b, s->pos[k].base));
                CAN_APPEND(bb_i32be(&b, s->pos[k].value));
            }
        }
    }
#undef CAN_APPEND
    firc_sha256(b.data, b.len, digest_out);
    if (canonical_out != NULL) {
        *canonical_out = b.data;
        if (canonical_len != NULL) { *canonical_len = b.len; }
        b.data = NULL;
        b.len = 0;
    }
    firc_bytebuf_free(&b);
    return FIRC_OK;
fail:
    firc_bytebuf_free(&b);
    return err;
}

static void wr16le(uint8_t *p, uint16_t v) {
    p[0] = (uint8_t)v;
    p[1] = (uint8_t)(v >> 8);
}

static void wr32le(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)v;
    p[1] = (uint8_t)(v >> 8);
    p[2] = (uint8_t)(v >> 16);
    p[3] = (uint8_t)(v >> 24);
}

firc_err_t firc_d2_ir_encode(const firc_d2_ir_t *ir, uint8_t **out, size_t *out_len) {
    if (out == NULL || out_len == NULL) { return FIRC_ERR_INVAL; }
    *out = NULL;
    *out_len = 0;
    char why[96] = "";
    firc_err_t err = firc_d2_ir_validate(ir, why, sizeof why);
    if (err != FIRC_OK) { return err; }
    firc_bytebuf_t b;
    firc_bytebuf_init_bounded(&b, FIRC_D2_IR_MAX_BYTES);
    uint8_t zero_header[FIRC_D2_IR_HEADER_LEN] = {0};
    err = firc_bytebuf_append(&b, zero_header, sizeof zero_header);
    if (err != FIRC_OK) { goto fail; }
#define ENC_APPEND(expr)                     \
    do {                                     \
        err = (expr);                        \
        if (err != FIRC_OK) { goto fail; }   \
    } while (0)
    for (unsigned i = 0; i < ir->asset_count; i++) {
        const firc_d2_asset_t *a = &ir->assets[i];
        ENC_APPEND(bb_u32le(&b, a->len));
        ENC_APPEND(bb_u32le(&b, a->offset));
        ENC_APPEND(firc_bytebuf_append(&b, a->sha256, sizeof a->sha256));
    }
    for (unsigned pi = 0; pi < ir->profile_count; pi++) {
        const firc_d2_profile_t *p = &ir->profiles[pi];
        ENC_APPEND(bb_u8(&b, p->network));
        ENC_APPEND(bb_u8(&b, p->stage_count));
        ENC_APPEND(bb_u16le(&b, p->port_range_count));
        ENC_APPEND(bb_u32le(&b, p->payload_mask));
        for (unsigned ri = 0; ri < p->port_range_count; ri++) {
            ENC_APPEND(bb_u16le(&b, p->ports[ri].first));
            ENC_APPEND(bb_u16le(&b, p->ports[ri].last));
        }
        for (unsigned si = 0; si < p->stage_count; si++) {
            const firc_d2_stage_t *s = &p->stages[si];
            ENC_APPEND(bb_u8(&b, s->kind));
            ENC_APPEND(bb_u8(&b, s->flags));
            ENC_APPEND(bb_u8(&b, s->repeats));
            ENC_APPEND(bb_u8(&b, s->pos_count));
            ENC_APPEND(bb_u16le(&b, s->delay_ms));
            ENC_APPEND(bb_u16le(&b, s->seqovl));
            ENC_APPEND(bb_i32le(&b, s->tcp_seq));
            ENC_APPEND(bb_i32le(&b, s->tcp_ts));
            ENC_APPEND(bb_i32le(&b, s->blob_asset));
            ENC_APPEND(bb_i32le(&b, s->pattern_asset));
            for (unsigned k = 0; k < s->pos_count; k++) {
                ENC_APPEND(bb_u8(&b, s->pos[k].base));
                ENC_APPEND(bb_i32le(&b, s->pos[k].value));
            }
        }
    }
    ENC_APPEND(firc_bytebuf_append(&b, ir->asset_data, ir->asset_data_len));
#undef ENC_APPEND
    if (b.len > FIRC_D2_IR_MAX_BYTES) {
        err = FIRC_ERR_LIMIT;
        goto fail;
    }
    uint8_t body_sha[32];
    firc_sha256(b.data + FIRC_D2_IR_HEADER_LEN, b.len - FIRC_D2_IR_HEADER_LEN, body_sha);
    memcpy(b.data, FIRC_D2_IR_MAGIC, FIRC_D2_IR_MAGIC_LEN);
    wr16le(b.data + 8, ir->abi_version);
    wr16le(b.data + 10, ir->schema_version);
    wr32le(b.data + 12, (uint32_t)b.len);
    wr32le(b.data + 16, ir->protocols);
    wr16le(b.data + 20, ir->profile_count);
    wr16le(b.data + 22, ir->asset_count);
    wr32le(b.data + 24, ir->asset_data_len);
    memcpy(b.data + 28, ir->id_digest, sizeof ir->id_digest);
    memcpy(b.data + 60, body_sha, sizeof body_sha);
    *out = b.data;
    *out_len = b.len;
    b.data = NULL;
    b.len = 0;
    firc_bytebuf_free(&b);
    return FIRC_OK;
fail:
    firc_bytebuf_free(&b);
    return err;
}

static uint16_t rd16le(const uint8_t *p) {
    return (uint16_t)((uint16_t)p[0] | (uint16_t)((uint16_t)p[1] << 8));
}

static uint32_t rd32le(const uint8_t *p) {
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) |
           ((uint32_t)p[3] << 24);
}

static int32_t rd_i32le(const uint8_t *p) {
    uint32_t u = rd32le(p);
    if (u <= 0x7fffffffu) { return (int32_t)u; }
    return -(int32_t)(~u) - 1;
}

typedef struct ir_cursor {
    const uint8_t *p;
    size_t len;
    size_t pos;
} ir_cursor_t;

static bool cur_bytes(ir_cursor_t *c, void *out, size_t n) {
    if (n > c->len - c->pos) { return false; }
    if (out != NULL) { memcpy(out, c->p + c->pos, n); }
    c->pos += n;
    return true;
}

static bool cur_u8(ir_cursor_t *c, uint8_t *out) {
    return cur_bytes(c, out, 1);
}

static bool cur_u16le(ir_cursor_t *c, uint16_t *out) {
    uint8_t b[2];
    if (!cur_bytes(c, b, sizeof b)) { return false; }
    *out = rd16le(b);
    return true;
}

static bool cur_u32le(ir_cursor_t *c, uint32_t *out) {
    uint8_t b[4];
    if (!cur_bytes(c, b, sizeof b)) { return false; }
    *out = rd32le(b);
    return true;
}

static bool cur_i32le(ir_cursor_t *c, int32_t *out) {
    uint8_t b[4];
    if (!cur_bytes(c, b, sizeof b)) { return false; }
    *out = rd_i32le(b);
    return true;
}

firc_err_t firc_d2_ir_decode(const uint8_t *data, size_t len, firc_d2_ir_t *out,
                             char *why, size_t why_cap) {
    if (out == NULL || data == NULL) { return ir_inval(why, why_cap, "IR decode argument is null"); }
    memset(out, 0, sizeof *out);
    if (len < FIRC_D2_IR_HEADER_LEN || len > FIRC_D2_IR_MAX_BYTES) {
        firc_err_t err = ir_inval(why, why_cap, "IR length out of range");
        memset(out, 0, sizeof *out);
        return err;
    }
    if (memcmp(data, FIRC_D2_IR_MAGIC, FIRC_D2_IR_MAGIC_LEN) != 0) {
        firc_err_t err = ir_inval(why, why_cap, "bad IR magic");
        memset(out, 0, sizeof *out);
        return err;
    }
    uint16_t abi = rd16le(data + 8);
    uint16_t schema = rd16le(data + 10);
    uint32_t total = rd32le(data + 12);
    if (abi != FIRC_D2_IR_ABI_VERSION || schema != FIRC_D2_IR_SCHEMA_VERSION) {
        firc_err_t err = ir_inval(why, why_cap, "unsupported IR ABI/schema");
        memset(out, 0, sizeof *out);
        return err;
    }
    if (total != len) {
        firc_err_t err = ir_inval(why, why_cap, "IR length header mismatch");
        memset(out, 0, sizeof *out);
        return err;
    }
    uint8_t body_sha[32];
    firc_sha256(data + FIRC_D2_IR_HEADER_LEN, len - FIRC_D2_IR_HEADER_LEN, body_sha);
    if (memcmp(body_sha, data + 60, sizeof body_sha) != 0) {
        firc_err_t err = FIRC_ERR_PROTO;
        if (why != NULL && why_cap > 0) { snprintf(why, why_cap, "IR body digest mismatch"); }
        memset(out, 0, sizeof *out);
        return err;
    }
    out->abi_version = abi;
    out->schema_version = schema;
    out->protocols = rd32le(data + 16);
    out->profile_count = rd16le(data + 20);
    out->asset_count = rd16le(data + 22);
    out->asset_data_len = rd32le(data + 24);
    memcpy(out->id_digest, data + 28, sizeof out->id_digest);
    if (out->profile_count < 1 || out->profile_count > FIRC_D2_MAX_PROFILES ||
        out->asset_count > FIRC_D2_MAX_ASSETS ||
        out->asset_data_len > FIRC_D2_MAX_TOTAL_ASSET_BYTES) {
        firc_err_t err = ir_inval(why, why_cap, "IR header count out of range");
        memset(out, 0, sizeof *out);
        return err;
    }
    ir_cursor_t c = {data + FIRC_D2_IR_HEADER_LEN, len - FIRC_D2_IR_HEADER_LEN, 0};
    bool ok = true;
    for (unsigned i = 0; i < out->asset_count && ok; i++) {
        uint32_t alen = 0, aoff = 0;
        ok = cur_u32le(&c, &alen) && cur_u32le(&c, &aoff) &&
             cur_bytes(&c, out->assets[i].sha256, sizeof out->assets[i].sha256);
        out->assets[i].len = alen;
        out->assets[i].offset = aoff;
    }
    for (unsigned pi = 0; pi < out->profile_count && ok; pi++) {
        firc_d2_profile_t *p = &out->profiles[pi];
        ok = cur_u8(&c, &p->network) && cur_u8(&c, &p->stage_count) &&
             cur_u16le(&c, &p->port_range_count) && cur_u32le(&c, &p->payload_mask);
        if (!ok || p->stage_count > FIRC_D2_MAX_STAGES ||
            p->port_range_count > FIRC_D2_MAX_PORT_RANGES) {
            ok = false;
            break;
        }
        for (unsigned ri = 0; ri < p->port_range_count && ok; ri++) {
            ok = cur_u16le(&c, &p->ports[ri].first) && cur_u16le(&c, &p->ports[ri].last);
        }
        for (unsigned si = 0; si < p->stage_count && ok; si++) {
            firc_d2_stage_t *s = &p->stages[si];
            ok = cur_u8(&c, &s->kind) && cur_u8(&c, &s->flags) && cur_u8(&c, &s->repeats) &&
                 cur_u8(&c, &s->pos_count) && cur_u16le(&c, &s->delay_ms) &&
                 cur_u16le(&c, &s->seqovl) && cur_i32le(&c, &s->tcp_seq) &&
                 cur_i32le(&c, &s->tcp_ts) && cur_i32le(&c, &s->blob_asset) &&
                 cur_i32le(&c, &s->pattern_asset);
            if (!ok || s->pos_count > FIRC_D2_MAX_POS) {
                ok = false;
                break;
            }
            for (unsigned k = 0; k < s->pos_count && ok; k++) {
                ok = cur_u8(&c, &s->pos[k].base) && cur_i32le(&c, &s->pos[k].value);
            }
        }
    }
    if (ok) { ok = cur_bytes(&c, out->asset_data, out->asset_data_len); }
    if (!ok || c.pos != c.len) {
        firc_err_t err = ir_inval(why, why_cap, ok ? "trailing bytes in IR body" : "truncated IR body");
        memset(out, 0, sizeof *out);
        return err;
    }
    char local_why[96] = "";
    firc_err_t verr = firc_d2_ir_validate(out, why != NULL ? why : local_why,
                                          why != NULL ? why_cap : sizeof local_why);
    if (verr != FIRC_OK) {
        memset(out, 0, sizeof *out);
        return verr;
    }
    return FIRC_OK;
}
