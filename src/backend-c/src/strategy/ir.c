#include "firc/strategy_ir.h"

#include <stdarg.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "firc/bytebuf.h"
#include "firc/hash.h"
#include "internal.h"

_Static_assert(sizeof(firc_d2_ir_t) % 4u == 0u, "IR header must stay 4-byte aligned");
_Static_assert(sizeof(firc_d2_profile_t) % 4u == 0u, "profile record must stay 4-byte aligned");
_Static_assert(sizeof(firc_d2_stage_t) % 4u == 0u, "stage record must stay 4-byte aligned");
_Static_assert(sizeof(firc_d2_pos_t) % 4u == 0u, "pos record must stay 4-byte aligned");
_Static_assert(sizeof(firc_d2_port_range_t) % 4u == 0u, "port record must stay 4-byte aligned");
_Static_assert(sizeof(firc_d2_asset_t) % 4u == 0u, "asset record must stay 4-byte aligned");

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

/* IR wire magic ("FIRCIR01") as fixed binary bytes, not a NUL-terminated string. */
static const uint8_t k_ir_magic[FIRC_D2_IR_MAGIC_LEN] = {
    0x46u, 0x49u, 0x52u, 0x43u, 0x49u, 0x52u, 0x30u, 0x31u,
};
_Static_assert(sizeof(FIRC_D2_IR_MAGIC) - 1u == FIRC_D2_IR_MAGIC_LEN,
               "IR magic literal must match FIRC_D2_IR_MAGIC_LEN");

static firc_err_t ir_fail(firc_err_t code, char *why, size_t cap, const char *fmt, ...)
    __attribute__((format(printf, 4, 5)));

static firc_err_t ir_fail(firc_err_t code, char *why, size_t cap, const char *fmt, ...) {
    if (why != NULL && cap > 0) {
        va_list ap;
        va_start(ap, fmt);
        vsnprintf(why, cap, fmt, ap);
        va_end(ap);
    }
    return code;
}

static bool bytes_all_zero(const uint8_t *p, size_t n) {
    for (size_t i = 0; i < n; i++) {
        if (p[i] != 0) { return false; }
    }
    return true;
}

typedef struct ir_layout {
    uint32_t profiles_off;
    uint32_t stages_off;
    uint32_t positions_off;
    uint32_t ports_off;
    uint32_t assets_off;
    uint32_t asset_data_off;
    size_t total_size;
} ir_layout_t;

static bool layout_advance(size_t *off, size_t count, size_t elem) {
    if (count > (SIZE_MAX - *off) / elem) { return false; }
    *off += count * elem;
    return *off <= UINT32_MAX;
}

static bool layout_compute(uint32_t profile_count, uint32_t stage_count, uint32_t position_count,
                           uint32_t port_count, uint32_t asset_count, uint32_t asset_data_len,
                           ir_layout_t *out) {
    size_t off = sizeof(firc_d2_ir_t);
    out->profiles_off = (uint32_t)off;
    if (!layout_advance(&off, profile_count, sizeof(firc_d2_profile_t))) { return false; }
    out->stages_off = (uint32_t)off;
    if (!layout_advance(&off, stage_count, sizeof(firc_d2_stage_t))) { return false; }
    out->positions_off = (uint32_t)off;
    if (!layout_advance(&off, position_count, sizeof(firc_d2_pos_t))) { return false; }
    out->ports_off = (uint32_t)off;
    if (!layout_advance(&off, port_count, sizeof(firc_d2_port_range_t))) { return false; }
    out->assets_off = (uint32_t)off;
    if (!layout_advance(&off, asset_count, sizeof(firc_d2_asset_t))) { return false; }
    out->asset_data_off = (uint32_t)off;
    if ((size_t)asset_data_len > SIZE_MAX - off || off + asset_data_len > UINT32_MAX) { return false; }
    off += asset_data_len;
    out->total_size = off;
    return true;
}

const firc_d2_profile_t *firc_d2_ir_profile(const firc_d2_ir_t *ir, uint32_t profile_index) {
    if (ir == NULL || profile_index >= ir->profile_count) { return NULL; }
    return &((const firc_d2_profile_t *)((const uint8_t *)ir + ir->profiles_off))[profile_index];
}

const firc_d2_stage_t *firc_d2_ir_stage(const firc_d2_ir_t *ir, uint32_t profile_index,
                                        uint32_t stage_index) {
    const firc_d2_profile_t *p = firc_d2_ir_profile(ir, profile_index);
    if (p == NULL || stage_index >= p->stage_count) { return NULL; }
    uint32_t flat = p->stage_first + stage_index;
    if (flat < p->stage_first || flat >= ir->stage_count) { return NULL; }
    return &((const firc_d2_stage_t *)((const uint8_t *)ir + ir->stages_off))[flat];
}

const firc_d2_pos_t *firc_d2_ir_pos(const firc_d2_ir_t *ir, uint32_t profile_index,
                                    uint32_t stage_index, uint32_t pos_index) {
    const firc_d2_stage_t *s = firc_d2_ir_stage(ir, profile_index, stage_index);
    if (s == NULL || pos_index >= s->pos_count) { return NULL; }
    uint32_t flat = s->pos_first + pos_index;
    if (flat < s->pos_first || flat >= ir->position_count) { return NULL; }
    return &((const firc_d2_pos_t *)((const uint8_t *)ir + ir->positions_off))[flat];
}

const firc_d2_port_range_t *firc_d2_ir_port(const firc_d2_ir_t *ir, uint32_t profile_index,
                                            uint32_t port_index) {
    const firc_d2_profile_t *p = firc_d2_ir_profile(ir, profile_index);
    if (p == NULL || port_index >= p->port_range_count) { return NULL; }
    uint32_t flat = p->port_first + port_index;
    if (flat < p->port_first || flat >= ir->port_count) { return NULL; }
    return &((const firc_d2_port_range_t *)((const uint8_t *)ir + ir->ports_off))[flat];
}

const firc_d2_asset_t *firc_d2_ir_asset(const firc_d2_ir_t *ir, uint32_t asset_index) {
    if (ir == NULL || asset_index >= ir->asset_count) { return NULL; }
    return &((const firc_d2_asset_t *)((const uint8_t *)ir + ir->assets_off))[asset_index];
}

const uint8_t *firc_d2_ir_asset_data(const firc_d2_ir_t *ir) {
    if (ir == NULL) { return NULL; }
    return (const uint8_t *)ir + ir->asset_data_off;
}

size_t firc_d2_ir_resident_bytes(const firc_d2_ir_t *ir) {
    return ir != NULL ? (size_t)ir->total_size : 0u;
}

void firc_d2_ir_free(firc_d2_ir_t *ir) {
    free(ir);
}

static bool pos_before(const firc_d2_pos_t *a, const firc_d2_pos_t *b) {
    if (a->base != b->base) { return a->base < b->base; }
    return a->value < b->value;
}

static firc_err_t validate_positions(const firc_d2_pos_t *pos, uint8_t count, const char *where,
                                     char *why, size_t why_cap) {
    if (!firc_d2_limits_positions_ok(count)) {
        return ir_inval(why, why_cap, "%s: position count exceeds %u", where,
                        (unsigned)FIRC_D2_MAX_POS);
    }
    for (unsigned i = 0; i < count; i++) {
        const firc_d2_pos_t *p = &pos[i];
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
        if (i > 0 && !pos_before(&pos[i - 1], p)) {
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
    if (!firc_d2_limits_profiles_ok(ir->profile_count)) {
        return ir_inval(why, why_cap, "profile count %u out of range",
                        (unsigned)ir->profile_count);
    }
    if (!firc_d2_limits_assets_ok(ir->asset_count)) {
        return ir_inval(why, why_cap, "asset count %u out of range", (unsigned)ir->asset_count);
    }
    if (!firc_strategy_limits_serialized_ok(ir->asset_data_len)) {
        return ir_fail(FIRC_ERR_LIMIT, why, why_cap, "asset data exceeds serialized limit");
    }
    if (require_digest && bytes_all_zero(ir->id_digest, sizeof ir->id_digest)) {
        return ir_inval(why, why_cap, "strategy digest is empty");
    }
    ir_layout_t layout;
    if (!layout_compute(ir->profile_count, ir->stage_count, ir->position_count, ir->port_count,
                        ir->asset_count, ir->asset_data_len, &layout) ||
        layout.total_size != (size_t)ir->total_size || layout.profiles_off != ir->profiles_off ||
        layout.stages_off != ir->stages_off || layout.positions_off != ir->positions_off ||
        layout.ports_off != ir->ports_off || layout.assets_off != ir->assets_off ||
        layout.asset_data_off != ir->asset_data_off) {
        return ir_inval(why, why_cap, "IR compact layout is inconsistent");
    }
    if (!firc_strategy_limits_strategy_resident_ok(layout.total_size)) {
        return ir_fail(FIRC_ERR_LIMIT, why, why_cap, "IR resident allocation exceeds %zu bytes",
                       FIRC_D2_STRATEGY_RESIDENT_MAX_BYTES);
    }

    uint32_t expected_offset = 0;
    const uint8_t *asset_data = firc_d2_ir_asset_data(ir);
    for (unsigned i = 0; i < ir->asset_count; i++) {
        const firc_d2_asset_t *a = firc_d2_ir_asset(ir, i);
        if (!firc_d2_limits_asset_bytes_ok(a->len)) {
            return ir_inval(why, why_cap, "asset %u length out of range", i);
        }
        if (a->offset != expected_offset || a->offset > ir->asset_data_len ||
            a->len > ir->asset_data_len - a->offset) {
            return ir_inval(why, why_cap, "asset %u offset/length out of bounds", i);
        }
        uint8_t sha[FIRC_SHA256_DIGEST_LEN];
        firc_sha256(asset_data + a->offset, a->len, sha);
        if (memcmp(sha, a->sha256, sizeof sha) != 0) {
            return ir_inval(why, why_cap, "asset %u digest mismatch", i);
        }
        for (unsigned j = 0; j < i; j++) {
            const firc_d2_asset_t *other = firc_d2_ir_asset(ir, j);
            if (memcmp(other->sha256, a->sha256, sizeof sha) == 0) {
                return ir_inval(why, why_cap, "asset %u duplicates an earlier asset", i);
            }
        }
        expected_offset += a->len;
    }
    if (expected_offset != ir->asset_data_len) {
        return ir_inval(why, why_cap, "asset table does not cover asset data");
    }

    uint32_t expected_stage = 0;
    uint32_t expected_pos = 0;
    uint32_t expected_port = 0;
    for (unsigned pi = 0; pi < ir->profile_count; pi++) {
        const firc_d2_profile_t *p = firc_d2_ir_profile(ir, pi);
        char where[64];
        snprintf(where, sizeof where, "profile %u", pi);
        if (p->network != FIRC_D2_NET_TCP) {
            return ir_inval(why, why_cap, "%s: unsupported network", where);
        }
        if (!firc_d2_limits_stages_ok(p->stage_count)) {
            return ir_inval(why, why_cap, "%s: stage count out of range", where);
        }
        if (p->payload_mask != FIRC_D2_PAYLOAD_ALL &&
            (p->payload_mask == 0 || (p->payload_mask & ~FIRC_D2_PAYLOAD_NON_ALL_MASK) != 0)) {
            return ir_inval(why, why_cap, "%s: invalid payload mask", where);
        }
        if (!firc_d2_limits_ports_ok(p->port_range_count)) {
            return ir_inval(why, why_cap, "%s: port range count out of range", where);
        }
        if (p->port_first != expected_port) {
            return ir_inval(why, why_cap, "%s: port pool offset is inconsistent", where);
        }
        for (unsigned ri = 0; ri < p->port_range_count; ri++) {
            const firc_d2_port_range_t *r = firc_d2_ir_port(ir, pi, ri);
            if (r->first < 1 || r->last < r->first) {
                return ir_inval(why, why_cap, "%s: invalid port range", where);
            }
            if (ri > 0) {
                const firc_d2_port_range_t *prev = firc_d2_ir_port(ir, pi, ri - 1);
                if ((uint32_t)r->first <= (uint32_t)prev->last + 1u) {
                    return ir_inval(why, why_cap, "%s: port ranges must be sorted and disjoint",
                                    where);
                }
            }
        }
        if (p->port_range_count == 1) {
            const firc_d2_port_range_t *r = firc_d2_ir_port(ir, pi, 0);
            if (r->first == 1 && r->last == 65535) {
                return ir_inval(why, why_cap,
                                "%s: all-port range must be represented by count 0", where);
            }
        }
        expected_port += p->port_range_count;
        if (expected_port > ir->port_count) {
            return ir_inval(why, why_cap, "%s: port count mismatch", where);
        }
        if (p->stage_first != expected_stage) {
            return ir_inval(why, why_cap, "%s: stage pool offset is inconsistent", where);
        }
        for (unsigned si = 0; si < p->stage_count; si++) {
            const firc_d2_stage_t *s = firc_d2_ir_stage(ir, pi, si);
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
            if (s->pos_first != expected_pos) {
                return ir_inval(why, why_cap, "%s: position pool offset is inconsistent", swhere);
            }
            if (s->pos_first > ir->position_count ||
                s->pos_count > ir->position_count - s->pos_first) {
                return ir_inval(why, why_cap, "%s: position pool range out of bounds", swhere);
            }
            const firc_d2_pos_t *pos =
                &((const firc_d2_pos_t *)((const uint8_t *)ir + ir->positions_off))[s->pos_first];
            firc_err_t perr = validate_positions(pos, s->pos_count, swhere, why, why_cap);
            if (perr != FIRC_OK) { return perr; }
            expected_pos += s->pos_count;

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
        expected_stage += p->stage_count;
        if (expected_stage > ir->stage_count) {
            return ir_inval(why, why_cap, "%s: stage count mismatch", where);
        }
    }
    if (expected_stage != ir->stage_count || expected_pos != ir->position_count ||
        expected_port != ir->port_count) {
        return ir_inval(why, why_cap, "IR pool counts do not match profiles");
    }
    return FIRC_OK;
}

firc_err_t firc_d2_ir_validate(const firc_d2_ir_t *ir, char *why, size_t why_cap) {
    return validate_ir(ir, true, why, why_cap);
}

/* ---- compact builder ---------------------------------------------------- */

void firc_d2_ir_build_init(firc_d2_ir_build_t *build) {
    memset(build, 0, sizeof *build);
    build->protocols = FIRC_PROTO_TCP;
}

void firc_d2_ir_build_free(firc_d2_ir_build_t *build) {
    if (build == NULL) { return; }
    free(build->profiles);
    free(build->stages);
    free(build->positions);
    free(build->ports);
    free(build->assets);
    free(build->asset_data);
    memset(build, 0, sizeof *build);
}

static firc_err_t reserve_array(void **ptr, uint32_t len, uint32_t *cap, size_t elem) {
    if (len < *cap) { return FIRC_OK; }
    uint32_t newcap = *cap == 0 ? 4u : *cap;
    while (newcap <= len) {
        if (newcap > UINT32_MAX / 2u) {
            newcap = len + 1u;
            break;
        }
        newcap *= 2u;
    }
    if ((size_t)newcap > SIZE_MAX / elem) { return FIRC_ERR_LIMIT; }
    void *tmp = realloc(*ptr, (size_t)newcap * elem);
    if (tmp == NULL) { return FIRC_ERR_NOMEM; }
    *ptr = tmp;
    *cap = newcap;
    return FIRC_OK;
}

static firc_err_t builder_layout_ok(uint32_t profiles, uint32_t stages, uint32_t positions,
                                   uint32_t ports, uint32_t assets, uint32_t asset_data_len) {
    ir_layout_t layout;
    if (!layout_compute(profiles, stages, positions, ports, assets, asset_data_len, &layout)) {
        return FIRC_ERR_LIMIT;
    }
    if (!firc_strategy_limits_strategy_resident_ok(layout.total_size)) { return FIRC_ERR_LIMIT; }
    return FIRC_OK;
}

firc_err_t firc_d2_ir_build_add_profile(firc_d2_ir_build_t *build, const firc_d2_profile_t *profile) {
    if (!firc_d2_limits_profiles_ok((size_t)build->profile_count + 1u)) { return FIRC_ERR_LIMIT; }
    firc_err_t lim = builder_layout_ok((uint32_t)build->profile_count + 1u, build->stage_count,
                                       build->position_count, build->port_count,
                                       build->asset_count, build->asset_data_len);
    if (lim != FIRC_OK) { return lim; }
    firc_err_t err = reserve_array((void **)&build->profiles, build->profile_count,
                                   &build->profile_cap, sizeof *build->profiles);
    if (err != FIRC_OK) { return err; }
    build->profiles[build->profile_count++] = *profile;
    return FIRC_OK;
}

firc_err_t firc_d2_ir_build_add_stage(firc_d2_ir_build_t *build, const firc_d2_stage_t *stage) {
    if (build->stage_count >= FIRC_D2_MAX_PROFILES * FIRC_D2_MAX_STAGES) { return FIRC_ERR_LIMIT; }
    firc_err_t lim = builder_layout_ok(build->profile_count, build->stage_count + 1u,
                                       build->position_count, build->port_count,
                                       build->asset_count, build->asset_data_len);
    if (lim != FIRC_OK) { return lim; }
    firc_err_t err = reserve_array((void **)&build->stages, build->stage_count,
                                   &build->stage_cap, sizeof *build->stages);
    if (err != FIRC_OK) { return err; }
    build->stages[build->stage_count++] = *stage;
    return FIRC_OK;
}

firc_err_t firc_d2_ir_build_add_positions(firc_d2_ir_build_t *build, const firc_d2_pos_t *positions,
                                          uint32_t count, uint32_t *first) {
    if (!firc_d2_limits_positions_ok(count)) { return FIRC_ERR_LIMIT; }
    if (count > 0 && positions == NULL) { return FIRC_ERR_INVAL; }
    if (count > UINT32_MAX - build->position_count) { return FIRC_ERR_LIMIT; }
    firc_err_t lim = builder_layout_ok(build->profile_count, build->stage_count,
                                       build->position_count + count, build->port_count,
                                       build->asset_count, build->asset_data_len);
    if (lim != FIRC_OK) { return lim; }
    uint32_t old = build->position_count;
    for (uint32_t i = 0; i < count; i++) {
        firc_err_t err = reserve_array((void **)&build->positions, build->position_count + i,
                                       &build->position_cap, sizeof *build->positions);
        if (err != FIRC_OK) { return err; }
        build->positions[build->position_count + i] = positions[i];
    }
    build->position_count += count;
    if (first != NULL) { *first = old; }
    return FIRC_OK;
}

firc_err_t firc_d2_ir_build_add_ports(firc_d2_ir_build_t *build, const firc_d2_port_range_t *ports,
                                      uint32_t count, uint32_t *first) {
    if (!firc_d2_limits_ports_ok(count)) { return FIRC_ERR_LIMIT; }
    if (count > 0 && ports == NULL) { return FIRC_ERR_INVAL; }
    if (count > UINT32_MAX - build->port_count) { return FIRC_ERR_LIMIT; }
    firc_err_t lim = builder_layout_ok(build->profile_count, build->stage_count,
                                       build->position_count, build->port_count + count,
                                       build->asset_count, build->asset_data_len);
    if (lim != FIRC_OK) { return lim; }
    uint32_t old = build->port_count;
    for (uint32_t i = 0; i < count; i++) {
        firc_err_t err = reserve_array((void **)&build->ports, build->port_count + i,
                                       &build->port_cap, sizeof *build->ports);
        if (err != FIRC_OK) { return err; }
        build->ports[build->port_count + i] = ports[i];
    }
    build->port_count += count;
    if (first != NULL) { *first = old; }
    return FIRC_OK;
}

firc_err_t firc_d2_ir_build_resolve_asset(firc_d2_ir_build_t *build, const uint8_t *data, size_t len,
                                          const uint8_t sha[32], uint32_t *asset_index) {
    if (!firc_d2_limits_asset_bytes_ok(len) || data == NULL || sha == NULL) { return FIRC_ERR_LIMIT; }
    for (unsigned i = 0; i < build->asset_count; i++) {
        if (memcmp(build->assets[i].sha256, sha, 32) == 0) {
            *asset_index = i;
            return FIRC_OK;
        }
    }
    if (!firc_d2_limits_assets_ok((size_t)build->asset_count + 1u)) { return FIRC_ERR_LIMIT; }
    if (len > UINT32_MAX - build->asset_data_len) { return FIRC_ERR_LIMIT; }
    uint32_t needed = build->asset_data_len + (uint32_t)len;
    firc_err_t lim = builder_layout_ok(build->profile_count, build->stage_count,
                                       build->position_count, build->port_count,
                                       build->asset_count + 1u, needed);
    if (lim != FIRC_OK) { return lim; }
    if (needed > build->asset_data_cap) {
        uint32_t newcap = build->asset_data_cap == 0 ? 256u : build->asset_data_cap;
        while (newcap < needed) {
            if (newcap > UINT32_MAX / 2u) {
                newcap = needed;
                break;
            }
            newcap *= 2u;
        }
        uint8_t *tmp = realloc(build->asset_data, newcap);
        if (tmp == NULL) { return FIRC_ERR_NOMEM; }
        build->asset_data = tmp;
        build->asset_data_cap = newcap;
    }
    firc_err_t err = reserve_array((void **)&build->assets, build->asset_count, &build->asset_cap,
                                   sizeof *build->assets);
    if (err != FIRC_OK) { return err; }
    unsigned index = build->asset_count;
    build->assets[index].offset = build->asset_data_len;
    build->assets[index].len = (uint32_t)len;
    memcpy(build->assets[index].sha256, sha, 32);
    memcpy(build->asset_data + build->asset_data_len, data, len);
    build->asset_data_len = needed;
    build->asset_count++;
    *asset_index = index;
    return FIRC_OK;
}

firc_err_t firc_d2_ir_build_finish(const firc_d2_ir_build_t *build, firc_d2_ir_t **out) {
    if (out == NULL) { return FIRC_ERR_INVAL; }
    *out = NULL;
    if (build == NULL) { return FIRC_ERR_INVAL; }
    ir_layout_t layout;
    if (!layout_compute(build->profile_count, build->stage_count, build->position_count,
                        build->port_count, build->asset_count, build->asset_data_len, &layout)) {
        return FIRC_ERR_LIMIT;
    }
    if (!firc_strategy_limits_strategy_resident_ok(layout.total_size)) { return FIRC_ERR_LIMIT; }
    firc_d2_ir_t *ir = calloc(1, layout.total_size);
    if (ir == NULL) { return FIRC_ERR_NOMEM; }
    ir->abi_version = (uint16_t)FIRC_D2_IR_ABI_VERSION;
    ir->schema_version = (uint16_t)FIRC_D2_IR_SCHEMA_VERSION;
    ir->protocols = build->protocols;
    ir->profile_count = build->profile_count;
    ir->asset_count = build->asset_count;
    ir->asset_data_len = build->asset_data_len;
    ir->total_size = (uint32_t)layout.total_size;
    ir->stage_count = build->stage_count;
    ir->position_count = build->position_count;
    ir->port_count = build->port_count;
    ir->profiles_off = layout.profiles_off;
    ir->stages_off = layout.stages_off;
    ir->positions_off = layout.positions_off;
    ir->ports_off = layout.ports_off;
    ir->assets_off = layout.assets_off;
    ir->asset_data_off = layout.asset_data_off;
    if (build->profile_count > 0) {
        memcpy((uint8_t *)ir + ir->profiles_off, build->profiles,
               (size_t)build->profile_count * sizeof(firc_d2_profile_t));
    }
    if (build->stage_count > 0) {
        memcpy((uint8_t *)ir + ir->stages_off, build->stages,
               (size_t)build->stage_count * sizeof(firc_d2_stage_t));
    }
    if (build->position_count > 0) {
        memcpy((uint8_t *)ir + ir->positions_off, build->positions,
               (size_t)build->position_count * sizeof(firc_d2_pos_t));
    }
    if (build->port_count > 0) {
        memcpy((uint8_t *)ir + ir->ports_off, build->ports,
               (size_t)build->port_count * sizeof(firc_d2_port_range_t));
    }
    if (build->asset_count > 0) {
        memcpy((uint8_t *)ir + ir->assets_off, build->assets,
               (size_t)build->asset_count * sizeof(firc_d2_asset_t));
    }
    if (build->asset_data_len > 0) {
        memcpy((uint8_t *)ir + ir->asset_data_off, build->asset_data, build->asset_data_len);
    }
    *out = ir;
    return FIRC_OK;
}

/* ---- canonicalization and wire codec ------------------------------------ */

static const char CANON_DOMAIN[] = "firc.desync2.canonical/v1";

typedef struct canon_sink {
    uint8_t *buf;
    size_t cap;
    size_t len;
    bool hash;
    firc_sha256_ctx_t sha;
    const uint8_t *expect;
    size_t expect_len;
    bool compare;
    bool match;
} canon_sink_t;

static bool canon_put(canon_sink_t *s, const void *data, size_t n) {
    if (n == 0) { return true; }
    if (s->len > SIZE_MAX - n) { return false; }
    size_t next = s->len + n;
    if (next > FIRC_D2_CANONICAL_MAX_BYTES) { return false; }
    if (s->buf != NULL) {
        if (next > s->cap) { return false; }
        memcpy(s->buf + s->len, data, n);
    }
    if (s->compare) {
        if (next > s->expect_len || memcmp(s->expect + s->len, data, n) != 0) { s->match = false; }
    }
    if (s->hash) { firc_sha256_update(&s->sha, data, n); }
    s->len = next;
    return true;
}

static bool canon_u8(canon_sink_t *s, uint8_t v) {
    return canon_put(s, &v, 1u);
}

static bool canon_u16be(canon_sink_t *s, uint16_t v) {
    uint8_t d[2] = {(uint8_t)(v >> 8), (uint8_t)v};
    return canon_put(s, d, sizeof d);
}

static bool canon_u32be(canon_sink_t *s, uint32_t v) {
    uint8_t d[4] = {(uint8_t)(v >> 24), (uint8_t)(v >> 16), (uint8_t)(v >> 8), (uint8_t)v};
    return canon_put(s, d, sizeof d);
}

static bool canon_i32be(canon_sink_t *s, int32_t v) {
    uint32_t u;
    if (v >= 0) {
        u = (uint32_t)v;
    } else {
        uint32_t mag = (uint32_t)(-(v + 1)) + 1u;
        u = 0u - mag;
    }
    return canon_u32be(s, u);
}

static bool canon_str(canon_sink_t *s, const char *str) {
    size_t n = strlen(str);
    if (n > UINT32_MAX) { return false; }
    if (!canon_u32be(s, (uint32_t)n)) { return false; }
    return canon_put(s, str, n);
}

static bool canonical_emit(const firc_d2_ir_t *ir, canon_sink_t *s) {
    if (!canon_str(s, CANON_DOMAIN)) { return false; }
    if (!canon_u32be(s, ir->protocols)) { return false; }
    if (!canon_u16be(s, ir->profile_count)) { return false; }
    for (unsigned pi = 0; pi < ir->profile_count; pi++) {
        const firc_d2_profile_t *p = firc_d2_ir_profile(ir, pi);
        if (p == NULL) { return false; }
        if (!canon_u8(s, p->network) || !canon_u8(s, p->stage_count) ||
            !canon_u16be(s, p->port_range_count) || !canon_u32be(s, p->payload_mask)) {
            return false;
        }
        for (unsigned ri = 0; ri < p->port_range_count; ri++) {
            const firc_d2_port_range_t *r = firc_d2_ir_port(ir, pi, ri);
            if (r == NULL || !canon_u16be(s, r->first) || !canon_u16be(s, r->last)) {
                return false;
            }
        }
        for (unsigned si = 0; si < p->stage_count; si++) {
            const firc_d2_stage_t *st = firc_d2_ir_stage(ir, pi, si);
            if (st == NULL || !canon_u8(s, st->kind) || !canon_u8(s, st->flags) ||
                !canon_u8(s, st->repeats) || !canon_u8(s, st->pos_count) ||
                !canon_u16be(s, st->delay_ms) || !canon_u16be(s, st->seqovl) ||
                !canon_i32be(s, st->tcp_seq) || !canon_i32be(s, st->tcp_ts)) {
                return false;
            }
            for (int which = 0; which < 2; which++) {
                int32_t ref = which == 0 ? st->blob_asset : st->pattern_asset;
                if (!canon_u8(s, (uint8_t)(ref >= 0 ? 1u : 0u))) { return false; }
                if (ref >= 0) {
                    const firc_d2_asset_t *a = firc_d2_ir_asset(ir, (uint32_t)ref);
                    if (a == NULL || !canon_u32be(s, a->len) ||
                        !canon_put(s, a->sha256, sizeof a->sha256)) {
                        return false;
                    }
                }
            }
            for (unsigned k = 0; k < st->pos_count; k++) {
                const firc_d2_pos_t *pos = firc_d2_ir_pos(ir, pi, si, k);
                if (pos == NULL || !canon_u8(s, pos->base) || !canon_i32be(s, pos->value)) {
                    return false;
                }
            }
        }
    }
    return true;
}

static firc_err_t canonical_size_checked(const firc_d2_ir_t *ir, size_t *size_out) {
    canon_sink_t count_sink;
    memset(&count_sink, 0, sizeof count_sink);
    count_sink.match = true;
    if (!canonical_emit(ir, &count_sink)) { return FIRC_ERR_LIMIT; }
    if (!firc_d2_limits_canonical_bytes_ok(count_sink.len)) { return FIRC_ERR_LIMIT; }
    *size_out = count_sink.len;
    return FIRC_OK;
}

firc_err_t firc_d2_ir_canonicalize(const firc_d2_ir_t *ir, uint8_t digest_out[32],
                                   uint8_t **canonical_out, size_t *canonical_len) {
    if (digest_out == NULL) { return FIRC_ERR_INVAL; }
    if (canonical_out != NULL) { *canonical_out = NULL; }
    if (canonical_len != NULL) { *canonical_len = 0; }
    char why[96] = "";
    firc_err_t err = validate_ir(ir, false, why, sizeof why);
    if (err != FIRC_OK) { return err; }
    size_t size = 0;
    err = canonical_size_checked(ir, &size);
    if (err != FIRC_OK) { return err; }
    uint8_t *exact = NULL;
    if (canonical_out != NULL) {
        exact = malloc(size);
        if (exact == NULL) { return FIRC_ERR_NOMEM; }
    }
    canon_sink_t sink;
    memset(&sink, 0, sizeof sink);
    sink.buf = exact;
    sink.cap = size;
    sink.hash = true;
    sink.match = true;
    firc_sha256_init(&sink.sha);
    if (!canonical_emit(ir, &sink) || sink.len != size) {
        free(exact);
        return FIRC_ERR_LIMIT;
    }
    firc_sha256_final(&sink.sha, digest_out);
    if (canonical_out != NULL) { *canonical_out = exact; }
    if (canonical_len != NULL) { *canonical_len = size; }
    return FIRC_OK;
}

/* Zero-allocation comparison of canonical bytes + digest. */
firc_err_t firc_d2_ir_canonical_check(const firc_d2_ir_t *ir, const uint8_t *expected,
                                      size_t expected_len, uint8_t digest_out[32]) {
    if (expected == NULL) { return FIRC_ERR_INVAL; }
    char why[96] = "";
    firc_err_t err = validate_ir(ir, false, why, sizeof why);
    if (err != FIRC_OK) { return err; }
    size_t size = 0;
    err = canonical_size_checked(ir, &size);
    if (err != FIRC_OK) { return err; }
    uint8_t local_digest[32];
    canon_sink_t sink;
    memset(&sink, 0, sizeof sink);
    sink.hash = true;
    sink.match = true;
    sink.compare = true;
    sink.expect = expected;
    sink.expect_len = expected_len;
    firc_sha256_init(&sink.sha);
    if (!canonical_emit(ir, &sink)) { return FIRC_ERR_LIMIT; }
    firc_sha256_final(&sink.sha, digest_out != NULL ? digest_out : local_digest);
    if (size != expected_len || !sink.match) { return FIRC_ERR_PROTO; }
    return FIRC_OK;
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

typedef struct wire_writer {
    uint8_t *p;
    size_t cap;
    size_t len;
} wire_writer_t;

static bool w_bytes(wire_writer_t *w, const void *data, size_t n) {
    if (n == 0) { return true; }
    if (n > w->cap - w->len) { return false; }
    memcpy(w->p + w->len, data, n);
    w->len += n;
    return true;
}

static bool w_u8(wire_writer_t *w, uint8_t v) {
    return w_bytes(w, &v, 1u);
}

static bool w_u16le(wire_writer_t *w, uint16_t v) {
    uint8_t d[2] = {(uint8_t)v, (uint8_t)(v >> 8)};
    return w_bytes(w, d, sizeof d);
}

static bool w_u32le(wire_writer_t *w, uint32_t v) {
    uint8_t d[4] = {(uint8_t)v, (uint8_t)(v >> 8), (uint8_t)(v >> 16), (uint8_t)(v >> 24)};
    return w_bytes(w, d, sizeof d);
}

static bool w_i32le(wire_writer_t *w, int32_t v) {
    uint32_t u;
    if (v >= 0) {
        u = (uint32_t)v;
    } else {
        uint32_t mag = (uint32_t)(-(v + 1)) + 1u;
        u = 0u - mag;
    }
    return w_u32le(w, u);
}

static bool ir_wire_size_calc(const firc_d2_ir_t *ir, size_t *out) {
    size_t n = FIRC_D2_IR_HEADER_LEN;
#define WIRE_ADD(amount)                                  \
    do {                                                  \
        size_t add_ = (size_t)(amount);                   \
        if (add_ > SIZE_MAX - n) { return false; }        \
        n += add_;                                        \
    } while (0)
    WIRE_ADD((size_t)ir->asset_count * 40u);
    for (unsigned pi = 0; pi < ir->profile_count; pi++) {
        const firc_d2_profile_t *p = firc_d2_ir_profile(ir, pi);
        if (p == NULL) { return false; }
        WIRE_ADD(8u);
        WIRE_ADD((size_t)p->port_range_count * 4u);
        for (unsigned si = 0; si < p->stage_count; si++) {
            const firc_d2_stage_t *st = firc_d2_ir_stage(ir, pi, si);
            if (st == NULL) { return false; }
            WIRE_ADD(24u);
            WIRE_ADD((size_t)st->pos_count * 5u);
        }
    }
    WIRE_ADD(ir->asset_data_len);
#undef WIRE_ADD
    *out = n;
    return true;
}

size_t firc_d2_ir_wire_encoded_bytes(const firc_d2_ir_t *ir) {
    if (ir == NULL) { return 0; }
    size_t n = 0;
    if (!ir_wire_size_calc(ir, &n)) { return 0; }
    if (!firc_d2_limits_ir_wire_bytes_ok(n) || !firc_strategy_limits_serialized_ok(n)) {
        return 0;
    }
    return n;
}

static bool ir_wire_emit(const firc_d2_ir_t *ir, uint8_t *out, size_t len) {
    wire_writer_t w = {out, len, 0};
    uint8_t zero_header[FIRC_D2_IR_HEADER_LEN] = {0};
    if (!w_bytes(&w, zero_header, sizeof zero_header)) { return false; }
    for (unsigned i = 0; i < ir->asset_count; i++) {
        const firc_d2_asset_t *a = firc_d2_ir_asset(ir, i);
        if (a == NULL || !w_u32le(&w, a->len) || !w_u32le(&w, a->offset) ||
            !w_bytes(&w, a->sha256, sizeof a->sha256)) {
            return false;
        }
    }
    for (unsigned pi = 0; pi < ir->profile_count; pi++) {
        const firc_d2_profile_t *p = firc_d2_ir_profile(ir, pi);
        if (p == NULL || !w_u8(&w, p->network) || !w_u8(&w, p->stage_count) ||
            !w_u16le(&w, p->port_range_count) || !w_u32le(&w, p->payload_mask)) {
            return false;
        }
        for (unsigned ri = 0; ri < p->port_range_count; ri++) {
            const firc_d2_port_range_t *r = firc_d2_ir_port(ir, pi, ri);
            if (r == NULL || !w_u16le(&w, r->first) || !w_u16le(&w, r->last)) {
                return false;
            }
        }
        for (unsigned si = 0; si < p->stage_count; si++) {
            const firc_d2_stage_t *st = firc_d2_ir_stage(ir, pi, si);
            if (st == NULL || !w_u8(&w, st->kind) || !w_u8(&w, st->flags) ||
                !w_u8(&w, st->repeats) || !w_u8(&w, st->pos_count) ||
                !w_u16le(&w, st->delay_ms) || !w_u16le(&w, st->seqovl) ||
                !w_i32le(&w, st->tcp_seq) || !w_i32le(&w, st->tcp_ts) ||
                !w_i32le(&w, st->blob_asset) || !w_i32le(&w, st->pattern_asset)) {
                return false;
            }
            for (unsigned k = 0; k < st->pos_count; k++) {
                const firc_d2_pos_t *pos = firc_d2_ir_pos(ir, pi, si, k);
                if (pos == NULL || !w_u8(&w, pos->base) || !w_i32le(&w, pos->value)) {
                    return false;
                }
            }
        }
    }
    if (ir->asset_data_len > 0 &&
        !w_bytes(&w, firc_d2_ir_asset_data(ir), ir->asset_data_len)) {
        return false;
    }
    if (w.len != len || w.len > UINT32_MAX) { return false; }
    uint8_t body_sha[32];
    firc_sha256(out + FIRC_D2_IR_HEADER_LEN, w.len - FIRC_D2_IR_HEADER_LEN, body_sha);
    memcpy(out, k_ir_magic, sizeof k_ir_magic);
    wr16le(out + 8, ir->abi_version);
    wr16le(out + 10, ir->schema_version);
    wr32le(out + 12, (uint32_t)w.len);
    wr32le(out + 16, ir->protocols);
    wr16le(out + 20, ir->profile_count);
    wr16le(out + 22, ir->asset_count);
    wr32le(out + 24, ir->asset_data_len);
    memcpy(out + 28, ir->id_digest, sizeof ir->id_digest);
    memcpy(out + 60, body_sha, sizeof body_sha);
    return true;
}

firc_err_t firc_d2_ir_encode_into(const firc_d2_ir_t *ir, uint8_t *out, size_t out_cap,
                                  size_t *out_len) {
    if (out == NULL || out_len == NULL) { return FIRC_ERR_INVAL; }
    *out_len = 0;
    char why[96] = "";
    firc_err_t err = validate_ir(ir, true, why, sizeof why);
    if (err != FIRC_OK) { return err; }
    size_t len = 0;
    if (!ir_wire_size_calc(ir, &len) || !firc_d2_limits_ir_wire_bytes_ok(len) ||
        !firc_strategy_limits_serialized_ok(len)) {
        return FIRC_ERR_LIMIT;
    }
    if (out_cap < len) { return FIRC_ERR_LIMIT; }
    if (!ir_wire_emit(ir, out, len)) { return FIRC_ERR_INVAL; }
    *out_len = len;
    return FIRC_OK;
}

firc_err_t firc_d2_ir_encode(const firc_d2_ir_t *ir, uint8_t **out, size_t *out_len) {
    if (out == NULL || out_len == NULL) { return FIRC_ERR_INVAL; }
    *out = NULL;
    *out_len = 0;
    char why[96] = "";
    firc_err_t err = validate_ir(ir, true, why, sizeof why);
    if (err != FIRC_OK) { return err; }
    size_t len = 0;
    if (!ir_wire_size_calc(ir, &len) || !firc_d2_limits_ir_wire_bytes_ok(len) ||
        !firc_strategy_limits_serialized_ok(len)) {
        return FIRC_ERR_LIMIT;
    }
    uint8_t *exact = malloc(len);
    if (exact == NULL) { return FIRC_ERR_NOMEM; }
    if (!ir_wire_emit(ir, exact, len)) {
        free(exact);
        return FIRC_ERR_INVAL;
    }
    *out = exact;
    *out_len = len;
    return FIRC_OK;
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

static bool cur_bytes(ir_cursor_t *c, const uint8_t **out, size_t n) {
    if (n > c->len - c->pos) { return false; }
    if (out != NULL) { *out = c->p + c->pos; }
    c->pos += n;
    return true;
}

static bool cur_u8(ir_cursor_t *c, uint8_t *out) {
    const uint8_t *p = NULL;
    if (!cur_bytes(c, &p, 1)) { return false; }
    *out = p[0];
    return true;
}

static bool cur_u16le(ir_cursor_t *c, uint16_t *out) {
    const uint8_t *p = NULL;
    if (!cur_bytes(c, &p, 2)) { return false; }
    *out = rd16le(p);
    return true;
}

static bool cur_u32le(ir_cursor_t *c, uint32_t *out) {
    const uint8_t *p = NULL;
    if (!cur_bytes(c, &p, 4)) { return false; }
    *out = rd32le(p);
    return true;
}

static bool cur_i32le(ir_cursor_t *c, int32_t *out) {
    const uint8_t *p = NULL;
    if (!cur_bytes(c, &p, 4)) { return false; }
    *out = rd_i32le(p);
    return true;
}

typedef struct ir_wire_scan {
    uint16_t abi;
    uint16_t schema;
    uint32_t protocols;
    uint16_t profile_count;
    uint16_t asset_count;
    uint32_t asset_data_len;
    uint32_t stage_count;
    uint32_t position_count;
    uint32_t port_count;
    const uint8_t *asset_data_src;
    ir_layout_t layout;
} ir_wire_scan_t;

/* Zero-allocation structural validation of an encoded IR wire block. */
static firc_err_t ir_scan_wire(const uint8_t *data, size_t len, ir_wire_scan_t *out,
                               char *why, size_t why_cap) {
    if (data == NULL) { return ir_inval(why, why_cap, "IR decode data is null"); }
    if (len < FIRC_D2_IR_HEADER_LEN) { return ir_inval(why, why_cap, "truncated IR header"); }
    if (len > FIRC_D2_IR_WIRE_MAX_BYTES || !firc_strategy_limits_serialized_ok(len)) {
        return ir_fail(FIRC_ERR_LIMIT, why, why_cap, "IR wire exceeds limit");
    }
    if (memcmp(data, k_ir_magic, sizeof k_ir_magic) != 0) {
        return ir_inval(why, why_cap, "bad IR magic");
    }
    uint16_t abi = rd16le(data + 8);
    uint16_t schema = rd16le(data + 10);
    uint32_t total = rd32le(data + 12);
    if (abi != FIRC_D2_IR_ABI_VERSION || schema != FIRC_D2_IR_SCHEMA_VERSION) {
        return ir_inval(why, why_cap, "unsupported IR ABI/schema");
    }
    if (total != len) { return ir_inval(why, why_cap, "IR length header mismatch"); }
    uint32_t protocols = rd32le(data + 16);
    if (protocols != FIRC_PROTO_TCP) {
        return ir_inval(why, why_cap, "schema v1 IR supports TCP only");
    }
    uint16_t profile_count = rd16le(data + 20);
    uint16_t asset_count = rd16le(data + 22);
    uint32_t asset_data_len = rd32le(data + 24);
    if (!firc_d2_limits_profiles_ok(profile_count) ||
        !firc_d2_limits_assets_ok(asset_count)) {
        return ir_inval(why, why_cap, "IR profile or asset count out of range");
    }
    if (!firc_strategy_limits_serialized_ok(asset_data_len)) {
        return ir_fail(FIRC_ERR_LIMIT, why, why_cap, "IR asset data exceeds limit");
    }
    bool digest_zero = true;
    for (size_t i = 0; i < 32; i++) {
        if (data[28 + i] != 0) { digest_zero = false; }
    }
    if (digest_zero) { return ir_inval(why, why_cap, "IR strategy digest is empty"); }
    uint8_t body_sha[32];
    firc_sha256(data + FIRC_D2_IR_HEADER_LEN, len - FIRC_D2_IR_HEADER_LEN, body_sha);
    if (memcmp(body_sha, data + 60, sizeof body_sha) != 0) {
        return ir_fail(FIRC_ERR_PROTO, why, why_cap, "IR body digest mismatch");
    }
    size_t body_len = len - FIRC_D2_IR_HEADER_LEN;
    if ((size_t)asset_data_len > body_len) {
        return ir_inval(why, why_cap, "truncated or trailing bytes in IR body");
    }
    const uint8_t *asset_data_src =
        data + FIRC_D2_IR_HEADER_LEN + (body_len - (size_t)asset_data_len);
    if (asset_count > 0 && (size_t)asset_count * 40u > body_len) {
        return ir_inval(why, why_cap, "truncated IR assets");
    }
    ir_cursor_t ac = {data + FIRC_D2_IR_HEADER_LEN, body_len - (size_t)asset_data_len, 0};
    uint32_t expected_off = 0;
    for (unsigned i = 0; i < asset_count; i++) {
        uint32_t alen = 0, aoff = 0;
        const uint8_t *sha = NULL;
        if (!cur_u32le(&ac, &alen) || !cur_u32le(&ac, &aoff) || !cur_bytes(&ac, &sha, 32)) {
            return ir_inval(why, why_cap, "truncated IR assets");
        }
        if (!firc_d2_limits_asset_bytes_ok(alen)) {
            return ir_inval(why, why_cap, "asset %u length out of range", i);
        }
        if (aoff != expected_off || aoff > asset_data_len ||
            alen > asset_data_len - aoff) {
            return ir_inval(why, why_cap, "asset %u offset/length out of bounds", i);
        }
        uint8_t got_sha[32];
        firc_sha256(asset_data_src + aoff, alen, got_sha);
        if (memcmp(got_sha, sha, 32) != 0) {
            return ir_inval(why, why_cap, "asset %u digest mismatch", i);
        }
        for (unsigned j = 0; j < i; j++) {
            const uint8_t *other = data + FIRC_D2_IR_HEADER_LEN + (size_t)j * 40u + 8u;
            if (memcmp(other, sha, 32) == 0) {
                return ir_inval(why, why_cap, "asset %u duplicates an earlier asset", i);
            }
        }
        if (alen > UINT32_MAX - expected_off) {
            return ir_inval(why, why_cap, "asset table does not cover asset data");
        }
        expected_off += alen;
    }
    if (expected_off != asset_data_len) {
        return ir_inval(why, why_cap, "asset table does not cover asset data");
    }

    ir_cursor_t scan = {data + FIRC_D2_IR_HEADER_LEN, body_len, 0};
    if (asset_count > 0 && !cur_bytes(&scan, NULL, (size_t)asset_count * 40u)) {
        return ir_inval(why, why_cap, "truncated IR assets");
    }
    uint32_t stage_count = 0, position_count = 0, port_count = 0;
    for (unsigned pi = 0; pi < profile_count; pi++) {
        uint8_t network = 0, stages = 0, pos_count = 0, dummy = 0;
        uint16_t ports = 0;
        uint32_t payload = 0;
        if (!cur_u8(&scan, &network) || !cur_u8(&scan, &stages) || !cur_u16le(&scan, &ports) ||
            !cur_u32le(&scan, &payload)) {
            return ir_inval(why, why_cap, "truncated IR profile header");
        }
        (void)network;
        (void)payload;
        if (!firc_d2_limits_stages_ok(stages) || !firc_d2_limits_ports_ok(ports)) {
            return ir_inval(why, why_cap, "IR profile counts out of range");
        }
        if (ports > 0 && !cur_bytes(&scan, NULL, (size_t)ports * 4u)) {
            return ir_inval(why, why_cap, "truncated IR ports");
        }
        if ((uint32_t)stages > UINT32_MAX - stage_count ||
            (uint32_t)ports > UINT32_MAX - port_count) {
            return ir_inval(why, why_cap, "IR pool counts overflow");
        }
        stage_count += stages;
        port_count += ports;
        for (unsigned si = 0; si < stages; si++) {
            if (!cur_u8(&scan, &dummy) || !cur_u8(&scan, &dummy) || !cur_u8(&scan, &dummy) ||
                !cur_u8(&scan, &pos_count) || !cur_bytes(&scan, NULL, 20u)) {
                return ir_inval(why, why_cap, "truncated IR stage");
            }
            if (!firc_d2_limits_positions_ok(pos_count)) {
                return ir_inval(why, why_cap, "IR position count out of range");
            }
            if ((uint32_t)pos_count > UINT32_MAX - position_count) {
                return ir_inval(why, why_cap, "IR position count overflow");
            }
            position_count += pos_count;
            if (pos_count > 0 && !cur_bytes(&scan, NULL, (size_t)pos_count * 5u)) {
                return ir_inval(why, why_cap, "truncated IR positions");
            }
        }
    }
    if (!cur_bytes(&scan, NULL, asset_data_len) || scan.pos != scan.len) {
        return ir_inval(why, why_cap, "truncated or trailing bytes in IR body");
    }
    ir_layout_t layout;
    if (!layout_compute(profile_count, stage_count, position_count, port_count, asset_count,
                        asset_data_len, &layout)) {
        return ir_fail(FIRC_ERR_LIMIT, why, why_cap, "IR layout size overflow");
    }
    if (!firc_strategy_limits_strategy_resident_ok(layout.total_size)) {
        return ir_fail(FIRC_ERR_LIMIT, why, why_cap, "IR resident allocation exceeds %zu bytes",
                       FIRC_D2_STRATEGY_RESIDENT_MAX_BYTES);
    }
    out->abi = abi;
    out->schema = schema;
    out->protocols = protocols;
    out->profile_count = profile_count;
    out->asset_count = asset_count;
    out->asset_data_len = asset_data_len;
    out->stage_count = stage_count;
    out->position_count = position_count;
    out->port_count = port_count;
    out->asset_data_src = asset_data_src;
    out->layout = layout;
    return FIRC_OK;
}

firc_err_t firc_d2_ir_inspect_wire(const uint8_t *data, size_t len,
                                   size_t *resident_bytes, char *why, size_t why_cap) {
    ir_wire_scan_t scan;
    firc_err_t err = ir_scan_wire(data, len, &scan, why, why_cap);
    if (err != FIRC_OK) { return err; }
    if (resident_bytes != NULL) { *resident_bytes = scan.layout.total_size; }
    return FIRC_OK;
}

firc_err_t firc_d2_ir_decode(const uint8_t *data, size_t len, firc_d2_ir_t **out,
                             char *why, size_t why_cap) {
    if (out == NULL) { return ir_inval(why, why_cap, "IR decode output is null"); }
    *out = NULL;
    if (data == NULL) { return ir_inval(why, why_cap, "IR decode data is null"); }
    ir_wire_scan_t scan;
    firc_err_t serr = ir_scan_wire(data, len, &scan, why, why_cap);
    if (serr != FIRC_OK) { return serr; }
    firc_d2_ir_t *ir = calloc(1, scan.layout.total_size);
    if (ir == NULL) { return ir_fail(FIRC_ERR_NOMEM, why, why_cap, "out of memory"); }
    ir->abi_version = scan.abi;
    ir->schema_version = scan.schema;
    ir->protocols = scan.protocols;
    ir->profile_count = scan.profile_count;
    ir->asset_count = scan.asset_count;
    ir->asset_data_len = scan.asset_data_len;
    memcpy(ir->id_digest, data + 28, sizeof ir->id_digest);
    ir->total_size = (uint32_t)scan.layout.total_size;
    ir->stage_count = scan.stage_count;
    ir->position_count = scan.position_count;
    ir->port_count = scan.port_count;
    ir->profiles_off = scan.layout.profiles_off;
    ir->stages_off = scan.layout.stages_off;
    ir->positions_off = scan.layout.positions_off;
    ir->ports_off = scan.layout.ports_off;
    ir->assets_off = scan.layout.assets_off;
    ir->asset_data_off = scan.layout.asset_data_off;

    ir_cursor_t c = {data + FIRC_D2_IR_HEADER_LEN, len - FIRC_D2_IR_HEADER_LEN, 0};
    bool ok = true;
    for (unsigned i = 0; i < scan.asset_count && ok; i++) {
        uint32_t alen = 0, aoff = 0;
        const uint8_t *sha = NULL;
        ok = cur_u32le(&c, &alen) && cur_u32le(&c, &aoff) && cur_bytes(&c, &sha, 32);
        firc_d2_asset_t *a = &((firc_d2_asset_t *)((uint8_t *)ir + ir->assets_off))[i];
        a->len = alen;
        a->offset = aoff;
        if (sha != NULL) { memcpy(a->sha256, sha, 32); }
    }
    uint32_t stage_used = 0, pos_used = 0, port_used = 0, profile_used = 0;
    for (unsigned pi = 0; pi < scan.profile_count && ok; pi++) {
        uint8_t network = 0, stages = 0;
        uint16_t ports = 0;
        uint32_t payload = 0;
        ok = cur_u8(&c, &network) && cur_u8(&c, &stages) && cur_u16le(&c, &ports) &&
             cur_u32le(&c, &payload);
        if (!ok) { break; }
        firc_d2_profile_t *p =
            &((firc_d2_profile_t *)((uint8_t *)ir + ir->profiles_off))[pi];
        profile_used++;
        p->network = network;
        p->stage_count = stages;
        p->port_range_count = ports;
        p->payload_mask = payload;
        p->stage_first = stage_used;
        p->port_first = port_used;
        for (unsigned ri = 0; ri < ports && ok; ri++) {
            uint16_t first = 0, last = 0;
            ok = cur_u16le(&c, &first) && cur_u16le(&c, &last);
            if (ok) {
                firc_d2_port_range_t *r =
                    &((firc_d2_port_range_t *)((uint8_t *)ir + ir->ports_off))[port_used++];
                r->first = first;
                r->last = last;
            }
        }
        for (unsigned si = 0; si < stages && ok; si++) {
            uint8_t kind = 0, flags = 0, repeats = 0, pos_count = 0;
            uint16_t delay_ms = 0, seqovl = 0;
            int32_t tcp_seq = 0, tcp_ts = 0, blob_asset = 0, pattern_asset = 0;
            ok = cur_u8(&c, &kind) && cur_u8(&c, &flags) && cur_u8(&c, &repeats) &&
                 cur_u8(&c, &pos_count) && cur_u16le(&c, &delay_ms) && cur_u16le(&c, &seqovl) &&
                 cur_i32le(&c, &tcp_seq) && cur_i32le(&c, &tcp_ts) &&
                 cur_i32le(&c, &blob_asset) && cur_i32le(&c, &pattern_asset);
            if (!ok) { break; }
            firc_d2_stage_t *st =
                &((firc_d2_stage_t *)((uint8_t *)ir + ir->stages_off))[stage_used++];
            st->kind = kind;
            st->flags = flags;
            st->repeats = repeats;
            st->pos_count = pos_count;
            st->delay_ms = delay_ms;
            st->seqovl = seqovl;
            st->tcp_seq = tcp_seq;
            st->tcp_ts = tcp_ts;
            st->blob_asset = blob_asset;
            st->pattern_asset = pattern_asset;
            st->pos_first = pos_used;
            for (unsigned k = 0; k < pos_count && ok; k++) {
                uint8_t base = 0;
                int32_t value = 0;
                ok = cur_u8(&c, &base) && cur_i32le(&c, &value);
                if (ok) {
                    firc_d2_pos_t *pos =
                        &((firc_d2_pos_t *)((uint8_t *)ir + ir->positions_off))[pos_used++];
                    pos->base = base;
                    pos->value = value;
                }
            }
        }
    }
    if (ok) { ok = cur_bytes(&c, NULL, scan.asset_data_len) && c.pos == c.len; }
    if (!ok || profile_used != scan.profile_count || stage_used != scan.stage_count ||
        pos_used != scan.position_count || port_used != scan.port_count) {
        free(ir);
        return ir_inval(why, why_cap, "malformed IR body");
    }
    if (scan.asset_data_len > 0) {
        memcpy((uint8_t *)ir + ir->asset_data_off, scan.asset_data_src, scan.asset_data_len);
    }
    firc_err_t verr = validate_ir(ir, true, why, why_cap);
    if (verr != FIRC_OK) {
        free(ir);
        return verr;
    }
    *out = ir;
    return FIRC_OK;
}
