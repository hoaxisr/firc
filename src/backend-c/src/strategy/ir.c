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

firc_err_t firc_d2_ir_build_add_profile(firc_d2_ir_build_t *build, const firc_d2_profile_t *profile) {
    if (!firc_d2_limits_profiles_ok((size_t)build->profile_count + 1u)) { return FIRC_ERR_LIMIT; }
    firc_err_t err = reserve_array((void **)&build->profiles, build->profile_count,
                                   &build->profile_cap, sizeof *build->profiles);
    if (err != FIRC_OK) { return err; }
    build->profiles[build->profile_count++] = *profile;
    return FIRC_OK;
}

firc_err_t firc_d2_ir_build_add_stage(firc_d2_ir_build_t *build, const firc_d2_stage_t *stage) {
    if (build->stage_count >= FIRC_D2_MAX_PROFILES * FIRC_D2_MAX_STAGES) { return FIRC_ERR_LIMIT; }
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
    firc_bytebuf_init_bounded(&b, FIRC_STRATEGY_SERIALIZED_MAX_BYTES);
#define CAN_APPEND(expr)                     \
    do {                                     \
        err = (expr);                        \
        if (err != FIRC_OK) { goto fail; }   \
    } while (0)
    CAN_APPEND(bb_str(&b, "firc.desync2.canonical/v1"));
    CAN_APPEND(bb_u32be(&b, ir->protocols));
    CAN_APPEND(bb_u16be(&b, ir->profile_count));
    for (unsigned pi = 0; pi < ir->profile_count; pi++) {
        const firc_d2_profile_t *p = firc_d2_ir_profile(ir, pi);
        CAN_APPEND(bb_u8(&b, p->network));
        CAN_APPEND(bb_u8(&b, p->stage_count));
        CAN_APPEND(bb_u16be(&b, p->port_range_count));
        CAN_APPEND(bb_u32be(&b, p->payload_mask));
        for (unsigned ri = 0; ri < p->port_range_count; ri++) {
            const firc_d2_port_range_t *r = firc_d2_ir_port(ir, pi, ri);
            CAN_APPEND(bb_u16be(&b, r->first));
            CAN_APPEND(bb_u16be(&b, r->last));
        }
        for (unsigned si = 0; si < p->stage_count; si++) {
            const firc_d2_stage_t *s = firc_d2_ir_stage(ir, pi, si);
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
                    const firc_d2_asset_t *a = firc_d2_ir_asset(ir, (uint32_t)ref);
                    CAN_APPEND(bb_u32be(&b, a->len));
                    CAN_APPEND(firc_bytebuf_append(&b, a->sha256, sizeof a->sha256));
                }
            }
            for (unsigned k = 0; k < s->pos_count; k++) {
                const firc_d2_pos_t *pos = firc_d2_ir_pos(ir, pi, si, k);
                CAN_APPEND(bb_u8(&b, pos->base));
                CAN_APPEND(bb_i32be(&b, pos->value));
            }
        }
    }
#undef CAN_APPEND
    firc_sha256(b.data, b.len, digest_out);
    if (canonical_out != NULL) {
        uint8_t *exact = malloc(b.len);
        if (exact == NULL) {
            err = FIRC_ERR_NOMEM;
            goto fail;
        }
        memcpy(exact, b.data, b.len);
        *canonical_out = exact;
        if (canonical_len != NULL) { *canonical_len = b.len; }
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
    firc_err_t err = validate_ir(ir, true, why, sizeof why);
    if (err != FIRC_OK) { return err; }
    firc_bytebuf_t b;
    firc_bytebuf_init_bounded(&b, FIRC_STRATEGY_SERIALIZED_MAX_BYTES);
    uint8_t zero_header[FIRC_D2_IR_HEADER_LEN] = {0};
    err = firc_bytebuf_append(&b, zero_header, sizeof zero_header);
    if (err != FIRC_OK) { goto fail; }
#define ENC_APPEND(expr)                     \
    do {                                     \
        err = (expr);                        \
        if (err != FIRC_OK) { goto fail; }   \
    } while (0)
    for (unsigned i = 0; i < ir->asset_count; i++) {
        const firc_d2_asset_t *a = firc_d2_ir_asset(ir, i);
        ENC_APPEND(bb_u32le(&b, a->len));
        ENC_APPEND(bb_u32le(&b, a->offset));
        ENC_APPEND(firc_bytebuf_append(&b, a->sha256, sizeof a->sha256));
    }
    for (unsigned pi = 0; pi < ir->profile_count; pi++) {
        const firc_d2_profile_t *p = firc_d2_ir_profile(ir, pi);
        ENC_APPEND(bb_u8(&b, p->network));
        ENC_APPEND(bb_u8(&b, p->stage_count));
        ENC_APPEND(bb_u16le(&b, p->port_range_count));
        ENC_APPEND(bb_u32le(&b, p->payload_mask));
        for (unsigned ri = 0; ri < p->port_range_count; ri++) {
            const firc_d2_port_range_t *r = firc_d2_ir_port(ir, pi, ri);
            ENC_APPEND(bb_u16le(&b, r->first));
            ENC_APPEND(bb_u16le(&b, r->last));
        }
        for (unsigned si = 0; si < p->stage_count; si++) {
            const firc_d2_stage_t *s = firc_d2_ir_stage(ir, pi, si);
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
                const firc_d2_pos_t *pos = firc_d2_ir_pos(ir, pi, si, k);
                ENC_APPEND(bb_u8(&b, pos->base));
                ENC_APPEND(bb_i32le(&b, pos->value));
            }
        }
    }
    ENC_APPEND(firc_bytebuf_append(&b, firc_d2_ir_asset_data(ir), ir->asset_data_len));
#undef ENC_APPEND
    if (!firc_strategy_limits_serialized_ok(b.len)) {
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
    uint8_t *exact = malloc(b.len);
    if (exact == NULL) {
        err = FIRC_ERR_NOMEM;
        goto fail;
    }
    memcpy(exact, b.data, b.len);
    *out = exact;
    *out_len = b.len;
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

static bool cur_bytes(ir_cursor_t *c, const uint8_t **out, size_t n) {
    if (n > c->len - c->pos) { return false; }
    if (out != NULL) { *out = c->p + c->pos; }
    c->pos += n;
    return true;
}

static bool cur_skip(ir_cursor_t *c, size_t n) {
    return cur_bytes(c, NULL, n);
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

firc_err_t firc_d2_ir_decode(const uint8_t *data, size_t len, firc_d2_ir_t **out,
                             char *why, size_t why_cap) {
    if (out == NULL) { return ir_inval(why, why_cap, "IR decode output is null"); }
    *out = NULL;
    if (data == NULL) { return ir_inval(why, why_cap, "IR decode data is null"); }
    if (len < FIRC_D2_IR_HEADER_LEN) { return ir_inval(why, why_cap, "truncated IR header"); }
    if (!firc_strategy_limits_serialized_ok(len)) {
        return ir_fail(FIRC_ERR_LIMIT, why, why_cap, "IR wire exceeds serialized limit");
    }
    if (memcmp(data, FIRC_D2_IR_MAGIC, FIRC_D2_IR_MAGIC_LEN) != 0) {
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
    uint8_t body_sha[32];
    firc_sha256(data + FIRC_D2_IR_HEADER_LEN, len - FIRC_D2_IR_HEADER_LEN, body_sha);
    if (memcmp(body_sha, data + 60, sizeof body_sha) != 0) {
        return ir_fail(FIRC_ERR_PROTO, why, why_cap, "IR body digest mismatch");
    }

    ir_cursor_t scan = {data + FIRC_D2_IR_HEADER_LEN, len - FIRC_D2_IR_HEADER_LEN, 0};
    if (asset_count > 0 && !cur_skip(&scan, (size_t)asset_count * 40u)) {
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
        if (ports > 0 && !cur_skip(&scan, (size_t)ports * 4u)) {
            return ir_inval(why, why_cap, "truncated IR ports");
        }
        stage_count += stages;
        port_count += ports;
        for (unsigned si = 0; si < stages; si++) {
            if (!cur_u8(&scan, &dummy) || !cur_u8(&scan, &dummy) || !cur_u8(&scan, &dummy) ||
                !cur_u8(&scan, &pos_count) || !cur_skip(&scan, 20u)) {
                return ir_inval(why, why_cap, "truncated IR stage");
            }
            if (!firc_d2_limits_positions_ok(pos_count)) {
                return ir_inval(why, why_cap, "IR position count out of range");
            }
            position_count += pos_count;
            if (pos_count > 0 && !cur_skip(&scan, (size_t)pos_count * 5u)) {
                return ir_inval(why, why_cap, "truncated IR positions");
            }
        }
    }
    if (!cur_bytes(&scan, NULL, asset_data_len) || scan.pos != scan.len) {
        return ir_inval(why, why_cap, "truncated or trailing bytes in IR body");
    }
    const uint8_t *asset_data_src =
        data + FIRC_D2_IR_HEADER_LEN + (scan.len - asset_data_len);

    ir_layout_t layout;
    if (!layout_compute(profile_count, stage_count, position_count, port_count, asset_count,
                        asset_data_len, &layout)) {
        return ir_fail(FIRC_ERR_LIMIT, why, why_cap, "IR layout size overflow");
    }
    if (!firc_strategy_limits_strategy_resident_ok(layout.total_size)) {
        return ir_fail(FIRC_ERR_LIMIT, why, why_cap, "IR resident allocation exceeds %zu bytes",
                       FIRC_D2_STRATEGY_RESIDENT_MAX_BYTES);
    }
    firc_d2_ir_t *ir = calloc(1, layout.total_size);
    if (ir == NULL) { return ir_fail(FIRC_ERR_NOMEM, why, why_cap, "out of memory"); }
    ir->abi_version = abi;
    ir->schema_version = schema;
    ir->protocols = protocols;
    ir->profile_count = profile_count;
    ir->asset_count = asset_count;
    ir->asset_data_len = asset_data_len;
    memcpy(ir->id_digest, data + 28, sizeof ir->id_digest);
    ir->total_size = (uint32_t)layout.total_size;
    ir->stage_count = stage_count;
    ir->position_count = position_count;
    ir->port_count = port_count;
    ir->profiles_off = layout.profiles_off;
    ir->stages_off = layout.stages_off;
    ir->positions_off = layout.positions_off;
    ir->ports_off = layout.ports_off;
    ir->assets_off = layout.assets_off;
    ir->asset_data_off = layout.asset_data_off;

    ir_cursor_t c = {data + FIRC_D2_IR_HEADER_LEN, len - FIRC_D2_IR_HEADER_LEN, 0};
    bool ok = true;
    for (unsigned i = 0; i < asset_count && ok; i++) {
        uint32_t alen = 0, aoff = 0;
        const uint8_t *sha = NULL;
        ok = cur_u32le(&c, &alen) && cur_u32le(&c, &aoff) && cur_bytes(&c, &sha, 32);
        firc_d2_asset_t *a = &((firc_d2_asset_t *)((uint8_t *)ir + ir->assets_off))[i];
        a->len = alen;
        a->offset = aoff;
        if (sha != NULL) { memcpy(a->sha256, sha, 32); }
    }
    uint32_t stage_used = 0, pos_used = 0, port_used = 0;
    for (unsigned pi = 0; pi < profile_count && ok; pi++) {
        uint8_t network = 0, stages = 0;
        uint16_t ports = 0;
        uint32_t payload = 0;
        ok = cur_u8(&c, &network) && cur_u8(&c, &stages) && cur_u16le(&c, &ports) &&
             cur_u32le(&c, &payload);
        if (!ok) { break; }
        firc_d2_profile_t *p =
            &((firc_d2_profile_t *)((uint8_t *)ir + ir->profiles_off))[pi];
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
            firc_d2_stage_t *s =
                &((firc_d2_stage_t *)((uint8_t *)ir + ir->stages_off))[stage_used++];
            s->kind = kind;
            s->flags = flags;
            s->repeats = repeats;
            s->pos_count = pos_count;
            s->delay_ms = delay_ms;
            s->seqovl = seqovl;
            s->tcp_seq = tcp_seq;
            s->tcp_ts = tcp_ts;
            s->blob_asset = blob_asset;
            s->pattern_asset = pattern_asset;
            s->pos_first = pos_used;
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
    if (ok) { ok = cur_bytes(&c, NULL, asset_data_len) && c.pos == c.len; }
    if (!ok) {
        free(ir);
        return ir_inval(why, why_cap, "malformed IR body");
    }
    if (stage_used != stage_count || pos_used != position_count || port_used != port_count) {
        free(ir);
        return ir_inval(why, why_cap, "IR count mismatch");
    }
    if (asset_data_len > 0) {
        memcpy((uint8_t *)ir + ir->asset_data_off, asset_data_src, asset_data_len);
    }
    firc_err_t verr = validate_ir(ir, true, why, why_cap);
    if (verr != FIRC_OK) {
        free(ir);
        return verr;
    }
    *out = ir;
    return FIRC_OK;
}
