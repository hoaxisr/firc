#ifndef D2_TESTIR_H
#define D2_TESTIR_H

#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#include "firc/strategy_ir.h"
#include "firc/strategy_limits.h"

/* Small in-test builder for compact PR-1 IR blocks (no JSON/compiler). */
#define D2_TIR_MAX_PROFILES 8u
#define D2_TIR_MAX_STAGES_PER_PROFILE 4u
#define D2_TIR_MAX_STAGES 16u
#define D2_TIR_MAX_POS 64u
#define D2_TIR_MAX_PORTS 16u

typedef struct d2_test_stage {
    firc_d2_stage_t st;
    uint8_t npos;
    firc_d2_pos_t pos[FIRC_D2_MAX_POS];
} d2_test_stage_t;

typedef struct d2_test_profile {
    firc_d2_profile_t p;
    uint8_t nstages;
    uint8_t nports;
    d2_test_stage_t stages[D2_TIR_MAX_STAGES_PER_PROFILE];
    firc_d2_port_range_t ports[D2_TIR_MAX_PORTS];
} d2_test_profile_t;

typedef struct d2_test_ir {
    uint8_t nprofiles;
    d2_test_profile_t profiles[D2_TIR_MAX_PROFILES];
} d2_test_ir_t;

static inline void d2_tir_reset(d2_test_ir_t *ir) {
    memset(ir, 0, sizeof *ir);
}

static inline d2_test_profile_t *d2_tir_add_profile(d2_test_ir_t *ir, uint32_t payload_mask) {
    if (ir->nprofiles >= D2_TIR_MAX_PROFILES) { return NULL; }
    d2_test_profile_t *p = &ir->profiles[ir->nprofiles++];
    memset(p, 0, sizeof *p);
    p->p.network = FIRC_D2_NET_TCP;
    p->p.payload_mask = payload_mask;
    p->p.port_range_count = 0;
    return p;
}

static inline void d2_tir_add_port(d2_test_profile_t *p, uint16_t first, uint16_t last) {
    if (p->nports < D2_TIR_MAX_PORTS) {
        p->ports[p->nports].first = first;
        p->ports[p->nports].last = last;
        p->nports++;
    }
}

static inline d2_test_stage_t *d2_tir_add_stage(d2_test_profile_t *p, uint8_t kind) {
    if (p->nstages >= D2_TIR_MAX_STAGES_PER_PROFILE) { return NULL; }
    d2_test_stage_t *s = &p->stages[p->nstages++];
    memset(s, 0, sizeof *s);
    s->st.kind = kind;
    s->st.repeats = 1;
    s->st.blob_asset = -1;
    s->st.pattern_asset = -1;
    return s;
}

static inline void d2_tir_add_pos(d2_test_stage_t *s, uint8_t base, int32_t value) {
    if (s->npos < FIRC_D2_MAX_POS) {
        s->pos[s->npos].base = base;
        s->pos[s->npos].value = value;
        s->npos++;
    }
}

static inline uint32_t d2_tir_profile_offset(const d2_test_ir_t *ir, const d2_test_profile_t *p) {
    return (uint32_t)(p - ir->profiles);
}

/* Builds one compact IR block in the same pool order as PR-1 ir.c. */
static inline firc_d2_ir_t *d2_tir_build(const d2_test_ir_t *ir, size_t *size_out) {
    uint32_t stage_count = 0, pos_count = 0, port_count = 0;
    for (uint32_t i = 0; i < ir->nprofiles; i++) {
        const d2_test_profile_t *p = &ir->profiles[i];
        stage_count += p->nstages;
        port_count += p->nports;
        for (uint32_t j = 0; j < p->nstages; j++) { pos_count += p->stages[j].npos; }
    }
    if (stage_count > D2_TIR_MAX_STAGES || pos_count > D2_TIR_MAX_POS ||
        port_count > D2_TIR_MAX_PORTS) {
        return NULL;
    }
    size_t off = sizeof(firc_d2_ir_t);
    uint32_t profiles_off = (uint32_t)off;
    off += (size_t)ir->nprofiles * sizeof(firc_d2_profile_t);
    uint32_t stages_off = (uint32_t)off;
    off += (size_t)stage_count * sizeof(firc_d2_stage_t);
    uint32_t positions_off = (uint32_t)off;
    off += (size_t)pos_count * sizeof(firc_d2_pos_t);
    uint32_t ports_off = (uint32_t)off;
    off += (size_t)port_count * sizeof(firc_d2_port_range_t);
    uint32_t assets_off = (uint32_t)off;
    uint32_t asset_data_off = (uint32_t)off;
    uint8_t *raw = calloc(1u, off);
    if (raw == NULL) { return NULL; }
    firc_d2_ir_t *out = (firc_d2_ir_t *)(void *)raw;
    out->abi_version = FIRC_D2_IR_ABI_VERSION;
    out->schema_version = FIRC_D2_IR_SCHEMA_VERSION;
    out->protocols = FIRC_PROTO_TCP;
    out->profile_count = ir->nprofiles;
    out->asset_count = 0;
    out->asset_data_len = 0;
    out->id_digest[0] = 1u;
    out->total_size = (uint32_t)off;
    out->stage_count = stage_count;
    out->position_count = pos_count;
    out->port_count = port_count;
    out->profiles_off = profiles_off;
    out->stages_off = stages_off;
    out->positions_off = positions_off;
    out->ports_off = ports_off;
    out->assets_off = assets_off;
    out->asset_data_off = asset_data_off;
    firc_d2_profile_t *profiles = (firc_d2_profile_t *)(void *)(raw + profiles_off);
    firc_d2_stage_t *stages = (firc_d2_stage_t *)(void *)(raw + stages_off);
    firc_d2_pos_t *positions = (firc_d2_pos_t *)(void *)(raw + positions_off);
    firc_d2_port_range_t *ports = (firc_d2_port_range_t *)(void *)(raw + ports_off);
    uint32_t sf = 0, pf = 0, pfpos = 0, portf = 0;
    (void)pfpos;
    for (uint32_t i = 0; i < ir->nprofiles; i++) {
        const d2_test_profile_t *src = &ir->profiles[i];
        firc_d2_profile_t *dst = &profiles[i];
        *dst = src->p;
        dst->stage_count = src->nstages;
        dst->stage_first = sf;
        dst->port_range_count = src->nports;
        dst->port_first = portf;
        for (uint32_t r = 0; r < src->nports; r++) { ports[portf + r] = src->ports[r]; }
        portf += src->nports;
        for (uint32_t j = 0; j < src->nstages; j++) {
            const d2_test_stage_t *ss = &src->stages[j];
            firc_d2_stage_t *ds = &stages[sf + j];
            *ds = ss->st;
            ds->pos_count = ss->npos;
            ds->pos_first = pf;
            for (uint32_t k = 0; k < ss->npos; k++) { positions[pf + k] = ss->pos[k]; }
            pf += ss->npos;
        }
        sf += src->nstages;
    }
    if (size_out != NULL) { *size_out = off; }
    return out;
}

#endif
