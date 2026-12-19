#include "desync2/d2policy_adapter.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "firc/strategy_requirements.h"
#include "firc/strategy_limits.h"
#include "desync2/d2boot.h"
#include "desync2/d2raw.h"

static void adp_set_why(char *why, size_t why_len, const char *msg) {
    if (why != NULL && why_len > 0u) {
        snprintf(why, why_len, "%s", msg != NULL ? msg : "");
    }
}

firc_err_t d2policy_registry_load_fd(int fd, bool reserve_given, size_t reserve,
                                     const d2_io_ops_t *io, d2_registry_t *reg,
                                     firc_strategy_error_t *err) {
    const d2_io_ops_t *use = io != NULL ? io : &d2_io_sys;
    if (err != NULL) { firc_strategy_error_clear(err); }
    if (reserve_given && (reserve == 0u || reserve > D2_BOOT_RESERVE_MAX)) {
        if (fd >= 0) {
            if (use->close != NULL) { (void)use->close(fd); }
            else { (void)close(fd); }
        }
        firc_strategy_error_set(err, FIRC_STRATEGY_ERROR_SET_LIMIT, "reserve",
                                reserve == 0u ? "granted reservation is zero"
                                              : "granted reservation exceeds the per-launch registry budget");
        return FIRC_ERR_LIMIT;
    }
    if (fd < 0) {
        firc_strategy_error_set(err, FIRC_STRATEGY_ERROR_OTHER, "snapshot",
                                "snapshot fd is invalid");
        return FIRC_ERR_INVAL;
    }
    return d2_registry_load_fd_ops(fd, reserve_given ? reserve : D2_REGISTRY_GRANT_NONE, NULL,
                                   use, reg, err);
}

static const char *local_reason_for(uint8_t local) {
    switch (local) {
    case D2POLICY_LOCAL_OK:
        return "";
    case D2POLICY_LOCAL_RAW_NO_CAPS:
        return "raw-required D2 strategy: runtime raw capabilities unavailable";
    case D2POLICY_LOCAL_RAW_UNSUPPORTED:
        return "raw-required D2 strategy is unsupported or non-consuming";
    case D2POLICY_LOCAL_UNSUPPORTED:
    default:
        return "D2 strategy requirements are unsupported";
    }
}

const char *d2policy_local_reason_name(uint8_t local) { return local_reason_for(local); }

static int is_d1_slot_entry(const firc_snapshot_entry_t *e, uint8_t protos, unsigned slot) {
    if (e == NULL || e->source != FIRC_SOURCE_BUILTIN_D1 || e->engine != FIRC_ENGINE_DESYNC1) {
        return 0;
    }
    if (!e->valid || !e->compatible) { return 0; }
    if (e->d1.protocols != protos || e->d1.slot != slot) { return 0; }
    if (!firc_strategy_protocol_covers(e->protocols, protos)) { return 0; }
    return 1;
}

static int d2_includable(const firc_snapshot_entry_t *e) {
    if (e == NULL || e->source != FIRC_SOURCE_EXTERNAL_D2 || e->engine != FIRC_ENGINE_DESYNC2) {
        return 0;
    }
    if (!e->valid || !e->compatible) { return 0; }
    if (!firc_strategy_protocol_covers(e->protocols, FIRC_PROTO_TCP)) { return 0; }
    if (e->ir == NULL) { return 0; }
    return 1;
}

static uint8_t classify_d2_local(const d2_entry_view_t *view, const d2_caps_t *caps_override,
                                 bool *caps_probed_flag, const d2_caps_t **caps_cache,
                                 size_t *flow_ok, size_t *raw_ok, size_t *raw_no_caps,
                                 size_t *raw_unsupported, size_t *unsupported) {
    uint32_t req = view->requirements;
    if ((req & FIRC_D2_REQ_FLOW_STREAM) == 0u || (req & ~FIRC_D2_REQ_KNOWN_MASK) != 0u) {
        (*unsupported)++;
        return D2POLICY_LOCAL_UNSUPPORTED;
    }
    if ((req & FIRC_D2_REQ_RAW_MASK) == 0u) {
        (*flow_ok)++;
        return D2POLICY_LOCAL_OK;
    }
    enum d2_raw_plan_status rs = d2_raw_ir_check(view->ir);
    if (rs != D2_RAW_PLAN_OK) {
        (*raw_unsupported)++;
        return D2POLICY_LOCAL_RAW_UNSUPPORTED;
    }
    const d2_caps_t *caps;
    if (caps_override != NULL) {
        caps = caps_override;
        *caps_probed_flag = true;
        *caps_cache = caps;
    } else {
        if (*caps_cache == NULL) {
            *caps_cache = d2_caps_process_once(&d2_caps_sys);
            *caps_probed_flag = true;
        }
        caps = *caps_cache;
    }
    if (caps == NULL || !d2_caps_satisfy(caps, req)) {
        (*raw_no_caps)++;
        return D2POLICY_LOCAL_RAW_NO_CAPS;
    }
    (*raw_ok)++;
    return D2POLICY_LOCAL_OK;
}

int d2policy_cands_build(struct d2policy_cands *out, const d2_registry_t *reg,
                         const d2_caps_t *caps_override, struct d2policy_diag *diag,
                         char *why, size_t why_len) {
    if (out == NULL || reg == NULL) {
        adp_set_why(why, why_len, "invalid candidate builder arguments");
        return -1;
    }
    memset(out, 0, sizeof *out);
    struct d2policy_diag d;
    memset(&d, 0, sizeof d);
    size_t total = d2_registry_count(reg);
    d.registry_entries = total;
    int tcp_idx[46];
    int quic_idx[25];
    for (int i = 0; i < 46; i++) { tcp_idx[i] = -1; }
    for (int i = 0; i < 25; i++) { quic_idx[i] = -1; }
    size_t include = 0;
    for (size_t i = 0; i < total; i++) {
        const firc_snapshot_entry_t *e = d2_registry_entry(reg, i);
        if (e == NULL) { d.skipped_unknown++; continue; }
        if (e->source == FIRC_SOURCE_BUILTIN_D1 && e->engine == FIRC_ENGINE_DESYNC1) {
            if (!e->valid) { d.skipped_invalid++; continue; }
            if (!e->compatible) { d.skipped_incompatible++; continue; }
            if (e->d1.protocols == FIRC_PROTO_TCP && e->d1.slot <= 45 &&
                firc_strategy_protocol_covers(e->protocols, FIRC_PROTO_TCP)) {
                if (tcp_idx[e->d1.slot] >= 0) { d.skipped_duplicate++; continue; }
                tcp_idx[e->d1.slot] = (int)i;
                include++;
            } else if (e->d1.protocols == FIRC_PROTO_QUIC && e->d1.slot <= 24 &&
                       firc_strategy_protocol_covers(e->protocols, FIRC_PROTO_QUIC)) {
                if (quic_idx[e->d1.slot] >= 0) { d.skipped_duplicate++; continue; }
                quic_idx[e->d1.slot] = (int)i;
                include++;
            } else {
                d.skipped_unsupported++;
            }
        } else if (e->source == FIRC_SOURCE_EXTERNAL_D2 && e->engine == FIRC_ENGINE_DESYNC2) {
            if (!e->valid) { d.skipped_invalid++; continue; }
            if (!e->compatible) { d.skipped_incompatible++; continue; }
            if (!d2_includable(e)) { d.skipped_unsupported++; continue; }
            include++;
        } else {
            d.skipped_unknown++;
        }
    }
    if (include > 0u) {
        out->views = calloc(include, sizeof *out->views);
        out->desc = calloc(include, sizeof *out->desc);
        out->local = calloc(include, sizeof *out->local);
        out->local_reason = calloc(include, sizeof *out->local_reason);
        if (out->views == NULL || out->desc == NULL || out->local == NULL ||
            out->local_reason == NULL) {
            d2policy_cands_free(out);
            adp_set_why(why, why_len, "out of memory for policy candidate views");
            return -1;
        }
    }
    const d2_caps_t *caps_cache = NULL;
    size_t k = 0;
    size_t d1_count = 0;
    /* D1 TCP by legacy slot 0..45. */
    for (unsigned slot = 0; slot <= 45u; slot++) {
        int idx = tcp_idx[slot];
        if (idx < 0) { continue; }
        const firc_snapshot_entry_t *e = d2_registry_entry(reg, (size_t)idx);
        if (e == NULL || !is_d1_slot_entry(e, FIRC_PROTO_TCP, slot)) { continue; }
        d2_registry_view_at(reg, (size_t)idx, &out->views[k]);
        uint8_t flags = POL_CAND_CAN_PLAY | POL_CAND_CAN_PROBE;
        if (slot == 0u) { flags |= POL_CAND_PLAIN; }
        pol_candidate_desc_init(&out->desc[k], (const uint8_t *)e->id, strlen(e->id), e->name,
                                (uint8_t)POL_ENGINE_D1, POL_PROTO_BIT_TCP, (int16_t)slot, 1, flags,
                                &out->views[k]);
        out->local[k] = D2POLICY_LOCAL_OK;
        out->local_reason[k] = local_reason_for(D2POLICY_LOCAL_OK);
        k++;
        d1_count++;
        if (slot == 0u) { d.d1_noop++; }
    }
    /* D1 QUIC by legacy slot 0..24. */
    for (unsigned slot = 0; slot <= 24u; slot++) {
        int idx = quic_idx[slot];
        if (idx < 0) { continue; }
        const firc_snapshot_entry_t *e = d2_registry_entry(reg, (size_t)idx);
        if (e == NULL || !is_d1_slot_entry(e, FIRC_PROTO_QUIC, slot)) { continue; }
        d2_registry_view_at(reg, (size_t)idx, &out->views[k]);
        uint8_t flags = POL_CAND_CAN_PLAY | POL_CAND_CAN_PROBE;
        if (slot == 0u) { flags |= POL_CAND_PLAIN; }
        pol_candidate_desc_init(&out->desc[k], (const uint8_t *)e->id, strlen(e->id), e->name,
                                (uint8_t)POL_ENGINE_D1, POL_PROTO_BIT_QUIC, (int16_t)slot, 1, flags,
                                &out->views[k]);
        out->local[k] = D2POLICY_LOCAL_OK;
        out->local_reason[k] = local_reason_for(D2POLICY_LOCAL_OK);
        k++;
        d1_count++;
        if (slot == 0u) { d.d1_noop++; }
    }
    /* D2 bytewise by ID (registry entries are ID-sorted). */
    size_t d2_count = 0;
    for (size_t i = 0; i < total && k < include; i++) {
        const firc_snapshot_entry_t *e = d2_registry_entry(reg, i);
        if (!d2_includable(e)) { continue; }
        d2_registry_view_at(reg, i, &out->views[k]);
        uint8_t local = classify_d2_local(&out->views[k], caps_override, &d.raw_caps_probed,
                                          &caps_cache, &d.d2_flow_local_ok, &d.d2_raw_local_ok,
                                          &d.d2_raw_missing_caps, &d.d2_raw_unsupported,
                                          &d.d2_unsupported);
        /* Locally available D2 candidates are both live-playable and
         * probeable (flow-only always; raw-required only when local raw
         * capabilities permit).  Raw-missing/unsupported stay unselectable
         * and unprobeable (flags 0), never dropped. */
        uint8_t flags = (local == D2POLICY_LOCAL_OK)
                            ? (uint8_t)(POL_CAND_CAN_PLAY | POL_CAND_CAN_PROBE)
                            : 0u;
        pol_candidate_desc_init(&out->desc[k], (const uint8_t *)e->id, strlen(e->id), e->name,
                                (uint8_t)POL_ENGINE_D2, POL_PROTO_BIT_TCP, (int16_t)-1, 0, flags,
                                &out->views[k]);
        out->local[k] = local;
        out->local_reason[k] = local_reason_for(local);
        k++;
        d2_count++;
    }
    out->count = k;
    out->d1_count = d1_count;
    out->d2_count = d2_count;
    d.included = k;
    d.included_d1 = d1_count;
    d.included_d2 = d2_count;
    if (diag != NULL) { *diag = d; }
    return 0;
}

void d2policy_cands_free(struct d2policy_cands *c) {
    if (c == NULL) { return; }
    free(c->views);
    free(c->desc);
    free(c->local);
    free(c->local_reason);
    memset(c, 0, sizeof *c);
}

bool d2policy_cands_has_id(const struct d2policy_cands *c, const uint8_t *id, size_t len) {
    if (c == NULL || id == NULL || len == 0u) { return false; }
    for (size_t i = 0; i < c->count; i++) {
        const struct pol_candidate_desc *d = &c->desc[i];
        if ((size_t)d->id_len == len && memcmp(d->id, id, len) == 0) { return true; }
    }
    return false;
}

int d2policy_cands_find_d1_slot(const struct d2policy_cands *c, uint8_t pol_proto, int slot,
                                uint16_t *out_index) {
    if (c == NULL || slot < 0 || (pol_proto != POL_PROTO_TCP && pol_proto != POL_PROTO_QUIC)) {
        return -1;
    }
    uint8_t want = pol_proto == POL_PROTO_QUIC ? POL_PROTO_BIT_QUIC : POL_PROTO_BIT_TCP;
    int max = pol_proto == POL_PROTO_QUIC ? 24 : 45;
    if (slot > max) { return -1; }
    for (size_t i = 0; i < c->count; i++) {
        const struct pol_candidate_desc *d = &c->desc[i];
        if (d->engine != POL_ENGINE_D1 || d->has_legacy_slot != 1u || d->legacy_slot != slot) {
            continue;
        }
        if (d->proto_mask != want) { continue; }
        if (out_index != NULL) { *out_index = (uint16_t)i; }
        return 0;
    }
    return -1;
}
