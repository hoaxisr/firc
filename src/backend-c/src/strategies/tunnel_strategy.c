#include "firc/tunnel_strategy.h"

#include <stdio.h>
#include <string.h>

#include "firc/strategy_compat.h"
#include "firc/strategy_requirements.h"

#define D1_TCP_SLOTS 45u
#define D1_QUIC_SLOTS 24u

static void say(char *why, size_t cap, const char *text)
{
    if (why != NULL && cap > 0) {
        (void)snprintf(why, cap, "%s", text != NULL ? text : "");
    }
}

/* Snapshot entries are sorted strictly by ID (P1 snapshot contract). */
static const firc_snapshot_entry_t *find_entry(const firc_snapshot_t *snap, const char *id)
{
    if (snap == NULL || snap->entries == NULL || id == NULL || id[0] == '\0') {
        return NULL;
    }
    size_t lo = 0;
    size_t hi = snap->count;
    while (lo < hi) {
        size_t mid = lo + (hi - lo) / 2u;
        int c = strcmp(snap->entries[mid].id, id);
        if (c == 0) {
            return &snap->entries[mid];
        }
        if (c < 0) {
            lo = mid + 1u;
        } else {
            hi = mid;
        }
    }
    return NULL;
}

static bool d1_slot_ok(uint32_t protocol, uint8_t slot)
{
    if (protocol == FIRC_PROTO_TCP) {
        return slot <= D1_TCP_SLOTS;
    }
    if (protocol == FIRC_PROTO_QUIC) {
        return slot <= D1_QUIC_SLOTS;
    }
    return false;
}

firc_err_t firc_tunnel_strategy_check(const firc_tunnel_t *t, const firc_snapshot_t *snap,
                                      firc_tunnel_strategy_t *out, char *why, size_t why_cap)
{
    if (out != NULL) {
        memset(out, 0, sizeof *out);
    }
    if (why != NULL && why_cap > 0) {
        why[0] = '\0';
    }
    if (t == NULL) {
        say(why, why_cap, "invalid strategy");
        return FIRC_ERR_INVAL;
    }
    if (t->strategy_mode != FIRC_STRATEGY_MANUAL) {
        return FIRC_OK;
    }
    if (!t->desync) {
        say(why, why_cap, "only a desync tunnel has a strategy");
        return FIRC_ERR_INVAL;
    }
    if (snap == NULL) {
        say(why, why_cap, "strategy catalog is not available");
        return FIRC_ERR_INVAL;
    }
    const firc_snapshot_entry_t *e = find_entry(snap, t->strategy);
    if (e == NULL) {
        say(why, why_cap, "no strategy with this id");
        return FIRC_ERR_INVAL;
    }
    if (!e->valid) {
        say(why, why_cap, e->unavailable_reason[0] != '\0' ? e->unavailable_reason : "invalid strategy");
        return FIRC_ERR_INVAL;
    }
    /*
     * Defense in depth: the engine gate is checked even if a snapshot entry was
     * artificially marked compatible.  Both engines are statically included
     * from PR-4; unsupported future engines keep the static refusal reason.
     */
    const char *engine_why = "";
    if (!firc_strategy_engine_available(e->engine, &engine_why)) {
        say(why, why_cap, engine_why != NULL && engine_why[0] != '\0'
                              ? engine_why
                              : "strategy engine is not available in this build");
        return FIRC_ERR_INVAL;
    }
    if (!e->compatible) {
        say(why, why_cap, e->unavailable_reason[0] != '\0' ? e->unavailable_reason : "strategy is unavailable");
        return FIRC_ERR_INVAL;
    }
    if (e->engine == FIRC_ENGINE_DESYNC1) {
        if (e->source != FIRC_SOURCE_BUILTIN_D1 || e->protocols != e->d1.protocols ||
            !d1_slot_ok(e->d1.protocols, e->d1.slot)) {
            say(why, why_cap, "invalid strategy");
            return FIRC_ERR_INVAL;
        }
        if (out != NULL) {
            out->entry = e;
            out->engine = e->engine;
            out->protocols = (uint8_t)e->protocols;
            out->d1_protocol = e->d1.protocols;
            out->d1_slot = e->d1.slot;
        }
        return FIRC_OK;
    }
    if (e->engine == FIRC_ENGINE_DESYNC2) {
        if (e->source != FIRC_SOURCE_EXTERNAL_D2 || e->protocols != FIRC_PROTO_TCP || e->ir == NULL) {
            say(why, why_cap, "invalid strategy");
            return FIRC_ERR_INVAL;
        }
        uint32_t req = 0;
        char req_why[FIRC_STRATEGY_ERR_WHY_MAX] = "";
        if (firc_d2_requirements_derive(e->ir, &req, req_why, sizeof req_why) != FIRC_OK) {
            say(why, why_cap, req_why[0] != '\0' ? req_why : "unsupported strategy");
            return FIRC_ERR_INVAL;
        }
        if ((req & FIRC_D2_REQ_RAW_MASK) != 0) {
            /* Defense in depth for the PR-4 flow-only build even if an entry was
             * artificially marked compatible. */
            say(why, why_cap, FIRC_STRATEGY_D2_RAW_UNAVAILABLE_REASON);
            return FIRC_ERR_INVAL;
        }
        if (out != NULL) {
            out->entry = e;
            out->engine = e->engine;
            out->protocols = (uint8_t)e->protocols;
            out->d1_protocol = 0;
            out->d1_slot = 0;
        }
        return FIRC_OK;
    }
    say(why, why_cap, "unsupported strategy engine");
    return FIRC_ERR_INVAL;
}
