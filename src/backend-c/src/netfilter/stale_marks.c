#include "firc/stale_marks.h"

#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>

#include "firc/listindex.h"
#include "firc/log.h"
#include "firc/mark.h"

typedef struct {
    firc_ct_chunk_t *v;
    size_t n, cap;
    uint32_t field;
    bool inexact;
    bool oom;
} table_t;

static firc_ct_chunk_t *reserve(table_t *t) {
    if (t->oom) { return NULL; }
    if (t->n == t->cap) {
        size_t cap = t->cap ? t->cap * 2 : 16;
        firc_ct_chunk_t *v = realloc(t->v, cap * sizeof(*v));
        if (v == NULL) {
            t->oom = true;
            return NULL;
        }
        t->v = v;
        t->cap = cap;
    }
    firc_ct_chunk_t *c = &t->v[t->n++];
    memset(c, 0, sizeof(*c));
    return c;
}

static void append(table_t *t, const firc_ct_chunk_t *src) {
    firc_ct_chunk_t *c = reserve(t);
    if (c != NULL) { *c = *src; }
}

static void collect_chunk(void *ud, const char *group_id, unsigned family, const firc_ip_t *base,
                          uint8_t prefix) {
    (void)group_id;
    table_t *t = ud;
    firc_ct_chunk_t *c = reserve(t);
    if (c == NULL) { return; }
    c->family = (uint8_t)(family == FIRC_FAM_V4 ? AF_INET : AF_INET6);
    size_t n = base->len <= sizeof(c->base) ? base->len : sizeof(c->base);
    memcpy(c->base, base->b, n);
    c->prefix = prefix;
    c->field = t->field;
    c->inexact = t->inexact;
}

bool firc_stale_group_subnets(const firc_group_t *g, uint32_t field, bool field_kept, firc_ct_chunk_t **out,
                              size_t *out_n) {
    *out = NULL;
    *out_n = 0;
    if (g == NULL || firc_group_no_kernel(g)) { return true; }
    bool unloaded = false;
    for (size_t k = 0; field_kept && k < g->n_lists; k++) {
        if (g->lists[k]->rules.n == 0) { unloaded = true; }
    }
    firc_subnets_t s;
    if (firc_group_subnets(g, &s) != FIRC_OK) { return false; }
    size_t n = s.n4 + s.n6 + (unloaded ? 2 : 0);
    firc_ct_chunk_t *v = n > 0 ? calloc(n, sizeof(*v)) : NULL;
    size_t k = 0;
    if (v != NULL && unloaded) {
        v[k++].family = AF_INET;
        v[k++].family = AF_INET6;
    }
    for (size_t i = 0; v != NULL && i < s.n4; i++, k++) {
        v[k].family = AF_INET;
        v[k].prefix = s.v4[i].cidr;
        memcpy(v[k].base, s.v4[i].addr, 4);
    }
    for (size_t i = 0; v != NULL && i < s.n6; i++, k++) {
        v[k].family = AF_INET6;
        v[k].prefix = s.v6[i].cidr;
        memcpy(v[k].base, s.v6[i].addr, 16);
    }
    for (size_t i = 0; i < k; i++) {
        v[i].is_subnet = true;
        v[i].field = field;
    }
    firc_subnets_free(&s);
    *out = v;
    *out_n = k;
    return n == 0 || v != NULL;
}

static bool collect_table(table_t *t, const firc_fakeip_t *pool, const firc_stale_group_t *groups, size_t n_groups,
                          uint32_t mask) {
    for (size_t i = 0; i < n_groups; i++) {
        t->field = groups[i].field & mask;
        t->inexact = groups[i].inexact;
        firc_ct_chunk_t *all = groups[i].everything ? reserve(t) : NULL;
        if (all != NULL) { *all = (firc_ct_chunk_t){.everything = true, .field = t->field}; }
        if (groups[i].id != NULL) { firc_fakeip_walk_chunks(pool, groups[i].id, collect_chunk, t); }
        for (size_t k = 0; k < groups[i].n_subnets && !t->oom; k++) {
            firc_ct_chunk_t sub = groups[i].subnets[k];
            sub.is_subnet = true;
            sub.field = t->field;
            append(t, &sub);
        }
    }
    if (!t->oom) { return true; }
    free(t->v);
    t->v = NULL;
    t->n = 0;
    return false;
}

typedef struct {
    firc_ip_t b4, b6;
    const uint8_t *p4, *p6;
    uint8_t n4, n6;
} pool_prefixes_t;

static void pool_prefixes(const firc_fakeip_t *pool, pool_prefixes_t *pp) {
    memset(pp, 0, sizeof(*pp));
    if (firc_fakeip_pool_prefix(pool, FIRC_FAM_V4, &pp->b4, &pp->n4)) { pp->p4 = pp->b4.b; }
    if (firc_fakeip_pool_prefix(pool, FIRC_FAM_V6, &pp->b6, &pp->n6)) { pp->p6 = pp->b6.b; }
}

firc_err_t firc_stale_marks_sweep(firc_ct_t *ct, const firc_fakeip_t *pool, bool pool_state_trusted,
                                  bool fields_loaded, const firc_stale_group_t *groups, size_t n_groups, uint32_t mask,
                                  size_t *dropped) {
    if (dropped != NULL) { *dropped = 0; }
    if (ct == NULL || pool == NULL) { return FIRC_OK; }
    if (!fields_loaded) {
        FIRC_INFO("no mark field map was loaded: every flow firc marked is reset once");
        return firc_ct_flush_handled_with_field(ct, mask, dropped);
    }
    if (!pool_state_trusted) {
        FIRC_INFO("not checking flows to the pool marked by a previous run: the pool state this run holds "
                  "is not the one that issued their addresses");
    }

    table_t t = {0};
    bool held[FIRC_MARK_MAX_GROUPS + 1] = {false};
    for (size_t i = 0; i < n_groups; i++) {
        uint32_t number = (groups[i].field & mask) >> FIRC_MARK_GROUP_SHIFT;
        if (groups[i].field_kept && number >= 1 && number <= FIRC_MARK_MAX_GROUPS) { held[number] = true; }
    }
    if (!collect_table(&t, pool, groups, n_groups, mask)) {
        /* A partial table would call live chunks orphaned: touch nothing. */
        FIRC_WARN("not enough memory to check for flows marked by a previous run; none were touched");
        return FIRC_ERR_NOMEM;
    }

    pool_prefixes_t pp;
    pool_prefixes(pool, &pp);
    firc_err_t err = pool_state_trusted
                         ? firc_ct_flush_stale_group_marks(ct, pp.p4, pp.n4, pp.p6, pp.n6, t.v, t.n, mask, dropped)
                         : firc_ct_flush_stale_marks_outside_pool(ct, pp.p4, pp.n4, pp.p6, pp.n6, t.v, t.n, mask, held,
                                                                  dropped);
    free(t.v);
    return err;
}

firc_err_t firc_stale_field_sweep(firc_ct_t *ct, const firc_fakeip_t *pool, const firc_stale_group_t *groups,
                                  size_t n_groups, uint32_t mask, uint32_t field, size_t *dropped) {
    if (dropped != NULL) { *dropped = 0; }
    if (ct == NULL || pool == NULL || (field & mask) == 0) { return FIRC_OK; }
    table_t t = {0};
    if (!collect_table(&t, pool, groups, n_groups, mask)) { return FIRC_ERR_NOMEM; }
    pool_prefixes_t pp;
    pool_prefixes(pool, &pp);
    firc_err_t err = firc_ct_flush_stale_field(ct, pp.p4, pp.n4, pp.p6, pp.n6, t.v, t.n, mask, field, dropped);
    free(t.v);
    return err;
}
