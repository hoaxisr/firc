#include "firc/hosts.h"

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "firc/hostsval.h"
#include "firc/match.h"

typedef enum { HT_DOMAIN, HT_NAMESPACE, HT_WILDCARD, HT_REGEX } hosts_type_t;

typedef struct {
    char *pattern;
    char *cname;
    int32_t next;
    int32_t tail;
    uint8_t addr[16];
    uint8_t type;
    uint8_t kind;
    bool owned;
    bool head;
} hosts_entry_t;

_Static_assert(sizeof(hosts_entry_t) <= 48, "hosts entry grew");

typedef struct {
    int32_t idx;
    firc_rule_matcher_t *matcher;
} hosts_head_t;

struct firc_hosts_table {
    hosts_entry_t *e;
    size_t n, cap;
    hosts_head_t *heads;
    size_t n_heads, heads_cap;
    int32_t *slots;
    size_t slots_cap;
};

static bool type_of(const char *type, hosts_type_t *out)
{
    if (type == NULL) { return false; }
    if (strcmp(type, "domain") == 0) { *out = HT_DOMAIN; return true; }
    if (strcmp(type, "namespace") == 0) { *out = HT_NAMESPACE; return true; }
    if (strcmp(type, "wildcard") == 0) { *out = HT_WILDCARD; return true; }
    if (strcmp(type, "regex") == 0) { *out = HT_REGEX; return true; }
    return false;
}

static uint32_t key_hash(hosts_type_t type, const char *s)
{
    uint32_t h = 2166136261u ^ (uint32_t)type;
    h *= 16777619u;
    for (; *s != '\0'; s++) {
        h ^= (uint8_t)*s;
        h *= 16777619u;
    }
    return h;
}

firc_hosts_table_t *firc_hosts_table_new(void)
{
    return calloc(1, sizeof(firc_hosts_table_t));
}

void firc_hosts_table_free(firc_hosts_table_t *t)
{
    if (t == NULL) { return; }
    for (size_t i = 0; i < t->n; i++) {
        if (t->e[i].owned) { free(t->e[i].pattern); }
        free(t->e[i].cname);
    }
    for (size_t i = 0; i < t->n_heads; i++) { firc_rule_matcher_free(t->heads[i].matcher); }
    free(t->e);
    free(t->heads);
    free(t->slots);
    free(t);
}

static int32_t *slot_find(const firc_hosts_table_t *t, hosts_type_t type, const char *pattern)
{
    size_t mask = t->slots_cap - 1;
    size_t i = key_hash(type, pattern) & mask;
    while (t->slots[i] >= 0) {
        const hosts_entry_t *e = &t->e[t->slots[i]];
        if (e->type == type && strcmp(e->pattern, pattern) == 0) { break; }
        i = (i + 1) & mask;
    }
    return &t->slots[i];
}

static firc_err_t slots_grow(firc_hosts_table_t *t)
{
    size_t cap = t->slots_cap == 0 ? 64 : t->slots_cap * 2;
    int32_t *fresh = malloc(cap * sizeof(*fresh));
    if (fresh == NULL) { return FIRC_ERR_NOMEM; }
    for (size_t i = 0; i < cap; i++) { fresh[i] = -1; }
    free(t->slots);
    t->slots = fresh;
    t->slots_cap = cap;
    for (size_t i = 0; i < t->n; i++) {
        if (t->e[i].head) { *slot_find(t, t->e[i].type, t->e[i].pattern) = (int32_t)i; }
    }
    return FIRC_OK;
}

static firc_err_t room(firc_hosts_table_t *t)
{
    if ((t->n + 1) * 2 > t->slots_cap) {
        firc_err_t err = slots_grow(t);
        if (err != FIRC_OK) { return err; }
    }
    if (t->n == t->cap) {
        size_t cap = t->cap == 0 ? 64 : t->cap * 2;
        hosts_entry_t *g = realloc(t->e, cap * sizeof(*g));
        if (g == NULL) { return FIRC_ERR_NOMEM; }
        t->e = g;
        t->cap = cap;
    }
    if (t->n_heads == t->heads_cap) {
        size_t cap = t->heads_cap == 0 ? 16 : t->heads_cap * 2;
        hosts_head_t *g = realloc(t->heads, cap * sizeof(*g));
        if (g == NULL) { return FIRC_ERR_NOMEM; }
        t->heads = g;
        t->heads_cap = cap;
    }
    return FIRC_OK;
}

firc_err_t firc_hosts_table_add(firc_hosts_table_t *t, const char *type, const char *rule,
                                const char *answer, bool borrow)
{
    hosts_type_t ty;
    if (rule == NULL || !type_of(type, &ty) || !firc_rule_is_usable(type, rule, NULL)) {
        return FIRC_ERR_INVAL;
    }
    firc_hosts_value_t v;
    if (answer == NULL || !firc_hosts_value_parse(answer, &v, NULL)) { return FIRC_ERR_INVAL; }
    firc_err_t err = room(t);
    if (err != FIRC_OK) { return err; }

    char *pattern = (char *)rule;
    bool owned = false;
    if (!borrow || (ty != HT_REGEX && !firc_rule_is_folded(rule))) {
        pattern = strdup(rule);
        if (pattern == NULL) { return FIRC_ERR_NOMEM; }
        if (ty != HT_REGEX) { firc_rule_fold_name(pattern); }
        owned = true;
    }
    char *cname = NULL;
    if (v.kind == FIRC_HOSTS_CNAME) {
        cname = strdup(v.name);
        if (cname == NULL) {
            if (owned) { free(pattern); }
            return FIRC_ERR_NOMEM;
        }
    }

    int32_t idx = (int32_t)t->n;
    int32_t *slot = slot_find(t, ty, pattern);
    if (*slot < 0 && ty != HT_DOMAIN) {
        firc_rule_matcher_t *m = firc_rule_matcher_new(type, pattern);
        if (m == NULL || !firc_rule_matcher_ok(m)) {
            err = m == NULL ? FIRC_ERR_NOMEM : FIRC_ERR_INVAL;
            firc_rule_matcher_free(m);
            free(cname);
            if (owned) { free(pattern); }
            return err;
        }
        t->heads[t->n_heads].idx = idx;
        t->heads[t->n_heads].matcher = m;
        t->n_heads++;
    }

    hosts_entry_t *e = &t->e[t->n++];
    memset(e, 0, sizeof(*e));
    e->pattern = pattern;
    e->owned = owned;
    e->cname = cname;
    e->type = (uint8_t)ty;
    e->kind = (uint8_t)v.kind;
    memcpy(e->addr, v.addr, sizeof(e->addr));
    e->next = -1;
    if (*slot < 0) {
        *slot = idx;
        e->head = true;
        e->tail = idx;
    } else {
        int32_t h = *slot;
        t->e[t->e[h].tail].next = idx;
        t->e[h].tail = idx;
    }
    return FIRC_OK;
}

static void contribute(const hosts_entry_t *v, firc_hosts_answer_t *out)
{
    if (v->kind == FIRC_HOSTS_CNAME) {
        if (!out->has_cname) {
            out->has_cname = true;
            snprintf(out->cname, sizeof(out->cname), "%s", v->cname);
        }
        return;
    }
    if (v->kind == FIRC_HOSTS_V4) {
        for (uint8_t i = 0; i < out->n4; i++) {
            if (memcmp(out->v4[i], v->addr, 4) == 0) { return; }
        }
        if (out->n4 < FIRC_HOSTS_MAX) { memcpy(out->v4[out->n4++], v->addr, 4); }
        return;
    }
    for (uint8_t i = 0; i < out->n6; i++) {
        if (memcmp(out->v6[i], v->addr, 16) == 0) { return; }
    }
    if (out->n6 < FIRC_HOSTS_MAX) { memcpy(out->v6[out->n6++], v->addr, 16); }
}

bool firc_hosts_table_lookup(const firc_hosts_table_t *t, const char *name,
                             firc_hosts_answer_t *out)
{
    if (t == NULL || t->n == 0 || name == NULL) { return false; }
    int32_t win = *slot_find(t, HT_DOMAIN, name);
    for (size_t i = 0; i < t->n_heads; i++) {
        if (win >= 0 && t->heads[i].idx > win) { break; }
        if (firc_rule_matcher_match(t->heads[i].matcher, name)) {
            win = t->heads[i].idx;
            break;
        }
    }
    if (win < 0) { return false; }
    memset(out, 0, sizeof(*out));
    for (int32_t i = win; i >= 0; i = t->e[i].next) { contribute(&t->e[i], out); }
    if (out->has_cname) { out->n4 = out->n6 = 0; }
    return true;
}
