#include "firc/log.h"
#include "firc/listindex.h"
#include "firc/rulesnap.h"

#include <stdlib.h>
#include <string.h>

static void group_snapshot_free(firc_group_snapshot_t *g)
{
    if (g == NULL) {
        return;
    }
    free(g->name);
    firc_matcher_free(g->matcher);
    firc_devsel_free(g->devices);
    firc_hosts_table_free(g->answers);
    for (size_t i = 0; i < g->n_pins; i++) {
        firc_rule_matcher_free(g->pins[i].m);
        free(g->pins[i].type);
        free(g->pins[i].text);
        free(g->pins[i].tcp);
        free(g->pins[i].quic);
    }
    free(g->pins);
    free(g);
}

typedef struct entry_build {
    firc_group_snapshot_t *gs;
} entry_build_t;

static firc_err_t entry_begin(entry_build_t *b, firc_id_t id, const char *name,
                              const firc_devsel_spec_t *devices)
{
    memset(b, 0, sizeof(*b));
    firc_group_snapshot_t *gs = calloc(1, sizeof(*gs));
    if (gs == NULL) {
        return FIRC_ERR_NOMEM;
    }
    b->gs = gs;
    gs->id = id;
    gs->name = strdup(name != NULL ? name : "");
    gs->matcher = firc_matcher_new();
    if (gs->name == NULL || gs->matcher == NULL) {
        return FIRC_ERR_NOMEM;
    }
    if (devices != NULL) {
        return firc_devsel_compile((const char *const *)devices->allow, devices->n_allow,
                                   (const char *const *)devices->deny, devices->n_deny,
                                   &gs->devices);
    }
    return FIRC_OK;
}

static firc_err_t entry_add(entry_build_t *b, const char *type, const char *rule, bool borrow)
{
    firc_err_t add = borrow ? firc_matcher_add_borrowed(b->gs->matcher, type, rule)
                            : firc_matcher_add(b->gs->matcher, type, rule);
    if (add == FIRC_ERR_INVAL) {
        return FIRC_OK; /* the rest of the group still routes */
    }
    return add == FIRC_OK ? FIRC_OK : FIRC_ERR_NOMEM;
}

typedef enum { ANSWERS_NONE, ANSWERS_HOSTS, ANSWERS_ROUTED } answers_mode_t;

static firc_err_t answers_add(entry_build_t *b, const char *type, const char *rule, const char *answer, bool borrow)
{
    bool fresh = b->gs->answers == NULL;
    if (fresh) {
        b->gs->answers = firc_hosts_table_new();
        if (b->gs->answers == NULL) { return FIRC_ERR_NOMEM; }
    }
    firc_err_t add = firc_hosts_table_add(b->gs->answers, type, rule, answer, borrow);
    if (add != FIRC_OK && fresh) {
        firc_hosts_table_free(b->gs->answers);
        b->gs->answers = NULL;
    }
    return add;
}

static firc_err_t entry_add_rule(entry_build_t *b, answers_mode_t mode, const char *type, const char *rule,
                                 const char *answer, bool enable, bool borrow)
{
    if (!enable) { return FIRC_OK; }
    bool plain = mode == ANSWERS_NONE || (mode == ANSWERS_ROUTED && (answer == NULL || firc_rule_answer_is_sink(answer)));
    if (plain) { return entry_add(b, type, rule, borrow); }
    firc_err_t add = answer != NULL ? answers_add(b, type, rule, answer, borrow) : FIRC_ERR_INVAL;
    if (add != FIRC_OK && add != FIRC_ERR_INVAL) { return FIRC_ERR_NOMEM; }
    if (add == FIRC_ERR_INVAL && mode == ANSWERS_HOSTS) { return FIRC_OK; }
    return entry_add(b, type, rule, borrow);
}

static answers_mode_t answers_mode(const firc_group_t *g)
{
    if (firc_group_is_hosts(g)) { return ANSWERS_HOSTS; }
    if (firc_group_is_block(g) || firc_group_is_dns(g) || firc_group_is_blackhole(g)) { return ANSWERS_NONE; }
    return ANSWERS_ROUTED;
}

static bool pin_rule_name(const firc_rule_t *r)
{
    return r->enable && r->type != NULL && strcmp(r->type, FIRC_RULE_SUBNET) != 0 &&
           strcmp(r->type, FIRC_RULE_SUBNET6) != 0 && strcmp(r->type, FIRC_RULE_DSCP) != 0;
}

static bool rule_pinned(const firc_rule_t *r)
{
    return pin_rule_name(r) && (firc_strategy_named(r->strategy_tcp) || firc_strategy_named(r->strategy_quic));
}

static char *pin_copy(const char *id, bool *ok)
{
    if (!firc_strategy_named(id)) { return NULL; }
    char *c = strdup(id);
    *ok = *ok && c != NULL;
    return c;
}

static firc_err_t pins_add(firc_group_snapshot_t *gs, const firc_group_t *g)
{
    bool any = false;
    size_t n = 0;
    for (size_t j = 0; j < g->n_rules; j++) {
        any = any || rule_pinned(g->rules[j]);
        n += pin_rule_name(g->rules[j]) ? 1 : 0;
    }
    if (!any) { return FIRC_OK; }
    gs->pins = calloc(n, sizeof(*gs->pins));
    if (gs->pins == NULL) { return FIRC_ERR_NOMEM; }
    for (size_t j = 0; j < g->n_rules; j++) {
        const firc_rule_t *r = g->rules[j];
        if (!pin_rule_name(r)) { continue; }
        firc_pin_rule_t *p = &gs->pins[gs->n_pins++];
        bool ok = true;
        p->rule = r->id;
        p->m = firc_rule_matcher_new(r->type, r->rule != NULL ? r->rule : "");
        p->type = strdup(r->type);
        p->text = strdup(r->rule != NULL ? r->rule : "");
        ok = p->type != NULL && p->text != NULL;
        p->tcp = pin_copy(r->strategy_tcp, &ok);
        p->quic = pin_copy(r->strategy_quic, &ok);
        if (p->m == NULL || !ok) { return FIRC_ERR_NOMEM; }
    }
    return FIRC_OK;
}

static void entry_end(entry_build_t *b, firc_ruleset_snapshot_t *snap, firc_err_t err)
{
    if (err != FIRC_OK) {
        group_snapshot_free(b->gs);
        return;
    }
    snap->groups[snap->n_groups++] = b->gs;
}

static firc_err_t append_group(firc_ruleset_snapshot_t *snap, const firc_group_t *g)
{
    entry_build_t b;
    firc_err_t err = entry_begin(&b, g->id, g->name, &g->devices);
    if (err == FIRC_OK) { b.gs->block = firc_group_is_block(g) ? (int8_t)g->block : -1; }
    if (err == FIRC_OK) { b.gs->cloudflare = g->cloudflare; }
    if (err == FIRC_OK) { b.gs->dns_only = firc_group_is_dns(g); }
    if (err == FIRC_OK) { b.gs->no_fallback = firc_group_no_fallback(g); }
    answers_mode_t mode = answers_mode(g);
    if (err == FIRC_OK) { b.gs->hosts_group = mode == ANSWERS_HOSTS; }
    for (size_t j = 0; err == FIRC_OK && j < g->n_rules; j++) {
        const firc_rule_t *r = g->rules[j];
        err = entry_add_rule(&b, mode, r->type, r->rule, r->answer, r->enable, false);
    }
    if (err == FIRC_OK) { err = pins_add(b.gs, g); }
    for (size_t k = 0; err == FIRC_OK && k < g->n_lists; k++) {
        firc_sub_rules_t *lr = &g->lists[k]->rules;
        if (mode != ANSWERS_HOSTS) {
            const firc_list_index_t *ix = firc_list_index(lr);
            if (ix == NULL) { err = FIRC_ERR_NOMEM; }
            if (ix != NULL && ix->names != NULL) { err = firc_matcher_add_part(b.gs->matcher, ix->names); }
            if (ix == NULL || ix->names != NULL) { continue; }
        }
        for (size_t j = 0; err == FIRC_OK && j < lr->n; j++) {
            err = entry_add_rule(&b, mode, firc_sub_rules_type(lr, j), firc_sub_rules_text(lr, j),
                                 firc_sub_rules_answer(lr, j), firc_sub_rules_enable(lr, j), true);
        }
    }
    entry_end(&b, snap, err);
    return err;
}

bool firc_group_snapshot_pin(const firc_group_snapshot_t *g, const char *qname, const char **tcp,
                             const char **quic)
{
    for (size_t i = 0; g != NULL && qname != NULL && i < g->n_pins; i++) {
        const firc_pin_rule_t *p = &g->pins[i];
        if (!firc_rule_matcher_match(p->m, qname)) { continue; }
        *tcp = p->tcp;
        *quic = p->quic;
        return p->tcp != NULL || p->quic != NULL;
    }
    return false;
}

void firc_rule_finder_init(firc_rule_finder_t *f, const firc_group_t *g, const firc_group_snapshot_t *gs)
{
    *f = (firc_rule_finder_t){g, gs != NULL && gs->n_pins > 0 ? gs : NULL, NULL, 0};
}

const firc_id_t *firc_rule_finder_first(firc_rule_finder_t *f, const char *name)
{
    if (f->gs != NULL) {
        for (size_t i = 0; i < f->gs->n_pins; i++) {
            if (firc_rule_matcher_match(f->gs->pins[i].m, name)) { return &f->gs->pins[i].rule; }
        }
        return NULL;
    }
    if (f->g == NULL || f->g->n_rules == 0) { return NULL; }
    if (f->m == NULL) { f->m = calloc(f->g->n_rules, sizeof(*f->m)); }
    if (f->m == NULL) { return NULL; }
    for (size_t i = 0; i < f->g->n_rules; i++) {
        const firc_rule_t *r = f->g->rules[i];
        if (!pin_rule_name(r)) { continue; }
        if (i >= f->built) {
            f->m[i] = firc_rule_matcher_new(r->type, r->rule != NULL ? r->rule : "");
            f->built = i + 1;
        }
        if (f->m[i] != NULL && firc_rule_matcher_match(f->m[i], name)) { return &r->id; }
    }
    return NULL;
}

void firc_rule_finder_free(firc_rule_finder_t *f)
{
    for (size_t i = 0; f->m != NULL && i < f->built; i++) { firc_rule_matcher_free(f->m[i]); }
    free(f->m);
    f->m = NULL;
    f->built = 0;
}

static bool text_same(const char *a, const char *b)
{
    return a == b || (a != NULL && b != NULL && strcmp(a, b) == 0);
}

static bool group_pins_same(const firc_group_snapshot_t *a, const firc_group_snapshot_t *b)
{
    if (!firc_id_equal(a->id, b->id) || a->n_pins != b->n_pins) { return false; }
    for (size_t i = 0; i < a->n_pins; i++) {
        const firc_pin_rule_t *p = &a->pins[i], *q = &b->pins[i];
        if (!text_same(p->type, q->type) || !text_same(p->text, q->text) || !text_same(p->tcp, q->tcp) ||
            !text_same(p->quic, q->quic)) {
            return false;
        }
    }
    return true;
}

bool firc_ruleset_snapshot_pins_same(const firc_ruleset_snapshot_t *a, const firc_ruleset_snapshot_t *b)
{
    size_t na = a != NULL ? a->n_groups : 0, nb = b != NULL ? b->n_groups : 0;
    if (na != nb) { return false; }
    for (size_t i = 0; i < na; i++) {
        if (a->groups[i] == NULL || b->groups[i] == NULL) {
            if (a->groups[i] != b->groups[i]) { return false; }
            continue;
        }
        if (!group_pins_same(a->groups[i], b->groups[i])) { return false; }
    }
    return true;
}

static char *dup_or_null(const char *s, bool *ok)
{
    if (s == NULL) { return NULL; }
    char *c = strdup(s);
    *ok = *ok && c != NULL;
    return c;
}

static firc_group_snapshot_t *group_pins_copy(const firc_group_snapshot_t *g)
{
    firc_group_snapshot_t *c = calloc(1, sizeof(*c));
    if (c == NULL) { return NULL; }
    c->id = g->id;
    c->block = -1;
    if (g->n_pins == 0) { return c; }
    c->pins = calloc(g->n_pins, sizeof(*c->pins));
    bool ok = c->pins != NULL;
    for (size_t i = 0; ok && i < g->n_pins; i++) {
        const firc_pin_rule_t *p = &g->pins[i];
        firc_pin_rule_t *q = &c->pins[c->n_pins++];
        q->rule = p->rule;
        q->type = dup_or_null(p->type, &ok);
        q->text = dup_or_null(p->text, &ok);
        q->tcp = dup_or_null(p->tcp, &ok);
        q->quic = dup_or_null(p->quic, &ok);
    }
    if (!ok) {
        group_snapshot_free(c);
        return NULL;
    }
    return c;
}

firc_ruleset_snapshot_t *firc_ruleset_snapshot_pins_copy(const firc_ruleset_snapshot_t *snap, firc_pins_keep_fn keep,
                                                         void *ud)
{
    firc_ruleset_snapshot_t *c = calloc(1, sizeof(*c));
    if (c == NULL) { return NULL; }
    c->refs = 1;
    if (snap == NULL || snap->n_groups == 0) { return c; }
    c->groups = calloc(snap->n_groups, sizeof(*c->groups));
    if (c->groups == NULL) {
        free(c);
        return NULL;
    }
    for (size_t i = 0; i < snap->n_groups; i++) {
        const firc_group_snapshot_t *g = snap->groups[i];
        if (g == NULL || (g->n_pins == 0 && !keep(g, ud))) { continue; }
        c->groups[c->n_groups] = group_pins_copy(g);
        if (c->groups[c->n_groups] == NULL) {
            firc_ruleset_snapshot_free(c);
            return NULL;
        }
        c->n_groups++;
    }
    return c;
}

bool firc_ruleset_snapshot_pinned(const firc_ruleset_snapshot_t *snap)
{
    for (size_t i = 0; snap != NULL && i < snap->n_groups; i++) {
        if (snap->groups[i] != NULL && snap->groups[i]->n_pins > 0) { return true; }
    }
    return false;
}

const firc_group_snapshot_t *firc_ruleset_snapshot_owner(const firc_ruleset_snapshot_t *snap, const char *name,
                                                         const firc_ip_t *client, firc_devsel_policy_fn policy,
                                                         firc_devsel_device_fn device, void *ud,
                                                         const firc_group_snapshot_t **first)
{
    if (first != NULL) { *first = NULL; }
    if (snap == NULL || name == NULL) { return NULL; }
    for (size_t i = 0; i < snap->n_groups; i++) {
        const firc_group_snapshot_t *g = snap->groups[i];
        if (g == NULL || !firc_matcher_match(g->matcher, name)) { continue; }
        if (first != NULL && *first == NULL) { *first = g; }
        if (firc_devsel_allows(g->devices, client, policy, device, ud)) { return g; }
    }
    return NULL;
}

firc_ruleset_snapshot_t *firc_ruleset_snapshot_build_where(const firc_config_t *cfg,
                                                           firc_ruleset_keep_fn keep, void *ud)
{
    firc_ruleset_snapshot_t *snap = calloc(1, sizeof(*snap));
    if (snap == NULL) {
        return NULL;
    }
    snap->refs = 1;
    size_t cap = cfg->n_groups;
    if (cap == 0) {
        return snap;
    }
    snap->groups = calloc(cap, sizeof(firc_group_snapshot_t *));
    if (snap->groups == NULL) {
        free(snap);
        return NULL;
    }

    for (size_t i = 0; i < cfg->n_groups; i++) {
        const firc_group_t *g = cfg->groups[i];
        if (!g->enable || (keep != NULL && !keep(g, ud))) {
            continue; /* disabled groups can never emit an action */
        }
        if (append_group(snap, g) != FIRC_OK) {
            firc_ruleset_snapshot_free(snap);
            return NULL;
        }
    }
    /* provisional while an enabled group has a list nothing has been fetched for yet */
    for (size_t i = 0; i < cfg->n_groups && !snap->provisional; i++) {
        const firc_group_t *g = cfg->groups[i];
        if (!g->enable || (keep != NULL && !keep(g, ud))) { continue; }
        for (size_t k = 0; k < g->n_lists; k++) {
            if (firc_group_list_untried(g->lists[k])) {
                snap->provisional = true;
                break;
            }
        }
    }
    return snap;
}

firc_ruleset_snapshot_t *firc_ruleset_snapshot_build(const firc_config_t *cfg)
{
    return firc_ruleset_snapshot_build_where(cfg, NULL, NULL);
}

firc_ruleset_snapshot_t *firc_ruleset_snapshot_ref(firc_ruleset_snapshot_t *snap)
{
    if (snap != NULL) {
        snap->refs++;
    }
    return snap;
}

void firc_ruleset_snapshot_free(firc_ruleset_snapshot_t *snap)
{
    if (snap == NULL) {
        return;
    }
    if (snap->refs > 1) {
        snap->refs--;
        return;
    }
    for (size_t i = 0; i < snap->n_groups; i++) {
        group_snapshot_free(snap->groups[i]);
    }
    free(snap->groups);
    free(snap);
}
