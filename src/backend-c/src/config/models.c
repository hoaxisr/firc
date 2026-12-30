#include "firc/models.h"

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "firc/devices.h"
#include "firc/hostsval.h"
#include "firc/ifacename.h"
#include "firc/ipset_to_link.h"
#include "firc/listindex.h"
#include "firc/resolver_addr.h"
#include "firc/tunproto.h"
#include "firc/utf8.h"

firc_err_t firc_strset(char **dst, const char *src)
{
    char *copy = NULL;
    if (src != NULL) {
        copy = strdup(src);
        if (copy == NULL) {
            return FIRC_ERR_NOMEM;
        }
    }
    free(*dst);
    *dst = copy;
    return FIRC_OK;
}

firc_rule_t *firc_rule_new(void)
{
    return calloc(1, sizeof(firc_rule_t));
}

static bool rule_type_shared(const char *type)
{
    return type != NULL && firc_rule_type_intern(type) == type;
}

static void rule_type_free(firc_rule_t *r)
{
    if (!rule_type_shared(r->type)) { free((void *)r->type); }
}

firc_err_t firc_rule_set_type(firc_rule_t *r, const char *type)
{
    const char *next = type;
    if (firc_rule_type_index(type) != 0) {
        next = firc_rule_type_intern(type);
    } else if (type != NULL && (next = strdup(type)) == NULL) {
        return FIRC_ERR_NOMEM;
    }
    rule_type_free(r);
    r->type = next;
    return FIRC_OK;
}

void firc_rule_free(firc_rule_t *r)
{
    if (r == NULL) {
        return;
    }
    rule_type_free(r);
    free(r->rule);
    free(r->proto);
    free(r->ports);
    free(r->comment);
    free(r->autolist);
    free(r->answer);
    free(r->strategy_tcp);
    free(r->strategy_quic);
    free(r);
}

#define COMMENT_MAX_STR_(n) #n
#define COMMENT_MAX_STR(n) COMMENT_MAX_STR_(n)

static const char *comment_trimmed(const char *s, size_t *n)
{
    if (s == NULL) {
        s = "";
    }
    while (*s == ' ') {
        s++;
    }
    *n = strlen(s);
    while (*n > 0 && s[*n - 1] == ' ') {
        (*n)--;
    }
    return s;
}

const char *firc_rule_comment_why(const char *s)
{
    size_t n;
    s = comment_trimmed(s, &n);
    if (!firc_utf8_valid(s)) {
        return "comment is not valid UTF-8";
    }
    if (firc_text_has_control(s)) {
        return "comment holds a control character";
    }
    if (strstr(s, "\xe2\x80\xa8") != NULL || strstr(s, "\xe2\x80\xa9") != NULL) {
        return "comment holds a line or paragraph separator";
    }
    if (n > FIRC_RULE_COMMENT_MAX) {
        return "comment is longer than " COMMENT_MAX_STR(FIRC_RULE_COMMENT_MAX) " bytes";
    }
    return NULL;
}

firc_err_t firc_rule_set_comment(firc_rule_t *r, const char *s, const char **why)
{
    *why = firc_rule_comment_why(s);
    if (*why != NULL) {
        return FIRC_ERR_INVAL;
    }
    size_t n;
    s = comment_trimmed(s, &n);
    char *copy = NULL;
    if (n > 0) {
        copy = malloc(n + 1);
        if (copy == NULL) {
            return FIRC_ERR_NOMEM;
        }
        memcpy(copy, s, n);
        copy[n] = '\0';
    }
    free(r->comment);
    r->comment = copy;
    return FIRC_OK;
}

firc_group_t *firc_group_new(void)
{
    firc_group_t *g = calloc(1, sizeof(firc_group_t));
    if (g != NULL) { g->resolve.tunnel = true; g->resolve.fallback = true; }
    return g;
}

void firc_devsel_spec_clear(firc_devsel_spec_t *s)
{
    for (size_t i = 0; i < s->n_allow; i++) { free(s->allow[i]); }
    for (size_t i = 0; i < s->n_deny; i++) { free(s->deny[i]); }
    free(s->allow);
    free(s->deny);
    memset(s, 0, sizeof(*s));
}

static firc_err_t strings_copy(char ***dst, size_t *dst_n, char *const *src, size_t n)
{
    *dst = NULL;
    *dst_n = 0;
    if (n == 0) { return FIRC_OK; }
    char **out = calloc(n, sizeof(*out));
    if (out == NULL) { return FIRC_ERR_NOMEM; }
    for (size_t i = 0; i < n; i++) {
        out[i] = strdup(src[i] != NULL ? src[i] : "");
        if (out[i] == NULL) {
            for (size_t j = 0; j < i; j++) { free(out[j]); }
            free(out);
            return FIRC_ERR_NOMEM;
        }
    }
    *dst = out;
    *dst_n = n;
    return FIRC_OK;
}

firc_err_t firc_devsel_spec_copy(firc_devsel_spec_t *dst, const firc_devsel_spec_t *src)
{
    firc_devsel_spec_t tmp = {0};
    firc_err_t err = strings_copy(&tmp.allow, &tmp.n_allow, src->allow, src->n_allow);
    if (err == FIRC_OK) { err = strings_copy(&tmp.deny, &tmp.n_deny, src->deny, src->n_deny); }
    if (err != FIRC_OK) {
        firc_devsel_spec_clear(&tmp);
        return err;
    }
    firc_devsel_spec_clear(dst);
    *dst = tmp;
    return FIRC_OK;
}

firc_err_t firc_devsel_spec_check_canon(firc_devsel_spec_t *ds, bool *in_allow, const char **entry,
                                        const char **why)
{
    for (size_t k = 0; k < ds->n_allow + ds->n_deny; k++) {
        bool allow = k < ds->n_allow;
        char *e = allow ? ds->allow[k] : ds->deny[k - ds->n_allow];
        const char *w = firc_devsel_entry_why(e);
        if (w != NULL) {
            *in_allow = allow;
            *entry = e;
            *why = w;
            return FIRC_ERR_INVAL;
        }
        firc_devsel_entry_canon(e);
    }
    return FIRC_OK;
}

static bool devsel_listed(char *const *list, size_t n, const char *entry)
{
    for (size_t i = 0; i < n; i++) {
        if (strcmp(list[i], entry) == 0) { return true; }
    }
    return false;
}

bool firc_devsel_spec_narrows(const firc_devsel_spec_t *was, const firc_devsel_spec_t *now)
{
    for (size_t i = 0; i < now->n_deny; i++) {
        if (!devsel_listed(was->deny, was->n_deny, now->deny[i])) { return true; }
    }
    if (now->n_allow == 0) { return false; } /* every device it does not deny */
    if (was->n_allow == 0) { return true; }
    for (size_t i = 0; i < was->n_allow; i++) {
        if (!devsel_listed(now->allow, now->n_allow, was->allow[i])) { return true; }
    }
    return false;
}

void firc_group_free(firc_group_t *g)
{
    if (g == NULL) {
        return;
    }
    for (size_t i = 0; i < g->n_rules; i++) {
        firc_rule_free(g->rules[i]);
    }
    free(g->rules);
    firc_devsel_spec_clear(&g->devices);
    free(g->resolve.server);
    for (size_t i = 0; i < g->n_lists; i++) { firc_group_list_free(g->lists[i]); }
    free(g->lists);
    free(g->name);
    free(g->iface);
    for (size_t i = 0; i < g->n_iface_rest; i++) { free(g->iface_rest[i]); }
    free(g->icon);
    free(g->check);
    free(g);
}

bool firc_group_icon_ok(const char *s)
{
    size_t n = 0;
    for (; s != NULL && s[n] != '\0'; n++) {
        char c = s[n];
        bool ok = (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') ||
                  strchr("._+&!-", c) != NULL;
        if (!ok || n == FIRC_GROUP_ICON_MAX) {
            return false;
        }
    }
    return n > 0;
}

static firc_err_t grow_array(void ***arr, size_t n)
{
    /* grow by doubling starting at 8 */
    if ((n & (n - 1)) == 0 && n >= 8) {
        void **na = realloc(*arr, n * 2 * sizeof(void *));
        if (na == NULL) {
            return FIRC_ERR_NOMEM;
        }
        *arr = na;
    } else if (n < 8) {
        if (*arr == NULL) {
            void **na = calloc(8, sizeof(void *));
            if (na == NULL) {
                return FIRC_ERR_NOMEM;
            }
            *arr = na;
        }
    }
    return FIRC_OK;
}

firc_err_t firc_rule_dup(const firc_rule_t *r, firc_rule_t **out)
{
    firc_rule_t *d = firc_rule_new();
    if (d == NULL) {
        return FIRC_ERR_NOMEM;
    }
    d->id = r->id;
    d->enable = r->enable;
    d->autolist_by_domain = r->autolist_by_domain;
    firc_err_t err = firc_rule_set_type(d, r->type);
    if (err == FIRC_OK) { err = firc_strset(&d->rule, r->rule); }
    if (err == FIRC_OK) { err = firc_strset(&d->proto, r->proto); }
    if (err == FIRC_OK) { err = firc_strset(&d->ports, r->ports); }
    if (err == FIRC_OK) { err = firc_strset(&d->comment, r->comment); }
    if (err == FIRC_OK) { err = firc_strset(&d->autolist, r->autolist); }
    if (err == FIRC_OK) { err = firc_strset(&d->answer, r->answer); }
    if (err == FIRC_OK) { err = firc_strset(&d->strategy_tcp, r->strategy_tcp); }
    if (err == FIRC_OK) { err = firc_strset(&d->strategy_quic, r->strategy_quic); }
    if (err != FIRC_OK) {
        firc_rule_free(d);
        return err;
    }
    *out = d;
    return FIRC_OK;
}

firc_err_t firc_group_add_rule(firc_group_t *g, firc_rule_t *r)
{
    firc_err_t err = grow_array((void ***)&g->rules, g->n_rules);
    if (err != FIRC_OK) {
        return err;
    }
    g->rules[g->n_rules++] = r;
    return FIRC_OK;
}

firc_err_t firc_group_rules_with(const firc_group_t *g, size_t at, firc_rule_t *put, firc_rule_t *append,
                                 firc_group_t *out)
{
    firc_err_t err = FIRC_OK;
    for (size_t i = 0; err == FIRC_OK && i < g->n_rules; i++) {
        firc_rule_t *r = i == at ? put : g->rules[i];
        if (r != NULL) { err = firc_group_add_rule(out, r); }
    }
    if (err == FIRC_OK && append != NULL) { err = firc_group_add_rule(out, append); }
    if (err != FIRC_OK) {
        free(out->rules);
        out->rules = NULL;
        out->n_rules = 0;
    }
    return err;
}

firc_err_t firc_group_check_rule_ids(const firc_group_t *g)
{
    firc_id_set_t seen = {0};
    bool zero = false;
    firc_err_t err = FIRC_OK;
    for (size_t i = 0; err == FIRC_OK && i < g->n_rules; i++) {
        firc_id_t id = g->rules[i]->id;
        if (firc_id_is_zero(id)) {
            if (zero) { err = FIRC_ERR_EXIST; }
            zero = true;
        } else if (firc_id_set_contains(&seen, id)) {
            err = FIRC_ERR_EXIST;
        } else {
            err = firc_id_set_add(&seen, id);
        }
    }
    firc_id_set_free(&seen);
    return err;
}

static const char *const rule_type_names[] = {"",
                                              FIRC_RULE_DOMAIN,
                                              FIRC_RULE_NAMESPACE,
                                              FIRC_RULE_WILDCARD,
                                              FIRC_RULE_REGEX,
                                              FIRC_RULE_SUBNET,
                                              FIRC_RULE_SUBNET6,
                                              FIRC_RULE_DSCP};
#define RULE_TYPE_COUNT (sizeof(rule_type_names) / sizeof(rule_type_names[0]))

uint8_t firc_rule_type_index(const char *type)
{
    if (type != NULL) {
        for (size_t i = 1; i < RULE_TYPE_COUNT; i++) {
            if (strcmp(rule_type_names[i], type) == 0) {
                return (uint8_t)i;
            }
        }
    }
    return 0;
}

const char *firc_rule_type_name(uint8_t index)
{
    return rule_type_names[index < RULE_TYPE_COUNT ? index : 0];
}

const char *firc_rule_type_intern(const char *type)
{
    return rule_type_names[firc_rule_type_index(type)];
}

const char *firc_sub_sync_state_name(firc_sub_sync_state_t s)
{
    switch (s) {
    case FIRC_SUB_SYNC_IDLE:
        return "idle";
    case FIRC_SUB_SYNC_QUEUED:
        return "queued";
    case FIRC_SUB_SYNC_FETCHING:
        return "fetching";
    case FIRC_SUB_SYNC_ERROR:
        return "error";
    }
    return "idle";
}

firc_err_t firc_group_add_list(firc_group_t *g, firc_group_list_t *l)
{
    if (firc_id_is_zero(l->id)) { return FIRC_ERR_INVAL; }
    for (size_t i = 0; i < g->n_lists; i++) {
        if (firc_id_equal(g->lists[i]->id, l->id) || strcmp(g->lists[i]->url, l->url) == 0) { return FIRC_ERR_INVAL; }
    }
    if (g->n_lists >= FIRC_GROUP_LISTS_MAX) { return FIRC_ERR_LIMIT; }
    firc_group_list_t **grown = realloc(g->lists, (g->n_lists + 1) * sizeof(*grown));
    if (grown == NULL) { return FIRC_ERR_NOMEM; }
    g->lists = grown;
    g->lists[g->n_lists++] = l;
    return FIRC_OK;
}

firc_group_list_t *firc_group_find_list(const firc_group_t *g, firc_id_t id)
{
    for (size_t i = 0; i < g->n_lists; i++) {
        if (firc_id_equal(g->lists[i]->id, id)) { return g->lists[i]; }
    }
    return NULL;
}

void firc_group_remove_list(firc_group_t *g, size_t i)
{
    firc_group_list_free(g->lists[i]);
    memmove(&g->lists[i], &g->lists[i + 1], (g->n_lists - i - 1) * sizeof(*g->lists));
    g->n_lists--;
    if (g->n_lists == 0) {
        free(g->lists);
        g->lists = NULL;
    }
}

bool firc_group_list_untried(const firc_group_list_t *l) { return !l->has_body_hash && l->failed_fetches == 0; }

firc_group_list_t *firc_group_list_new(void)
{
    firc_group_list_t *l = calloc(1, sizeof(firc_group_list_t));
    if (l == NULL) {
        return NULL;
    }
    snprintf(l->fetch_via, sizeof l->fetch_via, "wan");
    if (firc_strset(&l->url, "") != FIRC_OK) {
        free(l);
        return NULL;
    }
    return l;
}

void firc_group_list_free(firc_group_list_t *l)
{
    if (l == NULL) {
        return;
    }
    firc_sub_rules_free(&l->rules);
    for (size_t i = 0; i < l->n_overrides; i++) {
        firc_sub_override_free(l->overrides[i]);
    }
    free(l->overrides);
    free(l->url);
    free(l->saved_url);
    free(l);
}

void firc_sub_rules_init(firc_sub_rules_t *rs)
{
    memset(rs, 0, sizeof(*rs));
}

void firc_sub_rules_free(firc_sub_rules_t *rs)
{
    if (rs == NULL) {
        return;
    }
    firc_list_index_drop(rs);
    free(rs->text);
    free(rs->v);
    memset(rs, 0, sizeof(*rs));
}

static uint64_t mix(uint64_t h)
{
    h = (h ^ (h >> 33)) * UINT64_C(0xff51afd7ed558ccd);
    h = (h ^ (h >> 33)) * UINT64_C(0xc4ceb9fe1a85ec53);
    return h ^ (h >> 33);
}

static uint64_t fnv(uint64_t h, const char *s, size_t n)
{
    for (size_t i = 0; i < n; i++) { h = (h ^ (uint8_t)s[i]) * UINT64_C(0x100000001b3); }
    return h;
}

static uint64_t rule_hash(uint8_t type, const char *parts, size_t n)
{
    return mix(fnv((UINT64_C(0xcbf29ce484222325) ^ type) * UINT64_C(0x100000001b3), parts, n));
}

static firc_err_t push_parts(firc_sub_rules_t *rs, const char *text, const char *type, bool enable,
                             firc_id_t id, const char *proto, const char *ports, const char *answer)
{
    bool spec = (proto != NULL && proto[0] != '\0') || (ports != NULL && ports[0] != '\0');
    bool has_answer = answer != NULL && answer[0] != '\0';
    size_t tl = strlen(text) + 1;
    size_t pl = spec ? strlen(proto != NULL ? proto : "") + 1 : 0;
    size_t ql = spec ? strlen(ports != NULL ? ports : "") + 1 : 0;
    size_t al = has_answer ? strlen(answer) + 1 : 0;
    size_t len = tl + pl + ql + al;
    firc_list_index_drop(rs);
    if (rs->text_len + len > rs->text_cap) {
        size_t cap = rs->text_cap == 0 ? 4096 : rs->text_cap;
        while (cap < rs->text_len + len) {
            cap *= 2;
        }
        char *grown = realloc(rs->text, cap);
        if (grown == NULL) {
            return FIRC_ERR_NOMEM;
        }
        rs->text = grown;
        rs->text_cap = cap;
    }
    if (rs->n == rs->cap) {
        size_t cap = rs->cap == 0 ? 64 : rs->cap * 2;
        firc_sub_rule_ref_t *grown = realloc(rs->v, cap * sizeof(*grown));
        if (grown == NULL) {
            return FIRC_ERR_NOMEM;
        }
        rs->v = grown;
        rs->cap = cap;
    }
    if (rs->text_len > UINT32_MAX - len) {
        return FIRC_ERR_LIMIT;
    }
    char *at = rs->text + rs->text_len;
    memcpy(at, text, tl);
    if (spec) {
        memcpy(at + tl, proto != NULL ? proto : "", pl);
        memcpy(at + tl + pl, ports != NULL ? ports : "", ql);
    }
    if (has_answer) { memcpy(at + tl + pl + ql, answer, al); }
    firc_sub_rule_ref_t *r = &rs->v[rs->n];
    r->off = (uint32_t)rs->text_len;
    r->id = id;
    r->type = r->list_type = firc_rule_type_index(type);
    r->enable = enable;
    r->flags = (uint8_t)((spec ? FIRC_SUB_RULE_HAS_SPEC : 0) | (has_answer ? FIRC_SUB_RULE_HAS_ANSWER : 0));
    rs->digest += rule_hash((uint8_t)(r->type | (unsigned)r->flags << 4u), at, len);
    rs->text_len += len;
    rs->n++;
    return FIRC_OK;
}

firc_err_t firc_sub_rules_push(firc_sub_rules_t *rs, const char *text, const char *type, bool enable,
                               firc_id_t id)
{
    return push_parts(rs, text, type, enable, id, NULL, NULL, NULL);
}

firc_err_t firc_sub_rules_push_spec(firc_sub_rules_t *rs, const char *text, const char *type, bool enable,
                                    firc_id_t id, const char *proto, const char *ports)
{
    return push_parts(rs, text, type, enable, id, proto, ports, NULL);
}

firc_err_t firc_sub_rules_push_answer(firc_sub_rules_t *rs, const char *text, const char *type, bool enable,
                                      firc_id_t id, const char *answer)
{
    return push_parts(rs, text, type, enable, id, NULL, NULL, answer);
}

void firc_sub_rules_shrink(firc_sub_rules_t *rs)
{
    /* a shrink that fails to realloc just keeps the slack; not an error */
    if (rs->text_len > 0 && rs->text_cap > rs->text_len) {
        char *t = realloc(rs->text, rs->text_len);
        if (t != NULL) {
            rs->text = t;
            rs->text_cap = rs->text_len;
        }
    }
    if (rs->n > 0 && rs->cap > rs->n) {
        firc_sub_rule_ref_t *v = realloc(rs->v, rs->n * sizeof(*v));
        if (v != NULL) {
            rs->v = v;
            rs->cap = rs->n;
        }
    }
}

void firc_sub_rules_move(firc_sub_rules_t *dst, firc_sub_rules_t *src)
{
    firc_sub_rules_free(dst);
    *dst = *src;
    memset(src, 0, sizeof(*src));
}

firc_err_t firc_sub_rules_copy(firc_sub_rules_t *dst, const firc_sub_rules_t *src)
{
    firc_sub_rules_t out;
    firc_sub_rules_init(&out);
    if (src->n > 0) {
        out.text = malloc(src->text_len);
        out.v = malloc(src->n * sizeof(*out.v));
        if (out.text == NULL || out.v == NULL) {
            firc_sub_rules_free(&out);
            return FIRC_ERR_NOMEM;
        }
        memcpy(out.text, src->text, src->text_len);
        memcpy(out.v, src->v, src->n * sizeof(*out.v));
        out.text_len = out.text_cap = src->text_len;
        out.n = out.cap = src->n;
        out.digest = src->digest;
        out.stamp = src->stamp;
    }
    firc_sub_rules_move(dst, &out);
    return FIRC_OK;
}

bool firc_sub_rules_find_id(const firc_sub_rules_t *rs, firc_id_t id, size_t *out_idx)
{
    for (size_t i = 0; i < rs->n; i++) {
        if (firc_id_equal(rs->v[i].id, id)) {
            *out_idx = i;
            return true;
        }
    }
    return false;
}

firc_sub_override_t *firc_sub_override_new(void)
{
    return calloc(1, sizeof(firc_sub_override_t));
}

void firc_sub_override_free(firc_sub_override_t *o)
{
    if (o == NULL) {
        return;
    }
    free(o->rule);
    free(o->list_type);
    free(o->proto);
    free(o->ports);
    free(o->answer);
    free(o->type);
    free(o);
}

static void override_remove_at(firc_group_list_t *l, size_t at)
{
    firc_sub_override_free(l->overrides[at]);
    for (size_t i = at + 1; i < l->n_overrides; i++) {
        l->overrides[i - 1] = l->overrides[i];
    }
    l->n_overrides--;
}

/* NULL and "" are the same spec everywhere a key is compared */
static bool spec_same(const char *a, const char *b)
{
    return strcmp(a != NULL ? a : "", b != NULL ? b : "") == 0;
}

/* text/proto/ports match exactly; list_type is the caller's to compare */
static bool override_spec_equal(const firc_sub_override_t *o, const firc_sub_rule_key_t *k)
{
    return strcmp(o->rule, k->text) == 0 && spec_same(o->proto, k->proto) &&
           spec_same(o->ports, k->ports) && spec_same(o->answer, k->answer);
}

/* exact key match including list_type: naming a type stores its own entry, never widens another's */
static bool override_key_equal(const firc_sub_override_t *o, const firc_sub_rule_key_t *k)
{
    return override_spec_equal(o, k) && spec_same(o->list_type, k->list_type);
}

/* an entry with no list_type reaches every type of its text (legacy hand-written form); also the fallback match */
static bool override_matches_wildcard(const firc_sub_override_t *o, const firc_sub_rule_key_t *k)
{
    return o->list_type == NULL && override_spec_equal(o, k);
}

/* first-pass match: an entry naming this exact type */
static bool override_matches_exact_type(const firc_sub_override_t *o, const firc_sub_rule_key_t *k)
{
    return o->list_type != NULL && spec_same(o->list_type, k->list_type) && override_spec_equal(o, k);
}

const firc_sub_override_t *firc_group_list_find_override(const firc_group_list_t *l,
                                                         const firc_sub_rule_key_t *key)
{
    if (l == NULL || key == NULL || key->text == NULL) {
        return NULL;
    }
    /* two passes: an exact-type entry wins over a wildcard one regardless of array order */
    for (size_t i = 0; i < l->n_overrides; i++) {
        if (override_matches_exact_type(l->overrides[i], key)) {
            return l->overrides[i];
        }
    }
    for (size_t i = 0; i < l->n_overrides; i++) {
        if (override_matches_wildcard(l->overrides[i], key)) {
            return l->overrides[i];
        }
    }
    return NULL;
}

firc_err_t firc_group_list_set_override(firc_group_list_t *l, const firc_sub_rule_key_t *key,
                                        const char *type, const bool *enable)
{
    if (l == NULL || key == NULL || key->text == NULL || key->text[0] == '\0') {
        return FIRC_ERR_INVAL;
    }

    size_t at = 0;
    firc_sub_override_t *o = NULL;
    for (size_t i = 0; i < l->n_overrides; i++) {
        if (override_key_equal(l->overrides[i], key)) {
            o = l->overrides[i];
            at = i;
            break;
        }
    }
    bool has_list_type = key->list_type != NULL && key->list_type[0] != '\0';
    if (o == NULL && has_list_type) {
        /* a legacy entry (no list_type) adopts this type in place rather than risk a duplicate shadowing it */
        for (size_t i = 0; i < l->n_overrides; i++) {
            if (override_matches_wildcard(l->overrides[i], key)) {
                o = l->overrides[i];
                at = i;
                break;
            }
        }
        if (o != NULL && firc_strset(&o->list_type, key->list_type) != FIRC_OK) {
            return FIRC_ERR_NOMEM;
        }
    }
    if (o == NULL) {
        o = firc_sub_override_new();
        if (o == NULL) {
            return FIRC_ERR_NOMEM;
        }
        bool has_proto = key->proto != NULL && key->proto[0] != '\0';
        bool has_ports = key->ports != NULL && key->ports[0] != '\0';
        bool has_answer = key->answer != NULL && key->answer[0] != '\0';
        if (firc_strset(&o->rule, key->text) != FIRC_OK ||
            (has_list_type && firc_strset(&o->list_type, key->list_type) != FIRC_OK) ||
            (has_proto && firc_strset(&o->proto, key->proto) != FIRC_OK) ||
            (has_ports && firc_strset(&o->ports, key->ports) != FIRC_OK) ||
            (has_answer && firc_strset(&o->answer, key->answer) != FIRC_OK)) {
            firc_sub_override_free(o);
            return FIRC_ERR_NOMEM;
        }
        if (grow_array((void ***)&l->overrides, l->n_overrides) != FIRC_OK) {
            firc_sub_override_free(o);
            return FIRC_ERR_NOMEM;
        }
        at = l->n_overrides;
        l->overrides[l->n_overrides++] = o;
    }

    if (type != NULL) {
        if (type[0] == '\0') {
            free(o->type);
            o->type = NULL;
        } else if (firc_strset(&o->type, type) != FIRC_OK) {
            return FIRC_ERR_NOMEM;
        }
    }
    if (enable != NULL) {
        o->enable = *enable;
        o->has_enable = true;
    }

    /* an entry that says nothing new (no type, enabled) is dropped rather than kept as a no-op */
    if (o->type == NULL && (!o->has_enable || o->enable)) {
        override_remove_at(l, at);
    }
    return FIRC_OK;
}

static firc_sub_override_t *override_copy(const firc_sub_override_t *from)
{
    firc_sub_override_t *o = firc_sub_override_new();
    if (o == NULL) { return NULL; }
    if (firc_strset(&o->rule, from->rule) != FIRC_OK || firc_strset(&o->list_type, from->list_type) != FIRC_OK ||
        firc_strset(&o->proto, from->proto) != FIRC_OK || firc_strset(&o->ports, from->ports) != FIRC_OK ||
        firc_strset(&o->answer, from->answer) != FIRC_OK || firc_strset(&o->type, from->type) != FIRC_OK) {
        firc_sub_override_free(o);
        return NULL;
    }
    o->has_enable = from->has_enable;
    o->enable = from->enable;
    return o;
}

firc_err_t firc_group_list_copy_overrides(firc_group_list_t *dst, const firc_group_list_t *src)
{
    for (size_t i = 0; i < src->n_overrides; i++) {
        firc_sub_override_t *o = override_copy(src->overrides[i]);
        if (o == NULL || grow_array((void ***)&dst->overrides, dst->n_overrides) != FIRC_OK) {
            firc_sub_override_free(o);
            return FIRC_ERR_NOMEM;
        }
        dst->overrides[dst->n_overrides++] = o;
    }
    return FIRC_OK;
}

uint64_t firc_group_list_overrides_stamp(const firc_group_list_t *l)
{
    if (l->n_overrides == 0) { return 0; }
    uint64_t h = UINT64_C(0xcbf29ce484222325);
    for (size_t i = 0; i < l->n_overrides; i++) {
        const firc_sub_override_t *o = l->overrides[i];
        const char *parts[] = {o->rule, o->list_type, o->proto, o->ports, o->answer, o->type,
                               !o->has_enable ? NULL : o->enable ? "1" : "0"};
        for (size_t k = 0; k < sizeof(parts) / sizeof(parts[0]); k++) {
            const char *p = parts[k] != NULL ? parts[k] : "";
            h = fnv(h, p, strlen(p) + 1);
        }
    }
    return mix(h);
}

void firc_sub_apply_overrides(const firc_group_list_t *l, firc_sub_rules_t *rules)
{
    uint64_t stamp = firc_group_list_overrides_stamp(l);
    if (rules->stamp == stamp) { return; }
    firc_list_index_drop(rules);
    rules->stamp = stamp;
    for (size_t i = 0; i < rules->n; i++) {
        rules->v[i].type = rules->v[i].list_type;
        rules->v[i].enable = true;
    }
    for (size_t i = 0; l->n_overrides > 0 && i < rules->n; i++) {
        firc_sub_rule_key_t key = {.text = firc_sub_rules_text(rules, i),
                                   .list_type = firc_sub_rules_list_type(rules, i),
                                   .proto = firc_sub_rules_proto(rules, i),
                                   .ports = firc_sub_rules_ports(rules, i),
                                   .answer = firc_sub_rules_answer(rules, i)};
        const firc_sub_override_t *o = firc_group_list_find_override(l, &key);
        if (o == NULL) {
            continue;
        }
        if (o->type != NULL) {
            firc_sub_rules_set_type(rules, i, o->type);
        }
        if (o->has_enable) {
            rules->v[i].enable = o->enable;
        }
    }
}

firc_err_t firc_app_config_init_defaults(firc_app_config_t *c)
{
    memset(c, 0, sizeof(*c));
    c->http_web.enabled = true;
    c->http_web.host.port = 666;
    c->dns_proxy.host.port = 3553;
    c->dns_proxy.upstream.port = 53;
    c->dns_proxy.disable_remap53 = false;
    c->dns_proxy.disable_drop_aaaa = false;
    c->dns_proxy.drop_https = false;
    c->dns_proxy.disable_stats = false;
    c->dns_proxy.max_idle_conns = 10;
    c->dns_proxy.max_concurrent = 100;
    c->dns_proxy.timeout = 5000 * FIRC_DURATION_MS;
    c->dns_proxy.group_timeout = 1000 * FIRC_DURATION_MS;
    c->dns_proxy.unmatched_ttl = 60 * FIRC_DURATION_SEC;
    c->netfilter.disable_ipv4 = false;
    c->netfilter.disable_ipv6 = false;
    c->netfilter.start_mark_table_index = UINT32_C(0x66697263); /* "firc" */
    c->update.check = false;
    c->check.interval = 30 * FIRC_DURATION_SEC;
    c->check.timeout = 5 * FIRC_DURATION_SEC;
    c->check.service_interval = 300 * FIRC_DURATION_SEC;
    c->check.opkg_health = true;
    c->autolist.enabled = false;
    c->autolist.fail_threshold = 3;
    c->autolist.fail_time = 60 * FIRC_DURATION_SEC;
    c->autolist.retrans_threshold = 3;
    c->autolist.recheck = false;
    c->autolist.keep_subdomains = false;
    c->autolist.recheck_interval = 6 * 3600 * FIRC_DURATION_SEC;

    firc_err_t err;
    if ((err = firc_strset(&c->http_web.host.address, "[::]")) != FIRC_OK ||
        (err = firc_strset(&c->dns_proxy.host.address, "[::]")) != FIRC_OK ||
        (err = firc_strset(&c->dns_proxy.upstream.address, "127.0.0.1")) !=
            FIRC_OK ||
        (err = firc_strset(&c->netfilter.iptables.chain_prefix, "FIRC_")) !=
            FIRC_OK ||
        (err = firc_strset(&c->fakeip.v4.pool, "198.18.0.0/15")) != FIRC_OK ||
        (err = firc_strset(&c->fakeip.v6.pool, "")) != FIRC_OK ||
        (err = firc_strset(&c->check.url, "http://cp.cloudflare.com/generate_204")) != FIRC_OK ||
        (err = firc_strset(&c->check.wan_url, "")) != FIRC_OK ||
        (err = firc_strset(&c->autolist.group, "")) != FIRC_OK ||
        (err = firc_strset(&c->autolist.mode, "candidates")) != FIRC_OK ||
        (err = firc_strset(&c->autolist.check_iface, "")) != FIRC_OK ||
        (err = firc_strset(&c->speedtest.host, "iperf3-vie-at.alwyzon.net")) != FIRC_OK ||
        (err = firc_strset(&c->speedtest.ports, "5201-5210")) != FIRC_OK) {
        firc_app_config_clear(c);
        return err;
    }

    c->link = calloc(1, sizeof(char *));
    if (c->link == NULL) {
        firc_app_config_clear(c);
        return FIRC_ERR_NOMEM;
    }
    c->link[0] = strdup("br0");
    if (c->link[0] == NULL) {
        firc_app_config_clear(c);
        return FIRC_ERR_NOMEM;
    }
    c->n_link = 1;

    c->fakeip.v4.chunk = 24;
    c->fakeip.v6.chunk = 64;
    c->fakeip.ttl_clamp = 300 * FIRC_DURATION_SEC;
    c->fakeip.max_names = 65536;
    return FIRC_OK;
}

void firc_app_config_clear(firc_app_config_t *c)
{
    free(c->http_web.host.address);
    free(c->dns_proxy.host.address);
    free(c->dns_proxy.upstream.address);
    for (size_t i = 0; i < c->dns_proxy.n_force_remap53_exclude; i++) { free(c->dns_proxy.force_remap53_exclude[i]); }
    free(c->dns_proxy.force_remap53_exclude);
    free(c->fakeip.v4.pool);
    free(c->fakeip.v6.pool);
    free(c->netfilter.iptables.chain_prefix);
    free(c->check.url);
    free(c->check.wan_url);
    for (size_t i = 0; i < c->n_link; i++) {
        free(c->link[i]);
    }
    free(c->link);
    free(c->autolist.group);
    free(c->autolist.check_iface);
    free(c->autolist.mode);
    for (size_t i = 0; i < c->autolist.n_exclude; i++) {
        free(c->autolist.exclude[i]);
    }
    free(c->autolist.exclude);
    free(c->speedtest.host);
    free(c->speedtest.ports);
    memset(c, 0, sizeof(*c));
}

firc_err_t firc_config_init_defaults(firc_config_t *c)
{
    memset(c, 0, sizeof(*c));
    return firc_app_config_init_defaults(&c->app);
}

void firc_config_clear(firc_config_t *c)
{
    firc_app_config_clear(&c->app);
    for (size_t i = 0; i < c->n_groups; i++) {
        firc_group_free(c->groups[i]);
    }
    free(c->groups);
    memset(c, 0, sizeof(*c));
}

firc_err_t firc_config_add_group(firc_config_t *c, firc_group_t *g)
{
    firc_err_t err = grow_array((void ***)&c->groups, c->n_groups);
    if (err != FIRC_OK) {
        return err;
    }
    c->groups[c->n_groups++] = g;
    return FIRC_OK;
}

void firc_config_remove_group_by_index(firc_config_t *c, size_t idx)
{
    firc_group_free(c->groups[idx]);
    for (size_t i = idx; i + 1 < c->n_groups; i++) {
        c->groups[i] = c->groups[i + 1];
    }
    c->n_groups--;
}

void firc_config_clear_groups(firc_config_t *c)
{
    for (size_t i = 0; i < c->n_groups; i++) {
        firc_group_free(c->groups[i]);
    }
    free(c->groups);
    c->groups = NULL;
    c->n_groups = 0;
}

bool firc_group_has_iface(const firc_group_t *g, const char *name)
{
    if (name == NULL) { return false; }
    for (size_t i = 0; i < firc_group_n_ifaces(g); i++) {
        if (strcmp(firc_group_iface_at(g, i), name) == 0) { return true; }
    }
    return false;
}

bool firc_group_is_block(const firc_group_t *g)
{
    return g->n_iface_rest == 0 && g->iface != NULL && strcmp(g->iface, FIRC_IFACE_BLOCK) == 0;
}

bool firc_group_is_dns(const firc_group_t *g)
{
    return g->n_iface_rest == 0 && g->iface != NULL && strcmp(g->iface, FIRC_IFACE_DNS) == 0;
}

bool firc_group_is_hosts(const firc_group_t *g)
{
    return g->n_iface_rest == 0 && g->iface != NULL && strcmp(g->iface, FIRC_IFACE_HOSTS) == 0;
}

bool firc_group_is_blackhole(const firc_group_t *g)
{
    return g->n_iface_rest == 0 && g->iface != NULL && strcmp(g->iface, FIRC_IPSET_TO_LINK_BLACKHOLE) == 0;
}

bool firc_rule_answer_is_sink(const char *answer)
{
    firc_hosts_value_t v;
    if (!firc_hosts_value_parse(answer, &v, NULL) || v.kind == FIRC_HOSTS_CNAME) { return false; }
    firc_ip_t ip;
    memset(&ip, 0, sizeof(ip));
    ip.len = v.kind == FIRC_HOSTS_V4 ? 4 : 16;
    memcpy(ip.b, v.addr, ip.len);
    return firc_resolver_ip_is_sink(&ip);
}

bool firc_group_no_kernel(const firc_group_t *g)
{
    return firc_group_is_dns(g) || firc_group_is_hosts(g);
}

bool firc_group_has_resolver(const firc_group_t *g)
{
    if (firc_group_is_dns(g)) { return true; }
    return g->resolve.tunnel && !firc_group_is_block(g) && !firc_group_is_hosts(g) && !firc_group_is_blackhole(g);
}

bool firc_group_no_fallback(const firc_group_t *g)
{
    return !g->resolve.fallback && firc_group_has_resolver(g);
}

bool firc_group_without_pool(const firc_group_t *g)
{
    return firc_group_no_kernel(g) || firc_group_is_block(g);
}

static bool rule_is_subnet(const firc_rule_t *r)
{
    return r->type != NULL && (strcmp(r->type, FIRC_RULE_SUBNET) == 0 || strcmp(r->type, FIRC_RULE_SUBNET6) == 0);
}

static bool rule_is_dscp(const firc_rule_t *r)
{
    return r->type != NULL && strcmp(r->type, FIRC_RULE_DSCP) == 0;
}

const char *firc_group_dscp_check(const firc_group_t *g, const char **field, size_t *rule_idx)
{
    for (size_t i = 0; i < g->n_rules; i++) {
        const firc_rule_t *r = g->rules[i];
        if (!rule_is_dscp(r)) { continue; }
        *field = "type";
        *rule_idx = i;
        if (firc_group_without_pool(g)) {
            return "a group whose interface is block, dns or hosts cannot hold dscp rules";
        }
        if (r->answer != NULL && r->answer[0] != '\0') { return "a dscp rule has no answer"; }
        if (firc_rule_has_strategy(r)) { return "a dscp rule has no strategy"; }
    }
    *field = NULL;
    *rule_idx = SIZE_MAX;
    return NULL;
}

const char *firc_group_hosts_check(const firc_group_t *g, const char **field, size_t *rule_idx)
{
    *field = NULL;
    *rule_idx = SIZE_MAX;
    bool hosts = firc_group_is_hosts(g);
    if (hosts && g->cloudflare) {
        *field = "cloudflare";
        return "cloudflare is not for a group whose interface is hosts";
    }
    for (size_t i = 0; i < g->n_rules; i++) {
        const firc_rule_t *r = g->rules[i];
        bool has_answer = r->answer != NULL && r->answer[0] != '\0';
        *rule_idx = i;
        *field = "answer";
        if (!hosts) {
            if (!has_answer) { continue; }
            if (firc_group_is_block(g) || firc_group_is_dns(g) || firc_group_is_blackhole(g)) {
                return "answer is not for a rule of a group whose interface is block, dns or blackhole";
            }
            if (rule_is_subnet(r)) {
                *field = "type";
                return "a subnet rule has no answer";
            }
            firc_hosts_value_t rv;
            const char *rwhy = NULL;
            if (!firc_hosts_value_parse(r->answer, &rv, &rwhy)) { return rwhy; }
            if (firc_rule_answer_is_sink(r->answer)) { return "a sink address cannot be the answer of a routing group"; }
            continue;
        }
        if (rule_is_subnet(r)) {
            *field = "type";
            return "a hosts group cannot hold subnet rules";
        }
        if (!has_answer) { return "a rule of a hosts group needs an answer"; }
        firc_hosts_value_t v;
        const char *why = NULL;
        if (!firc_hosts_value_parse(r->answer, &v, &why)) { return why; }
    }
    *field = NULL;
    *rule_idx = SIZE_MAX;
    return NULL;
}

bool firc_strategy_named(const char *id)
{
    return id != NULL && id[0] != '\0';
}

bool firc_rule_has_strategy(const firc_rule_t *r)
{
    return r->strategy_tcp != NULL || r->strategy_quic != NULL;
}

const char *firc_group_strategy_check(const firc_group_t *g, const char **field, size_t *rule_idx)
{
    bool routes = !firc_group_is_block(g) && !firc_group_is_dns(g) && !firc_group_is_hosts(g) &&
                  !firc_group_is_blackhole(g);
    for (size_t i = 0; i < g->n_rules; i++) {
        const firc_rule_t *r = g->rules[i];
        if (!firc_rule_has_strategy(r)) { continue; }
        *rule_idx = i;
        *field = "type";
        if (rule_is_subnet(r)) { return "a subnet rule has no strategy"; }
        *field = "strategy";
        if (!routes) {
            return "strategy is not for a rule of a group whose interface is block, dns, hosts or blackhole";
        }
        bool tcp = firc_strategy_named(r->strategy_tcp);
        bool quic = firc_strategy_named(r->strategy_quic);
        if (!tcp && !quic) { return "a strategy names tcp, quic or both"; }
        *field = "strategy.tcp";
        if (tcp && !firc_dsy_strategy_ok(r->strategy_tcp, false)) { return "not a tcp strategy id"; }
        *field = "strategy.quic";
        if (quic && !firc_dsy_strategy_ok(r->strategy_quic, true)) { return "not a quic strategy id"; }
    }
    *field = NULL;
    *rule_idx = SIZE_MAX;
    return NULL;
}

const char *firc_group_dns_check(const firc_group_t *g, const char **field)
{
    *field = "resolve.fallback";
    if (!g->resolve.fallback && !firc_group_has_resolver(g)) {
        return "resolve.fallback can be off only on a group with a group resolver";
    }
    if (!firc_group_is_dns(g)) { return NULL; }
    *field = "resolve.server";
    if (g->resolve.server == NULL || g->resolve.server[0] == '\0') { return "a dns group needs resolve.server"; }
    *field = "cloudflare";
    if (g->cloudflare) { return "cloudflare is not for a group whose interface is dns"; }
    *field = "rules";
    for (size_t i = 0; i < g->n_rules; i++) {
        if (rule_is_subnet(g->rules[i])) { return "a dns group cannot hold subnet rules"; }
    }
    return NULL;
}

const char *firc_group_via_check(const firc_group_t *g)
{
    if (!firc_group_without_pool(g)) { return NULL; }
    for (size_t i = 0; i < g->n_lists; i++) {
        if (strcmp(g->lists[i]->fetch_via, "group") == 0) {
            return "fetchVia group is not for a list of a group whose interface is block, dns or hosts";
        }
    }
    return NULL;
}

const char *firc_block_answer_name(firc_block_answer_t a)
{
    return a == FIRC_BLOCK_NXDOMAIN ? "nxdomain" : a == FIRC_BLOCK_REFUSED ? "refused" : "null";
}

bool firc_block_answer_parse(const char *s, firc_block_answer_t *out)
{
    static const firc_block_answer_t all[] = {FIRC_BLOCK_NULL, FIRC_BLOCK_NXDOMAIN, FIRC_BLOCK_REFUSED};
    if (s == NULL) { return false; }
    for (size_t i = 0; i < sizeof(all) / sizeof(all[0]); i++) {
        if (strcmp(s, firc_block_answer_name(all[i])) == 0) {
            *out = all[i];
            return true;
        }
    }
    return false;
}

const char *firc_group_ifaces_check(const char *const *names, size_t n, size_t *bad)
{
    *bad = 0;
    if (n < 1 || n > FIRC_GROUP_IFACES_MAX) { return "a group names 1 to 4 interfaces"; }
    for (size_t i = 0; i < n; i++) {
        *bad = i;
        if (names[i] == NULL || !firc_is_interface_name(names[i])) { return "not an interface name"; }
        if (n > 1 && strcmp(names[i], FIRC_IPSET_TO_LINK_BLACKHOLE) == 0) { return "blackhole cannot be one of several"; }
        if (n > 1 && strcmp(names[i], FIRC_IFACE_BLOCK) == 0) { return "block cannot be one of several"; }
        if (n > 1 && strcmp(names[i], FIRC_IFACE_DNS) == 0) { return "dns cannot be one of several"; }
        if (n > 1 && strcmp(names[i], FIRC_IFACE_HOSTS) == 0) { return "hosts cannot be one of several"; }
        for (size_t k = 0; k < i; k++) {
            if (strcmp(names[k], names[i]) == 0) { return "named twice"; }
        }
    }
    return NULL;
}

firc_err_t firc_group_set_ifaces(firc_group_t *g, const char *const *names, size_t n)
{
    if (n < 1 || n > FIRC_GROUP_IFACES_MAX) { return FIRC_ERR_INVAL; }
    char *copy[FIRC_GROUP_IFACES_MAX] = {NULL};
    for (size_t i = 0; i < n; i++) {
        copy[i] = strdup(names[i]);
        if (copy[i] == NULL) {
            for (size_t k = 0; k < i; k++) { free(copy[k]); }
            return FIRC_ERR_NOMEM;
        }
    }
    free(g->iface);
    for (size_t i = 0; i < g->n_iface_rest; i++) { free(g->iface_rest[i]); }
    g->iface = copy[0];
    for (size_t i = 1; i < FIRC_GROUP_IFACES_MAX; i++) { g->iface_rest[i - 1] = copy[i]; }
    g->n_iface_rest = n - 1;
    return FIRC_OK;
}

bool firc_config_selects_devices(const firc_config_t *c)
{
    for (size_t i = 0; i < c->n_groups; i++) {
        const firc_group_t *g = c->groups[i];
        if (g->enable && (g->devices.n_allow > 0 || g->devices.n_deny > 0)) { return true; }
    }
    return false;
}
