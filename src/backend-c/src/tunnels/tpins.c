#include "firc/tpins.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define PIN_NAME_MAX 253
#define PIN_LINE_MAX (PIN_NAME_MAX + 2 * FIRC_PIN_ID_CAP + 16)

bool firc_pin_name_ok(const char *name)
{
    if (name == NULL) { return false; }
    size_t n = 0;
    for (; name[n] != '\0'; n++) {
        char c = name[n];
        bool ok = (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '.' || c == '_' || c == '-';
        if (!ok || n == PIN_NAME_MAX) { return false; }
    }
    return n > 0;
}

typedef struct {
    const char *name;
    const char *tcp;
    const char *quic;
    uint64_t head;
    uint16_t group;
    uint8_t dev;
} take_t;

static uint64_t name_head(const char *name)
{
    uint64_t h = 0;
    for (size_t i = 0; i < 8; i++) {
        h <<= 8;
        if (name[i] == '\0') { return h << (8 * (7 - i)); }
        h |= (uint8_t)name[i];
    }
    return h;
}

typedef struct {
    const firc_pin_group_t *groups;
    size_t n_groups;
    take_t *v;
    size_t n, cap;
    const char *last_name, *last_gid;
    size_t walked;
    bool failed;
} walk_t;

static void walk_one(void *ud, const char *qname, const char *group_id, const firc_ip_t *fake, const firc_ip_t *real)
{
    (void)fake;
    (void)real;
    walk_t *w = ud;
    w->walked++;
    if (w->failed || (qname == w->last_name && group_id == w->last_gid)) { return; }
    w->last_name = qname;
    w->last_gid = group_id;
    size_t g = 0;
    while (g < w->n_groups && strcmp(w->groups[g].id, group_id) != 0) { g++; }
    if (g == w->n_groups || !firc_pin_name_ok(qname)) { return; }
    if (w->n == w->cap) {
        size_t cap = w->cap != 0 ? w->cap * 2 : 256;
        take_t *v = realloc(w->v, cap * sizeof(*v));
        if (v == NULL) {
            w->failed = true;
            return;
        }
        w->v = v;
        w->cap = cap;
    }
    take_t *t = &w->v[w->n++];
    t->name = qname;
    t->head = name_head(qname);
    t->tcp = NULL;
    t->quic = NULL;
    t->group = (uint16_t)g;
    t->dev = w->groups[g].dev;
    (void)firc_group_snapshot_pin(w->groups[g].gs, qname, &t->tcp, &t->quic);
}

static int take_cmp(const void *a, const void *b)
{
    const take_t *x = a, *y = b;
    if (x->dev != y->dev) { return x->dev < y->dev ? -1 : 1; }
    if (x->head != y->head) { return x->head < y->head ? -1 : 1; }
    int c = strcmp(x->name, y->name);
    if (c != 0) { return c; }
    return x->group < y->group ? -1 : x->group > y->group;
}

static const char *id_or_empty(const char *id) { return firc_strategy_named(id) ? id : ""; }

static const char *merged(const walk_t *w, size_t from, size_t to, bool quic, size_t *other)
{
    const char *first = id_or_empty(quic ? w->v[from].quic : w->v[from].tcp);
    for (size_t i = from + 1; i < to; i++) {
        if (strcmp(first, id_or_empty(quic ? w->v[i].quic : w->v[i].tcp)) != 0) {
            *other = i;
            return "!";
        }
    }
    return first;
}

static firc_err_t say_conflict(const walk_t *w, size_t from, size_t to, bool quic, const char *name,
                               firc_pin_conflict_fn conflict, void *ud)
{
    firc_pin_side_t stack[8];
    size_t n = to - from;
    firc_pin_side_t *sides = n <= 8 ? stack : malloc(n * sizeof(*sides));
    if (sides == NULL) { return FIRC_ERR_NOMEM; }
    for (size_t i = 0; i < n; i++) {
        const take_t *t = &w->v[from + i];
        sides[i] = (firc_pin_side_t){w->groups[t->group].gs, id_or_empty(quic ? t->quic : t->tcp)};
    }
    if (n > 0) { conflict(ud, w->v[from].dev, name, sides, n, quic); }
    if (sides != stack) { free(sides); }
    return FIRC_OK;
}

static void id_copy(char dst[FIRC_PIN_ID_CAP], const char *id)
{
    size_t n = strnlen(id, FIRC_PIN_ID_CAP - 1);
    memcpy(dst, id, n);
    dst[n] = '\0';
}

static firc_err_t merge_into(const walk_t *w, firc_pin_table_t out[FIRC_KTCP_DEVICES], bool own,
                             firc_pin_conflict_fn conflict, void *ud)
{
    for (size_t i = 0; i < w->n;) {
        size_t j = i + 1;
        while (j < w->n && w->v[j].dev == w->v[i].dev && strcmp(w->v[j].name, w->v[i].name) == 0) { j++; }
        size_t ot = 0, oq = 0;
        const char *tcp = merged(w, i, j, false, &ot);
        const char *quic = merged(w, i, j, true, &oq);
        if (tcp[0] != '\0' || quic[0] != '\0') {
            firc_pin_table_t *t = &out[w->v[i].dev];
            firc_pin_row_t *r = &t->v[t->n];
            r->name = own ? strdup(w->v[i].name) : (char *)w->v[i].name;
            if (r->name == NULL) { return FIRC_ERR_NOMEM; }
            t->n++;
            id_copy(r->tcp, tcp);
            id_copy(r->quic, quic);
            firc_err_t err = FIRC_OK;
            if (conflict != NULL && ot != 0) { err = say_conflict(w, i, j, false, r->name, conflict, ud); }
            if (err == FIRC_OK && conflict != NULL && oq != 0) { err = say_conflict(w, i, j, true, r->name, conflict, ud); }
            if (err != FIRC_OK) { return err; }
        }
        i = j;
    }
    return FIRC_OK;
}

static firc_err_t merge(const walk_t *w, firc_pin_table_t out[FIRC_KTCP_DEVICES], firc_pin_conflict_fn conflict,
                        void *ud)
{
    size_t per[FIRC_KTCP_DEVICES] = {0};
    for (size_t i = 0; i < w->n; i++) {
        per[w->v[i].dev]++;
    }
    for (int d = 0; d < FIRC_KTCP_DEVICES; d++) {
        if (per[d] == 0) { continue; }
        out[d].v = malloc(per[d] * sizeof(*out[d].v));
        if (out[d].v == NULL) { return FIRC_ERR_NOMEM; }
        out[d].cap = per[d];
    }
    return merge_into(w, out, true, conflict, ud);
}

firc_err_t firc_pins_build(const firc_fakeip_t *pool, const firc_pin_group_t *groups, size_t n_groups,
                           firc_pin_table_t out[FIRC_KTCP_DEVICES], firc_pin_conflict_fn conflict, void *ud,
                           size_t *walked)
{
    walk_t w = {.groups = groups, .n_groups = n_groups};
    firc_fakeip_walk(pool, walk_one, &w);
    if (walked != NULL) { *walked = w.walked; }
    firc_err_t err = w.failed ? FIRC_ERR_NOMEM : FIRC_OK;
    if (err == FIRC_OK && w.n > 0) { qsort(w.v, w.n, sizeof(*w.v), take_cmp); }
    firc_pin_table_t *next = err == FIRC_OK ? calloc(FIRC_KTCP_DEVICES, sizeof(*next)) : NULL;
    if (err == FIRC_OK && next == NULL) { err = FIRC_ERR_NOMEM; }
    if (err == FIRC_OK) { err = merge(&w, next, conflict, ud); }
    free(w.v);
    for (int d = 0; next != NULL && d < FIRC_KTCP_DEVICES; d++) {
        if (err == FIRC_OK) {
            out[d] = next[d];
        } else {
            firc_pin_table_free(&next[d]);
        }
    }
    free(next);
    return err;
}

static firc_err_t put(firc_ktcp_cmds_t *c, const char *s, size_t n, size_t *cap)
{
    if (c->len + n + 1 > *cap) {
        size_t want = *cap != 0 ? *cap : 4096;
        while (want < c->len + n + 1) { want *= 2; }
        char *t = realloc(c->text, want);
        if (t == NULL) { return FIRC_ERR_NOMEM; }
        c->text = t;
        *cap = want;
    }
    memcpy(c->text + c->len, s, n);
    c->len += n;
    c->text[c->len] = '\0';
    return FIRC_OK;
}

typedef struct {
    firc_ktcp_cmds_t *c;
    size_t len0, n0, cap, cmd_cap;
    const char *verb;
    bool open;
} writer_t;

static void writer_start(writer_t *w, firc_ktcp_cmds_t *c, const char *verb)
{
    w->c = c;
    w->len0 = c->len;
    w->n0 = c->n_cmds;
    w->cap = c->text != NULL ? c->len + 1 : 0;
    w->cmd_cap = c->n_cmds;
    w->verb = verb;
    w->open = false;
}

static firc_err_t writer_open(writer_t *w)
{
    firc_ktcp_cmds_t *c = w->c;
    if (c->n_cmds == w->cmd_cap) {
        size_t cap = w->cmd_cap != 0 ? w->cmd_cap * 2 : 4;
        size_t *v = realloc(c->counts, cap * sizeof(*v));
        if (v == NULL) { return FIRC_ERR_NOMEM; }
        c->counts = v;
        w->cmd_cap = cap;
    }
    char head[16];
    int n = snprintf(head, sizeof head, "%s\n", w->verb);
    firc_err_t err = put(c, head, (size_t)n, &w->cap);
    if (err != FIRC_OK) { return err; }
    c->counts[c->n_cmds++] = 0;
    w->open = true;
    w->verb = "pins";
    return FIRC_OK;
}

static firc_err_t writer_close(writer_t *w)
{
    if (!w->open) { return FIRC_OK; }
    w->open = false;
    return put(w->c, "\n", 1, &w->cap);
}

static firc_err_t writer_line(writer_t *w, const char *line, size_t n)
{
    firc_err_t err = FIRC_OK;
    if (w->open && w->c->counts[w->c->n_cmds - 1] == FIRC_KTCP_CMD_LINES) { err = writer_close(w); }
    if (err == FIRC_OK && !w->open) { err = writer_open(w); }
    if (err == FIRC_OK) { err = put(w->c, line, n, &w->cap); }
    if (err == FIRC_OK) { w->c->counts[w->c->n_cmds - 1]++; }
    return err;
}

static firc_err_t writer_end(writer_t *w, firc_err_t err)
{
    if (err == FIRC_OK) { err = writer_close(w); }
    if (err != FIRC_OK) {
        w->c->len = w->len0;
        w->c->n_cmds = w->n0;
        if (w->c->text != NULL) { w->c->text[w->len0] = '\0'; }
    }
    return err;
}

static size_t row_line(char *buf, const firc_pin_row_t *r)
{
    int n = snprintf(buf, PIN_LINE_MAX, "%s%s%s%s%s\n", r->name, r->tcp[0] != '\0' ? " tcp=" : "", r->tcp,
                     r->quic[0] != '\0' ? " quic=" : "", r->quic);
    return (size_t)n;
}

static bool row_same(const firc_pin_row_t *a, const firc_pin_row_t *b)
{
    return strcmp(a->tcp, b->tcp) == 0 && strcmp(a->quic, b->quic) == 0;
}

firc_err_t firc_pins_diff(const firc_pin_table_t *old, const firc_pin_table_t *next, firc_ktcp_cmds_t *out)
{
    writer_t w;
    writer_start(&w, out, "pins");
    firc_err_t err = FIRC_OK;
    char buf[PIN_LINE_MAX];
    size_t i = 0, j = 0;
    while (err == FIRC_OK && (i < old->n || j < next->n)) {
        int c = i == old->n ? 1 : j == next->n ? -1 : strcmp(old->v[i].name, next->v[j].name);
        if (c < 0) {
            int n = snprintf(buf, sizeof buf, "%s -\n", old->v[i++].name);
            err = writer_line(&w, buf, (size_t)n);
        } else if (c > 0 || !row_same(&old->v[i], &next->v[j])) {
            size_t n = row_line(buf, &next->v[j]);
            err = writer_line(&w, buf, n);
            i += c == 0 ? 1 : 0;
            j++;
        } else {
            i++;
            j++;
        }
    }
    return writer_end(&w, err);
}

firc_err_t firc_pins_all(const firc_pin_table_t *t, firc_ktcp_cmds_t *out)
{
    writer_t w;
    writer_start(&w, out, "pinall");
    firc_err_t err = writer_open(&w);
    char buf[PIN_LINE_MAX];
    for (size_t i = 0; err == FIRC_OK && i < t->n; i++) {
        size_t n = row_line(buf, &t->v[i]);
        err = writer_line(&w, buf, n);
    }
    return writer_end(&w, err);
}

static size_t lower_bound(const firc_pin_table_t *t, const char *name)
{
    size_t lo = 0, hi = t->n;
    while (lo < hi) {
        size_t mid = lo + (hi - lo) / 2;
        if (strcmp(t->v[mid].name, name) < 0) {
            lo = mid + 1;
        } else {
            hi = mid;
        }
    }
    return lo;
}

static int name_cmp(const void *a, const void *b)
{
    return strcmp(*(const char *const *)a, *(const char *const *)b);
}

static size_t sorted_names(const char *const *names, size_t n, const char **out)
{
    size_t k = 0;
    for (size_t i = 0; i < n; i++) {
        if (firc_pin_name_ok(names[i])) { out[k++] = names[i]; }
    }
    qsort(out, k, sizeof(*out), name_cmp);
    size_t u = 0;
    for (size_t i = 0; i < k; i++) {
        if (u == 0 || strcmp(out[u - 1], out[i]) != 0) { out[u++] = out[i]; }
    }
    return u;
}

static size_t g_moved;

size_t firc_pins_moved_for_test(void) { return g_moved; }

#define PATCH_STACK 8
#define ROOM_MIN 16

static void *scratch(void *stack, size_t n, size_t size)
{
    return n <= PATCH_STACK ? stack : malloc(n * size);
}

static void scratch_free(void *p, void *stack)
{
    if (p != stack) { free(p); }
}

static void move_rows(firc_pin_table_t *t, size_t to, size_t from, size_t n)
{
    if (n == 0) { return; }
    memmove(&t->v[to], &t->v[from], n * sizeof(*t->v));
    g_moved += n;
}

static void splice(firc_pin_table_t *t, const size_t *gone, size_t n_gone, const firc_pin_row_t *add, size_t n_add)
{
    size_t w = n_gone > 0 ? gone[0] : t->n;
    for (size_t i = 0; i < n_gone; i++) {
        free(t->v[gone[i]].name);
        size_t from = gone[i] + 1, to = i + 1 < n_gone ? gone[i + 1] : t->n;
        move_rows(t, w, from, to - from);
        w += to - from;
    }
    size_t a = w;
    for (size_t b = n_add; b > 0; b--) {
        firc_pin_table_t kept = {t->v, a, 0};
        size_t at = lower_bound(&kept, add[b - 1].name);
        move_rows(t, at + b, at, a - at);
        t->v[at + b - 1] = add[b - 1];
        a = at;
    }
    t->n = w + n_add;
}

static firc_err_t room_for(firc_pin_table_t *t, size_t need)
{
    size_t cap = t->cap > t->n ? t->cap : t->n;
    if (need <= cap) { return FIRC_OK; }
    while (cap < need) { cap = cap != 0 ? cap * 2 : ROOM_MIN; }
    firc_pin_row_t *v = realloc(t->v, cap * sizeof(*v));
    if (v == NULL) { return FIRC_ERR_NOMEM; }
    t->v = v;
    t->cap = cap;
    return FIRC_OK;
}

typedef struct {
    const char *ns_stack[PATCH_STACK];
    take_t take_stack[PATCH_STACK];
    firc_pin_row_t now_stack[PATCH_STACK];
    firc_pin_row_t was_stack[PATCH_STACK];
    firc_pin_row_t add_stack[PATCH_STACK];
    size_t at_stack[PATCH_STACK];
    size_t gone_stack[PATCH_STACK];
    const char **ns;
    take_t *takes;
    firc_pin_row_t *now, *was, *add;
    size_t *at, *gone;
} patch_mem_t;

static firc_err_t patch_mem_get(patch_mem_t *m, size_t n_names)
{
    m->ns = scratch(m->ns_stack, n_names, sizeof(*m->ns));
    m->takes = m->take_stack;
    m->now = scratch(m->now_stack, n_names, sizeof(*m->now));
    m->was = scratch(m->was_stack, n_names, sizeof(*m->was));
    m->add = scratch(m->add_stack, n_names, sizeof(*m->add));
    m->at = scratch(m->at_stack, n_names, sizeof(*m->at));
    m->gone = scratch(m->gone_stack, n_names, sizeof(*m->gone));
    bool ok = m->ns != NULL && m->now != NULL && m->was != NULL && m->add != NULL &&
              m->at != NULL && m->gone != NULL;
    return ok ? FIRC_OK : FIRC_ERR_NOMEM;
}

static void patch_mem_put(patch_mem_t *m)
{
    scratch_free(m->ns, m->ns_stack);
    scratch_free(m->takes, m->take_stack);
    scratch_free(m->now, m->now_stack);
    scratch_free(m->was, m->was_stack);
    scratch_free(m->add, m->add_stack);
    scratch_free(m->at, m->at_stack);
    scratch_free(m->gone, m->gone_stack);
}

static bool take_room(patch_mem_t *m, walk_t *w)
{
    if (w->n < w->cap) { return true; }
    size_t cap = w->cap * 2;
    take_t *v = m->takes != m->take_stack ? realloc(m->takes, cap * sizeof(*v)) : malloc(cap * sizeof(*v));
    if (v == NULL) { return false; }
    if (m->takes == m->take_stack) { memcpy(v, m->take_stack, sizeof(m->take_stack)); }
    m->takes = v;
    w->v = v;
    w->cap = cap;
    return true;
}

static int join_step(const firc_pin_table_t *was, size_t i, const firc_pin_table_t *now, size_t j)
{
    return i == was->n ? 1 : j == now->n ? -1 : strcmp(was->v[i].name, now->v[j].name);
}

static firc_err_t patch_stage(patch_mem_t *m, const firc_pin_table_t *was, const firc_pin_table_t *now,
                              size_t *n_gone, size_t *n_add)
{
    *n_gone = 0;
    *n_add = 0;
    for (size_t i = 0, j = 0; i < was->n || j < now->n;) {
        int c = join_step(was, i, now, j);
        if (c < 0) {
            m->gone[(*n_gone)++] = m->at[i++];
            continue;
        }
        if (c > 0) {
            firc_pin_row_t r = now->v[j++];
            r.name = strdup(r.name);
            if (r.name == NULL) {
                for (size_t k = 0; k < *n_add; k++) { free(m->add[k].name); }
                return FIRC_ERR_NOMEM;
            }
            m->add[(*n_add)++] = r;
            continue;
        }
        i++;
        j++;
    }
    return FIRC_OK;
}

static void patch_update(firc_pin_table_t *t, const patch_mem_t *m, const firc_pin_table_t *was,
                         const firc_pin_table_t *now)
{
    for (size_t i = 0, j = 0; i < was->n && j < now->n;) {
        int c = join_step(was, i, now, j);
        if (c == 0 && !row_same(&was->v[i], &now->v[j])) {
            firc_pin_row_t *r = &t->v[m->at[i]];
            memcpy(r->tcp, now->v[j].tcp, sizeof r->tcp);
            memcpy(r->quic, now->v[j].quic, sizeof r->quic);
        }
        i += c <= 0 ? 1 : 0;
        j += c >= 0 ? 1 : 0;
    }
}

static void cmds_undo(firc_ktcp_cmds_t *c, size_t len, size_t n_cmds)
{
    c->len = len;
    c->n_cmds = n_cmds;
    if (c->text != NULL) { c->text[len] = '\0'; }
}

static firc_err_t patch_rows(firc_pin_table_t *t, patch_mem_t *m, const firc_pin_table_t *was,
                             const firc_pin_table_t *now, firc_ktcp_cmds_t *out)
{
    size_t len = out->len, n_cmds = out->n_cmds;
    firc_err_t err = firc_pins_diff(was, now, out);
    if (err != FIRC_OK || out->n_cmds == n_cmds) { return err; }
    size_t n_gone = 0, n_add = 0;
    err = patch_stage(m, was, now, &n_gone, &n_add);
    if (err == FIRC_OK && n_add > 0) {
        err = room_for(t, t->n - n_gone + n_add);
        if (err != FIRC_OK) {
            for (size_t k = 0; k < n_add; k++) { free(m->add[k].name); }
        }
    }
    if (err != FIRC_OK) {
        cmds_undo(out, len, n_cmds);
        return err;
    }
    patch_update(t, m, was, now);
    if (n_gone > 0 || n_add > 0) { splice(t, m->gone, n_gone, m->add, n_add); }
    return FIRC_OK;
}

firc_err_t firc_pins_patch(const firc_fakeip_t *pool, const firc_pin_group_t *groups, size_t n_groups, uint8_t dev,
                           const char *const *names, size_t n_names, firc_pin_table_t *t,
                           firc_pin_conflict_fn conflict, void *ud, firc_ktcp_cmds_t *out)
{
    if (dev >= FIRC_KTCP_DEVICES || n_names == 0) { return FIRC_OK; }
    patch_mem_t m;
    firc_err_t err = patch_mem_get(&m, n_names);
    size_t k = err == FIRC_OK ? sorted_names(names, n_names, m.ns) : 0;
    walk_t w = {.groups = groups, .n_groups = n_groups, .v = m.takes, .cap = PATCH_STACK};
    for (size_t j = 0; err == FIRC_OK && j < k; j++) {
        for (size_t g = 0; g < n_groups; g++) {
            if (groups[g].dev != dev || !firc_fakeip_holds(pool, m.ns[j], groups[g].id)) { continue; }
            if (!take_room(&m, &w)) {
                err = FIRC_ERR_NOMEM;
                break;
            }
            take_t *x = &w.v[w.n++];
            *x = (take_t){.name = m.ns[j], .group = (uint16_t)g, .dev = dev};
            (void)firc_group_snapshot_pin(groups[g].gs, m.ns[j], &x->tcp, &x->quic);
        }
    }
    firc_pin_table_t next[FIRC_KTCP_DEVICES] = {{0}};
    next[dev] = (firc_pin_table_t){m.now, 0, k};
    if (err == FIRC_OK) { err = merge_into(&w, next, false, conflict, ud); }
    firc_pin_table_t was = {m.was, 0, k};
    for (size_t j = 0; err == FIRC_OK && j < k; j++) {
        const firc_pin_row_t *r = firc_pin_table_find(t, m.ns[j]);
        if (r == NULL) { continue; }
        m.at[was.n] = (size_t)(r - t->v);
        m.was[was.n++] = *r;
    }
    if (err == FIRC_OK) { err = patch_rows(t, &m, &was, &next[dev], out); }
    patch_mem_put(&m);
    return err;
}

const firc_pin_row_t *firc_pin_table_find(const firc_pin_table_t *t, const char *name)
{
    size_t at = lower_bound(t, name);
    return at < t->n && strcmp(t->v[at].name, name) == 0 ? &t->v[at] : NULL;
}

void firc_pin_table_free(firc_pin_table_t *t)
{
    for (size_t i = 0; i < t->n; i++) {
        free(t->v[i].name);
    }
    free(t->v);
    t->v = NULL;
    t->n = 0;
    t->cap = 0;
}
