#define _GNU_SOURCE
#include "dsypin.h"
#include <pthread.h>
#include <stdlib.h>
#include <string.h>
#include <sys/types.h>

#include "dsystrat.h"
#include "../control.h"
#include "../ctlframe.h"

#define LOG_W "tunvless[warn]: "
#define LOG_D "tunvless[debug]: "
#define NAME_MAX_LEN 253
#define ID_MAX 47
#define BUCKETS_MIN 16

struct ent {
    struct ent *next;
    uint32_t h;
    uint8_t tcp, quic;
    char name[];
};

struct tab {
    struct ent **b;
    size_t nb, n;
};

struct pend {
    char name[NAME_MAX_LEN + 1];
    char id[2][ID_MAX + 1];
    uint8_t del, has[2], slot[2];
};

struct seen {
    uint8_t proto;
    char id[ID_MAX + 1];
};

static pthread_mutex_t g_mu = PTHREAD_MUTEX_INITIALIZER;
static struct tab g_t;
static size_t g_count;
static struct seen *g_seen;
static size_t g_seen_n;

static uint32_t hash(const char *s, size_t n) {
    uint32_t h = 2166136261u;
    for (size_t i = 0; i < n; i++) h = (h ^ (uint8_t)s[i]) * 16777619u;
    return h;
}

static int tab_grow(struct tab *t) {
    size_t nb = t->nb ? t->nb * 2 : BUCKETS_MIN;
    struct ent **b = calloc(nb, sizeof *b);
    if (!b) return -1;
    for (size_t i = 0; i < t->nb; i++) {
        struct ent *e = t->b[i];
        while (e) {
            struct ent *next = e->next;
            e->next = b[e->h & (nb - 1)];
            b[e->h & (nb - 1)] = e;
            e = next;
        }
    }
    free(t->b);
    t->b = b;
    t->nb = nb;
    return 0;
}

static struct ent **tab_find(struct tab *t, uint32_t h, const char *name) {
    if (!t->nb) return NULL;
    for (struct ent **p = &t->b[h & (t->nb - 1)]; *p; p = &(*p)->next)
        if ((*p)->h == h && !strcmp((*p)->name, name)) return p;
    return NULL;
}

static void tab_del(struct tab *t, const char *name) {
    uint32_t h = hash(name, strlen(name));
    struct ent **p = tab_find(t, h, name);
    if (!p) return;
    struct ent *e = *p;
    *p = e->next;
    free(e);
    t->n--;
}

static int tab_put(struct tab *t, const struct pend *p) {
    size_t len = strlen(p->name);
    uint32_t h = hash(p->name, len);
    struct ent **f = tab_find(t, h, p->name);
    if (f) {
        (*f)->tcp = p->slot[0];
        (*f)->quic = p->slot[1];
        return 0;
    }
    if (t->n + 1 > t->nb && tab_grow(t) != 0) return -1;
    struct ent *e = malloc(sizeof *e + len + 1);
    if (!e) return -1;
    e->h = h;
    e->tcp = p->slot[0];
    e->quic = p->slot[1];
    memcpy(e->name, p->name, len + 1);
    e->next = t->b[h & (t->nb - 1)];
    t->b[h & (t->nb - 1)] = e;
    t->n++;
    return 0;
}

static void tab_free(struct tab *t) {
    for (size_t i = 0; i < t->nb; i++) {
        struct ent *e = t->b[i];
        while (e) {
            struct ent *next = e->next;
            free(e);
            e = next;
        }
    }
    free(t->b);
    *t = (struct tab){0};
}

static int name_ok(const char *s, size_t n) {
    if (n == 0 || n > NAME_MAX_LEN) return 0;
    for (size_t i = 0; i < n; i++) {
        char c = s[i];
        if (!((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '.' || c == '_' || c == '-')) return 0;
    }
    return 1;
}

static int parse_pin(const char *l, struct pend *p) {
    memset(p, 0, sizeof *p);
    const char *sp = strchr(l, ' ');
    if (!sp || !name_ok(l, (size_t)(sp - l))) return -1;
    memcpy(p->name, l, (size_t)(sp - l));
    if (!strcmp(sp + 1, "-")) {
        p->del = 1;
        return 0;
    }
    static const char *const key[2] = { "tcp=", "quic=" };
    int last = -1;
    const char *t = sp + 1;
    while (*t) {
        const char *end = strchr(t, ' ');
        size_t tl = end ? (size_t)(end - t) : strlen(t);
        int k = !strncmp(t, key[0], 4) ? 0 : !strncmp(t, key[1], 5) ? 1 : -1;
        if (k < 0 || k <= last) return -1;
        size_t kl = k ? 5 : 4;
        if (tl <= kl || tl - kl > ID_MAX) return -1;
        memcpy(p->id[k], t + kl, tl - kl);
        p->has[k] = 1;
        last = k;
        t += tl;
        if (*t == ' ') {
            t++;
            if (!*t) return -1;
        }
    }
    return last < 0 ? -1 : 0;
}

static int seen_before(int proto, const char *id) {
    for (size_t i = 0; i < g_seen_n; i++)
        if (g_seen[i].proto == proto && !strcmp(g_seen[i].id, id)) return 1;
    struct seen *s = realloc(g_seen, (g_seen_n + 1) * sizeof *s);
    if (!s) return 1;
    g_seen = s;
    g_seen[g_seen_n].proto = (uint8_t)proto;
    memcpy(g_seen[g_seen_n].id, id, strlen(id) + 1);
    g_seen_n++;
    return 0;
}

static void resolve(struct pend *p) {
    for (int k = 0; k < 2; k++) {
        p->slot[k] = DSYPIN_AUTO;
        if (!p->has[k]) continue;
        if (!strcmp(p->id[k], "!")) {
            p->slot[k] = DSYPIN_CLASH;
            continue;
        }
        int s = dsystrat_find(k ? DSY_QUIC : DSY_TCP, p->id[k]);
        if (s >= 0 && s < DSYPIN_CLASH) {
            p->slot[k] = (uint8_t)s;
            continue;
        }
        p->slot[k] = DSYPIN_LOST;
        if (!seen_before(k, p->id[k])) ctl_emit_pinlost(p->id[k], k ? "quic" : "tcp");
    }
}

struct gctx {
    struct pend *buf;
    size_t n;
};

static int take_line(const char *l, void *ud) {
    struct gctx *c = ud;
    struct pend one;
    if (parse_pin(l, &one) != 0) return -1;
    struct pend *grown = realloc(c->buf, (c->n + 1) * sizeof *c->buf);
    if (!grown) return -1;
    c->buf = grown;
    c->buf[c->n++] = one;
    return 0;
}

int dsypin_read_cmd(FILE *in, char **line, size_t *cap, int all) {
    const char *what = all ? "pinall" : "pins";
    struct gctx c = {0};
    size_t bad;
    if (ctlframe_read(in, line, cap, what, take_line, &c, &bad) != 0) {
        free(c.buf);
        return -1;
    }
    struct pend *buf = c.buf;
    size_t n = c.n;
    for (size_t i = 0; i < n; i++) resolve(&buf[i]);
    struct tab fresh = {0};
    struct tab old = {0};
    size_t took = 0, rows = 0;
    if (all) {
        for (size_t i = 0; i < n; i++) {
            if (buf[i].del) {
                tab_del(&fresh, buf[i].name);
                took++;
                continue;
            }
            if (tab_put(&fresh, &buf[i]) != 0) bad++;
            else took++;
        }
        pthread_mutex_lock(&g_mu);
        old = g_t;
        g_t = fresh;
        __atomic_store_n(&g_count, g_t.n, __ATOMIC_RELEASE);
        rows = g_t.n;
        pthread_mutex_unlock(&g_mu);
        tab_free(&old);
    } else {
        pthread_mutex_lock(&g_mu);
        for (size_t i = 0; i < n; i++) {
            if (buf[i].del) tab_del(&g_t, buf[i].name);
            else if (tab_put(&g_t, &buf[i]) != 0) {
                bad++;
                continue;
            }
            took++;
        }
        __atomic_store_n(&g_count, g_t.n, __ATOMIC_RELEASE);
        rows = g_t.n;
        pthread_mutex_unlock(&g_mu);
    }
    free(buf);
    if (bad) fprintf(stderr, LOG_W "%s: %zu malformed lines left out\n", what, bad);
    fprintf(stderr, LOG_D "%s applied, rows: %zu\n", what, rows);
    return (int)took;
}

int dsypin_lookup(const char *lname, uint8_t *tcp, uint8_t *quic) {
    char k[NAME_MAX_LEN + 1];
    size_t n = strlen(lname);
    if (n == 0 || n > NAME_MAX_LEN) return 0;
    for (size_t i = 0; i < n; i++) k[i] = (lname[i] >= 'A' && lname[i] <= 'Z') ? (char)(lname[i] + 32) : lname[i];
    k[n] = 0;
    int found = 0;
    pthread_mutex_lock(&g_mu);
    struct ent **p = tab_find(&g_t, hash(k, n), k);
    if (p) {
        *tcp = (*p)->tcp;
        *quic = (*p)->quic;
        found = 1;
    }
    pthread_mutex_unlock(&g_mu);
    return found;
}

size_t dsypin_count(void) { return __atomic_load_n(&g_count, __ATOMIC_ACQUIRE); }
