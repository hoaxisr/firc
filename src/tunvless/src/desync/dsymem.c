#include "dsymem.h"

#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <libgen.h>
#include <unistd.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdarg.h>
#include <stddef.h>
#include <sys/syscall.h>
#include <sys/stat.h>

#include "firc/regdomain.h"
#include "dsyqgold.h"

#define SNI_MAX 253
#define KEY_MAX 288
#define HOSTS_MAX 8
#define HOSTKEY_MAX 96
#define REASON_MAX 24
#define LEVELS 3

struct slot {
    uint32_t s, n;
    double ewma;
    char reason[REASON_MAX];
};

struct entry {
    char key[KEY_MAX];
    uint32_t hash;
    int next;
    uint64_t updated;
    uint64_t switched;
    uint8_t pending;
    uint8_t last_loser;
    uint8_t loser_run;
    uint8_t fb_silent;
    int nhosts;
    char hosts[HOSTS_MAX][HOSTKEY_MAX];
    struct slot slot[DSY_MEM_MAX];
};

#define DSYMEM_ACT_MAX 64

struct dsy_mem {
    pthread_mutex_t mu;
    pthread_mutex_t save_mu;
    size_t max;
    size_t count;
    char token[DSYMEM_TOKEN_MAX + 1];
    int dirty;
    unsigned dirty_gen;
    int saved;
    uint64_t last_save;
    size_t nbuckets;
    int *buckets;
    struct entry **ent;
    int max_conc;
    int total_active;
    struct { char sni[264]; int n; } act[DSYMEM_ACT_MAX];
};

static uint32_t fnv(const char *s) {
    uint32_t h = 2166136261u;
    for (; *s; s++) {
        h ^= (uint8_t)*s;
        h *= 16777619u;
    }
    return h;
}

struct dsy_mem *dsymem_new(size_t max_entries) {
    struct dsy_mem *m = calloc(1, sizeof *m);
    if (!m) return NULL;
    m->max = max_entries ? max_entries : 1024;
    m->max_conc = DSYMEM_MAX_CONCURRENT;
    m->nbuckets = 16;
    while (m->nbuckets < m->max * 2) m->nbuckets <<= 1;
    m->buckets = malloc(m->nbuckets * sizeof *m->buckets);
    m->ent = calloc(m->max, sizeof *m->ent);
    if (!m->buckets || !m->ent) {
        free(m->buckets);
        free(m->ent);
        free(m);
        return NULL;
    }
    for (size_t i = 0; i < m->nbuckets; i++) m->buckets[i] = -1;
    pthread_mutex_init(&m->mu, NULL);
    pthread_mutex_init(&m->save_mu, NULL);
    return m;
}

void dsymem_free(struct dsy_mem *m) {
    if (!m) return;
    for (size_t i = 0; i < m->max; i++) free(m->ent[i]);
    free(m->ent);
    free(m->buckets);
    pthread_mutex_destroy(&m->mu);
    pthread_mutex_destroy(&m->save_mu);
    free(m);
}

static void fb_silent_reset_locked(struct dsy_mem *m);

bool dsymem_epoch_token(struct dsy_mem *m, const char *token) {
    if (!m || !token) return false;
    size_t n = strlen(token);
    if (n == 0 || n > DSYMEM_TOKEN_MAX) return false;
    bool bump = false;
    pthread_mutex_lock(&m->mu);
    if (strcmp(m->token, token) != 0) {
        memcpy(m->token, token, n + 1);
        fb_silent_reset_locked(m);
        m->dirty = 1;
        m->dirty_gen++;
        bump = true;
    }
    pthread_mutex_unlock(&m->mu);
    return bump;
}

void dsymem_token(struct dsy_mem *m, char out[DSYMEM_TOKEN_MAX + 1]) {
    out[0] = 0;
    if (!m) return;
    pthread_mutex_lock(&m->mu);
    memcpy(out, m->token, DSYMEM_TOKEN_MAX + 1);
    pthread_mutex_unlock(&m->mu);
}

void dsymem_clear(struct dsy_mem *m) {
    if (!m) return;
    pthread_mutex_lock(&m->mu);
    for (size_t i = 0; i < m->count; i++) {
        free(m->ent[i]);
        m->ent[i] = NULL;
    }
    m->count = 0;
    for (size_t i = 0; i < m->nbuckets; i++) m->buckets[i] = -1;
    m->dirty = 1;
    m->dirty_gen++;
    pthread_mutex_unlock(&m->mu);
}

size_t dsymem_count(struct dsy_mem *m) {
    if (!m) return 0;
    pthread_mutex_lock(&m->mu);
    size_t n = m->count;
    pthread_mutex_unlock(&m->mu);
    return n;
}

static int normalize(const char *sni, char *out) {
    if (!sni || !*sni) return -1;
    size_t n = strlen(sni);
    if (n > SNI_MAX) return -1;
    for (size_t i = 0; i < n; i++) out[i] = (char)tolower((unsigned char)sni[i]);
    out[n] = 0;
    return 0;
}

struct keys {
    char k[LEVELS][KEY_MAX];
    int n;
    char hostkey[HOSTKEY_MAX];
};

static const char *proto_prefix(enum dsy_proto p) {
    return p == DSY_QUIC ? "quic|" : "";
}

static void build_keys(struct dsy_mem *m, enum dsy_proto p, const char *host, struct keys *ks) {
    char par[SNI_MAX + 1];
    const char *pre = proto_prefix(p);
    ks->n = 0;
    snprintf(ks->k[ks->n++], KEY_MAX, "%shost:%s|route:%s", pre, host, m->token);
    if (firc_regdomain(host, par, sizeof par) && strcmp(par, host) != 0)
        snprintf(ks->k[ks->n++], KEY_MAX, "%sparent:%s|route:%s", pre, par, m->token);
    snprintf(ks->k[ks->n++], KEY_MAX, "%sglobal|route:%s", pre, m->token);
    snprintf(ks->hostkey, sizeof ks->hostkey, "host:%s", host);
}

static struct entry *find(struct dsy_mem *m, const char *key, uint32_t h) {
    for (int i = m->buckets[h & (m->nbuckets - 1)]; i >= 0; i = m->ent[i]->next)
        if (m->ent[i]->hash == h && strcmp(m->ent[i]->key, key) == 0) return m->ent[i];
    return NULL;
}

static void unlink_entry(struct dsy_mem *m, int idx) {
    int *p = &m->buckets[m->ent[idx]->hash & (m->nbuckets - 1)];
    while (*p != idx) p = &m->ent[*p]->next;
    *p = m->ent[idx]->next;
}

static int held(struct entry *const *keep, int nkeep, const struct entry *e) {
    for (int i = 0; i < nkeep; i++)
        if (keep[i] == e) return 1;
    return 0;
}

static size_t current_route(const struct dsy_mem *m, const struct entry *e);

static int shared_global(const struct dsy_mem *m, const struct entry *e) {
    const char *k = strncmp(e->key, "quic|", 5) == 0 ? e->key + 5 : e->key;
    return strncmp(k, "global|", 7) == 0 && current_route(m, e) == strlen(k + 6);
}

static struct entry *get_or_add(struct dsy_mem *m, const char *key, uint64_t now_s, struct entry *const *keep,
                                int nkeep) {
    uint32_t h = fnv(key);
    struct entry *e = find(m, key, h);
    if (e) return e;
    int idx = -1;
    if (m->count < m->max) {
        idx = (int)m->count;
    } else {
        for (size_t i = 0; i < m->max; i++)
            if (!held(keep, nkeep, m->ent[i]) && !shared_global(m, m->ent[i]) &&
                (idx < 0 || m->ent[i]->updated < m->ent[idx]->updated))
                idx = (int)i;
        if (idx < 0) return NULL;
    }
    e = calloc(1, sizeof *e);
    if (!e) return NULL;
    if (m->count < m->max) {
        m->count++;
    } else {
        unlink_entry(m, idx);
        free(m->ent[idx]);
    }
    snprintf(e->key, sizeof e->key, "%s", key);
    e->hash = h;
    e->updated = now_s;
    e->next = m->buckets[h & (m->nbuckets - 1)];
    m->buckets[h & (m->nbuckets - 1)] = idx;
    m->ent[idx] = e;
    return e;
}

static void add_host(struct entry *e, const char *hostkey) {
    for (int i = 0; i < e->nhosts; i++)
        if (strcmp(e->hosts[i], hostkey) == 0) return;
    if (e->nhosts < HOSTS_MAX) snprintf(e->hosts[e->nhosts++], HOSTKEY_MAX, "%s", hostkey);
}

static int top_of(const struct entry *e) {
    int best = -1;
    double bs = 0;
    for (int k = 0; k < DSY_MEM_MAX; k++) {
        const struct slot *sl = &e->slot[k];
        if (sl->s == 0) continue;
        double sc = ((double)sl->s + 1.0) / ((double)sl->n + 2.0) - sl->ewma / 1e7;
        if (best < 0 || sc > bs) {
            best = k;
            bs = sc;
        }
    }
    return best;
}

static int host_ok(const char *h) {
    size_t n = 0;
    for (; h[n]; n++) {
        char c = h[n];
        if (!((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '.' || c == '-')) return 0;
    }
    return n > 0 && n <= DSYMEM_HOST_MAX;
}

static int expired(const struct entry *e, uint64_t now_s);

static int has_win(const struct entry *e, uint64_t now_s) {
    return e && !expired(e, now_s) && top_of(e) >= 0;
}

static void afresh(struct entry *e) {
    memset(e->slot, 0, sizeof e->slot);
    memset(e->hosts, 0, sizeof e->hosts);
    e->nhosts = 0;
    e->switched = 0;
    e->last_loser = 0;
    e->loser_run = 0;
}

static void live_verdict(struct entry *e, uint8_t id, int success, int was_ok) {
    if (!success && was_ok) {
        e->loser_run = e->last_loser != id + 1 ? 1 : e->loser_run < UINT8_MAX ? (uint8_t)(e->loser_run + 1) : UINT8_MAX;
        e->last_loser = (uint8_t)(id + 1);
    } else if (success && e->last_loser == id + 1) {
        e->loser_run = 0;
    }
}

static void record(struct dsy_mem *m, enum dsy_proto p, const char *sni, uint8_t id, int success,
                   uint32_t latency_ms, const char *reason, uint64_t now_s, int levels, int live) {
    char host[SNI_MAX + 1];
    if (!m || id >= DSY_MEM_MAX || normalize(sni, host) < 0) return;
    struct keys ks;
    int named = host_ok(host);
    pthread_mutex_lock(&m->mu);
    build_keys(m, p, host, &ks);
    if (!success && levels > 1 && !has_win(find(m, ks.k[0], fnv(ks.k[0])), now_s)) levels = 1;
    if (levels < ks.n) ks.n = levels;
    struct entry *he = live ? get_or_add(m, ks.k[0], now_s, NULL, 0) : NULL;
    if (he) live_verdict(he, id, success, strcmp(he->slot[id].reason, "ok") == 0);
    struct entry *touched[LEVELS];
    int nt = 0;
    for (int i = 0; i < ks.n; i++) {
        struct entry *e = get_or_add(m, ks.k[i], now_s, touched, nt);
        if (!e) continue;
        touched[nt++] = e;
        if (expired(e, now_s)) afresh(e);
        int before = top_of(e);
        struct slot *sl = &e->slot[id];
        sl->n++;
        if (success) {
            sl->s++;
            sl->ewma = sl->ewma == 0 ? (double)latency_ms : 0.8 * sl->ewma + 0.2 * (double)latency_ms;
        }
        if (reason) snprintf(sl->reason, sizeof sl->reason, "%s", reason);
        if (now_s > e->updated) e->updated = now_s;
        add_host(e, ks.hostkey);
        if (top_of(e) != before) e->switched = now_s;
        if (i == 0 && named) e->pending = 1;
        if (i == 0 && success) e->fb_silent = 0;
    }
    m->dirty = 1;
    m->dirty_gen++;
    pthread_mutex_unlock(&m->mu);
}

void dsymem_record(struct dsy_mem *m, enum dsy_proto p, const char *sni, uint8_t id, int success,
                   uint32_t latency_ms, const char *reason, uint64_t now_s) {
    record(m, p, sni, id, success, latency_ms, reason, now_s, LEVELS, 1);
}

void dsymem_record_host(struct dsy_mem *m, enum dsy_proto p, const char *sni, uint8_t id, int success,
                        uint32_t latency_ms, const char *reason, uint64_t now_s) {
    record(m, p, sni, id, success, latency_ms, reason, now_s, 1, 1);
}

void dsymem_record_learn(struct dsy_mem *m, enum dsy_proto p, const char *sni, uint8_t id, int success,
                         uint32_t latency_ms, const char *reason, uint64_t now_s, int host_only) {
    record(m, p, sni, id, success, latency_ms, reason, now_s, host_only ? 1 : LEVELS, 0);
}

static int expired(const struct entry *e, uint64_t now_s) {
    return e->updated <= now_s && now_s - e->updated > DSYMEM_TTL_S;
}

static double weight(struct dsy_mem *m, const struct keys *ks, int id, uint64_t now_s) {
    for (int i = 0; i < ks->n; i++) {
        struct entry *e = find(m, ks->k[i], fnv(ks->k[i]));
        if (!e || e->slot[id].n == 0 || expired(e, now_s)) continue;
        const struct slot *sl = &e->slot[id];
        int is_parent = i > 0 && i < ks->n - 1;
        if (is_parent && !(e->nhosts >= 3 && sl->s >= 8)) continue;
        return ((double)sl->s + 1.0) / ((double)sl->n + 2.0) - i * 0.03 - sl->ewma / 1e7;
    }
    return 0.5;
}

int dsymem_peek(struct dsy_mem *m, enum dsy_proto p, const char *sni, uint8_t id, double *score, uint64_t now_s) {
    char host[SNI_MAX + 1];
    if (!m || !score || id >= DSY_MEM_MAX || normalize(sni, host) < 0) return -1;
    struct keys ks;
    pthread_mutex_lock(&m->mu);
    build_keys(m, p, host, &ks);
    *score = weight(m, &ks, id, now_s);
    pthread_mutex_unlock(&m->mu);
    return 0;
}

static const struct entry *host_entry(struct dsy_mem *m, const struct keys *ks, uint64_t now_s) {
    const struct entry *e = find(m, ks->k[0], fnv(ks->k[0]));
    return e && !expired(e, now_s) ? e : NULL;
}

static int rank_locked(struct dsy_mem *m, const struct keys *ks, uint8_t *all, uint64_t now_s) {
    double w[DSY_MEM_MAX];
    int lost[DSY_MEM_MAX] = {0};
    const struct entry *he = ks ? host_entry(m, ks, now_s) : NULL;
    for (int id = 0; id < DSY_MEM_MAX; id++) {
        w[id] = ks ? weight(m, ks, id, now_s) : 0.5;
        lost[id] = he && he->slot[id].n > 0 && he->slot[id].s == 0;
    }
    int n = 0;
    for (int id = 0; id < DSY_MEM_MAX; id++) {
        int j = n++;
        while (j > 0 && (lost[all[j - 1]] > lost[id] || (lost[all[j - 1]] == lost[id] && w[all[j - 1]] < w[id]))) {
            all[j] = all[j - 1];
            j--;
        }
        all[j] = (uint8_t)id;
    }
    return n;
}

int dsymem_rank(struct dsy_mem *m, enum dsy_proto p, const char *sni, uint8_t *order, int cap, uint64_t now_s) {
    char host[SNI_MAX + 1];
    if (!m || !order || cap <= 0) return 0;
    struct keys ks;
    int have = normalize(sni, host) == 0;
    uint8_t all[DSY_MEM_MAX];
    pthread_mutex_lock(&m->mu);
    if (have) build_keys(m, p, host, &ks);
    int n = rank_locked(m, have ? &ks : NULL, all, now_s);
    pthread_mutex_unlock(&m->mu);
    if (n > cap) n = cap;
    memcpy(order, all, (size_t)n);
    return n;
}

static double host_score(const struct slot *sl) {
    return ((double)sl->s + 1.0) / ((double)sl->n + 2.0) - sl->ewma / 1e7;
}

int dsymem_learned(struct dsy_mem *m, enum dsy_proto p, const char *sni, uint64_t now_s, uint8_t *id) {
    char host[SNI_MAX + 1];
    if (!m || !id || normalize(sni, host) < 0) return 0;
    int top = p == DSY_QUIC ? DSY_QCAT_MAX : DSY_MEM_MAX - 1;
    struct keys ks;
    int best = -1;
    double bs = 0;
    pthread_mutex_lock(&m->mu);
    build_keys(m, p, host, &ks);
    const struct entry *e = host_entry(m, &ks, now_s);
    for (int k = 0; e && k <= top; k++) {
        const struct slot *sl = &e->slot[k];
        if (sl->s == 0 || strcmp(sl->reason, "ok") != 0) continue;
        double sc = host_score(sl);
        if (best < 0 || sc > bs) {
            best = k;
            bs = sc;
        }
    }
    pthread_mutex_unlock(&m->mu);
    if (best < 0) return 0;
    *id = (uint8_t)best;
    return 1;
}

int dsymem_sweep(struct dsy_mem *m, enum dsy_proto p, const char *sni, int ncat, uint8_t *order, int cap,
                 uint64_t now_s) {
    char host[SNI_MAX + 1];
    if (!m || !order || cap <= 0 || ncat < 0 || normalize(sni, host) < 0) return 0;
    if (ncat >= DSY_MEM_MAX) ncat = DSY_MEM_MAX - 1;
    struct keys ks;
    uint8_t ranked[DSY_MEM_MAX], all[DSY_MEM_MAX];
    struct slot sl[DSY_MEM_MAX];
    int lead = -1, demoted = -1;
    pthread_mutex_lock(&m->mu);
    build_keys(m, p, host, &ks);
    rank_locked(m, &ks, ranked, now_s);
    const struct entry *e = host_entry(m, &ks, now_s);
    if (e) {
        memcpy(sl, e->slot, sizeof sl);
        if (e->last_loser) {
            if (e->loser_run >= 2)
                demoted = e->last_loser - 1;
            else
                lead = e->last_loser - 1;
        }
    } else {
        memset(sl, 0, sizeof sl);
    }
    pthread_mutex_unlock(&m->mu);
    uint8_t placed[DSY_MEM_MAX] = {0};
    int n = 0;
    if (lead >= 0 && lead < DSY_MEM_MAX && sl[lead].s > 0) {
        all[n++] = (uint8_t)lead;
        placed[lead] = 1;
    }
    int t1 = n;
    for (int id = 0; id < DSY_MEM_MAX; id++) {
        if (placed[id] || sl[id].s == 0 || id == demoted) continue;
        double sc = host_score(&sl[id]);
        int j = n++;
        while (j > t1 && host_score(&sl[all[j - 1]]) < sc) {
            all[j] = all[j - 1];
            j--;
        }
        all[j] = (uint8_t)id;
        placed[id] = 1;
    }
    if (!placed[0] && demoted != 0 && !(sl[0].n > 0 && sl[0].s == 0)) {
        all[n++] = 0;
        placed[0] = 1;
    }
    for (int i = 0; i < DSY_MEM_MAX; i++) {
        int id = ranked[i];
        if (placed[id] || sl[id].n != 0) continue;
        all[n++] = (uint8_t)id;
        placed[id] = 1;
    }
    for (int i = 0; i < DSY_MEM_MAX; i++)
        if (!placed[ranked[i]]) all[n++] = ranked[i];
    int k = 0;
    for (int i = 0; i < n && k < cap; i++)
        if (all[i] <= ncat) order[k++] = all[i];
    return k;
}

#define FILE_MAGIC "DSYM"
#define FILE_VERSION 3
#define FILE_MAX (32u << 20)
#define SAVE_INTERVAL_S 600

static uint32_t crc32(const uint8_t *p, size_t n) {
    uint32_t c = 0xFFFFFFFFu;
    for (size_t i = 0; i < n; i++) {
        c ^= p[i];
        for (int k = 0; k < 8; k++) c = (c >> 1) ^ (0xEDB88320u & (0u - (c & 1u)));
    }
    return ~c;
}

struct wbuf {
    uint8_t *p;
    size_t n, cap;
    int err;
};

static void wput(struct wbuf *w, const void *d, size_t n) {
    if (w->err) return;
    if (w->n + n > w->cap) {
        size_t c = w->cap ? w->cap : 4096;
        while (c < w->n + n) c *= 2;
        uint8_t *q = realloc(w->p, c);
        if (!q) {
            w->err = 1;
            return;
        }
        w->p = q;
        w->cap = c;
    }
    memcpy(w->p + w->n, d, n);
    w->n += n;
}

static void wu8(struct wbuf *w, uint32_t v) {
    uint8_t b = (uint8_t)v;
    wput(w, &b, 1);
}

static void wu16(struct wbuf *w, uint32_t v) {
    uint8_t b[2] = {(uint8_t)v, (uint8_t)(v >> 8)};
    wput(w, b, 2);
}

static void wu32(struct wbuf *w, uint32_t v) {
    uint8_t b[4] = {(uint8_t)v, (uint8_t)(v >> 8), (uint8_t)(v >> 16), (uint8_t)(v >> 24)};
    wput(w, b, 4);
}

static void wu64(struct wbuf *w, uint64_t v) {
    wu32(w, (uint32_t)v);
    wu32(w, (uint32_t)(v >> 32));
}

static size_t current_route(const struct dsy_mem *m, const struct entry *e) {
    char suf[32];
    int sl = snprintf(suf, sizeof suf, "|route:%s", m->token);
    size_t kl = strlen(e->key);
    return kl >= (size_t)sl && strcmp(e->key + kl - sl, suf) == 0 ? (size_t)sl : 0;
}

static int persistable(const struct entry *e) {
    for (int i = 0; i < DSY_MEM_MAX; i++)
        if (e->slot[i].n > 0) return 1;
    return 0;
}

static void encode(struct dsy_mem *m, struct wbuf *w) {
    uint32_t cnt = 0;
    for (size_t i = 0; i < m->count; i++)
        if (persistable(m->ent[i])) cnt++;
    wput(w, FILE_MAGIC, 4);
    wu16(w, FILE_VERSION);
    size_t tl = strlen(m->token);
    wu8(w, (uint32_t)tl);
    wput(w, m->token, tl);
    wu32(w, cnt);
    for (size_t i = 0; i < m->count; i++) {
        const struct entry *e = m->ent[i];
        if (!persistable(e)) continue;
        size_t kl = strlen(e->key);
        wu16(w, (uint32_t)kl);
        wput(w, e->key, kl);
        wu64(w, e->updated);
        wu64(w, e->switched);
        wu8(w, (uint32_t)e->nhosts);
        for (int h = 0; h < e->nhosts; h++) {
            size_t hl = strlen(e->hosts[h]);
            wu8(w, (uint32_t)hl);
            wput(w, e->hosts[h], hl);
        }
        int ns = 0;
        for (int k = 0; k < DSY_MEM_MAX; k++)
            if (e->slot[k].n > 0) ns++;
        wu8(w, (uint32_t)ns);
        for (int k = 0; k < DSY_MEM_MAX; k++) {
            const struct slot *sl = &e->slot[k];
            if (sl->n == 0) continue;
            double mf = sl->ewma * 1000.0 + 0.5;
            uint32_t ew = mf >= 4294967295.0 ? 0xFFFFFFFFu : (mf <= 0 ? 0 : (uint32_t)mf);
            size_t rl = strlen(sl->reason);
            wu8(w, (uint32_t)k);
            wu32(w, sl->s);
            wu32(w, sl->n);
            wu32(w, ew);
            wu8(w, (uint32_t)rl);
            wput(w, sl->reason, rl);
        }
    }
    wu32(w, crc32(w->p, w->n));
}

static int write_all(int fd, const uint8_t *p, size_t n) {
    while (n) {
        ssize_t r = write(fd, p, n);
        if (r < 0) {
            if (errno == EINTR) continue;
            return -1;
        }
        p += r;
        n -= (size_t)r;
    }
    return 0;
}

static int write_atomic(const char *path, const uint8_t *p, size_t n) {
    char tmp[4096];
    if (snprintf(tmp, sizeof tmp, "%s.tmp.%ld.%ld", path, (long)getpid(),
                 (long)syscall(SYS_gettid)) >= (int)sizeof tmp)
        return -1;
    int fd = open(tmp, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
    if (fd < 0) return -1;
    if (write_all(fd, p, n) < 0 || fsync(fd) < 0) {
        close(fd);
        unlink(tmp);
        return -1;
    }
    if (close(fd) < 0 || rename(tmp, path) < 0) {
        unlink(tmp);
        return -1;
    }
    char dir[4096];
    snprintf(dir, sizeof dir, "%s", path);
    int dfd = open(dirname(dir), O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    if (dfd >= 0) {
        fsync(dfd);
        close(dfd);
    }
    return 0;
}

static void drop_expired(struct dsy_mem *m, uint64_t now_s) {
    size_t kept = 0;
    for (size_t i = 0; i < m->count; i++) {
        if (expired(m->ent[i], now_s)) {
            free(m->ent[i]);
        } else {
            m->ent[kept++] = m->ent[i];
        }
    }
    for (size_t i = kept; i < m->count; i++) m->ent[i] = NULL;
    if (kept == m->count) return;
    m->count = kept;
    for (size_t i = 0; i < m->nbuckets; i++) m->buckets[i] = -1;
    for (size_t i = 0; i < kept; i++) {
        size_t b = m->ent[i]->hash & (m->nbuckets - 1);
        m->ent[i]->next = m->buckets[b];
        m->buckets[b] = (int)i;
    }
}

static int save_due_locked(const struct dsy_mem *m, uint64_t now_monotonic_s, int force) {
    return force || (m->dirty && (!m->saved || now_monotonic_s >= m->last_save + SAVE_INTERVAL_S));
}

int dsymem_save_due(struct dsy_mem *m, const char *path, uint64_t now_monotonic_s, uint64_t now_wall_s,
                    int force) {
    if (!m || !path || !*path) return -1;
    pthread_mutex_lock(&m->mu);
    int due = save_due_locked(m, now_monotonic_s, force);
    pthread_mutex_unlock(&m->mu);
    if (!due) return 0;
    struct wbuf w = {0};
    pthread_mutex_lock(&m->save_mu);
    pthread_mutex_lock(&m->mu);
    if (!save_due_locked(m, now_monotonic_s, force)) {
        pthread_mutex_unlock(&m->mu);
        pthread_mutex_unlock(&m->save_mu);
        return 0;
    }
    drop_expired(m, now_wall_s);
    unsigned gen_at = m->dirty_gen;
    encode(m, &w);
    pthread_mutex_unlock(&m->mu);
    int rc = w.err ? -1 : write_atomic(path, w.p, w.n);
    int err = w.err ? ENOMEM : errno;
    free(w.p);
    if (rc == 0) {
        pthread_mutex_lock(&m->mu);
        if (m->dirty_gen == gen_at) m->dirty = 0;
        m->saved = 1;
        m->last_save = now_monotonic_s;
        pthread_mutex_unlock(&m->mu);
    }
    pthread_mutex_unlock(&m->save_mu);
    errno = err;
    return rc < 0 ? -1 : 0;
}

struct rbuf {
    const uint8_t *p;
    const uint8_t *end;
    int bad;
};

static const uint8_t *rtake(struct rbuf *r, size_t n) {
    if (r->bad || (size_t)(r->end - r->p) < n) {
        r->bad = 1;
        return NULL;
    }
    const uint8_t *q = r->p;
    r->p += n;
    return q;
}

static uint32_t ru8(struct rbuf *r) {
    const uint8_t *q = rtake(r, 1);
    return q ? q[0] : 0;
}

static uint32_t ru16(struct rbuf *r) {
    const uint8_t *q = rtake(r, 2);
    return q ? (uint32_t)q[0] | (uint32_t)q[1] << 8 : 0;
}

static uint32_t ru32(struct rbuf *r) {
    const uint8_t *q = rtake(r, 4);
    return q ? (uint32_t)q[0] | (uint32_t)q[1] << 8 | (uint32_t)q[2] << 16 | (uint32_t)q[3] << 24 : 0;
}

static uint64_t ru64(struct rbuf *r) {
    uint64_t lo = ru32(r);
    uint64_t hi = ru32(r);
    return lo | hi << 32;
}

static int rstr(struct rbuf *r, size_t len, size_t cap, char *out) {
    const uint8_t *q = rtake(r, len);
    if (!q || len == 0 || len >= cap || memchr(q, 0, len)) return -1;
    memcpy(out, q, len);
    out[len] = 0;
    return 0;
}

static int decode(struct dsy_mem *t, const uint8_t *p, size_t n, uint64_t now_s, int *dropped) {
    if (n < 15 || memcmp(p, FILE_MAGIC, 4) != 0) return -1;
    struct rbuf c = {p + n - 4, p + n, 0};
    if (crc32(p, n - 4) != ru32(&c)) return -1;
    struct rbuf r = {p + 4, p + n - 4, 0};
    if (ru16(&r) != FILE_VERSION) return -1;
    uint32_t tl = ru8(&r);
    if (tl > DSYMEM_TOKEN_MAX) return -1;
    const uint8_t *tok = rtake(&r, tl);
    if (!tok || memchr(tok, 0, tl)) return -1;
    memcpy(t->token, tok, tl);
    t->token[tl] = 0;
    uint32_t cnt = ru32(&r);
    if (r.bad || cnt > t->max) return -1;
    for (uint32_t i = 0; i < cnt; i++) {
        char key[KEY_MAX];
        uint32_t kl = ru16(&r);
        if (rstr(&r, kl, sizeof key, key) < 0) return -1;
        uint64_t updated = ru64(&r);
        uint64_t switched = ru64(&r);
        uint32_t nh = ru8(&r);
        if (r.bad || nh > HOSTS_MAX) return -1;
        char hosts[HOSTS_MAX][HOSTKEY_MAX];
        for (uint32_t h = 0; h < nh; h++) {
            uint32_t hl = ru8(&r);
            if (rstr(&r, hl, HOSTKEY_MAX, hosts[h]) < 0) return -1;
        }
        uint32_t ns = ru8(&r);
        if (r.bad || ns > DSY_MEM_MAX) return -1;
        struct slot sl[DSY_MEM_MAX];
        uint8_t seen[DSY_MEM_MAX] = {0};
        memset(sl, 0, sizeof sl);
        for (uint32_t k = 0; k < ns; k++) {
            uint32_t id = ru8(&r);
            uint32_t s = ru32(&r);
            uint32_t nn = ru32(&r);
            uint32_t ew = ru32(&r);
            uint32_t rl = ru8(&r);
            if (r.bad || id >= DSY_MEM_MAX || seen[id] || s > nn || nn == 0 || rl >= REASON_MAX)
                return -1;
            const uint8_t *rs = rtake(&r, rl);
            if (!rs || memchr(rs, 0, rl)) return -1;
            seen[id] = 1;
            sl[id].s = s;
            sl[id].n = nn;
            sl[id].ewma = (double)ew / 1000.0;
            memcpy(sl[id].reason, rs, rl);
        }
        if (find(t, key, fnv(key))) return -1;
        if (updated <= now_s && now_s - updated > DSYMEM_TTL_S) {
            *dropped = 1;
            continue;
        }
        struct entry *e = get_or_add(t, key, updated, NULL, 0);
        if (!e) return -1;
        e->switched = switched;
        e->nhosts = (int)nh;
        for (uint32_t h = 0; h < nh; h++) memcpy(e->hosts[h], hosts[h], HOSTKEY_MAX);
        memcpy(e->slot, sl, sizeof sl);
    }
    return r.p == r.end ? 0 : -1;
}

static int slurp(const char *path, uint8_t **out, size_t *n) {
    FILE *f = fopen(path, "rb");
    if (!f) return -1;
    uint8_t *b = NULL;
    size_t len = 0, cap = 0;
    for (;;) {
        if (len == cap) {
            cap = cap ? cap * 2 : 8192;
            if (cap > FILE_MAX) {
                free(b);
                fclose(f);
                return -1;
            }
            uint8_t *q = realloc(b, cap);
            if (!q) {
                free(b);
                fclose(f);
                return -1;
            }
            b = q;
        }
        size_t r = fread(b + len, 1, cap - len, f);
        len += r;
        if (r == 0) break;
    }
    int bad = ferror(f);
    fclose(f);
    if (bad) {
        free(b);
        return -1;
    }
    *out = b;
    *n = len;
    return 0;
}

int dsymem_load(struct dsy_mem *m, const char *path, uint64_t now_s) {
    if (!m || !path || !*path) return -1;
    struct dsy_mem *t = dsymem_new(m->max);
    if (!t) return -1;
    uint8_t *buf = NULL;
    size_t n = 0;
    int changed = 1;
    if (slurp(path, &buf, &n) == 0) {
        int dropped = 0;
        if (decode(t, buf, n, now_s, &dropped) < 0) {
            struct dsy_mem *z = dsymem_new(m->max);
            if (!z) {
                free(buf);
                dsymem_free(t);
                return -1;
            }
            dsymem_free(t);
            t = z;
        } else {
            changed = dropped;
        }
        free(buf);
    }
    pthread_mutex_lock(&m->mu);
    size_t c = m->count, nb = m->nbuckets;
    int *bk = m->buckets;
    struct entry **en = m->ent;
    char tk[DSYMEM_TOKEN_MAX + 1];
    memcpy(tk, m->token, sizeof tk);
    memcpy(m->token, t->token, sizeof tk);
    memcpy(t->token, tk, sizeof tk);
    m->count = t->count;
    m->nbuckets = t->nbuckets;
    m->buckets = t->buckets;
    m->ent = t->ent;
    m->dirty = changed;
    m->dirty_gen++;
    t->count = c;
    t->nbuckets = nb;
    t->buckets = bk;
    t->ent = en;
    pthread_mutex_unlock(&m->mu);
    dsymem_free(t);
    return 0;
}

static void act_key(enum dsy_proto p, const char *sni, char *out, size_t cap) {
    snprintf(out, cap, "%s%s", proto_prefix(p), sni);
}

int dsymem_acquire(struct dsy_mem *m, enum dsy_proto p, const char *raw) {
    if (!m || !raw) return 0;
    char sni[sizeof m->act[0].sni];
    act_key(p, raw, sni, sizeof sni);
    int ok = 0;
    pthread_mutex_lock(&m->mu);
    int slot = -1, free_slot = -1;
    for (int i = 0; i < DSYMEM_ACT_MAX; i++) {
        if (m->act[i].n > 0) {
            if (strcmp(m->act[i].sni, sni) == 0) slot = i;
        } else if (free_slot < 0) {
            free_slot = i;
        }
    }
    int cur = slot >= 0 ? m->act[slot].n : 0;
    if (cur < m->max_conc && m->total_active < m->max_conc * 16) {
        if (slot < 0) slot = free_slot;
        if (slot >= 0) {
            if (cur == 0) snprintf(m->act[slot].sni, sizeof m->act[slot].sni, "%s", sni);
            m->act[slot].n++;
            m->total_active++;
            ok = 1;
        }
    }
    pthread_mutex_unlock(&m->mu);
    return ok;
}

static bool closed_entry(const struct entry *e, int ncat, uint64_t now_s) {
    if (ncat < 0 || ncat >= DSY_MEM_MAX || expired(e, now_s)) return false;
    for (int id = 0; id <= ncat; id++)
        if (e->slot[id].n == 0 || e->slot[id].s != 0) return false;
    return true;
}

bool dsymem_closed(struct dsy_mem *m, const char *sni, int ncat, uint64_t now_s) {
    char host[SNI_MAX + 1];
    if (!m || normalize(sni, host) < 0) return false;
    struct keys ks;
    pthread_mutex_lock(&m->mu);
    build_keys(m, DSY_QUIC, host, &ks);
    struct entry *e = find(m, ks.k[0], fnv(ks.k[0]));
    bool closed = e && (e->fb_silent || closed_entry(e, ncat, now_s));
    pthread_mutex_unlock(&m->mu);
    return closed;
}

void dsymem_fb_silent(struct dsy_mem *m, const char *sni, uint64_t now_s) {
    char host[SNI_MAX + 1];
    if (!m || normalize(sni, host) < 0) return;
    struct keys ks;
    pthread_mutex_lock(&m->mu);
    build_keys(m, DSY_QUIC, host, &ks);
    struct entry *e = find(m, ks.k[0], fnv(ks.k[0]));
    if (!e && m->count < m->max) e = get_or_add(m, ks.k[0], now_s, NULL, 0);
    if (e && !e->fb_silent) {
        e->fb_silent = 1;
        e->pending = 1;
    }
    pthread_mutex_unlock(&m->mu);
}

bool dsymem_fb_silent_on(struct dsy_mem *m, const char *sni) {
    char host[SNI_MAX + 1];
    if (!m || normalize(sni, host) < 0) return false;
    struct keys ks;
    pthread_mutex_lock(&m->mu);
    build_keys(m, DSY_QUIC, host, &ks);
    struct entry *e = find(m, ks.k[0], fnv(ks.k[0]));
    bool on = e && e->fb_silent;
    pthread_mutex_unlock(&m->mu);
    return on;
}

static void fb_silent_reset_locked(struct dsy_mem *m) {
    for (size_t i = 0; i < m->count; i++) {
        if (m->ent[i]->fb_silent) m->ent[i]->pending = 1;
        m->ent[i]->fb_silent = 0;
    }
}

void dsymem_fb_silent_reset(struct dsy_mem *m) {
    if (!m) return;
    pthread_mutex_lock(&m->mu);
    fb_silent_reset_locked(m);
    pthread_mutex_unlock(&m->mu);
}

void dsymem_release(struct dsy_mem *m, enum dsy_proto p, const char *raw) {
    if (!m || !raw) return;
    char sni[sizeof m->act[0].sni];
    act_key(p, raw, sni, sizeof sni);
    pthread_mutex_lock(&m->mu);
    for (int i = 0; i < DSYMEM_ACT_MAX; i++) {
        if (m->act[i].n > 0 && strcmp(m->act[i].sni, sni) == 0) {
            m->act[i].n--;
            m->total_active--;
            break;
        }
    }
    pthread_mutex_unlock(&m->mu);
}

static uint32_t all_losses(const struct entry *e) {
    uint64_t n = 0;
    for (int k = 0; k < DSY_MEM_MAX; k++) n += e->slot[k].n;
    return n > UINT32_MAX ? UINT32_MAX : (uint32_t)n;
}

static int most_tried(const struct entry *e) {
    int best = -1;
    for (int k = 0; k < DSY_MEM_MAX; k++)
        if (e->slot[k].n > 0 && (best < 0 || e->slot[k].n > e->slot[best].n)) best = k;
    return best;
}

static int listed(const struct dsy_mem *m, const struct entry *e, struct dsy_top *out, uint64_t now_s) {
    size_t sl = current_route(m, e);
    enum dsy_proto p = strncmp(e->key, "quic|", 5) == 0 ? DSY_QUIC : DSY_TCP;
    size_t pl = strlen(proto_prefix(p));
    if (strncmp(e->key + pl, "host:", 5) != 0 || !sl || expired(e, now_s)) return 0;
    size_t hl = strlen(e->key) - pl - 5 - sl;
    if (hl == 0 || hl > DSYMEM_HOST_MAX) return 0;
    char host[DSYMEM_HOST_MAX + 1];
    memcpy(host, e->key + pl + 5, hl);
    host[hl] = 0;
    int id = top_of(e);
    if (id < 0) id = most_tried(e);
    if (id < 0 || !host_ok(host)) return 0;
    if (out) {
        memcpy(out->host, host, hl + 1);
        out->id = (uint8_t)id;
        out->wins = e->slot[id].s;
        out->losses = e->slot[id].s ? e->slot[id].n - e->slot[id].s : all_losses(e);
        out->at = e->slot[id].s ? e->switched : e->updated;
        out->proto = (uint8_t)p;
        out->closed = p == DSY_QUIC && (e->fb_silent || closed_entry(e, DSY_QCAT_MAX, now_s));
    }
    return 1;
}

size_t dsymem_keys(struct dsy_mem *m, uint64_t now_s) {
    if (!m) return 0;
    size_t n = 0;
    pthread_mutex_lock(&m->mu);
    for (size_t i = 0; i < m->count; i++) n += (size_t)listed(m, m->ent[i], NULL, now_s);
    pthread_mutex_unlock(&m->mu);
    return n;
}

size_t dsymem_recent(struct dsy_mem *m, struct dsy_top *out, size_t cap, uint64_t now_s) {
    if (!m || !out || cap == 0) return 0;
    const struct entry **pick = malloc(cap * sizeof *pick);
    if (!pick) return 0;
    size_t n = 0;
    pthread_mutex_lock(&m->mu);
    for (size_t i = 0; i < m->count; i++) {
        const struct entry *e = m->ent[i];
        if (!listed(m, e, NULL, now_s)) continue;
        if (n == cap && e->updated <= pick[n - 1]->updated) continue;
        size_t j = n < cap ? n++ : n - 1;
        while (j > 0 && pick[j - 1]->updated < e->updated) {
            pick[j] = pick[j - 1];
            j--;
        }
        pick[j] = e;
    }
    for (size_t i = 0; i < n; i++) listed(m, pick[n - 1 - i], &out[i], now_s);
    pthread_mutex_unlock(&m->mu);
    free(pick);
    return n;
}

size_t dsymem_take_changed(struct dsy_mem *m, struct dsy_top *out, size_t cap, uint64_t now_s) {
    if (!m || !out) return 0;
    size_t n = 0;
    pthread_mutex_lock(&m->mu);
    for (size_t i = 0; i < m->count; i++) {
        struct entry *e = m->ent[i];
        if (!e->pending) continue;
        if (n == cap) break;
        e->pending = 0;
        if (listed(m, e, &out[n], now_s)) n++;
    }
    pthread_mutex_unlock(&m->mu);
    return n;
}

int dsymem_top(struct dsy_mem *m, enum dsy_proto p, const char *sni, struct dsy_top *out, uint64_t now_s) {
    char host[SNI_MAX + 1];
    if (!m || !out || normalize(sni, host) < 0 || !host_ok(host)) return -1;
    struct keys ks;
    pthread_mutex_lock(&m->mu);
    build_keys(m, p, host, &ks);
    const struct entry *e = find(m, ks.k[0], fnv(ks.k[0]));
    int got = e && listed(m, e, out, now_s);
    if (!got) {
        memset(out, 0, sizeof *out);
        memcpy(out->host, host, strlen(host) + 1);
        out->at = now_s;
        out->proto = (uint8_t)p;
        out->closed = p == DSY_QUIC && e && e->fb_silent;
    }
    pthread_mutex_unlock(&m->mu);
    return got;
}


/* ==================================================================== */
/* Strict read-only .desync v3 import (additive; legacy code above is    */
/* untouched).                                                           */
/* ==================================================================== */

struct imp_sig {
    dev_t dev;
    ino_t ino;
    off_t size;
    long long msec, mnsec;
    long long csec, cnsec;
};

static void imp_sig_fill(const struct stat *st, struct imp_sig *sig) {
    memset(sig, 0, sizeof *sig);
    sig->dev = st->st_dev;
    sig->ino = st->st_ino;
    sig->size = st->st_size;
#if defined(__APPLE__)
    sig->msec = (long long)st->st_mtimespec.tv_sec;
    sig->mnsec = (long long)st->st_mtimespec.tv_nsec;
    sig->csec = (long long)st->st_ctimespec.tv_sec;
    sig->cnsec = (long long)st->st_ctimespec.tv_nsec;
#else
    sig->msec = (long long)st->st_mtim.tv_sec;
    sig->mnsec = (long long)st->st_mtim.tv_nsec;
    sig->csec = (long long)st->st_ctim.tv_sec;
    sig->cnsec = (long long)st->st_ctim.tv_nsec;
#endif
}

static int imp_sig_eq(const struct imp_sig *a, const struct imp_sig *b) {
    return a->dev == b->dev && a->ino == b->ino && a->size == b->size && a->msec == b->msec &&
           a->mnsec == b->mnsec && a->csec == b->csec && a->cnsec == b->cnsec;
}

static int imp_sig_same(int fd, const char *path, const struct imp_sig *init) {
    struct stat st;
    struct imp_sig a;
    if (fstat(fd, &st) != 0) return 0;
    imp_sig_fill(&st, &a);
    if (!imp_sig_eq(&a, init)) return 0;
    if (stat(path, &st) != 0) return 0;
    imp_sig_fill(&st, &a);
    return imp_sig_eq(&a, init);
}

static uint32_t imp_crc_update(uint32_t c, const uint8_t *p, size_t n) {
    for (size_t i = 0; i < n; i++) {
        c ^= p[i];
        for (int k = 0; k < 8; k++) c = (c >> 1) ^ (0xEDB88320u & (0u - (c & 1u)));
    }
    return c;
}

struct imp_work {
    uint8_t io[DSYMEM_IMPORT_BUF];
    uint32_t dup_off[DSYMEM_IMPORT_MAX_ENTRIES]; /* offset of key_len prefix */
    uint32_t dup_hash[DSYMEM_IMPORT_MAX_ENTRIES];
    size_t dup_n;
    int fd;
    size_t pos;
    size_t len;
    uint64_t consumed;
    uint64_t limit;
    uint32_t crc;
    int crc_on;
    int sys_err;
    int short_read;
};

#if defined(__GNUC__)
__attribute__((format(printf, 3, 4)))
#endif
static void imp_why(char *why, size_t cap, const char *fmt, ...) {
    if (!why || cap == 0) return;
    va_list ap;
    va_start(ap, fmt);
    (void)vsnprintf(why, cap, fmt, ap);
    va_end(ap);
}

static int imp_st_fill(struct imp_work *w) {
    if (w->pos < w->len) return 1;
    if (w->consumed >= w->limit) {
        w->short_read = 1;
        return 0;
    }
    w->pos = 0;
    w->len = 0;
    uint64_t remain = w->limit - w->consumed;
    size_t want = remain < (uint64_t)DSYMEM_IMPORT_BUF ? (size_t)remain : DSYMEM_IMPORT_BUF;
    for (;;) {
        ssize_t r = read(w->fd, w->io, want);
        if (r < 0) {
            if (errno == EINTR) continue;
            w->sys_err = errno != 0 ? errno : EIO;
            return -1;
        }
        if (r == 0) {
            w->short_read = 1;
            return 0;
        }
        w->len = (size_t)r;
        return 1;
    }
}

static int imp_st_read(struct imp_work *w, void *out, size_t n) {
    uint8_t *o = out;
    while (n > 0) {
        if (w->pos >= w->len) {
            if (imp_st_fill(w) <= 0) return -1;
        }
        size_t take = w->len - w->pos;
        if (take > n) take = n;
        memcpy(o, w->io + w->pos, take);
        if (w->crc_on) w->crc = imp_crc_update(w->crc, w->io + w->pos, take);
        w->pos += take;
        w->consumed += take;
        o += take;
        n -= take;
    }
    return 0;
}

static int imp_st_drain(struct imp_work *w) {
    while (w->consumed < w->limit) {
        if (w->pos >= w->len) {
            if (imp_st_fill(w) <= 0) return -1;
        }
        size_t take = w->len - w->pos;
        if ((uint64_t)take > w->limit - w->consumed) take = (size_t)(w->limit - w->consumed);
        if (w->crc_on) w->crc = imp_crc_update(w->crc, w->io + w->pos, take);
        w->pos += take;
        w->consumed += take;
    }
    return 0;
}

static int imp_rd_u8(struct imp_work *w, uint8_t *v) { return imp_st_read(w, v, 1); }

static int imp_rd_u16(struct imp_work *w, uint16_t *v) {
    uint8_t b[2];
    if (imp_st_read(w, b, 2) != 0) return -1;
    *v = (uint16_t)((uint16_t)b[0] | (uint16_t)((uint16_t)b[1] << 8));
    return 0;
}

static int imp_rd_u32(struct imp_work *w, uint32_t *v) {
    uint8_t b[4];
    if (imp_st_read(w, b, 4) != 0) return -1;
    *v = (uint32_t)b[0] | ((uint32_t)b[1] << 8) | ((uint32_t)b[2] << 16) | ((uint32_t)b[3] << 24);
    return 0;
}

static int imp_rd_u64(struct imp_work *w, uint64_t *v) {
    uint32_t lo, hi;
    if (imp_rd_u32(w, &lo) != 0 || imp_rd_u32(w, &hi) != 0) return -1;
    *v = (uint64_t)lo | ((uint64_t)hi << 32);
    return 0;
}

/* 0 ok, 1 short/EOF, -1 syscall error */
static int imp_read_full_fd(int fd, uint8_t *out, size_t n) {
    size_t got = 0;
    while (got < n) {
        ssize_t r = read(fd, out + got, n - got);
        if (r < 0) {
            if (errno == EINTR) continue;
            return -1;
        }
        if (r == 0) return 1;
        got += (size_t)r;
    }
    return 0;
}

/* 1 EOF, 0 data, -1 error */
static int imp_probe_eof(int fd) {
    uint8_t b;
    for (;;) {
        ssize_t r = read(fd, &b, 1);
        if (r < 0) {
            if (errno == EINTR) continue;
            return -1;
        }
        if (r == 0) return 1;
        return 0;
    }
}

/* 0 ok, 1 short, -1 error */
static int imp_read_trailer(int fd, uint32_t *out) {
    uint8_t b[4];
    int rc = imp_read_full_fd(fd, b, sizeof b);
    if (rc != 0) return rc;
    *out = (uint32_t)b[0] | ((uint32_t)b[1] << 8) | ((uint32_t)b[2] << 16) | ((uint32_t)b[3] << 24);
    return 0;
}

static int imp_pread_full(int fd, void *buf, size_t n, off_t off) {
    uint8_t *p = buf;
    size_t got = 0;
    while (got < n) {
        ssize_t r = pread(fd, p + got, n - got, off + (off_t)got);
        if (r < 0) {
            if (errno == EINTR) continue;
            return -1;
        }
        if (r == 0) return 1;
        got += (size_t)r;
    }
    return 0;
}

struct imp_p1 {
    uint8_t token[DSYMEM_TOKEN_MAX + 1];
    uint8_t token_len;
    uint32_t count;
    uint32_t crc;
};

/* Parses header bytes in pass 1 (CRC updated by stream).  Returns 0 or -1 with
 * *st set to the import status. */
static int imp_parse_header(struct imp_work *w, struct imp_p1 *h, enum dsymem_import_status *st,
                            char *why, size_t why_cap) {
    uint8_t magic[4];
    if (imp_st_read(w, magic, 4) != 0) {
        if (w->sys_err) {
            *st = DSYM_IMPORT_IO;
            imp_why(why, why_cap, "read failed (errno=%d)", w->sys_err);
        } else {
            *st = DSYM_IMPORT_CORRUPT;
            imp_why(why, why_cap, "truncated header");
        }
        return -1;
    }
    if (memcmp(magic, "DSYM", 4) != 0) {
        *st = DSYM_IMPORT_INVALID;
        imp_why(why, why_cap, "bad magic");
        return -1;
    }
    uint16_t ver;
    if (imp_rd_u16(w, &ver) != 0) {
        *st = w->sys_err ? DSYM_IMPORT_IO : DSYM_IMPORT_CORRUPT;
        imp_why(why, why_cap, "truncated header");
        return -1;
    }
    if (ver != 3) {
        *st = DSYM_IMPORT_UNSUPPORTED;
        imp_why(why, why_cap, "unsupported version %u", (unsigned)ver);
        return -1;
    }
    if (imp_rd_u8(w, &h->token_len) != 0) {
        *st = w->sys_err ? DSYM_IMPORT_IO : DSYM_IMPORT_CORRUPT;
        imp_why(why, why_cap, "truncated header");
        return -1;
    }
    if (h->token_len > DSYMEM_TOKEN_MAX) {
        *st = DSYM_IMPORT_CORRUPT;
        imp_why(why, why_cap, "token too long");
        return -1;
    }
    if (h->token_len > 0) {
        if (imp_st_read(w, h->token, h->token_len) != 0) {
            *st = w->sys_err ? DSYM_IMPORT_IO : DSYM_IMPORT_CORRUPT;
            imp_why(why, why_cap, "truncated token");
            return -1;
        }
        if (memchr(h->token, 0, h->token_len)) {
            *st = DSYM_IMPORT_CORRUPT;
            imp_why(why, why_cap, "NUL in token");
            return -1;
        }
    }
    h->token[h->token_len] = 0;
    if (imp_rd_u32(w, &h->count) != 0) {
        *st = w->sys_err ? DSYM_IMPORT_IO : DSYM_IMPORT_CORRUPT;
        imp_why(why, why_cap, "truncated header");
        return -1;
    }
    if (h->count > DSYMEM_IMPORT_MAX_ENTRIES) {
        *st = DSYM_IMPORT_TOO_LARGE;
        imp_why(why, why_cap, "entry count exceeds limit");
        return -1;
    }
    return 0;
}

struct imp_slot {
    uint8_t id;
    uint32_t s, n, ew;
    char reason[REASON_MAX];
};

struct imp_entry {
    char key[KEY_MAX];
    uint64_t updated, switched;
    uint8_t nhosts;
    char hosts[HOSTS_MAX][HOSTKEY_MAX];
    uint8_t ns;
    struct imp_slot slots[DSY_MEM_MAX];
};

/* 1 duplicate, 0 unique, -1 IO */
static int imp_dup_check(struct imp_work *w, const char *key, uint16_t key_len, uint32_t hash) {
    for (size_t i = 0; i < w->dup_n; i++) {
        if (w->dup_hash[i] != hash) continue;
        uint8_t lb[2];
        int rc = imp_pread_full(w->fd, lb, 2, (off_t)w->dup_off[i]);
        if (rc < 0) return -1;
        if (rc > 0) return -1;
        uint16_t plen = (uint16_t)((uint16_t)lb[0] | (uint16_t)((uint16_t)lb[1] << 8));
        if (plen != key_len) continue;
        char prev[KEY_MAX];
        rc = imp_pread_full(w->fd, prev, key_len, (off_t)(w->dup_off[i] + 2u));
        if (rc != 0) return -1;
        if (memcmp(prev, key, key_len) == 0) return 1;
    }
    return 0;
}

static enum dsymem_import_status imp_run(const char *path, uint64_t now_s,
                                         const struct dsymem_import_visitor *v, void *ud,
                                         const struct dsymem_import_hooks *hooks, char *why,
                                         size_t why_cap) {
    if (why && why_cap > 0) why[0] = 0;
    if (!path || !path[0]) {
        imp_why(why, why_cap, "invalid path");
        return DSYM_IMPORT_INVALID;
    }
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) {
        int e = errno;
        if (e == ENOENT || e == ENOTDIR) {
            imp_why(why, why_cap, "file missing");
            return DSYM_IMPORT_MISSING;
        }
        imp_why(why, why_cap, "open failed (errno=%d)", e);
        return DSYM_IMPORT_IO;
    }
    enum dsymem_import_status st = DSYM_IMPORT_IO;
    struct stat st0;
    if (fstat(fd, &st0) != 0) {
        imp_why(why, why_cap, "fstat failed (errno=%d)", errno);
        st = DSYM_IMPORT_IO;
        goto out_close;
    }
    if (!S_ISREG(st0.st_mode)) {
        imp_why(why, why_cap, "not a regular file");
        st = DSYM_IMPORT_INVALID;
        goto out_close;
    }
    if (st0.st_size < 15) {
        imp_why(why, why_cap, "file too short");
        st = DSYM_IMPORT_CORRUPT;
        goto out_close;
    }
    if ((uint64_t)st0.st_size >= (uint64_t)DSYMEM_IMPORT_FILE_MAX) {
        imp_why(why, why_cap, "file too large");
        st = DSYM_IMPORT_TOO_LARGE;
        goto out_close;
    }
    struct imp_sig init;
    imp_sig_fill(&st0, &init);
    if (!imp_sig_same(fd, path, &init)) {
        imp_why(why, why_cap, "file changed while opening");
        st = DSYM_IMPORT_IO;
        goto out_close;
    }
    int custom_alloc = hooks != NULL && hooks->alloc != NULL && hooks->free != NULL;
    void *mem = custom_alloc ? hooks->alloc(hooks->ud, sizeof(struct imp_work))
                             : malloc(sizeof(struct imp_work));
    if (!mem) {
        imp_why(why, why_cap, "out of memory");
        st = DSYM_IMPORT_IO;
        goto out_close;
    }
    struct imp_work *w = mem;
    memset(w, 0, sizeof *w);
    w->fd = fd;
    w->limit = (uint64_t)st0.st_size - 4u;
    w->crc = 0xFFFFFFFFu;
    w->crc_on = 1;

    struct imp_p1 h;
    memset(&h, 0, sizeof h);
    /* ---- pass 1: header + CRC ---- */
    if (imp_parse_header(w, &h, &st, why, why_cap) != 0) goto out_free;
    if (imp_st_drain(w) != 0) {
        if (w->sys_err) {
            st = DSYM_IMPORT_IO;
            imp_why(why, why_cap, "read failed (errno=%d)", w->sys_err);
        } else {
            st = DSYM_IMPORT_IO;
            imp_why(why, why_cap, "file changed while reading");
        }
        goto out_free;
    }
    uint32_t computed = ~w->crc;
    uint32_t trailer = 0;
    int trc = imp_read_trailer(fd, &trailer);
    if (trc < 0) {
        st = DSYM_IMPORT_IO;
        imp_why(why, why_cap, "trailer read failed (errno=%d)", errno);
        goto out_free;
    }
    if (trc > 0) {
        st = DSYM_IMPORT_IO;
        imp_why(why, why_cap, "file changed (truncated trailer)");
        goto out_free;
    }
    if (trailer != computed) {
        st = DSYM_IMPORT_CORRUPT;
        imp_why(why, why_cap, "CRC mismatch");
        goto out_free;
    }
    int eof = imp_probe_eof(fd);
    if (eof < 0) {
        st = DSYM_IMPORT_IO;
        imp_why(why, why_cap, "EOF probe failed (errno=%d)", errno);
        goto out_free;
    }
    if (eof == 0) {
        st = DSYM_IMPORT_IO;
        imp_why(why, why_cap, "file grew during read");
        goto out_free;
    }
    if (!imp_sig_same(fd, path, &init)) {
        st = DSYM_IMPORT_IO;
        imp_why(why, why_cap, "file changed during pass 1");
        goto out_free;
    }
    h.crc = computed;
    if (hooks && hooks->between_passes) hooks->between_passes(hooks->ud);

    /* ---- pass 2: structural decode + visitor ---- */
    if (lseek(fd, 0, SEEK_SET) != 0) {
        st = DSYM_IMPORT_IO;
        imp_why(why, why_cap, "lseek failed (errno=%d)", errno);
        goto out_free;
    }
    w->pos = 0;
    w->len = 0;
    w->consumed = 0;
    w->fd = fd;
    w->limit = (uint64_t)st0.st_size - 4u;
    w->crc = 0xFFFFFFFFu;
    w->crc_on = 1; /* pass 2 re-checks body CRC against pass 1 */
    w->sys_err = 0;
    w->short_read = 0;
    w->dup_n = 0;

    uint8_t magic[4];
    uint8_t tok[DSYMEM_TOKEN_MAX + 1];
    uint8_t tl = 0;
    uint16_t ver = 0;
    uint32_t cnt = 0;
    memset(tok, 0, sizeof tok);
    if (imp_st_read(w, magic, 4) != 0 || memcmp(magic, "DSYM", 4) != 0 ||
        imp_rd_u16(w, &ver) != 0 || ver != 3 || imp_rd_u8(w, &tl) != 0 || tl != h.token_len ||
        (tl > 0 && imp_st_read(w, tok, tl) != 0)) {
        st = DSYM_IMPORT_IO;
        imp_why(why, why_cap, "%s", w->sys_err ? "read failed" : "file changed between passes");
        goto out_free;
    }
    if (tl > 0 && memchr(tok, 0, tl) != NULL) {
        st = DSYM_IMPORT_CORRUPT;
        imp_why(why, why_cap, "NUL in token");
        goto out_free;
    }
    if (memcmp(tok, h.token, tl) != 0) {
        st = DSYM_IMPORT_IO;
        imp_why(why, why_cap, "file changed between passes");
        goto out_free;
    }
    tok[tl] = 0;
    if (imp_rd_u32(w, &cnt) != 0 || cnt != h.count) {
        st = DSYM_IMPORT_IO;
        imp_why(why, why_cap, "%s", w->sys_err ? "read failed" : "file changed between passes");
        goto out_free;
    }
    if (v && v->token && v->token(ud, (const char *)tok) != 0) {
        st = DSYM_IMPORT_ABORTED;
        imp_why(why, why_cap, "visitor token callback aborted");
        goto out_free;
    }

    int dropped_any = 0;
    struct imp_entry ent;
    for (uint32_t i = 0; i < cnt; i++) {
        uint64_t key_off = w->consumed;
        uint16_t key_len;
        if (imp_rd_u16(w, &key_len) != 0) {
            st = w->sys_err ? DSYM_IMPORT_IO : DSYM_IMPORT_CORRUPT;
            imp_why(why, why_cap, "%s", w->sys_err ? "read failed" : "truncated entry");
            goto out_free;
        }
        if (key_len < 1 || key_len >= KEY_MAX) {
            st = DSYM_IMPORT_CORRUPT;
            imp_why(why, why_cap, "invalid key length");
            goto out_free;
        }
        if ((uint64_t)key_len > w->limit - w->consumed) {
            st = DSYM_IMPORT_CORRUPT;
            imp_why(why, why_cap, "truncated key");
            goto out_free;
        }
        if (imp_st_read(w, ent.key, key_len) != 0) {
            st = w->sys_err ? DSYM_IMPORT_IO : DSYM_IMPORT_CORRUPT;
            imp_why(why, why_cap, "%s", w->sys_err ? "read failed" : "truncated key");
            goto out_free;
        }
        if (memchr(ent.key, 0, key_len)) {
            st = DSYM_IMPORT_CORRUPT;
            imp_why(why, why_cap, "NUL in key");
            goto out_free;
        }
        ent.key[key_len] = 0;
        if (imp_rd_u64(w, &ent.updated) != 0 || imp_rd_u64(w, &ent.switched) != 0 ||
            imp_rd_u8(w, &ent.nhosts) != 0) {
            st = w->sys_err ? DSYM_IMPORT_IO : DSYM_IMPORT_CORRUPT;
            imp_why(why, why_cap, "%s", w->sys_err ? "read failed" : "truncated entry");
            goto out_free;
        }
        if (ent.nhosts > HOSTS_MAX) {
            st = DSYM_IMPORT_CORRUPT;
            imp_why(why, why_cap, "hosts limit exceeded");
            goto out_free;
        }
        for (uint8_t hi = 0; hi < ent.nhosts; hi++) {
            uint8_t hl;
            if (imp_rd_u8(w, &hl) != 0) {
                st = w->sys_err ? DSYM_IMPORT_IO : DSYM_IMPORT_CORRUPT;
                imp_why(why, why_cap, "%s", w->sys_err ? "read failed" : "truncated host");
                goto out_free;
            }
            if (hl < 1 || hl >= HOSTKEY_MAX) {
                st = DSYM_IMPORT_CORRUPT;
                imp_why(why, why_cap, "invalid host length");
                goto out_free;
            }
            if ((uint64_t)hl > w->limit - w->consumed) {
                st = DSYM_IMPORT_CORRUPT;
                imp_why(why, why_cap, "truncated host");
                goto out_free;
            }
            if (imp_st_read(w, ent.hosts[hi], hl) != 0) {
                st = w->sys_err ? DSYM_IMPORT_IO : DSYM_IMPORT_CORRUPT;
                imp_why(why, why_cap, "%s", w->sys_err ? "read failed" : "truncated host");
                goto out_free;
            }
            if (memchr(ent.hosts[hi], 0, hl)) {
                st = DSYM_IMPORT_CORRUPT;
                imp_why(why, why_cap, "NUL in host");
                goto out_free;
            }
            ent.hosts[hi][hl] = 0;
        }
        if (imp_rd_u8(w, &ent.ns) != 0) {
            st = w->sys_err ? DSYM_IMPORT_IO : DSYM_IMPORT_CORRUPT;
            imp_why(why, why_cap, "%s", w->sys_err ? "read failed" : "truncated entry");
            goto out_free;
        }
        if (ent.ns > DSY_MEM_MAX) {
            st = DSYM_IMPORT_CORRUPT;
            imp_why(why, why_cap, "stats count exceeds limit");
            goto out_free;
        }
        uint8_t seen[DSY_MEM_MAX];
        memset(seen, 0, sizeof seen);
        for (uint8_t k = 0; k < ent.ns; k++) {
            struct imp_slot *sl = &ent.slots[k];
            if (imp_rd_u8(w, &sl->id) != 0 || imp_rd_u32(w, &sl->s) != 0 || imp_rd_u32(w, &sl->n) != 0 ||
                imp_rd_u32(w, &sl->ew) != 0) {
                st = w->sys_err ? DSYM_IMPORT_IO : DSYM_IMPORT_CORRUPT;
                imp_why(why, why_cap, "%s", w->sys_err ? "read failed" : "truncated slot");
                goto out_free;
            }
            if (sl->id >= DSY_MEM_MAX) {
                st = DSYM_IMPORT_CORRUPT;
                imp_why(why, why_cap, "slot ID out of range");
                goto out_free;
            }
            if (seen[sl->id]) {
                st = DSYM_IMPORT_CORRUPT;
                imp_why(why, why_cap, "duplicate slot ID");
                goto out_free;
            }
            seen[sl->id] = 1;
            if (sl->s > sl->n || sl->n == 0) {
                st = DSYM_IMPORT_CORRUPT;
                imp_why(why, why_cap, "invalid slot counts");
                goto out_free;
            }
            uint8_t rl;
            if (imp_rd_u8(w, &rl) != 0) {
                st = w->sys_err ? DSYM_IMPORT_IO : DSYM_IMPORT_CORRUPT;
                imp_why(why, why_cap, "%s", w->sys_err ? "read failed" : "truncated reason");
                goto out_free;
            }
            if (rl >= REASON_MAX) {
                st = DSYM_IMPORT_CORRUPT;
                imp_why(why, why_cap, "reason too long");
                goto out_free;
            }
            if ((uint64_t)rl > w->limit - w->consumed) {
                st = DSYM_IMPORT_CORRUPT;
                imp_why(why, why_cap, "truncated reason");
                goto out_free;
            }
            if (rl > 0) {
                if (imp_st_read(w, sl->reason, rl) != 0) {
                    st = w->sys_err ? DSYM_IMPORT_IO : DSYM_IMPORT_CORRUPT;
                    imp_why(why, why_cap, "%s", w->sys_err ? "read failed" : "truncated reason");
                    goto out_free;
                }
                if (memchr(sl->reason, 0, rl)) {
                    st = DSYM_IMPORT_CORRUPT;
                    imp_why(why, why_cap, "NUL in reason");
                    goto out_free;
                }
            }
            sl->reason[rl] = 0;
        }

        /* Duplicate check mirrors legacy decode(): checked against accepted
         * (non-expired) entries before the TTL drop decision. */
        uint32_t hash = fnv(ent.key);
        int dup = imp_dup_check(w, ent.key, key_len, hash);
        if (dup < 0) {
            st = DSYM_IMPORT_IO;
            imp_why(why, why_cap, "duplicate check read failed");
            goto out_free;
        }
        if (dup > 0) {
            st = DSYM_IMPORT_CORRUPT;
            imp_why(why, why_cap, "duplicate key");
            goto out_free;
        }
        if (ent.updated <= now_s && now_s - ent.updated > DSYMEM_TTL_S) {
            dropped_any = 1;
            if (v && v->dropped) v->dropped(ud, ent.key);
            continue;
        }
        if (w->dup_n >= DSYMEM_IMPORT_MAX_ENTRIES || key_off > 0xFFFFFFFFu) {
            st = DSYM_IMPORT_TOO_LARGE;
            imp_why(why, why_cap, "duplicate index overflow");
            goto out_free;
        }
        w->dup_off[w->dup_n] = (uint32_t)key_off;
        w->dup_hash[w->dup_n] = hash;
        w->dup_n++;

        const char *host_ptrs[HOSTS_MAX];
        for (uint8_t hi = 0; hi < ent.nhosts; hi++) host_ptrs[hi] = ent.hosts[hi];
        if (v && v->entry && v->entry(ud, ent.key, ent.updated, ent.switched, host_ptrs, ent.nhosts) != 0) {
            st = DSYM_IMPORT_ABORTED;
            imp_why(why, why_cap, "visitor entry callback aborted");
            goto out_free;
        }
        enum dsy_proto proto = strncmp(ent.key, "quic|", 5) == 0 ? DSY_QUIC : DSY_TCP;
        for (uint8_t k = 0; k < ent.ns; k++) {
            const struct imp_slot *sl = &ent.slots[k];
            if (v && v->slot &&
                v->slot(ud, ent.key, proto, sl->id, sl->s, sl->n, (double)sl->ew / 1000.0, sl->ew, sl->reason) != 0) {
                st = DSYM_IMPORT_ABORTED;
                imp_why(why, why_cap, "visitor slot callback aborted");
                goto out_free;
            }
        }
        if (v && v->entry_end && v->entry_end(ud, ent.key) != 0) {
            st = DSYM_IMPORT_ABORTED;
            imp_why(why, why_cap, "visitor entry_end callback aborted");
            goto out_free;
        }
    }

    if (w->sys_err) {
        st = DSYM_IMPORT_IO;
        imp_why(why, why_cap, "read failed (errno=%d)", w->sys_err);
        goto out_free;
    }
    if (w->short_read) {
        st = DSYM_IMPORT_CORRUPT;
        imp_why(why, why_cap, "truncated file");
        goto out_free;
    }
    if (w->consumed != w->limit) {
        st = DSYM_IMPORT_CORRUPT;
        imp_why(why, why_cap, "trailing bytes before CRC");
        goto out_free;
    }
    if (~w->crc != h.crc) {
        st = DSYM_IMPORT_IO;
        imp_why(why, why_cap, "file changed between passes (CRC mismatch)");
        goto out_free;
    }
    uint32_t trailer2 = 0;
    int trc2 = imp_read_trailer(fd, &trailer2);
    if (trc2 < 0) {
        st = DSYM_IMPORT_IO;
        imp_why(why, why_cap, "trailer read failed (errno=%d)", errno);
        goto out_free;
    }
    if (trc2 > 0 || trailer2 != h.crc) {
        st = trc2 > 0 ? DSYM_IMPORT_IO : DSYM_IMPORT_CORRUPT;
        imp_why(why, why_cap, "%s", trc2 > 0 ? "file changed (truncated trailer)" : "CRC trailer changed between passes");
        goto out_free;
    }
    if (hooks && hooks->after_decode) hooks->after_decode(hooks->ud);
    int eof2 = imp_probe_eof(fd);
    if (eof2 < 0) {
        st = DSYM_IMPORT_IO;
        imp_why(why, why_cap, "EOF probe failed (errno=%d)", errno);
        goto out_free;
    }
    if (eof2 == 0) {
        st = DSYM_IMPORT_IO;
        imp_why(why, why_cap, "file grew during read");
        goto out_free;
    }
    if (!imp_sig_same(fd, path, &init)) {
        st = DSYM_IMPORT_IO;
        imp_why(why, why_cap, "file changed during pass 2");
        goto out_free;
    }
    if (v && v->end) v->end(ud, dropped_any);
    st = DSYM_IMPORT_OK;

out_free:
    if (custom_alloc) hooks->free(hooks->ud, mem);
    else free(mem);
out_close:
    (void)close(fd);
    return st;
}

enum dsymem_import_status dsymem_import_read_hooks(const char *path, uint64_t now_s,
                                                    const struct dsymem_import_visitor *visitor,
                                                    void *ud, const struct dsymem_import_hooks *hooks,
                                                    char *why, size_t why_cap) {
    return imp_run(path, now_s, visitor, ud, hooks, why, why_cap);
}

enum dsymem_import_status dsymem_import_read(const char *path, uint64_t now_s,
                                             const struct dsymem_import_visitor *visitor, void *ud,
                                             char *why, size_t why_cap) {
    return imp_run(path, now_s, visitor, ud, NULL, why, why_cap);
}
