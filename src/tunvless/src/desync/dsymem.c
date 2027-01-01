#include "dsymem.h"

#include <ctype.h>
#include <errno.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>

#include "firc/regdomain.h"
#include "atomicfile.h"
#include "dsyqgold.h"
#include "dsyplan.h"
#include "dsystrat.h"

#define SNI_MAX 253
#define KEY_MAX 288
#define HOSTS_MAX 8
#define HOSTKEY_MAX 96
#define REASON_MAX 20
#define LEVELS 3
#define OWN_FIRST (1 + DSY_BUILTIN_N)
#define URGENT_SLOT (DSY_GOLDEN_N + 17)
#define WARM_SLOT (DSY_GOLDEN_N + 18)
#define ZEROS_SLOT (DSY_GOLDEN_N + 19)
#define CUT_SLOT (DSY_GOLDEN_N + 20)

struct slot {
    uint32_t s, n;
    double ewma;
    uint32_t frozen;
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
    uint8_t told_yields;
    uint8_t pin_slot;
    uint64_t pin_froze;
    int nhosts;
    char hosts[HOSTS_MAX][HOSTKEY_MAX];
    struct slot slot[DSY_MEM_MAX];
};

enum { TOLD_NOTHING, TOLD_NO, TOLD_YES };

#define DSYMEM_ACT_MAX 64

#define UNFIT_MAX 5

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
    uint64_t ident[DSY_MEM_MAX];
    int nident;
    uint64_t own_at[DSY_USER_MAX];
    uint8_t unfit[DSY_USER_MAX], unplayable[DSY_USER_MAX];
    int ordered;
    uint8_t okey[DSY_USER_MAX];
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
static void own_rescan(struct dsy_mem *m);

bool dsymem_epoch_token(struct dsy_mem *m, const char *token) {
    if (!m || !token) return false;
    size_t n = strlen(token);
    if (n == 0 || n > DSYMEM_TOKEN_MAX) return false;
    bool bump = false;
    pthread_mutex_lock(&m->mu);
    if (strcmp(m->token, token) != 0) {
        memcpy(m->token, token, n + 1);
        fb_silent_reset_locked(m);
        for (size_t i = 0; i < m->count; i++) {
            m->ent[i]->told_yields = TOLD_NOTHING;
            m->ent[i]->pin_froze = 0;
        }
        own_rescan(m);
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
    memset(m->own_at, 0, sizeof m->own_at);
    memset(m->unfit, 0, sizeof m->unfit);
    memset(m->unplayable, 0, sizeof m->unplayable);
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
    bool video;
    char apex[SNI_MAX + 1];
};

struct near {
    const struct entry *e[2];
};

static const char *proto_prefix(enum dsy_proto p) {
    return p == DSY_QUIC ? "quic|" : "";
}

bool dsy_is_video(const char *host) {
    static const char name[] = "googlevideo.com";
    size_t n = host ? strlen(host) : 0, k = sizeof name - 1;
    if (n < k || strcasecmp(host + n - k, name) != 0) return false;
    return n == k || host[n - k - 1] == '.';
}

static void build_keys(struct dsy_mem *m, enum dsy_proto p, const char *host, struct keys *ks) {
    char par[SNI_MAX + 1];
    const char *pre = proto_prefix(p);
    ks->n = 0;
    ks->video = p == DSY_TCP && dsy_is_video(host);
    snprintf(ks->k[ks->n++], KEY_MAX, "%shost:%s|route:%s", pre, host, m->token);
    if (!firc_regdomain(host, par, sizeof par)) par[0] = 0;
    snprintf(ks->apex, sizeof ks->apex, "%s", par);
    if (par[0] && strcmp(par, host) != 0)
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

static void drop_at(struct dsy_mem *m, int idx) {
    int last = (int)m->count - 1;
    unlink_entry(m, idx);
    free(m->ent[idx]);
    if (idx != last) {
        unlink_entry(m, last);
        struct entry *e = m->ent[idx] = m->ent[last];
        e->next = m->buckets[e->hash & (m->nbuckets - 1)];
        m->buckets[e->hash & (m->nbuckets - 1)] = idx;
    }
    m->ent[last] = NULL;
    m->count--;
}

static int held(struct entry *const *keep, int nkeep, const struct entry *e) {
    for (int i = 0; i < nkeep; i++)
        if (keep[i] == e) return 1;
    return 0;
}

static size_t current_route(const struct dsy_mem *m, const struct entry *e);

static void own_rescan(struct dsy_mem *m) {
    memset(m->own_at, 0, sizeof m->own_at);
    memset(m->unfit, 0, sizeof m->unfit);
    memset(m->unplayable, 0, sizeof m->unplayable);
    for (size_t i = 0; i < m->count; i++) {
        const struct entry *e = m->ent[i];
        if (!current_route(m, e)) continue;
        for (int k = 0; k < DSY_USER_MAX; k++)
            if (e->slot[OWN_FIRST + k].n > 0 && e->updated > m->own_at[k]) m->own_at[k] = e->updated;
    }
}

static int shared_global(const struct dsy_mem *m, const struct entry *e) {
    const char *k = strncmp(e->key, "quic|", 5) == 0 ? e->key + 5 : e->key;
    return strncmp(k, "global|", 7) == 0 && current_route(m, e) == strlen(k + 6);
}

static uint64_t last_use(const struct entry *e) { return e->pin_froze > e->updated ? e->pin_froze : e->updated; }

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
                (idx < 0 || last_use(m->ent[i]) < last_use(m->ent[idx])))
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

static int last_slot(void) { return dsystrat_count() - 1; }

static int top_of(const struct entry *e, int top) {
    int best = -1;
    double bs = 0;
    for (int k = 0; k <= top; k++) {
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
static int frozen(const struct slot *sl, uint64_t now_s);
static void thaw(struct entry *e, uint64_t now_s);

static int has_win(const struct entry *e, uint64_t now_s, int top) {
    return e && !expired(e, now_s) && top_of(e, top) >= 0;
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

static void own_seen(struct dsy_mem *m, uint8_t id, uint64_t now_s) {
    if (id < OWN_FIRST) return;
    m->unfit[id - OWN_FIRST] = 0;
    if (now_s > m->own_at[id - OWN_FIRST]) m->own_at[id - OWN_FIRST] = now_s;
}

void dsymem_skipped(struct dsy_mem *m, uint8_t id, int unfit, uint64_t now_s) {
    if (!m || id < OWN_FIRST || id >= DSY_MEM_MAX) return;
    pthread_mutex_lock(&m->mu);
    m->unplayable[id - OWN_FIRST] = 1;
    if (!unfit || ++m->unfit[id - OWN_FIRST] >= UNFIT_MAX) own_seen(m, id, now_s);
    pthread_mutex_unlock(&m->mu);
}

static void record(struct dsy_mem *m, enum dsy_proto p, const char *sni, uint8_t id, int success,
                   uint32_t latency_ms, const char *reason, uint64_t now_s, int levels, int live) {
    char host[SNI_MAX + 1];
    if (!m || id >= DSY_MEM_MAX || normalize(sni, host) < 0) return;
    struct keys ks;
    int named = host_ok(host);
    int top = last_slot();
    pthread_mutex_lock(&m->mu);
    build_keys(m, p, host, &ks);
    if (!success && levels > 1 && !has_win(find(m, ks.k[0], fnv(ks.k[0])), now_s, top)) levels = 1;
    if (levels < ks.n) ks.n = levels;
    else if (ks.video) ks.n--;
    own_seen(m, id, now_s);
    if (id >= OWN_FIRST) m->unplayable[id - OWN_FIRST] = 0;
    struct entry *known = find(m, ks.k[0], fnv(ks.k[0]));
    thaw(known, now_s);
    if (success && known && !expired(known, now_s) && frozen(&known->slot[id], now_s)) {
        pthread_mutex_unlock(&m->mu);
        return;
    }
    struct entry *he = live ? get_or_add(m, ks.k[0], now_s, NULL, 0) : NULL;
    if (he) live_verdict(he, id, success, strcmp(he->slot[id].reason, "ok") == 0);
    struct entry *touched[LEVELS];
    int nt = 0;
    for (int i = 0; i < ks.n; i++) {
        struct entry *e = get_or_add(m, ks.k[i], now_s, touched, nt);
        if (!e) continue;
        touched[nt++] = e;
        if (expired(e, now_s)) afresh(e);
        int before = top_of(e, top);
        struct slot *sl = &e->slot[id];
        sl->n++;
        if (success) {
            sl->s++;
            sl->ewma = sl->ewma == 0 ? (double)latency_ms : 0.8 * sl->ewma + 0.2 * (double)latency_ms;
        }
        if (reason) snprintf(sl->reason, sizeof sl->reason, "%s", reason);
        if (now_s > e->updated) e->updated = now_s;
        add_host(e, ks.hostkey);
        if (top_of(e, top) != before) e->switched = now_s;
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

void dsymem_froze(struct dsy_mem *m, enum dsy_proto p, const char *sni, uint8_t id, uint64_t now_s) {
    char host[SNI_MAX + 1];
    if (!m || id >= DSY_MEM_MAX || normalize(sni, host) < 0) return;
    struct keys ks;
    struct entry *touched[LEVELS];
    int nt = 0, top = last_slot();
    pthread_mutex_lock(&m->mu);
    build_keys(m, p, host, &ks);
    for (int i = 0; i < ks.n - 1; i++) {
        struct entry *e = get_or_add(m, ks.k[i], now_s, touched, nt);
        if (!e) continue;
        touched[nt++] = e;
        if (expired(e, now_s)) afresh(e);
        int before = top_of(e, top);
        struct slot *sl = &e->slot[id];
        sl->n++;
        sl->frozen = (uint32_t)now_s;
        if (i == 0) {
            sl->s = 0;
            sl->n = 1;
            sl->ewma = 0;
            snprintf(sl->reason, sizeof sl->reason, "freeze");
            if (host_ok(host)) e->pending = 1;
        }
        if (now_s > e->updated) e->updated = now_s;
        add_host(e, ks.hostkey);
        if (top_of(e, top) != before) e->switched = now_s;
    }
    m->dirty = 1;
    m->dirty_gen++;
    pthread_mutex_unlock(&m->mu);
}

static int day_passed(uint64_t at, uint64_t now_s) { return at <= now_s && now_s - at > DSYMEM_TTL_S; }

static int expired(const struct entry *e, uint64_t now_s) { return day_passed(e->updated, now_s); }

static int frozen(const struct slot *sl, uint64_t now_s) { return sl->frozen && !day_passed(sl->frozen, now_s); }

static void thaw(struct entry *e, uint64_t now_s) {
    for (int id = 0; e && id < DSY_MEM_MAX; id++) {
        struct slot *sl = &e->slot[id];
        if (!sl->frozen || frozen(sl, now_s)) continue;
        if (sl->s == 0) memset(sl, 0, sizeof *sl);
        sl->frozen = 0;
    }
}

static int frozen_nearby(struct dsy_mem *m, const struct keys *ks, int id, uint64_t now_s) {
    for (int i = 1; i < ks->n - 1; i++) {
        const struct entry *e = find(m, ks->k[i], fnv(ks->k[i]));
        if (e && !expired(e, now_s) && frozen(&e->slot[id], now_s)) return 1;
    }
    return 0;
}

static const struct slot *result(struct dsy_mem *m, const struct keys *ks, int id, uint64_t now_s, int *level) {
    for (int i = 0; i < ks->n; i++) {
        struct entry *e = find(m, ks->k[i], fnv(ks->k[i]));
        if (!e || e->slot[id].n == 0 || expired(e, now_s)) continue;
        int is_parent = i > 0 && i < ks->n - 1;
        if (is_parent && !(e->nhosts >= 3 && e->slot[id].s >= 8)) continue;
        *level = i;
        return &e->slot[id];
    }
    return NULL;
}

static double weight(struct dsy_mem *m, const struct keys *ks, int id, uint64_t now_s) {
    int level;
    const struct slot *sl = result(m, ks, id, now_s, &level);
    return sl ? ((double)sl->s + 1.0) / ((double)sl->n + 2.0) - level * 0.03 - sl->ewma / 1e7 : 0.5;
}

static int own_untried(struct dsy_mem *m, const struct keys *ks, int id, uint64_t now_s) {
    int level;
    if (id < OWN_FIRST) return 0;
    uint64_t at = m->own_at[id - OWN_FIRST];
    return (at == 0 || day_passed(at, now_s)) && !result(m, ks, id, now_s, &level);
}

static int below(const struct dsy_mem *m, int id) {
    return m->ordered && id >= OWN_FIRST && m->okey[id - OWN_FIRST] >= DSY_ORDER_BELOW;
}

void dsymem_set_order(struct dsy_mem *m, const uint8_t *key) {
    if (!m) return;
    pthread_mutex_lock(&m->mu);
    m->ordered = key != NULL;
    if (key) memcpy(m->okey, key, sizeof m->okey);
    pthread_mutex_unlock(&m->mu);
}

static const struct entry *host_entry(struct dsy_mem *m, const struct keys *ks, uint64_t now_s) {
    const struct entry *e = find(m, ks->k[0], fnv(ks->k[0]));
    return e && !expired(e, now_s) ? e : NULL;
}

static int ordered_leads(struct dsy_mem *m, const struct keys *ks, int id, uint64_t now_s) {
    const struct entry *he = host_entry(m, ks, now_s);
    if (id < OWN_FIRST || below(m, id)) return 0;
    if (he && ((he->slot[id].n > 0 && he->slot[id].s == 0) || frozen(&he->slot[id], now_s))) return 0;
    return !frozen_nearby(m, ks, id, now_s);
}

int dsymem_own_leads(struct dsy_mem *m, const char *sni, uint8_t id, uint64_t now_s) {
    char host[SNI_MAX + 1];
    if (!m || id >= DSY_MEM_MAX || normalize(sni, host) < 0) return 0;
    struct keys ks;
    pthread_mutex_lock(&m->mu);
    build_keys(m, DSY_TCP, host, &ks);
    int leads = m->ordered ? ordered_leads(m, &ks, id, now_s) : own_untried(m, &ks, id, now_s);
    pthread_mutex_unlock(&m->mu);
    return leads;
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

enum { TIER_WON, TIER_NEAR, TIER_PLAIN, TIER_UNTRIED_OWN, TIER_REST, TIER_BELOW, TIER_FROZEN, TIER_LOST };

static int in_turn(int i, int last) { return i == 1 ? last : i > 1 && i <= last ? i - 1 : i; }

static int warms_unproved(struct dsy_mem *m, const struct keys *ks, int id, uint64_t now_s) {
    struct dsy_profile p;
    int level = ks->n - 1;
    if (ks->video || id < WARM_SLOT) return 0;
    result(m, ks, id, now_s, &level);
    return level == ks->n - 1 && dsystrat_tcp(id, &p) == 0 && dsy_warms(&p);
}

static int known_win(struct dsy_mem *m, const struct keys *ks, int id, uint64_t now_s) {
    int level;
    const struct slot *sl = result(m, ks, id, now_s, &level);
    return sl && sl->s > 0 && level < ks->n - 1;
}

static double host_score(const struct slot *sl) {
    return ((double)sl->s + 1.0) / ((double)sl->n + 2.0) - sl->ewma / 1e7;
}

static struct near near_of(struct dsy_mem *m, enum dsy_proto p, const struct keys *ks, uint64_t now_s) {
    struct near near = {{NULL, NULL}};
    for (int i = 0; ks->apex[0] && i < 2; i++) {
        char key[KEY_MAX];
        snprintf(key, sizeof key, "%s%s:%s|route:%s", proto_prefix(p), i ? "host" : "parent", ks->apex, m->token);
        const struct entry *e = strcmp(key, ks->k[0]) != 0 ? find(m, key, fnv(key)) : NULL;
        if (e && !expired(e, now_s)) near.e[i] = e;
    }
    return near;
}

static double near_score(const struct dsy_mem *m, const struct keys *ks, const struct near *near, const struct entry *he,
                         int id, uint64_t now_s) {
    double best = 0;
    if ((id == 0 && !ks->video) || below(m, id) || (he && he->slot[id].n > 0)) return 0;
    for (int i = 0; i < 2; i++) {
        const struct slot *sl = near->e[i] ? &near->e[i]->slot[id] : NULL;
        if (!sl) continue;
        if (frozen(sl, now_s)) return 0;
        if (sl->s > 0 && host_score(sl) > best) best = host_score(sl);
    }
    return best;
}

static int placed_tier(int tier) { return tier == TIER_UNTRIED_OWN || tier == TIER_BELOW; }

static int ranks_after(const struct dsy_mem *m, int ordered, const uint8_t *tier, const double *w, int a, int b) {
    if (tier[a] != tier[b]) return tier[a] > tier[b];
    if (ordered && placed_tier(tier[a])) return m->okey[a - OWN_FIRST] > m->okey[b - OWN_FIRST];
    return w[a] < w[b];
}

static int ordered_tier(struct dsy_mem *m, const struct keys *ks, int id, uint64_t now_s) {
    if (id == 0) return TIER_PLAIN;
    if (known_win(m, ks, id, now_s)) return TIER_WON;
    if (id < OWN_FIRST) return TIER_REST;
    return below(m, id) ? TIER_BELOW : TIER_UNTRIED_OWN;
}

static void lift(uint8_t *all, int n, int id, int to) {
    int at = 0;
    while (at < n && all[at] != id) at++;
    if (at <= to || at == n) return;
    memmove(all + to + 1, all + to, (size_t)(at - to));
    all[to] = (uint8_t)id;
}

static void video_first(struct dsy_mem *m, const struct keys *ks, const struct entry *he, const uint8_t *tier, int own,
                        uint8_t *all, int n, uint64_t now_s) {
    static const uint8_t early[] = {CUT_SLOT, ZEROS_SLOT};
    int won = 0, above = 1, placed = 0;
    while (won < n && (all[won] == WARM_SLOT || tier[all[won]] == TIER_NEAR || known_win(m, ks, all[won], now_s))) won++;
    for (int i = 0; i < n; i++)
        if (tier[all[i]] == TIER_UNTRIED_OWN) above = i + 1, placed = 1;
    for (size_t i = 0; !placed && i < sizeof early; i++)
        if (tier[early[i]] != TIER_FROZEN && !(he && he->slot[early[i]].n > 0)) lift(all, n, early[i], won);
    if (tier[WARM_SLOT] != TIER_FROZEN && !(he && he->slot[WARM_SLOT].n > 0)) lift(all, n, WARM_SLOT, own ? 1 : above);
}

static int rank_locked(struct dsy_mem *m, enum dsy_proto p, const struct keys *ks, uint8_t *all, int top, uint64_t now_s) {
    double w[DSY_MEM_MAX];
    uint8_t tier[DSY_MEM_MAX];
    int own = 0, ordered = ks && m->ordered;
    if (ks) thaw(find(m, ks->k[0], fnv(ks->k[0])), now_s);
    const struct entry *he = ks ? host_entry(m, ks, now_s) : NULL;
    const struct near near = ks ? near_of(m, p, ks, now_s) : (struct near){{NULL, NULL}};
    for (int id = 0; id <= top; id++) {
        w[id] = !ks ? 0.5 : warms_unproved(m, ks, id, now_s) ? -1 : weight(m, ks, id, now_s);
        tier[id] = TIER_REST;
        double score;
        int won = he && he->slot[id].s > 0;
        if (ks && !won && ((he && frozen(&he->slot[id], now_s)) || frozen_nearby(m, ks, id, now_s))) {
            tier[id] = TIER_FROZEN;
        } else if (he && he->slot[id].n > 0 && !won) {
            tier[id] = TIER_LOST;
        } else if (won && strcmp(he->slot[id].reason, "ok") == 0) {
            tier[id] = TIER_WON;
        } else if (ks && (score = near_score(m, ks, &near, he, id, now_s)) > 0) {
            tier[id] = TIER_NEAR;
            w[id] = id ? score : 0;
        } else if (ordered) {
            tier[id] = (uint8_t)ordered_tier(m, ks, id, now_s);
        } else if (ks && dsystrat_has(p, id) && own_untried(m, ks, id, now_s)) {
            tier[id] = TIER_UNTRIED_OWN;
            own = 1;
        }
    }
    for (int id = 0; own && id <= top; id++) {
        if (he && he->slot[id].s > 0) tier[id] = TIER_WON;
        else if (id == 0 && tier[id] == TIER_REST) tier[id] = TIER_PLAIN;
    }
    int n = 0;
    for (int i = 0; i <= top; i++) {
        int id = in_turn(i, p == DSY_QUIC ? DSY_QCAT_MAX : URGENT_SLOT);
        if (!dsystrat_has(p, id)) continue;
        int j = n++;
        while (j > 0 && ranks_after(m, ordered, tier, w, all[j - 1], id)) {
            all[j] = all[j - 1];
            j--;
        }
        all[j] = (uint8_t)id;
    }
    if (ks && ks->video) video_first(m, ks, he, tier, own, all, n, now_s);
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
    int n = rank_locked(m, p, have ? &ks : NULL, all, last_slot(), now_s);
    pthread_mutex_unlock(&m->mu);
    if (n > cap) n = cap;
    memcpy(order, all, (size_t)n);
    return n;
}

int dsymem_learned(struct dsy_mem *m, enum dsy_proto p, const char *sni, uint64_t now_s, uint8_t *id) {
    char host[SNI_MAX + 1];
    if (!m || !id || normalize(sni, host) < 0) return 0;
    int top = last_slot();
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

bool dsymem_any_frozen(struct dsy_mem *m, enum dsy_proto p, const char *sni, uint64_t now_s) {
    char host[SNI_MAX + 1];
    if (!m || normalize(sni, host) < 0) return false;
    struct keys ks;
    bool any = false;
    pthread_mutex_lock(&m->mu);
    build_keys(m, p, host, &ks);
    const struct entry *e = host_entry(m, &ks, now_s);
    for (int id = 0; e && id < DSY_MEM_MAX && !any; id++) any = frozen(&e->slot[id], now_s);
    pthread_mutex_unlock(&m->mu);
    return any;
}

void dsymem_pin_froze(struct dsy_mem *m, const char *sni, uint8_t id, uint64_t now_s) {
    char host[SNI_MAX + 1];
    if (!m || normalize(sni, host) < 0) return;
    struct keys ks;
    pthread_mutex_lock(&m->mu);
    build_keys(m, DSY_TCP, host, &ks);
    struct entry *e = get_or_add(m, ks.k[0], now_s, NULL, 0);
    if (e) {
        e->pin_slot = id;
        e->pin_froze = now_s;
    }
    pthread_mutex_unlock(&m->mu);
}

bool dsymem_pin_frozen(struct dsy_mem *m, const char *sni, uint8_t id, uint64_t now_s) {
    char host[SNI_MAX + 1];
    if (!m || normalize(sni, host) < 0) return false;
    struct keys ks;
    pthread_mutex_lock(&m->mu);
    build_keys(m, DSY_TCP, host, &ks);
    const struct entry *e = find(m, ks.k[0], fnv(ks.k[0]));
    bool is = e && e->pin_froze && e->pin_slot == id && !day_passed(e->pin_froze, now_s);
    pthread_mutex_unlock(&m->mu);
    return is;
}

int dsymem_sweep(struct dsy_mem *m, enum dsy_proto p, const char *sni, int ncat, uint8_t *order, int cap,
                 uint64_t now_s) {
    char host[SNI_MAX + 1];
    if (!m || !order || cap <= 0 || ncat < 0 || normalize(sni, host) < 0) return 0;
    int top = last_slot();
    if (ncat > top) ncat = top;
    struct keys ks;
    uint8_t ranked[DSY_MEM_MAX], all[DSY_MEM_MAX];
    struct slot sl[DSY_MEM_MAX];
    uint8_t here[DSY_MEM_MAX], near[DSY_MEM_MAX], opened[DSY_MEM_MAX];
    int lead = -1, demoted = -1, nfrozen = 0;
    pthread_mutex_lock(&m->mu);
    build_keys(m, p, host, &ks);
    int nr = rank_locked(m, p, &ks, ranked, top, now_s);
    const struct entry *e = host_entry(m, &ks, now_s);
    const struct near around = near_of(m, p, &ks, now_s);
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
    for (int id = 0; id < DSY_MEM_MAX; id++) {
        here[id] = (uint8_t)frozen(&sl[id], now_s);
        nfrozen += here[id];
        near[id] = (uint8_t)frozen_nearby(m, &ks, id, now_s);
        opened[id] = near_score(m, &ks, &around, e, id, now_s) > 0;
    }
    pthread_mutex_unlock(&m->mu);
    int won_only = nfrozen >= DSYMEM_FROZEN_MAX;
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
    for (int i = 0; i < nr; i++) {
        if (!opened[ranked[i]]) continue;
        all[n++] = ranked[i];
        placed[ranked[i]] = 1;
    }
    if (!placed[0] && !near[0] && demoted != 0 && !(sl[0].n > 0 && sl[0].s == 0)) {
        all[n++] = 0;
        placed[0] = 1;
    }
    for (int i = 0; i < nr; i++) {
        int id = ranked[i];
        if (placed[id] || near[id] || sl[id].n != 0) continue;
        all[n++] = (uint8_t)id;
        placed[id] = 1;
    }
    for (int i = 0; i < nr; i++)
        if (!placed[ranked[i]] && !here[ranked[i]]) all[n++] = ranked[i];
    int k = 0;
    for (int i = 0; i < n && k < cap; i++)
        if (all[i] <= ncat && (!won_only || sl[all[i]].s > 0)) order[k++] = all[i];
    return k;
}

#define FILE_MAGIC "DSYM"
#define FILE_VERSION 5
#define NAMED_FIRST (DSY_GOLDEN_N + 1)
#define FILE_MAX (32u << 20)
#define SAVE_INTERVAL_S 600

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
    wu8(w, m->nident > NAMED_FIRST ? (uint32_t)(m->nident - NAMED_FIRST) : 0);
    for (int k = NAMED_FIRST; k < m->nident; k++) {
        wu8(w, (uint32_t)k);
        wu64(w, m->ident[k]);
    }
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
            wu32(w, sl->frozen);
            wu8(w, (uint32_t)rl);
            wput(w, sl->reason, rl);
        }
    }
    wu32(w, atomicfile_crc32(w->p, w->n));
}

static void drop_expired(struct dsy_mem *m, uint64_t now_s) {
    size_t kept = 0;
    for (size_t i = 0; i < m->count; i++) {
        if (day_passed(last_use(m->ent[i]), now_s)) {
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
    int rc = w.err ? -1 : atomicfile_write(path, w.p, w.n);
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

void dsymem_set_idents(struct dsy_mem *m, const uint64_t *ident, int n) {
    if (!m || !ident) return;
    pthread_mutex_lock(&m->mu);
    memcpy(m->ident, ident, (size_t)n * sizeof *ident);
    m->nident = n;
    pthread_mutex_unlock(&m->mu);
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

static int current_slot(const struct dsy_mem *m, const uint8_t *named, const uint64_t *fid, uint32_t id) {
    if (id < NAMED_FIRST) return (int)id;
    if (!named[id]) return -1;
    for (int k = NAMED_FIRST; k < m->nident; k++)
        if (m->ident[k] == fid[id]) return k;
    return -1;
}

static int decode(struct dsy_mem *t, const uint8_t *p, size_t n, uint64_t now_s, int *dropped) {
    if (n < 16 || memcmp(p, FILE_MAGIC, 4) != 0) return -1;
    struct rbuf c = {p + n - 4, p + n, 0};
    if (atomicfile_crc32(p, n - 4) != ru32(&c)) return -1;
    struct rbuf r = {p + 4, p + n - 4, 0};
    if (ru16(&r) != FILE_VERSION) return -1;
    uint32_t tl = ru8(&r);
    if (tl > DSYMEM_TOKEN_MAX) return -1;
    const uint8_t *tok = rtake(&r, tl);
    if (!tok || memchr(tok, 0, tl)) return -1;
    memcpy(t->token, tok, tl);
    t->token[tl] = 0;
    uint8_t named[DSY_MEM_MAX] = {0};
    uint64_t fid[DSY_MEM_MAX] = {0};
    uint32_t ni = ru8(&r);
    for (uint32_t i = 0; i < ni; i++) {
        uint32_t k = ru8(&r);
        uint64_t v = ru64(&r);
        if (r.bad || k < NAMED_FIRST || k >= DSY_MEM_MAX || named[k]) return -1;
        named[k] = 1;
        fid[k] = v;
    }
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
        int kept = 0;
        memset(sl, 0, sizeof sl);
        for (uint32_t k = 0; k < ns; k++) {
            uint32_t id = ru8(&r);
            uint32_t s = ru32(&r);
            uint32_t nn = ru32(&r);
            uint32_t ew = ru32(&r);
            uint32_t fr = ru32(&r);
            uint32_t rl = ru8(&r);
            if (r.bad || id >= DSY_MEM_MAX || seen[id] || s > nn || nn == 0 || rl >= REASON_MAX)
                return -1;
            const uint8_t *rs = rtake(&r, rl);
            if (!rs || memchr(rs, 0, rl)) return -1;
            seen[id] = 1;
            int to = current_slot(t, named, fid, id);
            if (to < 0) continue;
            if (sl[to].n) return -1;
            sl[to].s = s;
            sl[to].n = nn;
            sl[to].ewma = (double)ew / 1000.0;
            sl[to].frozen = fr;
            memcpy(sl[to].reason, rs, rl);
            kept++;
        }
        if (find(t, key, fnv(key))) return -1;
        if (!kept) continue;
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

int dsymem_load(struct dsy_mem *m, const char *path, uint64_t now_s) {
    if (!m || !path || !*path) return -1;
    struct dsy_mem *t = dsymem_new(m->max);
    if (!t) return -1;
    pthread_mutex_lock(&m->mu);
    memcpy(t->ident, m->ident, sizeof t->ident);
    t->nident = m->nident;
    pthread_mutex_unlock(&m->mu);
    uint8_t *buf = NULL;
    size_t n = 0;
    int changed = 1;
    if (atomicfile_read(path, FILE_MAX, &buf, &n) == 0) {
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
    own_rescan(m);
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

static bool closed_entry(const struct dsy_mem *m, const struct entry *e, uint64_t now_s) {
    if (expired(e, now_s)) return false;
    for (int id = 0; id <= last_slot(); id++) {
        if (!dsystrat_has(DSY_QUIC, id)) continue;
        if (e->slot[id].n ? e->slot[id].s != 0 : id < OWN_FIRST || !m->unplayable[id - OWN_FIRST]) return false;
    }
    return true;
}

bool dsymem_closed(struct dsy_mem *m, const char *sni, uint64_t now_s) {
    char host[SNI_MAX + 1];
    if (!m || normalize(sni, host) < 0) return false;
    struct keys ks;
    pthread_mutex_lock(&m->mu);
    build_keys(m, DSY_QUIC, host, &ks);
    struct entry *e = find(m, ks.k[0], fnv(ks.k[0]));
    bool closed = e && (e->fb_silent || closed_entry(m, e, now_s));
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

void dsymem_tell_yields(struct dsy_mem *m, const char *sni, bool yields) {
    char host[SNI_MAX + 1];
    if (!m || normalize(sni, host) < 0) return;
    struct keys ks;
    pthread_mutex_lock(&m->mu);
    build_keys(m, DSY_QUIC, host, &ks);
    struct entry *e = find(m, ks.k[0], fnv(ks.k[0]));
    if (e) e->told_yields = yields ? TOLD_YES : TOLD_NO;
    pthread_mutex_unlock(&m->mu);
}

bool dsymem_told_yields(struct dsy_mem *m, const char *sni) {
    char host[SNI_MAX + 1];
    if (!m || normalize(sni, host) < 0) return false;
    struct keys ks;
    pthread_mutex_lock(&m->mu);
    build_keys(m, DSY_QUIC, host, &ks);
    struct entry *e = find(m, ks.k[0], fnv(ks.k[0]));
    bool told = e && e->told_yields == TOLD_YES;
    pthread_mutex_unlock(&m->mu);
    return told;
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

static uint32_t all_losses(const struct entry *e, int top) {
    uint64_t n = 0;
    for (int k = 0; k <= top; k++) n += e->slot[k].n;
    return n > UINT32_MAX ? UINT32_MAX : (uint32_t)n;
}

static int most_tried(const struct entry *e, int top) {
    int best = -1;
    for (int k = 0; k <= top; k++)
        if (e->slot[k].n > 0 && (best < 0 || e->slot[k].n > e->slot[best].n)) best = k;
    return best;
}

static int host_of(const struct dsy_mem *m, const struct entry *e, enum dsy_proto *p, char host[DSYMEM_HOST_MAX + 1],
                   uint64_t now_s) {
    size_t sl = current_route(m, e);
    *p = strncmp(e->key, "quic|", 5) == 0 ? DSY_QUIC : DSY_TCP;
    size_t pl = strlen(proto_prefix(*p));
    if (strncmp(e->key + pl, "host:", 5) != 0 || !sl || expired(e, now_s)) return 0;
    size_t hl = strlen(e->key) - pl - 5 - sl;
    if (hl == 0 || hl > DSYMEM_HOST_MAX) return 0;
    memcpy(host, e->key + pl + 5, hl);
    host[hl] = 0;
    return 1;
}

static int listed(const struct dsy_mem *m, const struct entry *e, struct dsy_top *out, uint64_t now_s) {
    enum dsy_proto p;
    char host[DSYMEM_HOST_MAX + 1];
    if (!host_of(m, e, &p, host, now_s) || !host_ok(host)) return 0;
    int top = last_slot();
    int id = top_of(e, top);
    if (id < 0) id = most_tried(e, top);
    if (id < 0) return 0;
    if (out) {
        memcpy(out->host, host, strlen(host) + 1);
        out->id = (uint8_t)id;
        out->wins = e->slot[id].s;
        out->losses = e->slot[id].s ? e->slot[id].n - e->slot[id].s : all_losses(e, top);
        out->at = e->slot[id].s ? e->switched : e->updated;
        out->seen = e->updated;
        out->proto = (uint8_t)p;
        out->closed = p == DSY_QUIC && (e->fb_silent || closed_entry(m, e, now_s));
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

size_t dsymem_all(struct dsy_mem *m, struct dsy_top *out, size_t cap, uint64_t now_s) {
    size_t n = 0;
    pthread_mutex_lock(&m->mu);
    for (size_t i = 0; i < m->count && n < cap; i++) n += (size_t)listed(m, m->ent[i], &out[n], now_s);
    pthread_mutex_unlock(&m->mu);
    return n;
}

int dsymem_forget(struct dsy_mem *m, enum dsy_proto p, const char *sni) {
    char host[SNI_MAX + 1];
    if (!m || normalize(sni, host) < 0) return 0;
    struct keys ks;
    pthread_mutex_lock(&m->mu);
    build_keys(m, p, host, &ks);
    const struct entry *e = find(m, ks.k[0], fnv(ks.k[0]));
    if (e) {
        for (int i = 1; i < ks.n - 1; i++) {
            struct entry *up = find(m, ks.k[i], fnv(ks.k[i]));
            for (int id = 0; up && id < DSY_MEM_MAX; id++)
                if (e->slot[id].frozen) up->slot[id].frozen = 0;
        }
        int idx = 0;
        while (m->ent[idx] != e) idx++;
        drop_at(m, idx);
        m->dirty = 1;
        m->dirty_gen++;
    }
    pthread_mutex_unlock(&m->mu);
    return e != NULL;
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

size_t dsymem_told_rows(struct dsy_mem *m, size_t *at, struct dsy_top *out, size_t cap, uint64_t now_s) {
    size_t n = 0;
    pthread_mutex_lock(&m->mu);
    for (; *at < m->count && n < cap; ++*at) {
        const struct entry *e = m->ent[*at];
        n += (size_t)(e->told_yields != TOLD_NOTHING && listed(m, e, &out[n], now_s));
    }
    if (*at >= m->count) *at = 0;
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
        out->seen = now_s;
        out->proto = (uint8_t)p;
        out->closed = p == DSY_QUIC && e && e->fb_silent;
    }
    pthread_mutex_unlock(&m->mu);
    return got;
}

void dsymem_owns(struct dsy_mem *m, int first, int n, struct dsy_own *out, uint64_t now_s) {
    if (!m || !out || first < 0 || n < 1 || n > DSY_USER_MAX || first + n > DSY_MEM_MAX) return;
    int pick[DSY_USER_MAX][DSY_OWN_NAMES];
    char host[DSYMEM_HOST_MAX + 1];
    enum dsy_proto p;
    for (int k = 0; k < n; k++) {
        out[k].tried = 0;
        out[k].won = 0;
        out[k].nnames = 0;
    }
    pthread_mutex_lock(&m->mu);
    for (size_t i = 0; i < m->count; i++) {
        const struct entry *e = m->ent[i];
        int named = -1;
        for (int k = 0; k < n; k++) {
            const struct slot *sl = &e->slot[first + k];
            if (sl->n == 0) continue;
            if (named < 0) {
                if (!host_of(m, e, &p, host, now_s)) break;
                named = host_ok(host);
            }
            out[k].tried++;
            if (sl->s == 0) continue;
            out[k].won++;
            if (!named) continue;
            int j = out[k].nnames;
            if (j < DSY_OWN_NAMES) out[k].nnames++;
            else if (m->ent[pick[k][--j]]->updated >= e->updated) continue;
            for (; j > 0 && m->ent[pick[k][j - 1]]->updated < e->updated; j--) pick[k][j] = pick[k][j - 1];
            pick[k][j] = (int)i;
        }
    }
    for (int k = 0; k < n; k++)
        for (int j = 0; j < out[k].nnames; j++) host_of(m, m->ent[pick[k][j]], &p, out[k].names[j], now_s);
    pthread_mutex_unlock(&m->mu);
}
