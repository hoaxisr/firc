/*
 * Independent deterministic D1-only differential/reference test for the pure
 * policy core (PR-6 WP1).
 *
 * The reference model below is a self-contained test-only implementation of
 * the frozen Desync1 formulas (keys/weights/rank/learned/sweep/record/levels/
 * live-loser/TTL/eviction/epoch/clear/fb_silent/permits/rows).  It does not
 * link or call dsymem/dsycat/dsylearn and shares no compute helpers with the
 * policy core.  Policy outputs (orders, learned, sweep, peek doubles bitwise,
 * rows, permits/attempts) are compared step by step against it over a
 * scripted golden-like trace and a fixed-seed deterministic random trace.
 *
 * The PR-0 independent oracle (dsyautoref/desync1-auto-ref.txt, 38-check
 * dsymemgolden fixture) lives on the separate PR-0 branch and is not present
 * in this tree; combined-tree oracle integration is documented as remaining
 * PR-6/PR-7 integration work.
 */
#include <math.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "unit.h"
#include "../src/desync/dsypolicy.h"

#define TTL_S 86400u
#define SLOT_MAX 46
#define REF_MAX_ENTRIES 1024

/* ---- independent reference model ---------------------------------------- */

struct ref_slot {
    uint32_t s, n;
    double ewma;
    char reason[24];
};

struct ref_entry {
    char key[288];
    uint32_t hash;
    int next;
    uint64_t updated, switched;
    uint8_t pending, last_loser, loser_run, fb_silent;
    int nhosts;
    char hosts[8][96];
    struct ref_slot slot[SLOT_MAX];
};

struct ref_act {
    char key[264];
    int n;
};

struct ref_mem {
    int max;
    int count;
    int nbuckets;
    int buckets[2048];
    struct ref_entry *ent[REF_MAX_ENTRIES];
    char token[16];
    int max_conc;
    int total;
    struct ref_act act[64];
    int use_count;
};

static struct ref_entry g_ref_pool[REF_MAX_ENTRIES];

static uint32_t ref_fnv(const char *s) {
    uint32_t h = 2166136261u;
    for (; *s; s++) {
        h ^= (uint8_t)*s;
        h *= 16777619u;
    }
    return h;
}

static const char *ref_prefix(int proto) { return proto == POL_PROTO_QUIC ? "quic|" : ""; }

/* Simple two-label parent for the test host pool (matches firc_regdomain on
 * the 2/3-label hosts used here). */
static int ref_parent(const char *host, char *out, size_t cap) {
    const char *dots[8];
    int nd = 0;
    for (const char *p = host; *p && nd < 8; p++) {
        if (*p == '.') { dots[nd++] = p; }
    }
    if (nd < 2) { return 0; } /* one/two labels: parent == host */
    const char *par = dots[nd - 2] + 1;
    if (strcmp(par, host) == 0) { return 0; }
    size_t n = strlen(par);
    if (n + 1 > cap) { return 0; }
    memcpy(out, par, n + 1);
    return 1;
}

static void ref_keys(const struct ref_mem *m, int proto, const char *host, char k[3][288],
                     int *kn, char hostkey[96]) {
    char par[254];
    const char *pre = ref_prefix(proto);
    *kn = 0;
    snprintf(k[(*kn)++], 288, "%shost:%s|route:%s", pre, host, m->token);
    if (ref_parent(host, par, sizeof par) && strcmp(par, host) != 0) {
        snprintf(k[(*kn)++], 288, "%sparent:%s|route:%s", pre, par, m->token);
    }
    snprintf(k[(*kn)++], 288, "%sglobal|route:%s", pre, m->token);
    snprintf(hostkey, 96, "host:%s", host);
}

static void ref_reset(struct ref_mem *m, int max_entries) {
    m->max = max_entries > 0 ? max_entries : REF_MAX_ENTRIES;
    m->count = 0;
    m->nbuckets = 16;
    while (m->nbuckets < m->max * 2) { m->nbuckets <<= 1; }
    for (int i = 0; i < m->nbuckets; i++) { m->buckets[i] = -1; }
    memset(m->token, 0, sizeof m->token);
    m->max_conc = (int)POLICY_MAX_CONCURRENT;
    m->total = 0;
    memset(m->act, 0, sizeof m->act);
    m->use_count = 0;
}

static void ref_norm(const char *s, char *out) {
    size_t n = strlen(s);
    for (size_t i = 0; i < n; i++) {
        char c = s[i];
        if (c >= 'A' && c <= 'Z') { c = (char)(c + 32); }
        out[i] = c;
    }
    out[n] = 0;
}

static int ref_host_ok(const char *h) {
    size_t n = 0;
    for (; h[n]; n++) {
        char c = h[n];
        if (!((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '.' || c == '-')) return 0;
    }
    return n > 0 && n <= POLICY_HOST_MAX;
}

static struct ref_entry *ref_find(struct ref_mem *m, const char *key, uint32_t h) {
    for (int i = m->buckets[h & (uint32_t)(m->nbuckets - 1)]; i >= 0; i = m->ent[i]->next) {
        if (m->ent[i]->hash == h && strcmp(m->ent[i]->key, key) == 0) return m->ent[i];
    }
    return NULL;
}

static int ref_expired(const struct ref_entry *e, uint64_t now) {
    return e->updated <= now && now - e->updated > TTL_S;
}

static int ref_top_of(const struct ref_entry *e) {
    int best = -1;
    double bs = 0;
    for (int k = 0; k < SLOT_MAX; k++) {
        const struct ref_slot *sl = &e->slot[k];
        if (sl->s == 0) continue;
        double sc = ((double)sl->s + 1.0) / ((double)sl->n + 2.0) - sl->ewma / 1e7;
        if (best < 0 || sc > bs) { best = k; bs = sc; }
    }
    return best;
}

static int ref_most_tried(const struct ref_entry *e) {
    int best = -1;
    for (int k = 0; k < SLOT_MAX; k++) {
        if (e->slot[k].n > 0 && (best < 0 || e->slot[k].n > e->slot[best].n)) best = k;
    }
    return best;
}

static int ref_current_route(const struct ref_mem *m, const struct ref_entry *e) {
    char suf[32];
    int sl = snprintf(suf, sizeof suf, "|route:%s", m->token);
    size_t kl = strlen(e->key);
    return kl >= (size_t)sl && strcmp(e->key + kl - (size_t)sl, suf) == 0 ? sl : 0;
}

static int ref_shared_global(const struct ref_mem *m, const struct ref_entry *e) {
    const char *k = strncmp(e->key, "quic|", 5) == 0 ? e->key + 5 : e->key;
    return strncmp(k, "global|", 7) == 0 && ref_current_route(m, e) == (int)strlen(k + 6);
}

static int ref_held(struct ref_entry *const *keep, int nkeep, const struct ref_entry *e) {
    for (int i = 0; i < nkeep; i++) if (keep[i] == e) return 1;
    return 0;
}

static struct ref_entry *ref_get_or_add(struct ref_mem *m, const char *key, uint64_t now,
                                        struct ref_entry *const *keep, int nkeep) {
    uint32_t h = ref_fnv(key);
    struct ref_entry *e = ref_find(m, key, h);
    if (e) return e;
    int idx = -1;
    if (m->count < m->max) {
        idx = m->count;
    } else {
        for (int i = 0; i < m->max; i++) {
            if (!ref_held(keep, nkeep, m->ent[i]) && !ref_shared_global(m, m->ent[i]) &&
                (idx < 0 || m->ent[i]->updated < m->ent[idx]->updated)) {
                idx = i;
            }
        }
        if (idx < 0) return NULL;
    }
    struct ref_entry *ne;
    if (m->count < m->max) {
        ne = &g_ref_pool[m->use_count++];
        if (m->use_count > REF_MAX_ENTRIES) return NULL;
        m->count++;
    } else {
        ne = m->ent[idx];
        uint32_t oh = ne->hash;
        uint32_t ob = oh & (uint32_t)(m->nbuckets - 1);
        int *p = &m->buckets[ob];
        while (*p != idx) p = &m->ent[*p]->next;
        *p = ne->next;
    }
    memset(ne, 0, sizeof *ne);
    snprintf(ne->key, sizeof ne->key, "%s", key);
    ne->hash = h;
    ne->updated = now;
    uint32_t b = h & (uint32_t)(m->nbuckets - 1);
    ne->next = m->buckets[b];
    m->buckets[b] = idx;
    m->ent[idx] = ne;
    return ne;
}

static void ref_add_host(struct ref_entry *e, const char *hostkey) {
    for (int i = 0; i < e->nhosts; i++) if (strcmp(e->hosts[i], hostkey) == 0) return;
    if (e->nhosts < 8) snprintf(e->hosts[e->nhosts++], 96, "%s", hostkey);
}

static void ref_afresh(struct ref_entry *e) {
    memset(e->slot, 0, sizeof e->slot);
    memset(e->hosts, 0, sizeof e->hosts);
    e->nhosts = 0;
    e->switched = 0;
    e->last_loser = 0;
    e->loser_run = 0;
}

static int ref_has_win(const struct ref_entry *e, uint64_t now) {
    return e && !ref_expired(e, now) && ref_top_of(e) >= 0;
}

static void ref_live_verdict(struct ref_entry *e, uint8_t id, int success, int was_ok) {
    if (!success && was_ok) {
        e->loser_run = e->last_loser != id + 1 ? 1
                       : e->loser_run < UINT8_MAX ? (uint8_t)(e->loser_run + 1) : UINT8_MAX;
        e->last_loser = (uint8_t)(id + 1);
    } else if (success && e->last_loser == id + 1) {
        e->loser_run = 0;
    }
}

static void ref_record(struct ref_mem *m, int proto, const char *sni, int id, int success,
                       uint32_t latency_ms, const char *reason, uint64_t now_s, int levels,
                       int live) {
    char host[254];
    ref_norm(sni, host);
    char k[3][288];
    char hostkey[96];
    int kn = 0;
    ref_keys(m, proto, host, k, &kn, hostkey);
    int named = ref_host_ok(host);
    if (!success && levels > 1 && !ref_has_win(ref_find(m, k[0], ref_fnv(k[0])), now_s)) levels = 1;
    if (levels < kn) kn = levels;
    struct ref_entry *he = live ? ref_get_or_add(m, k[0], now_s, NULL, 0) : NULL;
    if (he) {
        ref_live_verdict(he, (uint8_t)id, success, strcmp(he->slot[id].reason, "ok") == 0);
    }
    struct ref_entry *touched[3];
    int nt = 0;
    for (int i = 0; i < kn; i++) {
        struct ref_entry *e = ref_get_or_add(m, k[i], now_s, touched, nt);
        if (!e) continue;
        touched[nt++] = e;
        if (ref_expired(e, now_s)) ref_afresh(e);
        int before = ref_top_of(e);
        struct ref_slot *sl = &e->slot[id];
        sl->n++;
        if (success) {
            sl->s++;
            sl->ewma = sl->ewma == 0 ? (double)latency_ms : 0.8 * sl->ewma + 0.2 * (double)latency_ms;
        }
        if (reason) snprintf(sl->reason, sizeof sl->reason, "%s", reason);
        if (now_s > e->updated) e->updated = now_s;
        ref_add_host(e, hostkey);
        if (ref_top_of(e) != before) e->switched = now_s;
        if (i == 0 && named) e->pending = 1;
        if (i == 0 && success) e->fb_silent = 0;
    }
}

static int ref_epoch(struct ref_mem *m, const char *token) {
    if (!token || !*token || strlen(token) > POLICY_TOKEN_MAX) return 0;
    if (strcmp(m->token, token) == 0) return 0;
    snprintf(m->token, sizeof m->token, "%s", token);
    for (int i = 0; i < m->count; i++) {
        if (m->ent[i]->fb_silent) m->ent[i]->pending = 1;
        m->ent[i]->fb_silent = 0;
    }
    return 1;
}

static void ref_clear(struct ref_mem *m) {
    m->count = 0;
    for (int i = 0; i < m->nbuckets; i++) m->buckets[i] = -1;
}

static double ref_weight(struct ref_mem *m, int proto, const char *host, int id, uint64_t now) {
    char k[3][288];
    char hostkey[96];
    int kn = 0;
    ref_keys(m, proto, host, k, &kn, hostkey);
    for (int i = 0; i < kn; i++) {
        struct ref_entry *e = ref_find(m, k[i], ref_fnv(k[i]));
        if (!e || e->slot[id].n == 0 || ref_expired(e, now)) continue;
        const struct ref_slot *sl = &e->slot[id];
        int is_parent = i > 0 && i < kn - 1;
        if (is_parent && !(e->nhosts >= 3 && sl->s >= 8)) continue;
        return ((double)sl->s + 1.0) / ((double)sl->n + 2.0) - i * 0.03 - sl->ewma / 1e7;
    }
    return 0.5;
}

static int ref_rank(struct ref_mem *m, int proto, const char *sni, uint64_t now, int *out) {
    char host[254];
    ref_norm(sni, host);
    char k[3][288];
    char hostkey[96];
    int kn = 0;
    ref_keys(m, proto, host, k, &kn, hostkey);
    const struct ref_entry *he = ref_find(m, k[0], ref_fnv(k[0]));
    if (he && ref_expired(he, now)) he = NULL;
    double w[SLOT_MAX];
    int lost[SLOT_MAX];
    for (int id = 0; id < SLOT_MAX; id++) {
        w[id] = ref_weight(m, proto, host, id, now);
        lost[id] = he && he->slot[id].n > 0 && he->slot[id].s == 0;
    }
    int n = 0;
    for (int id = 0; id < SLOT_MAX; id++) {
        int j = n++;
        while (j > 0 && (lost[out[j - 1]] > lost[id] ||
                         (lost[out[j - 1]] == lost[id] && w[out[j - 1]] < w[id]))) {
            out[j] = out[j - 1];
            j--;
        }
        out[j] = id;
    }
    return n;
}

static int ref_learned(struct ref_mem *m, int proto, const char *sni, uint64_t now) {
    char host[254];
    ref_norm(sni, host);
    char k[3][288];
    char hostkey[96];
    int kn = 0;
    ref_keys(m, proto, host, k, &kn, hostkey);
    const struct ref_entry *e = ref_find(m, k[0], ref_fnv(k[0]));
    if (e && ref_expired(e, now)) e = NULL;
    int top = proto == POL_PROTO_QUIC ? 24 : SLOT_MAX - 1;
    int best = -1;
    double bs = 0;
    for (int id = 0; e && id <= top; id++) {
        const struct ref_slot *sl = &e->slot[id];
        if (sl->s == 0 || strcmp(sl->reason, "ok") != 0) continue;
        double sc = ((double)sl->s + 1.0) / ((double)sl->n + 2.0) - sl->ewma / 1e7;
        if (best < 0 || sc > bs) { best = id; bs = sc; }
    }
    return best;
}

static int ref_sweep(struct ref_mem *m, int proto, const char *sni, uint64_t now, int *order) {
    char host[254];
    ref_norm(sni, host);
    char k[3][288];
    char hostkey[96];
    int kn = 0;
    ref_keys(m, proto, host, k, &kn, hostkey);
    static int ranked[SLOT_MAX];
    static int all[SLOT_MAX];
    static int placed[SLOT_MAX];
    (void)ref_rank(m, proto, host, now, ranked);
    const struct ref_entry *e = ref_find(m, k[0], ref_fnv(k[0]));
    if (e && ref_expired(e, now)) e = NULL;
    const struct ref_slot *sl = e ? e->slot : NULL;
    int lead = -1, demoted = -1;
    if (sl && e->last_loser) {
        if (e->loser_run >= 2) demoted = e->last_loser - 1;
        else lead = e->last_loser - 1;
    }
    memset(placed, 0, sizeof placed);
    int n = 0;
    if (lead >= 0 && lead < SLOT_MAX && sl[lead].s > 0) {
        all[n++] = lead;
        placed[lead] = 1;
    }
    int t1 = n;
    for (int id = 0; id < SLOT_MAX; id++) {
        if (placed[id] || !sl || sl[id].s == 0 || id == demoted) continue;
        double sc = ((double)sl[id].s + 1.0) / ((double)sl[id].n + 2.0) - sl[id].ewma / 1e7;
        int j = n++;
        while (j > t1) {
            const struct ref_slot *ps = &sl[all[j - 1]];
            double psc = ((double)ps->s + 1.0) / ((double)ps->n + 2.0) - ps->ewma / 1e7;
            if (psc >= sc) break;
            all[j] = all[j - 1];
            j--;
        }
        all[j] = id;
        placed[id] = 1;
    }
    if (!placed[0] && demoted != 0 && !(sl && sl[0].n > 0 && sl[0].s == 0)) {
        all[n++] = 0;
        placed[0] = 1;
    }
    for (int i = 0; i < SLOT_MAX; i++) {
        int id = ranked[i];
        if (placed[id] || (sl && sl[id].n != 0)) continue;
        all[n++] = id;
        placed[id] = 1;
    }
    for (int i = 0; i < SLOT_MAX; i++) {
        if (!placed[ranked[i]]) all[n++] = ranked[i];
    }
    int kout = 0;
    int ncat = proto == POL_PROTO_QUIC ? 24 : 45;
    for (int i = 0; i < n; i++) {
        if (all[i] <= ncat) order[kout++] = all[i];
    }
    return kout;
}

static int ref_peek(struct ref_mem *m, int proto, const char *sni, int id, uint64_t now, double *sc) {
    char host[254];
    ref_norm(sni, host);
    sc[0] = ref_weight(m, proto, host, id, now);
    return 0;
}

static int ref_closed(struct ref_mem *m, const char *sni, uint64_t now) {
    char host[254];
    ref_norm(sni, host);
    char k[3][288];
    char hostkey[96];
    int kn = 0;
    ref_keys(m, POL_PROTO_QUIC, host, k, &kn, hostkey);
    struct ref_entry *e = ref_find(m, k[0], ref_fnv(k[0]));
    if (!e) return 0;
    if (e->fb_silent) return 1;
    if (ref_expired(e, now)) return 0;
    for (int id = 0; id <= 24; id++) {
        if (e->slot[id].n == 0 || e->slot[id].s != 0) return 0;
    }
    return 1;
}

static int ref_fb_silent_on(struct ref_mem *m, const char *sni) {
    char host[254];
    ref_norm(sni, host);
    char k[3][288];
    char hostkey[96];
    int kn = 0;
    ref_keys(m, POL_PROTO_QUIC, host, k, &kn, hostkey);
    struct ref_entry *e = ref_find(m, k[0], ref_fnv(k[0]));
    return e && e->fb_silent;
}

static void ref_fb_silent_set(struct ref_mem *m, const char *sni, uint64_t now) {
    char host[254];
    ref_norm(sni, host);
    char k[3][288];
    char hostkey[96];
    int kn = 0;
    ref_keys(m, POL_PROTO_QUIC, host, k, &kn, hostkey);
    struct ref_entry *e = ref_find(m, k[0], ref_fnv(k[0]));
    if (!e && m->count < m->max) e = ref_get_or_add(m, k[0], now, NULL, 0);
    if (e && !e->fb_silent) { e->fb_silent = 1; e->pending = 1; }
}

static void ref_fb_silent_reset(struct ref_mem *m) {
    for (int i = 0; i < m->count; i++) {
        if (m->ent[i]->fb_silent) m->ent[i]->pending = 1;
        m->ent[i]->fb_silent = 0;
    }
}

static int ref_act_key(int proto, const char *sni, char *out, size_t cap) {
    char host[254];
    ref_norm(sni, host);
    snprintf(out, cap, "%s%s", ref_prefix(proto), host);
    return 0;
}

static int ref_acquire(struct ref_mem *m, int proto, const char *sni) {
    char key[264];
    ref_act_key(proto, sni, key, sizeof key);
    int slot = -1, free_slot = -1;
    for (int i = 0; i < 64; i++) {
        if (m->act[i].n > 0) {
            if (strcmp(m->act[i].key, key) == 0) slot = i;
        } else if (free_slot < 0) free_slot = i;
    }
    int cur = slot >= 0 ? m->act[slot].n : 0;
    if (cur < m->max_conc && m->total < m->max_conc * 16) {
        if (slot < 0) slot = free_slot;
        if (slot >= 0) {
            if (cur == 0) snprintf(m->act[slot].key, sizeof m->act[slot].key, "%s", key);
            m->act[slot].n++;
            m->total++;
            return 1;
        }
    }
    return 0;
}

static void ref_release(struct ref_mem *m, int proto, const char *sni) {
    char key[264];
    ref_act_key(proto, sni, key, sizeof key);
    for (int i = 0; i < 64; i++) {
        if (m->act[i].n > 0 && strcmp(m->act[i].key, key) == 0) {
            m->act[i].n--;
            m->total--;
            break;
        }
    }
}

static int ref_listed(struct ref_mem *m, const struct ref_entry *e, uint64_t now,
                      char host[254], int *proto, int *id, uint32_t *wins, uint32_t *losses,
                      uint64_t *at, int *closed) {
    int sl = ref_current_route(m, e);
    int p = strncmp(e->key, "quic|", 5) == 0 ? POL_PROTO_QUIC : POL_PROTO_TCP;
    size_t pl = p == POL_PROTO_QUIC ? 5u : 0u;
    if (strncmp(e->key + pl, "host:", 5) != 0 || !sl || ref_expired(e, now)) return 0;
    size_t kl = strlen(e->key);
    if (kl < pl + 5u + (size_t)sl) return 0;
    size_t hl = kl - pl - 5u - (size_t)sl;
    if (hl == 0 || hl > POLICY_HOST_MAX) return 0;
    memcpy(host, e->key + pl + 5u, hl);
    host[hl] = 0;
    int tid = ref_top_of(e);
    if (tid < 0) tid = ref_most_tried(e);
    if (tid < 0 || !ref_host_ok(host)) return 0;
    *proto = p;
    *id = tid;
    *wins = e->slot[tid].s;
    uint64_t total = 0;
    if (e->slot[tid].s) {
        *losses = e->slot[tid].n - e->slot[tid].s;
    } else {
        for (int k = 0; k < SLOT_MAX; k++) total += e->slot[k].n;
        *losses = total > UINT32_MAX ? UINT32_MAX : (uint32_t)total;
    }
    *at = e->slot[tid].s ? e->switched : e->updated;
    if (closed) {
        int c = 0;
        if (p == POL_PROTO_QUIC) {
            if (e->fb_silent) c = 1;
            else if (!ref_expired(e, now)) {
                c = 1;
                for (int k = 0; k <= 24; k++) {
                    if (e->slot[k].n == 0 || e->slot[k].s != 0) { c = 0; break; }
                }
            }
        }
        *closed = c;
    }
    return 1;
}

static size_t ref_recent(struct ref_mem *m, char hosts[][254], int *protos, int *ids,
                         uint32_t *wins, uint32_t *losses, uint64_t *ats, int *closeds, size_t cap,
                         uint64_t now) {
    static const struct ref_entry *pick[256];
    if (cap > 256) cap = 256;
    size_t n = 0;
    for (int i = 0; i < m->count; i++) {
        const struct ref_entry *e = m->ent[i];
        if (!ref_listed(m, e, now, hosts[0], protos, ids, wins, losses, ats, closeds)) continue;
        if (n == cap && e->updated <= pick[n - 1]->updated) continue;
        size_t j = n < cap ? n++ : n - 1;
        while (j > 0 && pick[j - 1]->updated < e->updated) {
            pick[j] = pick[j - 1];
            j--;
        }
        pick[j] = e;
    }
    for (size_t i = 0; i < n; i++) {
        (void)ref_listed(m, pick[n - 1 - i], now, hosts[i], &protos[i], &ids[i], &wins[i],
                         &losses[i], &ats[i], &closeds[i]);
    }
    return n;
}

static size_t ref_take_changed(struct ref_mem *m, char hosts[][254], int *protos, int *ids,
                               uint32_t *wins, uint32_t *losses, uint64_t *ats, int *closeds,
                               size_t cap, uint64_t now) {
    size_t n = 0;
    for (int i = 0; i < m->count; i++) {
        struct ref_entry *e = m->ent[i];
        if (!e->pending) continue;
        if (n == cap) break;
        e->pending = 0;
        if (ref_listed(m, e, now, hosts[n], &protos[n], &ids[n], &wins[n], &losses[n], &ats[n],
                       &closeds[n])) {
            n++;
        }
    }
    return n;
}

/* ---- policy test scaffolding -------------------------------------------- */

#define N_TCP 46
#define N_QUIC 25
#define N_CAND (N_TCP + N_QUIC)

static struct pol_candidate_desc g_desc[N_CAND];
static uint8_t g_id_tcp[N_TCP][16];
static uint8_t g_id_quic[N_QUIC][16];
static uint16_t g_slot_to_cand_tcp[N_TCP];
static uint16_t g_slot_to_cand_quic[N_QUIC];
static uint16_t g_cand_to_slot[N_CAND];

static void build_d1_candidates(void) {
    /* Deliberately shuffle descriptor array order (reverse interleaved) to
     * prove runtime order is computed by policy from legacy slots, not input
     * descriptor array order. */
    static int order[N_CAND];
    int k = 0;
    int ti = N_TCP - 1, qi = N_QUIC - 1;
    while (ti >= 0 || qi >= 0) {
        if (ti >= 0) order[k++] = ti--;
        if (qi >= 0) order[k++] = 100 + qi--;
    }
    memset(g_desc, 0, sizeof g_desc);
    for (int i = 0; i < N_CAND; i++) {
        int code = order[i];
        int is_quic = code >= 100;
        int slot = is_quic ? code - 100 : code;
        const char *name;
        const uint8_t *id;
        uint16_t id_len;
        if (is_quic) {
            snprintf((char *)g_id_quic[slot], 16, "q1:%02d", slot);
            name = "quic";
            id = g_id_quic[slot];
            id_len = (uint16_t)strlen((const char *)id);
            g_slot_to_cand_quic[slot] = (uint16_t)i;
            g_cand_to_slot[i] = (uint16_t)slot;
        } else {
            snprintf((char *)g_id_tcp[slot], 16, "t1:%02d", slot);
            name = "tcp";
            id = g_id_tcp[slot];
            id_len = (uint16_t)strlen((const char *)id);
            g_slot_to_cand_tcp[slot] = (uint16_t)i;
            g_cand_to_slot[i] = (uint16_t)slot;
        }
        uint8_t flags = POL_CAND_CAN_PLAY | POL_CAND_CAN_PROBE;
        if (slot == 0) flags |= POL_CAND_PLAIN;
        pol_candidate_desc_init(&g_desc[i], id, id_len, name, POL_ENGINE_D1,
                                is_quic ? POL_PROTO_BIT_QUIC : POL_PROTO_BIT_TCP, (int16_t)slot,
                                1, flags, &g_desc[i]);
    }
}

static void policy_record_slot(struct pol_ctx *p, int proto, const char *host, int slot,
                               int success, uint32_t lat, const char *reason, uint64_t now,
                               int levels, int live) {
    struct pol_candidate_ref c;
    uint16_t ci = proto == POL_PROTO_QUIC ? g_slot_to_cand_quic[slot] : g_slot_to_cand_tcp[slot];
    pol_candidate_ref_at(p, ci, &c);
    (void)pol_record(p, (uint8_t)proto, host, &c, success, lat, reason, now, levels, live);
}

static int policy_order_slots(struct pol_ctx *p, int proto, const char *host, uint64_t now,
                              int *slots) {
    static struct pol_candidate_ref refs[SLOT_MAX];
    size_t n = pol_rank(p, (uint8_t)proto, host, now, refs, SLOT_MAX);
    for (size_t i = 0; i < n; i++) slots[i] = g_cand_to_slot[refs[i].index];
    return (int)n;
}

static int policy_sweep_slots(struct pol_ctx *p, int proto, const char *host, uint64_t now,
                              int *slots) {
    static struct pol_candidate_ref refs[SLOT_MAX];
    int n = pol_sweep_plan(p, (uint8_t)proto, host, now, 1, 1, 0, refs, SLOT_MAX);
    for (int i = 0; i < n; i++) slots[i] = g_cand_to_slot[refs[i].index];
    return n;
}

static int policy_learned_slot(struct pol_ctx *p, int proto, const char *host, uint64_t now) {
    struct pol_candidate_ref c;
    int got = pol_learned(p, (uint8_t)proto, host, now, &c);
    if (got != 1) return -1;
    return g_cand_to_slot[c.index];
}

static const char *const g_hosts[] = {
    "x.com", "a.example.com", "www.example.com", "b.example.com", "news.other.org",
    "sub.x.com", "mix.example.com", "q.example.com", "single", "www.example.org",
};
#define N_HOSTS ((int)(sizeof g_hosts / sizeof g_hosts[0]))

static const char *const g_loss_reasons[] = {
    "reset", "alert", "rst", "silent", "icmp", "play", "deadline", "bad", "timeout", "connect",
};
#define N_LOSS_REASONS ((int)(sizeof g_loss_reasons / sizeof g_loss_reasons[0]))

static uint64_t g_rng = UINT64_C(0x9e3779b97f4a7c15);
static uint32_t rnd32(void) {
    g_rng ^= g_rng << 13;
    g_rng ^= g_rng >> 7;
    g_rng ^= g_rng << 17;
    return (uint32_t)(g_rng >> 16);
}

static int double_bits_eq(double a, double b) { return memcmp(&a, &b, sizeof a) == 0; }

static int g_rorder[SLOT_MAX], g_porder[SLOT_MAX], g_rfiltered[SLOT_MAX];
static int g_rs[SLOT_MAX], g_ps[SLOT_MAX];

static void compare_state(struct pol_ctx *p, struct ref_mem *rm, uint64_t now, const char *ctx,
                          int check_rows) {
    char tag[160];
    int ok_double = 1, ok_rank = 1, ok_learned = 1, ok_sweep = 1;
    for (int pi = 0; pi < 2; pi++) {
        int nslots = pi == POL_PROTO_QUIC ? N_QUIC : N_TCP;
        for (int hi = 0; hi < N_HOSTS; hi++) {
            const char *host = g_hosts[hi];
            for (int s = 0; s < nslots; s++) {
                /* reference slots for TCP use 0..45; QUIC also uses
                 * legacy slot index 0..45 internally with 25..45 untouched */
                double a = 0, b = 0;
                ref_peek(rm, pi, host, s, now, &a);
                uint16_t ci = pi == POL_PROTO_QUIC ? g_slot_to_cand_quic[s] : g_slot_to_cand_tcp[s];
                if (pi == POL_PROTO_QUIC) {
                    /* map QUIC slot 0..24 to reference id 0..24 */
                } else {
                    (void)ci;
                }
                if (pol_peek(p, (uint8_t)pi, host, ci, now, &b) != POL_OK ||
                    !double_bits_eq(a, b)) {
                    ok_double = 0;
                }
            }
            ref_rank(rm, pi, host, now, g_rorder);
            int pn = policy_order_slots(p, pi, host, now, g_porder);
            int rn = pi == POL_PROTO_QUIC ? N_QUIC : N_TCP;
            int rfn = 0;
            for (int i = 0; i < SLOT_MAX; i++) {
                if (g_rorder[i] < rn) g_rfiltered[rfn++] = g_rorder[i];
            }
            if (pn != rfn) ok_rank = 0;
            for (int i = 0; i < rfn && i < pn; i++) {
                if (g_rfiltered[i] != g_porder[i]) ok_rank = 0;
            }
            if (policy_learned_slot(p, pi, host, now) != ref_learned(rm, pi, host, now)) {
                ok_learned = 0;
            }
            int rsn = ref_sweep(rm, pi, host, now, g_rs);
            int psn = policy_sweep_slots(p, pi, host, now, g_ps);
            if (rsn != psn) ok_sweep = 0;
            for (int i = 0; i < rsn && i < psn; i++) {
                if (g_rs[i] != g_ps[i]) ok_sweep = 0;
            }
            if (pol_closed_quic(p, host, now) != ref_closed(rm, host, now)) {
                snprintf(tag, sizeof tag, "%s closed_quic %s", ctx, host);
                check(tag, ref_closed(rm, host, now), pol_closed_quic(p, host, now));
            }
            if (pol_fb_silent_on(p, host) != ref_fb_silent_on(rm, host)) {
                snprintf(tag, sizeof tag, "%s fb_silent_on %s", ctx, host);
                check(tag, ref_fb_silent_on(rm, host), pol_fb_silent_on(p, host));
            }
        }
    }
    snprintf(tag, sizeof tag, "%s peek bitwise equal", ctx);
    check(tag, 1, ok_double);
    snprintf(tag, sizeof tag, "%s rank order equal", ctx);
    check(tag, 1, ok_rank);
    snprintf(tag, sizeof tag, "%s learned equal", ctx);
    check(tag, 1, ok_learned);
    snprintf(tag, sizeof tag, "%s sweep order equal", ctx);
    check(tag, 1, ok_sweep);
    if (check_rows) {
        static struct pol_mem_row prow[64];
        static char rhost[64][254];
        static int rproto[64], rid[64], rclosed[64];
        static uint32_t rwins[64], rloss[64];
        static uint64_t rat[64];
        size_t pn = pol_take_changed(p, prow, 64, now);
        size_t rn = ref_take_changed(rm, rhost, rproto, rid, rwins, rloss, rat, rclosed, 64, now);
        int ok = pn == rn;
        for (size_t i = 0; i < pn && i < rn && ok; i++) {
            if (strcmp(prow[i].host, rhost[i]) != 0 || prow[i].proto != rproto[i] ||
                prow[i].engine != POL_ENGINE_D1 || prow[i].has_legacy_slot != 1u ||
                prow[i].legacy_slot != rid[i] || prow[i].wins != rwins[i] ||
                prow[i].losses != rloss[i] || prow[i].at != rat[i] ||
                prow[i].closed != rclosed[i]) {
                ok = 0;
            }
        }
        snprintf(tag, sizeof tag, "%s take_changed rows equal", ctx);
        check(tag, 1, ok);
        pn = pol_card_rows(p, prow, 64, 64, now);
        rn = ref_recent(rm, rhost, rproto, rid, rwins, rloss, rat, rclosed, 64, now);
        ok = pn == rn;
        for (size_t i = 0; i < pn && i < rn && ok; i++) {
            if (strcmp(prow[i].host, rhost[i]) != 0 || prow[i].proto != rproto[i] ||
                prow[i].legacy_slot != rid[i] || prow[i].wins != rwins[i] ||
                prow[i].losses != rloss[i] || prow[i].at != rat[i] ||
                prow[i].closed != rclosed[i]) {
                ok = 0;
            }
        }
        snprintf(tag, sizeof tag, "%s card rows equal", ctx);
        check(tag, 1, ok);
    }
}

static struct pol_ctx *open_policy(uint32_t max_entries) {
    struct pol_ctx *p = NULL;
    struct pol_open_opts opts;
    char why[256];
    memset(&opts, 0, sizeof opts);
    opts.cand = g_desc;
    opts.ncand = N_CAND;
    opts.now_s = 0;
    opts.max_entries = max_entries;
    int rc = pol_open_opts(&p, &opts, why, sizeof why);
    check("open policy", POL_OK, rc);
    if (rc != POL_OK) {
        printf("open failed: %s\n", why);
        return NULL;
    }
    return p;
}

/* ---- test scenarios ----------------------------------------------------- */

static void golden_like_trace(void) {
    static struct ref_mem rm;
    ref_reset(&rm, 64);
    ref_epoch(&rm, "wan1");
    struct pol_ctx *p = open_policy(64);
    if (!p) return;
    check("epoch wan1 changed", 1, pol_epoch_token(p, "wan1"));
    uint64_t base = UINT64_C(1760000000);
    struct feed_step {
        int proto, slot, ok;
        uint32_t lat;
        const char *host, *why;
        uint64_t dt;
    };
    const struct feed_step steps[] = {
        {POL_PROTO_TCP, 1, 1, 100, "www.example.com", "ok", 1},
        {POL_PROTO_TCP, 6, 1, 200, "www.example.com", "ok", 2},
        {POL_PROTO_TCP, 1, 1, 150, "www.example.com", "ok", 3},
        {POL_PROTO_TCP, 3, 0, 0, "www.example.com", "reset", 4},
        {POL_PROTO_TCP, 6, 0, 0, "www.example.com", "silent", 5},
        {POL_PROTO_TCP, 8, 1, 40, "www.example.com", "ok", 6},
        {POL_PROTO_TCP, 1, 1, 120, "a.example.com", "ok", 7},
        {POL_PROTO_TCP, 6, 1, 80, "b.example.com", "ok", 8},
        {POL_PROTO_TCP, 9, 1, 50, "news.other.org", "ok", 9},
        {POL_PROTO_QUIC, 8, 1, 0, "www.example.com", "ok", 10},
        {POL_PROTO_QUIC, 8, 1, 0, "www.example.com", "ok", 11},
        {POL_PROTO_QUIC, 4, 0, 0, "www.example.com", "silent", 12},
    };
    size_t ns = sizeof steps / sizeof steps[0];
    for (size_t i = 0; i < ns; i++) {
        uint64_t t = base + steps[i].dt;
        /* live=0 reproduces the loaded-from-.desync state where runtime
         * fields (last_loser/loser_run/fb_silent) are zeroed; formulas/stats
         * are otherwise identical. */
        ref_record(&rm, steps[i].proto, steps[i].host, steps[i].slot, steps[i].ok, steps[i].lat,
                   steps[i].why, t, 3, 0);
        policy_record_slot(p, steps[i].proto, steps[i].host, steps[i].slot, steps[i].ok,
                           steps[i].lat, steps[i].why, t, 3, 0);
    }
    uint64_t now = base + 7200;
    check("golden learned TCP slot 1", 1, policy_learned_slot(p, POL_PROTO_TCP, "www.example.com", now));
    check("golden learned QUIC slot 8", 8, policy_learned_slot(p, POL_PROTO_QUIC, "www.example.com", now));
    int order[SLOT_MAX];
    policy_order_slots(p, POL_PROTO_TCP, "fresh.example.com", now, order);
    const int fresh_tcp[8] = {1, 8, 9, 6, 0, 2, 4, 5};
    check_mem("fresh TCP rank prefix", fresh_tcp, order, sizeof fresh_tcp);
    policy_order_slots(p, POL_PROTO_QUIC, "fresh.example.com", now, order);
    const int fresh_quic[8] = {8, 0, 1, 2, 3, 5, 6, 7};
    check_mem("fresh QUIC rank prefix", fresh_quic, order, sizeof fresh_quic);
    int sweep[SLOT_MAX];
    policy_sweep_slots(p, POL_PROTO_TCP, "www.example.com", now, sweep);
    const int www_sweep[8] = {1, 8, 6, 0, 9, 2, 4, 5};
    check_mem("www TCP sweep prefix", www_sweep, sweep, sizeof www_sweep);
    policy_sweep_slots(p, POL_PROTO_TCP, "fresh.example.com", now, sweep);
    const int fresh_sweep[8] = {0, 1, 8, 9, 6, 2, 4, 5};
    check_mem("fresh TCP sweep prefix", fresh_sweep, sweep, sizeof fresh_sweep);
    compare_state(p, &rm, now, "golden-like", 1);
    check("epoch wan2 changed", 1, pol_epoch_token(p, "wan2"));
    ref_epoch(&rm, "wan2");
    check("new route no learned", -1, policy_learned_slot(p, POL_PROTO_TCP, "www.example.com", now));
    int neutral[SLOT_MAX];
    policy_order_slots(p, POL_PROTO_TCP, "www.example.com", now, neutral);
    int want_neutral[SLOT_MAX];
    for (int i = 0; i < SLOT_MAX; i++) want_neutral[i] = i;
    check_mem("new route neutral order", want_neutral, neutral, sizeof neutral);
    compare_state(p, &rm, now, "epoch-wan2", 0);
    check("epoch wan1 return", 1, pol_epoch_token(p, "wan1"));
    ref_epoch(&rm, "wan1");
    check("wan1 restores slot 1", 1, policy_learned_slot(p, POL_PROTO_TCP, "www.example.com", now));
    compare_state(p, &rm, now, "epoch-wan1", 0);
    pol_free(p);
}

static void scripted_eviction_and_ttl(void) {
    static struct ref_mem rm;
    ref_reset(&rm, 8);
    struct pol_ctx *p = open_policy(8);
    if (!p) return;
    uint64_t t = 1000;
    const char *hosts[] = {"a.example.com", "b.example.com", "c.example.com", "d.example.com",
                           "e.example.com", "f.example.com", "g.example.com", "h.example.com",
                           "i.example.com", "j.example.com"};
    for (int i = 0; i < 10; i++) {
        ref_record(&rm, POL_PROTO_TCP, hosts[i], 3, 1, 10, "ok", t + (uint64_t)i, 3, 1);
        policy_record_slot(p, POL_PROTO_TCP, hosts[i], 3, 1, 10, "ok", t + (uint64_t)i, 3, 1);
    }
    compare_state(p, &rm, t + 50, "eviction-small", 1);
    ref_record(&rm, POL_PROTO_TCP, "parent.example.com", 5, 0, 0, "reset", t + 100, 3, 1);
    policy_record_slot(p, POL_PROTO_TCP, "parent.example.com", 5, 0, 0, "reset", t + 100, 3, 1);
    compare_state(p, &rm, t + 150, "eviction-after-loss", 0);
    /* TTL boundary: at TTL still counts, past TTL expired; clock behind keeps */
    uint64_t base = 5000;
    ref_record(&rm, POL_PROTO_TCP, "ttl.example.com", 7, 1, 40, "ok", base, 3, 1);
    policy_record_slot(p, POL_PROTO_TCP, "ttl.example.com", 7, 1, 40, "ok", base, 3, 1);
    compare_state(p, &rm, base + TTL_S, "ttl-boundary", 0);
    compare_state(p, &rm, base + TTL_S + 1, "ttl-expired", 0);
    compare_state(p, &rm, base - 10, "ttl-clock-behind", 0);
    pol_free(p);
}

static void stream_decisions_differential(void) {
    static struct ref_mem rm;
    ref_reset(&rm, 64);
    struct pol_ctx *p = open_policy(64);
    if (!p) return;
    pol_epoch_token(p, "wan1");
    ref_epoch(&rm, "wan1");
    uint64_t t = 20000;
    for (int flow = 0; flow < 60; flow++) {
        int proto = (rnd32() & 1u) ? POL_PROTO_QUIC : POL_PROTO_TCP;
        const char *host = g_hosts[rnd32() % (uint32_t)N_HOSTS];
        char hn[254];
        ref_norm(host, hn);
        int probe_expected = ref_acquire(&rm, proto, hn);
        int rorder[SLOT_MAX];
        int rn = ref_rank(&rm, proto, hn, t, rorder);
        int rn_cat = proto == POL_PROTO_QUIC ? N_QUIC : N_TCP;
        (void)rn;
        struct pol_stream st;
        int rc = pol_stream_begin(p, (uint8_t)proto, host, t, 0, 0, NULL, 0, &st);
        char tag[96];
        snprintf(tag, sizeof tag, "flow %d begin", flow);
        check(tag, POL_OK, rc);
        check("flow probe permit", probe_expected, st.probe);
        int rattempts = probe_expected ? (int)POLICY_CAT_MAX_ATTEMPTS : 1;
        check("flow attempts", rattempts, st.attempts);
        static struct pol_candidate_ref prefs[SLOT_MAX];
        size_t pn = pol_candidate_order(p, (uint8_t)proto, prefs, SLOT_MAX);
        check("flow order count", rn_cat, (long)pn);
        /* consume with random outcomes */
        int tried = 0, cur = 0;
        for (int step = 0; step < 8; step++) {
            struct pol_candidate_ref c;
            int got = pol_stream_next(p, &st, &c, t);
            int ref_more = tried < rattempts && cur < rn_cat;
            if (got != ref_more) {
                check("next availability", ref_more, got);
                break;
            }
            if (!got) break;
            int pslot = g_cand_to_slot[c.index];
            if (pslot != rorder[cur]) {
                check("next candidate slot", rorder[cur], pslot);
            }
            uint32_t r = rnd32() % 10u;
            if (r == 0u) {
                int src = pol_stream_skip(p, &st, &c);
                check("skip rc", POL_OK, src);
                cur++;
                continue;
            }
            struct pol_result res;
            memset(&res, 0, sizeof res);
            int success = (rnd32() % 100u) < 45u;
            uint32_t lat = rnd32() % 500u;
            const char *why = success ? "ok" : g_loss_reasons[rnd32() % (uint32_t)N_LOSS_REASONS];
            res.outcome = success ? POL_WIN : POL_TRANSPORT_FAIL;
            res.latency_ms = lat;
            snprintf(res.reason, sizeof res.reason, "%s", why);
            int vrc = pol_stream_verdict(p, &st, &c, &res, t, 0);
            check("verdict rc", POL_OK, vrc);
            ref_record(&rm, proto, host, rorder[cur], success, lat, why, t, 3, 1);
            tried++;
            cur++;
        }
        check("stream tried", tried, pol_stream_tried(&st));
        pol_stream_end(p, &st);
        pol_stream_end(p, &st); /* idempotent */
        ref_release(&rm, proto, hn);
        t += 1u + (rnd32() % 3u);
        if ((flow % 10) == 9) {
            char tag2[64];
            snprintf(tag2, sizeof tag2, "flow %d state", flow);
            compare_state(p, &rm, t, tag2, 0);
        }
    }
    compare_state(p, &rm, t, "after-flow-diff", 1);
    pol_free(p);
}

static void random_trace_differential(void) {
    static struct ref_mem rm;
    ref_reset(&rm, 64);
    struct pol_ctx *p = open_policy(64);
    if (!p) return;
    g_rng = UINT64_C(0x123456789abcdef1);
    uint64_t t = UINT64_C(1700000000);
    const char *routes[] = {"wan1", "wan2", "eth0"};
    for (int step = 0; step < 2500; step++) {
        uint32_t r = rnd32();
        if ((r % 97u) == 0u) {
            const char *tok = routes[rnd32() % 3u];
            int a = pol_epoch_token(p, tok);
            int b = ref_epoch(&rm, tok);
            check("random epoch equal", b, a);
        } else if ((r % 211u) == 0u) {
            pol_clear_begin(p, NULL);
            ref_clear(&rm);
            /* policy clear marks CLEARED / gen; reference clears memory only */
        } else if ((r % 307u) == 0u) {
            int hi = (int)(rnd32() % (uint32_t)N_HOSTS);
            int up = (int)(rnd32() & 1u);
            if (up) {
                pol_fb_silent_reset(p);
                ref_fb_silent_reset(&rm);
            } else {
                uint64_t now = t;
                pol_fb_silent_set(p, g_hosts[hi], now);
                ref_fb_silent_set(&rm, g_hosts[hi], now);
            }
        } else {
            int proto = (rnd32() & 1u) ? POL_PROTO_QUIC : POL_PROTO_TCP;
            int hi = (int)(rnd32() % (uint32_t)N_HOSTS);
            const char *host = g_hosts[hi];
            int nslots = proto == POL_PROTO_QUIC ? N_QUIC : N_TCP;
            int slot = (int)(rnd32() % (uint32_t)nslots);
            int success = (rnd32() % 100u) < 50u;
            uint32_t lat = rnd32() % 600u;
            const char *why;
            if (success) {
                why = "ok";
            } else {
                why = g_loss_reasons[rnd32() % (uint32_t)N_LOSS_REASONS];
            }
            int levels = (rnd32() % 4u) == 0u ? 1 : 3;
            int live = (rnd32() % 5u) != 0u;
            if ((r % 89u) == 0u) t += 50;
            ref_record(&rm, proto, host, slot, success, lat, why, t, levels, live);
            policy_record_slot(p, proto, host, slot, success, lat, why, t, levels, live);
            if ((r % 3u) == 0u) t += 1u + (rnd32() % 5u);
            if ((r % 401u) == 0u) t += TTL_S + 10u; /* periodic expiry jump */
        }
        if ((step % 5) == 0 || step == 2499) {
            char tag[64];
            snprintf(tag, sizeof tag, "random step %d", step);
            compare_state(p, &rm, t, tag, (step % 40) == 0);
        }
    }
    pol_free(p);
}

int main(void) {
    build_d1_candidates();
    printf("dsypolicyrefmatch: independent reference differential\n");
    golden_like_trace();
    scripted_eviction_and_ttl();
    stream_decisions_differential();
    random_trace_differential();
    return unit_done("dsypolicyrefmatch");
}
