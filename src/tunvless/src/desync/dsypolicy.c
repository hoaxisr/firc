#include "dsypolicy.h"

#include <errno.h>
#include <pthread.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "firc/regdomain.h"

/*
 * Independent Desync1-compatible policy/memory core (PR-6 WP1).
 *
 * No dsymem/dsycat/dsylearn/engine/JSON/IR code or headers are referenced.
 * The only external dependency is firc_regdomain() (the shared host parent
 * helper also used by the frozen D1 implementation).
 */

#define POL_ACT_KEY_MAX 264
#define POL_ACCT_LIVE 0u
#define POL_ACCT_SNAP 1u
#define POL_BUCKET_MIN 16u

struct pol_stat {
    double ewma;
    uint32_t s;
    uint32_t n;
    uint16_t cand;
    uint16_t reserved;
    char reason[POLICY_REASON_MAX];
};

/*
 * Entry block: fixed header (key + hosts) followed by a sparse stats array
 * allocated with stats_cap slots (stats_cap >= stat_count, stats stored sorted
 * by candidate index).  refs counts snapshot references plus the live
 * reference (live entries refs >= 1; retired entries held only by snapshots
 * have refs >= 1 and acct == POL_ACCT_SNAP).
 */
struct pol_entry {
    uint32_t hash;
    int32_t next;      /* hash bucket chain (slot index) */
    int32_t slot;      /* index in ctx->slots */
    uint32_t refs;
    uint64_t updated;
    uint64_t switched;
    uint16_t last_loser; /* candidate index + 1, 0 = none */
    uint16_t stat_count;
    uint16_t stats_cap;
    uint8_t nhosts;
    uint8_t pending;
    uint8_t fb_silent;
    uint8_t loser_run;
    uint8_t acct;
    uint8_t pad[3];
    char key[POLICY_KEY_MAX];
    char hosts[POLICY_HOSTS_MAX][POLICY_HOSTKEY_MAX];
    struct pol_stat stats[];
};

struct pol_act_slot {
    char key[POL_ACT_KEY_MAX];
    int n;
};

struct pol_intro_key {
    uint8_t used;
    uint8_t proto;
    uint8_t route_len;
    uint8_t host_len;
    uint8_t tried_n;
    uint8_t pad[3];
    uint64_t lru;
    uint64_t tried[POLICY_MAX_INTRO_IDS];
    char route[POLICY_TOKEN_MAX + 1];
    char host[POLICY_HOST_MAX + 1];
};

struct pol_lease {
    uint32_t id;
    uint32_t gen;
    uint16_t attempts;
    uint16_t tried;
    uint16_t cur;
    uint16_t order_n;
    int16_t act_slot; /* -1 when no probe permit was acquired */
    uint8_t probe;
    uint8_t stopped;
    uint8_t learned_boost;
    uint8_t has_intro;
    uint16_t intro_index;
    uint8_t proto;
    uint8_t pad;
    struct pol_lease *next;
    char host[POLICY_HOST_MAX + 1];
    uint16_t order[]; /* capacity = proto candidate count */
};

struct pol_intro_snap {
    uint8_t proto;
    uint8_t route_len;
    uint8_t host_len;
    uint8_t tried_n;
    char route[POLICY_TOKEN_MAX + 1];
    char host[POLICY_HOST_MAX + 1];
    uint64_t tried[POLICY_MAX_INTRO_IDS];
};

struct pol_ctx {
    pthread_mutex_t mu;
    const struct pol_candidate_desc *cand; /* borrowed */
    size_t ncand;
    uint16_t *order[2]; /* proto runtime base order (candidate indices) */
    size_t order_n[2];
    uint8_t *is_legacy;
    uint64_t *unavail_until_ms;
    struct pol_id_slice *baseline;
    size_t baseline_n;
    size_t max_entries;
    size_t nbuckets;
    size_t count;
    int32_t *buckets;
    struct pol_entry **slots;
    char token[POLICY_TOKEN_MAX + 1];
    uint16_t flags;
    uint8_t fallback_up;
    uint8_t p0_live_intro;
    uint8_t shutdown;
    uint8_t load_started;
    uint32_t next_lease_id;
    uint32_t gen;
    uint32_t save_gen;
    uint32_t durable_gen;
    uint32_t clear_gen;
    uint8_t clear_pending;
    uint8_t dirty;
    uint8_t save_requested;
    uint8_t save_force;
    int last_save_error;
    char last_save_why[192];
    size_t live_bytes;
    size_t snapshot_bytes;
    size_t live_cap;
    size_t snapshot_cap;
    size_t lease_count;
    size_t snapshot_count;
    size_t retired_blocks;
    struct pol_lease *leases;
    struct pol_snapshot *snapshots;
    int max_conc;
    int total_active;
    struct pol_act_slot act[POLICY_ACT_MAX];
    struct pol_intro_key intro[POLICY_MAX_INTRO_KEYS];
    uint64_t intro_tick;
    struct pol_saver_hooks hooks;
};

struct pol_snapshot {
    struct pol_ctx *owner;
    struct pol_snapshot *next;
    size_t accounted;
    size_t entry_count;
    size_t intro_count;
    size_t baseline_count;
    uint32_t gen;
    uint32_t policy_gen;
    uint16_t flags;
    uint16_t pad;
    char token[POLICY_TOKEN_MAX + 1];
    struct pol_entry **entries;
    struct pol_id_slice *baseline;
    struct pol_intro_snap *intro;
};

struct pol_keys {
    char k[POLICY_MAX_LEVELS][POLICY_KEY_MAX];
    int n;
    char hostkey[POLICY_HOSTKEY_MAX];
};

/* ---- small helpers ------------------------------------------------------ */

static void pol_seterr(char *why, size_t why_len, const char *fmt, ...) {
    if (why == NULL || why_len == 0) { return; }
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(why, why_len, fmt, ap);
    va_end(ap);
}

static void copy_str(char *dst, size_t cap, const char *src) {
    if (dst == NULL || cap == 0) { return; }
    size_t n = src != NULL ? strlen(src) : 0u;
    if (n >= cap) { n = cap - 1u; }
    if (n > 0u) { memcpy(dst, src, n); }
    dst[n] = '\0';
}

static int id_cmp(const uint8_t *a, size_t alen, const uint8_t *b, size_t blen) {
    size_t n = alen < blen ? alen : blen;
    if (n > 0u) {
        int c = memcmp(a, b, n);
        if (c != 0) { return c; }
    }
    if (alen < blen) { return -1; }
    if (alen > blen) { return 1; }
    return 0;
}

static int id_eq(const uint8_t *a, size_t alen, const uint8_t *b, size_t blen) {
    return alen == blen && (alen == 0u || memcmp(a, b, alen) == 0);
}

static uint32_t fnv_key(const char *s) {
    uint32_t h = 2166136261u;
    for (; *s != '\0'; s++) {
        h ^= (uint8_t)*s;
        h *= 16777619u;
    }
    return h;
}

/* Fairness-only 64-bit fingerprint of opaque candidate ID bytes (POLICY §5.3,
 * §7.2).  This is not a strategy identity or content hash. */
static uint64_t cand_fp(const struct pol_candidate_desc *d) {
    uint64_t h = UINT64_C(14695981039346656037);
    for (size_t i = 0; i < d->id_len; i++) {
        h ^= (uint64_t)d->id[i];
        h *= UINT64_C(1099511628211);
    }
    return h;
}

static int normalize_host(const char *s, char *out) {
    if (s == NULL || *s == '\0') { return -1; }
    size_t n = strlen(s);
    if (n > POLICY_HOST_MAX) { return -1; }
    for (size_t i = 0; i < n; i++) {
        unsigned char c = (unsigned char)s[i];
        if (c >= 'A' && c <= 'Z') { c = (unsigned char)(c + ('a' - 'A')); }
        out[i] = (char)c;
    }
    out[n] = '\0';
    return 0;
}

static int host_ok(const char *h) {
    size_t n = 0;
    for (; h[n] != '\0'; n++) {
        char c = h[n];
        if (!((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '.' || c == '-')) {
            return 0;
        }
    }
    return n > 0u && n <= POLICY_HOST_MAX;
}

static const char *proto_prefix(uint8_t proto) {
    return proto == POL_PROTO_QUIC ? "quic|" : "";
}

static const char *const k_reason_ok = "ok";

static int validate_proto(uint8_t proto) { return proto == POL_PROTO_TCP || proto == POL_PROTO_QUIC; }

const char *pol_engine_name(uint8_t engine) {
    if (engine == POL_ENGINE_D1) { return "desync1"; }
    if (engine == POL_ENGINE_D2) { return "desync2"; }
    return "unknown";
}

const char *pol_proto_name(uint8_t proto) {
    if (proto == POL_PROTO_TCP) { return "tcp"; }
    if (proto == POL_PROTO_QUIC) { return "quic"; }
    return "unknown";
}

uint8_t pol_proto_bit(uint8_t proto) {
    if (proto == POL_PROTO_TCP) { return POL_PROTO_BIT_TCP; }
    if (proto == POL_PROTO_QUIC) { return POL_PROTO_BIT_QUIC; }
    return 0;
}

static void build_keys(const struct pol_ctx *p, uint8_t proto, const char *host_norm,
                       struct pol_keys *ks) {
    char par[POLICY_HOST_MAX + 1];
    const char *pre = proto_prefix(proto);
    ks->n = 0;
    (void)snprintf(ks->k[ks->n++], POLICY_KEY_MAX, "%shost:%s|route:%s", pre, host_norm, p->token);
    if (firc_regdomain(host_norm, par, sizeof par) && strcmp(par, host_norm) != 0) {
        (void)snprintf(ks->k[ks->n++], POLICY_KEY_MAX, "%sparent:%s|route:%s", pre, par, p->token);
    }
    (void)snprintf(ks->k[ks->n++], POLICY_KEY_MAX, "%sglobal|route:%s", pre, p->token);
    (void)snprintf(ks->hostkey, sizeof ks->hostkey, "host:%s", host_norm);
}

static int expired_at(const struct pol_entry *e, uint64_t now_s) {
    return e->updated <= now_s && now_s - e->updated > (uint64_t)POLICY_TTL_S;
}

static void add_host(struct pol_entry *e, const char *hostkey) {
    for (int i = 0; i < (int)e->nhosts; i++) {
        if (strcmp(e->hosts[i], hostkey) == 0) { return; }
    }
    if (e->nhosts < POLICY_HOSTS_MAX) {
        copy_str(e->hosts[e->nhosts], POLICY_HOSTKEY_MAX, hostkey);
        e->nhosts++;
    }
}

/* ---- pool accounting / entry lifecycle ---------------------------------- */

static size_t entry_block_bytes(size_t stats_cap) {
    if (stats_cap > (SIZE_MAX - sizeof(struct pol_entry)) / sizeof(struct pol_stat)) {
        return SIZE_MAX;
    }
    return sizeof(struct pol_entry) + stats_cap * sizeof(struct pol_stat);
}

size_t pol_pool_entry_cost(size_t stats_cap) { return entry_block_bytes(stats_cap); }

static int live_reserve(struct pol_ctx *p, size_t bytes) {
    if (bytes > p->live_cap || p->live_bytes > p->live_cap - bytes) { return -1; }
    p->live_bytes += bytes;
    return 0;
}

static int snap_reserve(struct pol_ctx *p, size_t bytes) {
    if (bytes > p->snapshot_cap || p->snapshot_bytes > p->snapshot_cap - bytes) { return -1; }
    p->snapshot_bytes += bytes;
    return 0;
}

static void *tmp_alloc_locked(struct pol_ctx *p, size_t bytes) {
    if (bytes == 0u) { return NULL; }
    if (live_reserve(p, bytes) != 0) { return NULL; }
    void *m = malloc(bytes);
    if (m == NULL) {
        p->live_bytes -= bytes;
        return NULL;
    }
    return m;
}

static void tmp_free_locked(struct pol_ctx *p, void *m, size_t bytes) {
    if (m == NULL) { return; }
    free(m);
    p->live_bytes -= bytes;
}

/* Best-effort transient scratch: accounts through the live pool when room
 * exists, otherwise falls back to a short-lived heap block (freed before the
 * API returns, policy state accounting untouched, cap never exceeded). */
static void *tmp_alloc_soft_locked(struct pol_ctx *p, size_t bytes, int *accounted) {
    *accounted = 0;
    if (bytes == 0u) { return NULL; }
    if (bytes <= p->live_cap && p->live_bytes <= p->live_cap - bytes) {
        void *m = tmp_alloc_locked(p, bytes);
        if (m != NULL) {
            *accounted = 1;
            return m;
        }
    }
    return malloc(bytes);
}

static void tmp_free_soft_locked(struct pol_ctx *p, void *m, size_t bytes, int accounted) {
    if (m == NULL) { return; }
    if (accounted) { p->live_bytes -= bytes; }
    free(m);
}

static void rebuild_buckets_locked(struct pol_ctx *p) {
    for (size_t i = 0; i < p->nbuckets; i++) { p->buckets[i] = -1; }
    for (size_t i = 0; i < p->count; i++) {
        struct pol_entry *e = p->slots[i];
        e->slot = (int32_t)i;
        uint32_t b = e->hash & (uint32_t)(p->nbuckets - 1u);
        e->next = p->buckets[b];
        p->buckets[b] = (int32_t)i;
    }
}

static struct pol_entry *find_locked(const struct pol_ctx *p, const char *key, uint32_t h) {
    for (int32_t i = p->buckets[h & (uint32_t)(p->nbuckets - 1u)]; i >= 0;
         i = p->slots[i]->next) {
        struct pol_entry *e = p->slots[i];
        if (e->hash == h && strcmp(e->key, key) == 0) { return e; }
    }
    return NULL;
}

static struct pol_entry *find_key_locked(const struct pol_ctx *p, const char *key) {
    return find_locked(p, key, fnv_key(key));
}

static int entry_held(struct pol_entry *const *keep, int nkeep, const struct pol_entry *e) {
    for (int i = 0; i < nkeep; i++) {
        if (keep[i] == e) { return 1; }
    }
    return 0;
}

static int current_route_match(const struct pol_ctx *p, const char *key) {
    char suf[32];
    int sl = snprintf(suf, sizeof suf, "|route:%s", p->token);
    if (sl <= 0) { return 0; }
    size_t kl = strlen(key);
    if (kl < (size_t)sl) { return 0; }
    return strcmp(key + kl - (size_t)sl, suf) == 0;
}

static int shared_global(const struct pol_ctx *p, const struct pol_entry *e) {
    const char *k = strncmp(e->key, "quic|", 5) == 0 ? e->key + 5 : e->key;
    if (strncmp(k, "global|", 7) != 0) { return 0; }
    return current_route_match(p, e->key);
}

static int can_retire_locked(const struct pol_ctx *p, const struct pol_entry *e) {
    if (e->refs <= 1u) { return 1; }
    size_t b = entry_block_bytes(e->stats_cap);
    if (b > p->snapshot_cap || p->snapshot_bytes > p->snapshot_cap - b) { return 0; }
    return 1;
}

/* Removes the live reference from an entry (already detached from slots or
 * about to be replaced).  Pinned versions move to snapshot accounting; the
 * caller must have verified snapshot room via can_retire_locked(). */
static void retire_live_entry_locked(struct pol_ctx *p, struct pol_entry *e) {
    size_t b = entry_block_bytes(e->stats_cap);
    p->live_bytes -= b;
    if (e->refs > 1u) {
        e->refs--;
        e->acct = POL_ACCT_SNAP;
        p->snapshot_bytes += b;
        p->retired_blocks++;
    } else {
        free(e);
    }
}

/* Picks the oldest updated live entry that is not in keep, not the current
 * route's shared global entry, and can be retired within snapshot cap. */
static size_t lease_block_bytes(const struct pol_ctx *p, const struct pol_lease *l) {
    return sizeof(struct pol_lease) + p->order_n[l->proto] * sizeof(uint16_t);
}

/* Picks the oldest updated live entry that is not in keep, not the current
 * route's shared global entry, and can be retired within snapshot cap. */
static int pick_victim_locked(struct pol_ctx *p, struct pol_entry *const *keep, int nkeep) {
    int idx = -1;
    for (size_t i = 0; i < p->count; i++) {
        struct pol_entry *e = p->slots[i];
        if (entry_held(keep, nkeep, e)) { continue; }
        if (shared_global(p, e)) { continue; }
        if (!can_retire_locked(p, e)) { continue; }
        if (idx < 0 || e->updated < p->slots[idx]->updated) { idx = (int)i; }
    }
    return idx;
}

/* Frees/retires slot idx and keeps slots[0..count-1] dense. */
static void remove_slot_locked(struct pol_ctx *p, size_t idx) {
    struct pol_entry *e = p->slots[idx];
    retire_live_entry_locked(p, e);
    size_t last = p->count - 1u;
    if (idx != last) {
        p->slots[idx] = p->slots[last];
        p->slots[idx]->slot = (int32_t)idx;
    }
    p->slots[last] = NULL;
    p->count--;
    rebuild_buckets_locked(p);
}

static int ensure_room_for_extra_locked(struct pol_ctx *p, size_t extra,
                                        struct pol_entry *const *keep, int nkeep) {
    if (extra > p->live_cap) { return -1; }
    while (p->live_bytes > p->live_cap - extra) {
        int idx = pick_victim_locked(p, keep, nkeep);
        if (idx < 0) { return -1; }
        remove_slot_locked(p, (size_t)idx);
    }
    return 0;
}

static void insert_new_slot_locked(struct pol_ctx *p, struct pol_entry *e) {
    size_t idx = p->count;
    uint32_t b = e->hash & (uint32_t)(p->nbuckets - 1u);
    p->slots[idx] = e;
    e->slot = (int32_t)idx;
    e->next = p->buckets[b];
    p->buckets[b] = (int32_t)idx;
    p->count++;
}

static struct pol_entry *entry_alloc_locked(struct pol_ctx *p, size_t stats_cap) {
    size_t b = entry_block_bytes(stats_cap);
    if (b == SIZE_MAX) { return NULL; }
    if (live_reserve(p, b) != 0) { return NULL; }
    struct pol_entry *e = calloc(1, b);
    if (e == NULL) {
        p->live_bytes -= b;
        return NULL;
    }
    e->refs = 1u;
    e->acct = POL_ACCT_LIVE;
    e->next = -1;
    e->slot = -1;
    e->stats_cap = (uint16_t)stats_cap;
    return e;
}

static void unlink_slot_from_bucket_locked(struct pol_ctx *p, size_t idx) {
    struct pol_entry *victim = p->slots[idx];
    uint32_t b = victim->hash & (uint32_t)(p->nbuckets - 1u);
    int32_t *link = &p->buckets[b];
    while (*link >= 0) {
        if ((size_t)*link == idx) {
            *link = victim->next;
            return;
        }
        link = &p->slots[*link]->next;
    }
}

/* get_or_add: find or create an entry for key.  When max_entries is reached
 * or the live pool would exceed its cap, the oldest updated non-keep,
 * non-current-route-global entry is evicted (replaced at its slot). */
static struct pol_entry *get_or_add_locked(struct pol_ctx *p, const char *key, uint64_t now_s,
                                           struct pol_entry *const *keep, int nkeep) {
    uint32_t h = fnv_key(key);
    struct pol_entry *found = find_locked(p, key, h);
    if (found != NULL) { return found; }
    size_t b0 = entry_block_bytes(0u);
    int need_evict = (p->count >= p->max_entries) || (p->live_bytes > p->live_cap - b0);
    if (!need_evict) {
        struct pol_entry *ne = entry_alloc_locked(p, 0u);
        if (ne == NULL) { return NULL; }
        ne->hash = h;
        ne->updated = now_s;
        copy_str(ne->key, sizeof ne->key, key);
        insert_new_slot_locked(p, ne);
        return ne;
    }
    int victim = pick_victim_locked(p, keep, nkeep);
    if (victim < 0) { return NULL; }
    struct pol_entry *old = p->slots[victim];
    /* Allocate the replacement before touching the victim when possible. */
    struct pol_entry *ne = entry_alloc_locked(p, 0u);
    if (ne == NULL) { return NULL; }
    unlink_slot_from_bucket_locked(p, (size_t)victim);
    retire_live_entry_locked(p, old);
    /* entry_alloc_locked charged b0; retiring old released its live bytes. */
    ne->hash = h;
    ne->updated = now_s;
    copy_str(ne->key, sizeof ne->key, key);
    size_t idx = (size_t)victim;
    uint32_t b = ne->hash & (uint32_t)(p->nbuckets - 1u);
    p->slots[idx] = ne;
    ne->slot = (int32_t)idx;
    ne->next = p->buckets[b];
    p->buckets[b] = (int32_t)idx;
    return ne;
}

/* Copy-on-write: returns a unique live entry, cloning when a snapshot pins
 * the current version.  Net live accounting is unchanged; the retired
 * version moves into snapshot accounting (bounded by snapshot cap). */
static struct pol_entry *ensure_mutable_locked(struct pol_ctx *p, struct pol_entry *e) {
    if (e->refs <= 1u) { return e; }
    size_t b = entry_block_bytes(e->stats_cap);
    if (b > p->snapshot_cap || p->snapshot_bytes > p->snapshot_cap - b) { return NULL; }
    struct pol_entry *ne = calloc(1, b);
    if (ne == NULL) { return NULL; }
    memcpy(ne, e, b);
    ne->refs = 1u;
    ne->acct = POL_ACCT_LIVE;
    p->slots[ne->slot] = ne;
    /* old version: drop the live reference, keep snapshot references */
    e->refs--;
    e->acct = POL_ACCT_SNAP;
    p->snapshot_bytes += b;
    p->retired_blocks++;
    return ne;
}

static struct pol_stat *stat_find(struct pol_entry *e, uint16_t cand) {
    size_t lo = 0, hi = e->stat_count;
    while (lo < hi) {
        size_t mid = lo + (hi - lo) / 2u;
        uint16_t c = e->stats[mid].cand;
        if (c == cand) { return &e->stats[mid]; }
        if (c < cand) {
            lo = mid + 1u;
        } else {
            hi = mid;
        }
    }
    return NULL;
}

static const struct pol_stat *stat_find_const(const struct pol_entry *e, uint16_t cand) {
    size_t lo = 0, hi = e->stat_count;
    while (lo < hi) {
        size_t mid = lo + (hi - lo) / 2u;
        uint16_t c = e->stats[mid].cand;
        if (c == cand) { return &e->stats[mid]; }
        if (c < cand) {
            lo = mid + 1u;
        } else {
            hi = mid;
        }
    }
    return NULL;
}

static const struct pol_stat *estat(const struct pol_entry *e, uint16_t cand) {
    return e != NULL ? stat_find_const(e, cand) : NULL;
}

/* Adds/returns stat for cand on a unique live entry, growing the block by one
 * stat slot when needed.  May evict oldest entries to make room. */
static int entry_stat_ensure_locked(struct pol_ctx *p, struct pol_entry *e, uint16_t cand,
                                    struct pol_entry *const *keep, int nkeep,
                                    struct pol_entry **out_e) {
    *out_e = e;
    if (stat_find(e, cand) != NULL) { return POL_OK; }
    if (e->stat_count >= POLICY_FORMAT_MAX_STATS) { return POL_ERR_CAP; }
    /* insertion position */
    size_t lo = 0, hi = e->stat_count;
    while (lo < hi) {
        size_t mid = lo + (hi - lo) / 2u;
        if (e->stats[mid].cand < cand) {
            lo = mid + 1u;
        } else {
            hi = mid;
        }
    }
    size_t pos = lo;
    if (e->stat_count < e->stats_cap) {
        if (pos < e->stat_count) {
            memmove(&e->stats[pos + 1u], &e->stats[pos],
                    (size_t)(e->stat_count - pos) * sizeof(struct pol_stat));
        }
        memset(&e->stats[pos], 0, sizeof(struct pol_stat));
        e->stats[pos].cand = cand;
        e->stat_count++;
        return POL_OK;
    }
    /* Grow capacity by exactly one stat slot (exact accounting). */
    size_t old_b = entry_block_bytes(e->stats_cap);
    size_t new_b = entry_block_bytes((size_t)e->stats_cap + 1u);
    if (new_b == SIZE_MAX) { return POL_ERR_CAP; }
    size_t delta = new_b - old_b;
    if (ensure_room_for_extra_locked(p, delta, keep, nkeep) != 0) { return POL_ERR_CAP; }
    if (p->live_bytes > p->live_cap - delta) { return POL_ERR_CAP; }
    struct pol_entry *ne = calloc(1, new_b);
    if (ne == NULL) { return POL_ERR_NOMEM; }
    memcpy(ne, e, sizeof(struct pol_entry));
    if (e->stat_count > 0u) {
        memcpy(ne->stats, e->stats, (size_t)e->stat_count * sizeof(struct pol_stat));
    }
    ne->stats_cap = (uint16_t)(e->stats_cap + 1u);
    if (pos < ne->stat_count) {
        memmove(&ne->stats[pos + 1u], &ne->stats[pos],
                (size_t)(ne->stat_count - pos) * sizeof(struct pol_stat));
    }
    memset(&ne->stats[pos], 0, sizeof(struct pol_stat));
    ne->stats[pos].cand = cand;
    ne->stat_count++;
    int32_t slot = ne->slot;
    p->slots[slot] = ne;
    p->live_bytes += delta;
    free(e);
    *out_e = ne;
    return POL_OK;
}

/* ---- formulas ----------------------------------------------------------- */

static int top_of_locked(const struct pol_ctx *p, const struct pol_entry *e, uint8_t proto) {
    const uint16_t *ord = p->order[proto];
    size_t n = p->order_n[proto];
    int best = -1;
    double bs = 0.0;
    for (size_t i = 0; i < n; i++) {
        uint16_t cand = ord[i];
        const struct pol_stat *sl = stat_find_const(e, cand);
        if (sl == NULL || sl->s == 0u) { continue; }
        double sc = ((double)sl->s + 1.0) / ((double)sl->n + 2.0) - sl->ewma / 1e7;
        if (best < 0 || sc > bs) {
            best = (int)cand;
            bs = sc;
        }
    }
    return best;
}

static int most_tried_locked(const struct pol_ctx *p, const struct pol_entry *e, uint8_t proto) {
    const uint16_t *ord = p->order[proto];
    size_t n = p->order_n[proto];
    int best = -1;
    uint32_t bn = 0;
    for (size_t i = 0; i < n; i++) {
        uint16_t cand = ord[i];
        const struct pol_stat *sl = stat_find_const(e, cand);
        if (sl == NULL || sl->n == 0u) { continue; }
        if (best < 0 || sl->n > bn) {
            best = (int)cand;
            bn = sl->n;
        }
    }
    return best;
}

static double host_score_slot(const struct pol_stat *sl) {
    return ((double)sl->s + 1.0) / ((double)sl->n + 2.0) - sl->ewma / 1e7;
}

static int has_win_locked(const struct pol_ctx *p, const struct pol_entry *e, uint8_t proto,
                          uint64_t now_s) {
    return e != NULL && !expired_at(e, now_s) && top_of_locked(p, e, proto) >= 0;
}

static double weight_locked(const struct pol_ctx *p, const struct pol_keys *ks, uint16_t cand,
                            uint64_t now_s) {
    for (int i = 0; i < ks->n; i++) {
        const struct pol_entry *e = find_key_locked(p, ks->k[i]);
        if (e == NULL) { continue; }
        const struct pol_stat *sl = stat_find_const(e, cand);
        if (sl == NULL || sl->n == 0u || expired_at(e, now_s)) { continue; }
        int is_parent = i > 0 && i < ks->n - 1;
        if (is_parent && !(e->nhosts >= 3u && sl->s >= 8u)) { continue; }
        return ((double)sl->s + 1.0) / ((double)sl->n + 2.0) - i * 0.03 - sl->ewma / 1e7;
    }
    return 0.5;
}

static const struct pol_entry *host_entry_locked(const struct pol_ctx *p,
                                                 const struct pol_keys *ks, uint64_t now_s) {
    const struct pol_entry *e = find_key_locked(p, ks->k[0]);
    return (e != NULL && !expired_at(e, now_s)) ? e : NULL;
}

/* rank_locked: stable insertion sort over proto runtime base order.
 * out must have room for order_n[proto] candidate indices; returns count. */
static size_t rank_locked(const struct pol_ctx *p, uint8_t proto, const struct pol_keys *ks,
                          uint64_t now_s, double *w, uint8_t *lost, uint16_t *all) {
    const uint16_t *ord = p->order[proto];
    size_t n = p->order_n[proto];
    const struct pol_entry *he = (ks != NULL) ? host_entry_locked(p, ks, now_s) : NULL;
    for (size_t pos = 0; pos < n; pos++) {
        uint16_t cand = ord[pos];
        w[pos] = (ks != NULL) ? weight_locked(p, ks, cand, now_s) : 0.5;
        const struct pol_stat *sl = he != NULL ? stat_find_const(he, cand) : NULL;
        lost[pos] = (sl != NULL && sl->n > 0u && sl->s == 0u) ? 1u : 0u;
    }
    size_t cnt = 0;
    for (size_t pos = 0; pos < n; pos++) {
        size_t j = cnt++;
        while (j > 0u &&
               (lost[all[j - 1u]] > lost[pos] ||
                (lost[all[j - 1u]] == lost[pos] && w[all[j - 1u]] < w[pos]))) {
            all[j] = all[j - 1u];
            j--;
        }
        all[j] = (uint16_t)pos;
    }
    /* map positions to candidate indices in place */
    for (size_t i = 0; i < cnt; i++) {
        all[i] = ord[all[i]];
    }
    return cnt;
}

static void live_verdict(struct pol_entry *he, uint16_t cand, int success) {
    const struct pol_stat *sl = stat_find_const(he, cand);
    int was_ok = sl != NULL && strcmp(sl->reason, k_reason_ok) == 0;
    uint16_t tag = (uint16_t)(cand + 1u);
    if (!success && was_ok) {
        if (he->last_loser != tag) {
            he->loser_run = 1u;
        } else if (he->loser_run < UINT8_MAX) {
            he->loser_run = (uint8_t)(he->loser_run + 1u);
        }
        he->last_loser = tag;
    } else if (success && he->last_loser == tag) {
        he->loser_run = 0u;
    }
}

static void afresh_entry(struct pol_entry *e) {
    e->stat_count = 0u;
    e->nhosts = 0u;
    e->switched = 0u;
    e->last_loser = 0u;
    e->loser_run = 0u;
}

/* Free entry blocks no longer active (stat_count == 0) left in keep. */
static void cleanup_empty_keep_locked(struct pol_ctx *p, struct pol_entry **keep, int nkeep) {
    for (int i = 0; i < nkeep; i++) {
        struct pol_entry *e = keep[i];
        if (e == NULL || e->stat_count != 0u) { continue; }
        int32_t slot = e->slot;
        if (slot < 0 || (size_t)slot >= p->count || p->slots[slot] != e) { continue; }
        remove_slot_locked(p, (size_t)slot);
        keep[i] = NULL;
    }
}

static int record_locked(struct pol_ctx *p, uint8_t proto, const char *host_norm, uint16_t cand,
                         int success, uint32_t latency_ms, const char *reason, uint64_t now_s,
                         int levels, int live) {
    if (levels < 1) { levels = 1; }
    if (levels > (int)POLICY_MAX_LEVELS) { levels = (int)POLICY_MAX_LEVELS; }
    struct pol_keys ks;
    int named = host_ok(host_norm);
    build_keys(p, proto, host_norm, &ks);
    if (!success && levels > 1) {
        struct pol_entry *he0 = find_key_locked(p, ks.k[0]);
        if (!has_win_locked(p, he0, proto, now_s)) { levels = 1; }
    }
    if (levels < ks.n) { ks.n = levels; }

    struct pol_entry *keep[POLICY_MAX_LEVELS + 1];
    int nkeep = 0;
    struct pol_entry *he = NULL;
    if (live) {
        he = get_or_add_locked(p, ks.k[0], now_s, NULL, 0);
        if (he != NULL) {
            struct pol_entry *e2 = ensure_mutable_locked(p, he);
            if (e2 == NULL) {
                he = NULL;
            } else {
                he = e2;
                live_verdict(he, cand, success);
            }
        }
    }
    int failed = 0;
    int updated_any = 0;
    for (int i = 0; i < ks.n; i++) {
        struct pol_entry *e = get_or_add_locked(p, ks.k[i], now_s, keep, nkeep);
        if (e == NULL) {
            failed++;
            continue;
        }
        struct pol_entry *e2 = ensure_mutable_locked(p, e);
        if (e2 == NULL) {
            failed++;
            continue;
        }
        if (e2 != e) {
            if (he == e) { he = e2; }
            for (int j = 0; j < nkeep; j++) {
                if (keep[j] == e) { keep[j] = e2; }
            }
            e = e2;
        }
        int already = 0;
        for (int j = 0; j < nkeep; j++) {
            if (keep[j] == e) { already = 1; break; }
        }
        if (!already && nkeep < (int)(POLICY_MAX_LEVELS + 1)) { keep[nkeep++] = e; }
        if (expired_at(e, now_s)) { afresh_entry(e); }
        int before = top_of_locked(p, e, proto);
        struct pol_stat *sl = stat_find(e, cand);
        if (sl == NULL) {
            struct pol_entry *ne = NULL;
            int rc = entry_stat_ensure_locked(p, e, cand, keep, nkeep, &ne);
            if (rc != POL_OK) {
                failed++;
                continue;
            }
            if (ne != e) {
                if (he == e) { he = ne; }
                for (int j = 0; j < nkeep; j++) {
                    if (keep[j] == e) { keep[j] = ne; }
                }
                e = ne;
            }
            sl = stat_find(e, cand);
            if (sl == NULL) {
                failed++;
                continue;
            }
        }
        sl->n++;
        if (success) {
            sl->s++;
            sl->ewma = sl->ewma == 0.0 ? (double)latency_ms
                                       : 0.8 * sl->ewma + 0.2 * (double)latency_ms;
        }
        if (reason != NULL) { copy_str(sl->reason, sizeof sl->reason, reason); }
        if (now_s > e->updated) { e->updated = now_s; }
        add_host(e, ks.hostkey);
        int after = top_of_locked(p, e, proto);
        if (after != before) { e->switched = now_s; }
        if (i == 0 && named) { e->pending = 1u; }
        if (i == 0 && success) { e->fb_silent = 0u; }
        updated_any = 1;
    }
    cleanup_empty_keep_locked(p, keep, nkeep);
    if (updated_any) { p->flags &= (uint16_t)~POLICY_FLAG_CLEARED; }
    p->dirty = 1u;
    p->save_gen++;
    return failed > 0 ? POL_ERR_CAP : POL_OK;
}

/* ---- candidate helpers -------------------------------------------------- */

static int candidate_validate(const struct pol_candidate_desc *d, char *why, size_t why_len) {
    if (d->id == NULL || d->id_len == 0u || d->id_len > POLICY_ID_MAX) {
        pol_seterr(why, why_len, "candidate id invalid");
        return -1;
    }
    if ((d->proto_mask & (uint8_t)~POL_PROTO_BIT_KNOWN) != 0u || d->proto_mask == 0u) {
        pol_seterr(why, why_len, "candidate protocol mask invalid");
        return -1;
    }
    if ((d->flags & (uint8_t)~(POL_CAND_PLAIN | POL_CAND_CAN_PLAY | POL_CAND_CAN_PROBE)) != 0u) {
        pol_seterr(why, why_len, "candidate flags invalid");
        return -1;
    }
    if (d->engine == POL_ENGINE_D1) {
        if (d->has_legacy_slot != 1u || d->legacy_slot < 0) {
            pol_seterr(why, why_len, "D1 candidate needs legacy slot");
            return -1;
        }
        if (d->proto_mask == POL_PROTO_BIT_TCP) {
            if (d->legacy_slot > 45) {
                pol_seterr(why, why_len, "D1 TCP slot out of range");
                return -1;
            }
        } else if (d->proto_mask == POL_PROTO_BIT_QUIC) {
            if (d->legacy_slot > 24) {
                pol_seterr(why, why_len, "D1 QUIC slot out of range");
                return -1;
            }
        } else {
            pol_seterr(why, why_len, "D1 candidate must be TCP or QUIC only");
            return -1;
        }
        if ((d->flags & POL_CAND_PLAIN) != 0u && d->legacy_slot != 0) {
            pol_seterr(why, why_len, "PLAIN flag only valid for D1 slot 0");
            return -1;
        }
    } else if (d->engine == POL_ENGINE_D2) {
        if (d->has_legacy_slot != 0u || d->legacy_slot >= 0) {
            pol_seterr(why, why_len, "D2 candidate must not carry a legacy slot");
            return -1;
        }
        if ((d->flags & POL_CAND_PLAIN) != 0u) {
            pol_seterr(why, why_len, "D2 candidate must not carry PLAIN");
            return -1;
        }
    } else {
        pol_seterr(why, why_len, "candidate engine invalid");
        return -1;
    }
    return 0;
}

static int candidate_is_noop(const struct pol_candidate_desc *d) {
    return d->engine == POL_ENGINE_D1 && d->has_legacy_slot == 1u && d->legacy_slot == 0;
}

static int cand_cmp_qsort(const void *a, const void *b) {
    const struct pol_candidate_desc *da = *(const struct pol_candidate_desc *const *)a;
    const struct pol_candidate_desc *db = *(const struct pol_candidate_desc *const *)b;
    return id_cmp(da->id, da->id_len, db->id, db->id_len);
}

static int id_slice_qsort(const void *a, const void *b) {
    const struct pol_id_slice *sa = a;
    const struct pol_id_slice *sb = b;
    return id_cmp(sa->id, sa->id_len, sb->id, sb->id_len);
}

/* Order comparator for the runtime base order of one protocol. */
static int order_pos_less(const struct pol_ctx *p, uint16_t a, uint16_t b) {
    const struct pol_candidate_desc *da = &p->cand[a];
    const struct pol_candidate_desc *db = &p->cand[b];
    int a_d1 = da->engine == POL_ENGINE_D1;
    int b_d1 = db->engine == POL_ENGINE_D1;
    if (a_d1 != b_d1) { return a_d1 > b_d1; }
    if (a_d1) {
        if (da->legacy_slot != db->legacy_slot) { return da->legacy_slot < db->legacy_slot; }
        return a < b;
    }
    int c = id_cmp(da->id, da->id_len, db->id, db->id_len);
    if (c != 0) { return c < 0; }
    return a < b;
}

static void order_sift_down(const struct pol_ctx *p, uint16_t *arr, size_t start, size_t end) {
    size_t root = start;
    while (root * 2u + 1u <= end) {
        size_t child = root * 2u + 1u;
        size_t swap = root;
        if (order_pos_less(p, arr[swap], arr[child])) { swap = child; }
        if (child + 1u <= end && order_pos_less(p, arr[swap], arr[child + 1u])) { swap = child + 1u; }
        if (swap == root) { return; }
        uint16_t t = arr[root];
        arr[root] = arr[swap];
        arr[swap] = t;
        root = swap;
    }
}

static void order_sort(const struct pol_ctx *p, uint16_t *arr, size_t n) {
    if (n < 2u) { return; }
    size_t start = n / 2u;
    while (start > 0u) {
        start--;
        order_sift_down(p, arr, start, n - 1u);
    }
    size_t end = n - 1u;
    while (end > 0u) {
        uint16_t t = arr[end];
        arr[end] = arr[0];
        arr[0] = t;
        end--;
        order_sift_down(p, arr, 0u, end);
    }
}

static int recompute_legacy_locked(struct pol_ctx *p) {
    for (size_t i = 0; i < p->ncand; i++) {
        const struct pol_candidate_desc *d = &p->cand[i];
        int leg = 0;
        for (size_t b = 0; b < p->baseline_n; b++) {
            if (id_eq(d->id, d->id_len, p->baseline[b].id, p->baseline[b].id_len)) {
                leg = 1;
                break;
            }
        }
        p->is_legacy[i] = (uint8_t)leg;
    }
    return POL_OK;
}

/* Replaces baseline slice array (slices borrowed).  If slices == NULL, builds
 * the default D1 built-in baseline from candidate descriptors (71 entries for
 * a full snapshot, including both no-op slot 0 descriptors). */
static int set_baseline_locked(struct pol_ctx *p, const struct pol_id_slice *slices,
                               size_t n, int allow_default, char *why, size_t why_len) {
    if (n > POLICY_MAX_BASELINE) {
        pol_seterr(why, why_len, "baseline exceeds %u IDs", (unsigned)POLICY_MAX_BASELINE);
        return POL_ERR_CAP;
    }
    size_t count = 0;
    if (slices != NULL) {
        for (size_t i = 0; i < n; i++) {
            if (slices[i].id == NULL || slices[i].id_len == 0u ||
                slices[i].id_len > POLICY_ID_MAX) {
                pol_seterr(why, why_len, "baseline id invalid");
                return POL_ERR_INVAL;
            }
            for (size_t j = i + 1u; j < n; j++) {
                if (slices[j].id == NULL || slices[j].id_len == 0u ||
                    slices[j].id_len > POLICY_ID_MAX) {
                    pol_seterr(why, why_len, "baseline id invalid");
                    return POL_ERR_INVAL;
                }
                if (id_eq(slices[i].id, slices[i].id_len, slices[j].id, slices[j].id_len)) {
                    pol_seterr(why, why_len, "duplicate baseline id");
                    return POL_ERR_INVAL;
                }
            }
        }
        /* Match baseline IDs against current candidates and borrow descriptor
         * ID slices: unknown baseline IDs are dropped (diagnostic only) so
         * the policy never depends on caller buffer lifetime and copies no
         * ID bytes. */
        for (size_t i = 0; i < n; i++) {
            for (size_t c = 0; c < p->ncand; c++) {
                if (id_eq(slices[i].id, slices[i].id_len, p->cand[c].id,
                          p->cand[c].id_len)) {
                    count++;
                    break;
                }
            }
        }
    } else if (allow_default) {
        for (size_t i = 0; i < p->ncand; i++) {
            if (p->cand[i].engine == POL_ENGINE_D1) { count++; }
        }
        if (count > POLICY_MAX_BASELINE) {
            pol_seterr(why, why_len, "default D1 baseline exceeds %u IDs",
                       (unsigned)POLICY_MAX_BASELINE);
            return POL_ERR_CAP;
        }
    }
    size_t new_bytes = count * sizeof(struct pol_id_slice);
    struct pol_id_slice *na = NULL;
    if (new_bytes > 0u) {
        if (live_reserve(p, new_bytes) != 0) {
            pol_seterr(why, why_len, "policy pool cannot hold baseline");
            return POL_ERR_CAP;
        }
        na = malloc(new_bytes);
        if (na == NULL) {
            p->live_bytes -= new_bytes;
            pol_seterr(why, why_len, "out of memory for baseline");
            return POL_ERR_NOMEM;
        }
        if (slices != NULL) {
            size_t k = 0;
            for (size_t i = 0; i < n; i++) {
                for (size_t c = 0; c < p->ncand; c++) {
                    if (id_eq(slices[i].id, slices[i].id_len, p->cand[c].id,
                              p->cand[c].id_len)) {
                        na[k].id = p->cand[c].id;
                        na[k].id_len = p->cand[c].id_len;
                        k++;
                        break;
                    }
                }
            }
        } else {
            size_t k = 0;
            for (size_t i = 0; i < p->ncand; i++) {
                if (p->cand[i].engine == POL_ENGINE_D1) {
                    na[k].id = p->cand[i].id;
                    na[k].id_len = p->cand[i].id_len;
                    k++;
                }
            }
        }
        qsort(na, count, sizeof *na, id_slice_qsort);
    }
    size_t old_bytes = p->baseline_n * sizeof(struct pol_id_slice);
    free(p->baseline);
    p->baseline = na;
    p->baseline_n = count;
    p->live_bytes -= old_bytes;
    recompute_legacy_locked(p);
    return POL_OK;
}

/* ---- open / free -------------------------------------------------------- */

static void pol_free_internal(struct pol_ctx *p, int destroy_mutex) {
    if (p == NULL) { return; }
    /* release snapshots first: this frees retired entry versions */
    while (p->snapshots != NULL) {
        struct pol_snapshot *s = p->snapshots;
        p->snapshots = s->next;
        for (size_t i = 0; i < s->entry_count; i++) {
            struct pol_entry *e = s->entries[i];
            e->refs--;
            if (e->refs == 0u) {
                p->snapshot_bytes -= entry_block_bytes(e->stats_cap);
                if (e->acct == POL_ACCT_SNAP && p->retired_blocks > 0u) { p->retired_blocks--; }
                free(e);
            }
        }
        p->snapshot_bytes -= s->accounted;
        free(s);
    }
    for (size_t i = 0; i < p->count; i++) { free(p->slots[i]); }
    free(p->slots);
    free(p->buckets);
    free(p->order[0]);
    free(p->is_legacy);
    free(p->unavail_until_ms);
    free(p->baseline);
    while (p->leases != NULL) {
        struct pol_lease *l = p->leases;
        p->leases = l->next;
        free(l);
    }
    if (destroy_mutex) { pthread_mutex_destroy(&p->mu); }
    free(p);
}

void pol_free(struct pol_ctx *p) {
    if (p == NULL) { return; }
    pthread_mutex_destroy(&p->mu);
    pol_free_internal(p, 0);
}

int pol_open_opts(struct pol_ctx **out, const struct pol_open_opts *opts, char *why,
                  size_t why_len) {
    if (out == NULL) { return POL_ERR_INVAL; }
    *out = NULL;
    if (opts == NULL) {
        pol_seterr(why, why_len, "null open options");
        return POL_ERR_INVAL;
    }
    if (opts->ncand > 65535u) {
        pol_seterr(why, why_len, "candidate count exceeds uint16 index space");
        return POL_ERR_CAP;
    }
    if (opts->ncand > 0u && opts->cand == NULL) {
        pol_seterr(why, why_len, "null candidate array");
        return POL_ERR_INVAL;
    }
    if (opts->nbaseline > POLICY_MAX_BASELINE) {
        pol_seterr(why, why_len, "baseline count exceeds limit");
        return POL_ERR_CAP;
    }
    if (opts->baseline != NULL && opts->nbaseline > 0u) {
        for (size_t i = 0; i < opts->nbaseline; i++) {
            if (opts->baseline[i].id == NULL || opts->baseline[i].id_len == 0u ||
                opts->baseline[i].id_len > POLICY_ID_MAX) {
                pol_seterr(why, why_len, "invalid baseline slice");
                return POL_ERR_INVAL;
            }
        }
    }
    if ((opts->flags & (uint8_t)~POL_OPEN_NO_LIVE_INTRO) != 0u) {
        pol_seterr(why, why_len, "unknown open flags");
        return POL_ERR_INVAL;
    }
    size_t max_entries = opts->max_entries != 0u ? opts->max_entries : POLICY_MAX_ENTRIES;
    if (max_entries == 0u || max_entries > POLICY_MAX_ENTRIES) {
        pol_seterr(why, why_len, "invalid max_entries");
        return POL_ERR_INVAL;
    }
    uint64_t seen_tcp = 0, seen_quic = 0;
    size_t ntcp = 0, nquic = 0, nd1 = 0;
    for (size_t i = 0; i < opts->ncand; i++) {
        const struct pol_candidate_desc *d = &opts->cand[i];
        if (candidate_validate(d, why, why_len) != 0) { return POL_ERR_INVAL; }
        if (d->engine == POL_ENGINE_D1) {
            nd1++;
            if (d->proto_mask == POL_PROTO_BIT_TCP) {
                uint64_t bit = UINT64_C(1) << (unsigned)d->legacy_slot;
                if ((seen_tcp & bit) != 0u) {
                    pol_seterr(why, why_len, "duplicate D1 TCP slot");
                    return POL_ERR_INVAL;
                }
                seen_tcp |= bit;
            } else {
                uint64_t bit = UINT64_C(1) << (unsigned)d->legacy_slot;
                if ((seen_quic & bit) != 0u) {
                    pol_seterr(why, why_len, "duplicate D1 QUIC slot");
                    return POL_ERR_INVAL;
                }
                seen_quic |= bit;
            }
        }
        if ((d->proto_mask & POL_PROTO_BIT_TCP) != 0u) { ntcp++; }
        if ((d->proto_mask & POL_PROTO_BIT_QUIC) != 0u) { nquic++; }
    }
    if (opts->ncand > 64u) {
        const struct pol_candidate_desc **tmp = malloc(opts->ncand * sizeof *tmp);
        if (tmp == NULL) {
            pol_seterr(why, why_len, "out of memory validating candidates");
            return POL_ERR_NOMEM;
        }
        for (size_t i = 0; i < opts->ncand; i++) { tmp[i] = &opts->cand[i]; }
        qsort(tmp, opts->ncand, sizeof *tmp, cand_cmp_qsort);
        for (size_t i = 1; i < opts->ncand; i++) {
            if (id_eq(tmp[i - 1]->id, tmp[i - 1]->id_len, tmp[i]->id, tmp[i]->id_len)) {
                free(tmp);
                pol_seterr(why, why_len, "duplicate candidate id");
                return POL_ERR_INVAL;
            }
        }
        free(tmp);
    } else {
        for (size_t i = 0; i < opts->ncand; i++) {
            for (size_t j = i + 1u; j < opts->ncand; j++) {
                if (id_eq(opts->cand[i].id, opts->cand[i].id_len, opts->cand[j].id,
                          opts->cand[j].id_len)) {
                    pol_seterr(why, why_len, "duplicate candidate id");
                    return POL_ERR_INVAL;
                }
            }
        }
    }
    size_t baseline_count = (opts->baseline != NULL) ? opts->nbaseline : nd1;
    if (baseline_count > POLICY_MAX_BASELINE) {
        pol_seterr(why, why_len, "baseline count exceeds limit");
        return POL_ERR_CAP;
    }
    size_t nbuckets = POL_BUCKET_MIN;
    while (nbuckets < max_entries * 2u) { nbuckets <<= 1; }
    size_t ctx_b = sizeof(struct pol_ctx);
    size_t table_b = max_entries * sizeof(struct pol_entry *) + nbuckets * sizeof(int32_t);
    size_t order_b = (ntcp + nquic) * sizeof(uint16_t);
    size_t legacy_b = opts->ncand * sizeof(uint8_t);
    size_t unavail_b = opts->ncand * sizeof(uint64_t);
    size_t baseline_b = baseline_count * sizeof(struct pol_id_slice);
    size_t total = ctx_b;
    if (table_b > SIZE_MAX - total) { total = SIZE_MAX; } else { total += table_b; }
    if (order_b > SIZE_MAX - total) { total = SIZE_MAX; } else { total += order_b; }
    if (legacy_b > SIZE_MAX - total) { total = SIZE_MAX; } else { total += legacy_b; }
    if (unavail_b > SIZE_MAX - total) { total = SIZE_MAX; } else { total += unavail_b; }
    if (baseline_b > SIZE_MAX - total) { total = SIZE_MAX; } else { total += baseline_b; }
    if (total > POLICY_LIVE_CAP) {
        pol_seterr(why, why_len, "policy pool cannot allocate candidate order/baseline");
        return POL_ERR_CAP;
    }

    struct pol_ctx *p = calloc(1, sizeof *p);
    if (p == NULL) {
        pol_seterr(why, why_len, "out of memory");
        return POL_ERR_NOMEM;
    }
    if (pthread_mutex_init(&p->mu, NULL) != 0) {
        free(p);
        pol_seterr(why, why_len, "mutex init failed");
        return POL_ERR;
    }
    p->live_cap = POLICY_LIVE_CAP;
    p->snapshot_cap = POLICY_SNAPSHOT_CAP;
    p->live_bytes = ctx_b;
    p->cand = opts->cand;
    p->ncand = opts->ncand;
    p->max_entries = max_entries;
    p->nbuckets = nbuckets;
    p->fallback_up = 0u;
    p->p0_live_intro = (opts->flags & POL_OPEN_NO_LIVE_INTRO) != 0u ? 0u : 1u;
    p->next_lease_id = 1u;
    p->save_gen = 1u;
    p->durable_gen = 0u;
    p->max_conc = (int)POLICY_MAX_CONCURRENT;
    p->hooks = opts->hooks;

    p->buckets = malloc(nbuckets * sizeof(int32_t));
    p->slots = calloc(max_entries, sizeof *p->slots);
    if (ntcp + nquic > 0u) { p->order[0] = calloc(ntcp + nquic, sizeof(uint16_t)); }
    if (opts->ncand > 0u) {
        p->is_legacy = calloc(opts->ncand, sizeof(uint8_t));
        p->unavail_until_ms = calloc(opts->ncand, sizeof(uint64_t));
    }
    if (p->buckets == NULL || p->slots == NULL ||
        ((ntcp + nquic) > 0u && p->order[0] == NULL) ||
        (opts->ncand > 0u && (p->is_legacy == NULL || p->unavail_until_ms == NULL))) {
        pol_free_internal(p, 1);
        pol_seterr(why, why_len, "out of memory allocating policy tables");
        return POL_ERR_NOMEM;
    }
    for (size_t i = 0; i < nbuckets; i++) { p->buckets[i] = -1; }
    p->live_bytes += table_b + order_b + legacy_b + unavail_b;
    if (opts->ncand > 0u) {
        p->order[1] = p->order[0] + ntcp;
        p->order_n[0] = ntcp;
        p->order_n[1] = nquic;
        /* Fill runtime order for each protocol. */
        size_t k = 0;
        for (size_t i = 0; i < opts->ncand; i++) {
            if ((opts->cand[i].proto_mask & POL_PROTO_BIT_TCP) != 0u) {
                p->order[0][k++] = (uint16_t)i;
            }
        }
        order_sort(p, p->order[0], ntcp);
        k = 0;
        for (size_t i = 0; i < opts->ncand; i++) {
            if ((opts->cand[i].proto_mask & POL_PROTO_BIT_QUIC) != 0u) {
                p->order[1][k++] = (uint16_t)i;
            }
        }
        order_sort(p, p->order[1], nquic);
    }
    p->baseline = NULL;
    p->baseline_n = 0;
    int rc = set_baseline_locked(p, opts->baseline, opts->nbaseline, 1, why, why_len);
    if (rc != POL_OK) {
        pol_free_internal(p, 1);
        return rc;
    }
    *out = p;
    return POL_OK;
}

int pol_open(struct pol_ctx **out, const char *policy_path, const char *legacy_desync_path,
             const struct pol_candidate_desc *cand, size_t ncand, uint64_t now_s,
             char *why, size_t why_len) {
    (void)policy_path;
    (void)legacy_desync_path;
    struct pol_open_opts opts;
    memset(&opts, 0, sizeof opts);
    opts.cand = cand;
    opts.ncand = ncand;
    opts.now_s = now_s;
    return pol_open_opts(out, &opts, why, why_len);
}

int pol_shutdown(struct pol_ctx *p, uint64_t now_mono_s, uint64_t now_wall_s,
                 int *save_error, char *why, size_t why_len) {
    (void)now_mono_s;
    (void)now_wall_s;
    if (save_error != NULL) { *save_error = 0; }
    if (why != NULL && why_len > 0u) { why[0] = '\0'; }
    if (p == NULL) { return POL_ERR_INVAL; }
    struct pol_saver_hooks hooks;
    pthread_mutex_lock(&p->mu);
    hooks = p->hooks;
    p->shutdown = 1u;
    pthread_mutex_unlock(&p->mu);
    if (hooks.shutdown == NULL) { return POL_OK; }
    int err = 0;
    int rc = hooks.shutdown(hooks.ctx, &err, why, why_len);
    if (save_error != NULL) { *save_error = err; }
    return rc == 0 ? POL_OK : POL_ERR;
}

/* ---- candidate public accessors ----------------------------------------- */

size_t pol_candidate_count(const struct pol_ctx *p) { return p != NULL ? p->ncand : 0u; }

const struct pol_candidate_desc *pol_candidate_desc_at(const struct pol_ctx *p, size_t index) {
    if (p == NULL || index >= p->ncand) { return NULL; }
    return &p->cand[index];
}

int pol_candidate_ref_at(const struct pol_ctx *p, uint16_t index,
                         struct pol_candidate_ref *out) {
    if (p == NULL || out == NULL || (size_t)index >= p->ncand) { return POL_ERR_INVAL; }
    out->index = index;
    out->reserved = 0;
    out->handle = p->cand[index].handle;
    return POL_OK;
}

int pol_candidate_find_id(const struct pol_ctx *p, const uint8_t *id, size_t id_len,
                          uint16_t *index) {
    if (p == NULL || id == NULL || id_len == 0u || id_len > POLICY_ID_MAX) {
        return POL_ERR_INVAL;
    }
    for (size_t i = 0; i < p->ncand; i++) {
        const struct pol_candidate_desc *d = &p->cand[i];
        if (id_eq(d->id, d->id_len, id, id_len)) {
            if (index != NULL) { *index = (uint16_t)i; }
            return POL_OK;
        }
    }
    return POL_ERR_NOENT;
}

size_t pol_candidate_order(const struct pol_ctx *p, uint8_t proto,
                           struct pol_candidate_ref *out, size_t cap) {
    if (p == NULL || !validate_proto(proto)) { return 0u; }
    const uint16_t *ord = p->order[proto];
    size_t n = p->order_n[proto];
    if (out != NULL) {
        size_t k = n < cap ? n : cap;
        for (size_t i = 0; i < k; i++) {
            uint16_t ci = ord[i];
            out[i].index = ci;
            out[i].reserved = 0;
            out[i].handle = p->cand[ci].handle;
        }
    }
    return n;
}

int pol_candidate_is_legacy(const struct pol_ctx *p, const struct pol_candidate_ref *c) {
    if (p == NULL || c == NULL || (size_t)c->index >= p->ncand) { return 0; }
    if (c->handle != p->cand[c->index].handle) { return 0; }
    return p->is_legacy[c->index] != 0u;
}

int pol_needs_probe_worker(const struct pol_ctx *p) {
    if (p == NULL) { return 0; }
    for (size_t i = 0; i < p->ncand; i++) {
        const struct pol_candidate_desc *d = &p->cand[i];
        if (p->is_legacy[i]) { continue; }
        if (candidate_is_noop(d)) { continue; }
        if ((d->flags & POL_CAND_CAN_PROBE) == 0u) { continue; }
        return 1;
    }
    return 0;
}

/* ---- COW snapshot ------------------------------------------------------- */

static int snap_entry_qsort(const void *a, const void *b) {
    const struct pol_entry *ea = *(const struct pol_entry *const *)a;
    const struct pol_entry *eb = *(const struct pol_entry *const *)b;
    int c = strcmp(ea->key, eb->key);
    if (c != 0) { return c; }
    return 0;
}

static int snap_intro_qsort(const void *a, const void *b) {
    const struct pol_intro_snap *ia = a;
    const struct pol_intro_snap *ib = b;
    if (ia->proto != ib->proto) { return ia->proto < ib->proto ? -1 : 1; }
    int c = strcmp(ia->route, ib->route);
    if (c != 0) { return c; }
    return strcmp(ia->host, ib->host);
}

static int snapshot_acquire_internal(struct pol_ctx *p, int skip_expired, uint64_t now_s,
                                     const struct pol_snapshot **out) {
    if (p == NULL || out == NULL) { return POL_ERR_INVAL; }
    *out = NULL;
    pthread_mutex_lock(&p->mu);
    size_t nentry = 0;
    for (size_t i = 0; i < p->count; i++) {
        struct pol_entry *e = p->slots[i];
        if (e->stat_count == 0u) { continue; }
        if (skip_expired && expired_at(e, now_s)) { continue; }
        nentry++;
    }
    size_t nintro = 0;
    for (size_t i = 0; i < POLICY_MAX_INTRO_KEYS; i++) {
        if (p->intro[i].used) { nintro++; }
    }
    size_t nbase = p->baseline_n;
    size_t off_entries = sizeof(struct pol_snapshot);
    size_t add_entries = nentry * sizeof(struct pol_entry *);
    size_t off_base = off_entries + add_entries;
    /* baseline slices need natural pointer alignment */
    off_base = (off_base + sizeof(void *) - 1u) & ~(size_t)(sizeof(void *) - 1u);
    size_t add_base = nbase * sizeof(struct pol_id_slice);
    size_t off_intro = off_base + add_base;
    /* intro entries contain uint64_t fields: keep 8-byte alignment on 32-bit */
    off_intro = (off_intro + 7u) & ~(size_t)7u;
    size_t add_intro = nintro * sizeof(struct pol_intro_snap);
    size_t total = off_intro + add_intro;
    if (total < off_intro) { total = SIZE_MAX; }
    if (total == SIZE_MAX || snap_reserve(p, total) != 0) {
        pthread_mutex_unlock(&p->mu);
        return POL_ERR_CAP;
    }
    struct pol_snapshot *snap = calloc(1, total);
    if (snap == NULL) {
        p->snapshot_bytes -= total;
        pthread_mutex_unlock(&p->mu);
        return POL_ERR_NOMEM;
    }
    snap->owner = p;
    snap->accounted = total;
    snap->entry_count = nentry;
    snap->intro_count = nintro;
    snap->baseline_count = nbase;
    snap->gen = p->save_gen;
    snap->policy_gen = p->gen;
    snap->flags = p->flags;
    copy_str(snap->token, sizeof snap->token, p->token);
    unsigned char *base = (unsigned char *)snap;
    snap->entries = (struct pol_entry **)(base + off_entries);
    snap->baseline = (struct pol_id_slice *)(base + off_base);
    snap->intro = (struct pol_intro_snap *)(base + off_intro);
    size_t k = 0;
    for (size_t i = 0; i < p->count; i++) {
        struct pol_entry *e = p->slots[i];
        if (e->stat_count == 0u) { continue; }
        if (skip_expired && expired_at(e, now_s)) { continue; }
        snap->entries[k++] = e;
        e->refs++;
    }
    if (nentry > 1u) { qsort(snap->entries, nentry, sizeof *snap->entries, snap_entry_qsort); }
    if (nbase > 0u) {
        memcpy(snap->baseline, p->baseline, nbase * sizeof *snap->baseline);
        if (nbase > 1u) { qsort(snap->baseline, nbase, sizeof *snap->baseline, id_slice_qsort); }
    }
    k = 0;
    for (size_t i = 0; i < POLICY_MAX_INTRO_KEYS; i++) {
        const struct pol_intro_key *ik = &p->intro[i];
        if (!ik->used) { continue; }
        struct pol_intro_snap *si = &snap->intro[k++];
        si->proto = ik->proto;
        si->route_len = ik->route_len;
        si->host_len = ik->host_len;
        si->tried_n = ik->tried_n;
        memcpy(si->route, ik->route, (size_t)ik->route_len + 1u);
        memcpy(si->host, ik->host, (size_t)ik->host_len + 1u);
        if (ik->tried_n > 0u) { memcpy(si->tried, ik->tried, ik->tried_n * sizeof(uint64_t)); }
    }
    if (nintro > 1u) { qsort(snap->intro, nintro, sizeof *snap->intro, snap_intro_qsort); }
    snap->next = p->snapshots;
    p->snapshots = snap;
    p->snapshot_count++;
    pthread_mutex_unlock(&p->mu);
    *out = snap;
    return POL_OK;
}

int pol_snapshot_acquire(struct pol_ctx *p, const struct pol_snapshot **out) {
    return snapshot_acquire_internal(p, 0, 0u, out);
}

int pol_snapshot_acquire_at(struct pol_ctx *p, uint64_t now_s,
                            const struct pol_snapshot **out) {
    return snapshot_acquire_internal(p, 1, now_s, out);
}

void pol_snapshot_release(struct pol_ctx *p, const struct pol_snapshot *snap_c) {
    if (p == NULL || snap_c == NULL) { return; }
    struct pol_snapshot *snap = (struct pol_snapshot *)(uintptr_t)snap_c;
    pthread_mutex_lock(&p->mu);
    if (snap->owner != p) {
        pthread_mutex_unlock(&p->mu);
        return;
    }
    struct pol_snapshot **pp = &p->snapshots;
    while (*pp != NULL && *pp != snap) { pp = &(*pp)->next; }
    if (*pp == snap) { *pp = snap->next; }
    for (size_t i = 0; i < snap->entry_count; i++) {
        struct pol_entry *e = snap->entries[i];
        if (e->refs > 0u) { e->refs--; }
        if (e->refs == 0u) {
            size_t b = entry_block_bytes(e->stats_cap);
            if (e->acct == POL_ACCT_SNAP) {
                p->snapshot_bytes -= b;
                if (p->retired_blocks > 0u) { p->retired_blocks--; }
            } else {
                p->live_bytes -= b;
            }
            free(e);
        }
    }
    p->snapshot_bytes -= snap->accounted;
    if (p->snapshot_count > 0u) { p->snapshot_count--; }
    pthread_mutex_unlock(&p->mu);
    free(snap);
}

uint32_t pol_snapshot_gen(const struct pol_snapshot *snap) { return snap ? snap->gen : 0u; }
uint32_t pol_snapshot_policy_gen(const struct pol_snapshot *snap) {
    return snap ? snap->policy_gen : 0u;
}
uint16_t pol_snapshot_flags(const struct pol_snapshot *snap) { return snap ? snap->flags : 0u; }
const char *pol_snapshot_token(const struct pol_snapshot *snap) {
    return snap ? snap->token : "";
}

size_t pol_snapshot_baseline_count(const struct pol_snapshot *snap) {
    return snap ? snap->baseline_count : 0u;
}

int pol_snapshot_baseline_at(const struct pol_snapshot *snap, size_t i, const uint8_t **id,
                             uint16_t *len) {
    if (snap == NULL || i >= snap->baseline_count) { return POL_ERR_INVAL; }
    if (id != NULL) { *id = snap->baseline[i].id; }
    if (len != NULL) { *len = snap->baseline[i].id_len; }
    return POL_OK;
}

size_t pol_snapshot_entry_count(const struct pol_snapshot *snap) {
    return snap ? snap->entry_count : 0u;
}

int pol_snapshot_entry_info(const struct pol_snapshot *snap, size_t i,
                            struct pol_snap_entry_info *out) {
    if (snap == NULL || out == NULL || i >= snap->entry_count) { return POL_ERR_INVAL; }
    const struct pol_entry *e = snap->entries[i];
    out->key = e->key;
    out->updated = e->updated;
    out->switched = e->switched;
    out->nhosts = e->nhosts;
    out->reserved = 0;
    out->stats_n = e->stat_count;
    return POL_OK;
}

int pol_snapshot_entry_host(const struct pol_snapshot *snap, size_t i, size_t h,
                            const char **host) {
    if (snap == NULL || host == NULL || i >= snap->entry_count) { return POL_ERR_INVAL; }
    const struct pol_entry *e = snap->entries[i];
    if (h >= e->nhosts) { return POL_ERR_INVAL; }
    *host = e->hosts[h];
    return POL_OK;
}

int pol_snapshot_entry_stat(const struct pol_snapshot *snap, size_t i, size_t k,
                            struct pol_snap_stat *out) {
    if (snap == NULL || out == NULL || i >= snap->entry_count) { return POL_ERR_INVAL; }
    const struct pol_entry *e = snap->entries[i];
    if (k >= e->stat_count) { return POL_ERR_INVAL; }
    const struct pol_ctx *p = snap->owner;
    /* k-th stat in canonical bytewise ID order (without copying entries) */
    const struct pol_stat *chosen = NULL;
    for (size_t a = 0; a < e->stat_count; a++) {
        const struct pol_stat *sa = &e->stats[a];
        const struct pol_candidate_desc *da = &p->cand[sa->cand];
        size_t rank = 0;
        for (size_t b = 0; b < e->stat_count; b++) {
            if (a == b) { continue; }
            const struct pol_stat *sb = &e->stats[b];
            const struct pol_candidate_desc *db = &p->cand[sb->cand];
            if (id_cmp(db->id, db->id_len, da->id, da->id_len) < 0) { rank++; }
        }
        if (rank == k) {
            chosen = sa;
            break;
        }
    }
    if (chosen == NULL) { return POL_ERR_INVAL; }
    const struct pol_candidate_desc *d = &p->cand[chosen->cand];
    out->id = d->id;
    out->id_len = d->id_len;
    out->reserved = 0;
    out->s = chosen->s;
    out->n = chosen->n;
    out->ewma = chosen->ewma;
    out->reason = chosen->reason;
    return POL_OK;
}

size_t pol_snapshot_intro_count(const struct pol_snapshot *snap) {
    return snap ? snap->intro_count : 0u;
}

int pol_snapshot_intro_at(const struct pol_snapshot *snap, size_t i, struct pol_snap_intro *out) {
    if (snap == NULL || out == NULL || i >= snap->intro_count) { return POL_ERR_INVAL; }
    const struct pol_intro_snap *si = &snap->intro[i];
    out->proto = si->proto;
    out->route_len = si->route_len;
    out->host_len = si->host_len;
    out->tried_n = si->tried_n;
    out->route = si->route;
    out->host = si->host;
    out->tried_fp = si->tried;
    return POL_OK;
}

/* ---- load/import staging ------------------------------------------------- */

int pol_load_begin(struct pol_ctx *p, const char *token, uint16_t flags,
                   const struct pol_id_slice *baseline, size_t nbaseline, char *why,
                   size_t why_len) {
    if (p == NULL || token == NULL) {
        pol_seterr(why, why_len, "invalid load arguments");
        return POL_ERR_INVAL;
    }
    if ((flags & (uint16_t)~(POLICY_FLAG_CLEARED | POLICY_FLAG_TOMBSTONE)) != 0u) {
        pol_seterr(why, why_len, "unknown policy flags");
        return POL_ERR_INVAL;
    }
    size_t tl = strlen(token);
    if (tl > POLICY_TOKEN_MAX) {
        pol_seterr(why, why_len, "route token too long");
        return POL_ERR_INVAL;
    }
    pthread_mutex_lock(&p->mu);
    if (p->count > 0u || p->load_started) {
        pthread_mutex_unlock(&p->mu);
        pol_seterr(why, why_len, "load_begin on non-empty policy");
        return POL_ERR_INVAL;
    }
    int rc = POL_OK;
    uint16_t new_flags = flags;
    if ((flags & POLICY_FLAG_TOMBSTONE) != 0u) {
        if (tl != 0u || (baseline != NULL && nbaseline != 0u)) {
            rc = POL_ERR_INVAL;
            pol_seterr(why, why_len, "TOMBSTONE must be empty");
        } else {
            rc = set_baseline_locked(p, NULL, 0u, 1, why, why_len);
            new_flags &= (uint16_t)~POLICY_FLAG_TOMBSTONE;
        }
    } else if (baseline != NULL) {
        rc = set_baseline_locked(p, baseline, nbaseline, 0, why, why_len);
    } else {
        rc = set_baseline_locked(p, NULL, 0u, 1, why, why_len);
    }
    if (rc == POL_OK) {
        memcpy(p->token, token, tl + 1u);
        p->flags = new_flags;
        memset(p->unavail_until_ms, 0, p->ncand * sizeof(uint64_t));
        p->load_started = 1u;
    }
    pthread_mutex_unlock(&p->mu);
    return rc;
}

static int load_map_stat_candidate(const struct pol_ctx *p, const uint8_t *id, uint16_t id_len) {
    for (size_t i = 0; i < p->ncand; i++) {
        if (id_eq(p->cand[i].id, p->cand[i].id_len, id, id_len)) { return (int)i; }
    }
    return -1;
}

int pol_load_entry(struct pol_ctx *p, const struct pol_load_entry *e,
                   struct pol_load_result *res, char *why, size_t why_len) {
    if (p == NULL || e == NULL || e->key == NULL) {
        pol_seterr(why, why_len, "invalid load entry");
        return POL_ERR_INVAL;
    }
    size_t kl = strlen(e->key);
    if (kl == 0u || kl >= POLICY_KEY_MAX) {
        pol_seterr(why, why_len, "entry key length invalid");
        return POL_ERR_INVAL;
    }
    if (e->hosts == NULL && e->nhosts > 0u) {
        pol_seterr(why, why_len, "entry hosts missing");
        return POL_ERR_INVAL;
    }
    if (e->nhosts > POLICY_HOSTS_MAX) {
        pol_seterr(why, why_len, "entry hosts count invalid");
        return POL_ERR_INVAL;
    }
    for (uint8_t h = 0; h < e->nhosts; h++) {
        if (e->hosts[h] == NULL) {
            pol_seterr(why, why_len, "entry host null");
            return POL_ERR_INVAL;
        }
        size_t hl = strlen(e->hosts[h]);
        if (hl == 0u || hl >= POLICY_HOSTKEY_MAX) {
            pol_seterr(why, why_len, "entry host length invalid");
            return POL_ERR_INVAL;
        }
        for (uint8_t j = 0; j < h; j++) {
            if (strcmp(e->hosts[h], e->hosts[j]) == 0) {
                pol_seterr(why, why_len, "duplicate entry host");
                return POL_ERR_INVAL;
            }
        }
    }
    if (e->stats == NULL && e->nstats > 0u) {
        pol_seterr(why, why_len, "entry stats missing");
        return POL_ERR_INVAL;
    }
    if (e->nstats == 0u || e->nstats > POLICY_FORMAT_MAX_STATS) {
        pol_seterr(why, why_len, "entry stats count invalid");
        return POL_ERR_INVAL;
    }
    size_t total = e->nstats;
    pthread_mutex_lock(&p->mu);
    if (find_key_locked(p, e->key) != NULL) {
        pthread_mutex_unlock(&p->mu);
        pol_seterr(why, why_len, "duplicate entry key");
        return POL_ERR_INVAL;
    }
    if (p->count >= p->max_entries) {
        pthread_mutex_unlock(&p->mu);
        pol_seterr(why, why_len, "entry limit reached");
        return POL_ERR_CAP;
    }
    size_t b = entry_block_bytes(total);
    if (b == SIZE_MAX || b > p->live_cap || p->live_bytes > p->live_cap - b) {
        pthread_mutex_unlock(&p->mu);
        pol_seterr(why, why_len, "policy pool cannot hold entry");
        return POL_ERR_CAP;
    }
    struct pol_entry *ne = calloc(1, b);
    if (ne == NULL) {
        pthread_mutex_unlock(&p->mu);
        pol_seterr(why, why_len, "out of memory");
        return POL_ERR_NOMEM;
    }
    p->live_bytes += b;
    ne->refs = 1u;
    ne->acct = POL_ACCT_LIVE;
    ne->next = -1;
    ne->slot = -1;
    ne->hash = fnv_key(e->key);
    ne->updated = e->updated;
    ne->switched = e->switched;
    ne->stats_cap = (uint16_t)total;
    ne->nhosts = e->nhosts;
    copy_str(ne->key, sizeof ne->key, e->key);
    for (uint8_t h = 0; h < e->nhosts; h++) {
        copy_str(ne->hosts[h], POLICY_HOSTKEY_MAX, e->hosts[h]);
    }
    size_t inserted = 0;
    size_t unknown = 0;
    for (uint16_t k = 0; k < e->nstats; k++) {
        const struct pol_load_stat *st = &e->stats[k];
        if (st->id == NULL || st->id_len == 0u || st->id_len > POLICY_ID_MAX) {
            free(ne);
            p->live_bytes -= b;
            pthread_mutex_unlock(&p->mu);
            pol_seterr(why, why_len, "stat id invalid");
            return POL_ERR_INVAL;
        }
        const char *reason = st->reason != NULL ? st->reason : "";
        if (strlen(reason) >= POLICY_REASON_MAX) {
            free(ne);
            p->live_bytes -= b;
            pthread_mutex_unlock(&p->mu);
            pol_seterr(why, why_len, "stat reason too long");
            return POL_ERR_INVAL;
        }
        if (st->n == 0u || st->s > st->n) {
            free(ne);
            p->live_bytes -= b;
            pthread_mutex_unlock(&p->mu);
            pol_seterr(why, why_len, "stat s/n invalid");
            return POL_ERR_INVAL;
        }
        int ci = load_map_stat_candidate(p, st->id, st->id_len);
        if (ci < 0) {
            unknown++;
            continue;
        }
        if (stat_find(ne, (uint16_t)ci) != NULL) {
            free(ne);
            p->live_bytes -= b;
            pthread_mutex_unlock(&p->mu);
            pol_seterr(why, why_len, "duplicate stat id");
            return POL_ERR_INVAL;
        }
        /* sorted insertion by candidate index */
        size_t pos = inserted;
        while (pos > 0u && ne->stats[pos - 1u].cand > (uint16_t)ci) {
            ne->stats[pos] = ne->stats[pos - 1u];
            pos--;
        }
        memset(&ne->stats[pos], 0, sizeof(struct pol_stat));
        ne->stats[pos].cand = (uint16_t)ci;
        ne->stats[pos].s = st->s;
        ne->stats[pos].n = st->n;
        ne->stats[pos].ewma = st->ewma;
        copy_str(ne->stats[pos].reason, sizeof ne->stats[pos].reason, reason);
        inserted++;
    }
    if (inserted == 0u) {
        free(ne);
        p->live_bytes -= b;
        if (res != NULL) {
            res->dropped_entries++;
            res->unknown_stats += unknown;
        }
        pthread_mutex_unlock(&p->mu);
        return POL_OK;
    }
    ne->stat_count = (uint16_t)inserted;
    insert_new_slot_locked(p, ne);
    p->flags &= (uint16_t)~POLICY_FLAG_CLEARED;
    if (res != NULL) {
        res->loaded_entries++;
        res->unknown_stats += unknown;
    }
    pthread_mutex_unlock(&p->mu);
    return POL_OK;
}

int pol_load_intro(struct pol_ctx *p, uint8_t proto, const char *route, const char *host,
                   const uint64_t *tried_fp, size_t ntried, char *why, size_t why_len) {
    if (p == NULL || route == NULL || host == NULL || !validate_proto(proto)) {
        pol_seterr(why, why_len, "invalid intro ledger entry");
        return POL_ERR_INVAL;
    }
    size_t rl = strlen(route);
    size_t hl = strlen(host);
    if (rl > POLICY_TOKEN_MAX || hl == 0u || hl > POLICY_HOST_MAX) {
        pol_seterr(why, why_len, "intro ledger key length invalid");
        return POL_ERR_INVAL;
    }
    if (ntried > POLICY_MAX_INTRO_IDS || (ntried > 0u && tried_fp == NULL)) {
        pol_seterr(why, why_len, "intro ledger tried count invalid");
        return POL_ERR_INVAL;
    }
    if (ntried > 1u) {
        for (size_t i = 1; i < ntried; i++) {
            if (tried_fp[i] <= tried_fp[i - 1u]) {
                pol_seterr(why, why_len, "intro ledger fingerprints not sorted/unique");
                return POL_ERR_INVAL;
            }
        }
    }
    pthread_mutex_lock(&p->mu);
    for (size_t i = 0; i < POLICY_MAX_INTRO_KEYS; i++) {
        const struct pol_intro_key *ik = &p->intro[i];
        if (ik->used && ik->proto == proto && ik->route_len == rl && ik->host_len == hl &&
            memcmp(ik->route, route, rl + 1u) == 0 && memcmp(ik->host, host, hl + 1u) == 0) {
            pthread_mutex_unlock(&p->mu);
            pol_seterr(why, why_len, "duplicate intro ledger key");
            return POL_ERR_INVAL;
        }
    }
    size_t slot = POLICY_MAX_INTRO_KEYS;
    for (size_t i = 0; i < POLICY_MAX_INTRO_KEYS; i++) {
        if (!p->intro[i].used) {
            slot = i;
            break;
        }
    }
    if (slot == POLICY_MAX_INTRO_KEYS) {
        pthread_mutex_unlock(&p->mu);
        pol_seterr(why, why_len, "intro ledger full");
        return POL_ERR_CAP;
    }
    struct pol_intro_key *ik = &p->intro[slot];
    memset(ik, 0, sizeof *ik);
    ik->used = 1u;
    ik->proto = proto;
    ik->route_len = (uint8_t)rl;
    ik->host_len = (uint8_t)hl;
    ik->tried_n = (uint8_t)ntried;
    memcpy(ik->route, route, rl + 1u);
    memcpy(ik->host, host, hl + 1u);
    if (ntried > 0u) { memcpy(ik->tried, tried_fp, ntried * sizeof(uint64_t)); }
    ik->lru = ++p->intro_tick;
    pthread_mutex_unlock(&p->mu);
    return POL_OK;
}

int pol_load_finish(struct pol_ctx *p, char *why, size_t why_len) {
    (void)why;
    (void)why_len;
    if (p == NULL) { return POL_ERR_INVAL; }
    pthread_mutex_lock(&p->mu);
    if (!p->load_started) {
        pthread_mutex_unlock(&p->mu);
        return POL_ERR_INVAL;
    }
    if (p->count > 0u) { p->flags &= (uint16_t)~POLICY_FLAG_CLEARED; }
    p->dirty = 0u;
    p->save_gen = 1u;
    p->durable_gen = 0u;
    p->clear_pending = 0u;
    pthread_mutex_unlock(&p->mu);
    return POL_OK;
}

/* ---- record / peek / rank / learned / sweep order ------------------------ */

int pol_record(struct pol_ctx *p, uint8_t proto, const char *host, const struct pol_candidate_ref *c,
               int success, uint32_t latency_ms, const char *reason, uint64_t now_s, int levels,
               int live) {
    if (p == NULL || c == NULL || !validate_proto(proto) || host == NULL) {
        return POL_ERR_INVAL;
    }
    char hn[POLICY_HOST_MAX + 1];
    if (normalize_host(host, hn) != 0) { return POL_ERR_INVAL; }
    if ((size_t)c->index >= p->ncand || c->handle != p->cand[c->index].handle) {
        return POL_ERR_INVAL;
    }
    pthread_mutex_lock(&p->mu);
    int rc = record_locked(p, proto, hn, c->index, success, latency_ms, reason, now_s, levels,
                           live);
    pthread_mutex_unlock(&p->mu);
    return rc;
}

int pol_peek(struct pol_ctx *p, uint8_t proto, const char *host, uint16_t cand_index,
             uint64_t now_s, double *score) {
    if (p == NULL || score == NULL || !validate_proto(proto) || (size_t)cand_index >= p->ncand) {
        return POL_ERR_INVAL;
    }
    char hn[POLICY_HOST_MAX + 1];
    if (normalize_host(host, hn) != 0) { return POL_ERR_INVAL; }
    struct pol_keys ks;
    uint32_t bit = pol_proto_bit(proto);
    if ((p->cand[cand_index].proto_mask & bit) == 0u) {
        *score = 0.5;
        return POL_OK;
    }
    pthread_mutex_lock(&p->mu);
    build_keys(p, proto, hn, &ks);
    *score = weight_locked(p, &ks, cand_index, now_s);
    pthread_mutex_unlock(&p->mu);
    return POL_OK;
}

size_t pol_rank(struct pol_ctx *p, uint8_t proto, const char *host, uint64_t now_s,
                struct pol_candidate_ref *out, size_t cap) {
    if (p == NULL || !validate_proto(proto)) { return 0u; }
    char hn[POLICY_HOST_MAX + 1];
    struct pol_keys ks;
    int have = 0;
    if (host != NULL && *host != '\0' && normalize_host(host, hn) == 0) {
        have = 1;
        pthread_mutex_lock(&p->mu);
        build_keys(p, proto, hn, &ks);
        pthread_mutex_unlock(&p->mu);
    }
    pthread_mutex_lock(&p->mu);
    size_t n = p->order_n[proto];
    if (n == 0u) {
        pthread_mutex_unlock(&p->mu);
        return 0u;
    }
    size_t wbytes = n * sizeof(double);
    size_t abytes = n * sizeof(uint16_t);
    size_t lbytes = n * sizeof(uint8_t);
    size_t total = wbytes + abytes + lbytes;
    int accounted = 0;
    unsigned char *tmp = tmp_alloc_soft_locked(p, total, &accounted);
    if (tmp == NULL) {
        pthread_mutex_unlock(&p->mu);
        return 0u;
    }
    double *w = (double *)(void *)tmp;
    uint16_t *all = (uint16_t *)(void *)(tmp + wbytes);
    uint8_t *lost = tmp + wbytes + abytes;
    size_t cnt = rank_locked(p, proto, have ? &ks : NULL, now_s, w, lost, all);
    size_t k = cnt < cap ? cnt : cap;
    if (out != NULL) {
        for (size_t i = 0; i < k; i++) {
            uint16_t ci = all[i];
            out[i].index = ci;
            out[i].reserved = 0;
            out[i].handle = p->cand[ci].handle;
        }
    }
    tmp_free_soft_locked(p, tmp, total, accounted);
    pthread_mutex_unlock(&p->mu);
    return k;
}

static int cooled_down_ms(const struct pol_ctx *p, uint16_t cand, uint64_t now_ms) {
    return cand < p->ncand && p->unavail_until_ms[cand] > now_ms;
}

static uint64_t now_s_to_ms(uint64_t now_s) {
    if (now_s > UINT64_MAX / 1000u) { return UINT64_MAX; }
    return now_s * 1000u;
}

static int learned_locked(struct pol_ctx *p, uint8_t proto, const struct pol_keys *ks,
                          uint64_t now_s, uint16_t *out) {
    const struct pol_entry *e = host_entry_locked(p, ks, now_s);
    if (e == NULL) { return 0; }
    const uint16_t *ord = p->order[proto];
    size_t n = p->order_n[proto];
    uint64_t ms = now_s_to_ms(now_s);
    int best = -1;
    double bs = 0.0;
    for (size_t i = 0; i < n; i++) {
        uint16_t cand = ord[i];
        if (cooled_down_ms(p, cand, ms)) { continue; }
        if ((p->cand[cand].flags & POL_CAND_CAN_PLAY) == 0u) { continue; }
        const struct pol_stat *sl = stat_find_const(e, cand);
        if (sl == NULL || sl->s == 0u || strcmp(sl->reason, k_reason_ok) != 0) { continue; }
        double sc = host_score_slot(sl);
        if (best < 0 || sc > bs) {
            best = (int)cand;
            bs = sc;
        }
    }
    if (best < 0) { return 0; }
    *out = (uint16_t)best;
    return 1;
}

int pol_learned(struct pol_ctx *p, uint8_t proto, const char *host, uint64_t now_s,
                struct pol_candidate_ref *out) {
    if (p == NULL || out == NULL || !validate_proto(proto) || host == NULL) {
        return POL_ERR_INVAL;
    }
    char hn[POLICY_HOST_MAX + 1];
    if (normalize_host(host, hn) != 0) { return POL_ERR_INVAL; }
    struct pol_keys ks;
    uint16_t cand = 0;
    pthread_mutex_lock(&p->mu);
    build_keys(p, proto, hn, &ks);
    int got = learned_locked(p, proto, &ks, now_s, &cand);
    if (got) {
        out->index = cand;
        out->reserved = 0;
        out->handle = p->cand[cand].handle;
    }
    pthread_mutex_unlock(&p->mu);
    return got;
}

static int closed_entry_locked(const struct pol_ctx *p, const struct pol_entry *e, uint8_t proto,
                               uint64_t now_s) {
    if (e == NULL || expired_at(e, now_s)) { return 0; }
    const uint16_t *ord = p->order[proto];
    size_t n = p->order_n[proto];
    if (n == 0u) { return 0; }
    for (size_t i = 0; i < n; i++) {
        const struct pol_stat *sl = stat_find_const(e, ord[i]);
        if (sl == NULL || sl->n == 0u || sl->s != 0u) { return 0; }
    }
    return 1;
}

int pol_closed_quic(struct pol_ctx *p, const char *host, uint64_t now_s) {
    if (p == NULL || host == NULL) { return 0; }
    char hn[POLICY_HOST_MAX + 1];
    if (normalize_host(host, hn) != 0) { return 0; }
    struct pol_keys ks;
    pthread_mutex_lock(&p->mu);
    build_keys(p, POL_PROTO_QUIC, hn, &ks);
    struct pol_entry *e = find_key_locked(p, ks.k[0]);
    int closed = e != NULL && (e->fb_silent != 0u ||
                               closed_entry_locked(p, e, POL_PROTO_QUIC, now_s));
    pthread_mutex_unlock(&p->mu);
    return closed;
}

int pol_fb_silent_on(struct pol_ctx *p, const char *host) {
    if (p == NULL || host == NULL) { return 0; }
    char hn[POLICY_HOST_MAX + 1];
    if (normalize_host(host, hn) != 0) { return 0; }
    struct pol_keys ks;
    pthread_mutex_lock(&p->mu);
    build_keys(p, POL_PROTO_QUIC, hn, &ks);
    struct pol_entry *e = find_key_locked(p, ks.k[0]);
    int on = e != NULL && e->fb_silent != 0u;
    pthread_mutex_unlock(&p->mu);
    return on;
}

void pol_fb_silent_set(struct pol_ctx *p, const char *host, uint64_t now_s) {
    if (p == NULL || host == NULL) { return; }
    char hn[POLICY_HOST_MAX + 1];
    if (normalize_host(host, hn) != 0) { return; }
    struct pol_keys ks;
    pthread_mutex_lock(&p->mu);
    build_keys(p, POL_PROTO_QUIC, hn, &ks);
    struct pol_entry *e = find_key_locked(p, ks.k[0]);
    if (e == NULL && p->count < p->max_entries) {
        e = get_or_add_locked(p, ks.k[0], now_s, NULL, 0);
    }
    if (e != NULL && e->fb_silent == 0u) {
        e->fb_silent = 1u;
        e->pending = 1u;
    }
    pthread_mutex_unlock(&p->mu);
}

void pol_fb_silent_reset(struct pol_ctx *p) {
    if (p == NULL) { return; }
    pthread_mutex_lock(&p->mu);
    for (size_t i = 0; i < p->count; i++) {
        struct pol_entry *e = p->slots[i];
        if (e->fb_silent != 0u) { e->pending = 1u; }
        e->fb_silent = 0u;
    }
    pthread_mutex_unlock(&p->mu);
}

int pol_record_plain_host_loss(struct pol_ctx *p, uint32_t gen, uint8_t proto, const char *host,
                               const char *reason, uint32_t latency_ms, uint64_t now_s,
                               int live) {
    if (p == NULL || !validate_proto(proto) || host == NULL) { return POL_ERR_INVAL; }
    char hn[POLICY_HOST_MAX + 1];
    if (normalize_host(host, hn) != 0) { return POL_ERR_INVAL; }
    pthread_mutex_lock(&p->mu);
    if (gen != p->gen) {
        pthread_mutex_unlock(&p->mu);
        return POL_STALE;
    }
    /* find D1 plain/no-op candidate (slot 0) for this protocol */
    const uint16_t *ord = p->order[proto];
    size_t n = p->order_n[proto];
    int cand = -1;
    for (size_t i = 0; i < n; i++) {
        const struct pol_candidate_desc *d = &p->cand[ord[i]];
        if (d->engine == POL_ENGINE_D1 && d->has_legacy_slot == 1u && d->legacy_slot == 0) {
            cand = (int)ord[i];
            break;
        }
    }
    if (cand < 0) {
        pthread_mutex_unlock(&p->mu);
        return POL_ERR_NOENT;
    }
    int rc = record_locked(p, proto, hn, (uint16_t)cand, 0, latency_ms, reason, now_s, 1, live);
    pthread_mutex_unlock(&p->mu);
    return rc;
}

size_t pol_drop_expired(struct pol_ctx *p, uint64_t now_s) {
    if (p == NULL) { return 0u; }
    pthread_mutex_lock(&p->mu);
    size_t kept = 0, dropped = 0;
    for (size_t i = 0; i < p->count; i++) {
        struct pol_entry *e = p->slots[i];
        if (expired_at(e, now_s) && can_retire_locked(p, e)) {
            retire_live_entry_locked(p, e);
            dropped++;
        } else {
            p->slots[kept++] = e;
        }
    }
    for (size_t i = kept; i < p->count; i++) { p->slots[i] = NULL; }
    p->count = kept;
    if (dropped > 0u) {
        rebuild_buckets_locked(p);
        p->dirty = 1u;
        p->save_gen++;
    }
    pthread_mutex_unlock(&p->mu);
    return dropped;
}

/* ---- intro ledger / cooldown -------------------------------------------- */

static struct pol_intro_key *intro_find_locked(struct pol_ctx *p, uint8_t proto,
                                              const char *route, size_t rl, const char *host,
                                              size_t hl) {
    for (size_t i = 0; i < POLICY_MAX_INTRO_KEYS; i++) {
        struct pol_intro_key *ik = &p->intro[i];
        if (!ik->used) { continue; }
        if (ik->proto == proto && ik->route_len == rl && ik->host_len == hl &&
            memcmp(ik->route, route, rl + 1u) == 0 && memcmp(ik->host, host, hl + 1u) == 0) {
            return ik;
        }
    }
    return NULL;
}

static int intro_has_fp(const struct pol_intro_key *ik, uint64_t fp) {
    for (size_t i = 0; i < ik->tried_n; i++) {
        if (ik->tried[i] == fp) { return 1; }
    }
    return 0;
}

static int intro_add_fp_sorted(struct pol_intro_key *ik, uint64_t fp) {
    if (intro_has_fp(ik, fp)) { return 0; }
    if (ik->tried_n >= POLICY_MAX_INTRO_IDS) { return 0; }
    size_t pos = 0;
    while (pos < ik->tried_n && ik->tried[pos] < fp) { pos++; }
    if (pos < ik->tried_n) {
        memmove(&ik->tried[pos + 1u], &ik->tried[pos],
                (size_t)(ik->tried_n - pos) * sizeof(uint64_t));
    }
    ik->tried[pos] = fp;
    ik->tried_n++;
    return 1;
}

/* Finds/creates ledger entry for (proto, route, host) and records the offered
 * candidate fingerprint.  Returns 1 if newly added, 0 if already present/full. */
static int intro_mark_locked(struct pol_ctx *p, uint8_t proto, const char *host,
                             uint16_t cand) {
    size_t rl = strlen(p->token);
    size_t hl = strlen(host);
    struct pol_intro_key *ik = intro_find_locked(p, proto, p->token, rl, host, hl);
    if (ik == NULL) {
        size_t slot = POLICY_MAX_INTRO_KEYS;
        for (size_t i = 0; i < POLICY_MAX_INTRO_KEYS; i++) {
            if (!p->intro[i].used) {
                slot = i;
                break;
            }
        }
        if (slot == POLICY_MAX_INTRO_KEYS) {
            /* LRU eviction */
            slot = 0;
            for (size_t i = 1; i < POLICY_MAX_INTRO_KEYS; i++) {
                if (p->intro[i].lru < p->intro[slot].lru) { slot = i; }
            }
        }
        ik = &p->intro[slot];
        memset(ik, 0, sizeof *ik);
        ik->used = 1u;
        ik->proto = proto;
        ik->route_len = (uint8_t)rl;
        ik->host_len = (uint8_t)hl;
        memcpy(ik->route, p->token, rl + 1u);
        memcpy(ik->host, host, hl + 1u);
    }
    ik->lru = ++p->intro_tick;
    uint64_t fp = cand_fp(&p->cand[cand]);
    if (!intro_add_fp_sorted(ik, fp)) { return 0; }
    p->dirty = 1u;
    p->save_gen++;
    return 1;
}

/* Finds first intro candidate in proto runtime base order satisfying POLICY
 * §5.3: non-legacy, not D1 no-op/PLAIN, capable flag set, not cooled down, no
 * observations in host/parent/global for current route+proto, not in ledger.
 * Returns candidate index or -1. */
static int find_intro_locked(struct pol_ctx *p, uint8_t proto, const char *host,
                             const struct pol_keys *ks, uint64_t now_s, uint8_t need_flag) {
    size_t rl = strlen(p->token);
    size_t hl = strlen(host);
    const struct pol_intro_key *ik = intro_find_locked(p, proto, p->token, rl, host, hl);
    if (ik != NULL && ik->tried_n >= POLICY_MAX_INTRO_IDS) { return -1; }
    const uint16_t *ord = p->order[proto];
    size_t n = p->order_n[proto];
    uint64_t ms = now_s_to_ms(now_s);
    for (size_t i = 0; i < n; i++) {
        uint16_t cand = ord[i];
        const struct pol_candidate_desc *d = &p->cand[cand];
        if (candidate_is_noop(d)) { continue; }
        if (p->is_legacy[cand]) { continue; }
        if ((d->flags & need_flag) == 0u) { continue; }
        if (cooled_down_ms(p, cand, ms)) { continue; }
        if (ik != NULL && intro_has_fp(ik, cand_fp(d))) { continue; }
        int observed = 0;
        for (int ki = 0; ki < ks->n && !observed; ki++) {
            const struct pol_entry *e = find_key_locked(p, ks->k[ki]);
            if (e == NULL || expired_at(e, now_s)) { continue; }
            const struct pol_stat *sl = stat_find_const(e, cand);
            if (sl != NULL && sl->n > 0u) { observed = 1; }
        }
        if (observed) { continue; }
        return (int)cand;
    }
    return -1;
}

int pol_probe_intro_mark(struct pol_ctx *p, const struct pol_candidate_ref *c, uint8_t outcome,
                         uint64_t now_s) {
    if (p == NULL || c == NULL || (size_t)c->index >= p->ncand ||
        c->handle != p->cand[c->index].handle) {
        return POL_ERR_INVAL;
    }
    if (outcome == POL_LOCAL_ERROR) {
        return pol_local_unavailable(p, c, now_s_to_ms(now_s));
    }
    return POL_OK;
}

int pol_intro_tried(const struct pol_ctx *p, uint8_t proto, const char *host,
                    const struct pol_candidate_ref *c) {
    if (p == NULL || host == NULL || c == NULL || !validate_proto(proto) ||
        (size_t)c->index >= p->ncand) {
        return 0;
    }
    char hn[POLICY_HOST_MAX + 1];
    if (normalize_host(host, hn) != 0) { return 0; }
    pthread_mutex_lock((pthread_mutex_t *)&p->mu);
    const struct pol_intro_key *ik =
        intro_find_locked((struct pol_ctx *)p, proto, p->token, strlen(p->token), hn, strlen(hn));
    int tried = ik != NULL && intro_has_fp(ik, cand_fp(&p->cand[c->index]));
    pthread_mutex_unlock((pthread_mutex_t *)&p->mu);
    return tried;
}

int pol_local_unavailable(struct pol_ctx *p, const struct pol_candidate_ref *c,
                          uint64_t now_ms) {
    if (p == NULL || c == NULL || (size_t)c->index >= p->ncand ||
        c->handle != p->cand[c->index].handle) {
        return POL_ERR_INVAL;
    }
    pthread_mutex_lock(&p->mu);
    uint64_t until;
    if (now_ms > UINT64_MAX - (uint64_t)POLICY_LOCAL_COOLDOWN_MS) {
        until = UINT64_MAX;
    } else {
        until = now_ms + (uint64_t)POLICY_LOCAL_COOLDOWN_MS;
    }
    if (p->unavail_until_ms[c->index] < until) { p->unavail_until_ms[c->index] = until; }
    pthread_mutex_unlock(&p->mu);
    return POL_OK;
}

int pol_is_locally_unavailable(const struct pol_ctx *p, const struct pol_candidate_ref *c,
                               uint64_t now_ms) {
    if (p == NULL || c == NULL || (size_t)c->index >= p->ncand) { return 0; }
    return p->unavail_until_ms[c->index] > now_ms;
}

/* ---- stream leases / concurrency ---------------------------------------- */

static int act_key_build(uint8_t proto, const char *host, char *out, size_t cap) {
    int n = snprintf(out, cap, "%s%s", proto_prefix(proto), host);
    return n > 0 && (size_t)n < cap ? 0 : -1;
}

/* Mirrors dsymem_acquire: 2 per key, 32 global, table 64 slots. */
static int act_acquire_locked(struct pol_ctx *p, uint8_t proto, const char *host,
                              int16_t *slot_out) {
    char key[POL_ACT_KEY_MAX];
    *slot_out = -1;
    if (act_key_build(proto, host, key, sizeof key) != 0) { return 0; }
    int slot = -1, free_slot = -1;
    for (int i = 0; i < (int)POLICY_ACT_MAX; i++) {
        if (p->act[i].n > 0) {
            if (strcmp(p->act[i].key, key) == 0) { slot = i; }
        } else if (free_slot < 0) {
            free_slot = i;
        }
    }
    int cur = slot >= 0 ? p->act[slot].n : 0;
    if (cur < p->max_conc && p->total_active < (int)POLICY_ACT_GLOBAL) {
        if (slot < 0) { slot = free_slot; }
        if (slot >= 0) {
            if (cur == 0) { copy_str(p->act[slot].key, sizeof p->act[slot].key, key); }
            p->act[slot].n++;
            p->total_active++;
            *slot_out = (int16_t)slot;
            return 1;
        }
    }
    return 0;
}

static void act_release_slot_locked(struct pol_ctx *p, int16_t slot) {
    if (slot < 0 || slot >= (int)POLICY_ACT_MAX) { return; }
    if (p->act[slot].n > 0) {
        p->act[slot].n--;
        if (p->total_active > 0) { p->total_active--; }
    }
}

static struct pol_lease *lease_find_locked(struct pol_ctx *p, uint32_t lease_id) {
    if (lease_id == 0u) { return NULL; }
    for (struct pol_lease *l = p->leases; l != NULL; l = l->next) {
        if (l->id == lease_id) { return l; }
    }
    return NULL;
}

static void lease_sync(struct pol_stream *st, const struct pol_lease *l) {
    if (st == NULL || l == NULL) { return; }
    st->lease_id = l->id;
    st->gen = l->gen;
    st->attempts = l->attempts;
    st->tried = l->tried;
    st->cur = l->cur;
    st->order_n = l->order_n;
    st->intro_index = l->intro_index;
    st->has_intro = l->has_intro;
    st->lease_active = 1u;
    st->probe = l->probe;
    st->stopped = l->stopped;
    st->learned_boost = l->learned_boost;
}

static void lease_release_locked(struct pol_ctx *p, struct pol_lease *l) {
    if (l->act_slot >= 0) {
        act_release_slot_locked(p, l->act_slot);
        l->act_slot = -1;
    }
    struct pol_lease **pp = &p->leases;
    while (*pp != NULL && *pp != l) { pp = &(*pp)->next; }
    if (*pp == l) { *pp = l->next; }
    if (p->lease_count > 0u) { p->lease_count--; }
    p->live_bytes -= lease_block_bytes(p, l);
    free(l);
}

int pol_stream_begin(struct pol_ctx *p, uint8_t proto, const char *host, uint64_t now_s,
                     int has_fallback, int fallback_up, const struct pol_candidate_ref *front,
                     int learned_boost, struct pol_stream *st) {
    (void)has_fallback;
    (void)fallback_up;
    (void)now_s;
    if (p == NULL || st == NULL || !validate_proto(proto) || host == NULL) {
        return POL_ERR_INVAL;
    }
    memset(st, 0, sizeof *st);
    char hn[POLICY_HOST_MAX + 1];
    if (normalize_host(host, hn) != 0) { return POL_ERR_INVAL; }
    pthread_mutex_lock(&p->mu);
    if (p->shutdown) {
        pthread_mutex_unlock(&p->mu);
        return POL_ERR_INVAL;
    }
    size_t cap = p->order_n[proto];
    struct pol_keys ks;
    build_keys(p, proto, hn, &ks);
    size_t wbytes = cap * sizeof(double);
    size_t lbytes = cap * sizeof(uint8_t);
    size_t total = wbytes + lbytes;
    size_t lb = sizeof(struct pol_lease) + cap * sizeof(uint16_t);
    if (lb > p->live_cap || total > p->live_cap - lb) {
        pthread_mutex_unlock(&p->mu);
        return POL_ERR_CAP;
    }
    if (ensure_room_for_extra_locked(p, lb + total, NULL, 0) != 0) {
        pthread_mutex_unlock(&p->mu);
        return POL_ERR_CAP;
    }
    unsigned char *tmp = NULL;
    if (total > 0u) {
        tmp = tmp_alloc_locked(p, total);
        if (tmp == NULL) {
            pthread_mutex_unlock(&p->mu);
            return POL_ERR_NOMEM;
        }
    }
    struct pol_lease *l = calloc(1, lb);
    if (l == NULL) {
        tmp_free_locked(p, tmp, total);
        pthread_mutex_unlock(&p->mu);
        return POL_ERR_NOMEM;
    }
    p->live_bytes += lb;
    l->act_slot = -1;
    l->proto = proto;
    copy_str(l->host, sizeof l->host, hn);
    double *w = tmp != NULL ? (double *)(void *)tmp : NULL;
    uint8_t *lost = tmp != NULL ? (uint8_t *)(tmp + wbytes) : NULL;
    size_t n = 0;
    if (cap > 0u) {
        (void)rank_locked(p, proto, &ks, now_s, w, lost, l->order);
        n = cap;
    }
    tmp_free_locked(p, tmp, total);
    /* filter to playable, non-cooled candidates */
    uint64_t ms = now_s_to_ms(now_s);
    size_t kn = 0;
    for (size_t i = 0; i < n; i++) {
        uint16_t ci = l->order[i];
        if ((p->cand[ci].flags & POL_CAND_CAN_PLAY) == 0u) { continue; }
        if (cooled_down_ms(p, ci, ms)) { continue; }
        l->order[kn++] = ci;
    }
    l->order_n = (uint16_t)kn;
    /* front / learned boost (mirrors dsycat_front + attempts++) */
    int front_applied = 0;
    if (front != NULL && (size_t)front->index < p->ncand &&
        front->handle == p->cand[front->index].handle) {
        for (size_t i = 0; i < kn; i++) {
            if (l->order[i] == front->index) {
                uint16_t id = l->order[i];
                if (i > 0u) {
                    memmove(&l->order[1], &l->order[0], i * sizeof(uint16_t));
                    l->order[0] = id;
                }
                front_applied = 1;
                break;
            }
        }
    }
    int16_t act_slot = -1;
    int probe = act_acquire_locked(p, proto, hn, &act_slot);
    l->act_slot = act_slot;
    l->probe = (uint8_t)probe;
    uint16_t attempts = probe ? (uint16_t)POLICY_CAT_MAX_ATTEMPTS : (uint16_t)1;
    if (front_applied && learned_boost) {
        attempts++;
        l->learned_boost = 1u;
    }
    /* PR-6 P0 live intro placement: intro candidate right after first slot. */
    if (p->p0_live_intro && kn > 0u) {
        int ic = find_intro_locked(p, proto, hn, &ks, now_s, POL_CAND_CAN_PLAY);
        if (ic >= 0) {
            size_t at = kn;
            for (size_t i = 0; i < kn; i++) {
                if (l->order[i] == (uint16_t)ic) {
                    at = i;
                    break;
                }
            }
            if (at < kn) {
                int moved = at > 0u;
                if (at > 1u) {
                    uint16_t id = l->order[at];
                    memmove(&l->order[2], &l->order[1], (at - 1u) * sizeof(uint16_t));
                    l->order[1] = id;
                }
                l->has_intro = 1u;
                l->intro_index = (uint16_t)ic;
                if (moved && attempts < 2u) { attempts = 2u; }
                (void)intro_mark_locked(p, proto, hn, (uint16_t)ic);
            }
        }
    }
    l->id = p->next_lease_id++;
    if (l->id == 0u) { l->id = p->next_lease_id++; }
    l->gen = p->gen;
    l->attempts = attempts;
    l->tried = 0u;
    l->cur = 0u;
    l->stopped = 0u;
    l->next = p->leases;
    p->leases = l;
    p->lease_count++;
    lease_sync(st, l);
    st->order = l->order;
    pthread_mutex_unlock(&p->mu);
    return POL_OK;
}

int pol_stream_next(struct pol_ctx *p, struct pol_stream *st, struct pol_candidate_ref *out,
                    uint64_t now_s) {
    if (p == NULL || st == NULL || out == NULL) { return POL_ERR_INVAL; }
    pthread_mutex_lock(&p->mu);
    struct pol_lease *l = lease_find_locked(p, st->lease_id);
    if (l == NULL || l->id != st->lease_id) {
        pthread_mutex_unlock(&p->mu);
        return POL_STALE;
    }
    if (l->gen != p->gen) {
        lease_sync(st, l);
        pthread_mutex_unlock(&p->mu);
        return POL_STALE;
    }
    if (l->stopped) {
        lease_sync(st, l);
        pthread_mutex_unlock(&p->mu);
        return 0;
    }
    uint64_t ms = now_s_to_ms(now_s);
    while (l->cur < l->order_n) {
        uint16_t ci = l->order[l->cur];
        if ((p->cand[ci].flags & POL_CAND_CAN_PLAY) != 0u && !cooled_down_ms(p, ci, ms)) {
            break;
        }
        l->cur++;
    }
    if (l->tried >= l->attempts || l->cur >= l->order_n) {
        lease_sync(st, l);
        pthread_mutex_unlock(&p->mu);
        return 0;
    }
    uint16_t ci = l->order[l->cur];
    out->index = ci;
    out->reserved = 0;
    out->handle = p->cand[ci].handle;
    lease_sync(st, l);
    st->order = l->order;
    pthread_mutex_unlock(&p->mu);
    return 1;
}

static int stream_candidate_matches_locked(const struct pol_ctx *p, const struct pol_lease *l,
                                           const struct pol_candidate_ref *c) {
    if (c == NULL || l->cur >= l->order_n) { return 0; }
    uint16_t ci = l->order[l->cur];
    if (c->index != ci) { return 0; }
    if ((size_t)ci >= p->ncand) { return 0; }
    return c->handle == p->cand[ci].handle;
}

int pol_stream_skip(struct pol_ctx *p, struct pol_stream *st, const struct pol_candidate_ref *c) {
    if (p == NULL || st == NULL) { return POL_ERR_INVAL; }
    pthread_mutex_lock(&p->mu);
    struct pol_lease *l = lease_find_locked(p, st->lease_id);
    if (l == NULL || !st->lease_active || l->gen != p->gen || !stream_candidate_matches_locked(p, l, c)) {
        if (l != NULL) { lease_sync(st, l); }
        pthread_mutex_unlock(&p->mu);
        return POL_STALE;
    }
    l->cur++;
    lease_sync(st, l);
    st->order = l->order;
    pthread_mutex_unlock(&p->mu);
    return POL_OK;
}

static int stream_apply_local_error_locked(struct pol_ctx *p, struct pol_lease *l, uint16_t cand,
                                           uint64_t now_ms) {
    uint64_t until;
    if (now_ms > UINT64_MAX - (uint64_t)POLICY_LOCAL_COOLDOWN_MS) {
        until = UINT64_MAX;
    } else {
        until = now_ms + (uint64_t)POLICY_LOCAL_COOLDOWN_MS;
    }
    if (p->unavail_until_ms[cand] < until) { p->unavail_until_ms[cand] = until; }
    l->stopped = 1u;
    return POL_OK;
}

int pol_stream_verdict(struct pol_ctx *p, struct pol_stream *st,
                       const struct pol_candidate_ref *c, const struct pol_result *r,
                       uint64_t now_s, uint64_t now_ms) {
    if (p == NULL || st == NULL || r == NULL) { return POL_ERR_INVAL; }
    pthread_mutex_lock(&p->mu);
    struct pol_lease *l = lease_find_locked(p, st->lease_id);
    if (l == NULL || !st->lease_active || l->gen != p->gen ||
        !stream_candidate_matches_locked(p, l, c)) {
        if (l != NULL) { lease_sync(st, l); }
        pthread_mutex_unlock(&p->mu);
        return POL_STALE;
    }
    uint16_t ci = l->order[l->cur];
    int rc = POL_OK;
    if (r->outcome == POL_WIN || r->outcome == POL_TRANSPORT_FAIL) {
        int success = r->outcome == POL_WIN;
        const char *reason = success ? k_reason_ok : (r->reason[0] != '\0' ? r->reason : NULL);
        rc = record_locked(p, l->proto, l->host, ci, success, r->latency_ms, reason, now_s,
                           (int)POLICY_MAX_LEVELS, 1);
        l->tried++;
        l->cur++;
    } else if (r->outcome == POL_NOT_APPLICABLE) {
        l->cur++;
    } else if (r->outcome == POL_LOCAL_ERROR) {
        rc = stream_apply_local_error_locked(p, l, ci, now_ms);
    } else {
        pthread_mutex_unlock(&p->mu);
        return POL_ERR_INVAL;
    }
    lease_sync(st, l);
    st->order = l->order;
    pthread_mutex_unlock(&p->mu);
    return rc;
}

int pol_stream_tried(const struct pol_stream *st) { return st != NULL ? (int)st->tried : 0; }

void pol_stream_end(struct pol_ctx *p, struct pol_stream *st) {
    if (p == NULL || st == NULL) { return; }
    pthread_mutex_lock(&p->mu);
    struct pol_lease *l = lease_find_locked(p, st->lease_id);
    if (l != NULL) {
        lease_release_locked(p, l);
    }
    st->lease_active = 0u;
    st->lease_id = 0u;
    st->order = NULL;
    pthread_mutex_unlock(&p->mu);
}

/* ---- sweep plan / probe verdict ------------------------------------------ */

int pol_probe_offer_available(struct pol_ctx *p, uint8_t proto, const char *host,
                              uint64_t now_s, int has_fallback, int fallback_up,
                              struct pol_candidate_ref *out) {
    if (p == NULL || !validate_proto(proto) || host == NULL) { return 0; }
    char hn[POLICY_HOST_MAX + 1];
    if (normalize_host(host, hn) != 0) { return 0; }
    /* P1 gate: no-fallback probe-only is mandatory (fallback_up irrelevant);
     * a configured fallback that is down suppresses new probes. */
    int probe_allowed = has_fallback ? (fallback_up != 0) : 1;
    if (!probe_allowed) { return 0; }
    pthread_mutex_lock(&p->mu);
    if (p->shutdown) {
        pthread_mutex_unlock(&p->mu);
        return 0;
    }
    struct pol_keys ks;
    build_keys(p, proto, hn, &ks);
    int ic = find_intro_locked(p, proto, hn, &ks, now_s, POL_CAND_CAN_PROBE);
    if (ic >= 0 && out != NULL) {
        out->index = (uint16_t)ic;
        out->reserved = 0;
        out->handle = p->cand[ic].handle;
    }
    pthread_mutex_unlock(&p->mu);
    return ic >= 0 ? 1 : 0;
}

int pol_sweep_plan(struct pol_ctx *p, uint8_t proto, const char *host, uint64_t now_s,
                   int has_fallback, int fallback_up, int probe_only,
                   struct pol_candidate_ref *out, size_t cap) {
    /* probe_only jobs keep the branch-A order (intro first, then ordinary
     * D1/D2 order) and the same fallback gate; no-fallback probe-only is
     * allowed and mandatory even when fallback_up is 0/unused. */
    (void)probe_only;
    if (p == NULL || !validate_proto(proto) || host == NULL) { return POL_ERR_INVAL; }
    char hn[POLICY_HOST_MAX + 1];
    if (normalize_host(host, hn) != 0) { return POL_ERR_INVAL; }
    int probe_allowed = has_fallback ? (fallback_up != 0) : 1;
    if (!probe_allowed) { return 0; }
    pthread_mutex_lock(&p->mu);
    size_t n = p->order_n[proto];
    if (n == 0u || cap == 0u || out == NULL) {
        pthread_mutex_unlock(&p->mu);
        return 0;
    }
    struct pol_keys ks;
    build_keys(p, proto, hn, &ks);
    size_t wbytes = n * sizeof(double);
    size_t rbytes = n * sizeof(uint16_t);
    size_t abytes = n * sizeof(uint16_t);
    size_t lbytes = n * sizeof(uint8_t);
    size_t pbytes = p->ncand > 0u ? p->ncand * sizeof(uint8_t) : 0u;
    size_t total = wbytes + rbytes + abytes + lbytes + pbytes;
    int accounted = 0;
    unsigned char *tmp = tmp_alloc_soft_locked(p, total, &accounted);
    if (tmp == NULL) {
        pthread_mutex_unlock(&p->mu);
        return POL_ERR_CAP;
    }
    double *w = (double *)(void *)tmp;
    uint16_t *ranked = (uint16_t *)(void *)(tmp + wbytes);
    uint16_t *all = (uint16_t *)(void *)(tmp + wbytes + rbytes);
    uint8_t *lost = tmp + wbytes + rbytes + abytes;
    uint8_t *placed = lost + lbytes;
    memset(placed, 0, pbytes);
    size_t ranked_n = rank_locked(p, proto, &ks, now_s, w, lost, ranked);
    const struct pol_entry *he = host_entry_locked(p, &ks, now_s);
    uint32_t pbit = pol_proto_bit(proto);
    int lead = -1, demoted = -1;
    if (he != NULL && he->last_loser != 0u) {
        uint16_t lc = (uint16_t)(he->last_loser - 1u);
        if ((size_t)lc < p->ncand && (p->cand[lc].proto_mask & pbit) != 0u) {
            if (he->loser_run >= 2u) {
                demoted = (int)lc;
            } else {
                lead = (int)lc;
            }
        }
    }
    const uint16_t *ord = p->order[proto];
    int plain = -1;
    for (size_t i = 0; i < n; i++) {
        if (candidate_is_noop(&p->cand[ord[i]])) {
            plain = (int)ord[i];
            break;
        }
    }
    size_t m = 0;
    if (lead >= 0) {
        const struct pol_stat *ls = estat(he, (uint16_t)lead);
        if (ls != NULL && ls->s > 0u) {
            all[m++] = (uint16_t)lead;
            placed[lead] = 1u;
        }
    }
    size_t t1 = m;
    for (size_t i = 0; i < n; i++) {
        uint16_t cand = ord[i];
        if (placed[cand]) { continue; }
        if ((int)cand == demoted) { continue; }
        const struct pol_stat *sl = estat(he, cand);
        if (sl == NULL || sl->s == 0u) { continue; }
        double sc = host_score_slot(sl);
        size_t j = m++;
        while (j > t1) {
            const struct pol_stat *ps = estat(he, all[j - 1u]);
            if (ps == NULL || host_score_slot(ps) >= sc) { break; }
            all[j] = all[j - 1u];
            j--;
        }
        all[j] = cand;
        placed[cand] = 1u;
    }
    if (plain >= 0 && !placed[plain] && demoted != plain) {
        const struct pol_stat *sl0 = estat(he, (uint16_t)plain);
        int suppressed = sl0 != NULL && sl0->n > 0u && sl0->s == 0u;
        if (!suppressed) {
            all[m++] = (uint16_t)plain;
            placed[plain] = 1u;
        }
    }
    for (size_t i = 0; i < ranked_n; i++) {
        uint16_t cand = ranked[i];
        if (placed[cand]) { continue; }
        const struct pol_stat *sl = estat(he, cand);
        if (sl != NULL && sl->n != 0u) { continue; }
        all[m++] = cand;
        placed[cand] = 1u;
    }
    for (size_t i = 0; i < ranked_n; i++) {
        uint16_t cand = ranked[i];
        if (placed[cand]) { continue; }
        all[m++] = cand;
        placed[cand] = 1u;
    }
    int intro = find_intro_locked(p, proto, hn, &ks, now_s, POL_CAND_CAN_PROBE);
    size_t k = 0;
    if (intro >= 0 && k < cap) {
        uint16_t ci = (uint16_t)intro;
        out[k].index = ci;
        out[k].reserved = 0;
        out[k].handle = p->cand[ci].handle;
        k++;
    }
    for (size_t i = 0; i < m && k < cap; i++) {
        if ((int)all[i] == intro) { continue; }
        uint16_t ci = all[i];
        out[k].index = ci;
        out[k].reserved = 0;
        out[k].handle = p->cand[ci].handle;
        k++;
    }
    if (intro >= 0) { (void)intro_mark_locked(p, proto, hn, (uint16_t)intro); }
    tmp_free_soft_locked(p, tmp, total, accounted);
    pthread_mutex_unlock(&p->mu);
    return (int)k;
}

int pol_probe_verdict(struct pol_ctx *p, uint32_t gen, uint8_t proto, const char *host,
                      const struct pol_candidate_ref *c, const struct pol_result *r,
                      uint64_t now_s, int host_only, int live) {
    if (p == NULL || c == NULL || r == NULL || host == NULL || !validate_proto(proto)) {
        return POL_ERR_INVAL;
    }
    char hn[POLICY_HOST_MAX + 1];
    if (normalize_host(host, hn) != 0) { return POL_ERR_INVAL; }
    pthread_mutex_lock(&p->mu);
    if (gen != p->gen) {
        pthread_mutex_unlock(&p->mu);
        return POL_STALE;
    }
    if ((size_t)c->index >= p->ncand || c->handle != p->cand[c->index].handle) {
        pthread_mutex_unlock(&p->mu);
        return POL_ERR_INVAL;
    }
    int rc = POL_OK;
    if (r->outcome == POL_WIN || r->outcome == POL_TRANSPORT_FAIL) {
        int success = r->outcome == POL_WIN;
        const char *reason = success ? k_reason_ok : (r->reason[0] != '\0' ? r->reason : NULL);
        rc = record_locked(p, proto, hn, c->index, success, r->latency_ms, reason, now_s,
                           host_only ? 1 : (int)POLICY_MAX_LEVELS, live);
    } else if (r->outcome == POL_NOT_APPLICABLE) {
        rc = POL_OK;
    } else if (r->outcome == POL_LOCAL_ERROR) {
        uint64_t until;
        uint64_t ms = now_s_to_ms(now_s);
        if (ms > UINT64_MAX - (uint64_t)POLICY_LOCAL_COOLDOWN_MS) {
            until = UINT64_MAX;
        } else {
            until = ms + (uint64_t)POLICY_LOCAL_COOLDOWN_MS;
        }
        if (p->unavail_until_ms[c->index] < until) { p->unavail_until_ms[c->index] = until; }
        rc = POL_OK;
    } else {
        rc = POL_ERR_INVAL;
    }
    pthread_mutex_unlock(&p->mu);
    return rc;
}

/* ---- memory rows --------------------------------------------------------- */

static uint32_t all_losses_entry(const struct pol_entry *e) {
    uint64_t n = 0;
    for (size_t k = 0; k < e->stat_count; k++) { n += e->stats[k].n; }
    return n > UINT32_MAX ? UINT32_MAX : (uint32_t)n;
}

static int listed_row_locked(const struct pol_ctx *p, const struct pol_entry *e,
                             struct pol_mem_row *row, uint64_t now_s) {
    char suf[32];
    int sl = snprintf(suf, sizeof suf, "|route:%s", p->token);
    if (sl <= 0) { return 0; }
    size_t kl = strlen(e->key);
    if (kl < (size_t)sl || strcmp(e->key + kl - (size_t)sl, suf) != 0) { return 0; }
    uint8_t proto = strncmp(e->key, "quic|", 5) == 0 ? POL_PROTO_QUIC : POL_PROTO_TCP;
    size_t pl = proto == POL_PROTO_QUIC ? 5u : 0u;
    if (kl < pl + 5u + (size_t)sl || strncmp(e->key + pl, "host:", 5) != 0) { return 0; }
    size_t hl = kl - pl - 5u - (size_t)sl;
    if (hl == 0u || hl > POLICY_HOST_MAX) { return 0; }
    char host[POLICY_HOST_MAX + 1];
    memcpy(host, e->key + pl + 5u, hl);
    host[hl] = '\0';
    if (expired_at(e, now_s) || !host_ok(host)) { return 0; }
    int cand = top_of_locked(p, e, proto);
    if (cand < 0) { cand = most_tried_locked(p, e, proto); }
    if (cand < 0 || (size_t)cand >= p->ncand) { return 0; }
    const struct pol_stat *st = stat_find_const(e, (uint16_t)cand);
    if (st == NULL) { return 0; }
    if (row != NULL) {
        const struct pol_candidate_desc *d = &p->cand[cand];
        memset(row, 0, sizeof *row);
        copy_str(row->host, sizeof row->host, host);
        row->proto = proto;
        row->engine = d->engine;
        row->strategy_id = d->id;
        row->strategy_id_len = d->id_len;
        row->strategy_name = d->strategy_name;
        if (d->engine == POL_ENGINE_D1) {
            row->has_legacy_slot = d->has_legacy_slot;
            row->legacy_slot = d->legacy_slot;
        } else {
            row->has_legacy_slot = 0u;
            row->legacy_slot = -1;
        }
        row->closed = (uint8_t)(proto == POL_PROTO_QUIC &&
                                (e->fb_silent != 0u ||
                                 closed_entry_locked(p, e, POL_PROTO_QUIC, now_s)));
        row->wins = st->s;
        row->losses = st->s != 0u ? st->n - st->s : all_losses_entry(e);
        row->at = st->s != 0u ? e->switched : e->updated;
    }
    return 1;
}

size_t pol_card_rows(struct pol_ctx *p, struct pol_mem_row *out, size_t cap, size_t mem_cap,
                     uint64_t now_s) {
    if (p == NULL || out == NULL || cap == 0u) { return 0u; }
    size_t limit = cap < mem_cap ? cap : mem_cap;
    if (limit == 0u) { return 0u; }
    if (limit > SIZE_MAX / sizeof(struct pol_entry *)) { return 0u; }
    pthread_mutex_lock(&p->mu);
    size_t bytes = limit * sizeof(struct pol_entry *);
    int accounted = 0;
    struct pol_entry **pick = tmp_alloc_soft_locked(p, bytes, &accounted);
    if (pick == NULL) {
        pthread_mutex_unlock(&p->mu);
        return 0u;
    }
    size_t n = 0;
    for (size_t i = 0; i < p->count; i++) {
        struct pol_entry *e = p->slots[i];
        if (e->stat_count == 0u) { continue; }
        if (!listed_row_locked(p, e, NULL, now_s)) { continue; }
        if (n == limit && e->updated <= pick[n - 1u]->updated) { continue; }
        size_t j = n < limit ? n++ : n - 1u;
        while (j > 0u && pick[j - 1u]->updated < e->updated) {
            pick[j] = pick[j - 1u];
            j--;
        }
        pick[j] = e;
    }
    for (size_t i = 0; i < n; i++) {
        (void)listed_row_locked(p, pick[n - 1u - i], &out[i], now_s);
    }
    tmp_free_soft_locked(p, pick, bytes, accounted);
    pthread_mutex_unlock(&p->mu);
    return n;
}

size_t pol_take_changed(struct pol_ctx *p, struct pol_mem_row *out, size_t cap, uint64_t now_s) {
    if (p == NULL || out == NULL || cap == 0u) { return 0u; }
    pthread_mutex_lock(&p->mu);
    size_t n = 0;
    for (size_t i = 0; i < p->count; i++) {
        struct pol_entry *e = p->slots[i];
        if (e->pending == 0u) { continue; }
        if (n == cap) { break; }
        e->pending = 0u;
        if (listed_row_locked(p, e, &out[n], now_s)) { n++; }
    }
    pthread_mutex_unlock(&p->mu);
    return n;
}

int pol_fallback_set(struct pol_ctx *p, int up) {
    if (p == NULL) { return POL_ERR_INVAL; }
    pthread_mutex_lock(&p->mu);
    p->fallback_up = up ? 1u : 0u;
    if (up) {
        for (size_t i = 0; i < p->count; i++) {
            struct pol_entry *e = p->slots[i];
            if (e->fb_silent != 0u) { e->pending = 1u; }
            e->fb_silent = 0u;
        }
    }
    pthread_mutex_unlock(&p->mu);
    return POL_OK;
}

int pol_fallback_up(const struct pol_ctx *p) { return p != NULL ? p->fallback_up : 0; }

uint32_t pol_generation(const struct pol_ctx *p) {
    if (p == NULL) { return 0u; }
    /* p->gen is mutated under p->mu by clear/epoch; callers include learner
     * workers and the dialer flow path, so read it under the same lock.  The
     * const qualifier is API-level only: the mutex itself is not modified. */
    struct pol_ctx *mp = (struct pol_ctx *)p;
    pthread_mutex_lock(&mp->mu);
    uint32_t gen = mp->gen;
    pthread_mutex_unlock(&mp->mu);
    return gen;
}

int pol_request_save(struct pol_ctx *p, int force) {
    if (p == NULL) { return POL_ERR_INVAL; }
    struct pol_saver_hooks hooks;
    pthread_mutex_lock(&p->mu);
    p->save_requested = 1u;
    if (force) { p->save_force = 1u; }
    hooks = p->hooks;
    pthread_mutex_unlock(&p->mu);
    if (hooks.request_save != NULL) { hooks.request_save(hooks.ctx, force); }
    return POL_OK;
}

int pol_save_complete(struct pol_ctx *p, uint32_t gen, int save_error, const char *why) {
    if (p == NULL) { return POL_ERR_INVAL; }
    pthread_mutex_lock(&p->mu);
    if (save_error == 0) {
        if (gen > p->durable_gen) { p->durable_gen = gen; }
        p->last_save_error = 0;
        p->last_save_why[0] = '\0';
        p->save_requested = 0u;
        p->save_force = 0u;
        if (p->clear_pending && p->durable_gen >= p->clear_gen) { p->clear_pending = 0u; }
    } else {
        p->last_save_error = save_error;
        copy_str(p->last_save_why, sizeof p->last_save_why, why != NULL ? why : "save failed");
    }
    pthread_mutex_unlock(&p->mu);
    return POL_OK;
}

int pol_flush_wait(struct pol_ctx *p, uint32_t min_gen, uint32_t *durable_gen, int *save_error,
                   char *why, size_t why_len) {
    if (p == NULL) { return POL_ERR_INVAL; }
    if (save_error != NULL) { *save_error = 0; }
    if (why != NULL && why_len > 0u) { why[0] = '\0'; }
    struct pol_saver_hooks hooks;
    uint32_t dgen = 0;
    pthread_mutex_lock(&p->mu);
    hooks = p->hooks;
    dgen = p->durable_gen;
    pthread_mutex_unlock(&p->mu);
    if (hooks.flush_wait != NULL) {
        int err = 0;
        int rc = hooks.flush_wait(hooks.ctx, min_gen, &err, why, why_len);
        if (rc != 0) {
            if (save_error != NULL) { *save_error = err != 0 ? err : EIO; }
            return POL_ERR;
        }
    }
    pthread_mutex_lock(&p->mu);
    dgen = p->durable_gen;
    int lerr = p->last_save_error;
    if (durable_gen != NULL) { *durable_gen = dgen; }
    if (dgen < min_gen) {
        if (save_error != NULL) { *save_error = lerr != 0 ? lerr : EIO; }
        if (why != NULL && why_len > 0u && why[0] == '\0') {
            pol_seterr(why, why_len, "save generation %u not durable (have %u)",
                       (unsigned)min_gen, (unsigned)dgen);
        }
        pthread_mutex_unlock(&p->mu);
        return POL_ERR;
    }
    if (lerr != 0) {
        if (save_error != NULL) { *save_error = lerr; }
        if (why != NULL && why_len > 0u && why[0] == '\0') {
            copy_str(why, why_len, p->last_save_why);
        }
        pthread_mutex_unlock(&p->mu);
        return POL_ERR;
    }
    pthread_mutex_unlock(&p->mu);
    return POL_OK;
}

uint32_t pol_clear_gen(const struct pol_ctx *p) { return p != NULL ? p->clear_gen : 0u; }
int pol_clear_pending(const struct pol_ctx *p) { return p != NULL ? (int)p->clear_pending : 0; }
uint32_t pol_save_gen(const struct pol_ctx *p) { return p != NULL ? p->save_gen : 0u; }
uint32_t pol_durable_gen(const struct pol_ctx *p) { return p != NULL ? p->durable_gen : 0u; }
int pol_save_request_pending(const struct pol_ctx *p) {
    return p != NULL ? (int)p->save_requested : 0;
}

const char *pol_token(const struct pol_ctx *p, char out[POLICY_TOKEN_MAX + 1]) {
    if (out == NULL) { return ""; }
    if (p == NULL) {
        out[0] = '\0';
        return out;
    }
    pthread_mutex_lock((pthread_mutex_t *)&p->mu);
    memcpy(out, p->token, sizeof p->token);
    pthread_mutex_unlock((pthread_mutex_t *)&p->mu);
    return out;
}

int pol_set_p0_live_intro(struct pol_ctx *p, int enabled) {
    if (p == NULL) { return POL_ERR_INVAL; }
    pthread_mutex_lock(&p->mu);
    p->p0_live_intro = enabled ? 1u : 0u;
    pthread_mutex_unlock(&p->mu);
    return POL_OK;
}

int pol_epoch_token(struct pol_ctx *p, const char *token) {
    if (p == NULL || token == NULL) { return 0; }
    size_t tl = strlen(token);
    if (tl == 0u || tl > POLICY_TOKEN_MAX) { return 0; }
    struct pol_saver_hooks hooks;
    int changed = 0;
    pthread_mutex_lock(&p->mu);
    if (strcmp(p->token, token) != 0) {
        memcpy(p->token, token, tl + 1u);
        for (size_t i = 0; i < p->count; i++) {
            struct pol_entry *e = p->slots[i];
            if (e->fb_silent != 0u) { e->pending = 1u; }
            e->fb_silent = 0u;
        }
        p->gen++;
        p->save_gen++;
        p->dirty = 1u;
        changed = 1;
    }
    hooks = p->hooks;
    pthread_mutex_unlock(&p->mu);
    if (changed && hooks.request_save != NULL) { hooks.request_save(hooks.ctx, 0); }
    return changed;
}

int pol_clear_begin(struct pol_ctx *p, uint32_t *clear_gen) {
    if (p == NULL) { return POL_ERR_INVAL; }
    struct pol_saver_hooks hooks;
    pthread_mutex_lock(&p->mu);
    size_t pinned_need = 0;
    for (size_t i = 0; i < p->count; i++) {
        struct pol_entry *e = p->slots[i];
        if (e->refs > 1u) {
            size_t b = entry_block_bytes(e->stats_cap);
            if (pinned_need > SIZE_MAX - b) { pinned_need = SIZE_MAX; } else { pinned_need += b; }
        }
    }
    if (pinned_need > p->snapshot_cap ||
        p->snapshot_bytes > p->snapshot_cap - pinned_need) {
        pthread_mutex_unlock(&p->mu);
        return POL_ERR_CAP;
    }
    for (size_t i = 0; i < p->count; i++) {
        retire_live_entry_locked(p, p->slots[i]);
        p->slots[i] = NULL;
    }
    p->count = 0;
    for (size_t i = 0; i < p->nbuckets; i++) { p->buckets[i] = -1; }
    memset(p->intro, 0, sizeof p->intro);
    p->intro_tick = 0u;
    if (p->ncand > 0u) { memset(p->unavail_until_ms, 0, p->ncand * sizeof(uint64_t)); }
    p->flags = (uint16_t)((p->flags | POLICY_FLAG_CLEARED) & (uint16_t)~POLICY_FLAG_TOMBSTONE);
    p->gen++;
    p->save_gen++;
    p->clear_gen = p->save_gen;
    p->clear_pending = 1u;
    p->dirty = 1u;
    p->save_requested = 1u;
    p->save_force = 1u;
    if (clear_gen != NULL) { *clear_gen = p->clear_gen; }
    hooks = p->hooks;
    pthread_mutex_unlock(&p->mu);
    if (hooks.request_save != NULL) { hooks.request_save(hooks.ctx, 1); }
    return POL_OK;
}

int pol_clear_durable(struct pol_ctx *p, uint32_t clear_gen, int *save_error, char *why,
                      size_t why_len) {
    if (p == NULL || clear_gen == 0u) { return POL_ERR_INVAL; }
    struct pol_saver_hooks hooks;
    pthread_mutex_lock(&p->mu);
    hooks = p->hooks;
    pthread_mutex_unlock(&p->mu);
    if (hooks.request_save != NULL) { hooks.request_save(hooks.ctx, 1); }
    if (hooks.flush_wait != NULL) {
        int err = 0;
        int rc = hooks.flush_wait(hooks.ctx, clear_gen, &err, why, why_len);
        if (rc != 0) {
            if (save_error != NULL) { *save_error = err != 0 ? err : EIO; }
            return POL_ERR;
        }
    }
    pthread_mutex_lock(&p->mu);
    int err = p->last_save_error;
    uint32_t dgen = p->durable_gen;
    if (dgen < clear_gen || err != 0) {
        if (save_error != NULL) { *save_error = err != 0 ? err : EIO; }
        if (why != NULL && why_len > 0u && why[0] == '\0') {
            if (err != 0) {
                copy_str(why, why_len, p->last_save_why);
            } else {
                pol_seterr(why, why_len, "clear generation %u not durable", (unsigned)clear_gen);
            }
        }
        pthread_mutex_unlock(&p->mu);
        return POL_ERR;
    }
    if (clear_gen == p->clear_gen) { p->clear_pending = 0u; }
    if (save_error != NULL) { *save_error = 0; }
    pthread_mutex_unlock(&p->mu);
    return POL_OK;
}

int pol_accounting(const struct pol_ctx *p_c, struct pol_accounting *out) {
    if (p_c == NULL || out == NULL) { return POL_ERR_INVAL; }
    struct pol_ctx *p = (struct pol_ctx *)(uintptr_t)p_c;
    memset(out, 0, sizeof *out);
    pthread_mutex_lock(&p->mu);
    out->live_bytes = p->live_bytes;
    out->live_cap = p->live_cap;
    out->snapshot_bytes = p->snapshot_bytes;
    out->snapshot_cap = p->snapshot_cap;
    out->entries = p->count;
    out->live_entry_blocks = p->count;
    out->retired_entry_blocks = p->retired_blocks;
    out->leases = p->lease_count;
    out->snapshots = p->snapshot_count;
    out->candidate_count = p->ncand;
    out->baseline_n = p->baseline_n;
    for (size_t i = 0; i < POLICY_MAX_INTRO_KEYS; i++) {
        if (p->intro[i].used) { out->intro_keys++; }
    }
    out->order_bytes = (p->order_n[0] + p->order_n[1]) * sizeof(uint16_t);
    out->baseline_bytes = p->baseline_n * sizeof(struct pol_id_slice);
    out->unavailable_bytes = p->ncand * sizeof(uint64_t);
    out->legacy_bytes = p->ncand * sizeof(uint8_t);
    out->table_bytes = p->max_entries * sizeof(struct pol_entry *) +
                       p->nbuckets * sizeof(int32_t);
    out->ctx_bytes = sizeof(struct pol_ctx);
    pthread_mutex_unlock(&p->mu);
    return POL_OK;
}
