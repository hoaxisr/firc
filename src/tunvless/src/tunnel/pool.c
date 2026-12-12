/* Node pool: `active` nodes work at once, new connections are spread over them, each node is
 * health checked, and a dead one is replaced by the next free candidate without restarting.
 *
 * The pool wraps the protocol's dialer (dialer.h). The protocol does not know about it: the ctx of
 * its table is still a node, but each connection has its own node, kept in the pool's session
 * header. The stack asks the pool the four optional questions of the table (peer_of, match, stale,
 * lost) and knows nothing about nodes.
 *
 * SLOTS. A slot is the place of one active node: the node (or none), whether it is alive, and a
 * generation. The generation changes when the slot's node is declared dead or replaced, and the
 * stack resets the connections of older generations (stale: RST to the client) while those of
 * live slots are left alone. A candidate is taken if it is the node of any slot: two slots never
 * hold the same node.
 *
 * SPREADING (`by`). connection — every new connection to a random live slot; site — the slot by a
 * hash of the destination address (if that slot is dead, the next live one round the circle, so
 * the sites of live slots do not move); site_client — by a hash of client and destination.
 *
 * SPARE CONNECTIONS of the stack (DC_PRECONNECT) are opened to live slots in turn, never to a node
 * whose flows share links (dialer_mux.shares): those flows take no spare. A connection
 * takes a spare that suits its node (match): with connection, any — the connection moves to the
 * spare's node; with site, only its own slot's. A spare to a node no longer active is dropped.
 *
 * HEALTH. The measure is the protocol's probe (for VLESS: connect, TLS/Reality, a request through
 * the node and the first byte of the answer), the same check that chose the node at startup.
 * Outcomes of live traffic are not a verdict, they only bring the check forward: a burst of SYNs
 * fails together on one packet loss, and a good handshake does not prove the node passes traffic.
 *   - a live node is checked every `interval` (60 s); a failure is retried after 3 s, two in a
 *     row and the node is dead (after a stall the first failure is enough: the node has already
 *     been silent longer than the threshold);
 *   - checks come early after three failed connects in a row and after a live connection is cut
 *     by the kernel for silence (lost: stack.c, node_sock_silence);
 *   - a dead node: its connections are reset (generation) and a replacement is searched at once
 *     among the free candidates. A round probes its own node first, then at most 8 free
 *     candidates while another slot is up (one that failed recently waits out its backoff); the
 *     next round comes 5 min later after a round that probed a free candidate, otherwise after
 *     15 s, then 30 s. With no slot up only the first slot that is not up probes free
 *     candidates, 16 a round, every one in turn, and the next round comes after 15 s, 30 s once
 *     all were tried. An empty slot (fewer candidates answered at startup than `active`) searches
 *     the same way.
 */
#define _GNU_SOURCE
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>
#include <pthread.h>

#include "pool.h"
#include "../control.h"
#include "transport.h"
#include "xconn.h"
#include "osrand.h"
#include "tstack.h"

#ifndef GRND_NONBLOCK
#define GRND_NONBLOCK 0x0001
#endif

#define PL_LOG_W "tunvless[warn]: "
#define PL_LOG_I "tunvless[info]: "
#define PL_LOG_E "tunvless[error]: "
#define PL_LOG_D "tunvless[debug]: "

#define PL_CONFIRM_S      3
#define PL_SEL_CONFIRM_S  1
#define PL_SEL_FALLBACK_MAX 3
#define PL_RETRY_S        15
#define PL_RETRY_MAX_S    30
#define PL_STREAK         3
#define PL_UNPROVEN       2
#define PL_TIMEOUT_S      8
#define PL_LAT_TIMEOUT_S  POOL_LAT_TIMEOUT_S
#define PL_TIMEOUT6_S     4
#define PL_QUAL_WIN       6
#define PL_QUAL_DEMOTE    2
#define PL_QUAL_SPIKE_FACTOR 3
#define PL_GAP6           10
/* A cut connection brings a check forward at most this often: the connections of a dead node are
 * cut together, and one check is enough. */
#define PL_LOST_GAP_MS    5000
#define PL_DRAINED        8
#define PL_BACK_S         300
#define PL_BACK_MAX_S     1800
#define PL_EXTRA_S        300
#define PL_HOLD_MS        1800000ull
#define PL_NEXT_FB        (-2)
#define PL_NEXT_LAT       (-3)
#define PL_NEXT_LAT_DONE  (-4)
#define PL_NEXT_WANT6     (-5)

enum pl_bw_mode {
    PL_BW_NONE = 0,
    PL_BW_FULL = 1,
    PL_BW_SELECTED = 2,
    PL_BW_RECOVERY = 3,
};

enum pl_cut {
    PL_CUT_LIVE = -1,
    PL_CUT_NONE = 0,
    PL_CUT_TCP_QUIC = 1,
    PL_CUT_ALL = 2,
};

enum pl_move_kind {
    PL_MOVE_DRAIN = 0,
    PL_MOVE_DEAD = 1,
    PL_MOVE_DEGRADED = 2,
    PL_MOVE_BETTER = 3,
};

/* The pool's session header; the protocol's session follows at PL_HDR. */
struct pl_sess {
    const void *node;           /* the connection's node; NULL — a spare not yet anybody's */
    unsigned gen;               /* the slot's generation when the node was chosen */
    int slot;                   /* -1 — none */
    uint8_t udp, opened;        /* flow_open was called with k */
    uint8_t pinned;
    uint8_t kind;
    uint8_t quic;               /* 0=unchecked, 1=non-QUIC, 2=QUIC Initial */
    struct flow_key k;
};
#define PL_HDR 96
_Static_assert(sizeof(struct pl_sess) <= PL_HDR, "pool session header larger than PL_HDR");
#define INNER(s) ((void *)((unsigned char *)(s) + PL_HDR))
#define CINNER(s) ((const void *)((const unsigned char *)(s) + PL_HDR))
#define PL_K(s) ((s)->kind < POOL_KINDS && g_pl.in[(s)->kind] ? (s)->kind : 0)

struct pl_slot {
    int node;                   /* node index; -1 — empty */
    int up;                     /* alive: new connections come here */
    unsigned gen;
    int fails;                  /* failed checks in a row */
    int streak;                 /* failed connects in a row */
    int unproven;
    int kick;                   /* check now */
    int lost;                   /* a stall brought the check: one failure is enough */
    uint64_t due;               /* next check, ms of CLOCK_MONOTONIC */
    uint64_t retry;             /* pause between rounds of a dead or empty slot, s */
    uint64_t checked_at;
    /* Packed 32-bit atomic (MIPS32-safe): (pl_gen_tag(old_gen) << 2) | (cut & 3); 0 = empty. */
    uint32_t retired[PL_DRAINED];
    unsigned retired_n;
    int v6;
    int skip6;
    uint64_t v6_at;
    uint8_t want6;
    uint8_t probe_now;
    unsigned woke;
    uint64_t rot;
    uint64_t took_at;
    int by_move;
};

struct pl_sel { struct pl_sel *old; size_t n; int c[]; };

struct pl_qsample {
    uint16_t delay;
    uint8_t bad, hard;
};

struct pl_qual {
    struct pl_qsample s[PL_QUAL_WIN];
    uint8_t count, next, unstable;
    double baseline;
    uint64_t last_at;
};

struct pl_cand {
    uint32_t fails, strikes;
    uint64_t next, last, bar_until;
    int latency_ms;
    uint64_t lat_at;
    struct pl_qual qual;
    double bw_mbps, bw_peak;
    uint64_t bw_at, bw_bytes;
    int bw_good, bw_bad;
    uint8_t bw_admitted, bw_429;
    char bw_why[128];
};

static struct {
    pthread_mutex_t mu;
    pthread_cond_t cv;
    pthread_cond_t bw_cv;
    struct pool_cfg cf;
    const struct dialer_ops *in[POOL_KINDS];
    unsigned (*kind)(const void *node);
    struct pl_slot *slot;
    struct pl_sel *sel;
    int n;                      /* slots: active, but no more than candidates */
    unsigned rr;                /* round robin of spare connections */
    int said_up;                /* the last state logged: some node alive */
    int pub;
    char why[256];              /* reason of the last failed check */
    char sig[1024];             /* the last active set logged */
    uint64_t sig6;
    int any_v6;
    int v6_retry;
    int *down;                  /* nodes reported down and not reported up since */
    size_t down_n, down_cap;
    struct pl_cand *cand;
    size_t cand_n;
    const struct pl_sel *fb_sel;
    int fb_cand, fb_slot;
    unsigned fb_gen;
    uint64_t fb_at;
    uint32_t last_active_s;
    uint32_t idle;
    uint32_t idle_ref_s;
    uint8_t outage_swept;
    uint64_t lat_round_at;
    uint64_t full_due;
    uint32_t bw_gen;
    int bw_running;
    int bw_mode;
    int bw_completed_full;
    int bw_force;
    int bw_tick;
    uint64_t bw_last_run;
    uint64_t bw_last_sel;
} g_pl = { .mu = PTHREAD_MUTEX_INITIALIZER };

static uint64_t g_pl_bw_pause_ms = 1000;

static const void *pl_node(int i) {
    return g_pl.cf.node(i);
}

static uint64_t g_pl_clock_ms;
static uint64_t g_pl_sel_confirm_ms = (uint64_t)PL_SEL_CONFIRM_S * 1000ull;

static int pl_probe_timeout_s(void) {
    if (g_pl.cf.probe_timeout_s > 0) return g_pl.cf.probe_timeout_s;
    return g_pl.cf.select == POOL_SELECT_LATENCY ? PL_LAT_TIMEOUT_S : PL_TIMEOUT_S;
}

static int pl_reach_ms(void) {
    int ms = pl_probe_timeout_s() * 1000;
    return ms < POOL_REACH_MS ? ms : POOL_REACH_MS;
}

static uint64_t pl_now_ms(void) {
    if (g_pl_clock_ms) return g_pl_clock_ms;
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000ull + (uint64_t)ts.tv_nsec / 1000000ull;
}

static uint64_t pl_ts(uint64_t now) { return now ? now : 1; }

static int pl_slot_iv_s(void) {
    if (g_pl.cf.select == POOL_SELECT_LATENCY && g_pl.cf.selected_check_interval_s > 0)
        return g_pl.cf.selected_check_interval_s;
    return g_pl.cf.interval_s;
}

int pool_by_parse(const char *s) {
    if (!strcmp(s, "connection")) return POOL_BY_CONNECTION;
    if (!strcmp(s, "site")) return POOL_BY_SITE;
    if (!strcmp(s, "site-client") || !strcmp(s, "site_client")) return POOL_BY_SITE_CLIENT;
    return -1;
}

const char *pool_by_name(int by) {
    switch (by) {
    case POOL_BY_SITE: return "site";
    case POOL_BY_SITE_CLIENT: return "site-client";
    default: return "connection";
    }
}

int pool_select_parse(const char *s) {
    if (!strcmp(s, "order")) return POOL_SELECT_ORDER;
    if (!strcmp(s, "latency")) return POOL_SELECT_LATENCY;
    return -1;
}

int pool_bw_strategy_parse(const char *s) {
    if (!strcmp(s, "throughput")) return POOL_BW_THROUGHPUT;
    if (!strcmp(s, "qualify")) return POOL_BW_QUALIFY;
    return -1;
}

int pool_interrupt_parse(const char *s) {
    if (!strcmp(s, "off")) return POOL_INT_OFF;
    if (!strcmp(s, "dead")) return POOL_INT_DEAD;
    if (!strcmp(s, "degraded")) return POOL_INT_DEGRADED;
    if (!strcmp(s, "all")) return POOL_INT_ALL;
    return -1;
}
static int pl_is_idle_s(uint32_t now_s, uint32_t last) {
    if (g_pl.cf.idle_timeout_s <= 0) return 0;
    return now_s >= last && now_s - last >= (uint32_t)g_pl.cf.idle_timeout_s;
}

static int pl_is_idle_locked(uint64_t now) {
    if (g_pl.cf.idle_timeout_s <= 0) return 0;
    uint32_t last = __atomic_load_n(&g_pl.last_active_s, __ATOMIC_RELAXED);
    return pl_is_idle_s((uint32_t)(now / 1000ull), last);
}

static void pl_touch_locked(uint64_t now) {
    uint32_t now_s = (uint32_t)(now / 1000ull);
    uint32_t prev = __atomic_load_n(&g_pl.last_active_s, __ATOMIC_RELAXED);
    if (now_s > prev) __atomic_store_n(&g_pl.last_active_s, now_s, __ATOMIC_SEQ_CST);
    if (!__atomic_load_n(&g_pl.idle, __ATOMIC_RELAXED)) return;
    __atomic_store_n(&g_pl.idle, 0, __ATOMIC_RELEASE);
    int stale = now_s >= g_pl.idle_ref_s &&
                now_s - g_pl.idle_ref_s >= (uint32_t)g_pl.cf.interval_s;
    if (stale) {
        g_pl.lat_round_at = 0;
        g_pl.full_due = now;
        for (int i = 0; i < g_pl.n; i++) {
            struct pl_slot *sl = &g_pl.slot[i];
            if (!(sl->up && sl->fails > 0) && sl->due > now) sl->due = now;
        }
    }
    pthread_cond_signal(&g_pl.cv);
    if (g_pl.cf.bw.enabled) pthread_cond_signal(&g_pl.bw_cv);
}

/* Dekker handshake against pl_activity(): guarantees a traffic thread sees idle == 1 or we see its
 * updated last_active_s. Returns 1 only when confirmed idle. */
static int pl_enter_idle_locked(uint64_t now) {
    if (g_pl.cf.idle_timeout_s <= 0) return 0;
    int was_idle = __atomic_load_n(&g_pl.idle, __ATOMIC_RELAXED);
    if (!was_idle && !pl_is_idle_locked(now)) return 0;
    __atomic_store_n(&g_pl.idle, 1, __ATOMIC_SEQ_CST);
    uint32_t last = __atomic_load_n(&g_pl.last_active_s, __ATOMIC_SEQ_CST);
    if (!pl_is_idle_s((uint32_t)(now / 1000ull), last)) {
        if (was_idle)
            pl_touch_locked(now);
        else
            __atomic_store_n(&g_pl.idle, 0, __ATOMIC_RELEASE);
        return 0;
    }
    if (!was_idle) g_pl.idle_ref_s = last;
    g_pl.lat_round_at = 0;
    return 1;
}

static void pl_activity(void) {
    if (g_pl.cf.idle_timeout_s <= 0) return;
    uint32_t s = g_pl_clock_ms ? (uint32_t)(g_pl_clock_ms / 1000ull) : (uint32_t)stack_now_s();
    if (!s) return;
    uint32_t prev = __atomic_load_n(&g_pl.last_active_s, __ATOMIC_RELAXED);
    if (s > prev) {
        __atomic_store_n(&g_pl.last_active_s, s, __ATOMIC_SEQ_CST);
        if (__atomic_load_n(&g_pl.idle, __ATOMIC_SEQ_CST)) {
            pthread_mutex_lock(&g_pl.mu);
            pl_touch_locked(pl_now_ms());
            pthread_mutex_unlock(&g_pl.mu);
        }
    } else if (__atomic_load_n(&g_pl.idle, __ATOMIC_ACQUIRE)) {
        pthread_mutex_lock(&g_pl.mu);
        pl_touch_locked(pl_now_ms());
        pthread_mutex_unlock(&g_pl.mu);
    }
}

/* ---- spreading ------------------------------------------------------------------------- */

static uint32_t pl_mix(uint32_t h) {
    h ^= h >> 16;
    h *= 0x7feb352du;
    h ^= h >> 15;
    h *= 0x846ca68bu;
    h ^= h >> 16;
    return h;
}

/* Per loop thread; spreading evenly needs no cryptographic strength. */
static unsigned pl_rand(void) {
    static __thread uint32_t x;
    if (!x) {
        if (os_getrandom(&x, sizeof x, GRND_NONBLOCK) != (ssize_t)sizeof x || !x)
            x = (uint32_t)pl_now_ms() ^ (uint32_t)getpid() ^ 0x9e3779b9u;
        if (!x) x = 1;
    }
    x ^= x << 13;
    x ^= x >> 17;
    x ^= x << 5;
    return x;
}

static int pl_fits(const struct pl_slot *sl, int v6) {
    return sl->node >= 0 && sl->up && (!v6 || sl->v6);
}

/* The slot for a new connection. Under the lock. -1 — no slot has a node. With no live slot, a
 * dead one that has a node: the connection fails fast (RST). An IPv6 connection takes only a live
 * slot whose node carries IPv6, and no dead one: -1 without such a slot. */
static int pl_pick(const struct flow_key *k) {
    int v6 = k && k->v6;
    int live[64], nl = 0, any = -1;
    for (int i = 0; i < g_pl.n; i++) {
        if (g_pl.slot[i].node < 0) continue;
        if (any < 0 && !v6) any = i;
        if (pl_fits(&g_pl.slot[i], v6) && nl < (int)(sizeof live / sizeof live[0])) live[nl++] = i;
    }
    if (!nl) return any;
    if (g_pl.cf.by == POOL_BY_CONNECTION || !k) return live[pl_rand() % (unsigned)nl];
    int by_client = g_pl.cf.by == POOL_BY_SITE_CLIENT;
    uint32_t h = by_client ? pl_mix(k->src.v4 * 0x9e3779b1u) ^ k->dst.v4 : k->dst.v4;
    for (int i = 1; i < 4; i++) {
        uint32_t s, d;
        memcpy(&s, k->src.b + 4 * i, 4);
        memcpy(&d, k->dst.b + 4 * i, 4);
        h ^= (by_client ? s * 0x9e3779b1u : 0) ^ d;
    }
    int at = (int)(pl_mix(h) % (uint32_t)g_pl.n);
    for (int d = 0; d < g_pl.n; d++)
        if (pl_fits(&g_pl.slot[(at + d) % g_pl.n], v6)) return (at + d) % g_pl.n;
    return any;
}

static void pl_bind(struct pl_sess *s, int slot) {
    s->slot = slot;
    s->node = slot >= 0 ? pl_node(g_pl.slot[slot].node) : NULL;
    s->gen = slot >= 0 ? g_pl.slot[slot].gen : 0;
}

static uint8_t pl_kind_of(const void *node) {
    unsigned k = node && g_pl.kind ? g_pl.kind(node) : 0;
    return k < POOL_KINDS && g_pl.in[k] ? (uint8_t)k : 0;
}

static const struct dialer_ops *pl_ops_of(const void *node) { return g_pl.in[pl_kind_of(node)]; }

static void pl_leave(struct pl_sess *s) {
    const struct dialer_ops *o = g_pl.in[PL_K(s)];
    o->clear(INNER(s));
    memset(INNER(s), 0, o->sess_size);
    g_pl.in[0]->clear(INNER(s));
    s->kind = 0;
}

static void pl_enter(struct pl_sess *s) {
    uint8_t k = pl_kind_of(s->node);
    s->kind = PL_K(s);
    if (k == s->kind) return;
    if (s->kind) pl_leave(s);
    if (!k) return;
    memset(INNER(s), 0, g_pl.in[k]->sess_size);
    g_pl.in[k]->clear(INNER(s));
    s->kind = k;
}

/* ---- health: state in the log ----------------------------------------------------------- */

/* Log the pool's state when it changes: the active nodes and which carry IPv6, and the moment no
 * node answers (with the reason of the last failed check) or one answers again. Tells v6_changed
 * when the first active node carries IPv6 or the last stops. Takes the lock itself. */
static void pl_publish(void) {
    char names[1024] = "";
    const char *plain[64];
    int idx[64], v6[64];
    size_t w = 0, np = 0;
    int any = 0, any6 = 0;
    uint64_t sig6 = 0;
    pthread_mutex_lock(&g_pl.mu);
    for (int i = 0; i < g_pl.n; i++) {
        if (g_pl.slot[i].node < 0 || !g_pl.slot[i].up) continue;
        any = 1;
        if (g_pl.slot[i].v6) any6 = 1;
        const char *nm = g_pl.cf.proto->name(pl_node(g_pl.slot[i].node));
        if (np < 64) {
            idx[np] = g_pl.slot[i].node;
            v6[np] = g_pl.slot[i].v6;
            if (v6[np]) sig6 |= 1ull << np;
            plain[np++] = nm;
        }
        if (w + 2 < sizeof names)
            w += (size_t)snprintf(names + w, sizeof names - w, "%s%s (#%d)", w ? ", " : "", nm,
                                  g_pl.slot[i].node);
    }
    int flip6 = any6 != g_pl.any_v6 || (any6 && g_pl.v6_retry);
    g_pl.any_v6 = any6;
    pthread_mutex_unlock(&g_pl.mu);
    if (flip6 && g_pl.cf.v6_changed) g_pl.v6_retry = g_pl.cf.v6_changed(any6) != 0 && any6;

    if (any && !g_pl.said_up) {
        g_pl.said_up = 1;
    } else if (!any && g_pl.said_up) {
        g_pl.said_up = 0;
        fprintf(stderr, PL_LOG_W "no active node answers (%s) — new connections are refused "
                        "until one does\n", g_pl.why[0] ? g_pl.why : "no answer");
    }
    if (w >= sizeof names - 2) w = sizeof names - 1;
    if (!strcmp(names, g_pl.sig) && sig6 == g_pl.sig6) return;
    snprintf(g_pl.sig, sizeof g_pl.sig, "%s", names);
    g_pl.sig6 = sig6;
    if (any) fprintf(stderr, PL_LOG_I "active: %s\n", names);
    ctl_emit_active(plain, idx, v6, np);
}

/* ---- health: checks --------------------------------------------------------------------- */

static void pl_checked(int node, int ok, int hs, int ttfb, const char *why, const struct ck *ck) {
    ctl_emit_check(g_pl.cf.proto->name(pl_node(node)), node, ok, hs, ttfb, why, ck);
}

static void pl_unreached(int node, int err) {
    struct ck k;
    tr_dial_ck(err, &k);
    const char *t = tr_dial_strerror(err);
    pl_checked(node, 0, -1, -1, t ? t : "no TCP answer", &k);
}

static int pl_probe_timed(int node, char *why, size_t n, int *ttfb_out) {
    int hs = -1, ttfb = -1;
    why[0] = 0;
    struct ck k;
    int rc = ck_probe(g_pl.cf.proto->probe, pl_node(node), pl_probe_timeout_s(), why, n, &hs, &ttfb, &k);
    pl_checked(node, rc == 0, rc == 0 ? hs : -1, rc == 0 ? ttfb : -1, why, &k);
    if (ttfb_out) *ttfb_out = rc == 0 ? (ttfb > 0 ? ttfb : 1) : -1;
    return rc;
}

static int pl_probe(int node, char *why, size_t n) {
    return pl_probe_timed(node, why, n, NULL);
}

static void pl_probe6_ex(int i, int node, unsigned gen, int do_pub) {
    if (!g_pl.cf.proto->probe6) return;
    char why[256];
    int ok = g_pl.cf.proto->probe6(pl_node(node), PL_TIMEOUT6_S, why, sizeof why) == 0;
    pthread_mutex_lock(&g_pl.mu);
    struct pl_slot *sl = &g_pl.slot[i];
    int cur = sl->gen == gen, was = sl->v6;
    if (cur) {
        sl->v6 = ok;
        sl->skip6 = PL_GAP6 - 1;
        sl->v6_at = pl_ts(pl_now_ms());
        sl->want6 = 0;
    }
    pthread_mutex_unlock(&g_pl.mu);
    if (!cur) return;
    if (ok && !was)
        fprintf(stderr, PL_LOG_I "node %s carries IPv6\n", g_pl.cf.proto->name(pl_node(node)));
    else if (!ok && was)
        fprintf(stderr, PL_LOG_I "node %s no longer carries IPv6: %s\n", g_pl.cf.proto->name(pl_node(node)), why);
    if (do_pub) pl_publish();
}

static void pl_probe6(int i, int node, unsigned gen) { pl_probe6_ex(i, node, gen, 1); }

/* Whether candidate c is the node of another slot (live, or dead and waiting for it). Under the
 * lock. */
static int pl_taken(int c, int except) {
    for (int i = 0; i < g_pl.n; i++)
        if (i != except && g_pl.slot[i].node == c) return 1;
    return 0;
}

static void pl_slot_alive(struct pl_slot *sl) {
    sl->up = 1;
    sl->fails = sl->streak = sl->kick = sl->lost = 0;
    sl->probe_now = 0;
    sl->want6 = 0;
    if (!sl->unproven) sl->retry = PL_RETRY_S;
    sl->checked_at = sl->took_at = pl_now_ms();
    sl->by_move = 0;
    sl->due = sl->checked_at + (uint64_t)pl_slot_iv_s() * 1000ull;
}

static void pl_mark_down(int node) {
    for (size_t k = 0; k < g_pl.down_n; k++)
        if (g_pl.down[k] == node) return;
    if (g_pl.down_n == g_pl.down_cap) {
        size_t cap = g_pl.down_cap ? g_pl.down_cap * 2 : 8;
        int *d = realloc(g_pl.down, cap * sizeof(*d));
        if (!d) return;
        g_pl.down = d;
        g_pl.down_cap = cap;
    }
    g_pl.down[g_pl.down_n++] = node;
}

static int pl_unmark_down(int node) {
    for (size_t k = 0; k < g_pl.down_n; k++)
        if (g_pl.down[k] == node) {
            g_pl.down[k] = g_pl.down[--g_pl.down_n];
            return 1;
        }
    return 0;
}

static int pl_down_has(int node) {
    for (size_t k = 0; k < g_pl.down_n; k++)
        if (g_pl.down[k] == node) return 1;
    return 0;
}

static int pl_in(const struct pl_sel *sel, int c) {
    for (size_t k = 0; k < sel->n; k++)
        if (sel->c[k] == c) return 1;
    return 0;
}

static struct pl_cand *pl_peek(int c) {
    return c >= 0 && (size_t)c < g_pl.cand_n ? &g_pl.cand[c] : NULL;
}

static struct pl_cand *pl_rec(int c) {
    if (c < 0) return NULL;
    if ((size_t)c >= g_pl.cand_n) {
        size_t n = g_pl.cand_n * 2 > (size_t)c + 1 ? g_pl.cand_n * 2 : (size_t)c + 1;
        struct pl_cand *r = realloc(g_pl.cand, n * sizeof(*r));
        if (!r) return NULL;
        memset(r + g_pl.cand_n, 0, (n - g_pl.cand_n) * sizeof(*r));
        g_pl.cand = r;
        g_pl.cand_n = n;
    }
    return &g_pl.cand[c];
}

static uint64_t pl_backoff_ms(uint32_t fails) {
    uint64_t s = PL_BACK_S;
    for (uint32_t k = 1; k < fails && s < PL_BACK_MAX_S; k++) s *= 2;
    return (s < PL_BACK_MAX_S ? s : PL_BACK_MAX_S) * 1000ull;
}

static void pl_note(int c, int ok, uint64_t now) {
    struct pl_cand *r = ok ? pl_peek(c) : pl_rec(c);
    if (!r) return;
    if (ok) {
        r->fails = 0;
        r->next = r->last = 0;
        return;
    }
    if (r->fails < UINT32_MAX) r->fails++;
    r->last = now;
    r->next = now + pl_backoff_ms(r->fails);
    r->latency_ms = 0;
    r->lat_at = 0;
}

static void pl_qual_sort(uint16_t *v, int n) {
    for (int i = 1; i < n; i++) {
        uint16_t x = v[i];
        int j = i;
        while (j > 0 && v[j - 1] > x) {
            v[j] = v[j - 1];
            j--;
        }
        v[j] = x;
    }
}

static void pl_qual_record(struct pl_qual *q, int ok, int delay_ms, uint64_t at,
                           int timeout_ms, int tolerance_ms) {
    if (at != 0) {
        if (at <= q->last_at) return;
        q->last_at = at;
    }
    uint16_t tmo = timeout_ms < 1 ? 1 : (timeout_ms > 65535 ? 65535 : (uint16_t)timeout_ms);
    uint16_t val = tmo;
    if (ok) {
        if (delay_ms < 1) val = 1;
        else if (delay_ms > (int)tmo) val = tmo;
        else val = (uint16_t)delay_ms;
    }
    uint8_t hard = (uint8_t)(!ok || val >= (uint16_t)(tmo / 2));
    double thr = (double)PL_QUAL_SPIKE_FACTOR * q->baseline;
    double thr_add = q->baseline + 4.0 * (double)tolerance_ms;
    if (thr_add > thr) thr = thr_add;
    uint8_t bad = (uint8_t)(hard || (q->baseline > 0.0 && (double)val >= thr));
    if (!bad) {
        if (q->baseline == 0.0) q->baseline = (double)val;
        else q->baseline = 0.875 * q->baseline + 0.125 * (double)val;
    }
    q->s[q->next] = (struct pl_qsample){ .delay = val, .bad = bad, .hard = hard };
    q->next = (uint8_t)((q->next + 1) % PL_QUAL_WIN);
    if (q->count < PL_QUAL_WIN) q->count++;

    int bad_cnt = 0, hard_cnt = 0;
    uint16_t min_d = 65535, max_d = 0;
    for (int i = 0; i < q->count; i++) {
        if (q->s[i].bad) bad_cnt++;
        if (q->s[i].hard) hard_cnt++;
        if (q->s[i].delay < min_d) min_d = q->s[i].delay;
        if (q->s[i].delay > max_d) max_d = q->s[i].delay;
    }
    /* Rebase baseline when a full window settles on a steady higher plateau below timeout/2. */
    if (q->count == PL_QUAL_WIN && bad_cnt == PL_QUAL_WIN && hard_cnt == 0 &&
        (uint32_t)max_d < 2u * (uint32_t)min_d) {
        uint16_t sorted[PL_QUAL_WIN];
        for (int i = 0; i < PL_QUAL_WIN; i++) sorted[i] = q->s[i].delay;
        pl_qual_sort(sorted, PL_QUAL_WIN);
        uint32_t med = ((uint32_t)sorted[PL_QUAL_WIN / 2 - 1] + (uint32_t)sorted[PL_QUAL_WIN / 2]) / 2u;
        if ((double)med > q->baseline) {
            q->baseline = (double)med;
            for (int i = 0; i < PL_QUAL_WIN; i++) q->s[i].bad = 0;
            bad_cnt = 0;
        }
    }
    if (!q->unstable && bad_cnt >= PL_QUAL_DEMOTE) q->unstable = 1;
    else if (q->unstable && bad_cnt == 0 && q->count >= PL_QUAL_DEMOTE) q->unstable = 0;
}

static int pl_qual_score(const struct pl_qual *q, int fallback) {
    if (!q || q->count == 0) return fallback;
    if (q->count == 1)
        return (q->s[0].bad && fallback > 0) ? fallback : (int)q->s[0].delay;
    uint16_t sorted[PL_QUAL_WIN];
    for (int i = 0; i < q->count; i++) sorted[i] = q->s[i].delay;
    pl_qual_sort(sorted, q->count);
    int n = q->count - 1;
    double sum = 0.0;
    for (int i = 0; i < n; i++) sum += (double)sorted[i];
    double mean = sum / (double)n;
    double dev = 0.0;
    for (int i = 0; i < n; i++) {
        double d = (double)sorted[i] - mean;
        dev += d < 0.0 ? -d : d;
    }
    double v = mean + 2.0 * (dev / (double)n);
    if (v < 1.0) return 1;
    if (v >= 65535.0) return 65535;
    int iv = (int)(v + 0.5);
    return iv < 1 ? 1 : (iv > 65535 ? 65535 : iv);
}

static void pl_qual_record_cand_locked(int c, int ok, int delay_ms, uint64_t now) {
    if (g_pl.cf.select != POOL_SELECT_LATENCY) return;
    struct pl_cand *r = pl_rec(c);
    if (!r) return;
    uint64_t at = pl_ts(now);
    if (at <= r->qual.last_at) at = r->qual.last_at + 1;
    pl_qual_record(&r->qual, ok, delay_ms, at, pl_probe_timeout_s() * 1000, g_pl.cf.tolerance_ms);
}

static int pl_cand_reachable_locked(int c) {
    const struct pl_cand *r = pl_peek(c);
    return r && !r->fails && r->latency_ms > 0;
}

static int pl_cand_unstable_locked(int c) {
    const struct pl_cand *r = pl_peek(c);
    return r && r->qual.unstable;
}

static int pl_qual_severely_unstable(const struct pl_qual *q) {
    if (!q || !q->unstable) return 0;
    int hard_cnt = 0;
    for (int i = 0; i < q->count; i++)
        if (q->s[i].hard) hard_cnt++;
    return hard_cnt >= PL_QUAL_DEMOTE;
}

static int pl_cand_severely_unstable_locked(int c) {
    const struct pl_cand *r = pl_peek(c);
    return r && pl_qual_severely_unstable(&r->qual);
}

static void pl_note_lat(int c, int ok, int ttfb, uint64_t now) {
    if (!ok) {
        pl_note(c, 0, now);
        return;
    }
    struct pl_cand *r = pl_rec(c);
    if (!r) return;
    int was_dead = r->fails != 0 || r->latency_ms <= 0;
    pl_note(c, 1, now);
    r->latency_ms = ttfb > 0 ? ttfb : 1;
    r->lat_at = pl_ts(now);
    if (was_dead) {
        g_pl.outage_swept = 0;
        if (g_pl.cf.bw.enabled) {
            g_pl.bw_tick = 1;
            pthread_cond_signal(&g_pl.bw_cv);
        }
    }
}

static int pl_cand_active_up_locked(int c) {
    for (int i = 0; i < g_pl.n; i++)
        if (g_pl.slot[i].node == c && g_pl.slot[i].up) return 1;
    return 0;
}

static int pl_has_stable_reachable_locked(const int *sel, size_t n) {
    for (size_t k = 0; k < n; k++) {
        int c = sel[k];
        if (pl_cand_reachable_locked(c) && !pl_cand_unstable_locked(c)) return 1;
    }
    return 0;
}

static int pl_bw_eligible_locked(int c, uint64_t now, int prefer_stable, int use_fresh) {
    if (!pl_cand_reachable_locked(c)) return 0;
    if (prefer_stable && pl_cand_unstable_locked(c)) return 0;
    const struct pl_cand *r = pl_peek(c);
    if (!r || !r->bw_at || now < r->bw_at) return 0;
    uint64_t max_age = (uint64_t)g_pl.cf.bw.interval_s * 2000ull;
    if (now - r->bw_at > max_age) return 0;
    if (!use_fresh) return r->bw_admitted != 0;
    return !r->bw_why[0] && r->bw_mbps > 0.0;
}

/* Returns >0 if bandwidth corridor ranking applies, 0 to fall back to latency-only. */
static int pl_bw_corridor_locked(const int *sel, size_t n, uint64_t now, int prefer_stable,
                                 int *use_fresh_out, double *floor_out) {
    *use_fresh_out = 0;
    *floor_out = 0.0;
    if (!g_pl.cf.bw.enabled) return 0;
    int initial_full = g_pl.bw_running && g_pl.bw_mode == PL_BW_FULL && !g_pl.bw_completed_full;
    if (g_pl.cf.bw.strategy == POOL_BW_THROUGHPUT && initial_full && g_pl.cf.bw.min_mbps <= 0)
        return 0;
    int cnt = 0;
    for (size_t k = 0; k < n; k++)
        if (pl_bw_eligible_locked(sel[k], now, prefer_stable, 0)) cnt++;
    if (cnt == 0) {
        if (g_pl.cf.bw.strategy != POOL_BW_THROUGHPUT || initial_full) return 0;
        for (size_t k = 0; k < n; k++)
            if (pl_bw_eligible_locked(sel[k], now, prefer_stable, 1)) cnt++;
        if (cnt == 0) return 0;
        *use_fresh_out = 1;
    }
    if (g_pl.cf.bw.strategy == POOL_BW_THROUGHPUT) {
        double best = 0.0;
        for (size_t k = 0; k < n; k++) {
            if (!pl_bw_eligible_locked(sel[k], now, prefer_stable, *use_fresh_out)) continue;
            const struct pl_cand *r = pl_peek(sel[k]);
            if (r && r->bw_mbps > best) best = r->bw_mbps;
        }
        *floor_out = best / (1.0 + (double)g_pl.cf.bw.speed_tolerance / 100.0);
    }
    return cnt;
}

/* Tier 4 = corridor, 3 = throughput below corridor, 2 = other eligible live, 1 = unstable, 0 = down. */
static int pl_bw_tier_locked(int c, uint64_t now, int prefer_stable, int use_fresh, double floor) {
    if (!pl_cand_reachable_locked(c)) return 0;
    if (prefer_stable && pl_cand_unstable_locked(c)) return 1;
    const struct pl_cand *r = pl_peek(c);
    if (!r) return 0;
    if (pl_bw_eligible_locked(c, now, prefer_stable, use_fresh)) {
        if (g_pl.cf.bw.strategy == POOL_BW_QUALIFY || r->bw_mbps >= floor) return 4;
    }
    if (g_pl.cf.bw.strategy == POOL_BW_THROUGHPUT && r->bw_at && now >= r->bw_at &&
        now - r->bw_at <= (uint64_t)g_pl.cf.bw.interval_s * 2000ull &&
        (!r->bw_why[0] || r->bw_429) && r->bw_mbps > 0.0)
        return 3;
    return 2;
}

struct pl_key { uint64_t tier, last; size_t at; };

static int pl_key_lt(const struct pl_key *a, const struct pl_key *b) {
    if (a->tier != b->tier) return a->tier < b->tier;
    if (a->last != b->last) return a->last < b->last;
    return a->at < b->at;
}

/* tried_mode: 0 ignore tried, 1 skip tried[j]==1, 2 only tried[j]==2, 3 only tried[j]==0. */
static size_t pl_order_ex(const int *sel, size_t n, int self, int prev, int down, uint64_t now,
                          int *out, size_t k, const uint8_t *tried, int tried_mode, int live_only) {
    struct pl_key after = { 0, 0, 0 };
    size_t m = 0;
    int lat_mode = g_pl.cf.select == POOL_SELECT_LATENCY;
    int prefer_stable = 0, bw_use_fresh = 0, bw_cor = 0;
    double bw_floor = 0.0;
    if (lat_mode && g_pl.cf.bw.enabled) {
        prefer_stable = pl_has_stable_reachable_locked(sel, n);
        bw_cor = pl_bw_corridor_locked(sel, n, now, prefer_stable, &bw_use_fresh, &bw_floor);
    }
    while (m < k) {
        struct pl_key best = { 0, 0, 0 };
        int found = 0;
        for (size_t j = 0; j < n; j++) {
            if (tried) {
                if (tried_mode == 1 && tried[j] == 1) continue;
                if (tried_mode == 2 && tried[j] != 2) continue;
                if (tried_mode == 3 && tried[j] != 0) continue;
            }
            int c = sel[j];
            if (c == prev || pl_taken(c, self)) continue;
            const struct pl_cand *r = pl_peek(c);
            int failed = r && r->fails;
            if (!down && failed && now < r->next) continue;
            if (live_only && (!r || failed || r->latency_ms <= 0)) continue;
            struct pl_key key;
            if (lat_mode && bw_cor > 0) {
                if (failed) {
                    key = (struct pl_key){ 5, down ? r->last : 0, j };
                } else if (r && r->latency_ms > 0) {
                    int bt = pl_bw_tier_locked(c, now, prefer_stable, bw_use_fresh, bw_floor);
                    int sc = pl_qual_score(&r->qual, r->latency_ms);
                    if (bt == 4) {
                        key = (struct pl_key){ 0, (uint64_t)sc, j };
                    } else if (bt == 3) {
                        double mb = __builtin_isfinite(r->bw_mbps) && r->bw_mbps > 0.0 ? r->bw_mbps : 0.0;
                        if (mb > 1e9) mb = 1e9;
                        uint64_t ord = ((1000000000000ull - (uint64_t)(mb * 1000.0)) << 16) |
                                       (uint64_t)(uint16_t)(sc > 65535 ? 65535 : (sc < 0 ? 0 : sc));
                        key = (struct pl_key){ 1, ord, j };
                    } else if (bt == 2) {
                        key = (struct pl_key){ 2, (uint64_t)sc, j };
                    } else {
                        key = (struct pl_key){ 3, (uint64_t)sc, j };
                    }
                } else {
                    key = (struct pl_key){ 4, 0, j };
                }
            } else if (lat_mode) {
                if (!failed && r && r->latency_ms > 0)
                    key = (struct pl_key){ (uint64_t)(r->qual.unstable ? 1 : 0),
                                           (uint64_t)pl_qual_score(&r->qual, r->latency_ms), j };
                else if (!failed)
                    key = (struct pl_key){ 2, 0, j };
                else
                    key = (struct pl_key){ 3, down ? r->last : 0, j };
            } else {
                key = (struct pl_key){ (uint64_t)(down && failed), down && failed ? r->last : 0, j };
            }
            if (m && !pl_key_lt(&after, &key)) continue;
            if (found && !pl_key_lt(&key, &best)) continue;
            best = key;
            found = 1;
        }
        if (!found) break;
        out[m++] = sel[best.at];
        after = best;
    }
    return m;
}

static size_t pl_order(const int *sel, size_t n, int self, int prev, int down, uint64_t now, int *out,
                       size_t k) {
    return pl_order_ex(sel, n, self, prev, down, now, out, k, NULL, 0, 0);
}

size_t pool_order(const int *sel, size_t n, int *out, size_t k) {
    pthread_mutex_lock(&g_pl.mu);
    size_t m = pl_order(sel, n, -1, -1, 1, pl_now_ms(), out, k);
    pthread_mutex_unlock(&g_pl.mu);
    return m;
}

void pool_note(int c, int ok) {
    pthread_mutex_lock(&g_pl.mu);
    pl_note(c, ok, pl_now_ms());
    pthread_mutex_unlock(&g_pl.mu);
}

static int pl_none_up(void) {
    for (int k = 0; k < g_pl.n; k++)
        if (g_pl.slot[k].node >= 0 && g_pl.slot[k].up) return 0;
    return 1;
}

static int pl_leader(void) {
    for (int k = 0; k < g_pl.n; k++)
        if (g_pl.slot[k].node < 0 || !g_pl.slot[k].up) return k;
    return -1;
}

static size_t pl_free_n(int i, int prev, uint64_t rot, int *rotated) {
    size_t f = 0;
    *rotated = 1;
    for (size_t k = 0; k < g_pl.sel->n; k++) {
        int c = g_pl.sel->c[k];
        if (c == prev || pl_taken(c, i)) continue;
        f++;
        const struct pl_cand *r = pl_peek(c);
        if (!r || !r->fails || r->last < rot) *rotated = 0;
    }
    return f;
}

static unsigned pl_cut_for(enum pl_move_kind why) {
    switch (why) {
    case PL_MOVE_DRAIN:
        return g_pl.cf.interrupt == POOL_INT_ALL ? PL_CUT_ALL : PL_CUT_NONE;
    case PL_MOVE_DEAD:
        return g_pl.cf.interrupt == POOL_INT_OFF ? PL_CUT_NONE : PL_CUT_ALL;
    case PL_MOVE_DEGRADED:
        if (g_pl.cf.interrupt == POOL_INT_DEGRADED) return PL_CUT_TCP_QUIC;
        if (g_pl.cf.interrupt == POOL_INT_ALL) return PL_CUT_ALL;
        return PL_CUT_NONE;
    case PL_MOVE_BETTER:
        return g_pl.cf.interrupt == POOL_INT_ALL ? PL_CUT_ALL : PL_CUT_NONE;
    }
    return PL_CUT_NONE;
}

static uint32_t pl_gen_tag(unsigned gen) {
    uint32_t t = (uint32_t)(gen + 1) & 0x3fffffffu;
    return t ? t : 1u;
}

static void pl_retire_gen(struct pl_slot *sl, enum pl_move_kind why) {
    uint32_t enc = (pl_gen_tag(sl->gen) << 2) | (pl_cut_for(why) & 3u);
    __atomic_store_n(&sl->retired[sl->retired_n++ % PL_DRAINED], enc, __ATOMIC_RELAXED);
}

static void pl_hand(struct pl_slot *sl, int node, enum pl_move_kind why) {
    pl_retire_gen(sl, why);
    sl->node = node;
    sl->up = sl->v6 = 0;
    sl->v6_at = 0;
    sl->fails = sl->streak = sl->kick = sl->lost = 0;
    sl->probe_now = 0;
    sl->want6 = 0;
    __atomic_add_fetch(&sl->gen, 1, __ATOMIC_RELEASE);
}

static void pl_drain(struct pl_slot *sl) { pl_hand(sl, -1, PL_MOVE_DRAIN); }

static int pl_has_live_free_locked(void) {
    for (size_t k = 0; k < g_pl.sel->n; k++) {
        int c = g_pl.sel->c[k];
        if (!pl_taken(c, -1) && pl_cand_reachable_locked(c)) return 1;
    }
    return 0;
}

static int pl_has_stable_free_locked(void) {
    for (size_t k = 0; k < g_pl.sel->n; k++) {
        int c = g_pl.sel->c[k];
        if (!pl_taken(c, -1) && pl_cand_reachable_locked(c) && !pl_cand_unstable_locked(c))
            return 1;
    }
    return 0;
}

struct pl_move {
    int slot, old_node, new_node;
    unsigned gen;
};

static void pl_rebal_swap_locked(int slot, int new_node, enum pl_move_kind why, struct pl_move *mv) {
    struct pl_slot *sl = &g_pl.slot[slot];
    mv->slot = slot;
    mv->old_node = sl->node;
    mv->new_node = new_node;
    pl_hand(sl, new_node, why);
    sl->unproven = 0;
    pl_slot_alive(sl);
    sl->by_move = 1;
    mv->gen = sl->gen;
}

static int pl_bw_has_fresh_verdict(const struct pl_cand *r, uint64_t now) {
    if (!r || !r->bw_at || now < r->bw_at || r->bw_429) return 0;
    uint64_t max_age = (uint64_t)g_pl.cf.bw.interval_s * 2000ull;
    if (now - r->bw_at > max_age) return 0;
    return r->bw_mbps > 0.0 || r->bw_bad >= g_pl.cf.bw.confirmations;
}

static int pl_bw_is_speed_degraded_locked(int old_c, uint64_t now) {
    if (!g_pl.cf.bw.enabled || !pl_cand_reachable_locked(old_c)) return 0;
    int prefer_stable = pl_has_stable_reachable_locked(g_pl.sel->c, g_pl.sel->n);
    int use_fresh = 0;
    double floor = 0.0;
    if (!pl_bw_corridor_locked(g_pl.sel->c, g_pl.sel->n, now, prefer_stable, &use_fresh, &floor))
        return 0;
    const struct pl_cand *r = pl_peek(old_c);
    if (!pl_bw_has_fresh_verdict(r, now)) return 0;
    int qualified = pl_bw_eligible_locked(old_c, now, prefer_stable, use_fresh) &&
                    (g_pl.cf.bw.strategy == POOL_BW_QUALIFY || r->bw_mbps >= floor);
    if (qualified) return 0;
    if (!pl_cand_unstable_locked(old_c)) return 1;
    if (g_pl.cf.bw.strategy == POOL_BW_THROUGHPUT)
        return (!use_fresh && !r->bw_admitted) || r->bw_why[0] || r->bw_mbps < floor;
    return !r->bw_admitted;
}

static int pl_move_is_degraded_locked(int old_c, int new_c, uint64_t now) {
    if (pl_bw_is_speed_degraded_locked(old_c, now)) return 1;
    return pl_cand_severely_unstable_locked(old_c) && !pl_cand_unstable_locked(new_c);
}

static int pl_sim_has(const int sim_node[64], int c) {
    for (int i = 0; i < g_pl.n; i++)
        if (sim_node[i] == c) return 1;
    return 0;
}

static size_t pl_lat_rebalance_run_locked(int sim_node[64], int commit, uint64_t now,
                                          struct pl_move *mv, size_t cap, int check_age) {
    uint64_t max_age = (uint64_t)g_pl.cf.interval_s * 2000ull;
    size_t nm = 0, lim = commit ? cap : 64;
    while (nm < lim) {
        int worst = -1, worst_tier = 3, worst_sc = -1;
        for (int i = 0; i < g_pl.n; i++) {
            if (!g_pl.slot[i].up || sim_node[i] < 0) continue;
            int c = sim_node[i];
            int t = pl_cand_reachable_locked(c) ? (pl_cand_unstable_locked(c) ? 1 : 2) : 0;
            const struct pl_cand *r = pl_peek(c);
            int sc = t ? pl_qual_score(&r->qual, r->latency_ms) : INT_MAX;
            if (worst < 0 || t < worst_tier || (t == worst_tier && sc > worst_sc)) {
                worst = i;
                worst_tier = t;
                worst_sc = sc;
            }
        }
        int best_c = -1, best_tier = 0, best_sc = INT_MAX;
        for (size_t k = 0; k < g_pl.sel->n; k++) {
            int c = g_pl.sel->c[k];
            if (pl_sim_has(sim_node, c) || !pl_cand_reachable_locked(c)) continue;
            const struct pl_cand *r = pl_peek(c);
            if (check_age && (!r->lat_at || now < r->lat_at || now - r->lat_at > max_age)) continue;
            int t = r->qual.unstable ? 1 : 2;
            int sc = pl_qual_score(&r->qual, r->latency_ms);
            if (best_c < 0 || t > best_tier || (t == best_tier && sc < best_sc)) {
                best_c = c;
                best_tier = t;
                best_sc = sc;
            }
        }
        if (worst < 0 || best_c < 0 || best_tier < worst_tier) break;
        if (best_tier == worst_tier) {
            int margin = g_pl.cf.tolerance_ms;
            if (best_tier == 1 && best_sc / 2 > margin) margin = best_sc / 2;
            if (best_sc + margin >= worst_sc) break;
        }
        if (commit) {
            enum pl_move_kind mk = pl_move_is_degraded_locked(sim_node[worst], best_c, now)
                                 ? PL_MOVE_DEGRADED : PL_MOVE_BETTER;
            pl_rebal_swap_locked(worst, best_c, mk, &mv[nm]);
        }
        sim_node[worst] = best_c;
        nm++;
    }
    return nm;
}

/* commit=1 mutates g_pl.slot[] and fills mv[]; commit=0 only updates sim_node[].
 * Returns >=0 move count if corridor applied, or -1 for latency-only fallback. */
static int pl_bw_rebalance_run_locked(int sim_node[64], int commit, uint64_t now,
                                      struct pl_move *mv, size_t cap) {
    int prefer_stable = pl_has_stable_reachable_locked(g_pl.sel->c, g_pl.sel->n);
    int use_fresh = 0;
    double floor = 0.0;
    if (!pl_bw_corridor_locked(g_pl.sel->c, g_pl.sel->n, now, prefer_stable, &use_fresh, &floor)) {
        if (commit) return -1;
        return (int)pl_lat_rebalance_run_locked(sim_node, 0, now, NULL, 0, 0);
    }
    int nm = 0;
    size_t lim = commit ? cap : 64;
    double spd_mul = 1.0 + (double)g_pl.cf.bw.speed_tolerance / 100.0;
    while ((size_t)nm < lim) {
        int worst = -1, worst_tier = 5, worst_sc = -1;
        double worst_mbps = 0.0;
        for (int i = 0; i < g_pl.n; i++) {
            if (!g_pl.slot[i].up || sim_node[i] < 0) continue;
            int c = sim_node[i];
            int t = pl_bw_tier_locked(c, now, prefer_stable, use_fresh, floor);
            const struct pl_cand *r = pl_peek(c);
            int sc = t ? pl_qual_score(&r->qual, r->latency_ms) : INT_MAX;
            double mb = r ? r->bw_mbps : 0.0;
            int worse = worst < 0 || t < worst_tier;
            if (!worse && t == worst_tier) {
                if (t == 3) worse = mb < worst_mbps || (mb == worst_mbps && sc > worst_sc);
                else worse = sc > worst_sc;
            }
            if (worse) { worst = i; worst_tier = t; worst_sc = sc; worst_mbps = mb; }
        }
        int best_c = -1, best_tier = -1, best_sc = INT_MAX;
        double best_mbps = 0.0;
        for (size_t k = 0; k < g_pl.sel->n; k++) {
            int c = g_pl.sel->c[k];
            if (pl_sim_has(sim_node, c) || !pl_cand_reachable_locked(c)) continue;
            int t = pl_bw_tier_locked(c, now, prefer_stable, use_fresh, floor);
            const struct pl_cand *r = pl_peek(c);
            int sc = t ? pl_qual_score(&r->qual, r->latency_ms) : INT_MAX;
            double mb = r ? r->bw_mbps : 0.0;
            int better = best_c < 0 || t > best_tier;
            if (!better && t == best_tier) {
                if (t == 3) better = mb > best_mbps || (mb == best_mbps && sc < best_sc);
                else better = sc < best_sc;
            }
            if (better) { best_c = c; best_tier = t; best_sc = sc; best_mbps = mb; }
        }
        if (worst < 0 || best_c < 0 || best_tier < worst_tier) break;
        if (best_tier != 3 && best_sc == INT_MAX) break;
        if (best_tier == worst_tier) {
            if (best_tier == 3) {
                if (!(best_mbps > worst_mbps * spd_mul)) break;
            } else {
                int margin = g_pl.cf.tolerance_ms;
                if ((!prefer_stable || best_tier == 1) && best_sc / 2 > margin) margin = best_sc / 2;
                if (worst_sc != INT_MAX && best_sc + margin >= worst_sc) break;
            }
        }
        if (commit) {
            enum pl_move_kind mk = pl_move_is_degraded_locked(sim_node[worst], best_c, now)
                                 ? PL_MOVE_DEGRADED : PL_MOVE_BETTER;
            pl_rebal_swap_locked(worst, best_c, mk, &mv[nm]);
        }
        sim_node[worst] = best_c;
        nm++;
    }
    return nm;
}

static size_t pl_rebalance_locked(uint64_t now, struct pl_move *mv, size_t cap, int from_bw) {
    if (g_pl.cf.select != POOL_SELECT_LATENCY) return 0;
    int sim_node[64];
    for (int i = 0; i < g_pl.n; i++) sim_node[i] = g_pl.slot[i].node;
    if (g_pl.cf.bw.enabled) {
        if (!from_bw && g_pl.bw_running &&
            (g_pl.bw_mode == PL_BW_SELECTED || g_pl.bw_mode == PL_BW_RECOVERY))
            return 0;
        int r = pl_bw_rebalance_run_locked(sim_node, 1, now, mv, cap);
        if (r >= 0) return (size_t)r;
    }
    return pl_lat_rebalance_run_locked(sim_node, 1, now, mv, cap, !g_pl.cf.bw.enabled);
}

static void pl_finish_moves(const struct pl_move *mv, size_t nm) {
    if (!nm) return;
    for (size_t k = 0; k < nm; k++)
        fprintf(stderr, PL_LOG_I "node %s is faster than %s; switching slot %d\n",
                g_pl.cf.proto->name(pl_node(mv[k].new_node)),
                g_pl.cf.proto->name(pl_node(mv[k].old_node)), mv[k].slot + 1);
    stack_nodes_changed();
    for (size_t k = 0; k < nm; k++)
        pl_probe6_ex(mv[k].slot, mv[k].new_node, mv[k].gen, 0);
    pl_publish();
}

static void pl_node_back(int c) {
    pthread_mutex_lock(&g_pl.mu);
    int again = pl_unmark_down(c);
    pthread_mutex_unlock(&g_pl.mu);
    if (!again) return;
    fprintf(stderr, PL_LOG_I "node %s answers again\n", g_pl.cf.proto->name(pl_node(c)));
    ctl_emit_node_up(g_pl.cf.proto->name(pl_node(c)), c);
}

static int pl_find_pos(const struct pl_sel *sel, int c) {
    for (size_t k = 0; k < sel->n; k++)
        if (sel->c[k] == c) return (int)k;
    return -1;
}

/* Consumes g_pl.mu (caller holds it after checking gen/sel) and publishes the new slot node. */
static void pl_refill_commit_locked(int i, int prev, int c, int do_probe6, int clear_outage) {
    struct pl_slot *sl = &g_pl.slot[i];
    pl_retire_gen(sl, PL_MOVE_DEAD);
    sl->node = c;
    __atomic_add_fetch(&sl->gen, 1, __ATOMIC_RELEASE); /* pl_stale reads it without the lock */
    sl->unproven = 0;
    pl_slot_alive(sl);
    sl->v6 = 0;
    sl->skip6 = 0;
    sl->v6_at = 0;
    if (clear_outage) g_pl.outage_swept = 0;
    unsigned ngen = sl->gen;
    int n = g_pl.n;
    pthread_mutex_unlock(&g_pl.mu);
    pl_node_back(c);
    if (prev >= 0)
        fprintf(stderr, PL_LOG_D "node %s does not answer — %s takes its place\n",
                g_pl.cf.proto->name(pl_node(prev)), g_pl.cf.proto->name(pl_node(c)));
    else
        fprintf(stderr, PL_LOG_I "active node %d of %d: %s\n", i + 1, n,
                g_pl.cf.proto->name(pl_node(c)));
    stack_nodes_changed();
    pl_publish();
    if (do_probe6) pl_probe6(i, c, ngen);
}

static int pl_refill_split(int i, int own, int had_live) {
    char why[256];
    pthread_mutex_lock(&g_pl.mu);
    int prev = g_pl.slot[i].node;
    unsigned gen = g_pl.slot[i].gen, woke = g_pl.slot[i].woke;
    const struct pl_sel *sel = g_pl.sel;
    uint64_t now = pl_now_ms();
    pthread_mutex_unlock(&g_pl.mu);

    uint8_t *tried = calloc(sel->n ? sel->n : 1, 1);
    if (!tried) return 0;

    if (own && prev >= 0) {
        int ttfb = -1;
        int rc = pl_probe_timed(prev, why, sizeof why, &ttfb);
        pthread_mutex_lock(&g_pl.mu);
        if (g_pl.sel != sel) {
            pthread_mutex_unlock(&g_pl.mu);
            free(tried);
            return 0;
        }
        uint64_t pnow = rc == 0 ? pl_now_ms() : now;
        pl_note_lat(prev, rc == 0, ttfb, pnow);
        pl_qual_record_cand_locked(prev, rc == 0, ttfb, pnow);
        if (rc == 0) {
            if (g_pl.slot[i].gen != gen) {
                pthread_mutex_unlock(&g_pl.mu);
                free(tried);
                return 0;
            }
            pl_slot_alive(&g_pl.slot[i]);
            g_pl.outage_swept = 0;
            pthread_mutex_unlock(&g_pl.mu);
            pl_node_back(prev);
            pl_publish();
            pl_probe6(i, prev, gen);
            free(tried);
            return 1;
        }
        pthread_mutex_unlock(&g_pl.mu);
        snprintf(g_pl.why, sizeof g_pl.why, "%s", why);
        pl_publish();
    }

    /* Step A: verify up to PL_SEL_FALLBACK_MAX known-live reserves, re-checking order after each pass. */
    int probes = 0, cleared_fallback = 0;
    while (probes < PL_SEL_FALLBACK_MAX) {
        pthread_mutex_lock(&g_pl.mu);
        if (g_pl.sel != sel || g_pl.slot[i].gen != gen) {
            pthread_mutex_unlock(&g_pl.mu);
            free(tried);
            return 0;
        }
        int cand = -1;
        size_t got = pl_order_ex(sel->c, sel->n, i, prev, 0, pl_now_ms(), &cand, 1, tried, 1, 1);
        if (!got) {
            pthread_mutex_unlock(&g_pl.mu);
            break;
        }
        int pos = pl_find_pos(sel, cand);
        if (pos < 0) {
            pthread_mutex_unlock(&g_pl.mu);
            break;
        }
        if (tried[pos] == 2) {
            pl_refill_commit_locked(i, prev, cand, 1, 1);
            free(tried);
            return 1;
        }
        pthread_mutex_unlock(&g_pl.mu);

        int ttfb = -1;
        int rc = pl_probe_timed(cand, why, sizeof why, &ttfb);
        probes++;
        pthread_mutex_lock(&g_pl.mu);
        if (g_pl.sel != sel) {
            pthread_mutex_unlock(&g_pl.mu);
            free(tried);
            return 0;
        }
        uint64_t pnow = rc == 0 ? pl_now_ms() : now;
        pl_note_lat(cand, rc == 0, ttfb, pnow);
        pl_qual_record_cand_locked(cand, rc == 0, ttfb, pnow);
        if (rc == 0) {
            tried[pos] = 2;
        } else {
            tried[pos] = 1;
            cleared_fallback = 1;
        }
        pthread_mutex_unlock(&g_pl.mu);
        if (rc != 0) {
            if (!g_pl.why[0]) snprintf(g_pl.why, sizeof g_pl.why, "%s", why);
            pl_publish();
        }
    }

    /* Post-budget Step A: commit top verified candidate, else fall back to next live cached reserve. */
    pthread_mutex_lock(&g_pl.mu);
    if (g_pl.sel != sel || g_pl.slot[i].gen != gen) {
        pthread_mutex_unlock(&g_pl.mu);
        free(tried);
        return 0;
    }
    int cand = -1;
    if (pl_order_ex(sel->c, sel->n, i, prev, 0, pl_now_ms(), &cand, 1, tried, 2, 1)) {
        pl_refill_commit_locked(i, prev, cand, 1, 1);
        free(tried);
        return 1;
    }
    if (pl_order_ex(sel->c, sel->n, i, prev, 0, pl_now_ms(), &cand, 1, tried, 1, 1)) {
        /* Budget exhausted: commit cached live candidate without a 4th probe6 dial (v6_at=0). */
        pl_refill_commit_locked(i, prev, cand, 0, 0);
        free(tried);
        return 1;
    }

    /* Step B: no known-live free candidates remain; run 1 transitional full sweep, then O(1) until full_due. */
    uint64_t tnow = pl_now_ms();
    int do_full = had_live || cleared_fallback || !g_pl.outage_swept || tnow >= g_pl.full_due;
    int can_sweep = do_full && (!pl_none_up() || pl_leader() == i);
    if (!can_sweep) {
        struct pl_slot *sl = &g_pl.slot[i];
        if (sl->gen == gen && g_pl.sel == sel && sl->woke == woke) {
            uint64_t sdue = tnow + (uint64_t)g_pl.cf.selected_check_interval_s * 1000ull;
            if (g_pl.full_due > tnow && g_pl.full_due < sdue) sdue = g_pl.full_due;
            sl->due = sdue;
        }
        pthread_mutex_unlock(&g_pl.mu);
        free(tried);
        return 0;
    }
    pthread_mutex_unlock(&g_pl.mu);

    for (;;) {
        int batch[POOL_WALK_DOWN];
        pthread_mutex_lock(&g_pl.mu);
        if (g_pl.sel != sel || g_pl.slot[i].gen != gen) {
            pthread_mutex_unlock(&g_pl.mu);
            free(tried);
            return 0;
        }
        size_t bm = pl_order_ex(sel->c, sel->n, i, prev, 1, now, batch, POOL_WALK_DOWN, tried, 3, 0);
        for (size_t b = 0; b < bm; b++) {
            int pos = pl_find_pos(sel, batch[b]);
            if (pos >= 0) tried[pos] = 1;
        }
        pthread_mutex_unlock(&g_pl.mu);
        if (!bm) break;

        char ok[POOL_WALK_DOWN];
        int err[POOL_WALK_DOWN] = { 0 };
        memset(ok, 1, sizeof ok);
        if (g_pl.cf.proto->reach) {
            const void *nd[POOL_WALK_DOWN];
            for (size_t b = 0; b < bm; b++) nd[b] = pl_node(batch[b]);
            if (pool_reach_some(g_pl.cf.proto, nd, bm, pl_reach_ms(), ok, err) < 0)
                memset(ok, 1, sizeof ok);
        }
        for (size_t b = 0; b < bm; b++) {
            int c = batch[b];
            pthread_mutex_lock(&g_pl.mu);
            int moved = g_pl.sel != sel || g_pl.slot[i].gen != gen;
            int busy = c == prev || pl_taken(c, i);
            pthread_mutex_unlock(&g_pl.mu);
            if (moved) { free(tried); return 0; }
            if (busy) continue;
            if (!ok[b]) {
                pthread_mutex_lock(&g_pl.mu);
                if (g_pl.sel == sel) {
                    pl_note(c, 0, now);
                    pl_qual_record_cand_locked(c, 0, 0, now);
                }
                pthread_mutex_unlock(&g_pl.mu);
                const char *t = tr_dial_strerror(err[b]);
                pl_unreached(c, err[b]);
                if (!g_pl.why[0]) {
                    snprintf(g_pl.why, sizeof g_pl.why, "%s", t ? t : "no TCP answer");
                    pl_publish();
                }
                continue;
            }
            int ttfb = -1;
            int rc = pl_probe_timed(c, why, sizeof why, &ttfb);
            pthread_mutex_lock(&g_pl.mu);
            if (g_pl.sel != sel) {
                pthread_mutex_unlock(&g_pl.mu);
                free(tried);
                return 0;
            }
            uint64_t pnow = rc == 0 ? pl_now_ms() : now;
            pl_note_lat(c, rc == 0, ttfb, pnow);
            pl_qual_record_cand_locked(c, rc == 0, ttfb, pnow);
            if (rc == 0) {
                if (g_pl.slot[i].gen != gen) {
                    pthread_mutex_unlock(&g_pl.mu);
                    free(tried);
                    return 0;
                }
                if (pl_taken(c, i) || !pl_in(g_pl.sel, c)) {
                    pthread_mutex_unlock(&g_pl.mu);
                    continue;
                }
                /* Clear only outage_swept; leave full_due and lat_round_at intact so pl_lat_pick finishes the round. */
                pl_refill_commit_locked(i, prev, c, 1, 1);
                free(tried);
                return 1;
            }
            pthread_mutex_unlock(&g_pl.mu);
            if (!g_pl.why[0]) snprintf(g_pl.why, sizeof g_pl.why, "%s", why);
            pl_publish();
        }
    }

    pthread_mutex_lock(&g_pl.mu);
    struct pl_slot *sl = &g_pl.slot[i];
    if (sl->gen != gen || g_pl.sel != sel || sl->woke != woke) {
        pthread_mutex_unlock(&g_pl.mu);
        free(tried);
        return 0;
    }
    uint64_t end_now = pl_now_ms();
    int none_up = pl_none_up();
    g_pl.outage_swept = 1;
    g_pl.lat_round_at = 0;
    g_pl.full_due = end_now + (uint64_t)g_pl.cf.interval_s * 1000ull;
    uint64_t sdue = end_now + (uint64_t)g_pl.cf.selected_check_interval_s * 1000ull;
    sl->due = sdue < g_pl.full_due ? sdue : g_pl.full_due;
    int pause_s = (int)((g_pl.full_due - end_now + 999ull) / 1000ull);
    if (!none_up && g_pl.cf.bw.enabled) {
        g_pl.bw_tick = 1;
        pthread_cond_signal(&g_pl.bw_cv);
    }
    pthread_mutex_unlock(&g_pl.mu);
    pl_publish();
    if (none_up) ctl_emit_no_node(pause_s);
    free(tried);
    return 0;
}

/* Give slot i a live node: its own previous one (if own), then a bounded number of free
 * candidates in the round's order. 1 — found. Probes run without the lock; the state is logged
 * after every failure, so "no node answers" is said at once, not after the whole round. */
static int pl_refill(int i, int own, int had_live) {
    if (g_pl.cf.select == POOL_SELECT_LATENCY && g_pl.cf.selected_check_interval_s > 0)
        return pl_refill_split(i, own, had_live);
    char why[256];
    pthread_mutex_lock(&g_pl.mu);
    int prev = g_pl.slot[i].node;
    unsigned gen = g_pl.slot[i].gen, woke = g_pl.slot[i].woke;
    const struct pl_sel *sel = g_pl.sel;
    uint64_t now = pl_now_ms();
    int down = pl_none_up(), leader = pl_leader() == i;
    int lat_mode = g_pl.cf.select == POOL_SELECT_LATENCY;
    pthread_mutex_unlock(&g_pl.mu);
    if (own && prev >= 0) {
        int ttfb = -1;
        int rc = pl_probe_timed(prev, why, sizeof why, &ttfb);
        pthread_mutex_lock(&g_pl.mu);
        if (lat_mode) {
            if (g_pl.sel != sel) { pthread_mutex_unlock(&g_pl.mu); return 0; }
            uint64_t pnow = rc == 0 ? pl_now_ms() : now;
            pl_note_lat(prev, rc == 0, ttfb, pnow);
            pl_qual_record_cand_locked(prev, rc == 0, ttfb, pnow);
        } else {
            pl_note(prev, rc == 0, now);
        }
        if (rc == 0) {
            if (g_pl.slot[i].gen != gen) { pthread_mutex_unlock(&g_pl.mu); return 0; }
            pl_slot_alive(&g_pl.slot[i]);
            pthread_mutex_unlock(&g_pl.mu);
            pl_node_back(prev);
            pl_publish();
            pl_probe6(i, prev, gen);
            return 1;
        }
        pthread_mutex_unlock(&g_pl.mu);
        snprintf(g_pl.why, sizeof g_pl.why, "%s", why);
        pl_publish();
    }
    int out[POOL_WALK_DOWN];
    size_t m = 0, probed = 0;
    if (!down || leader) {
        pthread_mutex_lock(&g_pl.mu);
        m = pl_order(sel->c, sel->n, i, prev, down, now, out, down ? POOL_WALK_DOWN : POOL_WALK);
        pthread_mutex_unlock(&g_pl.mu);
    }
    char ok[POOL_WALK_DOWN];
    int err[POOL_WALK_DOWN] = { 0 };
    memset(ok, 1, sizeof ok);
    if (m && g_pl.cf.proto->reach) {
        const void *nd[POOL_WALK_DOWN];
        for (size_t k = 0; k < m; k++) nd[k] = pl_node(out[k]);
        if (pool_reach_some(g_pl.cf.proto, nd, m, pl_reach_ms(), ok, err) < 0) memset(ok, 1, sizeof ok);
    }
    for (size_t k = 0; k < m; k++) {
        int c = out[k];
        pthread_mutex_lock(&g_pl.mu);
        int moved = g_pl.slot[i].gen != gen || (lat_mode && g_pl.sel != sel);
        int busy = c == prev || pl_taken(c, i);
        pthread_mutex_unlock(&g_pl.mu);
        if (moved) return 0;
        if (busy) continue;
        if (!ok[k]) {
            probed++;
            pthread_mutex_lock(&g_pl.mu);
            if (!lat_mode || g_pl.sel == sel) {
                pl_note(c, 0, now);
                if (lat_mode) pl_qual_record_cand_locked(c, 0, 0, now);
            }
            pthread_mutex_unlock(&g_pl.mu);
            const char *t = tr_dial_strerror(err[k]);
            pl_unreached(c, err[k]);
            if (!g_pl.why[0]) {
                snprintf(g_pl.why, sizeof g_pl.why, "%s", t ? t : "no TCP answer");
                pl_publish();
            }
            continue;
        }
        int ttfb = -1;
        int rc = pl_probe_timed(c, why, sizeof why, &ttfb);
        probed++;
        pthread_mutex_lock(&g_pl.mu);
        if (lat_mode) {
            if (g_pl.sel != sel) { pthread_mutex_unlock(&g_pl.mu); return 0; }
            uint64_t pnow = rc == 0 ? pl_now_ms() : now;
            pl_note_lat(c, rc == 0, ttfb, pnow);
            pl_qual_record_cand_locked(c, rc == 0, ttfb, pnow);
        } else {
            pl_note(c, rc == 0, now);
        }
        if (rc != 0) {
            pthread_mutex_unlock(&g_pl.mu);
            if (!g_pl.why[0]) snprintf(g_pl.why, sizeof g_pl.why, "%s", why);
            pl_publish();
            continue;
        }
        if (g_pl.slot[i].gen != gen) { pthread_mutex_unlock(&g_pl.mu); return 0; }
        if (pl_taken(c, i) || !pl_in(g_pl.sel, c)) { pthread_mutex_unlock(&g_pl.mu); continue; }
        pl_refill_commit_locked(i, prev, c, 1, 0);
        return 1;
    }
    pthread_mutex_lock(&g_pl.mu);
    struct pl_slot *sl = &g_pl.slot[i];
    if (sl->gen != gen || g_pl.sel != sel || sl->woke != woke) { pthread_mutex_unlock(&g_pl.mu); return 0; }
    int none_up = pl_none_up(), rotated;
    size_t free_n = pl_free_n(i, prev, sl->rot, &rotated);
    int pause_s = !none_up && probed ? PL_EXTRA_S : (int)sl->retry;
    sl->due = pl_now_ms() + (uint64_t)pause_s * 1000ull;
    if (!none_up || rotated) {
        sl->retry = sl->retry * 2 > PL_RETRY_MAX_S ? PL_RETRY_MAX_S : sl->retry * 2;
        if (none_up) sl->rot = now + 1;
    }
    pthread_mutex_unlock(&g_pl.mu);
    fprintf(stderr, PL_LOG_D "slot %d: %zu of %zu free candidates probed, none answers; next round in %d s\n",
            i + 1, probed, free_n, pause_s);
    pl_publish();
    if (none_up) ctl_emit_no_node(pause_s);
    return 0;
}

static int pl_has_free(int i) {
    for (size_t k = 0; k < g_pl.sel->n; k++) {
        int c = g_pl.sel->c[k];
        if (c != g_pl.slot[i].node && !pl_taken(c, i)) return 1;
    }
    return 0;
}

/* Verify up to PL_SEL_FALLBACK_MAX stable reserves twice (1 s apart) before escaping an unstable slot. */
static int pl_escape_unstable_split(int i, int orig_node, unsigned orig_gen) {
    char why[256];
    pthread_mutex_lock(&g_pl.mu);
    const struct pl_sel *sel = g_pl.sel;
    struct pl_slot *sl = &g_pl.slot[i];
    if (!sel || sl->gen != orig_gen || sl->node != orig_node || !sl->up ||
        !pl_cand_unstable_locked(orig_node)) {
        pthread_mutex_unlock(&g_pl.mu);
        return 0;
    }
    size_t sel_n = sel->n;
    pthread_mutex_unlock(&g_pl.mu);

    uint8_t *tried = calloc(sel_n ? sel_n : 1, 1);
    if (!tried) return 0;

    int probes = 0;
    while (probes < PL_SEL_FALLBACK_MAX) {
        pthread_mutex_lock(&g_pl.mu);
        sl = &g_pl.slot[i];
        if (g_pl.sel != sel || sl->gen != orig_gen || sl->node != orig_node || !sl->up ||
            !pl_cand_unstable_locked(orig_node)) {
            pthread_mutex_unlock(&g_pl.mu);
            free(tried);
            return 0;
        }
        int cand = -1;
        size_t got = pl_order_ex(sel->c, sel->n, i, orig_node, 0, pl_now_ms(), &cand, 1, NULL, 0, 1);
        int pos = got ? pl_find_pos(sel, cand) : -1;
        if (!got || pos < 0 || pl_cand_unstable_locked(cand) || tried[pos] != 0) {
            pthread_mutex_unlock(&g_pl.mu);
            break;
        }
        tried[pos] = 1;
        probes++;
        pthread_mutex_unlock(&g_pl.mu);

        int ttfb = -1;
        int rc = pl_probe_timed(cand, why, sizeof why, &ttfb);
        pthread_mutex_lock(&g_pl.mu);
        if (g_pl.sel != sel) {
            pthread_mutex_unlock(&g_pl.mu);
            free(tried);
            return 0;
        }
        uint64_t pnow = pl_now_ms();
        if (rc == 0 || !pl_taken(cand, -1)) pl_note_lat(cand, rc == 0, ttfb, pnow);
        pl_qual_record_cand_locked(cand, rc == 0, ttfb, pnow);
        if (rc != 0 || pl_cand_unstable_locked(cand)) {
            pthread_mutex_unlock(&g_pl.mu);
            continue;
        }
        sl = &g_pl.slot[i];
        if (sl->gen != orig_gen || sl->node != orig_node || !sl->up ||
            !pl_cand_unstable_locked(orig_node)) {
            pthread_mutex_unlock(&g_pl.mu);
            free(tried);
            return 0;
        }
        if (pl_taken(cand, -1)) {
            pthread_mutex_unlock(&g_pl.mu);
            continue;
        }
        if (g_pl_clock_ms) {
            g_pl_clock_ms += g_pl_sel_confirm_ms;
        } else if (g_pl_sel_confirm_ms > 0) {
            uint64_t dl = pl_now_ms() + g_pl_sel_confirm_ms;
            while (g_pl.sel == sel && sl->gen == orig_gen && sl->node == orig_node &&
                   sl->up && pl_cand_unstable_locked(orig_node) && !pl_taken(cand, -1)) {
                uint64_t cur = pl_now_ms();
                if (cur >= dl) break;
                struct timespec ts = { .tv_sec = (time_t)(dl / 1000), .tv_nsec = (long)(dl % 1000) * 1000000L };
                pthread_cond_timedwait(&g_pl.cv, &g_pl.mu, &ts);
            }
        }
        if (g_pl.sel != sel || sl->gen != orig_gen || sl->node != orig_node || !sl->up ||
            !pl_cand_unstable_locked(orig_node)) {
            pthread_mutex_unlock(&g_pl.mu);
            free(tried);
            return 0;
        }
        if (pl_taken(cand, -1)) {
            pthread_mutex_unlock(&g_pl.mu);
            continue;
        }
        pthread_mutex_unlock(&g_pl.mu);

        ttfb = -1;
        rc = pl_probe_timed(cand, why, sizeof why, &ttfb);
        pthread_mutex_lock(&g_pl.mu);
        if (g_pl.sel != sel) {
            pthread_mutex_unlock(&g_pl.mu);
            free(tried);
            return 0;
        }
        pnow = pl_now_ms();
        if (rc == 0 || !pl_taken(cand, -1)) pl_note_lat(cand, rc == 0, ttfb, pnow);
        pl_qual_record_cand_locked(cand, rc == 0, ttfb, pnow);
        if (rc == 0 && !pl_cand_unstable_locked(cand)) tried[pos] = 2;
        pthread_mutex_unlock(&g_pl.mu);
    }

    struct pl_move mv;
    int switched = 0;
    pthread_mutex_lock(&g_pl.mu);
    sl = &g_pl.slot[i];
    if (g_pl.sel == sel && sl->gen == orig_gen && sl->node == orig_node && sl->up &&
        pl_cand_unstable_locked(orig_node)) {
        int top = -1;
        size_t got = pl_order_ex(sel->c, sel->n, i, orig_node, 0, pl_now_ms(), &top, 1, NULL, 0, 1);
        int tpos = got ? pl_find_pos(sel, top) : -1;
        if (got && tpos >= 0 && !pl_cand_unstable_locked(top) && tried[tpos] == 2) {
            enum pl_move_kind mk = pl_move_is_degraded_locked(orig_node, top, pl_now_ms())
                                 ? PL_MOVE_DEGRADED : PL_MOVE_BETTER;
            pl_rebal_swap_locked(i, top, mk, &mv);
            switched = 1;
        }
    }
    pthread_mutex_unlock(&g_pl.mu);
    free(tried);
    if (switched) pl_finish_moves(&mv, 1);
    return switched;
}

/* One check of slot i: a live slot gets its regular check, a dead or empty one a search round. */
static void pl_check(int i) {
    pthread_mutex_lock(&g_pl.mu);
    struct pl_slot *sl = &g_pl.slot[i];
    int node = sl->node, up = sl->up, lost = sl->lost, kicked = sl->kick;
    unsigned gen = sl->gen;
    sl->kick = sl->lost = 0;
    sl->probe_now = 0;
    pthread_mutex_unlock(&g_pl.mu);
    if (node < 0 || !up) { pl_refill(i, 1, 0); return; }

    char why[256];
    int ttfb = -1;
    int rc = pl_probe_timed(node, why, sizeof why, &ttfb);
    pthread_mutex_lock(&g_pl.mu);
    if (sl->gen != gen) { pthread_mutex_unlock(&g_pl.mu); return; }
    sl->checked_at = pl_now_ms();
    int lat_mode = g_pl.cf.select == POOL_SELECT_LATENCY;
    int split_cad = lat_mode && g_pl.cf.selected_check_interval_s > 0;
    int unproven = rc == 0 && kicked && !lost && ++sl->unproven >= PL_UNPROVEN && pl_has_free(i);
    if (rc == 0 && !unproven) {
        if (lat_mode) {
            pl_note_lat(node, 1, ttfb, sl->checked_at);
            pl_qual_record_cand_locked(node, 1, ttfb, sl->checked_at);
        } else {
            pl_note(node, 1, sl->checked_at);
        }
        struct pl_cand *r = pl_peek(node);
        if (r && r->strikes && sl->checked_at >= sl->took_at && sl->checked_at - sl->took_at >= PL_HOLD_MS)
            r->strikes = 0;
        sl->fails = sl->streak = 0;
        sl->due = sl->checked_at + (uint64_t)pl_slot_iv_s() * 1000ull;
        int do6 = 0;
        if (split_cad) {
            int v6_due = !sl->v6_at ||
                         (sl->checked_at >= sl->v6_at &&
                          sl->checked_at - sl->v6_at >= (uint64_t)g_pl.cf.interval_s * 1000ull);
            if (v6_due) {
                sl->v6_at = pl_ts(sl->checked_at);
                do6 = sl->v6 || sl->skip6 <= 0;
                if (!do6) sl->skip6--;
            }
        } else {
            do6 = sl->v6 || sl->skip6 <= 0;
            if (!do6) sl->skip6--;
        }
        int do_escape = split_cad && r && r->qual.unstable && pl_has_stable_free_locked();
        pthread_mutex_unlock(&g_pl.mu);
        if (do_escape && pl_escape_unstable_split(i, node, gen)) return;
        if (do6) pl_probe6(i, node, gen);
        return;
    }
    if (lat_mode) pl_qual_record_cand_locked(node, 0, 0, sl->checked_at);
    const struct pl_cand *cr = pl_peek(node);
    int had_live = cr && !cr->fails && cr->latency_ms > 0;
    int has_live_free = pl_has_live_free_locked();
    /* Two failures in a row, against a single loss on a radio link; one is enough when a stall
     * brought the check. */
    int streak = PL_STREAK * sl->unproven;
    if (unproven)
        snprintf(why, sizeof why, "the check passes but connections do not open (%d failed connects in a row)",
                 streak);
    if (!unproven && ++sl->fails < 2 && !lost) {
        if (!split_cad || had_live || has_live_free) {
            uint64_t cs = split_cad ? PL_SEL_CONFIRM_S : PL_CONFIRM_S;
            sl->due = sl->checked_at + cs * 1000ull;
            pthread_mutex_unlock(&g_pl.mu);
            return;
        }
    }
    /* Dead: its connections are reset now (generation), without waiting for a replacement. */
    pl_retire_gen(sl, PL_MOVE_DEAD);
    sl->up = 0;
    sl->v6 = 0;
    sl->v6_at = 0;
    sl->fails = 0;
    __atomic_add_fetch(&sl->gen, 1, __ATOMIC_RELEASE);
    if (!unproven) sl->retry = PL_RETRY_S;
    pl_mark_down(node);
    pl_note(node, 0, sl->checked_at);
    struct pl_cand *r = sl->by_move ? pl_rec(node) : NULL;
    if (r && sl->checked_at >= sl->took_at && sl->checked_at - sl->took_at < PL_HOLD_MS) {
        if (r->strikes < UINT32_MAX) r->strikes++;
        r->bar_until = sl->checked_at + pl_backoff_ms(r->strikes);
    }
    sl->rot = sl->checked_at;
    if (pl_none_up()) {
        g_pl.outage_swept = 0;
        for (int k = 0; k < g_pl.n; k++) {
            struct pl_slot *o = &g_pl.slot[k];
            if (k == i || (o->node >= 0 && o->up)) continue;
            o->retry = PL_RETRY_S;
            o->due = o->rot = sl->checked_at;
            o->woke++;
        }
    }
    pthread_mutex_unlock(&g_pl.mu);
    if (unproven) {
        struct ck uk;
        ck_fill_int(&uk, CK_UNPROVEN, streak);
        pl_checked(node, 0, -1, -1, why, &uk);
    }
    snprintf(g_pl.why, sizeof g_pl.why, "%s", why);
    fprintf(stderr, PL_LOG_D "node %s does not answer: %s — looking for a replacement\n",
            g_pl.cf.proto->name(pl_node(node)), why);
    ctl_emit_node_down(g_pl.cf.proto->name(pl_node(node)), node, why);
    stack_nodes_changed();
    /* Its own node has just failed twice: only the free candidates now; it waits for the next
     * round. */
    pl_refill(i, 0, had_live);
}

static int pl_fb_pick(uint64_t now, uint64_t *when) {
    *when = UINT64_MAX;
    size_t worst = 0;
    for (int i = 0; i < g_pl.n; i++) {
        const struct pl_slot *sl = &g_pl.slot[i];
        if (sl->node < 0 || !sl->up || sl->fails || sl->streak || sl->lost) return -1;
        for (size_t k = 0; k < g_pl.sel->n; k++)
            if (g_pl.sel->c[k] == sl->node && k > worst) worst = k;
    }
    if (g_pl.fb_cand >= 0) {
        if (now >= g_pl.fb_at) return g_pl.fb_cand;
        *when = g_pl.fb_at;
        return -1;
    }
    for (size_t k = 0; k < g_pl.sel->n; k++) {
        int c = g_pl.sel->c[k];
        if (pl_taken(c, -1)) continue;
        const struct pl_cand *r = pl_peek(c);
        uint64_t at = r && r->fails ? r->next : 0;
        if (!pl_down_has(c)) {
            if (!g_pl.cf.failback || k >= worst) continue;
            if (r && r->bar_until > at) at = r->bar_until;
        }
        if (now >= at) return c;
        if (at < *when) *when = at;
    }
    return -1;
}

static size_t pl_rank(int node) {
    for (size_t k = 0; k < g_pl.sel->n; k++)
        if (g_pl.sel->c[k] == node) return k;
    return SIZE_MAX;
}

static void pl_fb_hold(int c, uint64_t now) {
    int w = -1;
    for (int i = 0; i < g_pl.n; i++) {
        const struct pl_slot *sl = &g_pl.slot[i];
        if (sl->node < 0 || !sl->up) return;
        if (w < 0 || pl_rank(sl->node) > pl_rank(g_pl.slot[w].node)) w = i;
    }
    const struct pl_cand *r = pl_peek(c);
    if (w < 0 || pl_taken(c, -1) || pl_rank(c) >= pl_rank(g_pl.slot[w].node) || (r && r->bar_until > now)) return;
    g_pl.fb_cand = c;
    g_pl.fb_sel = g_pl.sel;
    g_pl.fb_slot = w;
    g_pl.fb_gen = g_pl.slot[w].gen;
    g_pl.fb_at = now + PL_CONFIRM_S * 1000ull;
}

static void pl_fb_move(int c) {
    char why[256];
    int rc = pl_probe(c, why, sizeof why), has6 = g_pl.cf.proto->probe6 != NULL, v6 = 0;
    if (rc == 0 && has6) v6 = g_pl.cf.proto->probe6(pl_node(c), PL_TIMEOUT6_S, why, sizeof why) == 0;
    uint64_t now = pl_now_ms();
    pthread_mutex_lock(&g_pl.mu);
    g_pl.fb_cand = -1;
    if (rc != 0) {
        pl_note(c, 0, now);
        pthread_mutex_unlock(&g_pl.mu);
        return;
    }
    struct pl_slot *sl = &g_pl.slot[g_pl.fb_slot];
    if (g_pl.sel != g_pl.fb_sel || sl->node < 0 || !sl->up || sl->gen != g_pl.fb_gen || pl_taken(c, -1)) {
        pthread_mutex_unlock(&g_pl.mu);
        return;
    }
    int old = sl->node;
    pl_hand(sl, c, PL_MOVE_BETTER);
    sl->unproven = 0;
    pl_slot_alive(sl);
    sl->v6 = v6;
    sl->skip6 = has6 ? PL_GAP6 - 1 : 0;
    sl->by_move = 1;
    pthread_mutex_unlock(&g_pl.mu);
    fprintf(stderr, PL_LOG_I "node %s answers again — new connections go through it instead of %s\n",
            g_pl.cf.proto->name(pl_node(c)), g_pl.cf.proto->name(pl_node(old)));
    stack_nodes_changed();
    pl_publish();
}

static void pl_fb_probe(int c) {
    char why[256];
    pthread_mutex_lock(&g_pl.mu);
    int second = g_pl.fb_cand == c;
    pthread_mutex_unlock(&g_pl.mu);
    if (second) {
        pl_fb_move(c);
        return;
    }
    uint64_t now = pl_now_ms();
    if (g_pl.cf.proto->reach) {
        const void *nd[1] = { pl_node(c) };
        char ok[1] = { 1 };
        int err[1] = { 0 };
        if (pool_reach_some(g_pl.cf.proto, nd, 1, pl_reach_ms(), ok, err) >= 0 && !ok[0]) {
            pl_unreached(c, err[0]);
            pthread_mutex_lock(&g_pl.mu);
            pl_note(c, 0, now);
            pthread_mutex_unlock(&g_pl.mu);
            return;
        }
    }
    int rc = pl_probe(c, why, sizeof why);
    pthread_mutex_lock(&g_pl.mu);
    pl_note(c, rc == 0, now);
    if (rc == 0 && g_pl.cf.failback) pl_fb_hold(c, pl_now_ms());
    pthread_mutex_unlock(&g_pl.mu);
    if (rc == 0) pl_node_back(c);
}

static int pl_lat_pick(uint64_t now, uint64_t *when, int *round_done) {
    *when = UINT64_MAX;
    *round_done = 0;
    if (pl_none_up()) return -1;
    for (int i = 0; i < g_pl.n; i++) {
        const struct pl_slot *sl = &g_pl.slot[i];
        if (sl->up && (sl->fails || sl->streak || sl->lost)) return -1;
    }
    if (!g_pl.lat_round_at) {
        if (now < g_pl.full_due) {
            *when = g_pl.full_due;
            return -1;
        }
        g_pl.lat_round_at = pl_ts(now);
    }
    for (size_t k = 0; k < g_pl.sel->n; k++) {
        int c = g_pl.sel->c[k];
        if (pl_taken(c, -1)) continue;
        const struct pl_cand *r = pl_peek(c);
        if (r && r->fails && now < r->next) continue;
        uint64_t seen = r ? (r->lat_at > r->last ? r->lat_at : r->last) : 0;
        if (seen < g_pl.lat_round_at) return c;
    }
    *round_done = 1;
    return -1;
}

static void pl_lat_probe(int c) {
    char why[256];
    pthread_mutex_lock(&g_pl.mu);
    const struct pl_sel *sel = g_pl.sel;
    pthread_mutex_unlock(&g_pl.mu);
    uint64_t now = pl_now_ms();
    if (g_pl.cf.proto->reach) {
        const void *nd[1] = { pl_node(c) };
        char ok[1] = { 1 };
        int err[1] = { 0 };
        if (pool_reach_some(g_pl.cf.proto, nd, 1, pl_reach_ms(), ok, err) >= 0 && !ok[0]) {
            pl_unreached(c, err[0]);
            pthread_mutex_lock(&g_pl.mu);
            if (g_pl.sel == sel) {
                uint64_t ts = pl_ts(now);
                pl_note_lat(c, 0, -1, ts);
                pl_qual_record_cand_locked(c, 0, 0, ts);
            }
            pthread_mutex_unlock(&g_pl.mu);
            return;
        }
    }
    int ttfb = -1;
    int rc = pl_probe_timed(c, why, sizeof why, &ttfb);
    int notify_back = 0;
    pthread_mutex_lock(&g_pl.mu);
    if (g_pl.sel == sel) {
        uint64_t ts = pl_ts(pl_now_ms());
        pl_note_lat(c, rc == 0, ttfb, ts);
        pl_qual_record_cand_locked(c, rc == 0, ttfb, ts);
        notify_back = (rc == 0);
    }
    pthread_mutex_unlock(&g_pl.mu);
    if (notify_back) pl_node_back(c);
}

static void pl_lat_round_done(void) {
    struct pl_move mv[64];
    size_t nm = 0;
    pthread_mutex_lock(&g_pl.mu);
    if (!g_pl.lat_round_at) {
        pthread_mutex_unlock(&g_pl.mu);
        return;
    }
    uint64_t now = pl_now_ms();
    uint64_t iv = (uint64_t)g_pl.cf.interval_s * 1000ull;
    uint64_t next = g_pl.lat_round_at + iv;
    g_pl.full_due = next > now ? next : now + iv;
    g_pl.lat_round_at = 0;
    nm = pl_rebalance_locked(now, mv, 64, 0);
    if (pl_has_live_free_locked()) {
        for (int i = 0; i < g_pl.n; i++) {
            struct pl_slot *sl = &g_pl.slot[i];
            if ((sl->node < 0 || !sl->up) && sl->due > now) sl->due = now;
        }
    }
    if (g_pl.cf.bw.enabled) {
        g_pl.bw_tick = 1;
        pthread_cond_signal(&g_pl.bw_cv);
    }
    pthread_mutex_unlock(&g_pl.mu);
    pl_finish_moves(mv, nm);
}

/* ---- adaptive bandwidth selection ------------------------------------------------------- */

struct pl_bw_ev {
    int index;
    const char *name;
    double mbps;
    uint64_t bytes;
    int admitted;
    char why[128];
};

static const char *pl_bw_mode_name(int mode) {
    switch (mode) {
    case PL_BW_FULL: return "full";
    case PL_BW_SELECTED: return "selected";
    case PL_BW_RECOVERY: return "recovery";
    default: return "";
    }
}

static void pl_bw_emit_state(int running, int mode) {
    ctl_emit_bw(running, running ? pl_bw_mode_name(mode) : "");
}

static void pl_bw_emit_node(const struct pl_bw_ev *ev) {
    ctl_emit_bw_node(ev->index, ev->name, ev->mbps, ev->bytes, ev->admitted, ev->why);
}

static void pl_bw_snap_locked(int c, struct pl_bw_ev *ev) {
    const struct pl_cand *r = pl_peek(c);
    ev->index = c;
    ev->name = g_pl.cf.proto->name(pl_node(c));
    ev->mbps = r ? r->bw_mbps : 0.0;
    ev->bytes = r ? r->bw_bytes : 0;
    ev->admitted = r ? r->bw_admitted : 0;
    snprintf(ev->why, sizeof ev->why, "%s", r ? r->bw_why : "");
}

static int pl_bw_passes_floor(const struct pool_bw_sample *s) {
    return !s->why[0] && s->mbps > 0.0 &&
           (g_pl.cf.bw.min_mbps <= 0 || s->mbps >= (double)g_pl.cf.bw.min_mbps);
}

static void pl_bw_record_locked(int c, const struct pool_bw_sample *s, uint64_t now) {
    struct pl_cand *r = pl_rec(c);
    if (!r) return;
    if (s->rate_limited) {
        r->bw_429 = 1;
        snprintf(r->bw_why, sizeof r->bw_why, "%s", s->why);
        if (!r->bw_at) {
            r->bw_at = pl_ts(now);
            r->bw_mbps = 0.0;
            r->bw_bytes = 0;
        }
        return;
    }
    r->bw_429 = 0;
    r->bw_at = pl_ts(now);
    r->bw_mbps = s->mbps;
    r->bw_bytes = s->bytes;
    snprintf(r->bw_why, sizeof r->bw_why, "%s", s->why);
    if (pl_bw_passes_floor(s)) {
        r->bw_good++;
        r->bw_bad = 0;
        if (r->bw_good >= g_pl.cf.bw.confirmations) r->bw_admitted = 1;
    } else {
        r->bw_bad++;
        r->bw_good = 0;
        if (r->bw_bad >= g_pl.cf.bw.confirmations) r->bw_admitted = 0;
    }
}

static void pl_bw_record_degraded_locked(int c, const struct pool_bw_sample *s, int attempts, uint64_t now) {
    struct pl_cand *r = pl_rec(c);
    if (!r) return;
    r->bw_429 = 0;
    r->bw_at = pl_ts(now);
    r->bw_mbps = s->mbps;
    r->bw_bytes = s->bytes;
    snprintf(r->bw_why, sizeof r->bw_why, "%s", s->why);
    r->bw_good = 0;
    if (pl_bw_passes_floor(s)) {
        r->bw_bad = 0;
    } else {
        r->bw_bad = attempts;
        r->bw_admitted = 0;
    }
}

static int bw_stop_cb(void *ud) {
    uint32_t gen = *(const uint32_t *)ud;
    return __atomic_load_n(&g_pl.bw_gen, __ATOMIC_ACQUIRE) != gen;
}

static int pl_bw_sleep_ms(uint64_t ms, uint32_t gen) {
    if (!ms) return bw_stop_cb(&gen);
    uint64_t end = pl_now_ms() + ms;
    for (;;) {
        if (bw_stop_cb(&gen)) return 1;
        uint64_t now = pl_now_ms();
        if (now >= end) return 0;
        uint64_t rem = end - now;
        uint64_t step = rem > 50 ? 50 : rem;
        usleep((useconds_t)step * 1000u);
    }
}

static void pl_bw_apply_rebalance(void) {
    struct pl_move mv[64];
    size_t nm = 0;
    pthread_mutex_lock(&g_pl.mu);
    nm = pl_rebalance_locked(pl_now_ms(), mv, 64, 1);
    for (size_t k = 0; k < nm; k++) {
        struct pl_slot *sl = &g_pl.slot[mv[k].slot];
        sl->skip6 = 0;
        sl->want6 = 1;
    }
    if (nm) {
        g_pl.pub = 1;
        pthread_cond_signal(&g_pl.cv);
    }
    pthread_mutex_unlock(&g_pl.mu);
    if (!nm) return;
    for (size_t k = 0; k < nm; k++)
        fprintf(stderr, PL_LOG_I "switching slot %d from %s to %s\n",
                mv[k].slot + 1, g_pl.cf.proto->name(pl_node(mv[k].old_node)),
                g_pl.cf.proto->name(pl_node(mv[k].new_node)));
    stack_nodes_changed();
}

static int pl_bw_is_selected_degraded(const struct pool_bw_sample *s, double prev_peak, double best_other) {
    if (s->why[0]) return 1;
    if (g_pl.cf.bw.min_mbps > 0 && s->mbps < (double)g_pl.cf.bw.min_mbps) return 1;
    if (g_pl.cf.bw.strategy != POOL_BW_THROUGHPUT) return 0;
    double tol = 1.0 + (double)g_pl.cf.bw.speed_tolerance / 100.0;
    if (best_other > 0.0 && s->mbps < best_other / tol) return 1;
    return prev_peak > 0.0 && s->mbps < prev_peak / 2.0;
}

static int pl_bw_beats_degraded_locked(int cand_c, int deg_c, uint64_t now) {
    const struct pl_cand *cr = pl_peek(cand_c);
    const struct pl_cand *dr = pl_peek(deg_c);
    if (!cr || !cr->bw_admitted || !cr->bw_at || now < cr->bw_at) return 0;
    uint64_t max_age = (uint64_t)g_pl.cf.bw.interval_s * 2000ull;
    if (now - cr->bw_at > max_age) return 0;
    if (cr->bw_why[0] || cr->bw_mbps <= 0.0) return 0;
    if (g_pl.cf.bw.min_mbps > 0 && cr->bw_mbps < (double)g_pl.cf.bw.min_mbps) return 0;
    if (g_pl.cf.bw.strategy != POOL_BW_THROUGHPUT) return 1;
    if (!dr || dr->bw_why[0]) return 1;
    return cr->bw_mbps > dr->bw_mbps * (1.0 + (double)g_pl.cf.bw.speed_tolerance / 100.0);
}

static void pl_bw_selected_cmp_locked(int node, uint64_t now, double *best_other, double *prev_peak) {
    const struct pl_cand *nr = pl_peek(node);
    *prev_peak = nr ? nr->bw_peak : 0.0;
    *best_other = 0.0;
    int prefer_stable = pl_has_stable_reachable_locked(g_pl.sel->c, g_pl.sel->n);
    uint64_t max_age = (uint64_t)g_pl.cf.bw.interval_s * 2000ull;
    for (size_t k = 0; k < g_pl.sel->n; k++) {
        int c = g_pl.sel->c[k];
        if (c == node || pl_taken(c, -1) || !pl_cand_reachable_locked(c)) continue;
        if (prefer_stable && pl_cand_unstable_locked(c)) continue;
        const struct pl_cand *r = pl_peek(c);
        if (!r || r->bw_why[0] || r->bw_mbps <= 0.0 || !r->bw_at || now < r->bw_at ||
            now - r->bw_at > max_age)
            continue;
        if (r->bw_mbps > *best_other) *best_other = r->bw_mbps;
    }
}

static int pl_bw_any_reachable_locked(void) {
    for (size_t k = 0; k < g_pl.sel->n; k++)
        if (pl_cand_reachable_locked(g_pl.sel->c[k])) return 1;
    return 0;
}

static void pl_bw_nudge_active_locked(int c, uint64_t now) {
    for (int i = 0; i < g_pl.n; i++) {
        struct pl_slot *sl = &g_pl.slot[i];
        if (sl->node == c && sl->up && sl->fails == 0) {
            sl->probe_now = 1;
            sl->due = now;
            pthread_cond_signal(&g_pl.cv);
        }
    }
}

static void pl_bw_refresh_reach(const int *members, size_t n, int force, uint32_t gen, uint8_t *skip_bw) {
    size_t *todo = malloc((n ? n : 1) * sizeof *todo);
    if (!todo) return;
    size_t tn = 0;
    uint64_t now = pl_now_ms();
    uint64_t iv = (uint64_t)g_pl.cf.interval_s * 1000ull;
    pthread_mutex_lock(&g_pl.mu);
    for (size_t i = 0; i < n; i++) {
        int c = members[i];
        if (force) {
            todo[tn++] = i;
            continue;
        }
        const struct pl_cand *r = pl_peek(c);
        int active = pl_cand_active_up_locked(c);
        if (active) {
            if (r && !r->fails && r->latency_ms > 0) {
                if (g_pl.cf.selected_check_interval_s > 0) continue;
                if (r->lat_at && now >= r->lat_at && now - r->lat_at <= iv) continue;
            }
            todo[tn++] = i;
            continue;
        }
        if (!r || (!r->fails && (!r->lat_at || now < r->lat_at || now - r->lat_at > iv * 2ull)) ||
            (r->fails && now >= r->next))
            todo[tn++] = i;
    }
    pthread_mutex_unlock(&g_pl.mu);

    for (size_t at = 0; at < tn && !bw_stop_cb(&gen); at += POOL_WALK_DOWN) {
        size_t m = tn - at < POOL_WALK_DOWN ? tn - at : POOL_WALK_DOWN;
        char ok[POOL_WALK_DOWN];
        int err[POOL_WALK_DOWN] = { 0 };
        memset(ok, 1, sizeof ok);
        if (g_pl.cf.proto->reach) {
            const void *nd[POOL_WALK_DOWN];
            for (size_t j = 0; j < m; j++) nd[j] = pl_node(members[todo[at + j]]);
            if (pool_reach_some(g_pl.cf.proto, nd, m, pl_reach_ms(), ok, err) < 0)
                memset(ok, 1, sizeof ok);
        }
        for (size_t j = 0; j < m && !bw_stop_cb(&gen); j++) {
            size_t idx = todo[at + j];
            int c = members[idx];
            if (!ok[j]) {
                pl_unreached(c, err[j]);
                pthread_mutex_lock(&g_pl.mu);
                if (!bw_stop_cb(&gen)) {
                    if (pl_cand_active_up_locked(c)) {
                        pl_bw_nudge_active_locked(c, pl_now_ms());
                        if (skip_bw) skip_bw[idx] = 1;
                    } else {
                        uint64_t ts = pl_ts(pl_now_ms());
                        pl_note_lat(c, 0, -1, ts);
                        pl_qual_record_cand_locked(c, 0, 0, ts);
                    }
                }
                pthread_mutex_unlock(&g_pl.mu);
                continue;
            }
            char why[256];
            int ttfb = -1;
            int rc = pl_probe_timed(c, why, sizeof why, &ttfb);
            if (bw_stop_cb(&gen)) break;
            int notify_back = 0;
            pthread_mutex_lock(&g_pl.mu);
            if (!bw_stop_cb(&gen)) {
                if (rc == 0) {
                    uint64_t ts = pl_ts(pl_now_ms());
                    pl_note_lat(c, 1, ttfb, ts);
                    pl_qual_record_cand_locked(c, 1, ttfb, ts);
                    notify_back = !pl_cand_active_up_locked(c);
                } else if (pl_cand_active_up_locked(c)) {
                    pl_bw_nudge_active_locked(c, pl_now_ms());
                    if (skip_bw) skip_bw[idx] = 1;
                } else {
                    uint64_t ts = pl_ts(pl_now_ms());
                    pl_note_lat(c, 0, -1, ts);
                    pl_qual_record_cand_locked(c, 0, 0, ts);
                }
            }
            pthread_mutex_unlock(&g_pl.mu);
            if (notify_back) pl_node_back(c);
        }
    }
    free(todo);
}

static int pl_bw_run_full(const int *members, size_t n, const struct pool_bw_cfg *bwcfg,
                          const uint8_t *skip_bw, uint32_t gen) {
    int had_reachable = 0;
    for (size_t i = 0; i < n && !bw_stop_cb(&gen); i++) {
        if (skip_bw && skip_bw[i]) continue;
        int c = members[i];
        pthread_mutex_lock(&g_pl.mu);
        if (bw_stop_cb(&gen) || !pl_cand_reachable_locked(c)) {
            pthread_mutex_unlock(&g_pl.mu);
            continue;
        }
        const struct pl_cand *r = pl_peek(c);
        int attempts = (!r || !r->bw_at) ? bwcfg->confirmations : 1;
        pthread_mutex_unlock(&g_pl.mu);
        had_reachable = 1;
        int first_full_ok = 1;
        for (int a = 0; a < attempts; a++) {
            if (pl_bw_sleep_ms(g_pl_bw_pause_ms, gen)) return had_reachable;
            struct pool_bw_sample s;
            memset(&s, 0, sizeof s);
            g_pl.cf.proto->bw_measure(pl_node(c), bwcfg, bw_stop_cb, &gen, &s);
            if (bw_stop_cb(&gen)) return had_reachable;
            struct pl_bw_ev ev;
            int do_rebal = 0;
            pthread_mutex_lock(&g_pl.mu);
            if (bw_stop_cb(&gen)) { pthread_mutex_unlock(&g_pl.mu); return had_reachable; }
            pl_bw_record_locked(c, &s, pl_now_ms());
            if (!s.why[0] && s.mbps > 0.0) {
                struct pl_cand *cr = pl_peek(c);
                if (cr) {
                    if (first_full_ok) { cr->bw_peak = s.mbps; first_full_ok = 0; }
                    else if (s.mbps > cr->bw_peak) cr->bw_peak = s.mbps;
                }
            }
            pl_bw_snap_locked(c, &ev);
            do_rebal = (a == attempts - 1) && (bwcfg->min_mbps > 0 || g_pl.bw_completed_full);
            pthread_mutex_unlock(&g_pl.mu);
            pl_bw_emit_node(&ev);
            if (do_rebal) pl_bw_apply_rebalance();
            if (s.rate_limited) break;
        }
    }
    return had_reachable;
}

static int pl_arr_has(const int *a, size_t n, int v) {
    for (size_t i = 0; i < n; i++) if (a[i] == v) return 1;
    return 0;
}

static size_t pl_bw_run_selected(const int *members, size_t n, const struct pool_bw_cfg *bwcfg,
                                 uint32_t gen, int *tested, size_t *tested_n, int *deg) {
    size_t deg_n = 0;
    *tested_n = 0;
    for (size_t i = 0; i < n && !bw_stop_cb(&gen); i++) {
        int c = members[i];
        pthread_mutex_lock(&g_pl.mu);
        int still_active = !bw_stop_cb(&gen) && pl_cand_active_up_locked(c);
        pthread_mutex_unlock(&g_pl.mu);
        if (!still_active) continue;

        int deg_attempts = 0;
        int measured = 0;
        for (int a = 0; a < bwcfg->confirmations; a++) {
            if (pl_bw_sleep_ms(g_pl_bw_pause_ms, gen)) return deg_n;
            struct pool_bw_sample s;
            memset(&s, 0, sizeof s);
            g_pl.cf.proto->bw_measure(pl_node(c), bwcfg, bw_stop_cb, &gen, &s);
            if (bw_stop_cb(&gen)) return deg_n;
            measured = 1;

            double best_other = 0.0, prev_peak = 0.0;
            struct pl_bw_ev ev;
            pthread_mutex_lock(&g_pl.mu);
            if (bw_stop_cb(&gen)) { pthread_mutex_unlock(&g_pl.mu); return deg_n; }
            uint64_t now = pl_now_ms();
            pl_bw_selected_cmp_locked(c, now, &best_other, &prev_peak);
            if (s.rate_limited) {
                pl_bw_record_locked(c, &s, now);
                pl_bw_snap_locked(c, &ev);
                pthread_mutex_unlock(&g_pl.mu);
                pl_bw_emit_node(&ev);
                break;
            }
            if (!pl_bw_is_selected_degraded(&s, prev_peak, best_other)) {
                pl_bw_record_locked(c, &s, now);
                if (!s.why[0] && s.mbps > 0.0) {
                    struct pl_cand *cr = pl_peek(c);
                    if (cr && s.mbps > cr->bw_peak) cr->bw_peak = s.mbps;
                }
                pl_bw_snap_locked(c, &ev);
                pthread_mutex_unlock(&g_pl.mu);
                pl_bw_emit_node(&ev);
                break;
            }
            deg_attempts++;
            if (deg_attempts >= bwcfg->confirmations) {
                pl_bw_record_degraded_locked(c, &s, deg_attempts, now);
                pl_bw_snap_locked(c, &ev);
                pthread_mutex_unlock(&g_pl.mu);
                pl_bw_emit_node(&ev);
                if (deg_n < 64) deg[deg_n++] = c;
                break;
            }
            pthread_mutex_unlock(&g_pl.mu);
        }
        if (measured && *tested_n < 128 && !pl_arr_has(tested, *tested_n, c))
            tested[(*tested_n)++] = c;
    }
    return deg_n;
}

static int pl_slot_of_locked(int c) {
    for (int i = 0; i < g_pl.n; i++)
        if (g_pl.slot[i].up && g_pl.slot[i].node == c) return i;
    return -1;
}

static int pl_bw_next_recovery_cand_locked(const int *deg, size_t deg_n,
                                           const int *tested, size_t tested_n, uint64_t now) {
    int sim_node[64];
    for (int i = 0; i < g_pl.n; i++) sim_node[i] = g_pl.slot[i].node;
    (void)pl_bw_rebalance_run_locked(sim_node, 0, now, NULL, 0);

    int all_satisfied = 1;
    for (size_t di = 0; di < deg_n; di++) {
        int s = pl_slot_of_locked(deg[di]);
        if (s < 0) continue;
        int w = sim_node[s];
        if (w >= 0 && !pl_arr_has(tested, tested_n, w)) {
            if (pl_cand_reachable_locked(w)) return w;
            all_satisfied = 0;
            continue;
        }
        int sat = w >= 0 && !pl_arr_has(deg, deg_n, w) &&
                  pl_bw_beats_degraded_locked(w, deg[di], now);
        if (!sat) all_satisfied = 0;
    }

    /* For active > 1, also verify any healthy slot that a lowered corridor floor would switch. */
    for (int s = 0; s < g_pl.n; s++) {
        if (!g_pl.slot[s].up) continue;
        int w = sim_node[s];
        if (w >= 0 && w != g_pl.slot[s].node && !pl_arr_has(tested, tested_n, w) &&
            pl_cand_reachable_locked(w))
            return w;
    }

    if (all_satisfied) return -1;

    int prefer_stable = pl_has_stable_reachable_locked(g_pl.sel->c, g_pl.sel->n);
    int best_c = -1, best_sc = INT_MAX;
    double best_mbps = -1.0;
    for (size_t k = 0; k < g_pl.sel->n; k++) {
        int c = g_pl.sel->c[k];
        if (pl_arr_has(tested, tested_n, c) || pl_taken(c, -1) || !pl_cand_reachable_locked(c))
            continue;
        if (prefer_stable && pl_cand_unstable_locked(c)) continue;
        const struct pl_cand *r = pl_peek(c);
        double mb = r ? r->bw_mbps : 0.0;
        int sc = r && r->latency_ms > 0 ? pl_qual_score(&r->qual, r->latency_ms) : INT_MAX;
        if (best_c < 0 || mb > best_mbps || (mb == best_mbps && sc < best_sc)) {
            best_c = c;
            best_mbps = mb;
            best_sc = sc;
        }
    }
    return best_c;
}

static void pl_bw_run_recovery(const int *deg, size_t deg_n, int *tested, size_t tested_n,
                               const struct pool_bw_cfg *bwcfg, uint32_t gen) {
    for (int iter = 0; iter < 3 && !bw_stop_cb(&gen); iter++) {
        pthread_mutex_lock(&g_pl.mu);
        if (bw_stop_cb(&gen)) { pthread_mutex_unlock(&g_pl.mu); return; }
        int c = pl_bw_next_recovery_cand_locked(deg, deg_n, tested, tested_n, pl_now_ms());
        int was_adm = 0;
        if (c >= 0) {
            const struct pl_cand *r = pl_peek(c);
            was_adm = r ? r->bw_admitted : 0;
        }
        pthread_mutex_unlock(&g_pl.mu);
        if (c < 0) break;
        if (tested_n < 128) tested[tested_n++] = c;

        int first_rec_ok = 1;
        for (int a = 0; a < bwcfg->confirmations; a++) {
            if (pl_bw_sleep_ms(g_pl_bw_pause_ms, gen)) return;
            struct pool_bw_sample s;
            memset(&s, 0, sizeof s);
            g_pl.cf.proto->bw_measure(pl_node(c), bwcfg, bw_stop_cb, &gen, &s);
            if (bw_stop_cb(&gen)) return;
            struct pl_bw_ev ev;
            int passed = pl_bw_passes_floor(&s);
            int now_adm = 0;
            pthread_mutex_lock(&g_pl.mu);
            if (bw_stop_cb(&gen)) { pthread_mutex_unlock(&g_pl.mu); return; }
            pl_bw_record_locked(c, &s, pl_now_ms());
            struct pl_cand *cr = pl_peek(c);
            if (cr) {
                if (!s.why[0] && s.mbps > 0.0) {
                    if (first_rec_ok) { cr->bw_peak = s.mbps; first_rec_ok = 0; }
                    else if (s.mbps > cr->bw_peak) cr->bw_peak = s.mbps;
                }
                now_adm = cr->bw_admitted;
            }
            pl_bw_snap_locked(c, &ev);
            pthread_mutex_unlock(&g_pl.mu);
            pl_bw_emit_node(&ev);
            if (s.rate_limited || was_adm == passed || now_adm != was_adm) break;
        }
    }
    if (bw_stop_cb(&gen)) return;
    pl_bw_apply_rebalance();
    pthread_mutex_lock(&g_pl.mu);
    if (!bw_stop_cb(&gen)) {
        for (size_t di = 0; di < deg_n; di++) {
            int dn = deg[di];
            if (!pl_cand_active_up_locked(dn)) continue;
            struct pl_cand *r = pl_peek(dn);
            if (r && !r->bw_why[0] && r->bw_mbps > 0.0) r->bw_peak = r->bw_mbps;
        }
    }
    pthread_mutex_unlock(&g_pl.mu);
}

/* Caller holds g_pl.mu on entry and holds g_pl.mu on return. Returns 1 if a sweep ran. */
static int pl_bw_step_locked(int force) {
    if (!g_pl.cf.bw.enabled || !g_pl.cf.proto->bw_measure || g_pl.bw_running) return 0;
    uint64_t now = pl_now_ms();
    if (!force && pl_enter_idle_locked(now)) return 0;
    g_pl.bw_tick = 0;
    if (!g_pl.sel || !g_pl.sel->n) return 0;

    int sel_nodes[64];
    size_t sel_n = 0;
    for (int i = 0; i < g_pl.n; i++) {
        if (g_pl.slot[i].node >= 0 && g_pl.slot[i].up &&
            !pl_arr_has(sel_nodes, sel_n, g_pl.slot[i].node) && sel_n < 64)
            sel_nodes[sel_n++] = g_pl.slot[i].node;
    }
    uint64_t bw_iv = (uint64_t)g_pl.cf.bw.interval_s * 1000ull;
    uint64_t sel_iv = (uint64_t)g_pl.cf.bw.selected_interval_s * 1000ull;
    int do_full = force || g_pl.bw_last_run == 0 ||
                  (now >= g_pl.bw_last_run && now - g_pl.bw_last_run >= bw_iv);
    int do_sel = !do_full && g_pl.cf.bw.adaptive && sel_n > 0 &&
                 (g_pl.bw_last_sel == 0 || (now >= g_pl.bw_last_sel && now - g_pl.bw_last_sel >= sel_iv));
    if (!do_full && !do_sel) return 0;
    if (do_full && !force && !pl_bw_any_reachable_locked()) return 0;

    size_t mn = do_full ? g_pl.sel->n : sel_n;
    int *members = malloc((mn ? mn : 1) * sizeof *members);
    uint8_t *skip_bw = do_full ? calloc(mn ? mn : 1, 1) : NULL;
    if (!members || (do_full && !skip_bw)) {
        free(members);
        free(skip_bw);
        return 0;
    }
    if (do_full) memcpy(members, g_pl.sel->c, mn * sizeof *members);
    else memcpy(members, sel_nodes, mn * sizeof *members);

    uint32_t gen = __atomic_load_n(&g_pl.bw_gen, __ATOMIC_ACQUIRE);
    uint64_t prev_last_run = g_pl.bw_last_run;
    struct pool_bw_cfg bwcfg = g_pl.cf.bw;
    g_pl.bw_running = 1;
    g_pl.bw_mode = do_full ? PL_BW_FULL : PL_BW_SELECTED;
    if (do_full) g_pl.bw_last_run = pl_ts(now);
    g_pl.bw_last_sel = pl_ts(now);
    pthread_mutex_unlock(&g_pl.mu);

    pl_bw_emit_state(1, do_full ? PL_BW_FULL : PL_BW_SELECTED);

    if (do_full) {
        pl_bw_refresh_reach(members, mn, force, gen, skip_bw);
        int had_reach = 0;
        if (!bw_stop_cb(&gen))
            had_reach = pl_bw_run_full(members, mn, &bwcfg, skip_bw, gen);
        pthread_mutex_lock(&g_pl.mu);
        if (!bw_stop_cb(&gen)) {
            if (had_reach) g_pl.bw_completed_full = 1;
            else g_pl.bw_last_run = prev_last_run;
        }
        pthread_mutex_unlock(&g_pl.mu);
        if (!bw_stop_cb(&gen)) pl_bw_apply_rebalance();
    } else {
        int tested[128], deg[64];
        size_t tested_n = 0;
        size_t deg_n = pl_bw_run_selected(members, mn, &bwcfg, gen, tested, &tested_n, deg);
        if (!bw_stop_cb(&gen)) {
            if (deg_n > 0) {
                int go_rec = 0;
                pthread_mutex_lock(&g_pl.mu);
                if (!bw_stop_cb(&gen)) { g_pl.bw_mode = PL_BW_RECOVERY; go_rec = 1; }
                pthread_mutex_unlock(&g_pl.mu);
                if (go_rec) {
                    pl_bw_emit_state(1, PL_BW_RECOVERY);
                    pl_bw_run_recovery(deg, deg_n, tested, tested_n, &bwcfg, gen);
                }
            } else {
                pl_bw_apply_rebalance();
            }
        }
    }

    free(members);
    free(skip_bw);

    pthread_mutex_lock(&g_pl.mu);
    g_pl.bw_running = 0;
    g_pl.bw_mode = PL_BW_NONE;
    if (__atomic_load_n(&g_pl.bw_gen, __ATOMIC_ACQUIRE) != gen) g_pl.bw_tick = 1;
    pthread_mutex_unlock(&g_pl.mu);
    pl_bw_emit_state(0, PL_BW_NONE);
    pthread_mutex_lock(&g_pl.mu);
    return 1;
}

static void *bw_thread(void *arg) {
    (void)arg;
    pthread_mutex_lock(&g_pl.mu);
    for (;;) {
        while (!g_pl.bw_force &&
               (!g_pl.bw_tick || pl_enter_idle_locked(pl_now_ms())))
            pthread_cond_wait(&g_pl.bw_cv, &g_pl.mu);
        int force = g_pl.bw_force;
        g_pl.bw_force = 0;
        pl_bw_step_locked(force);
    }
    return NULL;
}

void pool_bw_trigger(void) {
    pthread_mutex_lock(&g_pl.mu);
    if (g_pl.cf.bw.enabled && !g_pl.bw_running && !g_pl.bw_force) {
        g_pl.bw_force = 1;
        pthread_cond_signal(&g_pl.bw_cv);
    }
    pthread_mutex_unlock(&g_pl.mu);
}

/* The slot to check next: pending want6 first, then publish, then urgent/due checks. Under the
 * lock; waits until it is due. */
static int pl_next(int *cand) {
    for (;;) {
        for (int i = 0; i < g_pl.n; i++) {
            if (g_pl.slot[i].want6 && g_pl.slot[i].node >= 0 && g_pl.slot[i].up) {
                *cand = i;
                return PL_NEXT_WANT6;
            }
        }
        if (g_pl.pub) {
            g_pl.pub = 0;
            return -1;
        }
        int confirming = 0;
        for (int i = 0; i < g_pl.n; i++) {
            const struct pl_slot *sl = &g_pl.slot[i];
            if ((sl->kick && sl->up && sl->node >= 0) || sl->probe_now) return i;
            if (sl->up && sl->fails > 0) confirming = 1;
        }
        uint64_t now = pl_now_ms();
        if (g_pl.cf.idle_timeout_s > 0 && !confirming &&
            (pl_is_idle_locked(now) || __atomic_load_n(&g_pl.idle, __ATOMIC_RELAXED))) {
            if (pl_enter_idle_locked(now))
                pthread_cond_wait(&g_pl.cv, &g_pl.mu);
            continue;
        }
        int idle_conf = g_pl.cf.idle_timeout_s > 0 &&
                        __atomic_load_n(&g_pl.idle, __ATOMIC_RELAXED) && confirming;
        uint64_t due = UINT64_MAX;
        int best = -1;
        for (int i = 0; i < g_pl.n; i++) {
            const struct pl_slot *sl = &g_pl.slot[i];
            if (idle_conf && !(sl->up && sl->fails > 0)) continue;
            if (sl->due < due) { due = sl->due; best = i; }
        }
        if (best >= 0 && due <= now) return best;
        uint64_t when = UINT64_MAX;
        if (g_pl.cf.select == POOL_SELECT_ORDER) {
            int c = pl_fb_pick(now, &when);
            if (c >= 0) {
                *cand = c;
                return PL_NEXT_FB;
            }
        } else if (!idle_conf) {
            int done = 0;
            int c = pl_lat_pick(now, &when, &done);
            if (c >= 0) {
                *cand = c;
                return PL_NEXT_LAT;
            }
            if (done) return PL_NEXT_LAT_DONE;
        }
        if (when < due) due = when;
        struct timespec ts = { .tv_sec = (time_t)(due / 1000), .tv_nsec = (long)(due % 1000) * 1000000L };
        pthread_cond_timedwait(&g_pl.cv, &g_pl.mu, &ts);
    }
}

static void pl_start6(void) {
    if (!g_pl.cf.checked) return;
    int nodes[64];
    unsigned gens[64];
    int slots[64];
    int m = 0;
    pthread_mutex_lock(&g_pl.mu);
    for (int i = 0; i < g_pl.n && m < 64; i++) {
        if (g_pl.slot[i].node >= 0 && g_pl.slot[i].up) {
            slots[m] = i;
            nodes[m] = g_pl.slot[i].node;
            gens[m] = g_pl.slot[i].gen;
            m++;
        }
    }
    pthread_mutex_unlock(&g_pl.mu);
    for (int k = 0; k < m; k++) pl_probe6_ex(slots[k], nodes[k], gens[k], 0);
    if (m) pl_publish();
}

static void *pl_thread(void *arg) {
    (void)arg;
    pl_start6();
    for (;;) {
        pthread_mutex_lock(&g_pl.mu);
        int c = -1, i = pl_next(&c);
        pthread_mutex_unlock(&g_pl.mu);
        if (i == -1) pl_publish();
        else if (i == PL_NEXT_WANT6) {
            pthread_mutex_lock(&g_pl.mu);
            struct pl_slot *sl = &g_pl.slot[c];
            int node = sl->node, up = sl->up;
            unsigned gen = sl->gen;
            sl->want6 = 0;
            pthread_mutex_unlock(&g_pl.mu);
            if (node >= 0 && up) pl_probe6_ex(c, node, gen, 0);
        }
        else if (i == PL_NEXT_FB) pl_fb_probe(c);
        else if (i == PL_NEXT_LAT) pl_lat_probe(c);
        else if (i == PL_NEXT_LAT_DONE) pl_lat_round_done();
        else pl_check(i);
    }
    return NULL;
}

/* Under the lock. */
static void pl_kick(int i) {
    g_pl.slot[i].kick = 1;
    pthread_cond_signal(&g_pl.cv);
    if (g_pl.cf.bw.enabled) pthread_cond_signal(&g_pl.bw_cv);
}

/* ---- the pool's dialer ------------------------------------------------------------------ */

static const char *pl_peer(const void *ctx) {
    (void)ctx;
    const char *r = "?";
    pthread_mutex_lock(&g_pl.mu);
    for (int i = 0; i < g_pl.n; i++)
        if (g_pl.slot[i].node >= 0) {
            const void *nd = pl_node(g_pl.slot[i].node);
            r = pl_ops_of(nd)->peer(nd);
            break;
        }
    pthread_mutex_unlock(&g_pl.mu);
    return r;
}

static const char *pl_peer_of(const void *ctx, const void *sess) {
    const struct pl_sess *s = sess;
    return s->node ? g_pl.in[PL_K(s)]->peer(s->node) : pl_peer(ctx);
}

static void pl_describe(const void *ctx, char *out, size_t n) {
    (void)ctx;
    size_t w = 0;
    out[0] = '\0';
    pthread_mutex_lock(&g_pl.mu);
    for (int i = 0; i < g_pl.n && w + 2 < n; i++) {
        if (g_pl.slot[i].node < 0) continue;
        if (w) w += (size_t)snprintf(out + w, n - w, ", ");
        if (w < n) {
            const void *nd = pl_node(g_pl.slot[i].node);
            pl_ops_of(nd)->describe(nd, out + w, n - w);
            w += strlen(out + w);
        }
    }
    pthread_mutex_unlock(&g_pl.mu);
    if (g_pl.cf.active > 1 && w < n)
        snprintf(out + w, n - w, " — %d active, spread by %s", g_pl.cf.active, pool_by_name(g_pl.cf.by));
}

static const char *pl_strerror(int rc) { return g_pl.in[0]->strerror(rc); }
static const char *pl_why(const void *sess, int rc) {
    const struct pl_sess *s = sess;
    const struct dialer_ops *o = g_pl.in[PL_K(s)];
    return o->why ? o->why(CINNER(s), rc) : o->strerror(rc);
}

/* A connect outcome for the slot's health: a streak of failures brings its check forward. */
static void pl_seen(int slot, unsigned gen, int rc, uint64_t started) {
    if (slot < 0) return;
    pthread_mutex_lock(&g_pl.mu);
    struct pl_slot *sl = &g_pl.slot[slot];
    if (sl->gen == gen) {
        if (rc == 0) sl->streak = sl->unproven = 0;
        else if (started >= sl->checked_at && ++sl->streak >= PL_STREAK) {
            sl->streak = 0;
            pl_kick(slot);
        }
    }
    pthread_mutex_unlock(&g_pl.mu);
}

static void pl_seen_at(const struct pl_sess *s, int rc, uint64_t started) { pl_seen(s->slot, s->gen, rc, started); }

static int pl_slot_dead(int slot) {
    if (slot < 0) return 0;
    pthread_mutex_lock(&g_pl.mu);
    int dead = !g_pl.slot[slot].up;
    pthread_mutex_unlock(&g_pl.mu);
    return dead;
}

static int pl_mux_shares(const void *node) {
    const struct dialer_ops *o = g_pl.in[pl_kind_of(node)];
    if (!(o->caps & DC_PRECONNECT)) return 1;
    return o->mux && o->mux->shares && o->mux->shares(node);
}

static int pl_connect(const void *ctx, void *sess, int timeout_s) {
    (void)ctx;
    struct pl_sess *s = sess;
    if (!s->node) {
        /* A spare: to the live slots in turn, past the nodes whose flows share links and never
         * take one. */
        pthread_mutex_lock(&g_pl.mu);
        int pick = -1, shared = 0;
        for (int d = 0; d < g_pl.n && pick < 0; d++) {
            int i = (int)((g_pl.rr + (unsigned)d) % (unsigned)g_pl.n);
            if (g_pl.slot[i].node < 0 || !g_pl.slot[i].up) continue;
            if (pl_mux_shares(pl_node(g_pl.slot[i].node))) shared = 1;
            else pick = i;
        }
        if (pick >= 0) {
            g_pl.rr = (unsigned)pick + 1;
            pl_bind(s, pick);
        }
        pthread_mutex_unlock(&g_pl.mu);
        if (pick < 0) return shared ? DIAL_NOSPARE : TR_ENONODE;
    } else if (pl_slot_dead(s->slot)) {
        return TR_ENONODE;
    }
    const struct dialer_ops *o = g_pl.in[PL_K(s)];
    if (!o->connect) return TR_ENONODE;
    uint64_t started = pl_now_ms();
    int rc = o->connect(s->node, INNER(s), timeout_s);
    pl_seen_at(s, rc, started);
    return rc;
}

/* A spare connection to a client's connection. If the spare's node is another one (by connection),
 * the connection moves to it: the protocol's flow state is set up again for the new node (VLESS:
 * UUID and Vision), then the link is moved. */
static void pl_take(void *dst, void *src) {
    struct pl_sess *d = dst, *s = src;
    if (d->node != s->node) {
        if (PL_K(d) != PL_K(s)) g_pl.in[PL_K(d)]->close(INNER(d));
        d->node = s->node;
        d->slot = s->slot;
        d->gen = s->gen;
        pl_enter(d);
        if (d->opened) g_pl.in[PL_K(d)]->flow_open(d->node, INNER(d), &d->k, d->udp);
    }
    g_pl.in[PL_K(d)]->take(INNER(d), INNER(s));
    s->node = NULL;
    s->slot = -1;
}

static void pl_close(void *sess) {
    struct pl_sess *s = sess;
    g_pl.in[PL_K(s)]->close(INNER(s));
}

static void pl_clear(void *sess) {
    struct pl_sess *s = sess;
    s->node = NULL;
    s->slot = -1;
    s->opened = 0;
    s->pinned = 0;
    s->quic = 0;
    if (PL_K(s)) {
        pl_leave(s);
        return;
    }
    s->kind = 0;
    g_pl.in[0]->clear(INNER(s));
}

static int pl_fd(const void *sess) {
    const struct pl_sess *s = sess;
    return g_pl.in[PL_K(s)]->fd(CINNER(s));
}
static int pl_has_data(const void *sess) {
    const struct pl_sess *s = sess;
    return g_pl.in[PL_K(s)]->has_data(CINNER(s));
}
static int pl_due(void *sess, uint64_t now_ms, int *next_ms) {
    struct pl_sess *s = sess;
    const struct dialer_ops *o = g_pl.in[PL_K(s)];
    if (!o->due) {
        *next_ms = -2;
        return SEND_OK;
    }
    return o->due(INNER(s), now_ms, next_ms);
}

static int pl_flow_open(const void *ctx, void *sess, const struct flow_key *k, int udp) {
    (void)ctx;
    struct pl_sess *s = sess;
    pthread_mutex_lock(&g_pl.mu);
    if (g_pl.cf.idle_timeout_s > 0) pl_touch_locked(pl_now_ms());
    pl_bind(s, pl_pick(k));
    pthread_mutex_unlock(&g_pl.mu);
    if (!s->node) return -1;
    pl_enter(s);
    s->k = *k;
    s->udp = (uint8_t)udp;
    s->quic = 0;
    s->opened = 1;
    return g_pl.in[PL_K(s)]->flow_open(s->node, INNER(s), k, udp);
}

int pool_flow_open_on(void *sess, int node, const struct flow_key *k, int udp, const char *host) {
    struct pl_sess *s = sess;
    if (node < 0) {
        struct flow_key pk = *k;
        if (!pk.v6 && !pk.dst.v4 && host && host[0]) {
            pk.dst.v4 = 0x811c9dc5u;
            for (const unsigned char *p = (const unsigned char *)host; *p; p++)
                pk.dst.v4 = (pk.dst.v4 ^ *p) * 0x01000193u;
        }
        pthread_mutex_lock(&g_pl.mu);
        if (g_pl.cf.idle_timeout_s > 0) pl_touch_locked(pl_now_ms());
        pl_bind(s, pl_pick(&pk));
        pthread_mutex_unlock(&g_pl.mu);
        if (!s->node) return -1;
        s->pinned = 0;
    } else {
        if (g_pl.cf.idle_timeout_s > 0) {
            pthread_mutex_lock(&g_pl.mu);
            pl_touch_locked(pl_now_ms());
            pthread_mutex_unlock(&g_pl.mu);
        }
        s->node = pl_node(node);
        s->slot = -1;
        s->gen = 0;
        s->pinned = 1;
    }
    pl_enter(s);
    s->k = *k;
    s->udp = (uint8_t)udp;
    s->quic = 0;
    s->opened = 1;
    const struct dialer_ops *o = g_pl.in[PL_K(s)];
    int rc = o->flow_open(s->node, INNER(s), k, udp);
    if (rc || !host || !host[0]) return rc;
    return o->set_host && o->set_host(INNER(s), host) == 0 ? 0 : -1;
}

static int pl_set_host(void *sess, const char *host) {
    struct pl_sess *s = sess;
    const struct dialer_ops *o = g_pl.in[PL_K(s)];
    return o->set_host ? o->set_host(INNER(s), host) : -1;
}

static int pl_send(const void *ctx, void *sess, const struct flow_key *k, int udp,
                   const unsigned char *d, size_t n) {
    (void)ctx;
    pl_activity();
    struct pl_sess *s = sess;
    return g_pl.in[PL_K(s)]->send(s->node, INNER(s), k, udp, d, n);
}

static long pl_room(const void *ctx, void *sess) {
    (void)ctx;
    struct pl_sess *s = sess;
    const struct dialer_ops *o = g_pl.in[PL_K(s)];
    if (!o->room || !s->node) return -1;
    return o->room(s->node, INNER(s));
}

static int pl_finish(const void *ctx, void *sess) {
    (void)ctx;
    struct pl_sess *s = sess;
    const struct dialer_ops *o = g_pl.in[PL_K(s)];
    return o->finish && s->node ? o->finish(s->node, INNER(s)) : SEND_OK;
}

static size_t pl_up_write(const void *ctx, void *sess) {
    (void)ctx;
    struct pl_sess *s = sess;
    const struct dialer_ops *o = g_pl.in[PL_K(s)];
    if (!s->node || !o->up_write) return 0;
    return o->up_write(s->node, INNER(s));
}

static int pl_qvarint(const unsigned char *d, size_t n, size_t *pos, uint64_t *v) {
    if (*pos >= n) return 0;
    size_t len = (size_t)1 << (d[*pos] >> 6);
    if (n - *pos < len) return 0;
    uint64_t x = d[*pos] & 0x3fu;
    for (size_t i = 1; i < len; i++) x = (x << 8) | d[*pos + i];
    *pos += len;
    *v = x;
    return 1;
}

/* RFC 9000 / RFC 9369 QUIC Initial check on all UDP ports (including 443 so TURN/voice survives). */
static int pl_is_quic_initial(const unsigned char *d, size_t n) {
    if (!d || n < 1200) return 0;
    if ((d[0] & 0xc0) != 0xc0) return 0;
    uint32_t ver = ((uint32_t)d[1] << 24) | ((uint32_t)d[2] << 16) | ((uint32_t)d[3] << 8) | d[4];
    uint8_t ptype = (uint8_t)((d[0] >> 4) & 3u);
    if (ver == 0x6b3343cfu) {
        if (ptype != 1u) return 0; /* QUIC v2 Initial type is 0x01 (RFC 9369) */
    } else if (ver == 0x00000001u || ver == 0xff00001du) {
        if (ptype != 0u) return 0; /* QUIC v1 / draft-29 Initial type is 0x00 */
    } else {
        return 0;
    }
    size_t p = 5;
    if (p >= n) return 0;
    size_t dl = d[p++];
    if (dl > 20 || dl > n - p) return 0;
    p += dl;
    if (p >= n) return 0;
    size_t sl = d[p++];
    if (sl > 20 || sl > n - p) return 0;
    p += sl;
    uint64_t tok = 0, len = 0;
    if (!pl_qvarint(d, n, &p, &tok) || tok > n - p) return 0;
    p += (size_t)tok;
    if (!pl_qvarint(d, n, &p, &len) || len > n - p || len < 20) return 0;
    return 1;
}

static size_t pl_dgram_frame(const void *ctx, const void *sess, const unsigned char *p, size_t n, unsigned char *out,
                             size_t cap) {
    (void)ctx;
    struct pl_sess *s = (struct pl_sess *)sess;
    if (s->udp && s->quic == 0) s->quic = pl_is_quic_initial(p, n) ? 2 : 1;
    return g_pl.in[PL_K(s)]->dgram_frame(s->node, CINNER(s), p, n, out, cap);
}

static int pl_read(void *sess, unsigned char *buf, size_t cap, const unsigned char **data, size_t *got) {
    struct pl_sess *s = sess;
    return g_pl.in[PL_K(s)]->read(INNER(s), buf, cap, data, got);
}

static int pl_deliver(const void *ctx, void *sess, int udp, const unsigned char *d, size_t n,
                      dialer_emit_fn emit, void *arg) {
    (void)ctx;
    pl_activity();
    struct pl_sess *s = sess;
    return g_pl.in[PL_K(s)]->deliver(s->node, INNER(s), udp, d, n, emit, arg);
}

static int pl_match(const void *ctx, const void *dst, const void *src) {
    (void)ctx;
    const struct pl_sess *d = dst, *s = src;
    if (d->pinned) return 0;
    if (!s->node || s->slot < 0) return -1;
    pthread_mutex_lock(&g_pl.mu);
    const struct pl_slot *sl = &g_pl.slot[s->slot];
    int live = sl->gen == s->gen && sl->up, v6 = sl->v6;
    pthread_mutex_unlock(&g_pl.mu);
    if (!live) return -1;
    if (d->opened && d->k.v6 && !v6) return 0;
    if (g_pl.cf.by == POOL_BY_CONNECTION) return 1;
    return d->slot == s->slot;
}

static int pl_gen_cut(const void *node, int slot, unsigned gen) {
    if (slot < 0 || !node) return PL_CUT_LIVE;
    const struct pl_slot *sl = &g_pl.slot[slot];
    if (__atomic_load_n(&sl->gen, __ATOMIC_ACQUIRE) == gen) return PL_CUT_LIVE;
    if (g_pl.cf.interrupt == POOL_INT_OFF) return PL_CUT_NONE;
    uint32_t want = pl_gen_tag(gen);
    for (int k = 0; k < PL_DRAINED; k++) {
        uint32_t v = __atomic_load_n(&sl->retired[k], __ATOMIC_RELAXED);
        if (v && (v >> 2) == want) return (int)(v & 3u);
    }
    return PL_CUT_ALL;
}

static int pl_stale(const void *ctx, const void *sess) {
    (void)ctx;
    struct pl_sess *s = (struct pl_sess *)sess;
    int cut = pl_gen_cut(s->node, s->slot, s->gen);
    if (cut == PL_CUT_LIVE) return 0;
    if (cut == PL_CUT_NONE) {
        s->slot = -1;
        return 0;
    }
    if (cut == PL_CUT_TCP_QUIC) {
        if (!s->udp || s->quic == 2) return 1;
        s->slot = -1;
        return 0;
    }
    return 1;
}

int pool_ref_stale(const struct xc_ref *r) { return pl_gen_cut(r->node, r->slot, r->gen) > PL_CUT_NONE; }

static void pl_ref_seen(const struct xc_ref *r, int rc, uint64_t started) { pl_seen(r->slot, r->gen, rc, started); }

int pool_reach_some(const struct pool_proto *p, const void *const *nodes, size_t n, int timeout_ms, char *ok, int *err) {
    if (!p->reach) return -1;
    if (!p->kind) return p->reach(nodes, n, timeout_ms, ok, err);
    size_t c = n ? n : 1;
    const void **sub = malloc(c * sizeof(*sub));
    size_t *at = malloc(c * sizeof(*at));
    char *sok = malloc(c);
    int *serr = malloc(c * sizeof(*serr));
    int rc = -1;
    if (sub && at && sok && serr) {
        size_t m = 0;
        for (size_t k = 0; k < n; k++) {
            ok[k] = 1;
            err[k] = 0;
            unsigned kd = p->kind(nodes[k]);
            if (kd && !(kd < POOL_KINDS && p->alt[kd - 1] && (p->alt[kd - 1]->caps & DC_REACH))) continue;
            sub[m] = nodes[k];
            at[m++] = k;
        }
        rc = m ? p->reach(sub, m, timeout_ms, sok, serr) : 0;
        for (size_t j = 0; rc >= 0 && j < m; j++) {
            ok[at[j]] = sok[j];
            err[at[j]] = serr[j];
        }
        if (rc >= 0) rc += (int)(n - m);
    }
    free(sub);
    free(at);
    free(sok);
    free(serr);
    return rc;
}

static int pl_mux_attach(const void *ctx, void *sess, uint16_t owner, const struct xc_ref *ref) {
    (void)ctx;
    (void)ref;
    struct pl_sess *s = sess;
    const struct dialer_mux *m = g_pl.in[PL_K(s)]->mux;
    if (!m) return XA_NONE;
    if (!m->dial && pl_slot_dead(s->slot)) return TR_ENONODE;
    struct xc_ref r = { s->node, s->slot, s->gen };
    return m->attach(s->node, INNER(s), owner, &r);
}

static int pl_mux_dial(const void *ctx, void *link, int timeout_s) {
    (void)ctx;
    struct xc_ref r = ((const struct xconn *)link)->ref;
    uint8_t k = pl_kind_of(r.node);
    const struct dialer_ops *o = g_pl.in[k];
    int rc = TR_ENONODE;
    if (!pl_slot_dead(r.slot)) {
        uint64_t started = pl_now_ms();
        rc = o->mux->dial(r.node, link, timeout_s);
        pl_seen(r.slot, r.gen, rc, started);
    }
    return !k || (o->caps & DC_PRECONNECT) ? rc : DIAL_NOSPARE;
}

static void pl_mux_dropped(void *link) {
    const struct dialer_mux *m = g_pl.in[pl_kind_of(((const struct xconn *)link)->ref.node)]->mux;
    if (m->dropped) m->dropped(link);
}

static int pl_mux_cut(const void *sess) {
    const struct pl_sess *s = sess;
    return g_pl.in[PL_K(s)]->mux->cut(CINNER(s));
}

static const unsigned g_mux_base[POOL_KINDS + 1] = { 0, XC_MAX, XC_MAX + MUX_HY2_LINKS, MUX_IDX_MAX };

static const struct dialer_mux *pl_mux_of(unsigned k) { return g_pl.in[k] ? g_pl.in[k]->mux : NULL; }

static void pl_mux_host(const struct mux_host *h) {
    for (unsigned k = 0; k < POOL_KINDS; k++) {
        const struct dialer_mux *m = pl_mux_of(k);
        if (!m) continue;
        if (!k) {
            m->host(h);
            continue;
        }
        struct mux_host c = *h;
        if (!m->dial) c.submit = NULL;
        c.idx_base = g_mux_base[k];
        c.seen = pl_ref_seen;
        c.stale = pool_ref_stale;
        m->host(&c);
    }
}

static int pl_mux_event(unsigned idx, uint32_t ev) {
    for (unsigned k = POOL_KINDS; k-- > 0;) {
        if (idx < g_mux_base[k]) continue;
        const struct dialer_mux *m = pl_mux_of(k);
        return m ? m->event(idx - g_mux_base[k], ev) : 0;
    }
    return 0;
}

static int pl_mux_pass(uint64_t now_ms, int phase) {
    int best = 0;
    for (unsigned k = 0; k < POOL_KINDS; k++) {
        const struct dialer_mux *m = pl_mux_of(k);
        int x = m ? m->pass(now_ms, phase) : 0;
        if (x > 0 && (best <= 0 || x < best)) best = x;
    }
    return best;
}

static int pl_mux_busy(void) {
    int n = 0;
    for (unsigned k = 0; k < POOL_KINDS; k++) {
        const struct dialer_mux *m = pl_mux_of(k);
        if (m && m->busy) n += m->busy();
    }
    return n;
}

static void pl_mux_stop(void) {
    for (unsigned k = 0; k < POOL_KINDS; k++) {
        const struct dialer_mux *m = pl_mux_of(k);
        if (m && m->stop) m->stop();
    }
}

static struct dialer_mux g_pl_mux;

static void pl_lost(const void *ctx, const void *sess) {
    (void)ctx;
    const struct pl_sess *s = sess;
    if (s->slot < 0) return;
    pthread_mutex_lock(&g_pl.mu);
    struct pl_slot *sl = &g_pl.slot[s->slot];
    if (sl->gen == s->gen && sl->up && pl_now_ms() - sl->checked_at >= PL_LOST_GAP_MS) {
        sl->lost = 1;
        pl_kick(s->slot);
    }
    pthread_mutex_unlock(&g_pl.mu);
}

static struct dialer_ops g_pl_ops;

/* ---- start ------------------------------------------------------------------------------ */

struct pl_ready { stack_ready_fn ready; void *arg; };

/* The device is up: health checks start. A node named on the command line was not probed at
 * startup, so its first check runs at once. */
static void pl_ready_cb(void *arg, const char *dev) {
    const struct pl_ready *r = arg;
    pl_publish();
    pthread_attr_t a;
    pthread_attr_init(&a);
    tstack_set(&a, 256 * 1024);
    pthread_attr_setdetachstate(&a, PTHREAD_CREATE_DETACHED);
    pthread_t t;
    int err = pthread_create(&t, &a, pl_thread, NULL);
    pthread_attr_destroy(&a);
    if (err)
        fprintf(stderr, PL_LOG_W "no health check thread (%s) — a dead node will not be noticed\n",
                strerror(err));
    if (g_pl.cf.bw.enabled && g_pl.cf.proto->bw_measure) {
        pthread_attr_t ba;
        pthread_attr_init(&ba);
        tstack_set(&ba, 256 * 1024);
        pthread_attr_setdetachstate(&ba, PTHREAD_CREATE_DETACHED);
        pthread_t bt;
        int berr = pthread_create(&bt, &ba, bw_thread, NULL);
        pthread_attr_destroy(&ba);
        if (berr)
            fprintf(stderr, PL_LOG_W "no bandwidth check thread (%s)\n", strerror(berr));
    }
    if (r->ready) r->ready(r->arg, dev);
}

static struct pl_sel *pl_sel_new(const int *c, size_t n) {
    struct pl_sel *s = malloc(sizeof *s + n * sizeof s->c[0]);
    if (!s) return NULL;
    s->old = NULL;
    s->n = n;
    if (n) memcpy(s->c, c, n * sizeof s->c[0]);
    return s;
}

/* Slots and the pool's dialer for configuration pc. Separate from pool_run
 * for the tests, which set the pool up without a device. */
static const struct dialer *pool_setup(const struct pool_cfg *pc) {
    const struct dialer_ops *in0 = pc->proto->ops;
    const struct dialer_ops *in[POOL_KINDS] = { in0 };
    for (unsigned k = 1; k < POOL_KINDS; k++) in[k] = pc->proto->alt[k - 1];
    size_t sz = 0;
    unsigned any_why = 0, any_finish = 0, any_due = 0, any_up = 0, any_host = 0;
    unsigned alt_mux = 0, any_dial = 0, any_drop = 0;
    for (unsigned k = 0; k < POOL_KINDS; k++) {
        const struct dialer_ops *o = in[k];
        if (!o) continue;
        if (!o->has_data) {
            fprintf(stderr, PL_LOG_E "dialer %s has no has_data\n", o->name);
            return NULL;
        }
        if (o->sess_size > sz) sz = o->sess_size;
        any_why |= k || o->why;
        any_finish |= !!o->finish;
        any_due |= !!o->due;
        any_up |= !!o->up_write;
        any_host |= !!o->set_host;
        if (o->mux) {
            alt_mux |= k > 0;
            any_dial |= !!o->mux->dial;
            any_drop |= !!o->mux->dropped;
        }
    }
    /* CLOCK_MONOTONIC: deadlines must not move with the wall clock (NTP steps it after boot). */
    pthread_condattr_t ca;
    pthread_condattr_init(&ca);
    pthread_condattr_setclock(&ca, CLOCK_MONOTONIC);
    pthread_cond_init(&g_pl.cv, &ca);
    pthread_cond_init(&g_pl.bw_cv, &ca);
    pthread_condattr_destroy(&ca);
    g_pl.cf = *pc;
    if (g_pl.cf.bw.enabled) {
        if (g_pl.cf.bw.speed_tolerance <= 0) g_pl.cf.bw.speed_tolerance = 20;
        if (g_pl.cf.bw.interval_s <= 0) g_pl.cf.bw.interval_s = 21600;
        if (g_pl.cf.bw.timeout_s <= 0) g_pl.cf.bw.timeout_s = 10;
        if (g_pl.cf.bw.sample_mib <= 0) g_pl.cf.bw.sample_mib = 32;
        if (g_pl.cf.bw.confirmations <= 0) g_pl.cf.bw.confirmations = 2;
        if (g_pl.cf.bw.selected_interval_s <= 0) g_pl.cf.bw.selected_interval_s = 600;
    }
    memcpy(g_pl.in, in, sizeof g_pl.in);
    g_pl.kind = pc->proto->kind;
    if (g_pl.cf.interval_s <= 0) g_pl.cf.interval_s = POOL_INTERVAL_S;
    if (g_pl.cf.active < 1) g_pl.cf.active = 1;
    g_pl.n = g_pl.cf.active;
    if ((size_t)g_pl.n > pc->sel_n) {
        fprintf(stderr, PL_LOG_W "%d active nodes asked, %zu candidates — all of them are active\n",
                g_pl.cf.active, pc->sel_n);
        g_pl.n = (int)pc->sel_n;
    }
    if (g_pl.n < 1) g_pl.n = 1;
    struct pl_sel *sel = pl_sel_new(pc->sel, pc->sel_n);
    g_pl.slot = calloc((size_t)g_pl.cf.active, sizeof *g_pl.slot);
    if (!g_pl.slot || !sel) {
        free(sel);
        fprintf(stderr, PL_LOG_E "out of memory for node slots\n");
        return NULL;
    }
    sel->old = g_pl.sel;
    g_pl.sel = sel;
    g_pl.fb_cand = -1;
    uint64_t now = pl_now_ms();
    __atomic_store_n(&g_pl.idle, 0, __ATOMIC_RELAXED);
    __atomic_store_n(&g_pl.last_active_s, (uint32_t)(now / 1000ull), __ATOMIC_RELAXED);
    g_pl.idle_ref_s = 0;
    g_pl.outage_swept = 0;
    g_pl.lat_round_at = 0;
    g_pl.full_due = now + (uint64_t)g_pl.cf.interval_s * 1000ull;
    __atomic_store_n(&g_pl.bw_gen, 0, __ATOMIC_RELAXED);
    g_pl.bw_running = 0;
    g_pl.bw_mode = PL_BW_NONE;
    g_pl.bw_completed_full = 0;
    g_pl.bw_force = 0;
    g_pl.bw_tick = g_pl.cf.bw.enabled ? 1 : 0;
    g_pl.bw_last_run = 0;
    g_pl.bw_last_sel = 0;
    for (int i = 0; i < g_pl.cf.active; i++) {
        g_pl.slot[i].node = -1;
        g_pl.slot[i].retry = PL_RETRY_S;
        g_pl.slot[i].due = now;            /* an empty slot searches at once */
    }
    g_pl.slot[0].node = pc->first;
    g_pl.slot[0].up = 1;
    g_pl.slot[0].checked_at = g_pl.slot[0].took_at = now;
    g_pl.slot[0].due = pc->checked ? now + (uint64_t)pl_slot_iv_s() * 1000ull : now;
    if (pc->init_lat) {
        for (size_t k = 0; k < pc->sel_n; k++) {
            if (pc->init_lat[k] > 0) {
                pl_note_lat(pc->sel[k], 1, pc->init_lat[k], now);
                pl_qual_record_cand_locked(pc->sel[k], 1, pc->init_lat[k], now);
            } else if (pc->init_lat[k] < 0) {
                const struct pl_cand *r = pl_peek(pc->sel[k]);
                if (!r || !r->fails) pl_note(pc->sel[k], 0, now);
                pl_qual_record_cand_locked(pc->sel[k], 0, 0, now);
            }
        }
        for (int i = 1; i < g_pl.n; i++) {
            int c = -1;
            if (!pl_order_ex(sel->c, sel->n, i, -1, 0, now, &c, 1, NULL, 0, 1)) break;
            g_pl.slot[i].node = c;
            g_pl.slot[i].up = 1;
            g_pl.slot[i].checked_at = g_pl.slot[i].took_at = now;
            g_pl.slot[i].due = now + (uint64_t)pl_slot_iv_s() * 1000ull;
        }
        int has_empty = 0, has_untested = 0;
        for (int i = 0; i < g_pl.n; i++)
            if (g_pl.slot[i].node < 0) has_empty = 1;
        for (size_t k = 0; k < pc->sel_n; k++)
            if (!pl_taken(pc->sel[k], -1) && pc->init_lat[k] == 0) has_untested = 1;
        if (has_empty && !has_untested) {
            g_pl.outage_swept = 1;
            for (int i = 0; i < g_pl.n; i++)
                if (g_pl.slot[i].node < 0)
                    g_pl.slot[i].due = now + (uint64_t)pl_slot_iv_s() * 1000ull;
        }
    }

    g_pl_ops = *in0;
    g_pl_ops.sess_size = PL_HDR + sz;
    g_pl_ops.peer = pl_peer;
    g_pl_ops.describe = pl_describe;
    g_pl_ops.strerror = pl_strerror;
    g_pl_ops.why = any_why ? pl_why : NULL;
    g_pl_ops.connect = pl_connect;
    g_pl_ops.take = pl_take;
    g_pl_ops.close = pl_close;
    g_pl_ops.clear = pl_clear;
    g_pl_ops.fd = pl_fd;
    g_pl_ops.has_data = pl_has_data;
    g_pl_ops.flow_open = pl_flow_open;
    g_pl_ops.send = pl_send;
    g_pl_ops.room = pl_room;
    g_pl_ops.finish = any_finish ? pl_finish : NULL;
    g_pl_ops.due = any_due ? pl_due : NULL;
    g_pl_ops.up_write = any_up ? pl_up_write : NULL;
    g_pl_ops.dgram_frame = pl_dgram_frame;
    g_pl_ops.read = pl_read;
    g_pl_ops.deliver = pl_deliver;
    g_pl_ops.peer_of = pl_peer_of;
    g_pl_ops.match = pl_match;
    g_pl_ops.stale = pl_stale;
    g_pl_ops.lost = pl_lost;
    g_pl_ops.set_host = any_host ? pl_set_host : NULL;
    g_pl_ops.flow_open_on = pool_flow_open_on;
    if (alt_mux) {
        g_pl_mux = (struct dialer_mux){
            .host = pl_mux_host, .attach = pl_mux_attach, .event = pl_mux_event, .pass = pl_mux_pass,
            .cut = pl_mux_cut, .busy = pl_mux_busy, .shares = pl_mux_shares, .stop = pl_mux_stop,
            .dial = any_dial ? pl_mux_dial : NULL, .dropped = any_drop ? pl_mux_dropped : NULL,
        };
    } else if (in0->mux) {
        g_pl_mux = *in0->mux;
        g_pl_mux.attach = pl_mux_attach;
        g_pl_mux.dial = pl_mux_dial;
        g_pl_mux.cut = pl_mux_cut;
    }
    g_pl_ops.mux = in0->mux || alt_mux ? &g_pl_mux : NULL;

    /* The stack keeps the pointer until the process ends. */
    static struct dialer d;
    d.ops = &g_pl_ops;
    d.ctx = &g_pl;
    d.silence_s = pc->silence_s;
    return &d;
}

int pool_run(const struct tun_cfg *tc, const struct pool_cfg *pc, stack_ready_fn ready, void *arg) {
    const struct dialer *d = pool_setup(pc);
    if (!d) return 1;
    static struct pl_ready r;
    r.ready = ready;
    r.arg = arg;
    return stack_run(tc, d, pl_ready_cb, &r);
}

int pool_select(const int *c, size_t n) {
    struct pl_sel *sel = pl_sel_new(c, n);
    if (!sel) return -1;
    const char *gone[64];
    int ng = 0, drained = 0;
    uint64_t now = pl_now_ms();
    pthread_mutex_lock(&g_pl.mu);
    int sel_same = g_pl.sel && g_pl.sel->n == n &&
                   (!n || memcmp(g_pl.sel->c, c, n * sizeof c[0]) == 0);
    sel->old = g_pl.sel;
    g_pl.sel = sel;
    g_pl.fb_cand = -1;
    if (!sel_same) {
        g_pl.lat_round_at = 0;
        g_pl.full_due = now;
        g_pl.outage_swept = 0;
        if (sel->old) {
            for (size_t k = 0; k < sel->old->n; k++) {
                int oc = sel->old->c[k];
                if (pl_in(sel, oc)) continue;
                struct pl_cand *r = pl_peek(oc);
                if (r) memset(&r->qual, 0, sizeof r->qual);
            }
        }
        if (g_pl.cf.bw.enabled) {
            __atomic_add_fetch(&g_pl.bw_gen, 1, __ATOMIC_RELEASE);
            if (sel->old) {
                for (size_t k = 0; k < sel->old->n; k++) {
                    int oc = sel->old->c[k];
                    if (pl_in(sel, oc)) continue;
                    struct pl_cand *r = pl_peek(oc);
                    if (!r) continue;
                    r->bw_mbps = 0.0;
                    r->bw_peak = 0.0;
                    r->bw_at = 0;
                    r->bw_bytes = 0;
                    r->bw_good = 0;
                    r->bw_bad = 0;
                    r->bw_admitted = 0;
                    r->bw_429 = 0;
                    r->bw_why[0] = 0;
                }
            }
            g_pl.bw_last_run = 0;
            int any_bw = 0;
            for (size_t k = 0; k < n; k++) {
                const struct pl_cand *r = pl_peek(c[k]);
                if (r && r->bw_at) { any_bw = 1; break; }
            }
            if (!any_bw) g_pl.bw_completed_full = 0;
            g_pl.bw_tick = 1;
            pthread_cond_signal(&g_pl.bw_cv);
        }
    }
    for (size_t k = 0; k < n; k++) {
        if (!sel->old || !pl_in(sel->old, c[k])) {
            pl_note(c[k], 1, now);
            struct pl_cand *r = pl_peek(c[k]);
            if (r) memset(&r->qual, 0, sizeof r->qual);
        }
    }
    int want = (size_t)g_pl.cf.active < n ? g_pl.cf.active : (int)n;
    if (want > g_pl.n) g_pl.n = want;
    for (int i = 0; i < g_pl.n; i++) {
        struct pl_slot *sl = &g_pl.slot[i];
        if (sl->node >= 0 && !pl_in(sel, sl->node)) {
            if (ng < 64) gone[ng++] = g_pl.cf.proto->name(pl_node(sl->node));
            pl_drain(sl);
            drained++;
        }
        if (sl->node < 0 || !sl->up) {
            sl->retry = PL_RETRY_S;
            sl->due = sl->rot = now;
            sl->woke++;
            if (!sel_same || drained) sl->probe_now = 1;
        }
    }
    int reset_all = g_pl.cf.interrupt == POOL_INT_ALL;
    if (drained) g_pl.pub = 1;
    pthread_cond_signal(&g_pl.cv);
    pthread_mutex_unlock(&g_pl.mu);
    for (int k = 0; k < ng; k++)
        fprintf(stderr, reset_all
                ? PL_LOG_I "node %s left the list: its connections are reset\n"
                : PL_LOG_I "node %s left the list — its connections stay on it until they end\n",
                gone[k]);
    if (drained) stack_nodes_changed();
    return drained;
}

int pool_wake(const int *idx, size_t n) {
    pthread_mutex_lock(&g_pl.mu);
    uint64_t now = pl_now_ms();
    g_pl.outage_swept = 0;
    for (size_t k = 0; k < n; k++) pl_note(idx[k], 1, now);
    for (int i = 0; i < g_pl.n; i++) {
        struct pl_slot *sl = &g_pl.slot[i];
        if (sl->node >= 0 && sl->up) continue;
        sl->retry = PL_RETRY_S;
        sl->due = sl->rot = now;
        sl->woke++;
        sl->probe_now = 1;
    }
    pthread_cond_signal(&g_pl.cv);
    pthread_mutex_unlock(&g_pl.mu);
    return 0;
}
