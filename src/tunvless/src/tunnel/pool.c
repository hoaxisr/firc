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
#include "pool_bw.h"
#include "pool_qual.h"
#include "../control.h"
#include "transport.h"
#include "xconn.h"
#include "osrand.h"
#include "tstack.h"
#include "svcurl.h"

#ifndef GRND_NONBLOCK
#define GRND_NONBLOCK 0x0001
#endif

#define PL_LOG_W "tunvless[warn]: "
#define PL_LOG_I "tunvless[info]: "
#define PL_LOG_E "tunvless[error]: "
#define PL_LOG_D "tunvless[debug]: "

#define PL_CONFIRM_S   3
#define PL_RETRY_S     15
#define PL_RETRY_MAX_S 30
#define PL_STREAK      3
#define PL_UNPROVEN    2
#define PL_TIMEOUT_S        8
#define PL_TIMEOUT6_S       4
#define PL_GAP6             10
#define PL_SEL_CONFIRM_S    1
#define PL_SEL_FALLBACK_MAX 3
#define PL_LOST_GAP_MS 5000
#define PL_LAT_ROUND_MAX  8
#define PL_LAT_ROUND_DEAD 2
#define PL_DRAINED 8
#define PL_BACK_S      300
#define PL_BACK_MAX_S  1800
#define PL_EXTRA_S     300
#define PL_HOLD_MS     1800000ull
#define PL_NEXT_FB       (-2)
#define PL_NEXT_SVC      (-3)
#define PL_NEXT_LAT      (-4)
#define PL_NEXT_LAT_DONE (-5)
#define PL_NEXT_LMV      (-6)
#define PL_NEXT_ESC      (-7)
#define PL_NEXT_HAND     (-8)
#define PL_CUT_NONE      0u
#define PL_CUT_TCP_QUIC  1u
#define PL_CUT_ALL       2u
enum { PL_MOVE_DRAIN = 0, PL_MOVE_DEGRADED = 1, PL_MOVE_SVC = 2 };
#define PL_SVC_S         300
#define PL_SVC_HOLD_MS   60000ull
#define PL_NET_GAP_MS    30000ull

/* The pool's session header; the protocol's session follows at PL_HDR. */
struct pl_sess {
    const void *node;           /* the connection's node; NULL — a spare not yet anybody's */
    unsigned gen;               /* the slot's generation when the node was chosen */
    int slot;                   /* -1 — none */
    int index;
    uint8_t udp, opened;        /* flow_open was called with k */
    uint8_t pinned;
    uint8_t kind;
    uint8_t quic;
    struct flow_key k;
};
#define PL_HDR 96
_Static_assert(sizeof(struct pl_sess) <= PL_HDR, "pool session header larger than PL_HDR");
#define INNER(s) ((void *)((unsigned char *)(s) + PL_HDR))
#define CINNER(s) ((const void *)((const unsigned char *)(s) + PL_HDR))
#define PL_K(s) ((s)->kind < POOL_KINDS && g_pl.in[(s)->kind] ? (s)->kind : 0)

struct pl_slot {
    int node;
    int up;
    unsigned gen;
    int fails;
    int streak;
    int unproven;
    int kick;
    int lost;
    uint64_t due;
    uint64_t retry;
    uint64_t checked_at;
    unsigned drained[PL_DRAINED];
    unsigned drained_n;
    int v6;
    int skip6;
    uint64_t v6_at;
    uint8_t probe_now;
    unsigned woke;
    uint64_t rot;
    uint64_t took_at;
    int by_move;
    uint64_t svc_due;
    uint8_t svc_next;
    uint16_t svc_doubt;
    uint8_t esc_want;
    unsigned esc_want_gen;
    uint32_t sw_id;
    unsigned sw_gen, sw_woke;
    const struct pl_sel *sw_sel;
    size_t sw_n;
};

struct pl_sel { struct pl_sel *old; size_t n; int c[]; };

struct pl_cand {
    uint32_t fails, strikes;
    uint64_t next, last, bar_until, svc_at;
    uint16_t svc_pass, svc_known;
    int latency_ms;
    uint64_t lat_at;
    struct pl_qual qual;
    uint32_t swept;
};

struct pl_move {
    int slot, old_node, new_node;
};

struct pl_lmv {
    int slot, old, cand;
    unsigned gen;
    const struct pl_sel *sel;
    unsigned cut;
    int by_bw;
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
    int n;
    unsigned rr;
    int said_up;
    int pub;
    char why[256];
    char sig[1024];
    uint64_t sig6;
    int any_v6;
    int v6_retry;
    int *down;
    size_t down_n, down_cap;
    unsigned net_gen;
    uint64_t net_at;
    int net_late;
    struct pl_cand *cand;
    size_t cand_n;
    const struct pl_sel *fb_sel;
    int fb_cand, fb_slot;
    unsigned fb_gen;
    uint64_t fb_at;
    int fb_stage, fb_v6;
    uint16_t fb_ask, fb_left;
    int hand;
    int svc_n;
    int svc_s;
    uint16_t svc_seen, svc_said, svc_ok, svc_wait;
    uint64_t svc_retry_at;
    uint64_t svc_bad_at[SVC_MAX];
    struct svc_url svc[SVC_MAX];
    uint32_t last_active_s;
    uint32_t idle;
    uint32_t idle_ref_s;
    uint8_t outage_swept;
    uint32_t sw_seq;
    uint64_t lat_force_at;
    uint64_t lat_round_at;
    uint8_t lat_round_n, lat_round_dead;
    uint64_t lat_span_ms;
    uint64_t full_due;
    uint8_t lmv_on;
    struct pl_lmv lmv;
    uint8_t esc_on;
    int esc_slot, esc_node, esc_cand, esc_stage, esc_n, esc_fit_eq, esc_fit_want;
    unsigned esc_gen;
    const struct pl_sel *esc_sel;
    uint64_t esc_at;
    int esc_tried[PL_SEL_FALLBACK_MAX];
    uint8_t esc_st[PL_SEL_FALLBACK_MAX];
} g_pl = { .mu = PTHREAD_MUTEX_INITIALIZER };

static const void *pl_node(int i) {
    return g_pl.cf.node(i);
}

static uint64_t g_pl_clock_ms;
static uint64_t g_pl_sel_confirm_ms = (uint64_t)PL_SEL_CONFIRM_S * 1000ull;

static int pl_probe_timeout_s(void) {
    if (g_pl.cf.probe_timeout_s > 0) return g_pl.cf.probe_timeout_s;
    return g_pl.cf.select == POOL_SELECT_LATENCY ? POOL_LAT_TIMEOUT_S : PL_TIMEOUT_S;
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

static int pl_bump_active_s(uint32_t s) {
    uint32_t prev = __atomic_load_n(&g_pl.last_active_s, __ATOMIC_RELAXED);
    while (s > prev) {
        if (__atomic_compare_exchange_n(&g_pl.last_active_s, &prev, s, 0,
                                        __ATOMIC_SEQ_CST, __ATOMIC_RELAXED))
            return 1;
    }
    return 0;
}

static void pl_touch_locked(uint64_t now) {
    pl_bump_active_s((uint32_t)(now / 1000ull));
    if (!__atomic_load_n(&g_pl.idle, __ATOMIC_RELAXED)) return;
    __atomic_store_n(&g_pl.idle, 0, __ATOMIC_RELEASE);
    uint64_t iv_ms = (uint64_t)g_pl.cf.interval_s * 1000ull;
    uint64_t ref_ms = (uint64_t)g_pl.idle_ref_s * 1000ull;
    int stale = now >= ref_ms + iv_ms;
    for (int i = 0; i < g_pl.n; i++) {
        struct pl_slot *sl = &g_pl.slot[i];
        if (sl->node < 0 || !sl->up) {
            sl->due = now;
            sl->probe_now = 1;
            continue;
        }
        if (sl->fails) continue;
        if (stale) {
            sl->due = now;
            sl->probe_now = 1;
        } else {
            uint64_t next = sl->checked_at + (uint64_t)pl_slot_iv_s() * 1000ull;
            sl->due = next < now ? now : next;
        }
    }
    if (stale && g_pl.cf.select == POOL_SELECT_LATENCY) {
        g_pl.full_due = now;
        g_pl.lat_round_at = 0;
        g_pl.outage_swept = 0;
    }
    pthread_cond_signal(&g_pl.cv);
    pool_bw_signal_locked();
}

static int pl_enter_idle_locked(uint64_t now) {
    if (g_pl.cf.idle_timeout_s <= 0) return 0;
    int was_idle = __atomic_load_n(&g_pl.idle, __ATOMIC_RELAXED);
    if (!was_idle && !pl_is_idle_locked(now)) return 0;
    __atomic_store_n(&g_pl.idle, 1, __ATOMIC_SEQ_CST);
    uint32_t last = __atomic_load_n(&g_pl.last_active_s, __ATOMIC_SEQ_CST);
    if (!pl_is_idle_s((uint32_t)(now / 1000ull), last)) {
        if (was_idle) pl_touch_locked(now);
        else __atomic_store_n(&g_pl.idle, 0, __ATOMIC_RELEASE);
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
    if (pl_bump_active_s(s)) {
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

static void pl_activity_cb(const void *ctx) {
    (void)ctx;
    pl_activity();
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

enum { PL_V6 = 1, PL_UDP_NAME = 2 };

static const struct dialer_ops *pl_ops_of(const void *node);

static int pl_fits(const struct pl_slot *sl, int need) {
    return sl->node >= 0 && sl->up && (!(need & PL_V6) || sl->v6) &&
           (!(need & PL_UDP_NAME) || !(pl_ops_of(pl_node(sl->node))->caps & DC_NO_UDP_NAME));
}

static int pl_fit_tier(int c);

static int pl_usable(int i, int need, int fit) {
    const struct pl_slot *sl = &g_pl.slot[i];
    return pl_fits(sl, need) && (!fit || !pl_fit_tier(sl->node));
}

static int pl_pick_for(const struct flow_key *k, int need) {
    int live[64], nl = 0, any = -1, fit = 0;
    for (int i = 0; g_pl.svc_n && !fit && i < g_pl.n; i++)
        fit = pl_fits(&g_pl.slot[i], need) && !pl_fit_tier(g_pl.slot[i].node);
    for (int i = 0; i < g_pl.n; i++) {
        if (g_pl.slot[i].node < 0) continue;
        if (any < 0 && !(need & PL_V6)) any = i;
        if (pl_usable(i, need, fit) && nl < (int)(sizeof live / sizeof live[0])) live[nl++] = i;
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
        if (pl_usable((at + d) % g_pl.n, need, fit)) return (at + d) % g_pl.n;
    return any;
}

static int pl_pick(const struct flow_key *k) { return pl_pick_for(k, k && k->v6 ? PL_V6 : 0); }

static void pl_bind(struct pl_sess *s, int slot) {
    s->slot = slot;
    s->index = slot >= 0 ? g_pl.slot[slot].node : -1;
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
static void pl_publish_active(void) {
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

static void pl_svc_report(void);

static void pl_publish(void) {
    pl_publish_active();
    pl_svc_report();
}

/* ---- health: checks --------------------------------------------------------------------- */

static __thread struct ck g_pl_fail;

static void pl_checked(int node, int ok, int hs, int ttfb, const char *why, const struct ck *ck, int hand) {
    if (!ok) g_pl_fail = ck ? *ck : (struct ck){ 0 };
    ctl_emit_check_as(g_pl.cf.proto->name(pl_node(node)), node, ok, hs, ttfb, why, ck, hand);
}

static void pl_unreached(int node, int err) {
    struct ck k;
    tr_dial_ck(err, &k);
    const char *t = tr_dial_strerror(err);
    pl_checked(node, 0, -1, -1, t ? t : "no TCP answer", &k, 0);
}

static int pl_probe_timed(int node, char *why, size_t n, int *ttfb_out) {
    int hs = -1, ttfb = -1;
    why[0] = 0;
    struct ck k;
    int rc = ck_probe(g_pl.cf.proto->probe, pl_node(node), pl_probe_timeout_s(), why, n, &hs, &ttfb, &k);
    if (ttfb_out) *ttfb_out = ttfb;
    pl_checked(node, rc == 0, rc == 0 ? hs : -1, rc == 0 ? ttfb : -1, why, &k, 0);
    return rc;
}

static void pl_probe6(int i, int node, unsigned gen) {
    if (!g_pl.cf.proto->probe6) return;
    char why[256];
    int ok = g_pl.cf.proto->probe6(pl_node(node), PL_TIMEOUT6_S, why, sizeof why) == 0;
    pthread_mutex_lock(&g_pl.mu);
    struct pl_slot *sl = &g_pl.slot[i];
    int cur = sl->gen == gen, was = sl->v6;
    if (cur) {
        sl->v6 = ok;
        sl->v6_at = pl_ts(pl_now_ms());
        sl->skip6 = PL_GAP6 - 1;
    }
    pthread_mutex_unlock(&g_pl.mu);
    if (!cur) return;
    if (ok && !was)
        fprintf(stderr, PL_LOG_I "node %s carries IPv6\n", g_pl.cf.proto->name(pl_node(node)));
    else if (!ok && was)
        fprintf(stderr, PL_LOG_I "node %s no longer carries IPv6: %s\n", g_pl.cf.proto->name(pl_node(node)), why);
    pl_publish();
}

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
    if (!sl->unproven) sl->retry = PL_RETRY_S;
    sl->checked_at = sl->took_at = pl_now_ms();
    sl->by_move = 0;
    sl->due = sl->checked_at + (uint64_t)pl_slot_iv_s() * 1000ull;
    sl->svc_due = sl->checked_at;
    sl->svc_next = 0;
    sl->svc_doubt = 0;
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

static uint16_t pl_svc_failed(int c) {
    const struct pl_cand *r = g_pl.svc_n ? pl_peek(c) : NULL;
    return r ? (uint16_t)(r->svc_known & ~r->svc_pass & ((1u << g_pl.svc_n) - 1u)) : 0;
}

static int pl_fit_tier(int c) { return __builtin_popcount(pl_svc_failed(c)); }

static uint64_t pl_svc_ms(void) { return (uint64_t)(g_pl.svc_s > 0 ? g_pl.svc_s : PL_SVC_S) * 1000ull; }

static void pl_svc_note(int c, int k, int pass) {
    struct pl_cand *r = pl_rec(c);
    if (!r) return;
    uint16_t bit = (uint16_t)(1u << k);
    r->svc_known |= bit;
    if (pass) r->svc_pass |= bit;
    else r->svc_pass &= (uint16_t)~bit;
}

static void pl_svc_copy(int k, struct svc_url *u) {
    *u = g_pl.svc[k];
    u->t.host = u->host;
    u->t.path = u->path;
}

static int pl_svc_same(int k, const struct svc_url *u) {
    return k < g_pl.svc_n && !strcmp(g_pl.svc[k].url, u->url);
}

static uint64_t pl_backoff_ms(uint32_t fails) {
    uint64_t s = PL_BACK_S;
    for (uint32_t k = 1; k < fails && s < PL_BACK_MAX_S; k++) s *= 2;
    return (s < PL_BACK_MAX_S ? s : PL_BACK_MAX_S) * 1000ull;
}

static int pl_cand_reachable_locked(int c) {
    const struct pl_cand *r = pl_peek(c);
    return r && !r->fails && r->lat_at > 0;
}

static int pl_cand_unstable_locked(int c) {
    const struct pl_cand *r = pl_peek(c);
    return r && r->qual.unstable;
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
    pl_mark_down(c);
}

static void pl_note_net(int c, int ok, uint64_t now, unsigned net_gen) {
    pl_note(c, ok, now);
    struct pl_cand *r = ok || net_gen == g_pl.net_gen ? NULL : pl_peek(c);
    if (r) r->next = pl_now_ms();
}

static void pl_note_lat_net(int c, int ok, int ttfb, uint64_t now, unsigned net_gen) {
    if (!ok) {
        pl_note_net(c, 0, now, net_gen);
        return;
    }
    struct pl_cand *r = pl_rec(c);
    int was_dead = !r || r->fails > 0 || !r->lat_at;
    pl_note(c, 1, now);
    if (r) {
        r->latency_ms = ttfb > 0 ? ttfb : 1;
        r->lat_at = pl_ts(now);
    }
    if (was_dead) {
        g_pl.outage_swept = 0;
        pool_bw_tick_locked();
    }
}

static void pl_qual_record_cand_locked(int c, int ok, int ttfb, uint64_t now) {
    struct pl_cand *r = pl_rec(c);
    if (!r) return;
    if (r->qual.last_at && r->qual.last_at < g_pl.lat_force_at) memset(&r->qual, 0, sizeof r->qual);
    if (ok && pool_bw_loaded_locked(now - (uint64_t)(ttfb > 0 ? ttfb : 0))) return;
    pl_qual_record(&r->qual, ok, ttfb > 0 ? ttfb : 1, pl_ts(now),
                   pl_probe_timeout_s() * 1000, g_pl.cf.tolerance_ms);
}

static int pl_sel_eq(const struct pl_sel *a, const struct pl_sel *b) {
    if (!a || !b || a->n != b->n) return 0;
    for (size_t i = 0; i < a->n; i++)
        if (a->c[i] != b->c[i]) return 0;
    return 1;
}

struct pl_key { uint64_t tier, last; int svc, bw_tier; uint64_t bw_ord; int qtier, score; size_t at; };

static int pl_key_lt(const struct pl_key *a, const struct pl_key *b) {
    if (a->tier != b->tier) return a->tier < b->tier;
    if (a->last != b->last) return a->last < b->last;
    if (a->svc != b->svc) return a->svc < b->svc;
    if (a->bw_tier != b->bw_tier) return a->bw_tier < b->bw_tier;
    if (a->bw_ord != b->bw_ord) return a->bw_ord < b->bw_ord;
    if (a->qtier != b->qtier) return a->qtier < b->qtier;
    if (a->score != b->score) return a->score < b->score;
    return a->at < b->at;
}

struct pl_tried {
    int n;
    int node[PL_SEL_FALLBACK_MAX];
    uint8_t st[PL_SEL_FALLBACK_MAX];
    uint32_t sweep;
};

static int pl_tried_st(const struct pl_tried *t, int c) {
    for (int k = 0; k < t->n; k++)
        if (t->node[k] == c) return t->st[k];
    const struct pl_cand *r = t->sweep ? pl_peek(c) : NULL;
    return r && r->swept == t->sweep;
}

static size_t pl_order_ex(const int *sel, size_t n, int self, int prev, int down, uint64_t now,
                          int *out, size_t k, const struct pl_tried *tried, uint8_t allow_state,
                          int use_lat, int fit_eq, int fit_want) {
    struct pl_key after = { 0, 0, 0, 0, 0, 0, 0, 0 };
    struct pool_bw_corridor cor;
    memset(&cor, 0, sizeof cor);
    if (use_lat && !down && g_pl.cf.bw.enabled)
        pool_bw_corridor_locked(now, &cor);
    size_t m = 0;
    while (m < k) {
        struct pl_key best = { 0, 0, 0, 0, 0, 0, 0, 0 };
        int found = 0;
        for (size_t j = 0; j < n; j++) {
            int c = sel[j];
            if (c == prev || pl_taken(c, self)) continue;
            if (tried) {
                int st = pl_tried_st(tried, c);
                if (allow_state == 0 && st != 0) continue;
                if (allow_state == 1 && st == 1) continue;
                if (allow_state == 2 && st != 2) continue;
            }
            if (fit_eq && pl_fit_tier(c) != fit_want) continue;
            const struct pl_cand *r = pl_peek(c);
            int failed = r && r->fails;
            if (!down && failed && now < r->next) continue;
            int live = r && !r->fails && r->lat_at > 0;
            if (use_lat && !down && !live) continue;
            int bw_tier = 0;
            uint64_t bw_ord = 0;
            if (cor.active) pool_bw_order_key_locked(c, now, &cor, &bw_tier, &bw_ord);
            int qtier = !use_lat ? 0 : live ? (r->qual.unstable ? 1 : 0) : 2;
            int score = use_lat && live ? pl_qual_score(&r->qual, r->latency_ms) : INT_MAX;
            struct pl_key key = {
                (uint64_t)(down && failed),
                down && failed ? r->last : 0,
                pl_fit_tier(c),
                bw_tier,
                bw_ord,
                qtier,
                score,
                j,
            };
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
    return pl_order_ex(sel, n, self, prev, down, now, out, k, NULL, 3, 0, 0, 0);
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
    if (ok) pl_unmark_down(c);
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

static unsigned pl_gen_tag(unsigned gen) {
    return (gen + 1u) & 0x3fffffffu;
}

static unsigned pl_cut_for(int why) {
    if (g_pl.cf.interrupt == POOL_INT_OFF) return PL_CUT_NONE;
    if (g_pl.cf.interrupt == POOL_INT_ALL) return PL_CUT_ALL;
    if (why == PL_MOVE_SVC) return PL_CUT_TCP_QUIC;
    return why == PL_MOVE_DEGRADED && g_pl.cf.interrupt == POOL_INT_DEGRADED ? PL_CUT_TCP_QUIC : PL_CUT_NONE;
}

static int pl_move_is_degraded_locked(int old_c, int new_c, uint64_t now) {
    if (old_c < 0 || new_c < 0) return 0;
    if (pool_bw_is_speed_degraded_locked(old_c, now)) return 1;
    const struct pl_cand *r = pl_peek(old_c);
    return r && pl_qual_severely_unstable(&r->qual) && !pl_cand_unstable_locked(new_c);
}

static unsigned pl_move_cut_locked(int old_c, int new_c, uint64_t now) {
    return pl_cut_for(pl_move_is_degraded_locked(old_c, new_c, now) ? PL_MOVE_DEGRADED : PL_MOVE_DRAIN);
}

static void pl_hand_as(struct pl_slot *sl, int node, unsigned cut) {
    unsigned tag = pl_gen_tag(sl->gen);
    __atomic_store_n(&sl->drained[sl->drained_n++ % PL_DRAINED], (tag << 2) | (cut & 3u), __ATOMIC_RELAXED);
    sl->node = node;
    sl->up = sl->v6 = 0;
    sl->fails = sl->streak = sl->kick = sl->lost = 0;
    __atomic_add_fetch(&sl->gen, 1, __ATOMIC_RELEASE);
}

static void pl_hand(struct pl_slot *sl, int node) { pl_hand_as(sl, node, pl_cut_for(PL_MOVE_DRAIN)); }

static void pl_hand_cut(struct pl_slot *sl, int node) { pl_hand_as(sl, node, pl_cut_for(PL_MOVE_SVC)); }

static void pl_drain(struct pl_slot *sl) { pl_hand(sl, -1); }

static void pl_node_back(int c) {
    pthread_mutex_lock(&g_pl.mu);
    int again = pl_unmark_down(c);
    pthread_mutex_unlock(&g_pl.mu);
    if (!again) return;
    fprintf(stderr, PL_LOG_I "node %s answers again\n", g_pl.cf.proto->name(pl_node(c)));
    ctl_emit_node_up(g_pl.cf.proto->name(pl_node(c)), c);
}

static void pl_rebal_swap_locked(int i, int new_c, int v6, unsigned cut, struct pl_move *mv) {
    struct pl_slot *sl = &g_pl.slot[i];
    mv->slot = i;
    mv->old_node = sl->node;
    mv->new_node = new_c;
    pl_hand_as(sl, new_c, cut);
    sl->unproven = 0;
    pl_slot_alive(sl);
    sl->skip6 = 0;
    sl->v6_at = 0;
    if (!g_pl.cf.proto->probe6) return;
    sl->v6 = v6;
    sl->skip6 = PL_GAP6 - 1;
    sl->v6_at = pl_ts(sl->checked_at);
}

static void pl_finish_move(const struct pl_move *mv, const char *how) {
    fprintf(stderr, PL_LOG_I "node %s %s %s; switching slot %d\n", g_pl.cf.proto->name(pl_node(mv->new_node)),
            how, g_pl.cf.proto->name(pl_node(mv->old_node)), mv->slot + 1);
    stack_nodes_changed();
    pl_publish();
}

static int pl_has_live_free_locked(int i) {
    for (size_t k = 0; k < g_pl.sel->n; k++) {
        int c = g_pl.sel->c[k];
        if (c != g_pl.slot[i].node && !pl_taken(c, i) && pl_cand_reachable_locked(c)) return 1;
    }
    return 0;
}

static int pl_has_stable_free_locked(int orig_node) {
    int want_fit = g_pl.svc_n > 0 ? pl_fit_tier(orig_node) : 0;
    for (size_t k = 0; k < g_pl.sel->n; k++) {
        int c = g_pl.sel->c[k];
        if (c == orig_node || pl_taken(c, -1)) continue;
        if (g_pl.svc_n > 0 && pl_fit_tier(c) != want_fit) continue;
        if (pl_cand_reachable_locked(c) && !pl_cand_unstable_locked(c)) return 1;
    }
    return 0;
}

static uint64_t pl_lat_round_ms(void) {
    return (uint64_t)g_pl.cf.interval_s * 1000ull + g_pl.lat_span_ms;
}

static uint64_t pl_lat_age_ms_locked(void) {
    size_t live = 0, dead = 0;
    for (size_t k = 0; g_pl.sel && k < g_pl.sel->n; k++) {
        int c = g_pl.sel->c[k];
        if (pl_taken(c, -1)) continue;
        const struct pl_cand *r = pl_peek(c);
        if (r && r->fails) dead++;
        else live++;
    }
    size_t per = dead ? PL_LAT_ROUND_MAX - 1 : PL_LAT_ROUND_MAX;
    uint64_t m = (live + per - 1) / per + 1;
    return pl_lat_round_ms() * (m < 2 ? 2 : m);
}

static int pl_lat_rebalance_locked(uint64_t now, struct pl_move *mv) {
    if (g_pl.fb_cand >= 0 || !g_pl.sel) return 0;
    uint64_t max_age = pl_lat_age_ms_locked(), force = g_pl.lat_force_at;
    int pick_slot = -1, pick_c = -1, pick_bt = -1, pick_wt = 3, pick_bsc = INT_MAX, pick_wsc = -1;
    for (int i = 0; i < g_pl.n; i++) {
        const struct pl_slot *sl = &g_pl.slot[i];
        if (sl->node < 0 || !sl->up) continue;
        int sc_node = sl->node;
        const struct pl_cand *own = pl_peek(sc_node);
        if (own && own->lat_at && own->lat_at < force) continue;
        int wt = pl_cand_reachable_locked(sc_node) ? (pl_cand_unstable_locked(sc_node) ? 1 : 2) : 0;
        const struct pl_cand *wr = pl_peek(sc_node);
        int wsc = wt ? pl_qual_score(&wr->qual, wr->latency_ms) : INT_MAX;
        int want_fit = g_pl.svc_n > 0 ? pl_fit_tier(sc_node) : 0;
        int bc = -1, bt = 0, bsc = INT_MAX;
        for (size_t k = 0; k < g_pl.sel->n; k++) {
            int c = g_pl.sel->c[k];
            if (pl_taken(c, -1) || !pl_cand_reachable_locked(c)) continue;
            if (g_pl.svc_n > 0 && pl_fit_tier(c) != want_fit) continue;
            const struct pl_cand *r = pl_peek(c);
            if (!r->lat_at || r->lat_at < force || now < r->lat_at || now - r->lat_at > max_age) continue;
            int t = r->qual.unstable ? 1 : 2;
            int sc = pl_qual_score(&r->qual, r->latency_ms);
            if (bc < 0 || t > bt || (t == bt && sc < bsc)) {
                bc = c;
                bt = t;
                bsc = sc;
            }
        }
        if (bc < 0 || bt < wt) continue;
        if (bt == wt) {
            int margin = g_pl.cf.tolerance_ms;
            if (bt == 1 && bsc / 2 > margin) margin = bsc / 2;
            if (bsc + margin >= wsc) continue;
        }
        if (pick_slot < 0 || wt < pick_wt || (wt == pick_wt && wsc > pick_wsc) ||
            (wt == pick_wt && wsc == pick_wsc && (bt > pick_bt || (bt == pick_bt && bsc < pick_bsc)))) {
            pick_slot = i;
            pick_c = bc;
            pick_bt = bt;
            pick_wt = wt;
            pick_bsc = bsc;
            pick_wsc = wsc;
        }
    }
    if (pick_slot < 0) return 0;
    mv->slot = pick_slot;
    mv->old_node = g_pl.slot[pick_slot].node;
    mv->new_node = pick_c;
    return 1;
}

static int pl_lmv_arm_locked(uint64_t now) {
    struct pl_move mv = { 0 };
    int rc = pool_bw_pick_locked(now, &mv.slot, &mv.new_node);
    int on = rc == POOL_BW_MOVE;
    if (on) mv.old_node = g_pl.slot[mv.slot].node;
    else if (rc != POOL_BW_WAIT)
        on = pl_lat_rebalance_locked(now, &mv) &&
             (rc == POOL_BW_LATENCY || pool_bw_yields_locked(mv.old_node, mv.new_node, now));
    g_pl.lmv_on = (uint8_t)on;
    if (on)
        g_pl.lmv = (struct pl_lmv){ mv.slot, mv.old_node, mv.new_node, g_pl.slot[mv.slot].gen, g_pl.sel,
                                    pl_move_cut_locked(mv.old_node, mv.new_node, now), rc == POOL_BW_MOVE };
    return on;
}

static int pl_lmv_wanted_locked(const struct pl_lmv *m, uint64_t now) {
    int slot, cand, rc = pool_bw_pick_locked(now, &slot, &cand);
    if (m->by_bw) return rc == POOL_BW_MOVE && slot == m->slot && cand == m->cand;
    return rc == POOL_BW_LATENCY || (rc == POOL_BW_STAY && pool_bw_yields_locked(m->old, m->cand, now));
}

static void pl_lat_move(void) {
    char why[256];
    pthread_mutex_lock(&g_pl.mu);
    struct pl_lmv m = g_pl.lmv;
    pthread_mutex_unlock(&g_pl.mu);
    int v6 = g_pl.cf.proto->probe6 && g_pl.cf.proto->probe6(pl_node(m.cand), PL_TIMEOUT6_S, why, sizeof why) == 0;
    struct pl_move mv;
    pthread_mutex_lock(&g_pl.mu);
    const struct pl_slot *sl = &g_pl.slot[m.slot];
    int ok = g_pl.sel == m.sel && sl->gen == m.gen && sl->node == m.old && !pl_taken(m.cand, -1) &&
             pl_lmv_wanted_locked(&m, pl_now_ms());
    if (ok) pl_rebal_swap_locked(m.slot, m.cand, v6, m.cut, &mv);
    pthread_mutex_unlock(&g_pl.mu);
    if (ok) pl_finish_move(&mv, m.by_bw ? "ranks by speed above" : "is faster than");
}

static void pl_refill_commit_locked(int i, int prev, int c, int do_probe6, int clear_outage) {
    struct pl_slot *sl = &g_pl.slot[i];
    sl->node = c;
    __atomic_add_fetch(&sl->gen, 1, __ATOMIC_RELEASE);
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

static int pl_sweep_end_locked(int i, unsigned gen, unsigned woke, const struct pl_sel *sel) {
    struct pl_slot *sl = &g_pl.slot[i];
    if (sl->gen != gen || g_pl.sel != sel || sl->woke != woke) {
        pthread_mutex_unlock(&g_pl.mu);
        return 0;
    }
    sl->sw_id = 0;
    uint64_t end_now = pl_now_ms();
    int none_up = pl_none_up();
    g_pl.outage_swept = 1;
    g_pl.lat_round_at = 0;
    g_pl.full_due = end_now + (uint64_t)g_pl.cf.interval_s * 1000ull;
    uint64_t sdue = end_now + (uint64_t)g_pl.cf.selected_check_interval_s * 1000ull;
    sl->due = sdue < g_pl.full_due ? sdue : g_pl.full_due;
    int pause_s = (int)((g_pl.full_due - end_now + 999ull) / 1000ull);
    if (!none_up) pool_bw_tick_locked();
    pthread_mutex_unlock(&g_pl.mu);
    pl_publish();
    if (none_up) ctl_emit_no_node(pause_s);
    return 0;
}

static size_t pl_sweep_pick_locked(int i, int prev, const struct pl_sel *sel, int *out, size_t k) {
    const struct pl_slot *sl = &g_pl.slot[i];
    if (sl->sw_n >= sel->n) return 0;
    struct pl_tried t = { .sweep = sl->sw_id };
    return pl_order_ex(sel->c, sel->n, i, prev, 1, pl_now_ms(), out, k, &t, 0, 0, 0, 0);
}

static int pl_sweep_step(int i, int prev, unsigned gen, unsigned woke, const struct pl_sel *sel, size_t lim) {
    char why[256];
    int batch[POOL_WALK_DOWN];
    pthread_mutex_lock(&g_pl.mu);
    struct pl_slot *sl = &g_pl.slot[i];
    if (sl->gen != gen || g_pl.sel != sel || sl->woke != woke) {
        pthread_mutex_unlock(&g_pl.mu);
        return 0;
    }
    size_t bm = pl_sweep_pick_locked(i, prev, sel, batch, lim);
    for (size_t b = 0; b < bm; b++) {
        struct pl_cand *r = pl_rec(batch[b]);
        if (r) r->swept = sl->sw_id;
    }
    sl->sw_n += bm;
    unsigned bgen = g_pl.net_gen;
    pthread_mutex_unlock(&g_pl.mu);

    char ok[POOL_WALK_DOWN];
    int err[POOL_WALK_DOWN] = { 0 };
    memset(ok, 1, sizeof ok);
    if (bm && g_pl.cf.proto->reach) {
        const void *nd[POOL_WALK_DOWN];
        for (size_t b = 0; b < bm; b++) nd[b] = pl_node(batch[b]);
        if (pool_reach_some(g_pl.cf.proto, nd, bm, pl_reach_ms(), ok, err) < 0) memset(ok, 1, sizeof ok);
    }
    for (size_t b = 0; b < bm; b++) {
        int c = batch[b];
        pthread_mutex_lock(&g_pl.mu);
        int moved = g_pl.sel != sel || sl->gen != gen || sl->woke != woke;
        int busy = c == prev || pl_taken(c, i);
        unsigned pgen = g_pl.net_gen;
        pthread_mutex_unlock(&g_pl.mu);
        if (moved) return 0;
        if (busy) continue;
        if (!ok[b]) {
            pthread_mutex_lock(&g_pl.mu);
            if (g_pl.sel == sel) {
                uint64_t pnow = pl_now_ms();
                pl_note_lat_net(c, 0, 0, pnow, bgen);
                pl_qual_record_cand_locked(c, 0, 0, pnow);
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
            return 0;
        }
        uint64_t pnow = pl_now_ms();
        pl_note_lat_net(c, rc == 0, ttfb, pnow, pgen);
        pl_qual_record_cand_locked(c, rc == 0, ttfb, pnow);
        if (rc == 0) {
            if (sl->gen != gen) {
                pthread_mutex_unlock(&g_pl.mu);
                return 0;
            }
            if (pl_taken(c, i) || !pl_in(g_pl.sel, c)) {
                pthread_mutex_unlock(&g_pl.mu);
                continue;
            }
            sl->sw_id = 0;
            pl_refill_commit_locked(i, prev, c, 1, 1);
            return 1;
        }
        pthread_mutex_unlock(&g_pl.mu);
        if (!g_pl.why[0]) snprintf(g_pl.why, sizeof g_pl.why, "%s", why);
        pl_publish();
    }

    pthread_mutex_lock(&g_pl.mu);
    if (sl->gen == gen && g_pl.sel == sel && sl->woke == woke) {
        int next = -1;
        if (pl_sweep_pick_locked(i, prev, sel, &next, 1)) {
            sl->due = pl_now_ms() + 1;
            pthread_mutex_unlock(&g_pl.mu);
            return 0;
        }
    }
    return pl_sweep_end_locked(i, gen, woke, sel);
}

static void pl_tried_add(struct pl_tried *t, int c, uint8_t st) {
    for (int k = 0; k < t->n; k++)
        if (t->node[k] == c) {
            t->st[k] = st;
            return;
        }
    if (t->n < PL_SEL_FALLBACK_MAX) {
        t->node[t->n] = c;
        t->st[t->n++] = st;
    }
}

static int pl_refill_split(int i, int own, int had_live) {
    char why[256];
    pthread_mutex_lock(&g_pl.mu);
    struct pl_slot *sl = &g_pl.slot[i];
    int prev = sl->node;
    unsigned gen = sl->gen, woke = sl->woke, net_gen = g_pl.net_gen;
    const struct pl_sel *sel = g_pl.sel;
    int going = sl->sw_id && sl->sw_gen == gen && sl->sw_woke == woke && sl->sw_sel == sel;
    if (!going) sl->sw_id = 0;
    pthread_mutex_unlock(&g_pl.mu);
    if (going) return pl_sweep_step(i, prev, gen, woke, sel, POOL_WALK_DOWN);

    struct pl_tried tried = { 0 };

    if (own && prev >= 0) {
        int ttfb = -1;
        int rc = pl_probe_timed(prev, why, sizeof why, &ttfb);
        pthread_mutex_lock(&g_pl.mu);
        if (g_pl.sel != sel) {
            pthread_mutex_unlock(&g_pl.mu);
            return 0;
        }
        uint64_t pnow = pl_now_ms();
        pl_note_lat_net(prev, rc == 0, ttfb, pnow, net_gen);
        pl_qual_record_cand_locked(prev, rc == 0, ttfb, pnow);
        if (rc == 0) {
            if (sl->gen != gen) {
                pthread_mutex_unlock(&g_pl.mu);
                return 0;
            }
            pl_slot_alive(sl);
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

    int probes = 0, cleared_fallback = 0;
    while (probes < PL_SEL_FALLBACK_MAX) {
        pthread_mutex_lock(&g_pl.mu);
        if (g_pl.sel != sel || sl->gen != gen) {
            pthread_mutex_unlock(&g_pl.mu);
            return 0;
        }
        int cand = -1;
        if (!pl_order_ex(sel->c, sel->n, i, prev, 0, pl_now_ms(), &cand, 1, &tried, 1, 1, 0, 0)) {
            pthread_mutex_unlock(&g_pl.mu);
            break;
        }
        if (pl_tried_st(&tried, cand) == 2) {
            pl_refill_commit_locked(i, prev, cand, 1, 1);
            return 1;
        }
        unsigned pgen = g_pl.net_gen;
        pthread_mutex_unlock(&g_pl.mu);

        int ttfb = -1;
        int rc = pl_probe_timed(cand, why, sizeof why, &ttfb);
        probes++;
        pthread_mutex_lock(&g_pl.mu);
        if (g_pl.sel != sel) {
            pthread_mutex_unlock(&g_pl.mu);
            return 0;
        }
        uint64_t pnow = pl_now_ms();
        pl_note_lat_net(cand, rc == 0, ttfb, pnow, pgen);
        pl_qual_record_cand_locked(cand, rc == 0, ttfb, pnow);
        pl_tried_add(&tried, cand, rc == 0 ? 2 : 1);
        if (rc != 0) cleared_fallback = 1;
        pthread_mutex_unlock(&g_pl.mu);
        if (rc != 0) {
            if (!g_pl.why[0]) snprintf(g_pl.why, sizeof g_pl.why, "%s", why);
            pl_publish();
        }
    }

    pthread_mutex_lock(&g_pl.mu);
    if (g_pl.sel != sel || sl->gen != gen) {
        pthread_mutex_unlock(&g_pl.mu);
        return 0;
    }
    int cand = -1;
    if (pl_order_ex(sel->c, sel->n, i, prev, 0, pl_now_ms(), &cand, 1, &tried, 2, 1, 0, 0)) {
        pl_refill_commit_locked(i, prev, cand, 1, 1);
        return 1;
    }
    if (pl_order_ex(sel->c, sel->n, i, prev, 0, pl_now_ms(), &cand, 1, &tried, 0, 1, 0, 0)) {
        pl_refill_commit_locked(i, prev, cand, 1, 0);
        return 1;
    }

    uint64_t tnow = pl_now_ms();
    int do_full = had_live || cleared_fallback || !g_pl.outage_swept || tnow >= g_pl.full_due;
    int can_sweep = do_full && (!pl_none_up() || pl_leader() == i);
    if (!can_sweep) {
        if (sl->gen == gen && g_pl.sel == sel && sl->woke == woke) {
            uint64_t sdue = tnow + (uint64_t)g_pl.cf.selected_check_interval_s * 1000ull;
            if (g_pl.full_due > tnow && g_pl.full_due < sdue) sdue = g_pl.full_due;
            sl->due = sdue;
        }
        pthread_mutex_unlock(&g_pl.mu);
        return 0;
    }
    if (++g_pl.sw_seq == 0) g_pl.sw_seq = 1;
    sl->sw_id = g_pl.sw_seq;
    sl->sw_gen = gen;
    sl->sw_woke = woke;
    sl->sw_sel = sel;
    sl->sw_n = 0;
    for (int k = 0; k < tried.n; k++) {
        struct pl_cand *r = tried.st[k] == 1 ? pl_rec(tried.node[k]) : NULL;
        if (r) r->swept = sl->sw_id;
    }
    pthread_mutex_unlock(&g_pl.mu);
    return pl_sweep_step(i, prev, gen, woke, sel, (size_t)(POOL_WALK_DOWN - probes));
}

static int pl_escape_fit_same(int orig_node, int fit_eq, int fit_want) {
    return (g_pl.svc_n > 0) == fit_eq && (!fit_eq || pl_fit_tier(orig_node) == fit_want);
}

static int pl_esc_valid_locked(void) {
    const struct pl_slot *sl = &g_pl.slot[g_pl.esc_slot];
    return g_pl.sel && g_pl.esc_sel == g_pl.sel && sl->gen == g_pl.esc_gen && sl->node == g_pl.esc_node &&
           sl->up && pl_cand_unstable_locked(g_pl.esc_node) &&
           pl_escape_fit_same(g_pl.esc_node, g_pl.esc_fit_eq, g_pl.esc_fit_want);
}

static void pl_esc_end_locked(void);

static void pl_esc_arm_locked(int i, int node, unsigned gen) {
    struct pl_slot *sl = &g_pl.slot[i];
    if (g_pl.esc_on && !pl_esc_valid_locked()) pl_esc_end_locked();
    if (g_pl.esc_on) {
        if (g_pl.esc_slot != i) {
            sl->esc_want = 1;
            sl->esc_want_gen = gen;
        }
        return;
    }
    if (!g_pl.sel || sl->gen != gen || sl->node != node || !sl->up || !pl_cand_unstable_locked(node)) return;
    sl->esc_want = 0;
    g_pl.esc_on = 1;
    g_pl.esc_slot = i;
    g_pl.esc_node = node;
    g_pl.esc_gen = gen;
    g_pl.esc_sel = g_pl.sel;
    g_pl.esc_fit_eq = g_pl.svc_n > 0;
    g_pl.esc_fit_want = g_pl.esc_fit_eq ? pl_fit_tier(node) : 0;
    g_pl.esc_stage = 1;
    g_pl.esc_cand = -1;
    g_pl.esc_n = 0;
    g_pl.esc_at = pl_now_ms();
}

static void pl_esc_end_locked(void) {
    g_pl.esc_on = 0;
    for (int k = 1; k <= g_pl.n && !g_pl.esc_on; k++) {
        int i = (g_pl.esc_slot + k) % g_pl.n;
        struct pl_slot *sl = &g_pl.slot[i];
        if (!sl->esc_want) continue;
        sl->esc_want = 0;
        if (g_pl.sel && sl->gen == sl->esc_want_gen && sl->node >= 0 && pl_has_stable_free_locked(sl->node))
            pl_esc_arm_locked(i, sl->node, sl->esc_want_gen);
    }
}

static int pl_esc_state(int c) {
    for (int k = 0; k < g_pl.esc_n; k++)
        if (g_pl.esc_tried[k] == c) return g_pl.esc_st[k];
    return 0;
}

static int pl_esc_top_locked(void) {
    int top = -1;
    size_t got = pl_order_ex(g_pl.sel->c, g_pl.sel->n, g_pl.esc_slot, g_pl.esc_node, 0, pl_now_ms(), &top, 1,
                             NULL, 3, 1, g_pl.esc_fit_eq, g_pl.esc_fit_want);
    return got && !pl_cand_unstable_locked(top) ? top : -1;
}

static int pl_esc_cand_fits_locked(int c) {
    return !pl_taken(c, -1) && (!g_pl.esc_fit_eq || pl_fit_tier(c) == g_pl.esc_fit_want);
}

static int pl_esc_commit(int cand) {
    char why[256];
    int i = g_pl.esc_slot;
    pthread_mutex_unlock(&g_pl.mu);
    int v6 = g_pl.cf.proto->probe6 && g_pl.cf.proto->probe6(pl_node(cand), PL_TIMEOUT6_S, why, sizeof why) == 0;
    struct pl_move mv;
    pthread_mutex_lock(&g_pl.mu);
    int ok = g_pl.esc_on && pl_esc_valid_locked() && pl_esc_top_locked() == cand && pl_esc_state(cand) == 2 &&
             (!g_pl.esc_fit_eq || pl_fit_tier(cand) == g_pl.esc_fit_want);
    if (ok) pl_rebal_swap_locked(i, cand, v6, pl_move_cut_locked(g_pl.esc_node, cand, pl_now_ms()), &mv);
    pl_esc_end_locked();
    pthread_mutex_unlock(&g_pl.mu);
    if (ok) pl_finish_move(&mv, "is steadier than");
    return ok;
}

static int pl_esc_step(void) {
    char why[256];
    pthread_mutex_lock(&g_pl.mu);
    if (!g_pl.esc_on || !pl_esc_valid_locked()) {
        pl_esc_end_locked();
        pthread_mutex_unlock(&g_pl.mu);
        return 0;
    }
    int cand = g_pl.esc_cand;
    if (g_pl.esc_stage == 2 && !pl_esc_cand_fits_locked(cand)) g_pl.esc_stage = 1;
    if (g_pl.esc_stage == 1) {
        cand = pl_esc_top_locked();
        if (cand >= 0 && pl_esc_state(cand) == 2) return pl_esc_commit(cand);
        if (cand < 0 || pl_esc_state(cand) || g_pl.esc_n >= PL_SEL_FALLBACK_MAX) {
            pl_esc_end_locked();
            pthread_mutex_unlock(&g_pl.mu);
            return 0;
        }
        g_pl.esc_tried[g_pl.esc_n] = cand;
        g_pl.esc_st[g_pl.esc_n++] = 1;
    }
    int stage = g_pl.esc_stage;
    const struct pl_sel *sel = g_pl.sel;
    unsigned net_gen = g_pl.net_gen;
    pthread_mutex_unlock(&g_pl.mu);

    int ttfb = -1;
    int rc = pl_probe_timed(cand, why, sizeof why, &ttfb);
    pthread_mutex_lock(&g_pl.mu);
    if (g_pl.sel != sel) {
        pl_esc_end_locked();
        pthread_mutex_unlock(&g_pl.mu);
        return 0;
    }
    uint64_t pnow = pl_now_ms();
    if (rc == 0 || !pl_taken(cand, -1)) pl_note_lat_net(cand, rc == 0, ttfb, pnow, net_gen);
    pl_qual_record_cand_locked(cand, rc == 0, ttfb, pnow);
    int stable = rc == 0 && !pl_cand_unstable_locked(cand);
    if (!g_pl.esc_on || !pl_esc_valid_locked()) {
        pl_esc_end_locked();
    } else if (stage == 1 && stable && pl_esc_cand_fits_locked(cand)) {
        g_pl.esc_stage = 2;
        g_pl.esc_cand = cand;
        g_pl.esc_at = pnow + g_pl_sel_confirm_ms;
    } else {
        if (stage == 2 && stable) g_pl.esc_st[g_pl.esc_n - 1] = 2;
        g_pl.esc_stage = 1;
        g_pl.esc_at = pnow;
    }
    pthread_mutex_unlock(&g_pl.mu);
    return 0;
}

static int pl_hand_due_locked(void);

static int pl_refill(int i, int own, int had_live) {
    if (g_pl.cf.select == POOL_SELECT_LATENCY && g_pl.cf.selected_check_interval_s > 0)
        return pl_refill_split(i, own, had_live);
    char why[256];
    pthread_mutex_lock(&g_pl.mu);
    int prev = g_pl.slot[i].node;
    unsigned gen = g_pl.slot[i].gen, woke = g_pl.slot[i].woke;
    const struct pl_sel *sel = g_pl.sel;
    uint64_t now = pl_now_ms();
    unsigned net_gen = g_pl.net_gen;
    int down = pl_none_up(), leader = pl_leader() == i;
    int lat_mode = g_pl.cf.select == POOL_SELECT_LATENCY;
    pthread_mutex_unlock(&g_pl.mu);
    if (own && prev >= 0) {
        int ttfb = -1;
        int rc = pl_probe_timed(prev, why, sizeof why, &ttfb);
        pthread_mutex_lock(&g_pl.mu);
        if (lat_mode) {
            if (g_pl.sel != sel) { pthread_mutex_unlock(&g_pl.mu); return 0; }
            uint64_t pnow = pl_now_ms();
            pl_note_lat_net(prev, rc == 0, ttfb, rc == 0 ? pnow : now, net_gen);
            pl_qual_record_cand_locked(prev, rc == 0, ttfb, pnow);
        } else {
            pl_note_net(prev, rc == 0, now, net_gen);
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
        if (lat_mode && g_pl.sel != sel) { pthread_mutex_unlock(&g_pl.mu); return 0; }
        size_t lim = down ? POOL_WALK_DOWN : POOL_WALK;
        if (lat_mode) {
            m = pl_order_ex(sel->c, sel->n, i, prev, down, now, out, lim, NULL, 3, 1, 0, 0);
            if (!down && m < lim) {
                int extra[POOL_WALK_DOWN];
                size_t em = pl_order_ex(sel->c, sel->n, i, prev, 0, now, extra, lim, NULL, 3, 0, 0, 0);
                for (size_t e = 0; e < em && m < lim; e++) {
                    int dup = 0;
                    for (size_t q = 0; q < m; q++)
                        if (out[q] == extra[e]) { dup = 1; break; }
                    if (!dup) out[m++] = extra[e];
                }
            }
        } else {
            m = pl_order(sel->c, sel->n, i, prev, down, now, out, lim);
        }
        net_gen = g_pl.net_gen;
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
        int moved = g_pl.slot[i].gen != gen || (lat_mode && g_pl.sel != sel) || pl_hand_due_locked() >= 0;
        int busy = c == prev || pl_taken(c, i);
        unsigned probe_gen = g_pl.net_gen;
        pthread_mutex_unlock(&g_pl.mu);
        if (moved) return 0;
        if (busy) continue;
        if (!ok[k]) {
            probed++;
            pthread_mutex_lock(&g_pl.mu);
            if (!lat_mode || g_pl.sel == sel) {
                pl_note_net(c, 0, now, net_gen);
                if (lat_mode) pl_qual_record_cand_locked(c, 0, 0, pl_now_ms());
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
            uint64_t pnow = pl_now_ms();
            pl_note_lat_net(c, rc == 0, ttfb, rc == 0 ? pnow : now, probe_gen);
            pl_qual_record_cand_locked(c, rc == 0, ttfb, pnow);
        } else {
            pl_note_net(c, rc == 0, now, probe_gen);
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

static void pl_check(int i) {
    pthread_mutex_lock(&g_pl.mu);
    struct pl_slot *sl = &g_pl.slot[i];
    int node = sl->node, up = sl->up, lost = sl->lost, kicked = sl->kick;
    unsigned gen = sl->gen, net_gen = g_pl.net_gen;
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
            pl_note_lat_net(node, 1, ttfb, sl->checked_at, net_gen);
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
        if (split_cad && r && r->qual.unstable && pl_has_stable_free_locked(node)) pl_esc_arm_locked(i, node, gen);
        pthread_mutex_unlock(&g_pl.mu);
        if (do6) pl_probe6(i, node, gen);
        return;
    }
    int streak = PL_STREAK * sl->unproven;
    if (unproven)
        snprintf(why, sizeof why, "the check passes but connections do not open (%d failed connects in a row)",
                 streak);
    int had_live = split_cad ? pl_cand_reachable_locked(node) : 0;
    int confirm = split_cad && !unproven && (had_live || pl_has_live_free_locked(i));
    if (confirm) {
        pl_qual_record_cand_locked(node, 0, 0, sl->checked_at);
        if (g_pl_clock_ms) {
            g_pl_clock_ms += g_pl_sel_confirm_ms;
        } else if (g_pl_sel_confirm_ms > 0) {
            uint64_t dl = pl_now_ms() + g_pl_sel_confirm_ms;
            while (sl->gen == gen && sl->node == node && sl->up) {
                uint64_t cur = pl_now_ms();
                if (cur >= dl) break;
                struct timespec ts = { .tv_sec = (time_t)(dl / 1000), .tv_nsec = (long)(dl % 1000) * 1000000L };
                pthread_cond_timedwait(&g_pl.cv, &g_pl.mu, &ts);
            }
        }
        if (sl->gen != gen || sl->node != node || !sl->up) {
            pthread_mutex_unlock(&g_pl.mu);
            return;
        }
        net_gen = g_pl.net_gen;
        pthread_mutex_unlock(&g_pl.mu);
        ttfb = -1;
        rc = pl_probe_timed(node, why, sizeof why, &ttfb);
        pthread_mutex_lock(&g_pl.mu);
        if (sl->gen != gen) {
            pthread_mutex_unlock(&g_pl.mu);
            return;
        }
        sl->checked_at = pl_now_ms();
        if (rc == 0) {
            pl_note_lat_net(node, 1, ttfb, sl->checked_at, net_gen);
            pl_qual_record_cand_locked(node, 1, ttfb, sl->checked_at);
            struct pl_cand *r = pl_peek(node);
            if (r && r->qual.unstable && pl_has_stable_free_locked(node)) pl_esc_arm_locked(i, node, gen);
            sl->fails = sl->streak = 0;
            sl->due = sl->checked_at + (uint64_t)pl_slot_iv_s() * 1000ull;
            pthread_mutex_unlock(&g_pl.mu);
            return;
        }
        pl_qual_record_cand_locked(node, 0, 0, sl->checked_at);
    } else if (!unproven && ++sl->fails < 2 && !lost) {
        if (lat_mode) pl_qual_record_cand_locked(node, 0, 0, sl->checked_at);
        sl->due = sl->checked_at + PL_CONFIRM_S * 1000ull;
        pthread_mutex_unlock(&g_pl.mu);
        return;
    } else if (lat_mode && !unproven) {
        pl_qual_record_cand_locked(node, 0, 0, sl->checked_at);
    }
    sl->up = 0;
    sl->v6 = 0;
    sl->fails = 0;
    __atomic_add_fetch(&sl->gen, 1, __ATOMIC_RELEASE);
    if (!unproven) sl->retry = PL_RETRY_S;
    pl_mark_down(node);
    pl_note_net(node, 0, sl->checked_at, net_gen);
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
        pl_checked(node, 0, -1, -1, why, &uk, 0);
    }
    snprintf(g_pl.why, sizeof g_pl.why, "%s", why);
    fprintf(stderr, PL_LOG_D "node %s does not answer: %s — looking for a replacement\n",
            g_pl.cf.proto->name(pl_node(node)), why);
    ctl_emit_node_down(g_pl.cf.proto->name(pl_node(node)), node, why, &g_pl_fail);
    stack_nodes_changed();
    pl_refill(i, 0, had_live);
}

static size_t pl_rank(int node) {
    for (size_t k = 0; k < g_pl.sel->n; k++)
        if (g_pl.sel->c[k] == node) return k;
    return SIZE_MAX;
}

static int pl_better(int a, int b) {
    int ta = pl_fit_tier(a), tb = pl_fit_tier(b);
    return ta != tb ? ta < tb : pl_rank(a) < pl_rank(b);
}

static void pl_fb_worst_of(size_t *worst, int *wt) {
    *worst = 0;
    *wt = 0;
    for (int i = 0; i < g_pl.n; i++) {
        const struct pl_slot *sl = &g_pl.slot[i];
        if (sl->node < 0) continue;
        for (size_t k = 0; k < g_pl.sel->n; k++)
            if (g_pl.sel->c[k] == sl->node && k > *worst) *worst = k;
        int t = pl_fit_tier(sl->node);
        if (t > *wt) *wt = t;
    }
}

static int pl_fb_retry(int c, size_t k, size_t worst, int wt) {
    return wt && pl_fit_tier(c) >= wt && !(g_pl.cf.failback && k < worst);
}

static int pl_fb_pick(uint64_t now, uint64_t *when, int svc_only) {
    *when = UINT64_MAX;
    size_t worst;
    int wt;
    pl_fb_worst_of(&worst, &wt);
    if (svc_only && wt == 0) {
        g_pl.fb_cand = -1;
        return -1;
    }
    if (g_pl.fb_cand >= 0 &&
        (pl_taken(g_pl.fb_cand, -1) ||
         (g_pl.fb_stage >= 2 && (g_pl.slot[g_pl.fb_slot].gen != g_pl.fb_gen || !g_pl.slot[g_pl.fb_slot].up)))) {
        g_pl.fb_cand = -1;
    }
    for (int i = 0; i < g_pl.n; i++) {
        const struct pl_slot *sl = &g_pl.slot[i];
        if (sl->node < 0 || !sl->up || sl->fails || sl->streak || sl->lost) return -1;
    }
    if (g_pl.fb_cand >= 0) {
        if (now >= g_pl.fb_at) return g_pl.fb_cand;
        *when = g_pl.fb_at;
        return -1;
    }
    int best = -1, bt = 0, old = -1;
    uint64_t old_at = 0;
    for (size_t k = 0; k < g_pl.sel->n; k++) {
        int c = g_pl.sel->c[k];
        if (pl_taken(c, -1)) continue;
        if (svc_only && pl_down_has(c)) continue;
        const struct pl_cand *r = pl_peek(c);
        uint64_t at = r && r->fails ? r->next : 0;
        int t = pl_fit_tier(c), retry = 0;
        if (!pl_down_has(c)) {
            if ((svc_only || !g_pl.cf.failback || k >= worst) && !wt) continue;
            if (r && r->bar_until > at) at = r->bar_until;
            if ((t || wt) && r && r->svc_at && r->svc_at + pl_svc_ms() > at) at = r->svc_at + pl_svc_ms();
            retry = pl_fb_retry(c, k, worst, wt);
            if (retry && g_pl.svc_retry_at > at) at = g_pl.svc_retry_at;
        }
        if (now < at) {
            if (at < *when) *when = at;
            continue;
        }
        if (retry) {
            uint64_t sa = r ? r->svc_at : 0;
            if (old < 0 || sa < old_at) {
                old = c;
                old_at = sa;
            }
        } else if (best < 0 || t < bt) {
            best = c;
            bt = t;
        }
    }
    return best >= 0 ? best : old;
}

static int pl_fb_worst(void) {
    int w = -1;
    for (int i = 0; i < g_pl.n; i++) {
        const struct pl_slot *sl = &g_pl.slot[i];
        if (sl->node < 0 || !sl->up) return -1;
        if (w < 0 || pl_better(g_pl.slot[w].node, sl->node)) w = i;
    }
    return w;
}

static void pl_fb_hold(int c, uint64_t now) {
    int w = pl_fb_worst();
    const struct pl_cand *r = pl_peek(c);
    if (w < 0 || pl_taken(c, -1) || !pl_better(c, g_pl.slot[w].node) || (r && r->bar_until > now)) return;
    int cut = pl_fit_tier(c) < pl_fit_tier(g_pl.slot[w].node);
    if (!cut && !g_pl.cf.failback) return;
    g_pl.fb_cand = c;
    g_pl.fb_sel = g_pl.sel;
    g_pl.fb_slot = w;
    g_pl.fb_gen = g_pl.slot[w].gen;
    g_pl.fb_at = now + PL_CONFIRM_S * 1000ull;
    g_pl.fb_stage = 2;
    g_pl.fb_ask = g_pl.fb_left = 0;
}

static uint16_t pl_fb_ask(int c, uint64_t now) {
    if (!g_pl.svc_n || !g_pl.cf.proto->svc) return 0;
    int w = pl_fb_worst();
    const struct pl_cand *r = pl_peek(c);
    if (w < 0 || (r && r->bar_until > now)) return 0;
    int wn = g_pl.slot[w].node;
    int wt = pl_fit_tier(wn);
    uint16_t own = wt || (g_pl.cf.failback && pl_rank(c) < pl_rank(wn)) ? pl_svc_failed(c) : 0;
    return (uint16_t)(pl_svc_failed(wn) | own);
}

static void pl_fb_take(int c) {
    int has6 = g_pl.cf.proto->probe6 != NULL;
    pthread_mutex_lock(&g_pl.mu);
    g_pl.fb_cand = -1;
    int v6 = g_pl.fb_v6;
    struct pl_slot *sl = &g_pl.slot[g_pl.fb_slot];
    int cut = sl->node >= 0 && pl_fit_tier(c) < pl_fit_tier(sl->node);
    if (g_pl.sel != g_pl.fb_sel || sl->node < 0 || !sl->up || sl->gen != g_pl.fb_gen || pl_taken(c, -1) ||
        !pl_better(c, sl->node) || (!cut && !g_pl.cf.failback)) {
        pthread_mutex_unlock(&g_pl.mu);
        return;
    }
    int old = sl->node;
    if (cut) pl_hand_cut(sl, c);
    else pl_hand(sl, c);
    sl->unproven = 0;
    pl_slot_alive(sl);
    sl->v6 = v6;
    sl->skip6 = has6 ? PL_GAP6 - 1 : 0;
    sl->v6_at = has6 ? pl_ts(sl->checked_at) : 0;
    sl->by_move = !cut;
    pthread_mutex_unlock(&g_pl.mu);
    if (cut)
        fprintf(stderr, PL_LOG_I "node %s fails a service URL — new connections go through %s instead\n",
                g_pl.cf.proto->name(pl_node(old)), g_pl.cf.proto->name(pl_node(c)));
    else
        fprintf(stderr, PL_LOG_I "node %s answers again — new connections go through it instead of %s\n",
                g_pl.cf.proto->name(pl_node(c)), g_pl.cf.proto->name(pl_node(old)));
    stack_nodes_changed();
    pl_publish();
}

static void pl_fb_get(int c) {
    struct svc_url u;
    char why[256] = "";
    int status = 0;
    pthread_mutex_lock(&g_pl.mu);
    if (g_pl.fb_cand != c || !g_pl.fb_left || !g_pl.cf.proto->svc || pl_taken(c, -1)) {
        if (g_pl.fb_cand == c && pl_taken(c, -1)) g_pl.fb_cand = -1;
        pthread_mutex_unlock(&g_pl.mu);
        return;
    }
    int k = __builtin_ctz(g_pl.fb_left);
    if (k >= g_pl.svc_n) {
        g_pl.fb_cand = -1;
        pthread_mutex_unlock(&g_pl.mu);
        return;
    }
    pl_svc_copy(k, &u);
    pthread_mutex_unlock(&g_pl.mu);
    int rc = g_pl.cf.proto->svc(pl_node(c), &u, PL_TIMEOUT_S, &status, why, sizeof why);
    uint64_t now = pl_now_ms();
    pthread_mutex_lock(&g_pl.mu);
    if (g_pl.fb_cand != c || !pl_svc_same(k, &u)) {
        pthread_mutex_unlock(&g_pl.mu);
        return;
    }
    if (rc >= 0) pl_svc_note(c, k, rc > 0);
    if (pl_taken(c, -1)) {
        g_pl.fb_cand = -1;
        pthread_mutex_unlock(&g_pl.mu);
        return;
    }
    if (rc <= 0) {
        g_pl.fb_cand = -1;
        pthread_mutex_unlock(&g_pl.mu);
        fprintf(stderr, PL_LOG_D "candidate %s fails %s: %s\n", g_pl.cf.proto->name(pl_node(c)), u.url,
                why[0] ? why : "no answer");
        return;
    }
    g_pl.fb_left &= (uint16_t)~(1u << k);
    if (g_pl.fb_left) {
        g_pl.fb_at = now;
        pthread_mutex_unlock(&g_pl.mu);
        return;
    }
    if (g_pl.fb_stage == 1) {
        uint16_t ask = g_pl.fb_ask;
        g_pl.fb_cand = -1;
        pl_fb_hold(c, now);
        if (g_pl.fb_cand == c) g_pl.fb_ask = ask;
        pthread_mutex_unlock(&g_pl.mu);
        return;
    }
    pthread_mutex_unlock(&g_pl.mu);
    pl_fb_take(c);
}

static void pl_fb_move(int c) {
    char why[256];
    pthread_mutex_lock(&g_pl.mu);
    unsigned net_gen = g_pl.net_gen;
    const struct pl_sel *sel = g_pl.sel;
    if (!sel || !pl_in(sel, c)) {
        pthread_mutex_unlock(&g_pl.mu);
        return;
    }
    int lat_mode = g_pl.cf.select == POOL_SELECT_LATENCY;
    pthread_mutex_unlock(&g_pl.mu);
    int ttfb = -1;
    int rc = pl_probe_timed(c, why, sizeof why, &ttfb), v6 = 0;
    if (rc == 0 && g_pl.cf.proto->probe6) v6 = g_pl.cf.proto->probe6(pl_node(c), PL_TIMEOUT6_S, why, sizeof why) == 0;
    uint64_t now = pl_now_ms();
    pthread_mutex_lock(&g_pl.mu);
    if (lat_mode && g_pl.sel == sel) {
        pl_note_lat_net(c, rc == 0, ttfb, now, net_gen);
        pl_qual_record_cand_locked(c, rc == 0, ttfb, now);
    } else if (!lat_mode && rc != 0) {
        pl_note_net(c, 0, now, net_gen);
    }
    if (rc != 0) {
        g_pl.fb_cand = -1;
        pthread_mutex_unlock(&g_pl.mu);
        return;
    }
    if (g_pl.fb_cand != c || (lat_mode && g_pl.sel != sel)) {
        if (lat_mode && g_pl.sel != sel && g_pl.fb_cand == c) g_pl.fb_cand = -1;
        pthread_mutex_unlock(&g_pl.mu);
        return;
    }
    g_pl.fb_v6 = v6;
    if (g_pl.fb_ask) {
        g_pl.fb_left = g_pl.fb_ask;
        g_pl.fb_stage = 3;
        g_pl.fb_at = now;
        pthread_mutex_unlock(&g_pl.mu);
        pl_fb_get(c);
        return;
    }
    pthread_mutex_unlock(&g_pl.mu);
    pl_fb_take(c);
}

static void pl_fb_probe_one(int c) {
    char why[256];
    pthread_mutex_lock(&g_pl.mu);
    int second = g_pl.fb_cand == c, left = second && g_pl.fb_left;
    pthread_mutex_unlock(&g_pl.mu);
    if (left) {
        pl_fb_get(c);
        return;
    }
    if (second) {
        pl_fb_move(c);
        return;
    }
    uint64_t now = pl_now_ms();
    pthread_mutex_lock(&g_pl.mu);
    unsigned net_gen = g_pl.net_gen;
    const struct pl_sel *sel = g_pl.sel;
    if (!sel || !pl_in(sel, c)) {
        pthread_mutex_unlock(&g_pl.mu);
        return;
    }
    int lat_mode = g_pl.cf.select == POOL_SELECT_LATENCY;
    size_t worst;
    int wt;
    pl_fb_worst_of(&worst, &wt);
    if (!pl_down_has(c) && pl_fb_retry(c, pl_rank(c), worst, wt)) g_pl.svc_retry_at = now + pl_svc_ms();
    pthread_mutex_unlock(&g_pl.mu);
    if (g_pl.cf.proto->reach) {
        const void *nd[1] = { pl_node(c) };
        char ok[1] = { 1 };
        int err[1] = { 0 };
        if (pool_reach_some(g_pl.cf.proto, nd, 1, pl_reach_ms(), ok, err) >= 0 && !ok[0]) {
            pl_unreached(c, err[0]);
            pthread_mutex_lock(&g_pl.mu);
            if (!lat_mode) {
                pl_note_net(c, 0, now, net_gen);
            } else if (g_pl.sel == sel) {
                uint64_t pnow = pl_now_ms();
                pl_note_lat_net(c, 0, 0, pnow, net_gen);
                pl_qual_record_cand_locked(c, 0, 0, pnow);
            }
            pthread_mutex_unlock(&g_pl.mu);
            return;
        }
    }
    int ttfb = -1;
    int rc = pl_probe_timed(c, why, sizeof why, &ttfb), ask = 0;
    pthread_mutex_lock(&g_pl.mu);
    uint64_t pnow = pl_now_ms();
    if (lat_mode) {
        if (g_pl.sel == sel) {
            pl_note_lat_net(c, rc == 0, ttfb, pnow, net_gen);
            pl_qual_record_cand_locked(c, rc == 0, ttfb, pnow);
        }
    } else {
        pl_note_net(c, rc == 0, now, net_gen);
    }
    if (rc == 0 && g_pl.sel == sel) {
        uint64_t t = pl_now_ms();
        uint16_t a = pl_fb_ask(c, t);
        struct pl_cand *r = a ? pl_rec(c) : NULL;
        if (r) {
            r->svc_at = t;
            g_pl.fb_cand = c;
            g_pl.fb_sel = g_pl.sel;
            g_pl.fb_stage = 1;
            g_pl.fb_ask = g_pl.fb_left = a;
            g_pl.fb_at = t;
            ask = 1;
        } else {
            pl_fb_hold(c, t);
        }
    }
    pthread_mutex_unlock(&g_pl.mu);
    if (rc == 0) pl_node_back(c);
    if (ask) pl_fb_get(c);
}

static void pl_fb_probe(int c) {
    pl_fb_probe_one(c);
    pl_svc_report();
}

static int pl_hand_due_locked(void) {
    int c = g_pl.hand - 1;
    return c >= 0 && g_pl.sel && g_pl.sel->n && g_pl.sel->c[0] == c ? c : -1;
}

static int pl_hand_slot_locked(int c) {
    for (int i = 0; i < g_pl.n; i++)
        if (g_pl.slot[i].node == c) return i;
    for (int i = 0; i < g_pl.n; i++)
        if (g_pl.slot[i].node < 0 || !g_pl.slot[i].up) return i;
    return pl_fb_worst();
}

static int pl_hand_live_locked(int c) {
    for (int i = 0; i < g_pl.n; i++)
        if (g_pl.slot[i].node == c && g_pl.slot[i].up) return 1;
    return 0;
}

static int pl_hand_svc(int c, uint16_t bad, char *why, size_t n) {
    for (int k = 0; k < 16; k++) {
        if (!(bad & (1u << k))) continue;
        struct svc_url u;
        char got[256] = "";
        int status = 0;
        pthread_mutex_lock(&g_pl.mu);
        int have = k < g_pl.svc_n;
        if (have) pl_svc_copy(k, &u);
        pthread_mutex_unlock(&g_pl.mu);
        if (!have) continue;
        int rc = g_pl.cf.proto->svc(pl_node(c), &u, PL_TIMEOUT_S, &status, got, sizeof got);
        pthread_mutex_lock(&g_pl.mu);
        if (rc >= 0 && pl_svc_same(k, &u)) pl_svc_note(c, k, rc > 0);
        pthread_mutex_unlock(&g_pl.mu);
        if (rc <= 0) {
            snprintf(why, n, "%.120s fails: %.120s", u.url, got[0] ? got : "no answer");
            return 1;
        }
    }
    return 0;
}

static void pl_hand_take(int c) {
    char why[256] = "";
    pthread_mutex_lock(&g_pl.mu);
    if (g_pl.hand != c + 1 || pl_hand_live_locked(c)) {
        if (g_pl.hand == c + 1) g_pl.hand = 0;
        pthread_mutex_unlock(&g_pl.mu);
        return;
    }
    unsigned net_gen = g_pl.net_gen;
    uint16_t bad = g_pl.cf.proto->svc ? pl_svc_failed(c) : 0;
    pthread_mutex_unlock(&g_pl.mu);
    int hs = -1, ttfb = -1, v6 = 0;
    struct ck k;
    int rc = ck_probe(g_pl.cf.proto->probe, pl_node(c), pl_probe_timeout_s(), why, sizeof why, &hs, &ttfb, &k);
    int svc = rc == 0 && bad && pl_hand_svc(c, bad, why, sizeof why);
    if (svc) ck_fill(&k, CK_SERVICE, NULL);
    int ok = rc == 0 && !svc;
    if (ok && g_pl.cf.proto->probe6) {
        char why6[256];
        v6 = g_pl.cf.proto->probe6(pl_node(c), PL_TIMEOUT6_S, why6, sizeof why6) == 0;
    }
    pl_checked(c, ok, ok ? hs : -1, ok ? ttfb : -1, why, &k, 1);
    uint64_t now = pl_now_ms();
    pthread_mutex_lock(&g_pl.mu);
    pl_note_net(c, rc == 0, now, net_gen);
    int mine = g_pl.hand == c + 1, i = -1, old = -1;
    if (mine) g_pl.hand = 0;
    if (mine && ok && pl_in(g_pl.sel, c) && !pl_hand_live_locked(c)) i = pl_hand_slot_locked(c);
    if (i >= 0) {
        struct pl_slot *sl = &g_pl.slot[i];
        old = sl->node >= 0 && sl->up ? sl->node : -1;
        struct pl_move mv;
        pl_rebal_swap_locked(i, c, v6, pl_cut_for(PL_MOVE_DRAIN), &mv);
        sl->by_move = 1;
    }
    int n = g_pl.n;
    pthread_mutex_unlock(&g_pl.mu);
    if (rc == 0) pl_node_back(c);
    if (!ok) {
        if (mine)
            fprintf(stderr, PL_LOG_I "node %s chosen by hand %s: %s — nothing moves\n", g_pl.cf.proto->name(pl_node(c)),
                    svc ? "fails a service URL" : "does not answer", why);
        return;
    }
    if (i < 0) return;
    if (old >= 0)
        fprintf(stderr, PL_LOG_I "node %s chosen by hand — new connections go through it instead of %s\n",
                g_pl.cf.proto->name(pl_node(c)), g_pl.cf.proto->name(pl_node(old)));
    else
        fprintf(stderr, PL_LOG_I "node %s chosen by hand — active node %d of %d\n", g_pl.cf.proto->name(pl_node(c)),
                i + 1, n);
    stack_nodes_changed();
    pl_publish();
}

void pool_first_lost(int c) {
    pthread_mutex_lock(&g_pl.mu);
    if (g_pl.hand == c + 1) g_pl.hand = 0;
    pthread_mutex_unlock(&g_pl.mu);
    struct ck k;
    ck_fill(&k, CK_DNS, NULL);
    pl_checked(c, 0, -1, -1, "the node's name does not resolve", &k, 1);
    fprintf(stderr, PL_LOG_I "node %s chosen by hand: its name does not resolve — nothing moves\n",
            g_pl.cf.proto->name(pl_node(c)));
}

void pool_first(int c) {
    pthread_mutex_lock(&g_pl.mu);
    g_pl.hand = c >= 0 && g_pl.cf.select != POOL_SELECT_LATENCY ? c + 1 : 0;
    pthread_cond_signal(&g_pl.cv);
    pthread_mutex_unlock(&g_pl.mu);
}

static void pl_svc_check(int i) {
    struct svc_url u;
    char why[256] = "";
    int status = 0;
    pthread_mutex_lock(&g_pl.mu);
    struct pl_slot *sl = &g_pl.slot[i];
    if (sl->node < 0 || !sl->up || !g_pl.svc_n || !g_pl.cf.proto->svc) {
        pthread_mutex_unlock(&g_pl.mu);
        return;
    }
    int k = sl->svc_next < g_pl.svc_n ? sl->svc_next : 0, node = sl->node;
    unsigned gen = sl->gen;
    pl_svc_copy(k, &u);
    pthread_mutex_unlock(&g_pl.mu);
    int rc = g_pl.cf.proto->svc(pl_node(node), &u, PL_TIMEOUT_S, &status, why, sizeof why);
    uint64_t now = pl_now_ms();
    pthread_mutex_lock(&g_pl.mu);
    if (sl->gen != gen || !pl_svc_same(k, &u)) {
        pthread_mutex_unlock(&g_pl.mu);
        return;
    }
    uint16_t bit = (uint16_t)(1u << k);
    int was = pl_svc_failed(node) & bit;
    if (rc == 0 && !was && !(sl->svc_doubt & bit)) {
        sl->svc_doubt |= bit;
        sl->svc_next = (uint8_t)k;
        sl->svc_due = now + PL_CONFIRM_S * 1000ull;
        pthread_mutex_unlock(&g_pl.mu);
        return;
    }
    sl->svc_doubt &= (uint16_t)~bit;
    if (rc >= 0) {
        pl_svc_note(node, k, rc > 0);
        g_pl.svc_seen |= bit;
        if (g_pl.cf.select == POOL_SELECT_LATENCY) {
            size_t worst;
            int wt;
            pl_fb_worst_of(&worst, &wt);
            if (wt == 0) g_pl.fb_cand = -1;
        }
    }
    sl->svc_next = (uint8_t)(k + 1 < g_pl.svc_n ? k + 1 : 0);
    sl->svc_due = sl->svc_next ? now : now + pl_svc_ms();
    pthread_mutex_unlock(&g_pl.mu);
    if (rc == 0 && !was)
        fprintf(stderr, PL_LOG_D "node %s fails %s: %s\n", g_pl.cf.proto->name(pl_node(node)), u.url,
                why[0] ? why : "no answer");
    pl_svc_report();
}

static int pl_svc_hope(int k) {
    uint16_t bit = (uint16_t)(1u << k);
    for (size_t j = 0; g_pl.sel && j < g_pl.sel->n; j++) {
        int c = g_pl.sel->c[j];
        if (pl_taken(c, -1) || pl_down_has(c)) continue;
        const struct pl_cand *r = pl_peek(c);
        if (r && (r->fails || (r->svc_known & ~r->svc_pass & bit))) continue;
        return 1;
    }
    return 0;
}

static uint64_t pl_svc_wait_until(void) {
    uint64_t at = UINT64_MAX;
    for (int k = 0; k < g_pl.svc_n; k++)
        if ((g_pl.svc_wait >> k & 1u) && g_pl.svc_bad_at[k] + PL_SVC_HOLD_MS < at)
            at = g_pl.svc_bad_at[k] + PL_SVC_HOLD_MS;
    return at;
}

static void pl_svc_report(void) {
    char url[SVC_MAX][sizeof g_pl.svc[0].url];
    int ok[SVC_MAX], m = 0;
    pthread_mutex_lock(&g_pl.mu);
    uint64_t now = pl_now_ms();
    if (g_pl.svc_n && g_pl.slot) {
        int fit = 0, used = 0;
        uint16_t bad = 0;
        for (int i = 0; i < g_pl.n; i++)
            if (pl_fits(&g_pl.slot[i], 0) && !pl_fit_tier(g_pl.slot[i].node)) fit = 1;
        for (int i = 0; i < g_pl.n; i++) {
            if (!pl_usable(i, 0, fit)) continue;
            used = 1;
            bad |= pl_svc_failed(g_pl.slot[i].node);
        }
        if (!used) bad = (uint16_t)((1u << g_pl.svc_n) - 1u);
        for (int k = 0; k < g_pl.svc_n; k++) {
            uint16_t bit = (uint16_t)(1u << k);
            int pass = !(bad & bit);
            g_pl.svc_wait &= (uint16_t)~bit;
            if (pass) g_pl.svc_bad_at[k] = 0;
            if (!(g_pl.svc_seen & bit) || ((g_pl.svc_said & bit) && !!(g_pl.svc_ok & bit) == pass)) continue;
            if (!pass) {
                if (!g_pl.svc_bad_at[k]) g_pl.svc_bad_at[k] = now;
                if (now < g_pl.svc_bad_at[k] + PL_SVC_HOLD_MS && pl_svc_hope(k)) {
                    g_pl.svc_wait |= bit;
                    continue;
                }
            }
            g_pl.svc_said |= bit;
            if (pass) g_pl.svc_ok |= bit;
            else g_pl.svc_ok &= (uint16_t)~bit;
            memcpy(url[m], g_pl.svc[k].url, sizeof url[m]);
            ok[m++] = pass;
        }
    }
    pthread_mutex_unlock(&g_pl.mu);
    for (int j = 0; j < m; j++) ctl_emit_svc(url[j], ok[j]);
}

static uint16_t pl_svc_remap(uint16_t bits, const int *map, int n) {
    uint16_t out = 0;
    for (int j = 0; j < n; j++)
        if ((bits >> j & 1u) && map[j] >= 0) out |= (uint16_t)(1u << map[j]);
    return out;
}

int pool_svc_changed(int interval_s) {
    struct svc_url *u = malloc(SVC_MAX * sizeof *u);
    if (!u) return -1;
    size_t n = svc_snapshot(u, SVC_MAX);
    int map[SVC_MAX];
    pthread_mutex_lock(&g_pl.mu);
    int same = (int)n == g_pl.svc_n;
    for (int j = 0; j < g_pl.svc_n; j++) {
        map[j] = -1;
        for (size_t k = 0; k < n; k++)
            if (!strcmp(g_pl.svc[j].url, u[k].url)) {
                map[j] = (int)k;
                break;
            }
        if (map[j] != j) same = 0;
    }
    if (same) {
        if (interval_s > 0) {
            g_pl.svc_s = interval_s;
            uint64_t cap = pl_now_ms() + pl_svc_ms();
            for (int i = 0; g_pl.slot && i < g_pl.n; i++)
                if (g_pl.slot[i].svc_due > cap) g_pl.slot[i].svc_due = cap;
            pthread_cond_signal(&g_pl.cv);
        }
        pthread_mutex_unlock(&g_pl.mu);
        free(u);
        return 0;
    }
    for (size_t c = 0; c < g_pl.cand_n; c++) {
        struct pl_cand *r = &g_pl.cand[c];
        r->svc_known = pl_svc_remap(r->svc_known, map, g_pl.svc_n);
        r->svc_pass = pl_svc_remap(r->svc_pass, map, g_pl.svc_n);
    }
    g_pl.svc_seen = g_pl.svc_said = g_pl.svc_ok = g_pl.svc_wait = 0;
    memset(g_pl.svc_bad_at, 0, sizeof g_pl.svc_bad_at);
    g_pl.svc_retry_at = 0;
    if (n) memcpy(g_pl.svc, u, n * sizeof *u);
    for (size_t k = 0; k < n; k++) {
        g_pl.svc[k].t.host = g_pl.svc[k].host;
        g_pl.svc[k].t.path = g_pl.svc[k].path;
    }
    g_pl.svc_n = (int)n;
    if (interval_s > 0) g_pl.svc_s = interval_s;
    g_pl.fb_cand = -1;
    uint64_t now = pl_now_ms();
    for (int i = 0; g_pl.slot && i < g_pl.n; i++) {
        g_pl.slot[i].svc_next = 0;
        g_pl.slot[i].svc_doubt = 0;
        g_pl.slot[i].svc_due = now;
    }
    pthread_cond_signal(&g_pl.cv);
    pthread_mutex_unlock(&g_pl.mu);
    free(u);
    return 0;
}

static void pl_wake_slots(uint64_t now) {
    for (int i = 0; i < g_pl.n; i++) {
        struct pl_slot *sl = &g_pl.slot[i];
        if (sl->node >= 0 && sl->up) continue;
        sl->retry = PL_RETRY_S;
        sl->due = sl->rot = now;
        sl->woke++;
    }
}

static void pl_net_apply(uint64_t now) {
    g_pl.net_late = 0;
    g_pl.net_gen++;
    g_pl.net_at = now;
    for (size_t k = 0; k < g_pl.down_n; k++) {
        struct pl_cand *r = pl_peek(g_pl.down[k]);
        if (r) r->next = now;
    }
    pl_wake_slots(now);
    g_pl.outage_swept = 0;
    if (g_pl.cf.select == POOL_SELECT_LATENCY) {
        g_pl.full_due = now;
        g_pl.lat_round_at = 0;
        g_pl.lat_force_at = pl_ts(now);
    }
    for (int i = 0; i < g_pl.n; i++)
        if (g_pl.slot[i].node < 0 || !g_pl.slot[i].up) g_pl.slot[i].probe_now = 1;
}

static int pl_lat_pick(uint64_t now, uint64_t *when) {
    *when = UINT64_MAX;
    if (!g_pl.sel || g_pl.fb_cand >= 0) return -1;
    for (int i = 0; i < g_pl.n; i++) {
        const struct pl_slot *sl = &g_pl.slot[i];
        if (sl->node < 0 || !sl->up || sl->fails || sl->streak || sl->lost) return -1;
    }
    if (!g_pl.lat_round_at && now < g_pl.full_due) {
        *when = g_pl.full_due;
        return -1;
    }
    uint64_t fresh_ms = pl_lat_age_ms_locked() - pl_lat_round_ms();
    int live = -1, dead = -1, skipped_fresh = 0;
    uint64_t live_at = UINT64_MAX;
    for (size_t k = 0; k < g_pl.sel->n; k++) {
        int c = g_pl.sel->c[k];
        if (pl_taken(c, -1)) continue;
        const struct pl_cand *r = pl_peek(c);
        if (r && r->fails) {
            if (now < r->next || (g_pl.lat_round_at && r->last >= g_pl.lat_round_at)) continue;
            if (dead < 0) dead = c;
            continue;
        }
        uint64_t at = r ? r->lat_at : 0;
        if (g_pl.lat_round_at && at >= g_pl.lat_round_at) continue;
        if (at && at >= g_pl.lat_force_at && now >= at && now - at < fresh_ms) {
            skipped_fresh = 1;
            continue;
        }
        if (at < live_at) {
            live = c;
            live_at = at;
        }
    }
    int round = g_pl.lat_round_at != 0;
    unsigned n = round ? g_pl.lat_round_n : 0, dn = round ? g_pl.lat_round_dead : 0;
    int pick = -1;
    if (n < PL_LAT_ROUND_MAX) {
        int dead_ok = dead >= 0 && dn < PL_LAT_ROUND_DEAD;
        if (live >= 0 && (n < PL_LAT_ROUND_MAX - 1 || !dead_ok || dn > 0)) pick = live;
        else if (dead_ok) pick = dead;
    }
    if (pick >= 0) {
        if (!round) {
            g_pl.lat_round_at = pl_ts(now);
            g_pl.lat_round_n = g_pl.lat_round_dead = 0;
        }
        g_pl.lat_round_n++;
        if (pick == dead) g_pl.lat_round_dead++;
        return pick;
    }
    if (g_pl.lat_round_at) return PL_NEXT_LAT_DONE;
    if (skipped_fresh) {
        g_pl.lat_round_at = pl_ts(now);
        g_pl.lat_round_n = g_pl.lat_round_dead = 0;
        return PL_NEXT_LAT_DONE;
    }
    g_pl.full_due = now + (uint64_t)g_pl.cf.interval_s * 1000ull;
    pool_bw_tick_locked();
    *when = g_pl.full_due;
    return -1;
}

static void pl_lat_probe(int c) {
    char why[256];
    pthread_mutex_lock(&g_pl.mu);
    const struct pl_sel *sel = g_pl.sel;
    unsigned net_gen = g_pl.net_gen;
    if (!sel || !pl_in(sel, c) || pl_taken(c, -1) || g_pl.fb_cand >= 0) {
        pthread_mutex_unlock(&g_pl.mu);
        return;
    }
    pthread_mutex_unlock(&g_pl.mu);
    if (g_pl.cf.proto->reach) {
        const void *nd[1] = { pl_node(c) };
        char ok[1] = { 1 };
        int err[1] = { 0 };
        if (pool_reach_some(g_pl.cf.proto, nd, 1, pl_reach_ms(), ok, err) >= 0 && !ok[0]) {
            pl_unreached(c, err[0]);
            pthread_mutex_lock(&g_pl.mu);
            if (g_pl.sel == sel && !pl_taken(c, -1)) {
                uint64_t pnow = pl_now_ms();
                pl_note_lat_net(c, 0, 0, pnow, net_gen);
                pl_qual_record_cand_locked(c, 0, 0, pnow);
            }
            pthread_mutex_unlock(&g_pl.mu);
            return;
        }
    }
    int ttfb = -1;
    int rc = pl_probe_timed(c, why, sizeof why, &ttfb);
    pthread_mutex_lock(&g_pl.mu);
    if (g_pl.sel != sel || pl_taken(c, -1)) {
        pthread_mutex_unlock(&g_pl.mu);
        return;
    }
    uint64_t pnow = pl_now_ms();
    pl_note_lat_net(c, rc == 0, ttfb, pnow, net_gen);
    pl_qual_record_cand_locked(c, rc == 0, ttfb, pnow);
    pthread_mutex_unlock(&g_pl.mu);
    if (rc == 0) pl_node_back(c);
}

static void pl_lat_round_done(void) {
    pthread_mutex_lock(&g_pl.mu);
    if (!g_pl.lat_round_at) {
        pthread_mutex_unlock(&g_pl.mu);
        return;
    }
    uint64_t now = pl_now_ms();
    if (g_pl.lat_round_n) {
        uint64_t cap = (uint64_t)PL_LAT_ROUND_MAX * ((uint64_t)pl_reach_ms() + (uint64_t)pl_probe_timeout_s() * 1000ull);
        uint64_t span = now - g_pl.lat_round_at;
        g_pl.lat_span_ms = span < cap ? span : cap;
    }
    g_pl.lat_round_at = 0;
    g_pl.full_due = now + (uint64_t)g_pl.cf.interval_s * 1000ull;
    pl_lmv_arm_locked(now);
    pool_bw_tick_locked();
    pthread_mutex_unlock(&g_pl.mu);
}

static int pl_next(int *cand) {
    for (;;) {
        uint64_t now = pl_now_ms(), due = UINT64_MAX;
        if (g_pl.net_late && now >= g_pl.net_at + PL_NET_GAP_MS) pl_net_apply(now);
        if (g_pl.pub) {
            g_pl.pub = 0;
            return -1;
        }
        int hc = pl_hand_due_locked();
        if (hc >= 0) {
            *cand = hc;
            return PL_NEXT_HAND;
        }
        int idle_conf = 0, best = -1;
        for (int i = 0; i < g_pl.n; i++) {
            const struct pl_slot *sl = &g_pl.slot[i];
            if (sl->probe_now && g_pl.cf.select == POOL_SELECT_LATENCY) return i;
            if (sl->node >= 0 && sl->up && sl->fails > 0) idle_conf = 1;
            if (sl->kick && sl->up && sl->node >= 0) return i;
            if (sl->due < due) { due = sl->due; best = i; }
        }
        if (!idle_conf && pl_enter_idle_locked(now)) {
            uint64_t w = pl_svc_wait_until();
            if (w <= now) return -1;
            if (g_pl.net_late && g_pl.net_at + PL_NET_GAP_MS < w) w = g_pl.net_at + PL_NET_GAP_MS;
            if (w == UINT64_MAX) {
                pthread_cond_wait(&g_pl.cv, &g_pl.mu);
            } else {
                struct timespec ts = { .tv_sec = (time_t)(w / 1000), .tv_nsec = (long)(w % 1000) * 1000000L };
                pthread_cond_timedwait(&g_pl.cv, &g_pl.mu, &ts);
            }
            continue;
        }
        if (best >= 0 && due <= now) return best;
        if (g_pl.svc_n && g_pl.cf.proto->svc) {
            int sb = -1;
            uint64_t sd = UINT64_MAX;
            for (int i = 0; i < g_pl.n; i++) {
                const struct pl_slot *sl = &g_pl.slot[i];
                if (sl->node >= 0 && sl->up && sl->svc_due < sd) {
                    sd = sl->svc_due;
                    sb = i;
                }
            }
            if (sb >= 0 && sd <= now) {
                *cand = sb;
                return PL_NEXT_SVC;
            }
            if (sd < due) due = sd;
        }
        uint64_t sw = pl_svc_wait_until();
        if (sw <= now) return -1;
        if (sw < due) due = sw;
        uint64_t when = UINT64_MAX;
        if (g_pl.cf.select == POOL_SELECT_LATENCY) {
            if (g_pl.esc_on) {
                if (g_pl.esc_at <= now) return PL_NEXT_ESC;
                if (g_pl.esc_at < due) due = g_pl.esc_at;
            }
            if (g_pl.lmv_on && pl_lmv_arm_locked(now)) return PL_NEXT_LMV;
            if (g_pl.svc_n > 0) {
                int c = pl_fb_pick(now, &when, 1);
                if (c >= 0) {
                    *cand = c;
                    return PL_NEXT_FB;
                }
                if (when < due) due = when;
            }
            if (g_pl.fb_cand < 0) {
                int c = pl_lat_pick(now, &when);
                if (c == PL_NEXT_LAT_DONE) return PL_NEXT_LAT_DONE;
                if (c >= 0) {
                    *cand = c;
                    return PL_NEXT_LAT;
                }
                if (when < due) due = when;
            }
        } else {
            int c = pl_fb_pick(now, &when, 0);
            if (c >= 0) {
                *cand = c;
                return PL_NEXT_FB;
            }
            if (when < due) due = when;
        }
        if (g_pl.net_late && g_pl.net_at + PL_NET_GAP_MS < due) due = g_pl.net_at + PL_NET_GAP_MS;
        if (due == UINT64_MAX) {
            pthread_cond_wait(&g_pl.cv, &g_pl.mu);
        } else {
            struct timespec ts = { .tv_sec = (time_t)(due / 1000), .tv_nsec = (long)(due % 1000) * 1000000L };
            pthread_cond_timedwait(&g_pl.cv, &g_pl.mu, &ts);
        }
    }
}

static void pl_start6(void) {
    if (!g_pl.cf.checked) return;
    pthread_mutex_lock(&g_pl.mu);
    int node = g_pl.slot[0].node, up = g_pl.slot[0].up;
    unsigned gen = g_pl.slot[0].gen;
    pthread_mutex_unlock(&g_pl.mu);
    if (node >= 0 && up) pl_probe6(0, node, gen);
}

static void *pl_thread(void *arg) {
    (void)arg;
    pl_start6();
    for (;;) {
        pthread_mutex_lock(&g_pl.mu);
        int c = -1, i = pl_next(&c);
        pthread_mutex_unlock(&g_pl.mu);
        if (i == -1) pl_publish();
        else if (i == PL_NEXT_FB) pl_fb_probe(c);
        else if (i == PL_NEXT_SVC) pl_svc_check(c);
        else if (i == PL_NEXT_LAT) pl_lat_probe(c);
        else if (i == PL_NEXT_LAT_DONE) pl_lat_round_done();
        else if (i == PL_NEXT_LMV) pl_lat_move();
        else if (i == PL_NEXT_ESC) pl_esc_step();
        else if (i == PL_NEXT_HAND) pl_hand_take(c);
        else pl_check(i);
    }
    return NULL;
}

static void pl_kick(int i) {
    g_pl.slot[i].kick = 1;
    pthread_cond_signal(&g_pl.cv);
    pool_bw_signal_locked();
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

static void pl_plays(const void *ctx, const void *sess, struct dial_play *out) {
    (void)ctx;
    const struct pl_sess *s = sess;
    if (s->node) out->index = s->index;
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
        d->index = s->index;
        d->slot = s->slot;
        d->gen = s->gen;
        pl_enter(d);
        if (d->opened) g_pl.in[PL_K(d)]->flow_open(d->node, INNER(d), &d->k, d->udp, d->quic);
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
static int pl_fd_up(const void *sess) {
    const struct pl_sess *s = sess;
    const struct dialer_ops *o = g_pl.in[PL_K(s)];
    return o->fd_up ? o->fd_up(CINNER(s)) : -1;
}
static int pl_has_data(const void *sess) {
    const struct pl_sess *s = sess;
    return g_pl.in[PL_K(s)]->has_data(CINNER(s));
}
static unsigned pl_raw_ready(const void *ctx, const void *sess) {
    (void)ctx;
    const struct pl_sess *s = sess;
    const struct dialer_ops *o = g_pl.in[PL_K(s)];
    return o->raw_ready && s->node && !s->udp ? o->raw_ready(s->node, CINNER(s)) : 0;
}

static int pl_pair_ready(const void *ctx, const void *sess, const unsigned char *data, size_t n) {
    (void)ctx;
    const struct pl_sess *s = sess;
    const struct dialer_ops *o = g_pl.in[PL_K(s)];
    return o->pair_ready && s->node && !s->udp && o->pair_ready(s->node, CINNER(s), data, n);
}

static int pl_due(void *sess, uint64_t now_ms, int *next_ms) {
    struct pl_sess *s = sess;
    const struct dialer_ops *o = g_pl.in[PL_K(s)];
    if (!o->due) {
        *next_ms = -1;
        return SEND_OK;
    }
    return o->due(INNER(s), now_ms, next_ms);
}

static int pl_flow_open(const void *ctx, void *sess, const struct flow_key *k, int udp, int quic) {
    (void)ctx;
    pl_activity();
    struct pl_sess *s = sess;
    pthread_mutex_lock(&g_pl.mu);
    pl_bind(s, pl_pick(k));
    pthread_mutex_unlock(&g_pl.mu);
    if (!s->node) return -1;
    pl_enter(s);
    s->k = *k;
    s->udp = (uint8_t)udp;
    s->quic = (uint8_t)(udp && quic);
    s->opened = 1;
    return g_pl.in[PL_K(s)]->flow_open(s->node, INNER(s), k, udp, s->quic);
}

int pool_flow_open_on(void *sess, int node, const struct flow_key *k, int udp, int quic, const char *host) {
    pl_activity();
    struct pl_sess *s = sess;
    if (node < 0) {
        struct flow_key pk = *k;
        if (!pk.v6 && !pk.dst.v4 && host && host[0]) {
            pk.dst.v4 = 0x811c9dc5u;
            for (const unsigned char *p = (const unsigned char *)host; *p; p++)
                pk.dst.v4 = (pk.dst.v4 ^ *p) * 0x01000193u;
        }
        pthread_mutex_lock(&g_pl.mu);
        pl_bind(s, pl_pick_for(&pk, (pk.v6 ? PL_V6 : 0) | (udp && host && host[0] ? PL_UDP_NAME : 0)));
        pthread_mutex_unlock(&g_pl.mu);
        if (!s->node) return -1;
        s->pinned = 0;
    } else {
        s->node = pl_node(node);
        s->index = node;
        s->slot = -1;
        s->gen = 0;
        s->pinned = 1;
    }
    pl_enter(s);
    s->k = *k;
    s->udp = (uint8_t)udp;
    s->quic = (uint8_t)(udp && quic);
    s->opened = 1;
    const struct dialer_ops *o = g_pl.in[PL_K(s)];
    int rc = o->flow_open(s->node, INNER(s), k, udp, s->quic);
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

static int pl_sender(const void *sess, union fk_addr *a, uint8_t *v6, uint16_t *port) {
    const struct pl_sess *s = sess;
    const struct dialer_ops *o = g_pl.in[PL_K(s)];
    return o->sender ? o->sender(CINNER(s), a, v6, port) : 0;
}

static size_t pl_up_write(const void *ctx, void *sess) {
    (void)ctx;
    struct pl_sess *s = sess;
    const struct dialer_ops *o = g_pl.in[PL_K(s)];
    if (!s->node || !o->up_write) return 0;
    return o->up_write(s->node, INNER(s));
}

static size_t pl_dgram_frame(const void *ctx, const void *sess, const unsigned char *p, size_t n, unsigned char *out,
                             size_t cap) {
    (void)ctx;
    const struct pl_sess *s = sess;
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

static int pl_gen_stale(const void *node, int slot, unsigned gen, const struct pl_sess *s) {
    if (slot < 0 || !node) return 0;
    const struct pl_slot *sl = &g_pl.slot[slot];
    if (__atomic_load_n(&sl->gen, __ATOMIC_ACQUIRE) == gen) return 0;
    unsigned want = pl_gen_tag(gen);
    for (int k = 0; k < PL_DRAINED; k++) {
        unsigned d = __atomic_load_n(&sl->drained[k], __ATOMIC_RELAXED);
        if ((d >> 2) != want) continue;
        unsigned cut = d & 3u;
        if (cut == PL_CUT_NONE) return -1;
        if (cut == PL_CUT_TCP_QUIC) return (s && s->udp && !s->quic) ? -1 : 1;
        return 1;
    }
    return 1;
}

static int pl_stale(const void *ctx, const void *sess) {
    (void)ctx;
    if (g_pl.cf.interrupt == POOL_INT_OFF) return 0;
    struct pl_sess *s = (struct pl_sess *)sess;
    int st = pl_gen_stale(s->node, s->slot, s->gen, s);
    if (st < 0) s->slot = -1;
    return st > 0;
}

int pool_ref_stale(const struct xc_ref *r) { return pl_gen_stale(r->node, r->slot, r->gen, NULL) > 0; }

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
    pool_bw_start();
    if (r->ready) r->ready(r->arg, dev);
}

static size_t bw_h_sel_n(void) { return g_pl.sel ? g_pl.sel->n : 0; }
static int bw_h_sel_at(size_t k) { return g_pl.sel->c[k]; }
static int bw_h_slot_n(void) { return g_pl.n; }
static int bw_h_slot_node(int i) { return g_pl.slot[i].node; }
static int bw_h_slot_up(int i) { return g_pl.slot[i].up; }
static void bw_h_slot_nudge(int c, uint64_t now) {
    for (int i = 0; i < g_pl.n; i++) {
        struct pl_slot *sl = &g_pl.slot[i];
        if (sl->node == c && sl->up && sl->fails == 0) {
            sl->probe_now = 1;
            sl->due = now;
            pthread_cond_signal(&g_pl.cv);
        }
    }
}
static int bw_h_cand_score(int c) {
    const struct pl_cand *r = pl_peek(c);
    return r && r->latency_ms > 0 ? pl_qual_score(&r->qual, r->latency_ms) : INT_MAX;
}
static int bw_h_cand_lat_info(int c, uint32_t *fails, uint64_t *lat_at, uint64_t *next_at) {
    const struct pl_cand *r = pl_peek(c);
    if (!r) return 0;
    *fails = r->fails;
    *lat_at = r->lat_at;
    *next_at = r->next;
    return 1;
}
static int bw_h_svc_enabled(void) { return g_pl.svc_n > 0; }
static int bw_h_probe_reach(const int *cands, size_t n, int timeout_ms, char *ok, int *err) {
    if (!g_pl.cf.proto->reach) return -1;
    const void *nd[POOL_WALK_DOWN];
    if (n > POOL_WALK_DOWN) n = POOL_WALK_DOWN;
    for (size_t i = 0; i < n; i++) nd[i] = pl_node(cands[i]);
    return pool_reach_some(g_pl.cf.proto, nd, n, timeout_ms, ok, err);
}
static void bw_h_note_lat_net(int c, int ok, int ttfb, uint64_t now, unsigned net_gen) {
    pl_note_lat_net(c, ok, ttfb, now, net_gen);
    pl_qual_record_cand_locked(c, ok, ok ? ttfb : 0, now);
}
static unsigned bw_h_net_gen(void) { return g_pl.net_gen; }
static int bw_h_probe_bw(int c, const struct pool_bw_cfg *cfg, int (*stop)(void *), void *ud,
                         struct pool_bw_sample *out) {
    return g_pl.cf.proto->bw(pl_node(c), cfg, stop, ud, out);
}
static const char *bw_h_node_name(int c) { return g_pl.cf.proto->name(pl_node(c)); }
static int bw_h_before_net(int c) {
    const struct pl_cand *r = pl_peek(c);
    return r && r->lat_at && r->lat_at < g_pl.lat_force_at;
}
static uint64_t bw_h_net_at(void) { return g_pl.net_at; }
static uint64_t bw_h_node_key(int c) { return g_pl.cf.bw_key ? g_pl.cf.bw_key(c) : 0; }
static void bw_h_want_move(void) {
    g_pl.lmv_on = 1;
    pthread_cond_signal(&g_pl.cv);
}
static int bw_h_pool_interval_s(void) { return g_pl.cf.interval_s; }
static int bw_h_pool_sel_iv_s(void) { return g_pl.cf.selected_check_interval_s; }
static int bw_h_pool_tolerance_ms(void) { return g_pl.cf.tolerance_ms; }
static int bw_h_fb_active(void) { return g_pl.fb_cand >= 0; }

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
    unsigned any_why = 0, any_finish = 0, any_due = 0, any_up = 0, any_host = 0, any_sender = 0;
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
        any_sender |= !!o->sender;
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
    g_pl.hand = 0;
    if (g_pl.cf.interrupt < POOL_INT_DEAD || g_pl.cf.interrupt > POOL_INT_ALL)
        g_pl.cf.interrupt = POOL_INT_DEAD;
    struct pool_bw_host bh = {
        .mu = &g_pl.mu, .bw_cv = &g_pl.bw_cv,
        .now_ms = pl_now_ms, .sel_n = bw_h_sel_n, .sel_at = bw_h_sel_at,
        .slot_n = bw_h_slot_n, .slot_node = bw_h_slot_node, .slot_up = bw_h_slot_up,
        .slot_nudge = bw_h_slot_nudge, .taken = pl_taken,
        .cand_reachable = pl_cand_reachable_locked, .cand_unstable = pl_cand_unstable_locked,
        .cand_score = bw_h_cand_score, .cand_lat_info = bw_h_cand_lat_info,
        .lat_age_ms = pl_lat_age_ms_locked,
        .svc_enabled = bw_h_svc_enabled, .fit_tier = pl_fit_tier,
        .probe_reach = pc->proto->reach ? bw_h_probe_reach : NULL,
        .probe_node = pl_probe_timed, .unreached = pl_unreached,
        .note_lat_net = bw_h_note_lat_net, .net_gen = bw_h_net_gen,
        .node_back = pl_node_back, .probe_bw = pc->proto->bw ? bw_h_probe_bw : NULL,
        .node_name = bw_h_node_name,
        .enter_idle = pl_enter_idle_locked, .before_net = bw_h_before_net, .want_move = bw_h_want_move,
        .net_at = bw_h_net_at, .node_key = bw_h_node_key,
        .user_bytes = stack_user_bytes,
        .pool_interval_s = bw_h_pool_interval_s, .pool_sel_iv_s = bw_h_pool_sel_iv_s,
        .pool_tolerance_ms = bw_h_pool_tolerance_ms, .pool_reach_ms = pl_reach_ms,
        .fb_active = bw_h_fb_active,
        .emit_state = ctl_emit_bw, .emit_node = ctl_emit_bw_node,
    };
    g_pl.net_at = 0;
    pool_bw_init(&bh, &g_pl.cf.bw);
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
    g_pl.lmv_on = 0;
    g_pl.esc_on = 0;
    g_pl.outage_swept = 0;
    pthread_mutex_lock(&g_pl.mu);
    pool_bw_on_select_locked(0, NULL, 0, sel->c, sel->n);
    pthread_mutex_unlock(&g_pl.mu);
    g_pl.lat_force_at = 0;
    g_pl.lat_round_at = 0;
    g_pl.lat_round_n = g_pl.lat_round_dead = 0;
    g_pl.lat_span_ms = 0;
    g_pl.full_due = 0;
    __atomic_store_n(&g_pl.last_active_s, 0, __ATOMIC_RELAXED);
    __atomic_store_n(&g_pl.idle, 0, __ATOMIC_RELAXED);
    g_pl.idle_ref_s = 0;
    uint64_t now = pl_now_ms();
    if (g_pl.cf.idle_timeout_s > 0)
        __atomic_store_n(&g_pl.last_active_s, (uint32_t)(now / 1000ull), __ATOMIC_RELAXED);
    for (int i = 0; i < g_pl.cf.active; i++) {
        g_pl.slot[i].node = -1;
        g_pl.slot[i].retry = PL_RETRY_S;
        g_pl.slot[i].due = now;
    }
    g_pl.slot[0].node = pc->first;
    g_pl.slot[0].up = 1;
    g_pl.slot[0].checked_at = g_pl.slot[0].took_at = now;
    g_pl.slot[0].due = pc->checked ? now + (uint64_t)pl_slot_iv_s() * 1000ull : now;
    if (g_pl.cf.select == POOL_SELECT_LATENCY && pc->init_lat) {
        int all_checked = 1, filled = 1;
        for (size_t k = 0; k < pc->sel_n; k++) {
            int c = pc->sel[k];
            int lv = pc->init_lat[k];
            if (lv == 0) {
                all_checked = 0;
                continue;
            }
            if (lv > 0) {
                pl_note_lat_net(c, 1, lv, now, g_pl.net_gen);
                pl_qual_record_cand_locked(c, 1, lv, now);
            } else {
                struct pl_cand *r = pl_peek(c);
                if (!r || !r->fails) {
                    pl_note_lat_net(c, 0, 0, now, g_pl.net_gen);
                } else {
                    r->latency_ms = 0;
                    r->lat_at = 0;
                }
                pl_qual_record_cand_locked(c, 0, 0, now);
            }
        }
        for (int i = 1; i < g_pl.n; i++) {
            int cand = -1;
            if (!pl_order_ex(sel->c, sel->n, i, -1, 0, now, &cand, 1, NULL, 3, 1, 0, 0)) break;
            g_pl.slot[i].node = cand;
            g_pl.slot[i].up = 1;
            g_pl.slot[i].checked_at = g_pl.slot[i].took_at = now;
            g_pl.slot[i].due = now + (uint64_t)pl_slot_iv_s() * 1000ull;
            filled++;
        }
        g_pl.full_due = all_checked ? now + (uint64_t)g_pl.cf.interval_s * 1000ull : now;
        if (all_checked && filled < g_pl.n) {
            g_pl.outage_swept = 1;
            for (int i = 0; i < g_pl.n; i++)
                if (g_pl.slot[i].node < 0) g_pl.slot[i].due = g_pl.full_due;
        }
    } else if (g_pl.cf.select == POOL_SELECT_LATENCY) {
        g_pl.full_due = now;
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
    g_pl_ops.fd_up = pl_fd_up;
    g_pl_ops.has_data = pl_has_data;
    g_pl_ops.pair_ready = pl_pair_ready;
    g_pl_ops.raw_ready = pl_raw_ready;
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
    g_pl_ops.activity = g_pl.cf.idle_timeout_s > 0 ? pl_activity_cb : NULL;
    g_pl_ops.set_host = any_host ? pl_set_host : NULL;
    g_pl_ops.sender = any_sender ? pl_sender : NULL;
    g_pl_ops.flow_open_on = pool_flow_open_on;
    g_pl_ops.plays = pl_plays;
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
    int back[64];
    int ng = 0, nb = 0, drained = 0;
    uint64_t now = pl_now_ms();
    pthread_mutex_lock(&g_pl.mu);
    sel->old = g_pl.sel;
    g_pl.sel = sel;
    int sel_same = sel->old && pl_sel_eq(sel->old, sel);
    g_pl.fb_cand = -1;
    if (!sel_same && g_pl.cf.select == POOL_SELECT_LATENCY) {
        for (size_t k = 0; sel->old && k < sel->old->n; k++) {
            int c = sel->old->c[k];
            if (!pl_in(sel, c)) {
                struct pl_cand *r = pl_peek(c);
                if (r) {
                    memset(&r->qual, 0, sizeof r->qual);
                    r->latency_ms = 0;
                    r->lat_at = 0;
                }
            }
        }
        g_pl.lat_round_at = 0;
        g_pl.full_due = now;
        g_pl.outage_swept = 0;
    }
    pool_bw_on_select_locked(sel_same, sel->old ? sel->old->c : NULL, sel->old ? sel->old->n : 0, c, n);
    for (size_t k = 0; k < n; k++)
        if (!sel->old || !pl_in(sel->old, c[k])) {
            pl_note(c[k], 1, now);
            if (!sel_same && g_pl.cf.select == POOL_SELECT_LATENCY) {
                struct pl_cand *r = pl_peek(c[k]);
                if (r) {
                    memset(&r->qual, 0, sizeof r->qual);
                    r->latency_ms = 0;
                    r->lat_at = 0;
                }
            }
            if (pl_unmark_down(c[k]) && nb < 64) back[nb++] = c[k];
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
            if (!sel_same) sl->probe_now = 1;
        }
    }
    if (drained) g_pl.pub = 1;
    int int_mode = g_pl.cf.interrupt;
    pthread_cond_signal(&g_pl.cv);
    pthread_mutex_unlock(&g_pl.mu);
    for (int k = 0; k < ng; k++) {
        if (int_mode == POOL_INT_ALL)
            fprintf(stderr, PL_LOG_I "node %s left the list - its connections are reset\n", gone[k]);
        else
            fprintf(stderr, PL_LOG_I "node %s left the list — its connections stay on it until they end\n",
                    gone[k]);
    }
    for (int k = 0; k < nb; k++) ctl_emit_node_up(g_pl.cf.proto->name(pl_node(back[k])), back[k]);
    if (drained) stack_nodes_changed();
    return drained;
}

void pool_net(void) {
    pthread_mutex_lock(&g_pl.mu);
    uint64_t now = pl_now_ms();
    if (g_pl.net_gen && now < g_pl.net_at + PL_NET_GAP_MS) g_pl.net_late = 1;
    else pl_net_apply(now);
    pthread_cond_signal(&g_pl.cv);
    pthread_mutex_unlock(&g_pl.mu);
}

int pool_wake(const int *idx, size_t n) {
    pthread_mutex_lock(&g_pl.mu);
    uint64_t now = pl_now_ms();
    for (size_t k = 0; k < n; k++) pl_note(idx[k], 1, now);
    pl_wake_slots(now);
    g_pl.outage_swept = 0;
    if (g_pl.cf.select == POOL_SELECT_LATENCY) {
        g_pl.full_due = now;
        g_pl.lat_round_at = 0;
        g_pl.lat_force_at = pl_ts(now);
    }
    for (int i = 0; i < g_pl.n; i++)
        if (g_pl.slot[i].node < 0 || !g_pl.slot[i].up) g_pl.slot[i].probe_now = 1;
    pthread_cond_signal(&g_pl.cv);
    pthread_mutex_unlock(&g_pl.mu);
    return 0;
}

int pool_idle_default(int select, int interval_s) {
    if (select != POOL_SELECT_LATENCY) return 0;
    return interval_s > POOL_IDLE_TIMEOUT_S ? interval_s : POOL_IDLE_TIMEOUT_S;
}

struct pl_start {
    pthread_mutex_t mu;
    pthread_cond_t cv;
    pool_lat_check_fn check;
    pool_lat_done_fn done;
    void *u;
    int *lat;
    size_t n, at, passed, need;
    int workers, refs, over;
};

static size_t pl_start_next(struct pl_start *s) {
    while (s->at < s->n && s->lat[s->at] != 0) s->at++;
    return s->at < s->n ? s->at++ : s->n;
}

static void pl_start_unref(struct pl_start *s) {
    int last = --s->refs == 0;
    pthread_mutex_unlock(&s->mu);
    if (!last) return;
    pthread_cond_destroy(&s->cv);
    pthread_mutex_destroy(&s->mu);
    free(s);
}

static void *pl_start_worker(void *arg) {
    struct pl_start *s = arg;
    pthread_mutex_lock(&s->mu);
    while (!s->over) {
        size_t k = pl_start_next(s);
        if (k >= s->n) break;
        pthread_mutex_unlock(&s->mu);
        struct pool_lat_res r = { .hs = -1, .ttfb = -1 };
        s->check(s->u, k, &r);
        pthread_mutex_lock(&s->mu);
        if (s->over) break;
        s->lat[k] = !r.ok ? -1 : r.ttfb > 0 ? r.ttfb : 1;
        s->done(s->u, k, &r);
        if (r.ok && ++s->passed >= s->need) s->over = 1;
    }
    s->workers--;
    pthread_cond_signal(&s->cv);
    pl_start_unref(s);
    return NULL;
}

void pool_lat_start(int *lat, size_t n, int active, size_t jobs, pool_lat_check_fn check, pool_lat_done_fn done,
                    void *u) {
    size_t left = 0;
    for (size_t k = 0; k < n; k++) left += lat[k] == 0;
    if (jobs < 1) jobs = 1;
    if (jobs > POOL_LAT_JOBS_MAX) jobs = POOL_LAT_JOBS_MAX;
    if (jobs > left) jobs = left;
    struct pl_start *s = jobs ? calloc(1, sizeof *s) : NULL;
    if (!s) return;
    pthread_mutex_init(&s->mu, NULL);
    pthread_cond_init(&s->cv, NULL);
    s->check = check;
    s->done = done;
    s->u = u;
    s->lat = lat;
    s->n = n;
    s->need = active > 0 ? (size_t)active : 1;
    s->refs = 1;
    pthread_attr_t a;
    pthread_attr_init(&a);
    tstack_set(&a, 256 * 1024);
    pthread_attr_setdetachstate(&a, PTHREAD_CREATE_DETACHED);
    pthread_mutex_lock(&s->mu);
    for (size_t j = 0; j < jobs; j++) {
        pthread_t t;
        if (pthread_create(&t, &a, pl_start_worker, s) != 0) break;
        s->workers++;
        s->refs++;
    }
    pthread_attr_destroy(&a);
    if (!s->workers) {
        s->workers++;
        s->refs++;
        pthread_mutex_unlock(&s->mu);
        pl_start_worker(s);
        pthread_mutex_lock(&s->mu);
    }
    while (!s->over && s->workers) pthread_cond_wait(&s->cv, &s->mu);
    s->over = 1;
    pl_start_unref(s);
}
