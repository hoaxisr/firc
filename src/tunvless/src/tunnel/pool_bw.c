#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/file.h>
#include <time.h>
#include <unistd.h>

#include "atomicfile.h"
#include "bwmem.h"
#include "pool_bw.h"
#include "tstack.h"

#define BW_LOG_W "tunvless[warn]: "
#define BW_WALK_DOWN 16
#define BW_RECOVERY_MAX 3
#define BW_MIB (1024ull * 1024ull)
#define BW_BUSY_MIN BW_MIB
#define BW_DAY_MS 86400000ull
#define BW_AHEAD_SHARE 32
#define BW_STOP_S 2
#define BW_WRITE_RETRY_MS 600000ull

enum pl_bw_mode {
    PL_BW_NONE = 0,
    PL_BW_FULL = 1,
    PL_BW_SELECTED = 2,
    PL_BW_RECOVERY = 3,
};

struct pl_bw_ev {
    int index;
    const char *name;
    double mbps;
    uint64_t bytes;
    int admitted;
    char why[128];
    struct ck ck;
    uint64_t age_s;
};

struct pool_bw_cand {
    double mbps, peak;
    uint64_t at, tried, bytes;
    uint8_t admitted, rate_limited, want;
    char why[128];
    struct ck ck;
};

static struct {
    struct pool_bw_host h;
    struct pool_bw_cfg cfg;
    struct pool_bw_cand *cand;
    size_t cand_n;
    uint32_t gen;
    int running;
    int mode;
    int completed_full;
    int tick;
    int stopping;
    int dl_on;
    uint64_t dl_end;
    uint64_t start_at;
    uint64_t life_ms;
    uint64_t pause_ms;
    struct bwmem mem;
    uint64_t roll_at;
    uint64_t on_disk;
    uint64_t write_retry_at;
    int dirty;
    int write_failed;
    int tell;
} g_bw = { .pause_ms = 1000 };

static uint64_t bw_real_s(void) {
    struct timespec ts;
    clock_gettime(CLOCK_REALTIME, &ts);
    return ts.tv_sec > 0 ? (uint64_t)ts.tv_sec : 0;
}

static uint64_t (*g_bw_wall_s)(void) = bw_real_s;

static const char *bw_mode_name(int mode) {
    switch (mode) {
    case PL_BW_FULL: return "full";
    case PL_BW_SELECTED: return "selected";
    case PL_BW_RECOVERY: return "recovery";
    default: return "";
    }
}

static struct pool_bw_cand *bw_cand(int c) {
    return c >= 0 && (size_t)c < g_bw.cand_n ? &g_bw.cand[c] : NULL;
}

static void bw_cand_room_locked(const int *c, size_t n) {
    size_t need = g_bw.cand_n;
    for (size_t k = 0; k < n; k++)
        if (c[k] >= 0 && (size_t)c[k] >= need) need = (size_t)c[k] + 1;
    if (need == g_bw.cand_n) return;
    struct pool_bw_cand *r = realloc(g_bw.cand, need * sizeof *r);
    if (!r) return;
    memset(r + g_bw.cand_n, 0, (need - g_bw.cand_n) * sizeof *r);
    g_bw.cand = r;
    g_bw.cand_n = need;
}

static uint64_t bw_ts(uint64_t now) { return now ? now : 1; }

static int bw_arr_has(const int *a, size_t n, int v) {
    for (size_t i = 0; i < n; i++)
        if (a[i] == v) return 1;
    return 0;
}

static int bw_sel_has(int c) {
    size_t n = g_bw.h.sel_n();
    for (size_t k = 0; k < n; k++)
        if (g_bw.h.sel_at(k) == c) return 1;
    return 0;
}

static int bw_stop_locked(uint32_t gen) {
    return g_bw.gen != gen;
}

static int bw_stop_cb(void *ud) {
    uint32_t gen = *(const uint32_t *)ud;
    return __atomic_load_n(&g_bw.gen, __ATOMIC_ACQUIRE) != gen;
}

static int bw_sleep_ms(uint64_t ms, uint32_t gen) {
    if (!ms) return bw_stop_cb(&gen);
    pthread_mutex_lock(g_bw.h.mu);
    uint64_t end = g_bw.h.now_ms() + ms;
    while (g_bw.gen == gen) {
        uint64_t now = g_bw.h.now_ms();
        if (now >= end) break;
        struct timespec ts = { .tv_sec = (time_t)(end / 1000ull),
                               .tv_nsec = (long)(end % 1000ull) * 1000000L };
        pthread_cond_timedwait(g_bw.h.bw_cv, g_bw.h.mu, &ts);
    }
    int stopped = bw_stop_locked(gen);
    pthread_mutex_unlock(g_bw.h.mu);
    return stopped;
}

static int bw_active_up_locked(int c) {
    int sn = g_bw.h.slot_n();
    for (int i = 0; i < sn; i++)
        if (g_bw.h.slot_node(i) == c && g_bw.h.slot_up(i)) return 1;
    return 0;
}

static int bw_has_stable_reachable_locked(void) {
    size_t n = g_bw.h.sel_n();
    for (size_t k = 0; k < n; k++) {
        int c = g_bw.h.sel_at(k);
        if (g_bw.h.cand_reachable(c) && !g_bw.h.cand_unstable(c)) return 1;
    }
    return 0;
}

static uint64_t bw_age_ms(uint64_t at, uint64_t now) { return at ? now - at : UINT64_MAX; }

static int bw_fresh_locked(const struct pool_bw_cand *r, uint64_t now) {
    return r && bw_age_ms(r->at, now) <= g_bw.life_ms;
}

static uint64_t bw_since_locked(void) {
    uint64_t net = g_bw.h.net_at();
    return net > g_bw.start_at ? net : g_bw.start_at;
}

static int bw_older(uint64_t at, uint64_t now, uint64_t since) {
    return since && bw_age_ms(at, now) > now - since;
}

static uint64_t bw_sample_bytes(void) { return (uint64_t)g_bw.cfg.sample_mib * BW_MIB; }
static uint64_t bw_day_samples(void) { return (uint64_t)(g_bw.cfg.budget_mib / g_bw.cfg.sample_mib); }

static uint64_t bw_share_ms(size_t nodes, uint64_t samples, int least_s) {
    if (!samples) return UINT64_MAX;
    uint64_t ms = (BW_DAY_MS * nodes + samples - 1) / samples, least = (uint64_t)least_s * 1000ull;
    return ms > least ? ms : least;
}

static uint64_t bw_recheck_ms_locked(void) {
    size_t up = 0;
    for (int i = 0; i < g_bw.h.slot_n(); i++) up += g_bw.h.slot_node(i) >= 0 && g_bw.h.slot_up(i);
    return bw_share_ms(up, bw_day_samples() / 4, g_bw.cfg.selected_interval_s);
}

static uint64_t bw_sweep_ms_locked(void) {
    size_t live = 0, n = g_bw.h.sel_n();
    for (size_t k = 0; k < n; k++) live += g_bw.h.cand_reachable(g_bw.h.sel_at(k)) != 0;
    uint64_t day = bw_day_samples();
    uint64_t ms = bw_share_ms(live, day - day / 4, g_bw.cfg.interval_s);
    g_bw.life_ms = 2 * ms;
    return ms;
}

static int bw_eligible_locked(int c, uint64_t now, int prefer_stable, int use_fresh) {
    if (!g_bw.h.cand_reachable(c)) return 0;
    if (prefer_stable && g_bw.h.cand_unstable(c)) return 0;
    const struct pool_bw_cand *r = bw_cand(c);
    if (!bw_fresh_locked(r, now)) return 0;
    if (!use_fresh) return r->admitted != 0;
    return !r->why[0] && r->mbps > 0.0;
}

int pool_bw_corridor_locked(uint64_t now, struct pool_bw_corridor *out) {
    memset(out, 0, sizeof *out);
    if (!g_bw.cfg.enabled) return 0;
    int initial_full = g_bw.running && g_bw.mode == PL_BW_FULL && !g_bw.completed_full;
    if (g_bw.cfg.strategy == POOL_BW_THROUGHPUT && initial_full && g_bw.cfg.min_mbps <= 0)
        return 0;
    bw_sweep_ms_locked();
    int prefer_stable = bw_has_stable_reachable_locked();
    size_t n = g_bw.h.sel_n();
    int cnt = 0;
    for (size_t k = 0; k < n; k++)
        if (bw_eligible_locked(g_bw.h.sel_at(k), now, prefer_stable, 0)) cnt++;
    int from_admitted = cnt > 0;
    int use_fresh = 0;
    if (cnt == 0) {
        if (g_bw.cfg.strategy != POOL_BW_THROUGHPUT || initial_full) return 0;
        for (size_t k = 0; k < n; k++)
            if (bw_eligible_locked(g_bw.h.sel_at(k), now, prefer_stable, 1)) cnt++;
        if (cnt == 0) return 0;
        use_fresh = 1;
    }
    double floor = 0.0;
    if (g_bw.cfg.strategy == POOL_BW_THROUGHPUT) {
        double best = 0.0;
        for (size_t k = 0; k < n; k++) {
            int c = g_bw.h.sel_at(k);
            if (!bw_eligible_locked(c, now, prefer_stable, use_fresh)) continue;
            const struct pool_bw_cand *r = bw_cand(c);
            if (r && r->mbps > best) best = r->mbps;
        }
        floor = best / (1.0 + (double)g_bw.cfg.speed_tolerance / 100.0);
    }
    out->active = cnt;
    out->prefer_stable = prefer_stable;
    out->from_admitted = from_admitted;
    out->use_fresh = use_fresh;
    out->floor = floor;
    return cnt;
}

static int bw_tier_locked(int c, uint64_t now, const struct pool_bw_corridor *cor) {
    if (!g_bw.h.cand_reachable(c)) return 0;
    if (cor->prefer_stable && g_bw.h.cand_unstable(c)) return 1;
    const struct pool_bw_cand *r = bw_cand(c);
    if (bw_eligible_locked(c, now, cor->prefer_stable, cor->use_fresh)) {
        if (g_bw.cfg.strategy == POOL_BW_QUALIFY || r->mbps >= cor->floor) return 4;
    }
    if (g_bw.cfg.strategy == POOL_BW_THROUGHPUT &&
        (!bw_fresh_locked(r, now) || ((!r->why[0] || r->rate_limited) && r->mbps > 0.0)))
        return 3;
    return 2;
}

void pool_bw_order_key_locked(int c, uint64_t now, const struct pool_bw_corridor *cor,
                              int *tier_out, uint64_t *ord_out) {
    int bt = bw_tier_locked(c, now, cor);
    int sc = g_bw.h.cand_score(c);
    if (bt == 4) {
        *tier_out = 0;
        *ord_out = (uint64_t)(sc < 0 ? 0 : sc);
    } else if (bt == 3) {
        const struct pool_bw_cand *r = bw_cand(c);
        double mb = bw_fresh_locked(r, now) ? r->mbps : cor->floor;
        if (mb > 1e9) mb = 1e9;
        uint64_t sc16 = (uint64_t)(uint16_t)(sc > 65535 ? 65535 : (sc < 0 ? 0 : sc));
        *tier_out = 1;
        *ord_out = ((1000000000000ull - (uint64_t)(mb * 1000.0)) << 16) | sc16;
    } else if (bt == 2) {
        *tier_out = 2;
        *ord_out = (uint64_t)(sc < 0 ? 0 : sc);
    } else {
        *tier_out = 3;
        *ord_out = (uint64_t)(sc < 0 ? 0 : sc);
    }
}

int pool_bw_is_speed_degraded_locked(int c, uint64_t now) {
    struct pool_bw_corridor cor;
    if (!pool_bw_corridor_locked(now, &cor)) return 0;
    const struct pool_bw_cand *r = bw_cand(c);
    if (!bw_fresh_locked(r, now) || r->rate_limited) return 0;
    if (bw_tier_locked(c, now, &cor) == 4) return 0;
    if (!g_bw.h.cand_unstable(c)) return 1;
    if (g_bw.cfg.strategy == POOL_BW_THROUGHPUT)
        return (cor.from_admitted && !r->admitted) || r->why[0] || r->mbps < cor.floor;
    return !r->admitted;
}

static int bw_sim_has(const int sim_node[64], int sn, int c) {
    for (int i = 0; i < sn; i++)
        if (sim_node[i] == c) return 1;
    return 0;
}

static int bw_lat_current_locked(int c, uint64_t now, uint64_t max_age) {
    uint32_t fails;
    uint64_t lat_at = 0, next_at;
    return g_bw.h.cand_lat_info(c, &fails, &lat_at, &next_at) && lat_at && now >= lat_at && now - lat_at <= max_age;
}

static int bw_pick_move_locked(const int sim_node[64], int sn, uint64_t now, const struct pool_bw_corridor *cor,
                               int *slot, int *cand) {
    size_t sel_n = g_bw.h.sel_n();
    double spd_mul = 1.0 + (double)g_bw.cfg.speed_tolerance / 100.0;
    uint64_t max_age = g_bw.h.lat_age_ms();
    int svc_on = g_bw.h.svc_enabled();
    int pick_slot = -1, pick_c = -1, pick_bt = -1, pick_wt = 5, pick_bsc = INT_MAX, pick_wsc = -1;
    double pick_bmp = 0.0, pick_wmp = 0.0;
    for (int i = 0; i < sn; i++) {
        if (!g_bw.h.slot_up(i) || sim_node[i] < 0 || g_bw.h.before_net(sim_node[i])) continue;
        int sc_node = sim_node[i];
        int wt = bw_tier_locked(sc_node, now, cor);
        const struct pool_bw_cand *wr = bw_cand(sc_node);
        int wsc = wt ? g_bw.h.cand_score(sc_node) : INT_MAX;
        double wmp = wr ? wr->mbps : 0.0;
        int wknown = bw_fresh_locked(wr, now);
        int want_fit = svc_on ? g_bw.h.fit_tier(sc_node) : 0;

        int bc = -1, bt = -1, bsc = INT_MAX;
        double bmp = 0.0;
        for (size_t k = 0; k < sel_n; k++) {
            int c = g_bw.h.sel_at(k);
            if (bw_sim_has(sim_node, sn, c) || !g_bw.h.cand_reachable(c) || g_bw.h.before_net(c)) continue;
            if (!bw_lat_current_locked(c, now, max_age)) continue;
            if (svc_on && g_bw.h.fit_tier(c) != want_fit) continue;
            int t = bw_tier_locked(c, now, cor);
            const struct pool_bw_cand *r = bw_cand(c);
            if (t == 3 && wt == 3 && bw_fresh_locked(r, now) != wknown) continue;
            int sc = t ? g_bw.h.cand_score(c) : INT_MAX;
            double mb = r ? r->mbps : 0.0;
            int better = bc < 0 || t > bt;
            if (!better && t == bt) {
                if (t == 3 && wknown) better = mb > bmp || (mb == bmp && sc < bsc);
                else better = sc < bsc;
            }
            if (better) { bc = c; bt = t; bsc = sc; bmp = mb; }
        }
        if (bc < 0 || bt < wt) continue;
        if (bt != 3 && bsc == INT_MAX) continue;
        if (bt == wt) {
            if (bt == 3 && wknown) {
                if (!(bmp > wmp * spd_mul)) continue;
            } else {
                int margin = g_bw.h.pool_tolerance_ms();
                if ((!cor->prefer_stable || bt == 1) && bsc / 2 > margin) margin = bsc / 2;
                if (wsc != INT_MAX && bsc + margin >= wsc) continue;
            }
        }
        int take = pick_slot < 0 || wt < pick_wt;
        if (!take && wt == pick_wt) {
            if (wt == 3) take = wmp < pick_wmp || (wmp == pick_wmp && wsc > pick_wsc);
            else take = wsc > pick_wsc;
        }
        if (!take && wt == pick_wt && (wt != 3 || wmp == pick_wmp) && wsc == pick_wsc) {
            take = bt > pick_bt || (bt == pick_bt &&
                   (bt == 3 ? bmp > pick_bmp : bsc < pick_bsc));
        }
        if (take) {
            pick_slot = i;
            pick_c = bc;
            pick_bt = bt;
            pick_wt = wt;
            pick_bsc = bsc;
            pick_wsc = wsc;
            pick_bmp = bmp;
            pick_wmp = wmp;
        }
    }
    if (pick_slot < 0) return 0;
    *slot = pick_slot;
    *cand = pick_c;
    return 1;
}

static int bw_slots_locked(int node[64]) {
    int sn = g_bw.h.slot_n();
    if (sn > 64) sn = 64;
    for (int i = 0; i < sn; i++) node[i] = g_bw.h.slot_node(i);
    return sn;
}

static int bw_sim_moves_locked(int sim_node[64], uint64_t now) {
    int sn = bw_slots_locked(sim_node), slot, cand;
    struct pool_bw_corridor cor;
    if (g_bw.h.fb_active() || !pool_bw_corridor_locked(now, &cor)) return sn;
    for (int k = 0; k < 64 && bw_pick_move_locked(sim_node, sn, now, &cor, &slot, &cand); k++)
        sim_node[slot] = cand;
    return sn;
}

static void bw_snap_locked(int c, struct pl_bw_ev *ev) {
    const struct pool_bw_cand *r = bw_cand(c);
    ev->index = c;
    ev->name = g_bw.h.node_name(c);
    ev->mbps = r ? r->mbps : 0.0;
    ev->bytes = r ? r->bytes : 0;
    ev->admitted = r ? r->admitted : 0;
    snprintf(ev->why, sizeof ev->why, "%s", r ? r->why : "");
    if (r) ev->ck = r->ck;
    else ck_fill(&ev->ck, CK_OTHER, NULL);
    ev->age_s = r && r->at ? bw_age_ms(r->at, g_bw.h.now_ms()) / 1000ull : 0;
}

static void bw_emit_node(const struct pl_bw_ev *ev) {
    if (g_bw.h.emit_node)
        g_bw.h.emit_node(ev->index, ev->name, ev->mbps, ev->bytes, ev->admitted, ev->why, &ev->ck, ev->age_s);
}

static void bw_emit_state(int running, int mode) {
    pthread_mutex_lock(g_bw.h.mu);
    uint64_t spent = g_bw.mem.spent;
    pthread_mutex_unlock(g_bw.h.mu);
    if (g_bw.h.emit_state) g_bw.h.emit_state(running, bw_mode_name(mode), spent);
}

static void bw_tell_locked(void) {
    if (!g_bw.tell) return;
    g_bw.tell = 0;
    pthread_mutex_unlock(g_bw.h.mu);
    bw_emit_state(0, PL_BW_NONE);
    pthread_mutex_lock(g_bw.h.mu);
    for (size_t k = 0; k < g_bw.h.sel_n(); k++) {
        int c = g_bw.h.sel_at(k);
        const struct pool_bw_cand *r = bw_cand(c);
        if (!r || !r->at) continue;
        struct pl_bw_ev ev;
        bw_snap_locked(c, &ev);
        pthread_mutex_unlock(g_bw.h.mu);
        bw_emit_node(&ev);
        pthread_mutex_lock(g_bw.h.mu);
    }
}

static int bw_passes_floor(const struct pool_bw_sample *s) {
    return !s->why[0] && s->mbps > 0.0 &&
           (g_bw.cfg.min_mbps <= 0 || s->mbps >= (double)g_bw.cfg.min_mbps);
}

static void bw_store_locked(int c, const struct pool_bw_cand *r, uint64_t now) {
    struct bwmem_ent e = { g_bw.h.node_key(c), r->at, r->mbps, 0 };
    if (!r->at) return;
    if (r->admitted) e.flags |= BWMEM_ADMITTED;
    if (r->rate_limited) e.flags |= BWMEM_RATE_LIMITED;
    else if (r->why[0]) e.flags |= BWMEM_FAILED;
    bwmem_put(&g_bw.mem, &e, now);
    g_bw.dirty = 1;
}

static int bw_restore_locked(int c, uint64_t now) {
    const struct bwmem_ent *e = bwmem_find(&g_bw.mem, g_bw.h.node_key(c));
    struct pool_bw_cand *r = bw_cand(c);
    if (!r) return 0;
    memset(r, 0, sizeof *r);
    if (!e) return 0;
    r->at = bw_ts(e->at_ms);
    r->mbps = e->mbps;
    r->admitted = (e->flags & BWMEM_ADMITTED) != 0;
    r->rate_limited = (e->flags & BWMEM_RATE_LIMITED) != 0;
    if (r->rate_limited) {
        snprintf(r->why, sizeof r->why, "HTTP status 429");
        ck_fill(&r->ck, CK_BW_LIMITED, "429");
    } else if (e->flags & BWMEM_FAILED) {
        snprintf(r->why, sizeof r->why, "the last check failed");
        ck_fill(&r->ck, CK_BW_FAILED, NULL);
    }
    return bw_fresh_locked(r, now);
}

static void bw_record_locked(int c, const struct pool_bw_sample *s, int slow, int active, int recheck,
                             uint64_t now) {
    struct pool_bw_cand *r = bw_cand(c);
    if (!r) return;
    r->rate_limited = 0;
    r->at = bw_ts(now);
    r->mbps = s->mbps;
    r->bytes = s->bytes;
    snprintf(r->why, sizeof r->why, "%s", s->why);
    r->ck = s->ck;
    r->admitted = (uint8_t)bw_passes_floor(s);
    if (!s->why[0] && (!active || (slow ? !recheck : s->mbps > r->peak))) r->peak = s->mbps;
    bw_store_locked(c, r, now);
}

static int bw_is_selected_degraded(const struct pool_bw_sample *s, double prev_peak, double best_other) {
    if (s->why[0]) return 1;
    if (g_bw.cfg.min_mbps > 0 && s->mbps < (double)g_bw.cfg.min_mbps) return 1;
    if (g_bw.cfg.strategy != POOL_BW_THROUGHPUT) return 0;
    double tol = 1.0 + (double)g_bw.cfg.speed_tolerance / 100.0;
    if (best_other > 0.0 && s->mbps < best_other / tol) return 1;
    return prev_peak > 0.0 && s->mbps < prev_peak / 2.0;
}

static int bw_beats_degraded_locked(int cand_c, int deg_c, uint64_t now) {
    const struct pool_bw_cand *cr = bw_cand(cand_c);
    const struct pool_bw_cand *dr = bw_cand(deg_c);
    if (!bw_fresh_locked(cr, now) || !cr->admitted) return 0;
    if (cr->why[0] || cr->mbps <= 0.0) return 0;
    if (g_bw.cfg.min_mbps > 0 && cr->mbps < (double)g_bw.cfg.min_mbps) return 0;
    if (g_bw.cfg.strategy != POOL_BW_THROUGHPUT) return 1;
    if (!dr || dr->why[0]) return 1;
    return cr->mbps > dr->mbps * (1.0 + (double)g_bw.cfg.speed_tolerance / 100.0);
}

static void bw_selected_cmp_locked(int node, uint64_t now, double *best_other, double *prev_peak) {
    const struct pool_bw_cand *nr = bw_cand(node);
    *prev_peak = nr ? nr->peak : 0.0;
    *best_other = 0.0;
    int prefer_stable = bw_has_stable_reachable_locked();
    size_t n = g_bw.h.sel_n();
    for (size_t k = 0; k < n; k++) {
        int c = g_bw.h.sel_at(k);
        if (c == node || g_bw.h.taken(c, -1) || !g_bw.h.cand_reachable(c)) continue;
        if (prefer_stable && g_bw.h.cand_unstable(c)) continue;
        const struct pool_bw_cand *r = bw_cand(c);
        if (!bw_fresh_locked(r, now) || r->why[0] || r->mbps <= 0.0) continue;
        if (r->mbps > *best_other) *best_other = r->mbps;
    }
}

static void bw_refresh_reach(const int *members, size_t n, uint32_t gen, uint8_t *skip_bw) {
    size_t *todo = malloc((n ? n : 1) * sizeof *todo);
    if (!todo) return;
    size_t tn = 0;
    uint64_t iv = (uint64_t)g_bw.h.pool_interval_s() * 1000ull;
    int split = g_bw.h.pool_sel_iv_s() > 0;
    pthread_mutex_lock(g_bw.h.mu);
    uint64_t now = g_bw.h.now_ms();
    for (size_t i = 0; i < n; i++) {
        int c = members[i];
        uint32_t fails = 0;
        uint64_t lat_at = 0, next_at = 0;
        int has_r = g_bw.h.cand_lat_info(c, &fails, &lat_at, &next_at);
        if (bw_active_up_locked(c)) {
            if (has_r && !fails && lat_at > 0) {
                if (split) continue;
                if (now >= lat_at && now - lat_at <= iv) continue;
            }
            todo[tn++] = i;
            continue;
        }
        if (!has_r || (!fails && (!lat_at || now < lat_at || now - lat_at > iv * 2ull)) ||
            (fails && now >= next_at))
            todo[tn++] = i;
    }
    pthread_mutex_unlock(g_bw.h.mu);

    for (size_t at = 0; at < tn; at += BW_WALK_DOWN) {
        pthread_mutex_lock(g_bw.h.mu);
        int stop = bw_stop_locked(gen);
        unsigned bgen = g_bw.h.net_gen();
        pthread_mutex_unlock(g_bw.h.mu);
        if (stop) break;
        size_t m = tn - at < BW_WALK_DOWN ? tn - at : BW_WALK_DOWN;
        char ok[BW_WALK_DOWN];
        int err[BW_WALK_DOWN] = { 0 };
        memset(ok, 1, sizeof ok);
        if (g_bw.h.probe_reach) {
            int cands[BW_WALK_DOWN];
            for (size_t j = 0; j < m; j++) cands[j] = members[todo[at + j]];
            if (g_bw.h.probe_reach(cands, m, g_bw.h.pool_reach_ms(), ok, err) < 0)
                memset(ok, 1, sizeof ok);
        }
        for (size_t j = 0; j < m; j++) {
            size_t idx = todo[at + j];
            int c = members[idx];
            pthread_mutex_lock(g_bw.h.mu);
            stop = bw_stop_locked(gen);
            unsigned pgen = g_bw.h.net_gen();
            pthread_mutex_unlock(g_bw.h.mu);
            if (stop) break;
            if (!ok[j]) {
                g_bw.h.unreached(c, err[j]);
                pthread_mutex_lock(g_bw.h.mu);
                if (!bw_stop_locked(gen)) {
                    uint64_t pnow = g_bw.h.now_ms();
                    if (bw_active_up_locked(c)) {
                        g_bw.h.slot_nudge(c, pnow);
                        if (skip_bw) skip_bw[idx] = 1;
                    } else if (bw_sel_has(c)) {
                        g_bw.h.note_lat_net(c, 0, -1, pnow, bgen);
                    }
                }
                pthread_mutex_unlock(g_bw.h.mu);
                continue;
            }
            char why[256];
            int ttfb = -1;
            int rc = g_bw.h.probe_node(c, why, sizeof why, &ttfb);
            int notify_back = 0;
            pthread_mutex_lock(g_bw.h.mu);
            if (!bw_stop_locked(gen)) {
                uint64_t pnow = g_bw.h.now_ms();
                if (rc == 0) {
                    if (bw_sel_has(c)) g_bw.h.note_lat_net(c, 1, ttfb, pnow, pgen);
                    notify_back = !bw_active_up_locked(c);
                } else if (bw_active_up_locked(c)) {
                    g_bw.h.slot_nudge(c, pnow);
                    if (skip_bw) skip_bw[idx] = 1;
                } else if (bw_sel_has(c)) {
                    g_bw.h.note_lat_net(c, 0, -1, pnow, pgen);
                }
            }
            pthread_mutex_unlock(g_bw.h.mu);
            if (notify_back) g_bw.h.node_back(c);
        }
    }
    free(todo);
}

static int bw_was_busy(uint64_t before, const struct pool_bw_sample *s) {
    uint64_t now = g_bw.h.user_bytes(), own = s->bytes > BW_BUSY_MIN ? s->bytes : BW_BUSY_MIN;
    return now > before && now - before > own / 8;
}

static void bw_roll_locked(void) {
    uint64_t now = g_bw.h.now_ms();
    if (!bwmem_roll(&g_bw.mem, g_bw_wall_s(), now - g_bw.roll_at >= BW_DAY_MS)) return;
    g_bw.roll_at = now;
    g_bw.on_disk = 0;
    g_bw.dirty = 1;
}

static int bw_affords_locked(int recheck) {
    bw_roll_locked();
    uint64_t budget = (uint64_t)g_bw.cfg.budget_mib * BW_MIB, one = bw_sample_bytes();
    if (one > budget || g_bw.mem.spent > budget - one) return 0;
    if (recheck || !g_bw.cfg.adaptive) return 1;
    return g_bw.mem.spent - g_bw.mem.rechecked + one <= budget - bw_day_samples() / 4 * one;
}

static enum pool_bw_pick bw_judge_locked(int old_c, int new_c, uint64_t since, uint64_t now) {
    struct pool_bw_cand *pair[2] = { bw_cand(old_c), bw_cand(new_c) };
    int old = 0, tried = 0;
    for (int k = 0; k < 2; k++) {
        if (!bw_fresh_locked(pair[k], now) || !bw_older(pair[k]->at, now, since)) continue;
        pair[k]->want = 1;
        old = 1;
        tried |= !bw_older(pair[k]->tried, now, since);
    }
    if (!old) return POOL_BW_MOVE;
    pool_bw_tick_locked();
    return tried || g_bw.write_failed || !bw_affords_locked(0) ? POOL_BW_LATENCY : POOL_BW_WAIT;
}

int pool_bw_pick_locked(uint64_t now, int *slot, int *cand) {
    if (!g_bw.cfg.enabled || g_bw.h.fb_active()) return POOL_BW_LATENCY;
    if (g_bw.running && (g_bw.mode == PL_BW_SELECTED || g_bw.mode == PL_BW_RECOVERY)) return POOL_BW_WAIT;
    struct pool_bw_corridor cor;
    if (!pool_bw_corridor_locked(now, &cor)) return POOL_BW_LATENCY;
    int node[64];
    int sn = bw_slots_locked(node);
    if (!bw_pick_move_locked(node, sn, now, &cor, slot, cand)) return POOL_BW_STAY;
    enum pool_bw_pick rc = bw_judge_locked(node[*slot], *cand, bw_since_locked(), now);
    return rc == POOL_BW_LATENCY ? bw_judge_locked(node[*slot], *cand, g_bw.h.net_at(), now) : rc;
}

int pool_bw_yields_locked(int old_c, int new_c, uint64_t now) {
    return bw_judge_locked(old_c, new_c, g_bw.h.net_at(), now) == POOL_BW_LATENCY;
}

static int bw_save(uint64_t ahead) {
    uint8_t buf[BWMEM_FILE_MAX];
    pthread_mutex_lock(g_bw.h.mu);
    uint64_t spent = g_bw.mem.spent + ahead;
    size_t n = bwmem_encode(&g_bw.mem, spent, g_bw_wall_s(), g_bw.h.now_ms(), buf);
    g_bw.dirty = 0;
    pthread_mutex_unlock(g_bw.h.mu);
    if (!g_bw.cfg.mem_path) return 0;
    int failed = atomicfile_write(g_bw.cfg.mem_path, buf, n) != 0;
    int err = errno;
    pthread_mutex_lock(g_bw.h.mu);
    int first = failed && !g_bw.write_failed;
    g_bw.write_failed = failed;
    g_bw.write_retry_at = failed ? g_bw.h.now_ms() + BW_WRITE_RETRY_MS : 0;
    if (failed) g_bw.dirty = 1;
    else g_bw.on_disk = spent;
    pthread_mutex_unlock(g_bw.h.mu);
    if (first)
        fprintf(stderr, BW_LOG_W "cannot write the bandwidth memory %s: %s\n", g_bw.cfg.mem_path, strerror(err));
    return failed ? -1 : 0;
}

static void bw_settle(int recheck, uint64_t took) {
    uint64_t one = bw_sample_bytes();
    pthread_mutex_lock(g_bw.h.mu);
    g_bw.mem.spent = g_bw.mem.spent >= one ? g_bw.mem.spent - one + took : took;
    if (recheck) g_bw.mem.rechecked = g_bw.mem.rechecked >= one ? g_bw.mem.rechecked - one + took : took;
    g_bw.dirty = 1;
    pthread_mutex_unlock(g_bw.h.mu);
}

static int bw_charge(int recheck) {
    uint64_t one = bw_sample_bytes(), hold = (uint64_t)g_bw.cfg.budget_mib * BW_MIB / BW_AHEAD_SHARE;
    pthread_mutex_lock(g_bw.h.mu);
    int ok = bw_affords_locked(recheck);
    if (ok) {
        g_bw.mem.spent += one;
        if (recheck) g_bw.mem.rechecked += one;
    }
    int write = ok && g_bw.mem.spent > g_bw.on_disk;
    pthread_mutex_unlock(g_bw.h.mu);
    if (!write || bw_save(hold > one ? hold - one : 0) == 0) return ok;
    bw_settle(recheck, 0);
    return 0;
}

enum bw_got { BW_HALT, BW_DONE, BW_SLOW };

static int bw_turn_take(int *fd) {
    char path[PATH_MAX];
    *fd = -1;
    if (!g_bw.cfg.mem_path) return 1;
    const char *name = strrchr(g_bw.cfg.mem_path, '/');
    int dir = name ? (int)(name - g_bw.cfg.mem_path) + 1 : 0;
    if ((size_t)snprintf(path, sizeof path, "%.*sbw.lock", dir, g_bw.cfg.mem_path) >= sizeof path) return 1;
    int lock = open(path, O_RDWR | O_CREAT | O_CLOEXEC, 0600);
    if (lock < 0) return 1;
    if (flock(lock, LOCK_EX | LOCK_NB) != 0 && errno == EWOULDBLOCK) {
        close(lock);
        return 0;
    }
    *fd = lock;
    return 1;
}

static int bw_turn_wait(uint32_t gen, int *fd) {
    do {
        if (bw_sleep_ms(g_bw.pause_ms, gen)) return 0;
        pthread_mutex_lock(g_bw.h.mu);
        int idle = g_bw.h.enter_idle(g_bw.h.now_ms());
        pthread_mutex_unlock(g_bw.h.mu);
        if (idle) return 0;
    } while (!bw_turn_take(fd));
    return 1;
}

static void bw_turn_end(int fd) {
    if (fd >= 0) close(fd);
}

static enum bw_got bw_measure(int c, const struct pool_bw_cfg *cfg, uint32_t gen, int recheck) {
    for (int a = 1;; a++) {
        int turn;
        if (!bw_turn_wait(gen, &turn)) return BW_HALT;
        if (!bw_charge(recheck)) {
            bw_turn_end(turn);
            return BW_HALT;
        }
        struct pool_bw_sample s;
        memset(&s, 0, sizeof s);
        pthread_mutex_lock(g_bw.h.mu);
        uint64_t start = g_bw.h.now_ms(), net = g_bw.h.net_at();
        g_bw.dl_on = 1;
        pthread_mutex_unlock(g_bw.h.mu);
        uint64_t user = g_bw.h.user_bytes();
        g_bw.h.probe_bw(c, cfg, bw_stop_cb, &gen, &s);
        bw_turn_end(turn);
        bw_settle(recheck, s.took);
        bw_emit_state(1, g_bw.mode);
        struct pl_bw_ev ev;
        int slow = 0, busy = 0;
        pthread_mutex_lock(g_bw.h.mu);
        g_bw.dl_on = 0;
        g_bw.dl_end = g_bw.h.now_ms();
        bw_sweep_ms_locked();
        struct pool_bw_cand *r = bw_stop_locked(gen) ? NULL : bw_cand(c);
        if (r && !s.rate_limited && bw_fresh_locked(r, g_bw.h.now_ms()) && (s.why[0] || s.mbps < r->mbps)) {
            pthread_mutex_unlock(g_bw.h.mu);
            if (bw_sleep_ms(g_bw.pause_ms, gen)) return BW_HALT;
            busy = bw_was_busy(user, &s);
            pthread_mutex_lock(g_bw.h.mu);
            r = bw_stop_locked(gen) ? NULL : bw_cand(c);
        }
        if (!r) {
            pthread_mutex_unlock(g_bw.h.mu);
            return BW_HALT;
        }
        uint64_t now = g_bw.h.now_ms();
        int moved = g_bw.h.net_at() != net;
        r->tried = bw_ts(moved ? start : now);
        r->want = 0;
        if (moved || busy) {
            pthread_mutex_unlock(g_bw.h.mu);
            return BW_DONE;
        }
        if (s.rate_limited) {
            r->rate_limited = 1;
            snprintf(r->why, sizeof r->why, "%s", s.why);
            r->ck = s.ck;
            bw_store_locked(c, r, now);
        } else {
            int active = bw_active_up_locked(c);
            if (active) {
                double best_other, prev_peak;
                bw_selected_cmp_locked(c, now, &best_other, &prev_peak);
                slow = bw_is_selected_degraded(&s, prev_peak, best_other);
            }
            if (slow && a < cfg->confirmations) {
                pthread_mutex_unlock(g_bw.h.mu);
                continue;
            }
            bw_record_locked(c, &s, slow, active, recheck, now);
        }
        int known = r->at != 0;
        bw_snap_locked(c, &ev);
        pthread_mutex_unlock(g_bw.h.mu);
        if (known) bw_emit_node(&ev);
        return slow ? BW_SLOW : BW_DONE;
    }
}

static int bw_due_locked(const struct pool_bw_cand *r, uint64_t iv, uint64_t now) {
    if (!r) return 0;
    uint64_t tried = bw_age_ms(r->tried, now);
    if (r->want && (bw_older(r->tried, now, bw_since_locked()) || tried >= bw_recheck_ms_locked())) return 1;
    return bw_age_ms(r->at, now) >= iv && tried >= iv;
}

static int bw_next_locked(const int *members, size_t n, const uint8_t *skip, uint64_t now) {
    uint64_t iv = bw_sweep_ms_locked(), best_age = 0;
    int best = -1, best_group = 0, best_score = 0;
    for (size_t i = 0; i < n; i++) {
        int c = members[i];
        const struct pool_bw_cand *r = bw_cand(c);
        if ((skip && skip[i]) || !g_bw.h.cand_reachable(c) || !bw_due_locked(r, iv, now)) continue;
        int group = r && r->want ? 0 : bw_fresh_locked(r, now) ? 2 : 1, score = g_bw.h.cand_score(c);
        uint64_t age = r ? bw_age_ms(r->at, now) : UINT64_MAX;
        int better = best < 0 || group < best_group ||
                     (group == best_group && (group == 1 ? score < best_score : age > best_age));
        if (!better) continue;
        best = (int)i;
        best_group = group;
        best_score = score;
        best_age = age;
    }
    return best;
}

static int bw_run_full(const int *members, size_t n, const struct pool_bw_cfg *bwcfg, uint8_t *skip, uint32_t gen) {
    int any = 0;
    for (;;) {
        pthread_mutex_lock(g_bw.h.mu);
        int i = bw_stop_locked(gen) ? -1 : bw_next_locked(members, n, skip, g_bw.h.now_ms());
        pthread_mutex_unlock(g_bw.h.mu);
        if (i < 0 || bw_measure(members[i], bwcfg, gen, 0) == BW_HALT) return any;
        skip[i] = 1;
        any = 1;
        pthread_mutex_lock(g_bw.h.mu);
        if (bwcfg->min_mbps > 0 || g_bw.completed_full) g_bw.h.want_move();
        pthread_mutex_unlock(g_bw.h.mu);
    }
}

static size_t bw_run_selected(const int *members, size_t n, const struct pool_bw_cfg *bwcfg,
                              uint32_t gen, int *tested, size_t *tested_n, int *deg) {
    size_t deg_n = 0;
    *tested_n = 0;
    for (size_t i = 0; i < n; i++) {
        int c = members[i];
        pthread_mutex_lock(g_bw.h.mu);
        int up = bw_active_up_locked(c);
        pthread_mutex_unlock(g_bw.h.mu);
        if (!up) continue;
        enum bw_got got = bw_measure(c, bwcfg, gen, 1);
        if (got == BW_HALT) break;
        tested[(*tested_n)++] = c;
        if (got == BW_SLOW) deg[deg_n++] = c;
    }
    return deg_n;
}

static int bw_slot_of_locked(int c) {
    int sn = g_bw.h.slot_n();
    for (int i = 0; i < sn; i++)
        if (g_bw.h.slot_up(i) && g_bw.h.slot_node(i) == c) return i;
    return -1;
}

static int bw_next_recovery_cand_locked(const int *deg, size_t deg_n,
                                        const int *tested, size_t tested_n, uint64_t now) {
    int sim_node[64];
    int sn = bw_sim_moves_locked(sim_node, now);

    int all_satisfied = 1;
    int svc_on = g_bw.h.svc_enabled();
    int want_tiers[64];
    size_t want_n = 0;
    for (size_t di = 0; di < deg_n; di++) {
        int s = bw_slot_of_locked(deg[di]);
        if (s < 0) continue;
        int w = sim_node[s];
        if (w >= 0 && !bw_arr_has(tested, tested_n, w)) {
            if (g_bw.h.cand_reachable(w)) return w;
            all_satisfied = 0;
            if (svc_on && want_n < 64) want_tiers[want_n++] = g_bw.h.fit_tier(deg[di]);
            continue;
        }
        int sat = w >= 0 && !bw_arr_has(deg, deg_n, w) &&
                  bw_beats_degraded_locked(w, deg[di], now);
        if (!sat) {
            all_satisfied = 0;
            if (svc_on && want_n < 64) want_tiers[want_n++] = g_bw.h.fit_tier(deg[di]);
        }
    }
    for (int s = 0; s < sn; s++) {
        if (!g_bw.h.slot_up(s)) continue;
        int w = sim_node[s];
        if (w >= 0 && w != g_bw.h.slot_node(s) && !bw_arr_has(tested, tested_n, w) &&
            g_bw.h.cand_reachable(w))
            return w;
    }
    if (all_satisfied) return -1;

    int prefer_stable = bw_has_stable_reachable_locked();
    int best_c = -1, best_sc = INT_MAX;
    double best_mbps = -1.0;
    size_t n = g_bw.h.sel_n();
    for (size_t k = 0; k < n; k++) {
        int c = g_bw.h.sel_at(k);
        if (bw_arr_has(tested, tested_n, c) || g_bw.h.taken(c, -1) || !g_bw.h.cand_reachable(c))
            continue;
        if (svc_on && !bw_arr_has(want_tiers, want_n, g_bw.h.fit_tier(c))) continue;
        if (prefer_stable && g_bw.h.cand_unstable(c)) continue;
        const struct pool_bw_cand *r = bw_cand(c);
        double mb = r ? r->mbps : 0.0;
        int sc = g_bw.h.cand_score(c);
        if (best_c < 0 || mb > best_mbps || (mb == best_mbps && sc < best_sc)) {
            best_c = c;
            best_mbps = mb;
            best_sc = sc;
        }
    }
    return best_c;
}

static void bw_run_recovery(const int *deg, size_t deg_n, int *tested, size_t tested_n,
                            const struct pool_bw_cfg *bwcfg, uint32_t gen) {
    for (int iter = 0; iter < BW_RECOVERY_MAX; iter++) {
        pthread_mutex_lock(g_bw.h.mu);
        if (bw_stop_locked(gen)) { pthread_mutex_unlock(g_bw.h.mu); return; }
        int c = bw_next_recovery_cand_locked(deg, deg_n, tested, tested_n, g_bw.h.now_ms());
        pthread_mutex_unlock(g_bw.h.mu);
        if (c < 0) break;
        tested[tested_n++] = c;
        if (bw_measure(c, bwcfg, gen, 1) == BW_HALT) break;
    }
    pthread_mutex_lock(g_bw.h.mu);
    if (!bw_stop_locked(gen)) {
        int sim_node[64];
        int sn = bw_sim_moves_locked(sim_node, g_bw.h.now_ms());
        for (size_t di = 0; di < deg_n; di++) {
            int dn = deg[di];
            if (!bw_active_up_locked(dn) || !bw_sim_has(sim_node, sn, dn)) continue;
            struct pool_bw_cand *r = bw_cand(dn);
            if (r && !r->why[0] && r->mbps > 0.0) r->peak = r->mbps;
        }
    }
    pthread_mutex_unlock(g_bw.h.mu);
}

int pool_bw_step_locked(void) {
    if (!g_bw.cfg.enabled || !g_bw.h.probe_bw || g_bw.running || g_bw.stopping) return 0;
    if (g_bw.h.enter_idle(g_bw.h.now_ms())) return 0;
    g_bw.tick = 0;
    bw_roll_locked();
    bw_tell_locked();
    uint64_t now = g_bw.h.now_ms();
    if (now < g_bw.write_retry_at) return 0;
    size_t all = g_bw.h.sel_n();
    int *members = malloc((all + 64) * sizeof *members);
    uint8_t *skip = calloc(all + 1, 1);
    if (!members || !skip) {
        free(members);
        free(skip);
        return 0;
    }
    size_t mn = 0;
    if (g_bw.cfg.adaptive && bw_affords_locked(1)) {
        uint64_t iv = bw_recheck_ms_locked();
        int sn = g_bw.h.slot_n();
        for (int i = 0; i < sn && i < 64; i++) {
            int c = g_bw.h.slot_node(i);
            if (c < 0 || !g_bw.h.slot_up(i) || bw_arr_has(members, mn, c)) continue;
            const struct pool_bw_cand *r = bw_cand(c);
            if (r && r->at && iv != UINT64_MAX && bw_age_ms(r->at, now) >= iv && bw_age_ms(r->tried, now) >= iv)
                members[mn++] = c;
        }
    }
    int full = !mn;
    if (full && bw_affords_locked(0)) {
        uint64_t iv = bw_sweep_ms_locked();
        for (size_t k = 0; k < all; k++) {
            int c = g_bw.h.sel_at(k);
            if (bw_due_locked(bw_cand(c), iv, now)) members[mn++] = c;
        }
        if (bw_next_locked(members, mn, skip, now) < 0) mn = 0;
    }
    if (!mn) {
        free(members);
        free(skip);
        return 0;
    }

    uint32_t gen = g_bw.gen;
    struct pool_bw_cfg bwcfg = g_bw.cfg;
    int mode = full ? PL_BW_FULL : PL_BW_SELECTED;
    g_bw.running = 1;
    g_bw.mode = mode;
    pthread_mutex_unlock(g_bw.h.mu);

    bw_emit_state(1, mode);

    if (full) {
        bw_refresh_reach(members, mn, gen, skip);
        int any = bw_run_full(members, mn, &bwcfg, skip, gen);
        pthread_mutex_lock(g_bw.h.mu);
        if (any && !bw_stop_locked(gen)) g_bw.completed_full = 1;
        pthread_mutex_unlock(g_bw.h.mu);
    } else {
        int tested[64 + BW_RECOVERY_MAX], deg[64];
        size_t tested_n = 0;
        size_t deg_n = bw_run_selected(members, mn, &bwcfg, gen, tested, &tested_n, deg);
        pthread_mutex_lock(g_bw.h.mu);
        int go_rec = !bw_stop_locked(gen) && deg_n > 0;
        if (go_rec) g_bw.mode = PL_BW_RECOVERY;
        pthread_mutex_unlock(g_bw.h.mu);
        if (go_rec) {
            bw_emit_state(1, PL_BW_RECOVERY);
            bw_run_recovery(deg, deg_n, tested, tested_n, &bwcfg, gen);
        }
    }

    free(members);
    free(skip);

    pthread_mutex_lock(g_bw.h.mu);
    int dirty = g_bw.dirty && g_bw.h.now_ms() >= g_bw.write_retry_at;
    pthread_mutex_unlock(g_bw.h.mu);
    if (dirty) bw_save(0);

    pthread_mutex_lock(g_bw.h.mu);
    g_bw.running = 0;
    g_bw.mode = PL_BW_NONE;
    int changed = bw_stop_locked(gen);
    if (changed || !full || g_bw.h.enter_idle(g_bw.h.now_ms())) g_bw.tick = 1;
    if (!changed) g_bw.h.want_move();
    pthread_cond_broadcast(g_bw.h.bw_cv);
    pthread_mutex_unlock(g_bw.h.mu);
    bw_emit_state(0, PL_BW_NONE);
    pthread_mutex_lock(g_bw.h.mu);
    return changed;
}

static void *bw_thread(void *arg) {
    (void)arg;
    if (g_bw.dirty) bw_save(0);
    pthread_mutex_lock(g_bw.h.mu);
    for (;;) {
        while (!g_bw.tick || g_bw.stopping || g_bw.h.enter_idle(g_bw.h.now_ms()))
            pthread_cond_wait(g_bw.h.bw_cv, g_bw.h.mu);
        if (pool_bw_step_locked()) g_bw.tick = 1;
    }
    return NULL;
}

void pool_bw_init(const struct pool_bw_host *h, const struct pool_bw_cfg *cfg) {
    free(g_bw.cand);
    g_bw.cand = NULL;
    g_bw.cand_n = 0;
    g_bw.h = *h;
    g_bw.cfg = *cfg;
    __atomic_store_n(&g_bw.gen, 0, __ATOMIC_RELAXED);
    g_bw.running = 0;
    g_bw.stopping = 0;
    g_bw.dl_on = 0;
    g_bw.dl_end = 0;
    g_bw.mode = PL_BW_NONE;
    g_bw.completed_full = 0;
    g_bw.tick = 0;
    g_bw.write_failed = 0;
    g_bw.write_retry_at = 0;
    g_bw.dirty = 0;
    g_bw.start_at = g_bw.roll_at = g_bw.h.now_ms();
    if (!cfg->enabled) return;
    if (bwmem_load(&g_bw.mem, cfg->mem_path, g_bw_wall_s(), g_bw.start_at, (uint64_t)cfg->budget_mib * BW_MIB) < 0) {
        fprintf(stderr, BW_LOG_W "the bandwidth memory %s is unusable: no more checks today\n", cfg->mem_path);
        g_bw.dirty = 1;
    }
    g_bw.on_disk = g_bw.mem.spent;
}

void pool_bw_start(void) {
    if (!g_bw.cfg.enabled || !g_bw.h.probe_bw) return;
    pthread_attr_t ba;
    pthread_attr_init(&ba);
    tstack_set(&ba, 256 * 1024);
    pthread_attr_setdetachstate(&ba, PTHREAD_CREATE_DETACHED);
    pthread_t bt;
    int err = pthread_create(&bt, &ba, bw_thread, NULL);
    pthread_attr_destroy(&ba);
    if (err)
        fprintf(stderr, BW_LOG_W "no bandwidth check thread (%s)\n", strerror(err));
}

void pool_bw_tick_locked(void) {
    if (!g_bw.cfg.enabled) return;
    g_bw.tick = 1;
    pthread_cond_signal(g_bw.h.bw_cv);
}

void pool_bw_signal_locked(void) {
    if (g_bw.cfg.enabled) pthread_cond_signal(g_bw.h.bw_cv);
}

void pool_bw_on_select_locked(int sel_same, const int *old_c, size_t old_n, const int *new_c, size_t new_n) {
    if (!g_bw.cfg.enabled || sel_same) return;
    __atomic_add_fetch(&g_bw.gen, 1, __ATOMIC_RELEASE);
    for (size_t k = 0; old_c && k < old_n; k++) {
        if (bw_arr_has(new_c, new_n, old_c[k])) continue;
        struct pool_bw_cand *r = bw_cand(old_c[k]);
        if (r) memset(r, 0, sizeof *r);
    }
    bw_cand_room_locked(new_c, new_n);
    bw_sweep_ms_locked();
    uint64_t now = g_bw.h.now_ms();
    int any = 0;
    for (size_t k = 0; k < new_n; k++) {
        if (!old_c || !bw_arr_has(old_c, old_n, new_c[k])) {
            any |= bw_restore_locked(new_c[k], now);
        } else {
            const struct pool_bw_cand *r = bw_cand(new_c[k]);
            any |= r && r->at;
        }
    }
    g_bw.completed_full = any;
    g_bw.tell = 1;
    g_bw.tick = 1;
    pthread_cond_signal(g_bw.h.bw_cv);
}

int pool_bw_loaded_locked(uint64_t since) {
    return g_bw.dl_on || (g_bw.dl_end && g_bw.dl_end >= since);
}

void pool_bw_set_pause_ms(uint64_t ms) {
    g_bw.pause_ms = ms;
}

void pool_bw_stop(void) {
    if (!g_bw.cfg.enabled) return;
    struct timespec end;
    clock_gettime(CLOCK_MONOTONIC, &end);
    end.tv_sec += BW_STOP_S;
    pthread_mutex_lock(g_bw.h.mu);
    g_bw.stopping = 1;
    __atomic_add_fetch(&g_bw.gen, 1, __ATOMIC_RELEASE);
    pthread_cond_broadcast(g_bw.h.bw_cv);
    while (g_bw.running && pthread_cond_timedwait(g_bw.h.bw_cv, g_bw.h.mu, &end) == 0) {}
    pthread_mutex_unlock(g_bw.h.mu);
}
