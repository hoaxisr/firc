#define _GNU_SOURCE
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#include "pool_bw.h"
#include "tstack.h"

#define BW_LOG_W "tunvless[warn]: "
#define BW_WALK_DOWN 16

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
};

static struct {
    struct pool_bw_host h;
    struct pool_bw_cfg cfg;
    uint32_t gen;
    int running;
    int mode;
    int completed_full;
    int force;
    int tick;
    uint64_t last_run;
    uint64_t last_sel;
    uint64_t pause_ms;
} g_bw = { .pause_ms = 1000 };

static const char *bw_mode_name(int mode) {
    switch (mode) {
    case PL_BW_FULL: return "full";
    case PL_BW_SELECTED: return "selected";
    case PL_BW_RECOVERY: return "recovery";
    default: return "";
    }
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

static int bw_has_fresh_verdict_locked(const struct pool_bw_cand *r, uint64_t now) {
    if (!r || !r->at || now < r->at || r->rate_limited) return 0;
    uint64_t max_age = (uint64_t)g_bw.cfg.interval_s * 2000ull;
    if (now - r->at > max_age) return 0;
    return r->mbps > 0.0 || r->bad >= g_bw.cfg.confirmations;
}

static int bw_eligible_locked(int c, uint64_t now, int prefer_stable, int use_fresh) {
    if (!g_bw.h.cand_reachable(c)) return 0;
    if (prefer_stable && g_bw.h.cand_unstable(c)) return 0;
    const struct pool_bw_cand *r = g_bw.h.bw_cand(c, 0);
    if (!r || !r->at || now < r->at) return 0;
    uint64_t max_age = (uint64_t)g_bw.cfg.interval_s * 2000ull;
    if (now - r->at > max_age) return 0;
    if (!use_fresh) return r->admitted != 0;
    return !r->why[0] && r->mbps > 0.0;
}

int pool_bw_corridor_locked(uint64_t now, struct pool_bw_corridor *out) {
    memset(out, 0, sizeof *out);
    if (!g_bw.cfg.enabled) return 0;
    int initial_full = g_bw.running && g_bw.mode == PL_BW_FULL && !g_bw.completed_full;
    if (g_bw.cfg.strategy == POOL_BW_THROUGHPUT && initial_full && g_bw.cfg.min_mbps <= 0)
        return 0;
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
            const struct pool_bw_cand *r = g_bw.h.bw_cand(c, 0);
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
    const struct pool_bw_cand *r = g_bw.h.bw_cand(c, 0);
    if (!r) return 2;
    if (bw_eligible_locked(c, now, cor->prefer_stable, cor->use_fresh)) {
        if (g_bw.cfg.strategy == POOL_BW_QUALIFY || r->mbps >= cor->floor) return 4;
    }
    if (g_bw.cfg.strategy == POOL_BW_THROUGHPUT && r->at && now >= r->at &&
        now - r->at <= (uint64_t)g_bw.cfg.interval_s * 2000ull &&
        (!r->why[0] || r->rate_limited) && r->mbps > 0.0)
        return 3;
    return 2;
}

int pool_bw_order_key_locked(int c, uint64_t now, const struct pool_bw_corridor *cor,
                             int *tier_out, uint64_t *ord_out) {
    if (!cor->active || !g_bw.h.cand_reachable(c)) return 0;
    int bt = bw_tier_locked(c, now, cor);
    int sc = g_bw.h.cand_score(c);
    if (bt == 4) {
        *tier_out = 0;
        *ord_out = (uint64_t)(sc < 0 ? 0 : sc);
    } else if (bt == 3) {
        const struct pool_bw_cand *r = g_bw.h.bw_cand(c, 0);
        double mb = r && __builtin_isfinite(r->mbps) && r->mbps > 0.0 ? r->mbps : 0.0;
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
    return 1;
}

int pool_bw_is_speed_degraded_locked(int c, uint64_t now) {
    struct pool_bw_corridor cor;
    if (!pool_bw_corridor_locked(now, &cor)) return 0;
    const struct pool_bw_cand *r = g_bw.h.bw_cand(c, 0);
    if (!bw_has_fresh_verdict_locked(r, now)) return 0;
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

static int bw_rebalance_run_locked(int sim_node[64], int commit, uint64_t now,
                                   int *slots, int *olds, int *news, unsigned *cuts, size_t cap) {
    struct pool_bw_corridor cor;
    if (!pool_bw_corridor_locked(now, &cor)) return -1;
    int nm = 0;
    int sn = g_bw.h.slot_n();
    if (sn > 64) sn = 64;
    size_t sel_n = g_bw.h.sel_n();
    size_t lim = commit ? cap : 64;
    double spd_mul = 1.0 + (double)g_bw.cfg.speed_tolerance / 100.0;
    int svc_on = g_bw.h.svc_enabled();

    while ((size_t)nm < lim) {
        int pick_slot = -1, pick_c = -1, pick_bt = -1, pick_wt = 5, pick_bsc = INT_MAX, pick_wsc = -1;
        double pick_bmp = 0.0, pick_wmp = 0.0;
        for (int i = 0; i < sn; i++) {
            if (!g_bw.h.slot_up(i) || sim_node[i] < 0) continue;
            int sc_node = sim_node[i];
            int wt = bw_tier_locked(sc_node, now, &cor);
            const struct pool_bw_cand *wr = g_bw.h.bw_cand(sc_node, 0);
            int wsc = wt ? g_bw.h.cand_score(sc_node) : INT_MAX;
            double wmp = wr ? wr->mbps : 0.0;
            int want_fit = svc_on ? g_bw.h.fit_tier(sc_node) : 0;

            int bc = -1, bt = -1, bsc = INT_MAX;
            double bmp = 0.0;
            for (size_t k = 0; k < sel_n; k++) {
                int c = g_bw.h.sel_at(k);
                if (bw_sim_has(sim_node, sn, c) || !g_bw.h.cand_reachable(c)) continue;
                if (svc_on && g_bw.h.fit_tier(c) != want_fit) continue;
                int t = bw_tier_locked(c, now, &cor);
                const struct pool_bw_cand *r = g_bw.h.bw_cand(c, 0);
                int sc = t ? g_bw.h.cand_score(c) : INT_MAX;
                double mb = r ? r->mbps : 0.0;
                int better = bc < 0 || t > bt;
                if (!better && t == bt) {
                    if (t == 3) better = mb > bmp || (mb == bmp && sc < bsc);
                    else better = sc < bsc;
                }
                if (better) { bc = c; bt = t; bsc = sc; bmp = mb; }
            }
            if (bc < 0 || bt < wt) continue;
            if (bt != 3 && bsc == INT_MAX) continue;
            if (bt == wt) {
                if (bt == 3) {
                    if (!(bmp > wmp * spd_mul)) continue;
                } else {
                    int margin = g_bw.h.pool_tolerance_ms();
                    if ((!cor.prefer_stable || bt == 1) && bsc / 2 > margin) margin = bsc / 2;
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
        if (pick_slot < 0) break;
        if (commit) {
            unsigned cut = g_bw.h.cut_for(g_bw.h.is_degraded_pair(sim_node[pick_slot], pick_c, now));
            g_bw.h.commit_swap(pick_slot, pick_c, cut, &olds[nm], &news[nm], &slots[nm], &cuts[nm]);
        }
        sim_node[pick_slot] = pick_c;
        nm++;
    }
    return nm;
}

int pool_bw_rebalance_locked(uint64_t now, int from_bw, int *slots, int *olds, int *news,
                             unsigned *cuts, size_t cap) {
    if (!g_bw.cfg.enabled || g_bw.h.fb_active()) return -1;
    if (!from_bw && g_bw.running && (g_bw.mode == PL_BW_SELECTED || g_bw.mode == PL_BW_RECOVERY))
        return 0;
    int sim_node[64];
    int sn = g_bw.h.slot_n();
    for (int i = 0; i < sn && i < 64; i++) sim_node[i] = g_bw.h.slot_node(i);
    return bw_rebalance_run_locked(sim_node, 1, now, slots, olds, news, cuts, cap);
}

static void bw_snap_locked(int c, struct pl_bw_ev *ev) {
    const struct pool_bw_cand *r = g_bw.h.bw_cand(c, 0);
    ev->index = c;
    ev->name = g_bw.h.node_name(c);
    ev->mbps = r ? r->mbps : 0.0;
    ev->bytes = r ? r->bytes : 0;
    ev->admitted = r ? r->admitted : 0;
    snprintf(ev->why, sizeof ev->why, "%s", r ? r->why : "");
}

static int bw_passes_floor(const struct pool_bw_sample *s) {
    return !s->why[0] && s->mbps > 0.0 &&
           (g_bw.cfg.min_mbps <= 0 || s->mbps >= (double)g_bw.cfg.min_mbps);
}

static void bw_record_locked(int c, const struct pool_bw_sample *s, uint64_t now) {
    struct pool_bw_cand *r = g_bw.h.bw_cand(c, 1);
    if (!r) return;
    if (s->rate_limited) {
        r->rate_limited = 1;
        snprintf(r->why, sizeof r->why, "%s", s->why);
        if (!r->at) {
            r->at = bw_ts(now);
            r->mbps = 0.0;
            r->bytes = 0;
        }
        return;
    }
    r->rate_limited = 0;
    r->at = bw_ts(now);
    r->mbps = s->mbps;
    r->bytes = s->bytes;
    snprintf(r->why, sizeof r->why, "%s", s->why);
    if (bw_passes_floor(s)) {
        r->good++;
        r->bad = 0;
        if (r->good >= g_bw.cfg.confirmations) r->admitted = 1;
    } else {
        r->bad++;
        r->good = 0;
        if (r->bad >= g_bw.cfg.confirmations) r->admitted = 0;
    }
}

static void bw_record_degraded_locked(int c, const struct pool_bw_sample *s, int attempts, uint64_t now) {
    struct pool_bw_cand *r = g_bw.h.bw_cand(c, 1);
    if (!r) return;
    r->rate_limited = 0;
    r->at = bw_ts(now);
    r->mbps = s->mbps;
    r->bytes = s->bytes;
    snprintf(r->why, sizeof r->why, "%s", s->why);
    r->good = 0;
    if (bw_passes_floor(s)) {
        r->bad = 0;
    } else {
        r->bad = attempts;
        r->admitted = 0;
    }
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
    const struct pool_bw_cand *cr = g_bw.h.bw_cand(cand_c, 0);
    const struct pool_bw_cand *dr = g_bw.h.bw_cand(deg_c, 0);
    if (!cr || !cr->admitted || !cr->at || now < cr->at) return 0;
    uint64_t max_age = (uint64_t)g_bw.cfg.interval_s * 2000ull;
    if (now - cr->at > max_age) return 0;
    if (cr->why[0] || cr->mbps <= 0.0) return 0;
    if (g_bw.cfg.min_mbps > 0 && cr->mbps < (double)g_bw.cfg.min_mbps) return 0;
    if (g_bw.cfg.strategy != POOL_BW_THROUGHPUT) return 1;
    if (!dr || dr->why[0]) return 1;
    return cr->mbps > dr->mbps * (1.0 + (double)g_bw.cfg.speed_tolerance / 100.0);
}

static void bw_selected_cmp_locked(int node, uint64_t now, double *best_other, double *prev_peak) {
    const struct pool_bw_cand *nr = g_bw.h.bw_cand(node, 0);
    *prev_peak = nr ? nr->peak : 0.0;
    *best_other = 0.0;
    int prefer_stable = bw_has_stable_reachable_locked();
    uint64_t max_age = (uint64_t)g_bw.cfg.interval_s * 2000ull;
    size_t n = g_bw.h.sel_n();
    for (size_t k = 0; k < n; k++) {
        int c = g_bw.h.sel_at(k);
        if (c == node || g_bw.h.taken(c, -1) || !g_bw.h.cand_reachable(c)) continue;
        if (prefer_stable && g_bw.h.cand_unstable(c)) continue;
        const struct pool_bw_cand *r = g_bw.h.bw_cand(c, 0);
        if (!r || r->why[0] || r->mbps <= 0.0 || !r->at || now < r->at || now - r->at > max_age)
            continue;
        if (r->mbps > *best_other) *best_other = r->mbps;
    }
}

static int bw_any_reachable_locked(void) {
    size_t n = g_bw.h.sel_n();
    for (size_t k = 0; k < n; k++)
        if (g_bw.h.cand_reachable(g_bw.h.sel_at(k))) return 1;
    return 0;
}

static void bw_apply_rebalance(uint32_t gen) {
    int slots[64], olds[64], news[64];
    unsigned cuts[64];
    int nm = 0;
    pthread_mutex_lock(g_bw.h.mu);
    if (!bw_stop_locked(gen) && !g_bw.h.fb_active()) {
        uint64_t now = g_bw.h.now_ms();
        nm = pool_bw_rebalance_locked(now, 1, slots, olds, news, cuts, 64);
        if (nm > 0) {
            for (int k = 0; k < nm; k++) g_bw.h.on_want6(slots[k]);
            g_bw.h.on_pub();
        }
    }
    pthread_mutex_unlock(g_bw.h.mu);
    if (nm > 0) g_bw.h.finish_moves(slots, olds, news, (size_t)nm, 1);
}

static void bw_refresh_reach(const int *members, size_t n, int force, uint32_t gen, uint8_t *skip_bw) {
    size_t *todo = malloc((n ? n : 1) * sizeof *todo);
    if (!todo) return;
    size_t tn = 0;
    uint64_t iv = (uint64_t)g_bw.h.pool_interval_s() * 1000ull;
    int split = g_bw.h.pool_sel_iv_s() > 0;
    pthread_mutex_lock(g_bw.h.mu);
    uint64_t now = g_bw.h.now_ms();
    for (size_t i = 0; i < n; i++) {
        int c = members[i];
        if (force) { todo[tn++] = i; continue; }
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

static int bw_run_full(const int *members, size_t n, const struct pool_bw_cfg *bwcfg,
                       const uint8_t *skip_bw, uint32_t gen) {
    int had_reachable = 0;
    for (size_t i = 0; i < n; i++) {
        if (skip_bw && skip_bw[i]) continue;
        int c = members[i];
        pthread_mutex_lock(g_bw.h.mu);
        if (bw_stop_locked(gen) || !g_bw.h.cand_reachable(c)) {
            int stop = bw_stop_locked(gen);
            pthread_mutex_unlock(g_bw.h.mu);
            if (stop) break;
            continue;
        }
        const struct pool_bw_cand *r = g_bw.h.bw_cand(c, 0);
        int attempts = (!r || !r->at) ? bwcfg->confirmations : 1;
        pthread_mutex_unlock(g_bw.h.mu);
        had_reachable = 1;
        int first_full_ok = 1;
        for (int a = 0; a < attempts; a++) {
            if (bw_sleep_ms(g_bw.pause_ms, gen)) return had_reachable;
            struct pool_bw_sample s;
            memset(&s, 0, sizeof s);
            g_bw.h.probe_bw(c, bwcfg, bw_stop_cb, &gen, &s);
            struct pl_bw_ev ev;
            int do_rebal = 0;
            pthread_mutex_lock(g_bw.h.mu);
            if (bw_stop_locked(gen)) { pthread_mutex_unlock(g_bw.h.mu); return had_reachable; }
            bw_record_locked(c, &s, g_bw.h.now_ms());
            if (!s.why[0] && s.mbps > 0.0) {
                struct pool_bw_cand *cr = g_bw.h.bw_cand(c, 0);
                if (cr) {
                    if (first_full_ok) { cr->peak = s.mbps; first_full_ok = 0; }
                    else if (s.mbps > cr->peak) cr->peak = s.mbps;
                }
            }
            bw_snap_locked(c, &ev);
            do_rebal = (a == attempts - 1) && (bwcfg->min_mbps > 0 || g_bw.completed_full);
            pthread_mutex_unlock(g_bw.h.mu);
            if (g_bw.h.emit_node) g_bw.h.emit_node(ev.index, ev.name, ev.mbps, ev.bytes, ev.admitted, ev.why);
            if (do_rebal) bw_apply_rebalance(gen);
            if (s.rate_limited) break;
        }
    }
    return had_reachable;
}

static size_t bw_run_selected(const int *members, size_t n, const struct pool_bw_cfg *bwcfg,
                              uint32_t gen, int *tested, size_t *tested_n, int *deg) {
    size_t deg_n = 0;
    *tested_n = 0;
    for (size_t i = 0; i < n; i++) {
        int c = members[i];
        pthread_mutex_lock(g_bw.h.mu);
        int stop = bw_stop_locked(gen);
        int still_active = !stop && bw_active_up_locked(c);
        pthread_mutex_unlock(g_bw.h.mu);
        if (stop) break;
        if (!still_active) continue;

        int deg_attempts = 0, measured = 0;
        for (int a = 0; a < bwcfg->confirmations; a++) {
            if (bw_sleep_ms(g_bw.pause_ms, gen)) return deg_n;
            struct pool_bw_sample s;
            memset(&s, 0, sizeof s);
            g_bw.h.probe_bw(c, bwcfg, bw_stop_cb, &gen, &s);
            double best_other = 0.0, prev_peak = 0.0;
            struct pl_bw_ev ev;
            pthread_mutex_lock(g_bw.h.mu);
            if (bw_stop_locked(gen)) { pthread_mutex_unlock(g_bw.h.mu); return deg_n; }
            measured = 1;
            uint64_t now = g_bw.h.now_ms();
            bw_selected_cmp_locked(c, now, &best_other, &prev_peak);
            if (s.rate_limited) {
                bw_record_locked(c, &s, now);
                bw_snap_locked(c, &ev);
                pthread_mutex_unlock(g_bw.h.mu);
                if (g_bw.h.emit_node) g_bw.h.emit_node(ev.index, ev.name, ev.mbps, ev.bytes, ev.admitted, ev.why);
                break;
            }
            if (!bw_is_selected_degraded(&s, prev_peak, best_other)) {
                bw_record_locked(c, &s, now);
                if (!s.why[0] && s.mbps > 0.0) {
                    struct pool_bw_cand *cr = g_bw.h.bw_cand(c, 0);
                    if (cr && s.mbps > cr->peak) cr->peak = s.mbps;
                }
                bw_snap_locked(c, &ev);
                pthread_mutex_unlock(g_bw.h.mu);
                if (g_bw.h.emit_node) g_bw.h.emit_node(ev.index, ev.name, ev.mbps, ev.bytes, ev.admitted, ev.why);
                break;
            }
            deg_attempts++;
            if (deg_attempts >= bwcfg->confirmations) {
                bw_record_degraded_locked(c, &s, deg_attempts, now);
                bw_snap_locked(c, &ev);
                pthread_mutex_unlock(g_bw.h.mu);
                if (g_bw.h.emit_node) g_bw.h.emit_node(ev.index, ev.name, ev.mbps, ev.bytes, ev.admitted, ev.why);
                if (deg_n < 64) deg[deg_n++] = c;
                break;
            }
            pthread_mutex_unlock(g_bw.h.mu);
        }
        if (measured && *tested_n < 128 && !bw_arr_has(tested, *tested_n, c))
            tested[(*tested_n)++] = c;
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
    int sn = g_bw.h.slot_n();
    for (int i = 0; i < sn && i < 64; i++) sim_node[i] = g_bw.h.slot_node(i);
    (void)bw_rebalance_run_locked(sim_node, 0, now, NULL, NULL, NULL, NULL, 0);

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
    for (int s = 0; s < sn && s < 64; s++) {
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
        const struct pool_bw_cand *r = g_bw.h.bw_cand(c, 0);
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
    for (int iter = 0; iter < 3; iter++) {
        pthread_mutex_lock(g_bw.h.mu);
        if (bw_stop_locked(gen)) { pthread_mutex_unlock(g_bw.h.mu); return; }
        int c = bw_next_recovery_cand_locked(deg, deg_n, tested, tested_n, g_bw.h.now_ms());
        int was_adm = 0;
        if (c >= 0) {
            const struct pool_bw_cand *r = g_bw.h.bw_cand(c, 0);
            was_adm = r ? r->admitted : 0;
        }
        pthread_mutex_unlock(g_bw.h.mu);
        if (c < 0) break;
        if (tested_n < 128) tested[tested_n++] = c;

        int first_rec_ok = 1;
        for (int a = 0; a < bwcfg->confirmations; a++) {
            if (bw_sleep_ms(g_bw.pause_ms, gen)) return;
            struct pool_bw_sample s;
            memset(&s, 0, sizeof s);
            g_bw.h.probe_bw(c, bwcfg, bw_stop_cb, &gen, &s);
            struct pl_bw_ev ev;
            int passed = bw_passes_floor(&s);
            int now_adm = 0;
            pthread_mutex_lock(g_bw.h.mu);
            if (bw_stop_locked(gen)) { pthread_mutex_unlock(g_bw.h.mu); return; }
            bw_record_locked(c, &s, g_bw.h.now_ms());
            struct pool_bw_cand *cr = g_bw.h.bw_cand(c, 0);
            if (cr) {
                if (!s.why[0] && s.mbps > 0.0) {
                    if (first_rec_ok) { cr->peak = s.mbps; first_rec_ok = 0; }
                    else if (s.mbps > cr->peak) cr->peak = s.mbps;
                }
                now_adm = cr->admitted;
            }
            bw_snap_locked(c, &ev);
            pthread_mutex_unlock(g_bw.h.mu);
            if (g_bw.h.emit_node) g_bw.h.emit_node(ev.index, ev.name, ev.mbps, ev.bytes, ev.admitted, ev.why);
            if (s.rate_limited || was_adm == passed || now_adm != was_adm) break;
        }
    }
    bw_apply_rebalance(gen);
    pthread_mutex_lock(g_bw.h.mu);
    if (!bw_stop_locked(gen)) {
        for (size_t di = 0; di < deg_n; di++) {
            int dn = deg[di];
            if (!bw_active_up_locked(dn)) continue;
            struct pool_bw_cand *r = g_bw.h.bw_cand(dn, 0);
            if (r && !r->why[0] && r->mbps > 0.0) r->peak = r->mbps;
        }
    }
    pthread_mutex_unlock(g_bw.h.mu);
}

int pool_bw_step_locked(int force) {
    if (!g_bw.cfg.enabled || !g_bw.h.probe_bw || g_bw.running) return 0;
    uint64_t now = g_bw.h.now_ms();
    if (!force && g_bw.h.enter_idle(now)) return 0;
    g_bw.tick = 0;
    size_t sel_n_all = g_bw.h.sel_n();
    if (!sel_n_all) return 0;

    int sel_nodes[64];
    size_t sel_n = 0;
    int sn = g_bw.h.slot_n();
    for (int i = 0; i < sn && i < 64; i++) {
        int nd = g_bw.h.slot_node(i);
        if (nd >= 0 && g_bw.h.slot_up(i) && !bw_arr_has(sel_nodes, sel_n, nd))
            sel_nodes[sel_n++] = nd;
    }
    uint64_t bw_iv = (uint64_t)g_bw.cfg.interval_s * 1000ull;
    uint64_t sel_iv = (uint64_t)g_bw.cfg.selected_interval_s * 1000ull;
    int do_full = force || g_bw.last_run == 0 ||
                  (now >= g_bw.last_run && now - g_bw.last_run >= bw_iv);
    int do_sel = !do_full && g_bw.cfg.adaptive && sel_n > 0 &&
                 (g_bw.last_sel == 0 || (now >= g_bw.last_sel && now - g_bw.last_sel >= sel_iv));
    if (!do_full && !do_sel) return 0;
    if (do_full && !force && !bw_any_reachable_locked()) return 0;

    size_t mn = do_full ? sel_n_all : sel_n;
    int *members = malloc((mn ? mn : 1) * sizeof *members);
    uint8_t *skip_bw = do_full ? calloc(mn ? mn : 1, 1) : NULL;
    if (!members || (do_full && !skip_bw)) {
        free(members);
        free(skip_bw);
        return 0;
    }
    if (do_full) {
        for (size_t k = 0; k < mn; k++) members[k] = g_bw.h.sel_at(k);
    } else {
        memcpy(members, sel_nodes, mn * sizeof *members);
    }

    uint32_t gen = g_bw.gen;
    uint64_t prev_last_run = g_bw.last_run;
    struct pool_bw_cfg bwcfg = g_bw.cfg;
    int mode = do_full ? PL_BW_FULL : PL_BW_SELECTED;
    g_bw.running = 1;
    g_bw.mode = mode;
    if (do_full) g_bw.last_run = bw_ts(now);
    g_bw.last_sel = bw_ts(now);
    pthread_mutex_unlock(g_bw.h.mu);

    if (g_bw.h.emit_state) g_bw.h.emit_state(1, bw_mode_name(mode));

    if (do_full) {
        bw_refresh_reach(members, mn, force, gen, skip_bw);
        int had_reach = 0;
        pthread_mutex_lock(g_bw.h.mu);
        int stop = bw_stop_locked(gen);
        pthread_mutex_unlock(g_bw.h.mu);
        if (!stop) had_reach = bw_run_full(members, mn, &bwcfg, skip_bw, gen);
        pthread_mutex_lock(g_bw.h.mu);
        if (!bw_stop_locked(gen)) {
            if (had_reach) g_bw.completed_full = 1;
            else g_bw.last_run = prev_last_run;
        }
        pthread_mutex_unlock(g_bw.h.mu);
        bw_apply_rebalance(gen);
    } else {
        int tested[128], deg[64];
        size_t tested_n = 0;
        size_t deg_n = bw_run_selected(members, mn, &bwcfg, gen, tested, &tested_n, deg);
        pthread_mutex_lock(g_bw.h.mu);
        int stop = bw_stop_locked(gen);
        int go_rec = !stop && deg_n > 0;
        if (go_rec) g_bw.mode = PL_BW_RECOVERY;
        pthread_mutex_unlock(g_bw.h.mu);
        if (go_rec) {
            if (g_bw.h.emit_state) g_bw.h.emit_state(1, bw_mode_name(PL_BW_RECOVERY));
            bw_run_recovery(deg, deg_n, tested, tested_n, &bwcfg, gen);
        } else if (!stop) {
            bw_apply_rebalance(gen);
        }
    }

    free(members);
    free(skip_bw);

    pthread_mutex_lock(g_bw.h.mu);
    g_bw.running = 0;
    g_bw.mode = PL_BW_NONE;
    int changed = bw_stop_locked(gen);
    if (changed) g_bw.tick = 1;
    pthread_mutex_unlock(g_bw.h.mu);
    if (g_bw.h.emit_state) g_bw.h.emit_state(0, "");
    pthread_mutex_lock(g_bw.h.mu);
    return changed;
}

static void *bw_thread(void *arg) {
    (void)arg;
    pthread_mutex_lock(g_bw.h.mu);
    for (;;) {
        while (!g_bw.force && (!g_bw.tick || g_bw.h.enter_idle(g_bw.h.now_ms())))
            pthread_cond_wait(g_bw.h.bw_cv, g_bw.h.mu);
        int force = g_bw.force;
        g_bw.force = 0;
        if (pool_bw_step_locked(force)) g_bw.tick = 1;
    }
    return NULL;
}

void pool_bw_init(const struct pool_bw_host *h, struct pool_bw_cfg *cfg) {
    g_bw.h = *h;
    g_bw.cfg = *cfg;
    if (g_bw.cfg.enabled) {
        if (g_bw.cfg.speed_tolerance <= 0) g_bw.cfg.speed_tolerance = 20;
        if (g_bw.cfg.interval_s <= 0) g_bw.cfg.interval_s = 21600;
        if (g_bw.cfg.timeout_s <= 0) g_bw.cfg.timeout_s = 10;
        if (g_bw.cfg.sample_mib <= 0) g_bw.cfg.sample_mib = 32;
        if (g_bw.cfg.confirmations <= 0) g_bw.cfg.confirmations = 2;
        if (g_bw.cfg.selected_interval_s <= 0) g_bw.cfg.selected_interval_s = 600;
        *cfg = g_bw.cfg;
    }
    __atomic_store_n(&g_bw.gen, 0, __ATOMIC_RELAXED);
    g_bw.running = 0;
    g_bw.mode = PL_BW_NONE;
    g_bw.completed_full = 0;
    g_bw.force = 0;
    g_bw.tick = g_bw.cfg.enabled ? 1 : 0;
    g_bw.last_run = 0;
    g_bw.last_sel = 0;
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
        struct pool_bw_cand *r = g_bw.h.bw_cand(old_c[k], 0);
        if (r) memset(r, 0, sizeof *r);
    }
    for (size_t k = 0; k < new_n; k++) {
        if (old_c && bw_arr_has(old_c, old_n, new_c[k])) continue;
        struct pool_bw_cand *r = g_bw.h.bw_cand(new_c[k], 0);
        if (r) memset(r, 0, sizeof *r);
    }
    g_bw.last_run = 0;
    int any_bw = 0;
    for (size_t k = 0; k < new_n; k++) {
        const struct pool_bw_cand *r = g_bw.h.bw_cand(new_c[k], 0);
        if (r && r->at) { any_bw = 1; break; }
    }
    if (!any_bw) g_bw.completed_full = 0;
    g_bw.tick = 1;
    pthread_cond_signal(g_bw.h.bw_cv);
}

int pool_bw_busy_locked(void) {
    return g_bw.cfg.enabled && g_bw.running;
}

void pool_bw_set_pause_ms(uint64_t ms) {
    g_bw.pause_ms = ms;
}

void pool_bw_trigger(void) {
    if (!g_bw.h.mu) return;
    pthread_mutex_lock(g_bw.h.mu);
    if (g_bw.cfg.enabled && !g_bw.running && !g_bw.force) {
        g_bw.force = 1;
        pthread_cond_signal(g_bw.h.bw_cv);
    }
    pthread_mutex_unlock(g_bw.h.mu);
}
