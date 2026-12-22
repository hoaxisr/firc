#ifndef TUNVLESS_POOL_BW_H
#define TUNVLESS_POOL_BW_H
#include <pthread.h>
#include <stddef.h>
#include <stdint.h>
#include "pool.h"

struct pool_bw_corridor {
    int active;
    int prefer_stable;
    int from_admitted;
    int use_fresh;
    double floor;
};

struct pool_bw_host {
    pthread_mutex_t *mu;
    pthread_cond_t *bw_cv;
    uint64_t (*now_ms)(void);
    size_t (*sel_n)(void);
    int (*sel_at)(size_t k);
    int (*slot_n)(void);
    int (*slot_node)(int i);
    int (*slot_up)(int i);
    void (*slot_nudge)(int c, uint64_t now);
    int (*taken)(int c, int except);
    int (*cand_reachable)(int c);
    int (*cand_unstable)(int c);
    int (*cand_score)(int c);
    int (*cand_lat_info)(int c, uint32_t *fails, uint64_t *lat_at, uint64_t *next_at);
    uint64_t (*lat_age_ms)(void);
    int (*svc_enabled)(void);
    int (*fit_tier)(int c);
    int (*probe_reach)(const int *cands, size_t n, int timeout_ms, char *ok, int *err);
    int (*probe_node)(int c, char *why, size_t why_n, int *ttfb);
    void (*unreached)(int c, int err);
    void (*note_lat_net)(int c, int ok, int ttfb, uint64_t now, unsigned net_gen);
    unsigned (*net_gen)(void);
    void (*node_back)(int c);
    int (*probe_bw)(int c, const struct pool_bw_cfg *cfg, int (*stop)(void *), void *ud,
                    struct pool_bw_sample *out);
    const char *(*node_name)(int c);
    int (*enter_idle)(uint64_t now);
    uint64_t (*user_bytes)(void);
    int (*before_net)(int c);
    uint64_t (*net_at)(void);
    uint64_t (*node_key)(int c);
    void (*want_move)(void);
    int (*pool_interval_s)(void);
    int (*pool_sel_iv_s)(void);
    int (*pool_tolerance_ms)(void);
    int (*pool_reach_ms)(void);
    int (*fb_active)(void);
    void (*emit_state)(int running, const char *mode, uint64_t spent);
    void (*emit_node)(int index, const char *node, double mbps, uint64_t bytes, int admitted, const char *why,
                      const struct ck *ck, uint64_t age_s);
};

void pool_bw_init(const struct pool_bw_host *h, const struct pool_bw_cfg *cfg);
void pool_bw_start(void);
void pool_bw_stop(void);
void pool_bw_tick_locked(void);
void pool_bw_signal_locked(void);
void pool_bw_on_select_locked(int sel_same, const int *old_c, size_t old_n, const int *new_c, size_t new_n);
int pool_bw_loaded_locked(uint64_t since);
void pool_bw_set_pause_ms(uint64_t ms);
int pool_bw_step_locked(void);

int pool_bw_corridor_locked(uint64_t now, struct pool_bw_corridor *out);
void pool_bw_order_key_locked(int c, uint64_t now, const struct pool_bw_corridor *cor,
                              int *tier_out, uint64_t *ord_out);
int pool_bw_is_speed_degraded_locked(int c, uint64_t now);
enum pool_bw_pick { POOL_BW_WAIT = -2, POOL_BW_LATENCY = -1, POOL_BW_STAY = 0, POOL_BW_MOVE = 1 };
int pool_bw_pick_locked(uint64_t now, int *slot, int *cand);
int pool_bw_yields_locked(int old_c, int new_c, uint64_t now);

#endif
