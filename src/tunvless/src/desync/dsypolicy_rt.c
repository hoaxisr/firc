#include "dsypolicy_rt.h"

#include <errno.h>
#include <pthread.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#include "desync/dsypolicy.h"
/* The WP1 core and WP2 codec headers use different values for these two
 * shared spellings (core incl-NUL hostkey 96 / per-entry 256; wire hostkey
 * 95 / structural 1024).  Use the codec's values below and explicit local
 * sizes for import staging. */
#undef POLICY_HOSTKEY_MAX
#undef POLICY_FORMAT_MAX_STATS
#undef POLICY_SNAPSHOT_CAP
#include "desync/dsypolicy_io.h"

#define RT_IMP_HOST_BUF 96u

#include "desync/dsylearn.h"
#include "desync/dsymem.h"
#include "desync/dsyqgold.h"
#include "desync2/d2policy_adapter.h"
#include "desync2/d2probe.h"
#include "../control.h"
#include "firc/policy_file.h"
#include "firc/strategy_requirements.h"

#define POL_RT_PATH_MAX 4096u
#define POL_RT_TICK_ROWS 64u
#define POL_RT_SNAPSHOT_ROWS 32u
#define POL_RT_ERR_MAX 200u

struct dsypolicy_rt {
    d2_registry_t *registry; /* borrowed, must outlive rt */
    struct d2policy_cands cands;
    struct pol_ctx *pol;
    pol_io_saver_t *saver;
    /* WP4 live D2 context: one bounded process attempt pool + shared raw
     * lease ledger, separate from policy/saver/learner. */
    uint8_t *d2_arena;
    d2_pool_t d2_pool;
    d2_lease_ledger_t d2_raw_ledger;
    int d2_pool_inited;
    int d2_mu_inited;
    pthread_mutex_t d2_mu;
    const d2_io_ops_t *d2_io;
    const d2_raw_ops_t *d2_raw_ops;
    d2_raw_rng_fn d2_raw_rng;
    void *d2_raw_rng_ud;
    uint16_t d2_test_dport;
    char policy_path[POL_RT_PATH_MAX];
    char legacy_path[POL_RT_PATH_MAX];
    uint32_t fallback_mark;
    int p0_live_intro;
    dsypolicy_fb_up_fn fb_up_fn;
    void *fb_up_ud;
    pthread_mutex_t mu;     /* status/lifecycle fields */
    pthread_mutex_t row_mu; /* row emission/reset ordering */
    pthread_cond_t shutdown_cv;
    int shutdown_state; /* 0 none, 1 running, 2 done */
    int learner_started;
    int learner_configured; /* provider configured (eager or lazy) */
    int state_error;
    char last_error[POL_RT_ERR_MAX];
    firc_policy_io_result_t last_io_result;
    uint64_t durable_gen;
    uint64_t last_seen_attempts;
    int have_status;
    int shutdown_save_error;
};

static uint64_t rt_wall_s(void) {
    struct timespec ts;
    if (clock_gettime(CLOCK_REALTIME, &ts) != 0) { return 0; }
    return (uint64_t)ts.tv_sec;
}

static uint64_t rt_mono_ms(void) {
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) { return 0; }
    return (uint64_t)ts.tv_sec * 1000u + (uint64_t)ts.tv_nsec / 1000000u;
}

static int rt_format_io_error(firc_policy_io_result_t res, const char *why, char *out, size_t cap) {
    if (cap == 0u) { return 0; }
    if (out == NULL) { return 0; }
    if (res == FIRC_POLICY_IO_OK) {
        out[0] = '\0';
        return 0;
    }
    const char *w = (why != NULL && why[0] != '\0')
                        ? why
                        : (res == FIRC_POLICY_IO_DURABILITY_UNKNOWN ? "durability unknown"
                                                                    : "save failed");
    if (strncmp(w, "POLICY_IO_", 10u) == 0) {
        snprintf(out, cap, "%s", w);
        return -1;
    }
    if (res == FIRC_POLICY_IO_DURABILITY_UNKNOWN) {
        snprintf(out, cap, "POLICY_IO_DURABILITY_UNKNOWN: %s", w);
    } else if (res == FIRC_POLICY_IO_FAILED) {
        snprintf(out, cap, "POLICY_IO_FAILED: %s", w);
    } else {
        snprintf(out, cap, "POLICY_IO_FAILED: %s", w);
    }
    return -1;
}

static const char *rt_io_error_kind(firc_policy_io_result_t res) {
    if (res == FIRC_POLICY_IO_DURABILITY_UNKNOWN) { return "durability_unknown"; }
    if (res == FIRC_POLICY_IO_FAILED) { return "io_failed"; }
    if (res == FIRC_POLICY_IO_OK) { return "other"; }
    return "other";
}

static void rt_emit_policy_locked(struct dsypolicy_rt *rt, const char *state, const char *err) {
    ctl_emit_policy(state, rt->policy_path, rt->durable_gen, err != NULL ? err : "");
}

/* Apply one completed saver attempt to policy core + runtime status.  Returns
 * 1 when the externally visible policy status/durableGen changed. */
static int rt_apply_save_result(struct dsypolicy_rt *rt, firc_policy_io_result_t res, uint64_t gen,
                                uint64_t durable, const char *why, int emit) {
    char estr[POL_RT_ERR_MAX];
    rt_format_io_error(res, why, estr, sizeof estr);
    if (rt->pol != NULL) {
        if (res == FIRC_POLICY_IO_OK) {
            pol_save_complete(rt->pol, (uint32_t)durable, 0, "");
        } else {
            pol_save_complete(rt->pol, (uint32_t)gen, (int)(res != FIRC_POLICY_IO_OK ? res : 1), estr);
        }
    }
    int changed = 0;
    pthread_mutex_lock(&rt->mu);
    uint64_t old_durable = rt->durable_gen;
    int old_err = rt->state_error;
    char old_msg[POL_RT_ERR_MAX];
    snprintf(old_msg, sizeof old_msg, "%s", rt->last_error);
    if (durable > rt->durable_gen) { rt->durable_gen = durable; }
    rt->last_io_result = res;
    rt->state_error = res != FIRC_POLICY_IO_OK;
    snprintf(rt->last_error, sizeof rt->last_error, "%s", estr);
    if (rt->durable_gen != old_durable || rt->state_error != old_err ||
        strcmp(old_msg, rt->last_error) != 0) {
        changed = 1;
    }
    int is_err = rt->state_error;
    char err_copy[POL_RT_ERR_MAX];
    snprintf(err_copy, sizeof err_copy, "%s", rt->last_error);
    pthread_mutex_unlock(&rt->mu);
    if (emit && changed) rt_emit_policy_locked(rt, is_err ? "error" : "active", err_copy);
    return changed;
}

/* ---- saver hooks / snapshot provider ------------------------------------ */

static void rt_hook_request_save(void *ctx, int force) {
    struct dsypolicy_rt *rt = ctx;
    if (rt != NULL && rt->saver != NULL) { pol_io_saver_request(rt->saver, force); }
}

static int rt_hook_flush_wait(void *ctx, uint32_t min_gen, int *save_error, char *why,
                              size_t why_len) {
    struct dsypolicy_rt *rt = ctx;
    if (save_error != NULL) { *save_error = 0; }
    if (why != NULL && why_len > 0u) { why[0] = '\0'; }
    if (rt == NULL || rt->saver == NULL) {
        if (save_error != NULL) { *save_error = (int)FIRC_POLICY_IO_FAILED; }
        if (why != NULL && why_len > 0u) { snprintf(why, why_len, "saver unavailable"); }
        return -1;
    }
    pol_io_saver_status_t st;
    memset(&st, 0, sizeof st);
    firc_policy_io_result_t res = pol_io_saver_wait_gen(rt->saver, (uint64_t)min_gen, &st);
    uint64_t gen = res == FIRC_POLICY_IO_OK ? st.durable_gen : st.gen;
    (void)rt_apply_save_result(rt, res, gen, st.durable_gen, st.why, 0);
    uint64_t att = pol_io_saver_attempts(rt->saver);
    pthread_mutex_lock(&rt->mu);
    if (att > rt->last_seen_attempts) { rt->last_seen_attempts = att; }
    rt->have_status = 1;
    pthread_mutex_unlock(&rt->mu);
    if (res != FIRC_POLICY_IO_OK) {
        char estr[POL_RT_ERR_MAX];
        rt_format_io_error(res, st.why, estr, sizeof estr);
        if (save_error != NULL) { *save_error = (int)(res != FIRC_POLICY_IO_OK ? res : 1); }
        if (why != NULL && why_len > 0u) { snprintf(why, why_len, "%s", estr); }
        return -1;
    }
    return 0;
}

static int rt_hook_shutdown(void *ctx, int *save_error, char *why, size_t why_len) {
    struct dsypolicy_rt *rt = ctx;
    if (save_error != NULL) { *save_error = 0; }
    if (why != NULL && why_len > 0u) { why[0] = '\0'; }
    if (rt == NULL || rt->saver == NULL) { return 0; }
    char swhy[160];
    swhy[0] = '\0';
    firc_policy_io_result_t res = pol_io_saver_stop(rt->saver, 1, swhy, sizeof swhy);
    pol_io_saver_status_t st;
    memset(&st, 0, sizeof st);
    pol_io_saver_get_status(rt->saver, &st);
    uint64_t att = pol_io_saver_attempts(rt->saver);
    pthread_mutex_lock(&rt->mu);
    if (att > rt->last_seen_attempts) { rt->last_seen_attempts = att; }
    rt->have_status = 1;
    rt->shutdown_save_error = res != FIRC_POLICY_IO_OK;
    pthread_mutex_unlock(&rt->mu);
    uint64_t gen = res == FIRC_POLICY_IO_OK ? st.durable_gen : st.gen;
    (void)rt_apply_save_result(rt, res, gen, st.durable_gen, swhy, 0);
    if (res != FIRC_POLICY_IO_OK) {
        char estr[POL_RT_ERR_MAX];
        rt_format_io_error(res, swhy, estr, sizeof estr);
        if (save_error != NULL) { *save_error = (int)(res != FIRC_POLICY_IO_OK ? res : 1); }
        if (why != NULL && why_len > 0u) { snprintf(why, why_len, "%s", estr); }
        return -1;
    }
    return 0;
}

static pol_io_snapshot_t *rt_snap_acquire(void *ctx, uint64_t *gen) {
    struct dsypolicy_rt *rt = ctx;
    if (rt == NULL || rt->pol == NULL) { return NULL; }
    const struct pol_snapshot *snap = NULL;
    if (pol_snapshot_acquire(rt->pol, &snap) != POL_OK || snap == NULL) { return NULL; }
    if (gen != NULL) { *gen = (uint64_t)pol_snapshot_gen(snap); }
    return (pol_io_snapshot_t *)(uintptr_t)snap;
}

static void rt_snap_release(void *ctx, pol_io_snapshot_t *snap) {
    struct dsypolicy_rt *rt = ctx;
    if (rt == NULL || rt->pol == NULL || snap == NULL) { return; }
    pol_snapshot_release(rt->pol, (const struct pol_snapshot *)(const void *)snap);
}

static int rt_enc_fail(pol_io_writer_t *w, int err) {
    if (w != NULL && !w->failed) {
        w->failed = 1;
        w->emit_errno = err;
    }
    errno = err;
    return -1;
}

static int rt_enc_id(pol_io_writer_t *w, const uint8_t *id, size_t len) {
    if (id == NULL || len < 1u || len > POLICY_ID_MAX || len > 255u ||
        memchr(id, 0, len) != NULL) {
        return rt_enc_fail(w, EINVAL);
    }
    pol_io_writer_u8(w, (uint8_t)len);
    pol_io_writer_bytes(w, id, len);
    return w->failed ? -1 : 0;
}

static int rt_snapshot_encode(void *ctx, pol_io_snapshot_t *snap, pol_io_writer_t *w) {
    (void)ctx;
    if (snap == NULL || w == NULL) { return -1; }
    const struct pol_snapshot *s = (const struct pol_snapshot *)(const void *)snap;
    uint16_t flags = pol_snapshot_flags(s);
    if ((flags & (uint16_t)~(FIRC_POLICY_FLAG_CLEARED | FIRC_POLICY_FLAG_TOMBSTONE)) != 0u ||
        (flags & FIRC_POLICY_FLAG_TOMBSTONE) != 0u) {
        return rt_enc_fail(w, EINVAL);
    }
    const char *token = pol_snapshot_token(s);
    size_t tlen = token != NULL ? strlen(token) : 0u;
    if (tlen > POLICY_TOKEN_MAX) { return rt_enc_fail(w, EINVAL); }
    size_t bcount = pol_snapshot_baseline_count(s);
    size_t ecount = pol_snapshot_entry_count(s);
    size_t icount = pol_snapshot_intro_count(s);
    if (bcount > POLICY_MAX_BASELINE || ecount > POLICY_MAX_ENTRIES ||
        icount > POLICY_MAX_INTRO_KEYS) {
        return rt_enc_fail(w, EINVAL);
    }
    pol_io_writer_bytes(w, FIRC_POLICY_MAGIC, FIRC_POLICY_MAGIC_LEN);
    pol_io_writer_u16(w, (uint16_t)FIRC_POLICY_VERSION);
    pol_io_writer_u16(w, flags);
    pol_io_writer_u8(w, (uint8_t)tlen);
    if (tlen > 0u) { pol_io_writer_bytes(w, token, tlen); }
    if (w->failed) { return -1; }
    pol_io_writer_u16(w, (uint16_t)bcount);
    for (size_t i = 0; i < bcount; i++) {
        const uint8_t *id = NULL;
        uint16_t len = 0;
        if (pol_snapshot_baseline_at(s, i, &id, &len) != POL_OK) { return rt_enc_fail(w, EINVAL); }
        if (rt_enc_id(w, id, len) != 0) { return -1; }
    }
    pol_io_writer_u32(w, (uint32_t)ecount);
    pol_io_writer_u32(w, (uint32_t)icount);
    if (w->failed) { return -1; }
    for (size_t i = 0; i < ecount; i++) {
        struct pol_snap_entry_info info;
        memset(&info, 0, sizeof info);
        if (pol_snapshot_entry_info(s, i, &info) != POL_OK || info.key == NULL) {
            return rt_enc_fail(w, EINVAL);
        }
        size_t klen = strlen(info.key);
        if (klen < 1u || klen > POLICY_KEY_MAX || info.nhosts > POLICY_HOSTS_MAX ||
            info.stats_n < 1u || info.stats_n > POLICY_FORMAT_MAX_STATS) {
            return rt_enc_fail(w, EINVAL);
        }
        pol_io_writer_u16(w, (uint16_t)klen);
        pol_io_writer_bytes(w, info.key, klen);
        pol_io_writer_u64(w, info.updated);
        pol_io_writer_u64(w, info.switched);
        pol_io_writer_u8(w, info.nhosts);
        for (size_t h = 0; h < info.nhosts; h++) {
            const char *host = NULL;
            if (pol_snapshot_entry_host(s, i, h, &host) != POL_OK || host == NULL) {
                return rt_enc_fail(w, EINVAL);
            }
            size_t hlen = strlen(host);
            if (hlen < 1u || hlen > 95u) { return rt_enc_fail(w, EINVAL); }
            pol_io_writer_u8(w, (uint8_t)hlen);
            pol_io_writer_bytes(w, host, hlen);
        }
        pol_io_writer_u16(w, info.stats_n);
        for (size_t k = 0; k < info.stats_n; k++) {
            struct pol_snap_stat st;
            memset(&st, 0, sizeof st);
            if (pol_snapshot_entry_stat(s, i, k, &st) != POL_OK) { return rt_enc_fail(w, EINVAL); }
            if (rt_enc_id(w, st.id, st.id_len) != 0) { return -1; }
            if (st.n == 0u || st.s > st.n) { return rt_enc_fail(w, EINVAL); }
            const char *reason = st.reason != NULL ? st.reason : "";
            size_t rlen = strlen(reason);
            if (rlen >= POLICY_REASON_MAX) { return rt_enc_fail(w, EINVAL); }
            pol_io_writer_u32(w, st.s);
            pol_io_writer_u32(w, st.n);
            pol_io_writer_u32(w, pol_io_ewma_encode(st.ewma));
            pol_io_writer_u8(w, (uint8_t)rlen);
            if (rlen > 0u) { pol_io_writer_bytes(w, reason, rlen); }
        }
        if (w->failed) { return -1; }
    }
    for (size_t i = 0; i < icount; i++) {
        struct pol_snap_intro it;
        memset(&it, 0, sizeof it);
        if (pol_snapshot_intro_at(s, i, &it) != POL_OK) { return rt_enc_fail(w, EINVAL); }
        if (it.proto > 1u || it.route_len > POLICY_TOKEN_MAX || it.host_len < 1u ||
            it.host_len > POLICY_INTRO_HOST_MAX || it.tried_n > POLICY_MAX_INTRO_IDS ||
            it.host == NULL || (it.tried_n > 0u && it.tried_fp == NULL)) {
            return rt_enc_fail(w, EINVAL);
        }
        if (it.route != NULL && strlen(it.route) != it.route_len) { return rt_enc_fail(w, EINVAL); }
        if (strlen(it.host) != it.host_len) { return rt_enc_fail(w, EINVAL); }
        pol_io_writer_u8(w, it.proto);
        pol_io_writer_u8(w, it.route_len);
        if (it.route_len > 0u) { pol_io_writer_bytes(w, it.route, it.route_len); }
        pol_io_writer_u8(w, it.host_len);
        pol_io_writer_bytes(w, it.host, it.host_len);
        pol_io_writer_u16(w, it.tried_n);
        for (size_t k = 0; k < it.tried_n; k++) {
            if (k > 0u && it.tried_fp[k - 1u] >= it.tried_fp[k]) {
                return rt_enc_fail(w, EINVAL);
            }
            pol_io_writer_u64(w, it.tried_fp[k]);
        }
        if (w->failed) { return -1; }
    }
    if (w->failed) { return -1; }
    return pol_io_writer_finish(w) == 0 ? 0 : -1;
}

static struct pol_saver_hooks rt_hooks_for(struct dsypolicy_rt *rt) {
    struct pol_saver_hooks h;
    memset(&h, 0, sizeof h);
    h.ctx = rt;
    h.request_save = rt_hook_request_save;
    h.flush_wait = rt_hook_flush_wait;
    h.shutdown = rt_hook_shutdown;
    return h;
}

/* ---- strict import / load helpers --------------------------------------- */

static int rt_doc_known(void *ud, const uint8_t *id, size_t len) {
    struct dsypolicy_rt *rt = ud;
    return d2policy_cands_has_id(&rt->cands, id, len) ? 1 : 0;
}

struct rt_stream_ctx {
    struct dsypolicy_rt *rt;
    pol_io_filter_diag_t diag;
};

static int rt_stream_header(void *ud, const char *token, uint16_t flags,
                            const pol_io_id_t *baseline, size_t baseline_n,
                            uint32_t entries_n, uint32_t intro_n, char *why, size_t why_len) {
    (void)entries_n;
    (void)intro_n;
    struct rt_stream_ctx *sc = ud;
    struct dsypolicy_rt *rt = sc->rt;
    struct pol_id_slice *base = NULL;
    size_t nb = 0;
    if (baseline_n > POLICY_MAX_BASELINE) {
        snprintf(why, why_len, "policy baseline count invalid");
        return -1;
    }
    if ((flags & FIRC_POLICY_FLAG_TOMBSTONE) == 0 && baseline_n > 0u) {
        base = calloc(baseline_n, sizeof *base);
        if (base == NULL) {
            snprintf(why, why_len, "out of memory loading policy baseline");
            return -1;
        }
        for (size_t i = 0; i < baseline_n; i++) {
            if (rt_doc_known(rt, baseline[i].data, baseline[i].len)) {
                base[nb].id = baseline[i].data;
                base[nb].id_len = baseline[i].len;
                nb++;
            } else {
                sc->diag.baseline_dropped++;
            }
        }
    } else if (baseline_n > 0u) {
        sc->diag.baseline_dropped += baseline_n;
    }
    int rc = pol_load_begin(rt->pol, token != NULL ? token : "", flags, nb > 0u ? base : NULL, nb,
                            why, why_len);
    free(base);
    return rc == POL_OK ? 0 : -1;
}

static int rt_stream_entry(void *ud, const pol_io_entry_t *e, char *why, size_t why_len) {
    struct rt_stream_ctx *sc = ud;
    struct dsypolicy_rt *rt = sc->rt;
    size_t kept = 0;
    for (uint16_t k = 0; k < e->stats_n; k++) {
        if (rt_doc_known(rt, e->stats[k].id.data, e->stats[k].id.len)) {
            kept++;
        } else {
            sc->diag.stats_dropped++;
        }
    }
    if (kept == 0u) {
        sc->diag.entries_dropped++;
        return 0;
    }
    if (kept > 1024u) {
        snprintf(why, why_len, "policy entry stats count invalid");
        return -1;
    }
    struct pol_load_stat *st = calloc(kept, sizeof *st);
    if (st == NULL) {
        snprintf(why, why_len, "out of memory loading policy entry");
        return -1;
    }
    size_t kout = 0;
    for (uint16_t k = 0; k < e->stats_n; k++) {
        if (!rt_doc_known(rt, e->stats[k].id.data, e->stats[k].id.len)) { continue; }
        st[kout].id = e->stats[k].id.data;
        st[kout].id_len = e->stats[k].id.len;
        st[kout].s = e->stats[k].s;
        st[kout].n = e->stats[k].n;
        st[kout].ewma = e->stats[k].ewma_ms;
        st[kout].reason = e->stats[k].reason != NULL ? e->stats[k].reason : "";
        kout++;
    }
    const char *host_ptrs[POLICY_HOSTS_MAX];
    memset(host_ptrs, 0, sizeof host_ptrs);
    for (uint8_t h = 0; h < e->hosts_n && h < POLICY_HOSTS_MAX; h++) host_ptrs[h] = e->hosts[h];
    struct pol_load_entry le;
    memset(&le, 0, sizeof le);
    le.key = e->key;
    le.updated = e->updated;
    le.switched = e->switched;
    le.hosts = (const char *const *)(const void *)host_ptrs;
    le.nhosts = e->hosts_n;
    le.stats = st;
    le.nstats = (uint16_t)kept;
    struct pol_load_result lr;
    memset(&lr, 0, sizeof lr);
    int rc = pol_load_entry(rt->pol, &le, &lr, why, why_len);
    free(st);
    return rc == POL_OK ? 0 : -1;
}

static int rt_stream_intro(void *ud, const pol_io_intro_t *it, char *why, size_t why_len) {
    struct rt_stream_ctx *sc = ud;
    struct dsypolicy_rt *rt = sc->rt;
    int rc = pol_load_intro(rt->pol, it->proto, it->route != NULL ? (const char *)it->route : "",
                            it->host != NULL ? it->host : "", it->tried, it->tried_n, why,
                            why_len);
    return rc == POL_OK ? 0 : -1;
}

static int rt_stream_finish(void *ud, char *why, size_t why_len) {
    struct rt_stream_ctx *sc = ud;
    int rc = pol_load_finish(sc->rt->pol, why, why_len);
    return rc == POL_OK ? 0 : -1;
}

struct rt_imp_ctx {
    struct dsypolicy_rt *rt;
    int load_started;
    int failed;
    char err[POL_RT_ERR_MAX];
    char key[POLICY_KEY_MAX];
    uint64_t updated;
    uint64_t switched;
    char hosts[POLICY_HOSTS_MAX][RT_IMP_HOST_BUF];
    uint8_t nhosts;
    struct pol_load_stat stats[DSY_MEM_MAX];
    char reasons[DSY_MEM_MAX][POLICY_REASON_MAX];
    uint16_t nstats;
    int dropped_slots;
};

static int rt_imp_fail(struct rt_imp_ctx *ic, const char *msg) {
    if (!ic->failed) {
        ic->failed = 1;
        snprintf(ic->err, sizeof ic->err, "%s", msg);
    }
    return 1;
}

static int rt_imp_token(void *ud, const char *token) {
    struct rt_imp_ctx *ic = ud;
    if (ic->failed) { return 1; }
    char why[128] = "";
    int rc = pol_load_begin(ic->rt->pol, token != NULL ? token : "", 0u, NULL, 0u, why,
                            sizeof why);
    if (rc != POL_OK) {
        char msg[POL_RT_ERR_MAX];
        snprintf(msg, sizeof msg, "legacy token import failed: %s", why);
        return rt_imp_fail(ic, msg);
    }
    ic->load_started = 1;
    return 0;
}

static int rt_imp_entry(void *ud, const char *key, uint64_t updated, uint64_t switched,
                        const char *const *hosts, size_t nhosts) {
    struct rt_imp_ctx *ic = ud;
    if (ic->failed) { return 1; }
    if (key == NULL || strlen(key) >= sizeof ic->key || nhosts > POLICY_HOSTS_MAX) {
        return rt_imp_fail(ic, "legacy import entry fields invalid");
    }
    snprintf(ic->key, sizeof ic->key, "%s", key);
    ic->updated = updated;
    ic->switched = switched;
    ic->nhosts = (uint8_t)nhosts;
    for (size_t h = 0; h < nhosts; h++) {
        if (hosts == NULL || hosts[h] == NULL || strlen(hosts[h]) >= RT_IMP_HOST_BUF) {
            return rt_imp_fail(ic, "legacy import host invalid");
        }
        snprintf(ic->hosts[h], sizeof ic->hosts[h], "%s", hosts[h]);
    }
    for (size_t h = nhosts; h < POLICY_HOSTS_MAX; h++) { ic->hosts[h][0] = '\0'; }
    ic->nstats = 0;
    return 0;
}

static int rt_imp_slot(void *ud, const char *key, enum dsy_proto proto, uint8_t slot, uint32_t s,
                       uint32_t n, double ewma_ms, uint32_t ewma_us, const char *reason) {
    (void)key;
    (void)ewma_us;
    struct rt_imp_ctx *ic = ud;
    if (ic->failed) { return 1; }
    uint8_t pol_proto;
    if (proto == DSY_TCP) pol_proto = POL_PROTO_TCP;
    else if (proto == DSY_QUIC) pol_proto = POL_PROTO_QUIC;
    else { ic->dropped_slots++; return 0; }
    uint16_t ci = 0;
    if (d2policy_cands_find_d1_slot(&ic->rt->cands, pol_proto, (int)slot, &ci) != 0) {
        ic->dropped_slots++;
        return 0;
    }
    if (ic->nstats >= DSY_MEM_MAX) { ic->dropped_slots++; return 0; }
    const struct pol_candidate_desc *d = &ic->rt->cands.desc[ci];
    const char *rsn = reason != NULL ? reason : "";
    size_t rl = strlen(rsn);
    if (rl >= POLICY_REASON_MAX) {
        return rt_imp_fail(ic, "legacy import reason too long");
    }
    uint16_t k = ic->nstats++;
    memcpy(ic->reasons[k], rsn, rl + 1u);
    struct pol_load_stat *st = &ic->stats[k];
    memset(st, 0, sizeof *st);
    st->id = d->id;
    st->id_len = d->id_len;
    st->s = s;
    st->n = n;
    st->ewma = ewma_ms;
    st->reason = ic->reasons[k];
    return 0;
}

static int rt_imp_entry_end(void *ud, const char *key) {
    (void)key;
    struct rt_imp_ctx *ic = ud;
    if (ic->failed) { return 1; }
    if (ic->nstats == 0u) { return 0; }
    const char *host_ptrs[POLICY_HOSTS_MAX];
    for (uint8_t h = 0; h < ic->nhosts; h++) host_ptrs[h] = ic->hosts[h];
    struct pol_load_entry le;
    memset(&le, 0, sizeof le);
    le.key = ic->key;
    le.updated = ic->updated;
    le.switched = ic->switched;
    le.hosts = (const char *const *)(const void *)host_ptrs;
    le.nhosts = ic->nhosts;
    le.stats = ic->stats;
    le.nstats = ic->nstats;
    struct pol_load_result lr;
    memset(&lr, 0, sizeof lr);
    char why[128] = "";
    int rc = pol_load_entry(ic->rt->pol, &le, &lr, why, sizeof why);
    if (rc != POL_OK) {
        char msg[POL_RT_ERR_MAX];
        snprintf(msg, sizeof msg, "legacy import entry failed: %s", why);
        return rt_imp_fail(ic, msg);
    }
    ic->nstats = 0;
    return 0;
}

static void rt_imp_dropped(void *ud, const char *key) {
    struct rt_imp_ctx *ic = ud;
    if (ic != NULL) { ic->dropped_slots++; }
    (void)key;
}

static void rt_imp_end(void *ud, int dropped_any) {
    (void)ud;
    (void)dropped_any;
}

/* Returns 1 when legacy file is missing (fresh empty), 0 on successful
 * import, -1 on error (why filled). */
static int rt_import_desync(struct dsypolicy_rt *rt, uint64_t now_s, char *why,
                            size_t why_len) {
    struct rt_imp_ctx *ic = calloc(1u, sizeof *ic);
    if (ic == NULL) {
        snprintf(why, why_len, "out of memory for legacy import staging");
        return -1;
    }
    ic->rt = rt;
    struct dsymem_import_visitor vis;
    memset(&vis, 0, sizeof vis);
    vis.token = rt_imp_token;
    vis.entry = rt_imp_entry;
    vis.slot = rt_imp_slot;
    vis.entry_end = rt_imp_entry_end;
    vis.dropped = rt_imp_dropped;
    vis.end = rt_imp_end;
    char iwhy[160] = "";
    enum dsymem_import_status st = dsymem_import_read(rt->legacy_path, now_s, &vis, ic, iwhy,
                                                      sizeof iwhy);
    if (st == DSYM_IMPORT_MISSING) {
        free(ic);
        return 1;
    }
    if (st != DSYM_IMPORT_OK) {
        if (ic->failed && ic->err[0] != '\0') {
            snprintf(why, why_len, "%s", ic->err);
        } else {
            snprintf(why, why_len, "legacy memory import failed: %s",
                     iwhy[0] != '\0' ? iwhy : "invalid .desync file");
        }
        free(ic);
        return -1;
    }
    if (!ic->load_started) {
        char lwhy[128] = "";
        if (pol_load_begin(rt->pol, "", 0u, NULL, 0u, lwhy, sizeof lwhy) != POL_OK) {
            snprintf(why, why_len, "legacy import begin failed: %s", lwhy);
            free(ic);
            return -1;
        }
    }
    char fwhy[128] = "";
    if (pol_load_finish(rt->pol, fwhy, sizeof fwhy) != POL_OK) {
        snprintf(why, why_len, "legacy import finish failed: %s", fwhy);
        free(ic);
        return -1;
    }
    free(ic);
    return 0;
}

/* ---- lifecycle ---------------------------------------------------------- */

int dsypolicy_rt_init_ex(struct dsypolicy_rt **out, const char *policy_path,
                         const char *legacy_path, d2_registry_t *registry,
                         uint32_t fallback_mark, int p0_live_intro, uint64_t now_s_override,
                         const struct dsypolicy_rt_opts *opts, char *why, size_t why_len) {
    if (why != NULL && why_len > 0u) { why[0] = '\0'; }
    if (out == NULL) { return -1; }
    *out = NULL;
    if (policy_path == NULL || policy_path[0] == '\0' || strlen(policy_path) >= POL_RT_PATH_MAX ||
        registry == NULL) {
        if (why != NULL && why_len > 0u) { snprintf(why, why_len, "invalid policy configuration"); }
        return -1;
    }
    if (legacy_path != NULL && strlen(legacy_path) >= POL_RT_PATH_MAX) {
        if (why != NULL && why_len > 0u) { snprintf(why, why_len, "legacy memory path too long"); }
        return -1;
    }
    struct dsypolicy_rt *rt = calloc(1u, sizeof *rt);
    if (rt == NULL) {
        if (why != NULL && why_len > 0u) { snprintf(why, why_len, "out of memory for policy runtime"); }
        return -1;
    }
    if (pthread_mutex_init(&rt->mu, NULL) != 0) {
        free(rt);
        if (why != NULL && why_len > 0u) { snprintf(why, why_len, "policy mutex init failed"); }
        return -1;
    }
    if (pthread_cond_init(&rt->shutdown_cv, NULL) != 0) {
        pthread_mutex_destroy(&rt->mu);
        free(rt);
        if (why != NULL && why_len > 0u) { snprintf(why, why_len, "policy shutdown cond init failed"); }
        return -1;
    }
    if (pthread_mutex_init(&rt->row_mu, NULL) != 0) {
        pthread_cond_destroy(&rt->shutdown_cv);
        pthread_mutex_destroy(&rt->mu);
        free(rt);
        if (why != NULL && why_len > 0u) { snprintf(why, why_len, "policy row mutex init failed"); }
        return -1;
    }
    if (pthread_mutex_init(&rt->d2_mu, NULL) != 0) {
        pthread_mutex_destroy(&rt->row_mu);
        pthread_cond_destroy(&rt->shutdown_cv);
        pthread_mutex_destroy(&rt->mu);
        free(rt);
        if (why != NULL && why_len > 0u) { snprintf(why, why_len, "policy D2 mutex init failed"); }
        return -1;
    }
    rt->d2_mu_inited = 1;
    rt->d2_arena = malloc(D2_POOL_BYTES);
    if (rt->d2_arena == NULL) {
        pthread_mutex_destroy(&rt->d2_mu);
        pthread_mutex_destroy(&rt->row_mu);
        pthread_cond_destroy(&rt->shutdown_cv);
        pthread_mutex_destroy(&rt->mu);
        free(rt);
        if (why != NULL && why_len > 0u) {
            snprintf(why, why_len, "out of memory for policy D2 attempt pool");
        }
        return -1;
    }
    if (d2_pool_init(&rt->d2_pool, rt->d2_arena, D2_POOL_BYTES) != D2_OK) {
        free(rt->d2_arena);
        rt->d2_arena = NULL;
        pthread_mutex_destroy(&rt->d2_mu);
        pthread_mutex_destroy(&rt->row_mu);
        pthread_cond_destroy(&rt->shutdown_cv);
        pthread_mutex_destroy(&rt->mu);
        free(rt);
        if (why != NULL && why_len > 0u) { snprintf(why, why_len, "policy D2 pool init failed"); }
        return -1;
    }
    rt->d2_pool_inited = 1;
    d2_lease_ledger_init(&rt->d2_raw_ledger);
    rt->d2_io = (opts != NULL && opts->d2_io != NULL) ? opts->d2_io : &d2_io_sys;
    rt->d2_raw_ops = (opts != NULL && opts->d2_raw_ops != NULL) ? opts->d2_raw_ops
                                                                 : &d2_raw_ops_sys;
    rt->d2_raw_rng = opts != NULL ? opts->d2_raw_rng : NULL;
    rt->d2_raw_rng_ud = opts != NULL ? opts->d2_raw_rng_ud : NULL;
    rt->d2_test_dport = opts != NULL ? opts->d2_test_dport : 0u;
    rt->registry = registry;
    snprintf(rt->policy_path, sizeof rt->policy_path, "%s", policy_path);
    if (legacy_path != NULL) { snprintf(rt->legacy_path, sizeof rt->legacy_path, "%s", legacy_path); }
    else { rt->legacy_path[0] = '\0'; }
    rt->fallback_mark = fallback_mark;
    rt->p0_live_intro = p0_live_intro;
    rt->last_io_result = FIRC_POLICY_IO_OK;

    struct d2policy_diag diag;
    memset(&diag, 0, sizeof diag);
    const d2_caps_t *caps_override = opts != NULL ? opts->caps_override : NULL;
    if (d2policy_cands_build(&rt->cands, registry, caps_override, &diag, why, why_len) != 0) {
        goto fail;
    }
    struct pol_open_opts pol_opts;
    memset(&pol_opts, 0, sizeof pol_opts);
    pol_opts.cand = rt->cands.desc;
    pol_opts.ncand = rt->cands.count;
    pol_opts.baseline = NULL;
    pol_opts.nbaseline = 0u;
    pol_opts.now_s = now_s_override != 0u ? now_s_override : rt_wall_s();
    pol_opts.max_entries = 0u;
    pol_opts.flags = rt->p0_live_intro ? 0u : (uint8_t)POL_OPEN_NO_LIVE_INTRO;
    pol_opts.hooks = rt_hooks_for(rt);
    if (pol_open_opts(&rt->pol, &pol_opts, why, why_len) != POL_OK) { goto fail; }

    uint64_t now_s = now_s_override != 0u ? now_s_override : rt_wall_s();
    pol_io_read_opts_t ropts;
    memset(&ropts, 0, sizeof ropts);
    struct rt_stream_ctx sc;
    memset(&sc, 0, sizeof sc);
    sc.rt = rt;
    pol_io_stream_ops_t sops;
    memset(&sops, 0, sizeof sops);
    sops.ud = &sc;
    sops.header = rt_stream_header;
    sops.entry = rt_stream_entry;
    sops.intro = rt_stream_intro;
    sops.finish = rt_stream_finish;
    char rwhy[256] = "";
    pol_io_read_result_t rr = pol_io_read_stream_file(rt->policy_path, &ropts, &sops, rwhy,
                                                      sizeof rwhy);
    if (rr == POL_IO_READ_OK) {
        if (sc.diag.baseline_dropped || sc.diag.stats_dropped || sc.diag.entries_dropped) {
            fprintf(stderr, "tunvless[debug]: desync policy: dropped unknown IDs "
                            "(baseline=%zu stats=%zu entries=%zu)\n",
                    sc.diag.baseline_dropped, sc.diag.stats_dropped, sc.diag.entries_dropped);
        }
    } else if (rr == POL_IO_READ_MISSING) {
        if (rt->legacy_path[0] != '\0') {
            int irc = rt_import_desync(rt, now_s, why, why_len);
            if (irc < 0) { goto fail; }
        }
    } else if (rr == POL_IO_READ_SINK) {
        if (why != NULL && why_len > 0u) {
            snprintf(why, why_len, "%s", rwhy[0] ? rwhy : "policy load failed");
        }
        goto fail;
    } else {
        const char *what = rr == POL_IO_READ_BAD ? "corrupt"
                           : rr == POL_IO_READ_TOO_LARGE ? "too large"
                           : rr == POL_IO_READ_OOM ? "out of memory"
                           : rr == POL_IO_READ_IO ? "read failed" : "invalid";
        if (why != NULL && why_len > 0u) {
            snprintf(why, why_len, "policy file %s: %s", what, rwhy[0] ? rwhy : what);
        }
        goto fail;
    }

    pol_io_saver_config_t cfg;
    memset(&cfg, 0, sizeof cfg);
    cfg.path = rt->policy_path;
    cfg.snaps.ctx = rt;
    cfg.snaps.acquire = rt_snap_acquire;
    cfg.snaps.release = rt_snap_release;
    cfg.snaps.encode = rt_snapshot_encode;
    cfg.fs = NULL;
    cfg.save_interval_ms = 0u;
    cfg.snapshot_cap = 0u;
    rt->saver = pol_io_saver_create(&cfg, why, why_len);
    if (rt->saver == NULL) { goto fail; }
    /* The saver thread is created before the tunnel's signal mask is
     * installed: create it with stopping signals blocked so a process
     * SIGTERM always reaches stop_waiter (final flush + join) instead of
     * killing this thread with the default action. */
    sigset_t stop_signals, old_mask;
    sigemptyset(&old_mask);
    sigemptyset(&stop_signals);
    sigaddset(&stop_signals, SIGINT);
    sigaddset(&stop_signals, SIGTERM);
    sigaddset(&stop_signals, SIGHUP);
    int mask_rc = pthread_sigmask(SIG_BLOCK, &stop_signals, &old_mask);
    int start_rc = pol_io_saver_start(rt->saver, why, why_len);
    if (mask_rc == 0) { (void)pthread_sigmask(SIG_SETMASK, &old_mask, NULL); }
    if (start_rc != 0) { goto fail; }
    pol_io_saver_status_t st;
    memset(&st, 0, sizeof st);
    firc_policy_io_result_t ires = pol_io_saver_wait_initial(rt->saver, &st);
    if (ires != FIRC_POLICY_IO_OK) {
        char estr[POL_RT_ERR_MAX];
        rt_format_io_error(ires, st.why, estr, sizeof estr);
        if (why != NULL && why_len > 0u) {
            snprintf(why, why_len, "initial policy save failed: %s", estr);
        }
        goto fail;
    }
    if (rt->pol != NULL) { pol_save_complete(rt->pol, (uint32_t)st.durable_gen, 0, ""); }
    pthread_mutex_lock(&rt->mu);
    rt->durable_gen = st.durable_gen;
    rt->state_error = 0;
    rt->last_error[0] = '\0';
    rt->last_io_result = FIRC_POLICY_IO_OK;
    rt->last_seen_attempts = pol_io_saver_attempts(rt->saver);
    rt->have_status = 1;
    pthread_mutex_unlock(&rt->mu);
    *out = rt;
    return 0;

fail:
    if (rt->saver != NULL) {
        pol_io_saver_destroy(rt->saver);
        rt->saver = NULL;
    }
    if (rt->pol != NULL) {
        pol_free(rt->pol);
        rt->pol = NULL;
    }
    d2policy_cands_free(&rt->cands);
    if (rt->d2_pool_inited) {
        d2_pool_destroy(&rt->d2_pool);
        rt->d2_pool_inited = 0;
    }
    free(rt->d2_arena);
    rt->d2_arena = NULL;
    pthread_mutex_destroy(&rt->d2_mu);
    pthread_mutex_destroy(&rt->row_mu);
    pthread_cond_destroy(&rt->shutdown_cv);
    pthread_mutex_destroy(&rt->mu);
    free(rt);
    return -1;
}

int dsypolicy_rt_init(struct dsypolicy_rt **out, const char *policy_path, const char *legacy_path,
                      d2_registry_t *registry, uint32_t fallback_mark, int p0_live_intro,
                      uint64_t now_s_override, char *why, size_t why_len) {
    return dsypolicy_rt_init_ex(out, policy_path, legacy_path, registry, fallback_mark,
                                p0_live_intro, now_s_override, NULL, why, why_len);
}

void dsypolicy_rt_shutdown(struct dsypolicy_rt *rt) {
    if (rt == NULL) { return; }
    pthread_mutex_lock(&rt->mu);
    if (rt->shutdown_state == 2) {
        pthread_mutex_unlock(&rt->mu);
        return;
    }
    if (rt->shutdown_state == 1) {
        /* A concurrent caller (signal stop waiter vs main teardown) must not
         * return early and free the runtime while shutdown is still running. */
        while (rt->shutdown_state == 1) {
            (void)pthread_cond_wait(&rt->shutdown_cv, &rt->mu);
        }
        pthread_mutex_unlock(&rt->mu);
        return;
    }
    rt->shutdown_state = 1;
    pthread_mutex_unlock(&rt->mu);
    if (rt->learner_started || rt->learner_configured) {
        dsylearn_stop(); /* idempotent; joins lazily started workers if any */
        rt->learner_started = 0;
        rt->learner_configured = 0;
    }
    /* Free the D2 attempt pool on shutdown only when no session still holds a
     * pooled attempt (normal teardown closes all sessions first).  Keep the
     * backing arena allocated until dsypolicy_rt_free: a signal-owned stop
     * runs this after the bounded stack_stop() wait and then _exit()s without
     * free, so freeing the arena here would race unwinding workers/sessions. */
    if (rt->d2_mu_inited) {
        pthread_mutex_lock(&rt->d2_mu);
        if (rt->d2_pool_inited && rt->d2_pool.live_blocks == 0u) {
            d2_pool_destroy(&rt->d2_pool);
            rt->d2_pool_inited = 0;
        }
        pthread_mutex_unlock(&rt->d2_mu);
    }
    if (rt->pol != NULL) {
        int save_error = 0;
        char why[POL_RT_ERR_MAX] = "";
        (void)pol_shutdown(rt->pol, rt_mono_ms() / 1000u, rt_wall_s(), &save_error, why,
                            sizeof why);
        if (save_error != 0) {
            fprintf(stderr, "tunvless[warn]: desync policy final save failed: %s\n",
                    why[0] != '\0' ? why : "save failed");
            char estr[POL_RT_ERR_MAX];
            firc_policy_io_result_t res = FIRC_POLICY_IO_FAILED;
            if (strstr(why, "POLICY_IO_DURABILITY_UNKNOWN") != NULL)
                res = FIRC_POLICY_IO_DURABILITY_UNKNOWN;
            rt_format_io_error(res, why, estr, sizeof estr);
            int emit = rt_apply_save_result(rt, res, 0u, rt->durable_gen, why, 1);
            (void)emit;
        }
    } else if (rt->saver != NULL) {
        char why[160] = "";
        firc_policy_io_result_t res = pol_io_saver_stop(rt->saver, 1, why, sizeof why);
        if (res != FIRC_POLICY_IO_OK) {
            fprintf(stderr, "tunvless[warn]: desync policy final save failed: %s\n",
                    why[0] != '\0' ? why : "save failed");
        }
    }
    pthread_mutex_lock(&rt->mu);
    rt->shutdown_state = 2;
    pthread_cond_broadcast(&rt->shutdown_cv);
    pthread_mutex_unlock(&rt->mu);
}

void dsypolicy_rt_free(struct dsypolicy_rt *rt) {
    if (rt == NULL) { return; }
    if (rt->saver != NULL) {
        pol_io_saver_destroy(rt->saver);
        rt->saver = NULL;
    }
    if (rt->pol != NULL) {
        pol_free(rt->pol);
        rt->pol = NULL;
    }
    d2policy_cands_free(&rt->cands);
    if (rt->d2_mu_inited) {
        pthread_mutex_lock(&rt->d2_mu);
        if (rt->d2_pool_inited) {
            d2_pool_destroy(&rt->d2_pool);
            rt->d2_pool_inited = 0;
        }
        free(rt->d2_arena);
        rt->d2_arena = NULL;
        pthread_mutex_unlock(&rt->d2_mu);
        pthread_mutex_destroy(&rt->d2_mu);
        rt->d2_mu_inited = 0;
    } else {
        free(rt->d2_arena);
        rt->d2_arena = NULL;
    }
    pthread_cond_destroy(&rt->shutdown_cv);
    pthread_mutex_destroy(&rt->row_mu);
    pthread_mutex_destroy(&rt->mu);
    free(rt);
}

struct pol_ctx *dsypolicy_rt_pol(const struct dsypolicy_rt *rt) {
    return rt != NULL ? rt->pol : NULL;
}

const struct d2policy_cands *dsypolicy_rt_cands(const struct dsypolicy_rt *rt) {
    return rt != NULL ? &rt->cands : NULL;
}

const char *dsypolicy_rt_policy_path(const struct dsypolicy_rt *rt) {
    return rt != NULL ? rt->policy_path : "";
}

d2_pool_t *dsypolicy_rt_d2_pool(struct dsypolicy_rt *rt) {
    return (rt != NULL && rt->d2_pool_inited) ? &rt->d2_pool : NULL;
}

d2_lease_ledger_t *dsypolicy_rt_d2_raw_ledger(const struct dsypolicy_rt *rt) {
    return rt != NULL ? (d2_lease_ledger_t *)(void *)&rt->d2_raw_ledger : NULL;
}

void dsypolicy_rt_d2_lock(struct dsypolicy_rt *rt) {
    if (rt != NULL && rt->d2_mu_inited) { pthread_mutex_lock(&rt->d2_mu); }
}

void dsypolicy_rt_d2_unlock(struct dsypolicy_rt *rt) {
    if (rt != NULL && rt->d2_mu_inited) { pthread_mutex_unlock(&rt->d2_mu); }
}

const d2_io_ops_t *dsypolicy_rt_d2_io(const struct dsypolicy_rt *rt) {
    if (rt != NULL && rt->d2_io != NULL) { return rt->d2_io; }
    return &d2_io_sys;
}

const d2_raw_ops_t *dsypolicy_rt_d2_raw_ops(const struct dsypolicy_rt *rt) {
    if (rt != NULL && rt->d2_raw_ops != NULL) { return rt->d2_raw_ops; }
    return &d2_raw_ops_sys;
}

d2_raw_rng_fn dsypolicy_rt_d2_raw_rng(const struct dsypolicy_rt *rt) {
    return rt != NULL ? rt->d2_raw_rng : NULL;
}

void *dsypolicy_rt_d2_raw_rng_ud(const struct dsypolicy_rt *rt) {
    return rt != NULL ? rt->d2_raw_rng_ud : NULL;
}

uint16_t dsypolicy_rt_d2_test_dport(const struct dsypolicy_rt *rt) {
    return rt != NULL ? rt->d2_test_dport : 0u;
}

int dsypolicy_rt_d2_pool_stats(const struct dsypolicy_rt *rt, d2_pool_stats_t *out) {
    if (rt == NULL || out == NULL || !rt->d2_pool_inited) { return -1; }
    pthread_mutex_lock((pthread_mutex_t *)(void *)&rt->d2_mu);
    int ok = d2_pool_get_stats(&rt->d2_pool, out) ? 0 : -1;
    pthread_mutex_unlock((pthread_mutex_t *)(void *)&rt->d2_mu);
    return ok;
}

void dsypolicy_rt_d2_set_hooks(struct dsypolicy_rt *rt, const d2_io_ops_t *io,
                               const d2_raw_ops_t *raw_ops, d2_raw_rng_fn rng, void *rng_ud) {
    if (rt == NULL) { return; }
    pthread_mutex_lock(&rt->d2_mu);
    rt->d2_io = io != NULL ? io : &d2_io_sys;
    rt->d2_raw_ops = raw_ops != NULL ? raw_ops : &d2_raw_ops_sys;
    rt->d2_raw_rng = rng;
    rt->d2_raw_rng_ud = rng_ud;
    pthread_mutex_unlock(&rt->d2_mu);
}

void dsypolicy_rt_set_fallback_query(struct dsypolicy_rt *rt, dsypolicy_fb_up_fn fn, void *ud) {
    if (rt == NULL) { return; }
    rt->fb_up_fn = fn;
    rt->fb_up_ud = ud;
}

int dsypolicy_rt_fallback_up(const struct dsypolicy_rt *rt) {
    if (rt == NULL || rt->fb_up_fn == NULL) { return 0; }
    return rt->fb_up_fn(rt->fb_up_ud) ? 1 : 0;
}

/* ---- learner provider --------------------------------------------------- */

static uint32_t rt_prov_generation(void *ctx) {
    struct dsypolicy_rt *rt = ctx;
    return rt != NULL && rt->pol != NULL ? pol_generation(rt->pol) : 0u;
}

static int rt_prov_sweep_plan(void *ctx, uint8_t proto, const char *host, uint64_t now_s,
                              int probe_only, struct dsyl_probe_item *out, size_t cap) {
    struct dsypolicy_rt *rt = ctx;
    if (rt == NULL || rt->pol == NULL || out == NULL || cap == 0u || host == NULL) {
        return POL_ERR_INVAL;
    }
    if (cap > 256u) { cap = 256u; }
    int has_fb = rt->fallback_mark != 0u;
    int fb_up = has_fb ? dsypolicy_rt_fallback_up(rt) : 1;
    /* Configured fallback down suppresses new probe-only sweeps (gate
     * probe_allowed = has_fallback ? fallback_up : 1); no-fallback
     * probe-only always continues.  An ordinary learner sweep already in
     * flight keeps running after fallback down (legacy
     * mid_flow_down_keeps_the_fallback_flow); the dialer suppresses new
     * submissions. */
    if (probe_only && has_fb && !fb_up) { return 0; }
    struct pol_candidate_ref *refs = calloc(cap, sizeof *refs);
    if (refs == NULL) { return POL_ERR_NOMEM; }
    int n = pol_sweep_plan(rt->pol, proto, host, now_s, has_fb,
                           probe_only ? fb_up : 1, probe_only, refs, cap);
    if (n < 0) {
        free(refs);
        return n;
    }
    size_t k = 0;
    for (int i = 0; i < n && k < cap; i++) {
        const struct pol_candidate_desc *d = pol_candidate_desc_at(rt->pol, refs[i].index);
        if (d == NULL || (d->flags & POL_CAND_CAN_PROBE) == 0u) { continue; }
        if (d->engine == POL_ENGINE_D2) {
            /* PR-7 D2 active probe adapter: D2 MVP is TCP-only; raw-missing
             * or unsupported D2 candidates have CAN_PROBE clear (flags 0). */
            if (proto != (uint8_t)POL_PROTO_TCP) { continue; }
            if (d->has_legacy_slot != 0u || d->legacy_slot >= 0 ||
                d->proto_mask != POL_PROTO_BIT_TCP || d->handle == NULL) {
                continue;
            }
            out[k].index = refs[i].index;
            out[k].slot = 0u;
            out[k].engine = (uint8_t)POL_ENGINE_D2;
            k++;
            continue;
        }
        if (d->engine != POL_ENGINE_D1 || d->has_legacy_slot != 1u) { continue; }
        int slot = d->legacy_slot;
        if (proto == POL_PROTO_QUIC) {
            if (slot < 0 || slot > (int)DSY_QCAT_MAX) { continue; }
        } else if (proto == POL_PROTO_TCP) {
            if (slot < 0 || slot > (int)DSY_MEM_MAX - 1) { continue; }
        } else {
            continue;
        }
        out[k].index = refs[i].index;
        out[k].slot = (uint16_t)slot;
        out[k].engine = (uint8_t)POL_ENGINE_D1;
        k++;
    }
    free(refs);
    return (int)k;
}

static int rt_prov_record_plain_loss(void *ctx, uint32_t pgen, uint8_t proto, const char *host,
                                     uint32_t latency_ms, const char *reason, uint64_t now_s) {
    struct dsypolicy_rt *rt = ctx;
    if (rt == NULL || rt->pol == NULL) { return POL_ERR_INVAL; }
    return pol_record_plain_host_loss(rt->pol, pgen, proto, host, reason, latency_ms, now_s, 0);
}

static int rt_prov_probe_verdict(void *ctx, uint32_t pgen, uint8_t proto, const char *host,
                                 const struct dsyl_probe_item *item, const struct pol_result *res,
                                 uint64_t now_s, int host_only, int live) {
    struct dsypolicy_rt *rt = ctx;
    if (rt == NULL || rt->pol == NULL || item == NULL || res == NULL) { return POL_ERR_INVAL; }
    const struct pol_candidate_desc *d = pol_candidate_desc_at(rt->pol, item->index);
    if (d == NULL) { return POL_ERR_INVAL; }
    struct pol_candidate_ref ref;
    ref.index = item->index;
    ref.reserved = 0;
    ref.handle = d->handle;
    return pol_probe_verdict(rt->pol, pgen, proto, host, &ref, res, now_s, host_only, live);
}

/* ---- PR-7 D2 active probe adapter provider seam -------------------------- */

struct rt_probe_bridge {
    struct dsypolicy_rt *rt;
    const struct dsyl_wait_ops *w;
};

static void rt_probe_lock_cb(void *ud) {
    struct rt_probe_bridge *b = ud;
    pthread_mutex_lock(&b->rt->d2_mu);
}

static void rt_probe_unlock_cb(void *ud) {
    struct rt_probe_bridge *b = ud;
    pthread_mutex_unlock(&b->rt->d2_mu);
}

static uint64_t rt_probe_now_cb(void *ud) {
    struct rt_probe_bridge *b = ud;
    return b->w->now_ms(b->w->ud);
}

static int rt_probe_wait_cb(void *ud, int fd, short events, int ms) {
    struct rt_probe_bridge *b = ud;
    return b->w->wait(b->w->ud, fd, events, ms);
}

static int rt_probe_stale_cb(void *ud) {
    struct rt_probe_bridge *b = ud;
    return b->w->stale != NULL ? b->w->stale(b->w->ud) : 0;
}

static void rt_close_probe_fd(struct dsypolicy_rt *rt, int fd) {
    if (fd < 0) { return; }
    const d2_io_ops_t *io = rt != NULL ? dsypolicy_rt_d2_io(rt) : NULL;
    if (io != NULL && io->close != NULL) { (void)io->close(fd); }
    else { (void)close(fd); }
}

static void rt_probe_local_result(struct pol_result *res) {
    if (res == NULL) { return; }
    memset(res, 0, sizeof *res);
    res->outcome = (uint8_t)POL_LOCAL_ERROR;
    res->mutated = 0u;
    res->retry_scope = (uint8_t)POL_RETRY_NONE;
    snprintf(res->reason, sizeof res->reason, "%s", "local");
}

/* PR-7 D2 active probe executor: runs the PR-4/5 d2_attempt_t contract on the
 * fresh probe fd owned by the caller's probe job, using the runtime's shared
 * 1 MiB attempt pool and shared raw lease/fd ledger under the existing d2
 * mutex.  Never touches a live flow socket or its buffers.  The probe fd is
 * closed exactly once on every outcome. */
static int rt_prov_probe_d2(void *ctx, uint32_t pgen, uint8_t proto, const char *host,
                            uint16_t item_index, uint16_t port, int fd, uint32_t timeout_ms,
                            const uint8_t *hello, size_t hello_len,
                            const struct dsyl_wait_ops *wait, struct pol_result *res) {
    (void)host;
    struct dsypolicy_rt *rt = ctx;
    if (res != NULL) { memset(res, 0, sizeof *res); }
    if (rt == NULL || rt->pol == NULL || res == NULL || wait == NULL ||
        wait->now_ms == NULL || wait->wait == NULL || fd < 0) {
        if (rt != NULL) { rt_close_probe_fd(rt, fd); }
        rt_probe_local_result(res);
        return -1;
    }
    if (pgen != pol_generation(rt->pol)) {
        rt_close_probe_fd(rt, fd);
        return 1; /* stale generation: cancel without verdict */
    }
    if (proto != (uint8_t)POL_PROTO_TCP || (size_t)item_index >= pol_candidate_count(rt->pol)) {
        rt_close_probe_fd(rt, fd);
        rt_probe_local_result(res);
        return 0;
    }
    const struct pol_candidate_desc *d = pol_candidate_desc_at(rt->pol, item_index);
    if (d == NULL || d->engine != POL_ENGINE_D2 || d->has_legacy_slot != 0u ||
        d->legacy_slot >= 0 || d->proto_mask != POL_PROTO_BIT_TCP ||
        (d->flags & POL_CAND_CAN_PROBE) == 0u || d->handle == NULL) {
        rt_close_probe_fd(rt, fd);
        rt_probe_local_result(res);
        return 0;
    }
    const d2_entry_view_t *view = (const d2_entry_view_t *)d->handle;
    d2_pool_t *pool = dsypolicy_rt_d2_pool(rt);
    if (view->ir == NULL || pool == NULL || !rt->d2_pool_inited) {
        rt_close_probe_fd(rt, fd);
        rt_probe_local_result(res);
        return 0;
    }
    struct rt_probe_bridge br;
    br.rt = rt;
    br.w = wait;
    struct d2probe_hooks hooks;
    memset(&hooks, 0, sizeof hooks);
    hooks.ud = &br;
    hooks.lock = rt_probe_lock_cb;
    hooks.unlock = rt_probe_unlock_cb;
    hooks.now_ms = rt_probe_now_cb;
    hooks.wait = rt_probe_wait_cb;
    hooks.stale = rt_probe_stale_cb;

    struct d2probe_cfg cfg;
    memset(&cfg, 0, sizeof cfg);
    cfg.io = dsypolicy_rt_d2_io(rt);
    cfg.raw_ops = dsypolicy_rt_d2_raw_ops(rt);
    cfg.pool = pool;
    cfg.raw_ledger = dsypolicy_rt_d2_raw_ledger(rt);
    cfg.rng = dsypolicy_rt_d2_raw_rng(rt);
    cfg.rng_ud = dsypolicy_rt_d2_raw_rng_ud(rt);
    cfg.ir = view->ir;
    cfg.fd = fd;
    cfg.dport = rt->d2_test_dport != 0u ? rt->d2_test_dport : port;
    cfg.timeout_ms = timeout_ms;
    cfg.hooks = &hooks;
    int rc = d2probe_execute(&cfg, hello, hello_len, res);
    return rc < 0 ? -1 : rc;
}

static void rt_fill_provider(struct dsypolicy_rt *rt, struct dsyl_provider *prov) {
    memset(prov, 0, sizeof *prov);
    prov->ctx = rt;
    prov->generation = rt_prov_generation;
    prov->sweep_plan = rt_prov_sweep_plan;
    prov->record_plain_loss = rt_prov_record_plain_loss;
    prov->probe_verdict = rt_prov_probe_verdict;
    prov->probe_d2 = rt_prov_probe_d2;
}

int dsypolicy_rt_learner_start(struct dsypolicy_rt *rt, uint32_t mark) {
    if (rt == NULL || rt->pol == NULL) { return -1; }
    struct dsyl_provider prov;
    rt_fill_provider(rt, &prov);
    int rc = dsylearn_start_provider(&prov, mark);
    if (rc == 0) {
        rt->learner_started = 1;
        rt->learner_configured = 1;
    }
    return rc;
}

int dsypolicy_rt_learner_configure(struct dsypolicy_rt *rt, uint32_t mark) {
    if (rt == NULL || rt->pol == NULL) { return -1; }
    struct dsyl_provider prov;
    rt_fill_provider(rt, &prov);
    int rc = dsylearn_configure_provider(&prov, mark);
    if (rc == 0) { rt->learner_configured = 1; }
    return rc;
}

/* ---- rows / events ------------------------------------------------------ */

static void rt_emit_policy(struct dsypolicy_rt *rt) {
    if (rt == NULL) { return; }
    pthread_mutex_lock(&rt->mu);
    int is_err = rt->state_error;
    char err[POL_RT_ERR_MAX];
    snprintf(err, sizeof err, "%s", rt->last_error);
    uint64_t durable = rt->durable_gen;
    pthread_mutex_unlock(&rt->mu);
    ctl_emit_policy(is_err ? "error" : "active", rt->policy_path, durable, err);
}

void dsypolicy_rt_emit_policy(struct dsypolicy_rt *rt) { rt_emit_policy(rt); }

static size_t rt_policy_keys(struct dsypolicy_rt *rt) {
    struct pol_accounting a;
    memset(&a, 0, sizeof a);
    if (rt == NULL || rt->pol == NULL) { return 0u; }
    if (pol_accounting(rt->pol, &a) != POL_OK) { return 0u; }
    return a.entries;
}

static void rt_emit_one_row(struct dsypolicy_rt *rt, const struct pol_mem_row *row, size_t keys,
                            uint64_t now_s, uint64_t now_ms) {
    if (row->strategy_id == NULL || row->strategy_id_len == 0u) { return; }
    bool d1 = row->engine == POL_ENGINE_D1;
    bool d2 = row->engine == POL_ENGINE_D2;
    if (!d1 && !d2) { return; }
    const char *engine = d1 ? "desync1" : "desync2";
    bool closed = row->closed != 0u;
    const char *via = NULL;
    bool learning = false;
    uint64_t retry_at = 0;
    if (rt->fallback_mark != 0u) {
        int up = dsypolicy_rt_fallback_up(rt);
        if (closed && row->proto == POL_PROTO_QUIC && up &&
            !pol_fb_silent_on(rt->pol, row->host)) {
            closed = false;
        }
        struct pol_candidate_ref ref;
        if (pol_learned(rt->pol, row->proto, row->host, now_s, &ref)) {
            via = "desync";
        } else if (up) {
            via = "fallback";
            (void)dsylearn_via((enum dsy_proto)row->proto, row->host, now_ms, &learning,
                               &retry_at);
        }
    }
    struct ctl_dsy_row cr;
    memset(&cr, 0, sizeof cr);
    cr.host = row->host;
    cr.engine = engine;
    cr.strategy_id = row->strategy_id;
    cr.strategy_id_len = row->strategy_id_len;
    cr.strategy_name = row->strategy_name;
    cr.has_legacy_slot = d1 && row->has_legacy_slot != 0u;
    cr.legacy_slot = cr.has_legacy_slot ? row->legacy_slot : -1;
    cr.wins = row->wins;
    cr.losses = row->losses;
    cr.at = row->at;
    cr.quic = row->proto == POL_PROTO_QUIC;
    cr.closed = closed;
    cr.via = via;
    cr.learning = learning;
    cr.retry_at = retry_at;
    cr.keys = keys;
    ctl_emit_dsy_row(&cr);
}

static int rt_row_seen(const struct pol_mem_row *rows, size_t n, uint8_t proto, const char *host) {
    for (size_t i = 0; i < n; i++) {
        if (rows[i].proto == proto && strcmp(rows[i].host, host) == 0) { return 1; }
    }
    return 0;
}

/* Caller holds row_mu. */
static void rt_emit_recent_locked(struct dsypolicy_rt *rt) {
    if (rt == NULL || rt->pol == NULL) { return; }
    struct pol_mem_row *rows = calloc(POL_RT_SNAPSHOT_ROWS, sizeof *rows);
    if (rows == NULL) { return; }
    uint64_t now_s = rt_wall_s();
    uint64_t now_ms = rt_mono_ms();
    size_t n = pol_card_rows(rt->pol, rows, POL_RT_SNAPSHOT_ROWS, POL_RT_SNAPSHOT_ROWS, now_s);
    size_t keys = rt_policy_keys(rt);
    for (size_t i = 0; i < n; i++) rt_emit_one_row(rt, &rows[i], keys, now_s, now_ms);
    free(rows);
}

void dsypolicy_rt_emit_recent(struct dsypolicy_rt *rt) {
    if (rt == NULL) { return; }
    pthread_mutex_lock(&rt->row_mu);
    rt_emit_recent_locked(rt);
    pthread_mutex_unlock(&rt->row_mu);
}

/* Caller holds row_mu. */
static void rt_emit_tick_rows_locked(struct dsypolicy_rt *rt) {
    if (rt == NULL || rt->pol == NULL) { return; }
    struct pol_mem_row *rows = calloc(POL_RT_TICK_ROWS, sizeof *rows);
    if (rows == NULL) { return; }
    uint64_t now_s = rt_wall_s();
    uint64_t now_ms = rt_mono_ms();
    size_t n = pol_take_changed(rt->pol, rows, POL_RT_TICK_ROWS, now_s);
    if (rt->fallback_mark != 0u) {
        struct dsyl_changed *ch = calloc(DSYL_BACKOFF_NAMES, sizeof *ch);
        if (ch != NULL) {
            size_t nch = dsylearn_take_changed(ch, DSYL_BACKOFF_NAMES);
            for (size_t i = 0; i < nch && n < POL_RT_TICK_ROWS; i++) {
                if (rt_row_seen(rows, n, ch[i].proto, ch[i].name)) { continue; }
                uint16_t ci = 0;
                if (d2policy_cands_find_d1_slot(&rt->cands, ch[i].proto, 0, &ci) != 0) {
                    continue;
                }
                const struct pol_candidate_desc *d = &rt->cands.desc[ci];
                struct pol_mem_row *r = &rows[n];
                memset(r, 0, sizeof *r);
                snprintf(r->host, sizeof r->host, "%s", ch[i].name);
                r->proto = ch[i].proto;
                r->engine = d->engine;
                r->strategy_id = d->id;
                r->strategy_id_len = d->id_len;
                r->strategy_name = d->strategy_name;
                r->has_legacy_slot = d->has_legacy_slot;
                r->legacy_slot = d->legacy_slot;
                r->wins = 0;
                r->losses = 0;
                r->at = now_s;
                r->closed = 0;
                n++;
            }
            free(ch);
        }
    }
    size_t keys = rt_policy_keys(rt);
    for (size_t i = 0; i < n; i++) rt_emit_one_row(rt, &rows[i], keys, now_s, now_ms);
    free(rows);
}

static void rt_sync_saver_status(struct dsypolicy_rt *rt, int emit) {
    if (rt == NULL || rt->saver == NULL) { return; }
    uint64_t att = pol_io_saver_attempts(rt->saver);
    pthread_mutex_lock(&rt->mu);
    uint64_t seen = rt->last_seen_attempts;
    int have = rt->have_status;
    pthread_mutex_unlock(&rt->mu);
    if (have && att <= seen) { return; }
    pol_io_saver_status_t st;
    memset(&st, 0, sizeof st);
    pol_io_saver_get_status(rt->saver, &st);
    pthread_mutex_lock(&rt->mu);
    rt->last_seen_attempts = att;
    rt->have_status = 1;
    pthread_mutex_unlock(&rt->mu);
    uint64_t gen = st.result == FIRC_POLICY_IO_OK ? st.durable_gen : st.gen;
    (void)rt_apply_save_result(rt, st.result, gen, st.durable_gen, st.why, emit);
}

void dsypolicy_rt_tick(struct dsypolicy_rt *rt) {
    if (rt == NULL || rt->pol == NULL) { return; }
    (void)pol_request_save(rt->pol, 0);
    rt_sync_saver_status(rt, 1);
    pthread_mutex_lock(&rt->row_mu);
    rt_emit_tick_rows_locked(rt);
    pthread_mutex_unlock(&rt->row_mu);
}

struct rt_epoch_ctx {
    struct dsypolicy_rt *rt;
    const char *token;
};

static int rt_epoch_cb(void *ud) {
    struct rt_epoch_ctx *c = ud;
    return pol_epoch_token(c->rt->pol, c->token);
}

void dsypolicy_rt_epoch(struct dsypolicy_rt *rt, const char *token) {
    if (rt == NULL || rt->pol == NULL || token == NULL) { return; }
    char was[POLICY_TOKEN_MAX + 1];
    memset(was, 0, sizeof was);
    pthread_mutex_lock(&rt->row_mu);
    pol_token(rt->pol, was);
    struct rt_epoch_ctx c;
    c.rt = rt;
    c.token = token;
    int bumped = dsylearn_policy_epoch(rt_epoch_cb, &c);
    if (bumped != 0) {
        fprintf(stderr, "tunvless[info]: desync epoch: route token %s -> %s\n",
                was[0] ? was : "(none)", token);
    } else if (strcmp(was, token) == 0) {
        fprintf(stderr, "tunvless[debug]: desync epoch: route token %s unchanged\n", token);
    }
    if (bumped != 0) {
        ctl_emit_dsy_reset(rt_policy_keys(rt));
        rt_emit_recent_locked(rt);
    }
    pthread_mutex_unlock(&rt->row_mu);
    if (bumped != 0) { (void)pol_request_save(rt->pol, 1); }
}

struct rt_clear_ctx {
    struct dsypolicy_rt *rt;
    uint32_t clear_gen;
    int rc;
};

static int rt_clear_cb(void *ud) {
    struct rt_clear_ctx *c = ud;
    c->rc = pol_clear_begin(c->rt->pol, &c->clear_gen);
    return c->rc == POL_OK ? 0 : -1;
}

/* Wait for saver snapshots to release their COW entry pins after a cancel. */
static int rt_wait_no_snapshots(struct dsypolicy_rt *rt, int timeout_ms) {
    for (int waited = 0; waited < timeout_ms; waited++) {
        struct pol_accounting acc;
        if (pol_accounting(rt->pol, &acc) == POL_OK && acc.snapshots == 0u) { return 1; }
        struct timespec ts = {0, 1000000L};
        nanosleep(&ts, NULL);
    }
    struct pol_accounting acc;
    return pol_accounting(rt->pol, &acc) == POL_OK && acc.snapshots == 0u;
}

void dsypolicy_rt_clear(struct dsypolicy_rt *rt, uint64_t seq) {
    if (rt == NULL || rt->pol == NULL) {
        ctl_emit_policy_op_clear(seq, false, "POLICY_IO_FAILED: policy unavailable", "other");
        return;
    }
    struct rt_clear_ctx cc;
    int crc = -1;
    for (int tries = 0; tries < 3; tries++) {
        pthread_mutex_lock(&rt->row_mu);
        memset(&cc, 0, sizeof cc);
        cc.rt = rt;
        crc = dsylearn_policy_clear(rt_clear_cb, &cc);
        if (crc == 0) { ctl_emit_dsy_reset(rt_policy_keys(rt)); }
        pthread_mutex_unlock(&rt->row_mu);
        if (crc == 0 || cc.rc != POL_ERR_CAP || rt->saver == NULL) { break; }
        /* A saver snapshot pins live entries; cancel it and let it release
           before retrying the COW clear (no spurious clear failure). */
        pol_io_saver_cancel(rt->saver);
        if (!rt_wait_no_snapshots(rt, 1000)) { break; }
    }
    if (crc != 0) {
        char estr[POL_RT_ERR_MAX] = "clear failed: policy memory could not be reset";
        pthread_mutex_lock(&rt->mu);
        rt->state_error = 1;
        rt->last_io_result = FIRC_POLICY_IO_FAILED;
        snprintf(rt->last_error, sizeof rt->last_error, "%s", estr);
        pthread_mutex_unlock(&rt->mu);
        ctl_emit_policy_op_clear(seq, false, estr, "other");
        rt_emit_policy(rt);
        return;
    }
    pol_io_saver_status_t st;
    memset(&st, 0, sizeof st);
    firc_policy_io_result_t res = FIRC_POLICY_IO_FAILED;
    if (rt->saver != NULL) {
        pol_io_saver_clear_barrier(rt->saver, (uint64_t)cc.clear_gen);
        res = pol_io_saver_wait_gen(rt->saver, (uint64_t)cc.clear_gen, &st);
    } else {
        snprintf(st.why, sizeof st.why, "%s", "saver unavailable");
    }
    uint64_t gen = res == FIRC_POLICY_IO_OK ? st.durable_gen : st.gen;
    (void)rt_apply_save_result(rt, res, gen, st.durable_gen, st.why, 0);
    uint64_t att = rt->saver != NULL ? pol_io_saver_attempts(rt->saver) : 0u;
    pthread_mutex_lock(&rt->mu);
    if (att > rt->last_seen_attempts) { rt->last_seen_attempts = att; }
    rt->have_status = 1;
    pthread_mutex_unlock(&rt->mu);
    int ok = res == FIRC_POLICY_IO_OK;
    char estr[POL_RT_ERR_MAX];
    estr[0] = '\0';
    if (!ok) { rt_format_io_error(res, st.why, estr, sizeof estr); }
    ctl_emit_policy_op_clear(seq, ok != 0, estr, rt_io_error_kind(res));
    rt_emit_policy(rt);
}

void dsypolicy_rt_fallback(struct dsypolicy_rt *rt, int up) {
    if (rt == NULL || rt->pol == NULL) { return; }
    (void)pol_fallback_set(rt->pol, up != 0);
    if (!up) dsylearn_fallback_down();
    pthread_mutex_lock(&rt->row_mu);
    rt_emit_recent_locked(rt);
    pthread_mutex_unlock(&rt->row_mu);
}
