#define _GNU_SOURCE /* NOLINT(bugprone-reserved-identifier) */

#include "firc/tunsup.h"

#include <arpa/inet.h>
#include <assert.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <pthread.h>
#include <signal.h>
#include <spawn.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/epoll.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#include "firc/log.h"
#include "firc/logrep.h"
#include "firc/paths.h"
#include "firc/tunaddr.h"
#include "firc/tunadmit.h"
#include "firc/tunnel_strategy.h"
#include "firc/tunsnap.h"
#include "firc/tunvless_name.h"
#include "vlink.h"

extern char **environ;

#define BACKOFF_BASE_S 3
#define BACKOFF_CAP_S 60
#define STABLE_S 60
#define REAP_RETRY_MS 100
#define STOP_POLL_MS 50
#define TERM_GRACE_S 5
#define ACK_S 10
#define CLEAR_TIMEOUT_S 5
#define INDEX_MAX 4096
#define REMOVED_MIN 256
#define REMOVED_PER_LIVE 4
#define RECOVERY_FLOOR_S 600
#define NUDGE_FLOOR_S 30
#define NUDGE_FLOOR_MAX_S 300
#define NUDGE_SHORT_S 5
#define NUDGE_SETTLE_S 2
#define SVC_INTERVAL_MIN_S 300
#define SVC_INTERVAL_MAX_S 86400

static const char k_inb_verb[] = "inbounds\n";
static const char k_wake_verb[] = "wake\n";
static const char k_epoch_verb[] = "epoch ";
static const char k_clear_verb[] = "clear\n";
static const char k_fallback_verb[] = "fallback ";
static const char k_svc_verb[] = "svc ";

typedef struct {
    bool inb;
    size_t n;
    uint64_t *h;
} pend_t;

typedef struct {
    size_t line;
    char code[24];
    char why[96];
} ref_t;

struct slot;

typedef enum d2_tx_phase {
    D2_TX_NONE = 0,
    D2_TX_GATE_WAIT,
    D2_TX_STOP_FIRST_WAIT,
    D2_TX_NEW_SECONDARY,
    D2_TX_HANDOFF_WAIT_OLD,
    D2_TX_FAILED_WAIT_OLD,
    D2_TX_NEW_PRIMARY
} d2_tx_phase_t;

/* Overlap "new" child context: runs decodes/probes while the old primary child
 * keeps serving; promoted into the primary slot fields once old is reaped. */
typedef struct d2_new {
    struct slot *sl;
    bool active;
    pid_t pid;
    int in_fd;
    int out_fd;
    int err_fd;
    char *in_buf;
    size_t in_len;
    size_t in_off;
    firc_tun_lines_t out_lines;
    firc_tun_lines_t err_lines;
    bool warned_drop_out;
    bool warned_drop_err;
    int reap_timer;
    int kill_timer;
    int start_timer;
    bool terminating;
    bool prepared;
    bool bad_config;
    bool failed;
    bool timeout;
    char bad_kind[16];
    char bad_why[160];
    uint64_t uid;
    uint64_t gen;
    uint64_t handle_gen;
    bool record_live;
    bool spawn_recorded;
    char strategy[FIRC_STRATEGY_ID_BUF];
    firc_strategy_mode_t mode;
    bool policy_auto;
    char policy_state[8];
    char policy_error[FIRC_POLICY_TEXT_MAX + 1];
    bool policy_has_durable_gen;
    uint64_t policy_durable_gen;
    char dev[16];
    uint32_t mark;
    uint32_t dfb_mark;
    int64_t started_ms;
} d2_new_t;

/* Per-slot manual Desync2 launch/restart transaction.  One transaction per
 * tunnel at a time; held across gate wait, old reap, overlap handoff and
 * rollback. */
typedef struct d2_tx {
    d2_tx_phase_t phase;
    firc_admit_branch_t branch;
    firc_admit_role_t role;
    uint64_t old_uid;
    uint64_t old_gen;
    pid_t old_pid;
    bool old_legacy;
    bool old_stop_requested;
    bool old_reaped;
    bool old_ready_at_start;
    bool old_record_confirmed;
    bool gate_owned;
    bool temp_active;
    bool gate_waiting;
    uint64_t gate_ticket;
    bool pending_is_rollback;
    bool open_router_gate;
    firc_tunsnap_handle_t *pending_handle;
    uint64_t pending_handle_gen;
    firc_snapshot_reserve_t pending_est;
    char pending_strategy[FIRC_STRATEGY_ID_BUF];
    char pending_dev[16];
    uint32_t pending_mark;
    uint32_t pending_dfb;
    bool rollback_attempted;
    bool abort_no_rollback;
    char fail_kind[16];
    char fail_why[160];
    int timer;
    uint64_t gate_deadline_ms;
    uint32_t gate_wait_ms;
} d2_tx_t;

typedef struct slot {
    firc_tunsup_t *s;
    firc_tunnel_t cfg;
    uint32_t mark;
    uint32_t dfb_mark;
    firc_tun_state_t st;
    pid_t pid;
    int in_fd;
    int out_fd;
    int err_fd;
    char *in_buf;
    size_t in_len;
    size_t in_off;
    firc_tun_lines_t out_lines;
    firc_tun_lines_t err_lines;
    int reap_timer;
    int restart_timer;
    int kill_timer;
    int64_t started_ms;
    firc_logrep_t exits;
    int next_backoff_s;
    bool terminating;
    bool gone;
    bool warned_bad;
    bool warned_holder;
    bool warned_unread;
    bool warned_drop_out;
    bool warned_drop_err;
    bool deferred;
    pid_t stop_pid;
    uint32_t run_mark;
    uint32_t run_dfb_mark;
    char run_dev[16];
    /* Per-spawn applied configuration; separate from the desired cfg and replaced only on a successful spawn. */
    firc_strategy_mode_t run_strategy_mode;
    char run_strategy[FIRC_STRATEGY_ID_BUF];
    bool run_cfg_known;
    bool rejected;
    uint64_t start_seq;
    uint64_t update_seq;
    uint64_t *ix;
    size_t n_ix;
    int acks;
    int ack_timer;
    bool ready;
    bool drift;
    pend_t *pend;
    size_t n_pend;
    ref_t *refs;
    size_t n_refs;
    uint64_t *refused_h;
    size_t n_refused_h;
    size_t *map_want;
    size_t n_map_want;
    bool gated;
    uint32_t gate_gen;
    bool starved;
    int64_t recovered_ms;
    int64_t nudged_ms;
    int nudge_s;
    int64_t pause_end_ms;
    int64_t held_ms;
    bool nudging;
    bool demand;
    bool owed;
    firc_dsy_entry_t dsy[FIRC_TUN_DSY_KEEP];
    size_t n_dsy;
    uint32_t n_keys;
    char **svc;
    size_t n_svc;
    /* ---- Policy-mode Auto clear correlation (PR-6) ---- */
    bool run_policy_auto; /* primary child was launched as policy-mode Auto (no strategy ID) */
    uint32_t policy_clear_seq; /* last allocated request seq; 0 before the first clear */
    bool policy_clear_pending;
    uint32_t policy_clear_pending_seq;
    int policy_clear_timer;
    firc_tun_policy_clear_fn policy_clear_cb;
    void *policy_clear_ud;
    /* ---- B-4 / manual Desync2 primary launch state ---- */
    bool run_d2; /* primary child was launched with the D2 snapshot contract */
    uint64_t d2_uid;
    uint64_t d2_gen;
    uint64_t d2_handle_gen;
    pid_t d2_pid;
    bool d2_prepared;
    bool d2_start_sent;
    bool d2_bad_config;
    bool d2_timeout;
    bool d2_fail_recorded;
    char d2_bad_kind[16];
    char d2_bad_why[160];
    char d2_fail_kind[16];
    char d2_fail_why[160];
    int d2_launch_timer;
    bool d2_rollback_launch;
    bool d2_lg_valid;
    bool d2_lg_policy; /* last-good was a policy-mode Auto launch (empty strategy) */
    char d2_lg_strategy[FIRC_STRATEGY_ID_BUF];
    char d2_lg_dev[16];
    uint32_t d2_lg_mark;
    uint32_t d2_lg_dfb;
    bool d2_abort_on_reap;
    bool d2_relaunch_pending;
    d2_new_t d2new;
    d2_tx_t d2tx;
    /* Loop-thread scratch for overlap-child reads/event parsing; one slot handles one line at a time. */
    char d2new_read_buf[4096];
    firc_tev_t d2new_ev;
} slot_t;

struct firc_tunsup {
    firc_loop_t *loop;
    char *binary;
    firc_tun_event_fn on_event;
    void *ud;
    firc_tun_reap_fn on_reap;
    void *reap_ud;
    firc_tun_gate_fn gate;
    void *gate_ud;
    pthread_t loop_thread;
    slot_t **v;
    size_t n;
    int second_ms;
    bool stopped;
    uint64_t seq;
    uint32_t gate_seq;
    uint8_t tcp_pool[4];
    uint8_t tcp_pool_len;
    char *check_url;
    int svc_interval_s;
    int settle_timer;
    int owed_timer;
    void (*on_settle)(void *ud);
    void *settle_ud;
    const firc_snapshot_t *strategies;
    /* Single B-4 owner per supervisor: immutable snapshot cache + admission ledger. */
    firc_tunsnap_cache_t *snap_cache;
    firc_admit_t *admit;
    const firc_strategy_snapshot_host_t *strategy_host;
    uint32_t d2_gate_wait_ms;
    uint32_t d2_launch_timeout_ms;
    uint32_t clear_timeout_ms; /* 0: CLEAR_TIMEOUT_S * second_ms */
    firc_tun_export_fd_fn export_fn;
    void *export_ud;
    int spawn_fail_errno_for_test;
    char *snap_fallback_dir;
    bool b4_shutdown;
};

static void spawn(slot_t *sl);
static void spawn_at(slot_t *sl, bool open_router_gate);
static bool device_busy(const slot_t *sl);
static void d2new_clear(d2_new_t *n);
static void d2_tx_clear(slot_t *sl);
static void d2_tx_release_unbound_gate(slot_t *sl);
static void d2_tx_drop_pending_handle(slot_t *sl);
static void d2new_terminate(d2_new_t *n);
static void d2new_check_reap(d2_new_t *n);
static void d2_primary_reaped(slot_t *sl, int code, bool was_ready, bool was_terminating, bool was_d2,
                              uint64_t old_uid, uint64_t old_gen, pid_t old_pid);
static void d2_handle_event(slot_t *sl, const firc_tev_t *ev);
static bool d2_confirm_ready(slot_t *sl);
static bool d2_send_start_primary(slot_t *sl);
static void d2_try_launch(slot_t *sl, bool open_router_gate);
static bool d2_try_finish_gone(slot_t *sl);
static void d2_schedule_rollback(slot_t *sl);
static void d2_final_failure(slot_t *sl, const char *kind, const char *why);
static void d2_set_refusal_old(slot_t *sl, const char *prefix, const firc_admit_refusal_t *ref);
static void d2_set_why_from_refusal(char *dst, size_t cap, const char *prefix, const firc_admit_refusal_t *ref);
static void d2_forget_tunnel(slot_t *sl);
static void d2_trigger_relaunch(slot_t *sl);
static bool d2_cfg_candidate(const firc_tunnel_t *t, const firc_snapshot_t *snap);

static void ungate(slot_t *sl)
{
    sl->gate_gen = ++sl->s->gate_seq;
    sl->gated = false;
    sl->st.why[0] = 0;
}

static int64_t now_ms(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (int64_t)ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
}

static void free_src(firc_tun_src_t *v, size_t n)
{
    for (size_t i = 0; i < n; i++) {
        free(v[i].link);
        free(v[i].sub.url);
    }
    free(v);
}

static char *dup_or_null(const char *s, bool *ok)
{
    if (s == NULL) {
        return NULL;
    }
    char *d = strdup(s);
    if (d == NULL) {
        *ok = false;
    }
    return d;
}

static firc_err_t copy_cfg(firc_tunnel_t *dst, const firc_tunnel_t *src)
{
    firc_tun_src_t *v = NULL;
    if (src->n_src > 0) {
        v = calloc(src->n_src, sizeof *v);
        if (v == NULL) {
            return FIRC_ERR_NOMEM;
        }
        bool ok = true;
        for (size_t i = 0; i < src->n_src; i++) {
            v[i] = src->src[i];
            v[i].link = dup_or_null(src->src[i].link, &ok);
            v[i].sub.url = dup_or_null(src->src[i].sub.url, &ok);
        }
        if (!ok) {
            free_src(v, src->n_src);
            return FIRC_ERR_NOMEM;
        }
    }
    free_src(dst->src, dst->n_src);
    *dst = *src;
    dst->src = v;
    dst->filter = NULL;
    dst->filter_not = NULL;
    dst->order = NULL;
    dst->n_order = 0;
    dst->exclude = NULL;
    dst->n_exclude = 0;
    return FIRC_OK;
}

static void notify(slot_t *sl, const firc_tev_t *ev)
{
    if (!sl->gone && sl->s->on_event != NULL) {
        sl->s->on_event(&sl->st, ev, sl->s->ud);
    }
}

static void put_status(slot_t *sl, firc_tun_status_t status)
{
    if (sl->st.status != status) {
        sl->st.status = status;
        sl->st.since_ms = now_ms();
    }
    if (status == FIRC_TUN_ST_UP) { (void)firc_logrep_ok(&sl->exits, sl->cfg.device, "tunvless"); }
}

static void set_status(slot_t *sl, firc_tun_status_t status)
{
    put_status(sl, status);
    notify(sl, NULL);
}

static void drop_timer(firc_tunsup_t *s, int *id)
{
    if (*id != 0) {
        firc_loop_del_timer(s->loop, *id);
        *id = 0;
    }
}

static void drop_fd(firc_tunsup_t *s, int *fd)
{
    if (*fd >= 0) {
        firc_loop_del_fd(s->loop, *fd);
        close(*fd);
        *fd = -1;
    }
}

/* Auto tunnels use the policy-mode D2 launch path only with the non-production switch on. */
static bool policy_auto_cfg(const firc_tunnel_t *t)
{
    return t != NULL && t->desync && t->strategy_mode == FIRC_STRATEGY_AUTO && firc_tunnel_policy_enabled();
}

/* In the D2 launch path an empty strategy string selects policy-mode Auto
   (no --desync2-id); manual D2 always carries its d2:<hex> id. */
static bool policy_auto_strategy(const char *strategy)
{
    return strategy == NULL || strategy[0] == '\0';
}

/* Strategy ID passed to the D2 launch path: empty for policy-mode Auto, the configured d2 id for manual D2. */
static const char *d2_cfg_strategy(const firc_tunnel_t *t)
{
    if (t == NULL) {
        return "";
    }
    return t->strategy_mode == FIRC_STRATEGY_AUTO ? "" : t->strategy;
}

static void slot_policy_state_clear(slot_t *sl)
{
    sl->st.policy_state[0] = 0;
    sl->st.policy_error[0] = 0;
    sl->st.has_policy_durable_gen = false;
    sl->st.policy_durable_gen = 0;
}

static void policy_clear_cancel(slot_t *sl)
{
    drop_timer(sl->s, &sl->policy_clear_timer);
    sl->policy_clear_pending = false;
    sl->policy_clear_cb = NULL;
    sl->policy_clear_ud = NULL;
}

static void policy_state_reset(slot_t *sl)
{
    slot_policy_state_clear(sl);
    sl->run_policy_auto = false;
}

/* Finishes a pending policy clear once: clears pending, updates policy state
   (and rows on success), then invokes the caller's callback. */
static void policy_clear_finish(slot_t *sl, bool ok, bool durability_unknown, const char *error)
{
    if (!sl->policy_clear_pending) {
        return;
    }
    drop_timer(sl->s, &sl->policy_clear_timer);
    firc_tun_policy_clear_fn cb = sl->policy_clear_cb;
    void *ud = sl->policy_clear_ud;
    char id[sizeof sl->cfg.id];
    (void)snprintf(id, sizeof id, "%s", sl->cfg.id);
    sl->policy_clear_pending = false;
    sl->policy_clear_cb = NULL;
    sl->policy_clear_ud = NULL;
    firc_policy_op_result_t res;
    memset(&res, 0, sizeof res);
    res.ok = ok;
    res.durability_unknown = durability_unknown;
    if (ok) {
        /* Rows are only dropped on confirmed durable success; the child also emits dsy reset. */
        sl->n_dsy = 0;
        sl->n_keys = 0;
        (void)snprintf(sl->st.policy_state, sizeof sl->st.policy_state, "%s", "active");
        sl->st.policy_error[0] = 0;
    } else {
        if (error == NULL || error[0] == 0) {
            error = durability_unknown ? "POLICY_IO_DURABILITY_UNKNOWN: policy clear failed"
                                       : "POLICY_IO_FAILED: policy clear failed";
        }
        (void)snprintf(res.error, sizeof res.error, "%s", error);
        (void)snprintf(sl->st.policy_state, sizeof sl->st.policy_state, "%s", "error");
        (void)snprintf(sl->st.policy_error, sizeof sl->st.policy_error, "%s", error);
    }
    if (cb != NULL) {
        cb(id, &res, ud);
    }
}

/* Once a clear was queued the child may have renamed before dying or timing
   out, so the conservative outcome is durabilityUnknown=true (never 204). */
static void policy_clear_fail_durability(slot_t *sl, const char *error)
{
    if (!sl->policy_clear_pending) {
        return;
    }
    policy_clear_finish(sl, false, true, error);
}

static void policy_clear_timer_cb(firc_loop_t *loop, void *ud)
{
    (void)loop;
    slot_t *sl = ud;
    sl->policy_clear_timer = 0;
    policy_clear_fail_durability(sl,
                                 "POLICY_IO_DURABILITY_UNKNOWN: timed out waiting for the tunnel to confirm the clear");
}

static void close_in(slot_t *sl)
{
    drop_fd(sl->s, &sl->in_fd);
    free(sl->in_buf);
    sl->in_buf = NULL;
    sl->in_len = 0;
    sl->in_off = 0;
}

static void pend_drop(slot_t *sl)
{
    for (size_t i = 0; i < sl->n_pend; i++) {
        free(sl->pend[i].h);
    }
    free(sl->pend);
    sl->pend = NULL;
    sl->n_pend = 0;
    free(sl->refs);
    sl->refs = NULL;
    sl->n_refs = 0;
    free(sl->refused_h);
    sl->refused_h = NULL;
    sl->n_refused_h = 0;
}

static void release_io(slot_t *sl)
{
    policy_clear_cancel(sl);
    close_in(sl);
    drop_fd(sl->s, &sl->out_fd);
    drop_fd(sl->s, &sl->err_fd);
    drop_timer(sl->s, &sl->reap_timer);
    drop_timer(sl->s, &sl->kill_timer);
    drop_timer(sl->s, &sl->ack_timer);
    drop_timer(sl->s, &sl->d2_launch_timer);
    sl->acks = 0;
    pend_drop(sl);
    sl->n_map_want = 0;
    sl->ready = false;
    sl->n_dsy = 0;
    sl->n_keys = 0;
    memset(&sl->out_lines, 0, sizeof sl->out_lines);
    memset(&sl->err_lines, 0, sizeof sl->err_lines);
}

static void svc_clear(slot_t *sl)
{
    for (size_t i = 0; i < sl->n_svc; i++) {
        free(sl->svc[i]);
    }
    free(sl->svc);
    sl->svc = NULL;
    sl->n_svc = 0;
}

static void slot_free(slot_t *sl)
{
    svc_clear(sl);
    release_io(sl);
    drop_timer(sl->s, &sl->restart_timer);
    drop_timer(sl->s, &sl->d2tx.timer);
    d2new_clear(&sl->d2new);
    free_src(sl->cfg.src, sl->cfg.n_src);
    free(sl->ix);
    free(sl->map_want);
    free(sl);
}

static void slot_remove(firc_tunsup_t *s, slot_t *sl)
{
    for (size_t i = 0; i < s->n; i++) {
        if (s->v[i] == sl) {
            memmove(&s->v[i], &s->v[i + 1], (s->n - i - 1) * sizeof *s->v);
            s->n--;
            break;
        }
    }
    slot_free(sl);
}

static int exit_code(int status)
{
    if (WIFEXITED(status)) {
        return WEXITSTATUS(status);
    }
    if (WIFSIGNALED(status)) {
        return 128 + WTERMSIG(status);
    }
    return -1;
}

static void restart_cb(firc_loop_t *loop, void *ud)
{
    (void)loop;
    slot_t *sl = ud;
    sl->restart_timer = 0;
    spawn(sl);
}

static void schedule_backoff(slot_t *sl)
{
    firc_tunsup_t *s = sl->s;
    if (sl->started_ms != 0 && now_ms() - sl->started_ms >= (int64_t)STABLE_S * s->second_ms) {
        sl->next_backoff_s = BACKOFF_BASE_S;
    }
    sl->st.backoff_s = sl->next_backoff_s;
    sl->next_backoff_s = sl->next_backoff_s * 2 > BACKOFF_CAP_S ? BACKOFF_CAP_S : sl->next_backoff_s * 2;
    drop_timer(s, &sl->restart_timer);
    if (firc_loop_add_timer(s->loop, (uint64_t)sl->st.backoff_s * (uint64_t)s->second_ms, 0, restart_cb, sl,
                            &sl->restart_timer) != FIRC_OK) {
        sl->restart_timer = 0;
        firc_log_from(FIRC_LOG_WARN, sl->cfg.device, "cannot schedule a restart");
    }
    firc_logrep_fail(&sl->exits, FIRC_LOG_WARN, sl->cfg.device, "exited (%d), restart in %d s", sl->st.last_exit,
                     sl->st.backoff_s);
    set_status(sl, FIRC_TUN_ST_BACKOFF);
}

static void reaped(slot_t *sl, const char *dev, pid_t pid)
{
    if (sl->s->on_reap != NULL) {
        sl->s->on_reap(sl->cfg.id, dev, pid, sl->s->reap_ud);
    }
}

static void let_go(slot_t *sl)
{
    if (sl->held_ms != 0 && now_ms() - sl->held_ms >= (int64_t)NUDGE_FLOOR_S * sl->s->second_ms) {
        sl->nudge_s = 0;
    }
    sl->held_ms = 0;
}

static void exit_one(slot_t *sl, int code)
{
    firc_tunsup_t *s = sl->s;
    pid_t pid = sl->pid;
    char dev[sizeof sl->run_dev];
    memcpy(dev, sl->run_dev, sizeof dev);
    bool was_d2 = sl->run_d2 || sl->d2_uid != 0;
    bool was_ready = sl->ready;
    bool was_terminating = sl->terminating;
    uint64_t old_uid = sl->d2_uid;
    uint64_t old_gen = sl->d2_gen;
    pid_t old_d2_pid = sl->d2_pid;
    let_go(sl);
    sl->owed = false;
    policy_clear_fail_durability(sl,
                                 "POLICY_IO_DURABILITY_UNKNOWN: the tunnel exited before confirming the clear");
    policy_state_reset(sl);
    release_io(sl);
    sl->pid = 0;
    sl->run_dev[0] = 0;
    sl->st.last_exit = code;
    sl->st.n_active = 0;
    /* waitpid confirmed this reap: release the primary D2 launch reservation/handle now. */
    if (old_uid != 0) {
        firc_admit_result_t ar;
        if (old_d2_pid > 0 && old_d2_pid != pid) {
            firc_log_from(FIRC_LOG_WARN, sl->cfg.device,
                          "stale reap pid %lld for Desync2 launch uid %llu ignored", (long long)pid,
                          (unsigned long long)old_uid);
        } else {
            (void)firc_admit_launch_reaping(s->admit, old_uid, old_gen, pid, &ar);
            if (firc_admit_launch_confirm_reap(s->admit, old_uid, old_gen, pid, &ar) != FIRC_OK) {
                firc_log_from(FIRC_LOG_WARN, sl->cfg.device, "Desync2 launch reap release refused: %s",
                              ar.refusal.why[0] != 0 ? ar.refusal.why : "invalid release");
            }
        }
        sl->d2_uid = 0;
        sl->d2_gen = 0;
        sl->d2_pid = 0;
        sl->d2_handle_gen = 0;
    }
    sl->d2_prepared = false;
    sl->d2_start_sent = false;
    sl->d2_rollback_launch = false;
    sl->run_d2 = false;
    reaped(sl, dev, pid);
    if (was_d2 || sl->d2tx.phase != D2_TX_NONE) {
        d2_primary_reaped(sl, code, was_ready, was_terminating, was_d2, old_uid, old_gen, pid);
        return;
    }
    if (sl->gone) {
        slot_remove(s, sl);
        return;
    }
    if (sl->terminating) {
        sl->terminating = false;
        if (sl->cfg.enable) {
            spawn(sl);
        } else {
            set_status(sl, FIRC_TUN_ST_OFF);
        }
        return;
    }
    if (code == 2) {
        firc_log_from(FIRC_LOG_ERROR, sl->cfg.device, "configuration refused, not restarted");
        set_status(sl, FIRC_TUN_ST_BAD_CONFIG);
        return;
    }
    schedule_backoff(sl);
}

static void handle_exit(slot_t *sl, int code)
{
    firc_tunsup_t *s = sl->s;
    exit_one(sl, code);
    for (size_t i = 0; i < s->n; i++) {
        slot_t *o = s->v[i];
        if (o->deferred && o->pid <= 0 && !o->gone && o->cfg.enable && !device_busy(o)) {
            spawn(o);
        }
    }
}

static void check_reap(slot_t *sl);

static void reap_cb(firc_loop_t *loop, void *ud)
{
    (void)loop;
    slot_t *sl = ud;
    sl->reap_timer = 0;
    check_reap(sl);
}

static void check_reap(slot_t *sl)
{
    if (sl->out_fd >= 0 || sl->err_fd >= 0 || sl->pid <= 0 || sl->reap_timer != 0) {
        return;
    }
    int status = 0;
    pid_t r;
    do {
        r = waitpid(sl->pid, &status, WNOHANG);
    } while (r < 0 && errno == EINTR);
    if (r == sl->pid) {
        handle_exit(sl, exit_code(status));
    } else if (r < 0) {
        handle_exit(sl, -1);
    } else if (firc_loop_add_timer(sl->s->loop, REAP_RETRY_MS, 0, reap_cb, sl, &sl->reap_timer) != FIRC_OK) {
        sl->reap_timer = 0;
    }
}

static void warn_bad_once(slot_t *sl)
{
    if (!sl->warned_bad) {
        sl->warned_bad = true;
        firc_log_from(FIRC_LOG_WARN, sl->cfg.device, "unreadable event from tunvless ignored");
    }
}

static uint64_t link_hash_n(const char *link, size_t n)
{
    uint64_t h = 1469598103934665603ULL;
    for (size_t i = 0; i < n; i++) {
        h ^= (unsigned char)link[i];
        h *= 1099511628211ULL;
    }
    return h;
}

static uint64_t link_hash(const char *link)
{
    return link_hash_n(link, strlen(link));
}

static bool has_hash(const uint64_t *v, size_t n, uint64_t h)
{
    for (size_t k = 0; k < n; k++) {
        if (v[k] == h) {
            return true;
        }
    }
    return false;
}

static bool ix_has(const slot_t *sl, uint64_t h)
{
    return has_hash(sl->ix, sl->n_ix, h);
}

static size_t distinct_links(const slot_t *sl)
{
    size_t n = 0;
    for (size_t i = 0; i < sl->cfg.n_src; i++) {
        if (sl->cfg.src[i].kind != FIRC_TUN_SRC_LINK) {
            continue;
        }
        bool seen = false;
        for (size_t k = 0; k < i && !seen; k++) {
            seen = sl->cfg.src[k].kind == FIRC_TUN_SRC_LINK && strcmp(sl->cfg.src[k].link, sl->cfg.src[i].link) == 0;
        }
        n += seen ? 0 : 1;
    }
    return n;
}

static size_t would_hold(const slot_t *sl)
{
    size_t cap = 0;
    for (size_t i = 0; i < sl->n_pend; i++) {
        cap += sl->pend[i].inb ? 0 : sl->pend[i].n;
    }
    for (size_t i = 0; i < sl->cfg.n_src; i++) {
        cap += sl->cfg.src[i].kind == FIRC_TUN_SRC_LINK ? 1 : 0;
    }
    uint64_t *v = malloc((cap > 0 ? cap : 1) * sizeof *v);
    size_t n = 0;
    for (size_t i = 0; i <= sl->n_pend; i++) {
        bool cfg = i == sl->n_pend;
        size_t m = cfg ? sl->cfg.n_src : sl->pend[i].n;
        if (!cfg && sl->pend[i].inb) {
            continue;
        }
        for (size_t k = 0; k < m; k++) {
            if (cfg && sl->cfg.src[k].kind != FIRC_TUN_SRC_LINK) {
                continue;
            }
            uint64_t h = cfg ? link_hash(sl->cfg.src[k].link) : sl->pend[i].h[k];
            if (h == 0 || ix_has(sl, h) || (v != NULL && has_hash(v, n, h))) {
                continue;
            }
            if (v != NULL) {
                v[n] = h;
            }
            n++;
        }
    }
    free(v);
    return sl->n_ix + n;
}

static size_t removed_after(const slot_t *sl)
{
    size_t total = would_hold(sl), live = distinct_links(sl);
    return total > live ? total - live : 0;
}

static uint64_t *node_hashes(const firc_tunnel_t *t, size_t *n)
{
    uint64_t *h = malloc((t->n_src > 0 ? t->n_src : 1) * sizeof *h);
    *n = 0;
    if (h == NULL) {
        return NULL;
    }
    for (size_t i = 0; i < t->n_src; i++) {
        if (t->src[i].kind == FIRC_TUN_SRC_LINK) {
            h[(*n)++] = link_hash(t->src[i].link);
        }
    }
    return h;
}

static uint64_t *inbound_hashes(const char *text, size_t len, size_t *n)
{
    size_t cap = 1;
    for (size_t i = 0; i < len; i++) {
        cap += text[i] == '\n' ? 1 : 0;
    }
    uint64_t *v = malloc(cap * sizeof *v);
    *n = 0;
    if (v == NULL) {
        return NULL;
    }
    for (size_t at = 0; at < len;) {
        const char *end = memchr(text + at, '\n', len - at);
        size_t stop = end != NULL ? (size_t)(end - text) : len;
        size_t from = at;
        int spaces = 0;
        for (; spaces < 3 && from < stop; spaces++) {
            const char *sp = memchr(text + from, ' ', stop - from);
            if (sp == NULL) {
                break;
            }
            from = (size_t)(sp - text) + 1;
        }
        bool none = spaces < 3 || from >= stop || (stop - from == 1 && (text[from] == '-' || text[from] == '*'));
        v[(*n)++] = none ? 0 : link_hash_n(text + from, stop - from);
        at = stop + 1;
    }
    return v;
}

static bool pend_room(slot_t *sl)
{
    pend_t *grown = realloc(sl->pend, (sl->n_pend + 1) * sizeof *grown);
    if (grown == NULL) {
        return false;
    }
    sl->pend = grown;
    return true;
}

static void pend_push(slot_t *sl, bool inb, uint64_t *h, size_t n)
{
    sl->pend[sl->n_pend++] = (pend_t){.inb = inb, .n = n, .h = h};
}

static void drifted(slot_t *sl, int next)
{
    if (!sl->drift) {
        firc_log_from(FIRC_LOG_WARN, sl->cfg.device,
                      "tunvless numbered %d nodes, fircd counted %zu, node states go by name until it restarts", next,
                      sl->n_ix);
    }
    sl->drift = true;
}

static void index_oom(slot_t *sl)
{
    if (!sl->drift) {
        firc_log_from(FIRC_LOG_WARN, sl->cfg.device,
                      "out of memory for the node index, node states go by name until it restarts");
    }
    sl->drift = true;
}

static void keep_ref(slot_t *sl, const firc_tev_t *ev)
{
    if (sl->n_pend == 0) {
        return;
    }
    size_t cap = sl->pend[0].n;
    if (ev->line < 1 || (size_t)ev->line > cap || sl->n_refs >= cap) {
        return;
    }
    ref_t *grown = realloc(sl->refs, (sl->n_refs + 1) * sizeof *grown);
    if (grown == NULL) {
        return;
    }
    sl->refs = grown;
    ref_t *r = &sl->refs[sl->n_refs++];
    r->line = (size_t)ev->line;
    snprintf(r->code, sizeof r->code, "%s", ev->code);
    snprintf(r->why, sizeof r->why, "%.95s", ev->why);
}

static bool refused_line(const slot_t *sl, size_t line)
{
    for (size_t k = 0; k < sl->n_refs; k++) {
        if (sl->refs[k].line == line) {
            return true;
        }
    }
    return false;
}

static bool name_of(const slot_t *sl, uint64_t h, char *name, size_t cap)
{
    for (size_t i = 0; i < sl->cfg.n_src; i++) {
        const char *link = sl->cfg.src[i].link;
        if (sl->cfg.src[i].kind != FIRC_TUN_SRC_LINK || link_hash(link) != h) {
            continue;
        }
        const char *frag = strchr(link, '#');
        if (frag == NULL || frag[1] == 0) {
            return false;
        }
        vless_fragment_name(name, cap, frag + 1);
        return name[0] != 0;
    }
    return false;
}

static void tell_refused(const slot_t *sl, const pend_t *head)
{
    for (size_t k = 0; k < sl->n_refs; k++) {
        const ref_t *r = &sl->refs[k];
        char name[101];
        if (head->inb) {
            firc_log_from(FIRC_LOG_WARN, sl->cfg.device, "tunvless refused inbound line %zu: %s: %s", r->line, r->code,
                          r->why);
        } else if (has_hash(sl->refused_h, sl->n_refused_h, head->h[r->line - 1])) {
            continue;
        } else if (name_of(sl, head->h[r->line - 1], name, sizeof name)) {
            firc_log_from(FIRC_LOG_WARN, sl->cfg.device, "tunvless refused node %s: %s: %s", name, r->code, r->why);
        } else {
            firc_log_from(FIRC_LOG_WARN, sl->cfg.device, "tunvless refused line %zu: %s: %s", r->line, r->code, r->why);
        }
    }
}

static void keep_refused(slot_t *sl, const pend_t *head)
{
    free(sl->refused_h);
    sl->refused_h = NULL;
    sl->n_refused_h = 0;
    if (sl->n_refs == 0 || (sl->refused_h = malloc(sl->n_refs * sizeof *sl->refused_h)) == NULL) {
        return;
    }
    for (size_t k = 0; k < sl->n_refs; k++) {
        sl->refused_h[sl->n_refused_h++] = head->h[sl->refs[k].line - 1];
    }
}

static void replay(slot_t *sl, const pend_t *head)
{
    for (size_t i = 0; i < head->n && !sl->drift; i++) {
        uint64_t h = head->h[i];
        if (h == 0 || refused_line(sl, i + 1) || ix_has(sl, h)) {
            continue;
        }
        uint64_t *grown = realloc(sl->ix, (sl->n_ix + 1) * sizeof *grown);
        if (grown == NULL) {
            index_oom(sl);
            return;
        }
        sl->ix = grown;
        sl->ix[sl->n_ix++] = h;
    }
}

static void took(slot_t *sl, const firc_tev_t *ev)
{
    if (sl->n_pend == 0) {
        free(sl->refs);
        sl->refs = NULL;
        sl->n_refs = 0;
            return;
    }
    pend_t head = sl->pend[0];
    memmove(&sl->pend[0], &sl->pend[1], (sl->n_pend - 1) * sizeof *sl->pend);
    sl->n_pend--;
    bool inb = ev->kind == FIRC_TEV_INBOUNDS;
    replay(sl, &head);
    if (head.inb != inb || (size_t)ev->lines != head.n || sl->n_refs != (size_t)ev->refused ||
        (size_t)ev->next != sl->n_ix) {
        drifted(sl, ev->next);
    }
    tell_refused(sl, &head);
    if (!inb && !head.inb) {
        keep_refused(sl, &head);
    }
    free(head.h);
    free(sl->refs);
    sl->refs = NULL;
    sl->n_refs = 0;
}

static void took_map(slot_t *sl, firc_tev_t *ev)
{
    if (sl->n_map_want == 0) {
        return;
    }
    size_t want = sl->map_want[0];
    memmove(&sl->map_want[0], &sl->map_want[1], (sl->n_map_want - 1) * sizeof *sl->map_want);
    sl->n_map_want--;
    ev->expect = (int)want;
    ev->drift = ev->count < 0 || (size_t)ev->count != want;
}

static bool known_index(const slot_t *sl, int index)
{
    return !sl->drift && index >= 0 && (size_t)index < sl->n_ix;
}

static int pos_of(const slot_t *sl, int index)
{
    if (!known_index(sl, index)) {
        return -1;
    }
    for (size_t i = 0; i < sl->cfg.n_src; i++) {
        if (sl->cfg.src[i].kind == FIRC_TUN_SRC_LINK && link_hash(sl->cfg.src[i].link) == sl->ix[index]) {
            return (int)i;
        }
    }
    return -1;
}

static void restart_child(slot_t *sl);

static void active_positions(const slot_t *sl, firc_tev_t *ev)
{
    size_t n = ev->n_active < 8 ? ev->n_active : 8;
    size_t left = 0;
    for (size_t j = 0; j < n; j++) {
        ev->active_pos[j] = -1;
        left += known_index(sl, ev->active_index[j]) ? 1 : 0;
    }
    for (size_t i = 0; i < sl->cfg.n_src && left > 0; i++) {
        if (sl->cfg.src[i].kind != FIRC_TUN_SRC_LINK) {
            continue;
        }
        uint64_t h = link_hash(sl->cfg.src[i].link);
        for (size_t j = 0; j < n; j++) {
            if (ev->active_pos[j] < 0 && known_index(sl, ev->active_index[j]) && sl->ix[ev->active_index[j]] == h) {
                ev->active_pos[j] = (int)i;
                left--;
            }
        }
    }
}

static bool complete_head(const slot_t *sl, const firc_tev_t *ev, bool part)
{
    size_t want = (size_t)sl->cfg.active < 8 ? (size_t)sl->cfg.active : 8;
    size_t head[8];
    uint64_t hash[8];
    size_t n = 0;
    for (size_t i = 0; i < sl->cfg.n_src && n < want; i++) {
        if (sl->cfg.src[i].kind != FIRC_TUN_SRC_LINK) {
            continue;
        }
        const char *link = sl->cfg.src[i].link;
        uint64_t h = link_hash(link);
        if (has_hash(sl->refused_h, sl->n_refused_h, h)) {
            continue;
        }
        bool seen = false;
        for (size_t k = 0; k < n && !seen; k++) {
            seen = hash[k] == h && strcmp(sl->cfg.src[head[k]].link, link) == 0;
        }
        if (!seen) {
            head[n] = i;
            hash[n++] = h;
        }
    }
    if (ev->n_active > n || (!part && ev->n_active < n)) {
        return false;
    }
    for (size_t j = 0; j < ev->n_active && j < 8; j++) {
        bool in = false;
        for (size_t k = 0; k < n && !in; k++) {
            in = ev->active_pos[j] == (int)head[k];
        }
        if (!in) {
            return false;
        }
    }
    return true;
}

static void ack_cb(firc_loop_t *loop, void *ud)
{
    (void)loop;
    slot_t *sl = ud;
    sl->ack_timer = 0;
    firc_log_from(FIRC_LOG_WARN, sl->cfg.device, "tunvless did not take the %s in %d s, restarting",
                  sl->acks > 0 ? "node list" : "address map", ACK_S);
    restart_child(sl);
}

static void arm_ack(slot_t *sl)
{
    if (sl->ack_timer != 0 || (sl->acks == 0 && sl->n_map_want == 0) || !sl->ready || sl->terminating) {
        return;
    }
    if (firc_loop_add_timer(sl->s->loop, (uint64_t)ACK_S * (uint64_t)sl->s->second_ms, 0, ack_cb, sl,
                            &sl->ack_timer) != FIRC_OK) {
        sl->ack_timer = 0;
    }
}

/* X-04 identity is (key, proto, engine, strategyId).  D1 rows without
   engine/strategyId are the legacy wire form and keep their old replace-by-
   key+proto behaviour; D2 rows never match D1 and never match a different ID. */
static bool dsy_same(const firc_dsy_entry_t *e, const firc_tev_t *ev)
{
    if (e->quic != ev->dsy_quic || strcmp(e->key, ev->key) != 0) {
        return false;
    }
    if (e->engine != ev->dsy_engine) {
        return false;
    }
    if (ev->dsy_engine == FIRC_DSY_ENGINE_D1) {
        if (ev->dsy_strategy_id[0] == 0) {
            return true;
        }
        if (e->strategy_id[0] == 0) {
            return false;
        }
        return strcmp(e->strategy_id, ev->dsy_strategy_id) == 0;
    }
    return strcmp(e->strategy_id, ev->dsy_strategy_id) == 0;
}

static size_t dsy_find(const slot_t *sl, const firc_tev_t *ev)
{
    for (size_t i = 0; i < sl->n_dsy; i++) {
        if (dsy_same(&sl->dsy[i], ev)) {
            return i;
        }
    }
    return sl->n_dsy;
}

/* Only a D1 slot-0 row with a win and no fallback is a "none" row; a D2 row
   has no legacy slot and must never be mistaken for id 0. */
static bool dsy_entry_none(const firc_dsy_entry_t *e)
{
    return e->engine == FIRC_DSY_ENGINE_D1 && e->via != FIRC_DSY_VIA_FALLBACK && e->has_legacy_slot &&
           e->legacy_slot == 0 && e->wins > 0;
}

static bool dsy_event_none(const firc_tev_t *ev)
{
    return ev->dsy_engine == FIRC_DSY_ENGINE_D1 && ev->dsy_via != FIRC_DSY_VIA_FALLBACK && ev->dsy_has_legacy_slot &&
           ev->dsy_id == 0 && ev->wins > 0;
}

static size_t dsy_oldest_none(const slot_t *sl)
{
    for (size_t i = 0; i < sl->n_dsy; i++) {
        if (dsy_entry_none(&sl->dsy[i])) {
            return i;
        }
    }
    return sl->n_dsy;
}

static void keep_dsy(slot_t *sl, const firc_tev_t *ev)
{
    if (ev->dsy_has_keys) {
        sl->n_keys = ev->dsy_keys;
    }
    if (ev->dsy_reset) {
        sl->n_dsy = 0;
        return;
    }
    size_t at = dsy_find(sl, ev);
    if (at == sl->n_dsy && sl->n_dsy == FIRC_TUN_DSY_KEEP) {
        at = dsy_oldest_none(sl);
        if (at == sl->n_dsy) {
            if (dsy_event_none(ev)) {
                return;
            }
            at = 0;
        }
    }
    if (at < sl->n_dsy) {
        memmove(&sl->dsy[at], &sl->dsy[at + 1], (sl->n_dsy - at - 1) * sizeof sl->dsy[0]);
        sl->n_dsy--;
    }
    firc_dsy_entry_t *e = &sl->dsy[sl->n_dsy++];
    memset(e, 0, sizeof *e);
    memcpy(e->key, ev->key, sizeof e->key);
    e->id = ev->dsy_id;
    e->wins = ev->wins;
    e->losses = ev->losses;
    e->at = ev->at;
    e->quic = ev->dsy_quic;
    e->closed = ev->dsy_closed;
    e->via = ev->dsy_via;
    e->learning = ev->dsy_learning;
    e->retry_at = ev->retry_at;
    e->engine = ev->dsy_engine;
    e->has_legacy_slot = ev->dsy_has_legacy_slot;
    e->legacy_slot = ev->dsy_legacy_slot;
    memcpy(e->strategy_id, ev->dsy_strategy_id, sizeof e->strategy_id);
    memcpy(e->strategy_name, ev->dsy_strategy_name, sizeof e->strategy_name);
}

static void policy_apply_event(slot_t *sl, const firc_tev_t *ev)
{
    (void)snprintf(sl->st.policy_state, sizeof sl->st.policy_state, "%s", ev->policy_state);
    if (ev->policy_has_error || strcmp(ev->policy_state, "error") != 0) {
        (void)snprintf(sl->st.policy_error, sizeof sl->st.policy_error, "%s", ev->policy_has_error ? ev->policy_error : "");
    }
    if (ev->policy_has_durable_gen) {
        sl->st.has_policy_durable_gen = true;
        sl->st.policy_durable_gen = ev->policy_durable_gen;
    }
    if (strcmp(ev->policy_state, "error") == 0 && sl->st.policy_error[0] != 0) {
        firc_log_from(FIRC_LOG_WARN, sl->cfg.device, "policy: %s", sl->st.policy_error);
    }
}

static void policy_handle_op(slot_t *sl, const firc_tev_t *ev)
{
    if (!sl->policy_clear_pending || strcmp(ev->policy_op, "clear") != 0 ||
        ev->policy_op_seq != (uint64_t)sl->policy_clear_pending_seq) {
        /* Stale/foreign sequence or op: never touches the current pending clear. */
        return;
    }
    if (ev->policy_op_ok) {
        policy_clear_finish(sl, true, false, NULL);
        return;
    }
    bool durability_unknown = strcmp(ev->policy_op_error_kind, "durability_unknown") == 0;
    if (ev->policy_op_error_kind[0] == '\0' &&
        strncmp(ev->policy_op_error, "POLICY_IO_DURABILITY_UNKNOWN", 28) == 0 &&
        (ev->policy_op_error[28] == '\0' || ev->policy_op_error[28] == ':' || ev->policy_op_error[28] == ' ')) {
        /* Documented fallback for an older child that omits errorKind: only the exact stable prefix counts. */
        durability_unknown = true;
    }
    char msg[FIRC_POLICY_TEXT_MAX + 1];
    if (ev->policy_op_error[0] != 0) {
        (void)snprintf(msg, sizeof msg, "%s", ev->policy_op_error);
    } else if (durability_unknown) {
        (void)snprintf(msg, sizeof msg, "%s", "POLICY_IO_DURABILITY_UNKNOWN: policy clear failed");
    } else {
        (void)snprintf(msg, sizeof msg, "%s", "POLICY_IO_FAILED: policy clear failed");
    }
    policy_clear_finish(sl, false, durability_unknown, msg);
}

static void on_out_line(const char *line, size_t len, void *ud)
{
    slot_t *sl = ud;
    firc_tev_t ev;
    firc_tun_event_parse(line, len, &ev);
    if (sl->terminating && (ev.kind == FIRC_TEV_READY || ev.kind == FIRC_TEV_ACTIVE || ev.kind == FIRC_TEV_NO_NODE ||
                            ev.kind == FIRC_TEV_NODE_UP || ev.kind == FIRC_TEV_NODE_DOWN || ev.kind == FIRC_TEV_CHECK ||
                            ev.kind == FIRC_TEV_SVC || ev.kind == FIRC_TEV_D2_PREPARED ||
                            ev.kind == FIRC_TEV_BAD_CONFIG || ev.kind == FIRC_TEV_POLICY ||
                            ev.kind == FIRC_TEV_POLICY_OP)) {
        return;
    }
    if (ev.kind == FIRC_TEV_D2_PREPARED || ev.kind == FIRC_TEV_BAD_CONFIG) {
        if (!sl->run_d2 && sl->d2_uid == 0 && sl->d2tx.phase == D2_TX_NONE) {
            warn_bad_once(sl);
            return;
        }
        d2_handle_event(sl, &ev);
        return;
    }
    if (ev.kind == FIRC_TEV_POLICY || ev.kind == FIRC_TEV_POLICY_OP) {
        /* Desync primary children own these events (policy-mode Auto, or manual state:"manual");
           stale/terminating events and non-desync children are ignored. */
        if (sl->cfg.desync) {
            if (ev.kind == FIRC_TEV_POLICY) {
                policy_apply_event(sl, &ev);
            } else {
                policy_handle_op(sl, &ev);
            }
        }
        return;
    }
    switch (ev.kind) {
    case FIRC_TEV_READY:
        if (ev.dev[0] == 0) {
            warn_bad_once(sl);
            return;
        }
        if (sl->run_d2 || sl->d2_uid != 0) {
            if (!d2_confirm_ready(sl)) {
                return;
            }
        }
        sl->ready = true;
        if (sl->cfg.desync) {
            put_status(sl, FIRC_TUN_ST_UP);
        }
        arm_ack(sl);
        break;
    case FIRC_TEV_NODES:
        if (sl->acks > 0) {
            sl->acks--;
        }
        took(sl, &ev);
        drop_timer(sl->s, &sl->ack_timer);
        arm_ack(sl);
        break;
    case FIRC_TEV_REFUSED:
        keep_ref(sl, &ev);
        return;
    case FIRC_TEV_MAP:
        took_map(sl, &ev);
        drop_timer(sl->s, &sl->ack_timer);
        arm_ack(sl);
        break;
    case FIRC_TEV_SVC:
        if (sl->cfg.desync) {
            return;
        }
        break;
    case FIRC_TEV_CLOSE:
    case FIRC_TEV_MISS:
    case FIRC_TEV_BYTES:
    case FIRC_TEV_INBOUND:
    case FIRC_TEV_IBYTES:
        break;
    case FIRC_TEV_INBOUNDS:
        took(sl, &ev);
        break;
    case FIRC_TEV_DSY:
        if (sl->cfg.desync) {
            keep_dsy(sl, &ev);
        }
        return;
    case FIRC_TEV_PINS_FULL:
        if (!sl->terminating) {
            firc_log_from(FIRC_LOG_WARN, sl->cfg.device, "pin table full, restarting");
            restart_child(sl);
        }
        return;
    case FIRC_TEV_ACTIVE:
        active_positions(sl, &ev);
        if (ev.n_active > 0 && sl->starved) {
            int64_t now = now_ms();
            if (!complete_head(sl, &ev, sl->demand) &&
                (sl->recovered_ms == 0 || now - sl->recovered_ms >= (int64_t)RECOVERY_FLOOR_S * sl->s->second_ms)) {
                firc_log_from(FIRC_LOG_INFO, sl->cfg.device, "nodes answer again, starting over from the first");
                sl->recovered_ms = now;
                restart_child(sl);
                return;
            }
            sl->starved = false;
        }
        if (ev.n_active > 0) {
            sl->owed = false;
        }
        if (ev.n_active == 0) {
            let_go(sl);
        } else if (sl->held_ms == 0) {
            sl->held_ms = now_ms();
        }
        memcpy(sl->st.active, ev.active, sizeof sl->st.active);
        sl->st.n_active = ev.n_active;
        put_status(sl, ev.n_active > 0 ? FIRC_TUN_ST_UP : FIRC_TUN_ST_NO_NODE);
        break;
    case FIRC_TEV_NO_NODE:
        let_go(sl);
        sl->starved = true;
        sl->demand = false;
        sl->pause_end_ms = now_ms() + (int64_t)ev.retry_s * sl->s->second_ms;
        sl->st.n_active = 0;
        put_status(sl, FIRC_TUN_ST_NO_NODE);
        break;
    case FIRC_TEV_NODE_DOWN:
    case FIRC_TEV_NODE_UP:
    case FIRC_TEV_CHECK:
        if (ev.node[0] == 0) {
            warn_bad_once(sl);
            return;
        }
        ev.pos = pos_of(sl, ev.index);
        break;
    case FIRC_TEV_BAD:
    default:
        warn_bad_once(sl);
        return;
    }
    notify(sl, &ev);
    if (sl->d2_relaunch_pending) {
        d2_trigger_relaunch(sl);
    }
}

static void on_err_line(const char *line, size_t len, void *ud)
{
    slot_t *sl = ud;
    size_t skip;
    firc_log_level_t level = firc_tun_err_level(line, len, &skip);
    firc_log_from(level, sl->cfg.device, "%.*s", (int)(len - skip), line + skip);
}

static void drain(slot_t *sl, int *fd, firc_tun_lines_t *lines, firc_tun_line_fn fn, bool *warned,
                  const char *what)
{
    char buf[4096];
    for (;;) {
        ssize_t n = read(*fd, buf, sizeof buf);
        if (n > 0) {
            if (firc_tun_lines_feed(lines, buf, (size_t)n, fn, sl) > 0 && !*warned) {
                *warned = true;
                firc_log_from(FIRC_LOG_WARN, sl->cfg.device, "oversize %s line from tunvless dropped", what);
            }
            if (*fd < 0) {
                return;
            }
            continue;
        }
        if (n < 0 && errno == EINTR) {
            continue;
        }
        if (n < 0 && errno == EAGAIN) {
            return;
        }
        drop_fd(sl->s, fd);
        check_reap(sl);
        return;
    }
}

static void out_cb(firc_loop_t *loop, int fd, uint32_t events, void *ud)
{
    (void)loop;
    (void)fd;
    (void)events;
    slot_t *sl = ud;
    drain(sl, &sl->out_fd, &sl->out_lines, on_out_line, &sl->warned_drop_out, "stdout");
}

static void err_cb(firc_loop_t *loop, int fd, uint32_t events, void *ud)
{
    (void)loop;
    (void)fd;
    (void)events;
    slot_t *sl = ud;
    drain(sl, &sl->err_fd, &sl->err_lines, on_err_line, &sl->warned_drop_err, "stderr");
}

static void in_cb(firc_loop_t *loop, int fd, uint32_t events, void *ud)
{
    slot_t *sl = ud;
    if (sl->in_off >= sl->in_len && (events & (EPOLLERR | EPOLLHUP)) != 0) {
        close_in(sl);
        return;
    }
    while (sl->in_off < sl->in_len) {
        ssize_t n = write(fd, sl->in_buf + sl->in_off, sl->in_len - sl->in_off);
        if (n > 0) {
            sl->in_off += (size_t)n;
            continue;
        }
        if (n < 0 && errno == EINTR) {
            continue;
        }
        if (n < 0 && errno == EAGAIN) {
            return;
        }
        firc_log_from(FIRC_LOG_WARN, sl->cfg.device, "node list not delivered: %s", strerror(errno));
        close_in(sl);
        if (sl->pid > 0) {
            kill(sl->pid, SIGTERM);
        }
        return;
    }
    free(sl->in_buf);
    sl->in_buf = NULL;
    sl->in_len = 0;
    sl->in_off = 0;
    if (firc_loop_mod_fd(loop, fd, 0) != FIRC_OK) {
        close_in(sl);
    }
}

static char *node_list(const firc_tunnel_t *t, size_t *len);

static char *svc_block(const slot_t *sl, const char *head, size_t head_len, size_t *len)
{
    char verb[sizeof k_svc_verb + 16];
    int vl = snprintf(verb, sizeof verb, "%s%d\n", k_svc_verb, sl->s->svc_interval_s);
    size_t n = head_len + (size_t)vl + 1;
    for (size_t i = 0; i < sl->n_svc; i++) {
        n += strlen(sl->svc[i]) + 1;
    }
    char *buf = malloc(n);
    if (buf == NULL) {
        return NULL;
    }
    size_t off = 0;
    if (head_len > 0) {
        memcpy(buf, head, head_len);
        off = head_len;
    }
    memcpy(buf + off, verb, (size_t)vl);
    off += (size_t)vl;
    for (size_t i = 0; i < sl->n_svc; i++) {
        size_t l = strlen(sl->svc[i]);
        memcpy(buf + off, sl->svc[i], l);
        off += l;
        buf[off++] = '\n';
    }
    buf[off++] = '\n';
    *len = off;
    return buf;
}

static char *spawn_input(const slot_t *sl, size_t *len)
{
    char *list = node_list(&sl->cfg, len);
    if (list == NULL || sl->cfg.desync || sl->n_svc == 0) {
        return list;
    }
    char *both = svc_block(sl, list, *len, len);
    free(list);
    return both;
}

static bool queue_nodes(slot_t *sl)
{
    if (sl->in_fd < 0 || would_hold(sl) > INDEX_MAX) {
        return false;
    }
    size_t nh = 0;
    uint64_t *h = node_hashes(&sl->cfg, &nh);
    static const char cmd[] = "nodes\n";
    size_t ln = 0;
    char *list = node_list(&sl->cfg, &ln);
    size_t pend = sl->in_len - sl->in_off;
    char *buf = list == NULL || h == NULL || !pend_room(sl) ? NULL : malloc(pend + sizeof cmd - 1 + ln);
    if (buf == NULL) {
        free(list);
        free(h);
        return false;
    }
    if (pend > 0) {
        memcpy(buf, sl->in_buf + sl->in_off, pend);
    }
    memcpy(buf + pend, cmd, sizeof cmd - 1);
    memcpy(buf + pend + sizeof cmd - 1, list, ln);
    free(list);
    free(sl->in_buf);
    sl->in_buf = buf;
    sl->in_len = pend + sizeof cmd - 1 + ln;
    sl->in_off = 0;
    if (firc_loop_mod_fd(sl->s->loop, sl->in_fd, EPOLLOUT) != FIRC_OK) {
        free(h);
        return false;
    }
    pend_push(sl, false, h, nh);
    sl->acks++;
    arm_ack(sl);
    return true;
}

static char *node_list(const firc_tunnel_t *t, size_t *len)
{
    size_t n = 1;
    for (size_t i = 0; i < t->n_src; i++) {
        if (t->src[i].kind == FIRC_TUN_SRC_LINK) {
            n += strlen(t->src[i].link) + 1;
        }
    }
    char *buf = malloc(n);
    if (buf == NULL) {
        return NULL;
    }
    size_t off = 0;
    for (size_t i = 0; i < t->n_src; i++) {
        if (t->src[i].kind != FIRC_TUN_SRC_LINK) {
            continue;
        }
        size_t l = strlen(t->src[i].link);
        memcpy(buf + off, t->src[i].link, l);
        off += l;
        buf[off++] = '\n';
    }
    buf[off++] = '\n';
    *len = off;
    return buf;
}

static int set_nonblock(int fd)
{
    int fl = fcntl(fd, F_GETFL, 0);
    return fl < 0 ? -1 : fcntl(fd, F_SETFL, fl | O_NONBLOCK);
}

static void close_pair(int p[2])
{
    if (p[0] >= 0) {
        close(p[0]);
    }
    if (p[1] >= 0) {
        close(p[1]);
    }
}

static void close_snap_fd(int *snap_fd)
{
    if (snap_fd != NULL && *snap_fd >= 0) {
        close(*snap_fd);
        *snap_fd = -1;
    }
}

static int start_child(firc_tunsup_t *s, const char *const argv[], int *snap_fd, pid_t *pid, int *in_fd,
                       int *out_fd, int *err_fd)
{
    int in[2] = {-1, -1};
    int out[2] = {-1, -1};
    int err[2] = {-1, -1};
    if (pipe2(in, O_CLOEXEC) != 0 || pipe2(out, O_CLOEXEC) != 0 || pipe2(err, O_CLOEXEC) != 0) {
        int e = errno;
        close_pair(in);
        close_pair(out);
        close_pair(err);
        close_snap_fd(snap_fd);
        return e;
    }
    int rc = 0;
    if (set_nonblock(in[1]) != 0 || set_nonblock(out[0]) != 0 || set_nonblock(err[0]) != 0) {
        rc = errno;
    }
    posix_spawn_file_actions_t fa;
    posix_spawnattr_t attr;
    bool fa_ok = false;
    bool attr_ok = false;
    if (rc == 0) {
        rc = posix_spawn_file_actions_init(&fa);
        fa_ok = rc == 0;
    }
    if (rc == 0) {
        rc = posix_spawn_file_actions_adddup2(&fa, in[0], STDIN_FILENO);
    }
    if (rc == 0) {
        rc = posix_spawn_file_actions_adddup2(&fa, out[1], STDOUT_FILENO);
    }
    if (rc == 0) {
        rc = posix_spawn_file_actions_adddup2(&fa, err[1], STDERR_FILENO);
    }
    if (rc == 0 && snap_fd != NULL && *snap_fd >= 0) {
        int src = *snap_fd;
        if (src == FIRC_TUNSNAP_CHILD_FD) {
            /*
             * posix_spawn adddup2(src, src) may be a no-op, which would leave
             * FD_CLOEXEC set on the child's snapshot fd and lose it at exec.
             * Clear CLOEXEC on our transient procedural fd before spawn; the
             * parent closes this fd immediately after posix_spawn returns and
             * no unrelated fd is made inheritable.
             */
            int fl = fcntl(src, F_GETFD);
            if (fl < 0 || fcntl(src, F_SETFD, fl & ~FD_CLOEXEC) != 0) {
                rc = errno != 0 ? errno : EIO;
            }
        }
        if (rc == 0) {
            rc = posix_spawn_file_actions_adddup2(&fa, src, FIRC_TUNSNAP_CHILD_FD);
        }
    }
    if (rc == 0) {
        rc = posix_spawnattr_init(&attr);
        attr_ok = rc == 0;
    }
    sigset_t all;
    sigset_t none;
    sigfillset(&all);
    sigemptyset(&none);
    if (rc == 0) {
        rc = posix_spawnattr_setsigdefault(&attr, &all);
    }
    if (rc == 0) {
        rc = posix_spawnattr_setsigmask(&attr, &none);
    }
    if (rc == 0) {
        rc = posix_spawnattr_setflags(&attr, POSIX_SPAWN_SETSIGDEF | POSIX_SPAWN_SETSIGMASK);
    }
    if (rc == 0) {
        rc = s->spawn_fail_errno_for_test != 0
                 ? s->spawn_fail_errno_for_test
                 : posix_spawnp(pid, s->binary, &fa, &attr, (char *const *)argv, environ);
    }
    if (attr_ok) {
        posix_spawnattr_destroy(&attr);
    }
    if (fa_ok) {
        posix_spawn_file_actions_destroy(&fa);
    }
    close_snap_fd(snap_fd);
    close(in[0]);
    close(out[1]);
    close(err[1]);
    if (rc != 0) {
        close(in[1]);
        close(out[0]);
        close(err[0]);
        return rc;
    }
    *in_fd = in[1];
    *out_fd = out[0];
    *err_fd = err[0];
    return 0;
}

static bool device_busy(const slot_t *sl)
{
    const firc_tunsup_t *s = sl->s;
    for (size_t i = 0; i < s->n; i++) {
        const slot_t *o = s->v[i];
        if (o != sl && o->pid > 0 && firc_tundev_name_index(o->run_dev) == firc_tunnel_index(&sl->cfg)) {
            return true;
        }
    }
    return false;
}

static void spawn_past(slot_t *sl, bool open)
{
    firc_tunsup_t *s = sl->s;
    const firc_tunnel_t *t = &sl->cfg;
    firc_tunnel_strategy_t strat;
    memset(&strat, 0, sizeof strat);
    if (t->desync) {
        char why[sizeof sl->st.why];
        firc_err_t serr = firc_tunnel_strategy_check(t, s->strategies, &strat, why, sizeof why);
        if (serr != FIRC_OK) {
            if (!sl->rejected) {
                firc_log_from(FIRC_LOG_ERROR, t->device, "strategy refused, not started: %s",
                              why[0] != '\0' ? why : "invalid strategy");
            }
            sl->rejected = true;
            sl->deferred = false;
            sl->st.n_active = 0;
            snprintf(sl->st.why, sizeof sl->st.why, "%.*s", (int)sizeof sl->st.why - 1, why);
            set_status(sl, FIRC_TUN_ST_BAD_CONFIG);
            return;
        }
    }
    sl->deferred = device_busy(sl);
    if (sl->deferred) {
        firc_log_from(FIRC_LOG_INFO, t->device, "waiting for the previous holder of the device to exit");
        sl->st.why[0] = 0;
        sl->st.n_active = 0;
        set_status(sl, FIRC_TUN_ST_STARTING);
        return;
    }
    if (!open && s->gate != NULL) {
        uint32_t gen = ++s->gate_seq;
        sl->gate_gen = gen;
        if (s->gate(t->id, t->device, firc_tunnel_index(t), gen, s->gate_ud) == FIRC_TUN_GATE_WAIT) {
            sl->gated = true;
            snprintf(sl->st.why, sizeof sl->st.why, "waiting for the router");
            sl->st.n_active = 0;
            set_status(sl, FIRC_TUN_ST_STARTING);
            return;
        }
    }
    ungate(sl);
    char addr[20];
    uint8_t addr6[16];
    firc_tun_addr(firc_tunnel_index(t), addr, addr6);
    char holder[16];
    int held = firc_tun_addr_holder(firc_tunnel_index(t), t->device, holder);
    char shown[INET6_ADDRSTRLEN];
    if (held == AF_INET6) {
        inet_ntop(AF_INET6, addr6, shown, sizeof shown);
    } else {
        snprintf(shown, sizeof shown, "%.*s", (int)strcspn(addr, "/"), addr);
    }
    if (held > 0) {
        if (!sl->warned_holder) {
            sl->warned_holder = true;
            firc_log_from(FIRC_LOG_ERROR, t->device, "%s is already on %s", shown, holder);
        }
        sl->st.n_active = 0;
        set_status(sl, FIRC_TUN_ST_BAD_CONFIG);
        return;
    }
    sl->warned_holder = false;
    if (held < 0 && !sl->warned_unread) {
        sl->warned_unread = true;
        firc_log_from(FIRC_LOG_WARN, t->device, "cannot read the interface addresses, %s not checked", shown);
    } else if (held == 0) {
        sl->warned_unread = false;
    }
    char active[16];
    char interval[16];
    char silence[16];
    char timeout[16];
    char mark[16];
    char dfb_mark[16];
    char tcp_port[8];
    char tcp_pool[24];
    char mem[PATH_MAX];
    char pin[16];
    if (t->desync && t->strategy_mode == FIRC_STRATEGY_AUTO) {
        if (!firc_tunnel_desync_path(t->id, mem, sizeof mem)) {
            firc_log_from(FIRC_LOG_ERROR, t->device, "the desync memory path is too long, not started");
            sl->st.n_active = 0;
            set_status(sl, FIRC_TUN_ST_BAD_CONFIG);
            return;
        }
    }
    snprintf(tcp_port, sizeof tcp_port, "%u", (unsigned)firc_tunnel_tcp_port(t));
    snprintf(tcp_pool, sizeof tcp_pool, "%u.%u.%u.%u/%u", s->tcp_pool[0], s->tcp_pool[1], s->tcp_pool[2],
             s->tcp_pool[3], s->tcp_pool_len);
    snprintf(active, sizeof active, "%d", t->active);
    snprintf(interval, sizeof interval, "%d", t->interval_s);
    snprintf(silence, sizeof silence, "%d", t->silence_s);
    snprintf(timeout, sizeof timeout, "%d", t->timeout_s);
    snprintf(mark, sizeof mark, "0x%x", (unsigned)sl->mark);
    snprintf(dfb_mark, sizeof dfb_mark, "0x%x", (unsigned)sl->dfb_mark);
    const char *argv[64];
    size_t a = 0;
    argv[a++] = s->binary;
    argv[a++] = "--control";
    argv[a++] = "-d";
    argv[a++] = t->device;
    argv[a++] = "-a";
    argv[a++] = addr;
    if (!t->desync) {
        argv[a++] = "-A";
        argv[a++] = active;
        argv[a++] = "--by";
        argv[a++] = t->by;
        argv[a++] = "--interval";
        argv[a++] = interval;
        argv[a++] = "--silence";
        argv[a++] = silence;
        if (t->failback) {
            argv[a++] = "--failback";
        }
        argv[a++] = "-t";
        argv[a++] = timeout;
    }
    if (sl->mark != 0) {
        argv[a++] = "-m";
        argv[a++] = mark;
    }
    if (!t->desync && t->insecure) {
        argv[a++] = "--insecure";
    }
    if (!t->desync && t->ca[0] != 0) {
        argv[a++] = "--ca";
        argv[a++] = t->ca;
    }
    if (!t->desync && t->fingerprint[0] != 0) {
        argv[a++] = "--fp";
        argv[a++] = t->fingerprint;
    }
    if (firc_tunnel_tcp_port(t) != 0) {
        argv[a++] = "--tcp-port";
        argv[a++] = tcp_port;
        if (s->tcp_pool_len != 0) {
            argv[a++] = "--tcp-pool";
            argv[a++] = tcp_pool;
        }
    }
    if (!t->desync && s->check_url != NULL) {
        argv[a++] = "--check-url";
        argv[a++] = s->check_url;
    }
    if (t->desync) {
        argv[a++] = "--desync";
        if (t->strategy_mode == FIRC_STRATEGY_MANUAL) {
            snprintf(pin, sizeof pin, "%s:%u", strat.d1_protocol == FIRC_PROTO_QUIC ? "quic" : "tcp",
                     (unsigned)strat.d1_slot);
            argv[a++] = "--desync-pin";
            argv[a++] = pin;
        } else {
            argv[a++] = "--desync-mem";
            argv[a++] = mem;
        }
        if (sl->dfb_mark != 0) {
            argv[a++] = "--desync-fallback-mark";
            argv[a++] = dfb_mark;
        }
    }
    if (a + 1 >= sizeof argv / sizeof argv[0]) {
        sl->st.n_active = 0;
        set_status(sl, FIRC_TUN_ST_BAD_CONFIG);
        return;
    }
    argv[a] = NULL;

    sl->st.n_active = 0;
    sl->warned_bad = false;
    sl->warned_drop_out = false;
    sl->warned_drop_err = false;
    sl->started_ms = 0;
    sl->n_ix = 0;
    sl->drift = false;
    pend_drop(sl);
    sl->acks = 0;
    sl->starved = sl->nudging;
    sl->demand = sl->nudging;
    sl->nudging = false;
    sl->owed = false;
    sl->held_ms = 0;
    sl->pause_end_ms = 0;
    if (!t->desync) {
        size_t nh = 0;
        uint64_t *h = node_hashes(t, &nh);
        if (h != NULL && pend_room(sl)) {
            pend_push(sl, false, h, nh);
            sl->acks = 1;
        } else {
            free(h);
            index_oom(sl);
        }
    }
    sl->in_buf = spawn_input(sl, &sl->in_len);
    sl->in_off = 0;
    int rc = sl->in_buf == NULL ? ENOMEM
                                : start_child(s, argv, NULL, &sl->pid, &sl->in_fd, &sl->out_fd, &sl->err_fd);
    if (rc != 0) {
        free(sl->in_buf);
        sl->in_buf = NULL;
        sl->pid = 0;
        firc_log_from(FIRC_LOG_WARN, t->device, "cannot start %s: %s", s->binary, strerror(rc));
        sl->st.last_exit = -1;
        schedule_backoff(sl);
        return;
    }
    sl->started_ms = now_ms();
    snprintf(sl->run_dev, sizeof sl->run_dev, "%s", t->device);
    sl->run_mark = sl->mark;
    sl->run_dfb_mark = t->desync ? sl->dfb_mark : 0;
    sl->run_strategy_mode = t->strategy_mode;
    snprintf(sl->run_strategy, sizeof sl->run_strategy, "%s", t->strategy);
    sl->run_cfg_known = true;
    sl->rejected = false;
    policy_clear_cancel(sl);
    slot_policy_state_clear(sl);
    sl->run_policy_auto = false;
    sl->run_d2 = false;
    sl->d2_uid = 0;
    sl->d2_gen = 0;
    sl->d2_pid = 0;
    sl->d2_handle_gen = 0;
    sl->d2_prepared = false;
    sl->d2_start_sent = false;
    sl->d2_rollback_launch = false;
    if (firc_loop_add_fd(s->loop, sl->out_fd, EPOLLIN, out_cb, sl) != FIRC_OK ||
        firc_loop_add_fd(s->loop, sl->err_fd, EPOLLIN, err_cb, sl) != FIRC_OK ||
        firc_loop_add_fd(s->loop, sl->in_fd, EPOLLOUT, in_cb, sl) != FIRC_OK) {
        firc_log_from(FIRC_LOG_WARN, t->device, "cannot watch the child");
        kill(sl->pid, SIGKILL);
        int status = 0;
        while (waitpid(sl->pid, &status, 0) < 0 && errno == EINTR) {
        }
        release_io(sl);
        sl->pid = 0;
        sl->st.last_exit = -1;
        schedule_backoff(sl);
        return;
    }
    set_status(sl, FIRC_TUN_ST_STARTING);
}

static void spawn_at(slot_t *sl, bool open_router_gate)
{
    firc_tunsup_t *s = sl->s;
    const firc_tunnel_t *t = &sl->cfg;
    if (t->desync && t->strategy_mode == FIRC_STRATEGY_AUTO && policy_auto_cfg(t)) {
        d2_try_launch(sl, open_router_gate);
        return;
    }
    if (t->desync && t->strategy_mode == FIRC_STRATEGY_MANUAL) {
        firc_tunnel_strategy_t strat;
        char why[sizeof sl->st.why];
        memset(&strat, 0, sizeof strat);
        why[0] = 0;
        firc_err_t serr = firc_tunnel_strategy_check(t, s->strategies, &strat, why, sizeof why);
        if (serr != FIRC_OK) {
            if (!sl->rejected) {
                firc_log_from(FIRC_LOG_ERROR, t->device, "strategy refused, not started: %s",
                              why[0] != '\0' ? why : "invalid strategy");
            }
            sl->rejected = true;
            sl->deferred = false;
            sl->st.n_active = 0;
            snprintf(sl->st.why, sizeof sl->st.why, "%.*s", (int)sizeof sl->st.why - 1, why);
            set_status(sl, FIRC_TUN_ST_BAD_CONFIG);
            return;
        }
        if (strat.engine == FIRC_ENGINE_DESYNC2) {
            d2_try_launch(sl, open_router_gate);
            return;
        }
    }
    spawn_past(sl, open_router_gate);
}

static void spawn(slot_t *sl)
{
    spawn_at(sl, false);
}

static void terminate(slot_t *sl);

static void kill_cb(firc_loop_t *loop, void *ud)
{
    (void)loop;
    slot_t *sl = ud;
    sl->kill_timer = 0;
    if (sl->pid > 0) {
        kill(sl->pid, SIGKILL);
    }
}

static void terminate(slot_t *sl)
{
    kill(sl->pid, SIGTERM);
    policy_clear_fail_durability(sl,
                                 "POLICY_IO_DURABILITY_UNKNOWN: the tunnel is stopping before confirming the clear");
    drop_timer(sl->s, &sl->ack_timer);
    sl->owed = false;
    if (sl->terminating && sl->kill_timer != 0) {
        return;
    }
    sl->terminating = true;
    drop_timer(sl->s, &sl->kill_timer);
    if (firc_loop_add_timer(sl->s->loop, (uint64_t)TERM_GRACE_S * (uint64_t)sl->s->second_ms, 0, kill_cb, sl, &sl->kill_timer) != FIRC_OK) {
        sl->kill_timer = 0;
    }
}

/* ---- B-4 manual Desync2 supervisor -------------------------------------- */

static void d2_tx_timer_cb(firc_loop_t *loop, void *ud);
static void d2_new_timer_cb(firc_loop_t *loop, void *ud);
static bool d2_promote_secondary(slot_t *sl);
static bool d2_acquire_spawn_primary(slot_t *sl, uint64_t ticket, firc_tunsnap_handle_t *handle,
                                     uint64_t handle_gen, const firc_snapshot_reserve_t *est,
                                     const char *strategy, const char *dev, uint32_t mark, uint32_t dfb,
                                     firc_admit_role_t role, firc_admit_branch_t branch);
static bool d2_spawn_primary(slot_t *sl, const char *strategy, const char *dev, uint32_t mark, uint32_t dfb,
                             const firc_tunsnap_handle_t *handle, const firc_snapshot_reserve_t *est,
                             uint64_t uid, uint64_t gen, firc_admit_role_t role);
static void d2_new_failed(slot_t *sl, const char *kind, const char *why, bool timeout);
static void d2_launch_timeout_cb(firc_loop_t *loop, void *ud);
static void d2_resume_stop_first(slot_t *sl);
static void d2_after_new_launch_failure_fields(slot_t *sl, const char *kind, const char *why);
static void d2_rollback_with_gate(slot_t *sl, uint64_t ticket);
static void d2_launch_with_gate(slot_t *sl, uint64_t ticket);
static void d2_resume_gate(slot_t *sl, uint64_t ticket, bool is_rollback);

static void d2_forget_tunnel(slot_t *sl)
{
    if (sl == NULL || sl->s == NULL || sl->s->admit == NULL) {
        return;
    }
    firc_admit_result_t res;
    firc_err_t err = firc_admit_tunnel_forget(sl->s->admit, sl->cfg.id, &res);
    if (err != FIRC_OK) {
        firc_log_from(FIRC_LOG_WARN, sl->cfg.device, "Desync2 last-good release refused: %s",
                      res.refusal.why[0] != 0 ? res.refusal.why : firc_err_str(err));
    }
    sl->d2_lg_valid = false;
    sl->d2_lg_policy = false;
    sl->d2_lg_strategy[0] = 0;
    sl->d2_lg_dev[0] = 0;
}

static void d2_set_why_from_refusal(char *dst, size_t cap, const char *prefix, const firc_admit_refusal_t *ref)
{
    if (dst == NULL || cap == 0) {
        return;
    }
    if (prefix == NULL) {
        prefix = "refused";
    }
    if (ref == NULL) {
        (void)snprintf(dst, cap, "%s", prefix);
        return;
    }
    const char *kind = firc_admit_refusal_kind_str(ref->kind);
    const char *code = ref->code[0] != 0 ? ref->code : "refused";
    const char *why = ref->why[0] != 0 ? ref->why : kind;
    if (ref->kind != FIRC_ADMIT_REFUSE_NONE && ref->budget_bytes != 0) {
        (void)snprintf(dst, cap, "%s: %s/%s: %.70s [reserved=%zu budget=%zu free=%zu]", prefix, kind, code, why,
                       ref->total_reserved_bytes, ref->budget_bytes, ref->free_bytes);
    } else {
        (void)snprintf(dst, cap, "%s: %s/%s: %.90s", prefix, kind, code, why);
    }
}

static void d2_set_refusal_old(slot_t *sl, const char *prefix, const firc_admit_refusal_t *ref)
{
    d2_set_why_from_refusal(sl->st.why, sizeof sl->st.why, prefix, ref);
    firc_log_from(FIRC_LOG_ERROR, sl->cfg.device, "%s", sl->st.why);
}

static void d2_final_failure(slot_t *sl, const char *kind, const char *why)
{
    (void)kind;
    if (sl == NULL || sl->gone) {
        return;
    }
    drop_timer(sl->s, &sl->d2_launch_timer);
    sl->terminating = false;
    sl->ready = false;
    sl->st.n_active = 0;
    sl->rejected = true;
    sl->deferred = false;
    const char *text = why != NULL && why[0] != 0 ? why : "configuration refused";
    (void)snprintf(sl->st.why, sizeof sl->st.why, "%.*s", (int)sizeof sl->st.why - 1, text);
    firc_log_from(FIRC_LOG_ERROR, sl->cfg.device, "configuration refused, not restarted: %s", text);
    set_status(sl, FIRC_TUN_ST_BAD_CONFIG);
}

static void d2_tx_drop_pending_handle(slot_t *sl)
{
    if (sl->d2tx.pending_handle == NULL) {
        return;
    }
    firc_strategy_error_t serr;
    firc_err_t err = firc_tunsnap_cache_release(sl->s->snap_cache, sl->d2tx.pending_handle,
                                               sl->d2tx.pending_handle_gen, &serr);
    if (err != FIRC_OK) {
        firc_log_from(FIRC_LOG_WARN, sl->cfg.device, "pending snapshot handle release refused: %s",
                      serr.why[0] != 0 ? serr.why : firc_err_str(err));
    }
    sl->d2tx.pending_handle = NULL;
    sl->d2tx.pending_handle_gen = 0;
}

static void d2_tx_release_unbound_gate(slot_t *sl)
{
    d2_tx_t *tx = &sl->d2tx;
    firc_admit_result_t res;
    if (tx->temp_active) {
        (void)firc_admit_temp_leave(sl->s->admit, tx->gate_ticket, &res);
        tx->temp_active = false;
    }
    if (tx->gate_owned) {
        (void)firc_admit_gate_release(sl->s->admit, tx->gate_ticket, &res);
        tx->gate_owned = false;
    }
    tx->gate_ticket = 0;
    tx->gate_waiting = false;
}

static void d2_tx_clear(slot_t *sl)
{
    d2_tx_t *tx = &sl->d2tx;
    drop_timer(sl->s, &tx->timer);
    d2_tx_drop_pending_handle(sl);
    d2_tx_release_unbound_gate(sl);
    memset(tx, 0, sizeof *tx);
}

static void d2_tx_cancel_waiter(slot_t *sl)
{
    d2_tx_t *tx = &sl->d2tx;
    if (!tx->gate_waiting || tx->gate_ticket == 0) {
        return;
    }
    firc_admit_result_t res;
    (void)firc_admit_gate_poll(sl->s->admit, tx->gate_ticket, UINT64_MAX, &res);
    if (res.gate_status == FIRC_ADMIT_GATE_ACQUIRED && res.gate_ticket == tx->gate_ticket) {
        (void)firc_admit_gate_release(sl->s->admit, tx->gate_ticket, &res);
    }
    tx->gate_waiting = false;
    tx->gate_ticket = 0;
}

static void d2_tx_arm(slot_t *sl, uint64_t ms)
{
    d2_tx_t *tx = &sl->d2tx;
    drop_timer(sl->s, &tx->timer);
    if (firc_loop_add_timer(sl->s->loop, ms == 0 ? 1 : ms, 0, d2_tx_timer_cb, sl, &tx->timer) != FIRC_OK) {
        tx->timer = 0;
    }
}

static uint64_t d2_old_reap_timeout_ms(slot_t *sl)
{
    uint64_t grace = (uint64_t)TERM_GRACE_S * (uint64_t)(sl->s->second_ms > 0 ? sl->s->second_ms : 1);
    return grace * 2u + 1000u;
}

static void d2new_drop_fd(d2_new_t *n, int *fd)
{
    if (*fd >= 0) {
        if (n->sl != NULL && n->sl->s != NULL) {
            firc_loop_del_fd(n->sl->s->loop, *fd);
        }
        close(*fd);
        *fd = -1;
    }
}

static void d2new_clear(d2_new_t *n)
{
    if (n == NULL) {
        return;
    }
    slot_t *sl = n->sl;
    if (sl != NULL && sl->s != NULL) {
        drop_timer(sl->s, &n->reap_timer);
        drop_timer(sl->s, &n->kill_timer);
        drop_timer(sl->s, &n->start_timer);
        d2new_drop_fd(n, &n->in_fd);
        d2new_drop_fd(n, &n->out_fd);
        d2new_drop_fd(n, &n->err_fd);
    }
    free(n->in_buf);
    memset(n, 0, sizeof *n);
    n->sl = sl;
    n->in_fd = -1;
    n->out_fd = -1;
    n->err_fd = -1;
}

static void d2new_init(d2_new_t *n, slot_t *sl)
{
    memset(n, 0, sizeof *n);
    n->sl = sl;
    n->in_fd = -1;
    n->out_fd = -1;
    n->err_fd = -1;
}

static void d2new_kill_cb(firc_loop_t *loop, void *ud)
{
    (void)loop;
    d2_new_t *n = ud;
    n->kill_timer = 0;
    if (n->active && n->pid > 0) {
        kill(n->pid, SIGKILL);
    }
}

static void d2new_terminate(d2_new_t *n)
{
    if (n == NULL || !n->active || n->pid <= 0) {
        return;
    }
    kill(n->pid, SIGTERM);
    if (n->terminating && n->kill_timer != 0) {
        return;
    }
    n->terminating = true;
    n->failed = true;
    drop_timer(n->sl->s, &n->kill_timer);
    uint64_t ms = (uint64_t)TERM_GRACE_S * (uint64_t)(n->sl->s->second_ms > 0 ? n->sl->s->second_ms : 1);
    if (firc_loop_add_timer(n->sl->s->loop, ms, 0, d2new_kill_cb, n, &n->kill_timer) != FIRC_OK) {
        n->kill_timer = 0;
    }
}

static void d2new_reap_cb(firc_loop_t *loop, void *ud)
{
    (void)loop;
    d2_new_t *n = ud;
    n->reap_timer = 0;
    d2new_check_reap(n);
}

static void d2new_reaped(d2_new_t *n, int code);

static void d2new_check_reap(d2_new_t *n)
{
    if (n == NULL || !n->active || n->pid <= 0 || n->out_fd >= 0 || n->err_fd >= 0 || n->reap_timer != 0) {
        return;
    }
    int status = 0;
    pid_t r;
    do {
        r = waitpid(n->pid, &status, WNOHANG);
    } while (r < 0 && errno == EINTR);
    if (r == n->pid) {
        d2new_reaped(n, exit_code(status));
    } else if (r < 0) {
        d2new_reaped(n, -1);
    } else if (firc_loop_add_timer(n->sl->s->loop, REAP_RETRY_MS, 0, d2new_reap_cb, n, &n->reap_timer) !=
               FIRC_OK) {
        n->reap_timer = 0;
    }
}

static void d2new_new_timer_cb(firc_loop_t *loop, void *ud)
{
    (void)loop;
    d2_new_t *n = ud;
    n->start_timer = 0;
    if (!n->active || n->pid <= 0 || n->terminating || n->prepared) {
        return;
    }
    firc_log_from(FIRC_LOG_WARN, n->sl->cfg.device, "Desync2 child did not prepare in time");
    n->timeout = true;
    n->failed = true;
    if (n->bad_kind[0] == 0) {
        (void)snprintf(n->bad_kind, sizeof n->bad_kind, "%s", "other");
        (void)snprintf(n->bad_why, sizeof n->bad_why, "%s", "Desync2 launch timed out before prepared");
    }
    d2new_terminate(n);
}

static void d2new_in_cb(firc_loop_t *loop, int fd, uint32_t events, void *ud)
{
    (void)loop;
    (void)fd;
    (void)events;
    (void)ud;
}

static void d2new_on_out_line(const char *line, size_t len, void *ud)
{
    d2_new_t *n = ud;
    slot_t *sl = n->sl;
    firc_tev_t *ev = &sl->d2new_ev;
    firc_tun_event_parse(line, len, ev);
    if (n->terminating && (ev->kind == FIRC_TEV_READY || ev->kind == FIRC_TEV_D2_PREPARED ||
                           ev->kind == FIRC_TEV_BAD_CONFIG || ev->kind == FIRC_TEV_ACTIVE ||
                           ev->kind == FIRC_TEV_NO_NODE || ev->kind == FIRC_TEV_NODE_UP ||
                           ev->kind == FIRC_TEV_NODE_DOWN || ev->kind == FIRC_TEV_CHECK ||
                           ev->kind == FIRC_TEV_SVC || ev->kind == FIRC_TEV_POLICY ||
                           ev->kind == FIRC_TEV_POLICY_OP)) {
        return;
    }
    switch (ev->kind) {
    case FIRC_TEV_POLICY:
        /* The overlap child emits its startup policy state before d2_prepared;
           hold it here so promotion does not lose /state policy fields. */
        if (!n->active) {
            return;
        }
        (void)snprintf(n->policy_state, sizeof n->policy_state, "%s", ev->policy_state);
        if (ev->policy_has_error || strcmp(ev->policy_state, "error") != 0) {
            (void)snprintf(n->policy_error, sizeof n->policy_error, "%s",
                           ev->policy_has_error ? ev->policy_error : "");
        }
        if (ev->policy_has_durable_gen) {
            n->policy_has_durable_gen = true;
            n->policy_durable_gen = ev->policy_durable_gen;
        }
        return;
    case FIRC_TEV_D2_PREPARED:
        if (n->prepared || n->failed || !n->active || n->terminating) {
            return;
        }
        n->prepared = true;
        drop_timer(sl->s, &n->start_timer);
        if (sl->d2tx.phase == D2_TX_NEW_SECONDARY) {
            if (sl->d2tx.old_reaped || sl->pid <= 0) {
                (void)d2_promote_secondary(sl);
            } else {
                sl->d2tx.phase = D2_TX_HANDOFF_WAIT_OLD;
                sl->d2tx.old_stop_requested = true;
                d2_tx_arm(sl, d2_old_reap_timeout_ms(sl));
                if (sl->pid > 0) {
                    terminate(sl);
                } else {
                    sl->d2tx.old_reaped = true;
                    sl->d2tx.old_record_confirmed = true;
                    (void)d2_promote_secondary(sl);
                }
            }
        }
        return;
    case FIRC_TEV_BAD_CONFIG:
        if (!n->bad_config) {
            n->bad_config = true;
            n->failed = true;
            (void)snprintf(n->bad_kind, sizeof n->bad_kind, "%s", ev->bad_kind);
            (void)snprintf(n->bad_why, sizeof n->bad_why, "%s", ev->why);
        }
        return;
    case FIRC_TEV_READY:
        /* An overlap "new" child is not allowed to confirm itself before handoff. */
        /* fall through */
    case FIRC_TEV_BAD:
    default:
        return;
    }
}

static void d2new_err_line(const char *line, size_t len, void *ud)
{
    d2_new_t *n = ud;
    slot_t *sl = n->sl;
    size_t skip = 0;
    firc_log_level_t level = firc_tun_err_level(line, len, &skip);
    firc_log_from(level, sl->cfg.device, "%.*s", (int)(len - skip), line + skip);
}

static void d2new_drain(d2_new_t *n, int *fd, firc_tun_lines_t *lines, firc_tun_line_fn fn, bool *warned,
                        const char *what)
{
    char *buf = n->sl->d2new_read_buf;
    for (;;) {
        ssize_t r = read(*fd, buf, sizeof n->sl->d2new_read_buf);
        if (r > 0) {
            if (firc_tun_lines_feed(lines, buf, (size_t)r, fn, n) > 0 && !*warned) {
                *warned = true;
                firc_log_from(FIRC_LOG_WARN, n->sl->cfg.device, "oversize %s line from tunvless dropped", what);
            }
            if (*fd < 0) {
                return;
            }
            continue;
        }
        if (r < 0 && errno == EINTR) {
            continue;
        }
        if (r < 0 && errno == EAGAIN) {
            return;
        }
        d2new_drop_fd(n, fd);
        d2new_check_reap(n);
        return;
    }
}

static void d2new_out_cb(firc_loop_t *loop, int fd, uint32_t events, void *ud)
{
    (void)loop;
    (void)fd;
    (void)events;
    d2_new_t *n = ud;
    d2new_drain(n, &n->out_fd, &n->out_lines, d2new_on_out_line, &n->warned_drop_out, "stdout");
}

static void d2new_err_cb(firc_loop_t *loop, int fd, uint32_t events, void *ud)
{
    (void)loop;
    (void)fd;
    (void)events;
    d2_new_t *n = ud;
    d2new_drain(n, &n->err_fd, &n->err_lines, d2new_err_line, &n->warned_drop_err, "stderr");
}

static void d2new_reaped(d2_new_t *n, int code)
{
    slot_t *sl = n->sl;
    firc_tunsup_t *s = sl->s;
    pid_t pid = n->pid;
    uint64_t uid = n->uid;
    uint64_t gen = n->gen;
    bool record_live = n->record_live;
    bool prepared = n->prepared;
    bool bad_config = n->bad_config;
    bool timeout = n->timeout;
    char kind[16];
    char why[160];
    char dev[16];
    char strategy[FIRC_STRATEGY_ID_BUF];
    uint32_t mark = n->mark;
    uint32_t dfb = n->dfb_mark;
    (void)code;
    memcpy(dev, n->dev, sizeof dev);
    memcpy(strategy, n->strategy, sizeof strategy);
    kind[0] = 0;
    why[0] = 0;
    if (bad_config && n->bad_kind[0] != 0) {
        (void)snprintf(kind, sizeof kind, "%s", n->bad_kind);
        (void)snprintf(why, sizeof why, "%s", n->bad_why);
    } else if (bad_config) {
        (void)snprintf(kind, sizeof kind, "%s", "other");
        (void)snprintf(why, sizeof why, "%s", "bad configuration event without reason");
    } else if (timeout) {
        (void)snprintf(kind, sizeof kind, "%s", "other");
        (void)snprintf(why, sizeof why, "%s", "Desync2 launch timed out before ready");
    } else if (code == 2) {
        (void)snprintf(kind, sizeof kind, "%s", "other");
        (void)snprintf(why, sizeof why, "%s", "configuration refused (exit 2)");
    } else {
        (void)snprintf(kind, sizeof kind, "%s", "other");
        (void)snprintf(why, sizeof why, "Desync2 child exited before ready (code %d)", code);
    }
    n->pid = 0;
    d2new_clear(n);
    if (record_live && uid != 0) {
        firc_admit_result_t ar;
        (void)firc_admit_launch_reaping(s->admit, uid, gen, pid, &ar);
        if (firc_admit_launch_confirm_reap(s->admit, uid, gen, pid, &ar) != FIRC_OK) {
            firc_log_from(FIRC_LOG_WARN, sl->cfg.device, "Desync2 overlap launch reap release refused: %s",
                          ar.refusal.why[0] != 0 ? ar.refusal.why : "invalid release");
        }
    }
    (void)prepared;
    (void)dev;
    (void)strategy;
    (void)mark;
    (void)dfb;
    d2_new_failed(sl, kind, why, timeout);
}

static void d2_new_failed(slot_t *sl, const char *kind, const char *why, bool timeout)
{
    (void)timeout;
    d2_tx_t *tx = &sl->d2tx;
    if (sl->gone) {
        if (d2_try_finish_gone(sl)) {
            return;
        }
        return;
    }
    switch (tx->phase) {
    case D2_TX_NEW_SECONDARY: {
        /* Failure before prepared (or prepared-but-not-handoff while old alive):
           old stays live with its existing reservation, no restart. */
        if (sl->pid > 0 || (sl->d2_uid != 0 && !tx->old_reaped)) {
            firc_log_from(FIRC_LOG_ERROR, sl->cfg.device, "Desync2 overlap launch failed before handoff: %s",
                          why != NULL && why[0] != 0 ? why : "launch failed");
            if (sl->d2tx.gate_owned || sl->d2tx.temp_active) {
                d2_tx_release_unbound_gate(sl);
            }
            d2_tx_clear(sl);
            d2_trigger_relaunch(sl);
            return;
        }
        (void)kind;
        (void)snprintf(tx->fail_kind, sizeof tx->fail_kind, "%s", kind != NULL ? kind : "other");
        (void)snprintf(tx->fail_why, sizeof tx->fail_why, "%s", why != NULL ? why : "Desync2 launch failed");
        d2_tx_release_unbound_gate(sl);
        d2_tx_drop_pending_handle(sl);
        if (!tx->rollback_attempted && sl->d2_lg_valid) {
            d2_schedule_rollback(sl);
        } else {
            char w[160];
            (void)snprintf(w, sizeof w, "%s", tx->fail_why[0] != 0 ? tx->fail_why : "Desync2 launch failed");
            d2_tx_clear(sl);
            d2_final_failure(sl, kind, w);
        }
        return;
    }
    case D2_TX_HANDOFF_WAIT_OLD:
    case D2_TX_FAILED_WAIT_OLD:
        /* New prepared, old was already being stopped; wait for old reap then roll back old. */
        (void)snprintf(tx->fail_kind, sizeof tx->fail_kind, "%s", kind != NULL ? kind : "other");
        (void)snprintf(tx->fail_why, sizeof tx->fail_why, "%s", why != NULL ? why : "Desync2 launch failed");
        tx->phase = D2_TX_FAILED_WAIT_OLD;
        d2_tx_release_unbound_gate(sl);
        d2_tx_drop_pending_handle(sl);
        if (tx->old_reaped || sl->pid <= 0) {
            sl->terminating = false;
            if (!tx->rollback_attempted && sl->d2_lg_valid) {
                d2_schedule_rollback(sl);
            } else {
                char w[160];
                (void)snprintf(w, sizeof w, "%s", tx->fail_why[0] != 0 ? tx->fail_why : "Desync2 launch failed");
                d2_tx_clear(sl);
                d2_final_failure(sl, kind, w);
            }
        }
        return;
    default:
        /* Old primary itself exited while a transaction waited for the gate or old reap. */
        if (tx->phase == D2_TX_GATE_WAIT) {
            return;
        }
        if (tx->phase == D2_TX_NEW_PRIMARY) {
            (void)snprintf(tx->fail_kind, sizeof tx->fail_kind, "%s", kind != NULL ? kind : "other");
            (void)snprintf(tx->fail_why, sizeof tx->fail_why, "%s", why != NULL ? why : "Desync2 launch failed");
        }
        if (tx->phase == D2_TX_NONE) {
            if (!sl->cfg.enable && sl->pid <= 0) {
                d2_forget_tunnel(sl);
                sl->ready = false;
                sl->st.n_active = 0;
                set_status(sl, FIRC_TUN_ST_OFF);
            } else {
                d2_trigger_relaunch(sl);
            }
        }
        return;
    }
}

static void d2new_start_arm(slot_t *sl, d2_new_t *n)
{
    drop_timer(sl->s, &n->start_timer);
    uint64_t ms = sl->s->d2_launch_timeout_ms;
    if (ms == 0) {
        ms = 1;
    }
    if (firc_loop_add_timer(sl->s->loop, ms, 0, d2_new_timer_cb, n, &n->start_timer) != FIRC_OK) {
        n->start_timer = 0;
    }
}

static void d2_new_timer_cb(firc_loop_t *loop, void *ud)
{
    (void)loop;
    (void)ud;
    d2new_new_timer_cb(loop, ud);
}

static void d2_note_supervisor_fail(slot_t *sl, const char *kind, const char *why)
{
    if (sl->d2_fail_recorded) {
        return;
    }
    sl->d2_fail_recorded = true;
    (void)snprintf(sl->d2_fail_kind, sizeof sl->d2_fail_kind, "%s", kind != NULL ? kind : "other");
    (void)snprintf(sl->d2_fail_why, sizeof sl->d2_fail_why, "%s", why != NULL ? why : "Desync2 launch failed");
}

static bool d2_send_start_primary(slot_t *sl)
{
    if (sl->in_fd < 0) {
        return false;
    }
    if (sl->d2_start_sent) {
        return true;
    }
    static const char verb[] = "d2start\n";
    size_t pend = sl->in_len > sl->in_off ? sl->in_len - sl->in_off : 0;
    if (pend > SIZE_MAX - (sizeof verb - 1)) {
        return false;
    }
    char *buf = malloc(pend + sizeof verb - 1);
    if (buf == NULL) {
        return false;
    }
    if (pend > 0 && sl->in_buf != NULL) {
        memcpy(buf, sl->in_buf + sl->in_off, pend);
    }
    memcpy(buf + pend, verb, sizeof verb - 1);
    free(sl->in_buf);
    sl->in_buf = buf;
    sl->in_len = pend + sizeof verb - 1;
    sl->in_off = 0;
    if (firc_loop_mod_fd(sl->s->loop, sl->in_fd, EPOLLOUT) != FIRC_OK) {
        free(sl->in_buf);
        sl->in_buf = NULL;
        sl->in_len = 0;
        sl->in_off = 0;
        return false;
    }
    sl->d2_start_sent = true;
    return true;
}

static void d2_handle_event(slot_t *sl, const firc_tev_t *ev)
{
    if (ev->kind == FIRC_TEV_D2_PREPARED) {
        if (sl->terminating || !sl->run_d2 || sl->d2_uid == 0 || sl->d2_prepared) {
            return;
        }
        sl->d2_prepared = true;
        if (!d2_send_start_primary(sl)) {
            d2_note_supervisor_fail(sl, "admission", "cannot deliver d2start to the Desync2 child");
            if (sl->pid > 0 && !sl->terminating) {
                terminate(sl);
            }
        }
        return;
    }
    if (ev->kind == FIRC_TEV_BAD_CONFIG) {
        if (sl->terminating) {
            return;
        }
        if (!sl->run_d2 && sl->d2_uid == 0) {
            warn_bad_once(sl);
            return;
        }
        sl->d2_bad_config = true;
        (void)snprintf(sl->d2_bad_kind, sizeof sl->d2_bad_kind, "%s", ev->bad_kind);
        (void)snprintf(sl->d2_bad_why, sizeof sl->d2_bad_why, "%s", ev->why);
    }
}

static bool d2_confirm_ready(slot_t *sl)
{
    if (sl->terminating) {
        return false;
    }
    if (sl->ready) {
        return false;
    }
    if (sl->d2_uid == 0 || sl->d2_pid <= 0 || sl->d2_pid != sl->pid) {
        return false;
    }
    if (!sl->d2_prepared || !sl->d2_start_sent) {
        return false;
    }
    firc_admit_result_t res;
    firc_err_t err = firc_admit_launch_ready(sl->s->admit, sl->d2_uid, sl->d2_gen, sl->pid, &res);
    if (err != FIRC_OK) {
        firc_log_from(FIRC_LOG_WARN, sl->cfg.device, "Desync2 ready refused for launch uid %llu: %s",
                      (unsigned long long)sl->d2_uid, res.refusal.why[0] != 0 ? res.refusal.why : firc_err_str(err));
        return false;
    }
    sl->d2_lg_valid = true;
    sl->d2_lg_policy = sl->run_policy_auto;
    (void)snprintf(sl->d2_lg_strategy, sizeof sl->d2_lg_strategy, "%s", sl->run_strategy);
    (void)snprintf(sl->d2_lg_dev, sizeof sl->d2_lg_dev, "%s", sl->run_dev);
    sl->d2_lg_mark = sl->run_mark;
    sl->d2_lg_dfb = sl->run_dfb_mark;
    sl->d2_bad_config = false;
    sl->d2_bad_kind[0] = 0;
    sl->d2_bad_why[0] = 0;
    sl->d2_timeout = false;
    sl->d2_fail_recorded = false;
    sl->d2_fail_kind[0] = 0;
    sl->d2_fail_why[0] = 0;
    sl->d2_rollback_launch = false;
    drop_timer(sl->s, &sl->d2_launch_timer);
    d2_tx_clear(sl);
    sl->rejected = false;
    return true;
}

static void d2_launch_timeout_cb(firc_loop_t *loop, void *ud)
{
    (void)loop;
    slot_t *sl = ud;
    sl->d2_launch_timer = 0;
    if (sl->ready || sl->pid <= 0 || sl->terminating || (!sl->run_d2 && sl->d2_uid == 0)) {
        return;
    }
    firc_log_from(FIRC_LOG_WARN, sl->cfg.device, "Desync2 child did not become ready in time");
    sl->d2_timeout = true;
    d2_note_supervisor_fail(sl, "other", "Desync2 launch timed out before ready");
    terminate(sl);
}

static void d2_arm_launch_timer(slot_t *sl)
{
    drop_timer(sl->s, &sl->d2_launch_timer);
    uint64_t ms = sl->s->d2_launch_timeout_ms;
    if (ms == 0) {
        ms = 1;
    }
    if (firc_loop_add_timer(sl->s->loop, ms, 0, d2_launch_timeout_cb, sl, &sl->d2_launch_timer) != FIRC_OK) {
        sl->d2_launch_timer = 0;
    }
}

static void d2_after_new_launch_failure_fields(slot_t *sl, const char *kind, const char *why)
{
    d2_tx_t *tx = &sl->d2tx;
    char kbuf[16];
    char wbuf[160];
    (void)snprintf(kbuf, sizeof kbuf, "%s", kind != NULL && kind[0] != 0 ? kind : "other");
    (void)snprintf(wbuf, sizeof wbuf, "%s", why != NULL && why[0] != 0 ? why : "Desync2 launch failed");
    const char *k = kbuf;
    const char *w = wbuf;
    if (sl->gone) {
        d2_tx_clear(sl);
        if (d2_try_finish_gone(sl)) {
            return;
        }
        return;
    }
    d2_tx_release_unbound_gate(sl);
    d2_tx_drop_pending_handle(sl);
    drop_timer(sl->s, &tx->timer);
    if (tx->phase == D2_TX_NONE) {
        d2_final_failure(sl, k, w);
        return;
    }
    if (tx->abort_no_rollback) {
        d2_tx_clear(sl);
        d2_final_failure(sl, k, w);
        return;
    }
    if (tx->role == FIRC_ADMIT_ROLE_ROLLBACK) {
        char rbw[160];
        (void)snprintf(rbw, sizeof rbw, "rollback failed: %.130s", w);
        d2_tx_clear(sl);
        d2_final_failure(sl, k, rbw);
        return;
    }
    if (tx->branch == FIRC_ADMIT_BRANCH_OVERLAP || tx->branch == FIRC_ADMIT_BRANCH_STOP_REAP_FIRST) {
        (void)snprintf(tx->fail_kind, sizeof tx->fail_kind, "%s", k);
        (void)snprintf(tx->fail_why, sizeof tx->fail_why, "%s", w);
        if (tx->old_reaped || sl->pid <= 0) {
            if (!tx->rollback_attempted && sl->d2_lg_valid) {
                d2_schedule_rollback(sl);
                return;
            }
        } else {
            tx->phase = D2_TX_FAILED_WAIT_OLD;
            return;
        }
    }
    d2_tx_clear(sl);
    d2_final_failure(sl, k, w);
}

static void d2_primary_reaped(slot_t *sl, int code, bool was_ready, bool was_terminating, bool was_d2,
                              uint64_t old_uid, uint64_t old_gen, pid_t old_pid)
{
    (void)was_ready;
    (void)was_d2;
    (void)old_uid;
    (void)old_gen;
    (void)old_pid;
    firc_tunsup_t *s = sl->s;
    d2_tx_t *tx = &sl->d2tx;
    bool tx_active = tx->phase != D2_TX_NONE;
    if (sl->gone) {
        if (tx_active) {
            tx->abort_no_rollback = true;
            tx->old_reaped = true;
            d2_tx_cancel_waiter(sl);
            d2_tx_release_unbound_gate(sl);
            d2_tx_drop_pending_handle(sl);
            drop_timer(s, &tx->timer);
        }
        if (sl->d2new.active && sl->d2new.pid > 0) {
            if (!sl->d2new.terminating) {
                d2new_terminate(&sl->d2new);
            }
            return;
        }
        if (d2_try_finish_gone(sl)) {
            return;
        }
        return;
    }
    if (tx_active) {
        switch (tx->phase) {
        case D2_TX_NEW_SECONDARY:
            tx->old_reaped = true;
            tx->old_record_confirmed = true;
            sl->terminating = false;
            if (sl->d2new.active && sl->d2new.pid > 0) {
                if (sl->d2new.prepared && !sl->d2new.failed && !sl->d2new.terminating) {
                    (void)d2_promote_secondary(sl);
                } else {
                    sl->ready = false;
                    sl->st.n_active = 0;
                    sl->st.why[0] = 0;
                    set_status(sl, FIRC_TUN_ST_STARTING);
                }
            } else {
                (void)snprintf(tx->fail_kind, sizeof tx->fail_kind, "%s", "other");
                (void)snprintf(tx->fail_why, sizeof tx->fail_why, "%s", "Desync2 overlap launch disappeared");
                if (!tx->rollback_attempted && sl->d2_lg_valid) {
                    d2_schedule_rollback(sl);
                } else {
                    char wbuf[160];
                    (void)snprintf(wbuf, sizeof wbuf, "%s", tx->fail_why);
                    d2_tx_clear(sl);
                    d2_final_failure(sl, "other", wbuf);
                }
            }
            return;
        case D2_TX_HANDOFF_WAIT_OLD:
            tx->old_reaped = true;
            tx->old_record_confirmed = true;
            sl->terminating = false;
            drop_timer(s, &tx->timer);
            if (sl->d2new.active && sl->d2new.pid > 0 && sl->d2new.prepared && !sl->d2new.failed &&
                !sl->d2new.terminating) {
                (void)d2_promote_secondary(sl);
                return;
            }
            if (sl->d2new.active && sl->d2new.pid > 0) {
                return;
            }
            (void)snprintf(tx->fail_kind, sizeof tx->fail_kind, "%s", "other");
            (void)snprintf(tx->fail_why, sizeof tx->fail_why, "%s",
                           "Desync2 overlap launch disappeared during handoff");
            if (!tx->rollback_attempted && sl->d2_lg_valid) {
                d2_schedule_rollback(sl);
            } else {
                char wbuf[160];
                (void)snprintf(wbuf, sizeof wbuf, "%s", tx->fail_why);
                d2_tx_clear(sl);
                d2_final_failure(sl, "other", wbuf);
            }
            return;
        case D2_TX_STOP_FIRST_WAIT:
            tx->old_reaped = true;
            tx->old_record_confirmed = true;
            sl->terminating = false;
            drop_timer(s, &tx->timer);
            d2_resume_stop_first(sl);
            return;
        case D2_TX_FAILED_WAIT_OLD:
            tx->old_reaped = true;
            tx->old_record_confirmed = true;
            sl->terminating = false;
            drop_timer(s, &tx->timer);
            if (!tx->rollback_attempted && sl->d2_lg_valid && !tx->abort_no_rollback) {
                d2_schedule_rollback(sl);
            } else {
                char kbuf[16];
                char wbuf[160];
                (void)snprintf(kbuf, sizeof kbuf, "%s", tx->fail_kind[0] ? tx->fail_kind : "other");
                (void)snprintf(wbuf, sizeof wbuf, "%s",
                               tx->fail_why[0] ? tx->fail_why : "Desync2 launch failed");
                d2_tx_clear(sl);
                d2_final_failure(sl, kbuf, wbuf);
            }
            return;
        case D2_TX_GATE_WAIT:
            tx->old_reaped = true;
            tx->old_record_confirmed = true;
            sl->terminating = false;
            sl->ready = false;
            sl->st.n_active = 0;
            set_status(sl, FIRC_TUN_ST_STARTING);
            return;
        case D2_TX_NEW_PRIMARY: {
            char kbuf[16];
            char wbuf[160];
            if (sl->d2_bad_config) {
                (void)snprintf(kbuf, sizeof kbuf, "%s", sl->d2_bad_kind[0] ? sl->d2_bad_kind : "other");
                (void)snprintf(wbuf, sizeof wbuf, "%s",
                               sl->d2_bad_why[0] ? sl->d2_bad_why : "bad configuration reported by child");
            } else if (sl->d2_fail_recorded) {
                (void)snprintf(kbuf, sizeof kbuf, "%s", sl->d2_fail_kind[0] ? sl->d2_fail_kind : "other");
                (void)snprintf(wbuf, sizeof wbuf, "%s",
                               sl->d2_fail_why[0] ? sl->d2_fail_why : "Desync2 launch failed");
            } else if (sl->d2_timeout) {
                (void)snprintf(kbuf, sizeof kbuf, "%s", "other");
                (void)snprintf(wbuf, sizeof wbuf, "%s", "Desync2 launch timed out before ready");
            } else if (code == 2) {
                (void)snprintf(kbuf, sizeof kbuf, "%s", "other");
                (void)snprintf(wbuf, sizeof wbuf, "%s", "configuration refused (exit 2)");
            } else {
                (void)snprintf(kbuf, sizeof kbuf, "%s", "other");
                (void)snprintf(wbuf, sizeof wbuf, "Desync2 child exited before ready (code %d)", code);
            }
            sl->d2_bad_config = false;
            sl->d2_timeout = false;
            sl->d2_fail_recorded = false;
            d2_after_new_launch_failure_fields(sl, kbuf, wbuf);
            return;
        }
        default:
            break;
        }
    }
    if (sl->d2_abort_on_reap) {
        sl->d2_abort_on_reap = false;
        sl->terminating = false;
        sl->ready = false;
        sl->st.n_active = 0;
        if (!sl->cfg.enable) {
            d2_forget_tunnel(sl);
        }
        set_status(sl, sl->cfg.enable ? FIRC_TUN_ST_BAD_CONFIG : FIRC_TUN_ST_OFF);
        return;
    }
    if (was_terminating) {
        sl->terminating = false;
        if (sl->cfg.enable) {
            if (!d2_cfg_candidate(&sl->cfg, s->strategies)) {
                d2_forget_tunnel(sl);
            }
            spawn(sl);
        } else {
            d2_forget_tunnel(sl);
            sl->ready = false;
            set_status(sl, FIRC_TUN_ST_OFF);
        }
        return;
    }
    if (sl->run_d2 == false && sl->d2_uid == 0 && !was_d2) {
        /* legacy primary with no active D2 transaction: preserve legacy semantics */
        if (code == 2) {
            firc_log_from(FIRC_LOG_ERROR, sl->cfg.device, "configuration refused, not restarted");
            set_status(sl, FIRC_TUN_ST_BAD_CONFIG);
            return;
        }
        schedule_backoff(sl);
        return;
    }
    if (code == 2) {
        char wbuf[160];
        if (sl->d2_bad_config && sl->d2_bad_why[0] != 0) {
            (void)snprintf(wbuf, sizeof wbuf, "%s", sl->d2_bad_why);
        } else if (sl->d2_bad_config && sl->d2_bad_kind[0] != 0) {
            (void)snprintf(wbuf, sizeof wbuf, "%s", sl->d2_bad_kind);
        } else {
            (void)snprintf(wbuf, sizeof wbuf, "%s", "configuration refused (exit 2)");
        }
        (void)snprintf(sl->st.why, sizeof sl->st.why, "%.*s", (int)sizeof sl->st.why - 1, wbuf);
        firc_log_from(FIRC_LOG_ERROR, sl->cfg.device, "configuration refused, not restarted: %s", wbuf);
        set_status(sl, FIRC_TUN_ST_BAD_CONFIG);
        return;
    }
    schedule_backoff(sl);
}

static void d2_resume_stop_first(slot_t *sl)
{
    d2_tx_t *tx = &sl->d2tx;
    if (sl->gone || tx->phase != D2_TX_STOP_FIRST_WAIT) {
        return;
    }
    if (sl->pid > 0) {
        return;
    }
    uint64_t ticket = tx->gate_ticket;
    firc_tunsnap_handle_t *handle = tx->pending_handle;
    uint64_t hgen = tx->pending_handle_gen;
    firc_snapshot_reserve_t est = tx->pending_est;
    char strategy[FIRC_STRATEGY_ID_BUF];
    char dev[16];
    uint32_t mark = tx->pending_mark;
    uint32_t dfb = tx->pending_dfb;
    firc_admit_role_t role = tx->role;
    firc_admit_branch_t branch = tx->branch;
    (void)snprintf(strategy, sizeof strategy, "%s", tx->pending_strategy);
    (void)snprintf(dev, sizeof dev, "%s", tx->pending_dev);
    if (handle == NULL) {
        d2_after_new_launch_failure_fields(sl, "other", "Desync2 pending launch snapshot is missing");
        return;
    }
    if (!d2_acquire_spawn_primary(sl, ticket, handle, hgen, &est, strategy, dev, mark, dfb, role, branch)) {
        /* d2_acquire_spawn_primary recorded the failure in tx fail fields and
           already released any unbound gate/temp; route through the normal
           before-ready failure policy (rollback old when possible). */
        char kbuf[16];
        char wbuf[160];
        (void)snprintf(kbuf, sizeof kbuf, "%s", tx->fail_kind[0] ? tx->fail_kind : "other");
        (void)snprintf(wbuf, sizeof wbuf, "%s", tx->fail_why[0] ? tx->fail_why : "Desync2 launch failed");
        d2_after_new_launch_failure_fields(sl, kbuf, wbuf);
    }
}

static bool d2_try_finish_gone(slot_t *sl)
{
    if (sl == NULL) {
        return true;
    }
    if (sl->pid > 0) {
        if (!sl->terminating) {
            terminate(sl);
        }
        return false;
    }
    if (sl->d2new.active && sl->d2new.pid > 0) {
        if (!sl->d2new.terminating) {
            d2new_terminate(&sl->d2new);
        }
        return false;
    }
    if (sl->d2new.active) {
        d2new_clear(&sl->d2new);
    }
    d2_tx_cancel_waiter(sl);
    d2_tx_clear(sl);
    d2_forget_tunnel(sl);
    slot_remove(sl->s, sl);
    return true;
}

static const char *d2_kind_for_refusal(firc_admit_refusal_kind_t kind)
{
    switch (kind) {
    case FIRC_ADMIT_REFUSE_DOC_LIMIT:
        return "doc_limit";
    case FIRC_ADMIT_REFUSE_SET_LIMIT:
        return "set_limit";
    case FIRC_ADMIT_REFUSE_BUSY:
        return "busy";
    case FIRC_ADMIT_REFUSE_ADMISSION:
        return "admission";
    case FIRC_ADMIT_REFUSE_NONE:
    default:
        return "other";
    }
}

static void d2_fill_refusal_defaults(slot_t *sl, firc_admit_refusal_t *ref, const firc_admit_result_t *res,
                                     firc_err_t err)
{
    if (ref->kind == FIRC_ADMIT_REFUSE_NONE) {
        ref->kind = err == FIRC_ERR_LIMIT ? FIRC_ADMIT_REFUSE_SET_LIMIT
                    : err == FIRC_ERR_AGAIN ? FIRC_ADMIT_REFUSE_BUSY
                                             : FIRC_ADMIT_REFUSE_ADMISSION;
    }
    if (ref->code[0] == 0) {
        (void)snprintf(ref->code, sizeof ref->code, "%s", "launch_refused");
    }
    if (ref->why[0] == 0) {
        (void)snprintf(ref->why, sizeof ref->why, "%s", firc_err_str(err));
    }
    if (ref->budget_bytes == 0) {
        ref->budget_bytes = FIRC_ADMIT_REGISTRY_BUDGET;
    }
    if (ref->ledger.budget_bytes == 0 && sl->s->admit != NULL) {
        firc_admit_ledger_snapshot(sl->s->admit, &ref->ledger);
    }
    if (ref->total_reserved_bytes == 0) {
        ref->total_reserved_bytes = ref->ledger.total_reserved_bytes;
    }
    if (ref->free_bytes == 0 && ref->total_reserved_bytes <= ref->budget_bytes) {
        ref->free_bytes = ref->budget_bytes - ref->total_reserved_bytes;
    }
    (void)res;
}

static __attribute__((noinline)) void d2_release_ticket_temp_handle(slot_t *sl, uint64_t ticket,
                                                                   firc_tunsnap_handle_t *handle, uint64_t hgen)
{
    (void)firc_admit_temp_leave(sl->s->admit, ticket, NULL);
    (void)firc_admit_gate_release(sl->s->admit, ticket, NULL);
    if (handle != NULL) {
        firc_strategy_error_t serr;
        (void)firc_tunsnap_cache_release(sl->s->snap_cache, handle, hgen, &serr);
    }
}

static __attribute__((noinline)) void d2_cache_release_quiet(firc_tunsup_t *s, firc_tunsnap_handle_t *handle,
                                                             uint64_t hgen)
{
    firc_strategy_error_t dummy;
    firc_strategy_error_clear(&dummy);
    (void)firc_tunsnap_cache_release(s->snap_cache, handle, hgen, &dummy);
}

static void d2_gate_release_quiet(firc_tunsup_t *s, uint64_t ticket)
{
    (void)firc_admit_gate_release(s->admit, ticket, NULL);
}

static const char *d2_default_fallback_dir(void)
{
    if (access(FIRC_APP_RUN_DIR, W_OK | X_OK) == 0) {
        return FIRC_APP_RUN_DIR;
    }
    return NULL;
}

typedef struct d2_argv_buf {
    char addr[20];
    uint8_t v6[16];
    char port[16];
    char pool[24];
    char mark[16];
    char dfb[16];
    char reserve[32];
    const char *argv[64];
} d2_argv_buf_t;

static bool d2_push_argv(const char *argv[64], size_t *a, const char *v)
{
    if (*a >= 63) {
        return false;
    }
    argv[(*a)++] = v;
    return true;
}

static bool d2_build_argv(slot_t *sl, const char *strategy, const char *dev, uint32_t mark, uint32_t dfb,
                          size_t reserve_bytes, const char *mem_path, const char *policy_path, d2_argv_buf_t *b)
{
    firc_tunsup_t *s = sl->s;
    int idx = firc_tundev_name_index(dev);
    uint16_t tcp_port = sl->cfg.enable && idx >= 0 ? (uint16_t)(FIRC_TUNNEL_TCP_PORT_BASE + idx) : 0;
    firc_tun_addr(idx, b->addr, b->v6);
    (void)snprintf(b->port, sizeof b->port, "%u", (unsigned)tcp_port);
    (void)snprintf(b->pool, sizeof b->pool, "%u.%u.%u.%u/%u", s->tcp_pool[0], s->tcp_pool[1], s->tcp_pool[2],
                   s->tcp_pool[3], s->tcp_pool_len);
    (void)snprintf(b->mark, sizeof b->mark, "0x%x", (unsigned)mark);
    (void)snprintf(b->dfb, sizeof b->dfb, "0x%x", (unsigned)dfb);
    (void)snprintf(b->reserve, sizeof b->reserve, "%zu", reserve_bytes);
    size_t a = 0;
    if (!d2_push_argv(b->argv, &a, s->binary) || !d2_push_argv(b->argv, &a, "--control") ||
        !d2_push_argv(b->argv, &a, "-d") || !d2_push_argv(b->argv, &a, dev) ||
        !d2_push_argv(b->argv, &a, "-a") || !d2_push_argv(b->argv, &a, b->addr)) {
        return false;
    }
    if (mark != 0 && (!d2_push_argv(b->argv, &a, "-m") || !d2_push_argv(b->argv, &a, b->mark))) {
        return false;
    }
    if (tcp_port != 0) {
        if (!d2_push_argv(b->argv, &a, "--tcp-port") || !d2_push_argv(b->argv, &a, b->port)) {
            return false;
        }
        if (s->tcp_pool_len != 0 && (!d2_push_argv(b->argv, &a, "--tcp-pool") || !d2_push_argv(b->argv, &a, b->pool))) {
            return false;
        }
    }
    if (!d2_push_argv(b->argv, &a, "--desync")) {
        return false;
    }
    if (policy_auto_strategy(strategy)) {
        /* Policy-mode Auto: legacy --desync-mem plus --desync-policy, no --desync2-id/--desync-pin. */
        if (mem_path == NULL || policy_path == NULL || !d2_push_argv(b->argv, &a, "--desync-mem") ||
            !d2_push_argv(b->argv, &a, mem_path) || !d2_push_argv(b->argv, &a, "--desync-policy") ||
            !d2_push_argv(b->argv, &a, policy_path)) {
            return false;
        }
    } else if (!d2_push_argv(b->argv, &a, "--desync2-id") || !d2_push_argv(b->argv, &a, strategy)) {
        return false;
    }
    if (!d2_push_argv(b->argv, &a, "--desync2-snapshot-fd") || !d2_push_argv(b->argv, &a, "198") ||
        !d2_push_argv(b->argv, &a, "--desync2-reserve") || !d2_push_argv(b->argv, &a, b->reserve) ||
        !d2_push_argv(b->argv, &a, "--desync2-await-start")) {
        return false;
    }
    if (dfb != 0 && (!d2_push_argv(b->argv, &a, "--desync-fallback-mark") || !d2_push_argv(b->argv, &a, b->dfb))) {
        return false;
    }
    if (a >= sizeof b->argv / sizeof b->argv[0]) {
        return false;
    }
    b->argv[a] = NULL;
    return true;
}

static __attribute__((noinline)) int d2_spawn_child_proc(slot_t *sl, const char *strategy, const char *dev,
                                                        uint32_t mark, uint32_t dfb,
                                                        const firc_tunsnap_handle_t *handle, size_t reserve_bytes,
                                                        pid_t *pid, int *in_fd, int *out_fd, int *err_fd)
{
    firc_tunsup_t *s = sl->s;
    d2_tx_t *tx = &sl->d2tx;
    d2_argv_buf_t ab;
    memset(&ab, 0, sizeof ab);
    char *mem_path = NULL;
    char *policy_path = NULL;
    if (policy_auto_strategy(strategy)) {
        mem_path = malloc(PATH_MAX);
        policy_path = malloc(PATH_MAX);
        if (mem_path == NULL || policy_path == NULL || !firc_tunnel_desync_path(sl->cfg.id, mem_path, PATH_MAX) ||
            !firc_tunnel_policy_path(sl->cfg.id, policy_path, PATH_MAX)) {
            free(mem_path);
            free(policy_path);
            (void)snprintf(tx->fail_kind, sizeof tx->fail_kind, "%s", "other");
            (void)snprintf(tx->fail_why, sizeof tx->fail_why, "%s", "Desync2 policy memory path is too long");
            return -1;
        }
    }
    if (!d2_build_argv(sl, strategy, dev, mark, dfb, reserve_bytes, mem_path, policy_path, &ab)) {
        free(mem_path);
        free(policy_path);
        (void)snprintf(tx->fail_kind, sizeof tx->fail_kind, "%s", "other");
        (void)snprintf(tx->fail_why, sizeof tx->fail_why, "%s", "Desync2 child command line is too long");
        return -1;
    }
    firc_tunsnap_fd_result_t fdres;
    memset(&fdres, 0, sizeof fdres);
    fdres.fd = -1;
    firc_strategy_error_t serr;
    firc_strategy_error_clear(&serr);
    const char *fdir = s->snap_fallback_dir != NULL ? s->snap_fallback_dir : d2_default_fallback_dir();
    firc_err_t ex = s->export_fn != NULL
                        ? s->export_fn(handle, fdir, &fdres, &serr, s->export_ud)
                        : firc_tunsnap_export_fd_sys(handle, fdir, &fdres, &serr);
    if (ex != FIRC_OK || fdres.fd < 0) {
        free(mem_path);
        free(policy_path);
        if (fdres.fd >= 0) {
            close(fdres.fd);
        }
        firc_admit_refusal_t ref;
        memset(&ref, 0, sizeof ref);
        ref.kind = FIRC_ADMIT_REFUSE_SET_LIMIT;
        (void)snprintf(ref.code, sizeof ref.code, "%s", "snapshot_fd");
        (void)snprintf(ref.why, sizeof ref.why, "%s",
                       serr.why[0] != 0 ? serr.why : "snapshot fd export failed");
        firc_admit_ledger_snapshot(s->admit, &ref.ledger);
        ref.budget_bytes = FIRC_ADMIT_REGISTRY_BUDGET;
        ref.total_reserved_bytes = ref.ledger.total_reserved_bytes;
        ref.free_bytes = ref.ledger.free_bytes;
        (void)snprintf(tx->fail_kind, sizeof tx->fail_kind, "%s", "set_limit");
        d2_set_why_from_refusal(tx->fail_why, sizeof tx->fail_why, "Desync2 launch refused", &ref);
        return -2;
    }
    int snap_fd = fdres.fd;
    int rc = start_child(s, ab.argv, &snap_fd, pid, in_fd, out_fd, err_fd);
    free(mem_path);
    free(policy_path);
    if (rc != 0) {
        (void)snprintf(tx->fail_kind, sizeof tx->fail_kind, "%s", "other");
        (void)snprintf(tx->fail_why, sizeof tx->fail_why, "cannot start %s: %s", s->binary, strerror(rc));
        return rc;
    }
    return 0;
}

static __attribute__((noinline)) void d2_spawn_failed_record(slot_t *sl, uint64_t uid, uint64_t gen)
{
    firc_admit_result_t ar;
    if (firc_admit_launch_spawn_failed(sl->s->admit, uid, gen, &ar) != FIRC_OK) {
        firc_log_from(FIRC_LOG_WARN, sl->cfg.device, "Desync2 spawn-failure release refused: %s",
                      ar.refusal.why[0] != 0 ? ar.refusal.why : "invalid state");
    }
}

static void d2_confirm_reaped_record(slot_t *sl, uint64_t uid, uint64_t gen, pid_t pid)
{
    firc_admit_result_t ar;
    (void)firc_admit_launch_reaping(sl->s->admit, uid, gen, pid, &ar);
    if (firc_admit_launch_confirm_reap(sl->s->admit, uid, gen, pid, &ar) != FIRC_OK) {
        firc_log_from(FIRC_LOG_WARN, sl->cfg.device, "Desync2 launch reap release refused: %s",
                      ar.refusal.why[0] != 0 ? ar.refusal.why : "invalid state");
    }
}

static void d2_kill_and_wait(pid_t pid)
{
    if (pid <= 0) {
        return;
    }
    kill(pid, SIGKILL);
    int status = 0;
    pid_t r;
    do {
        r = waitpid(pid, &status, 0);
    } while (r < 0 && errno == EINTR);
}

static __attribute__((noinline)) bool d2_spawn_primary(slot_t *sl, const char *strategy, const char *dev,
                                                      uint32_t mark, uint32_t dfb,
                                                      const firc_tunsnap_handle_t *handle,
                                                      const firc_snapshot_reserve_t *est, uint64_t uid,
                                                      uint64_t gen, firc_admit_role_t role)
{
    firc_tunsup_t *s = sl->s;
    d2_tx_t *tx = &sl->d2tx;
    pid_t pid = 0;
    int in_fd = -1;
    int out_fd = -1;
    int err_fd = -1;
    int rc = d2_spawn_child_proc(sl, strategy, dev, mark, dfb, handle, est->resident_bytes, &pid, &in_fd, &out_fd,
                                 &err_fd);
    if (rc != 0) {
        d2_spawn_failed_record(sl, uid, gen);
        return false;
    }
    firc_admit_result_t ares;
    if (firc_admit_launch_spawned(s->admit, uid, gen, pid, &ares) != FIRC_OK) {
        d2_kill_and_wait(pid);
        d2_spawn_failed_record(sl, uid, gen);
        close(in_fd);
        close(out_fd);
        close(err_fd);
        (void)snprintf(tx->fail_kind, sizeof tx->fail_kind, "%s", "other");
        (void)snprintf(tx->fail_why, sizeof tx->fail_why, "%s", "Desync2 launch spawn bookkeeping failed");
        return false;
    }
    bool watch_ok = firc_loop_add_fd(s->loop, out_fd, EPOLLIN, out_cb, sl) == FIRC_OK &&
                    firc_loop_add_fd(s->loop, err_fd, EPOLLIN, err_cb, sl) == FIRC_OK &&
                    firc_loop_add_fd(s->loop, in_fd, 0, in_cb, sl) == FIRC_OK;
    if (!watch_ok) {
        d2_kill_and_wait(pid);
        d2_confirm_reaped_record(sl, uid, gen, pid);
        firc_loop_del_fd(s->loop, out_fd);
        firc_loop_del_fd(s->loop, err_fd);
        firc_loop_del_fd(s->loop, in_fd);
        close(in_fd);
        close(out_fd);
        close(err_fd);
        (void)snprintf(tx->fail_kind, sizeof tx->fail_kind, "%s", "other");
        (void)snprintf(tx->fail_why, sizeof tx->fail_why, "%s", "cannot watch the Desync2 child");
        return false;
    }
    sl->pid = pid;
    sl->in_fd = in_fd;
    sl->out_fd = out_fd;
    sl->err_fd = err_fd;
    sl->in_buf = NULL;
    sl->in_len = 0;
    sl->in_off = 0;
    memset(&sl->out_lines, 0, sizeof sl->out_lines);
    memset(&sl->err_lines, 0, sizeof sl->err_lines);
    sl->warned_drop_out = false;
    sl->warned_drop_err = false;
    sl->warned_bad = false;
    sl->terminating = false;
    sl->ready = false;
    sl->st.n_active = 0;
    sl->st.why[0] = 0;
    sl->started_ms = now_ms();
    sl->n_ix = 0;
    sl->drift = false;
    pend_drop(sl);
    sl->acks = 0;
    sl->starved = sl->nudging;
    sl->demand = sl->nudging;
    sl->nudging = false;
    sl->owed = false;
    sl->held_ms = 0;
    sl->pause_end_ms = 0;
    sl->run_dev[0] = 0;
    (void)snprintf(sl->run_dev, sizeof sl->run_dev, "%s", dev);
    sl->run_mark = mark;
    sl->run_dfb_mark = dfb;
    bool pauto = policy_auto_strategy(strategy);
    sl->run_strategy_mode = pauto ? FIRC_STRATEGY_AUTO : FIRC_STRATEGY_MANUAL;
    (void)snprintf(sl->run_strategy, sizeof sl->run_strategy, "%s", strategy != NULL ? strategy : "");
    sl->run_cfg_known = true;
    sl->rejected = false;
    sl->run_d2 = true;
    policy_clear_cancel(sl);
    slot_policy_state_clear(sl);
    sl->run_policy_auto = pauto;
    sl->d2_uid = uid;
    sl->d2_gen = gen;
    sl->d2_handle_gen = firc_tunsnap_handle_generation(handle);
    sl->d2_pid = pid;
    sl->d2_prepared = false;
    sl->d2_start_sent = false;
    sl->d2_bad_config = false;
    sl->d2_bad_kind[0] = 0;
    sl->d2_bad_why[0] = 0;
    sl->d2_timeout = false;
    sl->d2_fail_recorded = false;
    sl->d2_fail_kind[0] = 0;
    sl->d2_fail_why[0] = 0;
    sl->d2_rollback_launch = role == FIRC_ADMIT_ROLE_ROLLBACK;
    d2_arm_launch_timer(sl);
    set_status(sl, FIRC_TUN_ST_STARTING);
    return true;
}

static __attribute__((noinline)) bool d2_spawn_secondary(slot_t *sl, const char *strategy, const char *dev,
                                                        uint32_t mark, uint32_t dfb,
                                                        const firc_tunsnap_handle_t *handle,
                                                        const firc_snapshot_reserve_t *est, uint64_t uid,
                                                        uint64_t gen)
{
    firc_tunsup_t *s = sl->s;
    d2_tx_t *tx = &sl->d2tx;
    d2new_clear(&sl->d2new);
    pid_t pid = 0;
    int in_fd = -1;
    int out_fd = -1;
    int err_fd = -1;
    int rc = d2_spawn_child_proc(sl, strategy, dev, mark, dfb, handle, est->resident_bytes, &pid, &in_fd, &out_fd,
                                 &err_fd);
    if (rc != 0) {
        d2_spawn_failed_record(sl, uid, gen);
        return false;
    }
    firc_admit_result_t ares;
    if (firc_admit_launch_spawned(s->admit, uid, gen, pid, &ares) != FIRC_OK) {
        d2_kill_and_wait(pid);
        d2_spawn_failed_record(sl, uid, gen);
        close(in_fd);
        close(out_fd);
        close(err_fd);
        (void)snprintf(tx->fail_kind, sizeof tx->fail_kind, "%s", "other");
        (void)snprintf(tx->fail_why, sizeof tx->fail_why, "%s", "Desync2 overlap launch spawn bookkeeping failed");
        return false;
    }
    bool watch_ok = firc_loop_add_fd(s->loop, out_fd, EPOLLIN, d2new_out_cb, &sl->d2new) == FIRC_OK &&
                    firc_loop_add_fd(s->loop, err_fd, EPOLLIN, d2new_err_cb, &sl->d2new) == FIRC_OK &&
                    firc_loop_add_fd(s->loop, in_fd, 0, d2new_in_cb, &sl->d2new) == FIRC_OK;
    if (!watch_ok) {
        d2_kill_and_wait(pid);
        d2_confirm_reaped_record(sl, uid, gen, pid);
        firc_loop_del_fd(s->loop, out_fd);
        firc_loop_del_fd(s->loop, err_fd);
        firc_loop_del_fd(s->loop, in_fd);
        close(in_fd);
        close(out_fd);
        close(err_fd);
        (void)snprintf(tx->fail_kind, sizeof tx->fail_kind, "%s", "other");
        (void)snprintf(tx->fail_why, sizeof tx->fail_why, "%s", "cannot watch the Desync2 overlap child");
        return false;
    }
    d2new_init(&sl->d2new, sl);
    sl->d2new.active = true;
    sl->d2new.pid = pid;
    sl->d2new.in_fd = in_fd;
    sl->d2new.out_fd = out_fd;
    sl->d2new.err_fd = err_fd;
    sl->d2new.uid = uid;
    sl->d2new.gen = gen;
    sl->d2new.handle_gen = firc_tunsnap_handle_generation(handle);
    sl->d2new.record_live = true;
    sl->d2new.spawn_recorded = true;
    bool pauto = policy_auto_strategy(strategy);
    sl->d2new.policy_auto = pauto;
    sl->d2new.mode = pauto ? FIRC_STRATEGY_AUTO : FIRC_STRATEGY_MANUAL;
    (void)snprintf(sl->d2new.strategy, sizeof sl->d2new.strategy, "%s", strategy != NULL ? strategy : "");
    (void)snprintf(sl->d2new.dev, sizeof sl->d2new.dev, "%s", dev);
    sl->d2new.mark = mark;
    sl->d2new.dfb_mark = dfb;
    sl->d2new.started_ms = now_ms();
    d2new_start_arm(sl, &sl->d2new);
    return true;
}

static __attribute__((noinline)) bool d2_acquire_plan_checked(slot_t *sl, size_t reserve_bytes)
{
    firc_tunsup_t *s = sl->s;
    d2_tx_t *tx = &sl->d2tx;
    firc_admit_plan_t plan;
    memset(&plan, 0, sizeof plan);
    firc_err_t pr = firc_admit_plan_restart(s->admit, sl->cfg.id, 0, reserve_bytes, &plan);
    if (pr != FIRC_OK) {
        d2_fill_refusal_defaults(sl, &plan.refusal, NULL, pr);
        (void)snprintf(tx->fail_kind, sizeof tx->fail_kind, "%s", d2_kind_for_refusal(plan.refusal.kind));
        d2_set_why_from_refusal(tx->fail_why, sizeof tx->fail_why, "launch admission refused", &plan.refusal);
        return false;
    }
    return true;
}

static __attribute__((noinline)) bool d2_acquire_spawn_primary(slot_t *sl, uint64_t ticket,
                                                               firc_tunsnap_handle_t *handle, uint64_t handle_gen,
                                                               const firc_snapshot_reserve_t *est,
                                                               const char *strategy, const char *dev,
                                                               uint32_t mark, uint32_t dfb,
                                                               firc_admit_role_t role, firc_admit_branch_t branch)
{
    (void)handle_gen;
    firc_tunsup_t *s = sl->s;
    d2_tx_t *tx = &sl->d2tx;
    if (!d2_acquire_plan_checked(sl, est->resident_bytes)) {
        return false;
    }
    firc_admit_launch_req_t req;
    memset(&req, 0, sizeof req);
    (void)snprintf(req.tunnel_id, sizeof req.tunnel_id, "%s", sl->cfg.id);
    req.role = role;
    req.estimate = *est;
    req.handle = handle;
    req.gate_ticket = ticket;
    req.restart_old_uid = 0;
    firc_admit_result_t ares;
    firc_err_t ar = firc_admit_launch_acquire(s->admit, &req, &ares);
    if (ar != FIRC_OK) {
        d2_fill_refusal_defaults(sl, &ares.refusal, &ares, ar);
        if (ares.refusal.ledger.budget_bytes == 0) {
            ares.refusal.ledger = ares.ledger;
        }
        (void)snprintf(tx->fail_kind, sizeof tx->fail_kind, "%s", d2_kind_for_refusal(ares.refusal.kind));
        d2_set_why_from_refusal(tx->fail_why, sizeof tx->fail_why, "launch admission refused", &ares.refusal);
        return false;
    }
    tx->gate_owned = false;
    tx->temp_active = false;
    tx->gate_ticket = 0;
    d2_tx_drop_pending_handle(sl);
    tx->phase = D2_TX_NEW_PRIMARY;
    tx->role = role;
    tx->branch = branch;
    if (!d2_spawn_primary(sl, strategy, dev, mark, dfb, handle, est, ares.uid, ares.generation, role)) {
        return false;
    }
    return true;
}

static bool d2_promote_secondary(slot_t *sl)
{
    firc_tunsup_t *s = sl->s;
    d2_new_t *n = &sl->d2new;
    d2_tx_t *tx = &sl->d2tx;
    if (!n->active || n->pid <= 0 || !n->prepared || n->failed || n->terminating || sl->pid > 0) {
        return false;
    }
    if (n->out_fd < 0 || n->err_fd < 0 || n->in_fd < 0) {
        pid_t pid = n->pid;
        uint64_t uid = n->uid;
        uint64_t gen = n->gen;
        bool rl = n->record_live;
        d2_kill_and_wait(pid);
        if (rl && uid != 0) {
            d2_confirm_reaped_record(sl, uid, gen, pid);
        }
        n->pid = 0;
        d2new_clear(n);
        (void)snprintf(tx->fail_kind, sizeof tx->fail_kind, "%s", "other");
        (void)snprintf(tx->fail_why, sizeof tx->fail_why, "%s", "Desync2 overlap child has no pipes to promote");
        d2_after_new_launch_failure_fields(sl, "other", tx->fail_why);
        return false;
    }
    (void)firc_loop_del_fd(s->loop, n->out_fd);
    (void)firc_loop_del_fd(s->loop, n->err_fd);
    (void)firc_loop_del_fd(s->loop, n->in_fd);
    bool watch_ok = firc_loop_add_fd(s->loop, n->out_fd, EPOLLIN, out_cb, sl) == FIRC_OK &&
                    firc_loop_add_fd(s->loop, n->err_fd, EPOLLIN, err_cb, sl) == FIRC_OK &&
                    firc_loop_add_fd(s->loop, n->in_fd, 0, in_cb, sl) == FIRC_OK;
    if (!watch_ok) {
        pid_t bad_pid = n->pid;
        uint64_t uid = n->uid;
        uint64_t gen = n->gen;
        bool rl = n->record_live;
        d2_kill_and_wait(bad_pid);
        if (rl && uid != 0) {
            d2_confirm_reaped_record(sl, uid, gen, bad_pid);
        }
        n->pid = 0;
        d2new_clear(n);
        (void)snprintf(tx->fail_kind, sizeof tx->fail_kind, "%s", "other");
        (void)snprintf(tx->fail_why, sizeof tx->fail_why, "%s", "cannot watch the promoted Desync2 child");
        d2_after_new_launch_failure_fields(sl, "other", tx->fail_why);
        return false;
    }
    drop_timer(s, &n->start_timer);
    drop_timer(s, &n->reap_timer);
    drop_timer(s, &n->kill_timer);
    sl->pid = n->pid;
    sl->in_fd = n->in_fd;
    sl->out_fd = n->out_fd;
    sl->err_fd = n->err_fd;
    sl->in_buf = n->in_buf;
    sl->in_len = n->in_len;
    sl->in_off = n->in_off;
    sl->out_lines = n->out_lines;
    sl->err_lines = n->err_lines;
    sl->warned_drop_out = n->warned_drop_out;
    sl->warned_drop_err = n->warned_drop_err;
    sl->warned_bad = false;
    sl->terminating = false;
    sl->ready = false;
    sl->acks = 0;
    sl->kill_timer = 0;
    sl->reap_timer = 0;
    sl->ack_timer = 0;
    sl->started_ms = n->started_ms;
    sl->run_dev[0] = 0;
    (void)snprintf(sl->run_dev, sizeof sl->run_dev, "%s", n->dev);
    sl->run_mark = n->mark;
    sl->run_dfb_mark = n->dfb_mark;
    sl->run_strategy_mode = n->mode;
    (void)snprintf(sl->run_strategy, sizeof sl->run_strategy, "%s", n->strategy);
    sl->run_cfg_known = true;
    sl->rejected = false;
    sl->run_d2 = true;
    policy_clear_cancel(sl);
    slot_policy_state_clear(sl);
    if (n->policy_state[0] != 0) {
        (void)snprintf(sl->st.policy_state, sizeof sl->st.policy_state, "%s", n->policy_state);
        (void)snprintf(sl->st.policy_error, sizeof sl->st.policy_error, "%s", n->policy_error);
        sl->st.has_policy_durable_gen = n->policy_has_durable_gen;
        sl->st.policy_durable_gen = n->policy_durable_gen;
    }
    sl->run_policy_auto = n->policy_auto;
    sl->d2_uid = n->uid;
    sl->d2_gen = n->gen;
    sl->d2_handle_gen = n->handle_gen;
    sl->d2_pid = n->pid;
    sl->d2_prepared = true;
    sl->d2_start_sent = false;
    sl->d2_bad_config = false;
    sl->d2_bad_kind[0] = 0;
    sl->d2_bad_why[0] = 0;
    sl->d2_timeout = false;
    sl->d2_fail_recorded = false;
    sl->d2_fail_kind[0] = 0;
    sl->d2_fail_why[0] = 0;
    sl->d2_rollback_launch = tx->role == FIRC_ADMIT_ROLE_ROLLBACK;
    d2new_init(n, sl);
    tx->phase = D2_TX_NEW_PRIMARY;
    tx->old_reaped = true;
    tx->old_record_confirmed = true;
    tx->gate_owned = false;
    tx->temp_active = false;
    tx->gate_ticket = 0;
    d2_tx_drop_pending_handle(sl);
    sl->st.n_active = 0;
    sl->st.why[0] = 0;
    d2_arm_launch_timer(sl);
    if (!d2_send_start_primary(sl)) {
        d2_note_supervisor_fail(sl, "admission", "cannot deliver d2start to the Desync2 child");
        if (sl->pid > 0 && !sl->terminating) {
            terminate(sl);
        }
    }
    set_status(sl, FIRC_TUN_ST_STARTING);
    return true;
}

static void d2_schedule_rollback(slot_t *sl)
{
    firc_tunsup_t *s = sl->s;
    d2_tx_t *tx = &sl->d2tx;
    if (sl->gone || s->stopped) {
        if (sl->gone) {
            if (d2_try_finish_gone(sl)) {
                return;
            }
        }
        return;
    }
    if (sl->pid > 0) {
        return;
    }
    if (tx->phase == D2_TX_NONE) {
        memset(tx, 0, sizeof *tx);
        tx->branch = FIRC_ADMIT_BRANCH_OVERLAP;
        tx->old_reaped = true;
    }
    if (tx->rollback_attempted) {
        char kbuf[16];
        char wbuf[160];
        (void)snprintf(kbuf, sizeof kbuf, "%s", tx->fail_kind[0] ? tx->fail_kind : "other");
        (void)snprintf(wbuf, sizeof wbuf, "%s", tx->fail_why[0] ? tx->fail_why : "Desync2 rollback failed");
        d2_tx_clear(sl);
        d2_final_failure(sl, kbuf, wbuf);
        return;
    }
    if (!sl->d2_lg_valid) {
        char wbuf[160];
        (void)snprintf(wbuf, sizeof wbuf, "%s",
                       tx->fail_why[0] ? tx->fail_why : "last-good snapshot is unavailable for rollback");
        d2_tx_clear(sl);
        d2_final_failure(sl, "other", wbuf);
        return;
    }
    tx->rollback_attempted = true;
    tx->role = FIRC_ADMIT_ROLE_ROLLBACK;
    if (sl->d2new.active) {
        if (sl->d2new.pid > 0) {
            return;
        }
        d2new_clear(&sl->d2new);
    }
    d2_tx_release_unbound_gate(sl);
    d2_tx_drop_pending_handle(sl);
    drop_timer(s, &tx->timer);
    sl->terminating = false;
    sl->ready = false;
    sl->st.n_active = 0;
    sl->st.why[0] = 0;
    set_status(sl, FIRC_TUN_ST_STARTING);
    uint64_t now = (uint64_t)now_ms();
    firc_admit_result_t gres;
    firc_err_t gr = firc_admit_gate_acquire(s->admit, now, s->d2_gate_wait_ms, &gres);
    if (gr == FIRC_OK && gres.gate_status == FIRC_ADMIT_GATE_ACQUIRED) {
        tx->gate_owned = true;
        tx->gate_ticket = gres.gate_ticket;
        d2_rollback_with_gate(sl, gres.gate_ticket);
        return;
    }
    if (gr == FIRC_OK && gres.gate_status == FIRC_ADMIT_GATE_WAITING) {
        tx->phase = D2_TX_GATE_WAIT;
        tx->pending_is_rollback = true;
        tx->gate_waiting = true;
        tx->gate_ticket = gres.gate_ticket;
        tx->gate_wait_ms = gres.retry_ms;
        tx->gate_deadline_ms = now + (uint64_t)gres.retry_ms;
        d2_tx_arm(sl, 10);
        return;
    }
    d2_fill_refusal_defaults(sl, &gres.refusal, &gres, gr);
    char kbuf[16];
    char wbuf[160];
    (void)snprintf(kbuf, sizeof kbuf, "%s", d2_kind_for_refusal(gres.refusal.kind));
    d2_set_why_from_refusal(wbuf, sizeof wbuf, "Desync2 rollback admission refused", &gres.refusal);
    d2_tx_clear(sl);
    d2_final_failure(sl, kbuf, wbuf);
}

static void d2_rollback_with_gate(slot_t *sl, uint64_t ticket)
{
    firc_tunsup_t *s = sl->s;
    d2_tx_t *tx = &sl->d2tx;
    tx->gate_owned = true;
    tx->gate_ticket = ticket;
    if (sl->gone || s->stopped || !sl->cfg.enable) {
        d2_tx_release_unbound_gate(sl);
        bool gone = sl->gone;
        d2_tx_clear(sl);
        if (gone) {
            (void)d2_try_finish_gone(sl);
        }
        return;
    }
    firc_admit_last_good_t lg;
    memset(&lg, 0, sizeof lg);
    if (!sl->d2_lg_valid || !firc_admit_last_good_get(s->admit, sl->cfg.id, &lg) || !lg.present || lg.handle == NULL) {
        d2_tx_release_unbound_gate(sl);
        d2_tx_clear(sl);
        d2_final_failure(sl, "other", "last-good snapshot is unavailable for rollback");
        return;
    }
    const char *rb_id = sl->d2_lg_strategy;
    if (!sl->d2_lg_policy) {
        if (rb_id[0] == 0) {
            d2_tx_release_unbound_gate(sl);
            d2_tx_clear(sl);
            d2_final_failure(sl, "other", "last-good strategy id is unavailable for rollback");
            return;
        }
        /* Rollback uses the immutable last-good handle bytes and stored ID captured
           when old became ready; the current host snapshot may already be a newer
           generation that no longer contains the previous ID. */
        if (strncmp(rb_id, FIRC_STRATEGY_ID_PREFIX_D2, 3) != 0 || strlen(rb_id) != FIRC_STRATEGY_ID_LEN) {
            d2_tx_release_unbound_gate(sl);
            d2_tx_clear(sl);
            d2_final_failure(sl, "other", "last-good strategy id is invalid for rollback");
            return;
        }
    } else if (rb_id[0] != 0) {
        d2_tx_release_unbound_gate(sl);
        d2_tx_clear(sl);
        d2_final_failure(sl, "other", "policy-mode last-good launch state is invalid for rollback");
        return;
    }
    char rb_dev[16];
    (void)snprintf(rb_dev, sizeof rb_dev, "%s", sl->d2_lg_dev[0] != 0 ? sl->d2_lg_dev : sl->cfg.device);
    firc_tunsnap_handle_t *held = NULL;
    firc_strategy_error_t serr;
    firc_strategy_error_clear(&serr);
    firc_err_t rr = firc_tunsnap_cache_retain(s->snap_cache, lg.handle, lg.handle_generation, &held, &serr);
    if (rr != FIRC_OK || held == NULL) {
        d2_tx_release_unbound_gate(sl);
        d2_tx_clear(sl);
        char wbuf[160];
        (void)snprintf(wbuf, sizeof wbuf, "rollback snapshot retain failed: %.110s",
                       serr.why[0] != 0 ? serr.why : "cache refused");
        d2_final_failure(sl, "admission", wbuf);
        return;
    }
    uint64_t hgen = firc_tunsnap_handle_generation(held);
    size_t len = 0;
    const uint8_t *bytes = firc_tunsnap_handle_bytes(held, &len);
    firc_snapshot_reserve_t est;
    memset(&est, 0, sizeof est);
    firc_strategy_error_clear(&serr);
    firc_err_t er = bytes == NULL ? FIRC_ERR_INVAL : firc_strategy_snapshot_estimate(bytes, len, &est, &serr);
    if (bytes == NULL) {
        firc_strategy_error_set(&serr, FIRC_STRATEGY_ERROR_OTHER, "snapshot", "snapshot bytes are unavailable");
    }
    if (er != FIRC_OK) {
        char kbuf[16];
        char wbuf[160];
        (void)snprintf(kbuf, sizeof kbuf, "%s",
                       serr.kind == FIRC_STRATEGY_ERROR_SET_LIMIT ? "set_limit"
                       : serr.kind == FIRC_STRATEGY_ERROR_DOC_LIMIT ? "doc_limit" : "other");
        (void)snprintf(wbuf, sizeof wbuf, "rollback snapshot estimate refused: %.110s",
                       serr.why[0] != 0 ? serr.why : "invalid snapshot");
        d2_cache_release_quiet(s, held, hgen);
        d2_tx_release_unbound_gate(sl);
        d2_tx_clear(sl);
        d2_final_failure(sl, kbuf, wbuf);
        return;
    }
    firc_admit_result_t res;
    memset(&res, 0, sizeof res);
    if (firc_admit_check_grant(&est, est.resident_bytes, &res.refusal) != FIRC_OK) {
        d2_cache_release_quiet(s, held, hgen);
        d2_fill_refusal_defaults(sl, &res.refusal, NULL, FIRC_ERR_LIMIT);
        d2_tx_release_unbound_gate(sl);
        d2_tx_clear(sl);
        char kbuf[16];
        char wbuf[160];
        (void)snprintf(kbuf, sizeof kbuf, "%s", d2_kind_for_refusal(res.refusal.kind));
        d2_set_why_from_refusal(wbuf, sizeof wbuf, "rollback grant refused", &res.refusal);
        d2_final_failure(sl, kbuf, wbuf);
        return;
    }
    firc_err_t tr = firc_admit_temp_enter(s->admit, ticket, len, est.resident_bytes, est.resident_bytes, &res);
    if (tr != FIRC_OK) {
        d2_fill_refusal_defaults(sl, &res.refusal, &res, tr);
        d2_cache_release_quiet(s, held, hgen);
        d2_tx_release_unbound_gate(sl);
        d2_tx_clear(sl);
        char kbuf[16];
        char wbuf[160];
        (void)snprintf(kbuf, sizeof kbuf, "%s", d2_kind_for_refusal(res.refusal.kind));
        d2_set_why_from_refusal(wbuf, sizeof wbuf, "rollback temporary budget refused", &res.refusal);
        d2_final_failure(sl, kbuf, wbuf);
        return;
    }
    tx->pending_handle = held;
    tx->pending_handle_gen = hgen;
    tx->pending_est = est;
    tx->pending_strategy[0] = 0;
    (void)snprintf(tx->pending_strategy, sizeof tx->pending_strategy, "%s", rb_id);
    tx->pending_dev[0] = 0;
    (void)snprintf(tx->pending_dev, sizeof tx->pending_dev, "%s", rb_dev);
    tx->pending_mark = sl->d2_lg_mark;
    tx->pending_dfb = sl->d2_lg_dfb;
    tx->temp_active = true;
    tx->gate_owned = true;
    tx->gate_ticket = ticket;
    if (!d2_acquire_spawn_primary(sl, ticket, held, hgen, &est, rb_id, rb_dev, sl->d2_lg_mark, sl->d2_lg_dfb,
                                  FIRC_ADMIT_ROLE_ROLLBACK, tx->branch)) {
        char kbuf[16];
        char wbuf[160];
        (void)snprintf(kbuf, sizeof kbuf, "%s", tx->fail_kind[0] ? tx->fail_kind : "other");
        (void)snprintf(wbuf, sizeof wbuf, "%s", tx->fail_why[0] ? tx->fail_why : "Desync2 rollback failed");
        d2_after_new_launch_failure_fields(sl, kbuf, wbuf);
    }
}

static bool d2_own_old_primary_live(const slot_t *sl)
{
    return sl->pid > 0 || sl->d2_uid != 0 || (sl->d2new.active && sl->d2new.pid > 0);
}

static void d2_surface_refusal(slot_t *sl, const char *prefix, const firc_admit_refusal_t *ref)
{
    if (sl->pid > 0) {
        d2_set_refusal_old(sl, prefix, ref);
        return;
    }
    char wbuf[FIRC_ADMIT_WHY_MAX];
    d2_set_why_from_refusal(wbuf, sizeof wbuf, prefix, ref);
    d2_final_failure(sl, d2_kind_for_refusal(ref->kind), wbuf);
}

static __attribute__((noinline)) bool d2_snapshot_prepare_checked(slot_t *sl, uint64_t ticket,
                                                                  firc_tunsnap_handle_t **out_handle,
                                                                  uint64_t *out_hgen,
                                                                  firc_snapshot_reserve_t *out_est)
{
    firc_tunsup_t *s = sl->s;
    *out_handle = NULL;
    *out_hgen = 0;
    memset(out_est, 0, sizeof *out_est);
    firc_admit_result_t res;
    memset(&res, 0, sizeof res);
    if (s->strategy_host == NULL) {
        res.refusal.kind = FIRC_ADMIT_REFUSE_ADMISSION;
        (void)snprintf(res.refusal.code, sizeof res.refusal.code, "%s", "snapshot_unavailable");
        (void)snprintf(res.refusal.why, sizeof res.refusal.why, "%s",
                       "snapshot host serialized bytes are not available");
        firc_admit_ledger_snapshot(s->admit, &res.refusal.ledger);
        res.refusal.budget_bytes = FIRC_ADMIT_REGISTRY_BUDGET;
        res.refusal.total_reserved_bytes = res.refusal.ledger.total_reserved_bytes;
        res.refusal.free_bytes = res.refusal.ledger.free_bytes;
        d2_gate_release_quiet(s, ticket);
        d2_surface_refusal(sl, "Desync2 launch refused", &res.refusal);
        return false;
    }
    firc_tunsnap_handle_t *handle = NULL;
    firc_strategy_error_t serr;
    firc_strategy_error_clear(&serr);
    firc_err_t hr = firc_tunsnap_cache_acquire_host(s->snap_cache, s->strategy_host, &handle, &serr);
    if (hr != FIRC_OK || handle == NULL) {
        memset(&res, 0, sizeof res);
        firc_admit_refusal_from_strategy_error(s->admit, &serr, &res.refusal);
        firc_admit_ledger_snapshot(s->admit, &res.refusal.ledger);
        res.refusal.budget_bytes = FIRC_ADMIT_REGISTRY_BUDGET;
        res.refusal.total_reserved_bytes = res.refusal.ledger.total_reserved_bytes;
        res.refusal.free_bytes = res.refusal.ledger.free_bytes;
        d2_gate_release_quiet(s, ticket);
        d2_surface_refusal(sl, "Desync2 snapshot refused", &res.refusal);
        return false;
    }
    uint64_t hgen = firc_tunsnap_handle_generation(handle);
    size_t len = 0;
    const uint8_t *bytes = firc_tunsnap_handle_bytes(handle, &len);
    memset(&res, 0, sizeof res);
    firc_strategy_error_clear(&serr);
    firc_err_t er = bytes == NULL ? FIRC_ERR_INVAL : firc_strategy_snapshot_estimate(bytes, len, out_est, &serr);
    if (bytes == NULL) {
        firc_strategy_error_set(&serr, FIRC_STRATEGY_ERROR_OTHER, "snapshot", "snapshot bytes are unavailable");
    }
    if (er != FIRC_OK) {
        firc_admit_refusal_from_strategy_error(s->admit, &serr, &res.refusal);
        firc_admit_ledger_snapshot(s->admit, &res.refusal.ledger);
        res.refusal.budget_bytes = FIRC_ADMIT_REGISTRY_BUDGET;
        res.refusal.total_reserved_bytes = res.refusal.ledger.total_reserved_bytes;
        res.refusal.free_bytes = res.refusal.ledger.free_bytes;
        d2_cache_release_quiet(s, handle, hgen);
        d2_gate_release_quiet(s, ticket);
        d2_surface_refusal(sl, "Desync2 snapshot refused", &res.refusal);
        return false;
    }
    if (firc_admit_check_grant(out_est, out_est->resident_bytes, &res.refusal) != FIRC_OK) {
        d2_fill_refusal_defaults(sl, &res.refusal, NULL, FIRC_ERR_LIMIT);
        d2_cache_release_quiet(s, handle, hgen);
        d2_gate_release_quiet(s, ticket);
        d2_surface_refusal(sl, "Desync2 snapshot refused", &res.refusal);
        return false;
    }
    firc_err_t tr = firc_admit_temp_enter(s->admit, ticket, len, out_est->resident_bytes,
                                          out_est->resident_bytes, &res);
    if (tr != FIRC_OK) {
        d2_fill_refusal_defaults(sl, &res.refusal, &res, tr);
        d2_cache_release_quiet(s, handle, hgen);
        d2_gate_release_quiet(s, ticket);
        d2_surface_refusal(sl, "Desync2 launch refused", &res.refusal);
        return false;
    }
    *out_handle = handle;
    *out_hgen = hgen;
    return true;
}

static __attribute__((noinline)) bool d2_plan_restart_checked(slot_t *sl, uint64_t old_uid, size_t reserve_bytes,
                                                              uint64_t ticket, firc_tunsnap_handle_t *handle,
                                                              uint64_t hgen, const char *prefix,
                                                              firc_admit_branch_t *out_branch)
{
    firc_tunsup_t *s = sl->s;
    firc_admit_plan_t plan;
    memset(&plan, 0, sizeof plan);
    firc_err_t pr = firc_admit_plan_restart(s->admit, sl->cfg.id, old_uid, reserve_bytes, &plan);
    if (out_branch != NULL) {
        *out_branch = plan.branch;
    }
    if (pr != FIRC_OK) {
        d2_fill_refusal_defaults(sl, &plan.refusal, NULL, pr);
        d2_release_ticket_temp_handle(sl, ticket, handle, hgen);
        d2_surface_refusal(sl, prefix, &plan.refusal);
        return false;
    }
    return true;
}

static __attribute__((noinline)) void d2_launch_overlap(slot_t *sl, uint64_t ticket,
                                                        firc_tunsnap_handle_t *handle, uint64_t hgen,
                                                        const firc_snapshot_reserve_t *est, uint64_t old_uid,
                                                        uint64_t old_gen, pid_t old_pid)
{
    firc_tunsup_t *s = sl->s;
    d2_tx_t *tx = &sl->d2tx;
    const firc_tunnel_t *t = &sl->cfg;
    memset(tx, 0, sizeof *tx);
    tx->branch = FIRC_ADMIT_BRANCH_OVERLAP;
    tx->role = FIRC_ADMIT_ROLE_NEW;
    tx->old_uid = old_uid;
    tx->old_gen = old_gen;
    tx->old_pid = old_pid;
    tx->old_reaped = sl->pid <= 0;
    tx->old_ready_at_start = true;
    tx->gate_owned = true;
    tx->temp_active = true;
    tx->gate_ticket = ticket;
    tx->pending_handle = handle;
    tx->pending_handle_gen = hgen;
    tx->pending_est = *est;
    (void)snprintf(tx->pending_strategy, sizeof tx->pending_strategy, "%s", d2_cfg_strategy(t));
    (void)snprintf(tx->pending_dev, sizeof tx->pending_dev, "%s", t->device);
    tx->pending_mark = sl->mark;
    tx->pending_dfb = sl->dfb_mark;
    firc_admit_launch_req_t req;
    memset(&req, 0, sizeof req);
    (void)snprintf(req.tunnel_id, sizeof req.tunnel_id, "%s", t->id);
    req.role = FIRC_ADMIT_ROLE_NEW;
    req.estimate = *est;
    req.handle = handle;
    req.gate_ticket = ticket;
    req.restart_old_uid = old_uid;
    firc_admit_result_t ares;
    firc_err_t ar = firc_admit_launch_acquire(s->admit, &req, &ares);
    if (ar != FIRC_OK) {
        d2_fill_refusal_defaults(sl, &ares.refusal, &ares, ar);
        if (ares.refusal.ledger.budget_bytes == 0) {
            ares.refusal.ledger = ares.ledger;
        }
        char wbuf[FIRC_ADMIT_WHY_MAX];
        d2_set_why_from_refusal(wbuf, sizeof wbuf, "Desync2 overlap launch refused", &ares.refusal);
        d2_tx_clear(sl);
        if (sl->pid > 0) {
            (void)snprintf(sl->st.why, sizeof sl->st.why, "%.*s", (int)sizeof sl->st.why - 1, wbuf);
            firc_log_from(FIRC_LOG_ERROR, t->device, "%s", wbuf);
        } else {
            sl->rejected = true;
            sl->deferred = false;
            sl->st.n_active = 0;
            (void)snprintf(sl->st.why, sizeof sl->st.why, "%.*s", (int)sizeof sl->st.why - 1, wbuf);
            firc_log_from(FIRC_LOG_ERROR, t->device, "%s", wbuf);
            set_status(sl, FIRC_TUN_ST_BAD_CONFIG);
        }
        return;
    }
    tx->gate_owned = false;
    tx->temp_active = false;
    tx->gate_ticket = 0;
    d2_tx_drop_pending_handle(sl);
    tx->phase = D2_TX_NEW_SECONDARY;
    if (!d2_spawn_secondary(sl, d2_cfg_strategy(t), t->device, sl->mark, sl->dfb_mark, handle, est, ares.uid,
                            ares.generation)) {
        char wbuf[160];
        (void)snprintf(wbuf, sizeof wbuf, "%s",
                       tx->fail_why[0] != 0 ? tx->fail_why : "Desync2 overlap launch failed before handoff");
        d2_tx_clear(sl);
        if (sl->pid > 0) {
            (void)snprintf(sl->st.why, sizeof sl->st.why, "%.*s", (int)sizeof sl->st.why - 1, wbuf);
            firc_log_from(FIRC_LOG_ERROR, t->device, "%s", wbuf);
        } else {
            d2_final_failure(sl, "other", wbuf);
        }
        return;
    }
}

static void d2_launch_with_gate(slot_t *sl, uint64_t ticket)
{
    firc_tunsup_t *s = sl->s;
    if (sl->d2tx.phase == D2_TX_GATE_WAIT) {
        memset(&sl->d2tx, 0, sizeof sl->d2tx);
    }
    if (sl->gone || s->stopped) {
        d2_gate_release_quiet(s, ticket);
        if (sl->gone) {
            (void)d2_try_finish_gone(sl);
        }
        return;
    }
    if (!sl->cfg.enable) {
        d2_gate_release_quiet(s, ticket);
        return;
    }
    const firc_tunnel_t *t = &sl->cfg;
    if (t->strategy_mode == FIRC_STRATEGY_MANUAL) {
        firc_tunnel_strategy_t strat;
        char why[sizeof sl->st.why];
        memset(&strat, 0, sizeof strat);
        why[0] = 0;
        firc_err_t serr_strat = firc_tunnel_strategy_check(t, s->strategies, &strat, why, sizeof why);
        if (serr_strat != FIRC_OK || strat.engine != FIRC_ENGINE_DESYNC2) {
            d2_gate_release_quiet(s, ticket);
            const char *text = why[0] != 0 ? why : "invalid strategy";
            if (sl->pid > 0) {
                (void)snprintf(sl->st.why, sizeof sl->st.why, "%s", text);
                firc_log_from(FIRC_LOG_ERROR, t->device, "strategy refused, not started: %s", text);
            } else {
                d2_final_failure(sl, "other", text);
            }
            return;
        }
    } else if (!policy_auto_cfg(t)) {
        /* Policy-mode Auto needs no strategy ID, but the non-production switch must still be on. */
        d2_gate_release_quiet(s, ticket);
        const char *text = "policy-mode Auto is disabled";
        if (sl->pid > 0) {
            (void)snprintf(sl->st.why, sizeof sl->st.why, "%.*s", (int)sizeof sl->st.why - 1, text);
            firc_log_from(FIRC_LOG_ERROR, t->device, "launch refused: %s", text);
        } else {
            d2_final_failure(sl, "other", text);
        }
        return;
    }
    firc_tunsnap_handle_t *handle = NULL;
    uint64_t hgen = 0;
    firc_snapshot_reserve_t est;
    if (!d2_snapshot_prepare_checked(sl, ticket, &handle, &hgen, &est)) {
        return;
    }
    uint64_t old_uid = sl->d2_uid;
    uint64_t old_gen = sl->d2_gen;
    pid_t old_pid = sl->pid;
    bool old_d2 = old_uid != 0;
    firc_admit_record_t oldrec;
    memset(&oldrec, 0, sizeof oldrec);
    bool have_oldrec = old_d2 && firc_admit_record_get(s->admit, old_uid, &oldrec);
    bool old_is_ready = have_oldrec && oldrec.state == FIRC_ADMIT_STATE_READY;
    if (old_d2) {
        firc_admit_branch_t branch = FIRC_ADMIT_BRANCH_REFUSED;
        if (!d2_plan_restart_checked(sl, old_uid, est.resident_bytes, ticket, handle, hgen,
                                     "Desync2 restart refused", &branch)) {
            return;
        }
        if (branch == FIRC_ADMIT_BRANCH_OVERLAP && !old_is_ready) {
            branch = FIRC_ADMIT_BRANCH_STOP_REAP_FIRST;
        }
        if (branch == FIRC_ADMIT_BRANCH_OVERLAP) {
            d2_launch_overlap(sl, ticket, handle, hgen, &est, old_uid, old_gen, old_pid);
            return;
        }
        d2_tx_t *tx = &sl->d2tx;
        memset(tx, 0, sizeof *tx);
        tx->phase = D2_TX_STOP_FIRST_WAIT;
        tx->branch = FIRC_ADMIT_BRANCH_STOP_REAP_FIRST;
        tx->role = FIRC_ADMIT_ROLE_NEW;
        tx->old_uid = old_uid;
        tx->old_gen = old_gen;
        tx->old_pid = old_pid;
        tx->old_legacy = false;
        tx->old_reaped = false;
        tx->gate_owned = true;
        tx->temp_active = true;
        tx->gate_ticket = ticket;
        tx->pending_handle = handle;
        tx->pending_handle_gen = hgen;
        tx->pending_est = est;
        (void)snprintf(tx->pending_strategy, sizeof tx->pending_strategy, "%s", d2_cfg_strategy(t));
        (void)snprintf(tx->pending_dev, sizeof tx->pending_dev, "%s", t->device);
        tx->pending_mark = sl->mark;
        tx->pending_dfb = sl->dfb_mark;
        d2_tx_arm(sl, d2_old_reap_timeout_ms(sl));
        tx->old_stop_requested = true;
        if (sl->pid > 0) {
            terminate(sl);
        }
        return;
    }
    if (old_pid > 0) {
        if (!d2_plan_restart_checked(sl, 0, est.resident_bytes, ticket, handle, hgen,
                                     "Desync2 launch refused", NULL)) {
            return;
        }
        d2_tx_t *tx = &sl->d2tx;
        memset(tx, 0, sizeof *tx);
        tx->phase = D2_TX_STOP_FIRST_WAIT;
        tx->branch = FIRC_ADMIT_BRANCH_FRESH;
        tx->role = FIRC_ADMIT_ROLE_NEW;
        tx->old_uid = 0;
        tx->old_gen = 0;
        tx->old_pid = old_pid;
        tx->old_legacy = true;
        tx->old_reaped = false;
        tx->gate_owned = true;
        tx->temp_active = true;
        tx->gate_ticket = ticket;
        tx->pending_handle = handle;
        tx->pending_handle_gen = hgen;
        tx->pending_est = est;
        (void)snprintf(tx->pending_strategy, sizeof tx->pending_strategy, "%s", d2_cfg_strategy(t));
        (void)snprintf(tx->pending_dev, sizeof tx->pending_dev, "%s", t->device);
        tx->pending_mark = sl->mark;
        tx->pending_dfb = sl->dfb_mark;
        d2_tx_arm(sl, d2_old_reap_timeout_ms(sl));
        tx->old_stop_requested = true;
        terminate(sl);
        return;
    }
    if (!d2_plan_restart_checked(sl, 0, est.resident_bytes, ticket, handle, hgen,
                                 "Desync2 launch refused", NULL)) {
        return;
    }
    d2_tx_t *tx = &sl->d2tx;
    memset(tx, 0, sizeof *tx);
    tx->phase = D2_TX_NEW_PRIMARY;
    tx->branch = FIRC_ADMIT_BRANCH_FRESH;
    tx->role = FIRC_ADMIT_ROLE_NEW;
    tx->old_reaped = true;
    tx->gate_owned = true;
    tx->temp_active = true;
    tx->gate_ticket = ticket;
    tx->pending_handle = handle;
    tx->pending_handle_gen = hgen;
    tx->pending_est = est;
    (void)snprintf(tx->pending_strategy, sizeof tx->pending_strategy, "%s", d2_cfg_strategy(t));
    (void)snprintf(tx->pending_dev, sizeof tx->pending_dev, "%s", t->device);
    tx->pending_mark = sl->mark;
    tx->pending_dfb = sl->dfb_mark;
    if (!d2_acquire_spawn_primary(sl, ticket, handle, hgen, &est, d2_cfg_strategy(t), t->device, sl->mark, sl->dfb_mark,
                                  FIRC_ADMIT_ROLE_NEW, FIRC_ADMIT_BRANCH_FRESH)) {
        char kbuf[16];
        char wbuf[160];
        (void)snprintf(kbuf, sizeof kbuf, "%s", tx->fail_kind[0] ? tx->fail_kind : "other");
        (void)snprintf(wbuf, sizeof wbuf, "%s", tx->fail_why[0] ? tx->fail_why : "Desync2 launch failed");
        d2_after_new_launch_failure_fields(sl, kbuf, wbuf);
    }
}

static void d2_resume_gate(slot_t *sl, uint64_t ticket, bool is_rollback)
{
    firc_tunsup_t *s = sl->s;
    if (sl->gone || s->stopped) {
        d2_gate_release_quiet(s, ticket);
        if (sl->gone) {
            (void)d2_try_finish_gone(sl);
        }
        return;
    }
    if (is_rollback) {
        d2_tx_t *tx = &sl->d2tx;
        tx->gate_owned = true;
        tx->gate_ticket = ticket;
        d2_rollback_with_gate(sl, ticket);
        return;
    }
    d2_launch_with_gate(sl, ticket);
}

static void d2_tx_timer_cb(firc_loop_t *loop, void *ud)
{
    (void)loop;
    slot_t *sl = ud;
    d2_tx_t *tx = &sl->d2tx;
    tx->timer = 0;
    firc_tunsup_t *s = sl->s;
    switch (tx->phase) {
    case D2_TX_GATE_WAIT: {
        uint64_t ticket = tx->gate_ticket;
        bool is_rb = tx->pending_is_rollback;
        firc_admit_result_t pres;
        uint64_t now = (uint64_t)now_ms();
        firc_err_t pr = firc_admit_gate_poll(s->admit, ticket, now, &pres);
        if (pr == FIRC_OK && pres.gate_status == FIRC_ADMIT_GATE_ACQUIRED) {
            tx->gate_waiting = false;
            tx->gate_ticket = 0;
            tx->gate_owned = false;
            tx->pending_is_rollback = false;
            d2_resume_gate(sl, ticket, is_rb);
            return;
        }
        if (pr == FIRC_OK && pres.gate_status == FIRC_ADMIT_GATE_WAITING) {
            tx->gate_wait_ms = pres.retry_ms;
            uint64_t wait = pres.retry_ms;
            if (wait > 10) {
                wait = 10;
            }
            if (wait == 0) {
                wait = 1;
            }
            d2_tx_arm(sl, wait);
            return;
        }
        d2_fill_refusal_defaults(sl, &pres.refusal, &pres, pr);
        tx->gate_waiting = false;
        tx->gate_ticket = 0;
        tx->pending_is_rollback = false;
        char wbuf[160];
        char kbuf[16];
        d2_set_why_from_refusal(wbuf, sizeof wbuf, "Desync2 launch gate refused", &pres.refusal);
        (void)snprintf(kbuf, sizeof kbuf, "%s", d2_kind_for_refusal(pres.refusal.kind));
        if (sl->gone) {
            d2_tx_clear(sl);
            if (d2_try_finish_gone(sl)) {
                return;
            }
            return;
        }
        if (is_rb) {
            d2_tx_clear(sl);
            d2_final_failure(sl, kbuf, wbuf);
            return;
        }
        if (sl->pid > 0) {
            d2_tx_clear(sl);
            d2_set_refusal_old(sl, "Desync2 launch gate refused", &pres.refusal);
            return;
        }
        d2_tx_clear(sl);
        d2_final_failure(sl, kbuf, wbuf);
        return;
    }
    case D2_TX_STOP_FIRST_WAIT: {
        firc_log_from(FIRC_LOG_WARN, sl->cfg.device, "Desync2 old child did not exit; aborting restart");
        d2_tx_release_unbound_gate(sl);
        d2_tx_drop_pending_handle(sl);
        bool old_alive = sl->pid > 0;
        d2_tx_clear(sl);
        if (old_alive) {
            sl->d2_abort_on_reap = true;
            (void)snprintf(sl->st.why, sizeof sl->st.why, "%s", "Desync2 restart aborted: old child did not exit");
            firc_log_from(FIRC_LOG_ERROR, sl->cfg.device, "%s", sl->st.why);
        } else {
            d2_final_failure(sl, "admission", "Desync2 restart aborted: old child did not exit");
        }
        return;
    }
    case D2_TX_HANDOFF_WAIT_OLD: {
        firc_log_from(FIRC_LOG_WARN, sl->cfg.device, "Desync2 handoff old child did not exit; aborting");
        tx->abort_no_rollback = true;
        tx->phase = D2_TX_FAILED_WAIT_OLD;
        tx->old_reaped = false;
        (void)snprintf(tx->fail_kind, sizeof tx->fail_kind, "%s", "other");
        (void)snprintf(tx->fail_why, sizeof tx->fail_why, "%s", "old child did not exit during handoff");
        if (sl->d2new.active && sl->d2new.pid > 0) {
            if (!sl->d2new.terminating) {
                sl->d2new.timeout = true;
                sl->d2new.failed = true;
                if (sl->d2new.bad_kind[0] == 0) {
                    (void)snprintf(sl->d2new.bad_kind, sizeof sl->d2new.bad_kind, "%s", "other");
                    (void)snprintf(sl->d2new.bad_why, sizeof sl->d2new.bad_why, "%s",
                                   "handoff timed out waiting for the old child");
                }
                d2new_terminate(&sl->d2new);
            }
        }
        if (sl->pid <= 0 && !(sl->d2new.active && sl->d2new.pid > 0)) {
            sl->terminating = false;
            d2_tx_clear(sl);
            d2_final_failure(sl, "other", "old child did not exit during handoff");
        }
        return;
    }
    default:
        return;
    }
}

static void d2_try_launch(slot_t *sl, bool open_router_gate)
{
    firc_tunsup_t *s = sl->s;
    if (s->stopped || sl->gone) {
        return;
    }
    if (sl->d2tx.phase != D2_TX_NONE || sl->d2new.active) {
        sl->d2_relaunch_pending = true;
        return;
    }
    const firc_tunnel_t *t = &sl->cfg;
    bool manual = t->desync && t->strategy_mode == FIRC_STRATEGY_MANUAL;
    if (!t->desync || (!manual && !policy_auto_cfg(t))) {
        spawn_past(sl, open_router_gate);
        return;
    }
    if (manual) {
        firc_tunnel_strategy_t strat;
        char why[sizeof sl->st.why];
        memset(&strat, 0, sizeof strat);
        why[0] = 0;
        firc_err_t serr_strat = firc_tunnel_strategy_check(t, s->strategies, &strat, why, sizeof why);
        if (serr_strat != FIRC_OK || strat.engine != FIRC_ENGINE_DESYNC2) {
            if (serr_strat != FIRC_OK) {
                const char *text = why[0] != 0 ? why : "invalid strategy";
                if (sl->pid > 0) {
                    (void)snprintf(sl->st.why, sizeof sl->st.why, "%.*s", (int)sizeof sl->st.why - 1, text);
                    firc_log_from(FIRC_LOG_ERROR, t->device, "strategy refused, not started: %s", text);
                } else {
                    d2_final_failure(sl, "other", text);
                }
                return;
            }
            if (sl->pid <= 0) {
                spawn_past(sl, open_router_gate);
            }
            return;
        }
    }
    if (device_busy(sl)) {
        sl->deferred = true;
        firc_log_from(FIRC_LOG_INFO, t->device, "waiting for the previous holder of the device to exit");
        sl->st.why[0] = 0;
        sl->st.n_active = 0;
        set_status(sl, FIRC_TUN_ST_STARTING);
        return;
    }
    sl->deferred = false;
    if (!open_router_gate && s->gate != NULL) {
        uint32_t gen = ++s->gate_seq;
        sl->gate_gen = gen;
        if (s->gate(t->id, t->device, firc_tunnel_index(t), gen, s->gate_ud) == FIRC_TUN_GATE_WAIT) {
            sl->gated = true;
            (void)snprintf(sl->st.why, sizeof sl->st.why, "%s", "waiting for the router");
            sl->st.n_active = 0;
            set_status(sl, FIRC_TUN_ST_STARTING);
            return;
        }
    }
    ungate(sl);
    bool old_live = d2_own_old_primary_live(sl);
    if (!old_live) {
        char addr[20];
        uint8_t addr6[16];
        firc_tun_addr(firc_tunnel_index(t), addr, addr6);
        char holder[16];
        int held = firc_tun_addr_holder(firc_tunnel_index(t), t->device, holder);
        char shown[INET6_ADDRSTRLEN];
        if (held == AF_INET6) {
            inet_ntop(AF_INET6, addr6, shown, sizeof shown);
        } else {
            (void)snprintf(shown, sizeof shown, "%.*s", (int)strcspn(addr, "/"), addr);
        }
        if (held > 0) {
            if (!sl->warned_holder) {
                sl->warned_holder = true;
                firc_log_from(FIRC_LOG_ERROR, t->device, "%s is already on %s", shown, holder);
            }
            sl->st.n_active = 0;
            set_status(sl, FIRC_TUN_ST_BAD_CONFIG);
            return;
        }
        sl->warned_holder = false;
        if (held < 0 && !sl->warned_unread) {
            sl->warned_unread = true;
            firc_log_from(FIRC_LOG_WARN, t->device, "cannot read the interface addresses, %s not checked", shown);
        } else if (held == 0) {
            sl->warned_unread = false;
        }
    }
    uint64_t now = (uint64_t)now_ms();
    firc_admit_result_t gres;
    firc_err_t gr = firc_admit_gate_acquire(s->admit, now, s->d2_gate_wait_ms, &gres);
    if (gr == FIRC_OK && gres.gate_status == FIRC_ADMIT_GATE_ACQUIRED) {
        d2_launch_with_gate(sl, gres.gate_ticket);
        return;
    }
    if (gr == FIRC_OK && gres.gate_status == FIRC_ADMIT_GATE_WAITING) {
        d2_tx_t *tx = &sl->d2tx;
        memset(tx, 0, sizeof *tx);
        tx->phase = D2_TX_GATE_WAIT;
        tx->gate_waiting = true;
        tx->gate_ticket = gres.gate_ticket;
        tx->gate_wait_ms = gres.retry_ms;
        tx->gate_deadline_ms = now + (uint64_t)gres.retry_ms;
        tx->pending_is_rollback = false;
        tx->old_uid = sl->d2_uid;
        tx->old_gen = sl->d2_gen;
        tx->old_pid = sl->pid;
        d2_tx_arm(sl, 10);
        if (!old_live) {
            (void)snprintf(sl->st.why, sizeof sl->st.why, "%s", "waiting for the Desync2 launch gate");
            sl->st.n_active = 0;
            set_status(sl, FIRC_TUN_ST_STARTING);
        }
        return;
    }
    d2_fill_refusal_defaults(sl, &gres.refusal, &gres, gr);
    d2_surface_refusal(sl, "Desync2 launch refused", &gres.refusal);
}

static slot_t *find_slot(const firc_tunsup_t *s, const char *id)
{
    for (size_t i = 0; i < s->n; i++) {
        if (!s->v[i]->gone && strcmp(s->v[i]->cfg.id, id) == 0) {
            return s->v[i];
        }
    }
    return NULL;
}

static slot_t *slot_new(firc_tunsup_t *s, const firc_tunnel_t *t, uint32_t mark, uint32_t dfb_mark)
{
    slot_t *sl = calloc(1, sizeof *sl);
    if (sl == NULL) {
        return NULL;
    }
    if (copy_cfg(&sl->cfg, t) != FIRC_OK) {
        free(sl);
        return NULL;
    }
    sl->s = s;
    sl->mark = mark;
    sl->dfb_mark = dfb_mark;
    sl->in_fd = -1;
    sl->out_fd = -1;
    sl->err_fd = -1;
    d2new_init(&sl->d2new, sl);
    sl->next_backoff_s = BACKOFF_BASE_S;
    snprintf(sl->st.id, sizeof sl->st.id, "%s", t->id);
    snprintf(sl->st.device, sizeof sl->st.device, "%s", t->device);
    sl->st.status = FIRC_TUN_ST_OFF;
    sl->st.since_ms = now_ms();
    sl->st.uplink_ok = true;
    return sl;
}

static size_t *start_order(const firc_tunnels_t *want)
{
    size_t n = want->n;
    size_t *order = calloc(n + 1, sizeof *order);
    bool *placed = calloc(n + 1, sizeof *placed);
    if (order == NULL || placed == NULL) {
        free(order);
        free(placed);
        return NULL;
    }
    size_t k = 0;
    while (k < n) {
        bool progress = false;
        for (size_t i = 0; i < n; i++) {
            if (placed[i]) {
                continue;
            }
            const firc_tunnel_t *t = &want->t[i];
            bool ready = true;
            if (t->uplink == FIRC_UPLINK_TUNNEL) {
                for (size_t j = 0; j < n; j++) {
                    if (j != i && !placed[j] && strcmp(want->t[j].id, t->uplink_ref) == 0) {
                        ready = false;
                    }
                }
            }
            if (ready) {
                placed[i] = true;
                order[k++] = i;
                progress = true;
            }
        }
        if (!progress) {
            for (size_t i = 0; i < n; i++) {
                if (!placed[i]) {
                    placed[i] = true;
                    order[k++] = i;
                }
            }
        }
    }
    free(placed);
    return order;
}

static void d2_abort_txn_bookkeeping(slot_t *sl)
{
    d2_tx_t *tx = &sl->d2tx;
    if (tx->phase == D2_TX_NONE) {
        return;
    }
    d2_tx_cancel_waiter(sl);
    d2_tx_release_unbound_gate(sl);
    d2_tx_drop_pending_handle(sl);
    drop_timer(sl->s, &tx->timer);
    memset(tx, 0, sizeof *tx);
}

static void d2_trigger_relaunch(slot_t *sl)
{
    if (!sl->d2_relaunch_pending) {
        return;
    }
    if (sl->gone || sl->s->stopped || sl->d2tx.phase != D2_TX_NONE || sl->d2new.active) {
        return;
    }
    sl->d2_relaunch_pending = false;
    if (!sl->cfg.enable) {
        if (sl->pid <= 0) {
            d2_forget_tunnel(sl);
            sl->ready = false;
            set_status(sl, FIRC_TUN_ST_OFF);
        }
        return;
    }
    spawn(sl);
}

static bool d2_cfg_candidate(const firc_tunnel_t *t, const firc_snapshot_t *snap)
{
    if (t == NULL || !t->desync) {
        return false;
    }
    if (t->strategy_mode == FIRC_STRATEGY_AUTO) {
        /* Policy-mode Auto uses the same B-4 launch transaction path as manual D2. */
        return firc_tunnel_policy_enabled();
    }
    if (t->strategy_mode != FIRC_STRATEGY_MANUAL) {
        return false;
    }
    firc_tunnel_strategy_t strat;
    char why[64];
    memset(&strat, 0, sizeof strat);
    why[0] = 0;
    if (firc_tunnel_strategy_check(t, snap, &strat, why, sizeof why) == FIRC_OK) {
        return strat.engine == FIRC_ENGINE_DESYNC2;
    }
    return strncmp(t->strategy, FIRC_STRATEGY_ID_PREFIX_D2, 3) == 0;
}

static bool d2_slot_path(slot_t *sl)
{
    if (sl->run_d2 || sl->d2_uid != 0 || sl->d2tx.phase != D2_TX_NONE || sl->d2new.active) {
        return true;
    }
    return d2_cfg_candidate(&sl->cfg, sl->s->strategies);
}

static void retire(firc_tunsup_t *s, slot_t *sl)
{
    d2_tx_t *tx = &sl->d2tx;
    if (sl->pid > 0 || tx->phase != D2_TX_NONE || (sl->d2new.active && sl->d2new.pid > 0)) {
        sl->gone = true;
        drop_timer(s, &sl->restart_timer);
        d2_abort_txn_bookkeeping(sl);
        if (sl->pid > 0) {
            terminate(sl);
        }
        if (sl->d2new.active && sl->d2new.pid > 0) {
            if (!sl->d2new.terminating) {
                d2new_terminate(&sl->d2new);
            }
        }
        if (sl->pid <= 0 && !(sl->d2new.active && sl->d2new.pid > 0)) {
            if (sl->d2new.active) {
                d2new_clear(&sl->d2new);
            }
            d2_forget_tunnel(sl);
            slot_remove(s, sl);
        }
        return;
    }
    if (tx->phase != D2_TX_NONE) {
        d2_abort_txn_bookkeeping(sl);
    }
    d2new_clear(&sl->d2new);
    d2_forget_tunnel(sl);
    slot_remove(s, sl);
}

static void reconfigure(slot_t *sl, const firc_tunnel_t *t, uint32_t mark, uint32_t dfb_mark)
{
    firc_tunsup_t *s = sl->s;
    bool had_old_d2 = sl->run_d2 || sl->d2_uid != 0 || sl->d2tx.phase != D2_TX_NONE || sl->d2new.active;
    if (copy_cfg(&sl->cfg, t) != FIRC_OK) {
        firc_log_from(FIRC_LOG_WARN, t->device, "out of memory, left as it was");
        return;
    }
    sl->mark = mark;
    sl->dfb_mark = dfb_mark;
    snprintf(sl->st.device, sizeof sl->st.device, "%s", t->device);
    sl->next_backoff_s = BACKOFF_BASE_S;
    sl->deferred = false;
    sl->rejected = false;
    ungate(sl);
    sl->nudging = false;
    drop_timer(s, &sl->restart_timer);
    bool want_d2 = d2_cfg_candidate(t, s->strategies);
    if (had_old_d2 || want_d2) {
        if (sl->d2tx.phase != D2_TX_NONE || (sl->d2new.active && sl->d2new.pid > 0)) {
            d2_abort_txn_bookkeeping(sl);
            if (sl->d2new.active && sl->d2new.pid > 0) {
                d2new_terminate(&sl->d2new);
            }
        }
        if (!t->enable) {
            sl->d2_relaunch_pending = false;
            if (sl->pid > 0) {
                if (!sl->terminating) {
                    terminate(sl);
                }
                return;
            }
            if (sl->d2new.active && sl->d2new.pid > 0) {
                return;
            }
            d2_forget_tunnel(sl);
            sl->ready = false;
            sl->st.n_active = 0;
            set_status(sl, FIRC_TUN_ST_OFF);
            return;
        }
        if (sl->pid > 0) {
            if (want_d2) {
                if (sl->d2new.active && sl->d2new.pid > 0) {
                    sl->d2_relaunch_pending = true;
                    return;
                }
                if (!sl->terminating) {
                    d2_try_launch(sl, false);
                }
                return;
            }
            /* Desired config moved to D1 while an old child is alive: stop old first. */
            sl->d2_relaunch_pending = false;
            if (!sl->terminating) {
                terminate(sl);
            }
            return;
        }
        if (sl->d2new.active && sl->d2new.pid > 0) {
            sl->d2_relaunch_pending = true;
            return;
        }
        if (want_d2) {
            spawn(sl);
        } else {
            if (sl->d2_lg_valid) {
                d2_forget_tunnel(sl);
            }
            spawn(sl);
        }
        return;
    }
    if (sl->pid > 0) {
        terminate(sl);
    } else if (t->enable) {
        spawn(sl);
    } else {
        if (sl->d2_lg_valid) {
            d2_forget_tunnel(sl);
        }
        set_status(sl, FIRC_TUN_ST_OFF);
    }
}

static void restart_child(slot_t *sl)
{
    firc_tunsup_t *s = sl->s;
    sl->nudging = false;
    sl->start_seq = ++s->seq;
    sl->next_backoff_s = BACKOFF_BASE_S;
    drop_timer(s, &sl->restart_timer);
    if (d2_slot_path(sl)) {
        if (sl->pid > 0 && !sl->terminating) {
            d2_try_launch(sl, false);
            return;
        }
        if (sl->pid > 0) {
            terminate(sl);
            return;
        }
        if (sl->d2tx.phase != D2_TX_NONE || sl->d2new.active) {
            sl->d2_relaunch_pending = true;
            return;
        }
        if (!sl->deferred) {
            spawn(sl);
        }
        return;
    }
    if (sl->pid > 0) {
        terminate(sl);
    } else if (!sl->deferred) {
        spawn(sl);
    }
}

static void update_nodes(slot_t *sl, const firc_tunnel_t *t, uint32_t mark, uint32_t dfb_mark)
{
    if (sl->cfg.desync && sl->cfg.strategy_mode == FIRC_STRATEGY_MANUAL &&
        (sl->run_d2 || strncmp(sl->cfg.strategy, FIRC_STRATEGY_ID_PREFIX_D2, 3) == 0)) {
        /* Manual Desync2 never receives node-list or service data. */
        if (copy_cfg(&sl->cfg, t) != FIRC_OK) {
            firc_log_from(FIRC_LOG_WARN, t->device, "out of memory, left as it was");
            return;
        }
        sl->mark = mark;
        sl->dfb_mark = dfb_mark;
        return;
    }
    if (sl->pid <= 0 || sl->terminating) {
        if (sl->pid <= 0 && t->enable) {
            sl->start_seq = ++sl->s->seq;
        }
        reconfigure(sl, t, mark, dfb_mark);
        return;
    }
    if (copy_cfg(&sl->cfg, t) != FIRC_OK) {
        firc_log_from(FIRC_LOG_WARN, t->device, "out of memory, left as it was");
        return;
    }
    size_t removed = removed_after(sl), live = distinct_links(sl);
    if (removed > REMOVED_MIN && removed > REMOVED_PER_LIVE * live) {
        firc_log_from(FIRC_LOG_INFO, t->device, "the node table holds %zu removed nodes, restarting to free them", removed);
        restart_child(sl);
        return;
    }
    if (queue_nodes(sl)) {
        sl->update_seq = ++sl->s->seq;
        return;
    }
    firc_log_from(FIRC_LOG_WARN, t->device, "the new node list cannot be sent, restarting");
    restart_child(sl);
}

static bool listed(slot_t *const *v, size_t n, const slot_t *sl)
{
    for (size_t i = 0; i < n; i++) {
        if (v[i] == sl) {
            return true;
        }
    }
    return false;
}

static void sort_like(firc_tunsup_t *s, const firc_tunnels_t *want)
{
    slot_t **v = calloc(s->n + 1, sizeof *v);
    if (v == NULL) {
        return;
    }
    size_t n = 0;
    for (size_t i = 0; i < want->n && n < s->n; i++) {
        slot_t *sl = find_slot(s, want->t[i].id);
        if (sl != NULL && !listed(v, n, sl)) {
            v[n++] = sl;
        }
    }
    for (size_t i = 0; i < s->n && n < s->n; i++) {
        if (!listed(v, n, s->v[i])) {
            v[n++] = s->v[i];
        }
    }
    memcpy(s->v, v, n * sizeof *v);
    free(v);
}

firc_err_t firc_tunsup_apply(firc_tunsup_t *s, const firc_tunnels_t *want, const uint32_t *marks,
                            const uint32_t *dfb_marks)
{
    assert(pthread_equal(s->loop_thread, pthread_self()));
    if (!pthread_equal(s->loop_thread, pthread_self()) || s->stopped) {
        return FIRC_ERR_STATE;
    }
    for (size_t i = 0; i < want->n; i++) {
        if (firc_tunnel_index(&want->t[i]) < 0) {
            return FIRC_ERR_INVAL;
        }
    }
    size_t *order = start_order(want);
    if (order == NULL) {
        return FIRC_ERR_NOMEM;
    }
    for (size_t i = 0; i < s->n;) {
        slot_t *sl = s->v[i];
        bool wanted = false;
        for (size_t j = 0; j < want->n && !sl->gone; j++) {
            wanted = wanted || strcmp(want->t[j].id, sl->cfg.id) == 0;
        }
        if (sl->gone || wanted) {
            i++;
            continue;
        }
        size_t before = s->n;
        retire(s, sl);
        if (s->n == before) {
            i++;
        }
    }
    slot_t **grown = realloc(s->v, (s->n + want->n + 1) * sizeof *grown);
    if (grown == NULL) {
        free(order);
        return FIRC_ERR_NOMEM;
    }
    s->v = grown;
    firc_err_t rc = FIRC_OK;
    for (size_t k = 0; k < want->n; k++) {
        size_t i = order[k];
        const firc_tunnel_t *t = &want->t[i];
        uint32_t mark = marks != NULL ? marks[i] : 0;
        uint32_t dfb_mark = dfb_marks != NULL ? dfb_marks[i] : 0;
        slot_t *sl = find_slot(s, t->id);
        if (sl == NULL) {
            sl = slot_new(s, t, mark, dfb_mark);
            if (sl == NULL) {
                rc = FIRC_ERR_NOMEM;
                continue;
            }
            s->v[s->n++] = sl;
            if (t->enable) {
                sl->start_seq = ++s->seq;
                spawn(sl);
            } else {
                notify(sl, NULL);
            }
        } else if (!firc_tunnel_same_argv(&sl->cfg, t) || sl->mark != mark || sl->dfb_mark != dfb_mark) {
            if (t->enable) {
                sl->start_seq = ++s->seq;
            }
            reconfigure(sl, t, mark, dfb_mark);
        } else if (!firc_tunnel_same_nodes(&sl->cfg, t)) {
            update_nodes(sl, t, mark, dfb_mark);
        }
    }
    free(order);
    sort_like(s, want);
    return rc;
}

firc_tunsup_t *firc_tunsup_new(firc_loop_t *loop, const char *binary, firc_tun_event_fn on_event, void *ud)
{
    firc_tunsup_t *s = calloc(1, sizeof *s);
    if (s == NULL) {
        return NULL;
    }
    s->binary = strdup(binary);
    if (s->binary == NULL) {
        free(s);
        return NULL;
    }
    s->loop = loop;
    s->on_event = on_event;
    s->ud = ud;
    s->loop_thread = pthread_self();
    s->second_ms = 1000;
    s->svc_interval_s = SVC_INTERVAL_MIN_S;
    s->d2_gate_wait_ms = 5000;
    s->d2_launch_timeout_ms = 30000;
    s->snap_cache = firc_tunsnap_cache_new();
    if (s->snap_cache == NULL) {
        free(s->binary);
        free(s);
        return NULL;
    }
    s->admit = firc_admit_new(s->snap_cache);
    if (s->admit == NULL) {
        firc_tunsnap_cache_free(s->snap_cache);
        free(s->binary);
        free(s);
        return NULL;
    }
    return s;
}

size_t firc_tunsup_states(const firc_tunsup_t *s, firc_tun_state_t *out, size_t cap)
{
    size_t n = 0;
    for (size_t i = 0; i < s->n; i++) {
        if (s->v[i]->gone) {
            continue;
        }
        if (n < cap) {
            out[n] = s->v[i]->st;
        }
        n++;
    }
    return n;
}

static bool reap_now(slot_t *sl)
{
    int status = 0;
    pid_t r;
    do {
        r = waitpid(sl->pid, &status, WNOHANG);
    } while (r < 0 && errno == EINTR);
    if (r == 0) {
        return false;
    }
    pid_t pid = sl->pid;
    uint64_t uid = sl->d2_uid;
    uint64_t gen = sl->d2_gen;
    sl->st.last_exit = r == pid ? exit_code(status) : -1;
    sl->pid = 0;
    if (uid != 0) {
        d2_confirm_reaped_record(sl, uid, gen, pid);
        sl->d2_uid = 0;
        sl->d2_gen = 0;
        sl->d2_pid = 0;
        sl->d2_handle_gen = 0;
    }
    return true;
}

static void d2new_release_io_keep_pid(d2_new_t *n)
{
    slot_t *sl = n->sl;
    drop_timer(sl->s, &n->start_timer);
    drop_timer(sl->s, &n->reap_timer);
    drop_timer(sl->s, &n->kill_timer);
    d2new_drop_fd(n, &n->in_fd);
    d2new_drop_fd(n, &n->out_fd);
    d2new_drop_fd(n, &n->err_fd);
    free(n->in_buf);
    n->in_buf = NULL;
    n->in_len = 0;
    n->in_off = 0;
    memset(&n->out_lines, 0, sizeof n->out_lines);
    memset(&n->err_lines, 0, sizeof n->err_lines);
    n->warned_drop_out = false;
    n->warned_drop_err = false;
    n->terminating = true;
}

static bool d2new_reap_now(d2_new_t *n)
{
    int status = 0;
    pid_t r;
    do {
        r = waitpid(n->pid, &status, WNOHANG);
    } while (r < 0 && errno == EINTR);
    if (r == 0) {
        return false;
    }
    pid_t pid = n->pid;
    uint64_t uid = n->uid;
    uint64_t gen = n->gen;
    bool live = n->record_live;
    n->pid = 0;
    n->record_live = false;
    if (live && uid != 0) {
        d2_confirm_reaped_record(n->sl, uid, gen, pid);
    }
    return true;
}

void firc_tunsup_stop(firc_tunsup_t *s, int grace_ms)
{
    assert(pthread_equal(s->loop_thread, pthread_self()));
    drop_timer(s, &s->settle_timer);
    drop_timer(s, &s->owed_timer);
    for (size_t i = 0; i < s->n; i++) {
        slot_t *sl = s->v[i];
        d2_abort_txn_bookkeeping(sl);
        policy_clear_fail_durability(sl,
                                     "POLICY_IO_DURABILITY_UNKNOWN: the tunnel stopped before confirming the clear");
        policy_state_reset(sl);
        release_io(sl);
        drop_timer(s, &sl->restart_timer);
        ungate(sl);
        sl->d2_relaunch_pending = false;
        sl->stop_pid = sl->pid;
        if (sl->pid > 0) {
            kill(sl->pid, SIGTERM);
        }
        if (sl->d2new.active) {
            d2new_release_io_keep_pid(&sl->d2new);
            if (sl->d2new.pid > 0) {
                kill(sl->d2new.pid, SIGTERM);
            }
        }
    }
    int64_t t0 = now_ms();
    for (;;) {
        size_t left = 0;
        for (size_t i = 0; i < s->n; i++) {
            slot_t *sl = s->v[i];
            if (sl->pid > 0 && !reap_now(sl)) {
                left++;
            }
            if (sl->d2new.active && sl->d2new.pid > 0 && !d2new_reap_now(&sl->d2new)) {
                left++;
            }
        }
        if (left == 0 || now_ms() - t0 >= grace_ms) {
            break;
        }
        struct timespec ts = {0, STOP_POLL_MS * 1000000L};
        nanosleep(&ts, NULL);
    }
    for (size_t i = 0; i < s->n; i++) {
        slot_t *sl = s->v[i];
        if (sl->pid > 0) {
            pid_t pid = sl->pid;
            uint64_t uid = sl->d2_uid;
            uint64_t gen = sl->d2_gen;
            kill(pid, SIGKILL);
            int status = 0;
            pid_t r;
            do {
                r = waitpid(pid, &status, 0);
            } while (r < 0 && errno == EINTR);
            sl->st.last_exit = r == pid ? exit_code(status) : -1;
            sl->pid = 0;
            if (uid != 0) {
                d2_confirm_reaped_record(sl, uid, gen, pid);
                sl->d2_uid = 0;
                sl->d2_gen = 0;
                sl->d2_pid = 0;
                sl->d2_handle_gen = 0;
            }
        }
        if (sl->d2new.active && sl->d2new.pid > 0) {
            pid_t pid = sl->d2new.pid;
            uint64_t uid = sl->d2new.uid;
            uint64_t gen = sl->d2new.gen;
            bool live = sl->d2new.record_live;
            kill(pid, SIGKILL);
            int status = 0;
            pid_t r;
            do {
                r = waitpid(pid, &status, 0);
            } while (r < 0 && errno == EINTR);
            sl->d2new.pid = 0;
            sl->d2new.record_live = false;
            if (live && uid != 0) {
                d2_confirm_reaped_record(sl, uid, gen, pid);
            }
        }
        if (sl->d2new.active) {
            d2new_clear(&sl->d2new);
        }
        let_go(sl);
        sl->owed = false;
        sl->terminating = false;
        sl->deferred = false;
        sl->rejected = false;
        sl->run_d2 = false;
        sl->d2_uid = 0;
        sl->d2_gen = 0;
        sl->d2_pid = 0;
        sl->d2_handle_gen = 0;
        sl->d2_prepared = false;
        sl->d2_start_sent = false;
        sl->d2_bad_config = false;
        sl->d2_timeout = false;
        sl->d2_fail_recorded = false;
        sl->d2_abort_on_reap = false;
        sl->ready = false;
        char dev[sizeof sl->run_dev];
        memcpy(dev, sl->run_dev, sizeof dev);
        sl->run_dev[0] = 0;
        sl->st.n_active = 0;
        put_status(sl, FIRC_TUN_ST_OFF);
        notify(sl, NULL);
        if (sl->stop_pid > 0) {
            pid_t pid = sl->stop_pid;
            sl->stop_pid = 0;
            reaped(sl, dev, pid);
        }
    }
    for (size_t i = 0; i < s->n;) {
        if (s->v[i]->gone) {
            slot_remove(s, s->v[i]);
        } else {
            i++;
        }
    }
    if (s->admit != NULL) {
        firc_admit_result_t rr;
        if (firc_admit_shutdown(s->admit, &rr) != FIRC_OK) {
            firc_log_from(FIRC_LOG_WARN, "tunnels", "Desync2 admission shutdown was not clean: %s",
                          rr.refusal.why[0] != 0 ? rr.refusal.why : "refused");
        }
        s->b4_shutdown = true;
    }
    s->stopped = true;
}

void firc_tunsup_free(firc_tunsup_t *s)
{
    if (s == NULL) {
        return;
    }
    firc_tunsup_stop(s, 0);
    for (size_t i = 0; i < s->n; i++) {
        slot_free(s->v[i]);
    }
    free(s->v);
    if (s->admit != NULL) {
        firc_admit_result_t rr;
        (void)firc_admit_shutdown(s->admit, &rr);
        firc_admit_free(s->admit);
        s->admit = NULL;
    }
    if (s->snap_cache != NULL) {
        firc_tunsnap_cache_free(s->snap_cache);
        s->snap_cache = NULL;
    }
    free(s->snap_fallback_dir);
    free(s->binary);
    free(s->check_url);
    free(s);
}

void firc_tunsup_set_on_reap(firc_tunsup_t *s, firc_tun_reap_fn fn, void *ud)
{
    s->on_reap = fn;
    s->reap_ud = ud;
}

void firc_tunsup_set_strategies(firc_tunsup_t *s, const firc_snapshot_t *snap)
{
    if (s != NULL) {
        s->strategies = snap;
    }
}

void firc_tunsup_set_strategy_host(firc_tunsup_t *s, const firc_strategy_snapshot_host_t *host)
{
    if (s == NULL) {
        return;
    }
    s->strategy_host = host;
    s->strategies = host != NULL ? firc_strategy_snapshot_host_snapshot(host) : NULL;
}

bool firc_tunsup_applied(const firc_tunsup_t *s, const char *id, firc_tun_applied_t *out)
{
    if (out == NULL) {
        return false;
    }
    memset(out, 0, sizeof *out);
    if (s == NULL || id == NULL) {
        return false;
    }
    const slot_t *sl = find_slot(s, id);
    if (sl == NULL) {
        return false;
    }
    out->known = true;
    out->has_child = sl->pid > 0 || (sl->d2new.active && sl->d2new.pid > 0);
    out->live = sl->pid > 0 && sl->ready && !sl->terminating && sl->in_fd >= 0;
    out->run_cfg_known = sl->run_cfg_known;
    out->rejected = sl->rejected;
    out->mode = sl->run_strategy_mode;
    snprintf(out->strategy, sizeof out->strategy, "%s", sl->run_strategy);
    return true;
}

void firc_tunsup_set_gate(firc_tunsup_t *s, firc_tun_gate_fn fn, void *ud)
{
    s->gate = fn;
    s->gate_ud = ud;
}

void firc_tunsup_gate_open(firc_tunsup_t *s, const char *id, uint32_t gen)
{
    slot_t *sl = find_slot(s, id);
    if (sl == NULL || !sl->gated || sl->gate_gen != gen) {
        return;
    }
    sl->gated = false;
    spawn_at(sl, true);
}

bool firc_tunsup_holds_device(const firc_tunsup_t *s, const char *device)
{
    for (size_t i = 0; i < s->n; i++) {
        const slot_t *sl = s->v[i];
        if (sl->pid > 0 && strcmp(sl->run_dev, device) == 0) {
            return true;
        }
        if (sl->d2new.active && sl->d2new.pid > 0 && strcmp(sl->d2new.dev, device) == 0) {
            return true;
        }
    }
    return false;
}

void firc_tunsup_set_uplink_ok(firc_tunsup_t *s, const char *id, bool ok)
{
    slot_t *sl = find_slot(s, id);
    if (sl != NULL) {
        sl->st.uplink_ok = ok;
    }
}

bool firc_tunsup_has_child(const firc_tunsup_t *s, const char *id)
{
    for (size_t i = 0; i < s->n; i++) {
        const slot_t *sl = s->v[i];
        if ((sl->pid > 0 || (sl->d2new.active && sl->d2new.pid > 0)) && strcmp(sl->cfg.id, id) == 0) {
            return true;
        }
    }
    return false;
}

bool firc_tunsup_holds(const firc_tunsup_t *s, const char *id, uint32_t mark)
{
    for (size_t i = 0; i < s->n; i++) {
        const slot_t *sl = s->v[i];
        if (sl->pid > 0 && sl->run_mark == mark && strcmp(sl->cfg.id, id) == 0) {
            return true;
        }
        if (sl->d2new.active && sl->d2new.pid > 0 && sl->d2new.mark == mark &&
            strcmp(sl->cfg.id, id) == 0) {
            return true;
        }
    }
    return false;
}

bool firc_tunsup_holds_dfb(const firc_tunsup_t *s, const char *id, uint32_t mark)
{
    for (size_t i = 0; i < s->n; i++) {
        const slot_t *sl = s->v[i];
        if (sl->pid > 0 && sl->run_dfb_mark == mark && strcmp(sl->cfg.id, id) == 0) {
            return true;
        }
        if (sl->d2new.active && sl->d2new.pid > 0 && sl->d2new.dfb_mark == mark &&
            strcmp(sl->cfg.id, id) == 0) {
            return true;
        }
    }
    return false;
}

void firc_tunsup_set_second_ms_for_test(firc_tunsup_t *s, int ms)
{
    s->second_ms = ms;
}

void firc_tunsup_set_clear_timeout_ms_for_test(firc_tunsup_t *s, uint32_t ms)
{
    if (s != NULL) {
        s->clear_timeout_ms = ms;
    }
}

void firc_tunsup_set_export_fd_for_test(firc_tunsup_t *s, firc_tun_export_fd_fn fn, void *ud)
{
    if (s != NULL) {
        s->export_fn = fn;
        s->export_ud = ud;
    }
}

void firc_tunsup_set_spawn_fail_for_test(firc_tunsup_t *s, int err)
{
    if (s != NULL) {
        s->spawn_fail_errno_for_test = err;
    }
}

void firc_tunsup_set_d2_gate_wait_ms_for_test(firc_tunsup_t *s, uint32_t ms)
{
    if (s != NULL) {
        s->d2_gate_wait_ms = ms > FIRC_ADMIT_GATE_WAIT_MAX_MS ? FIRC_ADMIT_GATE_WAIT_MAX_MS : ms;
    }
}

void firc_tunsup_set_d2_launch_timeout_ms_for_test(firc_tunsup_t *s, uint32_t ms)
{
    if (s != NULL) {
        s->d2_launch_timeout_ms = ms;
    }
}

void firc_tunsup_set_snapshot_fallback_dir_for_test(firc_tunsup_t *s, const char *dir)
{
    if (s == NULL) {
        return;
    }
    char *copy = dir != NULL ? strdup(dir) : NULL;
    if (dir != NULL && copy == NULL) {
        return;
    }
    free(s->snap_fallback_dir);
    s->snap_fallback_dir = copy;
}

void firc_tunsup_b4_ledger_for_test(const firc_tunsup_t *s, firc_admit_ledger_t *out)
{
    if (out == NULL) {
        return;
    }
    memset(out, 0, sizeof *out);
    if (s != NULL && s->admit != NULL) {
        firc_admit_ledger_snapshot(s->admit, out);
    }
}

bool firc_tunsup_b4_cache_clean_for_test(const firc_tunsup_t *s)
{
    return s == NULL || s->snap_cache == NULL || firc_tunsnap_cache_is_clean(s->snap_cache);
}

void firc_tunsup_b4_cache_stats_for_test(const firc_tunsup_t *s, firc_tunsnap_cache_stats_t *out)
{
    if (out == NULL) {
        return;
    }
    memset(out, 0, sizeof *out);
    if (s != NULL && s->snap_cache != NULL) {
        firc_tunsnap_cache_stats(s->snap_cache, out);
    }
}

firc_err_t firc_tunsup_restart(firc_tunsup_t *s, const char *id)
{
    slot_t *sl = find_slot(s, id);
    if (sl == NULL) {
        return FIRC_ERR_NOENT;
    }
    if (!sl->cfg.enable || s->stopped) {
        return FIRC_ERR_STATE;
    }
    restart_child(sl);
    return FIRC_OK;
}

static void settle_cb(firc_loop_t *loop, void *ud);
static void owed_cb(firc_loop_t *loop, void *ud);

static void arm_at(firc_tunsup_t *s, int *timer, int64_t at, firc_timer_cb fn)
{
    drop_timer(s, timer);
    int64_t left = at - now_ms();
    if (firc_loop_add_timer(s->loop, left > 1 ? (uint64_t)left : 1, 0, fn, s, timer) != FIRC_OK) {
        *timer = 0;
    }
}

static size_t pass(firc_tunsup_t *s, bool event)
{
    if (!pthread_equal(s->loop_thread, pthread_self()) || s->stopped) {
        return 0;
    }
    size_t n = 0;
    int64_t now = now_ms();
    int64_t defer = 0;
    for (size_t i = 0; i < s->n; i++) {
        slot_t *sl = s->v[i];
        if (sl->pid <= 0 || sl->terminating || !sl->starved ||
            sl->pause_end_ms - now <= (int64_t)NUDGE_SHORT_S * s->second_ms) {
            sl->owed = false;
            continue;
        }
        if (!event && !sl->owed) {
            continue;
        }
        int floor_s = sl->nudge_s > 0 ? sl->nudge_s : NUDGE_FLOOR_S;
        int64_t end = sl->nudged_ms + (int64_t)floor_s * s->second_ms;
        if (sl->nudged_ms != 0 && now < end) {
            sl->owed = true;
            defer = defer == 0 || end < defer ? end : defer;
            continue;
        }
        if (sl->nudge_s == 0) {
            sl->nudge_s = NUDGE_FLOOR_S;
        } else {
            sl->nudge_s = sl->nudge_s * 2 > NUDGE_FLOOR_MAX_S ? NUDGE_FLOOR_MAX_S : sl->nudge_s * 2;
        }
        firc_log_from(FIRC_LOG_INFO, sl->cfg.device, "the network changed, starting over");
        sl->nudged_ms = now;
        restart_child(sl);
        sl->nudging = true;
        n++;
    }
    if (defer == 0) {
        drop_timer(s, &s->owed_timer);
    } else {
        arm_at(s, &s->owed_timer, defer, owed_cb);
    }
    return n;
}

size_t firc_tunsup_restart_starved(firc_tunsup_t *s)
{
    assert(pthread_equal(s->loop_thread, pthread_self()));
    return pass(s, true);
}

static void settle_cb(firc_loop_t *loop, void *ud)
{
    (void)loop;
    firc_tunsup_t *s = ud;
    s->settle_timer = 0;
    (void)pass(s, true);
    if (s->on_settle != NULL) {
        s->on_settle(s->settle_ud);
    }
}

static void owed_cb(firc_loop_t *loop, void *ud)
{
    (void)loop;
    firc_tunsup_t *s = ud;
    s->owed_timer = 0;
    (void)pass(s, false);
}

void firc_tunsup_net_changed(firc_tunsup_t *s)
{
    assert(pthread_equal(s->loop_thread, pthread_self()));
    if (!pthread_equal(s->loop_thread, pthread_self()) || s->stopped) {
        return;
    }
    arm_at(s, &s->settle_timer, now_ms() + (int64_t)NUDGE_SETTLE_S * s->second_ms, settle_cb);
}

uint64_t firc_tunsup_start_seq(const firc_tunsup_t *s)
{
    return s->seq;
}

uint64_t firc_tunsup_started(const firc_tunsup_t *s, const char *id)
{
    const slot_t *sl = find_slot(s, id);
    return sl != NULL ? sl->start_seq : 0;
}

uint64_t firc_tunsup_updated(const firc_tunsup_t *s, const char *id)
{
    const slot_t *sl = find_slot(s, id);
    return sl != NULL ? sl->update_seq : 0;
}

void firc_tunsup_set_check_url(firc_tunsup_t *s, const char *url)
{
    const char *want = url != NULL && url[0] != 0 ? url : NULL;
    if (want == NULL ? s->check_url == NULL : s->check_url != NULL && strcmp(s->check_url, want) == 0) {
        return;
    }
    char *copy = want != NULL ? strdup(want) : NULL;
    if (want != NULL && copy == NULL) {
        firc_log_from(FIRC_LOG_WARN, "tunnels", "out of memory, the check URL stays as it was");
        return;
    }
    free(s->check_url);
    s->check_url = copy;
    for (size_t i = 0; i < s->n; i++) {
        slot_t *sl = s->v[i];
        if (s->stopped || sl->gone || sl->cfg.desync || sl->pid <= 0 || sl->terminating) {
            continue;
        }
        firc_log_from(FIRC_LOG_INFO, sl->cfg.device, "the check URL changed, restarting");
        restart_child(sl);
    }
}

void firc_tunsup_set_tcp_pool(firc_tunsup_t *s, const uint8_t base[4], uint8_t len)
{
    memcpy(s->tcp_pool, base, sizeof s->tcp_pool);
    s->tcp_pool_len = len;
}

static bool live(const slot_t *sl)
{
    return sl != NULL && sl->pid > 0 && sl->ready && !sl->terminating && sl->in_fd >= 0;
}

static firc_err_t write_out(slot_t *sl, const char *text, size_t len, size_t *done)
{
    *done = 0;
    if (sl->in_off < sl->in_len) {
        return FIRC_OK;
    }
    while (*done < len) {
        ssize_t n = write(sl->in_fd, text + *done, len - *done);
        if (n > 0) {
            *done += (size_t)n;
        } else if (n < 0 && errno == EAGAIN) {
            return FIRC_OK;
        } else if (n == 0 || errno != EINTR) {
            firc_log_from(FIRC_LOG_WARN, sl->cfg.device, "command not delivered: %s", strerror(errno));
            close_in(sl);
            kill(sl->pid, SIGTERM);
            return FIRC_ERR_IO;
        }
    }
    return FIRC_OK;
}

static firc_err_t keep_tail(slot_t *sl, const char *tail, size_t len)
{
    size_t pend = sl->in_len - sl->in_off;
    char *buf = malloc(pend + len);
    if (buf == NULL) {
        return FIRC_ERR_NOMEM;
    }
    if (pend > 0) {
        memcpy(buf, sl->in_buf + sl->in_off, pend);
    }
    memcpy(buf + pend, tail, len);
    free(sl->in_buf);
    sl->in_buf = buf;
    sl->in_len = pend + len;
    sl->in_off = 0;
    if (firc_loop_mod_fd(sl->s->loop, sl->in_fd, EPOLLOUT) != FIRC_OK) {
        close_in(sl);
        kill(sl->pid, SIGTERM);
        return FIRC_ERR_IO;
    }
    return FIRC_OK;
}

static bool token_ok(const char *t, size_t len)
{
    if (t == NULL || len == 0 || len > 15) {
        return false;
    }
    for (size_t i = 0; i < len; i++) {
        unsigned char c = (unsigned char)t[i];
        if (c <= ' ' || c > '~' || c == '/') {
            return false;
        }
    }
    return true;
}

static firc_err_t desync_line(const slot_t *sl, firc_tun_cmd_t kind, const char *text, size_t len, char *line,
                              size_t *n)
{
    if (!sl->cfg.desync) {
        return FIRC_ERR_STATE;
    }
    if (kind == FIRC_TUN_CMD_CLEAR) {
        *n = sizeof k_clear_verb - 1;
        memcpy(line, k_clear_verb, *n);
        return FIRC_OK;
    }
    if (kind == FIRC_TUN_CMD_FALLBACK) {
        if (sl->run_dfb_mark == 0) {
            return FIRC_ERR_STATE;
        }
        bool up = text != NULL && len == 2 && memcmp(text, "up", 2) == 0;
        bool down = text != NULL && len == 4 && memcmp(text, "down", 4) == 0;
        if (!up && !down) {
            return FIRC_ERR_INVAL;
        }
        *n = sizeof k_fallback_verb - 1;
        memcpy(line, k_fallback_verb, *n);
        memcpy(line + *n, text, len);
        *n += len;
        line[(*n)++] = '\n';
        return FIRC_OK;
    }
    if (!token_ok(text, len)) {
        return FIRC_ERR_INVAL;
    }
    *n = sizeof k_epoch_verb - 1;
    memcpy(line, k_epoch_verb, *n);
    memcpy(line + *n, text, len);
    *n += len;
    line[(*n)++] = '\n';
    return FIRC_OK;
}

firc_err_t firc_tunsup_command(firc_tunsup_t *s, const char *id, firc_tun_cmd_t kind, const char *text, size_t len,
                               const size_t *expect, size_t n_expect)
{
    assert(pthread_equal(s->loop_thread, pthread_self()));
    slot_t *sl = find_slot(s, id);
    if (!live(sl)) {
        return FIRC_ERR_STATE;
    }
    if (sl->run_d2 && !sl->run_policy_auto &&
        (kind == FIRC_TUN_CMD_CLEAR || kind == FIRC_TUN_CMD_INBOUNDS || kind == FIRC_TUN_CMD_WAKE)) {
        /* Manual Desync2 has no D1 strategy memory and receives no node/service or
           inbound data over stdin. */
        return FIRC_ERR_INVAL;
    }
    if (sl->run_policy_auto && kind == FIRC_TUN_CMD_CLEAR) {
        /* Policy-mode Auto clears must carry a request seq: use firc_tunsup_policy_clear. */
        return FIRC_ERR_INVAL;
    }
    char verb_line[sizeof k_epoch_verb + 16];
    if (kind == FIRC_TUN_CMD_EPOCH || kind == FIRC_TUN_CMD_CLEAR || kind == FIRC_TUN_CMD_FALLBACK) {
        size_t vn = 0;
        firc_err_t verr = desync_line(sl, kind, text, len, verb_line, &vn);
        if (verr != FIRC_OK) {
            return verr;
        }
        text = verb_line;
        len = vn;
    }
    if (kind == FIRC_TUN_CMD_MAP && n_expect > 0) {
        size_t *grown = realloc(sl->map_want, (sl->n_map_want + n_expect) * sizeof *grown);
        if (grown == NULL) {
            return FIRC_ERR_NOMEM;
        }
        sl->map_want = grown;
    }
    uint64_t *ih = NULL;
    size_t in_n = 0;
    if (kind == FIRC_TUN_CMD_INBOUNDS) {
        ih = inbound_hashes(text, len, &in_n);
        if (ih == NULL || !pend_room(sl)) {
            free(ih);
            return FIRC_ERR_NOMEM;
        }
    }
    char *framed = NULL;
    if (kind == FIRC_TUN_CMD_INBOUNDS || kind == FIRC_TUN_CMD_WAKE) {
        const char *verb = kind == FIRC_TUN_CMD_WAKE ? k_wake_verb : k_inb_verb;
        size_t vl = strlen(verb);
        framed = malloc(vl + len + 1);
        if (framed == NULL) {
            free(ih);
            return FIRC_ERR_NOMEM;
        }
        memcpy(framed, verb, vl);
        if (len > 0) {
            memcpy(framed + vl, text, len);
        }
        framed[vl + len] = '\n';
        text = framed;
        len += vl + 1;
    }
    size_t done = 0;
    firc_err_t err = write_out(sl, text, len, &done);
    if (err == FIRC_OK && done < len) {
        err = keep_tail(sl, text + done, len - done);
    }
    if (err == FIRC_OK && kind == FIRC_TUN_CMD_INBOUNDS) {
        pend_push(sl, true, ih, in_n);
        ih = NULL;
    }
    free(ih);
    free(framed);
    if (err != FIRC_OK) {
        if (err != FIRC_ERR_IO && done > 0) {
            restart_child(sl);
        }
        return err;
    }
    if (kind == FIRC_TUN_CMD_MAP && n_expect > 0) {
        memcpy(&sl->map_want[sl->n_map_want], expect, n_expect * sizeof *expect);
        sl->n_map_want += n_expect;
        arm_ack(sl);
    }
    return FIRC_OK;
}

bool firc_tunsup_ready(const firc_tunsup_t *s, const char *id)
{
    return live(find_slot(s, id));
}

bool firc_tunsup_policy_auto_child(const firc_tunsup_t *s, const char *id)
{
    const slot_t *sl = find_slot(s, id);
    return sl != NULL && sl->run_policy_auto;
}

bool firc_tunsup_policy_status(const firc_tunsup_t *s, const char *id, firc_tun_policy_status_t *out)
{
    if (out == NULL) {
        return false;
    }
    memset(out, 0, sizeof *out);
    const slot_t *sl = find_slot(s, id);
    if (sl == NULL) {
        return false;
    }
    memcpy(out->policy_state, sl->st.policy_state, sizeof out->policy_state);
    memcpy(out->policy_error, sl->st.policy_error, sizeof out->policy_error);
    out->has_policy_durable_gen = sl->st.has_policy_durable_gen;
    out->policy_durable_gen = sl->st.policy_durable_gen;
    return true;
}

firc_err_t firc_tunsup_policy_clear(firc_tunsup_t *s, const char *id, firc_tun_policy_clear_fn done, void *ud)
{
    assert(pthread_equal(s->loop_thread, pthread_self()));
    slot_t *sl = find_slot(s, id);
    if (!live(sl)) {
        return FIRC_ERR_STATE;
    }
    if (!sl->run_policy_auto) {
        return FIRC_ERR_INVAL;
    }
    if (sl->policy_clear_pending) {
        return FIRC_ERR_AGAIN;
    }
    uint32_t seq = sl->policy_clear_seq + 1u;
    if (seq == 0) {
        seq = 1u; /* wrap: 0 is never a request seq */
    }
    char line[40];
    int ln = snprintf(line, sizeof line, "clear %u\n", (unsigned)seq);
    if (ln <= 0 || (size_t)ln >= sizeof line) {
        return FIRC_ERR_INVAL;
    }
    sl->policy_clear_seq = seq;
    sl->policy_clear_pending = true;
    sl->policy_clear_pending_seq = seq;
    sl->policy_clear_cb = done;
    sl->policy_clear_ud = ud;
    uint64_t ms = s->clear_timeout_ms != 0
                      ? (uint64_t)s->clear_timeout_ms
                      : (uint64_t)CLEAR_TIMEOUT_S * (uint64_t)(s->second_ms > 0 ? s->second_ms : 1);
    if (firc_loop_add_timer(s->loop, ms == 0 ? 1 : ms, 0, policy_clear_timer_cb, sl, &sl->policy_clear_timer) !=
        FIRC_OK) {
        sl->policy_clear_timer = 0;
    }
    size_t done_n = 0;
    firc_err_t err = write_out(sl, line, (size_t)ln, &done_n);
    if (err == FIRC_OK && done_n < (size_t)ln) {
        err = keep_tail(sl, line + done_n, (size_t)ln - done_n);
    }
    if (err != FIRC_OK) {
        policy_clear_cancel(sl);
        if (err != FIRC_ERR_IO && done_n > 0) {
            restart_child(sl);
        }
        return err;
    }
    return FIRC_OK;
}

void firc_tunsup_policy_clear_cancel(firc_tunsup_t *s, const char *id)
{
    slot_t *sl = find_slot(s, id);
    if (sl != NULL) {
        policy_clear_cancel(sl);
    }
}

size_t firc_tunsup_desync_snapshot(const firc_tunsup_t *s, const char *id, firc_dsy_entry_t *out, size_t cap,
                                   int64_t now_s)
{
    const slot_t *sl = find_slot(s, id);
    if (sl == NULL) {
        return 0;
    }
    size_t n = 0;
    for (int none = 0; none < 2; none++) {
        for (size_t i = sl->n_dsy; i-- > 0 && n < cap;) {
            if (dsy_entry_none(&sl->dsy[i]) == (none == 1)) {
                out[n] = sl->dsy[i];
                if (out[n].at > 0 && now_s - out[n].at > 86400) {
                    out[n].closed = false;
                }
                n++;
            }
        }
    }
    return n;
}

size_t firc_tunsup_desync_count(const firc_tunsup_t *s, const char *id)
{
    const slot_t *sl = find_slot(s, id);
    return sl != NULL ? sl->n_keys : 0;
}

void firc_tunsup_set_on_settle(firc_tunsup_t *s, void (*fn)(void *ud), void *ud)
{
    s->on_settle = fn;
    s->settle_ud = ud;
}

static void svc_send(slot_t *sl)
{
    if (sl->cfg.desync || sl->pid <= 0 || sl->terminating || sl->in_fd < 0) {
        return;
    }
    size_t len = 0;
    char *block = svc_block(sl, NULL, 0, &len);
    if (block == NULL) {
        firc_log_from(FIRC_LOG_WARN, sl->cfg.device, "out of memory, the service URLs cannot be sent, restarting");
        restart_child(sl);
        return;
    }
    size_t done = 0;
    firc_err_t err = write_out(sl, block, len, &done);
    if (err == FIRC_OK && done < len) {
        err = keep_tail(sl, block + done, len - done);
    }
    free(block);
    if (err != FIRC_OK && err != FIRC_ERR_IO) {
        firc_log_from(FIRC_LOG_WARN, sl->cfg.device, "the service URLs cannot be sent, restarting");
        restart_child(sl);
    }
}

static bool svc_url_ok(const char *u)
{
    size_t n = u != NULL ? strlen(u) : 0;
    return n > 0 && n <= FIRC_TUN_SVC_URL_MAX && strpbrk(u, "\r\n") == NULL;
}

static bool svc_same(const slot_t *sl, const char *const *urls, size_t n)
{
    if (sl->n_svc != n) {
        return false;
    }
    for (size_t i = 0; i < n; i++) {
        if (strcmp(sl->svc[i], urls[i]) != 0) {
            return false;
        }
    }
    return true;
}

firc_err_t firc_tunsup_set_svc(firc_tunsup_t *s, const char *id, const char *const *urls, size_t n)
{
    assert(pthread_equal(s->loop_thread, pthread_self()));
    slot_t *sl = find_slot(s, id);
    if (sl == NULL) {
        return FIRC_ERR_NOENT;
    }
    if (sl->cfg.desync) {
        return FIRC_ERR_STATE;
    }
    if (n > FIRC_TUN_SVC_MAX) {
        return FIRC_ERR_INVAL;
    }
    for (size_t i = 0; i < n; i++) {
        if (!svc_url_ok(urls[i])) {
            return FIRC_ERR_INVAL;
        }
    }
    if (svc_same(sl, urls, n)) {
        return FIRC_OK;
    }
    char **copy = n > 0 ? calloc(n, sizeof *copy) : NULL;
    if (n > 0 && copy == NULL) {
        return FIRC_ERR_NOMEM;
    }
    for (size_t i = 0; i < n; i++) {
        copy[i] = strdup(urls[i]);
        if (copy[i] == NULL) {
            for (size_t k = 0; k < i; k++) {
                free(copy[k]);
            }
            free(copy);
            return FIRC_ERR_NOMEM;
        }
    }
    svc_clear(sl);
    sl->svc = copy;
    sl->n_svc = n;
    svc_send(sl);
    return FIRC_OK;
}

void firc_tunsup_set_svc_interval(firc_tunsup_t *s, int seconds)
{
    assert(pthread_equal(s->loop_thread, pthread_self()));
    int v = seconds < SVC_INTERVAL_MIN_S ? SVC_INTERVAL_MIN_S : seconds > SVC_INTERVAL_MAX_S ? SVC_INTERVAL_MAX_S : seconds;
    if (v == s->svc_interval_s) {
        return;
    }
    s->svc_interval_s = v;
    for (size_t i = 0; i < s->n; i++) {
        slot_t *sl = s->v[i];
        if (!sl->gone && sl->n_svc > 0) {
            svc_send(sl);
        }
    }
}
