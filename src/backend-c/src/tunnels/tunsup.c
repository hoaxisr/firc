#define _GNU_SOURCE /* NOLINT(bugprone-reserved-identifier) */

#include "firc/tunsup.h"

#include <arpa/inet.h>
#include <assert.h>
#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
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
#include "firc/tstrat.h"
#include "firc/tunaddr.h"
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
#define ASK_S 3

static const char k_inb_verb[] = "inbounds\n";
static const char k_wake_verb[] = "wake\n";
static const char k_first_verb[] = "first\n";
static const char k_epoch_verb[] = "epoch ";
static const char k_clear_verb[] = "clear\n";
static const char k_order_verb[] = "order\n";
static const char k_fallback_verb[] = "fallback ";
static const char k_svc_verb[] = "svc ";
static const char k_net_verb[] = "net\n";
static const char k_list_verb[] = "list";
static const char k_forget_verb[] = "forget";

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

typedef struct ask {
    struct ask *next;
    struct slot *sl;
    uint32_t req;
    int timer;
    firc_dsy_entry_t *rows;
    size_t n;
    firc_dsy_ask_fn fn;
    firc_tun_flow_t *flows;
    size_t n_flows;
    int *pos;
    size_t n_pos;
    firc_tun_flows_fn flows_fn;
    void *ud;
} ask_t;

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
    size_t *pin_want;
    size_t n_pin_want;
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
    bool net_owed;
    bool order_owed;
    firc_dsy_entry_t dsy[FIRC_TUN_DSY_KEEP];
    size_t n_dsy;
    uint32_t n_keys;
    firc_dsy_own_t own[FIRC_DSY_OWN_MAX];
    size_t n_own;
    ask_t *asks;
    char **svc;
    size_t n_svc;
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
    uint32_t ask_seq;
    char tcp_pool[2][INET6_ADDRSTRLEN + 4];
    char *check_url;
    int svc_interval_s;
    int settle_timer;
    int owed_timer;
    void (*on_settle)(void *ud);
    void *settle_ud;
};

static void spawn(slot_t *sl);
static bool must_wait(const slot_t *sl);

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

static void free_check_urls(char *v[FIRC_TUN_MAX_CHECK_URLS], size_t n)
{
    for (size_t i = 0; i < n && i < FIRC_TUN_MAX_CHECK_URLS; i++) {
        free(v[i]);
        v[i] = NULL;
    }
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
    char *urls[FIRC_TUN_MAX_CHECK_URLS] = {0};
    bool ok = true;
    for (size_t i = 0; i < src->n_check_urls && i < FIRC_TUN_MAX_CHECK_URLS; i++) {
        urls[i] = dup_or_null(src->check_urls[i], &ok);
    }
    char *bw_url = dup_or_null(src->bw.url, &ok);
    if (!ok) {
        free(bw_url);
        free_check_urls(urls, src->n_check_urls);
        free_src(v, src->n_src);
        return FIRC_ERR_NOMEM;
    }
    free_src(dst->src, dst->n_src);
    free_check_urls(dst->check_urls, dst->n_check_urls);
    free(dst->bw.url);
    *dst = *src;
    dst->src = v;
    dst->bw.url = bw_url;
    dst->n_check_urls = src->n_check_urls < FIRC_TUN_MAX_CHECK_URLS ? src->n_check_urls : FIRC_TUN_MAX_CHECK_URLS;
    memset(dst->check_urls, 0, sizeof dst->check_urls);
    memcpy(dst->check_urls, urls, sizeof urls);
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

static void own_clear(slot_t *sl)
{
    for (size_t i = 0; i < sl->n_own; i++) {
        free(sl->own[i].names);
    }
    sl->n_own = 0;
}

static ask_t *ask_find(slot_t *sl, uint32_t req)
{
    ask_t *a = sl->asks;
    while (a != NULL && a->req != req) {
        a = a->next;
    }
    return a;
}

static void ask_done(ask_t *a, firc_err_t err)
{
    ask_t **at = &a->sl->asks;
    while (*at != a) {
        at = &(*at)->next;
    }
    *at = a->next;
    drop_timer(a->sl->s, &a->timer);
    if (a->flows_fn != NULL) {
        a->flows_fn(err, a->flows, a->n_flows, a->ud);
        a->flows = NULL;
    } else {
        a->fn(err, a->rows, a->n, a->ud);
    }
    free(a->flows);
    free(a->pos);
    free(a->rows);
    free(a);
}

static void ask_late(firc_loop_t *loop, void *ud)
{
    (void)loop;
    ask_t *a = ud;
    a->timer = 0;
    ask_done(a, FIRC_ERR_TIMEOUT);
}

static void release_io(slot_t *sl)
{
    while (sl->asks != NULL) {
        ask_done(sl->asks, FIRC_ERR_IO);
    }
    close_in(sl);
    drop_fd(sl->s, &sl->out_fd);
    drop_fd(sl->s, &sl->err_fd);
    drop_timer(sl->s, &sl->reap_timer);
    drop_timer(sl->s, &sl->kill_timer);
    drop_timer(sl->s, &sl->ack_timer);
    sl->acks = 0;
    pend_drop(sl);
    sl->n_map_want = 0;
    sl->n_pin_want = 0;
    sl->ready = false;
    sl->net_owed = false;
    sl->n_dsy = 0;
    sl->n_keys = 0;
    own_clear(sl);
    memset(&sl->out_lines, 0, sizeof sl->out_lines);
    memset(&sl->err_lines, 0, sizeof sl->err_lines);
}

static bool net_due(const slot_t *sl)
{
    return !sl->gone && !sl->cfg.desync && sl->pid > 0 && !sl->terminating;
}

static void send_net(slot_t *sl)
{
    if (!net_due(sl) || !sl->ready || sl->in_fd < 0 || sl->in_off < sl->in_len) {
        return;
    }
    ssize_t n;
    do {
        n = write(sl->in_fd, k_net_verb, sizeof k_net_verb - 1);
    } while (n < 0 && errno == EINTR);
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
    free_src(sl->cfg.src, sl->cfg.n_src);
    free_check_urls(sl->cfg.check_urls, sl->cfg.n_check_urls);
    free(sl->cfg.bw.url);
    sl->cfg.bw.url = NULL;
    free(sl->ix);
    free(sl->map_want);
    free(sl->pin_want);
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
    let_go(sl);
    sl->owed = false;
    release_io(sl);
    sl->pid = 0;
    sl->run_dev[0] = 0;
    sl->st.last_exit = code;
    sl->st.n_active = 0;
    reaped(sl, dev, pid);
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
        if (o->deferred && o->pid <= 0 && !o->gone && o->cfg.enable && !must_wait(o)) {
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

static void took_count(size_t *want_q, size_t *n, firc_tev_t *ev)
{
    if (*n == 0) {
        return;
    }
    size_t want = want_q[0];
    memmove(&want_q[0], &want_q[1], (*n - 1) * sizeof *want_q);
    (*n)--;
    ev->expect = (int)want;
    ev->drift = ev->count < 0 || (size_t)ev->count != want;
}

static bool known_index(const slot_t *sl, int index)
{
    return !sl->drift && index >= 0 && (size_t)index < sl->n_ix;
}

static size_t g_node_walks;

size_t firc_tunsup_node_walks_for_test(void)
{
    return g_node_walks;
}

static int pos_of(const slot_t *sl, int index)
{
    if (!known_index(sl, index)) {
        return -1;
    }
    g_node_walks++;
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
                  sl->acks > 0 ? "node list" : sl->n_map_want > 0 ? "address map" : "pin table", ACK_S);
    restart_child(sl);
}

static void arm_ack(slot_t *sl)
{
    if (sl->ack_timer != 0 || (sl->acks == 0 && sl->n_map_want == 0 && sl->n_pin_want == 0) || !sl->ready || sl->terminating) {
        return;
    }
    if (firc_loop_add_timer(sl->s->loop, (uint64_t)ACK_S * (uint64_t)sl->s->second_ms, 0, ack_cb, sl,
                            &sl->ack_timer) != FIRC_OK) {
        sl->ack_timer = 0;
    }
}

static size_t dsy_find(const slot_t *sl, const char *key, bool quic)
{
    for (size_t i = 0; i < sl->n_dsy; i++) {
        if (sl->dsy[i].quic == quic && strcmp(sl->dsy[i].key, key) == 0) {
            return i;
        }
    }
    return sl->n_dsy;
}

static bool dsy_none(uint8_t via, const char *strategy, uint32_t wins)
{
    return via != FIRC_DSY_VIA_FALLBACK && strcmp(strategy, "none") == 0 && wins > 0;
}

static size_t dsy_oldest_none(const slot_t *sl)
{
    for (size_t i = 0; i < sl->n_dsy; i++) {
        if (dsy_none(sl->dsy[i].via, sl->dsy[i].strategy, sl->dsy[i].wins)) {
            return i;
        }
    }
    return sl->n_dsy;
}

static bool dsy_forgotten(const firc_dsy_entry_t *e, int64_t now_s)
{
    return e->seen > 0 && now_s - e->seen > 86400;
}

static void drop_forgotten(slot_t *sl, int64_t now_s)
{
    size_t kept = 0;
    for (size_t i = 0; i < sl->n_dsy; i++) {
        if (!dsy_forgotten(&sl->dsy[i], now_s)) {
            sl->dsy[kept++] = sl->dsy[i];
        }
    }
    sl->n_dsy = kept;
}

static void dsy_drop(slot_t *sl, size_t at)
{
    memmove(&sl->dsy[at], &sl->dsy[at + 1], (sl->n_dsy - at - 1) * sizeof sl->dsy[0]);
    sl->n_dsy--;
}

static void dsy_fill(firc_dsy_entry_t *e, const firc_tev_t *ev)
{
    memcpy(e->key, ev->key, sizeof e->key);
    memcpy(e->strategy, ev->dsy_strategy, sizeof e->strategy);
    e->wins = ev->wins;
    e->losses = ev->losses;
    e->at = ev->at;
    e->seen = ev->seen;
    e->quic = ev->dsy_quic;
    e->closed = ev->dsy_closed;
    e->via = ev->dsy_via;
    e->learning = ev->dsy_learning;
    e->retry_at = ev->retry_at;
}

static void keep_dsy(slot_t *sl, const firc_tev_t *ev)
{
    sl->n_keys = ev->dsy_keys;
    if (ev->dsy_reset) {
        sl->n_dsy = 0;
        own_clear(sl);
        return;
    }
    size_t at = dsy_find(sl, ev->key, ev->dsy_quic);
    if (ev->dsy_gone) {
        if (at < sl->n_dsy) {
            dsy_drop(sl, at);
        }
        return;
    }
    drop_forgotten(sl, ev->seen);
    at = dsy_find(sl, ev->key, ev->dsy_quic);
    if (at == sl->n_dsy && sl->n_dsy == FIRC_TUN_DSY_KEEP) {
        at = dsy_oldest_none(sl);
        if (at == sl->n_dsy) {
            if (dsy_none(ev->dsy_via, ev->dsy_strategy, ev->wins)) {
                return;
            }
            at = 0;
        }
    }
    if (at < sl->n_dsy) {
        dsy_drop(sl, at);
    }
    dsy_fill(&sl->dsy[sl->n_dsy++], ev);
}

static void on_ask_line(slot_t *sl, const firc_tev_t *ev)
{
    ask_t *a = ask_find(sl, ev->req);
    if (a == NULL || (a->flows_fn != NULL) != (ev->kind == FIRC_TEV_FLOWEND)) {
        return;
    }
    if (ev->kind == FIRC_TEV_FLOWEND) {
        ask_done(a, FIRC_OK);
    } else if (ev->kind == FIRC_TEV_DSYEND) {
        if (a->rows != NULL && a->n != (size_t)ev->count) {
            firc_log_from(FIRC_LOG_WARN, sl->cfg.device, "strategy memory: %zu of %d names were readable", a->n, ev->count);
        }
        ask_done(a, a->rows == NULL && ev->count == 0 ? FIRC_ERR_NOENT : FIRC_OK);
    } else if (a->rows != NULL && a->n < FIRC_TUN_DSY_MAX) {
        dsy_fill(&a->rows[a->n++], ev);
    }
}

static void keep_own(slot_t *sl, const firc_tev_t *ev)
{
    size_t at = 0;
    while (at < sl->n_own && strcmp(sl->own[at].id, ev->dsy_strategy) != 0) {
        at++;
    }
    if (at == FIRC_DSY_OWN_MAX) {
        return;
    }
    char **names = NULL;
    if (ev->n_own_names > 0) {
        size_t text = 0;
        for (size_t i = 0; i < ev->n_own_names; i++) {
            text += strlen(ev->own_names + text) + 1;
        }
        names = malloc(ev->n_own_names * sizeof *names + text);
        if (names == NULL) {
            return;
        }
        char *p = memcpy(names + ev->n_own_names, ev->own_names, text);
        for (size_t i = 0; i < ev->n_own_names; i++, p += strlen(p) + 1) {
            names[i] = p;
        }
    }
    firc_dsy_own_t *o = &sl->own[at];
    if (at == sl->n_own) {
        sl->n_own++;
    } else {
        free(o->names);
    }
    snprintf(o->id, sizeof o->id, "%s", ev->dsy_strategy);
    o->tried = ev->own_tried;
    o->won = ev->own_won;
    o->names = names;
    o->n_names = ev->n_own_names;
}

static int flow_pos(const slot_t *sl, ask_t *a, int index)
{
    if (!known_index(sl, index)) {
        return -1;
    }
    if (a->pos == NULL) {
        a->pos = calloc(sl->n_ix, sizeof *a->pos);
        a->n_pos = a->pos != NULL ? sl->n_ix : 0;
    }
    if ((size_t)index >= a->n_pos) {
        return pos_of(sl, index);
    }
    if (a->pos[index] == 0) {
        a->pos[index] = pos_of(sl, index) + 2;
    }
    return a->pos[index] - 2;
}

static void on_flow_line(slot_t *sl, const char *line, size_t len)
{
    uint32_t req = 0;
    firc_tun_flow_t f;
    if (!firc_tun_flow_parse(line, len, &req, &f)) {
        return;
    }
    ask_t *a = ask_find(sl, req);
    if (a == NULL || a->flows_fn == NULL || a->n_flows >= FIRC_TUN_FLOWS_MAX) {
        return;
    }
    if (a->n_flows % 256 == 0) {
        firc_tun_flow_t *v = realloc(a->flows, (a->n_flows + 256) * sizeof *v);
        if (v == NULL) {
            return;
        }
        a->flows = v;
    }
    f.pos = flow_pos(sl, a, f.index);
    a->flows[a->n_flows++] = f;
}

static void on_out_line(const char *line, size_t len, void *ud)
{
    slot_t *sl = ud;
    if (len > 5 && memcmp(line, "flow ", 5) == 0) {
        on_flow_line(sl, line, len);
        return;
    }
    firc_tev_t ev;
    firc_tun_event_parse(line, len, &ev);
    if (sl->terminating && (ev.kind == FIRC_TEV_READY || ev.kind == FIRC_TEV_ACTIVE || ev.kind == FIRC_TEV_NO_NODE ||
                            ev.kind == FIRC_TEV_NODE_UP || ev.kind == FIRC_TEV_NODE_DOWN || ev.kind == FIRC_TEV_CHECK ||
                            ev.kind == FIRC_TEV_SVC || ev.kind == FIRC_TEV_BW || ev.kind == FIRC_TEV_BW_NODE)) {
        return;
    }
    switch (ev.kind) {
    case FIRC_TEV_READY:
        if (ev.dev[0] == 0) {
            warn_bad_once(sl);
            return;
        }
        sl->ready = true;
        if (sl->cfg.desync) {
            put_status(sl, FIRC_TUN_ST_UP);
        }
        arm_ack(sl);
        if (sl->net_owed) {
            sl->net_owed = false;
            send_net(sl);
        }
        if (sl->order_owed) {
            sl->order_owed = false;
            (void)firc_tunsup_command(sl->s, sl->cfg.id, FIRC_TUN_CMD_ORDER, NULL, 0, NULL, 0);
        }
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
        took_count(sl->map_want, &sl->n_map_want, &ev);
        drop_timer(sl->s, &sl->ack_timer);
        arm_ack(sl);
        break;
    case FIRC_TEV_PINS:
        took_count(sl->pin_want, &sl->n_pin_want, &ev);
        drop_timer(sl->s, &sl->ack_timer);
        arm_ack(sl);
        break;
    case FIRC_TEV_PINLOST:
        if (!sl->cfg.desync) {
            return;
        }
        break;
    case FIRC_TEV_SVC:
        if (sl->cfg.desync) {
            return;
        }
        break;
    case FIRC_TEV_BW:
    case FIRC_TEV_BW_NODE:
        if (sl->cfg.desync) {
            return;
        }
        ev.pos = pos_of(sl, ev.index);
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
    case FIRC_TEV_DSYROW:
    case FIRC_TEV_DSYEND:
    case FIRC_TEV_FLOWEND:
        on_ask_line(sl, &ev);
        return;
    case FIRC_TEV_DSYOWN:
        if (sl->cfg.desync) {
            keep_own(sl, &ev);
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
    for (int i = 0; i < FIRC_TUN_READS; i++) {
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

static int start_child(firc_tunsup_t *s, const char *const argv[], pid_t *pid, int *in_fd, int *out_fd,
                       int *err_fd)
{
    int in[2] = {-1, -1};
    int out[2] = {-1, -1};
    int err[2] = {-1, -1};
    if (pipe2(in, O_CLOEXEC) != 0 || pipe2(out, O_CLOEXEC) != 0 || pipe2(err, O_CLOEXEC) != 0) {
        int e = errno;
        close_pair(in);
        close_pair(out);
        close_pair(err);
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
        rc = posix_spawnp(pid, s->binary, &fa, &attr, (char *const *)argv, environ);
    }
    if (attr_ok) {
        posix_spawnattr_destroy(&attr);
    }
    if (fa_ok) {
        posix_spawn_file_actions_destroy(&fa);
    }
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

static bool must_wait(const slot_t *sl)
{
    const firc_tunsup_t *s = sl->s;
    for (size_t i = 0; i < s->n; i++) {
        const slot_t *o = s->v[i];
        if (o != sl && o->pid > 0 && (firc_tundev_name_index(o->run_dev) == firc_tunnel_index(&sl->cfg) ||
                                      strcmp(o->cfg.id, sl->cfg.id) == 0)) {
            return true;
        }
    }
    return false;
}

static void spawn_past(slot_t *sl, bool open)
{
    firc_tunsup_t *s = sl->s;
    const firc_tunnel_t *t = &sl->cfg;
    sl->net_owed = false;
    sl->order_owed = false;
    sl->deferred = must_wait(sl);
    if (sl->deferred) {
        firc_log_from(FIRC_LOG_INFO, t->device, "waiting for the previous process to exit");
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
    char sel_iv[16];
    char tolerance[16];
    char idle_tmo[16];
    char bw_min[16];
    char bw_tol[16];
    char bw_iv[16];
    char bw_tmo[16];
    char bw_mib[16];
    char bw_day[16];
    char bw_conf[16];
    char bw_sel_iv[16];
    char mark[16];
    char dfb_mark[16];
    char tcp_port[8];
    char uplink[sizeof t->uplink_ref + 8];
    char mem[PATH_MAX];
    bool bw = !t->desync && t->bw.url != NULL && t->bw.url[0] != '\0';
    if ((t->desync && !firc_tunnel_desync_path(t->id, mem, sizeof mem)) ||
        (bw && !firc_tunnel_bw_path(t->id, mem, sizeof mem))) {
        firc_log_from(FIRC_LOG_ERROR, t->device, "the %s memory path is too long, not started",
                      bw ? "bandwidth" : "desync");
        sl->st.n_active = 0;
        set_status(sl, FIRC_TUN_ST_BAD_CONFIG);
        return;
    }
    snprintf(tcp_port, sizeof tcp_port, "%u", (unsigned)firc_tunnel_tcp_port(t));
    snprintf(active, sizeof active, "%d", t->active);
    snprintf(interval, sizeof interval, "%d", t->interval_s);
    snprintf(silence, sizeof silence, "%d", t->silence_s);
    snprintf(timeout, sizeof timeout, "%d", t->timeout_s);
    snprintf(sel_iv, sizeof sel_iv, "%d", t->selected_check_interval_s);
    snprintf(tolerance, sizeof tolerance, "%d", t->tolerance_ms);
    snprintf(idle_tmo, sizeof idle_tmo, "%d", t->idle_timeout_s);
    snprintf(bw_min, sizeof bw_min, "%d", t->bw.min_mbps);
    snprintf(bw_tol, sizeof bw_tol, "%d", t->bw.speed_tolerance);
    snprintf(bw_iv, sizeof bw_iv, "%d", t->bw.interval_s);
    snprintf(bw_tmo, sizeof bw_tmo, "%d", t->bw.timeout_s);
    snprintf(bw_mib, sizeof bw_mib, "%d", t->bw.sample_mib);
    snprintf(bw_day, sizeof bw_day, "%d", t->bw.budget_mib);
    snprintf(bw_conf, sizeof bw_conf, "%d", t->bw.confirmations);
    snprintf(bw_sel_iv, sizeof bw_sel_iv, "%d", t->bw.selected_interval_s);
    snprintf(mark, sizeof mark, "0x%x", (unsigned)sl->mark);
    snprintf(dfb_mark, sizeof dfb_mark, "0x%x", (unsigned)sl->dfb_mark);
    snprintf(uplink, sizeof uplink, "%s%s",
             t->uplink == FIRC_UPLINK_IFACE ? "iface:" : t->uplink == FIRC_UPLINK_TUNNEL ? "tunnel:" : "auto",
             t->uplink_ref);
    const char *argv[96];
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
        if (strcmp(t->select, "latency") == 0) {
            argv[a++] = "--select";
            argv[a++] = "latency";
            if (t->selected_check_interval_s > 0) {
                argv[a++] = "--selected-check-interval";
                argv[a++] = sel_iv;
            }
            if (t->tolerance_ms != 50) {
                argv[a++] = "--tolerance";
                argv[a++] = tolerance;
            }
        }
        if (t->idle_timeout_set) {
            argv[a++] = "--idle-timeout";
            argv[a++] = idle_tmo;
        }
        if (t->interrupt[0] != '\0' && strcmp(t->interrupt, "dead") != 0) {
            argv[a++] = "--interrupt";
            argv[a++] = t->interrupt;
        }
        if (bw) {
            const char *const pairs[][2] = {
                {"--bw-url", t->bw.url},          {"--bw-strategy", t->bw.strategy},
                {"--bw-min-mbps", bw_min},        {"--bw-speed-tolerance", bw_tol},
                {"--bw-interval", bw_iv},         {"--bw-timeout", bw_tmo},
                {"--bw-sample-mib", bw_mib},      {"--bw-budget-mib", bw_day},
                {"--bw-confirmations", bw_conf},  {"--bw-selected-interval", bw_sel_iv},
                {t->bw.adaptive ? "--bw-adaptive" : NULL, NULL},
                {"--bw-mem", mem},                {"--bw-uplink", uplink},
            };
            for (size_t i = 0; i < sizeof pairs / sizeof pairs[0]; i++) {
                for (size_t k = 0; k < 2 && pairs[i][k] != NULL; k++) {
                    argv[a++] = pairs[i][k];
                }
            }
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
        if (s->tcp_pool[0][0] != '\0') {
            argv[a++] = "--tcp-pool";
            argv[a++] = s->tcp_pool[0];
        }
        if (s->tcp_pool[1][0] != '\0' && !t->desync) {
            argv[a++] = "--tcp-pool6";
            argv[a++] = s->tcp_pool[1];
        }
    }
    if (!t->desync) {
        bool emitted = false;
        for (size_t i = 0; i < t->n_check_urls && i < FIRC_TUN_MAX_CHECK_URLS; i++) {
            if (t->check_urls[i] == NULL || t->check_urls[i][0] == '\0') {
                continue;
            }
            argv[a++] = "--check-url";
            argv[a++] = t->check_urls[i];
            emitted = true;
        }
        if (emitted && t->check_status[0] != '\0') {
            argv[a++] = "--check-status";
            argv[a++] = t->check_status;
        } else if (!emitted && s->check_url != NULL) {
            argv[a++] = "--check-url";
            argv[a++] = s->check_url;
        }
    }
    if (t->desync) {
        argv[a++] = "--desync";
        argv[a++] = "--desync-mem";
        argv[a++] = mem;
        argv[a++] = "--desync-strategies";
        argv[a++] = firc_strat_dir();
        argv[a++] = "--desync-blobs";
        argv[a++] = firc_strat_files_dir();
        if (sl->dfb_mark != 0) {
            argv[a++] = "--desync-fallback-mark";
            argv[a++] = dfb_mark;
        }
    }
    assert(a < sizeof argv / sizeof argv[0]);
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
    int rc = sl->in_buf == NULL ? ENOMEM : start_child(s, argv, &sl->pid, &sl->in_fd, &sl->out_fd, &sl->err_fd);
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

static void spawn(slot_t *sl)
{
    spawn_past(sl, false);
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
    drop_timer(sl->s, &sl->ack_timer);
    sl->owed = false;
    sl->net_owed = false;
    if (sl->terminating && sl->kill_timer != 0) {
        return;
    }
    sl->terminating = true;
    drop_timer(sl->s, &sl->kill_timer);
    if (firc_loop_add_timer(sl->s->loop, (uint64_t)TERM_GRACE_S * (uint64_t)sl->s->second_ms, 0, kill_cb, sl, &sl->kill_timer) != FIRC_OK) {
        sl->kill_timer = 0;
    }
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

static void retire(firc_tunsup_t *s, slot_t *sl)
{
    if (sl->pid > 0) {
        sl->gone = true;
        drop_timer(s, &sl->restart_timer);
        terminate(sl);
        return;
    }
    slot_remove(s, sl);
}

static void reconfigure(slot_t *sl, const firc_tunnel_t *t, uint32_t mark, uint32_t dfb_mark)
{
    if (copy_cfg(&sl->cfg, t) != FIRC_OK) {
        firc_log_from(FIRC_LOG_WARN, t->device, "out of memory, left as it was");
        return;
    }
    sl->mark = mark;
    sl->dfb_mark = dfb_mark;
    snprintf(sl->st.device, sizeof sl->st.device, "%s", t->device);
    sl->next_backoff_s = BACKOFF_BASE_S;
    sl->deferred = false;
    ungate(sl);
    sl->nudging = false;
    drop_timer(sl->s, &sl->restart_timer);
    if (sl->pid > 0) {
        terminate(sl);
    } else if (t->enable) {
        spawn(sl);
    } else {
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
    if (sl->pid > 0) {
        terminate(sl);
    } else if (!sl->deferred) {
        spawn(sl);
    }
}

static void update_nodes(slot_t *sl, const firc_tunnel_t *t, uint32_t mark, uint32_t dfb_mark)
{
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
    sl->st.last_exit = r == sl->pid ? exit_code(status) : -1;
    sl->pid = 0;
    return true;
}

void firc_tunsup_stop(firc_tunsup_t *s, int grace_ms)
{
    assert(pthread_equal(s->loop_thread, pthread_self()));
    drop_timer(s, &s->settle_timer);
    drop_timer(s, &s->owed_timer);
    for (size_t i = 0; i < s->n; i++) {
        slot_t *sl = s->v[i];
        release_io(sl);
        drop_timer(s, &sl->restart_timer);
        ungate(sl);
        sl->stop_pid = sl->pid;
        if (sl->pid > 0) {
            kill(sl->pid, SIGTERM);
        }
    }
    int64_t t0 = now_ms();
    for (;;) {
        size_t left = 0;
        for (size_t i = 0; i < s->n; i++) {
            if (s->v[i]->pid > 0 && !reap_now(s->v[i])) {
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
            kill(sl->pid, SIGKILL);
            int status = 0;
            pid_t r;
            do {
                r = waitpid(sl->pid, &status, 0);
            } while (r < 0 && errno == EINTR);
            sl->st.last_exit = r == sl->pid ? exit_code(status) : -1;
            sl->pid = 0;
        }
        let_go(sl);
        sl->owed = false;
        sl->terminating = false;
        sl->deferred = false;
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
    free(s->binary);
    free(s->check_url);
    free(s);
}

void firc_tunsup_set_on_reap(firc_tunsup_t *s, firc_tun_reap_fn fn, void *ud)
{
    s->on_reap = fn;
    s->reap_ud = ud;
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
    spawn_past(sl, true);
}

bool firc_tunsup_holds_device(const firc_tunsup_t *s, const char *device)
{
    for (size_t i = 0; i < s->n; i++) {
        if (s->v[i]->pid > 0 && strcmp(s->v[i]->run_dev, device) == 0) {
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
        if (s->v[i]->pid > 0 && strcmp(s->v[i]->cfg.id, id) == 0) {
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
    }
    return false;
}

static void *(*g_realloc)(void *p, size_t n) = realloc;

void firc_tunsup_set_realloc_for_test(void *(*fn)(void *p, size_t n))
{
    g_realloc = fn != NULL ? fn : realloc;
}

void firc_tunsup_set_second_ms_for_test(firc_tunsup_t *s, int ms)
{
    s->second_ms = ms;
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
    for (size_t i = 0; i < s->n && !s->stopped; i++) {
        slot_t *sl = s->v[i];
        if (sl->ready) {
            send_net(sl);
        } else if (net_due(sl)) {
            sl->net_owed = true;
        }
    }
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
        if (s->stopped || sl->gone || sl->cfg.desync || sl->cfg.n_check_urls > 0 || sl->pid <= 0 || sl->terminating) {
            continue;
        }
        firc_log_from(FIRC_LOG_INFO, sl->cfg.device, "the check URL changed, restarting");
        restart_child(sl);
    }
}

void firc_tunsup_set_tcp_pool(firc_tunsup_t *s, const firc_ip_t *base, uint8_t len)
{
    char text[INET6_ADDRSTRLEN];
    bool v6 = base->len == 16;
    s->tcp_pool[v6][0] = '\0';
    if (len != 0 && inet_ntop(v6 ? AF_INET6 : AF_INET, base->b, text, sizeof text) != NULL) {
        snprintf(s->tcp_pool[v6], sizeof s->tcp_pool[v6], "%s/%u", text, len);
    }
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

static firc_err_t send_text(slot_t *sl, const char *text, size_t len)
{
    size_t done = 0;
    firc_err_t err = write_out(sl, text, len, &done);
    if (err == FIRC_OK && done < len) {
        err = keep_tail(sl, text + done, len - done);
    }
    if (err != FIRC_OK && err != FIRC_ERR_IO && done > 0) {
        restart_child(sl);
    }
    return err;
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
    if (kind == FIRC_TUN_CMD_CLEAR || kind == FIRC_TUN_CMD_ORDER) {
        const char *verb = kind == FIRC_TUN_CMD_CLEAR ? k_clear_verb : k_order_verb;
        *n = strlen(verb);
        memcpy(line, verb, *n);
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
    if (kind == FIRC_TUN_CMD_ORDER && sl != NULL && sl->cfg.desync && sl->pid > 0 && !sl->ready && !sl->terminating) {
        sl->order_owed = true;
        return FIRC_OK;
    }
    if (!live(sl)) {
        return FIRC_ERR_STATE;
    }
    char verb_line[sizeof k_epoch_verb + 16];
    if (kind == FIRC_TUN_CMD_EPOCH || kind == FIRC_TUN_CMD_CLEAR || kind == FIRC_TUN_CMD_ORDER ||
        kind == FIRC_TUN_CMD_FALLBACK) {
        size_t vn = 0;
        firc_err_t verr = desync_line(sl, kind, text, len, verb_line, &vn);
        if (verr != FIRC_OK) {
            return verr;
        }
        text = verb_line;
        len = vn;
    }
    bool counted = (kind == FIRC_TUN_CMD_MAP || kind == FIRC_TUN_CMD_PINS) && n_expect > 0;
    size_t **want_q = kind == FIRC_TUN_CMD_PINS ? &sl->pin_want : &sl->map_want;
    size_t *n_want = kind == FIRC_TUN_CMD_PINS ? &sl->n_pin_want : &sl->n_map_want;
    if (counted) {
        size_t *grown = g_realloc(*want_q, (*n_want + n_expect) * sizeof *grown);
        if (grown == NULL) {
            return FIRC_ERR_NOMEM;
        }
        *want_q = grown;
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
    if (kind == FIRC_TUN_CMD_INBOUNDS || kind == FIRC_TUN_CMD_WAKE || kind == FIRC_TUN_CMD_FIRST) {
        const char *verb = kind == FIRC_TUN_CMD_WAKE ? k_wake_verb : kind == FIRC_TUN_CMD_FIRST ? k_first_verb : k_inb_verb;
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
    firc_err_t err = send_text(sl, text, len);
    if (err == FIRC_OK && kind == FIRC_TUN_CMD_INBOUNDS) {
        pend_push(sl, true, ih, in_n);
        ih = NULL;
    }
    free(ih);
    free(framed);
    if (err != FIRC_OK) {
        return err;
    }
    if (counted) {
        memcpy(&(*want_q)[*n_want], expect, n_expect * sizeof *expect);
        *n_want += n_expect;
        arm_ack(sl);
    }
    return FIRC_OK;
}

firc_err_t firc_tunsup_desync_ask(firc_tunsup_t *s, const char *id, const char *forget, bool quic, firc_dsy_ask_fn fn,
                                  void *ud)
{
    assert(pthread_equal(s->loop_thread, pthread_self()));
    slot_t *sl = find_slot(s, id);
    if (!live(sl) || !sl->cfg.desync) {
        return FIRC_ERR_STATE;
    }
    ask_t *a = calloc(1, sizeof *a);
    if (a == NULL) {
        return FIRC_ERR_NOMEM;
    }
    *a = (ask_t){.sl = sl, .fn = fn, .ud = ud};
    a->rows = forget == NULL ? malloc(FIRC_TUN_DSY_MAX * sizeof *a->rows) : NULL;
    if (forget == NULL && a->rows == NULL) {
        free(a);
        return FIRC_ERR_NOMEM;
    }
    s->ask_seq = s->ask_seq == UINT32_MAX ? 1 : s->ask_seq + 1;
    a->req = s->ask_seq;
    char line[FIRC_DSY_KEY_MAX + 32];
    int len = forget == NULL ? snprintf(line, sizeof line, "%s %" PRIu32 "\n", k_list_verb, a->req)
                             : snprintf(line, sizeof line, "%s %" PRIu32 " %s %s\n", k_forget_verb, a->req,
                                        quic ? "quic" : "tcp", forget);
    firc_err_t err = len > 0 && (size_t)len < sizeof line ? FIRC_OK : FIRC_ERR_INVAL;
    if (err == FIRC_OK) {
        err = firc_loop_add_timer(s->loop, (uint64_t)ASK_S * (uint64_t)s->second_ms, 0, ask_late, a, &a->timer);
    }
    if (err == FIRC_OK) {
        err = send_text(sl, line, (size_t)len);
    }
    if (err != FIRC_OK) {
        drop_timer(s, &a->timer);
        free(a->rows);
        free(a);
        return err;
    }
    a->next = sl->asks;
    sl->asks = a;
    return FIRC_OK;
}

firc_err_t firc_tunsup_flows_ask(firc_tunsup_t *s, const char *id, int wait_ms, firc_tun_flows_fn fn, void *ud)
{
    assert(pthread_equal(s->loop_thread, pthread_self()));
    slot_t *sl = find_slot(s, id);
    if (!live(sl)) {
        return FIRC_ERR_STATE;
    }
    ask_t *a = calloc(1, sizeof *a);
    if (a == NULL) {
        return FIRC_ERR_NOMEM;
    }
    *a = (ask_t){.sl = sl, .flows_fn = fn, .ud = ud};
    s->ask_seq = s->ask_seq == UINT32_MAX ? 1 : s->ask_seq + 1;
    a->req = s->ask_seq;
    char line[32];
    int len = snprintf(line, sizeof line, "flows %" PRIu32 "\n", a->req);
    firc_err_t err = firc_loop_add_timer(s->loop, (uint64_t)wait_ms, 0, ask_late, a, &a->timer);
    if (err == FIRC_OK) {
        err = send_text(sl, line, (size_t)len);
    }
    if (err != FIRC_OK) {
        drop_timer(s, &a->timer);
        free(a);
        return err;
    }
    a->next = sl->asks;
    sl->asks = a;
    return FIRC_OK;
}

bool firc_tunsup_ready(const firc_tunsup_t *s, const char *id)
{
    return live(find_slot(s, id));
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
            const firc_dsy_entry_t *e = &sl->dsy[i];
            if (!dsy_forgotten(e, now_s) && dsy_none(e->via, e->strategy, e->wins) == (none == 1)) {
                out[n++] = *e;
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

bool firc_tunsup_desync_full(const firc_tunsup_t *s, const char *id)
{
    const slot_t *sl = find_slot(s, id);
    return sl != NULL && sl->n_dsy == FIRC_TUN_DSY_KEEP;
}

const firc_dsy_own_t *firc_tunsup_own(const firc_tunsup_t *s, const char *id, size_t *n)
{
    const slot_t *sl = find_slot(s, id);
    *n = sl != NULL ? sl->n_own : 0;
    return *n > 0 ? sl->own : NULL;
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
