#include "firc/sub_worker.h"

#include <pthread.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#include "firc/listcache.h"
#include "firc/listindex.h"
#include "firc/log.h"
#include "firc/sub_fetch.h"
#include "firc/subparse.h"

/* at most one mid-transfer progress event per this many ms; each costs the loop a wakeup and a write */
#define FIRC_SUB_FETCH_PROGRESS_MIN_MS 200u
#define FIRC_SUB_EMIT_RETRY_MS 10u
#define FIRC_SUB_WARNED_SLOTS 64u
#define FIRC_SUB_URL_CLIP 200

typedef struct warned {
    char key[17];
    uint8_t hash[8];
} warned_t;

typedef struct warned_set {
    warned_t slot[FIRC_SUB_WARNED_SLOTS];
    size_t n;
    size_t next;
} warned_set_t;

void firc_sub_event_free(firc_sub_event_t *ev)
{
    if (ev == NULL) {
        return;
    }
    firc_sub_rules_free(&ev->rules);
    free(ev);
}

typedef struct job_state {
    firc_cancel_t *cut;
    _Atomic uint32_t mark;
    _Atomic bool targets_off;
} job_state_t;

typedef struct run_ctx {
    const firc_sub_job_t *job;
    job_state_t *st;
    firc_cancel_t *cancel;
    firc_sub_event_fn emit;
    void *ud;
    uint64_t last_ms;
    uint32_t mark;
} run_ctx_t;

static uint64_t mono_ms(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000 + (uint64_t)ts.tv_nsec / 1000000;
}

static void sleep_ms(unsigned ms)
{
    struct timespec ts = {.tv_sec = 0, .tv_nsec = (long)ms * 1000000L};
    nanosleep(&ts, NULL);
}

/* check-then-emit, not atomic: a raise landing between the two still hands over one event, by design */
static void post(run_ctx_t *c, firc_sub_event_t *ev)
{
    if (ev == NULL) {
        return;
    }
    ev->group_id = c->job->group_id;
    ev->list_id = c->job->list_id;
    ev->seq = c->job->seq;
    for (;;) {
        if (firc_cancel_raised(c->cancel)) {
            firc_sub_event_free(ev);
            return;
        }
        if (c->emit(c->ud, ev)) {
            return;
        }
        if (ev->kind == FIRC_SUB_EV_PROGRESS) {
            firc_sub_event_free(ev);
            return;
        }
        sleep_ms(FIRC_SUB_EMIT_RETRY_MS);
    }
}

static bool job_cut(const run_ctx_t *c);

static bool fetch_progress(void *ud, size_t bytes, size_t total)
{
    run_ctx_t *c = ud;
    if (firc_cancel_raised(c->cancel)) {
        return false;
    }
    if (job_cut(c)) { return false; }
    uint64_t now = mono_ms();
    bool finished = total > 0 && bytes == total;
    if (!finished && now - c->last_ms < FIRC_SUB_FETCH_PROGRESS_MIN_MS) {
        return true;
    }
    c->last_ms = now;
    firc_sub_event_t *ev = calloc(1, sizeof(*ev));
    if (ev == NULL) {
        return true;
    }
    ev->kind = FIRC_SUB_EV_PROGRESS;
    ev->stage = FIRC_SUB_STAGE_FETCH;
    ev->bytes = bytes;
    ev->total = total;
    post(c, ev);
    return true;
}

static bool parse_progress(void *ud, size_t lines)
{
    run_ctx_t *c = ud;
    if (firc_cancel_raised(c->cancel)) {
        return false; /* aborts the parse: FIRC_ERR_CANCELED */
    }
    /* no rate limit of its own: the parser already reports once every FIRC_SUB_PARSE_PROGRESS_LINES lines */
    firc_sub_event_t *ev = calloc(1, sizeof(*ev));
    if (ev == NULL) {
        return true;
    }
    ev->kind = FIRC_SUB_EV_PROGRESS;
    ev->stage = FIRC_SUB_STAGE_PARSE;
    ev->lines = lines;
    post(c, ev);
    return true;
}

static bool warn_first(warned_set_t *ws, const char *key, const uint8_t *hash)
{
    if (ws == NULL) {
        return true;
    }
    for (size_t i = 0; i < ws->n; i++) {
        if (strcmp(ws->slot[i].key, key) == 0 &&
            memcmp(ws->slot[i].hash, hash, sizeof(ws->slot[i].hash)) == 0) {
            return false;
        }
    }
    warned_t *w = &ws->slot[ws->next];
    memcpy(w->key, key, sizeof(w->key));
    memcpy(w->hash, hash, sizeof(w->hash));
    ws->next = (ws->next + 1) % FIRC_SUB_WARNED_SLOTS;
    if (ws->n < FIRC_SUB_WARNED_SLOTS) {
        ws->n++;
    }
    return true;
}

static void cache_store(const firc_sub_job_t *job, const char *dir, warned_set_t *ws,
                        const char *key, const char *body, size_t len, const uint8_t *hash)
{
    firc_err_t err = firc_listcache_write(dir, key, (const uint8_t *)body, len, hash);
    if (err != FIRC_OK && warn_first(ws, key, hash)) {
        FIRC_WARN("list %.*s: its body is not kept on disk: %s", FIRC_SUB_URL_CLIP, job->url,
                  err == FIRC_ERR_LIMIT ? "not enough free space" : firc_err_str(err));
    }
}

typedef enum cache_outcome {
    CACHE_MISS,
    CACHE_POSTED,
    CACHE_CANCELED,
} cache_outcome_t;

static void index_rules(const firc_sub_job_t *job, firc_sub_rules_t *rules)
{
    if (job->shell == NULL) { return; }
    firc_sub_apply_overrides(job->shell, rules);
    (void)firc_list_index(rules);
}

static cache_outcome_t cache_load(run_ctx_t *c, const char *dir, const char *key,
                                  firc_sub_event_t *res)
{
    uint8_t *raw = NULL;
    size_t len = 0;
    time_t mtime = 0;
    if (firc_listcache_read(dir, key, &raw, &len, res->hash, &mtime) != FIRC_OK) {
        return CACHE_MISS;
    }
    char *body = realloc(raw, len + 1);
    if (body == NULL) {
        free(raw);
        return CACHE_MISS;
    }
    body[len] = '\0';
    firc_sub_parse_stats_t st;
    firc_err_t perr = firc_sub_parse_rules_stats(body, len, &res->rules, &st, parse_progress, c);
    free(body);
    if (perr == FIRC_ERR_CANCELED) {
        return CACHE_CANCELED;
    }
    if (perr != FIRC_OK) {
        if (perr == FIRC_ERR_INVAL) {
            (void)firc_listcache_remove(dir, key, res->hash);
        }
        firc_sub_rules_free(&res->rules);
        firc_sub_rules_init(&res->rules);
        memset(res->hash, 0, sizeof(res->hash));
        return CACHE_MISS;
    }
    res->dropped = st.dropped;
    res->unconstrained = st.unconstrained;
    res->result = FIRC_SUB_RESULT_PARSED;
    res->from_cache = true;
    index_rules(c->job, &res->rules);
    res->cached_at = (int64_t)mtime;
    post(c, res);
    return CACHE_POSTED;
}

static bool job_routed(const firc_sub_job_t *job) { return job->via != FIRC_VIA_WAN; }

static bool job_on_target(const firc_sub_job_t *job) { return job->via == FIRC_VIA_TUNNEL || job->via == FIRC_VIA_IFACE; }

static bool job_cut(const run_ctx_t *c)
{
    return c->st != NULL &&
           (firc_cancel_raised(c->st->cut) || (job_on_target(c->job) && atomic_load(&c->st->targets_off)));
}

static bool job_resolve_host(void *ud, const char *host, char *addrs, size_t cap)
{
    run_ctx_t *c = ud;
    if (job_cut(c)) { return false; }
    return c->job->resolve(c->job->route_ud, c->job, c->mark, c->st != NULL ? c->st->cut : c->cancel, host, addrs,
                           cap);
}

static bool job_connect_ok(void *ud) { return !job_cut(ud); }

static void (*g_routed_hook)(void *ud);
static void *g_routed_hook_ud;

void firc_sub_worker_set_routed_hook_for_test(void (*fn)(void *ud), void *ud)
{
    g_routed_hook = fn;
    g_routed_hook_ud = ud;
}

static void job_down(run_ctx_t *c, firc_sub_event_t *res, const char *why)
{
    res->result = FIRC_SUB_RESULT_ERROR;
    res->err = FIRC_ERR_STATE;
    bool stopped = job_on_target(c->job) && job_cut(c);
    res->route_refused = !stopped;
    if (stopped) {
        snprintf(res->why_text, sizeof res->why_text, "the fetch through %s was stopped", c->job->target);
    } else if (why[0] != '\0') {
        snprintf(res->why_text, sizeof res->why_text, "%s", why);
    } else if (job_on_target(c->job)) {
        snprintf(res->why_text, sizeof res->why_text, "the route through %s is not set up", c->job->target);
    } else {
        snprintf(res->why_text, sizeof res->why_text, "%s", FIRC_SUB_WHY_GROUP_DOWN);
    }
    res->why = res->why_text;
    post(c, res);
}

static void job_run(const firc_sub_job_t *job, const char *cache_dir, warned_set_t *ws, job_state_t *js,
                    firc_cancel_t *cancel, firc_sub_event_fn emit, void *ud)
{
    if (job == NULL || emit == NULL) {
        return;
    }
    run_ctx_t c = {.job = job, .st = js, .cancel = cancel, .emit = emit, .ud = ud, .last_ms = 0};

    firc_sub_event_t *res = calloc(1, sizeof(*res));
    if (res == NULL) {
        return;
    }
    res->kind = FIRC_SUB_EV_RESULT;
    firc_sub_rules_init(&res->rules);

    firc_sub_event_t *started = calloc(1, sizeof(*started));
    if (started != NULL) {
        started->kind = FIRC_SUB_EV_STARTED;
        post(&c, started);
    }

    char key[17] = {0};
    if (cache_dir != NULL && job->url == NULL) {
        cache_dir = NULL;
    }
    if (cache_dir != NULL) {
        firc_listcache_key(job->url, key);
        if (job->cache_first) {
            cache_outcome_t got = cache_load(&c, cache_dir, key, res);
            if (got == CACHE_CANCELED) {
                firc_sub_event_free(res);
            }
            if (got != CACHE_MISS) {
                return;
            }
        }
    }

    uint32_t mark = job->mark;
    char why[sizeof res->why_text] = "";
    if (job_routed(job) && job->route != NULL && !job_cut(&c) &&
        !job->route(job->route_ud, job, js != NULL ? js->cut : cancel, &mark, why, sizeof why)) {
        mark = 0;
    }
    if ((job_routed(job) && mark == 0) || job_cut(&c)) {
        job_down(&c, res, why);
        return;
    }
    if (job_routed(job) && g_routed_hook != NULL) { g_routed_hook(g_routed_hook_ud); }
    if (js != NULL) { atomic_store(&js->mark, mark); }
    c.mark = mark;
    firc_sub_fetch_route_t route = {.mark = mark};
    if (job_routed(job)) {
        route.connect_ok = job_connect_ok;
        route.resolve_ud = &c;
    }
    if (job_routed(job) && job->resolve != NULL) { route.resolve_host = job_resolve_host; }
    if (job_on_target(job)) { route.dns = "the route's DNS"; }
    char *body = NULL;
    size_t len = 0;
    long status = 0;
    char errbuf[sizeof(res->why_text)] = "";
    firc_err_t ferr = firc_sub_fetch_list_opts(job->url, FIRC_SUB_FETCH_MAX_BODY_BYTES, &body, &len, fetch_progress, &c,
                                              &status, errbuf, sizeof errbuf, &route);
    if (ferr != FIRC_OK && job_cut(&c)) {
        free(body);
        job_down(&c, res, "");
        return;
    }
    if (ferr == FIRC_ERR_CANCELED) {
        firc_sub_event_free(res);
        return;
    }
    if ((ferr == FIRC_ERR_UPSTREAM || ferr == FIRC_ERR_IO) && errbuf[0] != '\0') {
        snprintf(res->why_text, sizeof(res->why_text), "%s", errbuf);
        res->why = res->why_text;
    }
    if (ferr != FIRC_OK) {
        res->result = FIRC_SUB_RESULT_ERROR;
        res->err = ferr;
        res->http_status = status;
        post(&c, res);
        return;
    }

    firc_sha256_ctx_t h;
    firc_sha256_init(&h);
    firc_sha256_update(&h, (const uint8_t *)body, len);
    firc_sha256_final(&h, res->hash);

    if (job->has_hash && memcmp(job->expected_hash, res->hash, sizeof(res->hash)) == 0) {
        if (cache_dir != NULL) {
            cache_store(job, cache_dir, ws, key, body, len, res->hash);
        }
        free(body);
        res->result = FIRC_SUB_RESULT_UNCHANGED;
        post(&c, res);
        return;
    }

    firc_sub_parse_stats_t st;
    firc_err_t perr = firc_sub_parse_rules_stats(body, len, &res->rules, &st, parse_progress, &c);
    if (perr == FIRC_ERR_CANCELED) {
        free(body);
        firc_sub_event_free(res);
        return;
    }
    if (perr != FIRC_OK) {
        free(body);
        res->result = FIRC_SUB_RESULT_ERROR;
        res->err = perr;
        res->why = st.why;
        post(&c, res);
        return;
    }
    res->dropped = st.dropped;
    res->unconstrained = st.unconstrained;

    res->result = FIRC_SUB_RESULT_PARSED;
    index_rules(job, &res->rules);
    uint8_t hash[FIRC_SHA256_DIGEST_LEN];
    memcpy(hash, res->hash, sizeof(hash));
    post(&c, res);
    if (cache_dir != NULL) { cache_store(job, cache_dir, ws, key, body, len, hash); }
    free(body);
}

void firc_sub_job_run(const firc_sub_job_t *job, const char *cache_dir, firc_cancel_t *cancel,
                      firc_sub_event_fn emit, void *ud)
{
    job_run(job, cache_dir, NULL, NULL, cancel, emit, ud);
}

struct firc_sub_worker {
    firc_sub_event_fn emit;
    void *ud;

    firc_cancel_t *cancel;

    pthread_mutex_t mu;
    pthread_cond_t cv;
    pthread_t thread;

    bool started;
    bool stopping;

    firc_sub_job_t *waiting; /* one slot per (group, list), replaced in place */
    size_t n_waiting;
    size_t cap;

    firc_sub_job_t running;
    bool has_running;

    firc_sub_job_t follow_up; /* for the running (group, list) only */
    bool has_follow_up;

    char *cache_dir;
    warned_set_t warned;
    job_state_t st;
};

firc_sub_worker_t *firc_sub_worker_new(size_t capacity, firc_sub_event_fn emit, void *ud,
                                       const char *cache_dir)
{
    if (capacity == 0 || capacity == SIZE_MAX || emit == NULL) {
        return NULL; /* SIZE_MAX: the follow-up's extra slot would wrap */
    }
    firc_sub_worker_t *w = calloc(1, sizeof(*w));
    if (w == NULL) {
        return NULL;
    }
    /* capacity+1: the follow-up's slot is real, since the running job's id isn't one of the waiting slots */
    w->waiting = calloc(capacity + 1, sizeof(*w->waiting));
    if (w->waiting == NULL) {
        free(w);
        return NULL;
    }
    w->cancel = firc_cancel_new();
    w->st.cut = firc_cancel_new();
    if (w->cancel == NULL || w->st.cut == NULL) {
        firc_cancel_free(w->cancel);
        firc_cancel_free(w->st.cut);
        free(w->waiting);
        free(w);
        return NULL;
    }
    if (pthread_mutex_init(&w->mu, NULL) != 0) {
        firc_cancel_free(w->cancel);
        firc_cancel_free(w->st.cut);
        free(w->waiting);
        free(w);
        return NULL;
    }
    if (pthread_cond_init(&w->cv, NULL) != 0) {
        pthread_mutex_destroy(&w->mu);
        firc_cancel_free(w->cancel);
        firc_cancel_free(w->st.cut);
        free(w->waiting);
        free(w);
        return NULL;
    }
    if (cache_dir != NULL) {
        w->cache_dir = strdup(cache_dir);
        if (w->cache_dir == NULL) {
            pthread_cond_destroy(&w->cv);
            pthread_mutex_destroy(&w->mu);
            firc_cancel_free(w->cancel);
            firc_cancel_free(w->st.cut);
            free(w->waiting);
            free(w);
            return NULL;
        }
        (void)firc_listcache_sweep(w->cache_dir, NULL, 0);
    }
    w->emit = emit;
    w->ud = ud;
    w->cap = capacity;
    return w;
}

size_t firc_sub_worker_waiting_for_test(firc_sub_worker_t *w)
{
    if (w == NULL) {
        return 0;
    }
    pthread_mutex_lock(&w->mu);
    /* the follow-up is a job waiting to start like any other, just held apart because its id is running */
    size_t n = w->n_waiting + (w->has_follow_up ? 1u : 0u);
    pthread_mutex_unlock(&w->mu);
    return n;
}

static bool same_list(const firc_sub_job_t *a, const firc_sub_job_t *b)
{
    return firc_id_equal(a->group_id, b->group_id) && firc_id_equal(a->list_id, b->list_id);
}

static void job_clear(firc_sub_job_t *job)
{
    free(job->url);
    firc_group_list_free(job->shell);
    job->url = NULL;
    job->shell = NULL;
}

firc_err_t firc_sub_worker_enqueue(firc_sub_worker_t *w, firc_sub_job_t *job)
{
    if (w == NULL || job == NULL || job->url == NULL) {
        if (job != NULL) {
            job_clear(job);
        }
        return FIRC_ERR_INVAL;
    }

    pthread_mutex_lock(&w->mu);
    if (w->stopping) {
        pthread_mutex_unlock(&w->mu);
        job_clear(job);
        return FIRC_ERR_STATE;
    }

    if (w->has_running && same_list(&w->running, job)) {
        /* already being fetched: a follow-up replaces any earlier one rather than queueing behind it */
        if (w->has_follow_up) {
            job_clear(&w->follow_up);
        }
        w->follow_up = *job;
        w->has_follow_up = true;
    } else {
        size_t slot = w->n_waiting;
        for (size_t i = 0; i < w->n_waiting; i++) {
            if (same_list(&w->waiting[i], job)) {
                slot = i;
                break;
            }
        }
        if (slot < w->n_waiting) {
            /* the newer job's seq is the one that counts, so it replaces the older one in place */
            job_clear(&w->waiting[slot]);
            w->waiting[slot] = *job;
        } else {
            /* a pending follow-up counts against capacity too, so the queue's bound stays constant */
            if (w->n_waiting + (w->has_follow_up ? 1u : 0u) >= w->cap) {
                pthread_mutex_unlock(&w->mu);
                job_clear(job);
                return FIRC_ERR_LIMIT;
            }
            w->waiting[w->n_waiting++] = *job;
        }
    }

    job->url = NULL;
    job->shell = NULL;
    pthread_cond_signal(&w->cv);
    pthread_mutex_unlock(&w->mu);
    return FIRC_OK;
}

static void *worker_main(void *arg)
{
    firc_sub_worker_t *w = arg;

    for (;;) {
        pthread_mutex_lock(&w->mu);
        while (!w->stopping && w->n_waiting == 0) {
            pthread_cond_wait(&w->cv, &w->mu);
        }
        if (w->stopping) {
            pthread_mutex_unlock(&w->mu);
            break;
        }
        w->running = w->waiting[0];
        w->has_running = true;
        w->n_waiting--;
        if (w->n_waiting > 0) {
            memmove(&w->waiting[0], &w->waiting[1], w->n_waiting * sizeof(w->waiting[0]));
        }
        firc_cancel_clear(w->st.cut);
        atomic_store(&w->st.mark, 0);
        pthread_mutex_unlock(&w->mu);

        job_run(&w->running, w->cache_dir, &w->warned, &w->st, w->cancel, w->emit, w->ud);

        pthread_mutex_lock(&w->mu);
        job_clear(&w->running);
        memset(&w->running, 0, sizeof(w->running));
        w->has_running = false;
        pthread_cond_broadcast(&w->cv);
        if (w->has_follow_up) {
            memmove(&w->waiting[1], &w->waiting[0], w->n_waiting * sizeof(w->waiting[0]));
            w->waiting[0] = w->follow_up;
            w->n_waiting++;
            memset(&w->follow_up, 0, sizeof(w->follow_up));
            w->has_follow_up = false;
        }
        bool stopping = w->stopping;
        pthread_mutex_unlock(&w->mu);
        if (stopping) {
            break;
        }
    }

    return NULL;
}

void firc_sub_worker_cut_group(firc_sub_worker_t *w, firc_id_t group_id)
{
    if (w == NULL) { return; }
    pthread_mutex_lock(&w->mu);
    if (w->has_running && w->running.via == FIRC_VIA_GROUP && firc_id_equal(w->running.group_id, group_id)) {
        firc_cancel_raise(w->st.cut);
    }
    pthread_mutex_unlock(&w->mu);
}

bool firc_sub_worker_running_via(firc_sub_worker_t *w, firc_id_t *group_id, uint32_t *mark)
{
    if (w == NULL) { return false; }
    pthread_mutex_lock(&w->mu);
    bool via = w->has_running && w->running.via == FIRC_VIA_GROUP;
    if (via) {
        *group_id = w->running.group_id;
        *mark = atomic_load(&w->st.mark);
    }
    pthread_mutex_unlock(&w->mu);
    return via;
}

void firc_sub_worker_cut_targets(firc_sub_worker_t *w)
{
    if (w == NULL) { return; }
    pthread_mutex_lock(&w->mu);
    atomic_store(&w->st.targets_off, true);
    if (w->has_running && job_on_target(&w->running)) { firc_cancel_raise(w->st.cut); }
    while (w->started && w->has_running && job_on_target(&w->running)) { pthread_cond_wait(&w->cv, &w->mu); }
    pthread_mutex_unlock(&w->mu);
}

firc_err_t firc_sub_worker_start(firc_sub_worker_t *w)
{
    if (w == NULL) {
        return FIRC_ERR_INVAL;
    }
    if (w->started) {
        return FIRC_ERR_STATE;
    }
    if (pthread_create(&w->thread, NULL, worker_main, w) != 0) {
        return FIRC_ERR_SYS;
    }
    w->started = true;
    return FIRC_OK;
}

void firc_sub_worker_free(firc_sub_worker_t *w)
{
    if (w == NULL) {
        return;
    }

    pthread_mutex_lock(&w->mu);
    w->stopping = true;
    pthread_cond_broadcast(&w->cv);
    pthread_mutex_unlock(&w->mu);

    /* Ends the transfer in flight and stops anything more being emitted. */
    firc_cancel_raise(w->cancel);
    firc_cancel_raise(w->st.cut);

    if (w->started) {
        pthread_join(w->thread, NULL);
        w->started = false;
    }

    for (size_t i = 0; i < w->n_waiting; i++) {
        job_clear(&w->waiting[i]);
    }
    if (w->has_follow_up) {
        job_clear(&w->follow_up);
    }
    if (w->has_running) {
        job_clear(&w->running);
    }
    free(w->waiting);
    pthread_cond_destroy(&w->cv);
    pthread_mutex_destroy(&w->mu);
    firc_cancel_free(w->cancel);
    firc_cancel_free(w->st.cut);
    free(w->cache_dir);
    free(w);
}
