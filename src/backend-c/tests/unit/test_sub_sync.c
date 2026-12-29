#define _GNU_SOURCE /* NOLINT(bugprone-reserved-identifier) */
#include "greatest.h"
#include "tmpdirs.h"
#include "test_ids.h"

#include <fcntl.h>
#include <netinet/in.h>
#include <pthread.h>
#include <semaphore.h>
#include <stdatomic.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

#include "firc/app.h"
#include "firc/dnspipeline.h"
#include "firc/listindex.h"
#include "firc/httpd.h"
#include "firc/events.h"
#include "firc/hash.h"
#include "firc/listcache.h"
#include "firc/log.h"
#include "firc/loop.h"
#include "firc/rulesnap.h"
#include "firc/sub_fetch.h"
#include "firc/sub_worker.h"
#include "firc/subparse.h"
#include "test_group_lists_util.h"
#include "test_app_lists_util.h"

#define TEST_PORT 18110

typedef struct list_ud {
    const char *body;
} list_ud_t;

static void h_list(firc_http_req_t *req, firc_http_res_t *res, void *ud) {
    (void)req;
    list_ud_t *l = ud;
    firc_http_res_write(res, 200, "text/plain", (const uint8_t *)l->body, strlen(l->body));
}

static _Atomic int g_hits_a;
static void h_list_counted(firc_http_req_t *req, firc_http_res_t *res, void *ud) {
    atomic_fetch_add(&g_hits_a, 1);
    h_list(req, res, ud);
}

static void h_notfound(firc_http_req_t *req, firc_http_res_t *res, void *ud) {
    (void)req;
    (void)ud;
    static const char body[] = "nope";
    firc_http_res_write(res, 404, "text/plain", (const uint8_t *)body, sizeof(body) - 1);
}

static bool g_toggle_state = false;
static void h_toggle(firc_http_req_t *req, firc_http_res_t *res, void *ud) {
    (void)req;
    (void)ud;
    g_toggle_state = !g_toggle_state;
    const char *body = g_toggle_state ? "one.example\ntwo.example" : "three.example";
    firc_http_res_write(res, 200, "text/plain", (const uint8_t *)body, strlen(body));
}

typedef struct status_ud {
    int status;
    const char *body;
} status_ud_t;

static status_ud_t g_two[2];

static void h_status(firc_http_req_t *req, firc_http_res_t *res, void *ud) {
    (void)req;
    status_ud_t *s = ud;
    firc_http_res_write(res, s->status, "text/plain", (const uint8_t *)s->body, strlen(s->body));
}

typedef struct harness {
    firc_loop_t *loop;
    firc_httpd_t *srv;
    pthread_t thread;
    firc_config_t cfg;
    firc_dns_pipeline_t *pipeline;
    firc_app_t *app;
} harness_t;

static void *loop_thread(void *ud) {
    harness_t *h = ud;
    firc_loop_run(h->loop);
    return NULL;
}

static list_ud_t g_list_a = {.body = "one.example\ntwo.example"};
static list_ud_t g_list_b = {.body = "three.example"};
static list_ud_t g_list_a_twin = {.body = "one.example\ntwo.example"};
static list_ud_t g_list_a_len = {.body = "uno.example\ndos.example"};
static list_ud_t g_list_empty = {.body = "# nothing routable here\n"};

static void harness_stop(harness_t *h);
static harness_t *g_open_harness = NULL;
static void stop_open_orphan(void);

static void stop_open_harness(void *unused) {
    (void)unused;
    stop_open_orphan();
    if (g_open_harness != NULL) {
        harness_t *h = g_open_harness;
        g_open_harness = NULL;
        harness_stop(h);
    }
    tmpdirs_sweep();
}

typedef void (*loop_fn_t)(harness_t *h, void *arg);

typedef struct loop_call {
    harness_t *h;
    loop_fn_t fn;
    void *arg;
    sem_t done;
} loop_call_t;

static void loop_call_cb(firc_loop_t *loop, void *ud) {
    (void)loop;
    loop_call_t *c = ud;
    c->fn(c->h, c->arg);
    sem_post(&c->done);
}

static bool on_loop(harness_t *h, loop_fn_t fn, void *arg) {
    loop_call_t c = {.h = h, .fn = fn, .arg = arg};
    if (sem_init(&c.done, 0, 0) != 0) { return false; }
    if (firc_loop_post(h->loop, loop_call_cb, &c) != FIRC_OK) {
        sem_destroy(&c.done);
        return false;
    }
    struct timespec ts;
    clock_gettime(CLOCK_REALTIME, &ts);
    ts.tv_sec += 10;
    bool ok = sem_timedwait(&c.done, &ts) == 0;
    sem_destroy(&c.done);
    return ok;
}

static void noop_fn(harness_t *h, void *arg) {
    (void)h;
    (void)arg;
}

static _Atomic int g_hits_t;
static list_ud_t g_list_t = {.body = "one.example\ntwo.example"};

static void h_list_t(firc_http_req_t *req, firc_http_res_t *res, void *ud) {
    atomic_fetch_add(&g_hits_t, 1);
    h_list(req, res, ud);
}

static harness_t *harness_start_ex(const char *cache_dir, bool worker) {
    harness_t *h = calloc(1, sizeof(*h));
    firc_config_init_defaults(&h->cfg);

    if (firc_loop_create(&h->loop) != FIRC_OK) { return NULL; }
    if (firc_httpd_create(h->loop, &h->srv) != FIRC_OK) { return NULL; }
    firc_httpd_route(h->srv, "GET", "/a", h_list_counted, &g_list_a);
    firc_httpd_route(h->srv, "GET", "/b", h_list, &g_list_b);
    firc_httpd_route(h->srv, "GET", "/a-twin", h_list, &g_list_a_twin);
    firc_httpd_route(h->srv, "GET", "/a-len", h_list, &g_list_a_len);
    firc_httpd_route(h->srv, "GET", "/empty", h_list, &g_list_empty);
    firc_httpd_route(h->srv, "GET", "/404", h_notfound, NULL);
    firc_httpd_route(h->srv, "GET", "/toggle", h_toggle, NULL);
    firc_httpd_route(h->srv, "GET", "/two0", h_status, &g_two[0]);
    firc_httpd_route(h->srv, "GET", "/two1", h_status, &g_two[1]);
    firc_httpd_route(h->srv, "GET", "/t", h_list_t, &g_list_t);
    if (firc_httpd_listen_tcp(h->srv, "127.0.0.1", TEST_PORT) != FIRC_OK) { return NULL; }
    pthread_create(&h->thread, NULL, loop_thread, h);

    h->pipeline = firc_dns_pipeline_create();
    if (h->pipeline == NULL) { return NULL; }
    g_lists_wall_s = 0;
    firc_app_deps_t deps = {
        .cfg = &h->cfg, .loop = h->loop, .pipeline = h->pipeline, .wall_s = lists_wall_s, .lists_cache_dir = cache_dir};
    h->app = firc_app_create(&deps);
    if (h->app == NULL) { return NULL; }
    if (worker && firc_app_start_list_worker(h->app) != FIRC_OK) { return NULL; }
    g_open_harness = h;
    return h;
}

static harness_t *harness_start(void) { return harness_start_ex(NULL, true); }

static void harness_stop(harness_t *h) {
    if (g_open_harness == h) { g_open_harness = NULL; }
    firc_app_stop_list_worker(h->app);
    (void)on_loop(h, noop_fn, NULL);
    firc_loop_stop(h->loop);
    pthread_join(h->thread, NULL);
    firc_httpd_destroy(h->srv);
    firc_loop_destroy(h->loop);
    firc_app_destroy(h->app);
    firc_dns_pipeline_destroy(h->pipeline);
    firc_config_clear(&h->cfg);
    free(h);
}

static char g_url[128];
static const char *url_for(const char *path) {
    snprintf(g_url, sizeof(g_url), "http://127.0.0.1:%d%s", TEST_PORT, path);
    return g_url;
}

/* The live group `id` names, or NULL. */
static const firc_group_t *find_group(firc_app_t *app, firc_id_t id) {
    firc_ruleset_t *rs = firc_app_find_group_by_id(app, id);
    return rs != NULL ? firc_ruleset_group(rs) : NULL;
}

typedef struct sub_view {
    firc_id_t id;
    bool found;
    firc_sub_sync_state_t state;
    char error[256];
    size_t rules_n;
    bool has_body_hash;
    uint32_t last_check;
    uint32_t last_update;
    uint64_t seq;
    char rule[2][64];
    char type[2][32];
    bool enable[2];
} sub_view_t;

static void read_sub_fn(harness_t *h, void *arg) {
    sub_view_t *v = arg;
    const firc_group_t *s = find_group(h->app, v->id);
    if (s == NULL) {
        v->found = false;
        return;
    }
    v->found = true;
    v->state = s->lists[0]->sync_state;
    snprintf(v->error, sizeof(v->error), "%s", s->lists[0]->sync_error);
    v->rules_n = s->lists[0]->rules.n;
    v->has_body_hash = s->lists[0]->has_body_hash;
    v->last_check = s->lists[0]->last_check;
    v->last_update = s->lists[0]->last_update;
    v->seq = s->lists[0]->sync_seq;
    for (size_t i = 0; i < 2 && i < s->lists[0]->rules.n; i++) {
        snprintf(v->rule[i], sizeof(v->rule[i]), "%s", firc_sub_rules_text(&s->lists[0]->rules, i));
        snprintf(v->type[i], sizeof(v->type[i]), "%s", firc_sub_rules_type(&s->lists[0]->rules, i));
        v->enable[i] = firc_sub_rules_enable(&s->lists[0]->rules, i);
    }
}

static sub_view_t sub_view(harness_t *h, firc_id_t id) {
    sub_view_t v;
    memset(&v, 0, sizeof(v));
    v.id = id;
    if (!on_loop(h, read_sub_fn, &v)) { memset(&v, 0, sizeof(v)); }
    return v;
}

/* Polls through the loop until the list is neither queued nor fetching, or gone. */
static bool wait_settled(harness_t *h, firc_id_t id, int timeout_ms) {
    for (int waited = 0; waited <= timeout_ms; waited += 5) {
        sub_view_t v = sub_view(h, id);
        if (!v.found) { return true; }
        if (v.state != FIRC_SUB_SYNC_QUEUED && v.state != FIRC_SUB_SYNC_FETCHING) { return true; }
        struct timespec ts = {.tv_sec = 0, .tv_nsec = 5 * 1000 * 1000};
        nanosleep(&ts, NULL);
    }
    return false;
}

typedef struct request_call {
    firc_id_t id;
    firc_err_t err;
    firc_sub_sync_state_t state_after;
} request_call_t;

static void request_sync_fn(harness_t *h, void *arg) {
    request_call_t *r = arg;
    r->err = firc_app_request_sync(h->app, r->id, list0(h->app, r->id));
    const firc_group_t *s = find_group(h->app, r->id);
    r->state_after = s != NULL ? s->lists[0]->sync_state : FIRC_SUB_SYNC_IDLE;
}

typedef struct sweep_call {
    int64_t now;
    size_t n;
    firc_id_t ids[4];
    firc_sub_sync_state_t states[4];
} sweep_call_t;

static void read_states(harness_t *h, sweep_call_t *s) {
    for (size_t i = 0; i < s->n; i++) {
        const firc_group_t *sub = find_group(h->app, s->ids[i]);
        s->states[i] = sub != NULL ? sub->lists[0]->sync_state : FIRC_SUB_SYNC_ERROR;
    }
}

static void request_due_fn(harness_t *h, void *arg) {
    sweep_call_t *s = arg;
    firc_app_request_sync_due(h->app, s->now);
    read_states(h, s);
}

static void request_missing_fn(harness_t *h, void *arg) {
    sweep_call_t *s = arg;
    firc_app_request_sync_missing(h->app);
    read_states(h, s);
}

static void remove_group_fn(harness_t *h, void *arg) {
    firc_id_t *id = arg;
    (void)firc_app_remove_group_by_id(h->app, *id);
}

typedef struct count_call {
    size_t n;
} count_call_t;

static void count_groups_fn(harness_t *h, void *arg) {
    count_call_t *c = arg;
    c->n = firc_app_user_group_count(h->app);
}

static size_t group_count(harness_t *h) {
    count_call_t c = {.n = (size_t)-1};
    if (!on_loop(h, count_groups_fn, &c)) { return (size_t)-1; }
    return c.n;
}

static firc_sub_event_t *event_new(firc_sub_event_kind_t kind, firc_id_t id, firc_id_t list_id, uint64_t seq) {
    firc_sub_event_t *ev = calloc(1, sizeof(*ev));
    ev->kind = kind;
    ev->group_id = id;
    ev->list_id = list_id;
    ev->seq = seq;
    firc_sub_rules_init(&ev->rules);
    return ev;
}

static firc_sub_event_t *parsed_event(firc_id_t id, firc_id_t list_id, uint64_t seq, const char *rule) {
    firc_sub_event_t *ev = event_new(FIRC_SUB_EV_RESULT, id, list_id, seq);
    ev->result = FIRC_SUB_RESULT_PARSED;
    firc_sub_rules_push(&ev->rules, rule, "namespace", true, test_random_id());
    return ev;
}

typedef struct feed_call {
    firc_sub_event_t *ev;
    int64_t now;
} feed_call_t;

static void feed_event_fn(harness_t *h, void *arg) {
    feed_call_t *f = arg;
    firc_app_on_sync_event(h->app, f->ev, f->now);
}

/* An enabled group on eth0 with a list at `path` (NULL: no url). */
static firc_group_t *make_list_group(const char *path) {
    firc_group_t *g = firc_group_new();
    g->id = test_random_id();
    firc_strset(&g->name, "");
    firc_strset(&g->iface, "eth0");
    test_group_set_list(g);
    if (path != NULL) { firc_strset(&g->lists[0]->url, url_for(path)); }
    g->enable = true;
    return g;
}

/* firc_app_add_group without the first sync: the url is set after the add, so no job runs. */
static firc_err_t add_list_group(firc_app_t *app, firc_group_t *g) {
    char *url = g->lists[0]->url;
    g->lists[0]->url = NULL;
    firc_err_t err = firc_strset(&g->lists[0]->url, "");
    firc_id_t id = g->id;
    if (err == FIRC_OK) { err = firc_app_add_group(app, g); } else { firc_group_free(g); }
    if (err == FIRC_OK && url != NULL && url[0] != '\0') { err = firc_app_set_list_url(app, id, list0(app, id), url); }
    free(url);
    return err;
}

TEST first_sync_fetches_and_marks_changed(void) {
    harness_t *h = harness_start();
    ASSERT(h != NULL);
    firc_group_t *sub = make_list_group("/a");
    ASSERT_EQ(FIRC_OK, add_list_group(h->app, sub));
    firc_id_t id = sub->id;

    bool changed = false;
    ASSERT_EQ(FIRC_OK, lists_sync_by_request(h->app, h->loop, id, list0(h->app, id), 1000, NULL, &changed));
    ASSERT(changed);

    const firc_group_t *cur = find_group(h->app, id);
    ASSERT(cur != NULL);
    ASSERT_EQ(2u, cur->lists[0]->rules.n);
    ASSERT_STR_EQ("one.example", firc_sub_rules_text(&cur->lists[0]->rules, 0));
    ASSERT_STR_EQ("two.example", firc_sub_rules_text(&cur->lists[0]->rules, 1));
    ASSERT_EQ((uint32_t)1000, cur->lists[0]->last_update);
    ASSERT_EQ((uint32_t)1000, cur->lists[0]->last_check);
    ASSERT_EQ(FIRC_SUB_SYNC_IDLE, cur->lists[0]->sync_state);

    harness_stop(h);
    PASS();
}

#define GROUP_MARK 0x40090000u

static int g_marks;
static uint32_t g_mark_seen;

static int record_mark(int fd, int level, int name, const void *val, socklen_t len) {
    if (level == SOL_SOCKET && name == SO_MARK) {
        memcpy(&g_mark_seen, val, sizeof(g_mark_seen));
        g_marks++;
        return 0;
    }
    return setsockopt(fd, level, name, val, len);
}

static bool routed_mark(void *ud, firc_id_t id, uint32_t *mark) {
    (void)ud;
    (void)id;
    *mark = GROUP_MARK;
    return true;
}

typedef struct path_marks {
    int missing, manual, due;
    uint32_t seen[3];
    int resolved[3];
} path_marks_t;

static _Atomic int g_host_resolves;
static char g_host_asked[64];

static bool resolve_to_loopback(void *ud, firc_id_t id, const char *host, char *addrs, size_t cap) {
    (void)ud;
    (void)id;
    atomic_fetch_add(&g_host_resolves, 1);
    snprintf(g_host_asked, sizeof g_host_asked, "%s", host);
    snprintf(addrs, cap, "127.0.0.1");
    return true;
}

static void reset_marks(void) {
    g_marks = 0;
    g_mark_seen = 0;
    atomic_store(&g_host_resolves, 0);
}

static void set_list_host(firc_group_t *g, const char *host, const char *path) {
    char url[96];
    snprintf(url, sizeof url, "http://%s:%d%s", host, TEST_PORT, path);
    firc_strset(&g->lists[0]->url, url);
}

static bool run_every_path(harness_t *h, firc_id_t id, path_marks_t *pm) {
    sweep_call_t sweep = {.n = 1, .ids = {id}};
    reset_marks();
    if (!on_loop(h, request_missing_fn, &sweep) || !wait_settled(h, id, 5000)) { return false; }
    pm->missing = g_marks;
    pm->seen[0] = g_mark_seen;
    pm->resolved[0] = atomic_load(&g_host_resolves);
    reset_marks();
    request_call_t r = {.id = id};
    if (!on_loop(h, request_sync_fn, &r) || r.err != FIRC_OK || !wait_settled(h, id, 5000)) { return false; }
    pm->manual = g_marks;
    pm->seen[1] = g_mark_seen;
    pm->resolved[1] = atomic_load(&g_host_resolves);
    reset_marks();
    sweep.now = (int64_t)time(NULL) + 1000000;
    if (!on_loop(h, request_due_fn, &sweep) || sweep.states[0] != FIRC_SUB_SYNC_QUEUED ||
        !wait_settled(h, id, 5000)) {
        return false;
    }
    pm->due = g_marks;
    pm->seen[2] = g_mark_seen;
    pm->resolved[2] = atomic_load(&g_host_resolves);
    return true;
}

TEST every_fetch_path_carries_the_group_mark_for_a_group_list_only(void) {
    harness_t *h = harness_start();
    ASSERT(h != NULL);
    firc_app_set_fetch_mark_for_test(h->app, routed_mark, NULL);
    firc_app_set_host_resolve_for_test(h->app, resolve_to_loopback, NULL);
    firc_sub_fetch_set_setsockopt_for_test(record_mark);
    firc_group_t *via = make_list_group("/a");
    set_list_host(via, "list.firc.invalid", "/a");
    snprintf(via->lists[0]->fetch_via, sizeof via->lists[0]->fetch_via, "group");
    via->lists[0]->interval = 60;
    firc_group_t *plain = make_list_group("/b");
    set_list_host(plain, "localhost", "/b");
    plain->lists[0]->interval = 60;
    firc_id_t via_id = via->id, plain_id = plain->id;
    ASSERT_EQ(FIRC_OK, add_list_group(h->app, via));
    ASSERT_EQ(FIRC_OK, add_list_group(h->app, plain));

    path_marks_t v = {0}, p = {0};
    bool via_ran = run_every_path(h, via_id, &v);
    bool removed = on_loop(h, remove_group_fn, &via_id);
    bool plain_ran = run_every_path(h, plain_id, &p);
    firc_sub_fetch_set_setsockopt_for_test(NULL);
    ASSERT(via_ran);
    ASSERT(removed);
    ASSERT(plain_ran);

    ASSERT(v.missing >= 1);
    ASSERT(v.manual >= 1);
    ASSERT(v.due >= 1);
    for (size_t i = 0; i < 3; i++) {
        ASSERT_EQ_FMT(GROUP_MARK, v.seen[i], "%x");
        ASSERT_EQ(1, v.resolved[i]);
        ASSERT_EQ(0, p.resolved[i]);
    }
    ASSERT_STR_EQ("list.firc.invalid", g_host_asked);
    ASSERT_EQ(0, p.missing);
    ASSERT_EQ(0, p.manual);
    ASSERT_EQ(0, p.due);
    harness_stop(h);
    PASS();
}

TEST a_group_list_of_a_group_not_routed_fails_without_a_fetch(void) {
    harness_t *h = harness_start();
    ASSERT(h != NULL);
    firc_sub_fetch_set_setsockopt_for_test(record_mark);
    reset_marks();
    firc_group_t *sub = make_list_group("/a");
    snprintf(sub->lists[0]->fetch_via, sizeof sub->lists[0]->fetch_via, "group");
    firc_id_t id = sub->id;
    ASSERT_EQ(FIRC_OK, add_list_group(h->app, sub));
    int hits_before = atomic_load(&g_hits_a);

    request_call_t r = {.id = id};
    bool requested = on_loop(h, request_sync_fn, &r);
    bool settled = wait_settled(h, id, 5000);
    sub_view_t after_manual = sub_view(h, id);
    firc_sub_fetch_set_setsockopt_for_test(NULL);

    ASSERT(requested);
    ASSERT_EQ(FIRC_OK, r.err);
    ASSERT(settled);
    ASSERT_EQ(FIRC_SUB_SYNC_ERROR, after_manual.state);
    ASSERT_STR_EQ("the group's interface is not up", after_manual.error);
    ASSERT_EQ(hits_before, atomic_load(&g_hits_a));
    ASSERT_EQ(0, g_marks);
    harness_stop(h);
    PASS();
}

static _Atomic bool g_routed;

static bool gated_mark(void *ud, firc_id_t id, uint32_t *mark) {
    (void)ud;
    (void)id;
    if (!atomic_load(&g_routed)) { return false; }
    *mark = GROUP_MARK;
    return true;
}

static void request_then_down_fn(harness_t *h, void *arg) {
    request_call_t *r = arg;
    r->err = firc_app_request_sync(h->app, r->id, list0(h->app, r->id));
    atomic_store(&g_routed, false);
}

TEST a_group_that_goes_down_before_the_fetch_starts_gets_no_fetch(void) {
    harness_t *h = harness_start();
    ASSERT(h != NULL);
    atomic_store(&g_routed, false);
    firc_app_set_fetch_mark_for_test(h->app, gated_mark, NULL);
    firc_sub_fetch_set_setsockopt_for_test(record_mark);
    firc_group_t *sub = make_list_group("/a");
    snprintf(sub->lists[0]->fetch_via, sizeof sub->lists[0]->fetch_via, "group");
    firc_id_t id = sub->id;
    ASSERT_EQ(FIRC_OK, add_list_group(h->app, sub));
    bool first_settled = wait_settled(h, id, 5000);
    int hits = atomic_load(&g_hits_a);
    reset_marks();

    atomic_store(&g_routed, true);
    request_call_t r = {.id = id};
    bool requested = on_loop(h, request_then_down_fn, &r);
    bool settled = wait_settled(h, id, 5000);
    sub_view_t after = sub_view(h, id);
    firc_sub_fetch_set_setsockopt_for_test(NULL);

    ASSERT(first_settled);
    ASSERT(requested);
    ASSERT_EQ(FIRC_OK, r.err);
    ASSERT(settled);
    ASSERT_EQ(FIRC_SUB_SYNC_ERROR, after.state);
    ASSERT_STR_EQ("the group's interface is not up", after.error);
    ASSERT_EQ(hits, atomic_load(&g_hits_a));
    ASSERT_EQ(0, g_marks);
    harness_stop(h);
    PASS();
}

static firc_group_t *same_list_group(firc_id_t id, firc_id_t list_id, const char *path, bool via) {
    firc_group_t *g = make_list_group(path);
    g->id = id;
    g->lists[0]->id = list_id;
    snprintf(g->lists[0]->fetch_via, sizeof g->lists[0]->fetch_via, "%s", via ? "group" : "wan");
    return g;
}

TEST flipping_fetch_via_to_group_on_an_idle_list_fetches_it_again(void) {
    harness_t *h = harness_start();
    ASSERT(h != NULL);
    firc_app_set_fetch_mark_for_test(h->app, routed_mark, NULL);
    firc_sub_fetch_set_setsockopt_for_test(record_mark);
    firc_group_t *sub = make_list_group("/a");
    firc_id_t id = sub->id;
    ASSERT_EQ(FIRC_OK, add_list_group(h->app, sub));
    firc_id_t list_id = list0(h->app, id);
    bool changed = false;
    ASSERT_EQ(FIRC_OK, lists_sync_by_request(h->app, h->loop, id, list_id, 1000, NULL, &changed));
    ASSERT_EQ(FIRC_SUB_SYNC_IDLE, sub_view(h, id).state);

    int hits = atomic_load(&g_hits_a);
    reset_marks();
    ASSERT_EQ(FIRC_OK, firc_app_update_group(h->app, id, same_list_group(id, list_id, "/a", true)));
    bool on_settled = wait_settled(h, id, 5000);
    int hits_on = atomic_load(&g_hits_a);
    int marks_on = g_marks;
    uint32_t seen_on = g_mark_seen;

    reset_marks();
    firc_group_t **arr = calloc(1, sizeof(*arr));
    ASSERT(arr != NULL);
    arr[0] = same_list_group(id, list_id, "/a", false);
    ASSERT_EQ(FIRC_OK, firc_app_replace_groups(h->app, arr, 1));
    bool off_settled = wait_settled(h, id, 5000);
    int hits_off = atomic_load(&g_hits_a);
    int marks_off = g_marks;

    reset_marks();
    ASSERT_EQ(FIRC_OK, firc_app_update_group(h->app, id, same_list_group(id, list_id, "/a", false)));
    bool same_settled = wait_settled(h, id, 5000);
    int hits_same = atomic_load(&g_hits_a);
    firc_sub_fetch_set_setsockopt_for_test(NULL);

    ASSERT(on_settled);
    ASSERT_EQ(hits + 1, hits_on);
    ASSERT(marks_on >= 1);
    ASSERT_EQ_FMT(GROUP_MARK, seen_on, "%x");
    ASSERT(off_settled);
    ASSERT_EQ(hits_on + 1, hits_off);
    ASSERT_EQ(0, marks_off);
    ASSERT(same_settled);
    ASSERT_EQ(hits_off, hits_same);
    ASSERT_EQ(FIRC_SUB_SYNC_IDLE, sub_view(h, id).state);
    harness_stop(h);
    PASS();
}

TEST resync_same_content_is_unchanged_but_bumps_last_check(void) {
    harness_t *h = harness_start();
    ASSERT(h != NULL);
    firc_group_t *sub = make_list_group("/a");
    ASSERT_EQ(FIRC_OK, add_list_group(h->app, sub));
    firc_id_t id = sub->id;

    bool changed = true;
    ASSERT_EQ(FIRC_OK, lists_sync_by_request(h->app, h->loop, id, list0(h->app, id), 1000, NULL, &changed));
    ASSERT(changed);

    changed = true;
    ASSERT_EQ(FIRC_OK, lists_sync_by_request(h->app, h->loop, id, list0(h->app, id), 2000, NULL, &changed));
    ASSERT_FALSE(changed);

    const firc_group_t *cur = find_group(h->app, id);
    ASSERT_EQ((uint32_t)1000, cur->lists[0]->last_update);
    ASSERT_EQ((uint32_t)2000, cur->lists[0]->last_check);
    ASSERT_EQ(2u, cur->lists[0]->rules.n);

    harness_stop(h);
    PASS();
}

/* Whether the event ring holds a line containing `needle`. */
static bool ring_says(const char *needle) {
    firc_event_t *kept = malloc(sizeof(*kept) * FIRC_EVENTS_RING);
    if (kept == NULL) { return false; }
    uint64_t next = 0, dropped = 0;
    size_t n = firc_event_read(0, kept, FIRC_EVENTS_RING, &next, &dropped);
    for (size_t i = 0; i < n; i++) {
        if (kept[i].kind != FIRC_EVENT_LOG) { continue; }
        if (strstr(kept[i].u.log.text, needle) != NULL) {
            free(kept);
            return true;
        }
    }
    free(kept);
    return false;
}

/* Catches: a sync that parses bytes it already holds, or a first sync that claims it skipped. */
TEST the_same_body_is_not_parsed_twice(void) {
    harness_t *h = harness_start();
    ASSERT(h != NULL);
    firc_group_t *sub = make_list_group("/a");
    ASSERT_EQ(FIRC_OK, add_list_group(h->app, sub));
    firc_id_t id = sub->id;

    firc_log_set_output_floor(FIRC_LOG_DEBUG);
    firc_event_reset_for_test();

    bool changed = false;
    ASSERT_EQ(FIRC_OK, lists_sync_by_request(h->app, h->loop, id, list0(h->app, id), 1000, NULL, &changed));
    ASSERT(changed);
    ASSERT_FALSE(ring_says("not parsed"));

    ASSERT_EQ(FIRC_OK, lists_sync_by_request(h->app, h->loop, id, list0(h->app, id), 2000, NULL, &changed));
    ASSERT_FALSE(changed);
    ASSERT(ring_says("not parsed"));
    const firc_group_t *cur = find_group(h->app, id);
    ASSERT_EQ(2u, cur->lists[0]->rules.n);
    ASSERT_EQ((uint32_t)2000, cur->lists[0]->last_check);

    firc_event_reset_for_test();
    ASSERT_EQ(FIRC_OK,
              lists_sync_by_request(h->app, h->loop, id, list0(h->app, id), 2500, url_for("/a-twin"), &changed));
    ASSERT(ring_says("not parsed"));
    firc_event_reset_for_test();
    ASSERT_EQ(FIRC_OK,
              lists_sync_by_request(h->app, h->loop, id, list0(h->app, id), 2600, url_for("/a-len"), &changed));
    ASSERTm("same length, other bytes: a change", changed);
    ASSERT_FALSE(ring_says("not parsed"));
    cur = find_group(h->app, id);
    ASSERT_STR_EQ("uno.example", firc_sub_rules_text(&cur->lists[0]->rules, 0));

    firc_event_reset_for_test();
    ASSERT_EQ(FIRC_OK, lists_sync_by_request(h->app, h->loop, id, list0(h->app, id), 3000, url_for("/b"), &changed));
    ASSERT(changed);
    ASSERT_FALSE(ring_says("not parsed"));
    cur = find_group(h->app, id);
    ASSERT_EQ(1u, cur->lists[0]->rules.n);
    ASSERT_EQ(FIRC_OK, lists_sync_by_request(h->app, h->loop, id, list0(h->app, id), 4000, url_for("/b"), &changed));
    ASSERT_FALSE(changed);
    ASSERT(ring_says("not parsed"));

    firc_log_set_output_floor(FIRC_LOG_DEBUG);
    harness_stop(h);
    PASS();
}

TEST the_scheduled_check_does_not_parse_the_same_bytes_either(void) {
    harness_t *h = harness_start();
    ASSERT(h != NULL);
    int64_t base = (int64_t)time(NULL);
    firc_group_t *sub = make_list_group("/a");
    sub->lists[0]->interval = 60;
    ASSERT_EQ(FIRC_OK, add_list_group(h->app, sub));
    firc_id_t id = sub->id;

    firc_log_set_output_floor(FIRC_LOG_DEBUG);
    firc_event_reset_for_test();

    sweep_call_t s = {.now = base, .n = 1, .ids = {id}};
    ASSERT(on_loop(h, request_due_fn, &s));
    ASSERT_EQ(FIRC_SUB_SYNC_QUEUED, s.states[0]);
    ASSERT(wait_settled(h, id, 5000));
    sub_view_t v = sub_view(h, id);
    ASSERT_EQ(FIRC_SUB_SYNC_IDLE, v.state);
    ASSERT_EQ(2u, v.rules_n);
    ASSERT_FALSE(ring_says("not parsed"));

    firc_event_reset_for_test();
    s.now = base + 3600;
    ASSERT(on_loop(h, request_due_fn, &s));
    ASSERT_EQ(FIRC_SUB_SYNC_QUEUED, s.states[0]);
    ASSERT(wait_settled(h, id, 5000));
    ASSERT(ring_says("not parsed"));
    v = sub_view(h, id);
    ASSERT_EQ(2u, v.rules_n);
    ASSERT(v.last_check >= (uint32_t)base);

    firc_log_set_output_floor(FIRC_LOG_DEBUG);
    harness_stop(h);
    PASS();
}

/* Catches: a scheduled change leaving the old hash, so a later manual sync keeps stale rules. */
TEST a_scheduled_change_is_one_the_manual_sync_knows_about(void) {
    harness_t *h = harness_start();
    ASSERT(h != NULL);
    g_toggle_state = false;
    int64_t base = (int64_t)time(NULL);
    firc_group_t *sub = make_list_group("/toggle");
    sub->lists[0]->interval = 60;
    ASSERT_EQ(FIRC_OK, add_list_group(h->app, sub));
    firc_id_t id = sub->id;

    bool changed = false;
    ASSERT_EQ(FIRC_OK, lists_sync_by_request(h->app, h->loop, id, list0(h->app, id), base - 1000, NULL, &changed));
    ASSERT(changed);
    ASSERT_EQ(2u, (find_group(h->app, id))->lists[0]->rules.n);

    sweep_call_t s = {.now = base - 900, .n = 1, .ids = {id}};
    ASSERT(on_loop(h, request_due_fn, &s));
    ASSERT_EQ(FIRC_SUB_SYNC_QUEUED, s.states[0]);
    ASSERT(wait_settled(h, id, 5000));
    sub_view_t v = sub_view(h, id);
    ASSERT_EQ(FIRC_SUB_SYNC_IDLE, v.state);
    ASSERT_EQ(1u, v.rules_n);

    ASSERT_EQ(FIRC_OK, lists_sync_by_request(h->app, h->loop, id, list0(h->app, id), base + 100, NULL, &changed));
    ASSERTm("back to A is a change, not the bytes the manual sync last saw", changed);
    ASSERT_EQ(2u, (find_group(h->app, id))->lists[0]->rules.n);

    harness_stop(h);
    PASS();
}

TEST resync_different_content_updates_rules_and_last_update(void) {
    harness_t *h = harness_start();
    ASSERT(h != NULL);
    firc_group_t *sub = make_list_group("/a");
    ASSERT_EQ(FIRC_OK, add_list_group(h->app, sub));
    firc_id_t id = sub->id;

    bool changed = false;
    ASSERT_EQ(FIRC_OK, lists_sync_by_request(h->app, h->loop, id, list0(h->app, id), 1000, NULL, &changed));
    ASSERT(changed);

    changed = false;
    ASSERT_EQ(FIRC_OK, lists_sync_by_request(h->app, h->loop, id, list0(h->app, id), 2000, url_for("/b"), &changed));
    ASSERT(changed);

    const firc_group_t *cur = find_group(h->app, id);
    ASSERT_EQ(1u, cur->lists[0]->rules.n);
    ASSERT_STR_EQ("three.example", firc_sub_rules_text(&cur->lists[0]->rules, 0));
    ASSERT_STR_EQ(url_for("/b"), cur->lists[0]->url);
    ASSERT_EQ((uint32_t)2000, cur->lists[0]->last_update);
    ASSERT_EQ((uint32_t)2000, cur->lists[0]->last_check);

    harness_stop(h);
    PASS();
}

TEST unknown_id_is_noent(void) {
    harness_t *h = harness_start();
    ASSERT(h != NULL);
    bool changed = false;
    firc_id_t bogus = test_random_id();
    ASSERT_EQ(FIRC_ERR_NOENT, lists_sync_by_request(h->app, h->loop, bogus, list0(h->app, bogus), 1000, NULL, &changed));
    ASSERT_FALSE(changed);

    request_call_t r = {.id = bogus};
    ASSERT(on_loop(h, request_sync_fn, &r));
    ASSERT_EQ(FIRC_ERR_NOENT, r.err);

    harness_stop(h);
    PASS();
}

TEST empty_url_and_no_override_is_inval(void) {
    harness_t *h = harness_start();
    ASSERT(h != NULL);
    firc_group_t *sub = make_list_group(NULL);
    ASSERT_EQ(FIRC_OK, add_list_group(h->app, sub));
    firc_id_t id = sub->id;

    bool changed = true;
    ASSERT_EQ(FIRC_ERR_INVAL, lists_sync_by_request(h->app, h->loop, id, list0(h->app, id), 1000, NULL, &changed));
    ASSERT_FALSE(changed);

    request_call_t r = {.id = id};
    ASSERT(on_loop(h, request_sync_fn, &r));
    ASSERT_EQm("nothing to fetch is not a job", FIRC_ERR_INVAL, r.err);
    ASSERT_EQ(FIRC_SUB_SYNC_IDLE, r.state_after);

    harness_stop(h);
    PASS();
}

TEST fetch_failure_is_upstream_error(void) {
    harness_t *h = harness_start();
    ASSERT(h != NULL);
    firc_group_t *sub = make_list_group("/404");
    ASSERT_EQ(FIRC_OK, add_list_group(h->app, sub));
    firc_id_t id = sub->id;

    bool changed = true;
    ASSERT_EQ(FIRC_ERR_UPSTREAM, lists_sync_by_request(h->app, h->loop, id, list0(h->app, id), 1000, NULL, &changed));
    ASSERT_FALSE(changed);

    const firc_group_t *cur = find_group(h->app, id);
    ASSERT_EQ(0u, cur->lists[0]->rules.n);
    ASSERT_EQ((uint32_t)1000, cur->lists[0]->last_check);

    harness_stop(h);
    PASS();
}

/* Catches: a fetch error flattened to one text instead of the list's own state with the status. */
TEST a_fetch_error_is_the_list_state(void) {
    harness_t *h = harness_start();
    ASSERT(h != NULL);
    firc_group_t *sub = make_list_group("/404");
    ASSERT_EQ(FIRC_OK, add_list_group(h->app, sub));
    firc_id_t id = sub->id;

    bool changed = true;
    ASSERT_EQ(FIRC_ERR_UPSTREAM, lists_sync_by_request(h->app, h->loop, id, list0(h->app, id), 1000, NULL, &changed));
    ASSERT_FALSE(changed);

    const firc_group_t *cur = find_group(h->app, id);
    ASSERT_EQ(FIRC_SUB_SYNC_ERROR, cur->lists[0]->sync_state);
    ASSERT_STR_EQ("error", firc_sub_sync_state_name(cur->lists[0]->sync_state));
    ASSERTm("the status the server answered is in the text",
            strstr(cur->lists[0]->sync_error, "404") != NULL);
    ASSERT_EQ((uint32_t)1000, cur->lists[0]->last_check);

    harness_stop(h);
    PASS();
}

typedef struct add_list_call {
    firc_group_t *g;
    const char *url;
    firc_group_list_t *out;
} add_list_call_t;

static void add_list_fn(harness_t *h, void *arg) {
    (void)h;
    add_list_call_t *c = arg;
    c->out = test_group_add_list_at(c->g, c->url);
    if (c->out != NULL) { c->out->interval = 3600; }
}

static firc_id_t add_two_list_group(harness_t *h, const char *path0, const char *path1) {
    firc_id_t none = {{0, 0, 0, 0}};
    firc_group_t *g = make_list_group(NULL);
    if (g == NULL) { return none; }
    firc_strset(&g->lists[0]->url, "");
    g->lists[0]->interval = 3600;
    firc_id_t id = g->id;
    if (firc_app_add_group(h->app, g) != FIRC_OK) { return none; }
    add_list_call_t add = {.g = g, .url = url_for(path1)};
    if (!on_loop(h, add_list_fn, &add) || add.out == NULL) { return none; }
    if (firc_app_set_list_url(h->app, id, list_at(h->app, id, 0), url_for(path0)) != FIRC_OK) { return none; }
    return id;
}

static const firc_group_list_t *list_of(harness_t *h, firc_id_t id, size_t at) {
    const firc_group_t *g = find_group(h->app, id);
    return g != NULL && at < g->n_lists ? g->lists[at] : NULL;
}

static firc_err_t sync_at(harness_t *h, firc_id_t id, size_t at, int64_t now) {
    bool changed = false;
    return lists_sync_by_request(h->app, h->loop, id, list_at(h->app, id, at), now, NULL, &changed);
}

TEST a_url_another_list_of_the_group_holds_is_refused(void) {
    harness_t *h = harness_start();
    ASSERT(h != NULL);
    firc_id_t id = add_two_list_group(h, "/two0", "/two1");
    ASSERT(list_of(h, id, 1) != NULL);
    ASSERT_EQ(FIRC_ERR_INVAL, firc_app_set_list_url(h->app, id, list_at(h->app, id, 1), url_for("/two0")));
    ASSERT_STR_EQ(url_for("/two1"), list_of(h, id, 1)->url);
    ASSERT_EQm("its own url again is no change", FIRC_OK,
               firc_app_set_list_url(h->app, id, list_at(h->app, id, 1), url_for("/two1")));
    harness_stop(h);
    PASS();
}

static void group_syncing_fn(harness_t *h, void *arg) {
    bool *out = arg;
    *out = h->cfg.n_groups != 0 && firc_app_group_syncing(h->cfg.groups[0]);
}

static bool wait_group_settled(harness_t *h, int timeout_ms) {
    for (int waited = 0; waited <= timeout_ms; waited += 5) {
        bool syncing = true;
        if (!on_loop(h, group_syncing_fn, &syncing)) { return false; }
        if (!syncing) { return true; }
        struct timespec ts = {.tv_sec = 0, .tv_nsec = 5 * 1000 * 1000};
        nanosleep(&ts, NULL);
    }
    return false;
}

typedef struct two_missing_call {
    firc_id_t id;
    firc_sub_sync_state_t states[2];
} two_missing_call_t;

static void request_missing_two_fn(harness_t *h, void *arg) {
    two_missing_call_t *c = arg;
    firc_app_request_sync_missing(h->app);
    for (size_t i = 0; i < 2; i++) { c->states[i] = list_of(h, c->id, i)->sync_state; }
}

TEST a_boot_request_covers_every_list_of_a_group(void) {
    harness_t *h = harness_start();
    ASSERT(h != NULL);
    g_two[0] = (status_ud_t){200, "a.com"};
    g_two[1] = (status_ud_t){200, "b.com"};
    firc_id_t id = add_two_list_group(h, "/two0", "/two1");
    ASSERT(list_of(h, id, 1) != NULL);
    two_missing_call_t c = {.id = id};
    ASSERT(on_loop(h, request_missing_two_fn, &c));
    ASSERT_EQ(FIRC_SUB_SYNC_QUEUED, c.states[0]);
    ASSERT_EQ(FIRC_SUB_SYNC_QUEUED, c.states[1]);
    ASSERT(wait_group_settled(h, 5000));
    harness_stop(h);
    PASS();
}

TEST a_failed_list_keeps_its_rules_while_the_other_updates(void) {
    harness_t *h = harness_start();
    ASSERT(h != NULL);
    g_two[0] = (status_ud_t){200, "a.com"};
    g_two[1] = (status_ud_t){200, "b.com"};
    firc_id_t id = add_two_list_group(h, "/two0", "/two1");
    ASSERT(list_of(h, id, 1) != NULL);
    ASSERT_EQ(FIRC_OK, sync_at(h, id, 0, 1000));
    ASSERT_EQ(FIRC_OK, sync_at(h, id, 1, 1000));

    g_two[0].status = 500;
    g_two[1].body = "c.com";
    ASSERT_EQ(FIRC_ERR_UPSTREAM, sync_at(h, id, 0, 2000));
    ASSERT_EQ(FIRC_OK, sync_at(h, id, 1, 2000));

    const firc_group_list_t *l0 = list_of(h, id, 0), *l1 = list_of(h, id, 1);
    ASSERT_EQ_FMT((size_t)1, l0->rules.n, "%zu");
    ASSERT_STR_EQ("a.com", firc_sub_rules_text(&l0->rules, 0));
    ASSERT_EQ(FIRC_SUB_SYNC_ERROR, l0->sync_state);
    ASSERT_EQ_FMT(1u, (unsigned)l0->failed_fetches, "%u");
    ASSERT_EQ_FMT((size_t)1, l1->rules.n, "%zu");
    ASSERT_STR_EQ("c.com", firc_sub_rules_text(&l1->rules, 0));
    ASSERT_EQ_FMT(0u, (unsigned)l1->failed_fetches, "%u");

    harness_stop(h);
    PASS();
}

typedef struct two_due_call {
    int64_t now;
    firc_id_t id;
    firc_sub_sync_state_t states[2];
} two_due_call_t;

static void request_due_two_fn(harness_t *h, void *arg) {
    two_due_call_t *c = arg;
    firc_app_request_sync_due(h->app, c->now);
    for (size_t i = 0; i < 2; i++) { c->states[i] = list_of(h, c->id, i)->sync_state; }
}

TEST a_never_loaded_list_backs_off_alone(void) {
    harness_t *h = harness_start();
    ASSERT(h != NULL);
    g_two[1] = (status_ud_t){200, "b.com"};
    firc_id_t id = add_two_list_group(h, "/404", "/two1");
    ASSERT(list_of(h, id, 1) != NULL);
    int64_t base = (int64_t)time(NULL) - 100000;
    ASSERT_EQ(FIRC_ERR_UPSTREAM, sync_at(h, id, 0, base));
    ASSERT_EQ(FIRC_OK, sync_at(h, id, 1, base));
    const firc_group_list_t *l0 = list_of(h, id, 0), *l1 = list_of(h, id, 1);

    ASSERTm("list 0 a minute after its failure", firc_sub_is_due(true, l0, base + 60));
    ASSERT_FALSEm("list 1 holds rules", firc_sub_is_due(true, l1, base + 60));
    ASSERT_EQ(FIRC_ERR_UPSTREAM, sync_at(h, id, 0, base + 60));
    ASSERT_FALSEm("the delay doubled", firc_sub_is_due(true, l0, base + 120));
    ASSERT_FALSE(firc_sub_is_due(true, l1, base + 120));
    ASSERTm("list 0 again at three minutes", firc_sub_is_due(true, l0, base + 180));
    ASSERT_FALSE(firc_sub_is_due(true, l1, base + 180));
    ASSERT_FALSEm("list 1 waits its interval", firc_sub_is_due(true, l1, base + 3599));

    two_due_call_t c = {.now = base + 3600, .id = id};
    ASSERT(on_loop(h, request_due_two_fn, &c));
    ASSERT_EQ(FIRC_SUB_SYNC_QUEUED, c.states[0]);
    ASSERT_EQm("list 1 at its interval", FIRC_SUB_SYNC_QUEUED, c.states[1]);
    ASSERT(wait_group_settled(h, 5000));

    harness_stop(h);
    PASS();
}

TEST a_result_for_another_list_of_the_group_is_not_applied(void) {
    harness_t *h = harness_start();
    ASSERT(h != NULL);
    g_two[0] = (status_ud_t){200, "a.com"};
    g_two[1] = (status_ud_t){200, "b.com"};
    firc_id_t id = add_two_list_group(h, "/two0", "/two1");
    ASSERT(list_of(h, id, 1) != NULL);
    ASSERT_EQ(FIRC_OK, sync_at(h, id, 0, 1000));
    ASSERT_EQ(FIRC_OK, sync_at(h, id, 1, 1000));
    uint64_t seq0 = list_of(h, id, 0)->sync_seq;
    ASSERT(seq0 != list_of(h, id, 1)->sync_seq);

    feed_call_t a = {.ev = parsed_event(id, list_at(h->app, id, 1), seq0, "x.example"), .now = 2000};
    ASSERT(on_loop(h, feed_event_fn, &a));
    ASSERT_STR_EQ("a.com", firc_sub_rules_text(&list_of(h, id, 0)->rules, 0));
    ASSERT_STR_EQ("b.com", firc_sub_rules_text(&list_of(h, id, 1)->rules, 0));

    harness_stop(h);
    PASS();
}

/* Catches: a result for a deleted list written through a pointer into the freed group. */
TEST a_result_for_a_deleted_list_is_dropped(void) {
    harness_t *h = harness_start();
    ASSERT(h != NULL);
    firc_group_t *sub = make_list_group("/a");
    ASSERT_EQ(FIRC_OK, add_list_group(h->app, sub));
    firc_id_t id = sub->id;
    firc_id_t lid = sub->lists[0]->id;

    request_call_t r = {.id = id};
    ASSERT(on_loop(h, request_sync_fn, &r));
    ASSERT_EQ(FIRC_OK, r.err);
    ASSERT(wait_settled(h, id, 5000));

    ASSERT(on_loop(h, remove_group_fn, &id));
    ASSERT_EQ(0u, group_count(h));

    feed_call_t f = {.ev = parsed_event(id, lid, 1, "x.example"), .now = 1000};
    ASSERT(on_loop(h, feed_event_fn, &f));

    ASSERT_EQ_FMTm("nothing came back from the dead", 0u, (unsigned)group_count(h), "%u");

    harness_stop(h);
    PASS();
}

TEST a_result_with_a_stale_seq_is_dropped(void) {
    harness_t *h = harness_start();
    ASSERT(h != NULL);
    firc_group_t *sub = make_list_group("/a");
    ASSERT_EQ(FIRC_OK, add_list_group(h->app, sub));
    firc_id_t id = sub->id;

    request_call_t r = {.id = id};
    ASSERT(on_loop(h, request_sync_fn, &r));
    ASSERT_EQ(FIRC_OK, r.err);
    ASSERT(wait_settled(h, id, 5000));
    sub_view_t before = sub_view(h, id);
    ASSERT_EQ(2u, before.rules_n);
    ASSERT(before.seq > 0);

    feed_call_t a = {.ev = parsed_event(id, list0(h->app, id), before.seq - 1, "x.example"), .now = 2000};
    ASSERT(on_loop(h, feed_event_fn, &a));

    sub_view_t after = sub_view(h, id);
    ASSERT_EQ_FMTm("the list the newer job installed is still there", 2u,
                   (unsigned)after.rules_n, "%u");
    ASSERT_STR_EQ("one.example", after.rule[0]);
    ASSERT_EQ(before.last_check, after.last_check);

    harness_stop(h);
    PASS();
}

/* Catches: a request not leaving the list queued, or a started event not marking it fetching. */
TEST a_request_marks_queued_and_a_started_event_marks_fetching(void) {
    harness_t *h = harness_start();
    ASSERT(h != NULL);
    firc_group_t *sub = make_list_group("/404");
    ASSERT_EQ(FIRC_OK, add_list_group(h->app, sub));
    firc_id_t id = sub->id;

    request_call_t r = {.id = id};
    ASSERT(on_loop(h, request_sync_fn, &r));
    ASSERT_EQ(FIRC_OK, r.err);
    ASSERT_EQ(FIRC_SUB_SYNC_QUEUED, r.state_after);
    ASSERT_STR_EQ("queued", firc_sub_sync_state_name(r.state_after));

    ASSERT(wait_settled(h, id, 5000));
    sub_view_t v = sub_view(h, id);
    ASSERT_EQm("/404 is an error, and the job is over", FIRC_SUB_SYNC_ERROR, v.state);
    uint64_t seq = v.seq;

    feed_call_t stale = {.ev = event_new(FIRC_SUB_EV_STARTED, id, list0(h->app, id), seq - 1), .now = 1000};
    ASSERT(on_loop(h, feed_event_fn, &stale));
    v = sub_view(h, id);
    ASSERT_EQm("a superseded start says nothing about the state", FIRC_SUB_SYNC_ERROR, v.state);

    feed_call_t f = {.ev = event_new(FIRC_SUB_EV_STARTED, id, list0(h->app, id), seq), .now = 1000};
    ASSERT(on_loop(h, feed_event_fn, &f));
    v = sub_view(h, id);
    ASSERT_EQ(FIRC_SUB_SYNC_FETCHING, v.state);
    ASSERT_STR_EQ("fetching", firc_sub_sync_state_name(v.state));

    harness_stop(h);
    PASS();
}

/* Catches: a boot request fetching lists that already have a body, or missing one that has none. */
TEST a_boot_request_covers_every_enabled_list_that_has_no_body(void) {
    harness_t *h = harness_start();
    ASSERT(h != NULL);

    firc_group_t *wanted = make_list_group(NULL);
    ASSERT_EQ(FIRC_OK, add_list_group(h->app, wanted));

    firc_group_t *disabled = make_list_group(NULL);
    disabled->enable = false;
    ASSERT_EQ(FIRC_OK, add_list_group(h->app, disabled));

    firc_group_t *no_url = make_list_group(NULL);
    ASSERT_EQ(FIRC_OK, add_list_group(h->app, no_url));

    firc_group_t *already = make_list_group(NULL);
    already->lists[0]->has_body_hash = true;
    ASSERT_EQ(FIRC_OK, add_list_group(h->app, already));

    ASSERT_EQ(FIRC_OK, firc_app_set_list_url(h->app, wanted->id, list0(h->app, wanted->id), url_for("/a")));
    ASSERT_EQ(FIRC_OK, firc_app_set_list_url(h->app, disabled->id, list0(h->app, disabled->id), url_for("/a")));
    ASSERT_EQ(FIRC_OK, firc_app_set_list_url(h->app, already->id, list0(h->app, already->id), url_for("/a")));

    sweep_call_t s = {.n = 4, .ids = {wanted->id, disabled->id, no_url->id, already->id}};
    ASSERT(on_loop(h, request_missing_fn, &s));
    ASSERT_EQm("enabled, a url, and no list yet", FIRC_SUB_SYNC_QUEUED, s.states[0]);
    ASSERT_EQm("disabled", FIRC_SUB_SYNC_IDLE, s.states[1]);
    ASSERT_EQm("no url to fetch", FIRC_SUB_SYNC_IDLE, s.states[2]);
    ASSERT_EQm("it already has a list", FIRC_SUB_SYNC_IDLE, s.states[3]);

    ASSERT(wait_settled(h, wanted->id, 5000));
    ASSERT_EQ(2u, sub_view(h, wanted->id).rules_n);

    harness_stop(h);
    PASS();
}

TEST due_lists_are_fetched_and_others_skipped(void) {
    harness_t *h = harness_start();
    ASSERT(h != NULL);
    int64_t base = (int64_t)time(NULL);

    firc_group_t *due = make_list_group("/a");
    due->lists[0]->interval = 60;
    ASSERT_EQ(FIRC_OK, add_list_group(h->app, due));
    firc_id_t due_id = due->id;

    firc_group_t *not_due = make_list_group("/b");
    not_due->lists[0]->interval = 3600;
    not_due->lists[0]->last_check = (uint32_t)(base - 50);
    firc_sub_rules_push(&not_due->lists[0]->rules, "already.example", "namespace", true, test_random_id());
    ASSERT_EQ(FIRC_OK, add_list_group(h->app, not_due));
    firc_id_t not_due_id = not_due->id;

    ASSERT(wait_settled(h, due_id, 5000));
    int hits_before = atomic_load(&g_hits_a);

    sweep_call_t s = {.now = base + 120, .n = 2, .ids = {due_id, not_due_id}};
    ASSERT(on_loop(h, request_due_fn, &s));
    ASSERT_EQ(FIRC_SUB_SYNC_QUEUED, s.states[0]);
    ASSERT_EQm("not due: not asked for", FIRC_SUB_SYNC_IDLE, s.states[1]);

    ASSERT(wait_settled(h, due_id, 5000));
    ASSERT_EQm("the sweep fetched the due list again", hits_before + 1, atomic_load(&g_hits_a));
    sub_view_t due_cur = sub_view(h, due_id);
    ASSERT_EQ(2u, due_cur.rules_n);
    ASSERT(due_cur.last_check >= (uint32_t)base);
    ASSERT(due_cur.last_update >= (uint32_t)base);

    sub_view_t nd = sub_view(h, not_due_id);
    ASSERT_EQ_FMTm("not fetched: it still holds what it had", 1u, (unsigned)nd.rules_n, "%u");
    ASSERT_STR_EQ("already.example", nd.rule[0]);
    ASSERT_EQ((uint32_t)(base - 50), nd.last_check);

    harness_stop(h);
    PASS();
}

TEST due_but_unchanged_bumps_last_check_without_touching_the_rules(void) {
    harness_t *h = harness_start();
    ASSERT(h != NULL);
    int64_t base = (int64_t)time(NULL);
    firc_group_t *sub = make_list_group("/a");
    sub->lists[0]->interval = 60;
    ASSERT_EQ(FIRC_OK, add_list_group(h->app, sub));
    firc_id_t id = sub->id;

    bool changed = false;
    ASSERT_EQ(FIRC_OK, lists_sync_by_request(h->app, h->loop, id, list0(h->app, id), base - 1000, NULL, &changed));
    ASSERT(changed);

    sweep_call_t s = {.now = base - 980, .n = 1, .ids = {id}};
    ASSERT(on_loop(h, request_due_fn, &s));
    ASSERT_EQ(FIRC_SUB_SYNC_IDLE, s.states[0]);
    ASSERT_EQ((uint32_t)(base - 1000), sub_view(h, id).last_check);

    s.now = base - 900;
    ASSERT(on_loop(h, request_due_fn, &s));
    ASSERT_EQ(FIRC_SUB_SYNC_QUEUED, s.states[0]);
    ASSERT(wait_settled(h, id, 5000));

    sub_view_t v = sub_view(h, id);
    ASSERT_EQ(FIRC_SUB_SYNC_IDLE, v.state);
    ASSERT_EQ(2u, v.rules_n);
    ASSERT(v.last_check >= (uint32_t)base);
    ASSERT_EQ_FMTm("nothing moved, so nothing was updated", (unsigned)(base - 1000),
                   (unsigned)v.last_update, "%u");

    harness_stop(h);
    PASS();
}

/* Catches: a changed scheduled sync leaking the rule array it replaced (seen under sanitize). */
TEST due_lists_repeated_content_changes_leak_nothing(void) {
    harness_t *h = harness_start();
    ASSERT(h != NULL);
    int64_t base = (int64_t)time(NULL);
    g_toggle_state = false;
    firc_group_t *sub = make_list_group("/toggle");
    sub->lists[0]->interval = 1;
    ASSERT_EQ(FIRC_OK, add_list_group(h->app, sub));
    firc_id_t id = sub->id;

    sweep_call_t s = {.now = base, .n = 1, .ids = {id}};
    ASSERT(on_loop(h, request_due_fn, &s));
    ASSERT_EQ(FIRC_SUB_SYNC_QUEUED, s.states[0]);
    ASSERT(wait_settled(h, id, 5000));
    ASSERT_EQ(2u, sub_view(h, id).rules_n);

    s.now = base + 3600;
    ASSERT(on_loop(h, request_due_fn, &s));
    ASSERT_EQ(FIRC_SUB_SYNC_QUEUED, s.states[0]);
    ASSERT(wait_settled(h, id, 5000));
    sub_view_t v = sub_view(h, id);
    ASSERT_EQ(1u, v.rules_n);
    ASSERT_STR_EQ("three.example", v.rule[0]);

    harness_stop(h);
    PASS();
}

TEST no_due_lists_queues_nothing(void) {
    harness_t *h = harness_start();
    ASSERT(h != NULL);
    int64_t base = (int64_t)time(NULL);
    firc_group_t *sub = make_list_group("/a");
    sub->lists[0]->interval = 3600;
    sub->lists[0]->last_check = (uint32_t)(base - 10);
    ASSERT_EQ(FIRC_OK, add_list_group(h->app, sub));
    firc_id_t id = sub->id;

    sweep_call_t s = {.now = base, .n = 1, .ids = {id}};
    ASSERT(on_loop(h, request_due_fn, &s));
    ASSERT_EQ(FIRC_SUB_SYNC_IDLE, s.states[0]);
    ASSERT_EQ((uint32_t)(base - 10), sub_view(h, id).last_check);

    harness_stop(h);
    PASS();
}

/* Catches: overrides not applied to fetched rules, or applied after the change check. */
TEST a_sync_applies_the_overrides_to_what_it_fetched(void) {
    harness_t *h = harness_start();
    ASSERT(h != NULL);
    firc_group_t *sub = make_list_group("/a");
    bool off = false;
    ASSERT_EQ(FIRC_OK, firc_group_list_set_override(
                           sub->lists[0], &(firc_sub_rule_key_t){.text = "two.example"}, "domain", &off));
    ASSERT_EQ(FIRC_OK, add_list_group(h->app, sub));
    firc_id_t id = sub->id;

    bool changed = false;
    ASSERT_EQ(FIRC_OK, lists_sync_by_request(h->app, h->loop, id, list0(h->app, id), 1000, NULL, &changed));
    ASSERT(changed);

    const firc_group_t *cur = find_group(h->app, id);
    ASSERT(cur != NULL);
    ASSERT_EQ(2u, cur->lists[0]->rules.n);
    ASSERT_STR_EQm("the untouched line keeps the guesser's type", "namespace",
                   firc_sub_rules_type(&cur->lists[0]->rules, 0));
    ASSERTm("and stays enabled", firc_sub_rules_enable(&cur->lists[0]->rules, 0));
    ASSERT_STR_EQm("the edited line carries the override's type", "domain",
                   firc_sub_rules_type(&cur->lists[0]->rules, 1));
    ASSERT_FALSEm("and the override's enable", firc_sub_rules_enable(&cur->lists[0]->rules, 1));

    harness_stop(h);
    PASS();
}

TEST an_override_that_makes_a_line_unusable_is_warned_about(void) {
    harness_t *h = harness_start_ex(NULL, false);
    ASSERT(h != NULL);
    firc_group_t *sub = make_list_group("/a");
    ASSERT_EQ(FIRC_OK, firc_group_list_set_override(sub->lists[0], &(firc_sub_rule_key_t){.text = "bad-as-subnet.example"},
                                                    "subnet", NULL));
    ASSERT_EQ(FIRC_OK, add_list_group(h->app, sub));
    feed_call_t f = {parsed_event(sub->id, list0(h->app, sub->id), 0, "bad-as-subnet.example"), 1000};
    feed_event_fn(h, &f);
    ASSERT(ring_says("(type \"subnet\", rule \"bad-as-subnet.example\")"));
    harness_stop(h);
    PASS();
}

/* Catches: a list not due at start because of last_update, though nothing is stored. */
TEST a_daemon_that_has_not_checked_is_due(void) {
    firc_group_list_t *l = firc_group_list_new();
    bool enable = true;
    firc_strset(&l->url, "https://example.invalid/l.txt");
    l->interval = 86400;
    l->last_update = 1000;
    l->last_check = 0;

    ASSERTm("a fresh daemon is due inside the interval", firc_sub_is_due(enable, l, 1001));

    l->last_check = 1001;
    ASSERT_FALSEm("and not due again until the interval elapses", firc_sub_is_due(enable, l, 1002));
    ASSERTm("but due when it does", firc_sub_is_due(enable, l, 1001 + 86400));

    firc_group_list_free(l);
    PASS();
}

/* Catches: a fetch that yields no rules leaving the list due on every tick. */
TEST a_fetch_that_yielded_nothing_still_counts_as_a_check(void) {
    firc_group_list_t *l = firc_group_list_new();
    bool enable = true;
    firc_strset(&l->url, "https://example.invalid/empty.txt");
    l->interval = 3600;
    l->last_check = 1000;
    l->last_update = 0;

    ASSERT_EQ_FMTm("no rules, and that is the point", 0u, (unsigned)l->rules.n, "%u");
    ASSERT_FALSEm("a minute later it is NOT due again", firc_sub_is_due(enable, l, 1060));
    ASSERT_FALSEm("nor ten minutes later", firc_sub_is_due(enable, l, 1600));
    ASSERTm("the interval still governs it", firc_sub_is_due(enable, l, 1000 + 3600));

    firc_group_list_free(l);
    PASS();
}

/* Catches: a disabled list, one without a url, or interval 0 after the first fetch being fetched. */
TEST no_rules_does_not_override_the_other_refusals(void) {
    firc_group_list_t *l = firc_group_list_new();
    bool enable = false;
    firc_strset(&l->url, "https://example.invalid/l.txt");
    l->interval = 86400;
    ASSERT_FALSEm("disabled", firc_sub_is_due(enable, l, 1000));

    enable = true;
    firc_strset(&l->url, "");
    ASSERT_FALSEm("no url", firc_sub_is_due(enable, l, 1000));

    firc_strset(&l->url, "https://example.invalid/l.txt");
    l->interval = 0;
    l->last_check = 1000;
    ASSERT_FALSEm("no interval, once it has been fetched", firc_sub_is_due(enable, l, 2000));

    firc_group_list_free(l);
    PASS();
}

/* Catches: the scheduled sync not applying the overrides. */
TEST the_scheduled_sync_applies_the_overrides_too(void) {
    harness_t *h = harness_start();
    ASSERT(h != NULL);
    int64_t base = (int64_t)time(NULL);
    firc_group_t *sub = make_list_group("/a");
    sub->lists[0]->interval = 3600;
    bool off = false;
    ASSERT_EQ(FIRC_OK, firc_group_list_set_override(
                           sub->lists[0], &(firc_sub_rule_key_t){.text = "two.example"}, "domain", &off));
    ASSERT_EQ(FIRC_OK, add_list_group(h->app, sub));
    firc_id_t id = sub->id;

    sweep_call_t s = {.now = base, .n = 1, .ids = {id}};
    ASSERT(on_loop(h, request_due_fn, &s));
    ASSERT_EQ(FIRC_SUB_SYNC_QUEUED, s.states[0]);
    ASSERT(wait_settled(h, id, 5000));

    sub_view_t v = sub_view(h, id);
    ASSERT_EQ(2u, v.rules_n);
    ASSERT_STR_EQm("the untouched line keeps the guesser's type", "namespace", v.type[0]);
    ASSERTm("and stays enabled", v.enable[0]);
    ASSERT_STR_EQm("the edited line carries the override's type", "domain", v.type[1]);
    ASSERT_FALSEm("and the override's enable", v.enable[1]);

    harness_stop(h);
    PASS();
}

/* Catches: interval 0 read as never fetch, so the list is never loaded. */
TEST an_interval_of_zero_does_not_mean_never_fetch(void) {
    firc_group_list_t *l = firc_group_list_new();
    bool enable = true;
    firc_strset(&l->url, "https://example.invalid/l.txt");
    l->interval = 0;
    l->last_check = 0;

    ASSERTm("a daemon that has never checked must fetch", firc_sub_is_due(enable, l, 1000));

    l->last_check = 1000;
    ASSERT_FALSEm("and then never again on a timer", firc_sub_is_due(enable, l, 1001));
    ASSERT_FALSEm("not even much later", firc_sub_is_due(enable, l, 1000 + 86400 * 30));

    firc_group_list_free(l);
    PASS();
}

/* Catches: a list that never loaded waiting a whole interval after a failed fetch. */
TEST a_list_that_never_loaded_is_retried_with_a_growing_delay(void) {
    firc_group_list_t *l = firc_group_list_new();
    bool enable = true;
    firc_strset(&l->url, "https://example.invalid/l.txt");
    l->interval = 86400;
    l->last_check = 1000;

    l->failed_fetches = 1;
    ASSERT_FALSEm("not before a minute", firc_sub_is_due(enable, l, 1059));
    ASSERTm("a minute after the first failure", firc_sub_is_due(enable, l, 1060));
    l->failed_fetches = 2;
    ASSERT_FALSEm("the delay doubles", firc_sub_is_due(enable, l, 1119));
    ASSERT(firc_sub_is_due(enable, l, 1120));
    l->failed_fetches = 3;
    ASSERT_FALSE(firc_sub_is_due(enable, l, 1239));
    ASSERT(firc_sub_is_due(enable, l, 1240));
    l->failed_fetches = 200;
    ASSERT_FALSEm("capped at an hour", firc_sub_is_due(enable, l, 4599));
    ASSERT(firc_sub_is_due(enable, l, 4600));

    l->interval = 0;
    l->failed_fetches = 1;
    ASSERTm("retried even with no timer", firc_sub_is_due(enable, l, 1060));

    firc_group_list_free(l);
    PASS();
}

/* Catches: a list that holds rules retried before its interval. */
TEST a_list_that_holds_rules_waits_its_interval_after_a_failure(void) {
    firc_group_list_t *l = firc_group_list_new();
    bool enable = true;
    firc_strset(&l->url, "https://example.invalid/l.txt");
    l->interval = 7200;
    l->last_check = 1000;
    l->has_body_hash = true;
    l->failed_fetches = 3;

    ASSERT_FALSE(firc_sub_is_due(enable, l, 1240));
    ASSERT_FALSE(firc_sub_is_due(enable, l, 4600));
    ASSERT(firc_sub_is_due(enable, l, 8200));

    firc_group_list_free(l);
    PASS();
}

/* Catches: failed fetches not counted, or the count lost when the group is saved. */
TEST failed_fetches_are_counted_and_survive_a_save(void) {
    harness_t *h = harness_start();
    ASSERT(h != NULL);
    firc_group_t *sub = make_list_group("/404");
    sub->lists[0]->interval = 86400;
    ASSERT_EQ(FIRC_OK, add_list_group(h->app, sub));
    firc_id_t id = sub->id;

    bool changed = false;
    ASSERT_EQ(FIRC_ERR_UPSTREAM, lists_sync_by_request(h->app, h->loop, id, list0(h->app, id), 1000, NULL, &changed));
    const firc_group_t *cur = find_group(h->app, id);
    ASSERT_FALSE(firc_sub_is_due(cur->enable, cur->lists[0], 1059));
    ASSERT(firc_sub_is_due(cur->enable, cur->lists[0], 1060));

    ASSERT_EQ(FIRC_ERR_UPSTREAM, lists_sync_by_request(h->app, h->loop, id, list0(h->app, id), 1060, NULL, &changed));

    firc_group_t **arr = calloc(1, sizeof(*arr));
    arr[0] = make_list_group("/404");
    arr[0]->id = id;
    arr[0]->lists[0]->id = list0(h->app, id);
    arr[0]->lists[0]->interval = 86400;
    ASSERT_EQ(FIRC_OK, firc_app_replace_groups(h->app, arr, 1));

    cur = find_group(h->app, id);
    ASSERT_FALSEm("the second failure waits two minutes", firc_sub_is_due(cur->enable, cur->lists[0], 1179));
    ASSERT(firc_sub_is_due(cur->enable, cur->lists[0], 1180));

    harness_stop(h);
    PASS();
}

static firc_group_t *make_replacement(firc_app_t *app, firc_id_t id, const char *path) {
    firc_group_t *nw = make_list_group(path);
    nw->id = id;
    nw->lists[0]->id = list0(app, id);
    return nw;
}

TEST a_replace_with_the_same_id_and_url_keeps_the_list(void) {
    harness_t *h = harness_start();
    ASSERT(h != NULL);
    firc_group_t *sub = make_list_group("/a");
    ASSERT_EQ(FIRC_OK, add_list_group(h->app, sub));
    firc_id_t id = sub->id;

    bool changed = false;
    ASSERT_EQ(FIRC_OK, lists_sync_by_request(h->app, h->loop, id, list0(h->app, id), 1000, NULL, &changed));
    ASSERT(changed);

    firc_group_t *nw = make_replacement(h->app, id, "/a");
    firc_group_t **arr = calloc(1, sizeof(*arr));
    arr[0] = nw;
    ASSERT_EQ(FIRC_OK, firc_app_replace_groups(h->app, arr, 1));

    sub_view_t v = sub_view(h, id);
    ASSERTm("the replaced group is still there under its id", v.found);
    ASSERT_EQ_FMTm("the fetched list moved across instead of the reload starting it empty", 2u,
                   (unsigned)v.rules_n, "%u");
    ASSERTm("its body hash moved too, so a resync of the same bytes is still a no-op",
            v.has_body_hash);
    ASSERT_EQ_FMTm("last_check moved with it", (uint32_t)1000, v.last_check, "%u");
    ASSERT_EQm("nothing is mid-fetch: idle, not left queued or fetching", FIRC_SUB_SYNC_IDLE,
               v.state);

    harness_stop(h);
    PASS();
}

TEST the_index_a_result_brings_is_kept_through_a_group_save(void) {
    harness_t *h = harness_start_ex(NULL, false);
    ASSERT(h != NULL);
    firc_group_t *sub = make_list_group("/a");
    ASSERT_EQ(FIRC_OK, add_list_group(h->app, sub));
    firc_id_t id = sub->id;
    feed_call_t f = {parsed_event(id, list0(h->app, id), 0, "one.example"), 1000};
    const firc_list_index_t *was = firc_list_index(&f.ev->rules);
    ASSERT(was != NULL);
    feed_event_fn(h, &f);
    ASSERT_EQ(was, find_group(h->app, id)->lists[0]->rules.index);

    ASSERT_EQ(FIRC_OK, firc_app_update_group(h->app, id, make_replacement(h->app, id, "/a")));
    ASSERT_EQ(was, find_group(h->app, id)->lists[0]->rules.index);
    const firc_ruleset_snapshot_t *snap = firc_app_dns_snapshot(h->app);
    ASSERT(snap != NULL && snap->n_groups == 1);
    ASSERT(firc_matcher_match(snap->groups[0]->matcher, "one.example"));

    harness_stop(h);
    PASS();
}

TEST an_override_set_while_a_job_ran_reaches_the_names(void) {
    harness_t *h = harness_start_ex(NULL, false);
    ASSERT(h != NULL);
    firc_group_t *sub = make_list_group("/a");
    ASSERT_EQ(FIRC_OK, add_list_group(h->app, sub));
    firc_id_t id = sub->id;
    feed_call_t f = {parsed_event(id, list0(h->app, id), 0, "one.example"), 1000};
    firc_sub_rules_push(&f.ev->rules, "two.example", "namespace", true, test_random_id());
    ASSERT(firc_list_index(&f.ev->rules) != NULL);
    bool off = false;
    ASSERT_EQ(FIRC_OK, firc_group_list_set_override(find_group(h->app, id)->lists[0],
                                                    &(firc_sub_rule_key_t){.text = "one.example"}, NULL, &off));
    feed_event_fn(h, &f);
    const firc_ruleset_snapshot_t *snap = firc_app_dns_snapshot(h->app);
    ASSERT(snap != NULL && snap->n_groups == 1);
    ASSERT_FALSE(firc_matcher_match(snap->groups[0]->matcher, "one.example"));
    ASSERT(firc_matcher_match(snap->groups[0]->matcher, "two.example"));

    harness_stop(h);
    PASS();
}

TEST a_reload_without_a_patched_override_takes_the_patch_back(void) {
    harness_t *h = harness_start_ex(NULL, false);
    ASSERT(h != NULL);
    firc_group_t *sub = make_list_group("/a");
    ASSERT_EQ(FIRC_OK, add_list_group(h->app, sub));
    firc_id_t id = sub->id;
    feed_call_t f = {parsed_event(id, list0(h->app, id), 0, "one.example"), 1000};
    feed_event_fn(h, &f);
    const firc_group_list_t *l = find_group(h->app, id)->lists[0];
    firc_list_rule_edit_t edit = {.rule = firc_sub_rules_id(&l->rules, 0), .has_enable = true, .enable = false};
    char msg[256] = "";
    ASSERT_EQ(FIRC_OK, firc_app_patch_list_rules(h->app, id, l->id, &edit, 1, msg, sizeof msg));
    ASSERT_FALSE(firc_matcher_match(firc_app_dns_snapshot(h->app)->groups[0]->matcher, "one.example"));

    ASSERT_EQ(FIRC_OK, firc_app_update_group(h->app, id, make_replacement(h->app, id, "/a")));
    ASSERT(firc_matcher_match(firc_app_dns_snapshot(h->app)->groups[0]->matcher, "one.example"));

    harness_stop(h);
    PASS();
}

TEST a_replace_with_a_changed_url_starts_empty(void) {
    harness_t *h = harness_start();
    ASSERT(h != NULL);
    firc_group_t *sub = make_list_group("/a");
    ASSERT_EQ(FIRC_OK, add_list_group(h->app, sub));
    firc_id_t id = sub->id;

    bool changed = false;
    ASSERT_EQ(FIRC_OK, lists_sync_by_request(h->app, h->loop, id, list0(h->app, id), 1000, NULL, &changed));
    ASSERT(changed);

    firc_group_t *nw = make_replacement(h->app, id, "/b");
    firc_group_t **arr = calloc(1, sizeof(*arr));
    arr[0] = nw;
    ASSERT_EQ(FIRC_OK, firc_app_replace_groups(h->app, arr, 1));

    sub_view_t v = sub_view(h, id);
    ASSERTm("the replaced group is still there under its id", v.found);
    ASSERT_EQ_FMTm("a changed url names a different list, not the one that was fetched", 0u,
                   (unsigned)v.rules_n, "%u");
    ASSERT_FALSEm("and carries none of the old list's hash either", v.has_body_hash);

    harness_stop(h);
    PASS();
}

TEST overrides_from_the_new_file_apply_to_the_carried_list(void) {
    harness_t *h = harness_start();
    ASSERT(h != NULL);
    firc_group_t *sub = make_list_group("/a");
    ASSERT_EQ(FIRC_OK, add_list_group(h->app, sub));
    firc_id_t id = sub->id;

    bool changed = false;
    ASSERT_EQ(FIRC_OK, lists_sync_by_request(h->app, h->loop, id, list0(h->app, id), 1000, NULL, &changed));
    ASSERT(changed);

    firc_group_t *nw = make_replacement(h->app, id, "/a");
    bool enable_false = false;
    ASSERT_EQ(FIRC_OK, firc_group_list_set_override(
                           nw->lists[0], &(firc_sub_rule_key_t){.text = "one.example"}, NULL, &enable_false));
    firc_group_t **arr = calloc(1, sizeof(*arr));
    arr[0] = nw;
    ASSERT_EQ(FIRC_OK, firc_app_replace_groups(h->app, arr, 1));

    sub_view_t v = sub_view(h, id);
    ASSERTm("the replaced group is still there under its id", v.found);
    ASSERT_EQ_FMTm("the moved list is still the one that was fetched, not refetched empty", 2u,
                   (unsigned)v.rules_n, "%u");
    ASSERT_STR_EQ("one.example", v.rule[0]);
    ASSERT_FALSEm(
        "the new file's override reached the carried-over arena, not just a freshly fetched one",
        v.enable[0]);

    harness_stop(h);
    PASS();
}

/* Reads whether the pipeline's snapshot is provisional (-1 when there is none). */
static void read_provisional_fn(harness_t *h, void *arg) {
    int *out = arg;
    firc_ruleset_snapshot_t *snap = firc_dns_pipeline_snapshot(h->pipeline);
    *out = snap == NULL ? -1 : (snap->provisional ? 1 : 0);
}

static int snapshot_provisional(harness_t *h) {
    int v = -1;
    if (!on_loop(h, read_provisional_fn, &v)) { return -1; }
    return v;
}

/* Catches: a first sync that changes nothing leaving the snapshot provisional. */
TEST an_equal_first_list_clears_provisional(void) {
    harness_t *h = harness_start();
    ASSERT(h != NULL);
    firc_group_t *sub = make_list_group("/empty");
    ASSERT_EQ(FIRC_OK, add_list_group(h->app, sub));
    firc_id_t id = sub->id;

    ASSERT_EQ_FMTm("fixture: no list yet, so the published snapshot is provisional", 1,
                   snapshot_provisional(h), "%d");

    bool changed = true;
    ASSERT_EQ(FIRC_OK, lists_sync_by_request(h->app, h->loop, id, list0(h->app, id), 1000, NULL, &changed));
    ASSERT_FALSEm("nothing routable in it: the arena did not move", changed);

    const firc_group_t *cur = find_group(h->app, id);
    ASSERT(cur != NULL);
    ASSERT_EQ_FMTm("the list arrived and was parsed to nothing", 0u, (unsigned)cur->lists[0]->rules.n, "%u");
    ASSERTm("the first list landed: the hash is stored", cur->lists[0]->has_body_hash);

    ASSERT_EQ_FMTm("the list arrived, so nothing is provisional any more", 0,
                   snapshot_provisional(h), "%d");

    harness_stop(h);
    PASS();
}

typedef struct put_mid_sync {
    firc_id_t id;
    firc_err_t request_err;
    firc_sub_sync_state_t state_after_request;
    uint64_t seq_after_request;
    firc_err_t replace_err;
    uint64_t seq_after_replace;
} put_mid_sync_t;

/* Requests a sync and replaces the groups in one loop callback, so the worker cannot post between. */
static void request_then_put_fn(harness_t *h, void *arg) {
    put_mid_sync_t *p = arg;
    p->request_err = firc_app_request_sync(h->app, p->id, list0(h->app, p->id));

    const firc_group_t *existing = find_group(h->app, p->id);
    p->state_after_request = existing->lists[0]->sync_state;
    p->seq_after_request = existing->lists[0]->sync_seq;

    firc_group_t *nw = firc_group_new();
    nw->id = existing->id;
    firc_strset(&nw->name, "renamed");
    firc_strset(&nw->iface, existing->iface);
    test_group_set_list(nw);
    firc_strset(&nw->lists[0]->url, existing->lists[0]->url);
    nw->lists[0]->id = existing->lists[0]->id;
    nw->enable = true;

    firc_group_t **arr = calloc(1, sizeof(*arr));
    arr[0] = nw;
    p->replace_err = firc_app_replace_groups(h->app, arr, 1);

    const firc_group_t *cur = find_group(h->app, p->id);
    p->seq_after_replace = cur != NULL ? cur->lists[0]->sync_seq : 0;
}

TEST a_metadata_put_mid_sync_keeps_the_running_job(void) {
    harness_t *h = harness_start();
    ASSERT(h != NULL);
    firc_group_t *sub = make_list_group("/a");
    ASSERT_EQ(FIRC_OK, add_list_group(h->app, sub));
    firc_id_t id = sub->id;

    bool changed = false;
    ASSERT_EQ(FIRC_OK, lists_sync_by_request(h->app, h->loop, id, list0(h->app, id), 1000, NULL, &changed));
    ASSERT(changed);

    ASSERT_EQ(FIRC_OK, firc_app_set_list_url(h->app, id, list0(h->app, id), url_for("/b")));

    put_mid_sync_t p = {.id = id};
    ASSERT(on_loop(h, request_then_put_fn, &p));
    ASSERT_EQ(FIRC_OK, p.request_err);
    ASSERT_EQm("fixture: a job really was asked for", FIRC_SUB_SYNC_QUEUED, p.state_after_request);
    ASSERT(p.seq_after_request > 0);
    ASSERT_EQ(FIRC_OK, p.replace_err);
    ASSERT_EQ_FMTm("the replacement inherited the in-flight sync seq",
                   (unsigned long long)p.seq_after_request,
                   (unsigned long long)p.seq_after_replace, "%llu");

    bool landed = false;
    for (int waited = 0; waited <= 5000 && !landed; waited += 5) {
        sub_view_t v = sub_view(h, id);
        landed = v.found && v.rules_n == 1 && strcmp(v.rule[0], "three.example") == 0;
        if (landed) { break; }
        struct timespec ts = {.tv_sec = 0, .tv_nsec = 5 * 1000 * 1000};
        nanosleep(&ts, NULL);
    }
    ASSERTm("the running job's result was applied, not dropped as superseded", landed);

    sub_view_t v = sub_view(h, id);
    ASSERT_EQm("and the sync ended rather than being left in flight for ever",
               FIRC_SUB_SYNC_IDLE, v.state);
    ASSERTm("last_check moved off the synchronous sync's 1000", v.last_check > 1000);

    harness_stop(h);
    PASS();
}

typedef struct unchanged_after_put {
    firc_id_t id;
    firc_err_t replace_err;
    uint64_t carried_seq;
    bool hash_after_put;
    bool has_hash_after;
    firc_sub_sync_state_t state_after;
    size_t rules_after;
} unchanged_after_put_t;

static void put_rules_then_unchanged_fn(harness_t *h, void *arg) {
    unchanged_after_put_t *n = arg;
    const firc_group_t *existing = find_group(h->app, n->id);
    uint8_t told[32];
    memcpy(told, existing->lists[0]->body_hash, sizeof(told));
    uint64_t seq = existing->lists[0]->sync_seq;

    firc_group_list_t *l = (firc_ruleset_group_mut(firc_app_find_group_by_id(h->app, n->id)))->lists[0];
    firc_sub_rules_free(&l->rules);
    firc_sub_rules_init(&l->rules);
    n->replace_err = firc_sub_rules_push(&l->rules, "custom.example", "namespace", true,
                                         test_random_id());
    l->has_body_hash = false;
    memset(l->body_hash, 0, sizeof(l->body_hash));

    const firc_group_t *cur = find_group(h->app, n->id);
    n->carried_seq = cur->lists[0]->sync_seq;
    n->hash_after_put = cur->lists[0]->has_body_hash;

    firc_sub_event_t *ev = event_new(FIRC_SUB_EV_RESULT, n->id, list0(h->app, n->id), seq);
    ev->result = FIRC_SUB_RESULT_UNCHANGED;
    memcpy(ev->hash, told, sizeof(ev->hash));
    firc_app_on_sync_event(h->app, ev, 2000);

    cur = find_group(h->app, n->id);
    n->has_hash_after = cur->lists[0]->has_body_hash;
    n->state_after = cur->lists[0]->sync_state;
    n->rules_after = cur->lists[0]->rules.n;
}

TEST an_unchanged_answer_to_a_list_the_daemon_no_longer_holds_is_parsed_again(void) {
    harness_t *h = harness_start();
    ASSERT(h != NULL);
    firc_group_t *sub = make_list_group("/a");
    ASSERT_EQ(FIRC_OK, add_list_group(h->app, sub));
    firc_id_t id = sub->id;

    bool changed = false;
    ASSERT_EQ(FIRC_OK, lists_sync_by_request(h->app, h->loop, id, list0(h->app, id), 1000, NULL, &changed));
    ASSERT(changed);

    unchanged_after_put_t n = {.id = id};
    ASSERT(on_loop(h, put_rules_then_unchanged_fn, &n));
    ASSERT_EQ(FIRC_OK, n.replace_err);
    ASSERT_FALSEm("fixture: rules no body produced carry no hash",
                  n.hash_after_put);
    ASSERTm("fixture: and the in-flight job's seq is still the list's, so its answer is taken",
            n.carried_seq > 0);

    ASSERT_FALSEm("the hash is NOT stored against rules no body produced", n.has_hash_after);
    ASSERT_EQm("a parse was asked for instead", FIRC_SUB_SYNC_QUEUED, n.state_after);
    ASSERT_EQ_FMTm("and the PUT's own rules are still what it holds meanwhile", 1u,
                   (unsigned)n.rules_after, "%u");

    bool landed = false;
    for (int waited = 0; waited <= 5000; waited += 5) {
        sub_view_t v = sub_view(h, id);
        if (v.found && v.rules_n == 2 && v.has_body_hash) {
            landed = strcmp(v.rule[0], "one.example") == 0;
            break;
        }
        struct timespec ts = {.tv_sec = 0, .tv_nsec = 5 * 1000 * 1000};
        nanosleep(&ts, NULL);
    }
    ASSERTm("the list was fetched and parsed again, hash and all", landed);

    harness_stop(h);
    PASS();
}

typedef struct orphan_fixture {
    firc_loop_t *app_loop;
    firc_loop_t *stub_loop;
    firc_httpd_t *stub;
    pthread_t stub_thread;
    firc_config_t cfg;
    firc_app_t *app;
    char dir[64];
    char conf[128];
    char cache[96];
} orphan_fixture_t;

static void *orphan_stub_thread(void *ud) {
    firc_loop_run(ud);
    return NULL;
}

#define ORPHAN_PORT 18111

static void orphan_fixture_stop(orphan_fixture_t *f) {
    if (f->app != NULL) {
        firc_app_stop_list_worker(f->app);
        firc_app_destroy(f->app);
        f->app = NULL;
    }
    if (f->app_loop != NULL) {
        firc_loop_destroy(f->app_loop);
        f->app_loop = NULL;
    }
    if (f->stub_loop != NULL) {
        firc_loop_stop(f->stub_loop);
        pthread_join(f->stub_thread, NULL);
        firc_httpd_destroy(f->stub);
        firc_loop_destroy(f->stub_loop);
        f->stub_loop = NULL;
    }
    firc_config_clear(&f->cfg);
    f->cache[0] = '\0';
    f->dir[0] = '\0';
}

static orphan_fixture_t g_orphan;
static bool g_orphan_open = false;

static void stop_open_orphan(void) {
    if (!g_orphan_open) { return; }
    g_orphan_open = false;
    orphan_fixture_stop(&g_orphan);
}

TEST a_result_the_loop_never_read_gives_its_rules_back(void) {
    memset(&g_orphan, 0, sizeof(g_orphan));
    orphan_fixture_t *f = &g_orphan;
    firc_config_init_defaults(&f->cfg);
    g_orphan_open = true;

    ASSERT_EQ(FIRC_OK, firc_loop_create(&f->stub_loop));
    ASSERT_EQ(FIRC_OK, firc_httpd_create(f->stub_loop, &f->stub));
    firc_httpd_route(f->stub, "GET", "/a", h_list, &g_list_a);
    ASSERT_EQ(FIRC_OK, firc_httpd_listen_tcp(f->stub, "127.0.0.1", ORPHAN_PORT));
    ASSERT_EQ(0, pthread_create(&f->stub_thread, NULL, orphan_stub_thread, f->stub_loop));

    ASSERT_EQ(FIRC_OK, firc_loop_create(&f->app_loop));
    firc_app_deps_t deps = {.cfg = &f->cfg, .loop = f->app_loop};
    f->app = firc_app_create(&deps);
    ASSERT(f->app != NULL);
    ASSERT_EQ(FIRC_OK, firc_app_start_list_worker(f->app));

    firc_group_t *sub = firc_group_new();
    ASSERT(sub != NULL);
    sub->id = (firc_id_t){{0x0e, 0x0e, 0x0e, 0x0e}};
    sub->enable = true;
    test_group_set_list(sub);
    ASSERT(sub->n_lists != 0);
    char url[128];
    snprintf(url, sizeof(url), "http://127.0.0.1:%d/a", ORPHAN_PORT);
    ASSERT_EQ(FIRC_OK, firc_strset(&sub->lists[0]->url, url));
    ASSERT_EQ(FIRC_OK, firc_strset(&sub->iface, "br0"));
    firc_id_t sid = sub->id;
    ASSERT_EQ(FIRC_OK, add_list_group(f->app, sub));

    size_t posted_before = 0, results_before = 0, dropped_before = 0;
    firc_app_sync_event_counts_for_test(&posted_before, &results_before, &dropped_before);
    ASSERT_EQ(FIRC_OK, firc_app_request_sync(f->app, sid, list0(f->app, sid)));

    size_t results = results_before;
    for (int i = 0; i < 2000 && results == results_before; i++) {
        struct timespec ts = {.tv_sec = 0, .tv_nsec = 5 * 1000 * 1000};
        nanosleep(&ts, NULL);
        firc_app_sync_event_counts_for_test(NULL, &results, NULL);
    }
    ASSERT_EQ_FMTm("the worker posted its result", results_before + 1, results, "%zu");

    size_t dropped_mid = 0;
    firc_app_sync_event_counts_for_test(NULL, NULL, &dropped_mid);
    ASSERT_EQ_FMTm("and nothing has run or been dropped yet: the loop never ran",
                   dropped_before, dropped_mid, "%zu");

    firc_app_stop_list_worker(f->app);
    size_t posted_final = 0;
    firc_app_sync_event_counts_for_test(&posted_final, NULL, NULL);
    ASSERTm("a start, the result, and whatever progress there was",
            posted_final >= posted_before + 2);

    g_orphan_open = false;
    orphan_fixture_stop(f);

    size_t dropped_after = 0;
    firc_app_sync_event_counts_for_test(NULL, NULL, &dropped_after);
    ASSERT_EQ_FMTm("every post the loop never read is counted as dropped once the worker stops",
                   posted_final - posted_before, dropped_after - dropped_before, "%zu");
    PASS();
}

static list_ud_t g_list_many = {.body = NULL};

static bool idle_loop_fixture_start_ex(orphan_fixture_t *f, bool with_conf, bool with_cache) {
    memset(f, 0, sizeof(*f));
    firc_config_init_defaults(&f->cfg);
    g_orphan_open = true;
    if (firc_loop_create(&f->stub_loop) != FIRC_OK) { return false; }
    if (firc_httpd_create(f->stub_loop, &f->stub) != FIRC_OK) { return false; }
    firc_httpd_route(f->stub, "GET", "/a", h_list, &g_list_a);
    firc_httpd_route(f->stub, "GET", "/two0", h_status, &g_two[0]);
    firc_httpd_route(f->stub, "GET", "/two1", h_status, &g_two[1]);
    firc_httpd_route(f->stub, "GET", "/many", h_list, &g_list_many);
    if (firc_httpd_listen_tcp(f->stub, "127.0.0.1", ORPHAN_PORT) != FIRC_OK) { return false; }
    if (pthread_create(&f->stub_thread, NULL, orphan_stub_thread, f->stub_loop) != 0) { return false; }
    if (firc_loop_create(&f->app_loop) != FIRC_OK) { return false; }
    if (with_conf) {
        snprintf(f->dir, sizeof(f->dir), "/tmp/firc-subsync-XXXXXX");
        if (tmpdirs_make(f->dir) == NULL) {
            f->dir[0] = '\0';
            return false;
        }
        snprintf(f->conf, sizeof(f->conf), "%s/firc.conf", f->dir);
        if (with_cache) {
            snprintf(f->cache, sizeof(f->cache), "%s/lists", f->dir);
            if (mkdir(f->cache, 0700) != 0) { return false; }
        }
    }
    firc_app_deps_t deps = {.cfg = &f->cfg,
                            .loop = f->app_loop,
                            .config_path = with_conf ? f->conf : NULL,
                            .lists_cache_dir = f->cache[0] != '\0' ? f->cache : NULL};
    f->app = firc_app_create(&deps);
    return f->app != NULL && firc_app_start_list_worker(f->app) == FIRC_OK;
}

static bool idle_loop_fixture_start(orphan_fixture_t *f, bool with_conf) {
    return idle_loop_fixture_start_ex(f, with_conf, false);
}

static const char *orphan_url(const char *path) {
    snprintf(g_url, sizeof(g_url), "http://127.0.0.1:%d%s", ORPHAN_PORT, path);
    return g_url;
}

static firc_id_t idle_loop_group(orphan_fixture_t *f, const char *path0, const char *path1) {
    firc_id_t none = {{0, 0, 0, 0}};
    firc_group_t *g = firc_group_new();
    if (g == NULL) { return none; }
    g->id = test_random_id();
    firc_strset(&g->name, "");
    firc_strset(&g->iface, "eth0");
    g->enable = true;
    test_group_set_list(g);
    firc_strset(&g->lists[0]->url, "");
    firc_id_t id = g->id;
    if (firc_app_add_group(f->app, g) != FIRC_OK) { return none; }
    if (path1 != NULL && test_group_add_list_at(g, orphan_url(path1)) == NULL) { return none; }
    if (firc_app_set_list_url(f->app, id, list_at(f->app, id, 0), orphan_url(path0)) != FIRC_OK) { return none; }
    return id;
}

static void noop_post(firc_loop_t *loop, void *ud) {
    (void)loop;
    (void)ud;
}

static void stop_post(firc_loop_t *loop, void *ud) {
    (void)ud;
    firc_loop_stop(loop);
}

static size_t fill_post_queue(firc_loop_t *loop) {
    size_t n = 0;
    while (firc_loop_post(loop, noop_post, NULL) == FIRC_OK) { n++; }
    return n;
}

static void *app_loop_thread(void *ud) {
    firc_loop_run(ud);
    return NULL;
}

static void sleep_ms(unsigned ms) {
    struct timespec ts = {.tv_sec = ms / 1000, .tv_nsec = (long)(ms % 1000) * 1000000L};
    nanosleep(&ts, NULL);
}

typedef struct list_probe {
    firc_app_t *app;
    firc_id_t id;
    firc_sub_sync_state_t state;
    size_t rules;
    sem_t done;
} list_probe_t;

static void list_probe_cb(firc_loop_t *loop, void *ud) {
    (void)loop;
    list_probe_t *p = ud;
    const firc_group_t *g = find_group(p->app, p->id);
    p->state = g != NULL ? g->lists[0]->sync_state : FIRC_SUB_SYNC_IDLE;
    p->rules = g != NULL ? g->lists[0]->rules.n : 0;
    sem_post(&p->done);
}

static bool probe_list(firc_loop_t *loop, list_probe_t *p) {
    sem_init(&p->done, 0, 0);
    if (firc_loop_post(loop, list_probe_cb, p) != FIRC_OK) {
        sem_destroy(&p->done);
        return false;
    }
    struct timespec ts;
    clock_gettime(CLOCK_REALTIME, &ts);
    ts.tv_sec += 5;
    bool ok = sem_timedwait(&p->done, &ts) == 0;
    sem_destroy(&p->done);
    return ok;
}

TEST a_result_reaches_the_list_when_the_loop_queue_is_full(void) {
    orphan_fixture_t *f = &g_orphan;
    ASSERT(idle_loop_fixture_start(f, false));
    firc_id_t id = idle_loop_group(f, "/a", NULL);
    ASSERT(find_group(f->app, id) != NULL);

    ASSERT(fill_post_queue(f->app_loop) > 0);
    ASSERT_EQ(FIRC_OK, firc_app_request_sync(f->app, id, list0(f->app, id)));
    sleep_ms(300);

    pthread_t loop_thread_id;
    ASSERT_EQ(0, pthread_create(&loop_thread_id, NULL, app_loop_thread, f->app_loop));
    list_probe_t p = {.app = f->app, .id = id};
    bool landed = false;
    for (int waited = 0; waited <= 3000 && !landed; waited += 10) {
        if (probe_list(f->app_loop, &p)) { landed = p.state == FIRC_SUB_SYNC_IDLE && p.rules == 2; }
        if (!landed) { sleep_ms(10); }
    }
    while (firc_loop_post(f->app_loop, stop_post, NULL) != FIRC_OK) { sleep_ms(5); }
    pthread_join(loop_thread_id, NULL);
    ASSERTm("the list took its rules once the queue drained", landed);

    g_orphan_open = false;
    orphan_fixture_stop(f);
    PASS();
}

TEST results_of_one_iteration_build_once_and_save_nothing(void) {
    orphan_fixture_t *f = &g_orphan;
    g_two[0] = (status_ud_t){200, "a.com"};
    g_two[1] = (status_ud_t){200, "b.com"};
    ASSERT(idle_loop_fixture_start(f, true));
    firc_id_t id = idle_loop_group(f, "/two0", "/two1");
    ASSERT(find_group(f->app, id) != NULL);

    uint64_t snaps_before = 0, saves_before = 0;
    firc_app_publish_counts_for_test(f->app, &snaps_before, &saves_before);
    size_t results_before = 0;
    firc_app_sync_event_counts_for_test(NULL, &results_before, NULL);
    size_t queued = 0;
    ASSERT_EQ(FIRC_OK, firc_app_request_sync_group(f->app, id, &queued));
    ASSERT_EQ_FMT((size_t)2, queued, "%zu");

    size_t results = results_before;
    for (int i = 0; i < 1000 && results < results_before + 2; i++) {
        sleep_ms(5);
        firc_app_sync_event_counts_for_test(NULL, &results, NULL);
    }
    ASSERT_EQ_FMT(results_before + 2, results, "%zu");

    ASSERT_EQ(FIRC_OK, firc_loop_post(f->app_loop, stop_post, NULL));
    ASSERT_EQ(FIRC_OK, firc_loop_run(f->app_loop));

    uint64_t snaps = 0, saves = 0;
    firc_app_publish_counts_for_test(f->app, &snaps, &saves);
    ASSERT_EQ_FMT((unsigned long long)snaps_before + 1, (unsigned long long)snaps, "%llu");
    ASSERT_EQ_FMT((unsigned long long)saves_before, (unsigned long long)saves, "%llu");
    const firc_group_t *g = find_group(f->app, id);
    ASSERT(g != NULL && g->n_lists == 2);
    for (size_t i = 0; i < 2; i++) {
        ASSERT_EQ(FIRC_SUB_SYNC_IDLE, g->lists[i]->sync_state);
        ASSERT(g->lists[i]->has_body_hash);
        ASSERT_EQ_FMT((size_t)1, g->lists[i]->rules.n, "%zu");
    }
    ASSERT_STR_EQ("a.com", firc_sub_rules_text(&g->lists[0]->rules, 0));
    ASSERT_STR_EQ("b.com", firc_sub_rules_text(&g->lists[1]->rules, 0));

    g_orphan_open = false;
    orphan_fixture_stop(f);
    PASS();
}

#define SILENT_PORT 18112

static int silent_listener(void) {
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) { return -1; }
    int one = 1;
    (void)setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
    struct sockaddr_in a = {.sin_family = AF_INET, .sin_port = htons(SILENT_PORT), .sin_addr.s_addr = htonl(INADDR_LOOPBACK)};
    if (bind(fd, (struct sockaddr *)&a, sizeof(a)) != 0 || listen(fd, 8) != 0) {
        close(fd);
        return -1;
    }
    return fd;
}

static const char *silent_url(void) {
    snprintf(g_url, sizeof(g_url), "http://127.0.0.1:%d/l.txt", SILENT_PORT);
    return g_url;
}

static bool wait_results(size_t want) {
    size_t results = 0;
    for (int i = 0; i < 1000; i++) {
        firc_app_sync_event_counts_for_test(NULL, &results, NULL);
        if (results >= want) { return true; }
        sleep_ms(5);
    }
    return false;
}

static void run_posted(orphan_fixture_t *f) {
    if (firc_loop_post(f->app_loop, stop_post, NULL) == FIRC_OK) { (void)firc_loop_run(f->app_loop); }
}

static uint64_t saves_of(orphan_fixture_t *f) {
    uint64_t saves = 0;
    firc_app_publish_counts_for_test(f->app, NULL, &saves);
    return saves;
}

static firc_group_list_t *live_list0(orphan_fixture_t *f, firc_id_t id) {
    const firc_group_t *g = find_group(f->app, id);
    return g != NULL && g->n_lists > 0 ? g->lists[0] : NULL;
}

static firc_sub_event_t *cached_event(firc_id_t id, firc_group_list_t *l, const char *rule, int64_t at,
                                      const char *body) {
    firc_sub_event_t *ev = parsed_event(id, l->id, l->sync_seq, rule);
    ev->from_cache = true;
    ev->cached_at = at;
    firc_sha256((const uint8_t *)body, strlen(body), ev->hash);
    return ev;
}

/* Catches: a cached body that waits for the network, or a fetch after it that does not expect its hash. */
TEST a_cached_body_routes_at_once_and_its_fetch_expects_its_hash(void) {
    orphan_fixture_t *f = &g_orphan;
    ASSERT(idle_loop_fixture_start(f, true));
    firc_id_t id = idle_loop_group(f, "/a", NULL);
    firc_group_list_t *l = live_list0(f, id);
    ASSERT(l != NULL);
    uint64_t seq0 = l->sync_seq;
    uint64_t saves0 = saves_of(f);
    size_t results0 = 0;
    firc_app_sync_event_counts_for_test(NULL, &results0, NULL);

    firc_app_on_sync_event(f->app, cached_event(id, l, "cached.example", 1700000000, g_list_a.body), 1800000000);

    ASSERT_EQ_FMT((size_t)1, l->rules.n, "%zu");
    ASSERT_STR_EQ("cached.example", firc_sub_rules_text(&l->rules, 0));
    ASSERT_EQ_FMT((long long)1700000000, (long long)l->cached_at, "%lld");
    ASSERT_EQm("a fetch is owed", FIRC_SUB_SYNC_QUEUED, l->sync_state);
    ASSERT(l->sync_seq > seq0);
    ASSERT_EQ_FMTm("the cached body's time, not now", 1700000000u, l->last_update, "%u");
    ASSERT_EQ_FMTm("nothing to save", (unsigned long long)saves0, (unsigned long long)saves_of(f), "%llu");

    ASSERT(wait_results(results0 + 1));
    run_posted(f);
    ASSERT_EQ(FIRC_SUB_SYNC_IDLE, l->sync_state);
    ASSERT_STR_EQm("the same bytes are not parsed again", "cached.example", firc_sub_rules_text(&l->rules, 0));
    ASSERT_EQ_FMT((long long)0, (long long)l->cached_at, "%lld");
    ASSERT_EQ_FMT((unsigned long long)saves0, (unsigned long long)saves_of(f), "%llu");

    g_orphan_open = false;
    orphan_fixture_stop(f);
    PASS();
}

/* Catches: a failed fetch dropping the cached rules, the cache date, or the minute's retry; a landed fetch keeping them. */
TEST a_cached_list_keeps_its_rules_through_errors_until_a_fetch_lands(void) {
    orphan_fixture_t *f = &g_orphan;
    ASSERT(idle_loop_fixture_start(f, true));
    firc_id_t id = idle_loop_group(f, "/a", NULL);
    firc_group_list_t *l = live_list0(f, id);
    ASSERT(l != NULL);
    l->interval = 86400;
    uint64_t saves0 = saves_of(f);

    firc_app_on_sync_event(f->app, cached_event(id, l, "cached.example", 1700000000, "old body"), 1800000000);
    firc_sub_event_t *err = event_new(FIRC_SUB_EV_RESULT, id, l->id, l->sync_seq);
    err->result = FIRC_SUB_RESULT_ERROR;
    err->err = FIRC_ERR_IO;
    firc_app_on_sync_event(f->app, err, 1800000100);
    ASSERT_EQ(FIRC_SUB_SYNC_ERROR, l->sync_state);
    ASSERT_EQ_FMT((long long)1700000000, (long long)l->cached_at, "%lld");
    ASSERT_STR_EQ("cached.example", firc_sub_rules_text(&l->rules, 0));
    ASSERT_EQ_FMT(1, (int)l->failed_fetches, "%d");
    ASSERT_FALSE(firc_sub_is_due(true, l, 1800000159));
    ASSERTm("retried after a minute, not the interval", firc_sub_is_due(true, l, 1800000160));
    ASSERTm("the journal names the copy", ring_says("using the copy of 2023-11-14 22:13 UTC"));

    firc_sub_event_t *same = event_new(FIRC_SUB_EV_RESULT, id, l->id, l->sync_seq);
    same->result = FIRC_SUB_RESULT_UNCHANGED;
    memcpy(same->hash, l->body_hash, sizeof(same->hash));
    firc_app_on_sync_event(f->app, same, 1800000200);
    ASSERT_EQ(FIRC_SUB_SYNC_IDLE, l->sync_state);
    ASSERT_EQ_FMT((long long)0, (long long)l->cached_at, "%lld");
    ASSERT_EQ_FMT(0, (int)l->failed_fetches, "%d");
    ASSERT_FALSE(firc_sub_is_due(true, l, 1800000260));

    firc_app_on_sync_event(f->app, cached_event(id, l, "cached.example", 1700000500, "old body"), 1800000300);
    ASSERT_EQ_FMT((long long)1700000500, (long long)l->cached_at, "%lld");
    err = event_new(FIRC_SUB_EV_RESULT, id, l->id, l->sync_seq);
    err->result = FIRC_SUB_RESULT_ERROR;
    err->err = FIRC_ERR_IO;
    firc_app_on_sync_event(f->app, err, 1800000400);
    ASSERT_EQ_FMT(1, (int)l->failed_fetches, "%d");
    ASSERT_EQ_FMT((unsigned long long)saves0, (unsigned long long)saves_of(f), "%llu");

    firc_app_on_sync_event(f->app, parsed_event(id, l->id, l->sync_seq, "net.example"), 1800000500);
    ASSERT_STR_EQ("net.example", firc_sub_rules_text(&l->rules, 0));
    ASSERT_EQ_FMT((long long)0, (long long)l->cached_at, "%lld");
    ASSERT_EQ_FMT(0, (int)l->failed_fetches, "%d");
    ASSERT_EQ_FMT(1800000500u, l->last_update, "%u");
    ASSERT_EQ_FMTm("a body from the net saves nothing either", (unsigned long long)saves0, (unsigned long long)saves_of(f), "%llu");

    g_orphan_open = false;
    orphan_fixture_stop(f);
    PASS();
}

/* Catches: a cached body that parses to what the list holds owing no fetch. */
TEST a_cached_body_equal_to_the_held_rules_still_owes_a_fetch(void) {
    orphan_fixture_t *f = &g_orphan;
    ASSERT(idle_loop_fixture_start(f, true));
    firc_id_t id = idle_loop_group(f, "/a", NULL);
    firc_group_list_t *l = live_list0(f, id);
    ASSERT(l != NULL);
    uint64_t saves0 = saves_of(f);
    firc_sub_event_t *ev = cached_event(id, l, "x", 1700000000, "# nothing\n");
    firc_sub_rules_free(&ev->rules);
    firc_sub_rules_init(&ev->rules);
    firc_app_on_sync_event(f->app, ev, 1800000000);
    ASSERT(l->has_body_hash);
    ASSERT_EQ(FIRC_SUB_SYNC_QUEUED, l->sync_state);
    ASSERT_EQ_FMT((long long)1700000000, (long long)l->cached_at, "%lld");
    ASSERT_EQ_FMT((unsigned long long)saves0, (unsigned long long)saves_of(f), "%llu");
    g_orphan_open = false;
    orphan_fixture_stop(f);
    PASS();
}

/* Catches: a list with no body that does not read its cached file, or a worker given no cache dir. */
TEST a_list_with_no_body_starts_from_its_cached_file(void) {
    int silent = silent_listener();
    ASSERT(silent >= 0);
    orphan_fixture_t *f = &g_orphan;
    ASSERT(idle_loop_fixture_start_ex(f, true, true));
    static const char body[] = "cached.example\n";
    uint8_t hash[FIRC_SHA256_DIGEST_LEN];
    firc_sha256((const uint8_t *)body, sizeof(body) - 1, hash);
    char key[17];
    firc_listcache_key(silent_url(), key);
    ASSERT_EQ(FIRC_OK, firc_listcache_write(f->cache, key, (const uint8_t *)body, sizeof(body) - 1, hash));
    char file[160];
    snprintf(file, sizeof(file), "%s/%s-", f->cache, key);
    for (int i = 0; i < 8; i++) { snprintf(file + strlen(file), sizeof(file) - strlen(file), "%02x", hash[i]); }
    struct stat st;
    ASSERT_EQ(0, stat(file, &st));

    firc_group_t *g = firc_group_new();
    g->id = test_random_id();
    firc_strset(&g->name, "");
    firc_strset(&g->iface, "eth0");
    g->enable = true;
    test_group_set_list(g);
    firc_strset(&g->lists[0]->url, "");
    firc_id_t id = g->id;
    ASSERT_EQ(FIRC_OK, firc_app_add_group(f->app, g));
    ASSERT_EQ(FIRC_OK, firc_app_set_list_url(f->app, id, list0(f->app, id), silent_url()));
    size_t results0 = 0;
    firc_app_sync_event_counts_for_test(NULL, &results0, NULL);
    firc_app_request_sync_missing(f->app);
    ASSERT(wait_results(results0 + 1));
    run_posted(f);

    firc_group_list_t *l = live_list0(f, id);
    ASSERT(l != NULL);
    ASSERT_EQ_FMT((size_t)1, l->rules.n, "%zu");
    ASSERT_STR_EQ("cached.example", firc_sub_rules_text(&l->rules, 0));
    ASSERT_EQ_FMT((long long)st.st_mtime, (long long)l->cached_at, "%lld");
    ASSERT_EQ(0, memcmp(hash, l->body_hash, sizeof(hash)));
    ASSERT(l->sync_state == FIRC_SUB_SYNC_QUEUED || l->sync_state == FIRC_SUB_SYNC_FETCHING);

    g_orphan_open = false;
    orphan_fixture_stop(f);
    close(silent);
    PASS();
}

static bool cache_with_mtime(const char *dir, const char *url, const char *body, time_t at) {
    uint8_t hash[FIRC_SHA256_DIGEST_LEN];
    firc_sha256((const uint8_t *)body, strlen(body), hash);
    char key[17];
    firc_listcache_key(url, key);
    if (firc_listcache_write(dir, key, (const uint8_t *)body, strlen(body), hash) != FIRC_OK) { return false; }
    char path[512];
    int n = snprintf(path, sizeof(path), "%s/%s-", dir, key);
    for (int i = 0; i < 8; i++) { n += snprintf(path + n, sizeof(path) - (size_t)n, "%02x", hash[i]); }
    struct timespec times[2] = {{.tv_sec = at}, {.tv_sec = at}};
    return utimensat(AT_FDCWD, path, times, 0) == 0;
}

TEST a_list_loaded_from_its_cache_takes_last_update_from_the_file(void) {
    int silent = silent_listener();
    ASSERT(silent >= 0);
    orphan_fixture_t *f = &g_orphan;
    ASSERT(idle_loop_fixture_start_ex(f, true, true));
    ASSERT(cache_with_mtime(f->cache, silent_url(), "a.example\n", (time_t)1600000000));

    firc_group_t *g = firc_group_new();
    ASSERT(g != NULL);
    g->id = test_random_id();
    firc_strset(&g->name, "g");
    firc_strset(&g->iface, "eth0");
    g->enable = true;
    ASSERT(test_group_set_list(g) != NULL);
    firc_strset(&g->lists[0]->url, "");
    firc_id_t id = g->id;
    ASSERT_EQ(FIRC_OK, firc_app_add_group(f->app, g));
    ASSERT_EQ(FIRC_OK, firc_app_set_list_url(f->app, id, list0(f->app, id), silent_url()));
    ASSERT_EQ_FMT(0u, (unsigned)live_list0(f, id)->last_update, "%u");
    size_t results0 = 0;
    firc_app_sync_event_counts_for_test(NULL, &results0, NULL);
    firc_app_request_sync_missing(f->app);
    ASSERT(wait_results(results0 + 1));
    run_posted(f);

    firc_group_list_t *l = live_list0(f, id);
    ASSERT(l != NULL);
    ASSERT_EQ_FMT((size_t)1, l->rules.n, "%zu");
    ASSERT_EQ_FMT(1600000000u, (unsigned)l->last_update, "%u");

    g_orphan_open = false;
    orphan_fixture_stop(f);
    close(silent);
    PASS();
}

TEST a_disabled_group_s_list_takes_last_update_from_its_cache_file(void) {
    orphan_fixture_t *f = &g_orphan;
    memset(f, 0, sizeof(*f));
    firc_config_init_defaults(&f->cfg);
    g_orphan_open = true;
    snprintf(f->dir, sizeof(f->dir), "/tmp/firc-subsync-XXXXXX");
    ASSERT(tmpdirs_make(f->dir) != NULL);
    ASSERT(snprintf(f->cache, sizeof(f->cache), "%s/lists", f->dir) < (int)sizeof(f->cache));
    ASSERT_EQ(0, mkdir(f->cache, 0700));
    ASSERT_EQ(FIRC_OK, firc_loop_create(&f->app_loop));
    firc_app_deps_t deps = {.cfg = &f->cfg, .loop = f->app_loop, .lists_cache_dir = f->cache};
    f->app = firc_app_create(&deps);
    ASSERT(f->app != NULL);

    firc_group_t *g = firc_group_new();
    ASSERT(g != NULL);
    g->id = test_random_id();
    firc_strset(&g->name, "off");
    firc_strset(&g->iface, "eth0");
    g->enable = false;
    ASSERT(test_group_set_list(g) != NULL);
    firc_strset(&g->lists[0]->url, "http://127.0.0.1:1/kept.txt");
    ASSERT(test_group_add_list_at(g, "http://127.0.0.1:1/uncached.txt") != NULL);
    firc_id_t id = g->id;
    ASSERT_EQ(FIRC_OK, firc_app_add_group(f->app, g));
    ASSERT(cache_with_mtime(f->cache, "http://127.0.0.1:1/kept.txt", "a.example\n", (time_t)1600000000));

    ASSERT_EQ(FIRC_OK, firc_app_start_list_worker(f->app));
    const firc_group_t *live = find_group(f->app, id);
    ASSERT(live != NULL && live->n_lists == 2);
    ASSERT_EQ_FMT(1600000000u, (unsigned)live->lists[0]->last_update, "%u");
    ASSERT_EQ_FMTm("its rules are not loaded", (size_t)0, live->lists[0]->rules.n, "%zu");
    ASSERT_FALSE(live->lists[0]->has_body_hash);
    ASSERT_EQ_FMTm("no file, no date", 0u, (unsigned)live->lists[1]->last_update, "%u");

    g_orphan_open = false;
    orphan_fixture_stop(f);
    PASS();
}

/* Catches: a Save that forgets the list runs from the cache and paces it by its interval. */
TEST a_replace_keeps_the_cache_date_of_a_carried_list(void) {
    orphan_fixture_t *f = &g_orphan;
    ASSERT(idle_loop_fixture_start(f, false));
    firc_id_t id = idle_loop_group(f, "/a", NULL);
    firc_group_list_t *l = live_list0(f, id);
    ASSERT(l != NULL);
    firc_app_on_sync_event(f->app, cached_event(id, l, "cached.example", 1700000000, "old body"), 1800000000);

    firc_group_t *nw = firc_group_new();
    nw->id = id;
    firc_strset(&nw->name, "");
    firc_strset(&nw->iface, "eth0");
    nw->enable = true;
    firc_group_list_t *nl = test_group_set_list(nw);
    nl->id = l->id;
    firc_strset(&nl->url, l->url);
    firc_group_t **arr = calloc(1, sizeof(*arr));
    arr[0] = nw;
    ASSERT_EQ(FIRC_OK, firc_app_replace_groups(f->app, arr, 1));

    firc_group_list_t *after = live_list0(f, id);
    ASSERT(after != NULL);
    ASSERT_STR_EQ("cached.example", firc_sub_rules_text(&after->rules, 0));
    ASSERT_EQ_FMT((long long)1700000000, (long long)after->cached_at, "%lld");

    g_orphan_open = false;
    orphan_fixture_stop(f);
    PASS();
}

/* Catches: a cached list paced by its interval after failures instead of the backoff. */
TEST a_list_running_from_the_cache_backs_off_like_one_with_no_body(void) {
    firc_group_list_t *l = firc_group_list_new();
    firc_strset(&l->url, "https://example.invalid/l.txt");
    l->interval = 86400;
    l->last_check = 1000;
    l->has_body_hash = true;
    l->cached_at = 900;
    l->failed_fetches = 2;
    ASSERT_FALSE(firc_sub_is_due(true, l, 1119));
    ASSERT(firc_sub_is_due(true, l, 1120));
    l->failed_fetches = 6;
    ASSERT_FALSEm("a counter a landed fetch never reset waits 32 minutes", firc_sub_is_due(true, l, 1060));
    l->cached_at = 0;
    l->failed_fetches = 2;
    ASSERT_FALSE(firc_sub_is_due(true, l, 1120));
    firc_group_list_free(l);
    PASS();
}

typedef struct heard {
    size_t n;
    firc_id_t list[16];
    bool done[16];
    firc_sub_sync_state_t state[16];
} heard_t;

static void hear_sync(void *ud, firc_id_t owner, const firc_group_list_t *list, bool done) {
    (void)owner;
    heard_t *h = ud;
    if (h->n >= 16) { return; }
    h->list[h->n] = list->id;
    h->done[h->n] = done;
    h->state[h->n] = list->sync_state;
    h->n++;
}

TEST a_batch_ends_the_group_stream_at_its_last_result(void) {
    orphan_fixture_t *f = &g_orphan;
    g_two[0] = (status_ud_t){200, "a.com"};
    g_two[1] = (status_ud_t){200, "b.com"};
    ASSERT(idle_loop_fixture_start(f, false));
    firc_id_t id = idle_loop_group(f, "/two0", "/two1");
    ASSERT(find_group(f->app, id) != NULL);
    static heard_t heard;
    memset(&heard, 0, sizeof(heard));
    firc_app_set_sync_listener(f->app, hear_sync, &heard);

    size_t results_before = 0;
    firc_app_sync_event_counts_for_test(NULL, &results_before, NULL);
    size_t queued = 0;
    ASSERT_EQ(FIRC_OK, firc_app_request_sync_group(f->app, id, &queued));
    size_t results = results_before;
    for (int i = 0; i < 1000 && results < results_before + 2; i++) {
        sleep_ms(5);
        firc_app_sync_event_counts_for_test(NULL, &results, NULL);
    }
    ASSERT_EQ_FMT(results_before + 2, results, "%zu");
    ASSERT_EQ(FIRC_OK, firc_loop_post(f->app_loop, stop_post, NULL));
    ASSERT_EQ(FIRC_OK, firc_loop_run(f->app_loop));

    size_t done = 0, final0 = 0, final1 = 0;
    firc_id_t l0 = list_at(f->app, id, 0), l1 = list_at(f->app, id, 1);
    for (size_t i = 0; i < heard.n; i++) {
        if (heard.done[i]) { done++; }
        if (heard.state[i] == FIRC_SUB_SYNC_IDLE && firc_id_equal(heard.list[i], l0)) { final0++; }
        if (heard.state[i] == FIRC_SUB_SYNC_IDLE && firc_id_equal(heard.list[i], l1)) { final1++; }
    }
    ASSERT(heard.n > 0);
    ASSERT_EQ_FMT((size_t)1, done, "%zu");
    ASSERTm("the stream ends with the last word", heard.done[heard.n - 1]);
    ASSERT_EQ_FMT((size_t)1, final0, "%zu");
    ASSERT_EQ_FMT((size_t)1, final1, "%zu");

    firc_app_set_sync_listener(f->app, NULL, NULL);
    g_orphan_open = false;
    orphan_fixture_stop(f);
    PASS();
}

TEST progress_waiting_for_the_loop_is_kept_once_per_job(void) {
    orphan_fixture_t *f = &g_orphan;
    ASSERT(g_list_many.body != NULL);
    ASSERT(idle_loop_fixture_start(f, false));
    firc_id_t id = idle_loop_group(f, "/many", NULL);
    ASSERT(find_group(f->app, id) != NULL);

    size_t posted_before = 0, results_before = 0;
    firc_app_sync_event_counts_for_test(&posted_before, &results_before, NULL);
    ASSERT_EQ(FIRC_OK, firc_app_request_sync(f->app, id, list0(f->app, id)));
    size_t results = results_before;
    for (int i = 0; i < 2000 && results == results_before; i++) {
        sleep_ms(5);
        firc_app_sync_event_counts_for_test(NULL, &results, NULL);
    }
    ASSERT_EQ_FMT(results_before + 1, results, "%zu");
    size_t posted = 0;
    firc_app_sync_event_counts_for_test(&posted, NULL, NULL);
    ASSERT_EQ_FMTm("a start, one progress, the result", posted_before + 3, posted, "%zu");

    g_orphan_open = false;
    orphan_fixture_stop(f);
    PASS();
}

typedef struct stop_call {
    firc_app_t *app;
    sem_t done;
} stop_call_t;

static void *stop_worker_thread(void *ud) {
    stop_call_t *c = ud;
    firc_app_stop_list_worker(c->app);
    sem_post(&c->done);
    return NULL;
}

TEST a_stop_ends_a_worker_waiting_on_a_full_loop_queue(void) {
    orphan_fixture_t *f = &g_orphan;
    ASSERT(idle_loop_fixture_start(f, false));
    firc_id_t id = idle_loop_group(f, "/a", NULL);
    ASSERT(find_group(f->app, id) != NULL);
    ASSERT(fill_post_queue(f->app_loop) > 0);
    ASSERT_EQ(FIRC_OK, firc_app_request_sync(f->app, id, list0(f->app, id)));
    sleep_ms(200);

    static stop_call_t c;
    c.app = f->app;
    sem_init(&c.done, 0, 0);
    pthread_t t;
    ASSERT_EQ(0, pthread_create(&t, NULL, stop_worker_thread, &c));
    struct timespec ts;
    clock_gettime(CLOCK_REALTIME, &ts);
    ts.tv_sec += 2;
    bool stopped = sem_timedwait(&c.done, &ts) == 0;
    ASSERTm("the stop returned while the queue was still full", stopped);
    pthread_join(t, NULL);
    sem_destroy(&c.done);

    g_orphan_open = false;
    orphan_fixture_stop(f);
    PASS();
}

typedef struct fetching_due {
    firc_id_t id;
    bool due;
    uint64_t seq_after;
    firc_sub_sync_state_t state_after;
} fetching_due_t;

static void due_while_fetching_fn(harness_t *h, void *arg) {
    fetching_due_t *c = arg;
    const firc_group_t *g = find_group(h->app, c->id);
    firc_group_list_t *l = g->lists[0];
    int64_t now = (int64_t)time(NULL);
    l->sync_state = FIRC_SUB_SYNC_FETCHING;
    l->sync_seq = 777;
    c->due = firc_sub_is_due(true, l, now);
    firc_app_request_sync_due(h->app, now);
    c->seq_after = l->sync_seq;
    c->state_after = l->sync_state;
    l->sync_state = FIRC_SUB_SYNC_IDLE;
}

TEST a_due_sweep_leaves_the_list_being_fetched_alone(void) {
    harness_t *h = harness_start();
    ASSERT(h != NULL);
    firc_group_t *sub = make_list_group("/a");
    firc_id_t id = sub->id;
    ASSERT_EQ(FIRC_OK, add_list_group(h->app, sub));
    fetching_due_t c = {.id = id};
    ASSERT(on_loop(h, due_while_fetching_fn, &c));
    ASSERTm("the list is due", c.due);
    ASSERT_EQ_FMT((unsigned long long)777, (unsigned long long)c.seq_after, "%llu");
    ASSERT_EQ(FIRC_SUB_SYNC_FETCHING, c.state_after);
    harness_stop(h);
    PASS();
}

#define TARGET_FIELD 0x00a50000u

static _Atomic int g_idles;

static void count_idle(void *ud) {
    (void)ud;
    atomic_fetch_add(&g_idles, 1);
}

typedef struct via_call {
    firc_app_via_route_t v[2];
    size_t n;
} via_call_t;

static void via_routes_fn(harness_t *h, void *arg) {
    via_call_t *c = arg;
    firc_app_set_via_routes(h->app, c->v, c->n);
}

static bool publish_route(harness_t *h, const char *target, bool up, const char *why) {
    via_call_t c = {.n = target != NULL ? 1u : 0u};
    if (target != NULL) {
        snprintf(c.v[0].target, sizeof c.v[0].target, "%s", target);
        c.v[0].mark = TARGET_FIELD;
        c.v[0].up = up;
        snprintf(c.v[0].why, sizeof c.v[0].why, "%s", why != NULL ? why : "");
    }
    return on_loop(h, via_routes_fn, &c);
}

typedef struct tun_call {
    firc_tun_route_t r;
} tun_call_t;

static void tun_routes_fn(harness_t *h, void *arg) {
    tun_call_t *c = arg;
    firc_app_set_tun_routes(h->app, &c->r, 1);
}

typedef struct busy_call {
    uint32_t mark;
    bool busy;
} busy_call_t;

static void busy_fn(harness_t *h, void *arg) {
    busy_call_t *b = arg;
    b->busy = firc_app_via_busy(h->app, b->mark);
}

static bool busy_on(harness_t *h, uint32_t mark) {
    busy_call_t b = {.mark = mark};
    return on_loop(h, busy_fn, &b) && b.busy;
}

typedef struct route_of_call {
    const char *target;
    bool present;
    uint32_t mark;
    char why[96];
} route_of_call_t;

static void route_of_fn(harness_t *h, void *arg) {
    route_of_call_t *c = arg;
    c->present = firc_app_via_route_of(h->app, c->target, &c->mark, c->why, sizeof c->why);
}

static void idle_listener_fn(harness_t *h, void *arg) {
    (void)arg;
    firc_app_set_via_idle_listener(h->app, count_idle, NULL);
}

static void start_worker_fn(harness_t *h, void *arg) {
    firc_err_t *err = arg;
    *err = firc_app_start_list_worker(h->app);
}

typedef struct cut_call {
    size_t results;
    bool busy;
    int idles;
} cut_call_t;

static void cut_targets_fn(harness_t *h, void *arg) {
    cut_call_t *c = arg;
    firc_app_cut_target_fetches(h->app);
    firc_app_sync_event_counts_for_test(NULL, &c->results, NULL);
    c->busy = firc_app_via_busy(h->app, TARGET_FIELD);
    c->idles = atomic_load(&g_idles);
}

static void stop_worker_fn(harness_t *h, void *arg) {
    cut_call_t *c = arg;
    firc_app_stop_list_worker(h->app);
    c->busy = firc_app_via_busy(h->app, TARGET_FIELD);
    c->idles = atomic_load(&g_idles);
}

static firc_group_t *target_group(const char *url_path, const char *via) {
    firc_group_t *g = make_list_group(url_path);
    snprintf(g->lists[0]->fetch_via, sizeof g->lists[0]->fetch_via, "%s", via);
    g->lists[0]->interval = 3600;
    return g;
}

static bool wait_hits_t(int want, int ms) {
    for (int waited = 0; waited < ms && atomic_load(&g_hits_t) < want; waited += 5) { sleep_ms(5); }
    return atomic_load(&g_hits_t) >= want;
}

static bool wait_state(harness_t *h, firc_id_t id, firc_sub_sync_state_t want, int ms) {
    for (int waited = 0; waited <= ms; waited += 5) {
        if (sub_view(h, id).state == want) { return true; }
        sleep_ms(5);
    }
    return false;
}

typedef struct gate_srv {
    int fd;
    uint16_t port;
    pthread_t th;
    _Atomic int release;
    _Atomic int sent_part;
    _Atomic int accepts;
} gate_srv_t;

static void *gate_serve(void *ud) {
    gate_srv_t *st = ud;
    for (;;) {
        int c = accept(st->fd, NULL, NULL);
        if (c < 0) { return NULL; }
        atomic_fetch_add(&st->accepts, 1);
        char buf[2048];
        size_t got = 0;
        while (got < sizeof buf - 1) {
            ssize_t n = recv(c, buf + got, sizeof buf - 1 - got, 0);
            if (n <= 0) { break; }
            got += (size_t)n;
            buf[got] = '\0';
            if (strstr(buf, "\r\n\r\n") != NULL) { break; }
        }
        static const char head[] = "HTTP/1.1 200 OK\r\nContent-Length: 24\r\n\r\none.example\n";
        (void)send(c, head, sizeof head - 1, MSG_NOSIGNAL);
        atomic_store(&st->sent_part, 1);
        for (int i = 0; i < 1000 && !atomic_load(&st->release); i++) { sleep_ms(10); }
        static const char rest[] = "two.example\n";
        (void)send(c, rest, sizeof rest - 1, MSG_NOSIGNAL);
        close(c);
    }
}

static bool gate_start(gate_srv_t *st) {
    memset(st, 0, sizeof(*st));
    st->fd = socket(AF_INET, SOCK_STREAM, 0);
    if (st->fd < 0) { return false; }
    struct sockaddr_in a = {.sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK)};
    socklen_t al = sizeof a;
    if (bind(st->fd, (struct sockaddr *)&a, sizeof a) != 0 || listen(st->fd, 4) != 0 ||
        getsockname(st->fd, (struct sockaddr *)&a, &al) != 0) {
        close(st->fd);
        return false;
    }
    st->port = ntohs(a.sin_port);
    return pthread_create(&st->th, NULL, gate_serve, st) == 0;
}

static void gate_stop(gate_srv_t *st) {
    atomic_store(&st->release, 1);
    shutdown(st->fd, SHUT_RDWR);
    pthread_join(st->th, NULL);
    close(st->fd);
}

static firc_group_t *gate_group(const gate_srv_t *st, const char *via) {
    firc_group_t *g = make_list_group(NULL);
    char url[64];
    snprintf(url, sizeof url, "http://127.0.0.1:%u/gate", (unsigned)st->port);
    firc_strset(&g->lists[0]->url, url);
    snprintf(g->lists[0]->fetch_via, sizeof g->lists[0]->fetch_via, "%s", via);
    return g;
}

static bool request_manual(harness_t *h, firc_id_t id) {
    request_call_t r = {.id = id};
    return on_loop(h, request_sync_fn, &r) && r.err == FIRC_OK;
}

typedef struct mutate_call {
    int op;
    firc_id_t id;
    firc_group_t *g;
    firc_group_t **gs;
    size_t n;
    firc_err_t err;
} mutate_call_t;

static void mutate_fn(harness_t *h, void *arg) {
    mutate_call_t *m = arg;
    if (m->op == 0) {
        m->err = firc_app_add_group(h->app, m->g);
    } else if (m->op == 1) {
        m->err = firc_app_update_group(h->app, m->id, m->g);
    } else if (m->op == 2) {
        m->err = firc_app_remove_group_by_id(h->app, m->id) ? FIRC_OK : FIRC_ERR_NOENT;
    } else {
        m->err = firc_app_replace_groups(h->app, m->gs, m->n);
    }
}

static firc_err_t mutate(harness_t *h, mutate_call_t m) {
    m.err = FIRC_ERR_STATE;
    return on_loop(h, mutate_fn, &m) ? m.err : FIRC_ERR_STATE;
}

static void add_on_loop_fn(harness_t *h, void *arg) {
    mutate_call_t *m = arg;
    m->err = add_list_group(h->app, m->g);
}

static firc_err_t add_on_loop(harness_t *h, firc_group_t *g) {
    mutate_call_t m = {.g = g, .err = FIRC_ERR_STATE};
    return on_loop(h, add_on_loop_fn, &m) ? m.err : FIRC_ERR_STATE;
}

TEST a_list_through_a_tunnel_that_is_gone_fails_and_keeps_its_rules(void) {
    harness_t *h = harness_start();
    ASSERT(h != NULL);
    firc_sub_fetch_set_setsockopt_for_test(record_mark);
    firc_group_t *g = target_group("/t?n=gone", "wan");
    firc_id_t id = g->id, lid = g->lists[0]->id;
    ASSERT_EQ(FIRC_OK, add_on_loop(h, g));
    ASSERT(request_manual(h, id));
    ASSERT(wait_settled(h, id, 5000));
    ASSERT_EQ(2u, sub_view(h, id).rules_n);
    int hits = atomic_load(&g_hits_t);

    tun_call_t tc = {.r = {.target = "tunnelX", .mark = TARGET_FIELD, .up = false,
                           .why = "tunnel tunnelX is not on the router"}};
    ASSERT(on_loop(h, tun_routes_fn, &tc));
    firc_group_t *moved = same_list_group(id, lid, "/t?n=gone", false);
    snprintf(moved->lists[0]->fetch_via, sizeof moved->lists[0]->fetch_via, "tunnelX");
    moved->lists[0]->interval = 3600;
    ASSERT_EQ(FIRC_OK, mutate(h, (mutate_call_t){.op = 1, .id = id, .g = moved}));
    ASSERT(request_manual(h, id));
    ASSERT(wait_state(h, id, FIRC_SUB_SYNC_ERROR, 5000));
    sub_view_t v = sub_view(h, id);
    firc_sub_fetch_set_setsockopt_for_test(NULL);

    ASSERT_STR_EQ("tunnel tunnelX is not on the router", v.error);
    ASSERT_EQ(2u, v.rules_n);
    ASSERT_EQ(hits, atomic_load(&g_hits_t));
    harness_stop(h);
    PASS();
}

typedef struct frames {
    int calls;
    int applying;
    int ends;
} frames_t;

static frames_t g_frames;

static void count_frames(void *ud, firc_id_t owner, const firc_group_list_t *list, bool end) {
    (void)ud;
    (void)owner;
    if (list->sync_state != FIRC_SUB_SYNC_ERROR && !list->sync_progress.applying) { return; }
    g_frames.calls++;
    if (list->sync_progress.applying) { g_frames.applying++; }
    if (end) { g_frames.ends++; }
}

static void frames_fn(harness_t *h, void *arg) {
    if (arg != NULL) {
        memset(&g_frames, 0, sizeof g_frames);
        firc_app_set_sync_listener(h->app, count_frames, NULL);
    } else {
        firc_app_set_sync_listener(h->app, NULL, NULL);
    }
}

static void read_frames_fn(harness_t *h, void *arg) {
    (void)h;
    *(frames_t *)arg = g_frames;
}

TEST a_target_list_at_start_reads_its_cache_and_waits_for_the_route(void) {
    char dir[64];
    snprintf(dir, sizeof dir, "/tmp/firc-listvia-XXXXXX");
    ASSERT(tmpdirs_make(dir) != NULL);
    char cache[96];
    snprintf(cache, sizeof cache, "%s/lists", dir);
    ASSERT_EQ(0, mkdir(cache, 0700));
    static const char body[] = "cached.example\n";
    uint8_t hash[FIRC_SHA256_DIGEST_LEN];
    firc_sha256((const uint8_t *)body, sizeof(body) - 1, hash);
    char key[17];
    firc_listcache_key(url_for("/t?n=start"), key);
    ASSERT_EQ(FIRC_OK, firc_listcache_write(cache, key, (const uint8_t *)body, sizeof(body) - 1, hash));
    firc_sub_fetch_set_setsockopt_for_test(record_mark);
    atomic_store(&g_hits_t, 0);

    harness_t *h = harness_start_ex(cache, false);
    ASSERT(h != NULL);
    ASSERT(publish_route(h, NULL, false, NULL));
    ASSERT(publish_route(h, "tunnel1", false, "tunnel tunnel1 is not up"));
    firc_group_t *g = target_group("/t?n=start", "tunnel1");
    firc_id_t id = g->id;
    ASSERT_EQ(FIRC_OK, add_on_loop(h, g));
    firc_err_t started = FIRC_ERR_STATE;
    ASSERT(on_loop(h, start_worker_fn, &started));
    ASSERT_EQ(FIRC_OK, started);
    size_t results0 = 0;
    firc_app_sync_event_counts_for_test(NULL, &results0, NULL);
    sweep_call_t sweep = {.n = 1, .ids = {id}};
    ASSERT(on_loop(h, frames_fn, h));
    ASSERT(on_loop(h, request_missing_fn, &sweep));
    ASSERT(wait_results(results0 + 2));
    ASSERT(on_loop(h, noop_fn, NULL));
    frames_t pending = {0};
    ASSERT(on_loop(h, read_frames_fn, &pending));
    ASSERT(on_loop(h, frames_fn, NULL));
    sub_view_t waiting = sub_view(h, id);
    bool warned = ring_says("t?n=start was not synced");
    sweep_call_t due = {.n = 1, .ids = {id}, .now = (int64_t)time(NULL) + 1000000};
    ASSERT(on_loop(h, request_due_fn, &due));
    sub_view_t after_due = sub_view(h, id);
    ASSERT(publish_route(h, "tunnel1", false, "tunnel tunnel1 is not on the router"));
    sub_view_t moved = sub_view(h, id);
    int early = atomic_load(&g_hits_t);

    ASSERT(publish_route(h, "tunnel1", true, "tunnel tunnel1 is not up"));
    bool fetched = wait_hits_t(1, 5000);
    bool settled = wait_state(h, id, FIRC_SUB_SYNC_IDLE, 5000);
    sub_view_t after = sub_view(h, id);
    sleep_ms(100);
    int hits = atomic_load(&g_hits_t);
    harness_stop(h);
    firc_sub_fetch_set_setsockopt_for_test(NULL);

    ASSERT_EQ(1u, waiting.rules_n);
    ASSERT_STR_EQ("cached.example", waiting.rule[0]);
    ASSERT_EQ(FIRC_SUB_SYNC_ERROR, waiting.state);
    ASSERT_STR_EQ("tunnel tunnel1 is not up", waiting.error);
    ASSERT_FALSE(warned);
    ASSERT_EQ(1, pending.applying);
    ASSERT_EQ(1, pending.ends);
    ASSERT_EQ(FIRC_SUB_SYNC_ERROR, due.states[0]);
    ASSERT_EQ(waiting.seq, after_due.seq);
    ASSERT_EQ(FIRC_SUB_SYNC_ERROR, moved.state);
    ASSERT_STR_EQ("tunnel tunnel1 is not on the router", moved.error);
    ASSERT_EQ(0, early);
    ASSERT(fetched);
    ASSERT(settled);
    ASSERT_EQ(2u, after.rules_n);
    ASSERT_EQ(1, hits);
    PASS();
}

typedef struct pending_feed {
    firc_sub_event_t *ev;
    frames_t frames;
} pending_feed_t;

static void feed_counted_fn(harness_t *h, void *arg) {
    pending_feed_t *f = arg;
    memset(&g_frames, 0, sizeof g_frames);
    firc_app_set_sync_listener(h->app, count_frames, NULL);
    firc_app_on_sync_event(h->app, f->ev, 1000);
    firc_app_set_sync_listener(h->app, NULL, NULL);
    f->frames = g_frames;
}

static firc_sub_event_t *refusal_event(harness_t *h, firc_id_t id, const char *why) {
    firc_sub_event_t *ev = event_new(FIRC_SUB_EV_RESULT, id, list0(h->app, id), 0);
    ev->result = FIRC_SUB_RESULT_ERROR;
    ev->err = FIRC_ERR_STATE;
    ev->route_refused = true;
    snprintf(ev->why_text, sizeof ev->why_text, "%s", why);
    ev->why = ev->why_text;
    return ev;
}

TEST a_pending_result_on_a_route_now_up_fetches_without_an_error(void) {
    harness_t *h = harness_start();
    ASSERT(h != NULL);
    firc_sub_fetch_set_setsockopt_for_test(record_mark);
    atomic_store(&g_hits_t, 0);
    ASSERT(publish_route(h, "tunnel1", false, "tunnel tunnel1 is not up"));
    firc_group_t *g = target_group("/t?n=late-up", "tunnel1");
    firc_id_t id = g->id;
    ASSERT_EQ(FIRC_OK, add_on_loop(h, g));
    ASSERT(publish_route(h, "tunnel1", true, ""));
    pending_feed_t f = {.ev = refusal_event(h, id, FIRC_SUB_WHY_ROUTE_PENDING)};
    ASSERT(on_loop(h, feed_counted_fn, &f));
    bool fetched = wait_hits_t(1, 5000);
    bool settled = wait_state(h, id, FIRC_SUB_SYNC_IDLE, 5000);
    sub_view_t v = sub_view(h, id);
    firc_sub_fetch_set_setsockopt_for_test(NULL);
    harness_stop(h);

    ASSERT_EQ(0, f.frames.calls);
    ASSERT(fetched);
    ASSERT(settled);
    ASSERT_EQ(2u, v.rules_n);
    PASS();
}

typedef enum { TWEAK_DOWN_REQUEUED, TWEAK_NO_URL, TWEAK_DISABLE } tweak_t;

typedef struct tweak_call {
    firc_id_t id;
    tweak_t what;
} tweak_call_t;

static void tweak_fn(harness_t *h, void *arg) {
    tweak_call_t *c = arg;
    firc_ruleset_t *rs = firc_app_find_group_by_id(h->app, c->id);
    firc_group_t *g = firc_ruleset_group_mut(rs);
    if (c->what == TWEAK_DOWN_REQUEUED) {
        g->lists[0]->down_requeued = true;
    } else if (c->what == TWEAK_NO_URL) {
        (void)firc_strset(&g->lists[0]->url, "");
    } else {
        g->enable = false;
    }
    g->lists[0]->sync_state = FIRC_SUB_SYNC_FETCHING;
}

static bool pending_after(harness_t *h, tweak_t what, const char *path, pending_feed_t *f, firc_id_t *out) {
    if (!publish_route(h, "tunnel1", false, "tunnel tunnel1 is not up")) { return false; }
    firc_group_t *g = target_group(path, "tunnel1");
    firc_id_t id = g->id;
    if (add_on_loop(h, g) != FIRC_OK) { return false; }
    if (!publish_route(h, "tunnel1", true, "")) { return false; }
    tweak_call_t c = {.id = id, .what = what};
    if (!on_loop(h, tweak_fn, &c)) { return false; }
    f->ev = refusal_event(h, id, FIRC_SUB_WHY_ROUTE_PENDING);
    *out = id;
    return on_loop(h, feed_counted_fn, f);
}

TEST a_pending_result_fetches_even_after_a_requeue_was_spent(void) {
    harness_t *h = harness_start();
    ASSERT(h != NULL);
    firc_sub_fetch_set_setsockopt_for_test(record_mark);
    atomic_store(&g_hits_t, 0);
    pending_feed_t f = {0};
    firc_id_t id;
    ASSERT(pending_after(h, TWEAK_DOWN_REQUEUED, "/t?n=spent", &f, &id));
    bool fetched = wait_hits_t(1, 5000);
    bool settled = wait_state(h, id, FIRC_SUB_SYNC_IDLE, 5000);
    firc_sub_fetch_set_setsockopt_for_test(NULL);
    harness_stop(h);
    ASSERT(fetched);
    ASSERT(settled);
    PASS();
}

TEST a_pending_result_whose_requeue_fails_says_so(void) {
    harness_t *h = harness_start();
    ASSERT(h != NULL);
    firc_sub_fetch_set_setsockopt_for_test(record_mark);
    pending_feed_t f = {0};
    firc_id_t id;
    ASSERT(pending_after(h, TWEAK_NO_URL, "/t?n=nourl", &f, &id));
    sub_view_t v = sub_view(h, id);
    firc_sub_fetch_set_setsockopt_for_test(NULL);
    harness_stop(h);
    ASSERT_EQ(FIRC_SUB_SYNC_ERROR, v.state);
    ASSERT_STR_EQ(firc_err_str(FIRC_ERR_INVAL), v.error);
    ASSERT_EQ(1, f.frames.calls);
    PASS();
}

TEST a_pending_result_of_a_disabled_group_is_not_fetched(void) {
    harness_t *h = harness_start();
    ASSERT(h != NULL);
    firc_sub_fetch_set_setsockopt_for_test(record_mark);
    atomic_store(&g_hits_t, 0);
    pending_feed_t f = {0};
    firc_id_t id;
    ASSERT(pending_after(h, TWEAK_DISABLE, "/t?n=off", &f, &id));
    bool fetched = wait_hits_t(1, 300);
    sub_view_t v = sub_view(h, id);
    firc_sub_fetch_set_setsockopt_for_test(NULL);
    harness_stop(h);
    ASSERT_FALSE(fetched);
    ASSERT_EQ(FIRC_SUB_SYNC_IDLE, v.state);
    PASS();
}

TEST a_route_refusal_waits_for_its_route_then_fetches(void) {
    harness_t *h = harness_start();
    ASSERT(h != NULL);
    firc_sub_fetch_set_setsockopt_for_test(record_mark);
    atomic_store(&g_hits_t, 0);
    ASSERT(publish_route(h, "tunnel1", true, ""));
    ASSERT(publish_route(h, "tunnel1", false, "tunnel tunnel1 is not up"));
    firc_group_t *g = target_group("/t?n=direct", "tunnel1");
    firc_id_t id = g->id;
    ASSERT_EQ(FIRC_OK, add_on_loop(h, g));
    pending_feed_t f = {.ev = refusal_event(h, id, "tunnel tunnel1 is not up")};
    ASSERT(on_loop(h, feed_counted_fn, &f));
    sub_view_t waiting = sub_view(h, id);
    ASSERT(publish_route(h, "tunnel1", true, ""));
    bool fetched = wait_hits_t(1, 5000);
    bool settled = wait_state(h, id, FIRC_SUB_SYNC_IDLE, 5000);
    ASSERT(publish_route(h, "tunnel1", false, "tunnel tunnel1 is not up"));
    sub_view_t after = sub_view(h, id);
    firc_sub_fetch_set_setsockopt_for_test(NULL);
    harness_stop(h);

    ASSERT_EQ(FIRC_SUB_SYNC_ERROR, waiting.state);
    ASSERT(fetched);
    ASSERT(settled);
    ASSERT_EQ(FIRC_SUB_SYNC_IDLE, after.state);
    ASSERT_STR_EQ("", after.error);
    PASS();
}

TEST a_route_flapping_during_its_requeued_fetch_fetches_once(void) {
    gate_srv_t st;
    ASSERT(gate_start(&st));
    harness_t *h = harness_start();
    ASSERT(h != NULL);
    firc_sub_fetch_set_setsockopt_for_test(record_mark);
    ASSERT(publish_route(h, "tunnel1", false, "tunnel tunnel1 is not up"));
    firc_group_t *g = gate_group(&st, "tunnel1");
    firc_id_t id = g->id;
    ASSERT_EQ(FIRC_OK, add_on_loop(h, g));
    ASSERT(request_manual(h, id));
    bool failed = wait_state(h, id, FIRC_SUB_SYNC_ERROR, 5000);
    ASSERT(publish_route(h, "tunnel1", true, "tunnel tunnel1 is not up"));
    for (int i = 0; i < 300 && !atomic_load(&st.sent_part); i++) { sleep_ms(10); }
    bool sending = atomic_load(&st.sent_part) != 0;
    ASSERT(publish_route(h, "tunnel1", false, "tunnel tunnel1 is not up"));
    ASSERT(publish_route(h, "tunnel1", true, "tunnel tunnel1 is not up"));
    atomic_store(&st.release, 1);
    bool settled = wait_state(h, id, FIRC_SUB_SYNC_IDLE, 5000);
    sleep_ms(300);
    ASSERT(on_loop(h, noop_fn, NULL));
    int accepts = atomic_load(&st.accepts);
    firc_sub_fetch_set_setsockopt_for_test(NULL);
    harness_stop(h);
    gate_stop(&st);

    ASSERT(failed);
    ASSERT(sending);
    ASSERT(settled);
    ASSERT_EQ(1, accepts);
    PASS();
}

TEST a_manual_sync_on_a_down_route_says_why(void) {
    harness_t *h = harness_start();
    ASSERT(h != NULL);
    firc_sub_fetch_set_setsockopt_for_test(record_mark);
    ASSERT(publish_route(h, "tunnel1", false, "tunnel tunnel1 is not up"));
    firc_group_t *g = target_group("/t?n=manual", "tunnel1");
    firc_id_t id = g->id;
    ASSERT_EQ(FIRC_OK, add_on_loop(h, g));
    int hits = atomic_load(&g_hits_t);
    ASSERT(request_manual(h, id));
    bool failed = wait_state(h, id, FIRC_SUB_SYNC_ERROR, 5000);
    sub_view_t v = sub_view(h, id);
    firc_sub_fetch_set_setsockopt_for_test(NULL);

    ASSERT(failed);
    ASSERT_STR_EQ("tunnel tunnel1 is not up", v.error);
    ASSERT_EQ(hits, atomic_load(&g_hits_t));
    harness_stop(h);
    PASS();
}

TEST a_due_check_on_a_route_that_was_up_says_why(void) {
    harness_t *h = harness_start();
    ASSERT(h != NULL);
    firc_sub_fetch_set_setsockopt_for_test(record_mark);
    ASSERT(publish_route(h, "tunnel1", true, ""));
    ASSERT(publish_route(h, "tunnel1", false, "tunnel tunnel1 is not up"));
    firc_group_t *g = target_group("/t?n=due", "tunnel1");
    firc_id_t id = g->id;
    ASSERT_EQ(FIRC_OK, add_on_loop(h, g));
    int hits = atomic_load(&g_hits_t);
    sweep_call_t sweep = {.n = 1, .ids = {id}, .now = (int64_t)time(NULL) + 1000000};
    ASSERT(on_loop(h, request_due_fn, &sweep));
    bool failed = wait_state(h, id, FIRC_SUB_SYNC_ERROR, 5000);
    sub_view_t v = sub_view(h, id);
    firc_sub_fetch_set_setsockopt_for_test(NULL);

    ASSERT_EQ(FIRC_SUB_SYNC_QUEUED, sweep.states[0]);
    ASSERT(failed);
    ASSERT_STR_EQ("tunnel tunnel1 is not up", v.error);
    ASSERT_EQ(hits, atomic_load(&g_hits_t));
    harness_stop(h);
    PASS();
}

static sem_t g_hook_entered;
static sem_t g_hook_release;

static void hold_in_hook(void *ud) {
    (void)ud;
    sem_post(&g_hook_entered);
    struct timespec ts;
    clock_gettime(CLOCK_REALTIME, &ts);
    ts.tv_sec += 5;
    (void)sem_timedwait(&g_hook_release, &ts);
}

static bool sem_wait_s(sem_t *s, int secs) {
    struct timespec ts;
    clock_gettime(CLOCK_REALTIME, &ts);
    ts.tv_sec += secs;
    return sem_timedwait(s, &ts) == 0;
}

TEST a_retire_between_the_answer_and_the_fetch_keeps_the_route(void) {
    harness_t *h = harness_start();
    ASSERT(h != NULL);
    firc_sub_fetch_set_setsockopt_for_test(record_mark);
    atomic_store(&g_idles, 0);
    ASSERT(on_loop(h, idle_listener_fn, NULL));
    ASSERT(publish_route(h, "tunnel1", true, ""));
    firc_group_t *g = target_group("/t?n=retire", "tunnel1");
    firc_id_t id = g->id;
    ASSERT_EQ(FIRC_OK, add_on_loop(h, g));
    sem_init(&g_hook_entered, 0, 0);
    sem_init(&g_hook_release, 0, 0);
    firc_sub_worker_set_routed_hook_for_test(hold_in_hook, NULL);
    ASSERT(request_manual(h, id));
    bool entered = sem_wait_s(&g_hook_entered, 5);
    bool held = busy_on(h, TARGET_FIELD);
    bool retired = publish_route(h, NULL, false, NULL);
    bool still = busy_on(h, TARGET_FIELD);
    int idles_mid = atomic_load(&g_idles);
    sem_post(&g_hook_release);
    bool settled = wait_state(h, id, FIRC_SUB_SYNC_IDLE, 5000);
    bool after = busy_on(h, TARGET_FIELD);
    int idles = atomic_load(&g_idles);
    firc_sub_worker_set_routed_hook_for_test(NULL, NULL);
    firc_sub_fetch_set_setsockopt_for_test(NULL);
    harness_stop(h);
    sem_destroy(&g_hook_entered);
    sem_destroy(&g_hook_release);

    ASSERT(entered);
    ASSERT(held);
    ASSERT(retired);
    ASSERT(still);
    ASSERT_EQ(0, idles_mid);
    ASSERT(settled);
    ASSERT_FALSE(after);
    ASSERT_EQ(1, idles);
    PASS();
}

TEST the_route_why_follows_a_republish(void) {
    harness_t *h = harness_start();
    ASSERT(h != NULL);
    ASSERT(publish_route(h, "tunnel1", false, "the route through tunnel1 could not be written"));
    route_of_call_t first = {.target = "tunnel1"};
    ASSERT(on_loop(h, route_of_fn, &first));
    ASSERT(publish_route(h, "tunnel1", false, "tunnel tunnel1 is not up"));
    route_of_call_t second = {.target = "tunnel1"};
    ASSERT(on_loop(h, route_of_fn, &second));
    route_of_call_t gone = {.target = "tunnel2"};
    ASSERT(on_loop(h, route_of_fn, &gone));
    harness_stop(h);

    ASSERT(first.present);
    ASSERT_EQ(0u, first.mark);
    ASSERT_STR_EQ("the route through tunnel1 could not be written", first.why);
    ASSERT(second.present);
    ASSERT_STR_EQ("tunnel tunnel1 is not up", second.why);
    ASSERT_FALSE(gone.present);
    ASSERT_STR_EQ("the route through tunnel2 is not set up", gone.why);
    PASS();
}

TEST a_new_route_reason_reaches_an_open_stream(void) {
    harness_t *h = harness_start();
    ASSERT(h != NULL);
    ASSERT(publish_route(h, "tunnel1", false, "the route through tunnel1 could not be written"));
    firc_group_t *g = target_group("/t?n=why", "tunnel1");
    firc_id_t id = g->id;
    ASSERT_EQ(FIRC_OK, add_on_loop(h, g));
    ASSERT(request_manual(h, id));
    bool failed = wait_state(h, id, FIRC_SUB_SYNC_ERROR, 5000);
    int on = 1;
    ASSERT(on_loop(h, frames_fn, &on));
    ASSERT(publish_route(h, "tunnel1", false, "tunnel tunnel1 is not up"));
    frames_t told;
    ASSERT(on_loop(h, read_frames_fn, &told));
    ASSERT(publish_route(h, "tunnel1", false, "tunnel tunnel1 is not up"));
    frames_t again;
    ASSERT(on_loop(h, read_frames_fn, &again));
    ASSERT(on_loop(h, frames_fn, NULL));
    sub_view_t v = sub_view(h, id);
    harness_stop(h);
    ASSERT(failed);
    ASSERT_EQ(1, told.calls);
    ASSERT_EQ(1, again.calls);
    ASSERT_STR_EQ("tunnel tunnel1 is not up", v.error);
    PASS();
}

TEST the_socket_carries_the_handled_bit(void) {
    harness_t *h = harness_start();
    ASSERT(h != NULL);
    firc_sub_fetch_set_setsockopt_for_test(record_mark);
    reset_marks();
    ASSERT(publish_route(h, "iface:PPPoE0", true, ""));
    firc_group_t *g = target_group("/t?n=mark", "iface:PPPoE0");
    firc_id_t id = g->id;
    ASSERT_EQ(FIRC_OK, add_on_loop(h, g));
    ASSERT(request_manual(h, id));
    bool settled = wait_state(h, id, FIRC_SUB_SYNC_IDLE, 5000);
    uint32_t seen = g_mark_seen;
    firc_sub_fetch_set_setsockopt_for_test(NULL);
    harness_stop(h);

    ASSERT(settled);
    ASSERT_EQ_FMT(TARGET_FIELD | FIRC_MARK_HANDLED, seen, "0x%x");
    PASS();
}

TEST teardown_ends_a_target_fetch_before_the_routes_go(void) {
    gate_srv_t st;
    ASSERT(gate_start(&st));
    harness_t *h = harness_start();
    ASSERT(h != NULL);
    firc_sub_fetch_set_setsockopt_for_test(record_mark);
    atomic_store(&g_idles, 0);
    ASSERT(on_loop(h, idle_listener_fn, NULL));
    ASSERT(publish_route(h, "tunnel1", true, ""));
    firc_group_t *g = gate_group(&st, "tunnel1");
    firc_id_t id = g->id;
    ASSERT_EQ(FIRC_OK, add_on_loop(h, g));
    ASSERT(request_manual(h, id));
    for (int i = 0; i < 300 && !atomic_load(&st.sent_part); i++) { sleep_ms(10); }
    bool held = busy_on(h, TARGET_FIELD);
    size_t before = 0;
    firc_app_sync_event_counts_for_test(NULL, &before, NULL);
    cut_call_t c = {.busy = true};
    ASSERT(on_loop(h, cut_targets_fn, &c));
    firc_sub_fetch_set_setsockopt_for_test(NULL);
    harness_stop(h);
    gate_stop(&st);

    ASSERT(held);
    ASSERT_EQ(before + 1, c.results);
    ASSERT_FALSE(c.busy);
    ASSERT_EQ(1, c.idles);
    PASS();
}

TEST stopping_the_list_worker_releases_its_hold(void) {
    gate_srv_t st;
    ASSERT(gate_start(&st));
    harness_t *h = harness_start();
    ASSERT(h != NULL);
    firc_sub_fetch_set_setsockopt_for_test(record_mark);
    atomic_store(&g_idles, 0);
    ASSERT(on_loop(h, idle_listener_fn, NULL));
    ASSERT(publish_route(h, "tunnel1", true, ""));
    firc_group_t *g = gate_group(&st, "tunnel1");
    firc_id_t id = g->id;
    ASSERT_EQ(FIRC_OK, add_on_loop(h, g));
    ASSERT(request_manual(h, id));
    for (int i = 0; i < 300 && !atomic_load(&st.sent_part); i++) { sleep_ms(10); }
    bool held = busy_on(h, TARGET_FIELD);
    cut_call_t c = {.busy = true};
    ASSERT(on_loop(h, stop_worker_fn, &c));
    firc_sub_fetch_set_setsockopt_for_test(NULL);
    harness_stop(h);
    gate_stop(&st);

    ASSERT(held);
    ASSERT_FALSE(c.busy);
    ASSERT_EQ(1, c.idles);
    PASS();
}

TEST a_route_coming_up_requeues_its_failed_lists_once(void) {
    gate_srv_t st;
    ASSERT(gate_start(&st));
    harness_t *h = harness_start();
    ASSERT(h != NULL);
    firc_sub_fetch_set_setsockopt_for_test(record_mark);
    ASSERT(publish_route(h, "tunnel1", false, "tunnel tunnel1 is not up"));
    firc_group_t *g = gate_group(&st, "tunnel1");
    firc_id_t id = g->id;
    ASSERT_EQ(FIRC_OK, add_on_loop(h, g));
    ASSERT(request_manual(h, id));
    bool failed = wait_state(h, id, FIRC_SUB_SYNC_ERROR, 5000);
    int before = atomic_load(&st.accepts);
    ASSERT(publish_route(h, "tunnel1", true, "tunnel tunnel1 is not up"));
    for (int i = 0; i < 300 && !atomic_load(&st.sent_part); i++) { sleep_ms(10); }
    ASSERT(publish_route(h, "tunnel1", true, "the local connection mark is not written yet"));
    ASSERT(publish_route(h, "tunnel1", true, "the local connection mark is not written yet"));
    atomic_store(&st.release, 1);
    bool settled = wait_state(h, id, FIRC_SUB_SYNC_IDLE, 5000);
    sleep_ms(300);
    ASSERT(on_loop(h, noop_fn, NULL));
    sub_view_t v = sub_view(h, id);
    int accepts = atomic_load(&st.accepts);
    firc_sub_fetch_set_setsockopt_for_test(NULL);
    harness_stop(h);
    gate_stop(&st);

    ASSERT(failed);
    ASSERT_EQ(0, before);
    ASSERT(settled);
    ASSERT_EQ(FIRC_SUB_SYNC_IDLE, v.state);
    ASSERT_EQ(2u, v.rules_n);
    ASSERT_EQ(1, accepts);
    PASS();
}

typedef struct targets_heard {
    int calls;
    size_t n;
    char t[8][22];
} targets_heard_t;

static targets_heard_t g_heard;

static void hear_targets(void *ud, const char (*targets)[22], size_t n) {
    (void)ud;
    g_heard.calls++;
    g_heard.n = n;
    for (size_t i = 0; i < n && i < 8; i++) { snprintf(g_heard.t[i], sizeof g_heard.t[i], "%s", targets[i]); }
}

static firc_group_t *via_group_of(const char *via) {
    firc_group_t *g = make_list_group(NULL);
    char url[96];
    snprintf(url, sizeof url, "http://127.0.0.1:%d/t?n=%s", TEST_PORT, via);
    firc_strset(&g->lists[0]->url, url);
    snprintf(g->lists[0]->fetch_via, sizeof g->lists[0]->fetch_via, "%s", via);
    g->enable = false;
    return g;
}

static void listen_fn(harness_t *h, void *arg) {
    firc_app_set_list_targets_listener(h->app, arg != NULL ? hear_targets : NULL, NULL);
}

static void snapshot_heard_fn(harness_t *h, void *arg) {
    (void)h;
    *(targets_heard_t *)arg = g_heard;
}

static targets_heard_t heard(harness_t *h) {
    targets_heard_t t;
    memset(&t, 0, sizeof t);
    (void)on_loop(h, snapshot_heard_fn, &t);
    return t;
}

TEST the_list_targets_listener_hears_distinct_targets_after_a_save(void) {
    harness_t *h = harness_start();
    ASSERT(h != NULL);
    memset(&g_heard, 0, sizeof g_heard);
    ASSERT(on_loop(h, listen_fn, h));
    targets_heard_t first = heard(h);
    firc_group_t **gs = calloc(5, sizeof(*gs));
    ASSERT(gs != NULL);
    gs[0] = via_group_of("tunnel1");
    gs[1] = via_group_of("wan");
    gs[2] = via_group_of("tunnel1");
    gs[3] = via_group_of("iface:PPPoE0");
    gs[4] = via_group_of("group");
    firc_strset(&gs[1]->lists[0]->url, url_for("/t?n=w"));
    firc_strset(&gs[2]->lists[0]->url, url_for("/t?n=t2"));
    ASSERT_EQ(FIRC_OK, mutate(h, (mutate_call_t){.op = 3, .gs = gs, .n = 5}));
    targets_heard_t saved = heard(h);
    ASSERT(on_loop(h, listen_fn, NULL));
    harness_stop(h);

    ASSERT_EQ(1, first.calls);
    ASSERT_EQ(0u, first.n);
    ASSERT_EQ(2, saved.calls);
    ASSERT_EQ(2u, saved.n);
    ASSERT_STR_EQ("tunnel1", saved.t[0]);
    ASSERT_STR_EQ("iface:PPPoE0", saved.t[1]);
    PASS();
}

TEST every_group_change_tells_the_list_targets(void) {
    harness_t *h = harness_start();
    ASSERT(h != NULL);
    memset(&g_heard, 0, sizeof g_heard);
    ASSERT(on_loop(h, listen_fn, h));
    firc_group_t *g = via_group_of("tunnel2");
    firc_id_t id = g->id, lid = g->lists[0]->id;
    ASSERT_EQ(FIRC_OK, mutate(h, (mutate_call_t){.op = 0, .g = g}));
    targets_heard_t added = heard(h);
    firc_group_t *moved = via_group_of("iface:Wireguard0");
    moved->id = id;
    moved->lists[0]->id = lid;
    ASSERT_EQ(FIRC_OK, mutate(h, (mutate_call_t){.op = 1, .id = id, .g = moved}));
    targets_heard_t updated = heard(h);
    ASSERT_EQ(FIRC_OK, mutate(h, (mutate_call_t){.op = 2, .id = id}));
    targets_heard_t removed = heard(h);
    ASSERT(on_loop(h, listen_fn, NULL));
    harness_stop(h);

    ASSERT_EQ(2, added.calls);
    ASSERT_EQ(1u, added.n);
    ASSERT_STR_EQ("tunnel2", added.t[0]);
    ASSERT_EQ(3, updated.calls);
    ASSERT_EQ(1u, updated.n);
    ASSERT_STR_EQ("iface:Wireguard0", updated.t[0]);
    ASSERT_EQ(4, removed.calls);
    ASSERT_EQ(0u, removed.n);
    PASS();
}

TEST a_running_target_job_makes_its_mark_busy(void) {
    gate_srv_t st;
    ASSERT(gate_start(&st));
    harness_t *h = harness_start();
    ASSERT(h != NULL);
    firc_sub_fetch_set_setsockopt_for_test(record_mark);
    atomic_store(&g_idles, 0);
    ASSERT(on_loop(h, idle_listener_fn, NULL));
    ASSERT(publish_route(h, "tunnel1", true, ""));
    firc_group_t *g = gate_group(&st, "tunnel1");
    firc_id_t id = g->id;
    ASSERT_EQ(FIRC_OK, add_on_loop(h, g));
    bool idle_before = busy_on(h, TARGET_FIELD);
    ASSERT(request_manual(h, id));
    for (int i = 0; i < 300 && !atomic_load(&st.sent_part); i++) { sleep_ms(10); }
    bool busy = busy_on(h, TARGET_FIELD);
    bool other = busy_on(h, 0x00a60000u);
    bool handled = busy_on(h, TARGET_FIELD | FIRC_MARK_HANDLED);
    int idles_mid = atomic_load(&g_idles);
    atomic_store(&st.release, 1);
    bool settled = wait_state(h, id, FIRC_SUB_SYNC_IDLE, 5000);
    bool after = busy_on(h, TARGET_FIELD);
    int idles = atomic_load(&g_idles);
    firc_sub_fetch_set_setsockopt_for_test(NULL);
    harness_stop(h);
    gate_stop(&st);

    ASSERT_FALSE(idle_before);
    ASSERT(busy);
    ASSERT_FALSE(other);
    ASSERT_FALSE(handled);
    ASSERT_EQ(0, idles_mid);
    ASSERT(settled);
    ASSERT_FALSE(after);
    ASSERT_EQ(1, idles);
    PASS();
}

TEST a_route_going_down_does_not_cut_a_target_fetch(void) {
    gate_srv_t st;
    ASSERT(gate_start(&st));
    harness_t *h = harness_start();
    ASSERT(h != NULL);
    firc_sub_fetch_set_setsockopt_for_test(record_mark);
    ASSERT(publish_route(h, "tunnel1", true, ""));
    firc_group_t *g = gate_group(&st, "tunnel1");
    firc_id_t id = g->id;
    ASSERT_EQ(FIRC_OK, add_on_loop(h, g));
    ASSERT(request_manual(h, id));
    for (int i = 0; i < 300 && !atomic_load(&st.sent_part); i++) { sleep_ms(10); }
    ASSERT(publish_route(h, "tunnel1", false, "tunnel tunnel1 is not up"));
    ASSERT(publish_route(h, NULL, false, NULL));
    sleep_ms(300);
    atomic_store(&st.release, 1);
    bool settled = wait_state(h, id, FIRC_SUB_SYNC_IDLE, 5000);
    sub_view_t v = sub_view(h, id);
    firc_sub_fetch_set_setsockopt_for_test(NULL);
    harness_stop(h);
    gate_stop(&st);

    ASSERT(settled);
    ASSERT_EQ(2u, v.rules_n);
    ASSERT_STR_EQ("", v.error);
    PASS();
}

typedef struct late_call {
    harness_t *h;
    firc_id_t id;
    firc_err_t err;
    sem_t started;
    sem_t done;
    bool busy;
    sem_t probed;
} late_call_t;

static void request_then_block_cb(firc_loop_t *loop, void *ud) {
    (void)loop;
    late_call_t *c = ud;
    c->err = firc_app_request_sync(c->h->app, c->id, list0(c->h->app, c->id));
    sem_post(&c->started);
    sleep_ms(400);
    sem_post(&c->done);
}

static void late_probe_cb(firc_loop_t *loop, void *ud) {
    (void)loop;
    late_call_t *c = ud;
    c->busy = firc_app_via_busy(c->h->app, TARGET_FIELD);
    sem_post(&c->probed);
}

TEST an_abandoned_route_ask_holds_nothing(void) {
    harness_t *h = harness_start();
    ASSERT(h != NULL);
    firc_sub_fetch_set_setsockopt_for_test(record_mark);
    firc_app_set_resolve_budget_for_test(h->app, 100);
    ASSERT(publish_route(h, "tunnel1", true, ""));
    firc_group_t *g = target_group("/t?n=late", "tunnel1");
    firc_id_t id = g->id;
    ASSERT_EQ(FIRC_OK, add_on_loop(h, g));
    late_call_t c = {.h = h, .id = id, .busy = true};
    sem_init(&c.started, 0, 0);
    sem_init(&c.done, 0, 0);
    sem_init(&c.probed, 0, 0);
    ASSERT_EQ(FIRC_OK, firc_loop_post(h->loop, request_then_block_cb, &c));
    bool started = sem_wait_s(&c.started, 5);
    sleep_ms(40);
    ASSERT_EQ(FIRC_OK, firc_loop_post(h->loop, late_probe_cb, &c));
    bool done = sem_wait_s(&c.done, 5);
    bool probed = sem_wait_s(&c.probed, 5);
    bool settled = wait_state(h, id, FIRC_SUB_SYNC_IDLE, 5000);
    sub_view_t v = sub_view(h, id);
    firc_sub_fetch_set_setsockopt_for_test(NULL);
    harness_stop(h);
    sem_destroy(&c.started);
    sem_destroy(&c.done);
    sem_destroy(&c.probed);

    ASSERT(started && done && probed);
    ASSERT_EQ(FIRC_OK, c.err);
    ASSERT_FALSE(c.busy);
    ASSERT(settled);
    ASSERT_EQ(2u, v.rules_n);
    PASS();
}

static void block_cb(firc_loop_t *loop, void *ud) {
    (void)loop;
    (void)ud;
    sleep_ms(400);
}

static harness_t *g_block_h;
static int g_refusals;

static void block_after_refusal(void *ud, firc_id_t owner, const firc_group_list_t *list, bool end) {
    (void)ud;
    (void)owner;
    (void)end;
    if (list->sync_state != FIRC_SUB_SYNC_ERROR || list->sync_progress.applying) { return; }
    if (++g_refusals == 1) { (void)firc_loop_post(g_block_h->loop, block_cb, NULL); }
}

static void refusal_listener_fn(harness_t *h, void *arg) {
    (void)arg;
    g_block_h = h;
    g_refusals = 0;
    firc_app_set_sync_listener(h->app, block_after_refusal, NULL);
}

static void read_refusals_fn(harness_t *h, void *arg) {
    firc_app_set_sync_listener(h->app, NULL, NULL);
    *(int *)arg = g_refusals;
}

TEST a_list_refused_twice_while_its_route_is_up_is_requeued_once(void) {
    harness_t *h = harness_start();
    ASSERT(h != NULL);
    firc_sub_fetch_set_setsockopt_for_test(record_mark);
    firc_app_set_resolve_budget_for_test(h->app, 100);
    ASSERT(publish_route(h, "tunnel1", true, ""));
    firc_group_t *g = target_group("/t?n=twice", "tunnel1");
    firc_id_t id = g->id;
    ASSERT_EQ(FIRC_OK, add_on_loop(h, g));
    ASSERT(on_loop(h, refusal_listener_fn, NULL));
    int hits = atomic_load(&g_hits_t);
    late_call_t c = {.h = h, .id = id};
    sem_init(&c.started, 0, 0);
    sem_init(&c.done, 0, 0);
    ASSERT_EQ(FIRC_OK, firc_loop_post(h->loop, request_then_block_cb, &c));
    bool started = sem_wait_s(&c.started, 5);
    bool done = sem_wait_s(&c.done, 5);
    sleep_ms(1500);
    ASSERT(on_loop(h, noop_fn, NULL));
    int refusals = 0;
    ASSERT(on_loop(h, read_refusals_fn, &refusals));
    sub_view_t v = sub_view(h, id);
    bool busy = busy_on(h, TARGET_FIELD);
    firc_sub_fetch_set_setsockopt_for_test(NULL);
    harness_stop(h);
    sem_destroy(&c.started);
    sem_destroy(&c.done);

    ASSERT(started && done);
    ASSERT_EQ(2, refusals);
    ASSERT_EQ(FIRC_SUB_SYNC_ERROR, v.state);
    ASSERT_STR_EQ("the route through tunnel1 did not answer in time", v.error);
    ASSERT_FALSE(busy);
    ASSERT_EQ(hits, atomic_load(&g_hits_t));
    PASS();
}

TEST a_target_list_resolves_through_its_route_not_the_group(void) {
    harness_t *h = harness_start();
    ASSERT(h != NULL);
    firc_sub_fetch_set_setsockopt_for_test(record_mark);
    firc_app_set_host_resolve_for_test(h->app, resolve_to_loopback, NULL);
    atomic_store(&g_host_resolves, 0);
    ASSERT(publish_route(h, "tunnel1", true, ""));
    firc_group_t *g = target_group("/t", "tunnel1");
    set_list_host(g, "list.firc.invalid", "/t");
    firc_id_t id = g->id;
    ASSERT_EQ(FIRC_OK, add_on_loop(h, g));
    int hits = atomic_load(&g_hits_t);
    ASSERT(request_manual(h, id));
    bool failed = wait_state(h, id, FIRC_SUB_SYNC_ERROR, 5000);
    sub_view_t v = sub_view(h, id);
    firc_sub_fetch_set_setsockopt_for_test(NULL);
    harness_stop(h);

    ASSERT(failed);
    ASSERT_STR_EQ("the route's DNS did not resolve list.firc.invalid", v.error);
    ASSERT_EQ(0, atomic_load(&g_host_resolves));
    ASSERT_EQ(hits, atomic_load(&g_hits_t));
    PASS();
}

GREATEST_MAIN_DEFS();

int main(int argc, char **argv) {
    firc_log_set_output_floor(FIRC_LOG_ERROR);
    firc_sub_fetch_global_init();
    char *many = malloc(5u * FIRC_SUB_PARSE_PROGRESS_LINES * 16u);
    if (many != NULL) {
        size_t off = 0;
        for (unsigned i = 0; i < 5u * FIRC_SUB_PARSE_PROGRESS_LINES; i++) {
            off += (size_t)sprintf(many + off, "m%u.example\n", i);
        }
        g_list_many.body = many;
    }
    GREATEST_MAIN_BEGIN();
    GREATEST_SET_TEARDOWN_CB(stop_open_harness, NULL);
    RUN_TEST(a_result_the_loop_never_read_gives_its_rules_back);
    RUN_TEST(a_result_reaches_the_list_when_the_loop_queue_is_full);
    RUN_TEST(results_of_one_iteration_build_once_and_save_nothing);
    RUN_TEST(a_batch_ends_the_group_stream_at_its_last_result);
    RUN_TEST(a_cached_body_routes_at_once_and_its_fetch_expects_its_hash);
    RUN_TEST(a_cached_list_keeps_its_rules_through_errors_until_a_fetch_lands);
    RUN_TEST(a_cached_body_equal_to_the_held_rules_still_owes_a_fetch);
    RUN_TEST(a_list_with_no_body_starts_from_its_cached_file);
    RUN_TEST(a_list_loaded_from_its_cache_takes_last_update_from_the_file);
    RUN_TEST(a_disabled_group_s_list_takes_last_update_from_its_cache_file);
    RUN_TEST(a_list_running_from_the_cache_backs_off_like_one_with_no_body);
    RUN_TEST(a_replace_keeps_the_cache_date_of_a_carried_list);
    RUN_TEST(progress_waiting_for_the_loop_is_kept_once_per_job);
    RUN_TEST(a_stop_ends_a_worker_waiting_on_a_full_loop_queue);
    RUN_TEST(a_due_sweep_leaves_the_list_being_fetched_alone);
    RUN_TEST(first_sync_fetches_and_marks_changed);
    RUN_TEST(every_fetch_path_carries_the_group_mark_for_a_group_list_only);
    RUN_TEST(a_group_that_goes_down_before_the_fetch_starts_gets_no_fetch);
    RUN_TEST(a_group_list_of_a_group_not_routed_fails_without_a_fetch);
    RUN_TEST(flipping_fetch_via_to_group_on_an_idle_list_fetches_it_again);
    RUN_TEST(a_sync_applies_the_overrides_to_what_it_fetched);
    RUN_TEST(an_override_that_makes_a_line_unusable_is_warned_about);
    RUN_TEST(the_scheduled_sync_applies_the_overrides_too);
    RUN_TEST(a_daemon_that_has_not_checked_is_due);
    RUN_TEST(a_fetch_that_yielded_nothing_still_counts_as_a_check);
    RUN_TEST(no_rules_does_not_override_the_other_refusals);
    RUN_TEST(an_interval_of_zero_does_not_mean_never_fetch);
    RUN_TEST(a_list_that_never_loaded_is_retried_with_a_growing_delay);
    RUN_TEST(a_list_that_holds_rules_waits_its_interval_after_a_failure);
    RUN_TEST(failed_fetches_are_counted_and_survive_a_save);
    RUN_TEST(resync_same_content_is_unchanged_but_bumps_last_check);
    RUN_TEST(resync_different_content_updates_rules_and_last_update);
    RUN_TEST(the_same_body_is_not_parsed_twice);
    RUN_TEST(the_scheduled_check_does_not_parse_the_same_bytes_either);
    RUN_TEST(a_scheduled_change_is_one_the_manual_sync_knows_about);
    RUN_TEST(unknown_id_is_noent);
    RUN_TEST(empty_url_and_no_override_is_inval);
    RUN_TEST(fetch_failure_is_upstream_error);
    RUN_TEST(a_fetch_error_is_the_list_state);
    RUN_TEST(a_result_for_a_deleted_list_is_dropped);
    RUN_TEST(a_url_another_list_of_the_group_holds_is_refused);
    RUN_TEST(a_boot_request_covers_every_list_of_a_group);
    RUN_TEST(a_failed_list_keeps_its_rules_while_the_other_updates);
    RUN_TEST(a_never_loaded_list_backs_off_alone);
    RUN_TEST(a_result_for_another_list_of_the_group_is_not_applied);
    RUN_TEST(a_result_with_a_stale_seq_is_dropped);
    RUN_TEST(a_request_marks_queued_and_a_started_event_marks_fetching);
    RUN_TEST(a_boot_request_covers_every_enabled_list_that_has_no_body);
    RUN_TEST(due_lists_are_fetched_and_others_skipped);
    RUN_TEST(due_but_unchanged_bumps_last_check_without_touching_the_rules);
    RUN_TEST(due_lists_repeated_content_changes_leak_nothing);
    RUN_TEST(no_due_lists_queues_nothing);
    RUN_TEST(a_replace_with_the_same_id_and_url_keeps_the_list);
    RUN_TEST(a_replace_with_a_changed_url_starts_empty);
    RUN_TEST(the_index_a_result_brings_is_kept_through_a_group_save);
    RUN_TEST(an_override_set_while_a_job_ran_reaches_the_names);
    RUN_TEST(a_reload_without_a_patched_override_takes_the_patch_back);
    RUN_TEST(overrides_from_the_new_file_apply_to_the_carried_list);
    RUN_TEST(an_equal_first_list_clears_provisional);
    RUN_TEST(a_metadata_put_mid_sync_keeps_the_running_job);
    RUN_TEST(an_unchanged_answer_to_a_list_the_daemon_no_longer_holds_is_parsed_again);
    free(many);
    RUN_TEST(a_list_through_a_tunnel_that_is_gone_fails_and_keeps_its_rules);
    RUN_TEST(a_target_list_at_start_reads_its_cache_and_waits_for_the_route);
    RUN_TEST(a_route_flapping_during_its_requeued_fetch_fetches_once);
    RUN_TEST(a_pending_result_on_a_route_now_up_fetches_without_an_error);
    RUN_TEST(a_route_refusal_waits_for_its_route_then_fetches);
    RUN_TEST(a_pending_result_fetches_even_after_a_requeue_was_spent);
    RUN_TEST(a_pending_result_whose_requeue_fails_says_so);
    RUN_TEST(a_pending_result_of_a_disabled_group_is_not_fetched);
    RUN_TEST(a_manual_sync_on_a_down_route_says_why);
    RUN_TEST(a_due_check_on_a_route_that_was_up_says_why);
    RUN_TEST(a_retire_between_the_answer_and_the_fetch_keeps_the_route);
    RUN_TEST(the_route_why_follows_a_republish);
    RUN_TEST(a_new_route_reason_reaches_an_open_stream);
    RUN_TEST(the_socket_carries_the_handled_bit);
    RUN_TEST(teardown_ends_a_target_fetch_before_the_routes_go);
    RUN_TEST(stopping_the_list_worker_releases_its_hold);
    RUN_TEST(a_route_coming_up_requeues_its_failed_lists_once);
    RUN_TEST(the_list_targets_listener_hears_distinct_targets_after_a_save);
    RUN_TEST(every_group_change_tells_the_list_targets);
    RUN_TEST(a_running_target_job_makes_its_mark_busy);
    RUN_TEST(a_route_going_down_does_not_cut_a_target_fetch);
    RUN_TEST(an_abandoned_route_ask_holds_nothing);
    RUN_TEST(a_list_refused_twice_while_its_route_is_up_is_requeued_once);
    RUN_TEST(a_target_list_resolves_through_its_route_not_the_group);
    GREATEST_MAIN_END();
}
