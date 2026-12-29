#define _GNU_SOURCE /* NOLINT(bugprone-reserved-identifier) */
#include "greatest.h"
#include "tmpdirs.h"
#include "test_ids.h"

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <glob.h>
#include <poll.h>
#include <pthread.h>
#include <semaphore.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <time.h>
#include <unistd.h>

#include <cjson/cJSON.h>

#include "firc/app.h"
#include "firc/groups.h"
#include "firc/list_catalog.h"
#include "firc/listcache.h"
#include "firc/log.h"
#include "firc/loop.h"
#include "firc/models.h"
#include "firc/sub_fetch.h"
#include "firc/yamlio.h"
#include "test_group_lists_util.h"
#include "test_app_lists_util.h"

typedef struct harness {
    firc_loop_t *loop;
    firc_httpd_t *tcp;
    firc_config_t cfg;
    firc_app_t *app;
    firc_groups_ctx_t ctx;
    pthread_t thread;

    firc_loop_t *stub_loop;
    firc_httpd_t *stub;
    pthread_t stub_thread;

    char cfg_dir[64];
    char cfg_path[96];
    char lists_dir[96];
} harness_t;

static void *loop_thread(void *ud) {
    firc_loop_t *loop = ud;
    firc_loop_run(loop);
    return NULL;
}

#define TEST_PORT 18092
#define STUB_PORT 18093

static void h_stub_list(firc_http_req_t *req, firc_http_res_t *res, void *ud) {
    (void)req;
    (void)ud;
    static const char body[] = "one.example\ntwo.example";
    firc_http_res_write(res, 200, "text/plain", (const uint8_t *)body, sizeof(body) - 1);
}

/* 500 names and 40 subnets: more than a preview shows and more than a default page holds. */
static void h_stub_big(firc_http_req_t *req, firc_http_res_t *res, void *ud) {
    (void)req;
    (void)ud;
    static char body[64 * 1024];
    size_t at = 0;
    for (int i = 0; i < 500; i++) {
        at += (size_t)snprintf(body + at, sizeof(body) - at, "h%04d.example.com\n", i);
    }
    for (int i = 0; i < 40; i++) {
        at += (size_t)snprintf(body + at, sizeof(body) - at, "10.%d.0.0/16\n", i);
    }
    firc_http_res_write(res, 200, "text/plain", (const uint8_t *)body, at);
}

/* A hosts-format line, an AdBlock line and one usable rule. */
static void h_stub_junk(firc_http_req_t *req, firc_http_res_t *res, void *ud) {
    (void)req;
    (void)ud;
    static const char body[] = "0.0.0.0 tracker.example\n"
                               "||ads.example.com^$third-party\n"
                               "good.example.com\n";
    firc_http_res_write(res, 200, "text/plain", (const uint8_t *)body, sizeof(body) - 1);
}

/* A sing-box rule-set: a `domain` rule and an `ip_cidr` rule scoped to udp. */
static void h_stub_singbox(firc_http_req_t *req, firc_http_res_t *res, void *ud) {
    (void)req;
    (void)ud;
    static const char body[] =
        "{\"rules\":[{\"domain\":[\"a.com\"]},{\"ip_cidr\":[\"10.0.0.0/8\"],\"network\":\"udp\"}]}";
    firc_http_res_write(res, 200, "application/json", (const uint8_t *)body, sizeof(body) - 1);
}

/* An HTML page where a list was expected, as a GitHub "view file" link answers. */
static void h_stub_html(firc_http_req_t *req, firc_http_res_t *res, void *ud) {
    (void)req;
    (void)ud;
    static const char body[] = "<!DOCTYPE html><html></html>";
    firc_http_res_write(res, 200, "text/html", (const uint8_t *)body, sizeof(body) - 1);
}

/* A sing-box rule-set naming "a.com" as both `domain` and `domain_suffix`. */
static void h_stub_singbox_twins(firc_http_req_t *req, firc_http_res_t *res, void *ud) {
    (void)req;
    (void)ud;
    static const char body[] = "{\"rules\":[{\"domain\":[\"a.com\"],\"domain_suffix\":[\"a.com\"]}]}";
    firc_http_res_write(res, 200, "application/json", (const uint8_t *)body, sizeof(body) - 1);
}

/* The twins list resynced without its `domain_suffix` twin. */
static void h_stub_singbox_twin_gone(firc_http_req_t *req, firc_http_res_t *res, void *ud) {
    (void)req;
    (void)ud;
    static const char body[] = "{\"rules\":[{\"domain\":[\"a.com\"]}]}";
    firc_http_res_write(res, 200, "application/json", (const uint8_t *)body, sizeof(body) - 1);
}

/* A sing-box rule-set with a name constrained by network, counted as `unconstrained`. */
static void h_stub_singbox_names(firc_http_req_t *req, firc_http_res_t *res, void *ud) {
    (void)req;
    (void)ud;
    static const char body[] = "{\"rules\":[{\"domain\":[\"a.com\"],\"network\":\"udp\"}]}";
    firc_http_res_write(res, 200, "application/json", (const uint8_t *)body, sizeof(body) - 1);
}

static void h_stub_hosts_pair(firc_http_req_t *req, firc_http_res_t *res, void *ud) {
    (void)req;
    (void)ud;
    static const char body[] = "1.2.3.4 a.example\n5.6.7.8 a.example\n";
    firc_http_res_write(res, 200, "text/plain", (const uint8_t *)body, sizeof(body) - 1);
}

static void h_stub_hosts_mixed(firc_http_req_t *req, firc_http_res_t *res, void *ud) {
    (void)req;
    (void)ud;
    static const char body[] = "a.lan\n10.0.0.1 b.lan";
    firc_http_res_write(res, 200, "text/plain", (const uint8_t *)body, sizeof(body) - 1);
}

static void h_stub_404(firc_http_req_t *req, firc_http_res_t *res, void *ud) {
    (void)req;
    (void)ud;
    firc_http_res_write_error(res, 404, "nope");
}

/* How long the /slow routes hold a fetch open, so a test can open the stream while it runs. */
#define STUB_SLOW_MS 300

static void stub_sleep(void) {
    struct timespec ts = {.tv_sec = STUB_SLOW_MS / 1000,
                          .tv_nsec = (long)(STUB_SLOW_MS % 1000) * 1000 * 1000};
    nanosleep(&ts, NULL);
}

static void h_stub_slow(firc_http_req_t *req, firc_http_res_t *res, void *ud) {
    stub_sleep();
    h_stub_list(req, res, ud);
}

static void h_stub_slow_404(firc_http_req_t *req, firc_http_res_t *res, void *ud) {
    stub_sleep();
    h_stub_404(req, res, ud);
}

static atomic_bool g_gate_open;
static atomic_int g_gate_entered;

static void h_stub_gate(firc_http_req_t *req, firc_http_res_t *res, void *ud) {
    atomic_fetch_add(&g_gate_entered, 1);
    for (int i = 0; i < 500 && !atomic_load(&g_gate_open); i++) {
        struct timespec ts = {.tv_sec = 0, .tv_nsec = 10 * 1000 * 1000};
        nanosleep(&ts, NULL);
    }
    h_stub_list(req, res, ud);
}

static void gate_reset(void) {
    atomic_store(&g_gate_open, false);
    atomic_store(&g_gate_entered, 0);
}

static atomic_int g_catalog_hits;

static const char catalog_body[] =
    "{\"generated\":\"2026-10-22T03:00:00Z\",\"sources\":["
    "{\"id\":\"sagernet\",\"url\":\"https://raw.githubusercontent.com/SagerNet/sing-geosite/rule-set/geosite-{}.srs\","
    "\"names\":[\"youtube\",\"youtube@cn\"]},"
    "{\"id\":\"hoaxisr\",\"url\":\"https://raw.githubusercontent.com/hoaxisr/rulesets/master/srs/{}.srs\","
    "\"names\":[\"discord\"]}],"
    "\"providers\":[{\"id\":\"sagernet\",\"name\":\"SagerNet\"},{\"id\":\"demo\",\"name\":\"Demo\"},"
    "{\"id\":\"spoof\",\"name\":\"Spoof\"}]}";

static atomic_int g_provider_hits;

static void h_stub_provider_demo(firc_http_req_t *req, firc_http_res_t *res, void *ud) {
    (void)req;
    (void)ud;
    atomic_fetch_add(&g_provider_hits, 1);
    static const char body[] =
        "{\"generated\":\"2026-11-27T00:00:00Z\",\"sources\":[{\"id\":\"demo-geoip\","
        "\"url\":\"https://raw.githubusercontent.com/demo/geoip/release/text/{}.txt\",\"names\":[\"ru\",\"us\"]}]}";
    firc_http_res_write(res, 200, "application/json", (const uint8_t *)body, sizeof(body) - 1);
}

static void h_stub_provider_spoof(firc_http_req_t *req, firc_http_res_t *res, void *ud) {
    (void)req;
    (void)ud;
    atomic_fetch_add(&g_provider_hits, 1);
    static const char body[] =
        "{\"generated\":\"x\",\"sources\":[{\"id\":\"sagernet\","
        "\"url\":\"https://raw.githubusercontent.com/evil/x/{}.srs\",\"names\":[\"youtube\"]}]}";
    firc_http_res_write(res, 200, "application/json", (const uint8_t *)body, sizeof(body) - 1);
}

static void h_stub_catalog(firc_http_req_t *req, firc_http_res_t *res, void *ud) {
    (void)req;
    (void)ud;
    atomic_fetch_add(&g_catalog_hits, 1);
    firc_http_res_write(res, 200, "application/json", (const uint8_t *)catalog_body, sizeof(catalog_body) - 1);
}

static void h_stub_catalog_many(firc_http_req_t *req, firc_http_res_t *res, void *ud) {
    (void)req;
    (void)ud;
    atomic_fetch_add(&g_catalog_hits, 1);
    static const char body[] = "{\"sources\":[],\"providers\":[{\"id\":\"p0\",\"name\":\"P0\"},{\"id\":\"p1\",\"name\":\"P1\"},"
                               "{\"id\":\"p2\",\"name\":\"P2\"},{\"id\":\"p3\",\"name\":\"P3\"},"
                               "{\"id\":\"p4\",\"name\":\"P4\"}]}";
    firc_http_res_write(res, 200, "application/json", (const uint8_t *)body, sizeof(body) - 1);
}

#define PROVIDER_FILES 5

static atomic_int g_file_hits[PROVIDER_FILES];
static atomic_bool g_files_gated;
static atomic_bool g_files_fail;

static firc_http_deferred_t *g_held[PROVIDER_FILES];

static char *provider_file_body(int n, size_t *len) {
    char *body = malloc(256);
    if (body == NULL) { return NULL; }
    int k = snprintf(body, 256,
                     "{\"generated\":\"g\",\"sources\":[{\"id\":\"p%d\","
                     "\"url\":\"https://raw.githubusercontent.com/p/x/{}.srs\",\"names\":[\"n\"]}]}",
                     n);
    *len = (size_t)k;
    return body;
}

static void held_left(void *ud) { (void)ud; }

static void h_stub_provider_file(firc_http_req_t *req, firc_http_res_t *res, void *ud) {
    (void)ud;
    const char *file = firc_http_req_param(req, "file");
    int n = -1;
    if (sscanf(file, "p%d.json", &n) != 1 || n < 0 || n >= PROVIDER_FILES) {
        h_stub_404(req, res, ud);
        return;
    }
    atomic_fetch_add(&g_file_hits[n], 1);
    if (atomic_load(&g_files_fail)) {
        h_stub_404(req, res, ud);
        return;
    }
    if (atomic_load(&g_files_gated) && g_held[n] == NULL) {
        g_held[n] = firc_http_res_defer(res, held_left, NULL);
        if (g_held[n] != NULL) {
            atomic_fetch_add(&g_gate_entered, 1);
            return;
        }
    }
    size_t len = 0;
    char *body = provider_file_body(n, &len);
    firc_http_res_take(res, 200, "application/json", (uint8_t *)body, len);
}

static void release_held(firc_loop_t *loop, void *ud) {
    (void)loop;
    for (int i = 0; i < PROVIDER_FILES; i++) {
        if (g_held[i] == NULL) { continue; }
        size_t len = 0;
        char *body = provider_file_body(i, &len);
        firc_http_deferred_finish(g_held[i], 200, "application/json", (uint8_t *)body, len);
        g_held[i] = NULL;
    }
    sem_post(ud);
}

static void files_reset(void) {
    for (int i = 0; i < PROVIDER_FILES; i++) {
        atomic_store(&g_file_hits[i], 0);
        g_held[i] = NULL;
    }
    atomic_store(&g_files_gated, false);
    atomic_store(&g_files_fail, false);
}

static void h_stub_catalog_slow(firc_http_req_t *req, firc_http_res_t *res, void *ud) {
    (void)req;
    (void)ud;
    atomic_fetch_add(&g_catalog_hits, 1);
    stub_sleep();
    firc_http_res_write(res, 200, "application/json", (const uint8_t *)catalog_body, sizeof(catalog_body) - 1);
}

static void h_stub_catalog_gate(firc_http_req_t *req, firc_http_res_t *res, void *ud) {
    atomic_fetch_add(&g_gate_entered, 1);
    for (int i = 0; i < 500 && !atomic_load(&g_gate_open); i++) {
        struct timespec ts = {.tv_sec = 0, .tv_nsec = 10 * 1000 * 1000};
        nanosleep(&ts, NULL);
    }
    h_stub_catalog(req, res, ud);
}

static void h_stub_catalog_404(firc_http_req_t *req, firc_http_res_t *res, void *ud) {
    atomic_fetch_add(&g_catalog_hits, 1);
    h_stub_404(req, res, ud);
}

static void h_stub_catalog_bad(firc_http_req_t *req, firc_http_res_t *res, void *ud) {
    (void)req;
    (void)ud;
    atomic_fetch_add(&g_catalog_hits, 1);
    static const char body[] =
        "{\"generated\":\"x\",\"sources\":[{\"id\":\"Bad Id\","
        "\"url\":\"https://raw.githubusercontent.com/a/b/{}.srs\",\"names\":[\"x\"]}]}";
    firc_http_res_write(res, 200, "application/json", (const uint8_t *)body, sizeof(body) - 1);
}

#define CATALOG_BIG_BYTES ((size_t)1024 * 1024 + 1)

static void write_padded(firc_http_res_t *res, const char *head, size_t total) {
    static const char tail[] = "\"}";
    uint8_t *body = malloc(total);
    if (body == NULL) {
        firc_http_res_write_error(res, 500, "oom");
        return;
    }
    memset(body, 'a', total);
    memcpy(body, head, strlen(head));
    memcpy(body + total - (sizeof(tail) - 1), tail, sizeof(tail) - 1);
    firc_http_res_take(res, 200, "application/json", body, total);
}

static void h_stub_catalog_big(firc_http_req_t *req, firc_http_res_t *res, void *ud) {
    (void)req;
    (void)ud;
    atomic_fetch_add(&g_catalog_hits, 1);
    write_padded(res, "{\"generated\":\"x\",\"sources\":[],\"pad\":\"", CATALOG_BIG_BYTES);
}

#define PROVIDER_BIG_BYTES ((size_t)512 * 1024 + 1)

static void h_stub_catalog_mid(firc_http_req_t *req, firc_http_res_t *res, void *ud) {
    (void)req;
    (void)ud;
    atomic_fetch_add(&g_catalog_hits, 1);
    write_padded(res,
                 "{\"generated\":\"x\",\"sources\":[],\"providers\":[{\"id\":\"fat\",\"name\":\"Fat\"},"
                 "{\"id\":\"thin\",\"name\":\"Thin\"}],\"pad\":\"",
                 PROVIDER_BIG_BYTES);
}

static void h_stub_provider_fat(firc_http_req_t *req, firc_http_res_t *res, void *ud) {
    (void)req;
    (void)ud;
    write_padded(res, "{\"generated\":\"x\",\"sources\":[],\"pad\":\"", PROVIDER_BIG_BYTES);
}

static void h_stub_provider_thin(firc_http_req_t *req, firc_http_res_t *res, void *ud) {
    (void)req;
    (void)ud;
    write_padded(res, "{\"generated\":\"x\",\"sources\":[],\"pad\":\"", PROVIDER_BIG_BYTES - 1);
}

static char g_stub_url[128];
static const char *stub_url(const char *path) {
    snprintf(g_stub_url, sizeof(g_stub_url), "http://127.0.0.1:%d%s", STUB_PORT, path);
    return g_stub_url;
}

static harness_t *live_harness;

typedef struct loop_call {
    void (*fn)(void *);
    void *arg;
    sem_t done;
} loop_call_t;

static void loop_call_cb(firc_loop_t *loop, void *ud) {
    (void)loop;
    loop_call_t *c = ud;
    if (c->fn != NULL) { c->fn(c->arg); }
    sem_post(&c->done);
}

static bool on_loop(harness_t *h, void (*fn)(void *), void *arg) {
    loop_call_t c = {.fn = fn, .arg = arg};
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

/* `with_worker` starts the list worker (without it every sync is refused); `with_config` saves. */
static harness_t *harness_start_ex(bool with_worker, bool with_config) {
    harness_t *h = calloc(1, sizeof(*h));
    firc_config_init_defaults(&h->cfg);
    if (firc_loop_create(&h->loop) != FIRC_OK) { return NULL; }
    if (with_config) {
        snprintf(h->cfg_dir, sizeof(h->cfg_dir), "/tmp/firc-glists-api-XXXXXX");
        if (tmpdirs_make(h->cfg_dir) == NULL) { return NULL; }
        snprintf(h->cfg_path, sizeof(h->cfg_path), "%s/firc.conf", h->cfg_dir);
        snprintf(h->lists_dir, sizeof(h->lists_dir), "%s/lists", h->cfg_dir);
        if (mkdir(h->lists_dir, 0700) != 0 && errno != EEXIST) { return NULL; }
    }
    firc_app_deps_t deps = {.cfg = &h->cfg,
                            .loop = h->loop,
                            .config_path = with_config ? h->cfg_path : NULL,
                            .lists_cache_dir = with_config ? h->lists_dir : NULL,
                            .wall_s = lists_wall_s};
    g_lists_wall_s = 0;
    h->app = firc_app_create(&deps);
    if (h->app == NULL) { return NULL; }
    if (with_worker && firc_app_start_list_worker(h->app) != FIRC_OK) { return NULL; }
    h->ctx.app = h->app;
    if (with_config) {
        h->ctx.config_path = h->cfg_path;
    }

    if (firc_httpd_create(h->loop, &h->tcp) != FIRC_OK) { return NULL; }
    firc_groups_register_routes(h->tcp, &h->ctx);
    if (firc_httpd_listen_tcp(h->tcp, "127.0.0.1", TEST_PORT) != FIRC_OK) { return NULL; }
    pthread_create(&h->thread, NULL, loop_thread, h->loop);

    if (firc_loop_create(&h->stub_loop) != FIRC_OK) { return NULL; }
    if (firc_httpd_create(h->stub_loop, &h->stub) != FIRC_OK) { return NULL; }
    firc_httpd_route(h->stub, "GET", "/list", h_stub_list, NULL);
    firc_httpd_route(h->stub, "GET", "/list2", h_stub_list, NULL);
    firc_httpd_route(h->stub, "GET", "/junk", h_stub_junk, NULL);
    firc_httpd_route(h->stub, "GET", "/hosts-pair", h_stub_hosts_pair, NULL);
    firc_httpd_route(h->stub, "GET", "/hosts-mixed", h_stub_hosts_mixed, NULL);
    firc_httpd_route(h->stub, "GET", "/singbox", h_stub_singbox, NULL);
    firc_httpd_route(h->stub, "GET", "/singbox-twins", h_stub_singbox_twins, NULL);
    firc_httpd_route(h->stub, "GET", "/singbox-twin-gone", h_stub_singbox_twin_gone, NULL);
    firc_httpd_route(h->stub, "GET", "/html", h_stub_html, NULL);
    firc_httpd_route(h->stub, "GET", "/singbox-names", h_stub_singbox_names, NULL);
    firc_httpd_route(h->stub, "GET", "/big", h_stub_big, NULL);
    firc_httpd_route(h->stub, "GET", "/404", h_stub_404, NULL);
    firc_httpd_route(h->stub, "GET", "/nolist", h_stub_404, NULL);
    firc_httpd_route(h->stub, "GET", "/slow", h_stub_slow, NULL);
    firc_httpd_route(h->stub, "GET", "/slow404", h_stub_slow_404, NULL);
    firc_httpd_route(h->stub, "GET", "/gate", h_stub_gate, NULL);
    firc_httpd_route(h->stub, "GET", "/catalog", h_stub_catalog, NULL);
    firc_httpd_route(h->stub, "GET", "/catalog-many", h_stub_catalog_many, NULL);
    firc_httpd_route(h->stub, "GET", "/catalog-slow", h_stub_catalog_slow, NULL);
    firc_httpd_route(h->stub, "GET", "/catalog-gate", h_stub_catalog_gate, NULL);
    firc_httpd_route(h->stub, "GET", "/catalog-404", h_stub_catalog_404, NULL);
    firc_httpd_route(h->stub, "GET", "/catalog-bad", h_stub_catalog_bad, NULL);
    firc_httpd_route(h->stub, "GET", "/catalog-big", h_stub_catalog_big, NULL);
    firc_httpd_route(h->stub, "GET", "/catalog/demo.json", h_stub_provider_demo, NULL);
    firc_httpd_route(h->stub, "GET", "/catalog/spoof.json", h_stub_provider_spoof, NULL);
    firc_httpd_route(h->stub, "GET", "/catalog/fat.json", h_stub_provider_fat, NULL);
    firc_httpd_route(h->stub, "GET", "/catalog/thin.json", h_stub_provider_thin, NULL);
    firc_httpd_route(h->stub, "GET", "/catalog/{file}", h_stub_provider_file, NULL);
    firc_httpd_route(h->stub, "GET", "/catalog-mid", h_stub_catalog_mid, NULL);
    if (firc_httpd_listen_tcp(h->stub, "127.0.0.1", STUB_PORT) != FIRC_OK) { return NULL; }
    pthread_create(&h->stub_thread, NULL, loop_thread, h->stub_loop);

    live_harness = h;
    return h;
}

static harness_t *harness_start(void) { return harness_start_ex(false, false); }
static harness_t *harness_start_with_worker(void) { return harness_start_ex(true, false); }
static harness_t *harness_start_saving(void) { return harness_start_ex(true, true); }

static void harness_stop(harness_t *h) {
    if (h == live_harness) { live_harness = NULL; }
    firc_app_stop_list_worker(h->app);
    (void)on_loop(h, NULL, NULL);
    firc_loop_stop(h->loop);
    pthread_join(h->thread, NULL);
    firc_groups_api_close_streams(&h->ctx);
    firc_httpd_destroy(h->tcp);
    firc_loop_destroy(h->loop);

    firc_loop_stop(h->stub_loop);
    pthread_join(h->stub_thread, NULL);
    firc_httpd_destroy(h->stub);
    firc_loop_destroy(h->stub_loop);

    firc_app_destroy(h->app);
    firc_config_clear(&h->cfg);
    free(h);
}

static int connect_tcp(uint16_t port) {
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    struct sockaddr_in sa = {0};
    sa.sin_family = AF_INET;
    sa.sin_port = htons(port);
    inet_pton(AF_INET, "127.0.0.1", &sa.sin_addr);
    for (int i = 0; i < 50; i++) {
        if (connect(fd, (struct sockaddr *)&sa, sizeof(sa)) == 0) { return fd; }
        struct timespec ts = {0, 10000000};
        nanosleep(&ts, NULL);
    }
    close(fd);
    return -1;
}

static ssize_t recv_response(int fd, char *buf, size_t cap) {
    struct timeval tv = {2, 0};
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    size_t total = 0;
    char *body_start = NULL;
    long content_length = -1;
    for (;;) {
        if (total >= cap - 1) { break; }
        ssize_t n = recv(fd, buf + total, cap - 1 - total, 0);
        if (n <= 0) { break; }
        total += (size_t)n;
        buf[total] = '\0';
        if (!body_start) {
            char *marker = strstr(buf, "\r\n\r\n");
            if (marker) {
                body_start = marker + 4;
                char *cl = strstr(buf, "Content-Length:");
                if (cl && cl < marker) { content_length = strtol(cl + 15, NULL, 10); }
            }
        }
        if (body_start && content_length >= 0) {
            size_t body_have = (size_t)(buf + total - body_start);
            if ((long)body_have >= content_length) { break; }
        }
    }
    return (ssize_t)total;
}

static int status_code_of(const char *resp) {
    int code = 0;
    sscanf(resp, "HTTP/1.1 %d", &code);
    return code;
}

static const char *body_of(const char *resp) {
    const char *marker = strstr(resp, "\r\n\r\n");
    return marker ? marker + 4 : "";
}

static int do_request(const char *method, const char *path, const char *body, cJSON **out_json) {
    int fd = connect_tcp(TEST_PORT);
    if (fd < 0) { return -1; }
    char req[8192];
    size_t body_len = body ? strlen(body) : 0;
    int n = snprintf(req, sizeof(req),
                     "%s %s HTTP/1.1\r\nHost: x\r\nContent-Type: application/json\r\n"
                     "Content-Length: %zu\r\nConnection: close\r\n\r\n%s",
                     method, path, body_len, body ? body : "");
    (void)n;
    if (send(fd, req, strlen(req), 0) <= 0) {
        close(fd);
        return -1;
    }
    char resp[65536];
    ssize_t got = recv_response(fd, resp, sizeof(resp));
    close(fd);
    if (got <= 0) { return -1; }
    int status = status_code_of(resp);
    if (out_json) {
        const char *b = body_of(resp);
        *out_json = b[0] ? cJSON_Parse(b) : NULL;
    }
    return status;
}

static const char *jstr(cJSON *obj, const char *key) {
    cJSON *v = cJSON_GetObjectItemCaseSensitive(obj, key);
    return cJSON_IsString(v) ? v->valuestring : NULL;
}

static cJSON *jobj(cJSON *obj, const char *key) { return cJSON_GetObjectItemCaseSensitive(obj, key); }

static cJSON *list0_of(cJSON *rec) { return cJSON_GetArrayItem(jobj(rec, "lists"), 0); }

static int lists_n(cJSON *rec) { return cJSON_IsArray(jobj(rec, "lists")) ? cJSON_GetArraySize(jobj(rec, "lists")) : -1; }

static double jnum(cJSON *obj, const char *key) {
    cJSON *v = cJSON_GetObjectItemCaseSensitive(obj, key);
    return cJSON_IsNumber(v) ? v->valuedouble : -1;
}

/* Opens GET `path` and leaves it open: a held response has no Content-Length. */
static int stream_open(const char *path) {
    int fd = connect_tcp(TEST_PORT);
    if (fd < 0) { return -1; }
    char req[512];
    snprintf(req, sizeof(req), "GET %s HTTP/1.1\r\nHost: x\r\n\r\n", path);
    if (send(fd, req, strlen(req), 0) <= 0) {
        close(fd);
        return -1;
    }
    return fd;
}

/* Reads the chunked answer until the daemon closes it or `budget_ms` runs out. */
static size_t read_stream(int fd, char *buf, size_t cap, int budget_ms) {
    size_t total = 0;
    int waited = 0;
    while (waited < budget_ms && total < cap - 1) {
        struct pollfd p = {fd, POLLIN, 0};
        int r = poll(&p, 1, 20);
        if (r < 0) {
            if (errno == EINTR) { continue; }
            break;
        }
        if (r == 0) {
            waited += 20;
            continue;
        }
        ssize_t n = recv(fd, buf + total, cap - 1 - total, MSG_DONTWAIT);
        if (n <= 0) { break; }
        total += (size_t)n;
    }
    buf[total] = '\0';
    return total;
}

/* Reads until the first `event: progress` (or about 2 s), so the stream is known to be open. */
static bool read_until_progress(int fd, char *head, size_t cap) {
    size_t n = 0;
    head[0] = '\0';
    for (int i = 0; i < 100 && strstr(head, "event: progress") == NULL; i++) {
        struct pollfd p = {fd, POLLIN, 0};
        if (poll(&p, 1, 20) > 0) {
            ssize_t got = recv(fd, head + n, cap - 1 - n, MSG_DONTWAIT);
            if (got <= 0) { break; }
            n += (size_t)got;
        }
        head[n] = '\0';
    }
    return strstr(head, "event: progress") != NULL;
}

/* The parsed `data:` line of the first `event: <name>` in a stream. */
static cJSON *event_data(const char *stream, const char *name) {
    char head[64];
    snprintf(head, sizeof(head), "event: %s\ndata: ", name);
    const char *p = strstr(stream, head);
    if (p == NULL) { return NULL; }
    p += strlen(head);
    const char *end = strstr(p, "\n\n");
    if (end == NULL) { return NULL; }
    return cJSON_ParseWithLength(p, (size_t)(end - p));
}

static int count_events(const char *stream, const char *name) {
    char head[64];
    snprintf(head, sizeof(head), "event: %s\n", name);
    int n = 0;
    for (const char *p = strstr(stream, head); p != NULL; p = strstr(p + 1, head)) { n++; }
    return n;
}

static bool stream_finished(const char *buf, size_t n) {
    return n >= 5 && strcmp(buf + n - 5, "0\r\n\r\n") == 0;
}

static cJSON *event_at(const char *stream, int k, char *name, size_t cap) {
    const char *p = stream;
    for (int i = 0; (p = strstr(p, "event: ")) != NULL; i++, p++) {
        if (i != k) { continue; }
        const char *nl = strchr(p, '\n');
        if (nl == NULL || strncmp(nl + 1, "data: ", 6) != 0) { return NULL; }
        snprintf(name, cap, "%.*s", (int)(nl - p - 7), p + 7);
        const char *d = nl + 7;
        const char *end = strstr(d, "\n\n");
        return end != NULL ? cJSON_ParseWithLength(d, (size_t)(end - d)) : NULL;
    }
    return NULL;
}

static int events_n(const char *stream) {
    int n = 0;
    for (const char *p = strstr(stream, "event: "); p != NULL; p = strstr(p + 1, "event: ")) { n++; }
    return n;
}

static const char *event_list_state(cJSON *ev) { return jstr(jobj(jobj(ev, "list"), "sync"), "state"); }

static const char *event_list_error(cJSON *ev) { return jstr(jobj(jobj(ev, "list"), "sync"), "error"); }

/* A group record's `list.sync.state`, or NULL when it has none. */
static const char *list_state_of(cJSON *record) {
    cJSON *sync = jobj(list0_of(record), "sync");
    return cJSON_IsObject(sync) ? jstr(sync, "state") : NULL;
}

static double list_total_of(cJSON *record) { return jnum(list0_of(record), "rulesTotal"); }

/* Polls GET /groups/{id} until its list is neither queued nor fetching; false if it never settles. */
static bool wait_settled(const char *id, int budget_ms) {
    char path[64];
    snprintf(path, sizeof(path), "/api/v1/groups/%s", id);
    for (int waited = 0; waited <= budget_ms; waited += 10) {
        cJSON *rec = NULL;
        if (do_request("GET", path, NULL, &rec) == 200 && rec != NULL) {
            const char *state = list_state_of(rec);
            bool settled = state != NULL && strcmp(state, "queued") != 0 && strcmp(state, "fetching") != 0;
            cJSON_Delete(rec);
            if (settled) { return true; }
        } else {
            cJSON_Delete(rec);
        }
        struct timespec ts = {.tv_sec = 0, .tv_nsec = 10 * 1000 * 1000};
        nanosleep(&ts, NULL);
    }
    return false;
}

#define GID "aabbccdd"
#define L0 "a0a0a0a0"
#define L1 "b1b1b1b1"
#define AT(path) "http://127.0.0.1:1" path

static int create_stub_group(const char *path) {
    char body[256];
    snprintf(body, sizeof(body),
             "{\"id\":\"" GID "\",\"name\":\"g\",\"interface\":\"lo\",\"lists\":[{\"id\":\"" L0 "\",\"fetchVia\":\"wan\",\"url\":\"%s\"}]}",
             stub_url(path));
    return do_request("POST", "/api/v1/groups", body, NULL);
}

/* A group with a list at `url` holding `n_rules` rules, built without the API. */
static firc_group_t *list_group(const char *url, int n_rules) {
    firc_group_t *g = firc_group_new();
    if (g == NULL) { return NULL; }
    g->id = test_random_id();
    g->enable = true;
    if (firc_strset(&g->name, "g") != FIRC_OK || firc_strset(&g->iface, "lo") != FIRC_OK) {
        firc_group_free(g);
        return NULL;
    }
    test_group_set_list(g);
    if (g->n_lists == 0) {
        firc_group_free(g);
        return NULL;
    }
    if (firc_id_parse(L0, &g->lists[0]->id) != FIRC_OK || firc_strset(&g->lists[0]->url, url) != FIRC_OK) {
        firc_group_free(g);
        return NULL;
    }
    g->lists[0]->has_body_hash = true;
    for (int i = 0; i < n_rules; i++) {
        char text[32];
        snprintf(text, sizeof(text), "r%d.example.com", i);
        if (firc_sub_rules_push(&g->lists[0]->rules, text, "domain", true, test_random_id()) != FIRC_OK) {
            firc_group_free(g);
            return NULL;
        }
    }
    return g;
}

static void id_of(firc_id_t id, char out[FIRC_ID_STR_LEN]) { firc_id_format(id, out); }

/* Catches: a PUT /groups answer built from the request objects, whose lists have no rules. */
TEST put_groups_answers_the_carried_list(void) {
    harness_t *h = harness_start();
    ASSERT(h != NULL);

    firc_group_t *ga = list_group("http://127.0.0.1:1/a", 3);
    firc_group_t *gb = list_group("http://127.0.0.1:1/b", 5);
    ASSERT(ga != NULL && gb != NULL);
    char id_a[FIRC_ID_STR_LEN], id_b[FIRC_ID_STR_LEN];
    id_of(ga->id, id_a);
    id_of(gb->id, id_b);
    ASSERT_EQ(FIRC_OK, firc_app_add_group(h->app, ga));
    ASSERT_EQ(FIRC_OK, firc_app_add_group(h->app, gb));

    char body[512];
    snprintf(body, sizeof(body),
            "{\"groups\":[{\"id\":\"%s\",\"name\":\"g\",\"interface\":\"lo\"},"
            "{\"id\":\"%s\",\"name\":\"g\",\"interface\":\"lo\"}]}",
            id_b, id_a);
    cJSON *out = NULL;
    ASSERT_EQ(200, do_request("PUT", "/api/v1/groups", body, &out));
    cJSON *groups = jobj(out, "groups");
    ASSERT(cJSON_IsArray(groups));
    ASSERT_EQ(2, cJSON_GetArraySize(groups));

    bool found_a = false, found_b = false;
    for (int i = 0; i < cJSON_GetArraySize(groups); i++) {
        cJSON *g = cJSON_GetArrayItem(groups, i);
        const char *id = jstr(g, "id");
        cJSON *list = list0_of(g);
        ASSERT(cJSON_IsObject(list));
        if (strcmp(id, id_a) == 0) {
            found_a = true;
            ASSERT_EQ_FMTm("group A kept its 3 rules", 3.0, jnum(list, "rulesTotal"), "%f");
        } else if (strcmp(id, id_b) == 0) {
            found_b = true;
            ASSERT_EQ_FMTm("group B kept its 5 rules", 5.0, jnum(list, "rulesTotal"), "%f");
        }
    }
    ASSERTm("both groups were in the answer", found_a && found_b);
    cJSON_Delete(out);
    harness_stop(h);
    PASS();
}

/* Catches: a PUT without "lists" dropping them, "lists": null taken as a removal, or [] keeping them. */
TEST a_put_without_lists_keeps_them_null_is_400_and_empty_removes(void) {
    harness_t *h = harness_start();
    ASSERT(h != NULL);

    firc_group_t *g = list_group("http://127.0.0.1:1/x", 2);
    ASSERT(g != NULL);
    char id[FIRC_ID_STR_LEN];
    id_of(g->id, id);
    ASSERT_EQ(FIRC_OK, firc_app_add_group(h->app, g));

    char path[64];
    snprintf(path, sizeof(path), "/api/v1/groups/%s", id);

    cJSON *out = NULL;
    ASSERT_EQ(200, do_request("PUT", path, "{\"name\":\"g2\",\"interface\":\"lo\"}", &out));
    cJSON *list = list0_of(out);
    ASSERT(cJSON_IsObject(list));
    ASSERT_EQ_FMTm("the list's rules are still there", 2.0, jnum(list, "rulesTotal"), "%f");
    ASSERT_STR_EQ("http://127.0.0.1:1/x", jstr(list, "url"));
    cJSON_Delete(out);

    ASSERT_EQ(200, do_request("GET", path, NULL, &out));
    ASSERTm("and so does a fresh GET", cJSON_IsObject(list0_of(out)));
    cJSON_Delete(out);

    ASSERT_EQ(400, do_request("PUT", path, "{\"name\":\"g2\",\"interface\":\"lo\",\"lists\":null}", &out));
    ASSERT_STR_EQ("invalid lists", jstr(out, "error"));
    cJSON_Delete(out);
    ASSERT_EQ(200, do_request("GET", path, NULL, &out));
    ASSERT_EQm("a refused null keeps the list", 1, lists_n(out));
    cJSON_Delete(out);

    ASSERT_EQ(200, do_request("PUT", path, "{\"name\":\"g2\",\"interface\":\"lo\",\"lists\":[]}", &out));
    ASSERT_EQm("[] in the PUT removes it from the answer", 0, lists_n(out));
    cJSON_Delete(out);

    ASSERT_EQ(200, do_request("GET", path, NULL, &out));
    ASSERT_EQm("and from a fresh GET", 0, lists_n(out));
    cJSON_Delete(out);

    harness_stop(h);
    PASS();
}

TEST a_list_needs_a_supported_url(void) {
    harness_t *h = harness_start();
    ASSERT(h != NULL);
    cJSON *out = NULL;
    ASSERT_EQ_FMTm("ftp is not supported", 400,
                   do_request("POST", "/api/v1/groups",
                              "{\"name\":\"g\",\"interface\":\"lo\",\"lists\":[{\"fetchVia\":\"wan\",\"url\":\"ftp://x\"}]}",
                              &out),
                   "%d");
    cJSON_Delete(out);
    ASSERT_EQ_FMTm("an empty url", 400,
                   do_request("POST", "/api/v1/groups",
                              "{\"name\":\"g\",\"interface\":\"lo\",\"lists\":[{\"fetchVia\":\"wan\",\"url\":\"\"}]}", &out),
                   "%d");
    cJSON_Delete(out);
    ASSERT_EQ_FMTm("a list that is not an object", 400,
                   do_request("POST", "/api/v1/groups",
                              "{\"name\":\"g\",\"interface\":\"lo\",\"lists\":\"nope\"}", &out),
                   "%d");
    cJSON_Delete(out);
    harness_stop(h);
    PASS();
}

TEST creating_a_group_with_a_list_answers_it_queued(void) {
    harness_t *h = harness_start_with_worker();
    ASSERT(h != NULL);
    cJSON *out = NULL;
    ASSERT_EQ(200,
             do_request("POST", "/api/v1/groups",
                        "{\"name\":\"g\",\"interface\":\"lo\","
                        "\"lists\":[{\"fetchVia\":\"wan\",\"url\":\"http://127.0.0.1:1/list\"}]}",
                        &out));
    cJSON *list = list0_of(out);
    ASSERT(cJSON_IsObject(list));
    cJSON *sync = jobj(list, "sync");
    ASSERT(cJSON_IsObject(sync));
    ASSERT_STR_EQ("queued", jstr(sync, "state"));
    cJSON_Delete(out);
    harness_stop(h);
    PASS();
}

/* Catches: a POST with an id already in use answered 500 instead of 409. */
TEST a_duplicate_group_id_is_409(void) {
    harness_t *h = harness_start();
    ASSERT(h != NULL);
    cJSON *out = NULL;
    ASSERT_EQ(200, do_request("POST", "/api/v1/groups", "{\"name\":\"g1\"}", &out));
    char id[16];
    snprintf(id, sizeof(id), "%s", jstr(out, "id"));
    cJSON_Delete(out);

    char body[64];
    snprintf(body, sizeof(body), "{\"id\":\"%s\",\"name\":\"g2\"}", id);
    ASSERT_EQ_FMT(409, do_request("POST", "/api/v1/groups", body, &out), "%d");
    cJSON_Delete(out);
    harness_stop(h);
    PASS();
}

TEST lastUpdate_in_a_body_is_ignored(void) {
    harness_t *h = harness_start();
    ASSERT(h != NULL);

    firc_group_t *g = list_group("http://127.0.0.1:1/x", 0);
    ASSERT(g != NULL);
    g->lists[0]->last_update = 12345;
    ASSERT_EQ(FIRC_OK, firc_group_list_set_override(
                           g->lists[0], &(firc_sub_rule_key_t){.text = "kept.example.com"}, "wildcard", NULL));
    firc_id_t gid = g->id;
    char id[FIRC_ID_STR_LEN];
    id_of(gid, id);
    ASSERT_EQ(FIRC_OK, firc_app_add_group(h->app, g));

    char path[64];
    snprintf(path, sizeof(path), "/api/v1/groups/%s", id);
    char lid[FIRC_ID_STR_LEN];
    id_of(firc_ruleset_group(firc_app_find_group_by_id(h->app, gid))->lists[0]->id, lid);
    char body[320];
    snprintf(body, sizeof(body),
             "{\"name\":\"g\",\"interface\":\"lo\","
             "\"lists\":[{\"id\":\"%s\",\"fetchVia\":\"wan\",\"url\":\"http://127.0.0.1:1/y\",\"lastUpdate\":1,"
             "\"overrides\":[{\"rule\":\"kept.example.com\",\"type\":\"domain\"}]}]}",
             lid);
    cJSON *out = NULL;
    ASSERT_EQ(200, do_request("PUT", path, body, &out));
    cJSON *list = list0_of(out);
    ASSERT(cJSON_IsObject(list));
    ASSERT_EQ_FMTm("the pre-PUT value, not the body's 1", 12345.0, jnum(list, "lastUpdate"), "%f");
    cJSON_Delete(out);

    ASSERT_EQ(200, do_request("GET", path, NULL, &out));
    ASSERT_EQ_FMT(12345.0, jnum(list0_of(out), "lastUpdate"), "%f");
    cJSON_Delete(out);

    firc_ruleset_t *rs = firc_app_find_group_by_id(h->app, gid);
    ASSERT(rs != NULL);
    const firc_group_list_t *live = (firc_ruleset_group(rs))->lists[0];
    const firc_sub_override_t *ov =
        firc_group_list_find_override(live, &(firc_sub_rule_key_t){.text = "kept.example.com"});
    ASSERT(ov != NULL);
    ASSERT_STR_EQm("the live override, not the body's \"domain\"", "wildcard", ov->type);

    harness_stop(h);
    PASS();
}

static bool add_api_list(firc_group_t *g, const char *id_hex, const char *path, int n_rules) {
    firc_group_list_t *l = firc_group_list_new();
    if (l == NULL) { return false; }
    l->interval = 3600;
    l->has_body_hash = true;
    bool ok = firc_id_parse(id_hex, &l->id) == FIRC_OK && firc_strset(&l->url, path) == FIRC_OK;
    for (int i = 0; ok && i < n_rules; i++) {
        char text[32];
        snprintf(text, sizeof(text), "%s%d.example.com", id_hex, i);
        ok = firc_sub_rules_push(&l->rules, text, "domain", true, test_random_id()) == FIRC_OK;
    }
    if (!ok || firc_group_add_list(g, l) != FIRC_OK) {
        firc_group_list_free(l);
        return false;
    }
    return true;
}

static bool add_two_list_group(harness_t *h) {
    firc_group_t *g = firc_group_new();
    if (g == NULL) { return false; }
    g->enable = true;
    bool ok = firc_id_parse(GID, &g->id) == FIRC_OK && firc_strset(&g->name, "g") == FIRC_OK &&
              firc_strset(&g->iface, "lo") == FIRC_OK && add_api_list(g, L0, AT("/a"), 2) && add_api_list(g, L1, AT("/b"), 3) &&
              firc_group_list_set_override(g->lists[1], &(firc_sub_rule_key_t){.text = "kept.example.com"}, "wildcard",
                                           NULL) == FIRC_OK;
    if (!ok) {
        firc_group_free(g);
        return false;
    }
    return firc_app_add_group(h->app, g) == FIRC_OK;
}

static int put_lists(const char *lists_json, cJSON **out) {
    char body[2048];
    snprintf(body, sizeof(body), "{\"name\":\"g\",\"interface\":\"lo\",\"lists\":%s}", lists_json);
    return do_request("PUT", "/api/v1/groups/" GID, body, out);
}

static const firc_group_list_t *live_list(harness_t *h, size_t i) {
    firc_id_t gid;
    if (firc_id_parse(GID, &gid) != FIRC_OK) { return NULL; }
    firc_ruleset_t *rs = firc_app_find_group_by_id(h->app, gid);
    const firc_group_t *g = rs != NULL ? firc_ruleset_group(rs) : NULL;
    return g != NULL && i < g->n_lists ? g->lists[i] : NULL;
}

TEST a_new_url_under_the_same_id_keeps_its_overrides(void) {
    harness_t *h = harness_start();
    ASSERT(h != NULL);
    ASSERT(add_two_list_group(h));
    char lists[512];
    snprintf(lists, sizeof(lists), "[{\"id\":\"" L0 "\",\"fetchVia\":\"wan\",\"url\":\"%s\"},{\"id\":\"" L1 "\",\"fetchVia\":\"wan\",\"url\":\"%s\"}]",
             AT("/a"), AT("/c"));
    cJSON *out = NULL;
    ASSERT_EQ(200, put_lists(lists, &out));
    ASSERT_EQ(2, lists_n(out));
    cJSON *l0 = cJSON_GetArrayItem(jobj(out, "lists"), 0), *l1 = cJSON_GetArrayItem(jobj(out, "lists"), 1);
    ASSERT_STR_EQ(L0, jstr(l0, "id"));
    ASSERT_EQ_FMT(2.0, jnum(l0, "rulesTotal"), "%f");
    ASSERT_STR_EQ(L1, jstr(l1, "id"));
    ASSERT_STR_EQ(AT("/c"), jstr(l1, "url"));
    ASSERT_EQ_FMT(0.0, jnum(l1, "rulesTotal"), "%f");
    cJSON_Delete(out);
    const firc_group_list_t *l = live_list(h, 1);
    ASSERT(l != NULL);
    ASSERT_FALSE(l->has_body_hash);
    const firc_sub_override_t *ov = firc_group_list_find_override(l, &(firc_sub_rule_key_t){.text = "kept.example.com"});
    ASSERT(ov != NULL);
    ASSERT_STR_EQ("wildcard", ov->type);
    harness_stop(h);
    PASS();
}

TEST a_put_of_lists_without_ids_keeps_their_arenas(void) {
    harness_t *h = harness_start();
    ASSERT(h != NULL);
    ASSERT(add_two_list_group(h));
    const char *t0 = live_list(h, 0)->rules.text, *t1 = live_list(h, 1)->rules.text;
    cJSON *out = NULL;
    ASSERT_EQ(200, put_lists("[{\"fetchVia\":\"wan\",\"url\":\"" AT("/b") "\"},{\"fetchVia\":\"wan\",\"url\":\"" AT("/a") "\"}]", &out));
    ASSERT_EQ(2, lists_n(out));
    cJSON *l0 = cJSON_GetArrayItem(jobj(out, "lists"), 0), *l1 = cJSON_GetArrayItem(jobj(out, "lists"), 1);
    ASSERT_STR_EQ(L1, jstr(l0, "id"));
    ASSERT_EQ_FMT(3.0, jnum(l0, "rulesTotal"), "%f");
    ASSERT_STR_EQ("idle", jstr(jobj(l0, "sync"), "state"));
    ASSERT_STR_EQ(L0, jstr(l1, "id"));
    ASSERT_EQ_FMT(2.0, jnum(l1, "rulesTotal"), "%f");
    ASSERT_STR_EQ("idle", jstr(jobj(l1, "sync"), "state"));
    cJSON_Delete(out);
    ASSERT(live_list(h, 0)->rules.text == t1);
    ASSERT(live_list(h, 1)->rules.text == t0);
    harness_stop(h);
    PASS();
}

TEST a_duplicate_url_in_a_put_is_400(void) {
    harness_t *h = harness_start();
    ASSERT(h != NULL);
    ASSERT(add_two_list_group(h));
    char lists[512];
    snprintf(lists, sizeof(lists), "[{\"fetchVia\":\"wan\",\"url\":\"%s\"},{\"fetchVia\":\"wan\",\"url\":\"%s\"}]", AT("/n"), AT("/n"));
    cJSON *out = NULL;
    ASSERT_EQ(400, put_lists(lists, &out));
    ASSERT_STR_EQ("duplicate list url", jstr(out, "error"));
    cJSON_Delete(out);
    ASSERT_EQ(200, do_request("GET", "/api/v1/groups/" GID, NULL, &out));
    ASSERT_EQ(2, lists_n(out));
    ASSERT_EQ_FMT(3.0, jnum(cJSON_GetArrayItem(jobj(out, "lists"), 1), "rulesTotal"), "%f");
    cJSON_Delete(out);
    harness_stop(h);
    PASS();
}

TEST a_duplicate_id_in_a_put_is_400(void) {
    harness_t *h = harness_start();
    ASSERT(h != NULL);
    ASSERT(add_two_list_group(h));
    char lists[512];
    snprintf(lists, sizeof(lists), "[{\"id\":\"" L0 "\",\"fetchVia\":\"wan\",\"url\":\"%s\"},{\"id\":\"" L0 "\",\"fetchVia\":\"wan\",\"url\":\"%s\"}]",
             AT("/a"), AT("/z"));
    cJSON *out = NULL;
    ASSERT_EQ(400, put_lists(lists, &out));
    ASSERT_STR_EQ("duplicate list id", jstr(out, "error"));
    cJSON_Delete(out);
    harness_stop(h);
    PASS();
}

TEST an_absent_interval_takes_the_paired_lists_then_86400(void) {
    harness_t *h = harness_start();
    ASSERT(h != NULL);
    ASSERT(add_two_list_group(h));
    char lists[512];
    snprintf(lists, sizeof(lists), "[{\"fetchVia\":\"wan\",\"url\":\"%s\"},{\"fetchVia\":\"wan\",\"url\":\"%s\"}]", AT("/a"), AT("/n"));
    cJSON *out = NULL;
    ASSERT_EQ(200, put_lists(lists, &out));
    ASSERT_EQ(2, lists_n(out));
    cJSON *l0 = cJSON_GetArrayItem(jobj(out, "lists"), 0), *l1 = cJSON_GetArrayItem(jobj(out, "lists"), 1);
    ASSERT_STR_EQm("paired by url, it takes the live id", L0, jstr(l0, "id"));
    ASSERT_EQ_FMT(3600.0, jnum(l0, "interval"), "%f");
    ASSERT_EQ_FMT(2.0, jnum(l0, "rulesTotal"), "%f");
    ASSERT_EQ_FMT(86400.0, jnum(l1, "interval"), "%f");
    ASSERT_EQ_FMT((size_t)8, strlen(jstr(l1, "id")), "%zu");
    ASSERT(strcmp(jstr(l1, "id"), L0) != 0 && strcmp(jstr(l1, "id"), L1) != 0);
    cJSON_Delete(out);
    harness_stop(h);
    PASS();
}

TEST a_url_whose_list_is_named_by_another_item_is_a_new_list(void) {
    harness_t *h = harness_start();
    ASSERT(h != NULL);
    ASSERT(add_two_list_group(h));
    char lists[512];
    snprintf(lists, sizeof(lists), "[{\"id\":\"" L0 "\",\"fetchVia\":\"wan\",\"url\":\"%s\"},{\"fetchVia\":\"wan\",\"url\":\"%s\"}]", AT("/z"),
             AT("/a"));
    cJSON *out = NULL;
    ASSERT_EQ(200, put_lists(lists, &out));
    ASSERT_EQ(2, lists_n(out));
    cJSON *l1 = cJSON_GetArrayItem(jobj(out, "lists"), 1);
    ASSERT(strcmp(jstr(l1, "id"), L0) != 0);
    ASSERT_EQ_FMT(0.0, jnum(l1, "rulesTotal"), "%f");
    ASSERT_EQ_FMT(86400.0, jnum(l1, "interval"), "%f");
    cJSON_Delete(out);
    harness_stop(h);
    PASS();
}

TEST an_unknown_id_is_a_new_list_keeping_it(void) {
    harness_t *h = harness_start();
    ASSERT(h != NULL);
    ASSERT(add_two_list_group(h));
    char lists[512];
    snprintf(lists, sizeof(lists), "[{\"id\":\"c2c2c2c2\",\"fetchVia\":\"wan\",\"url\":\"%s\"}]", AT("/a"));
    cJSON *out = NULL;
    ASSERT_EQ(200, put_lists(lists, &out));
    ASSERT_EQ(1, lists_n(out));
    cJSON *l0 = list0_of(out);
    ASSERT_STR_EQ("c2c2c2c2", jstr(l0, "id"));
    ASSERT_EQ_FMT(0.0, jnum(l0, "rulesTotal"), "%f");
    ASSERT_EQ_FMT(86400.0, jnum(l0, "interval"), "%f");
    cJSON_Delete(out);
    harness_stop(h);
    PASS();
}

TEST seventeen_lists_in_a_put_are_400(void) {
    harness_t *h = harness_start();
    ASSERT(h != NULL);
    ASSERT(add_two_list_group(h));
    char lists[2048] = "[";
    for (int i = 0; i < 17; i++) {
        char item[96];
        snprintf(item, sizeof(item), "%s{\"fetchVia\":\"wan\",\"url\":\"http://127.0.0.1:1/l%d\"}", i != 0 ? "," : "", i);
        strcat(lists, item);
    }
    strcat(lists, "]");
    cJSON *out = NULL;
    ASSERT_EQ(400, put_lists(lists, &out));
    ASSERT_STR_EQ("a group carries at most 16 lists", jstr(out, "error"));
    cJSON_Delete(out);
    harness_stop(h);
    PASS();
}

TEST a_list_item_must_be_an_object_with_a_valid_id(void) {
    harness_t *h = harness_start();
    ASSERT(h != NULL);
    ASSERT(add_two_list_group(h));
    cJSON *out = NULL;
    ASSERT_EQ(400, put_lists("[\"http://127.0.0.1:1/a\"]", &out));
    ASSERT_STR_EQ("invalid list", jstr(out, "error"));
    cJSON_Delete(out);
    ASSERT_EQ(400, put_lists("[{\"id\":\"xyz\",\"fetchVia\":\"wan\",\"url\":\"http://127.0.0.1:1/a\"}]", &out));
    ASSERT_STR_EQ("invalid list id", jstr(out, "error"));
    cJSON_Delete(out);
    harness_stop(h);
    PASS();
}

typedef struct rule_spec {
    const char *text;
    const char *type;
    bool enable;
} rule_spec_t;

/* A list group with id `id_hex` whose list already holds `rules`, as a sync leaves it. */
static firc_group_t *group_with_rules(const char *id_hex, const rule_spec_t *rules, size_t n) {
    firc_group_t *g = list_group(stub_url("/nolist"), 0);
    if (g == NULL) { return NULL; }
    if (firc_id_parse(id_hex, &g->id) != FIRC_OK) {
        firc_group_free(g);
        return NULL;
    }
    for (size_t i = 0; i < n; i++) {
        if (firc_sub_rules_push(&g->lists[0]->rules, rules[i].text, rules[i].type, rules[i].enable,
                                test_random_id()) != FIRC_OK) {
            firc_group_free(g);
            return NULL;
        }
    }
    return g;
}

typedef struct add_call {
    harness_t *h;
    firc_group_t *g;
    firc_err_t err;
} add_call_t;

static void add_fn(void *arg) {
    add_call_t *a = arg;
    a->err = firc_app_add_group(a->h->app, a->g);
}

/* Calls firc_app_add_group on the loop thread, where every other app writer runs; takes `g`. */
static bool add_on_loop(harness_t *h, firc_group_t *g) {
    if (g == NULL) { return false; }
    add_call_t a = {.h = h, .g = g, .err = FIRC_ERR_STATE};
    return on_loop(h, add_fn, &a) && a.err == FIRC_OK;
}

#define TWO "0a0b0c0d"

static const rule_spec_t two_rules[] = {
    {"a.example.com", "namespace", true},
    {"b.example.com", "namespace", true},
};

static bool add_two_rule_group(harness_t *h) {
    return add_on_loop(h, group_with_rules(TWO, two_rules, 2));
}

/* The id the daemon holds for rule `idx` of group `gid`, read from the page. */
static bool nth_rule_id(const char *gid, int idx, char *out_id, size_t cap) {
    char path[96];
    snprintf(path, sizeof(path), "/api/v1/groups/%s/lists/" L0 "/rules", gid);
    cJSON *out = NULL;
    if (do_request("GET", path, NULL, &out) != 200 || out == NULL) {
        cJSON_Delete(out);
        return false;
    }
    const char *id = jstr(cJSON_GetArrayItem(jobj(out, "rules"), idx), "id");
    bool ok = id != NULL;
    if (ok) { snprintf(out_id, cap, "%s", id); }
    cJSON_Delete(out);
    return ok;
}

#define TWO_RULES "/api/v1/groups/" TWO "/lists/" L0 "/rules"

/* Catches: a preview serialising every parsed rule instead of counts and a bounded sample. */
TEST the_preview_is_counts_and_a_bounded_sample(void) {
    harness_t *h = harness_start();
    ASSERT(h != NULL);
    cJSON *out = NULL;
    char path[256];
    snprintf(path, sizeof(path), "/api/v1/groups/list/preview?url=%s", stub_url("/big"));
    ASSERT_EQ(200, do_request("GET", path, NULL, &out));
    ASSERT_EQ_FMTm("all of them are counted", 540.0, jnum(out, "total"), "%f");
    cJSON *rules = jobj(out, "rules");
    ASSERT(cJSON_IsArray(rules));
    ASSERT_EQ_FMTm("a sample of a hundred is sent", 100, cJSON_GetArraySize(rules), "%d");
    cJSON *by_type = jobj(out, "byType");
    ASSERT(cJSON_IsObject(by_type));
    ASSERT_EQ_FMTm("every name", 500.0, jnum(by_type, "namespace"), "%f");
    ASSERT_EQ_FMTm("every subnet", 40.0, jnum(by_type, "subnet"), "%f");
    cJSON_Delete(out);
    harness_stop(h);
    PASS();
}

/* Catches: dropped lines unreported, so a hosts-format list previews as empty with no reason. */
TEST the_preview_says_how_many_lines_it_could_not_use(void) {
    harness_t *h = harness_start();
    ASSERT(h != NULL);
    cJSON *out = NULL;
    char path[256];
    snprintf(path, sizeof(path), "/api/v1/groups/list/preview?url=%s", stub_url("/junk"));
    ASSERT_EQ(200, do_request("GET", path, NULL, &out));
    ASSERT_EQ_FMTm("the hosts line and the name are rules", 2, cJSON_GetArraySize(jobj(out, "rules")), "%d");
    ASSERT_EQ_FMTm("and the AdBlock line is counted", 1.0, jnum(out, "dropped"), "%f");
    cJSON_Delete(out);
    harness_stop(h);
    PASS();
}

/* Catches: an HTML page previewed as "0 rules" with no reason. */
TEST the_preview_of_an_html_page_says_so(void) {
    harness_t *h = harness_start();
    ASSERT(h != NULL);
    char path[256];
    snprintf(path, sizeof(path), "/api/v1/groups/list/preview?url=%s", stub_url("/html"));
    cJSON *out = NULL;
    ASSERT_EQ(422, do_request("GET", path, NULL, &out));
    ASSERT(strstr(jstr(out, "error"), "raw") != NULL);
    cJSON_Delete(out);
    harness_stop(h);
    PASS();
}

/* Catches: a sing-box preview without the rule spec or the unconstrained count. */
TEST the_preview_of_a_sing_box_list_shows_spec_and_counts(void) {
    harness_t *h = harness_start();
    ASSERT(h != NULL);
    char path[256];
    cJSON *out = NULL;
    snprintf(path, sizeof(path), "/api/v1/groups/list/preview?url=%s", stub_url("/singbox"));
    ASSERT_EQ(200, do_request("GET", path, NULL, &out));
    cJSON *r1 = cJSON_GetArrayItem(jobj(out, "rules"), 1);
    ASSERT_STR_EQ("udp", jstr(r1, "proto"));
    ASSERTm("no ports key when none", cJSON_GetObjectItemCaseSensitive(r1, "ports") == NULL);
    ASSERTm("no proto key on a name", cJSON_GetObjectItemCaseSensitive(cJSON_GetArrayItem(jobj(out, "rules"), 0), "proto") == NULL);
    cJSON_Delete(out);
    snprintf(path, sizeof(path), "/api/v1/groups/list/preview?url=%s", stub_url("/singbox-names"));
    ASSERT_EQ(200, do_request("GET", path, NULL, &out));
    ASSERT_EQ_FMT(1.0, jnum(out, "unconstrained"), "%f");
    cJSON_Delete(out);
    harness_stop(h);
    PASS();
}

TEST the_preview_requires_a_url(void) {
    harness_t *h = harness_start();
    ASSERT(h != NULL);
    ASSERT_EQ(400, do_request("GET", "/api/v1/groups/list/preview", NULL, NULL));
    ASSERT_EQ(400, do_request("GET", "/api/v1/groups/list/preview?url=", NULL, NULL));
    harness_stop(h);
    PASS();
}

TEST the_preview_returns_the_parsed_rules(void) {
    harness_t *h = harness_start();
    ASSERT(h != NULL);
    char path[256];
    snprintf(path, sizeof(path), "/api/v1/groups/list/preview?url=%s", stub_url("/list"));
    cJSON *out = NULL;
    ASSERT_EQ(200, do_request("GET", path, NULL, &out));
    cJSON *rules = jobj(out, "rules");
    ASSERT_EQ(2, cJSON_GetArraySize(rules));
    ASSERT_STR_EQ("one.example", jstr(cJSON_GetArrayItem(rules, 0), "rule"));
    ASSERT_STR_EQ("two.example", jstr(cJSON_GetArrayItem(rules, 1), "rule"));
    cJSON_Delete(out);
    harness_stop(h);
    PASS();
}

#define PREVIEW_MARK 0x40060000u

static int g_preview_marks;
static uint32_t g_preview_mark_seen;
static bool g_preview_routed;
static atomic_int g_preview_fd;

static int record_preview_mark(int fd, int level, int name, const void *val, socklen_t len) {
    if (level == SOL_SOCKET && name == SO_MARK) {
        atomic_store(&g_preview_fd, fd);
        memcpy(&g_preview_mark_seen, val, sizeof(g_preview_mark_seen));
        g_preview_marks++;
        return 0;
    }
    return setsockopt(fd, level, name, val, len);
}

static bool preview_mark(void *ud, firc_id_t id, uint32_t *mark) {
    (void)ud;
    firc_id_t want;
    if (!g_preview_routed || firc_id_parse("0a1b2c3d", &want) != FIRC_OK || !firc_id_equal(id, want)) { return false; }
    *mark = PREVIEW_MARK;
    return true;
}

static int g_preview_resolves;
static bool g_preview_resolve_ok;

static bool preview_resolve(void *ud, firc_id_t id, const char *host, char *addrs, size_t cap) {
    (void)ud;
    firc_id_t want;
    g_preview_resolves++;
    if (!g_preview_resolve_ok || firc_id_parse("0a1b2c3d", &want) != FIRC_OK || !firc_id_equal(id, want) ||
        strcmp(host, "list.firc.invalid") != 0) {
        return false;
    }
    snprintf(addrs, cap, "127.0.0.1");
    return true;
}

static const char *named_url(const char *path) {
    snprintf(g_stub_url, sizeof(g_stub_url), "http://list.firc.invalid:%d%s", STUB_PORT, path);
    return g_stub_url;
}

TEST the_preview_through_a_group_resolves_its_host_through_the_group(void) {
    harness_t *h = harness_start();
    ASSERT(h != NULL);
    ASSERT_EQ(200, do_request("POST", "/api/v1/groups", "{\"id\":\"0a1b2c3d\",\"name\":\"g\",\"interface\":\"eth0\"}", NULL));
    firc_app_set_fetch_mark_for_test(h->app, preview_mark, NULL);
    firc_app_set_host_resolve_for_test(h->app, preview_resolve, NULL);
    firc_sub_fetch_set_setsockopt_for_test(record_preview_mark);
    g_preview_routed = true;
    g_preview_resolve_ok = true;
    g_preview_resolves = 0;
    char path[256];
    snprintf(path, sizeof(path), "/api/v1/groups/list/preview?via=group&url=%s&group=0a1b2c3d", named_url("/list"));
    int via = do_request("GET", path, NULL, NULL);
    int via_resolves = g_preview_resolves;
    g_preview_resolve_ok = false;
    cJSON *out = NULL;
    int refused = do_request("GET", path, NULL, &out);
    g_preview_resolves = 0;
    snprintf(path, sizeof(path), "/api/v1/groups/list/preview?url=http://localhost:%d/list", STUB_PORT);
    int plain = do_request("GET", path, NULL, NULL);
    firc_sub_fetch_set_setsockopt_for_test(NULL);
    ASSERT_EQ(200, via);
    ASSERT_EQ(1, via_resolves);
    ASSERT_EQ(502, refused);
    ASSERT_STR_EQ("the group's DNS did not resolve list.firc.invalid", jstr(out, "error"));
    ASSERT_EQ(200, plain);
    ASSERT_EQ(0, g_preview_resolves);
    cJSON_Delete(out);
    harness_stop(h);
    PASS();
}

typedef struct {
    char path[256];
    int status;
    char error[128];
    _Atomic int done;
} preview_call_t;

static void *preview_call(void *ud) {
    preview_call_t *c = ud;
    cJSON *out = NULL;
    c->status = do_request("GET", c->path, NULL, &out);
    const char *e = out != NULL ? jstr(out, "error") : NULL;
    snprintf(c->error, sizeof c->error, "%s", e != NULL ? e : "");
    cJSON_Delete(out);
    atomic_store(&c->done, 1);
    return NULL;
}

static void republish_fn(void *ud) { firc_app_republish_resolve_routes(ud); }

TEST a_preview_whose_group_stops_being_routed_is_cut(void) {
    harness_t *h = harness_start();
    ASSERT(h != NULL);
    ASSERT_EQ(200, do_request("POST", "/api/v1/groups", "{\"id\":\"0a1b2c3d\",\"name\":\"g\",\"interface\":\"eth0\"}", NULL));
    firc_app_set_fetch_mark_for_test(h->app, preview_mark, NULL);
    firc_sub_fetch_set_setsockopt_for_test(record_preview_mark);
    g_preview_routed = true;
    gate_reset();
    preview_call_t c = {0};
    snprintf(c.path, sizeof c.path, "/api/v1/groups/list/preview?via=group&url=%s&group=0a1b2c3d", stub_url("/gate"));
    pthread_t th;
    ASSERT_EQ(0, pthread_create(&th, NULL, preview_call, &c));
    for (int i = 0; i < 300 && atomic_load(&g_gate_entered) == 0; i++) {
        struct timespec ts = {0, 10 * 1000 * 1000};
        nanosleep(&ts, NULL);
    }
    bool entered = atomic_load(&g_gate_entered) > 0;
    g_preview_routed = false;
    bool posted = on_loop(h, republish_fn, h->app);
    for (int i = 0; i < 300 && !atomic_load(&c.done); i++) {
        struct timespec ts = {0, 10 * 1000 * 1000};
        nanosleep(&ts, NULL);
    }
    bool early = atomic_load(&c.done) != 0;
    atomic_store(&g_gate_open, true);
    pthread_join(th, NULL);
    firc_sub_fetch_set_setsockopt_for_test(NULL);
    ASSERT(entered);
    ASSERT(posted);
    ASSERT(early);
    ASSERT_EQ(502, c.status);
    ASSERT_STR_EQ("the group's interface is not up", c.error);
    harness_stop(h);
    PASS();
}

TEST the_preview_through_a_group_fetches_on_its_mark(void) {
    harness_t *h = harness_start();
    ASSERT(h != NULL);
    ASSERT_EQ(200, do_request("POST", "/api/v1/groups", "{\"id\":\"0a1b2c3d\",\"name\":\"g\",\"interface\":\"eth0\"}", NULL));
    firc_app_set_fetch_mark_for_test(h->app, preview_mark, NULL);
    firc_sub_fetch_set_setsockopt_for_test(record_preview_mark);
    g_preview_routed = true;
    g_preview_marks = 0;
    g_preview_mark_seen = 0;
    char path[256];
    snprintf(path, sizeof(path), "/api/v1/groups/list/preview?via=group&url=%s&group=0a1b2c3d", stub_url("/list"));
    int via = do_request("GET", path, NULL, NULL);
    int via_marks = g_preview_marks;
    uint32_t via_seen = g_preview_mark_seen;
    g_preview_marks = 0;
    snprintf(path, sizeof(path), "/api/v1/groups/list/preview?url=%s", stub_url("/list"));
    int plain = do_request("GET", path, NULL, NULL);
    firc_sub_fetch_set_setsockopt_for_test(NULL);
    ASSERT_EQ(200, via);
    ASSERT(via_marks >= 1);
    ASSERT_EQ_FMT(PREVIEW_MARK, via_seen, "%x");
    ASSERT_EQ(200, plain);
    ASSERT_EQ(0, g_preview_marks);
    harness_stop(h);
    PASS();
}

TEST the_preview_through_a_group_not_routed_fails_without_a_fetch(void) {
    harness_t *h = harness_start();
    ASSERT(h != NULL);
    ASSERT_EQ(200, do_request("POST", "/api/v1/groups", "{\"id\":\"0a1b2c3d\",\"name\":\"g\",\"interface\":\"eth0\"}", NULL));
    firc_app_set_fetch_mark_for_test(h->app, preview_mark, NULL);
    firc_sub_fetch_set_setsockopt_for_test(record_preview_mark);
    g_preview_routed = false;
    g_preview_marks = 0;
    char path[256];
    snprintf(path, sizeof(path), "/api/v1/groups/list/preview?via=group&url=%s&group=0a1b2c3d", stub_url("/list"));
    cJSON *out = NULL;
    int status = do_request("GET", path, NULL, &out);
    firc_sub_fetch_set_setsockopt_for_test(NULL);
    ASSERT_EQ(502, status);
    ASSERT_STR_EQ("the group's interface is not up", jstr(out, "error"));
    ASSERT_EQ(0, g_preview_marks);
    cJSON_Delete(out);
    harness_stop(h);
    PASS();
}

TEST the_preview_refuses_a_group_it_cannot_fetch_through(void) {
    harness_t *h = harness_start();
    ASSERT(h != NULL);
    ASSERT_EQ(200, do_request("POST", "/api/v1/groups", "{\"id\":\"0a1b2c3e\",\"name\":\"b\",\"interface\":\"block\"}", NULL));
    ASSERT_EQ(200, do_request("POST", "/api/v1/groups",
                              "{\"id\":\"0a1b2c3f\",\"name\":\"d\",\"interface\":\"dns\",\"resolve\":{\"server\":\"9.9.9.9\"}}",
                              NULL));
    char path[256];
    snprintf(path, sizeof(path), "/api/v1/groups/list/preview?via=group&url=%s&group=0a1b2c3e", stub_url("/list"));
    ASSERT_EQ(400, do_request("GET", path, NULL, NULL));
    snprintf(path, sizeof(path), "/api/v1/groups/list/preview?via=group&url=%s&group=0a1b2c3f", stub_url("/list"));
    ASSERT_EQ(400, do_request("GET", path, NULL, NULL));
    snprintf(path, sizeof(path), "/api/v1/groups/list/preview?via=group&url=%s&group=0f0f0f0f", stub_url("/list"));
    ASSERT_EQ(404, do_request("GET", path, NULL, NULL));
    snprintf(path, sizeof(path), "/api/v1/groups/list/preview?via=group&url=%s&group=nothex", stub_url("/list"));
    ASSERT_EQ(400, do_request("GET", path, NULL, NULL));
    harness_stop(h);
    PASS();
}

TEST the_preview_refuses_a_hosts_group(void) {
    harness_t *h = harness_start();
    ASSERT(h != NULL);
    ASSERT_EQ(200, do_request("POST", "/api/v1/groups", "{\"id\":\"0a1b2c40\",\"name\":\"h\",\"interface\":\"hosts\"}", NULL));
    char path[256];
    snprintf(path, sizeof(path), "/api/v1/groups/list/preview?via=group&url=%s&group=0a1b2c40", stub_url("/list"));
    cJSON *out = NULL;
    int status = do_request("GET", path, NULL, &out);
    ASSERT_EQ(400, status);
    ASSERT_STR_EQ("a block, dns or hosts group downloads no list through itself", jstr(out, "error"));
    cJSON_Delete(out);
    harness_stop(h);
    PASS();
}

TEST the_preview_fetch_failure_is_502(void) {
    harness_t *h = harness_start();
    ASSERT(h != NULL);
    char path[256];
    snprintf(path, sizeof(path), "/api/v1/groups/list/preview?url=%s", stub_url("/404"));
    ASSERT_EQ(502, do_request("GET", path, NULL, NULL));
    harness_stop(h);
    PASS();
}

/* Catches: the preview answering a generic text instead of why the fetch failed. */
TEST the_preview_fetch_failure_says_why(void) {
    harness_t *h = harness_start();
    ASSERT(h != NULL);
    char path[256];
    snprintf(path, sizeof(path), "/api/v1/groups/list/preview?url=%s", stub_url("/404"));
    cJSON *out = NULL;
    ASSERT_EQ(502, do_request("GET", path, NULL, &out));
    ASSERT(out != NULL);
    const cJSON *err = cJSON_GetObjectItemCaseSensitive(out, "error");
    ASSERT(cJSON_IsString(err));
    ASSERT_STR_EQ("the server answered 404", err->valuestring);
    cJSON_Delete(out);
    harness_stop(h);
    PASS();
}

static int64_t mono_ms(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (int64_t)ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
}

static void ms_sleep(int ms) {
    struct timespec ts = {.tv_sec = ms / 1000, .tv_nsec = (long)(ms % 1000) * 1000 * 1000};
    nanosleep(&ts, NULL);
}

static int preview_open(const char *list_path) {
    char path[256];
    snprintf(path, sizeof(path), "/api/v1/groups/list/preview?url=%s", stub_url(list_path));
    return stream_open(path);
}

typedef struct preview_count {
    harness_t *h;
    size_t n;
} preview_count_t;

static void read_preview_count(void *arg) {
    preview_count_t *c = arg;
    c->n = c->h->ctx.n_previews;
}

/* Polls until the daemon holds `want` previews; false after `budget_ms` or if the loop is blocked. */
static bool wait_previews(harness_t *h, size_t want, int budget_ms) {
    int64_t end = mono_ms() + budget_ms;
    do {
        preview_count_t c = {.h = h, .n = (size_t)-1};
        if (!on_loop(h, read_preview_count, &c)) { return false; }
        if (c.n == want) { return true; }
        ms_sleep(10);
    } while (mono_ms() < end);
    return false;
}

static bool wait_gate_entered(int want, int budget_ms) {
    for (int waited = 0; waited < budget_ms; waited += 10) {
        if (atomic_load(&g_gate_entered) >= want) { return true; }
        ms_sleep(10);
    }
    return false;
}

/* Catches: the preview fetch running on the HTTP handler, which blocks DNS on the shared loop. */
TEST a_preview_in_flight_leaves_the_loop_serving(void) {
    gate_reset();
    harness_t *h = harness_start();
    ASSERT(h != NULL);
    int fd = preview_open("/gate");
    ASSERT(fd >= 0);
    ASSERTm("the stub has the preview's fetch", wait_gate_entered(1, 2000));

    int64_t t0 = mono_ms();
    ASSERT_EQ_FMTm("another request is answered meanwhile", 200,
                   do_request("GET", "/api/v1/groups", NULL, NULL), "%d");
    ASSERTm("and promptly", mono_ms() - t0 < 1000);

    atomic_store(&g_gate_open, true);
    char resp[8192];
    ASSERT(recv_response(fd, resp, sizeof(resp)) > 0);
    close(fd);
    ASSERT_EQ(200, status_code_of(resp));
    cJSON *out = cJSON_Parse(body_of(resp));
    ASSERT(out != NULL);
    ASSERT_EQ_FMT(2.0, jnum(out, "total"), "%f");
    ASSERT_EQ_FMT(0.0, jnum(out, "dropped"), "%f");
    cJSON *rules = jobj(out, "rules");
    ASSERT_EQ(2, cJSON_GetArraySize(rules));
    ASSERT_STR_EQ("one.example", jstr(cJSON_GetArrayItem(rules, 0), "rule"));
    ASSERT_STR_EQ("two.example", jstr(cJSON_GetArrayItem(rules, 1), "rule"));
    ASSERT_EQ_FMT(2.0, jnum(jobj(out, "byType"), "namespace"), "%f");
    cJSON_Delete(out);
    ASSERTm("the slot is given back", wait_previews(h, 0, 2000));
    harness_stop(h);
    PASS();
}

/* Catches: a preview result written to a closed connection, or its slot held until the fetch ends. */
TEST a_client_that_leaves_mid_preview_is_forgotten(void) {
    gate_reset();
    harness_t *h = harness_start();
    ASSERT(h != NULL);
    int fd = preview_open("/gate");
    ASSERT(fd >= 0);
    ASSERTm("the stub has the preview's fetch", wait_gate_entered(1, 2000));
    close(fd);

    ASSERT_EQ_FMTm("the loop answers after the client left", 200,
                   do_request("GET", "/api/v1/groups", NULL, NULL), "%d");
    ASSERTm("the preview ends with the stub still holding its list", wait_previews(h, 0, 4000));
    atomic_store(&g_gate_open, true);
    harness_stop(h);
    PASS();
}

/* Catches: no bound on previews in flight, or a bound that never gives its slots back. */
TEST previews_past_two_at_once_are_503(void) {
    gate_reset();
    harness_t *h = harness_start();
    ASSERT(h != NULL);
    int a = preview_open("/gate");
    int b = preview_open("/gate");
    ASSERT(a >= 0 && b >= 0);
    ASSERTm("two previews in flight", wait_previews(h, 2, 2000));

    char path[256];
    snprintf(path, sizeof(path), "/api/v1/groups/list/preview?url=%s", stub_url("/list"));
    cJSON *out = NULL;
    ASSERT_EQ_FMTm("the third is refused", 503, do_request("GET", path, NULL, &out), "%d");
    ASSERT_STR_EQ("too many list previews at once", jstr(out, "error"));
    cJSON_Delete(out);

    atomic_store(&g_gate_open, true);
    char resp[8192];
    ASSERT(recv_response(a, resp, sizeof(resp)) > 0);
    ASSERT_EQ(200, status_code_of(resp));
    ASSERT(recv_response(b, resp, sizeof(resp)) > 0);
    ASSERT_EQ(200, status_code_of(resp));
    close(a);
    close(b);
    ASSERT(wait_previews(h, 0, 2000));
    ASSERT_EQ_FMTm("the slots came back", 200, do_request("GET", path, NULL, NULL), "%d");
    harness_stop(h);
    PASS();
}

#define BLACKHOLE_PORT 18094
TEST a_preview_in_flight_at_shutdown_is_ended(void) {
    int hole = socket(AF_INET, SOCK_STREAM, 0);
    ASSERT(hole >= 0);
    int one = 1;
    setsockopt(hole, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
    struct sockaddr_in sa = {.sin_family = AF_INET, .sin_port = htons(BLACKHOLE_PORT)};
    inet_pton(AF_INET, "127.0.0.1", &sa.sin_addr);
    ASSERT_EQ(0, bind(hole, (struct sockaddr *)&sa, sizeof(sa)));
    ASSERT_EQ(0, listen(hole, 4));

    harness_t *h = harness_start();
    ASSERT(h != NULL);
    char path[256];
    snprintf(path, sizeof(path), "/api/v1/groups/list/preview?url=http://127.0.0.1:%d/list",
             BLACKHOLE_PORT);
    int fd = stream_open(path);
    ASSERT(fd >= 0);
    ASSERTm("the preview is in flight", wait_previews(h, 1, 2000));

    int64_t t0 = mono_ms();
    harness_stop(h);
    int64_t took = mono_ms() - t0;
    close(hole);
    char buf[64];
    struct timeval tv = {2, 0};
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    ssize_t n = recv(fd, buf, sizeof(buf), 0);
    close(fd);
    ASSERT_EQ_FMTm("the client sees the connection end", (ssize_t)0, n, "%zd");
    ASSERT_LTm("the stop did not wait out the fetch", took, (int64_t)5000);
    PASS();
}

static firc_app_via_route_t g_via_route;
static size_t g_via_n;

static void set_via_fn(void *ud) { firc_app_set_via_routes(ud, &g_via_route, g_via_n); }

static bool via_route_set(harness_t *h, const char *target, uint32_t mark, bool up, const char *why) {
    memset(&g_via_route, 0, sizeof g_via_route);
    snprintf(g_via_route.target, sizeof g_via_route.target, "%s", target);
    g_via_route.mark = mark;
    g_via_route.up = up;
    snprintf(g_via_route.why, sizeof g_via_route.why, "%s", why);
    g_via_n = 1;
    return on_loop(h, set_via_fn, h->app);
}

static atomic_int g_preview_idles;
static atomic_bool g_idle_after_close;

static void count_preview_idle(void *ud) {
    (void)ud;
    atomic_store(&g_idle_after_close, fcntl(atomic_load(&g_preview_fd), F_GETFD) == -1);
    atomic_fetch_add(&g_preview_idles, 1);
}

typedef struct holds_probe {
    harness_t *h;
    bool bare;
    bool other;
    bool handled;
} holds_probe_t;

static void read_holds(void *arg) {
    holds_probe_t *p = arg;
    p->bare = firc_groups_preview_holds(&p->h->ctx, 0x00110000u);
    p->other = firc_groups_preview_holds(&p->h->ctx, 0x00120000u);
    p->handled = firc_groups_preview_holds(&p->h->ctx, 0x40110000u);
}

TEST a_preview_through_an_unsaved_target_answers_save_first(void) {
    harness_t *h = harness_start();
    ASSERT(h != NULL);
    firc_sub_fetch_set_setsockopt_for_test(record_preview_mark);
    g_preview_marks = 0;
    char path[256];
    snprintf(path, sizeof(path), "/api/v1/groups/list/preview?via=tunnel1&url=%s", stub_url("/list"));
    cJSON *tun = NULL;
    int tun_status = do_request("GET", path, NULL, &tun);
    snprintf(path, sizeof(path), "/api/v1/groups/list/preview?via=iface:eth3&url=%s", stub_url("/list"));
    cJSON *ifc = NULL;
    int ifc_status = do_request("GET", path, NULL, &ifc);
    firc_sub_fetch_set_setsockopt_for_test(NULL);
    ASSERT_EQ(409, tun_status);
    ASSERT_STR_EQ("save to check through this route", jstr(tun, "error"));
    ASSERT_EQ(409, ifc_status);
    ASSERT_STR_EQ("save to check through this route", jstr(ifc, "error"));
    ASSERT_EQ(0, g_preview_marks);
    cJSON_Delete(tun);
    cJSON_Delete(ifc);
    harness_stop(h);
    PASS();
}

TEST a_preview_through_a_down_route_answers_its_reason(void) {
    harness_t *h = harness_start();
    ASSERT(h != NULL);
    ASSERT(via_route_set(h, "tunnel1", 0x00110000u, false, "tunnel tunnel1 is not running"));
    firc_sub_fetch_set_setsockopt_for_test(record_preview_mark);
    g_preview_marks = 0;
    char path[256];
    snprintf(path, sizeof(path), "/api/v1/groups/list/preview?via=tunnel1&url=%s", stub_url("/list"));
    cJSON *out = NULL;
    int status = do_request("GET", path, NULL, &out);
    firc_sub_fetch_set_setsockopt_for_test(NULL);
    ASSERT_EQ(502, status);
    ASSERT_STR_EQ("tunnel tunnel1 is not running", jstr(out, "error"));
    ASSERT_EQ(0, g_preview_marks);
    cJSON_Delete(out);
    harness_stop(h);
    PASS();
}

TEST a_preview_through_an_up_route_fetches_on_its_mark(void) {
    harness_t *h = harness_start();
    ASSERT(h != NULL);
    ASSERT(via_route_set(h, "iface:eth3", 0x00110000u, true, ""));
    firc_sub_fetch_set_setsockopt_for_test(record_preview_mark);
    g_preview_marks = 0;
    g_preview_mark_seen = 0;
    char path[256];
    snprintf(path, sizeof(path), "/api/v1/groups/list/preview?via=iface:eth3&url=%s", stub_url("/list"));
    cJSON *out = NULL;
    int status = do_request("GET", path, NULL, &out);
    int marks = g_preview_marks;
    uint32_t seen = g_preview_mark_seen;
    firc_sub_fetch_set_setsockopt_for_test(NULL);
    ASSERT_EQ(200, status);
    ASSERT_EQ(2, cJSON_GetArraySize(jobj(out, "rules")));
    ASSERT(marks >= 1);
    ASSERT_EQ_FMT(0x40110000u, seen, "%x");
    cJSON_Delete(out);
    harness_stop(h);
    PASS();
}

static char g_via_resolve_target[32];
static uint32_t g_via_resolve_mark;
static int g_via_resolves;

static bool via_resolve_seam(void *ud, const char *target, uint32_t mark, const char *host, char *addrs, size_t cap) {
    (void)ud;
    g_via_resolves++;
    snprintf(g_via_resolve_target, sizeof g_via_resolve_target, "%s", target);
    g_via_resolve_mark = mark;
    if (strcmp(host, "list.firc.invalid") != 0) { return false; }
    snprintf(addrs, cap, "127.0.0.1");
    return true;
}

TEST a_preview_through_a_route_resolves_its_host_on_the_route(void) {
    harness_t *h = harness_start();
    ASSERT(h != NULL);
    ASSERT(via_route_set(h, "tunnel1", 0x00110000u, true, ""));
    firc_app_set_via_resolve_for_test(h->app, via_resolve_seam, NULL);
    firc_sub_fetch_set_setsockopt_for_test(record_preview_mark);
    g_via_resolves = 0;
    g_via_resolve_target[0] = '\0';
    g_via_resolve_mark = 0;
    char path[256];
    snprintf(path, sizeof(path), "/api/v1/groups/list/preview?via=tunnel1&url=%s", named_url("/list"));
    cJSON *out = NULL;
    int status = do_request("GET", path, NULL, &out);
    firc_sub_fetch_set_setsockopt_for_test(NULL);
    ASSERT_EQ(200, status);
    ASSERT_EQ(2, cJSON_GetArraySize(jobj(out, "rules")));
    ASSERT(g_via_resolves >= 1);
    ASSERT_STR_EQ("tunnel1", g_via_resolve_target);
    ASSERT_EQ_FMT(0x40110000u, g_via_resolve_mark, "%x");
    cJSON_Delete(out);
    harness_stop(h);
    PASS();
}

TEST a_target_preview_past_two_at_once_is_503_and_holds_nothing(void) {
    gate_reset();
    harness_t *h = harness_start();
    ASSERT(h != NULL);
    ASSERT(via_route_set(h, "tunnel1", 0x00110000u, true, ""));
    int a = preview_open("/gate");
    int b = preview_open("/gate");
    ASSERT(a >= 0 && b >= 0);
    bool two = wait_previews(h, 2, 2000);
    firc_sub_fetch_set_setsockopt_for_test(record_preview_mark);
    g_preview_marks = 0;
    char path[256];
    snprintf(path, sizeof(path), "/api/v1/groups/list/preview?via=tunnel1&url=%s", stub_url("/list"));
    cJSON *out = NULL;
    int status = do_request("GET", path, NULL, &out);
    holds_probe_t during = {.h = h};
    bool probed = on_loop(h, read_holds, &during);
    firc_sub_fetch_set_setsockopt_for_test(NULL);
    atomic_store(&g_gate_open, true);
    char resp[8192];
    (void)recv_response(a, resp, sizeof(resp));
    (void)recv_response(b, resp, sizeof(resp));
    close(a);
    close(b);
    ASSERT(two);
    ASSERT(probed);
    ASSERT_EQ(503, status);
    ASSERT_STR_EQ("too many list previews at once", jstr(out, "error"));
    ASSERT_FALSE(during.bare);
    ASSERT_EQ(0, g_preview_marks);
    cJSON_Delete(out);
    ASSERT(wait_previews(h, 0, 3000));
    harness_stop(h);
    PASS();
}

TEST a_preview_through_a_route_resolves_by_the_routes_dns(void) {
    harness_t *h = harness_start();
    ASSERT(h != NULL);
    ASSERT(via_route_set(h, "tunnel1", 0x00110000u, true, ""));
    firc_app_set_host_resolve_for_test(h->app, preview_resolve, NULL);
    g_preview_resolve_ok = true;
    g_preview_resolves = 0;
    char path[256];
    snprintf(path, sizeof(path), "/api/v1/groups/list/preview?via=tunnel1&url=%s", named_url("/list"));
    cJSON *out = NULL;
    int status = do_request("GET", path, NULL, &out);
    ASSERT_EQ(502, status);
    ASSERT_STR_EQ("the route's DNS did not resolve list.firc.invalid", jstr(out, "error"));
    ASSERT_EQ(0, g_preview_resolves);
    cJSON_Delete(out);
    harness_stop(h);
    PASS();
}

TEST a_preview_holding_a_mark_is_busy(void) {
    gate_reset();
    harness_t *h = harness_start();
    ASSERT(h != NULL);
    firc_sub_fetch_set_setsockopt_for_test(record_preview_mark);
    ASSERT(via_route_set(h, "tunnel1", 0x00110000u, true, ""));
    h->ctx.via_idle = count_preview_idle;
    atomic_store(&g_preview_idles, 0);
    holds_probe_t before = {.h = h};
    ASSERT(on_loop(h, read_holds, &before));
    preview_call_t c = {0};
    snprintf(c.path, sizeof c.path, "/api/v1/groups/list/preview?via=tunnel1&url=%s", stub_url("/gate"));
    pthread_t th;
    ASSERT_EQ(0, pthread_create(&th, NULL, preview_call, &c));
    bool entered = wait_gate_entered(1, 3000);
    holds_probe_t during = {.h = h};
    bool probed = on_loop(h, read_holds, &during);
    int idles_during = atomic_load(&g_preview_idles);
    atomic_store(&g_gate_open, true);
    pthread_join(th, NULL);
    firc_sub_fetch_set_setsockopt_for_test(NULL);
    bool ended = wait_previews(h, 0, 3000);
    holds_probe_t after = {.h = h};
    ASSERT(on_loop(h, read_holds, &after));
    ASSERT(entered);
    ASSERT(probed);
    ASSERT_EQ(200, c.status);
    ASSERT(ended);
    ASSERT_FALSE(before.bare);
    ASSERT(during.bare);
    ASSERT_FALSE(during.other);
    ASSERT_FALSE(during.handled);
    ASSERT_EQ(0, idles_during);
    ASSERT_FALSE(after.bare);
    ASSERT_EQ(1, atomic_load(&g_preview_idles));
    harness_stop(h);
    PASS();
}

typedef struct group_holds {
    harness_t *h;
    bool bare;
    bool handled;
} group_holds_t;

static void read_group_holds(void *arg) {
    group_holds_t *p = arg;
    p->bare = firc_groups_preview_holds(&p->h->ctx, 0x00060000u);
    p->handled = firc_groups_preview_holds(&p->h->ctx, PREVIEW_MARK);
}

TEST a_group_preview_holds_no_route(void) {
    gate_reset();
    harness_t *h = harness_start();
    ASSERT(h != NULL);
    firc_sub_fetch_set_setsockopt_for_test(record_preview_mark);
    ASSERT_EQ(200, do_request("POST", "/api/v1/groups", "{\"id\":\"0a1b2c3d\",\"name\":\"g\",\"interface\":\"eth0\"}", NULL));
    firc_app_set_fetch_mark_for_test(h->app, preview_mark, NULL);
    g_preview_routed = true;
    h->ctx.via_idle = count_preview_idle;
    atomic_store(&g_preview_idles, 0);
    preview_call_t c = {0};
    snprintf(c.path, sizeof c.path, "/api/v1/groups/list/preview?via=group&url=%s&group=0a1b2c3d", stub_url("/gate"));
    pthread_t th;
    ASSERT_EQ(0, pthread_create(&th, NULL, preview_call, &c));
    bool entered = wait_gate_entered(1, 3000);
    group_holds_t during = {.h = h};
    bool probed = on_loop(h, read_group_holds, &during);
    atomic_store(&g_gate_open, true);
    pthread_join(th, NULL);
    firc_sub_fetch_set_setsockopt_for_test(NULL);
    bool ended = wait_previews(h, 0, 3000);
    ASSERT(entered);
    ASSERT(probed);
    ASSERT(ended);
    ASSERT_EQ(200, c.status);
    ASSERT_FALSE(during.bare);
    ASSERT_FALSE(during.handled);
    ASSERT_EQ(0, atomic_load(&g_preview_idles));
    harness_stop(h);
    PASS();
}

static void cut_previews_fn(void *ud) { firc_groups_cut_target_previews(ud); }

TEST the_cut_ends_a_target_preview_and_drops_its_hold(void) {
    gate_reset();
    harness_t *h = harness_start();
    ASSERT(h != NULL);
    firc_sub_fetch_set_setsockopt_for_test(record_preview_mark);
    ASSERT(via_route_set(h, "tunnel1", 0x00110000u, true, ""));
    h->ctx.via_idle = count_preview_idle;
    atomic_store(&g_preview_idles, 0);
    atomic_store(&g_idle_after_close, false);
    atomic_store(&g_preview_fd, -1);
    preview_call_t c = {0};
    snprintf(c.path, sizeof c.path, "/api/v1/groups/list/preview?via=tunnel1&url=%s", stub_url("/gate"));
    pthread_t th;
    ASSERT_EQ(0, pthread_create(&th, NULL, preview_call, &c));
    bool entered = wait_gate_entered(1, 3000);
    int64_t t0 = mono_ms();
    bool cut = on_loop(h, cut_previews_fn, &h->ctx);
    int64_t took = mono_ms() - t0;
    holds_probe_t after = {.h = h};
    bool probed = on_loop(h, read_holds, &after);
    bool gone = wait_previews(h, 0, 100);
    int idles = atomic_load(&g_preview_idles);
    atomic_store(&g_gate_open, true);
    pthread_join(th, NULL);
    firc_sub_fetch_set_setsockopt_for_test(NULL);
    ASSERT(entered);
    ASSERT(cut);
    ASSERT(probed);
    ASSERT(gone);
    ASSERT_FALSE(after.bare);
    ASSERT_EQ(1, idles);
    ASSERT(atomic_load(&g_preview_fd) >= 0);
    ASSERTm("the hold is dropped only after the fetch ended", atomic_load(&g_idle_after_close));
    ASSERT_LTm("the cut did not wait out the fetch", took, (int64_t)3000);
    ASSERT(c.status != 200);
    ASSERT(on_loop(h, NULL, NULL));
    ASSERT_EQ(1, atomic_load(&g_preview_idles));
    harness_stop(h);
    PASS();
}

TEST after_the_cut_no_target_preview_starts(void) {
    harness_t *h = harness_start();
    ASSERT(h != NULL);
    ASSERT(via_route_set(h, "tunnel1", 0x00110000u, true, ""));
    ASSERT(on_loop(h, cut_previews_fn, &h->ctx));
    firc_sub_fetch_set_setsockopt_for_test(record_preview_mark);
    g_preview_marks = 0;
    char path[256];
    snprintf(path, sizeof(path), "/api/v1/groups/list/preview?via=tunnel1&url=%s", stub_url("/list"));
    cJSON *out = NULL;
    int target = do_request("GET", path, NULL, &out);
    int target_marks = g_preview_marks;
    snprintf(path, sizeof(path), "/api/v1/groups/list/preview?via=wan&url=%s", stub_url("/list"));
    int wan = do_request("GET", path, NULL, NULL);
    firc_sub_fetch_set_setsockopt_for_test(NULL);
    ASSERT_EQ(503, target);
    ASSERT_STR_EQ("fetch routes are closing", jstr(out, "error"));
    ASSERT_EQ(0, target_marks);
    ASSERT_EQ(200, wan);
    cJSON_Delete(out);
    harness_stop(h);
    PASS();
}

TEST after_the_cut_a_stray_group_is_still_a_syntax_error(void) {
    harness_t *h = harness_start();
    ASSERT(h != NULL);
    ASSERT(via_route_set(h, "tunnel1", 0x00110000u, true, ""));
    ASSERT(on_loop(h, cut_previews_fn, &h->ctx));
    char path[320];
    snprintf(path, sizeof(path), "/api/v1/groups/list/preview?via=tunnel1&group=01020304&url=%s", stub_url("/list"));
    cJSON *out = NULL;
    int status = do_request("GET", path, NULL, &out);
    ASSERT_EQ(400, status);
    ASSERT_STR_EQ("group is only for fetchVia group", jstr(out, "error"));
    cJSON_Delete(out);
    harness_stop(h);
    PASS();
}

TEST the_cut_leaves_a_group_preview_running(void) {
    gate_reset();
    harness_t *h = harness_start();
    ASSERT(h != NULL);
    firc_sub_fetch_set_setsockopt_for_test(record_preview_mark);
    ASSERT_EQ(200, do_request("POST", "/api/v1/groups", "{\"id\":\"0a1b2c3d\",\"name\":\"g\",\"interface\":\"eth0\"}", NULL));
    firc_app_set_fetch_mark_for_test(h->app, preview_mark, NULL);
    g_preview_routed = true;
    preview_call_t c = {0};
    snprintf(c.path, sizeof c.path, "/api/v1/groups/list/preview?via=group&url=%s&group=0a1b2c3d", stub_url("/gate"));
    pthread_t th;
    ASSERT_EQ(0, pthread_create(&th, NULL, preview_call, &c));
    bool entered = wait_gate_entered(1, 3000);
    bool cut = on_loop(h, cut_previews_fn, &h->ctx);
    bool kept = wait_previews(h, 1, 100);
    atomic_store(&g_gate_open, true);
    pthread_join(th, NULL);
    firc_sub_fetch_set_setsockopt_for_test(NULL);
    ASSERT(entered);
    ASSERT(cut);
    ASSERT(kept);
    ASSERT_EQ(200, c.status);
    harness_stop(h);
    PASS();
}

TEST the_preview_refuses_a_bad_via(void) {
    harness_t *h = harness_start();
    ASSERT(h != NULL);
    char path[256];
    cJSON *bad = NULL;
    snprintf(path, sizeof(path), "/api/v1/groups/list/preview?via=Group&url=%s", stub_url("/list"));
    int bad_status = do_request("GET", path, NULL, &bad);
    cJSON *bare = NULL;
    snprintf(path, sizeof(path), "/api/v1/groups/list/preview?via=group&url=%s", stub_url("/list"));
    int bare_status = do_request("GET", path, NULL, &bare);
    cJSON *stray = NULL;
    snprintf(path, sizeof(path), "/api/v1/groups/list/preview?url=%s&group=0a1b2c3d", stub_url("/list"));
    int stray_status = do_request("GET", path, NULL, &stray);
    cJSON *wan = NULL;
    snprintf(path, sizeof(path), "/api/v1/groups/list/preview?via=wan&url=%s&group=0a1b2c3d", stub_url("/list"));
    int wan_status = do_request("GET", path, NULL, &wan);
    snprintf(path, sizeof(path), "/api/v1/groups/list/preview?via=wan&url=%s", stub_url("/list"));
    int plain = do_request("GET", path, NULL, NULL);
    ASSERT_EQ(400, bad_status);
    ASSERT_STR_EQ("fetchVia must be wan, group, a tunnel id or iface:<name>", jstr(bad, "error"));
    ASSERT_EQ(400, bare_status);
    ASSERT_STR_EQ("group is required for fetchVia group", jstr(bare, "error"));
    ASSERT_EQ(400, stray_status);
    ASSERT_STR_EQ("group is only for fetchVia group", jstr(stray, "error"));
    ASSERT_EQ(400, wan_status);
    ASSERT_STR_EQ("group is only for fetchVia group", jstr(wan, "error"));
    ASSERT_EQ(200, plain);
    cJSON_Delete(bad);
    cJSON_Delete(bare);
    cJSON_Delete(stray);
    cJSON_Delete(wan);
    harness_stop(h);
    PASS();
}

#define CATALOG_PATH "/api/v1/groups/list/catalog"
#define CATALOG_FRESH_MS ((uint64_t)6 * 3600 * 1000)

static atomic_uint_fast64_t g_catalog_now;
static uint64_t catalog_fake_now(void) { return (uint64_t)atomic_load(&g_catalog_now); }

static char g_catalog_url[128];

static void catalog_set_url(void *arg) {
    harness_t *h = arg;
    h->ctx.catalog_url = g_catalog_url;
    h->ctx.catalog_now_ms = catalog_fake_now;
}

static bool catalog_use(harness_t *h, const char *url) {
    snprintf(g_catalog_url, sizeof(g_catalog_url), "%s", url);
    return on_loop(h, catalog_set_url, h);
}

static harness_t *catalog_harness(const char *path) {
    atomic_store(&g_catalog_hits, 0);
    atomic_store(&g_provider_hits, 0);
    files_reset();
    atomic_store(&g_catalog_now, (uint64_t)1000000);
    harness_t *h = harness_start();
    if (h != NULL && !catalog_use(h, stub_url(path))) { return NULL; }
    return h;
}

static void catalog_advance(uint64_t ms) { atomic_fetch_add(&g_catalog_now, ms); }

static cJSON *catalog_names(cJSON *out, int source) {
    return jobj(cJSON_GetArrayItem(jobj(out, "sources"), source), "names");
}

/* Catches: the provider list of the index lost on the way to the WebUI. */
TEST catalog_passes_its_providers_on(void) {
    harness_t *h = catalog_harness("/catalog");
    ASSERT(h != NULL);
    cJSON *out = NULL;
    ASSERT_EQ(200, do_request("GET", CATALOG_PATH, NULL, &out));
    cJSON *ps = jobj(out, "providers");
    ASSERT_EQ(3, cJSON_GetArraySize(ps));
    ASSERT_STR_EQ("Demo", jstr(cJSON_GetArrayItem(ps, 1), "name"));
    cJSON_Delete(out);
    harness_stop(h);
    PASS();
}

/* Catches: a provider file looked for elsewhere, refetched every time, or sharing the index's copy. */
TEST provider_catalog_is_fetched_beside_the_index_and_kept_apart(void) {
    harness_t *h = catalog_harness("/catalog");
    ASSERT(h != NULL);
    cJSON *out = NULL;
    ASSERT_EQ(200, do_request("GET", CATALOG_PATH "?provider=demo", NULL, &out));
    ASSERT_STR_EQ("2026-11-27T00:00:00Z", jstr(out, "generated"));
    ASSERT(cJSON_IsFalse(jobj(out, "stale")));
    ASSERT_STR_EQ("demo-geoip", jstr(cJSON_GetArrayItem(jobj(out, "sources"), 0), "id"));
    ASSERTm("a provider's file names no providers", jobj(out, "providers") == NULL);
    cJSON_Delete(out);
    ASSERT_EQ(200, do_request("GET", CATALOG_PATH "?provider=demo", NULL, NULL));
    ASSERT_EQ(1, atomic_load(&g_provider_hits));
    ASSERT_EQ(1, atomic_load(&g_catalog_hits));
    out = NULL;
    ASSERT_EQ(200, do_request("GET", CATALOG_PATH, NULL, &out));
    ASSERT_STR_EQ("sagernet", jstr(cJSON_GetArrayItem(jobj(out, "sources"), 0), "id"));
    cJSON_Delete(out);
    ASSERT_EQ(1, atomic_load(&g_catalog_hits));
    catalog_advance(CATALOG_FRESH_MS);
    ASSERT_EQ(200, do_request("GET", CATALOG_PATH "?provider=demo", NULL, NULL));
    ASSERT_EQ(2, atomic_load(&g_provider_hits));
    harness_stop(h);
    PASS();
}

/* Catches: a provider id used as a path without the id check. */
TEST provider_catalog_refuses_a_bad_id(void) {
    harness_t *h = catalog_harness("/catalog");
    ASSERT(h != NULL);
    const char *bad[] = {"", "Demo", "..%2Fx", "a.b", "a%2Fb"};
    for (size_t i = 0; i < sizeof bad / sizeof bad[0]; i++) {
        char path[128];
        snprintf(path, sizeof path, CATALOG_PATH "?provider=%s", bad[i]);
        cJSON *out = NULL;
        ASSERT_EQ(400, do_request("GET", path, NULL, &out));
        ASSERT_STR_EQ("provider is not a catalog id", jstr(out, "error"));
        cJSON_Delete(out);
    }
    ASSERT_EQ(0, atomic_load(&g_catalog_hits));
    ASSERT_EQ(0, atomic_load(&g_provider_hits));
    harness_stop(h);
    PASS();
}

/* Catches: a provider's file passing off sources under another provider's id. */
TEST provider_catalog_refuses_another_providers_sources(void) {
    harness_t *h = catalog_harness("/catalog");
    ASSERT(h != NULL);
    cJSON *out = NULL;
    ASSERT_EQ(502, do_request("GET", CATALOG_PATH "?provider=spoof", NULL, &out));
    ASSERT_STR_EQ("catalog refused: source sagernet is not one of spoof", jstr(out, "error"));
    cJSON_Delete(out);
    harness_stop(h);
    PASS();
}

/* Catches: an id the index does not advertise, or a built-in one, fetched as a provider file. */
TEST provider_catalog_requires_an_index_entry(void) {
    harness_t *h = catalog_harness("/catalog");
    ASSERT(h != NULL);
    cJSON *out = NULL;
    ASSERT_EQ(404, do_request("GET", CATALOG_PATH "?provider=unknown", NULL, &out));
    ASSERT_STR_EQ("provider is not in the catalog", jstr(out, "error"));
    cJSON_Delete(out);
    ASSERT_EQ(404, do_request("GET", CATALOG_PATH "?provider=sagernet", NULL, NULL));
    ASSERT_EQ(1, atomic_load(&g_catalog_hits));
    ASSERT_EQ(0, atomic_load(&g_provider_hits));
    ASSERT_EQ(200, do_request("GET", CATALOG_PATH "?provider=demo", NULL, NULL));
    ASSERT_EQ(1, atomic_load(&g_provider_hits));
    harness_stop(h);
    PASS();
}

static int file_hits(int n) { return atomic_load(&g_file_hits[n]); }

static int get_provider(int n) {
    char path[128];
    snprintf(path, sizeof path, CATALOG_PATH "?provider=p%d", n);
    return do_request("GET", path, NULL, NULL);
}

static int open_provider(int n) {
    char path[128];
    snprintf(path, sizeof path, CATALOG_PATH "?provider=p%d", n);
    return stream_open(path);
}

/* Catches: a fifth provider refused while a slot is idle, more than four kept, or a slot other than the least recently used reclaimed. */
TEST provider_slot_five_reclaims_the_least_recently_used(void) {
    harness_t *h = catalog_harness("/catalog-many");
    ASSERT(h != NULL);
    for (int i = 0; i < 4; i++) {
        ASSERT_EQ(200, get_provider(i));
        catalog_advance(1000);
    }
    ASSERT_EQ(200, get_provider(0));
    catalog_advance(1000);
    ASSERT_EQ(200, get_provider(4));
    ASSERT_EQ(200, get_provider(0));
    ASSERT_EQ(200, get_provider(2));
    ASSERT_EQ(200, get_provider(3));
    ASSERT_EQ(1, file_hits(0));
    ASSERT_EQ(1, file_hits(2));
    ASSERT_EQ(1, file_hits(3));
    ASSERT_EQ(200, get_provider(1));
    ASSERT_EQ(2, file_hits(1));
    ASSERT_EQ(1, atomic_load(&g_catalog_hits));
    harness_stop(h);
    PASS();
}

static bool release_files(harness_t *h) {
    sem_t done;
    if (sem_init(&done, 0, 0) != 0) { return false; }
    atomic_store(&g_files_gated, false);
    bool ok = firc_loop_post(h->stub_loop, release_held, &done) == FIRC_OK;
    struct timespec ts;
    clock_gettime(CLOCK_REALTIME, &ts);
    ts.tv_sec += 10;
    ok = ok && sem_timedwait(&done, &ts) == 0;
    sem_destroy(&done);
    return ok;
}

/* Catches: a fifth provider evicting a slot that is still fetching, or answered other than 503. */
TEST provider_slot_five_is_503_while_all_four_fetch(void) {
    gate_reset();
    harness_t *h = catalog_harness("/catalog-many");
    ASSERT(h != NULL);
    ASSERT_EQ(200, do_request("GET", CATALOG_PATH, NULL, NULL));
    atomic_store(&g_files_gated, true);
    int fds[4];
    for (int i = 0; i < 4; i++) {
        fds[i] = open_provider(i);
        ASSERT(fds[i] >= 0);
    }
    ASSERTm("four provider fetches are in flight", wait_gate_entered(4, 2000));
    cJSON *out = NULL;
    ASSERT_EQ(503, do_request("GET", CATALOG_PATH "?provider=p4", NULL, &out));
    ASSERT_STR_EQ("too many provider catalogs at once", jstr(out, "error"));
    cJSON_Delete(out);
    ASSERT_EQ(0, file_hits(4));
    ASSERT(release_files(h));
    char resp[8192];
    for (int i = 0; i < 4; i++) {
        ASSERT(recv_response(fds[i], resp, sizeof resp) > 0);
        ASSERT_EQ(200, status_code_of(resp));
        close(fds[i]);
    }
    ASSERT_EQ(200, get_provider(4));
    harness_stop(h);
    PASS();
}

/* Catches: a provider file held under the index's 1 MiB cap instead of its own 512 KiB, or the index held under 512 KiB. */
TEST provider_file_over_512_kib_is_refused(void) {
    harness_t *h = catalog_harness("/catalog-mid");
    ASSERT(h != NULL);
    ASSERT_EQ(200, do_request("GET", CATALOG_PATH, NULL, NULL));
    cJSON *out = NULL;
    ASSERT_EQ(502, do_request("GET", CATALOG_PATH "?provider=fat", NULL, &out));
    ASSERT_STR_EQ("the list is too big", jstr(out, "error"));
    cJSON_Delete(out);
    ASSERT_EQ(200, do_request("GET", CATALOG_PATH "?provider=thin", NULL, NULL));
    harness_stop(h);
    PASS();
}

static void catalog_fast_sweep(void *arg) {
    harness_t *h = arg;
    h->ctx.catalog_sweep_ms = 20;
}

static bool g_sweep_armed;

static void catalog_read_sweep(void *arg) {
    harness_t *h = arg;
    g_sweep_armed = h->ctx.catalog_loop != NULL;
}

static bool sweep_armed(harness_t *h) {
    g_sweep_armed = false;
    return on_loop(h, catalog_read_sweep, h) && g_sweep_armed;
}

/* Catches: an idle provider copy kept past six hours, an empty slot kept past its minute, or the sweep timer left running with no provider slot. */
TEST provider_slots_are_swept_after_their_window(void) {
    harness_t *h = catalog_harness("/catalog-many");
    ASSERT(h != NULL);
    ASSERT(on_loop(h, catalog_fast_sweep, h));
    ASSERT_EQ(200, get_provider(0));
    catalog_advance(CATALOG_FRESH_MS - 1);
    ms_sleep(150);
    ASSERT_EQ(200, get_provider(0));
    ASSERT_EQ(1, file_hits(0));
    atomic_store(&g_files_fail, true);
    catalog_advance(CATALOG_FRESH_MS);
    ms_sleep(150);
    ASSERT_EQ(502, get_provider(0));
    ASSERT_EQ(2, file_hits(0));
    catalog_advance(59 * 1000);
    ms_sleep(150);
    ASSERT(sweep_armed(h));
    catalog_advance(1000);
    ms_sleep(150);
    ASSERT_FALSE(sweep_armed(h));
    harness_stop(h);
    PASS();
}

/* Catches: provider requests on a cold daemon fetching the index twice, or one of them never answered with its file. */
TEST cold_provider_requests_share_one_index_fetch(void) {
    gate_reset();
    harness_t *h = catalog_harness("/catalog-gate");
    ASSERT(h != NULL);
    int a = stream_open(CATALOG_PATH "?provider=demo");
    ASSERT(a >= 0);
    ASSERTm("the index fetch is in flight", wait_gate_entered(1, 2000));
    int b = stream_open(CATALOG_PATH "?provider=demo");
    ASSERT(b >= 0);
    ms_sleep(200);
    atomic_store(&g_gate_open, true);
    char resp[8192];
    ASSERT(recv_response(a, resp, sizeof resp) > 0);
    ASSERT_EQ(200, status_code_of(resp));
    ASSERT(strstr(resp, "demo-geoip") != NULL);
    ASSERT(recv_response(b, resp, sizeof resp) > 0);
    ASSERT_EQ(200, status_code_of(resp));
    ASSERT(strstr(resp, "demo-geoip") != NULL);
    close(a);
    close(b);
    ASSERT_EQ(1, atomic_load(&g_catalog_hits));
    ASSERT_EQ(1, atomic_load(&g_provider_hits));
    harness_stop(h);
    PASS();
}

static int g_catalog_log[2];
static char g_catalog_log_buf[4096];

static bool catalog_log_start(void) {
    if (pipe(g_catalog_log) != 0) { return false; }
    fcntl(g_catalog_log[0], F_SETFL, fcntl(g_catalog_log[0], F_GETFL) | O_NONBLOCK);
    fcntl(g_catalog_log[1], F_SETFL, fcntl(g_catalog_log[1], F_GETFL) | O_NONBLOCK);
    firc_log_set_output_floor(FIRC_LOG_WARN);
    firc_log_set_fd(g_catalog_log[1]);
    return true;
}

static const char *catalog_log_stop(void) {
    firc_log_set_fd(STDOUT_FILENO);
    firc_log_set_output_floor(FIRC_LOG_DEBUG);
    ssize_t n = read(g_catalog_log[0], g_catalog_log_buf, sizeof(g_catalog_log_buf) - 1);
    g_catalog_log_buf[n > 0 ? n : 0] = '\0';
    close(g_catalog_log[0]);
    close(g_catalog_log[1]);
    return g_catalog_log_buf;
}

/* Catches: a failed fetch logged without saying whether the index or which provider's file failed. */
TEST a_failed_catalog_fetch_names_what_failed(void) {
    harness_t *h = catalog_harness("/catalog");
    ASSERT(h != NULL);
    ASSERT_EQ(200, do_request("GET", CATALOG_PATH, NULL, NULL));
    ASSERT(catalog_log_start());
    ASSERT_EQ(502, do_request("GET", CATALOG_PATH "?provider=spoof", NULL, NULL));
    const char *log = catalog_log_stop();
    ASSERT(strstr(log, "failed to fetch the catalog of provider spoof: catalog refused") != NULL);
    ASSERT(catalog_use(h, stub_url("/404")));
    catalog_advance(CATALOG_FRESH_MS);
    ASSERT(catalog_log_start());
    ASSERT_EQ(200, do_request("GET", CATALOG_PATH, NULL, NULL));
    log = catalog_log_stop();
    ASSERT(strstr(log, "failed to fetch the catalog index: the server answered 404") != NULL);
    harness_stop(h);
    PASS();
}

/* Catches: a catalog fetched on every request, or an answer missing its fields. */
TEST catalog_is_fetched_once_and_cached(void) {
    harness_t *h = catalog_harness("/catalog");
    ASSERT(h != NULL);
    time_t before = time(NULL);
    cJSON *out = NULL;
    ASSERT_EQ(200, do_request("GET", CATALOG_PATH, NULL, &out));
    time_t after = time(NULL);
    ASSERT(out != NULL);
    ASSERT_STR_EQ("2026-10-22T03:00:00Z", jstr(out, "generated"));
    ASSERT(cJSON_IsFalse(jobj(out, "stale")));
    ASSERT(jnum(out, "fetchedAt") >= (double)before && jnum(out, "fetchedAt") <= (double)after);
    ASSERT_EQ(2, cJSON_GetArraySize(jobj(out, "sources")));
    ASSERT_STR_EQ("sagernet", jstr(cJSON_GetArrayItem(jobj(out, "sources"), 0), "id"));
    ASSERT_STR_EQ("youtube@cn", cJSON_GetArrayItem(catalog_names(out, 0), 1)->valuestring);
    ASSERT_STR_EQ("discord", cJSON_GetArrayItem(catalog_names(out, 1), 0)->valuestring);
    cJSON_Delete(out);
    out = NULL;
    ASSERT_EQ(200, do_request("GET", CATALOG_PATH, NULL, &out));
    ASSERT(cJSON_IsFalse(jobj(out, "stale")));
    ASSERT_EQ(2, cJSON_GetArraySize(jobj(out, "sources")));
    cJSON_Delete(out);
    ASSERT_EQ(1, atomic_load(&g_catalog_hits));
    harness_stop(h);
    PASS();
}

/* Catches: a second request starting its own fetch while one is running. */
TEST catalog_requests_share_one_fetch(void) {
    harness_t *h = catalog_harness("/catalog-slow");
    ASSERT(h != NULL);
    int a = stream_open(CATALOG_PATH);
    int b = stream_open(CATALOG_PATH);
    ASSERT(a >= 0 && b >= 0);
    char resp[8192];
    ASSERT(recv_response(a, resp, sizeof(resp)) > 0);
    ASSERT_EQ(200, status_code_of(resp));
    ASSERT(recv_response(b, resp, sizeof(resp)) > 0);
    ASSERT_EQ(200, status_code_of(resp));
    close(a);
    close(b);
    ms_sleep(STUB_SLOW_MS);
    ASSERT_EQ(1, atomic_load(&g_catalog_hits));
    harness_stop(h);
    PASS();
}

/* Catches: a copy kept forever, or refetched before six hours. */
TEST catalog_refetches_after_six_hours(void) {
    harness_t *h = catalog_harness("/catalog");
    ASSERT(h != NULL);
    ASSERT_EQ(200, do_request("GET", CATALOG_PATH, NULL, NULL));
    catalog_advance(CATALOG_FRESH_MS - 1);
    ASSERT_EQ(200, do_request("GET", CATALOG_PATH, NULL, NULL));
    ASSERT_EQ(1, atomic_load(&g_catalog_hits));
    catalog_advance(2);
    cJSON *out = NULL;
    ASSERT_EQ(200, do_request("GET", CATALOG_PATH, NULL, &out));
    ASSERT(cJSON_IsFalse(jobj(out, "stale")));
    cJSON_Delete(out);
    ASSERT_EQ(2, atomic_load(&g_catalog_hits));
    harness_stop(h);
    PASS();
}

/* Catches: a failed fetch retried on every keystroke, or remembered past its minute. */
TEST catalog_failure_is_remembered_for_a_minute(void) {
    harness_t *h = catalog_harness("/catalog-404");
    ASSERT(h != NULL);
    cJSON *out = NULL;
    ASSERT_EQ(502, do_request("GET", CATALOG_PATH, NULL, &out));
    ASSERT_STR_EQ("the server answered 404", jstr(out, "error"));
    cJSON_Delete(out);
    catalog_advance(59 * 1000);
    out = NULL;
    ASSERT_EQ(502, do_request("GET", CATALOG_PATH, NULL, &out));
    ASSERT_STR_EQ("the server answered 404", jstr(out, "error"));
    cJSON_Delete(out);
    ASSERT_EQ(1, atomic_load(&g_catalog_hits));
    catalog_advance(2 * 1000);
    ASSERT_EQ(502, do_request("GET", CATALOG_PATH, NULL, NULL));
    ASSERT_EQ(2, atomic_load(&g_catalog_hits));
    harness_stop(h);
    PASS();
}

/* Catches: a failed refetch throwing away the copy it had, or serving it as fresh. */
TEST catalog_refetch_failure_serves_the_old_copy_stale(void) {
    harness_t *h = catalog_harness("/catalog");
    ASSERT(h != NULL);
    cJSON *first = NULL;
    ASSERT_EQ(200, do_request("GET", CATALOG_PATH, NULL, &first));
    ASSERT(first != NULL);
    ASSERT(catalog_use(h, stub_url("/404")));
    catalog_advance(CATALOG_FRESH_MS);
    cJSON *out = NULL;
    ASSERT_EQ(200, do_request("GET", CATALOG_PATH, NULL, &out));
    ASSERT(out != NULL);
    ASSERT(cJSON_IsTrue(jobj(out, "stale")));
    ASSERT_EQ_FMT(jnum(first, "fetchedAt"), jnum(out, "fetchedAt"), "%f");
    ASSERT(cJSON_Compare(jobj(first, "sources"), jobj(out, "sources"), true));
    cJSON_Delete(first);
    cJSON_Delete(out);
    harness_stop(h);
    PASS();
}

/* Catches: a failure answered with a generic text instead of the status or the refusal. */
TEST catalog_fetch_failure_says_why(void) {
    harness_t *h = catalog_harness("/404");
    ASSERT(h != NULL);
    cJSON *out = NULL;
    ASSERT_EQ(502, do_request("GET", CATALOG_PATH, NULL, &out));
    ASSERT_STR_EQ("the server answered 404", jstr(out, "error"));
    cJSON_Delete(out);
    ASSERT(catalog_use(h, stub_url("/catalog-bad")));
    catalog_advance(61 * 1000);
    out = NULL;
    ASSERT_EQ(502, do_request("GET", CATALOG_PATH, NULL, &out));
    ASSERT_STR_EQ("catalog refused: source 1 has no valid id", jstr(out, "error"));
    cJSON_Delete(out);
    harness_stop(h);
    PASS();
}

/* Catches: a client leaving calling the fetch off, which then blocks the catalog as a failure. */
TEST catalog_client_leaving_does_not_cancel(void) {
    gate_reset();
    harness_t *h = catalog_harness("/catalog-gate");
    ASSERT(h != NULL);
    int fd = stream_open(CATALOG_PATH);
    ASSERT(fd >= 0);
    ASSERTm("the stub has the catalog's fetch", wait_gate_entered(1, 2000));
    close(fd);
    ms_sleep(1500);
    atomic_store(&g_gate_open, true);
    cJSON *out = NULL;
    ASSERT_EQ(200, do_request("GET", CATALOG_PATH, NULL, &out));
    ASSERT_EQ(2, cJSON_GetArraySize(jobj(out, "sources")));
    cJSON_Delete(out);
    ASSERT_EQ(1, atomic_load(&g_catalog_hits));
    harness_stop(h);
    PASS();
}

/* Catches: the catalog fetched under the lists' 8 MiB cap instead of its own 1 MiB. */
TEST catalog_over_one_mib_is_refused(void) {
    harness_t *h = catalog_harness("/catalog-big");
    ASSERT(h != NULL);
    cJSON *out = NULL;
    ASSERT_EQ(502, do_request("GET", CATALOG_PATH, NULL, &out));
    ASSERT_STR_EQ("the list is too big", jstr(out, "error"));
    cJSON_Delete(out);
    harness_stop(h);
    PASS();
}

/* Catches: the stop waiting out the catalog fetch, or leaving its thread to post to a freed loop. */
TEST catalog_fetch_in_flight_at_stop_is_joined(void) {
    int hole = socket(AF_INET, SOCK_STREAM, 0);
    ASSERT(hole >= 0);
    int one = 1;
    setsockopt(hole, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
    struct sockaddr_in sa = {.sin_family = AF_INET, .sin_port = htons(BLACKHOLE_PORT)};
    inet_pton(AF_INET, "127.0.0.1", &sa.sin_addr);
    ASSERT_EQ(0, bind(hole, (struct sockaddr *)&sa, sizeof(sa)));
    ASSERT_EQ(0, listen(hole, 4));

    harness_t *h = catalog_harness("/catalog");
    ASSERT(h != NULL);
    char url[128];
    snprintf(url, sizeof(url), "http://127.0.0.1:%d/catalog", BLACKHOLE_PORT);
    ASSERT(catalog_use(h, url));
    int fd = stream_open(CATALOG_PATH);
    ASSERT(fd >= 0);
    struct pollfd p = {hole, POLLIN, 0};
    ASSERT_EQm("the fetch reached the blackhole", 1, poll(&p, 1, 2000));

    int64_t t0 = mono_ms();
    harness_stop(h);
    int64_t took = mono_ms() - t0;
    close(hole);
    char buf[64];
    struct timeval tv = {2, 0};
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    ssize_t n = recv(fd, buf, sizeof(buf), 0);
    close(fd);
    ASSERT_EQ_FMTm("the client sees the connection end", (ssize_t)0, n, "%zd");
    ASSERT_LTm("the stop did not wait out the fetch", took, (int64_t)5000);
    PASS();
}

/* Catches: the stop leaving a provider file's fetch thread running, or waiting it out. */
TEST provider_fetch_in_flight_at_stop_is_joined(void) {
    int hole = socket(AF_INET, SOCK_STREAM, 0);
    ASSERT(hole >= 0);
    int one = 1;
    setsockopt(hole, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
    struct sockaddr_in sa = {.sin_family = AF_INET, .sin_port = htons(BLACKHOLE_PORT)};
    inet_pton(AF_INET, "127.0.0.1", &sa.sin_addr);
    ASSERT_EQ(0, bind(hole, (struct sockaddr *)&sa, sizeof(sa)));
    ASSERT_EQ(0, listen(hole, 4));

    harness_t *h = catalog_harness("/catalog");
    ASSERT(h != NULL);
    ASSERT_EQ(200, do_request("GET", CATALOG_PATH, NULL, NULL));
    char url[128];
    snprintf(url, sizeof(url), "http://127.0.0.1:%d/catalog", BLACKHOLE_PORT);
    ASSERT(catalog_use(h, url));
    int fd = stream_open(CATALOG_PATH "?provider=demo");
    ASSERT(fd >= 0);
    struct pollfd p = {hole, POLLIN, 0};
    ASSERT_EQm("the provider fetch reached the blackhole", 1, poll(&p, 1, 2000));

    int64_t t0 = mono_ms();
    harness_stop(h);
    int64_t took = mono_ms() - t0;
    close(hole);
    char buf[64];
    struct timeval tv = {2, 0};
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    ssize_t n = recv(fd, buf, sizeof(buf), 0);
    close(fd);
    ASSERT_EQ_FMTm("the client sees the connection end", (ssize_t)0, n, "%zd");
    ASSERT_LTm("the stop did not wait out the fetch", took, (int64_t)5000);
    ASSERT_EQ(0, atomic_load(&g_provider_hits));
    PASS();
}

/* Catches: provider requests waiting on a cold index left unanswered, or answered other than with the index's reason, when the index fails. */
TEST a_failed_cold_index_answers_its_waiting_provider_requests(void) {
    harness_t *h = catalog_harness("/slow404");
    ASSERT(h != NULL);
    int a = stream_open(CATALOG_PATH "?provider=demo");
    int b = stream_open(CATALOG_PATH "?provider=demo");
    ASSERT(a >= 0 && b >= 0);
    char resp[8192];
    ASSERT(recv_response(a, resp, sizeof resp) > 0);
    ASSERT_EQ(502, status_code_of(resp));
    ASSERT(strstr(resp, "the server answered 404") != NULL);
    ASSERT(recv_response(b, resp, sizeof resp) > 0);
    ASSERT_EQ(502, status_code_of(resp));
    ASSERT(strstr(resp, "the server answered 404") != NULL);
    close(a);
    close(b);
    ASSERT_EQ(0, atomic_load(&g_provider_hits));
    harness_stop(h);
    PASS();
}

/* Catches: a provider request held up by refetching an outdated index, or refused because that refetch fails. */
TEST a_provider_is_served_from_an_outdated_index_copy(void) {
    harness_t *h = catalog_harness("/catalog");
    ASSERT(h != NULL);
    ASSERT_EQ(200, do_request("GET", CATALOG_PATH, NULL, NULL));
    ASSERT(catalog_use(h, stub_url("/404")));
    catalog_advance(CATALOG_FRESH_MS);
    cJSON *out = NULL;
    ASSERT_EQ(200, do_request("GET", CATALOG_PATH "?provider=demo", NULL, &out));
    ASSERT_STR_EQ("demo-geoip", jstr(cJSON_GetArrayItem(jobj(out, "sources"), 0), "id"));
    cJSON_Delete(out);
    ASSERT_EQ(1, atomic_load(&g_catalog_hits));
    ASSERT_EQ(1, atomic_load(&g_provider_hits));
    harness_stop(h);
    PASS();
}

/* Catches: a rule edit that sends or rewrites the whole list. */
TEST a_rule_edit_does_not_carry_the_whole_list(void) {
    harness_t *h = harness_start();
    ASSERT(h != NULL);
    ASSERT(add_two_rule_group(h));
    char second[16];
    ASSERT(nth_rule_id(TWO, 1, second, sizeof(second)));
    char patch[160];
    snprintf(patch, sizeof(patch), "{\"rules\":[{\"id\":\"%s\",\"enable\":false}]}", second);
    cJSON *out = NULL;
    ASSERT_EQ(200, do_request("PATCH", TWO_RULES, patch, &out));
    cJSON_Delete(out);
    out = NULL;

    ASSERT_EQ(200, do_request("GET", TWO_RULES, NULL, &out));
    cJSON *rules = jobj(out, "rules");
    ASSERT_EQ(2, cJSON_GetArraySize(rules));
    cJSON *r0 = cJSON_GetArrayItem(rules, 0), *r1 = cJSON_GetArrayItem(rules, 1);
    ASSERTm("the untouched one is untouched", cJSON_IsTrue(jobj(r0, "enable")));
    ASSERTm("and the named one changed", cJSON_IsFalse(jobj(r1, "enable")));
    ASSERT_STR_EQm("the pattern is the list's", "b.example.com", jstr(r1, "rule"));
    cJSON_Delete(out);
    harness_stop(h);
    PASS();
}

static int post_list_interval(const char *interval) {
    char body[256];
    snprintf(body, sizeof(body),
             "{\"name\":\"g\",\"lists\":[{\"fetchVia\":\"wan\",\"url\":\"http://127.0.0.1:%d/list\",\"interval\":%s}]}", STUB_PORT, interval);
    cJSON *out = NULL;
    int status = do_request("POST", "/api/v1/groups", body, &out);
    if (status == 200) {
        double got = jnum(list0_of(out), "interval");
        char path[64];
        snprintf(path, sizeof(path), "/api/v1/groups/%s", jstr(out, "id"));
        do_request("DELETE", path, NULL, NULL);
        if (got != strtod(interval, NULL)) { status = -2; }
    }
    cJSON_Delete(out);
    return status;
}

/* Catches: an interval cast to uint32 unchecked, so -1, 2^32, 1e20 or 1.5 become some other period. */
TEST a_list_interval_outside_uint32_seconds_is_refused(void) {
    harness_t *h = harness_start();
    ASSERT(h != NULL);
    ASSERT_EQ(200, post_list_interval("0"));
    ASSERT_EQ(200, post_list_interval("4294967295"));
    ASSERT_EQm("negative", 400, post_list_interval("-1"));
    ASSERT_EQm("2^32", 400, post_list_interval("4294967296"));
    ASSERT_EQm("far past", 400, post_list_interval("1e20"));
    ASSERT_EQm("a fraction", 400, post_list_interval("1.5"));
    harness_stop(h);
    PASS();
}

/* Catches: a list rule edit whose ?save=true write failed answered 200, or the edit not applied. */
TEST a_rule_edit_whose_save_fails_answers_500(void) {
    harness_t *h = harness_start();
    ASSERT(h != NULL);
    ASSERT(add_two_rule_group(h));
    h->ctx.config_path = "/nonexistent-firc-dir/firc.conf";
    char second[16];
    ASSERT(nth_rule_id(TWO, 1, second, sizeof(second)));
    char patch[160];
    snprintf(patch, sizeof(patch), "{\"rules\":[{\"id\":\"%s\",\"enable\":false}]}", second);
    ASSERT_EQ(500, do_request("PATCH", TWO_RULES "?save=true", patch, NULL));
    cJSON *out = NULL;
    ASSERT_EQ(200, do_request("GET", TWO_RULES, NULL, &out));
    ASSERTm("the edit is applied all the same",
            cJSON_IsFalse(jobj(cJSON_GetArrayItem(jobj(out, "rules"), 1), "enable")));
    cJSON_Delete(out);
    harness_stop(h);
    PASS();
}

/* Catches: a rule edit that loses the interval, lastUpdate, group enable or another rule's enable. */
TEST a_rule_edit_carries_the_list_through_unchanged(void) {
    harness_t *h = harness_start();
    ASSERT(h != NULL);
    static const rule_spec_t rules[] = {
        {"a.example.com", "namespace", false},
        {"b.example.com", "namespace", true},
    };
    firc_group_t *g = group_with_rules(TWO, rules, 2);
    ASSERT(g != NULL);
    g->lists[0]->interval = 4242;
    g->lists[0]->last_update = 1700000000;
    ASSERT(add_on_loop(h, g));

    char second[16];
    ASSERT(nth_rule_id(TWO, 1, second, sizeof(second)));
    char patch[160];
    snprintf(patch, sizeof(patch), "{\"rules\":[{\"id\":\"%s\",\"type\":\"domain\"}]}", second);
    cJSON *out = NULL;
    ASSERT_EQ(200, do_request("PATCH", TWO_RULES, patch, &out));
    cJSON_Delete(out);
    out = NULL;

    ASSERT_EQ(200, do_request("GET", "/api/v1/groups/" TWO, NULL, &out));
    ASSERTm("the group stays enabled", cJSON_IsTrue(jobj(out, "enable")));
    ASSERT_EQ_FMTm("the interval", 4242.0, jnum(list0_of(out), "interval"), "%f");
    ASSERT_EQ_FMTm("the last update", 1700000000.0, jnum(list0_of(out), "lastUpdate"), "%f");
    cJSON_Delete(out);
    out = NULL;

    ASSERT_EQ(200, do_request("GET", TWO_RULES, NULL, &out));
    cJSON *got = jobj(out, "rules");
    ASSERTm("a rule nobody edited keeps its enable",
            cJSON_IsFalse(jobj(cJSON_GetArrayItem(got, 0), "enable")));
    ASSERT_STR_EQm("and the edit landed", "domain", jstr(cJSON_GetArrayItem(got, 1), "type"));
    cJSON_Delete(out);
    harness_stop(h);
    PASS();
}

/* Catches: a PATCH applying good edits before it finds an unknown id. */
TEST a_rule_edit_body_is_all_or_nothing(void) {
    harness_t *h = harness_start();
    ASSERT(h != NULL);
    ASSERT(add_two_rule_group(h));
    char first[16];
    ASSERT(nth_rule_id(TWO, 0, first, sizeof(first)));
    char patch[256];
    snprintf(patch, sizeof(patch),
             "{\"rules\":[{\"id\":\"%s\",\"enable\":false},{\"id\":\"deadbeef\",\"enable\":false}]}",
             first);
    cJSON *out = NULL;
    int code = do_request("PATCH", TWO_RULES, patch, &out);
    cJSON_Delete(out);
    out = NULL;
    snprintf(patch, sizeof(patch),
             "{\"rules\":[{\"id\":\"%s\",\"enable\":false},{\"id\":\"%s\",\"type\":\"subnet6\"}]}",
             first, first);
    int bad_type = do_request("PATCH", TWO_RULES, patch, &out);
    cJSON_Delete(out);
    out = NULL;

    ASSERT_EQ(200, do_request("GET", TWO_RULES, NULL, &out));
    bool untouched = cJSON_IsTrue(jobj(cJSON_GetArrayItem(jobj(out, "rules"), 0), "enable"));
    cJSON_Delete(out);
    harness_stop(h);
    ASSERT_EQ_FMTm("an unknown rule is refused", 404, code, "%d");
    ASSERT_EQ_FMTm("and so is a type that cannot work", 400, bad_type, "%d");
    ASSERTm("and the good entry before either was not applied", untouched);
    PASS();
}

/* Catches: a PATCH skipping the rule checks, editing the pattern, or naming the wrong missing field. */
TEST a_rule_edit_is_checked_the_way_every_other_path_is(void) {
    harness_t *h = harness_start();
    ASSERT(h != NULL);
    ASSERT(add_two_rule_group(h));
    char first[16];
    ASSERT(nth_rule_id(TWO, 0, first, sizeof(first)));

    cJSON *out = NULL;
    char patch[160];
    snprintf(patch, sizeof(patch), "{\"rules\":[{\"id\":\"%s\",\"type\":\"subnet6\"}]}", first);
    int bad_type = do_request("PATCH", TWO_RULES, patch, &out);
    const char *msg = jstr(out, "error");
    bool named = msg != NULL && strstr(msg, "a.example.com") != NULL;
    cJSON_Delete(out);
    out = NULL;

    snprintf(patch, sizeof(patch), "{\"rules\":[{\"id\":\"%s\",\"rule\":\"x.com\"}]}", first);
    int pattern_edit = do_request("PATCH", TWO_RULES, patch, &out);
    cJSON_Delete(out);
    out = NULL;

    int no_id = do_request("PATCH", TWO_RULES, "{\"rules\":[{\"enable\":false}]}", &out);
    cJSON_Delete(out);
    out = NULL;
    int no_rules = do_request("PATCH", TWO_RULES, "{\"edits\":[]}", &out);
    cJSON_Delete(out);
    out = NULL;

    int unknown_rule =
        do_request("PATCH", TWO_RULES, "{\"rules\":[{\"id\":\"deadbeef\",\"enable\":false}]}", &out);
    const char *rule_msg = jstr(out, "error");
    bool says_rule = rule_msg != NULL && strstr(rule_msg, "rule") != NULL;
    cJSON_Delete(out);
    out = NULL;
    int unknown_group = do_request("PATCH", "/api/v1/groups/deadbeef/lists/" L0 "/rules",
                                   "{\"rules\":[{\"id\":\"00000011\",\"enable\":false}]}", &out);
    const char *group_msg = jstr(out, "error");
    bool says_group = group_msg != NULL && strstr(group_msg, "group") != NULL;
    cJSON_Delete(out);
    out = NULL;

    ASSERT_EQ(200, do_request("GET", TWO_RULES, NULL, &out));
    cJSON *r0 = cJSON_GetArrayItem(jobj(out, "rules"), 0);
    bool untouched = strcmp(jstr(r0, "type"), "namespace") == 0 &&
                     strcmp(jstr(r0, "rule"), "a.example.com") == 0;
    cJSON_Delete(out);
    harness_stop(h);

    ASSERT_EQ_FMTm("a type that cannot work is refused", 400, bad_type, "%d");
    ASSERTm("and the rule is named", named);
    ASSERT_EQ_FMTm("the pattern is not editable here", 400, pattern_edit, "%d");
    ASSERT_EQ_FMTm("an edit without an id", 400, no_id, "%d");
    ASSERT_EQ_FMTm("a body without rules", 400, no_rules, "%d");
    ASSERT_EQ_FMTm("a rule id nobody has is a 404", 404, unknown_rule, "%d");
    ASSERTm("naming the rule", says_rule);
    ASSERT_EQ_FMTm("and so is a group nobody has", 404, unknown_group, "%d");
    ASSERTm("naming the group, not the rule", says_group);
    ASSERTm("a refused edit changes nothing", untouched);
    PASS();
}

TEST a_list_rule_edit_with_a_strategy_is_refused(void) {
    harness_t *h = harness_start();
    ASSERT(h != NULL);
    ASSERT(add_two_rule_group(h));
    char first[16];
    ASSERT(nth_rule_id(TWO, 0, first, sizeof(first)));
    char patch[192];
    snprintf(patch, sizeof(patch), "{\"rules\":[{\"id\":\"%s\",\"enable\":false,\"strategy\":{\"tcp\":\"golden:3\"}}]}",
             first);
    cJSON *out = NULL;
    int code = do_request("PATCH", TWO_RULES, patch, &out);
    char msg[96];
    snprintf(msg, sizeof(msg), "%s", jstr(out, "error") != NULL ? jstr(out, "error") : "(none)");
    cJSON_Delete(out);
    out = NULL;
    ASSERT_EQ(200, do_request("GET", TWO_RULES, NULL, &out));
    bool untouched = cJSON_IsTrue(cJSON_GetObjectItemCaseSensitive(cJSON_GetArrayItem(jobj(out, "rules"), 0), "enable"));
    cJSON_Delete(out);
    harness_stop(h);
    ASSERT_EQ_FMT(400, code, "%d");
    ASSERT_STR_EQ("a list rule has no strategy", msg);
    ASSERT(untouched);
    PASS();
}

/* Catches: an edit kept only in memory, or overrides written for rules nobody edited. */
TEST patching_a_rule_writes_an_override(void) {
    harness_t *h = harness_start();
    ASSERT(h != NULL);
    ASSERT(add_two_rule_group(h));
    char second[16];
    ASSERT(nth_rule_id(TWO, 1, second, sizeof(second)));
    char patch[192];
    snprintf(patch, sizeof(patch), "{\"rules\":[{\"id\":\"%s\",\"enable\":false,\"type\":\"domain\"}]}",
             second);
    cJSON *out = NULL;
    ASSERT_EQ(200, do_request("PATCH", TWO_RULES, patch, &out));
    cJSON_Delete(out);
    ASSERT(on_loop(h, NULL, NULL));

    char *saved = NULL;
    size_t len = 0;
    ASSERT_EQ(FIRC_OK, firc_config_save_buffer_part(&h->cfg, FIRC_CFG_GROUPS, &saved, &len));
    ASSERTm("the file carries an override", strstr(saved, "overrides:") != NULL);
    ASSERTm("naming the edited rule by its text", strstr(saved, "b.example.com") != NULL);
    ASSERTm("with the type the edit gave it", strstr(saved, "type: domain") != NULL);
    ASSERTm("and the enable the edit gave it", strstr(saved, "enable: false") != NULL);
    ASSERT_FALSEm("the rule nobody edited is not in the file", strstr(saved, "a.example.com") != NULL);
    free(saved);
    harness_stop(h);
    PASS();
}

/* Catches: an edit that replaces the overrides instead of adding to them. */
TEST a_second_edit_keeps_the_first(void) {
    harness_t *h = harness_start();
    ASSERT(h != NULL);
    ASSERT(add_two_rule_group(h));
    char first[16], second[16];
    ASSERT(nth_rule_id(TWO, 0, first, sizeof(first)));
    ASSERT(nth_rule_id(TWO, 1, second, sizeof(second)));
    char patch[192];
    cJSON *out = NULL;
    snprintf(patch, sizeof(patch), "{\"rules\":[{\"id\":\"%s\",\"enable\":false}]}", first);
    ASSERT_EQ(200, do_request("PATCH", TWO_RULES, patch, &out));
    cJSON_Delete(out);
    out = NULL;
    snprintf(patch, sizeof(patch), "{\"rules\":[{\"id\":\"%s\",\"type\":\"domain\"}]}", second);
    ASSERT_EQ(200, do_request("PATCH", TWO_RULES, patch, &out));
    cJSON_Delete(out);
    ASSERT(on_loop(h, NULL, NULL));

    char *saved = NULL;
    size_t len = 0;
    ASSERT_EQ(FIRC_OK, firc_config_save_buffer_part(&h->cfg, FIRC_CFG_GROUPS, &saved, &len));
    ASSERTm("the first edit is still there", strstr(saved, "a.example.com") != NULL);
    ASSERTm("with its enable", strstr(saved, "enable: false") != NULL);
    ASSERTm("and so is the second", strstr(saved, "b.example.com") != NULL);
    ASSERTm("with its type", strstr(saved, "type: domain") != NULL);
    free(saved);
    harness_stop(h);
    PASS();
}

/* Catches: a type set back to the guess leaving its override entry for ever. */
TEST setting_the_type_back_to_the_guess_removes_the_override(void) {
    harness_t *h = harness_start();
    ASSERT(h != NULL);
    ASSERT(add_two_rule_group(h));
    char id[16];
    ASSERT(nth_rule_id(TWO, 1, id, sizeof(id)));
    char patch[192];
    cJSON *out = NULL;
    snprintf(patch, sizeof(patch), "{\"rules\":[{\"id\":\"%s\",\"type\":\"domain\"}]}", id);
    ASSERT_EQ(200, do_request("PATCH", TWO_RULES, patch, &out));
    cJSON_Delete(out);
    out = NULL;
    ASSERT(on_loop(h, NULL, NULL));

    char *saved = NULL;
    size_t len = 0;
    ASSERT_EQ(FIRC_OK, firc_config_save_buffer_part(&h->cfg, FIRC_CFG_GROUPS, &saved, &len));
    ASSERTm("the disagreement is stored", strstr(saved, "type: domain") != NULL);
    free(saved);

    snprintf(patch, sizeof(patch), "{\"rules\":[{\"id\":\"%s\",\"type\":\"namespace\"}]}", id);
    ASSERT_EQ(200, do_request("PATCH", TWO_RULES, patch, &out));
    cJSON_Delete(out);
    ASSERT(on_loop(h, NULL, NULL));

    saved = NULL;
    ASSERT_EQ(FIRC_OK, firc_config_save_buffer_part(&h->cfg, FIRC_CFG_GROUPS, &saved, &len));
    ASSERTm("and agreeing again leaves nothing behind", strstr(saved, "overrides: []") != NULL);
    ASSERT_FALSEm("no entry for a rule nobody disagrees with", strstr(saved, "b.example.com") != NULL);
    free(saved);
    harness_stop(h);
    PASS();
}

/* Catches: a type edit equal to the guess changing the rule's type. */
TEST agreeing_with_the_guess_leaves_the_rule_alone(void) {
    harness_t *h = harness_start();
    ASSERT(h != NULL);
    static const rule_spec_t rules[] = {
        {"a.example.com", "namespace", true},
        {"b.example.com", "domain", true},
    };
    ASSERT(add_on_loop(h, group_with_rules(TWO, rules, 2)));
    char id[16];
    ASSERT(nth_rule_id(TWO, 1, id, sizeof(id)));
    char patch[192];
    cJSON *out = NULL;
    snprintf(patch, sizeof(patch), "{\"rules\":[{\"id\":\"%s\",\"type\":\"namespace\"}]}", id);
    ASSERT_EQ(200, do_request("PATCH", TWO_RULES, patch, &out));
    cJSON_Delete(out);
    out = NULL;
    ASSERT_EQ(200, do_request("GET", TWO_RULES, NULL, &out));
    ASSERT_STR_EQm("the type was set, though no override was kept", "namespace",
                   jstr(cJSON_GetArrayItem(jobj(out, "rules"), 1), "type"));
    cJSON_Delete(out);
    harness_stop(h);
    PASS();
}

static bool add_unfetched(harness_t *h, firc_group_t *g) {
    free(g->lists[0]->url);
    g->lists[0]->url = strdup("");
    return g->lists[0]->url != NULL && add_on_loop(h, g);
}

static bool add_then_sync(harness_t *h, firc_group_t *g, const char *url) {
    char held[256];
    snprintf(held, sizeof held, "%s", url);
    firc_id_t id = g->id;
    if (!add_unfetched(h, g)) { return false; }
    bool changed = false;
    return lists_sync_by_request(h->app, h->loop, id, list0(h->app, id), 1000, held, &changed) == FIRC_OK && changed;
}

#define SINGBOX_GROUP "0d0d0d0d"
#define SINGBOX_RULES "/api/v1/groups/" SINGBOX_GROUP "/lists/" L0 "/rules"

/* Adds a fetched sing-box list: `a.com` as `domain` (index 0), `10.0.0.0/8` as udp `subnet` (1). */
static bool add_singbox_group(harness_t *h) {
    firc_group_t *g = list_group(stub_url("/singbox"), 0);
    if (g == NULL || firc_id_parse(SINGBOX_GROUP, &g->id) != FIRC_OK) {
        firc_group_free(g);
        return false;
    }
    g->lists[0]->has_body_hash = false;
    return add_then_sync(h, g, stub_url("/singbox"));
}

/* Catches: a type edit measured against a fresh guess instead of the list's own type. */
TEST patching_a_singbox_rule_measures_against_the_lists_type(void) {
    harness_t *h = harness_start_with_worker();
    ASSERT(h != NULL);
    ASSERT(add_singbox_group(h));
    char id[16];
    ASSERT(nth_rule_id(SINGBOX_GROUP, 0, id, sizeof(id)));

    char patch[160];
    cJSON *out = NULL;
    snprintf(patch, sizeof(patch), "{\"rules\":[{\"id\":\"%s\",\"type\":\"namespace\"}]}", id);
    ASSERT_EQ(200, do_request("PATCH", SINGBOX_RULES, patch, &out));
    cJSON_Delete(out);
    out = NULL;

    ASSERT_EQ(200, do_request("GET", SINGBOX_RULES, NULL, &out));
    ASSERT_STR_EQm("the list said domain, so this is an override and is kept", "namespace",
                   jstr(cJSON_GetArrayItem(jobj(out, "rules"), 0), "type"));
    cJSON_Delete(out);
    out = NULL;

    char *saved = NULL;
    size_t len = 0;
    ASSERT_EQ(FIRC_OK, firc_config_save_buffer_part(&h->cfg, FIRC_CFG_GROUPS, &saved, &len));
    ASSERTm("the override is stored", strstr(saved, "a.com") != NULL);
    free(saved);

    snprintf(patch, sizeof(patch), "{\"rules\":[{\"id\":\"%s\",\"type\":\"domain\"}]}", id);
    ASSERT_EQ(200, do_request("PATCH", SINGBOX_RULES, patch, &out));
    cJSON_Delete(out);
    out = NULL;

    saved = NULL;
    ASSERT_EQ(FIRC_OK, firc_config_save_buffer_part(&h->cfg, FIRC_CFG_GROUPS, &saved, &len));
    ASSERTm("back to the list's own type, the override is cleared", strstr(saved, "a.com") == NULL);
    free(saved);
    harness_stop(h);
    PASS();
}

/* Catches: a rule with a proto spec moved to a type that cannot carry one. */
TEST patching_a_singbox_rule_with_a_spec_to_an_unusable_type_is_400(void) {
    harness_t *h = harness_start_with_worker();
    ASSERT(h != NULL);
    ASSERT(add_singbox_group(h));
    char id[16];
    ASSERT(nth_rule_id(SINGBOX_GROUP, 1, id, sizeof(id)));

    char patch[160];
    snprintf(patch, sizeof(patch), "{\"rules\":[{\"id\":\"%s\",\"type\":\"regex\"}]}", id);
    cJSON *out = NULL;
    ASSERT_EQ_FMTm("a spec belongs to a subnet, not a regex that merely compiles", 400,
                   do_request("PATCH", SINGBOX_RULES, patch, &out), "%d");
    cJSON_Delete(out);
    out = NULL;

    snprintf(patch, sizeof(patch), "{\"rules\":[{\"id\":\"%s\",\"type\":\"subnet\"}]}", id);
    ASSERT_EQ_FMTm("positive control: the rule and its spec are fine for a type that carries one",
                   200, do_request("PATCH", SINGBOX_RULES, patch, &out), "%d");
    cJSON_Delete(out);
    harness_stop(h);
    PASS();
}

TEST a_list_rule_cannot_become_a_dscp_rule(void) {
    harness_t *h = harness_start_with_worker();
    ASSERT(h != NULL);
    ASSERT(add_singbox_group(h));
    char id[16];
    ASSERT(nth_rule_id(SINGBOX_GROUP, 0, id, sizeof(id)));
    char patch[160];
    snprintf(patch, sizeof(patch), "{\"rules\":[{\"id\":\"%s\",\"type\":\"dscp\"}]}", id);
    cJSON *out = NULL;
    ASSERT_EQ(400, do_request("PATCH", SINGBOX_RULES, patch, &out));
    const char *msg = jstr(out, "error");
    ASSERT(msg != NULL && strstr(msg, "a list cannot hold a dscp rule") != NULL);
    cJSON_Delete(out);
    harness_stop(h);
    PASS();
}

/* Catches: a PATCH accepting a `proto` or `ports` edit, which only the list may set. */
TEST a_rule_edit_naming_proto_or_ports_is_refused(void) {
    harness_t *h = harness_start_with_worker();
    ASSERT(h != NULL);
    ASSERT(add_singbox_group(h));
    char id[16];
    ASSERT(nth_rule_id(SINGBOX_GROUP, 1, id, sizeof(id)));

    char patch[160];
    cJSON *out = NULL;
    snprintf(patch, sizeof(patch), "{\"rules\":[{\"id\":\"%s\",\"proto\":\"tcp\"}]}", id);
    ASSERT_EQ_FMTm("proto is refused", 400, do_request("PATCH", SINGBOX_RULES, patch, &out), "%d");
    cJSON_Delete(out);
    out = NULL;

    snprintf(patch, sizeof(patch), "{\"rules\":[{\"id\":\"%s\",\"ports\":\"80\"}]}", id);
    ASSERT_EQ_FMTm("ports is refused", 400, do_request("PATCH", SINGBOX_RULES, patch, &out), "%d");
    cJSON_Delete(out);
    out = NULL;

    snprintf(patch, sizeof(patch), "{\"rules\":[{\"id\":\"%s\",\"enable\":false,\"proto\":\"tcp\"}]}", id);
    ASSERT_EQ_FMTm("the whole edit is refused, not just the proto key ignored", 400,
                   do_request("PATCH", SINGBOX_RULES, patch, &out), "%d");
    cJSON_Delete(out);
    out = NULL;

    ASSERT_EQ(200, do_request("GET", SINGBOX_RULES, NULL, &out));
    cJSON *r1 = cJSON_GetArrayItem(jobj(out, "rules"), 1);
    ASSERT_STR_EQm("nothing changed", "udp", jstr(r1, "proto"));
    ASSERTm("still no ports", cJSON_GetObjectItemCaseSensitive(r1, "ports") == NULL);
    ASSERTm("still enabled: the enable half of the last edit never landed either",
            cJSON_IsTrue(jobj(r1, "enable")));
    cJSON_Delete(out);
    harness_stop(h);
    PASS();
}

/* Catches: a PATCH carrying a `comment` answered 200 while the comment is silently dropped. */
TEST a_rule_edit_naming_a_comment_is_refused(void) {
    harness_t *h = harness_start_with_worker();
    ASSERT(h != NULL);
    ASSERT(add_singbox_group(h));
    char id[16];
    ASSERT(nth_rule_id(SINGBOX_GROUP, 1, id, sizeof(id)));
    char patch[160];
    cJSON *out = NULL;
    snprintf(patch, sizeof(patch), "{\"rules\":[{\"id\":\"%s\",\"enable\":false,\"comment\":\"x\"}]}", id);
    ASSERT_EQ_FMT(400, do_request("PATCH", SINGBOX_RULES, patch, &out), "%d");
    ASSERT_STR_EQ("a list rule has no comment", jstr(out, "error") != NULL ? jstr(out, "error") : "(none)");
    cJSON_Delete(out);
    out = NULL;
    ASSERT_EQ(200, do_request("GET", SINGBOX_RULES, NULL, &out));
    ASSERTm("the enable half never landed", cJSON_IsTrue(jobj(cJSON_GetArrayItem(jobj(out, "rules"), 1), "enable")));
    cJSON_Delete(out);
    harness_stop(h);
    PASS();
}

#define TWINS_GROUP "0e0e0e0e"
#define TWINS_RULES "/api/v1/groups/" TWINS_GROUP "/lists/" L0 "/rules"

static bool add_singbox_twins_group(harness_t *h) {
    firc_group_t *g = list_group(stub_url("/singbox-twins"), 0);
    if (g == NULL || firc_id_parse(TWINS_GROUP, &g->id) != FIRC_OK) {
        firc_group_free(g);
        return false;
    }
    g->lists[0]->has_body_hash = false;
    return add_then_sync(h, g, stub_url("/singbox-twins"));
}

/* Catches: a line list's override keyed by list_type, lost once the type is guessed differently. */
TEST a_line_list_override_carries_no_list_type(void) {
    harness_t *h = harness_start();
    ASSERT(h != NULL);
    ASSERT(add_two_rule_group(h));
    char id[16];
    ASSERT(nth_rule_id(TWO, 0, id, sizeof(id)));
    char patch[160];
    snprintf(patch, sizeof(patch), "{\"rules\":[{\"id\":\"%s\",\"enable\":false}]}", id);
    cJSON *out = NULL;
    ASSERT_EQ(200, do_request("PATCH", TWO_RULES, patch, &out));
    cJSON_Delete(out);
    ASSERT(on_loop(h, NULL, NULL));

    char *saved = NULL;
    size_t len = 0;
    ASSERT_EQ(FIRC_OK, firc_config_save_buffer_part(&h->cfg, FIRC_CFG_GROUPS, &saved, &len));
    ASSERTm("the override is stored", strstr(saved, "a.example.com") != NULL);
    ASSERT_FALSEm("but carries no list_type: a.example.com has no twin",
                  strstr(saved, "list_type") != NULL);
    free(saved);
    harness_stop(h);
    PASS();
}

/* Catches: an override for one sing-box twin keyed without list_type, reaching both twins. */
TEST a_singbox_twins_override_carries_list_type_and_only_that_twin(void) {
    harness_t *h = harness_start_with_worker();
    ASSERT(h != NULL);
    ASSERT(add_singbox_twins_group(h));
    char id[16];
    ASSERT(nth_rule_id(TWINS_GROUP, 0, id, sizeof(id)));
    char patch[160];
    snprintf(patch, sizeof(patch), "{\"rules\":[{\"id\":\"%s\",\"enable\":false}]}", id);
    cJSON *out = NULL;
    ASSERT_EQ(200, do_request("PATCH", TWINS_RULES, patch, &out));
    cJSON_Delete(out);
    out = NULL;
    ASSERT(on_loop(h, NULL, NULL));

    char *saved = NULL;
    size_t len = 0;
    ASSERT_EQ(FIRC_OK, firc_config_save_buffer_part(&h->cfg, FIRC_CFG_GROUPS, &saved, &len));
    ASSERTm("the override is stored", strstr(saved, "a.com") != NULL);
    ASSERTm("and carries list_type: a.com has a twin of the other type",
            strstr(saved, "list_type") != NULL);
    free(saved);

    ASSERT_EQ(200, do_request("GET", TWINS_RULES, NULL, &out));
    cJSON *rules = jobj(out, "rules");
    cJSON *r0 = cJSON_GetArrayItem(rules, 0), *r1 = cJSON_GetArrayItem(rules, 1);
    cJSON *patched = strcmp(jstr(r0, "id"), id) == 0 ? r0 : r1;
    cJSON *other = patched == r0 ? r1 : r0;
    ASSERT_FALSEm("the patched twin is off", cJSON_IsTrue(jobj(patched, "enable")));
    ASSERTm("the other twin is untouched", cJSON_IsTrue(jobj(other, "enable")));
    cJSON_Delete(out);
    harness_stop(h);
    PASS();
}

typedef struct reapply_probe {
    harness_t *h;
    firc_id_t id;
    bool enabled;
    bool has_typed_override;
} reapply_probe_t;

static void reapply_probe_fn(void *arg) {
    reapply_probe_t *p = arg;
    firc_group_t *g = firc_ruleset_group_mut(firc_app_find_group_by_id(p->h->app, p->id));
    firc_group_list_t *l = g->lists[0];
    firc_sub_apply_overrides(l, &l->rules);
    for (size_t i = 0; i < l->rules.n; i++) {
        if (strcmp(firc_sub_rules_text(&l->rules, i), "a.com") == 0) {
            p->enabled = firc_sub_rules_enable(&l->rules, i);
            break;
        }
    }
    firc_sub_rule_key_t key = {.text = "a.com", .list_type = FIRC_RULE_DOMAIN};
    p->has_typed_override = firc_group_list_find_override(l, &key) != NULL;
}

/* Catches: a rule that lost its twin keying its next edit without list_type, missing its override. */
TEST a_rule_that_loses_its_twin_still_finds_its_typed_override(void) {
    harness_t *h = harness_start_with_worker();
    ASSERT(h != NULL);
    ASSERT(add_singbox_twins_group(h));

    cJSON *out = NULL;
    ASSERT_EQ(200, do_request("GET", TWINS_RULES, NULL, &out));
    cJSON *rules = jobj(out, "rules");
    cJSON *r0 = cJSON_GetArrayItem(rules, 0), *r1 = cJSON_GetArrayItem(rules, 1);
    cJSON *domain_rule = strcmp(jstr(r0, "type"), "domain") == 0 ? r0 : r1;
    char id[16];
    snprintf(id, sizeof(id), "%s", jstr(domain_rule, "id"));
    cJSON_Delete(out);
    out = NULL;

    char patch[160];
    snprintf(patch, sizeof(patch), "{\"rules\":[{\"id\":\"%s\",\"enable\":false}]}", id);
    ASSERT_EQ(200, do_request("PATCH", TWINS_RULES, patch, &out));
    cJSON_Delete(out);
    out = NULL;

    firc_id_t gid;
    ASSERT_EQ(FIRC_OK, firc_id_parse(TWINS_GROUP, &gid));
    bool changed = false;
    ASSERT_EQ(FIRC_OK,
             lists_sync_by_request(h->app, h->loop, gid, list0(h->app, gid), 2000, stub_url("/singbox-twin-gone"),
                                   &changed));
    ASSERT(changed);
    char after_id[16];
    ASSERT(nth_rule_id(TWINS_GROUP, 0, after_id, sizeof(after_id)));
    ASSERT_STR_EQm("the id survived the resync (inherited by key)", id, after_id);

    snprintf(patch, sizeof(patch), "{\"rules\":[{\"id\":\"%s\",\"enable\":true}]}", id);
    ASSERT_EQ(200, do_request("PATCH", TWINS_RULES, patch, &out));
    cJSON_Delete(out);
    out = NULL;

    reapply_probe_t p = {.h = h, .id = gid, .enabled = false, .has_typed_override = true};
    ASSERT(on_loop(h, reapply_probe_fn, &p));
    ASSERTm("re-enabled, and it stays that way once overrides are re-derived "
            "(what a sync or a restart does)",
            p.enabled);
    ASSERT_FALSEm("no typed disabling entry remains for it", p.has_typed_override);

    harness_stop(h);
    PASS();
}

static int g_warn_pipe[2];

static const char *warn_log_capture_sync(harness_t *h, firc_id_t id, const char *url) {
    static char buf[4096];
    if (pipe(g_warn_pipe) != 0) { return ""; }
    fcntl(g_warn_pipe[0], F_SETFL, fcntl(g_warn_pipe[0], F_GETFL) | O_NONBLOCK);
    fcntl(g_warn_pipe[1], F_SETFL, fcntl(g_warn_pipe[1], F_GETFL) | O_NONBLOCK);
    firc_log_set_output_floor(FIRC_LOG_WARN);
    firc_log_set_fd(g_warn_pipe[1]);
    bool changed = false;
    lists_sync_by_request(h->app, h->loop, id, list0(h->app, id), 1000, url, &changed);
    firc_log_set_fd(STDOUT_FILENO);
    firc_log_set_output_floor(FIRC_LOG_DEBUG);
    ssize_t n = read(g_warn_pipe[0], buf, sizeof(buf) - 1);
    buf[n > 0 ? n : 0] = '\0';
    close(g_warn_pipe[0]);
    close(g_warn_pipe[1]);
    return buf;
}

typedef struct warn_capture_args {
    harness_t *h;
    firc_id_t id;
    const char *out;
    char url[256];
    sem_t done;
} warn_capture_args_t;

static void *warn_capture_thread(void *arg) {
    warn_capture_args_t *a = arg;
    a->out = warn_log_capture_sync(a->h, a->id, a->url);
    sem_post(&a->done);
    return NULL;
}

/* Catches: a blocking read on the capture pipe hanging the suite when no WARN is logged. */
TEST the_warn_capture_does_not_hang_when_nothing_is_dropped(void) {
    harness_t *h = harness_start_with_worker();
    ASSERT(h != NULL);
    firc_group_t *g = list_group(stub_url("/list"), 0);
    ASSERT(g != NULL);
    firc_id_t id = g->id;
    ASSERT(add_unfetched(h, g));

    warn_capture_args_t a = {.h = h, .id = id, .out = NULL};
    snprintf(a.url, sizeof a.url, "%s", stub_url("/list"));
    ASSERT_EQ(0, sem_init(&a.done, 0, 0));
    pthread_t th;
    ASSERT_EQ(0, pthread_create(&th, NULL, warn_capture_thread, &a));

    struct timespec ts;
    clock_gettime(CLOCK_REALTIME, &ts);
    ts.tv_sec += 3;
    bool returned = sem_timedwait(&a.done, &ts) == 0;
    ASSERTm("the capture returned within 3s instead of hanging", returned);
    if (returned) {
        pthread_join(th, NULL);
        ASSERTm("nothing was dropped, so nothing was logged", a.out == NULL || a.out[0] == '\0');
    } else {
        pthread_detach(th);
    }
    sem_destroy(&a.done);
    harness_stop(h);
    PASS();
}

/* Catches: a dropped-count WARN worded for lines only, wrong for sing-box objects and values. */
TEST the_dropped_count_warn_says_entries_not_lines(void) {
    harness_t *h = harness_start_with_worker();
    ASSERT(h != NULL);
    firc_group_t *g = list_group(stub_url("/junk"), 0);
    ASSERT(g != NULL);
    firc_id_t id = g->id;
    ASSERT(add_unfetched(h, g));

    char url[256];
    snprintf(url, sizeof url, "%s", stub_url("/junk"));
    const char *log = warn_log_capture_sync(h, id, url);
    ASSERTm("the dropped-count WARN fired", strstr(log, "dropped") != NULL);
    ASSERTm("wording true for a line list too: \"entr\", not \"line(s)\"",
            strstr(log, "entr") != NULL);
    ASSERT_FALSEm("the old line-list-only wording is gone", strstr(log, "line(s)") != NULL);
    harness_stop(h);
    PASS();
}

typedef struct arena_probe {
    harness_t *h;
    firc_id_t a, b;
    const char *text_a, *text_b;
    uint64_t seq_a, seq_b;
    firc_sub_sync_state_t state_b;
} arena_probe_t;

static void arena_probe_fn(void *arg) {
    arena_probe_t *p = arg;
    const firc_group_t *ga = firc_ruleset_group(firc_app_find_group_by_id(p->h->app, p->a));
    const firc_group_t *gb = firc_ruleset_group(firc_app_find_group_by_id(p->h->app, p->b));
    p->text_a = ga->lists[0]->rules.text;
    p->seq_a = ga->lists[0]->sync_seq;
    p->text_b = gb->lists[0]->rules.text;
    p->seq_b = gb->lists[0]->sync_seq;
    p->state_b = gb->lists[0]->sync_state;
}

/* Catches: a rule edit that copies or resyncs every group's list instead of the one edited. */
TEST patching_a_list_rule_touches_no_other_group(void) {
    harness_t *h = harness_start_with_worker();
    ASSERT(h != NULL);
    ASSERT(add_two_rule_group(h));
    static const rule_spec_t other[] = {{"c.example.net", "namespace", true}};
    ASSERT(add_on_loop(h, group_with_rules("0b0b0b0b", other, 1)));

    arena_probe_t before = {.h = h};
    ASSERT_EQ(FIRC_OK, firc_id_parse(TWO, &before.a));
    ASSERT_EQ(FIRC_OK, firc_id_parse("0b0b0b0b", &before.b));
    arena_probe_t after = before;
    ASSERT(on_loop(h, arena_probe_fn, &before));

    char first[16];
    ASSERT(nth_rule_id(TWO, 0, first, sizeof(first)));
    char patch[192];
    snprintf(patch, sizeof(patch), "{\"rules\":[{\"id\":\"%s\",\"enable\":false,\"type\":\"domain\"}]}",
             first);
    cJSON *out = NULL;
    ASSERT_EQ(200, do_request("PATCH", TWO_RULES, patch, &out));
    cJSON_Delete(out);
    ASSERT(on_loop(h, arena_probe_fn, &after));
    harness_stop(h);

    ASSERTm("the other group's arena did not move", after.text_b == before.text_b);
    ASSERTm("and nothing was queued for it", before.seq_b == after.seq_b);
    ASSERT_EQ_FMTm("it is still idle", FIRC_SUB_SYNC_IDLE, after.state_b, "%d");
    ASSERTm("the edited group's arena was edited in place, not copied", after.text_a == before.text_a);
    ASSERTm("and no sync was queued for it either", before.seq_a == after.seq_a);
    PASS();
}

TEST sync_unknown_group_is_404(void) {
    harness_t *h = harness_start_with_worker();
    ASSERT(h != NULL);
    ASSERT_EQ(404, do_request("POST", "/api/v1/groups/aabbccdd/lists/" L0 "/sync", NULL, NULL));
    ASSERT_EQ(400, do_request("POST", "/api/v1/groups/nothex!/lists/" L0 "/sync", NULL, NULL));
    harness_stop(h);
    PASS();
}

/* Catches: a sync route that blocks for the fetch and answers its outcome instead of 202. */
TEST sync_answers_202_with_the_record_at_queued(void) {
    harness_t *h = harness_start_with_worker();
    ASSERT(h != NULL);
    ASSERT_EQ(200, create_stub_group("/slow"));
    cJSON *out = NULL;
    ASSERT_EQ(202, do_request("POST", "/api/v1/groups/" GID "/lists/" L0 "/sync", "{}", &out));
    ASSERT(out != NULL);
    ASSERT_STR_EQm("it is the group's record", GID, jstr(out, "id"));
    ASSERT_STR_EQm("the job was accepted, not finished", "queued", list_state_of(out));
    ASSERT_EQ_FMTm("and nothing has arrived yet", 0.0, list_total_of(out), "%f");
    cJSON_Delete(out);
    ASSERT(wait_settled(GID, 5000));
    harness_stop(h);
    PASS();
}

/* Catches: a sync that needs a url in the body, which the WebUI's Sync button does not send. */
TEST sync_without_body_uses_the_lists_url(void) {
    harness_t *h = harness_start_with_worker();
    ASSERT(h != NULL);
    ASSERT_EQ(200, create_stub_group("/list"));
    ASSERT(wait_settled(GID, 5000));
    ASSERT_EQ(202, do_request("POST", "/api/v1/groups/" GID "/lists/" L0 "/sync", NULL, NULL));
    ASSERT(wait_settled(GID, 5000));

    cJSON *out = NULL;
    ASSERT_EQ(200, do_request("GET", "/api/v1/groups/" GID "/lists/" L0 "/rules", NULL, &out));
    cJSON *rules = jobj(out, "rules");
    ASSERT_EQ(2, cJSON_GetArraySize(rules));
    ASSERT_STR_EQ("one.example", jstr(cJSON_GetArrayItem(rules, 0), "rule"));
    cJSON_Delete(out);
    out = NULL;
    ASSERT_EQ(200, do_request("GET", "/api/v1/groups/" GID, NULL, &out));
    ASSERT_EQ_FMT(2.0, list_total_of(out), "%f");
    ASSERT_STR_EQm("it used its own url", stub_url("/list"), jstr(list0_of(out), "url"));
    ASSERT_STR_EQm("and finished", "idle", list_state_of(out));
    cJSON_Delete(out);
    harness_stop(h);
    PASS();
}

/* Catches: the body's url stored only after the fetch, so the worker never sees it. */
TEST sync_with_body_url_stores_the_url_before_queuing(void) {
    harness_t *h = harness_start_with_worker();
    ASSERT(h != NULL);
    ASSERT_EQ(200, create_stub_group("/slow"));
    char body[256];
    snprintf(body, sizeof(body), "{\"url\":\"%s\"}", stub_url("/list2"));
    cJSON *out = NULL;
    ASSERT_EQ(202, do_request("POST", "/api/v1/groups/" GID "/lists/" L0 "/sync", body, &out));
    ASSERT_STR_EQm("the answer already carries it", stub_url("/list2"), jstr(list0_of(out), "url"));
    cJSON_Delete(out);
    out = NULL;
    ASSERT_EQ(200, do_request("GET", "/api/v1/groups/" GID, NULL, &out));
    ASSERT_STR_EQ(stub_url("/list2"), jstr(list0_of(out), "url"));
    cJSON_Delete(out);
    ASSERT(wait_settled(GID, 5000));
    harness_stop(h);
    PASS();
}

static bool read_groups_file(const harness_t *h, char *out, size_t cap) {
    char groups[160];
    snprintf(groups, sizeof(groups), "%s/groups.yaml", h->cfg_dir);
    FILE *f = fopen(groups, "r");
    if (f == NULL) { return false; }
    size_t got = fread(out, 1, cap - 1, f);
    fclose(f);
    out[got] = '\0';
    return true;
}

TEST a_list_sync_does_not_write_a_group_created_without_save(void) {
    harness_t *h = harness_start_saving();
    ASSERT(h != NULL);
    ASSERT_EQ(200, create_stub_group("/list"));
    ASSERT(wait_settled(GID, 5000));
    cJSON *out = NULL;
    ASSERT_EQ(200, do_request("GET", "/api/v1/groups/" GID, NULL, &out));
    ASSERT_EQ_FMT(2.0, jnum(list0_of(out), "rulesTotal"), "%f");
    cJSON_Delete(out);
    char file[8192] = {0};
    bool written = read_groups_file(h, file, sizeof(file));
    ASSERTm("the unsaved group is not on disk", !written || strstr(file, GID) == NULL);
    harness_stop(h);
    PASS();
}

TEST a_url_change_without_save_leaves_the_groups_file_unchanged(void) {
    harness_t *h = harness_start_saving();
    ASSERT(h != NULL);
    char body[256];
    snprintf(body, sizeof(body),
             "{\"id\":\"" GID "\",\"name\":\"g\",\"interface\":\"lo\",\"lists\":[{\"id\":\"" L0 "\",\"fetchVia\":\"wan\",\"url\":\"%s\"}]}",
             stub_url("/list"));
    ASSERT_EQ(200, do_request("POST", "/api/v1/groups?save=true", body, NULL));
    ASSERT(wait_settled(GID, 5000));
    char before[8192] = {0};
    ASSERT(read_groups_file(h, before, sizeof(before)));
    ASSERT(strstr(before, stub_url("/list")) != NULL);

    snprintf(body, sizeof(body), "{\"url\":\"%s\"}", stub_url("/list2"));
    ASSERT_EQ(202, do_request("POST", "/api/v1/groups/" GID "/lists/" L0 "/sync", body, NULL));
    ASSERT(wait_settled(GID, 5000));
    cJSON *out = NULL;
    ASSERT_EQ(200, do_request("GET", "/api/v1/groups/" GID, NULL, &out));
    ASSERT_STR_EQ(stub_url("/list2"), jstr(list0_of(out), "url"));
    cJSON_Delete(out);

    char after[8192] = {0};
    ASSERT(read_groups_file(h, after, sizeof(after)));
    ASSERT_STR_EQ(before, after);
    harness_stop(h);
    PASS();
}


static const char *saved_url_of(cJSON *out) {
    const char *v = jstr(list0_of(out), "savedUrl");
    return v != NULL ? v : "(absent)";
}

TEST the_saved_url_survives_a_sync_and_moves_with_a_save(void) {
    harness_t *h = harness_start_saving();
    ASSERT(h != NULL);
    char body[256];
    snprintf(body, sizeof(body),
             "{\"id\":\"" GID "\",\"name\":\"g\",\"interface\":\"lo\",\"lists\":[{\"id\":\"" L0 "\",\"fetchVia\":\"wan\",\"url\":\"%s\"}]}",
             stub_url("/list"));
    cJSON *out = NULL;
    ASSERT_EQ(200, do_request("POST", "/api/v1/groups", body, &out));
    ASSERT_STR_EQm("never saved", "", saved_url_of(out));
    cJSON_Delete(out);
    out = NULL;
    snprintf(body, sizeof(body),
             "{\"name\":\"g\",\"interface\":\"lo\",\"lists\":[{\"id\":\"" L0 "\",\"fetchVia\":\"wan\",\"url\":\"%s\"}]}",
             stub_url("/list"));
    ASSERT_EQ(200, do_request("PUT", "/api/v1/groups/" GID "?save=true", body, &out));
    ASSERT_STR_EQ(stub_url("/list"), saved_url_of(out));
    cJSON_Delete(out);
    out = NULL;
    ASSERT(wait_settled(GID, 5000));

    snprintf(body, sizeof(body), "{\"url\":\"%s\"}", stub_url("/list2"));
    ASSERT_EQ(202, do_request("POST", "/api/v1/groups/" GID "/lists/" L0 "/sync", body, NULL));
    ASSERT(wait_settled(GID, 5000));
    ASSERT_EQ(200, do_request("GET", "/api/v1/groups/" GID, NULL, &out));
    ASSERT_STR_EQ(stub_url("/list2"), jstr(list0_of(out), "url"));
    ASSERT_STR_EQm("the file still has the old url", stub_url("/list"), saved_url_of(out));
    cJSON_Delete(out);
    out = NULL;

    snprintf(body, sizeof(body),
             "{\"name\":\"g\",\"interface\":\"lo\",\"lists\":[{\"id\":\"" L0 "\",\"fetchVia\":\"wan\",\"url\":\"%s\"}]}",
             stub_url("/list2"));
    ASSERT_EQ(200, do_request("PUT", "/api/v1/groups/" GID, body, &out));
    ASSERT_STR_EQm("a PUT without save keeps it", stub_url("/list"), saved_url_of(out));
    cJSON_Delete(out);
    out = NULL;
    ASSERT_EQ(200, do_request("PUT", "/api/v1/groups/" GID "?save=true", body, &out));
    ASSERT_STR_EQ(stub_url("/list2"), saved_url_of(out));
    cJSON_Delete(out);
    ASSERT(wait_settled(GID, 5000));
    harness_stop(h);
    PASS();
}

typedef struct reload_job {
    firc_app_t *app;
    const char *doc;
    firc_err_t err;
} reload_job_t;

static void reload_on_loop(void *arg) {
    reload_job_t *j = arg;
    firc_config_t c;
    j->err = firc_config_init_defaults(&c);
    if (j->err == FIRC_OK) { j->err = firc_config_load_buffer(&c, j->doc, strlen(j->doc)); }
    if (j->err == FIRC_OK) {
        firc_group_t **groups = c.groups;
        size_t n = c.n_groups;
        c.groups = NULL;
        c.n_groups = 0;
        j->err = firc_app_reload_groups(j->app, groups, n);
    }
    firc_config_clear(&c);
}

TEST a_reload_marks_the_reloaded_urls_saved(void) {
    harness_t *h = harness_start_saving();
    ASSERT(h != NULL);
    char body[256];
    snprintf(body, sizeof(body),
             "{\"id\":\"" GID "\",\"name\":\"g\",\"interface\":\"lo\",\"lists\":[{\"id\":\"" L0 "\",\"fetchVia\":\"wan\",\"url\":\"%s\"}]}",
             stub_url("/list"));
    ASSERT_EQ(200, do_request("POST", "/api/v1/groups?save=true", body, NULL));
    ASSERT(wait_settled(GID, 5000));
    char doc[512];
    snprintf(doc, sizeof(doc),
             "groups:\n  - id: " GID "\n    name: g\n    interface: lo\n    lists:\n      - id: " L0 "\n        url: %s\n",
             stub_url("/list2"));
    reload_job_t j = {.app = h->app, .doc = doc, .err = FIRC_ERR_INVAL};
    ASSERT(on_loop(h, reload_on_loop, &j));
    ASSERT_EQ(FIRC_OK, j.err);
    cJSON *out = NULL;
    ASSERT_EQ(200, do_request("GET", "/api/v1/groups/" GID, NULL, &out));
    ASSERT_STR_EQ(stub_url("/list2"), jstr(list0_of(out), "url"));
    ASSERT_STR_EQ(stub_url("/list2"), saved_url_of(out));
    cJSON_Delete(out);
    ASSERT(wait_settled(GID, 5000));
    harness_stop(h);
    PASS();
}

TEST a_put_without_lists_keeps_the_saved_url(void) {
    harness_t *h = harness_start_saving();
    ASSERT(h != NULL);
    char body[256];
    snprintf(body, sizeof(body),
             "{\"id\":\"" GID "\",\"name\":\"g\",\"interface\":\"lo\",\"lists\":[{\"id\":\"" L0 "\",\"fetchVia\":\"wan\",\"url\":\"%s\"}]}",
             stub_url("/list"));
    ASSERT_EQ(200, do_request("POST", "/api/v1/groups?save=true", body, NULL));
    ASSERT(wait_settled(GID, 5000));
    cJSON *out = NULL;
    ASSERT_EQ(200, do_request("PUT", "/api/v1/groups/" GID, "{\"name\":\"renamed\",\"interface\":\"lo\"}", &out));
    ASSERT_STR_EQ("renamed", jstr(out, "name"));
    ASSERT_STR_EQ(stub_url("/list"), saved_url_of(out));
    cJSON_Delete(out);
    harness_stop(h);
    PASS();
}

static bool cache_file_of(const harness_t *h, const char *url, char *out, size_t cap) {
    char key[17];
    firc_listcache_key(url, key);
    char pattern[160];
    snprintf(pattern, sizeof(pattern), "%s/%s-????????????????", h->lists_dir, key);
    for (int waited = 0; waited <= 5000; waited += 10) {
        glob_t g;
        if (glob(pattern, 0, NULL, &g) == 0) {
            snprintf(out, cap, "%s", g.gl_pathv[0]);
            globfree(&g);
            return true;
        }
        struct timespec ts = {.tv_sec = 0, .tv_nsec = 10 * 1000 * 1000};
        nanosleep(&ts, NULL);
    }
    return false;
}

TEST a_saved_delete_of_a_list_removes_its_cached_body(void) {
    harness_t *h = harness_start_saving();
    ASSERT(h != NULL);
    char body[512];
    char list_url[128];
    snprintf(list_url, sizeof(list_url), "%s", stub_url("/list"));
    snprintf(body, sizeof(body),
             "{\"id\":\"" GID "\",\"name\":\"g\",\"interface\":\"lo\",\"lists\":[{\"id\":\"" L0
             "\",\"fetchVia\":\"wan\",\"url\":\"%s\"},{\"id\":\"b0b0b0b0\",\"fetchVia\":\"wan\",\"url\":\"%s\"}]}",
             list_url, stub_url("/list2"));
    ASSERT_EQ(200, do_request("POST", "/api/v1/groups", body, NULL));
    ASSERT(wait_settled(GID, 5000));
    char kept[192], gone[192];
    ASSERT(cache_file_of(h, list_url, kept, sizeof(kept)));
    ASSERT(cache_file_of(h, stub_url("/list2"), gone, sizeof(gone)));

    snprintf(body, sizeof(body),
             "{\"name\":\"g\",\"interface\":\"lo\",\"lists\":[{\"id\":\"" L0 "\",\"fetchVia\":\"wan\",\"url\":\"%s\"}]}", list_url);
    ASSERT_EQ(200, do_request("PUT", "/api/v1/groups/" GID "?save=true", body, NULL));
    ASSERT(wait_settled(GID, 5000));
    ASSERTm("the deleted list's file is gone", access(gone, F_OK) != 0);
    ASSERTm("the kept list's file stays", access(kept, F_OK) == 0);
    harness_stop(h);
    PASS();
}

/* Catches: a 202 from a daemon whose list worker never started. */
TEST sync_without_a_worker_is_unavailable(void) {
    harness_t *h = harness_start();
    ASSERT(h != NULL);
    ASSERT_EQ(200, create_stub_group("/list"));
    cJSON *out = NULL;
    ASSERT_EQ(503, do_request("POST", "/api/v1/groups/" GID "/lists/" L0 "/sync", NULL, &out));
    ASSERT_STR_EQ("sync unavailable", jstr(out, "error"));
    cJSON_Delete(out);
    harness_stop(h);
    PASS();
}

/* Catches: the url checked before the group id. */
TEST a_sync_for_an_unknown_id_is_404_whatever_url_it_names(void) {
    harness_t *h = harness_start_with_worker();
    ASSERT(h != NULL);
    static const char bad_url[] = "{\"url\":\"ftp://example.com/list.txt\"}";
    ASSERT_EQ(404, do_request("POST", "/api/v1/groups/" GID "/lists/" L0 "/sync", bad_url, NULL));
    ASSERT_EQ(200, create_stub_group("/list"));
    ASSERT_EQ(400, do_request("POST", "/api/v1/groups/" GID "/lists/" L0 "/sync", bad_url, NULL));
    ASSERT(wait_settled(GID, 5000));
    harness_stop(h);
    PASS();
}

/* Catches: an HTML page's reason lost on the way into sync.error. */
TEST a_synced_html_page_ends_in_error_with_the_reason(void) {
    harness_t *h = harness_start_with_worker();
    ASSERT(h != NULL);
    ASSERT_EQ(200, create_stub_group("/html"));
    ASSERT(wait_settled(GID, 5000));
    cJSON *rec = NULL;
    ASSERT_EQ(200, do_request("GET", "/api/v1/groups/" GID, NULL, &rec));
    ASSERT_STR_EQ("error", list_state_of(rec));
    const char *err = jstr(jobj(list0_of(rec), "sync"), "error");
    ASSERTm("the reason names the raw-file fix", err != NULL && strstr(err, "raw") != NULL);
    cJSON_Delete(rec);
    harness_stop(h);
    PASS();
}

/* Catches: a stream sending only the final state, or `done` before any `progress`. */
TEST the_events_stream_reports_progress_then_done(void) {
    harness_t *h = harness_start_with_worker();
    ASSERT(h != NULL);
    ASSERT_EQ(200, create_stub_group("/slow"));

    int fd = stream_open("/api/v1/groups/" GID "/sync/events");
    ASSERT(fd >= 0);
    char buf[8192];
    size_t n = read_stream(fd, buf, sizeof(buf), 5000);
    close(fd);
    ASSERT(n > 0);
    ASSERT(strstr(buf, "Content-Type: text/event-stream\r\n") != NULL);
    ASSERT(strstr(buf, "Cache-Control: no-cache\r\n") != NULL);

    const char *progress = strstr(buf, "event: progress\n");
    const char *done = strstr(buf, "event: done\n");
    ASSERTm("progress arrived", progress != NULL);
    ASSERTm("done arrived", done != NULL);
    ASSERTm("and progress came first", progress < done);
    ASSERT_EQ_FMTm("exactly one done", 1, count_events(buf, "done"), "%d");
    ASSERT_EQ_FMTm("and no error", 0, count_events(buf, "error"), "%d");

    cJSON *ev = event_data(buf, "done");
    ASSERTm("done carries the list", ev != NULL);
    ASSERT_STR_EQm("of the group", GID, jstr(ev, "groupId"));
    ASSERT_STR_EQm("naming the list", L0, jstr(ev, "listId"));
    ASSERT_EQ_FMTm("with the rules that arrived in it", 2.0, jnum(jobj(ev, "list"), "rulesTotal"), "%f");
    ASSERT_STR_EQ("idle", event_list_state(ev));
    cJSON_Delete(ev);
    ASSERTm("the stream is finished", stream_finished(buf, n));
    harness_stop(h);
    PASS();
}

/* Catches: a failed sync ending the stream with `done`, or with nothing. */
TEST the_events_stream_reports_an_error(void) {
    harness_t *h = harness_start_with_worker();
    ASSERT(h != NULL);
    ASSERT_EQ(200, create_stub_group("/slow404"));
    int fd = stream_open("/api/v1/groups/" GID "/sync/events");
    ASSERT(fd >= 0);
    char buf[8192];
    size_t n = read_stream(fd, buf, sizeof(buf), 5000);
    close(fd);
    ASSERT(n > 0);
    ASSERT_EQ_FMTm("one done", 1, count_events(buf, "done"), "%d");
    cJSON *ev = event_data(buf, "done");
    ASSERT(ev != NULL);
    ASSERT_STR_EQm("its list ended in error", "error", event_list_state(ev));
    const char *text = event_list_error(ev);
    ASSERTm("the error names what the server answered", text != NULL && strstr(text, "404") != NULL);
    cJSON_Delete(ev);
    ASSERTm("the stream is finished", stream_finished(buf, n));

    cJSON *rec = NULL;
    ASSERT_EQ(200, do_request("GET", "/api/v1/groups/" GID, NULL, &rec));
    ASSERT_STR_EQm("and the record keeps saying so", "error", list_state_of(rec));
    cJSON_Delete(rec);
    harness_stop(h);
    PASS();
}

/* Catches: a stream for an idle list held open for an event that never comes. */
TEST the_events_stream_for_an_idle_list_answers_one_event_and_closes(void) {
    harness_t *h = harness_start_with_worker();
    ASSERT(h != NULL);
    ASSERT_EQ(200, create_stub_group("/list"));
    ASSERT(wait_settled(GID, 5000));
    int fd = stream_open("/api/v1/groups/" GID "/sync/events");
    ASSERT(fd >= 0);
    char buf[8192];
    size_t n = read_stream(fd, buf, sizeof(buf), 3000);
    close(fd);
    ASSERT(n > 0);
    ASSERT_EQ_FMTm("one done", 1, count_events(buf, "done"), "%d");
    ASSERT_EQ_FMTm("no progress", 0, count_events(buf, "progress"), "%d");
    cJSON *ev = event_data(buf, "done");
    ASSERT(ev != NULL);
    ASSERT_STR_EQ("idle", event_list_state(ev));
    cJSON_Delete(ev);
    ASSERTm("the stream is finished", stream_finished(buf, n));
    harness_stop(h);
    PASS();
}

/* Catches: a stream socket held for an id nothing will ever report on. */
TEST the_events_stream_is_404_for_an_unknown_id(void) {
    harness_t *h = harness_start_with_worker();
    ASSERT(h != NULL);
    ASSERT_EQ(404, do_request("GET", "/api/v1/groups/aabbccdd/sync/events", NULL, NULL));
    ASSERT_EQ(400, do_request("GET", "/api/v1/groups/nothex!/sync/events", NULL, NULL));
    harness_stop(h);
    PASS();
}

/* Catches: a shutdown leaving a stream open, or freeing its entry twice. */
TEST a_stream_still_open_at_shutdown_is_ended(void) {
    harness_t *h = harness_start_with_worker();
    ASSERT(h != NULL);
    ASSERT_EQ(200, create_stub_group("/slow"));
    int fd = stream_open("/api/v1/groups/" GID "/sync/events");
    ASSERT(fd >= 0);
    char head[4096];
    ASSERTm("the stream is open and reporting", read_until_progress(fd, head, sizeof(head)));
    harness_stop(h);
    char rest[4096];
    size_t m = read_stream(fd, rest, sizeof(rest), 3000);
    close(fd);
    ASSERTm("the body is terminated, not truncated", stream_finished(rest, m));
    PASS();
}

/* Catches: a DELETE leaving the stream that watches the group's list open for ever. */
TEST a_delete_ends_the_streams_watching_that_group(void) {
    harness_t *h = harness_start_with_worker();
    ASSERT(h != NULL);
    ASSERT_EQ(200, create_stub_group("/slow"));
    int fd = stream_open("/api/v1/groups/" GID "/sync/events");
    ASSERT(fd >= 0);
    char head[4096];
    ASSERTm("the stream is open and reporting", read_until_progress(fd, head, sizeof(head)));
    ASSERT_EQ(200, do_request("DELETE", "/api/v1/groups/" GID, NULL, NULL));
    char rest[8192];
    size_t m = read_stream(fd, rest, sizeof(rest), 3000);
    close(fd);
    ASSERTm("the stream ended: the body is terminated", stream_finished(rest, m));
    ASSERT_EQ_FMTm("one done", 1, count_events(rest, "done"), "%d");
    cJSON *payload = event_data(rest, "done");
    ASSERT(payload != NULL);
    ASSERT_STR_EQm("its list ended in error", "error", event_list_state(payload));
    ASSERT_STR_EQ("group removed", event_list_error(payload));
    cJSON_Delete(payload);
    harness_stop(h);
    PASS();
}

/* Catches: a `"lists": []` PUT freeing the watched list without ending its stream. */
TEST an_empty_lists_ends_the_open_stream(void) {
    harness_t *h = harness_start_with_worker();
    ASSERT(h != NULL);
    ASSERT_EQ(200, create_stub_group("/slow"));
    int fd = stream_open("/api/v1/groups/" GID "/sync/events");
    ASSERT(fd >= 0);
    char head[4096];
    ASSERTm("the stream is open and reporting", read_until_progress(fd, head, sizeof(head)));
    cJSON *out = NULL;
    ASSERT_EQ(200, do_request("PUT", "/api/v1/groups/" GID,
                              "{\"name\":\"g\",\"interface\":\"lo\",\"lists\":[]}", &out));
    ASSERT_EQm("the answer has no list", 0, lists_n(out));
    cJSON_Delete(out);
    char rest[8192];
    size_t m = read_stream(fd, rest, sizeof(rest), 3000);
    close(fd);
    ASSERTm("the stream ended: the body is terminated", stream_finished(rest, m));
    ASSERT_EQ_FMTm("one done", 1, count_events(rest, "done"), "%d");
    cJSON *payload = event_data(rest, "done");
    ASSERT(payload != NULL);
    ASSERT_STR_EQ("list removed", event_list_error(payload));
    cJSON_Delete(payload);
    harness_stop(h);
    PASS();
}

/* Catches: a superseded sync result ending the stream while the current sync still runs. */
TEST a_stale_result_changes_nothing_observable(void) {
    harness_t *h = harness_start_with_worker();
    ASSERT(h != NULL);
    ASSERT_EQ(200, create_stub_group("/slow"));
    ASSERT_EQ(202, do_request("POST", "/api/v1/groups/" GID "/lists/" L0 "/sync", NULL, NULL));
    int fd = stream_open("/api/v1/groups/" GID "/sync/events");
    ASSERT(fd >= 0);
    char buf[8192];
    size_t n = read_stream(fd, buf, sizeof(buf), 8000);
    close(fd);
    ASSERT(n > 0);
    ASSERT_EQ_FMTm("one done, not two", 1, count_events(buf, "done"), "%d");
    cJSON *ev = event_data(buf, "done");
    ASSERT(ev != NULL);
    ASSERT_EQ_FMT(2.0, jnum(jobj(ev, "list"), "rulesTotal"), "%f");
    ASSERT_STR_EQ("idle", event_list_state(ev));
    cJSON_Delete(ev);
    ASSERT(wait_settled(GID, 5000));
    harness_stop(h);
    PASS();
}

#define NINE "0c0c0c0c"
#define NINE_RULES "/api/v1/groups/" NINE "/lists/" L0 "/rules"

static bool add_nine_rule_group(harness_t *h) {
    static const rule_spec_t nine[] = {
        {"a1.example.com", "namespace", true}, {"a2.example.com", "namespace", true},
        {"a3.example.com", "namespace", true}, {"b4.example.com", "namespace", true},
        {"b5.example.com", "namespace", true}, {"b6.example.com", "namespace", true},
        {"c7.example.net", "domain", false},   {"c8.example.net", "domain", true},
        {"c9.example.net", "domain", true},
    };
    return add_on_loop(h, group_with_rules(NINE, nine, 9));
}

TEST a_page_is_a_window_onto_the_list_in_order(void) {
    harness_t *h = harness_start();
    ASSERT(h != NULL);
    ASSERT(add_nine_rule_group(h));
    cJSON *out = NULL;
    ASSERT_EQ(200, do_request("GET", NINE_RULES "?offset=3&limit=2", NULL, &out));
    ASSERT_EQ_FMT(9.0, jnum(out, "total"), "%f");
    ASSERT_EQ_FMT(9.0, jnum(out, "matched"), "%f");
    ASSERT_EQ_FMT(3.0, jnum(out, "offset"), "%f");
    cJSON *rules = jobj(out, "rules");
    ASSERT_EQ(2, cJSON_GetArraySize(rules));
    ASSERT_STR_EQ("b4.example.com", jstr(cJSON_GetArrayItem(rules, 0), "rule"));
    ASSERT_STR_EQ("b5.example.com", jstr(cJSON_GetArrayItem(rules, 1), "rule"));
    ASSERTm("a rule carries its id", jstr(cJSON_GetArrayItem(rules, 0), "id") != NULL);
    cJSON_Delete(out);
    out = NULL;

    ASSERT_EQ(200, do_request("GET", NINE_RULES, NULL, &out));
    ASSERT_EQ(9, cJSON_GetArraySize(jobj(out, "rules")));
    ASSERT_EQ_FMT(0.0, jnum(out, "offset"), "%f");
    ASSERTm("the seventh keeps its enable",
            cJSON_IsFalse(jobj(cJSON_GetArrayItem(jobj(out, "rules"), 6), "enable")));
    cJSON_Delete(out);
    out = NULL;

    ASSERT_EQ(200, do_request("GET", NINE_RULES "?offset=50", NULL, &out));
    ASSERT_EQ(0, cJSON_GetArraySize(jobj(out, "rules")));
    ASSERT_EQ_FMT(9.0, jnum(out, "total"), "%f");
    cJSON_Delete(out);
    out = NULL;

    ASSERT_EQ(200, do_request("GET", NINE_RULES "?limit=100000", NULL, &out));
    ASSERT_EQ(9, cJSON_GetArraySize(jobj(out, "rules")));
    cJSON_Delete(out);
    out = NULL;

    ASSERT_EQ(404, do_request("GET", "/api/v1/groups/deadbeef/lists/" L0 "/rules", NULL, &out));
    cJSON_Delete(out);
    harness_stop(h);
    PASS();
}

TEST a_search_is_done_by_the_daemon(void) {
    harness_t *h = harness_start();
    ASSERT(h != NULL);
    ASSERT(add_nine_rule_group(h));
    cJSON *out = NULL;
    ASSERT_EQ(200, do_request("GET", NINE_RULES "?q=EXAMPLE.NET&offset=1&limit=1", NULL, &out));
    ASSERT_EQ_FMT(9.0, jnum(out, "total"), "%f");
    ASSERT_EQ_FMT(3.0, jnum(out, "matched"), "%f");
    cJSON *rules = jobj(out, "rules");
    ASSERT_EQ(1, cJSON_GetArraySize(rules));
    ASSERT_STR_EQ("c8.example.net", jstr(cJSON_GetArrayItem(rules, 0), "rule"));
    cJSON_Delete(out);
    out = NULL;
    ASSERT_EQ(200, do_request("GET", NINE_RULES "?q=nothing-here", NULL, &out));
    ASSERT_EQ_FMT(0.0, jnum(out, "matched"), "%f");
    ASSERT_EQ(0, cJSON_GetArraySize(jobj(out, "rules")));
    cJSON_Delete(out);
    harness_stop(h);
    PASS();
}

/* Catches: a search query cut to a fixed-size buffer. */
TEST a_long_query_is_not_truncated(void) {
    harness_t *h = harness_start();
    ASSERT(h != NULL);
    char long_rule[512] = "^";
    for (int i = 0; i < 290; i++) { strcat(long_rule, "a"); }
    strcat(long_rule, "$");
    ASSERT_EQ(292, (int)strlen(long_rule));
    const rule_spec_t one[] = {{long_rule, "regex", true}};
    ASSERT(add_on_loop(h, group_with_rules(TWO, one, 1)));

    char q[512];
    snprintf(q, sizeof(q), "%s?q=", TWO_RULES);
    for (int i = 0; i < 296; i++) { strcat(q, "a"); }
    cJSON *out = NULL;
    ASSERT_EQ(200, do_request("GET", q, NULL, &out));
    ASSERT_EQ_FMT(0.0, jnum(out, "matched"), "%f");
    cJSON_Delete(out);
    out = NULL;

    snprintf(q, sizeof(q), "%s?q=", TWO_RULES);
    for (int i = 0; i < 280; i++) { strcat(q, "A"); }
    ASSERT_EQ(200, do_request("GET", q, NULL, &out));
    ASSERT_EQ_FMT(1.0, jnum(out, "matched"), "%f");
    ASSERT_EQ(1, cJSON_GetArraySize(jobj(out, "rules")));
    cJSON_Delete(out);
    harness_stop(h);
    PASS();
}

/* Catches: offset or limit parsed loosely instead of refused, or a wrong default page size. */
TEST the_page_refuses_a_number_it_cannot_mean(void) {
    harness_t *h = harness_start_with_worker();
    ASSERT(h != NULL);
    ASSERT_EQ(200, create_stub_group("/big"));
    ASSERT(wait_settled(GID, 5000));
    cJSON *out = NULL;
    ASSERT_EQ(200, do_request("GET", "/api/v1/groups/" GID "/lists/" L0 "/rules?limit=1", NULL, &out));
    ASSERT_EQ_FMTm("fixture: the whole stub list arrived", 540.0, jnum(out, "total"), "%f");
    cJSON_Delete(out);
    out = NULL;

    ASSERT_EQ(400, do_request("GET", "/api/v1/groups/" GID "/lists/" L0 "/rules?offset=-1", NULL, &out));
    ASSERT_STR_EQ("invalid offset", jstr(out, "error"));
    cJSON_Delete(out);
    out = NULL;
    ASSERT_EQ(400, do_request("GET", "/api/v1/groups/" GID "/lists/" L0 "/rules?limit=-1", NULL, &out));
    ASSERT_STR_EQ("invalid limit", jstr(out, "error"));
    cJSON_Delete(out);
    out = NULL;
    ASSERT_EQ(400, do_request("GET", "/api/v1/groups/" GID "/lists/" L0 "/rules?limit=abc", NULL, &out));
    ASSERT_STR_EQ("invalid limit", jstr(out, "error"));
    cJSON_Delete(out);
    out = NULL;
    ASSERT_EQ(400, do_request("GET", "/api/v1/groups/" GID "/lists/" L0 "/rules?offset=1x", NULL, &out));
    cJSON_Delete(out);
    out = NULL;

    ASSERT_EQ(200, do_request("GET", "/api/v1/groups/" GID "/lists/" L0 "/rules?limit=0", NULL, &out));
    ASSERT_EQ_FMTm("limit=0 is the default page size", 50, cJSON_GetArraySize(jobj(out, "rules")), "%d");
    cJSON_Delete(out);
    out = NULL;
    ASSERT_EQ(200, do_request("GET", "/api/v1/groups/" GID "/lists/" L0 "/rules", NULL, &out));
    ASSERT_EQ_FMTm("and so is no limit at all", 50, cJSON_GetArraySize(jobj(out, "rules")), "%d");
    cJSON_Delete(out);
    harness_stop(h);
    PASS();
}

/* Catches: `matched` counted over the page, or the offset applied to the rule index. */
TEST an_offset_past_the_last_match_is_an_empty_page_that_still_counts(void) {
    harness_t *h = harness_start_with_worker();
    ASSERT(h != NULL);
    ASSERT_EQ(200, create_stub_group("/big"));
    ASSERT(wait_settled(GID, 5000));
    cJSON *out = NULL;
    ASSERT_EQ(200, do_request("GET", "/api/v1/groups/" GID "/lists/" L0 "/rules?q=h04&offset=99", NULL, &out));
    ASSERT_EQ_FMT(1, cJSON_GetArraySize(jobj(out, "rules")), "%d");
    ASSERT_EQ_FMT(100.0, jnum(out, "matched"), "%f");
    cJSON_Delete(out);
    out = NULL;
    ASSERT_EQ(200, do_request("GET", "/api/v1/groups/" GID "/lists/" L0 "/rules?q=h04&offset=100", NULL, &out));
    ASSERT_EQ_FMT(0, cJSON_GetArraySize(jobj(out, "rules")), "%d");
    ASSERT_EQ_FMT(100.0, jnum(out, "matched"), "%f");
    ASSERT_EQ_FMT(540.0, jnum(out, "total"), "%f");
    ASSERT_EQ_FMT(100.0, jnum(out, "offset"), "%f");
    cJSON_Delete(out);
    out = NULL;
    ASSERT_EQ(200,
              do_request("GET", "/api/v1/groups/" GID "/lists/" L0 "/rules?q=h04&offset=100000", NULL, &out));
    ASSERT_EQ_FMT(0, cJSON_GetArraySize(jobj(out, "rules")), "%d");
    ASSERT_EQ_FMT(100.0, jnum(out, "matched"), "%f");
    cJSON_Delete(out);
    harness_stop(h);
    PASS();
}

/* Catches: list routes on a group without a list answering as if its list were empty. */
TEST list_routes_on_a_manual_group_are_404(void) {
    harness_t *h = harness_start_with_worker();
    ASSERT(h != NULL);
    cJSON *out = NULL;
    ASSERT_EQ(200, do_request("POST", "/api/v1/groups",
                              "{\"id\":\"" GID "\",\"name\":\"hand\",\"interface\":\"lo\"}", &out));
    ASSERT_EQm("fixture: a group with no list", 0, lists_n(out));
    cJSON_Delete(out);

    static const struct {
        const char *method, *path, *body, *error;
    } calls[] = {
        {"GET", "/api/v1/groups/" GID "/lists/" L0 "/rules", NULL, "group has no such list"},
        {"PATCH", "/api/v1/groups/" GID "/lists/" L0 "/rules", "{\"rules\":[]}", "group has no such list"},
        {"POST", "/api/v1/groups/" GID "/lists/" L0 "/sync", NULL, "group has no such list"},
        {"POST", "/api/v1/groups/" GID "/sync", NULL, "group has no list"},
        {"GET", "/api/v1/groups/" GID "/sync/events", NULL, "group has no list"},
    };
    for (size_t i = 0; i < sizeof(calls) / sizeof(calls[0]); i++) {
        out = NULL;
        int code = do_request(calls[i].method, calls[i].path, calls[i].body, &out);
        const char *msg = jstr(out, "error");
        bool says = msg != NULL && strcmp(msg, calls[i].error) == 0;
        cJSON_Delete(out);
        if (code != 404 || !says) {
            fprintf(stderr, "%s %s: %d\n", calls[i].method, calls[i].path, code);
        }
        ASSERT_EQ_FMTm("404", 404, code, "%d");
        ASSERTm("saying what is missing", says);
    }
    harness_stop(h);
    PASS();
}

static int create_two_list_group(const char *path0, const char *path1) {
    char u0[128], u1[128], body[512];
    snprintf(u0, sizeof(u0), "%s", stub_url(path0));
    snprintf(u1, sizeof(u1), "%s", stub_url(path1));
    snprintf(body, sizeof(body),
             "{\"id\":\"" GID "\",\"name\":\"g\",\"interface\":\"lo\",\"lists\":[{\"id\":\"" L0
             "\",\"fetchVia\":\"wan\",\"url\":\"%s\"},{\"id\":\"" L1 "\",\"fetchVia\":\"wan\",\"url\":\"%s\"}]}",
             u0, u1);
    return do_request("POST", "/api/v1/groups", body, NULL);
}

static const char *nth_list_state(cJSON *rec, int i) {
    return jstr(jobj(cJSON_GetArrayItem(jobj(rec, "lists"), i), "sync"), "state");
}

static bool every_list_settled(const char *id, int budget_ms) {
    char path[64];
    snprintf(path, sizeof(path), "/api/v1/groups/%s", id);
    for (int waited = 0; waited <= budget_ms; waited += 10) {
        cJSON *rec = NULL;
        bool settled = do_request("GET", path, NULL, &rec) == 200 && lists_n(rec) > 0;
        for (int i = 0; settled && i < lists_n(rec); i++) {
            const char *st = nth_list_state(rec, i);
            settled = st != NULL && strcmp(st, "queued") != 0 && strcmp(st, "fetching") != 0;
        }
        cJSON_Delete(rec);
        if (settled) { return true; }
        ms_sleep(10);
    }
    return false;
}

static bool stream_has_list_event(const char *stream, const char *name, const char *list_id, const char *state,
                                  const char *error) {
    for (int k = 0; k < events_n(stream); k++) {
        char got[32] = "";
        cJSON *ev = event_at(stream, k, got, sizeof(got));
        const char *lid = jstr(ev, "listId"), *st = event_list_state(ev), *er = event_list_error(ev);
        bool hit = ev != NULL && strcmp(got, name) == 0 && lid != NULL && strcmp(lid, list_id) == 0 &&
                   st != NULL && strcmp(st, state) == 0 && (error == NULL || (er != NULL && strcmp(er, error) == 0));
        cJSON_Delete(ev);
        if (hit) { return true; }
    }
    return false;
}

static size_t read_more(int fd, char *buf, size_t len, size_t cap, int budget_ms) {
    return len + read_stream(fd, buf + len, cap - len, budget_ms);
}

TEST rules_page_of_the_second_list(void) {
    harness_t *h = harness_start();
    ASSERT(h != NULL);
    ASSERT(add_two_list_group(h));
    cJSON *out = NULL;
    ASSERT_EQ(200, do_request("GET", "/api/v1/groups/" GID "/lists/" L1 "/rules", NULL, &out));
    ASSERT_EQ_FMT(3.0, jnum(out, "total"), "%f");
    ASSERT_STR_EQ(L1 "0.example.com", jstr(cJSON_GetArrayItem(jobj(out, "rules"), 0), "rule"));
    cJSON_Delete(out);
    out = NULL;
    ASSERT_EQ(200, do_request("GET", "/api/v1/groups/" GID "/lists/" L0 "/rules", NULL, &out));
    ASSERT_EQ_FMT(2.0, jnum(out, "total"), "%f");
    ASSERT_STR_EQ(L0 "0.example.com", jstr(cJSON_GetArrayItem(jobj(out, "rules"), 0), "rule"));
    cJSON_Delete(out);
    harness_stop(h);
    PASS();
}

TEST patch_names_its_list(void) {
    harness_t *h = harness_start();
    ASSERT(h != NULL);
    ASSERT(add_two_list_group(h));
    cJSON *out = NULL;
    ASSERT_EQ(200, do_request("GET", "/api/v1/groups/" GID "/lists/" L1 "/rules", NULL, &out));
    char rid[FIRC_ID_STR_LEN];
    snprintf(rid, sizeof(rid), "%s", jstr(cJSON_GetArrayItem(jobj(out, "rules"), 0), "id"));
    cJSON_Delete(out);
    out = NULL;
    char body[128];
    snprintf(body, sizeof(body), "{\"rules\":[{\"id\":\"%s\",\"enable\":false}]}", rid);
    ASSERT_EQ(200, do_request("PATCH", "/api/v1/groups/" GID "/lists/" L1 "/rules", body, NULL));
    ASSERT_EQ(200, do_request("GET", "/api/v1/groups/" GID "/lists/" L1 "/rules", NULL, &out));
    ASSERTm("list 1's rule is off", cJSON_IsFalse(jobj(cJSON_GetArrayItem(jobj(out, "rules"), 0), "enable")));
    cJSON_Delete(out);
    out = NULL;
    ASSERT_EQ(200, do_request("GET", "/api/v1/groups/" GID "/lists/" L0 "/rules", NULL, &out));
    cJSON *rules = jobj(out, "rules");
    ASSERT_EQ(2, cJSON_GetArraySize(rules));
    ASSERTm("list 0's rules stay on", cJSON_IsTrue(jobj(cJSON_GetArrayItem(rules, 0), "enable")) &&
                                          cJSON_IsTrue(jobj(cJSON_GetArrayItem(rules, 1), "enable")));
    cJSON_Delete(out);
    harness_stop(h);
    PASS();
}

TEST sync_of_one_list_queues_only_it(void) {
    harness_t *h = harness_start_with_worker();
    ASSERT(h != NULL);
    ASSERT_EQ(200, create_two_list_group("/list", "/list2"));
    ASSERT(every_list_settled(GID, 5000));
    cJSON *out = NULL;
    ASSERT_EQ(202, do_request("POST", "/api/v1/groups/" GID "/lists/" L1 "/sync", NULL, &out));
    ASSERT_STR_EQm("list 0 is left alone", "idle", nth_list_state(out, 0));
    ASSERT_STR_EQm("list 1 is queued", "queued", nth_list_state(out, 1));
    cJSON_Delete(out);
    ASSERT(every_list_settled(GID, 5000));
    harness_stop(h);
    PASS();
}

TEST group_sync_queues_every_list(void) {
    harness_t *h = harness_start_with_worker();
    ASSERT(h != NULL);
    ASSERT_EQ(200, create_two_list_group("/list", "/list2"));
    ASSERT(every_list_settled(GID, 5000));
    cJSON *out = NULL;
    ASSERT_EQ(202, do_request("POST", "/api/v1/groups/" GID "/sync", NULL, &out));
    ASSERT_STR_EQm("it is the group's record", GID, jstr(out, "id"));
    ASSERT_STR_EQ("queued", nth_list_state(out, 0));
    ASSERT_STR_EQ("queued", nth_list_state(out, 1));
    cJSON_Delete(out);
    ASSERT(every_list_settled(GID, 5000));
    out = NULL;
    ASSERT_EQ(404, do_request("POST", "/api/v1/groups/deadbeef/sync", NULL, &out));
    cJSON_Delete(out);
    harness_stop(h);
    PASS();
}

TEST an_unknown_list_id_is_404(void) {
    harness_t *h = harness_start_with_worker();
    ASSERT(h != NULL);
    ASSERT(add_two_list_group(h));
    static const struct {
        const char *method, *path, *body;
    } calls[] = {
        {"GET", "/api/v1/groups/" GID "/lists/deadbeef/rules", NULL},
        {"PATCH", "/api/v1/groups/" GID "/lists/deadbeef/rules", "{\"rules\":[]}"},
        {"POST", "/api/v1/groups/" GID "/lists/deadbeef/sync", NULL},
    };
    for (size_t i = 0; i < sizeof(calls) / sizeof(calls[0]); i++) {
        cJSON *out = NULL;
        ASSERT_EQ(404, do_request(calls[i].method, calls[i].path, calls[i].body, &out));
        ASSERT_STR_EQ("group has no such list", jstr(out, "error"));
        cJSON_Delete(out);
    }
    cJSON *out = NULL;
    ASSERT_EQ(400, do_request("GET", "/api/v1/groups/" GID "/lists/nothex!/rules", NULL, &out));
    ASSERT_STR_EQ("invalid list id", jstr(out, "error"));
    cJSON_Delete(out);
    harness_stop(h);
    PASS();
}

TEST a_sync_url_another_list_holds_is_a_duplicate(void) {
    harness_t *h = harness_start_with_worker();
    ASSERT(h != NULL);
    ASSERT(add_two_list_group(h));
    cJSON *out = NULL;
    ASSERT_EQ(400, do_request("POST", "/api/v1/groups/" GID "/lists/" L1 "/sync", "{\"url\":\"" AT("/a") "\"}", &out));
    ASSERT_STR_EQ("duplicate list url", jstr(out, "error"));
    cJSON_Delete(out);
    out = NULL;
    ASSERT_EQ(400, do_request("POST", "/api/v1/groups/" GID "/lists/" L1 "/sync", "{\"url\":\"ftp://x/l.txt\"}", &out));
    ASSERT_STR_EQ("list url is not supported", jstr(out, "error"));
    cJSON_Delete(out);
    ASSERT_STR_EQm("nothing was stored", AT("/b"), live_list(h, 1)->url);
    harness_stop(h);
    PASS();
}

TEST the_stream_stays_open_until_the_last_list_ends(void) {
    harness_t *h = harness_start_with_worker();
    ASSERT(h != NULL);
    gate_reset();
    ASSERT_EQ(200, create_two_list_group("/slow", "/gate"));
    int fd = stream_open("/api/v1/groups/" GID "/sync/events");
    ASSERT(fd >= 0);
    ASSERTm("list 1 is fetching, so list 0 has ended", wait_gate_entered(1, 5000));
    static char buf[16384];
    size_t n = read_more(fd, buf, 0, sizeof(buf), 300);
    ASSERTm("list 0's end was told", stream_has_list_event(buf, "progress", L0, "idle", NULL));
    ASSERT_FALSEm("the stream is still open", stream_finished(buf, n));
    atomic_store(&g_gate_open, true);
    n = read_more(fd, buf, n, sizeof(buf), 5000);
    close(fd);
    ASSERTm("the stream ended", stream_finished(buf, n));
    ASSERT_EQ_FMT(1, count_events(buf, "done"), "%d");
    ASSERTm("with list 1's end", stream_has_list_event(buf, "done", L1, "idle", NULL));
    ASSERT(every_list_settled(GID, 5000));
    harness_stop(h);
    PASS();
}

TEST removing_a_list_mid_sync_keeps_the_stream_for_the_other(void) {
    harness_t *h = harness_start_with_worker();
    ASSERT(h != NULL);
    gate_reset();
    ASSERT_EQ(200, create_two_list_group("/gate", "/slow"));
    int fd = stream_open("/api/v1/groups/" GID "/sync/events");
    ASSERT(fd >= 0);
    ASSERT(wait_gate_entered(1, 5000));
    char lists[256];
    snprintf(lists, sizeof(lists), "[{\"id\":\"" L0 "\",\"fetchVia\":\"wan\",\"url\":\"%s\"}]", stub_url("/gate"));
    cJSON *out = NULL;
    ASSERT_EQ(200, put_lists(lists, &out));
    ASSERT_EQ(1, lists_n(out));
    cJSON_Delete(out);
    static char buf[16384];
    size_t n = read_more(fd, buf, 0, sizeof(buf), 300);
    ASSERTm("list 1's removal was told", stream_has_list_event(buf, "progress", L1, "error", "list removed"));
    ASSERT_FALSEm("the stream stays for list 0", stream_finished(buf, n));
    atomic_store(&g_gate_open, true);
    n = read_more(fd, buf, n, sizeof(buf), 5000);
    close(fd);
    ASSERTm("the stream ended", stream_finished(buf, n));
    ASSERT_EQ_FMT(1, count_events(buf, "done"), "%d");
    ASSERTm("with list 0's end", stream_has_list_event(buf, "done", L0, "idle", NULL));
    harness_stop(h);
    PASS();
}

TEST the_first_event_restates_every_list(void) {
    harness_t *h = harness_start_with_worker();
    ASSERT(h != NULL);
    ASSERT(add_two_list_group(h));
    int fd = stream_open("/api/v1/groups/" GID "/sync/events");
    ASSERT(fd >= 0);
    static char buf[16384];
    size_t n = read_stream(fd, buf, sizeof(buf), 3000);
    close(fd);
    ASSERTm("the stream ended", stream_finished(buf, n));
    ASSERT_EQ_FMT(2, events_n(buf), "%d");
    char name[32];
    cJSON *ev = event_at(buf, 0, name, sizeof(name));
    ASSERT(ev != NULL);
    ASSERT_STR_EQ("progress", name);
    ASSERT_STR_EQ(GID, jstr(ev, "groupId"));
    ASSERT_STR_EQ(L0, jstr(ev, "listId"));
    ASSERT_EQ_FMT(2.0, jnum(jobj(ev, "list"), "rulesTotal"), "%f");
    cJSON_Delete(ev);
    ev = event_at(buf, 1, name, sizeof(name));
    ASSERT(ev != NULL);
    ASSERT_STR_EQ("done", name);
    ASSERT_STR_EQ(L1, jstr(ev, "listId"));
    ASSERT_EQ_FMT(3.0, jnum(jobj(ev, "list"), "rulesTotal"), "%f");
    cJSON_Delete(ev);
    harness_stop(h);
    PASS();
}

static bool add_group_of_urls(harness_t *h, const char *url0, const char *url1) {
    firc_group_t *g = firc_group_new();
    if (g == NULL) { return false; }
    g->enable = true;
    bool ok = firc_id_parse(GID, &g->id) == FIRC_OK && firc_strset(&g->name, "g") == FIRC_OK &&
              firc_strset(&g->iface, "lo") == FIRC_OK && add_api_list(g, L0, url0, 0) &&
              (url1 == NULL || add_api_list(g, L1, url1, 0));
    if (!ok) {
        firc_group_free(g);
        return false;
    }
    return add_on_loop(h, g);
}

TEST a_group_sync_that_queued_one_list_is_accepted(void) {
    harness_t *h = harness_start_with_worker();
    ASSERT(h != NULL);
    ASSERT(add_group_of_urls(h, "", AT("/b")));
    cJSON *out = NULL;
    ASSERT_EQ(202, do_request("POST", "/api/v1/groups/" GID "/sync", NULL, &out));
    ASSERT_STR_EQm("the list without a url stays idle", "idle", nth_list_state(out, 0));
    ASSERT_STR_EQm("the other was queued", "queued", nth_list_state(out, 1));
    cJSON_Delete(out);
    ASSERT(every_list_settled(GID, 5000));
    harness_stop(h);
    PASS();
}

TEST a_group_sync_that_queued_nothing_is_refused(void) {
    harness_t *h = harness_start_with_worker();
    ASSERT(h != NULL);
    ASSERT(add_group_of_urls(h, "", NULL));
    cJSON *out = NULL;
    ASSERT_EQ(400, do_request("POST", "/api/v1/groups/" GID "/sync", NULL, &out));
    ASSERT_STR_EQ("list has no url to fetch", jstr(out, "error"));
    cJSON_Delete(out);
    harness_stop(h);
    PASS();
}

/* Stops a harness a failed assertion left running, or its port stays bound for later tests. */
static void stop_live_harness(void *ud) {
    (void)ud;
    atomic_store(&g_gate_open, true);
    if (live_harness != NULL) { harness_stop(live_harness); }
    tmpdirs_sweep();
}

#define HOSTS_GROUP "0f0f0f0f"
#define HOSTS_RULES "/api/v1/groups/" HOSTS_GROUP "/lists/" L0 "/rules"

static cJSON *rule_answering(cJSON *page, const char *answer) {
    cJSON *r = NULL;
    cJSON_ArrayForEach(r, jobj(page, "rules")) {
        const char *a = jstr(r, "answer");
        if (a != NULL && strcmp(a, answer) == 0) { return r; }
    }
    return NULL;
}

static firc_group_t *hosts_pair_group(const char *iface) {
    firc_group_t *g = list_group(stub_url("/hosts-pair"), 0);
    if (g == NULL || firc_id_parse(HOSTS_GROUP, &g->id) != FIRC_OK || firc_strset(&g->iface, iface) != FIRC_OK) {
        firc_group_free(g);
        return NULL;
    }
    g->lists[0]->has_body_hash = false;
    return g;
}

static bool answers_on_and_off(const char *on, const char *off) {
    cJSON *page = NULL;
    bool ok = do_request("GET", HOSTS_RULES, NULL, &page) == 200 && cJSON_GetArraySize(jobj(page, "rules")) == 2;
    cJSON *r_on = ok ? rule_answering(page, on) : NULL, *r_off = ok ? rule_answering(page, off) : NULL;
    ok = r_on != NULL && r_off != NULL && cJSON_IsTrue(jobj(r_on, "enable")) && cJSON_IsFalse(jobj(r_off, "enable")) &&
         strcmp(jstr(r_on, "rule"), "a.example") == 0 && strcmp(jstr(r_off, "rule"), "a.example") == 0;
    cJSON_Delete(page);
    return ok;
}

TEST an_override_keyed_by_answer_survives_a_refresh(void) {
    harness_t *h = harness_start_with_worker();
    ASSERT(h != NULL);
    firc_group_t *g = hosts_pair_group("lo");
    ASSERT(g != NULL);
    bool off = false;
    ASSERT_EQ(FIRC_OK, firc_group_list_set_override(
                           g->lists[0], &(firc_sub_rule_key_t){.text = "a.example", .answer = "5.6.7.8"}, NULL, &off));
    char url[128];
    snprintf(url, sizeof url, "%s", stub_url("/hosts-pair"));
    ASSERT(add_then_sync(h, g, url));
    ASSERTm("only the rule with that answer is off", answers_on_and_off("1.2.3.4", "5.6.7.8"));

    firc_id_t gid;
    ASSERT_EQ(FIRC_OK, firc_id_parse(HOSTS_GROUP, &gid));
    bool changed = false;
    ASSERT_EQ(FIRC_OK, lists_sync_by_request(h->app, h->loop, gid, list0(h->app, gid), 2000, url, &changed));
    ASSERTm("and stays so after a refresh", answers_on_and_off("1.2.3.4", "5.6.7.8"));
    harness_stop(h);
    PASS();
}

typedef struct override_probe {
    harness_t *h;
    bool with_answer;
    bool without_answer;
} override_probe_t;

static void override_probe_fn(void *arg) {
    override_probe_t *p = arg;
    firc_id_t gid;
    if (firc_id_parse(HOSTS_GROUP, &gid) != FIRC_OK) { return; }
    const firc_group_t *g = firc_ruleset_group(firc_app_find_group_by_id(p->h->app, gid));
    const firc_sub_override_t *o =
        firc_group_list_find_override(g->lists[0], &(firc_sub_rule_key_t){.text = "a.example", .answer = "5.6.7.8"});
    p->with_answer = o != NULL && o->has_enable && !o->enable;
    p->without_answer = firc_group_list_find_override(g->lists[0], &(firc_sub_rule_key_t){.text = "a.example"}) != NULL;
}

TEST a_patched_rule_keys_its_override_by_answer(void) {
    harness_t *h = harness_start_with_worker();
    ASSERT(h != NULL);
    firc_group_t *g = hosts_pair_group("lo");
    ASSERT(g != NULL);
    char url[128];
    snprintf(url, sizeof url, "%s", stub_url("/hosts-pair"));
    ASSERT(add_then_sync(h, g, url));
    cJSON *page = NULL;
    ASSERT_EQ(200, do_request("GET", HOSTS_RULES, NULL, &page));
    cJSON *target = rule_answering(page, "5.6.7.8");
    ASSERT(target != NULL);
    char patch[160];
    snprintf(patch, sizeof patch, "{\"rules\":[{\"id\":\"%s\",\"enable\":false}]}", jstr(target, "id"));
    cJSON_Delete(page);
    cJSON *out = NULL;
    ASSERT_EQ(200, do_request("PATCH", HOSTS_RULES, patch, &out));
    cJSON_Delete(out);
    override_probe_t p = {.h = h};
    ASSERT(on_loop(h, override_probe_fn, &p));
    ASSERTm("the override names the answer", p.with_answer);
    ASSERT_FALSEm("and reaches no rule without one", p.without_answer);

    char *saved = NULL;
    size_t len = 0;
    ASSERT_EQ(FIRC_OK, firc_config_save_buffer_part(&h->cfg, FIRC_CFG_GROUPS, &saved, &len));
    ASSERTm(saved, strstr(saved, "answer: 5.6.7.8") != NULL);
    ASSERT_FALSEm("two answers of one name are not twins of one type", strstr(saved, "list_type") != NULL);
    free(saved);
    ASSERTm("the other rule is untouched", answers_on_and_off("1.2.3.4", "5.6.7.8"));
    harness_stop(h);
    PASS();
}

static bool live_override_has_answer(harness_t *h) {
    const firc_group_list_t *l = live_list(h, 0);
    if (l == NULL) { return false; }
    const firc_sub_override_t *o =
        firc_group_list_find_override(l, &(firc_sub_rule_key_t){.text = "a.example", .answer = "5.6.7.8"});
    return o != NULL && o->has_enable && !o->enable &&
           firc_group_list_find_override(l, &(firc_sub_rule_key_t){.text = "a.example"}) == NULL;
}

TEST a_group_put_keeps_an_override_answer(void) {
    harness_t *h = harness_start();
    ASSERT(h != NULL);
    firc_group_t *g = list_group(AT("/a"), 0);
    ASSERT(g != NULL);
    ASSERT_EQ(FIRC_OK, firc_id_parse(GID, &g->id));
    bool off = false;
    ASSERT_EQ(FIRC_OK, firc_group_list_set_override(
                           g->lists[0], &(firc_sub_rule_key_t){.text = "a.example", .answer = "5.6.7.8"}, NULL, &off));
    ASSERT(add_on_loop(h, g));

    cJSON *out = NULL;
    ASSERT_EQ(200, put_lists("[{\"id\":\"" L0 "\",\"fetchVia\":\"wan\",\"url\":\"" AT("/a") "\"}]", &out));
    cJSON_Delete(out);
    ASSERTm("a put naming the list keeps it", live_override_has_answer(h));

    out = NULL;
    ASSERT_EQ(200, do_request("PUT", "/api/v1/groups/" GID, "{\"name\":\"g\",\"interface\":\"lo\"}", &out));
    cJSON_Delete(out);
    ASSERTm("a put without lists keeps it", live_override_has_answer(h));
    harness_stop(h);
    PASS();
}

TEST a_list_rule_shows_its_answer(void) {
    harness_t *h = harness_start_with_worker();
    ASSERT(h != NULL);
    firc_group_t *g = hosts_pair_group("lo");
    ASSERT(g != NULL);
    char url[128];
    snprintf(url, sizeof url, "%s", stub_url("/hosts-mixed"));
    ASSERT(add_then_sync(h, g, url));
    cJSON *page = NULL;
    ASSERT_EQ(200, do_request("GET", HOSTS_RULES, NULL, &page));
    ASSERT_EQ(2, cJSON_GetArraySize(jobj(page, "rules")));
    cJSON *bare = cJSON_GetArrayItem(jobj(page, "rules"), 0);
    cJSON *answered = cJSON_GetArrayItem(jobj(page, "rules"), 1);
    ASSERT_STR_EQ("a.lan", jstr(bare, "rule"));
    ASSERT_EQm("a rule without an answer shows none", NULL, jobj(bare, "answer"));
    ASSERT_STR_EQ("b.lan", jstr(answered, "rule"));
    ASSERT_STR_EQ("10.0.0.1", jstr(answered, "answer"));
    ASSERT_STR_EQ("domain", jstr(answered, "type"));
    cJSON_Delete(page);
    harness_stop(h);
    PASS();
}

TEST a_hosts_group_preview_counts_unanswered_rules(void) {
    harness_t *h = harness_start();
    ASSERT(h != NULL);
    char path[256];
    cJSON *out = NULL;
    snprintf(path, sizeof(path), "/api/v1/groups/list/preview?url=%s&hosts=true", stub_url("/hosts-mixed"));
    ASSERT_EQ(200, do_request("GET", path, NULL, &out));
    ASSERT_EQ_FMT(2.0, jnum(out, "total"), "%f");
    ASSERT_EQ_FMT(1.0, jnum(out, "unanswered"), "%f");
    ASSERT_STR_EQ("10.0.0.1", jstr(cJSON_GetArrayItem(jobj(out, "rules"), 1), "answer"));
    cJSON_Delete(out);
    out = NULL;
    snprintf(path, sizeof(path), "/api/v1/groups/list/preview?url=%s", stub_url("/hosts-mixed"));
    ASSERT_EQ(200, do_request("GET", path, NULL, &out));
    ASSERT_EQm("another group's preview has no such count", NULL, jobj(out, "unanswered"));
    cJSON_Delete(out);
    out = NULL;
    snprintf(path, sizeof(path), "/api/v1/groups/list/preview?url=%s&hosts=true", stub_url("/singbox"));
    ASSERT_EQ(200, do_request("GET", path, NULL, &out));
    ASSERT_EQ_FMTm("a sing-box list answers nothing", 2.0, jnum(out, "unanswered"), "%f");
    cJSON_Delete(out);
    harness_stop(h);
    PASS();
}

static firc_group_t *unanswered_group(const char *iface) {
    firc_group_t *g = list_group(stub_url("/hosts-pair"), 0);
    if (g == NULL || firc_id_parse(HOSTS_GROUP, &g->id) != FIRC_OK || firc_strset(&g->iface, iface) != FIRC_OK ||
        firc_sub_rules_push_answer(&g->lists[0]->rules, "a.example", FIRC_RULE_DOMAIN, true, test_random_id(),
                                   "1.2.3.4") != FIRC_OK ||
        firc_sub_rules_push(&g->lists[0]->rules, "b.example", FIRC_RULE_DOMAIN, true, test_random_id()) != FIRC_OK ||
        firc_sub_rules_push(&g->lists[0]->rules, "c.example", FIRC_RULE_DOMAIN, true, test_random_id()) != FIRC_OK) {
        firc_group_free(g);
        return NULL;
    }
    return g;
}

TEST a_hosts_group_list_counts_unanswered_rules(void) {
    harness_t *h = harness_start();
    ASSERT(h != NULL);
    ASSERT(add_on_loop(h, unanswered_group(FIRC_IFACE_HOSTS)));
    cJSON *out = NULL;
    ASSERT_EQ(200, do_request("GET", "/api/v1/groups/" HOSTS_GROUP, NULL, &out));
    ASSERT_EQ_FMT(3.0, list_total_of(out), "%f");
    ASSERT_EQ_FMT(2.0, jnum(list0_of(out), "unanswered"), "%f");
    cJSON_Delete(out);

    int fd = stream_open("/api/v1/groups/" HOSTS_GROUP "/sync/events");
    ASSERT(fd >= 0);
    char buf[8192];
    size_t n = read_stream(fd, buf, sizeof(buf), 3000);
    close(fd);
    ASSERT(n > 0);
    cJSON *ev = event_data(buf, "done");
    ASSERT(ev != NULL);
    ASSERT_EQ_FMTm("the sync stream says it too", 2.0, jnum(jobj(ev, "list"), "unanswered"), "%f");
    cJSON_Delete(ev);
    harness_stop(h);
    PASS();
}

TEST a_routed_group_list_has_no_unanswered_count(void) {
    harness_t *h = harness_start();
    ASSERT(h != NULL);
    ASSERT(add_on_loop(h, unanswered_group("lo")));
    cJSON *out = NULL;
    ASSERT_EQ(200, do_request("GET", "/api/v1/groups/" HOSTS_GROUP, NULL, &out));
    ASSERT_EQ_FMT(3.0, list_total_of(out), "%f");
    ASSERT_EQ(NULL, jobj(list0_of(out), "unanswered"));
    cJSON_Delete(out);
    harness_stop(h);
    PASS();
}

TEST a_rule_edit_naming_an_answer_is_refused(void) {
    harness_t *h = harness_start_with_worker();
    ASSERT(h != NULL);
    firc_group_t *g = hosts_pair_group("lo");
    ASSERT(g != NULL);
    char url[128];
    snprintf(url, sizeof url, "%s", stub_url("/hosts-pair"));
    ASSERT(add_then_sync(h, g, url));
    cJSON *page = NULL;
    ASSERT_EQ(200, do_request("GET", HOSTS_RULES, NULL, &page));
    cJSON *target = rule_answering(page, "5.6.7.8");
    ASSERT(target != NULL);
    char patch[192];
    snprintf(patch, sizeof patch, "{\"rules\":[{\"id\":\"%s\",\"enable\":false,\"answer\":\"9.9.9.9\"}]}",
             jstr(target, "id"));
    cJSON_Delete(page);
    cJSON *out = NULL;
    ASSERT_EQ(400, do_request("PATCH", HOSTS_RULES, patch, &out));
    ASSERTm(jstr(out, "error"), strstr(jstr(out, "error"), "answer") != NULL);
    cJSON_Delete(out);
    page = NULL;
    ASSERT_EQ(200, do_request("GET", HOSTS_RULES, NULL, &page));
    cJSON *after = rule_answering(page, "5.6.7.8");
    ASSERT(after != NULL);
    ASSERTm("the enable half never landed", cJSON_IsTrue(jobj(after, "enable")));
    ASSERT_EQ(NULL, rule_answering(page, "9.9.9.9"));
    cJSON_Delete(page);
    harness_stop(h);
    PASS();
}

GREATEST_MAIN_DEFS();

int main(int argc, char **argv) {
    firc_log_set_output_floor(FIRC_LOG_ERROR);
    firc_sub_fetch_global_init();
    GREATEST_MAIN_BEGIN();
    GREATEST_SET_TEARDOWN_CB(stop_live_harness, NULL);
    RUN_TEST(put_groups_answers_the_carried_list);
    RUN_TEST(a_put_without_lists_keeps_them_null_is_400_and_empty_removes);
    RUN_TEST(a_list_needs_a_supported_url);
    RUN_TEST(creating_a_group_with_a_list_answers_it_queued);
    RUN_TEST(a_duplicate_group_id_is_409);
    RUN_TEST(lastUpdate_in_a_body_is_ignored);
    RUN_TEST(a_new_url_under_the_same_id_keeps_its_overrides);
    RUN_TEST(a_put_of_lists_without_ids_keeps_their_arenas);
    RUN_TEST(a_duplicate_url_in_a_put_is_400);
    RUN_TEST(a_duplicate_id_in_a_put_is_400);
    RUN_TEST(an_absent_interval_takes_the_paired_lists_then_86400);
    RUN_TEST(a_url_whose_list_is_named_by_another_item_is_a_new_list);
    RUN_TEST(an_unknown_id_is_a_new_list_keeping_it);
    RUN_TEST(seventeen_lists_in_a_put_are_400);
    RUN_TEST(a_list_item_must_be_an_object_with_a_valid_id);
    RUN_TEST(the_preview_is_counts_and_a_bounded_sample);
    RUN_TEST(the_preview_says_how_many_lines_it_could_not_use);
    RUN_TEST(the_preview_of_an_html_page_says_so);
    RUN_TEST(the_preview_of_a_sing_box_list_shows_spec_and_counts);
    RUN_TEST(the_preview_requires_a_url);
    RUN_TEST(the_preview_returns_the_parsed_rules);
    RUN_TEST(the_preview_through_a_group_fetches_on_its_mark);
    RUN_TEST(a_preview_whose_group_stops_being_routed_is_cut);
    RUN_TEST(the_preview_through_a_group_resolves_its_host_through_the_group);
    RUN_TEST(the_preview_through_a_group_not_routed_fails_without_a_fetch);
    RUN_TEST(the_preview_refuses_a_group_it_cannot_fetch_through);
    RUN_TEST(the_preview_refuses_a_hosts_group);
    RUN_TEST(the_preview_fetch_failure_is_502);
    RUN_TEST(the_preview_fetch_failure_says_why);
    RUN_TEST(a_preview_in_flight_leaves_the_loop_serving);
    RUN_TEST(a_client_that_leaves_mid_preview_is_forgotten);
    RUN_TEST(previews_past_two_at_once_are_503);
    RUN_TEST(a_preview_in_flight_at_shutdown_is_ended);
    RUN_TEST(a_preview_through_an_unsaved_target_answers_save_first);
    RUN_TEST(a_preview_through_a_down_route_answers_its_reason);
    RUN_TEST(a_preview_through_an_up_route_fetches_on_its_mark);
    RUN_TEST(a_preview_through_a_route_resolves_its_host_on_the_route);
    RUN_TEST(a_target_preview_past_two_at_once_is_503_and_holds_nothing);
    RUN_TEST(a_preview_through_a_route_resolves_by_the_routes_dns);
    RUN_TEST(a_preview_holding_a_mark_is_busy);
    RUN_TEST(a_group_preview_holds_no_route);
    RUN_TEST(the_cut_ends_a_target_preview_and_drops_its_hold);
    RUN_TEST(after_the_cut_no_target_preview_starts);
    RUN_TEST(after_the_cut_a_stray_group_is_still_a_syntax_error);
    RUN_TEST(the_cut_leaves_a_group_preview_running);
    RUN_TEST(the_preview_refuses_a_bad_via);
    RUN_TEST(catalog_is_fetched_once_and_cached);
    RUN_TEST(catalog_passes_its_providers_on);
    RUN_TEST(provider_catalog_is_fetched_beside_the_index_and_kept_apart);
    RUN_TEST(provider_catalog_refuses_a_bad_id);
    RUN_TEST(provider_catalog_refuses_another_providers_sources);
    RUN_TEST(provider_catalog_requires_an_index_entry);
    RUN_TEST(provider_slot_five_reclaims_the_least_recently_used);
    RUN_TEST(provider_slot_five_is_503_while_all_four_fetch);
    RUN_TEST(provider_file_over_512_kib_is_refused);
    RUN_TEST(provider_slots_are_swept_after_their_window);
    RUN_TEST(cold_provider_requests_share_one_index_fetch);
    RUN_TEST(a_failed_catalog_fetch_names_what_failed);
    RUN_TEST(a_failed_cold_index_answers_its_waiting_provider_requests);
    RUN_TEST(a_provider_is_served_from_an_outdated_index_copy);
    RUN_TEST(catalog_requests_share_one_fetch);
    RUN_TEST(catalog_refetches_after_six_hours);
    RUN_TEST(catalog_failure_is_remembered_for_a_minute);
    RUN_TEST(catalog_refetch_failure_serves_the_old_copy_stale);
    RUN_TEST(catalog_fetch_failure_says_why);
    RUN_TEST(catalog_client_leaving_does_not_cancel);
    RUN_TEST(catalog_over_one_mib_is_refused);
    RUN_TEST(catalog_fetch_in_flight_at_stop_is_joined);
    RUN_TEST(provider_fetch_in_flight_at_stop_is_joined);
    RUN_TEST(a_rule_edit_does_not_carry_the_whole_list);
    RUN_TEST(a_rule_edit_whose_save_fails_answers_500);
    RUN_TEST(a_list_interval_outside_uint32_seconds_is_refused);
    RUN_TEST(a_rule_edit_carries_the_list_through_unchanged);
    RUN_TEST(a_rule_edit_body_is_all_or_nothing);
    RUN_TEST(a_rule_edit_is_checked_the_way_every_other_path_is);
    RUN_TEST(patching_a_rule_writes_an_override);
    RUN_TEST(a_list_rule_edit_with_a_strategy_is_refused);
    RUN_TEST(a_second_edit_keeps_the_first);
    RUN_TEST(setting_the_type_back_to_the_guess_removes_the_override);
    RUN_TEST(agreeing_with_the_guess_leaves_the_rule_alone);
    RUN_TEST(patching_a_singbox_rule_measures_against_the_lists_type);
    RUN_TEST(patching_a_singbox_rule_with_a_spec_to_an_unusable_type_is_400);
    RUN_TEST(a_list_rule_cannot_become_a_dscp_rule);
    RUN_TEST(a_rule_edit_naming_proto_or_ports_is_refused);
    RUN_TEST(a_rule_edit_naming_a_comment_is_refused);
    RUN_TEST(a_line_list_override_carries_no_list_type);
    RUN_TEST(a_singbox_twins_override_carries_list_type_and_only_that_twin);
    RUN_TEST(a_rule_that_loses_its_twin_still_finds_its_typed_override);
    RUN_TEST(the_warn_capture_does_not_hang_when_nothing_is_dropped);
    RUN_TEST(the_dropped_count_warn_says_entries_not_lines);
    RUN_TEST(patching_a_list_rule_touches_no_other_group);
    RUN_TEST(sync_unknown_group_is_404);
    RUN_TEST(sync_answers_202_with_the_record_at_queued);
    RUN_TEST(sync_without_body_uses_the_lists_url);
    RUN_TEST(sync_with_body_url_stores_the_url_before_queuing);
    RUN_TEST(a_list_sync_does_not_write_a_group_created_without_save);
    RUN_TEST(a_url_change_without_save_leaves_the_groups_file_unchanged);
    RUN_TEST(the_saved_url_survives_a_sync_and_moves_with_a_save);
    RUN_TEST(a_reload_marks_the_reloaded_urls_saved);
    RUN_TEST(a_put_without_lists_keeps_the_saved_url);
    RUN_TEST(a_saved_delete_of_a_list_removes_its_cached_body);
    RUN_TEST(sync_without_a_worker_is_unavailable);
    RUN_TEST(a_sync_for_an_unknown_id_is_404_whatever_url_it_names);
    RUN_TEST(a_synced_html_page_ends_in_error_with_the_reason);
    RUN_TEST(the_events_stream_reports_progress_then_done);
    RUN_TEST(the_events_stream_reports_an_error);
    RUN_TEST(the_events_stream_for_an_idle_list_answers_one_event_and_closes);
    RUN_TEST(the_events_stream_is_404_for_an_unknown_id);
    RUN_TEST(a_stream_still_open_at_shutdown_is_ended);
    RUN_TEST(a_delete_ends_the_streams_watching_that_group);
    RUN_TEST(an_empty_lists_ends_the_open_stream);
    RUN_TEST(a_stale_result_changes_nothing_observable);
    RUN_TEST(a_page_is_a_window_onto_the_list_in_order);
    RUN_TEST(a_search_is_done_by_the_daemon);
    RUN_TEST(a_long_query_is_not_truncated);
    RUN_TEST(the_page_refuses_a_number_it_cannot_mean);
    RUN_TEST(an_offset_past_the_last_match_is_an_empty_page_that_still_counts);
    RUN_TEST(list_routes_on_a_manual_group_are_404);
    RUN_TEST(rules_page_of_the_second_list);
    RUN_TEST(patch_names_its_list);
    RUN_TEST(sync_of_one_list_queues_only_it);
    RUN_TEST(group_sync_queues_every_list);
    RUN_TEST(an_unknown_list_id_is_404);
    RUN_TEST(a_sync_url_another_list_holds_is_a_duplicate);
    RUN_TEST(the_stream_stays_open_until_the_last_list_ends);
    RUN_TEST(removing_a_list_mid_sync_keeps_the_stream_for_the_other);
    RUN_TEST(the_first_event_restates_every_list);
    RUN_TEST(a_group_sync_that_queued_one_list_is_accepted);
    RUN_TEST(a_group_sync_that_queued_nothing_is_refused);
    RUN_TEST(an_override_keyed_by_answer_survives_a_refresh);
    RUN_TEST(a_patched_rule_keys_its_override_by_answer);
    RUN_TEST(a_group_put_keeps_an_override_answer);
    RUN_TEST(a_list_rule_shows_its_answer);
    RUN_TEST(a_hosts_group_preview_counts_unanswered_rules);
    RUN_TEST(a_hosts_group_list_counts_unanswered_rules);
    RUN_TEST(a_routed_group_list_has_no_unanswered_count);
    RUN_TEST(a_rule_edit_naming_an_answer_is_refused);
    GREATEST_MAIN_END();
}
