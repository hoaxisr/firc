#define _GNU_SOURCE /* NOLINT(bugprone-reserved-identifier) */
#include "greatest.h"
#include "tmpdirs.h"
#include "strategy_test_util.h"
#include "test_ids.h"

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <semaphore.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <linux/if.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#include <cjson/cJSON.h>

#include "fake_rtnl.h"
#include "firc/app.h"
#include "firc/auth.h"
#include "firc/httpd.h"
#include "firc/jwt.h"
#include "firc/log.h"
#include "firc/loop.h"
#include "firc/models.h"
#include "firc/policy_file.h"
#include "firc/rtnl.h"
#include "firc/strategy.h"
#include "firc/strategy_compat.h"
#include "firc/strategy_snapshot.h"
#include "firc/strategy_snapshot_host.h"
#include "firc/sub_fetch.h"
#include "firc/subhdr.h"
#include "firc/tunnel_strategy.h"
#include "firc/tunnels.h"
#include "firc/tunnels_api.h"
#include "firc/tunnels_desync_json.h"
#include "firc/tunrun.h"
#include "firc/tunsubs.h"
#include "firc/version.h"

#include "../../src/tunnels/tunpolicy.h"

#define API_PORT 18143
#define SUB_PORT 18144
#define FAKE "tests/unit/fixtures/fake_tunvless.sh"
#define U "00000000-0000-4000-8000-000000000001"
#define LINK_A "vless://" U "@a.example.invalid:443?security=none#A"
#define LINK_B "vless://" U "@b.example.invalid:443?security=none#B"
#define SUB_URL "http://127.0.0.1:18144/sub?token=s3cr3t"
#define SUB_BODY                                                                                       \
    "vless://" U "@a.example.invalid:443?security=none#A\nvless://" U "@b.example.invalid:443?security=none#B\n" \
    "vless://" U "@c.example.invalid:443?security=none#C\nvless://" U "@d.example.invalid:443?security=none#D\n"
#define HASH                                                                                           \
    "$6$abcdefghijklmnop$EC.xeLW9zNWcX0r23FSpQaV7PG.Ibd4QnLe3w6UC47i3/"                                 \
    "vkPQouEDwvUpGtqFiad5mzQG96cD/LywQiXv9WfH/"

typedef struct {
    fake_rtnl_t *kernel;
    firc_rtnl_t *rtnl;
    firc_loop_t *loop;
    firc_httpd_t *http;
    firc_tunrun_t *run;
    firc_tunsubs_t *subs;
    firc_config_t cfg;
    firc_app_t *app;
    firc_dns_pipeline_t *pipeline;
    firc_tunnels_ctx_t ctx;
    firc_auth_ctx_t auth;
    char dir[64];
    char path[128];
    char cache[128];
    char sysfs[128];
    char starts[128];
    char argv[128];
    char shadow[128];
    char passwd[128];
    char state[128];
    char token[FIRC_JWT_MAX_TOKEN];
    const char *initial;
    pthread_t thread;
    firc_loop_t *sub_loop;
    firc_httpd_t *sub_http;
    pthread_t sub_thread;
    firc_strategy_snapshot_host_t *strat_host;
    firc_snapshot_entry_t *fake_entries;
    firc_snapshot_t fake_snap;
} hx_t;

static hx_t *g_hx;
static const char *g_wan_name;
static bool g_with_pipeline;

/* API test seams for wrapped run functions (default pass-through). */
static bool g_ap_override;
static firc_tun_applied_t g_ap_value;
static bool g_apply_fail;
static bool g_states_override;
static char g_states_id[16];
static int g_states_status = -1;
static char g_states_why[160];
static firc_err_t g_clear_err = FIRC_OK;
static const char *g_snap_doc;
static const firc_snapshot_t *g_snap_result;

static const char *state_dir(void *ud)
{
    return ((hx_t *)ud)->state;
}

static void *loop_main(void *ud)
{
    firc_loop_run(ud);
    return NULL;
}

typedef struct {
    hx_t *h;
    void (*fn)(hx_t *h);
    sem_t done;
} call_t;

static void call_cb(firc_loop_t *loop, void *ud)
{
    (void)loop;
    call_t *c = ud;
    c->fn(c->h);
    sem_post(&c->done);
}

static void on_loop(hx_t *h, void (*fn)(hx_t *h))
{
    call_t c = {h, fn, {{0}}};
    sem_init(&c.done, 0, 0);
    if (firc_loop_post(h->loop, call_cb, &c) == FIRC_OK) {
        sem_wait(&c.done);
    }
    sem_destroy(&c.done);
}

static void apply_text(hx_t *h, const char *doc)
{
    firc_tunnels_t t = {0};
    firc_tun_err_t e = {0};
    if (firc_tunnels_load_buffer(&t, doc, strlen(doc), &e) != FIRC_OK) {
        fprintf(stderr, "config: %s: %s\n", e.where, e.why);
        return;
    }
    (void)firc_tunnels_save_file(&t, h->path);
    (void)firc_tunrun_apply(h->run, &t);
    firc_tunnels_free(&t);
}

static void attach_snapshot_cb(hx_t *h)
{
    firc_strategy_snapshot_host_t *host = strat_test_host(g_snap_doc);
    if (host == NULL) {
        g_snap_result = NULL;
        return;
    }
    firc_strategy_snapshot_host_free(h->strat_host);
    free(h->fake_entries);
    h->fake_entries = NULL;
    memset(&h->fake_snap, 0, sizeof h->fake_snap);
    h->strat_host = host;
    const firc_snapshot_t *snap = strat_test_snap(host);
    h->ctx.strategies = snap;
    firc_tunrun_set_strategies(h->run, snap);
    firc_tunrun_set_strategy_host(h->run, host);
    g_snap_result = snap;
}

/* Attaches a real host snapshot (D1-only for NULL, D1 + one D2 document otherwise). */
static const firc_snapshot_t *hx_attach_snapshot(hx_t *h, const char *d2_doc)
{
    g_snap_doc = d2_doc;
    g_snap_result = NULL;
    on_loop(h, attach_snapshot_cb);
    g_snap_doc = NULL;
    return g_snap_result;
}

/* Makes a shallow entry copy (strings still owned by the host) and points ctx/run at it. */
static firc_snapshot_t *hx_fake_snapshot(hx_t *h, const firc_snapshot_t *base)
{
    free(h->fake_entries);
    h->fake_entries = strat_test_clone_entries(base, &h->fake_snap);
    if (h->fake_entries == NULL) {
        return NULL;
    }
    h->fake_snap.entries = h->fake_entries;
    h->ctx.strategies = &h->fake_snap;
    firc_tunrun_set_strategies(h->run, &h->fake_snap);
    return &h->fake_snap;
}

static bool lo_is_wan_when_named(const char *const *link, size_t n, bool *wan, void *ud)
{
    (void)ud;
    for (size_t i = 0; i < n; i++) { wan[i] = g_wan_name != NULL && strcmp(link[i], g_wan_name) == 0; }
    return true;
}

static void bring_up(hx_t *h)
{
    static const char *const link[] = {"lo"};
    const firc_tunrun_lan_t lan = {link, 1, lo_is_wan_when_named, NULL};
    h->run = firc_tunrun_new(h->loop, h->rtnl, 4300u, FAKE, &lan);
    h->subs = firc_tunsubs_new(h->loop, h->cache, firc_tunrun_bodies_changed, h->run);
    firc_subhdr_set_t defaults;
    firc_subhdr_defaults("6e58d9776d738a31", "5.01.C.6.0-1", "Ultra (KN-1810)", &defaults);
    firc_tunsubs_set_defaults(h->subs, &defaults);
    firc_tunrun_set_subs(h->run, h->subs);
    h->ctx.run = h->run;
    h->ctx.subs = h->subs;
    firc_tunrun_set_strategies(h->run, h->ctx.strategies);
    if (h->initial != NULL) {
        apply_text(h, h->initial);
    }
}

static void bring_down(hx_t *h)
{
    firc_tunnels_api_close(&h->ctx);
    firc_tunrun_set_subs(h->run, NULL);
    firc_tunsubs_free(h->subs);
    firc_tunrun_free(h->run);
}

static const char *g_sub_body = SUB_BODY;

static void h_sub(firc_http_req_t *req, firc_http_res_t *res, void *ud)
{
    (void)req;
    (void)ud;
    firc_http_res_write(res, 200, "text/plain", (const uint8_t *)g_sub_body, strlen(g_sub_body));
}

static void write_file(const char *path, const char *text)
{
    FILE *f = fopen(path, "we");
    if (f != NULL) {
        fputs(text, f);
        fclose(f);
    }
}

static void write_counter(hx_t *h, const char *dev, const char *which, unsigned long long v)
{
    char p[256];
    snprintf(p, sizeof p, "%s/%s", h->sysfs, dev);
    mkdir(p, 0700);
    snprintf(p, sizeof p, "%s/%s/statistics", h->sysfs, dev);
    mkdir(p, 0700);
    snprintf(p, sizeof p, "%s/%s/statistics/%s", h->sysfs, dev, which);
    char text[32];
    snprintf(text, sizeof text, "%llu\n", v);
    write_file(p, text);
}

static void add_group(hx_t *h, const char *name, const char *iface)
{
    firc_group_t *g = firc_group_new();
    g->id = test_random_id();
    g->enable = false;
    (void)firc_strset(&g->name, name);
    (void)firc_strset(&g->iface, iface);
    (void)firc_app_add_group(h->app, g);
}

static void add_list_group(hx_t *h, const char *name, const char *first, const char *second)
{
    firc_group_t *g = firc_group_new();
    g->id = test_random_id();
    g->enable = false;
    (void)firc_strset(&g->name, name);
    const char *const names[] = {first, second};
    (void)firc_group_set_ifaces(g, names, 2);
    (void)firc_app_add_group(h->app, g);
}

static hx_t *hx_start(const char *initial, unsigned link_flags)
{
    hx_t *h = calloc(1, sizeof *h);
    snprintf(h->dir, sizeof h->dir, "/tmp/firc_tunapi_XXXXXX");
    if (tmpdirs_make(h->dir) == NULL) {
        free(h);
        return NULL;
    }
    snprintf(h->path, sizeof h->path, "%s/tunnels.yaml", h->dir);
    snprintf(h->cache, sizeof h->cache, "%s/cache", h->dir);
    snprintf(h->sysfs, sizeof h->sysfs, "%s/net", h->dir);
    mkdir(h->sysfs, 0700);
    snprintf(h->starts, sizeof h->starts, "%s/starts", h->dir);
    snprintf(h->argv, sizeof h->argv, "%s/argv", h->dir);
    snprintf(h->shadow, sizeof h->shadow, "%s/shadow", h->dir);
    snprintf(h->passwd, sizeof h->passwd, "%s/passwd", h->dir);
    snprintf(h->state, sizeof h->state, "%s/state", h->dir);
    mkdir(h->state, 0700);
    write_file(h->shadow, "admin:" HASH ":19000:0:99999:7:::\n");
    write_file(h->passwd, "");
    setenv("FAKE_STARTS_OUT", h->starts, 1);
    setenv("FAKE_ARGV_OUT", h->argv, 1);
    unsetenv("FAKE_STDIN_OUT");
    h->initial = initial;
    h->kernel = fake_rtnl_start(&h->rtnl);
    if (h->kernel == NULL) {
        free(h);
        return NULL;
    }
    if (firc_loop_create(&h->loop) != FIRC_OK) {
        fake_rtnl_stop(h->kernel);
        free(h);
        return NULL;
    }
    fake_rtnl_set_link_flags(h->kernel, link_flags);
    firc_config_init_defaults(&h->cfg);
    free(h->cfg.app.link[0]);
    h->cfg.app.link[0] = strdup("lo");
    firc_strset(&h->cfg.app.speedtest.host, "192.0.2.10");
    if (g_with_pipeline) {
        h->pipeline = firc_dns_pipeline_create();
    }
    firc_app_deps_t deps = {.cfg = &h->cfg, .loop = h->loop, .pipeline = h->pipeline};
    h->app = firc_app_create(&deps);
    if (h->app == NULL) {
        return NULL;
    }
    add_group(h, "via-tunnel", "tunvless0");
    add_group(h, "elsewhere", "eth0");
    add_list_group(h, "second-entry", "nwg9", "tunvless0");
    h->ctx.app = h->app;
    h->ctx.path = h->path;
    h->ctx.binary = FAKE;
    h->ctx.sysfs_net = h->sysfs;
    h->auth.state_dir = state_dir;
    h->auth.ud = h;
    h->auth.shadow_path = h->shadow;
    h->auth.passwd_path = h->passwd;
    if (firc_auth_authenticate_from(h->shadow, h->passwd, h->state, "admin", "hunter2", h->token, sizeof h->token) !=
        FIRC_OK) {
        return NULL;
    }
    if (firc_httpd_create(h->loop, &h->http) != FIRC_OK) {
        return NULL;
    }
    firc_tunnels_register_routes(h->http, &h->ctx);
    firc_httpd_set_middleware(h->http, firc_auth_middleware, &h->auth);
    if (firc_httpd_listen_tcp(h->http, "127.0.0.1", API_PORT) != FIRC_OK) {
        return NULL;
    }
    if (firc_loop_create(&h->sub_loop) != FIRC_OK || firc_httpd_create(h->sub_loop, &h->sub_http) != FIRC_OK) {
        return NULL;
    }
    firc_httpd_route(h->sub_http, "GET", "/sub", h_sub, NULL);
    if (firc_httpd_listen_tcp(h->sub_http, "127.0.0.1", SUB_PORT) != FIRC_OK) {
        return NULL;
    }
    /* musl's default pthread stack is 128 KiB; the event loop's state snapshots need more. */
    pthread_attr_t attr;
    if (pthread_attr_init(&attr) != 0) {
        return NULL;
    }
    if (pthread_attr_setstacksize(&attr, (size_t)1024u * 1024u) != 0) {
        pthread_attr_destroy(&attr);
        return NULL;
    }
    if (pthread_create(&h->sub_thread, &attr, loop_main, h->sub_loop) != 0 ||
        pthread_create(&h->thread, &attr, loop_main, h->loop) != 0) {
        pthread_attr_destroy(&attr);
        return NULL;
    }
    pthread_attr_destroy(&attr);
    on_loop(h, bring_up);
    g_hx = h;
    return h;
}

static void hx_stop(hx_t *h)
{
    if (h == NULL) {
        return;
    }
    on_loop(h, bring_down);
    firc_strategy_snapshot_host_free(h->strat_host);
    h->strat_host = NULL;
    free(h->fake_entries);
    h->fake_entries = NULL;
    firc_loop_stop(h->loop);
    pthread_join(h->thread, NULL);
    firc_httpd_destroy(h->http);
    firc_loop_stop(h->sub_loop);
    pthread_join(h->sub_thread, NULL);
    firc_httpd_destroy(h->sub_http);
    firc_loop_destroy(h->sub_loop);
    firc_app_destroy(h->app);
    if (h->pipeline != NULL) {
        firc_dns_pipeline_destroy(h->pipeline);
    }
    firc_config_clear(&h->cfg);
    firc_loop_destroy(h->loop);
    firc_rtnl_close(h->rtnl);
    fake_rtnl_stop(h->kernel);
    free(h);
    g_hx = NULL;
    while (waitpid(-1, NULL, WNOHANG) > 0) {
    }
}

static struct {
    int p[2];
    bool open;
    uint32_t recheck;
    bool pol_failed;
} g_rt;

static char g_wake_dir[64];

static void teardown(void *ud)
{
    (void)ud;
    g_clear_err = FIRC_OK;
    g_ap_override = false;
    memset(&g_ap_value, 0, sizeof g_ap_value);
    g_apply_fail = false;
    g_states_override = false;
    g_states_id[0] = 0;
    g_states_status = -1;
    g_states_why[0] = 0;
    hx_stop(g_hx);
    g_wan_name = NULL;
    g_with_pipeline = false;
    unsetenv("FAKE_AFTER");
    unsetenv("FAKE_STDIN_DIR");
    g_sub_body = SUB_BODY;
    if (g_wake_dir[0] != 0) {
        g_wake_dir[0] = 0;
    }
    setenv("FAKE_MODE", "ok", 1);
    unsetenv("FAKE_EVENTS");
    unsetenv("FIRC_DESYNC_POLICY");
    unsetenv("FIRC_TUNNELS_CACHE_DIR");
    unsetenv("FAKE_POLICY_EVENTS");
    unsetenv("FAKE_POLICY_STATE");
    unsetenv("FAKE_POLICY_GEN");
    unsetenv("FAKE_POLICY_SAVE_ERROR");
    unsetenv("FAKE_POLICY_CLEAR_MODE");
    unsetenv("FAKE_POLICY_CLEAR_ERROR");
    unsetenv("FAKE_POLICY_CLEAR_DELAY");
    if (g_rt.open) {
        close(g_rt.p[0]);
        close(g_rt.p[1]);
        g_rt.open = false;
    }
    tmpdirs_sweep();
}

static int connect_api(void)
{
    int fd = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (fd < 0) { return -1; }
    struct sockaddr_in sa = {0};
    sa.sin_family = AF_INET;
    sa.sin_port = htons(API_PORT);
    inet_pton(AF_INET, "127.0.0.1", &sa.sin_addr);
    for (int i = 0; i < 50; i++) {
        if (connect(fd, (struct sockaddr *)&sa, sizeof sa) == 0) {
            return fd;
        }
        struct timespec ts = {0, 10000000};
        nanosleep(&ts, NULL);
    }
    close(fd);
    return -1;
}

static int send_request(const char *method, const char *path, const char *body, bool auth)
{
    int fd = connect_api();
    if (fd < 0) {
        return -1;
    }
    size_t len = body != NULL ? strlen(body) : 0;
    size_t cap = len + 4096;
    char *req = malloc(cap);
    char authz[FIRC_JWT_MAX_TOKEN + 40] = "";
    if (auth) {
        snprintf(authz, sizeof authz, "Authorization: Bearer %s\r\n", g_hx->token);
    }
    int n = snprintf(req, cap,
                     "%s %s HTTP/1.1\r\nHost: x\r\n%sContent-Type: application/json\r\nContent-Length: %zu\r\n"
                     "Connection: close\r\n\r\n%s",
                     method, path, authz, len, body != NULL ? body : "");
    ssize_t sent = send(fd, req, (size_t)n, MSG_NOSIGNAL);
    free(req);
    if (sent != n) {
        close(fd);
        return -1;
    }
    return fd;
}

static int read_answer(int fd, char *raw, size_t cap, int wait_s)
{
    struct timeval tv = {wait_s, 0};
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);
    size_t total = 0;
    for (;;) {
        if (total >= cap - 1) {
            break;
        }
        ssize_t n = recv(fd, raw + total, cap - 1 - total, 0);
        if (n <= 0) {
            break;
        }
        total += (size_t)n;
    }
    raw[total] = 0;
    close(fd);
    int status = 0;
    sscanf(raw, "HTTP/1.1 %d", &status);
    return status;
}

static char g_raw[262144];

static int call_api(const char *method, const char *path, const char *body, cJSON **out)
{
    int fd = send_request(method, path, body, true);
    if (fd < 0) {
        return -1;
    }
    int status = read_answer(fd, g_raw, sizeof g_raw, 15);
    if (out != NULL) {
        const char *b = strstr(g_raw, "\r\n\r\n");
        *out = b != NULL ? cJSON_Parse(b + 4) : NULL;
    }
    return status;
}

static const cJSON *at(const cJSON *o, const char *k)
{
    return cJSON_GetObjectItemCaseSensitive(o, k);
}

static const cJSON *tunnel_named(const cJSON *ans, const char *id)
{
    const cJSON *t;
    cJSON_ArrayForEach(t, at(ans, "tunnels"))
    {
        const cJSON *i = at(t, "id");
        if (cJSON_IsString(i) && strcmp(i->valuestring, id) == 0) {
            return t;
        }
    }
    return NULL;
}

static bool same_json(const cJSON *got, const char *want_text)
{
    cJSON *want = cJSON_Parse(want_text);
    bool same = want != NULL && cJSON_Compare(got, want, true);
    if (!same) {
        char *g = cJSON_PrintUnformatted(got);
        fprintf(stderr, "got:  %s\nwant: %s\n", g != NULL ? g : "(null)", want_text);
        free(g);
    }
    cJSON_Delete(want);
    return same;
}

static int64_t now_ms(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (int64_t)ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
}

static void sleep_ms(int ms)
{
    struct timespec ts = {ms / 1000, (long)(ms % 1000) * 1000000L};
    nanosleep(&ts, NULL);
}

static size_t slurp(const char *path, char *buf, size_t cap)
{
    buf[0] = 0;
    FILE *f = fopen(path, "re");
    if (f == NULL) {
        return 0;
    }
    size_t n = fread(buf, 1, cap - 1, f);
    buf[n] = 0;
    fclose(f);
    return n;
}

static int lines_of(const char *path, const char *prefix)
{
    char buf[4096];
    slurp(path, buf, sizeof buf);
    int n = 0;
    size_t pl = strlen(prefix);
    for (const char *p = buf; *p != 0;) {
        if (strncmp(p, prefix, pl) == 0) {
            n++;
        }
        const char *nl = strchr(p, '\n');
        if (nl == NULL) {
            break;
        }
        p = nl + 1;
    }
    return n;
}

static bool wait_for_status(const char *id, const char *status, int ms)
{
    int64_t end = now_ms() + ms;
    while (now_ms() < end) {
        cJSON *ans = NULL;
        call_api("GET", "/api/v1/tunnels/state", NULL, &ans);
        const cJSON *t = tunnel_named(ans, id);
        bool hit = t != NULL && cJSON_IsString(at(t, "status")) && strcmp(at(t, "status")->valuestring, status) == 0;
        cJSON_Delete(ans);
        if (hit) {
            return true;
        }
        sleep_ms(30);
    }
    return false;
}

/* Waits for the post-restart applied state rather than a transient old-child "up" during termination. */
static bool wait_for_applied(const char *id, const char *mode, const char *strategy, int ms)
{
    int64_t end = now_ms() + ms;
    while (now_ms() < end) {
        cJSON *ans = NULL;
        call_api("GET", "/api/v1/tunnels/state", NULL, &ans);
        const cJSON *t = tunnel_named(ans, id);
        const cJSON *st = t != NULL ? at(t, "strategyApplyState") : NULL;
        const cJSON *m = t != NULL ? at(t, "appliedStrategyMode") : NULL;
        const cJSON *s = t != NULL ? at(t, "appliedStrategy") : NULL;
        bool hit = t != NULL && cJSON_IsString(at(t, "status")) && strcmp(at(t, "status")->valuestring, "up") == 0 &&
                   cJSON_IsString(st) && strcmp(st->valuestring, "applied") == 0 && cJSON_IsString(m) &&
                   strcmp(m->valuestring, mode) == 0 &&
                   (strategy != NULL ? (cJSON_IsString(s) && strcmp(s->valuestring, strategy) == 0) : s == NULL);
        cJSON_Delete(ans);
        if (hit) {
            return true;
        }
        sleep_ms(30);
    }
    return false;
}

#define FULL_TUN                                                                                    \
    "tunnels:\n  - id: a\n    device: tunvless0\n    description: PRAW-1\n    sources:\n"               \
    "      - id: 0000000a\n        link: \"" LINK_A "\"\n"                                           \
    "      - id: 0000000b\n        subscription: { name: P, url: \"" SUB_URL "\", interval: 1h }\n"   \
    "    filter: \"^(A|B)$\"\n    filterNot: \"^X\"\n    order: [\"0000000b:B\"]\n    exclude: [\"0000000b:C\"]\n"          \
    "    active: 2\n    by: site\n    interval: 30s\n    silence: 10s\n"                             \
    "    advanced: { timeout: 5s, insecure: true, ca: /etc/ca.pem }\n"                               \
    "  - id: b\n    device: tunvless1\n    enable: false\n    uplink: \"iface:eth9\"\n"

/* catches: a field missing, renamed or typed differently from the agreed tunnel shape */
TEST get_answers_every_tunnel_in_the_agreed_shape(void)
{
    ASSERT(hx_start(FULL_TUN, 0) != NULL);
    cJSON *ans = NULL;
    ASSERT_EQ(200, call_api("GET", "/api/v1/tunnels", NULL, &ans));
    ASSERT(same_json(ans,
                     "{\"tunnels\":[{\"id\":\"a\",\"device\":\"tunvless0\",\"description\":\"PRAW-1\",\"enable\":true,\"routerPolicies\":false,"
                     "\"uplink\":{\"kind\":\"auto\",\"ref\":\"\"},"
                     "\"sources\":[{\"id\":\"0000000a\",\"kind\":\"link\",\"link\":\"" LINK_A "\"},"
                     "{\"id\":\"0000000b\",\"kind\":\"subscription\",\"name\":\"P\",\"url\":\"" SUB_URL "\","
                     "\"interval\":3600}],"
                     "\"filter\":\"^(A|B)$\",\"filterNot\":\"^X\",\"order\":[\"0000000b:B\"],\"exclude\":[\"0000000b:C\"],\"inbounds\":[],"
                     "\"active\":2,\"by\":\"site\",\"interval\":30,\"silence\":10,\"failback\":true,\"desync\":false,"
                     "\"advanced\":{\"timeout\":5,\"insecure\":true,\"ca\":\"/etc/ca.pem\",\"fingerprint\":\"\",\"kernelTcp\":false}},"
                     "{\"id\":\"b\",\"device\":\"tunvless1\",\"description\":\"\",\"enable\":false,\"routerPolicies\":false,"
                     "\"uplink\":{\"kind\":\"iface\",\"ref\":\"eth9\"},\"sources\":[],"
                     "\"filter\":\"\",\"filterNot\":\"\",\"order\":[],\"exclude\":[],\"inbounds\":[],"
                     "\"active\":1,\"by\":\"connection\",\"interval\":60,\"silence\":20,\"failback\":true,\"desync\":false,"
                     "\"advanced\":{\"timeout\":8,\"insecure\":false,\"ca\":\"\",\"fingerprint\":\"\",\"kernelTcp\":false}}]}"));
    cJSON_Delete(ans);
    PASS();
}

#define PUT_TWO                                                                                     \
    "{\"tunnels\":[{\"id\":\"a\",\"device\":\"tunvless0\",\"sources\":[{\"kind\":\"link\",\"link\":\"" \
    "%s\"}]},{\"id\":\"b\",\"device\":\"tunvless1\",\"enable\":false,\"uplink\":{\"kind\":\"tunnel\","  \
    "\"ref\":\"a\"},\"interval\":45,\"advanced\":{\"timeout\":3}}]}"

/* catches: a PUT not written to disk, written readable by others, or a live node update named as a restart */
TEST put_saves_0600_applies_and_names_the_restarted(void)
{
    ASSERT(hx_start(NULL, 0) != NULL);
    char body[1024];
    snprintf(body, sizeof body, PUT_TWO, LINK_A);
    cJSON *ans = NULL;
    ASSERT_EQ(200, call_api("PUT", "/api/v1/tunnels", body, &ans));
    ASSERT(same_json(at(ans, "restarted"), "[\"tunvless0\"]"));
    ASSERT(same_json(at(ans, "updated"), "[]"));
    const cJSON *b = tunnel_named(ans, "b");
    ASSERT(same_json(at(b, "uplink"), "{\"kind\":\"tunnel\",\"ref\":\"a\"}"));
    ASSERT_EQ(45, at(b, "interval")->valueint);
    ASSERT_EQ(3, at(at(b, "advanced"), "timeout")->valueint);
    const cJSON *src = cJSON_GetArrayItem(at(tunnel_named(ans, "a"), "sources"), 0);
    ASSERT(cJSON_IsString(at(src, "id")) && strlen(at(src, "id")->valuestring) == 8);
    cJSON_Delete(ans);
    struct stat st;
    ASSERT_EQ(0, stat(g_hx->path, &st));
    ASSERT_EQ_FMT(0600u, (unsigned)(st.st_mode & 0777), "%o");
    firc_tunnels_t saved = {0};
    ASSERT_EQ(FIRC_OK, firc_tunnels_load_file(&saved, g_hx->path, NULL));
    ASSERT_EQ_FMT((size_t)2, saved.n, "%zu");
    ASSERT_STR_EQ(LINK_A, saved.t[0].src[0].link);
    ASSERT_EQ(FIRC_UPLINK_TUNNEL, saved.t[1].uplink);
    ASSERT_EQ(45, saved.t[1].interval_s);
    firc_tunnels_free(&saved);
    int64_t end = now_ms() + 2000;
    while (lines_of(g_hx->starts, "tunvless0 ") < 1 && now_ms() < end) {
        sleep_ms(20);
    }
    ASSERT_EQ(1, lines_of(g_hx->starts, "tunvless0 "));

    ASSERT_EQ(200, call_api("PUT", "/api/v1/tunnels", body, &ans));
    ASSERT(same_json(at(ans, "restarted"), "[]"));
    ASSERT(same_json(at(ans, "updated"), "[]"));
    cJSON_Delete(ans);

    snprintf(body, sizeof body, PUT_TWO, LINK_B);
    ASSERT_EQ(200, call_api("PUT", "/api/v1/tunnels", body, &ans));
    ASSERT(same_json(at(ans, "restarted"), "[]"));
    ASSERT(same_json(at(ans, "updated"), "[\"tunvless0\"]"));
    cJSON_Delete(ans);

    char moved[1024];
    snprintf(moved, sizeof moved, PUT_TWO, LINK_B);
    char *at_dev = strstr(moved, "\"tunvless0\"");
    ASSERT(at_dev != NULL);
    at_dev[9] = '5';
    ASSERT_EQ(200, call_api("PUT", "/api/v1/tunnels", moved, &ans));
    ASSERT(same_json(at(ans, "restarted"), "[\"tunvless5\"]"));
    ASSERT(same_json(at(ans, "updated"), "[]"));
    cJSON_Delete(ans);
    PASS();
}

/* catches: a refused set written to disk or applied, or the error not naming the tunnel and field the form shows */
TEST a_refused_put_names_tunnel_and_field_and_keeps_the_file(void)
{
    ASSERT(hx_start(FULL_TUN, 0) != NULL);
    char before[8192];
    slurp(g_hx->path, before, sizeof before);
    ASSERT(strlen(before) > 0);
    cJSON *ans = NULL;
    ASSERT_EQ(400, call_api("PUT", "/api/v1/tunnels",
                            "{\"tunnels\":[{\"id\":\"a\",\"device\":\"tunvless0\",\"sources\":[{\"kind\":\"link\","
                            "\"link\":\"" LINK_A "\"}]},{\"id\":\"b\",\"device\":\"tunvless1\",\"enable\":false,"
                            "\"uplink\":{\"kind\":\"tunnel\",\"ref\":\"zz\"}}]}",
                            &ans));
    ASSERT(same_json(ans, "{\"error\":\"no tunnel with this id\",\"field\":\"uplink\",\"tunnel\":\"b\"}"));
    cJSON_Delete(ans);
    ASSERT_EQ(400, call_api("PUT", "/api/v1/tunnels",
                            "{\"tunnels\":[{\"id\":\"a\",\"device\":\"tunvless0\",\"sources\":[{\"kind\":\"link\","
                            "\"link\":\"" LINK_A "\"},{\"kind\":\"subscription\",\"name\":\"P\",\"url\":\"ftp://x\"}]}]}",
                            &ans));
    ASSERT(same_json(ans, "{\"error\":\"an http:// or https:// URL without whitespace, up to 2048 bytes\","
                          "\"field\":\"sources[1].url\",\"tunnel\":\"a\"}"));
    cJSON_Delete(ans);
    ASSERT_EQ(400, call_api("PUT", "/api/v1/tunnels", "{\"tunnels\":[{\"id\":\"a\",\"device\":\"tunvless0\","
                                                      "\"enable\":false,\"interval\":2}]}",
                            &ans));
    ASSERT(same_json(ans, "{\"error\":\"whole seconds, 5s..24h\",\"field\":\"interval\",\"tunnel\":\"a\"}"));
    cJSON_Delete(ans);
    ASSERT_EQ(400, call_api("PUT", "/api/v1/tunnels", "{\"nope\":[]}", &ans));
    ASSERT_STR_EQ("tunnels", at(ans, "field")->valuestring);
    cJSON_Delete(ans);
    char after[8192];
    slurp(g_hx->path, after, sizeof after);
    ASSERT_STR_EQ(before, after);
    ASSERT_EQ(200, call_api("GET", "/api/v1/tunnels", NULL, &ans));
    ASSERT_EQ(2, cJSON_GetArraySize(at(ans, "tunnels")));
    ASSERT_STR_EQ("iface", at(at(tunnel_named(ans, "b"), "uplink"), "kind")->valuestring);
    cJSON_Delete(ans);
    PASS();
}

#define SUB_TUN                                                                                     \
    "tunnels:\n  - id: s\n    device: tunvless2\n    sources:\n      - id: 0000000b\n"               \
    "        subscription: { name: P, url: \"" SUB_URL "\", interval: 1h }\n"

static bool wait_for_cached(int ms)
{
    int64_t end = now_ms() + ms;
    while (now_ms() < end) {
        cJSON *ans = NULL;
        call_api("GET", "/api/v1/tunnels/state", NULL, &ans);
        const cJSON *sub = cJSON_GetArrayItem(at(tunnel_named(ans, "s"), "subscriptions"), 0);
        bool hit = sub != NULL && cJSON_IsNumber(at(sub, "lastOk")) && at(sub, "lastOk")->valuedouble > 0;
        cJSON_Delete(ans);
        if (hit) {
            return true;
        }
        sleep_ms(30);
    }
    return false;
}

/* catches: preview rows ignoring the draft's filter, order or exclude, listing a key no body gives, fetching, or carrying a link */
TEST preview_follows_the_draft_from_cached_bodies_without_links(void)
{
    ASSERT(hx_start(SUB_TUN, 0) != NULL);
    ASSERT(wait_for_cached(5000));
    cJSON *ans = NULL;
    ASSERT_EQ(200, call_api("POST", "/api/v1/tunnels/preview",
                            "{\"tunnel\":{\"id\":\"s\",\"device\":\"tunvless2\",\"sources\":["
                            "{\"id\":\"0000000b\",\"kind\":\"subscription\",\"name\":\"P\",\"url\":\"" SUB_URL "\"},"
                            "{\"id\":\"0000000e\",\"kind\":\"subscription\",\"name\":\"Q\","
                            "\"url\":\"http://127.0.0.1:18144/other\"}],"
                            "\"filter\":\"^(A|B|C)$\",\"order\":[\"0000000b:C\",\"0000000b:Z\"],"
                            "\"exclude\":[\"0000000b:B\"]}}",
                            &ans));
    ASSERT(strstr(g_raw, "vless://") == NULL);
    ASSERT(strstr(g_raw, U) == NULL);
    ASSERT(strstr(g_raw, "s3cr3t") == NULL);
    ASSERT(same_json(ans,
                     "{\"nodes\":["
                     "{\"key\":\"0000000b:C\",\"name\":\"C\",\"source\":\"P\",\"isNew\":false,\"excluded\":false,"
                     "\"overCap\":false,\"skipReason\":\"\"},"
                     "{\"key\":\"0000000b:A\",\"name\":\"A\",\"source\":\"P\",\"isNew\":true,\"excluded\":false,"
                     "\"overCap\":false,\"skipReason\":\"\"},"
                     "{\"key\":\"0000000b:B\",\"name\":\"B\",\"source\":\"P\",\"isNew\":true,\"excluded\":true,"
                     "\"overCap\":false,\"skipReason\":\"\"}],"
                     "\"matched\":3,\"total\":4,"
                     "\"subscriptions\":[{\"name\":\"P\",\"cached\":true},{\"name\":\"Q\",\"cached\":false}]}"));
    cJSON_Delete(ans);
    ASSERT_EQ(200, call_api("POST", "/api/v1/tunnels/preview",
                            "{\"tunnel\":{\"id\":\"x\",\"device\":\"tunvless6\",\"enable\":true}}", &ans));
    ASSERT(same_json(ans, "{\"nodes\":[],\"matched\":0,\"total\":0,\"subscriptions\":[]}"));
    cJSON_Delete(ans);
    ASSERT_EQ(400, call_api("POST", "/api/v1/tunnels/preview",
                            "{\"tunnel\":{\"id\":\"s\",\"device\":\"tunvless2\",\"filter\":\"(\"}}", &ans));
    ASSERT_STR_EQ("filter", at(ans, "field")->valuestring);
    cJSON_Delete(ans);
    ASSERT_EQ(400, call_api("POST", "/api/v1/tunnels/preview",
                            "{\"tunnel\":{\"id\":\"s\",\"device\":\"tunvless2\",\"filterNot\":\"(\"}}", &ans));
    ASSERT_STR_EQ("filterNot", at(ans, "field")->valuestring);
    cJSON_Delete(ans);
    PASS();
}

#define SUB_DRAFT(extra)                                                                            \
    "{\"tunnel\":{\"id\":\"s\",\"device\":\"tunvless2\"," extra "\"sources\":["                       \
    "{\"id\":\"0000000b\",\"kind\":\"subscription\",\"name\":\"P\",\"url\":\"" SUB_URL "\"}]}}"
#define SUB_ROWS                                                                                    \
    "{\"nodes\":["                                                                                   \
    "{\"key\":\"0000000b:A\",\"name\":\"A\",\"source\":\"P\",\"isNew\":true,\"excluded\":false,"         \
    "\"overCap\":false,\"skipReason\":\"\"},"                                         \
    "{\"key\":\"0000000b:B\",\"name\":\"B\",\"source\":\"P\",\"isNew\":true,\"excluded\":false,"         \
    "\"overCap\":false,\"skipReason\":\"\"},"                                         \
    "{\"key\":\"0000000b:C\",\"name\":\"C\",\"source\":\"P\",\"isNew\":true,\"excluded\":false,"         \
    "\"overCap\":false,\"skipReason\":\"\"},"                                         \
    "{\"key\":\"0000000b:D\",\"name\":\"D\",\"source\":\"P\",\"isNew\":true,\"excluded\":false,"         \
    "\"overCap\":false,\"skipReason\":\"\"}],"                                        \
    "\"matched\":4,\"total\":4,\"subscriptions\":[{\"name\":\"P\",\"cached\":true}]}"

/* catches: the node table emptied in the editor while the draft names another uplink than the saved one */
TEST preview_with_a_changed_uplink_shows_the_saved_nodes(void)
{
    ASSERT(hx_start(SUB_TUN, 0) != NULL);
    ASSERT(wait_for_cached(5000));
    cJSON *ans = NULL;
    ASSERT_EQ(200, call_api("POST", "/api/v1/tunnels/preview",
                            SUB_DRAFT("\"uplink\":{\"kind\":\"iface\",\"ref\":\"eth9\"},"), &ans));
    ASSERT(same_json(ans, SUB_ROWS));
    cJSON_Delete(ans);
    PASS();
}

/* catches: an IPv6 link source previewed as unusable or not listed */
TEST preview_lists_a_bracketed_ipv6_link_as_usable(void)
{
    ASSERT(hx_start(SUB_TUN, 0) != NULL);
    cJSON *ans = NULL;
    ASSERT_EQ(200, call_api("POST", "/api/v1/tunnels/preview",
                            "{\"tunnel\":{\"id\":\"s\",\"device\":\"tunvless2\",\"sources\":["
                            "{\"id\":\"0000000a\",\"kind\":\"link\","
                            "\"link\":\"vless://" U "@[2001:db8::7]:8443?security=none#six\"}]}}",
                            &ans));
    ASSERT(same_json(ans,
                     "{\"nodes\":[{\"key\":\"0000000a:six\",\"name\":\"six\",\"source\":\"link\",\"isNew\":true,"
                     "\"excluded\":false,\"overCap\":false,\"skipReason\":\"\"}],"
                     "\"matched\":1,\"total\":1,\"subscriptions\":[]}"));
    cJSON_Delete(ans);
    PASS();
}

/* catches: a disabled tunnel's editor showing no nodes although its subscription's body was held */
TEST preview_of_a_disabled_tunnel_shows_its_held_nodes(void)
{
    ASSERT(hx_start(SUB_TUN, 0) != NULL);
    ASSERT(wait_for_cached(5000));
    ASSERT_EQ(200, call_api("PUT", "/api/v1/tunnels",
                            "{\"tunnels\":[{\"id\":\"s\",\"device\":\"tunvless2\",\"enable\":false,\"sources\":["
                            "{\"id\":\"0000000b\",\"kind\":\"subscription\",\"name\":\"P\",\"url\":\"" SUB_URL
                            "\",\"interval\":3600}]}]}",
                            NULL));
    cJSON *ans = NULL;
    ASSERT_EQ(202, call_api("POST", "/api/v1/tunnels/s/refresh", NULL, &ans));
    ASSERT(cJSON_IsFalse(at(ans, "queued")));
    cJSON_Delete(ans);
    ASSERT_EQ(200, call_api("POST", "/api/v1/tunnels/preview", SUB_DRAFT("\"enable\":false,"), &ans));
    ASSERT(same_json(ans, SUB_ROWS));
    cJSON_Delete(ans);
    PASS();
}

#define ROW_OF(k) \
    "{\"key\":\"0000000b:" k "\",\"name\":\"" k "\",\"source\":\"P\",\"isNew\":false,\"excluded\":false," \
    "\"overCap\":false,\"skipReason\":\"\"}"

/* catches: a saved reversed order previewed with nodes repeated or dropped */
TEST a_saved_reversed_order_previews_every_node_once_in_that_order(void)
{
    ASSERT(hx_start(SUB_TUN, 0) != NULL);
    ASSERT(wait_for_cached(5000));
    ASSERT_EQ(200, call_api("PUT", "/api/v1/tunnels",
                            "{\"tunnels\":[{\"id\":\"s\",\"device\":\"tunvless2\",\"sources\":["
                            "{\"id\":\"0000000b\",\"kind\":\"subscription\",\"name\":\"P\",\"url\":\"" SUB_URL
                            "\",\"interval\":3600}],"
                            "\"order\":[\"0000000b:D\",\"0000000b:C\",\"0000000b:B\",\"0000000b:A\"]}]}",
                            NULL));
    cJSON *got = NULL;
    ASSERT_EQ(200, call_api("GET", "/api/v1/tunnels", NULL, &got));
    cJSON *draft = cJSON_CreateObject();
    cJSON_AddItemToObject(draft, "tunnel", cJSON_Duplicate(tunnel_named(got, "s"), true));
    cJSON_Delete(got);
    char *body = cJSON_PrintUnformatted(draft);
    cJSON_Delete(draft);
    cJSON *ans = NULL;
    int code = call_api("POST", "/api/v1/tunnels/preview", body, &ans);
    free(body);
    ASSERT_EQ(200, code);
    ASSERT(same_json(ans, "{\"nodes\":[" ROW_OF("D") "," ROW_OF("C") "," ROW_OF("B") "," ROW_OF("A") "],"
                          "\"matched\":4,\"total\":4,\"subscriptions\":[{\"name\":\"P\",\"cached\":true}]}"));
    cJSON_Delete(ans);
    PASS();
}

/* catches: a PUT writing keys its sources no longer give, or dropping a never-fetched subscription's or a filter-hidden key */
TEST a_put_with_stale_keys_writes_them_pruned(void)
{
    ASSERT(hx_start(SUB_TUN, 0) != NULL);
    ASSERT(wait_for_cached(5000));
    ASSERT_EQ(200, call_api("PUT", "/api/v1/tunnels",
                            "{\"tunnels\":[{\"id\":\"s\",\"device\":\"tunvless2\",\"sources\":["
                            "{\"id\":\"0000000a\",\"kind\":\"link\",\"link\":\"" LINK_A "\"},"
                            "{\"id\":\"0000000b\",\"kind\":\"subscription\",\"name\":\"P\",\"url\":\"" SUB_URL
                            "\",\"interval\":3600},"
                            "{\"id\":\"0000000e\",\"kind\":\"subscription\",\"name\":\"Q\","
                            "\"url\":\"http://127.0.0.1:18144/other\",\"interval\":3600}],"
                            "\"filter\":\"^(A|B)$\","
                            "\"order\":[\"0000000b:Z\",\"0000000b:C\",\"0000000e:Z\",\"0000000a:old\",\"0000000a:A\"],"
                            "\"exclude\":[\"0000000b:Z\",\"0000000e:Z\",\"0000000a:old\"]}]}",
                            NULL));
    char file[4096];
    slurp(g_hx->path, file, sizeof file);
    ASSERT(strstr(file, "0000000b:Z") == NULL);
    ASSERT(strstr(file, "0000000a:old") == NULL);
    ASSERT(strstr(file, "0000000b:C") != NULL);
    ASSERT(strstr(file, "0000000e:Z") != NULL);
    cJSON *got = NULL;
    ASSERT_EQ(200, call_api("GET", "/api/v1/tunnels", NULL, &got));
    const cJSON *s = tunnel_named(got, "s");
    ASSERT(same_json(at(s, "order"), "[\"0000000b:C\",\"0000000e:Z\",\"0000000a:A\"]"));
    ASSERT(same_json(at(s, "exclude"), "[\"0000000e:Z\"]"));
    cJSON_Delete(got);
    PASS();
}

#define STATE_TUNS                                                                                  \
    "tunnels:\n  - id: a\n    device: tunvless0\n    sources:\n"                                    \
    "      - id: 0000000a\n        link: \"" LINK_A "\"\n"                                           \
    "      - id: 0000000c\n        link: \"" LINK_B "\"\n"                                           \
    "    exclude: [\"0000000c:B\"]\n"                                                                \
    "  - id: off\n    device: tunvless1\n    enable: false\n"                                       \
    "  - id: w\n    device: tunvless3\n    sources:\n      - id: 0000000d\n"                          \
    "        subscription: { name: Gone, url: \"http://127.0.0.1:1/x?token=s3cr3t\", interval: 1h }\n"

/* catches: a waiting or disabled tunnel missing from the state, node states wrong, or groups not named */
TEST state_lists_every_tunnel_with_its_nodes_groups_and_subscriptions(void)
{
    ASSERT(hx_start(STATE_TUNS, 0) != NULL);
    ASSERT(wait_for_status("a", "up", 3000));
    cJSON *ans = NULL;
    ASSERT_EQ(200, call_api("GET", "/api/v1/tunnels/state", NULL, &ans));
    ASSERT(strstr(g_raw, "vless://") == NULL);
    ASSERT(strstr(g_raw, "s3cr3t") == NULL);
    ASSERT_EQ(3, cJSON_GetArraySize(at(ans, "tunnels")));
    const cJSON *a = cJSON_GetArrayItem(at(ans, "tunnels"), 0);
    ASSERT_STR_EQ("a", at(a, "id")->valuestring);
    ASSERT_STR_EQ("tunvless0", at(a, "device")->valuestring);
    ASSERT_STR_EQ("up", at(a, "status")->valuestring);
    ASSERT(same_json(at(a, "active"), "[\"A\"]"));
    ASSERT(same_json(at(a, "nodes"), "[{\"key\":\"0000000a:A\",\"name\":\"A\",\"source\":\"link\",\"state\":\"active\","
                                     "\"since\":0,\"skipReason\":\"\",\"check\":null},"
                                     "{\"key\":\"0000000c:B\",\"name\":\"B\",\"source\":\"link\","
                                     "\"state\":\"excluded\",\"since\":0,\"skipReason\":\"\",\"check\":null}]"));
    ASSERT(same_json(at(a, "groups"), "[\"via-tunnel\",\"second-entry\"]"));
    ASSERT(same_json(at(a, "subscriptions"), "[]"));
    ASSERT(cJSON_IsTrue(at(a, "uplinkOk")));
    ASSERT(cJSON_IsTrue(at(a, "enable")));
    ASSERT(cJSON_IsFalse(at(cJSON_GetArrayItem(at(ans, "tunnels"), 1), "enable")));
    double since = at(a, "since")->valuedouble;
    double now = (double)time(NULL);
    ASSERT(since > now - 60 && since <= now + 1);
    ASSERT(cJSON_IsNumber(at(a, "backoffS")) && cJSON_IsNumber(at(a, "lastExit")));
    ASSERT_STR_EQ("off", at(cJSON_GetArrayItem(at(ans, "tunnels"), 1), "status")->valuestring);
    const cJSON *w = cJSON_GetArrayItem(at(ans, "tunnels"), 2);
    ASSERT_STR_EQ("w", at(w, "id")->valuestring);
    ASSERT_STR_EQ("waiting", at(w, "status")->valuestring);
    ASSERT(same_json(at(w, "groups"), "[]"));
    const cJSON *sub = cJSON_GetArrayItem(at(w, "subscriptions"), 0);
    ASSERT_STR_EQ("Gone", at(sub, "name")->valuestring);
    ASSERT_EQ(0, at(sub, "nodes")->valueint);
    ASSERT_EQ(0, at(sub, "lastOk")->valueint);
    ASSERT(cJSON_IsNumber(at(sub, "lastTry")) && cJSON_IsString(at(sub, "error")) && cJSON_IsBool(at(sub, "fetching")));
    ASSERT(cJSON_IsNull(at(sub, "usage")));
    cJSON_Delete(ans);
    PASS();
}

/* catches: a node reported down missing from the state, or its since not converted to wall time */
TEST a_node_down_shows_as_down_with_its_since(void)
{
    setenv("FAKE_MODE", "down", 1);
    ASSERT(hx_start("tunnels:\n  - id: a\n    device: tunvless0\n    sources:\n"
                    "      - id: 0000000a\n        link: \"" LINK_A "\"\n"
                    "      - id: 0000000c\n        link: \"" LINK_B "\"\n",
                    0) != NULL);
    ASSERT(wait_for_status("a", "up", 3000));
    sleep_ms(200);
    cJSON *ans = NULL;
    ASSERT_EQ(200, call_api("GET", "/api/v1/tunnels/state", NULL, &ans));
    const cJSON *b = cJSON_GetArrayItem(at(tunnel_named(ans, "a"), "nodes"), 1);
    ASSERT_STR_EQ("0000000c:B", at(b, "key")->valuestring);
    ASSERT_STR_EQ("down", at(b, "state")->valuestring);
    double now = (double)time(NULL);
    ASSERT(at(b, "since")->valuedouble > now - 30 && at(b, "since")->valuedouble <= now + 1);
    cJSON_Delete(ans);
    PASS();
}

TEST only_an_active_v6_node_carries_v6_true(void)
{
    setenv("FAKE_MODE", "nodes", 1);
    setenv("FAKE_EVENTS", "{\"type\":\"active\",\"nodes\":[\"A\",\"B\"],\"v6\":[true,false]}", 1);
    ASSERT(hx_start("tunnels:\n  - id: a\n    device: tunvless0\n    sources:\n"
                    "      - id: 0000000a\n        link: \"" LINK_A "\"\n"
                    "      - id: 0000000c\n        link: \"" LINK_B "\"\n",
                    0) != NULL);
    ASSERT(wait_for_status("a", "up", 3000));
    cJSON *ans = NULL;
    ASSERT_EQ(200, call_api("GET", "/api/v1/tunnels/state", NULL, &ans));
    ASSERT(same_json(at(tunnel_named(ans, "a"), "nodes"),
                     "[{\"key\":\"0000000a:A\",\"name\":\"A\",\"source\":\"link\",\"state\":\"active\","
                     "\"since\":0,\"skipReason\":\"\",\"check\":null,\"v6\":true},"
                     "{\"key\":\"0000000c:B\",\"name\":\"B\",\"source\":\"link\",\"state\":\"active\","
                     "\"since\":0,\"skipReason\":\"\",\"check\":null}]"));
    unsetenv("FAKE_EVENTS");
    cJSON_Delete(ans);
    PASS();
}

TEST each_node_row_carries_its_last_check(void)
{
    setenv("FAKE_MODE", "nodes", 1);
    setenv("FAKE_EVENTS",
           "{\"type\":\"active\",\"nodes\":[\"A\"],\"index\":[0]}\n"
           "{\"type\":\"check\",\"node\":\"A\",\"index\":0,\"ok\":true,\"handshake_ms\":12,\"first_byte_ms\":34}\n"
           "{\"type\":\"check\",\"node\":\"B\",\"index\":1,\"ok\":false,\"handshake_ms\":-1,\"first_byte_ms\":-1,"
           "\"why\":\"refused\"}\n"
           "{\"type\":\"check\",\"node\":\"C\",\"index\":2,\"ok\":true,\"handshake_ms\":7,\"first_byte_ms\":-1,"
           "\"why\":\"u failed, 1.1.1.1 answered\"}\n"
           "{\"type\":\"check\",\"node\":\"D\",\"index\":3,\"ok\":false,\"handshake_ms\":-1,\"first_byte_ms\":-1,"
           "\"why\":\"the check URL answered 403, not 204\",\"code\":\"check_url\",\"arg\":\"403\"}\n"
           "{\"type\":\"check\",\"node\":\"E\",\"index\":4,\"ok\":false,\"handshake_ms\":-1,\"first_byte_ms\":-1,"
           "\"why\":\"no route\",\"code\":\"tcp_unreachable\"}",
           1);
    ASSERT(hx_start("tunnels:\n  - id: a\n    device: tunvless0\n    active: 1\n    sources:\n"
                    "      - id: 0000000a\n        link: \"" LINK_A "\"\n"
                    "      - id: 0000000c\n        link: \"" LINK_B "\"\n"
                    "      - id: 0000000e\n        link: \"vless://" U "@c.example.invalid:443?security=none#C\"\n"
                    "      - id: 0000000f\n        link: \"vless://" U "@d.example.invalid:443?security=none#D\"\n"
                    "      - id: 00000010\n        link: \"vless://" U "@e.example.invalid:443?security=none#E\"\n",
                    0) != NULL);
    ASSERT(wait_for_status("a", "up", 3000));
    sleep_ms(200);
    cJSON *ans = NULL;
    ASSERT_EQ(200, call_api("GET", "/api/v1/tunnels/state", NULL, &ans));
    cJSON *nodes = cJSON_GetObjectItemCaseSensitive(tunnel_named(ans, "a"), "nodes");
    ASSERT_EQ(5, cJSON_GetArraySize(nodes));
    double now = (double)time(NULL);
    for (int i = 0; i < 5; i++) {
        cJSON *c = cJSON_GetObjectItemCaseSensitive(cJSON_GetArrayItem(nodes, i), "check");
        ASSERT(cJSON_IsNumber(at(c, "at")) && at(c, "at")->valuedouble > now - 30 && at(c, "at")->valuedouble <= now + 1);
        ASSERT(cJSON_IsNumber(at(c, "ageS")) && at(c, "ageS")->valuedouble >= 0 && at(c, "ageS")->valuedouble < 2);
        cJSON_DeleteItemFromObjectCaseSensitive(c, "at");
        cJSON_DeleteItemFromObjectCaseSensitive(c, "ageS");
    }
    ASSERT(same_json(nodes,
                     "[{\"key\":\"0000000a:A\",\"name\":\"A\",\"source\":\"link\",\"state\":\"active\",\"since\":0,"
                     "\"skipReason\":\"\",\"check\":{\"ok\":true,\"handshakeMs\":12,\"firstByteMs\":34}},"
                     "{\"key\":\"0000000c:B\",\"name\":\"B\",\"source\":\"link\",\"state\":\"reserve\",\"since\":0,"
                     "\"skipReason\":\"\",\"check\":{\"ok\":false,\"handshakeMs\":null,\"firstByteMs\":null,"
                     "\"why\":\"refused\",\"code\":\"other\"}},"
                     "{\"key\":\"0000000e:C\",\"name\":\"C\",\"source\":\"link\",\"state\":\"reserve\",\"since\":0,"
                     "\"skipReason\":\"\",\"check\":{\"ok\":true,\"handshakeMs\":7,\"firstByteMs\":null,"
                     "\"why\":\"u failed, 1.1.1.1 answered\"}},"
                     "{\"key\":\"0000000f:D\",\"name\":\"D\",\"source\":\"link\",\"state\":\"reserve\",\"since\":0,"
                     "\"skipReason\":\"\",\"check\":{\"ok\":false,\"handshakeMs\":null,\"firstByteMs\":null,"
                     "\"why\":\"the check URL answered 403, not 204\",\"code\":\"check_url\",\"arg\":\"403\"}},"
                     "{\"key\":\"00000010:E\",\"name\":\"E\",\"source\":\"link\",\"state\":\"reserve\",\"since\":0,"
                     "\"skipReason\":\"\",\"check\":{\"ok\":false,\"handshakeMs\":null,\"firstByteMs\":null,"
                     "\"why\":\"no route\",\"code\":\"tcp_unreachable\"}}]"));
    cJSON_Delete(ans);
    sleep_ms(1300);
    ASSERT_EQ(200, call_api("GET", "/api/v1/tunnels/state", NULL, &ans));
    const cJSON *later = at(cJSON_GetArrayItem(at(tunnel_named(ans, "a"), "nodes"), 0), "check");
    ASSERT(at(later, "ageS")->valuedouble >= 1 && at(later, "ageS")->valuedouble < 4);
    unsetenv("FAKE_EVENTS");
    cJSON_Delete(ans);
    PASS();
}

TEST a_later_active_event_without_v6_clears_the_tag(void)
{
    setenv("FAKE_MODE", "nodes", 1);
    setenv("FAKE_EVENTS",
           "{\"type\":\"active\",\"nodes\":[\"A\",\"B\"],\"v6\":[true,false]}\n"
           "{\"type\":\"active\",\"nodes\":[\"A\",\"B\"],\"v6\":[false,false]}",
           1);
    ASSERT(hx_start("tunnels:\n  - id: a\n    device: tunvless0\n    sources:\n"
                    "      - id: 0000000a\n        link: \"" LINK_A "\"\n"
                    "      - id: 0000000c\n        link: \"" LINK_B "\"\n",
                    0) != NULL);
    ASSERT(wait_for_status("a", "up", 3000));
    sleep_ms(300);
    cJSON *ans = NULL;
    ASSERT_EQ(200, call_api("GET", "/api/v1/tunnels/state", NULL, &ans));
    const cJSON *a = cJSON_GetArrayItem(at(tunnel_named(ans, "a"), "nodes"), 0);
    ASSERT_STR_EQ("active", at(a, "state")->valuestring);
    ASSERT(cJSON_GetObjectItemCaseSensitive(a, "v6") == NULL);
    unsetenv("FAKE_EVENTS");
    cJSON_Delete(ans);
    PASS();
}

static const char *node_state(const char *key)
{
    static char out[32];
    cJSON *ans = NULL;
    call_api("GET", "/api/v1/tunnels/state", NULL, &ans);
    snprintf(out, sizeof out, "none");
    const cJSON *n = NULL;
    cJSON_ArrayForEach(n, at(tunnel_named(ans, "a"), "nodes"))
    {
        if (strcmp(at(n, "key")->valuestring, key) == 0) {
            snprintf(out, sizeof out, "%s", at(n, "state")->valuestring);
        }
    }
    cJSON_Delete(ans);
    return out;
}

/* catches: a node the saved tunnel's probe reached still shown down, one it did not reach cleared, or a draft's probe clearing it */
TEST a_saved_probe_clears_down_only_for_the_nodes_that_answered(void)
{
    setenv("FAKE_MODE", "down", 1);
    ASSERT(hx_start("tunnels:\n  - id: a\n    device: tunvless0\n    sources:\n"
                    "      - id: 0000000a\n        link: \"" LINK_A "\"\n"
                    "      - id: 0000000c\n        link: \"" LINK_B "\"\n"
                    "      - id: 0000000d\n        link: \"vless://" U "@fail.example.invalid:443?security=none#B\"\n",
                    0) != NULL);
    ASSERT(wait_for_status("a", "up", 3000));
    sleep_ms(200);
    ASSERT_STR_EQ("down", node_state("0000000c:B"));
    ASSERT_STR_EQ("down", node_state("0000000d:B"));
    setenv("FAKE_MODE", "probe", 1);
    ASSERT_EQ(200, call_api("POST", "/api/v1/tunnels/probe",
                            "{\"tunnel\":{\"id\":\"a\",\"device\":\"tunvless0\",\"sources\":[{\"id\":\"0000000c\","
                            "\"kind\":\"link\",\"link\":\"" LINK_B "\"}]}}",
                            NULL));
    ASSERT_STR_EQ("down", node_state("0000000c:B"));
    ASSERT_EQ(200, call_api("POST", "/api/v1/tunnels/probe", "{\"id\":\"a\"}", NULL));
    ASSERT_STR_EQ("reserve", node_state("0000000c:B"));
    ASSERT_STR_EQ("down", node_state("0000000d:B"));
    PASS();
}

static bool wake_of_line(const char *path, const char *host)
{
    char buf[4096];
    slurp(path, buf, sizeof buf);
    const char *w = strstr(buf, "\nwake\n");
    const char *h = strstr(buf, host);
    if (w == NULL || h == NULL || h > w) {
        return false;
    }
    const char *start = h;
    while (start > buf && start[-1] != '\n') {
        start--;
    }
    const char *end = strchr(h, '\n');
    char want[512];
    snprintf(want, sizeof want, "\nwake\n%.*s\n\n", (int)(end - start), start);
    return strstr(buf, want) == w;
}

/* catches: a wake for a draft or with no answer, the wrong node's link, or a link text other than the node line, which tunvless would never find */
TEST a_saved_probe_wakes_the_child_with_the_answered_links(void)
{
    snprintf(g_wake_dir, sizeof g_wake_dir, "/tmp/firc_tunwake_XXXXXX");
    ASSERT(tmpdirs_make(g_wake_dir) != NULL);
    const char *dir = g_wake_dir;
    setenv("FAKE_STDIN_DIR", dir, 1);
    ASSERT(hx_start("tunnels:\n  - id: a\n    device: tunvless0\n    sources:\n"
                    "      - id: 0000000a\n        link: \"" LINK_A "\"\n"
                    "      - id: 0000000d\n        link: \"vless://" U "@fail.example.invalid:443?security=none#F\"\n"
                    "  - id: b\n    device: tunvless1\n    sources:\n"
                    "      - id: 0000000e\n        link: \"vless://" U "@fail.example.invalid:443?security=none#G\"\n",
                    0) != NULL);
    ASSERT(wait_for_status("a", "up", 3000));
    ASSERT(wait_for_status("b", "up", 3000));
    char in_a[128], in_b[128];
    snprintf(in_a, sizeof in_a, "%s/tunvless0", dir);
    snprintf(in_b, sizeof in_b, "%s/tunvless1", dir);
    ASSERT_EQ(200, call_api("POST", "/api/v1/tunnels/probe", "{\"id\":\"a\"}", NULL));
    sleep_ms(300);
    ASSERT_EQ(1, lines_of(in_a, "wake"));
    ASSERT(wake_of_line(in_a, "@a.example.invalid"));
    ASSERT_EQ(200, call_api("POST", "/api/v1/tunnels/probe",
                            "{\"tunnel\":{\"id\":\"a\",\"device\":\"tunvless0\",\"sources\":[{\"id\":\"0000000a\","
                            "\"kind\":\"link\",\"link\":\"" LINK_A "\"}]}}",
                            NULL));
    ASSERT_EQ(200, call_api("POST", "/api/v1/tunnels/probe", "{\"id\":\"b\"}", NULL));
    sleep_ms(300);
    ASSERT_EQ(1, lines_of(in_a, "wake"));
    ASSERT_EQ(0, lines_of(in_b, "wake"));
    ASSERT(lines_of(in_b, "vless://") > 0);
    PASS();
}

static long long rate_of(const char *which)
{
    cJSON *ans = NULL;
    call_api("GET", "/api/v1/tunnels/state", NULL, &ans);
    const cJSON *v = at(tunnel_named(ans, "a"), which);
    long long r = cJSON_IsNumber(v) ? (long long)v->valuedouble : -1;
    cJSON_Delete(ans);
    return r;
}

/* catches: rates taken over the wrong interval, from the wrong counter, or from a first sample */
TEST rates_are_the_counter_difference_over_the_time_between_polls(void)
{
    ASSERT(hx_start("tunnels:\n  - id: a\n    device: tunvless0\n    enable: false\n", 0) != NULL);
    write_counter(g_hx, "tunvless0", "rx_bytes", 1000);
    write_counter(g_hx, "tunvless0", "tx_bytes", 50);
    int64_t t0 = now_ms();
    ASSERT_EQ(0, rate_of("rxBps"));
    int64_t t1 = now_ms();
    write_counter(g_hx, "tunvless0", "rx_bytes", 1000 + 400000);
    write_counter(g_hx, "tunvless0", "tx_bytes", 50 + 40000);
    sleep_ms(400);
    int64_t t2 = now_ms();
    cJSON *ans = NULL;
    ASSERT_EQ(200, call_api("GET", "/api/v1/tunnels/state", NULL, &ans));
    int64_t t3 = now_ms();
    const cJSON *a = tunnel_named(ans, "a");
    double rx = at(a, "rxBps")->valuedouble;
    double tx = at(a, "txBps")->valuedouble;
    cJSON_Delete(ans);
    double lo_ms = (double)(t2 - t1);
    double hi_ms = (double)(t3 - t0);
    ASSERT(rx >= 400000.0 * 1000.0 / hi_ms - 1 && rx <= 400000.0 * 1000.0 / lo_ms + 1);
    ASSERT(tx >= 40000.0 * 1000.0 / hi_ms - 1 && tx <= 40000.0 * 1000.0 / lo_ms + 1);
    PASS();
}

static void add_redirected(hx_t *h) { firc_tunrun_ktcp_bytes_add_for_test(h->run, "tunvless0", 600000u, 6000u); }

/* catches: redirected bytes left off the card, added to the wrong direction, or replacing the sysfs counter */
TEST redirected_bytes_add_to_the_sysfs_rates(void)
{
    ASSERT(hx_start("tunnels:\n  - id: a\n    device: tunvless0\n    enable: false\n", 0) != NULL);
    write_counter(g_hx, "tunvless0", "rx_bytes", 1000);
    write_counter(g_hx, "tunvless0", "tx_bytes", 50);
    int64_t t0 = now_ms();
    ASSERT_EQ(0, rate_of("rxBps"));
    int64_t t1 = now_ms();
    write_counter(g_hx, "tunvless0", "rx_bytes", 1000 + 400000);
    write_counter(g_hx, "tunvless0", "tx_bytes", 50 + 40000);
    on_loop(g_hx, add_redirected);
    sleep_ms(400);
    int64_t t2 = now_ms();
    cJSON *ans = NULL;
    ASSERT_EQ(200, call_api("GET", "/api/v1/tunnels/state", NULL, &ans));
    int64_t t3 = now_ms();
    const cJSON *a = tunnel_named(ans, "a");
    double rx = at(a, "rxBps")->valuedouble;
    double tx = at(a, "txBps")->valuedouble;
    cJSON_Delete(ans);
    double lo_ms = (double)(t2 - t1), hi_ms = (double)(t3 - t0);
    ASSERT(rx >= 1000000.0 * 1000.0 / hi_ms - 1 && rx <= 1000000.0 * 1000.0 / lo_ms + 1);
    ASSERT(tx >= 46000.0 * 1000.0 / hi_ms - 1 && tx <= 46000.0 * 1000.0 / lo_ms + 1);
    PASS();
}

/* catches: refresh or restart accepted for an unknown tunnel, or a restart that does not start the child again */
TEST refresh_and_restart_answer_202_or_404(void)
{
    ASSERT(hx_start(STATE_TUNS, 0) != NULL);
    ASSERT(wait_for_status("a", "up", 3000));
    cJSON *ans = NULL;
    ASSERT_EQ(404, call_api("POST", "/api/v1/tunnels/zz/refresh", NULL, NULL));
    ASSERT_EQ(202, call_api("POST", "/api/v1/tunnels/w/refresh", NULL, &ans));
    ASSERT(same_json(ans, "{\"queued\":true}"));
    cJSON_Delete(ans);
    ASSERT_EQ(202, call_api("POST", "/api/v1/tunnels/a/refresh", NULL, &ans));
    ASSERT(same_json(ans, "{\"queued\":false}"));
    cJSON_Delete(ans);
    ASSERT_EQ(404, call_api("POST", "/api/v1/tunnels/zz/restart", NULL, NULL));
    ASSERT_EQ(409, call_api("POST", "/api/v1/tunnels/off/restart", NULL, NULL));
    ASSERT_EQ(202, call_api("POST", "/api/v1/tunnels/a/restart", NULL, &ans));
    ASSERT(same_json(ans, "{\"queued\":true}"));
    cJSON_Delete(ans);
    int64_t end = now_ms() + 3000;
    while (lines_of(g_hx->starts, "tunvless0 ") < 2 && now_ms() < end) {
        sleep_ms(20);
    }
    ASSERT_EQ(2, lines_of(g_hx->starts, "tunvless0 "));
    PASS();
}

/* catches: probe rows keyed to the wrong node, an excluded node left unmeasured, links in the answer, or the saved tunnel not used for an id */
TEST probe_answers_per_node_key_without_links(void)
{
    ASSERT(hx_start("tunnels:\n  - id: a\n    device: tunvless0\n    sources:\n"
                    "      - id: 0000000a\n        link: \"" LINK_A "\"\n"
                    "      - id: 0000000c\n        link: \"vless://" U "@fail.example.invalid:443?security=none#F\"\n"
                    "      - id: 0000000d\n        link: \"" LINK_B "\"\n"
                    "      - id: 0000000e\n        link: \"vless://" U "@url403.example.invalid:443?security=none#G\"\n"
                    "    exclude: [\"0000000d:B\"]\n",
                    0) != NULL);
    ASSERT(wait_for_status("a", "up", 3000));
    setenv("FAKE_MODE", "probe", 1);
    cJSON *ans = NULL;
    ASSERT_EQ(200, call_api("POST", "/api/v1/tunnels/probe", "{\"id\":\"a\"}", &ans));
    ASSERT(strstr(g_raw, "vless://") == NULL);
    ASSERT(strstr(g_raw, U) == NULL);
    ASSERT(same_json(ans, "{\"nodes\":["
                          "{\"key\":\"0000000a:A\",\"ok\":true,\"handshakeMs\":10,\"firstByteMs\":20,\"why\":\"\"},"
                          "{\"key\":\"0000000c:F\",\"ok\":false,\"handshakeMs\":null,\"firstByteMs\":null,"
                          "\"why\":\"connection refused\",\"code\":\"tcp_refused\"},"
                          "{\"key\":\"0000000d:B\",\"ok\":true,\"handshakeMs\":12,\"firstByteMs\":22,\"why\":\"\"},"
                          "{\"key\":\"0000000e:G\",\"ok\":false,\"handshakeMs\":null,\"firstByteMs\":null,"
                          "\"why\":\"the check URL answered 403, not 204\",\"code\":\"check_url\",\"arg\":\"403\"}]}"));
    cJSON_Delete(ans);
    char argv[256];
    slurp(g_hx->argv, argv, sizeof argv);
    ASSERT_STR_EQ("--probe\n-t\n3\n-j\n8\n--check-url\nhttp://cp.cloudflare.com/generate_204\n-\n", argv);
    ASSERT_EQ(200, call_api("POST", "/api/v1/tunnels/probe",
                            "{\"tunnel\":{\"id\":\"new\",\"device\":\"tunvless5\",\"sources\":[{\"id\":\"0000000f\","
                            "\"kind\":\"link\",\"link\":\"" LINK_B "\"}]}}",
                            &ans));
    ASSERT(same_json(ans, "{\"nodes\":[{\"key\":\"0000000f:B\",\"ok\":true,\"handshakeMs\":10,\"firstByteMs\":20,"
                          "\"why\":\"\"}]}"));
    cJSON_Delete(ans);
    ASSERT_EQ(404, call_api("POST", "/api/v1/tunnels/probe", "{\"id\":\"zz\"}", NULL));
    PASS();
}

/* catches: nodes past the 256-node cap left out of the probe */
TEST a_probe_measures_nodes_past_the_node_cap(void)
{
    static char body[65536];
    size_t len = 0;
    for (int i = 0; i < 258; i++) {
        len += (size_t)snprintf(body + len, sizeof body - len, "vless://" U "@n%d.example.invalid:443?security=none#N%d\n",
                               i, i);
    }
    g_sub_body = body;
    ASSERT(hx_start(SUB_TUN, 0) != NULL);
    ASSERT(wait_for_cached(5000));
    setenv("FAKE_MODE", "probe", 1);
    cJSON *ans = NULL;
    ASSERT_EQ(200, call_api("POST", "/api/v1/tunnels/probe", "{\"id\":\"s\"}", &ans));
    const cJSON *nodes = at(ans, "nodes");
    ASSERT_EQ(258, cJSON_GetArraySize(nodes));
    ASSERT(same_json(cJSON_GetArrayItem(nodes, 257),
                     "{\"key\":\"0000000b:N257\",\"ok\":true,\"handshakeMs\":267,\"firstByteMs\":277,\"why\":\"\"}"));
    cJSON_Delete(ans);
    PASS();
}

/* catches: rows already measured hidden until the whole probe ends, or rows of a finished probe still shown */
TEST a_running_probe_shows_the_rows_it_has(void)
{
    ASSERT(hx_start("tunnels:\n  - id: a\n    device: tunvless0\n    sources:\n"
                    "      - id: 0000000a\n        link: \"" LINK_A "\"\n"
                    "      - id: 0000000d\n        link: \"" LINK_B "\"\n",
                    0) != NULL);
    ASSERT(wait_for_status("a", "up", 3000));
    cJSON *ans = NULL;
    ASSERT_EQ(200, call_api("GET", "/api/v1/tunnels/probe", NULL, &ans));
    ASSERT(same_json(ans, "{\"total\":0,\"nodes\":[]}"));
    cJSON_Delete(ans);
    setenv("FAKE_MODE", "probeslow", 1);
    int fd = send_request("POST", "/api/v1/tunnels/probe", "{\"id\":\"a\"}", true);
    ASSERT(fd >= 0);
    bool seen = false;
    for (int64_t end = now_ms() + 3000; !seen && now_ms() < end;) {
        ASSERT_EQ(200, call_api("GET", "/api/v1/tunnels/probe", NULL, &ans));
        seen = cJSON_GetArraySize(at(ans, "nodes")) > 0;
        if (seen) {
            ASSERT(same_json(ans, "{\"total\":2,\"nodes\":[{\"key\":\"0000000a:A\",\"ok\":true,"
                                  "\"handshakeMs\":10,\"firstByteMs\":20,\"why\":\"\"}]}"));
        }
        cJSON_Delete(ans);
        sleep_ms(20);
    }
    ASSERT(seen);
    close(fd);
    for (int64_t end = now_ms() + 3000; now_ms() < end;) {
        ASSERT_EQ(200, call_api("GET", "/api/v1/tunnels/probe", NULL, &ans));
        seen = cJSON_GetArraySize(at(ans, "nodes")) > 0;
        cJSON_Delete(ans);
        if (!seen) {
            break;
        }
        sleep_ms(20);
    }
    ASSERT(!seen);
    PASS();
}

/* catches: a probe of chosen keys checking every node, the wrong node, or keys of the wrong type accepted */
TEST a_probe_of_chosen_keys_checks_only_those(void)
{
    ASSERT(hx_start("tunnels:\n  - id: a\n    device: tunvless0\n    sources:\n"
                    "      - id: 0000000a\n        link: \"" LINK_A "\"\n"
                    "      - id: 0000000d\n        link: \"" LINK_B "\"\n",
                    0) != NULL);
    ASSERT(wait_for_status("a", "up", 3000));
    setenv("FAKE_MODE", "probe", 1);
    cJSON *ans = NULL;
    ASSERT_EQ(200, call_api("POST", "/api/v1/tunnels/probe", "{\"id\":\"a\",\"keys\":[\"0000000d:B\"]}", &ans));
    ASSERT(same_json(ans, "{\"nodes\":[{\"key\":\"0000000d:B\",\"ok\":true,\"handshakeMs\":10,"
                          "\"firstByteMs\":20,\"why\":\"\"}]}"));
    cJSON_Delete(ans);
    ASSERT_EQ(400, call_api("POST", "/api/v1/tunnels/probe", "{\"id\":\"a\",\"keys\":\"0000000d:B\"}", NULL));
    ASSERT_EQ(400, call_api("POST", "/api/v1/tunnels/probe", "{\"id\":\"a\",\"keys\":[1]}", NULL));
    PASS();
}

/* catches: a probe of a tunnel with a fingerprint run without --fp, so it measures another Hello */
TEST a_probe_carries_the_tunnels_fingerprint(void)
{
    ASSERT(hx_start(NULL, 0) != NULL);
    setenv("FAKE_MODE", "probe", 1);
    cJSON *ans = NULL;
    ASSERT_EQ(200, call_api("POST", "/api/v1/tunnels/probe",
                            "{\"tunnel\":{\"id\":\"new\",\"device\":\"tunvless5\",\"advanced\":{\"fingerprint\":\"firefox\"},"
                            "\"sources\":[{\"id\":\"0000000f\",\"kind\":\"link\",\"link\":\"" LINK_B "\"}]}}",
                            &ans));
    cJSON_Delete(ans);
    char argv[256];
    slurp(g_hx->argv, argv, sizeof argv);
    ASSERT_STR_EQ("--probe\n-t\n3\n-j\n8\n--fp\nfirefox\n--check-url\nhttp://cp.cloudflare.com/generate_204\n-\n", argv);
    PASS();
}

/* catches: a second probe started while one runs, or the first one's child left behind by its client */
TEST a_second_probe_is_refused_while_one_runs(void)
{
    ASSERT(hx_start("tunnels:\n  - id: a\n    device: tunvless0\n    sources:\n"
                    "      - id: 0000000a\n        link: \"" LINK_A "\"\n",
                    0) != NULL);
    setenv("FAKE_MODE", "noread", 1);
    int lines_before = lines_of(g_hx->starts, "3 ");
    int fd = send_request("POST", "/api/v1/tunnels/probe", "{\"id\":\"a\"}", true);
    ASSERT(fd >= 0);
    int64_t end = now_ms() + 3000;
    while (lines_of(g_hx->starts, "3 ") == lines_before && now_ms() < end) {
        sleep_ms(20);
    }
    cJSON *ans = NULL;
    ASSERT_EQ(409, call_api("POST", "/api/v1/tunnels/probe", "{\"id\":\"a\"}", &ans));
    cJSON_Delete(ans);
    char buf[256];
    slurp(g_hx->starts, buf, sizeof buf);
    const char *line = strstr(buf, "\n3 ");
    line = line != NULL ? line + 1 : (strncmp(buf, "3 ", 2) == 0 ? buf : NULL);
    ASSERT(line != NULL);
    pid_t pid = (pid_t)atoi(line + 2);
    ASSERT(pid > 0 && kill(pid, 0) == 0);
    close(fd);
    end = now_ms() + 3000;
    while (kill(pid, 0) == 0 && now_ms() < end) {
        sleep_ms(20);
    }
    ASSERT(kill(pid, 0) == -1 && errno == ESRCH);
    setenv("FAKE_MODE", "probe", 1);
    ASSERT_EQ(200, call_api("POST", "/api/v1/tunnels/probe", "{\"id\":\"a\"}", NULL));
    PASS();
}

/* catches: an unmarked probe for a tunnel that must leave by its uplink, or a marked one refused */
TEST a_probe_through_an_uplink_needs_the_saved_mark(void)
{
    ASSERT(hx_start("tunnels:\n  - id: u\n    device: tunvless0\n    uplink: \"iface:lo\"\n    sources:\n"
                    "      - id: 0000000a\n        link: \"" LINK_A "\"\n"
                    "  - id: w\n    device: tunvless1\n    uplink: \"iface:lo\"\n    sources:\n"
                    "      - subscription: { name: Gone, url: \"http://127.0.0.1:1/x\", interval: 1h }\n",
                    IFF_UP | IFF_POINTOPOINT) != NULL);
    ASSERT(wait_for_status("w", "waiting", 3000));
    ASSERT_EQ(409, call_api("POST", "/api/v1/tunnels/probe",
                            "{\"tunnel\":{\"id\":\"w\",\"device\":\"tunvless1\",\"uplink\":{\"kind\":\"iface\","
                            "\"ref\":\"lo\"},\"sources\":[{\"kind\":\"link\",\"link\":\"" LINK_A "\"}]}}",
                            NULL));
    setenv("FAKE_MODE", "probe", 1);
    cJSON *ans = NULL;
    ASSERT_EQ(409, call_api("POST", "/api/v1/tunnels/probe",
                            "{\"tunnel\":{\"id\":\"n\",\"device\":\"tunvless4\",\"uplink\":{\"kind\":\"iface\","
                            "\"ref\":\"lo\"},\"sources\":[{\"kind\":\"link\",\"link\":\"" LINK_A "\"}]}}",
                            &ans));
    ASSERT_STR_EQ("save first", at(ans, "error")->valuestring);
    cJSON_Delete(ans);
    ASSERT_EQ(409, call_api("POST", "/api/v1/tunnels/probe",
                            "{\"tunnel\":{\"id\":\"u\",\"device\":\"tunvless0\",\"uplink\":{\"kind\":\"iface\","
                            "\"ref\":\"ppp7\"},\"sources\":[{\"kind\":\"link\",\"link\":\"" LINK_A "\"}]}}",
                            NULL));
    ASSERT_EQ(200, call_api("POST", "/api/v1/tunnels/probe", "{\"id\":\"u\"}", NULL));
    char argv[256];
    slurp(g_hx->argv, argv, sizeof argv);
    ASSERT(strstr(argv, "\n-m\n0x") != NULL);
    PASS();
}

/* catches: any tunnels route reachable over the WebUI listener without a session, or one not registered at all */
TEST the_routes_need_a_session(void)
{
    ASSERT(hx_start("tunnels:\n  - id: a\n    device: tunvless0\n    enable: false\n", 0) != NULL);
    static const char *const routes[][2] = {
        {"GET", "/api/v1/tunnels"},          {"PUT", "/api/v1/tunnels"},
        {"GET", "/api/v1/tunnels/state"},    {"GET", "/api/v1/tunnels/headers"},
        {"POST", "/api/v1/tunnels/preview"},
        {"POST", "/api/v1/tunnels/probe"},   {"GET", "/api/v1/tunnels/probe"},   {"POST", "/api/v1/tunnels/a/refresh"},
        {"POST", "/api/v1/tunnels/a/restart"},
    };
    for (size_t i = 0; i < sizeof routes / sizeof routes[0]; i++) {
        int fd = send_request(routes[i][0], routes[i][1], "{}", false);
        ASSERT_EQm(routes[i][1], 401, read_answer(fd, g_raw, sizeof g_raw, 5));
        int with = call_api(routes[i][0], routes[i][1], "{}", NULL);
        ASSERTm(routes[i][1], with != 401 && with != 404 && with > 0);
    }
    PASS();
}

static int put_field_error(const char *tunnel_json, cJSON **ans)
{
    char body[2048];
    snprintf(body, sizeof body, "{\"tunnels\":[%s]}", tunnel_json);
    return call_api("PUT", "/api/v1/tunnels", body, ans);
}

/* catches: a JSON value of the wrong type coerced by the YAML parser instead of refused with its field */
TEST wrong_json_types_are_refused_with_their_field(void)
{
    ASSERT(hx_start(NULL, 0) != NULL);
    static const char *const cases[][2] = {
        {"{\"id\":\"a\",\"device\":\"tunvless0\",\"enable\":\"true\"}",
         "{\"error\":\"must be true or false\",\"field\":\"enable\",\"tunnel\":\"a\"}"},
        {"{\"id\":\"a\",\"device\":\"tunvless0\",\"enable\":false,\"active\":\"2\"}",
         "{\"error\":\"must be a number\",\"field\":\"active\",\"tunnel\":\"a\"}"},
        {"{\"id\":5,\"device\":\"tunvless0\",\"enable\":false}",
         "{\"error\":\"must be a string\",\"field\":\"id\",\"tunnel\":null}"},
        {"{\"id\":\"a\",\"device\":\"tunvless0\",\"enable\":false,\"uplink\":\"auto\"}",
         "{\"error\":\"must be an object\",\"field\":\"uplink\",\"tunnel\":\"a\"}"},
        {"{\"id\":\"a\",\"device\":\"tunvless0\",\"enable\":false,\"advanced\":{\"insecure\":\"true\"}}",
         "{\"error\":\"must be true or false\",\"field\":\"advanced.insecure\",\"tunnel\":\"a\"}"},
        {"{\"id\":\"a\",\"device\":\"tunvless0\",\"sources\":[{\"kind\":\"subscription\",\"name\":\"P\","
         "\"url\":\"http://x.example.invalid/\",\"interval\":\"1h\"}]}",
         "{\"error\":\"must be a number\",\"field\":\"sources[0].interval\",\"tunnel\":\"a\"}"},
        {"{\"id\":\"a\",\"device\":\"tunvless0\",\"sources\":[{\"kind\":\"subscription\",\"name\":\"P\","
         "\"url\":\"http://x.example.invalid/\",\"headers\":\"X-HWID\"}]}",
         "{\"error\":\"must be an object\",\"field\":\"sources[0].headers\",\"tunnel\":\"a\"}"},
        {"{\"id\":\"a\",\"device\":\"tunvless0\",\"sources\":[{\"kind\":\"subscription\",\"name\":\"P\","
         "\"url\":\"http://x.example.invalid/\",\"headers\":{\"X-A\":5}}]}",
         "{\"error\":\"must be a string\",\"field\":\"sources[0].headers\",\"tunnel\":\"a\"}"},
        {"{\"id\":\"a\",\"device\":\"tunvless0\",\"enable\":false,\"order\":[\"k\",3]}",
         "{\"error\":\"must be a string\",\"field\":\"order[1]\",\"tunnel\":\"a\"}"},
        {"{\"id\":\"a\",\"device\":\"tunvless0\",\"enable\":false,\"exclude\":\"k\"}",
         "{\"error\":\"must be a list\",\"field\":\"exclude\",\"tunnel\":\"a\"}"},
    };
    for (size_t i = 0; i < sizeof cases / sizeof cases[0]; i++) {
        cJSON *ans = NULL;
        ASSERT_EQm(cases[i][0], 400, put_field_error(cases[i][0], &ans));
        ASSERTm(cases[i][0], same_json(ans, cases[i][1]));
        cJSON_Delete(ans);
    }
    ASSERT_EQ(-1, access(g_hx->path, F_OK));
    PASS();
}

/* catches: a quoted "true" for advanced.kernelTcp coerced by the YAML parser instead of refused */
TEST kernel_tcp_must_be_a_bool(void)
{
    ASSERT(hx_start(NULL, 0) != NULL);
#define KT_BAD(v) "{\"id\":\"a\",\"device\":\"tunvless0\",\"enable\":false,\"advanced\":{\"kernelTcp\":" v "}}"
    static const char *const bad[] = {KT_BAD("\"true\""), KT_BAD("1"), KT_BAD("\"\"")};
#undef KT_BAD
    for (size_t i = 0; i < sizeof bad / sizeof bad[0]; i++) {
        cJSON *ans = NULL;
        ASSERT_EQm(bad[i], 400, put_field_error(bad[i], &ans));
        ASSERTm(bad[i], same_json(ans, "{\"error\":\"must be true or false\","
                                        "\"field\":\"advanced.kernelTcp\",\"tunnel\":\"a\"}"));
        cJSON_Delete(ans);
    }
    ASSERT_EQ(-1, access(g_hx->path, F_OK));
    PASS();
}

/* catches: kernelTcp missing from the GET answer, or dropped on the way from a PUT to the file */
TEST get_put_get_keeps_kernel_tcp(void)
{
    ASSERT(hx_start(FULL_TUN, 0) != NULL);
    cJSON *first = NULL;
    ASSERT_EQ(200, call_api("GET", "/api/v1/tunnels", NULL, &first));
    ASSERT(cJSON_IsFalse(at(at(tunnel_named(first, "a"), "advanced"), "kernelTcp")));
    ASSERT(cJSON_IsFalse(at(at(tunnel_named(first, "b"), "advanced"), "kernelTcp")));
    cJSON *adv = (cJSON *)at(tunnel_named(first, "b"), "advanced");
    ASSERT(cJSON_ReplaceItemInObjectCaseSensitive(adv, "kernelTcp", cJSON_CreateTrue()));
    char *body = cJSON_PrintUnformatted(first);
    cJSON *put = NULL;
    ASSERT_EQ(200, call_api("PUT", "/api/v1/tunnels", body, &put));
    free(body);
    cJSON_Delete(put);
    firc_tunnels_t saved = {0};
    ASSERT_EQ(FIRC_OK, firc_tunnels_load_file(&saved, g_hx->path, NULL));
    ASSERT(!saved.t[0].kernel_tcp);
    ASSERT(saved.t[1].kernel_tcp);
    firc_tunnels_free(&saved);
    cJSON *second = NULL;
    ASSERT_EQ(200, call_api("GET", "/api/v1/tunnels", NULL, &second));
    ASSERT(cJSON_Compare(first, second, true));
    ASSERT(cJSON_IsTrue(at(at(tunnel_named(second, "b"), "advanced"), "kernelTcp")));
    cJSON_Delete(first);
    cJSON_Delete(second);
    PASS();
}

/* catches: failback dropped on the way from a PUT to the file, or a non-bool accepted */
TEST put_failback_round_trips_and_must_be_a_bool(void)
{
    ASSERT(hx_start(NULL, 0) != NULL);
    cJSON *ans = NULL;
    ASSERT_EQ(400, put_field_error("{\"id\":\"a\",\"device\":\"tunvless0\",\"enable\":false,\"failback\":\"true\"}", &ans));
    ASSERT(same_json(ans, "{\"error\":\"must be true or false\",\"field\":\"failback\",\"tunnel\":\"a\"}"));
    cJSON_Delete(ans);
    ASSERT_EQ(200, call_api("PUT", "/api/v1/tunnels",
                            "{\"tunnels\":[{\"id\":\"a\",\"device\":\"tunvless0\",\"enable\":false,\"failback\":false}]}", &ans));
    ASSERT(cJSON_IsFalse(at(tunnel_named(ans, "a"), "failback")));
    cJSON_Delete(ans);
    firc_tunnels_t saved = {0};
    ASSERT_EQ(FIRC_OK, firc_tunnels_load_file(&saved, g_hx->path, NULL));
    ASSERT(!saved.t[0].failback);
    firc_tunnels_free(&saved);
    ASSERT_EQ(200, call_api("GET", "/api/v1/tunnels", NULL, &ans));
    ASSERT(cJSON_IsFalse(at(tunnel_named(ans, "a"), "failback")));
    cJSON_Delete(ans);
    PASS();
}

#define DESYNC_PUT "{\"tunnels\":[{\"id\":\"d\",\"device\":\"tunvless0\",\"enable\":false,\"desync\":true}]}"

TEST put_desync_tunnel_roundtrips(void)
{
    ASSERT(hx_start(NULL, 0) != NULL);
    cJSON *ans = NULL;
    ASSERT_EQ(200, call_api("PUT", "/api/v1/tunnels", DESYNC_PUT, &ans));
    ASSERT(cJSON_IsTrue(at(tunnel_named(ans, "d"), "desync")));
    cJSON_Delete(ans);
    firc_tunnels_t saved = {0};
    ASSERT_EQ(FIRC_OK, firc_tunnels_load_file(&saved, g_hx->path, NULL));
    ASSERT(saved.t[0].desync);
    firc_tunnels_free(&saved);
    ASSERT_EQ(200, call_api("GET", "/api/v1/tunnels", NULL, &ans));
    ASSERT(cJSON_IsTrue(at(tunnel_named(ans, "d"), "desync")));
    cJSON_Delete(ans);
    ASSERT_EQ(400, put_field_error("{\"id\":\"e\",\"device\":\"tunvless1\",\"enable\":false,\"desync\":\"true\"}", &ans));
    ASSERT(same_json(ans, "{\"error\":\"must be true or false\",\"field\":\"desync\",\"tunnel\":\"e\"}"));
    cJSON_Delete(ans);
    PASS();
}

#define FB_PUT_D "{\"id\":\"d\",\"device\":\"tunvless0\",\"enable\":false,\"desync\":true,\"desyncFallback\":\"v\"}"
#define FB_PUT_V(on) "{\"id\":\"v\",\"device\":\"tunvless1\",\"enable\":" on ",\"sources\":[{\"kind\":\"link\",\"link\":\"" LINK_A "\"}]}"

TEST put_desync_fallback_roundtrips(void)
{
    ASSERT(hx_start(NULL, 0) != NULL);
    cJSON *ans = NULL;
    ASSERT_EQ(200, call_api("PUT", "/api/v1/tunnels", "{\"tunnels\":[" FB_PUT_D "," FB_PUT_V("false") "]}", &ans));
    ASSERT_STR_EQ("v", at(tunnel_named(ans, "d"), "desyncFallback")->valuestring);
    ASSERT(at(tunnel_named(ans, "v"), "desyncFallback") == NULL);
    cJSON_Delete(ans);
    firc_tunnels_t saved = {0};
    ASSERT_EQ(FIRC_OK, firc_tunnels_load_file(&saved, g_hx->path, NULL));
    ASSERT_STR_EQ("v", saved.t[0].desync_fallback);
    firc_tunnels_free(&saved);
    ASSERT_EQ(200, call_api("GET", "/api/v1/tunnels", NULL, &ans));
    ASSERT_STR_EQ("v", at(tunnel_named(ans, "d"), "desyncFallback")->valuestring);
    cJSON_Delete(ans);
    ASSERT_EQ(400, put_field_error("{\"id\":\"e\",\"device\":\"tunvless2\",\"enable\":false,\"desync\":true,"
                                   "\"desyncFallback\":5}",
                                   &ans));
    ASSERT(same_json(ans, "{\"error\":\"must be a string\",\"field\":\"desyncFallback\",\"tunnel\":\"e\"}"));
    cJSON_Delete(ans);
    PASS();
}

TEST put_deleting_a_fallback_target_400_names_both(void)
{
    ASSERT(hx_start(NULL, 0) != NULL);
    ASSERT_EQ(200, call_api("PUT", "/api/v1/tunnels", "{\"tunnels\":[" FB_PUT_D "," FB_PUT_V("false") "]}", NULL));
    cJSON *ans = NULL;
    ASSERT_EQ(400, call_api("PUT", "/api/v1/tunnels", "{\"tunnels\":[" FB_PUT_D "]}", &ans));
    ASSERT(same_json(ans, "{\"error\":\"tunnel v is the fallback of desync tunnel d\",\"field\":\"desyncFallback\",\"tunnel\":\"d\"}"));
    cJSON_Delete(ans);
    ASSERT_EQ(200, call_api("GET", "/api/v1/tunnels", NULL, &ans));
    ASSERT(tunnel_named(ans, "v") != NULL);
    ASSERT_STR_EQ("v", at(tunnel_named(ans, "d"), "desyncFallback")->valuestring);
    cJSON_Delete(ans);
    PASS();
}

TEST put_disabling_a_fallback_target_200(void)
{
    ASSERT(hx_start(NULL, 0) != NULL);
    ASSERT_EQ(200, call_api("PUT", "/api/v1/tunnels", "{\"tunnels\":[" FB_PUT_D "," FB_PUT_V("true") "]}", NULL));
    ASSERT_EQ(200, call_api("PUT", "/api/v1/tunnels", "{\"tunnels\":[" FB_PUT_D "," FB_PUT_V("false") "]}", NULL));
    PASS();
}

TEST put_desync_with_sources_400(void)
{
    ASSERT(hx_start(NULL, 0) != NULL);
    cJSON *ans = NULL;
    ASSERT_EQ(400, put_field_error("{\"id\":\"d\",\"device\":\"tunvless0\",\"enable\":false,\"desync\":true,"
                                   "\"sources\":[{\"kind\":\"link\",\"link\":\"" LINK_A "\"}]}",
                                   &ans));
    ASSERT(same_json(ans, "{\"error\":\"a desync tunnel has no sources\",\"field\":\"sources\",\"tunnel\":\"d\"}"));
    cJSON_Delete(ans);
    ASSERT_EQ(-1, access(g_hx->path, F_OK));
    PASS();
}

TEST probe_on_desync_409(void)
{
    ASSERT(hx_start(NULL, 0) != NULL);
    ASSERT_EQ(200, call_api("PUT", "/api/v1/tunnels", DESYNC_PUT, NULL));
    cJSON *ans = NULL;
    ASSERT_EQ(409, call_api("POST", "/api/v1/tunnels/probe", "{\"id\":\"d\"}", &ans));
    ASSERT(same_json(ans, "{\"error\":\"a desync tunnel has no nodes\"}"));
    cJSON_Delete(ans);
    ASSERT_EQ(409, call_api("POST", "/api/v1/tunnels/probe",
                            "{\"tunnel\":{\"id\":\"d\",\"device\":\"tunvless0\",\"desync\":true}}", &ans));
    ASSERT(same_json(ans, "{\"error\":\"a desync tunnel has no nodes\"}"));
    cJSON_Delete(ans);
    PASS();
}

TEST speedtest_on_desync_409(void)
{
    ASSERT(hx_start(NULL, 0) != NULL);
    ASSERT_EQ(200, call_api("PUT", "/api/v1/tunnels", DESYNC_PUT, NULL));
    cJSON *ans = NULL;
    ASSERT_EQ(409, call_api("POST", "/api/v1/tunnels/speedtest", "{\"id\":\"d\",\"key\":\"0000000a:A\"}", &ans));
    ASSERT(same_json(ans, "{\"error\":\"a desync tunnel has no nodes\"}"));
    cJSON_Delete(ans);
    PASS();
}

TEST refresh_on_desync_409(void)
{
    ASSERT(hx_start(NULL, 0) != NULL);
    ASSERT_EQ(200, call_api("PUT", "/api/v1/tunnels", DESYNC_PUT, NULL));
    cJSON *ans = NULL;
    ASSERT_EQ(409, call_api("POST", "/api/v1/tunnels/d/refresh", NULL, &ans));
    ASSERT(same_json(ans, "{\"error\":\"a desync tunnel has no nodes\"}"));
    cJSON_Delete(ans);
    PASS();
}

TEST preview_on_desync_409(void)
{
    ASSERT(hx_start(NULL, 0) != NULL);
    cJSON *ans = NULL;
    ASSERT_EQ(409, call_api("POST", "/api/v1/tunnels/preview",
                            "{\"tunnel\":{\"id\":\"d\",\"device\":\"tunvless0\",\"desync\":true}}", &ans));
    ASSERT(same_json(ans, "{\"error\":\"a desync tunnel has no nodes\"}"));
    cJSON_Delete(ans);
    PASS();
}

#define DSY_LIVE "tunnels:\n  - id: d\n    device: tunvless0\n    desync: true\n  - id: a\n    device: tunvless1\n    sources:\n      - id: 0000000a\n        link: \"" LINK_A "\"\n"
#define DSY_EVENTS                                                                                      \
    "{\"type\":\"dsy\",\"key\":\"one.example\",\"id\":7,\"wins\":3,\"losses\":1,\"at\":1700000001,\"keys\":40}\n" \
    "{\"type\":\"dsy\",\"key\":\"two.example\",\"id\":45,\"wins\":9,\"losses\":0,\"at\":1700000002,\"keys\":41}"

static bool wait_desync_keys(const char *id, int want, int ms)
{
    int64_t end = now_ms() + ms;
    while (now_ms() < end) {
        cJSON *ans = NULL;
        call_api("GET", "/api/v1/tunnels/state", NULL, &ans);
        const cJSON *t = tunnel_named(ans, id);
        const cJSON *k = t != NULL ? at(t, "desyncKeys") : NULL;
        bool hit = k != NULL && cJSON_IsNumber(k) && (int)k->valuedouble == want;
        cJSON_Delete(ans);
        if (hit) {
            return true;
        }
        sleep_ms(30);
    }
    return false;
}

static void start_live_desync(void)
{
    setenv("FAKE_MODE", "desync", 1);
    setenv("FAKE_EVENTS", DSY_EVENTS, 1);
}

firc_err_t __real_firc_tunrun_desync_clear(firc_tunrun_t *t, const char *id);
firc_err_t __wrap_firc_tunrun_desync_clear(firc_tunrun_t *t, const char *id);

firc_err_t __wrap_firc_tunrun_desync_clear(firc_tunrun_t *t, const char *id)
{
    return g_clear_err != FIRC_OK ? g_clear_err : __real_firc_tunrun_desync_clear(t, id);
}

TEST desync_snapshot_200(void)
{
    start_live_desync();
    ASSERT(hx_start(DSY_LIVE, 0) != NULL);
    ASSERT(wait_desync_keys("d", 41, 3000));
    cJSON *ans = NULL;
    ASSERT_EQ(200, call_api("GET", "/api/v1/tunnels/d/desync", NULL, &ans));
    ASSERT(same_json(ans, "{\"keys\":[{\"key\":\"two.example\",\"id\":45,\"wins\":9,\"losses\":0,\"at\":1700000002,"
                          "\"proto\":\"tcp\",\"closed\":false},"
                          "{\"key\":\"one.example\",\"id\":7,\"wins\":3,\"losses\":1,\"at\":1700000001,"
                          "\"proto\":\"tcp\",\"closed\":false}]}"));
    cJSON_Delete(ans);
    unsetenv("FAKE_EVENTS");
    PASS();
}

static void add_desync_group(hx_t *h, const char *id, const char *name, const char *iface,
                             const char *pattern, const char *type, bool enable)
{
    firc_group_t *g = firc_group_new();
    (void)firc_id_parse(id, &g->id);
    g->enable = enable;
    (void)firc_strset(&g->name, name);
    (void)firc_strset(&g->iface, iface);
    if (strcmp(type, "wildcard") == 0) {
        firc_group_list_t *l = firc_group_list_new();
        l->id = test_random_id();
        (void)firc_strset(&l->url, "https://example.invalid/list");
        l->last_update = (uint32_t)time(NULL);
        (void)firc_sub_rules_push(&l->rules, pattern, type, true, test_random_id());
        (void)firc_group_add_list(g, l);
    } else {
        firc_rule_t *r = firc_rule_new();
        r->id = test_random_id();
        r->enable = true;
        (void)firc_strset(&r->type, type);
        (void)firc_strset(&r->rule, pattern);
        (void)firc_group_add_rule(g, r);
    }
    (void)firc_app_add_group(h->app, g);
}

static void desync_group_rules(hx_t *h)
{
    add_desync_group(h, "000000a1", "First", "tunvless0", "one.example", "domain", true);
    add_desync_group(h, "000000a2", "Second", "tunvless0", "*.example", "wildcard", true);
    add_desync_group(h, "000000a3", "Disabled", "tunvless0", "one.example", "domain", false);
    add_desync_group(h, "000000a4", "Other tunnel", "tunvless1", "two.example", "domain", true);
}

TEST desync_snapshot_groups(void)
{
    g_with_pipeline = true;
    start_live_desync();
    hx_t *h = hx_start(DSY_LIVE, 0);
    ASSERT(h != NULL);
    on_loop(h, desync_group_rules);
    ASSERT(wait_desync_keys("d", 41, 3000));
    cJSON *ans = NULL;
    ASSERT_EQ(200, call_api("GET", "/api/v1/tunnels/d/desync", NULL, &ans));
    ASSERT(same_json(at(ans, "groups"),
                     "[{\"id\":\"000000a1\",\"name\":\"First\",\"keys\":[\"one.example\"]},"
                     "{\"id\":\"000000a2\",\"name\":\"Second\",\"keys\":[\"two.example\",\"one.example\"]}]"));
    cJSON_Delete(ans);
    unsetenv("FAKE_EVENTS");
    PASS();
}

TEST snapshot_carries_proto_and_closed(void)
{
    long fresh = (long)time(NULL) - 60;
    char ev[1024];
    snprintf(ev, sizeof ev,
             "{\"type\":\"dsy\",\"key\":\"q.example\",\"id\":4,\"wins\":2,\"losses\":1,\"at\":1700000001,\"keys\":3}\n"
             "{\"type\":\"dsy\",\"key\":\"q.example\",\"id\":0,\"wins\":0,\"losses\":25,\"at\":1700000002,\"proto\":\"quic\","
             "\"closed\":true,\"keys\":3}\n"
             "{\"type\":\"dsy\",\"key\":\"f.example\",\"id\":0,\"wins\":0,\"losses\":25,\"at\":%ld,\"proto\":\"quic\","
             "\"closed\":true,\"keys\":4}\n"
             "{\"type\":\"dsy\",\"key\":\"o.example\",\"id\":2,\"wins\":5,\"losses\":0,\"at\":1700000003,\"proto\":\"quic\","
             "\"keys\":77}",
             fresh);
    setenv("FAKE_MODE", "desync", 1);
    setenv("FAKE_EVENTS", ev, 1);
    ASSERT(hx_start(DSY_LIVE, 0) != NULL);
    ASSERT(wait_desync_keys("d", 77, 3000));
    cJSON *ans = NULL;
    ASSERT_EQ(200, call_api("GET", "/api/v1/tunnels/d/desync", NULL, &ans));
    char want[1024];
    snprintf(want, sizeof want,
             "{\"keys\":["
             "{\"key\":\"o.example\",\"id\":2,\"wins\":5,\"losses\":0,\"at\":1700000003,\"proto\":\"quic\",\"closed\":false},"
             "{\"key\":\"f.example\",\"id\":0,\"wins\":0,\"losses\":25,\"at\":%ld,\"proto\":\"quic\",\"closed\":true},"
             "{\"key\":\"q.example\",\"id\":0,\"wins\":0,\"losses\":25,\"at\":1700000002,\"proto\":\"quic\",\"closed\":false},"
             "{\"key\":\"q.example\",\"id\":4,\"wins\":2,\"losses\":1,\"at\":1700000001,\"proto\":\"tcp\",\"closed\":false}]}",
             fresh);
    ASSERT(same_json(ans, want));
    cJSON_Delete(ans);
    unsetenv("FAKE_EVENTS");
    PASS();
}

TEST desync_snapshot_reports_via_rows(void)
{
    setenv("FAKE_MODE", "desync", 1);
    setenv("FAKE_EVENTS",
           "{\"type\":\"dsy\",\"key\":\"p.example\",\"id\":2,\"wins\":1,\"losses\":0,\"at\":1700000001,\"keys\":5}\n"
           "{\"type\":\"dsy\",\"key\":\"d.example\",\"id\":3,\"wins\":2,\"losses\":1,\"at\":1700000002,\"via\":\"desync\",\"keys\":5}\n"
           "{\"type\":\"dsy\",\"key\":\"l.example\",\"id\":0,\"wins\":0,\"losses\":0,\"at\":1700000003,\"via\":\"fallback\","
           "\"learning\":true,\"keys\":5}\n"
           "{\"type\":\"dsy\",\"key\":\"r.example\",\"id\":4,\"wins\":0,\"losses\":46,\"at\":1700000004,\"via\":\"fallback\","
           "\"retryAt\":1700001804,\"keys\":66}",
           1);
    ASSERT(hx_start(DSY_LIVE, 0) != NULL);
    ASSERT(wait_desync_keys("d", 66, 3000));
    cJSON *ans = NULL;
    ASSERT_EQ(200, call_api("GET", "/api/v1/tunnels/d/desync", NULL, &ans));
    ASSERT(same_json(ans, "{\"keys\":["
                          "{\"key\":\"r.example\",\"id\":4,\"wins\":0,\"losses\":46,\"at\":1700000004,\"proto\":\"tcp\","
                          "\"closed\":false,\"via\":\"fallback\",\"learning\":false,\"retryAt\":1700001804},"
                          "{\"key\":\"l.example\",\"id\":0,\"wins\":0,\"losses\":0,\"at\":1700000003,\"proto\":\"tcp\","
                          "\"closed\":false,\"via\":\"fallback\",\"learning\":true,\"retryAt\":0},"
                          "{\"key\":\"d.example\",\"id\":3,\"wins\":2,\"losses\":1,\"at\":1700000002,\"proto\":\"tcp\","
                          "\"closed\":false,\"via\":\"desync\",\"learning\":false,\"retryAt\":0},"
                          "{\"key\":\"p.example\",\"id\":2,\"wins\":1,\"losses\":0,\"at\":1700000001,\"proto\":\"tcp\","
                          "\"closed\":false}]}"));
    cJSON_Delete(ans);
    unsetenv("FAKE_EVENTS");
    PASS();
}

static int g_fb_up = -1;
static char g_fb_asked[32];

bool __real_firc_tunrun_fallback_up(const firc_tunrun_t *t, const char *id);
bool __wrap_firc_tunrun_fallback_up(const firc_tunrun_t *t, const char *id);

bool __wrap_firc_tunrun_fallback_up(const firc_tunrun_t *t, const char *id)
{
    snprintf(g_fb_asked, sizeof g_fb_asked, "%s", id);
    return g_fb_up >= 0 ? g_fb_up == 1 : __real_firc_tunrun_fallback_up(t, id);
}

bool __real_firc_tunrun_applied(const firc_tunrun_t *t, const char *id, firc_tun_applied_t *out);
bool __wrap_firc_tunrun_applied(const firc_tunrun_t *t, const char *id, firc_tun_applied_t *out);

bool __wrap_firc_tunrun_applied(const firc_tunrun_t *t, const char *id, firc_tun_applied_t *out)
{
    if (g_ap_override) {
        if (out != NULL) {
            *out = g_ap_value;
        }
        return true;
    }
    return __real_firc_tunrun_applied(t, id, out);
}

firc_err_t __real_firc_tunrun_apply(firc_tunrun_t *t, firc_tunnels_t *want);
firc_err_t __wrap_firc_tunrun_apply(firc_tunrun_t *t, firc_tunnels_t *want);

firc_err_t __wrap_firc_tunrun_apply(firc_tunrun_t *t, firc_tunnels_t *want)
{
    if (g_apply_fail) {
        return FIRC_ERR_NOMEM;
    }
    return __real_firc_tunrun_apply(t, want);
}

size_t __real_firc_tunrun_states(const firc_tunrun_t *t, firc_tun_state_t *out, size_t cap);
size_t __wrap_firc_tunrun_states(const firc_tunrun_t *t, firc_tun_state_t *out, size_t cap);

size_t __wrap_firc_tunrun_states(const firc_tunrun_t *t, firc_tun_state_t *out, size_t cap)
{
    size_t n = __real_firc_tunrun_states(t, out, cap);
    if (g_states_override) {
        for (size_t i = 0; i < n && i < cap; i++) {
            if (strcmp(out[i].id, g_states_id) == 0) {
                if (g_states_status >= 0) {
                    out[i].status = (firc_tun_status_t)g_states_status;
                }
                snprintf(out[i].why, sizeof out[i].why, "%s", g_states_why);
            }
        }
    }
    return n;
}

#define DSY_FB_LIVE                                                                                                   \
    "tunnels:\n  - id: d\n    device: tunvless0\n    desync: true\n    desyncFallback: a\n  - id: a\n    device: tunvless1\n" \
    "    sources:\n      - id: 0000000a\n        link: \"" LINK_A "\"\n"

TEST state_reports_fallback_target_and_up(void)
{
    setenv("FAKE_MODE", "desync", 1);
    ASSERT(hx_start(DSY_LIVE, 0) != NULL);
    cJSON *ans = NULL;
    ASSERT_EQ(200, call_api("GET", "/api/v1/tunnels/state", NULL, &ans));
    ASSERT(tunnel_named(ans, "d") != NULL);
    ASSERT(at(tunnel_named(ans, "d"), "fallback") == NULL);
    ASSERT(at(tunnel_named(ans, "a"), "fallback") == NULL);
    cJSON_Delete(ans);
    hx_stop(g_hx);
    ASSERT(hx_start(DSY_FB_LIVE, 0) != NULL);
    g_fb_asked[0] = 0;
    ASSERT_EQ(200, call_api("GET", "/api/v1/tunnels/state", NULL, &ans));
    ASSERT(same_json(at(tunnel_named(ans, "d"), "fallback"), "{\"target\":\"a\",\"up\":false}"));
    ASSERT(at(tunnel_named(ans, "a"), "fallback") == NULL);
    ASSERT_STR_EQ("d", g_fb_asked);
    cJSON_Delete(ans);
    g_fb_up = 1;
    ASSERT_EQ(200, call_api("GET", "/api/v1/tunnels/state", NULL, &ans));
    ASSERT(same_json(at(tunnel_named(ans, "d"), "fallback"), "{\"target\":\"a\",\"up\":true}"));
    cJSON_Delete(ans);
    g_fb_up = -1;
    PASS();
}

TEST desync_snapshot_empty_when_not_live(void)
{
    ASSERT(hx_start("tunnels:\n  - id: d\n    device: tunvless0\n    enable: false\n    desync: true\n", 0) != NULL);
    cJSON *ans = NULL;
    ASSERT_EQ(200, call_api("GET", "/api/v1/tunnels/d/desync", NULL, &ans));
    ASSERT(same_json(ans, "{\"keys\":[]}"));
    cJSON_Delete(ans);
    PASS();
}

TEST desync_snapshot_404(void)
{
    ASSERT(hx_start(DSY_LIVE, 0) != NULL);
    cJSON *ans = NULL;
    ASSERT_EQ(404, call_api("GET", "/api/v1/tunnels/zz/desync", NULL, &ans));
    ASSERT(same_json(ans, "{\"error\":\"no tunnel with this id\"}"));
    cJSON_Delete(ans);
    PASS();
}

TEST desync_snapshot_409_nodes_tunnel(void)
{
    ASSERT(hx_start(DSY_LIVE, 0) != NULL);
    cJSON *ans = NULL;
    ASSERT_EQ(409, call_api("GET", "/api/v1/tunnels/a/desync", NULL, &ans));
    ASSERT(same_json(ans, "{\"error\":\"not a desync tunnel\"}"));
    cJSON_Delete(ans);
    PASS();
}

TEST clear_route_204_sends_clear(void)
{
    snprintf(g_wake_dir, sizeof g_wake_dir, "/tmp/firc_tunwake_XXXXXX");
    ASSERT(tmpdirs_make(g_wake_dir) != NULL);
    setenv("FAKE_STDIN_DIR", g_wake_dir, 1);
    start_live_desync();
    ASSERT(hx_start(DSY_LIVE, 0) != NULL);
    ASSERT(wait_desync_keys("d", 41, 3000));
    char in_d[128], in_a[128];
    snprintf(in_d, sizeof in_d, "%s/tunvless0", g_wake_dir);
    snprintf(in_a, sizeof in_a, "%s/tunvless1", g_wake_dir);
    ASSERT_EQ(0, lines_of(in_d, "clear"));
    cJSON *ans = NULL;
    ASSERT_EQ(204, call_api("POST", "/api/v1/tunnels/d/desync/clear", NULL, &ans));
    ASSERT(ans == NULL);
    int64_t end = now_ms() + 3000;
    while (lines_of(in_d, "clear") < 1 && now_ms() < end) {
        sleep_ms(20);
    }
    ASSERT_EQ(1, lines_of(in_d, "clear"));
    ASSERT_EQ(0, lines_of(in_a, "clear"));
    unsetenv("FAKE_EVENTS");
    PASS();
}

TEST clear_route_without_a_process_removes_the_file(void)
{
    hx_t *h = hx_start("tunnels:\n  - id: d\n    device: tunvless0\n    enable: false\n    desync: true\n", 0);
    ASSERT(h != NULL);
    mkdir(h->cache, 0700);
    setenv("FIRC_TUNNELS_CACHE_DIR", h->cache, 1);
    char mem[160], other[160];
    snprintf(mem, sizeof mem, "%s/d.desync", h->cache);
    snprintf(other, sizeof other, "%s/e.desync", h->cache);
    write_file(mem, "DSYM");
    write_file(other, "DSYM");
    cJSON *ans = NULL;
    ASSERT_EQ(204, call_api("POST", "/api/v1/tunnels/d/desync/clear", NULL, &ans));
    ASSERT(ans == NULL);
    ASSERT_EQ(-1, access(mem, F_OK));
    ASSERT_EQ(0, access(other, F_OK));
    ASSERT_EQ(204, call_api("POST", "/api/v1/tunnels/d/desync/clear", NULL, &ans));
    ASSERT(ans == NULL);
    unsetenv("FIRC_TUNNELS_CACHE_DIR");
    PASS();
}

TEST clear_route_503_while_starting(void)
{
    setenv("FAKE_MODE", "noread", 1);
    hx_t *h = hx_start("tunnels:\n  - id: d\n    device: tunvless0\n    desync: true\n", 0);
    ASSERT(h != NULL);
    mkdir(h->cache, 0700);
    setenv("FIRC_TUNNELS_CACHE_DIR", h->cache, 1);
    char mem[160];
    snprintf(mem, sizeof mem, "%s/d.desync", h->cache);
    write_file(mem, "DSYM");
    ASSERT(wait_for_status("d", "starting", 3000));
    cJSON *ans = NULL;
    ASSERT_EQ(503, call_api("POST", "/api/v1/tunnels/d/desync/clear", NULL, &ans));
    ASSERT(same_json(ans, "{\"error\":\"the tunnel is starting or stopping, try again\"}"));
    cJSON_Delete(ans);
    ASSERT_EQ(0, access(mem, F_OK));
    unsetenv("FIRC_TUNNELS_CACHE_DIR");
    PASS();
}

TEST clear_route_500_when_the_file_cannot_be_removed(void)
{
    hx_t *h = hx_start("tunnels:\n  - id: d\n    device: tunvless0\n    enable: false\n    desync: true\n", 0);
    ASSERT(h != NULL);
    mkdir(h->cache, 0700);
    setenv("FIRC_TUNNELS_CACHE_DIR", h->cache, 1);
    char mem[160], inner[192];
    snprintf(mem, sizeof mem, "%s/d.desync", h->cache);
    snprintf(inner, sizeof inner, "%s/x", mem);
    ASSERT_EQ(0, mkdir(mem, 0700));
    write_file(inner, "x");
    cJSON *ans = NULL;
    ASSERT_EQ(500, call_api("POST", "/api/v1/tunnels/d/desync/clear", NULL, &ans));
    ASSERT(same_json(ans, "{\"error\":\"the memory file cannot be removed\"}"));
    cJSON_Delete(ans);
    unlink(inner);
    rmdir(mem);
    unsetenv("FIRC_TUNNELS_CACHE_DIR");
    PASS();
}

TEST clear_route_500_when_the_tunnel_cannot_read_it(void)
{
    ASSERT(hx_start(DSY_LIVE, 0) != NULL);
    g_clear_err = FIRC_ERR_IO;
    cJSON *ans = NULL;
    int code = call_api("POST", "/api/v1/tunnels/d/desync/clear", NULL, &ans);
    g_clear_err = FIRC_OK;
    ASSERT_EQ(500, code);
    ASSERT(same_json(ans, "{\"error\":\"the clear could not be sent to the tunnel\"}"));
    cJSON_Delete(ans);
    PASS();
}

TEST clear_route_404_and_409(void)
{
    ASSERT(hx_start(DSY_LIVE, 0) != NULL);
    ASSERT(wait_for_status("a", "up", 3000));
    cJSON *ans = NULL;
    ASSERT_EQ(404, call_api("POST", "/api/v1/tunnels/zz/desync/clear", NULL, &ans));
    ASSERT(same_json(ans, "{\"error\":\"no tunnel with this id\"}"));
    cJSON_Delete(ans);
    ASSERT_EQ(409, call_api("POST", "/api/v1/tunnels/a/desync/clear", NULL, &ans));
    ASSERT(same_json(ans, "{\"error\":\"not a desync tunnel\"}"));
    cJSON_Delete(ans);
    PASS();
}

TEST state_has_desync_keys(void)
{
    start_live_desync();
    ASSERT(hx_start(DSY_LIVE, 0) != NULL);
    ASSERT(wait_desync_keys("d", 41, 3000));
    unsetenv("FAKE_EVENTS");
    PASS();
}

TEST state_nodes_tunnel_has_no_desync_keys(void)
{
    start_live_desync();
    ASSERT(hx_start(DSY_LIVE, 0) != NULL);
    ASSERT(wait_desync_keys("d", 41, 3000));
    cJSON *ans = NULL;
    ASSERT_EQ(200, call_api("GET", "/api/v1/tunnels/state", NULL, &ans));
    ASSERT(at(tunnel_named(ans, "a"), "desyncKeys") == NULL);
    ASSERT(at(tunnel_named(ans, "d"), "desyncKeys") != NULL);
    cJSON_Delete(ans);
    unsetenv("FAKE_EVENTS");
    PASS();
}

TEST put_fingerprint_round_trips(void)
{
    ASSERT(hx_start(NULL, 0) != NULL);
    cJSON *put = NULL;
    ASSERT_EQ(200, put_field_error("{\"id\":\"a\",\"device\":\"tunvless0\",\"enable\":false,"
                                   "\"advanced\":{\"fingerprint\":\"firefox\"}},"
                                   "{\"id\":\"b\",\"device\":\"tunvless1\",\"enable\":false}",
                                   &put));
    cJSON_Delete(put);
    firc_tunnels_t saved = {0};
    ASSERT_EQ(FIRC_OK, firc_tunnels_load_file(&saved, g_hx->path, NULL));
    ASSERT_STR_EQ("firefox", saved.t[0].fingerprint);
    ASSERT_STR_EQ("", saved.t[1].fingerprint);
    firc_tunnels_free(&saved);
    cJSON *ans = NULL;
    ASSERT_EQ(200, call_api("GET", "/api/v1/tunnels", NULL, &ans));
    ASSERT_STR_EQ("firefox", at(at(tunnel_named(ans, "a"), "advanced"), "fingerprint")->valuestring);
    ASSERT_STR_EQ("", at(at(tunnel_named(ans, "b"), "advanced"), "fingerprint")->valuestring);
    cJSON_Delete(ans);
    PASS();
}

/* catches: an unknown fingerprint or a non-string one saved instead of refused with its field */
TEST put_fingerprint_safari_is_400(void)
{
    ASSERT(hx_start(NULL, 0) != NULL);
#define FP_BAD(v) "{\"id\":\"a\",\"device\":\"tunvless0\",\"enable\":false,\"advanced\":{\"fingerprint\":" v "}}"
    static const char *const cases[][2] = {
        {FP_BAD("\"safari\""), "{\"error\":\"chrome or firefox, or empty for the link's\","
                                "\"field\":\"advanced.fingerprint\",\"tunnel\":\"a\"}"},
        {FP_BAD("5"), "{\"error\":\"must be a string\",\"field\":\"advanced.fingerprint\",\"tunnel\":\"a\"}"},
    };
#undef FP_BAD
    for (size_t i = 0; i < sizeof cases / sizeof cases[0]; i++) {
        cJSON *ans = NULL;
        ASSERT_EQm(cases[i][0], 400, put_field_error(cases[i][0], &ans));
        ASSERTm(cases[i][0], same_json(ans, cases[i][1]));
        cJSON_Delete(ans);
    }
    ASSERT_EQ(-1, access(g_hx->path, F_OK));
    PASS();
}

/* catches: tcpPort missing from the state, renamed, not a number, or not the port the ready child reported */
TEST state_reports_tcp_port(void)
{
    setenv("FAKE_MODE", "ktcp", 1);
    ASSERT(hx_start("tunnels:\n  - id: a\n    device: tunvless4\n    advanced: { kernelTcp: true }\n    sources:\n"
                    "      - id: 0000000a\n        link: \"" LINK_A "\"\n"
                    "  - id: b\n    device: tunvless5\n    sources:\n"
                    "      - id: 0000000b\n        link: \"" LINK_B "\"\n",
                    0) != NULL);
    ASSERT(wait_for_status("a", "up", 3000));
    ASSERT(wait_for_status("b", "up", 3000));
    cJSON *ans = NULL;
    ASSERT_EQ(200, call_api("GET", "/api/v1/tunnels/state", NULL, &ans));
    ASSERT_EQ(2, cJSON_GetArraySize(at(ans, "tunnels")));
    const cJSON *a = tunnel_named(ans, "a");
    const cJSON *b = tunnel_named(ans, "b");
    ASSERT(cJSON_IsNumber(at(a, "tcpPort")) && cJSON_IsNumber(at(b, "tcpPort")));
    ASSERT_EQ(3604, at(a, "tcpPort")->valueint);
    ASSERT_EQ(0, at(b, "tcpPort")->valueint);
    cJSON_Delete(ans);
    PASS();
}

static firc_xt_acl_t g_skip;
static firc_ktcp_off_t g_off;
static void set_skip(hx_t *h) { firc_app_set_ktcp_skipped_for_test(h->app, &g_skip, g_off); }

static void skip_of(const char *const *names, size_t n)
{
    memset(&g_skip, 0, sizeof g_skip);
    for (size_t i = 0; i < n; i++) {
        snprintf(g_skip.iface[i], sizeof g_skip.iface[i], "%s", names[i]);
    }
    g_skip.n = n;
}

#define KTCP_TUNS "tunnels:\n  - id: a\n    device: tunvless0\n    advanced: { kernelTcp: true }\n    sources:\n" \
                  "      - id: 0000000a\n        link: \"" LINK_A "\"\n" \
                  "  - id: b\n    device: tunvless1\n    sources:\n" \
                  "      - id: 0000000b\n        link: \"" LINK_B "\"\n"

/* catches: tcpSkipped missing, out of rule order, renamed in fircd, listed for a tunnel with no port, or stale after a change */
TEST tcp_skipped_lists_kernel_names_for_a_tunnel_with_a_port(void)
{
    setenv("FAKE_MODE", "ktcp", 1);
    ASSERT(hx_start(KTCP_TUNS, 0) != NULL);
    ASSERT(wait_for_status("a", "up", 3000));
    static const char *const names[] = {"br1", "ppp0", "nwg2"};
    skip_of(names, 3);
    g_off = FIRC_KTCP_OFF_NONE;
    on_loop(g_hx, set_skip);
    cJSON *ans = NULL;
    ASSERT_EQ(200, call_api("GET", "/api/v1/tunnels/state", NULL, &ans));
    ASSERT_EQ(3600, at(tunnel_named(ans, "a"), "tcpPort")->valueint);
    ASSERT(same_json(at(tunnel_named(ans, "a"), "tcpSkipped"), "[\"br1\",\"ppp0\",\"nwg2\"]"));
    ASSERT(same_json(at(tunnel_named(ans, "b"), "tcpSkipped"), "[]"));
    cJSON_Delete(ans);
    static const char *const one[] = {"br1"};
    skip_of(one, 1);
    on_loop(g_hx, set_skip);
    ASSERT_EQ(200, call_api("GET", "/api/v1/tunnels/state", NULL, &ans));
    ASSERT(same_json(at(tunnel_named(ans, "a"), "tcpSkipped"), "[\"br1\"]"));
    cJSON_Delete(ans);
    PASS();
}

/* catches: tcpOff missing, a reason given the wrong word, or a reason shown for a tunnel with no port */
TEST tcp_off_names_the_reason_for_a_tunnel_with_a_port(void)
{
    setenv("FAKE_MODE", "ktcp", 1);
    ASSERT(hx_start(KTCP_TUNS, 0) != NULL);
    ASSERT(wait_for_status("a", "up", 3000));
    skip_of(NULL, 0);
    static const firc_ktcp_off_t offs[] = {FIRC_KTCP_OFF_ACL, FIRC_KTCP_OFF_KERNEL, FIRC_KTCP_OFF_REFUSED,
                                           FIRC_KTCP_OFF_NONE};
    static const char *const words[] = {"acl", "kernel", "refused", ""};
    for (size_t i = 0; i < 4; i++) {
        g_off = offs[i];
        on_loop(g_hx, set_skip);
        cJSON *ans = NULL;
        ASSERT_EQ(200, call_api("GET", "/api/v1/tunnels/state", NULL, &ans));
        ASSERT_EQ(3600, at(tunnel_named(ans, "a"), "tcpPort")->valueint);
        ASSERT_EQ(0, at(tunnel_named(ans, "b"), "tcpPort")->valueint);
        const cJSON *a = at(tunnel_named(ans, "a"), "tcpOff");
        const cJSON *b = at(tunnel_named(ans, "b"), "tcpOff");
        ASSERT(cJSON_IsString(a) && cJSON_IsString(b));
        ASSERT_STR_EQm(words[i], words[i], a->valuestring);
        ASSERT_STR_EQm(words[i], "", b->valuestring);
        cJSON_Delete(ans);
    }
    PASS();
}

static void lack_redirect(hx_t *h) { firc_tunrun_set_ktcp_usable(h->run, false); }

/* catches: tcpOff gated on the reported port, so a kernel without REDIRECT never shows "kernel" */
TEST tcp_off_kernel_reaches_a_tunnel_whose_kernel_lacks_redirect(void)
{
    setenv("FAKE_MODE", "ktcp", 1);
    ASSERT(hx_start(KTCP_TUNS, 0) != NULL);
    ASSERT(wait_for_status("a", "up", 3000));
    static const char *const names[] = {"br1"};
    skip_of(names, 1);
    g_off = FIRC_KTCP_OFF_KERNEL;
    on_loop(g_hx, set_skip);
    on_loop(g_hx, lack_redirect);
    cJSON *ans = NULL;
    ASSERT_EQ(200, call_api("GET", "/api/v1/tunnels/state", NULL, &ans));
    const cJSON *a = tunnel_named(ans, "a");
    const cJSON *b = tunnel_named(ans, "b");
    ASSERT_EQ(0, at(a, "tcpPort")->valueint);
    ASSERT(cJSON_IsString(at(a, "tcpOff")) && cJSON_IsString(at(b, "tcpOff")));
    ASSERT_STR_EQ("kernel", at(a, "tcpOff")->valuestring);
    ASSERT_STR_EQ("", at(b, "tcpOff")->valuestring);
    ASSERT(same_json(at(a, "tcpSkipped"), "[]"));
    cJSON_Delete(ans);
    PASS();
}

/* catches: a description over 63 bytes or with a control character saved instead of refused with its field */
TEST a_bad_description_is_refused_with_its_field(void)
{
    ASSERT(hx_start(NULL, 0) != NULL);
    char long_desc[200];
    snprintf(long_desc, sizeof long_desc,
             "{\"id\":\"a\",\"device\":\"tunvless0\",\"enable\":false,\"description\":\"%064d\"}", 0);
    static const char *const ctl = "{\"id\":\"a\",\"device\":\"tunvless0\",\"enable\":false,\"description\":\"a\\u0007\"}";
    const char *const cases[] = {long_desc, ctl};
    for (size_t i = 0; i < 2; i++) {
        cJSON *ans = NULL;
        ASSERT_EQm(cases[i], 400, put_field_error(cases[i], &ans));
        ASSERT_STR_EQm(cases[i], "description", at(ans, "field")->valuestring);
        ASSERT_STR_EQm(cases[i], "a", at(ans, "tunnel")->valuestring);
        cJSON_Delete(ans);
    }
    cJSON *ans = NULL;
    ASSERT_EQ(400, put_field_error("{\"id\":\"a\",\"device\":\"tunvless0\",\"enable\":false,\"description\":3}", &ans));
    ASSERT(same_json(ans, "{\"error\":\"must be a string\",\"field\":\"description\",\"tunnel\":\"a\"}"));
    cJSON_Delete(ans);
    ASSERT_EQ(-1, access(g_hx->path, F_OK));
    PASS();
}

/* catches: a description edit not saved, or restarting or updating the running tunvless */
TEST a_description_edit_is_saved_and_restarts_nothing(void)
{
    ASSERT(hx_start(FULL_TUN, 0) != NULL);
    cJSON *got = NULL;
    ASSERT_EQ(200, call_api("GET", "/api/v1/tunnels", NULL, &got));
    cJSON *a = (cJSON *)tunnel_named(got, "a");
    ASSERT(cJSON_ReplaceItemInObjectCaseSensitive(a, "description", cJSON_CreateString("\xd0\x9f\xd0\xa0\xd0\x90\xd0\x92")));
    char *body = cJSON_PrintUnformatted(got);
    cJSON_Delete(got);
    cJSON *put = NULL;
    ASSERT_EQ(200, call_api("PUT", "/api/v1/tunnels", body, &put));
    free(body);
    ASSERT(same_json(at(put, "restarted"), "[]"));
    ASSERT(same_json(at(put, "updated"), "[]"));
    cJSON_Delete(put);
    firc_tunnels_t saved = {0};
    ASSERT_EQ(FIRC_OK, firc_tunnels_load_file(&saved, g_hx->path, NULL));
    ASSERT_STR_EQ("\xd0\x9f\xd0\xa0\xd0\x90\xd0\x92", saved.t[0].description);
    firc_tunnels_free(&saved);
    PASS();
}

/* catches: a GET answer that a PUT does not take back unchanged, or source ids that drift on the way */
TEST a_get_answer_put_back_reads_the_same(void)
{
    ASSERT(hx_start(FULL_TUN, 0) != NULL);
    cJSON *first = NULL;
    ASSERT_EQ(200, call_api("GET", "/api/v1/tunnels", NULL, &first));
    char *body = cJSON_PrintUnformatted(first);
    cJSON *put = NULL;
    ASSERT_EQ(200, call_api("PUT", "/api/v1/tunnels", body, &put));
    free(body);
    ASSERT(same_json(at(put, "restarted"), "[]"));
    cJSON_Delete(put);
    cJSON *second = NULL;
    ASSERT_EQ(200, call_api("GET", "/api/v1/tunnels", NULL, &second));
    ASSERT(cJSON_Compare(first, second, true));
    ASSERT(same_json(cJSON_GetArrayItem(at(tunnel_named(second, "a"), "sources"), 1),
                     "{\"id\":\"0000000b\",\"kind\":\"subscription\",\"name\":\"P\",\"url\":\"" SUB_URL "\","
                     "\"interval\":3600}"));
    cJSON_Delete(first);
    cJSON_Delete(second);
    PASS();
}

#define HDR_TUN                                                                                     \
    "tunnels:\n  - id: h\n    device: tunvless3\n    enable: false\n    sources:\n"                 \
    "      - id: 0000000b\n        subscription: { name: P, url: \"" SUB_URL "\", interval: 1h, "    \
    "headers: { X-HWID: \"\", User-Agent: \"sing-box/1.12.0\" } }\n"

#define OWN_TUN                                                                                     \
    "tunnels:\n  - id: s\n    device: tunvless2\n    sources:\n      - id: 0000000b\n"               \
    "        subscription: { name: P, url: \"" SUB_URL "\", interval: 1h, "                          \
    "headers: { X-Own: \"1\" } }\n"

/* catches: the default set missing a header, in another order, or with another value than the fetch sends */
TEST the_default_headers_route_lists_the_set(void)
{
    ASSERT(hx_start(NULL, 0) != NULL);
    cJSON *ans = NULL;
    ASSERT_EQ(200, call_api("GET", "/api/v1/tunnels/headers", NULL, &ans));
    ASSERT(same_json(ans, "{\"headers\":[{\"name\":\"User-Agent\",\"value\":\"firc/" FIRC_VERSION "\"},"
                          "{\"name\":\"X-HWID\",\"value\":\"6e58d9776d738a31\"},"
                          "{\"name\":\"X-Device-OS\",\"value\":\"KeeneticOS\"},"
                          "{\"name\":\"X-Ver-OS\",\"value\":\"5.01.C.6.0-1\"},"
                          "{\"name\":\"X-Device-Model\",\"value\":\"Ultra (KN-1810)\"}]}"));
    cJSON_Delete(ans);
    PASS();
}

/* catches: headers missing from GET, reordered, lost on a PUT of the GET answer, or an unchanged PUT restarting anything */
TEST a_subscriptions_headers_go_through_get_and_put(void)
{
    ASSERT(hx_start(HDR_TUN, 0) != NULL);
    cJSON *first = NULL;
    ASSERT_EQ(200, call_api("GET", "/api/v1/tunnels", NULL, &first));
    const cJSON *hd = at(cJSON_GetArrayItem(at(tunnel_named(first, "h"), "sources"), 0), "headers");
    ASSERT(same_json(hd, "{\"X-HWID\":\"\",\"User-Agent\":\"sing-box/1.12.0\"}"));
    ASSERT_STR_EQ("X-HWID", hd->child->string);
    char *body = cJSON_PrintUnformatted(first);
    cJSON *put = NULL;
    ASSERT_EQ(200, call_api("PUT", "/api/v1/tunnels", body, &put));
    free(body);
    ASSERT(same_json(at(put, "restarted"), "[]"));
    cJSON_Delete(put);
    cJSON *second = NULL;
    ASSERT_EQ(200, call_api("GET", "/api/v1/tunnels", NULL, &second));
    ASSERT(cJSON_Compare(first, second, true));
    cJSON_Delete(first);
    cJSON_Delete(second);
    PASS();
}

/* catches: a header tconfig refuses accepted by the API, or refused without the field the form shows */
TEST a_bad_header_is_refused_with_its_field(void)
{
    ASSERT(hx_start(NULL, 0) != NULL);
    cJSON *ans = NULL;
    ASSERT_EQ(400, put_field_error("{\"id\":\"a\",\"device\":\"tunvless0\",\"sources\":[{\"kind\":\"subscription\","
                                   "\"name\":\"P\",\"url\":\"http://x.example.invalid/\",\"headers\":{\"Host\":\"x\"}}]}",
                                   &ans));
    ASSERT(same_json(ans, "{\"error\":\"Host: set by the fetch itself, not by hand\","
                          "\"field\":\"sources[0].headers\",\"tunnel\":\"a\"}"));
    cJSON_Delete(ans);
    ASSERT_EQ(-1, access(g_hx->path, F_OK));
    PASS();
}

/* catches: state or cached read under signature 0 for a subscription with headers of its own */
TEST a_subscription_with_own_headers_reads_its_state_and_cache_under_its_signature(void)
{
    ASSERT(hx_start(OWN_TUN, 0) != NULL);
    ASSERT(wait_for_cached(5000));
    cJSON *ans = NULL;
    ASSERT_EQ(200, call_api("GET", "/api/v1/tunnels/state", NULL, &ans));
    const cJSON *sub = cJSON_GetArrayItem(at(tunnel_named(ans, "s"), "subscriptions"), 0);
    ASSERT_EQ(4, (int)at(sub, "nodes")->valuedouble);
    cJSON_Delete(ans);
    ASSERT_EQ(200, call_api("POST", "/api/v1/tunnels/preview",
                            "{\"tunnel\":{\"id\":\"s\",\"device\":\"tunvless2\",\"sources\":["
                            "{\"id\":\"0000000b\",\"kind\":\"subscription\",\"name\":\"P\",\"url\":\"" SUB_URL "\","
                            "\"headers\":{\"X-Own\":\"1\"}}]}}",
                            &ans));
    ASSERT(same_json(at(ans, "subscriptions"), "[{\"name\":\"P\",\"cached\":true}]"));
    cJSON_Delete(ans);
    PASS();
}


#define IB_PORT 18160

static int hold_port(unsigned port)
{
    int fd = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (fd < 0) { return -1; }
    int one = 1;
    setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one);
    struct sockaddr_in sa = {0};
    sa.sin_family = AF_INET;
    sa.sin_port = htons((uint16_t)port);
    inet_pton(AF_INET, "127.0.0.1", &sa.sin_addr);
    if (bind(fd, (struct sockaddr *)&sa, sizeof sa) != 0 || listen(fd, 4) != 0) {
        close(fd);
        return -1;
    }
    return fd;
}

#define IB_A(listen, port, extra)                                                                   \
    "{\"port\":" #port ",\"listen\":\"" listen "\",\"node\":\"0000000a:A\"" extra "}"

#define PUT_A(inb)                                                                                  \
    "{\"tunnels\":[{\"id\":\"a\",\"device\":\"tunvless0\",\"sources\":[{\"id\":\"0000000a\",\"kind\":\"link\",\"link\":\"" \
    LINK_A "\"}],\"inbounds\":[" inb "]}]}"

/* catches: user or password dropped, renamed or made write-only on the way through PUT and GET */
TEST put_inbound_round_trips(void)
{
    ASSERT(hx_start(NULL, 0) != NULL);
    cJSON *ans = NULL;
    ASSERT_EQ(200, call_api("PUT", "/api/v1/tunnels",
                            PUT_A(IB_A("lo", 18160, ",\"user\":\"u1\",\"password\":\"p w\"") ","
                                  IB_A("lo", 18161, "")),
                            &ans));
    cJSON_Delete(ans);
    ASSERT_EQ(200, call_api("GET", "/api/v1/tunnels", NULL, &ans));
    ASSERT(same_json(at(tunnel_named(ans, "a"), "inbounds"),
                     "[{\"port\":18160,\"listen\":\"lo\",\"node\":\"0000000a:A\",\"user\":\"u1\",\"password\":\"p w\"},"
                     "{\"port\":18161,\"listen\":\"lo\",\"node\":\"0000000a:A\",\"user\":\"\",\"password\":\"\"}]"));
    char *body = cJSON_PrintUnformatted(ans);
    cJSON_Delete(ans);
    ASSERT_EQ(200, call_api("PUT", "/api/v1/tunnels", body, &ans));
    free(body);
    cJSON_Delete(ans);
    PASS();
}

/* catches: a listen outside app.link saved, or the error naming no inbound field */
TEST put_inbound_not_in_link_refused(void)
{
    ASSERT(hx_start(NULL, 0) != NULL);
    cJSON *ans = NULL;
    ASSERT_EQ(400, call_api("PUT", "/api/v1/tunnels", PUT_A(IB_A("eth5", 18160, "")), &ans));
    ASSERT(same_json(ans, "{\"error\":\"eth5 is not a LAN interface of the running app.link (a saved change needs a restart)\","
                          "\"field\":\"inbounds[0].listen\",\"tunnel\":\"a\"}"));
    cJSON_Delete(ans);
    PASS();
}

/* catches: a WAN interface of app.link accepted for an inbound */
TEST put_inbound_on_wan_refused(void)
{
    g_wan_name = "lo";
    ASSERT(hx_start(NULL, 0) != NULL);
    cJSON *ans = NULL;
    ASSERT_EQ(400, call_api("PUT", "/api/v1/tunnels", PUT_A(IB_A("lo", 18160, "")), &ans));
    ASSERT(same_json(ans, "{\"error\":\"lo is not a LAN interface of the running app.link (a saved change needs a restart)\","
                          "\"field\":\"inbounds[0].listen\",\"tunnel\":\"a\"}"));
    cJSON_Delete(ans);
    PASS();
}

/* catches: the save judging a listen by something other than the table the runtime reads */
TEST save_and_runtime_agree_on_a_wan_listen(void)
{
    g_wan_name = "lo";
    ASSERT(hx_start("tunnels:\n  - id: a\n    device: tunvless0\n    sources:\n      - id: 0000000a\n"
                    "        link: \"" LINK_A "\"\n    inbounds:\n      - { port: 18160, listen: lo, node: \"0000000a:A\" }\n",
                    0) != NULL);
    cJSON *ans = NULL;
    ASSERT_EQ(200, call_api("GET", "/api/v1/tunnels/state", NULL, &ans));
    ASSERT_STR_EQ("not-lan", at(cJSON_GetArrayItem(at(tunnel_named(ans, "a"), "inbounds"), 0), "state")->valuestring);
    cJSON_Delete(ans);
    ASSERT_EQ(400, call_api("PUT", "/api/v1/tunnels", PUT_A(IB_A("lo", 18161, "")), &ans));
    ASSERT_STR_EQ("inbounds[0].listen", at(ans, "field")->valuestring);
    cJSON_Delete(ans);
    PASS();
}

/* catches: an inbound of a disabled running tunnel exempting its port from the probe when it moves to an enabled one */
TEST put_inbound_moved_from_a_disabled_tunnel_is_probed(void)
{
    ASSERT(hx_start(NULL, 0) != NULL);
    cJSON *ans = NULL;
    ASSERT_EQ(200, call_api("PUT", "/api/v1/tunnels",
                            "{\"tunnels\":[{\"id\":\"a\",\"device\":\"tunvless0\",\"enable\":false,\"inbounds\":["
                            IB_A("lo", 18160, "") "]},{\"id\":\"b\",\"device\":\"tunvless1\",\"sources\":[{\"kind\":"
                            "\"link\",\"link\":\"" LINK_B "\"}]}]}",
                            &ans));
    cJSON_Delete(ans);
    int fd = hold_port(IB_PORT);
    ASSERT(fd >= 0);
    int st = call_api("PUT", "/api/v1/tunnels",
                      "{\"tunnels\":[{\"id\":\"a\",\"device\":\"tunvless0\",\"enable\":false},{\"id\":\"b\","
                      "\"device\":\"tunvless1\",\"sources\":[{\"kind\":\"link\",\"link\":\"" LINK_B "\"}],"
                      "\"inbounds\":[" IB_A("lo", 18160, "") "]}]}",
                      &ans);
    close(fd);
    ASSERT_EQ(400, st);
    ASSERT_STR_EQ("inbounds[0].port", at(ans, "field")->valuestring);
    cJSON_Delete(ans);
    PASS();
}

/* catches: an inbound allowed on the WebUI's port */
TEST put_inbound_on_web_port_refused(void)
{
    ASSERT(hx_start(NULL, 0) != NULL);
    char body[512];
    snprintf(body, sizeof body,
             "{\"tunnels\":[{\"id\":\"a\",\"device\":\"tunvless0\",\"sources\":[{\"kind\":\"link\",\"link\":\"" LINK_A "\"}],"
             "\"inbounds\":[{\"port\":%u,\"listen\":\"lo\",\"node\":\"x:y\"}]}]}",
             (unsigned)g_hx->cfg.app.http_web.host.port);
    cJSON *ans = NULL;
    ASSERT_EQ(400, call_api("PUT", "/api/v1/tunnels", body, &ans));
    ASSERT(same_json(ans, "{\"error\":\"the WebUI's port\",\"field\":\"inbounds[0].port\",\"tunnel\":\"a\"}"));
    cJSON_Delete(ans);
    PASS();
}

/* catches: port 53 or the DNS proxy's port allowed for an inbound */
TEST put_inbound_on_dns_ports_refused(void)
{
    ASSERT(hx_start(NULL, 0) != NULL);
    cJSON *ans = NULL;
    ASSERT_EQ(400, call_api("PUT", "/api/v1/tunnels", PUT_A(IB_A("lo", 53, "")), &ans));
    ASSERT_STR_EQ("inbounds[0].port", at(ans, "field")->valuestring);
    cJSON_Delete(ans);
    char body[512];
    snprintf(body, sizeof body,
             "{\"tunnels\":[{\"id\":\"a\",\"device\":\"tunvless0\",\"sources\":[{\"kind\":\"link\",\"link\":\"" LINK_A "\"}],"
             "\"inbounds\":[{\"port\":%u,\"listen\":\"lo\",\"node\":\"x:y\"}]}]}",
             (unsigned)g_hx->cfg.app.dns_proxy.host.port);
    ASSERT_EQ(400, call_api("PUT", "/api/v1/tunnels", body, &ans));
    ASSERT_STR_EQ("inbounds[0].port", at(ans, "field")->valuestring);
    cJSON_Delete(ans);
    PASS();
}

/* catches: a user with ':' reaching the client as another error or another field */
TEST put_inbound_user_with_colon_refused(void)
{
    ASSERT(hx_start(NULL, 0) != NULL);
    cJSON *ans = NULL;
    ASSERT_EQ(400, call_api("PUT", "/api/v1/tunnels",
                            PUT_A(IB_A("lo", 18160, ",\"user\":\"a:b\",\"password\":\"p\"")), &ans));
    ASSERT(same_json(ans, "{\"error\":\"no ':' in a user\",\"field\":\"inbounds[0].user\",\"tunnel\":\"a\"}"));
    cJSON_Delete(ans);
    PASS();
}

/* catches: a port some other process listens on saved, or the refusal naming the wrong field or text */
TEST put_inbound_on_busy_port_refused(void)
{
    ASSERT(hx_start(NULL, 0) != NULL);
    int fd = hold_port(IB_PORT);
    ASSERT(fd >= 0);
    cJSON *ans = NULL;
    int st = call_api("PUT", "/api/v1/tunnels", PUT_A(IB_A("lo", 18160, "")), &ans);
    close(fd);
    ASSERT_EQ(400, st);
    ASSERT(same_json(ans, "{\"error\":\"port 18160 on lo is busy\",\"field\":\"inbounds[0].port\",\"tunnel\":\"a\"}"));
    cJSON_Delete(ans);
    PASS();
}

/* catches: saving a tunnel again refused because tunvless already holds its inbound's port */
TEST put_same_inbound_again_is_not_busy(void)
{
    ASSERT(hx_start(NULL, 0) != NULL);
    cJSON *ans = NULL;
    ASSERT_EQ(200, call_api("PUT", "/api/v1/tunnels", PUT_A(IB_A("lo", 18160, "")), &ans));
    cJSON_Delete(ans);
    int fd = hold_port(IB_PORT);
    ASSERT(fd >= 0);
    int st = call_api("PUT", "/api/v1/tunnels", PUT_A(IB_A("lo", 18160, ",\"user\":\"u\",\"password\":\"p\"")), &ans);
    close(fd);
    ASSERT_EQ(200, st);
    cJSON_Delete(ans);
    PASS();
}

/* catches: moving an inbound to another tunnel refused because the first still holds the port */
TEST put_inbound_moved_to_another_tunnel_is_not_busy(void)
{
    ASSERT(hx_start(NULL, 0) != NULL);
    cJSON *ans = NULL;
    ASSERT_EQ(200, call_api("PUT", "/api/v1/tunnels", PUT_A(IB_A("lo", 18160, "")), &ans));
    cJSON_Delete(ans);
    int fd = hold_port(IB_PORT);
    ASSERT(fd >= 0);
    int st = call_api("PUT", "/api/v1/tunnels",
                      "{\"tunnels\":[{\"id\":\"a\",\"device\":\"tunvless0\",\"sources\":[{\"kind\":\"link\",\"link\":\"" LINK_A "\"}]},"
                      "{\"id\":\"b\",\"device\":\"tunvless1\",\"sources\":[{\"kind\":\"link\",\"link\":\"" LINK_B "\"}],"
                      "\"inbounds\":[" IB_A("lo", 18160, "") "]}]}",
                      &ans);
    close(fd);
    ASSERT_EQ(200, st);
    cJSON_Delete(ans);
    PASS();
}

/* catches: a disabled tunnel's inbound probed for a bind it will never make */
TEST put_inbound_of_a_disabled_tunnel_is_not_probed(void)
{
    ASSERT(hx_start(NULL, 0) != NULL);
    int fd = hold_port(IB_PORT);
    ASSERT(fd >= 0);
    cJSON *ans = NULL;
    int st = call_api("PUT", "/api/v1/tunnels",
                      "{\"tunnels\":[{\"id\":\"a\",\"device\":\"tunvless0\",\"enable\":false,\"inbounds\":["
                      IB_A("lo", 18160, "") "]}]}",
                      &ans);
    close(fd);
    ASSERT_EQ(200, st);
    cJSON_Delete(ans);
    PASS();
}

/* catches: state without an inbounds list per tunnel, or a disabled tunnel's inbound not reading off */
TEST state_has_inbounds(void)
{
    ASSERT(hx_start(NULL, 0) != NULL);
    cJSON *ans = NULL;
    ASSERT_EQ(200, call_api("PUT", "/api/v1/tunnels",
                            "{\"tunnels\":[{\"id\":\"a\",\"device\":\"tunvless0\",\"enable\":false,\"inbounds\":["
                            IB_A("lo", 18160, "") "]},{\"id\":\"b\",\"device\":\"tunvless1\",\"enable\":false}]}",
                            &ans));
    cJSON_Delete(ans);
    ASSERT_EQ(200, call_api("GET", "/api/v1/tunnels/state", NULL, &ans));
    ASSERT(same_json(at(tunnel_named(ans, "a"), "inbounds"),
                     "[{\"port\":18160,\"state\":\"off\",\"why\":\"\",\"rxBps\":0,\"txBps\":0}]"));
    ASSERT(same_json(at(tunnel_named(ans, "b"), "inbounds"), "[]"));
    cJSON_Delete(ans);
    PASS();
}

static int ib_rate_poll(const char *field, double *out, int64_t *start, int64_t *end)
{
    *start = now_ms();
    cJSON *ans = NULL;
    int st = call_api("GET", "/api/v1/tunnels/state", NULL, &ans);
    *end = now_ms();
    const cJSON *ib = cJSON_GetArrayItem(at(tunnel_named(ans, "a"), "inbounds"), 0);
    *out = ib != NULL && cJSON_IsNumber(at(ib, field)) ? at(ib, field)->valuedouble : -1;
    cJSON_Delete(ans);
    return st;
}

static void rt_want(const firc_opkgtun_want_t *w, size_t n, void *ud)
{
    (void)ud;
    for (size_t i = 0; i < n; i++) {
        if (strcmp(w[i].name, "OpkgTun2") == 0) {
            g_rt.recheck = w[i].recheck;
        }
    }
    if (write(g_rt.p[1], "x", 1) != 1) {
    }
}

static size_t rt_seen(firc_opkgtun_seen_t *out, size_t cap, uint32_t *swept, void *ud)
{
    (void)ud;
    char buf[64];
    while (read(g_rt.p[0], buf, sizeof buf) > 0) {
    }
    *swept = 0;
    if (cap < 1) {
        return 0;
    }
    memset(out, 0, sizeof *out);
    snprintf(out->name, sizeof out->name, "OpkgTun2");
    out->state = FIRC_OPKG_FAILED;
    out->saved = true;
    out->rechecked = g_rt.recheck;
    snprintf(out->error, sizeof out->error, "NDM said no");
    if (g_rt.pol_failed) {
        out->policies = FIRC_OPKG_POL_FAILED;
        snprintf(out->pol_error, sizeof out->pol_error, "global priority should be non-zero");
    }
    return 1;
}

static void rt_none(void *ud)
{
    (void)ud;
}

static void rt_attach(hx_t *h)
{
    const firc_tunrun_router_t r = {rt_want, rt_seen, rt_none, rt_none, g_rt.p[0], NULL, NULL};
    firc_tunrun_set_router(h->run, &r);
}

static void rt_detach(hx_t *h)
{
    firc_tunrun_set_router(h->run, NULL);
}

/* catches: a router object on a tunvless tunnel, saved taken from ready, or NDM's error and the why not shown */
TEST router_only_for_opkg(void)
{
    memset(&g_rt, 0, sizeof g_rt);
    ASSERT_EQ(0, pipe(g_rt.p));
    fcntl(g_rt.p[0], F_SETFL, O_NONBLOCK);
    g_rt.open = true;
    ASSERT(hx_start(NULL, 0) != NULL);
    on_loop(g_hx, rt_attach);
    cJSON *ans = NULL;
    ASSERT_EQ(200, call_api("PUT", "/api/v1/tunnels",
                            "{\"tunnels\":[{\"id\":\"v\",\"device\":\"tunvless1\",\"enable\":false,\"sources\":[{\"id\":"
                            "\"0000000a\",\"kind\":\"link\",\"link\":\"" LINK_A "\"}]},{\"id\":\"o\",\"device\":"
                            "\"opkgtun2\",\"sources\":[{\"id\":\"0000000a\",\"kind\":\"link\",\"link\":\"" LINK_A
                            "\"}]}]}",
                            &ans));
    cJSON_Delete(ans);
    ans = NULL;
    bool seen = false;
    for (int i = 0; i < 100 && !seen; i++) {
        cJSON_Delete(ans);
        ans = NULL;
        ASSERT_EQ(200, call_api("GET", "/api/v1/tunnels/state", NULL, &ans));
        const cJSON *o = tunnel_named(ans, "o");
        seen = o != NULL && cJSON_IsObject(at(o, "router")) && cJSON_IsString(at(at(o, "router"), "state")) &&
               strcmp(at(at(o, "router"), "state")->valuestring, "failed") == 0 &&
               strcmp(at(o, "why")->valuestring, "NDM said no") == 0;
        if (!seen) {
            sleep_ms(30);
        }
    }
    ASSERT(seen);
    const cJSON *v = tunnel_named(ans, "v");
    const cJSON *o = tunnel_named(ans, "o");
    ASSERT(v != NULL && o != NULL);
    ASSERT(cJSON_GetObjectItemCaseSensitive(v, "router") == NULL);
    ASSERT_STR_EQ("", at(v, "why")->valuestring);
    ASSERT_STR_EQ("router", at(o, "status")->valuestring);
    ASSERT(same_json(at(o, "router"), "{\"name\":\"OpkgTun2\",\"state\":\"failed\",\"saved\":true,\"error\":\"NDM said "
                                      "no\",\"policies\":{\"state\":\"off\",\"error\":\"\"}}"));
    cJSON_Delete(ans);
    on_loop(g_hx, rt_detach);
    PASS();
}

/* catches: routerPolicies dropped on the way in or out, router.policies not shown, or the switch let onto a tunvless device */
TEST router_policies_are_echoed_shown_and_refused_off_opkg(void)
{
    memset(&g_rt, 0, sizeof g_rt);
    ASSERT_EQ(0, pipe(g_rt.p));
    fcntl(g_rt.p[0], F_SETFL, O_NONBLOCK);
    g_rt.open = true;
    g_rt.pol_failed = true;
    ASSERT(hx_start(NULL, 0) != NULL);
    on_loop(g_hx, rt_attach);
    cJSON *ans = NULL;
    ASSERT_EQ(200, call_api("PUT", "/api/v1/tunnels",
                            "{\"tunnels\":[{\"id\":\"o\",\"device\":\"opkgtun2\",\"routerPolicies\":true,\"sources\":"
                            "[{\"id\":\"0000000a\",\"kind\":\"link\",\"link\":\"" LINK_A "\"}]}]}",
                            &ans));
    cJSON_Delete(ans);
    ans = NULL;
    ASSERT_EQ(200, call_api("GET", "/api/v1/tunnels", NULL, &ans));
    const cJSON *t = cJSON_GetArrayItem(at(ans, "tunnels"), 0);
    ASSERT(cJSON_IsTrue(at(t, "routerPolicies")));
    cJSON_Delete(ans);
    ans = NULL;
    bool seen = false;
    for (int i = 0; i < 100 && !seen; i++) {
        cJSON_Delete(ans);
        ans = NULL;
        ASSERT_EQ(200, call_api("GET", "/api/v1/tunnels/state", NULL, &ans));
        const cJSON *o = tunnel_named(ans, "o");
        seen = o != NULL && cJSON_IsObject(at(o, "router"));
        if (!seen) {
            sleep_ms(30);
        }
    }
    ASSERT(seen);
    ASSERT(same_json(at(at(tunnel_named(ans, "o"), "router"), "policies"),
                     "{\"state\":\"failed\",\"error\":\"global priority should be non-zero\"}"));
    cJSON_Delete(ans);
    ans = NULL;
    ASSERT_EQ(400, put_field_error("{\"id\":\"v\",\"device\":\"tunvless1\",\"routerPolicies\":true,\"enable\":false}", &ans));
    ASSERT(same_json(ans, "{\"error\":\"routerPolicies needs an opkgtun<N> device\",\"field\":\"routerPolicies\","
                          "\"tunnel\":\"v\"}"));
    cJSON_Delete(ans);
    ans = NULL;
    ASSERT_EQ(400, put_field_error("{\"id\":\"v\",\"device\":\"opkgtun1\",\"routerPolicies\":\"yes\",\"enable\":false}", &ans));
    ASSERT(same_json(ans, "{\"error\":\"must be true or false\",\"field\":\"routerPolicies\",\"tunnel\":\"v\"}"));
    cJSON_Delete(ans);
    on_loop(g_hx, rt_detach);
    PASS();
}

/* catches: inbound rates taken from the tunnel's device counters, or not the byte difference over the poll gap */
TEST inbound_rates_are_the_byte_difference_over_the_time_between_polls(void)
{
    setenv("FAKE_AFTER", "{\"type\":\"ibytes\",\"port\":18160,\"rx\":400000,\"tx\":40000}", 1);
    ASSERT(hx_start(NULL, 0) != NULL);
    cJSON *ans = NULL;
    ASSERT_EQ(200, call_api("PUT", "/api/v1/tunnels", PUT_A(IB_A("lo", 18160, "")), &ans));
    cJSON_Delete(ans);
    sleep_ms(300);
    double rx = 0;
    int64_t s_prev, e_prev, s, e;
    ASSERT_EQ(200, ib_rate_poll("rxBps", &rx, &s_prev, &e_prev));
    ASSERT_EQ(0, (int)rx);
    s = s_prev;
    e = e_prev;
    ASSERT_EQ(200, call_api("PUT", "/api/v1/tunnels", PUT_A(IB_A("lo", 18160, ",\"user\":\"u\",\"password\":\"p\"")), &ans));
    cJSON_Delete(ans);
    for (int i = 0; i < 100 && rx <= 0; i++) {
        sleep_ms(30);
        s_prev = s;
        e_prev = e;
        ASSERT_EQ(200, ib_rate_poll("rxBps", &rx, &s, &e));
    }
    ASSERT(rx > 0);
    double lo_ms = (double)(s - e_prev), hi_ms = (double)(e - s_prev);
    ASSERT(rx >= 400000.0 * 1000.0 / hi_ms - 1 && rx <= 400000.0 * 1000.0 / lo_ms + 1);
    PASS();
}

#define SPEED_IPERF "tests/unit/fixtures/fake_iperf3.sh"
#define LONG_NAME "NNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNN"
#define SPEED_TUNNEL                                                                                   \
    "tunnels:\n  - id: a\n    device: tunvless0\n    sources:\n"                                       \
    "      - id: 0000000a\n        link: \"" LINK_A "\"\n"                                             \
    "      - id: 0000000d\n        link: \"" LINK_B "\"\n"                                             \
    "    exclude: [\"0000000d:B\"]\n"

static cJSON *speed_idle(int ms)
{
    int64_t end = now_ms() + ms;
    while (now_ms() < end) {
        cJSON *ans = NULL;
        call_api("GET", "/api/v1/tunnels/speedtest", NULL, &ans);
        if (ans != NULL && cJSON_IsNull(at(ans, "running"))) {
            return ans;
        }
        cJSON_Delete(ans);
        sleep_ms(30);
    }
    return NULL;
}

static cJSON *saved_preview(void)
{
    cJSON *all = NULL;
    call_api("GET", "/api/v1/tunnels", NULL, &all);
    cJSON *body = cJSON_CreateObject();
    cJSON_AddItemToObject(body, "tunnel", cJSON_Duplicate(cJSON_GetArrayItem(at(all, "tunnels"), 0), true));
    char *text = cJSON_PrintUnformatted(body);
    cJSON *ans = NULL;
    call_api("POST", "/api/v1/tunnels/preview", text, &ans);
    free(text);
    cJSON_Delete(body);
    cJSON_Delete(all);
    return ans;
}

static const cJSON *row_of(const cJSON *preview, const char *key)
{
    const cJSON *r = NULL;
    cJSON_ArrayForEach(r, at(preview, "nodes"))
    {
        if (strcmp(at(r, "key")->valuestring, key) == 0) {
            return r;
        }
    }
    return NULL;
}

/* catches: a test started with no iperf3, or the lack not told apart from other refusals */
TEST speedtest_without_iperf3_is_refused_as_such(void)
{
    ASSERT(hx_start(SPEED_TUNNEL, 0) != NULL);
    g_hx->ctx.iperf3 = "/nonexistent/iperf3";
    ASSERT(wait_for_status("a", "up", 3000));
    cJSON *ans = NULL;
    ASSERT_EQ(409, call_api("POST", "/api/v1/tunnels/speedtest", "{\"id\":\"a\",\"key\":\"0000000a:A\"}", &ans));
    ASSERT(same_json(ans, "{\"error\":\"iperf3 not found\",\"iperf3\":false}"));
    cJSON_Delete(ans);
    ASSERT_EQ(200, call_api("GET", "/api/v1/tunnels/speedtest", NULL, &ans));
    ASSERT(same_json(ans, "{\"iperf3\":false,\"running\":null}"));
    cJSON_Delete(ans);
    PASS();
}

/* catches: a result missing from its node row, a link in an answer, or an old result shown for a changed node */
TEST speedtest_result_shows_on_its_node_row_until_the_node_changes(void)
{
    ASSERT(hx_start(SPEED_TUNNEL, 0) != NULL);
    g_hx->ctx.iperf3 = SPEED_IPERF;
    ASSERT(wait_for_status("a", "up", 3000));
    cJSON *ans = NULL;
    ASSERT_EQ(202, call_api("POST", "/api/v1/tunnels/speedtest", "{\"id\":\"a\",\"key\":\"0000000a:A\"}", &ans));
    ASSERT(same_json(at(ans, "running"), "{\"tunnel\":\"a\",\"key\":\"0000000a:A\",\"phase\":\"preparing\"}"));
    ASSERT(strstr(g_raw, "vless://") == NULL);
    cJSON_Delete(ans);
    ans = speed_idle(8000);
    ASSERT(ans != NULL);
    cJSON_Delete(ans);

    cJSON *pv = saved_preview();
    const cJSON *a = row_of(pv, "0000000a:A");
    ASSERT(a != NULL && row_of(pv, "0000000d:B") != NULL);
    ASSERT_EQ(NULL, at(row_of(pv, "0000000d:B"), "speed"));
    const cJSON *sp = at(a, "speed");
    ASSERT(sp != NULL);
    ASSERT_IN_RANGE(218.4, at(sp, "down")->valuedouble, 0.001);
    ASSERT_IN_RANGE(184.2, at(sp, "up")->valuedouble, 0.001);
    ASSERT_STR_EQ("192.0.2.10:5201", at(sp, "server")->valuestring);
    ASSERT_STR_EQ("5201-5210", at(sp, "ports")->valuestring);
    ASSERT(at(sp, "at")->valuedouble > 0);
    cJSON_Delete(pv);
    char argv[512];
    slurp(g_hx->argv, argv, sizeof argv);
    ASSERT(strstr(argv, "--no-retry\n") != NULL);
    ASSERT(strstr(argv, "--check-url\nhttp://cp.cloudflare.com/generate_204\n") != NULL);

    ASSERT_EQ(200, call_api("POST", "/api/v1/tunnels/preview",
                            "{\"tunnel\":{\"id\":\"a\",\"device\":\"tunvless0\",\"advanced\":{\"insecure\":true},"
                            "\"sources\":[{\"id\":\"0000000a\",\"kind\":\"link\",\"link\":\"" LINK_A "\"}]}}",
                            &pv));
    ASSERT(row_of(pv, "0000000a:A") != NULL);
    ASSERT_EQ(NULL, at(row_of(pv, "0000000a:A"), "speed"));
    cJSON_Delete(pv);
    PASS();
}

/* catches: a key longer than any node's answered as anything but a bad request */
TEST speedtest_with_an_over_long_key_is_a_bad_request(void)
{
    ASSERT(hx_start(SPEED_TUNNEL, 0) != NULL);
    g_hx->ctx.iperf3 = SPEED_IPERF;
    ASSERT(wait_for_status("a", "up", 3000));
    ASSERT_EQ(400, call_api("POST", "/api/v1/tunnels/speedtest", "{\"id\":\"a\",\"key\":\"0000000a:" LONG_NAME "\"}",
                            NULL));
    PASS();
}

/* catches: an excluded, unknown or off node measured, or a malformed request started */
TEST speedtest_refuses_nodes_the_tunnel_does_not_use(void)
{
    ASSERT(hx_start(SPEED_TUNNEL "  - id: b\n    device: tunvless1\n    enable: false\n    sources:\n"
                                 "      - id: 0000000b\n        link: \"" LINK_B "\"\n",
                    0) != NULL);
    g_hx->ctx.iperf3 = SPEED_IPERF;
    ASSERT(wait_for_status("a", "up", 3000));
    cJSON *ans = NULL;
    ASSERT_EQ(409, call_api("POST", "/api/v1/tunnels/speedtest", "{\"id\":\"a\",\"key\":\"0000000d:B\"}", &ans));
    ASSERT_STR_EQ("the node is excluded", at(ans, "error")->valuestring);
    cJSON_Delete(ans);
    ASSERT_EQ(404, call_api("POST", "/api/v1/tunnels/speedtest", "{\"id\":\"a\",\"key\":\"0000000a:Z\"}", NULL));
    ASSERT_EQ(404, call_api("POST", "/api/v1/tunnels/speedtest", "{\"id\":\"zz\",\"key\":\"0000000a:A\"}", NULL));
    ASSERT_EQ(409, call_api("POST", "/api/v1/tunnels/speedtest", "{\"id\":\"b\",\"key\":\"0000000b:B\"}", &ans));
    ASSERT_STR_EQ("the tunnel is off", at(ans, "error")->valuestring);
    cJSON_Delete(ans);
    ASSERT_EQ(400, call_api("POST", "/api/v1/tunnels/speedtest", "{\"id\":\"a\",\"key\":7}", NULL));
    ASSERT_EQ(400, call_api("POST", "/api/v1/tunnels/speedtest", "not json", NULL));
    PASS();
}

/* catches: two tests at once, a cancel that leaves the test running, or a cancelled test's result kept */
TEST speedtest_runs_one_at_a_time_and_cancels(void)
{
    ASSERT(hx_start(SPEED_TUNNEL, 0) != NULL);
    g_hx->ctx.iperf3 = SPEED_IPERF;
    setenv("FAKE_IPERF_MODE", "hang", 1);
    ASSERT(wait_for_status("a", "up", 3000));
    ASSERT_EQ(202, call_api("POST", "/api/v1/tunnels/speedtest", "{\"id\":\"a\",\"key\":\"0000000a:A\"}", NULL));
    cJSON *ans = NULL;
    ASSERT_EQ(409, call_api("POST", "/api/v1/tunnels/speedtest", "{\"id\":\"a\",\"key\":\"0000000a:A\"}", &ans));
    ASSERT_STR_EQ("a speed test is already running", at(ans, "error")->valuestring);
    cJSON_Delete(ans);
    ASSERT_EQ(200, call_api("DELETE", "/api/v1/tunnels/speedtest", NULL, NULL));
    ans = speed_idle(8000);
    unsetenv("FAKE_IPERF_MODE");
    ASSERT(ans != NULL);
    cJSON_Delete(ans);
    cJSON *pv = saved_preview();
    ASSERT_EQ(NULL, at(row_of(pv, "0000000a:A"), "speed"));
    cJSON_Delete(pv);
    PASS();
}

#define API_D1_TCP1 "d1:586e3cfb42982b159ef50bd88e58aeb883fc64f05f5cb0ecfd04277dfad866cc"
#define API_D1_TCP_NOOP "d1:259bea637e64e6d3af65d7fe4b0ad5cf0dd9f50f9f21f89501931755ae5b650b"
#define API_D1_QUIC_NOOP "d1:785db20edb9c978cfbba7a2de2d11efa313bdc19034321fe289e23d045119227"
#define API_D2_GOLDEN "d2:576731815bd93a9821df09fdc2fe73c71bbe824e2cde85ef33ffba5d960039bd"

static void manual_put_body(char *out, size_t cap, const char *id, const char *extra)
{
    snprintf(out, cap,
             "{\"tunnels\":[{\"id\":\"d\",\"device\":\"tunvless0\",\"desync\":true,"
             "\"strategyMode\":\"manual\",\"strategy\":\"%s\"%s}]}",
             id, extra != NULL ? extra : "");
}

/* catches: manual fields missing from JSON/YAML round-trip, state applied fields wrong, manual clear
   touching the file, or manual->auto leaving the new keys behind */
TEST manual_tunnel_api_roundtrip_state_desync_and_clear(void)
{
    setenv("FAKE_MODE", "desync", 1);
    ASSERT(hx_start(NULL, 0) != NULL);
    const firc_snapshot_t *snap = hx_attach_snapshot(g_hx, NULL);
    ASSERT(snap != NULL);
    char body[512];
    manual_put_body(body, sizeof body, API_D1_TCP1, NULL);
    cJSON *ans = NULL;
    ASSERT_EQ(200, call_api("PUT", "/api/v1/tunnels", body, &ans));
    const cJSON *td = tunnel_named(ans, "d");
    ASSERT(td != NULL);
    ASSERT_STR_EQ("manual", at(td, "strategyMode")->valuestring);
    ASSERT_STR_EQ(API_D1_TCP1, at(td, "strategy")->valuestring);
    cJSON_Delete(ans);
    ans = NULL;
    ASSERT_EQ(200, call_api("GET", "/api/v1/tunnels", NULL, &ans));
    td = tunnel_named(ans, "d");
    ASSERT(td != NULL);
    ASSERT_STR_EQ("manual", at(td, "strategyMode")->valuestring);
    ASSERT_STR_EQ(API_D1_TCP1, at(td, "strategy")->valuestring);
    cJSON_Delete(ans);

    char raw[4096];
    slurp(g_hx->path, raw, sizeof raw);
    ASSERT(strstr(raw, "strategyMode: manual\n") != NULL);
    ASSERT(strstr(raw, "strategy: \"" API_D1_TCP1 "\"\n") != NULL);
    firc_tunnels_t saved = {0};
    ASSERT_EQ(FIRC_OK, firc_tunnels_load_file(&saved, g_hx->path, NULL));
    ASSERT_EQ(FIRC_STRATEGY_MANUAL, saved.t[0].strategy_mode);
    ASSERT_STR_EQ(API_D1_TCP1, saved.t[0].strategy);
    firc_tunnels_free(&saved);

    ASSERT(wait_for_applied("d", "manual", API_D1_TCP1, 3000));
    ans = NULL;
    ASSERT_EQ(200, call_api("GET", "/api/v1/tunnels/state", NULL, &ans));
    td = tunnel_named(ans, "d");
    ASSERT(td != NULL);
    ASSERT_STR_EQ("up", at(td, "status")->valuestring);
    ASSERT_STR_EQ("applied", at(td, "strategyApplyState")->valuestring);
    ASSERT_STR_EQ("manual", at(td, "appliedStrategyMode")->valuestring);
    ASSERT_STR_EQ(API_D1_TCP1, at(td, "appliedStrategy")->valuestring);
    cJSON_Delete(ans);

    mkdir(g_hx->cache, 0700);
    setenv("FIRC_TUNNELS_CACHE_DIR", g_hx->cache, 1);
    char mem[192];
    snprintf(mem, sizeof mem, "%s/d.desync", g_hx->cache);
    write_file(mem, "DSYM");
    ans = NULL;
    ASSERT_EQ(200, call_api("GET", "/api/v1/tunnels/d/desync", NULL, &ans));
    ASSERT(same_json(at(ans, "keys"), "[]"));
    ASSERT_STR_EQ("manual", at(ans, "strategyMode")->valuestring);
    ASSERT_STR_EQ(API_D1_TCP1, at(ans, "strategy")->valuestring);
    const cJSON *info = at(ans, "strategyInfo");
    ASSERT(info != NULL);
    ASSERT_STR_EQ(API_D1_TCP1, at(info, "id")->valuestring);
    ASSERT_STR_EQ("desync1", at(info, "engine")->valuestring);
    ASSERT_STR_EQ("Golden #1", at(info, "name")->valuestring);
    ASSERT(cJSON_IsTrue(at(info, "valid")));
    ASSERT(cJSON_IsTrue(at(info, "compatible")));
    ASSERT_STR_EQ("", at(info, "unavailableReason")->valuestring);
    ASSERT(at(ans, "groups") == NULL);
    cJSON_Delete(ans);

    ans = NULL;
    ASSERT_EQ(409, call_api("POST", "/api/v1/tunnels/d/desync/clear", NULL, &ans));
    ASSERT(same_json(ans, "{\"error\":\"a manual tunnel has no strategy memory\"}"));
    cJSON_Delete(ans);
    ASSERT_EQ(0, access(mem, F_OK));
    /* The guard inside firc_tunrun_desync_clear maps to the same 409 if it is reached directly. */
    g_clear_err = FIRC_ERR_INVAL;
    ASSERT_EQ(409, call_api("POST", "/api/v1/tunnels/d/desync/clear", NULL, &ans));
    ASSERT(same_json(ans, "{\"error\":\"a manual tunnel has no strategy memory\"}"));
    cJSON_Delete(ans);
    g_clear_err = FIRC_OK;

    ans = NULL;
    ASSERT_EQ(200, call_api("PUT", "/api/v1/tunnels",
                            "{\"tunnels\":[{\"id\":\"d\",\"device\":\"tunvless0\",\"desync\":true}]}", &ans));
    td = tunnel_named(ans, "d");
    ASSERT(td != NULL);
    ASSERT(at(td, "strategyMode") == NULL);
    ASSERT(at(td, "strategy") == NULL);
    cJSON_Delete(ans);
    slurp(g_hx->path, raw, sizeof raw);
    ASSERT(strstr(raw, "strategyMode") == NULL);
    ASSERT(strstr(raw, "strategy") == NULL);
    ASSERT_EQ(0, access(mem, F_OK));
    ASSERT(wait_for_applied("d", "auto", NULL, 3000));
    ans = NULL;
    ASSERT_EQ(200, call_api("GET", "/api/v1/tunnels/state", NULL, &ans));
    td = tunnel_named(ans, "d");
    ASSERT_STR_EQ("applied", at(td, "strategyApplyState")->valuestring);
    ASSERT_STR_EQ("auto", at(td, "appliedStrategyMode")->valuestring);
    ASSERT(at(td, "appliedStrategy") == NULL);
    cJSON_Delete(ans);
    ASSERT_EQ(0, access(mem, F_OK));
    /* Explicit strategyMode auto is canonical: 200 and no new keys in the response or YAML. */
    ans = NULL;
    ASSERT_EQ(200, call_api("PUT", "/api/v1/tunnels",
                            "{\"tunnels\":[{\"id\":\"d\",\"device\":\"tunvless0\",\"desync\":true,"
                            "\"strategyMode\":\"auto\"}]}", &ans));
    td = tunnel_named(ans, "d");
    ASSERT(td != NULL);
    ASSERT(at(td, "strategyMode") == NULL && at(td, "strategy") == NULL);
    cJSON_Delete(ans);
    slurp(g_hx->path, raw, sizeof raw);
    ASSERT(strstr(raw, "strategyMode") == NULL && strstr(raw, "strategy") == NULL);
    unsetenv("FIRC_TUNNELS_CACHE_DIR");
    PASS();
}

/* catches: manual PUT accepted without the catalog or with a missing/incompatible/D2 strategy, wrong field/error */
TEST manual_put_validation_errors_are_exact(void)
{
    /* No catalog: only auto works and no new fields appear. */
    ASSERT(hx_start(NULL, 0) != NULL);
    char body[512];
    manual_put_body(body, sizeof body, API_D1_TCP1, NULL);
    cJSON *ans = NULL;
    ASSERT_EQ(400, call_api("PUT", "/api/v1/tunnels", body, &ans));
    ASSERT(same_json(ans, "{\"error\":\"strategy catalog is not available\",\"field\":\"strategy\",\"tunnel\":\"d\"}"));
    cJSON_Delete(ans);
    ASSERT_EQ(-1, access(g_hx->path, F_OK));
    char starts[512];
    slurp(g_hx->starts, starts, sizeof starts);
    ASSERT(strstr(starts, "tunvless") == NULL);
    ans = NULL;
    ASSERT_EQ(200, call_api("PUT", "/api/v1/tunnels", "{\"tunnels\":[{\"id\":\"d\",\"device\":\"tunvless0\",\"desync\":true}]}", &ans));
    const cJSON *td = tunnel_named(ans, "d");
    ASSERT(at(td, "strategyMode") == NULL && at(td, "strategy") == NULL);
    cJSON_Delete(ans);
    hx_stop(g_hx);

    /* D1 catalog: shape/invariant errors and static compatibility. */
    ASSERT(hx_start(NULL, 0) != NULL);
    const firc_snapshot_t *snap = hx_attach_snapshot(g_hx, NULL);
    ASSERT(snap != NULL);
    ans = NULL;
    manual_put_body(body, sizeof body, "d1:0000000000000000000000000000000000000000000000000000000000000000", NULL);
    ASSERT_EQ(400, call_api("PUT", "/api/v1/tunnels", body, &ans));
    ASSERT(same_json(ans, "{\"error\":\"no strategy with this id\",\"field\":\"strategy\",\"tunnel\":\"d\"}"));
    cJSON_Delete(ans);
    ans = NULL;
    ASSERT_EQ(400, put_field_error("{\"id\":\"d\",\"device\":\"tunvless0\",\"desync\":true,\"strategyMode\":7}", &ans));
    ASSERT(same_json(ans, "{\"error\":\"must be a string\",\"field\":\"strategyMode\",\"tunnel\":\"d\"}"));
    cJSON_Delete(ans);
    ans = NULL;
    ASSERT_EQ(400, put_field_error("{\"id\":\"d\",\"device\":\"tunvless0\",\"desync\":true,"
                                   "\"strategyMode\":\"manual\",\"strategy\":true}", &ans));
    ASSERT(same_json(ans, "{\"error\":\"must be a string\",\"field\":\"strategy\",\"tunnel\":\"d\"}"));
    cJSON_Delete(ans);
    ans = NULL;
    ASSERT_EQ(400, put_field_error("{\"id\":\"a\",\"device\":\"tunvless1\",\"enable\":false,"
                                   "\"strategyMode\":\"manual\"}", &ans));
    ASSERT(same_json(ans, "{\"error\":\"only a desync tunnel has a strategy\",\"field\":\"strategyMode\",\"tunnel\":\"a\"}"));
    cJSON_Delete(ans);
    ans = NULL;
    ASSERT_EQ(400, put_field_error("{\"id\":\"d\",\"device\":\"tunvless0\",\"desync\":true,"
                                   "\"strategyMode\":\"manual\"}", &ans));
    ASSERT(same_json(ans, "{\"error\":\"required in manual mode\",\"field\":\"strategy\",\"tunnel\":\"d\"}"));
    cJSON_Delete(ans);
    ans = NULL;
    ASSERT_EQ(400, put_field_error("{\"id\":\"d\",\"device\":\"tunvless0\",\"desync\":true,"
                                   "\"strategy\":\"" API_D1_TCP1 "\"}", &ans));
    ASSERT(same_json(ans, "{\"error\":\"only in manual mode\",\"field\":\"strategy\",\"tunnel\":\"d\"}"));
    cJSON_Delete(ans);
    ans = NULL;
    ASSERT_EQ(400, put_field_error("{\"id\":\"d\",\"device\":\"tunvless0\",\"desync\":true,"
                                   "\"strategyMode\":\"Manual\"}", &ans));
    ASSERT(same_json(ans, "{\"error\":\"auto or manual\",\"field\":\"strategyMode\",\"tunnel\":\"d\"}"));
    cJSON_Delete(ans);
    ans = NULL;
    ASSERT_EQ(400, put_field_error("{\"id\":\"d\",\"device\":\"tunvless0\",\"desync\":true,"
                                   "\"strategyMode\":\"manual\",\"strategy\":\"d1:ABC\"}", &ans));
    ASSERT(same_json(ans, "{\"error\":\"d1:<64 hex> or d2:<64 hex>\",\"field\":\"strategy\",\"tunnel\":\"d\"}"));
    cJSON_Delete(ans);
    ASSERT_EQ(-1, access(g_hx->path, F_OK));

    firc_snapshot_t *fake = hx_fake_snapshot(g_hx, snap);
    ASSERT(fake != NULL);
    const firc_snapshot_entry_t *real = strat_test_d1(snap, FIRC_PROTO_TCP, 1);
    ASSERT(real != NULL);
    firc_snapshot_entry_t *mut = &fake->entries[real - snap->entries];
    mut->compatible = false;
    snprintf(mut->unavailable_reason, sizeof mut->unavailable_reason, "%s", "static requirement missing");
    ans = NULL;
    manual_put_body(body, sizeof body, API_D1_TCP1, NULL);
    ASSERT_EQ(400, call_api("PUT", "/api/v1/tunnels", body, &ans));
    ASSERT(same_json(ans, "{\"error\":\"static requirement missing\",\"field\":\"strategy\",\"tunnel\":\"d\"}"));
    cJSON_Delete(ans);
    ASSERT_EQ(-1, access(g_hx->path, F_OK));
    slurp(g_hx->starts, starts, sizeof starts);
    ASSERT(strstr(starts, "tunvless") == NULL);

    mut->valid = false;
    snprintf(mut->unavailable_reason, sizeof mut->unavailable_reason, "%s", "invalid strategy metadata");
    ans = NULL;
    ASSERT_EQ(400, call_api("PUT", "/api/v1/tunnels", body, &ans));
    ASSERT(same_json(ans, "{\"error\":\"invalid strategy metadata\",\"field\":\"strategy\",\"tunnel\":\"d\"}"));
    cJSON_Delete(ans);
    ASSERT_EQ(-1, access(g_hx->path, F_OK));
    hx_stop(g_hx);

    /* D2 catalog: valid flow-only D2 is accepted; incompatible D2 snapshot entries are refused. */
    ASSERT(hx_start(NULL, 0) != NULL);
    snap = hx_attach_snapshot(g_hx, STRAT_TEST_D2_DOC);
    ASSERT(snap != NULL);
    const firc_snapshot_entry_t *d2 = strat_test_d2(snap);
    ASSERT(d2 != NULL);
    ASSERT(d2->valid && d2->compatible);
    ans = NULL;
    manual_put_body(body, sizeof body, d2->id, ",\"enable\":false");
    ASSERT_EQ(200, call_api("PUT", "/api/v1/tunnels", body, &ans));
    const cJSON *td2 = tunnel_named(ans, "d");
    ASSERT(td2 != NULL);
    ASSERT_STR_EQ("manual", at(td2, "strategyMode")->valuestring);
    ASSERT_STR_EQ(d2->id, at(td2, "strategy")->valuestring);
    cJSON_Delete(ans);
    ASSERT_EQ(0, unlink(g_hx->path));
    ans = NULL;
    fake = hx_fake_snapshot(g_hx, snap);
    ASSERT(fake != NULL);
    firc_snapshot_entry_t *d2mut = &fake->entries[d2 - snap->entries];
    d2mut->compatible = false;
    snprintf(d2mut->unavailable_reason, sizeof d2mut->unavailable_reason, "%s", "static requirement missing");
    ASSERT_EQ(400, call_api("PUT", "/api/v1/tunnels", body, &ans));
    ASSERT(same_json(ans, "{\"error\":\"static requirement missing\",\"field\":\"strategy\",\"tunnel\":\"d\"}"));
    cJSON_Delete(ans);
    ASSERT_EQ(-1, access(g_hx->path, F_OK));
    slurp(g_hx->starts, starts, sizeof starts);
    ASSERT(strstr(starts, "tunvless") == NULL);

    /* PR-5 raw-required D2 is statically compatible: manual PUT accepts it
       without any runtime capability probe (child decides before TUN/ready). */
    snap = hx_attach_snapshot(g_hx, STRAT_TEST_D2_RAW_DOC);
    ASSERT(snap != NULL);
    const firc_snapshot_entry_t *raw_d2 = strat_test_d2(snap);
    ASSERT(raw_d2 != NULL);
    ASSERT(raw_d2->valid && raw_d2->compatible);
    ASSERT_STR_EQ("", raw_d2->unavailable_reason);
    ans = NULL;
    manual_put_body(body, sizeof body, raw_d2->id, ",\"enable\":false");
    ASSERT_EQ(200, call_api("PUT", "/api/v1/tunnels", body, &ans));
    const cJSON *traw = tunnel_named(ans, "d");
    ASSERT(traw != NULL);
    ASSERT_STR_EQ("manual", at(traw, "strategyMode")->valuestring);
    ASSERT_STR_EQ(raw_d2->id, at(traw, "strategy")->valuestring);
    cJSON_Delete(ans);
    ASSERT_EQ(0, unlink(g_hx->path));
    PASS();
}

/* catches: startup with a manual ID absent from the catalog crashing, auto neighbours broken, or
   /desync strategyInfo invented without a snapshot */
TEST manual_startup_missing_catalog_get_state_and_desync(void)
{
    setenv("FAKE_MODE", "desync", 1);
    ASSERT(hx_start("tunnels:\n  - id: d\n    device: tunvless0\n    desync: true\n    strategyMode: manual\n"
                    "    strategy: \"" API_D1_TCP1 "\"\n", 0) != NULL);
    cJSON *ans = NULL;
    ASSERT_EQ(200, call_api("GET", "/api/v1/tunnels", NULL, &ans));
    const cJSON *td = tunnel_named(ans, "d");
    ASSERT(td != NULL);
    ASSERT_STR_EQ("manual", at(td, "strategyMode")->valuestring);
    ASSERT_STR_EQ(API_D1_TCP1, at(td, "strategy")->valuestring);
    cJSON_Delete(ans);
    ASSERT(wait_for_status("d", "bad_config", 3000));
    ans = NULL;
    ASSERT_EQ(200, call_api("GET", "/api/v1/tunnels/state", NULL, &ans));
    td = tunnel_named(ans, "d");
    ASSERT(td != NULL);
    ASSERT_STR_EQ("bad_config", at(td, "status")->valuestring);
    ASSERT_STR_EQ("strategy catalog is not available", at(td, "why")->valuestring);
    ASSERT_STR_EQ("error", at(td, "strategyApplyState")->valuestring);
    ASSERT(at(td, "appliedStrategyMode") == NULL);
    ASSERT(at(td, "appliedStrategy") == NULL);
    cJSON_Delete(ans);
    ans = NULL;
    ASSERT_EQ(200, call_api("GET", "/api/v1/tunnels/d/desync", NULL, &ans));
    ASSERT(same_json(at(ans, "keys"), "[]"));
    ASSERT_STR_EQ("manual", at(ans, "strategyMode")->valuestring);
    ASSERT_STR_EQ(API_D1_TCP1, at(ans, "strategy")->valuestring);
    ASSERT(at(ans, "strategyInfo") == NULL);
    ASSERT(at(ans, "groups") == NULL);
    cJSON_Delete(ans);
    /* Attaching the static catalog later enriches /desync static info only; the start error stays. */
    ASSERT(hx_attach_snapshot(g_hx, NULL) != NULL);
    ans = NULL;
    ASSERT_EQ(200, call_api("GET", "/api/v1/tunnels/d/desync", NULL, &ans));
    const cJSON *info = at(ans, "strategyInfo");
    ASSERT(info != NULL);
    ASSERT_STR_EQ(API_D1_TCP1, at(info, "id")->valuestring);
    ASSERT_STR_EQ("desync1", at(info, "engine")->valuestring);
    cJSON_Delete(ans);
    ans = NULL;
    ASSERT_EQ(200, call_api("GET", "/api/v1/tunnels/state", NULL, &ans));
    td = tunnel_named(ans, "d");
    ASSERT_STR_EQ("error", at(td, "strategyApplyState")->valuestring);
    ASSERT_STR_EQ("strategy catalog is not available", at(td, "why")->valuestring);
    cJSON_Delete(ans);
    unsetenv("FAKE_MODE");
    PASS();
}

/* catches: manual /desync strategyInfo missing static D2 metadata or its static reason */
TEST manual_desync_strategy_info_is_static_for_d2(void)
{
    static const char *const d2_docs[2] = {STRAT_TEST_D2_DOC, STRAT_TEST_D2_RAW_DOC};
    for (size_t i = 0; i < 2; i++) {
        firc_strategy_snapshot_host_t *probe = strat_test_host(d2_docs[i]);
        ASSERT(probe != NULL);
        const firc_snapshot_entry_t *d2 = strat_test_d2(strat_test_snap(probe));
        ASSERT(d2 != NULL);
        ASSERT(d2->valid && d2->compatible);
        ASSERT_STR_EQ("", d2->unavailable_reason);
        char id[FIRC_STRATEGY_ID_BUF];
        snprintf(id, sizeof id, "%s", d2->id);
        firc_strategy_snapshot_host_free(probe);
        char doc[512];
        snprintf(doc, sizeof doc,
                 "tunnels:\n  - id: d\n    device: tunvless0\n    enable: false\n    desync: true\n"
                 "    strategyMode: manual\n    strategy: \"%s\"\n",
                 id);
        ASSERT(hx_start(doc, 0) != NULL);
        const firc_snapshot_t *snap = hx_attach_snapshot(g_hx, d2_docs[i]);
        ASSERT(snap != NULL);
        cJSON *ans = NULL;
        ASSERT_EQ(200, call_api("GET", "/api/v1/tunnels/d/desync", NULL, &ans));
        ASSERT(same_json(at(ans, "keys"), "[]"));
        const cJSON *info = at(ans, "strategyInfo");
        ASSERT(info != NULL);
        ASSERT_STR_EQ(id, at(info, "id")->valuestring);
        ASSERT_STR_EQ("desync2", at(info, "engine")->valuestring);
        ASSERT(cJSON_IsTrue(at(info, "valid")));
        ASSERT(cJSON_IsTrue(at(info, "compatible")));
        ASSERT_STR_EQ("", at(info, "unavailableReason")->valuestring);
        cJSON_Delete(ans);
        hx_stop(g_hx);
    }
    PASS();
}

/* catches: state classification confusing saved and applied, or applied fields inferred from saved */
TEST state_apply_states_pending_applied_off_real(void)
{
    setenv("FAKE_MODE", "noread", 1);
    ASSERT(hx_start(NULL, 0) != NULL);
    ASSERT(hx_attach_snapshot(g_hx, NULL) != NULL);
    char body[512];
    manual_put_body(body, sizeof body, API_D1_TCP1, NULL);
    cJSON *ans = NULL;
    ASSERT_EQ(200, call_api("PUT", "/api/v1/tunnels", body, &ans));
    cJSON_Delete(ans);
    ans = NULL;
    ASSERT_EQ(200, call_api("GET", "/api/v1/tunnels/state", NULL, &ans));
    const cJSON *td = tunnel_named(ans, "d");
    ASSERT(td != NULL);
    ASSERT_STR_EQ("starting", at(td, "status")->valuestring);
    ASSERT_STR_EQ("pending", at(td, "strategyApplyState")->valuestring);
    ASSERT_STR_EQ("manual", at(td, "appliedStrategyMode")->valuestring);
    ASSERT_STR_EQ(API_D1_TCP1, at(td, "appliedStrategy")->valuestring);
    cJSON_Delete(ans);
    hx_stop(g_hx);

    setenv("FAKE_MODE", "desync", 1);
    ASSERT(hx_start(NULL, 0) != NULL);
    ASSERT(hx_attach_snapshot(g_hx, NULL) != NULL);
    ans = NULL;
    ASSERT_EQ(200, call_api("PUT", "/api/v1/tunnels", body, &ans));
    cJSON_Delete(ans);
    ASSERT(wait_for_applied("d", "manual", API_D1_TCP1, 3000));
    ans = NULL;
    ASSERT_EQ(200, call_api("GET", "/api/v1/tunnels/state", NULL, &ans));
    td = tunnel_named(ans, "d");
    ASSERT_STR_EQ("up", at(td, "status")->valuestring);
    ASSERT_STR_EQ("applied", at(td, "strategyApplyState")->valuestring);
    ASSERT_STR_EQ("manual", at(td, "appliedStrategyMode")->valuestring);
    ASSERT_STR_EQ(API_D1_TCP1, at(td, "appliedStrategy")->valuestring);
    cJSON_Delete(ans);
    hx_stop(g_hx);

    ASSERT(hx_start("tunnels:\n  - id: d\n    device: tunvless0\n    enable: false\n    desync: true\n", 0) != NULL);
    ans = NULL;
    ASSERT_EQ(200, call_api("GET", "/api/v1/tunnels/state", NULL, &ans));
    td = tunnel_named(ans, "d");
    ASSERT_STR_EQ("off", at(td, "status")->valuestring);
    ASSERT_STR_EQ("off", at(td, "strategyApplyState")->valuestring);
    ASSERT(at(td, "appliedStrategyMode") == NULL);
    ASSERT(at(td, "appliedStrategy") == NULL);
    cJSON_Delete(ans);
    unsetenv("FAKE_MODE");
    PASS();
}

/* catches: saved != applied reported as applied, missing old applied fields, or why altered/dropped */
TEST state_saved_not_applied_old_process_and_overlap_seams(void)
{
    setenv("FAKE_MODE", "desync", 1);
    ASSERT(hx_start(NULL, 0) != NULL);
    const firc_snapshot_t *snap = hx_attach_snapshot(g_hx, NULL);
    ASSERT(snap != NULL);
    cJSON *ans = NULL;
    ASSERT_EQ(200, call_api("PUT", "/api/v1/tunnels",
                            "{\"tunnels\":[{\"id\":\"d\",\"device\":\"tunvless0\",\"desync\":true}]}", &ans));
    cJSON_Delete(ans);
    ASSERT(wait_for_applied("d", "auto", NULL, 3000));

    /* PUT 500 saved, not applied: GET /tunnels shows the new saved set while /state reports the old child. */
    g_apply_fail = true;
    char body[512];
    manual_put_body(body, sizeof body, API_D1_TCP1, NULL);
    ans = NULL;
    ASSERT_EQ(500, call_api("PUT", "/api/v1/tunnels", body, &ans));
    ASSERT(same_json(ans, "{\"error\":\"saved, but not applied\"}"));
    cJSON_Delete(ans);
    ans = NULL;
    ASSERT_EQ(200, call_api("GET", "/api/v1/tunnels", NULL, &ans));
    const cJSON *td = tunnel_named(ans, "d");
    ASSERT(td != NULL);
    ASSERT_STR_EQ("manual", at(td, "strategyMode")->valuestring);
    ASSERT_STR_EQ(API_D1_TCP1, at(td, "strategy")->valuestring);
    cJSON_Delete(ans);
    char raw[4096];
    slurp(g_hx->path, raw, sizeof raw);
    ASSERT(strstr(raw, "strategyMode: manual\n") != NULL);
    ASSERT(strstr(raw, "strategy: \"" API_D1_TCP1 "\"\n") != NULL);
    ans = NULL;
    ASSERT_EQ(200, call_api("GET", "/api/v1/tunnels/state", NULL, &ans));
    td = tunnel_named(ans, "d");
    ASSERT(td != NULL);
    ASSERT_STR_EQ("up", at(td, "status")->valuestring);
    ASSERT_STR_EQ("not_applied", at(td, "strategyApplyState")->valuestring);
    ASSERT_STR_EQ("auto", at(td, "appliedStrategyMode")->valuestring);
    ASSERT(at(td, "appliedStrategy") == NULL);
    cJSON_Delete(ans);
    g_apply_fail = false;
    /* The next save applies and switches to the new saved configuration. */
    ans = NULL;
    ASSERT_EQ(200, call_api("PUT", "/api/v1/tunnels", body, &ans));
    cJSON_Delete(ans);
    ASSERT(wait_for_applied("d", "manual", API_D1_TCP1, 3000));
    ans = NULL;
    ASSERT_EQ(200, call_api("GET", "/api/v1/tunnels/state", NULL, &ans));
    td = tunnel_named(ans, "d");
    ASSERT_STR_EQ("applied", at(td, "strategyApplyState")->valuestring);
    ASSERT_STR_EQ("manual", at(td, "appliedStrategyMode")->valuestring);
    ASSERT_STR_EQ(API_D1_TCP1, at(td, "appliedStrategy")->valuestring);
    cJSON_Delete(ans);

    /* B-4 overlap seam: supervisor rejects a new save while the old child keeps running. */
    hx_stop(g_hx);
    ASSERT(hx_start(NULL, 0) != NULL);
    ASSERT(hx_attach_snapshot(g_hx, NULL) != NULL);
    ans = NULL;
    ASSERT_EQ(200, call_api("PUT", "/api/v1/tunnels",
                            "{\"tunnels\":[{\"id\":\"d\",\"device\":\"tunvless0\",\"desync\":true}]}", &ans));
    cJSON_Delete(ans);
    ASSERT(wait_for_applied("d", "auto", NULL, 3000));
    memset(&g_ap_value, 0, sizeof g_ap_value);
    g_ap_value.known = true;
    g_ap_value.has_child = true;
    g_ap_value.live = true;
    g_ap_value.run_cfg_known = true;
    g_ap_value.rejected = true;
    g_ap_value.mode = FIRC_STRATEGY_AUTO;
    g_ap_override = true;
    snprintf(g_states_id, sizeof g_states_id, "%s", "d");
    g_states_status = FIRC_TUN_ST_UP;
    snprintf(g_states_why, sizeof g_states_why, "%s",
             "SET_LIMIT: admission refused before spawn: others=1024 old=2048 new=2048 ledger=...");
    g_states_override = true;
    g_apply_fail = true;
    ans = NULL;
    ASSERT_EQ(500, call_api("PUT", "/api/v1/tunnels", body, &ans));
    ASSERT(same_json(ans, "{\"error\":\"saved, but not applied\"}"));
    cJSON_Delete(ans);
    ans = NULL;
    ASSERT_EQ(200, call_api("GET", "/api/v1/tunnels/state", NULL, &ans));
    td = tunnel_named(ans, "d");
    ASSERT(td != NULL);
    ASSERT_STR_EQ("up", at(td, "status")->valuestring);
    ASSERT_STR_EQ("SET_LIMIT: admission refused before spawn: others=1024 old=2048 new=2048 ledger=...",
                  at(td, "why")->valuestring);
    ASSERT_STR_EQ("error", at(td, "strategyApplyState")->valuestring);
    ASSERT_STR_EQ("auto", at(td, "appliedStrategyMode")->valuestring);
    ASSERT(at(td, "appliedStrategy") == NULL);
    ASSERT(at(td, "budget") == NULL && at(td, "ledger") == NULL && at(td, "reservation") == NULL &&
           at(td, "limits") == NULL);
    cJSON_Delete(ans);
    g_ap_override = false;
    g_states_override = false;
    g_apply_fail = false;

    /* Pending with no child: saved manual matches the run config, but applied fields stay absent. */
    memset(&g_ap_value, 0, sizeof g_ap_value);
    g_ap_value.known = true;
    g_ap_value.has_child = false;
    g_ap_value.run_cfg_known = true;
    g_ap_value.mode = FIRC_STRATEGY_MANUAL;
    snprintf(g_ap_value.strategy, sizeof g_ap_value.strategy, "%s", API_D1_TCP1);
    g_ap_override = true;
    g_states_status = FIRC_TUN_ST_BACKOFF;
    g_states_why[0] = 0;
    g_states_override = true;
    ans = NULL;
    ASSERT_EQ(200, call_api("GET", "/api/v1/tunnels/state", NULL, &ans));
    td = tunnel_named(ans, "d");
    ASSERT_STR_EQ("pending", at(td, "strategyApplyState")->valuestring);
    ASSERT(at(td, "appliedStrategyMode") == NULL);
    ASSERT(at(td, "appliedStrategy") == NULL);
    cJSON_Delete(ans);
    g_ap_override = false;
    g_states_override = false;
    unsetenv("FAKE_MODE");
    PASS();
}

/* catches: a failed apply for a newly saved tunnel losing it from /tunnels or crashing state iteration */
TEST state_saved_set_with_a_new_tunnel_after_refused_apply(void)
{
    setenv("FAKE_MODE", "desync", 1);
    ASSERT(hx_start(NULL, 0) != NULL);
    ASSERT(hx_attach_snapshot(g_hx, NULL) != NULL);
    cJSON *ans = NULL;
    ASSERT_EQ(200, call_api("PUT", "/api/v1/tunnels",
                            "{\"tunnels\":[{\"id\":\"d\",\"device\":\"tunvless0\",\"desync\":true}]}", &ans));
    cJSON_Delete(ans);
    ASSERT(wait_for_applied("d", "auto", NULL, 3000));
    g_apply_fail = true;
    ans = NULL;
    ASSERT_EQ(500, call_api("PUT", "/api/v1/tunnels",
                            "{\"tunnels\":[{\"id\":\"d\",\"device\":\"tunvless0\",\"desync\":true},"
                            "{\"id\":\"e\",\"device\":\"tunvless1\",\"desync\":true}]}", &ans));
    ASSERT(same_json(ans, "{\"error\":\"saved, but not applied\"}"));
    cJSON_Delete(ans);
    ans = NULL;
    ASSERT_EQ(200, call_api("GET", "/api/v1/tunnels", NULL, &ans));
    ASSERT(tunnel_named(ans, "d") != NULL && tunnel_named(ans, "e") != NULL);
    cJSON_Delete(ans);
    ans = NULL;
    ASSERT_EQ(200, call_api("GET", "/api/v1/tunnels/state", NULL, &ans));
    const cJSON *td = tunnel_named(ans, "d");
    const cJSON *te = tunnel_named(ans, "e");
    ASSERT(td != NULL && te != NULL);
    ASSERT_STR_EQ("applied", at(td, "strategyApplyState")->valuestring);
    ASSERT_STR_EQ("not_applied", at(te, "strategyApplyState")->valuestring);
    ASSERT(at(te, "appliedStrategyMode") == NULL);
    ASSERT(at(te, "appliedStrategy") == NULL);
    ASSERT_STR_EQ("off", at(te, "status")->valuestring);
    cJSON_Delete(ans);
    g_apply_fail = false;
    ans = NULL;
    ASSERT_EQ(200, call_api("PUT", "/api/v1/tunnels",
                            "{\"tunnels\":[{\"id\":\"d\",\"device\":\"tunvless0\",\"desync\":true},"
                            "{\"id\":\"e\",\"device\":\"tunvless1\",\"desync\":true}]}", &ans));
    cJSON_Delete(ans);
    ASSERT(wait_for_applied("d", "auto", NULL, 3000));
    ASSERT(wait_for_applied("e", "auto", NULL, 3000));
    ans = NULL;
    ASSERT_EQ(200, call_api("GET", "/api/v1/tunnels/state", NULL, &ans));
    td = tunnel_named(ans, "d");
    te = tunnel_named(ans, "e");
    ASSERT_STR_EQ("applied", at(td, "strategyApplyState")->valuestring);
    ASSERT_STR_EQ("applied", at(te, "strategyApplyState")->valuestring);
    ASSERT_STR_EQ("auto", at(td, "appliedStrategyMode")->valuestring);
    ASSERT(at(td, "appliedStrategy") == NULL);
    cJSON_Delete(ans);
    unsetenv("FAKE_MODE");
    PASS();
}

/* catches: auto D1 rows not enriched from the snapshot, id 0 losing its no-op identity, or wrong rows */
TEST desync_snapshot_auto_with_snapshot_enriches_d1_rows(void)
{
    long at = (long)time(NULL);
    char ev[1024];
    snprintf(ev, sizeof ev,
             "{\"type\":\"dsy\",\"key\":\"t7.example\",\"id\":7,\"wins\":3,\"losses\":1,\"at\":%ld,\"keys\":4}\n"
             "{\"type\":\"dsy\",\"key\":\"noop-tcp.example\",\"id\":0,\"wins\":2,\"losses\":0,\"at\":%ld,\"keys\":4}\n"
             "{\"type\":\"dsy\",\"key\":\"noop-quic.example\",\"id\":0,\"wins\":1,\"losses\":0,\"at\":%ld,"
             "\"proto\":\"quic\",\"keys\":4}\n"
             "{\"type\":\"dsy\",\"key\":\"q4.example\",\"id\":4,\"wins\":5,\"losses\":2,\"at\":%ld,"
             "\"proto\":\"quic\",\"closed\":true,\"keys\":4}",
             at, at + 1, at + 2, at + 3);
    setenv("FAKE_MODE", "desync", 1);
    setenv("FAKE_EVENTS", ev, 1);
    ASSERT(hx_start(DSY_LIVE, 0) != NULL);
    const firc_snapshot_t *snap = hx_attach_snapshot(g_hx, NULL);
    ASSERT(snap != NULL);
    const firc_snapshot_entry_t *e7 = strat_test_d1(snap, FIRC_PROTO_TCP, 7);
    const firc_snapshot_entry_t *e0t = strat_test_d1(snap, FIRC_PROTO_TCP, 0);
    const firc_snapshot_entry_t *e0q = strat_test_d1(snap, FIRC_PROTO_QUIC, 0);
    const firc_snapshot_entry_t *e4q = strat_test_d1(snap, FIRC_PROTO_QUIC, 4);
    ASSERT(e7 != NULL && e0t != NULL && e0q != NULL && e4q != NULL);
    ASSERT_STR_EQ("Golden #7", e7->name);
    ASSERT_STR_EQ("None (TCP)", e0t->name);
    ASSERT_STR_EQ("None (QUIC)", e0q->name);
    ASSERT(wait_desync_keys("d", 4, 3000));
    cJSON *ans = NULL;
    ASSERT_EQ(200, call_api("GET", "/api/v1/tunnels/d/desync", NULL, &ans));
    char want[4096];
    snprintf(want, sizeof want,
             "{\"keys\":["
             "{\"key\":\"q4.example\",\"id\":4,\"wins\":5,\"losses\":2,\"at\":%ld,\"proto\":\"quic\",\"closed\":true,"
             "\"engine\":\"desync1\",\"strategyId\":\"%s\",\"strategyName\":\"%s\"},"
             "{\"key\":\"t7.example\",\"id\":7,\"wins\":3,\"losses\":1,\"at\":%ld,\"proto\":\"tcp\",\"closed\":false,"
             "\"engine\":\"desync1\",\"strategyId\":\"%s\",\"strategyName\":\"%s\"},"
             "{\"key\":\"noop-quic.example\",\"id\":0,\"wins\":1,\"losses\":0,\"at\":%ld,\"proto\":\"quic\",\"closed\":false,"
             "\"engine\":\"desync1\",\"strategyId\":\"%s\",\"strategyName\":\"%s\"},"
             "{\"key\":\"noop-tcp.example\",\"id\":0,\"wins\":2,\"losses\":0,\"at\":%ld,\"proto\":\"tcp\",\"closed\":false,"
             "\"engine\":\"desync1\",\"strategyId\":\"%s\",\"strategyName\":\"%s\"}]}",
             at + 3, e4q->id, e4q->name, at, e7->id, e7->name, at + 2, e0q->id, e0q->name, at + 1, e0t->id, e0t->name);
    ASSERT(same_json(ans, want));
    cJSON_Delete(ans);
    unsetenv("FAKE_EVENTS");
    unsetenv("FAKE_MODE");
    PASS();
}

/* catches: X-04 D2 rows carrying id/id:0/null or missing engine/strategyId/strategyName */
TEST x04_desync_row_serializer_d1_and_d2_forms(void)
{
    firc_desync_row_t row;
    memset(&row, 0, sizeof row);
    row.key = "example.com";
    row.d2 = true;
    row.strategy_id = API_D2_GOLDEN;
    row.strategy_name = "Split TLS record";
    row.wins = 2;
    row.losses = 0;
    row.at = 1790000002;
    row.quic = false;
    row.closed = false;
    cJSON *o = firc_desync_row_json(&row);
    ASSERT(o != NULL);
    ASSERT_STR_EQ("desync2", at(o, "engine")->valuestring);
    ASSERT_STR_EQ(API_D2_GOLDEN, at(o, "strategyId")->valuestring);
    ASSERT_STR_EQ("Split TLS record", at(o, "strategyName")->valuestring);
    ASSERT(cJSON_GetObjectItemCaseSensitive(o, "id") == NULL);
    ASSERT(cJSON_GetObjectItem(o, "id") == NULL);
    ASSERT_STR_EQ("tcp", at(o, "proto")->valuestring);
    ASSERT(at(o, "via") == NULL);
    cJSON_Delete(o);

    row.strategy_name = NULL;
    row.via = FIRC_DSY_VIA_FALLBACK;
    row.learning = true;
    row.retry_at = 42;
    row.quic = true;
    row.closed = true;
    o = firc_desync_row_json(&row);
    ASSERT(o != NULL);
    ASSERT(at(o, "strategyName") != NULL && cJSON_IsString(at(o, "strategyName")));
    ASSERT_STR_EQ("", at(o, "strategyName")->valuestring);
    ASSERT(cJSON_GetObjectItemCaseSensitive(o, "id") == NULL);
    ASSERT_STR_EQ("fallback", at(o, "via")->valuestring);
    ASSERT(cJSON_IsTrue(at(o, "learning")));
    ASSERT_EQ(42, at(o, "retryAt")->valueint);
    ASSERT(cJSON_IsTrue(at(o, "closed")));
    cJSON_Delete(o);

    memset(&row, 0, sizeof row);
    row.key = "old.example";
    row.id = 0;
    row.wins = 3;
    row.losses = 0;
    row.at = 1790000003;
    o = firc_desync_row_json(&row);
    ASSERT(o != NULL);
    ASSERT_EQ(0, at(o, "id")->valueint);
    ASSERT(at(o, "engine") == NULL);
    ASSERT(at(o, "strategyId") == NULL);
    ASSERT(at(o, "strategyName") == NULL);
    cJSON_Delete(o);

    row.id = 7;
    row.have_strategy = true;
    row.strategy_id = API_D1_TCP1;
    row.strategy_name = "Golden #1";
    o = firc_desync_row_json(&row);
    ASSERT(o != NULL);
    ASSERT_EQ(7, at(o, "id")->valueint);
    ASSERT_STR_EQ("desync1", at(o, "engine")->valuestring);
    ASSERT_STR_EQ(API_D1_TCP1, at(o, "strategyId")->valuestring);
    ASSERT_STR_EQ("Golden #1", at(o, "strategyName")->valuestring);
    cJSON_Delete(o);
    PASS();
}

/* catches: the API mapping FIRC_ERR_INVAL from the clear guard to a non-409 error */
TEST clear_route_maps_guard_inval_to_manual_409(void)
{
    start_live_desync();
    ASSERT(hx_start(DSY_LIVE, 0) != NULL);
    g_clear_err = FIRC_ERR_INVAL;
    cJSON *ans = NULL;
    ASSERT_EQ(409, call_api("POST", "/api/v1/tunnels/d/desync/clear", NULL, &ans));
    ASSERT(same_json(ans, "{\"error\":\"a manual tunnel has no strategy memory\"}"));
    cJSON_Delete(ans);
    g_clear_err = FIRC_OK;
    unsetenv("FAKE_EVENTS");
    PASS();
}

#define API_PT_D1_ID "d1:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
#define API_PT_D2_ID "d2:fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210"
#define API_PT_D2_ID2 "d2:1111111111111111111111111111111111111111111111111111111111111111"

static hx_t *policy_start_live(const char *events)
{
    snprintf(g_wake_dir, sizeof g_wake_dir, "/tmp/firc_tunwake_XXXXXX");
    if (tmpdirs_make(g_wake_dir) == NULL) {
        return NULL;
    }
    setenv("FAKE_STDIN_DIR", g_wake_dir, 1);
    setenv("FAKE_MODE", "desync", 1);
    if (events != NULL) {
        setenv("FAKE_EVENTS", events, 1);
    }
    hx_t *h = hx_start(NULL, 0);
    if (h == NULL) {
        return NULL;
    }
    mkdir(h->cache, 0700);
    setenv("FIRC_TUNNELS_CACHE_DIR", h->cache, 1);
    if (hx_attach_snapshot(h, NULL) == NULL) {
        return NULL;
    }
    cJSON *ans = NULL;
    int code = call_api("PUT", "/api/v1/tunnels",
                        "{\"tunnels\":[{\"id\":\"d\",\"device\":\"tunvless0\",\"desync\":true}]}", &ans);
    cJSON_Delete(ans);
    if (code != 200 || !wait_for_status("d", "up", 3000)) {
        return NULL;
    }
    return h;
}

typedef struct {
    int fsync_calls;
    int fail_fsync_call;
    int fail_write;
} api_pfs_fault_t;

static int api_pfs_open(void *ud, const char *path, int flags, mode_t mode)
{
    (void)ud;
    return open(path, flags, mode);
}

static ssize_t api_pfs_write(void *ud, int fd, const void *buf, size_t n)
{
    api_pfs_fault_t *f = ud;
    if (f->fail_write) {
        errno = ENOSPC;
        return -1;
    }
    return write(fd, buf, n);
}

static int api_pfs_fsync(void *ud, int fd)
{
    api_pfs_fault_t *f = ud;
    f->fsync_calls++;
    if (f->fail_fsync_call != 0 && f->fsync_calls == f->fail_fsync_call) {
        errno = EIO;
        return -1;
    }
    return fsync(fd);
}

static int api_pfs_close(void *ud, int fd)
{
    (void)ud;
    return close(fd);
}

static int api_pfs_rename(void *ud, const char *from, const char *to)
{
    (void)ud;
    return rename(from, to);
}

static int api_pfs_unlink(void *ud, const char *path)
{
    (void)ud;
    return unlink(path);
}

static api_pfs_fault_t g_api_flt;
static firc_policy_fs_t g_api_fs;
static bool g_api_fs_on;

static void api_set_policy_fs(hx_t *h)
{
    firc_tunrun_set_policy_fs_for_test(h->run, g_api_fs_on ? &g_api_fs : NULL);
}

static void api_set_clear_timeout(hx_t *h)
{
    firc_tunrun_set_clear_timeout_ms_for_test(h->run, 150);
}

static bool api_file_bytes(const char *path, void *buf, size_t cap, size_t *len)
{
    FILE *fp = fopen(path, "rb");
    if (fp == NULL) {
        return false;
    }
    *len = fread(buf, 1, cap, fp);
    fclose(fp);
    return true;
}

static void api_put_bytes(const char *path, const void *data, size_t len)
{
    FILE *fp = fopen(path, "wb");
    if (fp != NULL) {
        (void)fwrite(data, 1, len, fp);
        fclose(fp);
    }
}

/* catches: X-04 D2 rows with id/id:0/null or legacySlot, D1 no-op losing id:0/catalog identity,
   missing/incorrect policy status fields on /state or /desync top level */
TEST x04_policy_rows_and_policy_fields_on_state_and_desync(void)
{
    long now_s = (long)time(NULL);
    char ev[2048];
    snprintf(ev, sizeof ev,
             "{\"type\":\"dsy\",\"key\":\"same.example\",\"id\":0,\"legacySlot\":0,\"engine\":\"desync1\","
             "\"strategyId\":\"" API_PT_D1_ID "\",\"strategyName\":\"None (TCP)\",\"wins\":1,\"losses\":0,\"at\":%ld,"
             "\"keys\":2}\n"
             "{\"type\":\"dsy\",\"key\":\"same.example\",\"engine\":\"desync2\",\"strategyId\":\"" API_PT_D2_ID "\","
             "\"strategyName\":\"Split TLS record\",\"wins\":2,\"losses\":1,\"at\":%ld,\"proto\":\"tcp\","
             "\"closed\":false,\"keys\":2}\n"
             "{\"type\":\"dsy\",\"key\":\"noname.example\",\"engine\":\"desync2\",\"strategyId\":\"" API_PT_D2_ID2 "\","
             "\"strategyName\":\"\",\"wins\":0,\"losses\":1,\"at\":%ld,\"proto\":\"tcp\",\"closed\":false,\"keys\":2}\n"
             "{\"type\":\"dsy\",\"key\":\"old.example\",\"id\":7,\"wins\":3,\"losses\":1,\"at\":%ld,\"keys\":2}",
             now_s, now_s + 1, now_s + 2, now_s + 3);
    setenv("FIRC_DESYNC_POLICY", "1", 1);
    ASSERT(policy_start_live(ev) != NULL);
    ASSERT(wait_desync_keys("d", 2, 3000));
    const firc_snapshot_t *snap = g_hx->strat_host != NULL ? firc_strategy_snapshot_host_snapshot(g_hx->strat_host) : NULL;
    ASSERT(snap != NULL);
    const firc_snapshot_entry_t *e0t = strat_test_d1(snap, FIRC_PROTO_TCP, 0);
    const firc_snapshot_entry_t *e7 = strat_test_d1(snap, FIRC_PROTO_TCP, 7);
    ASSERT(e0t != NULL && e7 != NULL);

    cJSON *ans = NULL;
    ASSERT_EQ(200, call_api("GET", "/api/v1/tunnels/state", NULL, &ans));
    const cJSON *td = tunnel_named(ans, "d");
    ASSERT(td != NULL);
    ASSERT_STR_EQ("up", at(td, "status")->valuestring);
    ASSERT_STR_EQ("applied", at(td, "strategyApplyState")->valuestring);
    ASSERT_STR_EQ("auto", at(td, "appliedStrategyMode")->valuestring);
    ASSERT_STR_EQ("active", at(td, "policyState")->valuestring);
    ASSERT(at(td, "policyError") == NULL);
    ASSERT_EQ(1, at(td, "policyDurableGen")->valueint);
    ASSERT(at(td, "budget") == NULL && at(td, "ledger") == NULL && at(td, "reservation") == NULL);
    cJSON_Delete(ans);

    ans = NULL;
    ASSERT_EQ(200, call_api("GET", "/api/v1/tunnels/d/desync", NULL, &ans));
    ASSERT_STR_EQ("active", at(ans, "policyState")->valuestring);
    ASSERT_EQ(1, at(ans, "policyDurableGen")->valueint);
    ASSERT(at(ans, "policyError") == NULL);
    const cJSON *keys = at(ans, "keys");
    ASSERT(cJSON_IsArray(keys));
    ASSERT_EQ(4, cJSON_GetArraySize(keys));
    int saw_d1_noop = 0, saw_d1_7 = 0, saw_d2 = 0, saw_d2_noname = 0;
    const cJSON *row;
    cJSON_ArrayForEach(row, keys)
    {
        const cJSON *key = at(row, "key");
        const cJSON *eng = at(row, "engine");
        ASSERT(at(row, "legacySlot") == NULL);
        ASSERT(cJSON_GetObjectItem(row, "legacySlot") == NULL);
        if (at(row, "key") == NULL || eng == NULL) {
            continue;
        }
        if (strcmp(key->valuestring, "same.example") == 0 && strcmp(eng->valuestring, "desync2") == 0) {
            saw_d2++;
            ASSERT(at(row, "id") == NULL && cJSON_GetObjectItem(row, "id") == NULL);
            ASSERT_STR_EQ(API_PT_D2_ID, at(row, "strategyId")->valuestring);
            ASSERT_STR_EQ("Split TLS record", at(row, "strategyName")->valuestring);
            ASSERT_STR_EQ("tcp", at(row, "proto")->valuestring);
            ASSERT(cJSON_IsFalse(at(row, "closed")));
            ASSERT_EQ(2, at(row, "wins")->valueint);
            ASSERT_EQ(1, at(row, "losses")->valueint);
        } else if (strcmp(key->valuestring, "same.example") == 0) {
            saw_d1_noop++;
            ASSERT(cJSON_IsNumber(at(row, "id")) && at(row, "id")->valueint == 0);
            ASSERT_STR_EQ("desync1", eng->valuestring);
            ASSERT_STR_EQ(e0t->id, at(row, "strategyId")->valuestring);
            ASSERT_STR_EQ(e0t->name, at(row, "strategyName")->valuestring);
        } else if (strcmp(key->valuestring, "noname.example") == 0) {
            saw_d2_noname++;
            ASSERT(at(row, "id") == NULL && cJSON_GetObjectItem(row, "id") == NULL);
            ASSERT_STR_EQ("desync2", eng->valuestring);
            ASSERT_STR_EQ(API_PT_D2_ID2, at(row, "strategyId")->valuestring);
            ASSERT(cJSON_IsString(at(row, "strategyName")));
            ASSERT_STR_EQ("", at(row, "strategyName")->valuestring);
        } else if (strcmp(key->valuestring, "old.example") == 0) {
            saw_d1_7++;
            ASSERT(cJSON_IsNumber(at(row, "id")) && at(row, "id")->valueint == 7);
            ASSERT_STR_EQ("desync1", eng->valuestring);
            ASSERT_STR_EQ(e7->id, at(row, "strategyId")->valuestring);
            ASSERT_STR_EQ("Golden #7", at(row, "strategyName")->valuestring);
        }
    }
    ASSERT_EQ(1, saw_d1_noop);
    ASSERT_EQ(1, saw_d1_7);
    ASSERT_EQ(1, saw_d2);
    ASSERT_EQ(1, saw_d2_noname);
    cJSON_Delete(ans);
    unsetenv("FAKE_EVENTS");
    PASS();
}

/* catches: policy save error not surfaced on both endpoints, or hiding a live applied tunnel */
TEST policy_state_error_fields_on_state_and_desync(void)
{
    setenv("FIRC_DESYNC_POLICY", "1", 1);
    setenv("FAKE_POLICY_STATE", "error", 1);
    setenv("FAKE_POLICY_GEN", "4", 1);
    setenv("FAKE_POLICY_SAVE_ERROR", "POLICY_IO_FAILED: disk full", 1);
    ASSERT(policy_start_live(NULL) != NULL);
    cJSON *ans = NULL;
    ASSERT_EQ(200, call_api("GET", "/api/v1/tunnels/state", NULL, &ans));
    const cJSON *td = tunnel_named(ans, "d");
    ASSERT(td != NULL);
    ASSERT_STR_EQ("up", at(td, "status")->valuestring);
    ASSERT_STR_EQ("applied", at(td, "strategyApplyState")->valuestring);
    ASSERT_STR_EQ("error", at(td, "policyState")->valuestring);
    ASSERT_STR_EQ("POLICY_IO_FAILED: disk full", at(td, "policyError")->valuestring);
    ASSERT_EQ(4, at(td, "policyDurableGen")->valueint);
    cJSON_Delete(ans);
    ans = NULL;
    ASSERT_EQ(200, call_api("GET", "/api/v1/tunnels/d/desync", NULL, &ans));
    ASSERT_STR_EQ("error", at(ans, "policyState")->valuestring);
    ASSERT_STR_EQ("POLICY_IO_FAILED: disk full", at(ans, "policyError")->valuestring);
    ASSERT_EQ(4, at(ans, "policyDurableGen")->valueint);
    cJSON_Delete(ans);
    PASS();
}

/* catches: running durable clear not deferred until matching policy_op ok, rows cleared early,
   .desync touched by a policy clear, or success returned for a failed clear */
TEST policy_durable_clear_running_success_and_errors(void)
{
    long now_s = (long)time(NULL);
    char ev[512];
    snprintf(ev, sizeof ev,
             "{\"type\":\"dsy\",\"key\":\"keep.example\",\"engine\":\"desync2\",\"strategyId\":\"" API_PT_D2_ID "\","
             "\"strategyName\":\"Split TLS record\",\"wins\":2,\"losses\":0,\"at\":%ld,\"keys\":1}",
             now_s);
    setenv("FIRC_DESYNC_POLICY", "1", 1);
    ASSERT(policy_start_live(ev) != NULL);
    ASSERT(wait_desync_keys("d", 1, 3000));
    char mem[192];
    snprintf(mem, sizeof mem, "%s/d.desync", g_hx->cache);
    write_file(mem, "DSYM-LEGACY");
    char in[192];
    snprintf(in, sizeof in, "%s/tunvless0", g_wake_dir);
    cJSON *ans = NULL;
    ASSERT_EQ(204, call_api("POST", "/api/v1/tunnels/d/desync/clear", NULL, &ans));
    ASSERT(ans == NULL);
    ASSERT_EQ(1, lines_of(in, "clear 1"));
    ASSERT_EQ(0, access(mem, F_OK));
    char membuf[64];
    slurp(mem, membuf, sizeof membuf);
    ASSERT_STR_EQ("DSYM-LEGACY", membuf);
    ans = NULL;
    ASSERT_EQ(200, call_api("GET", "/api/v1/tunnels/d/desync", NULL, &ans));
    ASSERT(same_json(at(ans, "keys"), "[]"));
    ASSERT_STR_EQ("active", at(ans, "policyState")->valuestring);
    cJSON_Delete(ans);
    hx_stop(g_hx);

    /* failed clears keep rows, map status/durabilityUnknown, and allow retry with the next seq */
    static const struct {
        const char *mode;
        const char *err;
        int status;
        bool dur;
        const char *want;
    } cases[] = {
        {"io_failed", "POLICY_IO_FAILED: disk full (old file is intact)", 500, false,
         "POLICY_IO_FAILED: disk full (old file is intact)"},
        {"durability_unknown", "POLICY_IO_DURABILITY_UNKNOWN: dir fsync failed", 503, true,
         "POLICY_IO_DURABILITY_UNKNOWN: dir fsync failed"},
        {"other", "POLICY_IO_FAILED: other failure", 500, false, "POLICY_IO_FAILED: other failure"},
        {"nokind", "POLICY_IO_DURABILITY_UNKNOWN: legacy no kind", 503, true,
         "POLICY_IO_DURABILITY_UNKNOWN: legacy no kind"},
        {"nokind", "POLICY_IO_FAILED: legacy no kind", 500, false, "POLICY_IO_FAILED: legacy no kind"},
    };
    for (size_t i = 0; i < sizeof cases / sizeof cases[0]; i++) {
        unsetenv("FAKE_STDIN_DIR");
        unsetenv("FAKE_EVENTS");
        unsetenv("FAKE_POLICY_CLEAR_MODE");
        unsetenv("FAKE_POLICY_CLEAR_ERROR");
        setenv("FIRC_DESYNC_POLICY", "1", 1);
        setenv("FAKE_POLICY_CLEAR_MODE", cases[i].mode, 1);
        setenv("FAKE_POLICY_CLEAR_ERROR", cases[i].err, 1);
        ASSERT(policy_start_live(ev) != NULL);
        ASSERT(wait_desync_keys("d", 1, 3000));
        snprintf(in, sizeof in, "%s/tunvless0", g_wake_dir);
        for (int attempt = 1; attempt <= 2; attempt++) {
            ans = NULL;
            ASSERT_EQ(cases[i].status, call_api("POST", "/api/v1/tunnels/d/desync/clear", NULL, &ans));
            char want[512];
            snprintf(want, sizeof want,
                     "{\"error\":\"%s\",\"field\":\"policy\",\"tunnel\":\"d\",\"durabilityUnknown\":%s}",
                     cases[i].want, cases[i].dur ? "true" : "false");
            ASSERT(same_json(ans, want));
            cJSON_Delete(ans);
            char seq[32];
            snprintf(seq, sizeof seq, "clear %d", attempt);
            ASSERT_EQ(1, lines_of(in, seq));
        }
        ans = NULL;
        ASSERT_EQ(200, call_api("GET", "/api/v1/tunnels/d/desync", NULL, &ans));
        ASSERT_EQ(1, cJSON_GetArraySize(at(ans, "keys")));
        ASSERT_STR_EQ("error", at(ans, "policyState")->valuestring);
        ASSERT_STR_EQ(cases[i].want, at(ans, "policyError")->valuestring);
        cJSON_Delete(ans);
        hx_stop(g_hx);
    }
    PASS();
}

/* catches: timeout/wrong seq/child exit claiming success or durabilityUnknown=false, stale seq
   completing the wrong request, or stuck pending blocking retries */
TEST policy_durable_clear_timeout_wrongseq_and_child_exit(void)
{
    static const struct {
        const char *mode;
        const char *want_sub;
        const char *want_err;
    } cases[] = {
        {"silent", "timed out", "POLICY_IO_DURABILITY_UNKNOWN: timed out waiting for the tunnel to confirm the clear"},
        {"wrongseq", "timed out", "POLICY_IO_DURABILITY_UNKNOWN: timed out waiting for the tunnel to confirm the clear"},
        {"exit", "exited before confirming",
         "POLICY_IO_DURABILITY_UNKNOWN: the tunnel exited before confirming the clear"},
    };
    for (size_t i = 0; i < sizeof cases / sizeof cases[0]; i++) {
        unsetenv("FAKE_STDIN_DIR");
        unsetenv("FAKE_EVENTS");
        unsetenv("FAKE_POLICY_CLEAR_MODE");
        unsetenv("FAKE_POLICY_CLEAR_ERROR");
        setenv("FIRC_DESYNC_POLICY", "1", 1);
        setenv("FAKE_POLICY_CLEAR_MODE", cases[i].mode, 1);
        ASSERT(policy_start_live(NULL) != NULL);
        on_loop(g_hx, api_set_clear_timeout);
        cJSON *ans = NULL;
        ASSERT_EQ(503, call_api("POST", "/api/v1/tunnels/d/desync/clear", NULL, &ans));
        char want[512];
        snprintf(want, sizeof want,
                 "{\"error\":\"%s\",\"field\":\"policy\",\"tunnel\":\"d\",\"durabilityUnknown\":true}",
                 cases[i].want_err);
        ASSERT(same_json(ans, want));
        cJSON_Delete(ans);
        ans = NULL;
        ASSERT_EQ(200, call_api("GET", "/api/v1/tunnels/d/desync", NULL, &ans));
        if (strcmp(cases[i].mode, "exit") != 0) {
            ASSERT_STR_EQ(cases[i].want_err, at(ans, "policyError")->valuestring);
        }
        cJSON_Delete(ans);
        hx_stop(g_hx);
    }
    PASS();
}

typedef struct {
    int status;
    char buf[4096];
} api_raw_res_t;

static void *api_raw_clear_thread(void *ud)
{
    api_raw_res_t *r = ud;
    int fd = send_request("POST", "/api/v1/tunnels/d/desync/clear", NULL, true);
    r->status = fd >= 0 ? read_answer(fd, r->buf, sizeof r->buf, 15) : -1;
    return NULL;
}

/* catches: concurrent clears both pending, client disconnect leaving a stuck pending clear,
   or deferred responses completed twice */
TEST policy_durable_clear_concurrent_busy_and_client_close(void)
{
    setenv("FIRC_DESYNC_POLICY", "1", 1);
    setenv("FAKE_POLICY_CLEAR_MODE", "ok", 1);
    setenv("FAKE_POLICY_CLEAR_DELAY", "0.4", 1);
    ASSERT(policy_start_live(NULL) != NULL);
    cJSON *ans = NULL;
    api_raw_res_t raw;
    memset(&raw, 0, sizeof raw);
    pthread_t th;
    ASSERT_EQ(0, pthread_create(&th, NULL, api_raw_clear_thread, &raw));
    sleep_ms(80);
    ASSERT_EQ(503, call_api("POST", "/api/v1/tunnels/d/desync/clear", NULL, &ans));
    ASSERT(same_json(ans, "{\"error\":\"a clear is already in progress for this tunnel\",\"field\":\"policy\","
                          "\"tunnel\":\"d\",\"durabilityUnknown\":false}"));
    cJSON_Delete(ans);
    pthread_join(th, NULL);
    ASSERT_EQ(204, raw.status);
    /* client closes while a clear is pending: pending is cancelled so a new clear is accepted */
    int fd = send_request("POST", "/api/v1/tunnels/d/desync/clear", NULL, true);
    ASSERT(fd >= 0);
    close(fd);
    sleep_ms(80);
    ans = NULL;
    ASSERT_EQ(204, call_api("POST", "/api/v1/tunnels/d/desync/clear", NULL, &ans));
    ASSERT(ans == NULL);
    PASS();
}

/* catches: API-level stopped policy clear not writing the canonical TOMBSTONE, wrong status/body
   or durabilityUnknown on faults, or retry not working */
TEST policy_durable_clear_stopped_tombstone_and_faults(void)
{
    setenv("FIRC_DESYNC_POLICY", "1", 1);
    hx_t *h = hx_start("tunnels:\n  - id: d\n    device: tunvless0\n    enable: false\n    desync: true\n", 0);
    ASSERT(h != NULL);
    mkdir(h->cache, 0700);
    setenv("FIRC_TUNNELS_CACHE_DIR", h->cache, 1);
    char mem[192], pol[192];
    snprintf(mem, sizeof mem, "%s/d.desync", h->cache);
    snprintf(pol, sizeof pol, "%s/d.policy", h->cache);
    write_file(mem, "DSYM-LEGACY");
    /* A corrupt existing .policy is replaced by the canonical tombstone without parsing/import. */
    api_put_bytes(pol, "GARBAGE-NOT-A-POLICY", 20);
    uint8_t tomb[FIRC_POLICY_TOMBSTONE_FILE_SIZE];
    ASSERT_EQ(FIRC_POLICY_TOMBSTONE_FILE_SIZE, firc_policy_tombstone_encode(tomb));
    uint8_t got[128];
    size_t got_len = 0;
    cJSON *ans = NULL;
    ASSERT_EQ(204, call_api("POST", "/api/v1/tunnels/d/desync/clear", NULL, &ans));
    ASSERT(ans == NULL);
    ASSERT(api_file_bytes(pol, got, sizeof got, &got_len));
    ASSERT_EQ(FIRC_POLICY_TOMBSTONE_FILE_SIZE, got_len);
    ASSERT_EQ(0, memcmp(tomb, got, FIRC_POLICY_TOMBSTONE_FILE_SIZE));
    char membuf[64];
    slurp(mem, membuf, sizeof membuf);
    ASSERT_STR_EQ("DSYM-LEGACY", membuf);
    /* retry is idempotent */
    ASSERT_EQ(204, call_api("POST", "/api/v1/tunnels/d/desync/clear", NULL, &ans));
    ASSERT(ans == NULL);

    /* pre-rename failure: 500 {error,field,tunnel,durabilityUnknown:false}, old file intact */
    api_put_bytes(pol, "OLD-POLICY", 10);
    memset(&g_api_flt, 0, sizeof g_api_flt);
    g_api_flt.fail_write = 1;
    g_api_fs = (firc_policy_fs_t){.ud = &g_api_flt, .open = api_pfs_open, .write = api_pfs_write,
                                   .fsync = api_pfs_fsync, .close = api_pfs_close, .rename = api_pfs_rename,
                                   .unlink = api_pfs_unlink};
    g_api_fs_on = true;
    on_loop(h, api_set_policy_fs);
    ans = NULL;
    ASSERT_EQ(500, call_api("POST", "/api/v1/tunnels/d/desync/clear", NULL, &ans));
    ASSERT(same_json(ans, "{\"error\":\"POLICY_IO_FAILED: temp write failed (errno=28)\",\"field\":\"policy\","
                          "\"tunnel\":\"d\",\"durabilityUnknown\":false}"));
    cJSON_Delete(ans);
    ASSERT(api_file_bytes(pol, got, sizeof got, &got_len));
    ASSERT_EQ(10u, got_len);
    ASSERT_EQ(0, memcmp("OLD-POLICY", got, 10));

    /* post-rename dir fsync failure: 503 durabilityUnknown=true, new tombstone already visible */
    memset(&g_api_flt, 0, sizeof g_api_flt);
    g_api_flt.fail_fsync_call = 2;
    ans = NULL;
    ASSERT_EQ(503, call_api("POST", "/api/v1/tunnels/d/desync/clear", NULL, &ans));
    ASSERT(same_json(ans, "{\"error\":\"POLICY_IO_DURABILITY_UNKNOWN: renamed, but dir fsync failed "
                          "(durability unknown) (errno=5)\",\"field\":\"policy\",\"tunnel\":\"d\","
                          "\"durabilityUnknown\":true}"));
    cJSON_Delete(ans);
    ASSERT(api_file_bytes(pol, got, sizeof got, &got_len));
    ASSERT_EQ(FIRC_POLICY_TOMBSTONE_FILE_SIZE, got_len);
    ASSERT_EQ(0, memcmp(tomb, got, FIRC_POLICY_TOMBSTONE_FILE_SIZE));
    /* retry with real syscalls succeeds */
    g_api_fs_on = false;
    on_loop(h, api_set_policy_fs);
    ans = NULL;
    ASSERT_EQ(204, call_api("POST", "/api/v1/tunnels/d/desync/clear", NULL, &ans));
    ASSERT(ans == NULL);
    PASS();
}

/* catches: legacy default stopped clear touching .policy or policy switch leaking into legacy */
TEST legacy_stopped_clear_removes_only_desync_file(void)
{
    hx_t *h = hx_start("tunnels:\n  - id: d\n    device: tunvless0\n    enable: false\n    desync: true\n", 0);
    ASSERT(h != NULL);
    mkdir(h->cache, 0700);
    setenv("FIRC_TUNNELS_CACHE_DIR", h->cache, 1);
    char mem[192], pol[192];
    snprintf(mem, sizeof mem, "%s/d.desync", h->cache);
    snprintf(pol, sizeof pol, "%s/d.policy", h->cache);
    write_file(mem, "DSYM");
    write_file(pol, "POLICY-MARKER");
    cJSON *ans = NULL;
    ASSERT_EQ(204, call_api("POST", "/api/v1/tunnels/d/desync/clear", NULL, &ans));
    ASSERT(ans == NULL);
    ASSERT_EQ(-1, access(mem, F_OK));
    char buf[64];
    slurp(pol, buf, sizeof buf);
    ASSERT_STR_EQ("POLICY-MARKER", buf);
    PASS();
}

SUITE(tunnels_api)
{
    GREATEST_SET_TEARDOWN_CB(teardown, NULL);
    RUN_TEST(get_answers_every_tunnel_in_the_agreed_shape);
    RUN_TEST(put_saves_0600_applies_and_names_the_restarted);
    RUN_TEST(a_refused_put_names_tunnel_and_field_and_keeps_the_file);
    RUN_TEST(preview_follows_the_draft_from_cached_bodies_without_links);
    RUN_TEST(preview_with_a_changed_uplink_shows_the_saved_nodes);
    RUN_TEST(preview_of_a_disabled_tunnel_shows_its_held_nodes);
    RUN_TEST(preview_lists_a_bracketed_ipv6_link_as_usable);
    RUN_TEST(a_saved_reversed_order_previews_every_node_once_in_that_order);
    RUN_TEST(a_put_with_stale_keys_writes_them_pruned);
    RUN_TEST(state_lists_every_tunnel_with_its_nodes_groups_and_subscriptions);
    RUN_TEST(a_node_down_shows_as_down_with_its_since);
    RUN_TEST(only_an_active_v6_node_carries_v6_true);
    RUN_TEST(each_node_row_carries_its_last_check);
    RUN_TEST(a_later_active_event_without_v6_clears_the_tag);
    RUN_TEST(rates_are_the_counter_difference_over_the_time_between_polls);
    RUN_TEST(redirected_bytes_add_to_the_sysfs_rates);
    RUN_TEST(refresh_and_restart_answer_202_or_404);
    RUN_TEST(probe_answers_per_node_key_without_links);
    RUN_TEST(a_probe_carries_the_tunnels_fingerprint);
    RUN_TEST(a_probe_measures_nodes_past_the_node_cap);
    RUN_TEST(a_running_probe_shows_the_rows_it_has);
    RUN_TEST(a_probe_of_chosen_keys_checks_only_those);
    RUN_TEST(a_saved_probe_clears_down_only_for_the_nodes_that_answered);
    RUN_TEST(a_saved_probe_wakes_the_child_with_the_answered_links);
    RUN_TEST(a_second_probe_is_refused_while_one_runs);
    RUN_TEST(a_probe_through_an_uplink_needs_the_saved_mark);
    RUN_TEST(the_routes_need_a_session);
    RUN_TEST(wrong_json_types_are_refused_with_their_field);
    RUN_TEST(a_get_answer_put_back_reads_the_same);
    RUN_TEST(a_bad_description_is_refused_with_its_field);
    RUN_TEST(a_description_edit_is_saved_and_restarts_nothing);
    RUN_TEST(kernel_tcp_must_be_a_bool);
    RUN_TEST(get_put_get_keeps_kernel_tcp);
    RUN_TEST(put_failback_round_trips_and_must_be_a_bool);
    RUN_TEST(put_desync_tunnel_roundtrips);
    RUN_TEST(put_desync_fallback_roundtrips);
    RUN_TEST(put_deleting_a_fallback_target_400_names_both);
    RUN_TEST(put_disabling_a_fallback_target_200);
    RUN_TEST(put_desync_with_sources_400);
    RUN_TEST(probe_on_desync_409);
    RUN_TEST(speedtest_on_desync_409);
    RUN_TEST(refresh_on_desync_409);
    RUN_TEST(preview_on_desync_409);
    RUN_TEST(desync_snapshot_200);
    RUN_TEST(desync_snapshot_groups);
    RUN_TEST(snapshot_carries_proto_and_closed);
    RUN_TEST(desync_snapshot_reports_via_rows);
    RUN_TEST(state_reports_fallback_target_and_up);
    RUN_TEST(desync_snapshot_empty_when_not_live);
    RUN_TEST(desync_snapshot_404);
    RUN_TEST(desync_snapshot_409_nodes_tunnel);
    RUN_TEST(clear_route_204_sends_clear);
    RUN_TEST(clear_route_without_a_process_removes_the_file);
    RUN_TEST(clear_route_503_while_starting);
    RUN_TEST(clear_route_500_when_the_file_cannot_be_removed);
    RUN_TEST(clear_route_500_when_the_tunnel_cannot_read_it);
    RUN_TEST(clear_route_404_and_409);
    RUN_TEST(state_has_desync_keys);
    RUN_TEST(state_nodes_tunnel_has_no_desync_keys);
    RUN_TEST(put_fingerprint_round_trips);
    RUN_TEST(put_fingerprint_safari_is_400);
    RUN_TEST(state_reports_tcp_port);
    RUN_TEST(tcp_skipped_lists_kernel_names_for_a_tunnel_with_a_port);
    RUN_TEST(tcp_off_names_the_reason_for_a_tunnel_with_a_port);
    RUN_TEST(tcp_off_kernel_reaches_a_tunnel_whose_kernel_lacks_redirect);
    RUN_TEST(the_default_headers_route_lists_the_set);
    RUN_TEST(a_subscriptions_headers_go_through_get_and_put);
    RUN_TEST(a_bad_header_is_refused_with_its_field);
    RUN_TEST(a_subscription_with_own_headers_reads_its_state_and_cache_under_its_signature);
    RUN_TEST(put_inbound_round_trips);
    RUN_TEST(put_inbound_not_in_link_refused);
    RUN_TEST(put_inbound_on_wan_refused);
    RUN_TEST(save_and_runtime_agree_on_a_wan_listen);
    RUN_TEST(put_inbound_moved_from_a_disabled_tunnel_is_probed);
    RUN_TEST(put_inbound_on_web_port_refused);
    RUN_TEST(put_inbound_on_dns_ports_refused);
    RUN_TEST(put_inbound_user_with_colon_refused);
    RUN_TEST(put_inbound_on_busy_port_refused);
    RUN_TEST(put_same_inbound_again_is_not_busy);
    RUN_TEST(put_inbound_moved_to_another_tunnel_is_not_busy);
    RUN_TEST(put_inbound_of_a_disabled_tunnel_is_not_probed);
    RUN_TEST(state_has_inbounds);
    RUN_TEST(inbound_rates_are_the_byte_difference_over_the_time_between_polls);
    RUN_TEST(router_only_for_opkg);
    RUN_TEST(router_policies_are_echoed_shown_and_refused_off_opkg);
    RUN_TEST(speedtest_without_iperf3_is_refused_as_such);
    RUN_TEST(speedtest_result_shows_on_its_node_row_until_the_node_changes);
    RUN_TEST(speedtest_refuses_nodes_the_tunnel_does_not_use);
    RUN_TEST(speedtest_with_an_over_long_key_is_a_bad_request);
    RUN_TEST(speedtest_runs_one_at_a_time_and_cancels);
    RUN_TEST(manual_tunnel_api_roundtrip_state_desync_and_clear);
    RUN_TEST(manual_put_validation_errors_are_exact);
    RUN_TEST(manual_startup_missing_catalog_get_state_and_desync);
    RUN_TEST(manual_desync_strategy_info_is_static_for_d2);
    RUN_TEST(state_apply_states_pending_applied_off_real);
    RUN_TEST(state_saved_not_applied_old_process_and_overlap_seams);
    RUN_TEST(state_saved_set_with_a_new_tunnel_after_refused_apply);
    RUN_TEST(desync_snapshot_auto_with_snapshot_enriches_d1_rows);
    RUN_TEST(x04_desync_row_serializer_d1_and_d2_forms);
    RUN_TEST(clear_route_maps_guard_inval_to_manual_409);
    RUN_TEST(x04_policy_rows_and_policy_fields_on_state_and_desync);
    RUN_TEST(policy_state_error_fields_on_state_and_desync);
    RUN_TEST(policy_durable_clear_running_success_and_errors);
    RUN_TEST(policy_durable_clear_timeout_wrongseq_and_child_exit);
    RUN_TEST(policy_durable_clear_concurrent_busy_and_client_close);
    RUN_TEST(policy_durable_clear_stopped_tombstone_and_faults);
    RUN_TEST(legacy_stopped_clear_removes_only_desync_file);
}

GREATEST_MAIN_DEFS();

int main(int argc, char **argv)
{
    signal(SIGPIPE, SIG_IGN);
    GREATEST_MAIN_BEGIN();
    firc_log_set_output_floor(FIRC_LOG_ERROR);
    setenv("FAKE_MODE", "ok", 1);
    firc_sub_fetch_global_init();
    RUN_SUITE(tunnels_api);
    firc_sub_fetch_global_cleanup();
    GREATEST_MAIN_END();
}
