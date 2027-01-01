#define _GNU_SOURCE /* NOLINT(bugprone-reserved-identifier) */
#include "greatest.h"
#include "tmpdirs.h"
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
#include "firc/rtnl.h"
#include "firc/sub_fetch.h"
#include "firc/subhdr.h"
#include "firc/tunnels.h"
#include "firc/tunnels_api.h"
#include "firc/tunrun.h"
#include "firc/utf8.h"
#include "firc/tunsubs.h"
#include "firc/version.h"

#include "../../../tunvless/tests/sub-pq-samples.h"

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

static const bool k_traffic_disk = true;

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
    char traffic[128];
    char traffic_ram[128];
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
} hx_t;

static hx_t *g_hx;
static const char *g_wan_name;
static bool g_with_pipeline;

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
    firc_tunrun_set_traffic(h->run, h->traffic, h->traffic_ram, &k_traffic_disk, h->sysfs);
    h->subs = firc_tunsubs_new(h->loop, h->cache, firc_tunrun_bodies_changed, h->run);
    firc_subhdr_set_t defaults;
    firc_subhdr_defaults("6e58d9776d738a31", "5.01.C.6.0-1", "Ultra (KN-1810)", &defaults);
    firc_tunsubs_set_defaults(h->subs, &defaults);
    firc_tunrun_set_subs(h->run, h->subs);
    h->ctx.run = h->run;
    h->ctx.subs = h->subs;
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
        return NULL;
    }
    snprintf(h->path, sizeof h->path, "%s/tunnels.yaml", h->dir);
    snprintf(h->cache, sizeof h->cache, "%s/cache", h->dir);
    snprintf(h->sysfs, sizeof h->sysfs, "%s/net", h->dir);
    mkdir(h->sysfs, 0700);
    snprintf(h->traffic, sizeof h->traffic, "%s/traffic", h->dir);
    snprintf(h->traffic_ram, sizeof h->traffic_ram, "%s/traffic.ram", h->dir);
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
    if (h->kernel == NULL || firc_loop_create(&h->loop) != FIRC_OK) {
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
    pthread_create(&h->sub_thread, NULL, loop_main, h->sub_loop);
    pthread_create(&h->thread, NULL, loop_main, h->loop);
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
    hx_stop(g_hx);
    g_wan_name = NULL;
    g_with_pipeline = false;
    unsetenv("FAKE_AFTER");
    unsetenv("FAKE_STDIN_DIR");
    unsetenv("FAKE_FIRST_EVENTS");
    unsetenv("FAKE_SLEEP");
    g_sub_body = SUB_BODY;
    if (g_wake_dir[0] != 0) {
        g_wake_dir[0] = 0;
    }
    setenv("FAKE_MODE", "ok", 1);
    unsetenv("FAKE_EVENTS");
    unsetenv("FAKE_ASK_1");
    unsetenv("FAKE_ASK_2");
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
                     "\"active\":2,\"by\":\"site\",\"interval\":30,\"silence\":10,\"failback\":true,"
                     "\"select\":\"order\",\"interrupt\":\"dead\",\"checkUrls\":[],\"checkStatus\":\"\",\"selectedCheckInterval\":0,\"tolerance\":50,\"desync\":false,"
                     "\"advanced\":{\"timeout\":5,\"insecure\":true,\"ca\":\"/etc/ca.pem\",\"fingerprint\":\"\",\"kernelTcp\":false}},"
                     "{\"id\":\"b\",\"device\":\"tunvless1\",\"description\":\"\",\"enable\":false,\"routerPolicies\":false,"
                     "\"uplink\":{\"kind\":\"iface\",\"ref\":\"eth9\"},\"sources\":[],"
                     "\"filter\":\"\",\"filterNot\":\"\",\"order\":[],\"exclude\":[],\"inbounds\":[],"
                     "\"active\":1,\"by\":\"connection\",\"interval\":60,\"silence\":20,\"failback\":true,"
                     "\"select\":\"order\",\"interrupt\":\"dead\",\"checkUrls\":[],\"checkStatus\":\"\",\"selectedCheckInterval\":0,\"tolerance\":50,\"desync\":false,"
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
                     "\"overCap\":false,\"skipReason\":\"\",\"info\":{\"host\":\"c.example.invalid\",\"port\":443,\"proto\":\"vless\",\"transport\":\"tcp\",\"security\":\"none\"}},"
                     "{\"key\":\"0000000b:A\",\"name\":\"A\",\"source\":\"P\",\"isNew\":true,\"excluded\":false,"
                     "\"overCap\":false,\"skipReason\":\"\",\"info\":{\"host\":\"a.example.invalid\",\"port\":443,\"proto\":\"vless\",\"transport\":\"tcp\",\"security\":\"none\"}},"
                     "{\"key\":\"0000000b:B\",\"name\":\"B\",\"source\":\"P\",\"isNew\":true,\"excluded\":true,"
                     "\"overCap\":false,\"skipReason\":\"\",\"info\":{\"host\":\"b.example.invalid\",\"port\":443,\"proto\":\"vless\",\"transport\":\"tcp\",\"security\":\"none\"}}],"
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
    "\"overCap\":false,\"skipReason\":\"\",\"info\":{\"host\":\"a.example.invalid\",\"port\":443,\"proto\":\"vless\",\"transport\":\"tcp\",\"security\":\"none\"}},"                                         \
    "{\"key\":\"0000000b:B\",\"name\":\"B\",\"source\":\"P\",\"isNew\":true,\"excluded\":false,"         \
    "\"overCap\":false,\"skipReason\":\"\",\"info\":{\"host\":\"b.example.invalid\",\"port\":443,\"proto\":\"vless\",\"transport\":\"tcp\",\"security\":\"none\"}},"                                         \
    "{\"key\":\"0000000b:C\",\"name\":\"C\",\"source\":\"P\",\"isNew\":true,\"excluded\":false,"         \
    "\"overCap\":false,\"skipReason\":\"\",\"info\":{\"host\":\"c.example.invalid\",\"port\":443,\"proto\":\"vless\",\"transport\":\"tcp\",\"security\":\"none\"}},"                                         \
    "{\"key\":\"0000000b:D\",\"name\":\"D\",\"source\":\"P\",\"isNew\":true,\"excluded\":false,"         \
    "\"overCap\":false,\"skipReason\":\"\",\"info\":{\"host\":\"d.example.invalid\",\"port\":443,\"proto\":\"vless\",\"transport\":\"tcp\",\"security\":\"none\"}}],"                                        \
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
                     "\"excluded\":false,\"overCap\":false,\"skipReason\":\"\",\"info\":{\"host\":\"2001:db8::7\",\"port\":8443,\"proto\":\"vless\",\"transport\":\"tcp\",\"security\":\"none\"}}],"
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

#define ROW_OF(k, h) \
    "{\"key\":\"0000000b:" k "\",\"name\":\"" k "\",\"source\":\"P\",\"isNew\":false,\"excluded\":false," \
    "\"overCap\":false,\"skipReason\":\"\",\"info\":{\"host\":\"" h ".example.invalid\",\"port\":443," \
    "\"proto\":\"vless\",\"transport\":\"tcp\",\"security\":\"none\"}}"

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
    ASSERT(same_json(ans, "{\"nodes\":[" ROW_OF("D", "d") "," ROW_OF("C", "c") "," ROW_OF("B", "b") "," ROW_OF("A", "a") "],"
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

#define SECRET_ECH "AEX%2BDQBBNwAgACANG785NbYxf2vAoHiUugO7PDLchnWNz2f%2B95epg2DJewAEAAEAAQASY2xvdWRmbGFyZS1lY2guY29tAAA%3D"
#define SECRET_UUID "5ec0da7a-5ec0-4000-8000-00005ec0da7a"
#define SECRET_PBK "5ecPBK5ecPBK5ecPBK5ecPBK5ecPBK5ecPBK5ecPBKA"
#define SECRET_PCS "5ec55ec55ec55ec55ec55ec55ec55ec55ec55ec55ec55ec55ec55ec55ec55ec5"
#define SECRET_PKS "5ec65ec65ec65ec65ec65ec65ec65ec65ec65ec65ec65ec65ec65ec65ec65ec6"

static char g_secret_body[16384];

static const cJSON *row_named(const cJSON *ans, const char *name)
{
    const cJSON *r = NULL;
    cJSON_ArrayForEach(r, at(ans, "nodes"))
    {
        if (cJSON_IsString(at(r, "name")) && strcmp(at(r, "name")->valuestring, name) == 0) {
            return r;
        }
    }
    return NULL;
}

TEST preview_info_names_the_node_and_never_a_secret(void)
{
    snprintf(g_secret_body, sizeof g_secret_body,
             "vless://" SECRET_UUID "@r.example.invalid:443?type=xhttp&mode=packet-up&path=%%2Fxp&security=reality"
             "&sni=r.sni.example&fp=chrome&pbk=" SECRET_PBK "&sid=5ec1d05ec1d0&pqv=%s#R\n"
             "vless://" SECRET_UUID "@t.example.invalid:8443?type=ws&path=%%2Fws&host=cdn.example&security=tls"
             "&sni=t.sni.example&fp=firefox&pcs=" SECRET_PCS "&ech=%s"
             "&headers=X-Sec%%3A%%205ecHDR0value%%0A&allowInsecure=1#T\n"
             "vless://" SECRET_UUID "@g.example.invalid:443?type=grpc&serviceName=gsvc&security=tls&sni=g.sni.example"
             "&pks=" SECRET_PKS "&encryption=%s#G\n"
             "vless://" SECRET_UUID "@m.example.invalid:443?type=tcp&security=tls&sni=m.sni.example"
             "&flow=xtls-rprx-vision&encryption=%s"
             "&fm={\"tcp\":[{\"type\":\"fragment\",\"settings\":{\"packets\":\"tlshello\",\"length\":\"10-20\"}},"
             "{\"type\":\"tsudoku\",\"settings\":{\"password\":\"5ec70000-0000-4000-8000-000000000001\"}}]}#M\n"
             "hysteria2://5ecHY2pass@h.example.invalid:443,20000-20002/?sni=hs.example&obfs=salamander"
             "&obfs-password=5ecOBFSpw#H\n"
             "vless://" SECRET_UUID "@s.example.invalid:443?security=none&headerType=http#S\n",
             PQV_KEY, SECRET_ECH, ENC_X25519, ENC_MLKEM);
    g_sub_body = g_secret_body;
    ASSERT(hx_start(SUB_TUN, 0) != NULL);
    ASSERT(wait_for_cached(5000));
    cJSON *ans = NULL;
    ASSERT_EQ(200, call_api("POST", "/api/v1/tunnels/preview", SUB_DRAFT(""), &ans));
    ASSERT_EQ(6, cJSON_GetArraySize(at(ans, "nodes")));
    ASSERT(same_json(at(row_named(ans, "R"), "info"),
                     "{\"host\":\"r.example.invalid\",\"port\":443,\"proto\":\"vless\",\"transport\":\"xhttp\","
                     "\"mode\":\"packet-up\",\"path\":\"/xp\",\"security\":\"reality\",\"sni\":\"r.sni.example\","
                     "\"alpn\":\"h2\",\"fp\":\"chrome\"}"));
    ASSERT(same_json(at(row_named(ans, "T"), "info"),
                     "{\"host\":\"t.example.invalid\",\"port\":8443,\"proto\":\"vless\",\"transport\":\"ws\","
                     "\"path\":\"/ws\",\"hostHeader\":\"cdn.example\",\"security\":\"tls\",\"sni\":\"t.sni.example\","
                     "\"alpn\":\"http/1.1\",\"fp\":\"firefox\",\"insecure\":true}"));
    ASSERT(same_json(at(row_named(ans, "G"), "info"),
                     "{\"host\":\"g.example.invalid\",\"port\":443,\"proto\":\"vless\",\"transport\":\"grpc\","
                     "\"service\":\"gsvc\",\"security\":\"tls\",\"sni\":\"g.sni.example\",\"alpn\":\"h2\"}"));
    ASSERT(same_json(at(row_named(ans, "M"), "info"),
                     "{\"host\":\"m.example.invalid\",\"port\":443,\"proto\":\"vless\",\"transport\":\"tcp\","
                     "\"security\":\"tls\",\"sni\":\"m.sni.example\",\"flow\":\"xtls-rprx-vision\","
                     "\"obfs\":\"fragment, tsudoku\"}"));
    ASSERT(same_json(at(row_named(ans, "H"), "info"),
                     "{\"host\":\"h.example.invalid\",\"port\":443,\"proto\":\"hysteria2\",\"transport\":\"quic\","
                     "\"security\":\"tls\",\"sni\":\"hs.example\",\"alpn\":\"h3\",\"obfs\":\"salamander\","
                     "\"ports\":\"443,20000-20002\"}"));
    ASSERT(same_json(at(row_named(ans, "S"), "info"),
                     "{\"host\":\"s.example.invalid\",\"port\":443,\"proto\":\"vless\",\"transport\":\"tcp\","
                     "\"security\":\"none\"}"));
    ASSERT_STR_EQ("tcp headerType=http is not supported", at(row_named(ans, "S"), "skipReason")->valuestring);
    cJSON_Delete(ans);
    char pqv[41], enc_x[41], enc_m[41];
    snprintf(pqv, sizeof pqv, "%.40s", PQV_KEY);
    snprintf(enc_x, sizeof enc_x, "%.40s", ENC_X25519 + strlen(ENC_X25519) - 40);
    snprintf(enc_m, sizeof enc_m, "%.40s", ENC_MLKEM + 32);
    const char *const secrets[] = {"5ec0da7a", "5ecPBK",  "5ec1d05ec1d0", pqv,          enc_x,       enc_m,
                                   "mlkem768", "5ec55ec5", "5ec65ec6",    "DQBBNwAgACANG785", "5ecHDR0value",
                                   "5ecHY2pass", "5ecOBFSpw", "5ec70000"};
    for (size_t i = 0; i < sizeof secrets / sizeof *secrets; i++) {
        ASSERTm(secrets[i], strstr(g_raw, secrets[i]) == NULL);
    }
    PASS();
}

#define FIRST_TUNS                                                                                  \
    "tunnels:\n  - id: a\n    device: tunvless0\n    description: kept-0\n    sources:\n"            \
    "      - id: 0000000a\n        link: \"" LINK_A "\"\n"                                           \
    "      - id: 0000000b\n        link: \"" LINK_B "\"\n"                                           \
    "      - id: 0000000c\n        link: \"vless://" U "@c.example.invalid:443?security=none#C\"\n" \
    "      - id: 0000000d\n        link: \"vless://" U "@s.example.invalid:443?security=none&headerType=http#S\"\n" \
    "    order: [\"0000000c:C\"]\n    exclude: [\"0000000b:B\"]\n"                                    \
    "  - id: o\n    device: tunvless3\n    enable: false\n    sources:\n"                           \
    "      - id: 0000000a\n        link: \"" LINK_A "\"\n"                                           \
    "  - id: d\n    device: tunvless4\n    desync: true\n"                                          \
    "  - id: l\n    device: tunvless5\n    select: latency\n    sources:\n"                         \
    "      - id: 0000000a\n        link: \"" LINK_A "\"\n"

static int first_of(const char *id, const char *body, cJSON **ans)
{
    char path[128];
    snprintf(path, sizeof path, "/api/v1/tunnels/%s/nodes/first", id);
    return call_api("POST", path, body, ans);
}

static bool first_follows_nodes(const char *path, const char *host)
{
    static char buf[65536];
    slurp(path, buf, sizeof buf);
    const char *f = strstr(buf, "\nfirst\n");
    if (f == NULL) {
        return false;
    }
    const char *link = f + 7;
    const char *end = strchr(link, '\n');
    if (end == NULL || end[1] != '\n') {
        return false;
    }
    char line[512];
    snprintf(line, sizeof line, "%.*s", (int)(end - link), link);
    if (strstr(line, host) == NULL) {
        return false;
    }
    const char *n = NULL;
    for (const char *p = strstr(buf, "nodes\n"); p != NULL && p < f; p = strstr(p + 1, "\nnodes\n")) {
        n = p;
    }
    if (n == NULL) {
        return false;
    }
    const char *head = strchr(n, '\n') + 1;
    return strncmp(head, line, strlen(line)) == 0 && head[strlen(line)] == '\n';
}

TEST first_puts_the_key_first_and_tells_the_child(void)
{
    snprintf(g_wake_dir, sizeof g_wake_dir, "/tmp/firc_tunfirst_XXXXXX");
    ASSERT(tmpdirs_make(g_wake_dir) != NULL);
    setenv("FAKE_STDIN_DIR", g_wake_dir, 1);
    ASSERT(hx_start(FIRST_TUNS, 0) != NULL);
    ASSERT(wait_for_status("a", "up", 3000));
    char in[128];
    snprintf(in, sizeof in, "%s/tunvless0", g_wake_dir);
    cJSON *ans = NULL;
    ASSERT_EQ(200, first_of("a", "{\"key\":\"0000000a:A\"}", &ans));
    ASSERT(same_json(at(ans, "order"), "[\"0000000a:A\",\"0000000c:C\",\"0000000b:B\",\"0000000d:S\"]"));
    ASSERT(cJSON_IsTrue(at(ans, "active")));
    ASSERT_EQ(2, cJSON_GetArraySize(ans));
    cJSON_Delete(ans);
    sleep_ms(300);
    ASSERT(first_follows_nodes(in, "@a.example.invalid"));
    ASSERT_EQ(1, lines_of(in, "first"));
    ASSERT_EQ(200, first_of("a", "{\"key\":\"0000000c:C\"}", &ans));
    ASSERT(same_json(at(ans, "order"), "[\"0000000c:C\",\"0000000a:A\",\"0000000b:B\",\"0000000d:S\"]"));
    ASSERT(cJSON_IsFalse(at(ans, "active")));
    cJSON_Delete(ans);
    sleep_ms(300);
    ASSERT_EQ(2, lines_of(in, "first"));
    char file[8192];
    slurp(g_hx->path, file, sizeof file);
    const char *c = strstr(file, "0000000c:C");
    const char *a = c != NULL ? strstr(c, "0000000a:A") : NULL;
    ASSERT(a != NULL && strstr(a, "0000000b:B") != NULL);
    ASSERT(strstr(file, "kept-0") != NULL);
    cJSON *got = NULL;
    ASSERT_EQ(200, call_api("GET", "/api/v1/tunnels", NULL, &got));
    ASSERT(same_json(at(tunnel_named(got, "a"), "order"),
                     "[\"0000000c:C\",\"0000000a:A\",\"0000000b:B\",\"0000000d:S\"]"));
    cJSON_Delete(got);
    PASS();
}

TEST first_refuses_with_a_code_and_changes_nothing(void)
{
    snprintf(g_wake_dir, sizeof g_wake_dir, "/tmp/firc_tunfirst_XXXXXX");
    ASSERT(tmpdirs_make(g_wake_dir) != NULL);
    setenv("FAKE_STDIN_DIR", g_wake_dir, 1);
    ASSERT(hx_start(FIRST_TUNS, 0) != NULL);
    ASSERT(wait_for_status("a", "up", 3000));
    char before[8192], after[8192];
    slurp(g_hx->path, before, sizeof before);
    static const char *const cases[][3] = {
        {"a", "{\"key\":\"0000000a:Z\"}", "unknown"},  {"a", "{\"key\":\"0000000b:B\"}", "excluded"},
        {"a", "{\"key\":\"0000000d:S\"}", "skipped"},  {"o", "{\"key\":\"0000000a:A\"}", "off"},
        {"d", "{\"key\":\"0000000a:A\"}", "desync"},   {"l", "{\"key\":\"0000000a:A\"}", "latency"},
    };
    for (size_t i = 0; i < sizeof cases / sizeof cases[0]; i++) {
        cJSON *ans = NULL;
        ASSERT_EQm(cases[i][2], 400, first_of(cases[i][0], cases[i][1], &ans));
        ASSERT_STR_EQm(cases[i][2], cases[i][2], at(ans, "code")->valuestring);
        ASSERTm(cases[i][2], cJSON_IsString(at(ans, "error")));
        cJSON_Delete(ans);
    }
    cJSON *ans = NULL;
    ASSERT_EQ(400, first_of("a", "{\"key\":\"0000000d:S\"}", &ans));
    ASSERT(same_json(ans, "{\"error\":\"tcp headerType=http is not supported\",\"code\":\"skipped\"}"));
    cJSON_Delete(ans);
    ASSERT_EQ(400, first_of("a", "{\"key\":7}", &ans));
    ASSERT(same_json(ans, "{\"error\":\"must be a node key\",\"field\":\"key\",\"tunnel\":\"a\"}"));
    cJSON_Delete(ans);
    ASSERT_EQ(404, first_of("nope", "{\"key\":\"0000000a:A\"}", NULL));
    slurp(g_hx->path, after, sizeof after);
    ASSERT_STR_EQ(before, after);
    sleep_ms(300);
    char in[128];
    snprintf(in, sizeof in, "%s/tunvless0", g_wake_dir);
    ASSERT_EQ(0, lines_of(in, "first"));
    PASS();
}

#define FIRST_CHECK(why, extra)                                                                     \
    "{\"type\":\"check\",\"node\":\"C\",\"ok\":false,\"handshake_ms\":-1,\"first_byte_ms\":-1,"          \
    "\"why\":\"" why "\"" extra "}"

static const cJSON *node_of(const cJSON *state, const char *id, const char *key)
{
    const cJSON *n = NULL;
    cJSON_ArrayForEach(n, at(tunnel_named(state, id), "nodes"))
    {
        if (strcmp(at(n, "key")->valuestring, key) == 0) {
            return n;
        }
    }
    return NULL;
}

TEST the_hand_result_outlives_later_checks_until_a_new_choice(void)
{
    setenv("FAKE_FIRST_EVENTS",
           FIRST_CHECK("routine", "") "\n" FIRST_CHECK("refused", ",\"hand\":true") "\n"
           "{\"type\":\"check\",\"node\":\"C\",\"ok\":true,\"handshake_ms\":5,\"first_byte_ms\":7}",
           1);
    ASSERT(hx_start(FIRST_TUNS, 0) != NULL);
    ASSERT(wait_for_status("a", "up", 3000));
    ASSERT_EQ(200, first_of("a", "{\"key\":\"0000000c:C\"}", NULL));
    bool seen = false;
    for (int i = 0; i < 50 && !seen; i++) {
        sleep_ms(50);
        cJSON *st = NULL;
        call_api("GET", "/api/v1/tunnels/state", NULL, &st);
        const cJSON *c = at(node_of(st, "a", "0000000c:C"), "check");
        seen = c != NULL && cJSON_IsTrue(at(c, "ok"));
        cJSON_Delete(st);
    }
    ASSERT(seen);
    cJSON *st = NULL;
    ASSERT_EQ(200, call_api("GET", "/api/v1/tunnels/state", NULL, &st));
    const cJSON *h = at(node_of(st, "a", "0000000c:C"), "hand");
    ASSERT(h != NULL);
    ASSERT(cJSON_IsFalse(at(h, "ok")));
    ASSERT_STR_EQ("refused", at(h, "why")->valuestring);
    ASSERT(at(at(node_of(st, "a", "0000000c:C"), "check"), "hand") == NULL);
    ASSERT(node_of(st, "a", "0000000a:A") != NULL);
    ASSERT(at(node_of(st, "a", "0000000a:A"), "hand") == NULL);
    cJSON_Delete(st);
    ASSERT_EQ(200, first_of("a", "{\"key\":\"0000000c:C\"}", NULL));
    ASSERT_EQ(200, call_api("GET", "/api/v1/tunnels/state", NULL, &st));
    ASSERT(at(node_of(st, "a", "0000000c:C"), "hand") == NULL);
    ASSERT(cJSON_IsTrue(at(at(node_of(st, "a", "0000000c:C"), "check"), "ok")));
    cJSON_Delete(st);
    PASS();
}

TEST a_choice_waiting_for_ready_is_dropped_when_another_node_goes_first(void)
{
    snprintf(g_wake_dir, sizeof g_wake_dir, "/tmp/firc_tunfirst_XXXXXX");
    ASSERT(tmpdirs_make(g_wake_dir) != NULL);
    setenv("FAKE_STDIN_DIR", g_wake_dir, 1);
    setenv("FAKE_MODE", "nodes", 1);
    setenv("FAKE_SLEEP", "1", 1);
    ASSERT(hx_start(FIRST_TUNS, 0) != NULL);
    char in[128];
    snprintf(in, sizeof in, "%s/tunvless0", g_wake_dir);
    int code = 409;
    for (int i = 0; i < 40 && code == 409; i++) {
        code = first_of("a", "{\"key\":\"0000000c:C\"}", NULL);
        sleep_ms(code == 409 ? 20 : 0);
    }
    ASSERT_EQ(200, code);
    cJSON *got = NULL;
    ASSERT_EQ(200, call_api("GET", "/api/v1/tunnels", NULL, &got));
    cJSON *ta = (cJSON *)tunnel_named(got, "a");
    ASSERT(ta != NULL);
    cJSON_ReplaceItemInObjectCaseSensitive(ta, "order", cJSON_Parse("[\"0000000a:A\",\"0000000c:C\"]"));
    char *body = cJSON_PrintUnformatted(got);
    cJSON_Delete(got);
    int put = call_api("PUT", "/api/v1/tunnels", body, NULL);
    free(body);
    ASSERT_EQ(200, put);
    ASSERT(wait_for_status("a", "up", 4000));
    sleep_ms(300);
    ASSERT(lines_of(in, "vless://") > 0);
    ASSERT_EQ(0, lines_of(in, "first"));
    PASS();
}

TEST first_reaches_a_child_still_starting_once_it_is_ready(void)
{
    snprintf(g_wake_dir, sizeof g_wake_dir, "/tmp/firc_tunfirst_XXXXXX");
    ASSERT(tmpdirs_make(g_wake_dir) != NULL);
    setenv("FAKE_STDIN_DIR", g_wake_dir, 1);
    setenv("FAKE_MODE", "nodes", 1);
    setenv("FAKE_SLEEP", "1", 1);
    ASSERT(hx_start(FIRST_TUNS, 0) != NULL);
    char in[128];
    snprintf(in, sizeof in, "%s/tunvless0", g_wake_dir);
    int code = 409;
    cJSON *ans = NULL;
    for (int i = 0; i < 40 && code == 409; i++) {
        cJSON_Delete(ans);
        ans = NULL;
        code = first_of("a", "{\"key\":\"0000000c:C\"}", &ans);
        sleep_ms(code == 409 ? 20 : 0);
    }
    ASSERT_EQ(200, code);
    ASSERT(cJSON_IsFalse(at(ans, "active")));
    cJSON_Delete(ans);
    sleep_ms(200);
    ASSERT_EQ(0, lines_of(in, "first"));
    ASSERT(wait_for_status("a", "up", 3000));
    sleep_ms(300);
    ASSERT_EQ(1, lines_of(in, "first"));
    char got[4096];
    slurp(in, got, sizeof got);
    ASSERT_STR_EQ("vless://" U "@c.example.invalid:443?type=tcp&security=none#C\n"
                  "vless://" U "@a.example.invalid:443?type=tcp&security=none#A\n\n"
                  "first\nvless://" U "@c.example.invalid:443?type=tcp&security=none#C\n\n",
                  got);
    PASS();
}

TEST first_409_down_without_a_child_saves_nothing(void)
{
    setenv("FAKE_MODE", "crash", 1);
    ASSERT(hx_start("tunnels:\n  - id: u\n    device: tunvless6\n    sources:\n"
                    "      - id: 0000000a\n        link: \"" LINK_A "\"\n",
                    0) != NULL);
    sleep_ms(400);
    char before[8192], after[8192];
    slurp(g_hx->path, before, sizeof before);
    cJSON *ans = NULL;
    ASSERT_EQ(409, first_of("u", "{\"key\":\"0000000a:A\"}", &ans));
    ASSERT(same_json(ans, "{\"error\":\"the tunnel has no process to switch\",\"code\":\"down\"}"));
    cJSON_Delete(ans);
    slurp(g_hx->path, after, sizeof after);
    ASSERT_STR_EQ(before, after);
    PASS();
}

TEST first_keeps_saved_keys_without_rows_in_place(void)
{
    ASSERT(hx_start("tunnels:\n  - id: a\n    device: tunvless0\n    sources:\n"
                    "      - id: 0000000a\n        link: \"" LINK_A "\"\n"
                    "      - id: 0000000c\n        link: \"vless://" U "@c.example.invalid:443?security=none#C\"\n"
                    "      - id: 0000000e\n        subscription: { name: Q, url: \"http://127.0.0.1:1/q\" }\n"
                    "    order: [\"0000000c:C\", \"0000000e:X\"]\n",
                    0) != NULL);
    ASSERT(wait_for_status("a", "up", 3000));
    cJSON *ans = NULL;
    ASSERT_EQ(200, first_of("a", "{\"key\":\"0000000a:A\"}", &ans));
    ASSERT(same_json(at(ans, "order"), "[\"0000000a:A\",\"0000000c:C\",\"0000000e:X\"]"));
    cJSON_Delete(ans);
    ASSERT_EQ(200, first_of("a", "{\"key\":\"0000000c:C\"}", &ans));
    ASSERT(same_json(at(ans, "order"), "[\"0000000c:C\",\"0000000a:A\",\"0000000e:X\"]"));
    cJSON_Delete(ans);
    PASS();
}

static char g_many_body[32768];

TEST first_refuses_a_node_past_the_cap(void)
{
    size_t o = 0;
    for (int i = 0; i <= FIRC_TUN_MAX_NODES; i++) {
        o += (size_t)snprintf(g_many_body + o, sizeof g_many_body - o,
                              "vless://" U "@n%d.example.invalid:443?security=none#N%d\n", i, i);
    }
    g_sub_body = g_many_body;
    ASSERT(hx_start(SUB_TUN, 0) != NULL);
    ASSERT(wait_for_cached(5000));
    cJSON *ans = NULL;
    ASSERT_EQ(400, first_of("s", "{\"key\":\"0000000b:N256\"}", &ans));
    ASSERT(same_json(ans, "{\"error\":\"the node is past the node cap\",\"code\":\"full\"}"));
    cJSON_Delete(ans);
    ASSERT_EQ(200, first_of("s", "{\"key\":\"0000000b:N255\"}", &ans));
    ASSERT_STR_EQ("0000000b:N255", cJSON_GetArrayItem(at(ans, "order"), 0)->valuestring);
    ASSERT_STR_EQ("0000000b:N0", cJSON_GetArrayItem(at(ans, "order"), 1)->valuestring);
    ASSERT_EQ(FIRC_TUN_MAX_NODES + 1, cJSON_GetArraySize(at(ans, "order")));
    cJSON_Delete(ans);
    PASS();
}

TEST first_500_when_the_file_cannot_be_written(void)
{
    if (geteuid() == 0) {
        SKIPm("root can write a read-only directory");
    }
    snprintf(g_wake_dir, sizeof g_wake_dir, "/tmp/firc_tunfirst_XXXXXX");
    ASSERT(tmpdirs_make(g_wake_dir) != NULL);
    setenv("FAKE_STDIN_DIR", g_wake_dir, 1);
    ASSERT(hx_start(FIRST_TUNS, 0) != NULL);
    ASSERT(wait_for_status("a", "up", 3000));
    char before[8192], after[8192];
    slurp(g_hx->path, before, sizeof before);
    ASSERT_EQ(0, chmod(g_hx->dir, 0500));
    cJSON *ans = NULL;
    int code = first_of("a", "{\"key\":\"0000000a:A\"}", &ans);
    chmod(g_hx->dir, 0700);
    ASSERT_EQ(500, code);
    cJSON_Delete(ans);
    slurp(g_hx->path, after, sizeof after);
    ASSERT_STR_EQ(before, after);
    cJSON *got = NULL;
    ASSERT_EQ(200, call_api("GET", "/api/v1/tunnels", NULL, &got));
    ASSERT(same_json(at(tunnel_named(got, "a"), "order"), "[\"0000000c:C\"]"));
    cJSON_Delete(got);
    sleep_ms(300);
    char in[128];
    snprintf(in, sizeof in, "%s/tunvless0", g_wake_dir);
    ASSERT_EQ(0, lines_of(in, "first"));
    PASS();
}

TEST first_keeps_what_an_earlier_put_saved(void)
{
    ASSERT(hx_start(FIRST_TUNS, 0) != NULL);
    ASSERT(wait_for_status("a", "up", 3000));
    cJSON *got = NULL;
    ASSERT_EQ(200, call_api("GET", "/api/v1/tunnels", NULL, &got));
    cJSON *a = cJSON_GetObjectItemCaseSensitive(cJSON_GetArrayItem(at(got, "tunnels"), 0), "description");
    ASSERT(a != NULL);
    cJSON_SetValuestring(a, "kept-1");
    char *body = cJSON_PrintUnformatted(got);
    cJSON_Delete(got);
    int put = call_api("PUT", "/api/v1/tunnels", body, NULL);
    free(body);
    ASSERT_EQ(200, put);
    ASSERT_EQ(200, first_of("a", "{\"key\":\"0000000a:A\"}", NULL));
    ASSERT_EQ(200, call_api("GET", "/api/v1/tunnels", NULL, &got));
    ASSERT_STR_EQ("kept-1", at(tunnel_named(got, "a"), "description")->valuestring);
    ASSERT_STR_EQ("0000000a:A", cJSON_GetArrayItem(at(tunnel_named(got, "a"), "order"), 0)->valuestring);
    cJSON_Delete(got);
    char file[8192];
    slurp(g_hx->path, file, sizeof file);
    ASSERT(strstr(file, "kept-1") != NULL);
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

static void apply_again(hx_t *h) { apply_text(h, h->initial); }

TEST state_carries_the_traffic_of_a_tunnel_that_is_off_and_of_one_that_carried_nothing(void)
{
    ASSERT(hx_start("tunnels:\n  - id: a\n    device: tunvless0\n    enable: false\n"
                    "  - id: b\n    device: tunvless1\n    enable: false\n",
                    0) != NULL);
    write_counter(g_hx, "tunvless0", "rx_bytes", 5000000000);
    write_counter(g_hx, "tunvless0", "tx_bytes", 50);
    on_loop(g_hx, apply_again);
    cJSON *ans = NULL;
    ASSERT_EQ(200, call_api("GET", "/api/v1/tunnels/state", NULL, &ans));
    ASSERT(same_json(at(tunnel_named(ans, "a"), "traffic"),
                     "{\"day\":{\"rx\":5000000000,\"tx\":50},\"month\":{\"rx\":5000000000,\"tx\":50}}"));
    ASSERT(same_json(at(tunnel_named(ans, "b"), "traffic"),
                     "{\"day\":{\"rx\":0,\"tx\":0},\"month\":{\"rx\":0,\"tx\":0}}"));
    cJSON_Delete(ans);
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

TEST a_probe_forwards_custom_check_urls_and_status(void)
{
    ASSERT(hx_start(NULL, 0) != NULL);
    setenv("FAKE_MODE", "probe", 1);
    cJSON *ans = NULL;
    ASSERT_EQ(200, call_api("POST", "/api/v1/tunnels/probe",
                            "{\"tunnel\":{\"id\":\"new\",\"device\":\"tunvless5\","
                            "\"checkUrls\":[\"https://one.test/\",\"http://[::1]:8080/ok\"],"
                            "\"checkStatus\":\"200-299\","
                            "\"sources\":[{\"id\":\"0000000f\",\"kind\":\"link\",\"link\":\"" LINK_B "\"}]}}",
                            &ans));
    cJSON_Delete(ans);
    char argv[512];
    slurp(g_hx->argv, argv, sizeof argv);
    ASSERT_STR_EQ("--probe\n-t\n3\n-j\n8\n--check-url\nhttps://one.test/\n--check-url\nhttp://[::1]:8080/ok\n"
                  "--check-status\n200-299\n-\n",
                  argv);
    PASS();
}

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
        {"POST", "/api/v1/tunnels/a/restart"},   {"POST", "/api/v1/tunnels/a/nodes/first"},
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
    ASSERT_EQ(NULL, at(tunnel_named(ans, "a"), "idleTimeout"));
    cJSON_Delete(ans);
    PASS();
}

TEST put_latency_multi_url_and_idle_round_trip(void)
{
    ASSERT(hx_start(NULL, 0) != NULL);
    cJSON *ans = NULL;
    ASSERT_EQ(400, put_field_error(
        "{\"id\":\"a\",\"device\":\"tunvless0\",\"enable\":false,\"checkUrls\":[\"http://a/\",42]}", &ans));
    ASSERT(same_json(ans, "{\"error\":\"must be a string\",\"field\":\"checkUrls[1]\",\"tunnel\":\"a\"}"));
    cJSON_Delete(ans);
    ASSERT_EQ(400, put_field_error(
        "{\"id\":\"a\",\"device\":\"tunvless0\",\"enable\":false,\"checkUrls\":[\"http://a/\"],\"checkStatus\":\"999\"}", &ans));
    ASSERT_STR_EQ("checkStatus", at(ans, "field")->valuestring);
    cJSON_Delete(ans);
    const char *body = "{\"tunnels\":[{\"id\":\"a\",\"device\":\"tunvless0\",\"enable\":false,"
                       "\"select\":\"latency\",\"selectedCheckInterval\":15,\"tolerance\":80,"
                       "\"checkUrls\":[\"https://a.test/\",\"http://[::1]:8080/ok\"],"
                       "\"checkStatus\":\"200-299\"}]}";
    ASSERT_EQ(200, call_api("PUT", "/api/v1/tunnels", body, &ans));
    const cJSON *ta = tunnel_named(ans, "a");
    ASSERT_STR_EQ("latency", at(ta, "select")->valuestring);
    ASSERT_EQ(15, at(ta, "selectedCheckInterval")->valueint);
    ASSERT_EQ(80, at(ta, "tolerance")->valueint);
    ASSERT_EQ(5, at(at(ta, "advanced"), "timeout")->valueint);
    ASSERT(cJSON_IsFalse(at(ta, "failback")));
    ASSERT_EQ(NULL, at(ta, "idleTimeout"));
    cJSON_Delete(ans);
    ASSERT_EQ(200, call_api("PUT", "/api/v1/tunnels",
        "{\"tunnels\":[{\"id\":\"a\",\"device\":\"tunvless0\",\"enable\":false,"
        "\"select\":\"latency\",\"idleTimeout\":0}]}", &ans));
    ASSERT_EQ(0, at(tunnel_named(ans, "a"), "idleTimeout")->valueint);
    cJSON_Delete(ans);
    firc_tunnels_t saved = {0};
    ASSERT_EQ(FIRC_OK, firc_tunnels_load_file(&saved, g_hx->path, NULL));
    ASSERT(saved.t[0].idle_timeout_set && saved.t[0].idle_timeout_s == 0);
    firc_tunnels_free(&saved);
    PASS();
}

TEST put_bandwidth_and_interrupt_round_trip(void)
{
    ASSERT(hx_start(NULL, 0) != NULL);
    cJSON *ans = NULL;
    ASSERT_EQ(400, put_field_error(
        "{\"id\":\"a\",\"device\":\"tunvless0\",\"enable\":false,\"bandwidth\":{\"minMbps\":\"fast\"}}", &ans));
    ASSERT(same_json(ans, "{\"error\":\"must be a number\",\"field\":\"bandwidth.minMbps\",\"tunnel\":\"a\"}"));
    cJSON_Delete(ans);
    ASSERT_EQ(400, put_field_error(
        "{\"id\":\"a\",\"device\":\"tunvless0\",\"enable\":false,\"select\":\"order\","
        "\"bandwidth\":{\"url\":\"http://cdn.test/f\"}}", &ans));
    ASSERT_STR_EQ("bandwidth", at(ans, "field")->valuestring);
    cJSON_Delete(ans);
    ASSERT_EQ(400, put_field_error(
        "{\"id\":\"a\",\"device\":\"tunvless0\",\"enable\":false,"
        "\"bandwidth\":{\"url\":\"http://cdn.test/f\",\"budgetMiB\":\"all\"}}", &ans));
    ASSERT(same_json(ans, "{\"error\":\"must be a number\",\"field\":\"bandwidth.budgetMiB\",\"tunnel\":\"a\"}"));
    cJSON_Delete(ans);
    const char *body = "{\"tunnels\":[{\"id\":\"a\",\"device\":\"tunvless0\",\"enable\":false,"
                       "\"interrupt\":\"degraded\",\"bandwidth\":{\"url\":\"https://cdn.test/probe.bin\","
                       "\"strategy\":\"throughput\",\"speedTolerance\":15,\"interval\":3600,"
                       "\"timeout\":12,\"sampleMiB\":16,\"budgetMiB\":512,\"confirmations\":3,\"adaptive\":true}}]}";
    ASSERT_EQ(200, call_api("PUT", "/api/v1/tunnels", body, &ans));
    const cJSON *ta = tunnel_named(ans, "a");
    ASSERT_STR_EQ("latency", at(ta, "select")->valuestring);
    ASSERT_STR_EQ("degraded", at(ta, "interrupt")->valuestring);
    const cJSON *bw = at(ta, "bandwidth");
    ASSERT_STR_EQ("https://cdn.test/probe.bin", at(bw, "url")->valuestring);
    ASSERT_STR_EQ("throughput", at(bw, "strategy")->valuestring);
    ASSERT_EQ(NULL, at(bw, "minMbps"));
    ASSERT_EQ(NULL, at(bw, "selectedInterval"));
    ASSERT_EQ(15, at(bw, "speedTolerance")->valueint);
    ASSERT_EQ(3600, at(bw, "interval")->valueint);
    ASSERT_EQ(12, at(bw, "timeout")->valueint);
    ASSERT_EQ(16, at(bw, "sampleMiB")->valueint);
    ASSERT_EQ(512, at(bw, "budgetMiB")->valueint);
    ASSERT_EQ(3, at(bw, "confirmations")->valueint);
    ASSERT(cJSON_IsTrue(at(bw, "adaptive")));
    cJSON_Delete(ans);

    ASSERT_EQ(200, call_api("PUT", "/api/v1/tunnels",
        "{\"tunnels\":[{\"id\":\"a\",\"device\":\"tunvless0\",\"enable\":false,"
        "\"bandwidth\":{\"url\":\"http://cdn.test/f\",\"minMbps\":0,\"selectedInterval\":300}}]}", &ans));
    bw = at(tunnel_named(ans, "a"), "bandwidth");
    ASSERT_EQ(0, at(bw, "minMbps")->valueint);
    ASSERT_EQ(300, at(bw, "selectedInterval")->valueint);
    cJSON_Delete(ans);
    firc_tunnels_t saved = {0};
    ASSERT_EQ(FIRC_OK, firc_tunnels_load_file(&saved, g_hx->path, NULL));
    ASSERT(saved.t[0].bw.min_set && saved.t[0].bw.min_mbps == 0);
    ASSERT(saved.t[0].bw.sel_iv_set && saved.t[0].bw.selected_interval_s == 300);
    firc_tunnels_free(&saved);

    ASSERT_EQ(200, call_api("PUT", "/api/v1/tunnels",
        "{\"tunnels\":[{\"id\":\"a\",\"device\":\"tunvless0\",\"enable\":false,\"bandwidth\":{\"url\":\"\"}}]}", &ans));
    ASSERT_EQ(NULL, at(tunnel_named(ans, "a"), "bandwidth"));
    ASSERT_STR_EQ("dead", at(tunnel_named(ans, "a"), "interrupt")->valuestring);
    cJSON_Delete(ans);
    PASS();
}

TEST a_node_row_answers_its_speed_and_the_tunnel_its_budget(void)
{
    setenv("FAKE_MODE", "nodes", 1);
    setenv("FAKE_EVENTS",
           "{\"type\":\"active\",\"nodes\":[\"A\"],\"index\":[0]}\n"
           "{\"type\":\"bw\",\"running\":true,\"mode\":\"full\",\"spent\":40370176}\n"
           "{\"type\":\"bw_node\",\"index\":0,\"node\":\"A\",\"mbps\":87.5,\"bytes\":8388608,\"admitted\":true,\"why\":\"\",\"age\":864000}\n"
           "{\"type\":\"bw_node\",\"index\":1,\"node\":\"B\",\"mbps\":0,\"bytes\":0,\"admitted\":false,\"why\":\"HTTP status 429\",\"code\":\"bw_limited\",\"arg\":\"429\",\"age\":1}",
           1);
    ASSERT(hx_start("tunnels:\n  - id: a\n    device: tunvless0\n    active: 1\n"
                    "    bandwidth: { url: \"http://cdn.test/f\", budgetMiB: 512 }\n    sources:\n"
                    "      - id: 0000000a\n        link: \"" LINK_A "\"\n"
                    "      - id: 0000000b\n        link: \"" LINK_B "\"\n"
                    "      - id: 0000000c\n        link: \"vless://" U "@c.example.invalid:443?security=none#C\"\n",
                    0) != NULL);
    ASSERT(wait_for_status("a", "up", 3000));
    sleep_ms(200);
    cJSON *ans = NULL;
    ASSERT_EQ(200, call_api("GET", "/api/v1/tunnels/state", NULL, &ans));
    const cJSON *t = tunnel_named(ans, "a");
    ASSERT(same_json(at(t, "bandwidth"), "{\"running\":true,\"mode\":\"full\",\"spentMiB\":39,\"budgetMiB\":512}"));
    const cJSON *nodes = at(t, "nodes");
    const cJSON *s = at(cJSON_GetArrayItem(nodes, 0), "speed");
    ASSERT(s != NULL);
    ASSERT_EQ(875, (int)(at(s, "mbps")->valuedouble * 10));
    ASSERT(cJSON_IsTrue(at(s, "admitted")));
    ASSERT(at(s, "ageS")->valuedouble >= 864000 && at(s, "ageS")->valuedouble < 864010);
    double now = (double)time(NULL);
    ASSERT(at(s, "measuredAt")->valuedouble > now - 864010 && at(s, "measuredAt")->valuedouble <= now - 864000);
    ASSERT_EQ(NULL, at(s, "why"));
    ASSERT_EQ(NULL, at(s, "code"));
    ASSERT_EQ(NULL, at(s, "arg"));
    s = at(cJSON_GetArrayItem(nodes, 1), "speed");
    ASSERT(s != NULL);
    ASSERT(at(s, "why") != NULL);
    ASSERT_STR_EQ("HTTP status 429", at(s, "why")->valuestring);
    ASSERT(at(s, "code") != NULL && at(s, "arg") != NULL);
    ASSERT_STR_EQ("bw_limited", at(s, "code")->valuestring);
    ASSERT_STR_EQ("429", at(s, "arg")->valuestring);
    ASSERT_EQ(NULL, at(cJSON_GetArrayItem(nodes, 2), "speed"));
    cJSON_Delete(ans);
    unsetenv("FAKE_EVENTS");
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
    "{\"type\":\"dsy\",\"key\":\"three.test\",\"id\":\"user:my-cut\",\"wins\":2,\"losses\":0,\"at\":1700000000,\"keys\":39}\n" \
    "{\"type\":\"dsy\",\"key\":\"one.example\",\"id\":\"golden:7\",\"wins\":3,\"losses\":1,\"at\":1700000001,\"keys\":40}\n" \
    "{\"type\":\"dsy\",\"key\":\"two.example\",\"id\":\"golden:45\",\"wins\":9,\"losses\":0,\"at\":1700000002,\"keys\":41}"

static bool wait_desync_keys(const char *id, int want, int ms)
{
    int64_t end = now_ms() + ms;
    while (now_ms() < end) {
        cJSON *ans = NULL;
        call_api("GET", "/api/v1/tunnels/state", NULL, &ans);
        const cJSON *t = tunnel_named(ans, id);
        const cJSON *k = t != NULL ? at(t, "desyncKeys") : NULL;
        bool hit = cJSON_IsNumber(k) && (int)k->valuedouble == want;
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

static firc_err_t g_clear_err = FIRC_OK;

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
    ASSERT(same_json(ans, "{\"keys\":[{\"key\":\"two.example\",\"strategy\":\"golden:45\",\"wins\":9,\"losses\":0,\"at\":1700000002,"
                          "\"proto\":\"tcp\",\"closed\":false},"
                          "{\"key\":\"one.example\",\"strategy\":\"golden:7\",\"wins\":3,\"losses\":1,\"at\":1700000001,"
                          "\"proto\":\"tcp\",\"closed\":false},"
                          "{\"key\":\"three.test\",\"strategy\":\"user:my-cut\",\"wins\":2,\"losses\":0,\"at\":1700000000,"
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
        (void)firc_rule_set_type(r, type);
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
             "{\"type\":\"dsy\",\"key\":\"q.example\",\"id\":\"golden:4\",\"wins\":2,\"losses\":1,\"at\":1700000001,\"keys\":3}\n"
             "{\"type\":\"dsy\",\"key\":\"q.example\",\"id\":\"none\",\"wins\":0,\"losses\":25,\"at\":1700000002,\"seen\":1700000002,\"proto\":\"quic\","
             "\"closed\":true,\"keys\":3}\n"
             "{\"type\":\"dsy\",\"key\":\"f.example\",\"id\":\"none\",\"wins\":0,\"losses\":25,\"at\":%ld,\"proto\":\"quic\","
             "\"closed\":true,\"keys\":4}\n"
             "{\"type\":\"dsy\",\"key\":\"o.example\",\"id\":\"quic:2\",\"wins\":5,\"losses\":0,\"at\":1700000003,\"proto\":\"quic\","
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
             "{\"key\":\"o.example\",\"strategy\":\"quic:2\",\"wins\":5,\"losses\":0,\"at\":1700000003,\"proto\":\"quic\",\"closed\":false},"
             "{\"key\":\"f.example\",\"strategy\":\"none\",\"wins\":0,\"losses\":25,\"at\":%ld,\"proto\":\"quic\",\"closed\":true},"
             "{\"key\":\"q.example\",\"strategy\":\"golden:4\",\"wins\":2,\"losses\":1,\"at\":1700000001,\"proto\":\"tcp\",\"closed\":false}]}",
             fresh);
    ASSERT(same_json(ans, want));
    cJSON_Delete(ans);
    unsetenv("FAKE_EVENTS");
    PASS();
}

TEST desync_snapshot_reports_via_rows(void)
{
    long fresh = (long)time(NULL) - 60;
    char ev[1024];
    setenv("FAKE_MODE", "desync", 1);
    snprintf(ev, sizeof ev,
           "{\"type\":\"dsy\",\"key\":\"p.example\",\"id\":\"golden:2\",\"wins\":1,\"losses\":0,\"at\":1700000001,\"keys\":5}\n"
           "{\"type\":\"dsy\",\"key\":\"d.example\",\"id\":\"golden:3\",\"wins\":2,\"losses\":1,\"at\":1700000002,\"via\":\"desync\",\"keys\":5}\n"
           "{\"type\":\"dsy\",\"key\":\"l.example\",\"id\":\"none\",\"wins\":0,\"losses\":0,\"at\":%ld,\"via\":\"fallback\","
           "\"learning\":true,\"keys\":5}\n"
           "{\"type\":\"dsy\",\"key\":\"r.example\",\"id\":\"golden:4\",\"wins\":0,\"losses\":46,\"at\":%ld,\"via\":\"fallback\","
           "\"retryAt\":1700001804,\"keys\":66}",
           fresh, fresh);
    setenv("FAKE_EVENTS", ev, 1);
    ASSERT(hx_start(DSY_LIVE, 0) != NULL);
    ASSERT(wait_desync_keys("d", 66, 3000));
    cJSON *ans = NULL;
    ASSERT_EQ(200, call_api("GET", "/api/v1/tunnels/d/desync", NULL, &ans));
    char want[1536];
    snprintf(want, sizeof want, "{\"keys\":["
                          "{\"key\":\"r.example\",\"strategy\":\"golden:4\",\"wins\":0,\"losses\":46,\"at\":%ld,\"proto\":\"tcp\","
                          "\"closed\":false,\"via\":\"fallback\",\"learning\":false,\"retryAt\":1700001804},"
                          "{\"key\":\"l.example\",\"strategy\":\"none\",\"wins\":0,\"losses\":0,\"at\":%ld,\"proto\":\"tcp\","
                          "\"closed\":false,\"via\":\"fallback\",\"learning\":true,\"retryAt\":0},"
                          "{\"key\":\"d.example\",\"strategy\":\"golden:3\",\"wins\":2,\"losses\":1,\"at\":1700000002,\"proto\":\"tcp\","
                          "\"closed\":false,\"via\":\"desync\",\"learning\":false,\"retryAt\":0},"
                          "{\"key\":\"p.example\",\"strategy\":\"golden:2\",\"wins\":1,\"losses\":0,\"at\":1700000001,\"proto\":\"tcp\","
                          "\"closed\":false}]}",
             fresh, fresh);
    ASSERT(same_json(ans, want));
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

static firc_pin_row_t g_pin_rows0[] = {
    {"a.example", "user:cut", ""},
    {"b.example", "!", ""},
    {"e.example", "", "quic:3"},
};
static firc_pin_row_t g_pin_rows1[] = {
    {"c.example", "golden:9", ""},
};
static firc_pin_table_t g_pin_t0 = {g_pin_rows0, 3, 3};
static firc_pin_table_t g_pin_t1 = {g_pin_rows1, 1, 1};
static bool g_pins_on;

const firc_pin_table_t *__real_firc_app_pin_table(const firc_app_t *app, uint8_t dev);
const firc_pin_table_t *__wrap_firc_app_pin_table(const firc_app_t *app, uint8_t dev);

const firc_pin_table_t *__wrap_firc_app_pin_table(const firc_app_t *app, uint8_t dev)
{
    if (!g_pins_on) {
        return __real_firc_app_pin_table(app, dev);
    }
    return dev == 0 ? &g_pin_t0 : dev == 1 ? &g_pin_t1 : NULL;
}

TEST desync_snapshot_marks_pinned_rows(void)
{
    setenv("FAKE_MODE", "desync", 1);
    setenv("FAKE_EVENTS",
           "{\"type\":\"dsy\",\"key\":\"a.example\",\"id\":\"golden:7\",\"wins\":3,\"losses\":0,\"at\":1700000001,\"keys\":50}\n"
           "{\"type\":\"dsy\",\"key\":\"a.example\",\"id\":\"quic:2\",\"wins\":1,\"losses\":0,\"at\":1700000002,\"proto\":\"quic\",\"keys\":50}\n"
           "{\"type\":\"dsy\",\"key\":\"b.example\",\"id\":\"golden:3\",\"wins\":2,\"losses\":0,\"at\":1700000003,\"keys\":50}\n"
           "{\"type\":\"dsy\",\"key\":\"c.example\",\"id\":\"golden:4\",\"wins\":2,\"losses\":0,\"at\":1700000004,\"keys\":50}\n"
           "{\"type\":\"dsy\",\"key\":\"e.example\",\"id\":\"quic:1\",\"wins\":2,\"losses\":0,\"at\":1700000005,\"proto\":\"quic\",\"keys\":50}\n"
           "{\"type\":\"dsy\",\"key\":\"e.example\",\"id\":\"golden:1\",\"wins\":2,\"losses\":0,\"at\":1700000006,\"keys\":50}\n"
           "{\"type\":\"dsy\",\"key\":\"d.example\",\"id\":\"golden:5\",\"wins\":2,\"losses\":0,\"at\":1700000007,\"keys\":51}",
           1);
    ASSERT(hx_start(DSY_LIVE, 0) != NULL);
    ASSERT(wait_desync_keys("d", 51, 3000));
    g_pins_on = true;
    cJSON *ans = NULL;
    int code = call_api("GET", "/api/v1/tunnels/d/desync", NULL, &ans);
    g_pins_on = false;
    ASSERT_EQ(200, code);
    ASSERT(same_json(ans, "{\"keys\":["
                          "{\"key\":\"d.example\",\"strategy\":\"golden:5\",\"wins\":2,\"losses\":0,\"at\":1700000007,\"proto\":\"tcp\",\"closed\":false},"
                          "{\"key\":\"e.example\",\"strategy\":\"golden:1\",\"wins\":2,\"losses\":0,\"at\":1700000006,\"proto\":\"tcp\",\"closed\":false},"
                          "{\"key\":\"e.example\",\"strategy\":\"quic:1\",\"wins\":2,\"losses\":0,\"at\":1700000005,\"proto\":\"quic\",\"closed\":false,\"pinned\":\"quic:3\"},"
                          "{\"key\":\"c.example\",\"strategy\":\"golden:4\",\"wins\":2,\"losses\":0,\"at\":1700000004,\"proto\":\"tcp\",\"closed\":false},"
                          "{\"key\":\"b.example\",\"strategy\":\"golden:3\",\"wins\":2,\"losses\":0,\"at\":1700000003,\"proto\":\"tcp\",\"closed\":false,\"pinned\":\"\"},"
                          "{\"key\":\"a.example\",\"strategy\":\"quic:2\",\"wins\":1,\"losses\":0,\"at\":1700000002,\"proto\":\"quic\",\"closed\":false},"
                          "{\"key\":\"a.example\",\"strategy\":\"golden:7\",\"wins\":3,\"losses\":0,\"at\":1700000001,\"proto\":\"tcp\",\"closed\":false,\"pinned\":\"user:cut\"}]}"));
    cJSON_Delete(ans);
    unsetenv("FAKE_EVENTS");
    PASS();
}

static void many_dsy_events(char *ev, size_t cap, int n)
{
    long fresh = (long)time(NULL) - 60;
    size_t off = 0;
    for (int i = 0; i < n; i++) {
        off += (size_t)snprintf(ev + off, cap - off,
                                "%s{\"type\":\"dsy\",\"key\":\"k%d.example\",\"id\":\"golden:1\",\"wins\":1,\"losses\":0,"
                                "\"at\":1700000000,\"seen\":%ld,\"keys\":%d}",
                                i > 0 ? "\n" : "", i, fresh, i + 1);
    }
}

TEST desync_snapshot_says_when_the_table_is_full(void)
{
    static char ev[8192];
    static const int stored[2] = {31, 32};
    for (int i = 0; i < 2; i++) {
        many_dsy_events(ev, sizeof ev, stored[i]);
        setenv("FAKE_MODE", "desync", 1);
        setenv("FAKE_EVENTS", ev, 1);
        ASSERT(hx_start(DSY_LIVE, 0) != NULL);
        ASSERT(wait_desync_keys("d", stored[i], 3000));
        cJSON *ans = NULL;
        ASSERT_EQ(200, call_api("GET", "/api/v1/tunnels/d/desync", NULL, &ans));
        ASSERT_EQ(stored[i], cJSON_GetArraySize(at(ans, "keys")));
        if (stored[i] == 32) {
            ASSERT(cJSON_IsTrue(at(ans, "full")));
        } else {
            ASSERT(at(ans, "full") == NULL);
        }
        cJSON_Delete(ans);
        hx_stop(g_hx);
    }
    unsetenv("FAKE_EVENTS");
    PASS();
}

#define ALL_PATH "/api/v1/tunnels/d/desync?all=1"
#define ALL_ROW(req, key, id, proto) \
    "{\"type\":\"dsyrow\",\"req\":" #req ",\"key\":\"" key "\",\"id\":\"" id "\",\"wins\":2,\"losses\":1,\"at\":1700000009" proto "}\n"
#define ALL_QUIC ",\"proto\":\"quic\""
#define ALL_END(req, n) "{\"type\":\"dsyend\",\"req\":" #req ",\"count\":" #n "}"
#define ALL_WANT(key, id, proto) \
    "{\"key\":\"" key "\",\"strategy\":\"" id "\",\"wins\":2,\"losses\":1,\"at\":1700000009,\"proto\":\"" proto "\",\"closed\":false"

TEST the_whole_memory_reads_as_the_card_does(void)
{
    g_with_pipeline = true;
    start_live_desync();
    setenv("FAKE_ASK_1", ALL_ROW(1, "one.example", "golden:4", "") ALL_ROW(1, "one.example", "quic:3", ALL_QUIC)
           ALL_ROW(1, "a.example", "none", "") ALL_ROW(1, "far.test", "user:cut", "") ALL_END(1, 4), 1);
    hx_t *h = hx_start(DSY_LIVE, 0);
    ASSERT(h != NULL);
    on_loop(h, desync_group_rules);
    ASSERT(wait_desync_keys("d", 41, 3000));
    g_pins_on = true;
    cJSON *ans = NULL;
    int code = call_api("GET", ALL_PATH, NULL, &ans);
    g_pins_on = false;
    ASSERT_EQ(200, code);
    ASSERT(same_json(ans, "{\"keys\":[" ALL_WANT("one.example", "golden:4", "tcp") "}," ALL_WANT("one.example", "quic:3", "quic") "},"
                          ALL_WANT("a.example", "none", "tcp") ",\"pinned\":\"user:cut\"}," ALL_WANT("far.test", "user:cut", "tcp") "}],"
                          "\"groups\":[{\"id\":\"000000a1\",\"name\":\"First\",\"keys\":[\"one.example\"]},"
                          "{\"id\":\"000000a2\",\"name\":\"Second\",\"keys\":[\"one.example\",\"a.example\"]}]}"));
    cJSON_Delete(ans);
    ASSERT_EQ(200, call_api("GET", "/api/v1/tunnels/d/desync?all=0", NULL, &ans));
    ASSERT_EQ(3, cJSON_GetArraySize(at(ans, "keys")));
    cJSON_Delete(ans);
    PASS();
}

TEST two_whole_memories_at_once_are_both_answered(void)
{
    start_live_desync();
    setenv("FAKE_ASK_1", ALL_ROW(1, "first.example", "golden:4", ""), 1);
    setenv("FAKE_ASK_2", ALL_ROW(2, "second.example", "golden:4", "") ALL_END(2, 1) "\nrows 0\n"
           ALL_ROW(1, "third.example", "golden:4", "") ALL_END(1, 2), 1);
    ASSERT(hx_start(DSY_LIVE, 0) != NULL);
    ASSERT(wait_desync_keys("d", 41, 3000));
    int one = send_request("GET", ALL_PATH, NULL, true);
    ASSERT(one >= 0);
    sleep_ms(200);
    int two = send_request("GET", ALL_PATH, NULL, true);
    ASSERT(two >= 0);
    ASSERT_EQ(200, read_answer(two, g_raw, sizeof g_raw, 15));
    ASSERT(strstr(g_raw, "second.example") != NULL);
    ASSERT(strstr(g_raw, "first.example") == NULL);
    ASSERT_EQ(200, read_answer(one, g_raw, sizeof g_raw, 15));
    ASSERT(strstr(g_raw, "first.example") != NULL);
    ASSERT(strstr(g_raw, "third.example") != NULL);
    ASSERT(strstr(g_raw, "second.example") == NULL);
    PASS();
}

TEST a_memory_of_1024_rows_is_answered_whole(void)
{
    start_live_desync();
    setenv("FAKE_ASK_1", "rows 1024\n" ALL_END(1, 1024), 1);
    ASSERT(hx_start(DSY_LIVE, 0) != NULL);
    ASSERT(wait_desync_keys("d", 41, 3000));
    cJSON *ans = NULL;
    ASSERT_EQ(200, call_api("GET", ALL_PATH, NULL, &ans));
    ASSERT_EQ(1024, cJSON_GetArraySize(at(ans, "keys")));
    ASSERT_STR_EQ("n1023.a-usual-length.example", at(cJSON_GetArrayItem(at(ans, "keys"), 1023), "key")->valuestring);
    cJSON_Delete(ans);
    PASS();
}

TEST the_whole_memory_504_when_the_child_is_silent(void)
{
    start_live_desync();
    ASSERT(hx_start(DSY_LIVE, 0) != NULL);
    ASSERT(wait_desync_keys("d", 41, 3000));
    int fd = send_request("GET", ALL_PATH, NULL, true);
    ASSERT(fd >= 0);
    close(fd);
    cJSON *ans = NULL;
    int64_t t0 = now_ms();
    ASSERT_EQ(504, call_api("GET", ALL_PATH, NULL, &ans));
    int64_t took = now_ms() - t0;
    ASSERT(took >= 2900 && took < 6000);
    ASSERT(same_json(ans, "{\"error\":\"the tunnel did not answer in time\"}"));
    cJSON_Delete(ans);
    PASS();
}

TEST the_whole_memory_503_when_the_child_dies(void)
{
    start_live_desync();
    setenv("FAKE_ASK_1", ALL_ROW(1, "first.example", "golden:4", "") "die", 1);
    ASSERT(hx_start(DSY_LIVE, 0) != NULL);
    ASSERT(wait_desync_keys("d", 41, 3000));
    cJSON *ans = NULL;
    ASSERT_EQ(503, call_api("GET", ALL_PATH, NULL, &ans));
    ASSERT(same_json(ans, "{\"error\":\"the tunnel stopped before it answered\"}"));
    cJSON_Delete(ans);
    PASS();
}

TEST the_whole_memory_503_without_a_ready_child(void)
{
    ASSERT(hx_start("tunnels:\n  - id: d\n    device: tunvless0\n    enable: false\n    desync: true\n", 0) != NULL);
    cJSON *ans = NULL;
    ASSERT_EQ(503, call_api("GET", ALL_PATH, NULL, &ans));
    ASSERT(same_json(ans, "{\"error\":\"the tunnel is not running\"}"));
    cJSON_Delete(ans);
    ASSERT_EQ(503, call_api("POST", "/api/v1/tunnels/d/desync/forget", "{\"key\":\"a.example\",\"proto\":\"tcp\"}", &ans));
    ASSERT(same_json(ans, "{\"error\":\"the tunnel is not running\"}"));
    cJSON_Delete(ans);
    hx_stop(g_hx);
    setenv("FAKE_MODE", "noread", 1);
    ASSERT(hx_start("tunnels:\n  - id: d\n    device: tunvless0\n    desync: true\n", 0) != NULL);
    ASSERT(wait_for_status("d", "starting", 3000));
    ASSERT_EQ(503, call_api("GET", ALL_PATH, NULL, &ans));
    ASSERT(same_json(ans, "{\"error\":\"the tunnel is starting or stopping, try again\"}"));
    cJSON_Delete(ans);
    PASS();
}

TEST forget_route_drops_one_row(void)
{
    start_live_desync();
    setenv("FAKE_ASK_1", "{\"type\":\"dsy\",\"gone\":true,\"key\":\"one.example\",\"keys\":40}\n" ALL_END(1, 1), 1);
    setenv("FAKE_ASK_2", ALL_END(2, 0), 1);
    ASSERT(hx_start(DSY_LIVE, 0) != NULL);
    ASSERT(wait_desync_keys("d", 41, 3000));
    cJSON *ans = NULL;
    ASSERT_EQ(204, call_api("POST", "/api/v1/tunnels/d/desync/forget", "{\"key\":\"one.example\",\"proto\":\"tcp\"}", &ans));
    ASSERT(ans == NULL);
    ASSERT_EQ(200, call_api("GET", "/api/v1/tunnels/d/desync", NULL, &ans));
    ASSERT_EQ(2, cJSON_GetArraySize(at(ans, "keys")));
    ASSERT_STR_EQ("two.example", at(cJSON_GetArrayItem(at(ans, "keys"), 0), "key")->valuestring);
    ASSERT_STR_EQ("three.test", at(cJSON_GetArrayItem(at(ans, "keys"), 1), "key")->valuestring);
    cJSON_Delete(ans);
    ASSERT(wait_desync_keys("d", 40, 1000));
    ASSERT_EQ(404, call_api("POST", "/api/v1/tunnels/d/desync/forget", "{\"key\":\"one.example\",\"proto\":\"quic\"}", &ans));
    ASSERT(same_json(ans, "{\"error\":\"the tunnel does not remember this name\"}"));
    cJSON_Delete(ans);
    PASS();
}

TEST forget_route_refuses_what_is_no_row(void)
{
    start_live_desync();
    ASSERT(hx_start(DSY_LIVE, 0) != NULL);
    ASSERT(wait_desync_keys("d", 41, 3000));
    static const char *const no_key[] = {
        "{\"proto\":\"tcp\"}", "{\"key\":\"\",\"proto\":\"tcp\"}", "{\"key\":\"A.example\",\"proto\":\"tcp\"}",
        "{\"key\":\"a b\",\"proto\":\"tcp\"}", "{\"key\":\"a\\nclear\",\"proto\":\"tcp\"}", "{\"key\":1,\"proto\":\"tcp\"}", "",
    };
    cJSON *ans = NULL;
    for (size_t i = 0; i < sizeof no_key / sizeof no_key[0]; i++) {
        ASSERT_EQm(no_key[i], 400, call_api("POST", "/api/v1/tunnels/d/desync/forget", no_key[i], &ans));
        ASSERT(same_json(ans, "{\"error\":\"key must be a name from the memory\"}"));
        cJSON_Delete(ans);
    }
    static const char *const no_proto[] = {
        "{\"key\":\"a.example\"}", "{\"key\":\"a.example\",\"proto\":\"udp\"}", "{\"key\":\"a.example\",\"proto\":7}",
    };
    for (size_t i = 0; i < sizeof no_proto / sizeof no_proto[0]; i++) {
        ASSERT_EQm(no_proto[i], 400, call_api("POST", "/api/v1/tunnels/d/desync/forget", no_proto[i], &ans));
        ASSERT(same_json(ans, "{\"error\":\"proto must be tcp or quic\"}"));
        cJSON_Delete(ans);
    }
    ASSERT_EQ(404, call_api("POST", "/api/v1/tunnels/zz/desync/forget", "{\"key\":\"a.example\",\"proto\":\"tcp\"}", &ans));
    ASSERT(same_json(ans, "{\"error\":\"no tunnel with this id\"}"));
    cJSON_Delete(ans);
    ASSERT_EQ(409, call_api("POST", "/api/v1/tunnels/a/desync/forget", "{\"key\":\"a.example\",\"proto\":\"tcp\"}", &ans));
    ASSERT(same_json(ans, "{\"error\":\"not a desync tunnel\"}"));
    cJSON_Delete(ans);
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

static firc_xt_acl_t g_skip[2];
static firc_ktcp_off_t g_off;
static void set_skip(hx_t *h) { firc_app_set_ktcp_skipped_for_test(h->app, g_skip, g_off); }

static void skip_in(const char *const *names, size_t n, size_t family)
{
    memset(&g_skip[family], 0, sizeof g_skip[family]);
    for (size_t i = 0; i < n; i++) {
        snprintf(g_skip[family].iface[i], sizeof g_skip[family].iface[i], "%s", names[i]);
    }
    g_skip[family].n = n;
}

static void skip_of(const char *const *names, size_t n)
{
    skip_in(names, n, 0);
    skip_in(NULL, 0, 1);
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

TEST tcp_skipped_names_a_segment_of_either_family_once(void)
{
    setenv("FAKE_MODE", "ktcp", 1);
    ASSERT(hx_start(KTCP_TUNS, 0) != NULL);
    ASSERT(wait_for_status("a", "up", 3000));
    static const char *const v4[] = {"br1", "ppp0"}, *const v6[] = {"nwg2", "br1", "br3"};
    skip_in(v4, 2, 0);
    skip_in(v6, 3, 1);
    g_off = FIRC_KTCP_OFF_NONE;
    on_loop(g_hx, set_skip);
    cJSON *ans = NULL;
    ASSERT_EQ(200, call_api("GET", "/api/v1/tunnels/state", NULL, &ans));
    ASSERT(same_json(at(tunnel_named(ans, "a"), "tcpSkipped"), "[\"br1\",\"ppp0\",\"nwg2\",\"br3\"]"));
    ASSERT(same_json(at(tunnel_named(ans, "b"), "tcpSkipped"), "[]"));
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


#define VIA_TUN                                                                                     \
    "tunnels:\n  - id: v\n    device: tunvless2\n    sources:\n"                                    \
    "      - id: 0000000b\n        subscription: { name: P, url: \"" SUB_URL "\", interval: 1h, "    \
    "fetchVia: b }\n"                                                                               \
    "  - id: b\n    device: tunvless1\n    enable: false\n"

TEST a_subscriptions_fetch_via_goes_through_get_and_put(void)
{
    ASSERT(hx_start(VIA_TUN, 0) != NULL);
    cJSON *first = NULL;
    ASSERT_EQ(200, call_api("GET", "/api/v1/tunnels", NULL, &first));
    ASSERT(same_json(cJSON_GetArrayItem(at(tunnel_named(first, "v"), "sources"), 0),
                     "{\"id\":\"0000000b\",\"kind\":\"subscription\",\"name\":\"P\",\"url\":\"" SUB_URL "\","
                     "\"interval\":3600,\"fetchVia\":\"b\"}"));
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

TEST router_fetch_survives_put_and_get(void)
{
    ASSERT(hx_start(NULL, 0) != NULL);
    cJSON *ans = NULL;
    ASSERT_EQ(200, call_api("PUT", "/api/v1/tunnels",
                            "{\"tunnels\":[{\"id\":\"a\",\"device\":\"tunvless0\",\"enable\":false,\"sources\":[{"
                            "\"id\":\"0000000b\",\"kind\":\"subscription\",\"name\":\"P\",\"url\":\"" SUB_URL "\","
                            "\"fetchVia\":\"wan\"}]}]}", &ans));
    cJSON_Delete(ans);
    ans = NULL;
    ASSERT_EQ(200, call_api("GET", "/api/v1/tunnels", NULL, &ans));
    cJSON *src = cJSON_GetArrayItem(at(tunnel_named(ans, "a"), "sources"), 0);
    ASSERT(same_json(at(src, "fetchVia"), "\"wan\""));
    cJSON_Delete(ans);
    PASS();
}

TEST a_put_fetch_via_reaches_the_file(void)
{
    ASSERT(hx_start(NULL, 0) != NULL);
    cJSON *ans = NULL;
    ASSERT_EQ(200, call_api("PUT", "/api/v1/tunnels",
                            "{\"tunnels\":[{\"id\":\"a\",\"device\":\"tunvless0\",\"enable\":false,\"sources\":[{"
                            "\"id\":\"0000000b\",\"kind\":\"subscription\",\"name\":\"P\",\"url\":\"" SUB_URL "\","
                            "\"fetchVia\":\"iface:eth9\"}]}]}",
                            &ans));
    cJSON_Delete(ans);
    firc_tunnels_t t = {0};
    firc_tun_err_t e = {0};
    ASSERT_EQ(FIRC_OK, firc_tunnels_load_file(&t, g_hx->path, &e));
    ASSERT_EQ(1, (int)t.n);
    ASSERT_STR_EQ("iface:eth9", t.t[0].src[0].sub.fetch_via);
    firc_tunnels_free(&t);
    PASS();
}

TEST a_fetch_via_of_the_wrong_type_is_refused_with_its_field(void)
{
    ASSERT(hx_start(NULL, 0) != NULL);
    cJSON *ans = NULL;
    ASSERT_EQ(400, put_field_error("{\"id\":\"a\",\"device\":\"tunvless0\",\"sources\":[{\"kind\":\"subscription\","
                                   "\"name\":\"P\",\"url\":\"http://x.example.invalid/\",\"fetchVia\":5}]}",
                                   &ans));
    ASSERT(same_json(ans, "{\"error\":\"must be a string\",\"field\":\"sources[0].fetchVia\",\"tunnel\":\"a\"}"));
    cJSON_Delete(ans);
    ASSERT_EQ(-1, access(g_hx->path, F_OK));
    PASS();
}

TEST a_put_dropping_a_fetch_target_is_refused_naming_the_source(void)
{
    ASSERT(hx_start(VIA_TUN, 0) != NULL);
    cJSON *ans = NULL;
    ASSERT_EQ(400, put_field_error("{\"id\":\"v\",\"device\":\"tunvless2\",\"sources\":[{\"id\":\"0000000b\","
                                   "\"kind\":\"subscription\",\"name\":\"P\",\"url\":\"" SUB_URL "\","
                                   "\"fetchVia\":\"b\"}]}",
                                   &ans));
    ASSERT(same_json(ans, "{\"error\":\"subscription P of tunnel v fetches through tunnel b\","
                          "\"field\":\"sources[0].fetchVia\",\"tunnel\":\"v\"}"));
    cJSON_Delete(ans);
    PASS();
}

#define LIST_TUNS                                                                                   \
    "tunnels:\n  - id: a\n    device: tunvless1\n    enable: false\n"                               \
    "  - id: b\n    device: tunvless2\n    enable: false\n"

static void add_fetching_group(hx_t *h, const char *name, const char *via)
{
    firc_group_t *g = firc_group_new();
    g->id = test_random_id();
    g->enable = false;
    (void)firc_strset(&g->name, name);
    (void)firc_strset(&g->iface, "eth0");
    firc_group_list_t *l = firc_group_list_new();
    l->id = test_random_id();
    (void)firc_strset(&l->url, "https://a.example/list");
    snprintf(l->fetch_via, sizeof l->fetch_via, "%s", via);
    (void)firc_group_add_list(g, l);
    (void)firc_app_add_group(h->app, g);
}

#define EURO_NAME "x" "\xe2\x82\xac\xe2\x82\xac\xe2\x82\xac\xe2\x82\xac\xe2\x82\xac\xe2\x82\xac\xe2\x82\xac\xe2\x82\xac\xe2\x82\xac\xe2\x82\xac\xe2\x82\xac\xe2\x82\xac\xe2\x82\xac\xe2\x82\xac\xe2\x82\xac\xe2\x82\xac\xe2\x82\xac\xe2\x82\xac\xe2\x82\xac\xe2\x82\xac\xe2\x82\xac\xe2\x82\xac\xe2\x82\xac\xe2\x82\xac\xe2\x82\xac"

static void add_long_named_group(hx_t *h)
{
    add_fetching_group(h, EURO_NAME, "b");
}

static void add_iface_groups(hx_t *h)
{
    add_fetching_group(h, "held-dev", "iface:tunvless2");
    add_fetching_group(h, "by-dev", "iface:tunvless5");
    add_fetching_group(h, "by-eth", "iface:eth9");
}

static void add_list_groups(hx_t *h)
{
    add_fetching_group(h, "lister", "b");
    add_fetching_group(h, "by-group", "group");
    add_fetching_group(h, "by-iface", "iface:eth9");
    add_fetching_group(h, "stale", "zz");
}

TEST a_put_dropping_a_tunnel_a_list_fetches_through_is_refused(void)
{
    ASSERT(hx_start(LIST_TUNS, 0) != NULL);
    on_loop(g_hx, add_list_groups);
    char before[4096], after[4096];
    ASSERT(slurp(g_hx->path, before, sizeof before) > 0);
    cJSON *ans = NULL;
    ASSERT_EQ(400, put_field_error("{\"id\":\"a\",\"device\":\"tunvless1\",\"enable\":false}", &ans));
    ASSERT(same_json(ans, "{\"error\":\"group lister fetches a list through tunnel b\",\"field\":\"tunnels\","
                          "\"tunnel\":null}"));
    cJSON_Delete(ans);
    slurp(g_hx->path, after, sizeof after);
    ASSERT_STR_EQ(before, after);
    ASSERT_EQ(200, call_api("GET", "/api/v1/tunnels", NULL, &ans));
    ASSERT_EQ(2, cJSON_GetArraySize(at(ans, "tunnels")));
    cJSON_Delete(ans);
    PASS();
}

TEST a_put_keeping_it_is_accepted(void)
{
    ASSERT(hx_start(LIST_TUNS, 0) != NULL);
    on_loop(g_hx, add_list_groups);
    cJSON *ans = NULL;
    ASSERT_EQ(200, put_field_error("{\"id\":\"b\",\"device\":\"tunvless2\",\"enable\":false}", &ans));
    cJSON_Delete(ans);
    ASSERT_EQ(200, call_api("GET", "/api/v1/tunnels", NULL, &ans));
    ASSERT_EQ(1, cJSON_GetArraySize(at(ans, "tunnels")));
    ASSERT_STR_EQ("b", cJSON_GetStringValue(at(cJSON_GetArrayItem(at(ans, "tunnels"), 0), "id")));
    cJSON_Delete(ans);
    PASS();
}

TEST a_refusal_clamps_a_long_group_name_on_a_character(void)
{
    ASSERT(hx_start(LIST_TUNS, 0) != NULL);
    on_loop(g_hx, add_long_named_group);
    cJSON *ans = NULL;
    ASSERT_EQ(400, put_field_error("{\"id\":\"a\",\"device\":\"tunvless1\",\"enable\":false}", &ans));
    const char *why = cJSON_GetStringValue(at(ans, "error"));
    ASSERT(why != NULL);
    ASSERT(firc_utf8_valid(why));
    ASSERT_STR_EQ("group x" "\xe2\x82\xac\xe2\x82\xac\xe2\x82\xac\xe2\x82\xac\xe2\x82\xac\xe2\x82\xac\xe2\x82\xac\xe2\x82\xac\xe2\x82\xac\xe2\x82\xac\xe2\x82\xac\xe2\x82\xac\xe2\x82\xac\xe2\x82\xac\xe2\x82\xac\xe2\x82\xac\xe2\x82\xac\xe2\x82\xac\xe2\x82\xac" " fetches a list through tunnel b",
                  why);
    cJSON_Delete(ans);
    PASS();
}

TEST a_put_giving_a_tunnel_the_device_a_list_names_is_refused(void)
{
    ASSERT(hx_start(LIST_TUNS, 0) != NULL);
    on_loop(g_hx, add_iface_groups);
    char before[4096], after[4096];
    ASSERT(slurp(g_hx->path, before, sizeof before) > 0);
    cJSON *ans = NULL;
    ASSERT_EQ(400, put_field_error("{\"id\":\"a\",\"device\":\"tunvless1\",\"enable\":false},"
                                   "{\"id\":\"b\",\"device\":\"tunvless2\",\"enable\":false},"
                                   "{\"id\":\"c\",\"device\":\"tunvless5\",\"enable\":false}",
                                   &ans));
    ASSERT(same_json(ans, "{\"error\":\"group by-dev fetches a list through interface tunvless5, which becomes "
                          "tunnel c's device: use the tunnel id\",\"field\":\"tunnels\",\"tunnel\":null}"));
    cJSON_Delete(ans);
    slurp(g_hx->path, after, sizeof after);
    ASSERT_STR_EQ(before, after);
    ASSERT_EQ(200, put_field_error("{\"id\":\"a\",\"device\":\"tunvless1\",\"enable\":false},"
                                   "{\"id\":\"b\",\"device\":\"tunvless2\",\"enable\":false},"
                                   "{\"id\":\"c\",\"device\":\"tunvless6\",\"enable\":false}",
                                   &ans));
    cJSON_Delete(ans);
    PASS();
}

TEST the_state_names_why_a_fetch_route_is_down(void)
{
    ASSERT(hx_start(VIA_TUN, 0) != NULL);
    bool seen = false;
    for (int i = 0; i < 100 && !seen; i++) {
        cJSON *ans = NULL;
        ASSERT_EQ(200, call_api("GET", "/api/v1/tunnels/state", NULL, &ans));
        const cJSON *err = at(cJSON_GetArrayItem(at(tunnel_named(ans, "v"), "subscriptions"), 0), "error");
        seen = cJSON_IsString(err) && strcmp(err->valuestring, "tunnel b is not up") == 0;
        cJSON_Delete(ans);
        if (!seen) {
            sleep_ms(30);
        }
    }
    ASSERT(seen);
    PASS();
}


#define IB_PORT 18160

static int hold_port(unsigned port)
{
    int fd = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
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

TEST opkg_health_defaults_only_on_opkg(void)
{
    ASSERT(hx_start(NULL, 0) != NULL);
    cJSON *ans = NULL;
    ASSERT_EQ(200, call_api("PUT", "/api/v1/tunnels",
                            "{\"tunnels\":[{\"id\":\"o\",\"device\":\"opkgtun2\",\"enable\":false},"
                            "{\"id\":\"v\",\"device\":\"tunvless1\",\"enable\":false}]}", &ans));
    const cJSON *o = tunnel_named(ans, "o");
    ASSERT(cJSON_IsFalse(at(o, "opkgHealth")));
    ASSERT(same_json(at(o, "opkgHealthDelay"), "30"));
    const cJSON *v = tunnel_named(ans, "v");
    ASSERT(v != NULL);
    ASSERT_EQ(NULL, at(v, "opkgHealth"));
    ASSERT_EQ(NULL, at(v, "opkgHealthDelay"));
    cJSON_Delete(ans);
    PASS();
}

TEST opkg_health_survives_an_older_client(void)
{
    ASSERT(hx_start(NULL, 0) != NULL);
    cJSON *ans = NULL;
    ASSERT_EQ(200, call_api("PUT", "/api/v1/tunnels",
                            "{\"tunnels\":[{\"id\":\"o\",\"device\":\"opkgtun2\",\"enable\":false,"
                            "\"opkgHealth\":true,\"opkgHealthDelay\":3600}]}", NULL));
    ASSERT_EQ(200, call_api("PUT", "/api/v1/tunnels",
                            "{\"tunnels\":[{\"id\":\"new\",\"device\":\"opkgtun2\",\"enable\":false},"
                            "{\"id\":\"o\",\"device\":\"opkgtun3\",\"desync\":true,\"enable\":false}]}", NULL));
    ASSERT_EQ(200, call_api("GET", "/api/v1/tunnels", NULL, &ans));
    ASSERT(cJSON_IsTrue(at(tunnel_named(ans, "o"), "opkgHealth")));
    ASSERT(same_json(at(tunnel_named(ans, "o"), "opkgHealthDelay"), "3600"));
    ASSERT(cJSON_IsFalse(at(tunnel_named(ans, "new"), "opkgHealth")));
    ASSERT(same_json(at(tunnel_named(ans, "new"), "opkgHealthDelay"), "30"));
    cJSON_Delete(ans);
    PASS();
}

TEST opkg_health_fields_can_be_changed_independently(void)
{
    ASSERT(hx_start(NULL, 0) != NULL);
    cJSON *ans = NULL;
    ASSERT_EQ(200, call_api("PUT", "/api/v1/tunnels",
                            "{\"tunnels\":[{\"id\":\"o\",\"device\":\"opkgtun2\",\"opkgHealth\":true,\"sources\":"
                            "[{\"id\":\"0000000a\",\"kind\":\"link\",\"link\":\"" LINK_A "\"}]}]}", &ans));
    ASSERT(same_json(at(ans, "restarted"), "[\"opkgtun2\"]"));
    cJSON_Delete(ans);
    ASSERT_EQ(200, call_api("PUT", "/api/v1/tunnels",
                            "{\"tunnels\":[{\"id\":\"o\",\"device\":\"opkgtun2\",\"opkgHealthDelay\":0,\"sources\":"
                            "[{\"id\":\"0000000a\",\"kind\":\"link\",\"link\":\"" LINK_A "\"}]}]}", &ans));
    ASSERT(cJSON_IsTrue(at(tunnel_named(ans, "o"), "opkgHealth")));
    ASSERT(same_json(at(tunnel_named(ans, "o"), "opkgHealthDelay"), "0"));
    ASSERT(same_json(at(ans, "restarted"), "[]"));
    ASSERT(same_json(at(ans, "updated"), "[]"));
    cJSON_Delete(ans);
    ASSERT_EQ(200, call_api("PUT", "/api/v1/tunnels",
                            "{\"tunnels\":[{\"id\":\"o\",\"device\":\"opkgtun2\",\"opkgHealth\":false,\"sources\":"
                            "[{\"id\":\"0000000a\",\"kind\":\"link\",\"link\":\"" LINK_A "\"}]}]}", &ans));
    ASSERT(cJSON_IsFalse(at(tunnel_named(ans, "o"), "opkgHealth")));
    ASSERT(same_json(at(tunnel_named(ans, "o"), "opkgHealthDelay"), "0"));
    ASSERT(same_json(at(ans, "restarted"), "[]"));
    ASSERT(same_json(at(ans, "updated"), "[]"));
    cJSON_Delete(ans);
    PASS();
}

TEST opkg_health_refuses_bad_fields(void)
{
    ASSERT(hx_start(NULL, 0) != NULL);
    static const char *const bad[][3] = {
        {"opkgtun1", "opkgHealthDelay", "null"},
        {"opkgtun1", "opkgHealthDelay", "30,\"opkgHealthDelay\":null"},
        {"opkgtun1", "opkgHealthDelay", "\"30s\""},
        {"opkgtun1", "opkgHealthDelay", "\"30\""},
        {"opkgtun1", "opkgHealthDelay", "false"},
        {"opkgtun1", "opkgHealthDelay", "-1"},
        {"opkgtun1", "opkgHealthDelay", "3601"},
        {"opkgtun1", "opkgHealthDelay", "1.5"},
        {"opkgtun1", "opkgHealthDelay", "1.0000001"},
        {"opkgtun1", "opkgHealth", "null"},
        {"opkgtun1", "opkgHealth", "true,\"opkgHealth\":null"},
        {"opkgtun1", "opkgHealth", "\"true\""},
        {"opkgtun1", "opkgHealth", "1"},
        {"tunvless1", "opkgHealth", "false"},
        {"tunvless1", "opkgHealthDelay", "0"},
    };
    for (size_t i = 0; i < sizeof bad / sizeof bad[0]; i++) {
        char body[256];
        snprintf(body, sizeof body, "{\"id\":\"v\",\"device\":\"%s\",\"enable\":false,\"%s\":%s}", bad[i][0], bad[i][1], bad[i][2]);
        cJSON *ans = NULL;
        ASSERT_EQm(body, 400, put_field_error(body, &ans));
        ASSERT_STR_EQm(body, bad[i][1], at(ans, "field")->valuestring);
        ASSERT_STR_EQm(body, "v", at(ans, "tunnel")->valuestring);
        cJSON_Delete(ans);
    }
    ASSERT_EQ(-1, access(g_hx->path, F_OK));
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
    RUN_TEST(state_carries_the_traffic_of_a_tunnel_that_is_off_and_of_one_that_carried_nothing);
    RUN_TEST(refresh_and_restart_answer_202_or_404);
    RUN_TEST(probe_answers_per_node_key_without_links);
    RUN_TEST(a_probe_carries_the_tunnels_fingerprint);
    RUN_TEST(a_probe_forwards_custom_check_urls_and_status);
    RUN_TEST(a_probe_measures_nodes_past_the_node_cap);
    RUN_TEST(a_running_probe_shows_the_rows_it_has);
    RUN_TEST(a_probe_of_chosen_keys_checks_only_those);
    RUN_TEST(a_saved_probe_clears_down_only_for_the_nodes_that_answered);
    RUN_TEST(a_saved_probe_wakes_the_child_with_the_answered_links);
    RUN_TEST(preview_info_names_the_node_and_never_a_secret);
    RUN_TEST(first_puts_the_key_first_and_tells_the_child);
    RUN_TEST(first_refuses_with_a_code_and_changes_nothing);
    RUN_TEST(first_refuses_a_node_past_the_cap);
    RUN_TEST(the_hand_result_outlives_later_checks_until_a_new_choice);
    RUN_TEST(a_choice_waiting_for_ready_is_dropped_when_another_node_goes_first);
    RUN_TEST(first_reaches_a_child_still_starting_once_it_is_ready);
    RUN_TEST(first_409_down_without_a_child_saves_nothing);
    RUN_TEST(first_keeps_saved_keys_without_rows_in_place);
    RUN_TEST(first_500_when_the_file_cannot_be_written);
    RUN_TEST(first_keeps_what_an_earlier_put_saved);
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
    RUN_TEST(put_latency_multi_url_and_idle_round_trip);
    RUN_TEST(put_bandwidth_and_interrupt_round_trip);
    RUN_TEST(a_node_row_answers_its_speed_and_the_tunnel_its_budget);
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
    RUN_TEST(desync_snapshot_marks_pinned_rows);
    RUN_TEST(desync_snapshot_says_when_the_table_is_full);
    RUN_TEST(the_whole_memory_reads_as_the_card_does);
    RUN_TEST(two_whole_memories_at_once_are_both_answered);
    RUN_TEST(a_memory_of_1024_rows_is_answered_whole);
    RUN_TEST(the_whole_memory_504_when_the_child_is_silent);
    RUN_TEST(the_whole_memory_503_when_the_child_dies);
    RUN_TEST(the_whole_memory_503_without_a_ready_child);
    RUN_TEST(forget_route_drops_one_row);
    RUN_TEST(forget_route_refuses_what_is_no_row);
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
    RUN_TEST(tcp_skipped_names_a_segment_of_either_family_once);
    RUN_TEST(tcp_off_names_the_reason_for_a_tunnel_with_a_port);
    RUN_TEST(tcp_off_kernel_reaches_a_tunnel_whose_kernel_lacks_redirect);
    RUN_TEST(the_default_headers_route_lists_the_set);
    RUN_TEST(a_subscriptions_headers_go_through_get_and_put);
    RUN_TEST(a_bad_header_is_refused_with_its_field);
    RUN_TEST(a_subscription_with_own_headers_reads_its_state_and_cache_under_its_signature);
    RUN_TEST(a_subscriptions_fetch_via_goes_through_get_and_put);
    RUN_TEST(router_fetch_survives_put_and_get);
    RUN_TEST(a_put_fetch_via_reaches_the_file);
    RUN_TEST(a_fetch_via_of_the_wrong_type_is_refused_with_its_field);
    RUN_TEST(a_put_dropping_a_fetch_target_is_refused_naming_the_source);
    RUN_TEST(a_put_dropping_a_tunnel_a_list_fetches_through_is_refused);
    RUN_TEST(a_put_keeping_it_is_accepted);
    RUN_TEST(a_refusal_clamps_a_long_group_name_on_a_character);
    RUN_TEST(a_put_giving_a_tunnel_the_device_a_list_names_is_refused);
    RUN_TEST(the_state_names_why_a_fetch_route_is_down);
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
    RUN_TEST(opkg_health_defaults_only_on_opkg);
    RUN_TEST(opkg_health_survives_an_older_client);
    RUN_TEST(opkg_health_fields_can_be_changed_independently);
    RUN_TEST(opkg_health_refuses_bad_fields);
    RUN_TEST(speedtest_without_iperf3_is_refused_as_such);
    RUN_TEST(speedtest_result_shows_on_its_node_row_until_the_node_changes);
    RUN_TEST(speedtest_refuses_nodes_the_tunnel_does_not_use);
    RUN_TEST(speedtest_with_an_over_long_key_is_a_bad_request);
    RUN_TEST(speedtest_runs_one_at_a_time_and_cancels);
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
