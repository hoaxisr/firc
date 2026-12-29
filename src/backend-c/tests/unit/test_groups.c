#include "greatest.h"
#include "tmpdirs.h"
#include "fake_conntrack.h"
#include "fake_iptables.h"
#include "fake_rtnl.h"
#include "firc/netfilter_cleaner.h"
#include "firc/ruleset.h"
#include "firc/mark.h"

#include <arpa/inet.h>
#include <fcntl.h>
#include <pthread.h>
#include <semaphore.h>
#include <sys/resource.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <unistd.h>

#include <cjson/cJSON.h>

#include "firc/app.h"
#include "firc/conntrack.h"
#include "firc/dnspipeline.h"
#include "firc/dnsproxy.h"
#include "firc/events.h"
#include "firc/mark.h"
#include "firc/fakeip.h"
#include "firc/groups.h"
#include "firc/loop.h"
#include "firc/resolveroute.h"
#include "firc/rtnl.h"
#include "firc/sub_worker.h"
#include "firc/tunnels.h"
#include "firc/tunrun.h"
#include "test_group_lists_util.h"

typedef struct harness {
    firc_loop_t *loop;
    firc_httpd_t *tcp;
    firc_config_t cfg;
    firc_dns_pipeline_t *pipeline;
    firc_fakeip_t *pool;
    firc_app_t *app;
    firc_groups_ctx_t ctx;
    firc_resolve_router_t *router;
    firc_dnsproxy_t *proxy;
    firc_doh_t *doh;
    pthread_t thread;
    firc_fake_ipt_t *fipt;
    firc_ipt_t *ipt;
    fake_rtnl_t *kernel;
    firc_rtnl_t *rtnl;
    fake_ct_t *ctk;
    firc_ct_t *ct;
    firc_tunrun_t *tunrun;
    sem_t tunrun_freed;
} harness_t;

static void *loop_thread(void *ud) {
    harness_t *h = ud;
    firc_loop_run(h->loop);
    return NULL;
}

#define TEST_PORT 18081

static harness_t *live_harness;

#define TEST_WALL_S 1792485000

static int64_t fixed_wall_s(void) { return TEST_WALL_S; }

static firc_dns_verdict_t pass_hook(firc_dns_msg_t *msg, const firc_ip_t *client, const char *network,
                                    firc_dns_resolver_t resolver, bool answered, void *ud) {
    (void)msg;
    (void)client;
    (void)network;
    (void)resolver;
    (void)answered;
    (void)ud;
    return FIRC_DNS_PASS;
}

static harness_t *harness_start_full(bool kernels, const char *tunnels);
static harness_t *harness_start(void) { return harness_start_full(false, NULL); }
static harness_t *harness_start_with_kernels(bool kernels) { return harness_start_full(kernels, NULL); }
static harness_t *harness_start_with_tunnels(const char *doc) { return harness_start_full(true, doc); }

static bool no_wan(const char *const *link, size_t n, bool *wan, void *ud) {
    (void)link;
    (void)ud;
    for (size_t i = 0; i < n; i++) { wan[i] = false; }
    return true;
}

typedef struct {
    harness_t *h;
    const char *yaml;
    bool ok;
    sem_t done;
} harness_tunnels_t;

static void harness_tunnels_cb(firc_loop_t *loop, void *ud) {
    harness_tunnels_t *c = ud;
    static const char *const link[] = {"lo"};
    const firc_tunrun_lan_t lan = {link, 1, no_wan, NULL};
    c->h->tunrun = firc_tunrun_new(loop, c->h->rtnl, 4300u, "tests/unit/fixtures/fake_tunvless.sh", &lan);
    c->h->ctx.tunrun = c->h->tunrun;
    firc_tunnels_t ts = {0};
    firc_tun_err_t te = {0};
    c->ok = c->h->tunrun != NULL && firc_tunnels_load_buffer(&ts, c->yaml, strlen(c->yaml), &te) == FIRC_OK;
    if (c->ok) { (void)firc_tunrun_apply(c->h->tunrun, &ts); }
    firc_tunnels_free(&ts);
    sem_post(&c->done);
}

static harness_t *harness_start_full(bool kernels, const char *tunnels) {
    harness_t *h = calloc(1, sizeof(*h));
    firc_config_init_defaults(&h->cfg);
    h->pipeline = firc_dns_pipeline_create();
    firc_fakeip_cfg_t pc = {0};
    pc.v4.base.len = 4; pc.v4.base.b[0] = 198; pc.v4.base.b[1] = 18; pc.v4.pool_cidr = 15; pc.v4.chunk_cidr = 24;
    pc.v6.base.len = 16; pc.v6.base.b[0] = 0xfd; pc.v6.base.b[1] = 0x37; pc.v6.pool_cidr = 48; pc.v6.chunk_cidr = 64;
    pc.max_names = 64; pc.idle_secs = 86400; pc.clamp_secs = 300;
    if (firc_fakeip_new(&pc, &h->pool) != FIRC_OK) { abort(); }
    firc_dns_pipeline_set_pool(h->pipeline, h->pool, 300);
    h->router = firc_resolve_router_new(h->pipeline);
    if (firc_loop_create(&h->loop) != FIRC_OK) { return NULL; }
    firc_dnsproxy_config_t pcfg = {.listen_addr = "127.0.0.1", .listen_port = 1,
                                   .upstream_addr = "127.0.0.1", .upstream_port = 53,
                                   .timeout_ms = 1000, .max_concurrent = 4, .max_idle_conns = 2};
    if (firc_dnsproxy_create(&pcfg, h->loop, pass_hook, NULL, &h->proxy) != FIRC_OK) { return NULL; }
    h->doh = firc_doh_new(h->loop);
    if (h->doh == NULL) { return NULL; }
    firc_app_deps_t deps = {.cfg = &h->cfg, .pipeline = h->pipeline, .pool = h->pool, .router = h->router,
                            .proxy = h->proxy, .doh = h->doh, .wall_s = fixed_wall_s};
    if (kernels) {
        h->fipt = firc_fake_ipt_new(FIRC_IPT_PROTO_IPV4);
        h->ipt = firc_ipt_new(firc_fake_ipt_as_xt(h->fipt), "FIRC_");
        firc_netfilter_register_base_chains(h->ipt, NULL);
        h->kernel = fake_rtnl_start(&h->rtnl);
        if (h->kernel == NULL) { return NULL; }
        fake_rtnl_set_link_flags(h->kernel, 0x1 | 0x10);
        deps.ipt4 = h->ipt;
        deps.rtnl = h->rtnl;
        h->ctk = fake_ct_start(&h->ct);
        if (h->ctk == NULL) { return NULL; }
        deps.ct = h->ct;
    }
    h->app = firc_app_create(&deps);
    if (kernels) { firc_app_set_running(h->app, true); }
    h->ctx.app = h->app;
    h->ctx.config_path = NULL;
    if (firc_httpd_create(h->loop, &h->tcp) != FIRC_OK) { return NULL; }
    firc_groups_register_routes(h->tcp, &h->ctx);
    if (firc_httpd_listen_tcp(h->tcp, "127.0.0.1", TEST_PORT) != FIRC_OK) { return NULL; }

    pthread_create(&h->thread, NULL, loop_thread, h);
    live_harness = h;
    if (tunnels != NULL) {
        harness_tunnels_t c = {.h = h, .yaml = tunnels};
        if (sem_init(&c.done, 0, 0) != 0 || firc_loop_post(h->loop, harness_tunnels_cb, &c) != FIRC_OK) { return NULL; }
        sem_wait(&c.done);
        sem_destroy(&c.done);
        if (!c.ok) { return NULL; }
    }
    return h;
}

static void tunrun_free_cb(firc_loop_t *loop, void *ud) {
    (void)loop;
    harness_t *h = ud;
    firc_tunrun_free(h->tunrun);
    h->tunrun = NULL;
    h->ctx.tunrun = NULL;
    sem_post(&h->tunrun_freed);
}

static void harness_stop(harness_t *h) {
    if (h == live_harness) { live_harness = NULL; }
    if (h->tunrun != NULL && sem_init(&h->tunrun_freed, 0, 0) == 0) {
        if (firc_loop_post(h->loop, tunrun_free_cb, h) == FIRC_OK) { sem_wait(&h->tunrun_freed); }
        sem_destroy(&h->tunrun_freed);
    }
    firc_loop_stop(h->loop);
    pthread_join(h->thread, NULL);
    firc_httpd_destroy(h->tcp);
    unsetenv("FIRC_STRATEGIES_DIR");
    firc_app_destroy(h->app);
    firc_dnsproxy_destroy(h->proxy);
    firc_doh_free(h->doh);
    firc_loop_destroy(h->loop);
    firc_resolve_router_free(h->router);
    if (h->ct) { firc_ct_close(h->ct); }
    if (h->ctk) { fake_ct_stop(h->ctk); }
    if (h->rtnl) { firc_rtnl_close(h->rtnl); }
    if (h->kernel) { fake_rtnl_stop(h->kernel); }
    if (h->ipt) { firc_ipt_free(h->ipt); }
    firc_dns_pipeline_destroy(h->pipeline);
    firc_fakeip_free(h->pool);
    firc_config_clear(&h->cfg);
    free(h);
}

static size_t wire_name(const char *domain, uint8_t *buf, size_t cap) {
    size_t out = 0;
    const char *label = domain;
    while (*label) {
        const char *dot = strchr(label, '.');
        size_t label_len = dot ? (size_t)(dot - label) : strlen(label);
        if (out + 1 + label_len + 1 > cap) { return 0; }
        buf[out++] = (uint8_t)label_len;
        memcpy(buf + out, label, label_len);
        out += label_len;
        label += label_len;
        if (*label == '.') { label++; }
    }
    if (out + 1 > cap) { return 0; }
    buf[out++] = 0;
    return out;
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

/* Sends one request on a new connection; returns the status and, if asked, the parsed body to free. */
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
    char resp[16384];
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

static const char *or_none(const char *s) { return s != NULL ? s : "(none)"; }

static bool jbool(cJSON *obj, const char *key) {
    cJSON *v = cJSON_GetObjectItemCaseSensitive(obj, key);
    return cJSON_IsTrue(v);
}

static cJSON *list_at(cJSON *group, int index) {
    return cJSON_GetArrayItem(cJSON_GetObjectItemCaseSensitive(group, "lists"), index);
}

static const char *fetch_via_of(cJSON *group, int index) {
    return or_none(jstr(list_at(group, index), "fetchVia"));
}

#define BAD_FETCH_VIA "fetchVia must be wan, group, a tunnel id or iface:<name>"
#define TUNS                                                                                                 \
    "tunnels:\n  - id: t1\n    device: tunvless3\n    enable: false\n    sources:\n      - id: 0000000a\n"   \
    "        link: \"vless://00000000-0000-4000-8000-000000000001@a.example.invalid:443?security=none#A\"\n" \
    "  - id: d\n    device: tunvless0\n    desync: true\n"

TEST fetch_via_round_trips_through_group_crud(void) {
    harness_t *h = harness_start();
    ASSERT(h != NULL);
    cJSON *out = NULL;
    const char *path = "/api/v1/groups/0a1b2c3d";
    ASSERT_EQ(200, do_request("POST", "/api/v1/groups",
                              "{\"id\":\"0a1b2c3d\",\"name\":\"g\",\"interface\":\"eth0\",\"enable\":false,"
                              "\"lists\":[{\"id\":\"00000001\",\"url\":\"https://a.example/list\",\"fetchVia\":\"group\"},"
                              "{\"url\":\"https://b.example/list\",\"fetchVia\":\"wan\"},"
                              "{\"url\":\"https://c.example/list\",\"fetchVia\":\"iface:eth9\"},"
                              "{\"url\":\"https://d.example/list\",\"fetchVia\":\"tunnel1\"}]}",
                              &out));
    ASSERT_STR_EQ("group", fetch_via_of(out, 0));
    ASSERT_STR_EQ("wan", fetch_via_of(out, 1));
    ASSERT_STR_EQ("iface:eth9", fetch_via_of(out, 2));
    ASSERT_STR_EQ("tunnel1", fetch_via_of(out, 3));
    ASSERT(cJSON_GetObjectItemCaseSensitive(list_at(out, 0), "viaGroup") == NULL);
    cJSON_Delete(out);

    ASSERT_EQ(200, do_request("PUT", path, "{\"name\":\"renamed\"}", &out));
    ASSERT_STR_EQ("group", fetch_via_of(out, 0));
    ASSERT_STR_EQ("tunnel1", fetch_via_of(out, 3));
    cJSON_Delete(out);

    ASSERT_EQ(200, do_request("GET", path, NULL, &out));
    ASSERT_STR_EQ("group", fetch_via_of(out, 0));
    ASSERT_STR_EQ("wan", fetch_via_of(out, 1));
    ASSERT_STR_EQ("iface:eth9", fetch_via_of(out, 2));
    cJSON_Delete(out);

    ASSERT_EQ(200, do_request("PUT", path,
                              "{\"lists\":[{\"id\":\"00000001\",\"url\":\"https://a.example/list\",\"fetchVia\":\"wan\"}]}",
                              &out));
    ASSERT_STR_EQ("wan", fetch_via_of(out, 0));
    cJSON_Delete(out);
    harness_stop(h);
    PASS();
}

TEST a_list_without_fetch_via_is_refused(void) {
    harness_t *h = harness_start();
    ASSERT(h != NULL);
    static const char *const items[] = {
        "{\"url\":\"https://a.example/list\"}",
        "{\"url\":\"https://a.example/list\",\"fetchVia\":true}",
        "{\"url\":\"https://a.example/list\",\"fetchVia\":null}",
        "{\"url\":\"https://a.example/list\",\"fetchVia\":\"\"}",
        "{\"url\":\"https://a.example/list\",\"fetchVia\":\"WAN\"}",
        "{\"url\":\"https://a.example/list\",\"fetchVia\":\"Group\"}",
        "{\"url\":\"https://a.example/list\",\"fetchVia\":\"iface:\"}",
        "{\"url\":\"https://a.example/list\",\"fetchVia\":\"a b\"}",
        "{\"url\":\"https://a.example/list\",\"fetchVia\":\"abcdefghijklmnop\"}",
    };
    for (size_t i = 0; i < sizeof(items) / sizeof(items[0]); i++) {
        char body[512];
        cJSON *out = NULL;
        snprintf(body, sizeof(body), "{\"name\":\"g\",\"interface\":\"eth0\",\"lists\":[%s]}", items[i]);
        ASSERT_EQm(items[i], 400, do_request("POST", "/api/v1/groups", body, &out));
        ASSERT_STR_EQm(items[i], "lists.fetchVia", or_none(jstr(out, "field")));
        ASSERT_STR_EQm(items[i], BAD_FETCH_VIA, or_none(jstr(out, "error")));
        cJSON_Delete(out);
    }
    cJSON *out = NULL;
    ASSERT_EQ(200, do_request("POST", "/api/v1/groups",
                              "{\"id\":\"0a1b2c3d\",\"name\":\"g\",\"interface\":\"eth0\",\"enable\":false,"
                              "\"lists\":[{\"id\":\"00000001\",\"url\":\"https://a.example/list\",\"fetchVia\":\"group\"}]}",
                              NULL));
    ASSERT_EQ(400, do_request("PUT", "/api/v1/groups/0a1b2c3d",
                              "{\"lists\":[{\"id\":\"00000001\",\"url\":\"https://a.example/list\"}]}", &out));
    ASSERT_STR_EQ("lists.fetchVia", or_none(jstr(out, "field")));
    cJSON_Delete(out);
    ASSERT_EQ(200, do_request("GET", "/api/v1/groups/0a1b2c3d", NULL, &out));
    ASSERT_STR_EQ("group", fetch_via_of(out, 0));
    cJSON_Delete(out);
    harness_stop(h);
    PASS();
}

TEST a_list_through_an_unknown_tunnel_is_refused(void) {
    harness_t *h = harness_start_with_tunnels(TUNS);
    ASSERT(h != NULL);
    static const char *const refused[][2] = {
        {"t2", "group \"g\" fetches a list through tunnel t2, which is not there"},
        {"T1", "group \"g\" fetches a list through tunnel T1, which is not there"},
    };
    for (size_t i = 0; i < sizeof(refused) / sizeof(refused[0]); i++) {
        char body[512];
        cJSON *out = NULL;
        snprintf(body, sizeof(body),
                 "{\"name\":\"g\",\"interface\":\"eth0\",\"enable\":false,"
                 "\"lists\":[{\"url\":\"https://a.example/list\",\"fetchVia\":\"%s\"}]}",
                 refused[i][0]);
        ASSERT_EQm(refused[i][0], 400, do_request("POST", "/api/v1/groups", body, &out));
        ASSERT_STR_EQ("lists.fetchVia", or_none(jstr(out, "field")));
        ASSERT_STR_EQ(refused[i][1], or_none(jstr(out, "error")));
        cJSON_Delete(out);
    }
    cJSON *out = NULL;
    ASSERT_EQ(400, do_request("PUT", "/api/v1/groups",
                              "{\"groups\":[{\"name\":\"k\",\"interface\":\"eth0\",\"enable\":false,"
                              "\"lists\":[{\"url\":\"https://a.example/list\",\"fetchVia\":\"t2\"}]}]}",
                              &out));
    ASSERT_STR_EQ("lists.fetchVia", or_none(jstr(out, "field")));
    ASSERT_STR_EQ("group \"k\" fetches a list through tunnel t2, which is not there", or_none(jstr(out, "error")));
    cJSON_Delete(out);
    ASSERT_EQ(200, do_request("POST", "/api/v1/groups",
                              "{\"name\":\"g\",\"interface\":\"eth0\",\"enable\":false,"
                              "\"lists\":[{\"url\":\"https://a.example/list\",\"fetchVia\":\"t1\"},"
                              "{\"url\":\"https://b.example/list\",\"fetchVia\":\"d\"}]}",
                              &out));
    ASSERT_STR_EQ("t1", fetch_via_of(out, 0));
    ASSERT_STR_EQ("d", fetch_via_of(out, 1));
    cJSON_Delete(out);
    harness_stop(h);
    PASS();
}

TEST a_put_of_one_group_through_an_unknown_tunnel_is_refused_naming_the_live_group(void) {
    harness_t *h = harness_start_with_tunnels(TUNS);
    ASSERT(h != NULL);
    ASSERT_EQ(200, do_request("POST", "/api/v1/groups",
                              "{\"id\":\"0a1b2c3d\",\"name\":\"live\",\"interface\":\"eth0\",\"enable\":false,"
                              "\"lists\":[{\"url\":\"https://a.example/list\",\"fetchVia\":\"t1\"}]}",
                              NULL));
    cJSON *out = NULL;
    ASSERT_EQ(400, do_request("PUT", "/api/v1/groups/0a1b2c3d",
                              "{\"name\":\"next\",\"lists\":[{\"url\":\"https://a.example/list\",\"fetchVia\":\"t2\"}]}",
                              &out));
    ASSERT_STR_EQ("lists.fetchVia", or_none(jstr(out, "field")));
    ASSERT_STR_EQ("group \"next\" fetches a list through tunnel t2, which is not there", or_none(jstr(out, "error")));
    cJSON_Delete(out);
    ASSERT_EQ(400, do_request("PUT", "/api/v1/groups/0a1b2c3d",
                              "{\"lists\":[{\"url\":\"https://a.example/list\",\"fetchVia\":\"t2\"}]}", &out));
    ASSERT_STR_EQ("lists.fetchVia", or_none(jstr(out, "field")));
    ASSERT_STR_EQ("group \"live\" fetches a list through tunnel t2, which is not there", or_none(jstr(out, "error")));
    cJSON_Delete(out);
    ASSERT_EQ(200, do_request("GET", "/api/v1/groups/0a1b2c3d", NULL, &out));
    ASSERT_STR_EQ("live", or_none(jstr(out, "name")));
    ASSERT_STR_EQ("t1", fetch_via_of(out, 0));
    cJSON_Delete(out);
    harness_stop(h);
    PASS();
}

TEST a_list_through_a_tunnel_device_is_refused(void) {
    harness_t *h = harness_start_with_tunnels(TUNS);
    ASSERT(h != NULL);
    static const char *const devices[] = {"iface:tunvless3", "iface:tunvless0"};
    for (size_t i = 0; i < sizeof(devices) / sizeof(devices[0]); i++) {
        char body[512];
        cJSON *out = NULL;
        snprintf(body, sizeof(body),
                 "{\"name\":\"g\",\"interface\":\"eth0\",\"enable\":false,"
                 "\"lists\":[{\"url\":\"https://a.example/list\",\"fetchVia\":\"%s\"}]}",
                 devices[i]);
        ASSERT_EQm(devices[i], 400, do_request("POST", "/api/v1/groups", body, &out));
        ASSERT_STR_EQ("lists.fetchVia", or_none(jstr(out, "field")));
        ASSERT_STR_EQ("use the tunnel id, not its device", or_none(jstr(out, "error")));
        cJSON_Delete(out);
    }
    ASSERT_EQ(200, do_request("POST", "/api/v1/groups",
                              "{\"name\":\"g\",\"interface\":\"eth0\",\"enable\":false,"
                              "\"lists\":[{\"url\":\"https://a.example/list\",\"fetchVia\":\"iface:tunvless7\"},"
                              "{\"url\":\"https://b.example/list\",\"fetchVia\":\"iface:eth9\"}]}",
                              NULL));
    harness_stop(h);
    PASS();
}

TEST changing_fetch_via_refetches_the_list(void) {
    harness_t *h = harness_start();
    ASSERT(h != NULL);
    const char *path = "/api/v1/groups/0a1b2c3d";
    ASSERT_EQ(200, do_request("POST", "/api/v1/groups",
                              "{\"id\":\"0a1b2c3d\",\"name\":\"g\",\"interface\":\"eth0\",\"enable\":false,"
                              "\"lists\":[{\"id\":\"00000001\",\"url\":\"https://a.example/list\",\"fetchVia\":\"wan\"}]}",
                              NULL));
    firc_id_t id;
    ASSERT_EQ(FIRC_OK, firc_id_parse("0a1b2c3d", &id));
    firc_group_list_t *l = firc_ruleset_group_mut(firc_app_find_group_by_id(h->app, id))->lists[0];
    l->has_body_hash = true;
    l->last_check = 500;
    ASSERT_EQ(200, do_request("PUT", path,
                              "{\"lists\":[{\"id\":\"00000001\",\"url\":\"https://a.example/list\",\"fetchVia\":\"wan\"}]}",
                              NULL));
    l = firc_ruleset_group_mut(firc_app_find_group_by_id(h->app, id))->lists[0];
    ASSERT_FALSE(l->refetch);
    ASSERT_EQ_FMT(500u, (unsigned)l->last_check, "%u");
    ASSERT_EQ(200, do_request("PUT", path,
                              "{\"lists\":[{\"id\":\"00000001\",\"url\":\"https://a.example/list\","
                              "\"fetchVia\":\"iface:eth9\"}]}",
                              NULL));
    l = firc_ruleset_group_mut(firc_app_find_group_by_id(h->app, id))->lists[0];
    ASSERT(l->refetch);
    ASSERT_EQ_FMT(0u, (unsigned)l->last_check, "%u");
    harness_stop(h);
    PASS();
}

TEST a_put_without_lists_keeps_each_lists_route(void) {
    harness_t *h = harness_start();
    ASSERT(h != NULL);
    cJSON *out = NULL;
    ASSERT_EQ(200, do_request("POST", "/api/v1/groups",
                              "{\"id\":\"0a1b2c3e\",\"name\":\"g\",\"interface\":\"eth0\",\"enable\":false,"
                              "\"lists\":[{\"url\":\"https://a.example/list\",\"fetchVia\":\"wan\"},{\"url\":\"https://b.example/list\",\"fetchVia\":\"wan\"}]}",
                              &out));
    cJSON_Delete(out);
    firc_id_t id;
    ASSERT_EQ(FIRC_OK, firc_id_parse("0a1b2c3e", &id));
    firc_ruleset_t *rs = firc_app_find_group_by_id(h->app, id);
    ASSERT(rs != NULL);
    ASSERT_STR_EQ("wan", firc_ruleset_group(rs)->lists[0]->fetch_via);
    snprintf(firc_ruleset_group(rs)->lists[0]->fetch_via, FIRC_FETCH_VIA_CAP, "tunnel1");
    snprintf(firc_ruleset_group(rs)->lists[1]->fetch_via, FIRC_FETCH_VIA_CAP, "iface:PPPoE0");
    ASSERT_EQ(200, do_request("PUT", "/api/v1/groups/0a1b2c3e", "{\"name\":\"renamed\"}", &out));
    cJSON_Delete(out);
    rs = firc_app_find_group_by_id(h->app, id);
    ASSERT(rs != NULL);
    ASSERT_STR_EQ("renamed", firc_ruleset_group(rs)->name);
    ASSERT_STR_EQ("tunnel1", firc_ruleset_group(rs)->lists[0]->fetch_via);
    ASSERT_STR_EQ("iface:PPPoE0", firc_ruleset_group(rs)->lists[1]->fetch_via);
    harness_stop(h);
    PASS();
}

#define GROUP_VIA_WHY "fetchVia group is not for a list of a group whose interface is block, dns or hosts"

TEST fetch_via_group_is_refused_on_a_block_dns_or_hosts_group(void) {
    harness_t *h = harness_start();
    ASSERT(h != NULL);
    static const char *const heads[] = {
        "\"interface\":\"block\"",
        "\"interface\":\"dns\",\"resolve\":{\"server\":\"9.9.9.9\"}",
        "\"interface\":\"hosts\"",
    };
    for (size_t i = 0; i < sizeof(heads) / sizeof(heads[0]); i++) {
        char body[512];
        cJSON *out = NULL;
        snprintf(body, sizeof(body),
                 "{\"name\":\"g\",%s,\"lists\":[{\"url\":\"https://a.example/list\",\"fetchVia\":\"group\"}]}", heads[i]);
        ASSERT_EQm(heads[i], 400, do_request("POST", "/api/v1/groups", body, &out));
        ASSERT_STR_EQm(heads[i], "lists.fetchVia", or_none(jstr(out, "field")));
        ASSERT_STR_EQm(heads[i], GROUP_VIA_WHY, or_none(jstr(out, "error")));
        cJSON_Delete(out);
        snprintf(body, sizeof(body),
                 "{\"name\":\"g\",%s,\"lists\":[{\"url\":\"https://a.example/list\",\"fetchVia\":\"wan\"}]}", heads[i]);
        ASSERT_EQm(heads[i], 200, do_request("POST", "/api/v1/groups", body, NULL));
    }
    harness_stop(h);
    PASS();
}

static char *read_text(const char *path) {
    FILE *f = fopen(path, "r");
    if (f == NULL) { return NULL; }
    char *buf = calloc(1, 16384);
    if (buf != NULL) { buf[fread(buf, 1, 16383, f)] = '\0'; }
    fclose(f);
    return buf;
}

TEST a_move_to_block_keeping_a_group_list_is_refused(void) {
    harness_t *h = harness_start();
    ASSERT(h != NULL);
    char dir[] = "/tmp/firc-via-XXXXXX";
    ASSERT(tmpdirs_make(dir) != NULL);
    char conf[64], yaml[80];
    snprintf(conf, sizeof(conf), "%s/firc.conf", dir);
    snprintf(yaml, sizeof(yaml), "%s/groups.yaml", dir);
    h->ctx.config_path = conf;
    cJSON *out = NULL;
    ASSERT_EQ(200, do_request("POST", "/api/v1/groups?save=true",
                              "{\"id\":\"0a1b2c3d\",\"name\":\"g\",\"interface\":\"eth0\",\"enable\":false,"
                              "\"lists\":[{\"url\":\"https://a.example/list\",\"fetchVia\":\"group\"}]}",
                              NULL));
    char *before = read_text(yaml);
    ASSERT(before != NULL);
    ASSERTm(before, strstr(before, "fetchVia: group\n") != NULL);
    ASSERT_EQ(400, do_request("PUT", "/api/v1/groups/0a1b2c3d?save=true", "{\"interface\":\"block\"}", &out));
    ASSERT_STR_EQ("lists.fetchVia", or_none(jstr(out, "field")));
    ASSERT_STR_EQ(GROUP_VIA_WHY, or_none(jstr(out, "error")));
    cJSON_Delete(out);
    char *after = read_text(yaml);
    ASSERT(after != NULL);
    ASSERT_STR_EQ(before, after);
    free(before);
    free(after);
    ASSERT_EQ(200, do_request("GET", "/api/v1/groups/0a1b2c3d", NULL, &out));
    ASSERT_STR_EQ("eth0", or_none(jstr(out, "interface")));
    cJSON_Delete(out);
    h->ctx.config_path = NULL;
    harness_stop(h);
    PASS();
}

TEST get_groups_starts_empty(void) {
    harness_t *h = harness_start();
    ASSERT(h != NULL);
    cJSON *out = NULL;
    ASSERT_EQ(200, do_request("GET", "/api/v1/groups", NULL, &out));
    cJSON *groups = cJSON_GetObjectItemCaseSensitive(out, "groups");
    ASSERT(cJSON_IsArray(groups));
    ASSERT_EQ(0, cJSON_GetArraySize(groups));
    cJSON_Delete(out);
    harness_stop(h);
    PASS();
}

TEST create_group_defaults_enable(void) {
    harness_t *h = harness_start();
    ASSERT(h != NULL);
    cJSON *out = NULL;
    ASSERT_EQ(200, do_request("POST", "/api/v1/groups",
                             "{\"name\":\"g1\",\"color\":\"#ABCDEF\",\"interface\":\"eth0\"}", &out));
    ASSERT_STR_EQ("g1", jstr(out, "name"));
    ASSERT(cJSON_GetObjectItemCaseSensitive(out, "color") == NULL);
    ASSERT_STR_EQ("eth0", jstr(out, "interface"));
    ASSERT(jbool(out, "enable"));
    cJSON *rules = cJSON_GetObjectItemCaseSensitive(out, "rules");
    ASSERT(cJSON_IsArray(rules));
    ASSERT_EQ(0, cJSON_GetArraySize(rules));
    ASSERT(jstr(out, "id") != NULL);
    ASSERT_EQ(8u, strlen(jstr(out, "id")));
    cJSON_Delete(out);
    harness_stop(h);
    PASS();
}

TEST get_group_unknown_and_invalid_id(void) {
    harness_t *h = harness_start();
    ASSERT(h != NULL);
    ASSERT_EQ(400, do_request("GET", "/api/v1/groups/nothex!", NULL, NULL));
    ASSERT_EQ(404, do_request("GET", "/api/v1/groups/deadbeef", NULL, NULL));
    harness_stop(h);
    PASS();
}

/* Catches: a PUT without rules dropping them, or a field of theirs, from the group. */
TEST put_group_updates_fields_and_keeps_rules_when_absent(void) {
    harness_t *h = harness_start();
    ASSERT(h != NULL);
    cJSON *created = NULL;
    ASSERT_EQ(200, do_request("POST", "/api/v1/groups",
                             "{\"name\":\"g1\",\"interface\":\"eth0\","
                             "\"rules\":[{\"type\":\"domain\",\"rule\":\"example.com\","
                             "\"enable\":true,\"comment\":\"kept\"}]}",
                             &created));
    char id[9];
    snprintf(id, sizeof(id), "%s", jstr(created, "id"));
    cJSON *rules0 = cJSON_GetObjectItemCaseSensitive(created, "rules");
    const char *rule_id = jstr(cJSON_GetArrayItem(rules0, 0), "id");
    char rule_id_buf[9];
    snprintf(rule_id_buf, sizeof(rule_id_buf), "%s", rule_id);
    cJSON_Delete(created);

    char path[64];
    snprintf(path, sizeof(path), "/api/v1/groups/%s", id);
    cJSON *updated = NULL;
    ASSERT_EQ(200,
             do_request("PUT", path, "{\"name\":\"g1-renamed\",\"interface\":\"eth1\"}",
                       &updated));
    ASSERT_STR_EQ("g1-renamed", jstr(updated, "name"));
    ASSERT_STR_EQ("eth1", jstr(updated, "interface"));
    cJSON *rules1 = cJSON_GetObjectItemCaseSensitive(updated, "rules");
    ASSERT_EQ(1, cJSON_GetArraySize(rules1));
    ASSERT_STR_EQ(rule_id_buf, jstr(cJSON_GetArrayItem(rules1, 0), "id"));
    ASSERT_STR_EQm("the comment is carried with the rule", "kept", or_none(jstr(cJSON_GetArrayItem(rules1, 0), "comment")));
    cJSON_Delete(updated);
    harness_stop(h);
    PASS();
}

/* Catches: a device selector lost through the API, or an empty entry accepted. */
TEST a_groups_device_selector_round_trips_through_the_api(void) {
    harness_t *h = harness_start();
    ASSERT(h != NULL);
    cJSON *out = NULL;
    ASSERT_EQ(200, do_request("POST", "/api/v1/groups",
                             "{\"name\":\"kids\",\"interface\":\"eth0\","
                             "\"devices\":{\"allow\":[\"192.168.1.0/24\",\"policy:Kids\"],\"deny\":[\"192.168.1.5\"]}}",
                             &out));
    cJSON *dev = cJSON_GetObjectItemCaseSensitive(out, "devices");
    ASSERT(cJSON_IsObject(dev));
    cJSON *allow = cJSON_GetObjectItemCaseSensitive(dev, "allow");
    ASSERT_EQ(2, cJSON_GetArraySize(allow));
    ASSERT_STR_EQ("policy:Kids", cJSON_GetArrayItem(allow, 1)->valuestring);
    ASSERT_EQ(1, cJSON_GetArraySize(cJSON_GetObjectItemCaseSensitive(dev, "deny")));
    cJSON_Delete(out);

    ASSERT_EQ(400, do_request("POST", "/api/v1/groups",
                             "{\"name\":\"bad\",\"interface\":\"eth0\","
                             "\"devices\":{\"allow\":[\"the-tv\"]}}",
                             &out));
    cJSON_Delete(out);
    ASSERT_EQm("an entry that is not a string is refused, not dropped", 400,
               do_request("POST", "/api/v1/groups",
                          "{\"name\":\"bad\",\"interface\":\"eth0\","
                          "\"devices\":{\"allow\":[1, true]}}",
                          &out));
    cJSON_Delete(out);
    harness_stop(h);
    PASS();
}

static int selector_of(cJSON *group, const char *list, const char *want_first) {
    cJSON *dev = cJSON_GetObjectItemCaseSensitive(group, "devices");
    cJSON *arr = dev ? cJSON_GetObjectItemCaseSensitive(dev, list) : NULL;
    if (!cJSON_IsArray(arr)) { return -1; }
    int n = cJSON_GetArraySize(arr);
    if (want_first != NULL && (n == 0 || strcmp(cJSON_GetArrayItem(arr, 0)->valuestring, want_first) != 0)) {
        return -2;
    }
    return n;
}

/* Catches: a PUT without the key widening a selector group to everyone, or null not clearing it. */
TEST a_put_replaces_keeps_or_clears_the_selector(void) {
    harness_t *h = harness_start();
    ASSERT(h != NULL);
    cJSON *out = NULL;
    ASSERT_EQ(200, do_request("POST", "/api/v1/groups",
                             "{\"name\":\"kids\",\"interface\":\"eth0\","
                             "\"devices\":{\"allow\":[\"10.0.0.1\"]}}",
                             &out));
    char path[96];
    snprintf(path, sizeof(path), "/api/v1/groups/%s", jstr(out, "id"));
    cJSON_Delete(out);

    ASSERT_EQ(200, do_request("PUT", path,
                             "{\"name\":\"kids\",\"interface\":\"eth0\","
                             "\"devices\":{\"allow\":[\"10.0.0.2\"],\"deny\":[\"10.0.0.3\"]}}",
                             &out));
    ASSERT_EQ_FMTm("the response carries the new selector", 1, selector_of(out, "allow", "10.0.0.2"), "%d");
    ASSERT_EQ_FMT(1, selector_of(out, "deny", "10.0.0.3"), "%d");
    cJSON_Delete(out);
    ASSERT_EQ(200, do_request("GET", path, NULL, &out));
    ASSERT_EQ_FMTm("and so does the group", 1, selector_of(out, "allow", "10.0.0.2"), "%d");
    cJSON_Delete(out);

    ASSERT_EQ(200, do_request("PUT", path, "{\"name\":\"kids renamed\",\"interface\":\"eth0\"}", &out));
    cJSON_Delete(out);
    ASSERT_EQ(200, do_request("GET", path, NULL, &out));
    ASSERT_EQ_FMTm("no devices key: the selector is kept", 1, selector_of(out, "allow", "10.0.0.2"), "%d");
    ASSERT_EQ_FMT(1, selector_of(out, "deny", "10.0.0.3"), "%d");
    cJSON_Delete(out);

    ASSERT_EQ(200, do_request("PUT", path, "{\"name\":\"kids\",\"interface\":\"eth0\",\"devices\":null}", &out));
    cJSON_Delete(out);
    ASSERT_EQ(200, do_request("GET", path, NULL, &out));
    ASSERT_EQ_FMTm("devices null: everyone again", 0, selector_of(out, "allow", NULL), "%d");
    ASSERT_EQ_FMT(0, selector_of(out, "deny", NULL), "%d");
    cJSON_Delete(out);

    ASSERT_EQm("a bad entry on PUT is a 400", 400,
               do_request("PUT", path, "{\"name\":\"kids\",\"interface\":\"eth0\",\"devices\":{\"deny\":[\"nope\"]}}", &out));
    cJSON_Delete(out);
    harness_stop(h);
    PASS();
}

/* Catches: a MAC entry stored with upper case or '-', which the saver then writes. */
TEST the_api_stores_and_answers_a_mac_entry_canonical(void) {
    harness_t *h = harness_start();
    ASSERT(h != NULL);
    cJSON *out = NULL;
    ASSERT_EQ(200, do_request("POST", "/api/v1/groups",
                              "{\"id\":\"0a1b2c3d\",\"name\":\"kids\",\"interface\":\"eth0\","
                              "\"devices\":{\"allow\":[\"mac:AA-BB-CC-DD-EE-0F\"],\"deny\":[\"mac:AA-BB-CC-DD-EE-10\"]}}",
                              &out));
    ASSERT_EQ_FMT(1, selector_of(out, "allow", "mac:aa:bb:cc:dd:ee:0f"), "%d");
    ASSERT_EQ_FMTm("deny is canonicalised too", 1, selector_of(out, "deny", "mac:aa:bb:cc:dd:ee:10"), "%d");
    cJSON_Delete(out);
    ASSERT_EQ(200, do_request("GET", "/api/v1/groups/0a1b2c3d", NULL, &out));
    ASSERT_EQ_FMTm("and so does the group", 1, selector_of(out, "allow", "mac:aa:bb:cc:dd:ee:0f"), "%d");
    ASSERT_EQ_FMT(1, selector_of(out, "deny", "mac:aa:bb:cc:dd:ee:10"), "%d");
    cJSON_Delete(out);
    harness_stop(h);
    PASS();
}

/* Catches: a bad device entry refused without naming the field and group, or a refused batch applied. */
TEST a_bad_device_entry_is_refused_naming_the_field_and_the_group(void) {
    harness_t *h = harness_start();
    ASSERT(h != NULL);
    cJSON *out = NULL;
    ASSERT_EQ(400, do_request("POST", "/api/v1/groups",
                              "{\"id\":\"0a1b2c3d\",\"name\":\"kids\",\"interface\":\"eth0\","
                              "\"devices\":{\"allow\":[\"mac:aa:bb\"]}}",
                              &out));
    ASSERTm("the 400 names a field (the old body has none)", jstr(out, "field") != NULL);
    ASSERT_STR_EQ("devices.allow", jstr(out, "field"));
    ASSERT_STR_EQ("0a1b2c3d", jstr(out, "group"));
    ASSERT(strstr(jstr(out, "error"), "mac:aa:bb") != NULL);
    ASSERT(strstr(jstr(out, "error"), "MAC") != NULL);
    cJSON_Delete(out);

    ASSERT_EQ(400, do_request("POST", "/api/v1/groups",
                              "{\"id\":\"0a1b2c3d\",\"name\":\"kids\",\"interface\":\"eth0\","
                              "\"devices\":{\"deny\":[\"the-tv\"]}}",
                              &out));
    ASSERT_STR_EQ("devices.deny", jstr(out, "field"));
    ASSERT(strstr(jstr(out, "error"), "the-tv") != NULL);
    cJSON_Delete(out);

    ASSERT_EQ(400, do_request("POST", "/api/v1/groups",
                              "{\"id\":\"0a1b2c3d\",\"name\":\"kids\",\"interface\":\"eth0\",\"devices\":\"all\"}", &out));
    ASSERT_STR_EQ("devices", jstr(out, "field"));
    cJSON_Delete(out);

    ASSERT_EQ(200, do_request("POST", "/api/v1/groups", "{\"id\":\"0a1b2c3d\",\"name\":\"kids\",\"interface\":\"eth0\"}", &out));
    cJSON_Delete(out);
    ASSERT_EQ(400, do_request("PUT", "/api/v1/groups",
                              "{\"groups\":[{\"id\":\"0a1b2c3d\",\"name\":\"kids\",\"interface\":\"eth0\"},"
                              "{\"id\":\"0a1b2c3f\",\"name\":\"tv\",\"interface\":\"eth0\","
                              "\"devices\":{\"deny\":[\"mac:00:00:00:00:00:00\"]}}]}",
                              &out));
    ASSERT_STR_EQ("0a1b2c3f", jstr(out, "group"));
    ASSERT_STR_EQ("devices.deny", jstr(out, "field"));
    cJSON_Delete(out);
    ASSERT_EQ(200, do_request("GET", "/api/v1/groups", NULL, &out));
    ASSERT_EQm("the refused batch changed nothing", 1, cJSON_GetArraySize(cJSON_GetObjectItemCaseSensitive(out, "groups")));
    cJSON_Delete(out);
    harness_stop(h);
    PASS();
}

static firc_ruleset_t *only_group(harness_t *h) {
    return firc_app_user_group_count(h->app) == 1 ? firc_app_user_group_at(h->app, 0) : NULL;
}

static char *saved_groups_of(harness_t *h) {
    firc_group_t *gp = (firc_group_t *)firc_ruleset_group(only_group(h));
    firc_config_t c = h->cfg;
    c.groups = &gp;
    c.n_groups = 1;
    char *out = NULL;
    size_t len = 0;
    return firc_config_save_buffer_part(&c, FIRC_CFG_GROUPS, &out, &len) == FIRC_OK ? out : NULL;
}

TEST a_put_moves_a_live_group_between_list_lengths_both_ways(void) {
    harness_t *h = harness_start();
    ASSERT(h != NULL);
    cJSON *out = NULL;
    ASSERT_EQ(200, do_request("POST", "/api/v1/groups", "{\"name\":\"g\",\"interface\":\"nwg0\"}", &out));
    char path[96];
    snprintf(path, sizeof(path), "/api/v1/groups/%s", jstr(out, "id"));
    cJSON_Delete(out);

    ASSERT_EQ(200, do_request("PUT", path, "{\"name\":\"g\",\"interface\":[\"nwg3\",\"nwg4\",\"nwg5\"]}", &out));
    cJSON_Delete(out);
    const firc_group_t *g = firc_ruleset_group(only_group(h));
    ASSERT_EQ_FMT((size_t)3, firc_group_n_ifaces(g), "%zu");
    ASSERT_STR_EQ("nwg3", firc_group_iface_at(g, 0));
    ASSERT_STR_EQ("nwg4", firc_group_iface_at(g, 1));
    ASSERT_STR_EQ("nwg5", firc_group_iface_at(g, 2));
    char *yaml = saved_groups_of(h);
    ASSERT(yaml != NULL);
    ASSERT(strstr(yaml, "interface:\n  - nwg3\n  - nwg4\n  - nwg5\n") != NULL);
    free(yaml);

    ASSERT_EQ(200, do_request("PUT", path, "{\"name\":\"g\",\"interface\":[\"nwg6\"]}", &out));
    ASSERT_STR_EQ("nwg6", jstr(out, "interface"));
    cJSON_Delete(out);
    g = firc_ruleset_group(only_group(h));
    ASSERT_EQ_FMT((size_t)1, firc_group_n_ifaces(g), "%zu");
    ASSERT_STR_EQ("nwg6", firc_group_iface_at(g, 0));
    ASSERT_STR_EQ("", firc_group_iface_at(g, 1));
    yaml = saved_groups_of(h);
    ASSERT(yaml != NULL);
    ASSERT(strstr(yaml, "interface: nwg6\n") != NULL);
    ASSERT_EQ(NULL, strstr(yaml, "nwg4"));
    free(yaml);
    harness_stop(h);
    PASS();
}

/* Catches: a refused PUT taking the group out of netfilter before the body was checked. */
TEST a_refused_put_leaves_the_group_in_the_kernel(void) {
    harness_t *h = harness_start_with_kernels(true);
    ASSERT(h != NULL);
    cJSON *out = NULL;
    ASSERT_EQ(200, do_request("POST", "/api/v1/groups", "{\"name\":\"g\",\"interface\":\"lo\"}", &out));
    char path[96];
    snprintf(path, sizeof(path), "/api/v1/groups/%s", jstr(out, "id"));
    cJSON_Delete(out);
    firc_ruleset_t *rs = only_group(h);
    ASSERT(rs != NULL);
    ASSERTm("the group is live", firc_ruleset_runtime_enabled(rs));
    size_t chains_before = fake_rtnl_count(h->kernel, 33 , 0);

    ASSERT_EQ(400, do_request("PUT", path, "{\"name\":\"g\",\"interface\":\"lo\",\"devices\":{\"allow\":[\"the-tv\"]}}", &out));
    cJSON_Delete(out);
    ASSERTm("still live", firc_ruleset_runtime_enabled(rs));
    ASSERT_EQ_FMTm("and its ip rule was never touched", chains_before, fake_rtnl_count(h->kernel, 33, 0), "%zu");
    harness_stop(h);
    PASS();
}

/* The mark the daemon installed for the group's ip rule, read back from the kernel. */
static uint32_t installed_group_mark(harness_t *h) {
    fake_rtnl_msg_t msgs[64];
    size_t n = fake_rtnl_messages(h->kernel, msgs, 64);
    for (size_t i = 0; i < n; i++) {
        if (msgs[i].type == 32  && (msgs[i].mark & FIRC_MARK_GROUP_MASK) != 0) {
            return msgs[i].mark & FIRC_MARK_GROUP_MASK;
        }
    }
    return 0;
}

/* Catches: a rename flushing the flows of a group that still routes them the same way. */
TEST renaming_a_group_keeps_the_flows_it_is_steering(void) {
    harness_t *h = harness_start_with_kernels(true);
    ASSERT(h != NULL);
    cJSON *out = NULL;
    ASSERT_EQ(200, do_request("POST", "/api/v1/groups", "{\"name\":\"g\",\"interface\":\"lo\"}", &out));
    char path[96];
    snprintf(path, sizeof(path), "/api/v1/groups/%s", jstr(out, "id"));
    cJSON_Delete(out);
    uint32_t mark = installed_group_mark(h);
    ASSERTm("the group got a mark", mark != 0);
    const uint8_t src[4] = {192, 168, 1, 10}, dst[4] = {198, 18, 0, 5}, reply[4] = {198, 18, 0, 5};
    fake_ct_add(h->ctk, AF_INET, src, dst, reply, mark | FIRC_MARK_HANDLED);

    ASSERT_EQ(200, do_request("PUT", path, "{\"name\":\"renamed\",\"interface\":\"lo\"}", &out));
    cJSON_Delete(out);
    ASSERT_EQ_FMTm("the kernel was not asked to drop anything", (size_t)0, fake_ct_deletes(h->ctk), "%zu");
    ASSERT_EQ_FMTm("the flow is still running", (size_t)1, fake_ct_remaining(h->ctk), "%zu");
    harness_stop(h);
    PASS();
}

/* Catches: a deleted group's flows kept. */
TEST deleting_a_group_drops_the_flows_it_was_steering(void) {
    harness_t *h = harness_start_with_kernels(true);
    ASSERT(h != NULL);
    cJSON *out = NULL;
    ASSERT_EQ(200, do_request("POST", "/api/v1/groups", "{\"name\":\"g\",\"interface\":\"lo\"}", &out));
    char path[96];
    snprintf(path, sizeof(path), "/api/v1/groups/%s", jstr(out, "id"));
    cJSON_Delete(out);
    uint32_t mark = installed_group_mark(h);
    ASSERTm("the group got a mark", mark != 0);
    const uint8_t src[4] = {192, 168, 1, 10}, dst[4] = {198, 18, 0, 5}, ours[4] = {198, 18, 0, 5};
    fake_ct_add(h->ctk, AF_INET, src, dst, ours, mark | FIRC_MARK_HANDLED);

    ASSERT_EQ(200, do_request("DELETE", path, NULL, &out));
    cJSON_Delete(out);
    ASSERTm("the group's flow went with it", fake_ct_deleted(h->ctk, ours, 4));
    harness_stop(h);
    PASS();
}

/* Catches: a rule with an unknown type or an unusable pattern stored instead of refused. */
TEST a_rule_the_daemon_cannot_use_is_refused(void) {
    harness_t *h = harness_start();
    ASSERT(h != NULL);
    cJSON *out = NULL;
    ASSERT_EQ(200, do_request("POST", "/api/v1/groups", "{\"name\":\"g\",\"interface\":\"lo\"}", &out));
    char path[96];
    snprintf(path, sizeof(path), "/api/v1/groups/%s/rules", jstr(out, "id"));
    cJSON_Delete(out);

    ASSERT_EQ_FMTm("a subnet that is not a prefix", 400,
                   do_request("POST", path, "{\"type\":\"subnet\",\"rule\":\"nonsense\"}", &out), "%d");
    cJSON_Delete(out);
    ASSERT_EQ_FMTm("...nor is a bare hostname", 400,
                   do_request("POST", path, "{\"type\":\"subnet\",\"rule\":\"example.com\"}", &out), "%d");
    cJSON_Delete(out);
    ASSERT_EQ_FMTm("a prefix longer than the family allows", 400,
                   do_request("POST", path, "{\"type\":\"subnet\",\"rule\":\"10.0.0.0/33\"}", &out), "%d");
    cJSON_Delete(out);
    ASSERT_EQ_FMTm("a prefix with a sign is not a prefix", 400,
                   do_request("POST", path, "{\"type\":\"subnet\",\"rule\":\"10.0.0.0/-0\"}", &out), "%d");
    cJSON_Delete(out);
    ASSERT_EQ_FMTm("...nor with a plus", 400,
                   do_request("POST", path, "{\"type\":\"subnet\",\"rule\":\"10.0.0.0/+8\"}", &out), "%d");
    cJSON_Delete(out);
    ASSERT_EQ_FMTm("...nor with a space", 400,
                   do_request("POST", path, "{\"type\":\"subnet\",\"rule\":\"10.0.0.0/ 8\"}", &out), "%d");
    cJSON_Delete(out);
    ASSERT_EQ_FMTm("the same for subnet6", 400,
                   do_request("POST", path, "{\"type\":\"subnet6\",\"rule\":\"fd00::/-0\"}", &out), "%d");
    cJSON_Delete(out);
    ASSERT_EQ_FMTm("a subnet6 that is not one", 400,
                   do_request("POST", path, "{\"type\":\"subnet6\",\"rule\":\"10.0.0.0/8\"}", &out), "%d");
    cJSON_Delete(out);
    ASSERT_EQ_FMTm("a regex that does not compile", 400,
                   do_request("POST", path, "{\"type\":\"regex\",\"rule\":\"^[a-z\"}", &out), "%d");
    cJSON_Delete(out);
    ASSERT_EQ_FMTm("a type nobody implements", 400,
                   do_request("POST", path, "{\"type\":\"telepathy\",\"rule\":\"example.com\"}", &out), "%d");
    cJSON_Delete(out);
    ASSERT_EQ_FMTm("an empty pattern", 400,
                   do_request("POST", path, "{\"type\":\"domain\",\"rule\":\"\"}", &out), "%d");
    cJSON_Delete(out);

    ASSERT_EQ_FMTm("and nothing was stored", 0, (int)cJSON_GetArraySize(
                       cJSON_GetObjectItem((do_request("GET", path, NULL, &out), out), "rules")), "%d");
    cJSON_Delete(out);
    harness_stop(h);
    PASS();
}

/* Catches: proto or ports stored when invalid, echoed when unset, or refused without the reason. */
TEST proto_and_ports_are_kept_or_refused(void) {
    harness_t *h = harness_start();
    ASSERT(h != NULL);
    cJSON *out = NULL;
    ASSERT_EQ(200, do_request("POST", "/api/v1/groups", "{\"name\":\"g\",\"interface\":\"lo\"}", &out));
    char path[96];
    snprintf(path, sizeof(path), "/api/v1/groups/%s/rules", jstr(out, "id"));
    cJSON_Delete(out);

    ASSERT_EQ_FMT(200, do_request("POST", path,
                                  "{\"type\":\"subnet\",\"rule\":\"10.0.0.0/8\",\"enable\":true,\"proto\":\"udp\",\"ports\":\"53,1000-2000\"}",
                                  &out), "%d");
    ASSERT_STR_EQ("udp", jstr(out, "proto"));
    ASSERT_STR_EQ("53,1000-2000", jstr(out, "ports"));
    char rule_path[160];
    snprintf(rule_path, sizeof(rule_path), "%s/%s", path, jstr(out, "id"));
    cJSON_Delete(out);

    ASSERT_EQ_FMT(200, do_request("POST", path, "{\"type\":\"subnet\",\"rule\":\"10.1.0.0/16\",\"enable\":true}", &out), "%d");
    ASSERTm("a rule without them has neither key", cJSON_GetObjectItem(out, "proto") == NULL);
    ASSERTm("a rule without them has neither key", cJSON_GetObjectItem(out, "ports") == NULL);
    cJSON_Delete(out);

    ASSERT_EQ_FMTm("ports without a protocol", 400,
                   do_request("POST", path, "{\"type\":\"subnet\",\"rule\":\"10.0.0.0/8\",\"ports\":\"53\"}", &out), "%d");
    ASSERT(strstr(jstr(out, "error"), "ports need a protocol (tcp or udp)") != NULL);
    cJSON_Delete(out);
    ASSERT_EQ_FMTm("a protocol on a name rule", 400,
                   do_request("POST", path, "{\"type\":\"domain\",\"rule\":\"example.com\",\"proto\":\"udp\"}", &out), "%d");
    ASSERT(strstr(jstr(out, "error"), "proto and ports apply to subnet and subnet6 rules only") != NULL);
    cJSON_Delete(out);
    ASSERT_EQ_FMTm("a protocol nobody routes by", 400,
                   do_request("POST", path, "{\"type\":\"subnet6\",\"rule\":\"fd00::/8\",\"proto\":\"icmp\"}", &out), "%d");
    ASSERT(strstr(jstr(out, "error"), "proto is tcp or udp") != NULL);
    cJSON_Delete(out);
    ASSERT_EQ_FMTm("a port list iptables would take but the grammar does not", 400,
                   do_request("POST", path, "{\"type\":\"subnet\",\"rule\":\"10.0.0.0/8\",\"proto\":\"tcp\",\"ports\":\"53:443\"}", &out), "%d");
    ASSERT(strstr(jstr(out, "error"), "ports are a comma-separated list") != NULL);
    cJSON_Delete(out);

    ASSERT_EQ_FMTm("a number is not a port list: read as absent it would mark every port", 400,
                   do_request("POST", path, "{\"type\":\"subnet\",\"rule\":\"10.0.0.0/8\",\"proto\":\"udp\",\"ports\":53}", &out), "%d");
    ASSERT(strstr(jstr(out, "error"), "proto and ports are strings") != NULL);
    cJSON_Delete(out);
    ASSERT_EQ_FMTm("the same for proto, and on PUT", 400,
                   do_request("PUT", rule_path, "{\"type\":\"subnet\",\"rule\":\"10.0.0.0/8\",\"enable\":true,\"proto\":17}", &out), "%d");
    ASSERT(strstr(jstr(out, "error"), "proto and ports are strings") != NULL);
    cJSON_Delete(out);
    ASSERT_EQ_FMTm("null is absent", 200,
                   do_request("POST", path, "{\"type\":\"subnet\",\"rule\":\"10.2.0.0/16\",\"enable\":true,\"proto\":null,\"ports\":null}", &out), "%d");
    ASSERT(cJSON_GetObjectItem(out, "proto") == NULL);
    cJSON_Delete(out);

    ASSERT_EQ_FMT(400, do_request("PUT", rule_path, "{\"type\":\"subnet\",\"rule\":\"10.0.0.0/8\",\"enable\":true,\"ports\":\"53\"}", &out), "%d");
    cJSON_Delete(out);
    ASSERT_EQ(200, do_request("GET", rule_path, NULL, &out));
    ASSERT_STR_EQ("udp", jstr(out, "proto"));
    ASSERT_STR_EQ("53,1000-2000", jstr(out, "ports"));
    cJSON_Delete(out);
    char group_path[96];
    snprintf(group_path, sizeof(group_path), "%.*s", (int)(strrchr(path, '/') - path), path);
    ASSERT_EQ_FMT(200, do_request("PUT", group_path, "{\"name\":\"g2\",\"interface\":\"lo\",\"enable\":false}", &out), "%d");
    cJSON_Delete(out);
    ASSERT_EQ(200, do_request("GET", rule_path, NULL, &out));
    ASSERT_STR_EQm("kept across a group PUT without rules", "udp", jstr(out, "proto"));
    ASSERT_STR_EQ("53,1000-2000", jstr(out, "ports"));
    cJSON_Delete(out);
    ASSERT_EQ_FMT(200, do_request("PUT", rule_path, "{\"type\":\"subnet\",\"rule\":\"10.0.0.0/8\",\"enable\":true}", &out), "%d");
    ASSERT(cJSON_GetObjectItem(out, "proto") == NULL);
    cJSON_Delete(out);
    harness_stop(h);
    PASS();
}

static void make_rules_path(const char *group_name, char *path, size_t cap) {
    cJSON *out = NULL;
    char body[128];
    snprintf(body, sizeof(body), "{\"name\":\"%s\",\"interface\":\"lo\"}", group_name);
    if (do_request("POST", "/api/v1/groups", body, &out) != 200) { abort(); }
    snprintf(path, cap, "/api/v1/groups/%s/rules", jstr(out, "id"));
    cJSON_Delete(out);
}

/* Catches: a comment lost, altered or left untrimmed through the API, or a key answered for a rule without one. */
TEST a_rules_comment_round_trips_through_the_api(void) {
    harness_t *h = harness_start();
    ASSERT(h != NULL);
    char path[96];
    make_rules_path("g", path, sizeof(path));
    cJSON *out = NULL;
    ASSERT_EQ_FMT(200, do_request("POST", path,
                                  "{\"type\":\"domain\",\"rule\":\"example.com\",\"enable\":true,"
                                  "\"comment\":\"Meta: \xc2\xab" "CDN\xc2\xbb #1 \\\\ \\\"x\\\"\"}",
                                  &out), "%d");
    ASSERT_STR_EQ("Meta: \xc2\xab" "CDN\xc2\xbb #1 \\ \"x\"", or_none(jstr(out, "comment")));
    char rule_path[160];
    snprintf(rule_path, sizeof(rule_path), "%s/%s", path, jstr(out, "id"));
    cJSON_Delete(out);
    ASSERT_EQ(200, do_request("GET", rule_path, NULL, &out));
    ASSERT_STR_EQ("Meta: \xc2\xab" "CDN\xc2\xbb #1 \\ \"x\"", or_none(jstr(out, "comment")));
    cJSON_Delete(out);

    ASSERT_EQ_FMT(200, do_request("POST", path, "{\"type\":\"domain\",\"rule\":\"example.org\",\"enable\":true}", &out),
                  "%d");
    ASSERTm("a rule without one has no key", cJSON_GetObjectItem(out, "comment") == NULL);
    cJSON_Delete(out);
    ASSERT_EQ_FMT(200, do_request("POST", path,
                                  "{\"type\":\"domain\",\"rule\":\"example.net\",\"enable\":true,\"comment\":\"  pad  \"}",
                                  &out), "%d");
    ASSERT_STR_EQm("spaces around it are trimmed", "pad", or_none(jstr(out, "comment")));
    cJSON_Delete(out);
    ASSERT_EQ_FMT(200, do_request("POST", path,
                                  "{\"type\":\"domain\",\"rule\":\"example.info\",\"enable\":true,\"comment\":\"   \"}",
                                  &out), "%d");
    ASSERTm("nothing but spaces is no comment", cJSON_GetObjectItem(out, "comment") == NULL);
    cJSON_Delete(out);

    ASSERT_EQ_FMT(200, do_request("PUT", rule_path, "{\"type\":\"domain\",\"rule\":\"example.com\",\"enable\":true}", &out),
                  "%d");
    ASSERTm("a PUT replaces the rule whole, comment included", cJSON_GetObjectItem(out, "comment") == NULL);
    cJSON_Delete(out);
    harness_stop(h);
    PASS();
}

static const char *stored_marker(harness_t *h, size_t i) {
    return firc_ruleset_group(only_group(h))->rules[i]->autolist;
}

static void seed_marker(harness_t *h, size_t i, const char *host) {
    if (firc_strset(&firc_ruleset_group_mut(only_group(h))->rules[i]->autolist, host) != FIRC_OK) { abort(); }
}

static void add_rule_via_post(const char *path, const char *rule, bool enable, char *id, size_t cap) {
    cJSON *out = NULL;
    char body[160];
    snprintf(body, sizeof(body), "{\"type\":\"domain\",\"rule\":\"%s\",\"enable\":%s}", rule, enable ? "true" : "false");
    if (do_request("POST", path, body, &out) != 200) { abort(); }
    snprintf(id, cap, "%s", jstr(out, "id"));
    cJSON_Delete(out);
}

static void group_id_of(harness_t *h, char *id) {
    firc_id_format(firc_ruleset_group(only_group(h))->id, id);
}

static bool stored_by_domain(harness_t *h, size_t i) {
    return firc_ruleset_group(only_group(h))->rules[i]->autolist_by_domain;
}

static void seed_by_domain(harness_t *h, size_t i, const char *host) {
    seed_marker(h, i, host);
    firc_ruleset_group_mut(only_group(h))->rules[i]->autolist_by_domain = true;
}

TEST put_routes_carry_the_by_domain_flag(void) {
    harness_t *h = harness_start();
    ASSERT(h != NULL);
    char path[96];
    make_rules_path("g", path, sizeof(path));
    cJSON *out = NULL;
    ASSERT_EQ_FMT(200, do_request("POST", path,
                                  "{\"type\":\"domain\",\"rule\":\"example.com\",\"enable\":true,"
                                  "\"autolistByDomain\":true}", &out), "%d");
    ASSERTm("the answer carries no flag", cJSON_GetObjectItem(out, "autolistByDomain") == NULL);
    char id[FIRC_ID_STR_LEN];
    snprintf(id, sizeof(id), "%s", jstr(out, "id"));
    cJSON_Delete(out);
    ASSERT_FALSE(stored_by_domain(h, 0));
    seed_by_domain(h, 0, "a.example.com");
    char rule_path[160];
    snprintf(rule_path, sizeof(rule_path), "%s/%s", path, id);
    ASSERT_EQ_FMT(200, do_request("PUT", rule_path,
                                  "{\"type\":\"domain\",\"rule\":\"example.com\",\"enable\":true,"
                                  "\"autolistByDomain\":false}", &out), "%d");
    ASSERT(cJSON_IsTrue(cJSON_GetObjectItem(out, "autolistByDomain")));
    cJSON_Delete(out);
    ASSERTm("PUT rule", stored_by_domain(h, 0));
    char body[512];
    snprintf(body, sizeof(body),
             "{\"rules\":[{\"id\":\"%s\",\"type\":\"domain\",\"rule\":\"example.com\",\"enable\":true}]}", id);
    ASSERT_EQ_FMT(200, do_request("PUT", path, body, &out), "%d");
    cJSON_Delete(out);
    ASSERTm("PUT rules", stored_by_domain(h, 0));
    char gid[FIRC_ID_STR_LEN];
    group_id_of(h, gid);
    char gpath[96];
    snprintf(gpath, sizeof(gpath), "/api/v1/groups/%s", gid);
    snprintf(body, sizeof(body),
             "{\"id\":\"%s\",\"name\":\"g\",\"interface\":\"lo\",\"enable\":true,\"rules\":[{\"id\":\"%s\","
             "\"type\":\"domain\",\"rule\":\"example.com\",\"enable\":true}]}",
             gid, id);
    ASSERT_EQ_FMT(200, do_request("PUT", gpath, body, &out), "%d");
    cJSON_Delete(out);
    ASSERTm("PUT group with rules", stored_by_domain(h, 0));
    snprintf(body, sizeof(body), "{\"id\":\"%s\",\"name\":\"g2\",\"interface\":\"lo\",\"enable\":true}", gid);
    ASSERT_EQ_FMT(200, do_request("PUT", gpath, body, &out), "%d");
    cJSON_Delete(out);
    ASSERTm("PUT group without rules", stored_by_domain(h, 0));
    snprintf(body, sizeof(body),
             "{\"groups\":[{\"id\":\"%s\",\"name\":\"g2\",\"interface\":\"lo\",\"enable\":true,\"rules\":["
             "{\"id\":\"%s\",\"type\":\"domain\",\"rule\":\"example.com\",\"enable\":true}]}]}",
             gid, id);
    ASSERT_EQ_FMT(200, do_request("PUT", "/api/v1/groups", body, &out), "%d");
    cJSON_Delete(out);
    ASSERTm("PUT groups", stored_by_domain(h, 0));
    ASSERT_STR_EQ("a.example.com", or_none(stored_marker(h, 0)));
    ASSERT_EQ_FMT(200, do_request("PUT", rule_path, "{\"type\":\"domain\",\"rule\":\"example.com\",\"enable\":false}",
                                  &out), "%d");
    cJSON_Delete(out);
    ASSERTm("the flag goes with the marker", !stored_by_domain(h, 0) && stored_marker(h, 0) == NULL);
    harness_stop(h);
    PASS();
}

TEST request_autolist_field_is_ignored(void) {
    harness_t *h = harness_start();
    ASSERT(h != NULL);
    char path[96];
    make_rules_path("g", path, sizeof(path));
    cJSON *out = NULL;
    ASSERT_EQ_FMT(200, do_request("POST", path,
                                  "{\"type\":\"domain\",\"rule\":\"example.com\",\"enable\":true,"
                                  "\"autolist\":\"x.test\"}", &out), "%d");
    ASSERTm("the answer carries no marker", cJSON_GetObjectItem(out, "autolist") == NULL);
    cJSON_Delete(out);
    ASSERT(stored_marker(h, 0) == NULL);
    ASSERT_EQ_FMT(200, do_request("POST", path,
                                  "{\"type\":\"domain\",\"rule\":\"example.net\",\"enable\":true,\"autolist\":5}", &out),
                  "%d");
    cJSON_Delete(out);
    ASSERT(stored_marker(h, 1) == NULL);
    seed_marker(h, 0, "www.example.com");
    char rule_path[160];
    char id[FIRC_ID_STR_LEN];
    firc_id_format(firc_ruleset_group(only_group(h))->rules[0]->id, id);
    snprintf(rule_path, sizeof(rule_path), "%s/%s", path, id);
    ASSERT_EQ(200, do_request("GET", rule_path, NULL, &out));
    ASSERT_STR_EQ("www.example.com", or_none(jstr(out, "autolist")));
    cJSON_Delete(out);
    harness_stop(h);
    PASS();
}

TEST put_rule_switch_off_drops_marker(void) {
    harness_t *h = harness_start();
    ASSERT(h != NULL);
    char path[96];
    make_rules_path("g", path, sizeof(path));
    char id[FIRC_ID_STR_LEN];
    add_rule_via_post(path, "example.com", true, id, sizeof(id));
    seed_marker(h, 0, "x.test");
    char rule_path[160];
    snprintf(rule_path, sizeof(rule_path), "%s/%s", path, id);
    cJSON *out = NULL;
    ASSERT_EQ_FMT(200, do_request("PUT", rule_path,
                                  "{\"type\":\"domain\",\"rule\":\"example.com\",\"enable\":false,"
                                  "\"autolist\":\"x.test\"}", &out), "%d");
    ASSERTm("the answer carries no marker", cJSON_GetObjectItem(out, "autolist") == NULL);
    cJSON_Delete(out);
    ASSERT(stored_marker(h, 0) == NULL);
    harness_stop(h);
    PASS();
}

TEST put_rule_same_keeps_marker(void) {
    harness_t *h = harness_start();
    ASSERT(h != NULL);
    char path[96];
    make_rules_path("g", path, sizeof(path));
    char id[FIRC_ID_STR_LEN];
    add_rule_via_post(path, "example.com", true, id, sizeof(id));
    seed_marker(h, 0, "x.test");
    char rule_path[160];
    snprintf(rule_path, sizeof(rule_path), "%s/%s", path, id);
    cJSON *out = NULL;
    ASSERT_EQ_FMT(200, do_request("PUT", rule_path,
                                  "{\"type\":\"domain\",\"rule\":\"example.com\",\"enable\":true,"
                                  "\"autolist\":\"other.test\"}", &out), "%d");
    ASSERT_STR_EQ("x.test", or_none(jstr(out, "autolist")));
    cJSON_Delete(out);
    ASSERT_STR_EQ("x.test", or_none(stored_marker(h, 0)));
    harness_stop(h);
    PASS();
}

TEST put_rules_edit_pattern_drops_marker(void) {
    harness_t *h = harness_start();
    ASSERT(h != NULL);
    char path[96];
    make_rules_path("g", path, sizeof(path));
    char id0[FIRC_ID_STR_LEN];
    char id1[FIRC_ID_STR_LEN];
    add_rule_via_post(path, "example.com", true, id0, sizeof(id0));
    add_rule_via_post(path, "example.net", true, id1, sizeof(id1));
    seed_marker(h, 0, "a.test");
    seed_marker(h, 1, "b.test");
    char body[512];
    snprintf(body, sizeof(body),
             "{\"rules\":[{\"id\":\"%s\",\"type\":\"domain\",\"rule\":\"example.org\",\"enable\":true,"
             "\"autolist\":\"a.test\"},{\"id\":\"%s\",\"type\":\"domain\",\"rule\":\"example.net\",\"enable\":true}]}",
             id0, id1);
    cJSON *out = NULL;
    ASSERT_EQ_FMT(200, do_request("PUT", path, body, &out), "%d");
    cJSON_Delete(out);
    ASSERT(stored_marker(h, 0) == NULL);
    ASSERT_STR_EQ("b.test", or_none(stored_marker(h, 1)));
    harness_stop(h);
    PASS();
}

TEST put_group_untouched_rules_keep_markers(void) {
    harness_t *h = harness_start();
    ASSERT(h != NULL);
    char path[96];
    make_rules_path("g", path, sizeof(path));
    char id[FIRC_ID_STR_LEN];
    add_rule_via_post(path, "example.com", true, id, sizeof(id));
    seed_marker(h, 0, "x.test");
    char gid[FIRC_ID_STR_LEN];
    group_id_of(h, gid);
    char gpath[96];
    snprintf(gpath, sizeof(gpath), "/api/v1/groups/%s", gid);
    char body[512];
    snprintf(body, sizeof(body),
             "{\"id\":\"%s\",\"name\":\"g\",\"interface\":\"lo\",\"enable\":true,\"rules\":[{\"id\":\"%s\","
             "\"type\":\"domain\",\"rule\":\"example.com\",\"enable\":true,\"autolist\":\"y.test\"}]}",
             gid, id);
    cJSON *out = NULL;
    ASSERT_EQ_FMT(200, do_request("PUT", gpath, body, &out), "%d");
    cJSON_Delete(out);
    ASSERT_STR_EQ("x.test", or_none(stored_marker(h, 0)));
    snprintf(body, sizeof(body), "{\"id\":\"%s\",\"name\":\"g2\",\"interface\":\"lo\",\"enable\":true}", gid);
    ASSERT_EQ_FMT(200, do_request("PUT", gpath, body, &out), "%d");
    cJSON_Delete(out);
    ASSERT_STR_EQ("x.test", or_none(stored_marker(h, 0)));
    snprintf(body, sizeof(body),
             "{\"id\":\"%s\",\"name\":\"g2\",\"interface\":\"lo\",\"enable\":true,\"rules\":[{\"id\":\"%s\","
             "\"type\":\"domain\",\"rule\":\"example.com\",\"enable\":false}]}",
             gid, id);
    ASSERT_EQ_FMT(200, do_request("PUT", gpath, body, &out), "%d");
    cJSON_Delete(out);
    ASSERT(stored_marker(h, 0) == NULL);
    harness_stop(h);
    PASS();
}

TEST put_groups_switch_drops_marker(void) {
    harness_t *h = harness_start();
    ASSERT(h != NULL);
    char path[96];
    make_rules_path("g", path, sizeof(path));
    char id0[FIRC_ID_STR_LEN];
    char id1[FIRC_ID_STR_LEN];
    add_rule_via_post(path, "example.com", true, id0, sizeof(id0));
    add_rule_via_post(path, "example.net", true, id1, sizeof(id1));
    seed_marker(h, 0, "a.test");
    seed_marker(h, 1, "b.test");
    char gid[FIRC_ID_STR_LEN];
    group_id_of(h, gid);
    char body[768];
    snprintf(body, sizeof(body),
             "{\"groups\":[{\"id\":\"%s\",\"name\":\"g\",\"interface\":\"lo\",\"enable\":true,\"rules\":["
             "{\"id\":\"%s\",\"type\":\"domain\",\"rule\":\"example.com\",\"enable\":false,\"autolist\":\"a.test\"},"
             "{\"id\":\"%s\",\"type\":\"domain\",\"rule\":\"example.net\",\"enable\":true}]}]}",
             gid, id0, id1);
    cJSON *out = NULL;
    ASSERT_EQ_FMT(200, do_request("PUT", "/api/v1/groups", body, &out), "%d");
    cJSON_Delete(out);
    ASSERT(stored_marker(h, 0) == NULL);
    ASSERT_STR_EQ("b.test", or_none(stored_marker(h, 1)));
    harness_stop(h);
    PASS();
}

/* Catches: a comment of two lines (newline, U+2028, U+2029), past 256 bytes, with a C1 control, not UTF-8 or not a string stored, or refused unnamed. */
TEST a_comment_with_a_newline_or_257_bytes_is_400(void) {
    harness_t *h = harness_start();
    ASSERT(h != NULL);
    char path[96];
    make_rules_path("g", path, sizeof(path));
    cJSON *out = NULL;
    ASSERT_EQ_FMT(400, do_request("POST", path,
                                  "{\"type\":\"domain\",\"rule\":\"example.com\",\"comment\":\"a\\nb\"}", &out), "%d");
    ASSERT_STR_EQ("rule \"example.com\" (type \"domain\"): comment holds a control character", or_none(jstr(out, "error")));
    cJSON_Delete(out);
    ASSERT_EQ_FMT(400, do_request("POST", path,
                                  "{\"type\":\"domain\",\"rule\":\"example.com\",\"comment\":\"a\\u0085b\"}", &out), "%d");
    ASSERT_STR_EQ("rule \"example.com\" (type \"domain\"): comment holds a control character", or_none(jstr(out, "error")));
    cJSON_Delete(out);
    ASSERT_EQ_FMT(400, do_request("POST", path,
                                  "{\"type\":\"domain\",\"rule\":\"example.com\",\"comment\":\"a\\u2028b\"}", &out), "%d");
    ASSERT_STR_EQ("rule \"example.com\" (type \"domain\"): comment holds a line or paragraph separator",
                  or_none(jstr(out, "error")));
    cJSON_Delete(out);
    ASSERT_EQ_FMT(400, do_request("POST", path,
                                  "{\"type\":\"domain\",\"rule\":\"example.com\",\"comment\":\"a\xe2\x80\xa9\"}", &out), "%d");
    ASSERT_STR_EQ("rule \"example.com\" (type \"domain\"): comment holds a line or paragraph separator",
                  or_none(jstr(out, "error")));
    cJSON_Delete(out);
    ASSERT_EQ_FMT(400, do_request("POST", path,
                                  "{\"type\":\"domain\",\"rule\":\"example.com\",\"comment\":\"a\xff\"}", &out), "%d");
    ASSERT_STR_EQ("rule \"example.com\" (type \"domain\"): comment is not valid UTF-8", or_none(jstr(out, "error")));
    cJSON_Delete(out);
    ASSERT_EQ_FMT(400, do_request("POST", path,
                                  "{\"type\":\"domain\",\"rule\":\"example.com\",\"comment\":7}", &out), "%d");
    ASSERT_STR_EQ("rule \"example.com\" (type \"domain\"): comment is a string", or_none(jstr(out, "error")));
    cJSON_Delete(out);

    char long_comment[300] = "";
    for (int i = 0; i < 127; i++) { strcat(long_comment, "\xd1\x8f"); }
    strcat(long_comment, "a\xd1\x8f");
    char body[1024];
    snprintf(body, sizeof(body),
             "{\"groups\":[{\"name\":\"work\",\"interface\":\"lo\","
             "\"rules\":[{\"type\":\"domain\",\"rule\":\"example.com\",\"comment\":\"%s\"}]}]}",
             long_comment);
    ASSERT_EQ_FMT(400, do_request("PUT", "/api/v1/groups", body, &out), "%d");
    ASSERT_STR_EQ("group \"work\", rule \"example.com\" (type \"domain\"): comment is longer than 256 bytes",
                  or_none(jstr(out, "error")));
    cJSON_Delete(out);
    snprintf(body, sizeof(body),
             "{\"name\":\"work\",\"interface\":\"lo\","
             "\"rules\":[{\"type\":\"domain\",\"rule\":\"example.com\",\"comment\":\"%s\"}]}",
             long_comment);
    ASSERT_EQ_FMT(400, do_request("POST", "/api/v1/groups", body, &out), "%d");
    ASSERT_STR_EQ("group \"work\", rule \"example.com\" (type \"domain\"): comment is longer than 256 bytes",
                  or_none(jstr(out, "error")));
    cJSON_Delete(out);
    snprintf(body, sizeof(body), "{\"rules\":[{\"type\":\"domain\",\"rule\":\"example.com\",\"comment\":\"%s\"}]}",
             long_comment);
    ASSERT_EQ_FMT(400, do_request("PUT", path, body, &out), "%d");
    ASSERT_STR_EQ("group \"g\", rule \"example.com\" (type \"domain\"): comment is longer than 256 bytes",
                  or_none(jstr(out, "error")));
    cJSON_Delete(out);
    ASSERT_EQ(200, do_request("GET", path, NULL, &out));
    ASSERT_EQm("a refused bulk PUT stored no rule", 0, cJSON_GetArraySize(cJSON_GetObjectItem(out, "rules")));
    cJSON_Delete(out);

    ASSERT_EQ_FMT(200, do_request("POST", path,
                                  "{\"type\":\"domain\",\"rule\":\"example.com\",\"enable\":true,\"comment\":\"old\"}",
                                  &out), "%d");
    char rule_path[160];
    snprintf(rule_path, sizeof(rule_path), "%s/%s", path, jstr(out, "id"));
    cJSON_Delete(out);
    ASSERT_EQ_FMT(400, do_request("PUT", rule_path,
                                  "{\"type\":\"domain\",\"rule\":\"example.net\",\"enable\":false,\"comment\":\"a\\tb\"}",
                                  &out), "%d");
    ASSERT_STR_EQ("rule \"example.net\" (type \"domain\"): comment holds a control character", or_none(jstr(out, "error")));
    cJSON_Delete(out);
    ASSERT_EQ(200, do_request("GET", rule_path, NULL, &out));
    ASSERT_STR_EQm("a refused PUT leaves the rule whole", "example.com", or_none(jstr(out, "rule")));
    ASSERT_STR_EQ("old", or_none(jstr(out, "comment")));
    ASSERT(jbool(out, "enable"));
    cJSON_Delete(out);
    harness_stop(h);
    PASS();
}

/* Catches: the 256-byte limit counted in characters, off by one, or a comment at it cut. */
TEST a_comment_of_exactly_256_bytes_is_kept(void) {
    harness_t *h = harness_start();
    ASSERT(h != NULL);
    char path[96];
    make_rules_path("g", path, sizeof(path));
    char comment[300] = "";
    for (int i = 0; i < 128; i++) { strcat(comment, "\xd1\x8f"); }
    char body[1024];
    snprintf(body, sizeof(body), "{\"type\":\"domain\",\"rule\":\"example.com\",\"enable\":true,\"comment\":\"%s\"}", comment);
    cJSON *out = NULL;
    ASSERT_EQ_FMT(200, do_request("POST", path, body, &out), "%d");
    ASSERT_STR_EQ(comment, or_none(jstr(out, "comment")));
    cJSON_Delete(out);
    snprintf(body, sizeof(body), "{\"type\":\"domain\",\"rule\":\"example.org\",\"enable\":true,\"comment\":\"  %s  \"}",
             comment);
    ASSERT_EQ_FMTm("the limit is measured after the trim", 200, do_request("POST", path, body, &out), "%d");
    ASSERT_STR_EQ(comment, or_none(jstr(out, "comment")));
    cJSON_Delete(out);
    harness_stop(h);
    PASS();
}

/* Catches: a refused Save that does not say which rule in which group was wrong. */
TEST an_unusable_rule_names_the_group_and_the_rule(void) {
    harness_t *h = harness_start();
    ASSERT(h != NULL);
    cJSON *out = NULL;
    ASSERT_EQ_FMTm("the save is refused", 400,
                   do_request("PUT", "/api/v1/groups",
                              "{\"groups\":[{\"name\":\"work\",\"interface\":\"lo\","
                              "\"rules\":[{\"type\":\"domain\",\"rule\":\"example.com\"}]},"
                              "{\"name\":\"media\",\"interface\":\"lo\","
                              "\"rules\":[{\"type\":\"domain\",\"rule\":\"ok.example.com\"},"
                              "{\"type\":\"subnet\",\"rule\":\"10.0.0.0/33\"}]}]}",
                              &out),
                   "%d");
    const char *msg = jstr(out, "error");
    ASSERT(msg != NULL);
    ASSERTm("it names the group the operator has to open", strstr(msg, "media") != NULL);
    ASSERTm("it names the rule inside it", strstr(msg, "10.0.0.0/33") != NULL);
    ASSERTm("and still says what is wrong with it", strstr(msg, "prefix") != NULL);
    ASSERTm("without pointing at the group that was fine", strstr(msg, "work") == NULL);
    cJSON_Delete(out);
    harness_stop(h);
    PASS();
}

/* Catches: a refusal on a rule endpoint that does not name the rule. */
TEST an_unusable_rule_on_the_rule_endpoint_names_the_rule(void) {
    harness_t *h = harness_start();
    ASSERT(h != NULL);
    cJSON *out = NULL;
    ASSERT_EQ(200, do_request("POST", "/api/v1/groups", "{\"name\":\"g\",\"interface\":\"lo\"}", &out));
    char path[96];
    snprintf(path, sizeof(path), "/api/v1/groups/%s/rules", jstr(out, "id"));
    cJSON_Delete(out);

    ASSERT_EQ_FMTm("refused", 400,
                   do_request("POST", path, "{\"type\":\"subnet6\",\"rule\":\"fd00::/-0\"}", &out), "%d");
    const char *msg = jstr(out, "error");
    ASSERT(msg != NULL);
    ASSERTm("the pattern that was refused is in the message",
            strstr(msg, "fd00::/-0") != NULL);
    ASSERTm("and the reason survives next to it", strstr(msg, "IPv6") != NULL);
    cJSON_Delete(out);
    harness_stop(h);
    PASS();
}

/* Catches: an empty pattern refused without naming its position in the group. */
TEST an_empty_pattern_is_named_by_its_position(void) {
    harness_t *h = harness_start();
    ASSERT(h != NULL);
    cJSON *out = NULL;
    ASSERT_EQ_FMTm("the save is refused", 400,
                   do_request("PUT", "/api/v1/groups",
                              "{\"groups\":[{\"name\":\"media\",\"interface\":\"lo\","
                              "\"rules\":[{\"type\":\"domain\",\"rule\":\"a.example.com\"},"
                              "{\"type\":\"domain\",\"rule\":\"b.example.com\"},"
                              "{\"type\":\"domain\",\"rule\":\"\"}]}]}",
                              &out),
                   "%d");
    const char *msg = jstr(out, "error");
    ASSERT(msg != NULL);
    ASSERTm("the position is the third rule, 1-based", strstr(msg, "rule 3") != NULL);
    ASSERTm("in the group that holds it", strstr(msg, "media") != NULL);
    cJSON_Delete(out);
    harness_stop(h);
    PASS();
}

TEST the_bulk_rules_put_names_the_group_and_the_rule(void) {
    harness_t *h = harness_start();
    ASSERT(h != NULL);
    cJSON *out = NULL;
    ASSERT_EQ(200, do_request("POST", "/api/v1/groups",
                              "{\"name\":\"media\",\"interface\":\"lo\"}", &out));
    char path[96];
    snprintf(path, sizeof(path), "/api/v1/groups/%s/rules", jstr(out, "id"));
    cJSON_Delete(out);

    ASSERT_EQ_FMTm("the whole request is refused", 400,
                   do_request("PUT", path,
                              "{\"rules\":[{\"type\":\"domain\",\"rule\":\"ok.example.com\"},"
                              "{\"type\":\"subnet\",\"rule\":\"10.0.0.0/33\"}]}",
                              &out),
                   "%d");
    const char *msg = jstr(out, "error");
    ASSERT(msg != NULL);
    ASSERTm("it names the rule", strstr(msg, "10.0.0.0/33") != NULL);
    ASSERTm("and says what is wrong with it", strstr(msg, "prefix") != NULL);
    cJSON_Delete(out);
    harness_stop(h);
    PASS();
}

/* Catches: an in-place rule replace refused with the wrong position or pattern. */
TEST replacing_one_rule_with_an_unusable_one_names_it(void) {
    harness_t *h = harness_start();
    ASSERT(h != NULL);
    cJSON *out = NULL;
    ASSERT_EQ(200, do_request("POST", "/api/v1/groups", "{\"name\":\"g\",\"interface\":\"lo\"}", &out));
    char rules[96];
    snprintf(rules, sizeof(rules), "/api/v1/groups/%s/rules", jstr(out, "id"));
    cJSON_Delete(out);
    ASSERT_EQ(200, do_request("POST", rules, "{\"type\":\"domain\",\"rule\":\"a.example.com\"}", &out));
    char one[160];
    snprintf(one, sizeof(one), "%s/%s", rules, jstr(out, "id"));
    cJSON_Delete(out);

    ASSERT_EQ_FMTm("refused", 400,
                   do_request("PUT", one, "{\"type\":\"regex\",\"rule\":\"^[a-z\"}", &out), "%d");
    const char *msg = jstr(out, "error");
    ASSERT(msg != NULL);
    ASSERTm("the pattern that was refused is named", strstr(msg, "^[a-z") != NULL);
    ASSERTm("and the reason is still there", strstr(msg, "compile") != NULL);
    cJSON_Delete(out);
    harness_stop(h);
    PASS();
}

/* Catches: a refusal on a PUT without "name" naming no group. */
TEST a_put_that_omits_the_name_still_names_the_group(void) {
    harness_t *h = harness_start();
    ASSERT(h != NULL);
    cJSON *out = NULL;
    ASSERT_EQ(200, do_request("POST", "/api/v1/groups",
                              "{\"name\":\"media\",\"interface\":\"lo\"}", &out));
    char path[96];
    snprintf(path, sizeof(path), "/api/v1/groups/%s", jstr(out, "id"));
    cJSON_Delete(out);

    ASSERT_EQ_FMTm("refused", 400,
                   do_request("PUT", path,
                              "{\"interface\":\"lo\",\"rules\":[{\"type\":\"subnet\",\"rule\":\"10.0.0.0/33\"}]}",
                              &out),
                   "%d");
    const char *msg = jstr(out, "error");
    ASSERT(msg != NULL);
    ASSERTm("the stored name is the one reported", strstr(msg, "media") != NULL);
    cJSON_Delete(out);
    harness_stop(h);
    PASS();
}

/* Catches: a long type cut in the middle of a UTF-8 sequence in the refusal. */
TEST a_long_type_is_cut_at_a_character_boundary(void) {
    harness_t *h = harness_start();
    ASSERT(h != NULL);
    cJSON *out = NULL;
    ASSERT_EQ(200, do_request("POST", "/api/v1/groups", "{\"name\":\"g\",\"interface\":\"lo\"}", &out));
    char rules[96];
    snprintf(rules, sizeof(rules), "/api/v1/groups/%s/rules", jstr(out, "id"));
    cJSON_Delete(out);

    char type[128] = "";
    for (int i = 0; i < 10; i++) { strcat(type, "\xe4\xb8\xad"); }
    char body[256];
    snprintf(body, sizeof(body), "{\"type\":\"%s\",\"rule\":\"x.example.com\"}", type);
    ASSERT_EQ_FMTm("refused", 400, do_request("POST", rules, body, &out), "%d");
    const char *msg = jstr(out, "error");
    ASSERT(msg != NULL);
    for (const unsigned char *p = (const unsigned char *)msg; *p != '\0';) {
        unsigned extra = 0;
        if (*p < 0x80) { extra = 0; }
        else if ((*p & 0xe0) == 0xc0) { extra = 1; }
        else if ((*p & 0xf0) == 0xe0) { extra = 2; }
        else if ((*p & 0xf8) == 0xf0) { extra = 3; }
        else { FAILm("a continuation byte where a character should start"); }
        p++;
        for (unsigned k = 0; k < extra; k++) {
            if ((*p & 0xc0) != 0x80) { FAILm("the type was cut mid-sequence"); }
            p++;
        }
    }
    cJSON_Delete(out);
    harness_stop(h);
    PASS();
}

TEST a_long_name_is_cut_at_a_character_boundary(void) {
    harness_t *h = harness_start();
    ASSERT(h != NULL);
    cJSON *out = NULL;
    char name[128] = "x";
    for (int i = 0; i < 30; i++) { strcat(name, "\xd1\x8f"); }
    char body[512];
    snprintf(body, sizeof(body),
             "{\"name\":\"%s\",\"interface\":\"lo\","
             "\"rules\":[{\"type\":\"subnet\",\"rule\":\"10.0.0.0/33\"}]}",
             name);
    ASSERT_EQ_FMTm("refused", 400, do_request("POST", "/api/v1/groups", body, &out), "%d");
    const char *msg = jstr(out, "error");
    ASSERT(msg != NULL);
    for (const unsigned char *p = (const unsigned char *)msg; *p != '\0';) {
        unsigned extra = 0;
        if (*p < 0x80) { extra = 0; }
        else if ((*p & 0xe0) == 0xc0) { extra = 1; }
        else if ((*p & 0xf0) == 0xe0) { extra = 2; }
        else if ((*p & 0xf8) == 0xf0) { extra = 3; }
        else { FAILm("a continuation byte where a character should start"); }
        p++;
        for (unsigned k = 0; k < extra; k++) {
            if ((*p & 0xc0) != 0x80) { FAILm("a character was cut mid-sequence"); }
            p++;
        }
    }
    cJSON_Delete(out);
    harness_stop(h);
    PASS();
}

/* Catches: an appended empty pattern named by any row but the one it would become. */
TEST appending_an_empty_pattern_is_named_by_the_row_it_would_become(void) {
    harness_t *h = harness_start();
    ASSERT(h != NULL);
    cJSON *out = NULL;
    ASSERT_EQ(200, do_request("POST", "/api/v1/groups", "{\"name\":\"g\",\"interface\":\"lo\"}", &out));
    char rules[96];
    snprintf(rules, sizeof(rules), "/api/v1/groups/%s/rules", jstr(out, "id"));
    cJSON_Delete(out);
    ASSERT_EQ(200, do_request("POST", rules, "{\"type\":\"domain\",\"rule\":\"a.example.com\"}", &out));
    cJSON_Delete(out);
    ASSERT_EQ(200, do_request("POST", rules, "{\"type\":\"domain\",\"rule\":\"b.example.com\"}", &out));
    cJSON_Delete(out);

    ASSERT_EQ_FMTm("refused", 400,
                   do_request("POST", rules, "{\"type\":\"domain\",\"rule\":\"\"}", &out), "%d");
    const char *msg = jstr(out, "error");
    ASSERT(msg != NULL);
    ASSERTm("two rules are there, so this one would be the third",
            strstr(msg, "rule 3") != NULL);
    cJSON_Delete(out);
    harness_stop(h);
    PASS();
}

TEST replacing_a_rule_with_an_empty_pattern_names_the_row_replaced(void) {
    harness_t *h = harness_start();
    ASSERT(h != NULL);
    cJSON *out = NULL;
    ASSERT_EQ(200, do_request("POST", "/api/v1/groups", "{\"name\":\"g\",\"interface\":\"lo\"}", &out));
    char rules[96];
    snprintf(rules, sizeof(rules), "/api/v1/groups/%s/rules", jstr(out, "id"));
    cJSON_Delete(out);
    ASSERT_EQ(200, do_request("POST", rules, "{\"type\":\"domain\",\"rule\":\"a.example.com\"}", &out));
    cJSON_Delete(out);
    ASSERT_EQ(200, do_request("POST", rules, "{\"type\":\"domain\",\"rule\":\"b.example.com\"}", &out));
    char second[160];
    snprintf(second, sizeof(second), "%s/%s", rules, jstr(out, "id"));
    cJSON_Delete(out);

    ASSERT_EQ_FMTm("refused", 400,
                   do_request("PUT", second, "{\"type\":\"domain\",\"rule\":\"\"}", &out), "%d");
    const char *msg = jstr(out, "error");
    ASSERT(msg != NULL);
    ASSERTm("the second row is the one being replaced", strstr(msg, "rule 2") != NULL);
    cJSON_Delete(out);
    harness_stop(h);
    PASS();
}

/* Catches: a pattern cut to fit the message without a mark that it was cut. */
TEST a_pattern_too_long_to_quote_whole_is_marked_as_cut(void) {
    harness_t *h = harness_start();
    ASSERT(h != NULL);
    cJSON *out = NULL;
    char pattern[400];
    memset(pattern, 'a', sizeof(pattern) - 1);
    pattern[sizeof(pattern) - 1] = '\0';
    pattern[0] = '[';
    char body[600];
    snprintf(body, sizeof(body), "{\"type\":\"regex\",\"rule\":\"%s\"}", pattern);
    ASSERT_EQ(200, do_request("POST", "/api/v1/groups", "{\"name\":\"g\",\"interface\":\"lo\"}", &out));
    char rules[96];
    snprintf(rules, sizeof(rules), "/api/v1/groups/%s/rules", jstr(out, "id"));
    cJSON_Delete(out);

    ASSERT_EQ_FMTm("refused", 400, do_request("POST", rules, body, &out), "%d");
    const char *msg = jstr(out, "error");
    ASSERT(msg != NULL);
    ASSERTm("the cut is visible", strstr(msg, "...") != NULL);
    cJSON_Delete(out);
    harness_stop(h);
    PASS();
}

/* Catches: an unknown type refused without echoing the type that was sent. */
TEST an_unknown_type_is_echoed_back(void) {
    harness_t *h = harness_start();
    ASSERT(h != NULL);
    cJSON *out = NULL;
    ASSERT_EQ(200, do_request("POST", "/api/v1/groups", "{\"name\":\"g\",\"interface\":\"lo\"}", &out));
    char rules[96];
    snprintf(rules, sizeof(rules), "/api/v1/groups/%s/rules", jstr(out, "id"));
    cJSON_Delete(out);

    ASSERT_EQ_FMTm("refused", 400,
                   do_request("POST", rules, "{\"type\":\"Domain\",\"rule\":\"x.example.com\"}", &out),
                   "%d");
    const char *msg = jstr(out, "error");
    ASSERT(msg != NULL);
    ASSERTm("the type that was rejected is shown", strstr(msg, "Domain") != NULL);
    cJSON_Delete(out);
    harness_stop(h);
    PASS();
}

TEST the_rules_the_daemon_can_use_are_still_accepted(void) {
    harness_t *h = harness_start();
    ASSERT(h != NULL);
    cJSON *out = NULL;
    ASSERT_EQ(200, do_request("POST", "/api/v1/groups", "{\"name\":\"g\",\"interface\":\"lo\"}", &out));
    char path[96];
    snprintf(path, sizeof(path), "/api/v1/groups/%s/rules", jstr(out, "id"));
    cJSON_Delete(out);

    const char *ok[] = {
        "{\"type\":\"subnet\",\"rule\":\"10.0.0.0/8\"}",
        "{\"type\":\"subnet\",\"rule\":\"0.0.0.0/0\"}",
        "{\"type\":\"subnet\",\"rule\":\"192.168.1.5\"}",
        "{\"type\":\"subnet6\",\"rule\":\"fd00::/8\"}",
        "{\"type\":\"regex\",\"rule\":\"^.*\\\\.example\\\\.com$\"}",
        "{\"type\":\"domain\",\"rule\":\"example.com\"}",
        "{\"type\":\"namespace\",\"rule\":\"example.com\"}",
        "{\"type\":\"wildcard\",\"rule\":\"*.example.com\"}",
    };
    for (size_t i = 0; i < sizeof(ok) / sizeof(ok[0]); i++) {
        int code = do_request("POST", path, ok[i], &out);
        cJSON_Delete(out);
        ASSERT_EQ_FMTm(ok[i], 200, code, "%d");
    }
    harness_stop(h);
    PASS();
}

/* Catches: a PUT that stops when rtnetlink refuses its teardown. */
TEST a_put_whose_teardown_was_refused_still_brings_the_group_up(void) {
    harness_t *h = harness_start_with_kernels(true);
    ASSERT(h != NULL);
    cJSON *out = NULL;
    ASSERT_EQ(200, do_request("POST", "/api/v1/groups", "{\"name\":\"g\",\"interface\":\"lo\"}", &out));
    char path[96];
    snprintf(path, sizeof(path), "/api/v1/groups/%s", jstr(out, "id"));
    cJSON_Delete(out);
    firc_ruleset_t *rs = only_group(h);
    ASSERT(rs != NULL && firc_ruleset_runtime_enabled(rs));

    fake_rtnl_fail_next(h->kernel, 1 );
    ASSERT_EQ(200, do_request("PUT", path, "{\"name\":\"g2\",\"interface\":\"lo\"}", &out));
    cJSON_Delete(out);
    ASSERT_FALSEm("the PUT met the refusal", fake_rtnl_failure_armed(h->kernel));
    ASSERTm("the group is up", firc_ruleset_runtime_enabled(rs));
    harness_stop(h);
    PASS();
}

/* Catches: the bulk PUT dropping a selector when the key is absent, or keeping it on null. */
TEST the_bulk_put_keeps_or_clears_a_selector_like_the_single_put(void) {
    harness_t *h = harness_start();
    ASSERT(h != NULL);
    cJSON *out = NULL;
    ASSERT_EQ(200, do_request("POST", "/api/v1/groups",
                             "{\"name\":\"kids\",\"interface\":\"eth0\",\"devices\":{\"allow\":[\"10.0.0.1\"]}}", &out));
    char id[16];
    snprintf(id, sizeof(id), "%s", jstr(out, "id"));
    cJSON_Delete(out);
    char body[256];
    snprintf(body, sizeof(body), "{\"groups\":[{\"id\":\"%s\",\"name\":\"kids\",\"interface\":\"eth0\"}]}", id);
    ASSERT_EQ(200, do_request("PUT", "/api/v1/groups", body, &out));
    cJSON_Delete(out);
    ASSERT_EQ(200, do_request("GET", "/api/v1/groups", NULL, &out));
    cJSON *g = cJSON_GetArrayItem(cJSON_GetObjectItemCaseSensitive(out, "groups"), 0);
    ASSERT_EQ_FMTm("kept without the key", 1, selector_of(g, "allow", "10.0.0.1"), "%d");
    cJSON_Delete(out);
    snprintf(body, sizeof(body), "{\"groups\":[{\"id\":\"%s\",\"name\":\"kids\",\"interface\":\"eth0\",\"devices\":null}]}", id);
    ASSERT_EQ(200, do_request("PUT", "/api/v1/groups", body, &out));
    cJSON_Delete(out);
    ASSERT_EQ(200, do_request("GET", "/api/v1/groups", NULL, &out));
    g = cJSON_GetArrayItem(cJSON_GetObjectItemCaseSensitive(out, "groups"), 0);
    ASSERT_EQ_FMTm("cleared on null", 0, selector_of(g, "allow", NULL), "%d");
    cJSON_Delete(out);
    harness_stop(h);
    PASS();
}

TEST put_group_id_mismatch_is_400(void) {
    harness_t *h = harness_start();
    ASSERT(h != NULL);
    cJSON *created = NULL;
    ASSERT_EQ(200, do_request("POST", "/api/v1/groups", "{\"name\":\"g1\"}", &created));
    char id[9];
    snprintf(id, sizeof(id), "%s", jstr(created, "id"));
    cJSON_Delete(created);

    char path[64];
    snprintf(path, sizeof(path), "/api/v1/groups/%s", id);
    ASSERT_EQ(400, do_request("PUT", path, "{\"name\":\"x\",\"id\":\"deadbeef\"}", NULL));
    harness_stop(h);
    PASS();
}

TEST delete_group_removes_it(void) {
    harness_t *h = harness_start();
    ASSERT(h != NULL);
    cJSON *created = NULL;
    ASSERT_EQ(200, do_request("POST", "/api/v1/groups", "{\"name\":\"g1\"}", &created));
    char id[9];
    snprintf(id, sizeof(id), "%s", jstr(created, "id"));
    cJSON_Delete(created);

    char path[64];
    snprintf(path, sizeof(path), "/api/v1/groups/%s", id);
    ASSERT_EQ(200, do_request("DELETE", path, NULL, NULL));
    ASSERT_EQ(404, do_request("GET", path, NULL, NULL));
    harness_stop(h);
    PASS();
}

TEST put_groups_bulk_replace_reuses_ids_and_validates(void) {
    harness_t *h = harness_start();
    ASSERT(h != NULL);

    ASSERT_EQ(400, do_request("PUT", "/api/v1/groups", "{}", NULL));

    cJSON *g1 = NULL;
    ASSERT_EQ(200, do_request("POST", "/api/v1/groups",
                             "{\"name\":\"g1\",\"rules\":[{\"type\":\"domain\","
                             "\"rule\":\"example.com\",\"enable\":true}]}",
                             &g1));
    char g1_id[9];
    snprintf(g1_id, sizeof(g1_id), "%s", jstr(g1, "id"));
    char r1_id[9];
    snprintf(r1_id, sizeof(r1_id), "%s", jstr(cJSON_GetArrayItem(cJSON_GetObjectItemCaseSensitive(g1, "rules"), 0), "id"));
    cJSON_Delete(g1);

    ASSERT_EQ(200, do_request("POST", "/api/v1/groups", "{\"name\":\"g2\"}", NULL));

    char body[512];
    snprintf(body, sizeof(body),
            "{\"groups\":[{\"id\":\"%s\",\"name\":\"g1-kept\",\"rules\":[{\"id\":\"%s\","
            "\"type\":\"domain\",\"rule\":\"example.com\",\"enable\":true}]},{\"name\":\"g3-new\"}]}",
            g1_id, r1_id);
    cJSON *out = NULL;
    ASSERT_EQ(200, do_request("PUT", "/api/v1/groups", body, &out));
    cJSON *groups = cJSON_GetObjectItemCaseSensitive(out, "groups");
    ASSERT_EQ(2, cJSON_GetArraySize(groups));
    ASSERT_STR_EQ("g1-kept", jstr(cJSON_GetArrayItem(groups, 0), "name"));
    ASSERT_STR_EQ(g1_id, jstr(cJSON_GetArrayItem(groups, 0), "id"));
    cJSON *kept_rules = cJSON_GetObjectItemCaseSensitive(cJSON_GetArrayItem(groups, 0), "rules");
    ASSERT_STR_EQ(r1_id, jstr(cJSON_GetArrayItem(kept_rules, 0), "id"));
    ASSERT_STR_EQ("g3-new", jstr(cJSON_GetArrayItem(groups, 1), "name"));
    cJSON_Delete(out);

    cJSON *listed = NULL;
    ASSERT_EQ(200, do_request("GET", "/api/v1/groups", NULL, &listed));
    ASSERT_EQ(2, cJSON_GetArraySize(cJSON_GetObjectItemCaseSensitive(listed, "groups")));
    cJSON_Delete(listed);

    harness_stop(h);
    PASS();
}

TEST rule_crud_roundtrip(void) {
    harness_t *h = harness_start();
    ASSERT(h != NULL);
    cJSON *g = NULL;
    ASSERT_EQ(200, do_request("POST", "/api/v1/groups", "{\"name\":\"g1\"}", &g));
    char gid[9];
    snprintf(gid, sizeof(gid), "%s", jstr(g, "id"));
    cJSON_Delete(g);

    char rules_path[64];
    snprintf(rules_path, sizeof(rules_path), "/api/v1/groups/%s/rules", gid);

    cJSON *created = NULL;
    ASSERT_EQ(200, do_request("POST", rules_path,
                             "{\"type\":\"domain\",\"rule\":\"example.com\",\"enable\":true}",
                             &created));
    ASSERT_STR_EQ("example.com", jstr(created, "rule"));
    ASSERT(cJSON_GetObjectItemCaseSensitive(created, "name") == NULL);
    char rid[9];
    snprintf(rid, sizeof(rid), "%s", jstr(created, "id"));
    cJSON_Delete(created);

    char rule_path[80];
    snprintf(rule_path, sizeof(rule_path), "%s/%s", rules_path, rid);

    cJSON *got = NULL;
    ASSERT_EQ(200, do_request("GET", rule_path, NULL, &got));
    ASSERT_STR_EQ("example.com", jstr(got, "rule"));
    cJSON_Delete(got);

    cJSON *updated = NULL;
    ASSERT_EQ(200, do_request("PUT", rule_path,
                             "{\"type\":\"domain\",\"rule\":\"example.org\","
                             "\"enable\":false}",
                             &updated));
    ASSERT_STR_EQ("example.org", jstr(updated, "rule"));
    ASSERT_STR_EQ(rid, jstr(updated, "id"));
    ASSERT(!jbool(updated, "enable"));
    cJSON_Delete(updated);

    char bogus_path[96];
    snprintf(bogus_path, sizeof(bogus_path), "%s/deadbeef", rules_path);
    ASSERT_EQ(404, do_request("GET", bogus_path, NULL, NULL));

    ASSERT_EQ(200, do_request("DELETE", rule_path, NULL, NULL));
    cJSON *after = NULL;
    ASSERT_EQ(200, do_request("GET", rules_path, NULL, &after));
    ASSERT_EQ(0, cJSON_GetArraySize(cJSON_GetObjectItemCaseSensitive(after, "rules")));
    cJSON_Delete(after);

    harness_stop(h);
    PASS();
}

TEST put_rules_strict_id_validation(void) {
    harness_t *h = harness_start();
    ASSERT(h != NULL);
    cJSON *g = NULL;
    ASSERT_EQ(200, do_request("POST", "/api/v1/groups",
                             "{\"name\":\"g1\",\"rules\":[{\"type\":\"domain\","
                             "\"rule\":\"example.com\",\"enable\":true}]}",
                             &g));
    char gid[9];
    snprintf(gid, sizeof(gid), "%s", jstr(g, "id"));
    char rid[9];
    snprintf(rid, sizeof(rid), "%s", jstr(cJSON_GetArrayItem(cJSON_GetObjectItemCaseSensitive(g, "rules"), 0), "id"));
    cJSON_Delete(g);

    char rules_path[64];
    snprintf(rules_path, sizeof(rules_path), "/api/v1/groups/%s/rules", gid);

    ASSERT_EQ(400, do_request("PUT", rules_path, "{}", NULL));

    ASSERT_EQ(404, do_request("PUT", rules_path,
                             "{\"rules\":[{\"id\":\"deadbeef\",\"type\":\"domain\","
                             "\"rule\":\"x.com\",\"enable\":true}]}",
                             NULL));

    char body[256];
    snprintf(body, sizeof(body),
            "{\"rules\":[{\"id\":\"%s\",\"type\":\"domain\",\"rule\":\"example.net\","
            "\"enable\":true}]}",
            rid);
    cJSON *out = NULL;
    ASSERT_EQ(200, do_request("PUT", rules_path, body, &out));
    cJSON *rules = cJSON_GetObjectItemCaseSensitive(out, "rules");
    ASSERT_EQ(1, cJSON_GetArraySize(rules));
    ASSERT_STR_EQ(rid, jstr(cJSON_GetArrayItem(rules, 0), "id"));
    ASSERT_STR_EQ("example.net", jstr(cJSON_GetArrayItem(rules, 0), "rule"));
    cJSON_Delete(out);

    harness_stop(h);
    PASS();
}

/* Catches: a PUT rule array the next POST writes past the end of, or an append that loses rules. */
TEST rules_put_then_posted_to_keep_every_rule(void) {
    harness_t *h = harness_start();
    ASSERT(h != NULL);
    cJSON *g = NULL;
    ASSERT_EQ(200, do_request("POST", "/api/v1/groups", "{\"name\":\"g1\"}", &g));
    char gid[9];
    snprintf(gid, sizeof(gid), "%s", jstr(g, "id"));
    cJSON_Delete(g);
    char rules_path[64];
    snprintf(rules_path, sizeof(rules_path), "/api/v1/groups/%s/rules", gid);

    ASSERT_EQ(200, do_request("PUT", rules_path,
                             "{\"rules\":[{\"type\":\"domain\",\"rule\":\"a.com\",\"enable\":true},"
                             "{\"type\":\"domain\",\"rule\":\"b.com\",\"enable\":true},"
                             "{\"type\":\"domain\",\"rule\":\"c.com\",\"enable\":true}]}",
                             NULL));
    static const char *const posted[6] = {"d.com", "e.com", "f.com", "g.com", "h.com", "i.com"};
    for (int i = 0; i < 6; i++) {
        char body[96];
        snprintf(body, sizeof(body), "{\"type\":\"domain\",\"rule\":\"%s\",\"enable\":true}", posted[i]);
        ASSERT_EQ(200, do_request("POST", rules_path, body, NULL));
    }

    cJSON *after = NULL;
    ASSERT_EQ(200, do_request("GET", rules_path, NULL, &after));
    cJSON *rules = cJSON_GetObjectItemCaseSensitive(after, "rules");
    static const char *const want[9] = {"a.com", "b.com", "c.com", "d.com", "e.com",
                                        "f.com", "g.com", "h.com", "i.com"};
    ASSERT_EQ(9, cJSON_GetArraySize(rules));
    for (int i = 0; i < 9; i++) { ASSERT_STR_EQ(want[i], jstr(cJSON_GetArrayItem(rules, i), "rule")); }
    cJSON_Delete(after);

    harness_stop(h);
    PASS();
}

TEST rule_created_via_http_is_dns_matchable(void) {
    harness_t *h = harness_start();
    ASSERT(h != NULL);

    cJSON *g = NULL;
    ASSERT_EQ(200, do_request("POST", "/api/v1/groups",
                             "{\"name\":\"g1\",\"interface\":\"eth0\","
                             "\"rules\":[{\"type\":\"domain\","
                             "\"rule\":\"example.com\",\"enable\":true}]}",
                             &g));
    firc_id_t group_id;
    ASSERT_EQ(FIRC_OK, firc_id_parse(jstr(g, "id"), &group_id));
    cJSON_Delete(g);

    uint8_t name[FIRC_DNS_MAX_NAME + 1];
    size_t name_len = wire_name("example.com", name, sizeof(name));
    ASSERT(name_len > 0);
    uint8_t addr[4] = {93, 184, 216, 34};

    firc_dns_rr_t *rr = calloc(1, sizeof(*rr));
    memcpy(rr->name, name, name_len);
    rr->name_len = name_len;
    rr->rtype = FIRC_DNS_TYPE_A;
    rr->rclass = 1;
    rr->ttl = 9999;
    rr->rdata = malloc(4);
    memcpy(rr->rdata, addr, 4);
    rr->rdata_len = 4;

    firc_dns_question_t q = {{0}, 0, 0, 0};
    memcpy(q.name, name, name_len);
    q.name_len = name_len;
    q.qtype = FIRC_DNS_TYPE_A;
    q.qclass = 1;

    firc_dns_msg_t msg = {0};
    msg.questions = &q;
    msg.n_questions = 1;
    msg.answers = rr;
    msg.n_answers = 1;

    ASSERT_EQ((int)FIRC_DNS_HOLD, (int)firc_dns_pipeline_handle_message(h->pipeline, &msg, 0, NULL, NULL));
    ASSERT_EQ_FMT((size_t)1, msg.n_answers, "%zu");
    ASSERT(memcmp(msg.answers[0].rdata, addr, 4) != 0);
    ASSERT(msg.answers[0].name_len == name_len && memcmp(msg.answers[0].name, name, name_len) == 0);
    ASSERT_EQ_FMTm("with the TTL clamped to the pool's", 300u, (unsigned)msg.answers[0].ttl, "%u");
    char gid[FIRC_ID_STR_LEN];
    firc_id_format(group_id, gid);
    firc_ip_t issued = {{0}, 0};
    ASSERT_EQ(FIRC_OK, firc_fakeip_get(h->pool, "example.com", gid, 0, &issued, NULL));
    ASSERT_MEM_EQm("the same address, issued under the group the rule was created in",
                   issued.b, msg.answers[0].rdata, 4);
    for (size_t i = 0; i < msg.n_answers; i++) { free(msg.answers[i].rdata); }
    free(msg.answers);

    harness_stop(h);
    PASS();
}

/* Catches: a disabled group's resolver block listing servers it does not use, or losing its source. */
TEST a_disabled_groups_resolver_lists_no_servers(void) {
    harness_t *h = harness_start_with_kernels(true);
    ASSERT(h != NULL);
    cJSON *out = NULL;
    ASSERT_EQ(200, do_request("POST", "/api/v1/groups",
                              "{\"id\":\"0a1b2c3e\",\"name\":\"nl\",\"interface\":\"lo\",\"enable\":false,"
                              "\"resolve\":{\"tunnel\":true,\"server\":\"9.9.9.9\"}}",
                              &out));
    cJSON_Delete(out);
    ASSERT_EQ(200, do_request("GET", "/api/v1/groups/0a1b2c3e", NULL, &out));
    ASSERT(cJSON_IsFalse(cJSON_GetObjectItemCaseSensitive(out, "enable")));
    cJSON *rv = cJSON_GetObjectItemCaseSensitive(out, "resolver");
    ASSERT_STR_EQ("group", cJSON_GetObjectItemCaseSensitive(rv, "source")->valuestring);
    ASSERT_EQm("disabled: no servers", 0, cJSON_GetArraySize(cJSON_GetObjectItemCaseSensitive(rv, "servers")));
    cJSON_Delete(out);

    ASSERT_EQ(200, do_request("PUT", "/api/v1/groups/0a1b2c3e", "{\"name\":\"nl\",\"interface\":\"lo\",\"enable\":true}", &out));
    cJSON_Delete(out);
    ASSERT_EQ(200, do_request("GET", "/api/v1/groups/0a1b2c3e", NULL, &out));
    rv = cJSON_GetObjectItemCaseSensitive(out, "resolver");
    cJSON *servers = cJSON_GetObjectItemCaseSensitive(rv, "servers");
    ASSERT_EQm("enabled: its server", 1, cJSON_GetArraySize(servers));
    ASSERT_STR_EQ("9.9.9.9", cJSON_GetArrayItem(servers, 0)->valuestring);
    cJSON_Delete(out);
    harness_stop(h);
    PASS();
}

TEST a_dns_group_with_its_server_list_shows_it_as_its_resolver(void) {
    harness_t *h = harness_start_with_kernels(true);
    ASSERT(h != NULL);
    cJSON *out = NULL;
    ASSERT_EQ(200, do_request("POST", "/api/v1/groups",
                              "{\"id\":\"0a1b2c3f\",\"name\":\"d\",\"interface\":\"dns\",\"enable\":true,"
                              "\"resolve\":{\"server\":\"9.9.9.9, [2620:fe::fe]:5353\"}}",
                              &out));
    cJSON_Delete(out);
    ASSERT_EQ(200, do_request("GET", "/api/v1/groups/0a1b2c3f", NULL, &out));
    ASSERT(cJSON_IsTrue(cJSON_GetObjectItemCaseSensitive(out, "live")));
    cJSON *rv = cJSON_GetObjectItemCaseSensitive(out, "resolver");
    ASSERT_STR_EQ("group", cJSON_GetObjectItemCaseSensitive(rv, "source")->valuestring);
    cJSON *servers = cJSON_GetObjectItemCaseSensitive(rv, "servers");
    ASSERT_EQ(2, cJSON_GetArraySize(servers));
    ASSERT_STR_EQ("9.9.9.9", cJSON_GetArrayItem(servers, 0)->valuestring);
    ASSERT_STR_EQ("[2620:fe::fe]:5353", cJSON_GetArrayItem(servers, 1)->valuestring);
    cJSON_Delete(out);
    harness_stop(h);
    PASS();
}

TEST a_doh_resolver_is_listed_as_its_url(void) {
    harness_t *h = harness_start_with_kernels(true);
    ASSERT(h != NULL);
    cJSON *out = NULL;
    ASSERT_EQ(200, do_request("POST", "/api/v1/groups",
                              "{\"id\":\"0a1b2c40\",\"name\":\"d\",\"interface\":\"dns\",\"enable\":true,"
                              "\"resolve\":{\"server\":\"https://dns.example/dns-query, 9.9.9.9\"}}",
                              &out));
    cJSON_Delete(out);
    ASSERT_EQ(200, do_request("GET", "/api/v1/groups/0a1b2c40", NULL, &out));
    cJSON *servers = cJSON_GetObjectItemCaseSensitive(cJSON_GetObjectItemCaseSensitive(out, "resolver"), "servers");
    ASSERT_EQ(2, cJSON_GetArraySize(servers));
    ASSERT_STR_EQ("9.9.9.9", cJSON_GetArrayItem(servers, 0)->valuestring);
    ASSERT_STR_EQ("https://dns.example/dns-query", cJSON_GetArrayItem(servers, 1)->valuestring);
    cJSON_Delete(out);
    harness_stop(h);
    PASS();
}

/* Catches: `resolve` not answered, defaulted wrongly, dropped by a PUT, or its resolver block wrong. */
TEST a_groups_resolve_round_trips_and_its_resolver_is_shown(void) {
    harness_t *h = harness_start();
    ASSERT(h != NULL);
    cJSON *out = NULL;
    ASSERT_EQ(200, do_request("POST", "/api/v1/groups", "{\"id\":\"0a1b2c3d\",\"name\":\"nl\",\"interface\":\"nwg0\"}", &out));
    cJSON *res = cJSON_GetObjectItemCaseSensitive(out, "resolve");
    ASSERT(cJSON_IsTrue(cJSON_GetObjectItemCaseSensitive(res, "tunnel")));
    ASSERT_STR_EQ("", cJSON_GetObjectItemCaseSensitive(res, "server")->valuestring);
    cJSON *rv = cJSON_GetObjectItemCaseSensitive(out, "resolver");
    ASSERT_STR_EQ("none", cJSON_GetObjectItemCaseSensitive(rv, "source")->valuestring);
    ASSERT_EQ(0, cJSON_GetArraySize(cJSON_GetObjectItemCaseSensitive(rv, "servers")));
    cJSON_Delete(out);

    ASSERT_EQ(200, do_request("PUT", "/api/v1/groups/0a1b2c3d",
                              "{\"name\":\"nl\",\"interface\":\"nwg0\",\"resolve\":{\"tunnel\":true,\"server\":\"[2620:fe::fe]:853\"}}",
                              &out));
    cJSON_Delete(out);
    ASSERT_EQ(200, do_request("PUT", "/api/v1/groups/0a1b2c3d", "{\"name\":\"renamed\"}", &out));
    cJSON_Delete(out);
    ASSERT_EQ(200, do_request("GET", "/api/v1/groups/0a1b2c3d", NULL, &out));
    res = cJSON_GetObjectItemCaseSensitive(out, "resolve");
    ASSERT_STR_EQ("[2620:fe::fe]:853", cJSON_GetObjectItemCaseSensitive(res, "server")->valuestring);
    rv = cJSON_GetObjectItemCaseSensitive(out, "resolver");
    ASSERT_STR_EQ("group", cJSON_GetObjectItemCaseSensitive(rv, "source")->valuestring);
    cJSON_Delete(out);

    ASSERT_EQ(200, do_request("PUT", "/api/v1/groups/0a1b2c3d", "{\"resolve\":{\"tunnel\":false}}", &out));
    res = cJSON_GetObjectItemCaseSensitive(out, "resolve");
    ASSERT(cJSON_IsFalse(cJSON_GetObjectItemCaseSensitive(res, "tunnel")));
    ASSERT_STR_EQ("", cJSON_GetObjectItemCaseSensitive(res, "server")->valuestring);
    ASSERT_STR_EQ("off", cJSON_GetObjectItemCaseSensitive(cJSON_GetObjectItemCaseSensitive(out, "resolver"), "source")->valuestring);
    cJSON_Delete(out);

    ASSERT_EQ(200, do_request("PUT", "/api/v1/groups/0a1b2c3d", "{\"resolve\":{\"server\":\"1.1.1.1\"}}", &out));
    res = cJSON_GetObjectItemCaseSensitive(out, "resolve");
    ASSERTm("a missing tunnel key defaults to true, even though it was false",
            cJSON_IsTrue(cJSON_GetObjectItemCaseSensitive(res, "tunnel")));
    ASSERT_STR_EQ("1.1.1.1", cJSON_GetObjectItemCaseSensitive(res, "server")->valuestring);
    cJSON_Delete(out);

    ASSERT_EQ(200, do_request("PUT", "/api/v1/groups/0a1b2c3d", "{\"resolve\":{\"server\":\"\"}}", &out));
    res = cJSON_GetObjectItemCaseSensitive(out, "resolve");
    ASSERT_STR_EQm("an explicit empty server clears it", "", cJSON_GetObjectItemCaseSensitive(res, "server")->valuestring);
    cJSON_Delete(out);

    ASSERT_EQ(200, do_request("PUT", "/api/v1/groups/0a1b2c3d",
                              "{\"resolve\":{\"tunnel\":false,\"server\":\"9.9.9.9\"}}", &out));
    cJSON_Delete(out);
    ASSERT_EQ(200, do_request("PUT", "/api/v1/groups/0a1b2c3d", "{\"resolve\":null}", &out));
    res = cJSON_GetObjectItemCaseSensitive(out, "resolve");
    ASSERTm("null resets tunnel to true", cJSON_IsTrue(cJSON_GetObjectItemCaseSensitive(res, "tunnel")));
    ASSERT_STR_EQm("null resets server to empty", "", cJSON_GetObjectItemCaseSensitive(res, "server")->valuestring);
    cJSON_Delete(out);
    harness_stop(h);
    PASS();
}

/* Catches: a list of servers refused or rewritten by the API, or a bad list or a pool entry after the first let through. */
TEST a_resolve_server_list_is_kept_verbatim_and_a_bad_one_refused(void) {
    harness_t *h = harness_start();
    ASSERT(h != NULL);
    cJSON *out = NULL;
    ASSERT_EQ(200, do_request("POST", "/api/v1/groups",
                              "{\"id\":\"0a1b2c3d\",\"name\":\"nl\",\"interface\":\"nwg0\","
                              "\"resolve\":{\"server\":\"1.1.1.1, 9.9.9.9\"}}",
                              &out));
    ASSERT_STR_EQ("1.1.1.1, 9.9.9.9",
                  cJSON_GetObjectItemCaseSensitive(cJSON_GetObjectItemCaseSensitive(out, "resolve"), "server")->valuestring);
    cJSON_Delete(out);

    struct { const char *server; const char *named; } bad[] = {
        {"1.1.1.1, dns.google", "\"dns.google\" is not an address literal"},
        {"1.1.1.1,,9.9.9.9", "has an empty entry"},
        {"1.1.1.1,", "has an empty entry"},
        {"1.1.1.1,1.0.0.1,9.9.9.9,8.8.8.8,8.8.4.4", "names more than 4 servers"},
        {"9.9.9.9, 9.9.9.9:53", "names \"9.9.9.9:53\" twice"},
        {"9.9.9.9, 198.19.0.53", "resolve.server \"198.19.0.53\" is inside firc's address pool"},
        {"2620:fe::fe, 2620:fe::9, 2606:4700::1111, 198.19.0.53", "resolve.server \"198.19.0.53\" is inside"},
    };
    for (size_t i = 0; i < sizeof(bad) / sizeof(bad[0]); i++) {
        char body[256];
        snprintf(body, sizeof(body), "{\"resolve\":{\"server\":\"%s\"}}", bad[i].server);
        ASSERT_EQm(bad[i].server, 400, do_request("PUT", "/api/v1/groups/0a1b2c3d", body, &out));
        ASSERT_STR_EQm(bad[i].server, "resolve.server", jstr(out, "field"));
        ASSERTm(jstr(out, "error"), strstr(jstr(out, "error"), bad[i].named) != NULL);
        cJSON_Delete(out);
    }
    ASSERT_EQ(200, do_request("GET", "/api/v1/groups/0a1b2c3d", NULL, &out));
    ASSERT_STR_EQm("the refused PUTs changed nothing", "1.1.1.1, 9.9.9.9",
                   cJSON_GetObjectItemCaseSensitive(cJSON_GetObjectItemCaseSensitive(out, "resolve"), "server")->valuestring);
    cJSON_Delete(out);
    harness_stop(h);
    PASS();
}

static const char *dns_group_body(const char *extra) {
    static char body[512];
    snprintf(body, sizeof(body),
             "{\"id\":\"0a1b2c3d\",\"name\":\"d\",\"interface\":\"dns\"%s}", extra);
    return body;
}

TEST a_dns_group_is_refused_without_its_requirements(void) {
    harness_t *h = harness_start();
    ASSERT(h != NULL);
    struct { const char *body; const char *field; } bad[] = {
        {"{\"id\":\"0a1b2c3d\",\"name\":\"d\",\"interface\":[\"dns\",\"nwg0\"]}", "interface"},
        {"{\"id\":\"0a1b2c3d\",\"name\":\"d\",\"interface\":\"dns\"}", "resolve.server"},
        {"{\"id\":\"0a1b2c3d\",\"name\":\"d\",\"interface\":\"dns\",\"resolve\":{\"server\":\"9.9.9.9\"},"
         "\"rules\":[{\"rule\":\"10.0.0.0/8\",\"type\":\"subnet\",\"enable\":true}]}", "rules"},
        {"{\"id\":\"0a1b2c3d\",\"name\":\"d\",\"interface\":\"dns\",\"resolve\":{\"server\":\"9.9.9.9\"},"
         "\"rules\":[{\"rule\":\"2001:db8::/32\",\"type\":\"subnet6\",\"enable\":true}]}", "rules"},
        {"{\"id\":\"0a1b2c3d\",\"name\":\"d\",\"interface\":\"nwg0\",\"resolve\":{\"tunnel\":false,\"fallback\":false}}",
         "resolve.fallback"},
        {"{\"id\":\"0a1b2c3d\",\"name\":\"d\",\"interface\":\"dns\",\"resolve\":{\"server\":\"9.9.9.9\"},"
         "\"cloudflare\":true}", "cloudflare"},
    };
    for (size_t i = 0; i < sizeof(bad) / sizeof(bad[0]); i++) {
        cJSON *out = NULL;
        ASSERT_EQm(bad[i].field, 400, do_request("POST", "/api/v1/groups", bad[i].body, &out));
        ASSERT_STR_EQm(bad[i].field, bad[i].field, jstr(out, "field"));
        cJSON_Delete(out);
    }
    cJSON *out = NULL;
    ASSERT_EQ(200, do_request("GET", "/api/v1/groups", NULL, &out));
    ASSERT_EQm("a refused group is never stored", 0,
               cJSON_GetArraySize(cJSON_GetObjectItemCaseSensitive(out, "groups")));
    cJSON_Delete(out);
    harness_stop(h);
    PASS();
}

TEST fallback_off_on_a_block_or_hosts_group_is_refused(void) {
    harness_t *h = harness_start();
    ASSERT(h != NULL);
    static const char *const ifaces[] = {"block", "hosts"};
    for (size_t i = 0; i < sizeof(ifaces) / sizeof(ifaces[0]); i++) {
        char body[256];
        snprintf(body, sizeof body,
                 "{\"id\":\"0a1b2c3d\",\"name\":\"x\",\"interface\":\"%s\",\"resolve\":{\"fallback\":false}}",
                 ifaces[i]);
        cJSON *out = NULL;
        ASSERT_EQm(ifaces[i], 400, do_request("POST", "/api/v1/groups", body, &out));
        ASSERT_STR_EQm(ifaces[i], "resolve.fallback", jstr(out, "field"));
        ASSERT_STR_EQm(ifaces[i], "resolve.fallback can be off only on a group with a group resolver", jstr(out, "error"));
        cJSON_Delete(out);
    }
    cJSON *out = NULL;
    ASSERT_EQ(200, do_request("POST", "/api/v1/groups", "{\"id\":\"0a1b2c3d\",\"name\":\"x\",\"interface\":\"nwg0\"}", &out));
    cJSON_Delete(out);
    for (size_t i = 0; i < sizeof(ifaces) / sizeof(ifaces[0]); i++) {
        char body[128];
        snprintf(body, sizeof body, "{\"interface\":\"%s\",\"resolve\":{\"fallback\":false}}", ifaces[i]);
        out = NULL;
        ASSERT_EQm(ifaces[i], 400, do_request("PUT", "/api/v1/groups/0a1b2c3d", body, &out));
        ASSERT_STR_EQm(ifaces[i], "resolve.fallback", jstr(out, "field"));
        ASSERT_STR_EQm(ifaces[i], "resolve.fallback can be off only on a group with a group resolver", jstr(out, "error"));
        cJSON_Delete(out);
    }
    out = NULL;
    ASSERT_EQ(200, do_request("GET", "/api/v1/groups/0a1b2c3d", NULL, &out));
    ASSERT_STR_EQ("nwg0", jstr(out, "interface"));
    cJSON_Delete(out);
    harness_stop(h);
    PASS();
}

static bool resolve_fallback_is(const cJSON *group, bool want) {
    const cJSON *f = cJSON_GetObjectItemCaseSensitive(cJSON_GetObjectItemCaseSensitive(group, "resolve"), "fallback");
    return want ? cJSON_IsTrue(f) : cJSON_IsFalse(f);
}

TEST a_routing_group_put_keeps_fallback_off(void) {
    harness_t *h = harness_start();
    ASSERT(h != NULL);
    cJSON *out = NULL;
    ASSERT_EQ(200, do_request("POST", "/api/v1/groups",
                              "{\"id\":\"0a1b2c3d\",\"name\":\"r\",\"interface\":\"nwg0\",\"resolve\":{\"fallback\":false}}", &out));
    ASSERT(resolve_fallback_is(out, false));
    cJSON_Delete(out);
    ASSERT_EQ(200, do_request("PUT", "/api/v1/groups/0a1b2c3d",
                              "{\"interface\":\"nwg0\",\"resolve\":{\"server\":\"9.9.9.9\"}}", &out));
    ASSERT(resolve_fallback_is(out, false));
    cJSON_Delete(out);
    ASSERT_EQ(200, do_request("GET", "/api/v1/groups/0a1b2c3d", NULL, &out));
    ASSERT(resolve_fallback_is(out, false));
    cJSON_Delete(out);
    ASSERT_EQ(200, do_request("PUT", "/api/v1/groups/0a1b2c3d",
                              "{\"interface\":\"nwg0\",\"resolve\":{\"fallback\":true}}", &out));
    ASSERT(resolve_fallback_is(out, true));
    cJSON_Delete(out);
    harness_stop(h);
    PASS();
}

TEST a_put_without_resolve_keeps_a_routing_groups_fallback_off(void) {
    harness_t *h = harness_start();
    ASSERT(h != NULL);
    cJSON *out = NULL;
    ASSERT_EQ(200, do_request("POST", "/api/v1/groups",
                              "{\"id\":\"0a1b2c3d\",\"name\":\"r\",\"interface\":\"nwg0\",\"resolve\":{\"fallback\":false}}", &out));
    cJSON_Delete(out);
    ASSERT_EQ(200, do_request("PUT", "/api/v1/groups/0a1b2c3d", "{\"name\":\"renamed\",\"interface\":\"nwg0\"}", &out));
    ASSERT(resolve_fallback_is(out, false));
    cJSON_Delete(out);
    ASSERT_EQ(200, do_request("PUT", "/api/v1/groups/0a1b2c3d", "{\"interface\":\"block\"}", &out));
    ASSERT(resolve_fallback_is(out, true));
    cJSON_Delete(out);
    harness_stop(h);
    PASS();
}

TEST a_subnet_rule_cannot_be_added_to_a_dns_group(void) {
    harness_t *h = harness_start();
    ASSERT(h != NULL);
    cJSON *out = NULL;
    ASSERT_EQ(200, do_request("POST", "/api/v1/groups", dns_group_body(",\"resolve\":{\"server\":\"9.9.9.9\"}"), &out));
    cJSON_Delete(out);
    ASSERT_EQ(400, do_request("POST", "/api/v1/groups/0a1b2c3d/rules",
                              "{\"rule\":\"10.0.0.0/8\",\"type\":\"subnet\",\"enable\":true}", &out));
    ASSERT_STR_EQ("a dns group cannot hold subnet rules", or_none(jstr(out, "error")));
    ASSERT_STR_EQ("rules", or_none(jstr(out, "field")));
    ASSERT_STR_EQ("0a1b2c3d", or_none(jstr(out, "group")));
    cJSON_Delete(out);
    ASSERT_EQ(400, do_request("PUT", "/api/v1/groups/0a1b2c3d/rules",
                              "{\"rules\":[{\"rule\":\"10.0.0.0/8\",\"type\":\"subnet\",\"enable\":true}]}", &out));
    ASSERT_STR_EQ("0a1b2c3d", or_none(jstr(out, "group")));
    cJSON_Delete(out);
    ASSERT_EQ(200, do_request("POST", "/api/v1/groups/0a1b2c3d/rules",
                              "{\"rule\":\"example.com\",\"type\":\"namespace\",\"enable\":true}", &out));
    cJSON_Delete(out);
    harness_stop(h);
    PASS();
}

static const char *rule_answer(cJSON *rules, int i) {
    return jstr(cJSON_GetArrayItem(rules, i), "answer");
}

TEST a_rule_answer_is_saved_and_read_back(void) {
    harness_t *h = harness_start();
    ASSERT(h != NULL);
    cJSON *out = NULL;
    ASSERT_EQ(200, do_request("POST", "/api/v1/groups",
                              "{\"id\":\"0a1b2c51\",\"name\":\"h\",\"interface\":\"hosts\",\"rules\":["
                              "{\"rule\":\"nas.lan\",\"type\":\"domain\",\"enable\":true,\"answer\":\"192.168.1.10\"},"
                              "{\"rule\":\"tv.lan\",\"type\":\"domain\",\"enable\":true,\"answer\":\"NAS.Lan.\"}]}",
                              &out));
    cJSON_Delete(out);
    ASSERT_EQ(200, do_request("GET", "/api/v1/groups/0a1b2c51?with_rules=true", NULL, &out));
    cJSON *rules = cJSON_GetObjectItemCaseSensitive(out, "rules");
    ASSERT_STR_EQ("192.168.1.10", or_none(rule_answer(rules, 0)));
    ASSERT_STR_EQ("NAS.Lan.", or_none(rule_answer(rules, 1)));
    cJSON_Delete(out);
    ASSERT_EQ(200, do_request("POST", "/api/v1/groups/0a1b2c51/rules",
                              "{\"rule\":\"pc.lan\",\"type\":\"domain\",\"enable\":true,\"answer\":\"2001:db8::10\"}",
                              &out));
    ASSERT_STR_EQ("2001:db8::10", or_none(jstr(out, "answer")));
    cJSON_Delete(out);
    ASSERT_EQ(200, do_request("PUT", "/api/v1/groups/0a1b2c51", "{\"name\":\"h2\",\"interface\":\"hosts\"}", &out));
    cJSON_Delete(out);
    ASSERT_EQ(200, do_request("GET", "/api/v1/groups/0a1b2c51/rules", NULL, &out));
    rules = cJSON_GetObjectItemCaseSensitive(out, "rules");
    ASSERT_EQ(3, cJSON_GetArraySize(rules));
    ASSERT_STR_EQ("192.168.1.10", or_none(rule_answer(rules, 0)));
    ASSERT_STR_EQ("2001:db8::10", or_none(rule_answer(rules, 2)));
    cJSON_Delete(out);
    harness_stop(h);
    PASS();
}

TEST a_bad_answer_names_its_rule(void) {
    harness_t *h = harness_start();
    ASSERT(h != NULL);
    struct { const char *body; const char *field; } bad[] = {
        {"{\"name\":\"h\",\"interface\":\"hosts\",\"rules\":["
         "{\"rule\":\"nas.lan\",\"type\":\"domain\",\"enable\":true,\"answer\":\"192.168.1.10\"},"
         "{\"rule\":\"tv.lan\",\"type\":\"domain\",\"enable\":true,\"answer\":\"tv..lan\"}]}", "rules[1].answer"},
        {"{\"name\":\"h\",\"interface\":\"hosts\",\"rules\":["
         "{\"rule\":\"nas.lan\",\"type\":\"domain\",\"enable\":true,\"answer\":\"192.168.1.10\"},"
         "{\"rule\":\"tv.lan\",\"type\":\"domain\",\"enable\":true}]}", "rules[1].answer"},
        {"{\"name\":\"h\",\"interface\":\"hosts\",\"rules\":["
         "{\"rule\":\"10.0.0.0/8\",\"type\":\"subnet\",\"enable\":true,\"answer\":\"10.0.0.1\"}]}", "rules[0].type"},
        {"{\"name\":\"r\",\"interface\":\"block\",\"rules\":["
         "{\"rule\":\"a.lan\",\"type\":\"domain\",\"enable\":true},"
         "{\"rule\":\"b.lan\",\"type\":\"domain\",\"enable\":true},"
         "{\"rule\":\"nas.lan\",\"type\":\"domain\",\"enable\":true,\"answer\":\"192.168.1.10\"}]}", "rules[2].answer"},
        {"{\"name\":\"r\",\"interface\":\"nwg0\",\"rules\":["
         "{\"rule\":\"a.lan\",\"type\":\"domain\",\"enable\":true},"
         "{\"rule\":\"b.lan\",\"type\":\"domain\",\"enable\":true},"
         "{\"rule\":\"nas.lan\",\"type\":\"domain\",\"enable\":true,\"answer\":\"127.0.0.5\"}]}", "rules[2].answer"},
        {"{\"name\":\"r\",\"interface\":\"nwg0\",\"rules\":["
         "{\"rule\":\"10.0.0.0/8\",\"type\":\"subnet\",\"enable\":true,\"answer\":\"10.8.0.5\"}]}", "rules[0].type"},
    };
    for (size_t i = 0; i < sizeof(bad) / sizeof(bad[0]); i++) {
        cJSON *out = NULL;
        ASSERT_EQm(bad[i].field, 400, do_request("POST", "/api/v1/groups", bad[i].body, &out));
        ASSERT_STR_EQm(bad[i].field, bad[i].field, or_none(jstr(out, "field")));
        cJSON_Delete(out);
    }
    cJSON *out = NULL;
    ASSERT_EQ(400, do_request("POST", "/api/v1/groups",
                              "{\"name\":\"h\",\"interface\":\"hosts\",\"rules\":["
                              "{\"rule\":\"nas.lan\",\"type\":\"domain\",\"enable\":true,\"answer\":5}]}", &out));
    cJSON_Delete(out);
    ASSERT_EQ(200, do_request("GET", "/api/v1/groups", NULL, &out));
    ASSERT_EQm("a refused group is never stored", 0, cJSON_GetArraySize(cJSON_GetObjectItemCaseSensitive(out, "groups")));
    cJSON_Delete(out);
    harness_stop(h);
    PASS();
}

TEST a_routing_rule_answer_is_saved_and_read_back(void) {
    harness_t *h = harness_start();
    ASSERT(h != NULL);
    cJSON *out = NULL;
    ASSERT_EQ(200, do_request("POST", "/api/v1/groups",
                              "{\"id\":\"0a1b2c61\",\"name\":\"r\",\"interface\":\"nwg0\",\"rules\":["
                              "{\"rule\":\"nas.home\",\"type\":\"domain\",\"enable\":true,\"answer\":\"10.8.0.5\"}]}",
                              &out));
    cJSON_Delete(out);
    ASSERT_EQ(200, do_request("GET", "/api/v1/groups/0a1b2c61?with_rules=true", NULL, &out));
    ASSERT_STR_EQ("10.8.0.5", or_none(rule_answer(cJSON_GetObjectItemCaseSensitive(out, "rules"), 0)));
    cJSON_Delete(out);
    harness_stop(h);
    PASS();
}

#define DSY_TUNNELS "tunnels:\n  - id: d\n    device: tunvless1\n    desync: true\n    enable: false\n"

typedef struct {
    harness_t *h;
    const char *yaml;
    bool ok;
    sem_t done;
} tun_call_t;

static void tunnels_apply_cb(firc_loop_t *loop, void *ud) {
    tun_call_t *c = ud;
    if (c->h->tunrun == NULL) {
        c->h->tunrun = firc_tunrun_new(loop, NULL, 4200u, "/nonexistent/tunvless", NULL);
        c->h->ctx.tunrun = c->h->tunrun;
    }
    firc_tunnels_t t = {0};
    firc_tun_err_t e = {0};
    c->ok = c->h->tunrun != NULL &&
            (c->yaml == NULL || firc_tunnels_load_buffer(&t, c->yaml, strlen(c->yaml), &e) == FIRC_OK) &&
            firc_tunrun_apply(c->h->tunrun, &t) == FIRC_OK;
    firc_tunnels_free(&t);
    sem_post(&c->done);
}

static bool set_tunnels(harness_t *h, const char *yaml) {
    tun_call_t c = {.h = h, .yaml = yaml};
    if (sem_init(&c.done, 0, 0) != 0) { return false; }
    if (firc_loop_post(h->loop, tunnels_apply_cb, &c) != FIRC_OK) {
        sem_destroy(&c.done);
        return false;
    }
    struct timespec ts;
    clock_gettime(CLOCK_REALTIME, &ts);
    ts.tv_sec += 10;
    bool ok = sem_timedwait(&c.done, &ts) == 0 && c.ok;
    sem_destroy(&c.done);
    return ok;
}

static char strat_dir[64];

static bool strat_file_add(const char *name, const char *text) {
    char path[128];
    snprintf(path, sizeof(path), "%s/%s", strat_dir, name);
    FILE *f = fopen(path, "w");
    if (f == NULL) { return false; }
    fputs(text, f);
    return fclose(f) == 0;
}

static void strat_file_remove(const char *name) {
    char path[128];
    snprintf(path, sizeof(path), "%s/%s", strat_dir, name);
    unlink(path);
}

static harness_t *harness_desync(bool kernels) {
    snprintf(strat_dir, sizeof(strat_dir), "/tmp/firc-groups-strat-XXXXXX");
    if (tmpdirs_make(strat_dir) == NULL) { return NULL; }
    setenv("FIRC_STRATEGIES_DIR", strat_dir, 1);
    harness_t *h = harness_start_with_kernels(kernels);
    if (h == NULL) {
        unsetenv("FIRC_STRATEGIES_DIR");
        return NULL;
    }
    if (!set_tunnels(h, DSY_TUNNELS) || !strat_file_add("ok", "--lua-desync=multisplit:pos=1,99\n") ||
        !strat_file_add("gone", "--lua-desync=multisplit:pos=1,98\n")) {
        harness_stop(h);
        return NULL;
    }
    return h;
}

static harness_t *harness_start_desync(void) { return harness_desync(false); }

static cJSON *rule_at(cJSON *obj, int i) {
    return cJSON_GetArrayItem(cJSON_GetObjectItemCaseSensitive(obj, "rules"), i);
}

static const char *strategy_of(cJSON *rule, const char *proto) {
    return jstr(cJSON_GetObjectItemCaseSensitive(rule, "strategy"), proto);
}

TEST a_pin_on_a_desync_group_is_saved_and_read_back(void) {
    harness_t *h = harness_start_desync();
    ASSERT(h != NULL);
    cJSON *out = NULL;
    ASSERT_EQ(200, do_request("POST", "/api/v1/groups",
                              "{\"id\":\"0a1b2d01\",\"name\":\"d\",\"interface\":\"tunvless1\",\"rules\":["
                              "{\"rule\":\"a.com\",\"type\":\"domain\",\"enable\":true,"
                              "\"strategy\":{\"tcp\":\"golden:3\",\"quic\":\"quic:2\"}},"
                              "{\"rule\":\"b.com\",\"type\":\"namespace\",\"enable\":true,\"strategy\":{\"tcp\":\"user:ok\"}},"
                              "{\"rule\":\"c.com\",\"type\":\"domain\",\"enable\":true}]}",
                              &out));
    ASSERT_STR_EQ("golden:3", or_none(strategy_of(rule_at(out, 0), "tcp")));
    cJSON_Delete(out);
    ASSERT_EQ(200, do_request("GET", "/api/v1/groups/0a1b2d01?with_rules=true", NULL, &out));
    ASSERT_STR_EQ("golden:3", or_none(strategy_of(rule_at(out, 0), "tcp")));
    ASSERT_STR_EQ("quic:2", or_none(strategy_of(rule_at(out, 0), "quic")));
    ASSERT_STR_EQ("user:ok", or_none(strategy_of(rule_at(out, 1), "tcp")));
    ASSERT_EQ(NULL, strategy_of(rule_at(out, 1), "quic"));
    ASSERT_EQ(NULL, cJSON_GetObjectItemCaseSensitive(rule_at(out, 2), "strategy"));
    for (int i = 0; i < 3; i++) { ASSERT_EQ(NULL, cJSON_GetObjectItemCaseSensitive(rule_at(out, i), "strategyError")); }
    cJSON_Delete(out);
    ASSERT_EQ(200, do_request("POST", "/api/v1/groups",
                              "{\"id\":\"0a1b2d02\",\"name\":\"l\",\"interface\":[\"eth3\",\"tunvless1\"],\"rules\":["
                              "{\"rule\":\"a.com\",\"type\":\"domain\",\"enable\":true,\"strategy\":{\"quic\":\"none\"}}]}",
                              &out));
    ASSERT_STR_EQ("none", or_none(strategy_of(rule_at(out, 0), "quic")));
    cJSON_Delete(out);
    harness_stop(h);
    PASS();
}

typedef struct {
    harness_t *h;
    sem_t done;
} lost_call_t;

static void pin_lost_cb(firc_loop_t *loop, void *ud) {
    (void)loop;
    lost_call_t *c = ud;
    firc_tunrun_pin_lost_for_test(c->h->tunrun, "tunvless1", "user:gone", false);
    sem_post(&c->done);
}

static bool report_lost(harness_t *h) {
    lost_call_t c = {.h = h};
    if (sem_init(&c.done, 0, 0) != 0) { return false; }
    bool ok = firc_loop_post(h->loop, pin_lost_cb, &c) == FIRC_OK && sem_wait(&c.done) == 0;
    sem_destroy(&c.done);
    return ok;
}

TEST a_rule_pinned_to_a_strategy_tunvless_lost_names_it(void) {
    harness_t *h = harness_start_desync();
    ASSERT(h != NULL);
    cJSON *out = NULL;
    ASSERT_EQ(200, do_request("POST", "/api/v1/groups",
                              "{\"id\":\"0a1b2d03\",\"name\":\"d\",\"interface\":[\"eth3\",\"tunvless1\"],\"rules\":["
                              "{\"rule\":\"a.com\",\"type\":\"domain\",\"enable\":true,\"strategy\":{\"tcp\":\"user:gone\"}},"
                              "{\"rule\":\"b.com\",\"type\":\"domain\",\"enable\":true,\"strategy\":{\"quic\":\"quic:2\"}},"
                              "{\"rule\":\"c.com\",\"type\":\"domain\",\"enable\":true,\"strategy\":{\"tcp\":\"user:ok\"}}]}",
                              &out));
    cJSON_Delete(out);
    ASSERT(report_lost(h));
    ASSERT_EQ(200, do_request("GET", "/api/v1/groups/0a1b2d03?with_rules=true", NULL, &out));
    ASSERT_STR_EQ("strategy user:gone is not loaded in tunvless1",
                  or_none(jstr(rule_at(out, 0), "strategyError")));
    ASSERT_EQ(NULL, cJSON_GetObjectItemCaseSensitive(rule_at(out, 1), "strategyError"));
    ASSERT_EQ(NULL, cJSON_GetObjectItemCaseSensitive(rule_at(out, 2), "strategyError"));
    cJSON_Delete(out);
    harness_stop(h);
    PASS();
}

typedef struct {
    harness_t *h;
    bool ok;
    sem_t done;
} clash_call_t;

static void clash_cb(firc_loop_t *loop, void *ud) {
    (void)loop;
    clash_call_t *c = ud;
    static const uint16_t none[FIRC_KTCP_DEVICES] = {0};
    static const bool none6[FIRC_KTCP_DEVICES] = {false};
    char names[FIRC_KTCP_DEVICES][FIRC_KTCP_NAME_CAP] = {{0}};
    bool flags[FIRC_KTCP_DEVICES] = {false};
    snprintf(names[1], sizeof names[1], "tunvless1");
    flags[1] = true;
    firc_app_set_tunnels(c->h->app, none, (const char(*)[FIRC_KTCP_NAME_CAP])names, flags, none6);
    static const char *const ids[] = {"0a1b2d05", "0a1b2d06"};
    c->ok = true;
    for (size_t i = 0; i < 2; i++) {
        firc_ip_t fake = {{0}, 0};
        firc_id_t id;
        c->ok = c->ok && firc_id_parse(ids[i], &id) == FIRC_OK &&
                firc_fakeip_get(c->h->pool, "x.com", ids[i], (int64_t)time(NULL), &fake, NULL) == FIRC_OK;
        if (c->ok) { firc_app_pin_issued(c->h->app, id, "x.com"); }
    }
    sem_post(&c->done);
}

static bool make_clash(harness_t *h) {
    clash_call_t c = {.h = h};
    if (sem_init(&c.done, 0, 0) != 0) { return false; }
    bool ok = firc_loop_post(h->loop, clash_cb, &c) == FIRC_OK && sem_wait(&c.done) == 0 && c.ok;
    sem_destroy(&c.done);
    return ok;
}

TEST each_rule_of_a_pin_clash_names_the_clash(void) {
    harness_t *h = harness_desync(true);
    ASSERT(h != NULL);
    cJSON *out = NULL;
    ASSERT_EQ(200, do_request("POST", "/api/v1/groups",
                              "{\"id\":\"0a1b2d05\",\"name\":\"first\",\"interface\":\"tunvless1\",\"rules\":["
                              "{\"rule\":\"y.com\",\"type\":\"domain\",\"enable\":true,\"strategy\":{\"tcp\":\"golden:3\"}},"
                              "{\"rule\":\"x.com\",\"type\":\"domain\",\"enable\":true,\"strategy\":{\"tcp\":\"golden:3\"}}]}",
                              &out));
    cJSON_Delete(out);
    ASSERT_EQ(200, do_request("POST", "/api/v1/groups",
                              "{\"id\":\"0a1b2d06\",\"name\":\"second\",\"interface\":\"tunvless1\",\"rules\":["
                              "{\"rule\":\"com\",\"type\":\"namespace\",\"enable\":true}]}",
                              &out));
    cJSON_Delete(out);
    ASSERT(make_clash(h));
    static const char clash[] = "name x.com is pinned differently by groups first and second on tunvless1";
    ASSERT_EQ(200, do_request("GET", "/api/v1/groups/0a1b2d05?with_rules=true", NULL, &out));
    ASSERT_EQ(NULL, cJSON_GetObjectItemCaseSensitive(rule_at(out, 0), "strategyError"));
    ASSERT_STR_EQ(clash, or_none(jstr(rule_at(out, 1), "strategyError")));
    cJSON_Delete(out);
    ASSERT_EQ(200, do_request("GET", "/api/v1/groups/0a1b2d06?with_rules=true", NULL, &out));
    ASSERT_STR_EQ(clash, or_none(jstr(rule_at(out, 0), "strategyError")));
    cJSON_Delete(out);
    harness_stop(h);
    PASS();
}

TEST a_new_pin_needs_a_desync_tunnel_and_a_strategy_that_exists(void) {
    harness_t *h = harness_start_desync();
    ASSERT(h != NULL);
    cJSON *out = NULL;
    ASSERT_EQ(400, do_request("POST", "/api/v1/groups",
                              "{\"name\":\"e\",\"interface\":\"eth3\",\"rules\":["
                              "{\"rule\":\"a.com\",\"type\":\"domain\",\"enable\":true},"
                              "{\"rule\":\"b.com\",\"type\":\"domain\",\"enable\":true,\"strategy\":{\"tcp\":\"golden:3\"}}]}",
                              &out));
    ASSERT_STR_EQ("a strategy needs a desync tunnel in the group's interfaces", or_none(jstr(out, "error")));
    ASSERT_STR_EQ("rules[1].strategy", or_none(jstr(out, "field")));
    cJSON_Delete(out);
    ASSERT_EQ(400, do_request("POST", "/api/v1/groups",
                              "{\"name\":\"d\",\"interface\":\"tunvless1\",\"rules\":["
                              "{\"rule\":\"b.com\",\"type\":\"domain\",\"enable\":true,"
                              "\"strategy\":{\"tcp\":\"golden:3\",\"quic\":\"quic:1\"}},"
                              "{\"rule\":\"c.com\",\"type\":\"domain\",\"enable\":true,\"strategy\":{\"tcp\":\"user:nope\"}}]}",
                              &out));
    ASSERT_STR_EQ("strategy user:nope does not exist", or_none(jstr(out, "error")));
    ASSERT_STR_EQ("rules[1].strategy", or_none(jstr(out, "field")));
    cJSON_Delete(out);
    static const struct {
        const char *text, *proto, *want;
    } kinds[] = {
        {"--lua-desync=multisplit:pos=1,99", "quic", "strategy user:kind is not for quic"},
        {"--filter-udp=443 --lua-desync=fake:blob=stun:repeats=6", "tcp", "strategy user:kind is not for tcp"},
    };
    for (size_t i = 0; i < sizeof kinds / sizeof *kinds; i++) {
        char body[256];
        ASSERT(strat_file_add("kind", kinds[i].text));
        snprintf(body, sizeof body,
                 "{\"name\":\"d\",\"interface\":\"tunvless1\",\"rules\":["
                 "{\"rule\":\"c.com\",\"type\":\"domain\",\"enable\":true,\"strategy\":{\"%s\":\"user:kind\"}}]}",
                 kinds[i].proto);
        ASSERT_EQ(400, do_request("POST", "/api/v1/groups", body, &out));
        ASSERT_STR_EQ(kinds[i].want, or_none(jstr(out, "error")));
        cJSON_Delete(out);
    }
    strat_file_remove("kind");
    ASSERT_EQ(200, do_request("GET", "/api/v1/groups", NULL, &out));
    ASSERT_EQm("a refused group is never stored", 0, cJSON_GetArraySize(cJSON_GetObjectItemCaseSensitive(out, "groups")));
    cJSON_Delete(out);
    harness_stop(h);
    PASS();
}

TEST a_dscp_rule_is_kept_as_written(void) {
    harness_t *h = harness_start();
    ASSERT(h != NULL);
    cJSON *out = NULL;
    ASSERT_EQ(200, do_request("POST", "/api/v1/groups",
                              "{\"id\":\"0a1b2c3d\",\"name\":\"d\",\"interface\":\"nwg0\",\"rules\":["
                              "{\"rule\":\"46\",\"type\":\"dscp\",\"enable\":true}]}", &out));
    cJSON_Delete(out);
    ASSERT_EQ(200, do_request("GET", "/api/v1/groups/0a1b2c3d/rules", NULL, &out));
    ASSERT_STR_EQ("dscp", or_none(jstr(rule_at(out, 0), "type")));
    ASSERT_STR_EQ("46", or_none(jstr(rule_at(out, 0), "rule")));
    cJSON_Delete(out);
    static const char *const refused[] = {"block", "dns", "hosts"};
    for (size_t i = 0; i < 3; i++) {
        char body[160];
        snprintf(body, sizeof(body), "{\"interface\":\"%s\",\"resolve\":{\"server\":\"9.9.9.9\"}}", refused[i]);
        ASSERT_EQm(refused[i], 400, do_request("PUT", "/api/v1/groups/0a1b2c3d", body, &out));
        ASSERT_STR_EQm(refused[i], "a group whose interface is block, dns or hosts cannot hold dscp rules",
                       or_none(jstr(out, "error")));
        ASSERT_STR_EQm(refused[i], "rules[0].type", or_none(jstr(out, "field")));
        cJSON_Delete(out);
    }
    harness_stop(h);
    PASS();
}

TEST a_dscp_rule_is_refused_where_it_means_nothing(void) {
    harness_t *h = harness_start_desync();
    ASSERT(h != NULL);
    static const struct {
        const char *iface, *extra, *error, *field;
    } bad[] = {
        {"block", "", "a group whose interface is block, dns or hosts cannot hold dscp rules", "rules[0].type"},
        {"hosts", ",\"answer\":\"10.0.0.1\"", "a group whose interface is block, dns or hosts cannot hold dscp rules",
         "rules[0].type"},
        {"nwg0", ",\"answer\":\"10.0.0.1\"", "a dscp rule has no answer", "rules[0].type"},
        {"tunvless1", ",\"strategy\":{\"tcp\":\"golden:3\"}", "a dscp rule has no strategy", "rules[0].type"},
        {"nwg0", ",\"proto\":\"tcp\"", NULL, NULL},
        {"nwg0", ",\"proto\":\"tcp\",\"ports\":\"53\"", NULL, NULL},
    };
    for (size_t i = 0; i < sizeof(bad) / sizeof(bad[0]); i++) {
        for (int on = 0; on < 2; on++) {
            char body[320];
            snprintf(body, sizeof(body),
                     "{\"name\":\"d\",\"interface\":\"%s\",\"rules\":[{\"rule\":\"46\",\"type\":\"dscp\",\"enable\":%s%s}]}",
                     bad[i].iface, on ? "true" : "false", bad[i].extra);
            cJSON *out = NULL;
            ASSERT_EQm(body, 400, do_request("POST", "/api/v1/groups", body, &out));
            if (bad[i].error != NULL) {
                ASSERT_STR_EQm(body, bad[i].error, or_none(jstr(out, "error")));
                ASSERT_STR_EQm(body, bad[i].field, or_none(jstr(out, "field")));
            } else {
                ASSERTm(body, strstr(or_none(jstr(out, "error")), "proto and ports apply to subnet") != NULL);
            }
            cJSON_Delete(out);
        }
    }
    cJSON *out = NULL;
    ASSERT_EQ(200, do_request("POST", "/api/v1/groups", "{\"id\":\"0a1b2c3e\",\"name\":\"b\",\"interface\":\"block\"}", &out));
    cJSON_Delete(out);
    ASSERT_EQ(400, do_request("POST", "/api/v1/groups/0a1b2c3e/rules",
                              "{\"rule\":\"46\",\"type\":\"dscp\",\"enable\":false}", &out));
    ASSERT_STR_EQ("a group whose interface is block, dns or hosts cannot hold dscp rules", or_none(jstr(out, "error")));
    ASSERT_STR_EQ("rules[0].type", or_none(jstr(out, "field")));
    cJSON_Delete(out);
    harness_stop(h);
    PASS();
}

TEST a_bad_strategy_shape_names_its_rule_through_the_api(void) {
    harness_t *h = harness_start_desync();
    ASSERT(h != NULL);
    static const struct {
        const char *rule, *error, *field;
    } bad[] = {
        {"{\"rule\":\"10.0.0.0/8\",\"type\":\"subnet\",\"enable\":true,\"strategy\":{\"tcp\":\"golden:3\"}}",
         "a subnet rule has no strategy", "rules[0].type"},
        {"{\"rule\":\"a.com\",\"type\":\"domain\",\"enable\":true,\"strategy\":{}}", "a strategy names tcp, quic or both",
         "rules[0].strategy"},
        {"{\"rule\":\"a.com\",\"type\":\"domain\",\"enable\":true,\"strategy\":{\"tcp\":\"golden:46\"}}",
         "not a tcp strategy id", "rules[0].strategy.tcp"},
        {"{\"rule\":\"a.com\",\"type\":\"domain\",\"enable\":true,\"strategy\":{\"quic\":\"golden:1\"}}",
         "not a quic strategy id", "rules[0].strategy.quic"},
        {"{\"rule\":\"a.com\",\"type\":\"domain\",\"enable\":true,\"strategy\":\"golden:3\"}", NULL, "rules[0].strategy"},
        {"{\"rule\":\"a.com\",\"type\":\"domain\",\"enable\":true,\"strategy\":{\"tcp\":3}}", NULL, "rules[0].strategy"},
    };
    for (size_t i = 0; i < sizeof(bad) / sizeof(bad[0]); i++) {
        char body[512];
        snprintf(body, sizeof(body), "{\"name\":\"d\",\"interface\":\"tunvless1\",\"rules\":[%s]}", bad[i].rule);
        cJSON *out = NULL;
        ASSERT_EQm(bad[i].field, 400, do_request("POST", "/api/v1/groups", body, &out));
        if (bad[i].error != NULL) { ASSERT_STR_EQm(bad[i].field, bad[i].error, or_none(jstr(out, "error"))); }
        ASSERT_STR_EQm(bad[i].rule, bad[i].field, or_none(jstr(out, "field")));
        cJSON_Delete(out);
    }
    cJSON *out = NULL;
    ASSERT_EQ(400, do_request("POST", "/api/v1/groups",
                              "{\"name\":\"h\",\"interface\":\"hosts\",\"rules\":[{\"rule\":\"a.lan\",\"type\":\"domain\","
                              "\"enable\":true,\"answer\":\"10.0.0.1\",\"strategy\":{\"tcp\":\"golden:3\"}}]}",
                              &out));
    ASSERT_STR_EQ("strategy is not for a rule of a group whose interface is block, dns, hosts or blackhole",
                  or_none(jstr(out, "error")));
    ASSERT_STR_EQ("rules[0].strategy", or_none(jstr(out, "field")));
    cJSON_Delete(out);
    harness_stop(h);
    PASS();
}

static bool first_rule_id(const char *gid, char *out_id, size_t cap) {
    char path[96];
    snprintf(path, sizeof(path), "/api/v1/groups/%s/rules", gid);
    cJSON *out = NULL;
    if (do_request("GET", path, NULL, &out) != 200) {
        cJSON_Delete(out);
        return false;
    }
    const char *id = jstr(rule_at(out, 0), "id");
    if (id != NULL) { snprintf(out_id, cap, "%s", id); }
    cJSON_Delete(out);
    return id != NULL;
}

TEST an_unchanged_pin_is_saved_whatever_it_now_meets(void) {
    harness_t *h = harness_start_desync();
    ASSERT(h != NULL);
    cJSON *out = NULL;
    ASSERT_EQ(200, do_request("POST", "/api/v1/groups",
                              "{\"id\":\"0a1b2d11\",\"name\":\"u\",\"interface\":\"tunvless1\",\"rules\":["
                              "{\"rule\":\"a.com\",\"type\":\"domain\",\"enable\":true,\"strategy\":{\"tcp\":\"user:gone\"}}]}",
                              &out));
    cJSON_Delete(out);
    ASSERT_EQ(200, do_request("POST", "/api/v1/groups",
                              "{\"id\":\"0a1b2d12\",\"name\":\"g\",\"interface\":\"tunvless1\",\"rules\":["
                              "{\"rule\":\"b.com\",\"type\":\"domain\",\"enable\":true,\"strategy\":{\"tcp\":\"golden:3\"}}]}",
                              &out));
    cJSON_Delete(out);
    char rid_u[16], rid_g[16], body[384];
    ASSERT(first_rule_id("0a1b2d11", rid_u, sizeof(rid_u)));
    ASSERT(first_rule_id("0a1b2d12", rid_g, sizeof(rid_g)));
    strat_file_remove("gone");
    snprintf(body, sizeof(body),
             "{\"name\":\"u2\",\"interface\":\"tunvless1\",\"rules\":[{\"id\":\"%s\",\"rule\":\"a.com\",\"type\":\"domain\","
             "\"enable\":false,\"strategy\":{\"tcp\":\"user:gone\"}}]}",
             rid_u);
    ASSERT_EQ(200, do_request("PUT", "/api/v1/groups/0a1b2d11", body, &out));
    cJSON_Delete(out);
    ASSERT_EQ(200, do_request("GET", "/api/v1/groups/0a1b2d11/rules", NULL, &out));
    ASSERT_STR_EQ("strategy user:gone does not exist", or_none(jstr(rule_at(out, 0), "strategyError")));
    cJSON_Delete(out);
    ASSERT_EQ(200, do_request("GET", "/api/v1/groups/0a1b2d12?with_rules=true", NULL, &out));
    ASSERT_EQ(NULL, cJSON_GetObjectItemCaseSensitive(rule_at(out, 0), "strategyError"));
    cJSON_Delete(out);
    snprintf(body, sizeof(body),
             "{\"name\":\"u3\",\"interface\":\"tunvless1\",\"rules\":[{\"id\":\"%s\",\"rule\":\"a.com\",\"type\":\"domain\","
             "\"enable\":true,\"strategy\":{\"tcp\":\"user:gone\",\"quic\":\"quic:1\"}}]}",
             rid_u);
    ASSERT_EQ(400, do_request("PUT", "/api/v1/groups/0a1b2d11", body, &out));
    ASSERT_STR_EQ("strategy user:gone does not exist", or_none(jstr(out, "error")));
    cJSON_Delete(out);

    ASSERT(set_tunnels(h, NULL));
    snprintf(body, sizeof(body),
             "{\"rules\":[{\"id\":\"%s\",\"rule\":\"b.com\",\"type\":\"domain\",\"enable\":true,"
             "\"strategy\":{\"tcp\":\"golden:3\"}},{\"rule\":\"c.com\",\"type\":\"domain\",\"enable\":true}]}",
             rid_g);
    ASSERT_EQ(200, do_request("PUT", "/api/v1/groups/0a1b2d12/rules", body, &out));
    ASSERT_STR_EQ("no desync tunnel in the group's interfaces", or_none(jstr(rule_at(out, 0), "strategyError")));
    cJSON_Delete(out);
    ASSERT_EQ(200, do_request("GET", "/api/v1/groups?with_rules=true", NULL, &out));
    cJSON *groups = cJSON_GetObjectItemCaseSensitive(out, "groups");
    ASSERT_STR_EQ("no desync tunnel in the group's interfaces",
                  or_none(jstr(rule_at(cJSON_GetArrayItem(groups, 1), 0), "strategyError")));
    ASSERT_EQ(NULL, cJSON_GetObjectItemCaseSensitive(rule_at(cJSON_GetArrayItem(groups, 1), 1), "strategyError"));
    cJSON_Delete(out);
    char path[96];
    snprintf(path, sizeof(path), "/api/v1/groups/0a1b2d12/rules/%s", rid_g);
    ASSERT_EQ(200, do_request("GET", path, NULL, &out));
    ASSERT_STR_EQ("no desync tunnel in the group's interfaces", or_none(jstr(out, "strategyError")));
    cJSON_Delete(out);
    harness_stop(h);
    PASS();
}

TEST every_rule_handler_refuses_a_new_pin_without_a_desync_tunnel(void) {
    harness_t *h = harness_start_desync();
    ASSERT(h != NULL);
    static const char want[] = "a strategy needs a desync tunnel in the group's interfaces";
    cJSON *out = NULL;
    ASSERT_EQ(200, do_request("POST", "/api/v1/groups",
                              "{\"id\":\"0a1b2d21\",\"name\":\"e\",\"interface\":\"eth3\",\"rules\":["
                              "{\"rule\":\"a.com\",\"type\":\"domain\",\"enable\":true}]}",
                              &out));
    cJSON_Delete(out);
    char rid[16], body[384], path[96];
    ASSERT(first_rule_id("0a1b2d21", rid, sizeof(rid)));
    snprintf(path, sizeof(path), "/api/v1/groups/0a1b2d21/rules/%s", rid);

    ASSERT_EQ(400, do_request("PUT", "/api/v1/groups",
                              "{\"groups\":[{\"id\":\"0a1b2d21\",\"name\":\"e\",\"interface\":\"eth3\",\"rules\":["
                              "{\"rule\":\"a.com\",\"type\":\"domain\",\"enable\":true,\"strategy\":{\"tcp\":\"golden:3\"}}]}]}",
                              &out));
    ASSERT_STR_EQ(want, or_none(jstr(out, "error")));
    ASSERT_STR_EQ("rules[0].strategy", or_none(jstr(out, "field")));
    cJSON_Delete(out);

    snprintf(body, sizeof(body),
             "{\"name\":\"e\",\"interface\":\"eth3\",\"rules\":[{\"id\":\"%s\",\"rule\":\"a.com\",\"type\":\"domain\","
             "\"enable\":true,\"strategy\":{\"tcp\":\"golden:3\"}}]}",
             rid);
    ASSERT_EQ(400, do_request("PUT", "/api/v1/groups/0a1b2d21", body, &out));
    ASSERT_STR_EQ(want, or_none(jstr(out, "error")));
    ASSERT_STR_EQ("rules[0].strategy", or_none(jstr(out, "field")));
    cJSON_Delete(out);

    snprintf(body, sizeof(body),
             "{\"rules\":[{\"id\":\"%s\",\"rule\":\"a.com\",\"type\":\"domain\",\"enable\":true},"
             "{\"rule\":\"b.com\",\"type\":\"domain\",\"enable\":true,\"strategy\":{\"quic\":\"quic:3\"}}]}",
             rid);
    ASSERT_EQ(400, do_request("PUT", "/api/v1/groups/0a1b2d21/rules", body, &out));
    ASSERT_STR_EQ(want, or_none(jstr(out, "error")));
    ASSERT_STR_EQ("rules[1].strategy", or_none(jstr(out, "field")));
    ASSERT_STR_EQ("0a1b2d21", or_none(jstr(out, "group")));
    cJSON_Delete(out);

    snprintf(body, sizeof(body),
             "{\"rules\":[{\"id\":\"%s\",\"rule\":\"a.com\",\"type\":\"domain\",\"enable\":true},"
             "{\"rule\":\"b.com\",\"type\":\"domain\",\"enable\":true,\"strategy\":\"golden:3\"}]}",
             rid);
    ASSERT_EQ(400, do_request("PUT", "/api/v1/groups/0a1b2d21/rules", body, &out));
    ASSERT_STR_EQ("rules[1].strategy", or_none(jstr(out, "field")));
    ASSERT_STR_EQ("0a1b2d21", or_none(jstr(out, "group")));
    cJSON_Delete(out);

    ASSERT_EQ(400, do_request("POST", "/api/v1/groups/0a1b2d21/rules",
                              "{\"rule\":\"b.com\",\"type\":\"domain\",\"enable\":true,\"strategy\":{\"tcp\":\"none\"}}",
                              &out));
    ASSERT_STR_EQ(want, or_none(jstr(out, "error")));
    ASSERT_STR_EQ("rules[1].strategy", or_none(jstr(out, "field")));
    cJSON_Delete(out);

    ASSERT_EQ(400, do_request("PUT", path,
                              "{\"rule\":\"a.com\",\"type\":\"domain\",\"enable\":true,\"strategy\":{\"tcp\":\"golden:3\"}}",
                              &out));
    ASSERT_STR_EQ(want, or_none(jstr(out, "error")));
    ASSERT_STR_EQ("rules[0].strategy", or_none(jstr(out, "field")));
    cJSON_Delete(out);

    ASSERT_EQ(200, do_request("GET", "/api/v1/groups/0a1b2d21/rules", NULL, &out));
    ASSERT_EQ(1, cJSON_GetArraySize(cJSON_GetObjectItemCaseSensitive(out, "rules")));
    ASSERT_EQ(NULL, cJSON_GetObjectItemCaseSensitive(rule_at(out, 0), "strategy"));
    cJSON_Delete(out);
    harness_stop(h);
    PASS();
}

TEST a_strategies_dir_that_cannot_be_read_is_not_a_lost_pin(void) {
    harness_t *h = harness_start_desync();
    ASSERT(h != NULL);
    cJSON *out = NULL;
    ASSERT_EQ(200, do_request("POST", "/api/v1/groups",
                              "{\"id\":\"0a1b2d41\",\"name\":\"d\",\"interface\":\"tunvless1\",\"rules\":["
                              "{\"rule\":\"a.com\",\"type\":\"domain\",\"enable\":true,\"strategy\":{\"tcp\":\"user:ok\"}}]}",
                              &out));
    cJSON_Delete(out);
    char file[96];
    snprintf(file, sizeof(file), "%s/ok", strat_dir);
    setenv("FIRC_STRATEGIES_DIR", file, 1);
    ASSERT_EQ(200, do_request("GET", "/api/v1/groups/0a1b2d41?with_rules=true", NULL, &out));
    ASSERT_STR_EQ("could not read strategy user:ok: Not a directory",
                  or_none(jstr(rule_at(out, 0), "strategyError")));
    cJSON_Delete(out);
    ASSERT_EQ(500, do_request("POST", "/api/v1/groups",
                              "{\"name\":\"n\",\"interface\":\"tunvless1\",\"rules\":["
                              "{\"rule\":\"b.com\",\"type\":\"domain\",\"enable\":true,\"strategy\":{\"tcp\":\"user:ok\"}}]}",
                              &out));
    ASSERT_STR_EQ("could not read strategy user:ok: Not a directory", or_none(jstr(out, "error")));
    cJSON_Delete(out);
    ASSERT_EQ(500, do_request("POST", "/api/v1/groups/0a1b2d41/rules",
                              "{\"rule\":\"c.com\",\"type\":\"domain\",\"enable\":true,\"strategy\":{\"tcp\":\"user:ok\"}}",
                              &out));
    ASSERT_STR_EQ("could not read strategy user:ok: Not a directory", or_none(jstr(out, "error")));
    cJSON_Delete(out);
    ASSERT_EQ(200, do_request("GET", "/api/v1/groups/0a1b2d41/rules", NULL, &out));
    ASSERT_EQ(1, cJSON_GetArraySize(cJSON_GetObjectItemCaseSensitive(out, "rules")));
    cJSON_Delete(out);
    setenv("FIRC_STRATEGIES_DIR", strat_dir, 1);
    harness_stop(h);
    PASS();
}

TEST a_pin_whose_file_cannot_be_read_is_not_a_lost_pin(void) {
    static const char pinned[] = "{\"rules\":[{\"rule\":\"a.com\",\"type\":\"domain\",\"enable\":true,"
                                 "\"strategy\":{\"tcp\":\"user:%s\"}}]}";
    harness_t *h = harness_start_desync();
    ASSERT(h != NULL);
    ASSERT(strat_file_add("own", "--lua-desync=fake:blob=own.bin:tcp_md5 --lua-desync=multisplit:pos=2\n"));
    char file[96], body[256];
    cJSON *out = NULL;
    snprintf(file, sizeof(file), "%s/ok", strat_dir);
    setenv("FIRC_STRATEGY_FILES_DIR", file, 1);
    ASSERT_EQ(200, do_request("POST", "/api/v1/groups",
                              "{\"id\":\"0a1b2d42\",\"name\":\"d\",\"interface\":\"tunvless1\",\"rules\":[]}", &out));
    cJSON_Delete(out);
    snprintf(body, sizeof(body), pinned, "own");
    ASSERT_EQ(500, do_request("PUT", "/api/v1/groups/0a1b2d42/rules", body, &out));
    ASSERT_STR_EQ("could not read strategy user:own: Not a directory", or_none(jstr(out, "error")));
    cJSON_Delete(out);
    ASSERT(strat_file_add("bad", "--lua-desync=rst:urp=1\n"));
    snprintf(body, sizeof(body), pinned, "bad");
    ASSERT_EQ(400, do_request("PUT", "/api/v1/groups/0a1b2d42/rules", body, &out));
    ASSERT_STR_EQ("strategy user:bad does not exist", or_none(jstr(out, "error")));
    cJSON_Delete(out);
    ASSERT_EQ(400, do_request("POST", "/api/v1/groups/0a1b2d42/rules",
                              "{\"rule\":\"b.com\",\"type\":\"domain\",\"enable\":true,\"strategy\":{\"tcp\":\"user:bad\"}}",
                              &out));
    ASSERT_STR_EQ("strategy user:bad does not exist", or_none(jstr(out, "error")));
    cJSON_Delete(out);
    strat_file_remove("bad");
    snprintf(body, sizeof(body), pinned, "never");
    ASSERT_EQ(400, do_request("PUT", "/api/v1/groups/0a1b2d42/rules", body, &out));
    ASSERT_STR_EQ("strategy user:never does not exist", or_none(jstr(out, "error")));
    cJSON_Delete(out);
    snprintf(body, sizeof(body), pinned, "ok");
    ASSERT_EQ(200, do_request("PUT", "/api/v1/groups/0a1b2d42/rules", body, &out));
    cJSON_Delete(out);
    ASSERT_EQ(200, do_request("GET", "/api/v1/groups/0a1b2d42?with_rules=true", NULL, &out));
    ASSERT_EQ(NULL, cJSON_GetObjectItemCaseSensitive(rule_at(out, 0), "strategyError"));
    cJSON_Delete(out);
    strat_file_remove("ok");
    snprintf(file, sizeof(file), "%s/gone", strat_dir);
    setenv("FIRC_STRATEGY_FILES_DIR", file, 1);
    ASSERT_EQ(200, do_request("GET", "/api/v1/groups/0a1b2d42?with_rules=true", NULL, &out));
    ASSERT_STR_EQ("strategy user:ok does not exist", or_none(jstr(rule_at(out, 0), "strategyError")));
    cJSON_Delete(out);
    unsetenv("FIRC_STRATEGY_FILES_DIR");
    harness_stop(h);
    PASS();
}

TEST every_rule_handler_takes_a_pin_on_a_desync_group(void) {
    harness_t *h = harness_start_desync();
    ASSERT(h != NULL);
    cJSON *out = NULL;
    ASSERT_EQ(200, do_request("POST", "/api/v1/groups",
                              "{\"id\":\"0a1b2d31\",\"name\":\"d\",\"interface\":\"tunvless1\",\"rules\":["
                              "{\"rule\":\"a.com\",\"type\":\"domain\",\"enable\":true}]}",
                              &out));
    cJSON_Delete(out);
    char rid[16], path[96];
    ASSERT(first_rule_id("0a1b2d31", rid, sizeof(rid)));
    snprintf(path, sizeof(path), "/api/v1/groups/0a1b2d31/rules/%s", rid);
    ASSERT_EQ(200, do_request("PUT", path,
                              "{\"rule\":\"a.com\",\"type\":\"domain\",\"enable\":true,\"strategy\":{\"tcp\":\"silver:16\"}}",
                              &out));
    ASSERT_STR_EQ("silver:16", or_none(strategy_of(out, "tcp")));
    cJSON_Delete(out);
    ASSERT_EQ(200, do_request("POST", "/api/v1/groups/0a1b2d31/rules",
                              "{\"rule\":\"b.com\",\"type\":\"domain\",\"enable\":true,\"strategy\":{\"quic\":\"quic:24\"}}",
                              &out));
    ASSERT_STR_EQ("quic:24", or_none(strategy_of(out, "quic")));
    cJSON_Delete(out);
    ASSERT_EQ(200, do_request("GET", path, NULL, &out));
    ASSERT_STR_EQ("silver:16", or_none(strategy_of(out, "tcp")));
    cJSON_Delete(out);
    ASSERT_EQ(400, do_request("PUT", path,
                              "{\"rule\":\"a.com\",\"type\":\"domain\",\"enable\":true,\"strategy\":{\"tcp\":\"golden:99\"}}",
                              &out));
    ASSERT_STR_EQ("not a tcp strategy id", or_none(jstr(out, "error")));
    ASSERT_STR_EQ("rules[0].strategy.tcp", or_none(jstr(out, "field")));
    cJSON_Delete(out);
    ASSERT_EQ(400, do_request("POST", "/api/v1/groups/0a1b2d31/rules",
                              "{\"rule\":\"c.com\",\"type\":\"domain\",\"enable\":true,\"strategy\":{\"quic\":\"\"}}",
                              &out));
    ASSERT_STR_EQ("a strategy names tcp, quic or both", or_none(jstr(out, "error")));
    ASSERT_STR_EQ("rules[2].strategy", or_none(jstr(out, "field")));
    cJSON_Delete(out);
    ASSERT_EQ(400, do_request("POST", "/api/v1/groups/0a1b2d31/rules",
                              "{\"rule\":\"c.com\",\"type\":\"domain\",\"enable\":true,\"strategy\":[]}", &out));
    ASSERT_STR_EQ("rules[2].strategy", or_none(jstr(out, "field")));
    cJSON_Delete(out);
    ASSERT_EQ(200, do_request("GET", "/api/v1/groups/0a1b2d31/rules", NULL, &out));
    ASSERT_EQ(2, cJSON_GetArraySize(cJSON_GetObjectItemCaseSensitive(out, "rules")));
    ASSERT_STR_EQ("silver:16", or_none(strategy_of(rule_at(out, 0), "tcp")));
    cJSON_Delete(out);
    harness_stop(h);
    PASS();
}

TEST a_numeric_answer_is_400_with_field_answer(void) {
    harness_t *h = harness_start();
    ASSERT(h != NULL);
    cJSON *out = NULL;
    ASSERT_EQ(400, do_request("POST", "/api/v1/groups",
                              "{\"name\":\"r\",\"interface\":\"nwg0\",\"rules\":["
                              "{\"rule\":\"nas.home\",\"type\":\"domain\",\"enable\":true,\"answer\":5}]}", &out));
    ASSERT_STR_EQ("rules[0].answer", or_none(jstr(out, "field")));
    cJSON_Delete(out);
    harness_stop(h);
    PASS();
}

TEST a_single_rule_post_with_an_answer_to_a_routing_group_is_saved(void) {
    harness_t *h = harness_start();
    ASSERT(h != NULL);
    cJSON *out = NULL;
    ASSERT_EQ(200, do_request("POST", "/api/v1/groups",
                              "{\"id\":\"0a1b2c63\",\"name\":\"r\",\"interface\":\"nwg0\"}", &out));
    cJSON_Delete(out);
    ASSERT_EQ(200, do_request("POST", "/api/v1/groups/0a1b2c63/rules",
                              "{\"rule\":\"nas.home\",\"type\":\"domain\",\"enable\":true,\"answer\":\"10.8.0.5\"}",
                              &out));
    ASSERT_STR_EQ("10.8.0.5", or_none(jstr(out, "answer")));
    cJSON_Delete(out);
    ASSERT_EQ(400, do_request("POST", "/api/v1/groups/0a1b2c63/rules",
                              "{\"rule\":\"tv.home\",\"type\":\"domain\",\"enable\":true,\"answer\":\"127.0.0.5\"}",
                              &out));
    ASSERT_STR_EQ("rules[1].answer", or_none(jstr(out, "field")));
    ASSERT_STR_EQ("0a1b2c63", or_none(jstr(out, "group")));
    cJSON_Delete(out);
    ASSERT_EQ(200, do_request("GET", "/api/v1/groups/0a1b2c63/rules", NULL, &out));
    char rule_path[96];
    snprintf(rule_path, sizeof(rule_path), "/api/v1/groups/0a1b2c63/rules/%s",
             or_none(jstr(cJSON_GetArrayItem(cJSON_GetObjectItemCaseSensitive(out, "rules"), 0), "id")));
    cJSON_Delete(out);
    ASSERT_EQ(400, do_request("PUT", rule_path,
                              "{\"rule\":\"nas.home\",\"type\":\"domain\",\"enable\":true,\"answer\":\"0.0.0.0\"}",
                              &out));
    ASSERT_STR_EQ("rules[0].answer", or_none(jstr(out, "field")));
    ASSERT_STR_EQ("0a1b2c63", or_none(jstr(out, "group")));
    cJSON_Delete(out);
    ASSERT_EQ(200, do_request("GET", "/api/v1/groups/0a1b2c63/rules", NULL, &out));
    ASSERT_EQ(1, cJSON_GetArraySize(cJSON_GetObjectItemCaseSensitive(out, "rules")));
    cJSON_Delete(out);
    harness_stop(h);
    PASS();
}

TEST cloudflare_is_refused_on_a_hosts_group(void) {
    harness_t *h = harness_start();
    ASSERT(h != NULL);
    cJSON *out = NULL;
    ASSERT_EQ(400, do_request("POST", "/api/v1/groups",
                              "{\"name\":\"h\",\"interface\":\"hosts\",\"cloudflare\":true}", &out));
    ASSERT_STR_EQ("cloudflare", or_none(jstr(out, "field")));
    cJSON_Delete(out);
    ASSERT_EQ(200, do_request("POST", "/api/v1/groups",
                              "{\"id\":\"0a1b2c52\",\"name\":\"c\",\"interface\":\"nwg0\",\"cloudflare\":true}", &out));
    cJSON_Delete(out);
    ASSERT_EQ(200, do_request("PUT", "/api/v1/groups/0a1b2c52", "{\"interface\":\"hosts\"}", &out));
    ASSERTm("a carried switch is dropped on a hosts group", cJSON_IsFalse(cJSON_GetObjectItemCaseSensitive(out, "cloudflare")));
    cJSON_Delete(out);
    harness_stop(h);
    PASS();
}

TEST a_single_rule_write_without_answer_to_a_hosts_group_is_refused(void) {
    harness_t *h = harness_start();
    ASSERT(h != NULL);
    cJSON *out = NULL;
    ASSERT_EQ(200, do_request("POST", "/api/v1/groups",
                              "{\"id\":\"0a1b2c53\",\"name\":\"h\",\"interface\":\"hosts\",\"rules\":["
                              "{\"rule\":\"nas.lan\",\"type\":\"domain\",\"enable\":true,"
                              "\"answer\":\"192.168.1.10\"}]}",
                              &out));
    char rule_path[96];
    char rules_body[320];
    const char *rid = jstr(cJSON_GetArrayItem(cJSON_GetObjectItemCaseSensitive(out, "rules"), 0), "id");
    ASSERT(rid != NULL);
    snprintf(rule_path, sizeof(rule_path), "/api/v1/groups/0a1b2c53/rules/%s", rid);
    snprintf(rules_body, sizeof(rules_body),
             "{\"rules\":[{\"id\":\"%s\",\"rule\":\"nas.lan\",\"type\":\"domain\",\"enable\":true,"
             "\"answer\":\"192.168.1.10\"},{\"rule\":\"tv.lan\",\"type\":\"domain\",\"enable\":true}]}",
             rid);
    cJSON_Delete(out);
    ASSERT_EQ(400, do_request("POST", "/api/v1/groups/0a1b2c53/rules",
                              "{\"rule\":\"tv.lan\",\"type\":\"domain\",\"enable\":true}", &out));
    ASSERT_STR_EQ("rules[1].answer", or_none(jstr(out, "field")));
    ASSERT_STR_EQ("0a1b2c53", or_none(jstr(out, "group")));
    cJSON_Delete(out);
    ASSERT_EQ(400, do_request("PUT", rule_path,
                              "{\"rule\":\"nas.lan\",\"type\":\"domain\",\"enable\":true}", &out));
    ASSERT_STR_EQ("rules[0].answer", or_none(jstr(out, "field")));
    ASSERT_STR_EQ("0a1b2c53", or_none(jstr(out, "group")));
    cJSON_Delete(out);
    ASSERT_EQ(400, do_request("PUT", rule_path,
                              "{\"rule\":\"nas.lan\",\"type\":\"domain\",\"enable\":true,\"answer\":\"nas..lan\"}", &out));
    ASSERT_STR_EQ("rules[0].answer", or_none(jstr(out, "field")));
    ASSERT_STR_EQ("0a1b2c53", or_none(jstr(out, "group")));
    cJSON_Delete(out);
    ASSERT_EQ(400, do_request("PUT", "/api/v1/groups/0a1b2c53/rules", rules_body, &out));
    ASSERT_STR_EQ("rules[1].answer", or_none(jstr(out, "field")));
    ASSERT_STR_EQ("0a1b2c53", or_none(jstr(out, "group")));
    cJSON_Delete(out);
    ASSERT_EQ(400, do_request("PUT", rule_path,
                              "{\"rule\":\"nas.lan\",\"type\":\"domain\",\"enable\":true,\"answer\":5}", &out));
    ASSERT(strstr(or_none(jstr(out, "error")), "answer is a string") != NULL);
    ASSERT_STR_EQ("0a1b2c53", or_none(jstr(out, "group")));
    cJSON_Delete(out);
    ASSERT_EQ(200, do_request("GET", "/api/v1/groups/0a1b2c53/rules", NULL, &out));
    cJSON *rules = cJSON_GetObjectItemCaseSensitive(out, "rules");
    ASSERT_EQm("the refused writes changed nothing", 1, cJSON_GetArraySize(rules));
    ASSERT_STR_EQ("192.168.1.10", or_none(rule_answer(rules, 0)));
    cJSON_Delete(out);
    ASSERT_EQ(200, do_request("PUT", rule_path,
                              "{\"rule\":\"nas.lan\",\"type\":\"domain\",\"enable\":true,\"answer\":\"192.168.1.11\"}", &out));
    ASSERT_STR_EQ("192.168.1.11", or_none(jstr(out, "answer")));
    cJSON_Delete(out);
    harness_stop(h);
    PASS();
}

TEST a_non_string_answer_on_a_single_rule_write_names_the_field(void) {
    harness_t *h = harness_start();
    ASSERT(h != NULL);
    cJSON *out = NULL;
    ASSERT_EQ(200, do_request("POST", "/api/v1/groups",
                              "{\"id\":\"0a1b2c64\",\"name\":\"r\",\"interface\":\"nwg0\",\"rules\":["
                              "{\"rule\":\"a.home\",\"type\":\"domain\",\"enable\":true},"
                              "{\"rule\":\"b.home\",\"type\":\"domain\",\"enable\":true}]}",
                              &out));
    char rule_path[96];
    const char *rid = jstr(cJSON_GetArrayItem(cJSON_GetObjectItemCaseSensitive(out, "rules"), 1), "id");
    ASSERT(rid != NULL);
    snprintf(rule_path, sizeof(rule_path), "/api/v1/groups/0a1b2c64/rules/%s", rid);
    cJSON_Delete(out);
    ASSERT_EQ(400, do_request("PUT", rule_path,
                              "{\"rule\":\"b.home\",\"type\":\"domain\",\"enable\":true,\"answer\":5}", &out));
    ASSERT(strstr(or_none(jstr(out, "error")), "answer is a string") != NULL);
    ASSERT_STR_EQ("rules[1].answer", or_none(jstr(out, "field")));
    ASSERT_STR_EQ("0a1b2c64", or_none(jstr(out, "group")));
    cJSON_Delete(out);
    ASSERT_EQ(400, do_request("POST", "/api/v1/groups/0a1b2c64/rules",
                              "{\"rule\":\"c.home\",\"type\":\"domain\",\"enable\":true,\"answer\":[]}", &out));
    ASSERT(strstr(or_none(jstr(out, "error")), "answer is a string") != NULL);
    ASSERT_STR_EQ("rules[2].answer", or_none(jstr(out, "field")));
    ASSERT_STR_EQ("0a1b2c64", or_none(jstr(out, "group")));
    cJSON_Delete(out);
    harness_stop(h);
    PASS();
}

TEST a_dns_groups_fallback_round_trips_and_resets_without_a_resolver(void) {
    harness_t *h = harness_start();
    ASSERT(h != NULL);
    cJSON *out = NULL;
    ASSERT_EQ(200, do_request("POST", "/api/v1/groups",
                              dns_group_body(",\"resolve\":{\"server\":\"9.9.9.9\",\"fallback\":false}"), &out));
    cJSON *res = cJSON_GetObjectItemCaseSensitive(out, "resolve");
    ASSERT(cJSON_IsFalse(cJSON_GetObjectItemCaseSensitive(res, "fallback")));
    ASSERT_EQm("a dns group does not carry tunnel", NULL, cJSON_GetObjectItemCaseSensitive(res, "tunnel"));
    cJSON_Delete(out);
    ASSERT_EQ(200, do_request("PUT", "/api/v1/groups/0a1b2c3d", "{\"name\":\"renamed\",\"interface\":\"dns\"}", &out));
    cJSON_Delete(out);
    ASSERT_EQ(200, do_request("GET", "/api/v1/groups/0a1b2c3d", NULL, &out));
    ASSERTm("a PUT without the key keeps it",
            cJSON_IsFalse(cJSON_GetObjectItemCaseSensitive(cJSON_GetObjectItemCaseSensitive(out, "resolve"), "fallback")));
    cJSON_Delete(out);
    ASSERT_EQ(200, do_request("PUT", "/api/v1/groups/0a1b2c3d", "{\"interface\":\"dns\",\"resolve\":{\"server\":\"1.1.1.1\"}}", &out));
    ASSERT(cJSON_IsFalse(cJSON_GetObjectItemCaseSensitive(cJSON_GetObjectItemCaseSensitive(out, "resolve"), "fallback")));
    cJSON_Delete(out);
    ASSERT_EQ(200, do_request("PUT", "/api/v1/groups/0a1b2c3d", "{\"interface\":\"dns\",\"resolve\":{\"server\":\"1.1.1.1\",\"fallback\":true}}", &out));
    ASSERT(cJSON_IsTrue(cJSON_GetObjectItemCaseSensitive(cJSON_GetObjectItemCaseSensitive(out, "resolve"), "fallback")));
    cJSON_Delete(out);
    ASSERT_EQ(200, do_request("PUT", "/api/v1/groups/0a1b2c3d", "{\"interface\":\"dns\",\"resolve\":{\"server\":\"1.1.1.1\",\"fallback\":false}}", &out));
    cJSON_Delete(out);
    ASSERT_EQ(200, do_request("PUT", "/api/v1/groups/0a1b2c3d", "{\"interface\":\"nwg0\",\"resolve\":{\"tunnel\":false,\"server\":\"1.1.1.1\"}}", &out));
    res = cJSON_GetObjectItemCaseSensitive(out, "resolve");
    ASSERTm("a group without a resolver resets fallback", cJSON_IsTrue(cJSON_GetObjectItemCaseSensitive(res, "fallback")));
    ASSERT(cJSON_IsFalse(cJSON_GetObjectItemCaseSensitive(res, "tunnel")));
    cJSON_Delete(out);
    ASSERT_EQ(400, do_request("PUT", "/api/v1/groups/0a1b2c3d", "{\"interface\":\"nwg0\",\"resolve\":{\"tunnel\":false,\"fallback\":false}}", &out));
    ASSERT_STR_EQ("resolve.fallback", jstr(out, "field"));
    ASSERT_STR_EQ("resolve.fallback can be off only on a group with a group resolver", jstr(out, "error"));
    cJSON_Delete(out);
    ASSERT_EQ(200, do_request("GET", "/api/v1/groups/0a1b2c3d", NULL, &out));
    ASSERT(cJSON_IsTrue(cJSON_GetObjectItemCaseSensitive(cJSON_GetObjectItemCaseSensitive(out, "resolve"), "fallback")));
    cJSON_Delete(out);
    harness_stop(h);
    PASS();
}

TEST a_group_without_the_fallback_key_answers_true(void) {
    harness_t *h = harness_start();
    ASSERT(h != NULL);
    cJSON *out = NULL;
    ASSERT_EQ(200, do_request("POST", "/api/v1/groups", "{\"id\":\"0a1b2c3d\",\"name\":\"nl\",\"interface\":\"nwg0\"}", &out));
    ASSERT(cJSON_IsTrue(cJSON_GetObjectItemCaseSensitive(cJSON_GetObjectItemCaseSensitive(out, "resolve"), "fallback")));
    cJSON_Delete(out);
    harness_stop(h);
    PASS();
}

/* Catches: a sink or pool resolve server accepted, or refused without naming the field and group. */
TEST a_bad_resolve_server_is_refused_naming_the_field_and_the_group(void) {
    harness_t *h = harness_start();
    ASSERT(h != NULL);
    const char *bad[] = {"127.0.0.1", "0.0.0.0", "::1", "dns.google", "9.9.9.9:0", "198.19.0.53"};
    for (size_t i = 0; i < sizeof(bad) / sizeof(bad[0]); i++) {
        char body[256];
        snprintf(body, sizeof(body),
                 "{\"id\":\"0a1b2c3d\",\"name\":\"nl\",\"interface\":\"nwg0\",\"resolve\":{\"server\":\"%s\"}}", bad[i]);
        cJSON *out = NULL;
        ASSERT_EQm(bad[i], 400, do_request("POST", "/api/v1/groups", body, &out));
        ASSERT_STR_EQm(bad[i], "resolve.server", jstr(out, "field"));
        ASSERT_STR_EQm(bad[i], "0a1b2c3d", jstr(out, "group"));
        ASSERTm(bad[i], strstr(jstr(out, "error"), bad[i]) != NULL);
        cJSON_Delete(out);
    }
    cJSON *out = NULL;
    ASSERT_EQ(400, do_request("POST", "/api/v1/groups",
                              "{\"id\":\"0a1b2c3e\",\"name\":\"x\",\"interface\":\"nwg0\",\"resolve\":{\"tunnel\":\"yes\"}}", &out));
    ASSERT_STR_EQ("resolve.tunnel", jstr(out, "field"));
    cJSON_Delete(out);
    ASSERT_EQ(400, do_request("POST", "/api/v1/groups",
                              "{\"id\":\"0a1b2c3e\",\"name\":\"x\",\"interface\":\"nwg0\",\"resolve\":\"9.9.9.9\"}", &out));
    ASSERT_STR_EQ("resolve", jstr(out, "field"));
    cJSON_Delete(out);

    ASSERT_EQ(200, do_request("POST", "/api/v1/groups", "{\"id\":\"0a1b2c3d\",\"name\":\"nl\",\"interface\":\"nwg0\"}", &out));
    cJSON_Delete(out);
    ASSERT_EQ(400, do_request("PUT", "/api/v1/groups",
                              "{\"groups\":[{\"id\":\"0a1b2c3d\",\"name\":\"nl\",\"interface\":\"nwg0\"},"
                              "{\"id\":\"0a1b2c3f\",\"name\":\"de\",\"interface\":\"nwg1\",\"resolve\":{\"server\":\"127.0.0.2\"}}]}",
                              &out));
    ASSERT_STR_EQ("0a1b2c3f", jstr(out, "group"));
    ASSERT_STR_EQ("resolve.server", jstr(out, "field"));
    cJSON_Delete(out);
    ASSERT_EQ(200, do_request("GET", "/api/v1/groups", NULL, &out));
    ASSERT_EQm("the refused batch changed nothing", 1, cJSON_GetArraySize(cJSON_GetObjectItemCaseSensitive(out, "groups")));
    cJSON_Delete(out);

    ASSERT_EQ(400, do_request("PUT", "/api/v1/groups",
                              "{\"groups\":[{\"id\":\"0a1b2c3d\",\"name\":\"nl\",\"interface\":\"nwg0\"},"
                              "{\"id\":\"0a1b2c3f\",\"name\":\"de\",\"interface\":\"nwg1\",\"resolve\":{\"server\":\"198.19.0.53\"}}]}",
                              &out));
    ASSERT_STR_EQ("0a1b2c3f", jstr(out, "group"));
    ASSERT_STR_EQ("resolve.server", jstr(out, "field"));
    cJSON_Delete(out);
    ASSERT_EQ(200, do_request("GET", "/api/v1/groups", NULL, &out));
    ASSERT_EQm("the refused batch (pool address) changed nothing", 1,
              cJSON_GetArraySize(cJSON_GetObjectItemCaseSensitive(out, "groups")));
    cJSON_Delete(out);

    ASSERT_EQ(400, do_request("PUT", "/api/v1/groups/0a1b2c3d", "{\"resolve\":{\"server\":\"::\"}}", &out));
    ASSERT_STR_EQ("resolve.server", jstr(out, "field"));
    cJSON_Delete(out);

    ASSERT_EQ(400, do_request("PUT", "/api/v1/groups/0a1b2c3d", "{\"resolve\":{\"server\":\"198.19.0.53\"}}", &out));
    ASSERT_STR_EQ("resolve.server", jstr(out, "field"));
    cJSON_Delete(out);
    ASSERT_EQ(200, do_request("GET", "/api/v1/groups/0a1b2c3d", NULL, &out));
    ASSERT_STR_EQm("the refused single PUT (pool address) changed nothing", "",
                   cJSON_GetObjectItemCaseSensitive(cJSON_GetObjectItemCaseSensitive(out, "resolve"), "server")->valuestring);
    cJSON_Delete(out);
    harness_stop(h);
    PASS();
}

/* Catches: a refused POST without an id naming the random id the daemon made. */
TEST a_post_with_no_id_names_no_group_in_its_refusal(void) {
    harness_t *h = harness_start();
    ASSERT(h != NULL);
    cJSON *out = NULL;
    ASSERT_EQ(400, do_request("POST", "/api/v1/groups",
                              "{\"name\":\"nl\",\"interface\":\"nwg0\",\"resolve\":{\"server\":\"127.0.0.1\"}}", &out));
    ASSERT_STR_EQ("resolve.server", jstr(out, "field"));
    ASSERT_STR_EQm("no id the client never supplied is echoed back", "", jstr(out, "group"));
    cJSON_Delete(out);
    harness_stop(h);
    PASS();
}

TEST a_put_group_keeps_its_route_marked(void) {
    harness_t *h = harness_start_with_kernels(true);
    ASSERT(h != NULL);
    cJSON *out = NULL;
    ASSERT_EQ(200, do_request("POST", "/api/v1/groups",
                              "{\"id\":\"0a1b2c3d\",\"name\":\"g\",\"interface\":\"lo\",\"resolve\":{\"server\":\"9.9.9.9\"}}", &out));
    cJSON_Delete(out);
    uint32_t field = installed_group_mark(h);
    ASSERTm("the group got a mark", field != 0);
    firc_id_t id;
    ASSERT_EQ(FIRC_OK, firc_id_parse("0a1b2c3d", &id));
    firc_resolve_route_t r;
    ASSERT(firc_resolve_router_route(h->router, id, &r));
    ASSERT_EQ(field | FIRC_MARK_HANDLED, r.mark);

    ASSERT_EQ(200, do_request("PUT", "/api/v1/groups/0a1b2c3d", "{\"name\":\"renamed\",\"interface\":\"lo\"}", &out));
    cJSON_Delete(out);
    ASSERT(firc_resolve_router_route(h->router, id, &r));
    ASSERTm("the route carries the mark after the PUT's enable", r.mark != 0);
    ASSERT_EQ(installed_group_mark(h) | FIRC_MARK_HANDLED, r.mark);
    ASSERT_STR_EQ("renamed", r.group_name);
    harness_stop(h);
    PASS();
}

static bool has_key(cJSON *obj, const char *key) {
    return cJSON_GetObjectItemCaseSensitive(obj, key) != NULL;
}

static uint64_t route_gen(harness_t *h, const char *id_str) {
    firc_id_t id;
    firc_resolve_route_t r;
    if (firc_id_parse(id_str, &id) != FIRC_OK || !firc_resolve_router_route(h->router, id, &r)) { return 0; }
    return r.gen;
}

static void plant_health(harness_t *h, const char *id_str, const firc_dnsproxy_health_t *hl) {
    firc_id_t id;
    if (firc_id_parse(id_str, &id) != FIRC_OK) { abort(); }
    firc_dnsproxy_set_group_health_for_test(h->proxy, id, route_gen(h, id_str), hl);
}

static cJSON *group_health(const char *id_str, cJSON **out) {
    char path[64];
    snprintf(path, sizeof(path), "/api/v1/groups/%s", id_str);
    if (do_request("GET", path, NULL, out) != 200) { return NULL; }
    return cJSON_GetObjectItemCaseSensitive(cJSON_GetObjectItemCaseSensitive(*out, "resolver"), "health");
}

static double jnum(cJSON *obj, const char *key) {
    cJSON *v = cJSON_GetObjectItemCaseSensitive(obj, key);
    return cJSON_IsNumber(v) ? v->valuedouble : -1;
}

static const firc_dnsproxy_health_t failing = {.total = 37, .fallbacks = 4, .last_ago_ms = 60000, .has_last = true,
                                               .reason = FIRC_DNS_RESOLVER_FALLBACK_TIMEOUT, .resting = true,
                                               .since_ago_ms = 120000};

/* Catches: health read for a group whose resolver is off or has no servers, so old fallbacks still warn. */
TEST group_json_health_zeros_when_off(void) {
    harness_t *h = harness_start_with_kernels(true);
    ASSERT(h != NULL);
    cJSON *out = NULL;
    ASSERT_EQ(200, do_request("POST", "/api/v1/groups",
                              "{\"id\":\"0a1b2c3d\",\"name\":\"nl\",\"interface\":\"lo\",\"resolve\":{\"server\":\"9.9.9.9\"}}",
                              &out));
    cJSON_Delete(out);
    plant_health(h, "0a1b2c3d", &failing);
    cJSON *hl = group_health("0a1b2c3d", &out);
    ASSERT_EQm("usable: the planted record is read", 4, jnum(hl, "fallbacks"));
    cJSON_Delete(out);

    ASSERT_EQ(200, do_request("PUT", "/api/v1/groups/0a1b2c3d", "{\"resolve\":{\"tunnel\":false}}", &out));
    cJSON_Delete(out);
    const char *ids[] = {"0a1b2c3d", "0a1b2c3e"};
    ASSERT_EQ(200, do_request("POST", "/api/v1/groups",
                              "{\"id\":\"0a1b2c3e\",\"name\":\"bare\",\"interface\":\"lo\"}", &out));
    cJSON_Delete(out);
    for (size_t i = 0; i < 2; i++) {
        plant_health(h, ids[i], &failing);
        hl = group_health(ids[i], &out);
        ASSERT(hl != NULL);
        ASSERT_EQm(ids[i], 600, jnum(hl, "window"));
        ASSERT_EQm(ids[i], 0, jnum(hl, "total"));
        ASSERT_EQm(ids[i], 0, jnum(hl, "fallbacks"));
        ASSERT_EQm(ids[i], 0, jnum(hl, "last"));
        ASSERT_STR_EQm(ids[i], "", or_none(jstr(hl, "reason")));
        ASSERT_FALSEm(ids[i], jbool(hl, "resting"));
        ASSERT(cJSON_IsBool(cJSON_GetObjectItemCaseSensitive(hl, "resting")));
        ASSERT_EQm(ids[i], 0, jnum(hl, "since"));
        cJSON_Delete(out);
    }
    harness_stop(h);
    PASS();
}

/* Catches: last/since not wall clock minus the age, the window or reason wrong, or a stale reason shown. */
TEST group_json_health_wall_times(void) {
    harness_t *h = harness_start_with_kernels(true);
    ASSERT(h != NULL);
    cJSON *out = NULL;
    ASSERT_EQ(200, do_request("POST", "/api/v1/groups",
                              "{\"id\":\"0a1b2c3d\",\"name\":\"nl\",\"interface\":\"lo\",\"resolve\":{\"server\":\"9.9.9.9\"}}",
                              &out));
    cJSON_Delete(out);
    ASSERTm("the route is published with a generation", route_gen(h, "0a1b2c3d") != 0);
    plant_health(h, "0a1b2c3d", &failing);
    cJSON *hl = group_health("0a1b2c3d", &out);
    ASSERT(hl != NULL);
    ASSERT_EQ(600, jnum(hl, "window"));
    ASSERT_EQ(37, jnum(hl, "total"));
    ASSERT_EQ(4, jnum(hl, "fallbacks"));
    ASSERT_EQ(1792484940, jnum(hl, "last"));
    ASSERT_STR_EQ("fallback_timeout", or_none(jstr(hl, "reason")));
    ASSERT(jbool(hl, "resting"));
    ASSERT_EQ(1792484880, jnum(hl, "since"));
    cJSON_Delete(out);

    firc_dnsproxy_health_t quiet = {.total = 5, .last_ago_ms = 60000, .has_last = false,
                                    .reason = FIRC_DNS_RESOLVER_HEALTH_SKIP, .resting = false, .since_ago_ms = 120000};
    plant_health(h, "0a1b2c3d", &quiet);
    hl = group_health("0a1b2c3d", &out);
    ASSERT(hl != NULL);
    ASSERT_EQ(5, jnum(hl, "total"));
    ASSERT_EQ(0, jnum(hl, "fallbacks"));
    ASSERT_EQm("no fallback in the window: no time", 0, jnum(hl, "last"));
    ASSERT_STR_EQm("no fallback in the window: no reason", "", or_none(jstr(hl, "reason")));
    ASSERT_FALSE(jbool(hl, "resting"));
    ASSERT_EQm("not resting: no since", 0, jnum(hl, "since"));
    cJSON_Delete(out);

    quiet.has_last = true;
    quiet.reason = FIRC_DNS_RESOLVER_HEALTH_SKIP;
    quiet.last_ago_ms = 1500;
    plant_health(h, "0a1b2c3d", &quiet);
    hl = group_health("0a1b2c3d", &out);
    ASSERT_STR_EQ("health_skip", or_none(jstr(hl, "reason")));
    ASSERT_EQm("the age counts in whole seconds", 1792484999, jnum(hl, "last"));
    cJSON_Delete(out);
    harness_stop(h);
    PASS();
}

/* Catches: the since-start fallbacks key left beside health. */
TEST group_json_has_no_fallbacks_key(void) {
    harness_t *h = harness_start();
    ASSERT(h != NULL);
    cJSON *out = NULL;
    ASSERT_EQ(200, do_request("POST", "/api/v1/groups", "{\"id\":\"0a1b2c3d\",\"name\":\"nl\",\"interface\":\"nwg0\"}", &out));
    cJSON *rv = cJSON_GetObjectItemCaseSensitive(out, "resolver");
    ASSERT_FALSE(has_key(rv, "fallbacks"));
    ASSERT(cJSON_IsObject(cJSON_GetObjectItemCaseSensitive(rv, "health")));
    cJSON_Delete(out);
    ASSERT_EQ(200, do_request("GET", "/api/v1/groups", NULL, &out));
    rv = cJSON_GetObjectItemCaseSensitive(cJSON_GetArrayItem(cJSON_GetObjectItemCaseSensitive(out, "groups"), 0), "resolver");
    ASSERT_FALSE(has_key(rv, "fallbacks"));
    ASSERT(cJSON_IsObject(cJSON_GetObjectItemCaseSensitive(rv, "health")));
    cJSON_Delete(out);
    harness_stop(h);
    PASS();
}

/* Catches: a missing live field, a live group with a reason, or GET and POST disagreeing. */
TEST every_group_body_says_whether_it_is_live(void) {
    harness_t *h = harness_start_with_kernels(true);
    ASSERT(h != NULL);
    cJSON *out = NULL;
    ASSERT_EQ(200, do_request("POST", "/api/v1/groups", "{\"name\":\"up\",\"interface\":\"lo\"}", &out));
    ASSERT(jbool(out, "live"));
    ASSERT_FALSEm("a live group carries no reason", has_key(out, "liveReason"));
    cJSON_Delete(out);
    ASSERT_EQ(200, do_request("POST", "/api/v1/groups", "{\"name\":\"nowhere\",\"interface\":\"\"}", &out));
    ASSERT(has_key(out, "live") && !jbool(out, "live"));
    ASSERT_STR_EQ("no-interface", jstr(out, "liveReason"));
    cJSON_Delete(out);
    ASSERT_EQ(200, do_request("POST", "/api/v1/groups", "{\"name\":\"off\",\"interface\":\"lo\",\"enable\":false}", &out));
    ASSERT_STR_EQ("disabled", jstr(out, "liveReason"));
    cJSON_Delete(out);

    ASSERT_EQ(200, do_request("GET", "/api/v1/groups", NULL, &out));
    cJSON *arr = cJSON_GetObjectItemCaseSensitive(out, "groups");
    ASSERT_EQ(3, cJSON_GetArraySize(arr));
    ASSERT(jbool(cJSON_GetArrayItem(arr, 0), "live"));
    ASSERT_STR_EQ("no-interface", jstr(cJSON_GetArrayItem(arr, 1), "liveReason"));
    ASSERT_STR_EQ("disabled", jstr(cJSON_GetArrayItem(arr, 2), "liveReason"));
    cJSON_Delete(out);
    harness_stop(h);
    PASS();
}

/* Catches: a group body reading a missing or down interface as live, or not following link-up. */
TEST a_group_body_reads_its_interface_link(void) {
    harness_t *h = harness_start_with_kernels(true);
    ASSERT(h != NULL);
    cJSON *out = NULL;
    ASSERT_EQ(200, do_request("POST", "/api/v1/groups", "{\"name\":\"gone\",\"interface\":\"fircabsent0\"}", &out));
    ASSERT_FALSEm("a missing interface is not live", jbool(out, "live"));
    ASSERT_STR_EQ("no-interface", jstr(out, "liveReason"));
    cJSON_Delete(out);
    ASSERT_EQ(200, do_request("POST", "/api/v1/groups", "{\"name\":\"up\",\"interface\":\"lo\"}", &out));
    ASSERT(jbool(out, "live"));
    cJSON_Delete(out);

    fake_rtnl_set_link_flags(h->kernel, 0x10);
    ASSERT_EQ(200, do_request("GET", "/api/v1/groups", NULL, &out));
    cJSON *arr = cJSON_GetObjectItemCaseSensitive(out, "groups");
    ASSERT_EQ(2, cJSON_GetArraySize(arr));
    ASSERT_STR_EQ("no-interface", jstr(cJSON_GetArrayItem(arr, 0), "liveReason"));
    ASSERT_FALSEm("a down link is not live", jbool(cJSON_GetArrayItem(arr, 1), "live"));
    ASSERT_STR_EQ("no-interface", jstr(cJSON_GetArrayItem(arr, 1), "liveReason"));
    cJSON_Delete(out);

    fake_rtnl_set_link_flags(h->kernel, 0x1 | 0x10);
    ASSERT_EQ(200, do_request("GET", "/api/v1/groups", NULL, &out));
    arr = cJSON_GetObjectItemCaseSensitive(out, "groups");
    ASSERT_STR_EQ("no-interface", jstr(cJSON_GetArrayItem(arr, 0), "liveReason"));
    ASSERTm("up again: live", jbool(cJSON_GetArrayItem(arr, 1), "live"));
    cJSON_Delete(out);
    harness_stop(h);
    PASS();
}

/* Catches: a Save with one failed group answering 500, or a group's field wrong. */
TEST a_save_whose_second_group_fails_answers_200_group_by_group(void) {
    harness_t *h = harness_start_with_kernels(true);
    ASSERT(h != NULL);
    fake_rtnl_fail_after_of(h->kernel, 32 , 1 , 2);
    cJSON *out = NULL;
    ASSERT_EQ(200, do_request("PUT", "/api/v1/groups",
                              "{\"groups\":[{\"name\":\"a\",\"interface\":\"lo\"},"
                              "{\"name\":\"b\",\"interface\":\"lo\"},"
                              "{\"name\":\"c\",\"interface\":\"lo\"}]}",
                              &out));
    cJSON *arr = cJSON_GetObjectItemCaseSensitive(out, "groups");
    ASSERT_EQ(3, cJSON_GetArraySize(arr));
    ASSERT(jbool(cJSON_GetArrayItem(arr, 0), "live"));
    ASSERT_FALSE(jbool(cJSON_GetArrayItem(arr, 1), "live"));
    ASSERT_STR_EQ("not-enabled", jstr(cJSON_GetArrayItem(arr, 1), "liveReason"));
    ASSERT(jbool(cJSON_GetArrayItem(arr, 2), "live"));
    cJSON_Delete(out);
    harness_stop(h);
    PASS();
}

/* Catches: a failed POST answering the bare error, or keeping the group. */
TEST a_post_that_cannot_come_up_answers_500_naming_the_step(void) {
    harness_t *h = harness_start_with_kernels(true);
    ASSERT(h != NULL);
    fake_rtnl_fail_next_of(h->kernel, 32 , 1 );
    cJSON *out = NULL;
    ASSERT_EQ(500, do_request("POST", "/api/v1/groups", "{\"name\":\"g\",\"interface\":\"lo\"}", &out));
    char want[FIRC_APP_WHY_MAX];
    snprintf(want, sizeof(want), "group \"g\": ip rule: %s", firc_err_str(firc_err_from_errno(1)));
    ASSERT_STR_EQ(want, jstr(out, "error"));
    cJSON_Delete(out);
    ASSERT_EQ(200, do_request("GET", "/api/v1/groups", NULL, &out));
    ASSERT_EQ(0, cJSON_GetArraySize(cJSON_GetObjectItemCaseSensitive(out, "groups")));
    cJSON_Delete(out);
    harness_stop(h);
    PASS();
}

/* Catches: a DELETE answering a teardown error, or keeping the group. */
TEST a_delete_whose_teardown_failed_answers_200(void) {
    harness_t *h = harness_start_with_kernels(true);
    ASSERT(h != NULL);
    cJSON *out = NULL;
    ASSERT_EQ(200, do_request("POST", "/api/v1/groups", "{\"name\":\"g\",\"interface\":\"lo\"}", &out));
    char path[96];
    snprintf(path, sizeof(path), "/api/v1/groups/%s", jstr(out, "id"));
    cJSON_Delete(out);
    fake_rtnl_fail_next_of(h->kernel, 33 , 1 );
    ASSERT_EQ(200, do_request("DELETE", path, NULL, NULL));
    ASSERT_EQ(404, do_request("GET", path, NULL, NULL));
    harness_stop(h);
    PASS();
}

static struct rlimit g_saved_nofile;

static bool no_more_fds(void) {
    if (getrlimit(RLIMIT_NOFILE, &g_saved_nofile) != 0) { return false; }
    int probe = open("/dev/null", O_RDONLY | O_CLOEXEC);
    if (probe < 0) { return false; }
    close(probe);
    struct rlimit low = {(rlim_t)probe, g_saved_nofile.rlim_max};
    if (setrlimit(RLIMIT_NOFILE, &low) != 0) { return false; }
    int again = open("/dev/urandom", O_RDONLY | O_CLOEXEC);
    if (again >= 0) { close(again); }
    return again < 0;
}

static int request_without_fds(const char *method, const char *path, const char *body) {
    int fd = connect_tcp(TEST_PORT);
    if (fd < 0) { return -1; }
    char req[2048];
    snprintf(req, sizeof(req), "%s %s HTTP/1.1\r\nHost: x\r\nContent-Length: %zu\r\nConnection: close\r\n", method,
             path, strlen(body));
    if (send(fd, req, strlen(req), 0) <= 0) {
        close(fd);
        return -1;
    }
    struct timespec ts = {0, 100000000};
    nanosleep(&ts, NULL);
    if (!no_more_fds()) {
        setrlimit(RLIMIT_NOFILE, &g_saved_nofile);
        close(fd);
        return -1;
    }
    snprintf(req, sizeof(req), "\r\n%s", body);
    ssize_t sent = send(fd, req, strlen(req), 0);
    char resp[4096];
    ssize_t got = sent > 0 ? recv_response(fd, resp, sizeof(resp)) : -1;
    setrlimit(RLIMIT_NOFILE, &g_saved_nofile);
    close(fd);
    return got > 0 ? status_code_of(resp) : -1;
}

/* Catches: a new group or rule given the zero id when no random bytes can be read, or answered 400. */
TEST an_id_that_cannot_be_drawn_answers_500(void) {
    harness_t *h = harness_start();
    ASSERT(h != NULL);
    cJSON *out = NULL;
    ASSERT_EQ(200, do_request("POST", "/api/v1/groups", "{\"name\":\"g\",\"interface\":\"eth0\"}", &out));
    char path[96];
    snprintf(path, sizeof(path), "/api/v1/groups/%s/rules", jstr(out, "id"));
    char group_path[96];
    snprintf(group_path, sizeof(group_path), "/api/v1/groups/%s", jstr(out, "id"));
    cJSON_Delete(out);
    const char *rule = "{\"type\":\"domain\",\"rule\":\"a.example\",\"enable\":true}";
    ASSERT_EQm("POST group", 500, request_without_fds("POST", "/api/v1/groups", "{\"name\":\"h\",\"interface\":\"eth0\"}"));
    ASSERT_EQm("PUT groups", 500,
               request_without_fds("PUT", "/api/v1/groups", "{\"groups\":[{\"name\":\"h\",\"interface\":\"eth0\"}]}"));
    ASSERT_EQm("POST rule", 500, request_without_fds("POST", path, rule));
    ASSERT_EQm("PUT rules", 500, request_without_fds("PUT", path, "{\"rules\":[{\"type\":\"domain\",\"rule\":\"a.example\"}]}"));
    ASSERT_EQm("PUT group with a new rule", 500,
               request_without_fds("PUT", group_path, "{\"name\":\"g\",\"rules\":[{\"type\":\"domain\",\"rule\":\"b.example\"}]}"));
    ASSERT_EQ(200, do_request("GET", group_path, NULL, &out));
    ASSERT_EQ(0, cJSON_GetArraySize(cJSON_GetObjectItemCaseSensitive(out, "rules")));
    cJSON_Delete(out);
    ASSERT_EQ(200, do_request("GET", "/api/v1/groups", NULL, &out));
    ASSERT_EQ(1, cJSON_GetArraySize(cJSON_GetObjectItemCaseSensitive(out, "groups")));
    cJSON_Delete(out);
    harness_stop(h);
    PASS();
}

/* Catches: a ?save=true whose write failed answered 200, or the change it carried not applied. */
TEST a_save_that_cannot_be_written_answers_500(void) {
    harness_t *h = harness_start();
    ASSERT(h != NULL);
    h->ctx.config_path = "/nonexistent-firc-dir/firc.conf";
    cJSON *out = NULL;
    ASSERT_EQ(200, do_request("POST", "/api/v1/groups", "{\"name\":\"g\",\"interface\":\"eth0\"}", &out));
    char group[96], rules_base[96], rules[112];
    snprintf(group, sizeof(group), "/api/v1/groups/%s?save=true", jstr(out, "id"));
    snprintf(rules_base, sizeof(rules_base), "/api/v1/groups/%s/rules", jstr(out, "id"));
    snprintf(rules, sizeof(rules), "%s?save=true", rules_base);
    cJSON_Delete(out);
    const char *rule = "{\"type\":\"domain\",\"rule\":\"a.example\",\"enable\":true}";

    ASSERT_EQm("POST rule", 500, do_request("POST", rules, rule, &out));
    ASSERT(strstr(jstr(out, "error"), "not saved") != NULL);
    cJSON_Delete(out);
    ASSERT_EQ(200, do_request("GET", rules_base, NULL, &out));
    cJSON *list = cJSON_GetObjectItemCaseSensitive(out, "rules");
    ASSERTm("the rule is applied all the same", cJSON_GetArraySize(list) == 1);
    char one[160];
    snprintf(one, sizeof(one), "%s/%s?save=true", rules_base, jstr(cJSON_GetArrayItem(list, 0), "id"));
    cJSON_Delete(out);

    ASSERT_EQm("PUT rule", 500, do_request("PUT", one, rule, NULL));
    ASSERT_EQm("DELETE rule", 500, do_request("DELETE", one, NULL, NULL));
    ASSERT_EQm("PUT rules", 500, do_request("PUT", rules, "{\"rules\":[]}", NULL));
    ASSERT_EQm("PUT group", 500, do_request("PUT", group, "{\"name\":\"g2\",\"interface\":\"eth0\"}", NULL));
    ASSERT_EQm("POST group", 500,
               do_request("POST", "/api/v1/groups?save=true", "{\"name\":\"h\",\"interface\":\"eth0\"}", NULL));
    ASSERT_EQm("DELETE group", 500, do_request("DELETE", group, NULL, NULL));
    ASSERT_EQm("PUT groups", 500,
               do_request("PUT", "/api/v1/groups?save=true", "{\"groups\":[{\"name\":\"k\",\"interface\":\"eth0\"}]}", &out));
    cJSON_Delete(out);
    ASSERT_EQ(200, do_request("GET", "/api/v1/groups", NULL, &out));
    cJSON *groups = cJSON_GetObjectItemCaseSensitive(out, "groups");
    ASSERT_EQ(1, cJSON_GetArraySize(groups));
    ASSERT_STR_EQ("k", jstr(cJSON_GetArrayItem(groups, 0), "name"));
    cJSON_Delete(out);
    ASSERT_EQm("no save asked, nothing to fail", 200,
               do_request("PUT", "/api/v1/groups", "{\"groups\":[]}", NULL));
    harness_stop(h);
    PASS();
}

/* Stops a harness a failed assertion left running, or its port stays bound for later tests. */
static void stop_live_harness(void *ud) {
    (void)ud;
    if (live_harness != NULL) { harness_stop(live_harness); }
    tmpdirs_sweep();
}

TEST the_api_takes_and_answers_an_interface_list(void) {
    harness_t *h = harness_start();
    ASSERT(h != NULL);
    cJSON *out = NULL;
    ASSERT_EQ(200, do_request("POST", "/api/v1/groups", "{\"name\":\"g\",\"interface\":[\"nwg0\",\"nwg1\"]}", &out));
    cJSON *ifs = cJSON_GetObjectItemCaseSensitive(out, "interface");
    ASSERT(cJSON_IsArray(ifs));
    ASSERT_EQ(2, cJSON_GetArraySize(ifs));
    ASSERT_STR_EQ("nwg0", cJSON_GetArrayItem(ifs, 0)->valuestring);
    ASSERT_STR_EQ("nwg1", cJSON_GetArrayItem(ifs, 1)->valuestring);
    cJSON_Delete(out);
    ASSERT_EQ(200, do_request("POST", "/api/v1/groups", "{\"name\":\"h\",\"interface\":[\"nwg2\"]}", &out));
    ASSERT_STR_EQ("nwg2", jstr(out, "interface"));
    cJSON_Delete(out);
    harness_stop(h);
    PASS();
}

TEST the_api_refuses_a_bad_interface_list_naming_the_field(void) {
    harness_t *h = harness_start();
    ASSERT(h != NULL);
    static const char *const bodies[] = {
        "{\"name\":\"g\",\"interface\":[]}",
        "{\"name\":\"g\",\"interface\":[\"nwg0\",\"nwg0\"]}",
        "{\"name\":\"g\",\"interface\":[\"a0\",\"a1\",\"a2\",\"a3\",\"a4\"]}",
        "{\"name\":\"g\",\"interface\":[\"blackhole\",\"nwg0\"]}",
        "{\"name\":\"g\",\"interface\":[\"nwg0\",7]}",
    };
    for (size_t i = 0; i < sizeof(bodies) / sizeof(bodies[0]); i++) {
        cJSON *out = NULL;
        ASSERT_EQm(bodies[i], 400, do_request("POST", "/api/v1/groups", bodies[i], &out));
        ASSERT_STR_EQm(bodies[i], "interface", jstr(out, "field"));
        cJSON_Delete(out);
    }
    harness_stop(h);
    PASS();
}

/* Catches: block shown for a routing group, or a block group's answer not stored or not shown. */
TEST a_block_groups_answer_round_trips_and_is_shown(void) {
    harness_t *h = harness_start();
    ASSERT(h != NULL);
    cJSON *out = NULL;
    ASSERT_EQ(200, do_request("POST", "/api/v1/groups", "{\"name\":\"b\",\"interface\":\"block\",\"block\":\"nxdomain\"}", &out));
    char path[96];
    snprintf(path, sizeof(path), "/api/v1/groups/%s", jstr(out, "id"));
    cJSON_Delete(out);
    ASSERT_EQ(200, do_request("GET", path, NULL, &out));
    ASSERT_STR_EQ("nxdomain", jstr(out, "block"));
    cJSON_Delete(out);
    ASSERT_EQ(200, do_request("POST", "/api/v1/groups", "{\"name\":\"r\",\"interface\":\"nwg0\"}", &out));
    ASSERT(cJSON_GetObjectItemCaseSensitive(out, "block") == NULL);
    cJSON_Delete(out);
    harness_stop(h);
    PASS();
}

/* Catches: group_move_into leaving block out, so any other edit resets the answer. */
TEST an_update_keeps_the_answer(void) {
    harness_t *h = harness_start();
    ASSERT(h != NULL);
    cJSON *out = NULL;
    ASSERT_EQ(200, do_request("POST", "/api/v1/groups", "{\"name\":\"b\",\"interface\":\"block\",\"block\":\"nxdomain\"}", &out));
    char path[96];
    snprintf(path, sizeof(path), "/api/v1/groups/%s", jstr(out, "id"));
    cJSON_Delete(out);
    ASSERT_EQ(200, do_request("PUT", path, "{\"name\":\"renamed\",\"interface\":\"block\"}", &out));
    ASSERT_STR_EQ("nxdomain", jstr(out, "block"));
    cJSON_Delete(out);
    ASSERT_EQ(FIRC_BLOCK_NXDOMAIN, firc_ruleset_group(only_group(h))->block);
    ASSERT_EQ(200, do_request("PUT", path, "{\"name\":\"renamed\",\"interface\":\"block\",\"block\":\"null\"}", &out));
    ASSERT_STR_EQ("null", jstr(out, "block"));
    cJSON_Delete(out);
    ASSERT_EQ(FIRC_BLOCK_NULL, firc_ruleset_group(only_group(h))->block);
    harness_stop(h);
    PASS();
}

/* Catches: a stale block key on a group that routes failing the save, or being stored. */
TEST a_block_key_on_a_routing_group_is_ignored_by_the_api(void) {
    harness_t *h = harness_start();
    ASSERT(h != NULL);
    cJSON *out = NULL;
    ASSERT_EQ(200, do_request("POST", "/api/v1/groups", "{\"name\":\"g\",\"interface\":\"nwg0\"}", &out));
    char path[96];
    snprintf(path, sizeof(path), "/api/v1/groups/%s", jstr(out, "id"));
    cJSON_Delete(out);
    ASSERT_EQ(200, do_request("PUT", path, "{\"name\":\"g\",\"interface\":\"nwg0\",\"block\":\"refused\"}", &out));
    cJSON_Delete(out);
    ASSERT_EQ(200, do_request("GET", path, NULL, &out));
    ASSERT(cJSON_GetObjectItemCaseSensitive(out, "block") == NULL);
    cJSON_Delete(out);
    ASSERT_EQ(FIRC_BLOCK_NULL, firc_ruleset_group(only_group(h))->block);
    harness_stop(h);
    PASS();
}

/* Catches: a bad answer stored, or block allowed inside an interface list through the API. */
TEST the_api_refuses_a_bad_block_answer_and_block_in_a_list(void) {
    harness_t *h = harness_start();
    ASSERT(h != NULL);
    static const char *const bodies[] = {
        "{\"name\":\"g\",\"interface\":\"block\",\"block\":\"nxdomian\"}",
        "{\"name\":\"g\",\"interface\":\"block\",\"block\":7}",
        "{\"name\":\"g\",\"interface\":\"block\",\"block\":[\"nxdomain\"]}",
    };
    for (size_t i = 0; i < sizeof(bodies) / sizeof(bodies[0]); i++) {
        cJSON *out = NULL;
        ASSERT_EQm(bodies[i], 400, do_request("POST", "/api/v1/groups", bodies[i], &out));
        ASSERT_STR_EQm(bodies[i], "block", jstr(out, "field"));
        cJSON_Delete(out);
    }
    cJSON *out = NULL;
    ASSERT_EQ(400, do_request("POST", "/api/v1/groups", "{\"name\":\"g\",\"interface\":[\"block\",\"nwg0\"]}", &out));
    ASSERT_STR_EQ("interface", jstr(out, "field"));
    cJSON_Delete(out);
    harness_stop(h);
    PASS();
}

static firc_err_t g_move_up_answer;
static int g_move_up_calls;
static firc_id_t g_move_up_id;
static firc_err_t stub_move_up(void *ud, firc_id_t id) {
    (void)ud;
    g_move_up_id = id;
    g_move_up_calls++;
    return g_move_up_answer;
}
static bool stub_view(void *ud, const char *name, const char *url, firc_if_view_t *out) {
    (void)ud;
    (void)url;
    if (strcmp(name, "nwg4") == 0) {
        out->state = FIRC_IF_ALIVE;
        out->since_unix = 7;
        snprintf(out->error, sizeof(out->error), "junk");
        return false;
    }
    memset(out, 0, sizeof(*out));
    out->state = strcmp(name, "nwg1") == 0 ? FIRC_IF_DEAD : FIRC_IF_ALIVE;
    out->since_unix = 1790000000;
    snprintf(out->error, sizeof(out->error), "%s", strcmp(name, "nwg1") == 0 ? "timed out" : "");
    return true;
}

TEST a_list_group_answers_its_active_entry_and_entry_states(void) {
    harness_t *h = harness_start();
    ASSERT(h != NULL);
    firc_app_ifaces_t hooks = {.view = stub_view, .move_up = stub_move_up};
    firc_app_set_ifaces(h->app, &hooks);
    cJSON *out = NULL;
    ASSERT_EQ(200, do_request("POST", "/api/v1/groups", "{\"name\":\"g\",\"interface\":[\"nwg1\",\"nwg2\",\"nwg4\"]}", &out));
    ASSERT_STR_EQ("nwg1", jstr(out, "active"));
    cJSON *ifs = cJSON_GetObjectItemCaseSensitive(out, "interfaces");
    ASSERT_EQ(3, cJSON_GetArraySize(ifs));
    ASSERT_STR_EQ("nwg1", jstr(cJSON_GetArrayItem(ifs, 0), "name"));
    ASSERT_STR_EQ("dead", jstr(cJSON_GetArrayItem(ifs, 0), "state"));
    ASSERT_STR_EQ("timed out", jstr(cJSON_GetArrayItem(ifs, 0), "error"));
    ASSERT_EQ(1790000000.0, cJSON_GetObjectItemCaseSensitive(cJSON_GetArrayItem(ifs, 0), "since")->valuedouble);
    ASSERT_STR_EQ("nwg2", jstr(cJSON_GetArrayItem(ifs, 1), "name"));
    ASSERT_STR_EQ("alive", jstr(cJSON_GetArrayItem(ifs, 1), "state"));
    ASSERT_STR_EQ("", jstr(cJSON_GetArrayItem(ifs, 1), "error"));
    ASSERT_STR_EQ("nwg4", jstr(cJSON_GetArrayItem(ifs, 2), "name"));
    ASSERT_STR_EQ("unknown", jstr(cJSON_GetArrayItem(ifs, 2), "state"));
    ASSERT_STR_EQ("", jstr(cJSON_GetArrayItem(ifs, 2), "error"));
    ASSERT_EQ(0.0, cJSON_GetObjectItemCaseSensitive(cJSON_GetArrayItem(ifs, 2), "since")->valuedouble);
    cJSON_Delete(out);
    ASSERT_EQ(200, do_request("POST", "/api/v1/groups", "{\"name\":\"h\",\"interface\":\"nwg3\"}", &out));
    ASSERT_STR_EQ("nwg3", jstr(out, "active"));
    ASSERT_EQ(NULL, cJSON_GetObjectItemCaseSensitive(out, "interfaces"));
    cJSON_Delete(out);
    firc_app_set_ifaces(h->app, NULL);
    ASSERT_EQ(200, do_request("GET", "/api/v1/groups", NULL, &out));
    cJSON *arr = cJSON_GetObjectItemCaseSensitive(out, "groups");
    ifs = cJSON_GetObjectItemCaseSensitive(cJSON_GetArrayItem(arr, 0), "interfaces");
    ASSERT_EQ(3, cJSON_GetArraySize(ifs));
    ASSERT_STR_EQm("no watcher: every entry unknown", "unknown", jstr(cJSON_GetArrayItem(ifs, 0), "state"));
    cJSON_Delete(out);
    harness_stop(h);
    PASS();
}

static unsigned listed_links(const char *name) {
    if (strcmp(name, "up0") == 0) { return 7; }
    if (strcmp(name, "up1") == 0) { return 8; }
    return 0;
}

TEST a_group_answers_its_mark_and_a_disabled_one_none(void) {
    harness_t *h = harness_start_with_kernels(true);
    ASSERT(h != NULL);
    firc_rtnl_set_nametoindex_for_test(listed_links);
    cJSON *out = NULL;
    ASSERT_EQ(200, do_request("POST", "/api/v1/groups", "{\"name\":\"g\",\"interface\":\"up0\"}", &out));
    firc_id_t id;
    ASSERT_EQ(FIRC_OK, firc_id_parse(jstr(out, "id"), &id));
    cJSON_Delete(out);
    firc_ruleset_t *rs = firc_app_find_group_by_id(h->app, id);
    ASSERT(rs != NULL);
    uint32_t value = firc_ruleset_mark_field(rs);
    ASSERT(value != 0);
    uint32_t want = 0;
    ASSERT(firc_mark_for_field(value >> FIRC_MARK_GROUP_SHIFT, &want));
    ASSERT_EQ(200, do_request("GET", "/api/v1/groups", NULL, &out));
    cJSON *g = cJSON_GetArrayItem(cJSON_GetObjectItemCaseSensitive(out, "groups"), 0);
    cJSON *mark = cJSON_GetObjectItemCaseSensitive(g, "mark");
    ASSERT(cJSON_IsNumber(mark));
    ASSERT_EQ((double)want, mark->valuedouble);
    cJSON_Delete(out);
    ASSERT_EQ(200, do_request("POST", "/api/v1/groups", "{\"name\":\"off\",\"interface\":\"up1\",\"enable\":false}", &out));
    ASSERT_EQ(NULL, cJSON_GetObjectItemCaseSensitive(out, "mark"));
    cJSON_Delete(out);
    firc_rtnl_set_nametoindex_for_test(NULL);
    harness_stop(h);
    PASS();
}

TEST a_group_moved_to_its_second_entry_answers_it_as_active(void) {
    harness_t *h = harness_start_with_kernels(true);
    ASSERT(h != NULL);
    firc_rtnl_set_nametoindex_for_test(listed_links);
    cJSON *out = NULL;
    ASSERT_EQ(200, do_request("POST", "/api/v1/groups",
                              "{\"id\":\"0000ac03\",\"name\":\"g\",\"interface\":[\"up0\",\"up1\"]}", &out));
    ASSERT(jbool(out, "live"));
    ASSERT_STR_EQ("up0", jstr(out, "active"));
    cJSON_Delete(out);
    firc_id_t id;
    ASSERT_EQ(FIRC_OK, firc_id_parse("0000ac03", &id));
    ASSERT_EQ(FIRC_OK, firc_app_move_group(h->app, id, 1, false));
    ASSERT_EQ(200, do_request("GET", "/api/v1/groups/0000ac03", NULL, &out));
    firc_rtnl_set_nametoindex_for_test(NULL);
    ASSERT_STR_EQ("up1", jstr(out, "active"));
    cJSON_Delete(out);
    harness_stop(h);
    PASS();
}

static int move_up_status(const char *id, char *error, size_t cap) {
    char path[64];
    snprintf(path, sizeof(path), "/api/v1/groups/%s/move-up", id);
    cJSON *out = NULL;
    int status = do_request("POST", path, NULL, &out);
    const char *e = jstr(out, "error");
    snprintf(error, cap, "%s", e != NULL ? e : "");
    cJSON_Delete(out);
    return status;
}

static const char *g_view_url;
static bool check_view(void *ud, const char *name, const char *url, firc_if_view_t *out) {
    (void)ud;
    g_view_url = url;
    memset(out, 0, sizeof(*out));
    out->state = FIRC_IF_ALIVE;
    if (strcmp(name, "nwg1") == 0) { out->check = 1; return true; }
    if (strcmp(name, "nwg2") == 0) { out->check = 0; return true; }
    if (strcmp(name, "nwg3") == 0) { out->check = -1; return true; }
    out->check = -2;
    return true;
}

TEST group_json_entry_check_states(void) {
    harness_t *h = harness_start();
    ASSERT(h != NULL);
    firc_app_ifaces_t hooks = {.view = check_view, .move_up = stub_move_up};
    firc_app_set_ifaces(h->app, &hooks);
    cJSON *out = NULL;
    ASSERT_EQ(200, do_request("POST", "/api/v1/groups",
                              "{\"name\":\"g\",\"interface\":[\"nwg1\",\"nwg2\",\"nwg3\",\"nwg4\"],"
                              "\"check\":\"https://chatgpt.com/\"}", &out));
    ASSERT_STR_EQ("https://chatgpt.com/", g_view_url);
    cJSON *ifs = cJSON_GetObjectItemCaseSensitive(out, "interfaces");
    ASSERT_EQ(4, cJSON_GetArraySize(ifs));
    ASSERT_STR_EQ("opens", jstr(cJSON_GetArrayItem(ifs, 0), "check"));
    ASSERT_STR_EQ("blocked", jstr(cJSON_GetArrayItem(ifs, 1), "check"));
    ASSERT_STR_EQ("unknown", jstr(cJSON_GetArrayItem(ifs, 2), "check"));
    ASSERT_STR_EQ("unchecked", jstr(cJSON_GetArrayItem(ifs, 3), "check"));
    cJSON_Delete(out);
    ASSERT_EQ(200, do_request("POST", "/api/v1/groups", "{\"name\":\"p\",\"interface\":[\"nwg1\",\"nwg2\"]}", &out));
    ifs = cJSON_GetObjectItemCaseSensitive(out, "interfaces");
    ASSERT_EQ(2, cJSON_GetArraySize(ifs));
    ASSERT(cJSON_GetObjectItemCaseSensitive(cJSON_GetArrayItem(ifs, 0), "check") == NULL);
    ASSERT(g_view_url == NULL);
    cJSON_Delete(out);
    firc_app_set_ifaces(h->app, NULL);
    harness_stop(h);
    PASS();
}

TEST group_json_single_entry_with_check_has_interfaces(void) {
    harness_t *h = harness_start();
    ASSERT(h != NULL);
    firc_app_ifaces_t hooks = {.view = check_view, .move_up = stub_move_up};
    firc_app_set_ifaces(h->app, &hooks);
    cJSON *out = NULL;
    ASSERT_EQ(200, do_request("POST", "/api/v1/groups",
                              "{\"name\":\"g\",\"interface\":\"nwg2\",\"check\":\"https://chatgpt.com/\"}", &out));
    cJSON *ifs = cJSON_GetObjectItemCaseSensitive(out, "interfaces");
    ASSERT_EQ(1, cJSON_GetArraySize(ifs));
    ASSERT_STR_EQ("nwg2", jstr(cJSON_GetArrayItem(ifs, 0), "name"));
    ASSERT_STR_EQ("blocked", jstr(cJSON_GetArrayItem(ifs, 0), "check"));
    cJSON_Delete(out);
    ASSERT_EQ(200, do_request("POST", "/api/v1/groups", "{\"name\":\"h\",\"interface\":\"nwg2\"}", &out));
    ASSERT(cJSON_GetObjectItemCaseSensitive(out, "interfaces") == NULL);
    cJSON_Delete(out);
    firc_app_set_ifaces(h->app, NULL);
    harness_stop(h);
    PASS();
}

TEST group_json_check_without_watcher_is_unchecked(void) {
    harness_t *h = harness_start();
    ASSERT(h != NULL);
    cJSON *out = NULL;
    ASSERT_EQ(200, do_request("POST", "/api/v1/groups",
                              "{\"name\":\"g\",\"interface\":\"nwg2\",\"check\":\"https://chatgpt.com/\"}", &out));
    cJSON *ifs = cJSON_GetObjectItemCaseSensitive(out, "interfaces");
    ASSERT_EQ(1, cJSON_GetArraySize(ifs));
    ASSERT_STR_EQ("unchecked", jstr(cJSON_GetArrayItem(ifs, 0), "check"));
    ASSERT_STR_EQ("unknown", jstr(cJSON_GetArrayItem(ifs, 0), "state"));
    cJSON_Delete(out);
    harness_stop(h);
    PASS();
}

TEST move_up_asks_the_watcher_for_the_group_and_names_each_refusal(void) {
    harness_t *h = harness_start_with_kernels(true);
    ASSERT(h != NULL);
    firc_rtnl_set_nametoindex_for_test(listed_links);
    firc_app_ifaces_t hooks = {.view = stub_view, .move_up = stub_move_up};
    firc_app_set_ifaces(h->app, &hooks);
    cJSON *out = NULL;
    ASSERT_EQ(200, do_request("POST", "/api/v1/groups",
                              "{\"id\":\"0000ac01\",\"name\":\"g\",\"interface\":[\"up0\",\"up1\"]}", &out));
    ASSERT(jbool(out, "live"));
    cJSON_Delete(out);
    ASSERT_EQ(200, do_request("POST", "/api/v1/groups", "{\"id\":\"0000ac02\",\"name\":\"h\",\"interface\":\"up0\"}", &out));
    cJSON_Delete(out);
    ASSERT_EQ(200, do_request("POST", "/api/v1/groups",
                              "{\"id\":\"0000ac04\",\"name\":\"off\",\"interface\":[\"up0\",\"up1\"],\"enable\":false}",
                              &out));
    cJSON_Delete(out);
    firc_id_t want;
    ASSERT_EQ(FIRC_OK, firc_id_parse("0000ac01", &want));
    char error[128];

    g_move_up_calls = 0;
    memset(&g_move_up_id, 0, sizeof(g_move_up_id));
    g_move_up_answer = FIRC_OK;
    ASSERT_EQ(200, do_request("POST", "/api/v1/groups/0000ac01/move-up", NULL, &out));
    ASSERT_STR_EQ("0000ac01", jstr(out, "id"));
    cJSON_Delete(out);
    ASSERT_EQ(1, g_move_up_calls);
    ASSERTm("the watcher is asked to move this group", firc_id_equal(want, g_move_up_id));

    g_move_up_answer = FIRC_ERR_STATE;
    ASSERT_EQ(409, move_up_status("0000ac01", error, sizeof(error)));
    ASSERT_STR_EQ("up0 is not alive", error);
    g_move_up_answer = FIRC_ERR_AGAIN;
    ASSERT_EQ(409, move_up_status("0000ac01", error, sizeof(error)));
    ASSERT_STR_EQ("the group is not routed", error);
    g_move_up_answer = FIRC_ERR_NOENT;
    ASSERT_EQ(409, move_up_status("0000ac01", error, sizeof(error)));
    ASSERT_STR_EQ("no check runs for the group", error);
    g_move_up_answer = FIRC_ERR_NOMEM;
    ASSERT_EQ(500, move_up_status("0000ac01", error, sizeof(error)));

    g_move_up_calls = 0;
    g_move_up_answer = FIRC_OK;
    ASSERT_EQ(409, move_up_status("0000ac04", error, sizeof(error)));
    ASSERT_STR_EQ("the group is not routed", error);
    ASSERT_EQ(404, move_up_status("0000ac09", error, sizeof(error)));
    ASSERT_EQ(400, move_up_status("nothex!", error, sizeof(error)));
    ASSERT_EQ(400, move_up_status("0000ac02", error, sizeof(error)));
    ASSERT_STR_EQ("the group names one interface", error);
    ASSERT_EQm("a refused request never reaches the watcher", 0, g_move_up_calls);

    firc_app_set_ifaces(h->app, NULL);
    ASSERT_EQ(409, move_up_status("0000ac01", error, sizeof(error)));
    ASSERT_STR_EQ("no check runs for the group", error);
    firc_rtnl_set_nametoindex_for_test(NULL);
    harness_stop(h);
    PASS();
}

static int g_sync_calls;
static int g_sync_fails;

firc_err_t __real_firc_ruleset_sync(firc_ruleset_t *rs, bool *chain_changed);
firc_err_t __wrap_firc_ruleset_sync(firc_ruleset_t *rs, bool *chain_changed);
firc_err_t __wrap_firc_ruleset_sync(firc_ruleset_t *rs, bool *chain_changed) {
    g_sync_calls++;
    if (g_sync_fails > 0) {
        g_sync_fails--;
        if (chain_changed) { *chain_changed = false; }
        return FIRC_ERR_NOMEM;
    }
    return __real_firc_ruleset_sync(rs, chain_changed);
}

static bool name_matched(harness_t *h, const char *domain) {
    uint8_t name[FIRC_DNS_MAX_NAME + 1];
    size_t name_len = wire_name(domain, name, sizeof(name));
    uint8_t addr[4] = {93, 184, 216, 34};
    firc_dns_rr_t *rr = calloc(1, sizeof(*rr));
    memcpy(rr->name, name, name_len);
    rr->name_len = name_len;
    rr->rtype = FIRC_DNS_TYPE_A;
    rr->rclass = 1;
    rr->ttl = 60;
    rr->rdata = malloc(4);
    memcpy(rr->rdata, addr, 4);
    rr->rdata_len = 4;
    firc_dns_question_t q = {{0}, 0, 0, 0};
    memcpy(q.name, name, name_len);
    q.name_len = name_len;
    q.qtype = FIRC_DNS_TYPE_A;
    q.qclass = 1;
    firc_dns_msg_t msg = {0};
    msg.questions = &q;
    msg.n_questions = 1;
    msg.answers = rr;
    msg.n_answers = 1;
    (void)firc_dns_pipeline_handle_message(h->pipeline, &msg, 0, NULL, NULL);
    bool faked = msg.n_answers == 1 && memcmp(msg.answers[0].rdata, addr, 4) != 0;
    for (size_t i = 0; i < msg.n_answers; i++) { free(msg.answers[i].rdata); }
    free(msg.answers);
    return faked;
}

static firc_rule_t *made_rule(const char *type, const char *text) {
    firc_rule_t *r = firc_rule_new();
    if (r == NULL || firc_id_random(&r->id) != FIRC_OK || firc_rule_set_type(r, type) != FIRC_OK ||
        firc_strset(&r->rule, text) != FIRC_OK) {
        abort();
    }
    r->enable = true;
    return r;
}

static firc_ruleset_t *live_group_with(harness_t *h, const char *rules_json) {
    char body[512];
    snprintf(body, sizeof(body), "{\"name\":\"g\",\"interface\":\"lo\",\"rules\":%s}", rules_json);
    cJSON *out = NULL;
    if (do_request("POST", "/api/v1/groups", body, &out) != 200) { return NULL; }
    cJSON_Delete(out);
    firc_ruleset_t *rs = only_group(h);
    return rs != NULL && firc_ruleset_runtime_enabled(rs) ? rs : NULL;
}

static bool prefixes_are(firc_ruleset_t *rs, const char *want) {
    firc_nf_prefixes_t p = {0};
    if (firc_ruleset_prefixes(rs, &p) != FIRC_OK) { return false; }
    char got[256] = "";
    for (size_t i = 0; i < p.n; i++) {
        char a[INET6_ADDRSTRLEN];
        inet_ntop(p.v[i].family == 4 ? AF_INET : AF_INET6, p.v[i].addr, a, sizeof(a));
        size_t len = strlen(got);
        snprintf(got + len, sizeof(got) - len, "%s%s/%u", len ? " " : "", a, p.v[i].cidr);
    }
    free(p.v);
    return strcmp(got, want) == 0;
}

static bool file_exists(const char *path) { return access(path, F_OK) == 0; }

/* catches: a failed sync leaving the new rules in the group, in the link or in DNS, or saving them */
TEST a_failed_sync_puts_the_old_rules_back_everywhere(void) {
    harness_t *h = harness_start_with_kernels(true);
    ASSERT(h != NULL);
    firc_ruleset_t *rs = live_group_with(h, "[{\"type\":\"subnet\",\"rule\":\"10.1.0.0/16\",\"enable\":true},"
                                            "{\"type\":\"domain\",\"rule\":\"old.example\",\"enable\":true}]");
    ASSERT(rs != NULL);
    ASSERT(prefixes_are(rs, "10.1.0.0/16"));
    firc_group_t *g = firc_ruleset_group_mut(rs);
    firc_rule_t *old0 = g->rules[0], *old1 = g->rules[1];
    firc_rule_t **old_array = g->rules;
    firc_group_t next = {0};
    ASSERT_EQ(FIRC_OK, firc_group_add_rule(&next, old1));
    ASSERT_EQ(FIRC_OK, firc_group_add_rule(&next, made_rule("subnet", "10.2.0.0/16")));
    ASSERT_EQ(FIRC_OK, firc_group_add_rule(&next, made_rule("domain", "new.example")));
    char dir[] = "/tmp/firc-hr-XXXXXX";
    ASSERT(tmpdirs_make(dir) != NULL);
    char conf[64], yaml[80];
    snprintf(conf, sizeof(conf), "%s/firc.conf", dir);
    snprintf(yaml, sizeof(yaml), "%s/groups.yaml", dir);
    g_sync_calls = 0;
    g_sync_fails = 1;
    bool unsaved = true;
    ASSERT_EQ(FIRC_ERR_NOMEM, firc_app_set_hand_rules(h->app, rs, &next, conf, &unsaved));
    ASSERT_EQ(2, g_sync_calls);
    ASSERT_FALSE(unsaved);
    ASSERT(g->rules == old_array && g->n_rules == 2 && g->rules[0] == old0 && g->rules[1] == old1);
    ASSERT(prefixes_are(rs, "10.1.0.0/16"));
    ASSERT(name_matched(h, "old.example"));
    ASSERT_FALSE(name_matched(h, "new.example"));
    ASSERT_FALSE(file_exists(yaml));
    harness_stop(h);
    PASS();
}

/* catches: a good sync not taking the new rules everywhere, the old rules kept, or no save */
TEST a_good_sync_takes_the_new_rules_and_saves(void) {
    harness_t *h = harness_start_with_kernels(true);
    ASSERT(h != NULL);
    firc_ruleset_t *rs = live_group_with(h, "[{\"type\":\"subnet\",\"rule\":\"10.1.0.0/16\",\"enable\":true},"
                                            "{\"type\":\"domain\",\"rule\":\"old.example\",\"enable\":true}]");
    ASSERT(rs != NULL);
    firc_group_t *g = firc_ruleset_group_mut(rs);
    firc_rule_t *kept = g->rules[1];
    firc_rule_t *added = made_rule("domain", "new.example");
    firc_group_t next = {0};
    ASSERT_EQ(FIRC_OK, firc_group_add_rule(&next, kept));
    ASSERT_EQ(FIRC_OK, firc_group_add_rule(&next, added));
    char dir[] = "/tmp/firc-hr-XXXXXX";
    ASSERT(tmpdirs_make(dir) != NULL);
    char conf[64], yaml[80];
    snprintf(conf, sizeof(conf), "%s/firc.conf", dir);
    snprintf(yaml, sizeof(yaml), "%s/groups.yaml", dir);
    g_sync_calls = 0;
    bool unsaved = true;
    ASSERT_EQ(FIRC_OK, firc_app_set_hand_rules(h->app, rs, &next, conf, &unsaved));
    ASSERT_EQ(1, g_sync_calls);
    ASSERT_FALSE(unsaved);
    ASSERT(g->n_rules == 2 && g->rules[0] == kept && g->rules[1] == added);
    ASSERT(prefixes_are(rs, ""));
    ASSERT(name_matched(h, "new.example"));
    ASSERT(name_matched(h, "old.example"));
    ASSERT(file_exists(yaml));
    harness_stop(h);
    PASS();
}

/* catches: a rule listed twice taken in, which frees it twice later */
TEST a_rule_listed_twice_is_refused_with_nothing_changed(void) {
    harness_t *h = harness_start_with_kernels(true);
    ASSERT(h != NULL);
    firc_ruleset_t *rs = live_group_with(h, "[{\"type\":\"domain\",\"rule\":\"old.example\",\"enable\":true}]");
    ASSERT(rs != NULL);
    firc_group_t *g = firc_ruleset_group_mut(rs);
    firc_rule_t **old_array = g->rules;
    firc_rule_t *twice = made_rule("domain", "twice.example");
    firc_group_t next = {0};
    ASSERT_EQ(FIRC_OK, firc_group_add_rule(&next, g->rules[0]));
    ASSERT_EQ(FIRC_OK, firc_group_add_rule(&next, twice));
    ASSERT_EQ(FIRC_OK, firc_group_add_rule(&next, twice));
    g_sync_calls = 0;
    bool unsaved = true;
    ASSERT_EQ(FIRC_ERR_INVAL, firc_app_set_hand_rules(h->app, rs, &next, NULL, &unsaved));
    ASSERT_EQ(0, g_sync_calls);
    ASSERT_FALSE(unsaved);
    ASSERT(g->rules == old_array && g->n_rules == 1);
    ASSERT_FALSE(name_matched(h, "twice.example"));
    harness_stop(h);
    PASS();
}

/* catches: a rule route answering 200, or keeping its change, after a failed sync */
TEST every_rule_route_rolls_back_on_a_failed_sync(void) {
    harness_t *h = harness_start_with_kernels(true);
    ASSERT(h != NULL);
    firc_ruleset_t *rs = live_group_with(h, "[{\"type\":\"domain\",\"rule\":\"old.example\",\"enable\":true}]");
    ASSERT(rs != NULL);
    char id[FIRC_ID_STR_LEN], rid[FIRC_ID_STR_LEN];
    firc_id_format(firc_ruleset_group(rs)->id, id);
    firc_id_format(firc_ruleset_group(rs)->rules[0]->id, rid);
    char rules[96], one[128];
    snprintf(rules, sizeof(rules), "/api/v1/groups/%s/rules", id);
    snprintf(one, sizeof(one), "%s/%s", rules, rid);
    const char *rule = "{\"type\":\"domain\",\"rule\":\"new.example\",\"enable\":true}";
    struct {
        const char *method, *path, *body;
    } calls[] = {
        {"POST", rules, rule},
        {"PUT", rules, "{\"rules\":[{\"type\":\"domain\",\"rule\":\"new.example\",\"enable\":true}]}"},
        {"PUT", one, rule},
        {"DELETE", one, NULL},
    };
    for (size_t i = 0; i < sizeof calls / sizeof calls[0]; i++) {
        cJSON *out = NULL;
        g_sync_fails = 2;
        ASSERT_EQm(calls[i].method, 500, do_request(calls[i].method, calls[i].path, calls[i].body, &out));
        cJSON_Delete(out);
        g_sync_fails = 0;
        ASSERT_EQ(200, do_request("GET", rules, NULL, &out));
        cJSON *list = cJSON_GetObjectItemCaseSensitive(out, "rules");
        ASSERT_EQm(calls[i].method, 1, cJSON_GetArraySize(list));
        ASSERT_STR_EQ("old.example", jstr(cJSON_GetArrayItem(list, 0), "rule"));
        cJSON_Delete(out);
    }
    harness_stop(h);
    PASS();
}

TEST a_failed_resync_gives_a_list_its_old_rules_back(void) {
    harness_t *h = harness_start_with_kernels(true);
    ASSERT(h != NULL);
    firc_ruleset_t *rs = live_group_with(h, "[]");
    ASSERT(rs != NULL);
    firc_group_t *g = firc_ruleset_group_mut(rs);
    firc_group_list_t *l = test_group_add_list_at(g, "http://127.0.0.1:1/l");
    ASSERT(l != NULL);
    firc_id_t rid;
    ASSERT_EQ(FIRC_OK, firc_id_random(&rid));
    ASSERT_EQ(FIRC_OK, firc_sub_rules_push(&l->rules, "old.example", "namespace", true, rid));
    l->has_body_hash = true;
    l->last_check = 500;
    l->last_update = 500;
    l->sync_seq = 9;

    firc_sub_event_t *ev = calloc(1, sizeof(*ev));
    ASSERT(ev != NULL);
    ev->kind = FIRC_SUB_EV_RESULT;
    ev->result = FIRC_SUB_RESULT_PARSED;
    ev->group_id = g->id;
    ev->list_id = l->id;
    ev->seq = 9;
    firc_sub_rules_init(&ev->rules);
    ASSERT_EQ(FIRC_OK, firc_id_random(&rid));
    ASSERT_EQ(FIRC_OK, firc_sub_rules_push(&ev->rules, "new.example", "namespace", true, rid));

    g_sync_fails = 1;
    firc_app_on_sync_event(h->app, ev, 1000);
    g_sync_fails = 0;
    ASSERT_STR_EQ(firc_err_str(FIRC_ERR_NOMEM), l->sync_error);
    ASSERT_EQ_FMT((size_t)1, l->rules.n, "%zu");
    ASSERT_STR_EQ("old.example", firc_sub_rules_text(&l->rules, 0));
    ASSERT_EQ_FMT(500u, (unsigned)l->last_update, "%u");
    ASSERT_EQ_FMT(500u, (unsigned)l->last_check, "%u");
    ASSERT_EQ(FIRC_SUB_SYNC_ERROR, l->sync_state);
    harness_stop(h);
    PASS();
}

/* catches: a rule write without ?save touching groups.yaml */
TEST a_rule_write_without_save_leaves_the_file_alone(void) {
    harness_t *h = harness_start();
    ASSERT(h != NULL);
    h->ctx.config_path = "/nonexistent-firc-dir/firc.conf";
    cJSON *out = NULL;
    ASSERT_EQ(200, do_request("POST", "/api/v1/groups", "{\"name\":\"g\",\"interface\":\"eth0\"}", &out));
    char rules[96];
    snprintf(rules, sizeof(rules), "/api/v1/groups/%s/rules", jstr(out, "id"));
    cJSON_Delete(out);
    ASSERT_EQ(200, do_request("POST", rules, "{\"type\":\"domain\",\"rule\":\"a.example\",\"enable\":true}", &out));
    cJSON_Delete(out);
    harness_stop(h);
    PASS();
}

TEST cloudflare_is_stored_shown_and_kept_by_a_put_without_the_key(void) {
    harness_t *h = harness_start();
    ASSERT(h != NULL);
    cJSON *out = NULL;
    ASSERT_EQ(200, do_request("POST", "/api/v1/groups", "{\"name\":\"g\",\"interface\":\"nwg0\"}", &out));
    ASSERT(cJSON_IsFalse(cJSON_GetObjectItemCaseSensitive(out, "cloudflare")));
    char path[96];
    snprintf(path, sizeof(path), "/api/v1/groups/%s", jstr(out, "id"));
    cJSON_Delete(out);
    ASSERT_EQ(200, do_request("PUT", path, "{\"name\":\"g\",\"interface\":\"nwg0\",\"cloudflare\":true}", &out));
    cJSON_Delete(out);
    ASSERT_EQ(200, do_request("GET", path, NULL, &out));
    ASSERT(cJSON_IsTrue(cJSON_GetObjectItemCaseSensitive(out, "cloudflare")));
    cJSON_Delete(out);
    ASSERT(firc_ruleset_group(only_group(h))->cloudflare);
    ASSERT_EQ(200, do_request("PUT", path, "{\"name\":\"renamed\",\"interface\":\"nwg0\"}", &out));
    ASSERT(cJSON_IsTrue(cJSON_GetObjectItemCaseSensitive(out, "cloudflare")));
    cJSON_Delete(out);
    ASSERT(firc_ruleset_group(only_group(h))->cloudflare);
    ASSERT_EQ(200, do_request("PUT", path, "{\"name\":\"renamed\",\"interface\":\"nwg0\",\"cloudflare\":false}", &out));
    ASSERT(cJSON_IsFalse(cJSON_GetObjectItemCaseSensitive(out, "cloudflare")));
    cJSON_Delete(out);
    ASSERT_FALSE(firc_ruleset_group(only_group(h))->cloudflare);
    harness_stop(h);
    PASS();
}

TEST cloudflare_of_the_wrong_type_is_a_400(void) {
    harness_t *h = harness_start();
    ASSERT(h != NULL);
    cJSON *out = NULL;
    ASSERT_EQ(400, do_request("POST", "/api/v1/groups", "{\"name\":\"g\",\"interface\":\"nwg0\",\"cloudflare\":\"yes\"}", &out));
    cJSON_Delete(out);
    harness_stop(h);
    PASS();
}

TEST cloudflare_on_a_block_group_is_a_400_naming_block(void) {
    harness_t *h = harness_start();
    ASSERT(h != NULL);
    cJSON *out = NULL;
    ASSERT_EQ(400, do_request("POST", "/api/v1/groups", "{\"name\":\"b\",\"interface\":\"block\",\"cloudflare\":true}", &out));
    ASSERT_STR_EQ("cloudflare", jstr(out, "field"));
    cJSON_Delete(out);
    ASSERT_EQ(200, do_request("POST", "/api/v1/groups", "{\"name\":\"b\",\"interface\":\"block\",\"cloudflare\":false}", &out));
    cJSON_Delete(out);
    harness_stop(h);
    PASS();
}

static bool has_icon(cJSON *o, const char *want) {
    const char *got = jstr(o, "icon");
    return want == NULL ? cJSON_GetObjectItemCaseSensitive(o, "icon") == NULL : got != NULL && strcmp(got, want) == 0;
}

TEST a_groups_icon_is_stored_kept_and_cleared_by_the_api(void) {
    harness_t *h = harness_start();
    ASSERT(h != NULL);
    cJSON *out = NULL;
    ASSERT_EQ(200, do_request("POST", "/api/v1/groups", "{\"name\":\"plain\",\"interface\":\"nwg0\"}", &out));
    ASSERTm("a new group has no icon and no key", has_icon(out, NULL));
    cJSON_Delete(out);
    ASSERT_EQ(200, do_request("POST", "/api/v1/groups", "{\"name\":\"g\",\"interface\":\"nwg0\",\"icon\":\"YouTube\"}",
                              &out));
    ASSERT(has_icon(out, "YouTube"));
    char path[96];
    snprintf(path, sizeof(path), "/api/v1/groups/%s", jstr(out, "id"));
    cJSON_Delete(out);
    ASSERT_EQ(200, do_request("PUT", path, "{\"name\":\"renamed\",\"interface\":\"nwg0\"}", &out));
    ASSERTm("a PUT without the key keeps it", has_icon(out, "YouTube"));
    cJSON_Delete(out);
    static const char *const bad[] = {"\"../x\"", "\"a b\"", "5", "true", "[\"YouTube\"]",
                                      "\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\""};
    for (size_t i = 0; i < sizeof(bad) / sizeof(bad[0]); i++) {
        char body[192];
        snprintf(body, sizeof(body), "{\"name\":\"renamed\",\"interface\":\"nwg0\",\"icon\":%s}", bad[i]);
        ASSERT_EQm(bad[i], 400, do_request("PUT", path, body, &out));
        ASSERT_STR_EQm(bad[i], "icon", jstr(out, "field"));
        cJSON_Delete(out);
    }
    ASSERT_EQ(200, do_request("GET", path, NULL, &out));
    ASSERTm("a refused PUT left it", has_icon(out, "YouTube"));
    cJSON_Delete(out);
    ASSERT_EQ(200, do_request("PUT", path, "{\"name\":\"renamed\",\"interface\":\"nwg0\",\"icon\":\"\"}", &out));
    ASSERT(has_icon(out, NULL));
    cJSON_Delete(out);
    ASSERT_EQ(200, do_request("PUT", path, "{\"name\":\"renamed\",\"interface\":\"nwg0\",\"icon\":\"Netflix\"}", &out));
    cJSON_Delete(out);
    ASSERT_EQ(200, do_request("PUT", path, "{\"name\":\"renamed\",\"interface\":\"nwg0\",\"icon\":null}", &out));
    ASSERT(has_icon(out, NULL));
    cJSON_Delete(out);
    ASSERT_EQ(200, do_request("PUT", "/api/v1/groups", "{\"groups\":[{\"name\":\"k\",\"interface\":\"nwg0\","
                                                       "\"icon\":\"Telegram\"}]}", &out));
    cJSON *group = cJSON_GetArrayItem(cJSON_GetObjectItemCaseSensitive(out, "groups"), 0);
    ASSERT(has_icon(group, "Telegram"));
    char id[9];
    snprintf(id, sizeof(id), "%s", jstr(group, "id"));
    cJSON_Delete(out);

    char body[192];
    snprintf(body, sizeof(body),
             "{\"groups\":[{\"id\":\"%s\",\"name\":\"keep\",\"interface\":\"nwg0\"}]}", id);
    ASSERT_EQ(200, do_request("PUT", "/api/v1/groups", body, &out));
    group = cJSON_GetArrayItem(cJSON_GetObjectItemCaseSensitive(out, "groups"), 0);
    ASSERTm("a full PUT without the key keeps the icon", has_icon(group, "Telegram"));
    cJSON_Delete(out);

    snprintf(body, sizeof(body),
             "{\"groups\":[{\"id\":\"%s\",\"name\":\"clear\",\"interface\":\"nwg0\",\"icon\":null}]}", id);
    ASSERT_EQ(200, do_request("PUT", "/api/v1/groups", body, &out));
    group = cJSON_GetArrayItem(cJSON_GetObjectItemCaseSensitive(out, "groups"), 0);
    ASSERT_STR_EQ("clear", jstr(group, "name"));
    ASSERT(has_icon(group, NULL));
    cJSON_Delete(out);
    harness_stop(h);
    PASS();
}

TEST put_group_check_invalid(void) {
    harness_t *h = harness_start();
    ASSERT(h != NULL);
    cJSON *out = NULL;
    ASSERT_EQ(200, do_request("POST", "/api/v1/groups",
                              "{\"name\":\"g\",\"interface\":\"nwg0\",\"check\":\"https://chatgpt.com/\"}", &out));
    ASSERT_STR_EQ("https://chatgpt.com/", jstr(out, "check"));
    char path[96];
    snprintf(path, sizeof(path), "/api/v1/groups/%s", jstr(out, "id"));
    cJSON_Delete(out);
    static const char *const bad[] = {"\"ftp://x\"", "\"nope\"", "5", "true", "[\"https://a.test/\"]"};
    for (size_t i = 0; i < sizeof(bad) / sizeof(bad[0]); i++) {
        char body[192];
        snprintf(body, sizeof(body), "{\"name\":\"g\",\"interface\":\"nwg0\",\"check\":%s}", bad[i]);
        ASSERT_EQm(bad[i], 400, do_request("PUT", path, body, &out));
        ASSERT_STR_EQm(bad[i], "check", jstr(out, "field"));
        ASSERT_STR_EQm(bad[i], "check is not an http(s) URL", jstr(out, "error"));
        cJSON_Delete(out);
    }
    ASSERT_EQ(200, do_request("GET", path, NULL, &out));
    ASSERT_STR_EQ("https://chatgpt.com/", jstr(out, "check"));
    cJSON_Delete(out);
    harness_stop(h);
    PASS();
}

TEST put_group_check_absent_keeps(void) {
    harness_t *h = harness_start();
    ASSERT(h != NULL);
    cJSON *out = NULL;
    ASSERT_EQ(200, do_request("POST", "/api/v1/groups",
                              "{\"name\":\"g\",\"interface\":\"nwg0\",\"check\":\"https://chatgpt.com/\"}", &out));
    char path[96];
    snprintf(path, sizeof(path), "/api/v1/groups/%s", jstr(out, "id"));
    cJSON_Delete(out);
    ASSERT_EQ(200, do_request("PUT", path, "{\"name\":\"g2\",\"interface\":\"nwg0\"}", &out));
    ASSERT_STR_EQ("https://chatgpt.com/", jstr(out, "check"));
    cJSON_Delete(out);
    ASSERT_EQ(200, do_request("PUT", path, "{\"name\":\"g2\",\"interface\":\"nwg0\",\"check\":\"\"}", &out));
    ASSERT(cJSON_GetObjectItemCaseSensitive(out, "check") == NULL);
    cJSON_Delete(out);
    ASSERT_EQ(200, do_request("PUT", path, "{\"name\":\"g2\",\"interface\":\"nwg0\",\"check\":\"https://chatgpt.com/\"}", &out));
    ASSERT_STR_EQ("https://chatgpt.com/", jstr(out, "check"));
    cJSON_Delete(out);
    ASSERT_EQ(200, do_request("PUT", path, "{\"name\":\"g2\",\"interface\":\"nwg0\",\"check\":null}", &out));
    ASSERT(cJSON_GetObjectItemCaseSensitive(out, "check") == NULL);
    cJSON_Delete(out);
    ASSERT_EQ(200, do_request("GET", path, NULL, &out));
    ASSERT(cJSON_GetObjectItemCaseSensitive(out, "check") == NULL);
    cJSON_Delete(out);
    harness_stop(h);
    PASS();
}

TEST the_icon_route_sets_and_clears_it_without_touching_the_kernel(void) {
    harness_t *h = harness_start_with_kernels(true);
    ASSERT(h != NULL);
    cJSON *out = NULL;
    ASSERT_EQ(200, do_request("POST", "/api/v1/groups", "{\"name\":\"g\",\"interface\":\"lo\"}", &out));
    char path[96], icon[112];
    snprintf(path, sizeof(path), "/api/v1/groups/%s", jstr(out, "id"));
    snprintf(icon, sizeof(icon), "%s/icon", path);
    cJSON_Delete(out);
    uint32_t mark = installed_group_mark(h);
    ASSERTm("the group got a mark", mark != 0);
    const uint8_t src[4] = {192, 168, 1, 10}, dst[4] = {198, 18, 0, 5}, reply[4] = {198, 18, 0, 5};
    fake_ct_add(h->ctk, AF_INET, src, dst, reply, mark | FIRC_MARK_HANDLED);
    size_t msgs = fake_rtnl_messages(h->kernel, NULL, 0);

    ASSERT_EQ(200, do_request("PUT", icon, "{\"icon\":\"blackmatrix7.qure!color!YouTube\"}", &out));
    ASSERT(has_icon(out, "blackmatrix7.qure!color!YouTube"));
    ASSERT_STR_EQ("g", jstr(out, "name"));
    cJSON_Delete(out);
    ASSERT_STR_EQ("blackmatrix7.qure!color!YouTube", firc_ruleset_group(only_group(h))->icon);
    ASSERT_EQ(200, do_request("PUT", icon, "{\"icon\":null}", &out));
    ASSERT(has_icon(out, NULL));
    cJSON_Delete(out);
    ASSERT_EQ(200, do_request("PUT", icon, "{\"icon\":\"Netflix\"}", &out));
    cJSON_Delete(out);
    ASSERT_EQ(200, do_request("PUT", icon, "{\"icon\":\"\"}", &out));
    ASSERT(has_icon(out, NULL));
    cJSON_Delete(out);
    ASSERT(firc_ruleset_group(only_group(h))->icon == NULL);

    static const char *const bad[] = {"{}", "{\"icon\":5}", "{\"icon\":\"a/b\"}", "[]"};
    for (size_t i = 0; i < sizeof(bad) / sizeof(bad[0]); i++) {
        ASSERT_EQm(bad[i], 400, do_request("PUT", icon, bad[i], &out));
        cJSON_Delete(out);
    }
    ASSERT_EQ(400, do_request("PUT", icon, NULL, &out));
    cJSON_Delete(out);
    ASSERT_EQ(404, do_request("PUT", "/api/v1/groups/0badc0de/icon", "{\"icon\":\"blackmatrix7.qure!color!YouTube\"}", &out));
    cJSON_Delete(out);

    ASSERT_EQ_FMTm("the kernel was told nothing", msgs, fake_rtnl_messages(h->kernel, NULL, 0), "%zu");
    ASSERT_EQ_FMTm("no flow dropped", (size_t)0, fake_ct_deletes(h->ctk), "%zu");
    ASSERT_EQ_FMT(mark, installed_group_mark(h), "%u");
    ASSERT(firc_ruleset_routed(only_group(h)));
    ASSERT_EQ(200, do_request("PUT", path, "{\"name\":\"g\",\"interface\":\"lo\",\"icon\":\"blackmatrix7.qure!color!YouTube\"}", &out));
    cJSON_Delete(out);
    ASSERTm("a full PUT tells the kernel", fake_rtnl_messages(h->kernel, NULL, 0) > msgs);
    harness_stop(h);
    PASS();
}

TEST the_icon_route_saves_when_asked(void) {
    harness_t *h = harness_start();
    ASSERT(h != NULL);
    char dir[] = "/tmp/firc-icon-XXXXXX";
    ASSERT(tmpdirs_make(dir) != NULL);
    char conf[64], yaml[80];
    snprintf(conf, sizeof(conf), "%s/firc.conf", dir);
    snprintf(yaml, sizeof(yaml), "%s/groups.yaml", dir);
    h->ctx.config_path = conf;
    cJSON *out = NULL;
    ASSERT_EQ(200, do_request("POST", "/api/v1/groups", "{\"name\":\"g\",\"interface\":\"nwg0\"}", &out));
    char icon[112];
    snprintf(icon, sizeof(icon), "/api/v1/groups/%s/icon?save=true", jstr(out, "id"));
    cJSON_Delete(out);
    ASSERT_EQ(200, do_request("PUT", icon, "{\"icon\":\"YouTube\"}", &out));
    cJSON_Delete(out);
    FILE *f = fopen(yaml, "r");
    ASSERT(f != NULL);
    char buf[4096];
    size_t n = fread(buf, 1, sizeof(buf) - 1, f);
    buf[n] = '\0';
    fclose(f);
    ASSERTm(buf, strstr(buf, "icon: YouTube\n") != NULL);
    ASSERT_EQ(200, do_request("PUT", icon, "{\"icon\":null}", &out));
    cJSON_Delete(out);
    f = fopen(yaml, "r");
    ASSERT(f != NULL);
    n = fread(buf, 1, sizeof(buf) - 1, f);
    buf[n] = '\0';
    fclose(f);
    ASSERTm(buf, strstr(buf, "icon:") == NULL);
    h->ctx.config_path = NULL;
    harness_stop(h);
    PASS();
}

GREATEST_MAIN_DEFS();

int main(int argc, char **argv) {
    GREATEST_MAIN_BEGIN();
    GREATEST_SET_TEARDOWN_CB(stop_live_harness, NULL);
    RUN_TEST(get_groups_starts_empty);
    RUN_TEST(fetch_via_round_trips_through_group_crud);
    RUN_TEST(a_list_without_fetch_via_is_refused);
    RUN_TEST(a_list_through_an_unknown_tunnel_is_refused);
    RUN_TEST(a_put_of_one_group_through_an_unknown_tunnel_is_refused_naming_the_live_group);
    RUN_TEST(a_list_through_a_tunnel_device_is_refused);
    RUN_TEST(changing_fetch_via_refetches_the_list);
    RUN_TEST(a_put_without_lists_keeps_each_lists_route);
    RUN_TEST(fetch_via_group_is_refused_on_a_block_dns_or_hosts_group);
    RUN_TEST(a_move_to_block_keeping_a_group_list_is_refused);
    RUN_TEST(the_api_takes_and_answers_an_interface_list);
    RUN_TEST(a_put_moves_a_live_group_between_list_lengths_both_ways);
    RUN_TEST(the_api_refuses_a_bad_interface_list_naming_the_field);
    RUN_TEST(a_block_groups_answer_round_trips_and_is_shown);
    RUN_TEST(an_update_keeps_the_answer);
    RUN_TEST(a_block_key_on_a_routing_group_is_ignored_by_the_api);
    RUN_TEST(cloudflare_is_stored_shown_and_kept_by_a_put_without_the_key);
    RUN_TEST(cloudflare_of_the_wrong_type_is_a_400);
    RUN_TEST(cloudflare_on_a_block_group_is_a_400_naming_block);
    RUN_TEST(a_groups_icon_is_stored_kept_and_cleared_by_the_api);
    RUN_TEST(put_group_check_invalid);
    RUN_TEST(put_group_check_absent_keeps);
    RUN_TEST(the_icon_route_sets_and_clears_it_without_touching_the_kernel);
    RUN_TEST(the_icon_route_saves_when_asked);
    RUN_TEST(the_api_refuses_a_bad_block_answer_and_block_in_a_list);
    RUN_TEST(a_list_group_answers_its_active_entry_and_entry_states);
    RUN_TEST(group_json_entry_check_states);
    RUN_TEST(group_json_single_entry_with_check_has_interfaces);
    RUN_TEST(group_json_check_without_watcher_is_unchecked);
    RUN_TEST(a_group_answers_its_mark_and_a_disabled_one_none);
    RUN_TEST(a_group_moved_to_its_second_entry_answers_it_as_active);
    RUN_TEST(move_up_asks_the_watcher_for_the_group_and_names_each_refusal);
    RUN_TEST(create_group_defaults_enable);
    RUN_TEST(get_group_unknown_and_invalid_id);
    RUN_TEST(put_group_updates_fields_and_keeps_rules_when_absent);
    RUN_TEST(a_groups_device_selector_round_trips_through_the_api);
    RUN_TEST(a_put_replaces_keeps_or_clears_the_selector);
    RUN_TEST(the_api_stores_and_answers_a_mac_entry_canonical);
    RUN_TEST(a_bad_device_entry_is_refused_naming_the_field_and_the_group);
    RUN_TEST(a_refused_put_leaves_the_group_in_the_kernel);
    RUN_TEST(a_rule_the_daemon_cannot_use_is_refused);
    RUN_TEST(proto_and_ports_are_kept_or_refused);
    RUN_TEST(a_rules_comment_round_trips_through_the_api);
    RUN_TEST(request_autolist_field_is_ignored);
    RUN_TEST(put_rule_switch_off_drops_marker);
    RUN_TEST(put_rule_same_keeps_marker);
    RUN_TEST(put_rules_edit_pattern_drops_marker);
    RUN_TEST(put_group_untouched_rules_keep_markers);
    RUN_TEST(put_groups_switch_drops_marker);
    RUN_TEST(put_routes_carry_the_by_domain_flag);
    RUN_TEST(a_comment_with_a_newline_or_257_bytes_is_400);
    RUN_TEST(a_comment_of_exactly_256_bytes_is_kept);
    RUN_TEST(an_unusable_rule_names_the_group_and_the_rule);
    RUN_TEST(an_unusable_rule_on_the_rule_endpoint_names_the_rule);
    RUN_TEST(an_empty_pattern_is_named_by_its_position);
    RUN_TEST(the_bulk_rules_put_names_the_group_and_the_rule);
    RUN_TEST(replacing_one_rule_with_an_unusable_one_names_it);
    RUN_TEST(a_put_that_omits_the_name_still_names_the_group);
    RUN_TEST(a_long_name_is_cut_at_a_character_boundary);
    RUN_TEST(a_long_type_is_cut_at_a_character_boundary);
    RUN_TEST(appending_an_empty_pattern_is_named_by_the_row_it_would_become);
    RUN_TEST(replacing_a_rule_with_an_empty_pattern_names_the_row_replaced);
    RUN_TEST(a_pattern_too_long_to_quote_whole_is_marked_as_cut);
    RUN_TEST(an_unknown_type_is_echoed_back);
    RUN_TEST(the_rules_the_daemon_can_use_are_still_accepted);
    RUN_TEST(renaming_a_group_keeps_the_flows_it_is_steering);
    RUN_TEST(deleting_a_group_drops_the_flows_it_was_steering);
    RUN_TEST(a_put_whose_teardown_was_refused_still_brings_the_group_up);
    RUN_TEST(the_bulk_put_keeps_or_clears_a_selector_like_the_single_put);
    RUN_TEST(put_group_id_mismatch_is_400);
    RUN_TEST(delete_group_removes_it);
    RUN_TEST(put_groups_bulk_replace_reuses_ids_and_validates);
    RUN_TEST(rule_crud_roundtrip);
    RUN_TEST(put_rules_strict_id_validation);
    RUN_TEST(rules_put_then_posted_to_keep_every_rule);
    RUN_TEST(rule_created_via_http_is_dns_matchable);
    RUN_TEST(a_failed_sync_puts_the_old_rules_back_everywhere);
    RUN_TEST(a_good_sync_takes_the_new_rules_and_saves);
    RUN_TEST(a_rule_listed_twice_is_refused_with_nothing_changed);
    RUN_TEST(every_rule_route_rolls_back_on_a_failed_sync);
    RUN_TEST(a_failed_resync_gives_a_list_its_old_rules_back);
    RUN_TEST(a_rule_write_without_save_leaves_the_file_alone);
    RUN_TEST(a_groups_resolve_round_trips_and_its_resolver_is_shown);
    RUN_TEST(a_disabled_groups_resolver_lists_no_servers);
    RUN_TEST(a_dns_group_with_its_server_list_shows_it_as_its_resolver);
    RUN_TEST(a_doh_resolver_is_listed_as_its_url);
    RUN_TEST(a_resolve_server_list_is_kept_verbatim_and_a_bad_one_refused);
    RUN_TEST(a_bad_resolve_server_is_refused_naming_the_field_and_the_group);
    RUN_TEST(a_dns_group_is_refused_without_its_requirements);
    RUN_TEST(a_subnet_rule_cannot_be_added_to_a_dns_group);
    RUN_TEST(a_rule_answer_is_saved_and_read_back);
    RUN_TEST(a_bad_answer_names_its_rule);
    RUN_TEST(a_routing_rule_answer_is_saved_and_read_back);
    RUN_TEST(a_pin_on_a_desync_group_is_saved_and_read_back);
    RUN_TEST(a_rule_pinned_to_a_strategy_tunvless_lost_names_it);
    RUN_TEST(a_new_pin_needs_a_desync_tunnel_and_a_strategy_that_exists);
    RUN_TEST(a_strategies_dir_that_cannot_be_read_is_not_a_lost_pin);
    RUN_TEST(a_pin_whose_file_cannot_be_read_is_not_a_lost_pin);
    RUN_TEST(each_rule_of_a_pin_clash_names_the_clash);
    RUN_TEST(a_bad_strategy_shape_names_its_rule_through_the_api);
    RUN_TEST(a_dscp_rule_is_kept_as_written);
    RUN_TEST(a_dscp_rule_is_refused_where_it_means_nothing);
    RUN_TEST(an_unchanged_pin_is_saved_whatever_it_now_meets);
    RUN_TEST(every_rule_handler_refuses_a_new_pin_without_a_desync_tunnel);
    RUN_TEST(every_rule_handler_takes_a_pin_on_a_desync_group);
    RUN_TEST(a_numeric_answer_is_400_with_field_answer);
    RUN_TEST(a_single_rule_post_with_an_answer_to_a_routing_group_is_saved);
    RUN_TEST(cloudflare_is_refused_on_a_hosts_group);
    RUN_TEST(a_single_rule_write_without_answer_to_a_hosts_group_is_refused);
    RUN_TEST(a_non_string_answer_on_a_single_rule_write_names_the_field);
    RUN_TEST(a_dns_groups_fallback_round_trips_and_resets_without_a_resolver);
    RUN_TEST(fallback_off_on_a_block_or_hosts_group_is_refused);
    RUN_TEST(a_routing_group_put_keeps_fallback_off);
    RUN_TEST(a_put_without_resolve_keeps_a_routing_groups_fallback_off);
    RUN_TEST(a_group_without_the_fallback_key_answers_true);
    RUN_TEST(a_post_with_no_id_names_no_group_in_its_refusal);
    RUN_TEST(a_put_group_keeps_its_route_marked);
    RUN_TEST(group_json_health_zeros_when_off);
    RUN_TEST(group_json_health_wall_times);
    RUN_TEST(group_json_has_no_fallbacks_key);
    RUN_TEST(every_group_body_says_whether_it_is_live);
    RUN_TEST(a_group_body_reads_its_interface_link);
    RUN_TEST(a_save_whose_second_group_fails_answers_200_group_by_group);
    RUN_TEST(a_post_that_cannot_come_up_answers_500_naming_the_step);
    RUN_TEST(a_delete_whose_teardown_failed_answers_200);
    RUN_TEST(an_id_that_cannot_be_drawn_answers_500);
    RUN_TEST(a_save_that_cannot_be_written_answers_500);
    GREATEST_MAIN_END();
}
