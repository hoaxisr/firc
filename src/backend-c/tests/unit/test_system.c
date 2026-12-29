#include "greatest.h"
#include "tmpdirs.h"

#include <arpa/inet.h>
#include <errno.h>
#include <inttypes.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <ifaddrs.h>
#include <sys/socket.h>
#include <linux/if.h>
#include <sys/time.h>
#include <time.h>
#include <unistd.h>

#include <cjson/cJSON.h>

#include "firc/app.h"
#include "firc/dnsstat.h"
#include "firc/events.h"
#include "firc/fakeip.h"
#include "firc/poolhist.h"
#include "firc/ifaddr.h"
#include "firc/keenetic_policy.h"
#include "firc/keenetic_rci.h"
#include "firc/log.h"
#include "firc/loop.h"
#include "firc/system.h"
#include "firc/tunnels.h"
#include "fake_conntrack.h"

static void *g_policies;

typedef struct harness harness_t;

static firc_dnsstat_t *g_dnsstat;
static int64_t g_dnsstat_since;
static bool g_dnsstat_new_fails;
static bool g_stats_off;
static void (*g_before_loop)(harness_t *h);
static harness_t *g_harness;
static void harness_stop(harness_t *h);

typedef struct stub_kn {
    const char *iface;
    const char *description;
    const char *ndms;
    bool inet;
} stub_kn_t;

static const stub_kn_t *g_kn;
static long g_kn_delay_ms;
static atomic_int g_kn_calls;

firc_err_t __real_firc_kn_get_iface_aliases(firc_kn_aliases_t *out);
firc_err_t __wrap_firc_kn_get_iface_aliases(firc_kn_aliases_t *out);
firc_err_t __wrap_firc_kn_get_iface_aliases(firc_kn_aliases_t *out) {
    if (g_kn == NULL) { return __real_firc_kn_get_iface_aliases(out); }
    atomic_fetch_add(&g_kn_calls, 1);
    if (g_kn_delay_ms > 0) {
        struct timespec ts = {g_kn_delay_ms / 1000, (g_kn_delay_ms % 1000) * 1000000L};
        nanosleep(&ts, NULL);
    }
    size_t n = 0;
    while (g_kn[n].iface != NULL) { n++; }
    out->items = calloc(n + 1, sizeof(*out->items));
    if (out->items == NULL) { return FIRC_ERR_NOMEM; }
    out->n = n;
    for (size_t i = 0; i < n; i++) {
        snprintf(out->items[i].system_name, sizeof(out->items[i].system_name), "%s", g_kn[i].iface);
        snprintf(out->items[i].description, sizeof(out->items[i].description), "%s", g_kn[i].description);
        snprintf(out->items[i].ndms_name, sizeof(out->items[i].ndms_name), "%s", g_kn[i].ndms);
        out->items[i].inet = g_kn[i].inet;
    }
    return FIRC_OK;
}

firc_dnsstat_t *__real_firc_dnsstat_new(size_t max_keys);
firc_dnsstat_t *__wrap_firc_dnsstat_new(size_t max_keys);
firc_dnsstat_t *__wrap_firc_dnsstat_new(size_t max_keys) {
    return g_dnsstat_new_fails ? NULL : __real_firc_dnsstat_new(max_keys);
}

typedef struct stub_if {
    const char *name;
    unsigned flags;
} stub_if_t;

static const stub_if_t *g_ifs;
static struct ifaddrs g_ifa[32];

int __real_getifaddrs(struct ifaddrs **ifap);
int __wrap_getifaddrs(struct ifaddrs **ifap);
int __wrap_getifaddrs(struct ifaddrs **ifap) {
    if (g_ifs == NULL) { return __real_getifaddrs(ifap); }
    size_t n = 0;
    while (n < sizeof g_ifa / sizeof g_ifa[0] && g_ifs[n].name != NULL) { n++; }
    memset(g_ifa, 0, sizeof g_ifa);
    for (size_t i = 0; i < n; i++) {
        g_ifa[i].ifa_name = (char *)g_ifs[i].name;
        g_ifa[i].ifa_flags = g_ifs[i].flags;
        g_ifa[i].ifa_next = i + 1 < n ? &g_ifa[i + 1] : NULL;
    }
    *ifap = n > 0 ? g_ifa : NULL;
    return 0;
}

void __real_freeifaddrs(struct ifaddrs *ifa);
void __wrap_freeifaddrs(struct ifaddrs *ifa);
void __wrap_freeifaddrs(struct ifaddrs *ifa) {
    if (ifa != g_ifa) { __real_freeifaddrs(ifa); }
}

static void reset_stubs(void *ud) {
    (void)ud;
    g_ifs = NULL;
    g_kn = NULL;
    g_kn_delay_ms = 0;
    atomic_store(&g_kn_calls, 0);
    if (g_harness != NULL) { harness_stop(g_harness); }
    tmpdirs_sweep();
    firc_dnsstat_free(g_dnsstat);
    g_dnsstat = NULL;
    g_dnsstat_since = 0;
    g_dnsstat_new_fails = false;
    g_stats_off = false;
    g_before_loop = NULL;
}

static firc_tunnels_t *one_tunnel(const char *device) {
    static firc_tunnel_t t;
    static firc_tunnels_t ts = {.t = &t, .n = 1};
    memset(&t, 0, sizeof t);
    snprintf(t.device, sizeof t.device, "%s", device);
    return &ts;
}

static firc_err_t list_with_aliases(firc_iface_info_t **out, size_t *n) {
    firc_kn_aliases_t aliases = {0};
    firc_err_t err = firc_kn_get_iface_aliases(&aliases);
    if (err == FIRC_OK) { err = firc_app_list_interfaces(&aliases, one_tunnel("tunvless0"), out, n); }
    firc_kn_aliases_free(&aliases);
    return err;
}

typedef struct harness {
    firc_loop_t *loop;
    firc_httpd_t *tcp;
    firc_config_t cfg;
    firc_app_t *app;
    firc_system_ctx_t ctx;
    char config_path[64];
    pthread_t thread;
} harness_t;

static void *loop_thread(void *ud) {
    harness_t *h = ud;
    firc_loop_run(h->loop);
    return NULL;
}

#define TEST_PORT 18082

static harness_t *harness_start(bool with_config_path) {
    harness_t *h = calloc(1, sizeof(*h));
    firc_config_init_defaults(&h->cfg);
    h->cfg.app.dns_proxy.disable_stats = g_stats_off;
    firc_app_deps_t deps = {.cfg = &h->cfg};
    h->app = firc_app_create(&deps);
    h->ctx.app = h->app;
    h->ctx.policies = g_policies;
    if (with_config_path) {
        char dir[] = "/tmp/firc_system_test_XXXXXX";
        if (tmpdirs_make(dir) != NULL) { snprintf(h->config_path, sizeof(h->config_path), "%s/firc.conf", dir); }
        h->ctx.config_path = h->config_path;
        h->ctx.config_version = "0.1";
    }

    if (firc_loop_create(&h->loop) != FIRC_OK) { return NULL; }
    if (firc_httpd_create(h->loop, &h->tcp) != FIRC_OK) { return NULL; }
    h->ctx.dnsstat = g_dnsstat;
    h->ctx.dnsstat_since_mono = g_dnsstat_since;
    if (g_before_loop != NULL) { g_before_loop(h); }
    firc_system_register_routes(h->tcp, &h->ctx);
    if (firc_httpd_listen_tcp(h->tcp, "127.0.0.1", TEST_PORT) != FIRC_OK) { return NULL; }

    pthread_create(&h->thread, NULL, loop_thread, h);
    g_harness = h;
    return h;
}

static void harness_stop(harness_t *h) {
    g_harness = NULL;
    firc_loop_stop(h->loop);
    pthread_join(h->thread, NULL);
    firc_system_close(&h->ctx);
    g_dnsstat = NULL;
    firc_httpd_destroy(h->tcp);
    firc_loop_destroy(h->loop);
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
    struct timeval tv = {60, 0};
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
    snprintf(req, sizeof(req),
            "%s %s HTTP/1.1\r\nHost: x\r\nContent-Type: application/json\r\n"
            "Content-Length: %zu\r\nConnection: close\r\n\r\n%s",
            method, path, body_len, body ? body : "");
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

/* Catches: the events route answering anything but the daemon's journal. */
TEST the_events_route_answers_what_the_daemon_said(void) {
    harness_t *h = harness_start(false);
    ASSERT(h != NULL);
    firc_event_reset_for_test();
    FIRC_INFO("a line the ui should see");
    FIRC_ERROR("and a \"quoted\" \\ one");

    cJSON *out = NULL;
    ASSERT_EQ(200, do_request("GET", "/api/v1/system/events", NULL, &out));
    cJSON *events = cJSON_GetObjectItemCaseSensitive(out, "events");
    ASSERT(cJSON_IsArray(events));
    ASSERT_EQ_FMT(2, cJSON_GetArraySize(events), "%d");
    cJSON *first = cJSON_GetArrayItem(events, 0);
    ASSERT_STR_EQ("log", cJSON_GetObjectItemCaseSensitive(first, "kind")->valuestring);
    ASSERT_STR_EQ("a line the ui should see",
                  cJSON_GetObjectItemCaseSensitive(first, "message")->valuestring);
    ASSERT_STR_EQ("info", cJSON_GetObjectItemCaseSensitive(first, "level")->valuestring);
    ASSERT_STR_EQ("fircd", cJSON_GetObjectItemCaseSensitive(first, "source")->valuestring);
    ASSERTm("an event carries its time",
            cJSON_GetObjectItemCaseSensitive(first, "at")->valuedouble > 0);
    cJSON *second = cJSON_GetArrayItem(events, 1);
    ASSERT_STR_EQm("escaping survives the round trip", "and a \"quoted\" \\ one",
                   cJSON_GetObjectItemCaseSensitive(second, "message")->valuestring);
    ASSERT_STR_EQ("error", cJSON_GetObjectItemCaseSensitive(second, "level")->valuestring);
    double next = cJSON_GetObjectItemCaseSensitive(out, "next")->valuedouble;
    ASSERTm("the cursor is the newest event",
            next == cJSON_GetObjectItemCaseSensitive(second, "seq")->valuedouble);
    ASSERT_EQ_FMT(0.0, cJSON_GetObjectItemCaseSensitive(out, "dropped")->valuedouble, "%f");
    ASSERT_EQ(NULL, cJSON_GetObjectItemCaseSensitive(out, "level"));
    cJSON *boot = cJSON_GetObjectItemCaseSensitive(out, "boot");
    ASSERTm("the answer names the run", cJSON_IsString(boot) && boot->valuestring[0] != '\0');
    char boot_was[64];
    snprintf(boot_was, sizeof(boot_was), "%s", boot->valuestring);
    cJSON_Delete(out);

    char path[64];
    snprintf(path, sizeof(path), "/api/v1/system/events?since=%llu", (unsigned long long)next);
    ASSERT_EQ(200, do_request("GET", path, NULL, &out));
    ASSERT_EQ_FMT(0, cJSON_GetArraySize(cJSON_GetObjectItemCaseSensitive(out, "events")), "%d");
    ASSERT_STR_EQm("and the same run on every poll", boot_was,
                   cJSON_GetObjectItemCaseSensitive(out, "boot")->valuestring);
    cJSON_Delete(out);

    ASSERT_EQ(400, do_request("GET", "/api/v1/system/events?since=yesterday", NULL, &out));
    cJSON_Delete(out);
    ASSERT_EQm("the old route is gone", 404, do_request("GET", "/api/v1/system/log", NULL, &out));
    cJSON_Delete(out);
    harness_stop(h);
    PASS();
}

/* Catches: a level the events route names other than the four names the WebUI ranks, or a level the daemon does not record. */
TEST each_level_has_its_name_in_the_events(void) {
    harness_t *h = harness_start(false);
    ASSERT(h != NULL);
    firc_event_reset_for_test();
    FIRC_DEBUG("d");
    FIRC_INFO("i");
    FIRC_WARN("w");
    FIRC_ERROR("e");
    cJSON *out = NULL;
    ASSERT_EQ(200, do_request("GET", "/api/v1/system/events", NULL, &out));
    cJSON *events = cJSON_GetObjectItemCaseSensitive(out, "events");
    ASSERT_EQ_FMT(4, cJSON_GetArraySize(events), "%d");
    static const char *const names[] = {"debug", "info", "warn", "error"};
    for (int i = 0; i < 4; i++) {
        cJSON *lv = cJSON_GetObjectItemCaseSensitive(cJSON_GetArrayItem(events, i), "level");
        ASSERT(cJSON_IsString(lv));
        ASSERT_STR_EQ(names[i], lv->valuestring);
    }
    cJSON_Delete(out);
    harness_stop(h);
    PASS();
}

/* Catches: a tunnel line answered as fircd's, or with the device left in its message. */
TEST a_tunnel_line_names_its_device_as_the_source(void) {
    harness_t *h = harness_start(false);
    ASSERT(h != NULL);
    firc_event_reset_for_test();
    firc_log_from(FIRC_LOG_ERROR, "tunvless1", "no usable node");
    cJSON *out = NULL;
    ASSERT_EQ(200, do_request("GET", "/api/v1/system/events", NULL, &out));
    cJSON *e = cJSON_GetArrayItem(cJSON_GetObjectItemCaseSensitive(out, "events"), 0);
    ASSERT(e != NULL);
    ASSERT_STR_EQ("log", cJSON_GetObjectItemCaseSensitive(e, "kind")->valuestring);
    ASSERT_STR_EQ("tunvless1", cJSON_GetObjectItemCaseSensitive(e, "source")->valuestring);
    ASSERT_STR_EQ("no usable node", cJSON_GetObjectItemCaseSensitive(e, "message")->valuestring);
    ASSERT_STR_EQ("error", cJSON_GetObjectItemCaseSensitive(e, "level")->valuestring);
    cJSON_Delete(out);
    harness_stop(h);
    PASS();
}

/* Catches: the resolvers route missing, or not answering an object with a list. */
TEST the_resolvers_route_answers_a_list(void) {
    harness_t *h = harness_start(false);
    ASSERT(h != NULL);
    cJSON *out = NULL;
    ASSERT_EQ(200, do_request("GET", "/api/v1/system/resolvers", NULL, &out));
    ASSERT(cJSON_IsArray(cJSON_GetObjectItemCaseSensitive(out, "resolvers")));
    cJSON_Delete(out);
    harness_stop(h);
    PASS();
}

static const firc_nfcommit_health_t *g_health;

void __real_firc_app_netfilter_health(const firc_app_t *app, firc_nfcommit_health_t *out);
void __wrap_firc_app_netfilter_health(const firc_app_t *app, firc_nfcommit_health_t *out);
void __wrap_firc_app_netfilter_health(const firc_app_t *app, firc_nfcommit_health_t *out) {
    if (g_health != NULL) {
        *out = *g_health;
        return;
    }
    __real_firc_app_netfilter_health(app, out);
}

/* Catches: the route missing, an error on a healthy committer, or a failing one read as ok. */
TEST the_netfilter_route_says_whether_the_committer_is_failing(void) {
    g_health = NULL;
    harness_t *h = harness_start(false);
    ASSERT(h != NULL);
    cJSON *out = NULL;
    ASSERT_EQ(200, do_request("GET", "/api/v1/system/netfilter", NULL, &out));
    ASSERT(cJSON_IsTrue(cJSON_GetObjectItemCaseSensitive(out, "ok")));
    ASSERT_EQ(NULL, cJSON_GetObjectItemCaseSensitive(out, "error"));
    ASSERT_EQ(NULL, cJSON_GetObjectItemCaseSensitive(out, "since"));
    ASSERT_EQ(NULL, cJSON_GetObjectItemCaseSensitive(out, "firstWritePending"));
    cJSON_Delete(out);
    harness_stop(h);

    static const firc_nfcommit_health_t failing = {.failing = true, .err = FIRC_ERR_IO, .since = 1790000000};
    g_health = &failing;
    h = harness_start(false);
    ASSERT(h != NULL);
    out = NULL;
    ASSERT_EQ(200, do_request("GET", "/api/v1/system/netfilter", NULL, &out));
    g_health = NULL;
    ASSERT(cJSON_IsFalse(cJSON_GetObjectItemCaseSensitive(out, "ok")));
    cJSON *err = cJSON_GetObjectItemCaseSensitive(out, "error");
    ASSERT(cJSON_IsString(err));
    ASSERT_STR_EQ("i/o error", err->valuestring);
    cJSON *since = cJSON_GetObjectItemCaseSensitive(out, "since");
    ASSERT(cJSON_IsNumber(since));
    ASSERT_EQ_FMT(1790000000.0, since->valuedouble, "%.0f");
    ASSERT_EQ(NULL, cJSON_GetObjectItemCaseSensitive(out, "firstWritePending"));
    cJSON_Delete(out);
    harness_stop(h);
    PASS();
}

/* Catches: a pending first write read as ok, the flag missing, or an error invented for it. */
TEST the_netfilter_route_says_the_first_write_is_pending(void) {
    static const firc_nfcommit_health_t pending = {.first_pending = true};
    g_health = &pending;
    harness_t *h = harness_start(false);
    ASSERT(h != NULL);
    cJSON *out = NULL;
    ASSERT_EQ(200, do_request("GET", "/api/v1/system/netfilter", NULL, &out));
    g_health = NULL;
    ASSERT(cJSON_IsFalse(cJSON_GetObjectItemCaseSensitive(out, "ok")));
    ASSERT(cJSON_IsTrue(cJSON_GetObjectItemCaseSensitive(out, "firstWritePending")));
    ASSERT_EQ(NULL, cJSON_GetObjectItemCaseSensitive(out, "error"));
    ASSERT_EQ(NULL, cJSON_GetObjectItemCaseSensitive(out, "since"));
    cJSON_Delete(out);
    harness_stop(h);
    PASS();
}

/* Catches: a tunnel's description not given as the name of its device in the interface list. */
TEST a_tunnel_device_is_named_by_its_description(void) {
    harness_t *h = harness_start(false);
    ASSERT(h != NULL);
    static const stub_if_t ifs[] = {{"eth2", 0}, {NULL, 0}};
    g_ifs = ifs;
    firc_tunnel_t t[2];
    memset(t, 0, sizeof t);
    snprintf(t[0].device, sizeof t[0].device, "eth2");
    snprintf(t[0].description, sizeof t[0].description, "PRAW-1");
    snprintf(t[1].device, sizeof t[1].device, "tunvless9");
    snprintf(t[1].description, sizeof t[1].description, "other");
    firc_tunnels_t ts = {.t = t, .n = 2};
    h->ctx.tunnels = &ts;

    cJSON *out = NULL;
    ASSERT_EQ(200, do_request("GET", "/api/v1/system/interfaces", NULL, &out));
    const cJSON *eth2 = NULL;
    const cJSON *it;
    cJSON_ArrayForEach(it, cJSON_GetObjectItemCaseSensitive(out, "interfaces")) {
        const cJSON *id = cJSON_GetObjectItemCaseSensitive(it, "id");
        if (cJSON_IsString(id) && strcmp(id->valuestring, "eth2") == 0) { eth2 = it; }
    }
    ASSERT(eth2 != NULL);
    const cJSON *name = cJSON_GetObjectItemCaseSensitive(eth2, "name");
    ASSERT(cJSON_IsString(name));
    ASSERT_STR_EQ("PRAW-1", name->valuestring);
    cJSON_Delete(out);
    g_ifs = NULL;
    harness_stop(h);
    PASS();
}

/* Catches: a Keenetic alias winning over the tunnel description, or an empty description erasing the alias. */
TEST a_tunnel_description_wins_over_an_alias(void) {
    firc_iface_info_t ifs[3];
    memset(ifs, 0, sizeof ifs);
    snprintf(ifs[0].id, sizeof ifs[0].id, "tunvless0");
    snprintf(ifs[0].name, sizeof ifs[0].name, "Alias0");
    snprintf(ifs[1].id, sizeof ifs[1].id, "tunvless1");
    snprintf(ifs[1].name, sizeof ifs[1].name, "Alias1");
    snprintf(ifs[2].id, sizeof ifs[2].id, "ppp0");
    snprintf(ifs[2].name, sizeof ifs[2].name, "ISP");
    firc_tunnel_t t[2];
    memset(t, 0, sizeof t);
    snprintf(t[0].device, sizeof t[0].device, "tunvless0");
    snprintf(t[0].description, sizeof t[0].description, "PRAW-1");
    snprintf(t[1].device, sizeof t[1].device, "tunvless1");
    firc_tunnels_t ts = {.t = t, .n = 2};
    firc_system_name_tunnels(ifs, 3, &ts);
    ASSERT_STR_EQ("PRAW-1", ifs[0].name);
    ASSERT_STR_EQ("Alias1", ifs[1].name);
    ASSERT_STR_EQ("ISP", ifs[2].name);
    firc_system_name_tunnels(ifs, 3, NULL);
    ASSERT_STR_EQ("PRAW-1", ifs[0].name);
    PASS();
}

TEST list_interfaces_includes_blackhole_first(void) {
    harness_t *h = harness_start(false);
    ASSERT(h != NULL);

    cJSON *out = NULL;
    ASSERT_EQ(200, do_request("GET", "/api/v1/system/interfaces", NULL, &out));
    cJSON *ifaces = cJSON_GetObjectItemCaseSensitive(out, "interfaces");
    ASSERT(cJSON_IsArray(ifaces));
    ASSERT(cJSON_GetArraySize(ifaces) >= 1);
    cJSON *first = cJSON_GetArrayItem(ifaces, 0);
    ASSERT_STR_EQ("blackhole", cJSON_GetObjectItemCaseSensitive(first, "id")->valuestring);
    ASSERT(cJSON_GetObjectItemCaseSensitive(first, "name") == NULL);
    cJSON_Delete(out);
    harness_stop(h);
    PASS();
}

/* Catches: the block pseudo-interface missing from the list, or placed anywhere but right after blackhole. */
TEST list_interfaces_includes_block_after_blackhole(void) {
    harness_t *h = harness_start(false);
    ASSERT(h != NULL);

    cJSON *out = NULL;
    ASSERT_EQ(200, do_request("GET", "/api/v1/system/interfaces", NULL, &out));
    cJSON *ifaces = cJSON_GetObjectItemCaseSensitive(out, "interfaces");
    ASSERT(cJSON_GetArraySize(ifaces) >= 2);
    cJSON *second = cJSON_GetArrayItem(ifaces, 1);
    ASSERT_STR_EQ("block", cJSON_GetObjectItemCaseSensitive(second, "id")->valuestring);
    ASSERT(cJSON_GetObjectItemCaseSensitive(second, "name") == NULL);
    cJSON_Delete(out);
    harness_stop(h);
    PASS();
}

TEST save_config_writes_file(void) {
    harness_t *h = harness_start(true);
    ASSERT(h != NULL);
    ASSERT_EQ(200, do_request("POST", "/api/v1/system/config/save", NULL, NULL));

    firc_config_t reloaded;
    firc_config_init_defaults(&reloaded);
    ASSERT_EQ(FIRC_OK, firc_config_load_file(&reloaded, h->config_path));
    firc_config_clear(&reloaded);
    harness_stop(h);
    PASS();
}

TEST save_config_noop_without_path(void) {
    harness_t *h = harness_start(false);
    ASSERT(h != NULL);
    ASSERT_EQ(200, do_request("POST", "/api/v1/system/config/save", NULL, NULL));
    harness_stop(h);
    PASS();
}

TEST netfilterd_hook_ok_and_bad_json(void) {
    harness_t *h = harness_start(false);
    ASSERT(h != NULL);
    ASSERT_EQ(200, do_request("POST", "/api/v1/system/hooks/netfilterd",
                             "{\"type\":\"iptables\",\"table\":\"nat\"}", NULL));
    ASSERT_EQ(400, do_request("POST", "/api/v1/system/hooks/netfilterd", "not json", NULL));
    harness_stop(h);
    PASS();
}

static char g_nudged[4][16];
static size_t g_n_nudged;

static void record_nudge(void *ud, const char *iface) {
    (void)ud;
    if (g_n_nudged < 4) { snprintf(g_nudged[g_n_nudged++], sizeof(g_nudged[0]), "%s", iface); }
}

/* Catches: an NDM layer event not handed to the interface watcher, or a name that is not one handed over. */
TEST an_ndm_layer_event_reaches_the_interface_watcher(void) {
    harness_t *h = harness_start(false);
    ASSERT(h != NULL);
    g_n_nudged = 0;
    h->ctx.iface_event = record_nudge;
    ASSERT_EQ(200, do_request("POST", "/api/v1/system/hooks/iflayer",
                              "{\"iface\":\"nwg0\",\"layer\":\"link\",\"level\":\"disabled\"}", NULL));
    ASSERT_EQ(400, do_request("POST", "/api/v1/system/hooks/iflayer", "{\"iface\":\"a b/c\"}", NULL));
    ASSERT_EQ(400, do_request("POST", "/api/v1/system/hooks/iflayer", "{\"layer\":\"link\"}", NULL));
    ASSERT_EQ(400, do_request("POST", "/api/v1/system/hooks/iflayer", "not json", NULL));
    ASSERT_EQ_FMT((size_t)1, g_n_nudged, "%zu");
    ASSERT_STR_EQ("nwg0", g_nudged[0]);
    harness_stop(h);
    PASS();
}

/* Catches: a dns event field missing or misnamed, v6 formatted wrong, or a group without one. */
TEST a_dns_event_is_answered_with_every_field(void) {
    harness_t *h = harness_start(false);
    ASSERT(h != NULL);
    firc_event_reset_for_test();
    firc_event_t e;
    memset(&e, 0, sizeof(e));
    e.kind = FIRC_EVENT_DNS;
    e.at = 1790000000;
    e.u.dns.client = (firc_ip_t){{192, 168, 1, 42}, 4};
    snprintf(e.u.dns.name, sizeof(e.u.dns.name), "youtube.com");
    e.u.dns.qtype = 28;
    e.u.dns.decision = FIRC_DNS_ISSUED;
    snprintf(e.u.dns.group_id, sizeof(e.u.dns.group_id), "d663876a");
    snprintf(e.u.dns.group_name, sizeof(e.u.dns.group_name), "media");
    for (uint8_t i = 1; i <= 5; i++) {
        const firc_ip_t fake = {{0xfd, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0, i}, 16};
        const firc_ip_t real = {{0x2a, 0, 0x14, 0x50, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, i}, 16};
        firc_event_dns_add(&e.u.dns, &fake, &real);
    }
    e.u.dns.resolver = FIRC_DNS_RESOLVER_FALLBACK_SINK;
    firc_event_put(&e);
    firc_event_t bare;
    memset(&bare, 0, sizeof(bare));
    bare.kind = FIRC_EVENT_DNS;
    bare.u.dns.client = (firc_ip_t){{192, 168, 1, 42}, 4};
    snprintf(bare.u.dns.name, sizeof(bare.u.dns.name), "ya.ru");
    bare.u.dns.qtype = 1;
    bare.u.dns.rcode = 3;
    bare.u.dns.decision = FIRC_DNS_NO_MATCH;
    firc_event_put(&bare);

    cJSON *out = NULL;
    ASSERT_EQ(200, do_request("GET", "/api/v1/system/events", NULL, &out));
    cJSON *events = cJSON_GetObjectItemCaseSensitive(out, "events");
    ASSERT_EQ_FMT(2, cJSON_GetArraySize(events), "%d");
    cJSON *d = cJSON_GetArrayItem(events, 0);
    ASSERT_STR_EQ("dns", cJSON_GetObjectItemCaseSensitive(d, "kind")->valuestring);
    ASSERT_STR_EQ("192.168.1.42", cJSON_GetObjectItemCaseSensitive(d, "client")->valuestring);
    ASSERT_STR_EQ("youtube.com", cJSON_GetObjectItemCaseSensitive(d, "name")->valuestring);
    ASSERT_STR_EQ("AAAA", cJSON_GetObjectItemCaseSensitive(d, "qtype")->valuestring);
    ASSERT_STR_EQ("NOERROR", cJSON_GetObjectItemCaseSensitive(d, "rcode")->valuestring);
    ASSERT_STR_EQ("issued", cJSON_GetObjectItemCaseSensitive(d, "decision")->valuestring);
    ASSERT_STR_EQ("fallback_sink", cJSON_GetObjectItemCaseSensitive(d, "resolver")->valuestring);
    cJSON *g = cJSON_GetObjectItemCaseSensitive(d, "group");
    ASSERT_STR_EQ("d663876a", cJSON_GetObjectItemCaseSensitive(g, "id")->valuestring);
    ASSERT_STR_EQ("media", cJSON_GetObjectItemCaseSensitive(g, "name")->valuestring);
    static const char *const k_fakes[] = {"fd00::1:1", "fd00::1:2", "fd00::1:3", "fd00::1:4"};
    static const char *const k_reals[] = {"2a00:1450::1", "2a00:1450::2", "2a00:1450::3", "2a00:1450::4"};
    cJSON *fakes = cJSON_GetObjectItemCaseSensitive(d, "fakes");
    cJSON *reals = cJSON_GetObjectItemCaseSensitive(d, "reals");
    ASSERT_EQ_FMT(4, cJSON_GetArraySize(fakes), "%d");
    ASSERT_EQ_FMT(4, cJSON_GetArraySize(reals), "%d");
    for (int i = 0; i < 4; i++) {
        ASSERT_STR_EQ(k_fakes[i], cJSON_GetArrayItem(fakes, i)->valuestring);
        ASSERT_STR_EQ(k_reals[i], cJSON_GetArrayItem(reals, i)->valuestring);
    }
    ASSERT_EQ_FMT(1, cJSON_GetObjectItemCaseSensitive(d, "more")->valueint, "%d");

    cJSON *b = cJSON_GetArrayItem(events, 1);
    ASSERT_STR_EQ("no-match", cJSON_GetObjectItemCaseSensitive(b, "decision")->valuestring);
    ASSERT_STR_EQ("upstream", cJSON_GetObjectItemCaseSensitive(b, "resolver")->valuestring);
    ASSERT_STR_EQ("NXDOMAIN", cJSON_GetObjectItemCaseSensitive(b, "rcode")->valuestring);
    ASSERT_STR_EQ("A", cJSON_GetObjectItemCaseSensitive(b, "qtype")->valuestring);
    ASSERTm("no group object without a group", cJSON_GetObjectItemCaseSensitive(b, "group") == NULL);
    ASSERT_EQ_FMT(0, cJSON_GetArraySize(cJSON_GetObjectItemCaseSensitive(b, "fakes")), "%d");
    ASSERTm("nothing left out", cJSON_GetObjectItemCaseSensitive(b, "more") == NULL);
    ASSERT_EQ_FMT(0, cJSON_GetArraySize(cJSON_GetObjectItemCaseSensitive(b, "reals")), "%d");
    cJSON_Delete(out);
    harness_stop(h);
    PASS();
}

/* Catches: a blocked event read as passed, its resolver not local, or its rcode dropped. */
TEST a_blocked_event_is_named_blocked_and_local(void) {
    harness_t *h = harness_start(false);
    ASSERT(h != NULL);
    firc_event_reset_for_test();
    firc_event_t e;
    memset(&e, 0, sizeof(e));
    e.kind = FIRC_EVENT_DNS;
    e.u.dns.client = (firc_ip_t){{192, 168, 1, 42}, 4};
    snprintf(e.u.dns.name, sizeof(e.u.dns.name), "ads.example.com");
    e.u.dns.qtype = 1;
    e.u.dns.rcode = 3;
    e.u.dns.decision = FIRC_DNS_BLOCKED;
    e.u.dns.resolver = FIRC_DNS_RESOLVER_LOCAL;
    snprintf(e.u.dns.group_id, sizeof(e.u.dns.group_id), "d663876a");
    snprintf(e.u.dns.group_name, sizeof(e.u.dns.group_name), "Ads");
    firc_event_put(&e);
    cJSON *out = NULL;
    ASSERT_EQ(200, do_request("GET", "/api/v1/system/events", NULL, &out));
    cJSON *events = cJSON_GetObjectItemCaseSensitive(out, "events");
    ASSERT_EQ_FMT(1, cJSON_GetArraySize(events), "%d");
    cJSON *d = cJSON_GetArrayItem(events, 0);
    ASSERT_STR_EQ("blocked", cJSON_GetObjectItemCaseSensitive(d, "decision")->valuestring);
    ASSERT_STR_EQ("local", cJSON_GetObjectItemCaseSensitive(d, "resolver")->valuestring);
    ASSERT_STR_EQ("NXDOMAIN", cJSON_GetObjectItemCaseSensitive(d, "rcode")->valuestring);
    ASSERT_STR_EQ("Ads", cJSON_GetObjectItemCaseSensitive(cJSON_GetObjectItemCaseSensitive(d, "group"), "name")
                             ->valuestring);
    cJSON_Delete(out);
    harness_stop(h);
    PASS();
}

TEST a_hosts_event_is_named_hosts(void) {
    harness_t *h = harness_start(false);
    ASSERT(h != NULL);
    firc_event_reset_for_test();
    firc_event_t e;
    memset(&e, 0, sizeof(e));
    e.kind = FIRC_EVENT_DNS;
    e.u.dns.client = (firc_ip_t){{192, 168, 1, 42}, 4};
    snprintf(e.u.dns.name, sizeof(e.u.dns.name), "nas.home");
    e.u.dns.qtype = 1;
    e.u.dns.decision = FIRC_DNS_HOSTS;
    e.u.dns.resolver = FIRC_DNS_RESOLVER_LOCAL;
    firc_event_put(&e);
    cJSON *out = NULL;
    ASSERT_EQ(200, do_request("GET", "/api/v1/system/events", NULL, &out));
    cJSON *events = cJSON_GetObjectItemCaseSensitive(out, "events");
    ASSERT_EQ_FMT(1, cJSON_GetArraySize(events), "%d");
    cJSON *d = cJSON_GetArrayItem(events, 0);
    ASSERT_STR_EQ("hosts", cJSON_GetObjectItemCaseSensitive(d, "decision")->valuestring);
    cJSON_Delete(out);
    harness_stop(h);
    PASS();
}

/* Catches: a resolver source without its API name, or an unknown byte not read as upstream. */
TEST every_resolver_source_has_its_name(void) {
    static const char *want[] = {"upstream",         "group",          "fallback_unreachable", "fallback_timeout",
                                 "fallback_servfail", "fallback_refused", "fallback_sink",       "health_skip",
                                 "cache",            "local"};
    harness_t *h = harness_start(false);
    ASSERT(h != NULL);
    firc_event_reset_for_test();
    for (unsigned i = 0; i < 11; i++) {
        firc_event_t e;
        memset(&e, 0, sizeof(e));
        e.kind = FIRC_EVENT_DNS;
        e.u.dns.client = (firc_ip_t){{192, 168, 1, 42}, 4};
        snprintf(e.u.dns.name, sizeof(e.u.dns.name), "n%u.test", i);
        e.u.dns.resolver = (uint8_t)(i < 10 ? i : 200);
        firc_event_put(&e);
    }
    cJSON *out = NULL;
    ASSERT_EQ(200, do_request("GET", "/api/v1/system/events", NULL, &out));
    cJSON *events = cJSON_GetObjectItemCaseSensitive(out, "events");
    ASSERT_EQ_FMT(11, cJSON_GetArraySize(events), "%d");
    for (int i = 0; i < 11; i++) {
        cJSON *r = cJSON_GetObjectItemCaseSensitive(cJSON_GetArrayItem(events, i), "resolver");
        ASSERT(cJSON_IsString(r));
        ASSERT_STR_EQ(i < 10 ? want[i] : "upstream", r->valuestring);
    }
    cJSON_Delete(out);
    harness_stop(h);
    PASS();
}

/* Catches: a bypass field missing or misnamed, a port without a protocol, or `last` wrong. */
TEST a_bypass_event_is_answered_with_every_field(void) {
    harness_t *h = harness_start(false);
    ASSERT(h != NULL);
    firc_event_reset_for_test();
    firc_event_t e;
    memset(&e, 0, sizeof(e));
    e.kind = FIRC_EVENT_BYPASS;
    e.at = 1790000041;
    e.u.bypass.client = (firc_ip_t){{192, 168, 1, 42}, 4};
    e.u.bypass.dst = (firc_ip_t){{142, 250, 1, 1}, 4};
    e.u.bypass.dst_port = 443;
    e.u.bypass.proto = 17;
    e.u.bypass.how = FIRC_BYPASS_BY_ADDR;
    snprintf(e.u.bypass.name, sizeof(e.u.bypass.name), "youtube.com");
    snprintf(e.u.bypass.group_id, sizeof(e.u.bypass.group_id), "d663876a");
    snprintf(e.u.bypass.group_name, sizeof(e.u.bypass.group_name), "media");
    e.u.bypass.last_decision = FIRC_DNS_ISSUED;
    e.u.bypass.last_at = 1790000003;
    e.u.bypass.last_fake = (firc_ip_t){{198, 18, 0, 5}, 4};
    e.u.bypass.repeats = 0;
    firc_event_put(&e);

    cJSON *out = NULL;
    ASSERT_EQ(200, do_request("GET", "/api/v1/system/events", NULL, &out));
    cJSON *events = cJSON_GetObjectItemCaseSensitive(out, "events");
    ASSERT_EQ_FMT(1, cJSON_GetArraySize(events), "%d");
    cJSON *b = cJSON_GetArrayItem(events, 0);
    ASSERT_STR_EQ("bypass", cJSON_GetObjectItemCaseSensitive(b, "kind")->valuestring);
    ASSERT_EQ_FMT(1790000041.0, cJSON_GetObjectItemCaseSensitive(b, "at")->valuedouble, "%f");
    ASSERT_STR_EQ("192.168.1.42", cJSON_GetObjectItemCaseSensitive(b, "client")->valuestring);
    ASSERT_STR_EQ("142.250.1.1", cJSON_GetObjectItemCaseSensitive(b, "dst")->valuestring);
    ASSERT_EQ_FMT(443, cJSON_GetObjectItemCaseSensitive(b, "port")->valueint, "%d");
    ASSERT_STR_EQ("udp", cJSON_GetObjectItemCaseSensitive(b, "proto")->valuestring);
    ASSERT_STR_EQ("addr", cJSON_GetObjectItemCaseSensitive(b, "how")->valuestring);
    ASSERT_STR_EQ("youtube.com", cJSON_GetObjectItemCaseSensitive(b, "name")->valuestring);
    cJSON *g = cJSON_GetObjectItemCaseSensitive(b, "group");
    ASSERT_STR_EQ("d663876a", cJSON_GetObjectItemCaseSensitive(g, "id")->valuestring);
    ASSERT_STR_EQ("media", cJSON_GetObjectItemCaseSensitive(g, "name")->valuestring);
    cJSON *last = cJSON_GetObjectItemCaseSensitive(b, "last");
    ASSERT(last != NULL);
    ASSERT_STR_EQ("issued", cJSON_GetObjectItemCaseSensitive(last, "decision")->valuestring);
    ASSERT_EQ_FMT(1790000003.0, cJSON_GetObjectItemCaseSensitive(last, "at")->valuedouble, "%f");
    ASSERT_STR_EQ("198.18.0.5", cJSON_GetObjectItemCaseSensitive(last, "fake")->valuestring);
    ASSERT_EQ_FMT(0, cJSON_GetObjectItemCaseSensitive(b, "repeats")->valueint, "%d");
    cJSON_Delete(out);
    harness_stop(h);
    PASS();
}

/* Catches: a port printed for a protocol without one, or `last` printed with no recalled answer. */
TEST a_bypass_event_without_a_last_answer_has_no_last(void) {
    harness_t *h = harness_start(false);
    ASSERT(h != NULL);
    firc_event_reset_for_test();
    firc_event_t e;
    memset(&e, 0, sizeof(e));
    e.kind = FIRC_EVENT_BYPASS;
    e.at = 1790000041;
    e.u.bypass.client = (firc_ip_t){{192, 168, 1, 42}, 4};
    e.u.bypass.dst = (firc_ip_t){{142, 250, 1, 1}, 4};
    e.u.bypass.dst_port = 0;
    e.u.bypass.proto = 17;
    e.u.bypass.how = FIRC_BYPASS_BY_ADDR;
    snprintf(e.u.bypass.name, sizeof(e.u.bypass.name), "youtube.com");
    e.u.bypass.last_decision = FIRC_BYPASS_NOT_ASKED;
    e.u.bypass.repeats = 3;
    firc_event_put(&e);

    cJSON *out = NULL;
    ASSERT_EQ(200, do_request("GET", "/api/v1/system/events", NULL, &out));
    cJSON *b = cJSON_GetArrayItem(cJSON_GetObjectItemCaseSensitive(out, "events"), 0);
    ASSERTm("port omitted when the protocol has none",
            cJSON_GetObjectItemCaseSensitive(b, "port") == NULL);
    ASSERTm("no group without one", cJSON_GetObjectItemCaseSensitive(b, "group") == NULL);
    ASSERTm("no last answer without one recalled",
            cJSON_GetObjectItemCaseSensitive(b, "last") == NULL);
    ASSERT_EQ_FMT(3, cJSON_GetObjectItemCaseSensitive(b, "repeats")->valueint, "%d");
    cJSON_Delete(out);
    harness_stop(h);
    PASS();
}

/* Catches: loopback, ezcfg0 or a radio name listed, a radio past ra15 shown, or a name only shaped like a radio hidden. */
TEST only_loopback_ezcfg_and_radio_names_are_hidden(void) {
    static const char *const hidden[] = {"lo",   "ezcfg0", "ra0",    "ra7",    "ra15",
                                         "ra16", "rai1",   "ra7.1",  "rai7.1", "rai0.12"};
    static const char *const shown[] = {"br0",    "ppp0",   "nwg1",   "eth2.1", "tunvless0", "opkgtun10",
                                        "radio0", "ra",     "rai",    "rax",    "raid0",     "ra1x",
                                        "ra1.",   "ra.1",   "ra1.2.3", "rai1.x", "lo0",       "ezcfg1",
                                        "xra0",   "eth0",   "rai1a",  "ra-1"};
    for (size_t i = 0; i < sizeof hidden / sizeof hidden[0]; i++) {
        ASSERT_FALSEm(hidden[i], firc_iface_listed_for_test(hidden[i]));
    }
    for (size_t i = 0; i < sizeof shown / sizeof shown[0]; i++) {
        ASSERTm(shown[i], firc_iface_listed_for_test(shown[i]));
    }
    PASS();
}

static firc_fakeip_t *g_route_pool;

static int64_t mono_secs(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (int64_t)ts.tv_sec;
}

static void give_pool(harness_t *h) {
    h->ctx.pool = g_route_pool;
    int64_t m = mono_secs();
    firc_poolhist_note(&h->ctx.poolhist, m - 90000, 7);
    firc_poolhist_note(&h->ctx.poolhist, m - 600, 2);
}

/* Catches: the route missing, a day-old sample kept, a monotonic time answered as a date, or counts from the wrong pool. */
TEST the_pool_route_answers_counts_and_history(void) {
    harness_t *h = harness_start(false);
    ASSERT(h != NULL);
    cJSON *out = NULL;
    ASSERT_EQ(200, do_request("GET", "/api/v1/system/pool", NULL, &out));
    ASSERT_EQ(0, cJSON_GetObjectItemCaseSensitive(out, "entries")->valueint);
    ASSERT_EQ(0, cJSON_GetArraySize(cJSON_GetObjectItemCaseSensitive(out, "samples")));
    ASSERT_EQ(0, cJSON_GetArraySize(cJSON_GetObjectItemCaseSensitive(out, "groups")));
    cJSON_Delete(out);
    harness_stop(h);

    firc_fakeip_cfg_t c;
    memset(&c, 0, sizeof(c));
    c.v4.base = (firc_ip_t){{198, 18}, 4};
    c.v4.pool_cidr = 15;
    c.v4.chunk_cidr = 24;
    c.v6.base = (firc_ip_t){{0xfd, 0x37}, 16};
    c.v6.pool_cidr = 48;
    c.v6.chunk_cidr = 64;
    c.max_names = 64;
    c.idle_secs = 86400;
    c.clamp_secs = 300;
    ASSERT_EQ(FIRC_OK, firc_fakeip_new(&c, &g_route_pool));
    ASSERT_EQ(FIRC_OK, firc_fakeip_get(g_route_pool, "a.com", "0a1b2c3d", 1000, NULL, NULL));
    ASSERT_EQ(FIRC_OK, firc_fakeip_get(g_route_pool, "b.com", "0a1b2c3d", 1000, NULL, NULL));
    g_before_loop = give_pool;
    h = harness_start(false);
    ASSERT(h != NULL);
    ASSERT_EQ(200, do_request("GET", "/api/v1/system/pool", NULL, &out));
    char *text = cJSON_PrintUnformatted(out);
    int entries = cJSON_GetObjectItemCaseSensitive(out, "entries")->valueint;
    int limit = cJSON_GetObjectItemCaseSensitive(out, "limit")->valueint;
    int blocks = cJSON_GetObjectItemCaseSensitive(out, "blocks")->valueint;
    int total = cJSON_GetObjectItemCaseSensitive(out, "blocksTotal")->valueint;
    double now = cJSON_GetObjectItemCaseSensitive(out, "now")->valuedouble;
    const cJSON *samples = cJSON_GetObjectItemCaseSensitive(out, "samples");
    int n = cJSON_GetArraySize(samples);
    const cJSON *s0 = cJSON_GetArrayItem(samples, 0);
    int s_entries = s0 != NULL ? cJSON_GetObjectItemCaseSensitive(s0, "entries")->valueint : -1;
    double age = s0 != NULL ? now - cJSON_GetObjectItemCaseSensitive(s0, "at")->valuedouble : -1;
    bool groups = text != NULL && strstr(text, "\"groups\":[{\"id\":\"0a1b2c3d\",\"entries\":2}]") != NULL;
    double skew = now - (double)time(NULL);
    cJSON_free(text);
    cJSON_Delete(out);
    harness_stop(h);
    firc_fakeip_free(g_route_pool);
    g_route_pool = NULL;
    ASSERT_EQ(2, entries);
    ASSERT_EQ(64, limit);
    ASSERT_EQ(1, blocks);
    ASSERT_EQ(511, total);
    ASSERT_EQ(1, n);
    ASSERT_EQ(2, s_entries);
    ASSERT(age >= 600 && age <= 602);
    ASSERT(skew >= -2 && skew <= 0);
    ASSERT(groups);
    PASS();
}

/* Catches: the hosts route missing, its body wrong, or not answered from the daemon's resolver. */
TEST the_hosts_route_answers_the_refreshers_table(void) {
    g_policies = NULL;
    harness_t *h = harness_start(false);
    ASSERT(h != NULL);
    cJSON *out = NULL;
    ASSERT_EQ(200, do_request("GET", "/api/v1/system/hosts", NULL, &out));
    const cJSON *hosts = cJSON_GetObjectItemCaseSensitive(out, "hosts");
    ASSERTm("no resolver (off Keenetic): a list", cJSON_IsArray(hosts));
    ASSERT_EQ_FMT(0, cJSON_GetArraySize(hosts), "%d");
    ASSERT(cJSON_IsArray(cJSON_GetObjectItemCaseSensitive(out, "peers")));
    cJSON_Delete(out);
    harness_stop(h);

    firc_kn_policies_t *p = firc_kn_policies_start(NULL, 0);
    ASSERT(p != NULL);
    g_policies = p;
    h = harness_start(false);
    ASSERT(h != NULL);
    ASSERT_EQ(200, do_request("GET", "/api/v1/system/hosts", NULL, &out));
    ASSERT_EQ_FMTm("before the first read: empty", 0,
                   cJSON_GetArraySize(cJSON_GetObjectItemCaseSensitive(out, "hosts")), "%d");
    cJSON_Delete(out);

    firc_kn_policy_map_t *m = NULL;
    ASSERT_EQ(FIRC_OK, firc_kn_policy_map_parse("{\"host\":[{\"mac\":\"AA:BB:CC:DD:EE:01\",\"name\":\"TV\","
                                                "\"hostname\":\"tv\",\"ip\":\"192.168.1.5\",\"ip6\":[\"fd00::5\"],"
                                                "\"policy\":\"Policy0\",\"active\":true,\"registered\":true}]}",
                                                NULL, &m));
    firc_kn_policies_swap(p, m);
    ASSERT_EQ(200, do_request("GET", "/api/v1/system/hosts", NULL, &out));
    hosts = cJSON_GetObjectItemCaseSensitive(out, "hosts");
    ASSERT_EQ_FMT(1, cJSON_GetArraySize(hosts), "%d");
    const cJSON *tv = cJSON_GetArrayItem(hosts, 0);
    ASSERT_STR_EQ("aa:bb:cc:dd:ee:01", cJSON_GetObjectItemCaseSensitive(tv, "mac")->valuestring);
    ASSERT_STR_EQ("TV", cJSON_GetObjectItemCaseSensitive(tv, "name")->valuestring);
    ASSERT_STR_EQ("192.168.1.5", cJSON_GetObjectItemCaseSensitive(tv, "ip")->valuestring);
    ASSERT_STR_EQ("fd00::5", cJSON_GetArrayItem(cJSON_GetObjectItemCaseSensitive(tv, "ip6"), 0)->valuestring);
    ASSERT(cJSON_IsTrue(cJSON_GetObjectItemCaseSensitive(tv, "active")));
    ASSERT(cJSON_IsTrue(cJSON_GetObjectItemCaseSensitive(tv, "registered")));
    ASSERT_STR_EQ("Policy0", cJSON_GetObjectItemCaseSensitive(tv, "policy")->valuestring);
    ASSERT(cJSON_IsBool(cJSON_GetObjectItemCaseSensitive(tv, "intercepted")));
    cJSON_Delete(out);
    harness_stop(h);
    firc_kn_policies_stop(p);
    g_policies = NULL;
    PASS();
}

/* Catches: a net matched by a wrong mask, an IPv6 or malformed address taken as IPv4, or no match returning a name. */
TEST ifnet4_find_names_the_segment(void) {
    firc_ifnet4_t nets[] = {{"br0", 0xC0A80100u, 0xFFFFFF00u}, {"br1", 0xC0A80200u, 0xFFFFFF00u},
                            {"br2", 0x0A000000u, 0xFF000000u}};
    ASSERT_STR_EQ("br0", firc_ifnet4_find(nets, 3, "192.168.1.5"));
    ASSERT_STR_EQ("br1", firc_ifnet4_find(nets, 3, "192.168.2.14"));
    ASSERT_STR_EQ("br2", firc_ifnet4_find(nets, 3, "10.20.30.40"));
    ASSERT_EQ(NULL, firc_ifnet4_find(nets, 3, "172.16.0.1"));
    ASSERT_EQ(NULL, firc_ifnet4_find(nets, 3, ""));
    ASSERT_EQ(NULL, firc_ifnet4_find(nets, 3, "fd00::5"));
    ASSERT_EQ(NULL, firc_ifnet4_find(nets, 3, "192.168.1"));
    ASSERT_EQ(NULL, firc_ifnet4_find(nets, 3, NULL));
    PASS();
}

/* Catches: no reorder, or one that loses the order of the rest, so a tunnel's overlapping net names a LAN device. */
TEST ifnet4_link_first_prefers_lan_nets(void) {
    firc_ifnet4_t nets[] = {{"wg0", 0xC0A80100u, 0xFFFFFF00u}, {"eth3", 0x0A000000u, 0xFF000000u},
                            {"br0", 0xC0A80100u, 0xFFFFFF00u}, {"wg1", 0x0A000000u, 0xFF000000u}};
    char *link[] = {"br0"};
    firc_ifnet4_link_first(nets, 4, link, 1);
    ASSERT_STR_EQ("br0", firc_ifnet4_find(nets, 4, "192.168.1.5"));
    ASSERT_STR_EQ("br0", nets[0].name);
    ASSERT_STR_EQ("wg0", nets[1].name);
    ASSERT_STR_EQ("eth3", nets[2].name);
    ASSERT_STR_EQ("wg1", nets[3].name);
    PASS();
}

static const char *seg_of(const cJSON *hosts, int i) {
    const cJSON *s = cJSON_GetObjectItemCaseSensitive(cJSON_GetArrayItem(hosts, i), "segment");
    return cJSON_IsString(s) ? s->valuestring : NULL;
}

static int intercepted_of(const cJSON *hosts, int i) {
    const cJSON *b = cJSON_GetObjectItemCaseSensitive(cJSON_GetArrayItem(hosts, i), "intercepted");
    return cJSON_IsBool(b) ? cJSON_IsTrue(b) : -1;
}

/* Catches: interception off still flagging, br1 in the list matching br10, an unknown segment or empty ip flagged. */
TEST hosts_mark_flags_devices_outside_link(void) {
    firc_ifnet4_t nets[] = {{"br0", 0xC0A80100u, 0xFFFFFF00u}, {"br1", 0xC0A80200u, 0xFFFFFF00u},
                            {"br10", 0xC0A80A00u, 0xFFFFFF00u}};
    char *link[] = {"br1"};
    cJSON *hosts = cJSON_Parse("[{\"ip\":\"192.168.1.5\"},{\"ip\":\"192.168.2.14\"},{\"ip\":\"192.168.10.3\"},"
                               "{\"ip\":\"172.16.0.1\"},{\"ip\":\"\"}]");
    ASSERT(hosts != NULL);
    firc_system_hosts_mark(hosts, nets, 3, link, 1, true);
    ASSERT_STR_EQ("br0", seg_of(hosts, 0));
    ASSERT_EQ(0, intercepted_of(hosts, 0));
    ASSERT_STR_EQ("br1", seg_of(hosts, 1));
    ASSERT_EQ(1, intercepted_of(hosts, 1));
    ASSERT_STR_EQ("br10", seg_of(hosts, 2));
    ASSERT_EQ(0, intercepted_of(hosts, 2));
    ASSERT_EQ(NULL, seg_of(hosts, 3));
    ASSERT_EQ(1, intercepted_of(hosts, 3));
    ASSERT_EQ(NULL, seg_of(hosts, 4));
    ASSERT_EQ(1, intercepted_of(hosts, 4));
    cJSON_Delete(hosts);

    hosts = cJSON_Parse("[{\"ip\":\"192.168.1.5\"}]");
    ASSERT(hosts != NULL);
    firc_system_hosts_mark(hosts, nets, 3, link, 1, false);
    ASSERT_STR_EQ("br0", seg_of(hosts, 0));
    ASSERT_EQ(1, intercepted_of(hosts, 0));
    cJSON_Delete(hosts);
    PASS();
}

/* Catches: the running interception flag inverted, the LAN-first reorder dropped, or no settings taken as interception on. */
TEST hosts_mark_running_reads_the_running_settings(void) {
    firc_app_config_t running;
    ASSERT_EQ(FIRC_OK, firc_app_config_init_defaults(&running));
    const char *json = "[{\"ip\":\"192.168.1.5\"},{\"ip\":\"192.168.2.14\"}]";
    firc_ifnet4_t nets[] = {{"wg0", 0xC0A80100u, 0xFFFFFF00u}, {"br0", 0xC0A80100u, 0xFFFFFF00u},
                            {"br1", 0xC0A80200u, 0xFFFFFF00u}};

    cJSON *hosts = cJSON_Parse(json);
    firc_system_hosts_mark_running(hosts, nets, 3, &running);
    ASSERT_STR_EQ("br0", seg_of(hosts, 0));
    ASSERT_EQ(1, intercepted_of(hosts, 0));
    ASSERT_STR_EQ("br1", seg_of(hosts, 1));
    ASSERT_EQ(0, intercepted_of(hosts, 1));
    cJSON_Delete(hosts);

    running.dns_proxy.disable_remap53 = true;
    hosts = cJSON_Parse(json);
    firc_system_hosts_mark_running(hosts, nets, 3, &running);
    ASSERT_EQ(1, intercepted_of(hosts, 1));
    cJSON_Delete(hosts);

    hosts = cJSON_Parse(json);
    firc_system_hosts_mark_running(hosts, nets, 3, NULL);
    ASSERT_EQ(1, intercepted_of(hosts, 1));
    cJSON_Delete(hosts);
    firc_app_config_clear(&running);
    PASS();
}

/* Catches: a tunvless device, a point-to-point link, an inet one, a br segment or the rest given another role, or the order of the rules changed. */
TEST each_interface_gets_its_role(void) {
    firc_tunnel_t t[3];
    memset(t, 0, sizeof t);
    snprintf(t[0].device, sizeof t[0].device, "tunvless0");
    snprintf(t[1].device, sizeof t[1].device, "tunvless12");
    snprintf(t[2].device, sizeof t[2].device, "tunvless99");
    const firc_tunnels_t cfg = {.t = t, .n = 3};
    const firc_tunnels_t *ts = &cfg;
    ASSERT_EQ(FIRC_IFACE_TUNNEL, firc_iface_role_for_test("nwg1", IFF_POINTOPOINT, false, ts));
    ASSERT_EQ(FIRC_IFACE_TUNNEL, firc_iface_role_for_test("opkgtun10", IFF_POINTOPOINT | IFF_UP, false, ts));
    ASSERT_EQ(FIRC_IFACE_TUNNEL, firc_iface_role_for_test("tunvless0", 0, false, ts));
    ASSERT_EQ(FIRC_IFACE_TUNNEL, firc_iface_role_for_test("tunvless12", 0, true, ts));
    ASSERT_EQ(FIRC_IFACE_WAN, firc_iface_role_for_test("ppp0", IFF_POINTOPOINT, true, ts));
    ASSERT_EQ(FIRC_IFACE_WAN, firc_iface_role_for_test("eth3", 0, true, ts));
    ASSERT_EQ(FIRC_IFACE_WAN, firc_iface_role_for_test("br9", 0, true, ts));
    ASSERT_EQ(FIRC_IFACE_TUNNEL, firc_iface_role_for_test("ppp0", IFF_POINTOPOINT, false, ts));
    ASSERT_EQ(FIRC_IFACE_LAN, firc_iface_role_for_test("br0", 0, false, ts));
    ASSERT_EQ(FIRC_IFACE_LAN, firc_iface_role_for_test("br12", IFF_UP, false, ts));
    ASSERT_EQ(FIRC_IFACE_OTHER, firc_iface_role_for_test("eth2.1", 0, false, ts));
    ASSERT_EQ(FIRC_IFACE_OTHER, firc_iface_role_for_test("br", 0, false, ts));
    ASSERT_EQ(FIRC_IFACE_OTHER, firc_iface_role_for_test("bridge0", 0, false, ts));
    ASSERT_EQ(FIRC_IFACE_OTHER, firc_iface_role_for_test("br0.5", 0, false, ts));
    ASSERT_EQ(FIRC_IFACE_OTHER, firc_iface_role_for_test("tunvlessx", 0, false, ts));
    ASSERT_EQ(FIRC_IFACE_OTHER, firc_iface_role_for_test("tunvless01", 0, false, ts));
    ASSERT_EQ(FIRC_IFACE_OTHER, firc_iface_role_for_test("tunvless100", 0, false, ts));
    ASSERT_EQ(FIRC_IFACE_TUNNEL, firc_iface_role_for_test("tunvless99", 0, false, ts));
    ASSERT_EQ(FIRC_IFACE_OTHER, firc_iface_role_for_test("radio0", 0, false, ts));
    ASSERT_STR_EQ("tunnel", firc_iface_role_name(FIRC_IFACE_TUNNEL));
    ASSERT_STR_EQ("wan", firc_iface_role_name(FIRC_IFACE_WAN));
    ASSERT_STR_EQ("lan", firc_iface_role_name(FIRC_IFACE_LAN));
    ASSERT_STR_EQ("other", firc_iface_role_name(FIRC_IFACE_OTHER));
    PASS();
}

/* Catches: a device's role taken from its tunvless or opkgtun name instead of tunnels.yaml. */
TEST iface_role_by_configuration(void) {
    const firc_tunnels_t *ts = one_tunnel("tunvless10");
    ASSERT_EQ(FIRC_IFACE_OTHER, firc_iface_role_for_test("opkgtun10", 0, false, ts));
    ASSERT_EQ(FIRC_IFACE_TUNNEL, firc_iface_role_for_test("opkgtun10", IFF_POINTOPOINT, false, ts));
    ASSERT_EQ(FIRC_IFACE_TUNNEL, firc_iface_role_for_test("tunvless10", 0, false, ts));
    ASSERT_EQ(FIRC_IFACE_OTHER, firc_iface_role_for_test("tunvless3", 0, false, ts));
    ASSERT_EQ(FIRC_IFACE_TUNNEL, firc_iface_role_for_test("opkgtun10", 0, false, one_tunnel("opkgtun10")));
    ASSERT_EQ(FIRC_IFACE_OTHER, firc_iface_role_for_test("tunvless10", 0, false, NULL));
    PASS();
}

/* Catches: a hidden name listed, a shown one dropped, a name listed twice, the order changed, a role, description or NDMS name lost, or a kernel pseudo-device NDMS does not know listed. */
TEST the_list_holds_what_ndms_knows_and_every_tunnel(void) {
    static const stub_if_t ifs[] = {{"lo", 0},       {"br0", 0},       {"ra0", 0},      {"ppp0", IFF_POINTOPOINT},
                                    {"br0", 0},      {"ezcfg0", 0},    {"rai1.2", 0},   {"nwg1", IFF_POINTOPOINT},
                                    {"ppp0", IFF_POINTOPOINT},         {"eth2.1", 0},   {"tunl0", 0},
                                    {"sit0", 0},     {"ip6tnl0", 0},   {"dummy0", 0},   {"apcli0", 0},
                                    {"tunvless0", 0}, {NULL, 0}};
    static const stub_kn_t kn[] = {{"ppp0", "Broadband", "PPPoE0", true},
                                   {"br0", "", "", false},
                                   {"eth2.1", "", "GigabitEthernet0/Vlan1", false},
                                   {"apcli0", "", "WifiMaster0/WifiStation0", false},
                                   {NULL, NULL, NULL, false}};
    g_ifs = ifs;
    g_kn = kn;
    firc_iface_info_t *ifs_out = NULL;
    size_t n = 0;
    ASSERT_EQ(FIRC_OK, list_with_aliases(&ifs_out, &n));
    static const char *const ids[] = {"br0", "ppp0", "nwg1", "eth2.1", "apcli0", "tunvless0"};
    static const firc_iface_role_t roles[] = {FIRC_IFACE_LAN, FIRC_IFACE_WAN, FIRC_IFACE_TUNNEL,
                                              FIRC_IFACE_OTHER, FIRC_IFACE_OTHER, FIRC_IFACE_TUNNEL};
    ASSERT_EQ_FMT(sizeof(ids) / sizeof(ids[0]), n, "%zu");
    for (size_t i = 0; i < n; i++) {
        ASSERT_STR_EQ(ids[i], ifs_out[i].id);
        ASSERT_EQm(ids[i], roles[i], ifs_out[i].role);
    }
    ASSERT_STR_EQ("Broadband", ifs_out[1].name);
    ASSERT_STR_EQ("PPPoE0", ifs_out[1].ndms_name);
    ASSERT_STR_EQ("", ifs_out[0].name);
    ASSERT_STR_EQ("", ifs_out[0].ndms_name);
    free(ifs_out);
    PASS();
}

/* Catches: an unreachable RCI hiding every interface but the tunnels, or the shape rules not applied then. */
TEST without_ndms_data_the_list_falls_back_to_the_shape_rules(void) {
    static const stub_if_t ifs[] = {{"lo", 0}, {"br0", 0}, {"ra0", 0}, {"tunl0", 0}, {"eth2.1", 0},
                                    {"nwg1", IFF_POINTOPOINT}, {NULL, 0}};
    static const stub_kn_t none[] = {{NULL, NULL, NULL, false}};
    g_ifs = ifs;
    g_kn = none;
    firc_iface_info_t *ifs_out = NULL;
    size_t n = 0;
    ASSERT_EQ(FIRC_OK, list_with_aliases(&ifs_out, &n));
    static const char *const ids[] = {"br0", "tunl0", "eth2.1", "nwg1"};
    ASSERT_EQ_FMT(sizeof(ids) / sizeof(ids[0]), n, "%zu");
    for (size_t i = 0; i < n; i++) { ASSERT_STR_EQ(ids[i], ifs_out[i].id); }
    free(ifs_out);
    PASS();
}

static const cJSON *iface_item(const cJSON *out, const char *id) {
    const cJSON *it;
    cJSON_ArrayForEach(it, cJSON_GetObjectItemCaseSensitive(out, "interfaces")) {
        const cJSON *v = cJSON_GetObjectItemCaseSensitive(it, "id");
        if (cJSON_IsString(v) && strcmp(v->valuestring, id) == 0) { return it; }
    }
    return NULL;
}

/* Catches: a role missing from an answer, the description and NDMS name merged into one field, an empty one sent, or the uplink flag still sent. */
TEST the_interfaces_route_answers_role_description_and_ndms_name(void) {
    harness_t *h = harness_start(false);
    ASSERT(h != NULL);
    static const stub_if_t ifs[] = {{"lo", 0}, {"eth3", 0}, {"br0", 0}, {"ra0", 0}, {NULL, 0}};
    g_ifs = ifs;
    static const stub_kn_t kn[] = {{"eth3", "", "GigabitEthernet1", true}, {"br0", "", "", false},
                                   {NULL, NULL, NULL, false}};
    g_kn = kn;

    cJSON *out = NULL;
    ASSERT_EQ(200, do_request("GET", "/api/v1/system/interfaces", NULL, &out));
    ASSERT_EQ(6, cJSON_GetArraySize(cJSON_GetObjectItemCaseSensitive(out, "interfaces")));
    const cJSON *eth3 = iface_item(out, "eth3");
    ASSERT(eth3 != NULL);
    ASSERT_STR_EQ("wan", cJSON_GetObjectItemCaseSensitive(eth3, "role")->valuestring);
    ASSERT_STR_EQ("GigabitEthernet1", cJSON_GetObjectItemCaseSensitive(eth3, "ndmsName")->valuestring);
    ASSERT_EQ(NULL, cJSON_GetObjectItemCaseSensitive(eth3, "name"));
    ASSERT_EQ(NULL, cJSON_GetObjectItemCaseSensitive(eth3, "uplinkOnly"));
    const cJSON *br0 = iface_item(out, "br0");
    ASSERT_STR_EQ("lan", cJSON_GetObjectItemCaseSensitive(br0, "role")->valuestring);
    ASSERT_EQ(NULL, cJSON_GetObjectItemCaseSensitive(br0, "ndmsName"));
    ASSERT_EQ(NULL, cJSON_GetObjectItemCaseSensitive(iface_item(out, "blackhole"), "role"));
    ASSERT_EQ(NULL, cJSON_GetObjectItemCaseSensitive(iface_item(out, "block"), "role"));
    ASSERT(iface_item(out, "dns") != NULL);
    ASSERT_EQ(NULL, cJSON_GetObjectItemCaseSensitive(iface_item(out, "dns"), "role"));
    const cJSON *arr = cJSON_GetObjectItemCaseSensitive(out, "interfaces");
    ASSERT_STR_EQ("dns", cJSON_GetObjectItemCaseSensitive(cJSON_GetArrayItem(arr, 2), "id")->valuestring);
    ASSERT_STR_EQ("hosts", cJSON_GetObjectItemCaseSensitive(cJSON_GetArrayItem(arr, 3), "id")->valuestring);
    ASSERT_EQ(NULL, cJSON_GetObjectItemCaseSensitive(iface_item(out, "hosts"), "role"));
    ASSERT_EQ(NULL, iface_item(out, "lo"));
    cJSON_Delete(out);

    g_ifs = NULL;
    harness_stop(h);
    PASS();
}

typedef struct iface_call {
    pthread_t th;
    int status;
    cJSON *out;
} iface_call_t;

static void *iface_call_thread(void *ud) {
    iface_call_t *c = ud;
    c->status = do_request("GET", "/api/v1/system/interfaces", NULL, &c->out);
    return NULL;
}

static int64_t mono_ms(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (int64_t)ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
}

static void wait_kn_calls(int n) {
    for (int i = 0; i < 200 && atomic_load(&g_kn_calls) < n; i++) {
        struct timespec ts = {0, 5000000};
        nanosleep(&ts, NULL);
    }
}

static const stub_kn_t g_kn_broadband[] = {{"ppp0", "Broadband", "PPPoE0", true}, {NULL, NULL, NULL, false}};
static const stub_if_t g_ifs_ppp0[] = {{"ppp0", 0}, {NULL, 0}};

/* Catches: the interface list reading RCI on the loop thread, so a slow ndm stalls every other request. */
TEST a_slow_rci_does_not_hold_up_the_loop(void) {
    harness_t *h = harness_start(false);
    ASSERT(h != NULL);
    g_ifs = g_ifs_ppp0;
    g_kn = g_kn_broadband;
    g_kn_delay_ms = 800;
    iface_call_t c = {0};
    pthread_create(&c.th, NULL, iface_call_thread, &c);
    wait_kn_calls(1);

    int64_t t0 = mono_ms();
    cJSON *ev = NULL;
    int ev_status = do_request("GET", "/api/v1/system/events", NULL, &ev);
    int64_t took = mono_ms() - t0;
    cJSON_Delete(ev);
    pthread_join(c.th, NULL);

    ASSERT_EQ(200, ev_status);
    ASSERT_LT(took, 400);
    ASSERT_EQ(200, c.status);
    const cJSON *ppp0 = iface_item(c.out, "ppp0");
    ASSERT(ppp0 != NULL);
    ASSERT_STR_EQ("Broadband", cJSON_GetObjectItemCaseSensitive(ppp0, "name")->valuestring);
    cJSON_Delete(c.out);
    harness_stop(h);
    PASS();
}

/* Catches: a second caller left unanswered, or each caller reading RCI again while one read is under way. */
TEST callers_at_once_share_one_rci_read(void) {
    harness_t *h = harness_start(false);
    ASSERT(h != NULL);
    g_ifs = g_ifs_ppp0;
    g_kn = g_kn_broadband;
    g_kn_delay_ms = 1000;
    iface_call_t a = {0};
    iface_call_t b = {0};
    pthread_create(&a.th, NULL, iface_call_thread, &a);
    wait_kn_calls(1);
    pthread_create(&b.th, NULL, iface_call_thread, &b);
    pthread_join(a.th, NULL);
    pthread_join(b.th, NULL);

    ASSERT_EQ(200, a.status);
    ASSERT_EQ(200, b.status);
    ASSERT(iface_item(a.out, "ppp0") != NULL);
    ASSERT(iface_item(b.out, "ppp0") != NULL);
    ASSERT_EQ(1, atomic_load(&g_kn_calls));
    cJSON_Delete(a.out);
    cJSON_Delete(b.out);
    harness_stop(h);
    PASS();
}

/* Catches: a stop during an RCI read freeing what the reader still writes, or leaking its caller. */
TEST a_stop_during_an_rci_read_waits_for_it(void) {
    harness_t *h = harness_start(false);
    ASSERT(h != NULL);
    g_ifs = g_ifs_ppp0;
    g_kn = g_kn_broadband;
    g_kn_delay_ms = 300;
    iface_call_t c = {0};
    pthread_create(&c.th, NULL, iface_call_thread, &c);
    wait_kn_calls(1);
    harness_stop(h);
    pthread_join(c.th, NULL);
    ASSERT(c.status != 200);
    cJSON_Delete(c.out);
    PASS();
}

static int64_t mono_s(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (int64_t)ts.tv_sec;
}

static firc_ip_t v4(const char *s) {
    firc_ip_t ip = {.len = 4};
    inet_pton(AF_INET, s, ip.b);
    return ip;
}

static void note_n(const char *name, const char *client, firc_id_t owner, bool blocked, int n, int64_t at) {
    firc_ip_t c = v4(client);
    for (int i = 0; i < n; i++) { firc_dnsstat_note(g_dnsstat, name, &c, owner, blocked, at); }
}

static double num(const cJSON *o, const char *key) {
    const cJSON *v = cJSON_GetObjectItemCaseSensitive(o, key);
    return cJSON_IsNumber(v) ? v->valuedouble : -1;
}

static const char *str(const cJSON *o, const char *key) {
    const cJSON *v = cJSON_GetObjectItemCaseSensitive(o, key);
    return cJSON_IsString(v) ? v->valuestring : "";
}

static const cJSON *rows_of(const cJSON *out) { return cJSON_GetObjectItemCaseSensitive(out, "rows"); }

static const cJSON *row(const cJSON *out, int i) { return cJSON_GetArrayItem(rows_of(out), i); }

static const firc_id_t NO_OWNER = {{0}};

/* Catches: rows not merged by name, totals or clients not narrowed to the device asked, or the window misreported. */
TEST dnsstats_aggregates_by_name_and_filters_by_device(void) {
    int64_t m = mono_s();
    g_dnsstat = firc_dnsstat_new(64);
    g_dnsstat_since = m - 600;
    note_n("a.test", "192.168.1.10", NO_OWNER, false, 3, m - 100);
    note_n("b.test", "192.168.1.10", NO_OWNER, true, 1, m - 90);
    note_n("a.test", "192.168.1.20", NO_OWNER, false, 1, m - 50);
    note_n("b.test", "192.168.1.20", NO_OWNER, false, 2, m - 40);
    harness_t *h = harness_start(false);
    ASSERT(h != NULL);
    int64_t now = (int64_t)time(NULL);

    cJSON *out = NULL;
    ASSERT_EQ(200, do_request("GET", "/api/v1/system/dnsstats", NULL, &out));
    ASSERT_EQ_FMT(86400.0, num(out, "window"), "%f");
    ASSERT_IN_RANGE((double)(now - 600), num(out, "since"), 2.0);
    ASSERT_IN_RANGE((double)now, num(out, "now"), 2.0);
    ASSERT_IN_RANGE(num(out, "now") - 600.0, num(out, "since"), 1.0);
    ASSERT_EQ_FMT(7.0, num(out, "queries"), "%f");
    ASSERT_EQ_FMT(1.0, num(out, "blocked"), "%f");
    ASSERT_EQ_FMT(2.0, num(out, "domains"), "%f");
    ASSERT_EQ_FMT(2.0, num(out, "matched"), "%f");
    ASSERT_EQ_FMT(0.0, num(out, "offset"), "%f");
    ASSERT_EQ_FMT(2, cJSON_GetArraySize(rows_of(out)), "%d");
    ASSERT_STR_EQ("a.test", str(row(out, 0), "name"));
    ASSERT_EQ_FMT(4.0, num(row(out, 0), "queries"), "%f");
    ASSERT_EQ_FMT(0.0, num(row(out, 0), "blocked"), "%f");
    ASSERT_IN_RANGE(num(out, "now") - 50.0, num(row(out, 0), "last"), 1.0);
    ASSERT_IN_RANGE((double)(now - 50), num(row(out, 0), "last"), 2.0);
    ASSERT(cJSON_IsNull(cJSON_GetObjectItemCaseSensitive(row(out, 0), "owner")));
    ASSERT_EQ_FMT(2.0, num(row(out, 0), "clientsTotal"), "%f");
    const cJSON *cl = cJSON_GetObjectItemCaseSensitive(row(out, 0), "clients");
    ASSERT_EQ_FMT(2, cJSON_GetArraySize(cl), "%d");
    ASSERT_STR_EQ("192.168.1.10", str(cJSON_GetArrayItem(cl, 0), "address"));
    ASSERT_EQ_FMT(3.0, num(cJSON_GetArrayItem(cl, 0), "queries"), "%f");
    ASSERT_STR_EQ("192.168.1.20", str(cJSON_GetArrayItem(cl, 1), "address"));
    ASSERT_EQ_FMT(1.0, num(cJSON_GetArrayItem(cl, 1), "queries"), "%f");
    ASSERT_STR_EQ("b.test", str(row(out, 1), "name"));
    ASSERT_EQ_FMT(3.0, num(row(out, 1), "queries"), "%f");
    ASSERT_EQ_FMT(1.0, num(row(out, 1), "blocked"), "%f");
    ASSERT_IN_RANGE((double)(now - 40), num(row(out, 1), "last"), 2.0);
    cJSON_Delete(out);

    ASSERT_EQ(200, do_request("GET", "/api/v1/system/dnsstats?device=192.168.1.20", NULL, &out));
    ASSERT_EQ_FMT(3.0, num(out, "queries"), "%f");
    ASSERT_EQ_FMT(0.0, num(out, "blocked"), "%f");
    ASSERT_EQ_FMT(2.0, num(out, "domains"), "%f");
    ASSERT_STR_EQ("b.test", str(row(out, 0), "name"));
    ASSERT_EQ_FMT(2.0, num(row(out, 0), "queries"), "%f");
    ASSERT_EQ_FMT(0.0, num(row(out, 0), "blocked"), "%f");
    ASSERT_EQ_FMT(1.0, num(row(out, 0), "clientsTotal"), "%f");
    cl = cJSON_GetObjectItemCaseSensitive(row(out, 0), "clients");
    ASSERT_EQ_FMT(1, cJSON_GetArraySize(cl), "%d");
    ASSERT_STR_EQ("192.168.1.20", str(cJSON_GetArrayItem(cl, 0), "address"));
    ASSERT_STR_EQ("a.test", str(row(out, 1), "name"));
    ASSERT_EQ_FMT(1.0, num(row(out, 1), "queries"), "%f");
    cJSON_Delete(out);

    ASSERT_EQ(200, do_request("GET", "/api/v1/system/dnsstats?device=::ffff:192.168.1.20", NULL, &out));
    ASSERT_EQ_FMT(3.0, num(out, "queries"), "%f");
    ASSERT_STR_EQ("b.test", str(row(out, 0), "name"));
    ASSERT_EQ_FMT(2.0, num(row(out, 0), "queries"), "%f");
    ASSERT_STR_EQ("192.168.1.20", str(cJSON_GetArrayItem(cJSON_GetObjectItemCaseSensitive(row(out, 0), "clients"), 0), "address"));
    cJSON_Delete(out);

    ASSERT_EQ(200, do_request("GET", "/api/v1/system/dnsstats?device=192.168.1.10,192.168.1.99", NULL, &out));
    ASSERT_EQ_FMT(4.0, num(out, "queries"), "%f");
    ASSERT_EQ_FMT(1.0, num(out, "blocked"), "%f");
    ASSERT_STR_EQ("a.test", str(row(out, 0), "name"));
    ASSERT_EQ_FMT(3.0, num(row(out, 0), "queries"), "%f");
    ASSERT_IN_RANGE((double)(now - 100), num(row(out, 0), "last"), 2.0);
    ASSERT_EQ_FMT(1.0, num(row(out, 1), "blocked"), "%f");
    cJSON_Delete(out);

    ASSERT_EQ(200, do_request("GET", "/api/v1/system/dnsstats?device=10.9.9.9", NULL, &out));
    ASSERT_EQ_FMT(0.0, num(out, "queries"), "%f");
    ASSERT_EQ_FMT(0.0, num(out, "domains"), "%f");
    ASSERT_EQ_FMT(0, cJSON_GetArraySize(rows_of(out)), "%d");
    cJSON_Delete(out);
    harness_stop(h);
    PASS();
}

/* Catches: rows out of order, a tie not broken by name, an offset or limit misapplied, or a search that narrows the totals. */
TEST dnsstats_pages_and_searches(void) {
    int64_t m = mono_s();
    g_dnsstat = firc_dnsstat_new(64);
    static const int order[] = {3, 9, 0, 6, -1, 1, 8, 4, 2, 7, 5};
    for (size_t j = 0; j < sizeof(order) / sizeof(order[0]); j++) {
        int i = order[j];
        if (i < 0) {
            note_n("other.example", "192.168.1.10", NO_OWNER, false, 5, m);
            continue;
        }
        char name[24];
        snprintf(name, sizeof(name), "n%d.test", i);
        note_n(name, "192.168.1.10", NO_OWNER, false, i + 1, m);
    }
    harness_t *h = harness_start(false);
    ASSERT(h != NULL);

    cJSON *out = NULL;
    ASSERT_EQ(200, do_request("GET", "/api/v1/system/dnsstats?offset=2&limit=3", NULL, &out));
    ASSERT_EQ_FMT(11.0, num(out, "matched"), "%f");
    ASSERT_EQ_FMT(2.0, num(out, "offset"), "%f");
    ASSERT_EQ_FMT(60.0, num(out, "queries"), "%f");
    ASSERT_EQ_FMT(3, cJSON_GetArraySize(rows_of(out)), "%d");
    ASSERT_STR_EQ("n7.test", str(row(out, 0), "name"));
    ASSERT_STR_EQ("n6.test", str(row(out, 1), "name"));
    ASSERT_STR_EQ("n5.test", str(row(out, 2), "name"));
    cJSON_Delete(out);

    ASSERT_EQ(200, do_request("GET", "/api/v1/system/dnsstats?offset=5&limit=3", NULL, &out));
    ASSERT_STR_EQ("n4.test", str(row(out, 0), "name"));
    ASSERT_STR_EQ("other.example", str(row(out, 1), "name"));
    ASSERT_STR_EQ("n3.test", str(row(out, 2), "name"));
    cJSON_Delete(out);

    ASSERT_EQ(200, do_request("GET", "/api/v1/system/dnsstats?q=EXAM", NULL, &out));
    ASSERT_EQ_FMT(1.0, num(out, "matched"), "%f");
    ASSERT_EQ_FMT(11.0, num(out, "domains"), "%f");
    ASSERT_EQ_FMT(60.0, num(out, "queries"), "%f");
    ASSERT_EQ_FMT(1, cJSON_GetArraySize(rows_of(out)), "%d");
    ASSERT_STR_EQ("other.example", str(row(out, 0), "name"));
    cJSON_Delete(out);

    ASSERT_EQ(200, do_request("GET", "/api/v1/system/dnsstats?limit=0", NULL, &out));
    ASSERT_EQ_FMT(11, cJSON_GetArraySize(rows_of(out)), "%d");
    ASSERT_STR_EQ("n9.test", str(row(out, 0), "name"));
    ASSERT_STR_EQ("n0.test", str(row(out, 10), "name"));
    cJSON_Delete(out);

    ASSERT_EQ(200, do_request("GET", "/api/v1/system/dnsstats?offset=500&limit=50", NULL, &out));
    ASSERT_EQ_FMT(0, cJSON_GetArraySize(rows_of(out)), "%d");
    cJSON_Delete(out);
    ASSERT_EQ(400, do_request("GET", "/api/v1/system/dnsstats?offset=501&limit=50", NULL, &out));
    ASSERT(strstr(str(out, "error"), "offset") != NULL);
    cJSON_Delete(out);
    ASSERT_EQ(400, do_request("GET", "/api/v1/system/dnsstats?offset=51&limit=500", NULL, &out));
    cJSON_Delete(out);
    ASSERT_EQ(400, do_request("GET", "/api/v1/system/dnsstats?offset=501", NULL, &out));
    cJSON_Delete(out);

    ASSERT_EQ(200, do_request("GET", "/api/v1/system/dnsstats?offset=20", NULL, &out));
    ASSERT_EQ_FMT(0, cJSON_GetArraySize(rows_of(out)), "%d");
    ASSERT_EQ_FMT(11.0, num(out, "matched"), "%f");
    cJSON_Delete(out);

    ASSERT_EQ(400, do_request("GET", "/api/v1/system/dnsstats?limit=abc", NULL, &out));
    cJSON_Delete(out);
    ASSERT_EQ(400, do_request("GET", "/api/v1/system/dnsstats?offset=-1", NULL, &out));
    cJSON_Delete(out);
    harness_stop(h);
    PASS();
}

static const firc_id_t G1 = {{1, 1, 1, 1}};
static const firc_id_t G2 = {{2, 2, 2, 2}};

static firc_group_t *named_group(firc_id_t id, const char *name, const char *iface) {
    firc_group_t *g = firc_group_new();
    g->id = id;
    firc_strset(&g->name, name);
    firc_strset(&g->iface, iface);
    return g;
}

static void add_owner_groups(harness_t *h) {
    firc_app_add_group(h->app, named_group(G1, "first", "nwg0"));
    firc_app_add_group(h->app, named_group(G2, "block grp", "block"));
}

typedef struct {
    harness_t *h;
    bool remove;
    _Atomic int done;
} group_edit_t;

static void group_edit_on_loop(firc_loop_t *loop, void *ud) {
    (void)loop;
    group_edit_t *e = ud;
    if (e->remove) {
        firc_app_remove_group_by_id(e->h->app, G1);
    } else {
        firc_strset(&firc_ruleset_group_mut(firc_app_find_group_by_id(e->h->app, G1))->name, "renamed");
    }
    atomic_store(&e->done, 1);
}

static bool edit_g1(harness_t *h, bool remove) {
    group_edit_t e = {.h = h, .remove = remove};
    if (firc_loop_post(h->loop, group_edit_on_loop, &e) != FIRC_OK) { return false; }
    for (int i = 0; i < 200 && !atomic_load(&e.done); i++) {
        struct timespec ts = {0, 10000000};
        nanosleep(&ts, NULL);
    }
    return atomic_load(&e.done) != 0;
}

/* Catches: an owner frozen at the time of the query, a deleted group still named, or the owner not the newest client's. */
TEST dnsstats_names_the_owner_at_read_time(void) {
    int64_t m = mono_s();
    g_dnsstat = firc_dnsstat_new(64);
    note_n("x.test", "192.168.1.10", G1, false, 1, m - 100);
    note_n("x.test", "192.168.1.20", G2, true, 1, m - 50);
    note_n("y.test", "192.168.1.10", NO_OWNER, false, 1, m - 40);
    g_before_loop = add_owner_groups;
    harness_t *h = harness_start(false);
    ASSERT(h != NULL);

    cJSON *out = NULL;
    ASSERT_EQ(200, do_request("GET", "/api/v1/system/dnsstats", NULL, &out));
    ASSERT_STR_EQ("x.test", str(row(out, 0), "name"));
    const cJSON *o = cJSON_GetObjectItemCaseSensitive(row(out, 0), "owner");
    ASSERT_STR_EQ("02020202", str(o, "id"));
    ASSERT_STR_EQ("block grp", str(o, "name"));
    ASSERT_STR_EQ("block", str(o, "interface"));
    ASSERT(cJSON_IsTrue(cJSON_GetObjectItemCaseSensitive(o, "blocked")));
    ASSERT_STR_EQ("y.test", str(row(out, 1), "name"));
    ASSERT(cJSON_IsNull(cJSON_GetObjectItemCaseSensitive(row(out, 1), "owner")));
    cJSON_Delete(out);

    ASSERT_EQ(200, do_request("GET", "/api/v1/system/dnsstats?device=192.168.1.10", NULL, &out));
    o = cJSON_GetObjectItemCaseSensitive(row(out, 0), "owner");
    ASSERT_STR_EQ("01010101", str(o, "id"));
    ASSERT_STR_EQ("first", str(o, "name"));
    ASSERT_STR_EQ("nwg0", str(o, "interface"));
    ASSERT(cJSON_IsFalse(cJSON_GetObjectItemCaseSensitive(o, "blocked")));
    cJSON_Delete(out);

    ASSERT(edit_g1(h, false));
    ASSERT_EQ(200, do_request("GET", "/api/v1/system/dnsstats?device=192.168.1.10", NULL, &out));
    ASSERT_STR_EQ("renamed", str(cJSON_GetObjectItemCaseSensitive(row(out, 0), "owner"), "name"));
    cJSON_Delete(out);

    ASSERT(edit_g1(h, true));
    ASSERT_EQ(200, do_request("GET", "/api/v1/system/dnsstats?device=192.168.1.10", NULL, &out));
    ASSERT_STR_EQ("x.test", str(row(out, 0), "name"));
    ASSERT(cJSON_IsNull(cJSON_GetObjectItemCaseSensitive(row(out, 0), "owner")));
    cJSON_Delete(out);
    harness_stop(h);
    PASS();
}

static int get_body(const char *path, char *body, size_t cap) {
    int fd = connect_tcp(TEST_PORT);
    if (fd < 0) { return -1; }
    char req[1024];
    snprintf(req, sizeof(req), "GET %s HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n", path);
    if (send(fd, req, strlen(req), 0) <= 0) {
        close(fd);
        return -1;
    }
    char resp[16384];
    ssize_t got = recv_response(fd, resp, sizeof(resp));
    close(fd);
    if (got <= 0) { return -1; }
    snprintf(body, cap, "%s", body_of(resp));
    return status_code_of(resp);
}

static void add_quoted_group(harness_t *h) { firc_app_add_group(h->app, named_group(G1, "g \"1\"", "nwg0")); }

/* Catches: a row written with other keys, order, number form or string escapes than the API has always answered. */
TEST dnsstats_answers_the_exact_bytes(void) {
    int64_t m = mono_s();
    g_dnsstat = firc_dnsstat_new(64);
    g_dnsstat_since = m - 600;
    const char *odd = "q\"b\\s\x01\b\f\n\r\t\x7f\xc3\xa9.test";
    firc_ip_t six = {.len = 16};
    inet_pton(AF_INET6, "fd00::5", six.b);
    for (int i = 0; i < 3; i++) { firc_dnsstat_note(g_dnsstat, odd, &six, NO_OWNER, true, m - 200); }
    note_n(odd, "192.168.1.10", G1, false, 2, m - 100);
    note_n("plain.test", "192.168.1.10", NO_OWNER, false, 1, m - 50);
    g_before_loop = add_quoted_group;
    harness_t *h = harness_start(false);
    ASSERT(h != NULL);

    char body[4096], want[4096];
    int64_t before = 0, after = 1;
    for (int tries = 0; tries < 5 && before != after; tries++) {
        before = mono_s();
        ASSERT_EQ(200, get_body("/api/v1/system/dnsstats", body, sizeof(body)));
        after = mono_s();
    }
    ASSERT_EQ(before, after);
    const char *at = strstr(body, "\"now\":");
    ASSERT(at != NULL);
    long long now = strtoll(at + 6, NULL, 10), to_unix = now - (long long)before;
    snprintf(want, sizeof(want),
             "{\"enabled\":true,\"window\":86400,\"now\":%lld,\"since\":%lld,\"queries\":6,\"blocked\":3,\"domains\":2,\"rows\":["
             "{\"name\":\"q\\\"b\\\\s\\u0001\\b\\f\\n\\r\\t\x7f\xc3\xa9.test\",\"queries\":5,\"blocked\":3,\"last\":%lld,"
             "\"owner\":{\"id\":\"01010101\",\"name\":\"g \\\"1\\\"\",\"interface\":\"nwg0\",\"blocked\":false},"
             "\"clients\":[{\"address\":\"fd00::5\",\"queries\":3},{\"address\":\"192.168.1.10\",\"queries\":2}],"
             "\"clientsTotal\":2},"
             "{\"name\":\"plain.test\",\"queries\":1,\"blocked\":0,\"last\":%lld,\"owner\":null,"
             "\"clients\":[{\"address\":\"192.168.1.10\",\"queries\":1}],\"clientsTotal\":1}"
             "],\"matched\":2,\"offset\":0}",
             now, (long long)(m - 600) + to_unix, (long long)(m - 100) + to_unix, (long long)(m - 50) + to_unix);
    ASSERT_STR_EQ(want, body);
    harness_stop(h);
    PASS();
}

/* Catches: an address that does not parse, or a list cut short, answered as a device that asked nothing. */
TEST dnsstats_refuses_a_bad_device_address(void) {
    g_dnsstat = firc_dnsstat_new(64);
    note_n("a.test", "192.168.1.10", NO_OWNER, false, 1, mono_s());
    harness_t *h = harness_start(false);
    ASSERT(h != NULL);
    cJSON *out = NULL;
    ASSERT_EQ(400, do_request("GET", "/api/v1/system/dnsstats?device=192.168.1.10,nope", NULL, &out));
    ASSERT(strstr(str(out, "error"), "nope") != NULL);
    cJSON_Delete(out);
    ASSERT_EQ(400, do_request("GET", "/api/v1/system/dnsstats?device=192.168.1.300", NULL, &out));
    ASSERT(strstr(str(out, "error"), "192.168.1.300") != NULL);
    cJSON_Delete(out);
    ASSERT_EQ(400, do_request("GET", "/api/v1/system/dnsstats?device=192.168.1.10,", NULL, &out));
    cJSON_Delete(out);
    char path[1024] = "/api/v1/system/dnsstats?device=10.0.0.1";
    for (int i = 2; i <= 13; i++) {
        size_t l = strlen(path);
        snprintf(path + l, sizeof(path) - l, ",10.0.0.%d", i);
    }
    ASSERT_EQ(400, do_request("GET", path, NULL, &out));
    cJSON_Delete(out);
    snprintf(path, sizeof(path), "/api/v1/system/dnsstats?device=");
    for (int i = 0; i < 11; i++) { strcat(path, "0000:0000:0000:0000:0000:ffff:192.168.100.100,"); }
    strcat(path, "::1:2:3");
    ASSERT_EQm("a value cut at 511 bytes to ::1:2", 400, do_request("GET", path, NULL, &out));
    cJSON_Delete(out);
    snprintf(path, sizeof(path), "/api/v1/system/dnsstats?device=");
    for (int i = 0; i < 11; i++) { strcat(path, "1111:2222:3333:4444:5555:6666:7777:8888,"); }
    strcat(path, "::1");
    ASSERT_EQm("twelve full v6 addresses fit", 200, do_request("GET", path, NULL, &out));
    cJSON_Delete(out);
    harness_stop(h);
    PASS();
}

/* Catches: every client listed for a busy name, the wrong sixteen kept, or clientsTotal counting only those listed. */
TEST dnsstats_caps_clients_per_row(void) {
    int64_t m = mono_s();
    g_dnsstat = firc_dnsstat_new(64);
    for (int i = 1; i <= 20; i++) {
        char c[16];
        snprintf(c, sizeof(c), "10.0.0.%d", i);
        note_n("many.test", c, NO_OWNER, false, i, m);
    }
    harness_t *h = harness_start(false);
    ASSERT(h != NULL);
    cJSON *out = NULL;
    ASSERT_EQ(200, do_request("GET", "/api/v1/system/dnsstats", NULL, &out));
    ASSERT_EQ_FMT(210.0, num(row(out, 0), "queries"), "%f");
    ASSERT_EQ_FMT(20.0, num(row(out, 0), "clientsTotal"), "%f");
    const cJSON *cl = cJSON_GetObjectItemCaseSensitive(row(out, 0), "clients");
    ASSERT_EQ_FMT(16, cJSON_GetArraySize(cl), "%d");
    for (int i = 0; i < 16; i++) {
        char want[16];
        snprintf(want, sizeof(want), "10.0.0.%d", 20 - i);
        ASSERT_STR_EQ(want, str(cJSON_GetArrayItem(cl, i), "address"));
        ASSERT_EQ_FMT((double)(20 - i), num(cJSON_GetArrayItem(cl, i), "queries"), "%f");
    }
    cJSON_Delete(out);
    harness_stop(h);
    PASS();
}

/* Catches: reverse lookups shown or counted by default, a name merely containing arpa hidden, or arpa=1 ignored. */
TEST dnsstats_hides_arpa_unless_asked(void) {
    int64_t m = mono_s();
    g_dnsstat = firc_dnsstat_new(64);
    note_n("a.test", "192.168.1.10", NO_OWNER, false, 2, m);
    note_n("10.1.168.192.in-addr.arpa", "192.168.1.10", NO_OWNER, false, 2, m);
    note_n("10.1.168.192.in-addr.arpa", "192.168.1.10", NO_OWNER, true, 1, m);
    note_n("arpa.example", "192.168.1.10", NO_OWNER, false, 1, m);
    harness_t *h = harness_start(false);
    ASSERT(h != NULL);
    cJSON *out = NULL;
    const char *paths[] = {"/api/v1/system/dnsstats", "/api/v1/system/dnsstats?device=192.168.1.10"};
    for (int i = 0; i < 2; i++) {
        ASSERT_EQ(200, do_request("GET", paths[i], NULL, &out));
        ASSERT_EQ_FMT(3.0, num(out, "queries"), "%f");
        ASSERT_EQ_FMT(0.0, num(out, "blocked"), "%f");
        ASSERT_EQ_FMT(2.0, num(out, "domains"), "%f");
        ASSERT_EQ_FMT(2.0, num(out, "matched"), "%f");
        ASSERT_EQ_FMT(2, cJSON_GetArraySize(rows_of(out)), "%d");
        ASSERT_STR_EQ("a.test", str(row(out, 0), "name"));
        ASSERT_STR_EQ("arpa.example", str(row(out, 1), "name"));
        cJSON_Delete(out);
    }
    ASSERT_EQ(200, do_request("GET", "/api/v1/system/dnsstats?arpa=1", NULL, &out));
    ASSERT_EQ_FMT(6.0, num(out, "queries"), "%f");
    ASSERT_EQ_FMT(1.0, num(out, "blocked"), "%f");
    ASSERT_EQ_FMT(3.0, num(out, "domains"), "%f");
    ASSERT_EQ_FMT(3, cJSON_GetArraySize(rows_of(out)), "%d");
    ASSERT_STR_EQ("10.1.168.192.in-addr.arpa", str(row(out, 0), "name"));
    ASSERT_EQ_FMT(1.0, num(row(out, 0), "blocked"), "%f");
    cJSON_Delete(out);
    ASSERT_EQ(200, do_request("GET", "/api/v1/system/dnsstats?arpa=true", NULL, &out));
    ASSERT_EQ_FMT(3.0, num(out, "queries"), "%f");
    cJSON_Delete(out);
    harness_stop(h);
    PASS();
}

/* Catches: queries of evicted reverse-lookup keys left in the default totals. */
TEST dnsstats_default_totals_exclude_evicted_arpa(void) {
    int64_t m = mono_s();
    g_dnsstat = firc_dnsstat_new(2);
    note_n("1.0.0.10.in-addr.arpa", "192.168.1.10", NO_OWNER, true, 1, m);
    note_n("2.0.0.10.in-addr.arpa", "192.168.1.10", NO_OWNER, false, 1, m);
    note_n("a.test", "192.168.1.10", NO_OWNER, false, 3, m);
    note_n("b.test", "192.168.1.10", NO_OWNER, false, 2, m);
    harness_t *h = harness_start(false);
    ASSERT(h != NULL);
    cJSON *out = NULL;
    ASSERT_EQ(200, do_request("GET", "/api/v1/system/dnsstats", NULL, &out));
    ASSERT_EQ_FMT(5.0, num(out, "queries"), "%f");
    ASSERT_EQ_FMT(0.0, num(out, "blocked"), "%f");
    ASSERT_EQ_FMT(2.0, num(out, "domains"), "%f");
    cJSON_Delete(out);
    ASSERT_EQ(200, do_request("GET", "/api/v1/system/dnsstats?arpa=1", NULL, &out));
    ASSERT_EQ_FMT(7.0, num(out, "queries"), "%f");
    ASSERT_EQ_FMT(1.0, num(out, "blocked"), "%f");
    cJSON_Delete(out);
    harness_stop(h);
    PASS();
}

/* Catches: the totals summed from the keys left, so queries of an evicted key drop out of the day. */
TEST dnsstats_totals_keep_what_eviction_dropped(void) {
    int64_t m = mono_s();
    g_dnsstat = firc_dnsstat_new(2);
    note_n("a.test", "192.168.1.10", NO_OWNER, false, 3, m);
    note_n("b.test", "192.168.1.10", NO_OWNER, true, 2, m);
    note_n("c.test", "192.168.1.10", NO_OWNER, false, 1, m);
    harness_t *h = harness_start(false);
    ASSERT(h != NULL);
    cJSON *out = NULL;
    ASSERT_EQ(200, do_request("GET", "/api/v1/system/dnsstats", NULL, &out));
    ASSERT_EQ_FMT(6.0, num(out, "queries"), "%f");
    ASSERT_EQ_FMT(2.0, num(out, "blocked"), "%f");
    ASSERT_EQ_FMT(2.0, num(out, "domains"), "%f");
    ASSERT_EQ_FMT(2, cJSON_GetArraySize(rows_of(out)), "%d");
    ASSERT_STR_EQ("a.test", str(row(out, 0), "name"));
    ASSERT_STR_EQ("c.test", str(row(out, 1), "name"));
    cJSON_Delete(out);
    ASSERT_EQ(200, do_request("GET", "/api/v1/system/dnsstats?device=192.168.1.10", NULL, &out));
    ASSERT_EQ_FMT(4.0, num(out, "queries"), "%f");
    ASSERT_EQ_FMT(0.0, num(out, "blocked"), "%f");
    cJSON_Delete(out);
    harness_stop(h);
    PASS();
}

/* Catches: a page edge inside a run of equal counts filled in visit order instead of by name. */
TEST dnsstats_breaks_ties_at_the_page_edge_by_name(void) {
    int64_t m = mono_s();
    g_dnsstat = firc_dnsstat_new(64);
    static const int order[] = {7, 2, 9, 0, 5, 3, 8, 1, 6, 4};
    for (size_t j = 0; j < sizeof(order) / sizeof(order[0]); j++) {
        char name[24];
        snprintf(name, sizeof(name), "t%d.test", order[j]);
        note_n(name, "192.168.1.10", NO_OWNER, false, 3, m);
    }
    note_n("hi.test", "192.168.1.10", NO_OWNER, false, 9, m);
    note_n("lo.test", "192.168.1.10", NO_OWNER, false, 1, m);
    note_n("mid.test", "192.168.1.10", NO_OWNER, false, 5, m);
    harness_t *h = harness_start(false);
    ASSERT(h != NULL);

    cJSON *out = NULL;
    ASSERT_EQ(200, do_request("GET", "/api/v1/system/dnsstats?limit=5", NULL, &out));
    ASSERT_EQ_FMT(13.0, num(out, "matched"), "%f");
    const char *first[] = {"hi.test", "mid.test", "t0.test", "t1.test", "t2.test"};
    ASSERT_EQ_FMT(5, cJSON_GetArraySize(rows_of(out)), "%d");
    for (int i = 0; i < 5; i++) { ASSERT_STR_EQ(first[i], str(row(out, i), "name")); }
    cJSON_Delete(out);

    ASSERT_EQ(200, do_request("GET", "/api/v1/system/dnsstats?offset=6&limit=3", NULL, &out));
    const char *later[] = {"t4.test", "t5.test", "t6.test"};
    ASSERT_EQ_FMT(3, cJSON_GetArraySize(rows_of(out)), "%d");
    for (int i = 0; i < 3; i++) { ASSERT_STR_EQ(later[i], str(row(out, i), "name")); }
    cJSON_Delete(out);

    ASSERT_EQ(200, do_request("GET", "/api/v1/system/dnsstats?offset=10&limit=5", NULL, &out));
    const char *last[] = {"t8.test", "t9.test", "lo.test"};
    ASSERT_EQ_FMT(3, cJSON_GetArraySize(rows_of(out)), "%d");
    for (int i = 0; i < 3; i++) { ASSERT_STR_EQ(last[i], str(row(out, i), "name")); }
    cJSON_Delete(out);
    harness_stop(h);
    PASS();
}

/* Catches: a name's sums, clients, search match or row carried from one request into the next. */
TEST dnsstats_requests_in_a_row_answer_apart(void) {
    int64_t m = mono_s();
    g_dnsstat = firc_dnsstat_new(64);
    note_n("a.test", "192.168.1.10", NO_OWNER, false, 3, m - 30);
    note_n("a.test", "192.168.1.20", NO_OWNER, false, 1, m - 20);
    note_n("b.test", "192.168.1.20", NO_OWNER, true, 2, m - 10);
    note_n("c.example", "192.168.1.10", NO_OWNER, false, 1, m - 10);
    note_n("1.0.168.192.in-addr.arpa", "192.168.1.10", NO_OWNER, false, 2, m - 10);
    harness_t *h = harness_start(false);
    ASSERT(h != NULL);

    cJSON *out = NULL;
    for (int pass = 0; pass < 2; pass++) {
        ASSERT_EQ(200, do_request("GET", "/api/v1/system/dnsstats?q=example", NULL, &out));
        ASSERT_EQ_FMT(3.0, num(out, "domains"), "%f");
        ASSERT_EQ_FMT(1.0, num(out, "matched"), "%f");
        ASSERT_EQ_FMT(1, cJSON_GetArraySize(rows_of(out)), "%d");
        ASSERT_STR_EQ("c.example", str(row(out, 0), "name"));
        ASSERT_EQ_FMT(1.0, num(row(out, 0), "queries"), "%f");
        cJSON_Delete(out);

        ASSERT_EQ(200, do_request("GET", "/api/v1/system/dnsstats", NULL, &out));
        ASSERT_EQ_FMT(3.0, num(out, "domains"), "%f");
        ASSERT_EQ_FMT(3.0, num(out, "matched"), "%f");
        ASSERT_EQ_FMT(7.0, num(out, "queries"), "%f");
        ASSERT_EQ_FMT(3, cJSON_GetArraySize(rows_of(out)), "%d");
        ASSERT_STR_EQ("a.test", str(row(out, 0), "name"));
        ASSERT_EQ_FMT(4.0, num(row(out, 0), "queries"), "%f");
        ASSERT_EQ_FMT(2.0, num(row(out, 0), "clientsTotal"), "%f");
        ASSERT_EQ_FMT(2, cJSON_GetArraySize(cJSON_GetObjectItemCaseSensitive(row(out, 0), "clients")), "%d");
        ASSERT_STR_EQ("b.test", str(row(out, 1), "name"));
        ASSERT_EQ_FMT(2.0, num(row(out, 1), "blocked"), "%f");
        cJSON_Delete(out);

        ASSERT_EQ(200, do_request("GET", "/api/v1/system/dnsstats?device=192.168.1.20", NULL, &out));
        ASSERT_EQ_FMT(3.0, num(out, "queries"), "%f");
        ASSERT_EQ_FMT(2.0, num(out, "domains"), "%f");
        ASSERT_EQ_FMT(2, cJSON_GetArraySize(rows_of(out)), "%d");
        ASSERT_STR_EQ("b.test", str(row(out, 0), "name"));
        ASSERT_STR_EQ("a.test", str(row(out, 1), "name"));
        ASSERT_EQ_FMT(1.0, num(row(out, 1), "queries"), "%f");
        ASSERT_EQ_FMT(1.0, num(row(out, 1), "clientsTotal"), "%f");
        cJSON_Delete(out);

        ASSERT_EQ(200, do_request("GET", "/api/v1/system/dnsstats?arpa=1&limit=1", NULL, &out));
        ASSERT_EQ_FMT(4.0, num(out, "domains"), "%f");
        ASSERT_EQ_FMT(4.0, num(out, "matched"), "%f");
        ASSERT_STR_EQ("a.test", str(row(out, 0), "name"));
        cJSON_Delete(out);

        ASSERT_EQ(200, do_request("GET", "/api/v1/system/dnsstats?offset=1&limit=1", NULL, &out));
        ASSERT_EQ_FMT(3.0, num(out, "domains"), "%f");
        ASSERT_EQ_FMT(1, cJSON_GetArraySize(rows_of(out)), "%d");
        ASSERT_STR_EQ("b.test", str(row(out, 0), "name"));
        const cJSON *cl = cJSON_GetObjectItemCaseSensitive(row(out, 0), "clients");
        ASSERT_EQ_FMT(1, cJSON_GetArraySize(cl), "%d");
        ASSERT_STR_EQ("192.168.1.20", str(cJSON_GetArrayItem(cl, 0), "address"));
        ASSERT_EQ_FMT(2.0, num(cJSON_GetArrayItem(cl, 0), "queries"), "%f");
        cJSON_Delete(out);
    }
    PASS();
}

static void stats_switchable(harness_t *h) {
    firc_settings_register_routes(h->tcp, &h->ctx);
    (void)firc_system_dnsstats_start(&h->ctx);
}

static void note_in(harness_t *h, const char *name, int64_t at) {
    firc_ip_t c = v4("192.168.1.10");
    firc_dnsstat_note(h->ctx.dnsstat, name, &c, NO_OWNER, false, at);
}

static int put_stats_off(bool off) {
    char body[96];
    snprintf(body, sizeof(body), "{\"settings\":{\"app.dnsProxy.disableStats\":%s}}", off ? "true" : "false");
    return do_request("PUT", "/api/v1/system/settings", body, NULL);
}

static bool off_body_is(const char *body, size_t offset) {
    const char *at = strstr(body, "\"now\":");
    if (at == NULL) { return false; }
    long long now = strtoll(at + 6, NULL, 10);
    char want[256];
    snprintf(want, sizeof(want),
             "{\"enabled\":false,\"window\":86400,\"now\":%lld,\"since\":%lld,\"queries\":0,\"blocked\":0,"
             "\"domains\":0,\"rows\":[],\"matched\":0,\"offset\":%zu}",
             now, now, offset);
    long long wall = (long long)time(NULL);
    return strcmp(want, body) == 0 && now <= wall && now >= wall - 5;
}

/* Catches: a switch-off that keeps the store or the route's scratch, or an off answer with other keys or counts. */
TEST switching_the_stats_off_frees_them_and_answers_zeros(void) {
    g_before_loop = stats_switchable;
    harness_t *h = harness_start(false);
    ASSERT(h != NULL);
    ASSERT(h->ctx.dnsstat != NULL);
    note_in(h, "a.test", mono_s());
    cJSON *out = NULL;
    ASSERT_EQ(200, do_request("GET", "/api/v1/system/dnsstats", NULL, &out));
    ASSERT(cJSON_IsTrue(cJSON_GetObjectItemCaseSensitive(out, "enabled")));
    ASSERT_EQ(1, (int)num(out, "queries"));
    cJSON_Delete(out);
    ASSERT(h->ctx.dnsstat_scratch != NULL);

    ASSERT_EQ(200, put_stats_off(true));
    ASSERT_EQ(NULL, h->ctx.dnsstat);
    ASSERT_EQ(NULL, h->ctx.dnsstat_scratch);
    char body[512];
    ASSERT_EQ(200, get_body("/api/v1/system/dnsstats?offset=3&limit=2&device=192.168.1.10", body, sizeof(body)));
    ASSERTm(body, off_body_is(body, 3));
    ASSERT_EQ(NULL, h->ctx.dnsstat_scratch);
    ASSERT_EQ(400, do_request("GET", "/api/v1/system/dnsstats?offset=501&limit=50", NULL, NULL));
    ASSERT_EQ(400, do_request("GET", "/api/v1/system/dnsstats?device=nope", NULL, NULL));
    harness_stop(h);
    PASS();
}

/* Catches: a switch-on that brings the old counts back, keeps the old since, or a reload that does not switch. */
TEST switching_the_stats_on_by_reload_starts_an_empty_day(void) {
    g_before_loop = stats_switchable;
    harness_t *h = harness_start(false);
    ASSERT(h != NULL);
    int64_t first_since = h->ctx.dnsstat_since_mono;
    note_in(h, "before.test", mono_s());
    ASSERT_EQ(200, put_stats_off(true));
    note_in(h, "while-off.test", mono_s());
    struct timespec pause = {1, 100000000};
    nanosleep(&pause, NULL);

    firc_app_config_t file;
    memset(&file, 0, sizeof(file));
    ASSERT_EQ(FIRC_OK, firc_app_config_copy(&file, firc_app_saved_settings(h->app)));
    file.dns_proxy.disable_stats = false;
    int64_t before = mono_s();
    ASSERT_EQ(FIRC_OK, firc_app_reload_settings(h->app, &file, NULL));
    int64_t after = mono_s();
    firc_app_config_clear(&file);
    ASSERT(h->ctx.dnsstat != NULL);
    ASSERT(h->ctx.dnsstat_since_mono >= before && h->ctx.dnsstat_since_mono <= after);
    ASSERT(h->ctx.dnsstat_since_mono > first_since);

    cJSON *out = NULL;
    ASSERT_EQ(200, do_request("GET", "/api/v1/system/dnsstats", NULL, &out));
    ASSERT(cJSON_IsTrue(cJSON_GetObjectItemCaseSensitive(out, "enabled")));
    ASSERT_EQ(0, (int)num(out, "queries"));
    ASSERT_EQ(0, cJSON_GetArraySize(rows_of(out)));
    double since_want = (double)(h->ctx.dnsstat_since_mono + ((int64_t)num(out, "now") - mono_s()));
    ASSERT(num(out, "since") >= since_want - 1 && num(out, "since") <= since_want + 1);
    cJSON_Delete(out);

    note_in(h, "after.test", mono_s());
    ASSERT_EQ(200, do_request("GET", "/api/v1/system/dnsstats", NULL, &out));
    ASSERT_EQ(1, (int)num(out, "queries"));
    ASSERT_EQ(1, cJSON_GetArraySize(rows_of(out)));
    ASSERT_STR_EQ("after.test", str(row(out, 0), "name"));
    cJSON_Delete(out);
    harness_stop(h);
    PASS();
}

/* Catches: a start with disableStats that still allocates the store, or a route that allocates scratch while off. */
TEST a_start_with_the_stats_off_allocates_nothing(void) {
    g_stats_off = true;
    g_before_loop = stats_switchable;
    harness_t *h = harness_start(false);
    ASSERT(h != NULL);
    ASSERT_EQ(NULL, h->ctx.dnsstat);
    char body[512];
    ASSERT_EQ(200, get_body("/api/v1/system/dnsstats", body, sizeof(body)));
    ASSERTm(body, off_body_is(body, 0));
    ASSERT_EQ(NULL, h->ctx.dnsstat_scratch);

    ASSERT_EQ(200, put_stats_off(false));
    ASSERT(h->ctx.dnsstat != NULL);
    cJSON *out = NULL;
    ASSERT_EQ(200, do_request("GET", "/api/v1/system/dnsstats", NULL, &out));
    ASSERT(cJSON_IsTrue(cJSON_GetObjectItemCaseSensitive(out, "enabled")));
    cJSON_Delete(out);
    harness_stop(h);
    PASS();
}

/* Catches: a store that could not be had answered as on, the PUT claiming it applied, or the same PUT not retrying. */
TEST a_switch_on_without_memory_stays_off(void) {
    g_stats_off = true;
    g_before_loop = stats_switchable;
    harness_t *h = harness_start(false);
    ASSERT(h != NULL);
    g_dnsstat_new_fails = true;
    ASSERT_EQ(500, put_stats_off(false));
    ASSERT_EQ(NULL, h->ctx.dnsstat);
    ASSERT(firc_app_running_settings(h->app)->dns_proxy.disable_stats);
    char body[512];
    ASSERT_EQ(200, get_body("/api/v1/system/dnsstats", body, sizeof(body)));
    ASSERTm(body, off_body_is(body, 0));

    g_dnsstat_new_fails = false;
    ASSERT_EQ(200, put_stats_off(false));
    ASSERT(h->ctx.dnsstat != NULL);
    cJSON *out = NULL;
    ASSERT_EQ(200, do_request("GET", "/api/v1/system/dnsstats", NULL, &out));
    ASSERT(cJSON_IsTrue(cJSON_GetObjectItemCaseSensitive(out, "enabled")));
    cJSON_Delete(out);
    harness_stop(h);
    PASS();
}

/* Catches: a start whose store could not be had leaving the running copy on, so the turn-on PUT changes nothing. */
TEST a_start_without_memory_is_turned_on_by_a_later_put(void) {
    g_dnsstat_new_fails = true;
    g_before_loop = stats_switchable;
    harness_t *h = harness_start(false);
    ASSERT(h != NULL);
    ASSERT_EQ(NULL, h->ctx.dnsstat);
    ASSERT(firc_app_running_settings(h->app)->dns_proxy.disable_stats);
    char body[512];
    ASSERT_EQ(200, get_body("/api/v1/system/dnsstats", body, sizeof(body)));
    ASSERTm(body, off_body_is(body, 0));

    g_dnsstat_new_fails = false;
    ASSERT_EQ(200, put_stats_off(false));
    ASSERT(h->ctx.dnsstat != NULL);
    cJSON *out = NULL;
    ASSERT_EQ(200, do_request("GET", "/api/v1/system/dnsstats", NULL, &out));
    ASSERT(cJSON_IsTrue(cJSON_GetObjectItemCaseSensitive(out, "enabled")));
    cJSON_Delete(out);
    harness_stop(h);
    PASS();
}

typedef struct {
    atomic_int policy;
    atomic_int asked;
    atomic_long delay_ms;
} hosts_rci_t;

static hosts_rci_t g_rci;

static firc_err_t hosts_get(void *ud, const char *path, char **body) {
    hosts_rci_t *r = ud;
    char doc[512];
    if (strcmp(path, "/rci/show/ip/hotspot") == 0) {
        atomic_fetch_add(&r->asked, 1);
        long ms = atomic_load(&r->delay_ms);
        if (ms > 0) {
            struct timespec ts = {ms / 1000, (ms % 1000) * 1000000L};
            nanosleep(&ts, NULL);
        }
        snprintf(doc, sizeof doc,
                 "{\"host\":[{\"mac\":\"AA:BB:CC:DD:EE:01\",\"name\":\"TV\",\"ip\":\"192.168.1.5\","
                 "\"policy\":\"%s\",\"active\":true,\"registered\":true}]}",
                 atomic_load(&r->policy) == 0 ? "Policy0" : "");
    } else if (strcmp(path, "/rci/show/rc/ip/policy") == 0) {
        snprintf(doc, sizeof doc, "{\"Policy0\":{\"description\":\"Kids\"}}");
    } else if (strcmp(path, "/rci/show/ip/policy") == 0) {
        snprintf(doc, sizeof doc, "{}");
    } else if (strcmp(path, "/rci/show/rc/ip/hotspot") == 0) {
        snprintf(doc, sizeof doc, "{\"policy\":[]}");
    } else {
        return FIRC_ERR_NOENT;
    }
    *body = strdup(doc);
    return *body != NULL ? FIRC_OK : FIRC_ERR_NOMEM;
}

static void rci_reset(long delay_ms) {
    atomic_store(&g_rci.policy, 0);
    atomic_store(&g_rci.asked, 0);
    atomic_store(&g_rci.delay_ms, delay_ms);
}

static bool rounds_reach(firc_kn_policies_t *p, uint64_t n) {
    for (int i = 0; i < 400 && firc_kn_policies_rounds(p) < n; i++) {
        struct timespec ts = {0, 5000000};
        nanosleep(&ts, NULL);
    }
    return firc_kn_policies_rounds(p) >= n;
}

static const char *tv_policy(const cJSON *out) {
    const cJSON *tv = cJSON_GetArrayItem(cJSON_GetObjectItemCaseSensitive(out, "hosts"), 0);
    const cJSON *pol = cJSON_GetObjectItemCaseSensitive(tv, "policy");
    return cJSON_IsString(pol) ? pol->valuestring : "(none)";
}

typedef struct {
    pthread_t th;
    int status;
    cJSON *out;
    int64_t took;
} timed_call_t;

static void *policies_call_thread(void *ud) {
    timed_call_t *c = ud;
    int64_t t0 = mono_ms();
    c->status = do_request("GET", "/api/v1/system/policies", NULL, &c->out);
    c->took = mono_ms() - t0;
    return NULL;
}

static bool asked_reach(int n) {
    for (int i = 0; i < 400 && atomic_load(&g_rci.asked) < n; i++) {
        struct timespec ts = {0, 5000000};
        nanosleep(&ts, NULL);
    }
    return atomic_load(&g_rci.asked) >= n;
}

/* catches: a stale list answered as it is, a fresh one asking for a round, two requests costing two rounds, or a slow tick */
TEST a_stale_host_list_is_read_again_before_the_answer(void) {
    rci_reset(0);
    firc_kn_policies_t *p = firc_kn_policies_start_for_test(hosts_get, &g_rci, 3600);
    ASSERT(p != NULL);
    g_policies = p;
    harness_t *h = harness_start(false);
    ASSERT(h != NULL);
    bool first = rounds_reach(p, 1);
    cJSON *a = NULL, *b = NULL, *c = NULL;
    int64_t t0 = mono_ms();
    int sa = do_request("GET", "/api/v1/system/hosts", NULL, &a);
    int64_t took_a = mono_ms() - t0;
    atomic_store(&g_rci.policy, 1);
    int sb = do_request("GET", "/api/v1/system/hosts", NULL, &b);
    uint64_t rounds_fresh = firc_kn_policies_rounds(p);
    atomic_store(&g_rci.delay_ms, 150);
    struct timespec ts = {5, 200000000L};
    nanosleep(&ts, NULL);
    timed_call_t pol = {0};
    pthread_create(&pol.th, NULL, policies_call_thread, &pol);
    bool woken = asked_reach(2);
    t0 = mono_ms();
    int sc = do_request("GET", "/api/v1/system/hosts", NULL, &c);
    int64_t took_c = mono_ms() - t0;
    pthread_join(pol.th, NULL);
    struct timespec settle = {0, 300000000L};
    nanosleep(&settle, NULL);
    uint64_t rounds_stale = firc_kn_policies_rounds(p);
    int asked = atomic_load(&g_rci.asked);
    harness_stop(h);
    firc_kn_policies_stop(p);
    g_policies = NULL;
    char pa[16], pb[16], pc[16];
    snprintf(pa, sizeof pa, "%s", tv_policy(a));
    snprintf(pb, sizeof pb, "%s", tv_policy(b));
    snprintf(pc, sizeof pc, "%s", tv_policy(c));
    cJSON_Delete(a);
    cJSON_Delete(b);
    cJSON_Delete(c);
    ASSERT(first);
    ASSERT_EQ(200, sa);
    ASSERT_EQ(200, sb);
    ASSERT_EQ(200, sc);
    ASSERT_STR_EQ("Policy0", pa);
    ASSERT_LTm("a fresh map answers at once", took_a, 500);
    ASSERT_STR_EQm("a fresh map is not read again", "Policy0", pb);
    ASSERT_EQ_FMTm("no round for a fresh map", (uint64_t)1, rounds_fresh, "%" PRIu64);
    cJSON_Delete(pol.out);
    ASSERT(woken);
    ASSERT_EQ(200, pol.status);
    ASSERT_STR_EQm("a stale map is read again first", "", pc);
    ASSERT_EQ_FMTm("both answered by one round", (uint64_t)2, rounds_stale, "%" PRIu64);
    ASSERT_EQ(2, asked);
    ASSERT_LTm("answered at the tick after the round", pol.took, 400);
    ASSERT_LT(took_c, 400);
    PASS();
}

/* catches: the policies route answered before the first round, or waiting for a second one */
TEST the_policies_wait_for_a_first_round_under_way(void) {
    rci_reset(300);
    firc_kn_policies_t *p = firc_kn_policies_start_for_test(hosts_get, &g_rci, 3600);
    ASSERT(p != NULL);
    g_policies = p;
    harness_t *h = harness_start(false);
    ASSERT(h != NULL);
    cJSON *out = NULL;
    int64_t t0 = mono_ms();
    int st = do_request("GET", "/api/v1/system/policies", NULL, &out);
    int64_t took = mono_ms() - t0;
    struct timespec settle = {0, 300000000L};
    nanosleep(&settle, NULL);
    int asked = atomic_load(&g_rci.asked);
    harness_stop(h);
    firc_kn_policies_stop(p);
    g_policies = NULL;
    const cJSON *first = cJSON_GetArrayItem(cJSON_GetObjectItemCaseSensitive(out, "policies"), 0);
    const cJSON *name = cJSON_GetObjectItemCaseSensitive(first, "name");
    char got[16];
    snprintf(got, sizeof got, "%s", cJSON_IsString(name) ? name->valuestring : "(none)");
    cJSON_Delete(out);
    ASSERT_EQ(200, st);
    ASSERT_STR_EQm("answered from the round", "Policy0", got);
    ASSERT_EQm("the round under way at start serves it", 1, asked);
    ASSERT_LT(took, 700);
    PASS();
}

/* catches: a deferred answer waiting past its bound for a round that does not end, or never ending */
TEST a_round_that_does_not_end_still_gets_an_answer_in_two_seconds(void) {
    rci_reset(4000);
    firc_kn_policies_t *p = firc_kn_policies_start_for_test(hosts_get, &g_rci, 3600);
    ASSERT(p != NULL);
    firc_kn_policy_map_t *m = NULL;
    firc_err_t perr = firc_kn_policy_map_parse("{\"host\":[{\"mac\":\"AA:BB:CC:DD:EE:01\",\"name\":\"TV\","
                                               "\"ip\":\"192.168.1.5\",\"policy\":\"Policy0\",\"active\":true}]}",
                                               NULL, &m);
    if (perr == FIRC_OK) { firc_kn_policies_swap(p, m); }
    g_policies = p;
    harness_t *h = harness_start(false);
    ASSERT(h != NULL);
    cJSON *out = NULL;
    int64_t t0 = mono_ms();
    int st = do_request("GET", "/api/v1/system/hosts", NULL, &out);
    int64_t took = mono_ms() - t0;
    harness_stop(h);
    firc_kn_policies_stop(p);
    g_policies = NULL;
    char got[16];
    snprintf(got, sizeof got, "%s", tv_policy(out));
    cJSON_Delete(out);
    ASSERT_EQ(FIRC_OK, perr);
    ASSERT_EQ(200, st);
    ASSERT_STR_EQm("the map held", "Policy0", got);
    ASSERT_GTm("waited for the round", took, 1900);
    ASSERT_LTm("but no longer than the bound", took, 2300);
    PASS();
}

/* catches: a client leaving a deferred answer taking the loop down or leaking the answer */
TEST a_client_that_leaves_a_deferred_answer_costs_nothing(void) {
    rci_reset(1500);
    firc_kn_policies_t *p = firc_kn_policies_start_for_test(hosts_get, &g_rci, 3600);
    ASSERT(p != NULL);
    g_policies = p;
    harness_t *h = harness_start(false);
    ASSERT(h != NULL);
    int fd = connect_tcp(TEST_PORT);
    const char req[] = "GET /api/v1/system/hosts HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n";
    ssize_t sent = fd >= 0 ? send(fd, req, sizeof req - 1, 0) : -1;
    struct timespec ts = {0, 200000000L};
    nanosleep(&ts, NULL);
    if (fd >= 0) { close(fd); }
    struct timespec ts2 = {2, 200000000L};
    nanosleep(&ts2, NULL);
    cJSON *out = NULL;
    int st = do_request("GET", "/api/v1/system/events", NULL, &out);
    cJSON_Delete(out);
    harness_stop(h);
    firc_kn_policies_stop(p);
    g_policies = NULL;
    ASSERT(sent > 0);
    ASSERT_EQm("the loop keeps serving", 200, st);
    PASS();
}

static void *hosts_call_thread(void *ud) {
    iface_call_t *c = ud;
    c->status = do_request("GET", "/api/v1/system/hosts", NULL, &c->out);
    return NULL;
}

/* catches: a stop leaving a deferred hosts answer or its timer behind */
TEST a_stop_drops_a_deferred_hosts_answer(void) {
    rci_reset(3000);
    firc_kn_policies_t *p = firc_kn_policies_start_for_test(hosts_get, &g_rci, 3600);
    ASSERT(p != NULL);
    g_policies = p;
    harness_t *h = harness_start(false);
    ASSERT(h != NULL);
    iface_call_t c = {0};
    pthread_create(&c.th, NULL, hosts_call_thread, &c);
    struct timespec ts = {0, 300000000L};
    nanosleep(&ts, NULL);
    int64_t t0 = mono_ms();
    harness_stop(h);
    pthread_join(c.th, NULL);
    int64_t took = mono_ms() - t0;
    firc_kn_policies_stop(p);
    g_policies = NULL;
    cJSON_Delete(c.out);
    ASSERT(c.status != 200);
    ASSERT_LTm("the client is let go at once", took, 1000);
    PASS();
}

static firc_ct_t *g_ct;

static firc_ct_t *take_ct(void) {
    firc_ct_t *ct = g_ct;
    g_ct = NULL;
    return ct;
}

static void give_ct(harness_t *h) { h->ctx.ct_open = take_ct; }

typedef struct {
    const char *path;
    int status;
    cJSON *out;
} bg_req_t;

static void *bg_request(void *ud) {
    bg_req_t *r = ud;
    r->status = do_request("GET", r->path, NULL, &r->out);
    return NULL;
}

TEST a_slow_read_is_not_repeated_for_ten_times_its_length_in_either_scope(void) {
    fake_ct_t *k = fake_ct_start(&g_ct);
    ASSERT(k != NULL);
    const uint8_t cl[4] = {192, 0, 2, 10}, real[4] = {198, 51, 100, 7}, wan[4] = {192, 0, 2, 99};
    fake_ct_add(k, AF_INET, cl, real, real, 0);
    fake_ct_last_left_as(k, wan);
    fake_ct_last_state(k, 0x0e, 3);
    fake_ct_delay_dumps(k, 150);
    g_before_loop = give_ct;
    harness_t *h = harness_start(false);
    ASSERT(h != NULL);
    cJSON *firc = NULL, *all = NULL, *later = NULL;
    ASSERT_EQ(200, do_request("GET", "/api/v1/system/connections", NULL, &firc));
    ASSERT_EQ(200, do_request("GET", "/api/v1/system/connections?scope=all", NULL, &all));
    struct timespec ts = {2, 300 * 1000 * 1000};
    nanosleep(&ts, NULL);
    ASSERT_EQ(200, do_request("GET", "/api/v1/system/connections?scope=all", NULL, &later));
    ASSERT_EQ_FMT((size_t)2, fake_ct_dumps(k), "%zu");
    ASSERT(cJSON_GetNumberValue(cJSON_GetObjectItemCaseSensitive(firc, "tookMs")) >= 300);
    ASSERT_EQ(0, (int)cJSON_GetNumberValue(cJSON_GetObjectItemCaseSensitive(firc, "shown")));
    ASSERT_EQ(1, (int)cJSON_GetNumberValue(cJSON_GetObjectItemCaseSensitive(all, "shown")));
    ASSERT_EQ(1, (int)cJSON_GetNumberValue(cJSON_GetObjectItemCaseSensitive(later, "shown")));
    double at = cJSON_GetNumberValue(cJSON_GetObjectItemCaseSensitive(firc, "at"));
    ASSERT(at == cJSON_GetNumberValue(cJSON_GetObjectItemCaseSensitive(all, "at")));
    ASSERT(at == cJSON_GetNumberValue(cJSON_GetObjectItemCaseSensitive(later, "at")));
    cJSON_Delete(firc);
    cJSON_Delete(all);
    cJSON_Delete(later);
    harness_stop(h);
    g_before_loop = NULL;
    fake_ct_stop(k);
    PASS();
}

TEST requests_during_a_read_share_it_and_a_fresh_answer_is_given_again(void) {
    fake_ct_t *k = fake_ct_start(&g_ct);
    ASSERT(k != NULL);
    const uint8_t cl[4] = {192, 0, 2, 10}, real[4] = {198, 51, 100, 7}, wan[4] = {192, 0, 2, 99};
    fake_ct_add(k, AF_INET, cl, real, real, 0);
    fake_ct_last_left_as(k, wan);
    fake_ct_last_state(k, 0x0e, 3);
    fake_ct_delay_dumps(k, 300);
    g_before_loop = give_ct;
    harness_t *h = harness_start(false);
    ASSERT(h != NULL);
    int64_t asked = mono_ms();
    bg_req_t first = {.path = "/api/v1/system/connections"};
    pthread_t th;
    ASSERT_EQ(0, pthread_create(&th, NULL, bg_request, &first));
    struct timespec ts = {0, 100 * 1000 * 1000};
    nanosleep(&ts, NULL);
    cJSON *all = NULL;
    ASSERT_EQ(200, do_request("GET", "/api/v1/system/connections?scope=all", NULL, &all));
    pthread_join(th, NULL);
    ASSERT_EQ(200, first.status);
    ASSERT_EQ(0, (int)cJSON_GetNumberValue(cJSON_GetObjectItemCaseSensitive(first.out, "firc")));
    ASSERT_EQ(1, (int)cJSON_GetNumberValue(cJSON_GetObjectItemCaseSensitive(first.out, "past")));
    ASSERT_EQ(0, (int)cJSON_GetNumberValue(cJSON_GetObjectItemCaseSensitive(first.out, "shown")));
    ASSERT_EQ(1, (int)cJSON_GetNumberValue(cJSON_GetObjectItemCaseSensitive(all, "shown")));
    cJSON *row = cJSON_GetArrayItem(cJSON_GetObjectItemCaseSensitive(all, "connections"), 0);
    ASSERT_STR_EQ("192.0.2.10", cJSON_GetStringValue(cJSON_GetObjectItemCaseSensitive(row, "client")));
    ASSERT_STR_EQ("198.51.100.7", cJSON_GetStringValue(cJSON_GetObjectItemCaseSensitive(row, "real")));
    ASSERT(cJSON_GetNumberValue(cJSON_GetObjectItemCaseSensitive(all, "tookMs")) >= 300);
    ASSERT_EQ_FMT((size_t)2, fake_ct_dumps(k), "%zu");
    cJSON *again = NULL;
    ASSERT_EQ(200, do_request("GET", "/api/v1/system/connections?scope=all", NULL, &again));
    ASSERT_EQ(1, (int)cJSON_GetNumberValue(cJSON_GetObjectItemCaseSensitive(again, "shown")));
    double at = cJSON_GetNumberValue(cJSON_GetObjectItemCaseSensitive(first.out, "at"));
    ASSERT(at >= (double)asked && at < (double)asked + 200);
    ASSERT(at == cJSON_GetNumberValue(cJSON_GetObjectItemCaseSensitive(all, "at")));
    ASSERT(at == cJSON_GetNumberValue(cJSON_GetObjectItemCaseSensitive(again, "at")));
    ASSERT_EQ_FMT((size_t)2, fake_ct_dumps(k), "%zu");
    cJSON_Delete(first.out);
    cJSON_Delete(all);
    cJSON_Delete(again);
    harness_stop(h);
    g_before_loop = NULL;
    fake_ct_stop(k);
    PASS();
}

TEST a_connection_read_both_families_refuse_is_an_error_with_a_code(void) {
    fake_ct_t *k = fake_ct_start(&g_ct);
    ASSERT(k != NULL);
    fake_ct_fail_next_dump(k, EPERM);
    fake_ct_fail_dump_of(k, AF_INET6, EPERM);
    g_before_loop = give_ct;
    harness_t *h = harness_start(false);
    ASSERT(h != NULL);
    cJSON *out = NULL;
    ASSERT_EQ(503, do_request("GET", "/api/v1/system/connections", NULL, &out));
    ASSERT_STR_EQ("conntrack-denied", cJSON_GetStringValue(cJSON_GetObjectItemCaseSensitive(out, "code")));
    ASSERT(cJSON_GetStringValue(cJSON_GetObjectItemCaseSensitive(out, "error")) != NULL);
    ASSERT(cJSON_GetObjectItemCaseSensitive(out, "connections") == NULL);
    cJSON_Delete(out);
    ASSERT_EQ(400, do_request("GET", "/api/v1/system/connections?scope=most", NULL, NULL));
    harness_stop(h);
    g_before_loop = NULL;
    fake_ct_stop(k);
    PASS();
}

TEST a_connection_read_the_table_overran_says_so(void) {
    fake_ct_t *k = fake_ct_start(&g_ct);
    ASSERT(k != NULL);
    fake_ct_fail_next_dump(k, ENOBUFS);
    fake_ct_fail_dump_of(k, AF_INET6, ENOBUFS);
    g_before_loop = give_ct;
    harness_t *h = harness_start(false);
    ASSERT(h != NULL);
    cJSON *out = NULL;
    ASSERT_EQ(503, do_request("GET", "/api/v1/system/connections", NULL, &out));
    ASSERT_STR_EQ("conntrack-overflow", cJSON_GetStringValue(cJSON_GetObjectItemCaseSensitive(out, "code")));
    cJSON_Delete(out);
    harness_stop(h);
    g_before_loop = NULL;
    fake_ct_stop(k);
    PASS();
}

TEST a_connection_read_that_lost_one_family_answers_the_other_as_partial(void) {
    fake_ct_t *k = fake_ct_start(&g_ct);
    ASSERT(k != NULL);
    const uint8_t cl[4] = {192, 0, 2, 10}, real[4] = {198, 51, 100, 7}, wan[4] = {192, 0, 2, 99};
    fake_ct_add(k, AF_INET, cl, real, real, 0);
    fake_ct_last_left_as(k, wan);
    fake_ct_last_state(k, 0x0e, 3);
    fake_ct_fail_dump_of(k, AF_INET6, EPERM);
    g_before_loop = give_ct;
    harness_t *h = harness_start(false);
    ASSERT(h != NULL);
    cJSON *out = NULL;
    ASSERT_EQ(200, do_request("GET", "/api/v1/system/connections?scope=all", NULL, &out));
    ASSERT(cJSON_IsTrue(cJSON_GetObjectItemCaseSensitive(out, "partial")));
    ASSERT_EQ(1, (int)cJSON_GetNumberValue(cJSON_GetObjectItemCaseSensitive(out, "shown")));
    cJSON_Delete(out);
    harness_stop(h);
    g_before_loop = NULL;
    fake_ct_stop(k);
    PASS();
}

TEST a_client_that_leaves_mid_read_does_not_spoil_the_read(void) {
    fake_ct_t *k = fake_ct_start(&g_ct);
    ASSERT(k != NULL);
    const uint8_t cl[4] = {192, 0, 2, 10}, real[4] = {198, 51, 100, 7}, wan[4] = {192, 0, 2, 99};
    fake_ct_add(k, AF_INET, cl, real, real, 0);
    fake_ct_last_left_as(k, wan);
    fake_ct_last_state(k, 0x0e, 3);
    fake_ct_delay_dumps(k, 200);
    g_before_loop = give_ct;
    harness_t *h = harness_start(false);
    ASSERT(h != NULL);
    int fd = connect_tcp(TEST_PORT);
    ASSERT(fd >= 0);
    const char *req = "GET /api/v1/system/connections?scope=all HTTP/1.1\r\nHost: x\r\n\r\n";
    ASSERT_EQ((ssize_t)strlen(req), send(fd, req, strlen(req), 0));
    struct timespec ts = {0, 100 * 1000 * 1000};
    nanosleep(&ts, NULL);
    close(fd);
    nanosleep(&ts, NULL);
    cJSON *out = NULL;
    ASSERT_EQ(200, do_request("GET", "/api/v1/system/connections?scope=all", NULL, &out));
    ASSERT_EQ(1, (int)cJSON_GetNumberValue(cJSON_GetObjectItemCaseSensitive(out, "shown")));
    ASSERT_EQ_FMT((size_t)2, fake_ct_dumps(k), "%zu");
    cJSON_Delete(out);
    harness_stop(h);
    g_before_loop = NULL;
    fake_ct_stop(k);
    PASS();
}

TEST a_stop_during_a_read_waits_no_longer_than_the_read_s_budget(void) {
    fake_ct_t *k = fake_ct_start(&g_ct);
    ASSERT(k != NULL);
    fake_ct_delay_dumps(k, 5000);
    g_before_loop = give_ct;
    harness_t *h = harness_start(false);
    ASSERT(h != NULL);
    bg_req_t r = {.path = "/api/v1/system/connections"};
    pthread_t th;
    ASSERT_EQ(0, pthread_create(&th, NULL, bg_request, &r));
    struct timespec ts = {0, 100 * 1000 * 1000};
    nanosleep(&ts, NULL);
    int64_t t0 = mono_ms();
    harness_stop(h);
    pthread_join(th, NULL);
    int64_t took = mono_ms() - t0;
    g_before_loop = NULL;
    cJSON_Delete(r.out);
    fake_ct_stop(k);
    ASSERT(r.status != 200);
    ASSERT_LT(took, 2000);
    PASS();
}

static const firc_id_t G_RULES = {{3, 3, 3, 3}};

static void add_rule_group(harness_t *h) {
    firc_group_t *g = named_group(G_RULES, "rules", "nwg0");
    firc_rule_t *r = firc_rule_new();
    firc_rule_set_type(r, "domain");
    firc_strset(&r->rule, "hand.example");
    r->enable = true;
    r->id = (firc_id_t){{5, 5, 5, 5}};
    firc_group_add_rule(g, r);
    firc_group_list_t *l = firc_group_list_new();
    l->id = (firc_id_t){{9, 9, 9, 9}};
    firc_strset(&l->url, "https://a.example/1");
    firc_id_t none = {0};
    firc_sub_rules_push(&l->rules, "video.example", "namespace", true, none);
    firc_sub_rules_push(&l->rules, "^stream[0-9]+\\.example$", "regex", true, none);
    firc_group_add_list(g, l);
    firc_app_add_group(h->app, g);
}

static const firc_id_t G_SLOW = {{6, 6, 6, 6}};

static void add_slow_group(harness_t *h) {
    firc_group_t *g = named_group(G_SLOW, "slow", "nwg0");
    firc_group_list_t *l = firc_group_list_new();
    l->id = (firc_id_t){{7, 7, 7, 7}};
    firc_strset(&l->url, "https://a.example/slow");
    firc_id_t none = {0};
    char re[64];
    for (int i = 0; i < 300000; i++) {
        snprintf(re, sizeof re, "^r%d\\.example$", i);
        firc_sub_rules_push(&l->rules, re, "regex", true, none);
    }
    firc_group_add_list(g, l);
    firc_app_add_group(h->app, g);
}

TEST a_rule_lookup_queues_one_more_and_shares_one_for_the_same_name(void) {
    g_before_loop = add_slow_group;
    harness_t *h = harness_start(false);
    ASSERT(h != NULL);
    bg_req_t a = {.path = "/api/v1/system/connections/rule?group=06060606&name=none.example"};
    bg_req_t b = {.path = "/api/v1/system/connections/rule?group=06060606&name=None.Example"};
    bg_req_t q = {.path = "/api/v1/system/connections/rule?group=06060606&name=r299999.example"};
    pthread_t ta, tb, tq;
    struct timespec ts = {0, 20 * 1000 * 1000};
    ASSERT_EQ(0, pthread_create(&ta, NULL, bg_request, &a));
    nanosleep(&ts, NULL);
    ASSERT_EQ(0, pthread_create(&tb, NULL, bg_request, &b));
    nanosleep(&ts, NULL);
    ASSERT_EQ(0, pthread_create(&tq, NULL, bg_request, &q));
    nanosleep(&ts, NULL);
    ASSERT_EQ(429, do_request("GET", "/api/v1/system/connections/rule?group=06060606&name=x.example", NULL, NULL));
    pthread_join(ta, NULL);
    pthread_join(tb, NULL);
    pthread_join(tq, NULL);
    ASSERT_EQ(404, a.status);
    ASSERT_EQ(404, b.status);
    ASSERT_EQ(200, q.status);
    ASSERT_STR_EQ("^r299999\\.example$", cJSON_GetStringValue(cJSON_GetObjectItemCaseSensitive(q.out, "rule")));
    cJSON_Delete(a.out);
    cJSON_Delete(b.out);
    cJSON_Delete(q.out);
    harness_stop(h);
    g_before_loop = NULL;
    PASS();
}

static const char *str_of(cJSON *o, const char *key) {
    return cJSON_GetStringValue(cJSON_GetObjectItemCaseSensitive(o, key));
}

TEST the_rule_a_name_matched_is_found_by_hand_or_in_a_list(void) {
    g_before_loop = add_rule_group;
    harness_t *h = harness_start(false);
    ASSERT(h != NULL);
    cJSON *out = NULL;
    ASSERT_EQ(200, do_request("GET", "/api/v1/system/connections/rule?group=03030303&name=Hand.Example", NULL, &out));
    ASSERT_STR_EQ("hand.example", str_of(out, "rule"));
    ASSERT_STR_EQ("domain", str_of(out, "type"));
    ASSERT_EQ(NULL, cJSON_GetObjectItemCaseSensitive(out, "list"));
    cJSON_Delete(out);
    ASSERT_EQ(200, do_request("GET", "/api/v1/system/connections/rule?group=03030303&name=a.video.example", NULL, &out));
    ASSERT_STR_EQ("video.example", str_of(out, "rule"));
    ASSERT_STR_EQ("namespace", str_of(out, "type"));
    ASSERT_STR_EQ("09090909", str_of(out, "list"));
    cJSON_Delete(out);
    ASSERT_EQ(200, do_request("GET", "/api/v1/system/connections/rule?group=03030303&name=stream42.example", NULL, &out));
    ASSERT_STR_EQ("^stream[0-9]+\\.example$", str_of(out, "rule"));
    ASSERT_STR_EQ("regex", str_of(out, "type"));
    ASSERT_STR_EQ("09090909", str_of(out, "list"));
    cJSON_Delete(out);
    ASSERT_EQ(404, do_request("GET", "/api/v1/system/connections/rule?group=03030303&name=other.example", NULL, &out));
    ASSERT_STR_EQ("no rule matches", str_of(out, "error"));
    cJSON_Delete(out);
    ASSERT_EQ(404, do_request("GET", "/api/v1/system/connections/rule?group=04040404&name=hand.example", NULL, &out));
    ASSERT_STR_EQ("no such group", str_of(out, "error"));
    cJSON_Delete(out);
    ASSERT_EQ(400, do_request("GET", "/api/v1/system/connections/rule?group=xyz&name=hand.example", NULL, NULL));
    ASSERT_EQ(400, do_request("GET", "/api/v1/system/connections/rule?group=03030303", NULL, NULL));
    harness_stop(h);
    g_before_loop = NULL;
    PASS();
}

GREATEST_MAIN_DEFS();

int main(int argc, char **argv) {
    GREATEST_MAIN_BEGIN();
    GREATEST_SET_TEARDOWN_CB(reset_stubs, NULL);
    RUN_TEST(the_events_route_answers_what_the_daemon_said);
    RUN_TEST(each_level_has_its_name_in_the_events);
    RUN_TEST(a_tunnel_line_names_its_device_as_the_source);
    RUN_TEST(the_resolvers_route_answers_a_list);
    RUN_TEST(list_interfaces_includes_blackhole_first);
    RUN_TEST(list_interfaces_includes_block_after_blackhole);
    RUN_TEST(a_tunnel_device_is_named_by_its_description);
    RUN_TEST(a_tunnel_description_wins_over_an_alias);
    RUN_TEST(save_config_writes_file);
    RUN_TEST(save_config_noop_without_path);
    RUN_TEST(netfilterd_hook_ok_and_bad_json);
    RUN_TEST(an_ndm_layer_event_reaches_the_interface_watcher);
    RUN_TEST(a_dns_event_is_answered_with_every_field);
    RUN_TEST(every_resolver_source_has_its_name);
    RUN_TEST(a_blocked_event_is_named_blocked_and_local);
    RUN_TEST(a_hosts_event_is_named_hosts);
    RUN_TEST(a_bypass_event_is_answered_with_every_field);
    RUN_TEST(a_bypass_event_without_a_last_answer_has_no_last);
    RUN_TEST(only_loopback_ezcfg_and_radio_names_are_hidden);
    RUN_TEST(the_hosts_route_answers_the_refreshers_table);
    RUN_TEST(the_pool_route_answers_counts_and_history);
    RUN_TEST(a_stale_host_list_is_read_again_before_the_answer);
    RUN_TEST(the_policies_wait_for_a_first_round_under_way);
    RUN_TEST(a_round_that_does_not_end_still_gets_an_answer_in_two_seconds);
    RUN_TEST(a_client_that_leaves_a_deferred_answer_costs_nothing);
    RUN_TEST(a_stop_drops_a_deferred_hosts_answer);
    RUN_TEST(the_netfilter_route_says_whether_the_committer_is_failing);
    RUN_TEST(the_netfilter_route_says_the_first_write_is_pending);
    RUN_TEST(each_interface_gets_its_role);
    RUN_TEST(iface_role_by_configuration);
    RUN_TEST(ifnet4_find_names_the_segment);
    RUN_TEST(ifnet4_link_first_prefers_lan_nets);
    RUN_TEST(hosts_mark_flags_devices_outside_link);
    RUN_TEST(hosts_mark_running_reads_the_running_settings);
    RUN_TEST(the_list_holds_what_ndms_knows_and_every_tunnel);
    RUN_TEST(without_ndms_data_the_list_falls_back_to_the_shape_rules);
    RUN_TEST(the_interfaces_route_answers_role_description_and_ndms_name);
    RUN_TEST(a_slow_rci_does_not_hold_up_the_loop);
    RUN_TEST(callers_at_once_share_one_rci_read);
    RUN_TEST(a_stop_during_an_rci_read_waits_for_it);
    RUN_TEST(dnsstats_aggregates_by_name_and_filters_by_device);
    RUN_TEST(dnsstats_pages_and_searches);
    RUN_TEST(dnsstats_requests_in_a_row_answer_apart);
    RUN_TEST(dnsstats_breaks_ties_at_the_page_edge_by_name);
    RUN_TEST(dnsstats_names_the_owner_at_read_time);
    RUN_TEST(dnsstats_answers_the_exact_bytes);
    RUN_TEST(dnsstats_refuses_a_bad_device_address);
    RUN_TEST(dnsstats_caps_clients_per_row);
    RUN_TEST(dnsstats_hides_arpa_unless_asked);
    RUN_TEST(dnsstats_totals_keep_what_eviction_dropped);
    RUN_TEST(dnsstats_default_totals_exclude_evicted_arpa);
    RUN_TEST(switching_the_stats_off_frees_them_and_answers_zeros);
    RUN_TEST(switching_the_stats_on_by_reload_starts_an_empty_day);
    RUN_TEST(a_start_with_the_stats_off_allocates_nothing);
    RUN_TEST(a_switch_on_without_memory_stays_off);
    RUN_TEST(a_start_without_memory_is_turned_on_by_a_later_put);
    RUN_TEST(a_connection_read_both_families_refuse_is_an_error_with_a_code);
    RUN_TEST(a_connection_read_the_table_overran_says_so);
    RUN_TEST(a_connection_read_that_lost_one_family_answers_the_other_as_partial);
    RUN_TEST(a_client_that_leaves_mid_read_does_not_spoil_the_read);
    RUN_TEST(a_stop_during_a_read_waits_no_longer_than_the_read_s_budget);
    RUN_TEST(the_rule_a_name_matched_is_found_by_hand_or_in_a_list);
    RUN_TEST(a_rule_lookup_queues_one_more_and_shares_one_for_the_same_name);
    RUN_TEST(requests_during_a_read_share_it_and_a_fresh_answer_is_given_again);
    RUN_TEST(a_slow_read_is_not_repeated_for_ten_times_its_length_in_either_scope);
    GREATEST_MAIN_END();
}
