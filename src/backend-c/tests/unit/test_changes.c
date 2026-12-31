#define _GNU_SOURCE /* NOLINT(bugprone-reserved-identifier) */
#include "greatest.h"
#include "tmpdirs.h"

#include <arpa/inet.h>
#include <fcntl.h>
#include <netinet/tcp.h>
#include <stdlib.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <sys/wait.h>

#include "fake_iptables.h"
#include "fake_nflog.h"
#include "fake_rtnl.h"
#include "firc/stamp.h"
#include "firc/capture.h"
#include "firc/changes.h"
#include "firc/doh.h"
#include "firc/events.h"
#include "firc/netfilter_cleaner.h"
#include "firc/settings.h"
#include "firc/tstrat.h"
#include "firc/yamlio.h"
#include "../../src/api/groups_internal.h"
#include "test_changes_util.h"
#include "test_ids.h"

#define TICK 40
#define ALL "?parts=groups,tunnels,autolist,capture,speedtest,strategies,settings"
#define FAKE "tests/unit/fixtures/fake_tunvless.sh"
#define FAKE_CHECK "tests/unit/fixtures/fake_check.sh"
#define FAKE_TV "tests/unit/fixtures/fake_speed_tunvless.sh"
#define FAKE_IPERF "tests/unit/fixtures/fake_iperf3.sh"
#define U "00000000-0000-4000-8000-000000000001"
#define LINK_A "vless://" U "@a.example.invalid:443?security=none#A"
#define LINK_B "vless://" U "@b.example.invalid:443?security=none#B"
#define DOH_PORT 18471
#define TCP_PORT 18472

typedef struct {
    firc_loop_t *loop;
    firc_httpd_t *http;
    firc_config_t cfg;
    firc_fakeip_t *pool;
    firc_fake_ipt_t *fake;
    firc_ipt_t *ipt;
    firc_dns_pipeline_t *pipeline;
    firc_resolve_router_t *router;
    firc_app_t *app;
    fake_rtnl_t *kernel;
    firc_rtnl_t *rtnl;
    firc_doh_t *doh;
    firc_tunnels_ctx_t tun;
    firc_changes_ctx_t ctx;
    char dir[64], sock[96], path[96], strat[96], blobs[96], cache[96];
    chg_t c, d;
} hx_t;

static hx_t hx;
static fake_nflog_t *g_nflog[2];

static firc_nflog_t *nflog_open(uint16_t group, uint16_t copy_range)
{
    int w = group % 2;
    fake_nflog_stop(g_nflog[w]);
    int fd = -1;
    g_nflog[w] = fake_nflog_start(&fd);
    return g_nflog[w] != NULL ? firc_nflog_open_fd(fd, group, copy_range) : NULL;
}

static void stop_cb(firc_loop_t *loop, void *ud)
{
    (void)ud;
    firc_loop_stop(loop);
}

static void pump(int ms)
{
    int id = 0;
    (void)firc_loop_add_timer(hx.loop, (uint64_t)ms, 0, stop_cb, NULL, &id);
    (void)firc_loop_run(hx.loop);
}

static void h_doh(firc_http_req_t *req, firc_http_res_t *res, void *ud)
{
    (void)ud;
    static const uint8_t rr[] = {0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 104, 21, 32, 39};
    size_t n = 0;
    const void *q = firc_http_req_body(req, &n);
    uint8_t out[512] = {0};
    size_t end = 12;
    memcpy(out, q, n < 400 ? n : 400);
    while (out[end] != 0) {
        end += out[end] + 1u;
    }
    end += 5;
    out[2] = 0x81;
    out[3] = 0x80;
    memset(out + 6, 0, 6);
    out[7] = 1;
    memcpy(out + end, rr, sizeof rr);
    firc_http_res_write(res, 200, "application/dns-message", out, end + sizeof rr);
}

static bool up(void)
{
    memset(&hx, 0, sizeof hx);
    snprintf(hx.dir, sizeof hx.dir, "/tmp/firc_changes_XXXXXX");
    if (tmpdirs_make(hx.dir) == NULL) {
        return false;
    }
    snprintf(hx.sock, sizeof hx.sock, "%s/sock", hx.dir);
    snprintf(hx.path, sizeof hx.path, "%s/tunnels.yaml", hx.dir);
    snprintf(hx.strat, sizeof hx.strat, "%s/strategies", hx.dir);
    snprintf(hx.blobs, sizeof hx.blobs, "%s/blobs", hx.dir);
    snprintf(hx.cache, sizeof hx.cache, "%s/cache", hx.dir);
    setenv("FIRC_STRATEGIES_DIR", hx.strat, 1);
    setenv("FIRC_STRATEGY_FILES_DIR", hx.blobs, 1);
    setenv("FAKE_CHECK_DIR", hx.dir, 1);
    unsetenv("FAKE_MODE");
    unsetenv("FAKE_EVENTS");
    firc_config_init_defaults(&hx.cfg);
    firc_fakeip_cfg_t pc = {.max_names = 64, .idle_secs = 86400, .clamp_secs = 300};
    pc.v4.base = (firc_ip_t){.len = 4, .b = {198, 18}};
    pc.v4.pool_cidr = 15;
    pc.v4.chunk_cidr = 24;
    pc.v6.base = (firc_ip_t){.len = 16, .b = {0xfd, 0x37}};
    pc.v6.pool_cidr = 48;
    pc.v6.chunk_cidr = 64;
    hx.fake = firc_fake_ipt_new(FIRC_IPT_PROTO_IPV4);
    hx.ipt = firc_ipt_new(firc_fake_ipt_as_xt(hx.fake), "FIRC_");
    firc_netfilter_register_base_chains(hx.ipt, NULL);
    hx.pipeline = firc_dns_pipeline_create();
    hx.router = firc_resolve_router_new(hx.pipeline);
    hx.kernel = fake_rtnl_start(&hx.rtnl);
    if (hx.kernel == NULL || firc_fakeip_new(&pc, &hx.pool) != FIRC_OK || firc_loop_create(&hx.loop) != FIRC_OK) {
        return false;
    }
    firc_app_deps_t deps = {.cfg = &hx.cfg, .loop = hx.loop, .pool = hx.pool, .ipt4 = hx.ipt, .rtnl = hx.rtnl, .pipeline = hx.pipeline, .router = hx.router,
                            .nflog_open = nflog_open};
    hx.app = firc_app_create(&deps);
    hx.tun.run = firc_tunrun_new(hx.loop, hx.rtnl, 4300u, FAKE, NULL);
    hx.tun.app = hx.app;
    hx.tun.path = hx.path;
    hx.tun.binary = FAKE;
    hx.ctx = (firc_changes_ctx_t){.app = hx.app, .tunnels = &hx.tun, .tick_ms = TICK};
    if (hx.app == NULL || hx.tun.run == NULL || firc_httpd_create(hx.loop, &hx.http) != FIRC_OK) {
        return false;
    }
    firc_changes_register_routes(hx.http, &hx.ctx);
    firc_tunnels_register_routes(hx.http, &hx.tun);
    firc_httpd_route(hx.http, "POST", "/dns-query", h_doh, NULL);
    return firc_httpd_listen_unix(hx.http, hx.sock) == FIRC_OK;
}

static void teardown(void *ud)
{
    (void)ud;
    if (hx.loop == NULL) {
        return;
    }
    firc_changes_close(&hx.ctx);
    firc_tunnels_api_close(&hx.tun);
    firc_stratcheck_free(hx.tun.check);
    firc_doh_free(hx.doh);
    firc_tunrun_set_subs(hx.tun.run, NULL);
    firc_tunsubs_free(hx.tun.subs);
    firc_tunrun_free(hx.tun.run);
    firc_app_stop_list_worker(hx.app);
    firc_httpd_destroy(hx.http);
    firc_app_destroy(hx.app);
    for (int i = 0; i < 2; i++) {
        fake_nflog_stop(g_nflog[i]);
        g_nflog[i] = NULL;
    }
    firc_ipt_free(hx.ipt);
    firc_fakeip_free(hx.pool);
    firc_resolve_router_free(hx.router);
    firc_dns_pipeline_destroy(hx.pipeline);
    firc_loop_destroy(hx.loop);
    firc_config_clear(&hx.cfg);
    firc_rtnl_close(hx.rtnl);
    fake_rtnl_stop(hx.kernel);
    close(hx.c.fd);
    close(hx.d.fd);
    hx.loop = NULL;
    while (waitpid(-1, NULL, WNOHANG) > 0) {
    }
    tmpdirs_sweep();
}

static int dial(void)
{
    struct sockaddr_un a = {.sun_family = AF_UNIX};
    snprintf(a.sun_path, sizeof a.sun_path, "%s", hx.sock);
    int fd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (connect(fd, (struct sockaddr *)&a, sizeof a) != 0) {
        close(fd);
        return -1;
    }
    return fd;
}

static bool watch(const char *query)
{
    return up() && chg_open(&hx.c, dial(), pump, query) && strcmp(chg_next(&hx.c, 2000), "{\"changed\":[]}") == 0;
}

static const char *next(void) { return chg_next(&hx.c, 3000); }
static const char *quiet(void) { return chg_next(&hx.c, 6 * TICK); }

static firc_group_t *group_of(const char *name, const char *iface, bool enable)
{
    firc_group_t *x = firc_group_new();
    x->id = test_random_id();
    x->enable = enable;
    (void)firc_strset(&x->name, name);
    (void)firc_strset(&x->iface, iface);
    return x;
}

static firc_group_t *added(const char *name, const char *iface, bool enable)
{
    firc_group_t *x = group_of(name, iface, enable);
    return firc_app_add_group(hx.app, x) == FIRC_OK ? x : NULL;
}

static bool apply(const char *doc)
{
    firc_tunnels_t t = {0};
    firc_tun_err_t e = {0};
    if (firc_tunnels_load_buffer(&t, doc, strlen(doc), &e) != FIRC_OK ||
        firc_tunnels_save_file(&t, hx.path) != FIRC_OK) {
        return false;
    }
    (void)firc_tunrun_apply(hx.tun.run, &t);
    firc_tunnels_free(&t);
    return true;
}

static void put_file(const char *dir, const char *name, const char *text)
{
    char p[256];
    (void)mkdir(dir, 0700);
    snprintf(p, sizeof p, "%s/%s", dir, name);
    FILE *f = fopen(p, "we");
    if (f == NULL || fputs(text, f) < 0 || fclose(f) != 0) {
        abort();
    }
}

#define ONE_TUN(extra) \
    "tunnels:\n  - id: a\n    device: tunvless0\n" extra "    sources:\n" \
    "      - id: 0000000a\n        link: \"" LINK_A "\"\n      - id: 0000000b\n        link: \"" LINK_B "\"\n"

TEST the_first_event_names_nothing_and_a_still_daemon_sends_no_other(void)
{
    ASSERT(up());
    ASSERT(chg_open(&hx.c, dial(), pump, ""));
    ASSERT_STR_EQ("{\"changed\":[]}", next());
    ASSERT(strstr(hx.c.buf, "HTTP/1.1 200 ") == hx.c.buf);
    ASSERT(strstr(hx.c.buf, "Content-Type: text/event-stream\r\n") != NULL);
    ASSERT(strstr(hx.c.buf, "Cache-Control: no-cache\r\n") != NULL);
    ASSERT(strstr(hx.c.buf, "X-Accel-Buffering: no\r\n") != NULL);
    ASSERT_STR_EQ("nothing", quiet());
    PASS();
}

TEST groups_change_with_their_set_and_their_settings(void)
{
    ASSERT(watch(ALL));
    firc_group_t *x = added("one", "nwg0", false);
    ASSERT(x != NULL);
    ASSERT_STR_EQ("{\"changed\":[\"groups\"]}", next());
    ASSERT_STR_EQ("nothing", quiet());
    firc_group_t *y = group_of("two", "nwg0", false);
    y->id = x->id;
    ASSERT_EQ(FIRC_OK, firc_app_update_group(hx.app, x->id, y));
    ASSERT_STR_EQ("{\"changed\":[\"groups\"]}", next());
    PASS();
}

typedef void (*edit_fn)(firc_group_t *x);

static firc_rule_t *rule_of(const char *type, const char *text)
{
    firc_rule_t *r = firc_rule_new();
    r->id = (firc_id_t){{1, 2, 3, 4}};
    r->enable = true;
    (void)firc_rule_set_type(r, type);
    (void)firc_strset(&r->rule, text);
    return r;
}

static uint64_t value(firc_changes_part_t part) { return firc_changes_value(&hx.ctx, part); }

static void e_ifaces(firc_group_t *x)
{
    const char *const two[] = {"nwg0", "nwg1"};
    (void)firc_group_set_ifaces(x, two, 2);
}

static void e_list(firc_group_t *x)
{
    firc_group_list_t *l = firc_group_list_new();
    l->id = (firc_id_t){{9, 9, 9, 9}};
    (void)firc_strset(&l->url, "http://127.0.0.1:1/list");
    (void)firc_group_add_list(x, l);
}

#define TEXT(name, field) \
    static void name(firc_group_t *x) { (void)firc_strset(&x->field, "192.0.2.77"); }
#define PUT(name, field, v) \
    static void name(firc_group_t *x) { x->field = (v); }

TEXT(e_name, name)
TEXT(e_icon, icon)
TEXT(e_check, check)
TEXT(e_iface, iface)
PUT(e_id, id.b[3], 0x5a)
PUT(e_enable, enable, true)
PUT(e_cloudflare, cloudflare, true)
PUT(e_block, block, FIRC_BLOCK_REFUSED)
PUT(e_tunnel, resolve.tunnel, !x->resolve.tunnel)
PUT(e_fallback, resolve.fallback, !x->resolve.fallback)
TEXT(e_server, resolve.server)
static void e_allow(firc_group_t *x)
{
    x->devices.allow = calloc(1, sizeof(char *));
    x->devices.allow[0] = strdup("192.168.1.7");
    x->devices.n_allow = 1;
}
static void e_deny(firc_group_t *x)
{
    x->devices.deny = x->devices.allow;
    x->devices.n_deny = 1;
    x->devices.allow = NULL;
    x->devices.n_allow = 0;
}
PUT(e_rule_id, rules[0]->id.b[3], 0x5a)
static void e_rule_type(firc_group_t *x) { (void)firc_rule_set_type(x->rules[0], "192.0.2.77"); }
TEXT(e_rule_text, rules[0]->rule)
PUT(e_rule_off, rules[0]->enable, false)
TEXT(e_rule_proto, rules[0]->proto)
TEXT(e_rule_ports, rules[0]->ports)
TEXT(e_rule_comment, rules[0]->comment)
TEXT(e_rule_autolist, rules[0]->autolist)
PUT(e_rule_by_domain, rules[0]->autolist_by_domain, true)
TEXT(e_rule_answer, rules[0]->answer)
TEXT(e_rule_tcp, rules[0]->strategy_tcp)
TEXT(e_rule_quic, rules[0]->strategy_quic)
PUT(e_list_id, lists[0]->id.b[3], 0x5a)
TEXT(e_list_url, lists[0]->url)
TEXT(e_list_saved_url, lists[0]->saved_url)
PUT(e_list_via, lists[0]->fetch_via[0], 'g')
PUT(e_list_interval, lists[0]->interval, 7200)
PUT(e_list_update, lists[0]->last_update, 1800000000)
PUT(e_list_digest, lists[0]->rules.digest, 77)
PUT(e_list_state, lists[0]->sync_state, FIRC_SUB_SYNC_QUEUED)
PUT(e_list_error, lists[0]->sync_error[0], 'x')
PUT(e_list_seq, lists[0]->sync_seq, x->lists[0]->sync_seq + 1)
PUT(e_list_stage, lists[0]->sync_progress.stage, FIRC_SUB_STAGE_PARSE)
PUT(e_list_applying, lists[0]->sync_progress.applying, true)
PUT(e_list_bytes, lists[0]->sync_progress.bytes, 900)
PUT(e_list_lines, lists[0]->sync_progress.lines, 40)
PUT(e_list_last_check, lists[0]->last_check, 1800000000)
PUT(e_list_cached, lists[0]->cached_at, 1800000000)
PUT(e_list_failed, lists[0]->failed_fetches, 3)
PUT(e_list_hash, lists[0]->body_hash[0], 0x5a)
static void e_list_override(firc_group_t *x)
{
    firc_sub_override_t *o = calloc(1, sizeof *o);
    o->rule = strdup("a.example");
    o->has_enable = true;
    x->lists[0]->overrides = calloc(1, sizeof(firc_sub_override_t *));
    x->lists[0]->overrides[0] = o;
    x->lists[0]->n_overrides = 1;
}

TEST each_field_of_a_group_counts_or_does_not(void)
{
#define YES(fn) {#fn, fn, true}
#define NO(fn) {#fn, fn, false}
    static const struct {
        const char *what;
        edit_fn edit;
        bool counts;
    } edits[] = {
        YES(e_name),         YES(e_icon),         YES(e_check),        YES(e_iface),          YES(e_id),
        YES(e_ifaces),       YES(e_enable),       YES(e_cloudflare),   YES(e_block),          YES(e_tunnel),
        YES(e_fallback),     YES(e_server),       YES(e_allow),        YES(e_deny),           YES(e_rule_id),
        YES(e_rule_type),    YES(e_rule_text),    YES(e_rule_off),     YES(e_rule_proto),     YES(e_rule_ports),
        YES(e_rule_comment), YES(e_rule_autolist), YES(e_rule_by_domain), YES(e_rule_answer), YES(e_rule_tcp),
        YES(e_rule_quic),    YES(e_list),         YES(e_list_id),      YES(e_list_url),       YES(e_list_saved_url),
        YES(e_list_via),     YES(e_list_interval), YES(e_list_update), YES(e_list_digest),    YES(e_list_override),
        YES(e_list_state),   YES(e_list_error),   YES(e_list_seq),     YES(e_list_stage),     YES(e_list_applying),
        YES(e_list_bytes),   YES(e_list_lines),   NO(e_list_last_check), NO(e_list_cached),   NO(e_list_failed),
        NO(e_list_hash),
    };
#undef YES
#undef NO
    ASSERT(up());
    firc_group_t *x = group_of("one", "nwg0", false);
    x->rules = calloc(1, sizeof(firc_rule_t *));
    x->rules[0] = rule_of("domain", "a.example");
    x->n_rules = 1;
    ASSERT_EQ(FIRC_OK, firc_app_add_group(hx.app, x));
    uint64_t was = value(FIRC_CHANGES_GROUPS);
    ASSERT_EQ(was, value(FIRC_CHANGES_GROUPS));
    for (size_t i = 0; i < sizeof edits / sizeof edits[0]; i++) {
        edits[i].edit(x);
        uint64_t now = value(FIRC_CHANGES_GROUPS);
        ASSERT_EQm(edits[i].what, edits[i].counts, now != was);
        was = now;
    }
    PASS();
}

TEST groups_change_with_the_number_of_a_lists_rules(void)
{
    ASSERT(up());
    firc_group_t *x = added("one", "nwg0", false);
    e_list(x);
    uint64_t was = value(FIRC_CHANGES_GROUPS);
    x->lists[0]->rules.n = 1;
    ASSERT(value(FIRC_CHANGES_GROUPS) != was);
    x->lists[0]->rules.n = 0;
    ASSERT_EQ(was, value(FIRC_CHANGES_GROUPS));
    PASS();
}

TEST groups_change_when_the_active_interface_moves(void)
{
    ASSERT(up());
    firc_group_t *x = group_of("one", "nwg0", true);
    e_ifaces(x);
    ASSERT_EQ(FIRC_OK, firc_app_add_group(hx.app, x));
    ASSERT_EQ(FIRC_OK, firc_app_start_groups(hx.app, NULL));
    const firc_ruleset_t *rs = firc_app_user_group_at(hx.app, 0);
    ASSERT_STR_EQ("nwg0", firc_ruleset_active_iface(rs));
    uint64_t was = value(FIRC_CHANGES_GROUPS);
    ASSERT_EQ(FIRC_OK, firc_app_move_group(hx.app, x->id, 1, false));
    ASSERT_STR_EQ("nwg1", firc_ruleset_active_iface(rs));
    ASSERT(value(FIRC_CHANGES_GROUPS) != was);
    PASS();
}

TEST groups_change_with_why_the_rules_are_not_written(void)
{
    const firc_nfcommit_health_t was = {.first_pending = true};
    const firc_nfcommit_health_t others[] = {
        {.first_pending = false},
        {.first_pending = true, .failing = true, .err = FIRC_ERR_IO, .since = 5},
        {.first_pending = true, .failing = true, .err = FIRC_ERR_NOMEM, .since = 5},
        {.first_pending = true, .failing = true, .err = FIRC_ERR_IO, .since = 6},
    };
    uint64_t seen[5] = {firc_changes_health(FIRC_STAMP_START, &was)};
    for (size_t i = 0; i < 4; i++) {
        seen[i + 1] = firc_changes_health(FIRC_STAMP_START, &others[i]);
        for (size_t k = 0; k <= i; k++) {
            ASSERT(seen[i + 1] != seen[k]);
        }
    }
    PASS();
}

TEST groups_change_when_the_first_write_is_awaited(void)
{
    ASSERT(up());
    uint64_t was = value(FIRC_CHANGES_GROUPS);
    ASSERT_EQ(FIRC_OK, firc_app_start_netfilter_committer(hx.app));
    firc_nfcommit_health_t h;
    firc_app_netfilter_health(hx.app, &h);
    ASSERT(h.first_pending);
    ASSERT(value(FIRC_CHANGES_GROUPS) != was);
    PASS();
}

TEST groups_change_when_their_resolver_does(void)
{
    ASSERT(up());
    fake_rtnl_set_link_flags(hx.kernel, 0x11);
    firc_app_set_running(hx.app, true);
    firc_group_t *x = added("one", "tunvless0", true);
    ASSERT(x != NULL);
    uint64_t was = value(FIRC_CHANGES_GROUPS);
    static const uint16_t none[FIRC_KTCP_DEVICES] = {0};
    static const bool desync[FIRC_KTCP_DEVICES] = {true};
    static const bool no_v6[FIRC_KTCP_DEVICES] = {false};
    static const char names[FIRC_KTCP_DEVICES][FIRC_KTCP_NAME_CAP] = {"tunvless0"};
    firc_app_set_tunnels(hx.app, none, names, desync, no_v6);
    firc_app_resolver_info_t info;
    firc_app_group_resolver(hx.app, x, &info);
    ASSERT_EQ(FIRC_RESOLVE_SOURCE_DESYNC_DEFAULT, info.source);
    ASSERT(value(FIRC_CHANGES_GROUPS) != was);
    PASS();
}

#define DESYNC_A "tunnels:\n  - id: a\n    device: tunvless0\n    desync: true\n"

static firc_group_t *pinned(const char *name, const char *rule, const char *tcp, const char *quic, bool enable)
{
    firc_group_t *x = group_of(name, "tunvless0", enable);
    firc_rule_t *r = rule_of("namespace", rule);
    (void)firc_strset(&r->strategy_tcp, tcp);
    (void)firc_strset(&r->strategy_quic, quic);
    x->rules = calloc(1, sizeof(firc_rule_t *));
    x->rules[0] = r;
    x->n_rules = 1;
    return firc_app_add_group(hx.app, x) == FIRC_OK ? x : NULL;
}

static bool error_shown(const firc_group_t *x)
{
    firc_pin_view_t v = {.app = hx.app, .tunrun = hx.tun.run};
    cJSON *o = firc_groups_group_json(hx.app, &v, x);
    char *text = cJSON_PrintUnformatted(o);
    bool shown = text != NULL && strstr(text, "strategyError") != NULL;
    free(text);
    cJSON_Delete(o);
    firc_pin_view_free(&v);
    return shown;
}

TEST groups_change_when_a_tunnel_loses_a_strategy_a_rule_plays(void)
{
    static const char *const id[] = {"golden:1", "quic:1"};
    for (int quic = 0; quic < 2; quic++) {
        ASSERT(up());
        ASSERT(apply(DESYNC_A));
        firc_group_t *x = pinned("one", "a.example", quic ? NULL : id[0], quic ? id[1] : NULL, false);
        ASSERT_FALSE(error_shown(x));
        uint64_t was = value(FIRC_CHANGES_GROUPS);
        firc_tunrun_pin_lost_for_test(hx.tun.run, "tunvless0", quic ? "quic:2" : "golden:2", quic);
        ASSERT_EQm("a strategy no rule plays", was, value(FIRC_CHANGES_GROUPS));
        firc_tunrun_pin_lost_for_test(hx.tun.run, "tunvless0", id[quic], quic);
        ASSERT(error_shown(x));
        ASSERT(value(FIRC_CHANGES_GROUPS) != was);
        teardown(NULL);
    }
    PASS();
}

TEST groups_with_a_strategy_change_when_their_tunnel_stops_being_a_desync_one(void)
{
    ASSERT(up());
    ASSERT(apply(DESYNC_A));
    firc_group_t *x = pinned("one", "a.example", "golden:1", NULL, false);
    uint64_t was = value(FIRC_CHANGES_GROUPS);
    ASSERT(apply("tunnels: []\n"));
    ASSERT(error_shown(x));
    ASSERT(value(FIRC_CHANGES_GROUPS) != was);
    (void)firc_strset(&x->rules[0]->strategy_tcp, NULL);
    was = value(FIRC_CHANGES_GROUPS);
    ASSERT(apply(DESYNC_A));
    ASSERT_EQm("no rule plays a strategy", was, value(FIRC_CHANGES_GROUPS));
    PASS();
}

TEST groups_change_with_the_strategy_files_while_a_rule_plays_one(void)
{
    ASSERT(up());
    put_file(hx.strat, "mine", "--lua-desync=multisplit:pos=1,99");
    ASSERT(apply(DESYNC_A));
    firc_group_t *x = pinned("one", "a.example", "user:mine", NULL, false);
    ASSERT_FALSE(error_shown(x));
    char p[256];
    snprintf(p, sizeof p, "%s/mine", hx.strat);
    uint64_t was = value(FIRC_CHANGES_GROUPS);
    ASSERT_EQ(0, unlink(p));
    ASSERT(error_shown(x));
    ASSERT(value(FIRC_CHANGES_GROUPS) != was);
    (void)firc_strset(&x->rules[0]->strategy_tcp, NULL);
    (void)firc_strset(&x->rules[0]->strategy_quic, "user:mine");
    was = value(FIRC_CHANGES_GROUPS);
    put_file(hx.strat, "mine", "--lua-desync=fake\n");
    ASSERT(value(FIRC_CHANGES_GROUPS) != was);
    (void)firc_strset(&x->rules[0]->strategy_quic, "quic:1");
    was = value(FIRC_CHANGES_GROUPS);
    ASSERT_EQ(0, unlink(p));
    ASSERT_EQm("no rule plays a file", was, value(FIRC_CHANGES_GROUPS));
    PASS();
}

static void no_pins(uint8_t dev, const firc_ktcp_cmds_t *c, void *ud)
{
    (void)dev;
    (void)c;
    (void)ud;
}

TEST groups_change_when_a_name_turns_out_pinned_two_ways(void)
{
    ASSERT(up());
    ASSERT(apply(DESYNC_A));
    static const uint16_t none[FIRC_KTCP_DEVICES] = {0};
    static const bool desync[FIRC_KTCP_DEVICES] = {true};
    static const bool no_v6[FIRC_KTCP_DEVICES] = {false};
    static const char names[FIRC_KTCP_DEVICES][FIRC_KTCP_NAME_CAP] = {"tunvless0"};
    firc_app_ktcp_sink_t sink = {.pins = no_pins};
    firc_app_set_ktcp_sink(hx.app, &sink);
    firc_app_set_tunnels(hx.app, none, names, desync, no_v6);
    fake_rtnl_set_link_flags(hx.kernel, 0x11);
    firc_app_set_running(hx.app, true);
    firc_group_t *x[2] = {pinned("one", "x.test", "golden:3", NULL, true), pinned("two", "test", NULL, NULL, true)};
    uint64_t was = value(FIRC_CHANGES_GROUPS);
    for (int i = 0; i < 2; i++) {
        char gid[FIRC_ID_STR_LEN];
        firc_id_format(x[i]->id, gid);
        firc_ip_t fake;
        firc_app_nf_enter(hx.app);
        firc_err_t got = firc_fakeip_get(hx.pool, "x.test", gid, (int64_t)time(NULL), &fake, NULL);
        firc_err_t told = firc_app_refresh_pool_snapshot(hx.app);
        firc_app_nf_leave(hx.app);
        ASSERT_EQ(FIRC_OK, got);
        ASSERT_EQ(FIRC_OK, told);
        firc_app_pin_issued(hx.app, x[i]->id, "x.test");
    }
    ASSERT(error_shown(x[0]));
    ASSERT(error_shown(x[1]));
    ASSERT(value(FIRC_CHANGES_GROUPS) != was);
    PASS();
}

static firc_if_view_t g_view;

static bool view_of(void *ud, const char *name, const char *url, firc_if_view_t *out)
{
    (void)ud;
    (void)name;
    (void)url;
    *out = g_view;
    return true;
}

TEST groups_change_with_an_entry_of_the_interface_list_but_not_with_its_age(void)
{
    ASSERT(up());
    memset(&g_view, 0, sizeof g_view);
    g_view.since_unix = 100;
    firc_app_set_ifaces(hx.app, &(firc_app_ifaces_t){.view = view_of});
    firc_group_t *x = group_of("one", "nwg0", false);
    e_ifaces(x);
    ASSERT_EQ(FIRC_OK, firc_app_add_group(hx.app, x));
    ASSERT(chg_open(&hx.c, dial(), pump, ALL));
    ASSERT_STR_EQ("{\"changed\":[]}", next());
    g_view.since_unix = 200;
    ASSERT_STR_EQ("nothing", quiet());
    g_view.state = g_view.state == FIRC_IF_DEAD ? FIRC_IF_UNKNOWN : FIRC_IF_DEAD;
    ASSERT_STR_EQ("{\"changed\":[\"groups\"]}", next());
    snprintf(g_view.error, sizeof g_view.error, "Connection timed out after 5001 milliseconds");
    ASSERT_STR_EQ("{\"changed\":[\"groups\"]}", next());
    snprintf(g_view.error, sizeof g_view.error, "Connection timed out after 4997 milliseconds");
    ASSERT_STR_EQm("the same failure a moment later", "nothing", quiet());
    snprintf(g_view.error, sizeof g_view.error, "HTTP 502");
    ASSERT_STR_EQ("{\"changed\":[\"groups\"]}", next());
    snprintf(g_view.error, sizeof g_view.error, "HTTP 403");
    ASSERT_STR_EQ("{\"changed\":[\"groups\"]}", next());
    g_view.check = 1;
    ASSERT_STR_EQ("{\"changed\":[\"groups\"]}", next());
    PASS();
}

TEST groups_change_when_one_stops_being_live(void)
{
    ASSERT(up());
    firc_group_t *x = group_of("dns", "dns", true);
    (void)firc_strset(&x->resolve.server, "9.9.9.9");
    ASSERT_EQ(FIRC_OK, firc_app_add_group(hx.app, x));
    ASSERT_EQ(FIRC_OK, firc_app_start_groups(hx.app, NULL));
    ASSERT(firc_app_group_live(hx.app, x->id, NULL));
    ASSERT(chg_open(&hx.c, dial(), pump, ALL));
    ASSERT_STR_EQ("{\"changed\":[]}", next());
    firc_app_set_dns_down(hx.app, true);
    ASSERT_STR_EQ("{\"changed\":[\"groups\"]}", next());
    firc_app_set_dns_down(hx.app, false);
    ASSERT_STR_EQ("{\"changed\":[\"groups\"]}", next());
    PASS();
}

TEST groups_change_until_a_list_sync_ended(void)
{
    ASSERT(up());
    ASSERT_EQ(FIRC_OK, firc_app_start_list_worker(hx.app));
    firc_group_t *x = group_of("lists", "nwg0", false);
    e_list(x);
    ASSERT_EQ(FIRC_OK, firc_app_add_group(hx.app, x));
    ASSERT(chg_open(&hx.c, dial(), pump, ALL));
    ASSERT_STR_EQ("{\"changed\":[]}", next());
    ASSERT_EQ(FIRC_OK, firc_app_request_sync(hx.app, x->id, x->lists[0]->id));
    ASSERT_STR_EQ("{\"changed\":[\"groups\"]}", next());
    while (strcmp(quiet(), "nothing") != 0) {
    }
    ASSERT_EQ(FIRC_SUB_SYNC_ERROR, x->lists[0]->sync_state);
    ASSERT_EQ(FIRC_OK, firc_app_request_sync(hx.app, x->id, x->lists[0]->id));
    ASSERT_STR_EQm("a sync that ends as the last one did is still told", "{\"changed\":[\"groups\"]}", next());
    PASS();
}

TEST tunnels_change_with_their_config_and_their_status(void)
{
    ASSERT(up());
    ASSERT(chg_open(&hx.c, dial(), pump, ALL));
    ASSERT_STR_EQ("{\"changed\":[]}", next());
    ASSERT(apply(ONE_TUN("    enable: false\n")));
    ASSERT_STR_EQ("{\"changed\":[\"tunnels\"]}", next());
    ASSERT_STR_EQ("nothing", quiet());
    ASSERT(apply(ONE_TUN("    enable: false\n    description: kept\n")));
    ASSERT_STR_EQ("{\"changed\":[\"tunnels\"]}", next());
    ASSERT_STR_EQ("nothing", quiet());
    ASSERT(apply(ONE_TUN("    description: kept\n")));
    ASSERT_STR_EQ("{\"changed\":[\"tunnels\"]}", next());
    while (strcmp(quiet(), "nothing") != 0) {
    }
    ASSERT(!firc_tunrun_device_down(hx.tun.run, "tunvless0"));
    ASSERT_EQ(FIRC_OK, firc_tunrun_restart(hx.tun.run, "a"));
    ASSERT_STR_EQ("{\"changed\":[\"tunnels\"]}", next());
    PASS();
}

#define ACTIVE_A "{\"type\":\"active\",\"nodes\":[\"A\"],\"index\":[0]}\n"
#define CHECK(ok, ms) \
    "{\"type\":\"check\",\"node\":\"B\",\"index\":1,\"ok\":" ok ",\"handshake_ms\":" ms ",\"first_byte_ms\":" ms "}\n"

static bool said(const char *more, const char *want)
{
    char hold[128], ev[1024];
    snprintf(hold, sizeof hold, "%s/go", hx.dir);
    snprintf(ev, sizeof ev, "{\"type\":\"ready\",\"dev\":\"tunvless0\"}\n" ACTIVE_A CHECK("true", "20") "hold %s\n%s",
             hold, more);
    setenv("FAKE_MODE", "runs", 1);
    setenv("FAKE_RUN_1", ev, 1);
    char starts[128];
    snprintf(starts, sizeof starts, "%s/starts", hx.dir);
    setenv("FAKE_STARTS_OUT", starts, 1);
    bool ok = apply(ONE_TUN(""));
    for (int i = 0; i < 300 && firc_tunrun_device_down(hx.tun.run, "tunvless0"); i++) {
        pump(10);
    }
    pump(100);
    ok = ok && chg_open(&hx.c, dial(), pump, ALL) && strcmp(next(), "{\"changed\":[]}") == 0;
    ok = ok && strcmp(quiet(), "nothing") == 0;
    put_file(hx.dir, "go", "");
    const char *got = chg_next(&hx.c, strcmp(want, "nothing") == 0 ? 400 : 3000);
    unsetenv("FAKE_RUN_1");
    unsetenv("FAKE_STARTS_OUT");
    if (strcmp(got, want) != 0) {
        fprintf(stderr, "after %s: %s\n", more, got);
    }
    return ok && strcmp(got, want) == 0;
}

TEST tunnels_change_when_a_node_goes_down(void)
{
    ASSERT(up());
    ASSERT(said("{\"type\":\"node_down\",\"node\":\"B\",\"index\":1,\"why\":\"x\"}", "{\"changed\":[\"tunnels\"]}"));
    PASS();
}

TEST tunnels_change_when_another_node_becomes_active(void)
{
    ASSERT(up());
    ASSERT(said("{\"type\":\"active\",\"nodes\":[\"B\"],\"index\":[1]}", "{\"changed\":[\"tunnels\"]}"));
    PASS();
}

TEST tunnels_change_when_a_check_says_otherwise(void)
{
    ASSERT(up());
    ASSERT(said(CHECK("false", "-1"), "{\"changed\":[\"tunnels\"]}"));
    PASS();
}

TEST tunnels_do_not_change_with_another_delay(void)
{
    ASSERT(up());
    ASSERT(said(CHECK("true", "900"), "nothing"));
    const firc_tun_nodes_t *rows = firc_tunrun_nodes(hx.tun.run, "a");
    firc_tun_check_t c = {0};
    ASSERT(rows != NULL && rows->n == 2 && firc_tunrun_node_check(hx.tun.run, "a", rows->v[1].key, &c));
    ASSERT_EQ(900, c.hs_ms);
    PASS();
}

static bool settles(uint64_t *was, bool moves)
{
    int64_t end = chg_now() + (moves ? 3000 : 300);
    uint64_t now = value(FIRC_CHANGES_TUNNELS);
    while (chg_now() < end && (now == *was || !moves)) {
        pump(10);
        now = value(FIRC_CHANGES_TUNNELS);
    }
    bool ok = (now != *was) == moves;
    *was = now;
    return ok;
}

#define B_CHECK(ok, ms, why) \
    "{\"type\":\"check\",\"node\":\"B\",\"index\":1,\"ok\":" ok ",\"handshake_ms\":" ms ",\"first_byte_ms\":" ms why "}"
#define B_SPEED(mbps, bytes, age, why) \
    "{\"type\":\"bw_node\",\"node\":\"B\",\"index\":1,\"mbps\":" mbps ",\"bytes\":" bytes ",\"age\":" age \
    ",\"admitted\":true" why "}"
#define BW(running, spent) "{\"type\":\"bw\",\"running\":" running ",\"mode\":\"full\",\"spent\":" spent "}"

TEST tunnels_change_with_what_a_tunnel_says_of_its_nodes_but_not_with_its_counts(void)
{
    static const struct {
        const char *event;
        bool moves;
    } steps[] = {
        {"{\"type\":\"node_down\",\"node\":\"B\",\"index\":1,\"why\":\"x\"}", true},
        {"{\"type\":\"node_up\",\"node\":\"B\",\"index\":1}", true},
        {"{\"type\":\"active\",\"nodes\":[\"A\"],\"index\":[0],\"v6\":[true]}", true},
        {B_CHECK("true", "20", ""), true},
        {B_CHECK("true", "900", ""), false},
        {B_CHECK("false", "-1", ",\"why\":\"no answer in 5 s\""), true},
        {B_CHECK("false", "-1", ",\"why\":\"no answer in 8 s\""), false},
        {B_CHECK("false", "-1", ",\"why\":\"HTTP 502\""), true},
        {B_CHECK("false", "-1", ",\"why\":\"HTTP 403\""), true},
        {BW("true", "0"), true},
        {BW("true", "5000"), false},
        {B_SPEED("10", "5000", "0", ""), true},
        {B_SPEED("10", "6000", "7", ""), false},
        {B_SPEED("10", "6000", "7", ",\"why\":\"stalled after 100 bytes\""), true},
        {B_SPEED("10", "6000", "7", ",\"why\":\"stalled after 900 bytes\""), false},
        {B_SPEED("12", "6000", "7", ",\"why\":\"stalled after 900 bytes\""), true},
        {BW("false", "5000"), true},
    };
    ASSERT(up());
    char ev[8192];
    size_t n = (size_t)snprintf(ev, sizeof ev, "{\"type\":\"ready\",\"dev\":\"tunvless0\"}\n" ACTIVE_A);
    for (size_t i = 0; i < sizeof steps / sizeof steps[0]; i++) {
        n += (size_t)snprintf(ev + n, sizeof ev - n, "hold %s/go%zu\n%s\n", hx.dir, i, steps[i].event);
    }
    char starts[128];
    snprintf(starts, sizeof starts, "%s/starts", hx.dir);
    setenv("FAKE_MODE", "runs", 1);
    setenv("FAKE_RUN_1", ev, 1);
    setenv("FAKE_STARTS_OUT", starts, 1);
    bool applied = apply(ONE_TUN(""));
    for (int i = 0; i < 300 && firc_tunrun_device_down(hx.tun.run, "tunvless0"); i++) {
        pump(10);
    }
    pump(300);
    unsetenv("FAKE_RUN_1");
    unsetenv("FAKE_STARTS_OUT");
    ASSERT(applied);
    uint64_t was = value(FIRC_CHANGES_TUNNELS);
    for (size_t i = 0; i < sizeof steps / sizeof steps[0]; i++) {
        char go[16];
        snprintf(go, sizeof go, "go%zu", i);
        put_file(hx.dir, go, "");
        ASSERTm(steps[i].event, settles(&was, steps[i].moves));
    }
    PASS();
}

#define A_CHECK(hand) \
    "{\"type\":\"check\",\"node\":\"A\",\"index\":0,\"ok\":true,\"handshake_ms\":20,\"first_byte_ms\":20" hand "}"

TEST tunnels_change_when_a_check_by_hand_ends_as_the_last_one_did(void)
{
    ASSERT(up());
    setenv("FAKE_MODE", "nodes", 1);
    setenv("FAKE_EVENTS", "{\"type\":\"active\",\"nodes\":[\"A\"],\"index\":[0]}\n" A_CHECK(""), 1);
    setenv("FAKE_FIRST_EVENTS", A_CHECK(",\"hand\":true"), 1);
    bool applied = apply(ONE_TUN(""));
    pump(500);
    unsetenv("FAKE_FIRST_EVENTS");
    ASSERT(applied);
    const firc_tun_nodes_t *rows = firc_tunrun_nodes(hx.tun.run, "a");
    ASSERT(rows != NULL && rows->n == 2);
    uint64_t was = value(FIRC_CHANGES_TUNNELS);
    ASSERT_EQ(FIRC_OK, firc_tunrun_first(hx.tun.run, "a", rows->v[0].key));
    ASSERT(settles(&was, true));
    firc_tun_check_t c;
    ASSERT(firc_tunrun_node_hand(hx.tun.run, "a", rows->v[0].key, &c));
    PASS();
}

TEST tunnels_change_when_the_active_node_is_another_one_of_the_same_name(void)
{
    ASSERT(up());
    char hold[1024], starts[128];
    snprintf(hold, sizeof hold, "{\"type\":\"ready\",\"dev\":\"tunvless0\"}\n" ACTIVE_A "hold %s/go\n"
             "{\"type\":\"active\",\"nodes\":[\"A\"],\"index\":[1]}", hx.dir);
    snprintf(starts, sizeof starts, "%s/starts", hx.dir);
    setenv("FAKE_MODE", "runs", 1);
    setenv("FAKE_RUN_1", hold, 1);
    setenv("FAKE_STARTS_OUT", starts, 1);
    bool applied = apply("tunnels:\n  - id: a\n    device: tunvless0\n    sources:\n      - id: 0000000a\n        link: \""
                         LINK_A "\"\n      - id: 0000000b\n        link: \"vless://" U
                         "@b.example.invalid:443?security=none#A\"\n");
    pump(400);
    unsetenv("FAKE_RUN_1");
    unsetenv("FAKE_STARTS_OUT");
    ASSERT(applied);
    const firc_tun_nodes_t *rows = firc_tunrun_nodes(hx.tun.run, "a");
    ASSERT(rows != NULL && rows->n == 2 && strcmp(rows->v[0].name, rows->v[1].name) == 0);
    ASSERT(firc_tunrun_node_active(hx.tun.run, "a", rows->v[0].key));
    uint64_t was = value(FIRC_CHANGES_TUNNELS);
    put_file(hx.dir, "go", "");
    ASSERT(settles(&was, true));
    ASSERT(firc_tunrun_node_active(hx.tun.run, "a", rows->v[1].key));
    PASS();
}

TEST tunnels_change_with_a_row_of_a_node(void)
{
    ASSERT(up());
    ASSERT(apply(ONE_TUN("")));
    pump(300);
    firc_tun_nodes_t *rows = (firc_tun_nodes_t *)firc_tunrun_nodes(hx.tun.run, "a");
    ASSERT(rows != NULL && rows->n == 2);
    uint64_t was = value(FIRC_CHANGES_TUNNELS);
    snprintf(rows->v[1].skip_reason, sizeof rows->v[1].skip_reason, "refused");
    ASSERT(value(FIRC_CHANGES_TUNNELS) != was);
    PASS();
}

static unsigned index_of(const char *name)
{
    return strcmp(name, "eth3") == 0 ? 7 : 0;
}

TEST tunnels_change_when_a_fallback_goes_down(void)
{
    ASSERT(up());
    fake_rtnl_set_link_flags(hx.kernel, 0x11);
    firc_rtnl_set_nametoindex_for_test(index_of);
    setenv("FAKE_MODE", "desync", 1);
    ASSERT(apply("tunnels:\n  - id: a\n    device: tunvless0\n    desync: true\n    desyncFallback: \"iface:eth3\"\n"));
    for (int i = 0; i < 300 && !firc_tunrun_fallback_up(hx.tun.run, "a"); i++) {
        pump(10);
    }
    ASSERT(firc_tunrun_fallback_up(hx.tun.run, "a"));
    pump(200);
    uint64_t was = value(FIRC_CHANGES_TUNNELS);
    fake_rtnl_set_link_flags(hx.kernel, 0);
    firc_tunrun_refresh_uplinks(hx.tun.run, NULL);
    ASSERT_FALSE(firc_tunrun_fallback_up(hx.tun.run, "a"));
    ASSERT(value(FIRC_CHANGES_TUNNELS) != was);
    PASS();
}

static firc_opkgtun_seen_t g_seen;

static size_t seen_of(firc_opkgtun_seen_t *out, size_t cap, uint32_t *swept, void *ud)
{
    int fd = *(int *)ud;
    char buf[8];
    while (read(fd, buf, sizeof buf) > 0) {
    }
    *swept = 0;
    out[0] = g_seen;
    return cap > 0 ? 1 : 0;
}

static void no_want(const firc_opkgtun_want_t *w, size_t n, void *ud)
{
    (void)w;
    (void)n;
    (void)ud;
}

static void no_call(void *ud) { (void)ud; }

TEST tunnels_change_with_the_record_the_router_keeps(void)
{
    ASSERT(up());
    int p[2];
    ASSERT_EQ(0, pipe2(p, O_NONBLOCK | O_CLOEXEC));
    g_seen = (firc_opkgtun_seen_t){.name = "OpkgTun0", .state = FIRC_OPKG_PENDING};
    const firc_tunrun_router_t r = {.want = no_want, .seen = seen_of, .sweep = no_call, .pass = no_call, .fd = p[0],
                                    .ud = &p[0]};
    firc_tunrun_set_router(hx.tun.run, &r);
    ASSERT(apply("tunnels:\n  - id: a\n    device: opkgtun0\n    enable: false\n    sources:\n      - id: 0000000a\n"
                 "        link: \"" LINK_A "\"\n"));
    pump(200);
    uint64_t was = value(FIRC_CHANGES_TUNNELS);
    g_seen.state = FIRC_OPKG_FAILED;
    snprintf(g_seen.error, sizeof g_seen.error, "no answer");
    ASSERT_EQ(1, write(p[1], "x", 1));
    bool moved = settles(&was, true);
    firc_tunrun_set_router(hx.tun.run, NULL);
    close(p[0]);
    close(p[1]);
    ASSERT(moved);
    PASS();
}

TEST tunnels_change_with_the_groups_they_list(void)
{
    ASSERT(up());
    ASSERT(apply(ONE_TUN("    enable: false\n") "  - id: b\n    device: tunvless1\n    enable: false\n    desync: true\n"));
    uint64_t was = value(FIRC_CHANGES_TUNNELS);
    firc_group_t *x = added("elsewhere", "nwg0", false);
    ASSERT_EQm("a group of another interface", was, value(FIRC_CHANGES_TUNNELS));
    ASSERT_EQ(FIRC_OK, firc_strset(&x->iface, "tunvless0"));
    ASSERT(value(FIRC_CHANGES_TUNNELS) != was);
    was = value(FIRC_CHANGES_TUNNELS);
    e_name(x);
    ASSERT(value(FIRC_CHANGES_TUNNELS) != was);
    was = value(FIRC_CHANGES_TUNNELS);
    e_icon(x);
    ASSERT_EQm("a tunnel shows only names of groups", was, value(FIRC_CHANGES_TUNNELS));
    ASSERT_EQ(FIRC_OK, firc_strset(&x->iface, "tunvless1"));
    ASSERT(value(FIRC_CHANGES_TUNNELS) != was);
    PASS();
}

TEST tunnels_change_with_the_segments_kernel_tcp_skips_and_a_probe_under_way(void)
{
    ASSERT(up());
    uint64_t was = value(FIRC_CHANGES_TUNNELS);
    firc_xt_acl_t acl[2] = {{.n = 0}, {.n = 0}};
    firc_app_set_ktcp_skipped_for_test(hx.app, acl, (firc_ktcp_off_t)1);
    ASSERTm("no redirect at all", value(FIRC_CHANGES_TUNNELS) != was);
    for (int v6 = 0; v6 < 2; v6++) {
        was = value(FIRC_CHANGES_TUNNELS);
        acl[v6].n = 1;
        snprintf(acl[v6].iface[0], sizeof acl[v6].iface[0], "br0");
        firc_app_set_ktcp_skipped_for_test(hx.app, acl, (firc_ktcp_off_t)1);
        ASSERTm("a segment skipped", value(FIRC_CHANGES_TUNNELS) != was);
        was = value(FIRC_CHANGES_TUNNELS);
        snprintf(acl[v6].iface[0], sizeof acl[v6].iface[0], "br1");
        firc_app_set_ktcp_skipped_for_test(hx.app, acl, (firc_ktcp_off_t)1);
        ASSERTm("another one instead", value(FIRC_CHANGES_TUNNELS) != was);
    }
    acl[1].n = 0;
    firc_app_set_ktcp_skipped_for_test(hx.app, acl, (firc_ktcp_off_t)1);
    was = value(FIRC_CHANGES_TUNNELS);
    acl[0].n = 0;
    acl[1].n = 1;
    firc_app_set_ktcp_skipped_for_test(hx.app, acl, (firc_ktcp_off_t)1);
    ASSERTm("the same segment in the other family", value(FIRC_CHANGES_TUNNELS) != was);
    was = value(FIRC_CHANGES_TUNNELS);
    hx.tun.probe = (tun_probe_call_t *)&hx;
    uint64_t probing = value(FIRC_CHANGES_TUNNELS);
    hx.tun.probe = NULL;
    ASSERT(probing != was);
    PASS();
}

TEST tunnels_do_not_change_with_traffic(void)
{
    ASSERT(up());
    ASSERT(apply(ONE_TUN("")));
    pump(300);
    ASSERT(chg_open(&hx.c, dial(), pump, ALL));
    ASSERT_STR_EQ("{\"changed\":[]}", next());
    firc_tunrun_ktcp_bytes_add_for_test(hx.tun.run, "tunvless0", 5000, 7000);
    ASSERT_STR_EQ("nothing", quiet());
    PASS();
}

TEST tunnels_change_when_a_node_probe_ends_even_within_one_tick(void)
{
    ASSERT(up());
    ASSERT(apply(ONE_TUN("")));
    pump(300);
    hx.ctx.tick_ms = 1500;
    ASSERT(chg_open(&hx.c, dial(), pump, ALL));
    ASSERT_STR_EQ("{\"changed\":[]}", next());
    int fd = dial();
    static const char req[] = "POST /api/v1/tunnels/probe HTTP/1.1\r\nHost: x\r\nConnection: close\r\n"
                              "Content-Length: 10\r\n\r\n{\"id\":\"a\"}";
    ASSERT_EQ((ssize_t)sizeof req - 1, send(fd, req, sizeof req - 1, MSG_NOSIGNAL));
    char ans[2048] = {0};
    ssize_t n = -1;
    for (int i = 0; i < 100 && n <= 0; i++) {
        pump(10);
        n = recv(fd, ans, sizeof ans - 1, MSG_DONTWAIT);
    }
    close(fd);
    ASSERTm("the probe was over before the first comparison", n > 0 && strstr(ans, "\"nodes\"") != NULL);
    ASSERT_STR_EQ("{\"changed\":[\"tunnels\"]}", chg_next(&hx.c, 5000));
    PASS();
}

TEST tunnels_change_when_a_subscription_was_fetched(void)
{
    ASSERT(up());
    hx.tun.subs = firc_tunsubs_new(hx.loop, hx.cache, firc_tunrun_bodies_changed, hx.tun.run);
    firc_tunrun_set_subs(hx.tun.run, hx.tun.subs);
    ASSERT(apply("tunnels:\n  - id: a\n    device: tunvless0\n    sources:\n      - id: 0000000c\n"
                 "        subscription: {name: s, url: \"http://127.0.0.1:1/sub\", interval: 1h}\n"));
    pump(500);
    ASSERT(chg_open(&hx.c, dial(), pump, ALL));
    ASSERT_STR_EQ("{\"changed\":[]}", next());
    ASSERT_STR_EQ("nothing", quiet());
    ASSERT_EQ(FIRC_OK, firc_tunsubs_refresh(hx.tun.subs, "a"));
    ASSERT_STR_EQ("{\"changed\":[\"tunnels\"]}", next());
    PASS();
}

TEST the_journal_changes_with_an_event_and_nothing_else_does(void)
{
    ASSERT(watch(""));
    firc_event_put_log(FIRC_LOG_INFO, 1, NULL, "hello");
    ASSERT_STR_EQ("{\"changed\":[\"journal\"]}", next());
    ASSERT_STR_EQ("nothing", quiet());
    PASS();
}

TEST a_capture_is_told_at_its_start_and_its_end(void)
{
    ASSERT(watch(ALL));
    char token[FIRC_TAP_TOKEN_CHARS + 1] = "";
    ASSERT_EQ(FIRC_OK, firc_app_capture_start(hx.app, 1000, token));
    ASSERT_STR_EQ("{\"changed\":[\"capture\"]}", next());
    ASSERT_STR_EQm("its seconds left are no change", "nothing", chg_next(&hx.c, 1200));
    ASSERT_EQ(FIRC_OK, firc_app_capture_stop(hx.app, token));
    ASSERT_STR_EQ("{\"changed\":[\"capture\"]}", next());
    PASS();
}

TEST a_capture_over_within_one_tick_is_told_by_its_result(void)
{
    ASSERT(up());
    uint64_t was = value(FIRC_CHANGES_CAPTURE);
    char token[FIRC_TAP_TOKEN_CHARS + 1] = "";
    ASSERT_EQ(FIRC_OK, firc_app_capture_start(hx.app, 1000, token));
    uint64_t open = value(FIRC_CHANGES_CAPTURE);
    ASSERT(open != was);
    ASSERT_EQ(FIRC_OK, firc_app_capture_stop(hx.app, token));
    ASSERT(value(FIRC_CHANGES_CAPTURE) != was);
    ASSERT(value(FIRC_CHANGES_CAPTURE) != open);
    PASS();
}

TEST a_speed_test_is_told_until_its_result(void)
{
    ASSERT(watch(ALL));
    hx.tun.speed = firc_speedtest_new(hx.loop);
    firc_speedtest_set_times_for_test(hx.tun.speed, 3000, 3000, 20, 1000);
    ASSERT_STR_EQ("nothing", quiet());
    firc_st_job_t j = {.tunvless = FAKE_TV, .iperf3 = FAKE_IPERF, .tunnel = "t", .key = "s:A", .link = LINK_A,
                       .fp = 42, .timeout_s = 3, .host = "192.0.2.10", .port = 5300};
    ASSERT_EQ(FIRC_OK, firc_speedtest_start(hx.tun.speed, &j));
    ASSERT_STR_EQ("{\"changed\":[\"speedtest\"]}", next());
    while (strcmp(chg_next(&hx.c, 500), "nothing") != 0) {
    }
    ASSERT(firc_speedtest_result(hx.tun.speed, "t", "s:A", 42) != NULL);
    PASS();
}

TEST each_phase_of_a_speed_test_counts(void)
{
    ASSERT(up());
    uint64_t was = value(FIRC_CHANGES_SPEEDTEST);
    hx.tun.speed = firc_speedtest_new(hx.loop);
    ASSERT_EQ(was, value(FIRC_CHANGES_SPEEDTEST));
    firc_speedtest_set_times_for_test(hx.tun.speed, 3000, 3000, 20, 1000);
    firc_st_job_t j = {.tunvless = FAKE_TV, .iperf3 = FAKE_IPERF, .tunnel = "t", .key = "s:A", .link = LINK_A,
                       .fp = 42, .timeout_s = 3, .host = "192.0.2.10", .port = 5300};
    ASSERT_EQ(FIRC_OK, firc_speedtest_start(hx.tun.speed, &j));
    const char *tun = NULL;
    const char *key = NULL;
    firc_st_phase_t phase = FIRC_ST_IDLE;
    int seen = 0;
    for (int i = 0; i < 3000 && (seen == 0 || phase != FIRC_ST_IDLE); i++) {
        firc_st_phase_t now = firc_speedtest_phase(hx.tun.speed, &tun, &key);
        uint64_t v = value(FIRC_CHANGES_SPEEDTEST);
        ASSERT_EQ(now != phase, v != was);
        seen += now != phase;
        phase = now;
        was = v;
        pump(1);
    }
    ASSERT(seen >= 3);
    PASS();
}

TEST a_speed_test_over_within_one_tick_is_told_by_its_result(void)
{
    ASSERT(up());
    hx.tun.speed = firc_speedtest_new(hx.loop);
    firc_speedtest_set_times_for_test(hx.tun.speed, 3000, 3000, 20, 1000);
    hx.ctx.tick_ms = 2000;
    ASSERT(chg_open(&hx.c, dial(), pump, ALL));
    ASSERT_STR_EQ("{\"changed\":[]}", next());
    firc_st_job_t j = {.tunvless = FAKE_TV, .iperf3 = FAKE_IPERF, .tunnel = "t", .key = "s:A", .link = LINK_A,
                       .fp = 42, .timeout_s = 3, .host = "192.0.2.10", .port = 5300};
    ASSERT_EQ(FIRC_OK, firc_speedtest_start(hx.tun.speed, &j));
    const char *tun = NULL;
    const char *key = NULL;
    for (int i = 0; i < 150 && (i == 0 || firc_speedtest_phase(hx.tun.speed, &tun, &key) != FIRC_ST_IDLE); i++) {
        pump(10);
    }
    ASSERT_EQ(FIRC_ST_IDLE, firc_speedtest_phase(hx.tun.speed, &tun, &key));
    ASSERT_STR_EQ("{\"changed\":[\"speedtest\"]}", chg_next(&hx.c, 5000));
    PASS();
}

TEST saved_strategies_and_their_files_and_order_count(void)
{
    ASSERT(watch(ALL));
    put_file(hx.strat, "mine", "--lua-desync=fake\n");
    ASSERT_STR_EQ("{\"changed\":[\"strategies\"]}", next());
    ASSERT_STR_EQ("nothing", quiet());
    put_file(hx.blobs, "decoy", "x");
    ASSERT_STR_EQ("{\"changed\":[\"strategies\"]}", next());
    const char *const order[] = {"mine"};
    firc_strat_no_t no = {0};
    ASSERT_EQ(204, firc_strat_order_put(hx.strat, order, 1, 0, &no));
    ASSERT_STR_EQ("{\"changed\":[\"strategies\"]}", next());
    char p[256];
    snprintf(p, sizeof p, "%s/mine", hx.strat);
    ASSERT_EQ(0, unlink(p));
    ASSERT_STR_EQ("{\"changed\":[\"strategies\"]}", next());
    PASS();
}

TEST strategies_change_with_the_groups_that_play_them(void)
{
    ASSERT(up());
    firc_group_t *x = added("one", "nwg0", false);
    x->rules = calloc(1, sizeof(firc_rule_t *));
    x->rules[0] = rule_of("domain", "a.example");
    x->n_rules = 1;
    uint64_t was = value(FIRC_CHANGES_STRATEGIES);
    e_name(x);
    e_rule_text(x);
    (void)firc_strset(&x->rules[0]->strategy_tcp, "golden:1");
    ASSERT_EQm("only own strategies name their groups", was, value(FIRC_CHANGES_STRATEGIES));
    (void)firc_strset(&x->rules[0]->strategy_tcp, "user:mine");
    ASSERT(value(FIRC_CHANGES_STRATEGIES) != was);
    was = value(FIRC_CHANGES_STRATEGIES);
    (void)firc_strset(&x->rules[0]->strategy_tcp, "user:other");
    ASSERT(value(FIRC_CHANGES_STRATEGIES) != was);
    was = value(FIRC_CHANGES_STRATEGIES);
    (void)firc_strset(&x->rules[0]->strategy_quic, "user:mine");
    ASSERT(value(FIRC_CHANGES_STRATEGIES) != was);
    was = value(FIRC_CHANGES_STRATEGIES);
    (void)firc_strset(&x->name, "renamed");
    ASSERT(value(FIRC_CHANGES_STRATEGIES) != was);
    PASS();
}

TEST strategies_change_when_the_first_desync_tunnel_runs(void)
{
    ASSERT(up());
    uint64_t was = value(FIRC_CHANGES_STRATEGIES);
    ASSERT(apply(ONE_TUN("")));
    pump(200);
    ASSERT_EQm("a tunnel with nodes plays none", was, value(FIRC_CHANGES_STRATEGIES));
    setenv("FAKE_MODE", "desync", 1);
    ASSERT(apply("tunnels:\n  - id: d\n    device: tunvless1\n    desync: true\n"));
    pump(300);
    ASSERT(value(FIRC_CHANGES_STRATEGIES) != was);
    PASS();
}

static firc_sc_state_t check_state(void) { return firc_stratcheck_view(hx.tun.check)->state; }

TEST a_strategy_check_is_told_at_its_start_each_step_and_its_end(void)
{
    static const char *const sites[] = {"a.test"};
    static const firc_sc_strategy_t one[] = {{1, "--lua-desync=fake", false, NULL}};
    ASSERT(watch(ALL));
    ASSERT_EQ(FIRC_OK, firc_httpd_listen_tcp(hx.http, "127.0.0.1", DOH_PORT));
    put_file(hx.dir, "say",
             "hold() { while [ ! -e \"$FAKE_CHECK_DIR/$1\" ]; do sleep 0.02; done; }\n"
             "hold go1\necho 'site a.test closed 0 1'\nhold go2\necho 'cell 1 a.test run 1 1'\nhold go3\necho done\n");
    hx.doh = firc_doh_new(hx.loop);
    ASSERT_EQ(FIRC_OK, firc_doh_start(hx.doh));
    hx.tun.check = firc_stratcheck_new(hx.loop, hx.doh);
    ASSERT_STR_EQ("nothing", quiet());
    char url[64];
    snprintf(url, sizeof url, "http://127.0.0.1:%d/dns-query", DOH_PORT);
    firc_stratcheck_opts_t o = {.binary = FAKE_CHECK, .files = hx.blobs, .resolver = {url, url}};
    uint32_t id = 0;
    ASSERT_EQ(FIRC_OK, firc_stratcheck_start(hx.tun.check, &o, sites, 1, one, 1, &id));
    ASSERT_STR_EQ("{\"changed\":[\"strategies\"]}", next());
    for (int i = 1; i <= 3; i++) {
        while (strcmp(chg_next(&hx.c, 300), "nothing") != 0) {
        }
        ASSERT_EQ(FIRC_SC_RUNNING, check_state());
        char go[8];
        snprintf(go, sizeof go, "go%d", i);
        put_file(hx.dir, go, "");
        ASSERT_STR_EQ("{\"changed\":[\"strategies\"]}", next());
    }
    pump(200);
    ASSERT_EQ(FIRC_SC_DONE, check_state());
    PASS();
}

static bool put_setting(void (*edit)(firc_app_config_t *c))
{
    firc_app_config_t n = {0};
    bool applied[FIRC_SETTINGS_COUNT];
    firc_err_t live = FIRC_OK;
    if (firc_app_config_copy(&n, firc_app_saved_settings(hx.app)) != FIRC_OK) {
        return false;
    }
    edit(&n);
    return firc_app_put_settings(hx.app, &n, NULL, applied, &live) == FIRC_OK;
}

static void s_restart(firc_app_config_t *c) { c->fakeip.max_names = 4321; }
static void s_live(firc_app_config_t *c) { c->update.check = !c->update.check; }

TEST settings_change_when_saved_applied_or_not(void)
{
    ASSERT(watch(ALL));
    ASSERT(put_setting(s_restart));
    bool pending[FIRC_SETTINGS_COUNT];
    ASSERT_EQ(1u, firc_app_pending_restart(hx.app, pending));
    ASSERT_STR_EQ("{\"changed\":[\"settings\"]}", next());
    ASSERT_STR_EQ("nothing", quiet());
    ASSERT(put_setting(s_live));
    ASSERT_STR_EQ("{\"changed\":[\"settings\"]}", next());
    PASS();
}

TEST settings_change_when_only_what_runs_does(void)
{
    ASSERT(up());
    uint64_t was = value(FIRC_CHANGES_SETTINGS);
    hx.cfg.app.update.check = !hx.cfg.app.update.check;
    ASSERT(value(FIRC_CHANGES_SETTINGS) != was);
    PASS();
}

TEST settings_change_when_the_dns_port_is_taken_and_free_again(void)
{
    ASSERT(up());
    int fd = socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);
    struct sockaddr_in sa = {.sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK)};
    socklen_t len = sizeof sa;
    ASSERT_EQ(0, bind(fd, (struct sockaddr *)&sa, sizeof sa));
    ASSERT_EQ(0, getsockname(fd, (struct sockaddr *)&sa, &len));
    firc_dnsproxy_config_t c = {.listen_addr = "127.0.0.1", .listen_port = ntohs(sa.sin_port),
                                .upstream_addr = "127.0.0.1", .upstream_port = 53};
    firc_dnsproxy_t *proxy = NULL;
    ASSERT_EQ(FIRC_OK, firc_dnsproxy_create(&c, hx.loop, NULL, NULL, &proxy));
    uint64_t without = value(FIRC_CHANGES_SETTINGS);
    hx.ctx.dnsproxy = proxy;
    firc_err_t taken = firc_dnsproxy_start(proxy);
    uint64_t was = value(FIRC_CHANGES_SETTINGS);
    close(fd);
    firc_err_t freed = firc_dnsproxy_start(proxy);
    uint64_t now = value(FIRC_CHANGES_SETTINGS);
    hx.ctx.dnsproxy = NULL;
    firc_dnsproxy_destroy(proxy);
    ASSERT(taken != FIRC_OK);
    ASSERT_EQ(FIRC_OK, freed);
    ASSERT(was != without);
    ASSERT(now != was);
    PASS();
}

static void other_value(const firc_setting_t *s, firc_app_config_t *c)
{
    void *at = (char *)c + s->off;
    switch (s->kind) {
    case FIRC_SK_BOOL: *(bool *)at = !*(bool *)at; return;
    case FIRC_SK_ADDR:
    case FIRC_SK_STRING: (void)firc_strset(at, "other"); return;
    case FIRC_SK_PORT: *(uint16_t *)at += 256; return;
    case FIRC_SK_U64: *(uint64_t *)at += UINT64_C(1) << 40; return;
    case FIRC_SK_U32:
    case FIRC_SK_HEX32: *(uint32_t *)at += 1u << 24; return;
    case FIRC_SK_CHUNK: *(uint8_t *)at += 1; return;
    case FIRC_SK_MS:
    case FIRC_SK_SEC: *(firc_duration_t *)at += (firc_duration_t)1 << 40; return;
    case FIRC_SK_LIST: {
        size_t *n = (size_t *)((char *)c + s->off_n);
        char **grown = realloc(*(char ***)at, (*n + 1) * sizeof(char *));
        grown[(*n)++] = strdup("br9");
        *(char ***)at = grown;
        return;
    }
    }
}

TEST every_setting_has_its_part_in_the_stamp(void)
{
    firc_config_t c;
    firc_config_init_defaults(&c);
    uint64_t was = firc_settings_stamp(&c.app);
    ASSERT_EQ(was, firc_settings_stamp(&c.app));
    for (size_t i = 0; i < FIRC_SETTINGS_COUNT; i++) {
        other_value(&firc_settings[i], &c.app);
        uint64_t now = firc_settings_stamp(&c.app);
        ASSERTm(firc_settings[i].path, now != was);
        was = now;
    }
    firc_config_clear(&c);
    PASS();
}

TEST only_the_asked_parts_are_sent(void)
{
    ASSERT(watch("?parts=settings,nonsense,groups"));
    ASSERT(put_setting(s_restart));
    ASSERT(apply(ONE_TUN("    enable: false\n")));
    firc_event_put_log(FIRC_LOG_INFO, 1, NULL, "hello");
    ASSERT(added("one", "nwg0", false) != NULL);
    ASSERT_STR_EQ("{\"changed\":[\"groups\",\"settings\"]}", next());
    ASSERT_STR_EQ("nothing", quiet());
    PASS();
}

TEST a_subscription_to_no_known_part_only_stays_open(void)
{
    ASSERT(watch("?parts=nonsense,group,groupsx"));
    ASSERT(added("one", "nwg0", false) != NULL);
    ASSERT_STR_EQ("nothing", quiet());
    ASSERT_FALSE(hx.c.ended);
    PASS();
}

TEST changes_within_a_tick_are_one_event_and_events_are_a_tick_apart(void)
{
    ASSERT(up());
    hx.ctx.tick_ms = 300;
    ASSERT(chg_open(&hx.c, dial(), pump, ALL));
    ASSERT_STR_EQ("{\"changed\":[]}", next());
    int64_t last = chg_now();
    for (int i = 0; i < 4; i++) {
        ASSERT(added("a", "nwg0", false) != NULL);
        ASSERT(added("b", "nwg0", false) != NULL);
        ASSERT(put_setting(s_live));
        ASSERT_STR_EQ("{\"changed\":[\"groups\",\"settings\"]}", next());
        int64_t now = chg_now();
        ASSERTm("no sooner than a tick after the last one", now - last >= 280);
        last = now;
    }
    PASS();
}

TEST the_first_event_also_keeps_its_distance_when_another_page_is_open(void)
{
    ASSERT(up());
    hx.ctx.tick_ms = 400;
    ASSERT(chg_open(&hx.c, dial(), pump, ALL));
    ASSERT_STR_EQ("{\"changed\":[]}", next());
    pump(550);
    ASSERT(chg_open(&hx.d, dial(), pump, ALL));
    ASSERT_STR_EQ("{\"changed\":[]}", chg_next(&hx.d, 300));
    int64_t from = chg_now();
    ASSERT(added("a", "nwg0", false) != NULL);
    ASSERT_STR_EQ("{\"changed\":[\"groups\"]}", next());
    ASSERTm("the older page is told at its own tick", chg_now() - from < 380);
    ASSERT_STR_EQ("{\"changed\":[\"groups\"]}", chg_next(&hx.d, 2000));
    ASSERTm("the new page not before a tick has passed", chg_now() - from >= 380);
    PASS();
}

TEST a_page_that_comes_does_not_take_a_change_from_the_one_before(void)
{
    ASSERT(up());
    hx.ctx.tick_ms = 300;
    ASSERT(chg_open(&hx.c, dial(), pump, "?parts=groups"));
    ASSERT_STR_EQ("{\"changed\":[]}", next());
    pump(350);
    ASSERT(added("a", "nwg0", false) != NULL);
    ASSERT(chg_open(&hx.d, dial(), pump, "?parts=groups,settings"));
    ASSERT_STR_EQ("{\"changed\":[]}", chg_next(&hx.d, 100));
    chg_read(&hx.c);
    ASSERT_EQm("the change is not told yet", NULL, strstr(hx.c.buf + hx.c.at, "data: "));
    ASSERT_STR_EQ("{\"changed\":[\"groups\"]}", next());
    PASS();
}

TEST events_are_a_second_apart(void)
{
    ASSERT(up());
    hx.ctx.tick_ms = 0;
    ASSERT(chg_open(&hx.c, dial(), pump, "?parts=groups"));
    ASSERT_STR_EQ("{\"changed\":[]}", next());
    ASSERT(added("a", "nwg0", false) != NULL);
    ASSERT_STR_EQ("{\"changed\":[\"groups\"]}", next());
    int64_t from = chg_now();
    ASSERT(added("b", "nwg0", false) != NULL);
    ASSERT_STR_EQ("{\"changed\":[\"groups\"]}", next());
    int64_t took = chg_now() - from;
    ASSERT(took >= 950);
    ASSERT(took < 1900);
    PASS();
}

TEST a_part_first_asked_for_later_starts_from_what_it_is_then(void)
{
    ASSERT(watch("?parts=settings"));
    ASSERT(added("a", "nwg0", false) != NULL);
    ASSERT_STR_EQ("nothing", quiet());
    ASSERT(chg_open(&hx.d, dial(), pump, "?parts=groups"));
    ASSERT_STR_EQ("{\"changed\":[]}", chg_next(&hx.d, 2000));
    ASSERT_STR_EQ("nothing", chg_next(&hx.d, 6 * TICK));
    ASSERT(added("b", "nwg0", false) != NULL);
    ASSERT_STR_EQ("{\"changed\":[\"groups\"]}", chg_next(&hx.d, 2000));
    ASSERT_STR_EQ("nothing", quiet());
    PASS();
}

TEST without_subscribers_there_is_no_timer(void)
{
    ASSERT(up());
    ASSERT_EQ(0, hx.ctx.timer);
    ASSERT(chg_open(&hx.c, dial(), pump, ALL));
    ASSERT_STR_EQ("{\"changed\":[]}", next());
    ASSERT(chg_open(&hx.d, dial(), pump, ALL));
    ASSERT_STR_EQ("{\"changed\":[]}", chg_next(&hx.d, 2000));
    ASSERT(hx.ctx.timer != 0);
    shutdown(hx.c.fd, SHUT_RDWR);
    pump(3 * TICK);
    ASSERTm("the other page keeps it", hx.ctx.timer != 0);
    ASSERT(added("a", "nwg0", false) != NULL);
    ASSERT_STR_EQ("{\"changed\":[\"groups\"]}", chg_next(&hx.d, 2000));
    shutdown(hx.d.fd, SHUT_RDWR);
    pump(3 * TICK);
    ASSERT_EQ(NULL, hx.ctx.subs);
    ASSERT_EQ(0, hx.ctx.timer);
    PASS();
}

TEST the_ninth_subscriber_is_refused_until_one_leaves(void)
{
    ASSERT(up());
    int fd[FIRC_CHANGES_SUBS_MAX];
    for (int i = 0; i < FIRC_CHANGES_SUBS_MAX; i++) {
        fd[i] = dial();
        ASSERT(chg_open(&hx.d, fd[i], pump, ""));
        ASSERT_STR_EQ("{\"changed\":[]}", chg_next(&hx.d, 2000));
    }
    ASSERT(chg_open(&hx.c, dial(), pump, ""));
    ASSERT_STR_EQ("nothing", quiet());
    ASSERT(strstr(hx.c.buf, "HTTP/1.1 503 ") == hx.c.buf);
    ASSERT(strstr(hx.c.buf, "{\"error\":\"too many subscribers\"}") != NULL);
    close(fd[0]);
    pump(2 * TICK);
    close(hx.c.fd);
    ASSERT(chg_open(&hx.c, dial(), pump, ""));
    ASSERT_STR_EQ("{\"changed\":[]}", next());
    for (int i = 1; i + 1 < FIRC_CHANGES_SUBS_MAX; i++) {
        close(fd[i]);
    }
    PASS();
}

static int room_for(const char *text, size_t n)
{
    int sv[2];
    int count = 0;
    if (socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, sv) != 0) {
        return 0;
    }
    while (send(sv[0], text, n, MSG_DONTWAIT | MSG_NOSIGNAL) == (ssize_t)n) {
        count++;
    }
    close(sv[0]);
    close(sv[1]);
    return count;
}

TEST a_page_that_stops_reading_is_closed_when_its_socket_is_full_and_the_others_go_on(void)
{
    static const char chunk[] = "1f\r\ndata: {\"changed\":[\"journal\"]}\n\n\r\n";
    int room = room_for(chunk, sizeof chunk - 1);
    ASSERT(room > 100);
    ASSERT(up());
    hx.ctx.tick_ms = 2;
    ASSERT(chg_open(&hx.d, dial(), pump, "?parts=journal"));
    ASSERT_STR_EQ("{\"changed\":[]}", chg_next(&hx.d, 2000));
    ASSERT(chg_open(&hx.c, dial(), pump, "?parts=journal"));
    ASSERT_STR_EQ("{\"changed\":[]}", next());
    const firc_changes_sub_t *page = hx.ctx.subs;
    int told = 0;
    while (hx.ctx.subs != NULL && told <= 2 * room) {
        firc_event_put_log(FIRC_LOG_INFO, 1, NULL, "x");
        hx.c.len = hx.c.at = 0;
        memset(hx.c.buf, 0, 256);
        ASSERT_STR_EQ("{\"changed\":[\"journal\"]}", next());
        told++;
        struct pollfd p = {.fd = hx.d.fd, .events = POLLRDHUP};
        if (poll(&p, 1, 0) == 1 && (p.revents & (POLLRDHUP | POLLHUP)) != 0) {
            break;
        }
    }
    ASSERTm("not before its socket was full", told >= room / 2);
    ASSERTm("nothing is kept for it beyond that", told <= room + 8);
    ASSERT_FALSE(hx.c.ended);
    ASSERT_EQ(page, hx.ctx.subs);
    PASS();
}

static int server_end_of(int fd)
{
    struct sockaddr_in me, peer;
    socklen_t len = sizeof me;
    if (getsockname(fd, (struct sockaddr *)&me, &len) != 0) {
        return -1;
    }
    for (int i = 0; i < 256; i++) {
        len = sizeof peer;
        if (getpeername(i, (struct sockaddr *)&peer, &len) == 0 && peer.sin_family == AF_INET &&
            peer.sin_port == me.sin_port) {
            return i;
        }
    }
    return -1;
}

TEST a_page_whose_host_is_gone_is_dropped_after_30_seconds(void)
{
    ASSERT(up());
    ASSERT_EQ(FIRC_OK, firc_httpd_listen_tcp(hx.http, "127.0.0.1", TCP_PORT));
    struct sockaddr_in to = {.sin_family = AF_INET, .sin_port = htons(TCP_PORT)};
    to.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    int fd = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
    ASSERT_EQ(0, connect(fd, (struct sockaddr *)&to, sizeof to));
    ASSERT(chg_open(&hx.c, fd, pump, ALL));
    ASSERT_STR_EQ("{\"changed\":[]}", next());
    int held = server_end_of(fd);
    ASSERT(held >= 0);
    unsigned ms = 0;
    socklen_t len = sizeof ms;
    ASSERT_EQ(0, getsockopt(held, IPPROTO_TCP, TCP_USER_TIMEOUT, &ms, &len));
    ASSERT_EQ(30000u, ms);
    PASS();
}

static int64_t until_ping(void)
{
    int64_t from = chg_now();
    hx.c.len = hx.c.at = 0;
    memset(hx.c.buf, 0, sizeof hx.c.buf);
    while (strstr(hx.c.buf, ": ping\n\n") == NULL && chg_now() - from < 5000) {
        (void)chg_next(&hx.c, 5);
    }
    return chg_now() - from;
}

TEST a_silent_stream_is_pinged_every_10_ticks_and_an_event_puts_the_ping_off(void)
{
    ASSERT(up());
    hx.ctx.tick_ms = 50;
    ASSERT(chg_open(&hx.c, dial(), pump, ALL));
    ASSERT_STR_EQ("{\"changed\":[]}", next());
    (void)until_ping();
    int64_t took = until_ping();
    ASSERT(took >= 480);
    ASSERT(took < 950);
    hx.c.len = hx.c.at = 0;
    memset(hx.c.buf, 0, sizeof hx.c.buf);
    int64_t from = chg_now();
    while (chg_now() - from < 1200) {
        ASSERT(put_setting(s_live));
        ASSERT_STR_EQ("{\"changed\":[\"settings\"]}", next());
        (void)chg_next(&hx.c, 50);
    }
    ASSERT_EQ(NULL, strstr(hx.c.buf, ": ping"));
    PASS();
}

TEST a_shutdown_ends_a_held_stream(void)
{
    ASSERT(watch(""));
    firc_changes_close(&hx.ctx);
    ASSERT_EQ(0, hx.ctx.timer);
    ASSERT_EQ(NULL, hx.ctx.subs);
    firc_httpd_destroy(hx.http);
    hx.http = NULL;
    chg_read(&hx.c);
    ASSERT(hx.c.ended);
    ASSERTm("terminated, not cut", hx.c.len > 5 && strcmp(hx.c.buf + hx.c.len - 5, "0\r\n\r\n") == 0);
    PASS();
}

SUITE(changes)
{
    SET_TEARDOWN(teardown, NULL);
    RUN_TEST(the_first_event_names_nothing_and_a_still_daemon_sends_no_other);
    RUN_TEST(groups_change_with_their_set_and_their_settings);
    RUN_TEST(each_field_of_a_group_counts_or_does_not);
    RUN_TEST(groups_change_with_the_number_of_a_lists_rules);
    RUN_TEST(groups_change_when_the_active_interface_moves);
    RUN_TEST(groups_change_with_why_the_rules_are_not_written);
    RUN_TEST(groups_change_when_the_first_write_is_awaited);
    RUN_TEST(groups_change_when_their_resolver_does);
    RUN_TEST(groups_change_when_a_tunnel_loses_a_strategy_a_rule_plays);
    RUN_TEST(groups_with_a_strategy_change_when_their_tunnel_stops_being_a_desync_one);
    RUN_TEST(groups_change_with_the_strategy_files_while_a_rule_plays_one);
    RUN_TEST(groups_change_when_a_name_turns_out_pinned_two_ways);
    RUN_TEST(groups_change_with_an_entry_of_the_interface_list_but_not_with_its_age);
    RUN_TEST(groups_change_when_one_stops_being_live);
    RUN_TEST(groups_change_until_a_list_sync_ended);
    RUN_TEST(tunnels_change_with_their_config_and_their_status);
    RUN_TEST(tunnels_change_when_a_node_goes_down);
    RUN_TEST(tunnels_change_when_another_node_becomes_active);
    RUN_TEST(tunnels_change_when_a_check_says_otherwise);
    RUN_TEST(tunnels_do_not_change_with_another_delay);
    RUN_TEST(tunnels_change_with_what_a_tunnel_says_of_its_nodes_but_not_with_its_counts);
    RUN_TEST(tunnels_change_when_a_check_by_hand_ends_as_the_last_one_did);
    RUN_TEST(tunnels_change_when_the_active_node_is_another_one_of_the_same_name);
    RUN_TEST(tunnels_change_with_a_row_of_a_node);
    RUN_TEST(tunnels_change_when_a_fallback_goes_down);
    RUN_TEST(tunnels_change_with_the_record_the_router_keeps);
    RUN_TEST(tunnels_change_with_the_groups_they_list);
    RUN_TEST(tunnels_change_with_the_segments_kernel_tcp_skips_and_a_probe_under_way);
    RUN_TEST(tunnels_do_not_change_with_traffic);
    RUN_TEST(tunnels_change_when_a_node_probe_ends_even_within_one_tick);
    RUN_TEST(tunnels_change_when_a_subscription_was_fetched);
    RUN_TEST(the_journal_changes_with_an_event_and_nothing_else_does);
    RUN_TEST(a_capture_is_told_at_its_start_and_its_end);
    RUN_TEST(a_capture_over_within_one_tick_is_told_by_its_result);
    RUN_TEST(a_speed_test_is_told_until_its_result);
    RUN_TEST(each_phase_of_a_speed_test_counts);
    RUN_TEST(a_speed_test_over_within_one_tick_is_told_by_its_result);
    RUN_TEST(saved_strategies_and_their_files_and_order_count);
    RUN_TEST(strategies_change_with_the_groups_that_play_them);
    RUN_TEST(strategies_change_when_the_first_desync_tunnel_runs);
    RUN_TEST(a_strategy_check_is_told_at_its_start_each_step_and_its_end);
    RUN_TEST(settings_change_when_saved_applied_or_not);
    RUN_TEST(settings_change_when_only_what_runs_does);
    RUN_TEST(settings_change_when_the_dns_port_is_taken_and_free_again);
    RUN_TEST(every_setting_has_its_part_in_the_stamp);
    RUN_TEST(only_the_asked_parts_are_sent);
    RUN_TEST(a_subscription_to_no_known_part_only_stays_open);
    RUN_TEST(changes_within_a_tick_are_one_event_and_events_are_a_tick_apart);
    RUN_TEST(the_first_event_also_keeps_its_distance_when_another_page_is_open);
    RUN_TEST(a_page_that_comes_does_not_take_a_change_from_the_one_before);
    RUN_TEST(events_are_a_second_apart);
    RUN_TEST(a_part_first_asked_for_later_starts_from_what_it_is_then);
    RUN_TEST(without_subscribers_there_is_no_timer);
    RUN_TEST(the_ninth_subscriber_is_refused_until_one_leaves);
    RUN_TEST(a_page_that_stops_reading_is_closed_when_its_socket_is_full_and_the_others_go_on);
    RUN_TEST(a_page_whose_host_is_gone_is_dropped_after_30_seconds);
    RUN_TEST(a_silent_stream_is_pinged_every_10_ticks_and_an_event_puts_the_ping_off);
    RUN_TEST(a_shutdown_ends_a_held_stream);
}

GREATEST_MAIN_DEFS();

int main(int argc, char **argv)
{
    GREATEST_MAIN_BEGIN();
    RUN_SUITE(changes);
    GREATEST_MAIN_END();
}
