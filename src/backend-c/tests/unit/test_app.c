#define _GNU_SOURCE /* NOLINT(bugprone-reserved-identifier) */
#include "greatest.h"
#include "tmpdirs.h"

#define TNOW INT64_C(1000)
#include "test_ids.h"
#include "firc/sub_fetch.h"
#include <sys/socket.h>

#include <arpa/inet.h>
#include <errno.h>
#include <inttypes.h>
#include <malloc.h>
#include <netinet/in.h>
#include <stdio.h>
#include <linux/netfilter/ipset/ip_set.h>
#include <linux/rtnetlink.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <unistd.h>

#include "fake_conntrack.h"
#include "fake_iptables.h"
#include "fake_nflog.h"
#include "fake_rtnl.h"
#include "fake_setnl.h"
#include "setnl_xt_bridge.h"
#include "firc/ruleset.h"

#include "firc/app.h"
#include "firc/doh.h"
#include "firc/resolveroute.h"
#include "firc/conntrack.h"
#include "firc/fakeip.h"
#include "firc/ifchoose.h"
#include "firc/mark.h"
#include "firc/iptables.h"
#include "firc/netfilter_cleaner.h"
#include "firc/port_remap.h"
#include "firc/log.h"
#include "firc/logrep.h"
#include "firc/anscache.h"
#include "firc/dnspipeline.h"
#include "firc/dnsproxy.h"
#include "firc/dnswire.h"
#include "firc/events.h"
#include "firc/recall.h"
#include "firc/rulesnap.h"
#include "firc/taprules.h"
#include <net/if.h>
#include <sys/eventfd.h>
#include <pthread.h>
#include <semaphore.h>
#include <sched.h>
#include <stdatomic.h>
#include "test_group_lists_util.h"
#include "test_app_lists_util.h"

static firc_group_t *make_group(const char *name, bool enable) {
    firc_group_t *g = firc_group_new();
    g->id = test_random_id();
    firc_strset(&g->name, name);
    firc_strset(&g->iface, "eth0");
    g->enable = enable;
    return g;
}

static firc_rule_t *make_rule(void) {
    firc_rule_t *r = firc_rule_new();
    r->id = test_random_id();
    firc_rule_set_type(r, "domain");
    firc_strset(&r->rule, "example.com");
    r->enable = true;
    return r;
}

TEST create_wraps_preexisting_groups(void) {
    firc_config_t cfg;
    firc_config_init_defaults(&cfg);
    firc_config_add_group(&cfg, make_group("g1", false));
    firc_config_add_group(&cfg, make_group("g2", false));

    firc_app_deps_t deps = {.cfg = &cfg};
    firc_app_t *app = firc_app_create(&deps);
    ASSERT(app != NULL);

    ASSERT_EQ(2u, firc_app_user_group_count(app));
    ASSERT_STR_EQ("g1", firc_ruleset_group(firc_app_user_group_at(app, 0))->name);
    ASSERT_STR_EQ("g2", firc_ruleset_group(firc_app_user_group_at(app, 1))->name);

    firc_app_destroy(app);
    firc_config_clear(&cfg);
    PASS();
}

TEST add_group_rejects_duplicate_id(void) {
    firc_config_t cfg;
    firc_config_init_defaults(&cfg);
    firc_app_deps_t deps = {.cfg = &cfg};
    firc_app_t *app = firc_app_create(&deps);

    firc_group_t *g1 = make_group("g1", false);
    ASSERT_EQ(FIRC_OK, firc_app_add_group(app, g1));

    firc_group_t *dup = make_group("dup", false);
    dup->id = g1->id;
    ASSERT_EQ(FIRC_ERR_EXIST, firc_app_add_group(app, dup));
    ASSERT_EQ(1u, firc_app_user_group_count(app));
    ASSERT_EQ(1u, cfg.n_groups);

    firc_app_destroy(app);
    firc_config_clear(&cfg);
    PASS();
}

TEST add_group_rejects_duplicate_rule_id(void) {
    firc_config_t cfg;
    firc_config_init_defaults(&cfg);
    firc_app_deps_t deps = {.cfg = &cfg};
    firc_app_t *app = firc_app_create(&deps);

    firc_group_t *g = make_group("g", false);
    firc_rule_t *r1 = make_rule();
    firc_rule_t *r2 = make_rule();
    r2->id = r1->id;
    firc_group_add_rule(g, r1);
    firc_group_add_rule(g, r2);

    ASSERT_EQ(FIRC_ERR_INVAL, firc_app_add_group(app, g));
    ASSERT_EQ(0u, firc_app_user_group_count(app));
    ASSERT_EQ(0u, cfg.n_groups);

    firc_app_destroy(app);
    firc_config_clear(&cfg);
    PASS();
}

TEST add_group_while_not_running_does_not_touch_netfilter(void) {
    firc_config_t cfg;
    firc_config_init_defaults(&cfg);
    firc_app_deps_t deps = {.cfg = &cfg};
    firc_app_t *app = firc_app_create(&deps);

    firc_group_t *g = make_group("g", true);
    ASSERT_EQ(FIRC_OK, firc_app_add_group(app, g));
    ASSERT_EQ(1u, firc_app_user_group_count(app));
    ASSERT(!firc_ruleset_runtime_enabled(firc_app_user_group_at(app, 0)));

    firc_app_destroy(app);
    firc_config_clear(&cfg);
    PASS();
}

TEST add_group_while_running_rolls_back_on_failure(void) {
    if (geteuid() == 0) { SKIPm("would write real rules as root"); }
    firc_config_t cfg;
    firc_config_init_defaults(&cfg);

    firc_fake_ipt_t *fake4 = firc_fake_ipt_new(FIRC_IPT_PROTO_IPV4);
    firc_ipt_t *ipt4 = firc_ipt_new(firc_fake_ipt_as_xt(fake4), "FIRC_");
    firc_rtnl_t *rtnl = firc_rtnl_open();
    ASSERT(ipt4 != NULL && rtnl != NULL);

    firc_app_deps_t deps = {.cfg = &cfg, .ipt4 = ipt4, .rtnl = rtnl};
    firc_app_t *app = firc_app_create(&deps);
    firc_app_set_running(app, true);

    firc_group_t *g = make_group("g", true);
    firc_err_t err = firc_app_add_group(app, g);
    ASSERT(err != FIRC_OK);
    ASSERT_EQ(0u, firc_app_user_group_count(app));
    ASSERT_EQ(0u, cfg.n_groups);

    firc_app_destroy(app);
    firc_ipt_free(ipt4);
    firc_rtnl_close(rtnl);
    firc_config_clear(&cfg);
    PASS();
}

TEST clear_groups_empties_both_lists(void) {
    firc_config_t cfg;
    firc_config_init_defaults(&cfg);
    firc_app_deps_t deps = {.cfg = &cfg};
    firc_app_t *app = firc_app_create(&deps);

    firc_app_add_group(app, make_group("a", false));
    firc_app_add_group(app, make_group("b", false));
    ASSERT_EQ(2u, firc_app_user_group_count(app));

    firc_app_clear_groups(app);
    ASSERT_EQ(0u, firc_app_user_group_count(app));
    ASSERT_EQ(0u, cfg.n_groups);

    firc_app_destroy(app);
    firc_config_clear(&cfg);
    PASS();
}

typedef struct {
    firc_config_t cfg;
    firc_fakeip_t *pool;
    firc_fake_ipt_t *fake;
    firc_ipt_t *ipt;
    firc_fake_ipt_t *fake6;
    firc_ipt_t *ipt6;
    firc_port_remap_t *remap;
    fake_rtnl_t *kernel;
    firc_rtnl_t *rtnl;
    fake_ct_t *ctk;
    firc_ct_t *ct;
    fake_setnl_t *setk;
    firc_setnl_t *sets;
    setnl_xt_bridge_t bridge;
    firc_dns_pipeline_t *pipeline;
    firc_resolve_router_t *router;
    firc_app_t *app;
} locked_app_t;

/* Fake nflog kernels, [0] new connections and [1] hellos: a real bind needs CAP_NET_ADMIN. */
static fake_nflog_t *g_tap_kernel[2];

static int tap_slot(uint16_t group) { return group == FIRC_TAP_GROUP_NEW ? 0 : 1; }

static firc_nflog_t *tap_fake_open(uint16_t group, uint16_t copy_range) {
    int w = tap_slot(group);
    fake_nflog_stop(g_tap_kernel[w]);
    int fd = -1;
    g_tap_kernel[w] = fake_nflog_start(&fd);
    if (g_tap_kernel[w] == NULL) { return NULL; }
    return firc_nflog_open_fd(fd, group, copy_range);
}

unsigned __real_if_nametoindex(const char *name);
unsigned __wrap_if_nametoindex(const char *name);
unsigned __wrap_if_nametoindex(const char *name) {
    return __real_if_nametoindex(strncmp(name, "tunvless", 8) == 0 ? "lo" : name);
}

static int g_iface_there = -1;
static unsigned test_iface_index(const char *name) {
    if (g_iface_there >= 0) { return g_iface_there ? 1u : 0u; }
    return if_nametoindex(name);
}

static int64_t g_capture_seconds;
static bool g_app_no_sets;
static bool g_app_no_pool;
static bool g_app_no_v6;
static const char *g_app_lack_target;
static bool g_app_lack_v6_only;
static bool g_app_raw;

static firc_xt_t *app_xt(firc_fake_ipt_t *f, bool v6) {
    firc_xt_t *xt = firc_fake_ipt_as_xt(f);
    if (g_app_raw) {
        firc_fake_xt_add_raw(firc_fake_ipt_xt(f));
        firc_xt_probe_seal(xt);
    }
    if (g_app_lack_target != NULL && xt != NULL && (v6 || !g_app_lack_v6_only)) {
        firc_fake_xt_lack(firc_fake_ipt_xt(f), true, g_app_lack_target, 0);
        (void)firc_xt_probe(xt);
    }
    return xt;
}

static firc_dnsproxy_t *g_app_proxy;
static firc_kn_resolvers_t *g_app_resolvers;
static uint64_t (*g_app_mono)(void);
static uint64_t g_now_ms;
static uint64_t test_clock(void) { return g_now_ms; }
static char g_proxy_sentinel_byte;
#define PROXY_SENTINEL ((firc_dnsproxy_t *)(void *)&g_proxy_sentinel_byte)

typedef struct {
    firc_id_t ids[16];
    size_t n;
} id_log_t;

static id_log_t g_closed, g_forgot;

static void id_log_add(id_log_t *l, firc_id_t id) {
    if (l->n < sizeof(l->ids) / sizeof(l->ids[0])) { l->ids[l->n++] = id; }
}

static size_t id_log_count(const id_log_t *l, firc_id_t id) {
    size_t c = 0;
    for (size_t i = 0; i < l->n; i++) { c += firc_id_equal(l->ids[i], id) ? 1u : 0u; }
    return c;
}

void __real_firc_dnsproxy_close_group_pools(firc_dnsproxy_t *p, firc_id_t group_id);
void __real_firc_dnsproxy_forget_group(firc_dnsproxy_t *p, firc_id_t group_id);
void __wrap_firc_dnsproxy_close_group_pools(firc_dnsproxy_t *p, firc_id_t group_id);
void __wrap_firc_dnsproxy_forget_group(firc_dnsproxy_t *p, firc_id_t group_id);

void __wrap_firc_dnsproxy_close_group_pools(firc_dnsproxy_t *p, firc_id_t group_id) {
    if (p == PROXY_SENTINEL) {
        id_log_add(&g_closed, group_id);
        return;
    }
    __real_firc_dnsproxy_close_group_pools(p, group_id);
}

void __wrap_firc_dnsproxy_forget_group(firc_dnsproxy_t *p, firc_id_t group_id) {
    if (p == PROXY_SENTINEL) {
        id_log_add(&g_forgot, group_id);
        return;
    }
    __real_firc_dnsproxy_forget_group(p, group_id);
}

static firc_doh_t *g_app_doh;
static firc_dot_t *g_app_dot;
static uint32_t g_forgot_marks[32];
static size_t g_n_forgot_marks;
static uint32_t g_forgot_dot_marks[32];
static size_t g_n_forgot_dot_marks;

static size_t forgot_mark_count(uint32_t mark) {
    size_t c = 0;
    for (size_t i = 0; i < g_n_forgot_marks; i++) { c += g_forgot_marks[i] == mark ? 1u : 0u; }
    return c;
}

static size_t forgot_dot_mark_count(uint32_t mark) {
    size_t c = 0;
    for (size_t i = 0; i < g_n_forgot_dot_marks; i++) { c += g_forgot_dot_marks[i] == mark ? 1u : 0u; }
    return c;
}

void __real_firc_doh_forget_mark(firc_doh_t *d, uint32_t mark);
void __wrap_firc_doh_forget_mark(firc_doh_t *d, uint32_t mark);

void __wrap_firc_doh_forget_mark(firc_doh_t *d, uint32_t mark) {
    if (g_n_forgot_marks < sizeof(g_forgot_marks) / sizeof(g_forgot_marks[0])) {
        g_forgot_marks[g_n_forgot_marks++] = mark;
    }
    __real_firc_doh_forget_mark(d, mark);
}

void __real_firc_dot_forget_mark(firc_dot_t *d, uint32_t mark);
void __wrap_firc_dot_forget_mark(firc_dot_t *d, uint32_t mark);

void __wrap_firc_dot_forget_mark(firc_dot_t *d, uint32_t mark) {
    if (g_n_forgot_dot_marks < sizeof(g_forgot_dot_marks) / sizeof(g_forgot_dot_marks[0])) {
        g_forgot_dot_marks[g_n_forgot_dot_marks++] = mark;
    }
    __real_firc_dot_forget_mark(d, mark);
}

static const bool k_no_v6[FIRC_KTCP_DEVICES];
static uint32_t g_app_max_names = 64;

static bool locked_app_up_ex(locked_app_t *l, firc_loop_t *loop,
                             firc_nflog_t *(*nflog_open)(uint16_t, uint16_t), bool committer);
static bool locked_app_up_full(locked_app_t *l, firc_loop_t *loop,
                               firc_nflog_t *(*nflog_open)(uint16_t, uint16_t));

static bool locked_app_up_with_loop(locked_app_t *l, firc_loop_t *loop) {
    return locked_app_up_full(l, loop, tap_fake_open);
}

static bool locked_app_up(locked_app_t *l) {
    return locked_app_up_full(l, NULL, tap_fake_open);
}

static bool locked_app_up_ex(locked_app_t *l, firc_loop_t *loop,
                             firc_nflog_t *(*nflog_open)(uint16_t, uint16_t), bool committer) {
    memset(l, 0, sizeof(*l));
    firc_event_reset_for_test();
    firc_config_init_defaults(&l->cfg);
    {
        firc_fakeip_cfg_t pc = {0};
        pc.v4.base.len = 4; pc.v4.base.b[0] = 198; pc.v4.base.b[1] = 18;
        pc.v4.pool_cidr = 15; pc.v4.chunk_cidr = 24;
        pc.v6.base.len = 16; pc.v6.base.b[0] = 0xfd; pc.v6.base.b[1] = 0x37;
        pc.v6.pool_cidr = 48; pc.v6.chunk_cidr = 64;
        pc.max_names = g_app_max_names; pc.idle_secs = 86400; pc.clamp_secs = 300;
        if (firc_fakeip_new(&pc, &l->pool) != FIRC_OK) { return false; }
    }
    l->pipeline = firc_dns_pipeline_create();
    if (l->pipeline == NULL) { return false; }
    l->router = firc_resolve_router_new(l->pipeline);
    if (l->router == NULL) { return false; }
    l->fake = firc_fake_ipt_new(FIRC_IPT_PROTO_IPV4);
    l->ipt = firc_ipt_new(app_xt(l->fake, false), "FIRC_");
    l->fake6 = firc_fake_ipt_new(FIRC_IPT_PROTO_IPV6);
    l->ipt6 = firc_ipt_new(app_xt(l->fake6, true), "FIRC_");
    g_app_lack_target = NULL;
    g_app_lack_v6_only = false;
    firc_netfilter_register_base_chains(l->ipt, l->ipt6);
    l->kernel = fake_rtnl_start(&l->rtnl);
    if (l->kernel == NULL) { return false; }
    l->ctk = fake_ct_start(&l->ct);
    if (l->ctk == NULL) { return false; }
    if (!g_app_no_sets) {
        l->setk = fake_setnl_start(&l->sets);
        if (l->setk == NULL) { return false; }
        bridge_attach(&l->bridge, l->setk, l->fake, l->fake6);
    }
    firc_app_deps_t deps = {.cfg = &l->cfg,
                            .ipt4 = l->ipt,
                            .ipt6 = g_app_no_v6 ? NULL : l->ipt6,
                            .rtnl = l->rtnl,
                            .ct = l->ct,
                            .sets = l->sets,
                            .pipeline = l->pipeline,
                            .router = l->router,
                            .proxy = g_app_proxy,
                            .doh = g_app_doh,
                            .dot = g_app_dot,
                            .resolvers = g_app_resolvers,
                            .pool = g_app_no_pool ? NULL : l->pool,
                            .loop = loop,
                            .nflog_open = nflog_open,
                            .iface_index = test_iface_index,
                            .capture_seconds = g_capture_seconds,
                            .mono_ms = g_app_mono};
    g_capture_seconds = 0;
    g_app_proxy = NULL;
    g_app_doh = NULL;
    g_app_dot = NULL;
    g_app_resolvers = NULL;
    g_app_mono = NULL;
    g_app_no_sets = false;
    g_app_no_pool = false;
    g_app_no_v6 = false;
    l->app = firc_app_create(&deps);
    l->remap = firc_port_remap_new(l->cfg.app.netfilter.iptables.chain_prefix, 53, 3553, NULL, 0,
                                  l->ipt, NULL);
    if (firc_port_remap_enable(l->remap) != FIRC_OK) { return false; }
    firc_fake_ipt_reset(l->fake);
    if (g_app_raw) { firc_fake_xt_add_raw(firc_fake_ipt_xt(l->fake)); }
    g_app_raw = false;
    static const char *pre[] = {"-i", "eth0", "-j", "ACCEPT"};
    const char *const *rules[1] = {pre};
    size_t lens[1] = {4};
    firc_fake_ipt_set_initial_rules(l->fake, "nat", "PREROUTING", rules, lens, 1);
    firc_app_set_port_remap(l->app, l->remap);
    return !committer || firc_app_start_netfilter_committer(l->app) == FIRC_OK;
}

static bool locked_app_up_full(locked_app_t *l, firc_loop_t *loop,
                               firc_nflog_t *(*nflog_open)(uint16_t, uint16_t)) {
    return locked_app_up_ex(l, loop, nflog_open, true);
}

/* The harness with no committer: the test runs each pass by hand. */
static bool locked_app_up_no_committer(locked_app_t *l) {
    return locked_app_up_ex(l, NULL, tap_fake_open, false);
}

/* Everything but the app, for the test that destroys the app itself. */
static void locked_app_down_rest(locked_app_t *l) {
    g_iface_there = -1;
    g_capture_seconds = 0;
    g_app_proxy = NULL;
    g_app_doh = NULL;
    g_app_dot = NULL;
    g_app_resolvers = NULL;
    g_app_mono = NULL;
    g_app_no_sets = false;
    g_app_no_pool = false;
    g_app_no_v6 = false;
    g_app_lack_target = NULL;
    g_app_lack_v6_only = false;
    for (int w = 0; w < 2; w++) {
        fake_nflog_stop(g_tap_kernel[w]);
        g_tap_kernel[w] = NULL;
    }
    bridge_detach(&l->bridge);
    firc_setnl_free(l->sets);
    fake_setnl_stop(l->setk);
    firc_ct_close(l->ct);
    fake_ct_stop(l->ctk);
    firc_port_remap_free(l->remap);
    firc_rtnl_close(l->rtnl);
    fake_rtnl_stop(l->kernel);
    firc_ipt_free(l->ipt);
    firc_ipt_free(l->ipt6);
    firc_resolve_router_free(l->router);
    firc_dns_pipeline_destroy(l->pipeline);
    firc_fakeip_free(l->pool);
    firc_config_clear(&l->cfg);
}

static void locked_app_down(locked_app_t *l) {
    firc_app_destroy(l->app);
    l->app = NULL;
    locked_app_down_rest(l);
}

static void sleep_ms(long ms) {
    struct timespec ts = {.tv_sec = ms / 1000, .tv_nsec = (ms % 1000) * 1000000L};
    nanosleep(&ts, NULL);
}

static bool pass_landed(const locked_app_t *l) {
    return firc_fake_ipt_chain_exists(l->fake, "nat", "FIRC_DNSOR");
}

static void *drain_loop(void *ud);

/* Capture state belongs to the loop thread, so tests run the loop on this thread, never a second one. */
static void stop_the_loop(firc_loop_t *loop, void *ud) {
    (void)ud;
    firc_loop_stop(loop);
}

/* Call once per loop: firc_loop_stop is final, and a second run dispatches nothing. */
static bool run_loop_for(firc_loop_t *loop, uint64_t ms) {
    int id = 0;
    if (firc_loop_add_timer(loop, ms, 0, stop_the_loop, loop, &id) != FIRC_OK) { return false; }
    return firc_loop_run(loop) == FIRC_OK;
}

static bool tap_chain_there(const locked_app_t *l) {
    return firc_fake_ipt_chain_exists(l->fake, "mangle", "FIRC_TAP");
}

static bool tap_chain_there6(const locked_app_t *l) {
    return firc_fake_ipt_chain_exists(l->fake6, "mangle", "FIRC_TAP");
}

static bool wait_for_chain(const locked_app_t *l, bool want) {
    for (int i = 0; i < 500; i++) {
        if (tap_chain_there(l) == want) { return true; }
        sleep_ms(10);
    }
    return tap_chain_there(l) == want;
}

/* The first rule the capture staged, joined, for asserting on */
static bool tap_rule_text(const locked_app_t *l, char *out, size_t cap) {
    firc_ipt_rule_t *const *rules = NULL;
    size_t n = 0;
    out[0] = '\0';
    firc_app_nf_enter(l->app);
    char *s = NULL;
    if (firc_fake_ipt_get_rules(l->fake, "mangle", "FIRC_TAP", &rules, &n) && n > 0) {
        s = firc_ipt_rule_string(rules[0]);
    }
    firc_app_nf_leave(l->app);
    if (s == NULL) { return false; }
    snprintf(out, cap, "%s", s);
    free(s);
    return true;
}

static bool running(const locked_app_t *l) {
    firc_capture_status_t st;
    firc_app_capture_status(l->app, &st);
    return st.running;
}

static firc_event_t g_events[256];

static size_t journal(uint64_t since) {
    uint64_t next = 0, dropped = 0;
    return firc_event_read(since, g_events, sizeof(g_events) / sizeof(g_events[0]), &next,
                           &dropped);
}

static bool journal_says(uint64_t since, const char *needle) {
    size_t n = journal(since);
    for (size_t i = 0; i < n; i++) {
        if (g_events[i].kind == FIRC_EVENT_LOG && strstr(g_events[i].u.log.text, needle) != NULL) {
            return true;
        }
    }
    return false;
}

/* The last seq in the journal, for reading only what comes after it */
static uint64_t journal_mark(void) {
    size_t n = journal(0);
    return n > 0 ? g_events[n - 1].seq : 0;
}

/* The bypass events past `since`, copied to `out` (at most `cap`) */
static size_t journal_bypasses(uint64_t since, firc_event_bypass_t *out, size_t cap) {
    size_t n = journal(since), k = 0;
    for (size_t i = 0; i < n; i++) {
        if (g_events[i].kind != FIRC_EVENT_BYPASS) { continue; }
        if (k < cap) { out[k] = g_events[i].u.bypass; }
        k++;
    }
    return k;
}

static const uint8_t k_client[] = {192, 168, 1, 42};
static const uint8_t k_real[] = {104, 21, 0, 5};

/* A ClientHello naming `sni` from `client`, as the kernel copies it to the hello socket */
static bool send_hello(const uint8_t *client, const uint8_t *dst, const char *sni) {
    uint8_t rec[1024], pkt[1200], dg[1400];
    size_t rl = fake_nflog_hello(rec, sni);
    size_t pl = fake_nflog_packet(pkt, client, dst, 443, rec, rl);
    return g_tap_kernel[1] != NULL &&
           fake_nflog_send(g_tap_kernel[1], dg, fake_nflog_msg(dg, pkt, pl));
}

/* A new connection's headers, as the kernel copies them to the new-connection socket */
static bool send_new(const uint8_t *client, const uint8_t *dst, uint16_t port) {
    static const uint8_t no_payload[1];
    uint8_t pkt[64], dg[256];
    size_t pl = fake_nflog_packet(pkt, client, dst, port, no_payload, 0);
    return g_tap_kernel[0] != NULL &&
           fake_nflog_send(g_tap_kernel[0], dg, fake_nflog_msg(dg, pkt, pl));
}

/* How many bypass events the journal holds past `since` from `client` */
static size_t bypasses_from(uint64_t since, const uint8_t *client) {
    firc_event_bypass_t b[16];
    size_t n = journal_bypasses(since, b, 16), k = 0;
    for (size_t i = 0; i < n && i < 16; i++) {
        if (b[i].client.len == 4 && memcmp(b[i].client.b, client, 4) == 0) { k++; }
    }
    return k;
}

/* Catches: a firmware table rewrite removing the capture rules with no pass putting them back. */
TEST a_capture_survives_the_firmware_rewriting_the_table(void) {
    locked_app_t l;
    ASSERT(locked_app_up(&l));

    ASSERT_EQ(FIRC_OK, firc_app_capture_start(l.app, 1000, NULL));
    ASSERTm("the capture's rules reached the kernel", wait_for_chain(&l, true));
    bool six = tap_chain_there6(&l);
    for (int i = 0; i < 500 && !six; i++) {
        sleep_ms(10);
        six = tap_chain_there6(&l);
    }
    ASSERTm("both families, not just the first", six);

    char rule[512];
    ASSERT(tap_rule_text(&l, rule, sizeof(rule)));
    ASSERTm("the rule captures what arrives on the LAN interface", strstr(rule, "-i br0 ") != NULL);

    firc_fake_ipt_reset(l.fake);
    ASSERT_FALSE(tap_chain_there(&l));
    ASSERT_EQ(FIRC_OK, firc_app_force_commit_iptables(l.app));
    ASSERTm("the pass that follows puts them back, with nobody asking", wait_for_chain(&l, true));

    firc_fake_ipt_reset(l.fake);
    firc_fake_ipt_fail_next_write(l.fake, FIRC_ERR_IO);
    ASSERT_EQ(FIRC_OK, firc_app_force_commit_iptables(l.app));
    sleep_ms(200);
    ASSERT_EQ(FIRC_OK, firc_app_force_commit_iptables(l.app));
    ASSERTm("a pass that follows a failed one stages the capture again", wait_for_chain(&l, true));

    ASSERT_EQ(FIRC_OK, firc_app_capture_stop(l.app, NULL));
    ASSERTm("and stopping it takes them away", wait_for_chain(&l, false));

    ASSERT_EQ(FIRC_OK, firc_app_capture_start(l.app, 1000, NULL));
    ASSERT(wait_for_chain(&l, true));
    firc_fake_ipt_reset(l.fake);
    ASSERT_EQ(FIRC_OK, firc_app_capture_stop(l.app, NULL));
    sleep_ms(300);
    ASSERT_EQ(FIRC_OK, firc_app_force_commit_iptables(l.app));
    sleep_ms(400);
    ASSERT_FALSEm("a capture stopped after a wipe does not come back", tap_chain_there(&l));
    ASSERT_EQ(FIRC_OK, firc_app_force_commit_iptables(l.app));
    sleep_ms(300);
    ASSERT_FALSEm("and it stays gone", tap_chain_there(&l));

    firc_app_nf_enter(l.app);
    ASSERT_EQ(FIRC_OK, firc_app_rebuild_netfilter_kind(l.app, NULL, false));
    firc_app_nf_leave(l.app);
    ASSERT_FALSEm("an incremental pass does not resurrect a stopped capture", tap_chain_there(&l));

    locked_app_down(&l);
    PASS();
}

/* Catches: the leak count or the summary of a finished capture not kept, or kept as another capture's. */
TEST a_finished_capture_is_kept_as_last(void) {
    g_now_ms = 5000;
    g_app_mono = test_clock;
    firc_loop_t *loop = NULL;
    ASSERT_EQ(FIRC_OK, firc_loop_create(&loop));
    locked_app_t l;
    ASSERT(locked_app_up_with_loop(&l, loop));
    firc_capture_last_t last;
    ASSERT_FALSEm("nothing finished yet", firc_app_capture_last(l.app, &last));

    firc_group_t *g = make_group("media", true);
    firc_group_add_rule(g, make_rule());
    ASSERT_EQ(FIRC_OK, firc_app_add_group(l.app, g));
    ASSERT_EQ(FIRC_OK, firc_app_capture_start(l.app, 1000, NULL));
    ASSERT(send_hello(k_client, k_real, "example.com"));
    ASSERT(run_loop_for(loop, 300));
    g_now_ms += 7000;
    ASSERT_EQ(FIRC_OK, firc_app_capture_stop(l.app, NULL));

    ASSERT(firc_app_capture_last(l.app, &last));
    ASSERT_STR_EQ("stopped", last.ended);
    ASSERT_EQ_FMT(1ull, (unsigned long long)last.leaks, "%llu");
    ASSERT_EQ_FMT(1000ll, (long long)last.started_at, "%lld");
    ASSERT_EQ_FMTm("it ran seven seconds", 1007ll, (long long)last.ended_at, "%lld");
    ASSERT_EQ_FMT((size_t)3, last.n_summary, "%zu");
    ASSERT_STR_EQ("1 packet read, 1 bypass reported.", last.summary[0]);

    ASSERT_EQ(FIRC_OK, firc_app_capture_start(l.app, 2000, NULL));
    ASSERTm("a new capture replaces the last", !firc_app_capture_last(l.app, &last));
    ASSERT_EQ(FIRC_OK, firc_app_capture_stop(l.app, NULL));
    ASSERT(firc_app_capture_last(l.app, &last));
    ASSERT_EQ_FMT(2000ll, (long long)last.started_at, "%lld");
    ASSERT_EQ_FMT(0ull, (unsigned long long)last.leaks, "%llu");
    ASSERT_STR_EQ("No packet reached the capture at all: nothing matched its rules.",
                  last.summary[1]);

    locked_app_down(&l);
    firc_loop_destroy(loop);
    PASS();
}

/* Catches: a capture that ran to its deadline kept as one somebody stopped. */
TEST a_capture_that_reached_its_end_says_so(void) {
    firc_loop_t *loop = NULL;
    ASSERT_EQ(FIRC_OK, firc_loop_create(&loop));
    locked_app_t l;
    g_capture_seconds = 1;
    ASSERT(locked_app_up_with_loop(&l, loop));
    ASSERT_EQ(FIRC_OK, firc_app_capture_start(l.app, 1000, NULL));
    ASSERT(run_loop_for(loop, 1300));
    firc_capture_last_t last;
    ASSERT(firc_app_capture_last(l.app, &last));
    ASSERT_STR_EQ("reached-end", last.ended);
    ASSERT_EQ_FMTm("it ran its whole second", 1001ll, (long long)last.ended_at, "%lld");
    ASSERT_EQ_FMT(1000ll, (long long)last.started_at, "%lld");
    locked_app_down(&l);
    firc_loop_destroy(loop);
    PASS();
}

/* Catches: a capture judging by the config on disk instead of the groups the daemon holds. */
TEST a_group_the_api_made_is_what_the_capture_judges_by(void) {
    firc_loop_t *loop = NULL;
    ASSERT_EQ(FIRC_OK, firc_loop_create(&loop));
    locked_app_t l;
    ASSERT(locked_app_up_with_loop(&l, loop));

    firc_group_t *g = make_group("media", true);
    firc_group_add_rule(g, make_rule());
    ASSERT_EQ(FIRC_OK, firc_app_add_group(l.app, g));

    ASSERT_EQ(FIRC_OK, firc_app_capture_start(l.app, 1000, NULL));
    uint64_t since = journal_mark();
    ASSERT(send_hello(k_client, k_real, "example.com"));
    ASSERT(run_loop_for(loop, 300));

    firc_event_bypass_t b[4];
    ASSERT_EQ_FMTm("the packet became one bypass event", (size_t)1,
                   journal_bypasses(since, b, 4), "%zu");
    ASSERT_STR_EQ("example.com", b[0].name);
    ASSERT_STR_EQ("media", b[0].group_name);
    ASSERT_EQ_FMTm("by the SNI: firc recalls nothing behind that address", FIRC_BYPASS_BY_SNI,
                   (int)b[0].how, "%d");

    since = journal_mark();
    ASSERT_EQ(FIRC_OK, firc_app_capture_stop(l.app, NULL));
    ASSERTm("and the capture accounts for what it read",
            journal_says(since, "1 packet read, 1 bypass reported"));

    locked_app_down(&l);
    firc_loop_destroy(loop);
    PASS();
}

/* Catches: a capture reading only one socket (new connections by address, hellos by SNI). */
TEST a_capture_reads_both_sockets(void) {
    firc_loop_t *loop = NULL;
    ASSERT_EQ(FIRC_OK, firc_loop_create(&loop));
    locked_app_t l;
    ASSERT(locked_app_up_with_loop(&l, loop));

    firc_group_t *g = make_group("media", true);
    firc_group_add_rule(g, make_rule());
    firc_rule_t *other = firc_rule_new();
    other->id = test_random_id();
    firc_rule_set_type(other, "domain");
    firc_strset(&other->rule, "video.example.net");
    other->enable = true;
    firc_group_add_rule(g, other);
    ASSERT_EQ(FIRC_OK, firc_app_add_group(l.app, g));

    firc_recall_t *recall = firc_dns_pipeline_recall(l.pipeline);
    ASSERT(recall != NULL);
    firc_ip_t real = {0};
    real.len = 4;
    memcpy(real.b, k_real, 4);
    char gid[FIRC_ID_STR_LEN];
    firc_id_format(g->id, gid);
    firc_recall_real(recall, &real, "example.com", gid, (int64_t)time(NULL));

    ASSERT_EQ(FIRC_OK, firc_app_capture_start(l.app, 1000, NULL));
    uint16_t bound = 0;
    ASSERT(g_tap_kernel[0] != NULL && g_tap_kernel[1] != NULL);
    ASSERT(fake_nflog_is_bound(g_tap_kernel[0], &bound));
    ASSERT_EQ_FMT(FIRC_TAP_GROUP_NEW, (int)bound, "%d");
    ASSERT(fake_nflog_is_bound(g_tap_kernel[1], &bound));
    ASSERT_EQ_FMT(FIRC_TAP_GROUP_HELLO, (int)bound, "%d");

    uint64_t since = journal_mark();
    ASSERT(send_new(k_client, k_real, 443));
    static const uint8_t elsewhere[] = {151, 101, 1, 1};
    ASSERT(send_hello(k_client, elsewhere, "video.example.net"));
    ASSERT(run_loop_for(loop, 300));

    firc_event_bypass_t b[4];
    size_t n = journal_bypasses(since, b, 4);
    ASSERT_EQ_FMTm("one event from each socket", (size_t)2, n, "%zu");
    bool by_addr = false, by_sni = false;
    for (size_t i = 0; i < n; i++) {
        if (b[i].how == FIRC_BYPASS_BY_ADDR && strcmp(b[i].name, "example.com") == 0) {
            by_addr = true;
        }
        if (b[i].how == FIRC_BYPASS_BY_SNI && strcmp(b[i].name, "video.example.net") == 0) {
            by_sni = true;
        }
    }
    ASSERTm("the new connection, by the address firc recalled", by_addr);
    ASSERTm("the hello, by its SNI", by_sni);

    since = journal_mark();
    ASSERT_EQ(FIRC_OK, firc_app_capture_stop(l.app, NULL));
    ASSERTm("2 packets read", journal_says(since, "2 packets read, 2 bypasses reported"));
    ASSERT_FALSEm("a recall that held an address is not called cold",
                  journal_says(since, "recorded no real address"));
    locked_app_down(&l);
    firc_loop_destroy(loop);
    PASS();
}

static int g_policy_calls;

static bool policy_has_42(const char *policy, const firc_ip_t *client, void *ud) {
    (void)ud;
    g_policy_calls++;
    return strcmp(policy, "vpn") == 0 && client->len == 4 && client->b[3] == 42;
}

static firc_group_t *policy_group(void) {
    firc_group_t *g = make_group("media", true);
    g->devices.allow = calloc(1, sizeof(char *));
    if (g->devices.allow != NULL) {
        g->devices.allow[0] = strdup("policy:vpn");
        g->devices.n_allow = 1;
    }
    firc_group_add_rule(g, make_rule());
    return g;
}

TEST a_policy_scoped_group_is_judged_with_the_daemons_resolvers(void) {
    static const uint8_t other[] = {192, 168, 1, 43};

    {
        firc_loop_t *loop = NULL;
        ASSERT_EQ(FIRC_OK, firc_loop_create(&loop));
        locked_app_t l;
        ASSERT(locked_app_up_with_loop(&l, loop));
        ASSERT_EQ(FIRC_OK, firc_app_add_group(l.app, policy_group()));
        ASSERT_EQ(FIRC_OK, firc_app_capture_start(l.app, 1000, NULL));
        uint64_t since = journal_mark();
        ASSERT(send_hello(k_client, k_real, "example.com"));
        ASSERT(run_loop_for(loop, 300));
        ASSERT_EQ(FIRC_OK, firc_app_capture_stop(l.app, NULL));
        ASSERTm("the hello was read", journal_says(since, "1 packet read"));
        ASSERT_EQ_FMTm("with no resolver the policy covers nobody", (size_t)0,
                       bypasses_from(since, k_client), "%zu");
        locked_app_down(&l);
        firc_loop_destroy(loop);
    }

    {
        firc_loop_t *loop = NULL;
        ASSERT_EQ(FIRC_OK, firc_loop_create(&loop));
        locked_app_t l;
        ASSERT(locked_app_up_with_loop(&l, loop));
        g_policy_calls = 0;
        firc_app_set_policy_resolver(l.app, policy_has_42, NULL, NULL);
        firc_dns_pipeline_set_policy_resolver(l.pipeline, policy_has_42, NULL, NULL);
        ASSERT_EQ(FIRC_OK, firc_app_add_group(l.app, policy_group()));

        ASSERT_EQ(FIRC_OK, firc_app_capture_start(l.app, 1000, NULL));
        uint64_t since = journal_mark();
        ASSERT(send_hello(k_client, k_real, "example.com"));
        ASSERT(send_hello(other, k_real, "example.com"));
        ASSERT(run_loop_for(loop, 300));
        ASSERT_EQ(FIRC_OK, firc_app_capture_stop(l.app, NULL));
        ASSERTm("both hellos were read", journal_says(since, "2 packets read"));
        ASSERT_EQ_FMTm("the client the policy covers is the bypass", (size_t)1,
                       bypasses_from(since, k_client), "%zu");
        ASSERTm("and the resolver is what said so", g_policy_calls > 0);
        ASSERT_EQ_FMTm("a client outside the policy is nobody's business here", (size_t)0,
                       bypasses_from(since, other), "%zu");
        locked_app_down(&l);
        firc_loop_destroy(loop);
    }
    PASS();
}

typedef struct {
    locked_app_t *l;
    uint64_t since;
    size_t before;
    firc_err_t added;
} mid_add_t;

static void add_group_mid_capture(firc_loop_t *loop, void *ud) {
    (void)loop;
    mid_add_t *m = ud;
    m->before = bypasses_from(m->since, k_client);
    firc_group_t *g = make_group("media", true);
    firc_group_add_rule(g, make_rule());
    m->added = firc_app_add_group(m->l->app, g);
    (void)send_hello(k_client, k_real, "example.com");
}

TEST a_group_added_during_a_capture_is_judged_against(void) {
    firc_loop_t *loop = NULL;
    ASSERT_EQ(FIRC_OK, firc_loop_create(&loop));
    locked_app_t l;
    ASSERT(locked_app_up_with_loop(&l, loop));

    ASSERT_EQ(FIRC_OK, firc_app_capture_start(l.app, 1000, NULL));
    mid_add_t m = {&l, journal_mark(), 99, FIRC_ERR_STATE};
    ASSERT(send_hello(k_client, k_real, "example.com"));
    int id = 0;
    ASSERT_EQ(FIRC_OK, firc_loop_add_timer(loop, 200, 0, add_group_mid_capture, &m, &id));
    ASSERT(run_loop_for(loop, 500));
    ASSERT_EQ(FIRC_OK, m.added);
    ASSERT_EQ_FMTm("with no group the first hello was nothing to report", (size_t)0, m.before,
                   "%zu");
    ASSERT_EQ_FMTm("the group the daemon just took on is the one the capture judges by",
                   (size_t)1, bypasses_from(m.since, k_client), "%zu");

    ASSERT_EQ(FIRC_OK, firc_app_capture_stop(l.app, NULL));
    ASSERTm("and both hellos were read", journal_says(m.since, "2 packets read"));
    locked_app_down(&l);
    firc_loop_destroy(loop);
    PASS();
}

/* Catches: a capture on a missing interface reporting the same summary as five quiet minutes. */
TEST a_capture_on_an_interface_that_is_not_there_says_so(void) {
    locked_app_t l;
    ASSERT(locked_app_up(&l));
    char *lo[] = {"lo"};
    char **kept = l.cfg.app.link;
    size_t n_kept = l.cfg.app.n_link;
    l.cfg.app.link = lo;
    l.cfg.app.n_link = 1;

    uint64_t since = journal_mark();
    ASSERT_EQ(FIRC_OK, firc_app_capture_start(l.app, 1000, NULL));
    ASSERT_EQ(FIRC_OK, firc_app_capture_stop(l.app, NULL));
    ASSERT_FALSEm("lo is there, so nothing to say", journal_says(since, "does not exist"));
    ASSERT_FALSE(journal_says(since, "went away"));

    char *two[] = {"lo", "nosuchif0"};
    l.cfg.app.link = two;
    l.cfg.app.n_link = 2;
    since = journal_mark();
    ASSERT_EQ(FIRC_OK, firc_app_capture_start(l.app, 1000, NULL));
    ASSERT_EQ(FIRC_OK, firc_app_capture_stop(l.app, NULL));
    ASSERTm("one missing of two is said", journal_says(since, "does not exist"));

    l.cfg.app.link = lo;
    l.cfg.app.n_link = 1;
    g_iface_there = 0;
    since = journal_mark();
    ASSERT_EQ(FIRC_OK, firc_app_capture_start(l.app, 1000, NULL));
    g_iface_there = 1;
    ASSERT_EQ(FIRC_OK, firc_app_capture_stop(l.app, NULL));
    ASSERT_FALSEm("not the verdict on the whole capture", journal_says(since, "does not exist"));
    ASSERTm("but the seconds it was away are not claimed", journal_says(since, "went away"));

    l.cfg.app.link = kept;
    l.cfg.app.n_link = n_kept;
    locked_app_down(&l);
    PASS();
}

/* Waits until the fake has refused a restore since `before`, then lets the committer count it */
static bool a_restore_was_tried(const locked_app_t *l, size_t before) {
    for (int i = 0; i < 500; i++) {
        if (firc_fake_ipt_attempts(l->fake) > before) {
            sleep_ms(100);
            return true;
        }
        sleep_ms(10);
    }
    return false;
}

/* Catches: a pass that failed during a capture, leaving its rules out, missing from its report. */
TEST a_pass_that_failed_while_a_capture_ran_is_said_out_loud(void) {
    locked_app_t l;
    ASSERT(locked_app_up(&l));

    uint64_t since = journal_mark();
    ASSERT_EQ(FIRC_OK, firc_app_capture_start(l.app, 1000, NULL));
    ASSERT(wait_for_chain(&l, true));
    size_t before = firc_fake_ipt_attempts(l.fake);
    firc_app_nf_enter(l.app);
    firc_fake_ipt_reset(l.fake);
    firc_fake_ipt_fail_next_write(l.fake, FIRC_ERR_IO);
    firc_app_nf_leave(l.app);
    ASSERT_EQ(FIRC_OK, firc_app_force_commit_iptables(l.app));
    ASSERTm("the pass that fails actually ran", a_restore_was_tried(&l, before));
    ASSERT_EQ(FIRC_OK, firc_app_capture_stop(l.app, NULL));
    ASSERTm("the seconds that were not watched are counted",
            journal_says(since, "netfilter pass failed"));

    since = journal_mark();
    ASSERT_EQ(FIRC_OK, firc_app_capture_start(l.app, 1000, NULL));
    ASSERT(wait_for_chain(&l, true));
    before = firc_fake_ipt_attempts(l.fake);
    firc_app_nf_enter(l.app);
    firc_fake_ipt_reset(l.fake);
    firc_fake_ipt_fail_next_write(l.fake, FIRC_ERR_AGAIN);
    firc_app_nf_leave(l.app);
    ASSERT_EQ(FIRC_OK, firc_app_force_commit_iptables(l.app));
    ASSERT(a_restore_was_tried(&l, before));
    ASSERT_EQ(FIRC_OK, firc_app_capture_stop(l.app, NULL));
    ASSERT(journal_says(since, "capture stopped"));
    ASSERT_FALSEm("a raced pass is not an unwatched second", journal_says(since, "failed while this capture was open"));

    locked_app_down(&l);
    PASS();
}

/* Catches: a failed-pass count from one capture carried into the next capture's report. */
TEST one_captures_failed_pass_is_not_the_next_ones(void) {
    locked_app_t l;
    ASSERT(locked_app_up(&l));

    ASSERT_EQ(FIRC_OK, firc_app_capture_start(l.app, 1000, NULL));
    size_t before = firc_fake_ipt_attempts(l.fake);
    firc_app_nf_enter(l.app);
    firc_fake_ipt_reset(l.fake);
    firc_fake_ipt_fail_next_write(l.fake, FIRC_ERR_IO);
    firc_app_nf_leave(l.app);
    ASSERT_EQ(FIRC_OK, firc_app_force_commit_iptables(l.app));
    ASSERTm("the pass that fails actually ran", a_restore_was_tried(&l, before));
    ASSERT_EQ(FIRC_OK, firc_app_capture_stop(l.app, NULL));

    uint64_t since = journal_mark();
    ASSERT_EQ(FIRC_OK, firc_app_capture_start(l.app, 2000, NULL));
    sleep_ms(300);
    ASSERT_EQ(FIRC_OK, firc_app_capture_stop(l.app, NULL));
    ASSERT(journal_says(since, "capture stopped"));
    ASSERT_FALSEm("this capture's rules were never gone", journal_says(since, "failed while this capture was open"));

    locked_app_down(&l);
    PASS();
}

static bool wait_written_after(const locked_app_t *l, uint64_t started);

/* Catches: a capture opened after a probe that could not ask the kernel, its rules then failing every pass. */
TEST a_capture_probe_that_went_blind_refuses_the_capture(void) {
    locked_app_t l;
    ASSERT(locked_app_up(&l));
    ASSERT_EQ(FIRC_OK, firc_app_force_commit_iptables(l.app));
    bool landed = false;
    for (int i = 0; i < 500 && !landed; i++) {
        sleep_ms(10);
        landed = pass_landed(&l);
    }
    ASSERTm("a pass got through before the capture was asked for", landed);

    firc_fake_xt_fail_revision(firc_fake_ipt_xt(l.fake), "string", EIO);
    ASSERT_EQ_FMTm("refused, not started anyway", FIRC_ERR_AGAIN, firc_app_capture_start(l.app, 1000, NULL), "%d");
    ASSERT_FALSE(running(&l));
    ASSERT_FALSE(tap_chain_there(&l));

    firc_app_nf_enter(l.app);
    uint64_t started = firc_app_nf_passes_for_test(l.app);
    firc_fake_ipt_reset(l.fake);
    firc_app_nf_leave(l.app);
    ASSERT_EQ(FIRC_OK, firc_app_force_commit_iptables(l.app));
    ASSERT(wait_written_after(&l, started));
    ASSERTm("the passes keep writing", pass_landed(&l));
    firc_nfcommit_health_t h;
    firc_app_netfilter_health(l.app, &h);
    ASSERT_FALSE(h.failing);
    locked_app_down(&l);
    PASS();
}

/* Catches: a capture started on a kernel without xt_string, whose refused rules fail every pass. */
TEST a_rule_this_kernel_will_not_take_does_not_start_a_capture(void) {
    locked_app_t l;
    ASSERT(locked_app_up(&l));
    ASSERT_EQ(FIRC_OK, firc_app_force_commit_iptables(l.app));
    bool landed = false;
    for (int i = 0; i < 500 && !landed; i++) {
        sleep_ms(10);
        landed = pass_landed(&l);
    }
    ASSERTm("a pass got through before the capture was asked for", landed);

    firc_fake_ipt_refuse_rules_containing(l.fake, "-m string");
    ASSERT_EQ_FMTm("its own answer, not a 500", FIRC_ERR_NOSYS,
                   firc_app_capture_start(l.app, 1000, NULL), "%d");
    ASSERT_FALSEm("nothing is left running", running(&l));
    ASSERT_FALSEm("and the capture rules were never staged", tap_chain_there(&l));
    sleep_ms(200);
    ASSERTm("the DNS remap survived the refusal", pass_landed(&l));
    firc_fake_ipt_refuse_rules_containing(l.fake, "--ctorigdst");
    ASSERT_EQ(FIRC_ERR_NOSYS, firc_app_capture_start(l.app, 1000, NULL));

    firc_fake_ipt_refuse_rules_containing(l.fake, NULL);
    firc_fake_ipt_refuse_rules_containing(l.fake6, "-m string");
    ASSERT_EQ_FMTm("v6 counts", FIRC_ERR_NOSYS, firc_app_capture_start(l.app, 1000, NULL), "%d");
    ASSERT_FALSE(running(&l));

    firc_fake_ipt_refuse_rules_containing(l.fake6, NULL);
    firc_fake_ipt_fail_next_write(l.fake, FIRC_ERR_AGAIN);
    ASSERT_EQ_FMTm("nor does a lost race refuse it", FIRC_OK,
                   firc_app_capture_start(l.app, 1000, NULL), "%d");
    ASSERT_EQ(FIRC_OK, firc_app_capture_stop(l.app, NULL));

    locked_app_down(&l);
    PASS();
}

static firc_nflog_t *tap_open_refused(uint16_t group, uint16_t copy_range) {
    (void)group;
    (void)copy_range;
    return NULL;
}

/* Binds the new-connection group and refuses the hello group, as if another process held it. */
static firc_nflog_t *tap_hello_refused(uint16_t group, uint16_t copy_range) {
    if (group == FIRC_TAP_GROUP_HELLO) { return NULL; }
    return tap_fake_open(group, copy_range);
}

static size_t journal_count_at(uint64_t since, firc_log_level_t level, const char *needle);

/* Catches: a capture starting with an NFLOG group unbound, so nobody reads what it copies, or its refusal, already the caller's answer, sent to the system log as an ERROR. */
TEST a_capture_that_cannot_read_does_not_start(void) {
    firc_loop_t *loop = NULL;
    ASSERT_EQ(FIRC_OK, firc_loop_create(&loop));
    locked_app_t l;
    ASSERT(locked_app_up_full(&l, loop, tap_open_refused));
    uint64_t mark = journal_mark();
    ASSERT_EQ(FIRC_ERR_SYS, firc_app_capture_start(l.app, 1000, NULL));
    ASSERT_FALSEm("and nothing is left running", running(&l));
    ASSERT_EQ_FMT((size_t)1, journal_count_at(mark, FIRC_LOG_WARN, "capture refused: could not bind NFLOG group"), "%zu");
    ASSERT_EQ_FMT((size_t)0, journal_count_at(mark, FIRC_LOG_ERROR, ""), "%zu");
    locked_app_down(&l);
    firc_loop_destroy(loop);

    ASSERT_EQ(FIRC_OK, firc_loop_create(&loop));
    ASSERT(locked_app_up_full(&l, loop, tap_hello_refused));
    ASSERT_EQ(FIRC_ERR_SYS, firc_app_capture_start(l.app, 1000, NULL));
    ASSERT_FALSE(running(&l));
    ASSERT(g_tap_kernel[0] != NULL);
    ASSERT_FALSEm("the group that did bind was let go again",
                  fake_nflog_send(g_tap_kernel[0], "x", 1));
    sleep_ms(300);
    ASSERT_FALSEm("and no rules were staged for it", tap_chain_there(&l));
    locked_app_down(&l);
    firc_loop_destroy(loop);
    PASS();
}

static int g_broken_fd = -1;

static firc_nflog_t *tap_hello_breaks(uint16_t group, uint16_t copy_range) {
    firc_nflog_t *n = tap_fake_open(group, copy_range);
    if (n == NULL || group != FIRC_TAP_GROUP_HELLO) { return n; }
    int ev = eventfd(0, EFD_NONBLOCK);
    if (ev < 0 || dup2(ev, firc_nflog_fd(n)) < 0) { return n; }
    close(ev);
    g_broken_fd = firc_nflog_fd(n);
    return n;
}

TEST a_reader_that_breaks_ends_the_capture(void) {
    firc_loop_t *loop = NULL;
    ASSERT_EQ(FIRC_OK, firc_loop_create(&loop));
    locked_app_t l;
    g_broken_fd = -1;
    ASSERT(locked_app_up_full(&l, loop, tap_hello_breaks));
    uint64_t since = journal_mark();
    ASSERT_EQ(FIRC_OK, firc_app_capture_start(l.app, 1000, NULL));
    ASSERT(g_broken_fd >= 0);
    uint64_t one = 1;
    ASSERT_EQ((ssize_t)sizeof(one), write(g_broken_fd, &one, sizeof(one)));
    ASSERT(run_loop_for(loop, 300));

    ASSERT_FALSEm("the capture ended", running(&l));
    firc_capture_last_t last;
    ASSERTm("and its result is kept", firc_app_capture_last(l.app, &last));
    ASSERT_STR_EQ("failed", last.ended);
    ASSERTm("and the journal names the reader that failed",
            journal_says(since, "ClientHello reader failed"));
    ASSERTm("and says the capture stopped", journal_says(since, "capture stopped"));
    ASSERT(g_tap_kernel[0] != NULL);
    ASSERT_FALSEm("the other reader went with it", fake_nflog_send(g_tap_kernel[0], "x", 1));
    ASSERTm("and the rules with them", wait_for_chain(&l, false));
    locked_app_down(&l);
    firc_loop_destroy(loop);
    PASS();
}

/* Catches: a capture running past its deadline when nobody stops it. */
TEST the_deadline_ends_the_capture_by_itself(void) {
    firc_loop_t *loop = NULL;
    ASSERT_EQ(FIRC_OK, firc_loop_create(&loop));
    locked_app_t l;
    g_capture_seconds = 1;
    ASSERT(locked_app_up_with_loop(&l, loop));

    uint64_t since = journal_mark();
    ASSERT_EQ(FIRC_OK, firc_app_capture_start(l.app, 1000, NULL));
    ASSERT(running(&l));

    pthread_t th;
    ASSERT_EQ(0, pthread_create(&th, NULL, drain_loop, loop));
    bool ended = false;
    for (int i = 0; i < 400 && !ended; i++) {
        sleep_ms(10);
        ended = !running(&l);
    }
    ASSERTm("the capture ended on its own", ended);
    ASSERTm("and took its rules with it", wait_for_chain(&l, false));

    firc_app_stop_netfilter_committer(l.app);
    firc_loop_stop(loop);
    pthread_join(th, NULL);
    locked_app_down(&l);
    firc_loop_destroy(loop);
    ASSERTm("and said so", journal_says(since, "capture reached its end"));
    PASS();
}

/* Catches: an early stop leaving its timer armed, which then ends the next capture early. */
TEST stopping_early_disarms_the_deadline(void) {
    firc_loop_t *loop = NULL;
    ASSERT_EQ(FIRC_OK, firc_loop_create(&loop));
    locked_app_t l;
    g_capture_seconds = 1;
    ASSERT(locked_app_up_with_loop(&l, loop));

    ASSERT_EQ(FIRC_OK, firc_app_capture_start(l.app, 1000, NULL));
    ASSERT_EQ(FIRC_OK, firc_app_capture_stop(l.app, NULL));
    sleep_ms(600);
    ASSERT_EQ(FIRC_OK, firc_app_capture_start(l.app, 1000, NULL));
    ASSERT(run_loop_for(loop, 700));
    ASSERTm("the second capture outlived the first one's clock", running(&l));

    ASSERT_EQ(FIRC_OK, firc_app_capture_stop(l.app, NULL));
    locked_app_down(&l);
    firc_loop_destroy(loop);
    PASS();
}

/* Catches: a later pass or a refused second start retargeting the running capture's interfaces. */
TEST the_rules_carry_the_interfaces_the_capture_started_with(void) {
    locked_app_t l;
    ASSERT(locked_app_up(&l));
    char rule[512];
    char *eth0[] = {"eth0"};
    char *wg1[] = {"wg1"};
    char **kept = l.cfg.app.link;
    size_t n_kept = l.cfg.app.n_link;
    l.cfg.app.link = eth0;
    l.cfg.app.n_link = 1;

    ASSERT_EQ(FIRC_OK, firc_app_capture_start(l.app, 1000, NULL));
    ASSERT(wait_for_chain(&l, true));
    ASSERT(tap_rule_text(&l, rule, sizeof(rule)));
    ASSERT_STR_EQm("the new-connection rule, first, on eth0",
                   "-i eth0 -m conntrack --ctstate NEW ! --ctorigdst 198.18.0.0/15 "
                   "-m mark ! --mark 0x40000000/0x40000000 -m limit "
                   "--limit 500/sec --limit-burst 500 -j NFLOG --nflog-group 5 "
                   "--nflog-threshold 1",
                   rule);

    l.cfg.app.link = wg1;
    ASSERT_EQ(FIRC_ERR_EXIST, firc_app_capture_start(l.app, 1000, NULL));
    ASSERT_EQ(FIRC_OK, firc_app_force_commit_iptables(l.app));
    sleep_ms(400);
    ASSERT(wait_for_chain(&l, true));
    ASSERT(tap_rule_text(&l, rule, sizeof(rule)));
    ASSERTm("neither retargeted the running capture",
            strstr(rule, "-i eth0 ") != NULL && strstr(rule, "wg1") == NULL);

    ASSERT_EQ(FIRC_OK, firc_app_capture_stop(l.app, NULL));
    l.cfg.app.link = kept;
    l.cfg.app.n_link = n_kept;
    locked_app_down(&l);
    PASS();
}

/* Catches: a capture with no pool refused as a bad interface name instead of a missing pool. */
TEST a_capture_without_a_pool_says_which_thing_is_missing(void) {
    firc_config_t cfg;
    firc_config_init_defaults(&cfg);
    firc_app_deps_t deps = {.cfg = &cfg};
    firc_app_t *app = firc_app_create(&deps);
    ASSERT(app != NULL);
    ASSERT_EQ_FMTm("not INVAL, which is what a bad interface gets", FIRC_ERR_STATE,
                   firc_app_capture_start(app, 1000, NULL), "%d");
    firc_capture_status_t st;
    firc_app_capture_status(app, &st);
    ASSERT_FALSE(st.running);
    firc_app_destroy(app);
    firc_config_clear(&cfg);
    PASS();
}

/* Catches: a daemon stop writing the capture rules back while it removes the DNAT chain. */
TEST stopping_the_daemon_ends_the_capture(void) {
    locked_app_t l;
    ASSERT(locked_app_up(&l));

    ASSERT_EQ(FIRC_OK, firc_app_capture_start(l.app, 1000, NULL));
    ASSERT(wait_for_chain(&l, true));
    firc_fake_ipt_reset(l.fake);
    ASSERT_FALSE(tap_chain_there(&l));

    uint64_t since = journal_mark();
    firc_app_destroy(l.app);
    l.app = NULL;
    ASSERT_FALSEm("a stopped daemon left an NFLOG rule behind", tap_chain_there(&l));
    ASSERTm("and the journal says the capture ended", journal_says(since, "capture stopped"));
    locked_app_down_rest(&l);
    PASS();
}

/* Catches: a second capture at once, a length the caller picks, or a start with no LAN interface. */
TEST a_capture_has_a_deadline_and_only_one_exists(void) {
    locked_app_t l;
    ASSERT(locked_app_up(&l));

    char **kept = l.cfg.app.link;
    size_t n_kept = l.cfg.app.n_link;
    l.cfg.app.n_link = 0;
    ASSERT_EQm("no LAN interface", FIRC_ERR_INVAL, firc_app_capture_start(l.app, 1000, NULL));
    char *too_long[] = {"an-interface-name-of-thirty"};
    l.cfg.app.link = too_long;
    l.cfg.app.n_link = 1;
    ASSERT_EQ(FIRC_ERR_INVAL, firc_app_capture_start(l.app, 1000, NULL));
    l.cfg.app.link = kept;
    l.cfg.app.n_link = n_kept;
    ASSERT_FALSEm("none of those started anything", running(&l));

    uint64_t locks = firc_app_nf_enters_for_test(l.app);
    ASSERT_EQ(FIRC_OK, firc_app_capture_start(l.app, 1000, NULL));
    ASSERT_EQ_FMTm("starting takes the netfilter lock", (unsigned long long)(locks + 1),
                   (unsigned long long)firc_app_nf_enters_for_test(l.app), "%llu");
    firc_capture_status_t st;
    firc_app_capture_status(l.app, &st);
    ASSERT(st.running);
    ASSERT_EQ_FMTm("it ends five minutes after it started", 1000L + FIRC_CAPTURE_SECONDS,
                   (long)st.ends_at, "%ld");
    /* A range, never tighten to 300: the monotonic clock truncates, so a read across a second gives 299. */
    ASSERTm("what it actually has left", st.seconds_left >= FIRC_CAPTURE_SECONDS - 1 &&
                                             st.seconds_left <= FIRC_CAPTURE_SECONDS);

    ASSERT_EQm("a second capture would be a second chain with one name", FIRC_ERR_EXIST,
               firc_app_capture_start(l.app, 1000, NULL));
    l.cfg.app.n_link = 0;
    firc_err_t emptied = firc_app_capture_start(l.app, 1000, NULL);
    l.cfg.app.n_link = n_kept;
    ASSERT_EQ_FMTm("running is the answer even with link emptied", FIRC_ERR_EXIST, emptied,
                   "%d");
    locks = firc_app_nf_enters_for_test(l.app);
    ASSERT_EQ(FIRC_OK, firc_app_capture_stop(l.app, NULL));
    ASSERTm("stopping takes the lock too", firc_app_nf_enters_for_test(l.app) > locks);
    ASSERT_FALSE(running(&l));
    ASSERT_EQm("stopping twice is not an error", FIRC_OK, firc_app_capture_stop(l.app, NULL));
    locked_app_down(&l);

    g_capture_seconds = 1;
    ASSERT(locked_app_up(&l));
    ASSERT_EQ(FIRC_OK, firc_app_capture_start(l.app, 1000, NULL));
    sleep_ms(1300);
    firc_app_capture_status(l.app, &st);
    ASSERT(st.running);
    ASSERT_EQ_FMTm("a capture past its end has nothing left, not less than nothing", 0L,
                   (long)st.seconds_left, "%ld");
    ASSERT_EQ(FIRC_OK, firc_app_capture_stop(l.app, NULL));
    locked_app_down(&l);
    PASS();
}

/* Catches: a capture whose start, stop or summary is missing from the journal at any output floor. */
TEST a_capture_logs_its_start_its_stop_and_its_summary(void) {
    static const firc_log_level_t levels[] = {FIRC_LOG_INFO, FIRC_LOG_ERROR};
    for (size_t i = 0; i < sizeof(levels) / sizeof(levels[0]); i++) {
        locked_app_t l;
        ASSERT(locked_app_up(&l));
        firc_log_set_output_floor(levels[i]);
        ASSERT_EQ(FIRC_OK, firc_app_capture_start(l.app, 1000, NULL));
        ASSERT_EQ(FIRC_OK, firc_app_capture_stop(l.app, NULL));
        firc_log_set_output_floor(FIRC_LOG_DEBUG);

        char why[64];
        snprintf(why, sizeof(why), "the start, at level %d", (int)levels[i]);
        ASSERTm(why, journal_says(0, "capture started: 300s on the LAN side, on br0"));
        snprintf(why, sizeof(why), "the stop, at level %d", (int)levels[i]);
        ASSERTm(why, journal_says(0, "capture stopped"));
        snprintf(why, sizeof(why), "the summary, at level %d", (int)levels[i]);
        ASSERTm(why, journal_says(0, "0 packets read, 0 bypasses reported."));
        ASSERTm("and that it started with nothing recalled",
                journal_says(0, "recorded no real address"));
        size_t n = journal(0), starts = 0;
        for (size_t k = 0; k < n; k++) {
            if (g_events[k].kind == FIRC_EVENT_LOG &&
                strstr(g_events[k].u.log.text, "capture started:") != NULL) {
                starts++;
            }
        }
        ASSERT_EQ_FMTm("one line per start", (size_t)1, starts, "%zu");
        locked_app_down(&l);
    }
    PASS();
}

static firc_rule_t *edit_rule(const char *type, const char *text) {
    firc_rule_t *r = firc_rule_new();
    r->id = test_random_id();
    r->type = strdup(type);
    r->rule = strdup(text);
    r->enable = true;
    return r;
}

static bool wait_passes(const locked_app_t *l, uint64_t want) {
    for (int i = 0; i < 500; i++) {
        if (firc_app_nf_passes_for_test(l->app) >= want) { return true; }
        sleep_ms(10);
    }
    return false;
}

/* Waits for a pass that started after `started` to finish writing, not merely to start. */
static bool wait_written_after(const locked_app_t *l, uint64_t started) {
    for (int i = 0; i < 1000; i++) {
        if (firc_app_nf_last_completed_pass_for_test(l->app) > started) { return true; }
        sleep_ms(10);
    }
    return false;
}

static size_t sweeps(locked_app_t *l) {
    firc_app_nf_enter(l->app);
    size_t n = fake_ct_dumps(l->ctk);
    firc_app_nf_leave(l->app);
    return n;
}

static bool swept_after(locked_app_t *l, size_t before) {
    for (int i = 0; i < 400 && sweeps(l) == before; i++) { sleep_ms(10); }
    return sweeps(l) > before;
}

/* Catches: a removed group's chains outliving the next pass of either kind now that no list names them for deletion. */
TEST a_removed_group_leaves_with_the_next_pass_of_either_kind(void) {
    for (int full = 0; full < 2; full++) {
        locked_app_t l;
        ASSERT(locked_app_up_no_committer(&l));
        fake_rtnl_set_link_flags(l.kernel, 0x1 | 0x10);
        firc_group_t *g = firc_group_new();
        g->id = test_random_id();
        g->name = strdup("g");
        g->iface = strdup("lo");
        g->enable = true;
        firc_id_t gid = g->id;
        firc_app_set_running(l.app, true);
        ASSERT_EQ(FIRC_OK, firc_app_add_group(l.app, g));
        ASSERT_EQ(FIRC_OK, firc_app_rebuild_netfilter_kind(l.app, NULL, false));
        char chain[128];
        firc_ruleset_chain_name_for(l.cfg.app.netfilter.iptables.chain_prefix, gid, chain, sizeof(chain));
        ASSERT(firc_fake_ipt_chain_exists(l.fake, "mangle", chain));
        firc_fake_ipt_fail_next_write(l.fake, FIRC_ERR_IO);
        ASSERT(firc_app_remove_group_by_id(l.app, gid));
        ASSERTm("the delete's own pass was refused, so the chain is still there",
                firc_fake_ipt_chain_exists(l.fake, "mangle", chain));
        ASSERT_EQ(FIRC_OK, firc_app_rebuild_netfilter_kind(l.app, NULL, full != 0));
        ASSERT_FALSE(firc_fake_ipt_chain_exists(l.fake, "mangle", chain));
        ASSERT_FALSE(firc_fake_ipt_chain_exists(l.fake, "filter", chain));
        ASSERT_FALSE(firc_fake_ipt_chain_exists(l.fake, "nat", chain));
        locked_app_down(&l);
    }
    PASS();
}

TEST a_domain_rule_edit_asks_for_no_pass_but_a_subnet_rule_does(void) {
    locked_app_t l;
    ASSERT(locked_app_up(&l));
    fake_rtnl_set_link_flags(l.kernel, 0x1 | 0x10);

    firc_group_t *g = firc_group_new();
    g->id = test_random_id();
    g->name = strdup("g");
    g->iface = strdup("lo");
    g->enable = true;
    firc_id_t gid = g->id;
    firc_app_set_running(l.app, true);
    ASSERT_EQ(FIRC_OK, firc_app_add_group(l.app, g));
    firc_ruleset_t *rs = firc_app_find_group_by_id(l.app, gid);
    ASSERT(rs != NULL);
    ASSERTm("the group is live on the fake engines", firc_ruleset_runtime_enabled(rs));
    ASSERT(swept_after(&l, sweeps(&l)));
    uint64_t before = firc_app_nf_passes_for_test(l.app);

    ASSERT_EQ(FIRC_OK, firc_group_add_rule(firc_ruleset_group_mut(rs), edit_rule(FIRC_RULE_DOMAIN, "example.com")));
    ASSERT_EQ(FIRC_OK, firc_app_sync_group(l.app, rs));
    sleep_ms(600);
    ASSERT_EQ_FMTm("a domain rule costs the kernel nothing", (unsigned long long)before,
                   (unsigned long long)firc_app_nf_passes_for_test(l.app), "%llu");

    ASSERT_EQ(FIRC_OK, firc_group_add_rule(firc_ruleset_group_mut(rs), edit_rule(FIRC_RULE_SUBNET, "10.9.0.0/16")));
    ASSERT_EQ(FIRC_OK, firc_app_sync_group(l.app, rs));
    ASSERTm("a subnet rule is a chain rule: one pass", wait_passes(&l, before + 1));

    firc_group_t *live = firc_ruleset_group_mut(rs);
    free(live->rules[live->n_rules - 1]->rule);
    live->rules[live->n_rules - 1]->rule = strdup("10.8.0.0/16");
    ASSERT_EQ(FIRC_OK, firc_app_sync_group(l.app, rs));
    ASSERTm("an edited prefix is one more pass", wait_passes(&l, before + 2));
    locked_app_down(&l);
    PASS();
}

/* Whether the group's mangle chain marks traffic to `cidr`, read under the netfilter lock. */
static bool chain_marks(locked_app_t *l, firc_id_t gid, const char *cidr) {
    char id[FIRC_ID_STR_LEN], chain[64], set[96], match[128];
    firc_id_format(gid, id);
    snprintf(chain, sizeof(chain), "FIRC_%s", id);
    snprintf(set, sizeof(set), "%sS4", chain);
    snprintf(match, sizeof(match), "-m set --match-set %s dst", set);
    unsigned a = 0, b = 0, c = 0, d = 0, len = 0;
    if (sscanf(cidr, "%u.%u.%u.%u/%u", &a, &b, &c, &d, &len) != 5) { return false; }
    firc_nf_prefix_t p = {.family = 4, .cidr = (uint8_t)len, .addr = {(uint8_t)a, (uint8_t)b, (uint8_t)c, (uint8_t)d}};
    firc_app_nf_enter(l->app);
    firc_ipt_rule_t *const *rules = NULL;
    size_t n = 0;
    bool found = false;
    if (firc_fake_ipt_get_rules(l->fake, "mangle", chain, &rules, &n)) {
        for (size_t i = 0; i < n && !found; i++) {
            char *text = firc_ipt_rule_string(rules[i]);
            found = text != NULL && strstr(text, match) != NULL;
            free(text);
        }
    }
    firc_app_nf_leave(l->app);
    return found && fake_setnl_contains(l->setk, set, &p);
}

static locked_app_t g_ll;
static bool g_ll_open = false;

static void close_open_list_app(void *unused) {
    (void)unused;
    if (g_ll_open) {
        g_ll_open = false;
        locked_app_down(&g_ll);
    }
    tmpdirs_sweep();
}

/* A running list group holding `specs` (text, type pairs), once the passes its add asked for settle. */
static firc_ruleset_t *live_list_group(locked_app_t *l, const char *const (*specs)[2], size_t n,
                                       firc_id_t *out_gid) {
    fake_rtnl_set_link_flags(l->kernel, 0x1 | 0x10);
    firc_group_t *g = firc_group_new();
    g->id = test_random_id();
    g->name = strdup("g");
    g->iface = strdup("lo");
    g->enable = true;
    test_group_set_list(g);
    firc_strset(&g->lists[0]->url, "http://127.0.0.1:1/list");
    g->lists[0]->has_body_hash = true;
    for (size_t i = 0; i < n; i++) {
        firc_sub_rules_push(&g->lists[0]->rules, specs[i][0], specs[i][1], true, test_random_id());
    }
    *out_gid = g->id;
    firc_app_set_running(l->app, true);
    if (firc_app_add_group(l->app, g) != FIRC_OK) { return NULL; }
    firc_ruleset_t *rs = firc_app_find_group_by_id(l->app, *out_gid);
    if (rs == NULL || !firc_ruleset_runtime_enabled(rs)) { return NULL; }
    sleep_ms(600);
    return rs;
}

static firc_id_t list_rule_id(firc_ruleset_t *rs, size_t i) {
    return firc_sub_rules_id(&(firc_ruleset_group(rs))->lists[0]->rules, i);
}

/* Catches: disabling a list's subnet rule in the DNS view while its chain keeps marking it. */
TEST disabling_a_subnet_list_rule_asks_for_one_pass_and_the_chain_drops_it(void) {
    locked_app_t *l = &g_ll;
    ASSERT(locked_app_up(l));
    g_ll_open = true;
    static const char *const specs[][2] = {{"10.9.0.0/16", FIRC_RULE_SUBNET},
                                           {"example.com", FIRC_RULE_NAMESPACE}};
    firc_id_t gid;
    firc_ruleset_t *rs = live_list_group(l, specs, 2, &gid);
    ASSERT(rs != NULL);
    ASSERTm("fixture: the list's subnet is in the chain", chain_marks(l, gid, "10.9.0.0/16"));
    uint64_t before = firc_app_nf_passes_for_test(l->app);

    firc_list_rule_edit_t e = {.rule = list_rule_id(rs, 0), .has_enable = true, .enable = false};
    char msg[128] = "";
    ASSERT_EQ(FIRC_OK, firc_app_patch_list_rules(l->app, gid, list0(l->app, gid), &e, 1, msg, sizeof(msg)));
    ASSERTm("one pass", wait_passes(l, before + 1));
    ASSERTm("written", wait_written_after(l, before));
    sleep_ms(300);
    ASSERT_EQ_FMTm("exactly one", (unsigned long long)(before + 1),
                   (unsigned long long)firc_app_nf_passes_for_test(l->app), "%llu");
    ASSERT_FALSEm("and the chain no longer marks it", chain_marks(l, gid, "10.9.0.0/16"));
    g_ll_open = false;
    locked_app_down(l);
    PASS();
}

TEST a_name_list_rule_edit_asks_for_no_pass(void) {
    locked_app_t *l = &g_ll;
    ASSERT(locked_app_up(l));
    g_ll_open = true;
    static const char *const specs[][2] = {{"10.9.0.0/16", FIRC_RULE_SUBNET},
                                           {"example.com", FIRC_RULE_NAMESPACE}};
    firc_id_t gid;
    firc_ruleset_t *rs = live_list_group(l, specs, 2, &gid);
    ASSERT(rs != NULL);
    ASSERT(swept_after(l, sweeps(l)));
    uint64_t before = firc_app_nf_passes_for_test(l->app);

    firc_list_rule_edit_t e = {.rule = list_rule_id(rs, 1), .has_enable = true, .enable = false,
                               .type = FIRC_RULE_DOMAIN};
    char msg[128] = "";
    ASSERT_EQ(FIRC_OK, firc_app_patch_list_rules(l->app, gid, list0(l->app, gid), &e, 1, msg, sizeof(msg)));
    sleep_ms(600);
    ASSERT_EQ_FMTm("a name rule costs the kernel nothing", (unsigned long long)before,
                   (unsigned long long)firc_app_nf_passes_for_test(l->app), "%llu");
    ASSERTm("and the subnet beside it is still marked", chain_marks(l, gid, "10.9.0.0/16"));
    g_ll_open = false;
    locked_app_down(l);
    PASS();
}

/* Catches: an edit turning a list rule into a subnet rule not asking for a netfilter pass. */
TEST a_list_rule_moved_to_subnet_asks_for_one_pass(void) {
    locked_app_t *l = &g_ll;
    ASSERT(locked_app_up(l));
    g_ll_open = true;
    static const char *const specs[][2] = {{"10.7.0.0/16", FIRC_RULE_NAMESPACE}};
    firc_id_t gid;
    firc_ruleset_t *rs = live_list_group(l, specs, 1, &gid);
    ASSERT(rs != NULL);
    ASSERT_FALSEm("fixture: not in the chain yet", chain_marks(l, gid, "10.7.0.0/16"));
    uint64_t before = firc_app_nf_passes_for_test(l->app);

    firc_list_rule_edit_t e = {.rule = list_rule_id(rs, 0), .type = FIRC_RULE_SUBNET};
    char msg[128] = "";
    ASSERT_EQ(FIRC_OK, firc_app_patch_list_rules(l->app, gid, list0(l->app, gid), &e, 1, msg, sizeof(msg)));
    ASSERTm("one pass", wait_passes(l, before + 1));
    ASSERTm("written", wait_written_after(l, before));
    ASSERTm("and the chain marks it now", chain_marks(l, gid, "10.7.0.0/16"));
    g_ll_open = false;
    locked_app_down(l);
    PASS();
}

/* Catches: the subnet check made only on the rule's type after the edit. */
TEST a_list_rule_moved_off_subnet_asks_for_one_pass(void) {
    locked_app_t *l = &g_ll;
    ASSERT(locked_app_up(l));
    g_ll_open = true;
    static const char *const specs[][2] = {{"10.9.0.0/16", FIRC_RULE_SUBNET}};
    firc_id_t gid;
    firc_ruleset_t *rs = live_list_group(l, specs, 1, &gid);
    ASSERT(rs != NULL);
    ASSERTm("fixture: in the chain", chain_marks(l, gid, "10.9.0.0/16"));
    uint64_t before = firc_app_nf_passes_for_test(l->app);

    firc_list_rule_edit_t e = {.rule = list_rule_id(rs, 0), .type = FIRC_RULE_REGEX};
    char msg[128] = "";
    ASSERT_EQ_FMTm(msg, FIRC_OK, firc_app_patch_list_rules(l->app, gid, list0(l->app, gid), &e, 1, msg, sizeof(msg)), "%d");
    ASSERTm("one pass", wait_passes(l, before + 1));
    ASSERTm("written", wait_written_after(l, before));
    ASSERT_FALSEm("and the chain no longer marks it", chain_marks(l, gid, "10.9.0.0/16"));
    g_ll_open = false;
    locked_app_down(l);
    PASS();
}

/* A running group on "lo" with `hand_rule` as its domain rule, or as its list's rule if `list_url` is set. */
static firc_group_t *activation_group(uint8_t tag, const char *hand_rule, const char *list_url,
                                     const char *list_rule) {
    firc_group_t *g = firc_group_new();
    g->id = (firc_id_t){{tag, tag, tag, tag}};
    g->name = strdup("g");
    g->iface = strdup("lo");
    g->enable = true;
    if (hand_rule != NULL) { firc_group_add_rule(g, edit_rule(FIRC_RULE_DOMAIN, hand_rule)); }
    if (list_url != NULL) {
        test_group_set_list(g);
        firc_strset(&g->lists[0]->url, list_url);
        firc_sub_rules_push(&g->lists[0]->rules, list_rule, FIRC_RULE_NAMESPACE, true, test_random_id());
        g->lists[0]->has_body_hash = true;
    }
    return g;
}

static int g_ended_calls;
static char g_ended_error[256];
static void record_ended(void *ud, firc_id_t owner, const firc_group_list_t *list, bool done) {
    (void)ud;
    (void)owner;
    if (!done) { return; }
    g_ended_calls++;
    snprintf(g_ended_error, sizeof(g_ended_error), "%s", list->sync_error);
}

/* Catches: a failed activation's rollback releasing the DNS snapshot, so no routed name matches. */
TEST a_group_that_fails_to_activate_leaves_the_snapshot_serving(void) {
    locked_app_t l;
    ASSERT(locked_app_up(&l));
    fake_rtnl_set_link_flags(l.kernel, 0x1 | 0x10);
    firc_app_set_running(l.app, true);
    ASSERT_EQ(FIRC_OK, firc_app_add_group(l.app, activation_group(1, "keep.example", NULL, NULL)));
    const firc_ruleset_snapshot_t *snap = firc_dns_pipeline_snapshot(l.pipeline);
    ASSERTm("fixture: the first group's name is served",
            snap != NULL &&
            firc_ruleset_snapshot_owner(snap, "keep.example", NULL, NULL, NULL, NULL, NULL) != NULL);

    fake_rtnl_fail_next_of(l.kernel, RTM_NEWRULE, EPERM);
    ASSERT(firc_app_add_group(l.app, activation_group(2, "other.example", NULL, NULL)) != FIRC_OK);
    ASSERT_EQm("the failing group was rolled out", NULL,
               firc_app_find_group_by_id(l.app, (firc_id_t){{2, 2, 2, 2}}));

    snap = firc_dns_pipeline_snapshot(l.pipeline);
    ASSERTm("the pipeline still has a snapshot", snap != NULL);
    const firc_group_snapshot_t *owner =
        firc_ruleset_snapshot_owner(snap, "keep.example", NULL, NULL, NULL, NULL, NULL);
    ASSERTm("and the first group still owns its name", owner != NULL);
    locked_app_down(&l);
    PASS();
}

/* Catches: the DNS view narrowed to routed groups, so a device of a group without an interface falls through to the next. */
TEST a_group_without_an_interface_keeps_its_devices_in_the_view(void) {
    locked_app_t l;
    ASSERT(locked_app_up(&l));
    fake_rtnl_set_link_flags(l.kernel, 0x1 | 0x10);
    firc_app_set_running(l.app, true);
    firc_group_t *a = activation_group(1, "a.example", NULL, NULL);
    free(a->iface);
    a->iface = strdup("");
    a->devices.allow = calloc(1, sizeof(char *));
    a->devices.allow[0] = strdup("192.168.1.5");
    a->devices.n_allow = 1;
    ASSERT_EQ(FIRC_OK, firc_app_add_group(l.app, a));
    ASSERT_EQ(FIRC_OK, firc_app_add_group(l.app, activation_group(2, "a.example", NULL, NULL)));
    const firc_ruleset_snapshot_t *snap = firc_dns_pipeline_snapshot(l.pipeline);
    const firc_ip_t headset = {{192, 168, 1, 5}, 4}, phone = {{192, 168, 1, 9}, 4};
    const firc_group_snapshot_t *g =
        firc_ruleset_snapshot_owner(snap, "a.example", &headset, NULL, NULL, NULL, NULL);
    ASSERTm("the headset stays with its group, which routes nothing",
            g != NULL && firc_id_equal(g->id, (firc_id_t){{1, 1, 1, 1}}));
    g = firc_ruleset_snapshot_owner(snap, "a.example", &phone, NULL, NULL, NULL, NULL);
    ASSERT(g != NULL && firc_id_equal(g->id, (firc_id_t){{2, 2, 2, 2}}));
    locked_app_down(&l);
    PASS();
}

/* Catches: a Save whose failed group is dropped, loses its sync stream, or has its list freed early. */
TEST a_replace_whose_activation_fails_frees_lists_after_the_release(void) {
    locked_app_t l;
    ASSERT(locked_app_up(&l));
    fake_rtnl_set_link_flags(l.kernel, 0x1 | 0x10);
    firc_app_set_running(l.app, true);
    g_ended_calls = 0;
    g_ended_error[0] = '\0';
    firc_app_set_sync_listener(l.app, record_ended, NULL);

    ASSERT_EQ(FIRC_OK, firc_app_add_group(l.app, activation_group(1, NULL, "http://127.0.0.1:1/l",
                                                                  "ads.example.com")));
    ASSERT_EQ(FIRC_OK, firc_app_add_group(l.app, activation_group(2, "keep.example", NULL, NULL)));
    firc_ruleset_t *rs = firc_app_find_group_by_id(l.app, (firc_id_t){{1, 1, 1, 1}});
    ASSERT(rs != NULL);
    (firc_ruleset_group_mut(rs))->lists[0]->sync_state = FIRC_SUB_SYNC_FETCHING;
    const firc_ruleset_snapshot_t *snap = firc_dns_pipeline_snapshot(l.pipeline);
    ASSERTm("fixture: the list's name is served",
            snap != NULL &&
            firc_ruleset_snapshot_owner(snap, "a.ads.example.com", NULL, NULL, NULL, NULL, NULL) != NULL);

    firc_group_t *arrival = activation_group(1, NULL, "http://127.0.0.1:1/l", "x.invalid");
    arrival->lists[0]->id = (firc_ruleset_group(rs))->lists[0]->id;
    firc_sub_rules_free(&arrival->lists[0]->rules);
    firc_sub_rules_init(&arrival->lists[0]->rules);
    arrival->lists[0]->has_body_hash = false;
    firc_group_t **arr = calloc(2, sizeof(*arr));
    arr[0] = arrival;
    arr[1] = activation_group(2, "keep.example", NULL, NULL);
    fake_rtnl_fail_next_of(l.kernel, RTM_NEWRULE, EPERM);
    ASSERT_EQ(FIRC_OK, firc_app_replace_groups(l.app, arr, 2));
    ASSERT_FALSEm("the armed refusal was met", fake_rtnl_failure_armed(l.kernel));

    ASSERTm("the list group stays in the config",
            firc_app_find_group_by_id(l.app, (firc_id_t){{1, 1, 1, 1}}) != NULL);
    ASSERT_EQm("its stream was not ended: the list is still there", 0, g_ended_calls);
    snap = firc_dns_pipeline_snapshot(l.pipeline);
    ASSERTm("the pipeline has a snapshot", snap != NULL);
    ASSERT_EQ(NULL, firc_ruleset_snapshot_owner(snap, "a.ads.example.com", NULL, NULL, NULL, NULL, NULL));
    ASSERT(firc_ruleset_snapshot_owner(snap, "keep.example", NULL, NULL, NULL, NULL, NULL) != NULL);
    firc_app_set_sync_listener(l.app, NULL, NULL);
    locked_app_down(&l);
    PASS();
}

/* Catches: an interface value that is not a name (newline, empty, too long) reaching iptables. */
TEST a_group_whose_interface_is_not_a_name_routes_nothing(void) {
    locked_app_t l;
    ASSERT(locked_app_up(&l));
    fake_rtnl_set_link_flags(l.kernel, 0x1 | 0x10);
    firc_app_set_running(l.app, true);

    static const char *bad[] = {
        "lo\n-A FORWARD -j ACCEPT",
        "",
        "an-interface-name-of-thirty-two",
    };
    char chains[3][128];
    for (size_t i = 0; i < sizeof(bad) / sizeof(bad[0]); i++) {
        firc_group_t *g = firc_group_new();
        g->id = test_random_id();
        g->name = strdup("g");
        g->iface = strdup(bad[i]);
        g->enable = true;
        char id_buf[FIRC_ID_STR_LEN];
        firc_id_format(g->id, id_buf);
        snprintf(chains[i], sizeof(chains[i]), "%s%s",
                 l.cfg.app.netfilter.iptables.chain_prefix, id_buf);
        ASSERT_EQ(FIRC_OK, firc_app_add_group(l.app, g));
    }
    ASSERT_EQ(FIRC_OK, firc_app_force_commit_iptables(l.app));
    sleep_ms(600);

    for (size_t i = 0; i < sizeof(bad) / sizeof(bad[0]); i++) {
        ASSERT_FALSEm(bad[i], firc_fake_ipt_chain_exists(l.fake, "mangle", chains[i]));
    }
    firc_ipt_rule_t *const *rules = NULL;
    size_t n = 0;
    bool injected = false, unreadable = false;
    firc_app_nf_enter(l.app);
    if (firc_fake_ipt_get_rules(l.fake, "mangle", "FORWARD", &rules, &n)) {
        for (size_t i = 0; i < n; i++) {
            char *text = firc_ipt_rule_string(rules[i]);
            unreadable = unreadable || text == NULL;
            injected = injected || (text != NULL && strstr(text, "-j ACCEPT") != NULL);
            free(text);
        }
    }
    firc_app_nf_leave(l.app);
    ASSERT_FALSE(unreadable);
    ASSERT_FALSEm("a rule nobody asked for, out of an interface name", injected);
    locked_app_down(&l);
    PASS();
}

/* Catches: a pass or firc_app_nf_enter not taking the netfilter lock, or a pass that never runs. */
TEST a_pass_waits_for_the_netfilter_lock(void) {
    locked_app_t l;
    ASSERT(locked_app_up(&l));

    firc_app_nf_enter(l.app);
    ASSERT_EQ(FIRC_OK, firc_app_force_commit_iptables(l.app));
    sleep_ms(600);
    ASSERT_FALSEm("a pass wrote the table while the loop thread held the lock", pass_landed(&l));
    firc_app_nf_leave(l.app);

    bool landed = false;
    for (int i = 0; i < 500 && !landed; i++) {
        sleep_ms(10);
        landed = pass_landed(&l);
    }
    ASSERTm("the pass must land once the lock is released", landed);

    locked_app_down(&l);
    PASS();
}

static void count_chunk(void *ud, const char *group_id, unsigned family, const firc_ip_t *base,
                        uint8_t prefix) {
    (void)group_id; (void)family; (void)base; (void)prefix;
    (*(int *)ud)++;
}

/* Catches: a pool change taking the lock that aborts the pass in flight, so no pass completes. */
TEST a_pool_change_does_not_take_the_interrupting_lock_and_asks_for_a_pass(void) {
    locked_app_t l;
    ASSERT(locked_app_up(&l));
    uint64_t before = firc_app_nf_enters_for_test(l.app);
    ASSERT_FALSE(pass_landed(&l));
    firc_app_pool_changed(l.app);
    firc_app_pool_changed(l.app);
    ASSERT_EQ_FMT((unsigned long long)before, (unsigned long long)firc_app_nf_enters_for_test(l.app), "%llu");
    bool landed = false;
    for (int i = 0; i < 500 && !landed; i++) {
        sleep_ms(10);
        landed = pass_landed(&l);
    }
    ASSERTm("a pool change must ask the committer for a pass", landed);
    locked_app_down(&l);
    PASS();
}

TEST a_pool_change_right_after_a_pass_gets_its_pass_at_once(void) {
    locked_app_t l;
    ASSERT(locked_app_up(&l));
    firc_nfcommit_t *c = firc_app_committer_for_test(l.app);
    ASSERT(c != NULL);
    firc_app_pool_changed(l.app);
    for (int i = 0; i < 500 && !pass_landed(&l); i++) { sleep_ms(10); }
    ASSERT(pass_landed(&l));
    uint64_t before = firc_nfcommit_passes(c);
    struct timespec t0, t1;
    clock_gettime(CLOCK_MONOTONIC, &t0);
    firc_app_pool_changed(l.app);
    for (int i = 0; i < 2000 && firc_nfcommit_passes(c) == before; i++) { sleep_ms(1); }
    clock_gettime(CLOCK_MONOTONIC, &t1);
    long ms = (long)(t1.tv_sec - t0.tv_sec) * 1000L + (t1.tv_nsec - t0.tv_nsec) / 1000000L;
    ASSERT(firc_nfcommit_passes(c) > before);
    ASSERT_LT(ms, 145);
    locked_app_down(&l);
    PASS();
}

/* Catches: a group enabled outside a pass built from a stale snapshot, missing its chunk rules. */
TEST outside_a_pass_the_rules_read_the_current_snapshot(void) {
    firc_fakeip_cfg_t c = {0};
    c.v4.base.len = 4; c.v4.base.b[0] = 198; c.v4.base.b[1] = 18; c.v4.pool_cidr = 15; c.v4.chunk_cidr = 24;
    c.v6.base.len = 16; c.v6.base.b[0] = 0xfd; c.v6.base.b[1] = 0x37; c.v6.pool_cidr = 48; c.v6.chunk_cidr = 64;
    c.max_names = 64; c.idle_secs = 86400; c.clamp_secs = 300;
    firc_fakeip_t *pool = NULL;
    ASSERT_EQ(FIRC_OK, firc_fakeip_new(&c, &pool));
    firc_config_t cfg;
    firc_config_init_defaults(&cfg);
    firc_app_deps_t deps = {.cfg = &cfg, .pool = pool};
    firc_app_t *app = firc_app_create(&deps);
    firc_ip_t v4 = {{0}, 0};
    ASSERT_EQ(FIRC_OK, firc_fakeip_get(pool, "a.example.com", "g1", 1000, &v4, NULL));
    ASSERT_EQ(FIRC_OK, firc_app_refresh_pool_snapshot(app));

    const firc_fakeip_snapshot_t *s = firc_app_rules_snapshot(app);
    ASSERT(s != NULL);
    int chunks = 0;
    firc_fakeip_snapshot_walk_chunks(s, "g1", count_chunk, &chunks);
    ASSERT_EQ_FMTm("the current snapshot, chunks and all", 2, chunks, "%d");

    firc_app_destroy(app);
    firc_config_clear(&cfg);
    firc_fakeip_free(pool);
    PASS();
}

/* Catches: a Save or reload forgetting the pool state of groups that keep their ids. */
TEST a_replacement_keeps_the_pool_state_of_groups_that_persist(void) {
    firc_fakeip_cfg_t c = {0};
    c.v4.base.len = 4; c.v4.base.b[0] = 198; c.v4.base.b[1] = 18; c.v4.pool_cidr = 15; c.v4.chunk_cidr = 24;
    c.v6.base.len = 16; c.v6.base.b[0] = 0xfd; c.v6.base.b[1] = 0x37; c.v6.pool_cidr = 48; c.v6.chunk_cidr = 64;
    c.max_names = 64; c.idle_secs = 86400; c.clamp_secs = 300;
    firc_fakeip_t *pool = NULL;
    ASSERT_EQ(FIRC_OK, firc_fakeip_new(&c, &pool));
    firc_config_t cfg;
    firc_config_init_defaults(&cfg);
    firc_app_deps_t deps = {.cfg = &cfg, .pool = pool};
    firc_app_t *app = firc_app_create(&deps);
    firc_group_t *stays = make_group("stays", false);
    firc_group_t *goes = make_group("goes", false);
    char id_stays[FIRC_ID_STR_LEN], id_goes[FIRC_ID_STR_LEN];
    firc_id_format(stays->id, id_stays);
    firc_id_format(goes->id, id_goes);
    firc_id_t stays_id = stays->id;
    ASSERT_EQ(FIRC_OK, firc_app_add_group(app, stays));
    ASSERT_EQ(FIRC_OK, firc_app_add_group(app, goes));
    firc_ip_t a_addr = {{0}, 0}, v4 = {{0}, 0};
    ASSERT_EQ(FIRC_OK, firc_fakeip_get(pool, "a.example.com", id_stays, 1000, &a_addr, NULL));
    ASSERT_EQ(FIRC_OK, firc_fakeip_get(pool, "b.example.com", id_goes, 1000, &v4, NULL));

    firc_group_t **fresh = calloc(1, sizeof(*fresh));
    fresh[0] = make_group("stays-renamed", false);
    fresh[0]->id = stays_id;
    ASSERT_EQ(FIRC_OK, firc_app_replace_groups(app, fresh, 1));

    int chunks = 0;
    firc_fakeip_walk_chunks(pool, id_stays, count_chunk, &chunks);
    ASSERT_EQ_FMTm("the persisting group keeps its chunks and names", 2, chunks, "%d");
    firc_ip_t again = {{0}, 0};
    ASSERT_EQ(FIRC_OK, firc_fakeip_get(pool, "a.example.com", id_stays, 1001, &again, NULL));
    ASSERT_MEM_EQm("and the name its address", a_addr.b, again.b, 4);
    chunks = 0;
    firc_fakeip_walk_chunks(pool, id_goes, count_chunk, &chunks);
    ASSERT_EQ_FMTm("the group that is gone is forgotten", 0, chunks, "%d");

    firc_app_destroy(app);
    firc_config_clear(&cfg);
    firc_fakeip_free(pool);
    PASS();
}

static firc_group_t *as_dns(firc_group_t *g) {
    firc_strset(&g->iface, "dns");
    firc_strset(&g->resolve.server, "9.9.9.9");
    return g;
}

static firc_group_t *as_block(firc_group_t *g) {
    firc_strset(&g->iface, FIRC_IFACE_BLOCK);
    return g;
}

TEST a_group_moved_to_dns_or_block_gives_up_its_pool_state(void) {
    for (int run = 0; run < 4; run++) {
        int replace = run & 1;
        bool block = run >= 2;
        firc_fakeip_cfg_t c = {0};
        c.v4.base.len = 4; c.v4.base.b[0] = 198; c.v4.base.b[1] = 18; c.v4.pool_cidr = 15; c.v4.chunk_cidr = 24;
        c.v6.base.len = 16; c.v6.base.b[0] = 0xfd; c.v6.base.b[1] = 0x37; c.v6.pool_cidr = 48; c.v6.chunk_cidr = 64;
        c.max_names = 64; c.idle_secs = 86400; c.clamp_secs = 300;
        firc_fakeip_t *pool = NULL;
        ASSERT_EQ(FIRC_OK, firc_fakeip_new(&c, &pool));
        firc_config_t cfg;
        firc_config_init_defaults(&cfg);
        firc_app_deps_t deps = {.cfg = &cfg, .pool = pool};
        firc_app_t *app = firc_app_create(&deps);
        firc_group_t *g = make_group("g", false);
        firc_id_t gid = g->id;
        char id[FIRC_ID_STR_LEN];
        firc_id_format(gid, id);
        ASSERT_EQ(FIRC_OK, firc_app_add_group(app, g));
        firc_ip_t v4 = {{0}, 0};
        ASSERT_EQ(FIRC_OK, firc_fakeip_get(pool, "a.example.com", id, 1000, &v4, NULL));

        firc_group_t *renamed = make_group("g2", false);
        renamed->id = gid;
        ASSERT_EQ(FIRC_OK, firc_app_update_group(app, gid, renamed));
        int chunks = 0;
        firc_fakeip_walk_chunks(pool, id, count_chunk, &chunks);
        ASSERT_EQ_FMTm("a routed edit keeps them", 2, chunks, "%d");

        firc_group_t *moved = block ? as_block(make_group("g2", false)) : as_dns(make_group("g2", false));
        moved->id = gid;
        if (replace) {
            firc_group_t **fresh = calloc(1, sizeof(*fresh));
            fresh[0] = moved;
            ASSERT_EQ(FIRC_OK, firc_app_replace_groups(app, fresh, 1));
        } else {
            ASSERT_EQ(FIRC_OK, firc_app_update_group(app, gid, moved));
        }
        chunks = 0;
        firc_fakeip_walk_chunks(pool, id, count_chunk, &chunks);
        const char *how = block ? (replace ? "replace to block" : "update to block")
                                : (replace ? "replace to dns" : "update to dns");
        ASSERT_EQ_FMTm(how, 0, chunks, "%d");
        ASSERTm(how, firc_fakeip_name_of(pool, &v4) == NULL);

        firc_app_destroy(app);
        firc_config_clear(&cfg);
        firc_fakeip_free(pool);
    }
    PASS();
}

/* Catches: a replace locking per group, so a pass in between writes a table with half the groups. */
TEST replace_groups_takes_the_netfilter_lock_once(void) {
    locked_app_t l;
    ASSERT(locked_app_up(&l));

    firc_app_add_group(l.app, make_group("a", false));
    firc_app_add_group(l.app, make_group("b", false));
    uint64_t before = firc_app_nf_enters_for_test(l.app);
    ASSERTm("add_group must take the real lock, or the count below means nothing", before >= 2);

    firc_group_t **fresh = calloc(3, sizeof(*fresh));
    fresh[0] = make_group("x", false);
    fresh[1] = make_group("y", false);
    fresh[2] = make_group("z", false);
    ASSERT_EQ(FIRC_OK, firc_app_replace_groups(l.app, fresh, 3));

    ASSERT_EQ(3u, firc_app_user_group_count(l.app));
    ASSERT_STR_EQ("x", firc_ruleset_group(firc_app_user_group_at(l.app, 0))->name);
    ASSERT_STR_EQ("z", firc_ruleset_group(firc_app_user_group_at(l.app, 2))->name);
    ASSERT_EQ_FMT((unsigned long long)before + 1,
                  (unsigned long long)firc_app_nf_enters_for_test(l.app), "%llu");

    locked_app_down(&l);
    PASS();
}

/* Catches: a group that fails to come up failing the Save or being dropped from the config. */
TEST replace_groups_while_running_keeps_the_groups_that_did_not_come_up(void) {
    if (geteuid() == 0) { SKIPm("would write real rules as root"); }
    firc_config_t cfg;
    firc_config_init_defaults(&cfg);
    firc_fake_ipt_t *fake4 = firc_fake_ipt_new(FIRC_IPT_PROTO_IPV4);
    firc_ipt_t *ipt4 = firc_ipt_new(firc_fake_ipt_as_xt(fake4), "FIRC_");
    firc_rtnl_t *rtnl = firc_rtnl_open();
    ASSERT(ipt4 != NULL && rtnl != NULL);
    firc_app_deps_t deps = {.cfg = &cfg, .ipt4 = ipt4, .rtnl = rtnl};
    firc_app_t *app = firc_app_create(&deps);
    firc_app_set_running(app, true);

    firc_group_t **fresh = calloc(2, sizeof(*fresh));
    fresh[0] = make_group("x", true);
    fresh[1] = make_group("y", true);
    ASSERT_EQ(FIRC_OK, firc_app_replace_groups(app, fresh, 2));
    ASSERT_EQ_FMT(2u, (unsigned)firc_app_user_group_count(app), "%u");
    ASSERT_EQ_FMT(2u, (unsigned)cfg.n_groups, "%u");
    for (size_t i = 0; i < 2; i++) {
        ASSERT_FALSE(firc_ruleset_runtime_enabled(firc_app_user_group_at(app, i)));
    }

    firc_app_destroy(app);
    firc_ipt_free(ipt4);
    firc_rtnl_close(rtnl);
    firc_config_clear(&cfg);
    PASS();
}

/* The mark the daemon installed for its ip rule, read back from the fake kernel. */
static uint32_t rule_mark_installed(fake_rtnl_t *k) {
    fake_rtnl_msg_t msgs[64];
    size_t n = fake_rtnl_messages(k, msgs, 64);
    for (size_t i = 0; i < n; i++) {
        if (msgs[i].type == 32  && (msgs[i].mark & FIRC_MARK_GROUP_MASK) != 0) {
            return msgs[i].mark & FIRC_MARK_GROUP_MASK;
        }
    }
    return 0;
}

/* Catches: a daemon stop flushing the conntrack entries of flows it will route the same way again. */
TEST stopping_the_daemon_keeps_the_flows_it_was_steering(void) {
    locked_app_t l;
    ASSERT(locked_app_up(&l));
    fake_rtnl_set_link_flags(l.kernel, 0x1 | 0x10);
    fake_ct_t *ctk = l.ctk;

    firc_group_t *g = firc_group_new();
    g->id = test_random_id();
    g->name = strdup("g");
    g->iface = strdup("lo");
    g->enable = true;
    firc_app_set_running(l.app, true);
    ASSERT_EQ(FIRC_OK, firc_app_add_group(l.app, g));
    uint32_t mark = rule_mark_installed(l.kernel);
    ASSERTm("the group got a mark", mark != 0);
    const uint8_t src[4] = {192, 168, 1, 10}, dst[4] = {198, 18, 0, 5}, ours[4] = {198, 18, 0, 5};
    fake_ct_add(ctk, AF_INET, src, dst, ours, mark | FIRC_MARK_HANDLED);

    firc_app_destroy(l.app);
    l.app = NULL;
    ASSERT_EQ_FMTm("the kernel was not asked to drop anything", (size_t)0, fake_ct_deletes(ctk), "%zu");
    ASSERT_EQ_FMTm("the flow is still running", (size_t)1, fake_ct_remaining(ctk), "%zu");

    locked_app_down(&l);
    PASS();
}

/* Catches: a Save flushing the flows of a group kept under the same id and interface. */
TEST a_replacement_keeps_the_flows_of_groups_that_persist(void) {
    locked_app_t l;
    ASSERT(locked_app_up(&l));
    fake_rtnl_set_link_flags(l.kernel, 0x1 | 0x10);
    fake_ct_t *ctk = l.ctk;
    firc_app_set_running(l.app, true);

    firc_group_t *stays = firc_group_new();
    stays->id = test_random_id();
    stays->name = strdup("stays");
    stays->iface = strdup("lo");
    stays->enable = true;
    firc_id_t stays_id = stays->id;
    ASSERT_EQ(FIRC_OK, firc_app_add_group(l.app, stays));
    uint32_t stays_mark = rule_mark_installed(l.kernel);
    ASSERTm("the group got a mark", stays_mark != 0);

    const uint8_t src[4] = {192, 168, 1, 10}, dst[4] = {198, 18, 0, 5}, ours[4] = {198, 18, 0, 5};
    fake_ct_add(ctk, AF_INET, src, dst, ours, stays_mark | FIRC_MARK_HANDLED);

    firc_group_t **fresh = calloc(1, sizeof(*fresh));
    fresh[0] = firc_group_new();
    fresh[0]->id = stays_id;
    fresh[0]->name = strdup("stays-renamed");
    fresh[0]->iface = strdup("lo");
    fresh[0]->enable = true;
    ASSERT_EQ(FIRC_OK, firc_app_replace_groups(l.app, fresh, 1));
    ASSERT_EQ_FMTm("the persisting group keeps its flows", (size_t)0, fake_ct_deletes(ctk), "%zu");

    locked_app_down(&l);
    PASS();
}

/* Catches: a Save keeping the flows of a group it removed or moved to another interface. */
TEST a_replacement_drops_the_flows_of_groups_it_withdraws(void) {
    locked_app_t l;
    ASSERT(locked_app_up(&l));
    fake_rtnl_set_link_flags(l.kernel, 0x1 | 0x10);
    fake_ct_t *ctk = l.ctk;
    firc_app_set_running(l.app, true);

    firc_group_t *goes = firc_group_new();
    goes->id = test_random_id();
    goes->name = strdup("goes");
    goes->iface = strdup("lo");
    goes->enable = true;
    ASSERT_EQ(FIRC_OK, firc_app_add_group(l.app, goes));
    uint32_t goes_mark = rule_mark_installed(l.kernel);
    ASSERTm("the group got a mark", goes_mark != 0);
    const uint8_t src[4] = {192, 168, 1, 10}, dst[4] = {198, 18, 0, 5};
    const uint8_t ours[4] = {198, 18, 0, 5}, theirs[4] = {8, 8, 8, 8};
    ASSERT(wait_written_after(&l, 0));
    fake_ct_add(ctk, AF_INET, src, dst, ours, goes_mark | FIRC_MARK_HANDLED);
    fake_ct_add(ctk, AF_INET, src, dst, theirs, 0);

    firc_group_t **fresh = calloc(1, sizeof(*fresh));
    fresh[0] = firc_group_new();
    fresh[0]->id = test_random_id();
    fresh[0]->name = strdup("other");
    fresh[0]->iface = strdup("lo");
    fresh[0]->enable = true;
    uint64_t started = firc_app_nf_passes_for_test(l.app);
    ASSERT_EQ(FIRC_OK, firc_app_replace_groups(l.app, fresh, 1));
    ASSERT(wait_written_after(&l, started));

    ASSERTm("the withdrawn group's flow went", fake_ct_deleted(ctk, ours, 4));
    ASSERTm("nobody else's did", !fake_ct_deleted(ctk, theirs, 4));

    locked_app_down(&l);
    PASS();
}

/* Catches: mark fields given by position, so a reorder steers each group's flows by the other's rule. */
TEST a_reorder_does_not_move_a_group_s_mark_field(void) {
    locked_app_t l;
    ASSERT(locked_app_up(&l));
    fake_rtnl_set_link_flags(l.kernel, 0x1 | 0x10);
    firc_app_set_running(l.app, true);

    firc_group_t *a = firc_group_new();
    a->id = test_random_id();
    a->name = strdup("a");
    a->iface = strdup("lo");
    a->enable = true;
    firc_id_t a_id = a->id;
    firc_group_t *b = firc_group_new();
    b->id = test_random_id();
    b->name = strdup("b");
    b->iface = strdup("lo");
    b->enable = true;
    firc_id_t b_id = b->id;
    ASSERT_EQ(FIRC_OK, firc_app_add_group(l.app, a));
    ASSERT_EQ(FIRC_OK, firc_app_add_group(l.app, b));

    uint32_t a_field = firc_ruleset_mark_field(firc_app_find_group_by_id(l.app, a_id));
    uint32_t b_field = firc_ruleset_mark_field(firc_app_find_group_by_id(l.app, b_id));
    ASSERTm("both are in the kernel", a_field != 0 && b_field != 0);
    ASSERTm("and they are not the same group", a_field != b_field);

    firc_group_t **fresh = calloc(2, sizeof(*fresh));
    fresh[0] = firc_group_new();
    fresh[0]->id = b_id;
    fresh[0]->name = strdup("b");
    fresh[0]->iface = strdup("lo");
    fresh[0]->enable = true;
    fresh[1] = firc_group_new();
    fresh[1]->id = a_id;
    fresh[1]->name = strdup("a");
    fresh[1]->iface = strdup("lo");
    fresh[1]->enable = true;
    ASSERT_EQ(FIRC_OK, firc_app_replace_groups(l.app, fresh, 2));

    ASSERT_EQ_FMTm("a keeps the field its flows are marked with", a_field,
                   firc_ruleset_mark_field(firc_app_find_group_by_id(l.app, a_id)), "0x%x");
    ASSERT_EQ_FMTm("and so does b", b_field,
                   firc_ruleset_mark_field(firc_app_find_group_by_id(l.app, b_id)), "0x%x");

    locked_app_down(&l);
    PASS();
}

/* Catches: a group prepended by a Save taking the mark field an existing group's flows carry. */
TEST adding_a_group_ahead_of_another_does_not_take_its_field(void) {
    locked_app_t l;
    ASSERT(locked_app_up(&l));
    fake_rtnl_set_link_flags(l.kernel, 0x1 | 0x10);
    firc_app_set_running(l.app, true);

    firc_group_t *a = firc_group_new();
    a->id = test_random_id();
    a->name = strdup("a");
    a->iface = strdup("lo");
    a->enable = true;
    firc_id_t a_id = a->id;
    ASSERT_EQ(FIRC_OK, firc_app_add_group(l.app, a));
    uint32_t a_field = firc_ruleset_mark_field(firc_app_find_group_by_id(l.app, a_id));
    ASSERTm("a is in the kernel", a_field != 0);

    firc_group_t **fresh = calloc(2, sizeof(*fresh));
    fresh[0] = firc_group_new();
    fresh[0]->id = test_random_id();
    fresh[0]->name = strdup("new");
    fresh[0]->iface = strdup("lo");
    fresh[0]->enable = true;
    firc_id_t new_id = fresh[0]->id;
    fresh[1] = firc_group_new();
    fresh[1]->id = a_id;
    fresh[1]->name = strdup("a");
    fresh[1]->iface = strdup("lo");
    fresh[1]->enable = true;
    ASSERT_EQ(FIRC_OK, firc_app_replace_groups(l.app, fresh, 2));

    uint32_t a_now = firc_ruleset_mark_field(firc_app_find_group_by_id(l.app, a_id));
    uint32_t new_now = firc_ruleset_mark_field(firc_app_find_group_by_id(l.app, new_id));
    ASSERT_EQ_FMTm("a keeps the field its flows are marked with", a_field, a_now, "0x%x");
    ASSERTm("and the new group got a different one", new_now != 0 && new_now != a_field);

    locked_app_down(&l);
    PASS();
}

/* Catches: a deleted group keeping its mark field, so create and delete cycles use up the fields. */
TEST a_removed_group_gives_its_field_back(void) {
    locked_app_t l;
    ASSERT(locked_app_up(&l));
    fake_rtnl_set_link_flags(l.kernel, 0x1 | 0x10);
    firc_app_set_running(l.app, true);

    firc_group_t *a = firc_group_new();
    a->id = test_random_id();
    a->name = strdup("a");
    a->iface = strdup("lo");
    a->enable = true;
    firc_id_t a_id = a->id;
    ASSERT_EQ(FIRC_OK, firc_app_add_group(l.app, a));
    uint32_t a_field = firc_ruleset_mark_field(firc_app_find_group_by_id(l.app, a_id));
    ASSERT(a_field != 0);

    uint64_t started = firc_app_nf_passes_for_test(l.app);
    firc_app_remove_group_by_id(l.app, a_id);
    ASSERT(wait_written_after(&l, started));

    firc_group_t *b = firc_group_new();
    b->id = test_random_id();
    b->name = strdup("b");
    b->iface = strdup("lo");
    b->enable = true;
    firc_id_t b_id = b->id;
    ASSERT_EQ(FIRC_OK, firc_app_add_group(l.app, b));
    ASSERT_EQ_FMTm("the field the removed group held is free again", a_field,
                   firc_ruleset_mark_field(firc_app_find_group_by_id(l.app, b_id)), "0x%x");

    locked_app_down(&l);
    PASS();
}

typedef struct {
    pthread_mutex_t mu;
    size_t calls;
    size_t n;
    char owner[FIRC_ID_STR_LEN];
    uint32_t field;
} field_store_t;

static void field_store_cb(void *ud, const firc_rtnl_field_t *v, size_t n) {
    field_store_t *s = ud;
    pthread_mutex_lock(&s->mu);
    s->calls++;
    s->n = n;
    s->owner[0] = '\0';
    s->field = 0;
    if (n > 0) {
        snprintf(s->owner, sizeof(s->owner), "%s", v[0].owner);
        s->field = v[0].field;
    }
    pthread_mutex_unlock(&s->mu);
}

static size_t field_store_n(field_store_t *s) {
    pthread_mutex_lock(&s->mu);
    size_t n = s->n;
    pthread_mutex_unlock(&s->mu);
    return n;
}

/* Catches: a removed group's field left in the stored map after its flush, or dropped from it before. */
TEST a_removed_group_s_entry_leaves_the_store_when_its_flush_is_paid(void) {
    locked_app_t l;
    ASSERT(locked_app_up(&l));
    field_store_t store = {.mu = PTHREAD_MUTEX_INITIALIZER};
    firc_rtnl_watch_mark_fields(l.rtnl, field_store_cb, &store);
    fake_rtnl_set_link_flags(l.kernel, 0x1 | 0x10);
    firc_app_set_running(l.app, true);

    firc_group_t *a = firc_group_new();
    a->id = test_random_id();
    a->name = strdup("a");
    a->iface = strdup("lo");
    a->enable = true;
    firc_id_t a_id = a->id;
    char a_str[FIRC_ID_STR_LEN];
    firc_id_format(a_id, a_str);
    ASSERT_EQ(FIRC_OK, firc_app_add_group(l.app, a));
    ASSERT(wait_written_after(&l, 0));
    uint32_t a_field = firc_ruleset_mark_field(firc_app_find_group_by_id(l.app, a_id)) >> FIRC_MARK_GROUP_SHIFT;
    pthread_mutex_lock(&store.mu);
    size_t n_after_add = store.n;
    uint32_t stored_field = store.field;
    bool stored_a = strcmp(store.owner, a_str) == 0;
    pthread_mutex_unlock(&store.mu);
    ASSERT_EQ_FMT((size_t)1, n_after_add, "%zu");
    ASSERT(stored_a);
    ASSERT_EQ_FMT(a_field, stored_field, "%u");

    firc_app_nf_enter(l.app);
    uint64_t started = firc_app_nf_passes_for_test(l.app);
    firc_app_remove_group_by_id(l.app, a_id);
    size_t n_before_pass = field_store_n(&store);
    firc_app_nf_leave(l.app);
    ASSERT_EQ_FMT((size_t)1, n_before_pass, "%zu");
    ASSERT(wait_written_after(&l, started));
    for (int i = 0; i < 500 && field_store_n(&store) != 0; i++) { sleep_ms(10); }
    ASSERT_EQ_FMT((size_t)0, field_store_n(&store), "%zu");

    firc_rtnl_watch_mark_fields(l.rtnl, NULL, NULL);
    locked_app_down(&l);
    PASS();
}

static void *drain_loop(void *ud) {
    firc_loop_run((firc_loop_t *)ud);
    return NULL;
}

static void noop_post(firc_loop_t *loop, void *ud) {
    (void)loop;
    (void)ud;
}

static void mark_post(firc_loop_t *loop, void *ud) {
    (void)loop;
    atomic_store((_Atomic int *)ud, 1);
}

/* Catches: a full pass whose report cannot be posted asking for more full passes for ever. */
TEST an_unreportable_full_pass_asks_once_and_then_says_so(void) {
    locked_app_t l;
    firc_loop_t *loop = NULL;
    ASSERT_EQ(FIRC_OK, firc_loop_create(&loop));
    ASSERT(locked_app_up_with_loop(&l, loop));
    firc_app_set_running(l.app, true);

    size_t posted = 0;
    while (firc_loop_post(loop, noop_post, NULL) == FIRC_OK) {
        posted++;
        if (posted > 4096) { break; }
    }
    ASSERTm("the queue really is full", posted > 0 && posted <= 4096);

    size_t requests = firc_nfcommit_requests_for_test(firc_app_committer_for_test(l.app));
    char out[8192];
    int fds[2];
    ASSERT_EQ(0, pipe(fds));
    firc_log_set_output_floor(FIRC_LOG_INFO);
    firc_log_set_fd(fds[1]);
    (void)firc_app_rebuild_netfilter_kind(l.app, NULL, true);
    (void)firc_app_rebuild_netfilter_kind(l.app, NULL, true);
    firc_log_set_fd(STDOUT_FILENO);
    close(fds[1]);
    ssize_t got = read(fds[0], out, sizeof(out) - 1);
    close(fds[0]);
    if (got < 0) { got = 0; }
    out[got] = '\0';

    size_t asked = 0;
    for (const char *c = out; (c = strstr(c, "asking for another")) != NULL; c++) { asked++; }
    ASSERT_EQ_FMTm("asked once, not once per failure", (size_t)1, asked, "%zu");

    ASSERT_EQ_FMTm("asked the committer once, not twice and not never", (size_t)1,
                   firc_nfcommit_requests_for_test(firc_app_committer_for_test(l.app)) - requests,
                   "%zu");
    ASSERTm("and the second failure says the window may be left unswept",
            strstr(out, "unswept") != NULL);

    {
        pthread_t th;
        _Atomic int seen = 0;
        ASSERT_EQ(0, pthread_create(&th, NULL, drain_loop, loop));
        while (firc_loop_post(loop, mark_post, &seen) != FIRC_OK) { sched_yield(); }
        while (atomic_load(&seen) == 0) { sched_yield(); }
        atomic_store(&seen, 0);
        (void)firc_app_rebuild_netfilter_kind(l.app, NULL, true);
        while (firc_loop_post(loop, mark_post, &seen) != FIRC_OK) { sched_yield(); }
        while (atomic_load(&seen) == 0) { sched_yield(); }
        firc_loop_stop(loop);
        pthread_join(th, NULL);
    }
    while (firc_loop_post(loop, noop_post, NULL) == FIRC_OK) {  }
    ASSERT_EQ(0, pipe(fds));
    firc_log_set_fd(fds[1]);
    (void)firc_app_rebuild_netfilter_kind(l.app, NULL, true);
    firc_log_set_fd(STDOUT_FILENO);
    close(fds[1]);
    got = read(fds[0], out, sizeof(out) - 1);
    close(fds[0]);
    if (got < 0) { got = 0; }
    out[got] = '\0';
    ASSERTm("a failure after a successful report asks again",
            strstr(out, "asking for another") != NULL);

    locked_app_down(&l);
    firc_loop_destroy(loop);
    PASS();
}

/* A group with only a list url, as a reload or a Save hands it to the app. */
static firc_group_t *list_group(firc_id_t id, const char *iface, bool enable) {
    firc_group_t *g = firc_group_new();
    g->id = id;
    g->name = strdup("s");
    g->iface = strdup(iface);
    g->enable = enable;
    test_group_set_list(g);
    free(g->lists[0]->url);
    g->lists[0]->url = strdup("http://example.invalid/list");
    return g;
}

/* Catches: a list group moved to another interface keeping its flows because its id is still there. */
TEST a_list_group_that_changes_interface_drops_its_flows(void) {
    locked_app_t l;
    ASSERT(locked_app_up(&l));
    fake_rtnl_set_link_flags(l.kernel, 0x1 | 0x10);
    fake_ct_t *ctk = l.ctk;
    firc_app_set_running(l.app, true);

    firc_id_t sid = test_random_id();
    ASSERT_EQ(FIRC_OK, firc_app_add_group(l.app, list_group(sid, "lo", true)));
    uint32_t mark = rule_mark_installed(l.kernel);
    ASSERTm("the group is in the kernel", mark != 0);
    const uint8_t src[4] = {192, 168, 1, 10}, dst[4] = {198, 18, 0, 5}, ours[4] = {198, 18, 0, 5};
    ASSERT(wait_written_after(&l, 0));
    fake_ct_add(ctk, AF_INET, src, dst, ours, mark | FIRC_MARK_HANDLED);

    firc_group_t **fresh = calloc(1, sizeof(*fresh));
    fresh[0] = list_group(sid, "eth0", true);
    uint64_t started = firc_app_nf_passes_for_test(l.app);
    ASSERT_EQ(FIRC_OK, firc_app_replace_groups(l.app, fresh, 1));
    ASSERT(wait_written_after(&l, started));

    ASSERTm("its flow went with the interface", fake_ct_deleted(ctk, ours, 4));
    locked_app_down(&l);
    PASS();
}

/* Catches: a list group turned off keeping its flows because its id is still in the config. */
TEST a_list_group_that_is_turned_off_drops_its_flows(void) {
    locked_app_t l;
    ASSERT(locked_app_up(&l));
    fake_rtnl_set_link_flags(l.kernel, 0x1 | 0x10);
    fake_ct_t *ctk = l.ctk;
    firc_app_set_running(l.app, true);

    firc_id_t sid = test_random_id();
    ASSERT_EQ(FIRC_OK, firc_app_add_group(l.app, list_group(sid, "lo", true)));
    uint32_t mark = rule_mark_installed(l.kernel);
    ASSERT(mark != 0);
    const uint8_t src[4] = {192, 168, 1, 10}, dst[4] = {198, 18, 0, 5}, ours[4] = {198, 18, 0, 6};
    ASSERT(wait_written_after(&l, 0));
    fake_ct_add(ctk, AF_INET, src, dst, ours, mark | FIRC_MARK_HANDLED);

    firc_group_t **fresh = calloc(1, sizeof(*fresh));
    fresh[0] = list_group(sid, "lo", false);
    uint64_t started = firc_app_nf_passes_for_test(l.app);
    ASSERT_EQ(FIRC_OK, firc_app_replace_groups(l.app, fresh, 1));
    ASSERT(wait_written_after(&l, started));

    ASSERTm("a group that routes nothing steers nothing", fake_ct_deleted(ctk, ours, 4));
    locked_app_down(&l);
    PASS();
}

/* Catches: a removed group's chunks and names left in the pool, keeping their DNAT rules for ever. */
TEST a_removed_group_is_forgotten_by_the_pool(void) {
    firc_fakeip_cfg_t c = {0};
    c.v4.base.len = 4; c.v4.base.b[0] = 198; c.v4.base.b[1] = 18; c.v4.pool_cidr = 15; c.v4.chunk_cidr = 24;
    c.v6.base.len = 16; c.v6.base.b[0] = 0xfd; c.v6.base.b[1] = 0x37; c.v6.pool_cidr = 48; c.v6.chunk_cidr = 64;
    c.max_names = 64; c.idle_secs = 86400; c.clamp_secs = 300;
    firc_fakeip_t *pool = NULL;
    ASSERT_EQ(FIRC_OK, firc_fakeip_new(&c, &pool));
    firc_config_t cfg;
    firc_config_init_defaults(&cfg);
    firc_app_deps_t deps = {.cfg = &cfg, .pool = pool};
    firc_app_t *app = firc_app_create(&deps);
    firc_group_t *g = make_group("g", false);
    char gid[FIRC_ID_STR_LEN];
    firc_id_format(g->id, gid);
    ASSERT_EQ(FIRC_OK, firc_app_add_group(app, g));

    firc_ip_t v4 = {{0}, 0};
    ASSERT_EQ(FIRC_OK, firc_fakeip_get(pool, "a.example.com", gid, 1000, &v4, NULL));
    int chunks = 0;
    firc_fakeip_walk_chunks(pool, gid, count_chunk, &chunks);
    ASSERT_EQ_FMT(2, chunks, "%d");

    firc_app_remove_group_by_index(app, 0);
    chunks = 0;
    firc_fakeip_walk_chunks(pool, gid, count_chunk, &chunks);
    ASSERT_EQ_FMTm("the group's chunks are no longer its", 0, chunks, "%d");

    firc_app_destroy(app);
    firc_config_clear(&cfg);
    firc_fakeip_free(pool);
    PASS();
}

/* Catches: an A answer held until the deadline for a v6 change it does not carry. */
TEST a_held_answer_waits_only_for_the_families_it_carries(void) {
    firc_fakeip_cfg_t c = {0};
    c.v4.base.len = 4; c.v4.base.b[0] = 198; c.v4.base.b[1] = 18; c.v4.pool_cidr = 15; c.v4.chunk_cidr = 24;
    c.v6.base.len = 16; c.v6.base.b[0] = 0xfd; c.v6.base.b[1] = 0x37; c.v6.pool_cidr = 48; c.v6.chunk_cidr = 64;
    c.max_names = 64; c.idle_secs = 86400; c.clamp_secs = 300;
    firc_fakeip_t *pool = NULL;
    ASSERT_EQ(FIRC_OK, firc_fakeip_new(&c, &pool));
    firc_config_t cfg;
    firc_config_init_defaults(&cfg);
    firc_app_deps_t deps = {.cfg = &cfg, .pool = pool};
    firc_app_t *app = firc_app_create(&deps);

    firc_ip_t v4 = {{0}, 0};
    firc_ip_t v6 = {{0}, 0};
    ASSERT_EQ(FIRC_OK, firc_fakeip_get(pool, "a.example.com", "g1", 1000, &v4, &v6));
    const firc_ip_t real4 = {{93, 184, 216, 34}, 4};
    ASSERT_EQ(FIRC_OK, firc_fakeip_set_reals(pool, "a.example.com", "g1", TNOW, &real4, 1, NULL));
    firc_fakeip_snapshot_t *s = firc_fakeip_snapshot_take(pool);
    firc_app_pass_committed(app, firc_fakeip_snapshot_gen(s));
    firc_fakeip_snapshot_free(s);
    const firc_ip_t real6 = {{0x26, 0x06, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1}, 16};
    ASSERT_EQ(FIRC_OK, firc_fakeip_set_reals(pool, "a.example.com", "g1", TNOW, &real6, 1, NULL));

    static const uint8_t name[] = {1, 'a', 7, 'e', 'x', 'a', 'm', 'p', 'l', 'e', 3, 'c', 'o', 'm', 0};
    firc_dns_msg_t m = {0};
    firc_dns_question_t q = {0};
    memcpy(q.name, name, sizeof(name));
    q.name_len = sizeof(name);
    q.qtype = FIRC_DNS_TYPE_A;
    m.questions = &q;
    m.n_questions = 1;
    firc_dns_rr_t rr = {0};
    memcpy(rr.name, name, sizeof(name));
    rr.name_len = sizeof(name);
    rr.rtype = FIRC_DNS_TYPE_A;
    m.answers = &rr;
    m.n_answers = 1;
    rr.rdata = v4.b;
    rr.rdata_len = 4;
    ASSERTm("the v4 pair is in; the v6 one is not its business", firc_app_answer_ready(app, &m));
    rr.rtype = FIRC_DNS_TYPE_AAAA;
    rr.rdata = v6.b;
    rr.rdata_len = 16;
    ASSERT_FALSEm("an AAAA answer does wait for the v6 pair", firc_app_answer_ready(app, &m));

    firc_app_destroy(app);
    firc_config_clear(&cfg);
    firc_fakeip_free(pool);
    PASS();
}

typedef struct {
    int fd;
    uint16_t port;
    uint16_t tcp_port;
    _Atomic int received;
    _Atomic int stop;
    _Atomic int delay_ms;
    _Atomic int shape;
    pthread_t th;
} resolver_stub_t;

static void *resolver_stub_serve(void *arg) {
    resolver_stub_t *s = arg;
    uint8_t q[512], a[700];
    while (!atomic_load(&s->stop)) {
        struct sockaddr_storage from;
        socklen_t fl = sizeof(from);
        ssize_t n = recvfrom(s->fd, q, sizeof(q), 0, (struct sockaddr *)&from, &fl);
        if (n < 12 || atomic_load(&s->stop)) { continue; }
        atomic_fetch_add(&s->received, 1);
        if (atomic_load(&s->delay_ms) > 0) { sleep_ms(atomic_load(&s->delay_ms)); }
        size_t qd_end = 12;
        while (qd_end < (size_t)n && q[qd_end] != 0) { qd_end += 1u + q[qd_end]; }
        qd_end += 5;
        if (qd_end > (size_t)n) { continue; }
        memcpy(a, q, qd_end);
        a[2] = 0x81; a[3] = 0x80;
        a[6] = 0; a[7] = 1; a[8] = 0; a[9] = 0; a[10] = 0; a[11] = 0;
        static const uint8_t rr[] = {0xc0, 0x0c, 0, FIRC_DNS_TYPE_A, 0, 1, 0, 0, 0x01, 0x2c, 0, 4, 93, 184, 216, 34};
        static const uint8_t stray[] = {5, 'o', 't', 'h', 'e', 'r', 7, 'e', 'x', 'a', 'm', 'p', 'l', 'e', 0,
                                        0, FIRC_DNS_TYPE_A, 0, 1, 0, 0, 0x01, 0x2c, 0, 4, 6, 6, 6, 6,
                                        0xc0, 0x0c, 0, FIRC_DNS_TYPE_A, 0, 1, 0, 0, 0x01, 0x2c, 0, 4, 93, 184, 216, 34};
        static const uint8_t chain[] = {4, 'e', 'd', 'g', 'e', 7, 'e', 'x', 'a', 'm', 'p', 'l', 'e', 0,
                                        0, FIRC_DNS_TYPE_A, 0, 1, 0, 0, 0x01, 0x2c, 0, 4, 1, 2, 3, 4,
                                        3, 'c', 'd', 'n', 7, 'E', 'x', 'a', 'm', 'p', 'l', 'e', 0,
                                        0, FIRC_DNS_TYPE_CNAME, 0, 1, 0, 0, 0x01, 0x2c, 0, 14,
                                        4, 'e', 'd', 'g', 'e', 7, 'e', 'x', 'a', 'm', 'p', 'l', 'e', 0,
                                        0xc0, 0x0c, 0, FIRC_DNS_TYPE_CNAME, 0, 1, 0, 0, 0x01, 0x2c, 0, 13,
                                        3, 'c', 'd', 'n', 7, 'e', 'x', 'a', 'm', 'p', 'l', 'e', 0};
        int shape = atomic_load(&s->shape);
        const uint8_t *body = shape == 1 ? stray : shape == 2 ? chain : rr;
        size_t blen = shape == 1 ? sizeof stray : shape == 2 ? sizeof chain : sizeof rr;
        if (shape != 0) { a[7] = (uint8_t)(shape == 2 ? 3 : 2); }
        if (shape == 3) {
            a[2] |= 0x02;
            a[7] = 0;
            blen = 0;
        }
        memcpy(a + qd_end, body, blen);
        sendto(s->fd, a, qd_end + blen, 0, (struct sockaddr *)&from, fl);
    }
    return NULL;
}

static bool resolver_stub_start(resolver_stub_t *s) {
    memset(s, 0, sizeof(*s));
    s->fd = socket(AF_INET, SOCK_DGRAM, 0);
    if (s->fd < 0) { return false; }
    struct timeval tv = {.tv_sec = 0, .tv_usec = 100000};
    setsockopt(s->fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    struct sockaddr_in sa = {.sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK)};
    socklen_t sl = sizeof(sa);
    if (bind(s->fd, (struct sockaddr *)&sa, sizeof(sa)) != 0 ||
        getsockname(s->fd, (struct sockaddr *)&sa, &sl) != 0 ||
        pthread_create(&s->th, NULL, resolver_stub_serve, s) != 0) {
        close(s->fd);
        return false;
    }
    s->port = ntohs(sa.sin_port);
    return true;
}

static void resolver_stub_stop(resolver_stub_t *s) {
    atomic_store(&s->stop, 1);
    pthread_join(s->th, NULL);
    close(s->fd);
}

static uint16_t free_port(void) {
    for (int attempt = 0; attempt < 16; attempt++) {
        int tcp = socket(AF_INET, SOCK_STREAM, 0);
        int udp = socket(AF_INET, SOCK_DGRAM, 0);
        struct sockaddr_in sa = {.sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK)};
        socklen_t sl = sizeof(sa);
        uint16_t port = 0;
        if (tcp >= 0 && udp >= 0 && bind(tcp, (struct sockaddr *)&sa, sizeof(sa)) == 0 &&
            getsockname(tcp, (struct sockaddr *)&sa, &sl) == 0) {
            if (bind(udp, (struct sockaddr *)&sa, sizeof(sa)) == 0) { port = ntohs(sa.sin_port); }
        }
        if (tcp >= 0) { close(tcp); }
        if (udp >= 0) { close(udp); }
        if (port != 0) { return port; }
    }
    return 0;
}

typedef struct {
    firc_app_t *app;
    firc_dns_pipeline_t *pipeline;
} app_dns_t;

static firc_dns_verdict_t app_on_response(firc_dns_msg_t *msg, const firc_ip_t *client, const char *network,
                                          firc_dns_resolver_t resolver, bool answered, void *ud) {
    (void)network;
    app_dns_t *d = ud;
    bool changed = false;
    firc_dns_verdict_t v =
        firc_dns_pipeline_handle_message_from(d->pipeline, msg, (int64_t)time(NULL), client, resolver, answered, &changed);
    if (changed) { firc_app_pool_changed(d->app); }
    return v;
}

static int unmarked_set_mark(void *ud, int fd, uint32_t mark) {
    (void)ud;
    (void)fd;
    (void)mark;
    return 0;
}

static _Atomic uint32_t g_stub_dst4;
static _Atomic int g_stub_dst_port;

static int connect_to_stub(void *ud, int fd, const struct sockaddr *sa, socklen_t len) {
    if (sa->sa_family == AF_INET && len >= (socklen_t)sizeof(struct sockaddr_in)) {
        const struct sockaddr_in *in = (const struct sockaddr_in *)(const void *)sa;
        atomic_store(&g_stub_dst4, ntohl(in->sin_addr.s_addr));
        atomic_store(&g_stub_dst_port, ntohs(in->sin_port));
    }
    const resolver_stub_t *s = ud;
    int type = 0;
    socklen_t tl = sizeof(type);
    bool stream = getsockopt(fd, SOL_SOCKET, SO_TYPE, &type, &tl) == 0 && type == SOCK_STREAM;
    struct sockaddr_in to = {.sin_family = AF_INET, .sin_port = htons(stream && s->tcp_port != 0 ? s->tcp_port : s->port),
                             .sin_addr.s_addr = htonl(INADDR_LOOPBACK)};
    return connect(fd, (const struct sockaddr *)&to, sizeof(to));
}

static bool ask_a_fake(uint16_t port, uint16_t id, firc_ip_t *fake) {
    int c = socket(AF_INET, SOCK_DGRAM, 0);
    if (c < 0) { return false; }
    struct timeval tv = {.tv_sec = 4, .tv_usec = 0};
    setsockopt(c, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    struct sockaddr_in pa = {.sin_family = AF_INET, .sin_port = htons(port),
                             .sin_addr.s_addr = htonl(INADDR_LOOPBACK)};
    uint8_t q[64] = {(uint8_t)(id >> 8), (uint8_t)id, 0x01, 0, 0, 1, 0, 0, 0, 0, 0, 0};
    static const uint8_t name[] = {1, 'a', 7, 'e', 'x', 'a', 'm', 'p', 'l', 'e', 3, 'c', 'o', 'm', 0,
                                   0, FIRC_DNS_TYPE_A, 0, 1};
    memcpy(q + 12, name, sizeof(name));
    size_t qlen = 12 + sizeof(name);
    uint8_t r[1024];
    ssize_t n = -1;
    if (sendto(c, q, qlen, 0, (struct sockaddr *)&pa, sizeof(pa)) == (ssize_t)qlen) {
        n = recv(c, r, sizeof(r), 0);
    }
    close(c);
    if (n <= 0) { return false; }
    firc_dns_msg_t *msg = NULL;
    if (firc_dns_msg_parse(r, (size_t)n, &msg) != FIRC_OK) { return false; }
    bool got = false;
    for (size_t i = 0; i < msg->n_answers; i++) {
        if (msg->answers[i].rtype == FIRC_DNS_TYPE_A && msg->answers[i].rdata_len == 4) {
            memcpy(fake->b, msg->answers[i].rdata, 4);
            fake->len = 4;
            got = true;
        }
    }
    firc_dns_msg_free(msg);
    return got;
}

typedef struct {
    locked_app_t *l;
    firc_loop_t *loop;
    uint16_t port;
    firc_ip_t first, second;
    bool got_first, got_second;
    long second_ms;
    uint64_t passes_before, passes_after;
} cached_run_t;

static void *cached_run_client(void *ud) {
    cached_run_t *r = ud;
    r->got_first = ask_a_fake(r->port, 0x7101, &r->first);
    sleep_ms(100);
    r->passes_before = firc_app_nf_passes_for_test(r->l->app);
    struct timespec t0, t1;
    clock_gettime(CLOCK_MONOTONIC, &t0);
    r->got_second = ask_a_fake(r->port, 0x7102, &r->second);
    clock_gettime(CLOCK_MONOTONIC, &t1);
    r->second_ms = (t1.tv_sec - t0.tv_sec) * 1000L + (t1.tv_nsec - t0.tv_nsec) / 1000000L;
    sleep_ms(300);
    r->passes_after = firc_app_nf_passes_for_test(r->l->app);
    while (firc_loop_post(r->loop, stop_the_loop, NULL) != FIRC_OK) { sched_yield(); }
    return NULL;
}

/* Catches: a cache hit for a name whose fake address is already committed waiting for a pass anyway. */
TEST a_cached_answer_for_a_committed_address_is_not_held(void) {
    resolver_stub_t stub;
    ASSERT(resolver_stub_start(&stub));
    firc_loop_t *loop = NULL;
    ASSERT_EQ(FIRC_OK, firc_loop_create(&loop));
    app_dns_t ctx = {0};
    firc_dnsproxy_config_t pcfg;
    memset(&pcfg, 0, sizeof(pcfg));
    pcfg.listen_addr = "127.0.0.1";
    pcfg.listen_port = free_port();
    pcfg.upstream_addr = "127.0.0.1";
    pcfg.upstream_port = free_port();
    pcfg.timeout_ms = 3000;
    pcfg.max_concurrent = 16;
    pcfg.max_idle_conns = 2;
    pcfg.hold_ms = 5000;
    firc_dnsproxy_t *proxy = NULL;
    ASSERT_EQ(FIRC_OK, firc_dnsproxy_create(&pcfg, loop, app_on_response, &ctx, &proxy));
    firc_dnsproxy_sock_ops_t ops = firc_dnsproxy_sock_ops_real;
    ops.set_mark = unmarked_set_mark;
    ops.connect = connect_to_stub;
    ops.ud = &stub;
    firc_dnsproxy_set_sock_ops(proxy, &ops);
    firc_dnsproxy_set_cache(proxy, FIRC_ANSCACHE_ENTRIES, FIRC_ANSCACHE_BYTES);

    g_app_proxy = proxy;
    locked_app_t l;
    ASSERT(locked_app_up_with_loop(&l, loop));
    ctx.app = l.app;
    ctx.pipeline = l.pipeline;
    firc_dns_pipeline_set_pool(l.pipeline, l.pool, 300);
    firc_dnsproxy_set_router(proxy, firc_resolve_router_decide, l.router);
    fake_rtnl_set_link_flags(l.kernel, 0x1 | 0x10);
    firc_app_set_running(l.app, true);

    firc_group_t *g = make_group("media", true);
    firc_strset(&g->iface, "lo");
    firc_strset(&g->resolve.server, "192.0.2.53:53");
    firc_rule_t *rule = make_rule();
    firc_strset(&rule->rule, "a.example.com");
    firc_group_add_rule(g, rule);
    ASSERT_EQ(FIRC_OK, firc_app_add_group(l.app, g));
    ASSERT(wait_written_after(&l, 0));
    ASSERT_EQ(FIRC_OK, firc_dnsproxy_start(proxy));

    uint64_t since = journal_mark();
    cached_run_t run = {.l = &l, .loop = loop, .port = pcfg.listen_port};
    pthread_t th;
    ASSERT_EQ(0, pthread_create(&th, NULL, cached_run_client, &run));
    int guard = 0;
    ASSERT_EQ(FIRC_OK, firc_loop_add_timer(loop, 15000, 0, stop_the_loop, loop, &guard));
    ASSERT_EQ(FIRC_OK, firc_loop_run(loop));
    pthread_join(th, NULL);

    ASSERTm("the first answer came once its pass landed", run.got_first);
    ASSERTm("the second answer came", run.got_second);
    ASSERT_EQ_FMTm("with the same fake address", 0, memcmp(run.first.b, run.second.b, 4), "%d");
    ASSERT_EQ_FMT(198, (int)run.first.b[0], "%d");
    ASSERT_LTm("the second answer was not held for a pass", run.second_ms, 1000L);
    ASSERT_EQ_FMTm("no pass was asked for the second answer", run.passes_before, run.passes_after, "%" PRIu64);
    ASSERT_EQ_FMT((size_t)0, firc_dnsproxy_held(proxy), "%zu");
    ASSERT_EQ_FMTm("the group's resolver was asked once", 1, atomic_load(&stub.received), "%d");

    size_t n = journal(since);
    int group = 0, cache = 0;
    for (size_t i = 0; i < n; i++) {
        if (g_events[i].kind != FIRC_EVENT_DNS || strcmp(g_events[i].u.dns.name, "a.example.com") != 0) { continue; }
        if (g_events[i].u.dns.resolver == FIRC_DNS_RESOLVER_GROUP) { group++; }
        if (g_events[i].u.dns.resolver == FIRC_DNS_RESOLVER_CACHE) { cache++; }
    }
    ASSERT_EQ_FMTm("the first answer was the group's", 1, group, "%d");
    ASSERT_EQ_FMTm("the second came from the cache", 1, cache, "%d");

    locked_app_down(&l);
    firc_dnsproxy_destroy(proxy);
    firc_loop_destroy(loop);
    resolver_stub_stop(&stub);
    PASS();
}

/* Catches: an off-by-one freeing the groups a failed replace did not add (double free or leak). */
TEST replace_groups_frees_what_it_could_not_add(void) {
    firc_config_t cfg;
    firc_config_init_defaults(&cfg);
    firc_app_deps_t deps = {.cfg = &cfg};
    firc_app_t *app = firc_app_create(&deps);

    firc_group_t **fresh = calloc(3, sizeof(*fresh));
    fresh[0] = make_group("x", false);
    fresh[1] = make_group("y", false);
    fresh[1]->id = fresh[0]->id;
    fresh[2] = make_group("z", false);
    ASSERT_EQ(FIRC_ERR_EXIST, firc_app_replace_groups(app, fresh, 3));
    ASSERT_EQ_FMTm("the group before the failure stays", 1u,
                   (unsigned)firc_app_user_group_count(app), "%u");
    ASSERT_STR_EQ("x", firc_ruleset_group(firc_app_user_group_at(app, 0))->name);

    firc_app_destroy(app);
    firc_config_clear(&cfg);
    PASS();
}

TEST remove_by_id_and_by_index(void) {
    firc_config_t cfg;
    firc_config_init_defaults(&cfg);
    firc_app_deps_t deps = {.cfg = &cfg};
    firc_app_t *app = firc_app_create(&deps);

    firc_app_add_group(app, make_group("a", false));
    firc_app_add_group(app, make_group("b", false));
    firc_app_add_group(app, make_group("c", false));
    firc_id_t b_id = firc_ruleset_group(firc_app_user_group_at(app, 1))->id;

    ASSERT(firc_app_remove_group_by_id(app, b_id));
    ASSERT_EQ(2u, firc_app_user_group_count(app));
    ASSERT_STR_EQ("a", firc_ruleset_group(firc_app_user_group_at(app, 0))->name);
    ASSERT_STR_EQ("c", firc_ruleset_group(firc_app_user_group_at(app, 1))->name);
    ASSERT_EQ(2u, cfg.n_groups);

    firc_id_t ghost = test_random_id();
    ASSERT(!firc_app_remove_group_by_id(app, ghost));

    firc_app_remove_group_by_index(app, 0);
    ASSERT_EQ(1u, firc_app_user_group_count(app));
    ASSERT_STR_EQ("c", firc_ruleset_group(firc_app_user_group_at(app, 0))->name);

    firc_app_destroy(app);
    firc_config_clear(&cfg);
    PASS();
}

/* Catches: the loopback listed, or a name listed once per address it holds. */
TEST the_list_never_holds_the_loopback(void) {
    firc_iface_info_t *ifaces = NULL;
    size_t n = 0;
    ASSERT_EQ(FIRC_OK, firc_app_list_interfaces(NULL, NULL, &ifaces, &n));
    for (size_t i = 0; i < n; i++) {
        ASSERT(strcmp(ifaces[i].id, "lo") != 0);
        for (size_t j = i + 1; j < n; j++) {
            ASSERT(strcmp(ifaces[i].id, ifaces[j].id) != 0);
        }
    }
    free(ifaces);
    PASS();
}

/* Catches: settings written to groups.yaml or groups to firc.conf, so a rule edit can touch settings. */
TEST save_config_round_trips(void) {
    firc_config_t cfg;
    firc_config_init_defaults(&cfg);
    firc_app_deps_t deps = {.cfg = &cfg};
    firc_app_t *app = firc_app_create(&deps);
    firc_app_add_group(app, make_group("saved-group", false));

    char dir[] = "/tmp/firc_app_test_config_XXXXXX";
    ASSERT(tmpdirs_make(dir) != NULL);
    char conf[256], groups[256];
    snprintf(conf, sizeof(conf), "%s/firc.conf", dir);
    snprintf(groups, sizeof(groups), "%s/groups.yaml", dir);

    ASSERT_EQ(FIRC_OK, firc_app_save_config(app, conf));

    firc_config_t reloaded;
    firc_config_init_defaults(&reloaded);
    ASSERT_EQ_FMTm("the settings file exists and loads", FIRC_OK,
                   firc_config_load_file(&reloaded, conf), "%d");
    ASSERT_EQ_FMTm("and carries no groups", 0u, (unsigned)reloaded.n_groups, "%u");
    ASSERT_EQ_FMTm("the groups are next door", FIRC_OK,
                   firc_config_load_file(&reloaded, groups), "%d");
    ASSERT_EQ(1u, reloaded.n_groups);
    ASSERT_STR_EQ("saved-group", reloaded.groups[0]->name);

    ASSERT_EQ(0, unlink(conf));
    firc_app_add_group(app, make_group("second-group", false));
    ASSERT_EQ(FIRC_OK, firc_app_save_groups(app, conf));
    ASSERT_EQ_FMTm("the settings file was not rewritten", -1, access(conf, F_OK), "%d");

    firc_config_t after;
    firc_config_init_defaults(&after);
    ASSERT_EQ(FIRC_OK, firc_config_load_file(&after, groups));
    ASSERT_EQ_FMTm("and both groups are in the groups file", 2u, (unsigned)after.n_groups, "%u");

    firc_config_clear(&after);
    firc_config_clear(&reloaded);
    firc_app_destroy(app);
    firc_config_clear(&cfg);
    PASS();
}

/* Catches: a forced pass without a committer writing on the caller's thread, or claiming it ran. */
TEST force_commit_without_a_committer_is_refused(void) {
    firc_config_t cfg;
    firc_config_init_defaults(&cfg);
    firc_app_deps_t deps = {.cfg = &cfg};
    firc_app_t *app = firc_app_create(&deps);

    ASSERT_EQ(FIRC_ERR_STATE, firc_app_force_commit_iptables(app));

    firc_app_destroy(app);
    firc_config_clear(&cfg);
    PASS();
}

/* Catches: a group add that does not republish routes, or a mark given to a group not running. */
TEST the_app_publishes_a_route_per_group(void) {
    firc_config_t cfg;
    firc_config_init_defaults(&cfg);
    firc_resolve_router_t *router = firc_resolve_router_new(NULL);
    firc_app_deps_t deps = {.cfg = &cfg, .router = router};
    firc_app_t *app = firc_app_create(&deps);

    firc_group_t *g = make_group("own", true);
    firc_strset(&g->resolve.server, "9.9.9.9");
    firc_id_t gid = g->id;
    firc_group_t *h = make_group("off", true);
    h->resolve.tunnel = false;
    firc_id_t hid = h->id;
    ASSERT_EQ(FIRC_OK, firc_app_add_group(app, g));
    ASSERT_EQ(FIRC_OK, firc_app_add_group(app, h));

    firc_resolve_route_t r;
    ASSERT(firc_resolve_router_route(router, gid, &r));
    ASSERT_EQ(FIRC_RESOLVE_SOURCE_GROUP, r.source);
    ASSERT_EQ((size_t)1, r.n_servers);
    ASSERT_EQ(0u, r.mark);
    ASSERT_STR_EQ("eth0", r.iface);
    ASSERT(firc_resolve_router_route(router, hid, &r));
    ASSERT_EQ(FIRC_RESOLVE_SOURCE_OFF, r.source);

    firc_app_destroy(app);
    firc_resolve_router_free(router);
    firc_config_clear(&cfg);
    PASS();
}

/* Catches: a firmware resolver inside the fake pool becoming a group's route instead of being dropped. */
TEST a_firmware_resolver_inside_the_pool_is_dropped(void) {
    firc_fakeip_cfg_t c = {0};
    c.v4.base.len = 4; c.v4.base.b[0] = 198; c.v4.base.b[1] = 18; c.v4.pool_cidr = 15; c.v4.chunk_cidr = 24;
    c.v6.base.len = 16; c.v6.base.b[0] = 0xfd; c.v6.base.b[1] = 0x37; c.v6.pool_cidr = 48; c.v6.chunk_cidr = 64;
    c.max_names = 64; c.idle_secs = 86400; c.clamp_secs = 300;
    firc_fakeip_t *pool = NULL;
    ASSERT_EQ(FIRC_OK, firc_fakeip_new(&c, &pool));

    firc_kn_iface_resolvers_t *items = calloc(1, sizeof(*items));
    ASSERT(items != NULL);
    snprintf(items[0].iface, sizeof(items[0].iface), "%s", "eth0");
    ASSERT_EQ(FIRC_RESOLVER_ADDR_OK, firc_resolver_addr_parse("198.18.0.1", &items[0].servers[0]));
    ASSERT_EQ(FIRC_RESOLVER_ADDR_OK, firc_resolver_addr_parse("9.9.9.9", &items[0].servers[1]));
    items[0].n = 2;
    firc_kn_resolver_map_t m = {.items = items, .n = 1};
    firc_kn_resolvers_t *resolvers = firc_kn_resolvers_start(NULL, 30, NULL, NULL);
    ASSERT(resolvers != NULL);
    firc_kn_resolvers_swap(resolvers, &m);

    firc_config_t cfg;
    firc_config_init_defaults(&cfg);
    firc_resolve_router_t *router = firc_resolve_router_new(NULL);
    firc_app_deps_t deps = {.cfg = &cfg, .router = router, .resolvers = resolvers, .pool = pool};
    firc_app_t *app = firc_app_create(&deps);

    firc_group_t *g = make_group("g", true);
    firc_id_t gid = g->id;
    ASSERT_EQ(FIRC_OK, firc_app_add_group(app, g));

    firc_resolve_route_t r;
    ASSERT(firc_resolve_router_route(router, gid, &r));
    ASSERT_EQ(FIRC_RESOLVE_SOURCE_FIRMWARE, r.source);
    ASSERT_EQ_FMTm("the pool address must not survive the filter", (size_t)1, r.n_servers, "%zu");
    ASSERT_EQ(9, r.servers[0].ip.b[0]);

    firc_app_destroy(app);
    firc_resolve_router_free(router);
    firc_kn_resolvers_stop(resolvers);
    firc_fakeip_free(pool);
    firc_config_clear(&cfg);
    PASS();
}

/* Catches: a route given the bare mark field without the handled bit, or a constant v6_route. */
TEST a_running_group_s_route_carries_its_real_mark_and_v6_route(void) {
    locked_app_t l;
    ASSERT(locked_app_up(&l));
    fake_rtnl_set_link_flags(l.kernel, 0x1 | 0x10);
    fake_rtnl_add_addr(l.kernel, AF_INET6, 1, RT_SCOPE_UNIVERSE, 0);
    firc_app_set_running(l.app, true);

    firc_group_t *up = firc_group_new();
    up->id = test_random_id();
    up->name = strdup("v6up");
    up->iface = strdup("lo");
    up->enable = true;
    firc_strset(&up->resolve.server, "[2620:fe::9]:53");
    firc_id_t up_id = up->id;
    ASSERT_EQ(FIRC_OK, firc_app_add_group(l.app, up));

    firc_ruleset_t *up_rs = firc_app_find_group_by_id(l.app, up_id);
    uint32_t up_field = firc_ruleset_mark_field(up_rs);
    ASSERTm("the group is in the kernel", up_field != 0);
    ASSERTm("lo answered up, so its route was added", firc_ruleset_has_iface_route(up_rs, AF_INET6));

    firc_resolve_route_t r;
    ASSERT(firc_resolve_router_route(l.router, up_id, &r));
    ASSERT_EQ_FMTm("mark must be field | HANDLED, not the bare field", up_field | FIRC_MARK_HANDLED, r.mark,
                   "%u");
    ASSERT_EQ_FMTm("an IPv6 route: the group's own IPv6 server must survive", (size_t)1, r.n_servers, "%zu");
    ASSERTm("and its names get IPv6 addresses", r.v6);

    fake_rtnl_clear_addrs(l.kernel);
    firc_group_t *v4 = firc_group_new();
    v4->id = test_random_id();
    v4->name = strdup("v4only");
    v4->iface = strdup("lo");
    v4->enable = true;
    firc_strset(&v4->resolve.server, "[2620:fe::9]:53");
    firc_id_t v4_id = v4->id;
    ASSERT_EQ(FIRC_OK, firc_app_add_group(l.app, v4));
    ASSERT_FALSEm("up, but no IPv6 on it: no v6 route", firc_ruleset_has_iface_route(firc_app_find_group_by_id(l.app, v4_id), AF_INET6));
    ASSERT(firc_resolve_router_route(l.router, v4_id, &r));
    ASSERT_FALSEm("its names get no IPv6 address", r.v6);
    ASSERT_EQ_FMTm("nor does its IPv6 resolver survive", (size_t)0, r.n_servers, "%zu");

    fake_rtnl_set_link_flags(l.kernel, 0);
    firc_group_t *down = firc_group_new();
    down->id = test_random_id();
    down->name = strdup("v6down");
    down->iface = strdup("lo");
    down->enable = true;
    firc_strset(&down->resolve.server, "[2620:fe::9]:53");
    firc_id_t down_id = down->id;
    ASSERT_EQ(FIRC_OK, firc_app_add_group(l.app, down));

    firc_ruleset_t *down_rs = firc_app_find_group_by_id(l.app, down_id);
    ASSERTm("still in the kernel: a down link is not an enable failure", firc_ruleset_mark_field(down_rs) != 0);
    ASSERT_FALSEm("the link is down, so no route was added", firc_ruleset_has_iface_route(down_rs, AF_INET6));

    ASSERT(firc_resolve_router_route(l.router, down_id, &r));
    ASSERT_EQ_FMTm("no IPv6 route: the group's own IPv6-only server must be dropped", (size_t)0, r.n_servers,
                   "%zu");

    locked_app_down(&l);
    PASS();
}

static size_t aaaa_answers_for(firc_dns_pipeline_t *pl, const char *label) {
    uint8_t b[128] = {0x42, 0x42, 0x81, 0x80, 0, 1, 0, 1, 0, 0, 0, 0};
    size_t p = 12, l = strlen(label);
    b[p++] = (uint8_t)l;
    memcpy(b + p, label, l);
    p += l;
    const uint8_t tail[] = {3, 'n', 'e', 't', 0, 0, 28, 0, 1, 0xc0, 12, 0, 28, 0, 1, 0, 0, 0, 60, 0, 16,
                            0x26, 0x06, 0x47, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1};
    memcpy(b + p, tail, sizeof(tail));
    p += sizeof(tail);
    firc_dns_msg_t *m = NULL;
    if (firc_dns_msg_parse(b, p, &m) != FIRC_OK) { return 99; }
    (void)firc_dns_pipeline_handle_message(pl, m, 1000, NULL, NULL);
    size_t n = m->n_answers;
    firc_dns_msg_free(m);
    return n;
}

/* Catches: a blackhole group (no interface, no v6 route) handed a fake AAAA instead of NODATA. */
TEST a_blackhole_group_answers_aaaa_with_nodata(void) {
    locked_app_t l;
    ASSERT(locked_app_up(&l));
    firc_dns_pipeline_set_pool(l.pipeline, l.pool, 300);
    firc_dns_pipeline_set_v6_fn(l.pipeline, firc_resolve_router_carries_v6, l.router);
    fake_rtnl_set_link_flags(l.kernel, 0x1 | 0x10);
    fake_rtnl_add_addr(l.kernel, AF_INET6, 1, RT_SCOPE_UNIVERSE, 0);
    firc_app_set_running(l.app, true);

    firc_group_t *bh = make_group("sink", true);
    firc_strset(&bh->iface, "blackhole");
    firc_group_add_rule(bh, edit_rule(FIRC_RULE_DOMAIN, "bh.net"));
    ASSERT_EQ(FIRC_OK, firc_app_add_group(l.app, bh));
    firc_group_t *dual = make_group("dual", true);
    firc_strset(&dual->iface, "lo");
    firc_group_add_rule(dual, edit_rule(FIRC_RULE_DOMAIN, "dual.net"));
    ASSERT_EQ(FIRC_OK, firc_app_add_group(l.app, dual));

    ASSERT_EQ_FMTm("the blackhole group: NODATA", (size_t)0, aaaa_answers_for(l.pipeline, "bh"), "%zu");
    ASSERT_EQ_FMTm("a group on a v6 interface, same run: the fake AAAA", (size_t)1,
                   aaaa_answers_for(l.pipeline, "dual"), "%zu");
    locked_app_down(&l);
    PASS();
}

static void set_desync_dev(firc_app_t *app, int n, const char *name, bool desync) {
    static const uint16_t none[FIRC_KTCP_DEVICES] = {0};
    char names[FIRC_KTCP_DEVICES][FIRC_KTCP_NAME_CAP] = {{0}};
    bool flags[FIRC_KTCP_DEVICES] = {false};
    snprintf(names[n], sizeof names[n], "%s", name);
    flags[n] = desync;
    firc_app_set_tunnels(app, none, (const char(*)[FIRC_KTCP_NAME_CAP])names, flags, k_no_v6);
}

static bool v6_rig_up(locked_app_t *l) {
    if (!locked_app_up(l)) { return false; }
    firc_dns_pipeline_set_pool(l->pipeline, l->pool, 300);
    firc_dns_pipeline_set_v6_fn(l->pipeline, firc_resolve_router_carries_v6, l->router);
    fake_rtnl_set_link_flags(l->kernel, 0x1 | 0x10);
    fake_rtnl_add_addr(l->kernel, AF_INET6, 1, RT_SCOPE_UNIVERSE, 0);
    firc_app_set_running(l->app, true);
    return true;
}

static firc_group_t *v6_group(const char *label, const char *iface) {
    firc_group_t *g = make_group(label, true);
    firc_strset(&g->iface, iface);
    char rule[64];
    snprintf(rule, sizeof rule, "%s.net", label);
    firc_group_add_rule(g, edit_rule(FIRC_RULE_DOMAIN, rule));
    return g;
}

TEST a_group_on_a_desync_tunnel_answers_aaaa_with_nodata(void) {
    locked_app_t l;
    ASSERT(v6_rig_up(&l));
    set_desync_dev(l.app, 3, "tunvless3", true);
    ASSERT_EQ(FIRC_OK, firc_app_add_group(l.app, v6_group("dual", "tunvless3")));
    ASSERT_EQ_FMT((size_t)0, aaaa_answers_for(l.pipeline, "dual"), "%zu");
    locked_app_down(&l);
    PASS();
}

TEST a_group_on_a_nodes_tunnel_keeps_its_aaaa(void) {
    locked_app_t l;
    ASSERT(v6_rig_up(&l));
    set_desync_dev(l.app, 3, "tunvless3", false);
    ASSERT_EQ(FIRC_OK, firc_app_add_group(l.app, v6_group("dual", "tunvless3")));
    ASSERT_EQ_FMT((size_t)1, aaaa_answers_for(l.pipeline, "dual"), "%zu");
    locked_app_down(&l);
    PASS();
}

TEST a_desync_flag_change_alone_republishes_the_route(void) {
    locked_app_t l;
    ASSERT(v6_rig_up(&l));
    set_desync_dev(l.app, 3, "tunvless3", false);
    ASSERT_EQ(FIRC_OK, firc_app_add_group(l.app, v6_group("dual", "tunvless3")));
    ASSERT_EQ_FMT((size_t)1, aaaa_answers_for(l.pipeline, "dual"), "%zu");
    set_desync_dev(l.app, 3, "tunvless3", true);
    ASSERT_EQ_FMT((size_t)0, aaaa_answers_for(l.pipeline, "dual"), "%zu");
    set_desync_dev(l.app, 3, "tunvless3", false);
    ASSERT_EQ_FMT((size_t)1, aaaa_answers_for(l.pipeline, "dual"), "%zu");
    locked_app_down(&l);
    PASS();
}

TEST a_checker_move_onto_a_desync_entry_drops_aaaa_and_back(void) {
    locked_app_t l;
    ASSERT(v6_rig_up(&l));
    static const uint16_t none[FIRC_KTCP_DEVICES] = {0};
    char names[FIRC_KTCP_DEVICES][FIRC_KTCP_NAME_CAP] = {{0}};
    bool flags[FIRC_KTCP_DEVICES] = {false};
    snprintf(names[2], sizeof names[2], "tunvless2");
    snprintf(names[3], sizeof names[3], "tunvless3");
    flags[3] = true;
    firc_app_set_tunnels(l.app, none, (const char(*)[FIRC_KTCP_NAME_CAP])names, flags, k_no_v6);
    firc_group_t *g = v6_group("dual", "tunvless2");
    static const char *const entries[] = {"tunvless2", "tunvless3"};
    firc_group_set_ifaces(g, entries, 2);
    firc_id_t gid = g->id;
    ASSERT_EQ(FIRC_OK, firc_app_add_group(l.app, g));
    ASSERT_EQ_FMT((size_t)1, aaaa_answers_for(l.pipeline, "dual"), "%zu");
    ASSERT_EQ(FIRC_OK, firc_app_move_group(l.app, gid, 1, false));
    ASSERT_EQ_FMT((size_t)0, aaaa_answers_for(l.pipeline, "dual"), "%zu");
    ASSERT_EQ(FIRC_OK, firc_app_move_group(l.app, gid, 0, false));
    ASSERT_EQ_FMT((size_t)1, aaaa_answers_for(l.pipeline, "dual"), "%zu");
    locked_app_down(&l);
    PASS();
}

TEST a_checker_move_onto_a_desync_entry_takes_the_doh_default_and_back(void) {
    firc_doh_t *doh = firc_doh_new(NULL);
    ASSERT(doh != NULL);
    g_app_doh = doh;
    locked_app_t l;
    ASSERT(v6_rig_up(&l));
    static const uint16_t none[FIRC_KTCP_DEVICES] = {0};
    char names[FIRC_KTCP_DEVICES][FIRC_KTCP_NAME_CAP] = {{0}};
    bool flags[FIRC_KTCP_DEVICES] = {false};
    snprintf(names[2], sizeof names[2], "tunvless2");
    snprintf(names[3], sizeof names[3], "tunvless3");
    flags[3] = true;
    firc_app_set_tunnels(l.app, none, (const char(*)[FIRC_KTCP_NAME_CAP])names, flags, k_no_v6);
    firc_group_t *g = v6_group("dual", "tunvless2");
    static const char *const entries[] = {"tunvless2", "tunvless3"};
    firc_group_set_ifaces(g, entries, 2);
    firc_id_t gid = g->id;
    ASSERT_EQ(FIRC_OK, firc_app_add_group(l.app, g));
    const firc_group_t *cur = firc_ruleset_group(firc_app_find_group_by_id(l.app, gid));
    firc_app_resolver_info_t info;
    firc_app_group_resolver(l.app, cur, &info);
    ASSERT_EQ(FIRC_RESOLVE_SOURCE_NONE, info.source);
    ASSERT_EQ_FMT((size_t)0, info.n_servers, "%zu");
    ASSERT_EQ(FIRC_OK, firc_app_move_group(l.app, gid, 1, false));
    firc_app_group_resolver(l.app, cur, &info);
    ASSERT_EQ(FIRC_RESOLVE_SOURCE_DESYNC_DEFAULT, info.source);
    ASSERT_EQ_FMT((size_t)2, info.n_servers, "%zu");
    ASSERT_STR_EQ("https://1.1.1.1/dns-query", info.urls[0]);
    ASSERT_STR_EQ("https://8.8.8.8/dns-query", info.urls[1]);
    ASSERT_EQ(FIRC_OK, firc_app_move_group(l.app, gid, 0, false));
    firc_app_group_resolver(l.app, cur, &info);
    ASSERT_EQ(FIRC_RESOLVE_SOURCE_NONE, info.source);
    ASSERT_EQ_FMT((size_t)0, info.n_servers, "%zu");
    locked_app_down(&l);
    firc_doh_free(doh);
    PASS();
}

TEST a_desync_group_with_its_own_server_keeps_it(void) {
    firc_doh_t *doh = firc_doh_new(NULL);
    ASSERT(doh != NULL);
    g_app_doh = doh;
    locked_app_t l;
    ASSERT(v6_rig_up(&l));
    set_desync_dev(l.app, 3, "tunvless3", true);
    firc_group_t *g = v6_group("dual", "tunvless3");
    firc_strset(&g->resolve.server, "9.9.9.9");
    firc_id_t gid = g->id;
    ASSERT_EQ(FIRC_OK, firc_app_add_group(l.app, g));
    firc_app_resolver_info_t info;
    firc_app_group_resolver(l.app, firc_ruleset_group(firc_app_find_group_by_id(l.app, gid)), &info);
    ASSERT_EQ(FIRC_RESOLVE_SOURCE_GROUP, info.source);
    ASSERT_EQ_FMT((size_t)1, info.n_servers, "%zu");
    ASSERT_FALSE(info.servers[0].doh);
    ASSERT_EQ(9, info.servers[0].ip.b[0]);
    locked_app_down(&l);
    firc_doh_free(doh);
    PASS();
}

TEST a_group_moved_onto_a_desync_tunnel_drops_aaaa(void) {
    locked_app_t l;
    ASSERT(v6_rig_up(&l));
    set_desync_dev(l.app, 3, "tunvless3", true);
    firc_group_t *g = v6_group("dual", "lo");
    firc_id_t gid = g->id;
    ASSERT_EQ(FIRC_OK, firc_app_add_group(l.app, g));
    ASSERT_EQ_FMT((size_t)1, aaaa_answers_for(l.pipeline, "dual"), "%zu");
    firc_group_t *to = v6_group("dual", "tunvless3");
    to->id = gid;
    ASSERT_EQ(FIRC_OK, firc_app_update_group(l.app, gid, to));
    ASSERT_EQ_FMT((size_t)0, aaaa_answers_for(l.pipeline, "dual"), "%zu");
    locked_app_down(&l);
    PASS();
}

TEST a_group_moved_off_a_desync_tunnel_gets_aaaa_back(void) {
    locked_app_t l;
    ASSERT(v6_rig_up(&l));
    set_desync_dev(l.app, 3, "tunvless3", true);
    firc_group_t *g = v6_group("dual", "tunvless3");
    firc_id_t gid = g->id;
    ASSERT_EQ(FIRC_OK, firc_app_add_group(l.app, g));
    ASSERT_EQ_FMT((size_t)0, aaaa_answers_for(l.pipeline, "dual"), "%zu");
    firc_group_t *to = v6_group("dual", "lo");
    to->id = gid;
    ASSERT_EQ(FIRC_OK, firc_app_update_group(l.app, gid, to));
    ASSERT_EQ_FMT((size_t)1, aaaa_answers_for(l.pipeline, "dual"), "%zu");
    locked_app_down(&l);
    PASS();
}

/* Catches: a neutral update republishing the route mid-update with mark 0, bumping its generation. */
TEST an_update_of_a_running_group_does_not_bounce_its_route(void) {
    locked_app_t l;
    ASSERT(locked_app_up(&l));
    fake_rtnl_set_link_flags(l.kernel, 0x1 | 0x10);
    firc_app_set_running(l.app, true);

    firc_group_t *g = firc_group_new();
    g->id = test_random_id();
    g->name = strdup("g");
    g->iface = strdup("lo");
    g->enable = true;
    firc_strset(&g->resolve.server, "9.9.9.9");
    firc_id_t gid = g->id;
    ASSERT_EQ(FIRC_OK, firc_app_add_group(l.app, g));

    firc_resolve_route_t before;
    ASSERT(firc_resolve_router_route(l.router, gid, &before));
    ASSERTm("usable before the update", firc_resolve_route_usable(&before));

    firc_group_t *built = firc_group_new();
    built->id = gid;
    built->name = strdup("g");
    built->iface = strdup("lo");
    built->enable = true;
    firc_strset(&built->resolve.server, "9.9.9.9");

    uint64_t since = journal_mark();
    ASSERT_EQ(FIRC_OK, firc_app_update_group(l.app, gid, built));

    firc_resolve_route_t after;
    ASSERT(firc_resolve_router_route(l.router, gid, &after));
    ASSERT_EQ_FMTm("the generation must not move: nothing about the route changed", (unsigned long long)before.gen,
                   (unsigned long long)after.gen, "%llu");
    ASSERT_FALSEm("no false 'not routed yet' state for this update",
                  journal_says(since, "uses the common upstream until"));
    ASSERT_FALSEm("nothing about the route changed, so nothing should be logged about it",
                  journal_says(since, "\"g\" resolves") || journal_says(since, "\"g\" uses"));

    locked_app_down(&l);
    PASS();
}

/* Catches: close and forget swapped, called for an unchanged group, or not called at all. */
TEST a_republish_closes_the_moved_groups_and_forgets_the_gone_ones(void) {
    locked_app_t l;
    g_app_proxy = PROXY_SENTINEL;
    ASSERT(locked_app_up(&l));
    fake_rtnl_set_link_flags(l.kernel, 0x1 | 0x10);
    firc_app_set_running(l.app, true);

    firc_id_t ids[3];
    const char *names[3] = {"g", "h", "k"};
    for (int i = 0; i < 3; i++) {
        firc_group_t *grp = firc_group_new();
        grp->id = test_random_id();
        grp->name = strdup(names[i]);
        grp->iface = strdup("lo");
        grp->enable = true;
        firc_strset(&grp->resolve.server, "9.9.9.9");
        ids[i] = grp->id;
        ASSERT_EQ(FIRC_OK, firc_app_add_group(l.app, grp));
    }
    firc_resolve_route_t before;
    ASSERT(firc_resolve_router_route(l.router, ids[1], &before));
    memset(&g_closed, 0, sizeof(g_closed));
    memset(&g_forgot, 0, sizeof(g_forgot));

    firc_group_t *built = firc_group_new();
    built->id = ids[1];
    built->name = strdup("h");
    built->iface = strdup("lo");
    built->enable = true;
    firc_strset(&built->resolve.server, "1.1.1.1");
    ASSERT_EQ(FIRC_OK, firc_app_update_group(l.app, ids[1], built));
    firc_resolve_route_t after;
    ASSERT(firc_resolve_router_route(l.router, ids[1], &after));
    ASSERTm("h's route really moved", before.gen != after.gen);
    ASSERT_EQm("h's pools were closed", (size_t)1, id_log_count(&g_closed, ids[1]));
    ASSERT_EQm("h still exists: not forgotten", (size_t)0, g_forgot.n);

    ASSERT(firc_app_remove_group_by_id(l.app, ids[2]));
    ASSERT_EQm("k's pools were closed", (size_t)1, id_log_count(&g_closed, ids[2]));
    ASSERT_EQm("k was forgotten", (size_t)1, id_log_count(&g_forgot, ids[2]));
    ASSERT_EQm("nothing else was forgotten", (size_t)1, g_forgot.n);
    ASSERT_EQm("nothing was called for g", (size_t)0, id_log_count(&g_closed, ids[0]));
    ASSERT_EQm("h once, k once", (size_t)2, g_closed.n);

    locked_app_down(&l);
    PASS();
}

static void chain_of(const locked_app_t *l, firc_id_t gid, char *out, size_t cap) {
    firc_ruleset_chain_name_for(l->cfg.app.netfilter.iptables.chain_prefix, gid, out, cap);
}

/* Whether some rule in the table's chain, in one family's fake, carries this text */
static bool chain_has_text_in(firc_fake_ipt_t *fake, const char *table, const char *chain,
                              const char *needle) {
    firc_ipt_rule_t *const *rules = NULL;
    size_t n = 0;
    bool found = false;
    if (firc_fake_ipt_get_rules(fake, table, chain, &rules, &n)) {
        for (size_t i = 0; i < n && !found; i++) {
            char *text = firc_ipt_rule_string(rules[i]);
            found = text != NULL && strstr(text, needle) != NULL;
            free(text);
        }
    }
    return found;
}

static bool jump_in_of(locked_app_t *l, firc_fake_ipt_t *fake, const char *table, const char *base,
                       firc_id_t gid) {
    char chain[64], want[80];
    chain_of(l, gid, chain, sizeof(chain));
    snprintf(want, sizeof(want), "-j %s", chain);
    return chain_has_text_in(fake, table, base, want);
}

/* How much of the group is in the v4 fake (three chains, three jumps), read under the netfilter lock. */
static int group_in_fake_of(locked_app_t *l, firc_fake_ipt_t *fake, firc_id_t gid) {
    char chain[64];
    chain_of(l, gid, chain, sizeof(chain));
    return (int)firc_fake_ipt_chain_exists(fake, "filter", chain) +
           (int)firc_fake_ipt_chain_exists(fake, "mangle", chain) +
           (int)firc_fake_ipt_chain_exists(fake, "nat", chain) +
           (int)jump_in_of(l, fake, "filter", "FORWARD", gid) +
           (int)jump_in_of(l, fake, "mangle", "FIRC_GROUPS", gid) +
           (int)jump_in_of(l, fake, "nat", "POSTROUTING", gid);
}

static int group_in_fake(locked_app_t *l, firc_id_t gid) { return group_in_fake_of(l, l->fake, gid); }

static int group_in_kernel(locked_app_t *l, firc_id_t gid) {
    firc_app_nf_enter(l->app);
    int n = group_in_fake(l, gid);
    firc_app_nf_leave(l->app);
    return n;
}

static bool group_fully_in(locked_app_t *l, firc_id_t gid) { return group_in_kernel(l, gid) == 6; }
static bool group_fully_out(locked_app_t *l, firc_id_t gid) { return group_in_kernel(l, gid) == 0; }

/* Catches: a guard outliving its group, the dispatch chain outliving the last group, one family only, or the barrier not first. */
TEST a_groups_guard_comes_and_goes_with_its_chains(void) {
    for (int full = 0; full < 2; full++) {
        locked_app_t l;
        ASSERT(locked_app_up_no_committer(&l));
        fake_rtnl_set_link_flags(l.kernel, 0x1 | 0x10);
        firc_group_t *g = firc_group_new();
        g->id = test_random_id();
        g->name = strdup("g");
        g->iface = strdup("lo");
        g->enable = true;
        firc_id_t gid = g->id;
        firc_group_t *h = firc_group_new();
        h->id = test_random_id();
        h->name = strdup("h");
        h->iface = strdup("lo");
        h->enable = true;
        firc_id_t hid = h->id;
        firc_app_set_running(l.app, true);
        ASSERT_EQ(FIRC_OK, firc_app_add_group(l.app, g));
        ASSERT_EQ(FIRC_OK, firc_app_add_group(l.app, h));
        ASSERT_EQ(FIRC_OK, firc_app_rebuild_netfilter_kind(l.app, NULL, full != 0));
        firc_fake_ipt_t *fakes[] = {l.fake, l.fake6};
        for (size_t i = 0; i < 2; i++) {
            firc_ipt_rule_t *const *rules = NULL;
            size_t n = 0;
            ASSERT(firc_fake_ipt_get_rules(fakes[i], "filter", "FIRC_EGRESS", &rules, &n));
            ASSERT_EQ_FMT((size_t)3, n, "%zu");
            ASSERT(firc_fake_ipt_get_rules(fakes[i], "filter", "FORWARD", &rules, &n) && n > 1);
            ASSERT_STR_EQ("FIRC_POOLREJECT", rules[0]->parts[1]);
            ASSERT_STR_EQ("FIRC_EGRESS", rules[1]->parts[1]);
        }
        ASSERT(firc_app_remove_group_by_id(l.app, gid));
        ASSERT_EQ(FIRC_OK, firc_app_rebuild_netfilter_kind(l.app, NULL, full != 0));
        for (size_t i = 0; i < 2; i++) {
            firc_ipt_rule_t *const *rules = NULL;
            size_t n = 0;
            ASSERT(firc_fake_ipt_get_rules(fakes[i], "filter", "FIRC_EGRESS", &rules, &n));
            ASSERT_EQ_FMT((size_t)2, n, "%zu");
        }
        ASSERT(firc_app_remove_group_by_id(l.app, hid));
        ASSERT_EQ(FIRC_OK, firc_app_rebuild_netfilter_kind(l.app, NULL, full != 0));
        for (size_t i = 0; i < 2; i++) {
            ASSERT_FALSE(firc_fake_ipt_chain_exists(fakes[i], "filter", "FIRC_EGRESS"));
            ASSERT_FALSE(chain_has_text_in(fakes[i], "filter", "FORWARD", "-j FIRC_EGRESS"));
        }
        locked_app_down(&l);
    }
    PASS();
}

static const firc_group_snapshot_t *view_owner(locked_app_t *l, const char *name) {
    const firc_ruleset_snapshot_t *snap = firc_dns_pipeline_snapshot(l->pipeline);
    return snap != NULL ? firc_ruleset_snapshot_owner(snap, name, NULL, NULL, NULL, NULL, NULL) : NULL;
}

static size_t log_len(locked_app_t *l) {
    firc_app_nf_enter(l->app);
    const char *log = firc_fake_ipt_writes_log(l->fake);
    size_t n = log != NULL ? strlen(log) : 0;
    firc_app_nf_leave(l->app);
    return n;
}

static bool every_write_since_has(locked_app_t *l, size_t from, const char *table, const char *needle) {
    char head[16];
    snprintf(head, sizeof(head), "*%s\n", table);
    firc_app_nf_enter(l->app);
    const char *log = firc_fake_ipt_writes_log(l->fake);
    bool all = true;
    for (const char *at = log != NULL && strlen(log) > from ? log + from : ""; (at = strstr(at, head)) != NULL;) {
        const char *end = strstr(at, "COMMIT\n");
        size_t len = end != NULL ? (size_t)(end - at) : strlen(at);
        char *one = strndup(at, len);
        all = all && one != NULL && strstr(one, needle) != NULL;
        free(one);
        at += len;
    }
    firc_app_nf_leave(l->app);
    return all;
}

/* Catches: the loop writing an update itself, or a pass that lost a race to the firmware not retried. */
TEST an_update_that_lost_one_race_comes_back(void) {
    locked_app_t l;
    ASSERT(locked_app_up(&l));
    fake_rtnl_set_link_flags(l.kernel, 0x1 | 0x10);
    firc_app_set_running(l.app, true);
    firc_id_t gid = {{1, 1, 1, 1}};
    uint64_t started = firc_app_nf_passes_for_test(l.app);
    ASSERT_EQ(FIRC_OK, firc_app_add_group(l.app, activation_group(1, "old.example", NULL, NULL)));
    ASSERT(wait_written_after(&l, started));
    ASSERTm("fixture: the group is in the kernel", group_fully_in(&l, gid));

    firc_app_nf_enter(l.app);
    firc_fake_ipt_reset(l.fake);
    firc_fake_ipt_fail_at_commit(l.fake, 2, FIRC_ERR_IO);
    started = firc_app_nf_passes_for_test(l.app);
    firc_err_t err = firc_app_update_group(l.app, gid, activation_group(1, "newer.example", NULL, NULL));
    bool loop_wrote = !firc_fake_ipt_failure_armed(l.fake);
    firc_app_nf_leave(l.app);
    ASSERT_EQ(FIRC_OK, firc_app_force_commit_iptables(l.app));

    ASSERT_EQ(FIRC_OK, err);
    ASSERT_FALSEm("the loop wrote no iptables", loop_wrote);
    ASSERTm("the edit is in the DNS view", view_owner(&l, "newer.example") != NULL);
    ASSERT_EQ(NULL, view_owner(&l, "old.example"));
    ASSERT(wait_written_after(&l, started));
    ASSERT_FALSEm("the race happened: a pass lost at the second COMMIT", firc_fake_ipt_failure_armed(l.fake));
    ASSERTm("and the retry put the whole group back", group_fully_in(&l, gid));
    locked_app_down(&l);
    PASS();
}

/* Catches: an update whose refused write stops before the move, so its old names stay owned. */
TEST an_update_whose_write_was_refused_keeps_nothing_old(void) {
    locked_app_t l;
    ASSERT(locked_app_up(&l));
    fake_rtnl_set_link_flags(l.kernel, 0x1 | 0x10);
    firc_app_set_running(l.app, true);
    firc_id_t gid = {{1, 1, 1, 1}};
    uint64_t started = firc_app_nf_passes_for_test(l.app);
    ASSERT_EQ(FIRC_OK, firc_app_add_group(l.app, activation_group(1, "2ip.example", NULL, NULL)));
    ASSERT(wait_written_after(&l, started));

    firc_app_nf_enter(l.app);
    firc_fake_ipt_reset(l.fake);
    firc_fake_ipt_fail_next_write(l.fake, FIRC_ERR_IO);
    started = firc_app_nf_passes_for_test(l.app);
    firc_err_t err = firc_app_update_group(l.app, gid, activation_group(1, "other.example", NULL, NULL));
    firc_app_nf_leave(l.app);
    ASSERT_EQ(FIRC_OK, firc_app_force_commit_iptables(l.app));

    ASSERT_EQ(FIRC_OK, err);
    ASSERT_EQm("the old rule left the DNS view", NULL, view_owner(&l, "2ip.example"));
    ASSERTm("the new one is in it", view_owner(&l, "other.example") != NULL);
    ASSERT(wait_written_after(&l, started));
    ASSERT_FALSEm("the refusal fired", firc_fake_ipt_failure_armed(l.fake));
    ASSERT(group_fully_in(&l, gid));
    locked_app_down(&l);
    PASS();
}

/* Catches: a Save that lost a race to the firmware failing, or dropping groups from config or view. */
TEST a_save_that_lost_one_race_drops_nothing(void) {
    locked_app_t l;
    ASSERT(locked_app_up(&l));
    fake_rtnl_set_link_flags(l.kernel, 0x1 | 0x10);
    firc_app_set_running(l.app, true);
    static const char *names[] = {"one.example", "two.example", "gc.apple.example"};
    uint64_t started = firc_app_nf_passes_for_test(l.app);
    for (uint8_t t = 1; t <= 3; t++) {
        ASSERT_EQ(FIRC_OK, firc_app_add_group(l.app, activation_group(t, names[t - 1], NULL, NULL)));
    }
    ASSERT(wait_written_after(&l, started));
    firc_ruleset_t *rs2 = firc_app_find_group_by_id(l.app, (firc_id_t){{2, 2, 2, 2}});
    char mark[64];
    snprintf(mark, sizeof(mark), "--mark 0x%x/0x%x", firc_ruleset_mark_field(rs2), FIRC_MARK_GROUP_MASK);

    firc_group_t **arr = calloc(3, sizeof(*arr));
    ASSERT(arr != NULL);
    for (uint8_t t = 1; t <= 3; t++) { arr[t - 1] = activation_group(t, names[t - 1], NULL, NULL); }
    size_t calls = firc_fake_ipt_attempts(l.fake);
    firc_app_nf_enter(l.app);
    uint64_t saved = firc_app_nf_passes_for_test(l.app);
    firc_fake_ipt_reset(l.fake);
    firc_fake_ipt_refuse_rules_containing(l.fake, mark);
    firc_err_t err = firc_app_replace_groups(l.app, arr, 3);
    firc_app_nf_leave(l.app);
    ASSERT_EQ(FIRC_OK, firc_app_force_commit_iptables(l.app));

    ASSERT_EQ(FIRC_OK, err);
    ASSERT_EQ_FMT((size_t)3, firc_app_user_group_count(l.app), "%zu");
    for (size_t i = 0; i < 3; i++) { ASSERTm(names[i], view_owner(&l, names[i]) != NULL); }
    ASSERTm("a pass tried", a_restore_was_tried(&l, calls));
    firc_app_nf_enter(l.app);
    char *mangle = firc_fake_ipt_print(l.fake, "mangle");
    firc_app_nf_leave(l.app);
    ASSERT(mangle != NULL);
    ASSERT_FALSEm("and group 2's rules, refused, are not in the kernel", strstr(mangle, mark) != NULL);
    free(mangle);

    ASSERT(wait_written_after(&l, saved));
    ASSERT(group_fully_in(&l, (firc_id_t){{1, 1, 1, 1}}));
    ASSERT(group_fully_in(&l, (firc_id_t){{3, 3, 3, 3}}));
    ASSERT_EQ_FMT(0, group_in_kernel(&l, (firc_id_t){{2, 2, 2, 2}}), "%d");
    locked_app_down(&l);
    PASS();
}

/* Catches: a group mutation asking for a full pass, which opens the fail-open window on every edit. */
TEST no_group_mutation_asks_for_a_full_pass(void) {
    locked_app_t l;
    ASSERT(locked_app_up(&l));
    fake_rtnl_set_link_flags(l.kernel, 0x1 | 0x10);
    firc_app_set_running(l.app, true);
    firc_nfcommit_t *c = firc_app_committer_for_test(l.app);
    size_t full = firc_nfcommit_requests_for_test(c);
    firc_id_t gid = {{1, 1, 1, 1}};

    ASSERT_EQ(FIRC_OK, firc_app_add_group(l.app, activation_group(1, "a.example", NULL, NULL)));
    ASSERT_EQ(FIRC_OK, firc_app_update_group(l.app, gid, activation_group(1, "b.example", NULL, NULL)));
    firc_group_t *off = activation_group(1, "b.example", NULL, NULL);
    off->enable = false;
    ASSERT_EQ(FIRC_OK, firc_app_update_group(l.app, gid, off));
    ASSERT_EQ(FIRC_OK, firc_app_update_group(l.app, gid, activation_group(1, "b.example", NULL, NULL)));
    firc_group_t *moved = activation_group(1, "b.example", NULL, NULL);
    free(moved->iface);
    moved->iface = strdup("eth0");
    ASSERT_EQ(FIRC_OK, firc_app_update_group(l.app, gid, moved));
    firc_group_t **arr = calloc(1, sizeof(*arr));
    ASSERT(arr != NULL);
    arr[0] = activation_group(1, "b.example", NULL, NULL);
    ASSERT_EQ(FIRC_OK, firc_app_replace_groups(l.app, arr, 1));
    ASSERT(firc_app_remove_group_by_id(l.app, gid));
    ASSERT_EQ_FMTm("add, edit, off, on, interface, Save, delete: no full pass", full,
                   firc_nfcommit_requests_for_test(c), "%zu");

    ASSERT_EQ(FIRC_OK, firc_app_force_commit_iptables(l.app));
    ASSERT_EQ_FMTm("the hook's kind of request is counted", full + 1, firc_nfcommit_requests_for_test(c), "%zu");
    locked_app_down(&l);
    PASS();
}

/* Catches: the loop writing a table itself, or a pass run by hand missing what the loop changed. */
TEST without_a_committer_a_pass_by_hand_writes_the_chain(void) {
    locked_app_t l;
    ASSERT(locked_app_up_no_committer(&l));
    fake_rtnl_set_link_flags(l.kernel, 0x1 | 0x10);
    firc_app_set_running(l.app, true);
    firc_id_t gid = {{1, 1, 1, 1}};
    ASSERT_EQ(FIRC_OK, firc_app_add_group(l.app, activation_group(1, "a.example", NULL, NULL)));
    ASSERT_FALSEm("the add writes no table", group_in_kernel(&l, gid) != 0);
    ASSERT_EQ(FIRC_OK, firc_app_rebuild_netfilter_kind(l.app, NULL, false));
    ASSERTm("in the kernel after the pass", group_fully_in(&l, gid));
    ASSERT(firc_app_remove_group_by_id(l.app, gid));
    ASSERT_EQ(FIRC_OK, firc_app_rebuild_netfilter_kind(l.app, NULL, false));
    ASSERTm("out of it after the pass", group_fully_out(&l, gid));
    locked_app_down(&l);
    PASS();
}

/* Catches: a delete whose chain the firmware already removed failing the pass on a missing jump. */
TEST a_delete_of_a_chain_already_gone_costs_nothing(void) {
    locked_app_t l;
    ASSERT(locked_app_up(&l));
    fake_rtnl_set_link_flags(l.kernel, 0x1 | 0x10);
    firc_app_set_running(l.app, true);
    firc_id_t gid = {{1, 1, 1, 1}};
    uint64_t started = firc_app_nf_passes_for_test(l.app);
    ASSERT_EQ(FIRC_OK, firc_app_add_group(l.app, activation_group(1, "a.example", NULL, NULL)));
    ASSERT(wait_written_after(&l, started));

    firc_app_nf_enter(l.app);
    started = firc_app_nf_passes_for_test(l.app);
    ASSERT(firc_app_remove_group_by_id(l.app, gid));
    firc_fake_ipt_reset(l.fake);
    firc_app_nf_leave(l.app);
    ASSERTm("the pass completed", wait_written_after(&l, started));
    ASSERT(group_fully_out(&l, gid));
    locked_app_down(&l);
    PASS();
}

/* Catches: a delete and an add back before the pass writing a table without the group's chain. */
TEST a_group_deleted_and_added_back_before_the_pass_keeps_its_chain(void) {
    locked_app_t l;
    ASSERT(locked_app_up(&l));
    fake_rtnl_set_link_flags(l.kernel, 0x1 | 0x10);
    firc_app_set_running(l.app, true);
    firc_id_t gid = {{1, 1, 1, 1}};
    uint64_t started = firc_app_nf_passes_for_test(l.app);
    ASSERT_EQ(FIRC_OK, firc_app_add_group(l.app, activation_group(1, "a.example", NULL, NULL)));
    ASSERT(wait_written_after(&l, started));

    char chain[64], decl[80];
    chain_of(&l, gid, chain, sizeof(chain));
    snprintf(decl, sizeof(decl), ":%s ", chain);
    size_t from = log_len(&l);
    firc_app_nf_enter(l.app);
    started = firc_app_nf_passes_for_test(l.app);
    ASSERT(firc_app_remove_group_by_id(l.app, gid));
    ASSERT_EQ(FIRC_OK, firc_app_add_group(l.app, activation_group(1, "a.example", NULL, NULL)));
    firc_app_nf_leave(l.app);
    ASSERT(wait_written_after(&l, started));
    ASSERT(group_fully_in(&l, gid));
    ASSERTm("no pass wrote mangle without it", every_write_since_has(&l, from, "mangle", decl));
    locked_app_down(&l);
    PASS();
}

/* Catches: a Save that changes nothing deleting every live chain in the pass after it. */
TEST a_save_of_the_same_groups_keeps_every_chain(void) {
    locked_app_t l;
    ASSERT(locked_app_up(&l));
    fake_rtnl_set_link_flags(l.kernel, 0x1 | 0x10);
    firc_app_set_running(l.app, true);
    uint64_t started = firc_app_nf_passes_for_test(l.app);
    ASSERT_EQ(FIRC_OK, firc_app_add_group(l.app, activation_group(1, "a.example", NULL, NULL)));
    ASSERT_EQ(FIRC_OK, firc_app_add_group(l.app, activation_group(2, "b.example", NULL, NULL)));
    ASSERT(wait_written_after(&l, started));

    size_t from = log_len(&l);
    firc_group_t **arr = calloc(2, sizeof(*arr));
    ASSERT(arr != NULL);
    arr[0] = activation_group(1, "a.example", NULL, NULL);
    arr[1] = activation_group(2, "b.example", NULL, NULL);
    started = firc_app_nf_passes_for_test(l.app);
    ASSERT_EQ(FIRC_OK, firc_app_replace_groups(l.app, arr, 2));
    ASSERT(wait_written_after(&l, started));
    for (uint8_t t = 1; t <= 2; t++) {
        firc_id_t gid = {{t, t, t, t}};
        char chain[64], decl[80];
        chain_of(&l, gid, chain, sizeof(chain));
        snprintf(decl, sizeof(decl), ":%s ", chain);
        ASSERT(group_fully_in(&l, gid));
        ASSERT(every_write_since_has(&l, from, "mangle", decl));
    }
    locked_app_down(&l);
    PASS();
}

/* Catches: a teardown error keeping the deleted group, or its chain outliving the next pass. */
TEST a_delete_whose_teardown_failed_still_removes_the_group(void) {
    locked_app_t l;
    ASSERT(locked_app_up(&l));
    fake_rtnl_set_link_flags(l.kernel, 0x1 | 0x10);
    firc_app_set_running(l.app, true);
    firc_id_t gid = {{1, 1, 1, 1}};
    uint64_t started = firc_app_nf_passes_for_test(l.app);
    ASSERT_EQ(FIRC_OK, firc_app_add_group(l.app, activation_group(1, "a.example", NULL, NULL)));
    ASSERT(wait_written_after(&l, started));

    fake_rtnl_fail_next_of(l.kernel, RTM_DELRULE, EPERM);
    started = firc_app_nf_passes_for_test(l.app);
    ASSERT(firc_app_remove_group_by_id(l.app, gid));
    ASSERT_EQm("gone from the config", NULL, firc_app_find_group_by_id(l.app, gid));
    ASSERT_EQm("and from the DNS view", NULL, view_owner(&l, "a.example"));
    ASSERT(wait_written_after(&l, started));
    for (int i = 0; i < 100 && fake_rtnl_failure_armed(l.kernel); i++) { sleep_ms(10); }
    ASSERT_FALSEm("the teardown after the pass met the refusal", fake_rtnl_failure_armed(l.kernel));
    ASSERTm("and from the kernel after the pass", group_fully_out(&l, gid));
    locked_app_down(&l);
    PASS();
}

/* Catches: routed read as in-view, the group switch or runtime enable ignored, or a wrong chain name. */
TEST in_view_routed_and_the_chain_name_say_what_the_kernel_has(void) {
    char name[64];
    firc_ruleset_chain_name_for("FIRC_", (firc_id_t){{0xab, 0x01, 0x02, 0xff}}, name, sizeof(name));
    ASSERT_STR_EQ("FIRC_ab0102ff", name);
    firc_ruleset_chain_name_for(NULL, (firc_id_t){{0xab, 0x01, 0x02, 0xff}}, name, sizeof(name));
    ASSERT_STR_EQ("ab0102ff", name);

    locked_app_t l;
    ASSERT(locked_app_up_no_committer(&l));
    fake_rtnl_set_link_flags(l.kernel, 0x1 | 0x10);
    ASSERT_EQ(FIRC_OK, firc_app_add_group(l.app, activation_group(4, "idle.example", NULL, NULL)));
    firc_app_set_running(l.app, true);
    ASSERT_EQ(FIRC_OK, firc_app_add_group(l.app, activation_group(1, "one.example", NULL, NULL)));
    firc_group_t *off = activation_group(2, "two.example", NULL, NULL);
    off->enable = false;
    ASSERT_EQ(FIRC_OK, firc_app_add_group(l.app, off));
    firc_group_t *bad = activation_group(3, "three.example", NULL, NULL);
    free(bad->iface);
    bad->iface = strdup("not an iface");
    ASSERT_EQ(FIRC_OK, firc_app_add_group(l.app, bad));

    const firc_ruleset_t *rs[5] = {NULL};
    for (uint8_t t = 1; t <= 4; t++) {
        rs[t] = firc_app_find_group_by_id(l.app, (firc_id_t){{t, t, t, t}});
        ASSERT(rs[t] != NULL);
    }
    ASSERT(firc_ruleset_in_view(rs[1]) && firc_ruleset_routed(rs[1]));
    ASSERT_EQ(FIRC_OK, firc_app_rebuild_netfilter_kind(l.app, NULL, false));
    ASSERTm("routed: its chain is in the kernel under that name",
            firc_fake_ipt_chain_exists(l.fake, "mangle", "FIRC_01010101"));
    ASSERT_FALSE(firc_ruleset_in_view(rs[2]) || firc_ruleset_routed(rs[2]));
    ASSERTm("no interface: in the view", firc_ruleset_in_view(rs[3]));
    ASSERT_FALSEm("and not routed", firc_ruleset_routed(rs[3]));
    ASSERT_FALSE(firc_fake_ipt_chain_exists(l.fake, "mangle", "FIRC_03030303"));
    ASSERT_FALSE(firc_ruleset_in_view(rs[4]) || firc_ruleset_routed(rs[4]));
    ASSERT_FALSE(firc_ruleset_in_view(NULL) || firc_ruleset_routed(NULL));
    locked_app_down(&l);
    PASS();
}

/* Catches: an aborted pass's staging left for the next pass, which then writes back the chain of a group removed since. */
TEST a_group_removed_after_an_aborted_pass_does_not_come_back(void) {
    locked_app_t l;
    ASSERT(locked_app_up_no_committer(&l));
    fake_rtnl_set_link_flags(l.kernel, 0x1 | 0x10);
    firc_app_set_running(l.app, true);
    firc_id_t gid = {{1, 1, 1, 1}};
    ASSERT_EQ(FIRC_OK, firc_app_add_group(l.app, activation_group(1, "a.example", NULL, NULL)));
    ASSERT_EQ(FIRC_OK, firc_app_rebuild_netfilter_kind(l.app, NULL, false));
    ASSERT(group_fully_in(&l, gid));

    firc_cancel_t *cancel = firc_cancel_new();
    ASSERT(cancel != NULL);
    firc_cancel_raise(cancel);
    ASSERT_EQ(FIRC_ERR_CANCELED, firc_app_rebuild_netfilter_kind(l.app, cancel, false));
    firc_cancel_free(cancel);
    ASSERT(firc_app_remove_group_by_id(l.app, gid));
    ASSERTm("the delete's own pass did not carry the chain back from the aborted staging", group_fully_out(&l, gid));
    locked_app_down(&l);
    PASS();
}

/* Catches: a failed pass forgetting the delete it carried, so the retry leaves the chain. */
TEST a_delete_outlives_a_failed_pass(void) {
    locked_app_t l;
    ASSERT(locked_app_up(&l));
    fake_rtnl_set_link_flags(l.kernel, 0x1 | 0x10);
    firc_app_set_running(l.app, true);
    firc_id_t gid = {{1, 1, 1, 1}};
    uint64_t started = firc_app_nf_passes_for_test(l.app);
    ASSERT_EQ(FIRC_OK, firc_app_add_group(l.app, activation_group(1, "a.example", NULL, NULL)));
    ASSERT(wait_written_after(&l, started));
    ASSERT(group_fully_in(&l, gid));

    firc_app_nf_enter(l.app);
    firc_fake_ipt_fail_next_write(l.fake, FIRC_ERR_IO);
    started = firc_app_nf_passes_for_test(l.app);
    ASSERT(firc_app_remove_group_by_id(l.app, gid));
    firc_app_nf_leave(l.app);
    ASSERT(wait_written_after(&l, started));
    ASSERT_FALSEm("the first pass was refused", firc_fake_ipt_failure_armed(l.fake));
    ASSERTm("and the retry deleted the chain", group_fully_out(&l, gid));
    locked_app_down(&l);
    PASS();
}

/* Catches: a daemon stop leaving the chains a refused pass left, or deleting one table, no jumps or one family. */
TEST stopping_takes_the_chains_a_refused_pass_left(void) {
    locked_app_t l;
    ASSERT(locked_app_up(&l));
    fake_rtnl_set_link_flags(l.kernel, 0x1 | 0x10);
    firc_app_set_running(l.app, true);
    firc_id_t gid = {{1, 1, 1, 1}};
    uint64_t started = firc_app_nf_passes_for_test(l.app);
    ASSERT_EQ(FIRC_OK, firc_app_add_group(l.app, activation_group(1, "a.example", NULL, NULL)));
    ASSERT(wait_written_after(&l, started));
    ASSERT(group_fully_in(&l, gid));
    firc_app_nf_enter(l.app);
    int v6_before = group_in_fake_of(&l, l.fake6, gid);
    firc_app_nf_leave(l.app);
    ASSERT_EQ_FMTm("fixture: the group is in the v6 kernel too", 6, v6_before, "%d");

    firc_fake_ipt_refuse_rules_containing(l.fake, "FIRC_DNAT");
    firc_fake_ipt_refuse_rules_containing(l.fake6, "FIRC_DNAT");
    size_t calls = firc_fake_ipt_attempts(l.fake);
    ASSERT(firc_app_remove_group_by_id(l.app, gid));
    ASSERTm("a pass tried and was refused", a_restore_was_tried(&l, calls));
    ASSERT_FALSEm("so the chain is still there", group_fully_out(&l, gid));
    firc_app_nf_enter(l.app);
    int v6_left = group_in_fake_of(&l, l.fake6, gid);
    firc_app_nf_leave(l.app);
    ASSERT_EQ_FMTm("in v6 as well", 6, v6_left, "%d");

    firc_app_stop_netfilter_committer(l.app);
    firc_fake_ipt_refuse_rules_containing(l.fake, NULL);
    firc_fake_ipt_refuse_rules_containing(l.fake6, NULL);
    firc_app_destroy(l.app);
    l.app = NULL;
    ASSERT_EQ_FMTm("the stop deleted the chain and its jumps", 0, group_in_fake(&l, gid), "%d");
    ASSERT_EQ_FMTm("in both families", 0, group_in_fake_of(&l, l.fake6, gid), "%d");
    locked_app_down(&l);
    PASS();
}

/* Routed, not live: live also reads the link, which the host may not have. */
static bool group_routed(locked_app_t *l, uint8_t tag) {
    firc_app_nf_enter(l->app);
    bool routed = firc_ruleset_routed(firc_app_find_group_by_id(l->app, (firc_id_t){{tag, tag, tag, tag}}));
    firc_app_nf_leave(l->app);
    return routed;
}

static const char *live_reason(locked_app_t *l, uint8_t tag) {
    const char *reason = "unset";
    bool live = firc_app_group_live(l->app, (firc_id_t){{tag, tag, tag, tag}}, &reason);
    return live ? (reason == NULL ? "live" : "live-with-a-reason") : (reason != NULL ? reason : "null");
}

static bool fetch_mark_of(locked_app_t *l, uint8_t tag, uint32_t *mark) {
    *mark = 0xdeadbeefu;
    return firc_app_group_fetch_mark(l->app, (firc_id_t){{tag, tag, tag, tag}}, mark);
}

TEST a_list_fetches_on_the_mark_of_a_live_group_and_on_none_otherwise(void) {
    locked_app_t l;
    ASSERT(locked_app_up(&l));
    fake_rtnl_set_link_flags(l.kernel, 0x1 | 0x10);
    firc_app_set_running(l.app, true);
    uint64_t started = firc_app_nf_passes_for_test(l.app);
    ASSERT_EQ(FIRC_OK, firc_app_add_group(l.app, activation_group(1, "a.example", NULL, NULL)));
    firc_group_t *off = activation_group(2, "b.example", NULL, NULL);
    off->enable = false;
    ASSERT_EQ(FIRC_OK, firc_app_add_group(l.app, off));
    firc_group_t *hole = activation_group(3, "c.example", NULL, NULL);
    free(hole->iface);
    hole->iface = strdup("blackhole");
    ASSERT_EQ(FIRC_OK, firc_app_add_group(l.app, hole));
    ASSERT(wait_written_after(&l, started));
    ASSERT_STR_EQ("live", live_reason(&l, 1));

    firc_app_nf_enter(l.app);
    uint32_t field = firc_ruleset_mark_field(firc_app_find_group_by_id(l.app, (firc_id_t){{1, 1, 1, 1}}));
    firc_app_nf_leave(l.app);
    ASSERT(field != 0);
    ASSERT_EQ_FMT(0u, field & ~FIRC_MARK_GROUP_MASK, "0x%x");

    uint32_t mark = 0;
    ASSERT(fetch_mark_of(&l, 1, &mark));
    ASSERT_EQ_FMT(FIRC_MARK_HANDLED | field, mark, "0x%x");
    ASSERT_FALSE(fetch_mark_of(&l, 2, &mark));
    ASSERT_EQ_FMT(0u, mark, "0x%x");
    ASSERT_FALSE(fetch_mark_of(&l, 3, &mark));
    ASSERT_EQ_FMT(0u, mark, "0x%x");
    ASSERT_FALSE(fetch_mark_of(&l, 9, &mark));
    ASSERT_EQ_FMT(0u, mark, "0x%x");

    fake_rtnl_set_link_flags(l.kernel, 0);
    ASSERT_STR_EQ("no-interface", live_reason(&l, 1));
    ASSERT_FALSE(fetch_mark_of(&l, 1, &mark));
    ASSERT_EQ_FMT(0u, mark, "0x%x");
    locked_app_down(&l);
    PASS();
}

/* Catches: a Save that fails, or drops groups, when its second group fails to come up. */
TEST a_save_whose_second_group_fails_keeps_all_three(void) {
    locked_app_t l;
    ASSERT(locked_app_up(&l));
    fake_rtnl_set_link_flags(l.kernel, 0x1 | 0x10);
    firc_app_set_running(l.app, true);
    firc_app_pool_changed(l.app);
    ASSERT(wait_written_after(&l, 0));
    static const char *names[] = {"one.example", "two.example", "three.example"};
    firc_group_t **arr = calloc(3, sizeof(*arr));
    ASSERT(arr != NULL);
    for (uint8_t t = 1; t <= 3; t++) { arr[t - 1] = activation_group(t, names[t - 1], NULL, NULL); }
    fake_rtnl_fail_after_of(l.kernel, RTM_NEWRULE, EPERM, 3);
    ASSERT_EQ(FIRC_OK, firc_app_replace_groups(l.app, arr, 3));
    ASSERT_FALSEm("the armed refusal was met", fake_rtnl_failure_armed(l.kernel));

    ASSERT_EQ_FMT((size_t)3, firc_app_user_group_count(l.app), "%zu");
    ASSERT(view_owner(&l, "one.example") != NULL);
    ASSERT_EQm("the failed group is out of the view", NULL, view_owner(&l, "two.example"));
    ASSERT(view_owner(&l, "three.example") != NULL);
    ASSERT_STR_EQ("live", live_reason(&l, 1));
    ASSERT_STR_EQ("not-enabled", live_reason(&l, 2));
    ASSERT_STR_EQ("live", live_reason(&l, 3));

    char dir[] = "/tmp/firc-save-XXXXXX";
    ASSERT(tmpdirs_make(dir) != NULL);
    char conf[64], groups[64];
    snprintf(conf, sizeof(conf), "%s/firc.conf", dir);
    snprintf(groups, sizeof(groups), "%s/groups.yaml", dir);
    ASSERT_EQ(FIRC_OK, firc_app_save_groups(l.app, conf));
    FILE *f = fopen(groups, "r");
    ASSERT(f != NULL);
    char body[8192];
    size_t n = fread(body, 1, sizeof(body) - 1, f);
    fclose(f);
    body[n] = '\0';
    ASSERTm("group 1 saved", strstr(body, "01010101") != NULL);
    ASSERTm("group 2 saved, although it did not come up", strstr(body, "02020202") != NULL);
    ASSERTm("group 3 saved", strstr(body, "03030303") != NULL);
    locked_app_down(&l);
    PASS();
}

/* Catches: a failed POST keeping the group, or not naming the step that failed. */
TEST a_new_group_that_fails_to_come_up_says_which_step(void) {
    locked_app_t l;
    ASSERT(locked_app_up(&l));
    fake_rtnl_set_link_flags(l.kernel, 0x1 | 0x10);
    firc_app_set_running(l.app, true);
    fake_rtnl_fail_next_of(l.kernel, RTM_NEWRULE, EPERM);
    char why[FIRC_APP_WHY_MAX] = "";
    ASSERT(firc_app_add_group_why(l.app, activation_group(1, "a.example", NULL, NULL), why, sizeof(why)) != FIRC_OK);
    char want[FIRC_APP_WHY_MAX];
    snprintf(want, sizeof(want), "group \"g\": ip rule: %s", firc_err_str(firc_err_from_errno(EPERM)));
    ASSERT_STR_EQ(want, why);
    ASSERT_EQ_FMT((size_t)0, firc_app_user_group_count(l.app), "%zu");
    locked_app_down(&l);
    PASS();
}

/* Catches: the mark field or pool reject route step misnamed, or the group kept after either fails. */
TEST a_new_group_names_the_mark_field_and_the_pool_reject_route_steps(void) {
    locked_app_t l;
    ASSERT(locked_app_up(&l));
    fake_rtnl_set_link_flags(l.kernel, 0x1 | 0x10);
    firc_app_set_running(l.app, true);
    const char *err = firc_err_str(firc_err_from_errno(EPERM));
    char why[FIRC_APP_WHY_MAX], want[FIRC_APP_WHY_MAX];

    fake_rtnl_fail_after_of(l.kernel, RTM_GETRULE, EPERM, 2);
    why[0] = '\0';
    ASSERT(firc_app_add_group_why(l.app, activation_group(1, "a.example", NULL, NULL), why, sizeof(why)) != FIRC_OK);
    ASSERT_FALSEm("the armed dump refusal was met", fake_rtnl_failure_armed(l.kernel));
    snprintf(want, sizeof(want), "group \"g\": mark field: %s", err);
    ASSERT_STR_EQ(want, why);
    ASSERT_EQ_FMT((size_t)0, firc_app_user_group_count(l.app), "%zu");

    fake_rtnl_fail_after_of(l.kernel, RTM_NEWROUTE, EPERM, 4);
    why[0] = '\0';
    ASSERT(firc_app_add_group_why(l.app, activation_group(1, "a.example", NULL, NULL), why, sizeof(why)) != FIRC_OK);
    ASSERT_FALSEm("the armed route refusal was met", fake_rtnl_failure_armed(l.kernel));
    snprintf(want, sizeof(want), "group \"g\": pool reject route: %s", err);
    ASSERT_STR_EQ(want, why);
    ASSERT_EQ_FMT((size_t)0, firc_app_user_group_count(l.app), "%zu");
    locked_app_down(&l);
    PASS();
}

/* Catches: a startup stopping at its first failed group, or keeping that group's names in the view. */
TEST a_startup_whose_first_group_fails_starts_the_rest(void) {
    locked_app_t l;
    ASSERT(locked_app_up_no_committer(&l));
    fake_rtnl_set_link_flags(l.kernel, 0x1 | 0x10);
    ASSERT_EQ(FIRC_OK, firc_app_add_group(l.app, activation_group(1, "bad.example", NULL, NULL)));
    ASSERT_EQ(FIRC_OK, firc_app_add_group(l.app, activation_group(2, "good.example", NULL, NULL)));
    ASSERTm("fixture: before the start the config is the view", view_owner(&l, "bad.example") != NULL);
    fake_rtnl_fail_next_of(l.kernel, RTM_NEWRULE, EPERM);
    ASSERT_EQ(FIRC_OK, firc_app_start_groups(l.app, NULL));
    ASSERT_FALSEm("group 1 met the refusal", fake_rtnl_failure_armed(l.kernel));
    ASSERT(firc_app_is_running(l.app));
    ASSERT_STR_EQ("not-enabled", live_reason(&l, 1));
    ASSERT_STR_EQ("live", live_reason(&l, 2));
    ASSERT_EQm("the failed group is out of the view", NULL, view_owner(&l, "bad.example"));
    ASSERT(view_owner(&l, "good.example") != NULL);

    ASSERT_EQ(FIRC_OK, firc_app_start_netfilter_committer(l.app));
    firc_app_pool_changed(l.app);
    ASSERT(wait_written_after(&l, 0));
    ASSERTm("the first pass wrote group 2", group_fully_in(&l, (firc_id_t){{2, 2, 2, 2}}));
    ASSERTm("and nothing of group 1", group_fully_out(&l, (firc_id_t){{1, 1, 1, 1}}));
    locked_app_down(&l);
    PASS();
}

/* Catches: a startup writing the chains itself, or a refused first pass not retried. */
TEST a_startup_whose_first_write_is_refused_comes_up_on_the_retry(void) {
    locked_app_t l;
    ASSERT(locked_app_up_no_committer(&l));
    fake_rtnl_set_link_flags(l.kernel, 0x1 | 0x10);
    firc_id_t gid = {{1, 1, 1, 1}};
    ASSERT_EQ(FIRC_OK, firc_app_add_group(l.app, activation_group(1, "a.example", NULL, NULL)));
    firc_fake_ipt_fail_at_commit(l.fake, 1, FIRC_ERR_IO);
    ASSERT_EQ(FIRC_OK, firc_app_start_groups(l.app, NULL));
    ASSERTm("the startup wrote no iptables", firc_fake_ipt_failure_armed(l.fake));
    ASSERT_STR_EQ("live", live_reason(&l, 1));

    ASSERT_EQ(FIRC_OK, firc_app_start_netfilter_committer(l.app));
    firc_app_pool_changed(l.app);
    ASSERT(wait_written_after(&l, 0));
    ASSERT_FALSEm("the first pass met the refusal", firc_fake_ipt_failure_armed(l.fake));
    ASSERTm("and the retry wrote the group", group_fully_in(&l, gid));
    ASSERTm("the pass that landed was not the first", firc_app_nf_last_completed_pass_for_test(l.app) >= 2);
    locked_app_down(&l);
    PASS();
}

/* Catches: an update that stops when rtnetlink refuses its teardown. */
TEST an_update_whose_teardown_failed_still_moves_and_comes_up(void) {
    locked_app_t l;
    ASSERT(locked_app_up(&l));
    fake_rtnl_set_link_flags(l.kernel, 0x1 | 0x10);
    firc_app_set_running(l.app, true);
    firc_app_pool_changed(l.app);
    ASSERT(wait_written_after(&l, 0));
    firc_id_t gid = {{1, 1, 1, 1}};
    ASSERT_EQ(FIRC_OK, firc_app_add_group(l.app, activation_group(1, "old.example", NULL, NULL)));
    fake_rtnl_fail_next_of(l.kernel, RTM_DELRULE, EPERM);
    uint64_t started = firc_app_nf_passes_for_test(l.app);
    ASSERT_EQ(FIRC_OK, firc_app_update_group(l.app, gid, activation_group(1, "new.example", NULL, NULL)));
    ASSERT_FALSEm("the teardown met the refusal", fake_rtnl_failure_armed(l.kernel));
    ASSERT_EQ(NULL, view_owner(&l, "old.example"));
    ASSERT(view_owner(&l, "new.example") != NULL);
    ASSERT_STR_EQ("live", live_reason(&l, 1));
    ASSERT(wait_written_after(&l, started));
    ASSERT(group_fully_in(&l, gid));
    locked_app_down(&l);
    PASS();
}

/* Catches: an update whose re-enable fails leaving its old chain marking traffic with no ip rule. */
TEST a_failed_re_enable_leaves_no_chain_after_the_pass(void) {
    locked_app_t l;
    ASSERT(locked_app_up(&l));
    fake_rtnl_set_link_flags(l.kernel, 0x1 | 0x10);
    firc_app_set_running(l.app, true);
    firc_id_t gid = {{1, 1, 1, 1}};
    uint64_t started = firc_app_nf_passes_for_test(l.app);
    ASSERT_EQ(FIRC_OK, firc_app_add_group(l.app, activation_group(1, "a.example", NULL, NULL)));
    ASSERT(wait_written_after(&l, started));
    ASSERT(group_fully_in(&l, gid));

    fake_rtnl_fail_next_of(l.kernel, RTM_NEWRULE, EPERM);
    started = firc_app_nf_passes_for_test(l.app);
    ASSERT_EQ(FIRC_OK, firc_app_update_group(l.app, gid, activation_group(1, "b.example", NULL, NULL)));
    ASSERT_FALSEm("the re-enable met the refusal", fake_rtnl_failure_armed(l.kernel));
    ASSERT_STR_EQ("not-enabled", live_reason(&l, 1));
    ASSERT_EQm("out of the view", NULL, view_owner(&l, "b.example"));
    ASSERT(wait_written_after(&l, started));
    ASSERTm("and out of the kernel", group_fully_out(&l, gid));
    locked_app_down(&l);
    PASS();
}

/* Catches: live reasons checked out of order (disabled, not-enabled, no-interface), or a stale chain. */
TEST live_reason_is_checked_in_its_order(void) {
    locked_app_t l;
    ASSERT(locked_app_up(&l));
    fake_rtnl_set_link_flags(l.kernel, 0x1 | 0x10);
    firc_group_t *g5 = activation_group(5, "e.example", NULL, NULL);
    g5->enable = false;
    ASSERT_EQ(FIRC_OK, firc_app_add_group(l.app, g5));
    firc_app_set_running(l.app, true);
    firc_group_t *g1 = activation_group(1, "a.example", NULL, NULL);
    g1->enable = false;
    free(g1->iface);
    g1->iface = strdup("");
    ASSERT_EQ(FIRC_OK, firc_app_add_group(l.app, g1));
    ASSERT_EQ(FIRC_OK, firc_app_add_group(l.app, activation_group(2, "b.example", NULL, NULL)));
    uint64_t started = firc_app_nf_passes_for_test(l.app);
    ASSERT_EQ(FIRC_OK, firc_app_add_group(l.app, activation_group(3, "c.example", NULL, NULL)));
    ASSERT_EQ(FIRC_OK, firc_app_add_group(l.app, activation_group(4, "d.example", NULL, NULL)));
    ASSERT(wait_written_after(&l, started));
    ASSERTm("fixture: group 3 is in the kernel", group_fully_in(&l, (firc_id_t){{3, 3, 3, 3}}));
    firc_group_t *g3 = activation_group(3, "c.example", NULL, NULL);
    free(g3->iface);
    g3->iface = strdup("");
    ASSERT_EQ(FIRC_OK, firc_app_update_group(l.app, (firc_id_t){{3, 3, 3, 3}}, g3));
    fake_rtnl_fail_next_of(l.kernel, RTM_NEWRULE, EPERM);
    ASSERT_EQ(FIRC_OK, firc_app_update_group(l.app, (firc_id_t){{2, 2, 2, 2}},
                                             activation_group(2, "b.example", NULL, NULL)));
    ASSERT_FALSEm("group 2's re-enable met the refusal", fake_rtnl_failure_armed(l.kernel));

    ASSERT_STR_EQ("disabled", live_reason(&l, 1));
    ASSERT_STR_EQ("not-enabled", live_reason(&l, 2));
    ASSERT_STR_EQ("no-interface", live_reason(&l, 3));
    ASSERT_STR_EQ("live", live_reason(&l, 4));
    ASSERT_STR_EQ("disabled", live_reason(&l, 5));
    ASSERT_STR_EQ("not-enabled", live_reason(&l, 9));
    ASSERTm("a group with no interface stays in the view: it fails closed",
            view_owner(&l, "c.example") != NULL);
    started = firc_app_nf_passes_for_test(l.app);
    firc_app_pool_changed(l.app);
    ASSERT(wait_written_after(&l, started));
    ASSERTm("and its old chain left with the pass", group_fully_out(&l, (firc_id_t){{3, 3, 3, 3}}));
    locked_app_down(&l);
    PASS();
}

static bool live_reason_becomes(locked_app_t *l, uint8_t tag, const char *want) {
    for (int i = 0; i < 1000; i++) {
        if (strcmp(live_reason(l, tag), want) == 0) { return true; }
        sleep_ms(10);
    }
    return false;
}

/* Catches: a group read live while passes keep failing past the bound, or not-written before it. */
TEST a_committer_that_keeps_failing_says_not_written(void) {
    locked_app_t l;
    ASSERT(locked_app_up(&l));
    firc_nfcommit_set_failing_after_for_test(firc_app_committer_for_test(l.app), 1500u);
    fake_rtnl_set_link_flags(l.kernel, 0x1 | 0x10);
    firc_app_set_running(l.app, true);
    firc_group_t *g3 = activation_group(3, "c.example", NULL, NULL);
    free(g3->iface);
    g3->iface = strdup("");
    firc_group_t *g5 = activation_group(5, "e.example", NULL, NULL);
    g5->enable = false;
    uint64_t started = firc_app_nf_passes_for_test(l.app);
    ASSERT_EQ(FIRC_OK, firc_app_add_group(l.app, activation_group(1, "a.example", NULL, NULL)));
    ASSERT_EQ(FIRC_OK, firc_app_add_group(l.app, g3));
    ASSERT_EQ(FIRC_OK, firc_app_add_group(l.app, g5));
    ASSERT(wait_written_after(&l, started));
    ASSERT_STR_EQ("live", live_reason(&l, 1));
    firc_nfcommit_health_t h;
    firc_app_netfilter_health(l.app, &h);
    ASSERT_FALSE(h.failing);

    int64_t before = (int64_t)time(NULL);
    size_t calls = firc_fake_ipt_attempts(l.fake);
    struct timespec ts0;
    clock_gettime(CLOCK_MONOTONIC, &ts0);
    firc_app_nf_enter(l.app);
    firc_fake_ipt_reset(l.fake);
    firc_fake_ipt_refuse_rules_containing(l.fake, "FIRC_DNAT");
    uint64_t refused_from = firc_app_nf_passes_for_test(l.app);
    (void)firc_app_force_commit_iptables(l.app);
    firc_app_nf_leave(l.app);
    ASSERTm("a pass tried and was refused", a_restore_was_tried(&l, calls));
    for (int i = 0; i < 500 && firc_app_nf_passes_for_test(l.app) < refused_from + 2; i++) { sleep_ms(10); }
    const char *early = live_reason(&l, 1);
    struct timespec ts1;
    clock_gettime(CLOCK_MONOTONIC, &ts1);
    long early_ms = (ts1.tv_sec - ts0.tv_sec) * 1000L + (ts1.tv_nsec - ts0.tv_nsec) / 1000000L;
    ASSERTm("fixture: the retry started", firc_app_nf_passes_for_test(l.app) >= refused_from + 2);
    ASSERTm("fixture: read inside the bound", early_ms < 1500);
    ASSERT_STR_EQm("one refusal, inside the bound: still live", "live", early);
    ASSERT(live_reason_becomes(&l, 1, "not-written"));
    firc_app_netfilter_health(l.app, &h);
    ASSERT(h.failing);
    ASSERT_EQ(FIRC_ERR_IO, h.err);
    ASSERT(h.since >= before && h.since <= (int64_t)time(NULL));
    ASSERT_STR_EQ("no-interface", live_reason(&l, 3));
    ASSERT_STR_EQ("disabled", live_reason(&l, 5));

    firc_app_nf_enter(l.app);
    firc_fake_ipt_refuse_rules_containing(l.fake, NULL);
    started = firc_app_nf_passes_for_test(l.app);
    firc_app_nf_leave(l.app);
    ASSERT(wait_written_after(&l, started));
    ASSERT_STR_EQ("live", live_reason(&l, 1));
    firc_app_netfilter_health(l.app, &h);
    ASSERT_FALSE(h.failing);
    locked_app_down(&l);
    PASS();
}

/* Catches: a group read live before the first pass has written its chain. */
TEST before_the_first_pass_a_group_reads_not_written(void) {
    locked_app_t l;
    ASSERT(locked_app_up_no_committer(&l));
    fake_rtnl_set_link_flags(l.kernel, 0x1 | 0x10);
    ASSERT_EQ(FIRC_OK, firc_app_add_group(l.app, activation_group(1, "a.example", NULL, NULL)));
    ASSERT_EQ(FIRC_OK, firc_app_start_groups(l.app, NULL));
    firc_nfcommit_health_t h;
    firc_app_netfilter_health(l.app, &h);
    ASSERT_FALSEm("no committer, nothing pending", h.first_pending);
    ASSERT_STR_EQ("live", live_reason(&l, 1));

    ASSERT_EQ(FIRC_OK, firc_app_start_netfilter_committer(l.app));
    firc_app_nf_enter(l.app);
    firc_app_pool_changed(l.app);
    bool none_yet = firc_app_nf_last_completed_pass_for_test(l.app) == 0;
    const char *before = live_reason(&l, 1);
    firc_app_netfilter_health(l.app, &h);
    firc_app_nf_leave(l.app);
    ASSERTm("fixture: no pass has completed", none_yet);
    ASSERT_STR_EQ("not-written", before);
    ASSERT(h.first_pending);
    ASSERT_FALSE(h.failing);

    ASSERT(wait_written_after(&l, 0));
    ASSERT_STR_EQ("live", live_reason(&l, 1));
    firc_app_netfilter_health(l.app, &h);
    ASSERT_FALSE(h.first_pending);
    ASSERT(group_fully_in(&l, (firc_id_t){{1, 1, 1, 1}}));
    locked_app_down(&l);
    PASS();
}

/* Catches: a block group read as having no interface, or its live reason needing a link. */
TEST a_block_group_is_live_without_a_link(void) {
    locked_app_t l;
    ASSERT(locked_app_up_no_committer(&l));
    fake_rtnl_set_link_flags(l.kernel, 0x10);
    firc_group_t *g = activation_group(1, "a.example", NULL, NULL);
    free(g->iface);
    g->iface = strdup("block");
    ASSERT_EQ(FIRC_OK, firc_app_add_group(l.app, g));
    ASSERT_EQ(FIRC_OK, firc_app_start_groups(l.app, NULL));
    ASSERT_EQ(FIRC_OK, firc_app_start_netfilter_committer(l.app));
    firc_app_nf_enter(l.app);
    firc_app_pool_changed(l.app);
    firc_app_nf_leave(l.app);
    ASSERT(wait_written_after(&l, 0));
    ASSERTm("routed like blackhole", group_routed(&l, 1));
    ASSERT_STR_EQ("live", live_reason(&l, 1));
    locked_app_down(&l);
    PASS();
}

/* Catches: a group whose interface is missing or down reading live. */
TEST live_follows_the_interface_link(void) {
    locked_app_t l;
    ASSERT(locked_app_up_no_committer(&l));
    fake_rtnl_set_link_flags(l.kernel, 0x10);
    ASSERT_EQ(FIRC_OK, firc_app_add_group(l.app, activation_group(1, "a.example", NULL, NULL)));
    ASSERT_EQ(FIRC_OK, firc_app_start_groups(l.app, NULL));
    ASSERT_EQ(FIRC_OK, firc_app_start_netfilter_committer(l.app));

    firc_app_nf_enter(l.app);
    firc_app_pool_changed(l.app);
    bool none_yet = firc_app_nf_last_completed_pass_for_test(l.app) == 0;
    const char *down_first = live_reason(&l, 1);
    fake_rtnl_set_link_flags(l.kernel, 0x1 | 0x10);
    const char *up_first = live_reason(&l, 1);
    fake_rtnl_set_link_flags(l.kernel, 0x10);
    firc_app_nf_leave(l.app);
    ASSERTm("fixture: no pass has completed", none_yet);
    ASSERT_STR_EQm("no-interface is said before not-written", "no-interface", down_first);
    ASSERT_STR_EQm("fixture: up, it is the pending pass", "not-written", up_first);
    ASSERT(wait_written_after(&l, 0));

    firc_group_t *g2 = activation_group(2, "b.example", NULL, NULL);
    free(g2->iface);
    g2->iface = strdup("fircabsent0");
    ASSERT_EQ(FIRC_OK, firc_app_add_group(l.app, g2));
    firc_group_t *g3 = activation_group(3, "c.example", NULL, NULL);
    free(g3->iface);
    g3->iface = strdup("");
    ASSERT_EQ(FIRC_OK, firc_app_add_group(l.app, g3));
    firc_group_t *g4 = activation_group(4, "d.example", NULL, NULL);
    free(g4->iface);
    g4->iface = strdup("fircabsent0");
    g4->enable = false;
    ASSERT_EQ(FIRC_OK, firc_app_add_group(l.app, g4));
    ASSERT_EQ(FIRC_OK, firc_app_add_group(l.app, activation_group(6, "f.example", NULL, NULL)));
    fake_rtnl_fail_next_of(l.kernel, RTM_NEWRULE, EPERM);
    ASSERT_EQ(FIRC_OK, firc_app_update_group(l.app, (firc_id_t){{6, 6, 6, 6}},
                                             activation_group(6, "f.example", NULL, NULL)));
    ASSERT_FALSEm("fixture: group 6's re-enable met the refusal", fake_rtnl_failure_armed(l.kernel));
    firc_group_t *g7 = activation_group(7, "g.example", NULL, NULL);
    free(g7->iface);
    g7->iface = strdup("blackhole");
    ASSERT_EQ(FIRC_OK, firc_app_add_group(l.app, g7));

    ASSERT_STR_EQm("down: not live", "no-interface", live_reason(&l, 1));
    ASSERT_STR_EQm("missing: not live", "no-interface", live_reason(&l, 2));
    ASSERT_STR_EQm("an invalid name, as before", "no-interface", live_reason(&l, 3));
    ASSERT_STR_EQm("off comes first", "disabled", live_reason(&l, 4));
    ASSERT_STR_EQm("a failed enable comes first", "not-enabled", live_reason(&l, 6));
    ASSERT_STR_EQm("blackhole needs no link", "live", live_reason(&l, 7));
    ASSERTm("routing is unchanged: the down group is still routed", group_routed(&l, 1));
    ASSERTm("and so is the missing one", group_routed(&l, 2));

    fake_rtnl_set_link_flags(l.kernel, 0x1 | 0x10);
    ASSERT_STR_EQm("up: live again, by itself", "live", live_reason(&l, 1));
    ASSERT_STR_EQm("the missing one stays out", "no-interface", live_reason(&l, 2));
    ASSERT_STR_EQ("no-interface", live_reason(&l, 3));
    ASSERT_STR_EQ("disabled", live_reason(&l, 4));
    ASSERT_STR_EQ("not-enabled", live_reason(&l, 6));

    fake_rtnl_fail_next_of(l.kernel, RTM_GETLINK, EPERM);
    const char *refused = live_reason(&l, 1);
    ASSERT_FALSEm("fixture: the lookup met the refusal", fake_rtnl_failure_armed(l.kernel));
    ASSERT_STR_EQm("a lookup that fails is not live", "no-interface", refused);
    ASSERT_STR_EQm("and the next one is", "live", live_reason(&l, 1));

    fake_rtnl_set_link_flags(l.kernel, 0x10);
    ASSERT_STR_EQm("down again: not live", "no-interface", live_reason(&l, 1));
    locked_app_down(&l);
    PASS();
}

/* Catches: dns-down missed, said after disabled is checked or after a missing interface, a recovery that stays down,
 * or one that never stages the port-53 redirect a degraded start left out. */
TEST a_dns_proxy_down_holds_every_group_and_its_return_stages_the_redirect(void) {
    locked_app_t l;
    ASSERT(locked_app_up_no_committer(&l));
    fake_rtnl_set_link_flags(l.kernel, 0x1 | 0x10);
    ASSERT_EQ(FIRC_OK, firc_port_remap_disable(l.remap));
    ASSERT_EQ(FIRC_OK, firc_app_add_group(l.app, activation_group(1, "a.example", NULL, NULL)));
    firc_group_t *g2 = activation_group(2, "b.example", NULL, NULL);
    g2->enable = false;
    ASSERT_EQ(FIRC_OK, firc_app_add_group(l.app, g2));
    firc_group_t *g3 = activation_group(3, "c.example", NULL, NULL);
    free(g3->iface);
    g3->iface = strdup("nolink0");
    ASSERT_EQ(FIRC_OK, firc_app_add_group(l.app, g3));
    firc_app_set_dns_down(l.app, true);
    ASSERT_EQ(FIRC_OK, firc_app_start_groups(l.app, NULL));
    ASSERT_EQ(FIRC_OK, firc_app_start_netfilter_committer(l.app));
    ASSERT_EQ(FIRC_OK, firc_app_force_commit_iptables(l.app));
    ASSERT(wait_written_after(&l, 0));

    ASSERT(firc_app_dns_down_for_test(l.app));
    ASSERT_STR_EQm("an enabled group says why", "dns-down", live_reason(&l, 1));
    ASSERT_STR_EQm("a disabled one still says it is off", "disabled", live_reason(&l, 2));
    ASSERT_STR_EQm("dns-down is said before a missing interface", "dns-down", live_reason(&l, 3));
    ASSERTm("routing itself is unchanged", group_routed(&l, 1));
    ASSERT_FALSEm("no redirect while the proxy is down", pass_landed(&l));

    uint64_t before = firc_app_nf_last_completed_pass_for_test(l.app);
    firc_app_set_dns_down(l.app, false);
    ASSERT(wait_written_after(&l, before));
    ASSERT_FALSE(firc_app_dns_down_for_test(l.app));
    ASSERTm("the redirect is staged by the pass the return asked for", pass_landed(&l));
    ASSERT_STR_EQ("live", live_reason(&l, 1));
    ASSERT_STR_EQm("fixture: the third group has no interface", "no-interface", live_reason(&l, 3));
    locked_app_down(&l);
    PASS();
}

static const char *g_tun_down_iface;

static bool fake_tunnel_down(void *ud, const char *iface) {
    (void)ud;
    if (g_tun_down_iface == NULL || iface == NULL) { return false; }
    return strcmp(g_tun_down_iface, "*") == 0 || strcmp(iface, g_tun_down_iface) == 0;
}

/* Catches: tunnel-down missed, misplaced among the reasons, read for another interface, or changing routing. */
TEST live_reads_the_tunnel_behind_the_interface(void) {
    locked_app_t l;
    ASSERT(locked_app_up_no_committer(&l));
    fake_rtnl_set_link_flags(l.kernel, 0x10);
    firc_app_set_tunnel_down(l.app, fake_tunnel_down, NULL);
    g_tun_down_iface = "lo";
    ASSERT_EQ(FIRC_OK, firc_app_add_group(l.app, activation_group(1, "a.example", NULL, NULL)));
    ASSERT_EQ(FIRC_OK, firc_app_start_groups(l.app, NULL));
    ASSERT_EQ(FIRC_OK, firc_app_start_netfilter_committer(l.app));

    firc_app_nf_enter(l.app);
    firc_app_pool_changed(l.app);
    bool none_yet = firc_app_nf_last_completed_pass_for_test(l.app) == 0;
    const char *link_down = live_reason(&l, 1);
    fake_rtnl_set_link_flags(l.kernel, 0x1 | 0x10);
    const char *pending = live_reason(&l, 1);
    g_tun_down_iface = NULL;
    const char *pending_carrying = live_reason(&l, 1);
    g_tun_down_iface = "lo";
    firc_app_nf_leave(l.app);
    ASSERTm("fixture: no pass has completed", none_yet);
    ASSERT_STR_EQm("tunnel-down is said before the missing link", "tunnel-down", link_down);
    ASSERT_STR_EQm("and before not-written", "tunnel-down", pending);
    ASSERT_STR_EQm("fixture: a carrying tunnel leaves the pending pass", "not-written", pending_carrying);
    ASSERT(wait_written_after(&l, 0));

    ASSERT_STR_EQm("no node: not live", "tunnel-down", live_reason(&l, 1));
    ASSERTm("routing is unchanged: still routed", group_routed(&l, 1));
    ASSERTm("and still in the view", view_owner(&l, "a.example") != NULL);

    firc_group_t *g2 = activation_group(2, "b.example", NULL, NULL);
    g2->enable = false;
    ASSERT_EQ(FIRC_OK, firc_app_add_group(l.app, g2));
    firc_group_t *g3 = activation_group(3, "c.example", NULL, NULL);
    free(g3->iface);
    g3->iface = strdup("");
    ASSERT_EQ(FIRC_OK, firc_app_add_group(l.app, g3));
    ASSERT_EQ(FIRC_OK, firc_app_add_group(l.app, activation_group(6, "f.example", NULL, NULL)));
    fake_rtnl_fail_next_of(l.kernel, RTM_NEWRULE, EPERM);
    ASSERT_EQ(FIRC_OK, firc_app_update_group(l.app, (firc_id_t){{6, 6, 6, 6}},
                                             activation_group(6, "f.example", NULL, NULL)));
    ASSERT_FALSEm("fixture: group 6's re-enable met the refusal", fake_rtnl_failure_armed(l.kernel));
    g_tun_down_iface = "*";
    ASSERT_STR_EQm("off comes first", "disabled", live_reason(&l, 2));
    ASSERT_STR_EQm("an unusable name comes first", "no-interface", live_reason(&l, 3));
    ASSERT_STR_EQm("a failed enable comes first", "not-enabled", live_reason(&l, 6));

    g_tun_down_iface = "tunvless0";
    ASSERT_STR_EQm("another tunnel down is not this group's", "live", live_reason(&l, 1));
    g_tun_down_iface = NULL;
    ASSERT_STR_EQm("a node again: live, by itself", "live", live_reason(&l, 1));
    fake_rtnl_set_link_flags(l.kernel, 0x10);
    ASSERT_STR_EQm("a carrying tunnel leaves the link check", "no-interface", live_reason(&l, 1));
    fake_rtnl_set_link_flags(l.kernel, 0x1 | 0x10);
    g_tun_down_iface = "lo";
    firc_app_set_tunnel_down(l.app, NULL, NULL);
    ASSERT_STR_EQm("no tunnel reader: nothing is a tunnel", "live", live_reason(&l, 1));
    g_tun_down_iface = NULL;
    locked_app_down(&l);
    PASS();
}

TEST a_list_fetches_on_the_mark_of_a_tunnel_group_while_its_tunnel_carries(void) {
    locked_app_t l;
    ASSERT(locked_app_up(&l));
    fake_rtnl_set_link_flags(l.kernel, 0x1 | 0x10);
    firc_app_set_tunnel_down(l.app, fake_tunnel_down, NULL);
    g_tun_down_iface = NULL;
    firc_app_set_running(l.app, true);
    firc_group_t *g = activation_group(1, "a.example", NULL, NULL);
    free(g->iface);
    g->iface = strdup("tunvless0");
    uint64_t started = firc_app_nf_passes_for_test(l.app);
    ASSERT_EQ(FIRC_OK, firc_app_add_group(l.app, g));
    ASSERT(wait_written_after(&l, started));
    firc_app_nf_enter(l.app);
    uint32_t field = firc_ruleset_mark_field(firc_app_find_group_by_id(l.app, (firc_id_t){{1, 1, 1, 1}}));
    firc_app_nf_leave(l.app);
    ASSERT(field != 0);

    uint32_t mark = 0;
    bool carrying = firc_app_group_fetch_mark(l.app, (firc_id_t){{1, 1, 1, 1}}, &mark);
    uint32_t carrying_mark = mark;
    g_tun_down_iface = "tunvless0";
    bool down = firc_app_group_fetch_mark(l.app, (firc_id_t){{1, 1, 1, 1}}, &mark);
    g_tun_down_iface = NULL;
    firc_app_set_tunnel_down(l.app, NULL, NULL);
    ASSERT(carrying);
    ASSERT_EQ_FMT(FIRC_MARK_HANDLED | field, carrying_mark, "0x%x");
    ASSERT_FALSE(down);
    ASSERT_EQ_FMT(0u, mark, "0x%x");
    locked_app_down(&l);
    PASS();
}

static firc_sub_event_t *sync_event(firc_app_t *app, uint8_t tag, firc_sub_event_kind_t kind) {
    firc_sub_event_t *ev = calloc(1, sizeof(*ev));
    if (ev == NULL) { return NULL; }
    ev->kind = kind;
    ev->group_id = (firc_id_t){{tag, tag, tag, tag}};
    ev->list_id = list0(app, ev->group_id);
    ev->seq = 0;
    return ev;
}

/* Catches: sync STARTED or PROGRESS taking the lock that aborts a pass, or RESULT not taking it. */
TEST a_syncs_progress_does_not_interrupt_the_pass(void) {
    locked_app_t l;
    ASSERT(locked_app_up(&l));
    fake_rtnl_set_link_flags(l.kernel, 0x1 | 0x10);
    firc_app_set_running(l.app, true);
    ASSERT_EQ(FIRC_OK, firc_app_add_group(l.app, activation_group(1, "a.example", "https://x.example/l", "b.example")));
    firc_group_t *g = firc_ruleset_group_mut(firc_app_find_group_by_id(l.app, (firc_id_t){{1, 1, 1, 1}}));

    uint64_t before = firc_app_nf_enters_for_test(l.app);
    firc_app_on_sync_event(l.app, sync_event(l.app, 1, FIRC_SUB_EV_STARTED), 1000);
    ASSERT_EQ(FIRC_SUB_SYNC_FETCHING, g->lists[0]->sync_state);
    for (size_t i = 1; i <= 30; i++) {
        firc_sub_event_t *ev = sync_event(l.app, 1, FIRC_SUB_EV_PROGRESS);
        ASSERT(ev != NULL);
        ev->bytes = i * 1000;
        firc_app_on_sync_event(l.app, ev, 1000);
    }
    ASSERT_EQ_FMT((size_t)30000, g->lists[0]->sync_progress.bytes, "%zu");
    ASSERT_EQ_FMTm("no report took the interrupting lock", (unsigned long long)before,
                   (unsigned long long)firc_app_nf_enters_for_test(l.app), "%llu");

    firc_sub_event_t *res = sync_event(l.app, 1, FIRC_SUB_EV_RESULT);
    ASSERT(res != NULL);
    res->result = FIRC_SUB_RESULT_ERROR;
    res->err = FIRC_ERR_IO;
    firc_app_on_sync_event(l.app, res, 1000);
    ASSERT_EQ(FIRC_SUB_SYNC_ERROR, g->lists[0]->sync_state);
    ASSERT_EQ_FMTm("the result did", (unsigned long long)(before + 1),
                   (unsigned long long)firc_app_nf_enters_for_test(l.app), "%llu");
    locked_app_down(&l);
    PASS();
}

static size_t resident_bytes(void) {
    unsigned long size = 0, resident = 0;
    FILE *f = fopen("/proc/self/statm", "r");
    if (f == NULL) { return 0; }
    int n = fscanf(f, "%lu %lu", &size, &resident);
    fclose(f);
    return n == 2 ? (size_t)resident * (size_t)sysconf(_SC_PAGESIZE) : 0;
}

enum { FREED_BLOCKS = 256, FREED_BLOCK_BYTES = 64 * 1024 };

static void leave_freed_blocks(void) {
    static char *volatile block[FREED_BLOCKS];
    for (size_t i = 0; i < FREED_BLOCKS; i++) {
        block[i] = malloc(FREED_BLOCK_BYTES);
        if (block[i] != NULL) { memset(block[i], 1, FREED_BLOCK_BYTES); }
    }
    for (size_t i = 0; i < FREED_BLOCKS; i++) { free(block[i]); }
}

TEST a_finished_sync_returns_freed_memory(void) {
#if defined(__SANITIZE_ADDRESS__) || defined(__SANITIZE_THREAD__)
    SKIPm("a sanitizer's allocator keeps freed blocks");
#endif
    const size_t freed = (size_t)FREED_BLOCKS * FREED_BLOCK_BYTES;
    locked_app_t l;
    ASSERT(locked_app_up(&l));
    firc_app_set_running(l.app, true);
    ASSERT_EQ(FIRC_OK, firc_app_add_group(l.app, activation_group(1, "a.example", "https://x.example/l", "b.example")));
    firc_sub_event_t *progress = sync_event(l.app, 1, FIRC_SUB_EV_PROGRESS);
    firc_sub_event_t *result = sync_event(l.app, 1, FIRC_SUB_EV_RESULT);
    ASSERT(progress != NULL && result != NULL);
    result->result = FIRC_SUB_RESULT_ERROR;
    result->err = FIRC_ERR_IO;

    mallopt(M_MMAP_THRESHOLD, 2 * FREED_BLOCK_BYTES);
    mallopt(M_TRIM_THRESHOLD, 1 << 30);
    size_t before = resident_bytes();
    leave_freed_blocks();
    size_t held = resident_bytes();
    firc_app_on_sync_event(l.app, progress, 1000);
    size_t after_progress = resident_bytes();
    firc_app_on_sync_event(l.app, result, 1000);
    size_t after_result = resident_bytes();
    mallopt(M_TRIM_THRESHOLD, 2 * FREED_BLOCK_BYTES);
    locked_app_down(&l);

    if (held < before + freed / 2) { SKIPm("the allocator does not keep freed blocks"); }
    ASSERTm("progress leaves the heap alone", after_progress + freed / 4 > held);
    ASSERTm("the result returns it", after_result + freed / 2 < held);
    PASS();
}

/* Catches: list bookkeeping (sync asks, sweeps, url changes) taking the lock that aborts a pass. */
TEST a_lists_bookkeeping_does_not_interrupt_the_pass(void) {
    locked_app_t l;
    ASSERT(locked_app_up(&l));
    fake_rtnl_set_link_flags(l.kernel, 0x1 | 0x10);
    firc_app_set_running(l.app, true);
    ASSERT_EQ(FIRC_OK, firc_app_add_group(l.app, activation_group(1, "a.example", "https://x.example/l", "b.example")));
    firc_id_t gid = {{1, 1, 1, 1}};
    firc_group_t *g = firc_ruleset_group_mut(firc_app_find_group_by_id(l.app, gid));

    uint64_t before = firc_app_nf_enters_for_test(l.app);
    (void)firc_app_request_sync(l.app, gid, list0(l.app, gid));
    firc_app_request_sync_missing(l.app);
    firc_app_request_sync_due(l.app, 4000000000);
    ASSERT_EQ(FIRC_OK, firc_app_set_list_url(l.app, gid, list0(l.app, gid), "https://y.example/l"));
    ASSERT_STR_EQ("https://y.example/l", g->lists[0]->url);
    ASSERT_EQ_FMT((unsigned long long)before, (unsigned long long)firc_app_nf_enters_for_test(l.app), "%llu");
    locked_app_down(&l);
    PASS();
}

static bool two_list_worker_up(locked_app_t *l, firc_loop_t **loop, const char *url0) {
    if (firc_loop_create(loop) != FIRC_OK || !locked_app_up_with_loop(l, *loop)) { return false; }
    if (firc_app_start_list_worker(l->app) != FIRC_OK) { return false; }
    firc_group_t *g = activation_group(1, "a.example", NULL, NULL);
    if (test_group_add_list_at(g, url0) == NULL || test_group_add_list_at(g, "http://127.0.0.1:1/b") == NULL) {
        firc_group_free(g);
        return false;
    }
    for (size_t i = 0; i < g->n_lists; i++) { g->lists[i]->has_body_hash = true; }
    return firc_app_add_group(l->app, g) == FIRC_OK;
}

static firc_sub_sync_state_t list_state(locked_app_t *l, size_t at) {
    return firc_ruleset_group(firc_app_find_group_by_id(l->app, (firc_id_t){{1, 1, 1, 1}}))->lists[at]->sync_state;
}

TEST request_sync_group_queues_every_list(void) {
    locked_app_t l;
    firc_loop_t *loop = NULL;
    ASSERT(two_list_worker_up(&l, &loop, "http://127.0.0.1:1/a"));
    firc_id_t gid = {{1, 1, 1, 1}};
    ASSERT_EQ(FIRC_SUB_SYNC_IDLE, list_state(&l, 1));
    size_t queued = 0;
    ASSERT_EQ(FIRC_OK, firc_app_request_sync_group(l.app, gid, &queued));
    ASSERT_EQ_FMT((size_t)2, queued, "%zu");
    ASSERT_EQ(FIRC_SUB_SYNC_QUEUED, list_state(&l, 0));
    ASSERT_EQ(FIRC_SUB_SYNC_QUEUED, list_state(&l, 1));
    ASSERT(firc_app_group_syncing(firc_ruleset_group(firc_app_find_group_by_id(l.app, gid))));
    ASSERT_EQ(FIRC_OK, firc_app_add_group(l.app, activation_group(2, "b.example", NULL, NULL)));
    queued = 9;
    ASSERT_EQ(FIRC_ERR_NOENT, firc_app_request_sync_group(l.app, (firc_id_t){{2, 2, 2, 2}}, &queued));
    ASSERT_EQ_FMT((size_t)0, queued, "%zu");
    firc_app_stop_list_worker(l.app);
    locked_app_down(&l);
    firc_loop_destroy(loop);
    PASS();
}

TEST request_sync_group_tries_every_list_before_its_error(void) {
    locked_app_t l;
    firc_loop_t *loop = NULL;
    ASSERT(two_list_worker_up(&l, &loop, ""));
    size_t queued = 0;
    ASSERT_EQ(FIRC_ERR_INVAL, firc_app_request_sync_group(l.app, (firc_id_t){{1, 1, 1, 1}}, &queued));
    ASSERT_EQ_FMT((size_t)1, queued, "%zu");
    ASSERT_EQ(FIRC_SUB_SYNC_IDLE, list_state(&l, 0));
    ASSERT_EQ(FIRC_SUB_SYNC_QUEUED, list_state(&l, 1));
    ASSERT(firc_app_group_syncing(firc_ruleset_group(firc_app_find_group_by_id(l.app, (firc_id_t){{1, 1, 1, 1}}))));
    firc_app_stop_list_worker(l.app);
    locked_app_down(&l);
    firc_loop_destroy(loop);
    PASS();
}


static _Atomic uint32_t g_fetch_mark_seen;

static int record_fetch_mark(int fd, int level, int name, const void *val, socklen_t len) {
    if (level == SOL_SOCKET && name == SO_MARK) {
        uint32_t m = 0;
        memcpy(&m, val, sizeof(m));
        atomic_store(&g_fetch_mark_seen, m);
        return 0;
    }
    return setsockopt(fd, level, name, val, len);
}

TEST a_group_list_saved_into_a_live_group_fetches_on_its_mark(void) {
    locked_app_t l;
    firc_loop_t *loop = NULL;
    ASSERT_EQ(FIRC_OK, firc_loop_create(&loop));
    ASSERT(locked_app_up_with_loop(&l, loop));
    ASSERT_EQ(FIRC_OK, firc_app_start_list_worker(l.app));
    fake_rtnl_set_link_flags(l.kernel, 0x1 | 0x10);
    firc_app_set_running(l.app, true);
    firc_id_t gid = {{1, 1, 1, 1}};
    uint64_t started = firc_app_nf_passes_for_test(l.app);
    ASSERT_EQ(FIRC_OK, firc_app_add_group(l.app, activation_group(1, "a.example", NULL, NULL)));
    ASSERT(wait_written_after(&l, started));
    ASSERT_STR_EQ("live", live_reason(&l, 1));
    firc_app_nf_enter(l.app);
    uint32_t field = firc_ruleset_mark_field(firc_app_find_group_by_id(l.app, gid));
    firc_app_nf_leave(l.app);

    atomic_store(&g_fetch_mark_seen, 0);
    firc_sub_fetch_set_setsockopt_for_test(record_fetch_mark);
    firc_group_t *g = activation_group(1, "a.example", NULL, NULL);
    firc_group_list_t *list = test_group_add_list_at(g, "http://127.0.0.1:1/v");
    ASSERT(list != NULL);
    snprintf(list->fetch_via, sizeof list->fetch_via, "group");
    ASSERT_EQ(FIRC_OK, firc_app_update_group(l.app, gid, g));
    pthread_t th;
    ASSERT_EQ(0, pthread_create(&th, NULL, drain_loop, loop));
    uint32_t seen = 0;
    for (int waited = 0; waited < 5000 && seen == 0; waited += 10) {
        struct timespec ts = {0, 10 * 1000 * 1000};
        nanosleep(&ts, NULL);
        seen = atomic_load(&g_fetch_mark_seen);
    }
    firc_loop_stop(loop);
    pthread_join(th, NULL);
    firc_app_stop_list_worker(l.app);
    firc_sub_fetch_set_setsockopt_for_test(NULL);
    ASSERT_EQ_FMT(FIRC_MARK_HANDLED | field, seen, "0x%x");
    locked_app_down(&l);
    firc_loop_destroy(loop);
    PASS();
}

typedef struct {
    _Atomic uint32_t last;
    _Atomic int marked;
    _Atomic int marked_fd;
    _Atomic int marked_dead;
} mark_log_t;

static mark_log_t g_lookup_marks;

static int logged_set_mark(void *ud, int fd, uint32_t mark) {
    (void)ud;
    (void)fd;
    atomic_store(&g_lookup_marks.last, mark);
    if (mark != 0) {
        atomic_fetch_add(&g_lookup_marks.marked, 1);
        atomic_store(&g_lookup_marks.marked_fd, fd);
    }
    return 0;
}

static int open_unmarked(void *ud, int family, int type) {
    int fd = firc_dnsproxy_sock_ops_real.open(ud, family, type);
    int was = fd;
    if (fd >= 0) { atomic_compare_exchange_strong(&g_lookup_marks.marked_fd, &was, -1); }
    return fd;
}

static int connect_marked_nowhere(void *ud, int fd, const struct sockaddr *sa, socklen_t len) {
    if (fd != atomic_load(&g_lookup_marks.marked_fd)) { return connect_to_stub(ud, fd, sa, len); }
    struct sockaddr_in to = {.sin_family = AF_INET, .sin_port = htons((uint16_t)atomic_load(&g_lookup_marks.marked_dead)),
                             .sin_addr.s_addr = htonl(INADDR_LOOPBACK)};
    return connect(fd, (const struct sockaddr *)&to, sizeof(to));
}

typedef struct {
    resolver_stub_t stub;
    firc_loop_t *loop;
    firc_dnsproxy_t *proxy;
    locked_app_t l;
    app_dns_t ctx;
} lookup_rig_t;

static uint32_t g_rig_timeout_ms;

static bool lookup_rig_up(lookup_rig_t *r, bool silent) {
    memset(r, 0, sizeof(*r));
    if (!resolver_stub_start(&r->stub)) { return false; }
    if (silent) { atomic_store(&r->stub.stop, 1); }
    if (firc_loop_create(&r->loop) != FIRC_OK) { return false; }
    firc_dnsproxy_config_t pcfg;
    memset(&pcfg, 0, sizeof(pcfg));
    pcfg.listen_addr = "127.0.0.1";
    pcfg.listen_port = free_port();
    pcfg.upstream_addr = "127.0.0.1";
    pcfg.upstream_port = free_port();
    pcfg.timeout_ms = g_rig_timeout_ms != 0 ? g_rig_timeout_ms : 3000;
    pcfg.max_concurrent = 16;
    pcfg.max_idle_conns = 2;
    pcfg.hold_ms = 5000;
    if (firc_dnsproxy_create(&pcfg, r->loop, app_on_response, &r->ctx, &r->proxy) != FIRC_OK) { return false; }
    firc_dnsproxy_sock_ops_t ops = firc_dnsproxy_sock_ops_real;
    ops.set_mark = logged_set_mark;
    ops.open = open_unmarked;
    ops.connect = atomic_load(&g_lookup_marks.marked_dead) != 0 ? connect_marked_nowhere : connect_to_stub;
    ops.ud = &r->stub;
    firc_dnsproxy_set_sock_ops(r->proxy, &ops);
    g_app_proxy = r->proxy;
    if (!locked_app_up_with_loop(&r->l, r->loop)) { return false; }
    r->ctx.app = r->l.app;
    r->ctx.pipeline = r->l.pipeline;
    firc_dnsproxy_set_router(r->proxy, firc_resolve_router_decide, r->l.router);
    fake_rtnl_set_link_flags(r->l.kernel, 0x1 | 0x10);
    firc_app_set_running(r->l.app, true);
    atomic_store(&g_lookup_marks.last, 0);
    atomic_store(&g_lookup_marks.marked, 0);
    atomic_store(&g_lookup_marks.marked_fd, -1);
    return true;
}

static firc_id_t lookup_rig_group(lookup_rig_t *r, bool tunnel) {
    firc_group_t *g = make_group("media", true);
    firc_id_t id = g->id;
    firc_strset(&g->iface, "lo");
    firc_strset(&g->resolve.server, "192.0.2.53:53");
    g->resolve.tunnel = tunnel;
    firc_group_add_rule(g, make_rule());
    if (firc_app_add_group(r->l.app, g) != FIRC_OK) { return (firc_id_t){{0}}; }
    (void)wait_written_after(&r->l, 0);
    return id;
}

static void lookup_rig_down(lookup_rig_t *r) {
    locked_app_down(&r->l);
    firc_dnsproxy_destroy(r->proxy);
    firc_loop_destroy(r->loop);
    resolver_stub_stop(&r->stub);
}

typedef struct {
    lookup_rig_t *r;
    firc_id_t id;
    char addrs[256];
    bool ok;
    long took_ms;
    firc_cancel_t *cancel;
    const char *via;
    uint32_t via_mark;
} lookup_call_t;

static void *lookup_call(void *ud) {
    lookup_call_t *c = ud;
    struct timespec t0, t1;
    clock_gettime(CLOCK_MONOTONIC, &t0);
    c->ok = c->via != NULL ? firc_app_resolve_via_route(c->r->l.app, c->via, c->via_mark, c->cancel, "list.example.com",
                                                        c->addrs, sizeof c->addrs)
                           : firc_app_resolve_via_group(c->r->l.app, c->id, "list.example.com", c->cancel, c->addrs,
                                                        sizeof c->addrs);
    clock_gettime(CLOCK_MONOTONIC, &t1);
    c->took_ms = (t1.tv_sec - t0.tv_sec) * 1000L + (t1.tv_nsec - t0.tv_nsec) / 1000000L;
    while (firc_loop_post(c->r->loop, stop_the_loop, NULL) != FIRC_OK) { sched_yield(); }
    return NULL;
}

static bool lookup_run(lookup_rig_t *r, lookup_call_t *c) {
    pthread_t th;
    if (pthread_create(&th, NULL, lookup_call, c) != 0) { return false; }
    int guard = 0;
    (void)firc_loop_add_timer(r->loop, 15000, 0, stop_the_loop, r->loop, &guard);
    firc_err_t err = firc_loop_run(r->loop);
    pthread_join(th, NULL);
    return err == FIRC_OK;
}

static size_t dns_events_named(uint64_t since, const char *name) {
    size_t n = journal(since), c = 0;
    for (size_t i = 0; i < n; i++) {
        if (g_events[i].kind == FIRC_EVENT_DNS && strcmp(g_events[i].u.dns.name, name) == 0) { c++; }
    }
    return c;
}

TEST a_list_host_is_resolved_through_the_groups_resolver_on_its_mark(void) {
    lookup_rig_t r;
    ASSERT(lookup_rig_up(&r, false));
    firc_id_t id = lookup_rig_group(&r, true);
    firc_app_nf_enter(r.l.app);
    uint32_t mark = 0;
    bool routed = firc_app_group_fetch_mark(r.l.app, id, &mark);
    firc_app_nf_leave(r.l.app);
    ASSERT_EQ(FIRC_OK, firc_dnsproxy_start(r.proxy));
    uint64_t since = journal_mark();
    lookup_call_t c = {.r = &r, .id = id};
    ASSERT(lookup_run(&r, &c));
    int asked = atomic_load(&r.stub.received);
    uint32_t seen = atomic_load(&g_lookup_marks.last);
    size_t events = dns_events_named(since, "list.example.com");
    lookup_rig_down(&r);
    ASSERT(routed);
    ASSERT(c.ok);
    ASSERT_STR_EQ("93.184.216.34", c.addrs);
    ASSERT_EQ(1, asked);
    ASSERT_EQ_FMT(mark, seen, "0x%x");
    ASSERT_EQ((size_t)0, events);
    PASS();
}

TEST a_list_host_of_a_group_kept_on_the_common_upstream_is_asked_unmarked(void) {
    lookup_rig_t r;
    ASSERT(lookup_rig_up(&r, false));
    firc_id_t id = lookup_rig_group(&r, false);
    ASSERT_EQ(FIRC_OK, firc_dnsproxy_start(r.proxy));
    lookup_call_t c = {.r = &r, .id = id};
    ASSERT(lookup_run(&r, &c));
    int asked = atomic_load(&r.stub.received);
    int marked = atomic_load(&g_lookup_marks.marked);
    lookup_rig_down(&r);
    ASSERT(c.ok);
    ASSERT_STR_EQ("93.184.216.34", c.addrs);
    ASSERT_EQ(1, asked);
    ASSERT_EQ(0, marked);
    PASS();
}

static bool lookup_unusable(bool fallback, lookup_call_t *c, int *asked) {
    lookup_rig_t r;
    if (!lookup_rig_up(&r, false)) { return false; }
    firc_group_t *g = make_group("strict", true);
    firc_id_t id = g->id;
    firc_strset(&g->iface, "lo");
    firc_strset(&g->resolve.server, "[2001:db8::53]:53");
    g->resolve.fallback = fallback;
    firc_group_add_rule(g, make_rule());
    if (firc_app_add_group(r.l.app, g) != FIRC_OK) { return false; }
    (void)wait_written_after(&r.l, 0);
    if (firc_dnsproxy_start(r.proxy) != FIRC_OK) { return false; }
    c->r = &r;
    c->id = id;
    bool ran = lookup_run(&r, c);
    *asked = atomic_load(&r.stub.received);
    lookup_rig_down(&r);
    return ran;
}

TEST a_list_host_of_a_no_fallback_group_without_a_usable_resolver_is_not_resolved(void) {
    lookup_call_t c = {0};
    int asked = -1;
    ASSERT(lookup_unusable(false, &c, &asked));
    ASSERT_FALSE(c.ok);
    ASSERT_STR_EQ("", c.addrs);
    ASSERT_EQ(0, asked);
    lookup_call_t open = {0};
    ASSERT(lookup_unusable(true, &open, &asked));
    ASSERT(open.ok);
    ASSERT_STR_EQ("93.184.216.34", open.addrs);
    ASSERT_EQ(1, asked);
    PASS();
}

static bool lookup_shaped(int shape, char *addrs, size_t cap) {
    lookup_rig_t r;
    if (!lookup_rig_up(&r, false)) { return false; }
    firc_id_t id = lookup_rig_group(&r, true);
    atomic_store(&r.stub.shape, shape);
    if (firc_dnsproxy_start(r.proxy) != FIRC_OK) { return false; }
    lookup_call_t c = {.r = &r, .id = id};
    bool ran = lookup_run(&r, &c);
    lookup_rig_down(&r);
    snprintf(addrs, cap, "%s", c.ok ? c.addrs : "");
    return ran;
}

TEST an_address_owned_by_another_name_in_the_answer_is_not_taken(void) {
    char addrs[256];
    ASSERT(lookup_shaped(1, addrs, sizeof addrs));
    ASSERT_STR_EQ("93.184.216.34", addrs);
    PASS();
}

TEST an_address_at_the_end_of_the_cname_chain_is_taken(void) {
    char addrs[256];
    ASSERT(lookup_shaped(2, addrs, sizeof addrs));
    ASSERT_STR_EQ("1.2.3.4", addrs);
    PASS();
}

TEST a_late_fallback_inside_a_raised_proxy_timeout_still_resolves(void) {
    lookup_rig_t r;
    g_rig_timeout_ms = 7000;
    int silent = socket(AF_INET, SOCK_DGRAM, 0);
    struct sockaddr_in sa = {.sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK)};
    socklen_t sl = sizeof(sa);
    ASSERT(silent >= 0 && bind(silent, (struct sockaddr *)&sa, sizeof(sa)) == 0 &&
           getsockname(silent, (struct sockaddr *)&sa, &sl) == 0);
    atomic_store(&g_lookup_marks.marked_dead, ntohs(sa.sin_port));
    bool up = lookup_rig_up(&r, false);
    g_rig_timeout_ms = 0;
    atomic_store(&g_lookup_marks.marked_dead, 0);
    ASSERT(up);
    firc_id_t id = lookup_rig_group(&r, true);
    atomic_store(&r.stub.delay_ms, 5300);
    ASSERT_EQ(FIRC_OK, firc_dnsproxy_start(r.proxy));
    lookup_call_t c = {.r = &r, .id = id};
    ASSERT(lookup_run(&r, &c));
    int asked = atomic_load(&r.stub.received);
    lookup_rig_down(&r);
    close(silent);
    ASSERT_EQ(1, asked);
    ASSERT(c.ok);
    ASSERT_STR_EQ("93.184.216.34", c.addrs);
    ASSERT(c.took_ms > 5000);
    PASS();
}

static void *raise_later(void *ud) {
    sleep_ms(200);
    firc_cancel_raise(ud);
    return NULL;
}

TEST a_cancel_ends_the_resolve_wait_before_the_budget(void) {
    lookup_rig_t r;
    ASSERT(lookup_rig_up(&r, true));
    firc_id_t id = lookup_rig_group(&r, true);
    ASSERT_EQ(FIRC_OK, firc_dnsproxy_start(r.proxy));
    firc_cancel_t *cancel = firc_cancel_new();
    ASSERT(cancel != NULL);
    lookup_call_t c = {.r = &r, .id = id, .cancel = cancel};
    pthread_t th;
    ASSERT_EQ(0, pthread_create(&th, NULL, raise_later, cancel));
    ASSERT(lookup_run(&r, &c));
    pthread_join(th, NULL);
    lookup_rig_down(&r);
    firc_cancel_free(cancel);
    ASSERT_FALSE(c.ok);
    ASSERT(c.took_ms >= 150);
    ASSERT_LT(c.took_ms, 1500L);
    PASS();
}

TEST a_list_host_nobody_answers_gives_up_at_the_budget(void) {
    lookup_rig_t r;
    ASSERT(lookup_rig_up(&r, true));
    firc_id_t id = lookup_rig_group(&r, true);
    firc_app_set_resolve_budget_for_test(r.l.app, 300);
    ASSERT_EQ(FIRC_OK, firc_dnsproxy_start(r.proxy));
    lookup_call_t c = {.r = &r, .id = id};
    ASSERT(lookup_run(&r, &c));
    lookup_rig_down(&r);
    ASSERT_FALSE(c.ok);
    ASSERT_STR_EQ("", c.addrs);
    ASSERT(c.took_ms >= 250);
    ASSERT_LT(c.took_ms, 1500L);
    PASS();
}

typedef struct {
    int fd;
    uint16_t port;
    pthread_t th;
    _Atomic int release;
    _Atomic int sent_part;
    _Atomic int peer_closed;
    _Atomic int accepted;
} stall_srv_t;

static void *stall_serve(void *ud) {
    stall_srv_t *st = ud;
    int c = accept(st->fd, NULL, NULL);
    if (c < 0) { return NULL; }
    atomic_store(&st->accepted, 1);
    char buf[2048];
    size_t got = 0;
    while (got < sizeof buf - 1) {
        ssize_t n = recv(c, buf + got, sizeof buf - 1 - got, 0);
        if (n <= 0) { break; }
        got += (size_t)n;
        buf[got] = '\0';
        if (strstr(buf, "\r\n\r\n") != NULL) { break; }
    }
    static const char head[] = "HTTP/1.1 200 OK\r\nContent-Length: 40\r\n\r\none.example\n";
    (void)send(c, head, sizeof head - 1, MSG_NOSIGNAL);
    atomic_store(&st->sent_part, 1);
    for (int i = 0; i < 1000 && !atomic_load(&st->release); i++) {
        char b;
        if (recv(c, &b, 1, MSG_DONTWAIT) == 0) {
            atomic_store(&st->peer_closed, 1);
            break;
        }
        sleep_ms(10);
    }
    close(c);
    return NULL;
}

static bool stall_start(stall_srv_t *st) {
    memset(st, 0, sizeof(*st));
    st->fd = socket(AF_INET, SOCK_STREAM, 0);
    if (st->fd < 0) { return false; }
    struct sockaddr_in a = {.sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK)};
    socklen_t al = sizeof a;
    if (bind(st->fd, (struct sockaddr *)&a, sizeof a) != 0 || listen(st->fd, 1) != 0 ||
        getsockname(st->fd, (struct sockaddr *)&a, &al) != 0) {
        close(st->fd);
        return false;
    }
    st->port = ntohs(a.sin_port);
    return pthread_create(&st->th, NULL, stall_serve, st) == 0;
}

static void stall_stop(stall_srv_t *st) {
    atomic_store(&st->release, 1);
    shutdown(st->fd, SHUT_RDWR);
    pthread_join(st->th, NULL);
    close(st->fd);
}

typedef struct {
    firc_app_t *app;
    firc_group_t *g;
} group_edit_t;

static void apply_group_edit(firc_loop_t *loop, void *ud) {
    (void)loop;
    group_edit_t *e = ud;
    (void)firc_app_update_group(e->app, e->g->id, e->g);
}

typedef struct {
    firc_loop_t *loop;
    firc_app_t *app;
    firc_group_t *edit;
    sem_t done;
} routed_hook_t;

static void hook_on_loop(firc_loop_t *loop, void *ud) {
    (void)loop;
    routed_hook_t *k = ud;
    if (k->edit != NULL) {
        (void)firc_app_update_group(k->app, k->edit->id, k->edit);
    } else {
        firc_app_republish_resolve_routes(k->app);
    }
    sem_post(&k->done);
}

static void run_hook(void *ud) {
    routed_hook_t *k = ud;
    if (firc_loop_post(k->loop, hook_on_loop, k) != FIRC_OK) { return; }
    struct timespec ts;
    clock_gettime(CLOCK_REALTIME, &ts);
    ts.tv_sec += 5;
    (void)sem_timedwait(&k->done, &ts);
}

static bool group_change_between_route_and_fetch(bool disable, int *accepted, char *err_text, size_t cap) {
    stall_srv_t st;
    if (!stall_start(&st)) { return false; }
    locked_app_t l;
    firc_loop_t *loop = NULL;
    if (firc_loop_create(&loop) != FIRC_OK || !locked_app_up_with_loop(&l, loop)) { return false; }
    if (firc_app_start_list_worker(l.app) != FIRC_OK) { return false; }
    fake_rtnl_set_link_flags(l.kernel, 0x1 | 0x10);
    firc_app_set_running(l.app, true);
    firc_id_t gid = {{1, 1, 1, 1}};
    uint64_t started = firc_app_nf_passes_for_test(l.app);
    if (firc_app_add_group(l.app, activation_group(1, "a.example", NULL, NULL)) != FIRC_OK ||
        !wait_written_after(&l, started)) {
        return false;
    }
    char url[64];
    snprintf(url, sizeof url, "http://127.0.0.1:%u/stall", (unsigned)st.port);
    routed_hook_t k = {.loop = loop, .app = l.app};
    sem_init(&k.done, 0, 0);
    firc_group_t *g = activation_group(1, "a.example", NULL, NULL);
    firc_group_list_t *list = test_group_add_list_at(g, url);
    snprintf(list->fetch_via, sizeof list->fetch_via, "group");
    if (disable) {
        k.edit = activation_group(1, "a.example", NULL, NULL);
        firc_group_list_t *kl = test_group_add_list_at(k.edit, url);
        snprintf(kl->fetch_via, sizeof kl->fetch_via, "group");
        kl->id = list->id;
        k.edit->enable = false;
    }
    firc_sub_fetch_set_setsockopt_for_test(record_fetch_mark);
    firc_sub_worker_set_routed_hook_for_test(run_hook, &k);
    if (firc_app_update_group(l.app, gid, g) != FIRC_OK) { return false; }
    pthread_t th;
    pthread_create(&th, NULL, drain_loop, loop);
    for (int i = 0; i < 150 && !atomic_load(&st.accepted); i++) { sleep_ms(10); }
    sleep_ms(300);
    firc_loop_stop(loop);
    pthread_join(th, NULL);
    firc_app_stop_list_worker(l.app);
    firc_sub_worker_set_routed_hook_for_test(NULL, NULL);
    firc_sub_fetch_set_setsockopt_for_test(NULL);
    *accepted = atomic_load(&st.accepted);
    stall_stop(&st);
    const firc_group_t *now = firc_ruleset_group(firc_app_find_group_by_id(l.app, gid));
    snprintf(err_text, cap, "%s", now->lists[0]->sync_error);
    sem_destroy(&k.done);
    locked_app_down(&l);
    firc_loop_destroy(loop);
    return true;
}

TEST a_group_turned_off_between_its_route_and_the_fetch_gets_no_connection(void) {
    int accepted = -1;
    char err_text[256];
    ASSERT(group_change_between_route_and_fetch(true, &accepted, err_text, sizeof err_text));
    ASSERT_EQ(0, accepted);
    ASSERT_STR_EQ("the group's interface is not up", err_text);
    PASS();
}

TEST a_routed_group_republished_between_its_route_and_the_fetch_still_fetches(void) {
    int accepted = -1;
    char err_text[256];
    ASSERT(group_change_between_route_and_fetch(false, &accepted, err_text, sizeof err_text));
    ASSERT_EQ(1, accepted);
    PASS();
}

TEST a_group_turned_off_mid_download_cuts_its_list_transfer(void) {
    stall_srv_t st;
    ASSERT(stall_start(&st));
    locked_app_t l;
    firc_loop_t *loop = NULL;
    ASSERT_EQ(FIRC_OK, firc_loop_create(&loop));
    ASSERT(locked_app_up_with_loop(&l, loop));
    ASSERT_EQ(FIRC_OK, firc_app_start_list_worker(l.app));
    fake_rtnl_set_link_flags(l.kernel, 0x1 | 0x10);
    firc_app_set_running(l.app, true);
    firc_id_t gid = {{1, 1, 1, 1}};
    uint64_t started = firc_app_nf_passes_for_test(l.app);
    ASSERT_EQ(FIRC_OK, firc_app_add_group(l.app, activation_group(1, "a.example", NULL, NULL)));
    ASSERT(wait_written_after(&l, started));
    firc_sub_fetch_set_setsockopt_for_test(record_fetch_mark);
    char url[64];
    snprintf(url, sizeof url, "http://127.0.0.1:%u/stall", (unsigned)st.port);
    firc_group_t *g = activation_group(1, "a.example", NULL, NULL);
    firc_group_list_t *list = test_group_add_list_at(g, url);
    ASSERT(list != NULL);
    snprintf(list->fetch_via, sizeof list->fetch_via, "group");
    firc_id_t list_id = list->id;
    ASSERT_EQ(FIRC_OK, firc_app_update_group(l.app, gid, g));
    pthread_t th;
    ASSERT_EQ(0, pthread_create(&th, NULL, drain_loop, loop));
    for (int i = 0; i < 500 && !atomic_load(&st.sent_part); i++) { sleep_ms(10); }
    int part = atomic_load(&st.sent_part);
    sleep_ms(100);
    firc_group_t *off = activation_group(1, "a.example", NULL, NULL);
    firc_group_list_t *off_list = test_group_add_list_at(off, url);
    snprintf(off_list->fetch_via, sizeof off_list->fetch_via, "group");
    off_list->id = list_id;
    off->enable = false;
    group_edit_t e = {.app = l.app, .g = off};
    while (firc_loop_post(loop, apply_group_edit, &e) != FIRC_OK) { sched_yield(); }
    for (int i = 0; i < 300 && !atomic_load(&st.peer_closed); i++) { sleep_ms(10); }
    int closed = atomic_load(&st.peer_closed);
    sleep_ms(200);
    firc_loop_stop(loop);
    pthread_join(th, NULL);
    firc_app_stop_list_worker(l.app);
    firc_sub_fetch_set_setsockopt_for_test(NULL);
    stall_stop(&st);
    const firc_group_t *now = firc_ruleset_group(firc_app_find_group_by_id(l.app, gid));
    firc_sub_sync_state_t state = now->lists[0]->sync_state;
    char err_text[sizeof(((firc_group_list_t *)0)->sync_error)];
    snprintf(err_text, sizeof err_text, "%s", now->lists[0]->sync_error);
    locked_app_down(&l);
    firc_loop_destroy(loop);
    ASSERT(part);
    ASSERT(closed);
    ASSERT_EQ(FIRC_SUB_SYNC_ERROR, state);
    ASSERT_STR_EQ("the group's interface is not up", err_text);
    PASS();
}

typedef struct {
    stall_srv_t st;
    locked_app_t l;
    firc_loop_t *loop;
    pthread_t th;
    char url[64];
    firc_id_t list_id;
    int part;
} stalled_rig_t;

static bool stalled_up(stalled_rig_t *r, bool via) {
    memset(r, 0, sizeof(*r));
    if (!stall_start(&r->st) || firc_loop_create(&r->loop) != FIRC_OK || !locked_app_up_with_loop(&r->l, r->loop) ||
        firc_app_start_list_worker(r->l.app) != FIRC_OK) {
        return false;
    }
    fake_rtnl_set_link_flags(r->l.kernel, 0x1 | 0x10);
    firc_app_set_running(r->l.app, true);
    uint64_t started = firc_app_nf_passes_for_test(r->l.app);
    if (firc_app_add_group(r->l.app, activation_group(1, "a.example", NULL, NULL)) != FIRC_OK ||
        !wait_written_after(&r->l, started)) {
        return false;
    }
    firc_sub_fetch_set_setsockopt_for_test(record_fetch_mark);
    snprintf(r->url, sizeof r->url, "http://127.0.0.1:%u/stall", (unsigned)r->st.port);
    firc_group_t *g = activation_group(1, "a.example", NULL, NULL);
    firc_group_list_t *list = test_group_add_list_at(g, r->url);
    snprintf(list->fetch_via, sizeof list->fetch_via, "%s", via ? "group" : "wan");
    r->list_id = list->id;
    firc_id_t gid = {{1, 1, 1, 1}};
    if (firc_app_update_group(r->l.app, gid, g) != FIRC_OK) { return false; }
    if (pthread_create(&r->th, NULL, drain_loop, r->loop) != 0) { return false; }
    for (int i = 0; i < 500 && !atomic_load(&r->st.sent_part); i++) { sleep_ms(10); }
    r->part = atomic_load(&r->st.sent_part);
    sleep_ms(100);
    return true;
}

static const firc_group_list_t *stalled_stop(stalled_rig_t *r) {
    firc_loop_stop(r->loop);
    pthread_join(r->th, NULL);
    firc_app_stop_list_worker(r->l.app);
    firc_sub_fetch_set_setsockopt_for_test(NULL);
    stall_stop(&r->st);
    firc_id_t gid = {{1, 1, 1, 1}};
    return firc_ruleset_group(firc_app_find_group_by_id(r->l.app, gid))->lists[0];
}

static void stalled_down(stalled_rig_t *r) {
    locked_app_down(&r->l);
    firc_loop_destroy(r->loop);
}

static void republish_on_loop(firc_loop_t *loop, void *ud) {
    (void)loop;
    firc_app_republish_resolve_routes(ud);
}

TEST a_tunnel_going_down_mid_download_does_not_cut_the_list(void) {
    stalled_rig_t r;
    ASSERT(stalled_up(&r, true));
    g_tun_down_iface = "*";
    firc_app_set_tunnel_down(r.l.app, fake_tunnel_down, NULL);
    while (firc_loop_post(r.loop, republish_on_loop, r.l.app) != FIRC_OK) { sched_yield(); }
    sleep_ms(1500);
    int closed = atomic_load(&r.st.peer_closed);
    (void)stalled_stop(&r);
    firc_app_set_tunnel_down(r.l.app, NULL, NULL);
    g_tun_down_iface = NULL;
    stalled_down(&r);
    ASSERT(r.part);
    ASSERT_EQ(0, closed);
    PASS();
}

TEST a_group_turned_off_leaves_its_plain_list_download_alone(void) {
    stalled_rig_t r;
    ASSERT(stalled_up(&r, false));
    firc_group_t *off = activation_group(1, "a.example", NULL, NULL);
    firc_group_list_t *off_list = test_group_add_list_at(off, r.url);
    off_list->id = r.list_id;
    off->enable = false;
    group_edit_t e = {.app = r.l.app, .g = off};
    while (firc_loop_post(r.loop, apply_group_edit, &e) != FIRC_OK) { sched_yield(); }
    sleep_ms(1500);
    int closed = atomic_load(&r.st.peer_closed);
    (void)stalled_stop(&r);
    stalled_down(&r);
    ASSERT(r.part);
    ASSERT_EQ(0, closed);
    PASS();
}

static _Atomic int g_requeue_routed;
static _Atomic int g_requeue_down_calls;
static _Atomic uint32_t g_requeue_field = 0x10000u;

static bool requeue_fetch_mark(void *ud, firc_id_t id, uint32_t *mark) {
    (void)ud;
    (void)id;
    bool down = false;
    for (int n = atomic_load(&g_requeue_down_calls); n > 0 && !down;) {
        down = atomic_compare_exchange_weak(&g_requeue_down_calls, &n, n - 1);
    }
    *mark = !down && atomic_load(&g_requeue_routed) ? (FIRC_MARK_HANDLED | atomic_load(&g_requeue_field)) : 0;
    return *mark != 0;
}

typedef struct {
    firc_app_t *app;
    firc_id_t list_id;
    bool sync;
    firc_sub_sync_state_t state;
    char error[256];
    sem_t done;
} list_probe_t;

static void list_probe_on_loop(firc_loop_t *loop, void *ud) {
    (void)loop;
    list_probe_t *p = ud;
    firc_id_t gid = {{1, 1, 1, 1}};
    if (p->sync) {
        (void)firc_app_request_sync(p->app, gid, p->list_id);
    } else {
        const firc_group_list_t *l = firc_ruleset_group(firc_app_find_group_by_id(p->app, gid))->lists[0];
        p->state = l->sync_state;
        snprintf(p->error, sizeof p->error, "%s", l->sync_error);
    }
    sem_post(&p->done);
}

static bool list_probe_run(firc_loop_t *loop, list_probe_t *p, bool sync) {
    p->sync = sync;
    if (firc_loop_post(loop, list_probe_on_loop, p) != FIRC_OK) { return false; }
    struct timespec ts;
    clock_gettime(CLOCK_REALTIME, &ts);
    ts.tv_sec += 5;
    return sem_timedwait(&p->done, &ts) == 0;
}

TEST a_list_failed_on_a_down_group_is_fetched_when_the_group_is_routed_again(void) {
    stall_srv_t st;
    ASSERT(stall_start(&st));
    locked_app_t l;
    firc_loop_t *loop = NULL;
    ASSERT_EQ(FIRC_OK, firc_loop_create(&loop));
    ASSERT(locked_app_up_with_loop(&l, loop));
    ASSERT_EQ(FIRC_OK, firc_app_start_list_worker(l.app));
    fake_rtnl_set_link_flags(l.kernel, 0x1 | 0x10);
    firc_app_set_running(l.app, true);
    firc_id_t gid = {{1, 1, 1, 1}};
    uint64_t started = firc_app_nf_passes_for_test(l.app);
    ASSERT_EQ(FIRC_OK, firc_app_add_group(l.app, activation_group(1, "a.example", NULL, NULL)));
    ASSERT(wait_written_after(&l, started));
    atomic_store(&g_requeue_routed, 0);
    firc_app_set_fetch_mark_for_test(l.app, requeue_fetch_mark, NULL);
    firc_sub_fetch_set_setsockopt_for_test(record_fetch_mark);
    char url[64];
    snprintf(url, sizeof url, "http://127.0.0.1:%u/stall", (unsigned)st.port);
    firc_group_t *g = activation_group(1, "a.example", NULL, NULL);
    firc_group_list_t *list = test_group_add_list_at(g, url);
    snprintf(list->fetch_via, sizeof list->fetch_via, "group");
    list->has_body_hash = true;
    list->interval = 86400;
    list_probe_t p = {.app = l.app, .list_id = list->id};
    sem_init(&p.done, 0, 0);
    ASSERT_EQ(FIRC_OK, firc_app_update_group(l.app, gid, g));
    pthread_t th;
    ASSERT_EQ(0, pthread_create(&th, NULL, drain_loop, loop));
    bool asked = list_probe_run(loop, &p, true);
    for (int i = 0; i < 300 && p.state != FIRC_SUB_SYNC_ERROR; i++) {
        sleep_ms(10);
        (void)list_probe_run(loop, &p, false);
    }
    firc_sub_sync_state_t down_state = p.state;
    char down_error[256];
    snprintf(down_error, sizeof down_error, "%s", p.error);
    int early = atomic_load(&st.accepted);
    atomic_store(&g_requeue_routed, 1);
    while (firc_loop_post(loop, republish_on_loop, l.app) != FIRC_OK) { sched_yield(); }
    for (int i = 0; i < 300 && !atomic_load(&st.accepted); i++) { sleep_ms(10); }
    int accepted = atomic_load(&st.accepted);
    firc_loop_stop(loop);
    pthread_join(th, NULL);
    firc_app_stop_list_worker(l.app);
    firc_sub_fetch_set_setsockopt_for_test(NULL);
    stall_stop(&st);
    sem_destroy(&p.done);
    locked_app_down(&l);
    firc_loop_destroy(loop);
    ASSERT(asked);
    ASSERT_EQ(FIRC_SUB_SYNC_ERROR, down_state);
    ASSERT_STR_EQ("the group's interface is not up", down_error);
    ASSERT_EQ(0, early);
    ASSERT_EQ(1, accepted);
    PASS();
}

typedef struct {
    int fd;
    uint16_t port;
    pthread_t th;
    _Atomic int release;
    _Atomic int accepts;
    _Atomic int sent_part;
    int held[16];
} count_srv_t;

static void *count_serve(void *ud) {
    count_srv_t *st = ud;
    for (;;) {
        int c = accept(st->fd, NULL, NULL);
        if (c < 0) { return NULL; }
        int n = atomic_fetch_add(&st->accepts, 1);
        char buf[2048];
        (void)recv(c, buf, sizeof buf, 0);
        static const char head[] = "HTTP/1.1 200 OK\r\nContent-Length: 40\r\n\r\none.example\n";
        (void)send(c, head, sizeof head - 1, MSG_NOSIGNAL);
        atomic_store(&st->sent_part, 1);
        if (n < 16) {
            st->held[n] = c;
        } else {
            close(c);
        }
    }
}

static bool count_start(count_srv_t *st) {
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
    return pthread_create(&st->th, NULL, count_serve, st) == 0;
}

static void count_stop(count_srv_t *st) {
    atomic_store(&st->release, 1);
    shutdown(st->fd, SHUT_RDWR);
    pthread_join(st->th, NULL);
    close(st->fd);
    int n = atomic_load(&st->accepts);
    for (int i = 0; i < n && i < 16; i++) { close(st->held[i]); }
}

static void flap_on_loop(firc_loop_t *loop, void *ud) {
    (void)loop;
    atomic_store(&g_requeue_down_calls, 2);
    firc_app_republish_resolve_routes(ud);
}

typedef struct {
    count_srv_t st;
    locked_app_t l;
    firc_loop_t *loop;
    pthread_t th;
} late_rig_t;

static bool late_up(late_rig_t *r) {
    memset(r, 0, sizeof(*r));
    if (!count_start(&r->st) || firc_loop_create(&r->loop) != FIRC_OK || !locked_app_up_with_loop(&r->l, r->loop) ||
        firc_app_start_list_worker(r->l.app) != FIRC_OK) {
        return false;
    }
    fake_rtnl_set_link_flags(r->l.kernel, 0x1 | 0x10);
    firc_app_set_running(r->l.app, true);
    firc_id_t gid = {{1, 1, 1, 1}};
    uint64_t started = firc_app_nf_passes_for_test(r->l.app);
    if (firc_app_add_group(r->l.app, activation_group(1, "a.example", NULL, NULL)) != FIRC_OK ||
        !wait_written_after(&r->l, started)) {
        return false;
    }
    atomic_store(&g_requeue_routed, 1);
    atomic_store(&g_requeue_down_calls, 0);
    atomic_store(&g_requeue_field, 0x10000u);
    firc_app_set_fetch_mark_for_test(r->l.app, requeue_fetch_mark, NULL);
    firc_sub_fetch_set_setsockopt_for_test(record_fetch_mark);
    char url[64];
    snprintf(url, sizeof url, "http://127.0.0.1:%u/stall", (unsigned)r->st.port);
    firc_group_t *g = activation_group(1, "a.example", NULL, NULL);
    firc_group_list_t *list = test_group_add_list_at(g, url);
    snprintf(list->fetch_via, sizeof list->fetch_via, "group");
    list->interval = 86400;
    list->failed_fetches = 1;
    if (firc_app_update_group(r->l.app, gid, g) != FIRC_OK) { return false; }
    return pthread_create(&r->th, NULL, drain_loop, r->loop) == 0;
}

static int late_wait_accepts(late_rig_t *r, int want) {
    for (int i = 0; i < 300 && atomic_load(&r->st.accepts) < want; i++) { sleep_ms(10); }
    sleep_ms(100);
    return atomic_load(&r->st.accepts);
}

static void late_down(late_rig_t *r) {
    firc_loop_stop(r->loop);
    pthread_join(r->th, NULL);
    firc_app_stop_list_worker(r->l.app);
    firc_sub_fetch_set_setsockopt_for_test(NULL);
    count_stop(&r->st);
    locked_app_down(&r->l);
    firc_loop_destroy(r->loop);
}

static int late_flap(late_rig_t *r, int want) {
    while (firc_loop_post(r->loop, flap_on_loop, r->l.app) != FIRC_OK) { sched_yield(); }
    return late_wait_accepts(r, want);
}

TEST a_not_up_error_landing_after_the_group_is_back_is_fetched_again(void) {
    late_rig_t r;
    ASSERT(late_up(&r));
    int first = late_wait_accepts(&r, 1);
    int after = late_flap(&r, 2);
    late_down(&r);
    ASSERT_EQ(1, first);
    ASSERT_EQ(2, after);
    PASS();
}

TEST a_second_outage_after_the_late_requeue_is_fetched_again(void) {
    late_rig_t r;
    ASSERT(late_up(&r));
    int first = late_wait_accepts(&r, 1);
    int once = late_flap(&r, 2);
    int twice = late_flap(&r, 3);
    late_down(&r);
    ASSERT_EQ(1, first);
    ASSERT_EQ(2, once);
    ASSERT_EQ(3, twice);
    PASS();
}

TEST a_not_up_error_on_a_routed_group_is_requeued_only_once(void) {
    late_rig_t r;
    ASSERT(late_up(&r));
    int seen = 0;
    for (int round = 0; round < 6; round++) {
        int now = late_wait_accepts(&r, seen + 1);
        if (now == seen) { break; }
        seen = now;
        atomic_store(&g_requeue_field, atomic_load(&g_requeue_field) == 0x10000u ? 0x20000u : 0x10000u);
        while (firc_loop_post(r.loop, republish_on_loop, r.l.app) != FIRC_OK) { sched_yield(); }
    }
    late_down(&r);
    ASSERT_EQ(2, seen);
    PASS();
}

typedef struct {
    firc_app_t *app;
    size_t at;
    bool via;
    const char *error;
    uint64_t seq;
    firc_sub_sync_state_t state;
    sem_t done;
} list_set_t;

static void list_set_on_loop(firc_loop_t *loop, void *ud) {
    (void)loop;
    list_set_t *p = ud;
    firc_group_list_t *l = firc_ruleset_group(firc_app_find_group_by_id(p->app, (firc_id_t){{1, 1, 1, 1}}))->lists[p->at];
    if (p->error != NULL) {
        snprintf(l->fetch_via, sizeof l->fetch_via, "%s", p->via ? "group" : "wan");
        l->sync_state = FIRC_SUB_SYNC_ERROR;
        snprintf(l->sync_error, sizeof l->sync_error, "%s", p->error);
    }
    p->seq = l->sync_seq;
    p->state = l->sync_state;
    sem_post(&p->done);
}

static bool list_set_run(firc_loop_t *loop, list_set_t *p) {
    if (firc_loop_post(loop, list_set_on_loop, p) != FIRC_OK) { return false; }
    struct timespec ts;
    clock_gettime(CLOCK_REALTIME, &ts);
    ts.tv_sec += 5;
    return sem_timedwait(&p->done, &ts) == 0;
}

static void republish_and_settle(firc_loop_t *loop, firc_app_t *app) {
    while (firc_loop_post(loop, republish_on_loop, app) != FIRC_OK) { sched_yield(); }
    sleep_ms(300);
}

TEST a_republish_requeues_only_a_not_up_group_list_of_a_routed_group(void) {
    locked_app_t l;
    firc_loop_t *loop = NULL;
    ASSERT(two_list_worker_up(&l, &loop, "http://127.0.0.1:1/a"));
    atomic_store(&g_requeue_routed, 1);
    firc_app_set_fetch_mark_for_test(l.app, requeue_fetch_mark, NULL);
    pthread_t th;
    ASSERT_EQ(0, pthread_create(&th, NULL, drain_loop, loop));
    list_set_t a = {.app = l.app, .at = 0, .via = true, .error = "couldn't connect to server"};
    list_set_t b = {.app = l.app, .at = 1, .via = false, .error = "the group's interface is not up"};
    sem_init(&a.done, 0, 0);
    sem_init(&b.done, 0, 0);
    bool ok = list_set_run(loop, &a) && list_set_run(loop, &b);
    uint64_t a0 = a.seq, b0 = b.seq;
    republish_and_settle(loop, l.app);
    a.error = NULL;
    b.error = NULL;
    ok = ok && list_set_run(loop, &a) && list_set_run(loop, &b);
    uint64_t a_other = a.seq, b_plain = b.seq;
    firc_sub_sync_state_t a_state = a.state, b_state = b.state;
    a.error = "the group's interface is not up";
    atomic_store(&g_requeue_routed, 0);
    ok = ok && list_set_run(loop, &a);
    republish_and_settle(loop, l.app);
    a.error = NULL;
    ok = ok && list_set_run(loop, &a);
    uint64_t a_down = a.seq;
    atomic_store(&g_requeue_routed, 1);
    republish_and_settle(loop, l.app);
    ok = ok && list_set_run(loop, &a);
    uint64_t a_back = a.seq;
    firc_loop_stop(loop);
    pthread_join(th, NULL);
    firc_app_stop_list_worker(l.app);
    sem_destroy(&a.done);
    sem_destroy(&b.done);
    locked_app_down(&l);
    firc_loop_destroy(loop);
    ASSERT(ok);
    ASSERT_EQ_FMT((unsigned long long)a0, (unsigned long long)a_other, "%llu");
    ASSERT_EQ(FIRC_SUB_SYNC_ERROR, a_state);
    ASSERT_EQ_FMT((unsigned long long)b0, (unsigned long long)b_plain, "%llu");
    ASSERT_EQ(FIRC_SUB_SYNC_ERROR, b_state);
    ASSERT_EQ_FMT((unsigned long long)a0, (unsigned long long)a_down, "%llu");
    ASSERT_NEQ(a0, a_back);
    PASS();
}

TEST turning_fetch_via_group_on_mid_download_queues_the_list_again(void) {
    stalled_rig_t r;
    ASSERT(stalled_up(&r, false));
    firc_group_t *flip = activation_group(1, "a.example", NULL, NULL);
    firc_group_list_t *flip_list = test_group_add_list_at(flip, r.url);
    flip_list->id = r.list_id;
    snprintf(flip_list->fetch_via, sizeof flip_list->fetch_via, "group");
    group_edit_t e = {.app = r.l.app, .g = flip};
    while (firc_loop_post(r.loop, apply_group_edit, &e) != FIRC_OK) { sched_yield(); }
    sleep_ms(300);
    const firc_group_list_t *now = stalled_stop(&r);
    uint64_t seq = now->sync_seq;
    firc_sub_sync_state_t state = now->sync_state;
    bool via = strcmp(now->fetch_via, "group") == 0;
    stalled_down(&r);
    ASSERT(r.part);
    ASSERT(via);
    ASSERT_EQ(2u, seq);
    ASSERT_EQ(FIRC_SUB_SYNC_QUEUED, state);
    PASS();
}

static size_t journal_count_at(uint64_t since, firc_log_level_t level, const char *needle) {
    size_t n = journal(since), c = 0;
    for (size_t i = 0; i < n; i++) {
        if (g_events[i].kind == FIRC_EVENT_LOG && g_events[i].u.log.level == level &&
            strstr(g_events[i].u.log.text, needle) != NULL) {
            c++;
        }
    }
    return c;
}

static uint64_t g_rep_ms;
static uint64_t rep_clock(void) { return g_rep_ms; }

/* Catches: a group that cannot come up said at ERROR at once, not raised to ERROR after five minutes, or its coming up not said with the count. */
TEST a_failing_group_is_a_warning_then_an_error_and_an_end(void) {
    g_now_ms = 100000;
    g_app_mono = test_clock;
    g_rep_ms = 1000;
    firc_logrep_set_clock_for_test(rep_clock);
    firc_loop_t *loop = NULL;
    ASSERT_EQ(FIRC_OK, firc_loop_create(&loop));
    locked_app_t l;
    ASSERT(locked_app_up_with_loop(&l, loop));
    fake_rtnl_set_link_flags(l.kernel, 0x1 | 0x10);
    ASSERT_EQ(FIRC_OK, firc_app_add_group(l.app, activation_group(1, "a.example", NULL, NULL)));
    fake_rtnl_fail_times(l.kernel, RTM_NEWRULE, EPERM, 4);
    uint64_t mark = journal_mark();
    ASSERT_EQ(FIRC_OK, firc_app_start_groups(l.app, NULL));
    g_now_ms += 1000;
    firc_app_retry_groups(l.app, NULL);
    g_rep_ms += 5 * 60 * 1000 - 1;
    g_now_ms += 2000;
    firc_app_retry_groups(l.app, NULL);
    size_t early = journal_count_at(mark, FIRC_LOG_ERROR, "group \"g\"");
    g_rep_ms += 1;
    g_now_ms += 4000;
    firc_app_retry_groups(l.app, NULL);
    g_now_ms += 8000;
    firc_app_retry_groups(l.app, NULL);
    firc_logrep_set_clock_for_test(NULL);
    ASSERT_FALSEm("it came up, nothing left to retry", firc_app_retry_timer_for_test(l.app, NULL));
    ASSERT_EQ_FMTm("not before five minutes", (size_t)0, early, "%zu");
    ASSERT_EQ_FMT((size_t)1, journal_count_at(mark, FIRC_LOG_WARN, "group \"g\": ip rule: "), "%zu");
    ASSERT_EQ_FMT((size_t)1, journal_count_at(mark, FIRC_LOG_ERROR, "(still failing, 4 times for 5 min)"),
                  "%zu");
    ASSERT_EQ_FMT((size_t)2, journal_count_at(mark, FIRC_LOG_DEBUG, "group \"g\": ip rule: "), "%zu");
    ASSERT_EQ_FMT((size_t)1,
                  journal_count_at(mark, FIRC_LOG_INFO, "group \"g\": recovered after 4 failures over 5 min"),
                  "%zu");
    locked_app_down(&l);
    firc_loop_destroy(loop);
    PASS();
}

/* Catches: a failed group not retried on its own link-up, or retried before its spacing. */
TEST a_group_that_failed_comes_up_by_itself_on_link_up(void) {
    g_now_ms = 100000;
    g_app_mono = test_clock;
    locked_app_t l;
    ASSERT(locked_app_up_no_committer(&l));
    fake_rtnl_set_link_flags(l.kernel, 0x1 | 0x10);
    firc_id_t gid = {{1, 1, 1, 1}};
    ASSERT_EQ(FIRC_OK, firc_app_add_group(l.app, activation_group(1, "a.example", NULL, NULL)));
    fake_rtnl_fail_next_of(l.kernel, RTM_NEWRULE, EPERM);
    ASSERT_EQ(FIRC_OK, firc_app_start_groups(l.app, NULL));
    ASSERT_FALSEm("the refusal fired", fake_rtnl_failure_armed(l.kernel));
    ASSERT_STR_EQ("not-enabled", live_reason(&l, 1));
    ASSERT_EQ(FIRC_OK, firc_app_start_netfilter_committer(l.app));
    firc_app_pool_changed(l.app);
    ASSERT(wait_written_after(&l, 0));

    g_now_ms += 999;
    firc_app_retry_groups(l.app, "lo");
    ASSERT_STR_EQm("not due yet", "not-enabled", live_reason(&l, 1));
    g_now_ms += 1;
    firc_app_retry_groups(l.app, "eth9");
    ASSERT_STR_EQm("another interface", "not-enabled", live_reason(&l, 1));
    uint64_t started = firc_app_nf_passes_for_test(l.app);
    firc_app_retry_groups(l.app, "lo");
    ASSERT_STR_EQ("live", live_reason(&l, 1));
    ASSERTm("back in the view", view_owner(&l, "a.example") != NULL);
    ASSERT(wait_written_after(&l, started));
    ASSERT(group_fully_in(&l, gid));
    locked_app_down(&l);
    PASS();
}

/* Catches: retry spacing not doubling from 1 s or not capped at 60 s, or a warning on every try. */
TEST a_group_that_keeps_failing_is_retried_no_more_often_than_its_spacing(void) {
    g_now_ms = 100000;
    g_app_mono = test_clock;
    firc_loop_t *loop = NULL;
    ASSERT_EQ(FIRC_OK, firc_loop_create(&loop));
    locked_app_t l;
    ASSERT(locked_app_up_with_loop(&l, loop));
    fake_rtnl_set_link_flags(l.kernel, 0x1 | 0x10);
    ASSERT_EQ(FIRC_OK, firc_app_add_group(l.app, activation_group(1, "a.example", NULL, NULL)));
    fake_rtnl_fail_times(l.kernel, RTM_NEWRULE, EPERM, 1000);
    uint64_t mark = journal_mark();
    ASSERT_EQ(FIRC_OK, firc_app_start_groups(l.app, NULL));
    const uint64_t t0 = g_now_ms;
    static const struct { uint64_t at; size_t tries; uint64_t delay; } steps[] = {
        {0, 1, 1000},          {999, 1, 1000},        {1000, 2, 2000},     {2999, 2, 2000},
        {3000, 3, 4000},       {6999, 3, 4000},       {7000, 4, 8000},     {15000, 5, 16000},
        {31000, 6, 32000},     {63000, 7, 60000},     {123000, 8, 60000},
    };
    for (size_t i = 0; i < sizeof(steps) / sizeof(steps[0]); i++) {
        g_now_ms = t0 + steps[i].at;
        firc_app_retry_groups(l.app, NULL);
        static char what[64];
        snprintf(what, sizeof(what), "tries at +%llu ms", (unsigned long long)steps[i].at);
        ASSERT_EQ_FMTm(what, steps[i].tries, fake_rtnl_count(l.kernel, RTM_NEWRULE, 0), "%zu");
        uint64_t delay = 0;
        snprintf(what, sizeof(what), "timer at +%llu ms", (unsigned long long)steps[i].at);
        ASSERTm(what, firc_app_retry_timer_for_test(l.app, &delay));
        ASSERT_EQ_FMTm(what, (unsigned long long)steps[i].delay, (unsigned long long)delay, "%llu");
    }
    ASSERT_STR_EQ("not-enabled", live_reason(&l, 1));
    ASSERT_EQ_FMTm("one warning for the run", (size_t)1, journal_count_at(mark, FIRC_LOG_WARN, "trying again"), "%zu");
    ASSERT(firc_app_remove_group_by_id(l.app, (firc_id_t){{1, 1, 1, 1}}));
    ASSERT_FALSEm("no group left to retry, no timer", firc_app_retry_timer_for_test(l.app, NULL));
    locked_app_down(&l);
    firc_loop_destroy(loop);
    PASS();
}

/* Catches: no retry timer armed for a failed group, or one left armed once nothing fails. */
TEST a_failed_group_comes_up_on_its_timer_with_no_trigger(void) {
    g_now_ms = 100000;
    g_app_mono = test_clock;
    firc_loop_t *loop = NULL;
    ASSERT_EQ(FIRC_OK, firc_loop_create(&loop));
    locked_app_t l;
    ASSERT(locked_app_up_ex(&l, loop, tap_fake_open, false));
    fake_rtnl_set_link_flags(l.kernel, 0x1 | 0x10);
    ASSERT_EQ(FIRC_OK, firc_app_add_group(l.app, activation_group(1, "a.example", NULL, NULL)));
    fake_rtnl_fail_next_of(l.kernel, RTM_NEWRULE, EPERM);
    ASSERT_EQ(FIRC_OK, firc_app_start_groups(l.app, NULL));
    ASSERT_FALSEm("the refusal fired", fake_rtnl_failure_armed(l.kernel));
    ASSERT_STR_EQ("not-enabled", live_reason(&l, 1));
    uint64_t delay = 0;
    ASSERT(firc_app_retry_timer_for_test(l.app, &delay));
    ASSERT_EQ_FMT(1000ull, (unsigned long long)delay, "%llu");

    g_now_ms += 1000;
    ASSERT(run_loop_for(loop, 1500));
    ASSERT_STR_EQ("live", live_reason(&l, 1));
    ASSERT(view_owner(&l, "a.example") != NULL);
    ASSERT_FALSEm("nothing left to retry, no timer", firc_app_retry_timer_for_test(l.app, NULL));
    locked_app_down(&l);
    firc_loop_destroy(loop);
    PASS();
}

/* Catches: a failed edit continuing the old retry run instead of restarting at 1 s with a warning. */
TEST an_edit_that_fails_starts_a_fresh_run(void) {
    g_now_ms = 100000;
    g_app_mono = test_clock;
    firc_loop_t *loop = NULL;
    ASSERT_EQ(FIRC_OK, firc_loop_create(&loop));
    locked_app_t l;
    ASSERT(locked_app_up_with_loop(&l, loop));
    fake_rtnl_set_link_flags(l.kernel, 0x1 | 0x10);
    firc_id_t gid = {{1, 1, 1, 1}};
    ASSERT_EQ(FIRC_OK, firc_app_add_group(l.app, activation_group(1, "a.example", NULL, NULL)));
    uint64_t mark = journal_mark();
    fake_rtnl_fail_next_of(l.kernel, RTM_NEWRULE, EPERM);
    ASSERT_EQ(FIRC_OK, firc_app_start_groups(l.app, NULL));
    g_now_ms += 1000;
    fake_rtnl_fail_next_of(l.kernel, RTM_NEWRULE, EPERM);
    firc_app_retry_groups(l.app, NULL);
    ASSERT_FALSEm("the retry was refused", fake_rtnl_failure_armed(l.kernel));
    uint64_t delay = 0;
    ASSERT(firc_app_retry_timer_for_test(l.app, &delay));
    ASSERT_EQ_FMTm("fixture: the run got to 2 s", 2000ull, (unsigned long long)delay, "%llu");
    ASSERT_EQ_FMT((size_t)1, journal_count_at(mark, FIRC_LOG_WARN, "trying again"), "%zu");

    fake_rtnl_fail_next_of(l.kernel, RTM_NEWRULE, EPERM);
    ASSERT_EQ(FIRC_OK, firc_app_update_group(l.app, gid, activation_group(1, "b.example", NULL, NULL)));
    ASSERT_FALSEm("the edit was refused", fake_rtnl_failure_armed(l.kernel));
    ASSERT(firc_app_retry_timer_for_test(l.app, &delay));
    ASSERT_EQ_FMTm("a fresh run: 1 s", 1000ull, (unsigned long long)delay, "%llu");
    g_now_ms += 1000;
    fake_rtnl_fail_next_of(l.kernel, RTM_NEWRULE, EPERM);
    firc_app_retry_groups(l.app, NULL);
    ASSERT_FALSE(fake_rtnl_failure_armed(l.kernel));
    ASSERT_EQ_FMTm("and it warns again", (size_t)2, journal_count_at(mark, FIRC_LOG_WARN, "trying again"), "%zu");
    locked_app_down(&l);
    firc_loop_destroy(loop);
    PASS();
}

/* Catches: a rolled-out POST leaving its retry timer armed. */
TEST a_new_group_rolled_out_leaves_no_retry_timer(void) {
    g_now_ms = 100000;
    g_app_mono = test_clock;
    firc_loop_t *loop = NULL;
    ASSERT_EQ(FIRC_OK, firc_loop_create(&loop));
    locked_app_t l;
    ASSERT(locked_app_up_with_loop(&l, loop));
    fake_rtnl_set_link_flags(l.kernel, 0x1 | 0x10);
    firc_app_set_running(l.app, true);
    fake_rtnl_fail_next_of(l.kernel, RTM_NEWRULE, EPERM);
    ASSERT(firc_app_add_group(l.app, activation_group(1, "a.example", NULL, NULL)) != FIRC_OK);
    ASSERT_FALSEm("the refusal fired", fake_rtnl_failure_armed(l.kernel));
    ASSERT_EQ_FMT((size_t)0, firc_app_user_group_count(l.app), "%zu");
    ASSERT_FALSE(firc_app_retry_timer_for_test(l.app, NULL));
    locked_app_down(&l);
    firc_loop_destroy(loop);
    PASS();
}

/* Catches: a successful retry leaving the timer armed. */
TEST a_retry_that_holds_ends_the_run(void) {
    g_now_ms = 100000;
    g_app_mono = test_clock;
    firc_loop_t *loop = NULL;
    ASSERT_EQ(FIRC_OK, firc_loop_create(&loop));
    locked_app_t l;
    ASSERT(locked_app_up_with_loop(&l, loop));
    fake_rtnl_set_link_flags(l.kernel, 0x1 | 0x10);
    firc_id_t gid = {{1, 1, 1, 1}};
    ASSERT_EQ(FIRC_OK, firc_app_add_group(l.app, activation_group(1, "a.example", NULL, NULL)));
    uint64_t mark = journal_mark();
    fake_rtnl_fail_next_of(l.kernel, RTM_NEWRULE, EPERM);
    ASSERT_EQ(FIRC_OK, firc_app_start_groups(l.app, NULL));
    ASSERT(wait_written_after(&l, 0));
    g_now_ms += 1000;
    fake_rtnl_fail_next_of(l.kernel, RTM_NEWRULE, EPERM);
    firc_app_retry_groups(l.app, NULL);
    ASSERT_FALSE(fake_rtnl_failure_armed(l.kernel));
    g_now_ms += 2000;
    ASSERTm("the next try holds", firc_app_retry_groups(l.app, NULL));
    ASSERT_STR_EQ("live", live_reason(&l, 1));
    ASSERT_FALSEm("the run is over, no timer", firc_app_retry_timer_for_test(l.app, NULL));

    fake_rtnl_fail_next_of(l.kernel, RTM_NEWRULE, EPERM);
    ASSERT_EQ(FIRC_OK, firc_app_update_group(l.app, gid, activation_group(1, "b.example", NULL, NULL)));
    uint64_t delay = 0;
    ASSERT(firc_app_retry_timer_for_test(l.app, &delay));
    ASSERT_EQ_FMT(1000ull, (unsigned long long)delay, "%llu");
    g_now_ms += 1000;
    fake_rtnl_fail_next_of(l.kernel, RTM_NEWRULE, EPERM);
    firc_app_retry_groups(l.app, NULL);
    ASSERT_EQ_FMTm("one warning per run", (size_t)2, journal_count_at(mark, FIRC_LOG_WARN, "trying again"), "%zu");
    locked_app_down(&l);
    firc_loop_destroy(loop);
    PASS();
}

/* Catches: a pass report that does not retry the failed groups that are due. */
TEST a_group_that_failed_comes_up_by_itself_after_a_pass(void) {
    g_now_ms = 100000;
    g_app_mono = test_clock;
    firc_loop_t *loop = NULL;
    ASSERT_EQ(FIRC_OK, firc_loop_create(&loop));
    locked_app_t l;
    ASSERT(locked_app_up_with_loop(&l, loop));
    fake_rtnl_set_link_flags(l.kernel, 0x1 | 0x10);
    ASSERT_EQ(FIRC_OK, firc_app_add_group(l.app, activation_group(1, "a.example", NULL, NULL)));
    fake_rtnl_fail_next_of(l.kernel, RTM_NEWRULE, EPERM);
    ASSERT_EQ(FIRC_OK, firc_app_start_groups(l.app, NULL));
    ASSERT_FALSEm("the refusal fired", fake_rtnl_failure_armed(l.kernel));
    ASSERT_STR_EQ("not-enabled", live_reason(&l, 1));

    g_now_ms += 1000;
    firc_app_pool_changed(l.app);
    ASSERT(run_loop_for(loop, 800));
    ASSERT_STR_EQ("live", live_reason(&l, 1));
    ASSERT(view_owner(&l, "a.example") != NULL);
    locked_app_down(&l);
    firc_loop_destroy(loop);
    PASS();
}

/* Catches: groups reading not-written between a Save and its pass, or an owed pass read as a failure. */
TEST a_save_before_its_pass_still_reads_live(void) {
    locked_app_t l;
    ASSERT(locked_app_up(&l));
    fake_rtnl_set_link_flags(l.kernel, 0x1 | 0x10);
    firc_app_set_running(l.app, true);
    static const char *names[] = {"one.example", "two.example"};
    uint64_t started = firc_app_nf_passes_for_test(l.app);
    for (uint8_t t = 1; t <= 2; t++) {
        ASSERT_EQ(FIRC_OK, firc_app_add_group(l.app, activation_group(t, names[t - 1], NULL, NULL)));
    }
    ASSERT(wait_written_after(&l, started));

    firc_group_t **arr = calloc(2, sizeof(*arr));
    ASSERT(arr != NULL);
    for (uint8_t t = 1; t <= 2; t++) { arr[t - 1] = activation_group(t, names[t - 1], NULL, NULL); }
    firc_app_nf_enter(l.app);
    started = firc_app_nf_passes_for_test(l.app);
    uint64_t done = firc_app_nf_last_completed_pass_for_test(l.app);
    firc_err_t err = firc_app_replace_groups(l.app, arr, 2);
    const char *r1 = live_reason(&l, 1);
    const char *r2 = live_reason(&l, 2);
    firc_nfcommit_health_t h;
    firc_app_netfilter_health(l.app, &h);
    bool unwritten = firc_app_nf_last_completed_pass_for_test(l.app) == done;
    firc_app_nf_leave(l.app);

    ASSERT_EQ(FIRC_OK, err);
    ASSERTm("no pass landed while the lock was held", unwritten);
    ASSERT_STR_EQ("live", r1);
    ASSERT_STR_EQ("live", r2);
    ASSERT_FALSE(h.failing);
    ASSERTm("the pass the Save owed then completes", wait_written_after(&l, started));
    locked_app_down(&l);
    PASS();
}

/* Issues `name` an address from group `tag`'s chunk with a real address behind it, and tells the app. */
static bool issue(locked_app_t *l, const char *name, uint8_t tag, firc_ip_t *fake) {
    char gid[FIRC_ID_STR_LEN];
    firc_id_format((firc_id_t){{tag, tag, tag, tag}}, gid);
    const firc_ip_t real = {{93, 184, 216, 34}, 4};
    firc_app_nf_enter(l->app);
    bool ok = firc_fakeip_get(l->pool, name, gid, (int64_t)time(NULL), fake, NULL) == FIRC_OK &&
              firc_fakeip_set_reals(l->pool, name, gid, TNOW, &real, 1, NULL) == FIRC_OK;
    if (ok) { firc_app_pool_changed(l->app); }
    firc_app_nf_leave(l->app);
    return ok;
}

/* Whether the DNAT chain rewrites `fake` */
static bool dnat_has(locked_app_t *l, const firc_ip_t *fake) {
    char want[32];
    snprintf(want, sizeof(want), "-d %u.%u.%u.%u/32", fake->b[0], fake->b[1], fake->b[2], fake->b[3]);
    firc_app_nf_enter(l->app);
    firc_ipt_rule_t *const *rules = NULL;
    size_t n = 0;
    bool found = false;
    if (firc_fake_ipt_get_rules(l->fake, "nat", "FIRC_DNAT", &rules, &n)) {
        for (size_t i = 0; i < n && !found; i++) {
            char *text = firc_ipt_rule_string(rules[i]);
            found = text != NULL && strstr(text, want) != NULL;
            free(text);
        }
    }
    firc_app_nf_leave(l->app);
    return found;
}

/* firc_app_answer_ready for an A answer to a.example, as the proxy asks before releasing it. */
static bool answer_ready_for_a(locked_app_t *l, firc_ip_t *fake) {
    static const uint8_t name[] = {1, 'a', 7, 'e', 'x', 'a', 'm', 'p', 'l', 'e', 0};
    firc_dns_msg_t m = {0};
    firc_dns_question_t q = {0};
    memcpy(q.name, name, sizeof(name));
    q.name_len = sizeof(name);
    q.qtype = FIRC_DNS_TYPE_A;
    m.questions = &q;
    m.n_questions = 1;
    firc_dns_rr_t rr = {0};
    memcpy(rr.name, name, sizeof(name));
    rr.name_len = sizeof(name);
    rr.rtype = FIRC_DNS_TYPE_A;
    rr.rdata = fake->b;
    rr.rdata_len = fake->len;
    m.answers = &rr;
    m.n_answers = 1;
    firc_app_nf_enter(l->app);
    bool ready = firc_app_answer_ready(l->app, &m);
    firc_app_nf_leave(l->app);
    return ready;
}

static firc_group_t *named_group(uint8_t tag, const char *name, const char *host, const char *type,
                                 const char *prefix) {
    firc_group_t *g = activation_group(tag, host, NULL, NULL);
    free(g->name);
    g->name = strdup(name);
    if (prefix != NULL) { firc_group_add_rule(g, edit_rule(type, prefix)); }
    return g;
}

static firc_rule_t *tcp_rule(const char *type, const char *text) {
    firc_rule_t *r = edit_rule(type, text);
    r->proto = strdup("tcp");
    return r;
}

static firc_group_t *tcp_group(uint8_t tag, const char *name, const char *host, const char *type, const char *prefix) {
    firc_group_t *g = named_group(tag, name, host, NULL, NULL);
    firc_group_add_rule(g, tcp_rule(type, prefix));
    return g;
}

static firc_id_t tag_id(uint8_t tag) { return (firc_id_t){{tag, tag, tag, tag}}; }

static bool issue_unwritten(locked_app_t *l, const char *name, uint8_t tag, firc_ip_t *fake) {
    char gid[FIRC_ID_STR_LEN];
    firc_id_format(tag_id(tag), gid);
    const firc_ip_t real = {{93, 184, 216, 34}, 4};
    firc_app_nf_enter(l->app);
    bool ok = firc_fakeip_get(l->pool, name, gid, (int64_t)time(NULL), fake, NULL) == FIRC_OK &&
              firc_fakeip_set_reals(l->pool, name, gid, TNOW, &real, 1, NULL) == FIRC_OK &&
              firc_app_refresh_pool_snapshot(l->app) == FIRC_OK;
    firc_app_nf_leave(l->app);
    return ok;
}

static bool kernel_text_has(locked_app_t *l, firc_fake_ipt_t *fake, const char *needle) {
    static const char *const tables[] = {"filter", "mangle", "nat"};
    bool has = false;
    firc_app_nf_enter(l->app);
    for (size_t i = 0; i < 3 && !has; i++) {
        char *text = firc_fake_ipt_print(fake, tables[i]);
        has = text != NULL && strstr(text, needle) != NULL;
        free(text);
    }
    firc_app_nf_leave(l->app);
    return has;
}

typedef struct {
    int calls;
    int dev;
    char text[512];
    firc_app_t *app;
    size_t table_n;
} pin_rec_t;

static void rec_pins(uint8_t dev, const firc_ktcp_cmds_t *c, void *ud) {
    pin_rec_t *r = ud;
    r->calls++;
    r->dev = dev;
    r->table_n = firc_app_pin_table(r->app, dev)->n;
    snprintf(r->text, sizeof r->text, "%s", c->text != NULL ? c->text : "");
}

static bool pins_rig_up(locked_app_t *l, pin_rec_t *rec) {
    if (!v6_rig_up(l)) { return false; }
    memset(rec, 0, sizeof(*rec));
    rec->app = l->app;
    firc_app_ktcp_sink_t sink = {.ud = rec, .pins = rec_pins};
    firc_app_set_ktcp_sink(l->app, &sink);
    static const uint16_t none[FIRC_KTCP_DEVICES] = {0};
    char names[FIRC_KTCP_DEVICES][FIRC_KTCP_NAME_CAP] = {{0}};
    bool flags[FIRC_KTCP_DEVICES] = {false};
    snprintf(names[1], sizeof names[1], "tunvless1");
    snprintf(names[2], sizeof names[2], "tunvless2");
    flags[1] = true;
    firc_app_set_tunnels(l->app, none, (const char(*)[FIRC_KTCP_NAME_CAP])names, flags, k_no_v6);
    return true;
}

static firc_group_t *pin_group(uint8_t tag, const char *name, const char *rule, const char *tcp, const char *quic) {
    firc_group_t *g = make_group(name, true);
    g->id = tag_id(tag);
    static const char *const entries[] = {"tunvless1", "tunvless2"};
    firc_group_set_ifaces(g, entries, 2);
    firc_rule_t *r = edit_rule(FIRC_RULE_NAMESPACE, rule);
    if (tcp != NULL) { r->strategy_tcp = strdup(tcp); }
    if (quic != NULL) { r->strategy_quic = strdup(quic); }
    firc_group_add_rule(g, r);
    return g;
}

static bool issue_told(locked_app_t *l, const char *name, uint8_t tag) {
    firc_ip_t fake = {{0}, 0};
    if (!issue_unwritten(l, name, tag, &fake)) { return false; }
    firc_app_pin_issued(l->app, tag_id(tag), name);
    return true;
}

static bool take_name(locked_app_t *l, const char *name, uint8_t tag, firc_ip_t *fake) {
    char gid[FIRC_ID_STR_LEN];
    firc_id_format((firc_id_t){{tag, tag, tag, tag}}, gid);
    const firc_ip_t real = {{93, 184, 216, 34}, 4};
    return firc_fakeip_get(l->pool, name, gid, (int64_t)time(NULL), fake, NULL) == FIRC_OK &&
           firc_fakeip_set_reals(l->pool, name, gid, TNOW, &real, 1, NULL) == FIRC_OK;
}

static uint64_t snapped(locked_app_t *l) {
    firc_app_nf_enter(l->app);
    uint64_t gen = firc_fakeip_snapshot_gen(firc_app_rules_snapshot(l->app));
    firc_app_nf_leave(l->app);
    return gen;
}

static bool grown_rig_up(locked_app_t *l, firc_loop_t *loop) {
    if (!locked_app_up_with_loop(l, loop)) { return false; }
    fake_rtnl_set_link_flags(l->kernel, 0x1 | 0x10);
    firc_app_set_running(l->app, true);
    if (firc_app_add_group(l->app, activation_group(1, "a.example", NULL, NULL)) != FIRC_OK) { return false; }
    firc_app_pool_changed(l->app);
    return wait_written_after(l, 0);
}

static bool hooked_rig_up(locked_app_t *l) {
    if (!locked_app_up(l)) { return false; }
    fake_rtnl_set_link_flags(l->kernel, 0x1 | 0x10);
    firc_app_set_running(l->app, true);
    uint64_t started = firc_app_nf_passes_for_test(l->app);
    if (firc_app_add_group(l->app, activation_group(1, "a.example", NULL, NULL)) != FIRC_OK) { return false; }
    return wait_written_after(l, started);
}

static bool quiet_rig_up(locked_app_t *l) { return hooked_rig_up(l) && swept_after(l, sweeps(l)); }

static bool repaired_at_once(locked_app_t *l) {
    size_t before = sweeps(l);
    firc_app_tables_rewritten(l->app);
    for (int i = 0; i < 70 && sweeps(l) == before; i++) { sleep_ms(10); }
    return sweeps(l) > before;
}

TEST a_firmware_hook_with_every_table_as_left_gets_only_the_pass_after_the_quiet(void) {
    locked_app_t l;
    ASSERT(quiet_rig_up(&l));
    uint64_t passes = firc_app_nf_passes_for_test(l.app);
    ASSERT_FALSE(repaired_at_once(&l));
    ASSERT_EQ_FMT((unsigned long long)passes, (unsigned long long)firc_app_nf_passes_for_test(l.app), "%llu");
    ASSERT(wait_written_after(&l, passes));
    ASSERT_EQ_FMT((unsigned long long)passes + 1, (unsigned long long)firc_app_nf_passes_for_test(l.app), "%llu");
    locked_app_down(&l);
    PASS();
}

TEST a_firmware_hook_after_a_rewrite_is_answered_at_once(void) {
    for (int v6 = 0; v6 < 2; v6++) {
        locked_app_t l;
        ASSERT(quiet_rig_up(&l));
        firc_app_nf_enter(l.app);
        firc_fake_ipt_reset(v6 ? l.fake6 : l.fake);
        firc_app_nf_leave(l.app);
        ASSERT(repaired_at_once(&l));
        ASSERT(group_fully_in(&l, (firc_id_t){{1, 1, 1, 1}}));
        locked_app_down(&l);
    }
    PASS();
}

TEST a_rewrite_costs_one_repair_and_one_full_pass(void) {
    locked_app_t l;
    ASSERT(quiet_rig_up(&l));
    uint64_t passes = firc_app_nf_passes_for_test(l.app);
    firc_app_nf_enter(l.app);
    firc_fake_ipt_reset(l.fake);
    firc_app_nf_leave(l.app);
    firc_app_tables_rewritten(l.app);
    ASSERT(wait_written_after(&l, passes));
    ASSERT(wait_written_after(&l, passes + 1));
    sleep_ms(2500);
    ASSERT_EQ_FMT((unsigned long long)passes + 2, (unsigned long long)firc_app_nf_passes_for_test(l.app), "%llu");
    locked_app_down(&l);
    PASS();
}

TEST a_repair_reads_only_the_table_that_moved(void) {
    static const char *const foreign[] = {"-j", "ACCEPT"};
    const char *const *rules[] = {foreign, foreign, foreign};
    const size_t len[] = {2, 2, 2};
    locked_app_t l;
    ASSERT(quiet_rig_up(&l));
    firc_app_nf_enter(l.app);
    ASSERT_EQ(FIRC_OK, firc_fake_ipt_set_initial_rules(l.fake, "mangle", "PREROUTING", rules, len, 3));
    size_t at = strlen(firc_fake_ipt_reads_log(l.fake)), at6 = strlen(firc_fake_ipt_reads_log(l.fake6));
    firc_app_nf_leave(l.app);
    ASSERT(repaired_at_once(&l));
    firc_app_nf_enter(l.app);
    char *read = strdup(firc_fake_ipt_reads_log(l.fake) + at);
    size_t after6 = strlen(firc_fake_ipt_reads_log(l.fake6));
    firc_app_nf_leave(l.app);
    ASSERT_STR_EQ("mangle\n", read);
    ASSERT_EQ_FMT(at6, after6, "%zu");
    free(read);
    ASSERT(group_fully_in(&l, (firc_id_t){{1, 1, 1, 1}}));
    locked_app_down(&l);
    PASS();
}

TEST a_new_name_s_pass_over_a_rewritten_table_sweeps_too(void) {
    for (int v6 = 0; v6 < 2; v6++) {
        locked_app_t l;
        ASSERT(quiet_rig_up(&l));
        size_t before = sweeps(&l);
        uint64_t started = firc_app_nf_passes_for_test(l.app);
        firc_app_nf_enter(l.app);
        firc_fake_ipt_reset(v6 ? l.fake6 : l.fake);
        firc_app_pool_changed(l.app);
        firc_app_nf_leave(l.app);
        ASSERT(wait_written_after(&l, started));
        ASSERT(sweeps(&l) > before);
        locked_app_down(&l);
    }
    PASS();
}

typedef struct {
    firc_fake_ipt_t *wiped;
    firc_fake_ipt_t *mangled;
    size_t failing_commit;
    bool done;
} rewrite_t;

static void rewrite_once(void *ud) {
    static const char *const foreign[] = {"-j", "ACCEPT"};
    const char *const *rules[] = {foreign, foreign, foreign};
    const size_t len[] = {2, 2, 2};
    rewrite_t *w = ud;
    if (w->done) { return; }
    w->done = true;
    if (w->mangled != NULL) { (void)firc_fake_ipt_set_initial_rules(w->mangled, "mangle", "PREROUTING", rules, len, 3); }
    if (w->wiped == NULL) { return; }
    firc_fake_ipt_reset(w->wiped);
    if (w->failing_commit > 0) { firc_fake_ipt_fail_at_commit(w->wiped, w->failing_commit, FIRC_ERR_AGAIN); }
}

static bool rewritten_while_a_group_comes(locked_app_t *l, rewrite_t *w) {
    uint64_t started = firc_app_nf_passes_for_test(l->app);
    firc_app_nf_enter(l->app);
    firc_fake_ipt_on_write(l->fake, rewrite_once, w);
    firc_err_t err = firc_app_add_group(l->app, activation_group(2, "b.example", NULL, NULL));
    firc_app_nf_leave(l->app);
    return err == FIRC_OK && wait_written_after(l, started) && w->done;
}

TEST a_rewrite_in_the_middle_of_a_pass_is_followed_by_a_full_one(void) {
    for (int v6 = 0; v6 < 2; v6++) {
        locked_app_t l;
        ASSERT(quiet_rig_up(&l));
        size_t before = sweeps(&l);
        rewrite_t w = {.wiped = v6 ? l.fake6 : NULL, .mangled = v6 ? NULL : l.fake};
        ASSERT(rewritten_while_a_group_comes(&l, &w));
        ASSERT_EQ_FMT(before, sweeps(&l), "%zu");
        ASSERT(swept_after(&l, before));
        ASSERT(group_fully_in(&l, (firc_id_t){{1, 1, 1, 1}}));
        ASSERT(group_fully_in(&l, (firc_id_t){{2, 2, 2, 2}}));
        locked_app_down(&l);
    }
    PASS();
}

TEST a_rewrite_seen_by_a_pass_that_fails_still_gets_its_full_pass(void) {
    locked_app_t l;
    ASSERT(quiet_rig_up(&l));
    size_t before = sweeps(&l);
    rewrite_t w = {.wiped = l.fake6, .failing_commit = 3};
    uint64_t started = firc_app_nf_passes_for_test(l.app);
    ASSERT(rewritten_while_a_group_comes(&l, &w));
    ASSERT_FALSE(firc_fake_ipt_failure_armed(l.fake6));
    ASSERT(firc_app_nf_passes_for_test(l.app) >= started + 2);
    ASSERT_EQ_FMT(before, sweeps(&l), "%zu");
    ASSERT(swept_after(&l, before));
    locked_app_down(&l);
    PASS();
}

static bool foreign_first(locked_app_t *l, const char *table, const char *chain, const char *foreign, bool twice) {
    firc_app_nf_enter(l->app);
    firc_ipt_rule_t *const *cur = NULL;
    size_t n = 0, k = 1;
    bool ok = firc_fake_ipt_get_rules(l->fake, table, chain, &cur, &n) && n > 1 && n <= 16;
    const char *const *rules[17];
    size_t lens[17];
    for (size_t i = 0; ok && i < n; i++) {
        size_t at = strcmp(cur[i]->parts[cur[i]->n_parts - 1], foreign) == 0 ? 0 : k++;
        rules[at] = (const char *const *)cur[i]->parts;
        lens[at] = cur[i]->n_parts;
    }
    ok = ok && k == n;
    if (ok && twice) {
        rules[n] = rules[0];
        lens[n++] = lens[0];
    }
    ok = ok && firc_fake_ipt_set_initial_rules(l->fake, table, chain, rules, lens, n) == FIRC_OK;
    firc_app_nf_leave(l->app);
    return ok;
}

static bool first_rule_ends(locked_app_t *l, const char *table, const char *chain, const char *word) {
    firc_app_nf_enter(l->app);
    firc_ipt_rule_t *const *cur = NULL;
    size_t n = 0;
    bool ok = firc_fake_ipt_get_rules(l->fake, table, chain, &cur, &n) && n > 0 &&
              strcmp(cur[0]->parts[cur[0]->n_parts - 1], word) == 0;
    firc_app_nf_leave(l->app);
    return ok;
}

TEST a_foreign_rule_put_above_ours_goes_back_below_once_the_hooks_stop(void) {
    static const char *const dns[] = {"-p", "udp", "-m", "udp", "--dport", "53", "-j", "REDIRECT", "--to-ports", "5300"};
    static const char *const fwd[] = {"-p", "udp", "-j", "ACCEPT"};
    const char *const *one[] = {dns}, *const *two[] = {fwd};
    const size_t n_one[] = {10}, n_two[] = {4};
    locked_app_t l;
    ASSERT(hooked_rig_up(&l));
    firc_app_nf_enter(l.app);
    firc_fake_ipt_reset(l.fake);
    ASSERT_EQ(FIRC_OK, firc_fake_ipt_set_initial_rules(l.fake, "nat", "PREROUTING", one, n_one, 1));
    ASSERT_EQ(FIRC_OK, firc_fake_ipt_set_initial_rules(l.fake, "filter", "FORWARD", two, n_two, 1));
    firc_app_nf_leave(l.app);
    ASSERT(repaired_at_once(&l));
    ASSERT_FALSE(first_rule_ends(&l, "nat", "PREROUTING", "5300"));
    ASSERT_FALSE(first_rule_ends(&l, "filter", "FORWARD", "ACCEPT"));
    ASSERT(swept_after(&l, sweeps(&l)));

    ASSERT(foreign_first(&l, "nat", "PREROUTING", "5300", false));
    ASSERT(foreign_first(&l, "filter", "FORWARD", "ACCEPT", false));
    ASSERT(first_rule_ends(&l, "nat", "PREROUTING", "5300"));
    ASSERT(first_rule_ends(&l, "filter", "FORWARD", "ACCEPT"));
    firc_app_tables_rewritten(l.app);
    bool back = false;
    for (int i = 0; i < 400 && !back; i++) {
        sleep_ms(10);
        back = !first_rule_ends(&l, "nat", "PREROUTING", "5300") && !first_rule_ends(&l, "filter", "FORWARD", "ACCEPT");
    }
    ASSERT(back);

    ASSERT(foreign_first(&l, "nat", "PREROUTING", "5300", true));
    ASSERT(first_rule_ends(&l, "nat", "PREROUTING", "5300"));
    ASSERT(repaired_at_once(&l));
    ASSERT_FALSE(first_rule_ends(&l, "nat", "PREROUTING", "5300"));
    locked_app_down(&l);
    PASS();
}

TEST new_names_right_after_one_share_one_snapshot_and_all_get_their_rules(void) {
    firc_loop_t *loop = NULL;
    ASSERT_EQ(FIRC_OK, firc_loop_create(&loop));
    locked_app_t l;
    ASSERT(grown_rig_up(&l, loop));
    firc_ip_t one, two, three;

    ASSERT(take_name(&l, "one.a.example", 1, &one));
    firc_app_pool_grew(l.app);
    uint64_t first = snapped(&l);
    ASSERT_EQ_FMTm("the first name does not wait", (unsigned long long)firc_fakeip_gen(l.pool),
                   (unsigned long long)first, "%llu");
    ASSERT(take_name(&l, "two.a.example", 1, &two));
    firc_app_pool_grew(l.app);
    ASSERT(take_name(&l, "three.a.example", 1, &three));
    firc_app_pool_grew(l.app);
    ASSERT_EQ_FMTm("the names after it take no snapshot each", (unsigned long long)first,
                   (unsigned long long)snapped(&l), "%llu");

    ASSERT(run_loop_for(loop, 400));
    ASSERT_EQ_FMTm("the last name is not forgotten", (unsigned long long)firc_fakeip_gen(l.pool),
                   (unsigned long long)snapped(&l), "%llu");
    bool written = false;
    for (int i = 0; i < 500 && !written; i++) {
        written = dnat_has(&l, &one) && dnat_has(&l, &two) && dnat_has(&l, &three);
        if (!written) { sleep_ms(10); }
    }
    ASSERT(written);
    locked_app_down(&l);
    firc_loop_destroy(loop);
    PASS();
}

static void slow_once(void *ud) {
    bool *done = ud;
    if (*done) { return; }
    *done = true;
    sleep_ms(1500);
}

TEST new_names_after_a_slow_pass_have_their_rules_before_the_answers_go(void) {
    firc_loop_t *loop = NULL;
    ASSERT_EQ(FIRC_OK, firc_loop_create(&loop));
    locked_app_t l;
    ASSERT(grown_rig_up(&l, loop));
    firc_ip_t zero, one, two;
    bool slow = false;
    ASSERT(take_name(&l, "zero.a.example", 1, &zero));
    firc_app_nf_enter(l.app);
    firc_fake_ipt_on_write(l.fake, slow_once, &slow);
    uint64_t started = firc_app_nf_passes_for_test(l.app);
    firc_app_nf_leave(l.app);
    firc_app_pool_changed(l.app);
    ASSERT(wait_written_after(&l, started));
    ASSERT(slow);
    ASSERT(take_name(&l, "one.a.example", 1, &one));
    firc_app_pool_grew(l.app);
    ASSERT(take_name(&l, "two.a.example", 1, &two));
    firc_app_pool_grew(l.app);
    ASSERT(run_loop_for(loop, 700));
    ASSERT(dnat_has(&l, &one));
    ASSERT(dnat_has(&l, &two));
    locked_app_down(&l);
    firc_loop_destroy(loop);
    PASS();
}

TEST a_new_name_after_a_quiet_stretch_takes_its_snapshot_at_once(void) {
    firc_loop_t *loop = NULL;
    ASSERT_EQ(FIRC_OK, firc_loop_create(&loop));
    locked_app_t l;
    ASSERT(grown_rig_up(&l, loop));
    firc_ip_t fake;
    ASSERT(take_name(&l, "one.a.example", 1, &fake));
    firc_app_pool_grew(l.app);
    ASSERT(run_loop_for(loop, 400));
    ASSERT(take_name(&l, "two.a.example", 1, &fake));
    firc_app_pool_grew(l.app);
    ASSERT_EQ_FMT((unsigned long long)firc_fakeip_gen(l.pool), (unsigned long long)snapped(&l), "%llu");
    locked_app_down(&l);
    firc_loop_destroy(loop);
    PASS();
}

TEST a_pool_change_takes_its_snapshot_at_once_even_right_after_a_new_name(void) {
    firc_loop_t *loop = NULL;
    ASSERT_EQ(FIRC_OK, firc_loop_create(&loop));
    locked_app_t l;
    ASSERT(grown_rig_up(&l, loop));
    firc_ip_t fake;
    ASSERT(take_name(&l, "one.a.example", 1, &fake));
    firc_app_pool_grew(l.app);
    ASSERT(take_name(&l, "two.a.example", 1, &fake));
    firc_app_pool_changed(l.app);
    ASSERT_EQ_FMT((unsigned long long)firc_fakeip_gen(l.pool), (unsigned long long)snapped(&l), "%llu");
    locked_app_down(&l);
    firc_loop_destroy(loop);
    PASS();
}

TEST a_new_name_without_a_loop_takes_its_snapshot_at_once(void) {
    locked_app_t l;
    ASSERT(grown_rig_up(&l, NULL));
    firc_ip_t fake;
    for (int i = 0; i < 2; i++) {
        ASSERT(take_name(&l, i == 0 ? "one.a.example" : "two.a.example", 1, &fake));
        firc_app_pool_grew(l.app);
        ASSERT_EQ_FMT((unsigned long long)firc_fakeip_gen(l.pool), (unsigned long long)snapped(&l), "%llu");
    }
    locked_app_down(&l);
    PASS();
}

TEST no_pin_on_a_desync_group_walks_nothing(void) {
    locked_app_t l;
    pin_rec_t rec;
    ASSERT(pins_rig_up(&l, &rec));
    ASSERT_EQ(FIRC_OK, firc_app_add_group(l.app, pin_group(7, "seven", "cut7.test", NULL, NULL)));
    ASSERT(issue_told(&l, "cut7.test", 7));
    firc_app_pool_changed(l.app);
    ASSERT_EQ_FMT((size_t)0, firc_app_pin_walked_for_test(l.app), "%zu");
    firc_group_t *off = pin_group(8, "eight", "cut8.test", "golden:3", NULL);
    static const char *const vless[] = {"tunvless2"};
    firc_group_set_ifaces(off, vless, 1);
    ASSERT_EQ(FIRC_OK, firc_app_add_group(l.app, off));
    ASSERT(issue_told(&l, "cut8.test", 8));
    firc_app_pool_changed(l.app);
    ASSERT_EQ_FMT((size_t)0, firc_app_pin_walked_for_test(l.app), "%zu");
    ASSERT_EQ(0, rec.calls);
    locked_app_down(&l);
    PASS();
}

TEST a_pool_change_walks_only_after_names_left_the_pool(void) {
    locked_app_t l;
    pin_rec_t rec;
    ASSERT(pins_rig_up(&l, &rec));
    ASSERT_EQ(FIRC_OK, firc_app_add_group(l.app, pin_group(7, "seven", "test", "golden:3", NULL)));
    firc_ip_t fake = {{0}, 0};
    ASSERT(issue_unwritten(&l, "cut6.test", 7, &fake));
    firc_app_pool_changed(l.app);
    ASSERT_EQ(1, rec.calls);
    ASSERT_STR_EQ("pins\ncut6.test tcp=golden:3\n\n", rec.text);
    size_t walked = firc_app_pin_walked_for_test(l.app);
    ASSERT(walked > 0);
    ASSERT(issue_told(&l, "cut7.test", 7));
    ASSERT_EQ(2, rec.calls);
    ASSERT_STR_EQ("pins\ncut7.test tcp=golden:3\n\n", rec.text);
    firc_app_pool_changed(l.app);
    ASSERT_EQ(2, rec.calls);
    ASSERT_EQ_FMT(walked, firc_app_pin_walked_for_test(l.app), "%zu");
    firc_app_nf_enter(l.app);
    firc_fakeip_reclaim(l.pool, (int64_t)time(NULL) + 400 * INT64_C(86400));
    firc_app_nf_leave(l.app);
    ASSERT_EQ(3, rec.calls);
    ASSERT_STR_EQ("pins\ncut6.test -\ncut7.test -\n\n", rec.text);
    ASSERT_EQ_FMT((size_t)0, firc_app_pin_table(l.app, 1)->n, "%zu");
    firc_app_pool_changed(l.app);
    ASSERT_EQ(3, rec.calls);
    ASSERT_EQ_FMT(walked, firc_app_pin_walked_for_test(l.app), "%zu");
    locked_app_down(&l);
    PASS();
}

static const char *or_null(const char *s) { return s != NULL ? s : "(null)"; }

TEST a_dropped_group_settles_a_conflict_without_a_walk(void) {
    locked_app_t l;
    pin_rec_t rec;
    ASSERT(pins_rig_up(&l, &rec));
    ASSERT_EQ(FIRC_OK, firc_app_add_group(l.app, pin_group(8, "a", "x.test", "golden:3", NULL)));
    ASSERT_EQ(FIRC_OK, firc_app_add_group(l.app, pin_group(9, "b", "test", NULL, NULL)));
    ASSERT(issue_told(&l, "x.test", 8));
    ASSERT(issue_told(&l, "x.test", 9));
    ASSERT(issue_told(&l, "y.test", 9));
    ASSERT_STR_EQ("pins\nx.test tcp=!\n\n", rec.text);
    static const char clash[] = "name x.test is pinned differently by groups a and b on tunvless1";
    char buf[512];
    const firc_group_t *ga = firc_ruleset_group(firc_app_find_group_by_id(l.app, tag_id(8)));
    const firc_group_t *gb = firc_ruleset_group(firc_app_find_group_by_id(l.app, tag_id(9)));
    ASSERT_STR_EQ(clash, or_null(firc_app_pin_clash(l.app, ga, ga->rules[0], buf, sizeof buf)));
    ASSERT_STR_EQ(clash, or_null(firc_app_pin_clash(l.app, gb, gb->rules[0], buf, sizeof buf)));
    int calls = rec.calls;
    size_t walked = firc_app_pin_walked_for_test(l.app);
    char gid[FIRC_ID_STR_LEN];
    firc_id_format(tag_id(9), gid);
    firc_app_nf_enter(l.app);
    firc_fakeip_drop_group(l.pool, gid, (int64_t)time(NULL));
    firc_app_nf_leave(l.app);
    ASSERT_EQ(calls + 1, rec.calls);
    ASSERT_STR_EQ("pins\nx.test tcp=golden:3\n\n", rec.text);
    ASSERT_EQ_FMT(walked, firc_app_pin_walked_for_test(l.app), "%zu");
    ASSERT_STR_EQ("golden:3", firc_pin_table_find(firc_app_pin_table(l.app, 1), "x.test")->tcp);
    ASSERT_EQ(NULL, firc_app_pin_clash(l.app, ga, ga->rules[0], buf, sizeof buf));
    locked_app_down(&l);
    PASS();
}

static size_t a_answers_for(firc_dns_pipeline_t *pl, const char *const *labels, size_t n_labels) {
    uint8_t b[160] = {0x42, 0x43, 0x81, 0x80, 0, 1, 0, 1, 0, 0, 0, 0};
    size_t p = 12;
    for (size_t i = 0; i < n_labels; i++) {
        size_t l = strlen(labels[i]);
        b[p++] = (uint8_t)l;
        memcpy(b + p, labels[i], l);
        p += l;
    }
    const uint8_t tail[] = {0, 0, 1, 0, 1, 0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 93, 184, 216, 34};
    memcpy(b + p, tail, sizeof(tail));
    p += sizeof(tail);
    firc_dns_msg_t *m = NULL;
    if (firc_dns_msg_parse(b, p, &m) != FIRC_OK) { return 99; }
    (void)firc_dns_pipeline_handle_message(pl, m, 1000, NULL, NULL);
    size_t n = m->n_answers;
    firc_dns_msg_free(m);
    return n;
}

TEST an_answer_through_the_pipeline_sends_its_pinned_name(void) {
    locked_app_t l;
    pin_rec_t rec;
    ASSERT(pins_rig_up(&l, &rec));
    ASSERT_EQ(FIRC_OK, firc_app_add_group(l.app, pin_group(7, "seven", "test", "user:seven", NULL)));
    static const char *const name[] = {"cut7", "test"};
    ASSERT_EQ_FMT((size_t)1, a_answers_for(l.pipeline, name, 2), "%zu");
    ASSERT_EQ(1, rec.calls);
    ASSERT_EQ(1, rec.dev);
    ASSERT_STR_EQ("pins\ncut7.test tcp=user:seven\n\n", rec.text);
    ASSERT_EQ_FMT((size_t)1, firc_app_pin_table(l.app, 1)->n, "%zu");
    locked_app_down(&l);
    PASS();
}

TEST a_pinned_name_is_sent_and_withdrawn_when_its_group_moves(void) {
    locked_app_t l;
    pin_rec_t rec;
    ASSERT(pins_rig_up(&l, &rec));
    ASSERT_EQ(FIRC_OK, firc_app_add_group(l.app, pin_group(7, "seven", "cut7.test", "user:seven", NULL)));
    ASSERT(issue_told(&l, "cut7.test", 7));
    ASSERT_EQ(1, rec.calls);
    ASSERT_EQ(1, rec.dev);
    ASSERT_STR_EQ("pins\ncut7.test tcp=user:seven\n\n", rec.text);
    ASSERT_EQ_FMT((size_t)1, firc_app_pin_table(l.app, 1)->n, "%zu");
    ASSERT_EQ(FIRC_OK, firc_app_move_group(l.app, tag_id(7), 1, false));
    ASSERT_EQ(2, rec.calls);
    ASSERT_EQ(1, rec.dev);
    ASSERT_STR_EQ("pins\ncut7.test -\n\n", rec.text);
    ASSERT_EQ_FMT((size_t)0, rec.table_n, "%zu");
    ASSERT_EQ_FMT((size_t)0, firc_app_pin_table(l.app, 1)->n, "%zu");
    ASSERT_EQ(FIRC_OK, firc_app_move_group(l.app, tag_id(7), 0, false));
    ASSERT_EQ(3, rec.calls);
    ASSERT_STR_EQ("pins\ncut7.test tcp=user:seven\n\n", rec.text);
    ASSERT_EQ_FMT((size_t)1, rec.table_n, "%zu");
    locked_app_down(&l);
    PASS();
}

TEST a_tunnel_that_stops_being_desync_withdraws_its_pins(void) {
    locked_app_t l;
    pin_rec_t rec;
    ASSERT(pins_rig_up(&l, &rec));
    ASSERT_EQ(FIRC_OK, firc_app_add_group(l.app, pin_group(7, "seven", "cut7.test", "user:seven", NULL)));
    ASSERT(issue_told(&l, "cut7.test", 7));
    ASSERT_EQ(1, rec.calls);
    set_desync_dev(l.app, 1, "tunvless1", false);
    ASSERT_EQ(2, rec.calls);
    ASSERT_STR_EQ("pins\ncut7.test -\n\n", rec.text);
    set_desync_dev(l.app, 1, "tunvless1", true);
    ASSERT_EQ(3, rec.calls);
    ASSERT_STR_EQ("pins\ncut7.test tcp=user:seven\n\n", rec.text);
    locked_app_down(&l);
    PASS();
}

TEST groups_pinning_one_name_differently_fail_that_proto_closed(void) {
    locked_app_t l;
    pin_rec_t rec;
    ASSERT(pins_rig_up(&l, &rec));
    ASSERT_EQ(FIRC_OK, firc_app_add_group(l.app, pin_group(8, "a", "x.test", "golden:3", NULL)));
    ASSERT_EQ(FIRC_OK, firc_app_add_group(l.app, pin_group(9, "b", "x.test", NULL, NULL)));
    uint64_t mark = journal_mark();
    ASSERT(issue_told(&l, "x.test", 8));
    ASSERT_EQ(1, rec.calls);
    ASSERT_STR_EQ("pins\nx.test tcp=golden:3\n\n", rec.text);
    ASSERT(issue_told(&l, "x.test", 9));
    ASSERT_EQ(2, rec.calls);
    ASSERT_STR_EQ("pins\nx.test tcp=!\n\n", rec.text);
    static const char warn[] = "name x.test is pinned differently by groups a and b on tunvless1; its tcp fails closed";
    ASSERT_EQ_FMT((size_t)1, journal_count_at(mark, FIRC_LOG_WARN, warn), "%zu");
    firc_app_pin_issued(l.app, tag_id(9), "x.test");
    firc_app_pool_changed(l.app);
    ASSERT_EQ(2, rec.calls);
    ASSERT_EQ_FMT((size_t)1, journal_count_at(mark, FIRC_LOG_WARN, warn), "%zu");
    locked_app_down(&l);
    PASS();
}

TEST clash_warnings_are_said_once_a_minute_with_a_count(void) {
    g_rep_ms = 1000000;
    firc_logrep_set_clock_for_test(rep_clock);
    locked_app_t l;
    pin_rec_t rec;
    ASSERT(pins_rig_up(&l, &rec));
    ASSERT_EQ(FIRC_OK, firc_app_add_group(l.app, pin_group(8, "a", "test", "golden:3", NULL)));
    ASSERT_EQ(FIRC_OK, firc_app_add_group(l.app, pin_group(9, "b", "test", NULL, NULL)));
    uint64_t mark = journal_mark();
    ASSERT(issue_told(&l, "x.test", 8));
    ASSERT(issue_told(&l, "x.test", 9));
    ASSERT(issue_told(&l, "y.test", 8));
    ASSERT(issue_told(&l, "y.test", 9));
    g_rep_ms += 60000;
    ASSERT(issue_told(&l, "z.test", 8));
    ASSERT(issue_told(&l, "z.test", 9));
    firc_logrep_set_clock_for_test(NULL);
    ASSERT_EQ_FMT((size_t)1,
                  journal_count_at(mark, FIRC_LOG_WARN,
                                   "name x.test is pinned differently by groups a and b on tunvless1; its tcp fails closed"),
                  "%zu");
    ASSERT_EQ_FMT((size_t)0, journal_count_at(mark, FIRC_LOG_WARN, "name y.test"), "%zu");
    ASSERT_EQ_FMT((size_t)1,
                  journal_count_at(mark, FIRC_LOG_WARN,
                                   "name z.test is pinned differently by groups a and b on tunvless1; its tcp fails "
                                   "closed (1 more since the last)"),
                  "%zu");
    locked_app_down(&l);
    PASS();
}

static firc_group_t *two_rule_group(uint8_t tag, const char *name, const char *first, const char *second) {
    firc_group_t *g = pin_group(tag, name, first, NULL, NULL);
    firc_rule_t *r = edit_rule(FIRC_RULE_NAMESPACE, second);
    r->strategy_quic = strdup("quic:2");
    firc_group_add_rule(g, r);
    return g;
}

TEST an_unchanged_clashing_answer_looks_up_one_clash(void) {
    locked_app_t l;
    pin_rec_t rec;
    ASSERT(pins_rig_up(&l, &rec));
    ASSERT_EQ(FIRC_OK, firc_app_add_group(l.app, pin_group(8, "a", "test", "golden:3", NULL)));
    ASSERT_EQ(FIRC_OK, firc_app_add_group(l.app, pin_group(9, "b", "test", NULL, NULL)));
    char name[32];
    for (size_t i = 0; i < 30; i++) {
        snprintf(name, sizeof name, "n%02zu.test", i);
        ASSERT(issue_told(&l, name, 8));
        ASSERT(issue_told(&l, name, 9));
    }
    ASSERT_STR_EQ("pins\nn29.test tcp=!\n\n", rec.text);
    int calls = rec.calls;
    size_t visits = firc_app_clash_visits_for_test();
    firc_app_pin_issued(l.app, tag_id(9), "n15.test");
    firc_app_pin_issued(l.app, tag_id(8), "n00.test");
    ASSERT_EQ(calls, rec.calls);
    ASSERT(firc_app_clash_visits_for_test() - visits <= 10);
    locked_app_down(&l);
    PASS();
}

TEST a_rules_clash_is_found_without_a_scan(void) {
    locked_app_t l;
    pin_rec_t rec;
    ASSERT(pins_rig_up(&l, &rec));
    ASSERT_EQ(FIRC_OK, firc_app_add_group(l.app, pin_group(8, "a", "test", "golden:3", NULL)));
    ASSERT_EQ(FIRC_OK, firc_app_add_group(l.app, pin_group(9, "b", "test", NULL, NULL)));
    ASSERT_EQ(FIRC_OK, firc_app_add_group(l.app, pin_group(10, "c", "z.test", "golden:5", NULL)));
    char name[32];
    for (size_t i = 0; i < 30; i++) {
        snprintf(name, sizeof name, "n%02zu.test", i);
        ASSERT(issue_told(&l, name, 8));
        ASSERT(issue_told(&l, name, 9));
    }
    ASSERT(issue_told(&l, "z.test", 8));
    ASSERT(issue_told(&l, "z.test", 10));
    ASSERT_STR_EQ("pins\nz.test tcp=!\n\n", rec.text);
    const firc_group_t *gc = firc_ruleset_group(firc_app_find_group_by_id(l.app, tag_id(10)));
    char buf[512];
    size_t visits = firc_app_clash_visits_for_test();
    ASSERT_STR_EQ("name z.test is pinned differently by groups a and c on tunvless1",
                  or_null(firc_app_pin_clash(l.app, gc, gc->rules[0], buf, sizeof buf)));
    ASSERT(firc_app_clash_visits_for_test() - visits <= 7);
    locked_app_down(&l);
    PASS();
}

TEST a_clash_read_after_an_earlier_one_ended_names_its_own_name(void) {
    locked_app_t l;
    pin_rec_t rec;
    ASSERT(pins_rig_up(&l, &rec));
    ASSERT_EQ(FIRC_OK, firc_app_add_group(l.app, pin_group(8, "a", "test", "golden:3", NULL)));
    ASSERT_EQ(FIRC_OK, firc_app_add_group(l.app, pin_group(9, "b", "m.test", NULL, NULL)));
    ASSERT_EQ(FIRC_OK, firc_app_add_group(l.app, pin_group(10, "c", "a.test", NULL, NULL)));
    ASSERT_EQ(FIRC_OK, firc_app_add_group(l.app, pin_group(11, "d", "z.test", NULL, NULL)));
    ASSERT(issue_told(&l, "a.test", 8));
    ASSERT(issue_told(&l, "a.test", 10));
    ASSERT(issue_told(&l, "m.test", 8));
    ASSERT(issue_told(&l, "m.test", 9));
    ASSERT(issue_told(&l, "z.test", 8));
    ASSERT(issue_told(&l, "z.test", 11));
    const firc_group_t *gb = firc_ruleset_group(firc_app_find_group_by_id(l.app, tag_id(9)));
    const firc_group_t *gc = firc_ruleset_group(firc_app_find_group_by_id(l.app, tag_id(10)));
    char buf[512];
    ASSERT_STR_EQ("name a.test is pinned differently by groups a and c on tunvless1",
                  or_null(firc_app_pin_clash(l.app, gc, gc->rules[0], buf, sizeof buf)));
    ASSERT_STR_EQ("name m.test is pinned differently by groups a and b on tunvless1",
                  or_null(firc_app_pin_clash(l.app, gb, gb->rules[0], buf, sizeof buf)));
    char gid[FIRC_ID_STR_LEN];
    firc_id_format(tag_id(10), gid);
    firc_app_nf_enter(l.app);
    firc_fakeip_drop_group(l.pool, gid, (int64_t)time(NULL));
    firc_app_nf_leave(l.app);
    ASSERT_STR_EQ("pins\na.test tcp=golden:3\n\n", rec.text);
    ASSERT_STR_EQ("name m.test is pinned differently by groups a and b on tunvless1",
                  or_null(firc_app_pin_clash(l.app, gb, gb->rules[0], buf, sizeof buf)));
    locked_app_down(&l);
    PASS();
}

TEST a_rebuild_with_only_unpinned_names_on_a_tunnel_sends_nothing(void) {
    locked_app_t l;
    pin_rec_t rec;
    ASSERT(pins_rig_up(&l, &rec));
    firc_group_t *g = pin_group(8, "a", "x.test", "golden:3", NULL);
    firc_group_add_rule(g, edit_rule(FIRC_RULE_NAMESPACE, "y.test"));
    ASSERT_EQ(FIRC_OK, firc_app_add_group(l.app, g));
    firc_ip_t fake = {{0}, 0};
    ASSERT(issue_unwritten(&l, "y.test", 8, &fake));
    ASSERT_EQ(FIRC_OK, firc_app_add_group(l.app, pin_group(9, "b", "z.test", NULL, NULL)));
    ASSERT_EQ(0, rec.calls);
    locked_app_down(&l);
    PASS();
}

static bool one_pin_told(locked_app_t *l, pin_rec_t *rec) {
    if (!pins_rig_up(l, rec) || firc_app_add_group(l->app, pin_group(8, "a", "test", "golden:3", NULL)) != FIRC_OK ||
        !issue_told(l, "x.test", 8)) {
        return false;
    }
    firc_app_pool_changed(l->app);
    return rec->calls == 1 && strcmp(rec->text, "pins\nx.test tcp=golden:3\n\n") == 0;
}

TEST a_put_that_drops_the_last_pin_clears_the_table(void) {
    locked_app_t l;
    pin_rec_t rec;
    ASSERT(one_pin_told(&l, &rec));
    ASSERT_EQ(FIRC_OK, firc_app_update_group(l.app, tag_id(8), pin_group(8, "a", "test", NULL, NULL)));
    ASSERT_STR_EQ("pins\nx.test -\n\n", rec.text);
    ASSERT_EQ_FMT((size_t)0, firc_app_pin_table(l.app, 1)->n, "%zu");
    locked_app_down(&l);
    PASS();
}

TEST a_save_all_that_drops_the_last_pin_clears_the_table(void) {
    locked_app_t l;
    pin_rec_t rec;
    ASSERT(one_pin_told(&l, &rec));
    firc_group_t **all = calloc(1, sizeof(*all));
    ASSERT(all != NULL);
    all[0] = pin_group(8, "a", "test", NULL, NULL);
    ASSERT_EQ(FIRC_OK, firc_app_replace_groups(l.app, all, 1));
    ASSERT_STR_EQ("pins\nx.test -\n\n", rec.text);
    ASSERT_EQ_FMT((size_t)0, firc_app_pin_table(l.app, 1)->n, "%zu");
    locked_app_down(&l);
    PASS();
}

TEST an_unchanged_put_of_a_pinned_group_walks_nothing(void) {
    locked_app_t l;
    pin_rec_t rec;
    ASSERT(one_pin_told(&l, &rec));
    int calls = rec.calls;
    size_t walked = firc_app_pin_walked_for_test(l.app);
    ASSERT_EQ(FIRC_OK, firc_app_update_group(l.app, tag_id(8), pin_group(8, "a", "test", "golden:3", NULL)));
    ASSERT_EQ(calls, rec.calls);
    ASSERT_EQ_FMT(walked, firc_app_pin_walked_for_test(l.app), "%zu");
    locked_app_down(&l);
    PASS();
}

TEST a_put_or_removal_of_an_unpinned_plain_group_walks_nothing(void) {
    locked_app_t l;
    pin_rec_t rec;
    ASSERT(one_pin_told(&l, &rec));
    ASSERT_EQ(FIRC_OK, firc_app_add_group(l.app, activation_group(2, "a.example", NULL, NULL)));
    int calls = rec.calls;
    size_t walked = firc_app_pin_walked_for_test(l.app);
    ASSERT_EQ(FIRC_OK, firc_app_update_group(l.app, tag_id(2), activation_group(2, "b.example", NULL, NULL)));
    ASSERT_EQ_FMT(walked, firc_app_pin_walked_for_test(l.app), "%zu");
    ASSERT(firc_app_remove_group_by_id(l.app, tag_id(2)));
    ASSERT_EQ_FMT(walked, firc_app_pin_walked_for_test(l.app), "%zu");
    ASSERT_EQ(calls, rec.calls);
    ASSERT_STR_EQ("golden:3", firc_pin_table_find(firc_app_pin_table(l.app, 1), "x.test")->tcp);
    locked_app_down(&l);
    PASS();
}

TEST removing_a_clashing_group_sends_the_pin_once(void) {
    locked_app_t l;
    pin_rec_t rec;
    ASSERT(one_pin_told(&l, &rec));
    ASSERT_EQ(FIRC_OK, firc_app_add_group(l.app, pin_group(9, "b", "test", NULL, NULL)));
    ASSERT(issue_told(&l, "x.test", 9));
    ASSERT_STR_EQ("pins\nx.test tcp=!\n\n", rec.text);
    int calls = rec.calls;
    ASSERT(firc_app_remove_group_by_id(l.app, tag_id(9)));
    ASSERT_EQ(calls + 1, rec.calls);
    ASSERT_STR_EQ("pins\nx.test tcp=golden:3\n\n", rec.text);
    ASSERT_STR_EQ("golden:3", firc_pin_table_find(firc_app_pin_table(l.app, 1), "x.test")->tcp);
    locked_app_down(&l);
    PASS();
}

TEST a_list_sync_of_a_plain_group_walks_nothing(void) {
    locked_app_t l;
    pin_rec_t rec;
    ASSERT(one_pin_told(&l, &rec));
    ASSERT_EQ(FIRC_OK, firc_app_add_group(l.app, activation_group(1, "a.example", "https://x.example/l", "b.example")));
    int calls = rec.calls;
    size_t walked = firc_app_pin_walked_for_test(l.app);
    firc_group_t *g = firc_ruleset_group_mut(firc_app_find_group_by_id(l.app, tag_id(1)));
    firc_sub_event_t *ev = sync_event(l.app, 1, FIRC_SUB_EV_RESULT);
    ASSERT(ev != NULL);
    ev->seq = g->lists[0]->sync_seq;
    ev->result = FIRC_SUB_RESULT_PARSED;
    firc_sub_rules_init(&ev->rules);
    firc_sub_rules_push(&ev->rules, "c.example", FIRC_RULE_NAMESPACE, true, test_random_id());
    memset(ev->hash, 7, sizeof(ev->hash));
    firc_app_on_sync_event(l.app, ev, 1000);
    ASSERT_STR_EQ("c.example", firc_sub_rules_text(&g->lists[0]->rules, 0));
    ASSERT_EQ_FMT(walked, firc_app_pin_walked_for_test(l.app), "%zu");
    ASSERT_EQ(calls, rec.calls);
    locked_app_down(&l);
    PASS();
}

TEST pin_rebuilds_and_patches_say_a_debug_line(void) {
    locked_app_t l;
    pin_rec_t rec;
    ASSERT(pins_rig_up(&l, &rec));
    ASSERT_EQ(FIRC_OK, firc_app_add_group(l.app, pin_group(8, "a", "test", "golden:3", NULL)));
    ASSERT_EQ(FIRC_OK, firc_app_add_group(l.app, pin_group(9, "b", "test", NULL, NULL)));
    uint64_t mark = journal_mark();
    ASSERT(issue_told(&l, "x.test", 8));
    ASSERT(issue_told(&l, "x.test", 8));
    ASSERT_EQ_FMT((size_t)1, journal_count_at(mark, FIRC_LOG_DEBUG, "tunvless1 pins patched, lines: 1"), "%zu");
    ASSERT(issue_told(&l, "y.test", 9));
    ASSERT(issue_told(&l, "x.test", 9));
    ASSERT_EQ_FMT((size_t)2, journal_count_at(mark, FIRC_LOG_DEBUG, "tunvless1 pins patched, lines: 1"), "%zu");
    ASSERT_EQ_FMT((size_t)2, journal_count_at(mark, FIRC_LOG_DEBUG, "pins patched"), "%zu");
    set_desync_dev(l.app, 1, "tunvless1", false);
    ASSERT_EQ_FMT((size_t)1, journal_count_at(mark, FIRC_LOG_DEBUG, "tunvless1 pins rebuilt, rows: 0, clashes: 0"),
                  "%zu");
    set_desync_dev(l.app, 1, "tunvless1", true);
    ASSERT_EQ_FMT((size_t)1, journal_count_at(mark, FIRC_LOG_DEBUG, "tunvless1 pins rebuilt, rows: 1, clashes: 1"),
                  "%zu");
    ASSERT_EQ_FMT((size_t)2, journal_count_at(mark, FIRC_LOG_DEBUG, "pins rebuilt"), "%zu");
    locked_app_down(&l);
    PASS();
}

TEST a_clash_names_the_first_rule_of_each_group_that_takes_the_name(void) {
    locked_app_t l;
    pin_rec_t rec;
    ASSERT(pins_rig_up(&l, &rec));
    ASSERT_EQ(FIRC_OK, firc_app_add_group(l.app, two_rule_group(8, "a", "other.test", "x.test")));
    ASSERT_EQ(FIRC_OK, firc_app_add_group(l.app, two_rule_group(9, "b", "test", "x.test")));
    ASSERT(issue_told(&l, "x.test", 8));
    ASSERT(issue_told(&l, "y.test", 8));
    ASSERT(issue_told(&l, "x.test", 9));
    ASSERT_STR_EQ("pins\nx.test quic=!\n\n", rec.text);
    char buf[512];
    const firc_group_t *ga = firc_ruleset_group(firc_app_find_group_by_id(l.app, tag_id(8)));
    const firc_group_t *gb = firc_ruleset_group(firc_app_find_group_by_id(l.app, tag_id(9)));
    ASSERT_EQ(NULL, firc_app_pin_clash(l.app, ga, ga->rules[0], buf, sizeof buf));
    ASSERT_STR_EQ("name x.test is pinned differently by groups a and b on tunvless1",
                  or_null(firc_app_pin_clash(l.app, ga, ga->rules[1], buf, sizeof buf)));
    ASSERT_STR_EQ("name x.test is pinned differently by groups a and b on tunvless1",
                  or_null(firc_app_pin_clash(l.app, gb, gb->rules[0], buf, sizeof buf)));
    ASSERT_EQ(NULL, firc_app_pin_clash(l.app, gb, gb->rules[1], buf, sizeof buf));
    ASSERT_EQ(NULL, firc_app_pin_clash(NULL, gb, gb->rules[0], buf, sizeof buf));
    locked_app_down(&l);
    PASS();
}

TEST a_rebuild_that_finds_two_clashes_names_both(void) {
    locked_app_t l;
    pin_rec_t rec;
    ASSERT(pins_rig_up(&l, &rec));
    firc_group_t *a = pin_group(8, "a", "x.test", "golden:3", NULL);
    firc_rule_t *r = edit_rule(FIRC_RULE_NAMESPACE, "y.test");
    r->strategy_tcp = strdup("golden:3");
    firc_group_add_rule(a, r);
    ASSERT_EQ(FIRC_OK, firc_app_add_group(l.app, a));
    ASSERT_EQ(FIRC_OK, firc_app_add_group(l.app, pin_group(9, "b", "test", NULL, NULL)));
    firc_ip_t fake = {{0}, 0};
    ASSERT(issue_unwritten(&l, "x.test", 8, &fake));
    ASSERT(issue_unwritten(&l, "y.test", 8, &fake));
    ASSERT(issue_unwritten(&l, "x.test", 9, &fake));
    ASSERT(issue_unwritten(&l, "y.test", 9, &fake));
    ASSERT_EQ(0, rec.calls);
    ASSERT_EQ(FIRC_OK, firc_app_move_group(l.app, tag_id(9), 1, false));
    ASSERT_EQ(FIRC_OK, firc_app_move_group(l.app, tag_id(9), 0, false));
    ASSERT_STR_EQ("pins\nx.test tcp=!\ny.test tcp=!\n\n", rec.text);
    char buf[512];
    const firc_group_t *ga = firc_ruleset_group(firc_app_find_group_by_id(l.app, tag_id(8)));
    const firc_group_t *gb = firc_ruleset_group(firc_app_find_group_by_id(l.app, tag_id(9)));
    ASSERT_STR_EQ("name x.test is pinned differently by groups a and b on tunvless1",
                  or_null(firc_app_pin_clash(l.app, ga, ga->rules[0], buf, sizeof buf)));
    ASSERT_STR_EQ("name y.test is pinned differently by groups a and b on tunvless1",
                  or_null(firc_app_pin_clash(l.app, ga, ga->rules[1], buf, sizeof buf)));
    ASSERT(firc_app_pin_clash(l.app, gb, gb->rules[0], buf, sizeof buf) != NULL);
    locked_app_down(&l);
    PASS();
}

TEST every_group_of_a_three_way_clash_names_it(void) {
    locked_app_t l;
    pin_rec_t rec;
    ASSERT(pins_rig_up(&l, &rec));
    ASSERT_EQ(FIRC_OK, firc_app_add_group(l.app, pin_group(8, "a", "x.test", "golden:3", NULL)));
    ASSERT_EQ(FIRC_OK, firc_app_add_group(l.app, pin_group(9, "b", "x.test", NULL, NULL)));
    ASSERT_EQ(FIRC_OK, firc_app_add_group(l.app, pin_group(10, "c", "x.test", NULL, NULL)));
    ASSERT(issue_told(&l, "x.test", 8));
    ASSERT(issue_told(&l, "x.test", 9));
    ASSERT(issue_told(&l, "x.test", 10));
    ASSERT_STR_EQ("pins\nx.test tcp=!\n\n", rec.text);
    char buf[512];
    const firc_group_t *ga = firc_ruleset_group(firc_app_find_group_by_id(l.app, tag_id(8)));
    const firc_group_t *gb = firc_ruleset_group(firc_app_find_group_by_id(l.app, tag_id(9)));
    const firc_group_t *gc = firc_ruleset_group(firc_app_find_group_by_id(l.app, tag_id(10)));
    ASSERT_STR_EQ("name x.test is pinned differently by groups a and b on tunvless1",
                  or_null(firc_app_pin_clash(l.app, ga, ga->rules[0], buf, sizeof buf)));
    ASSERT_STR_EQ("name x.test is pinned differently by groups a and b on tunvless1",
                  or_null(firc_app_pin_clash(l.app, gb, gb->rules[0], buf, sizeof buf)));
    ASSERT_STR_EQ("name x.test is pinned differently by groups a and c on tunvless1",
                  or_null(firc_app_pin_clash(l.app, gc, gc->rules[0], buf, sizeof buf)));
    locked_app_down(&l);
    PASS();
}

static void *failing_calloc(size_t n, size_t size) {
    (void)n;
    (void)size;
    return NULL;
}

TEST a_clash_found_without_memory_for_its_finders_is_resolved_by_the_next_pass(void) {
    locked_app_t l;
    pin_rec_t rec;
    ASSERT(pins_rig_up(&l, &rec));
    ASSERT_EQ(FIRC_OK, firc_app_add_group(l.app, pin_group(8, "a", "x.test", "golden:3", NULL)));
    ASSERT_EQ(FIRC_OK, firc_app_add_group(l.app, pin_group(9, "b", "test", NULL, NULL)));
    firc_app_set_finders_calloc_for_test(failing_calloc);
    ASSERT(issue_told(&l, "x.test", 8));
    ASSERT(issue_told(&l, "x.test", 9));
    firc_app_set_finders_calloc_for_test(NULL);
    char buf[512];
    const firc_group_t *ga = firc_ruleset_group(firc_app_find_group_by_id(l.app, tag_id(8)));
    ASSERT_EQ(NULL, firc_app_pin_clash(l.app, ga, ga->rules[0], buf, sizeof buf));
    ASSERT(issue_told(&l, "z.test", 8));
    ASSERT(issue_told(&l, "z.test", 9));
    ASSERT_STR_EQ("name x.test is pinned differently by groups a and b on tunvless1",
                  or_null(firc_app_pin_clash(l.app, ga, ga->rules[0], buf, sizeof buf)));
    locked_app_down(&l);
    PASS();
}

TEST a_deleted_rule_hands_its_clash_to_the_next_rule(void) {
    locked_app_t l;
    pin_rec_t rec;
    ASSERT(pins_rig_up(&l, &rec));
    firc_group_t *a = pin_group(8, "a", "x.test", "golden:3", NULL);
    firc_rule_t *r = edit_rule(FIRC_RULE_NAMESPACE, "test");
    r->strategy_tcp = strdup("golden:3");
    firc_group_add_rule(a, r);
    ASSERT_EQ(FIRC_OK, firc_app_add_group(l.app, a));
    ASSERT_EQ(FIRC_OK, firc_app_add_group(l.app, pin_group(9, "b", "test", NULL, NULL)));
    ASSERT(issue_told(&l, "x.test", 8));
    ASSERT(issue_told(&l, "x.test", 9));
    ASSERT_STR_EQ("pins\nx.test tcp=!\n\n", rec.text);
    firc_ruleset_t *rs = firc_app_find_group_by_id(l.app, tag_id(8));
    firc_rule_t *kept = NULL;
    ASSERT_EQ(FIRC_OK, firc_rule_dup(firc_ruleset_group(rs)->rules[1], &kept));
    firc_group_t next = {0};
    ASSERT_EQ(FIRC_OK, firc_group_add_rule(&next, kept));
    bool unsaved = false;
    ASSERT_EQ(FIRC_OK, firc_app_set_hand_rules(l.app, rs, &next, NULL, &unsaved));
    const firc_group_t *ga = firc_ruleset_group(firc_app_find_group_by_id(l.app, tag_id(8)));
    ASSERT_EQ_FMT((size_t)1, ga->n_rules, "%zu");
    char buf[512];
    ASSERT_STR_EQ("name x.test is pinned differently by groups a and b on tunvless1",
                  or_null(firc_app_pin_clash(l.app, ga, ga->rules[0], buf, sizeof buf)));
    locked_app_down(&l);
    PASS();
}

TEST an_unpinned_group_s_edited_rule_takes_over_its_clash(void) {
    locked_app_t l;
    pin_rec_t rec;
    ASSERT(pins_rig_up(&l, &rec));
    ASSERT_EQ(FIRC_OK, firc_app_add_group(l.app, pin_group(8, "a", "x.test", "golden:3", NULL)));
    ASSERT_EQ(FIRC_OK, firc_app_add_group(l.app, pin_group(9, "b", "test", NULL, NULL)));
    ASSERT(issue_told(&l, "x.test", 8));
    ASSERT(issue_told(&l, "x.test", 9));
    ASSERT_STR_EQ("pins\nx.test tcp=!\n\n", rec.text);
    size_t walked = firc_app_pin_walked_for_test(l.app);
    firc_ruleset_t *rs = firc_app_find_group_by_id(l.app, tag_id(9));
    firc_group_t next = {0};
    ASSERT_EQ(FIRC_OK, firc_group_add_rule(&next, edit_rule(FIRC_RULE_DOMAIN, "x.test")));
    bool unsaved = false;
    ASSERT_EQ(FIRC_OK, firc_app_set_hand_rules(l.app, rs, &next, NULL, &unsaved));
    const firc_group_t *gb = firc_ruleset_group(firc_app_find_group_by_id(l.app, tag_id(9)));
    ASSERT_STR_EQ("x.test", gb->rules[0]->rule);
    char buf[512];
    ASSERT_STR_EQ("name x.test is pinned differently by groups a and b on tunvless1",
                  or_null(firc_app_pin_clash(l.app, gb, gb->rules[0], buf, sizeof buf)));
    ASSERT_EQ_FMT(walked, firc_app_pin_walked_for_test(l.app), "%zu");
    firc_group_t other = {0};
    ASSERT_EQ(FIRC_OK, firc_group_add_rule(&other, edit_rule(FIRC_RULE_DOMAIN, "y.test")));
    ASSERT_EQ(FIRC_OK, firc_app_set_hand_rules(l.app, rs, &other, NULL, &unsaved));
    gb = firc_ruleset_group(firc_app_find_group_by_id(l.app, tag_id(9)));
    ASSERT_EQ(NULL, firc_app_pin_clash(l.app, gb, gb->rules[0], buf, sizeof buf));
    const firc_group_t *ga = firc_ruleset_group(firc_app_find_group_by_id(l.app, tag_id(8)));
    ASSERT_STR_EQ("name x.test is pinned differently by groups a and b on tunvless1",
                  or_null(firc_app_pin_clash(l.app, ga, ga->rules[0], buf, sizeof buf)));
    locked_app_down(&l);
    PASS();
}

TEST groups_agreeing_on_tcp_and_not_on_quic_fail_quic_closed(void) {
    locked_app_t l;
    pin_rec_t rec;
    ASSERT(pins_rig_up(&l, &rec));
    ASSERT_EQ(FIRC_OK, firc_app_add_group(l.app, pin_group(8, "a", "x.test", "golden:3", "quic:1")));
    ASSERT_EQ(FIRC_OK, firc_app_add_group(l.app, pin_group(9, "b", "x.test", "golden:3", NULL)));
    uint64_t mark = journal_mark();
    ASSERT(issue_told(&l, "x.test", 8));
    ASSERT(issue_told(&l, "x.test", 9));
    ASSERT_STR_EQ("pins\nx.test tcp=golden:3 quic=!\n\n", rec.text);
    ASSERT_EQ_FMT((size_t)1, journal_count_at(mark, FIRC_LOG_WARN,
                                              "name x.test is pinned differently by groups a and b on tunvless1; "
                                              "its quic fails closed"),
                  "%zu");
    ASSERT_EQ_FMT((size_t)0, journal_count_at(mark, FIRC_LOG_WARN, "its tcp fails closed"), "%zu");
    locked_app_down(&l);
    PASS();
}

TEST an_edited_pin_is_sent_without_a_dns_query(void) {
    locked_app_t l;
    pin_rec_t rec;
    ASSERT(pins_rig_up(&l, &rec));
    ASSERT_EQ(FIRC_OK, firc_app_add_group(l.app, pin_group(7, "seven", "cut7.test", "golden:3", NULL)));
    ASSERT(issue_told(&l, "cut7.test", 7));
    ASSERT_STR_EQ("pins\ncut7.test tcp=golden:3\n\n", rec.text);
    firc_ruleset_t *rs = firc_app_find_group_by_id(l.app, tag_id(7));
    ASSERT(rs != NULL);
    firc_rule_t *edited = NULL;
    ASSERT_EQ(FIRC_OK, firc_rule_dup(firc_ruleset_group(rs)->rules[0], &edited));
    free(edited->strategy_tcp);
    edited->strategy_tcp = strdup("golden:4");
    firc_group_t next = {0};
    ASSERT_EQ(FIRC_OK, firc_group_add_rule(&next, edited));
    bool unsaved = false;
    ASSERT_EQ(FIRC_OK, firc_app_set_hand_rules(l.app, rs, &next, NULL, &unsaved));
    ASSERT_EQ(2, rec.calls);
    ASSERT_STR_EQ("pins\ncut7.test tcp=golden:4\n\n", rec.text);
    locked_app_down(&l);
    PASS();
}

TEST an_edit_that_leaves_every_pin_alone_walks_nothing(void) {
    locked_app_t l;
    pin_rec_t rec;
    ASSERT(pins_rig_up(&l, &rec));
    ASSERT_EQ(FIRC_OK, firc_app_add_group(l.app, pin_group(7, "seven", "cut7.test", "golden:3", NULL)));
    ASSERT(issue_told(&l, "cut7.test", 7));
    ASSERT_EQ(FIRC_OK, firc_app_add_group(l.app, pin_group(8, "eight", "plain.test", NULL, NULL)));
    size_t walked = firc_app_pin_walked_for_test(l.app);
    ASSERT(walked > 0);
    firc_ruleset_t *rs = firc_app_find_group_by_id(l.app, tag_id(8));
    ASSERT(rs != NULL);
    firc_rule_t *edited = NULL;
    ASSERT_EQ(FIRC_OK, firc_rule_dup(firc_ruleset_group(rs)->rules[0], &edited));
    firc_strset(&edited->rule, "other.test");
    firc_group_t next = {0};
    ASSERT_EQ(FIRC_OK, firc_group_add_rule(&next, edited));
    bool unsaved = false;
    ASSERT_EQ(FIRC_OK, firc_app_set_hand_rules(l.app, rs, &next, NULL, &unsaved));
    ASSERT_STR_EQ("other.test", firc_ruleset_group(rs)->rules[0]->rule);
    ASSERT_EQ_FMT(walked, firc_app_pin_walked_for_test(l.app), "%zu");
    rs = firc_app_find_group_by_id(l.app, tag_id(7));
    ASSERT_EQ(FIRC_OK, firc_rule_dup(firc_ruleset_group(rs)->rules[0], &edited));
    free(edited->strategy_tcp);
    edited->strategy_tcp = strdup("golden:4");
    firc_group_t pinned = {0};
    ASSERT_EQ(FIRC_OK, firc_group_add_rule(&pinned, edited));
    ASSERT_EQ(FIRC_OK, firc_app_set_hand_rules(l.app, rs, &pinned, NULL, &unsaved));
    ASSERT(firc_app_pin_walked_for_test(l.app) > walked);
    locked_app_down(&l);
    PASS();
}

static int group_in_v6(locked_app_t *l, uint8_t tag) {
    firc_app_nf_enter(l->app);
    int n = group_in_fake_of(l, l->fake6, tag_id(tag));
    firc_app_nf_leave(l->app);
    return n;
}

static bool refused_group_fixture(locked_app_t *l, firc_ip_t *f1, firc_ip_t *f2, firc_ip_t *f3) {
    if (!locked_app_up_no_committer(l)) { return false; }
    fake_rtnl_set_link_flags(l->kernel, 0x1 | 0x10);
    firc_app_set_running(l->app, true);
    return firc_app_add_group(l->app, named_group(1, "one", "a.example", NULL, NULL)) == FIRC_OK &&
           firc_app_add_group(l->app, tcp_group(2, "refused-two", "b.example", FIRC_RULE_SUBNET, "10.66.0.0/16")) ==
               FIRC_OK &&
           firc_app_add_group(l->app, named_group(3, "three", "c.example", NULL, NULL)) == FIRC_OK &&
           issue_unwritten(l, "a.example", 1, f1) && issue_unwritten(l, "b.example", 2, f2) &&
           issue_unwritten(l, "c.example", 3, f3);
}

/* Catches: one group's refused rule failing every group's pass, or the refused group's chains, marks or DNAT written. */
TEST a_group_the_kernel_refuses_is_left_out_and_the_rest_written(void) {
    locked_app_t l;
    firc_ip_t f1 = {{0}, 0}, f2 = {{0}, 0}, f3 = {{0}, 0};
    ASSERT(refused_group_fixture(&l, &f1, &f2, &f3));
    firc_fake_ipt_refuse_rules_containing(l.fake, "10.66.0.0/16");
    uint64_t mark = journal_mark();
    ASSERT_EQm("one refusal may be a lost race: that pass fails", FIRC_ERR_IO, firc_app_rebuild_netfilter_kind(l.app, NULL, false));
    ASSERT_EQ(FIRC_OK, firc_app_rebuild_netfilter_kind(l.app, NULL, false));
    ASSERT(group_fully_in(&l, tag_id(1)));
    ASSERT(group_fully_in(&l, tag_id(3)));
    ASSERT_EQ_FMT(0, group_in_kernel(&l, tag_id(2)), "%d");
    ASSERT_EQ_FMT(6, group_in_v6(&l, 1), "%d");
    ASSERT_EQ_FMT(0, group_in_v6(&l, 2), "%d");
    ASSERT(dnat_has(&l, &f1) && dnat_has(&l, &f3));
    ASSERT_FALSE(dnat_has(&l, &f2));
    ASSERT_FALSE(kernel_text_has(&l, l.fake, "10.66.0.0/16"));
    ASSERT(kernel_text_has(&l, l.fake, "-A FORWARD -j FIRC_POOLREJECT"));
    ASSERT_STR_EQ("live", live_reason(&l, 1));
    ASSERT_STR_EQ("not-written", live_reason(&l, 2));
    ASSERT_STR_EQ("live", live_reason(&l, 3));
    ASSERT(journal_says(mark, "group \"refused-two\" (02020202) is left out"));
    locked_app_down(&l);
    PASS();
}

/* Catches: a left-out group forgotten, so every later pass tries it again, or taken back by a sync that changed nothing. */
TEST a_left_out_group_is_not_tried_again_until_it_changes(void) {
    locked_app_t l;
    firc_ip_t f1 = {{0}, 0}, f2 = {{0}, 0}, f3 = {{0}, 0}, f4 = {{0}, 0};
    ASSERT(refused_group_fixture(&l, &f1, &f2, &f3));
    firc_fake_ipt_refuse_rules_containing(l.fake, "10.66.0.0/16");
    ASSERT_EQm("one refusal may be a lost race: that pass fails", FIRC_ERR_IO, firc_app_rebuild_netfilter_kind(l.app, NULL, false));
    ASSERT_EQ(FIRC_OK, firc_app_rebuild_netfilter_kind(l.app, NULL, false));
    ASSERT_EQ(FIRC_OK, firc_app_sync_group(l.app, firc_app_find_group_by_id(l.app, tag_id(2))));
    ASSERT(issue_unwritten(&l, "d.example", 1, &f4));
    size_t before = firc_fake_ipt_attempts(l.fake);
    ASSERT_EQ(FIRC_OK, firc_app_rebuild_netfilter_kind(l.app, NULL, false));
    ASSERT_EQ_FMTm("only nat, once", (size_t)1, firc_fake_ipt_attempts(l.fake) - before, "%zu");
    ASSERT(dnat_has(&l, &f4));
    ASSERT_EQ_FMT(0, group_in_kernel(&l, tag_id(2)), "%d");
    ASSERT_STR_EQ("not-written", live_reason(&l, 2));
    locked_app_down(&l);
    PASS();
}

/* Catches: a left-out group kept out after an edit the kernel takes, or taken back without a word. */
TEST an_edit_the_kernel_takes_brings_the_left_out_group_back(void) {
    locked_app_t l;
    firc_ip_t f1 = {{0}, 0}, f2 = {{0}, 0}, f3 = {{0}, 0};
    ASSERT(refused_group_fixture(&l, &f1, &f2, &f3));
    firc_fake_ipt_refuse_rules_containing(l.fake, "10.66.0.0/16");
    ASSERT_EQm("one refusal may be a lost race: that pass fails", FIRC_ERR_IO, firc_app_rebuild_netfilter_kind(l.app, NULL, false));
    ASSERT_EQ(FIRC_OK, firc_app_rebuild_netfilter_kind(l.app, NULL, false));
    ASSERT_STR_EQ("not-written", live_reason(&l, 2));
    firc_ruleset_t *rs = firc_app_find_group_by_id(l.app, tag_id(2));
    firc_group_t *g = firc_ruleset_group_mut(rs);
    free(g->rules[g->n_rules - 1]->rule);
    g->rules[g->n_rules - 1]->rule = strdup("10.67.0.0/16");
    ASSERT_EQ(FIRC_OK, firc_app_sync_group(l.app, rs));
    uint64_t mark = journal_mark();
    ASSERT_EQ(FIRC_OK, firc_app_rebuild_netfilter_kind(l.app, NULL, false));
    ASSERT(group_fully_in(&l, tag_id(2)));
    ASSERT_EQ_FMT(6, group_in_v6(&l, 2), "%d");
    ASSERT(dnat_has(&l, &f2));
    ASSERT(kernel_text_has(&l, l.fake, "10.67.0.0/16"));
    ASSERT_STR_EQ("live", live_reason(&l, 2));
    ASSERT(journal_says(mark, "group \"refused-two\" (02020202) is back in"));
    locked_app_down(&l);
    PASS();
}

/* Catches: a left-out group kept out after an update that replaced its refused rule. */
TEST an_update_the_kernel_takes_brings_the_left_out_group_back(void) {
    locked_app_t l;
    firc_ip_t f1 = {{0}, 0}, f2 = {{0}, 0}, f3 = {{0}, 0};
    ASSERT(refused_group_fixture(&l, &f1, &f2, &f3));
    firc_fake_ipt_refuse_rules_containing(l.fake, "10.66.0.0/16");
    ASSERT_EQ(FIRC_ERR_IO, firc_app_rebuild_netfilter_kind(l.app, NULL, false));
    ASSERT_EQ(FIRC_OK, firc_app_rebuild_netfilter_kind(l.app, NULL, false));
    ASSERT_STR_EQ("not-written", live_reason(&l, 2));
    ASSERT_EQ(FIRC_OK, firc_app_update_group(l.app, tag_id(2),
                                             tcp_group(2, "refused-two", "b.example", FIRC_RULE_SUBNET, "10.67.0.0/16")));
    ASSERT_EQ(FIRC_OK, firc_app_rebuild_netfilter_kind(l.app, NULL, false));
    ASSERT(group_fully_in(&l, tag_id(2)));
    ASSERT(kernel_text_has(&l, l.fake, "10.67.0.0/16"));
    ASSERT_STR_EQ("live", live_reason(&l, 2));
    locked_app_down(&l);
    PASS();
}

/* Catches: a refusal remembered past a written pass, so the next lone refusal leaves an innocent group out. */
TEST a_lone_refusal_after_a_written_pass_fails_only_that_pass(void) {
    locked_app_t l;
    firc_ip_t f1 = {{0}, 0}, f2 = {{0}, 0}, f3 = {{0}, 0};
    ASSERT(refused_group_fixture(&l, &f1, &f2, &f3));
    firc_fake_ipt_fail_next_write(l.fake, FIRC_ERR_IO);
    ASSERT_EQ(FIRC_ERR_IO, firc_app_rebuild_netfilter_kind(l.app, NULL, false));
    ASSERT_EQ(FIRC_OK, firc_app_rebuild_netfilter_kind(l.app, NULL, false));
    firc_ip_t f4 = {{0}, 0};
    ASSERT(issue_unwritten(&l, "d.example", 1, &f4));
    firc_fake_ipt_fail_next_write(l.fake, FIRC_ERR_IO);
    ASSERT_EQ(FIRC_ERR_IO, firc_app_rebuild_netfilter_kind(l.app, NULL, false));
    for (uint8_t t = 1; t <= 3; t++) { ASSERT_STR_EQ("live", live_reason(&l, t)); }
    ASSERT_EQ(FIRC_OK, firc_app_rebuild_netfilter_kind(l.app, NULL, false));
    for (uint8_t t = 1; t <= 3; t++) { ASSERT(group_fully_in(&l, tag_id(t))); }
    ASSERT(dnat_has(&l, &f4));
    locked_app_down(&l);
    PASS();
}

static enum greatest_test_res refusal_fails_every_group(const char *second_prefix, const char *refuse) {
    locked_app_t l;
    firc_ip_t f1 = {{0}, 0}, f2 = {{0}, 0}, f3 = {{0}, 0};
    ASSERT(refused_group_fixture(&l, &f1, &f2, &f3));
    if (second_prefix != NULL) {
        firc_ruleset_t *rs = firc_app_find_group_by_id(l.app, tag_id(1));
        ASSERT_EQ(FIRC_OK, firc_group_add_rule(firc_ruleset_group_mut(rs), tcp_rule(FIRC_RULE_SUBNET, second_prefix)));
        ASSERT_EQ(FIRC_OK, firc_app_sync_group(l.app, rs));
    }
    firc_fake_ipt_refuse_rules_containing(l.fake, refuse);
    uint64_t mark = journal_mark();
    ASSERT_EQm("one refusal may be a lost race: that pass fails", FIRC_ERR_IO, firc_app_rebuild_netfilter_kind(l.app, NULL, false));
    ASSERT_EQ(FIRC_ERR_IO, firc_app_rebuild_netfilter_kind(l.app, NULL, false));
    for (uint8_t t = 1; t <= 3; t++) { ASSERT_STR_EQ("live", live_reason(&l, t)); }
    ASSERT_FALSE(journal_says(mark, "is left out"));
    firc_fake_ipt_refuse_rules_containing(l.fake, NULL);
    ASSERT_EQ(FIRC_OK, firc_app_rebuild_netfilter_kind(l.app, NULL, false));
    for (uint8_t t = 1; t <= 3; t++) { ASSERT(group_fully_in(&l, tag_id(t))); }
    ASSERT(dnat_has(&l, &f1) && dnat_has(&l, &f2) && dnat_has(&l, &f3));
    locked_app_down(&l);
    PASS();
}

/* Catches: two refused groups answered by writing the pass without one of them, or an innocent group left out. */
TEST two_refused_groups_fail_the_whole_pass(void) { return refusal_fails_every_group("10.66.1.0/24", "10.66."); }

/* Catches: a refusal no group causes answered by leaving some group out. */
TEST a_refusal_no_group_causes_fails_the_whole_pass(void) { return refusal_fails_every_group(NULL, "FIRC_DNAT"); }

/* Catches: a group refused only in IPv6 failing the pass, or left out of one family only. */
TEST a_group_refused_in_ipv6_only_is_left_out_of_both_families(void) {
    locked_app_t l;
    ASSERT(locked_app_up_no_committer(&l));
    fake_rtnl_set_link_flags(l.kernel, 0x1 | 0x10);
    firc_app_set_running(l.app, true);
    ASSERT_EQ(FIRC_OK, firc_app_add_group(l.app, named_group(1, "one", "a.example", NULL, NULL)));
    ASSERT_EQ(FIRC_OK, firc_app_add_group(l.app, tcp_group(2, "six", "b.example", FIRC_RULE_SUBNET6, "fd66::/64")));
    ASSERT_EQ(FIRC_OK, firc_app_add_group(l.app, named_group(3, "three", "c.example", NULL, NULL)));
    firc_fake_ipt_refuse_rules_containing(l.fake6, "fd66::/64");
    ASSERT_EQm("one refusal may be a lost race: that pass fails", FIRC_ERR_IO, firc_app_rebuild_netfilter_kind(l.app, NULL, false));
    ASSERT_EQ(FIRC_OK, firc_app_rebuild_netfilter_kind(l.app, NULL, false));
    ASSERT(group_fully_in(&l, tag_id(1)));
    ASSERT_EQ_FMT(6, group_in_v6(&l, 1), "%d");
    ASSERT_EQ_FMT(0, group_in_kernel(&l, tag_id(2)), "%d");
    ASSERT_EQ_FMT(0, group_in_v6(&l, 2), "%d");
    ASSERT(group_fully_in(&l, tag_id(3)));
    ASSERT_EQ_FMT(6, group_in_v6(&l, 3), "%d");
    ASSERT_STR_EQ("not-written", live_reason(&l, 2));
    locked_app_down(&l);
    PASS();
}

/* Catches: a fruitless search leaving the family the kernel took written without the last group it tried. */
TEST a_fruitless_search_writes_every_group_back(void) {
    locked_app_t l;
    firc_ip_t f1 = {{0}, 0}, f2 = {{0}, 0}, f3 = {{0}, 0};
    ASSERT(refused_group_fixture(&l, &f1, &f2, &f3));
    firc_fake_ipt_refuse_rules_containing(l.fake6, "FIRC_DNAT");
    ASSERT_EQ(FIRC_ERR_IO, firc_app_rebuild_netfilter_kind(l.app, NULL, false));
    ASSERT_EQ(FIRC_ERR_IO, firc_app_rebuild_netfilter_kind(l.app, NULL, false));
    for (uint8_t t = 1; t <= 3; t++) {
        ASSERT(group_fully_in(&l, tag_id(t)));
        ASSERT_STR_EQ("live", live_reason(&l, t));
    }
    ASSERT(kernel_text_has(&l, l.fake, "10.66.0.0/16"));
    ASSERT(dnat_has(&l, &f1) && dnat_has(&l, &f2) && dnat_has(&l, &f3));
    locked_app_down(&l);
    PASS();
}

/* Catches: a search cut short by another failure leaving the family the kernel took without the group it tried. */
TEST a_search_cut_short_writes_every_group_back(void) {
    locked_app_t l;
    firc_ip_t f1 = {{0}, 0}, f2 = {{0}, 0}, f3 = {{0}, 0};
    ASSERT(refused_group_fixture(&l, &f1, &f2, &f3));
    firc_fake_ipt_refuse_rules_containing(l.fake6, "FIRC_DNAT");
    ASSERT_EQ(FIRC_ERR_IO, firc_app_rebuild_netfilter_kind(l.app, NULL, false));
    firc_fake_ipt_fail_at_commit(l.fake6, 2, FIRC_ERR_AGAIN);
    ASSERT_EQm("the trial's lost race is the pass's", FIRC_ERR_AGAIN, firc_app_rebuild_netfilter_kind(l.app, NULL, false));
    ASSERT_FALSEm("fixture: the race happened in the first trial", firc_fake_ipt_failure_armed(l.fake6));
    for (uint8_t t = 1; t <= 3; t++) {
        ASSERT(group_fully_in(&l, tag_id(t)));
        ASSERT_STR_EQ("live", live_reason(&l, t));
    }
    size_t before = firc_fake_ipt_attempts(l.fake6);
    ASSERT_EQ(FIRC_ERR_IO, firc_app_rebuild_netfilter_kind(l.app, NULL, false));
    ASSERT_EQ_FMTm("a search a race cut short starts over on the next refusal: nat, one try per group, the write-back",
                   (size_t)5, firc_fake_ipt_attempts(l.fake6) - before, "%zu");
    locked_app_down(&l);
    PASS();
}

/* Catches: a refusal no group causes searched again on every retry instead of every other pass. */
TEST a_refusal_no_group_causes_is_searched_every_other_pass(void) {
    locked_app_t l;
    firc_ip_t f1 = {{0}, 0}, f2 = {{0}, 0}, f3 = {{0}, 0}, f4 = {{0}, 0};
    ASSERT(refused_group_fixture(&l, &f1, &f2, &f3));
    ASSERT_EQ(FIRC_OK, firc_app_rebuild_netfilter_kind(l.app, NULL, false));
    ASSERT(issue_unwritten(&l, "d.example", 1, &f4));
    firc_fake_ipt_refuse_rules_containing(l.fake, "FIRC_DNAT");
    size_t per_pass[3];
    for (int i = 0; i < 3; i++) {
        size_t before = firc_fake_ipt_attempts(l.fake);
        ASSERT_EQ(FIRC_ERR_IO, firc_app_rebuild_netfilter_kind(l.app, NULL, false));
        per_pass[i] = firc_fake_ipt_attempts(l.fake) - before;
    }
    ASSERT_EQ_FMTm("first refusal: nat once", (size_t)1, per_pass[0], "%zu");
    ASSERT_EQ_FMTm("second: nat, one try per group, the write-back", (size_t)5, per_pass[1], "%zu");
    ASSERT_EQ_FMTm("third: no search", (size_t)1, per_pass[2], "%zu");
    locked_app_down(&l);
    PASS();
}

/* Catches: a kernel out of memory twice read as a refused group, leaving an innocent one out. */
TEST a_write_out_of_memory_twice_leaves_no_group_out(void) {
    locked_app_t l;
    firc_ip_t f1 = {{0}, 0}, f2 = {{0}, 0}, f3 = {{0}, 0};
    ASSERT(refused_group_fixture(&l, &f1, &f2, &f3));
    firc_fake_xt_fail_next_replace(firc_fake_ipt_xt(l.fake), ENOMEM);
    ASSERT_EQ(FIRC_ERR_IO, firc_app_rebuild_netfilter_kind(l.app, NULL, false));
    firc_fake_xt_fail_next_replace(firc_fake_ipt_xt(l.fake), ENOMEM);
    ASSERT_EQ(FIRC_ERR_IO, firc_app_rebuild_netfilter_kind(l.app, NULL, false));
    for (uint8_t t = 1; t <= 3; t++) { ASSERT_STR_EQ("live", live_reason(&l, t)); }
    ASSERT_EQ(FIRC_OK, firc_app_rebuild_netfilter_kind(l.app, NULL, false));
    for (uint8_t t = 1; t <= 3; t++) { ASSERT(group_fully_in(&l, tag_id(t))); }
    locked_app_down(&l);
    PASS();
}

/* Catches: a left-out group's established flows kept, or another group's flows flushed with them. */
TEST a_left_out_group_loses_its_flows_after_the_pass(void) {
    locked_app_t l;
    firc_ip_t f1 = {{0}, 0}, f2 = {{0}, 0}, f3 = {{0}, 0};
    ASSERT(refused_group_fixture(&l, &f1, &f2, &f3));
    static const uint8_t src[4] = {192, 168, 1, 10}, one[4] = {93, 184, 216, 1}, two[4] = {93, 184, 216, 2};
    uint32_t field1 = firc_ruleset_mark_field(firc_app_find_group_by_id(l.app, tag_id(1)));
    uint32_t field2 = firc_ruleset_mark_field(firc_app_find_group_by_id(l.app, tag_id(2)));
    ASSERT(field1 != 0 && field2 != 0 && field1 != field2);
    fake_ct_add(l.ctk, AF_INET, src, one, one, field1 | FIRC_MARK_HANDLED);
    fake_ct_add(l.ctk, AF_INET, src, two, two, field2 | FIRC_MARK_HANDLED);
    firc_fake_ipt_refuse_rules_containing(l.fake, "10.66.0.0/16");
    ASSERT_EQ(FIRC_ERR_IO, firc_app_rebuild_netfilter_kind(l.app, NULL, false));
    ASSERT_FALSE(fake_ct_deleted(l.ctk, two, 4));
    ASSERT_EQ(FIRC_OK, firc_app_rebuild_netfilter_kind(l.app, NULL, false));
    ASSERT(fake_ct_deleted(l.ctk, two, 4));
    ASSERT_FALSE(fake_ct_deleted(l.ctk, one, 4));
    static const uint8_t later[4] = {93, 184, 216, 3};
    fake_ct_add(l.ctk, AF_INET, src, later, later, field2 | FIRC_MARK_HANDLED);
    firc_ip_t f4 = {{0}, 0};
    ASSERT(issue_unwritten(&l, "d.example", 1, &f4));
    ASSERT_EQ(FIRC_OK, firc_app_rebuild_netfilter_kind(l.app, NULL, false));
    ASSERT_FALSEm("flushed once, not every pass", fake_ct_deleted(l.ctk, later, 4));
    locked_app_down(&l);
    PASS();
}

/* Catches: the refusal that found a culprit remembered, so the next lone refusal leaves an innocent group out. */
TEST a_lone_refusal_after_a_group_was_left_out_fails_only_that_pass(void) {
    locked_app_t l;
    firc_ip_t f1 = {{0}, 0}, f2 = {{0}, 0}, f3 = {{0}, 0}, f4 = {{0}, 0};
    ASSERT(refused_group_fixture(&l, &f1, &f2, &f3));
    firc_fake_ipt_refuse_rules_containing(l.fake, "10.66.0.0/16");
    ASSERT_EQ(FIRC_ERR_IO, firc_app_rebuild_netfilter_kind(l.app, NULL, false));
    ASSERT_EQ(FIRC_OK, firc_app_rebuild_netfilter_kind(l.app, NULL, false));
    ASSERT(issue_unwritten(&l, "d.example", 1, &f4));
    firc_fake_ipt_fail_next_write(l.fake, FIRC_ERR_IO);
    ASSERT_EQ(FIRC_ERR_IO, firc_app_rebuild_netfilter_kind(l.app, NULL, false));
    ASSERT_STR_EQ("live", live_reason(&l, 1));
    ASSERT_STR_EQ("live", live_reason(&l, 3));
    ASSERT_EQ(FIRC_OK, firc_app_rebuild_netfilter_kind(l.app, NULL, false));
    ASSERT(group_fully_in(&l, tag_id(1)));
    ASSERT(group_fully_in(&l, tag_id(3)));
    ASSERT(dnat_has(&l, &f4));
    locked_app_down(&l);
    PASS();
}

static bool line_with(locked_app_t *l, const char *table, const char *a, const char *b, char *out, size_t cap) {
    firc_app_nf_enter(l->app);
    char *text = firc_fake_ipt_print(l->fake, table);
    firc_app_nf_leave(l->app);
    bool found = false;
    for (char *save = NULL, *line = text != NULL ? strtok_r(text, "\n", &save) : NULL; line != NULL && !found;
         line = strtok_r(NULL, "\n", &save)) {
        if (strstr(line, a) != NULL && strstr(line, b) != NULL) { found = snprintf(out, cap, "%s", line) < (int)cap; }
    }
    free(text);
    return found;
}

/* Catches: a nat refused after mangle was written leaving the left-out group's marks in mangle. */
TEST a_group_refused_in_nat_is_taken_out_of_mangle_too(void) {
    locked_app_t l;
    firc_ip_t f1 = {{0}, 0}, f4 = {{0}, 0};
    ASSERT(locked_app_up_no_committer(&l));
    fake_rtnl_set_link_flags(l.kernel, 0x1 | 0x10);
    firc_app_set_running(l.app, true);
    ASSERT_EQ(FIRC_OK, firc_app_add_group(l.app, named_group(1, "one", "a.example", NULL, NULL)));
    ASSERT_EQ(FIRC_OK, firc_app_add_group(l.app, named_group(2, "two", "b.example", NULL, NULL)));
    ASSERT(issue(&l, "a.example", 1, &f1));
    ASSERT_EQ(FIRC_OK, firc_app_rebuild_netfilter_kind(l.app, NULL, false));
    ASSERT(group_fully_in(&l, tag_id(2)));
    char chain[64], masq[256];
    chain_of(&l, tag_id(2), chain, sizeof(chain));
    ASSERT(line_with(&l, "nat", chain, "MASQUERADE", masq, sizeof(masq)));
    firc_fake_ipt_refuse_rules_containing(l.fake, masq);

    firc_ruleset_t *rs = firc_app_find_group_by_id(l.app, tag_id(2));
    ASSERT_EQ(FIRC_OK, firc_group_add_rule(firc_ruleset_group_mut(rs), tcp_rule(FIRC_RULE_SUBNET, "10.66.0.0/16")));
    ASSERT_EQ(FIRC_OK, firc_app_sync_group(l.app, rs));
    ASSERT(issue_unwritten(&l, "d.example", 1, &f4));
    char *before = firc_fake_xt_write_order(firc_fake_ipt_xt(l.fake));
    ASSERT_EQm("one refusal may be a lost race: that pass fails", FIRC_ERR_IO, firc_app_rebuild_netfilter_kind(l.app, NULL, false));
    ASSERT_EQ(FIRC_OK, firc_app_rebuild_netfilter_kind(l.app, NULL, false));
    char *after = firc_fake_xt_write_order(firc_fake_ipt_xt(l.fake));
    ASSERT_STR_EQm("mangle with the group, nat refused, then filter, mangle and nat without it",
                   "mangle\nfilter\nmangle\nnat\n", after + strlen(before));
    free(before);
    free(after);
    ASSERT_EQ_FMT(0, group_in_kernel(&l, tag_id(2)), "%d");
    ASSERT_FALSE(kernel_text_has(&l, l.fake, "10.66.0.0/16"));
    ASSERT(group_fully_in(&l, tag_id(1)));
    ASSERT(dnat_has(&l, &f4));
    locked_app_down(&l);
    PASS();
}

/* Catches: a full pass reading a table twice (a clean-then-refill window) or writing a table it did not change. */
TEST a_full_pass_reads_each_table_once_and_writes_what_changed(void) {
    locked_app_t l;
    ASSERT(locked_app_up_no_committer(&l));
    fake_rtnl_set_link_flags(l.kernel, 0x1 | 0x10);
    firc_app_set_running(l.app, true);
    ASSERT_EQ(FIRC_OK, firc_app_add_group(l.app, activation_group(1, "a.example", NULL, NULL)));
    firc_ip_t f1 = {{0}, 0}, f2 = {{0}, 0};
    ASSERT(issue(&l, "a.example", 1, &f1));
    ASSERT_EQ(FIRC_OK, firc_app_rebuild_netfilter_kind(l.app, NULL, true));
    ASSERTm("fixture: the first name is rewritten", dnat_has(&l, &f1));
    ASSERT(issue(&l, "b.example", 1, &f2));
    static const char *masq[] = {"-j", "MASQUERADE"};
    const char *const *stale[1] = {masq};
    size_t stale_lens[1] = {2};
    ASSERT_EQ(FIRC_OK, firc_fake_ipt_set_initial_rules(l.fake, "nat", "FIRC_old", stale, stale_lens, 1));
    const char *log = firc_fake_ipt_writes_log(l.fake);
    size_t from = log != NULL ? strlen(log) : 0;
    size_t reads = firc_fake_xt_reads(firc_fake_ipt_xt(l.fake));

    char *before = firc_fake_xt_write_order(firc_fake_ipt_xt(l.fake));
    ASSERT_EQ(FIRC_OK, firc_app_rebuild_netfilter_kind(l.app, NULL, true));
    char *after = firc_fake_xt_write_order(firc_fake_ipt_xt(l.fake));
    ASSERT_EQ_FMTm("filter, mangle and nat read once each", (size_t)3,
                   firc_fake_xt_reads(firc_fake_ipt_xt(l.fake)) - reads, "%zu");
    ASSERT_STR_EQm("only nat changed, so only nat is written", "nat\n", after + strlen(before));
    free(before);
    free(after);
    ASSERTm("the pass's first write is nat", strncmp(firc_fake_ipt_writes_log(l.fake) + from, "*nat\n", 5) == 0);
    ASSERT_FALSEm("fixture: the sweep had work", firc_fake_ipt_chain_exists(l.fake, "nat", "FIRC_old"));
    ASSERTm("fixture: the second name is rewritten", dnat_has(&l, &f2));
    locked_app_down(&l);
    PASS();
}

typedef struct {
    locked_app_t *l;
    char chain[64];
    size_t rules_deleted_before;
    int restores, unmarked_while_rewritten;
} stop_order_t;

static size_t group_rules_deleted(fake_rtnl_t *k) {
    fake_rtnl_msg_t msgs[256];
    size_t n = fake_rtnl_messages(k, msgs, 256), deleted = 0;
    for (size_t i = 0; i < n; i++) {
        if (msgs[i].type == 33 && (msgs[i].mark & FIRC_MARK_GROUP_MASK) != 0) { deleted++; }
    }
    return deleted;
}

static void note_stop_restore(void *ud) {
    stop_order_t *s = ud;
    s->restores++;
    bool rewritten = firc_fake_ipt_chain_exists(s->l->fake, "nat", "FIRC_DNAT");
    bool marked = firc_fake_ipt_chain_exists(s->l->fake, "mangle", s->chain);
    if (rewritten && (!marked || group_rules_deleted(s->l->kernel) != s->rules_deleted_before)) { s->unmarked_while_rewritten++; }
}

static enum greatest_test_res stop_in_order(bool lost_race) {
    locked_app_t l;
    ASSERT(locked_app_up(&l));
    fake_rtnl_set_link_flags(l.kernel, 0x1 | 0x10);
    firc_app_set_running(l.app, true);
    firc_id_t gid = {{1, 1, 1, 1}};
    ASSERT_EQ(FIRC_OK, firc_app_add_group(l.app, activation_group(1, "a.example", NULL, NULL)));
    firc_ip_t f1 = {{0}, 0};
    uint64_t started = firc_app_nf_passes_for_test(l.app);
    ASSERT(issue(&l, "a.example", 1, &f1));
    ASSERT(wait_written_after(&l, started));
    ASSERTm("fixture: the address is rewritten", dnat_has(&l, &f1));
    ASSERTm("fixture: and the group marks", group_fully_in(&l, gid));

    firc_app_stop_netfilter_committer(l.app);
    stop_order_t s = {.l = &l, .rules_deleted_before = group_rules_deleted(l.kernel)};
    chain_of(&l, gid, s.chain, sizeof(s.chain));
    firc_fake_ipt_on_write(l.fake, note_stop_restore, &s);
    if (lost_race) { firc_fake_xt_fail_next_replace(firc_fake_ipt_xt(l.fake), EAGAIN); }
    firc_app_destroy(l.app);
    l.app = NULL;
    firc_fake_ipt_on_write(l.fake, NULL, NULL);
    ASSERTm("fixture: the stop wrote the tables", s.restores > 0);
    ASSERT_EQ_FMTm("never unmarked while still rewritten", 0, s.unmarked_while_rewritten, "%d");
    ASSERT_FALSEm("the DNAT chain went", firc_fake_ipt_chain_exists(l.fake, "nat", "FIRC_DNAT"));
    ASSERT_FALSEm("and so did the mark", firc_fake_ipt_chain_exists(l.fake, "mangle", s.chain));
    ASSERT_GTm("and the ip rule", group_rules_deleted(l.kernel), s.rules_deleted_before);
    locked_app_down_rest(&l);
    PASS();
}

/* Catches: a stop taking a group's mark or ip rule away while its fake addresses are still rewritten. */
TEST stopping_takes_the_dnat_rules_out_before_any_routing(void) { return stop_in_order(false); }

/* Catches: a stop giving the DNAT delete up on one lost race and leaving it to the groups' writes. */
TEST a_stop_that_loses_a_race_still_takes_the_dnat_rules_out_first(void) { return stop_in_order(true); }

/* Catches: a turned-off group keeping its DNAT rule or chain, or a pass dropping another group's rule. */
TEST a_group_turned_off_keeps_its_mapping_and_loses_its_dnat_rule(void) {
    locked_app_t l;
    ASSERT(locked_app_up(&l));
    fake_rtnl_set_link_flags(l.kernel, 0x1 | 0x10);
    firc_app_set_running(l.app, true);
    ASSERT_EQ(FIRC_OK, firc_app_add_group(l.app, activation_group(1, "a.example", NULL, NULL)));
    ASSERT_EQ(FIRC_OK, firc_app_add_group(l.app, activation_group(2, "b.example", NULL, NULL)));
    firc_ip_t f1 = {{0}, 0}, f2 = {{0}, 0};
    uint64_t started = firc_app_nf_passes_for_test(l.app);
    ASSERT(issue(&l, "a.example", 1, &f1) && issue(&l, "b.example", 2, &f2));
    ASSERT(wait_written_after(&l, started));
    ASSERTm("fixture: both are rewritten", dnat_has(&l, &f1) && dnat_has(&l, &f2));

    firc_group_t *off = activation_group(1, "a.example", NULL, NULL);
    off->enable = false;
    started = firc_app_nf_passes_for_test(l.app);
    ASSERT_EQ(FIRC_OK, firc_app_update_group(l.app, (firc_id_t){{1, 1, 1, 1}}, off));
    ASSERT(wait_written_after(&l, started));
    ASSERT_FALSEm("the group that is off has no DNAT rule", dnat_has(&l, &f1));
    ASSERTm("the routed one keeps its own", dnat_has(&l, &f2));
    ASSERTm("and the group that is off lost its chain", group_fully_out(&l, (firc_id_t){{1, 1, 1, 1}}));
    firc_ip_t again = {{0}, 0};
    firc_app_nf_enter(l.app);
    ASSERT_EQ(FIRC_OK, firc_fakeip_get(l.pool, "a.example", "01010101", (int64_t)time(NULL), &again, NULL));
    firc_app_nf_leave(l.app);
    ASSERT_MEM_EQm("the mapping is still the group's", f1.b, again.b, 4);
    locked_app_down(&l);
    PASS();
}

/* Catches: a group without a usable interface leaving the DNS view, or keeping DNAT (a WAN leak). */
TEST a_group_with_no_usable_interface_fails_closed(void) {
    locked_app_t l;
    ASSERT(locked_app_up(&l));
    fake_rtnl_set_link_flags(l.kernel, 0x1 | 0x10);
    firc_app_set_running(l.app, true);
    firc_group_t *g = activation_group(1, "a.example", NULL, NULL);
    free(g->iface);
    g->iface = strdup("");
    ASSERT_EQ(FIRC_OK, firc_app_add_group(l.app, g));
    ASSERT_EQ(FIRC_OK, firc_app_add_group(l.app, activation_group(2, "b.example", NULL, NULL)));
    ASSERTm("in the view: its names get fake addresses", view_owner(&l, "a.example") != NULL);
    ASSERT_STR_EQ("no-interface", live_reason(&l, 1));

    firc_ip_t f1 = {{0}, 0}, f2 = {{0}, 0};
    uint64_t started = firc_app_nf_passes_for_test(l.app);
    ASSERT(issue(&l, "a.example", 1, &f1) && issue(&l, "b.example", 2, &f2));
    ASSERT(wait_written_after(&l, started));
    ASSERTm("the pass wrote DNAT rules", dnat_has(&l, &f2));
    ASSERT_FALSEm("but none for the group that routes nowhere", dnat_has(&l, &f1));
    locked_app_down(&l);
    PASS();
}

/* Catches: a group turned back on answering before its DNAT rules exist, or a rename being held. */
TEST a_group_turned_back_on_holds_its_cached_names_until_the_pass(void) {
    locked_app_t l;
    ASSERT(locked_app_up(&l));
    fake_rtnl_set_link_flags(l.kernel, 0x1 | 0x10);
    firc_app_set_running(l.app, true);
    firc_id_t gid = {{1, 1, 1, 1}};
    ASSERT_EQ(FIRC_OK, firc_app_add_group(l.app, activation_group(1, "a.example", NULL, NULL)));
    firc_ip_t f1 = {{0}, 0};
    uint64_t started = firc_app_nf_passes_for_test(l.app);
    ASSERT(issue(&l, "a.example", 1, &f1));
    ASSERT(wait_written_after(&l, started));
    ASSERTm("fixture: committed", answer_ready_for_a(&l, &f1));

    firc_app_nf_enter(l.app);
    firc_group_t *renamed = activation_group(1, "a.example", NULL, NULL);
    free(renamed->name);
    renamed->name = strdup("renamed");
    ASSERT_EQ(FIRC_OK, firc_app_update_group(l.app, gid, renamed));
    bool rename_held = !answer_ready_for_a(&l, &f1);
    firc_app_nf_leave(l.app);
    ASSERT_FALSEm("a group that stays routed is not held", rename_held);

    firc_group_t *off = activation_group(1, "a.example", NULL, NULL);
    off->enable = false;
    started = firc_app_nf_passes_for_test(l.app);
    ASSERT_EQ(FIRC_OK, firc_app_update_group(l.app, gid, off));
    ASSERT(wait_written_after(&l, started));
    ASSERT_FALSEm("off: no DNAT rule", dnat_has(&l, &f1));

    firc_app_nf_enter(l.app);
    started = firc_app_nf_passes_for_test(l.app);
    ASSERT_EQ(FIRC_OK, firc_app_update_group(l.app, gid, activation_group(1, "a.example", NULL, NULL)));
    bool held = !answer_ready_for_a(&l, &f1);
    bool waits = firc_fakeip_needs_commit(l.pool, &f1);
    firc_app_nf_leave(l.app);
    ASSERTm("turned back on: the answer is held", held && waits);
    ASSERT(wait_written_after(&l, started));
    ASSERTm("released by the pass that wrote the rule", answer_ready_for_a(&l, &f1));
    ASSERT(dnat_has(&l, &f1));
    locked_app_down(&l);
    PASS();
}

/* Catches: a fixed interface answering cached names before the pass writes their DNAT rules. */
TEST a_group_given_a_usable_interface_holds_its_cached_names_until_the_pass(void) {
    locked_app_t l;
    ASSERT(locked_app_up(&l));
    fake_rtnl_set_link_flags(l.kernel, 0x1 | 0x10);
    firc_app_set_running(l.app, true);
    firc_id_t gid = {{1, 1, 1, 1}};
    firc_group_t *g = activation_group(1, "a.example", NULL, NULL);
    free(g->iface);
    g->iface = strdup("");
    ASSERT_EQ(FIRC_OK, firc_app_add_group(l.app, g));
    firc_ip_t f1 = {{0}, 0};
    uint64_t started = firc_app_nf_passes_for_test(l.app);
    ASSERT(issue(&l, "a.example", 1, &f1));
    ASSERT(wait_written_after(&l, started));
    ASSERTm("fixture: the pool believes it committed", answer_ready_for_a(&l, &f1));
    ASSERT_FALSEm("fixture: no DNAT rule while not routed", dnat_has(&l, &f1));

    firc_app_nf_enter(l.app);
    started = firc_app_nf_passes_for_test(l.app);
    ASSERT_EQ(FIRC_OK, firc_app_update_group(l.app, gid, activation_group(1, "a.example", NULL, NULL)));
    bool held = !answer_ready_for_a(&l, &f1);
    firc_app_nf_leave(l.app);
    ASSERTm("routed now: held", held);
    ASSERT(wait_written_after(&l, started));
    ASSERT(answer_ready_for_a(&l, &f1));
    ASSERT(dnat_has(&l, &f1));
    locked_app_down(&l);
    PASS();
}

/* Catches: a Save holding every cached name, or not holding those of a group it turns back on. */
TEST a_save_holds_only_the_groups_it_makes_routed(void) {
    locked_app_t l;
    ASSERT(locked_app_up(&l));
    fake_rtnl_set_link_flags(l.kernel, 0x1 | 0x10);
    firc_app_set_running(l.app, true);
    ASSERT_EQ(FIRC_OK, firc_app_add_group(l.app, activation_group(1, "a.example", NULL, NULL)));
    ASSERT_EQ(FIRC_OK, firc_app_add_group(l.app, activation_group(2, "b.example", NULL, NULL)));
    firc_ip_t f1 = {{0}, 0}, f2 = {{0}, 0};
    uint64_t started = firc_app_nf_passes_for_test(l.app);
    ASSERT(issue(&l, "a.example", 1, &f1) && issue(&l, "b.example", 2, &f2));
    ASSERT(wait_written_after(&l, started));
    firc_group_t *off = activation_group(2, "b.example", NULL, NULL);
    off->enable = false;
    started = firc_app_nf_passes_for_test(l.app);
    ASSERT_EQ(FIRC_OK, firc_app_update_group(l.app, (firc_id_t){{2, 2, 2, 2}}, off));
    ASSERT(wait_written_after(&l, started));
    ASSERTm("fixture: a.example committed", answer_ready_for_a(&l, &f1));
    ASSERT_FALSEm("fixture: group 2 is off and unrewritten", dnat_has(&l, &f2));

    firc_group_t **save = calloc(2, sizeof(*save));
    ASSERT(save != NULL);
    save[0] = activation_group(1, "a.example", NULL, NULL);
    save[1] = activation_group(2, "b.example", NULL, NULL);
    firc_app_nf_enter(l.app);
    started = firc_app_nf_passes_for_test(l.app);
    ASSERT_EQ(FIRC_OK, firc_app_replace_groups(l.app, save, 2));
    bool a_waits = firc_fakeip_needs_commit(l.pool, &f1);
    bool b_waits = firc_fakeip_needs_commit(l.pool, &f2);
    firc_app_nf_leave(l.app);
    ASSERT_FALSEm("the group routed throughout is not held", a_waits);
    ASSERTm("the group the Save turned on is held", b_waits);
    ASSERT(wait_written_after(&l, started));
    firc_app_nf_enter(l.app);
    b_waits = firc_fakeip_needs_commit(l.pool, &f2);
    firc_app_nf_leave(l.app);
    ASSERT_FALSEm("released by the pass that wrote its rule", b_waits);
    ASSERT(dnat_has(&l, &f2));
    locked_app_down(&l);
    PASS();
}

static const uint8_t k_flow_src[4] = {192, 168, 1, 10}, k_flow_dst[4] = {198, 18, 0, 5};

/* The first pass is full and sweeps pool flows, so a test waits it out before planting one. */
static bool first_pass_done(const locked_app_t *l) { return wait_written_after(l, 0); }

static uint32_t field_of(locked_app_t *l, uint8_t tag) {
    return firc_ruleset_mark_field(firc_app_find_group_by_id(l->app, (firc_id_t){{tag, tag, tag, tag}}));
}

/* Catches: a removed group's flows flushed at the teardown, where the old chain remarks them, or never. */
TEST a_removed_groups_flows_go_after_the_pass_that_carries_it(void) {
    locked_app_t l;
    ASSERT(locked_app_up(&l));
    fake_rtnl_set_link_flags(l.kernel, 0x1 | 0x10);
    firc_app_set_running(l.app, true);
    ASSERT_EQ(FIRC_OK, firc_app_add_group(l.app, activation_group(1, "a.example", NULL, NULL)));
    ASSERT_EQ(FIRC_OK, firc_app_add_group(l.app, activation_group(2, "b.example", NULL, NULL)));
    const uint8_t one[4] = {198, 18, 0, 5};
    const uint8_t two[4] = {93, 184, 216, 34};
    ASSERT(first_pass_done(&l));
    fake_ct_add(l.ctk, AF_INET, k_flow_src, k_flow_dst, one, field_of(&l, 1) | FIRC_MARK_HANDLED);
    fake_ct_add(l.ctk, AF_INET, k_flow_src, two, two, field_of(&l, 2) | FIRC_MARK_HANDLED);

    firc_app_nf_enter(l.app);
    uint64_t started = firc_app_nf_passes_for_test(l.app);
    ASSERT(firc_app_remove_group_by_id(l.app, (firc_id_t){{1, 1, 1, 1}}));
    size_t early = fake_ct_deletes(l.ctk);
    firc_app_nf_leave(l.app);
    ASSERT_EQ_FMTm("nothing is flushed before the pass", (size_t)0, early, "%zu");
    ASSERT(wait_written_after(&l, started));
    ASSERTm("an incremental pass pays it", fake_ct_deleted(l.ctk, one, 4));

    firc_app_nf_enter(l.app);
    started = firc_app_nf_passes_for_test(l.app);
    ASSERT(firc_app_remove_group_by_id(l.app, (firc_id_t){{2, 2, 2, 2}}));
    ASSERT_EQ(FIRC_OK, firc_app_force_commit_iptables(l.app));
    firc_app_nf_leave(l.app);
    ASSERT(wait_written_after(&l, started));
    ASSERTm("so does a full one", fake_ct_deleted(l.ctk, two, 4));
    locked_app_down(&l);
    PASS();
}

static size_t rules_at(locked_app_t *l, uint16_t type, uint32_t priority) {
    size_t n = fake_rtnl_messages(l->kernel, NULL, 0), k = 0;
    fake_rtnl_msg_t *m = calloc(n ? n : 1, sizeof(*m));
    if (m == NULL) { return 0; }
    n = fake_rtnl_messages(l->kernel, m, n);
    for (size_t i = 0; i < n; i++) { k += m[i].type == type && m[i].priority == priority ? 1u : 0u; }
    free(m);
    return k;
}

/* Catches: a removed group's ip rule taken away before a pass drops its marks and DNAT, so while passes fail its rewritten packets leave by the WAN. */
TEST a_removed_groups_ip_rule_stays_until_a_pass_drops_its_chains(void) {
    locked_app_t l;
    ASSERT(locked_app_up(&l));
    fake_rtnl_set_link_flags(l.kernel, 0x1 | 0x10);
    firc_app_set_running(l.app, true);
    ASSERT_EQ(FIRC_OK, firc_app_add_group(l.app, activation_group(1, "a.example", NULL, NULL)));
    ASSERT(first_pass_done(&l));

    firc_app_nf_enter(l.app);
    size_t dels = rules_at(&l, RTM_DELRULE, FIRC_RULE_PRIORITY), tries = firc_fake_ipt_attempts(l.fake);
    firc_fake_ipt_refuse_rules_containing(l.fake, "*");
    uint64_t started = firc_app_nf_passes_for_test(l.app);
    ASSERT(firc_app_remove_group_by_id(l.app, (firc_id_t){{1, 1, 1, 1}}));
    firc_app_nf_leave(l.app);
    ASSERT(a_restore_was_tried(&l, tries));
    ASSERT_EQ_FMTm("kept while the pass is refused", dels, rules_at(&l, RTM_DELRULE, FIRC_RULE_PRIORITY), "%zu");

    firc_fake_ipt_refuse_rules_containing(l.fake, NULL);
    ASSERT(wait_written_after(&l, started));
    for (int i = 0; i < 100 && rules_at(&l, RTM_DELRULE, FIRC_RULE_PRIORITY) == dels; i++) { sleep_ms(10); }
    ASSERT_GTm("gone after the pass that dropped its chains", rules_at(&l, RTM_DELRULE, FIRC_RULE_PRIORITY), dels);
    locked_app_down(&l);
    PASS();
}

/* Catches: a withdrawn group's ip rule taken away by the report of a pass that started before the withdrawal. */
TEST a_report_with_an_older_ticket_keeps_the_ip_rule(void) {
    locked_app_t l;
    ASSERT(locked_app_up(&l));
    fake_rtnl_set_link_flags(l.kernel, 0x1 | 0x10);
    firc_app_set_running(l.app, true);
    ASSERT_EQ(FIRC_OK, firc_app_add_group(l.app, activation_group(1, "a.example", NULL, NULL)));
    ASSERT(first_pass_done(&l));

    firc_app_nf_enter(l.app);
    uint64_t before = firc_app_nf_change_for_test(l.app);
    size_t dels = rules_at(&l, RTM_DELRULE, FIRC_RULE_PRIORITY);
    ASSERT(firc_app_remove_group_by_id(l.app, (firc_id_t){{1, 1, 1, 1}}));
    firc_app_pay_flushes_for_test(l.app, before);
    size_t early = rules_at(&l, RTM_DELRULE, FIRC_RULE_PRIORITY);
    firc_app_pay_flushes_for_test(l.app, firc_app_nf_change_for_test(l.app));
    size_t paid = rules_at(&l, RTM_DELRULE, FIRC_RULE_PRIORITY);
    firc_app_nf_leave(l.app);
    ASSERT_EQ_FMT(dels, early, "%zu");
    ASSERT_GT(paid, dels);
    locked_app_down(&l);
    PASS();
}

/* Catches: a stop whose table write failed taking away the ip rule a withdrawn group's chains still need. */
TEST a_failed_stop_write_keeps_a_withdrawn_groups_ip_rule(void) {
    locked_app_t l;
    ASSERT(locked_app_up(&l));
    fake_rtnl_set_link_flags(l.kernel, 0x1 | 0x10);
    firc_app_set_running(l.app, true);
    ASSERT_EQ(FIRC_OK, firc_app_add_group(l.app, activation_group(1, "a.example", NULL, NULL)));
    ASSERT(first_pass_done(&l));
    firc_app_nf_enter(l.app);
    firc_fake_ipt_refuse_rules_containing(l.fake, "*");
    size_t dels = rules_at(&l, RTM_DELRULE, FIRC_RULE_PRIORITY);
    ASSERT(firc_app_remove_group_by_id(l.app, (firc_id_t){{1, 1, 1, 1}}));
    firc_app_nf_leave(l.app);
    firc_app_destroy(l.app);
    l.app = NULL;
    ASSERT_EQ_FMT(dels, rules_at(&l, RTM_DELRULE, FIRC_RULE_PRIORITY), "%zu");
    locked_app_down_rest(&l);
    PASS();
}

/* Catches: a group disabled by an edit taking its held ip rule away before a pass drops its marks and DNAT. */
TEST a_group_disabled_by_an_edit_keeps_its_ip_rule_until_a_pass(void) {
    locked_app_t l;
    ASSERT(locked_app_up(&l));
    fake_rtnl_set_link_flags(l.kernel, 0x1 | 0x10);
    firc_app_set_running(l.app, true);
    ASSERT_EQ(FIRC_OK, firc_app_add_group(l.app, activation_group(1, "a.example", NULL, NULL)));
    ASSERT(first_pass_done(&l));

    firc_app_nf_enter(l.app);
    size_t tries = firc_fake_ipt_attempts(l.fake);
    firc_fake_ipt_refuse_rules_containing(l.fake, "*");
    uint64_t started = firc_app_nf_passes_for_test(l.app);
    size_t dels = rules_at(&l, RTM_DELRULE, FIRC_RULE_PRIORITY);
    firc_group_t *off = activation_group(1, "a.example", NULL, NULL);
    off->enable = false;
    ASSERT_EQ(FIRC_OK, firc_app_update_group(l.app, (firc_id_t){{1, 1, 1, 1}}, off));
    firc_app_nf_leave(l.app);
    ASSERT(a_restore_was_tried(&l, tries));
    ASSERT_EQ_FMTm("kept while the pass is refused", dels, rules_at(&l, RTM_DELRULE, FIRC_RULE_PRIORITY), "%zu");

    firc_fake_ipt_refuse_rules_containing(l.fake, NULL);
    ASSERT(wait_written_after(&l, started));
    for (int i = 0; i < 100 && rules_at(&l, RTM_DELRULE, FIRC_RULE_PRIORITY) == dels; i++) { sleep_ms(10); }
    ASSERT_GTm("gone after the pass", rules_at(&l, RTM_DELRULE, FIRC_RULE_PRIORITY), dels);
    locked_app_down(&l);
    PASS();
}

/* Catches: an edited group whose new routing failed to go in losing its held ip rule as well. */
TEST a_failed_reenable_keeps_the_held_ip_rule(void) {
    locked_app_t l;
    ASSERT(locked_app_up(&l));
    fake_rtnl_set_link_flags(l.kernel, 0x1 | 0x10);
    firc_app_set_running(l.app, true);
    ASSERT_EQ(FIRC_OK, firc_app_add_group(l.app, activation_group(1, "a.example", NULL, NULL)));
    ASSERT(first_pass_done(&l));

    firc_app_nf_enter(l.app);
    size_t dels = rules_at(&l, RTM_DELRULE, FIRC_RULE_PRIORITY);
    fake_rtnl_fail_next_of(l.kernel, RTM_NEWRULE, EPERM);
    (void)firc_app_update_group(l.app, (firc_id_t){{1, 1, 1, 1}}, activation_group(1, "b.example", NULL, NULL));
    bool met = !fake_rtnl_failure_armed(l.kernel);
    size_t after = rules_at(&l, RTM_DELRULE, FIRC_RULE_PRIORITY);
    firc_app_nf_leave(l.app);
    ASSERTm("the enable met the refusal", met);
    ASSERT_EQ_FMT(dels, after, "%zu");
    locked_app_down(&l);
    PASS();
}

/* Catches: a group edited in place moved to another mark field (its flows flushed) by its own held rule, or that rule taking the new one away later. */
TEST an_edited_group_keeps_its_field_and_its_new_rules(void) {
    locked_app_t l;
    ASSERT(locked_app_up(&l));
    fake_rtnl_set_link_flags(l.kernel, 0x1 | 0x10);
    firc_app_set_running(l.app, true);
    ASSERT_EQ(FIRC_OK, firc_app_add_group(l.app, activation_group(1, "a.example", NULL, NULL)));
    ASSERT(first_pass_done(&l));
    uint32_t field = field_of(&l, 1);

    firc_app_nf_enter(l.app);
    uint64_t started = firc_app_nf_passes_for_test(l.app);
    size_t reply_before = rules_at(&l, RTM_DELRULE, FIRC_RULE_PRIORITY_REPLY);
    ASSERT_EQ(FIRC_OK, firc_app_update_group(l.app, (firc_id_t){{1, 1, 1, 1}}, activation_group(1, "b.example", NULL, NULL)));
    size_t dels = rules_at(&l, RTM_DELRULE, FIRC_RULE_PRIORITY), reply_dels = rules_at(&l, RTM_DELRULE, FIRC_RULE_PRIORITY_REPLY);
    firc_app_nf_leave(l.app);
    ASSERT_EQ_FMTm("only the new routing's delete-before-add", reply_before + 1, reply_dels, "%zu");
    ASSERT(wait_written_after(&l, started));
    sleep_ms(50);
    firc_app_nf_enter(l.app);
    uint32_t now = field_of(&l, 1);
    firc_app_nf_leave(l.app);
    ASSERT_EQ_FMT(field, now, "0x%x");
    ASSERT_EQ_FMT(dels, rules_at(&l, RTM_DELRULE, FIRC_RULE_PRIORITY), "%zu");
    ASSERT_EQ_FMT(reply_dels, rules_at(&l, RTM_DELRULE, FIRC_RULE_PRIORITY_REPLY), "%zu");
    locked_app_down(&l);
    PASS();
}

/* Catches: a flush paid by an older pass's report, or never paid because tickets compare backwards. */
TEST a_report_with_an_older_ticket_does_not_pay(void) {
    locked_app_t l;
    ASSERT(locked_app_up(&l));
    fake_rtnl_set_link_flags(l.kernel, 0x1 | 0x10);
    firc_app_set_running(l.app, true);
    ASSERT_EQ(FIRC_OK, firc_app_add_group(l.app, activation_group(1, "a.example", NULL, NULL)));
    const uint8_t one[4] = {198, 18, 0, 5};
    ASSERT(first_pass_done(&l));
    fake_ct_add(l.ctk, AF_INET, k_flow_src, k_flow_dst, one, field_of(&l, 1) | FIRC_MARK_HANDLED);

    firc_app_nf_enter(l.app);
    uint64_t before = firc_app_nf_change_for_test(l.app);
    ASSERT(firc_app_remove_group_by_id(l.app, (firc_id_t){{1, 1, 1, 1}}));
    firc_app_pay_flushes_for_test(l.app, before);
    bool early = fake_ct_deleted(l.ctk, one, 4);
    firc_app_pay_flushes_for_test(l.app, firc_app_nf_change_for_test(l.app));
    bool paid = fake_ct_deleted(l.ctk, one, 4);
    firc_app_nf_leave(l.app);
    ASSERT_FALSEm("a report from before the delete does not pay it", early);
    ASSERTm("the one that carries it does", paid);
    locked_app_down(&l);
    PASS();
}

/* Catches: a queued flush resetting a group put back under the same id and interface before it ran. */
TEST an_owner_added_back_before_the_payment_is_not_flushed(void) {
    locked_app_t l;
    ASSERT(locked_app_up(&l));
    fake_rtnl_set_link_flags(l.kernel, 0x1 | 0x10);
    firc_app_set_running(l.app, true);
    ASSERT_EQ(FIRC_OK, firc_app_add_group(l.app, activation_group(1, "a.example", NULL, NULL)));
    uint32_t field = field_of(&l, 1);
    const uint8_t one[4] = {198, 18, 0, 5};
    ASSERT(first_pass_done(&l));
    fake_ct_add(l.ctk, AF_INET, k_flow_src, k_flow_dst, one, field | FIRC_MARK_HANDLED);

    firc_app_nf_enter(l.app);
    uint64_t started = firc_app_nf_passes_for_test(l.app);
    ASSERT(firc_app_remove_group_by_id(l.app, (firc_id_t){{1, 1, 1, 1}}));
    ASSERT_EQ(FIRC_OK, firc_app_add_group(l.app, activation_group(1, "a.example", NULL, NULL)));
    firc_app_nf_leave(l.app);
    ASSERT(wait_written_after(&l, started));
    ASSERT_EQ_FMTm("the same field", field, field_of(&l, 1), "0x%x");
    ASSERT_EQ_FMTm("nothing was flushed", (size_t)0, fake_ct_deletes(l.ctk), "%zu");
    locked_app_down(&l);
    PASS();
}

/* Catches: a deleted group's mark field reused before its flush has run, or never freed after it. */
TEST a_removed_groups_field_is_held_until_its_flush(void) {
    locked_app_t l;
    ASSERT(locked_app_up(&l));
    fake_rtnl_set_link_flags(l.kernel, 0x1 | 0x10);
    firc_app_set_running(l.app, true);
    ASSERT_EQ(FIRC_OK, firc_app_add_group(l.app, activation_group(1, "a.example", NULL, NULL)));
    uint32_t field = field_of(&l, 1);
    ASSERT(field != 0);

    firc_app_nf_enter(l.app);
    uint64_t started = firc_app_nf_passes_for_test(l.app);
    ASSERT(firc_app_remove_group_by_id(l.app, (firc_id_t){{1, 1, 1, 1}}));
    ASSERT_EQ(FIRC_OK, firc_app_add_group(l.app, activation_group(2, "b.example", NULL, NULL)));
    uint32_t second = field_of(&l, 2);
    firc_app_nf_leave(l.app);
    ASSERTm("held while its flush is queued", second != 0 && second != field);
    ASSERT(wait_written_after(&l, started));
    ASSERT_EQ(FIRC_OK, firc_app_add_group(l.app, activation_group(3, "c.example", NULL, NULL)));
    ASSERT_EQ_FMTm("and free once it ran", field, field_of(&l, 3), "0x%x");
    locked_app_down(&l);
    PASS();
}

/* Catches: an interface change keeping the old interface's flows because the group is routed again. */
TEST an_interface_change_is_paid_although_the_owner_is_routed_again(void) {
    locked_app_t l;
    ASSERT(locked_app_up(&l));
    fake_rtnl_set_link_flags(l.kernel, 0x1 | 0x10);
    firc_app_set_running(l.app, true);
    ASSERT_EQ(FIRC_OK, firc_app_add_group(l.app, activation_group(1, "a.example", NULL, NULL)));
    const uint8_t one[4] = {198, 18, 0, 5};
    ASSERT(first_pass_done(&l));
    fake_ct_add(l.ctk, AF_INET, k_flow_src, k_flow_dst, one, field_of(&l, 1) | FIRC_MARK_HANDLED);
    firc_group_t *moved = activation_group(1, "a.example", NULL, NULL);
    free(moved->iface);
    moved->iface = strdup("eth0");
    uint64_t started = firc_app_nf_passes_for_test(l.app);
    ASSERT_EQ(FIRC_OK, firc_app_update_group(l.app, (firc_id_t){{1, 1, 1, 1}}, moved));
    ASSERT(wait_written_after(&l, started));
    ASSERTm("routed again, through eth0", group_routed(&l, 1));
    ASSERTm("its old flows went", fake_ct_deleted(l.ctk, one, 4));
    locked_app_down(&l);
    PASS();
}

/* Catches: a group moved to block keeping its flows. */
TEST a_group_moved_to_block_flushes_its_flows(void) {
    locked_app_t l;
    ASSERT(locked_app_up(&l));
    fake_rtnl_set_link_flags(l.kernel, 0x1 | 0x10);
    firc_app_set_running(l.app, true);
    firc_id_t gid = {{1, 1, 1, 1}};
    ASSERT_EQ(FIRC_OK, firc_app_add_group(l.app, activation_group(1, "a.example", NULL, NULL)));
    const uint8_t one[4] = {198, 18, 0, 5};
    ASSERT(first_pass_done(&l));
    fake_ct_add(l.ctk, AF_INET, k_flow_src, k_flow_dst, one, field_of(&l, 1) | FIRC_MARK_HANDLED);

    firc_app_nf_enter(l.app);
    uint64_t started = firc_app_nf_passes_for_test(l.app);
    firc_group_t *moved = activation_group(1, "a.example", NULL, NULL);
    free(moved->iface);
    moved->iface = strdup("block");
    ASSERT_EQ(FIRC_OK, firc_app_update_group(l.app, gid, moved));
    firc_app_nf_leave(l.app);
    ASSERT(wait_written_after(&l, started));
    ASSERT_EQ_FMT((size_t)1, fake_ct_deletes(l.ctk), "%zu");
    locked_app_down(&l);
    PASS();
}

static firc_group_t *dns_group(uint8_t tag, const char *hand_rule, const char *server) {
    firc_group_t *g = activation_group(tag, hand_rule, NULL, NULL);
    free(g->iface);
    g->iface = strdup("dns");
    firc_strset(&g->resolve.server, server);
    return g;
}

typedef struct {
    const char *owner;
    size_t hits;
} owner_hits_t;

static void count_owner(void *ud, const firc_rtnl_field_t *v, size_t n) {
    owner_hits_t *h = ud;
    for (size_t i = 0; i < n; i++) { h->hits += strcmp(v[i].owner, h->owner) == 0 ? 1u : 0u; }
}

static size_t fields_held(locked_app_t *l, uint8_t tag) {
    char id[FIRC_ID_STR_LEN];
    firc_id_format((firc_id_t){{tag, tag, tag, tag}}, id);
    owner_hits_t h = {id, 0};
    firc_app_nf_enter(l->app);
    firc_rtnl_fields_now(l->rtnl, count_owner, &h);
    firc_app_nf_leave(l->app);
    return h.hits;
}

static int group_in_v6_kernel(locked_app_t *l, firc_id_t gid) {
    firc_app_nf_enter(l->app);
    int n = group_in_fake_of(l, l->fake6, gid);
    firc_app_nf_leave(l->app);
    return n;
}

static bool fields_settle(locked_app_t *l, uint8_t tag, size_t want) {
    for (int i = 0; i < 200; i++) {
        if (fields_held(l, tag) == want) { return true; }
        sleep_ms(10);
    }
    return false;
}

TEST a_dns_group_takes_no_mark_field(void) {
    locked_app_t l;
    ASSERT(locked_app_up(&l));
    fake_rtnl_set_link_flags(l.kernel, 0x1 | 0x10);
    firc_app_set_running(l.app, true);
    firc_id_t gid = {{1, 1, 1, 1}};
    size_t rules = fake_rtnl_count(l.kernel, RTM_NEWRULE, 0);
    size_t routes = fake_rtnl_count(l.kernel, RTM_NEWROUTE, 0);
    ASSERT_EQ(FIRC_OK, firc_app_add_group(l.app, dns_group(1, "a.example", "9.9.9.9")));
    ASSERT(first_pass_done(&l));
    ASSERTm("the group is in the DNS view", view_owner(&l, "a.example") != NULL);
    ASSERT_EQ_FMT(0u, field_of(&l, 1), "%u");
    ASSERT_EQ_FMT((size_t)0, fields_held(&l, 1), "%zu");
    ASSERT_EQ_FMT(rules, fake_rtnl_count(l.kernel, RTM_NEWRULE, 0), "%zu");
    ASSERT_EQ_FMT(routes, fake_rtnl_count(l.kernel, RTM_NEWROUTE, 0), "%zu");
    ASSERT_EQ_FMT(0, group_in_kernel(&l, gid), "%d");
    ASSERT_EQ_FMT(0, group_in_v6_kernel(&l, gid), "%d");
    locked_app_down(&l);
    PASS();
}

TEST a_dns_group_is_live_without_a_link(void) {
    locked_app_t l;
    ASSERT(locked_app_up_no_committer(&l));
    fake_rtnl_set_link_flags(l.kernel, 0x10);
    ASSERT_EQ(FIRC_OK, firc_app_add_group(l.app, dns_group(1, "a.example", "9.9.9.9")));
    ASSERT_EQ(FIRC_OK, firc_app_start_groups(l.app, NULL));
    ASSERT_EQ(FIRC_OK, firc_app_start_netfilter_committer(l.app));
    firc_app_nf_enter(l.app);
    firc_app_pool_changed(l.app);
    const char *before = live_reason(&l, 1);
    firc_app_nf_leave(l.app);
    ASSERT_STR_EQm("live before its first pass", "live", before);
    ASSERT(wait_written_after(&l, 0));
    ASSERT_FALSE(group_routed(&l, 1));
    ASSERT_STR_EQ("live", live_reason(&l, 1));
    firc_group_t *off = dns_group(1, "a.example", "9.9.9.9");
    off->enable = false;
    ASSERT_EQ(FIRC_OK, firc_app_update_group(l.app, (firc_id_t){{1, 1, 1, 1}}, off));
    ASSERT_STR_EQ("disabled", live_reason(&l, 1));
    locked_app_down(&l);
    PASS();
}

TEST an_https_only_dns_group_without_a_doh_client_is_not_live(void) {
    locked_app_t l;
    ASSERT(locked_app_up(&l));
    firc_app_set_running(l.app, true);
    ASSERT_EQ(FIRC_OK, firc_app_add_group(l.app, dns_group(1, "a.example", "https://9.9.9.9/dns-query")));
    ASSERT(first_pass_done(&l));
    ASSERT_STR_EQ("not-enabled", live_reason(&l, 1));
    ASSERT_EQ(FIRC_OK, firc_app_add_group(l.app, dns_group(2, "b.example", "https://9.9.9.9/dns-query, 1.1.1.1")));
    ASSERT_STR_EQ("live", live_reason(&l, 2));
    locked_app_down(&l);
    PASS();
}

typedef enum greatest_test_res (*doh_app_body_fn)(locked_app_t *l, firc_doh_t *doh);

static enum greatest_test_res with_doh_app(doh_app_body_fn body) {
    firc_doh_t *doh = firc_doh_new(NULL);
    ASSERT(doh != NULL);
    g_app_doh = doh;
    locked_app_t l;
    if (!locked_app_up(&l)) {
        firc_doh_free(doh);
        FAILm("the app did not come up");
    }
    enum greatest_test_res res = body(&l, doh);
    locked_app_down(&l);
    firc_doh_free(doh);
    return res;
}

static uint16_t route_url_id(const locked_app_t *l, uint8_t tag, size_t k) {
    firc_resolve_route_t r;
    firc_id_t id = {{tag, tag, tag, tag}};
    if (!firc_resolve_router_route(l->router, id, &r) || k >= r.n_servers) { return 0; }
    return r.url_ids[k];
}

static enum greatest_test_res past_the_cap_body(locked_app_t *l, firc_doh_t *doh) {
    firc_app_set_running(l->app, true);
    char servers[256];
    uint8_t tag = 1;
    for (; tag <= FIRC_DOH_MAX_URLS / 4; tag++) {
        snprintf(servers, sizeof(servers), "https://10.0.%u.1/q, https://10.0.%u.2/q, https://10.0.%u.3/q, https://10.0.%u.4/q",
                 tag, tag, tag, tag);
        char rule[32];
        snprintf(rule, sizeof(rule), "g%u.example", tag);
        ASSERT_EQ(FIRC_OK, firc_app_add_group(l->app, dns_group(tag, rule, servers)));
    }
    ASSERT(first_pass_done(l));
    ASSERT_STR_EQ("live", live_reason(l, 1));
    ASSERT_STR_EQ("live", live_reason(l, FIRC_DOH_MAX_URLS / 4));
    ASSERT_EQ(FIRC_OK, firc_app_add_group(l->app, dns_group(tag, "over.example", "https://10.9.9.9/q")));
    ASSERT_STR_EQ("not-enabled", live_reason(l, tag));
    uint16_t freed = route_url_id(l, 1, 3);
    ASSERT(freed != 0);
    ASSERT(firc_doh_url(doh, freed) != NULL);
    ASSERT_EQ(FIRC_OK, firc_app_update_group(l->app, (firc_id_t){{1, 1, 1, 1}}, dns_group(1, "g1.example", "1.1.1.1")));
    ASSERT_STR_EQ("live", live_reason(l, tag));
    ASSERTm("a URL no group uses gives up its id", firc_doh_url(doh, freed) == NULL);
    PASS();
}

TEST a_dns_group_past_the_doh_url_cap_is_not_live(void) { return with_doh_app(past_the_cap_body); }

static enum greatest_test_res failed_replace_body(locked_app_t *l, firc_doh_t *doh) {
    firc_app_set_running(l->app, true);
    ASSERT_EQ(FIRC_OK, firc_app_add_group(l->app, dns_group(1, "a.example", "https://10.0.1.1/q")));
    ASSERT_EQ(FIRC_OK, firc_app_add_group(l->app, dns_group(2, "b.example", "https://10.0.2.1/q")));
    ASSERT(first_pass_done(l));
    uint16_t gone = route_url_id(l, 1, 0);
    ASSERT(gone != 0);
    ASSERT_STR_EQ("https://10.0.1.1/q", firc_doh_url(doh, gone));
    firc_group_t **fresh = calloc(2, sizeof(*fresh));
    ASSERT(fresh != NULL);
    fresh[0] = dns_group(2, "b.example", "https://10.0.2.1/q");
    fresh[1] = dns_group(2, "c.example", "https://10.0.2.2/q");
    ASSERT(firc_app_replace_groups(l->app, fresh, 2) != FIRC_OK);
    firc_resolve_route_t r;
    ASSERTm("the deleted group has no route", !firc_resolve_router_route(l->router, (firc_id_t){{1, 1, 1, 1}}, &r));
    ASSERTm("its URL no longer resolves", firc_doh_url(doh, gone) == NULL);
    ASSERT(route_url_id(l, 2, 0) != 0);
    PASS();
}

TEST a_replace_failing_at_its_second_group_still_republishes(void) { return with_doh_app(failed_replace_body); }

static enum greatest_test_res full_table_body(locked_app_t *l, firc_doh_t *doh) {
    firc_app_set_running(l->app, true);
    enum { GROUPS = FIRC_DOH_MAX_URLS / 4 + 1 };
    char servers[GROUPS + 1][256];
    char rules[GROUPS + 1][32];
    for (uint8_t tag = 1; tag <= GROUPS; tag++) {
        if (tag == 1) {
            snprintf(servers[tag], sizeof servers[tag], "https://10.0.1.1/q, https://10.0.1.2/q, https://10.0.1.3/q");
        } else if (tag == GROUPS) {
            snprintf(servers[tag], sizeof servers[tag], "https://10.0.%u.1/q", tag);
        } else {
            snprintf(servers[tag], sizeof servers[tag],
                     "https://10.0.%u.1/q, https://10.0.%u.2/q, https://10.0.%u.3/q, https://10.0.%u.4/q", tag, tag, tag, tag);
        }
        snprintf(rules[tag], sizeof rules[tag], "g%u.example", tag);
        ASSERT_EQ(FIRC_OK, firc_app_add_group(l->app, dns_group(tag, rules[tag], servers[tag])));
    }
    ASSERT(first_pass_done(l));
    uint16_t before[GROUPS + 1][4];
    for (uint8_t tag = 1; tag < GROUPS; tag++) {
        for (size_t k = 0; k < 4; k++) { before[tag][k] = route_url_id(l, tag, k); }
    }
    ASSERTm("fixture: the table is full", firc_doh_intern(doh, "https://10.9.9.8/q") == 0);
    firc_group_t **fresh = calloc(GROUPS, sizeof(*fresh));
    ASSERT(fresh != NULL);
    fresh[0] = dns_group(1, rules[1], "https://10.9.9.9/q, https://10.0.1.1/q, https://10.0.1.2/q, https://10.0.1.3/q");
    for (uint8_t tag = 2; tag < GROUPS; tag++) { fresh[tag - 1] = dns_group(tag, rules[tag], servers[tag]); }
    fresh[GROUPS - 1] = dns_group(GROUPS, rules[GROUPS], "1.1.1.1");
    ASSERT_EQ(FIRC_OK, firc_app_replace_groups(l->app, fresh, GROUPS));
    ASSERT(route_url_id(l, 1, 0) != 0);
    for (size_t k = 0; k < 3; k++) { ASSERT_EQ_FMT(before[1][k], route_url_id(l, 1, k + 1), "%u"); }
    for (uint8_t tag = 2; tag < GROUPS; tag++) {
        for (size_t k = 0; k < 4; k++) { ASSERT_EQ_FMT(before[tag][k], route_url_id(l, tag, k), "%u"); }
    }
    PASS();
}

TEST a_url_added_to_a_full_table_moves_no_other_urls_id(void) { return with_doh_app(full_table_body); }

TEST a_group_moved_from_a_tunnel_to_dns_loses_its_netfilter_state(void) {
    locked_app_t l;
    ASSERT(locked_app_up(&l));
    fake_rtnl_set_link_flags(l.kernel, 0x1 | 0x10);
    firc_app_set_running(l.app, true);
    firc_id_t gid = {{1, 1, 1, 1}};
    ASSERT_EQ(FIRC_OK, firc_app_add_group(l.app, activation_group(1, "a.example", NULL, NULL)));
    ASSERT(first_pass_done(&l));
    ASSERTm("fixture: routed", group_fully_in(&l, gid));
    ASSERTm("fixture: holds a field", field_of(&l, 1) != 0);
    ASSERT_EQ_FMTm("fixture: its field is kept", (size_t)1, fields_held(&l, 1), "%zu");

    firc_app_nf_enter(l.app);
    uint64_t started = firc_app_nf_passes_for_test(l.app);
    ASSERT_EQ(FIRC_OK, firc_app_update_group(l.app, gid, dns_group(1, "a.example", "9.9.9.9")));
    firc_app_nf_leave(l.app);
    ASSERT(wait_written_after(&l, started));
    ASSERT(group_fully_out(&l, gid));
    ASSERT_EQ_FMT(0, group_in_v6_kernel(&l, gid), "%d");
    ASSERT_EQ_FMT(0u, field_of(&l, 1), "%u");
    ASSERTm("its field is given back", fields_settle(&l, 1, 0));
    ASSERT_STR_EQ("live", live_reason(&l, 1));
    locked_app_down(&l);
    PASS();
}

TEST a_group_moved_from_dns_to_a_tunnel_gets_it(void) {
    locked_app_t l;
    ASSERT(locked_app_up(&l));
    fake_rtnl_set_link_flags(l.kernel, 0x1 | 0x10);
    firc_app_set_running(l.app, true);
    firc_id_t gid = {{1, 1, 1, 1}};
    ASSERT_EQ(FIRC_OK, firc_app_add_group(l.app, dns_group(1, "a.example", "9.9.9.9")));
    ASSERT(first_pass_done(&l));
    ASSERTm("fixture: nothing in the kernel", group_fully_out(&l, gid));

    firc_app_nf_enter(l.app);
    uint64_t started = firc_app_nf_passes_for_test(l.app);
    ASSERT_EQ(FIRC_OK, firc_app_update_group(l.app, gid, activation_group(1, "a.example", NULL, NULL)));
    firc_app_nf_leave(l.app);
    ASSERT(wait_written_after(&l, started));
    ASSERT(group_fully_in(&l, gid));
    ASSERT(group_routed(&l, 1));
    ASSERT(field_of(&l, 1) != 0);
    ASSERT_EQ_FMT((size_t)1, fields_held(&l, 1), "%zu");
    locked_app_down(&l);
    PASS();
}

static firc_group_t *hosts_group(uint8_t tag, const char *hand_rule) {
    firc_group_t *g = activation_group(tag, hand_rule, NULL, NULL);
    free(g->iface);
    g->iface = strdup("hosts");
    firc_strset(&g->rules[0]->answer, "10.0.0.1");
    return g;
}

TEST a_hosts_group_is_live_without_an_interface(void) {
    locked_app_t l;
    ASSERT(locked_app_up(&l));
    fake_rtnl_set_link_flags(l.kernel, 0);
    firc_app_set_running(l.app, true);
    ASSERT_EQ(FIRC_OK, firc_app_add_group(l.app, hosts_group(1, "a.example")));
    firc_group_t *off = hosts_group(2, "b.example");
    off->enable = false;
    ASSERT_EQ(FIRC_OK, firc_app_add_group(l.app, off));
    const char *on_reason = live_reason(&l, 1);
    const char *off_reason = live_reason(&l, 2);
    locked_app_down(&l);
    ASSERT_STR_EQ("live", on_reason);
    ASSERT_STR_EQ("disabled", off_reason);
    PASS();
}

TEST a_hosts_group_has_no_fetch_mark(void) {
    locked_app_t l;
    ASSERT(locked_app_up(&l));
    fake_rtnl_set_link_flags(l.kernel, 0x1 | 0x10);
    firc_app_set_running(l.app, true);
    ASSERT_EQ(FIRC_OK, firc_app_add_group(l.app, hosts_group(1, "a.example")));
    ASSERT(first_pass_done(&l));
    uint32_t mark = 0;
    bool fetched = fetch_mark_of(&l, 1, &mark);
    const char *reason = live_reason(&l, 1);
    locked_app_down(&l);
    ASSERT_STR_EQ("live", reason);
    ASSERT_FALSE(fetched);
    ASSERT_EQ_FMT(0u, mark, "0x%x");
    PASS();
}

TEST a_hosts_group_holds_no_field(void) {
    locked_app_t l;
    ASSERT(locked_app_up(&l));
    fake_rtnl_set_link_flags(l.kernel, 0x1 | 0x10);
    firc_app_set_running(l.app, true);
    firc_id_t gid = {{1, 1, 1, 1}};
    ASSERT_EQ(FIRC_OK, firc_app_add_group(l.app, hosts_group(1, "a.example")));
    ASSERT(first_pass_done(&l));
    ASSERT(group_fully_out(&l, gid));
    ASSERT_EQ_FMT(0, group_in_v6_kernel(&l, gid), "%d");
    ASSERT_EQ_FMT(0u, field_of(&l, 1), "%u");
    ASSERT_EQ_FMT((size_t)0, fields_held(&l, 1), "%zu");
    ASSERT_FALSE(group_routed(&l, 1));
    locked_app_down(&l);
    PASS();
}

TEST a_group_moved_from_a_tunnel_to_hosts_loses_its_netfilter_state(void) {
    locked_app_t l;
    ASSERT(locked_app_up(&l));
    fake_rtnl_set_link_flags(l.kernel, 0x1 | 0x10);
    firc_app_set_running(l.app, true);
    firc_id_t gid = {{1, 1, 1, 1}};
    ASSERT_EQ(FIRC_OK, firc_app_add_group(l.app, activation_group(1, "a.example", NULL, NULL)));
    ASSERT(first_pass_done(&l));
    ASSERTm("fixture: routed", group_fully_in(&l, gid));
    ASSERT_EQ_FMTm("fixture: its field is kept", (size_t)1, fields_held(&l, 1), "%zu");

    firc_app_nf_enter(l.app);
    uint64_t started = firc_app_nf_passes_for_test(l.app);
    ASSERT_EQ(FIRC_OK, firc_app_update_group(l.app, gid, hosts_group(1, "a.example")));
    firc_app_nf_leave(l.app);
    ASSERT(wait_written_after(&l, started));
    ASSERT(group_fully_out(&l, gid));
    ASSERT_EQ_FMT(0u, field_of(&l, 1), "%u");
    ASSERTm("its field is given back", fields_settle(&l, 1, 0));
    ASSERT_STR_EQ("live", live_reason(&l, 1));
    locked_app_down(&l);
    PASS();
}

static enum greatest_test_res route_change_body(locked_app_t *l, firc_doh_t *doh) {
    (void)doh;
    fake_rtnl_set_link_flags(l->kernel, 0x1 | 0x10);
    firc_app_set_running(l->app, true);
    firc_id_t gid = {{1, 1, 1, 1}};
    firc_group_t *g = activation_group(1, "a.example", NULL, NULL);
    firc_strset(&g->resolve.server, "9.9.9.9");
    ASSERT_EQ(FIRC_OK, firc_app_add_group(l->app, g));
    ASSERT(first_pass_done(l));
    uint32_t mark = field_of(l, 1) | FIRC_MARK_HANDLED;
    ASSERTm("fixture: a mark", mark != FIRC_MARK_HANDLED);
    size_t at_start = forgot_mark_count(mark);

    firc_app_nf_enter(l->app);
    firc_app_republish_resolve_routes(l->app);
    firc_app_nf_leave(l->app);
    ASSERT_EQ_FMTm("an unchanged route keeps them", at_start, forgot_mark_count(mark), "%zu");

    firc_group_t *other = activation_group(1, "a.example", NULL, NULL);
    firc_strset(&other->resolve.server, "1.1.1.1");
    ASSERT_EQ(FIRC_OK, firc_app_update_group(l->app, gid, other));
    ASSERT_EQ_FMTm("a new server list is a new route", at_start + 1, forgot_mark_count(mark), "%zu");

    ASSERT_EQ(FIRC_OK, firc_app_update_group(l->app, gid, dns_group(1, "a.example", "1.1.1.1")));
    ASSERT_EQ_FMTm("a move to dns leaves the mark", at_start + 2, forgot_mark_count(mark), "%zu");

    ASSERT_EQ(FIRC_OK, firc_app_update_group(l->app, gid, dns_group(1, "a.example", "https://9.9.9.9/dns-query")));
    ASSERT_EQ_FMTm("the unmarked connections are shared by every dns group", (size_t)0, forgot_mark_count(0), "%zu");
    PASS();
}

TEST a_route_change_forgets_the_old_marks_doh_connections(void) {
    g_n_forgot_marks = 0;
    return with_doh_app(route_change_body);
}

TEST a_tls_only_dns_group_without_a_dot_client_is_not_live(void) {
    locked_app_t l;
    ASSERT(locked_app_up(&l));
    firc_app_set_running(l.app, true);
    ASSERT_EQ(FIRC_OK, firc_app_add_group(l.app, dns_group(1, "a.example", "tls://9.9.9.9")));
    ASSERT(first_pass_done(&l));
    ASSERT_STR_EQ("not-enabled", live_reason(&l, 1));
    locked_app_down(&l);
    PASS();
}

TEST a_route_change_forgets_the_old_marks_dot_connections(void) {
    g_n_forgot_dot_marks = 0;
    firc_dot_t *dot = firc_dot_new(NULL);
    ASSERT(dot != NULL);
    g_app_dot = dot;
    locked_app_t l;
    if (!locked_app_up(&l)) {
        firc_dot_free(dot);
        FAILm("the app did not come up");
    }
    fake_rtnl_set_link_flags(l.kernel, 0x1 | 0x10);
    firc_app_set_running(l.app, true);
    firc_id_t gid = {{1, 1, 1, 1}};
    firc_group_t *g = activation_group(1, "a.example", NULL, NULL);
    firc_strset(&g->resolve.server, "tls://9.9.9.9");
    ASSERT_EQ(FIRC_OK, firc_app_add_group(l.app, g));
    ASSERT(first_pass_done(&l));
    uint32_t mark = field_of(&l, 1) | FIRC_MARK_HANDLED;
    size_t at_start = forgot_dot_mark_count(mark);

    firc_group_t *other = activation_group(1, "a.example", NULL, NULL);
    firc_strset(&other->resolve.server, "tls://1.1.1.1");
    ASSERT_EQ(FIRC_OK, firc_app_update_group(l.app, gid, other));
    ASSERT_EQ_FMT(at_start + 1, forgot_dot_mark_count(mark), "%zu");
    locked_app_down(&l);
    firc_dot_free(dot);
    PASS();
}

TEST a_dns_groups_list_subnets_stage_nothing(void) {
    locked_app_t l;
    ASSERT(locked_app_up(&l));
    fake_rtnl_set_link_flags(l.kernel, 0x1 | 0x10);
    firc_app_set_running(l.app, true);
    firc_group_t *g = dns_group(1, NULL, "9.9.9.9");
    test_group_set_list(g);
    firc_strset(&g->lists[0]->url, "http://127.0.0.1:1/list");
    g->lists[0]->has_body_hash = true;
    firc_sub_rules_push(&g->lists[0]->rules, "10.9.0.0/16", FIRC_RULE_SUBNET, true, test_random_id());
    firc_sub_rules_push(&g->lists[0]->rules, "2001:db8::/32", FIRC_RULE_SUBNET6, true, test_random_id());
    firc_sub_rules_push(&g->lists[0]->rules, "example.com", FIRC_RULE_NAMESPACE, true, test_random_id());
    firc_id_t gid = g->id;
    size_t rules = fake_rtnl_count(l.kernel, RTM_NEWRULE, 0);
    ASSERT_EQ(FIRC_OK, firc_app_add_group(l.app, g));
    ASSERT(first_pass_done(&l));
    uint64_t started = firc_app_nf_last_completed_pass_for_test(l.app);
    ASSERT_EQ(FIRC_OK, firc_app_force_commit_iptables(l.app));
    ASSERT(wait_written_after(&l, started));
    ASSERTm("the list's names are served", view_owner(&l, "example.com") != NULL);
    char id[FIRC_ID_STR_LEN], s4[64], s6[64];
    firc_id_format(gid, id);
    snprintf(s4, sizeof(s4), "FIRC_%sS4", id);
    snprintf(s6, sizeof(s6), "FIRC_%sS6", id);
    ASSERT_EQ_FMT((size_t)0, fake_setnl_count(l.setk, s4), "%zu");
    ASSERT_EQ_FMT((size_t)0, fake_setnl_count(l.setk, s6), "%zu");
    ASSERT_EQ_FMT(0, group_in_kernel(&l, gid), "%d");
    ASSERT_EQ_FMT(0, group_in_v6_kernel(&l, gid), "%d");
    ASSERT_EQ_FMT(rules, fake_rtnl_count(l.kernel, RTM_NEWRULE, 0), "%zu");
    locked_app_down(&l);
    PASS();
}

/* Catches: a group moved to blackhole keeping its flows. */
TEST a_group_moved_to_blackhole_flushes_its_flows(void) {
    locked_app_t l;
    ASSERT(locked_app_up(&l));
    fake_rtnl_set_link_flags(l.kernel, 0x1 | 0x10);
    firc_app_set_running(l.app, true);
    firc_id_t gid = {{1, 1, 1, 1}};
    ASSERT_EQ(FIRC_OK, firc_app_add_group(l.app, activation_group(1, "a.example", NULL, NULL)));
    const uint8_t one[4] = {198, 18, 0, 5};
    ASSERT(first_pass_done(&l));
    fake_ct_add(l.ctk, AF_INET, k_flow_src, k_flow_dst, one, field_of(&l, 1) | FIRC_MARK_HANDLED);

    firc_app_nf_enter(l.app);
    uint64_t started = firc_app_nf_passes_for_test(l.app);
    firc_group_t *moved = activation_group(1, "a.example", NULL, NULL);
    free(moved->iface);
    moved->iface = strdup("blackhole");
    ASSERT_EQ(FIRC_OK, firc_app_update_group(l.app, gid, moved));
    firc_app_nf_leave(l.app);
    ASSERT(wait_written_after(&l, started));
    ASSERT_EQ_FMT((size_t)1, fake_ct_deletes(l.ctk), "%zu");
    locked_app_down(&l);
    PASS();
}

/* Catches: an interface edit undone before the pass flushing flows, or queueing a second entry. */
TEST an_interface_change_undone_before_the_pass_flushes_nothing(void) {
    locked_app_t l;
    ASSERT(locked_app_up(&l));
    fake_rtnl_set_link_flags(l.kernel, 0x1 | 0x10);
    firc_app_set_running(l.app, true);
    firc_id_t gid = {{1, 1, 1, 1}};
    ASSERT_EQ(FIRC_OK, firc_app_add_group(l.app, activation_group(1, "a.example", NULL, NULL)));
    const uint8_t one[4] = {198, 18, 0, 5};
    ASSERT(first_pass_done(&l));
    fake_ct_add(l.ctk, AF_INET, k_flow_src, k_flow_dst, one, field_of(&l, 1) | FIRC_MARK_HANDLED);

    firc_app_nf_enter(l.app);
    uint64_t started = firc_app_nf_passes_for_test(l.app);
    firc_group_t *moved = activation_group(1, "a.example", NULL, NULL);
    free(moved->iface);
    moved->iface = strdup("eth0");
    ASSERT_EQ(FIRC_OK, firc_app_update_group(l.app, gid, moved));
    ASSERT_EQ(FIRC_OK, firc_app_update_group(l.app, gid, activation_group(1, "a.example", NULL, NULL)));
    firc_app_nf_leave(l.app);
    ASSERT(wait_written_after(&l, started));
    ASSERT_EQ_FMT((size_t)0, fake_ct_deletes(l.ctk), "%zu");
    locked_app_down(&l);
    PASS();
}

static firc_group_t *svc_group(const char *name, bool enable, const char *iface, const char *rest, const char *check) {
    firc_group_t *g = make_group(name, enable);
    firc_strset(&g->iface, iface);
    if (rest != NULL) {
        g->iface_rest[0] = strdup(rest);
        g->n_iface_rest = 1;
    }
    if (check != NULL) { firc_strset(&g->check, check); }
    return g;
}

TEST app_svc_urls_dedup_order_cap(void) {
    firc_config_t cfg;
    firc_config_init_defaults(&cfg);
    char url[17][32];
    for (int i = 0; i < 17; i++) { snprintf(url[i], sizeof(url[i]), "https://u%d.test/", i); }
    firc_config_add_group(&cfg, svc_group("off", false, "tunvless0", NULL, "https://off.test/"));
    firc_config_add_group(&cfg, svc_group("other", true, "tunvless1", NULL, "https://other.test/"));
    firc_config_add_group(&cfg, svc_group("g0", true, "tunvless0", NULL, url[0]));
    firc_config_add_group(&cfg, svc_group("g1", true, "eth0", "tunvless0", url[1]));
    firc_config_add_group(&cfg, svc_group("dup", true, "tunvless0", NULL, url[0]));
    firc_config_add_group(&cfg, svc_group("none", true, "tunvless0", NULL, NULL));
    for (int i = 2; i < 17; i++) {
        firc_config_add_group(&cfg, svc_group("g", true, "tunvless0", "eth0", url[i]));
    }
    firc_app_deps_t deps = {.cfg = &cfg};
    firc_app_t *app = firc_app_create(&deps);
    ASSERT(app != NULL);
    ASSERT_EQ(21u, firc_app_user_group_count(app));
    const char *out[17];
    ASSERT_EQ(16u, firc_app_svc_urls(app, "tunvless0", out, 16));
    for (int i = 0; i < 16; i++) { ASSERT_STR_EQ(url[i], out[i]); }
    ASSERT_EQ(17u, firc_app_svc_urls(app, "tunvless0", out, 17));
    ASSERT_STR_EQ(url[16], out[16]);
    ASSERT_EQ(1u, firc_app_svc_urls(app, "tunvless1", out, 17));
    ASSERT_STR_EQ("https://other.test/", out[0]);
    ASSERT_EQ(0u, firc_app_svc_urls(app, "tunvless2", out, 17));
    firc_app_destroy(app);
    firc_config_clear(&cfg);
    PASS();
}

static int g_svc_listened;

static void svc_listened(void *ud) {
    (void)ud;
    g_svc_listened++;
}

TEST group_check_change_no_flush(void) {
    locked_app_t l;
    ASSERT(locked_app_up(&l));
    fake_rtnl_set_link_flags(l.kernel, 0x1 | 0x10);
    firc_app_set_running(l.app, true);
    firc_id_t gid = {{1, 1, 1, 1}};
    firc_group_t *g = activation_group(1, "a.example", NULL, NULL);
    firc_strset(&g->check, "https://a.test/");
    ASSERT_EQ(FIRC_OK, firc_app_add_group(l.app, g));
    const uint8_t one[4] = {198, 18, 0, 5};
    ASSERT(first_pass_done(&l));
    fake_ct_add(l.ctk, AF_INET, k_flow_src, k_flow_dst, one, field_of(&l, 1) | FIRC_MARK_HANDLED);
    g_svc_listened = 0;
    firc_app_set_svc_listener(l.app, svc_listened, NULL);

    firc_app_nf_enter(l.app);
    uint64_t started = firc_app_nf_passes_for_test(l.app);
    firc_group_t *changed = activation_group(1, "a.example", NULL, NULL);
    firc_strset(&changed->check, "https://b.test/");
    ASSERT_EQ(FIRC_OK, firc_app_update_group(l.app, gid, changed));
    int heard = g_svc_listened;
    firc_app_nf_leave(l.app);
    ASSERT(wait_written_after(&l, started));
    ASSERT_EQ_FMT((size_t)0, fake_ct_deletes(l.ctk), "%zu");
    ASSERT(heard >= 1);
    ASSERT_STR_EQ("https://b.test/", firc_ruleset_group(firc_app_find_group_by_id(l.app, gid))->check);
    firc_app_set_svc_listener(l.app, NULL, NULL);
    locked_app_down(&l);
    PASS();
}

#define VIA_FIELD 0x00a50000u
#define VIA_MARK (VIA_FIELD | FIRC_MARK_HANDLED)
#define VIA_DOH1 "https://1.1.1.1/dns-query"
#define VIA_DOH2 "https://8.8.8.8/dns-query"

typedef struct {
    _Atomic int asks;
    _Atomic uint32_t mark;
    _Atomic int fail;
    _Atomic int silent;
    _Atomic int saw_doh1;
    _Atomic int saw_doh2;
    firc_doh_t *real;
    firc_loop_t *loop;
    uint64_t next;
    uint64_t cancelled[16];
    size_t n_cancelled;
} fake_doh_t;

static fake_doh_t g_fdoh;

typedef struct {
    firc_doh_done_fn fn;
    void *ud;
    uint64_t ticket;
    bool fail;
    uint8_t resp[512];
    size_t len;
} fdoh_post_t;

static void fdoh_deliver(firc_loop_t *loop, void *ud) {
    (void)loop;
    fdoh_post_t *p = ud;
    bool cancelled = false;
    for (size_t i = 0; i < g_fdoh.n_cancelled; i++) { cancelled = cancelled || g_fdoh.cancelled[i] == p->ticket; }
    if (!cancelled) { p->fn(p->ud, p->fail ? NULL : p->resp, p->fail ? 0 : p->len, p->fail ? FIRC_DOH_FAILED : FIRC_DOH_OK); }
    free(p);
}

static void fdoh_drop(void *ud) { free(ud); }

static size_t answer_a(const uint8_t *q, size_t qlen, const uint8_t ip[4], uint8_t *a, size_t cap) {
    size_t qd_end = 12;
    while (qd_end < qlen && q[qd_end] != 0) { qd_end += 1u + q[qd_end]; }
    qd_end += 5;
    if (qd_end > qlen || qd_end + 16 > cap) { return 0; }
    memcpy(a, q, qd_end);
    a[2] = 0x81;
    a[3] = 0x80;
    a[6] = 0;
    a[7] = 1;
    memset(a + 8, 0, 4);
    const uint8_t rr[] = {0xc0, 0x0c, 0, FIRC_DNS_TYPE_A, 0, 1, 0, 0, 0x01, 0x2c, 0, 4, ip[0], ip[1], ip[2], ip[3]};
    memcpy(a + qd_end, rr, sizeof rr);
    return qd_end + sizeof rr;
}

static firc_err_t fake_doh_query(void *ud, uint16_t url_id, uint32_t mark, const uint8_t *query, size_t len,
                                 uint32_t timeout_ms, firc_doh_done_fn fn, void *fn_ud, uint64_t *ticket) {
    (void)timeout_ms;
    fake_doh_t *f = ud;
    atomic_fetch_add(&f->asks, 1);
    atomic_store(&f->mark, mark);
    const char *url = f->real != NULL ? firc_doh_url(f->real, url_id) : NULL;
    if (url != NULL && strcmp(url, VIA_DOH1) == 0) { atomic_store(&f->saw_doh1, 1); }
    if (url != NULL && strcmp(url, VIA_DOH2) == 0) { atomic_store(&f->saw_doh2, 1); }
    *ticket = ++f->next;
    if (atomic_load(&f->silent)) { return FIRC_OK; }
    fdoh_post_t *p = calloc(1, sizeof(*p));
    if (p == NULL) { return FIRC_ERR_NOMEM; }
    static const uint8_t ip[4] = {203, 0, 113, 9};
    p->fn = fn;
    p->ud = fn_ud;
    p->ticket = *ticket;
    p->fail = atomic_load(&f->fail) != 0;
    p->len = answer_a(query, len, ip, p->resp, sizeof p->resp);
    if (firc_loop_post_with_drop(f->loop, fdoh_deliver, p, fdoh_drop) != FIRC_OK) {
        free(p);
        return FIRC_ERR_NOMEM;
    }
    return FIRC_OK;
}

static void fake_doh_cancel(void *ud, uint64_t ticket) {
    fake_doh_t *f = ud;
    if (f->n_cancelled < 16) { f->cancelled[f->n_cancelled++] = ticket; }
}

static firc_kn_resolvers_t *resolvers_for(const char *iface, const char *a, const char *b) {
    firc_kn_iface_resolvers_t *items = calloc(1, sizeof(*items));
    if (items == NULL) { return NULL; }
    snprintf(items[0].iface, sizeof(items[0].iface), "%s", iface);
    (void)firc_resolver_addr_parse(a, &items[0].servers[0]);
    items[0].n = 1;
    if (b != NULL) {
        (void)firc_resolver_addr_parse(b, &items[0].servers[1]);
        items[0].n = 2;
    }
    firc_kn_resolver_map_t m = {.items = items, .n = 1};
    firc_kn_resolvers_t *r = firc_kn_resolvers_start(NULL, 30, NULL, NULL);
    if (r == NULL) {
        free(items);
        return NULL;
    }
    firc_kn_resolvers_swap(r, &m);
    return r;
}

static bool via_rig_up(lookup_rig_t *r, firc_doh_t *doh, firc_kn_resolvers_t *resolvers) {
    g_app_doh = doh;
    g_app_resolvers = resolvers;
    if (!lookup_rig_up(r, false)) { return false; }
    firc_dnsproxy_set_route_mark(r->proxy, firc_resolve_router_mark, r->l.router);
    memset(&g_fdoh, 0, sizeof(g_fdoh));
    g_fdoh.real = doh;
    g_fdoh.loop = r->loop;
    firc_doh_ops_t ops = {.query = fake_doh_query, .cancel = fake_doh_cancel, .ud = &g_fdoh};
    firc_dnsproxy_set_doh(r->proxy, ops);
    atomic_store(&g_stub_dst4, 0);
    atomic_store(&g_stub_dst_port, 0);
    return true;
}

static void via_set(firc_app_t *app, const char *target, uint32_t field, bool up, bool v6) {
    firc_app_via_route_t v = {.mark = field, .up = up, .v6 = v6};
    snprintf(v.target, sizeof v.target, "%s", target);
    firc_app_set_via_routes(app, &v, 1);
}

static bool fetch_route_of(firc_resolve_router_t *router, const char *target, firc_resolve_route_t *out) {
    const firc_resolve_table_t *t = firc_resolve_router_table(router);
    for (size_t i = 0; t != NULL && i < t->n; i++) {
        if (t->items[i].fetch && strcmp(t->items[i].group_name, target) == 0) {
            *out = t->items[i];
            return true;
        }
    }
    return false;
}

static firc_id_t id_of(uint32_t v) {
    return (firc_id_t){{(uint8_t)(v >> 24), (uint8_t)(v >> 16), (uint8_t)(v >> 8), (uint8_t)v}};
}

TEST a_fetch_host_through_an_interface_is_asked_of_its_firmware_resolver_on_the_routes_mark(void) {
    firc_kn_resolvers_t *res = resolvers_for("wg0", "9.9.9.9", NULL);
    ASSERT(res != NULL);
    firc_doh_t *doh = firc_doh_new(NULL);
    ASSERT(doh != NULL);
    lookup_rig_t r;
    ASSERT(via_rig_up(&r, doh, res));
    via_set(r.l.app, "iface:wg0", VIA_FIELD, true, false);
    ASSERT_EQ(FIRC_OK, firc_dnsproxy_start(r.proxy));
    uint64_t since = journal_mark();
    lookup_call_t c = {.r = &r, .via = "iface:wg0", .via_mark = VIA_MARK};
    ASSERT(lookup_run(&r, &c));
    int asked = atomic_load(&r.stub.received);
    uint32_t seen = atomic_load(&g_lookup_marks.last);
    int marked = atomic_load(&g_lookup_marks.marked);
    uint32_t dst = atomic_load(&g_stub_dst4);
    int port = atomic_load(&g_stub_dst_port);
    size_t events = dns_events_named(since, "list.example.com");
    lookup_rig_down(&r);
    firc_doh_free(doh);
    firc_kn_resolvers_stop(res);
    ASSERT(c.ok);
    ASSERT_STR_EQ("93.184.216.34", c.addrs);
    ASSERT_EQ(1, asked);
    ASSERT_EQ(1, marked);
    ASSERT_EQ_FMT(VIA_MARK, seen, "0x%x");
    ASSERT_EQ_FMT(0x09090909u, dst, "0x%x");
    ASSERT_EQ(53, port);
    ASSERT_EQ(0, atomic_load(&g_fdoh.asks));
    ASSERT_EQ((size_t)0, events);
    PASS();
}

TEST a_fetch_host_through_a_tunnel_asks_the_doh_default_on_the_routes_mark(void) {
    firc_doh_t *doh = firc_doh_new(NULL);
    ASSERT(doh != NULL);
    lookup_rig_t r;
    ASSERT(via_rig_up(&r, doh, NULL));
    via_set(r.l.app, "tun1", VIA_FIELD, true, false);
    ASSERT_EQ(FIRC_OK, firc_dnsproxy_start(r.proxy));
    lookup_call_t c = {.r = &r, .via = "tun1", .via_mark = VIA_MARK};
    ASSERT(lookup_run(&r, &c));
    int asked = atomic_load(&r.stub.received);
    lookup_rig_down(&r);
    firc_doh_free(doh);
    ASSERT(c.ok);
    ASSERT_STR_EQ("203.0.113.9", c.addrs);
    ASSERT_EQ(0, asked);
    ASSERT(atomic_load(&g_fdoh.asks) >= 1);
    ASSERT(atomic_load(&g_fdoh.saw_doh1) || atomic_load(&g_fdoh.saw_doh2));
    ASSERT_EQ_FMT(VIA_MARK, atomic_load(&g_fdoh.mark), "0x%x");
    PASS();
}

TEST a_failing_route_resolver_never_reaches_the_common_upstream(void) {
    firc_doh_t *doh = firc_doh_new(NULL);
    ASSERT(doh != NULL);
    lookup_rig_t r;
    ASSERT(via_rig_up(&r, doh, NULL));
    atomic_store(&g_fdoh.fail, 1);
    via_set(r.l.app, "tun1", VIA_FIELD, true, false);
    ASSERT_EQ(FIRC_OK, firc_dnsproxy_start(r.proxy));
    lookup_call_t c = {.r = &r, .via = "tun1", .via_mark = VIA_MARK};
    ASSERT(lookup_run(&r, &c));
    int asked = atomic_load(&r.stub.received);
    lookup_rig_down(&r);
    firc_doh_free(doh);
    ASSERT_FALSE(c.ok);
    ASSERT_STR_EQ("", c.addrs);
    ASSERT(atomic_load(&g_fdoh.asks) >= 1);
    ASSERT_EQ(0, asked);
    PASS();
}

typedef struct {
    int lfd;
    pthread_t th;
    _Atomic int served;
} tcp_a_stub_t;

static void *tcp_a_serve(void *arg) {
    tcp_a_stub_t *s = arg;
    int c = accept(s->lfd, NULL, NULL);
    if (c < 0) { return NULL; }
    struct timeval tv = {.tv_sec = 3, .tv_usec = 0};
    setsockopt(c, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    uint8_t hdr[2], q[512], a[600];
    size_t qlen = 0;
    if (recv(c, hdr, 2, MSG_WAITALL) == 2) { qlen = ((size_t)hdr[0] << 8) | hdr[1]; }
    if (qlen > 12 && qlen <= sizeof q && recv(c, q, qlen, MSG_WAITALL) == (ssize_t)qlen) {
        static const uint8_t ip[4] = {203, 0, 113, 77};
        size_t alen = answer_a(q, qlen, ip, a + 2, sizeof a - 2);
        a[0] = (uint8_t)(alen >> 8);
        a[1] = (uint8_t)alen;
        (void)send(c, a, alen + 2, MSG_NOSIGNAL);
        atomic_fetch_add(&s->served, 1);
    }
    close(c);
    return NULL;
}

TEST a_truncated_fetch_answer_is_asked_again_over_tcp_on_the_route(void) {
    firc_kn_resolvers_t *res = resolvers_for("wg0", "9.9.9.9", NULL);
    ASSERT(res != NULL);
    lookup_rig_t r;
    ASSERT(via_rig_up(&r, NULL, res));
    atomic_store(&r.stub.shape, 3);
    tcp_a_stub_t t = {0};
    t.lfd = socket(AF_INET, SOCK_STREAM, 0);
    struct sockaddr_in sa = {.sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK)};
    socklen_t sl = sizeof sa;
    ASSERT(t.lfd >= 0 && bind(t.lfd, (struct sockaddr *)&sa, sizeof sa) == 0 && listen(t.lfd, 1) == 0 &&
           getsockname(t.lfd, (struct sockaddr *)&sa, &sl) == 0);
    r.stub.tcp_port = ntohs(sa.sin_port);
    ASSERT_EQ(0, pthread_create(&t.th, NULL, tcp_a_serve, &t));
    via_set(r.l.app, "iface:wg0", VIA_FIELD, true, false);
    ASSERT_EQ(FIRC_OK, firc_dnsproxy_start(r.proxy));
    lookup_call_t c = {.r = &r, .via = "iface:wg0", .via_mark = VIA_MARK};
    ASSERT(lookup_run(&r, &c));
    int asked = atomic_load(&r.stub.received);
    int marked = atomic_load(&g_lookup_marks.marked);
    uint32_t seen = atomic_load(&g_lookup_marks.last);
    uint32_t dst = atomic_load(&g_stub_dst4);
    int port = atomic_load(&g_stub_dst_port);
    lookup_rig_down(&r);
    shutdown(t.lfd, SHUT_RDWR);
    pthread_join(t.th, NULL);
    close(t.lfd);
    firc_kn_resolvers_stop(res);
    ASSERT(c.ok);
    ASSERT_STR_EQ("203.0.113.77", c.addrs);
    ASSERT_EQ(1, asked);
    ASSERT_EQ(1, atomic_load(&t.served));
    ASSERT_EQ(2, marked);
    ASSERT_EQ_FMT(VIA_MARK, seen, "0x%x");
    ASSERT_EQ_FMT(0x09090909u, dst, "0x%x");
    ASSERT_EQ(53, port);
    PASS();
}

TEST a_resolve_with_a_mark_the_route_no_longer_holds_asks_no_one(void) {
    firc_doh_t *doh = firc_doh_new(NULL);
    ASSERT(doh != NULL);
    lookup_rig_t r;
    ASSERT(via_rig_up(&r, doh, NULL));
    via_set(r.l.app, "tun1", VIA_FIELD, true, false);
    ASSERT_EQ(FIRC_OK, firc_dnsproxy_start(r.proxy));
    lookup_call_t held = {.r = &r, .via = "tun1", .via_mark = VIA_MARK};
    ASSERT(lookup_run(&r, &held));
    int asks = atomic_load(&g_fdoh.asks);
    lookup_call_t c = {.r = &r, .via = "tun1", .via_mark = 0x00a60000u | FIRC_MARK_HANDLED};
    ASSERT(lookup_run(&r, &c));
    lookup_call_t gone = {.r = &r, .via = "tun9", .via_mark = VIA_MARK};
    ASSERT(lookup_run(&r, &gone));
    int asked = atomic_load(&r.stub.received);
    lookup_rig_down(&r);
    firc_doh_free(doh);
    ASSERT(held.ok);
    ASSERT(asks >= 1);
    ASSERT_FALSE(c.ok);
    ASSERT_FALSE(gone.ok);
    ASSERT_EQ(0, asked);
    ASSERT_EQ(asks, atomic_load(&g_fdoh.asks));
    PASS();
}

static int via_rig_queries(bool v6) {
    firc_kn_resolvers_t *res = resolvers_for("wg0", "9.9.9.9", NULL);
    if (res == NULL) { return -1; }
    lookup_rig_t r;
    if (!via_rig_up(&r, NULL, res)) { return -1; }
    via_set(r.l.app, "iface:wg0", VIA_FIELD, true, v6);
    if (firc_dnsproxy_start(r.proxy) != FIRC_OK) { return -1; }
    lookup_call_t c = {.r = &r, .via = "iface:wg0", .via_mark = VIA_MARK};
    bool ran = lookup_run(&r, &c);
    int asked = atomic_load(&r.stub.received);
    lookup_rig_down(&r);
    firc_kn_resolvers_stop(res);
    return ran && c.ok ? asked : -1;
}

TEST a_fetch_route_asks_aaaa_only_when_it_carries_v6(void) {
    ASSERT_EQ(1, via_rig_queries(false));
    ASSERT_EQ(2, via_rig_queries(true));
    PASS();
}

static void *raise_soon(void *ud) {
    sleep_ms(200);
    firc_cancel_raise(ud);
    return NULL;
}

TEST a_raised_cancel_ends_a_fetch_resolve_wait(void) {
    firc_doh_t *doh = firc_doh_new(NULL);
    ASSERT(doh != NULL);
    lookup_rig_t r;
    ASSERT(via_rig_up(&r, doh, NULL));
    atomic_store(&g_fdoh.silent, 1);
    via_set(r.l.app, "tun1", VIA_FIELD, true, false);
    ASSERT_EQ(FIRC_OK, firc_dnsproxy_start(r.proxy));
    firc_cancel_t *cancel = firc_cancel_new();
    ASSERT(cancel != NULL);
    lookup_call_t c = {.r = &r, .via = "tun1", .via_mark = VIA_MARK, .cancel = cancel};
    pthread_t th;
    ASSERT_EQ(0, pthread_create(&th, NULL, raise_soon, cancel));
    ASSERT(lookup_run(&r, &c));
    pthread_join(th, NULL);
    lookup_rig_down(&r);
    firc_doh_free(doh);
    firc_cancel_free(cancel);
    ASSERT_FALSE(c.ok);
    ASSERT(c.took_ms >= 150);
    ASSERT_LT(c.took_ms, 1500L);
    PASS();
}

TEST a_fetch_routes_pool_resolver_is_dropped_and_a_tunnel_takes_no_firmware(void) {
    firc_kn_iface_resolvers_t *items = calloc(2, sizeof(*items));
    ASSERT(items != NULL);
    snprintf(items[0].iface, sizeof(items[0].iface), "%s", "wg0");
    ASSERT_EQ(FIRC_RESOLVER_ADDR_OK, firc_resolver_addr_parse("198.18.0.53", &items[0].servers[0]));
    ASSERT_EQ(FIRC_RESOLVER_ADDR_OK, firc_resolver_addr_parse("9.9.9.9", &items[0].servers[1]));
    items[0].n = 2;
    snprintf(items[1].iface, sizeof(items[1].iface), "%s", "tun1");
    ASSERT_EQ(FIRC_RESOLVER_ADDR_OK, firc_resolver_addr_parse("8.8.4.4", &items[1].servers[0]));
    items[1].n = 1;
    firc_kn_resolver_map_t m = {.items = items, .n = 2};
    firc_kn_resolvers_t *res = firc_kn_resolvers_start(NULL, 30, NULL, NULL);
    ASSERT(res != NULL);
    firc_kn_resolvers_swap(res, &m);
    g_app_resolvers = res;
    locked_app_t l;
    ASSERT(locked_app_up(&l));
    firc_app_via_route_t v[2] = {{.target = "iface:wg0", .mark = VIA_FIELD, .up = true},
                                 {.target = "tun1", .mark = 0x00a60000u, .up = true}};
    firc_app_set_via_routes(l.app, v, 2);
    firc_resolve_route_t wg, tun;
    bool have_wg = fetch_route_of(l.router, "iface:wg0", &wg);
    bool have_tun = fetch_route_of(l.router, "tun1", &tun);
    locked_app_down(&l);
    firc_kn_resolvers_stop(res);
    ASSERT(have_wg);
    ASSERT_EQ(FIRC_RESOLVE_SOURCE_FIRMWARE, wg.source);
    ASSERT_EQ((size_t)1, wg.n_servers);
    ASSERT_EQ(9, wg.servers[0].ip.b[0]);
    ASSERT_EQ_FMT(VIA_MARK, wg.mark, "0x%x");
    ASSERT_STR_EQ("wg0", wg.iface);
    ASSERT(have_tun);
    ASSERT_EQ(FIRC_RESOLVE_SOURCE_DESYNC_DEFAULT, tun.source);
    ASSERT_EQ_FMT(0x00a60000u | FIRC_MARK_HANDLED, tun.mark, "0x%x");
    PASS();
}

static enum greatest_test_res dropped_route_body(locked_app_t *l, firc_doh_t *doh) {
    g_forgot.n = 0;
    via_set(l->app, "tun1", VIA_FIELD, true, false);
    firc_resolve_route_t rt;
    ASSERT(fetch_route_of(l->router, "tun1", &rt));
    ASSERT_EQ((size_t)2, rt.n_servers);
    uint16_t u1 = rt.url_ids[0], u2 = rt.url_ids[1];
    ASSERT(u1 != 0 && u2 != 0);
    ASSERT_STR_EQ(VIA_DOH1, firc_doh_url(doh, u1));
    ASSERT_STR_EQ(VIA_DOH2, firc_doh_url(doh, u2));
    size_t forgot = forgot_mark_count(VIA_MARK);
    firc_app_set_via_routes(l->app, NULL, 0);
    firc_resolve_route_t none;
    ASSERT_FALSE(fetch_route_of(l->router, "tun1", &none));
    ASSERT_FALSE(firc_resolve_router_route(l->router, rt.group_id, &none));
    ASSERT_EQ(NULL, firc_doh_url(doh, u1));
    ASSERT_EQ(NULL, firc_doh_url(doh, u2));
    ASSERT_EQ_FMT(forgot + 1, forgot_mark_count(VIA_MARK), "%zu");
    ASSERT_EQ((size_t)1, id_log_count(&g_forgot, rt.group_id));
    PASS();
}

TEST a_dropped_fetch_route_leaves_the_table_and_frees_its_doh_urls(void) {
    g_app_proxy = PROXY_SENTINEL;
    return with_doh_app(dropped_route_body);
}

TEST a_fetch_route_never_takes_a_groups_id(void) {
    locked_app_t l;
    ASSERT(locked_app_up(&l));
    firc_app_set_running(l.app, true);
    ASSERT_EQ(FIRC_OK, firc_app_add_group(l.app, activation_group(0xff, "a.example", NULL, NULL)));
    firc_app_via_route_t v[2] = {{.target = "tun1", .mark = VIA_FIELD, .up = true},
                                 {.target = "tun2", .mark = 0x00a60000u, .up = true}};
    firc_app_set_via_routes(l.app, v, 2);
    firc_resolve_route_t a, b, g;
    bool have_a = fetch_route_of(l.router, "tun1", &a);
    bool have_b = fetch_route_of(l.router, "tun2", &b);
    bool have_g = firc_resolve_router_route(l.router, id_of(0xffffffffu), &g);
    locked_app_down(&l);
    ASSERT(have_a && have_b && have_g);
    ASSERT_FALSE(g.fetch);
    ASSERT(firc_id_equal(id_of(0xfffffffeu), a.group_id));
    ASSERT(firc_id_equal(id_of(0xfffffffdu), b.group_id));
    PASS();
}

TEST a_group_added_under_a_fetch_routes_id_moves_the_fetch_route_and_forgets_its_state(void) {
    g_app_proxy = PROXY_SENTINEL;
    g_forgot.n = 0;
    locked_app_t l;
    ASSERT(locked_app_up(&l));
    firc_app_set_running(l.app, true);
    via_set(l.app, "tun1", VIA_FIELD, true, false);
    firc_resolve_route_t before, after, g;
    bool had = fetch_route_of(l.router, "tun1", &before);
    ASSERT_EQ(FIRC_OK, firc_app_add_group(l.app, activation_group(0xff, "a.example", NULL, NULL)));
    bool has = fetch_route_of(l.router, "tun1", &after);
    bool have_g = firc_resolve_router_route(l.router, id_of(0xffffffffu), &g);
    size_t forgot = id_log_count(&g_forgot, id_of(0xffffffffu));
    locked_app_down(&l);
    ASSERT(had && has && have_g);
    ASSERT(firc_id_equal(id_of(0xffffffffu), before.group_id));
    ASSERT(firc_id_equal(id_of(0xfffffffeu), after.group_id));
    ASSERT_FALSE(g.fetch);
    ASSERT_EQ((size_t)1, forgot);
    PASS();
}

TEST an_unchanged_route_list_does_not_republish(void) {
    locked_app_t l;
    ASSERT(locked_app_up(&l));
    g_svc_listened = 0;
    firc_app_set_svc_listener(l.app, svc_listened, NULL);
    via_set(l.app, "tun1", VIA_FIELD, true, false);
    int first = g_svc_listened;
    via_set(l.app, "tun1", VIA_FIELD, true, false);
    via_set(l.app, "tun1", VIA_FIELD, false, false);
    via_set(l.app, "tun1", VIA_FIELD, true, false);
    int same = g_svc_listened;
    via_set(l.app, "tun1", VIA_FIELD, true, true);
    int v6 = g_svc_listened;
    via_set(l.app, "tun1", 0x00a60000u, true, true);
    int mark = g_svc_listened;
    firc_app_set_svc_listener(l.app, NULL, NULL);
    locked_app_down(&l);
    ASSERT_EQ(1, first);
    ASSERT_EQ(1, same);
    ASSERT_EQ(2, v6);
    ASSERT_EQ(3, mark);
    PASS();
}

static enum greatest_test_res came_up_body(locked_app_t *l, firc_doh_t *doh) {
    (void)doh;
    size_t at = forgot_mark_count(VIA_MARK);
    via_set(l->app, "tun1", VIA_FIELD, false, false);
    ASSERT_EQ_FMT(at, forgot_mark_count(VIA_MARK), "%zu");
    via_set(l->app, "tun1", VIA_FIELD, true, false);
    ASSERT_EQ_FMTm("down to up forgets", at + 1, forgot_mark_count(VIA_MARK), "%zu");
    via_set(l->app, "tun1", VIA_FIELD, true, false);
    ASSERT_EQ_FMTm("up to up keeps", at + 1, forgot_mark_count(VIA_MARK), "%zu");
    via_set(l->app, "tun1", VIA_FIELD, false, false);
    ASSERT_EQ_FMTm("up to down keeps", at + 1, forgot_mark_count(VIA_MARK), "%zu");
    PASS();
}

TEST a_route_coming_up_forgets_its_doh_connections(void) { return with_doh_app(came_up_body); }

TEST a_fetch_route_change_is_said_once(void) {
    firc_kn_resolvers_t *res = resolvers_for("wg0", "9.9.9.9", NULL);
    ASSERT(res != NULL);
    g_app_resolvers = res;
    firc_doh_t *doh = firc_doh_new(NULL);
    ASSERT(doh != NULL);
    g_app_doh = doh;
    locked_app_t l;
    ASSERT(locked_app_up(&l));
    uint64_t since = journal_mark();
    firc_app_via_route_t v[2] = {{.target = "tun1", .mark = VIA_FIELD, .up = true},
                                 {.target = "iface:wg0", .mark = 0x00a60000u, .up = true}};
    firc_app_set_via_routes(l.app, v, 2);
    firc_app_republish_resolve_routes(l.app);
    size_t tun = journal_count_at(since, FIRC_LOG_INFO, "tunnels: fetch route through tun1 resolves through the DoH default");
    size_t wg = journal_count_at(since, FIRC_LOG_INFO,
                                 "tunnels: fetch route through iface:wg0 resolves through the firmware's resolvers for wg0");
    locked_app_down(&l);
    firc_doh_free(doh);
    firc_kn_resolvers_stop(res);
    ASSERT_EQ((size_t)1, tun);
    ASSERT_EQ((size_t)1, wg);
    PASS();
}

TEST an_unchanged_route_list_never_interrupts_the_committer(void) {
    locked_app_t l;
    ASSERT(locked_app_up(&l));
    via_set(l.app, "tun1", VIA_FIELD, true, false);
    uint64_t before = firc_app_nf_enters_for_test(l.app);
    via_set(l.app, "tun1", VIA_FIELD, true, false);
    via_set(l.app, "tun1", VIA_FIELD, false, false);
    via_set(l.app, "tun1", VIA_FIELD, true, false);
    uint64_t after = firc_app_nf_enters_for_test(l.app);
    locked_app_down(&l);
    ASSERT_EQ_FMT((unsigned long long)before, (unsigned long long)after, "%llu");
    PASS();
}

TEST a_target_replacing_another_takes_a_new_id_and_forgets_the_old(void) {
    g_app_proxy = PROXY_SENTINEL;
    memset(&g_forgot, 0, sizeof g_forgot);
    locked_app_t l;
    ASSERT(locked_app_up(&l));
    via_set(l.app, "tun1", VIA_FIELD, true, false);
    firc_resolve_route_t old, now, none;
    bool had = fetch_route_of(l.router, "tun1", &old);
    via_set(l.app, "tun2", 0x00a60000u, true, false);
    bool has = fetch_route_of(l.router, "tun2", &now);
    bool kept = fetch_route_of(l.router, "tun1", &none);
    size_t forgot = id_log_count(&g_forgot, old.group_id);
    locked_app_down(&l);
    ASSERT(had && has);
    ASSERT_FALSE(kept);
    ASSERT_FALSE(firc_id_equal(old.group_id, now.group_id));
    ASSERT(firc_id_equal(id_of(0xfffffffeu), now.group_id));
    ASSERT_EQ((size_t)1, forgot);
    PASS();
}

TEST a_kept_target_keeps_its_id_and_route_when_another_joins(void) {
    firc_doh_t *doh = firc_doh_new(NULL);
    ASSERT(doh != NULL);
    g_app_doh = doh;
    locked_app_t l;
    ASSERT(locked_app_up(&l));
    via_set(l.app, "tun1", VIA_FIELD, true, false);
    firc_resolve_route_t before, after;
    bool had = fetch_route_of(l.router, "tun1", &before);
    firc_app_via_route_t v[2] = {{.target = "tun1", .mark = VIA_FIELD, .up = true},
                                 {.target = "tun2", .mark = 0x00a60000u, .up = true}};
    firc_app_set_via_routes(l.app, v, 2);
    bool has = fetch_route_of(l.router, "tun1", &after);
    locked_app_down(&l);
    firc_doh_free(doh);
    ASSERT(had && has);
    ASSERT(firc_id_equal(before.group_id, after.group_id));
    ASSERT_EQ(before.gen, after.gen);
    ASSERT_EQ((size_t)2, after.n_servers);
    PASS();
}

TEST a_kept_targets_resolver_is_not_said_again_when_another_joins(void) {
    firc_doh_t *doh = firc_doh_new(NULL);
    ASSERT(doh != NULL);
    g_app_doh = doh;
    locked_app_t l;
    ASSERT(locked_app_up(&l));
    uint64_t since = journal_mark();
    via_set(l.app, "tun1", VIA_FIELD, true, false);
    firc_app_via_route_t v[2] = {{.target = "tun1", .mark = VIA_FIELD, .up = true},
                                 {.target = "tun2", .mark = 0x00a60000u, .up = true}};
    firc_app_set_via_routes(l.app, v, 2);
    size_t tun1 = journal_count_at(since, FIRC_LOG_INFO, "tunnels: fetch route through tun1 resolves through the DoH default");
    size_t tun2 = journal_count_at(since, FIRC_LOG_INFO, "tunnels: fetch route through tun2 resolves through the DoH default");
    locked_app_down(&l);
    firc_doh_free(doh);
    ASSERT_EQ((size_t)1, tun1);
    ASSERT_EQ((size_t)1, tun2);
    PASS();
}

TEST a_route_with_no_resolver_says_so_and_resolves_nothing(void) {
    lookup_rig_t r;
    ASSERT(via_rig_up(&r, NULL, NULL));
    uint64_t since = journal_mark();
    via_set(r.l.app, "iface:wg0", VIA_FIELD, true, false);
    size_t said = journal_count_at(since, FIRC_LOG_INFO, "tunnels: fetch route through iface:wg0 has no resolver");
    ASSERT_EQ(FIRC_OK, firc_dnsproxy_start(r.proxy));
    lookup_call_t c = {.r = &r, .via = "iface:wg0", .via_mark = VIA_MARK};
    ASSERT(lookup_run(&r, &c));
    size_t told = journal_count_at(
        since, FIRC_LOG_INFO,
        "tunnels: fetch route through iface:wg0: list.example.com not resolved: the route has no resolver");
    int asked = atomic_load(&r.stub.received);
    lookup_rig_down(&r);
    ASSERT_EQ((size_t)1, said);
    ASSERT_FALSE(c.ok);
    ASSERT_STR_EQ("", c.addrs);
    ASSERT_EQ((size_t)1, told);
    ASSERT_EQ(0, asked);
    PASS();
}

/* Catches: deleting an unrouted group queueing a flush or holding back its mark field. */
TEST deleting_a_group_that_never_came_up_holds_nothing(void) {
    locked_app_t l;
    ASSERT(locked_app_up(&l));
    fake_rtnl_set_link_flags(l.kernel, 0x1 | 0x10);
    firc_app_set_running(l.app, true);
    firc_id_t gid = {{1, 1, 1, 1}};
    ASSERT_EQ(FIRC_OK, firc_app_add_group(l.app, activation_group(1, "a.example", NULL, NULL)));
    uint32_t field = field_of(&l, 1);

    fake_rtnl_fail_next_of(l.kernel, RTM_NEWRULE, EPERM);
    uint64_t started = firc_app_nf_passes_for_test(l.app);
    ASSERT_EQ(FIRC_OK, firc_app_update_group(l.app, gid, activation_group(1, "a.example", NULL, NULL)));
    ASSERT_STR_EQ("not-enabled", live_reason(&l, 1));
    ASSERT(wait_written_after(&l, started));

    firc_app_nf_enter(l.app);
    ASSERT(firc_app_remove_group_by_id(l.app, gid));
    ASSERT_EQ(FIRC_OK, firc_app_add_group(l.app, activation_group(2, "b.example", NULL, NULL)));
    uint32_t next = field_of(&l, 2);
    firc_app_nf_leave(l.app);
    ASSERT_EQ_FMTm("its field was free at once", field, next, "0x%x");
    locked_app_down(&l);
    PASS();
}

/* Catches: a rule edit or rename resetting every flow of a group that came back on the same field. */
TEST a_rule_edit_that_comes_back_keeps_its_flows_after_the_pass(void) {
    locked_app_t l;
    ASSERT(locked_app_up(&l));
    fake_rtnl_set_link_flags(l.kernel, 0x1 | 0x10);
    firc_app_set_running(l.app, true);
    firc_id_t gid = {{1, 1, 1, 1}};
    ASSERT_EQ(FIRC_OK, firc_app_add_group(l.app, activation_group(1, "a.example", NULL, NULL)));
    uint32_t field = field_of(&l, 1);
    const uint8_t one[4] = {198, 18, 0, 5};
    ASSERT(first_pass_done(&l));
    fake_ct_add(l.ctk, AF_INET, k_flow_src, k_flow_dst, one, field | FIRC_MARK_HANDLED);

    uint64_t started = firc_app_nf_passes_for_test(l.app);
    ASSERT_EQ(FIRC_OK, firc_app_update_group(l.app, gid, activation_group(1, "b.example", NULL, NULL)));
    ASSERT(wait_written_after(&l, started));
    ASSERT_STR_EQ("live", live_reason(&l, 1));
    ASSERT_EQ_FMTm("on the same field", field, field_of(&l, 1), "0x%x");
    ASSERT_EQ_FMTm("nothing was flushed", (size_t)0, fake_ct_deletes(l.ctk), "%zu");
    locked_app_down(&l);
    PASS();
}

/* Catches: a rule edit whose re-enable fails keeping its flows, or flushing them before the pass. */
TEST a_rule_edit_whose_re_enable_fails_flushes_its_flows_after_the_pass(void) {
    locked_app_t l;
    ASSERT(locked_app_up(&l));
    fake_rtnl_set_link_flags(l.kernel, 0x1 | 0x10);
    firc_app_set_running(l.app, true);
    firc_id_t gid = {{1, 1, 1, 1}};
    ASSERT_EQ(FIRC_OK, firc_app_add_group(l.app, activation_group(1, "a.example", NULL, NULL)));
    const uint8_t one[4] = {198, 18, 0, 5};
    ASSERT(first_pass_done(&l));
    fake_ct_add(l.ctk, AF_INET, k_flow_src, k_flow_dst, one, field_of(&l, 1) | FIRC_MARK_HANDLED);

    firc_app_nf_enter(l.app);
    fake_rtnl_fail_next_of(l.kernel, RTM_NEWRULE, EPERM);
    uint64_t started = firc_app_nf_passes_for_test(l.app);
    ASSERT_EQ(FIRC_OK, firc_app_update_group(l.app, gid, activation_group(1, "b.example", NULL, NULL)));
    bool refused = !fake_rtnl_failure_armed(l.kernel);
    size_t early = fake_ct_deletes(l.ctk);
    firc_app_nf_leave(l.app);
    ASSERTm("the re-enable met the refusal", refused);
    ASSERT_STR_EQ("not-enabled", live_reason(&l, 1));
    ASSERT_EQ_FMTm("nothing is flushed before the pass", (size_t)0, early, "%zu");
    ASSERT(wait_written_after(&l, started));
    ASSERTm("its flows went after it", fake_ct_deleted(l.ctk, one, 4));
    locked_app_down(&l);
    PASS();
}

/* Catches: a daemon stop dropping the flushes still queued. */
TEST stopping_pays_the_flushes_still_queued(void) {
    locked_app_t l;
    ASSERT(locked_app_up(&l));
    fake_rtnl_set_link_flags(l.kernel, 0x1 | 0x10);
    firc_app_set_running(l.app, true);
    firc_id_t gid = {{1, 1, 1, 1}};
    uint64_t started = firc_app_nf_passes_for_test(l.app);
    ASSERT_EQ(FIRC_OK, firc_app_add_group(l.app, activation_group(1, "a.example", NULL, NULL)));
    ASSERT(wait_written_after(&l, started));
    const uint8_t one[4] = {198, 18, 0, 5};
    fake_ct_add(l.ctk, AF_INET, k_flow_src, k_flow_dst, one, field_of(&l, 1) | FIRC_MARK_HANDLED);

    firc_fake_ipt_refuse_rules_containing(l.fake, "FIRC_DNAT");
    size_t calls = firc_fake_ipt_attempts(l.fake);
    ASSERT(firc_app_remove_group_by_id(l.app, gid));
    ASSERTm("a pass tried and was refused", a_restore_was_tried(&l, calls));
    ASSERT_FALSEm("so nothing was paid", fake_ct_deleted(l.ctk, one, 4));
    firc_fake_ipt_refuse_rules_containing(l.fake, NULL);

    firc_app_destroy(l.app);
    l.app = NULL;
    ASSERTm("the stop paid it", fake_ct_deleted(l.ctk, one, 4));
    locked_app_down(&l);
    PASS();
}

/* Catches: flushes not paid by the report on the loop, or paid on the committer thread instead. */
TEST a_report_on_the_loop_pays_the_flushes_it_carried(void) {
    firc_loop_t *loop = NULL;
    ASSERT_EQ(FIRC_OK, firc_loop_create(&loop));
    locked_app_t l;
    ASSERT(locked_app_up_with_loop(&l, loop));
    fake_rtnl_set_link_flags(l.kernel, 0x1 | 0x10);
    firc_app_set_running(l.app, true);
    ASSERT_EQ(FIRC_OK, firc_app_add_group(l.app, activation_group(1, "a.example", NULL, NULL)));
    const uint8_t real[4] = {93, 184, 216, 34};
    fake_ct_add(l.ctk, AF_INET, k_flow_src, real, real, field_of(&l, 1) | FIRC_MARK_HANDLED);

    uint64_t started = firc_app_nf_passes_for_test(l.app);
    ASSERT(firc_app_remove_group_by_id(l.app, (firc_id_t){{1, 1, 1, 1}}));
    ASSERT(wait_written_after(&l, started));
    ASSERT_FALSEm("the pass itself pays nothing", fake_ct_deleted(l.ctk, real, 4));
    ASSERT(run_loop_for(loop, 300));
    ASSERTm("its report, run on the loop, does", fake_ct_deleted(l.ctk, real, 4));
    locked_app_down(&l);
    firc_loop_destroy(loop);
    PASS();
}

typedef enum { EDIT_PUT_GROUP, EDIT_PUT_RULES, EDIT_SAVE_ALL, EDIT_LIST_REFRESH, EDIT_LIST_PATCH } subnet_edit_t;

static const uint8_t k_gone_dst[4] = {10, 1, 0, 5}, k_kept_dst[4] = {10, 2, 0, 5}, k_loose_dst[4] = {10, 3, 0, 5};
static const uint8_t k_named_real[4] = {93, 184, 216, 34};
static const char *const k_both[] = {"10.1.0.0/16", "10.2.0.0/16"};

static bool edit_is_list(subnet_edit_t how) { return how == EDIT_LIST_REFRESH || how == EDIT_LIST_PATCH; }

static firc_group_t *subnet_group(const char *const *subnets, size_t n, bool as_list) {
    firc_group_t *g = activation_group(1, "a.example", NULL, NULL);
    if (as_list) {
        test_group_set_list(g);
        firc_strset(&g->lists[0]->url, "https://x.example/l");
        g->lists[0]->has_body_hash = true;
    }
    for (size_t i = 0; i < n; i++) {
        if (as_list) {
            firc_sub_rules_push(&g->lists[0]->rules, subnets[i], FIRC_RULE_SUBNET, true, test_random_id());
        } else {
            firc_group_add_rule(g, edit_rule(FIRC_RULE_SUBNET, subnets[i]));
        }
    }
    return g;
}

static void plant_flow(locked_app_t *l, uint8_t tag, const uint8_t *dst, const uint8_t *reply) {
    fake_ct_add(l->ctk, AF_INET, k_flow_src, dst, reply, field_of(l, tag) | FIRC_MARK_HANDLED);
}

static bool subnet_flows_up(locked_app_t *l, bool as_list) {
    if (!locked_app_up(l)) { return false; }
    fake_rtnl_set_link_flags(l->kernel, 0x1 | 0x10);
    firc_app_set_running(l->app, true);
    if (firc_app_add_group(l->app, subnet_group(k_both, 2, as_list)) != FIRC_OK) { return false; }
    if (!first_pass_done(l)) { return false; }
    firc_ip_t fake;
    if (!issue(l, "a.example", 1, &fake)) { return false; }
    plant_flow(l, 1, k_gone_dst, k_gone_dst);
    plant_flow(l, 1, k_kept_dst, k_kept_dst);
    plant_flow(l, 1, fake.b, k_named_real);
    plant_flow(l, 1, k_loose_dst, k_loose_dst);
    return true;
}

static firc_err_t refresh_list_at(locked_app_t *l, size_t at, const char *const *want, size_t n) {
    firc_group_t *g = firc_ruleset_group_mut(firc_app_find_group_by_id(l->app, (firc_id_t){{1, 1, 1, 1}}));
    firc_sub_event_t *ev = sync_event(l->app, 1, FIRC_SUB_EV_RESULT);
    if (ev == NULL) { return FIRC_ERR_NOMEM; }
    ev->list_id = g->lists[at]->id;
    ev->seq = g->lists[at]->sync_seq;
    ev->result = FIRC_SUB_RESULT_PARSED;
    firc_sub_rules_init(&ev->rules);
    for (size_t i = 0; i < n; i++) {
        firc_sub_rules_push(&ev->rules, want[i], FIRC_RULE_SUBNET, true, test_random_id());
    }
    memset(ev->hash, (int)n + 1, sizeof(ev->hash));
    firc_app_on_sync_event(l->app, ev, 1000);
    return g->lists[at]->sync_state == FIRC_SUB_SYNC_ERROR ? FIRC_ERR_STATE : FIRC_OK;
}

static firc_err_t refresh_list(locked_app_t *l, const char *const *want, size_t n) {
    return refresh_list_at(l, 0, want, n);
}

static bool among(const char *text, const char *const *want, size_t n) {
    for (size_t i = 0; i < n; i++) {
        if (strcmp(text, want[i]) == 0) { return true; }
    }
    return false;
}

static firc_err_t disable_list_rules_but(locked_app_t *l, const char *const *want, size_t n) {
    firc_id_t gid = {{1, 1, 1, 1}};
    const firc_sub_rules_t *rules = &(firc_ruleset_group(firc_app_find_group_by_id(l->app, gid)))->lists[0]->rules;
    firc_list_rule_edit_t edits[4];
    size_t k = 0;
    for (size_t i = 0; i < rules->n && k < 4; i++) {
        if (among(firc_sub_rules_text(rules, i), want, n)) { continue; }
        edits[k++] = (firc_list_rule_edit_t){.rule = firc_sub_rules_id(rules, i), .has_enable = true, .enable = false};
    }
    char msg[128] = "";
    return firc_app_patch_list_rules(l->app, gid, list0(l->app, gid), edits, k, msg, sizeof(msg));
}

static firc_err_t set_subnets_by(locked_app_t *l, subnet_edit_t how, const char *const *want, size_t n) {
    firc_id_t gid = {{1, 1, 1, 1}};
    switch (how) {
    case EDIT_PUT_GROUP:
        return firc_app_update_group(l->app, gid, subnet_group(want, n, false));
    case EDIT_SAVE_ALL: {
        firc_group_t **all = calloc(1, sizeof(*all));
        if (all == NULL) { return FIRC_ERR_NOMEM; }
        all[0] = subnet_group(want, n, false);
        return firc_app_replace_groups(l->app, all, 1);
    }
    case EDIT_PUT_RULES: {
        firc_ruleset_t *rs = firc_app_find_group_by_id(l->app, gid);
        firc_group_t *g = firc_ruleset_group_mut(rs);
        for (size_t i = 0; i < g->n_rules; i++) { firc_rule_free(g->rules[i]); }
        free(g->rules);
        g->rules = NULL;
        g->n_rules = 0;
        firc_group_add_rule(g, edit_rule(FIRC_RULE_DOMAIN, "a.example"));
        for (size_t i = 0; i < n; i++) { firc_group_add_rule(g, edit_rule(FIRC_RULE_SUBNET, want[i])); }
        return firc_app_sync_group(l->app, rs);
    }
    case EDIT_LIST_REFRESH:
        return refresh_list(l, want, n);
    case EDIT_LIST_PATCH:
        return disable_list_rules_but(l, want, n);
    }
    return FIRC_ERR_INVAL;
}

static enum greatest_test_res a_removed_prefix_s_flows_go_after_the_pass(subnet_edit_t how) {
    locked_app_t l;
    ASSERT(subnet_flows_up(&l, edit_is_list(how)));
    uint32_t field = field_of(&l, 1);
    static const char *const keep[] = {"10.2.0.0/16"};
    firc_app_nf_enter(l.app);
    uint64_t started = firc_app_nf_passes_for_test(l.app);
    firc_err_t err = set_subnets_by(&l, how, keep, 1);
    size_t early = fake_ct_deletes(l.ctk);
    firc_app_nf_leave(l.app);
    ASSERT_EQ(FIRC_OK, err);
    ASSERT_EQ_FMTm("nothing is flushed before the pass", (size_t)0, early, "%zu");
    ASSERT(wait_written_after(&l, started));
    ASSERT_EQ_FMTm("fixture: routed on the same field", field, field_of(&l, 1), "0x%x");
    ASSERTm("the removed prefix's flow went", fake_ct_deleted(l.ctk, k_gone_dst, 4));
    ASSERT_FALSEm("the kept prefix's flow stays", fake_ct_deleted(l.ctk, k_kept_dst, 4));
    ASSERT_FALSEm("the flow to the group's fake address stays", fake_ct_deleted(l.ctk, k_named_real, 4));
    locked_app_down(&l);
    PASS();
}

static enum greatest_test_res a_set_that_loses_no_cover_flushes_nothing(subnet_edit_t how) {
    locked_app_t l;
    ASSERT(subnet_flows_up(&l, edit_is_list(how)));
    static const char *const more[] = {"10.1.0.0/16", "10.2.0.0/16", "10.4.0.0/16"};
    static const char *const wider[] = {"10.0.0.0/15", "10.2.0.0/16", "10.4.0.0/16"};
    uint64_t started = firc_app_nf_passes_for_test(l.app);
    ASSERT_EQ(FIRC_OK, set_subnets_by(&l, how, k_both, 2));
    ASSERT_EQ(FIRC_OK, set_subnets_by(&l, how, more, 3));
    ASSERT(wait_written_after(&l, started));
    started = firc_app_nf_passes_for_test(l.app);
    ASSERT_EQ(FIRC_OK, set_subnets_by(&l, how, wider, 3));
    ASSERT(wait_written_after(&l, started));
    ASSERTm("fixture: the chain marks the wider prefix", chain_marks(&l, (firc_id_t){{1, 1, 1, 1}}, "10.0.0.0/15"));
    ASSERT_EQ_FMTm("not even the flow no prefix covers was swept", (size_t)0, fake_ct_deletes(l.ctk), "%zu");
    locked_app_down(&l);
    PASS();
}

/* Catches: a PUT of a group that drops a subnet rule leaving its flows to the barrier. */
TEST a_group_put_without_a_prefix_flushes_its_flows_after_the_pass(void) {
    return a_removed_prefix_s_flows_go_after_the_pass(EDIT_PUT_GROUP);
}

/* Catches: a PUT, POST or DELETE of a group's rules dropping a subnet without flushing its flows. */
TEST a_rules_put_without_a_prefix_flushes_its_flows_after_the_pass(void) {
    return a_removed_prefix_s_flows_go_after_the_pass(EDIT_PUT_RULES);
}

/* Catches: the WebUI's Save of every group dropping a subnet without flushing its flows. */
TEST a_save_of_all_groups_without_a_prefix_flushes_its_flows_after_the_pass(void) {
    return a_removed_prefix_s_flows_go_after_the_pass(EDIT_SAVE_ALL);
}

/* Catches: a list refresh that lost a subnet leaving its flows to the barrier. */
TEST a_list_refresh_without_a_prefix_flushes_its_flows_after_the_pass(void) {
    return a_removed_prefix_s_flows_go_after_the_pass(EDIT_LIST_REFRESH);
}

/* Catches: a list's subnet rule switched off without flushing its flows. */
TEST a_list_rule_switched_off_flushes_its_flows_after_the_pass(void) {
    return a_removed_prefix_s_flows_go_after_the_pass(EDIT_LIST_PATCH);
}

/* Catches: a group PUT that keeps, adds or widens prefixes paying a sweep. */
TEST a_group_put_that_loses_no_cover_flushes_nothing(void) {
    return a_set_that_loses_no_cover_flushes_nothing(EDIT_PUT_GROUP);
}

/* Catches: a rules PUT that keeps, adds or widens prefixes paying a sweep. */
TEST a_rules_put_that_loses_no_cover_flushes_nothing(void) {
    return a_set_that_loses_no_cover_flushes_nothing(EDIT_PUT_RULES);
}

/* Catches: a Save of every group that keeps, adds or widens prefixes paying a sweep. */
TEST a_save_of_all_groups_that_loses_no_cover_flushes_nothing(void) {
    return a_set_that_loses_no_cover_flushes_nothing(EDIT_SAVE_ALL);
}

/* Catches: a list refresh that keeps, adds or widens prefixes paying a sweep. */
TEST a_list_refresh_that_loses_no_cover_flushes_nothing(void) {
    return a_set_that_loses_no_cover_flushes_nothing(EDIT_LIST_REFRESH);
}

/* Catches: one group's lost prefix sweeping another group's flows. */
TEST a_lost_prefix_sweeps_only_its_own_group_s_flows(void) {
    locked_app_t l;
    ASSERT(subnet_flows_up(&l, false));
    ASSERT_EQ(FIRC_OK, firc_app_add_group(l.app, activation_group(2, "b.example", NULL, NULL)));
    const uint8_t theirs[4] = {10, 9, 0, 5};
    plant_flow(&l, 2, theirs, theirs);
    uint64_t started = firc_app_nf_passes_for_test(l.app);
    static const char *const keep[] = {"10.2.0.0/16"};
    ASSERT_EQ(FIRC_OK, set_subnets_by(&l, EDIT_PUT_RULES, keep, 1));
    ASSERT(wait_written_after(&l, started));
    ASSERTm("fixture: its own flow went", fake_ct_deleted(l.ctk, k_gone_dst, 4));
    ASSERT_FALSEm("group 2's flow no prefix covers stays", fake_ct_deleted(l.ctk, theirs, 4));
    locked_app_down(&l);
    PASS();
}

/* Catches: a list not loaded since the start read as empty, so a hand edit resets the flows it routed. */
TEST a_list_not_loaded_yet_keeps_its_group_s_flows_outside_the_pool(void) {
    locked_app_t l;
    ASSERT(subnet_flows_up(&l, false));
    firc_group_t *g = firc_ruleset_group_mut(firc_app_find_group_by_id(l.app, (firc_id_t){{1, 1, 1, 1}}));
    test_group_set_list(g);
    firc_strset(&g->lists[0]->url, "https://x.example/l");
    uint64_t started = firc_app_nf_passes_for_test(l.app);
    static const char *const keep[] = {"10.2.0.0/16"};
    ASSERT_EQ(FIRC_OK, set_subnets_by(&l, EDIT_PUT_RULES, keep, 1));
    ASSERT(wait_written_after(&l, started));
    ASSERT_FALSEm("its list may route 10.1.0.0/16", fake_ct_deleted(l.ctk, k_gone_dst, 4));
    ASSERT_FALSEm("or 10.3.0.0/16", fake_ct_deleted(l.ctk, k_loose_dst, 4));
    locked_app_down(&l);
    PASS();
}

static enum greatest_test_res first_load_sweeps(const char *const *loaded, size_t n) {
    locked_app_t l;
    ASSERT(subnet_flows_up(&l, false));
    firc_group_t *g = firc_ruleset_group_mut(firc_app_find_group_by_id(l.app, (firc_id_t){{1, 1, 1, 1}}));
    test_group_set_list(g);
    firc_strset(&g->lists[0]->url, "https://x.example/l");
    const uint8_t listed[4] = {10, 5, 0, 5};
    plant_flow(&l, 1, listed, listed);
    uint64_t started = firc_app_nf_passes_for_test(l.app);
    static const char *const keep[] = {"10.2.0.0/16"};
    ASSERT_EQ(FIRC_OK, set_subnets_by(&l, EDIT_PUT_RULES, keep, 1));
    ASSERT(wait_written_after(&l, started));
    ASSERT_FALSEm("fixture: kept while the list is not loaded", fake_ct_deleted(l.ctk, k_gone_dst, 4));

    firc_app_nf_enter(l.app);
    started = firc_app_nf_passes_for_test(l.app);
    ASSERT_EQ(FIRC_OK, refresh_list(&l, loaded, n));
    size_t early = fake_ct_deletes(l.ctk);
    firc_app_nf_leave(l.app);
    ASSERT_EQ_FMTm("nothing is flushed before the pass", (size_t)0, early, "%zu");
    ASSERT(wait_written_after(&l, started));
    ASSERTm("the prefix nothing covers now went", fake_ct_deleted(l.ctk, k_gone_dst, 4));
    ASSERT_EQm("the loaded list's prefix stays, an empty list's goes", n == 0, fake_ct_deleted(l.ctk, listed, 4));
    ASSERT_FALSEm("the hand rule's prefix stays", fake_ct_deleted(l.ctk, k_kept_dst, 4));
    ASSERT_FALSEm("the flow to the group's fake address stays", fake_ct_deleted(l.ctk, k_named_real, 4));
    locked_app_down(&l);
    PASS();
}

/* Catches: a sweep put off while the list was not loaded never paid once it loads with prefixes. */
TEST a_list_s_first_load_sweeps_what_nothing_covers_after_the_pass(void) {
    static const char *const loaded[] = {"10.5.0.0/16"};
    return first_load_sweeps(loaded, 1);
}

/* Catches: the same put-off sweep never paid when the list loads empty, matching the rules it held. */
TEST an_empty_list_s_first_load_sweeps_too(void) {
    return first_load_sweeps(NULL, 0);
}

static bool loaded_and_unloaded_lists_up(locked_app_t *l) {
    if (!subnet_flows_up(l, false)) { return false; }
    firc_group_t *g = firc_ruleset_group_mut(firc_app_find_group_by_id(l->app, (firc_id_t){{1, 1, 1, 1}}));
    firc_group_list_t *loaded = test_group_add_list_at(g, "https://x.example/l");
    firc_group_list_t *unloaded = test_group_add_list_at(g, "https://y.example/l");
    if (loaded == NULL || unloaded == NULL) { return false; }
    loaded->has_body_hash = true;
    if (firc_sub_rules_push(&loaded->rules, "10.5.0.0/16", FIRC_RULE_SUBNET, true, test_random_id()) != FIRC_OK) {
        return false;
    }
    uint64_t started = firc_app_nf_passes_for_test(l->app);
    static const char *const keep[] = {"10.2.0.0/16"};
    if (set_subnets_by(l, EDIT_PUT_RULES, keep, 1) != FIRC_OK) { return false; }
    return wait_written_after(l, started);
}

TEST a_second_list_not_loaded_keeps_its_group_s_flows(void) {
    locked_app_t l;
    ASSERT(loaded_and_unloaded_lists_up(&l));
    ASSERT_FALSEm("list 1 may route 10.1.0.0/16", fake_ct_deleted(l.ctk, k_gone_dst, 4));
    ASSERT_FALSEm("or 10.3.0.0/16", fake_ct_deleted(l.ctk, k_loose_dst, 4));
    locked_app_down(&l);
    PASS();
}

TEST the_second_list_first_load_sweeps(void) {
    locked_app_t l;
    ASSERT(loaded_and_unloaded_lists_up(&l));
    ASSERT_FALSEm("fixture: kept while list 1 is not loaded", fake_ct_deleted(l.ctk, k_gone_dst, 4));
    uint64_t started = firc_app_nf_passes_for_test(l.app);
    static const char *const loaded[] = {"10.6.0.0/16"};
    ASSERT_EQ(FIRC_OK, refresh_list_at(&l, 1, loaded, 1));
    ASSERT(wait_written_after(&l, started));
    ASSERTm("the prefix nothing covers now went", fake_ct_deleted(l.ctk, k_gone_dst, 4));
    ASSERT_FALSEm("the hand rule's prefix stays", fake_ct_deleted(l.ctk, k_kept_dst, 4));
    locked_app_down(&l);
    PASS();
}

/* Catches: a removed subnet6 rule's flows left to the barrier, or a kept v6 prefix's flows reset. */
TEST a_rules_put_without_a_v6_prefix_flushes_its_flows_after_the_pass(void) {
    locked_app_t l;
    ASSERT(locked_app_up(&l));
    fake_rtnl_set_link_flags(l.kernel, 0x1 | 0x10);
    firc_app_set_running(l.app, true);
    firc_id_t gid = {{1, 1, 1, 1}};
    firc_group_t *g = activation_group(1, "a.example", NULL, NULL);
    firc_group_add_rule(g, edit_rule(FIRC_RULE_SUBNET6, "2001:db8:1::/48"));
    firc_group_add_rule(g, edit_rule(FIRC_RULE_SUBNET6, "2001:db8:2::/48"));
    ASSERT_EQ(FIRC_OK, firc_app_add_group(l.app, g));
    ASSERT(first_pass_done(&l));
    const uint8_t src6[16] = {0xfd, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x10};
    const uint8_t gone6[16] = {0x20, 0x01, 0x0d, 0xb8, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 5};
    const uint8_t kept6[16] = {0x20, 0x01, 0x0d, 0xb8, 0, 2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 5};
    fake_ct_add(l.ctk, AF_INET6, src6, gone6, gone6, field_of(&l, 1) | FIRC_MARK_HANDLED);
    fake_ct_add(l.ctk, AF_INET6, src6, kept6, kept6, field_of(&l, 1) | FIRC_MARK_HANDLED);

    firc_app_nf_enter(l.app);
    uint64_t started = firc_app_nf_passes_for_test(l.app);
    firc_ruleset_t *rs = firc_app_find_group_by_id(l.app, gid);
    firc_group_t *live = firc_ruleset_group_mut(rs);
    for (size_t i = 0; i < live->n_rules; i++) { firc_rule_free(live->rules[i]); }
    free(live->rules);
    live->rules = NULL;
    live->n_rules = 0;
    firc_group_add_rule(live, edit_rule(FIRC_RULE_DOMAIN, "a.example"));
    firc_group_add_rule(live, edit_rule(FIRC_RULE_SUBNET6, "2001:db8:2::/48"));
    firc_err_t err = firc_app_sync_group(l.app, rs);
    size_t early = fake_ct_deletes(l.ctk);
    firc_app_nf_leave(l.app);
    ASSERT_EQ(FIRC_OK, err);
    ASSERT_EQ_FMTm("nothing is flushed before the pass", (size_t)0, early, "%zu");
    ASSERT(wait_written_after(&l, started));
    ASSERTm("the removed v6 prefix's flow went", fake_ct_deleted(l.ctk, gone6, 16));
    ASSERT_FALSEm("the kept v6 prefix's flow stays", fake_ct_deleted(l.ctk, kept6, 16));
    locked_app_down(&l);
    PASS();
}

static uint32_t g_stub_mark;
static bool stub_mark(const char *policy, uint32_t *mark, void *ud) {
    (void)ud;
    if (strcmp(policy, "Kids") == 0 && g_stub_mark != 0) { *mark = g_stub_mark; return true; }
    if (strcmp(policy, "Guests") == 0) { *mark = 0x0ffffaadu; return true; }
    return false;
}
static firc_err_t stub_hosts(const firc_ip_t *net, uint8_t prefix, bool deny, firc_devsel_addr_fn cb, void *cb_ud,
                             void *ud) {
    (void)net; (void)prefix; (void)deny; (void)cb; (void)cb_ud; (void)ud;
    return FIRC_OK;
}
static bool g_kids_host;
static firc_err_t stub_policy_hosts(const char *policy, bool deny, firc_devsel_addr_fn cb, void *cb_ud, void *ud) {
    (void)ud;
    (void)deny;
    firc_ip_t h = {{192, 168, 1, 40}, 4};
    if (strcmp(policy, "Kids") == 0 && g_kids_host) { cb(&h, cb_ud); }
    return FIRC_OK;
}

static firc_group_t *selector_group(uint8_t tag, char **allow, size_t na, char **deny, size_t nd) {
    firc_group_t *g = activation_group(tag, "a.example", NULL, NULL);
    firc_devsel_spec_t s = {.allow = allow, .n_allow = na, .deny = deny, .n_deny = nd};
    if (firc_devsel_spec_copy(&g->devices, &s) != FIRC_OK) { abort(); }
    return g;
}

static void devices_chain_of(const locked_app_t *l, firc_id_t gid, char *out, size_t cap) {
    firc_ruleset_devices_chain_name_for(l->cfg.app.netfilter.iptables.chain_prefix, gid, out, cap);
}

/* Whether the mangle chain has a rule containing `needle`, read under the netfilter lock. */
static bool mangle_has(locked_app_t *l, const char *chain, const char *needle) {
    firc_app_nf_enter(l->app);
    bool has = chain_has_text_in(l->fake, "mangle", chain, needle);
    firc_app_nf_leave(l->app);
    return has;
}

static bool mangle_chain_there(locked_app_t *l, const char *chain) {
    firc_app_nf_enter(l->app);
    bool there = firc_fake_ipt_chain_exists(l->fake, "mangle", chain);
    firc_app_nf_leave(l->app);
    return there;
}

/* Catches: the app not handing the rulesets its lookup, or the enable not rendering the devices chain. */
TEST a_selector_group_s_chunk_jumps_to_its_devices_chain(void) {
    locked_app_t l;
    ASSERT(locked_app_up(&l));
    fake_rtnl_set_link_flags(l.kernel, 0x1 | 0x10);
    g_stub_mark = 0x0ffffaabu;
    firc_app_set_device_lookup(l.app, stub_mark, stub_hosts, stub_policy_hosts, NULL, NULL);
    firc_app_set_running(l.app, true);
    firc_id_t gid = {{1, 1, 1, 1}};
    char kids[] = "policy:Kids";
    char *allow[] = {kids};
    ASSERT_EQ(FIRC_OK, firc_app_add_group(l.app, selector_group(1, allow, 1, NULL, 0)));
    firc_ip_t fake;
    uint64_t started = firc_app_nf_passes_for_test(l.app);
    ASSERT(issue(&l, "a.example", 1, &fake));
    ASSERT(wait_written_after(&l, started));
    char chain[64], dchain[64], jump[80];
    chain_of(&l, gid, chain, sizeof(chain));
    devices_chain_of(&l, gid, dchain, sizeof(dchain));
    snprintf(jump, sizeof(jump), "-j %s", dchain);
    ASSERTm("the chunk jumps", mangle_has(&l, chain, jump));
    ASSERTm("the policy's mark, masked", mangle_has(&l, dchain, "-m mark --mark 0xf00faab/0xbf00ffff -j MARK"));
    g_stub_mark = 0;
    locked_app_down(&l);
    PASS();
}

/* Catches: the enable leaving a selector group's subnet rule in its MARK form, or the committer path writing the pair. */
TEST a_subnet_rule_of_a_selector_group_jumps_to_its_devices_chain(void) {
    locked_app_t l;
    ASSERT(locked_app_up(&l));
    fake_rtnl_set_link_flags(l.kernel, 0x1 | 0x10);
    firc_app_set_running(l.app, true);
    firc_id_t gid = {{1, 1, 1, 1}};
    char dev[] = "10.0.0.1";
    char *allow[] = {dev};
    firc_group_t *g = selector_group(1, allow, 1, NULL, 0);
    ASSERT_EQ(FIRC_OK, firc_group_add_rule(g, edit_rule(FIRC_RULE_SUBNET, "10.0.0.0/8")));
    ASSERT_EQ(FIRC_OK, firc_app_add_group(l.app, g));
    ASSERT(first_pass_done(&l));
    char chain[64], dchain[64], jump[256];
    chain_of(&l, gid, chain, sizeof(chain));
    devices_chain_of(&l, gid, dchain, sizeof(dchain));
    snprintf(jump, sizeof(jump),
             "-m conntrack --ctdir ORIGINAL -m mark ! --mark 0x40000000/0x40000000 -m set --match-set %sS4 dst -j %s",
             chain, dchain);
    ASSERT(mangle_has(&l, chain, jump));
    ASSERT_FALSE(mangle_has(&l, chain, "-j MARK"));
    ASSERT_FALSE(mangle_has(&l, chain, "-j CONNMARK"));
    locked_app_down(&l);
    PASS();
}

/* Catches: a selector emptied still jumping its subnet rule to the devices chain the same pass deletes. */
TEST a_selector_emptied_returns_its_subnet_rule_to_a_mark(void) {
    locked_app_t l;
    ASSERT(locked_app_up(&l));
    fake_rtnl_set_link_flags(l.kernel, 0x1 | 0x10);
    firc_app_set_running(l.app, true);
    firc_id_t gid = {{1, 1, 1, 1}};
    char dev[] = "10.0.0.1";
    char *allow[] = {dev};
    firc_group_t *g = selector_group(1, allow, 1, NULL, 0);
    ASSERT_EQ(FIRC_OK, firc_group_add_rule(g, edit_rule(FIRC_RULE_SUBNET, "10.0.0.0/8")));
    ASSERT_EQ(FIRC_OK, firc_app_add_group(l.app, g));
    ASSERT(first_pass_done(&l));
    char chain[64], dchain[64];
    chain_of(&l, gid, chain, sizeof(chain));
    devices_chain_of(&l, gid, dchain, sizeof(dchain));
    ASSERTm("fixture: the devices chain is there", mangle_chain_there(&l, dchain));

    firc_group_t *emptied = selector_group(1, NULL, 0, NULL, 0);
    ASSERT_EQ(FIRC_OK, firc_group_add_rule(emptied, edit_rule(FIRC_RULE_SUBNET, "10.0.0.0/8")));
    uint64_t started = firc_app_nf_passes_for_test(l.app);
    ASSERT_EQ(FIRC_OK, firc_app_update_group(l.app, gid, emptied));
    ASSERT(wait_written_after(&l, started));
    ASSERT_FALSE(mangle_chain_there(&l, dchain));
    char mk[192], cm[192];
    snprintf(mk, sizeof(mk),
             "-m conntrack --ctdir ORIGINAL -m mark ! --mark 0x40000000/0x40000000 -m set --match-set %sS4 dst -j MARK "
             "--set-xmark",
             chain);
    snprintf(cm, sizeof(cm),
             "-m conntrack --ctdir ORIGINAL -m set --match-set %sS4 dst -j CONNMARK --save-mark --nfmask 0x40ff0000 "
             "--ctmask 0x40ff0000",
             chain);
    ASSERT(mangle_has(&l, chain, mk));
    ASSERT(mangle_has(&l, chain, cm));
    ASSERT_FALSE(mangle_has(&l, chain, dchain));
    locked_app_down(&l);
    PASS();
}

/* Binds the policy "Guests" to the segment 10.99.0.0/24. */
static firc_err_t stub_policy_nets(const char *policy, bool deny, firc_devsel_net_fn cb, void *cb_ud, void *ud) {
    (void)ud;
    (void)deny;
    firc_ip_t net = {{10, 99, 0, 0}, 4};
    if (strcmp(policy, "Guests") == 0) { cb(&net, 24, cb_ud); }
    return FIRC_OK;
}

/* Catches: a deny policy's segment missing from the devices chain, which then carries the mark alone. */
TEST a_policy_s_segment_reaches_the_devices_chain(void) {
    locked_app_t l;
    ASSERT(locked_app_up(&l));
    fake_rtnl_set_link_flags(l.kernel, 0x1 | 0x10);
    firc_app_set_device_lookup(l.app, stub_mark, stub_hosts, stub_policy_hosts, stub_policy_nets, NULL);
    firc_app_set_running(l.app, true);
    firc_id_t gid = {{1, 1, 1, 1}};
    char guests[] = "policy:Guests";
    char *deny[] = {guests};
    ASSERT_EQ(FIRC_OK, firc_app_add_group(l.app, selector_group(1, NULL, 0, deny, 1)));
    ASSERT(first_pass_done(&l));
    char dchain[64];
    devices_chain_of(&l, gid, dchain, sizeof(dchain));
    ASSERTm("the mark", mangle_has(&l, dchain, "-m mark --mark 0xf00faad/0xbf00ffff -j RETURN"));
    ASSERTm("the segment", mangle_has(&l, dchain, "-s 10.99.0.0/24 -j RETURN"));
    locked_app_down(&l);
    PASS();
}

/* Catches: a moved policy mark not re-rendered or not written, or its lost allow source not flushed. */
TEST a_changed_policy_mark_is_rewritten_by_the_next_pass(void) {
    locked_app_t l;
    ASSERT(locked_app_up(&l));
    fake_rtnl_set_link_flags(l.kernel, 0x1 | 0x10);
    g_stub_mark = 0x0ffffaabu;
    firc_app_set_device_lookup(l.app, stub_mark, stub_hosts, stub_policy_hosts, NULL, NULL);
    firc_app_set_running(l.app, true);
    firc_id_t gid = {{1, 1, 1, 1}};
    char kids[] = "policy:Kids";
    char *allow[] = {kids};
    ASSERT_EQ(FIRC_OK, firc_app_add_group(l.app, selector_group(1, allow, 1, NULL, 0)));
    ASSERT(first_pass_done(&l));
    const uint8_t real[4] = {93, 184, 216, 34};
    fake_ct_add(l.ctk, AF_INET, k_flow_src, k_flow_dst, real, field_of(&l, 1) | FIRC_MARK_HANDLED);
    char dchain[64];
    devices_chain_of(&l, gid, dchain, sizeof(dchain));
    ASSERT(mangle_has(&l, dchain, "0xf00faab/0xbf00ffff"));

    g_stub_mark = 0x0ffffaadu;
    uint64_t started = firc_app_nf_passes_for_test(l.app);
    firc_app_devices_changed(l.app);
    ASSERT(wait_written_after(&l, started));
    ASSERTm("the new mark", mangle_has(&l, dchain, "0xf00faad/0xbf00ffff"));
    ASSERT_FALSEm("and not the old", mangle_has(&l, dchain, "0xf00faab/0xbf00ffff"));
    ASSERTm("the chunk flow was reset", fake_ct_deleted(l.ctk, real, 4));
    ASSERT_EQ_FMT((size_t)0, fake_ct_remaining(l.ctk), "%zu");
    g_stub_mark = 0;
    locked_app_down(&l);
    PASS();
}

/* Catches: an unchanged render asking for a pass or the lock, or a moved chain asking for 0 or 2. */
TEST a_table_change_that_renders_the_same_asks_for_no_pass(void) {
    locked_app_t l;
    ASSERT(locked_app_up(&l));
    fake_rtnl_set_link_flags(l.kernel, 0x1 | 0x10);
    g_stub_mark = 0x0ffffaabu;
    g_kids_host = false;
    firc_app_set_device_lookup(l.app, stub_mark, stub_hosts, stub_policy_hosts, NULL, NULL);
    firc_app_set_running(l.app, true);
    char kids[] = "policy:Kids", mac[] = "mac:aa:bb:cc:dd:ee:ff";
    char *by_policy[] = {kids}, *by_mac[] = {mac};
    ASSERT_EQ(FIRC_OK, firc_app_add_group(l.app, selector_group(1, by_policy, 1, NULL, 0)));
    ASSERT_EQ(FIRC_OK, firc_app_add_group(l.app, selector_group(2, by_mac, 1, NULL, 0)));
    ASSERT(first_pass_done(&l));

    firc_app_nf_enter(l.app);
    uint64_t before = firc_app_nf_change_for_test(l.app);
    firc_app_nf_leave(l.app);
    uint64_t enters = firc_app_nf_enters_for_test(l.app);
    firc_app_devices_changed(l.app);
    uint64_t enters_same = firc_app_nf_enters_for_test(l.app);
    firc_app_nf_enter(l.app);
    uint64_t same = firc_app_nf_change_for_test(l.app);
    firc_app_nf_leave(l.app);
    ASSERT_EQ_FMTm("nothing moved, nothing asked", (unsigned long long)before, (unsigned long long)same, "%llu");
    ASSERT_EQ_FMTm("nothing moved, no pass interrupted", (unsigned long long)enters,
                   (unsigned long long)enters_same, "%llu");

    g_kids_host = true;
    enters = firc_app_nf_enters_for_test(l.app);
    firc_app_devices_changed(l.app);
    ASSERT_EQ_FMTm("a moved chain takes the lock once", (unsigned long long)(enters + 1),
                   (unsigned long long)firc_app_nf_enters_for_test(l.app), "%llu");
    firc_app_nf_enter(l.app);
    uint64_t moved = firc_app_nf_change_for_test(l.app);
    firc_app_nf_leave(l.app);
    ASSERT_EQ_FMTm("one chain moved, one pass asked", (unsigned long long)(before + 1), (unsigned long long)moved,
                   "%llu");
    g_stub_mark = 0;
    g_kids_host = false;
    locked_app_down(&l);
    PASS();
}

/* Catches: an emptied selector's devices chain written back by every pass, or still jumped to. */
TEST a_selector_emptied_loses_its_devices_chain(void) {
    locked_app_t l;
    ASSERT(locked_app_up(&l));
    fake_rtnl_set_link_flags(l.kernel, 0x1 | 0x10);
    firc_app_set_running(l.app, true);
    firc_id_t gid = {{1, 1, 1, 1}};
    char mac[] = "mac:aa:bb:cc:dd:ee:ff";
    char *allow[] = {mac};
    ASSERT_EQ(FIRC_OK, firc_app_add_group(l.app, selector_group(1, allow, 1, NULL, 0)));
    firc_ip_t fake;
    uint64_t started = firc_app_nf_passes_for_test(l.app);
    ASSERT(issue(&l, "a.example", 1, &fake));
    ASSERT(wait_written_after(&l, started));
    char chain[64], dchain[64];
    chain_of(&l, gid, chain, sizeof(chain));
    devices_chain_of(&l, gid, dchain, sizeof(dchain));
    ASSERTm("fixture: the devices chain is there", mangle_chain_there(&l, dchain));

    started = firc_app_nf_passes_for_test(l.app);
    ASSERT_EQ(FIRC_OK, firc_app_update_group(l.app, gid, activation_group(1, "a.example", NULL, NULL)));
    ASSERT(wait_written_after(&l, started));
    ASSERT_FALSEm("the devices chain went", mangle_chain_there(&l, dchain));
    ASSERTm("and the chunk marks again", mangle_has(&l, chain, "-j MARK --set-xmark"));
    locked_app_down(&l);
    PASS();
}

/* Catches: a deleted selector group's devices chain written back by its stale registration. */
TEST a_deleted_selector_group_leaves_no_devices_chain(void) {
    locked_app_t l;
    ASSERT(locked_app_up(&l));
    fake_rtnl_set_link_flags(l.kernel, 0x1 | 0x10);
    firc_app_set_running(l.app, true);
    firc_id_t gid = {{1, 1, 1, 1}};
    char mac[] = "mac:aa:bb:cc:dd:ee:ff";
    char *allow[] = {mac};
    ASSERT_EQ(FIRC_OK, firc_app_add_group(l.app, selector_group(1, allow, 1, NULL, 0)));
    firc_ip_t fake;
    uint64_t started = firc_app_nf_passes_for_test(l.app);
    ASSERT(issue(&l, "a.example", 1, &fake));
    ASSERT(wait_written_after(&l, started));
    char dchain[64];
    devices_chain_of(&l, gid, dchain, sizeof(dchain));
    ASSERT(mangle_chain_there(&l, dchain));

    firc_app_nf_enter(l.app);
    started = firc_app_nf_passes_for_test(l.app);
    ASSERT(firc_app_remove_group_by_id(l.app, gid));
    firc_app_nf_leave(l.app);
    ASSERT(wait_written_after(&l, started));
    ASSERT(group_fully_out(&l, gid));
    ASSERT_FALSE(mangle_chain_there(&l, dchain));
    locked_app_down(&l);
    PASS();
}

/* Catches: a pass by hand rendering without the link's devices copy. */
TEST without_a_committer_the_devices_chain_is_written_by_the_next_pass(void) {
    locked_app_t l;
    ASSERT(locked_app_up_no_committer(&l));
    fake_rtnl_set_link_flags(l.kernel, 0x1 | 0x10);
    firc_app_set_running(l.app, true);
    firc_id_t gid = {{1, 1, 1, 1}};
    char mac[] = "mac:aa:bb:cc:dd:ee:ff";
    char *allow[] = {mac};
    ASSERT_EQ(FIRC_OK, firc_app_add_group(l.app, selector_group(1, allow, 1, NULL, 0)));
    ASSERT_EQ(FIRC_OK, firc_app_rebuild_netfilter_kind(l.app, NULL, false));
    char dchain[64];
    devices_chain_of(&l, gid, dchain, sizeof(dchain));
    ASSERT(firc_fake_ipt_chain_exists(l.fake, "mangle", dchain));
    ASSERT(mangle_has(&l, dchain, "--mac-source AA:BB:CC:DD:EE:FF"));
    locked_app_down(&l);
    PASS();
}

static const uint8_t k_chunk_reply[4] = {93, 184, 216, 34};
static const uint8_t k_subnet_dst[4] = {10, 1, 2, 3};

static const uint8_t k_other_field_reply[4] = {10, 1, 2, 4};
static const uint8_t k_unhandled_reply[4] = {10, 1, 2, 5};

static void plant_group_flows(locked_app_t *l, uint8_t tag) {
    uint32_t mark = field_of(l, tag) | FIRC_MARK_HANDLED;
    fake_ct_add(l->ctk, AF_INET, k_flow_src, k_flow_dst, k_chunk_reply, mark);
    fake_ct_add(l->ctk, AF_INET, k_flow_src, k_subnet_dst, k_subnet_dst, mark);
    fake_ct_add(l->ctk, AF_INET, k_flow_src, k_other_field_reply, k_other_field_reply,
                firc_mark_group_value(200) | FIRC_MARK_HANDLED);
    fake_ct_add(l->ctk, AF_INET, k_flow_src, k_unhandled_reply, k_unhandled_reply, field_of(l, tag));
}

static bool strangers_kept(locked_app_t *l) {
    return !fake_ct_deleted(l->ctk, k_other_field_reply, 4) && !fake_ct_deleted(l->ctk, k_unhandled_reply, 4);
}

static char k_dev_a[] = "10.0.0.1", k_dev_b[] = "10.0.0.2";

/* Catches: a narrowing that flushes nothing, only the chunk flows, another field or an unhandled flow, or before the pass. */
TEST a_narrowed_selector_resets_its_flows_after_the_pass(void) {
    locked_app_t l;
    ASSERT(locked_app_up(&l));
    fake_rtnl_set_link_flags(l.kernel, 0x1 | 0x10);
    firc_app_set_running(l.app, true);
    firc_id_t gid = {{1, 1, 1, 1}};
    char *two[] = {k_dev_a, k_dev_b}, *one[] = {k_dev_a};
    ASSERT_EQ(FIRC_OK, firc_app_add_group(l.app, selector_group(1, two, 2, NULL, 0)));
    ASSERT(first_pass_done(&l));
    plant_group_flows(&l, 1);

    firc_app_nf_enter(l.app);
    uint64_t started = firc_app_nf_passes_for_test(l.app);
    ASSERT_EQ(FIRC_OK, firc_app_update_group(l.app, gid, selector_group(1, one, 1, NULL, 0)));
    size_t early = fake_ct_deletes(l.ctk);
    firc_app_nf_leave(l.app);
    ASSERT_EQ_FMTm("nothing before the pass", (size_t)0, early, "%zu");
    ASSERT(wait_written_after(&l, started));
    ASSERTm("the chunk flow went", fake_ct_deleted(l.ctk, k_chunk_reply, 4));
    ASSERTm("the subnet flow went", fake_ct_deleted(l.ctk, k_subnet_dst, 4));
    ASSERT_EQ_FMT((size_t)2, fake_ct_deletes(l.ctk), "%zu");
    ASSERTm("another field's flow and an unhandled one stayed", strangers_kept(&l));
    ASSERT_STR_EQ("live", live_reason(&l, 1));
    locked_app_down(&l);
    PASS();
}

/* Catches: a later edit's merge clearing a narrowing still queued for the same group, or the flush taking only the chunk flows. */
TEST a_later_edit_before_the_pass_keeps_a_narrowing_queued(void) {
    locked_app_t l;
    ASSERT(locked_app_up(&l));
    fake_rtnl_set_link_flags(l.kernel, 0x1 | 0x10);
    firc_app_set_running(l.app, true);
    firc_id_t gid = {{1, 1, 1, 1}};
    char *two[] = {k_dev_a, k_dev_b}, *one[] = {k_dev_a};
    ASSERT_EQ(FIRC_OK, firc_app_add_group(l.app, selector_group(1, two, 2, NULL, 0)));
    ASSERT(first_pass_done(&l));
    plant_group_flows(&l, 1);
    firc_group_t *renamed = selector_group(1, one, 1, NULL, 0);
    free(renamed->name);
    renamed->name = strdup("renamed");

    firc_app_nf_enter(l.app);
    uint64_t started = firc_app_nf_passes_for_test(l.app);
    ASSERT_EQ(FIRC_OK, firc_app_update_group(l.app, gid, selector_group(1, one, 1, NULL, 0)));
    ASSERT_EQ(FIRC_OK, firc_app_update_group(l.app, gid, renamed));
    size_t early = fake_ct_deletes(l.ctk);
    firc_app_nf_leave(l.app);
    ASSERT_EQ_FMTm("nothing before the pass", (size_t)0, early, "%zu");
    ASSERT(wait_written_after(&l, started));
    ASSERTm("the chunk flow went", fake_ct_deleted(l.ctk, k_chunk_reply, 4));
    ASSERTm("the subnet flow went", fake_ct_deleted(l.ctk, k_subnet_dst, 4));
    ASSERT_EQ_FMT((size_t)2, fake_ct_deletes(l.ctk), "%zu");
    ASSERTm("another field's flow and an unhandled one stayed", strangers_kept(&l));
    locked_app_down(&l);
    PASS();
}

/* Catches: a widening selector edit taken for a narrowing, flushing its flows. */
TEST a_widened_selector_resets_nothing(void) {
    locked_app_t l;
    ASSERT(locked_app_up(&l));
    fake_rtnl_set_link_flags(l.kernel, 0x1 | 0x10);
    firc_app_set_running(l.app, true);
    firc_id_t gid = {{1, 1, 1, 1}};
    char *one[] = {k_dev_a}, *two[] = {k_dev_a, k_dev_b};
    ASSERT_EQ(FIRC_OK, firc_app_add_group(l.app, selector_group(1, one, 1, NULL, 0)));
    ASSERT(first_pass_done(&l));
    plant_group_flows(&l, 1);
    uint64_t started = firc_app_nf_passes_for_test(l.app);
    ASSERT_EQ(FIRC_OK, firc_app_update_group(l.app, gid, selector_group(1, two, 2, NULL, 0)));
    ASSERT(wait_written_after(&l, started));
    ASSERT_EQ_FMT((size_t)0, fake_ct_deletes(l.ctk), "%zu");
    ASSERT_EQ_FMT((size_t)4, fake_ct_remaining(l.ctk), "%zu");
    locked_app_down(&l);
    PASS();
}

/* Catches: a Save not comparing the old selector with the new, so its narrowing flushes nothing or only the chunk flows. */
TEST a_save_that_narrows_a_selector_resets_its_flows(void) {
    locked_app_t l;
    ASSERT(locked_app_up(&l));
    fake_rtnl_set_link_flags(l.kernel, 0x1 | 0x10);
    firc_app_set_running(l.app, true);
    char *two[] = {k_dev_a, k_dev_b}, *one[] = {k_dev_a};
    ASSERT_EQ(FIRC_OK, firc_app_add_group(l.app, selector_group(1, two, 2, NULL, 0)));
    ASSERT(first_pass_done(&l));
    plant_group_flows(&l, 1);
    firc_group_t **arr = calloc(1, sizeof(*arr));
    ASSERT(arr != NULL);
    arr[0] = selector_group(1, one, 1, NULL, 0);
    uint64_t started = firc_app_nf_passes_for_test(l.app);
    ASSERT_EQ(FIRC_OK, firc_app_replace_groups(l.app, arr, 1));
    ASSERT(wait_written_after(&l, started));
    ASSERT(fake_ct_deleted(l.ctk, k_chunk_reply, 4));
    ASSERT(fake_ct_deleted(l.ctk, k_subnet_dst, 4));
    ASSERT_EQ_FMT((size_t)2, fake_ct_deletes(l.ctk), "%zu");
    ASSERTm("another field's flow and an unhandled one stayed", strangers_kept(&l));
    locked_app_down(&l);
    PASS();
}

/* Catches: the no-committer path queueing a narrowing flush nothing pays, skipping it, or taking only the chunk flows. */
TEST without_a_committer_a_narrowing_edit_resets_at_once(void) {
    locked_app_t l;
    ASSERT(locked_app_up_no_committer(&l));
    fake_rtnl_set_link_flags(l.kernel, 0x1 | 0x10);
    firc_app_set_running(l.app, true);
    firc_id_t gid = {{1, 1, 1, 1}};
    char *two[] = {k_dev_a, k_dev_b}, *one[] = {k_dev_a};
    ASSERT_EQ(FIRC_OK, firc_app_add_group(l.app, selector_group(1, two, 2, NULL, 0)));
    plant_group_flows(&l, 1);
    ASSERT_EQ(FIRC_OK, firc_app_update_group(l.app, gid, selector_group(1, one, 1, NULL, 0)));
    ASSERT(fake_ct_deleted(l.ctk, k_chunk_reply, 4));
    ASSERT(fake_ct_deleted(l.ctk, k_subnet_dst, 4));
    ASSERT_EQ_FMT((size_t)2, fake_ct_deletes(l.ctk), "%zu");
    ASSERTm("another field's flow and an unhandled one stayed", strangers_kept(&l));
    locked_app_down(&l);
    PASS();
}

/* Catches: a narrowing that also moves the interface flushing only chunk flows, not subnet ones. */
TEST a_narrowing_edit_that_moves_the_interface_resets_every_flow(void) {
    locked_app_t l;
    ASSERT(locked_app_up(&l));
    fake_rtnl_set_link_flags(l.kernel, 0x1 | 0x10);
    firc_app_set_running(l.app, true);
    firc_id_t gid = {{1, 1, 1, 1}};
    char *two[] = {k_dev_a, k_dev_b}, *one[] = {k_dev_a};
    ASSERT_EQ(FIRC_OK, firc_app_add_group(l.app, selector_group(1, two, 2, NULL, 0)));
    ASSERT(first_pass_done(&l));
    plant_group_flows(&l, 1);
    firc_group_t *moved = selector_group(1, one, 1, NULL, 0);
    free(moved->iface);
    moved->iface = strdup("eth0");
    uint64_t started = firc_app_nf_passes_for_test(l.app);
    ASSERT_EQ(FIRC_OK, firc_app_update_group(l.app, gid, moved));
    ASSERT(wait_written_after(&l, started));
    ASSERTm("routed through the new name", group_routed(&l, 1));
    ASSERT(fake_ct_deleted(l.ctk, k_chunk_reply, 4));
    ASSERT(fake_ct_deleted(l.ctk, k_subnet_dst, 4));
    ASSERT(strangers_kept(&l));
    locked_app_down(&l);
    PASS();
}

/* Catches: a policy entry not writing its hosts, or a re-render keeping a host that left. */
TEST a_host_that_leaves_a_policy_leaves_the_chain_after_the_next_map(void) {
    locked_app_t l;
    ASSERT(locked_app_up(&l));
    fake_rtnl_set_link_flags(l.kernel, 0x1 | 0x10);
    g_stub_mark = 0x0ffffaabu;
    g_kids_host = true;
    firc_app_set_device_lookup(l.app, stub_mark, stub_hosts, stub_policy_hosts, NULL, NULL);
    firc_app_set_running(l.app, true);
    firc_id_t gid = {{1, 1, 1, 1}};
    char kids[] = "policy:Kids";
    char *allow[] = {kids};
    ASSERT_EQ(FIRC_OK, firc_app_add_group(l.app, selector_group(1, allow, 1, NULL, 0)));
    ASSERT(first_pass_done(&l));
    char dchain[64];
    devices_chain_of(&l, gid, dchain, sizeof(dchain));
    ASSERTm("the host is in the chain", mangle_has(&l, dchain, "-s 192.168.1.40/32 -j MARK"));

    g_kids_host = false;
    uint64_t started = firc_app_nf_passes_for_test(l.app);
    firc_app_devices_changed(l.app);
    ASSERT(wait_written_after(&l, started));
    ASSERT_FALSEm("and out of it after the next map", mangle_has(&l, dchain, "192.168.1.40"));
    ASSERTm("the mark rule stays", mangle_has(&l, dchain, "0xf00faab/0xbf00ffff"));
    g_stub_mark = 0;
    g_kids_host = false;
    locked_app_down(&l);
    PASS();
}

static bool mangle_rules_are(locked_app_t *l, const char *chain, char want[][128], size_t n_want) {
    firc_app_nf_enter(l->app);
    firc_ipt_rule_t *const *rules = NULL;
    size_t n = 0;
    bool ok = firc_fake_ipt_get_rules(l->fake, "mangle", chain, &rules, &n) && n == n_want;
    for (size_t i = 0; ok && i < n; i++) {
        char *text = firc_ipt_rule_string(rules[i]);
        ok = text != NULL && strcmp(text, want[i]) == 0;
        free(text);
    }
    firc_app_nf_leave(l->app);
    return ok;
}

/* Catches: a mixed selector's rules reordered or dropped, or the CONNMARK anywhere but last. */
TEST a_mixed_selector_writes_its_rules_in_order(void) {
    locked_app_t l;
    ASSERT(locked_app_up(&l));
    fake_rtnl_set_link_flags(l.kernel, 0x1 | 0x10);
    g_stub_mark = 0x0ffffaabu;
    g_kids_host = true;
    firc_app_set_device_lookup(l.app, stub_mark, stub_hosts, stub_policy_hosts, NULL, NULL);
    firc_app_set_running(l.app, true);
    firc_id_t gid = {{1, 1, 1, 1}};
    char kids[] = "policy:Kids", mac[] = "mac:aa:bb:cc:dd:ee:ff", a1[] = "10.0.0.1";
    char guests[] = "policy:Guests", a9[] = "10.0.0.9";
    char *allow[] = {kids, mac, a1}, *deny[] = {guests, a9};
    ASSERT_EQ(FIRC_OK, firc_app_add_group(l.app, selector_group(1, allow, 3, deny, 2)));
    ASSERT(first_pass_done(&l));
    char m[48];
    snprintf(m, sizeof(m), "0x%x/0x40ff0000", FIRC_MARK_HANDLED | field_of(&l, 1));
    char want[7][128];
    snprintf(want[0], 128, "-m mark --mark 0xf00faad/0xbf00ffff -j RETURN");
    snprintf(want[1], 128, "-s 10.0.0.9/32 -j RETURN");
    snprintf(want[2], 128, "-m mark --mark 0xf00faab/0xbf00ffff -j MARK --set-xmark %s", m);
    snprintf(want[3], 128, "-s 192.168.1.40/32 -j MARK --set-xmark %s", m);
    snprintf(want[4], 128, "-m mac --mac-source AA:BB:CC:DD:EE:FF -j MARK --set-xmark %s", m);
    snprintf(want[5], 128, "-s 10.0.0.1/32 -j MARK --set-xmark %s", m);
    snprintf(want[6], 128, "-m mark --mark %s -j CONNMARK --save-mark --nfmask 0x40ff0000 --ctmask 0x40ff0000", m);
    char dchain[64];
    devices_chain_of(&l, gid, dchain, sizeof(dchain));
    ASSERT(mangle_rules_are(&l, dchain, want, 7));
    g_stub_mark = 0;
    g_kids_host = false;
    locked_app_down(&l);
    PASS();
}

/* Catches: a Save, unlike an update, keeping an emptied selector's devices chain. */
TEST a_save_that_empties_a_selector_loses_its_devices_chain(void) {
    locked_app_t l;
    ASSERT(locked_app_up(&l));
    fake_rtnl_set_link_flags(l.kernel, 0x1 | 0x10);
    firc_app_set_running(l.app, true);
    firc_id_t gid = {{1, 1, 1, 1}};
    char mac[] = "mac:aa:bb:cc:dd:ee:ff";
    char *allow[] = {mac};
    ASSERT_EQ(FIRC_OK, firc_app_add_group(l.app, selector_group(1, allow, 1, NULL, 0)));
    firc_ip_t fake;
    uint64_t started = firc_app_nf_passes_for_test(l.app);
    ASSERT(issue(&l, "a.example", 1, &fake));
    ASSERT(wait_written_after(&l, started));
    char chain[64], dchain[64];
    chain_of(&l, gid, chain, sizeof(chain));
    devices_chain_of(&l, gid, dchain, sizeof(dchain));
    ASSERT(mangle_chain_there(&l, dchain));
    firc_group_t **arr = calloc(1, sizeof(*arr));
    ASSERT(arr != NULL);
    arr[0] = activation_group(1, "a.example", NULL, NULL);
    started = firc_app_nf_passes_for_test(l.app);
    ASSERT_EQ(FIRC_OK, firc_app_replace_groups(l.app, arr, 1));
    ASSERT(wait_written_after(&l, started));
    ASSERT_FALSE(mangle_chain_there(&l, dchain));
    ASSERT(mangle_has(&l, chain, "-j MARK --set-xmark"));
    locked_app_down(&l);
    PASS();
}

/* Catches: the devices chain outliving its group's delete, or the delete written table by table more than once. */
TEST a_group_given_a_selector_and_then_deleted_leaves_nothing(void) {
    locked_app_t l;
    ASSERT(locked_app_up(&l));
    fake_rtnl_set_link_flags(l.kernel, 0x1 | 0x10);
    firc_app_set_running(l.app, true);
    firc_id_t gid = {{1, 1, 1, 1}};
    uint64_t started = firc_app_nf_passes_for_test(l.app);
    ASSERT_EQ(FIRC_OK, firc_app_add_group(l.app, activation_group(1, "a.example", NULL, NULL)));
    firc_ip_t fake;
    ASSERT(issue(&l, "a.example", 1, &fake));
    ASSERT(wait_written_after(&l, started));

    char mac[] = "mac:aa:bb:cc:dd:ee:ff";
    char *allow[] = {mac};
    started = firc_app_nf_passes_for_test(l.app);
    ASSERT_EQ(FIRC_OK, firc_app_update_group(l.app, gid, selector_group(1, allow, 1, NULL, 0)));
    ASSERT(wait_written_after(&l, started));
    char chain[64], dchain[64], jump[80];
    chain_of(&l, gid, chain, sizeof(chain));
    devices_chain_of(&l, gid, dchain, sizeof(dchain));
    snprintf(jump, sizeof(jump), "-j %s", dchain);
    ASSERTm("fixture: the chunk jumps to the devices chain", mangle_has(&l, chain, jump));

    firc_app_nf_enter(l.app);
    started = firc_app_nf_passes_for_test(l.app);
    size_t calls = firc_fake_ipt_writes(l.fake);
    ASSERT(firc_app_remove_group_by_id(l.app, gid));
    firc_app_nf_leave(l.app);
    ASSERT(wait_written_after(&l, started));
    ASSERT(group_fully_out(&l, gid));
    ASSERT_FALSE(mangle_chain_there(&l, dchain));
    firc_app_nf_enter(l.app);
    size_t after = firc_fake_ipt_writes(l.fake);
    firc_app_nf_leave(l.app);
    ASSERT_EQ_FMTm("nat, mangle and filter once each, none refused", calls + 3, after, "%zu");
    firc_nfcommit_health_t h;
    firc_app_netfilter_health(l.app, &h);
    ASSERT_FALSE(h.failing);
    locked_app_down(&l);
    PASS();
}

/* Catches: the startup rendering the devices chain without the lookup the app is handed later. */
TEST a_startup_after_the_lookup_writes_a_deny_policy_on_its_first_pass(void) {
    locked_app_t l;
    ASSERT(locked_app_up_no_committer(&l));
    fake_rtnl_set_link_flags(l.kernel, 0x1 | 0x10);
    firc_id_t gid = {{1, 1, 1, 1}};
    char guests[] = "policy:Guests";
    char *deny[] = {guests};
    ASSERT_EQ(FIRC_OK, firc_app_add_group(l.app, selector_group(1, NULL, 0, deny, 1)));
    firc_app_set_device_lookup(l.app, stub_mark, stub_hosts, stub_policy_hosts, NULL, NULL);
    ASSERT_EQ(FIRC_OK, firc_app_start_groups(l.app, NULL));
    ASSERT_EQ(FIRC_OK, firc_app_start_netfilter_committer(l.app));
    firc_app_pool_changed(l.app);
    ASSERT(wait_written_after(&l, 0));
    char dchain[64];
    devices_chain_of(&l, gid, dchain, sizeof(dchain));
    ASSERTm("the deny policy's RETURN", mangle_has(&l, dchain, "-m mark --mark 0xf00faad/0xbf00ffff -j RETURN"));
    locked_app_down(&l);
    PASS();
}

static bool both_flows_reset(locked_app_t *l) {
    return fake_ct_deleted(l->ctk, k_chunk_reply, 4) && fake_ct_deleted(l->ctk, k_subnet_dst, 4) &&
           fake_ct_deletes(l->ctk) == 2 && strangers_kept(l);
}

/* Catches: a host joining a denied policy keeping its chunk flows or its subnet flows. */
TEST a_host_joining_a_denied_policy_resets_its_flows(void) {
    locked_app_t l;
    ASSERT(locked_app_up(&l));
    fake_rtnl_set_link_flags(l.kernel, 0x1 | 0x10);
    g_stub_mark = 0;
    g_kids_host = false;
    firc_app_set_device_lookup(l.app, stub_mark, stub_hosts, stub_policy_hosts, NULL, NULL);
    firc_app_set_running(l.app, true);
    firc_id_t gid = {{1, 1, 1, 1}};
    char kids[] = "policy:Kids";
    char *deny[] = {kids};
    ASSERT_EQ(FIRC_OK, firc_app_add_group(l.app, selector_group(1, NULL, 0, deny, 1)));
    ASSERT(first_pass_done(&l));
    plant_group_flows(&l, 1);
    char dchain[64];
    devices_chain_of(&l, gid, dchain, sizeof(dchain));
    ASSERT_FALSEm("fixture: the host is not denied yet", mangle_has(&l, dchain, "192.168.1.40"));

    g_kids_host = true;
    uint64_t started = firc_app_nf_passes_for_test(l.app);
    firc_app_devices_changed(l.app);
    ASSERT(wait_written_after(&l, started));
    ASSERTm("the host is denied", mangle_has(&l, dchain, "-s 192.168.1.40/32 -j RETURN"));
    ASSERTm("the chunk flow and the subnet flow reset", both_flows_reset(&l));
    g_kids_host = false;
    locked_app_down(&l);
    PASS();
}

/* Catches: a host joining an allowed policy taken for a narrowing, flushing its flows. */
TEST a_host_joining_an_allowed_policy_resets_nothing(void) {
    locked_app_t l;
    ASSERT(locked_app_up(&l));
    fake_rtnl_set_link_flags(l.kernel, 0x1 | 0x10);
    g_stub_mark = 0x0ffffaabu;
    g_kids_host = false;
    firc_app_set_device_lookup(l.app, stub_mark, stub_hosts, stub_policy_hosts, NULL, NULL);
    firc_app_set_running(l.app, true);
    firc_id_t gid = {{1, 1, 1, 1}};
    char kids[] = "policy:Kids";
    char *allow[] = {kids};
    ASSERT_EQ(FIRC_OK, firc_app_add_group(l.app, selector_group(1, allow, 1, NULL, 0)));
    ASSERT(first_pass_done(&l));
    plant_group_flows(&l, 1);

    g_kids_host = true;
    uint64_t started = firc_app_nf_passes_for_test(l.app);
    firc_app_devices_changed(l.app);
    ASSERT(wait_written_after(&l, started));
    char dchain[64];
    devices_chain_of(&l, gid, dchain, sizeof(dchain));
    ASSERTm("the pass wrote the host", mangle_has(&l, dchain, "-s 192.168.1.40/32 -j MARK"));
    ASSERT_EQ_FMT((size_t)0, fake_ct_deletes(l.ctk), "%zu");
    ASSERT_EQ_FMT((size_t)4, fake_ct_remaining(l.ctk), "%zu");
    g_stub_mark = 0;
    g_kids_host = false;
    locked_app_down(&l);
    PASS();
}

static bool g_map_in;
static bool boot_mark(const char *policy, uint32_t *mark, void *ud) {
    (void)ud;
    if (g_map_in && strcmp(policy, "Guests") == 0) { *mark = 0x0ffffaadu; return true; }
    return false;
}

static bool boot_read(void *ud) {
    (void)ud;
    return g_map_in;
}

static bool boot_deny_guests(locked_app_t *l, char *dchain, size_t cap) {
    g_map_in = false;
    if (!locked_app_up_no_committer(l)) { return false; }
    fake_rtnl_set_link_flags(l->kernel, 0x1 | 0x10);
    char guests[] = "policy:Guests";
    char *deny[] = {guests};
    firc_group_t *g = selector_group(1, NULL, 0, deny, 1);
    if (firc_group_add_rule(g, edit_rule(FIRC_RULE_SUBNET, "10.0.0.0/8")) != FIRC_OK ||
        firc_app_add_group(l->app, g) != FIRC_OK) {
        return false;
    }
    firc_app_set_device_lookup(l->app, boot_mark, stub_hosts, stub_policy_hosts, NULL, NULL);
    firc_app_set_policies_read(l->app, boot_read);
    if (firc_app_start_groups(l->app, NULL) != FIRC_OK || firc_app_start_netfilter_committer(l->app) != FIRC_OK) {
        return false;
    }
    firc_app_pool_changed(l->app);
    devices_chain_of(l, (firc_id_t){{1, 1, 1, 1}}, dchain, cap);
    return first_pass_done(l);
}

/* Catches: a deny-policy group marking every device before the first map is read, in its chunk or subnet path. */
TEST before_the_first_map_a_deny_policy_group_marks_nobody(void) {
    locked_app_t l;
    char dchain[64];
    ASSERT(boot_deny_guests(&l, dchain, sizeof(dchain)));
    ASSERTm("the chain is there", mangle_has(&l, dchain, "-j CONNMARK --save-mark"));
    ASSERT_FALSEm("no unconditional MARK before the map", mangle_has(&l, dchain, "-j MARK"));

    g_map_in = true;
    uint64_t started = firc_app_nf_passes_for_test(l.app);
    firc_app_devices_changed(l.app);
    ASSERT(wait_written_after(&l, started));
    ASSERTm("the deny's mark", mangle_has(&l, dchain, "-m mark --mark 0xf00faad/0xbf00ffff -j RETURN"));
    ASSERTm("everyone else is marked", mangle_has(&l, dchain, "-j MARK --set-xmark"));
    g_map_in = false;
    locked_app_down(&l);
    PASS();
}

/* Catches: the first map after a start counted as a narrowing, resetting every chunk and subnet flow at each start. */
TEST the_first_map_after_start_resets_no_flows(void) {
    locked_app_t l;
    char dchain[64];
    ASSERT(boot_deny_guests(&l, dchain, sizeof(dchain)));
    plant_group_flows(&l, 1);

    g_map_in = true;
    uint64_t started = firc_app_nf_passes_for_test(l.app);
    firc_app_devices_changed(l.app);
    ASSERT(wait_written_after(&l, started));
    ASSERTm("fixture: the map reached the chain",
            mangle_has(&l, dchain, "-m mark --mark 0xf00faad/0xbf00ffff -j RETURN"));
    ASSERT_EQ_FMT((size_t)0, fake_ct_deletes(l.ctk), "%zu");
    ASSERT_EQ_FMT((size_t)4, fake_ct_remaining(l.ctk), "%zu");
    g_map_in = false;
    locked_app_down(&l);
    PASS();
}

/* Whether a sync (`how` 0), update (1) or Save (2) that renders first still counts as a narrowing. */
static bool narrowed_by(unsigned how) {
    locked_app_t l;
    if (!locked_app_up(&l)) { return false; }
    fake_rtnl_set_link_flags(l.kernel, 0x1 | 0x10);
    g_stub_mark = 0;
    g_kids_host = false;
    firc_app_set_device_lookup(l.app, stub_mark, stub_hosts, stub_policy_hosts, NULL, NULL);
    firc_app_set_running(l.app, true);
    firc_id_t gid = {{1, 1, 1, 1}};
    char kids[] = "policy:Kids";
    char *deny[] = {kids};
    bool ok = firc_app_add_group(l.app, selector_group(1, NULL, 0, deny, 1)) == FIRC_OK && first_pass_done(&l);
    if (ok) {
        plant_group_flows(&l, 1);
        g_kids_host = true;
        uint64_t started = firc_app_nf_passes_for_test(l.app);
        if (how == 0) {
            ok = firc_app_sync_group(l.app, firc_app_find_group_by_id(l.app, gid)) == FIRC_OK;
        } else if (how == 1) {
            ok = firc_app_update_group(l.app, gid, selector_group(1, NULL, 0, deny, 1)) == FIRC_OK;
        } else {
            firc_group_t **arr = calloc(1, sizeof(*arr));
            ok = arr != NULL;
            if (ok) {
                arr[0] = selector_group(1, NULL, 0, deny, 1);
                ok = firc_app_replace_groups(l.app, arr, 1) == FIRC_OK;
            }
        }
        firc_app_devices_changed(l.app);
        char dchain[64];
        devices_chain_of(&l, gid, dchain, sizeof(dchain));
        ok = ok && wait_written_after(&l, started) && mangle_has(&l, dchain, "-s 192.168.1.40/32 -j RETURN") &&
             both_flows_reset(&l);
    }
    g_kids_host = false;
    locked_app_down(&l);
    return ok;
}

TEST a_sync_an_update_and_a_save_that_render_narrower_reset_its_flows(void) {
    ASSERTm("a sync", narrowed_by(0));
    ASSERTm("an update", narrowed_by(1));
    ASSERTm("a Save", narrowed_by(2));
    PASS();
}

/* Catches: a sync whose render is unchanged taken for a narrowing, flushing its flows. */
TEST a_sync_of_an_unchanged_selector_keeps_its_chunk_flows(void) {
    locked_app_t l;
    ASSERT(locked_app_up(&l));
    fake_rtnl_set_link_flags(l.kernel, 0x1 | 0x10);
    g_stub_mark = 0;
    g_kids_host = true;
    firc_app_set_device_lookup(l.app, stub_mark, stub_hosts, stub_policy_hosts, NULL, NULL);
    firc_app_set_running(l.app, true);
    firc_id_t gid = {{1, 1, 1, 1}};
    char kids[] = "policy:Kids";
    char *deny[] = {kids};
    ASSERT_EQ(FIRC_OK, firc_app_add_group(l.app, selector_group(1, NULL, 0, deny, 1)));
    ASSERT(first_pass_done(&l));
    plant_group_flows(&l, 1);
    ASSERT_EQ(FIRC_OK, firc_app_sync_group(l.app, firc_app_find_group_by_id(l.app, gid)));
    uint64_t started = firc_app_nf_passes_for_test(l.app);
    firc_app_pool_changed(l.app);
    ASSERT(wait_written_after(&l, started));
    char dchain[64];
    devices_chain_of(&l, gid, dchain, sizeof(dchain));
    ASSERTm("the host is still denied", mangle_has(&l, dchain, "-s 192.168.1.40/32 -j RETURN"));
    ASSERT_EQ_FMT((size_t)0, fake_ct_deletes(l.ctk), "%zu");
    ASSERT_EQ_FMT((size_t)4, fake_ct_remaining(l.ctk), "%zu");
    g_kids_host = false;
    locked_app_down(&l);
    PASS();
}

static bool g_hosts_fail;
static firc_err_t failing_hosts(const firc_ip_t *net, uint8_t prefix, bool deny, firc_devsel_addr_fn cb,
                                void *cb_ud, void *ud) {
    (void)net; (void)prefix; (void)deny; (void)cb; (void)cb_ud; (void)ud;
    return g_hosts_fail ? FIRC_ERR_NOMEM : FIRC_OK;
}

TEST a_sync_whose_devices_render_fails_still_writes_its_subnets(void) {
    locked_app_t l;
    ASSERT(locked_app_up(&l));
    fake_rtnl_set_link_flags(l.kernel, 0x1 | 0x10);
    g_hosts_fail = false;
    firc_app_set_device_lookup(l.app, stub_mark, failing_hosts, stub_policy_hosts, NULL, NULL);
    firc_app_set_running(l.app, true);
    firc_id_t gid = {{1, 1, 1, 1}};
    char *allow[] = {k_dev_a};
    ASSERT_EQ(FIRC_OK, firc_app_add_group(l.app, selector_group(1, allow, 1, NULL, 0)));
    ASSERT(first_pass_done(&l));
    firc_ruleset_t *rs = firc_app_find_group_by_id(l.app, gid);
    ASSERT(rs != NULL);
    ASSERT_EQ(FIRC_OK, firc_group_add_rule(firc_ruleset_group_mut(rs), edit_rule(FIRC_RULE_SUBNET, "10.9.0.0/16")));
    g_hosts_fail = true;
    firc_app_nf_enter(l.app);
    uint64_t before = firc_app_nf_change_for_test(l.app);
    firc_app_nf_leave(l.app);
    uint64_t started = firc_app_nf_passes_for_test(l.app);
    firc_err_t err = firc_app_sync_group(l.app, rs);
    g_hosts_fail = false;
    ASSERT_EQ_FMTm("the armed failure fired", FIRC_ERR_NOMEM, err, "%d");
    firc_app_nf_enter(l.app);
    uint64_t after = firc_app_nf_change_for_test(l.app);
    firc_app_nf_leave(l.app);
    ASSERT_EQ_FMTm("one pass asked for", (unsigned long long)(before + 1), (unsigned long long)after, "%llu");
    ASSERT(wait_written_after(&l, started));
    ASSERTm("the prefix reached the kernel", chain_marks(&l, gid, "10.9.0.0/16"));
    locked_app_down(&l);
    PASS();
}

static firc_id_t routed_group_with_a_mapping(locked_app_t *l, firc_ip_t *fake) {
    fake_rtnl_set_link_flags(l->kernel, 0x1 | 0x10);
    firc_group_t *g = firc_group_new();
    g->id = test_random_id();
    g->name = strdup("g");
    g->iface = strdup("lo");
    g->enable = true;
    firc_id_t gid = g->id;
    firc_app_set_running(l->app, true);
    if (firc_netfilter_register_base_chains(l->ipt, l->ipt6) != FIRC_OK) { abort(); }
    if (firc_app_add_group(l->app, g) != FIRC_OK) { abort(); }
    char id[FIRC_ID_STR_LEN];
    firc_id_format(gid, id);
    firc_ip_t v6;
    if (firc_fakeip_get(l->pool, "a.dnsleaktest.com", id, 1000, fake, &v6) != FIRC_OK) { abort(); }
    const firc_ip_t real = {{93, 184, 216, 34}, 4};
    if (firc_fakeip_set_reals(l->pool, "a.dnsleaktest.com", id, TNOW, &real, 1, NULL) != FIRC_OK) { abort(); }
    if (firc_app_refresh_pool_snapshot(l->app) != FIRC_OK) { abort(); }
    if (firc_app_rebuild_netfilter_kind(l->app, NULL, false) != FIRC_OK) { abort(); }
    return gid;
}

/* Catches: the stop taking a mark away before the DNAT that rewrites its addresses, or taking the barrier. */
TEST the_stop_writes_nat_first_and_keeps_the_barrier(void) {
    locked_app_t l;
    ASSERT(locked_app_up_no_committer(&l));
    firc_ip_t fake;
    (void)routed_group_with_a_mapping(&l, &fake);
    char *before = firc_fake_xt_write_order(firc_fake_ipt_xt(l.fake));
    firc_app_destroy(l.app);
    l.app = NULL;
    char *after = firc_fake_xt_write_order(firc_fake_ipt_xt(l.fake));
    ASSERT_EQ(0, strncmp(after + strlen(before), "nat\n", 4));
    ASSERT(firc_fake_ipt_chain_exists(l.fake, "filter", "FIRC_POOLREJECT"));
    ASSERT_FALSE(firc_fake_ipt_chain_exists(l.fake, "nat", "FIRC_DNAT"));
    free(before);
    free(after);
    locked_app_down_rest(&l);
    PASS();
}

/* Catches: a stop whose table write failed taking the ip rules away anyway (a rewritten, marked packet then leaves by the WAN). */
TEST a_failed_stop_write_keeps_the_ip_rules(void) {
    locked_app_t l;
    ASSERT(locked_app_up_no_committer(&l));
    firc_ip_t fake;
    (void)routed_group_with_a_mapping(&l, &fake);
    size_t dels = fake_rtnl_count(l.kernel, RTM_DELRULE, 0);
    firc_fake_ipt_refuse_rules_containing(l.fake, "*nat");
    firc_app_destroy(l.app);
    l.app = NULL;
    ASSERT_EQ_FMT(dels, fake_rtnl_count(l.kernel, RTM_DELRULE, 0), "%zu");
    ASSERT(firc_fake_ipt_chain_exists(l.fake, "nat", "FIRC_DNAT"));
    locked_app_down_rest(&l);
    PASS();
}

/* Catches: a stop giving up on one lost race and leaving the DNAT rules and the ip rules both in place. */
TEST a_stop_that_loses_a_race_tries_again(void) {
    locked_app_t l;
    ASSERT(locked_app_up_no_committer(&l));
    firc_ip_t fake;
    (void)routed_group_with_a_mapping(&l, &fake);
    size_t dels = fake_rtnl_count(l.kernel, RTM_DELRULE, 0);
    firc_fake_xt_fail_next_replace(firc_fake_ipt_xt(l.fake), EAGAIN);
    firc_app_destroy(l.app);
    l.app = NULL;
    ASSERT_FALSE(firc_fake_ipt_chain_exists(l.fake, "nat", "FIRC_DNAT"));
    ASSERT(firc_fake_ipt_chain_exists(l.fake, "filter", "FIRC_POOLREJECT"));
    ASSERT_GT(fake_rtnl_count(l.kernel, RTM_DELRULE, 0), dels);
    locked_app_down_rest(&l);
    PASS();
}

/* Catches: a stop skipping a table equal to its last write although the firmware rewrote it without the barrier. */
TEST the_stop_rewrites_the_barrier_the_firmware_took_away(void) {
    locked_app_t l;
    ASSERT(locked_app_up_no_committer(&l));
    firc_app_set_running(l.app, true);
    ASSERT_EQ(FIRC_OK, firc_app_rebuild_netfilter_kind(l.app, NULL, true));
    ASSERT(firc_fake_ipt_chain_exists(l.fake, "filter", "FIRC_POOLREJECT"));
    firc_fake_ipt_reset(l.fake);
    static const char *fw[] = {"-i", "eth0", "-j", "ACCEPT"};
    const char *const *rules[1] = {fw};
    size_t lens[1] = {4};
    ASSERT_EQ(FIRC_OK, firc_fake_ipt_set_initial_rules(l.fake, "filter", "FORWARD", rules, lens, 1));
    ASSERT_FALSE(firc_fake_ipt_chain_exists(l.fake, "filter", "FIRC_POOLREJECT"));
    firc_app_destroy(l.app);
    l.app = NULL;
    ASSERT(firc_fake_ipt_chain_exists(l.fake, "filter", "FIRC_POOLREJECT"));
    locked_app_down_rest(&l);
    PASS();
}

/* Catches: a stop committing what an earlier caller left staged in a base chain. */
TEST the_stop_writes_nothing_left_staged_before_it(void) {
    locked_app_t l;
    ASSERT(locked_app_up_no_committer(&l));
    firc_app_set_running(l.app, true);
    ASSERT_EQ(FIRC_OK, firc_app_rebuild_netfilter_kind(l.app, NULL, true));
    ASSERT_EQ(FIRC_OK, firc_ipt_register_chain_patch(l.ipt, "filter", "FORWARD"));
    static const char *left[] = {"-i", "eth9", "-j", "ACCEPT"};
    ASSERT_EQ(FIRC_OK, firc_ipt_append(l.ipt, "filter", "FORWARD", left, 4));
    firc_app_destroy(l.app);
    l.app = NULL;
    char *filter = firc_fake_ipt_print(l.fake, "filter");
    ASSERT(filter != NULL);
    bool rode = strstr(filter, "eth9") != NULL;
    bool barrier = strstr(filter, "FIRC_POOLREJECT") != NULL;
    free(filter);
    ASSERT_FALSE(rode);
    ASSERT(barrier);
    locked_app_down_rest(&l);
    PASS();
}

/* Catches: the start's clean committing what an earlier caller left staged in a base chain. */
TEST the_clean_writes_nothing_left_staged_before_it(void) {
    locked_app_t l;
    ASSERT(locked_app_up_no_committer(&l));
    ASSERT_EQ(FIRC_OK, firc_ipt_register_chain_patch(l.ipt, "filter", "FORWARD"));
    static const char *left[] = {"-i", "eth9", "-j", "ACCEPT"};
    ASSERT_EQ(FIRC_OK, firc_ipt_append(l.ipt, "filter", "FORWARD", left, 4));
    ASSERT_EQ(FIRC_OK, firc_netfilter_clean(l.ipt, l.ipt6, l.pool));
    char *filter = firc_fake_ipt_print(l.fake, "filter");
    ASSERT(filter != NULL);
    bool rode = strstr(filter, "eth9") != NULL;
    bool barrier = strstr(filter, "FIRC_POOLREJECT") != NULL;
    free(filter);
    ASSERT_FALSE(rode);
    ASSERT(barrier);
    locked_app_down(&l);
    PASS();
}

static void set_ports(firc_app_t *app, const uint16_t ports[FIRC_KTCP_DEVICES]) {
    static char names[FIRC_KTCP_DEVICES][FIRC_KTCP_NAME_CAP];
    static const bool none[FIRC_KTCP_DEVICES] = {false};
    for (int d = 0; d < FIRC_KTCP_DEVICES; d++) { snprintf(names[d], sizeof names[d], "tunvless%d", d); }
    firc_app_set_tunnels(app, ports, (const char(*)[FIRC_KTCP_NAME_CAP])names, none, k_no_v6);
}

static void name_one(firc_app_t *app, const uint16_t ports[FIRC_KTCP_DEVICES], int n, const char *name) {
    char names[FIRC_KTCP_DEVICES][FIRC_KTCP_NAME_CAP] = {{0}};
    static const bool none[FIRC_KTCP_DEVICES] = {false};
    snprintf(names[n], sizeof names[n], "%s", name);
    firc_app_set_tunnels(app, ports, (const char(*)[FIRC_KTCP_NAME_CAP])names, none, k_no_v6);
}

typedef struct {
    firc_fakeip_t *pool;
    int calls;
    size_t pairs;
    size_t pending_at_push;
    firc_ktcp_pair_t prev[4][4], next[4][4];
    size_t prev_n[4], next_n[4];
} ktcp_rec_t;

static void rec_pushed(const firc_ktcp_image_t *prev, const firc_ktcp_image_t *next, void *ud) {
    ktcp_rec_t *r = ud;
    int c = r->calls++;
    if (c < 4) {
        r->prev_n[c] = prev->n;
        r->next_n[c] = next->n;
        for (size_t i = 0; i < prev->n && i < 4; i++) { r->prev[c][i] = prev->v[i]; }
        for (size_t i = 0; i < next->n && i < 4; i++) { r->next[c][i] = next->v[i]; }
    }
    for (size_t i = 0; i < next->n; i++) {
        firc_ip_t a = {{0}, next->v[i].fake_len};
        memcpy(a.b, next->v[i].fake, sizeof(a.b));
        r->pairs++;
        if (firc_fakeip_needs_commit(r->pool, &a)) { r->pending_at_push++; }
    }
}

static firc_group_t *tunnel_group(uint8_t tag, const char *host, const char *iface) {
    firc_group_t *g = activation_group(tag, host, NULL, NULL);
    free(g->iface);
    g->iface = strdup(iface);
    return g;
}

static bool ktcp_up(locked_app_t *l, firc_loop_t *loop, ktcp_rec_t *rec, firc_ip_t *fake) {
    if (!locked_app_up_ex(l, loop, tap_fake_open, false)) { return false; }
    fake_rtnl_set_link_flags(l->kernel, 0x1 | 0x10);
    firc_app_set_running(l->app, true);
    memset(rec, 0, sizeof(*rec));
    rec->pool = l->pool;
    firc_app_ktcp_sink_t sink = {.pushed = rec_pushed, .close = NULL, .ud = rec};
    firc_app_set_ktcp_sink(l->app, &sink);
    uint16_t ports[FIRC_KTCP_DEVICES] = {0};
    ports[3] = 3603;
    set_ports(l->app, ports);
    return firc_app_add_group(l->app, tunnel_group(1, "a.example", "tunvless3")) == FIRC_OK &&
           issue_unwritten(l, "a.example", 1, fake) && firc_fakeip_needs_commit(l->pool, fake);
}

static bool pair_is(const firc_ktcp_pair_t *p, uint8_t dev, const firc_ip_t *fake, const uint8_t real[4]) {
    return p->dev == dev && memcmp(p->fake, fake->b, 4) == 0 && p->real_len == 4 && memcmp(p->real, real, 4) == 0;
}

static bool pair6_is(const firc_ktcp_pair_t *p, uint8_t dev, const firc_ip_t *fake, const firc_ip_t *real) {
    return p->dev == dev && memcmp(p->fake, fake->b, 4) == 0 && p->real_len == 16 && memcmp(p->real, real->b, 16) == 0;
}

static const uint8_t k_issued_real[4] = {93, 184, 216, 34};

/* Catches: a delta handed to tunvless after the held answers were released, on the loop path or without a loop. */
TEST the_map_is_pushed_before_held_answers_are_released(void) {
    for (int with_loop = 0; with_loop < 2; with_loop++) {
        firc_loop_t *loop = NULL;
        if (with_loop) { ASSERT_EQ(FIRC_OK, firc_loop_create(&loop)); }
        locked_app_t l;
        ktcp_rec_t rec;
        firc_ip_t f1 = {{0}, 0};
        ASSERT(ktcp_up(&l, loop, &rec, &f1));
        ASSERT_EQ(FIRC_OK, firc_app_rebuild_netfilter_kind(l.app, NULL, false));
        if (with_loop) {
            ASSERT_EQ_FMT(0, rec.calls, "%d");
            ASSERT_EQ(FIRC_OK, firc_loop_post(loop, stop_the_loop, NULL));
            ASSERT_EQ(FIRC_OK, firc_loop_run(loop));
        }
        ASSERT_EQ_FMT(1, rec.calls, "%d");
        ASSERT_EQ_FMT((size_t)0, rec.prev_n[0], "%zu");
        ASSERT_EQ_FMT((size_t)1, rec.pairs, "%zu");
        ASSERT_EQ_FMT((size_t)1, rec.pending_at_push, "%zu");
        ASSERT_FALSE(firc_fakeip_needs_commit(l.pool, &f1));
        locked_app_down(&l);
        firc_loop_destroy(loop);
    }
    PASS();
}

/* Catches: a non-tunnel group's pairs, a portless tunnel's, a v6 pair or an unresolved name leaking to tunvless. */
TEST the_image_holds_only_redirect_groups_pairs(void) {
    locked_app_t l;
    ktcp_rec_t rec;
    firc_ip_t f1 = {{0}, 0}, f2 = {{0}, 0}, f3 = {{0}, 0}, u4 = {{0}, 0}, a6 = {{0}, 0};
    ASSERT(ktcp_up(&l, NULL, &rec, &f1));
    ASSERT_EQ(FIRC_OK, firc_app_add_group(l.app, tunnel_group(2, "b.example", "tunvless4")));
    ASSERT_EQ(FIRC_OK, firc_app_add_group(l.app, activation_group(3, "c.example", NULL, NULL)));
    ASSERT(issue_unwritten(&l, "b.example", 2, &f2));
    ASSERT(issue_unwritten(&l, "c.example", 3, &f3));
    char gid[FIRC_ID_STR_LEN];
    firc_id_format(tag_id(1), gid);
    firc_ip_t v4 = {{0}, 0};
    ASSERT_EQ(FIRC_OK, firc_fakeip_get(l.pool, "u.example", gid, (int64_t)time(NULL), &u4, NULL));
    ASSERT_EQ(FIRC_OK, firc_fakeip_get(l.pool, "a.example", gid, (int64_t)time(NULL), &v4, &a6));
    const firc_ip_t both[] = {{{93, 184, 216, 34}, 4},
                              {{0x26, 0x06, 0x28, 0, 2, 0x20, 0, 1, 2, 0x48, 0x18, 0x93, 0x25, 0xc8, 0x19, 0x46}, 16}};
    ASSERT_EQ(FIRC_OK, firc_fakeip_set_reals(l.pool, "a.example", gid, TNOW, both, 2, NULL));
    ASSERT_EQ(FIRC_OK, firc_app_refresh_pool_snapshot(l.app));
    ASSERT_EQ(16, a6.len);
    ASSERT_EQ(FIRC_OK, firc_app_rebuild_netfilter_kind(l.app, NULL, false));
    const firc_ktcp_image_t *im = firc_app_ktcp_image(l.app);
    ASSERT_EQ_FMT((size_t)1, im->n, "%zu");
    ASSERT(pair_is(&im->v[0], 3, &f1, k_issued_real));
    ASSERT_EQ_FMT((size_t)1, rec.next_n[0], "%zu");
    locked_app_down(&l);
    PASS();
}

TEST the_image_pairs_a_v4_fake_with_its_v6_real(void) {
    locked_app_t l;
    ktcp_rec_t rec;
    firc_ip_t f1 = {{0}, 0}, x4 = {{0}, 0}, y4 = {{0}, 0};
    ASSERT(ktcp_up(&l, NULL, &rec, &f1));
    ASSERT_EQ(FIRC_OK, firc_app_add_group(l.app, activation_group(3, "y.example", NULL, NULL)));
    char g1[FIRC_ID_STR_LEN], g3[FIRC_ID_STR_LEN];
    firc_id_format(tag_id(1), g1);
    firc_id_format(tag_id(3), g3);
    const firc_ip_t r6 = {{0x2a, 0x02, 0x0e, 0x00, 0xff, 0xec, 0x04, 0xb8, [15] = 1}, 16};
    firc_app_nf_enter(l.app);
    ASSERT_EQ(FIRC_OK, firc_fakeip_get(l.pool, "x.example", g1, (int64_t)time(NULL), &x4, NULL));
    ASSERT_EQ(FIRC_OK, firc_fakeip_set_reals(l.pool, "x.example", g1, TNOW, &r6, 1, NULL));
    ASSERT_EQ(FIRC_OK, firc_fakeip_get(l.pool, "y.example", g3, (int64_t)time(NULL), &y4, NULL));
    ASSERT_EQ(FIRC_OK, firc_fakeip_set_reals(l.pool, "y.example", g3, TNOW, &r6, 1, NULL));
    ASSERT_EQ(FIRC_OK, firc_app_refresh_pool_snapshot(l.app));
    firc_app_nf_leave(l.app);
    ASSERT_EQ(4, x4.len);
    ASSERT_EQ(FIRC_OK, firc_app_rebuild_netfilter_kind(l.app, NULL, false));
    const firc_ktcp_image_t *im = firc_app_ktcp_image(l.app);
    ASSERT_EQ_FMT((size_t)2, im->n, "%zu");
    size_t plain = 0, cross = 0;
    for (size_t i = 0; i < im->n; i++) {
        if (pair_is(&im->v[i], 3, &f1, k_issued_real)) { plain++; }
        if (pair6_is(&im->v[i], 3, &x4, &r6)) { cross++; }
    }
    ASSERT_EQ_FMT((size_t)1, plain, "%zu");
    ASSERT_EQ_FMT((size_t)1, cross, "%zu");
    firc_ip_t got = {{0}, 0};
    ASSERT(firc_app_ktcp_real_of(l.app, 3, &x4, &got));
    ASSERT_EQ(16, got.len);
    ASSERT_EQ(0, memcmp(got.b, r6.b, 16));
    locked_app_down(&l);
    PASS();
}

/* Catches: an image handed on in walk order, which the delta against the last one cannot be taken from. */
TEST the_image_is_sorted_by_device_and_fake(void) {
    locked_app_t l;
    ktcp_rec_t rec;
    firc_ip_t f = {{0}, 0};
    ASSERT(ktcp_up(&l, NULL, &rec, &f));
    uint16_t ports[FIRC_KTCP_DEVICES] = {0};
    ports[3] = 3603;
    ports[1] = 3601;
    set_ports(l.app, ports);
    ASSERT_EQ(FIRC_OK, firc_app_add_group(l.app, tunnel_group(4, "d.example", "tunvless1")));
    static const char *const names3[] = {"a2.example", "a3.example"};
    static const char *const names1[] = {"d1.example", "d2.example", "d3.example"};
    for (size_t i = 0; i < 2; i++) { ASSERT(issue_unwritten(&l, names3[i], 1, &f)); }
    for (size_t i = 0; i < 3; i++) { ASSERT(issue_unwritten(&l, names1[i], 4, &f)); }
    ASSERT_EQ(FIRC_OK, firc_app_rebuild_netfilter_kind(l.app, NULL, false));
    const firc_ktcp_image_t *im = firc_app_ktcp_image(l.app);
    ASSERT_EQ_FMT((size_t)6, im->n, "%zu");
    ASSERT_EQ(1, im->v[0].dev);
    ASSERT_EQ(3, im->v[5].dev);
    for (size_t i = 1; i < im->n; i++) {
        bool up = im->v[i - 1].dev < im->v[i].dev ||
                  (im->v[i - 1].dev == im->v[i].dev && memcmp(im->v[i - 1].fake, im->v[i].fake, 4) < 0);
        ASSERT(up);
    }
    locked_app_down(&l);
    PASS();
}

typedef struct {
    locked_app_t *l;
    firc_ip_t *f2;
    size_t fillers;
    size_t after_failed_n;
    bool after_failed_is_first;
    firc_ip_t *f1;
    firc_err_t third;
} post_script_t;

static void a_filler(firc_loop_t *loop, void *ud) {
    (void)loop;
    (void)ud;
}

static void third_pass_then_stop(firc_loop_t *loop, void *ud) {
    post_script_t *s = ud;
    s->third = firc_app_rebuild_netfilter_kind(s->l->app, NULL, false);
    (void)firc_loop_post(loop, stop_the_loop, NULL);
}

static void second_pass_into_a_full_queue(firc_loop_t *loop, void *ud) {
    post_script_t *s = ud;
    (void)issue_unwritten(s->l, "b.example", 1, s->f2);
    while (firc_loop_post(loop, a_filler, NULL) == FIRC_OK) { s->fillers++; }
    (void)firc_app_rebuild_netfilter_kind(s->l->app, NULL, false);
    const firc_ktcp_image_t *im = firc_app_ktcp_image(s->l->app);
    s->after_failed_n = im->n;
    s->after_failed_is_first = im->n == 1 && pair_is(&im->v[0], 3, s->f1, k_issued_real);
    int id = 0;
    (void)firc_loop_add_timer(loop, 5, 0, third_pass_then_stop, s, &id);
}

/* Catches: the image of a pass whose report was not posted taken as sent, so the next delta skips its pairs. */
TEST a_failed_report_post_keeps_the_last_pushed_image(void) {
    firc_loop_t *loop = NULL;
    ASSERT_EQ(FIRC_OK, firc_loop_create(&loop));
    locked_app_t l;
    ktcp_rec_t rec;
    firc_ip_t f1 = {{0}, 0}, f2 = {{0}, 0};
    ASSERT(ktcp_up(&l, loop, &rec, &f1));
    ASSERT_EQ(FIRC_OK, firc_app_rebuild_netfilter_kind(l.app, NULL, false));
    post_script_t s = {.l = &l, .f2 = &f2, .f1 = &f1, .third = FIRC_ERR_STATE};
    ASSERT_EQ(FIRC_OK, firc_loop_post(loop, second_pass_into_a_full_queue, &s));
    ASSERT_EQ(FIRC_OK, firc_loop_run(loop));
    ASSERTm("fixture: the queue was filled", s.fillers > 0);
    ASSERT_EQ(FIRC_OK, s.third);
    ASSERT(s.after_failed_is_first);
    ASSERT_EQ_FMT(2, rec.calls, "%d");
    ASSERT_EQ_FMT((size_t)1, rec.prev_n[1], "%zu");
    ASSERT(pair_is(&rec.prev[1][0], 3, &f1, k_issued_real));
    ASSERT_EQ_FMT((size_t)2, rec.next_n[1], "%zu");
    ASSERT_EQ_FMT((size_t)2, firc_app_ktcp_image(l.app)->n, "%zu");
    locked_app_down(&l);
    firc_loop_destroy(loop);
    PASS();
}

/* Catches: a report the loop never ran leaking its image when the loop goes. */
TEST an_undelivered_report_frees_its_image(void) {
    firc_loop_t *loop = NULL;
    ASSERT_EQ(FIRC_OK, firc_loop_create(&loop));
    locked_app_t l;
    ktcp_rec_t rec;
    firc_ip_t f1 = {{0}, 0};
    ASSERT(ktcp_up(&l, loop, &rec, &f1));
    ASSERT_EQ(FIRC_OK, firc_app_rebuild_netfilter_kind(l.app, NULL, false));
    locked_app_down(&l);
    firc_loop_destroy(loop);
    ASSERT_EQ_FMT(0, rec.calls, "%d");
    PASS();
}

static bool redirected_into(const char *configured, const char *iface, firc_ip_t *fake, bool *redir, bool *real) {
    locked_app_t l;
    ktcp_rec_t rec;
    if (!ktcp_up(&l, NULL, &rec, fake)) { return false; }
    uint16_t ports[FIRC_KTCP_DEVICES] = {0};
    ports[10] = 3610;
    name_one(l.app, ports, 10, configured);
    bool ok = firc_app_add_group(l.app, tunnel_group(2, "b.example", iface)) == FIRC_OK &&
              issue_unwritten(&l, "b.example", 2, fake) && firc_app_rebuild_netfilter_kind(l.app, NULL, true) == FIRC_OK;
    firc_app_nf_enter(l.app);
    char *nat = firc_fake_ipt_print(l.fake, "nat");
    firc_app_nf_leave(l.app);
    *redir = nat != NULL && strstr(nat, "--to-ports 3610") != NULL;
    free(nat);
    firc_ip_t got = {{0}, 0};
    *real = firc_app_ktcp_real_of(l.app, 10, fake, &got);
    locked_app_down(&l);
    return ok;
}

/* Catches: a group on another program's opkgtun10 given tunnel 10's REDIRECT and map because the digits match. */
TEST a_foreign_opkgtun_gets_no_kernel_tcp(void) {
    firc_ip_t fake = {{0}, 0};
    bool redir = true, real = true;
    ASSERT(redirected_into("tunvless10", "opkgtun10", &fake, &redir, &real));
    ASSERT_FALSE(redir);
    ASSERT_FALSE(real);
    PASS();
}

/* Catches: a configured opkgtun device refused kernel TCP, or sent to another port than 3600 + N. */
TEST a_configured_opkgtun_gets_kernel_tcp(void) {
    firc_ip_t fake = {{0}, 0};
    bool redir = false, real = false;
    ASSERT(redirected_into("opkgtun10", "opkgtun10", &fake, &redir, &real));
    ASSERT(redir);
    ASSERT(real);
    PASS();
}

/* Catches: the DNS cross flag raised for a group on another program's opkgtun3 because tunnel 3 has a port. */
TEST a_foreign_opkgtun_gets_no_cross_flag(void) {
    locked_app_t l;
    ASSERT(locked_app_up(&l));
    fake_rtnl_set_link_flags(l.kernel, 0x1 | 0x10);
    firc_app_set_running(l.app, true);
    ASSERT_EQ(FIRC_OK, firc_app_add_group(l.app, tunnel_group(1, "a.example", "opkgtun3")));
    uint16_t ports[FIRC_KTCP_DEVICES] = {0};
    ports[3] = 3603;
    name_one(l.app, ports, 3, "tunvless3");
    firc_resolve_route_t r;
    ASSERT(firc_resolve_router_route(l.router, tag_id(1), &r));
    ASSERT_FALSE(r.ktcp);
    name_one(l.app, ports, 3, "opkgtun3");
    ASSERT(firc_resolve_router_route(l.router, tag_id(1), &r));
    ASSERT(r.ktcp);
    locked_app_down(&l);
    PASS();
}

/* Catches: the groups started before tunnels.yaml's devices are named, so every start warns that a tunnel not up yet is missing. */
TEST a_start_names_the_tunnels_before_the_groups(void) {
    locked_app_t l;
    ASSERT(locked_app_up_no_committer(&l));
    ASSERT_EQ(FIRC_OK, firc_app_add_group(l.app, tunnel_group(1, "a.example", "opkgtun2")));
    ASSERT_EQ(FIRC_OK, firc_app_add_group(l.app, tunnel_group(2, "b.example", "opkgtun9")));
    firc_tunnel_t t;
    memset(&t, 0, sizeof t);
    snprintf(t.device, sizeof t.device, "opkgtun2");
    const firc_tunnels_t ts = {.t = &t, .n = 1};
    uint64_t mark = journal_mark();
    ASSERT_EQ(FIRC_OK, firc_app_start_groups(l.app, &ts));
    ASSERT_EQ_FMT((size_t)1, journal_count_at(mark, FIRC_LOG_INFO, "interface opkgtun2 not found"), "%zu");
    ASSERT_EQ_FMT((size_t)0, journal_count_at(mark, FIRC_LOG_WARN, "interface opkgtun2 not found"), "%zu");
    ASSERT_EQ_FMT((size_t)1, journal_count_at(mark, FIRC_LOG_WARN, "interface opkgtun9 not found"), "%zu");
    locked_app_down(&l);
    PASS();
}

static bool redir_there(locked_app_t *l) {
    firc_app_nf_enter(l->app);
    bool there = firc_fake_ipt_chain_exists(l->fake, "nat", "FIRC_REDIR");
    firc_app_nf_leave(l->app);
    return there;
}

/* Catches: a newly reported port waiting for an unrelated pass, or an unchanged table asking for one. */
TEST ports_change_requests_a_pass(void) {
    locked_app_t l;
    ASSERT(locked_app_up(&l));
    fake_rtnl_set_link_flags(l.kernel, 0x1 | 0x10);
    firc_app_set_running(l.app, true);
    ASSERT_EQ(FIRC_OK, firc_app_add_group(l.app, tunnel_group(1, "a.example", "tunvless3")));
    firc_ip_t f1 = {{0}, 0};
    ASSERT(issue_unwritten(&l, "a.example", 1, &f1));
    ASSERT_EQ(FIRC_OK, firc_app_force_commit_iptables(l.app));
    ASSERT(wait_written_after(&l, 0));
    ASSERT_FALSE(redir_there(&l));
    uint16_t ports[FIRC_KTCP_DEVICES] = {0};
    set_ports(l.app, ports);
    firc_app_nf_enter(l.app);
    uint64_t change = firc_app_nf_change_for_test(l.app);
    firc_app_nf_leave(l.app);
    set_ports(l.app, ports);
    firc_app_nf_enter(l.app);
    ASSERT_EQ_FMT(change, firc_app_nf_change_for_test(l.app), "%" PRIu64);
    firc_app_nf_leave(l.app);
    ports[3] = 3603;
    set_ports(l.app, ports);
    bool there = false;
    for (int i = 0; i < 500 && !there; i++) {
        there = redir_there(&l);
        if (!there) { sleep_ms(10); }
    }
    ASSERT(there);
    locked_app_down(&l);
    PASS();
}

TEST a_refused_redirect_takes_the_cross_flag_down(void) {
    locked_app_t l;
    ASSERT(locked_app_up(&l));
    fake_rtnl_set_link_flags(l.kernel, 0x1 | 0x10);
    firc_app_set_running(l.app, true);
    ASSERT_EQ(FIRC_OK, firc_app_add_group(l.app, tunnel_group(1, "a.example", "tunvless3")));
    firc_resolve_route_t r;
    ASSERT(firc_resolve_router_route(l.router, tag_id(1), &r));
    ASSERT_FALSEm("no port yet", r.ktcp);
    uint16_t ports[FIRC_KTCP_DEVICES] = {0};
    ports[3] = 3603;
    set_ports(l.app, ports);
    ASSERT(firc_resolve_router_route(l.router, tag_id(1), &r));
    ASSERTm("tunvless3 has a port", r.ktcp);
    static const firc_xt_acl_t acl[2];
    firc_app_set_ktcp_skipped_for_test(l.app, acl, FIRC_KTCP_OFF_ACL);
    ASSERT(firc_resolve_router_route(l.router, tag_id(1), &r));
    ASSERT_FALSEm("the pass staged no redirect", r.ktcp);
    firc_app_set_ktcp_skipped_for_test(l.app, acl, FIRC_KTCP_OFF_NONE);
    ASSERT(firc_resolve_router_route(l.router, tag_id(1), &r));
    ASSERTm("the next pass staged it", r.ktcp);
    ports[3] = 0;
    set_ports(l.app, ports);
    ASSERT(firc_resolve_router_route(l.router, tag_id(1), &r));
    ASSERT_FALSEm("the port is gone", r.ktcp);
    locked_app_down(&l);
    PASS();
}

/* Catches: an unchanged port table entering the netfilter lock, which interrupts a running pass, or a changed one not entering. */
TEST an_unchanged_port_table_interrupts_no_pass(void) {
    locked_app_t l;
    ASSERT(locked_app_up(&l));
    uint16_t ports[FIRC_KTCP_DEVICES] = {0};
    ports[3] = 3603;
    set_ports(l.app, ports);
    uint64_t enters = firc_app_nf_enters_for_test(l.app);
    set_ports(l.app, ports);
    ASSERT_EQ_FMT(enters, firc_app_nf_enters_for_test(l.app), "%" PRIu64);
    ports[5] = 3605;
    set_ports(l.app, ports);
    ASSERT_EQ_FMT(enters + 1, firc_app_nf_enters_for_test(l.app), "%" PRIu64);
    locked_app_down(&l);
    PASS();
}

static const char *const k_mss_jump[] = {"-j", "FIRC_MSS"};
static const char *const k_clamp_tunvless1[] = {"-o", "tunvless1", "-p", "tcp", "-m", "tcp", "--tcp-flags", "SYN,RST",
                                                "SYN", "-j", "TCPMSS", "--clamp-mss-to-pmtu"};
static const char *const k_clamp_tunvless2[] = {"-o", "tunvless2", "-p", "tcp", "-m", "tcp", "--tcp-flags", "SYN,RST",
                                                "SYN", "-j", "TCPMSS", "--clamp-mss-to-pmtu"};

static bool mss_parts_are(const firc_ipt_rule_t *rule, const char *const *want, size_t n) {
    if (rule->n_parts != n) { return false; }
    for (size_t i = 0; i < n; i++) {
        if (strcmp(rule->parts[i], want[i]) != 0) { return false; }
    }
    return true;
}

static bool clamps_are(locked_app_t *l, firc_fake_ipt_t *fake, const char *const *const *want, size_t n_want) {
    firc_app_nf_enter(l->app);
    firc_ipt_rule_t *const *rules = NULL;
    size_t n = 0;
    bool ok = firc_fake_ipt_get_rules(fake, "mangle", "FIRC_MSS", &rules, &n) && n == n_want;
    for (size_t i = 0; ok && i < n; i++) { ok = mss_parts_are(rules[i], want[i], 12); }
    firc_ipt_rule_t *const *fwd = NULL;
    size_t n_fwd = 0;
    ok = ok && firc_fake_ipt_get_rules(fake, "mangle", "FORWARD", &fwd, &n_fwd) && n_fwd > 0 &&
         mss_parts_are(fwd[0], k_mss_jump, 2);
    firc_app_nf_leave(l->app);
    return ok;
}

static bool no_clamp(locked_app_t *l, firc_fake_ipt_t *fake) {
    firc_app_nf_enter(l->app);
    bool chain = firc_fake_ipt_chain_exists(fake, "mangle", "FIRC_MSS");
    char *text = firc_fake_ipt_print(fake, "mangle");
    bool jump = text == NULL || strstr(text, "FIRC_MSS") != NULL;
    free(text);
    firc_app_nf_leave(l->app);
    return !chain && !jump;
}

static unsigned mss_links(const char *name) {
    if (strcmp(name, "nwg0") == 0) { return 11; }
    if (strncmp(name, "tunvless", 8) == 0) { return 12; }
    return if_nametoindex(name);
}

static bool mss_up(locked_app_t *l) {
    if (!locked_app_up_no_committer(l)) { return false; }
    fake_rtnl_set_link_flags(l->kernel, 0x1 | 0x10);
    firc_rtnl_set_nametoindex_for_test(mss_links);
    firc_app_set_running(l->app, true);
    static const uint16_t none[FIRC_KTCP_DEVICES] = {0};
    set_ports(l->app, none);
    return true;
}

static void mss_down(locked_app_t *l) {
    locked_app_down(l);
    firc_rtnl_set_nametoindex_for_test(NULL);
}

static firc_group_t *listed_tunnel_group(uint8_t tag, const char *host, const char *const *names, size_t n) {
    firc_group_t *g = activation_group(tag, host, NULL, NULL);
    firc_group_set_ifaces(g, names, n);
    return g;
}

/* Catches: the active entry only, a duplicate per group, a non-tunvless interface or a disabled group clamped. */
TEST the_clamp_covers_every_tunvless_entry_once(void) {
    static const char *const listed[] = {"nwg0", "tunvless2"};
    static const char *const *const want[] = {k_clamp_tunvless1, k_clamp_tunvless2};
    locked_app_t l;
    ASSERT(mss_up(&l));
    ASSERT_EQ(FIRC_OK, firc_app_add_group(l.app, tunnel_group(1, "a.example", "tunvless1")));
    ASSERT_EQ(FIRC_OK, firc_app_add_group(l.app, tunnel_group(2, "b.example", "tunvless1")));
    ASSERT_EQ(FIRC_OK, firc_app_add_group(l.app, listed_tunnel_group(3, "c.example", listed, 2)));
    firc_group_t *off = tunnel_group(4, "d.example", "tunvless4");
    off->enable = false;
    ASSERT_EQ(FIRC_OK, firc_app_add_group(l.app, off));
    ASSERT_EQ(FIRC_OK, firc_app_rebuild_netfilter_kind(l.app, NULL, true));
    ASSERT(clamps_are(&l, l.fake, want, 2));
    ASSERT(clamps_are(&l, l.fake6, want, 2));
    for (size_t to = 0; to < 2; to++) {
        ASSERT_EQ(FIRC_OK, firc_app_move_group(l.app, tag_id(3), 1 - to, false));
        ASSERT_EQ(FIRC_OK, firc_app_rebuild_netfilter_kind(l.app, NULL, false));
        ASSERT(clamps_are(&l, l.fake, want, 2));
        ASSERT(clamps_are(&l, l.fake6, want, 2));
    }
    mss_down(&l);
    PASS();
}

/* Catches: a clamp or an empty chain staged for a group that names no tunvless device. */
TEST a_group_on_no_tunvless_stages_no_clamp(void) {
    static const char *const plain[] = {"nwg0"};
    locked_app_t l;
    ASSERT(mss_up(&l));
    ASSERT_EQ(FIRC_OK, firc_app_add_group(l.app, listed_tunnel_group(1, "a.example", plain, 1)));
    ASSERT_EQ(FIRC_OK, firc_app_rebuild_netfilter_kind(l.app, NULL, true));
    ASSERT_STR_EQ("live", live_reason(&l, 1));
    ASSERT(no_clamp(&l, l.fake));
    ASSERT(no_clamp(&l, l.fake6));
    mss_down(&l);
    PASS();
}

/* Catches: a stale chain kept across passes. */
TEST the_clamp_leaves_with_the_last_tunvless_group(void) {
    static const char *const *const want[] = {k_clamp_tunvless1};
    locked_app_t l;
    ASSERT(mss_up(&l));
    ASSERT_EQ(FIRC_OK, firc_app_add_group(l.app, tunnel_group(1, "a.example", "tunvless1")));
    ASSERT_EQ(FIRC_OK, firc_app_rebuild_netfilter_kind(l.app, NULL, true));
    ASSERT(clamps_are(&l, l.fake, want, 1));
    ASSERT(clamps_are(&l, l.fake6, want, 1));
    ASSERT(firc_app_remove_group_by_id(l.app, tag_id(1)));
    ASSERT_EQ(FIRC_OK, firc_app_rebuild_netfilter_kind(l.app, NULL, false));
    ASSERT(no_clamp(&l, l.fake));
    ASSERT(no_clamp(&l, l.fake6));
    mss_down(&l);
    PASS();
}

static bool local_keep_is(locked_app_t *l, firc_fake_ipt_t *fake, bool want) {
    static const char *const jump[] = {"-j", "FIRC_LOCAL"};
    firc_app_nf_enter(l->app);
    firc_ipt_rule_t *const *rules = NULL;
    size_t n = 0;
    bool chain = firc_fake_ipt_get_rules(fake, "mangle", "FIRC_LOCAL", &rules, &n) && n == 5;
    firc_ipt_rule_t *const *out = NULL;
    size_t n_out = 0;
    bool jumped = firc_fake_ipt_get_rules(fake, "mangle", "OUTPUT", &out, &n_out) && n_out > 0 &&
                  mss_parts_are(out[0], jump, 2);
    bool exists = firc_fake_ipt_chain_exists(fake, "mangle", "FIRC_LOCAL");
    firc_app_nf_leave(l->app);
    return want ? chain && jumped : !exists && !jumped;
}

static bool flow_keep_exists(locked_app_t *l, firc_fake_ipt_t *fake) {
    firc_app_nf_enter(l->app);
    bool exists = firc_fake_ipt_chain_exists(fake, "mangle", "FIRC_KEEP");
    firc_app_nf_leave(l->app);
    return exists;
}

TEST marked_ipv4_flows_keep_their_mark_while_a_group_is_staged(void) {
    locked_app_t l;
    ASSERT(mss_up(&l));
    ASSERT_EQ(FIRC_OK, firc_app_rebuild_netfilter_kind(l.app, NULL, true));
    ASSERT_FALSE(flow_keep_exists(&l, l.fake));
    ASSERT_EQ(FIRC_OK, firc_app_add_group(l.app, tunnel_group(1, "a.example", "tunvless1")));
    ASSERT_EQ(FIRC_OK, firc_app_rebuild_netfilter_kind(l.app, NULL, false));
    ASSERT(flow_keep_exists(&l, l.fake));
    ASSERT_FALSE(flow_keep_exists(&l, l.fake6));
    ASSERT(firc_app_remove_group_by_id(l.app, tag_id(1)));
    ASSERT_EQ(FIRC_OK, firc_app_rebuild_netfilter_kind(l.app, NULL, false));
    ASSERT_FALSE(flow_keep_exists(&l, l.fake));
    mss_down(&l);
    PASS();
}

TEST the_local_mark_keep_stays_while_a_group_is_staged(void) {
    locked_app_t l;
    ASSERT(mss_up(&l));
    ASSERT_EQ(FIRC_OK, firc_app_rebuild_netfilter_kind(l.app, NULL, true));
    ASSERT(local_keep_is(&l, l.fake, false));
    ASSERT(local_keep_is(&l, l.fake6, false));
    ASSERT_EQ(FIRC_OK, firc_app_add_group(l.app, tunnel_group(1, "a.example", "tunvless1")));
    ASSERT_EQ(FIRC_OK, firc_app_rebuild_netfilter_kind(l.app, NULL, false));
    ASSERT(local_keep_is(&l, l.fake, true));
    ASSERT(local_keep_is(&l, l.fake6, true));
    ASSERT(firc_app_remove_group_by_id(l.app, tag_id(1)));
    ASSERT_EQ(FIRC_OK, firc_app_rebuild_netfilter_kind(l.app, NULL, false));
    ASSERT(local_keep_is(&l, l.fake, false));
    ASSERT(local_keep_is(&l, l.fake6, false));
    mss_down(&l);
    PASS();
}

TEST the_local_mark_keep_stays_while_a_fetch_route_wants_it(void) {
    locked_app_t l;
    ASSERT(mss_up(&l));
    ASSERT_EQ(FIRC_OK, firc_app_rebuild_netfilter_kind(l.app, NULL, true));
    ASSERT(local_keep_is(&l, l.fake, false));
    ASSERT(local_keep_is(&l, l.fake6, false));
    firc_app_set_local_wanted(l.app, true);
    ASSERT_EQ(FIRC_OK, firc_app_rebuild_netfilter_kind(l.app, NULL, false));
    ASSERT(local_keep_is(&l, l.fake, true));
    ASSERT(local_keep_is(&l, l.fake6, true));
    firc_app_set_local_wanted(l.app, false);
    ASSERT_EQ(FIRC_OK, firc_app_rebuild_netfilter_kind(l.app, NULL, false));
    ASSERT(local_keep_is(&l, l.fake, false));
    ASSERT(local_keep_is(&l, l.fake6, false));
    mss_down(&l);
    PASS();
}

static void tables_rewritten(locked_app_t *l) {
    firc_app_nf_enter(l->app);
    firc_fake_ipt_reset(l->fake);
    firc_app_nf_leave(l->app);
}

static bool local_saved_is(locked_app_t *l, bool want4, bool want6) {
    bool v4 = !want4, v6 = !want6;
    firc_app_local_saved(l->app, &v4, &v6);
    return v4 == want4 && v6 == want6;
}

TEST the_local_mark_is_saved_only_while_a_pass_has_written_it(void) {
    locked_app_t l;
    ASSERT(mss_up(&l));
    ASSERT(local_saved_is(&l, false, false));
    firc_app_set_local_wanted(l.app, true);
    ASSERT(local_saved_is(&l, false, false));
    ASSERT_EQ(FIRC_OK, firc_app_rebuild_netfilter_kind(l.app, NULL, true));
    ASSERT(local_saved_is(&l, true, true));
    firc_app_set_local_wanted(l.app, false);
    ASSERT_EQ(FIRC_OK, firc_app_rebuild_netfilter_kind(l.app, NULL, false));
    ASSERT(local_saved_is(&l, false, false));
    mss_down(&l);
    PASS();
}

TEST a_local_mark_refused_for_ipv6_is_not_saved_for_ipv6(void) {
    locked_app_t l;
    ASSERT(mss_up(&l));
    firc_fake_ipt_refuse_rules_containing(l.fake6, "--restore-mark --nfmask 0x40ff0000");
    firc_app_set_local_wanted(l.app, true);
    ASSERT_EQ(FIRC_OK, firc_app_rebuild_netfilter_kind(l.app, NULL, true));
    ASSERT(local_saved_is(&l, true, false));
    ASSERT_EQ(FIRC_OK, firc_app_rebuild_netfilter_kind(l.app, NULL, false));
    ASSERT(local_saved_is(&l, true, false));
    mss_down(&l);
    PASS();
}

TEST a_local_mark_is_not_saved_for_a_family_with_no_engine(void) {
    g_app_no_v6 = true;
    locked_app_t l;
    ASSERT(mss_up(&l));
    firc_app_set_local_wanted(l.app, true);
    ASSERT_EQ(FIRC_OK, firc_app_rebuild_netfilter_kind(l.app, NULL, true));
    ASSERT(local_saved_is(&l, true, false));
    mss_down(&l);
    PASS();
}

TEST a_failed_pass_leaves_the_local_mark_unsaved_until_one_writes_it(void) {
    locked_app_t l;
    ASSERT(mss_up(&l));
    firc_app_set_local_wanted(l.app, true);
    ASSERT_EQ(FIRC_OK, firc_app_rebuild_netfilter_kind(l.app, NULL, true));
    ASSERT(local_saved_is(&l, true, true));
    tables_rewritten(&l);
    firc_fake_ipt_fail_next_write(l.fake, FIRC_ERR_IO);
    ASSERT(firc_app_rebuild_netfilter_kind(l.app, NULL, true) != FIRC_OK);
    ASSERT(local_saved_is(&l, false, false));
    ASSERT_EQ(FIRC_OK, firc_app_rebuild_netfilter_kind(l.app, NULL, true));
    ASSERT(local_saved_is(&l, true, true));
    mss_down(&l);
    PASS();
}

TEST a_pass_cut_short_keeps_what_was_known_of_the_local_mark(void) {
    locked_app_t l;
    ASSERT(mss_up(&l));
    firc_app_set_local_wanted(l.app, true);
    ASSERT_EQ(FIRC_OK, firc_app_rebuild_netfilter_kind(l.app, NULL, true));
    tables_rewritten(&l);
    firc_fake_ipt_fail_next_write(l.fake, FIRC_ERR_AGAIN);
    firc_err_t cut = firc_app_rebuild_netfilter_kind(l.app, NULL, true);
    ASSERT_EQ_FMT((int)FIRC_ERR_AGAIN, (int)cut, "%d");
    ASSERT(local_saved_is(&l, true, true));
    mss_down(&l);
    PASS();
}

static uint64_t nf_change(locked_app_t *l) {
    firc_app_nf_enter(l->app);
    uint64_t c = firc_app_nf_change_for_test(l->app);
    firc_app_nf_leave(l->app);
    return c;
}

TEST only_a_changed_local_want_asks_for_a_pass(void) {
    locked_app_t l;
    ASSERT(mss_up(&l));
    uint64_t start = nf_change(&l);
    firc_app_set_local_wanted(l.app, false);
    uint64_t unchanged = nf_change(&l);
    firc_app_set_local_wanted(l.app, true);
    uint64_t raised = nf_change(&l);
    firc_app_set_local_wanted(l.app, true);
    uint64_t kept = nf_change(&l);
    firc_app_set_local_wanted(l.app, false);
    uint64_t dropped = nf_change(&l);
    mss_down(&l);
    ASSERT_EQ_FMT(start, unchanged, "%" PRIu64);
    ASSERT_EQ_FMT(start + 1, raised, "%" PRIu64);
    ASSERT_EQ_FMT(raised, kept, "%" PRIu64);
    ASSERT_EQ_FMT(raised + 1, dropped, "%" PRIu64);
    PASS();
}

TEST a_refused_local_mark_keep_for_a_fetch_route_costs_only_itself(void) {
    locked_app_t l;
    ASSERT(mss_up(&l));
    firc_fake_ipt_refuse_rules_containing(l.fake6, "--restore-mark --nfmask 0x40ff0000");
    firc_app_set_local_wanted(l.app, true);
    uint64_t mark = journal_mark();
    ASSERT_EQ(FIRC_OK, firc_app_rebuild_netfilter_kind(l.app, NULL, true));
    ASSERT_EQ(FIRC_OK, firc_app_rebuild_netfilter_kind(l.app, NULL, false));
    ASSERT(local_keep_is(&l, l.fake, true));
    ASSERT(local_keep_is(&l, l.fake6, false));
    ASSERT_EQ_FMT((size_t)1,
                  journal_count_at(mark, FIRC_LOG_ERROR,
                                   "the kernel refused the local connection mark; the router's own resets leave by main"),
                  "%zu");
    mss_down(&l);
    PASS();
}

static const char *const k_clamp_opkgtun2[] = {"-o", "opkgtun2", "-p", "tcp", "-m", "tcp", "--tcp-flags", "SYN,RST",
                                               "SYN", "-j", "TCPMSS", "--clamp-mss-to-pmtu"};

/* Catches: a clamp staged for an entry by its opkgtun name, so another program's device gets firc's MSS rule. */
TEST a_foreign_opkgtun_gets_no_clamp(void) {
    static const char *const listed[] = {"nwg0", "opkgtun10"};
    static const uint16_t none[FIRC_KTCP_DEVICES] = {0};
    locked_app_t l;
    ASSERT(mss_up(&l));
    name_one(l.app, none, 10, "tunvless10");
    ASSERT_EQ(FIRC_OK, firc_app_add_group(l.app, listed_tunnel_group(1, "a.example", listed, 2)));
    ASSERT_EQ(FIRC_OK, firc_app_rebuild_netfilter_kind(l.app, NULL, true));
    ASSERT(no_clamp(&l, l.fake));
    ASSERT(no_clamp(&l, l.fake6));
    mss_down(&l);
    PASS();
}

/* Catches: the clamp written for tunvless<N> whatever the configured device of N is. */
TEST the_clamp_names_the_configured_device(void) {
    static const char *const *const want[] = {k_clamp_opkgtun2};
    static const uint16_t none[FIRC_KTCP_DEVICES] = {0};
    locked_app_t l;
    ASSERT(mss_up(&l));
    name_one(l.app, none, 2, "opkgtun2");
    ASSERT_EQ(FIRC_OK, firc_app_add_group(l.app, tunnel_group(1, "a.example", "opkgtun2")));
    ASSERT_EQ(FIRC_OK, firc_app_rebuild_netfilter_kind(l.app, NULL, true));
    ASSERT(clamps_are(&l, l.fake, want, 1));
    ASSERT(clamps_are(&l, l.fake6, want, 1));
    mss_down(&l);
    PASS();
}

/* Catches: a new device for the same N ignored because the ports did not change. */
TEST a_name_change_restages_the_clamp(void) {
    static const char *const listed[] = {"opkgtun2", "tunvless2"};
    static const char *const *const before[] = {k_clamp_opkgtun2};
    static const char *const *const after[] = {k_clamp_tunvless2};
    static const uint16_t none[FIRC_KTCP_DEVICES] = {0};
    locked_app_t l;
    ASSERT(mss_up(&l));
    name_one(l.app, none, 2, "opkgtun2");
    ASSERT_EQ(FIRC_OK, firc_app_add_group(l.app, listed_tunnel_group(1, "a.example", listed, 2)));
    ASSERT_EQ(FIRC_OK, firc_app_rebuild_netfilter_kind(l.app, NULL, true));
    ASSERT(clamps_are(&l, l.fake, before, 1));
    name_one(l.app, none, 2, "tunvless2");
    ASSERT_EQ(FIRC_OK, firc_app_rebuild_netfilter_kind(l.app, NULL, false));
    ASSERT(clamps_are(&l, l.fake, after, 1));
    ASSERT(clamps_are(&l, l.fake6, after, 1));
    mss_down(&l);
    PASS();
}

/* Catches: a missing target failing the whole pass, or staged anyway and refused. */
TEST a_kernel_without_tcpmss_writes_the_pass_without_the_clamp(void) {
    g_app_lack_target = "TCPMSS";
    locked_app_t l;
    ASSERT(mss_up(&l));
    ASSERT_EQ(FIRC_OK, firc_app_add_group(l.app, tunnel_group(1, "a.example", "tunvless1")));
    uint64_t mark = journal_mark();
    ASSERT_EQ(FIRC_OK, firc_app_rebuild_netfilter_kind(l.app, NULL, true));
    ASSERT(pass_landed(&l));
    ASSERT_STR_EQ("live", live_reason(&l, 1));
    ASSERT(no_clamp(&l, l.fake));
    ASSERT(no_clamp(&l, l.fake6));
    ASSERT_EQ_FMT((size_t)0, journal_count_at(mark, FIRC_LOG_ERROR, "the kernel refused the TCP MSS clamp"), "%zu");
    mss_down(&l);
    PASS();
}

/* Catches: the chain staged only on a config change, so a firmware rewrite of mangle loses it for good. */
TEST a_rewrite_of_mangle_brings_the_clamp_back(void) {
    static const char *const *const want[] = {k_clamp_tunvless1};
    locked_app_t l;
    ASSERT(locked_app_up(&l));
    fake_rtnl_set_link_flags(l.kernel, 0x1 | 0x10);
    firc_app_set_running(l.app, true);
    static const uint16_t none[FIRC_KTCP_DEVICES] = {0};
    set_ports(l.app, none);
    ASSERT_EQ(FIRC_OK, firc_app_add_group(l.app, tunnel_group(1, "a.example", "tunvless1")));
    ASSERT(first_pass_done(&l));
    ASSERT(clamps_are(&l, l.fake, want, 1));
    ASSERT(clamps_are(&l, l.fake6, want, 1));
    firc_app_nf_enter(l.app);
    firc_fake_ipt_reset(l.fake);
    firc_fake_ipt_reset(l.fake6);
    firc_app_nf_leave(l.app);
    ASSERT(no_clamp(&l, l.fake));
    uint64_t started = firc_app_nf_passes_for_test(l.app);
    ASSERT_EQ(FIRC_OK, firc_app_force_commit_iptables(l.app));
    ASSERT(wait_written_after(&l, started));
    ASSERT(clamps_are(&l, l.fake, want, 1));
    ASSERT(clamps_are(&l, l.fake6, want, 1));
    locked_app_down(&l);
    PASS();
}

/* Catches: the TCPMSS gate read from one family for both, so a v6 kernel without it fails the pass or loses the v4 clamp. */
TEST a_v6_kernel_without_tcpmss_keeps_the_v4_clamp(void) {
    static const char *const *const want[] = {k_clamp_tunvless1};
    g_app_lack_target = "TCPMSS";
    g_app_lack_v6_only = true;
    locked_app_t l;
    ASSERT(mss_up(&l));
    ASSERT_EQ(FIRC_OK, firc_app_add_group(l.app, tunnel_group(1, "a.example", "tunvless1")));
    uint64_t mark = journal_mark();
    ASSERT_EQ(FIRC_OK, firc_app_rebuild_netfilter_kind(l.app, NULL, true));
    ASSERT_STR_EQ("live", live_reason(&l, 1));
    ASSERT(clamps_are(&l, l.fake, want, 1));
    ASSERT(no_clamp(&l, l.fake6));
    ASSERT_EQ_FMT((size_t)0, journal_count_at(mark, FIRC_LOG_ERROR, "the kernel refused the TCP MSS clamp"), "%zu");
    mss_down(&l);
    PASS();
}

static bool two_redirected_tunnels_up(locked_app_t *l) {
    if (!mss_up(l)) { return false; }
    uint16_t ports[FIRC_KTCP_DEVICES] = {0};
    ports[1] = 3601;
    ports[2] = 3602;
    set_ports(l->app, ports);
    return firc_app_add_group(l->app, tunnel_group(1, "a.example", "tunvless1")) == FIRC_OK &&
           firc_app_add_group(l->app, tunnel_group(2, "b.example", "tunvless2")) == FIRC_OK;
}

/* Catches: a refused clamp leaving groups out, or the retry dropping REDIR with MSS. */
TEST a_refused_mss_chain_costs_only_itself(void) {
    locked_app_t l;
    ASSERT(two_redirected_tunnels_up(&l));
    firc_fake_ipt_refuse_rules_containing(l.fake, "-j TCPMSS");
    firc_fake_ipt_refuse_rules_containing(l.fake6, "-j TCPMSS");
    uint64_t mark = journal_mark();
    ASSERT_EQ(FIRC_OK, firc_app_rebuild_netfilter_kind(l.app, NULL, true));
    ASSERT_EQ(FIRC_OK, firc_app_rebuild_netfilter_kind(l.app, NULL, false));
    ASSERT_STR_EQ("live", live_reason(&l, 1));
    ASSERT_STR_EQ("live", live_reason(&l, 2));
    ASSERT(firc_fake_ipt_chain_exists(l.fake, "nat", "FIRC_REDIR"));
    ASSERT(no_clamp(&l, l.fake));
    ASSERT(no_clamp(&l, l.fake6));
    ASSERT_EQ_FMT((size_t)1,
                  journal_count_at(mark, FIRC_LOG_ERROR,
                                   "the kernel refused the TCP MSS clamp; TCP into tunvless keeps the client's MSS"),
                  "%zu");
    ASSERT_FALSE(journal_says(mark, "is left out of netfilter"));
    ASSERT_FALSE(journal_says(mark, "the kernel refused the kernel TCP redirect"));
    ASSERT(local_keep_is(&l, l.fake, true));
    ASSERT(local_keep_is(&l, l.fake6, true));
    ASSERT_FALSE(journal_says(mark, "the kernel refused the local connection mark"));
    mss_down(&l);
    PASS();
}

static bool sealed_as(locked_app_t *l, firc_fake_ipt_t *f, bool want) {
    static const char *const chains[][2] = {
        {"raw", "FIRC_UNSEAL"}, {"raw", "FIRC_OWN"}, {"mangle", "FIRC_SEAL"}, {"raw_out", "FIRC_GUARD"}};
    firc_app_nf_enter(l->app);
    bool same = true;
    for (size_t i = 0; i < 4; i++) { same = same && firc_fake_ipt_chain_exists(f, chains[i][0], chains[i][1]) == want; }
    firc_app_nf_leave(l->app);
    return same;
}

TEST the_guard_stands_while_a_group_is_up_and_goes_with_the_last_one(void) {
    g_app_raw = true;
    locked_app_t l;
    ASSERT(mss_up(&l));
    ASSERT_EQ(FIRC_OK, firc_app_rebuild_netfilter_kind(l.app, NULL, true));
    ASSERT(sealed_as(&l, l.fake, false));
    ASSERT_EQ(FIRC_OK, firc_app_add_group(l.app, tunnel_group(1, "a.example", "tunvless1")));
    ASSERT_EQ(FIRC_OK, firc_app_rebuild_netfilter_kind(l.app, NULL, false));
    ASSERT(sealed_as(&l, l.fake, true));
    ASSERT(sealed_as(&l, l.fake6, true));
    firc_app_remove_group_by_index(l.app, 0);
    ASSERT_EQ(FIRC_OK, firc_app_rebuild_netfilter_kind(l.app, NULL, false));
    ASSERT(sealed_as(&l, l.fake, false));
    ASSERT(sealed_as(&l, l.fake6, false));
    mss_down(&l);
    PASS();
}

TEST a_refused_guard_costs_only_itself(void) {
    static const char *const refused[] = {"--set-xmark 0x4/0x10000004", "-j FIRC_GUARD"};
    for (size_t i = 0; i < 2; i++) {
        g_app_raw = true;
        locked_app_t l;
        ASSERT(mss_up(&l));
        ASSERT_EQ(FIRC_OK, firc_app_add_group(l.app, tunnel_group(1, "a.example", "tunvless1")));
        firc_fake_ipt_refuse_rules_containing(l.fake, refused[i]);
        uint64_t mark = journal_mark();
        ASSERT_EQ(FIRC_OK, firc_app_rebuild_netfilter_kind(l.app, NULL, true));
        ASSERT_EQ(FIRC_OK, firc_app_rebuild_netfilter_kind(l.app, NULL, true));
        ASSERT_STR_EQ("live", live_reason(&l, 1));
        ASSERT(sealed_as(&l, l.fake, false));
        ASSERT(sealed_as(&l, l.fake6, true));
        ASSERT(local_keep_is(&l, l.fake, true));
        ASSERT_EQ_FMT((size_t)1, journal_count_at(mark, FIRC_LOG_ERROR, "the kernel refused the guard in raw_out"), "%zu");
        ASSERT_FALSE(journal_says(mark, "is left out of netfilter"));
        mss_down(&l);
    }
    PASS();
}

TEST a_refused_mangle_leaves_the_guard_up(void) {
    g_app_raw = true;
    locked_app_t l;
    firc_ip_t f1 = {{0}, 0}, f2 = {{0}, 0}, f3 = {{0}, 0};
    ASSERT(refused_group_fixture(&l, &f1, &f2, &f3));
    ASSERT_EQ(FIRC_OK, firc_app_rebuild_netfilter_kind(l.app, NULL, true));
    ASSERT_EQ(FIRC_OK, firc_fake_ipt_set_initial_rules(l.fake, "mangle", "PREROUTING", NULL, NULL, 0));
    firc_fake_ipt_refuse_rules_containing(l.fake, "10.66.0.0/16");
    ASSERT_EQ(FIRC_ERR_IO, firc_app_rebuild_netfilter_kind(l.app, NULL, true));
    firc_app_nf_enter(l.app);
    ASSERT(firc_fake_ipt_chain_exists(l.fake, "raw_out", "FIRC_GUARD"));
    firc_app_nf_leave(l.app);
    locked_app_down(&l);
    PASS();
}

TEST a_refused_local_mark_keep_costs_only_itself(void) {
    static const char *const *const want[] = {k_clamp_tunvless1, k_clamp_tunvless2};
    locked_app_t l;
    ASSERT(two_redirected_tunnels_up(&l));
    firc_fake_ipt_refuse_rules_containing(l.fake, "--restore-mark --nfmask 0x40ff0000");
    firc_fake_ipt_refuse_rules_containing(l.fake6, "--restore-mark --nfmask 0x40ff0000");
    uint64_t mark = journal_mark();
    ASSERT_EQ(FIRC_OK, firc_app_rebuild_netfilter_kind(l.app, NULL, true));
    ASSERT_EQ(FIRC_OK, firc_app_rebuild_netfilter_kind(l.app, NULL, false));
    ASSERT_STR_EQ("live", live_reason(&l, 1));
    ASSERT_STR_EQ("live", live_reason(&l, 2));
    ASSERT(firc_fake_ipt_chain_exists(l.fake, "nat", "FIRC_REDIR"));
    ASSERT(clamps_are(&l, l.fake, want, 2));
    ASSERT(clamps_are(&l, l.fake6, want, 2));
    ASSERT(local_keep_is(&l, l.fake, false));
    ASSERT(local_keep_is(&l, l.fake6, false));
    ASSERT_EQ_FMT((size_t)1,
                  journal_count_at(mark, FIRC_LOG_ERROR,
                                   "the kernel refused the local connection mark; the router's own resets leave by main"),
                  "%zu");
    ASSERT_FALSE(journal_says(mark, "is left out of netfilter"));
    ASSERT_FALSE(journal_says(mark, "the kernel refused the TCP MSS clamp"));
    mss_down(&l);
    PASS();
}

TEST a_local_mark_refused_in_both_families_costs_no_retry(void) {
    locked_app_t l;
    ASSERT(two_redirected_tunnels_up(&l));
    firc_fake_ipt_refuse_rules_containing(l.fake, "--restore-mark --nfmask 0x40ff0000");
    firc_fake_ipt_refuse_rules_containing(l.fake6, "--restore-mark --nfmask 0x40ff0000");
    ASSERT_EQ(FIRC_OK, firc_app_rebuild_netfilter_kind(l.app, NULL, true));
    size_t before = firc_fake_ipt_attempts(l.fake) + firc_fake_ipt_attempts(l.fake6);
    ASSERT_EQ(FIRC_OK, firc_app_rebuild_netfilter_kind(l.app, NULL, false));
    size_t spent = firc_fake_ipt_attempts(l.fake) + firc_fake_ipt_attempts(l.fake6) - before;
    ASSERT(local_keep_is(&l, l.fake, false));
    ASSERT(local_keep_is(&l, l.fake6, false));
    mss_down(&l);
    ASSERT_EQ_FMT((size_t)2, spent, "%zu");
    PASS();
}

typedef struct {
    firc_fake_ipt_t *fake;
    bool armed;
} again_once_t;

static void again_on_bare_mangle(void *ud) {
    again_once_t *a = ud;
    char *text = firc_fake_ipt_print(a->fake, "mangle");
    bool grouped = text != NULL && strstr(text, "FIRC_01010101") != NULL;
    free(text);
    if (a->armed || !grouped || firc_fake_ipt_chain_exists(a->fake, "mangle", "FIRC_MSS") ||
        firc_fake_ipt_chain_exists(a->fake, "mangle", "FIRC_LOCAL")) {
        return;
    }
    a->armed = true;
    firc_fake_ipt_fail_next_write(a->fake, FIRC_ERR_AGAIN);
}

TEST a_retryable_error_putting_a_piece_back_is_not_a_refusal(void) {
    locked_app_t l;
    ASSERT(two_redirected_tunnels_up(&l));
    ASSERT_EQ(FIRC_OK, firc_app_rebuild_netfilter_kind(l.app, NULL, true));
    ASSERT(local_keep_is(&l, l.fake, true));
    again_once_t a = {.fake = l.fake};
    firc_fake_ipt_on_write(l.fake, again_on_bare_mangle, &a);
    firc_app_nf_enter(l.app);
    firc_fake_ipt_reset(l.fake);
    firc_app_nf_leave(l.app);
    firc_fake_ipt_refuse_rules_containing(l.fake, "-j TCPMSS");
    uint64_t mark = journal_mark();
    firc_err_t first = firc_app_rebuild_netfilter_kind(l.app, NULL, true);
    firc_fake_ipt_on_write(l.fake, NULL, NULL);
    ASSERT_EQ(FIRC_OK, firc_app_rebuild_netfilter_kind(l.app, NULL, false));
    ASSERT(a.armed);
    ASSERT(first != FIRC_OK);
    ASSERT(local_keep_is(&l, l.fake, true));
    ASSERT(local_keep_is(&l, l.fake6, true));
    ASSERT(no_clamp(&l, l.fake));
    ASSERT_FALSE(journal_says(mark, "the kernel refused the local connection mark"));
    ASSERT_EQ_FMT((size_t)1,
                  journal_count_at(mark, FIRC_LOG_ERROR,
                                   "the kernel refused the TCP MSS clamp; TCP into tunvless keeps the client's MSS"),
                  "%zu");
    mss_down(&l);
    PASS();
}

/* Catches: a refused clamp sent to the group search when no REDIR was staged, leaving groups out. */
TEST a_refused_clamp_without_redir_leaves_no_group_out(void) {
    locked_app_t l;
    ASSERT(mss_up(&l));
    ASSERT_EQ(FIRC_OK, firc_app_add_group(l.app, tunnel_group(1, "a.example", "tunvless1")));
    ASSERT_EQ(FIRC_OK, firc_app_add_group(l.app, tunnel_group(2, "b.example", "tunvless2")));
    firc_fake_ipt_refuse_rules_containing(l.fake, "-j TCPMSS");
    firc_fake_ipt_refuse_rules_containing(l.fake6, "-j TCPMSS");
    uint64_t mark = journal_mark();
    ASSERT_EQ(FIRC_OK, firc_app_rebuild_netfilter_kind(l.app, NULL, true));
    ASSERT_STR_EQ("live", live_reason(&l, 1));
    ASSERT_STR_EQ("live", live_reason(&l, 2));
    ASSERT(no_clamp(&l, l.fake));
    ASSERT(no_clamp(&l, l.fake6));
    ASSERT_FALSE(journal_says(mark, "is left out of netfilter"));
    mss_down(&l);
    PASS();
}

/* Catches: a v6 refusal of the clamp also dropping the v4 clamp or REDIR. */
TEST a_refused_v6_clamp_keeps_the_v4_clamp_and_redir(void) {
    static const char *const *const want[] = {k_clamp_tunvless1, k_clamp_tunvless2};
    locked_app_t l;
    ASSERT(two_redirected_tunnels_up(&l));
    firc_fake_ipt_refuse_rules_containing(l.fake6, "-j TCPMSS");
    uint64_t mark = journal_mark();
    ASSERT_EQ(FIRC_OK, firc_app_rebuild_netfilter_kind(l.app, NULL, true));
    ASSERT_STR_EQ("live", live_reason(&l, 1));
    ASSERT_STR_EQ("live", live_reason(&l, 2));
    ASSERT(firc_fake_ipt_chain_exists(l.fake, "nat", "FIRC_REDIR"));
    ASSERT(clamps_are(&l, l.fake, want, 2));
    ASSERT(no_clamp(&l, l.fake6));
    ASSERT_EQ_FMT((size_t)1,
                  journal_count_at(mark, FIRC_LOG_ERROR,
                                   "the kernel refused the TCP MSS clamp; TCP into tunvless keeps the client's MSS"),
                  "%zu");
    ASSERT_FALSE(journal_says(mark, "the kernel refused the kernel TCP redirect"));
    mss_down(&l);
    PASS();
}

/* Catches: a ladder that drops MSS whenever anything is refused. */
TEST a_refused_redir_keeps_the_clamp(void) {
    static const char *const *const want[] = {k_clamp_tunvless1, k_clamp_tunvless2};
    locked_app_t l;
    ASSERT(two_redirected_tunnels_up(&l));
    firc_fake_ipt_refuse_rules_containing(l.fake, "-j REDIRECT");
    uint64_t mark = journal_mark();
    ASSERT_EQ(FIRC_OK, firc_app_rebuild_netfilter_kind(l.app, NULL, true));
    ASSERT_STR_EQ("live", live_reason(&l, 1));
    ASSERT_STR_EQ("live", live_reason(&l, 2));
    ASSERT_FALSE(firc_fake_ipt_chain_exists(l.fake, "nat", "FIRC_REDIR"));
    ASSERT(clamps_are(&l, l.fake, want, 2));
    ASSERT(clamps_are(&l, l.fake6, want, 2));
    ASSERT_FALSE(journal_says(mark, "the kernel refused the TCP MSS clamp"));
    mss_down(&l);
    PASS();
}

/* catches: one pass refusing the clamp and REDIR keeping either, or saying either twice. */
TEST a_refused_clamp_and_redir_in_one_pass_drop_both(void) {
    locked_app_t l;
    ASSERT(two_redirected_tunnels_up(&l));
    firc_fake_ipt_refuse_rules_containing(l.fake, "-j TCPMSS");
    firc_fake_ipt_refuse_also_containing(l.fake, "-j REDIRECT");
    firc_fake_ipt_refuse_rules_containing(l.fake6, "-j TCPMSS");
    uint64_t mark = journal_mark();
    ASSERT_EQ(FIRC_OK, firc_app_rebuild_netfilter_kind(l.app, NULL, true));
    ASSERT_EQ(FIRC_OK, firc_app_rebuild_netfilter_kind(l.app, NULL, false));
    ASSERT_STR_EQ("live", live_reason(&l, 1));
    ASSERT_STR_EQ("live", live_reason(&l, 2));
    ASSERT_FALSE(firc_fake_ipt_chain_exists(l.fake, "nat", "FIRC_REDIR"));
    ASSERT(no_clamp(&l, l.fake));
    ASSERT(no_clamp(&l, l.fake6));
    ASSERT_EQ_FMT((size_t)1,
                  journal_count_at(mark, FIRC_LOG_ERROR,
                                   "the kernel refused the TCP MSS clamp; TCP into tunvless keeps the client's MSS"),
                  "%zu");
    ASSERT_EQ_FMT((size_t)1,
                  journal_count_at(mark, FIRC_LOG_ERROR,
                                   "the kernel refused the kernel TCP redirect; TCP stays on the TUN"),
                  "%zu");
    ASSERT_FALSE(journal_says(mark, "is left out of netfilter"));
    mss_down(&l);
    PASS();
}

typedef struct {
    int calls;
    uint8_t dev;
    size_t n;
    firc_nf_prefix_t p[8];
    int sent;
} close_rec_t;

static int rec_close(uint8_t dev, const firc_nf_prefix_t *p, size_t n, void *ud) {
    close_rec_t *r = ud;
    r->calls++;
    r->dev = dev;
    r->n = n;
    for (size_t i = 0; i < n && i < 8; i++) { r->p[i] = p[i]; }
    return r->sent;
}

static bool closed(const close_rec_t *r, uint8_t a, uint8_t b, uint8_t c, uint8_t d, uint8_t cidr) {
    const uint8_t want[4] = {a, b, c, d};
    for (size_t i = 0; i < r->n && i < 8; i++) {
        if (r->p[i].family == 4 && r->p[i].cidr == cidr && memcmp(r->p[i].addr, want, 4) == 0) { return true; }
    }
    return false;
}

static bool closed6(const close_rec_t *r, const char *addr, uint8_t cidr) {
    uint8_t want[16];
    if (inet_pton(AF_INET6, addr, want) != 1) { return false; }
    for (size_t i = 0; i < r->n && i < 8; i++) {
        if (r->p[i].family == 6 && r->p[i].cidr == cidr && memcmp(r->p[i].addr, want, 16) == 0) { return true; }
    }
    return false;
}

static close_rec_t close_seen(locked_app_t *l, const close_rec_t *rec) {
    firc_app_nf_enter(l->app);
    close_rec_t r = *rec;
    firc_app_nf_leave(l->app);
    return r;
}

static void attach_close(locked_app_t *l, close_rec_t *rec) {
    memset(rec, 0, sizeof(*rec));
    firc_app_ktcp_sink_t sink = {.pushed = NULL, .close = rec_close, .ud = rec};
    firc_app_set_ktcp_sink(l->app, &sink);
    uint16_t ports[FIRC_KTCP_DEVICES] = {0};
    ports[3] = 3603;
    set_ports(l->app, ports);
}

static firc_group_t *tunnel_subnet_group(uint8_t tag, const char *iface, const char *const *subnets, size_t n) {
    firc_group_t *g = tunnel_group(tag, "a.example", iface);
    for (size_t i = 0; i < n; i++) { firc_group_add_rule(g, edit_rule(FIRC_RULE_SUBNET, subnets[i])); }
    return g;
}

static bool closing_up(locked_app_t *l, close_rec_t *rec, const char *iface, const char *const *subnets, size_t n) {
    if (!locked_app_up(l)) { return false; }
    fake_rtnl_set_link_flags(l->kernel, 0x1 | 0x10);
    firc_app_set_running(l->app, true);
    attach_close(l, rec);
    firc_ip_t fake = {{0}, 0};
    return firc_app_add_group(l->app, tunnel_subnet_group(1, iface, subnets, n)) == FIRC_OK && first_pass_done(l) &&
           issue_unwritten(l, "a.example", 1, &fake);
}

static const char *const k_closed_subnet[] = {"10.81.0.0/24"};

TEST removing_a_tunnel_group_closes_its_chunks_and_subnets(void) {
    locked_app_t l;
    close_rec_t rec;
    ASSERT(closing_up(&l, &rec, "tunvless3", k_closed_subnet, 1));
    firc_app_nf_enter(l.app);
    firc_ruleset_t *rs = firc_app_find_group_by_id(l.app, tag_id(1));
    firc_group_add_rule(firc_ruleset_group_mut(rs), edit_rule(FIRC_RULE_SUBNET6, "2001:db8:81::/48"));
    ASSERT_EQ(FIRC_OK, firc_app_sync_group(l.app, rs));
    firc_app_nf_leave(l.app);
    firc_app_nf_enter(l.app);
    uint64_t started = firc_app_nf_passes_for_test(l.app);
    ASSERT(firc_app_remove_group_by_id(l.app, tag_id(1)));
    int early = rec.calls;
    firc_app_nf_leave(l.app);
    ASSERT_EQ_FMTm("nothing before the pass", 0, early, "%d");
    ASSERT(wait_written_after(&l, started));
    close_rec_t r = close_seen(&l, &rec);
    ASSERT_EQ_FMT(1, r.calls, "%d");
    ASSERT_EQ(3, r.dev);
    ASSERT_EQ_FMT((size_t)4, r.n, "%zu");
    ASSERTm("its chunk", closed(&r, 198, 18, 0, 0, 24));
    ASSERTm("its subnet rule's prefix", closed(&r, 10, 81, 0, 0, 24));
    ASSERTm("its IPv6 chunk", closed6(&r, "fd37::", 64));
    ASSERTm("its subnet6 rule's prefix", closed6(&r, "2001:db8:81::", 48));
    locked_app_down(&l);
    PASS();
}

TEST a_narrowed_selector_closes_chunks_and_subnets(void) {
    locked_app_t l;
    close_rec_t rec;
    ASSERT(locked_app_up(&l));
    fake_rtnl_set_link_flags(l.kernel, 0x1 | 0x10);
    g_stub_mark = 0;
    g_kids_host = false;
    firc_app_set_device_lookup(l.app, stub_mark, stub_hosts, stub_policy_hosts, NULL, NULL);
    firc_app_set_running(l.app, true);
    attach_close(&l, &rec);
    char kids[] = "policy:Kids";
    char *deny[] = {kids};
    firc_group_t *g = selector_group(1, NULL, 0, deny, 1);
    free(g->iface);
    g->iface = strdup("tunvless3");
    firc_group_add_rule(g, edit_rule(FIRC_RULE_SUBNET, "10.1.0.0/16"));
    ASSERT_EQ(FIRC_OK, firc_app_add_group(l.app, g));
    ASSERT(first_pass_done(&l));
    firc_ip_t fake = {{0}, 0};
    ASSERT(issue_unwritten(&l, "a.example", 1, &fake));
    plant_group_flows(&l, 1);

    g_kids_host = true;
    uint64_t started = firc_app_nf_passes_for_test(l.app);
    firc_app_devices_changed(l.app);
    ASSERT(wait_written_after(&l, started));
    ASSERTm("fixture: the subnet flow to a real address was flushed", fake_ct_deleted(l.ctk, k_subnet_dst, 4));
    close_rec_t r = close_seen(&l, &rec);
    ASSERT_EQ_FMT(1, r.calls, "%d");
    ASSERT_EQ(3, r.dev);
    ASSERT_EQ_FMT((size_t)3, r.n, "%zu");
    ASSERTm("its chunk", closed(&r, 198, 18, 0, 0, 24));
    ASSERTm("its IPv6 chunk", closed6(&r, "fd37::", 64));
    ASSERTm("the subnet flow's prefix", closed(&r, 10, 1, 0, 0, 16));
    g_kids_host = false;
    locked_app_down(&l);
    PASS();
}

TEST a_narrowing_edit_closes_each_prefix_once(void) {
    locked_app_t l;
    close_rec_t rec;
    ASSERT(locked_app_up(&l));
    fake_rtnl_set_link_flags(l.kernel, 0x1 | 0x10);
    firc_app_set_running(l.app, true);
    attach_close(&l, &rec);
    char *two[] = {k_dev_a, k_dev_b}, *one[] = {k_dev_a};
    firc_group_t *wide = selector_group(1, two, 2, NULL, 0), *narrow = selector_group(1, one, 1, NULL, 0);
    firc_group_t *both[] = {wide, narrow};
    for (size_t i = 0; i < 2; i++) {
        free(both[i]->iface);
        both[i]->iface = strdup("tunvless3");
        firc_group_add_rule(both[i], edit_rule(FIRC_RULE_SUBNET, "10.1.0.0/16"));
    }
    ASSERT_EQ(FIRC_OK, firc_app_add_group(l.app, wide));
    ASSERT(first_pass_done(&l));
    firc_ip_t fake = {{0}, 0};
    ASSERT(issue_unwritten(&l, "a.example", 1, &fake));
    uint64_t started = firc_app_nf_passes_for_test(l.app);
    ASSERT_EQ(FIRC_OK, firc_app_update_group(l.app, tag_id(1), narrow));
    ASSERT(wait_written_after(&l, started));
    close_rec_t r = close_seen(&l, &rec);
    ASSERT_EQ_FMT(1, r.calls, "%d");
    ASSERT_EQ_FMT((size_t)3, r.n, "%zu");
    ASSERT(closed(&r, 198, 18, 0, 0, 24));
    ASSERT(closed6(&r, "fd37::", 64));
    ASSERT(closed(&r, 10, 1, 0, 0, 16));
    locked_app_down(&l);
    PASS();
}

/* Catches: a lost prefix not closed, or the whole group's prefixes closed for one lost subnet, by a PUT or a rules edit. */
TEST a_lost_subnet_prefix_is_closed(void) {
    static const char *const both[] = {"10.1.0.0/16", "10.2.0.0/16"};
    static const char *const keep[] = {"10.2.0.0/16"};
    for (int by_rules = 0; by_rules < 2; by_rules++) {
        locked_app_t l;
        close_rec_t rec;
        ASSERT(closing_up(&l, &rec, "tunvless3", both, 2));
        plant_flow(&l, 1, k_gone_dst, k_gone_dst);
        uint64_t started = firc_app_nf_passes_for_test(l.app);
        if (by_rules) {
            firc_app_nf_enter(l.app);
            firc_ruleset_t *rs = firc_app_find_group_by_id(l.app, tag_id(1));
            firc_group_t *live = firc_ruleset_group_mut(rs);
            for (size_t i = 0; i < live->n_rules; i++) { firc_rule_free(live->rules[i]); }
            free(live->rules);
            live->rules = NULL;
            live->n_rules = 0;
            firc_group_add_rule(live, edit_rule(FIRC_RULE_DOMAIN, "a.example"));
            firc_group_add_rule(live, edit_rule(FIRC_RULE_SUBNET, keep[0]));
            ASSERT_EQ(FIRC_OK, firc_app_sync_group(l.app, rs));
            firc_app_nf_leave(l.app);
        } else {
            ASSERT_EQ(FIRC_OK, firc_app_update_group(l.app, tag_id(1), tunnel_subnet_group(1, "tunvless3", keep, 1)));
        }
        ASSERT(wait_written_after(&l, started));
        ASSERTm("fixture: the sweep took the lost prefix's flow", fake_ct_deleted(l.ctk, k_gone_dst, 4));
        close_rec_t r = close_seen(&l, &rec);
        ASSERT_EQ_FMT(1, r.calls, "%d");
        ASSERT_EQ(3, r.dev);
        ASSERT_EQ_FMT((size_t)1, r.n, "%zu");
        ASSERTm("the lost prefix", closed(&r, 10, 1, 0, 0, 16));
        locked_app_down(&l);
    }
    PASS();
}

static const uint8_t k_anywhere[4] = {203, 0, 113, 9}, k_datagrams[4] = {203, 0, 113, 10}, k_neighbour[4] = {203, 0, 113, 11};
static const uint8_t k_v6_src[16] = {0xfd, 0x10, [15] = 2}, k_v6_anywhere[16] = {0x20, 0x01, 0x0d, 0xb8, [15] = 9};

static firc_group_t *dscp_group(const char *const *values, size_t n) {
    firc_group_t *g = tunnel_group(1, "a.example", "tunvless3");
    for (size_t i = 0; i < n; i++) { firc_group_add_rule(g, edit_rule(FIRC_RULE_DSCP, values[i])); }
    return g;
}

static bool dscp_up(locked_app_t *l, close_rec_t *rec, const char *const *values, size_t n) {
    if (!closing_up(l, rec, "tunvless3", NULL, 0)) { return false; }
    uint64_t started = firc_app_nf_passes_for_test(l->app);
    if (firc_app_update_group(l->app, tag_id(1), dscp_group(values, n)) != FIRC_OK || !wait_written_after(l, started)) {
        return false;
    }
    plant_flow(l, 1, k_anywhere, k_anywhere);
    fake_ct_last_goes_to(l->ctk, IPPROTO_TCP, 443);
    fake_ct_last_state(l->ctk, 0xe, 3);
    fake_ct_add(l->ctk, AF_INET6, k_v6_src, k_v6_anywhere, k_v6_anywhere, field_of(l, 1) | FIRC_MARK_HANDLED);
    fake_ct_last_goes_to(l->ctk, IPPROTO_TCP, 443);
    fake_ct_last_state(l->ctk, 0xe, 3);
    plant_flow(l, 1, k_datagrams, k_datagrams);
    fake_ct_last_goes_to(l->ctk, IPPROTO_UDP, 443);
    fake_ct_last_state(l->ctk, 0xe, 0);
    fake_ct_add(l->ctk, AF_INET, k_flow_src, k_neighbour, k_neighbour, firc_mark_group_value(200) | FIRC_MARK_HANDLED);
    fake_ct_last_goes_to(l->ctk, IPPROTO_TCP, 443);
    fake_ct_last_state(l->ctk, 0xe, 3);
    return true;
}

static bool closed_its_own(locked_app_t *l, const close_rec_t *rec) {
    close_rec_t r = close_seen(l, rec);
    return r.calls == 1 && r.dev == 3 && r.n == 2 && closed(&r, 203, 0, 113, 9, 32) && closed6(&r, "2001:db8::9", 128);
}

TEST a_dscp_rule_gone_or_changed_ends_every_connection_of_its_group(void) {
    static const char *const both[] = {"8", "46"}, *const one[] = {"46"}, *const other[] = {"46", "10"};
    for (int how = 0; how < 5; how++) {
        locked_app_t l;
        close_rec_t rec;
        ASSERT(dscp_up(&l, &rec, both, 2));
        uint64_t started = firc_app_nf_passes_for_test(l.app);
        if (how == 0) {
            ASSERT_EQ(FIRC_OK, firc_app_update_group(l.app, tag_id(1), dscp_group(one, 1)));
        } else if (how == 1) {
            ASSERT_EQ(FIRC_OK, firc_app_update_group(l.app, tag_id(1), dscp_group(other, 2)));
        } else if (how == 2) {
            firc_app_nf_enter(l.app);
            firc_ruleset_t *rs = firc_app_find_group_by_id(l.app, tag_id(1));
            firc_group_t *g = firc_ruleset_group_mut(rs);
            for (size_t i = 1; i < g->n_rules; i++) { g->rules[i]->enable = false; }
            ASSERT_EQ(FIRC_OK, firc_app_sync_group(l.app, rs));
            firc_app_nf_leave(l.app);
        } else if (how == 3) {
            firc_group_t **all = malloc(sizeof(*all));
            all[0] = dscp_group(one, 1);
            ASSERT_EQ(FIRC_OK, firc_app_replace_groups(l.app, all, 1));
        } else {
            ASSERT(firc_app_remove_group_by_id(l.app, tag_id(1)));
        }
        ASSERT(wait_written_after(&l, started));
        ASSERT(fake_ct_deleted(l.ctk, k_anywhere, 4));
        ASSERT(closed_its_own(&l, &rec));
        locked_app_down(&l);
    }
    PASS();
}

TEST a_dscp_group_whose_connections_cannot_be_read_closes_the_whole_tunnel(void) {
    static const char *const one[] = {"46"};
    locked_app_t l;
    close_rec_t rec;
    ASSERT(dscp_up(&l, &rec, one, 1));
    fake_ct_fail_dump_of(l.ctk, AF_INET6, EPERM);
    uint64_t started = firc_app_nf_passes_for_test(l.app);
    ASSERT(firc_app_remove_group_by_id(l.app, tag_id(1)));
    ASSERT(wait_written_after(&l, started));
    close_rec_t r = close_seen(&l, &rec);
    ASSERT_EQ_FMT(1, r.calls, "%d");
    ASSERT_EQ_FMT((size_t)2, r.n, "%zu");
    ASSERT(closed(&r, 0, 0, 0, 0, 0));
    ASSERT(closed6(&r, "::", 0));
    locked_app_down(&l);
    PASS();
}

TEST a_new_dscp_rule_ends_nothing(void) {
    static const char *const one[] = {"46"}, *const both[] = {"8", "46"};
    locked_app_t l;
    close_rec_t rec;
    ASSERT(dscp_up(&l, &rec, one, 1));
    uint64_t started = firc_app_nf_passes_for_test(l.app);
    ASSERT_EQ(FIRC_OK, firc_app_update_group(l.app, tag_id(1), dscp_group(both, 2)));
    ASSERT(wait_written_after(&l, started));
    ASSERT_FALSE(fake_ct_deleted(l.ctk, k_anywhere, 4));
    ASSERT_EQ_FMT(0, close_seen(&l, &rec).calls, "%d");
    locked_app_down(&l);
    PASS();
}

/* Catches: a close sent for a group removed and put back, or saved unchanged, before the pass. */
TEST a_group_routed_again_the_same_way_closes_nothing(void) {
    locked_app_t l;
    close_rec_t rec;
    ASSERT(closing_up(&l, &rec, "tunvless3", k_closed_subnet, 1));
    firc_app_nf_enter(l.app);
    uint64_t started = firc_app_nf_passes_for_test(l.app);
    ASSERT(firc_app_remove_group_by_id(l.app, tag_id(1)));
    ASSERT_EQ(FIRC_OK, firc_app_add_group(l.app, tunnel_subnet_group(1, "tunvless3", k_closed_subnet, 1)));
    firc_app_nf_leave(l.app);
    ASSERT(wait_written_after(&l, started));
    started = firc_app_nf_passes_for_test(l.app);
    ASSERT_EQ(FIRC_OK, firc_app_update_group(l.app, tag_id(1), tunnel_subnet_group(1, "tunvless3", k_closed_subnet, 1)));
    ASSERT(wait_written_after(&l, started));
    ASSERTm("fixture: routed", group_routed(&l, 1));
    ASSERT_EQ_FMT(0, close_seen(&l, &rec).calls, "%d");
    locked_app_down(&l);
    PASS();
}

/* Catches: the stop's own payment of the queued flushes sending close into a tunnel runner already stopped. */
TEST the_stop_closes_nothing(void) {
    locked_app_t l;
    close_rec_t rec;
    ASSERT(closing_up(&l, &rec, "tunvless3", k_closed_subnet, 1));
    const uint8_t sub[4] = {10, 81, 0, 9};
    plant_flow(&l, 1, sub, sub);
    firc_fake_ipt_refuse_rules_containing(l.fake, "FIRC_DNAT");
    size_t calls = firc_fake_ipt_attempts(l.fake);
    ASSERT(firc_app_remove_group_by_id(l.app, tag_id(1)));
    ASSERTm("fixture: a pass tried and was refused", a_restore_was_tried(&l, calls));
    ASSERT_FALSEm("fixture: the flush is still queued", fake_ct_deleted(l.ctk, sub, 4));
    firc_app_destroy(l.app);
    l.app = NULL;
    ASSERTm("fixture: the stop paid the flush", fake_ct_deleted(l.ctk, sub, 4));
    ASSERT_EQ_FMT(0, rec.calls, "%d");
    locked_app_down_rest(&l);
    PASS();
}

static bool removed_with_close_sent(locked_app_t *l, close_rec_t *rec, const uint8_t *sub, int sent) {
    if (!closing_up(l, rec, "tunvless3", k_closed_subnet, 1)) { return false; }
    firc_app_nf_enter(l->app);
    rec->sent = sent;
    firc_app_nf_leave(l->app);
    plant_flow(l, 1, sub, sub);
    uint64_t started = firc_app_nf_passes_for_test(l->app);
    return firc_app_remove_group_by_id(l->app, tag_id(1)) && wait_written_after(l, started) &&
           close_seen(l, rec).calls == 1;
}

/* Catches: a withdrawn tunnel group's flows flushed before tunvless acks its close (its RST then leaves un-NATed), or an ack from another device paying it. */
TEST a_withdrawn_tunnel_groups_flush_waits_for_the_close_ack(void) {
    locked_app_t l;
    close_rec_t rec;
    const uint8_t sub[4] = {10, 81, 0, 9};
    g_now_ms = 5000;
    g_app_mono = test_clock;
    ASSERT(removed_with_close_sent(&l, &rec, sub, 1));
    ASSERT_FALSEm("no flush before the ack", fake_ct_deleted(l.ctk, sub, 4));
    firc_app_ktcp_closed(l.app, 4);
    ASSERT_FALSEm("another device's ack", fake_ct_deleted(l.ctk, sub, 4));
    firc_app_ktcp_closed(l.app, 3);
    ASSERTm("paid on the ack", fake_ct_deleted(l.ctk, sub, 4));
    locked_app_down(&l);
    PASS();
}

/* Catches: an unanswered close holding the flush for ever, or paying it before its second is up. */
TEST an_unanswered_close_pays_the_flush_after_a_second(void) {
    locked_app_t l;
    close_rec_t rec;
    const uint8_t sub[4] = {10, 81, 0, 9};
    g_now_ms = 5000;
    g_app_mono = test_clock;
    ASSERT(removed_with_close_sent(&l, &rec, sub, 1));
    g_now_ms += 999;
    firc_app_ktcp_due_for_test(l.app);
    ASSERT_FALSEm("999 ms", fake_ct_deleted(l.ctk, sub, 4));
    g_now_ms += 1;
    firc_app_ktcp_due_for_test(l.app);
    ASSERTm("1000 ms", fake_ct_deleted(l.ctk, sub, 4));
    firc_app_ktcp_closed(l.app, 3);
    locked_app_down(&l);
    PASS();
}

/* Catches: a flush that waits for an ack no child will send because none took the close. */
TEST a_tunnel_group_with_no_live_child_is_flushed_at_once(void) {
    locked_app_t l;
    close_rec_t rec;
    const uint8_t sub[4] = {10, 81, 0, 9};
    ASSERT(removed_with_close_sent(&l, &rec, sub, 0));
    ASSERT(fake_ct_deleted(l.ctk, sub, 4));
    locked_app_down(&l);
    PASS();
}

/* Catches: the stop waiting for a close ack, or leaving the waiting flush unpaid. */
TEST the_stop_pays_a_flush_waiting_for_its_ack(void) {
    locked_app_t l;
    close_rec_t rec;
    const uint8_t sub[4] = {10, 81, 0, 9};
    g_now_ms = 5000;
    g_app_mono = test_clock;
    ASSERT(removed_with_close_sent(&l, &rec, sub, 1));
    ASSERT_FALSEm("fixture: waiting", fake_ct_deleted(l.ctk, sub, 4));
    firc_app_destroy(l.app);
    l.app = NULL;
    ASSERT(fake_ct_deleted(l.ctk, sub, 4));
    locked_app_down_rest(&l);
    PASS();
}

static const char *const k_second_subnet[] = {"10.82.0.0/24"};
static const uint8_t k_sub_one[4] = {10, 81, 0, 9}, k_sub_two[4] = {10, 82, 0, 9};

static bool two_tunnel_groups_up(locked_app_t *l, close_rec_t *rec) {
    if (!closing_up(l, rec, "tunvless3", k_closed_subnet, 1)) { return false; }
    uint64_t started = firc_app_nf_passes_for_test(l->app);
    if (firc_app_add_group(l->app, tunnel_subnet_group(2, "tunvless3", k_second_subnet, 1)) != FIRC_OK ||
        !wait_written_after(l, started)) {
        return false;
    }
    firc_app_nf_enter(l->app);
    rec->sent = 1;
    firc_app_nf_leave(l->app);
    plant_flow(l, 1, k_sub_one, k_sub_one);
    plant_flow(l, 2, k_sub_two, k_sub_two);
    return true;
}

static bool remove_in_a_pass(locked_app_t *l, uint8_t tag) {
    uint64_t started = firc_app_nf_passes_for_test(l->app);
    return firc_app_remove_group_by_id(l->app, tag_id(tag)) && wait_written_after(l, started);
}

/* Catches: two withdrawals on one tunnel in one pass paid by one ack, or the second held to its deadline. */
TEST two_withdrawals_on_one_tunnel_are_paid_on_their_own_acks(void) {
    locked_app_t l;
    close_rec_t rec;
    g_now_ms = 5000;
    g_app_mono = test_clock;
    ASSERT(two_tunnel_groups_up(&l, &rec));
    uint64_t started = firc_app_nf_passes_for_test(l.app);
    firc_app_nf_enter(l.app);
    ASSERT(firc_app_remove_group_by_id(l.app, tag_id(1)));
    ASSERT(firc_app_remove_group_by_id(l.app, tag_id(2)));
    firc_app_nf_leave(l.app);
    ASSERT(wait_written_after(&l, started));
    ASSERT_EQ_FMT(2, close_seen(&l, &rec).calls, "%d");
    ASSERT_FALSE(fake_ct_deleted(l.ctk, k_sub_one, 4) || fake_ct_deleted(l.ctk, k_sub_two, 4));
    firc_app_ktcp_closed(l.app, 3);
    ASSERTm("the first ack pays the first", fake_ct_deleted(l.ctk, k_sub_one, 4));
    ASSERT_FALSEm("  and only the first", fake_ct_deleted(l.ctk, k_sub_two, 4));
    firc_app_ktcp_closed(l.app, 3);
    ASSERTm("the second ack pays the second, no deadline", fake_ct_deleted(l.ctk, k_sub_two, 4));
    locked_app_down(&l);
    PASS();
}

/* Catches: an ack arriving after its wait was paid by the deadline paying a newer wait before its own close. */
TEST a_late_ack_pays_no_newer_wait(void) {
    locked_app_t l;
    close_rec_t rec;
    g_now_ms = 5000;
    g_app_mono = test_clock;
    ASSERT(two_tunnel_groups_up(&l, &rec));
    ASSERT(remove_in_a_pass(&l, 1));
    g_now_ms += 1000;
    firc_app_ktcp_due_for_test(l.app);
    ASSERTm("fixture: the deadline paid the first", fake_ct_deleted(l.ctk, k_sub_one, 4));
    ASSERT(remove_in_a_pass(&l, 2));
    firc_app_ktcp_closed(l.app, 3);
    ASSERT_FALSEm("the first's late ack", fake_ct_deleted(l.ctk, k_sub_two, 4));
    firc_app_ktcp_closed(l.app, 3);
    ASSERTm("its own ack", fake_ct_deleted(l.ctk, k_sub_two, 4));
    locked_app_down(&l);
    PASS();
}

/* Catches: acks owed by a child that has since restarted swallowing the new child's acks. */
TEST a_restarted_child_owes_no_acks(void) {
    locked_app_t l;
    close_rec_t rec;
    g_now_ms = 5000;
    g_app_mono = test_clock;
    ASSERT(two_tunnel_groups_up(&l, &rec));
    ASSERT(remove_in_a_pass(&l, 1));
    g_now_ms += 1000;
    firc_app_ktcp_due_for_test(l.app);
    firc_app_ktcp_ready(l.app, 3);
    ASSERT(remove_in_a_pass(&l, 2));
    firc_app_ktcp_closed(l.app, 3);
    ASSERT(fake_ct_deleted(l.ctk, k_sub_two, 4));
    locked_app_down(&l);
    PASS();
}

static size_t store_n_after(field_store_t *s, size_t want) {
    for (int i = 0; i < 50 && field_store_n(s) != want; i++) { sleep_ms(10); }
    return field_store_n(s);
}

static bool closing_up_watched(locked_app_t *l, close_rec_t *rec, field_store_t *store, const char *const *subnets,
                               size_t n) {
    if (!locked_app_up(l)) { return false; }
    firc_rtnl_watch_mark_fields(l->rtnl, field_store_cb, store);
    fake_rtnl_set_link_flags(l->kernel, 0x1 | 0x10);
    firc_app_set_running(l->app, true);
    attach_close(l, rec);
    firc_ip_t fake = {{0}, 0};
    return firc_app_add_group(l->app, tunnel_subnet_group(1, "tunvless3", subnets, n)) == FIRC_OK &&
           first_pass_done(l) && issue_unwritten(l, "a.example", 1, &fake);
}

static bool watched_removal(locked_app_t *l, close_rec_t *rec, field_store_t *store) {
    if (!closing_up_watched(l, rec, store, k_closed_subnet, 1)) { return false; }
    firc_app_nf_enter(l->app);
    rec->sent = 1;
    firc_app_nf_leave(l->app);
    if (store_n_after(store, 1) != 1) { return false; }
    plant_flow(l, 1, k_sub_one, k_sub_one);
    return remove_in_a_pass(l, 1);
}

/* Catches: a withdrawn tunnel group's mark field freed while its flush still waits, so another group can take it first. */
TEST a_withdrawn_tunnel_groups_field_is_held_until_its_flush(void) {
    locked_app_t l;
    close_rec_t rec;
    field_store_t store = {.mu = PTHREAD_MUTEX_INITIALIZER};
    g_now_ms = 5000;
    g_app_mono = test_clock;
    ASSERT(watched_removal(&l, &rec, &store));
    sleep_ms(50);
    ASSERT_EQ_FMTm("held while waiting", (size_t)1, field_store_n(&store), "%zu");
    firc_app_ktcp_closed(l.app, 3);
    ASSERT_EQ_FMTm("freed with the flush", (size_t)0, store_n_after(&store, 0), "%zu");
    firc_rtnl_watch_mark_fields(l.rtnl, NULL, NULL);
    locked_app_down(&l);
    PASS();
}

/* Catches: a waiting flush paid after its group came back the same way, resetting the group's new flows. */
TEST a_group_routed_back_the_same_way_keeps_its_new_flows(void) {
    locked_app_t l;
    close_rec_t rec;
    field_store_t store = {.mu = PTHREAD_MUTEX_INITIALIZER};
    g_now_ms = 5000;
    g_app_mono = test_clock;
    ASSERT(watched_removal(&l, &rec, &store));
    uint64_t started = firc_app_nf_passes_for_test(l.app);
    ASSERT_EQ(FIRC_OK, firc_app_add_group(l.app, tunnel_subnet_group(1, "tunvless3", k_closed_subnet, 1)));
    ASSERT(wait_written_after(&l, started));
    ASSERTm("fixture: routed again", group_routed(&l, 1));
    firc_app_ktcp_closed(l.app, 3);
    ASSERT_FALSEm("its flows kept", fake_ct_deleted(l.ctk, k_sub_one, 4));
    sleep_ms(50);
    ASSERT_EQ_FMTm("its field kept", (size_t)1, field_store_n(&store), "%zu");
    firc_rtnl_watch_mark_fields(l.rtnl, NULL, NULL);
    locked_app_down(&l);
    PASS();
}

/* Catches: a wait whose deadline passed while its timer could not be armed left unpaid until the stop. */
TEST a_due_wait_is_paid_by_the_next_pass(void) {
    locked_app_t l;
    close_rec_t rec;
    g_now_ms = 5000;
    g_app_mono = test_clock;
    ASSERT(removed_with_close_sent(&l, &rec, k_sub_one, 1));
    g_now_ms += 1000;
    uint64_t started = firc_app_nf_passes_for_test(l.app);
    ASSERT_EQ(FIRC_OK, firc_app_force_commit_iptables(l.app));
    ASSERT(wait_written_after(&l, started));
    ASSERT(fake_ct_deleted(l.ctk, k_sub_one, 4));
    locked_app_down(&l);
    PASS();
}

static const char *const k_two_subnets[] = {"10.81.0.0/24", "10.83.0.0/24"};

/* Catches: a removal paid at once forgetting a field an older wait of the same group still flushes, or nobody forgetting it after. */
TEST a_field_waits_for_the_groups_older_flush(void) {
    locked_app_t l;
    close_rec_t rec;
    field_store_t store = {.mu = PTHREAD_MUTEX_INITIALIZER};
    g_now_ms = 5000;
    g_app_mono = test_clock;
    ASSERT(closing_up_watched(&l, &rec, &store, k_two_subnets, 2));
    ASSERT_EQ_FMT((size_t)1, store_n_after(&store, 1), "%zu");
    firc_app_nf_enter(l.app);
    rec.sent = 1;
    firc_app_nf_leave(l.app);
    uint64_t started = firc_app_nf_passes_for_test(l.app);
    ASSERT_EQ(FIRC_OK, firc_app_update_group(l.app, tag_id(1), tunnel_subnet_group(1, "tunvless3", k_closed_subnet, 1)));
    ASSERT(wait_written_after(&l, started));
    ASSERT_EQ_FMTm("fixture: the lost prefix was closed", 1, close_seen(&l, &rec).calls, "%d");
    firc_app_nf_enter(l.app);
    rec.sent = 0;
    firc_app_nf_leave(l.app);
    ASSERT(remove_in_a_pass(&l, 1));
    sleep_ms(50);
    ASSERT_EQ_FMTm("held while the older flush waits", (size_t)1, field_store_n(&store), "%zu");
    firc_app_ktcp_closed(l.app, 3);
    ASSERT_EQ_FMTm("freed when it is paid", (size_t)0, store_n_after(&store, 0), "%zu");
    firc_rtnl_watch_mark_fields(l.rtnl, NULL, NULL);
    locked_app_down(&l);
    PASS();
}

/* Catches: the KEEP recheck applied to a narrowing, whose group always looks routed the same way, so its flush is skipped. */
TEST a_narrowed_tunnel_groups_flush_is_paid_on_its_ack(void) {
    locked_app_t l;
    close_rec_t rec;
    g_now_ms = 5000;
    g_app_mono = test_clock;
    ASSERT(locked_app_up(&l));
    fake_rtnl_set_link_flags(l.kernel, 0x1 | 0x10);
    g_stub_mark = 0;
    g_kids_host = false;
    firc_app_set_device_lookup(l.app, stub_mark, stub_hosts, stub_policy_hosts, NULL, NULL);
    firc_app_set_running(l.app, true);
    attach_close(&l, &rec);
    rec.sent = 1;
    char kids[] = "policy:Kids";
    char *deny[] = {kids};
    firc_group_t *g = selector_group(1, NULL, 0, deny, 1);
    free(g->iface);
    g->iface = strdup("tunvless3");
    firc_group_add_rule(g, edit_rule(FIRC_RULE_SUBNET, "10.1.0.0/16"));
    ASSERT_EQ(FIRC_OK, firc_app_add_group(l.app, g));
    ASSERT(first_pass_done(&l));
    firc_ip_t fake = {{0}, 0};
    ASSERT(issue_unwritten(&l, "a.example", 1, &fake));
    plant_group_flows(&l, 1);
    g_kids_host = true;
    uint64_t started = firc_app_nf_passes_for_test(l.app);
    firc_app_devices_changed(l.app);
    ASSERT(wait_written_after(&l, started));
    ASSERT_EQ_FMTm("fixture: the narrowing sent its close", 1, close_seen(&l, &rec).calls, "%d");
    ASSERT_FALSEm("not before the ack", fake_ct_deleted(l.ctk, k_subnet_dst, 4));
    firc_app_ktcp_closed(l.app, 3);
    ASSERTm("paid on the ack", fake_ct_deleted(l.ctk, k_subnet_dst, 4));
    g_kids_host = false;
    locked_app_down(&l);
    PASS();
}

/* Catches: the KEEP recheck without the interface compare, so a group moved to another tunnel keeps flows routed by the old one. */
TEST a_group_back_on_another_interface_still_pays(void) {
    locked_app_t l;
    close_rec_t rec;
    field_store_t store = {.mu = PTHREAD_MUTEX_INITIALIZER};
    g_now_ms = 5000;
    g_app_mono = test_clock;
    ASSERT(closing_up_watched(&l, &rec, &store, k_closed_subnet, 1));
    firc_app_nf_enter(l.app);
    rec.sent = 1;
    firc_app_nf_leave(l.app);
    uint32_t was = field_of(&l, 1);
    plant_flow(&l, 1, k_sub_one, k_sub_one);
    ASSERT(remove_in_a_pass(&l, 1));
    uint64_t started = firc_app_nf_passes_for_test(l.app);
    ASSERT_EQ(FIRC_OK, firc_app_add_group(l.app, tunnel_subnet_group(1, "tunvless4", k_closed_subnet, 1)));
    ASSERT(wait_written_after(&l, started));
    ASSERTm("fixture: routed again", group_routed(&l, 1));
    ASSERT_EQ_FMTm("fixture: the same field", was, field_of(&l, 1), "%u");
    firc_app_ktcp_closed(l.app, 3);
    ASSERT(fake_ct_deleted(l.ctk, k_sub_one, 4));
    firc_rtnl_watch_mark_fields(l.rtnl, NULL, NULL);
    locked_app_down(&l);
    PASS();
}

/* Catches: the loop's pass report not paying an overdue wait, which then waits for its own timer. */
TEST an_overdue_wait_is_paid_by_the_loops_next_report(void) {
    firc_loop_t *loop = NULL;
    ASSERT_EQ(FIRC_OK, firc_loop_create(&loop));
    locked_app_t l;
    close_rec_t rec;
    g_now_ms = 5000;
    g_app_mono = test_clock;
    ASSERT(locked_app_up_with_loop(&l, loop));
    fake_rtnl_set_link_flags(l.kernel, 0x1 | 0x10);
    firc_app_set_running(l.app, true);
    attach_close(&l, &rec);
    rec.sent = 1;
    uint64_t started = firc_app_nf_passes_for_test(l.app);
    ASSERT_EQ(FIRC_OK, firc_app_add_group(l.app, tunnel_subnet_group(1, "tunvless3", k_closed_subnet, 1)));
    ASSERT(wait_written_after(&l, started));
    ASSERT(run_loop_for(loop, 50));
    plant_flow(&l, 1, k_sub_one, k_sub_one);
    started = firc_app_nf_passes_for_test(l.app);
    ASSERT(firc_app_remove_group_by_id(l.app, tag_id(1)));
    ASSERT(wait_written_after(&l, started));
    ASSERT(run_loop_for(loop, 50));
    ASSERT_EQ_FMTm("fixture: the close went out on the loop", 1, rec.calls, "%d");
    ASSERT_FALSEm("fixture: waiting", fake_ct_deleted(l.ctk, k_sub_one, 4));
    g_now_ms += 1000;
    started = firc_app_nf_passes_for_test(l.app);
    ASSERT_EQ(FIRC_OK, firc_app_force_commit_iptables(l.app));
    ASSERT(wait_written_after(&l, started));
    ASSERT(run_loop_for(loop, 100));
    ASSERTm("paid by the report, long before its timer", fake_ct_deleted(l.ctk, k_sub_one, 4));
    locked_app_down(&l);
    firc_loop_destroy(loop);
    PASS();
}

static const char *const k_lost_and_kept[] = {"10.81.0.0/24", "10.83.0.0/24"};
static const uint8_t k_sub_lost[4] = {10, 83, 0, 9};

/* Catches: a merged teardown and sweep skipped whole when its group comes back, so flows to the dropped prefix keep the field. */
TEST a_kept_group_still_sweeps_the_prefix_it_lost(void) {
    locked_app_t l;
    close_rec_t rec;
    g_now_ms = 5000;
    g_app_mono = test_clock;
    ASSERT(closing_up(&l, &rec, "tunvless3", k_lost_and_kept, 2));
    firc_app_nf_enter(l.app);
    rec.sent = 1;
    firc_app_nf_leave(l.app);
    plant_flow(&l, 1, k_sub_one, k_sub_one);
    plant_flow(&l, 1, k_sub_lost, k_sub_lost);
    uint64_t started = firc_app_nf_passes_for_test(l.app);
    firc_app_nf_enter(l.app);
    firc_ruleset_t *rs = firc_app_find_group_by_id(l.app, tag_id(1));
    firc_group_t *live = firc_ruleset_group_mut(rs);
    for (size_t i = 0; i < live->n_rules; i++) { firc_rule_free(live->rules[i]); }
    free(live->rules);
    live->rules = NULL;
    live->n_rules = 0;
    firc_group_add_rule(live, edit_rule(FIRC_RULE_DOMAIN, "a.example"));
    firc_group_add_rule(live, edit_rule(FIRC_RULE_SUBNET, k_closed_subnet[0]));
    ASSERT_EQ(FIRC_OK, firc_app_sync_group(l.app, rs));
    ASSERT(firc_app_remove_group_by_id(l.app, tag_id(1)));
    firc_app_nf_leave(l.app);
    ASSERT(wait_written_after(&l, started));
    started = firc_app_nf_passes_for_test(l.app);
    ASSERT_EQ(FIRC_OK, firc_app_add_group(l.app, tunnel_subnet_group(1, "tunvless3", k_closed_subnet, 1)));
    ASSERT(wait_written_after(&l, started));
    ASSERTm("fixture: routed again", group_routed(&l, 1));
    firc_app_ktcp_closed(l.app, 3);
    ASSERTm("the dropped prefix's flow is swept", fake_ct_deleted(l.ctk, k_sub_lost, 4));
    ASSERT_FALSEm("the kept prefix's flow stays", fake_ct_deleted(l.ctk, k_sub_one, 4));
    locked_app_down(&l);
    PASS();
}

/* Catches: a group on another program's opkgtun3 sent tunnel 3's close and left waiting for an ack that never comes. */
TEST a_foreign_group_withdraw_pays_at_once(void) {
    locked_app_t l;
    close_rec_t rec;
    const uint8_t sub[4] = {10, 81, 0, 9};
    ASSERT(closing_up(&l, &rec, "opkgtun3", k_closed_subnet, 1));
    firc_app_nf_enter(l.app);
    rec.sent = 1;
    firc_app_nf_leave(l.app);
    plant_flow(&l, 1, sub, sub);
    uint64_t started = firc_app_nf_passes_for_test(l.app);
    ASSERT(firc_app_remove_group_by_id(l.app, tag_id(1)));
    ASSERT(wait_written_after(&l, started));
    ASSERT_EQ_FMT(0, close_seen(&l, &rec).calls, "%d");
    ASSERTm("paid without an ack", fake_ct_deleted(l.ctk, sub, 4));
    locked_app_down(&l);
    PASS();
}

/* Catches: a queued flush resolving its device when it is paid, so a rename in between drops the close it owed. */
TEST a_queued_flush_keeps_its_tunnel_after_a_rename(void) {
    locked_app_t l;
    close_rec_t rec;
    const uint8_t sub[4] = {10, 81, 0, 9};
    g_now_ms = 5000;
    g_app_mono = test_clock;
    ASSERT(closing_up(&l, &rec, "tunvless3", k_closed_subnet, 1));
    plant_flow(&l, 1, sub, sub);
    static const uint16_t none[FIRC_KTCP_DEVICES] = {0};
    uint64_t started = firc_app_nf_passes_for_test(l.app);
    firc_app_nf_enter(l.app);
    rec.sent = 1;
    ASSERT(firc_app_remove_group_by_id(l.app, tag_id(1)));
    name_one(l.app, none, 0, "");
    firc_app_nf_leave(l.app);
    ASSERT(wait_written_after(&l, started));
    ASSERT_EQ_FMT(1, close_seen(&l, &rec).calls, "%d");
    ASSERT_EQ_FMT(3, close_seen(&l, &rec).dev, "%d");
    ASSERT_FALSEm("waits for the ack", fake_ct_deleted(l.ctk, sub, 4));
    firc_app_ktcp_closed(l.app, 3);
    ASSERTm("paid on tunnel 3's ack", fake_ct_deleted(l.ctk, sub, 4));
    locked_app_down(&l);
    PASS();
}

/* Catches: a close sent for a group whose interface is no tunnel. */
TEST a_non_tunnel_group_sends_no_close(void) {
    locked_app_t l;
    close_rec_t rec;
    ASSERT(closing_up(&l, &rec, "lo", k_closed_subnet, 1));
    const uint8_t sub[4] = {10, 81, 0, 9};
    plant_flow(&l, 1, sub, sub);
    uint64_t started = firc_app_nf_passes_for_test(l.app);
    ASSERT(firc_app_remove_group_by_id(l.app, tag_id(1)));
    ASSERT(wait_written_after(&l, started));
    ASSERTm("fixture: its flows were flushed", fake_ct_deleted(l.ctk, sub, 4));
    ASSERT_EQ_FMT(0, close_seen(&l, &rec).calls, "%d");
    locked_app_down(&l);
    PASS();
}

TEST a_miss_answers_real_only_for_a_group_routed_into_that_device(void) {
    locked_app_t l;
    ktcp_rec_t krec;
    firc_ip_t f1 = {{0}, 0}, moved = {{0}, 0};
    ASSERT(ktcp_up(&l, NULL, &krec, &f1));
    ASSERT_EQ(FIRC_OK, firc_app_add_group(l.app, tunnel_group(2, "b.example", "tunvless4")));
    uint16_t ports[FIRC_KTCP_DEVICES] = {0};
    ports[3] = 3603;
    ports[4] = 3604;
    set_ports(l.app, ports);
    firc_ip_t real = {{0}, 0};
    ASSERTm("routed into tunvless3", firc_app_ktcp_real_of(l.app, 3, &f1, &real));
    ASSERT_EQ(4, real.len);
    ASSERT_EQ(0, memcmp(real.b, k_issued_real, 4));
    ASSERT_FALSEm("asked by tunvless4", firc_app_ktcp_real_of(l.app, 4, &f1, &real));
    ports[3] = 0;
    set_ports(l.app, ports);
    ASSERT_FALSEm("tunvless3 has no port", firc_app_ktcp_real_of(l.app, 3, &f1, &real));
    ports[3] = 3603;
    set_ports(l.app, ports);

    ASSERT(issue_unwritten(&l, "a.example", 2, &moved));
    memset(&real, 0, sizeof(real));
    ASSERTm("the parked pair", firc_app_ktcp_real_of(l.app, 3, &f1, &real));
    ASSERT_EQ(0, memcmp(real.b, k_issued_real, 4));
    ASSERTm("the name's new pair, in tunvless4's group", firc_app_ktcp_real_of(l.app, 4, &moved, &real));

    firc_group_t *off = tunnel_group(1, "a.example", "tunvless3");
    off->enable = false;
    ASSERT_EQ(FIRC_OK, firc_app_update_group(l.app, tag_id(1), off));
    const char *gid = NULL;
    firc_ip_t still = {{0}, 0};
    ASSERTm("fixture: the pool still holds the pair", firc_fakeip_pair_of(l.pool, &f1, &gid, &still));
    ASSERT_FALSEm("its group is not routed", firc_app_ktcp_real_of(l.app, 3, &f1, &real));
    locked_app_down(&l);
    PASS();
}

TEST a_left_out_tunnel_group_closes_its_chunks_and_subnets(void) {
    locked_app_t l;
    close_rec_t rec;
    firc_ip_t f1 = {{0}, 0}, f2 = {{0}, 0};
    ASSERT(locked_app_up_no_committer(&l));
    fake_rtnl_set_link_flags(l.kernel, 0x1 | 0x10);
    firc_app_set_running(l.app, true);
    attach_close(&l, &rec);
    firc_group_t *two = tcp_group(2, "refused-two", "b.example", FIRC_RULE_SUBNET, "10.66.0.0/16");
    free(two->iface);
    two->iface = strdup("tunvless3");
    ASSERT_EQ(FIRC_OK, firc_app_add_group(l.app, named_group(1, "one", "a.example", NULL, NULL)));
    ASSERT_EQ(FIRC_OK, firc_app_add_group(l.app, two));
    ASSERT(issue_unwritten(&l, "a.example", 1, &f1));
    ASSERT(issue_unwritten(&l, "b.example", 2, &f2));
    firc_fake_ipt_refuse_rules_containing(l.fake, "10.66.0.0/16");
    ASSERT_EQ(FIRC_ERR_IO, firc_app_rebuild_netfilter_kind(l.app, NULL, false));
    ASSERT_EQ_FMT(0, rec.calls, "%d");
    ASSERT_EQ(FIRC_OK, firc_app_rebuild_netfilter_kind(l.app, NULL, false));
    ASSERT_EQ_FMTm("fixture: left out", 0, group_in_kernel(&l, tag_id(2)), "%d");
    ASSERT_EQ_FMT(1, rec.calls, "%d");
    ASSERT_EQ(3, rec.dev);
    ASSERT_EQ_FMT((size_t)3, rec.n, "%zu");
    ASSERTm("its chunk", closed(&rec, 198, 18, 1, 0, 24));
    ASSERTm("its IPv6 chunk", closed6(&rec, "fd37:0:0:1::", 64));
    ASSERTm("its subnet rule's prefix", closed(&rec, 10, 66, 0, 0, 16));
    ASSERT_EQ(FIRC_OK, firc_app_rebuild_netfilter_kind(l.app, NULL, false));
    ASSERT_EQ_FMTm("once, not every pass", 1, rec.calls, "%d");
    locked_app_down(&l);
    PASS();
}

TEST a_narrowing_sync_that_also_drops_a_subnet_closes_that_subnet(void) {
    locked_app_t l;
    close_rec_t rec;
    ASSERT(locked_app_up(&l));
    fake_rtnl_set_link_flags(l.kernel, 0x1 | 0x10);
    g_stub_mark = 0;
    g_kids_host = false;
    firc_app_set_device_lookup(l.app, stub_mark, stub_hosts, stub_policy_hosts, NULL, NULL);
    firc_app_set_running(l.app, true);
    attach_close(&l, &rec);
    char kids[] = "policy:Kids";
    char *deny[] = {kids};
    firc_group_t *g = selector_group(1, NULL, 0, deny, 1);
    free(g->iface);
    g->iface = strdup("tunvless3");
    firc_group_add_rule(g, edit_rule(FIRC_RULE_SUBNET, "10.1.0.0/16"));
    firc_group_add_rule(g, edit_rule(FIRC_RULE_SUBNET, "10.2.0.0/16"));
    ASSERT_EQ(FIRC_OK, firc_app_add_group(l.app, g));
    ASSERT(first_pass_done(&l));
    firc_ip_t fake = {{0}, 0};
    ASSERT(issue_unwritten(&l, "a.example", 1, &fake));

    g_kids_host = true;
    firc_app_nf_enter(l.app);
    uint64_t started = firc_app_nf_passes_for_test(l.app);
    firc_ruleset_t *rs = firc_app_find_group_by_id(l.app, tag_id(1));
    firc_group_t *live = firc_ruleset_group_mut(rs);
    for (size_t i = 0; i < live->n_rules; i++) { firc_rule_free(live->rules[i]); }
    free(live->rules);
    live->rules = NULL;
    live->n_rules = 0;
    firc_group_add_rule(live, edit_rule(FIRC_RULE_DOMAIN, "a.example"));
    firc_group_add_rule(live, edit_rule(FIRC_RULE_SUBNET, "10.2.0.0/16"));
    ASSERT_EQ(FIRC_OK, firc_app_sync_group(l.app, rs));
    firc_app_nf_leave(l.app);
    ASSERT(wait_written_after(&l, started));
    char dchain[64];
    devices_chain_of(&l, tag_id(1), dchain, sizeof(dchain));
    ASSERTm("fixture: the sync narrowed", mangle_has(&l, dchain, "-s 192.168.1.40/32 -j RETURN"));
    close_rec_t r = close_seen(&l, &rec);
    ASSERT_EQ_FMT(1, r.calls, "%d");
    ASSERT_EQ_FMT((size_t)4, r.n, "%zu");
    ASSERTm("the chunk", closed(&r, 198, 18, 0, 0, 24));
    ASSERTm("its IPv6 chunk", closed6(&r, "fd37::", 64));
    ASSERTm("the kept subnet", closed(&r, 10, 2, 0, 0, 16));
    ASSERTm("the dropped subnet", closed(&r, 10, 1, 0, 0, 16));
    g_kids_host = false;
    locked_app_down(&l);
    PASS();
}

typedef struct {
    ktcp_rec_t map;
    close_rec_t closes;
} feed_t;

static void feed_pushed(const firc_ktcp_image_t *prev, const firc_ktcp_image_t *next, void *ud) {
    rec_pushed(prev, next, &((feed_t *)ud)->map);
}

static int feed_close(uint8_t dev, const firc_nf_prefix_t *p, size_t n, void *ud) {
    return rec_close(dev, p, n, &((feed_t *)ud)->closes);
}

typedef struct {
    firc_ip_t f4, f6;
} fakes_t;

static const firc_ip_t k_real6 = {{0x26, 0x06, 0x28, 0, 2, 0x20, 0, 1, 2, 0x48, 0x18, 0x93, 0x25, 0xc8, 0x19, 0x46}, 16};

static bool issue_both(locked_app_t *l, const char *name, uint8_t tag, fakes_t *f) {
    char gid[FIRC_ID_STR_LEN];
    firc_id_format(tag_id(tag), gid);
    const firc_ip_t reals[] = {{{93, 184, 216, 34}, 4}, k_real6};
    firc_app_nf_enter(l->app);
    bool ok = firc_fakeip_get(l->pool, name, gid, (int64_t)time(NULL), &f->f4, &f->f6) == FIRC_OK &&
              firc_fakeip_set_reals(l->pool, name, gid, TNOW, reals, 2, NULL) == FIRC_OK &&
              firc_app_refresh_pool_snapshot(l->app) == FIRC_OK;
    firc_app_nf_leave(l->app);
    return ok;
}

static void set_devs(firc_app_t *app, const uint16_t ports[FIRC_KTCP_DEVICES], const bool desync[FIRC_KTCP_DEVICES],
                     const bool v6[FIRC_KTCP_DEVICES]) {
    static char names[FIRC_KTCP_DEVICES][FIRC_KTCP_NAME_CAP];
    for (int d = 0; d < FIRC_KTCP_DEVICES; d++) { snprintf(names[d], sizeof names[d], "tunvless%d", d); }
    firc_app_set_tunnels(app, ports, (const char(*)[FIRC_KTCP_NAME_CAP])names, desync, v6);
}

static const uint16_t k_two_ports[FIRC_KTCP_DEVICES] = {[3] = 3603, [4] = 3604};
static const bool k_third[FIRC_KTCP_DEVICES] = {[3] = true};

static bool feed_up(locked_app_t *l, firc_loop_t *loop, feed_t *feed, fakes_t *a, fakes_t *b) {
    if (!locked_app_up_ex(l, loop, tap_fake_open, false)) { return false; }
    fake_rtnl_set_link_flags(l->kernel, 0x1 | 0x10);
    firc_app_set_running(l->app, true);
    memset(feed, 0, sizeof(*feed));
    feed->map.pool = l->pool;
    firc_app_ktcp_sink_t sink = {.pushed = feed_pushed, .close = feed_close, .ud = feed};
    firc_app_set_ktcp_sink(l->app, &sink);
    set_devs(l->app, k_two_ports, k_no_v6, k_third);
    firc_group_t *one = tunnel_group(1, "a.example", "tunvless3");
    firc_group_add_rule(one, edit_rule(FIRC_RULE_SUBNET6, "2001:db8:81::/48"));
    return firc_app_add_group(l->app, one) == FIRC_OK &&
           firc_app_add_group(l->app, tunnel_group(2, "b.example", "tunvless4")) == FIRC_OK &&
           issue_both(l, "a.example", 1, a) && issue_both(l, "b.example", 2, b);
}

static size_t image_pairs(const locked_app_t *l, uint8_t dev, uint8_t len) {
    const firc_ktcp_image_t *im = firc_app_ktcp_image(l->app);
    size_t n = 0;
    for (size_t i = 0; i < im->n; i++) { n += im->v[i].dev == dev && im->v[i].fake_len == len; }
    return n;
}

static bool redir6_is(locked_app_t *l, bool there) {
    return firc_fake_ipt_chain_exists(l->fake6, "nat", "FIRC_REDIR") == there &&
           firc_fake_ipt_chain_exists(l->fake6, "filter", "FIRC_REDIRIN") == there &&
           kernel_text_has(l, l->fake6, "--ctstate DNAT -m tcp --dport 3600:3699") == there &&
           kernel_text_has(l, l->fake6, "--to-ports 3603") == there;
}

static bool redir4_is_whole(locked_app_t *l) {
    return firc_fake_ipt_chain_exists(l->fake, "nat", "FIRC_REDIR") && kernel_text_has(l, l->fake, "--to-ports 3603") &&
           kernel_text_has(l, l->fake, "--to-ports 3604") &&
           !firc_fake_ipt_chain_exists(l->fake, "filter", "FIRC_REDIRIN") &&
           strcmp(live_reason(l, 1), "live") == 0 && strcmp(live_reason(l, 2), "live") == 0 &&
           firc_app_ktcp_off(l->app) == FIRC_KTCP_OFF_NONE;
}

TEST a_child_with_ipv6_gets_the_redirect_the_accept_and_the_pairs(void) {
    locked_app_t l;
    feed_t feed;
    fakes_t a, b;
    ASSERT(feed_up(&l, NULL, &feed, &a, &b));
    ASSERT_EQ(FIRC_OK, firc_app_rebuild_netfilter_kind(l.app, NULL, true));
    ASSERT(redir4_is_whole(&l));
    ASSERT(redir6_is(&l, true));
    ASSERT_FALSEm("tunvless4 has no IPv6 port", kernel_text_has(&l, l.fake6, "--to-ports 3604"));
    const firc_ktcp_image_t *im = firc_app_ktcp_image(l.app);
    ASSERT_EQ_FMT((size_t)3, im->n, "%zu");
    ASSERT(pair_is(&im->v[0], 3, &a.f4, k_issued_real));
    ASSERT_EQ(3, im->v[1].dev);
    ASSERT_EQ(16, im->v[1].fake_len);
    ASSERT_EQ(0, memcmp(im->v[1].fake, a.f6.b, 16));
    ASSERT_EQ(16, im->v[1].real_len);
    ASSERT_EQ(0, memcmp(im->v[1].real, k_real6.b, 16));
    ASSERT(pair_is(&im->v[2], 4, &b.f4, k_issued_real));
    firc_ip_t got = {{0}, 0};
    ASSERT(firc_app_ktcp_real_of(l.app, 3, &a.f6, &got));
    ASSERT_EQ(16, got.len);
    ASSERT_EQ(0, memcmp(got.b, k_real6.b, 16));
    ASSERT_FALSE(firc_app_ktcp_real_of(l.app, 4, &a.f6, &got));
    ASSERT_FALSE(firc_app_ktcp_real_of(l.app, 4, &b.f6, &got));
    ASSERT(firc_app_ktcp_real_of(l.app, 4, &b.f4, &got));
    locked_app_down(&l);
    PASS();
}

TEST a_tunnel_that_takes_no_ipv6_is_redirected_in_ipv4_alone(void) {
    static const uint16_t no_ports[FIRC_KTCP_DEVICES] = {0};
    for (int k = 0; k < 4; k++) {
        locked_app_t l;
        feed_t feed;
        fakes_t a, b;
        g_app_no_v6 = k == 3;
        ASSERT(feed_up(&l, NULL, &feed, &a, &b));
        set_devs(l.app, k == 2 ? no_ports : k_two_ports, k == 1 ? k_third : k_no_v6, k == 0 ? k_no_v6 : k_third);
        uint64_t mark = journal_mark();
        ASSERT_EQ(FIRC_OK, firc_app_rebuild_netfilter_kind(l.app, NULL, true));
        ASSERT(redir6_is(&l, false));
        ASSERT_EQ_FMT((size_t)0, image_pairs(&l, 3, 16), "%zu");
        ASSERT_EQ_FMT((size_t)(k != 2), image_pairs(&l, 3, 4), "%zu");
        ASSERT_EQ(k != 2, redir4_is_whole(&l));
        firc_ip_t got = {{0}, 0};
        ASSERT_EQ(k == 3, firc_app_ktcp_real_of(l.app, 3, &a.f6, &got));
        ASSERT_FALSE(journal_says(mark, "IPv6 TCP stays on the TUN"));
        locked_app_down(&l);
    }
    PASS();
}

TEST the_ipv6_pairs_are_pushed_before_a_held_aaaa_is_released(void) {
    for (int with_loop = 0; with_loop < 2; with_loop++) {
        firc_loop_t *loop = NULL;
        if (with_loop) { ASSERT_EQ(FIRC_OK, firc_loop_create(&loop)); }
        locked_app_t l;
        feed_t feed;
        fakes_t a, b;
        ASSERT(feed_up(&l, loop, &feed, &a, &b));
        ASSERT(firc_fakeip_needs_commit(l.pool, &a.f6));
        ASSERT_EQ(FIRC_OK, firc_app_rebuild_netfilter_kind(l.app, NULL, false));
        if (with_loop) {
            ASSERT_EQ(FIRC_OK, firc_loop_post(loop, stop_the_loop, NULL));
            ASSERT_EQ(FIRC_OK, firc_loop_run(loop));
        }
        ASSERT_EQ_FMT(1, feed.map.calls, "%d");
        ASSERT_EQ_FMT((size_t)3, feed.map.pairs, "%zu");
        ASSERT_EQ_FMT((size_t)3, feed.map.pending_at_push, "%zu");
        ASSERT_FALSE(firc_fakeip_needs_commit(l.pool, &a.f6));
        locked_app_down(&l);
        firc_loop_destroy(loop);
    }
    PASS();
}

static const char *const k_acl_drop[] = {"-j", "DROP"};

static bool seed_acl(firc_fake_ipt_t *f, const char *const *ifs, size_t n) {
    static const char *words[40][4];
    static const char *const *jumps[40];
    static size_t lens[40];
    for (size_t i = 0; i < n; i++) {
        size_t k = 0;
        if (ifs[i] != NULL) {
            words[i][k++] = "-i";
            words[i][k++] = ifs[i];
        }
        words[i][k++] = "-j";
        words[i][k++] = "@Deny";
        jumps[i] = words[i];
        lens[i] = k;
    }
    const char *const *drop[] = {k_acl_drop};
    const size_t dl[] = {2};
    return firc_fake_ipt_set_initial_rules(f, "filter", "@Deny", drop, dl, 1) == FIRC_OK &&
           firc_fake_ipt_set_initial_rules(f, "filter", "_NDM_ACL_IN", jumps, lens, n) == FIRC_OK;
}

static bool seed_unreadable_acl(firc_fake_ipt_t *f) {
    static char names[33][16];
    static const char *ifs[33];
    for (int i = 0; i < 33; i++) {
        snprintf(names[i], sizeof names[i], "nwg%d", i);
        ifs[i] = names[i];
    }
    return seed_acl(f, ifs, 33);
}

TEST what_keeps_ipv6_on_the_tun_keeps_the_ipv4_redirect(void) {
    static const char *const no_iface[] = {NULL};
    static const char *const says[] = {
        "kernel TCP needs the IPv6 REDIRECT target and the addrtype match; IPv6 TCP stays on the TUN",
        "kernel TCP cannot tell which segments an IPv6 access list covers; IPv6 TCP stays on the TUN",
        "kernel TCP cannot read the segments' IPv6 access lists (",
    };
    for (int k = 0; k < 3; k++) {
        locked_app_t l;
        feed_t feed;
        fakes_t a, b;
        g_app_lack_target = k == 0 ? "REDIRECT" : NULL;
        g_app_lack_v6_only = true;
        ASSERT(feed_up(&l, NULL, &feed, &a, &b));
        if (k == 1) { ASSERT(seed_acl(l.fake6, no_iface, 1)); }
        if (k == 2) { ASSERT(seed_unreadable_acl(l.fake6)); }
        uint64_t mark = journal_mark();
        for (int pass = 0; pass < 2; pass++) {
            ASSERT_EQ(FIRC_OK, firc_app_rebuild_netfilter_kind(l.app, NULL, true));
            ASSERTm(says[k], redir4_is_whole(&l));
            ASSERTm(says[k], redir6_is(&l, false));
            ASSERT_EQ_FMT((size_t)1, image_pairs(&l, 3, 4), "%zu");
            ASSERT_EQ_FMT((size_t)0, image_pairs(&l, 3, 16), "%zu");
        }
        ASSERT_EQ_FMTm(says[k], (size_t)1, journal_count_at(mark, FIRC_LOG_ERROR, says[k]), "%zu");
        ASSERT_EQ_FMT((size_t)0, firc_app_ktcp_skipped(l.app, true)->n, "%zu");
        if (k == 2) {
            static const char *const one[] = {"br1"};
            ASSERT(seed_acl(l.fake6, one, 1));
            ASSERT_EQ(FIRC_OK, firc_app_rebuild_netfilter_kind(l.app, NULL, true));
            ASSERT(redir6_is(&l, true));
            ASSERT_EQ_FMT((size_t)1, image_pairs(&l, 3, 16), "%zu");
            ASSERT_EQ_FMT((size_t)1,
                          journal_count_at(mark, FIRC_LOG_INFO, "kernel TCP reads the segments' IPv6 access lists again"),
                          "%zu");
        }
        locked_app_down(&l);
    }
    PASS();
}

typedef struct {
    firc_fake_ipt_t *fake;
    bool done;
} deny_t;

static void deny_br7_once(void *ud) {
    static const char *const now[] = {"br1", "br7"};
    deny_t *d = ud;
    if (d->done) { return; }
    d->done = true;
    (void)seed_acl(d->fake, now, 2);
}

TEST a_segment_denied_in_the_middle_of_a_full_pass_leaves_the_redirect(void) {
    static const char *const before[] = {"br1"};
    locked_app_t l;
    feed_t feed;
    fakes_t a, b;
    ASSERT(feed_up(&l, NULL, &feed, &a, &b));
    ASSERT(seed_acl(l.fake6, before, 1));
    ASSERT_EQ(FIRC_OK, firc_app_rebuild_netfilter_kind(l.app, NULL, true));
    ASSERT(kernel_text_has(&l, l.fake6, "-i br1 -j RETURN"));
    ASSERT(seed_acl(l.fake, before, 1));
    deny_t d = {l.fake6, false};
    firc_fake_ipt_on_write(l.fake, deny_br7_once, &d);
    ASSERT_EQ(FIRC_OK, firc_app_start_netfilter_committer(l.app));
    ASSERT(wait_written_after(&l, 0));
    ASSERT(d.done);
    ASSERT_FALSE(kernel_text_has(&l, l.fake6, "-i br7 -j RETURN"));
    bool out = false;
    for (int i = 0; i < 400 && !out; i++) {
        sleep_ms(10);
        out = kernel_text_has(&l, l.fake6, "-i br7 -j RETURN");
    }
    ASSERT(out);
    locked_app_down(&l);
    PASS();
}

TEST a_segment_denied_by_a_rewrite_leaves_the_redirect_with_the_repair(void) {
    static const char *const before[] = {"br1"}, *const now[] = {"br1", "br7"};
    locked_app_t l;
    feed_t feed;
    fakes_t a, b;
    ASSERT(feed_up(&l, NULL, &feed, &a, &b));
    ASSERT(seed_acl(l.fake6, before, 1));
    ASSERT_EQ(FIRC_OK, firc_app_rebuild_netfilter_kind(l.app, NULL, true));
    ASSERT_FALSE(kernel_text_has(&l, l.fake6, "-i br7 -j RETURN"));
    ASSERT(seed_acl(l.fake6, now, 2));
    ASSERT_EQ(FIRC_OK, firc_app_rebuild_netfilter_kind(l.app, NULL, false));
    ASSERT(kernel_text_has(&l, l.fake6, "-i br7 -j RETURN"));
    locked_app_down(&l);
    PASS();
}

TEST each_family_skips_the_segments_its_own_lists_deny(void) {
    static const char *const v4[] = {"br1"}, *const v6[] = {"ppp0", "br1"};
    locked_app_t l;
    feed_t feed;
    fakes_t a, b;
    ASSERT(feed_up(&l, NULL, &feed, &a, &b));
    ASSERT(seed_acl(l.fake, v4, 1));
    ASSERT(seed_acl(l.fake6, v6, 2));
    ASSERT_EQ(FIRC_OK, firc_app_rebuild_netfilter_kind(l.app, NULL, true));
    ASSERT(redir4_is_whole(&l));
    ASSERT(redir6_is(&l, true));
    ASSERT(kernel_text_has(&l, l.fake, "-i br1 -j RETURN"));
    ASSERT_FALSE(kernel_text_has(&l, l.fake, "-i ppp0 -j RETURN"));
    ASSERT(kernel_text_has(&l, l.fake6, "-i br1 -j RETURN"));
    ASSERT(kernel_text_has(&l, l.fake6, "-i ppp0 -j RETURN"));
    const firc_xt_acl_t *sk = firc_app_ktcp_skipped(l.app, false);
    ASSERT_EQ_FMT((size_t)1, sk->n, "%zu");
    ASSERT_STR_EQ("br1", sk->iface[0]);
    sk = firc_app_ktcp_skipped(l.app, true);
    ASSERT_EQ_FMT((size_t)2, sk->n, "%zu");
    ASSERT_STR_EQ("ppp0", sk->iface[0]);
    ASSERT_STR_EQ("br1", sk->iface[1]);
    set_devs(l.app, k_two_ports, k_no_v6, k_no_v6);
    ASSERT_EQ(FIRC_OK, firc_app_rebuild_netfilter_kind(l.app, NULL, false));
    ASSERT_EQ_FMT((size_t)1, firc_app_ktcp_skipped(l.app, false)->n, "%zu");
    ASSERT_EQ_FMT((size_t)0, firc_app_ktcp_skipped(l.app, true)->n, "%zu");
    locked_app_down(&l);
    PASS();
}

static firc_fake_ipt_t *g_moved_fake;

static void move_filter6_once(void *ud, const char *table) {
    (void)ud;
    if (g_moved_fake == NULL || strcmp(table, "filter") != 0) { return; }
    static const char *const one[] = {"br1"};
    firc_fake_ipt_t *f = g_moved_fake;
    g_moved_fake = NULL;
    (void)seed_acl(f, one, 1);
}

TEST a_filter_table_moved_under_the_ipv6_read_restarts_the_pass(void) {
    locked_app_t l;
    feed_t feed;
    fakes_t a, b;
    ASSERT(feed_up(&l, NULL, &feed, &a, &b));
    g_moved_fake = l.fake6;
    uint64_t mark = journal_mark();
    firc_fake_xt_on_read(firc_fake_ipt_xt(l.fake6), move_filter6_once, NULL);
    ASSERT_EQ(FIRC_ERR_AGAIN, firc_app_rebuild_netfilter_kind(l.app, NULL, true));
    firc_fake_xt_on_read(firc_fake_ipt_xt(l.fake6), NULL, NULL);
    ASSERT_EQ(FIRC_OK, firc_app_rebuild_netfilter_kind(l.app, NULL, true));
    ASSERT(redir6_is(&l, true));
    ASSERT_FALSE(journal_says(mark, "kernel TCP cannot read"));
    locked_app_down(&l);
    PASS();
}

static bool spoil_redir6(locked_app_t *l) {
    static const char *const ret[] = {"-j", "RETURN"};
    const char *const *rules[] = {ret};
    const size_t lens[] = {2};
    return firc_fake_ipt_set_initial_rules(l->fake6, "nat", "FIRC_REDIR", rules, lens, 1) == FIRC_OK &&
           firc_fake_ipt_set_initial_rules(l->fake6, "filter", "FIRC_REDIRIN", rules, lens, 1) == FIRC_OK;
}

TEST a_refused_ipv6_part_drops_both_and_comes_back(void) {
    static const char *const parts[] = {"-j REDIRECT", "--dport 3600:3699"};
    static const char line[] = "the kernel refused the IPv6 kernel TCP redirect; IPv6 TCP stays on the TUN";
    for (int k = 0; k < 2; k++) {
        for (int was_on = 0; was_on < 2; was_on++) {
            locked_app_t l;
            feed_t feed;
            fakes_t a, b;
            ASSERT(feed_up(&l, NULL, &feed, &a, &b));
            if (was_on) {
                ASSERT_EQ(FIRC_OK, firc_app_rebuild_netfilter_kind(l.app, NULL, true));
                ASSERT(redir6_is(&l, true));
                ASSERT(spoil_redir6(&l));
            }
            firc_fake_ipt_refuse_rules_containing(l.fake6, parts[k]);
            uint64_t mark = journal_mark();
            for (int pass = 0; pass < 2; pass++) {
                ASSERT_EQ(FIRC_OK, firc_app_rebuild_netfilter_kind(l.app, NULL, pass == 0));
                ASSERTm(parts[k], redir4_is_whole(&l));
                ASSERTm(parts[k], redir6_is(&l, false));
                ASSERT_EQ_FMT((size_t)1, image_pairs(&l, 3, 4), "%zu");
                ASSERT_EQ_FMT((size_t)0, image_pairs(&l, 3, 16), "%zu");
            }
            ASSERT_EQ_FMT((size_t)1, journal_count_at(mark, FIRC_LOG_ERROR, line), "%zu");
            ASSERT_FALSE(journal_says(mark, "is left out of netfilter"));
            ASSERT_FALSE(journal_says(mark, "the kernel refused the kernel TCP redirect"));
            ASSERT_EQ_FMT(was_on, feed.closes.calls, "%d");
            firc_fake_ipt_refuse_rules_containing(l.fake6, NULL);
            ASSERT_EQ(FIRC_OK, firc_app_rebuild_netfilter_kind(l.app, NULL, false));
            ASSERT(redir6_is(&l, true));
            ASSERT_EQ_FMT((size_t)1, image_pairs(&l, 3, 16), "%zu");
            ASSERT_EQ_FMT((size_t)1, image_pairs(&l, 3, 4), "%zu");
            locked_app_down(&l);
        }
    }
    PASS();
}

TEST a_refused_ipv6_redirect_and_clamp_cost_no_group(void) {
    locked_app_t l;
    feed_t feed;
    fakes_t a, b;
    ASSERT(feed_up(&l, NULL, &feed, &a, &b));
    firc_fake_ipt_refuse_rules_containing(l.fake6, "-j TCPMSS");
    firc_fake_ipt_refuse_also_containing(l.fake6, "--dport 3600:3699");
    uint64_t mark = journal_mark();
    ASSERT_EQ(FIRC_OK, firc_app_rebuild_netfilter_kind(l.app, NULL, true));
    ASSERT(redir4_is_whole(&l));
    ASSERT(redir6_is(&l, false));
    ASSERT(no_clamp(&l, l.fake6));
    ASSERT_FALSE(no_clamp(&l, l.fake));
    ASSERT_FALSE(journal_says(mark, "is left out of netfilter"));
    locked_app_down(&l);
    PASS();
}

static bool bad_group_added(locked_app_t *l) {
    return firc_app_add_group(l->app, tcp_group(3, "bad", "c.example", FIRC_RULE_SUBNET, "10.66.0.0/16")) == FIRC_OK;
}

TEST a_refused_piece_does_not_hide_the_group_the_kernel_refuses(void) {
    static const struct {
        bool v6;
        const char *text, *said;
    } k_piece[] = {
        {true, "-j REDIRECT", "the kernel refused the IPv6 kernel TCP redirect"},
        {true, "--dport 3600:3699", "the kernel refused the IPv6 kernel TCP redirect"},
        {false, "-j REDIRECT", "the kernel refused the kernel TCP redirect"},
        {false, "-j TCPMSS", "the kernel refused the TCP MSS clamp"},
        {true, "-j TCPMSS", "the kernel refused the TCP MSS clamp"},
        {false, "--restore-mark --nfmask 0x40ff0000", "the kernel refused the local connection mark"},
    };
    for (size_t k = 0; k < sizeof k_piece / sizeof k_piece[0]; k++) {
        locked_app_t l;
        feed_t feed;
        fakes_t a, b;
        ASSERT(feed_up(&l, NULL, &feed, &a, &b));
        ASSERT(bad_group_added(&l));
        firc_fake_ipt_refuse_rules_containing(l.fake, "10.66.0.0/16");
        firc_fake_ipt_refuse_also_containing(k_piece[k].v6 ? l.fake6 : l.fake, k_piece[k].text);
        uint64_t mark = journal_mark();
        ASSERT_EQ(FIRC_ERR_IO, firc_app_rebuild_netfilter_kind(l.app, NULL, false));
        for (int pass = 0; pass < 3; pass++) {
            ASSERT_EQ_FMTm(k_piece[k].text, FIRC_OK, firc_app_rebuild_netfilter_kind(l.app, NULL, false), "%d");
            ASSERT_STR_EQ("live", live_reason(&l, 1));
            ASSERT_STR_EQ("live", live_reason(&l, 2));
            ASSERT_STR_EQ("not-written", live_reason(&l, 3));
            ASSERT_EQ(k != 2, redir4_is_whole(&l));
            ASSERT(redir6_is(&l, k > 2));
            ASSERT_EQ(k == 3, no_clamp(&l, l.fake));
            ASSERT_EQ(k == 4, no_clamp(&l, l.fake6));
            ASSERT(local_keep_is(&l, l.fake, k != 5));
            ASSERT(local_keep_is(&l, l.fake6, true));
            ASSERT_FALSE(kernel_text_has(&l, l.fake, "10.66.0.0/16"));
        }
        ASSERT_EQ_FMTm(k_piece[k].text, (size_t)1, journal_count_at(mark, FIRC_LOG_ERROR, "the kernel refused the"), "%zu");
        ASSERT_EQ_FMTm(k_piece[k].text, (size_t)1, journal_count_at(mark, FIRC_LOG_ERROR, k_piece[k].said), "%zu");
        ASSERT_EQ_FMT((size_t)1, journal_count_at(mark, FIRC_LOG_WARN, "is left out of netfilter"), "%zu");
        locked_app_down(&l);
    }
    PASS();
}

TEST a_piece_found_refused_is_not_tried_again_with_every_group(void) {
    locked_app_t l;
    feed_t feed;
    fakes_t a, b;
    ASSERT(feed_up(&l, NULL, &feed, &a, &b));
    ASSERT_EQ(FIRC_OK, firc_app_rebuild_netfilter_kind(l.app, NULL, false));
    ASSERT(bad_group_added(&l));
    firc_fake_ipt_refuse_rules_containing(l.fake, "10.66.");
    ASSERT_EQ(FIRC_OK, firc_app_add_group(l.app, tcp_group(4, "bad-too", "d.example", FIRC_RULE_SUBNET, "10.66.1.0/24")));
    ASSERT_EQ(FIRC_ERR_IO, firc_app_rebuild_netfilter_kind(l.app, NULL, false));
    char *before = firc_fake_xt_write_order(firc_fake_ipt_xt(l.fake));
    size_t tries = firc_fake_ipt_attempts(l.fake);
    ASSERT_EQ(FIRC_ERR_IO, firc_app_rebuild_netfilter_kind(l.app, NULL, false));
    tries = firc_fake_ipt_attempts(l.fake) - tries;
    char *after = firc_fake_xt_write_order(firc_fake_ipt_xt(l.fake));
    size_t written = 0;
    for (const char *c = after + strlen(before); *c != '\0'; c++) { written += *c == '\n'; }
    free(before);
    free(after);
    ASSERT_EQ_FMTm("refused: as staged, without each of the two mangle pieces, once per group, the write-back",
                   (size_t)(1 + 2 + 4 + 1), tries - written, "%zu");
    locked_app_down(&l);
    PASS();
}

TEST a_group_refused_in_nat_takes_no_piece_with_it(void) {
    for (int v6 = 0; v6 < 2; v6++) {
        locked_app_t l;
        feed_t feed;
        fakes_t a, b;
        ASSERT(feed_up(&l, NULL, &feed, &a, &b));
        ASSERT_EQ(FIRC_OK, firc_app_add_group(l.app, tunnel_group(3, "c.example", "tunvless3")));
        ASSERT_EQ(FIRC_OK, firc_app_rebuild_netfilter_kind(l.app, NULL, false));
        char chain[64], rule[256];
        chain_of(&l, tag_id(3), chain, sizeof chain);
        ASSERT(line_with(&l, "nat", chain, "MASQUERADE", rule, sizeof rule));
        firc_fake_ipt_t *fake = v6 ? l.fake6 : l.fake;
        ASSERT(kernel_text_has(&l, fake, rule));
        fakes_t c;
        ASSERT(issue_both(&l, "c.example", 3, &c));
        firc_fake_ipt_refuse_rules_containing(fake, rule);
        uint64_t mark = journal_mark();
        ASSERT_EQ(FIRC_ERR_IO, firc_app_rebuild_netfilter_kind(l.app, NULL, true));
        ASSERT_EQ(FIRC_OK, firc_app_rebuild_netfilter_kind(l.app, NULL, true));
        ASSERT_STR_EQ("not-written", live_reason(&l, 3));
        ASSERT(redir4_is_whole(&l));
        ASSERT(redir6_is(&l, true));
        ASSERT_FALSE(kernel_text_has(&l, fake, rule));
        ASSERT_FALSE(no_clamp(&l, l.fake));
        ASSERT_FALSE(no_clamp(&l, l.fake6));
        ASSERT(local_keep_is(&l, l.fake, true));
        ASSERT(local_keep_is(&l, l.fake6, true));
        ASSERT_EQ_FMT((size_t)1, image_pairs(&l, 3, 16), "%zu");
        ASSERT_FALSE(journal_says(mark, "the kernel refused the kernel TCP"));
        ASSERT_FALSE(journal_says(mark, "the kernel refused the IPv6"));
        locked_app_down(&l);
    }
    PASS();
}

TEST a_list_not_read_by_a_full_pass_is_read_by_the_next_that_redirects(void) {
    static const char *const before[] = {"br1"}, *const now[] = {"br1", "br7"};
    static const uint16_t no_ports[FIRC_KTCP_DEVICES] = {0};
    for (int v6 = 0; v6 < 2; v6++) {
        locked_app_t l;
        feed_t feed;
        fakes_t a, b;
        ASSERT(feed_up(&l, NULL, &feed, &a, &b));
        firc_fake_ipt_t *fake = v6 ? l.fake6 : l.fake;
        ASSERT(seed_acl(fake, before, 1));
        ASSERT_EQ(FIRC_OK, firc_app_rebuild_netfilter_kind(l.app, NULL, true));
        ASSERT(kernel_text_has(&l, fake, "-i br1 -j RETURN"));
        set_devs(l.app, v6 ? k_two_ports : no_ports, k_no_v6, k_no_v6);
        ASSERT(seed_acl(fake, now, 2));
        ASSERT_EQ(FIRC_OK, firc_app_rebuild_netfilter_kind(l.app, NULL, true));
        ASSERT_FALSE(kernel_text_has(&l, fake, "--to-ports 3603"));
        set_devs(l.app, k_two_ports, k_no_v6, k_third);
        ASSERT_EQ(FIRC_OK, firc_app_rebuild_netfilter_kind(l.app, NULL, false));
        ASSERT(kernel_text_has(&l, fake, "--to-ports 3603"));
        ASSERT(kernel_text_has(&l, fake, "-i br1 -j RETURN"));
        ASSERT(kernel_text_has(&l, fake, "-i br7 -j RETURN"));
        ASSERT_EQ_FMT((size_t)2, firc_app_ktcp_skipped(l.app, v6)->n, "%zu");
        locked_app_down(&l);
    }
    PASS();
}

TEST a_refused_ipv4_redirect_takes_ipv6_with_it(void) {
    locked_app_t l;
    feed_t feed;
    fakes_t a, b;
    ASSERT(feed_up(&l, NULL, &feed, &a, &b));
    firc_fake_ipt_refuse_rules_containing(l.fake, "-j REDIRECT");
    uint64_t mark = journal_mark();
    ASSERT_EQ(FIRC_OK, firc_app_rebuild_netfilter_kind(l.app, NULL, true));
    ASSERT(redir6_is(&l, false));
    ASSERT_EQ_FMT((size_t)0, firc_app_ktcp_image(l.app)->n, "%zu");
    ASSERT_EQ(FIRC_KTCP_OFF_REFUSED, firc_app_ktcp_off(l.app));
    ASSERT_FALSE(journal_says(mark, "the kernel refused the IPv6 kernel TCP redirect"));
    locked_app_down(&l);
    PASS();
}

TEST ipv6_going_off_closes_its_flows_and_nothing_else(void) {
    static const uint8_t flow_dst[4] = {198, 18, 0, 1}, real[4] = {93, 184, 216, 34};
    locked_app_t l;
    feed_t feed;
    fakes_t a, b;
    ASSERT(feed_up(&l, NULL, &feed, &a, &b));
    ASSERT_EQ(FIRC_OK, firc_app_rebuild_netfilter_kind(l.app, NULL, true));
    ASSERT_EQ_FMT(0, feed.closes.calls, "%d");
    plant_flow(&l, 1, flow_dst, real);
    feed.closes.sent = 1;
    firc_fake_ipt_refuse_rules_containing(l.fake6, "-j REDIRECT");
    ASSERT(spoil_redir6(&l));
    ASSERT_EQ(FIRC_OK, firc_app_rebuild_netfilter_kind(l.app, NULL, false));
    ASSERT_EQ_FMT(1, feed.closes.calls, "%d");
    ASSERT_EQ(3, feed.closes.dev);
    ASSERT_EQ_FMT((size_t)2, feed.closes.n, "%zu");
    ASSERT(closed6(&feed.closes, "fd37::", 64));
    ASSERT(closed6(&feed.closes, "2001:db8:81::", 48));
    ASSERT_FALSEm("the group's IPv4 flow lives", fake_ct_deleted(l.ctk, real, 4));
    ASSERT_EQ(FIRC_OK, firc_app_rebuild_netfilter_kind(l.app, NULL, false));
    ASSERT_EQ_FMTm("once, not every pass", 1, feed.closes.calls, "%d");
    ASSERT(firc_app_remove_group_by_id(l.app, tag_id(1)));
    ASSERT_EQ(FIRC_OK, firc_app_rebuild_netfilter_kind(l.app, NULL, false));
    ASSERT_EQ_FMT(2, feed.closes.calls, "%d");
    firc_app_ktcp_closed(l.app, 3);
    ASSERT_FALSEm("the first ack is the IPv6 close's", fake_ct_deleted(l.ctk, real, 4));
    firc_app_ktcp_closed(l.app, 3);
    ASSERT(fake_ct_deleted(l.ctk, real, 4));
    locked_app_down(&l);
    PASS();
}

TEST a_child_that_lost_ipv6_is_told_of_no_close(void) {
    locked_app_t l;
    feed_t feed;
    fakes_t a, b;
    ASSERT(feed_up(&l, NULL, &feed, &a, &b));
    ASSERT_EQ(FIRC_OK, firc_app_rebuild_netfilter_kind(l.app, NULL, true));
    set_devs(l.app, k_two_ports, k_no_v6, k_no_v6);
    ASSERT_EQ(FIRC_OK, firc_app_rebuild_netfilter_kind(l.app, NULL, false));
    ASSERT(redir6_is(&l, false));
    ASSERT(redir4_is_whole(&l));
    ASSERT_EQ_FMT((size_t)0, image_pairs(&l, 3, 16), "%zu");
    ASSERT_EQ_FMT(0, feed.closes.calls, "%d");
    set_devs(l.app, k_two_ports, k_no_v6, k_third);
    ASSERT_EQ(FIRC_OK, firc_app_rebuild_netfilter_kind(l.app, NULL, false));
    ASSERT(redir6_is(&l, true));
    ASSERT_EQ_FMT((size_t)1, image_pairs(&l, 3, 16), "%zu");
    locked_app_down(&l);
    PASS();
}

TEST the_map_is_full_per_tunnel_and_not_for_all(void) {
    locked_app_t l;
    feed_t feed;
    fakes_t a, b;
    g_app_max_names = 40000;
    bool up = feed_up(&l, NULL, &feed, &a, &b);
    g_app_max_names = 64;
    ASSERT(up);
    char gid[FIRC_ID_STR_LEN];
    firc_id_format(tag_id(1), gid);
    const firc_ip_t reals[] = {{{93, 184, 216, 34}, 4}, k_real6};
    for (unsigned i = 0; i < FIRC_KTCP_MAP_MAX / 2; i++) {
        char name[32];
        snprintf(name, sizeof name, "n%u.example", i);
        firc_ip_t f4, f6;
        ASSERT_EQ(FIRC_OK, firc_fakeip_get(l.pool, name, gid, (int64_t)time(NULL), &f4, &f6));
        ASSERT_EQ(FIRC_OK, firc_fakeip_set_reals(l.pool, name, gid, TNOW, reals, 2, NULL));
    }
    ASSERT_EQ(FIRC_OK, firc_app_refresh_pool_snapshot(l.app));
    uint64_t mark = journal_mark();
    ASSERT_EQ(FIRC_OK, firc_app_rebuild_netfilter_kind(l.app, NULL, false));
    ASSERT_EQ_FMT((size_t)FIRC_KTCP_MAP_MAX, image_pairs(&l, 3, 4) + image_pairs(&l, 3, 16), "%zu");
    ASSERT_EQ_FMTm("the full map of tunvless3 costs tunvless4 nothing", (size_t)1, image_pairs(&l, 4, 4), "%zu");
    ASSERT_EQ_FMT((size_t)1, journal_count_at(mark, FIRC_LOG_WARN, "kernel TCP map of tunvless3 is full at 65536 addresses"),
                  "%zu");
    ASSERT_EQ_FMT((size_t)0, journal_count_at(mark, FIRC_LOG_WARN, "kernel TCP map of tunvless4"), "%zu");
    locked_app_down(&l);
    PASS();
}

static bool closing_up_by_hand(locked_app_t *l, close_rec_t *rec, const char *const *subnets, size_t n) {
    if (!locked_app_up_no_committer(l)) { return false; }
    fake_rtnl_set_link_flags(l->kernel, 0x1 | 0x10);
    firc_app_set_running(l->app, true);
    attach_close(l, rec);
    firc_ip_t fake = {{0}, 0};
    return firc_app_add_group(l->app, tunnel_subnet_group(1, "tunvless3", subnets, n)) == FIRC_OK &&
           issue_unwritten(l, "a.example", 1, &fake) && firc_app_rebuild_netfilter_kind(l->app, NULL, false) == FIRC_OK;
}

/* Catches: without a committer, a narrowing that flushes at once but leaves the close to no pass at all. */
TEST without_a_committer_a_narrowing_closes_at_once(void) {
    locked_app_t l;
    close_rec_t rec;
    ASSERT(locked_app_up_no_committer(&l));
    fake_rtnl_set_link_flags(l.kernel, 0x1 | 0x10);
    firc_app_set_running(l.app, true);
    attach_close(&l, &rec);
    char *two[] = {k_dev_a, k_dev_b}, *one[] = {k_dev_a};
    firc_group_t *wide = selector_group(1, two, 2, NULL, 0), *narrow = selector_group(1, one, 1, NULL, 0);
    firc_group_t *both[] = {wide, narrow};
    for (size_t i = 0; i < 2; i++) {
        free(both[i]->iface);
        both[i]->iface = strdup("tunvless3");
        firc_group_add_rule(both[i], edit_rule(FIRC_RULE_SUBNET, "10.1.0.0/16"));
    }
    ASSERT_EQ(FIRC_OK, firc_app_add_group(l.app, wide));
    firc_ip_t fake = {{0}, 0};
    ASSERT(issue_unwritten(&l, "a.example", 1, &fake));
    ASSERT_EQ(FIRC_OK, firc_app_update_group(l.app, tag_id(1), narrow));
    ASSERT_EQ_FMT(1, rec.calls, "%d");
    ASSERT(closed(&rec, 198, 18, 0, 0, 24));
    ASSERT(closed(&rec, 10, 1, 0, 0, 16));
    locked_app_down(&l);
    PASS();
}

/* Catches: without a committer, a lost prefix swept at once but its redirected flows never closed. */
TEST without_a_committer_a_lost_prefix_closes_at_once(void) {
    static const char *const both[] = {"10.1.0.0/16", "10.2.0.0/16"};
    locked_app_t l;
    close_rec_t rec;
    ASSERT(closing_up_by_hand(&l, &rec, both, 2));
    firc_ruleset_t *rs = firc_app_find_group_by_id(l.app, tag_id(1));
    firc_group_t *live = firc_ruleset_group_mut(rs);
    for (size_t i = 0; i < live->n_rules; i++) { firc_rule_free(live->rules[i]); }
    free(live->rules);
    live->rules = NULL;
    live->n_rules = 0;
    firc_group_add_rule(live, edit_rule(FIRC_RULE_DOMAIN, "a.example"));
    firc_group_add_rule(live, edit_rule(FIRC_RULE_SUBNET, "10.2.0.0/16"));
    ASSERT_EQ(FIRC_OK, firc_app_sync_group(l.app, rs));
    ASSERT_EQ_FMT(1, rec.calls, "%d");
    ASSERT_EQ_FMT((size_t)1, rec.n, "%zu");
    ASSERT(closed(&rec, 10, 1, 0, 0, 16));
    locked_app_down(&l);
    PASS();
}

TEST a_miss_from_a_device_past_the_table_answers_nothing(void) {
    locked_app_t l;
    ktcp_rec_t krec;
    firc_ip_t f1 = {{0}, 0};
    ASSERT(ktcp_up(&l, NULL, &krec, &f1));
    firc_ip_t real = {{0}, 0};
    ASSERT_FALSE(firc_app_ktcp_real_of(l.app, FIRC_KTCP_DEVICES, &f1, &real));
    ASSERT_FALSE(firc_app_ktcp_real_of(l.app, 255, &f1, &real));
    ASSERTm("fixture: the same fake answers for its own device", firc_app_ktcp_real_of(l.app, 3, &f1, &real));
    locked_app_down(&l);
    PASS();
}

static unsigned up_links(const char *name) {
    if (strcmp(name, "up0") == 0) { return 7; }
    if (strcmp(name, "up1") == 0) { return 8; }
    return if_nametoindex(name);
}

static firc_group_t *listed_group(uint8_t tag, const char *rule) {
    firc_group_t *g = activation_group(tag, rule, NULL, NULL);
    const char *const names[] = {"up0", "up1"};
    firc_group_set_ifaces(g, names, 2);
    return g;
}

static size_t routes_via(locked_app_t *l, uint16_t type, uint32_t oif) {
    fake_rtnl_msg_t m[256];
    size_t n = fake_rtnl_messages(l->kernel, m, 256), c = 0;
    for (size_t i = 0; i < n; i++) {
        if (m[i].type == type && m[i].rtm_type == RTN_UNICAST && m[i].oif == oif &&
            m[i].priority == FIRC_IFACE_ROUTE_METRIC) {
            c++;
        }
    }
    return c;
}

static firc_ifchoice_t g_pick;
static firc_ifchoice_t fixed_pick(void *ud, const firc_group_t *g) {
    (void)ud;
    (void)g;
    return g_pick;
}

static bool listed_up(locked_app_t *l) {
    if (!locked_app_up(l)) { return false; }
    fake_rtnl_set_link_flags(l->kernel, 0x1 | 0x10);
    firc_rtnl_set_nametoindex_for_test(up_links);
    firc_app_set_running(l->app, true);
    return firc_app_add_group(l->app, listed_group(1, "a.example")) == FIRC_OK && first_pass_done(l);
}

static void listed_down(locked_app_t *l) {
    locked_app_down(l);
    firc_rtnl_set_nametoindex_for_test(NULL);
    g_pick = (firc_ifchoice_t){0, false};
}

static const firc_id_t k_g1 = {{1, 1, 1, 1}};

TEST a_move_replaces_the_default_and_writes_no_rule(void) {
    locked_app_t l;
    ASSERT(listed_up(&l));
    ASSERT_EQ_FMT((size_t)1, routes_via(&l, RTM_NEWROUTE, 7), "%zu");
    size_t writes = firc_fake_ipt_writes(l.fake);
    firc_app_nf_enter(l.app);
    uint64_t change = firc_app_nf_change_for_test(l.app);
    firc_app_nf_leave(l.app);
    ASSERT_EQ(FIRC_OK, firc_app_move_group(l.app, k_g1, 1, false));
    ASSERT_EQ_FMT((size_t)1, routes_via(&l, RTM_DELROUTE, 7), "%zu");
    ASSERT_EQ_FMT((size_t)1, routes_via(&l, RTM_NEWROUTE, 8), "%zu");
    ASSERT_EQ_FMTm("no rule written", writes, firc_fake_ipt_writes(l.fake), "%zu");
    firc_app_nf_enter(l.app);
    uint64_t after = firc_app_nf_change_for_test(l.app);
    firc_app_nf_leave(l.app);
    ASSERT_EQm("no pass asked for", change, after);
    const uint8_t one[4] = {198, 18, 0, 5};
    fake_ct_add(l.ctk, AF_INET, k_flow_src, k_flow_dst, one, field_of(&l, 1) | FIRC_MARK_HANDLED);
    ASSERT_EQ(FIRC_ERR_INVAL, firc_app_move_group(l.app, k_g1, 2, false));
    ASSERT_FALSEm("a refused move leaves the flows", fake_ct_deleted(l.ctk, one, 4));
    ASSERT_EQ(FIRC_ERR_NOENT, firc_app_move_group(l.app, (firc_id_t){{9, 9, 9, 9}}, 0, false));
    firc_group_t *off = listed_group(3, "c.example");
    off->enable = false;
    ASSERT_EQ(FIRC_OK, firc_app_add_group(l.app, off));
    ASSERT_EQm("not routed", FIRC_ERR_NOENT, firc_app_move_group(l.app, (firc_id_t){{3, 3, 3, 3}}, 1, false));
    listed_down(&l);
    PASS();
}

TEST a_move_whose_route_was_refused_is_written_on_the_next_ask(void) {
    locked_app_t l;
    ASSERT(listed_up(&l));
    fake_rtnl_fail_next_of(l.kernel, RTM_NEWROUTE, ENETUNREACH);
    ASSERT(firc_app_move_group(l.app, k_g1, 1, false) != FIRC_OK);
    ASSERT_FALSEm("fixture: the insert met the refusal", fake_rtnl_failure_armed(l.kernel));
    ASSERT_FALSE(firc_ruleset_has_iface_route(firc_app_find_group_by_id(l.app, k_g1), AF_INET));
    size_t asked = routes_via(&l, RTM_NEWROUTE, 8);
    ASSERT_EQ(FIRC_OK, firc_app_move_group(l.app, k_g1, 1, false));
    ASSERT_EQ_FMTm("the second ask writes the default the first could not", asked + 1, routes_via(&l, RTM_NEWROUTE, 8),
                   "%zu");
    ASSERT(firc_ruleset_has_iface_route(firc_app_find_group_by_id(l.app, k_g1), AF_INET));
    listed_down(&l);
    PASS();
}

TEST a_move_flushes_the_group_s_flows_by_mark(void) {
    locked_app_t l;
    ASSERT(listed_up(&l));
    const uint8_t one[4] = {198, 18, 0, 5};
    fake_ct_add(l.ctk, AF_INET, k_flow_src, k_flow_dst, one, field_of(&l, 1) | FIRC_MARK_HANDLED);
    ASSERT_EQ(FIRC_OK, firc_app_move_group(l.app, k_g1, 1, false));
    ASSERT(fake_ct_deleted(l.ctk, one, 4));
    listed_down(&l);
    PASS();
}

TEST a_move_drops_the_group_s_resolver_pools_and_cache(void) {
    g_app_proxy = PROXY_SENTINEL;
    g_closed.n = 0;
    locked_app_t l;
    ASSERT(locked_app_up_no_committer(&l));
    fake_rtnl_set_link_flags(l.kernel, 0x1 | 0x10);
    firc_rtnl_set_nametoindex_for_test(up_links);
    firc_app_set_running(l.app, true);
    ASSERT_EQ(FIRC_OK, firc_app_add_group(l.app, listed_group(1, "a.example")));
    size_t before = id_log_count(&g_closed, k_g1);
    ASSERT_EQ(FIRC_OK, firc_app_move_group(l.app, k_g1, 1, false));
    ASSERT(id_log_count(&g_closed, k_g1) > before);
    before = id_log_count(&g_closed, k_g1);
    ASSERT_EQ(FIRC_OK, firc_app_move_group(l.app, k_g1, 1, true));
    ASSERTm("a block on the same entry closes them too", id_log_count(&g_closed, k_g1) > before);
    listed_down(&l);
    PASS();
}

TEST a_refused_rewrite_of_the_same_route_keeps_the_resolver_pools(void) {
    g_app_proxy = PROXY_SENTINEL;
    g_closed.n = 0;
    locked_app_t l;
    ASSERT(locked_app_up_no_committer(&l));
    fake_rtnl_set_link_flags(l.kernel, 0x1 | 0x10);
    firc_rtnl_set_nametoindex_for_test(up_links);
    firc_app_set_running(l.app, true);
    ASSERT_EQ(FIRC_OK, firc_app_add_group(l.app, listed_group(1, "a.example")));
    fake_rtnl_fail_next_of(l.kernel, RTM_NEWROUTE, ENETUNREACH);
    ASSERT(firc_app_move_group(l.app, k_g1, 1, false) != FIRC_OK);
    size_t closed = id_log_count(&g_closed, k_g1);
    ASSERT(closed > 0);
    fake_rtnl_fail_next_of(l.kernel, RTM_NEWROUTE, ENETUNREACH);
    ASSERT(firc_app_move_group(l.app, k_g1, 1, false) != FIRC_OK);
    ASSERT_FALSEm("fixture: the rewrite met the refusal", fake_rtnl_failure_armed(l.kernel));
    ASSERT_EQ_FMT(closed, id_log_count(&g_closed, k_g1), "%zu");
    listed_down(&l);
    PASS();
}

TEST a_move_drops_the_teardown_flush_queued_on_the_entry_it_left(void) {
    locked_app_t l;
    ASSERT(listed_up(&l));
    firc_app_nf_enter(l.app);
    ASSERT_EQ(FIRC_OK, firc_app_update_group(l.app, k_g1, listed_group(1, "a.example")));
    ASSERT_EQ(FIRC_OK, firc_app_move_group(l.app, k_g1, 1, false));
    const uint8_t one[4] = {198, 18, 0, 5};
    fake_ct_add(l.ctk, AF_INET, k_flow_src, k_flow_dst, one, field_of(&l, 1) | FIRC_MARK_HANDLED);
    firc_app_pay_flushes_for_test(l.app, firc_app_nf_change_for_test(l.app));
    firc_app_nf_leave(l.app);
    ASSERT_FALSEm("a flow opened on up1 after the move", fake_ct_deleted(l.ctk, one, 4));
    listed_down(&l);
    PASS();
}

TEST a_moved_group_resolves_through_its_active_entry_s_firmware_resolvers(void) {
    firc_kn_iface_resolvers_t *items = calloc(1, sizeof(*items));
    ASSERT(items != NULL);
    snprintf(items[0].iface, sizeof(items[0].iface), "%s", "up1");
    ASSERT_EQ(FIRC_RESOLVER_ADDR_OK, firc_resolver_addr_parse("9.9.9.9", &items[0].servers[0]));
    items[0].n = 1;
    firc_kn_resolver_map_t m = {.items = items, .n = 1};
    firc_kn_resolvers_t *resolvers = firc_kn_resolvers_start(NULL, 30, NULL, NULL);
    ASSERT(resolvers != NULL);
    firc_kn_resolvers_swap(resolvers, &m);
    g_app_resolvers = resolvers;
    locked_app_t l;
    ASSERT(listed_up(&l));
    firc_resolve_route_t r;
    ASSERT(firc_resolve_router_route(l.router, k_g1, &r));
    ASSERT_STR_EQ("up0", r.iface);
    ASSERT_EQ(FIRC_RESOLVE_SOURCE_NONE, r.source);
    ASSERT_EQ(FIRC_OK, firc_app_move_group(l.app, k_g1, 1, false));
    ASSERT(firc_resolve_router_route(l.router, k_g1, &r));
    ASSERT_STR_EQ("up1", r.iface);
    ASSERT_EQ(FIRC_RESOLVE_SOURCE_FIRMWARE, r.source);
    ASSERT_EQ((size_t)1, r.n_servers);
    ASSERT_EQ(9, r.servers[0].ip.b[0]);
    ASSERT(firc_resolve_route_usable(&r));
    listed_down(&l);
    firc_kn_resolvers_stop(resolvers);
    PASS();
}

TEST a_blocked_group_has_no_resolver_until_it_is_unblocked(void) {
    firc_kn_iface_resolvers_t *items = calloc(1, sizeof(*items));
    ASSERT(items != NULL);
    snprintf(items[0].iface, sizeof(items[0].iface), "%s", "up0");
    ASSERT_EQ(FIRC_RESOLVER_ADDR_OK, firc_resolver_addr_parse("9.9.9.9", &items[0].servers[0]));
    items[0].n = 1;
    firc_kn_resolver_map_t m = {.items = items, .n = 1};
    firc_kn_resolvers_t *resolvers = firc_kn_resolvers_start(NULL, 30, NULL, NULL);
    ASSERT(resolvers != NULL);
    firc_kn_resolvers_swap(resolvers, &m);
    g_app_resolvers = resolvers;
    locked_app_t l;
    ASSERT(listed_up(&l));
    const firc_group_t *g = firc_ruleset_group(firc_app_find_group_by_id(l.app, k_g1));
    firc_app_resolver_info_t info;
    firc_app_group_resolver(l.app, g, &info);
    ASSERT_EQ(FIRC_RESOLVE_SOURCE_FIRMWARE, info.source);
    ASSERT_EQ_FMT((size_t)1, info.n_servers, "%zu");
    ASSERT_EQ(FIRC_OK, firc_app_move_group(l.app, k_g1, 0, true));
    firc_app_group_resolver(l.app, g, &info);
    ASSERT_EQ(FIRC_RESOLVE_SOURCE_NONE, info.source);
    ASSERT_EQ_FMT((size_t)0, info.n_servers, "%zu");
    firc_resolve_route_t r;
    ASSERT(firc_resolve_router_route(l.router, k_g1, &r));
    ASSERTm("no leg is sent into the blackhole", r.blackhole);
    ASSERT_EQ(FIRC_OK, firc_app_move_group(l.app, k_g1, 0, false));
    firc_app_group_resolver(l.app, g, &info);
    ASSERT_EQ(FIRC_RESOLVE_SOURCE_FIRMWARE, info.source);
    ASSERT_EQ_FMT((size_t)1, info.n_servers, "%zu");
    listed_down(&l);
    firc_kn_resolvers_stop(resolvers);
    PASS();
}

TEST every_entry_dead_leaves_the_blackhole_and_says_no_interface(void) {
    locked_app_t l;
    ASSERT(listed_up(&l));
    ASSERT_STR_EQ("live", live_reason(&l, 1));
    ASSERT_EQ(FIRC_OK, firc_app_move_group(l.app, k_g1, 0, true));
    ASSERT_EQ_FMT((size_t)1, routes_via(&l, RTM_DELROUTE, 7), "%zu");
    ASSERT_STR_EQ("no-interface", live_reason(&l, 1));
    const uint8_t one[4] = {198, 18, 0, 5};
    fake_ct_add(l.ctk, AF_INET, k_flow_src, k_flow_dst, one, field_of(&l, 1) | FIRC_MARK_HANDLED);
    ASSERT_EQ(FIRC_OK, firc_app_move_group(l.app, k_g1, 0, false));
    ASSERT_EQ_FMT((size_t)2, routes_via(&l, RTM_NEWROUTE, 7), "%zu");
    ASSERT_FALSEm("back on the same entry: its flows are its own", fake_ct_deleted(l.ctk, one, 4));
    ASSERT_STR_EQ("live", live_reason(&l, 1));
    listed_down(&l);
    PASS();
}

TEST an_edit_on_the_second_entry_keeps_it_and_its_flows(void) {
    locked_app_t l;
    ASSERT(locked_app_up(&l));
    fake_rtnl_set_link_flags(l.kernel, 0x1 | 0x10);
    firc_rtnl_set_nametoindex_for_test(up_links);
    firc_app_set_running(l.app, true);
    firc_app_ifaces_t hooks = {.pick = fixed_pick};
    g_pick = (firc_ifchoice_t){1, false};
    firc_app_set_ifaces(l.app, &hooks);
    ASSERT_EQ(FIRC_OK, firc_app_add_group(l.app, listed_group(1, "a.example")));
    ASSERT(first_pass_done(&l));
    ASSERT_EQ_FMT((size_t)0, routes_via(&l, RTM_NEWROUTE, 7), "%zu");
    const uint8_t one[4] = {198, 18, 0, 5};
    fake_ct_add(l.ctk, AF_INET, k_flow_src, k_flow_dst, one, field_of(&l, 1) | FIRC_MARK_HANDLED);
    uint64_t started = firc_app_nf_passes_for_test(l.app);
    ASSERT_EQ(FIRC_OK, firc_app_update_group(l.app, k_g1, listed_group(1, "a.example")));
    ASSERT(wait_written_after(&l, started));
    ASSERT_EQ_FMTm("the edit came back on up1", (size_t)0, routes_via(&l, RTM_NEWROUTE, 7), "%zu");
    ASSERT_FALSEm("and kept the flows up1 carries", fake_ct_deleted(l.ctk, one, 4));
    g_pick = (firc_ifchoice_t){0, false};
    started = firc_app_nf_passes_for_test(l.app);
    ASSERT_EQ(FIRC_OK, firc_app_update_group(l.app, k_g1, listed_group(1, "a.example")));
    ASSERT(wait_written_after(&l, started));
    ASSERTm("an edit that lands on up0 pays the flush queued on up1", fake_ct_deleted(l.ctk, one, 4));
    firc_app_set_ifaces(l.app, NULL);
    listed_down(&l);
    PASS();
}

TEST live_reads_the_active_entry_s_tunnel(void) {
    locked_app_t l;
    ASSERT(listed_up(&l));
    firc_app_set_tunnel_down(l.app, fake_tunnel_down, NULL);
    g_tun_down_iface = "up1";
    ASSERT_STR_EQ("live", live_reason(&l, 1));
    ASSERT_EQ(FIRC_OK, firc_app_move_group(l.app, k_g1, 1, false));
    ASSERT_STR_EQ("tunnel-down", live_reason(&l, 1));
    g_tun_down_iface = NULL;
    ASSERT_STR_EQ("live", live_reason(&l, 1));
    firc_app_set_tunnel_down(l.app, NULL, NULL);
    listed_down(&l);
    PASS();
}

static unsigned up0_only(const char *name) {
    return strcmp(name, "up1") == 0 ? 0 : up_links(name);
}

TEST live_reads_the_active_entry_s_link(void) {
    locked_app_t l;
    ASSERT(listed_up(&l));
    firc_rtnl_set_nametoindex_for_test(up0_only);
    ASSERT_STR_EQm("up1 gone, the group is on up0", "live", live_reason(&l, 1));
    firc_rtnl_set_nametoindex_for_test(up_links);
    ASSERT_EQ(FIRC_OK, firc_app_move_group(l.app, k_g1, 1, false));
    firc_rtnl_set_nametoindex_for_test(up0_only);
    ASSERT_STR_EQ("no-interface", live_reason(&l, 1));
    listed_down(&l);
    PASS();
}

static unsigned tun_links(const char *name) {
    if (strcmp(name, "tunvless0") == 0) { return 9; }
    if (strcmp(name, "tunvless1") == 0) { return 10; }
    return up_links(name);
}

static bool redirected_listed_up_ex(locked_app_t *l, close_rec_t *rec, const char *const *names, size_t n,
                                    bool committer) {
    if (!(committer ? locked_app_up(l) : locked_app_up_no_committer(l))) { return false; }
    fake_rtnl_set_link_flags(l->kernel, 0x1 | 0x10);
    firc_rtnl_set_nametoindex_for_test(tun_links);
    firc_app_set_running(l->app, true);
    memset(rec, 0, sizeof(*rec));
    rec->sent = 1;
    firc_app_ktcp_sink_t sink = {.pushed = NULL, .close = rec_close, .ud = rec};
    firc_app_set_ktcp_sink(l->app, &sink);
    uint16_t ports[FIRC_KTCP_DEVICES] = {0};
    ports[0] = 3600;
    set_ports(l->app, ports);
    firc_group_t *g = activation_group(1, "a.example", NULL, NULL);
    firc_group_set_ifaces(g, names, n);
    firc_ip_t fake = {{0}, 0};
    return firc_app_add_group(l->app, g) == FIRC_OK && (!committer || first_pass_done(l)) &&
           issue_unwritten(l, "a.example", 1, &fake);
}

static bool redirected_listed_up(locked_app_t *l, close_rec_t *rec, const char *const *names, size_t n) {
    return redirected_listed_up_ex(l, rec, names, n, true);
}

static uint64_t nf_change_now(locked_app_t *l) {
    firc_app_nf_enter(l->app);
    uint64_t change = firc_app_nf_change_for_test(l->app);
    firc_app_nf_leave(l->app);
    return change;
}

static bool nat_has(locked_app_t *l, const char *needle) {
    firc_app_nf_enter(l->app);
    char *nat = firc_fake_ipt_print(l->fake, "nat");
    firc_app_nf_leave(l->app);
    bool has = nat != NULL && strstr(nat, needle) != NULL;
    free(nat);
    return has;
}

/* Catches: a move onto a redirected tunnel leaving the group's TCP outside the redirect until an unrelated pass. */
TEST a_move_onto_a_redirected_tunnel_asks_for_a_pass_and_stages_its_redir(void) {
    static const char *const names[] = {"up0", "tunvless0"};
    locked_app_t l;
    close_rec_t rec;
    ASSERT(redirected_listed_up(&l, &rec, names, 2));
    ASSERT_FALSEm("fixture: no redirect on up0", nat_has(&l, "-j REDIRECT"));
    char want[128];
    snprintf(want, sizeof(want), "-A FIRC_REDIR -p tcp -m mark --mark 0x%x/0x40ff0000 -j REDIRECT --to-ports 3600",
             0x40000000u | field_of(&l, 1));
    firc_app_nf_enter(l.app);
    uint64_t change = firc_app_nf_change_for_test(l.app);
    uint64_t started = firc_app_nf_passes_for_test(l.app);
    firc_err_t moved = firc_app_move_group(l.app, k_g1, 1, false);
    uint64_t after = firc_app_nf_change_for_test(l.app);
    firc_app_nf_leave(l.app);
    ASSERT_EQ(FIRC_OK, moved);
    ASSERTm("a pass asked for", after > change);
    ASSERT(wait_written_after(&l, started));
    ASSERT(nat_has(&l, want));
    listed_down(&l);
    PASS();
}

TEST a_move_off_a_redirected_tunnel_closes_before_it_flushes(void) {
    static const char *const names[] = {"tunvless0", "up0"};
    locked_app_t l;
    close_rec_t rec;
    g_now_ms = 5000;
    g_app_mono = test_clock;
    ASSERT(redirected_listed_up(&l, &rec, names, 2));
    const uint8_t one[4] = {198, 18, 0, 5};
    plant_flow(&l, 1, one, one);
    firc_app_nf_enter(l.app);
    uint64_t started = firc_app_nf_passes_for_test(l.app);
    firc_err_t moved = firc_app_move_group(l.app, k_g1, 1, false);
    firc_app_nf_leave(l.app);
    ASSERT_EQ(FIRC_OK, moved);
    ASSERT_FALSEm("no flush at the move", fake_ct_deleted(l.ctk, one, 4));
    ASSERT(wait_written_after(&l, started));
    close_rec_t r = close_seen(&l, &rec);
    ASSERT_EQ_FMT(1, r.calls, "%d");
    ASSERT_EQ(0, r.dev);
    ASSERT_EQ_FMT((size_t)2, r.n, "%zu");
    ASSERTm("its chunk", closed(&r, 198, 18, 0, 0, 24));
    ASSERTm("its IPv6 chunk", closed6(&r, "fd37::", 64));
    ASSERT_FALSEm("no flush before the ack", fake_ct_deleted(l.ctk, one, 4));
    firc_app_ktcp_closed(l.app, 0);
    ASSERTm("paid on the ack", fake_ct_deleted(l.ctk, one, 4));
    listed_down(&l);
    PASS();
}

/* Catches: a move that touches no redirected device asking for a pass, a portless tunnel counted as redirected. */
TEST a_move_between_plain_interfaces_still_asks_for_no_pass(void) {
    static const char *const names[] = {"up0", "up1", "tunvless1"};
    locked_app_t l;
    close_rec_t rec;
    ASSERT(redirected_listed_up(&l, &rec, names, 3));
    for (size_t to = 1; to < 3; to++) {
        const uint8_t one[4] = {198, 18, 0, (uint8_t)(5 + to)};
        plant_flow(&l, 1, one, one);
        uint64_t change = nf_change_now(&l);
        ASSERT_EQ(FIRC_OK, firc_app_move_group(l.app, k_g1, to, false));
        ASSERT_EQ_FMTm("no pass asked for", change, nf_change_now(&l), "%" PRIu64);
        ASSERTm("flushed at the move", fake_ct_deleted(l.ctk, one, 4));
    }
    ASSERT_EQ_FMT(0, close_seen(&l, &rec).calls, "%d");
    listed_down(&l);
    PASS();
}

/* Catches: a move off a redirected tunnel and back before the pass closing or flushing flows that never left it. */
TEST a_move_back_before_the_pass_flushes_nothing(void) {
    static const char *const names[] = {"tunvless0", "up0"};
    locked_app_t l;
    close_rec_t rec;
    ASSERT(redirected_listed_up(&l, &rec, names, 2));
    const uint8_t one[4] = {198, 18, 0, 5};
    plant_flow(&l, 1, one, one);
    firc_app_nf_enter(l.app);
    uint64_t started = firc_app_nf_passes_for_test(l.app);
    ASSERT_EQ(FIRC_OK, firc_app_move_group(l.app, k_g1, 1, false));
    ASSERT_EQ(FIRC_OK, firc_app_move_group(l.app, k_g1, 0, false));
    firc_app_nf_leave(l.app);
    ASSERT(wait_written_after(&l, started));
    ASSERT_EQ_FMT(0, close_seen(&l, &rec).calls, "%d");
    ASSERT_FALSE(fake_ct_deleted(l.ctk, one, 4));
    listed_down(&l);
    PASS();
}

/* Catches: a plain move after a move off a redirected tunnel, before the pass, dropping the queued close. */
TEST a_second_move_before_the_pass_keeps_the_tunnel_s_close(void) {
    static const char *const names[] = {"tunvless0", "up0", "up1"};
    locked_app_t l;
    close_rec_t rec;
    g_now_ms = 5000;
    g_app_mono = test_clock;
    ASSERT(redirected_listed_up(&l, &rec, names, 3));
    const uint8_t one[4] = {198, 18, 0, 5};
    plant_flow(&l, 1, one, one);
    firc_app_nf_enter(l.app);
    uint64_t started = firc_app_nf_passes_for_test(l.app);
    firc_err_t first = firc_app_move_group(l.app, k_g1, 1, false);
    firc_err_t second = firc_app_move_group(l.app, k_g1, 2, false);
    bool early = fake_ct_deleted(l.ctk, one, 4);
    firc_app_nf_leave(l.app);
    ASSERT_EQ(FIRC_OK, first);
    ASSERT_EQ(FIRC_OK, second);
    ASSERT_FALSEm("no flush at the moves", early);
    ASSERT(wait_written_after(&l, started));
    close_rec_t r = close_seen(&l, &rec);
    ASSERT_EQ_FMT(1, r.calls, "%d");
    ASSERT_EQ(0, r.dev);
    ASSERTm("its chunk", closed(&r, 198, 18, 0, 0, 24));
    ASSERT_FALSEm("no flush before the ack", fake_ct_deleted(l.ctk, one, 4));
    firc_app_ktcp_closed(l.app, 0);
    ASSERTm("paid on the ack", fake_ct_deleted(l.ctk, one, 4));
    ASSERT_EQ_FMT(1, close_seen(&l, &rec).calls, "%d");
    listed_down(&l);
    PASS();
}

/* Catches: another group's flush queued on a redirected tunnel turning a plain move into a queued one. */
TEST another_group_s_queued_tunnel_flush_leaves_a_plain_move_immediate(void) {
    static const char *const names[] = {"up0", "up1"};
    locked_app_t l;
    close_rec_t rec;
    ASSERT(redirected_listed_up(&l, &rec, names, 2));
    uint64_t started = firc_app_nf_passes_for_test(l.app);
    ASSERT_EQ(FIRC_OK, firc_app_add_group(l.app, tunnel_group(2, "b.example", "tunvless0")));
    ASSERT(wait_written_after(&l, started));
    const uint8_t one[4] = {198, 18, 0, 5};
    plant_flow(&l, 1, one, one);
    firc_app_nf_enter(l.app);
    bool removed = firc_app_remove_group_by_id(l.app, tag_id(2));
    firc_err_t moved = firc_app_move_group(l.app, k_g1, 1, false);
    bool flushed = fake_ct_deleted(l.ctk, one, 4);
    firc_app_nf_leave(l.app);
    ASSERTm("fixture: the tunnel group's flush is queued", removed);
    ASSERT_EQ(FIRC_OK, moved);
    ASSERTm("flushed at the move", flushed);
    listed_down(&l);
    PASS();
}

/* Catches: without a committer, a move off a redirected tunnel flushing by mark with no close, or queueing a flush no pass will pay. */
TEST without_a_committer_a_move_off_a_redirected_tunnel_closes_at_once(void) {
    static const char *const names[] = {"tunvless0", "up0"};
    locked_app_t l;
    close_rec_t rec;
    g_now_ms = 5000;
    g_app_mono = test_clock;
    ASSERT(redirected_listed_up_ex(&l, &rec, names, 2, false));
    const uint8_t one[4] = {198, 18, 0, 5};
    plant_flow(&l, 1, one, one);
    ASSERT_EQ(FIRC_OK, firc_app_move_group(l.app, k_g1, 1, false));
    ASSERT_EQ_FMT(1, rec.calls, "%d");
    ASSERT_EQ(0, rec.dev);
    ASSERT(closed(&rec, 198, 18, 0, 0, 24));
    ASSERT_FALSEm("no flush before the ack", fake_ct_deleted(l.ctk, one, 4));
    firc_app_ktcp_closed(l.app, 0);
    ASSERTm("paid on the ack", fake_ct_deleted(l.ctk, one, 4));
    listed_down(&l);
    PASS();
}

static int g_hooked;
static int64_t g_hooked_interval;
static int64_t g_hooked_timeout;
static char g_hooked_url[300];
static void record_settings(void *ud, const firc_app_config_t *run) {
    (void)ud;
    g_hooked++;
    snprintf(g_hooked_url, sizeof g_hooked_url, "%s", run->check.url != NULL ? run->check.url : "");
    g_hooked_interval = run->check.interval;
    g_hooked_timeout = run->check.timeout;
}

TEST a_live_check_setting_reaches_the_watcher(void) {
    locked_app_t l;
    ASSERT(locked_app_up(&l));
    firc_app_ifaces_t hooks = {.settings = record_settings};
    firc_app_set_ifaces(l.app, &hooks);
    g_hooked = 0;
    firc_app_config_t next;
    memset(&next, 0, sizeof(next));
    ASSERT_EQ(FIRC_OK, firc_app_config_copy(&next, firc_app_saved_settings(l.app)));
    next.check.interval = 45 * FIRC_DURATION_SEC;
    bool applied[FIRC_SETTINGS_COUNT];
    firc_err_t live = FIRC_OK;
    ASSERT_EQ(FIRC_OK, firc_app_put_settings(l.app, &next, NULL, applied, &live));
    ASSERT_EQ(1, g_hooked);
    ASSERT_EQ(45 * FIRC_DURATION_SEC, g_hooked_interval);
    firc_app_config_t file;
    memset(&file, 0, sizeof(file));
    ASSERT_EQ(FIRC_OK, firc_app_config_copy(&file, firc_app_saved_settings(l.app)));
    file.check.timeout = 3 * FIRC_DURATION_SEC;
    ASSERT_EQ(FIRC_OK, firc_app_reload_settings(l.app, &file, applied));
    firc_app_config_clear(&file);
    ASSERT_EQ(2, g_hooked);
    ASSERT_EQ(3 * FIRC_DURATION_SEC, g_hooked_timeout);
    memset(&next, 0, sizeof(next));
    ASSERT_EQ(FIRC_OK, firc_app_config_copy(&next, firc_app_saved_settings(l.app)));
    next.dns_proxy.upstream.port = (uint16_t)(next.dns_proxy.upstream.port + 1);
    ASSERT_EQ(FIRC_OK, firc_app_put_settings(l.app, &next, NULL, applied, &live));
    ASSERT_EQm("the check resolves through the common upstream", 3, g_hooked);
    memset(&next, 0, sizeof(next));
    ASSERT_EQ(FIRC_OK, firc_app_config_copy(&next, firc_app_saved_settings(l.app)));
    next.dns_proxy.unmatched_ttl = next.dns_proxy.unmatched_ttl + FIRC_DURATION_SEC;
    ASSERT_EQ(FIRC_OK, firc_app_put_settings(l.app, &next, NULL, applied, &live));
    ASSERT_EQm("a setting the check does not read leaves it alone", 3, g_hooked);
    memset(&next, 0, sizeof(next));
    ASSERT_EQ(FIRC_OK, firc_app_config_copy(&next, firc_app_saved_settings(l.app)));
    firc_strset(&next.check.url, "http://saved.test/gen_204");
    ASSERT_EQ(FIRC_OK, firc_app_put_settings(l.app, &next, NULL, applied, &live));
    ASSERT_EQ(4, g_hooked);
    ASSERT_STR_EQ("http://saved.test/gen_204", g_hooked_url);
    memset(&file, 0, sizeof(file));
    ASSERT_EQ(FIRC_OK, firc_app_config_copy(&file, firc_app_saved_settings(l.app)));
    firc_strset(&file.check.url, "https://reloaded.test/");
    ASSERT_EQ(FIRC_OK, firc_app_reload_settings(l.app, &file, applied));
    firc_app_config_clear(&file);
    ASSERT_EQ(5, g_hooked);
    ASSERT_STR_EQ("https://reloaded.test/", g_hooked_url);
    firc_app_set_ifaces(l.app, NULL);
    locked_app_down(&l);
    PASS();
}

TEST a_failed_list_group_is_retried_when_its_second_entry_comes_up(void) {
    g_now_ms = 100000;
    g_app_mono = test_clock;
    locked_app_t l;
    ASSERT(locked_app_up(&l));
    fake_rtnl_set_link_flags(l.kernel, 0x1 | 0x10);
    firc_rtnl_set_nametoindex_for_test(up_links);
    ASSERT_EQ(FIRC_OK, firc_app_add_group(l.app, listed_group(2, "b.example")));
    fake_rtnl_fail_next_of(l.kernel, RTM_NEWRULE, EPERM);
    ASSERT_EQ(FIRC_OK, firc_app_start_groups(l.app, NULL));
    ASSERT_FALSEm("fixture: the refusal fired", fake_rtnl_failure_armed(l.kernel));
    ASSERT_STR_EQ("not-enabled", live_reason(&l, 2));
    g_now_ms += FIRC_APP_RETRY_MIN_MS;
    ASSERT(firc_app_retry_groups(l.app, "up1"));
    ASSERT(wait_written_after(&l, 0));
    ASSERT_STR_EQ("live", live_reason(&l, 2));
    listed_down(&l);
    PASS();
}

static void set_of(uint8_t tag, bool scratch, char *out, size_t cap) {
    snprintf(out, cap, "FIRC_%02x%02x%02x%02x%c4", tag, tag, tag, tag, scratch ? 'T' : 'S');
}

static firc_nf_prefix_t pfx4(uint8_t a, uint8_t b, uint8_t c, uint8_t d, uint8_t cidr) {
    firc_nf_prefix_t p = {.family = 4, .cidr = cidr, .addr = {a, b, c, d}};
    return p;
}

static firc_group_t *bare_group(uint8_t tag, const char *name, const char *const *subnets, size_t n) {
    char host[32];
    snprintf(host, sizeof(host), "t%u.example", (unsigned)tag);
    firc_group_t *g = named_group(tag, name, host, NULL, NULL);
    for (size_t i = 0; i < n; i++) { firc_group_add_rule(g, edit_rule(FIRC_RULE_SUBNET, subnets[i])); }
    return g;
}

static bool sets_up(locked_app_t *l) {
    if (!locked_app_up_no_committer(l)) { return false; }
    fake_rtnl_set_link_flags(l->kernel, 0x1 | 0x10);
    firc_app_set_running(l->app, true);
    return true;
}

static firc_err_t sets_pass(locked_app_t *l) { return firc_app_rebuild_netfilter_kind(l->app, NULL, false); }

static const char *const k_two_bare[] = {"10.1.0.0/16", "192.0.2.0/24"};

static bool two_bare_up(locked_app_t *l) {
    char s4[FIRC_SET_NAME_MAX];
    set_of(1, false, s4, sizeof(s4));
    return sets_up(l) && firc_app_add_group(l->app, bare_group(1, "g", k_two_bare, 2)) == FIRC_OK &&
           sets_pass(l) == FIRC_OK && fake_setnl_count(l->setk, s4) == 2;
}

TEST a_group_s_bare_prefixes_reach_the_kernel_as_a_set(void) {
    locked_app_t l;
    ASSERT(two_bare_up(&l));
    char s4[FIRC_SET_NAME_MAX];
    set_of(1, false, s4, sizeof(s4));
    firc_nf_prefix_t a = pfx4(10, 1, 0, 0, 16), b = pfx4(192, 0, 2, 0, 24);
    ASSERT_EQ_FMT((size_t)2, fake_setnl_count(l.setk, s4), "%zu");
    ASSERT(fake_setnl_contains(l.setk, s4, &a));
    ASSERT(fake_setnl_contains(l.setk, s4, &b));
    ASSERT_STR_EQ("live", live_reason(&l, 1));
    locked_app_down(&l);
    PASS();
}

TEST a_pass_with_unchanged_prefixes_sends_no_set_message(void) {
    locked_app_t l;
    ASSERT(two_bare_up(&l));
    size_t before = fake_setnl_messages(l.setk);
    ASSERT_EQ(FIRC_OK, sets_pass(&l));
    ASSERT_EQ(FIRC_OK, firc_app_rebuild_netfilter(l.app, NULL));
    ASSERT_EQ_FMT(before, fake_setnl_messages(l.setk), "%zu");
    locked_app_down(&l);
    PASS();
}

TEST a_put_with_the_same_prefixes_sends_no_set_message(void) {
    locked_app_t l;
    ASSERT(two_bare_up(&l));
    size_t before = fake_setnl_messages(l.setk);
    ASSERT_EQ(FIRC_OK, firc_app_update_group(l.app, tag_id(1), bare_group(1, "g", k_two_bare, 2)));
    ASSERT_EQ(FIRC_OK, sets_pass(&l));
    ASSERT_EQ_FMT(before, fake_setnl_messages(l.setk), "%zu");
    char s4[FIRC_SET_NAME_MAX];
    set_of(1, false, s4, sizeof(s4));
    ASSERT_EQ_FMT((size_t)2, fake_setnl_count(l.setk, s4), "%zu");
    locked_app_down(&l);
    PASS();
}

TEST a_put_swapping_one_prefix_for_another_rewrites_the_set(void) {
    locked_app_t l;
    ASSERT(two_bare_up(&l));
    static const char *const swapped[] = {"10.1.0.0/16", "198.51.100.0/24"};
    ASSERT_EQ(FIRC_OK, firc_app_update_group(l.app, tag_id(1), bare_group(1, "g", swapped, 2)));
    ASSERT_EQ(FIRC_OK, sets_pass(&l));
    char s4[FIRC_SET_NAME_MAX];
    set_of(1, false, s4, sizeof(s4));
    firc_nf_prefix_t gone = pfx4(192, 0, 2, 0, 24), came = pfx4(198, 51, 100, 0, 24);
    ASSERT_EQ_FMT((size_t)2, fake_setnl_count(l.setk, s4), "%zu");
    ASSERT(fake_setnl_contains(l.setk, s4, &came));
    ASSERT_FALSE(fake_setnl_contains(l.setk, s4, &gone));
    locked_app_down(&l);
    PASS();
}

static const char *const k_nine_bare[] = {"10.1.0.0/16", "10.2.0.0/16", "10.3.0.0/16", "10.4.0.0/16", "10.5.0.0/16",
                                          "10.6.0.0/16", "10.7.0.0/16", "10.8.0.0/16", "10.9.0.0/16"};

static bool holds_nine_bare(locked_app_t *l, size_t from) {
    char s4[FIRC_SET_NAME_MAX];
    set_of(1, false, s4, sizeof(s4));
    if (fake_setnl_count(l->setk, s4) != 8) { return false; }
    for (size_t i = 0; i < 8; i++) {
        firc_nf_prefix_t p = pfx4(10, (uint8_t)(from + i + 1), 0, 0, 16);
        if (!fake_setnl_contains(l->setk, s4, &p)) { return false; }
    }
    return true;
}

static bool eight_bare_up(locked_app_t *l) {
    return sets_up(l) && firc_app_add_group(l->app, bare_group(1, "g", k_nine_bare, 8)) == FIRC_OK &&
           sets_pass(l) == FIRC_OK && holds_nine_bare(l, 0);
}

TEST a_small_change_of_a_set_sends_only_the_difference(void) {
    locked_app_t l;
    ASSERT(eight_bare_up(&l));
    for (size_t round = 0; round < 3; round++) {
        size_t from = round % 2 == 0 ? 1 : 0;
        size_t before = fake_setnl_messages(l.setk);
        ASSERT_EQ(FIRC_OK, firc_app_update_group(l.app, tag_id(1), bare_group(1, "g", k_nine_bare + from, 8)));
        ASSERT_EQ(FIRC_OK, sets_pass(&l));
        ASSERT(holds_nine_bare(&l, from));
        ASSERT(fake_setnl_messages(l.setk) - before < 8);
    }
    ASSERT_STR_EQ("live", live_reason(&l, 1));
    locked_app_down(&l);
    PASS();
}

TEST a_difference_the_kernel_refuses_is_followed_by_the_whole_set(void) {
    locked_app_t l;
    ASSERT(eight_bare_up(&l));
    fake_setnl_fail_next(l.setk, IPSET_CMD_DEL, ENOMEM, false);
    ASSERT_EQ(FIRC_OK, firc_app_update_group(l.app, tag_id(1), bare_group(1, "g", k_nine_bare + 1, 8)));
    ASSERT_EQ(FIRC_OK, sets_pass(&l));
    ASSERT(holds_nine_bare(&l, 1));
    ASSERT_STR_EQ("live", live_reason(&l, 1));
    locked_app_down(&l);
    PASS();
}

TEST a_set_left_half_changed_is_written_whole_when_the_old_prefixes_return(void) {
    locked_app_t l;
    ASSERT(eight_bare_up(&l));
    char s4[FIRC_SET_NAME_MAX];
    set_of(1, false, s4, sizeof(s4));
    fake_setnl_fail_next(l.setk, IPSET_CMD_DEL, ENOMEM, false);
    fake_setnl_fail_add_at(l.setk, 2, ENOMEM);
    ASSERT_EQ(FIRC_OK, firc_app_update_group(l.app, tag_id(1), bare_group(1, "g", k_nine_bare + 1, 8)));
    ASSERT_EQ(FIRC_OK, sets_pass(&l));
    ASSERT_EQ_FMTm("fixture: the set holds both", (size_t)9, fake_setnl_count(l.setk, s4), "%zu");
    ASSERT_EQ(FIRC_OK, firc_app_update_group(l.app, tag_id(1), bare_group(1, "g", k_nine_bare, 8)));
    ASSERT_EQ(FIRC_OK, sets_pass(&l));
    ASSERT(holds_nine_bare(&l, 0));
    locked_app_down(&l);
    PASS();
}

TEST a_set_emptied_from_outside_is_whole_again_after_a_small_change(void) {
    char s4[FIRC_SET_NAME_MAX];
    set_of(1, false, s4, sizeof(s4));
    for (size_t adds_only = 0; adds_only < 2; adds_only++) {
        locked_app_t l;
        ASSERT(eight_bare_up(&l));
        fake_setnl_flush(l.setk, s4);
        firc_group_t *next = adds_only ? bare_group(1, "g", k_nine_bare, 9) : bare_group(1, "g", k_nine_bare + 1, 8);
        ASSERT_EQ(FIRC_OK, firc_app_update_group(l.app, tag_id(1), next));
        ASSERT_EQ(FIRC_OK, sets_pass(&l));
        if (adds_only) {
            ASSERT_EQ_FMT((size_t)9, fake_setnl_count(l.setk, s4), "%zu");
        } else {
            ASSERT(holds_nine_bare(&l, 1));
        }
        ASSERT_STR_EQ("live", live_reason(&l, 1));
        locked_app_down(&l);
    }
    PASS();
}

TEST an_added_prefix_is_in_the_set_before_the_tables_are_written(void) {
    locked_app_t l;
    ASSERT(sets_up(&l));
    ASSERT_EQ(FIRC_OK, firc_app_add_group(l.app, bare_group(1, "g", NULL, 0)));
    ASSERT_EQ(FIRC_OK, sets_pass(&l));
    firc_ruleset_t *rs = firc_app_find_group_by_id(l.app, tag_id(1));
    ASSERT_EQ(FIRC_OK, firc_group_add_rule(firc_ruleset_group_mut(rs), edit_rule(FIRC_RULE_SUBNET, "10.3.0.0/16")));
    ASSERT_EQ(FIRC_OK, firc_app_sync_group(l.app, rs));
    uint64_t t0 = bridge_now(&l.bridge);
    ASSERT_EQ(FIRC_OK, sets_pass(&l));
    char t4[FIRC_SET_NAME_MAX];
    set_of(1, true, t4, sizeof(t4));
    uint64_t named = bridge_first_since(&l.bridge, t0, "rename", t4);
    uint64_t written = bridge_first_since(&l.bridge, t0, "table", NULL);
    ASSERT(named != 0 && written != 0);
    ASSERT(named < written);
    locked_app_down(&l);
    PASS();
}

typedef struct {
    fake_setnl_t *setk;
    char name[FIRC_SET_NAME_MAX];
    size_t at_probe;
} set_probe_t;

static void probe_set_count(firc_loop_t *loop, void *ud) {
    (void)loop;
    set_probe_t *p = ud;
    p->at_probe = fake_setnl_count(p->setk, p->name);
}

typedef struct {
    bool (*done)(void *ud);
    void *ud;
    bool met;
} loop_until_t;

static void loop_until_tick(firc_loop_t *loop, void *ud) {
    loop_until_t *u = ud;
    if (!u->met && u->done(u->ud)) {
        u->met = true;
        firc_loop_stop(loop);
    }
}

static bool run_loop_until(firc_loop_t *loop, bool (*done)(void *ud), void *ud, uint64_t max_ms) {
    loop_until_t u = {.done = done, .ud = ud, .met = false};
    int tick = 0, end = 0;
    if (firc_loop_add_timer(loop, 20, 20, loop_until_tick, &u, &tick) != FIRC_OK ||
        firc_loop_add_timer(loop, max_ms, 0, stop_the_loop, loop, &end) != FIRC_OK) {
        return false;
    }
    (void)firc_loop_run(loop);
    (void)firc_loop_del_timer(loop, tick);
    (void)firc_loop_del_timer(loop, end);
    return u.met;
}

static bool set_holds_three(void *ud) {
    set_probe_t *p = ud;
    return fake_setnl_count(p->setk, p->name) == 3;
}

static bool wait_set_count(fake_setnl_t *setk, const char *name, size_t want) {
    for (int i = 0; i < 300; i++) {
        if (fake_setnl_count(setk, name) == want) { return true; }
        sleep_ms(10);
    }
    return false;
}

TEST a_failed_set_write_keeps_the_old_set_and_retries_by_itself(void) {
    firc_loop_t *loop = NULL;
    ASSERT_EQ(FIRC_OK, firc_loop_create(&loop));
    locked_app_t l;
    ASSERT(locked_app_up_with_loop(&l, loop));
    fake_rtnl_set_link_flags(l.kernel, 0x1 | 0x10);
    firc_app_set_running(l.app, true);
    uint64_t started = firc_app_nf_passes_for_test(l.app);
    ASSERT_EQ(FIRC_OK, firc_app_add_group(l.app, bare_group(1, "g", k_two_bare, 2)));
    ASSERT(wait_written_after(&l, started));
    set_probe_t probe = {.setk = l.setk, .at_probe = 0};
    set_of(1, false, probe.name, sizeof(probe.name));
    ASSERT(wait_set_count(l.setk, probe.name, 2));

    fake_setnl_fail_add_at(l.setk, 1, ENOMEM);
    uint64_t mark = journal_mark();
    firc_app_nf_enter(l.app);
    started = firc_app_nf_passes_for_test(l.app);
    firc_ruleset_t *rs = firc_app_find_group_by_id(l.app, tag_id(1));
    firc_err_t added = firc_group_add_rule(firc_ruleset_group_mut(rs), edit_rule(FIRC_RULE_SUBNET, "10.3.0.0/16"));
    firc_app_nf_leave(l.app);
    ASSERT_EQ(FIRC_OK, added);
    ASSERT_EQ(FIRC_OK, firc_app_sync_group(l.app, rs));
    ASSERTm("the pass went on", wait_written_after(&l, started));
    ASSERT_EQ_FMTm("the old set stays", (size_t)2, fake_setnl_count(l.setk, probe.name), "%zu");

    fake_setnl_fail_add_at(l.setk, 1, ENOMEM);
    int id = 0;
    ASSERT_EQ(FIRC_OK, firc_loop_add_timer(loop, 600, 0, probe_set_count, &probe, &id));
    bool wrote = run_loop_until(loop, set_holds_three, &probe, 20000);
    ASSERT_EQ_FMTm("nothing retried before the first second", (size_t)2, probe.at_probe, "%zu");
    ASSERTm("the timer's pass wrote it", wrote);
    ASSERT_EQ_FMT((size_t)1,
                  journal_count_at(mark, FIRC_LOG_WARN, "group \"g\" (01010101): its subnet set was not written: "),
                  "%zu");
    locked_app_down(&l);
    firc_loop_destroy(loop);
    PASS();
}

TEST a_set_written_after_a_failure_owes_the_group_a_flush(void) {
    locked_app_t l;
    ASSERT(sets_up(&l));
    static const char *const both[] = {"10.1.0.0/16", "10.2.0.0/16"};
    static const char *const kept[] = {"10.2.0.0/16"};
    ASSERT_EQ(FIRC_OK, firc_app_add_group(l.app, bare_group(1, "g", both, 2)));
    ASSERT_EQ(FIRC_OK, sets_pass(&l));
    fake_setnl_fail_add_at(l.setk, 1, ENOMEM);
    ASSERT_EQ(FIRC_OK, firc_app_update_group(l.app, tag_id(1), bare_group(1, "g", kept, 1)));
    ASSERT_EQ(FIRC_OK, sets_pass(&l));
    char s4[FIRC_SET_NAME_MAX];
    set_of(1, false, s4, sizeof(s4));
    ASSERT_EQ_FMTm("fixture: the old set still marks 10.1/16", (size_t)2, fake_setnl_count(l.setk, s4), "%zu");
    static const uint8_t late[4] = {10, 1, 0, 9};
    plant_flow(&l, 1, late, late);
    firc_ruleset_t *rs = firc_app_find_group_by_id(l.app, tag_id(1));
    ASSERT_EQ(FIRC_OK, firc_group_add_rule(firc_ruleset_group_mut(rs), edit_rule(FIRC_RULE_SUBNET, "10.6.0.0/16")));
    ASSERT_EQ(FIRC_OK, firc_app_sync_group(l.app, rs));
    ASSERT_EQ(FIRC_OK, sets_pass(&l));
    ASSERT_EQ_FMT((size_t)2, fake_setnl_count(l.setk, s4), "%zu");
    ASSERTm("the flow the old set marked went", fake_ct_deleted(l.ctk, late, 4));
    locked_app_down(&l);
    PASS();
}

TEST two_groups_without_a_set_are_left_out_and_the_third_goes_live(void) {
    locked_app_t l;
    ASSERT(sets_up(&l));
    fake_setnl_no_type(l.setk);
    static const char *const one[] = {"10.1.0.0/16"};
    static const char *const two[] = {"10.2.0.0/16"};
    ASSERT_EQ(FIRC_OK, firc_app_add_group(l.app, bare_group(1, "one", one, 1)));
    ASSERT_EQ(FIRC_OK, firc_app_add_group(l.app, bare_group(2, "two", two, 1)));
    ASSERT_EQ(FIRC_OK, firc_app_add_group(l.app, bare_group(3, "three", NULL, 0)));
    uint64_t mark = journal_mark();
    ASSERT_EQ(FIRC_OK, sets_pass(&l));
    ASSERT_STR_EQ("not-written", live_reason(&l, 1));
    ASSERT_STR_EQ("not-written", live_reason(&l, 2));
    ASSERT_STR_EQ("live", live_reason(&l, 3));
    ASSERT_EQ_FMT(0, group_in_kernel(&l, tag_id(1)), "%d");
    ASSERT_EQ_FMT(0, group_in_kernel(&l, tag_id(2)), "%d");
    ASSERT(group_fully_in(&l, tag_id(3)));
    ASSERT(journal_says(mark, "group \"one\" (01010101) is left out of netfilter: its subnet set is not in the kernel"));
    ASSERT(journal_says(mark, "group \"two\" (02020202) is left out of netfilter: its subnet set is not in the kernel"));
    locked_app_down(&l);
    PASS();
}

static bool set_has(locked_app_t *l, uint8_t tag, size_t n) {
    char s4[FIRC_SET_NAME_MAX];
    set_of(tag, false, s4, sizeof(s4));
    return fake_setnl_count(l->setk, s4) == n;
}

typedef struct {
    firc_app_t *app;
    bool seen;
} retry_seen_t;

static bool set_retry_fired(void *ud) {
    retry_seen_t *r = ud;
    bool armed = firc_app_set_retry_armed_for_test(r->app);
    r->seen = r->seen || armed;
    return r->seen && !armed;
}

TEST a_left_out_group_returns_when_its_set_is_written(void) {
    firc_loop_t *loop = NULL;
    ASSERT_EQ(FIRC_OK, firc_loop_create(&loop));
    locked_app_t l;
    ASSERT(locked_app_up_ex(&l, loop, tap_fake_open, false));
    fake_rtnl_set_link_flags(l.kernel, 0x1 | 0x10);
    firc_app_set_running(l.app, true);
    static const char *const one[] = {"10.1.0.0/16"};
    fake_setnl_fail_next(l.setk, IPSET_CMD_CREATE, ENOMEM, false);
    ASSERT_EQ(FIRC_OK, firc_app_add_group(l.app, bare_group(1, "one", one, 1)));
    ASSERT_EQ(FIRC_OK, sets_pass(&l));
    ASSERT_STR_EQ("not-written", live_reason(&l, 1));
    ASSERT_EQ_FMT(0, group_in_kernel(&l, tag_id(1)), "%d");
    retry_seen_t r = {.app = l.app, .seen = false};
    ASSERTm("the timer fired", run_loop_until(loop, set_retry_fired, &r, 20000));
    ASSERT_EQ(FIRC_OK, sets_pass(&l));
    ASSERT(set_has(&l, 1, 1));
    ASSERT_STR_EQ("live", live_reason(&l, 1));
    ASSERT(group_fully_in(&l, tag_id(1)));
    locked_app_down(&l);
    firc_loop_destroy(loop);
    PASS();
}

TEST a_group_without_a_client_is_left_out_only_if_it_has_bare_prefixes(void) {
    g_app_no_sets = true;
    locked_app_t l;
    ASSERT(sets_up(&l));
    static const char *const one[] = {"10.1.0.0/16"};
    ASSERT_EQ(FIRC_OK, firc_app_add_group(l.app, bare_group(1, "one", one, 1)));
    firc_group_t *tcp = bare_group(2, "two", NULL, 0);
    firc_rule_t *r = edit_rule(FIRC_RULE_SUBNET, "10.2.0.0/16");
    r->proto = strdup("tcp");
    firc_group_add_rule(tcp, r);
    ASSERT_EQ(FIRC_OK, firc_app_add_group(l.app, tcp));
    ASSERT_EQ(FIRC_OK, firc_app_add_group(l.app, bare_group(3, "three", NULL, 0)));
    ASSERT_EQ(FIRC_OK, sets_pass(&l));
    ASSERT_STR_EQ("not-written", live_reason(&l, 1));
    ASSERT_STR_EQ("live", live_reason(&l, 2));
    ASSERT_STR_EQ("live", live_reason(&l, 3));
    locked_app_down(&l);
    PASS();
}

TEST the_pass_names_the_set_it_wrote(void) {
    locked_app_t l;
    ASSERT(two_bare_up(&l));
    char chain[64], s4[FIRC_SET_NAME_MAX], m[48], mk[256], cm[256];
    chain_of(&l, tag_id(1), chain, sizeof(chain));
    set_of(1, false, s4, sizeof(s4));
    snprintf(m, sizeof(m), "0x%x/0x40ff0000", FIRC_MARK_HANDLED | field_of(&l, 1));
    snprintf(mk, sizeof(mk),
             "-m conntrack --ctdir ORIGINAL -m mark ! --mark 0x40000000/0x40000000 -m set --match-set %s dst -j MARK "
             "--set-xmark %s",
             s4, m);
    snprintf(cm, sizeof(cm),
             "-m conntrack --ctdir ORIGINAL -m set --match-set %s dst -j CONNMARK --save-mark --nfmask 0x40ff0000 "
             "--ctmask 0x40ff0000",
             s4);
    ASSERT(mangle_has(&l, chain, mk));
    ASSERT(mangle_has(&l, chain, cm));
    ASSERT_FALSE(mangle_has(&l, chain, "-d 10.1.0.0/16"));
    ASSERT_FALSE(mangle_has(&l, chain, "-d 192.0.2.0/24"));
    ASSERT(fake_setnl_has(l.setk, s4));
    ASSERT_STR_EQ("live", live_reason(&l, 1));
    locked_app_down(&l);
    PASS();
}

TEST a_group_of_protocol_rules_runs_without_a_client(void) {
    g_app_no_sets = true;
    locked_app_t l;
    ASSERT(sets_up(&l));
    firc_group_t *tcp = bare_group(2, "two", NULL, 0);
    firc_rule_t *r = edit_rule(FIRC_RULE_SUBNET, "10.2.0.0/16");
    r->proto = strdup("tcp");
    firc_group_add_rule(tcp, r);
    ASSERT_EQ(FIRC_OK, firc_app_add_group(l.app, tcp));
    ASSERT_EQ(FIRC_OK, sets_pass(&l));
    char chain[64], mk[256];
    chain_of(&l, tag_id(2), chain, sizeof(chain));
    snprintf(mk, sizeof(mk),
             "-d 10.2.0.0/16 -p tcp -m conntrack --ctdir ORIGINAL -m mark ! --mark 0x40000000/0x40000000 -j MARK "
             "--set-xmark 0x%x/0x40ff0000",
             FIRC_MARK_HANDLED | field_of(&l, 2));
    ASSERT(mangle_has(&l, chain, mk));
    ASSERT_FALSE(mangle_has(&l, chain, "--match-set"));
    ASSERT_STR_EQ("live", live_reason(&l, 2));
    locked_app_down(&l);
    PASS();
}

TEST a_group_losing_its_last_bare_prefix_drops_its_set_after_the_tables(void) {
    locked_app_t l;
    ASSERT(two_bare_up(&l));
    ASSERT_EQ(FIRC_OK, firc_app_update_group(l.app, tag_id(1), bare_group(1, "g", NULL, 0)));
    uint64_t t0 = bridge_now(&l.bridge);
    ASSERT_EQ(FIRC_OK, sets_pass(&l));
    char s4[FIRC_SET_NAME_MAX];
    set_of(1, false, s4, sizeof(s4));
    ASSERT_FALSE(fake_setnl_has(l.setk, s4));
    uint64_t dropped = bridge_first_since(&l.bridge, t0, "destroy", s4);
    uint64_t written = bridge_last_since(&l.bridge, t0, "table", NULL);
    ASSERT(dropped != 0 && written != 0);
    ASSERT(written < dropped);
    locked_app_down(&l);
    PASS();
}

TEST a_deleted_group_s_set_is_swept(void) {
    locked_app_t l;
    ASSERT(two_bare_up(&l));
    ASSERT(firc_app_remove_group_by_id(l.app, tag_id(1)));
    ASSERT_EQ(FIRC_OK, sets_pass(&l));
    char s4[FIRC_SET_NAME_MAX];
    set_of(1, false, s4, sizeof(s4));
    ASSERT_FALSE(fake_setnl_has(l.setk, s4));
    locked_app_down(&l);
    PASS();
}

TEST a_disabled_group_s_set_is_swept(void) {
    locked_app_t l;
    ASSERT(two_bare_up(&l));
    firc_group_t *off = bare_group(1, "g", k_two_bare, 2);
    off->enable = false;
    ASSERT_EQ(FIRC_OK, firc_app_update_group(l.app, tag_id(1), off));
    ASSERT_EQ(FIRC_OK, sets_pass(&l));
    char s4[FIRC_SET_NAME_MAX];
    set_of(1, false, s4, sizeof(s4));
    ASSERT_FALSE(fake_setnl_has(l.setk, s4));
    locked_app_down(&l);
    PASS();
}

TEST a_busy_set_is_swept_by_the_next_pass(void) {
    locked_app_t l;
    ASSERT(two_bare_up(&l));
    char s4[FIRC_SET_NAME_MAX];
    set_of(1, false, s4, sizeof(s4));
    fake_setnl_reference(l.setk, s4, true);
    ASSERT(firc_app_remove_group_by_id(l.app, tag_id(1)));
    uint64_t mark = journal_mark();
    ASSERT_EQ(FIRC_OK, sets_pass(&l));
    ASSERTm("fixture: busy", fake_setnl_has(l.setk, s4));
    ASSERT_EQ_FMT((size_t)0, journal_count_at(mark, FIRC_LOG_WARN, ""), "%zu");
    fake_setnl_reference(l.setk, s4, false);
    ASSERT_EQ(FIRC_OK, sets_pass(&l));
    ASSERT_FALSE(fake_setnl_has(l.setk, s4));
    locked_app_down(&l);
    PASS();
}

TEST a_trial_search_writes_each_set_once(void) {
    locked_app_t l;
    ASSERT(sets_up(&l));
    uint16_t ports[FIRC_KTCP_DEVICES] = {0};
    ports[3] = 3603;
    set_ports(l.app, ports);
    static const char *const one[] = {"10.1.0.0/16"};
    static const char *const two[] = {"10.2.0.0/16"};
    firc_group_t *tun = bare_group(1, "one", one, 1);
    free(tun->iface);
    tun->iface = strdup("tunvless3");
    ASSERT_EQ(FIRC_OK, firc_app_add_group(l.app, tun));
    firc_group_t *refused = bare_group(2, "two", two, 1);
    firc_group_add_rule(refused, tcp_rule(FIRC_RULE_SUBNET, "10.66.0.0/16"));
    ASSERT_EQ(FIRC_OK, firc_app_add_group(l.app, refused));
    firc_fake_ipt_refuse_rules_containing(l.fake, "10.66.0.0/16");
    uint64_t refused_at = bridge_now(&l.bridge);
    ASSERT_EQm("one refusal fails the pass", FIRC_ERR_IO, sets_pass(&l));
    ASSERT_EQ_FMTm("a refusal that is not ENOENT asks no names", (size_t)0,
                   bridge_count_since(&l.bridge, refused_at, "list", NULL), "%zu");

    static const char *const one_more[] = {"10.1.0.0/16", "10.3.0.0/16"};
    static const char *const two_more[] = {"10.2.0.0/16", "10.4.0.0/16"};
    firc_group_t *tun_more = bare_group(1, "one", one_more, 2);
    free(tun_more->iface);
    tun_more->iface = strdup("tunvless3");
    ASSERT_EQ(FIRC_OK, firc_app_update_group(l.app, tag_id(1), tun_more));
    firc_group_t *refused_more = bare_group(2, "two", two_more, 2);
    firc_group_add_rule(refused_more, tcp_rule(FIRC_RULE_SUBNET, "10.66.0.0/16"));
    ASSERT_EQ(FIRC_OK, firc_app_update_group(l.app, tag_id(2), refused_more));
    uint64_t t0 = bridge_now(&l.bridge);
    uint64_t mark = journal_mark();
    ASSERT_EQ(FIRC_OK, sets_pass(&l));
    ASSERTm("fixture: the search ran", journal_says(mark, "group \"two\" (02020202) is left out"));
    ASSERT_EQ_FMT((size_t)2, bridge_count_since(&l.bridge, t0, "create", NULL), "%zu");
    locked_app_down(&l);
    PASS();
}

typedef struct {
    firc_app_t *app;
    firc_ruleset_t *rs;
    _Atomic bool done;
} sync_call_t;

static void *sync_in_thread(void *ud) {
    sync_call_t *c = ud;
    (void)firc_app_sync_group(c->app, c->rs);
    atomic_store(&c->done, true);
    return NULL;
}

static bool wait_flag(_Atomic bool *flag, int ms) {
    for (int i = 0; i < ms / 10; i++) {
        if (atomic_load(flag)) { return true; }
        sleep_ms(10);
    }
    return atomic_load(flag);
}

static bool wait_adds(setnl_xt_bridge_t *b, int ms) {
    for (int i = 0; i < ms / 10; i++) {
        if (bridge_count_since(b, 0, "add", NULL) > 0) { return true; }
        sleep_ms(10);
    }
    return false;
}

TEST a_mutating_call_returns_while_a_set_is_being_written(void) {
    locked_app_t l;
    ASSERT(locked_app_up(&l));
    fake_rtnl_set_link_flags(l.kernel, 0x1 | 0x10);
    firc_app_set_running(l.app, true);
    ASSERT(wait_written_after(&l, 0));
    fake_setnl_hold_adds(l.setk, true);
    ASSERT_EQ(FIRC_OK, firc_app_add_group(l.app, bare_group(1, "g", k_two_bare, 2)));
    bool adding = wait_adds(&l.bridge, 2000);
    sync_call_t call = {.app = l.app, .rs = firc_app_find_group_by_id(l.app, tag_id(1))};
    atomic_store(&call.done, false);
    pthread_t th;
    bool started = adding && pthread_create(&th, NULL, sync_in_thread, &call) == 0;
    bool in_time = started && wait_flag(&call.done, 2000);
    fake_setnl_hold_adds(l.setk, false);
    if (started) { pthread_join(th, NULL); }
    ASSERTm("fixture: a set write was held", adding);
    ASSERT(started);
    ASSERTm("the edit returned while the set was being written", in_time);
    locked_app_down(&l);
    PASS();
}

static void raise_on_add(const char *what, const char *name, void *ud) {
    (void)name;
    if (strcmp(what, "add") == 0) { firc_cancel_raise(ud); }
}

TEST a_cancel_stops_before_the_next_set_not_inside_one(void) {
    locked_app_t l;
    ASSERT(sets_up(&l));
    static const char *const two[] = {"10.2.0.0/16"};
    ASSERT_EQ(FIRC_OK, firc_app_add_group(l.app, bare_group(1, "one", k_two_bare, 2)));
    ASSERT_EQ(FIRC_OK, firc_app_add_group(l.app, bare_group(2, "two", two, 1)));
    firc_cancel_t *cancel = firc_cancel_new();
    ASSERT(cancel != NULL);
    bridge_then(&l.bridge, raise_on_add, cancel);
    firc_err_t err = firc_app_rebuild_netfilter_kind(l.app, cancel, false);
    bridge_then(&l.bridge, NULL, NULL);
    firc_cancel_free(cancel);
    ASSERT_EQ(FIRC_ERR_CANCELED, err);
    char s1[FIRC_SET_NAME_MAX], s2[FIRC_SET_NAME_MAX], t1[FIRC_SET_NAME_MAX], t2[FIRC_SET_NAME_MAX];
    set_of(1, false, s1, sizeof(s1));
    set_of(2, false, s2, sizeof(s2));
    set_of(1, true, t1, sizeof(t1));
    set_of(2, true, t2, sizeof(t2));
    ASSERT_EQ_FMTm("the first set is whole", (size_t)2, fake_setnl_count(l.setk, s1), "%zu");
    ASSERT_EQ_FMTm("the second never began", (size_t)0, bridge_count_since(&l.bridge, 0, "create", t2), "%zu");
    uint64_t t0 = bridge_now(&l.bridge);
    ASSERT_EQ(FIRC_OK, sets_pass(&l));
    ASSERT_EQ_FMTm("the first is not written again", (size_t)0, bridge_count_since(&l.bridge, t0, "create", t1), "%zu");
    ASSERT_EQ_FMT((size_t)1, bridge_count_since(&l.bridge, t0, "create", t2), "%zu");
    ASSERT_EQ_FMT((size_t)1, fake_setnl_count(l.setk, s2), "%zu");
    locked_app_down(&l);
    PASS();
}

TEST the_stop_sweeps_the_sets(void) {
    locked_app_t l;
    ASSERT(two_bare_up(&l));
    fake_setnl_plant(l.setk, "_NDM_X", 4);
    char s4[FIRC_SET_NAME_MAX];
    set_of(1, false, s4, sizeof(s4));
    ASSERTm("fixture", fake_setnl_has(l.setk, s4));
    firc_app_destroy(l.app);
    l.app = NULL;
    ASSERT_FALSE(fake_setnl_has(l.setk, s4));
    ASSERT(fake_setnl_has(l.setk, "_NDM_X"));
    locked_app_down_rest(&l);
    PASS();
}

static firc_err_t add_subnet(locked_app_t *l, uint8_t tag, const char *prefix) {
    firc_ruleset_t *rs = firc_app_find_group_by_id(l->app, tag_id(tag));
    firc_err_t err = firc_group_add_rule(firc_ruleset_group_mut(rs), edit_rule(FIRC_RULE_SUBNET, prefix));
    return err == FIRC_OK ? firc_app_sync_group(l->app, rs) : err;
}

typedef struct {
    firc_app_t *app;
    firc_cancel_t *cancel;
    int what;
    bool fired;
} write_hook_t;

static void mutate_on_add(const char *what, const char *name, void *ud) {
    (void)name;
    write_hook_t *h = ud;
    if (strcmp(what, "add") != 0 || h->fired) { return; }
    h->fired = true;
    if (h->cancel != NULL) { firc_cancel_raise(h->cancel); }
    if (h->what == 0) {
        firc_ruleset_t *rs = firc_app_find_group_by_id(h->app, tag_id(2));
        (void)firc_group_add_rule(firc_ruleset_group_mut(rs), edit_rule(FIRC_RULE_SUBNET, "10.2.0.0/16"));
        (void)firc_app_sync_group(h->app, rs);
    } else if (h->what == 1) {
        (void)firc_app_remove_group_by_id(h->app, tag_id(1));
    } else {
        firc_group_t *off = bare_group(1, "g", k_two_bare, 2);
        off->enable = false;
        (void)firc_app_update_group(h->app, tag_id(1), off);
    }
}

TEST an_edit_during_the_last_set_write_cancels_before_staging(void) {
    locked_app_t l;
    ASSERT(sets_up(&l));
    static const char *const one[] = {"10.1.0.0/16"};
    ASSERT_EQ(FIRC_OK, firc_app_add_group(l.app, bare_group(1, "one", one, 1)));
    ASSERT_EQ(FIRC_OK, firc_app_add_group(l.app, bare_group(2, "two", NULL, 0)));
    ASSERT_EQ(FIRC_OK, sets_pass(&l));
    ASSERT_EQ(FIRC_OK, add_subnet(&l, 1, "10.5.0.0/16"));
    firc_cancel_t *cancel = firc_cancel_new();
    ASSERT(cancel != NULL);
    write_hook_t h = {.app = l.app, .cancel = cancel, .what = 0};
    bridge_then(&l.bridge, mutate_on_add, &h);
    firc_err_t err = firc_app_rebuild_netfilter_kind(l.app, cancel, false);
    bridge_then(&l.bridge, NULL, NULL);
    firc_cancel_free(cancel);
    ASSERTm("fixture: the edit landed during the write", h.fired);
    ASSERT_EQ(FIRC_ERR_CANCELED, err);
    ASSERT_STR_EQ("live", live_reason(&l, 2));
    ASSERT_FALSEm("no flush owed", firc_ruleset_take_flush(firc_app_find_group_by_id(l.app, tag_id(2))));
    ASSERT_EQ(FIRC_OK, sets_pass(&l));
    ASSERT(set_has(&l, 2, 1));
    ASSERT_STR_EQ("live", live_reason(&l, 2));
    ASSERT(group_fully_in(&l, tag_id(2)));
    locked_app_down(&l);
    PASS();
}

static enum greatest_test_res first_write_loses_its_group(int what, bool cancels) {
    locked_app_t l;
    ASSERT(sets_up(&l));
    ASSERT_EQ(FIRC_OK, firc_app_add_group(l.app, bare_group(1, "g", k_two_bare, 2)));
    firc_cancel_t *cancel = cancels ? firc_cancel_new() : NULL;
    ASSERT(!cancels || cancel != NULL);
    write_hook_t h = {.app = l.app, .cancel = cancel, .what = what};
    bridge_then(&l.bridge, mutate_on_add, &h);
    firc_err_t err = firc_app_rebuild_netfilter_kind(l.app, cancel, false);
    bridge_then(&l.bridge, NULL, NULL);
    firc_cancel_free(cancel);
    ASSERTm("fixture: the group went during the write", h.fired);
    ASSERT_EQ(cancels ? FIRC_ERR_CANCELED : FIRC_OK, err);
    if (cancels) { ASSERT_EQ(FIRC_OK, sets_pass(&l)); }
    char s4[FIRC_SET_NAME_MAX];
    set_of(1, false, s4, sizeof(s4));
    ASSERT_FALSE(fake_setnl_has(l.setk, s4));
    locked_app_down(&l);
    PASS();
}

TEST a_group_deleted_during_its_first_set_write_leaves_no_set(void) { CHECK_CALL(first_write_loses_its_group(1, false)); PASS(); }

TEST a_group_deleted_during_a_cancelled_write_leaves_no_set_after_the_rerun(void) {
    CHECK_CALL(first_write_loses_its_group(1, true));
    PASS();
}

TEST a_group_disabled_during_its_first_set_write_leaves_no_set(void) { CHECK_CALL(first_write_loses_its_group(2, false)); PASS(); }

TEST a_group_deleted_during_a_set_write_and_added_back_gets_its_own_prefixes(void) {
    g_app_no_pool = true;
    locked_app_t l;
    ASSERT(eight_bare_up(&l));
    ASSERT_EQ(FIRC_OK, firc_app_update_group(l.app, tag_id(1), bare_group(1, "g", k_nine_bare + 1, 8)));
    firc_cancel_t *cancel = firc_cancel_new();
    ASSERT(cancel != NULL);
    write_hook_t h = {.app = l.app, .cancel = cancel, .what = 1};
    bridge_then(&l.bridge, mutate_on_add, &h);
    firc_err_t err = firc_app_rebuild_netfilter_kind(l.app, cancel, false);
    bridge_then(&l.bridge, NULL, NULL);
    firc_cancel_free(cancel);
    ASSERTm("fixture: the group went during the write", h.fired);
    ASSERT_EQ(FIRC_ERR_CANCELED, err);
    ASSERTm("fixture: the kernel holds the new prefixes", holds_nine_bare(&l, 1));
    ASSERT_EQ(FIRC_OK, firc_app_add_group(l.app, bare_group(1, "g", k_nine_bare, 8)));
    ASSERT_EQ(FIRC_OK, sets_pass(&l));
    ASSERT(holds_nine_bare(&l, 0));
    ASSERT_STR_EQ("live", live_reason(&l, 1));
    locked_app_down(&l);
    PASS();
}

TEST a_failure_an_edit_undid_is_cleared_and_the_next_one_warns(void) {
    firc_loop_t *loop = NULL;
    ASSERT_EQ(FIRC_OK, firc_loop_create(&loop));
    locked_app_t l;
    ASSERT(locked_app_up_ex(&l, loop, tap_fake_open, false));
    fake_rtnl_set_link_flags(l.kernel, 0x1 | 0x10);
    firc_app_set_running(l.app, true);
    ASSERT_EQ(FIRC_OK, firc_app_add_group(l.app, bare_group(1, "g", k_two_bare, 2)));
    ASSERT_EQ(FIRC_OK, sets_pass(&l));
    uint64_t mark = journal_mark();
    fake_setnl_fail_add_at(l.setk, 1, ENOMEM);
    ASSERT_EQ(FIRC_OK, add_subnet(&l, 1, "10.3.0.0/16"));
    ASSERT_EQ(FIRC_OK, sets_pass(&l));
    ASSERT_EQ(FIRC_OK, firc_app_update_group(l.app, tag_id(1), bare_group(1, "g", k_two_bare, 2)));
    ASSERT_EQ(FIRC_OK, sets_pass(&l));
    ASSERT(run_loop_for(loop, 100));
    ASSERT_FALSEm("nothing left to retry", firc_app_set_retry_armed_for_test(l.app));
    fake_setnl_fail_add_at(l.setk, 1, ENOMEM);
    ASSERT_EQ(FIRC_OK, add_subnet(&l, 1, "10.4.0.0/16"));
    ASSERT_EQ(FIRC_OK, sets_pass(&l));
    ASSERT_EQ_FMTm("the new failure is said", (size_t)2,
                   journal_count_at(mark, FIRC_LOG_WARN, "its subnet set was not written"), "%zu");
    locked_app_down(&l);
    firc_loop_destroy(loop);
    PASS();
}

TEST a_pass_with_nothing_to_write_builds_no_bare_list(void) {
    locked_app_t l;
    ASSERT(two_bare_up(&l));
    size_t before = firc_ipset_to_link_bare_builds_for_test();
    ASSERT_EQ(FIRC_OK, sets_pass(&l));
    ASSERT_EQ(FIRC_OK, firc_app_rebuild_netfilter(l.app, NULL));
    ASSERT_EQ_FMT(before, firc_ipset_to_link_bare_builds_for_test(), "%zu");
    ASSERT_EQ(FIRC_OK, add_subnet(&l, 1, "10.3.0.0/16"));
    ASSERT_EQ(FIRC_OK, sets_pass(&l));
    ASSERT_EQ_FMTm("one list for the one job", before + 1, firc_ipset_to_link_bare_builds_for_test(), "%zu");
    locked_app_down(&l);
    PASS();
}

TEST a_failing_set_is_rewritten_only_when_the_timer_asks(void) {
    firc_loop_t *loop = NULL;
    ASSERT_EQ(FIRC_OK, firc_loop_create(&loop));
    locked_app_t l;
    ASSERT(locked_app_up_ex(&l, loop, tap_fake_open, false));
    fake_rtnl_set_link_flags(l.kernel, 0x1 | 0x10);
    firc_app_set_running(l.app, true);
    ASSERT_EQ(FIRC_OK, firc_app_add_group(l.app, bare_group(1, "g", k_two_bare, 2)));
    ASSERT_EQ(FIRC_OK, sets_pass(&l));
    fake_setnl_fail_add_at(l.setk, 1, ENOMEM);
    ASSERT_EQ(FIRC_OK, add_subnet(&l, 1, "10.3.0.0/16"));
    ASSERT_EQ(FIRC_OK, sets_pass(&l));
    uint64_t t0 = bridge_now(&l.bridge);
    ASSERT_EQ(FIRC_OK, sets_pass(&l));
    ASSERT_EQ(FIRC_OK, firc_app_rebuild_netfilter(l.app, NULL));
    ASSERT_EQ_FMTm("no other pass rewrites it", (size_t)0, bridge_count_since(&l.bridge, t0, "create", NULL), "%zu");
    retry_seen_t r = {.app = l.app, .seen = false};
    ASSERTm("the timer fired", run_loop_until(loop, set_retry_fired, &r, 20000));
    uint64_t t1 = bridge_now(&l.bridge);
    ASSERT_EQ(FIRC_OK, sets_pass(&l));
    ASSERT_EQ_FMT((size_t)1, bridge_count_since(&l.bridge, t1, "create", NULL), "%zu");
    ASSERT(set_has(&l, 1, 3));
    locked_app_down(&l);
    firc_loop_destroy(loop);
    PASS();
}

TEST a_first_set_after_a_failure_owes_no_flush(void) {
    locked_app_t l;
    ASSERT(sets_up(&l));
    static const char *const one[] = {"10.1.0.0/16"};
    fake_setnl_fail_next(l.setk, IPSET_CMD_CREATE, ENOMEM, false);
    ASSERT_EQ(FIRC_OK, firc_app_add_group(l.app, bare_group(1, "g", one, 1)));
    ASSERT_EQ(FIRC_OK, sets_pass(&l));
    ASSERT_STR_EQ("not-written", live_reason(&l, 1));
    static const uint8_t flow[4] = {10, 1, 0, 9};
    plant_flow(&l, 1, flow, flow);
    ASSERT_EQ(FIRC_OK, add_subnet(&l, 1, "10.5.0.0/16"));
    ASSERT_EQ(FIRC_OK, sets_pass(&l));
    ASSERT_STR_EQ("live", live_reason(&l, 1));
    ASSERT_FALSE(fake_ct_deleted(l.ctk, flow, 4));
    locked_app_down(&l);
    PASS();
}

TEST a_left_out_group_s_flush_waits_for_a_written_pass(void) {
    locked_app_t l;
    ASSERT(sets_up(&l));
    ASSERT_EQ(FIRC_OK, firc_app_add_group(l.app, bare_group(1, "one", NULL, 0)));
    ASSERT_EQ(FIRC_OK, sets_pass(&l));
    static const char *const two[] = {"10.2.0.0/16"};
    fake_setnl_fail_next(l.setk, IPSET_CMD_CREATE, ENOMEM, false);
    ASSERT_EQ(FIRC_OK, firc_app_add_group(l.app, bare_group(2, "two", two, 1)));
    firc_ip_t fake = {{0}, 0};
    ASSERT(issue_unwritten(&l, "t1.example", 1, &fake));
    firc_fake_ipt_fail_next_write(l.fake, FIRC_ERR_AGAIN);
    ASSERTm("fixture: the pass fails", sets_pass(&l) != FIRC_OK);
    ASSERT_FALSEm("nothing owed while the old tables stand",
                  firc_ruleset_take_flush(firc_app_find_group_by_id(l.app, tag_id(2))));
    static const uint8_t flow[4] = {10, 2, 0, 9};
    plant_flow(&l, 2, flow, flow);
    ASSERT_EQ(FIRC_OK, sets_pass(&l));
    ASSERT_STR_EQ("not-written", live_reason(&l, 2));
    ASSERTm("paid once a pass landed", fake_ct_deleted(l.ctk, flow, 4));
    locked_app_down(&l);
    PASS();
}

static enum greatest_test_res slash_zero_stays_in(bool client) {
    g_app_no_sets = !client;
    locked_app_t l;
    ASSERT(sets_up(&l));
    static const char *const all[] = {"0.0.0.0/0"};
    ASSERT_EQ(FIRC_OK, firc_app_add_group(l.app, bare_group(1, "g", all, 1)));
    ASSERT_EQ(FIRC_OK, sets_pass(&l));
    ASSERT_STR_EQ("live", live_reason(&l, 1));
    if (client) { ASSERT_EQ_FMT((size_t)0, fake_setnl_sets(l.setk), "%zu"); }
    locked_app_down(&l);
    PASS();
}

TEST a_slash_zero_rule_needs_no_set(void) {
    CHECK_CALL(slash_zero_stays_in(true));
    CHECK_CALL(slash_zero_stays_in(false));
    PASS();
}

TEST a_kernel_without_ip_set_costs_no_set_message_after_the_first_pass(void) {
    locked_app_t l;
    ASSERT(sets_up(&l));
    fake_setnl_no_subsystem(l.setk);
    static const char *const one[] = {"10.1.0.0/16"};
    ASSERT_EQ(FIRC_OK, firc_app_add_group(l.app, bare_group(1, "one", one, 1)));
    uint64_t mark = journal_mark();
    size_t at_start = fake_setnl_messages(l.setk);
    ASSERT_EQ(FIRC_OK, sets_pass(&l));
    ASSERT_STR_EQ("not-written", live_reason(&l, 1));
    ASSERT(journal_says(mark, "group \"one\" (01010101) is left out of netfilter: its subnet set is not in the kernel"));
    size_t before = fake_setnl_messages(l.setk);
    ASSERT_EQ_FMTm("the write's one probe, no sweep", at_start + 1, before, "%zu");
    ASSERT_EQ(FIRC_OK, sets_pass(&l));
    ASSERT_EQ(FIRC_OK, sets_pass(&l));
    ASSERT_EQ_FMT(before, fake_setnl_messages(l.setk), "%zu");
    ASSERT_FALSE(journal_says(mark, "subnet sets no group names"));
    locked_app_down(&l);
    PASS();
}

TEST a_sweep_on_a_kernel_that_lost_ip_set_is_done_and_silent(void) {
    locked_app_t l;
    ASSERT(two_bare_up(&l));
    fake_setnl_no_subsystem(l.setk);
    ASSERT(firc_app_remove_group_by_id(l.app, tag_id(1)));
    uint64_t mark = journal_mark();
    ASSERT_EQ(FIRC_OK, sets_pass(&l));
    size_t before = fake_setnl_messages(l.setk);
    ASSERT_EQ(FIRC_OK, sets_pass(&l));
    ASSERT_EQ_FMT(before, fake_setnl_messages(l.setk), "%zu");
    ASSERT_FALSE(journal_says(mark, "subnet sets no group names"));
    locked_app_down(&l);
    PASS();
}

static bool g_fail_set_retry_timer;

typedef struct {
    firc_app_t *app;
    fake_setnl_t *refail;
    size_t refail_until;
    uint64_t asked[16];
    size_t n;
} set_retry_log_t;

static set_retry_log_t g_set_retry_log;

firc_err_t __real_firc_loop_add_timer(firc_loop_t *loop, uint64_t initial_ms, uint64_t interval_ms, firc_timer_cb cb,
                                      void *ud, int *out_id);
firc_err_t __wrap_firc_loop_add_timer(firc_loop_t *loop, uint64_t initial_ms, uint64_t interval_ms, firc_timer_cb cb,
                                      void *ud, int *out_id);
firc_err_t __wrap_firc_loop_add_timer(firc_loop_t *loop, uint64_t initial_ms, uint64_t interval_ms, firc_timer_cb cb,
                                      void *ud, int *out_id) {
    if (g_fail_set_retry_timer && initial_ms == FIRC_APP_RETRY_MIN_MS && interval_ms == 0) { return FIRC_ERR_SYS; }
    set_retry_log_t *g = &g_set_retry_log;
    if (g->app != NULL && ud == g->app && interval_ms == 0 && initial_ms >= FIRC_APP_RETRY_MIN_MS &&
        initial_ms <= FIRC_APP_RETRY_MAX_MS) {
        if (g->n < sizeof(g->asked) / sizeof(g->asked[0])) { g->asked[g->n++] = initial_ms; }
        if (g->refail != NULL && g->n < g->refail_until) { fake_setnl_fail_add_at(g->refail, 1, ENOMEM); }
        initial_ms = 1;
    }
    return __real_firc_loop_add_timer(loop, initial_ms, interval_ms, cb, ud, out_id);
}

static bool failing_set_on_a_loop(locked_app_t *l, firc_loop_t **loop) {
    if (firc_loop_create(loop) != FIRC_OK || !locked_app_up_ex(l, *loop, tap_fake_open, false)) { return false; }
    fake_rtnl_set_link_flags(l->kernel, 0x1 | 0x10);
    firc_app_set_running(l->app, true);
    if (firc_app_add_group(l->app, bare_group(1, "g", k_two_bare, 2)) != FIRC_OK || sets_pass(l) != FIRC_OK) {
        return false;
    }
    fake_setnl_fail_add_at(l->setk, 1, ENOMEM);
    return add_subnet(l, 1, "10.3.0.0/16") == FIRC_OK && sets_pass(l) == FIRC_OK && set_has(l, 1, 2);
}

TEST a_retry_that_could_not_be_armed_is_written_by_the_next_pass(void) {
    firc_loop_t *loop = NULL;
    locked_app_t l;
    ASSERT(failing_set_on_a_loop(&l, &loop));
    g_fail_set_retry_timer = true;
    bool ran = run_loop_for(loop, 100);
    g_fail_set_retry_timer = false;
    ASSERT(ran);
    ASSERT_FALSEm("fixture: no timer", firc_app_set_retry_armed_for_test(l.app));
    uint64_t t0 = bridge_now(&l.bridge);
    ASSERT_EQ(FIRC_OK, sets_pass(&l));
    ASSERT_EQ_FMT((size_t)1, bridge_count_since(&l.bridge, t0, "create", NULL), "%zu");
    ASSERT(set_has(&l, 1, 3));
    locked_app_down(&l);
    firc_loop_destroy(loop);
    PASS();
}

TEST a_cancelled_retry_pass_leaves_the_retry_to_its_rerun(void) {
    firc_loop_t *loop = NULL;
    locked_app_t l;
    ASSERT(failing_set_on_a_loop(&l, &loop));
    retry_seen_t r = {.app = l.app, .seen = false};
    ASSERTm("the timer fired", run_loop_until(loop, set_retry_fired, &r, 20000));
    firc_cancel_t *cancel = firc_cancel_new();
    ASSERT(cancel != NULL);
    firc_cancel_raise(cancel);
    uint64_t t0 = bridge_now(&l.bridge);
    firc_err_t err = firc_app_rebuild_netfilter_kind(l.app, cancel, false);
    firc_cancel_free(cancel);
    ASSERT_EQ(FIRC_ERR_CANCELED, err);
    ASSERT_EQ_FMTm("fixture: nothing written", (size_t)0, bridge_count_since(&l.bridge, t0, "create", NULL), "%zu");
    ASSERT_EQ(FIRC_OK, sets_pass(&l));
    ASSERT_EQ_FMT((size_t)1, bridge_count_since(&l.bridge, t0, "create", NULL), "%zu");
    ASSERT(set_has(&l, 1, 3));
    locked_app_down(&l);
    firc_loop_destroy(loop);
    PASS();
}

TEST a_refused_first_set_sends_no_sweep(void) {
    locked_app_t l;
    ASSERT(sets_up(&l));
    static const char *const one[] = {"10.1.0.0/16"};
    fake_setnl_fail_next(l.setk, IPSET_CMD_CREATE, EINVAL, false);
    ASSERT_EQ(FIRC_OK, firc_app_add_group(l.app, bare_group(1, "one", one, 1)));
    uint64_t t0 = bridge_now(&l.bridge);
    ASSERT_EQ(FIRC_OK, sets_pass(&l));
    ASSERT_EQ_FMTm("fixture: the create was tried", (size_t)1, bridge_count_since(&l.bridge, t0, "create", NULL), "%zu");
    ASSERT_EQ_FMT((size_t)0, bridge_count_since(&l.bridge, t0, "list", NULL), "%zu");
    locked_app_down(&l);
    PASS();
}

TEST a_group_whose_set_write_fails_is_not_written_until_the_retry_lands(void) {
    firc_loop_t *loop = NULL;
    ASSERT_EQ(FIRC_OK, firc_loop_create(&loop));
    locked_app_t l;
    ASSERT(locked_app_up_ex(&l, loop, tap_fake_open, false));
    fake_rtnl_set_link_flags(l.kernel, 0x1 | 0x10);
    firc_app_set_running(l.app, true);
    ASSERT_EQ(FIRC_OK, firc_app_add_group(l.app, bare_group(1, "g", k_two_bare, 2)));
    ASSERT_EQ(FIRC_OK, sets_pass(&l));
    ASSERT_STR_EQ("live", live_reason(&l, 1));
    fake_setnl_fail_add_at(l.setk, 1, ENOMEM);
    ASSERT_EQ(FIRC_OK, add_subnet(&l, 1, "10.3.0.0/16"));
    ASSERT_EQ(FIRC_OK, sets_pass(&l));
    ASSERT_STR_EQ("not-written", live_reason(&l, 1));
    ASSERT(chain_marks(&l, tag_id(1), "10.1.0.0/16"));
    ASSERT(chain_marks(&l, tag_id(1), "192.0.2.0/24"));
    ASSERT(set_has(&l, 1, 2));
    retry_seen_t r = {.app = l.app, .seen = false};
    ASSERTm("the timer fired", run_loop_until(loop, set_retry_fired, &r, 20000));
    ASSERT_EQ(FIRC_OK, sets_pass(&l));
    ASSERT(set_has(&l, 1, 3));
    ASSERT_STR_EQ("live", live_reason(&l, 1));
    locked_app_down(&l);
    firc_loop_destroy(loop);
    PASS();
}

TEST a_failed_set_whose_content_returns_is_live_without_a_write(void) {
    locked_app_t l;
    ASSERT(two_bare_up(&l));
    fake_setnl_fail_add_at(l.setk, 1, ENOMEM);
    ASSERT_EQ(FIRC_OK, add_subnet(&l, 1, "10.3.0.0/16"));
    ASSERT_EQ(FIRC_OK, sets_pass(&l));
    ASSERT_STR_EQ("not-written", live_reason(&l, 1));
    ASSERT_EQ(FIRC_OK, firc_app_update_group(l.app, tag_id(1), bare_group(1, "g", k_two_bare, 2)));
    uint64_t t0 = bridge_now(&l.bridge);
    ASSERT_EQ(FIRC_OK, sets_pass(&l));
    ASSERT_EQ_FMT((size_t)0, bridge_count_since(&l.bridge, t0, "create", NULL), "%zu");
    ASSERT_STR_EQ("live", live_reason(&l, 1));
    locked_app_down(&l);
    PASS();
}

TEST a_failed_set_whose_prefixes_all_went_is_live_after_one_pass(void) {
    locked_app_t l;
    ASSERT(two_bare_up(&l));
    fake_setnl_fail_add_at(l.setk, 1, ENOMEM);
    ASSERT_EQ(FIRC_OK, add_subnet(&l, 1, "10.3.0.0/16"));
    ASSERT_EQ(FIRC_OK, sets_pass(&l));
    ASSERT_STR_EQ("not-written", live_reason(&l, 1));
    ASSERT_EQ(FIRC_OK, firc_app_update_group(l.app, tag_id(1), bare_group(1, "g", NULL, 0)));
    ASSERT_EQ(FIRC_OK, sets_pass(&l));
    ASSERT_STR_EQ("live", live_reason(&l, 1));
    locked_app_down(&l);
    PASS();
}

static bool group_live_with_set(locked_app_t *l, size_t n) {
    for (int i = 0; i < 500; i++) {
        if (set_has(l, 1, n) && strcmp(live_reason(l, 1), "live") == 0) { return true; }
        sleep_ms(10);
    }
    return false;
}

TEST a_live_set_that_vanished_is_written_again(void) {
    locked_app_t l;
    ASSERT(locked_app_up(&l));
    fake_rtnl_set_link_flags(l.kernel, 0x1 | 0x10);
    firc_app_set_running(l.app, true);
    uint64_t started = firc_app_nf_passes_for_test(l.app);
    static const char *const kept[] = {"10.9.0.0/16"};
    ASSERT_EQ(FIRC_OK, firc_app_add_group(l.app, bare_group(2, "kept", kept, 1)));
    ASSERT_EQ(FIRC_OK, firc_app_add_group(l.app, bare_group(1, "g", k_two_bare, 2)));
    ASSERT(wait_written_after(&l, started));
    ASSERT(group_live_with_set(&l, 2));
    ASSERT(wait_set_count(l.setk, "FIRC_02020202S4", 1));
    char s4[FIRC_SET_NAME_MAX], t4[FIRC_SET_NAME_MAX];
    set_of(1, false, s4, sizeof(s4));
    set_of(1, true, t4, sizeof(t4));
    firc_app_nf_enter(l.app);
    firc_err_t dropped = firc_setnl_destroy(l.sets, s4);
    firc_app_nf_leave(l.app);
    ASSERT_EQ(FIRC_OK, dropped);
    ASSERTm("fixture: the set is gone", !fake_setnl_has(l.setk, s4));
    uint64_t t0 = bridge_now(&l.bridge);
    ASSERT_EQ(FIRC_OK, firc_app_force_commit_iptables(l.app));
    ASSERTm("the set came back and the group is live", group_live_with_set(&l, 2));
    uint64_t rewritten = bridge_first_since(&l.bridge, t0, "create", t4);
    ASSERT(rewritten != 0);
    size_t lists = 0;
    for (uint64_t at = t0; (at = bridge_first_since(&l.bridge, at, "list", NULL)) != 0 && at < rewritten;) { lists++; }
    ASSERT_EQ_FMTm("one names dump found it", (size_t)1, lists, "%zu");
    ASSERT_EQ_FMTm("the set still there is not written again", (size_t)0,
                   bridge_count_since(&l.bridge, t0, "create", "FIRC_02020202T4"), "%zu");
    ASSERT_STR_EQ("live", live_reason(&l, 2));
    locked_app_down(&l);
    PASS();
}

TEST a_family_without_an_engine_needs_no_set(void) {
    g_app_no_v6 = true;
    locked_app_t l;
    ASSERT(sets_up(&l));
    fake_setnl_plant(l.setk, "FIRC_01010101S6", 6);
    firc_group_t *g = bare_group(1, "g", NULL, 0);
    firc_group_add_rule(g, edit_rule(FIRC_RULE_SUBNET, "10.1.0.0/16"));
    firc_group_add_rule(g, edit_rule(FIRC_RULE_SUBNET6, "2001:db8::/32"));
    ASSERT_EQ(FIRC_OK, firc_app_add_group(l.app, g));
    ASSERT_EQ(FIRC_OK, sets_pass(&l));
    ASSERT_STR_EQ("live", live_reason(&l, 1));
    ASSERT(set_has(&l, 1, 1));
    ASSERT_EQ_FMT((size_t)0, bridge_count_since(&l.bridge, 0, "create", "FIRC_01010101T6"), "%zu");
    ASSERT_FALSEm("the sweep kept only S4", fake_setnl_has(l.setk, "FIRC_01010101S6"));
    locked_app_down(&l);
    PASS();
}

TEST a_pass_whose_tables_fail_after_a_set_write_does_not_sweep(void) {
    locked_app_t l;
    ASSERT(two_bare_up(&l));
    static const char *const two[] = {"10.2.0.0/16"};
    char s1[FIRC_SET_NAME_MAX];
    set_of(1, false, s1, sizeof(s1));
    fake_setnl_reference(l.setk, s1, true);
    ASSERT(firc_app_remove_group_by_id(l.app, tag_id(1)));
    ASSERT_EQ(FIRC_OK, sets_pass(&l));
    ASSERTm("fixture: busy", fake_setnl_has(l.setk, s1));
    fake_setnl_reference(l.setk, s1, false);
    ASSERT_EQ(FIRC_OK, firc_app_add_group(l.app, bare_group(2, "two", two, 1)));
    uint64_t t0 = bridge_now(&l.bridge);
    firc_fake_ipt_fail_next_write(l.fake, FIRC_ERR_IO);
    ASSERTm("fixture: the tables fail", sets_pass(&l) != FIRC_OK);
    ASSERTm("fixture: the set was written", set_has(&l, 2, 1));
    ASSERT_EQ_FMT((size_t)0, bridge_count_since(&l.bridge, t0, "list", NULL), "%zu");
    ASSERT(fake_setnl_has(l.setk, s1));
    ASSERT_EQ(FIRC_OK, sets_pass(&l));
    ASSERT_FALSE(fake_setnl_has(l.setk, s1));
    locked_app_down(&l);
    PASS();
}

typedef struct {
    locked_app_t *l;
    bool edited;
} spacing_t;

static bool retry_spacing_done(void *ud) {
    spacing_t *s = ud;
    set_retry_log_t *g = &g_set_retry_log;
    if (!s->edited && g->n == 8 && !firc_app_set_retry_armed_for_test(s->l->app) &&
        firc_app_set_retry_backoff_for_test(s->l->app) == 0 && set_has(s->l, 1, 3)) {
        s->edited = true;
        fake_setnl_fail_add_at(s->l->setk, 1, ENOMEM);
        fake_setnl_fail_add_also(s->l->setk, 2, ENOMEM);
        (void)add_subnet(s->l, 1, "10.4.0.0/16");
    }
    return s->edited && g->n == 9;
}

TEST the_set_retry_doubles_to_a_minute_and_starts_over_after_a_success(void) {
    firc_loop_t *loop = NULL;
    ASSERT_EQ(FIRC_OK, firc_loop_create(&loop));
    locked_app_t l;
    ASSERT(locked_app_up_with_loop(&l, loop));
    fake_rtnl_set_link_flags(l.kernel, 0x1 | 0x10);
    firc_app_set_running(l.app, true);
    uint64_t started = firc_app_nf_passes_for_test(l.app);
    ASSERT_EQ(FIRC_OK, firc_app_add_group(l.app, bare_group(1, "g", k_two_bare, 2)));
    ASSERT(wait_written_after(&l, started));
    ASSERT(wait_set_count(l.setk, "FIRC_01010101S4", 2));
    memset(&g_set_retry_log, 0, sizeof(g_set_retry_log));
    g_set_retry_log.refail = l.setk;
    g_set_retry_log.refail_until = 8;
    g_set_retry_log.app = l.app;
    fake_setnl_fail_add_at(l.setk, 1, ENOMEM);
    ASSERT_EQ(FIRC_OK, add_subnet(&l, 1, "10.3.0.0/16"));
    spacing_t sp = {.l = &l, .edited = false};
    bool done = run_loop_until(loop, retry_spacing_done, &sp, 10000);
    set_retry_log_t got = g_set_retry_log;
    memset(&g_set_retry_log, 0, sizeof(g_set_retry_log));
    ASSERT(done);
    static const uint64_t want[9] = {1000, 2000, 4000, 8000, 16000, 32000, 60000, 60000, 1000};
    for (size_t i = 0; i < 9; i++) { ASSERT_EQ_FMT(want[i], got.asked[i], "%" PRIu64); }
    locked_app_down(&l);
    firc_loop_destroy(loop);
    PASS();
}

TEST a_kernel_without_ip_set_arms_no_retry(void) {
    firc_loop_t *loop = NULL;
    ASSERT_EQ(FIRC_OK, firc_loop_create(&loop));
    locked_app_t l;
    ASSERT(locked_app_up_with_loop(&l, loop));
    fake_setnl_no_subsystem(l.setk);
    fake_rtnl_set_link_flags(l.kernel, 0x1 | 0x10);
    firc_app_set_running(l.app, true);
    memset(&g_set_retry_log, 0, sizeof(g_set_retry_log));
    g_set_retry_log.app = l.app;
    uint64_t started = firc_app_nf_passes_for_test(l.app);
    static const char *const one[] = {"10.1.0.0/16"};
    ASSERT_EQ(FIRC_OK, firc_app_add_group(l.app, bare_group(1, "one", one, 1)));
    ASSERT(wait_written_after(&l, started));
    uint64_t passes = firc_app_nf_passes_for_test(l.app);
    bool ran = run_loop_for(loop, 300);
    size_t arms = g_set_retry_log.n;
    memset(&g_set_retry_log, 0, sizeof(g_set_retry_log));
    ASSERT(ran);
    ASSERT_EQ_FMT((size_t)0, arms, "%zu");
    ASSERT_FALSE(firc_app_set_retry_armed_for_test(l.app));
    ASSERT_EQ_FMT(passes, firc_app_nf_passes_for_test(l.app), "%" PRIu64);
    ASSERT_STR_EQ("not-written", live_reason(&l, 1));
    locked_app_down(&l);
    firc_loop_destroy(loop);
    PASS();
}

static const firc_ip_t k_cf_a = {{104, 16, 0, 10}, 4};
static const firc_ip_t k_cf_b = {{104, 16, 0, 11}, 4};
static const firc_ip_t k_cf_c = {{104, 16, 0, 12}, 4};
static const firc_ip_t k_cf_d = {{104, 16, 0, 13}, 4};

static _Atomic int g_cf_calls;
static _Atomic int g_cf_a_calls;
static _Atomic bool g_cf_hold;
static _Atomic bool g_cf_fail;

static bool cf_fast_probe(void *ud, const char *host, const firc_ip_t *addr, uint32_t mark, double *secs) {
    (void)ud;
    (void)addr;
    (void)mark;
    atomic_fetch_add(&g_cf_calls, 1);
    if (host[0] == 'a') { atomic_fetch_add(&g_cf_a_calls, 1); }
    *secs = 0.05;
    return !atomic_load(&g_cf_fail);
}

static bool cf_held_probe(void *ud, const char *host, const firc_ip_t *addr, uint32_t mark, double *secs) {
    for (int i = 0; i < 5000 && atomic_load(&g_cf_hold); i++) { sleep_ms(1); }
    return cf_fast_probe(ud, host, addr, mark, secs);
}

static void cf_reset(void) {
    atomic_store(&g_cf_calls, 0);
    atomic_store(&g_cf_a_calls, 0);
    atomic_store(&g_cf_fail, false);
}

static bool cf_range_rule_there(locked_app_t *l) {
    firc_ipt_rule_t *const *rules = NULL;
    size_t n = 0;
    bool found = false;
    if (firc_fake_ipt_get_rules(l->fake, "nat", "FIRC_DNAT", &rules, &n)) {
        for (size_t i = 0; i < n && !found; i++) {
            char *text = firc_ipt_rule_string(rules[i]);
            found = text != NULL && strstr(text, "80,443") != NULL;
            free(text);
        }
    }
    return found;
}

static firc_group_t *cf_group(firc_group_t *g) {
    g->cloudflare = true;
    return g;
}

static bool issue_cf_at(locked_app_t *l, const char *name, uint8_t tag, const firc_ip_t *real, int64_t when,
                        firc_ip_t *fake) {
    char gid[FIRC_ID_STR_LEN];
    firc_id_format((firc_id_t){{tag, tag, tag, tag}}, gid);
    firc_app_nf_enter(l->app);
    bool ok = firc_fakeip_get_in(l->pool, name, gid, when, FIRC_FAKEIP_KIND_CF, fake, NULL) == FIRC_OK &&
              firc_fakeip_set_reals(l->pool, name, gid, TNOW, real, 1, NULL) == FIRC_OK;
    if (ok) { firc_app_pool_changed(l->app); }
    firc_app_nf_leave(l->app);
    return ok;
}

static bool issue_cf(locked_app_t *l, const char *name, uint8_t tag, const firc_ip_t *real, firc_ip_t *fake) {
    return issue_cf_at(l, name, tag, real, (int64_t)time(NULL), fake);
}

static bool cf_rereal_waits(locked_app_t *l, const char *name, uint8_t tag, const firc_ip_t *real,
                            const firc_ip_t *fake) {
    char gid[FIRC_ID_STR_LEN];
    firc_id_format((firc_id_t){{tag, tag, tag, tag}}, gid);
    bool ok = firc_fakeip_set_reals(l->pool, name, gid, TNOW, real, 1, NULL) == FIRC_OK;
    bool waits = firc_fakeip_needs_commit(l->pool, fake);
    firc_app_pool_changed(l->app);
    return ok && waits;
}

static bool cf_target(locked_app_t *l, uint8_t tag, unsigned fam, firc_ip_t *out) {
    char gid[FIRC_ID_STR_LEN];
    firc_id_format((firc_id_t){{tag, tag, tag, tag}}, gid);
    firc_fakeip_snapshot_t *s = firc_fakeip_snapshot_take(l->pool);
    firc_ip_t got = {{0}, 0};
    bool has = s != NULL && firc_fakeip_snapshot_cf_target(s, gid, fam, &got);
    firc_fakeip_snapshot_free(s);
    if (out != NULL) { *out = got; }
    return has;
}

static bool cf_settled(locked_app_t *l, firc_loop_t *loop) {
    for (int i = 0; i < 300; i++) {
        bool busy = false;
        for (uint8_t tag = 1; tag <= 3 && !busy; tag++) {
            firc_id_t id = {{tag, tag, tag, tag}};
            busy = firc_app_cf_busy_for_test(l->app, id, FIRC_FAM_V4) ||
                   firc_app_cf_busy_for_test(l->app, id, FIRC_FAM_V6);
        }
        if (!busy) { return true; }
        if (!run_loop_for(loop, 10)) { return false; }
    }
    return false;
}

static bool cf_written_after(locked_app_t *l, firc_loop_t *loop, uint64_t started) {
    return wait_written_after(l, started) && run_loop_for(loop, 20);
}

static bool cf_written_from_now(locked_app_t *l, firc_loop_t *loop) {
    uint64_t started = firc_app_nf_passes_for_test(l->app);
    firc_app_pool_changed(l->app);
    return cf_written_after(l, loop, started);
}

static bool cf_has(locked_app_t *l, uint8_t tag) {
    firc_app_nf_enter(l->app);
    bool has = cf_target(l, tag, FIRC_FAM_V4, NULL);
    firc_app_nf_leave(l->app);
    return has;
}

static bool cf_has_soon(locked_app_t *l, firc_loop_t *loop, uint8_t tag) {
    for (int i = 0; i < 300; i++) {
        if (cf_has(l, tag)) { return true; }
        if (!run_loop_for(loop, 10)) { return false; }
    }
    return false;
}

static bool cf_ready(locked_app_t *l, firc_loop_t *loop, uint8_t tag, const char *name, firc_ip_t *fake) {
    uint64_t started = firc_app_nf_passes_for_test(l->app);
    if (!issue_cf(l, name, tag, &k_cf_a, fake) || !cf_written_after(l, loop, started)) { return false; }
    started = firc_app_nf_passes_for_test(l->app);
    firc_app_cf_tick(l->app);
    if (!cf_settled(l, loop)) { return false; }
    return cf_has(l, tag) && cf_written_after(l, loop, started);
}

static bool cf_live(locked_app_t *l, firc_loop_t *loop, uint8_t tag) {
    for (int i = 0; i < 300; i++) {
        if (strcmp(live_reason(l, tag), "live") == 0) { return true; }
        if (!run_loop_for(loop, 10)) { return false; }
    }
    return false;
}

TEST switching_cloudflare_off_holds_the_next_cf_answer_before_any_pass(void) {
    firc_loop_t *loop = NULL;
    ASSERT_EQ(FIRC_OK, firc_loop_create(&loop));
    locked_app_t l;
    ASSERT(locked_app_up_with_loop(&l, loop));
    fake_rtnl_set_link_flags(l.kernel, 0x1 | 0x10);
    firc_app_set_running(l.app, true);
    cf_reset();
    firc_app_set_cfprobe_for_test(l.app, cf_fast_probe, NULL);
    ASSERT_EQ(FIRC_OK, firc_app_add_group(l.app, cf_group(activation_group(1, "a.example", NULL, NULL))));
    firc_ip_t fa = {{0}, 0};
    ASSERT(cf_ready(&l, loop, 1, "a.example", &fa));
    firc_app_nf_enter(l.app);
    bool fixture_waits = cf_rereal_waits(&l, "a.example", 1, &k_cf_b, &fa);
    firc_app_nf_leave(l.app);
    ASSERT_FALSEm("fixture: a committed target lets a covered answer through", fixture_waits);

    firc_app_nf_enter(l.app);
    ASSERT_EQ(FIRC_OK, firc_app_update_group(l.app, (firc_id_t){{1, 1, 1, 1}},
                                             activation_group(1, "a.example", NULL, NULL)));
    bool has = cf_target(&l, 1, FIRC_FAM_V4, NULL);
    bool waits = cf_rereal_waits(&l, "a.example", 1, &k_cf_c, &fa);
    firc_app_nf_leave(l.app);
    locked_app_down(&l);
    firc_loop_destroy(loop);
    ASSERT_FALSE(has);
    ASSERT(waits);
    PASS();
}

TEST a_moved_group_holds_cf_answers_until_a_new_target(void) {
    firc_loop_t *loop = NULL;
    ASSERT_EQ(FIRC_OK, firc_loop_create(&loop));
    locked_app_t l;
    ASSERT(locked_app_up_with_loop(&l, loop));
    fake_rtnl_set_link_flags(l.kernel, 0x1 | 0x10);
    firc_rtnl_set_nametoindex_for_test(up_links);
    firc_app_set_running(l.app, true);
    cf_reset();
    firc_app_set_cfprobe_for_test(l.app, cf_fast_probe, NULL);
    ASSERT_EQ(FIRC_OK, firc_app_add_group(l.app, cf_group(listed_group(1, "a.example"))));
    ASSERT(first_pass_done(&l));
    firc_ip_t fa = {{0}, 0};
    ASSERT(cf_ready(&l, loop, 1, "a.example", &fa));

    firc_app_nf_enter(l.app);
    ASSERT_EQ(FIRC_OK, firc_app_move_group(l.app, k_g1, 1, false));
    bool has = cf_target(&l, 1, FIRC_FAM_V4, NULL);
    bool waits = cf_rereal_waits(&l, "a.example", 1, &k_cf_b, &fa);
    firc_app_nf_leave(l.app);
    ASSERT_FALSE(has);
    ASSERT(waits);

    int calls = atomic_load(&g_cf_calls);
    ASSERTm("checked again at once, not at the next tick", cf_has_soon(&l, loop, 1));
    ASSERT(atomic_load(&g_cf_calls) > calls);
    ASSERT(cf_settled(&l, loop));
    ASSERT(cf_written_from_now(&l, loop));
    firc_app_nf_enter(l.app);
    waits = cf_rereal_waits(&l, "a.example", 1, &k_cf_c, &fa);
    firc_app_nf_leave(l.app);
    ASSERT_FALSE(waits);
    listed_down(&l);
    firc_loop_destroy(loop);
    PASS();
}

TEST a_desync_group_gets_no_target(void) {
    firc_loop_t *loop = NULL;
    ASSERT_EQ(FIRC_OK, firc_loop_create(&loop));
    locked_app_t l;
    ASSERT(locked_app_up_with_loop(&l, loop));
    fake_rtnl_set_link_flags(l.kernel, 0x1 | 0x10);
    firc_app_set_running(l.app, true);
    cf_reset();
    firc_app_set_cfprobe_for_test(l.app, cf_fast_probe, NULL);
    set_desync_dev(l.app, 3, "tunvless3", true);
    ASSERT_EQ(FIRC_OK, firc_app_add_group(l.app, cf_group(tunnel_group(1, "a.example", "tunvless3"))));
    ASSERT_EQ(FIRC_OK, firc_app_add_group(l.app, cf_group(activation_group(2, "b.example", NULL, NULL))));
    ASSERT(cf_live(&l, loop, 1));
    firc_ip_t fa = {{0}, 0}, fb = {{0}, 0};
    ASSERT(issue_cf(&l, "a.example", 1, &k_cf_a, &fa));
    ASSERT(cf_ready(&l, loop, 2, "b.example", &fb));
    ASSERT_EQ(0, atomic_load(&g_cf_a_calls));
    ASSERT_FALSE(cf_has(&l, 1));
    locked_app_down(&l);
    firc_loop_destroy(loop);
    PASS();
}

TEST a_checker_move_onto_a_desync_entry_withdraws_the_cf_target(void) {
    firc_loop_t *loop = NULL;
    ASSERT_EQ(FIRC_OK, firc_loop_create(&loop));
    locked_app_t l;
    ASSERT(locked_app_up_with_loop(&l, loop));
    fake_rtnl_set_link_flags(l.kernel, 0x1 | 0x10);
    firc_app_set_running(l.app, true);
    cf_reset();
    firc_app_set_cfprobe_for_test(l.app, cf_fast_probe, NULL);
    static const uint16_t none[FIRC_KTCP_DEVICES] = {0};
    char names[FIRC_KTCP_DEVICES][FIRC_KTCP_NAME_CAP] = {{0}};
    bool flags[FIRC_KTCP_DEVICES] = {false};
    snprintf(names[2], sizeof names[2], "tunvless2");
    snprintf(names[3], sizeof names[3], "tunvless3");
    flags[3] = true;
    firc_app_set_tunnels(l.app, none, (const char(*)[FIRC_KTCP_NAME_CAP])names, flags, k_no_v6);
    firc_group_t *g = cf_group(tunnel_group(1, "a.example", "tunvless2"));
    static const char *const entries[] = {"tunvless2", "tunvless3"};
    firc_group_set_ifaces(g, entries, 2);
    ASSERT_EQ(FIRC_OK, firc_app_add_group(l.app, g));
    ASSERT(cf_live(&l, loop, 1));
    firc_ip_t fa = {{0}, 0};
    ASSERT(cf_ready(&l, loop, 1, "a.example", &fa));
    ASSERT(cf_has(&l, 1));
    ASSERT_EQ(FIRC_OK, firc_app_move_group(l.app, (firc_id_t){{1, 1, 1, 1}}, 1, false));
    firc_app_cf_tick(l.app);
    ASSERT(cf_settled(&l, loop));
    ASSERT_FALSE(cf_has(&l, 1));
    locked_app_down(&l);
    firc_loop_destroy(loop);
    PASS();
}

TEST a_nodes_tunnel_group_still_gets_a_target(void) {
    firc_loop_t *loop = NULL;
    ASSERT_EQ(FIRC_OK, firc_loop_create(&loop));
    locked_app_t l;
    ASSERT(locked_app_up_with_loop(&l, loop));
    fake_rtnl_set_link_flags(l.kernel, 0x1 | 0x10);
    firc_app_set_running(l.app, true);
    cf_reset();
    firc_app_set_cfprobe_for_test(l.app, cf_fast_probe, NULL);
    set_desync_dev(l.app, 3, "tunvless3", false);
    ASSERT_EQ(FIRC_OK, firc_app_add_group(l.app, cf_group(tunnel_group(1, "a.example", "tunvless3"))));
    ASSERT(cf_live(&l, loop, 1));
    firc_ip_t fa = {{0}, 0};
    ASSERT(cf_ready(&l, loop, 1, "a.example", &fa));
    ASSERT(cf_has(&l, 1));
    locked_app_down(&l);
    firc_loop_destroy(loop);
    PASS();
}

TEST a_ktcp_group_gets_no_target(void) {
    firc_loop_t *loop = NULL;
    ASSERT_EQ(FIRC_OK, firc_loop_create(&loop));
    locked_app_t l;
    ASSERT(locked_app_up_with_loop(&l, loop));
    fake_rtnl_set_link_flags(l.kernel, 0x1 | 0x10);
    firc_app_set_running(l.app, true);
    cf_reset();
    firc_app_set_cfprobe_for_test(l.app, cf_fast_probe, NULL);
    uint16_t ports[FIRC_KTCP_DEVICES] = {0};
    ports[3] = 3603;
    set_ports(l.app, ports);
    ASSERT_EQ(FIRC_OK, firc_app_add_group(l.app, cf_group(tunnel_group(1, "a.example", "tunvless3"))));
    ASSERT_EQ(FIRC_OK, firc_app_add_group(l.app, cf_group(activation_group(2, "b.example", NULL, NULL))));
    ASSERT(cf_live(&l, loop, 1));
    firc_ip_t fa = {{0}, 0}, fb = {{0}, 0};
    ASSERT(issue_cf(&l, "a.example", 1, &k_cf_a, &fa));
    ASSERT(cf_ready(&l, loop, 2, "b.example", &fb));
    ASSERT_EQ(0, atomic_load(&g_cf_a_calls));
    ASSERT_FALSE(cf_has(&l, 1));
    firc_app_nf_enter(l.app);
    bool range = cf_range_rule_there(&l);
    firc_app_nf_leave(l.app);
    ASSERTm("fixture: the target is written", range);

    firc_app_nf_enter(l.app);
    uint64_t started = firc_app_nf_passes_for_test(l.app);
    uint16_t lo_ports[FIRC_KTCP_DEVICES] = {0};
    lo_ports[0] = 3600;
    lo_ports[3] = 3603;
    char names[FIRC_KTCP_DEVICES][FIRC_KTCP_NAME_CAP] = {{0}};
    snprintf(names[0], sizeof names[0], "lo");
    snprintf(names[3], sizeof names[3], "tunvless3");
    static const bool none[FIRC_KTCP_DEVICES] = {false};
    firc_app_set_tunnels(l.app, lo_ports, (const char(*)[FIRC_KTCP_NAME_CAP])names, none, k_no_v6);
    bool b_has = cf_target(&l, 2, FIRC_FAM_V4, NULL);
    firc_app_cf_tick(l.app);
    bool b_again = cf_target(&l, 2, FIRC_FAM_V4, NULL);
    firc_app_nf_leave(l.app);
    ASSERT_FALSEm("its tunnel redirected now: withdrawn at once", b_has);
    ASSERT_FALSE(b_again);
    ASSERT(cf_written_after(&l, loop, started));
    ASSERT(cf_settled(&l, loop));
    firc_app_nf_enter(l.app);
    range = cf_range_rule_there(&l);
    firc_app_nf_leave(l.app);
    ASSERT_FALSEm("the next pass writes no range rule", range);
    ASSERT_EQ(0, atomic_load(&g_cf_a_calls));
    locked_app_down(&l);
    firc_loop_destroy(loop);
    PASS();
}

TEST a_result_for_a_deleted_group_sets_nothing(void) {
    firc_loop_t *loop = NULL;
    ASSERT_EQ(FIRC_OK, firc_loop_create(&loop));
    locked_app_t l;
    ASSERT(locked_app_up_with_loop(&l, loop));
    fake_rtnl_set_link_flags(l.kernel, 0x1 | 0x10);
    firc_app_set_running(l.app, true);
    atomic_store(&g_cf_hold, true);
    cf_reset();
    firc_app_set_cfprobe_for_test(l.app, cf_held_probe, NULL);
    ASSERT_EQ(FIRC_OK, firc_app_add_group(l.app, cf_group(activation_group(1, "a.example", NULL, NULL))));
    ASSERT_EQ(FIRC_OK, firc_app_add_group(l.app, cf_group(activation_group(2, "b.example", NULL, NULL))));
    firc_ip_t fa = {{0}, 0}, fb = {{0}, 0};
    ASSERT(issue_cf(&l, "a.example", 1, &k_cf_a, &fa));
    ASSERT(issue_cf(&l, "b.example", 2, &k_cf_d, &fb));
    firc_app_cf_tick(l.app);
    ASSERT(firc_app_cf_busy_for_test(l.app, (firc_id_t){{1, 1, 1, 1}}, FIRC_FAM_V4));
    ASSERT(firc_app_cf_busy_for_test(l.app, (firc_id_t){{2, 2, 2, 2}}, FIRC_FAM_V4));
    ASSERT(firc_app_remove_group_by_id(l.app, (firc_id_t){{1, 1, 1, 1}}));
    ASSERT_EQ(FIRC_OK, firc_app_add_group(l.app, cf_group(activation_group(1, "a.example", NULL, NULL))));
    ASSERT(issue_cf(&l, "a.example", 1, &k_cf_a, &fa));
    firc_app_cf_tick(l.app);
    atomic_store(&g_cf_hold, false);
    ASSERT(run_loop_for(loop, 1000));
    int calls = atomic_load(&g_cf_calls);
    bool busy1 = firc_app_cf_busy_for_test(l.app, (firc_id_t){{1, 1, 1, 1}}, FIRC_FAM_V4);
    bool busy2 = firc_app_cf_busy_for_test(l.app, (firc_id_t){{2, 2, 2, 2}}, FIRC_FAM_V4);
    bool a_has = cf_target(&l, 1, FIRC_FAM_V4, NULL);
    firc_ip_t got = {{0}, 0};
    bool b_has = cf_target(&l, 2, FIRC_FAM_V4, &got);
    locked_app_down(&l);
    firc_loop_destroy(loop);
    ASSERT_FALSE(busy1);
    ASSERT_FALSE(busy2);
    ASSERT_FALSEm("the result of the deleted group's check is dropped", a_has);
    ASSERTm("fixture: the other group's result lands", b_has);
    ASSERT_EQ(13, got.b[3]);
    ASSERT_EQ_FMTm("one check per group and family in flight", 2 * FIRC_CFPROBE_TRIES, calls, "%d");
    PASS();
}

TEST a_check_started_before_a_move_sets_nothing(void) {
    firc_loop_t *loop = NULL;
    ASSERT_EQ(FIRC_OK, firc_loop_create(&loop));
    locked_app_t l;
    ASSERT(locked_app_up_with_loop(&l, loop));
    fake_rtnl_set_link_flags(l.kernel, 0x1 | 0x10);
    firc_rtnl_set_nametoindex_for_test(up_links);
    firc_app_set_running(l.app, true);
    atomic_store(&g_cf_hold, true);
    cf_reset();
    firc_app_set_cfprobe_for_test(l.app, cf_held_probe, NULL);
    ASSERT_EQ(FIRC_OK, firc_app_add_group(l.app, cf_group(listed_group(1, "a.example"))));
    firc_ip_t fa = {{0}, 0};
    ASSERT(issue_cf(&l, "a.example", 1, &k_cf_a, &fa));
    firc_app_cf_tick(l.app);
    ASSERT(firc_app_cf_busy_for_test(l.app, k_g1, FIRC_FAM_V4));
    ASSERT_EQ(FIRC_OK, firc_app_move_group(l.app, k_g1, 1, false));
    ASSERT(run_loop_for(loop, 50));
    ASSERT(firc_app_cf_busy_for_test(l.app, k_g1, FIRC_FAM_V4));
    atomic_store(&g_cf_hold, false);
    ASSERT(run_loop_for(loop, 1000));
    bool busy = firc_app_cf_busy_for_test(l.app, k_g1, FIRC_FAM_V4);
    bool has = cf_target(&l, 1, FIRC_FAM_V4, NULL);
    listed_down(&l);
    firc_loop_destroy(loop);
    ASSERT_FALSE(busy);
    ASSERT_FALSEm("measured on the entry it left", has);
    PASS();
}

TEST a_tick_with_nothing_due_takes_no_lock(void) {
    firc_loop_t *loop = NULL;
    ASSERT_EQ(FIRC_OK, firc_loop_create(&loop));
    locked_app_t l;
    ASSERT(locked_app_up_with_loop(&l, loop));
    fake_rtnl_set_link_flags(l.kernel, 0x1 | 0x10);
    firc_app_set_running(l.app, true);
    cf_reset();
    firc_app_set_cfprobe_for_test(l.app, cf_fast_probe, NULL);
    ASSERT_EQ(FIRC_OK, firc_app_add_group(l.app, activation_group(1, "a.example", NULL, NULL)));
    ASSERT(first_pass_done(&l));
    uint64_t before = firc_app_nf_enters_for_test(l.app);
    firc_app_cf_tick(l.app);
    ASSERT_EQ_FMTm("no group checks Cloudflare", (unsigned long long)before,
                   (unsigned long long)firc_app_nf_enters_for_test(l.app), "%llu");

    ASSERT_EQ(FIRC_OK, firc_app_add_group(l.app, cf_group(activation_group(2, "b.example", NULL, NULL))));
    firc_ip_t fb = {{0}, 0};
    uint64_t started = firc_app_nf_passes_for_test(l.app);
    ASSERT(issue_cf(&l, "b.example", 2, &k_cf_a, &fb));
    ASSERT(cf_written_after(&l, loop, started));
    before = firc_app_nf_enters_for_test(l.app);
    firc_app_cf_tick(l.app);
    ASSERTm("fixture: a due check takes the lock", firc_app_nf_enters_for_test(l.app) > before);
    ASSERT(cf_settled(&l, loop));
    ASSERT(cf_has(&l, 2));
    before = firc_app_nf_enters_for_test(l.app);
    firc_app_cf_tick(l.app);
    ASSERT_EQ_FMTm("the target is fresh: nothing due", (unsigned long long)before,
                   (unsigned long long)firc_app_nf_enters_for_test(l.app), "%llu");
    ASSERT_EQ(FIRC_CFPROBE_TRIES, atomic_load(&g_cf_calls));
    locked_app_down(&l);
    firc_loop_destroy(loop);
    PASS();
}

static bool cf_tick_takes_lock(locked_app_t *l, firc_loop_t *loop) {
    uint64_t before = firc_app_nf_enters_for_test(l->app);
    firc_app_cf_tick(l->app);
    bool took = firc_app_nf_enters_for_test(l->app) > before;
    return cf_settled(l, loop) && took;
}

TEST a_group_that_left_cloudflare_costs_a_tick_no_lock(void) {
    firc_loop_t *loop = NULL;
    ASSERT_EQ(FIRC_OK, firc_loop_create(&loop));
    locked_app_t l;
    ASSERT(locked_app_up_with_loop(&l, loop));
    fake_rtnl_set_link_flags(l.kernel, 0x1 | 0x10);
    firc_app_set_running(l.app, true);
    cf_reset();
    firc_app_set_cfprobe_for_test(l.app, cf_fast_probe, NULL);
    ASSERT_EQ(FIRC_OK, firc_app_add_group(l.app, cf_group(activation_group(1, "a.example", NULL, NULL))));
    ASSERT_EQ(FIRC_OK, firc_app_add_group(l.app, cf_group(activation_group(2, "b.example", NULL, NULL))));
    firc_ip_t fa = {{0}, 0}, fb = {{0}, 0};
    ASSERT(issue_cf(&l, "b.example", 2, &k_cf_d, &fb));
    ASSERT(cf_ready(&l, loop, 1, "a.example", &fa));
    ASSERTm("fixture: both groups hold a target", cf_has(&l, 1) && cf_has(&l, 2));

    ASSERT_EQ(FIRC_OK, firc_app_update_group(l.app, (firc_id_t){{1, 1, 1, 1}},
                                             activation_group(1, "a.example", NULL, NULL)));
    firc_group_t *off = cf_group(activation_group(2, "b.example", NULL, NULL));
    off->enable = false;
    ASSERT_EQ(FIRC_OK, firc_app_update_group(l.app, (firc_id_t){{2, 2, 2, 2}}, off));
    ASSERT_FALSE(cf_has(&l, 1) || cf_has(&l, 2));
    (void)cf_tick_takes_lock(&l, loop);
    ASSERT_FALSEm("withdrawn and out: a tick takes no lock", cf_tick_takes_lock(&l, loop));

    ASSERT_EQ(FIRC_OK, firc_app_update_group(l.app, (firc_id_t){{2, 2, 2, 2}},
                                             cf_group(activation_group(2, "b.example", NULL, NULL))));
    ASSERTm("routed again: checked at the next tick", cf_tick_takes_lock(&l, loop));
    ASSERT(cf_has(&l, 2));
    locked_app_down(&l);
    firc_loop_destroy(loop);
    PASS();
}

TEST a_dead_target_no_longer_among_the_candidates_is_dropped(void) {
    g_now_ms = 1000000;
    g_app_mono = test_clock;
    firc_loop_t *loop = NULL;
    ASSERT_EQ(FIRC_OK, firc_loop_create(&loop));
    locked_app_t l;
    ASSERT(locked_app_up_with_loop(&l, loop));
    fake_rtnl_set_link_flags(l.kernel, 0x1 | 0x10);
    firc_app_set_running(l.app, true);
    cf_reset();
    firc_app_set_cfprobe_for_test(l.app, cf_fast_probe, NULL);
    ASSERT_EQ(FIRC_OK, firc_app_add_group(l.app, cf_group(activation_group(1, "a.example", NULL, NULL))));
    firc_ip_t fake = {{0}, 0};
    int64_t now = (int64_t)time(NULL);
    ASSERT(issue_cf_at(&l, "a.example", 1, &k_cf_a, now - 100, &fake));
    firc_app_cf_tick(l.app);
    ASSERT(cf_settled(&l, loop));
    firc_ip_t got = {{0}, 0};
    firc_app_nf_enter(l.app);
    bool has = cf_target(&l, 1, FIRC_FAM_V4, &got);
    firc_app_nf_leave(l.app);
    ASSERTm("fixture: the only candidate is the target", has && got.b[3] == 10);

    static const firc_ip_t k_cf_e = {{104, 16, 0, 14}, 4};
    const firc_ip_t *newer[] = {&k_cf_b, &k_cf_c, &k_cf_d, &k_cf_e};
    for (int i = 0; i < 4; i++) {
        char name[32];
        snprintf(name, sizeof(name), "b%d.example", i);
        ASSERT(issue_cf_at(&l, name, 1, newer[i], now, &fake));
    }
    atomic_store(&g_cf_fail, true);
    atomic_store(&g_cf_a_calls, 0);
    g_now_ms += 600 * 1000;
    firc_app_cf_tick(l.app);
    ASSERT(cf_settled(&l, loop));
    bool after_one = cf_has(&l, 1);
    g_now_ms += 30 * 1000;
    firc_app_cf_tick(l.app);
    ASSERT(cf_settled(&l, loop));
    bool after_two = cf_has(&l, 1);
    int a_calls = atomic_load(&g_cf_a_calls);
    locked_app_down(&l);
    firc_loop_destroy(loop);
    ASSERT_EQ_FMTm("the target is checked by its own name", 2 * FIRC_CFPROBE_TRIES, a_calls, "%d");
    ASSERTm("one failed check keeps it", after_one);
    ASSERT_FALSEm("the second failed check drops it", after_two);
    PASS();
}

TEST a_dead_target_with_no_names_left_is_dropped(void) {
    g_now_ms = 1000000;
    g_app_mono = test_clock;
    firc_loop_t *loop = NULL;
    ASSERT_EQ(FIRC_OK, firc_loop_create(&loop));
    locked_app_t l;
    ASSERT(locked_app_up_with_loop(&l, loop));
    fake_rtnl_set_link_flags(l.kernel, 0x1 | 0x10);
    firc_app_set_running(l.app, true);
    cf_reset();
    firc_app_set_cfprobe_for_test(l.app, cf_fast_probe, NULL);
    ASSERT_EQ(FIRC_OK, firc_app_add_group(l.app, cf_group(activation_group(1, "a.example", NULL, NULL))));
    firc_ip_t fake = {{0}, 0};
    int64_t now = (int64_t)time(NULL);
    ASSERT(issue_cf_at(&l, "a.example", 1, &k_cf_a, now, &fake));
    firc_app_cf_tick(l.app);
    ASSERT(cf_settled(&l, loop));
    ASSERTm("fixture: the only candidate is the target", cf_has(&l, 1));

    firc_app_nf_enter(l.app);
    firc_fakeip_reclaim(l.pool, now + 2 * 86400);
    char gid[FIRC_ID_STR_LEN];
    firc_id_format(k_g1, gid);
    firc_fakeip_cf_cand_t c[1];
    size_t left = firc_fakeip_cf_candidates(l.pool, gid, FIRC_FAM_V4, c, 1);
    firc_app_nf_leave(l.app);
    ASSERT_EQ_FMTm("fixture: no name is left", (size_t)0, left, "%zu");
    atomic_store(&g_cf_fail, true);
    g_now_ms += 600 * 1000;
    firc_app_cf_tick(l.app);
    ASSERT(cf_settled(&l, loop));
    g_now_ms += 30 * 1000;
    firc_app_cf_tick(l.app);
    ASSERT(cf_settled(&l, loop));
    bool has = cf_has(&l, 1);
    locked_app_down(&l);
    firc_loop_destroy(loop);
    ASSERT_FALSE(has);
    PASS();
}

TEST a_group_routed_again_under_its_entry_gets_its_target_back_at_once(void) {
    firc_loop_t *loop = NULL;
    ASSERT_EQ(FIRC_OK, firc_loop_create(&loop));
    locked_app_t l;
    ASSERT(locked_app_up_with_loop(&l, loop));
    fake_rtnl_set_link_flags(l.kernel, 0x1 | 0x10);
    firc_app_set_running(l.app, true);
    cf_reset();
    firc_app_set_cfprobe_for_test(l.app, cf_fast_probe, NULL);
    ASSERT_EQ(FIRC_OK, firc_app_add_group(l.app, cf_group(activation_group(1, "a.example", NULL, NULL))));
    firc_ip_t fa = {{0}, 0};
    ASSERT(cf_ready(&l, loop, 1, "a.example", &fa));

    firc_app_nf_enter(l.app);
    firc_ruleset_t *rs = firc_app_find_group_by_id(l.app, k_g1);
    bool down = rs != NULL && firc_ruleset_disable(rs) == FIRC_OK && !firc_ruleset_routed(rs);
    firc_err_t err = firc_app_update_group(l.app, k_g1, cf_group(activation_group(1, "a.example", NULL, NULL)));
    bool routed = rs != NULL && firc_ruleset_routed(rs);
    bool has = cf_target(&l, 1, FIRC_FAM_V4, NULL);
    firc_app_nf_leave(l.app);
    ASSERTm("fixture: unrouted with no reconcile in between", down);
    ASSERT_EQ(FIRC_OK, err);
    ASSERT(routed);
    ASSERT_FALSEm("fixture: newly routed, the target waits", has);
    int calls = atomic_load(&g_cf_calls);
    bool back = cf_has_soon(&l, loop, 1);
    ASSERT(cf_settled(&l, loop));
    locked_app_down(&l);
    firc_loop_destroy(loop);
    ASSERTm("checked again at once, not after ten minutes", back);
    ASSERT(atomic_load(&g_cf_calls) > calls);
    PASS();
}

GREATEST_MAIN_DEFS();

int main(int argc, char **argv) {
    GREATEST_MAIN_BEGIN();
    GREATEST_SET_TEARDOWN_CB(close_open_list_app, NULL);
    RUN_TEST(create_wraps_preexisting_groups);
    RUN_TEST(a_republish_closes_the_moved_groups_and_forgets_the_gone_ones);
    RUN_TEST(add_group_rejects_duplicate_id);
    RUN_TEST(add_group_rejects_duplicate_rule_id);
    RUN_TEST(add_group_while_not_running_does_not_touch_netfilter);
    RUN_TEST(add_group_while_running_rolls_back_on_failure);
    RUN_TEST(clear_groups_empties_both_lists);
    RUN_TEST(a_pass_waits_for_the_netfilter_lock);
    RUN_TEST(a_capture_survives_the_firmware_rewriting_the_table);
    RUN_TEST(a_capture_has_a_deadline_and_only_one_exists);
    RUN_TEST(a_finished_capture_is_kept_as_last);
    RUN_TEST(a_capture_that_reached_its_end_says_so);
    RUN_TEST(a_group_the_api_made_is_what_the_capture_judges_by);
    RUN_TEST(a_capture_reads_both_sockets);
    RUN_TEST(a_policy_scoped_group_is_judged_with_the_daemons_resolvers);
    RUN_TEST(a_group_added_during_a_capture_is_judged_against);
    RUN_TEST(a_capture_on_an_interface_that_is_not_there_says_so);
    RUN_TEST(a_pass_that_failed_while_a_capture_ran_is_said_out_loud);
    RUN_TEST(one_captures_failed_pass_is_not_the_next_ones);
    RUN_TEST(a_rule_this_kernel_will_not_take_does_not_start_a_capture);
    RUN_TEST(a_capture_probe_that_went_blind_refuses_the_capture);
    RUN_TEST(a_capture_that_cannot_read_does_not_start);
    RUN_TEST(a_reader_that_breaks_ends_the_capture);
    RUN_TEST(the_deadline_ends_the_capture_by_itself);
    RUN_TEST(stopping_early_disarms_the_deadline);
    RUN_TEST(the_rules_carry_the_interfaces_the_capture_started_with);
    RUN_TEST(a_capture_without_a_pool_says_which_thing_is_missing);
    RUN_TEST(stopping_the_daemon_ends_the_capture);
    RUN_TEST(a_capture_logs_its_start_its_stop_and_its_summary);
    RUN_TEST(a_pool_change_does_not_take_the_interrupting_lock_and_asks_for_a_pass);
    RUN_TEST(a_pool_change_right_after_a_pass_gets_its_pass_at_once);
    RUN_TEST(new_names_right_after_one_share_one_snapshot_and_all_get_their_rules);
    RUN_TEST(a_firmware_hook_with_every_table_as_left_gets_only_the_pass_after_the_quiet);
    RUN_TEST(a_firmware_hook_after_a_rewrite_is_answered_at_once);
    RUN_TEST(a_rewrite_in_the_middle_of_a_pass_is_followed_by_a_full_one);
    RUN_TEST(a_rewrite_seen_by_a_pass_that_fails_still_gets_its_full_pass);
    RUN_TEST(a_new_name_s_pass_over_a_rewritten_table_sweeps_too);
    RUN_TEST(a_rewrite_costs_one_repair_and_one_full_pass);
    RUN_TEST(a_repair_reads_only_the_table_that_moved);
    RUN_TEST(a_foreign_rule_put_above_ours_goes_back_below_once_the_hooks_stop);
    RUN_TEST(new_names_after_a_slow_pass_have_their_rules_before_the_answers_go);
    RUN_TEST(a_new_name_after_a_quiet_stretch_takes_its_snapshot_at_once);
    RUN_TEST(a_pool_change_takes_its_snapshot_at_once_even_right_after_a_new_name);
    RUN_TEST(a_new_name_without_a_loop_takes_its_snapshot_at_once);
    RUN_TEST(a_replacement_keeps_the_pool_state_of_groups_that_persist);
    RUN_TEST(a_group_moved_to_dns_or_block_gives_up_its_pool_state);
    RUN_TEST(outside_a_pass_the_rules_read_the_current_snapshot);
    RUN_TEST(replace_groups_takes_the_netfilter_lock_once);
    RUN_TEST(replace_groups_while_running_keeps_the_groups_that_did_not_come_up);
    RUN_TEST(replace_groups_frees_what_it_could_not_add);
    RUN_TEST(stopping_the_daemon_keeps_the_flows_it_was_steering);
    RUN_TEST(a_replacement_keeps_the_flows_of_groups_that_persist);
    RUN_TEST(a_replacement_drops_the_flows_of_groups_it_withdraws);
    RUN_TEST(a_reorder_does_not_move_a_group_s_mark_field);
    RUN_TEST(adding_a_group_ahead_of_another_does_not_take_its_field);
    RUN_TEST(a_removed_group_gives_its_field_back);
    RUN_TEST(a_removed_group_s_entry_leaves_the_store_when_its_flush_is_paid);
    RUN_TEST(an_unreportable_full_pass_asks_once_and_then_says_so);
    RUN_TEST(a_list_group_that_changes_interface_drops_its_flows);
    RUN_TEST(a_list_group_that_is_turned_off_drops_its_flows);
    RUN_TEST(a_removed_group_is_forgotten_by_the_pool);
    RUN_TEST(a_held_answer_waits_only_for_the_families_it_carries);
    RUN_TEST(a_cached_answer_for_a_committed_address_is_not_held);
    RUN_TEST(a_list_host_is_resolved_through_the_groups_resolver_on_its_mark);
    RUN_TEST(a_list_host_of_a_group_kept_on_the_common_upstream_is_asked_unmarked);
    RUN_TEST(a_list_host_of_a_no_fallback_group_without_a_usable_resolver_is_not_resolved);
    RUN_TEST(a_late_fallback_inside_a_raised_proxy_timeout_still_resolves);
    RUN_TEST(an_address_owned_by_another_name_in_the_answer_is_not_taken);
    RUN_TEST(an_address_at_the_end_of_the_cname_chain_is_taken);
    RUN_TEST(a_list_host_nobody_answers_gives_up_at_the_budget);
    RUN_TEST(a_cancel_ends_the_resolve_wait_before_the_budget);
    RUN_TEST(remove_by_id_and_by_index);
    RUN_TEST(the_list_never_holds_the_loopback);
    RUN_TEST(save_config_round_trips);
    RUN_TEST(force_commit_without_a_committer_is_refused);
    RUN_TEST(the_app_publishes_a_route_per_group);
    RUN_TEST(a_firmware_resolver_inside_the_pool_is_dropped);
    RUN_TEST(a_running_group_s_route_carries_its_real_mark_and_v6_route);
    RUN_TEST(a_blackhole_group_answers_aaaa_with_nodata);
    RUN_TEST(a_group_on_a_desync_tunnel_answers_aaaa_with_nodata);
    RUN_TEST(a_group_on_a_nodes_tunnel_keeps_its_aaaa);
    RUN_TEST(a_desync_flag_change_alone_republishes_the_route);
    RUN_TEST(a_checker_move_onto_a_desync_entry_takes_the_doh_default_and_back);
    RUN_TEST(a_desync_group_with_its_own_server_keeps_it);
    RUN_TEST(a_checker_move_onto_a_desync_entry_drops_aaaa_and_back);
    RUN_TEST(a_group_moved_onto_a_desync_tunnel_drops_aaaa);
    RUN_TEST(a_group_moved_off_a_desync_tunnel_gets_aaaa_back);
    RUN_TEST(an_update_of_a_running_group_does_not_bounce_its_route);
    RUN_TEST(a_domain_rule_edit_asks_for_no_pass_but_a_subnet_rule_does);
    RUN_TEST(a_removed_group_leaves_with_the_next_pass_of_either_kind);
    RUN_TEST(a_groups_guard_comes_and_goes_with_its_chains);
    RUN_TEST(a_group_removed_after_an_aborted_pass_does_not_come_back);
    RUN_TEST(disabling_a_subnet_list_rule_asks_for_one_pass_and_the_chain_drops_it);
    RUN_TEST(a_name_list_rule_edit_asks_for_no_pass);
    RUN_TEST(a_list_rule_moved_to_subnet_asks_for_one_pass);
    RUN_TEST(a_list_rule_moved_off_subnet_asks_for_one_pass);
    RUN_TEST(a_group_that_fails_to_activate_leaves_the_snapshot_serving);
    RUN_TEST(a_group_without_an_interface_keeps_its_devices_in_the_view);
    RUN_TEST(a_replace_whose_activation_fails_frees_lists_after_the_release);
    RUN_TEST(a_group_whose_interface_is_not_a_name_routes_nothing);
    RUN_TEST(an_update_that_lost_one_race_comes_back);
    RUN_TEST(an_update_whose_write_was_refused_keeps_nothing_old);
    RUN_TEST(a_save_that_lost_one_race_drops_nothing);
    RUN_TEST(no_group_mutation_asks_for_a_full_pass);
    RUN_TEST(without_a_committer_a_pass_by_hand_writes_the_chain);
    RUN_TEST(a_delete_of_a_chain_already_gone_costs_nothing);
    RUN_TEST(a_group_deleted_and_added_back_before_the_pass_keeps_its_chain);
    RUN_TEST(a_save_of_the_same_groups_keeps_every_chain);
    RUN_TEST(a_delete_whose_teardown_failed_still_removes_the_group);
    RUN_TEST(a_list_fetches_on_the_mark_of_a_live_group_and_on_none_otherwise);
    RUN_TEST(a_save_whose_second_group_fails_keeps_all_three);
    RUN_TEST(a_new_group_that_fails_to_come_up_says_which_step);
    RUN_TEST(a_new_group_names_the_mark_field_and_the_pool_reject_route_steps);
    RUN_TEST(a_startup_whose_first_group_fails_starts_the_rest);
    RUN_TEST(a_startup_whose_first_write_is_refused_comes_up_on_the_retry);
    RUN_TEST(an_update_whose_teardown_failed_still_moves_and_comes_up);
    RUN_TEST(a_failed_re_enable_leaves_no_chain_after_the_pass);
    RUN_TEST(live_reason_is_checked_in_its_order);
    RUN_TEST(a_block_group_is_live_without_a_link);
    RUN_TEST(a_group_moved_to_block_flushes_its_flows);
    RUN_TEST(a_dns_group_takes_no_mark_field);
    RUN_TEST(a_dns_group_is_live_without_a_link);
    RUN_TEST(an_https_only_dns_group_without_a_doh_client_is_not_live);
    RUN_TEST(a_dns_group_past_the_doh_url_cap_is_not_live);
    RUN_TEST(a_url_added_to_a_full_table_moves_no_other_urls_id);
    RUN_TEST(a_replace_failing_at_its_second_group_still_republishes);
    RUN_TEST(a_group_moved_from_a_tunnel_to_dns_loses_its_netfilter_state);
    RUN_TEST(a_hosts_group_is_live_without_an_interface);
    RUN_TEST(a_hosts_group_has_no_fetch_mark);
    RUN_TEST(a_hosts_group_holds_no_field);
    RUN_TEST(a_group_moved_from_a_tunnel_to_hosts_loses_its_netfilter_state);
    RUN_TEST(a_group_moved_from_dns_to_a_tunnel_gets_it);
    RUN_TEST(a_route_change_forgets_the_old_marks_doh_connections);
    RUN_TEST(a_tls_only_dns_group_without_a_dot_client_is_not_live);
    RUN_TEST(a_route_change_forgets_the_old_marks_dot_connections);
    RUN_TEST(a_dns_groups_list_subnets_stage_nothing);
    RUN_TEST(a_group_moved_to_blackhole_flushes_its_flows);
    RUN_TEST(live_follows_the_interface_link);
    RUN_TEST(live_reads_the_tunnel_behind_the_interface);
    RUN_TEST(a_list_fetches_on_the_mark_of_a_tunnel_group_while_its_tunnel_carries);
    RUN_TEST(a_dns_proxy_down_holds_every_group_and_its_return_stages_the_redirect);
    RUN_TEST(a_committer_that_keeps_failing_says_not_written);
    RUN_TEST(a_save_before_its_pass_still_reads_live);
    RUN_TEST(before_the_first_pass_a_group_reads_not_written);
    RUN_TEST(a_group_the_kernel_refuses_is_left_out_and_the_rest_written);
    RUN_TEST(the_map_is_pushed_before_held_answers_are_released);
    RUN_TEST(the_image_holds_only_redirect_groups_pairs);
    RUN_TEST(the_image_is_sorted_by_device_and_fake);
    RUN_TEST(a_foreign_opkgtun_gets_no_kernel_tcp);
    RUN_TEST(a_configured_opkgtun_gets_kernel_tcp);
    RUN_TEST(a_foreign_opkgtun_gets_no_cross_flag);
    RUN_TEST(a_start_names_the_tunnels_before_the_groups);
    RUN_TEST(a_failed_report_post_keeps_the_last_pushed_image);
    RUN_TEST(ports_change_requests_a_pass);
    RUN_TEST(an_undelivered_report_frees_its_image);
    RUN_TEST(an_unchanged_port_table_interrupts_no_pass);
    RUN_TEST(a_refused_redirect_takes_the_cross_flag_down);
    RUN_TEST(the_clamp_covers_every_tunvless_entry_once);
    RUN_TEST(a_group_on_no_tunvless_stages_no_clamp);
    RUN_TEST(the_clamp_leaves_with_the_last_tunvless_group);
    RUN_TEST(a_kernel_without_tcpmss_writes_the_pass_without_the_clamp);
    RUN_TEST(a_rewrite_of_mangle_brings_the_clamp_back);
    RUN_TEST(a_refused_mss_chain_costs_only_itself);
    RUN_TEST(a_refused_local_mark_keep_costs_only_itself);
    RUN_TEST(the_guard_stands_while_a_group_is_up_and_goes_with_the_last_one);
    RUN_TEST(a_refused_guard_costs_only_itself);
    RUN_TEST(a_refused_mangle_leaves_the_guard_up);
    RUN_TEST(a_local_mark_refused_in_both_families_costs_no_retry);
    RUN_TEST(a_retryable_error_putting_a_piece_back_is_not_a_refusal);
    RUN_TEST(a_refused_clamp_without_redir_leaves_no_group_out);
    RUN_TEST(a_refused_redir_keeps_the_clamp);
    RUN_TEST(a_refused_clamp_and_redir_in_one_pass_drop_both);
    RUN_TEST(a_foreign_opkgtun_gets_no_clamp);
    RUN_TEST(marked_ipv4_flows_keep_their_mark_while_a_group_is_staged);
    RUN_TEST(the_local_mark_keep_stays_while_a_group_is_staged);
    RUN_TEST(the_local_mark_keep_stays_while_a_fetch_route_wants_it);
    RUN_TEST(only_a_changed_local_want_asks_for_a_pass);
    RUN_TEST(a_refused_local_mark_keep_for_a_fetch_route_costs_only_itself);
    RUN_TEST(the_local_mark_is_saved_only_while_a_pass_has_written_it);
    RUN_TEST(a_local_mark_refused_for_ipv6_is_not_saved_for_ipv6);
    RUN_TEST(a_local_mark_is_not_saved_for_a_family_with_no_engine);
    RUN_TEST(a_failed_pass_leaves_the_local_mark_unsaved_until_one_writes_it);
    RUN_TEST(a_pass_cut_short_keeps_what_was_known_of_the_local_mark);
    RUN_TEST(the_clamp_names_the_configured_device);
    RUN_TEST(a_name_change_restages_the_clamp);
    RUN_TEST(a_refused_v6_clamp_keeps_the_v4_clamp_and_redir);
    RUN_TEST(a_v6_kernel_without_tcpmss_keeps_the_v4_clamp);
    RUN_TEST(removing_a_tunnel_group_closes_its_chunks_and_subnets);
    RUN_TEST(a_narrowed_selector_closes_chunks_and_subnets);
    RUN_TEST(a_narrowing_edit_closes_each_prefix_once);
    RUN_TEST(a_lost_subnet_prefix_is_closed);
    RUN_TEST(a_dscp_rule_gone_or_changed_ends_every_connection_of_its_group);
    RUN_TEST(a_dscp_group_whose_connections_cannot_be_read_closes_the_whole_tunnel);
    RUN_TEST(a_new_dscp_rule_ends_nothing);
    RUN_TEST(a_group_routed_again_the_same_way_closes_nothing);
    RUN_TEST(the_stop_closes_nothing);
    RUN_TEST(a_non_tunnel_group_sends_no_close);
    RUN_TEST(a_foreign_group_withdraw_pays_at_once);
    RUN_TEST(a_queued_flush_keeps_its_tunnel_after_a_rename);
    RUN_TEST(a_withdrawn_tunnel_groups_flush_waits_for_the_close_ack);
    RUN_TEST(an_unanswered_close_pays_the_flush_after_a_second);
    RUN_TEST(a_tunnel_group_with_no_live_child_is_flushed_at_once);
    RUN_TEST(the_stop_pays_a_flush_waiting_for_its_ack);
    RUN_TEST(two_withdrawals_on_one_tunnel_are_paid_on_their_own_acks);
    RUN_TEST(a_late_ack_pays_no_newer_wait);
    RUN_TEST(a_restarted_child_owes_no_acks);
    RUN_TEST(a_withdrawn_tunnel_groups_field_is_held_until_its_flush);
    RUN_TEST(a_group_routed_back_the_same_way_keeps_its_new_flows);
    RUN_TEST(a_due_wait_is_paid_by_the_next_pass);
    RUN_TEST(a_field_waits_for_the_groups_older_flush);
    RUN_TEST(a_narrowed_tunnel_groups_flush_is_paid_on_its_ack);
    RUN_TEST(a_group_back_on_another_interface_still_pays);
    RUN_TEST(an_overdue_wait_is_paid_by_the_loops_next_report);
    RUN_TEST(a_kept_group_still_sweeps_the_prefix_it_lost);
    RUN_TEST(the_image_pairs_a_v4_fake_with_its_v6_real);
    RUN_TEST(a_miss_answers_real_only_for_a_group_routed_into_that_device);
    RUN_TEST(a_left_out_tunnel_group_closes_its_chunks_and_subnets);
    RUN_TEST(a_child_with_ipv6_gets_the_redirect_the_accept_and_the_pairs);
    RUN_TEST(a_tunnel_that_takes_no_ipv6_is_redirected_in_ipv4_alone);
    RUN_TEST(the_ipv6_pairs_are_pushed_before_a_held_aaaa_is_released);
    RUN_TEST(what_keeps_ipv6_on_the_tun_keeps_the_ipv4_redirect);
    RUN_TEST(each_family_skips_the_segments_its_own_lists_deny);
    RUN_TEST(a_segment_denied_in_the_middle_of_a_full_pass_leaves_the_redirect);
    RUN_TEST(a_segment_denied_by_a_rewrite_leaves_the_redirect_with_the_repair);
    RUN_TEST(a_filter_table_moved_under_the_ipv6_read_restarts_the_pass);
    RUN_TEST(a_refused_ipv6_part_drops_both_and_comes_back);
    RUN_TEST(a_refused_ipv6_redirect_and_clamp_cost_no_group);
    RUN_TEST(a_refused_piece_does_not_hide_the_group_the_kernel_refuses);
    RUN_TEST(a_piece_found_refused_is_not_tried_again_with_every_group);
    RUN_TEST(a_group_refused_in_nat_takes_no_piece_with_it);
    RUN_TEST(a_list_not_read_by_a_full_pass_is_read_by_the_next_that_redirects);
    RUN_TEST(a_refused_ipv4_redirect_takes_ipv6_with_it);
    RUN_TEST(ipv6_going_off_closes_its_flows_and_nothing_else);
    RUN_TEST(a_child_that_lost_ipv6_is_told_of_no_close);
    RUN_TEST(the_map_is_full_per_tunnel_and_not_for_all);
    RUN_TEST(a_narrowing_sync_that_also_drops_a_subnet_closes_that_subnet);
    RUN_TEST(without_a_committer_a_narrowing_closes_at_once);
    RUN_TEST(without_a_committer_a_lost_prefix_closes_at_once);
    RUN_TEST(a_miss_from_a_device_past_the_table_answers_nothing);
    RUN_TEST(a_left_out_group_is_not_tried_again_until_it_changes);
    RUN_TEST(an_edit_the_kernel_takes_brings_the_left_out_group_back);
    RUN_TEST(two_refused_groups_fail_the_whole_pass);
    RUN_TEST(a_refusal_no_group_causes_fails_the_whole_pass);
    RUN_TEST(a_lone_refusal_after_a_written_pass_fails_only_that_pass);
    RUN_TEST(an_update_the_kernel_takes_brings_the_left_out_group_back);
    RUN_TEST(a_fruitless_search_writes_every_group_back);
    RUN_TEST(a_search_cut_short_writes_every_group_back);
    RUN_TEST(a_refusal_no_group_causes_is_searched_every_other_pass);
    RUN_TEST(a_write_out_of_memory_twice_leaves_no_group_out);
    RUN_TEST(a_left_out_group_loses_its_flows_after_the_pass);
    RUN_TEST(a_lone_refusal_after_a_group_was_left_out_fails_only_that_pass);
    RUN_TEST(a_group_refused_in_ipv6_only_is_left_out_of_both_families);
    RUN_TEST(a_group_refused_in_nat_is_taken_out_of_mangle_too);
    RUN_TEST(a_group_that_failed_comes_up_by_itself_on_link_up);
    RUN_TEST(a_group_that_keeps_failing_is_retried_no_more_often_than_its_spacing);
    RUN_TEST(a_failing_group_is_a_warning_then_an_error_and_an_end);
    RUN_TEST(a_group_that_failed_comes_up_by_itself_after_a_pass);
    RUN_TEST(a_failed_group_comes_up_on_its_timer_with_no_trigger);
    RUN_TEST(an_edit_that_fails_starts_a_fresh_run);
    RUN_TEST(a_retry_that_holds_ends_the_run);
    RUN_TEST(a_new_group_rolled_out_leaves_no_retry_timer);
    RUN_TEST(a_syncs_progress_does_not_interrupt_the_pass);
    RUN_TEST(a_finished_sync_returns_freed_memory);
    RUN_TEST(a_lists_bookkeeping_does_not_interrupt_the_pass);
    RUN_TEST(request_sync_group_queues_every_list);
    RUN_TEST(a_group_list_saved_into_a_live_group_fetches_on_its_mark);
    RUN_TEST(a_group_turned_off_mid_download_cuts_its_list_transfer);
    RUN_TEST(a_group_turned_off_between_its_route_and_the_fetch_gets_no_connection);
    RUN_TEST(a_tunnel_going_down_mid_download_does_not_cut_the_list);
    RUN_TEST(a_group_turned_off_leaves_its_plain_list_download_alone);
    RUN_TEST(turning_fetch_via_group_on_mid_download_queues_the_list_again);
    RUN_TEST(a_list_failed_on_a_down_group_is_fetched_when_the_group_is_routed_again);
    RUN_TEST(a_not_up_error_landing_after_the_group_is_back_is_fetched_again);
    RUN_TEST(a_second_outage_after_the_late_requeue_is_fetched_again);
    RUN_TEST(a_not_up_error_on_a_routed_group_is_requeued_only_once);
    RUN_TEST(a_republish_requeues_only_a_not_up_group_list_of_a_routed_group);
    RUN_TEST(a_routed_group_republished_between_its_route_and_the_fetch_still_fetches);
    RUN_TEST(request_sync_group_tries_every_list_before_its_error);
    RUN_TEST(in_view_routed_and_the_chain_name_say_what_the_kernel_has);
    RUN_TEST(a_delete_outlives_a_failed_pass);
    RUN_TEST(stopping_takes_the_chains_a_refused_pass_left);
    RUN_TEST(a_full_pass_reads_each_table_once_and_writes_what_changed);
    RUN_TEST(stopping_takes_the_dnat_rules_out_before_any_routing);
    RUN_TEST(a_stop_that_loses_a_race_still_takes_the_dnat_rules_out_first);
    RUN_TEST(a_group_turned_off_keeps_its_mapping_and_loses_its_dnat_rule);
    RUN_TEST(a_group_with_no_usable_interface_fails_closed);
    RUN_TEST(a_group_turned_back_on_holds_its_cached_names_until_the_pass);
    RUN_TEST(a_group_given_a_usable_interface_holds_its_cached_names_until_the_pass);
    RUN_TEST(a_save_holds_only_the_groups_it_makes_routed);
    RUN_TEST(a_removed_groups_flows_go_after_the_pass_that_carries_it);
    RUN_TEST(a_report_with_an_older_ticket_does_not_pay);
    RUN_TEST(a_removed_groups_ip_rule_stays_until_a_pass_drops_its_chains);
    RUN_TEST(an_edited_group_keeps_its_field_and_its_new_rules);
    RUN_TEST(a_group_disabled_by_an_edit_keeps_its_ip_rule_until_a_pass);
    RUN_TEST(a_failed_reenable_keeps_the_held_ip_rule);
    RUN_TEST(a_report_with_an_older_ticket_keeps_the_ip_rule);
    RUN_TEST(a_failed_stop_write_keeps_a_withdrawn_groups_ip_rule);
    RUN_TEST(an_owner_added_back_before_the_payment_is_not_flushed);
    RUN_TEST(a_removed_groups_field_is_held_until_its_flush);
    RUN_TEST(an_interface_change_is_paid_although_the_owner_is_routed_again);
    RUN_TEST(an_interface_change_undone_before_the_pass_flushes_nothing);
    RUN_TEST(app_svc_urls_dedup_order_cap);
    RUN_TEST(group_check_change_no_flush);
    RUN_TEST(a_fetch_host_through_an_interface_is_asked_of_its_firmware_resolver_on_the_routes_mark);
    RUN_TEST(a_fetch_host_through_a_tunnel_asks_the_doh_default_on_the_routes_mark);
    RUN_TEST(a_failing_route_resolver_never_reaches_the_common_upstream);
    RUN_TEST(a_truncated_fetch_answer_is_asked_again_over_tcp_on_the_route);
    RUN_TEST(a_resolve_with_a_mark_the_route_no_longer_holds_asks_no_one);
    RUN_TEST(a_fetch_route_asks_aaaa_only_when_it_carries_v6);
    RUN_TEST(a_raised_cancel_ends_a_fetch_resolve_wait);
    RUN_TEST(a_fetch_routes_pool_resolver_is_dropped_and_a_tunnel_takes_no_firmware);
    RUN_TEST(a_dropped_fetch_route_leaves_the_table_and_frees_its_doh_urls);
    RUN_TEST(a_fetch_route_never_takes_a_groups_id);
    RUN_TEST(a_group_added_under_a_fetch_routes_id_moves_the_fetch_route_and_forgets_its_state);
    RUN_TEST(an_unchanged_route_list_does_not_republish);
    RUN_TEST(a_route_coming_up_forgets_its_doh_connections);
    RUN_TEST(a_fetch_route_change_is_said_once);
    RUN_TEST(an_unchanged_route_list_never_interrupts_the_committer);
    RUN_TEST(a_target_replacing_another_takes_a_new_id_and_forgets_the_old);
    RUN_TEST(a_kept_target_keeps_its_id_and_route_when_another_joins);
    RUN_TEST(a_kept_targets_resolver_is_not_said_again_when_another_joins);
    RUN_TEST(a_route_with_no_resolver_says_so_and_resolves_nothing);
    RUN_TEST(deleting_a_group_that_never_came_up_holds_nothing);
    RUN_TEST(a_rule_edit_that_comes_back_keeps_its_flows_after_the_pass);
    RUN_TEST(a_rule_edit_whose_re_enable_fails_flushes_its_flows_after_the_pass);
    RUN_TEST(stopping_pays_the_flushes_still_queued);
    RUN_TEST(a_report_on_the_loop_pays_the_flushes_it_carried);
    RUN_TEST(a_group_put_without_a_prefix_flushes_its_flows_after_the_pass);
    RUN_TEST(a_rules_put_without_a_prefix_flushes_its_flows_after_the_pass);
    RUN_TEST(a_save_of_all_groups_without_a_prefix_flushes_its_flows_after_the_pass);
    RUN_TEST(a_list_refresh_without_a_prefix_flushes_its_flows_after_the_pass);
    RUN_TEST(a_list_rule_switched_off_flushes_its_flows_after_the_pass);
    RUN_TEST(a_group_put_that_loses_no_cover_flushes_nothing);
    RUN_TEST(a_rules_put_that_loses_no_cover_flushes_nothing);
    RUN_TEST(a_save_of_all_groups_that_loses_no_cover_flushes_nothing);
    RUN_TEST(a_list_refresh_that_loses_no_cover_flushes_nothing);
    RUN_TEST(a_lost_prefix_sweeps_only_its_own_group_s_flows);
    RUN_TEST(a_list_not_loaded_yet_keeps_its_group_s_flows_outside_the_pool);
    RUN_TEST(a_list_s_first_load_sweeps_what_nothing_covers_after_the_pass);
    RUN_TEST(an_empty_list_s_first_load_sweeps_too);
    RUN_TEST(a_second_list_not_loaded_keeps_its_group_s_flows);
    RUN_TEST(the_second_list_first_load_sweeps);
    RUN_TEST(a_rules_put_without_a_v6_prefix_flushes_its_flows_after_the_pass);
    RUN_TEST(a_selector_group_s_chunk_jumps_to_its_devices_chain);
    RUN_TEST(a_subnet_rule_of_a_selector_group_jumps_to_its_devices_chain);
    RUN_TEST(a_policy_s_segment_reaches_the_devices_chain);
    RUN_TEST(a_changed_policy_mark_is_rewritten_by_the_next_pass);
    RUN_TEST(a_table_change_that_renders_the_same_asks_for_no_pass);
    RUN_TEST(a_selector_emptied_loses_its_devices_chain);
    RUN_TEST(a_selector_emptied_returns_its_subnet_rule_to_a_mark);
    RUN_TEST(a_deleted_selector_group_leaves_no_devices_chain);
    RUN_TEST(without_a_committer_the_devices_chain_is_written_by_the_next_pass);
    RUN_TEST(a_narrowed_selector_resets_its_flows_after_the_pass);
    RUN_TEST(a_later_edit_before_the_pass_keeps_a_narrowing_queued);
    RUN_TEST(a_widened_selector_resets_nothing);
    RUN_TEST(a_save_that_narrows_a_selector_resets_its_flows);
    RUN_TEST(without_a_committer_a_narrowing_edit_resets_at_once);
    RUN_TEST(a_narrowing_edit_that_moves_the_interface_resets_every_flow);
    RUN_TEST(a_host_that_leaves_a_policy_leaves_the_chain_after_the_next_map);
    RUN_TEST(a_mixed_selector_writes_its_rules_in_order);
    RUN_TEST(a_save_that_empties_a_selector_loses_its_devices_chain);
    RUN_TEST(a_group_given_a_selector_and_then_deleted_leaves_nothing);
    RUN_TEST(a_startup_after_the_lookup_writes_a_deny_policy_on_its_first_pass);
    RUN_TEST(a_host_joining_a_denied_policy_resets_its_flows);
    RUN_TEST(a_host_joining_an_allowed_policy_resets_nothing);
    RUN_TEST(before_the_first_map_a_deny_policy_group_marks_nobody);
    RUN_TEST(the_first_map_after_start_resets_no_flows);
    RUN_TEST(a_sync_an_update_and_a_save_that_render_narrower_reset_its_flows);
    RUN_TEST(a_sync_of_an_unchanged_selector_keeps_its_chunk_flows);
    RUN_TEST(a_sync_whose_devices_render_fails_still_writes_its_subnets);
    RUN_TEST(the_stop_writes_nat_first_and_keeps_the_barrier);
    RUN_TEST(a_failed_stop_write_keeps_the_ip_rules);
    RUN_TEST(a_stop_that_loses_a_race_tries_again);
    RUN_TEST(the_stop_rewrites_the_barrier_the_firmware_took_away);
    RUN_TEST(the_stop_writes_nothing_left_staged_before_it);
    RUN_TEST(the_clean_writes_nothing_left_staged_before_it);
    RUN_TEST(a_move_replaces_the_default_and_writes_no_rule);
    RUN_TEST(a_move_whose_route_was_refused_is_written_on_the_next_ask);
    RUN_TEST(a_move_flushes_the_group_s_flows_by_mark);
    RUN_TEST(a_move_drops_the_group_s_resolver_pools_and_cache);
    RUN_TEST(a_refused_rewrite_of_the_same_route_keeps_the_resolver_pools);
    RUN_TEST(a_move_drops_the_teardown_flush_queued_on_the_entry_it_left);
    RUN_TEST(a_moved_group_resolves_through_its_active_entry_s_firmware_resolvers);
    RUN_TEST(a_blocked_group_has_no_resolver_until_it_is_unblocked);
    RUN_TEST(every_entry_dead_leaves_the_blackhole_and_says_no_interface);
    RUN_TEST(an_edit_on_the_second_entry_keeps_it_and_its_flows);
    RUN_TEST(live_reads_the_active_entry_s_tunnel);
    RUN_TEST(live_reads_the_active_entry_s_link);
    RUN_TEST(a_move_onto_a_redirected_tunnel_asks_for_a_pass_and_stages_its_redir);
    RUN_TEST(a_move_off_a_redirected_tunnel_closes_before_it_flushes);
    RUN_TEST(a_move_between_plain_interfaces_still_asks_for_no_pass);
    RUN_TEST(a_move_back_before_the_pass_flushes_nothing);
    RUN_TEST(a_second_move_before_the_pass_keeps_the_tunnel_s_close);
    RUN_TEST(another_group_s_queued_tunnel_flush_leaves_a_plain_move_immediate);
    RUN_TEST(without_a_committer_a_move_off_a_redirected_tunnel_closes_at_once);
    RUN_TEST(a_live_check_setting_reaches_the_watcher);
    RUN_TEST(a_failed_list_group_is_retried_when_its_second_entry_comes_up);
    RUN_TEST(a_group_s_bare_prefixes_reach_the_kernel_as_a_set);
    RUN_TEST(a_pass_with_unchanged_prefixes_sends_no_set_message);
    RUN_TEST(a_put_with_the_same_prefixes_sends_no_set_message);
    RUN_TEST(a_put_swapping_one_prefix_for_another_rewrites_the_set);
    RUN_TEST(a_small_change_of_a_set_sends_only_the_difference);
    RUN_TEST(a_difference_the_kernel_refuses_is_followed_by_the_whole_set);
    RUN_TEST(a_set_left_half_changed_is_written_whole_when_the_old_prefixes_return);
    RUN_TEST(a_set_emptied_from_outside_is_whole_again_after_a_small_change);
    RUN_TEST(an_added_prefix_is_in_the_set_before_the_tables_are_written);
    RUN_TEST(a_failed_set_write_keeps_the_old_set_and_retries_by_itself);
    RUN_TEST(a_set_written_after_a_failure_owes_the_group_a_flush);
    RUN_TEST(two_groups_without_a_set_are_left_out_and_the_third_goes_live);
    RUN_TEST(a_left_out_group_returns_when_its_set_is_written);
    RUN_TEST(a_group_without_a_client_is_left_out_only_if_it_has_bare_prefixes);
    RUN_TEST(the_pass_names_the_set_it_wrote);
    RUN_TEST(a_group_of_protocol_rules_runs_without_a_client);
    RUN_TEST(a_group_losing_its_last_bare_prefix_drops_its_set_after_the_tables);
    RUN_TEST(a_deleted_group_s_set_is_swept);
    RUN_TEST(a_disabled_group_s_set_is_swept);
    RUN_TEST(a_busy_set_is_swept_by_the_next_pass);
    RUN_TEST(a_trial_search_writes_each_set_once);
    RUN_TEST(a_mutating_call_returns_while_a_set_is_being_written);
    RUN_TEST(a_cancel_stops_before_the_next_set_not_inside_one);
    RUN_TEST(the_stop_sweeps_the_sets);
    RUN_TEST(an_edit_during_the_last_set_write_cancels_before_staging);
    RUN_TEST(a_group_deleted_during_its_first_set_write_leaves_no_set);
    RUN_TEST(a_group_disabled_during_its_first_set_write_leaves_no_set);
    RUN_TEST(a_group_deleted_during_a_set_write_and_added_back_gets_its_own_prefixes);
    RUN_TEST(a_failure_an_edit_undid_is_cleared_and_the_next_one_warns);
    RUN_TEST(a_pass_with_nothing_to_write_builds_no_bare_list);
    RUN_TEST(a_failing_set_is_rewritten_only_when_the_timer_asks);
    RUN_TEST(a_first_set_after_a_failure_owes_no_flush);
    RUN_TEST(a_left_out_group_s_flush_waits_for_a_written_pass);
    RUN_TEST(a_slash_zero_rule_needs_no_set);
    RUN_TEST(a_group_deleted_during_a_cancelled_write_leaves_no_set_after_the_rerun);
    RUN_TEST(a_kernel_without_ip_set_costs_no_set_message_after_the_first_pass);
    RUN_TEST(a_sweep_on_a_kernel_that_lost_ip_set_is_done_and_silent);
    RUN_TEST(a_retry_that_could_not_be_armed_is_written_by_the_next_pass);
    RUN_TEST(a_cancelled_retry_pass_leaves_the_retry_to_its_rerun);
    RUN_TEST(a_refused_first_set_sends_no_sweep);
    RUN_TEST(a_group_whose_set_write_fails_is_not_written_until_the_retry_lands);
    RUN_TEST(a_failed_set_whose_content_returns_is_live_without_a_write);
    RUN_TEST(a_failed_set_whose_prefixes_all_went_is_live_after_one_pass);
    RUN_TEST(a_live_set_that_vanished_is_written_again);
    RUN_TEST(a_family_without_an_engine_needs_no_set);
    RUN_TEST(a_pass_whose_tables_fail_after_a_set_write_does_not_sweep);
    RUN_TEST(the_set_retry_doubles_to_a_minute_and_starts_over_after_a_success);
    RUN_TEST(a_kernel_without_ip_set_arms_no_retry);
    RUN_TEST(switching_cloudflare_off_holds_the_next_cf_answer_before_any_pass);
    RUN_TEST(a_moved_group_holds_cf_answers_until_a_new_target);
    RUN_TEST(a_desync_group_gets_no_target);
    RUN_TEST(a_checker_move_onto_a_desync_entry_withdraws_the_cf_target);
    RUN_TEST(a_nodes_tunnel_group_still_gets_a_target);
    RUN_TEST(a_ktcp_group_gets_no_target);
    RUN_TEST(a_result_for_a_deleted_group_sets_nothing);
    RUN_TEST(a_check_started_before_a_move_sets_nothing);
    RUN_TEST(a_tick_with_nothing_due_takes_no_lock);
    RUN_TEST(a_group_that_left_cloudflare_costs_a_tick_no_lock);
    RUN_TEST(a_dead_target_no_longer_among_the_candidates_is_dropped);
    RUN_TEST(a_dead_target_with_no_names_left_is_dropped);
    RUN_TEST(a_group_routed_again_under_its_entry_gets_its_target_back_at_once);
    RUN_TEST(no_pin_on_a_desync_group_walks_nothing);
    RUN_TEST(a_pool_change_walks_only_after_names_left_the_pool);
    RUN_TEST(a_dropped_group_settles_a_conflict_without_a_walk);
    RUN_TEST(an_answer_through_the_pipeline_sends_its_pinned_name);
    RUN_TEST(a_pinned_name_is_sent_and_withdrawn_when_its_group_moves);
    RUN_TEST(a_tunnel_that_stops_being_desync_withdraws_its_pins);
    RUN_TEST(groups_pinning_one_name_differently_fail_that_proto_closed);
    RUN_TEST(groups_agreeing_on_tcp_and_not_on_quic_fail_quic_closed);
    RUN_TEST(clash_warnings_are_said_once_a_minute_with_a_count);
    RUN_TEST(a_clash_names_the_first_rule_of_each_group_that_takes_the_name);
    RUN_TEST(an_unchanged_clashing_answer_looks_up_one_clash);
    RUN_TEST(a_rules_clash_is_found_without_a_scan);
    RUN_TEST(a_clash_read_after_an_earlier_one_ended_names_its_own_name);
    RUN_TEST(a_rebuild_with_only_unpinned_names_on_a_tunnel_sends_nothing);
    RUN_TEST(a_put_that_drops_the_last_pin_clears_the_table);
    RUN_TEST(a_save_all_that_drops_the_last_pin_clears_the_table);
    RUN_TEST(an_unchanged_put_of_a_pinned_group_walks_nothing);
    RUN_TEST(a_put_or_removal_of_an_unpinned_plain_group_walks_nothing);
    RUN_TEST(a_list_sync_of_a_plain_group_walks_nothing);
    RUN_TEST(removing_a_clashing_group_sends_the_pin_once);
    RUN_TEST(pin_rebuilds_and_patches_say_a_debug_line);
    RUN_TEST(a_rebuild_that_finds_two_clashes_names_both);
    RUN_TEST(every_group_of_a_three_way_clash_names_it);
    RUN_TEST(a_clash_found_without_memory_for_its_finders_is_resolved_by_the_next_pass);
    RUN_TEST(a_deleted_rule_hands_its_clash_to_the_next_rule);
    RUN_TEST(an_unpinned_group_s_edited_rule_takes_over_its_clash);
    RUN_TEST(an_edited_pin_is_sent_without_a_dns_query);
    RUN_TEST(an_edit_that_leaves_every_pin_alone_walks_nothing);
    GREATEST_MAIN_END();
}
