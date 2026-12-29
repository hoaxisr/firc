#include "greatest.h"

#define TNOW INT64_C(1000)

#include <stdlib.h>
#include <string.h>

#include <errno.h>
#include <linux/rtnetlink.h>
#include <stdio.h>
#include <ifaddrs.h>
#include <netinet/in.h>
#include <netpacket/packet.h>
#include <unistd.h>
#include <time.h>
#include <sys/socket.h>

#include "fake_conntrack.h"
#include "fake_rtnl.h"
#include "fake_setnl.h"
#include "fake_iptables.h"
#include "fake_xtables.h"
#include "setnl_xt_bridge.h"

#include "firc/app.h"
#include "firc/keenetic_rci.h"
#include "firc/dnat.h"
#include "firc/events.h"
#include "firc/fakeip.h"
#include "firc/log.h"
#include "firc/nfcommit.h"
#include "firc/netfilter_cleaner.h"
#include "firc/pool_reject.h"
#include "firc/port_remap.h"

unsigned __real_if_nametoindex(const char *name);
unsigned __wrap_if_nametoindex(const char *name);
unsigned __wrap_if_nametoindex(const char *name) {
    return __real_if_nametoindex(strncmp(name, "tunvless", 8) == 0 ? "lo" : name);
}

typedef struct {
    firc_config_t cfg;
    firc_fake_ipt_t *fake;
    firc_ipt_t *ipt;
    firc_app_t *app;
    firc_port_remap_t *remap;
} fixture_t;

/* Rules belonging to somebody else, which a rebuild must leave alone. */
static void seed_foreign_rules(firc_fake_ipt_t *f) {
    static const char *fwd[] = {"-i", "eth0", "-j", "ACCEPT"};
    static const char *pre[] = {"-i", "eth0", "-j", "ACCEPT"};
    static const char *post[] = {"-o", "eth0", "-j", "MASQUERADE"};
    static const char *mangle[] = {"-i", "eth0", "-j", "MARK", "--set-xmark", "0x7/0xffffffff"};

    const char *const *rules[1];
    size_t lens[1];

    rules[0] = fwd;
    lens[0] = 4;
    firc_fake_ipt_set_initial_rules(f, "filter", "FORWARD", rules, lens, 1);
    rules[0] = mangle;
    lens[0] = 6;
    firc_fake_ipt_set_initial_rules(f, "mangle", "PREROUTING", rules, lens, 1);
    rules[0] = pre;
    lens[0] = 4;
    firc_fake_ipt_set_initial_rules(f, "nat", "PREROUTING", rules, lens, 1);
    rules[0] = post;
    lens[0] = 4;
    firc_fake_ipt_set_initial_rules(f, "nat", "POSTROUTING", rules, lens, 1);
}

static void fixture_up(fixture_t *fx) {
    memset(fx, 0, sizeof(*fx));
    firc_config_init_defaults(&fx->cfg);

    fx->fake = firc_fake_ipt_new(FIRC_IPT_PROTO_IPV4);
    seed_foreign_rules(fx->fake);
    fx->ipt = firc_ipt_new(firc_fake_ipt_as_xt(fx->fake), "FIRC_");
    firc_netfilter_register_base_chains(fx->ipt, NULL);

    firc_app_deps_t deps = {.cfg = &fx->cfg, .ipt4 = fx->ipt};
    fx->app = firc_app_create(&deps);

    fx->remap = firc_port_remap_new(fx->cfg.app.netfilter.iptables.chain_prefix, 53, 3553, NULL, 0,
                                  fx->ipt, NULL);
    firc_port_remap_enable(fx->remap);
    firc_app_set_port_remap(fx->app, fx->remap);
}

static void fixture_down(fixture_t *fx) {
    firc_port_remap_free(fx->remap);
    firc_app_destroy(fx->app);
    firc_ipt_free(fx->ipt);
    firc_config_clear(&fx->cfg);
}

static void seed_stale_chain(firc_fake_ipt_t *f) {
    static const char *rule[] = {"-j", "MASQUERADE"};
    static const char *jump[] = {"-j", "FIRC_old"};
    const char *const *rules[1] = {rule};
    size_t lens[1] = {2};
    firc_fake_ipt_set_initial_rules(f, "nat", "FIRC_old", rules, lens, 1);

    const char *const *keep[2];
    size_t keep_lens[2];
    static const char *foreign[] = {"-o", "eth0", "-j", "MASQUERADE"};
    keep[0] = foreign;
    keep_lens[0] = 4;
    keep[1] = jump;
    keep_lens[1] = 2;
    firc_fake_ipt_set_initial_rules(f, "nat", "POSTROUTING", keep, keep_lens, 2);
}

static bool chain_has_rule(firc_fake_ipt_t *f, const char *table, const char *chain,
                          const char *const *parts, size_t n_parts) {
    firc_ipt_rule_t *const *rules = NULL;
    size_t n = 0;
    if (!firc_fake_ipt_get_rules(f, table, chain, &rules, &n)) { return false; }
    for (size_t i = 0; i < n; i++) {
        if (rules[i]->n_parts != n_parts) { continue; }
        bool same = true;
        for (size_t j = 0; j < n_parts; j++) {
            if (strcmp(rules[i]->parts[j], parts[j]) != 0) {
                same = false;
                break;
            }
        }
        if (same) { return true; }
    }
    return false;
}

static size_t count_rule(firc_fake_ipt_t *f, const char *table, const char *chain,
                        const char *const *parts, size_t n_parts) {
    firc_ipt_rule_t *const *rules = NULL;
    size_t n = 0, found = 0;
    if (!firc_fake_ipt_get_rules(f, table, chain, &rules, &n)) { return 0; }
    for (size_t i = 0; i < n; i++) {
        if (rules[i]->n_parts != n_parts) { continue; }
        bool same = true;
        for (size_t j = 0; j < n_parts; j++) {
            if (strcmp(rules[i]->parts[j], parts[j]) != 0) {
                same = false;
                break;
            }
        }
        if (same) { found++; }
    }
    return found;
}

static const char *const k_remap_jump[] = {"-j", "FIRC_DNSOR"};
static const char *const k_foreign_post[] = {"-o", "eth0", "-j", "MASQUERADE"};

TEST rebuild_does_not_duplicate_jumps(void) {
    fixture_t fx;
    fixture_up(&fx);

    for (int i = 0; i < 4; i++) { ASSERT_EQ(FIRC_OK, firc_app_rebuild_netfilter(fx.app, NULL)); }

    ASSERT_EQ(1u, count_rule(fx.fake, "nat", "PREROUTING", k_remap_jump, 2));

    fixture_down(&fx);
    PASS();
}

TEST rebuild_drops_chains_left_by_a_previous_run(void) {
    fixture_t fx;
    fixture_up(&fx);
    seed_stale_chain(fx.fake);
    ASSERT(firc_fake_ipt_chain_exists(fx.fake, "nat", "FIRC_old"));

    ASSERT_EQ(FIRC_OK, firc_app_rebuild_netfilter(fx.app, NULL));

    ASSERT_FALSE(firc_fake_ipt_chain_exists(fx.fake, "nat", "FIRC_old"));
    static const char *const stale_jump[] = {"-j", "FIRC_old"};
    ASSERT_EQ(0u, count_rule(fx.fake, "nat", "POSTROUTING", stale_jump, 2));
    ASSERT(firc_fake_ipt_chain_exists(fx.fake, "nat", "FIRC_DNSOR"));

    fixture_down(&fx);
    PASS();
}

TEST rebuild_keeps_other_writers_rules(void) {
    fixture_t fx;
    fixture_up(&fx);

    ASSERT_EQ(FIRC_OK, firc_app_rebuild_netfilter(fx.app, NULL));

    ASSERT(chain_has_rule(fx.fake, "nat", "POSTROUTING", k_foreign_post, 4));
    static const char *const foreign_fwd[] = {"-i", "eth0", "-j", "ACCEPT"};
    ASSERT(chain_has_rule(fx.fake, "filter", "FORWARD", foreign_fwd, 4));

    fixture_down(&fx);
    PASS();
}

/* Catches: a pass with a raised cancel token writing, or reporting a failure. */
TEST rebuild_aborts_on_a_raised_cancel(void) {
    fixture_t fx;
    fixture_up(&fx);

    firc_fake_ipt_reset(fx.fake);
    seed_foreign_rules(fx.fake);

    firc_cancel_t *cancel = firc_cancel_new();
    firc_cancel_raise(cancel);

    ASSERT_EQ(FIRC_ERR_CANCELED, firc_app_rebuild_netfilter(fx.app, cancel));
    ASSERT_FALSE(firc_fake_ipt_chain_exists(fx.fake, "nat", "FIRC_DNSOR"));

    firc_cancel_clear(cancel);
    ASSERT_EQ(FIRC_OK, firc_app_rebuild_netfilter(fx.app, cancel));
    ASSERT(firc_fake_ipt_chain_exists(fx.fake, "nat", "FIRC_DNSOR"));

    firc_cancel_free(cancel);
    fixture_down(&fx);
    PASS();
}

/* Catches: a pass not writing the DNAT chain from its snapshot, or not committing the pool. */
TEST a_pass_writes_the_dnat_chain_and_commits_the_pool(void) {
    firc_fakeip_cfg_t c = {0};
    c.v4.base.len = 4;
    c.v4.base.b[0] = 198;
    c.v4.base.b[1] = 18;
    c.v4.pool_cidr = 15;
    c.v4.chunk_cidr = 24;
    c.v6.base.len = 16;
    c.v6.base.b[0] = 0xfd;
    c.v6.base.b[1] = 0x37;
    c.v6.base.b[2] = 0x9a;
    c.v6.pool_cidr = 48;
    c.v6.chunk_cidr = 64;
    c.max_names = 64;
    c.idle_secs = 86400;
    c.clamp_secs = 300;
    firc_fakeip_t *pool = NULL;
    ASSERT_EQ(FIRC_OK, firc_fakeip_new(&c, &pool));

    firc_config_t cfg;
    firc_config_init_defaults(&cfg);
    firc_fake_ipt_t *fake = firc_fake_ipt_new(FIRC_IPT_PROTO_IPV4);
    seed_foreign_rules(fake);
    firc_ipt_t *ipt = firc_ipt_new(firc_fake_ipt_as_xt(fake), "FIRC_");
    firc_fake_ipt_t *fake6 = firc_fake_ipt_new(FIRC_IPT_PROTO_IPV6);
    firc_ipt_t *ipt6 = firc_ipt_new(firc_fake_ipt_as_xt(fake6), "FIRC_");
    firc_netfilter_register_base_chains(ipt, ipt6);
    firc_app_deps_t deps = {.cfg = &cfg, .ipt4 = ipt, .ipt6 = ipt6, .pool = pool};
    firc_app_t *app = firc_app_create(&deps);

    firc_ip_t fake4 = {{0}, 0};
    ASSERT_EQ(FIRC_OK, firc_fakeip_get(pool, "a.example.com", "g1", 1000, &fake4, NULL));
    const firc_ip_t real = {{93, 184, 216, 34}, 4};
    const firc_ip_t real6 = {{0x26, 0x06, 0x28, 0, 0x02, 0x20, 0, 1, 0x02, 0x48, 0x18, 0x93, 0x25, 0xc8, 0x19, 0x46}, 16};
    firc_ip_t both[] = {real, real6};
    ASSERT_EQ(FIRC_OK, firc_fakeip_set_reals(pool, "a.example.com", "g1", TNOW, both, 2, NULL));
    ASSERT(firc_fakeip_needs_commit(pool, &fake4));
    ASSERT_EQ(FIRC_OK, firc_app_refresh_pool_snapshot(app));

    ASSERT_EQ(FIRC_OK, firc_app_rebuild_netfilter(app, NULL));

    static const char *want[] = {"-d", "198.18.0.1/32", "-j", "DNAT", "--to-destination", "93.184.216.34"};
    ASSERT_FALSEm("a mapping of a group the app does not route gets no rule",
                  chain_has_rule(fake, "nat", "FIRC_DNAT", want, 6));
    static const char *jump[] = {"-d", "198.18.0.0/15", "-j", "FIRC_DNAT"};
    ASSERTm("entered from PREROUTING, guarded by the pool prefix", chain_has_rule(fake, "nat", "PREROUTING", jump, 4));
    static const char *want6[] = {"-d", "fd37:9a00::1/128", "-j", "DNAT", "--to-destination",
                                  "2606:2800:220:1:248:1893:25c8:1946"};
    ASSERT_FALSEm("nor in the v6 table", chain_has_rule(fake6, "nat", "FIRC_DNAT", want6, 6));
    ASSERT_FALSEm("and the pool was told the pass completed",
                  firc_fakeip_needs_commit(pool, &fake4));

    const firc_ip_t moved = {{93, 184, 216, 35}, 4};
    ASSERT_EQ(FIRC_OK, firc_fakeip_set_real(pool, "a.example.com", "g1", &moved));
    ASSERT_EQ(FIRC_OK, firc_app_rebuild_netfilter(app, NULL));
    ASSERTm("a pass over an older snapshot does not commit a newer pair",
            firc_fakeip_needs_commit(pool, &fake4));

    firc_app_destroy(app);
    firc_ipt_free(ipt);
    firc_ipt_free(ipt6);
    firc_config_clear(&cfg);
    firc_fakeip_free(pool);
    PASS();
}

/* Builds an app with fake conntrack and a loop, for the window a full pass opens. */
static void up_with_conntrack_and_loop(firc_config_t *cfg, firc_fake_ipt_t **fake, firc_ipt_t **ipt,
                                       firc_fakeip_t **pool, fake_ct_t **kernel, firc_ct_t **ct,
                                       firc_app_t **app, firc_loop_t *loop) {
    firc_fakeip_cfg_t c = {0};
    c.v4.base.len = 4; c.v4.base.b[0] = 198; c.v4.base.b[1] = 18;
    c.v4.pool_cidr = 15; c.v4.chunk_cidr = 24;
    c.v6.base.len = 16; c.v6.base.b[0] = 0xfd; c.v6.base.b[1] = 0x37;
    c.v6.pool_cidr = 48; c.v6.chunk_cidr = 64;
    c.max_names = 64; c.idle_secs = 86400; c.clamp_secs = 300;
    *pool = NULL;
    if (firc_fakeip_new(&c, pool) != FIRC_OK) { return; }
    firc_config_init_defaults(cfg);
    *fake = firc_fake_ipt_new(FIRC_IPT_PROTO_IPV4);
    *ipt = firc_ipt_new(firc_fake_ipt_as_xt(*fake), "FIRC_");
    firc_netfilter_register_base_chains(*ipt, NULL);
    *kernel = fake_ct_start(ct);
    firc_app_deps_t deps = {.cfg = cfg, .ipt4 = *ipt, .pool = *pool, .ct = *ct, .loop = loop};
    *app = firc_app_create(&deps);
}

static void up_with_conntrack(firc_config_t *cfg, firc_fake_ipt_t **fake, firc_ipt_t **ipt,
                              firc_fakeip_t **pool, fake_ct_t **kernel, firc_ct_t **ct,
                              firc_app_t **app) {
    up_with_conntrack_and_loop(cfg, fake, ipt, pool, kernel, ct, app, NULL);
}

static const uint8_t k_issued4[4] = {198, 18, 0, 1};
static const uint8_t k_real4[4] = {93, 184, 216, 34};
static const uint8_t k_issued6[16] = {0xfd, 0x37, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1};
static const uint8_t k_real6[16] = {0x26, 0x06, 0x28, 0, 2, 0x20, 0, 1,
                                    2,    0x48, 0x18, 0x93, 0x25, 0xc8, 0x19, 0x46};

static void seed_window_flows(fake_ct_t *k) {
    const uint8_t client[4] = {192, 168, 1, 10};
    const uint8_t client6[16] = {0xfd, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x10};
    fake_ct_add(k, AF_INET, client, k_issued4, k_issued4, 0);
    fake_ct_add(k, AF_INET, client, k_issued4, k_real4, 0);
    fake_ct_add(k, AF_INET6, client6, k_issued6, k_issued6, 0);
    fake_ct_add(k, AF_INET6, client6, k_issued6, k_real6, 0);
}

/* Catches: flows answered from the pool during a full pass's window left unswept. */
TEST a_full_pass_clears_the_flows_of_the_window_it_opened(void) {
    firc_config_t cfg;
    firc_fake_ipt_t *fake = NULL;
    firc_ipt_t *ipt = NULL;
    firc_fakeip_t *pool = NULL;
    fake_ct_t *kernel = NULL;
    firc_ct_t *ct = NULL;
    firc_app_t *app = NULL;
    up_with_conntrack(&cfg, &fake, &ipt, &pool, &kernel, &ct, &app);
    ASSERT(app != NULL && kernel != NULL);
    seed_window_flows(kernel);

    ASSERT_EQ(FIRC_OK, firc_app_rebuild_netfilter(app, NULL));

    ASSERTm("the unbound v4 flow of the window is dropped", fake_ct_deleted(kernel, k_issued4, 4));
    ASSERTm("and the v6 one, which has a half of the sweep to itself",
            fake_ct_deleted(kernel, k_issued6, 16));
    ASSERT_FALSEm("the bound v4 flow is not: it is routed correctly",
                  fake_ct_deleted(kernel, k_real4, 4));
    ASSERT_FALSEm("nor the bound v6 one", fake_ct_deleted(kernel, k_real6, 16));

    firc_app_destroy(app);
    firc_ct_close(ct);
    fake_ct_stop(kernel);
    firc_ipt_free(ipt);
    firc_config_clear(&cfg);
    firc_fakeip_free(pool);
    PASS();
}

/* Catches: an incremental pass sweeping live flows. */
TEST an_incremental_pass_opens_no_window_and_clears_nothing(void) {
    firc_config_t cfg;
    firc_fake_ipt_t *fake = NULL;
    firc_ipt_t *ipt = NULL;
    firc_fakeip_t *pool = NULL;
    fake_ct_t *kernel = NULL;
    firc_ct_t *ct = NULL;
    firc_app_t *app = NULL;
    up_with_conntrack(&cfg, &fake, &ipt, &pool, &kernel, &ct, &app);
    ASSERT(app != NULL && kernel != NULL);
    seed_window_flows(kernel);

    ASSERT_EQ(FIRC_OK, firc_app_rebuild_netfilter_kind(app, NULL, false));

    ASSERT_EQ_FMTm("the kernel was not asked for a dump at all", (size_t)0,
                   fake_ct_dumps(kernel), "%zu");
    ASSERT_EQ_FMT((size_t)0, fake_ct_deletes(kernel), "%zu");

    firc_app_destroy(app);
    firc_ct_close(ct);
    fake_ct_stop(kernel);
    firc_ipt_free(ipt);
    firc_config_clear(&cfg);
    firc_fakeip_free(pool);
    PASS();
}

static void stop_the_loop(firc_loop_t *loop, void *ud) {
    (void)ud;
    firc_loop_stop(loop);
}

/* Catches: a full pass reported through the loop not sweeping. */
TEST the_sweep_also_happens_when_the_pass_is_reported_through_the_loop(void) {
    firc_config_t cfg;
    firc_fake_ipt_t *fake = NULL;
    firc_ipt_t *ipt = NULL;
    firc_fakeip_t *pool = NULL;
    fake_ct_t *kernel = NULL;
    firc_ct_t *ct = NULL;
    firc_app_t *app = NULL;
    firc_loop_t *loop = NULL;
    ASSERT_EQ(FIRC_OK, firc_loop_create(&loop));
    up_with_conntrack_and_loop(&cfg, &fake, &ipt, &pool, &kernel, &ct, &app, loop);
    ASSERT(app != NULL && kernel != NULL);
    seed_window_flows(kernel);

    ASSERT_EQ(FIRC_OK, firc_app_rebuild_netfilter(app, NULL));
    ASSERT_FALSEm("nothing has run on the loop yet", fake_ct_deleted(kernel, k_issued4, 4));

    ASSERT_EQ(FIRC_OK, firc_loop_post(loop, stop_the_loop, NULL));
    ASSERT_EQ(FIRC_OK, firc_loop_run(loop));

    ASSERTm("the window's flow went when the report landed",
            fake_ct_deleted(kernel, k_issued4, 4));

    firc_app_destroy(app);
    firc_ct_close(ct);
    fake_ct_stop(kernel);
    firc_ipt_free(ipt);
    firc_config_clear(&cfg);
    firc_fakeip_free(pool);
    firc_loop_destroy(loop);
    PASS();
}

/* Catches: an incremental pass reported through the loop sweeping. */
TEST an_incremental_pass_reported_through_the_loop_clears_nothing(void) {
    firc_config_t cfg;
    firc_fake_ipt_t *fake = NULL;
    firc_ipt_t *ipt = NULL;
    firc_fakeip_t *pool = NULL;
    fake_ct_t *kernel = NULL;
    firc_ct_t *ct = NULL;
    firc_app_t *app = NULL;
    firc_loop_t *loop = NULL;
    ASSERT_EQ(FIRC_OK, firc_loop_create(&loop));
    up_with_conntrack_and_loop(&cfg, &fake, &ipt, &pool, &kernel, &ct, &app, loop);
    ASSERT(app != NULL && kernel != NULL);
    seed_window_flows(kernel);

    ASSERT_EQ(FIRC_OK, firc_app_rebuild_netfilter_kind(app, NULL, false));
    ASSERT_EQ(FIRC_OK, firc_loop_post(loop, stop_the_loop, NULL));
    ASSERT_EQ(FIRC_OK, firc_loop_run(loop));

    ASSERT_EQ_FMTm("the kernel was not asked for a dump at all", (size_t)0,
                   fake_ct_dumps(kernel), "%zu");
    ASSERT_EQ_FMT((size_t)0, fake_ct_deletes(kernel), "%zu");

    firc_app_destroy(app);
    firc_ct_close(ct);
    fake_ct_stop(kernel);
    firc_ipt_free(ipt);
    firc_config_clear(&cfg);
    firc_fakeip_free(pool);
    firc_loop_destroy(loop);
    PASS();
}

typedef struct {
    firc_app_t *app;
    fake_ct_t *kernel;
    size_t dumps_before_the_second_report;
} debt_probe_t;

static void incremental_then_full_then_stop(firc_loop_t *loop, void *ud) {
    debt_probe_t *p = ud;
    (void)firc_app_rebuild_netfilter_kind(p->app, NULL, false);
    p->dumps_before_the_second_report = fake_ct_dumps(p->kernel);
    firc_loop_stop(loop);
}

TEST a_sweep_that_could_not_finish_waits_for_the_next_full_pass(void) {
    firc_config_t cfg;
    firc_fake_ipt_t *fake = NULL;
    firc_ipt_t *ipt = NULL;
    firc_fakeip_t *pool = NULL;
    fake_ct_t *kernel = NULL;
    firc_ct_t *ct = NULL;
    firc_app_t *app = NULL;
    firc_loop_t *loop = NULL;
    ASSERT_EQ(FIRC_OK, firc_loop_create(&loop));
    up_with_conntrack_and_loop(&cfg, &fake, &ipt, &pool, &kernel, &ct, &app, loop);
    ASSERT(app != NULL && kernel != NULL);
    seed_window_flows(kernel);

    fake_ct_fail_dump_of(kernel, AF_INET, ENOBUFS);
    ASSERT_EQ(FIRC_OK, firc_app_rebuild_netfilter(app, NULL));

    debt_probe_t probe = {.app = app, .kernel = kernel, .dumps_before_the_second_report = 0};
    ASSERT_EQ(FIRC_OK, firc_loop_post(loop, incremental_then_full_then_stop, &probe));
    ASSERT_EQ(FIRC_OK, firc_loop_run(loop));
    size_t after_incremental = probe.dumps_before_the_second_report;
    ASSERTm("the full pass's sweep did run", after_incremental > 0);

    ASSERT_EQ_FMTm("no sweep rode on the incremental report", after_incremental,
                   fake_ct_dumps(kernel), "%zu");

    firc_app_destroy(app);
    firc_ct_close(ct);
    fake_ct_stop(kernel);
    firc_ipt_free(ipt);
    firc_config_clear(&cfg);
    firc_fakeip_free(pool);
    firc_loop_destroy(loop);
    PASS();
}

static size_t rule_count(firc_fake_ipt_t *f, const char *table, const char *chain) {
    firc_ipt_rule_t *const *rules = NULL;
    size_t n = 0;
    return firc_fake_ipt_get_rules(f, table, chain, &rules, &n) ? n : 0;
}

static size_t forward_jumps(firc_fake_ipt_t *f, const char *chain) {
    const char *jump[] = {"-j", chain};
    return count_rule(f, "filter", "FORWARD", jump, 2);
}

static firc_fakeip_t *new_pool(void) {
    firc_fakeip_cfg_t c = {0};
    c.v4.base.len = 4;
    c.v4.base.b[0] = 198;
    c.v4.base.b[1] = 18;
    c.v4.pool_cidr = 15;
    c.v4.chunk_cidr = 24;
    c.v6.base.len = 16;
    c.v6.base.b[0] = 0xfd;
    c.v6.base.b[1] = 0x37;
    c.v6.base.b[2] = 0x9a;
    c.v6.pool_cidr = 48;
    c.v6.chunk_cidr = 64;
    c.max_names = 64;
    c.idle_secs = 86400;
    c.clamp_secs = 300;
    firc_fakeip_t *pool = NULL;
    return firc_fakeip_new(&c, &pool) == FIRC_OK ? pool : NULL;
}

typedef struct {
    firc_config_t cfg;
    firc_fakeip_t *pool;
    firc_fake_ipt_t *fake, *fake6;
    firc_ipt_t *ipt, *ipt6;
    firc_app_t *app;
} pooled_t;

static bool pooled_up(pooled_t *p) {
    memset(p, 0, sizeof(*p));
    p->pool = new_pool();
    if (p->pool == NULL) { return false; }
    firc_config_init_defaults(&p->cfg);
    p->fake = firc_fake_ipt_new(FIRC_IPT_PROTO_IPV4);
    seed_foreign_rules(p->fake);
    p->ipt = firc_ipt_new(firc_fake_ipt_as_xt(p->fake), "FIRC_");
    p->fake6 = firc_fake_ipt_new(FIRC_IPT_PROTO_IPV6);
    seed_foreign_rules(p->fake6);
    p->ipt6 = firc_ipt_new(firc_fake_ipt_as_xt(p->fake6), "FIRC_");
    firc_app_deps_t deps = {.cfg = &p->cfg, .ipt4 = p->ipt, .ipt6 = p->ipt6, .pool = p->pool};
    p->app = firc_app_create(&deps);
    return p->ipt != NULL && p->ipt6 != NULL && p->app != NULL && firc_app_refresh_pool_snapshot(p->app) == FIRC_OK;
}

static void pooled_down(pooled_t *p) {
    firc_app_destroy(p->app);
    firc_ipt_free(p->ipt);
    firc_ipt_free(p->ipt6);
    firc_fakeip_free(p->pool);
    firc_config_clear(&p->cfg);
}

static size_t writes_of(firc_fake_ipt_t *f, const char *table, size_t from) {
    char *order = firc_fake_xt_write_order(firc_fake_ipt_xt(f));
    size_t n = 0, len = strlen(table);
    for (const char *q = order + from; (q = strstr(q, table)) != NULL; q += len) {
        if ((q == order || q[-1] == '\n') && q[len] == '\n') { n++; }
    }
    free(order);
    return n;
}

static size_t order_len(firc_fake_ipt_t *f) {
    char *order = firc_fake_xt_write_order(firc_fake_ipt_xt(f));
    size_t n = strlen(order);
    free(order);
    return n;
}

/* Catches: a full pass writing a table twice (the stage 1 clean-then-refill window) or leaving one unwritten. */
TEST a_full_pass_is_one_write_per_table(void) {
    pooled_t p;
    ASSERT(pooled_up(&p));
    ASSERT_EQ(FIRC_OK, firc_app_rebuild_netfilter_kind(p.app, NULL, true));
    static const char *stray[] = {"-j", "RETURN"};
    const char *const *rules[1] = {stray};
    size_t lens[1] = {2};
    ASSERT_EQ(FIRC_OK, firc_fake_ipt_set_initial_rules(p.fake, "filter", "FIRC_x", rules, lens, 1));
    ASSERT_EQ(FIRC_OK, firc_fake_ipt_set_initial_rules(p.fake, "mangle", "FIRC_x", rules, lens, 1));
    ASSERT_EQ(FIRC_OK, firc_fake_ipt_set_initial_rules(p.fake, "nat", "FIRC_x", rules, lens, 1));
    size_t from = order_len(p.fake);
    ASSERT_EQ(FIRC_OK, firc_app_rebuild_netfilter_kind(p.app, NULL, true));
    ASSERT_EQ_FMT((size_t)1, writes_of(p.fake, "filter", from), "%zu");
    ASSERT_EQ_FMT((size_t)1, writes_of(p.fake, "mangle", from), "%zu");
    ASSERT_EQ_FMT((size_t)1, writes_of(p.fake, "nat", from), "%zu");
    ASSERT_FALSE(firc_fake_ipt_chain_exists(p.fake, "mangle", "FIRC_x"));
    pooled_down(&p);
    PASS();
}

/* Catches: a script's rule left above the pool barrier after a full pass (a full pass places our jumps afresh). */
TEST a_full_pass_puts_the_barrier_back_first(void) {
    pooled_t p;
    ASSERT(pooled_up(&p));
    ASSERT_EQ(FIRC_OK, firc_app_rebuild_netfilter_kind(p.app, NULL, true));
    static const char *script[] = {"-i", "br0", "-j", "ACCEPT"};
    static const char *barrier[] = {"-j", "FIRC_POOLREJECT"};
    const char *const *rules[2] = {script, barrier};
    size_t lens[2] = {4, 2};
    ASSERT_EQ(FIRC_OK, firc_fake_ipt_set_initial_rules(p.fake, "filter", "FORWARD", rules, lens, 2));
    ASSERT_EQ(FIRC_OK, firc_app_rebuild_netfilter_kind(p.app, NULL, true));
    firc_ipt_rule_t *const *got = NULL;
    size_t n = 0;
    ASSERT(firc_fake_ipt_get_rules(p.fake, "filter", "FORWARD", &got, &n));
    ASSERT(n >= 2);
    ASSERT_STR_EQ("FIRC_POOLREJECT", got[0]->parts[got[0]->n_parts - 1]);
    pooled_down(&p);
    PASS();
}

/* Catches: the stop leaving a chain of ours behind, or taking the barrier the next start relies on. */
TEST the_stop_keeps_only_the_barrier(void) {
    pooled_t p;
    ASSERT(pooled_up(&p));
    ASSERT_EQ(FIRC_OK, firc_app_rebuild_netfilter_kind(p.app, NULL, true));
    ASSERT(firc_fake_ipt_chain_exists(p.fake, "nat", "FIRC_DNAT"));
    firc_app_destroy(p.app);
    p.app = NULL;
    ASSERT(firc_fake_ipt_chain_exists(p.fake, "filter", "FIRC_POOLREJECT"));
    char *nat = firc_fake_ipt_print(p.fake, "nat"), *mangle = firc_fake_ipt_print(p.fake, "mangle");
    ASSERT(nat != NULL && strstr(nat, "FIRC_") == NULL);
    ASSERT(mangle != NULL && strstr(mangle, "FIRC_") == NULL);
    free(nat);
    free(mangle);
    pooled_down(&p);
    PASS();
}

static bool rule_is(const firc_ipt_rule_t *r, const char *const *want, size_t n) {
    if (r->n_parts != n) { return false; }
    for (size_t i = 0; i < n; i++) {
        if (strcmp(r->parts[i], want[i]) != 0) { return false; }
    }
    return true;
}

static bool rejects_then_fieldless_return_then_unmarked_drop(firc_fake_ipt_t *f) {
    static const char *const ret[] = {"-m", "connmark", "--mark", "0x40000000/0x40ff0000", "-j", "RETURN"};
    static const char *const drop[] = {"-m", "conntrack", "--ctdir", "ORIGINAL", "-m", "connmark", "--mark",
                                       "0x40000000/0x40000000", "-m", "mark", "!", "--mark", "0x40000000/0x40000000",
                                       "-j", "DROP"};
    firc_ipt_rule_t *const *rules = NULL;
    size_t n = 0;
    if (!firc_fake_ipt_get_rules(f, "filter", "FIRC_POOLREJECT", &rules, &n) || n != 4) { return false; }
    return strcmp(rules[0]->parts[rules[0]->n_parts - 3], "REJECT") == 0 &&
           strcmp(rules[1]->parts[rules[1]->n_parts - 3], "REJECT") == 0 && rule_is(rules[2], ret, 6) &&
           rule_is(rules[3], drop, 15);
}

/* Catches: the pool reject barrier missing from FORWARD, or behind the firmware's accepts. */
TEST a_pass_puts_the_pool_reject_barrier_first_in_forward(void) {
    pooled_t p;
    ASSERT(pooled_up(&p));
    firc_fake_ipt_t *fake = p.fake, *fake6 = p.fake6;
    firc_app_t *app = p.app;

    ASSERT_EQ(FIRC_OK, firc_app_rebuild_netfilter(app, NULL));
    ASSERT_EQ(FIRC_OK, firc_app_rebuild_netfilter(app, NULL));

    firc_ipt_rule_t *const *fwd = NULL;
    size_t n = 0;
    ASSERT(firc_fake_ipt_get_rules(fake, "filter", "FORWARD", &fwd, &n));
    ASSERT(n >= 2);
    ASSERT_STR_EQm("entered before anything the firmware accepts", "FIRC_POOLREJECT", fwd[0]->parts[1]);
    ASSERT_EQ_FMTm("one jump, however many passes", (size_t)1, forward_jumps(fake, "FIRC_POOLREJECT"), "%zu");
    static const char *foreign_fwd[] = {"-i", "eth0", "-j", "ACCEPT"};
    ASSERT(chain_has_rule(fake, "filter", "FORWARD", foreign_fwd, 4));
    static const char *tcp4[] = {"-d", "198.18.0.0/15", "-p", "tcp", "-j", "REJECT", "--reject-with", "tcp-reset"};
    static const char *rest4[] = {"-d", "198.18.0.0/15", "-j", "REJECT", "--reject-with", "icmp-host-unreachable"};
    ASSERT(chain_has_rule(fake, "filter", "FIRC_POOLREJECT", tcp4, 8));
    ASSERT(chain_has_rule(fake, "filter", "FIRC_POOLREJECT", rest4, 6));
    ASSERT_EQ_FMT((size_t)4, rule_count(fake, "filter", "FIRC_POOLREJECT"), "%zu");
    ASSERTm("the rejects first, the drop last behind its return", rejects_then_fieldless_return_then_unmarked_drop(fake));
    static const char *tcp6[] = {"-d", "fd37:9a00::/48", "-p", "tcp", "-j", "REJECT", "--reject-with", "tcp-reset"};
    static const char *rest6[] = {"-d", "fd37:9a00::/48", "-j", "REJECT", "--reject-with", "icmp6-addr-unreachable"};
    ASSERT(chain_has_rule(fake6, "filter", "FIRC_POOLREJECT", tcp6, 8));
    ASSERT(chain_has_rule(fake6, "filter", "FIRC_POOLREJECT", rest6, 6));
    ASSERT_EQ_FMT((size_t)4, rule_count(fake6, "filter", "FIRC_POOLREJECT"), "%zu");
    ASSERTm("in both families", rejects_then_fieldless_return_then_unmarked_drop(fake6));
    ASSERT_EQ_FMT((size_t)1, forward_jumps(fake6, "FIRC_POOLREJECT"), "%zu");

    firc_app_destroy(app);
    p.app = NULL;
    ASSERTm("a clean stop leaves the barrier, like the main-table routes",
            firc_fake_ipt_chain_exists(fake, "filter", "FIRC_POOLREJECT") && forward_jumps(fake, "FIRC_POOLREJECT") == 1);
    pooled_down(&p);
    PASS();
}

/* Catches: the start's clean given the pool writing filter without the barrier. */
TEST the_clean_with_the_pool_keeps_the_barrier(void) {
    firc_fakeip_t *pool = new_pool();
    ASSERT(pool != NULL);
    firc_fake_ipt_t *fake = firc_fake_ipt_new(FIRC_IPT_PROTO_IPV4);
    seed_foreign_rules(fake);
    static const char *tcp[] = {"-d", "198.18.0.0/15", "-p", "tcp", "-j", "REJECT", "--reject-with", "tcp-reset"};
    const char *const *rules[1] = {tcp};
    size_t lens[1] = {8};
    firc_fake_ipt_set_initial_rules(fake, "filter", "FIRC_POOLREJECT", rules, lens, 1);
    static const char *jump[] = {"-j", "FIRC_POOLREJECT"};
    static const char *foreign[] = {"-i", "eth0", "-j", "ACCEPT"};
    const char *const *fwd[2] = {jump, foreign};
    size_t fwd_lens[2] = {2, 4};
    firc_fake_ipt_set_initial_rules(fake, "filter", "FORWARD", fwd, fwd_lens, 2);
    seed_stale_chain(fake);
    firc_ipt_t *ipt = firc_ipt_new(firc_fake_ipt_as_xt(fake), "FIRC_");
    firc_netfilter_register_base_chains(ipt, NULL);

    ASSERT_EQ(FIRC_OK, firc_netfilter_clean(ipt, NULL, pool));
    ASSERT_FALSEm("the stale chain went", firc_fake_ipt_chain_exists(fake, "nat", "FIRC_old"));
    ASSERTm("the barrier stayed", firc_fake_ipt_chain_exists(fake, "filter", "FIRC_POOLREJECT"));
    ASSERT_EQ_FMTm("and its jump", (size_t)1, forward_jumps(fake, "FIRC_POOLREJECT"), "%zu");
    firc_ipt_free(ipt);
    firc_fakeip_free(pool);
    PASS();
}

/* Catches: a purge leaving the barrier behind. */
TEST the_purge_takes_the_barrier_as_well(void) {
    firc_fake_ipt_t *fake = firc_fake_ipt_new(FIRC_IPT_PROTO_IPV4);
    seed_foreign_rules(fake);
    static const char *tcp[] = {"-d", "198.18.0.0/15", "-p", "tcp", "-j", "REJECT", "--reject-with", "tcp-reset"};
    const char *const *rules[1] = {tcp};
    size_t lens[1] = {8};
    firc_fake_ipt_set_initial_rules(fake, "filter", "FIRC_POOLREJECT", rules, lens, 1);
    static const char *jump[] = {"-j", "FIRC_POOLREJECT"};
    static const char *foreign[] = {"-i", "eth0", "-j", "ACCEPT"};
    const char *const *fwd[2] = {jump, foreign};
    size_t fwd_lens[2] = {2, 4};
    firc_fake_ipt_set_initial_rules(fake, "filter", "FORWARD", fwd, fwd_lens, 2);
    seed_stale_chain(fake);
    firc_ipt_t *ipt = firc_ipt_new(firc_fake_ipt_as_xt(fake), "FIRC_");
    firc_netfilter_register_base_chains(ipt, NULL);

    ASSERT_EQ(FIRC_OK, firc_netfilter_clean(ipt, NULL, NULL));
    ASSERT_FALSEm("the stale chain went", firc_fake_ipt_chain_exists(fake, "nat", "FIRC_old"));
    ASSERT_FALSEm("and so did the barrier", firc_fake_ipt_chain_exists(fake, "filter", "FIRC_POOLREJECT"));
    ASSERT_EQ_FMTm("and its jump", (size_t)0, forward_jumps(fake, "FIRC_POOLREJECT"), "%zu");
    ASSERTm("the foreign FORWARD rule stayed", firc_fake_ipt_chain_exists(fake, "filter", "FORWARD"));
    firc_ipt_free(ipt);
    PASS();
}

/* Catches: a stopped daemon leaving its DNAT chain or the jump into it. */
TEST destroying_the_app_takes_the_dnat_chain_back(void) {
    firc_fakeip_cfg_t c = {0};
    c.v4.base.len = 4;
    c.v4.base.b[0] = 198;
    c.v4.base.b[1] = 18;
    c.v4.pool_cidr = 15;
    c.v4.chunk_cidr = 24;
    c.v6.base.len = 16;
    c.v6.base.b[0] = 0xfd;
    c.v6.base.b[1] = 0x37;
    c.v6.base.b[2] = 0x9a;
    c.v6.pool_cidr = 48;
    c.v6.chunk_cidr = 64;
    c.max_names = 64;
    c.idle_secs = 86400;
    c.clamp_secs = 300;
    firc_fakeip_t *pool = NULL;
    ASSERT_EQ(FIRC_OK, firc_fakeip_new(&c, &pool));
    firc_config_t cfg;
    firc_config_init_defaults(&cfg);
    firc_fake_ipt_t *fake = firc_fake_ipt_new(FIRC_IPT_PROTO_IPV4);
    seed_foreign_rules(fake);
    firc_ipt_t *ipt = firc_ipt_new(firc_fake_ipt_as_xt(fake), "FIRC_");
    firc_netfilter_register_base_chains(ipt, NULL);
    firc_app_deps_t deps = {.cfg = &cfg, .ipt4 = ipt, .pool = pool};
    firc_app_t *app = firc_app_create(&deps);
    firc_ip_t fake4 = {{0}, 0};
    ASSERT_EQ(FIRC_OK, firc_fakeip_get(pool, "a.example.com", "g1", 1000, &fake4, NULL));
    const firc_ip_t real = {{93, 184, 216, 34}, 4};
    ASSERT_EQ(FIRC_OK, firc_fakeip_set_reals(pool, "a.example.com", "g1", TNOW, &real, 1, NULL));
    ASSERT_EQ(FIRC_OK, firc_app_refresh_pool_snapshot(app));
    ASSERT_EQ(FIRC_OK, firc_app_rebuild_netfilter(app, NULL));
    static const char *jump[] = {"-d", "198.18.0.0/15", "-j", "FIRC_DNAT"};
    ASSERT(firc_fake_ipt_chain_exists(fake, "nat", "FIRC_DNAT"));
    ASSERT(chain_has_rule(fake, "nat", "PREROUTING", jump, 4));

    firc_app_destroy(app);
    ASSERT_FALSEm("the chain is gone with the daemon", firc_fake_ipt_chain_exists(fake, "nat", "FIRC_DNAT"));
    ASSERT_FALSEm("and the jump into it", chain_has_rule(fake, "nat", "PREROUTING", jump, 4));
    static const char *foreign[] = {"-i", "eth0", "-j", "ACCEPT"};
    ASSERTm("the firmware's rule next to it is untouched", chain_has_rule(fake, "nat", "PREROUTING", foreign, 4));
    firc_ipt_free(ipt);
    firc_config_clear(&cfg);
    firc_fakeip_free(pool);
    PASS();
}

/* Catches: an incremental pass skipping a table that moved since its last write, so what another writer left in it stays. */
TEST an_incremental_pass_sweeps_a_table_moved_since_its_write(void) {
    fixture_t fx;
    fixture_up(&fx);
    seed_stale_chain(fx.fake);
    ASSERT(firc_fake_ipt_chain_exists(fx.fake, "nat", "FIRC_old"));

    ASSERT_EQ(FIRC_OK, firc_app_rebuild_netfilter_kind(fx.app, NULL, false));
    ASSERT_FALSE(firc_fake_ipt_chain_exists(fx.fake, "nat", "FIRC_old"));
    ASSERT(firc_fake_ipt_chain_exists(fx.fake, "nat", "FIRC_DNSOR"));

    fixture_down(&fx);
    PASS();
}

TEST a_foreign_write_shows_as_a_moved_table_until_the_next_pass(void) {
    fixture_t fx;
    fixture_up(&fx);
    ASSERT_EQ(FIRC_OK, firc_app_rebuild_netfilter_kind(fx.app, NULL, true));
    ASSERT_FALSE(firc_ipt_tables_moved(fx.ipt));
    seed_stale_chain(fx.fake);
    ASSERT(firc_ipt_tables_moved(fx.ipt));
    ASSERT_EQ(FIRC_OK, firc_app_rebuild_netfilter_kind(fx.app, NULL, true));
    ASSERT_FALSE(firc_ipt_tables_moved(fx.ipt));
    fixture_down(&fx);
    PASS();
}

TEST a_table_firc_never_wrote_has_not_moved(void) {
    firc_fake_ipt_t *fake = firc_fake_ipt_new(FIRC_IPT_PROTO_IPV4);
    firc_ipt_t *ipt = firc_ipt_new(firc_fake_ipt_as_xt(fake), "FIRC_");
    seed_stale_chain(fake);
    ASSERT_FALSE(firc_ipt_tables_moved(ipt));
    ASSERT_FALSE(firc_ipt_tables_moved(NULL));
    firc_ipt_free(ipt);
    PASS();
}

/* Catches: the DNS remap at start finding nat PREROUTING unregistered after the clean and the barrier used it up. */
TEST the_remap_enables_after_the_start_clean_and_the_barrier(void) {
    firc_fake_ipt_t *fake = firc_fake_ipt_new(FIRC_IPT_PROTO_IPV4);
    firc_ipt_t *ipt = firc_ipt_new(firc_fake_ipt_as_xt(fake), "FIRC_");
    ASSERT_EQ(FIRC_OK, firc_netfilter_register_base_chains(ipt, NULL));
    ASSERT_EQ(FIRC_OK, firc_netfilter_clean(ipt, NULL, NULL));
    ASSERT_EQ(FIRC_OK, firc_ipt_register_chain_patch(ipt, "filter", "FORWARD"));
    firc_ip_t base = {{198, 18}, 4};
    ASSERT_EQ(FIRC_OK, firc_pool_reject_build_rules(ipt, "FIRC_", &base, 15));
    ASSERT_EQ(FIRC_OK, firc_ipt_commit(ipt));
    firc_remap_addr_t addr = {AF_INET, {192, 168, 1, 1}, 4};
    firc_port_remap_t *remap = firc_port_remap_new("FIRC_", 53, 3553, &addr, 1, ipt, NULL);
    ASSERT(remap != NULL);
    ASSERT_EQ_FMT(FIRC_OK, firc_port_remap_enable(remap), "%d");
    ASSERT(firc_fake_ipt_chain_exists(fake, "nat", "FIRC_DNSOR"));
    ASSERT(chain_has_rule(fake, "nat", "PREROUTING", k_remap_jump, 2));
    firc_port_remap_free(remap);
    firc_ipt_free(ipt);
    PASS();
}

static const char *const k_dns_10_99_0_1_tcp[] = {"-d", "10.99.0.1/32", "-p", "tcp", "-m", "tcp", "--dport", "53",
                                                  "-j", "DNAT", "--to-destination", ":3553"};
static const char *const k_dns_10_99_0_1_udp[] = {"-d", "10.99.0.1/32", "-p", "udp", "-m", "udp", "--dport", "53",
                                                  "-j", "DNAT", "--to-destination", ":3553"};
static const char *const k_dns_10_99_0_2_tcp[] = {"-d", "10.99.0.2/32", "-p", "tcp", "-m", "tcp", "--dport", "53",
                                                  "-j", "DNAT", "--to-destination", ":3553"};
static const uint8_t k_v6[16] = {0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 7};

static struct ifaddrs g_ifa[80];
static struct sockaddr_storage g_sa[80];
static size_t g_ifa_n;
static bool g_ifa_stub, g_ifa_fail;
static unsigned g_ifa_reads;

int __real_getifaddrs(struct ifaddrs **ifap);
int __wrap_getifaddrs(struct ifaddrs **ifap);
int __wrap_getifaddrs(struct ifaddrs **ifap) {
    if (!g_ifa_stub) { return __real_getifaddrs(ifap); }
    g_ifa_reads++;
    if (g_ifa_fail) {
        errno = EIO;
        return -1;
    }
    for (size_t i = 0; i < g_ifa_n; i++) { g_ifa[i].ifa_next = i + 1 < g_ifa_n ? &g_ifa[i + 1] : NULL; }
    *ifap = g_ifa_n > 0 ? g_ifa : NULL;
    return 0;
}

void __real_freeifaddrs(struct ifaddrs *ifa);
void __wrap_freeifaddrs(struct ifaddrs *ifa);
void __wrap_freeifaddrs(struct ifaddrs *ifa) {
    if (ifa != g_ifa) { __real_freeifaddrs(ifa); }
}

static void stub_reset(void) {
    memset(g_ifa, 0, sizeof g_ifa);
    memset(g_sa, 0, sizeof g_sa);
    g_ifa_n = 0;
    g_ifa_reads = 0;
    g_ifa_fail = false;
    g_ifa_stub = true;
}

static void stub_no_addr(const char *name) { g_ifa[g_ifa_n++].ifa_name = (char *)name; }

static void stub_family(const char *name, int family) {
    g_sa[g_ifa_n].ss_family = (sa_family_t)family;
    g_ifa[g_ifa_n].ifa_name = (char *)name;
    g_ifa[g_ifa_n].ifa_addr = (struct sockaddr *)&g_sa[g_ifa_n];
    g_ifa_n++;
}

static void stub_v4(const char *name, uint8_t last) {
    struct sockaddr_in *s = (struct sockaddr_in *)&g_sa[g_ifa_n];
    memcpy(&s->sin_addr, (uint8_t[]){10, 99, 0, last}, 4);
    stub_family(name, AF_INET);
}

static void stub_v6(const char *name, const uint8_t ip[16]) {
    struct sockaddr_in6 *s = (struct sockaddr_in6 *)&g_sa[g_ifa_n];
    memcpy(&s->sin6_addr, ip, 16);
    stub_family(name, AF_INET6);
}

static void refresh_with_one_address(fixture_t *fx, uint8_t last) {
    stub_reset();
    stub_v4("br0", last);
    firc_app_refresh_remap(fx->app, "br0");
    g_ifa_stub = false;
}

static size_t dnsor_rules(fixture_t *fx) {
    firc_ipt_rule_t *const *rules = NULL;
    size_t n = 0;
    return firc_fake_ipt_get_rules(fx->fake, "nat", "FIRC_DNSOR", &rules, &n) ? n : (size_t)-1;
}

static bool wait_dnsor_rule(fixture_t *fx, const char *const *rule) {
    bool written = false;
    for (int i = 0; i < 400 && !written; i++) {
        firc_app_nf_enter(fx->app);
        written = chain_has_rule(fx->fake, "nat", "FIRC_DNSOR", rule, 12);
        firc_app_nf_leave(fx->app);
        if (!written) { nanosleep(&(struct timespec){.tv_nsec = 5000000}, NULL); }
    }
    return written;
}

TEST a_new_link_address_is_caught_by_the_next_pass(void) {
    fixture_t fx;
    fixture_up(&fx);
    refresh_with_one_address(&fx, 1);
    ASSERT_EQ(FIRC_OK, firc_app_rebuild_netfilter_kind(fx.app, NULL, true));
    ASSERT(chain_has_rule(fx.fake, "nat", "FIRC_DNSOR", k_dns_10_99_0_1_tcp, 12));
    ASSERT(chain_has_rule(fx.fake, "nat", "FIRC_DNSOR", k_dns_10_99_0_1_udp, 12));
    fixture_down(&fx);
    PASS();
}

TEST a_moved_link_address_leaves_no_rule_for_the_old_one(void) {
    fixture_t fx;
    fixture_up(&fx);
    refresh_with_one_address(&fx, 1);
    ASSERT_EQ(FIRC_OK, firc_app_rebuild_netfilter_kind(fx.app, NULL, true));
    refresh_with_one_address(&fx, 2);
    ASSERT_EQ(FIRC_OK, firc_app_rebuild_netfilter_kind(fx.app, NULL, true));
    ASSERT(chain_has_rule(fx.fake, "nat", "FIRC_DNSOR", k_dns_10_99_0_2_tcp, 12));
    ASSERT_FALSE(chain_has_rule(fx.fake, "nat", "FIRC_DNSOR", k_dns_10_99_0_1_tcp, 12));
    fixture_down(&fx);
    PASS();
}

TEST an_address_moved_while_dns_was_down_is_the_one_armed(void) {
    fixture_t fx;
    fixture_up(&fx);
    refresh_with_one_address(&fx, 1);
    ASSERT_EQ(FIRC_OK, firc_port_remap_disable(fx.remap));
    firc_app_set_dns_down(fx.app, true);
    refresh_with_one_address(&fx, 2);
    ASSERT_EQ(FIRC_OK, firc_app_rebuild_netfilter_kind(fx.app, NULL, true));
    ASSERT_FALSE(chain_has_rule(fx.fake, "nat", "FIRC_DNSOR", k_dns_10_99_0_2_tcp, 12));
    firc_app_set_dns_down(fx.app, false);
    ASSERT_EQ(FIRC_OK, firc_app_rebuild_netfilter_kind(fx.app, NULL, true));
    ASSERT(chain_has_rule(fx.fake, "nat", "FIRC_DNSOR", k_dns_10_99_0_2_tcp, 12));
    ASSERT_FALSE(chain_has_rule(fx.fake, "nat", "FIRC_DNSOR", k_dns_10_99_0_1_tcp, 12));
    fixture_down(&fx);
    PASS();
}

TEST the_last_link_address_going_empties_the_chain_and_keeps_the_jump(void) {
    fixture_t fx;
    fixture_up(&fx);
    refresh_with_one_address(&fx, 1);
    ASSERT_EQ(FIRC_OK, firc_app_rebuild_netfilter_kind(fx.app, NULL, true));
    stub_reset();
    firc_app_refresh_remap(fx.app, "br0");
    g_ifa_stub = false;
    ASSERT_EQ(FIRC_OK, firc_app_rebuild_netfilter_kind(fx.app, NULL, true));
    ASSERT_EQ_FMT((size_t)0, dnsor_rules(&fx), "%zu");
    ASSERT(chain_has_rule(fx.fake, "nat", "PREROUTING", k_remap_jump, 2));
    fixture_down(&fx);
    PASS();
}

TEST a_change_in_the_second_address_is_seen_and_both_are_written(void) {
    fixture_t fx;
    fixture_up(&fx);
    firc_remap_addr_t a[2] = {{AF_INET, {10, 99, 0, 1}, 4}, {AF_INET, {10, 99, 0, 3}, 4}};
    ASSERT_EQ(FIRC_OK, firc_port_remap_set_addrs(fx.remap, a, 2));
    a[1].ip[3] = 2;
    ASSERT_FALSE(firc_port_remap_same_addrs(fx.remap, a, 2));
    ASSERT_EQ(FIRC_OK, firc_port_remap_set_addrs(fx.remap, a, 2));
    ASSERT_EQ(FIRC_OK, firc_app_rebuild_netfilter_kind(fx.app, NULL, true));
    ASSERT(chain_has_rule(fx.fake, "nat", "FIRC_DNSOR", k_dns_10_99_0_1_tcp, 12));
    ASSERT(chain_has_rule(fx.fake, "nat", "FIRC_DNSOR", k_dns_10_99_0_2_tcp, 12));
    fixture_down(&fx);
    PASS();
}

TEST an_ipv6_change_past_the_fourth_byte_is_a_change(void) {
    fixture_t fx;
    fixture_up(&fx);
    firc_remap_addr_t a = {.family = AF_INET6, .iplen = 16};
    memcpy(a.ip, k_v6, 16);
    ASSERT_EQ(FIRC_OK, firc_port_remap_set_addrs(fx.remap, &a, 1));
    ASSERT(firc_port_remap_same_addrs(fx.remap, &a, 1));
    a.ip[15] = 8;
    ASSERT_FALSE(firc_port_remap_same_addrs(fx.remap, &a, 1));
    fixture_down(&fx);
    PASS();
}

TEST the_same_bytes_in_another_family_are_a_change(void) {
    fixture_t fx;
    fixture_up(&fx);
    firc_remap_addr_t a = {.family = AF_INET6, .iplen = 16};
    memcpy(a.ip, k_v6, 16);
    ASSERT_EQ(FIRC_OK, firc_port_remap_set_addrs(fx.remap, &a, 1));
    firc_remap_addr_t v4 = {.family = AF_INET, .iplen = 4};
    memcpy(v4.ip, k_v6, 4);
    ASSERT_FALSE(firc_port_remap_same_addrs(fx.remap, &v4, 1));
    fixture_down(&fx);
    PASS();
}

TEST the_same_link_addresses_report_no_change(void) {
    fixture_t fx;
    fixture_up(&fx);
    firc_remap_addr_t addr = {AF_INET, {10, 99, 0, 1}, 4};
    ASSERT_EQ(FIRC_OK, firc_port_remap_set_addrs(fx.remap, &addr, 1));
    ASSERT(firc_port_remap_same_addrs(fx.remap, &addr, 1));
    fixture_down(&fx);
    PASS();
}

TEST a_change_takes_the_netfilter_lock_once_and_the_same_addresses_never(void) {
    fixture_t fx;
    fixture_up(&fx);
    ASSERT_EQ(FIRC_OK, firc_app_start_netfilter_committer(fx.app));
    uint64_t before = firc_app_nf_enters_for_test(fx.app);
    refresh_with_one_address(&fx, 1);
    uint64_t changed = firc_app_nf_enters_for_test(fx.app);
    refresh_with_one_address(&fx, 1);
    uint64_t same = firc_app_nf_enters_for_test(fx.app);
    firc_app_stop_netfilter_committer(fx.app);
    ASSERT_EQ_FMT((unsigned long long)before + 1, (unsigned long long)changed, "%llu");
    ASSERT_EQ_FMT((unsigned long long)changed, (unsigned long long)same, "%llu");
    fixture_down(&fx);
    PASS();
}

TEST the_committer_writes_a_new_link_address_by_itself(void) {
    fixture_t fx;
    fixture_up(&fx);
    ASSERT_EQ(FIRC_OK, firc_app_start_netfilter_committer(fx.app));
    refresh_with_one_address(&fx, 1);
    bool written = wait_dnsor_rule(&fx, k_dns_10_99_0_1_udp);
    firc_app_stop_netfilter_committer(fx.app);
    ASSERT(written);
    fixture_down(&fx);
    PASS();
}

TEST the_same_addresses_ask_for_no_pass(void) {
    fixture_t fx;
    fixture_up(&fx);
    ASSERT_EQ(FIRC_OK, firc_app_start_netfilter_committer(fx.app));
    struct timespec settle = {.tv_nsec = 300000000};
    refresh_with_one_address(&fx, 1);
    bool first = wait_dnsor_rule(&fx, k_dns_10_99_0_1_tcp);
    nanosleep(&settle, NULL);
    uint64_t passes = firc_nfcommit_passes(firc_app_committer_for_test(fx.app));
    refresh_with_one_address(&fx, 1);
    nanosleep(&settle, NULL);
    uint64_t after_same = firc_nfcommit_passes(firc_app_committer_for_test(fx.app));
    firc_app_stop_netfilter_committer(fx.app);
    ASSERT(first);
    ASSERT_EQ_FMT((unsigned long long)passes, (unsigned long long)after_same, "%llu");
    fixture_down(&fx);
    PASS();
}

TEST an_event_on_another_interface_reads_no_addresses(void) {
    fixture_t fx;
    fixture_up(&fx);
    stub_reset();
    stub_v4("br0", 1);
    firc_app_refresh_remap(fx.app, "br01");
    g_ifa_stub = false;
    ASSERT_EQ(0u, g_ifa_reads);
    fixture_down(&fx);
    PASS();
}

TEST a_re_read_of_everything_needs_no_interface_name(void) {
    fixture_t fx;
    fixture_up(&fx);
    stub_reset();
    stub_v4("br0", 1);
    firc_app_refresh_remap(fx.app, NULL);
    g_ifa_stub = false;
    firc_remap_addr_t addr = {AF_INET, {10, 99, 0, 1}, 4};
    ASSERT(firc_port_remap_same_addrs(fx.remap, &addr, 1));
    fixture_down(&fx);
    PASS();
}

TEST a_failed_re_read_keeps_the_old_addresses(void) {
    fixture_t fx;
    fixture_up(&fx);
    refresh_with_one_address(&fx, 1);
    stub_reset();
    g_ifa_fail = true;
    firc_app_refresh_remap(fx.app, "br0");
    g_ifa_stub = false;
    firc_remap_addr_t addr = {AF_INET, {10, 99, 0, 1}, 4};
    ASSERT(firc_port_remap_same_addrs(fx.remap, &addr, 1));
    fixture_down(&fx);
    PASS();
}

TEST a_daemon_without_the_redirect_ignores_link_events(void) {
    fixture_t fx;
    fixture_up(&fx);
    firc_app_set_port_remap(fx.app, NULL);
    stub_reset();
    firc_app_refresh_remap(fx.app, "br0");
    g_ifa_stub = false;
    firc_app_set_port_remap(fx.app, fx.remap);
    ASSERT_EQ(0u, g_ifa_reads);
    fixture_down(&fx);
    PASS();
}

TEST collection_reads_every_address_of_a_link_and_only_its_own(void) {
    stub_reset();
    stub_family("br0", AF_PACKET);
    stub_no_addr("br0");
    stub_v4("br0", 1);
    stub_v4("br0", 2);
    stub_v6("br0", k_v6);
    stub_v4("eth9", 3);
    char *names[] = {"br0"};
    firc_remap_addr_t *a = NULL;
    size_t n = 0;
    firc_err_t err = firc_port_remap_collect(names, 1, true, &a, &n);
    g_ifa_stub = false;
    ASSERT_EQ(FIRC_OK, err);
    ASSERT_EQ_FMT((size_t)3, n, "%zu");
    ASSERT_EQ(AF_INET, a[0].family);
    ASSERT_EQ(1, a[0].ip[3]);
    ASSERT_EQ(2, a[1].ip[3]);
    ASSERT_EQ(AF_INET6, a[2].family);
    ASSERT_EQ(16, a[2].iplen);
    ASSERT_MEM_EQ(k_v6, a[2].ip, 16);
    free(a);
    PASS();
}

TEST collection_holds_more_addresses_than_its_first_allocation(void) {
    stub_reset();
    for (uint8_t i = 1; i <= 9; i++) { stub_v4("br0", i); }
    char *names[] = {"br0"};
    firc_remap_addr_t *a = NULL;
    size_t n = 0;
    firc_err_t err = firc_port_remap_collect(names, 1, true, &a, &n);
    g_ifa_stub = false;
    ASSERT_EQ(FIRC_OK, err);
    ASSERT_EQ_FMT((size_t)9, n, "%zu");
    ASSERT_EQ(9, a[8].ip[3]);
    free(a);
    PASS();
}

TEST a_link_that_does_not_exist_is_skipped_and_named_in_the_log(void) {
    stub_reset();
    stub_family("nwg9", AF_PACKET);
    stub_family("br0", AF_PACKET);
    stub_v4("br0", 1);
    char *names[] = {"nwg9", "gone0", "br0"};
    firc_remap_addr_t *a = NULL;
    size_t n = 0;
    FILE *log = tmpfile();
    ASSERT(log != NULL);
    firc_log_set_fd(fileno(log));
    firc_err_t err = firc_port_remap_collect(names, 3, true, &a, &n);
    firc_log_set_fd(2);
    g_ifa_stub = false;
    char text[2048] = {0};
    ssize_t got = pread(fileno(log), text, sizeof text - 1, 0);
    fclose(log);
    ASSERT_EQ(FIRC_OK, err);
    ASSERT_EQ_FMT((size_t)1, n, "%zu");
    free(a);
    ASSERT(got > 0);
    ASSERT(strstr(text, "link nwg9 has no address") != NULL);
    ASSERT(strstr(text, "link gone0 has no address") != NULL);
    ASSERT(strstr(text, "link br0") == NULL);
    PASS();
}

TEST a_missing_link_is_not_logged_again_while_nothing_changes(void) {
    fixture_t fx;
    fixture_up(&fx);
    refresh_with_one_address(&fx, 1);
    stub_reset();
    stub_v4("br0", 1);
    FILE *log = tmpfile();
    ASSERT(log != NULL);
    firc_log_set_fd(fileno(log));
    free(fx.cfg.app.link[0]);
    fx.cfg.app.link[0] = strdup("gone0");
    char **list = realloc(fx.cfg.app.link, 2 * sizeof(*list));
    ASSERT(list != NULL);
    fx.cfg.app.link = list;
    list[1] = strdup("br0");
    fx.cfg.app.n_link = 2;
    firc_app_refresh_remap(fx.app, "br0");
    firc_log_set_fd(2);
    g_ifa_stub = false;
    char text[2048] = {0};
    ssize_t got = pread(fileno(log), text, sizeof text - 1, 0);
    fclose(log);
    ASSERT(got >= 0);
    ASSERT(strstr(text, "has no address") == NULL);
    fixture_down(&fx);
    PASS();
}

TEST a_link_losing_its_address_is_logged_when_it_happens(void) {
    fixture_t fx;
    fixture_up(&fx);
    refresh_with_one_address(&fx, 1);
    stub_reset();
    FILE *log = tmpfile();
    ASSERT(log != NULL);
    firc_log_set_fd(fileno(log));
    firc_app_refresh_remap(fx.app, "br0");
    firc_log_set_fd(2);
    g_ifa_stub = false;
    char text[2048] = {0};
    ssize_t got = pread(fileno(log), text, sizeof text - 1, 0);
    fclose(log);
    ASSERT(got > 0);
    ASSERT(strstr(text, "link br0 has no address") != NULL);
    fixture_down(&fx);
    PASS();
}

TEST only_links_that_do_not_exist_collect_nothing(void) {
    stub_reset();
    stub_v4("br0", 1);
    char *names[] = {"gone0"};
    firc_remap_addr_t *a = NULL;
    size_t n = 7;
    firc_err_t err = firc_port_remap_collect(names, 1, true, &a, &n);
    g_ifa_stub = false;
    ASSERT_EQ(FIRC_OK, err);
    ASSERT_EQ_FMT((size_t)0, n, "%zu");
    free(a);
    PASS();
}

TEST a_failed_read_of_the_interfaces_is_an_error(void) {
    stub_reset();
    g_ifa_fail = true;
    char *names[] = {"br0"};
    firc_remap_addr_t *a = NULL;
    size_t n = 0;
    firc_err_t err = firc_port_remap_collect(names, 1, true, &a, &n);
    g_ifa_stub = false;
    ASSERT(err != FIRC_OK);
    PASS();
}

TEST port_remap_uses_the_configured_chain_prefix(void) {
    firc_fake_ipt_t *fake = firc_fake_ipt_new(FIRC_IPT_PROTO_IPV4);
    firc_ipt_t *ipt = firc_ipt_new(firc_fake_ipt_as_xt(fake), "XX_");
    firc_netfilter_register_base_chains(ipt, NULL);

    firc_port_remap_t *remap = firc_port_remap_new("XX_", 53, 3553, NULL, 0, ipt, NULL);
    ASSERT(remap != NULL);
    ASSERT_EQ(FIRC_OK, firc_port_remap_enable(remap));
    ASSERT(firc_fake_ipt_chain_exists(fake, "nat", "XX_DNSOR"));
    static const char *const jump[] = {"-j", "XX_DNSOR"};
    ASSERT(chain_has_rule(fake, "nat", "PREROUTING", jump, 2));

    ASSERT_EQ(FIRC_OK, firc_port_remap_disable(remap));
    firc_port_remap_free(remap);
    firc_ipt_free(ipt);
    PASS();
}

/* Catches: an incremental pass with nothing new reading nat, or a full pass not reading it. */
TEST a_full_pass_reads_every_table_again(void) {
    fixture_t fx;
    fixture_up(&fx);
    ASSERT_EQ(FIRC_OK, firc_app_rebuild_netfilter_kind(fx.app, NULL, true));
    size_t reads = firc_fake_xt_reads(firc_fake_ipt_xt(fx.fake));
    ASSERT_EQ(FIRC_OK, firc_app_rebuild_netfilter_kind(fx.app, NULL, false));
    ASSERT_EQ_FMTm("an incremental pass with nothing new reads nothing", reads,
                   firc_fake_xt_reads(firc_fake_ipt_xt(fx.fake)), "%zu");
    ASSERT_EQ(FIRC_OK, firc_app_rebuild_netfilter_kind(fx.app, NULL, true));
    ASSERT_GT(firc_fake_xt_reads(firc_fake_ipt_xt(fx.fake)), reads);
    fixture_down(&fx);
    PASS();
}

/* Catches: an incremental pass trusting its last write of a nat the firmware rewrote unheard, or a full pass then writing the jump twice. */
TEST a_pass_after_the_firmware_rewrote_nat_writes_it_back(void) {
    fixture_t fx;
    fixture_up(&fx);
    ASSERT_EQ(FIRC_OK, firc_app_rebuild_netfilter_kind(fx.app, NULL, true));
    ASSERT(chain_has_rule(fx.fake, "nat", "PREROUTING", k_remap_jump, 2));

    static const char *pre[] = {"-i", "eth0", "-j", "ACCEPT"};
    const char *const *rules[1] = {pre};
    size_t lens[1] = {4};
    ASSERT_EQ(FIRC_OK, firc_fake_ipt_set_initial_rules(fx.fake, "nat", "PREROUTING", rules, lens, 1));
    ASSERT_FALSE(chain_has_rule(fx.fake, "nat", "PREROUTING", k_remap_jump, 2));

    ASSERT_EQ(FIRC_OK, firc_app_rebuild_netfilter_kind(fx.app, NULL, false));
    ASSERT(chain_has_rule(fx.fake, "nat", "PREROUTING", k_remap_jump, 2));

    ASSERT_EQ(FIRC_OK, firc_app_rebuild_netfilter_kind(fx.app, NULL, true));
    ASSERT_EQ_FMT((size_t)1, count_rule(fx.fake, "nat", "PREROUTING", k_remap_jump, 2), "%zu");
    ASSERT(firc_fake_ipt_chain_exists(fx.fake, "nat", "FIRC_DNSOR"));
    fixture_down(&fx);
    PASS();
}

/* Catches: a full pass skipping filter as last written although the firmware's rewrite took the barrier's jump away. */
TEST a_full_pass_after_the_firmware_rewrote_filter_puts_the_barrier_back(void) {
    firc_fakeip_cfg_t c = {0};
    c.v4.base.len = 4;
    c.v4.base.b[0] = 198;
    c.v4.base.b[1] = 18;
    c.v4.pool_cidr = 15;
    c.v4.chunk_cidr = 24;
    c.v6.base.len = 16;
    c.v6.base.b[0] = 0xfd;
    c.v6.base.b[1] = 0x37;
    c.v6.base.b[2] = 0x9a;
    c.v6.pool_cidr = 48;
    c.v6.chunk_cidr = 64;
    c.max_names = 64;
    c.idle_secs = 86400;
    c.clamp_secs = 300;
    firc_fakeip_t *pool = NULL;
    ASSERT_EQ(FIRC_OK, firc_fakeip_new(&c, &pool));
    firc_config_t cfg;
    firc_config_init_defaults(&cfg);
    firc_fake_ipt_t *fake = firc_fake_ipt_new(FIRC_IPT_PROTO_IPV4);
    seed_foreign_rules(fake);
    firc_ipt_t *ipt = firc_ipt_new(firc_fake_ipt_as_xt(fake), "FIRC_");
    firc_netfilter_register_base_chains(ipt, NULL);
    firc_app_deps_t deps = {.cfg = &cfg, .ipt4 = ipt, .pool = pool};
    firc_app_t *app = firc_app_create(&deps);

    ASSERT_EQ(FIRC_OK, firc_app_rebuild_netfilter_kind(app, NULL, true));
    ASSERT_EQ_FMT((size_t)1, forward_jumps(fake, "FIRC_POOLREJECT"), "%zu");
    static const char *foreign[] = {"-i", "eth0", "-j", "ACCEPT"};
    const char *const *fwd[1] = {foreign};
    size_t fwd_lens[1] = {4};
    firc_fake_ipt_set_initial_rules(fake, "filter", "FORWARD", fwd, fwd_lens, 1);
    ASSERT_EQ_FMT((size_t)0, forward_jumps(fake, "FIRC_POOLREJECT"), "%zu");

    ASSERT_EQ(FIRC_OK, firc_app_rebuild_netfilter_kind(app, NULL, true));
    ASSERT_EQ_FMT((size_t)1, forward_jumps(fake, "FIRC_POOLREJECT"), "%zu");

    firc_app_destroy(app);
    firc_ipt_free(ipt);
    firc_config_clear(&cfg);
    firc_fakeip_free(pool);
    PASS();
}

static void seed_stale_mark(firc_fake_ipt_t *f) {
    static const char *mark[] = {"-d", "198.18.0.0/24", "-j", "MARK", "--set-xmark", "0x10000/0xff0000"};
    const char *const *rules[1] = {mark};
    size_t lens[1] = {6};
    firc_fake_ipt_set_initial_rules(f, "mangle", "FIRC_gone", rules, lens, 1);
    static const char *jump[] = {"-j", "FIRC_gone"};
    static const char *foreign[] = {"-i", "eth0", "-j", "MARK", "--set-xmark", "0x7/0xffffffff"};
    const char *const *pre[2] = {foreign, jump};
    size_t pre_lens[2] = {6, 2};
    firc_fake_ipt_set_initial_rules(f, "mangle", "PREROUTING", pre, pre_lens, 2);
}

static const char *const k_gone_jump[] = {"-j", "FIRC_gone"};

/* Catches: a refused nat sweep after the marks went, so a fake address is rewritten and leaves unmarked. */
TEST a_refused_nat_sweep_leaves_the_marks(void) {
    firc_fake_ipt_t *fake = firc_fake_ipt_new(FIRC_IPT_PROTO_IPV4);
    seed_foreign_rules(fake);
    seed_stale_mark(fake);
    seed_stale_chain(fake);
    firc_ipt_t *ipt = firc_ipt_new(firc_fake_ipt_as_xt(fake), "FIRC_");
    firc_netfilter_register_base_chains(ipt, NULL);
    firc_fake_xt_fail_next_replace(firc_fake_ipt_xt(fake), EINVAL);

    ASSERT(firc_netfilter_clean(ipt, NULL, NULL) != FIRC_OK);
    ASSERTm("the nat chain is still there", firc_fake_ipt_chain_exists(fake, "nat", "FIRC_old"));
    ASSERTm("so the mark stayed", firc_fake_ipt_chain_exists(fake, "mangle", "FIRC_gone"));
    ASSERTm("and the jump into it", chain_has_rule(fake, "mangle", "PREROUTING", k_gone_jump, 2));
    firc_ipt_free(ipt);
    PASS();
}

/* Catches: the start's clean giving up on one lost race, so fircd exits with a killed instance's rules in place. */
TEST the_start_clean_retries_a_lost_race(void) {
    firc_fake_ipt_t *fake = firc_fake_ipt_new(FIRC_IPT_PROTO_IPV4);
    seed_foreign_rules(fake);
    seed_stale_mark(fake);
    seed_stale_chain(fake);
    firc_ipt_t *ipt = firc_ipt_new(firc_fake_ipt_as_xt(fake), "FIRC_");
    firc_netfilter_register_base_chains(ipt, NULL);
    firc_fake_xt_fail_next_replace(firc_fake_ipt_xt(fake), EAGAIN);

    ASSERT_EQ(FIRC_OK, firc_netfilter_clean_retrying(ipt, NULL, NULL));
    ASSERT_FALSE(firc_fake_ipt_chain_exists(fake, "nat", "FIRC_old"));
    ASSERT_FALSE(firc_fake_ipt_chain_exists(fake, "mangle", "FIRC_gone"));
    ASSERT_FALSE(chain_has_rule(fake, "mangle", "PREROUTING", k_gone_jump, 2));
    firc_ipt_free(ipt);
    PASS();
}

/* Catches: a refusal retried as if it were a lost race. */
TEST the_start_clean_does_not_retry_a_refusal(void) {
    firc_fake_ipt_t *fake = firc_fake_ipt_new(FIRC_IPT_PROTO_IPV4);
    seed_foreign_rules(fake);
    seed_stale_chain(fake);
    firc_ipt_t *ipt = firc_ipt_new(firc_fake_ipt_as_xt(fake), "FIRC_");
    firc_netfilter_register_base_chains(ipt, NULL);
    firc_fake_xt_fail_next_replace(firc_fake_ipt_xt(fake), EINVAL);

    ASSERT(firc_netfilter_clean_retrying(ipt, NULL, NULL) != FIRC_OK);
    ASSERTm("one refused write, no second", firc_fake_ipt_chain_exists(fake, "nat", "FIRC_old"));
    firc_ipt_free(ipt);
    PASS();
}

typedef struct {
    firc_config_t cfg;
    firc_fakeip_t *pool;
    firc_fake_ipt_t *fake;
    firc_ipt_t *ipt;
    fake_rtnl_t *kernel;
    firc_rtnl_t *rtnl;
    firc_app_t *app;
    firc_port_remap_t *remap;
    fake_setnl_t *setk;
    firc_setnl_t *sets;
    uint16_t ports[FIRC_KTCP_DEVICES];
    fake_ct_t *ctk;
    firc_ct_t *ct;
    firc_fake_ipt_t *fake6;
    firc_ipt_t *ipt6;
    setnl_xt_bridge_t bridge;
    firc_dns_pipeline_t *pipeline;
} tun_rig_t;

static bool g_rig_v6, g_rig_pipeline, g_rig_raw;

static void with_raw(firc_fake_ipt_t *f, firc_xt_t *xt) {
    firc_fake_xt_add_raw(firc_fake_ipt_xt(f));
    firc_xt_probe_seal(xt);
}

static bool tun_rig_build(tun_rig_t *r, bool target, const char *lack, uint8_t rev, firc_loop_t *loop) {
    memset(r, 0, sizeof(*r));
    r->pool = new_pool();
    if (r->pool == NULL) { return false; }
    firc_config_init_defaults(&r->cfg);
    r->fake = firc_fake_ipt_new(FIRC_IPT_PROTO_IPV4);
    seed_foreign_rules(r->fake);
    if (lack != NULL) { firc_fake_xt_lack(firc_fake_ipt_xt(r->fake), target, lack, rev); }
    firc_xt_t *xt = firc_fake_ipt_as_xt(r->fake);
    (void)firc_xt_probe(xt);
    if (g_rig_raw) { with_raw(r->fake, xt); }
    r->ipt = firc_ipt_new(xt, "FIRC_");
    if (g_rig_v6) {
        r->fake6 = firc_fake_ipt_new(FIRC_IPT_PROTO_IPV6);
        seed_foreign_rules(r->fake6);
        firc_xt_t *xt6 = firc_fake_ipt_as_xt(r->fake6);
        if (g_rig_raw) { with_raw(r->fake6, xt6); }
        r->ipt6 = firc_ipt_new(xt6, "FIRC_");
    }
    firc_netfilter_register_base_chains(r->ipt, r->ipt6);
    r->kernel = fake_rtnl_start(&r->rtnl);
    if (r->kernel == NULL) { return false; }
    fake_rtnl_set_link_flags(r->kernel, 0x1 | 0x10);
    r->setk = fake_setnl_start(&r->sets);
    r->ctk = fake_ct_start(&r->ct);
    if (r->setk == NULL || r->ctk == NULL) { return false; }
    if (g_rig_pipeline) { r->pipeline = firc_dns_pipeline_create(); }
    firc_app_deps_t deps = {.cfg = &r->cfg, .ipt4 = r->ipt, .ipt6 = r->ipt6, .pipeline = r->pipeline, .rtnl = r->rtnl, .sets = r->sets,
                            .pool = r->pool, .ct = r->ct, .loop = loop};
    r->app = firc_app_create(&deps);
    r->remap = firc_port_remap_new(r->cfg.app.netfilter.iptables.chain_prefix, 53, 3553, NULL, 0, r->ipt, NULL);
    if (r->app == NULL || firc_port_remap_enable(r->remap) != FIRC_OK) { return false; }
    firc_app_set_port_remap(r->app, r->remap);
    firc_app_set_running(r->app, true);
    return true;
}

static bool tun_rig_up_lacking(tun_rig_t *r, bool target, const char *lack, uint8_t rev) {
    return tun_rig_build(r, target, lack, rev, NULL);
}

static bool tun_rig_up(tun_rig_t *r) { return tun_rig_build(r, false, NULL, 0, NULL); }

static void tun_rig_down(tun_rig_t *r) {
    firc_app_destroy(r->app);
    firc_setnl_free(r->sets);
    fake_setnl_stop(r->setk);
    firc_ct_close(r->ct);
    fake_ct_stop(r->ctk);
    firc_port_remap_free(r->remap);
    firc_rtnl_close(r->rtnl);
    fake_rtnl_stop(r->kernel);
    firc_ipt_free(r->ipt);
    firc_ipt_free(r->ipt6);
    firc_dns_pipeline_destroy(r->pipeline);
    firc_fakeip_free(r->pool);
    firc_config_clear(&r->cfg);
}

static firc_id_t tag_id(uint8_t tag) { return (firc_id_t){{tag, tag, tag, tag}}; }

static firc_rule_t *a_rule(const char *type, const char *text) {
    firc_rule_t *rule = firc_rule_new();
    rule->id = (firc_id_t){{0xee, 0, 0, 0}};
    rule->id.b[1] = (uint8_t)strlen(text);
    rule->id.b[2] = (uint8_t)text[0];
    rule->id.b[3] = (uint8_t)type[0];
    rule->type = strdup(type);
    rule->rule = strdup(text);
    rule->enable = true;
    return rule;
}

static bool add_tun_group(tun_rig_t *r, uint8_t tag, const char *iface, const char *name, const char *subnet,
                          firc_ip_t *fake) {
    firc_group_t *g = firc_group_new();
    g->id = tag_id(tag);
    g->name = strdup("g");
    g->iface = strdup(iface);
    g->enable = true;
    firc_group_add_rule(g, a_rule(FIRC_RULE_DOMAIN, name));
    if (subnet != NULL) { firc_group_add_rule(g, a_rule(FIRC_RULE_SUBNET, subnet)); }
    if (firc_app_add_group(r->app, g) != FIRC_OK) { return false; }
    char gid[FIRC_ID_STR_LEN];
    firc_id_format(tag_id(tag), gid);
    const firc_ip_t real = {{93, 184, 216, tag}, 4};
    return firc_fakeip_get(r->pool, name, gid, (int64_t)time(NULL), fake, NULL) == FIRC_OK &&
           firc_fakeip_set_reals(r->pool, name, gid, TNOW, &real, 1, NULL) == FIRC_OK &&
           firc_app_refresh_pool_snapshot(r->app) == FIRC_OK;
}

static void set_port(tun_rig_t *r, int dev, uint16_t port) {
    r->ports[dev] = port;
    char names[FIRC_KTCP_DEVICES][FIRC_KTCP_NAME_CAP];
    for (int d = 0; d < FIRC_KTCP_DEVICES; d++) { snprintf(names[d], sizeof names[d], "tunvless%d", d); }
    static const bool none[FIRC_KTCP_DEVICES] = {false};
    firc_app_set_tunnels(r->app, r->ports, (const char(*)[FIRC_KTCP_NAME_CAP])names, none, none);
}

static size_t redirects_of(tun_rig_t *r, uint8_t tag, uint16_t port) {
    uint32_t field = firc_ruleset_mark_field(firc_app_find_group_by_id(r->app, tag_id(tag)));
    if (field == 0) { return 0; }
    char mark[32], to[8];
    snprintf(mark, sizeof(mark), "0x%x/0x40ff0000", 0x40000000u | field);
    snprintf(to, sizeof(to), "%u", (unsigned)port);
    const char *want[] = {"-p", "tcp", "-m", "mark", "--mark", mark, "-j", "REDIRECT", "--to-ports", to};
    return count_rule(r->fake, "nat", "FIRC_REDIR", want, 10);
}

static const char *const k_redir_jump[] = {"-p", "tcp", "-m", "mark", "--mark", "0x40000000/0x40000000", "-m",
                                           "addrtype", "!", "--dst-type", "LOCAL", "-j", "FIRC_REDIR"};

static size_t redir_jumps(tun_rig_t *r) { return count_rule(r->fake, "nat", "PREROUTING", k_redir_jump, 13); }

static bool dnat_of(tun_rig_t *r, const firc_ip_t *fake) {
    char want[32];
    snprintf(want, sizeof(want), "-d %u.%u.%u.%u/32", fake->b[0], fake->b[1], fake->b[2], fake->b[3]);
    firc_ipt_rule_t *const *rules = NULL;
    size_t n = 0;
    bool found = false;
    if (!firc_fake_ipt_get_rules(r->fake, "nat", "FIRC_DNAT", &rules, &n)) { return false; }
    for (size_t i = 0; i < n && !found; i++) {
        char *text = firc_ipt_rule_string(rules[i]);
        found = text != NULL && strstr(text, want) != NULL;
        free(text);
    }
    return found;
}

static size_t said_since(uint64_t since, const char *needle) {
    static firc_event_t ev[256];
    uint64_t next = 0, dropped = 0;
    size_t n = firc_event_read(since, ev, sizeof(ev) / sizeof(ev[0]), &next, &dropped), c = 0;
    for (size_t i = 0; i < n; i++) {
        if (ev[i].kind == FIRC_EVENT_LOG && strstr(ev[i].u.log.text, needle) != NULL) { c++; }
    }
    return c;
}

static uint64_t said_mark(void) {
    static firc_event_t ev[256];
    uint64_t next = 0, dropped = 0;
    size_t n = firc_event_read(0, ev, sizeof(ev) / sizeof(ev[0]), &next, &dropped);
    return n > 0 ? ev[n - 1].seq : 0;
}

static size_t index_of_jump(tun_rig_t *r, const char *target) {
    firc_ipt_rule_t *const *rules = NULL;
    size_t n = 0;
    if (!firc_fake_ipt_get_rules(r->fake, "nat", "PREROUTING", &rules, &n)) { return SIZE_MAX; }
    for (size_t i = 0; i < n; i++) {
        if (rules[i]->n_parts >= 2 && strcmp(rules[i]->parts[rules[i]->n_parts - 1], target) == 0) { return i; }
    }
    return SIZE_MAX;
}

/* Catches: a tunnel group with a reported port left without its REDIRECT, or one sent to another port or mark. */
TEST a_tunnel_group_with_a_port_gets_its_redirect(void) {
    tun_rig_t r;
    firc_ip_t f1 = {{0}, 0}, f2 = {{0}, 0}, f3 = {{0}, 0};
    ASSERT(tun_rig_up(&r));
    ASSERT(add_tun_group(&r, 1, "tunvless3", "a.example", NULL, &f1));
    ASSERT(add_tun_group(&r, 2, "tunvless4", "b.example", NULL, &f2));
    ASSERT(add_tun_group(&r, 3, "lo", "c.example", NULL, &f3));
    set_port(&r, 3, 3603);
    ASSERT_EQ(FIRC_OK, firc_app_rebuild_netfilter(r.app, NULL));
    ASSERT_EQ_FMT((size_t)3, rule_count(r.fake, "nat", "FIRC_REDIR"), "%zu");
    ASSERT_EQ_FMT((size_t)1, redirects_of(&r, 1, 3603), "%zu");
    ASSERT_EQ_FMT((size_t)1, redir_jumps(&r), "%zu");
    ASSERT(dnat_of(&r, &f1) && dnat_of(&r, &f2) && dnat_of(&r, &f3));
    tun_rig_down(&r);
    PASS();
}

static size_t g_pushes, g_pushed_pairs;

static void count_push(const firc_ktcp_image_t *prev, const firc_ktcp_image_t *next, void *ud) {
    (void)prev;
    (void)ud;
    g_pushes++;
    g_pushed_pairs = next->n;
}

static void sink_on(tun_rig_t *r) {
    static const firc_app_ktcp_sink_t sink = {.pushed = count_push};
    g_pushes = g_pushed_pairs = 0;
    firc_app_set_ktcp_sink(r->app, &sink);
}

TEST a_pass_over_the_same_pool_and_groups_walks_no_addresses(void) {
    tun_rig_t r;
    firc_ip_t f1 = {{0}, 0}, f2 = {{0}, 0};
    ASSERT(tun_rig_up(&r));
    sink_on(&r);
    ASSERT(add_tun_group(&r, 1, "tunvless3", "a.example", NULL, &f1));
    set_port(&r, 3, 3603);
    ASSERT_EQ(FIRC_OK, firc_app_rebuild_netfilter(r.app, NULL));
    ASSERT_EQ_FMT((size_t)1, g_pushed_pairs, "%zu");
    size_t walks = firc_dnat_walks_for_test(), pushes = g_pushes;
    ASSERT_EQ(FIRC_OK, firc_app_rebuild_netfilter_kind(r.app, NULL, false));
    ASSERT_EQ(FIRC_OK, firc_app_rebuild_netfilter(r.app, NULL));
    ASSERT_EQ_FMT(walks, firc_dnat_walks_for_test(), "%zu");
    ASSERT_EQ_FMT(pushes, g_pushes, "%zu");
    ASSERT(dnat_of(&r, &f1));
    ASSERT_EQ_FMT((size_t)1, firc_app_ktcp_image(r.app)->n, "%zu");

    ASSERT(add_tun_group(&r, 2, "tunvless3", "b.example", NULL, &f2));
    ASSERT_EQ(FIRC_OK, firc_app_rebuild_netfilter_kind(r.app, NULL, false));
    ASSERT(dnat_of(&r, &f1) && dnat_of(&r, &f2));
    ASSERT_EQ_FMT((size_t)2, g_pushed_pairs, "%zu");
    tun_rig_down(&r);
    PASS();
}

TEST a_moved_address_of_the_same_group_is_written_and_pushed(void) {
    tun_rig_t r;
    firc_ip_t f1 = {{0}, 0};
    ASSERT(tun_rig_up(&r));
    sink_on(&r);
    ASSERT(add_tun_group(&r, 1, "tunvless3", "a.example", NULL, &f1));
    set_port(&r, 3, 3603);
    ASSERT_EQ(FIRC_OK, firc_app_rebuild_netfilter(r.app, NULL));
    char gid[FIRC_ID_STR_LEN];
    firc_id_format(tag_id(1), gid);
    const firc_ip_t moved = {{93, 184, 216, 77}, 4};
    ASSERT_EQ(FIRC_OK, firc_fakeip_set_real(r.pool, "a.example", gid, &moved));
    ASSERT_EQ(FIRC_OK, firc_app_refresh_pool_snapshot(r.app));
    size_t pushes = g_pushes;
    ASSERT_EQ(FIRC_OK, firc_app_rebuild_netfilter_kind(r.app, NULL, false));
    static const char *want[] = {"-d", "198.18.0.1/32", "-m", "mark", "--mark", "0x40000000/0x40000000",
                                 "-j", "DNAT", "--to-destination", "93.184.216.77"};
    ASSERT_EQ_FMT((size_t)1, count_rule(r.fake, "nat", "FIRC_DNAT", want, 10), "%zu");
    ASSERT_EQ_FMT(pushes + 1, g_pushes, "%zu");
    ASSERT_EQ(77, firc_app_ktcp_image(r.app)->v[0].real[3]);
    tun_rig_down(&r);
    PASS();
}

TEST a_group_leaving_over_the_same_pool_takes_its_addresses_along(void) {
    tun_rig_t r;
    firc_ip_t f1 = {{0}, 0}, f2 = {{0}, 0};
    ASSERT(tun_rig_up(&r));
    sink_on(&r);
    ASSERT(add_tun_group(&r, 1, "tunvless3", "a.example", NULL, &f1));
    ASSERT(add_tun_group(&r, 2, "tunvless3", "b.example", NULL, &f2));
    set_port(&r, 3, 3603);
    ASSERT_EQ(FIRC_OK, firc_app_rebuild_netfilter(r.app, NULL));
    ASSERT(dnat_of(&r, &f1) && dnat_of(&r, &f2));
    firc_ruleset_set_pass(firc_app_find_group_by_id(r.app, tag_id(2)), FIRC_RULESET_PASS_LEFT_OUT);
    ASSERT_EQ(FIRC_OK, firc_app_rebuild_netfilter_kind(r.app, NULL, false));
    ASSERT(dnat_of(&r, &f1));
    ASSERT_FALSE(dnat_of(&r, &f2));
    ASSERT_EQ_FMT((size_t)1, g_pushed_pairs, "%zu");
    tun_rig_down(&r);
    PASS();
}

TEST a_tunnel_device_change_over_the_same_pool_moves_its_pairs(void) {
    tun_rig_t r;
    firc_ip_t f1 = {{0}, 0};
    ASSERT(tun_rig_up(&r));
    sink_on(&r);
    ASSERT(add_tun_group(&r, 1, "tunvless3", "a.example", NULL, &f1));
    set_port(&r, 3, 3603);
    ASSERT_EQ(FIRC_OK, firc_app_rebuild_netfilter(r.app, NULL));
    ASSERT_EQ_FMT((size_t)1, g_pushed_pairs, "%zu");
    set_port(&r, 3, 0);
    ASSERT_EQ(FIRC_OK, firc_app_rebuild_netfilter_kind(r.app, NULL, false));
    ASSERT_EQ_FMT((size_t)0, g_pushed_pairs, "%zu");
    set_port(&r, 3, 3603);
    ASSERT_EQ(FIRC_OK, firc_app_rebuild_netfilter_kind(r.app, NULL, false));
    ASSERT_EQ_FMT((size_t)1, g_pushed_pairs, "%zu");
    tun_rig_down(&r);
    PASS();
}

TEST a_refused_pass_walks_the_addresses_again(void) {
    tun_rig_t r;
    firc_ip_t f1 = {{0}, 0}, f2 = {{0}, 0};
    ASSERT(tun_rig_up(&r));
    ASSERT(add_tun_group(&r, 1, "tunvless3", "a.example", NULL, &f1));
    ASSERT_EQ(FIRC_OK, firc_app_rebuild_netfilter(r.app, NULL));
    ASSERT(add_tun_group(&r, 2, "tunvless3", "b.example", NULL, &f2));
    firc_cancel_t *cancel = firc_cancel_new();
    firc_cancel_raise(cancel);
    ASSERT_EQ(FIRC_ERR_CANCELED, firc_app_rebuild_netfilter_kind(r.app, cancel, false));
    firc_cancel_free(cancel);
    ASSERT_FALSE(dnat_of(&r, &f2));
    ASSERT_EQ(FIRC_OK, firc_app_rebuild_netfilter_kind(r.app, NULL, false));
    ASSERT(dnat_of(&r, &f1) && dnat_of(&r, &f2));
    tun_rig_down(&r);
    PASS();
}

/* Catches: TCP blackholed while the port is unknown: a REDIRECT staged with no port, or the DNAT dropped. */
TEST no_port_no_redirect_and_dnat_stays(void) {
    tun_rig_t r;
    firc_ip_t f1 = {{0}, 0};
    ASSERT(tun_rig_up(&r));
    ASSERT(add_tun_group(&r, 1, "tunvless3", "a.example", NULL, &f1));
    set_port(&r, 4, 3604);
    ASSERT_EQ(FIRC_OK, firc_app_rebuild_netfilter(r.app, NULL));
    ASSERT_FALSE(firc_fake_ipt_chain_exists(r.fake, "nat", "FIRC_REDIR"));
    ASSERT_EQ_FMT((size_t)0, redir_jumps(&r), "%zu");
    ASSERT(dnat_of(&r, &f1));
    set_port(&r, 3, 3603);
    ASSERT_EQ(FIRC_OK, firc_app_rebuild_netfilter_kind(r.app, NULL, false));
    ASSERT_EQ_FMT((size_t)1, redirects_of(&r, 1, 3603), "%zu");
    set_port(&r, 3, 0);
    ASSERT_EQ(FIRC_OK, firc_app_rebuild_netfilter_kind(r.app, NULL, false));
    ASSERT_FALSE(firc_fake_ipt_chain_exists(r.fake, "nat", "FIRC_REDIR"));
    ASSERT(dnat_of(&r, &f1));
    tun_rig_down(&r);
    PASS();
}

/* Catches: REDIR staged for a group the kernel refused, or the image of a refused try kept. */
TEST a_left_out_group_gets_no_redirect(void) {
    tun_rig_t r;
    firc_ip_t f1 = {{0}, 0}, f2 = {{0}, 0};
    ASSERT(tun_rig_up(&r));
    ASSERT(add_tun_group(&r, 1, "tunvless3", "a.example", NULL, &f1));
    ASSERT(add_tun_group(&r, 2, "tunvless4", "b.example", "10.66.0.0/16", &f2));
    set_port(&r, 3, 3603);
    set_port(&r, 4, 3604);
    firc_fake_ipt_refuse_rules_containing(r.fake, "10.66.0.0/16");
    ASSERT_EQ(FIRC_ERR_IO, firc_app_rebuild_netfilter_kind(r.app, NULL, false));
    ASSERT_EQ(FIRC_OK, firc_app_rebuild_netfilter_kind(r.app, NULL, false));
    ASSERT_EQ_FMT((size_t)3, rule_count(r.fake, "nat", "FIRC_REDIR"), "%zu");
    ASSERT_EQ_FMT((size_t)1, redirects_of(&r, 1, 3603), "%zu");
    const firc_ktcp_image_t *im = firc_app_ktcp_image(r.app);
    ASSERT_EQ_FMT((size_t)1, im->n, "%zu");
    ASSERT_EQ(3, im->v[0].dev);
    ASSERT_MEM_EQ(f1.b, im->v[0].fake, 4);
    tun_rig_down(&r);
    PASS();
}

/* Catches: a kernel refusing the REDIRECT rules failing every pass for every group, or the error said every pass. */
TEST a_refused_redirect_keeps_nat_written(void) {
    firc_event_reset_for_test();
    tun_rig_t r;
    firc_ip_t f1 = {{0}, 0}, f2 = {{0}, 0};
    ASSERT(tun_rig_up(&r));
    ASSERT(add_tun_group(&r, 1, "tunvless3", "a.example", NULL, &f1));
    ASSERT(add_tun_group(&r, 2, "tunvless4", "b.example", NULL, &f2));
    set_port(&r, 3, 3603);
    set_port(&r, 4, 3604);
    firc_fake_ipt_refuse_rules_containing(r.fake, "-j REDIRECT");
    uint64_t mark = said_mark();
    ASSERT_EQ(FIRC_OK, firc_app_rebuild_netfilter(r.app, NULL));
    ASSERT_EQ(FIRC_OK, firc_app_rebuild_netfilter_kind(r.app, NULL, false));
    ASSERT(dnat_of(&r, &f1) && dnat_of(&r, &f2));
    ASSERT(firc_fake_ipt_chain_exists(r.fake, "nat", "FIRC_DNSOR"));
    ASSERT_FALSE(firc_fake_ipt_chain_exists(r.fake, "nat", "FIRC_REDIR"));
    ASSERT_EQ_FMT((size_t)0, redir_jumps(&r), "%zu");
    ASSERT_EQ_FMT((size_t)0, firc_app_ktcp_image(r.app)->n, "%zu");
    ASSERT_EQ_FMT((size_t)1, said_since(mark, "the kernel refused the kernel TCP redirect; TCP stays on the TUN"), "%zu");
    tun_rig_down(&r);
    PASS();
}

static enum greatest_test_res missing_extension_keeps_nat(bool target, const char *name, uint8_t rev) {
    firc_event_reset_for_test();
    tun_rig_t r;
    firc_ip_t f1 = {{0}, 0};
    ASSERT(tun_rig_up_lacking(&r, target, name, rev));
    ASSERT(add_tun_group(&r, 1, "tunvless3", "a.example", NULL, &f1));
    set_port(&r, 3, 3603);
    uint64_t mark = said_mark();
    ASSERT_EQ(FIRC_OK, firc_app_rebuild_netfilter(r.app, NULL));
    ASSERT_EQ(FIRC_OK, firc_app_rebuild_netfilter(r.app, NULL));
    ASSERT(dnat_of(&r, &f1));
    ASSERT(firc_fake_ipt_chain_exists(r.fake, "nat", "FIRC_DNSOR"));
    ASSERT_FALSE(firc_fake_ipt_chain_exists(r.fake, "nat", "FIRC_REDIR"));
    ASSERT_EQ_FMT((size_t)0, redir_jumps(&r), "%zu");
    ASSERT_EQ_FMT((size_t)1,
                  said_since(mark, "kernel TCP needs the REDIRECT target and the addrtype match; TCP stays on the TUN"),
                  "%zu");
    ASSERT_EQ_FMT((size_t)0, firc_app_ktcp_image(r.app)->n, "%zu");
    tun_rig_down(&r);
    PASS();
}

/* Catches: nat failing every pass on a kernel without the REDIRECT target, or the error said every pass. */
TEST a_missing_redirect_target_keeps_nat_written(void) { return missing_extension_keeps_nat(true, "REDIRECT", 0); }

/* Catches: nat failing every pass on a kernel without the addrtype match. */
TEST a_missing_addrtype_match_keeps_nat_written(void) { return missing_extension_keeps_nat(false, "addrtype", 1); }

static bool seed(tun_rig_t *r, const char *chain, const char *const *words[], const size_t *lens, size_t n) {
    return firc_fake_ipt_set_initial_rules(r->fake, "filter", chain, words, lens, n) == FIRC_OK;
}

static const char *const w_drop[] = {"-d", "203.0.113.9/32", "-j", "DROP"};
static const char *const w_accept_s[] = {"-s", "192.168.1.5/32", "-j", "ACCEPT"};
static const char *const w_accept_d[] = {"-d", "192.168.1.0/24", "-j", "ACCEPT"};
static const char *const w_reject[] = {"-j", "REJECT", "--reject-with", "icmp-host-unreachable"};
static const char *const w_j_bridge[] = {"-i", "br0", "-j", "@Bridge0"};
static const char *const w_j_pppoe[] = {"-i", "ppp0", "-j", "@PPPoE0"};
static const char *const w_j_guest[] = {"-i", "br1", "-j", "@Guest"};
static const char *const w_j_noif[] = {"-j", "@PPPoE0"};
static const char *const w_j_noif_ok[] = {"-j", "@Bridge0"};

static bool seed_lists(tun_rig_t *r, bool pppoe_denies) {
    const char *const *bridge[] = {w_accept_s, w_accept_d};
    const size_t bl[] = {4, 4};
    const char *const *pppoe[] = {pppoe_denies ? w_drop : w_accept_d};
    const size_t pl[] = {4};
    const char *const *guest[] = {w_reject};
    const size_t gl[] = {4};
    const char *const *acl[] = {w_j_bridge, w_j_pppoe, w_j_guest, w_j_noif_ok};
    const size_t al[] = {4, 4, 4, 2};
    return seed(r, "@Bridge0", bridge, bl, 2) && seed(r, "@PPPoE0", pppoe, pl, 1) && seed(r, "@Guest", guest, gl, 1) &&
           seed(r, "_NDM_ACL_IN", acl, al, 4);
}

static size_t returns_for(tun_rig_t *r, const char *iface) {
    const char *want[] = {"-i", iface, "-j", "RETURN"};
    return count_rule(r->fake, "nat", "FIRC_REDIR", want, 4);
}

TEST denying_segments_keep_the_tun_path(void) {
    tun_rig_t r;
    firc_ip_t f1 = {{0}, 0};
    ASSERT(tun_rig_up(&r));
    ASSERT(add_tun_group(&r, 1, "tunvless3", "a.example", NULL, &f1));
    set_port(&r, 3, 3603);
    ASSERT(seed_lists(&r, true));
    ASSERT_EQ(FIRC_OK, firc_app_rebuild_netfilter(r.app, NULL));
    ASSERT_EQ_FMT((size_t)1, returns_for(&r, "ppp0"), "%zu");
    ASSERT_EQ_FMT((size_t)1, returns_for(&r, "br1"), "%zu");
    ASSERT_EQ_FMT((size_t)0, returns_for(&r, "br0"), "%zu");
    ASSERT_EQ_FMT((size_t)1, redirects_of(&r, 1, 3603), "%zu");
    firc_ipt_rule_t *const *rules = NULL;
    size_t n = 0;
    ASSERT(firc_fake_ipt_get_rules(r.fake, "nat", "FIRC_REDIR", &rules, &n));
    ASSERT_EQ_FMT((size_t)5, n, "%zu");
    ASSERT_STR_EQ("RETURN", rules[0]->parts[3]);
    ASSERT_STR_EQ("RETURN", rules[1]->parts[3]);
    ASSERT_STR_EQ("xfrms1", rules[2]->parts[1]);
    ASSERT_STR_EQ("xfrms2", rules[3]->parts[1]);
    ASSERT_STR_EQ("REDIRECT", rules[4]->parts[7]);
    const firc_xt_acl_t *sk = firc_app_ktcp_skipped(r.app, false);
    ASSERT_EQ_FMT((size_t)2, sk->n, "%zu");
    ASSERT_STR_EQ("ppp0", sk->iface[0]);
    ASSERT_STR_EQ("br1", sk->iface[1]);
    ASSERT_EQ(FIRC_OK, firc_app_rebuild_netfilter(r.app, NULL));
    sk = firc_app_ktcp_skipped(r.app, false);
    ASSERT_EQ_FMT((size_t)2, sk->n, "%zu");
    ASSERT_STR_EQ("ppp0", sk->iface[0]);
    ASSERT_STR_EQ("br1", sk->iface[1]);
    ASSERT_FALSE(sk->all);
    tun_rig_down(&r);
    PASS();
}

TEST the_skip_list_reaches_the_loop_with_the_report(void) {
    firc_loop_t *loop = NULL;
    ASSERT_EQ(FIRC_OK, firc_loop_create(&loop));
    tun_rig_t r;
    firc_ip_t f1 = {{0}, 0};
    ASSERT(tun_rig_build(&r, false, NULL, 0, loop));
    ASSERT(add_tun_group(&r, 1, "tunvless3", "a.example", NULL, &f1));
    set_port(&r, 3, 3603);
    ASSERT(seed_lists(&r, true));
    ASSERT_EQ(FIRC_OK, firc_app_rebuild_netfilter(r.app, NULL));
    ASSERT_EQ_FMTm("nothing has run on the loop yet", (size_t)0, firc_app_ktcp_skipped(r.app, false)->n, "%zu");
    ASSERT_EQ(FIRC_OK, firc_loop_post(loop, stop_the_loop, NULL));
    ASSERT_EQ(FIRC_OK, firc_loop_run(loop));
    const firc_xt_acl_t *sk = firc_app_ktcp_skipped(r.app, false);
    ASSERT_EQ_FMT((size_t)2, sk->n, "%zu");
    ASSERT_STR_EQ("ppp0", sk->iface[0]);
    ASSERT_STR_EQ("br1", sk->iface[1]);
    tun_rig_down(&r);
    firc_loop_destroy(loop);
    PASS();
}

TEST the_return_follows_the_list_at_the_next_full_pass(void) {
    tun_rig_t r;
    firc_ip_t f1 = {{0}, 0};
    ASSERT(tun_rig_up(&r));
    ASSERT(add_tun_group(&r, 1, "tunvless3", "a.example", NULL, &f1));
    set_port(&r, 3, 3603);
    ASSERT(seed_lists(&r, true));
    ASSERT_EQ(FIRC_OK, firc_app_rebuild_netfilter_kind(r.app, NULL, false));
    ASSERT_EQ_FMT((size_t)1, returns_for(&r, "ppp0"), "%zu");
    ASSERT_EQ_FMT((size_t)1, redirects_of(&r, 1, 3603), "%zu");
    ASSERT_EQ_FMT((size_t)2, firc_app_ktcp_skipped(r.app, false)->n, "%zu");
    ASSERT(seed_lists(&r, false));
    ASSERT_EQ(FIRC_OK, firc_app_rebuild_netfilter_kind(r.app, NULL, false));
    ASSERT_EQ_FMT((size_t)1, returns_for(&r, "ppp0"), "%zu");
    ASSERT_EQ(FIRC_OK, firc_app_rebuild_netfilter(r.app, NULL));
    ASSERT_EQ_FMT((size_t)0, returns_for(&r, "ppp0"), "%zu");
    ASSERT_EQ_FMT((size_t)1, returns_for(&r, "br1"), "%zu");
    ASSERT_EQ_FMT((size_t)1, firc_app_ktcp_skipped(r.app, false)->n, "%zu");
    ASSERT_STR_EQ("br1", firc_app_ktcp_skipped(r.app, false)->iface[0]);
    tun_rig_down(&r);
    PASS();
}

static bool seed_unreadable(tun_rig_t *r) {
    const char *const *pppoe[] = {w_drop};
    const size_t pl[] = {4};
    static char ifs[33][16];
    static const char *jw[33][4];
    static const char *const *acl[33];
    static size_t al[33];
    for (int i = 0; i < 33; i++) {
        snprintf(ifs[i], sizeof(ifs[i]), "nwg%d", i);
        jw[i][0] = "-i";
        jw[i][1] = ifs[i];
        jw[i][2] = "-j";
        jw[i][3] = "@PPPoE0";
        acl[i] = jw[i];
        al[i] = 4;
    }
    return seed(r, "@PPPoE0", pppoe, pl, 1) && seed(r, "_NDM_ACL_IN", acl, al, 33);
}

static bool seed_permitting(tun_rig_t *r) {
    const char *const *acl[] = {w_j_bridge};
    const size_t al[] = {4};
    return seed_lists(r, false) && seed(r, "_NDM_ACL_IN", acl, al, 1);
}

static bool pass_through_loop(tun_rig_t *r, firc_loop_t *loop) {
    if (firc_app_rebuild_netfilter(r->app, NULL) != FIRC_OK) { return false; }
    return firc_loop_post(loop, stop_the_loop, NULL) == FIRC_OK && firc_loop_run(loop) == FIRC_OK;
}

static bool loop_rig_up(tun_rig_t *r, firc_loop_t **loop, const char *lack) {
    *loop = NULL;
    if (firc_loop_create(loop) != FIRC_OK) { return false; }
    firc_ip_t f1 = {{0}, 0};
    return tun_rig_build(r, true, lack, 0, *loop) && add_tun_group(r, 1, "tunvless3", "a.example", NULL, &f1);
}

static void loop_rig_down(tun_rig_t *r, firc_loop_t *loop) {
    tun_rig_down(r);
    firc_loop_destroy(loop);
}

static const char *const w_jo_guest[] = {"-o", "br1", "-j", "@Guest"};

TEST an_out_only_deny_keeps_its_segment_off_redir(void) {
    tun_rig_t r;
    firc_loop_t *loop = NULL;
    ASSERT(loop_rig_up(&r, &loop, NULL));
    set_port(&r, 3, 3603);
    const char *const *guest[] = {w_reject};
    const size_t gl[] = {4};
    const char *const *acl[] = {w_jo_guest};
    const size_t al[] = {4};
    ASSERT(seed(&r, "@Guest", guest, gl, 1) && seed(&r, "_NDM_ACL_OUT", acl, al, 1));
    ASSERT(pass_through_loop(&r, loop));
    ASSERT_EQ_FMT((size_t)1, returns_for(&r, "br1"), "%zu");
    ASSERT_EQ_FMT((size_t)1, redirects_of(&r, 1, 3603), "%zu");
    const firc_xt_acl_t *sk = firc_app_ktcp_skipped(r.app, false);
    ASSERT_EQ_FMT((size_t)1, sk->n, "%zu");
    ASSERT_STR_EQ("br1", sk->iface[0]);
    ASSERT_FALSE(sk->all);
    loop_rig_down(&r, loop);
    PASS();
}

TEST an_unreadable_list_says_acl_through_the_loop(void) {
    tun_rig_t r;
    firc_loop_t *loop = NULL;
    ASSERT(loop_rig_up(&r, &loop, NULL));
    set_port(&r, 3, 3603);
    ASSERT(seed_unreadable(&r));
    ASSERT_EQ(FIRC_OK, firc_app_rebuild_netfilter(r.app, NULL));
    ASSERT_EQm("nothing has run on the loop yet", FIRC_KTCP_OFF_NONE, firc_app_ktcp_off(r.app));
    ASSERT_EQ(FIRC_OK, firc_loop_post(loop, stop_the_loop, NULL));
    ASSERT_EQ(FIRC_OK, firc_loop_run(loop));
    ASSERT_EQ(FIRC_KTCP_OFF_ACL, firc_app_ktcp_off(r.app));
    ASSERT_EQ_FMT((size_t)0, firc_app_ktcp_skipped(r.app, false)->n, "%zu");
    ASSERT(seed_permitting(&r));
    ASSERT(pass_through_loop(&r, loop));
    ASSERT_EQ_FMT((size_t)1, redirects_of(&r, 1, 3603), "%zu");
    ASSERT_EQ(FIRC_KTCP_OFF_NONE, firc_app_ktcp_off(r.app));
    ASSERT_EQ_FMT((size_t)0, firc_app_ktcp_skipped(r.app, false)->n, "%zu");
    loop_rig_down(&r, loop);
    PASS();
}

/* Catches: a deny with no exact -i not reported as acl, or its reason kept once the list names its segments. */
TEST a_deny_without_an_exact_iface_says_acl(void) {
    tun_rig_t r;
    firc_loop_t *loop = NULL;
    ASSERT(loop_rig_up(&r, &loop, NULL));
    set_port(&r, 3, 3603);
    const char *const *pppoe[] = {w_drop};
    const size_t pl[] = {4};
    const char *const *acl[] = {w_j_noif};
    const size_t al[] = {2};
    ASSERT(seed(&r, "@PPPoE0", pppoe, pl, 1) && seed(&r, "_NDM_ACL_IN", acl, al, 1));
    ASSERT(pass_through_loop(&r, loop));
    ASSERT_EQ(FIRC_KTCP_OFF_ACL, firc_app_ktcp_off(r.app));
    ASSERT(seed_permitting(&r));
    ASSERT(pass_through_loop(&r, loop));
    ASSERT_EQ(FIRC_KTCP_OFF_NONE, firc_app_ktcp_off(r.app));
    loop_rig_down(&r, loop);
    PASS();
}

/* Catches: a kernel without the REDIRECT target not reported as kernel, or reported as acl. */
TEST a_missing_redirect_target_says_kernel(void) {
    tun_rig_t r;
    firc_loop_t *loop = NULL;
    ASSERT(loop_rig_up(&r, &loop, "REDIRECT"));
    set_port(&r, 3, 3603);
    ASSERT(seed_unreadable(&r));
    ASSERT(pass_through_loop(&r, loop));
    ASSERT_EQ(FIRC_KTCP_OFF_KERNEL, firc_app_ktcp_off(r.app));
    loop_rig_down(&r, loop);
    PASS();
}

/* Catches: a refused REDIR write not reported as refused, the redone pass reported as none, or the reason kept once the kernel takes the rule. */
TEST a_refused_redirect_says_refused(void) {
    tun_rig_t r;
    firc_loop_t *loop = NULL;
    ASSERT(loop_rig_up(&r, &loop, NULL));
    set_port(&r, 3, 3603);
    ASSERT(seed_permitting(&r));
    firc_fake_ipt_refuse_rules_containing(r.fake, "-j REDIRECT");
    ASSERT(pass_through_loop(&r, loop));
    ASSERT_FALSE(firc_fake_ipt_chain_exists(r.fake, "nat", "FIRC_REDIR"));
    ASSERT_EQ(FIRC_KTCP_OFF_REFUSED, firc_app_ktcp_off(r.app));
    firc_fake_ipt_refuse_rules_containing(r.fake, NULL);
    ASSERT(pass_through_loop(&r, loop));
    ASSERT_EQ_FMT((size_t)1, redirects_of(&r, 1, 3603), "%zu");
    ASSERT_EQ(FIRC_KTCP_OFF_NONE, firc_app_ktcp_off(r.app));
    loop_rig_down(&r, loop);
    PASS();
}

/* Catches: a reason given while no group would be redirected (kernel TCP off, nothing broken), or kept after the last port goes. */
TEST no_redirected_group_says_no_reason(void) {
    tun_rig_t r;
    firc_loop_t *loop = NULL;
    ASSERT(loop_rig_up(&r, &loop, "REDIRECT"));
    ASSERT(seed_unreadable(&r));
    ASSERT(pass_through_loop(&r, loop));
    ASSERT_EQ(FIRC_KTCP_OFF_NONE, firc_app_ktcp_off(r.app));
    set_port(&r, 3, 3603);
    ASSERT(pass_through_loop(&r, loop));
    ASSERT_EQ(FIRC_KTCP_OFF_KERNEL, firc_app_ktcp_off(r.app));
    set_port(&r, 3, 0);
    ASSERT(pass_through_loop(&r, loop));
    ASSERT_EQ(FIRC_KTCP_OFF_NONE, firc_app_ktcp_off(r.app));
    loop_rig_down(&r, loop);
    PASS();
}

/* Catches: an unread list (here 33 denying interfaces, LIMIT) staging the REDIRECTs anyway, nat failing, or the error or the recovery said every pass. */
TEST an_unreadable_acl_stages_no_redirect(void) {
    firc_event_reset_for_test();
    tun_rig_t r;
    firc_ip_t f1 = {{0}, 0};
    ASSERT(tun_rig_up(&r));
    ASSERT(add_tun_group(&r, 1, "tunvless3", "a.example", NULL, &f1));
    set_port(&r, 3, 3603);
    ASSERT(seed_unreadable(&r));
    uint64_t mark = said_mark();
    ASSERT_EQ(FIRC_OK, firc_app_rebuild_netfilter(r.app, NULL));
    ASSERT_EQ(FIRC_OK, firc_app_rebuild_netfilter(r.app, NULL));
    ASSERT(dnat_of(&r, &f1));
    ASSERT_FALSE(firc_fake_ipt_chain_exists(r.fake, "nat", "FIRC_REDIR"));
    ASSERT_EQ_FMT((size_t)0, redir_jumps(&r), "%zu");
    ASSERT_EQ_FMT((size_t)0, firc_app_ktcp_image(r.app)->n, "%zu");
    ASSERT_EQ_FMT((size_t)1, said_since(mark, "kernel TCP cannot read the segments' access lists"), "%zu");
    const char *const *one[] = {w_j_pppoe};
    const size_t ol[] = {4};
    ASSERT(seed(&r, "_NDM_ACL_IN", one, ol, 1));
    ASSERT_EQ(FIRC_OK, firc_app_rebuild_netfilter(r.app, NULL));
    ASSERT_EQ(FIRC_OK, firc_app_rebuild_netfilter(r.app, NULL));
    ASSERT_EQ_FMT((size_t)1, returns_for(&r, "ppp0"), "%zu");
    ASSERT_EQ_FMT((size_t)1, redirects_of(&r, 1, 3603), "%zu");
    ASSERT_EQ_FMT((size_t)1, said_since(mark, "kernel TCP reads the segments' access lists again"), "%zu");
    tun_rig_down(&r);
    PASS();
}

/* Catches: a deny with no exact -i (it covers every segment) letting any segment be redirected around it, or said every pass. */
TEST a_deny_without_an_exact_iface_stages_no_redirect(void) {
    firc_event_reset_for_test();
    tun_rig_t r;
    firc_ip_t f1 = {{0}, 0};
    ASSERT(tun_rig_up(&r));
    ASSERT(add_tun_group(&r, 1, "tunvless3", "a.example", NULL, &f1));
    set_port(&r, 3, 3603);
    const char *const *pppoe[] = {w_drop};
    const size_t pl[] = {4};
    const char *const *acl[] = {w_j_noif};
    const size_t al[] = {2};
    ASSERT(seed(&r, "@PPPoE0", pppoe, pl, 1) && seed(&r, "_NDM_ACL_IN", acl, al, 1));
    uint64_t mark = said_mark();
    ASSERT_EQ(FIRC_OK, firc_app_rebuild_netfilter(r.app, NULL));
    ASSERT_EQ(FIRC_OK, firc_app_rebuild_netfilter(r.app, NULL));
    ASSERT(dnat_of(&r, &f1));
    ASSERT_FALSE(firc_fake_ipt_chain_exists(r.fake, "nat", "FIRC_REDIR"));
    ASSERT_EQ_FMT((size_t)0, redir_jumps(&r), "%zu");
    ASSERT_EQ_FMT((size_t)1,
                  said_since(mark, "kernel TCP cannot tell which segments an access list covers; TCP stays on the TUN"),
                  "%zu");
    tun_rig_down(&r);
    PASS();
}

enum { IF_PPP0 = 7, IF_BR0 = 8, IF_BR1 = 9, IF_NWG2 = 10 };

static bool g_ppp0_gone;

static unsigned wan_links(const char *name) {
    if (strcmp(name, "ppp0") == 0) { return g_ppp0_gone ? 0 : IF_PPP0; }
    if (strcmp(name, "br0") == 0) { return IF_BR0; }
    if (strcmp(name, "br1") == 0) { return IF_BR1; }
    if (strcmp(name, "nwg2") == 0) { return IF_NWG2; }
    return __wrap_if_nametoindex(name);
}

static void wan_link(tun_rig_t *r, bool there) {
    g_ppp0_gone = !there;
    fake_rtnl_name_link(r->kernel, IF_PPP0, there ? "ppp0" : NULL);
}

static bool wan_rig_build(tun_rig_t *r, firc_loop_t *loop, const char *first, const char *second) {
    firc_event_reset_for_test();
    firc_rtnl_set_nametoindex_for_test(wan_links);
    firc_ip_t f1 = {{0}, 0}, f2 = {{0}, 0};
    if (!tun_rig_build(r, false, NULL, 0, loop) ||
        !add_tun_group(r, 1, "tunvless3", "a.example", first, &f1) ||
        (second != NULL && !add_tun_group(r, 2, "blackhole", "b.example", second, &f2))) {
        return false;
    }
    wan_link(r, true);
    fake_rtnl_name_link(r->kernel, IF_BR0, "br0");
    fake_rtnl_name_link(r->kernel, IF_BR1, "br1");
    fake_rtnl_name_link(r->kernel, IF_NWG2, "nwg2");
    stub_reset();
    return true;
}

static bool wan_rig_up(tun_rig_t *r) { return wan_rig_build(r, NULL, "0.0.0.0/0", "0.0.0.0/0"); }

static void wan_rig_down(tun_rig_t *r) {
    g_ifa_stub = false;
    tun_rig_down(r);
    firc_rtnl_set_nametoindex_for_test(NULL);
}

enum { K_IFF_UP_RUNNING = 0x41 };

static void stub_net(const char *name, const uint8_t ip[4], uint8_t prefix, bool up) {
    static struct sockaddr_in addr[80], mask[80];
    size_t i = g_ifa_n;
    addr[i].sin_family = mask[i].sin_family = AF_INET;
    memcpy(&addr[i].sin_addr, ip, 4);
    uint32_t m = prefix == 0 ? 0 : htonl(~0u << (32 - prefix));
    memcpy(&mask[i].sin_addr, &m, 4);
    g_ifa[g_ifa_n++] = (struct ifaddrs){.ifa_name = (char *)name, .ifa_addr = (struct sockaddr *)&addr[i],
                                        .ifa_netmask = (struct sockaddr *)&mask[i],
                                        .ifa_flags = up ? K_IFF_UP_RUNNING : 0};
}

static void stub_lan(void) { stub_net("br0", (const uint8_t[]){192, 168, 1, 1}, 24, true); }

static void stub_peer(const char *name, const uint8_t ip[4], const uint8_t far[4]) {
    static struct sockaddr_in addr[8], dst[8];
    static size_t k;
    size_t i = k++ % 8;
    addr[i].sin_family = dst[i].sin_family = AF_INET;
    memcpy(&addr[i].sin_addr, ip, 4);
    memcpy(&dst[i].sin_addr, far, 4);
    g_ifa[g_ifa_n++] = (struct ifaddrs){.ifa_name = (char *)name, .ifa_addr = (struct sockaddr *)&addr[i],
                                        .ifa_dstaddr = (struct sockaddr *)&dst[i], .ifa_flags = 0x51};
}

static void levels_of(tun_rig_t *r, const firc_kn_alias_t *items, size_t n) {
    firc_kn_aliases_t levels = {.items = malloc(n * sizeof(*items)), .n = n};
    if (levels.items == NULL) { abort(); }
    memcpy(levels.items, items, n * sizeof(*items));
    firc_app_take_levels(r->app, &levels);
}

static void levels_private(tun_rig_t *r) {
    static const firc_kn_alias_t lan[] = {{.system_name = "br0", .level = FIRC_KN_LEVEL_OWN},
                                          {.system_name = "br1", .level = FIRC_KN_LEVEL_OWN}};
    levels_of(r, lan, 2);
}

static size_t net_returns(tun_rig_t *r, uint8_t tag, const char *cidr) {
    char chain[32];
    snprintf(chain, sizeof(chain), "FIRC_%02x%02x%02x%02x", tag, tag, tag, tag);
    const char *want[] = {"-d", cidr, "-j", "RETURN"};
    return count_rule(r->fake, "mangle", chain, want, 4);
}

static void wan_default(tun_rig_t *r, int family, uint32_t table, uint32_t oif) {
    static const uint8_t any[16] = {0};
    fake_rtnl_add_route(r->kernel, family, table, RTN_UNICAST, RTPROT_BOOT, any, 0, 0);
    fake_rtnl_route_via(r->kernel, oif, NULL, 0);
}

static size_t wan_returns(tun_rig_t *r, uint8_t tag, const char *iface) {
    char chain[32];
    snprintf(chain, sizeof(chain), "FIRC_%02x%02x%02x%02x", tag, tag, tag, tag);
    const char *want[] = {"-i", iface, "-j", "RETURN"};
    return count_rule(r->fake, "mangle", chain, want, 4);
}

static uint64_t passes_asked(tun_rig_t *r) {
    firc_app_nf_enter(r->app);
    uint64_t n = firc_app_nf_change_for_test(r->app);
    firc_app_nf_leave(r->app);
    return n;
}

TEST a_default_route_puts_its_device_in_every_groups_chain(void) {
    tun_rig_t r;
    ASSERT(wan_rig_up(&r));
    wan_default(&r, AF_INET, RT_TABLE_MAIN, IF_PPP0);
    wan_default(&r, AF_INET6, 16391, IF_NWG2);
    ASSERT(firc_app_refresh_wans(r.app));
    ASSERT_EQ(FIRC_OK, firc_app_rebuild_netfilter(r.app, NULL));
    for (uint8_t tag = 1; tag <= 2; tag++) {
        ASSERT_EQ_FMT((size_t)1, wan_returns(&r, tag, "ppp0"), "%zu");
        ASSERT_EQ_FMT((size_t)1, wan_returns(&r, tag, "nwg2"), "%zu");
    }
    ASSERT_EQ_FMT((size_t)1, said_since(0, "subnet rules do not apply to connections that come in by nwg2, ppp0; "
                                            "an interface listed in app.link is exempt"), "%zu");
    wan_rig_down(&r);
    PASS();
}

static const uint8_t k_left_from[4] = {192, 168, 1, 10}, k_left_wan[4] = {203, 0, 113, 7};

static void leak_flow(tun_rig_t *r, uint8_t last) {
    const uint8_t dst[4] = {198, 51, 100, last};
    fake_ct_add(r->ctk, AF_INET, k_left_from, dst, dst, 0);
    fake_ct_last_left_as(r->ctk, k_left_wan);
}

static bool leak_ended(tun_rig_t *r, uint8_t last) {
    const uint8_t dst[4] = {198, 51, 100, last};
    return fake_ct_deleted(r->ctk, dst, 4);
}

static bool leak_rig_up(tun_rig_t *r, firc_loop_t *loop) {
    static struct sockaddr_in addr[2], mask;
    if (!wan_rig_build(r, loop, "198.51.100.0/24", NULL)) { return false; }
    bridge_attach(&r->bridge, r->setk, r->fake, r->fake6);
    stub_reset();
    addr[0].sin_family = addr[1].sin_family = mask.sin_family = AF_INET;
    memcpy(&addr[0].sin_addr, (uint8_t[]){192, 168, 1, 1}, 4);
    memcpy(&addr[1].sin_addr, k_left_wan, 4);
    memcpy(&mask.sin_addr, (uint8_t[]){255, 255, 255, 0}, 4);
    g_ifa[0] = (struct ifaddrs){.ifa_name = (char *)"br0", .ifa_addr = (struct sockaddr *)&addr[0],
                                .ifa_netmask = (struct sockaddr *)&mask};
    g_ifa[1] = (struct ifaddrs){.ifa_name = (char *)"ppp0", .ifa_addr = (struct sockaddr *)&addr[1]};
    g_ifa_n = 2;
    wan_default(r, AF_INET, RT_TABLE_MAIN, IF_PPP0);
    return firc_app_refresh_wans(r->app);
}

static void leak_rig_down(tun_rig_t *r) {
    g_ifa_stub = false;
    bridge_detach(&r->bridge);
    wan_rig_down(r);
}

TEST a_pass_that_writes_the_marks_ends_the_flows_that_went_past_them(void) {
    tun_rig_t r;
    ASSERT(leak_rig_up(&r, NULL));
    leak_flow(&r, 1);
    ASSERT_EQ(FIRC_OK, firc_app_rebuild_netfilter(r.app, NULL));
    ASSERT(leak_ended(&r, 1));
    ASSERT_EQ_FMT((size_t)1, said_since(0, "ended 1 connection(s) that had gone past a subnet rule"), "%zu");

    leak_flow(&r, 2);
    unsigned reads = g_ifa_reads;
    ASSERT_EQ(FIRC_OK, firc_app_rebuild_netfilter(r.app, NULL));
    ASSERT_FALSEm("the marks were in place all along", leak_ended(&r, 2));
    ASSERT_EQ_FMT(reads, g_ifa_reads, "%u");

    seed_foreign_rules(r.fake);
    ASSERT_EQ(FIRC_OK, firc_app_rebuild_netfilter(r.app, NULL));
    ASSERTm("the firmware had taken them away", leak_ended(&r, 2));
    leak_rig_down(&r);
    PASS();
}

TEST a_network_coming_back_ends_the_flows_its_group_took_meanwhile(void) {
    static const uint8_t b[4] = {192, 168, 2, 20}, tun[4] = {10, 77, 0, 1};
    tun_rig_t r;
    ASSERT(wan_rig_build(&r, NULL, "0.0.0.0/0", NULL));
    bridge_attach(&r.bridge, r.setk, r.fake, r.fake6);
    stub_reset();
    levels_private(&r);
    stub_lan();
    stub_net("br1", (const uint8_t[]){192, 168, 2, 1}, 24, false);
    ASSERT(firc_app_refresh_wans(r.app));
    ASSERT_EQ(FIRC_OK, firc_app_rebuild_netfilter(r.app, NULL));
    uint32_t field = firc_ruleset_mark_field(firc_app_find_group_by_id(r.app, tag_id(1)));
    fake_ct_add(r.ctk, AF_INET, k_left_from, b, b, 0x40000000u | field);
    fake_ct_last_left_as(r.ctk, tun);
    ASSERT_EQ(FIRC_OK, firc_app_rebuild_netfilter(r.app, NULL));
    bool early = fake_ct_deleted(r.ctk, b, 4);
    g_ifa[g_ifa_n - 1].ifa_flags = K_IFF_UP_RUNNING;
    ASSERT(firc_app_refresh_wans(r.app));
    ASSERT_EQ(FIRC_OK, firc_app_rebuild_netfilter(r.app, NULL));
    bool ended = fake_ct_deleted(r.ctk, b, 4);
    size_t returns = net_returns(&r, 1, "192.168.2.0/24");
    g_ifa_stub = false;
    bridge_detach(&r.bridge);
    wan_rig_down(&r);
    ASSERT_FALSEm("the network was not ours while it was down", early);
    ASSERT_EQ_FMT((size_t)1, returns, "%zu");
    ASSERT(ended);
    PASS();
}

TEST a_sweep_that_failed_is_repeated_by_the_next_pass(void) {
    tun_rig_t r;
    ASSERT(leak_rig_up(&r, NULL));
    leak_flow(&r, 1);
    g_ifa_fail = true;
    ASSERT_EQ(FIRC_OK, firc_app_rebuild_netfilter(r.app, NULL));
    ASSERT_FALSE(leak_ended(&r, 1));
    g_ifa_fail = false;
    ASSERT_EQ(FIRC_OK, firc_app_rebuild_netfilter(r.app, NULL));
    ASSERT(leak_ended(&r, 1));
    leak_rig_down(&r);
    PASS();
}

enum { K_IFF_POINTOPOINT = 0x10 };
static unsigned g_leak_ticks;

static void leak_loop_tick(firc_loop_t *loop, void *ud) {
    tun_rig_t *r = ud;
    if (leak_ended(r, 1) || --g_leak_ticks == 0) { firc_loop_stop(loop); }
}

TEST a_sweep_that_failed_is_repeated_without_a_pass(void) {
    firc_loop_t *loop = NULL;
    ASSERT_EQ(FIRC_OK, firc_loop_create(&loop));
    tun_rig_t r;
    ASSERT(leak_rig_up(&r, loop));
    leak_flow(&r, 1);
    g_ifa_fail = true;
    ASSERT_EQ(FIRC_OK, firc_app_rebuild_netfilter(r.app, NULL));
    ASSERT_EQ(FIRC_OK, firc_loop_post(loop, stop_the_loop, NULL));
    ASSERT_EQ(FIRC_OK, firc_loop_run(loop));
    ASSERT_FALSE(leak_ended(&r, 1));
    g_ifa_fail = false;
    int tick = 0;
    g_leak_ticks = 500;
    ASSERT_EQ(FIRC_OK, firc_loop_add_timer(loop, 10, 10, leak_loop_tick, &r, &tick));
    ASSERT_EQ(FIRC_OK, firc_loop_run(loop));
    ASSERT(leak_ended(&r, 1));
    leak_rig_down(&r);
    firc_loop_destroy(loop);
    PASS();
}

static bool g_leak_known;

static size_t leak_device(const firc_ip_t *client, firc_ip_t *out, size_t cap, firc_mac_t *mac, void *ud) {
    (void)client;
    (void)out;
    (void)cap;
    (void)ud;
    memset(mac, 0, sizeof(*mac));
    if (g_leak_known) { mac->b[0] = 2; }
    return 0;
}

TEST a_device_the_table_did_not_know_is_looked_at_once_more(void) {
    firc_loop_t *loop = NULL;
    ASSERT_EQ(FIRC_OK, firc_loop_create(&loop));
    tun_rig_t r;
    g_rig_pipeline = true;
    bool up = leak_rig_up(&r, loop);
    g_rig_pipeline = false;
    ASSERT(up);
    firc_ruleset_t *rs = firc_app_find_group_by_id(r.app, tag_id(1));
    firc_group_t *g = firc_ruleset_group_mut(rs);
    g->devices.deny = calloc(1, sizeof(char *));
    ASSERT(g->devices.deny != NULL);
    g->devices.deny[0] = strdup("mac:02:00:00:00:00:99");
    g->devices.n_deny = 1;
    ASSERT_EQ(FIRC_OK, firc_app_sync_group(r.app, rs));
    firc_app_set_policy_resolver(r.app, NULL, leak_device, NULL);
    firc_app_set_misrouted_wait_for_test(r.app, 200);
    leak_flow(&r, 1);
    g_leak_known = false;
    ASSERT_EQ(FIRC_OK, firc_app_rebuild_netfilter(r.app, NULL));
    ASSERT_EQ(FIRC_OK, firc_loop_post(loop, stop_the_loop, NULL));
    ASSERT_EQ(FIRC_OK, firc_loop_run(loop));
    ASSERT_FALSE(leak_ended(&r, 1));
    g_leak_known = true;
    int tick = 0;
    g_leak_ticks = 500;
    ASSERT_EQ(FIRC_OK, firc_loop_add_timer(loop, 10, 10, leak_loop_tick, &r, &tick));
    ASSERT_EQ(FIRC_OK, firc_loop_run(loop));
    ASSERT(leak_ended(&r, 1));
    leak_rig_down(&r);
    firc_loop_destroy(loop);
    PASS();
}

TEST a_set_that_took_a_new_prefix_is_a_reason_to_look(void) {
    tun_rig_t r;
    ASSERT(leak_rig_up(&r, NULL));
    ASSERT_EQ(FIRC_OK, firc_app_rebuild_netfilter(r.app, NULL));
    leak_flow(&r, 1);
    ASSERT_EQ(FIRC_OK, firc_app_rebuild_netfilter(r.app, NULL));
    ASSERT_FALSE(leak_ended(&r, 1));
    firc_ruleset_t *rs = firc_app_find_group_by_id(r.app, tag_id(1));
    firc_group_add_rule(firc_ruleset_group_mut(rs), a_rule(FIRC_RULE_SUBNET, "10.5.0.0/16"));
    ASSERT_EQ(FIRC_OK, firc_app_sync_group(r.app, rs));
    uint64_t marks = firc_ipt_mark_writes(r.ipt);
    ASSERT_EQ(FIRC_OK, firc_app_rebuild_netfilter(r.app, NULL));
    ASSERT_EQ_FMTm("the table was not written", marks, firc_ipt_mark_writes(r.ipt), "%lu");
    ASSERT(leak_ended(&r, 1));
    leak_rig_down(&r);
    PASS();
}

TEST a_group_whose_set_is_not_written_ends_nothing(void) {
    tun_rig_t r;
    ASSERT(leak_rig_up(&r, NULL));
    fake_setnl_fail_add_at(r.setk, 1, ENOMEM);
    leak_flow(&r, 1);
    ASSERT_EQ(FIRC_OK, firc_app_rebuild_netfilter(r.app, NULL));
    ASSERT_FALSEm("the group is left out", leak_ended(&r, 1));
    firc_ruleset_t *rs = firc_app_find_group_by_id(r.app, tag_id(1));
    firc_group_add_rule(firc_ruleset_group_mut(rs), a_rule(FIRC_RULE_SUBNET, "10.5.0.0/16"));
    ASSERT_EQ(FIRC_OK, firc_app_sync_group(r.app, rs));
    ASSERT_EQ(FIRC_OK, firc_app_rebuild_netfilter(r.app, NULL));
    ASSERT(leak_ended(&r, 1));

    firc_group_add_rule(firc_ruleset_group_mut(rs), a_rule(FIRC_RULE_SUBNET, "10.6.0.0/16"));
    ASSERT_EQ(FIRC_OK, firc_app_sync_group(r.app, rs));
    fake_setnl_fail_add_at(r.setk, 1, ENOMEM);
    seed_foreign_rules(r.fake);
    leak_flow(&r, 2);
    ASSERT_EQ(FIRC_OK, firc_app_rebuild_netfilter(r.app, NULL));
    ASSERT_FALSEm("the set is behind", leak_ended(&r, 2));
    leak_rig_down(&r);
    PASS();
}

TEST a_group_the_kernel_refused_ends_nothing(void) {
    tun_rig_t r;
    firc_ip_t f2 = {{0}, 0};
    ASSERT(leak_rig_up(&r, NULL));
    ASSERT(add_tun_group(&r, 2, "tunvless4", "b.example", "198.51.101.0/24", &f2));
    leak_flow(&r, 1);
    firc_fake_ipt_refuse_rules_containing(r.fake, "FIRC_01010101");
    for (int i = 0; i < 3 && firc_app_rebuild_netfilter(r.app, NULL) != FIRC_OK; i++) {}
    ASSERT_EQ_FMT((unsigned)FIRC_RULESET_PASS_LEFT_OUT,
                  (unsigned)firc_ruleset_pass(firc_app_find_group_by_id(r.app, tag_id(1))), "%u");
    ASSERT_FALSE(leak_ended(&r, 1));
    leak_rig_down(&r);
    PASS();
}

TEST a_group_whose_selector_is_not_published_ends_nothing(void) {
    tun_rig_t r;
    ASSERT(leak_rig_up(&r, NULL));
    firc_ruleset_t *rs = firc_app_find_group_by_id(r.app, tag_id(1));
    firc_group_t *g = firc_ruleset_group_mut(rs);
    g->devices.allow = calloc(1, sizeof(char *));
    ASSERT(g->devices.allow != NULL);
    g->devices.allow[0] = strdup("192.168.1.10");
    g->devices.n_allow = 1;
    ASSERT_EQ(FIRC_OK, firc_app_sync_group(r.app, rs));
    leak_flow(&r, 1);
    ASSERT_EQ(FIRC_OK, firc_app_rebuild_netfilter(r.app, NULL));
    ASSERT_FALSE(leak_ended(&r, 1));
    leak_rig_down(&r);
    PASS();
}

TEST marks_written_in_ipv6_alone_are_a_reason_to_look(void) {
    tun_rig_t r;
    g_rig_v6 = true;
    bool up = leak_rig_up(&r, NULL);
    g_rig_v6 = false;
    ASSERT(up);
    ASSERT_EQ(FIRC_OK, firc_app_rebuild_netfilter(r.app, NULL));
    leak_flow(&r, 1);
    ASSERT_EQ(FIRC_OK, firc_app_rebuild_netfilter(r.app, NULL));
    ASSERT_FALSE(leak_ended(&r, 1));
    seed_foreign_rules(r.fake6);
    ASSERT_EQ(FIRC_OK, firc_app_rebuild_netfilter(r.app, NULL));
    ASSERT(leak_ended(&r, 1));
    leak_rig_down(&r);
    PASS();
}

TEST interface_addresses_lose_their_label_and_gain_their_far_end(void) {
    static struct sockaddr_in near, far, lan, bcast;
    near.sin_family = far.sin_family = lan.sin_family = bcast.sin_family = AF_INET;
    memcpy(&near.sin_addr, (uint8_t[]){172, 16, 3, 1}, 4);
    memcpy(&far.sin_addr, (uint8_t[]){172, 16, 3, 33}, 4);
    memcpy(&lan.sin_addr, (uint8_t[]){192, 168, 1, 1}, 4);
    memcpy(&bcast.sin_addr, (uint8_t[]){192, 168, 1, 255}, 4);
    stub_reset();
    g_ifa[0] = (struct ifaddrs){.ifa_name = (char *)"br0:1", .ifa_addr = (struct sockaddr *)&lan,
                                .ifa_dstaddr = (struct sockaddr *)&bcast};
    g_ifa[1] = (struct ifaddrs){.ifa_name = (char *)"sstp0", .ifa_addr = (struct sockaddr *)&near,
                                .ifa_dstaddr = (struct sockaddr *)&far, .ifa_flags = K_IFF_POINTOPOINT};
    g_ifa[2] = (struct ifaddrs){.ifa_name = (char *)"nwg2", .ifa_addr = (struct sockaddr *)&near,
                                .ifa_dstaddr = (struct sockaddr *)&near, .ifa_flags = K_IFF_POINTOPOINT};
    g_ifa_n = 3;
    firc_ifaddr_t *v = NULL;
    size_t n = 0;
    firc_err_t err = firc_ifaddr_list(&v, &n);
    g_ifa_stub = false;
    ASSERT_EQ(FIRC_OK, err);
    ASSERT_EQ_FMT((size_t)4, n, "%zu");
    ASSERT_STR_EQ("br0", v[0].iface);
    ASSERT_STR_EQ("sstp0", v[1].iface);
    ASSERT_FALSE(v[1].peer);
    ASSERT_STR_EQ("sstp0", v[2].iface);
    ASSERT(v[2].peer);
    ASSERT_MEM_EQ(((uint8_t[]){172, 16, 3, 33}), v[2].addr, 4);
    ASSERT_STR_EQ("nwg2", v[3].iface);
    ASSERT_FALSE(v[3].peer);
    free(v);
    PASS();
}

TEST the_home_segment_and_app_link_are_never_a_wan(void) {
    tun_rig_t r;
    ASSERT(wan_rig_up(&r));
    wan_default(&r, AF_INET, RT_TABLE_MAIN, IF_BR0);
    wan_default(&r, AF_INET, 16391, IF_BR1);
    ASSERT_EQ_FMT((size_t)1, r.cfg.app.n_link, "%zu");
    snprintf(r.cfg.app.link[0], 4, "br1");
    ASSERT(firc_app_refresh_wans(r.app));
    ASSERT_EQ(FIRC_OK, firc_app_rebuild_netfilter(r.app, NULL));
    ASSERT_EQ_FMT((size_t)0, wan_returns(&r, 1, "br0"), "%zu");
    ASSERT_EQ_FMT((size_t)0, wan_returns(&r, 1, "br1"), "%zu");
    r.cfg.app.n_link = 0;
    ASSERT(firc_app_refresh_wans(r.app));
    ASSERT_EQ(FIRC_OK, firc_app_rebuild_netfilter(r.app, NULL));
    ASSERT_EQ_FMT((size_t)0, wan_returns(&r, 1, "br0"), "%zu");
    ASSERT_EQ_FMT((size_t)1, wan_returns(&r, 1, "br1"), "%zu");
    r.cfg.app.n_link = 1;
    wan_rig_down(&r);
    PASS();
}

TEST a_wan_that_vanished_is_still_returned_for(void) {
    tun_rig_t r;
    ASSERT(wan_rig_up(&r));
    wan_default(&r, AF_INET, RT_TABLE_MAIN, IF_PPP0);
    ASSERT_EQ(FIRC_OK, firc_app_start_netfilter_committer(r.app));
    bool read = firc_app_refresh_wans(r.app);
    uint64_t asked = passes_asked(&r);
    fake_rtnl_clear_routes(r.kernel);
    wan_link(&r, false);
    bool reread = firc_app_refresh_wans(r.app);
    uint64_t asked_after = passes_asked(&r);
    firc_app_stop_netfilter_committer(r.app);
    ASSERT(read && reread);
    ASSERT_EQ_FMT((unsigned long long)asked, (unsigned long long)asked_after, "%llu");
    ASSERT_EQ(FIRC_OK, firc_app_rebuild_netfilter(r.app, NULL));
    ASSERT_EQ_FMT((size_t)1, wan_returns(&r, 1, "ppp0"), "%zu");
    wan_link(&r, true);
    ASSERT(firc_app_refresh_wans(r.app));
    ASSERT_EQ(FIRC_OK, firc_app_rebuild_netfilter(r.app, NULL));
    ASSERT_EQ_FMT((size_t)0, wan_returns(&r, 1, "ppp0"), "%zu");
    ASSERT_EQ_FMT((size_t)1, said_since(0, "subnet rules apply to connections that come in by any interface"), "%zu");
    wan_rig_down(&r);
    PASS();
}

TEST an_unmoved_default_route_asks_for_no_pass(void) {
    tun_rig_t r;
    ASSERT(wan_rig_up(&r));
    ASSERT_EQ(FIRC_OK, firc_app_start_netfilter_committer(r.app));
    uint64_t before = passes_asked(&r);
    bool none = firc_app_refresh_wans(r.app);
    uint64_t still = passes_asked(&r);
    wan_default(&r, AF_INET, RT_TABLE_MAIN, IF_PPP0);
    bool first = firc_app_refresh_wans(r.app);
    uint64_t moved = passes_asked(&r);
    bool second = firc_app_refresh_wans(r.app);
    uint64_t unmoved = passes_asked(&r);
    firc_app_stop_netfilter_committer(r.app);
    ASSERT(none && first && second);
    ASSERT_EQ_FMT((unsigned long long)before, (unsigned long long)still, "%llu");
    ASSERT_EQ_FMT((unsigned long long)before + 1, (unsigned long long)moved, "%llu");
    ASSERT_EQ_FMT((unsigned long long)moved, (unsigned long long)unmoved, "%llu");
    ASSERT_EQ_FMT((size_t)1, said_since(0, "connections that come in by"), "%zu");
    wan_rig_down(&r);
    PASS();
}

TEST a_network_of_the_router_asks_for_a_pass_only_under_a_wide_rule(void) {
    tun_rig_t wide, narrow;
    ASSERT(wan_rig_up(&wide));
    levels_private(&wide);
    ASSERT_EQ(FIRC_OK, firc_app_start_netfilter_committer(wide.app));
    uint64_t before = passes_asked(&wide);
    stub_lan();
    bool first = firc_app_refresh_wans(wide.app);
    uint64_t moved = passes_asked(&wide);
    bool second = firc_app_refresh_wans(wide.app);
    uint64_t unmoved = passes_asked(&wide);
    g_ifa_n = 0;
    bool third = firc_app_refresh_wans(wide.app);
    uint64_t gone = passes_asked(&wide);
    firc_app_stop_netfilter_committer(wide.app);
    wan_rig_down(&wide);
    ASSERT(first && second && third);
    ASSERT_EQ_FMT((unsigned long long)before + 1, (unsigned long long)moved, "%llu");
    ASSERT_EQ_FMT((unsigned long long)moved, (unsigned long long)unmoved, "%llu");
    ASSERT_EQ_FMT((unsigned long long)moved + 1, (unsigned long long)gone, "%llu");
    ASSERT(wan_rig_build(&narrow, NULL, "198.51.100.0/24", NULL));
    levels_private(&narrow);
    ASSERT_EQ(FIRC_OK, firc_app_start_netfilter_committer(narrow.app));
    before = passes_asked(&narrow);
    stub_lan();
    first = firc_app_refresh_wans(narrow.app);
    moved = passes_asked(&narrow);
    firc_app_stop_netfilter_committer(narrow.app);
    wan_rig_down(&narrow);
    ASSERT(first);
    ASSERT_EQ_FMT((unsigned long long)before, (unsigned long long)moved, "%llu");
    PASS();
}

TEST a_network_of_the_router_is_one_the_firmware_calls_its_own(void) {
    tun_rig_t r;
    ASSERT(wan_rig_up(&r));
    wan_default(&r, AF_INET, RT_TABLE_MAIN, IF_PPP0);
    stub_lan();
    stub_net("eth3", (const uint8_t[]){10, 20, 0, 5}, 19, true);
    stub_net("eth2.1", (const uint8_t[]){10, 30, 0, 1}, 24, true);
    stub_net("nwg5", (const uint8_t[]){10, 40, 0, 1}, 24, true);
    stub_net("nwg0", (const uint8_t[]){172, 16, 6, 1}, 24, false);
    stub_peer("ppp1", (const uint8_t[]){10, 255, 0, 1}, (const uint8_t[]){10, 255, 0, 9});
    stub_peer("ppp0", (const uint8_t[]){100, 64, 0, 7}, (const uint8_t[]){100, 64, 0, 1});
    stub_peer("l2tp0", (const uint8_t[]){10, 66, 0, 5}, (const uint8_t[]){10, 66, 0, 1});
    stub_peer("tunvless3", (const uint8_t[]){10, 77, 0, 1}, (const uint8_t[]){10, 77, 0, 2});
    set_port(&r, 3, r.ports[3]);
    ASSERT(firc_app_refresh_wans(r.app));
    ASSERT_EQ(FIRC_OK, firc_app_rebuild_netfilter(r.app, NULL));
    size_t before = net_returns(&r, 1, "192.168.1.0/24") + net_returns(&r, 1, "10.255.0.9/32");
    static const firc_kn_alias_t items[] = {
        {.system_name = "eth3", .level = FIRC_KN_LEVEL_PUBLIC}, {.system_name = "eth3"},
        {.system_name = "br0", .level = FIRC_KN_LEVEL_OWN},     {.system_name = "eth2.1"},
        {.system_name = "nwg0", .level = FIRC_KN_LEVEL_OWN},    {.system_name = "ppp0", .level = FIRC_KN_LEVEL_PUBLIC},
        {.system_name = "tunvless3", .level = FIRC_KN_LEVEL_OWN}, {.system_name = "l2tp0", .level = FIRC_KN_LEVEL_PUBLIC},
    };
    levels_of(&r, items, sizeof(items) / sizeof(items[0]));
    ASSERT(firc_app_refresh_wans(r.app));
    ASSERT_EQ(FIRC_OK, firc_app_rebuild_netfilter(r.app, NULL));
    size_t lan = net_returns(&r, 1, "192.168.1.0/24"), port = net_returns(&r, 1, "10.20.0.0/19");
    size_t bare = net_returns(&r, 1, "10.30.0.0/24"), unlisted = net_returns(&r, 1, "10.40.0.0/24");
    size_t down = net_returns(&r, 1, "172.16.6.0/24"), client = net_returns(&r, 1, "10.255.0.9/32");
    size_t wan_peer = net_returns(&r, 1, "100.64.0.1/32"), tun_peer = net_returns(&r, 1, "10.77.0.2/32");
    size_t public_peer = net_returns(&r, 1, "10.66.0.1/32");
    wan_rig_down(&r);
    ASSERT_EQ_FMTm("no networks before the levels are known", (size_t)0, before, "%zu");
    ASSERT_EQ_FMT((size_t)1, lan, "%zu");
    ASSERT_EQ_FMTm("the provider's Ethernet port under PPPoE is public", (size_t)0, port, "%zu");
    ASSERT_EQ_FMTm("listed without a level", (size_t)0, bare, "%zu");
    ASSERT_EQ_FMTm("not listed", (size_t)0, unlisted, "%zu");
    ASSERT_EQ_FMTm("switched off", (size_t)0, down, "%zu");
    ASSERT_EQ_FMTm("a client of the router's own VPN server", (size_t)1, client, "%zu");
    ASSERT_EQ_FMT((size_t)0, wan_peer, "%zu");
    ASSERT_EQ_FMT((size_t)0, tun_peer, "%zu");
    ASSERT_EQ_FMTm("the far end of the router's own VPN client", (size_t)0, public_peer, "%zu");
    PASS();
}

TEST an_interface_without_carrier_stays_a_network_of_the_router(void) {
    tun_rig_t r;
    ASSERT(wan_rig_up(&r));
    levels_private(&r);
    stub_lan();
    g_ifa[g_ifa_n - 1].ifa_flags = 0x1;
    ASSERT(firc_app_refresh_wans(r.app));
    ASSERT_EQ(FIRC_OK, firc_app_rebuild_netfilter(r.app, NULL));
    size_t lan = net_returns(&r, 1, "192.168.1.0/24");
    wan_rig_down(&r);
    ASSERT_EQ_FMT((size_t)1, lan, "%zu");
    PASS();
}

static size_t rules_with(firc_fake_ipt_t *f, const char *chain, const char *word) {
    firc_ipt_rule_t *const *rules = NULL;
    size_t n = 0, found = 0;
    if (!firc_fake_ipt_get_rules(f, "mangle", chain, &rules, &n)) { return 0; }
    for (size_t i = 0; i < n; i++) {
        bool has = false;
        for (size_t j = 0; j < rules[i]->n_parts && !has; j++) { has = strcmp(rules[i]->parts[j], word) == 0; }
        found += has;
    }
    return found;
}

TEST a_router_past_the_cap_of_networks_is_said_once(void) {
    tun_rig_t r;
    ASSERT(wan_rig_up(&r));
    levels_private(&r);
    uint64_t mark = said_mark();
    for (uint8_t i = 0; i < FIRC_NF_NETS_MAX + 1; i++) { stub_net("br0", (const uint8_t[]){10, 0, i, 1}, 24, true); }
    bool first = firc_app_refresh_wans(r.app);
    stub_net("br1", (const uint8_t[]){9, 0, 0, 1}, 24, true);
    bool second = firc_app_refresh_wans(r.app);
    size_t said = said_since(mark, "networks of its own");
    g_ifa_n = 1;
    bool third = firc_app_refresh_wans(r.app);
    g_ifa_n = FIRC_NF_NETS_MAX + 2;
    bool fourth = firc_app_refresh_wans(r.app);
    size_t again = said_since(mark, "networks of its own");
    wan_rig_down(&r);
    ASSERT(first && second && third && fourth);
    ASSERT_EQ_FMTm("a client connecting past the cap says nothing more", (size_t)1, said, "%zu");
    ASSERT_EQ_FMTm("back under the cap and past it again is said again", (size_t)2, again, "%zu");
    PASS();
}

TEST a_kernel_without_addrtype_still_writes_the_subnet_rules(void) {
    tun_rig_t r;
    firc_ip_t f1 = {{0}, 0};
    firc_event_reset_for_test();
    ASSERT(tun_rig_up_lacking(&r, false, "addrtype", 1));
    ASSERT(add_tun_group(&r, 1, "tunvless3", "a.example", "0.0.0.0/0", &f1));
    stub_reset();
    uint64_t mark = said_mark();
    bool read = firc_app_refresh_wans(r.app) && firc_app_refresh_wans(r.app);
    firc_err_t err = firc_app_rebuild_netfilter(r.app, NULL);
    size_t marks = rules_with(r.fake, "FIRC_01010101", "ORIGINAL");
    size_t locals = rules_with(r.fake, "FIRC_01010101", "addrtype");
    g_ifa_stub = false;
    tun_rig_down(&r);
    ASSERT(read);
    ASSERT_EQ(FIRC_OK, err);
    ASSERT_EQ_FMT((size_t)2, marks, "%zu");
    ASSERT_EQ_FMT((size_t)0, locals, "%zu");
    ASSERT_EQ_FMT((size_t)1, said_since(mark, "the kernel has no addrtype match"), "%zu");
    PASS();
}

enum { TABLES = 6 };

typedef struct {
    char *text[TABLES];
} tables_t;

static tables_t tables_of(tun_rig_t *r) {
    return (tables_t){{firc_fake_ipt_print(r->fake, "mangle"), firc_fake_ipt_print(r->fake, "nat"),
                       firc_fake_ipt_print(r->fake, "filter"), firc_fake_ipt_print(r->fake, "raw_out"),
                       firc_fake_ipt_print(r->fake6, "mangle"), firc_fake_ipt_print(r->fake6, "raw_out")}};
}

static bool tables_same(tables_t *a, tables_t *b) {
    bool same = true;
    for (size_t i = 0; i < TABLES; i++) {
        same = same && a->text[i] != NULL && b->text[i] != NULL && strcmp(a->text[i], b->text[i]) == 0;
        free(b->text[i]);
        b->text[i] = NULL;
    }
    return same;
}

static void tables_free(tables_t *t) {
    for (size_t i = 0; i < TABLES; i++) { free(t->text[i]); }
}

static firc_err_t switch_dscp(tun_rig_t *r, uint8_t tag, bool on) {
    firc_ruleset_t *rs = firc_app_find_group_by_id(r->app, tag_id(tag));
    firc_group_t *g = firc_ruleset_group_mut(rs);
    firc_rule_t *last = g->n_rules > 0 ? g->rules[g->n_rules - 1] : NULL;
    if (last == NULL || strcmp(last->type, FIRC_RULE_DSCP) != 0) {
        last = a_rule(FIRC_RULE_DSCP, "46");
        firc_group_add_rule(g, last);
    }
    last->enable = on;
    firc_err_t err = firc_app_sync_group(r->app, rs);
    return err == FIRC_OK ? firc_app_rebuild_netfilter(r->app, NULL) : err;
}

static bool dscp_rig_up(tun_rig_t *r, const char *lack) {
    g_rig_v6 = g_rig_raw = true;
    bool up = tun_rig_up_lacking(r, false, lack, 0);
    g_rig_v6 = g_rig_raw = false;
    return up;
}

static bool two_groups_on_one_tunnel(tun_rig_t *r) {
    firc_ip_t f1 = {{0}, 0}, f2 = {{0}, 0};
    if (!add_tun_group(r, 1, "tunvless3", "a.example", "0.0.0.0/0", &f1) ||
        !add_tun_group(r, 2, "tunvless3", "b.example", NULL, &f2)) {
        return false;
    }
    set_port(r, 3, 3603);
    return firc_app_rebuild_netfilter(r->app, NULL) == FIRC_OK;
}

TEST a_dscp_rule_adds_its_lines_and_leaves_none_behind(void) {
    tun_rig_t r;
    ASSERT(dscp_rig_up(&r, NULL));
    ASSERT(two_groups_on_one_tunnel(&r));
    tables_t before = tables_of(&r);
    size_t redirects = rule_count(r.fake, "nat", "FIRC_REDIR");
    ASSERT_EQ(FIRC_OK, switch_dscp(&r, 2, false));
    tables_t off = tables_of(&r);
    ASSERTm("a rule switched off adds nothing", tables_same(&before, &off));

    ASSERT_EQ(FIRC_OK, switch_dscp(&r, 2, true));
    firc_fake_ipt_t *const fakes[] = {r.fake, r.fake6};
    for (size_t i = 0; i < 2; i++) {
        firc_ipt_rule_t *const *rules = NULL;
        size_t n = 0;
        ASSERT(firc_fake_ipt_get_rules(fakes[i], "mangle", "FIRC_GROUPS", &rules, &n));
        ASSERT_EQ_FMTm("the jump, the return, two groups", (size_t)4, n, "%zu");
        ASSERT_STR_EQ("FIRC_DSCP", rules[0]->parts[1]);
        ASSERT_EQ_FMT((size_t)2, rules_with(fakes[i], "FIRC_DSCP", "0x2e"), "%zu");
        char *guard = firc_fake_ipt_print(fakes[i], "raw_out"), held[96], own[96];
        snprintf(own, sizeof(own), "-A FIRC_02020202G -m connmark --mark 0x%x/0x40ff0000 -j DROP",
                 FIRC_MARK_HANDLED | firc_ruleset_mark_field(firc_app_find_group_by_id(r.app, tag_id(2))));
        snprintf(held, sizeof(held), "-A FIRC_02020202G -m dscp --dscp 0x2e -j DROP");
        ASSERT(guard != NULL);
        ASSERTm("the guard holds the group's connections", strstr(guard, own) != NULL);
        ASSERTm("and its new ones", strstr(guard, held) != NULL);
        free(guard);
    }
    ASSERT_EQ_FMTm("two chunks and the pool", redirects + 3, rule_count(r.fake, "nat", "FIRC_REDIR"), "%zu");

    ASSERT_EQ(FIRC_OK, switch_dscp(&r, 2, false));
    off = tables_of(&r);
    ASSERTm("nothing is left of it", tables_same(&before, &off));
    tables_free(&before);
    tun_rig_down(&r);
    PASS();
}

TEST a_kernel_without_dscp_writes_the_rest_and_says_so_once(void) {
    tun_rig_t r;
    firc_event_reset_for_test();
    ASSERT(dscp_rig_up(&r, "dscp"));
    ASSERT(two_groups_on_one_tunnel(&r));
    tables_t before = tables_of(&r);
    uint64_t mark = said_mark();
    ASSERT_EQ(FIRC_OK, switch_dscp(&r, 2, true));
    ASSERT_EQ(FIRC_OK, firc_app_rebuild_netfilter(r.app, NULL));
    tables_t after = tables_of(&r);
    ASSERT(tables_same(&before, &after));
    ASSERT_EQ_FMT((size_t)1, said_since(mark, "the kernel has no dscp match"), "%zu");
    tables_free(&before);
    tun_rig_down(&r);
    PASS();
}

static size_t warned(const char *needle) {
    static firc_event_t ev[256];
    uint64_t next = 0, dropped = 0;
    size_t n = firc_event_read(0, ev, sizeof(ev) / sizeof(ev[0]), &next, &dropped), c = 0;
    for (size_t i = 0; i < n; i++) {
        if (ev[i].kind == FIRC_EVENT_LOG && ev[i].u.log.level == FIRC_LOG_WARN &&
            strstr(ev[i].u.log.text, needle) != NULL) {
            c++;
        }
    }
    return c;
}

TEST a_failed_route_read_keeps_the_wans_and_says_so(void) {
    tun_rig_t r;
    ASSERT(wan_rig_up(&r));
    wan_default(&r, AF_INET, RT_TABLE_MAIN, IF_PPP0);
    ASSERT(firc_app_refresh_wans(r.app));
    fake_rtnl_clear_routes(r.kernel);
    wan_default(&r, AF_INET, RT_TABLE_MAIN, IF_NWG2);
    static const uint16_t reads[] = {RTM_GETROUTE, RTM_GETLINK};
    for (size_t i = 0; i < 2; i++) {
        fake_rtnl_fail_next_of(r.kernel, reads[i], EPERM);
        ASSERT_FALSE(firc_app_refresh_wans(r.app));
        ASSERT_EQ(FIRC_OK, firc_app_rebuild_netfilter(r.app, NULL));
        ASSERT_EQ_FMT((size_t)1, wan_returns(&r, 1, "ppp0"), "%zu");
        ASSERT_EQ_FMT((size_t)0, wan_returns(&r, 1, "nwg2"), "%zu");
        ASSERT_EQ_FMT((size_t)1, warned("the interfaces known before stay"), "%zu");
    }
    ASSERT_EQ_FMT((size_t)2, said_since(0, "the interfaces known before stay"), "%zu");
    ASSERT(firc_app_refresh_wans(r.app));
    ASSERT_EQ_FMT((size_t)1, said_since(0, "recovered after 2 failures"), "%zu");
    ASSERT_EQ(FIRC_OK, firc_app_rebuild_netfilter(r.app, NULL));
    ASSERT_EQ_FMT((size_t)0, wan_returns(&r, 1, "ppp0"), "%zu");
    ASSERT_EQ_FMT((size_t)1, wan_returns(&r, 1, "nwg2"), "%zu");
    wan_rig_down(&r);
    PASS();
}

TEST a_wan_whose_link_is_down_is_still_returned_for(void) {
    tun_rig_t r;
    ASSERT(wan_rig_up(&r));
    wan_default(&r, AF_INET, RT_TABLE_MAIN, IF_PPP0);
    ASSERT_EQ(FIRC_OK, firc_app_start_netfilter_committer(r.app));
    bool read = firc_app_refresh_wans(r.app);
    uint64_t asked = passes_asked(&r);
    fake_rtnl_clear_routes(r.kernel);
    fake_rtnl_set_link_flags(r.kernel, 0);
    bool reread = firc_app_refresh_wans(r.app);
    uint64_t asked_after = passes_asked(&r);
    firc_app_stop_netfilter_committer(r.app);
    ASSERT(read && reread);
    ASSERT_EQ_FMT((unsigned long long)asked, (unsigned long long)asked_after, "%llu");
    ASSERT_EQ(FIRC_OK, firc_app_rebuild_netfilter(r.app, NULL));
    ASSERT_EQ_FMT((size_t)1, wan_returns(&r, 1, "ppp0"), "%zu");
    fake_rtnl_set_link_flags(r.kernel, 0x1);
    ASSERT(firc_app_refresh_wans(r.app));
    ASSERT_EQ(FIRC_OK, firc_app_rebuild_netfilter(r.app, NULL));
    ASSERT_EQ_FMT((size_t)0, wan_returns(&r, 1, "ppp0"), "%zu");
    wan_rig_down(&r);
    PASS();
}

TEST a_failed_look_at_a_known_wan_keeps_it(void) {
    tun_rig_t r;
    ASSERT(wan_rig_up(&r));
    wan_default(&r, AF_INET, RT_TABLE_MAIN, IF_PPP0);
    ASSERT(firc_app_refresh_wans(r.app));
    fake_rtnl_clear_routes(r.kernel);
    fake_rtnl_fail_next_of(r.kernel, RTM_GETLINK, EPERM);
    ASSERT_FALSE(firc_app_refresh_wans(r.app));
    ASSERT_FALSE(fake_rtnl_failure_armed(r.kernel));
    ASSERT_EQ(FIRC_OK, firc_app_rebuild_netfilter(r.app, NULL));
    ASSERT_EQ_FMT((size_t)1, wan_returns(&r, 1, "ppp0"), "%zu");
    wan_rig_down(&r);
    PASS();
}

TEST a_vanished_wan_gives_way_to_sixteen_live_ones(void) {
    tun_rig_t r;
    ASSERT(wan_rig_up(&r));
    wan_default(&r, AF_INET, RT_TABLE_MAIN, IF_PPP0);
    ASSERT(firc_app_refresh_wans(r.app));
    fake_rtnl_clear_routes(r.kernel);
    wan_link(&r, false);
    char name[16];
    for (int i = 0; i < 16; i++) {
        snprintf(name, sizeof(name), "wan%02d", i);
        fake_rtnl_name_link(r.kernel, 100 + i, name);
        wan_default(&r, AF_INET, 16384u + (uint32_t)i, 100u + (uint32_t)i);
    }
    ASSERT(firc_app_refresh_wans(r.app));
    ASSERT_EQ(FIRC_OK, firc_app_rebuild_netfilter(r.app, NULL));
    for (int i = 0; i < 16; i++) {
        snprintf(name, sizeof(name), "wan%02d", i);
        ASSERT_EQ_FMT((size_t)1, wan_returns(&r, 1, name), "%zu");
    }
    ASSERT_EQ_FMT((size_t)0, wan_returns(&r, 1, "ppp0"), "%zu");
    ASSERT_EQ_FMT((size_t)1, said_since(0, "wan13, wan14, wan15; an interface listed in app.link is exempt"), "%zu");
    wan_rig_down(&r);
    PASS();
}

static tun_rig_t *g_race_rig;
static bool g_race_done;

static void move_filter_once(void *ud, const char *table) {
    (void)ud;
    if (g_race_done || strcmp(table, "filter") != 0) { return; }
    g_race_done = true;
    const char *const *bridge[] = {w_accept_s, w_accept_d, w_accept_s};
    const size_t bl[] = {4, 4, 4};
    (void)seed(g_race_rig, "@Bridge0", bridge, bl, 3);
}

/* Catches: a filter table that moved during the list read folded into "unreadable" (REDIR off and an ERR) instead of the pass starting over. */
TEST a_moved_filter_table_restarts_the_pass(void) {
    firc_event_reset_for_test();
    tun_rig_t r;
    firc_ip_t f1 = {{0}, 0};
    ASSERT(tun_rig_up(&r));
    ASSERT(add_tun_group(&r, 1, "tunvless3", "a.example", NULL, &f1));
    set_port(&r, 3, 3603);
    ASSERT(seed_lists(&r, true));
    g_race_rig = &r;
    g_race_done = false;
    uint64_t mark = said_mark();
    firc_fake_xt_on_read(firc_fake_ipt_xt(r.fake), move_filter_once, NULL);
    ASSERT_EQ(FIRC_ERR_AGAIN, firc_app_rebuild_netfilter(r.app, NULL));
    firc_fake_xt_on_read(firc_fake_ipt_xt(r.fake), NULL, NULL);
    ASSERT_EQ(FIRC_OK, firc_app_rebuild_netfilter(r.app, NULL));
    ASSERT_EQ_FMT((size_t)1, returns_for(&r, "ppp0"), "%zu");
    ASSERT_EQ_FMT((size_t)0, said_since(mark, "kernel TCP cannot read"), "%zu");
    tun_rig_down(&r);
    PASS();
}

TEST no_redirected_group_reads_no_list(void) {
    tun_rig_t r;
    firc_ip_t f1 = {{0}, 0};
    ASSERT(tun_rig_up(&r));
    ASSERT(add_tun_group(&r, 1, "tunvless3", "a.example", NULL, &f1));
    ASSERT(seed_lists(&r, true));
    size_t before = firc_fake_xt_reads(firc_fake_ipt_xt(r.fake));
    ASSERT_EQ(FIRC_OK, firc_app_rebuild_netfilter(r.app, NULL));
    size_t plain = firc_fake_xt_reads(firc_fake_ipt_xt(r.fake)) - before;
    set_port(&r, 3, 3603);
    before = firc_fake_xt_reads(firc_fake_ipt_xt(r.fake));
    ASSERT_EQ(FIRC_OK, firc_app_rebuild_netfilter(r.app, NULL));
    size_t redirected = firc_fake_xt_reads(firc_fake_ipt_xt(r.fake)) - before;
    ASSERT_EQ_FMT(plain + 1, redirected, "%zu");
    set_port(&r, 3, 0);
    ASSERT_EQ(FIRC_OK, firc_app_rebuild_netfilter(r.app, NULL));
    ASSERT_EQ_FMT((size_t)0, firc_app_ktcp_skipped(r.app, false)->n, "%zu");
    tun_rig_down(&r);
    PASS();
}

/* Catches: a rewritten nat left without DNSOR, REDIR or their jumps, a jump put back twice, or REDIR behind DNAT. */
TEST rebuild_restores_the_table_after_a_wipe(void) {
    tun_rig_t r;
    firc_ip_t f1 = {{0}, 0};
    ASSERT(tun_rig_up(&r));
    ASSERT(add_tun_group(&r, 1, "tunvless3", "a.example", NULL, &f1));
    set_port(&r, 3, 3603);
    ASSERT_EQ(FIRC_OK, firc_app_rebuild_netfilter(r.app, NULL));
    ASSERT(chain_has_rule(r.fake, "nat", "PREROUTING", k_remap_jump, 2));
    ASSERT_EQ_FMT((size_t)1, redir_jumps(&r), "%zu");

    firc_fake_ipt_reset(r.fake);
    seed_foreign_rules(r.fake);
    ASSERT_FALSE(firc_fake_ipt_chain_exists(r.fake, "nat", "FIRC_DNSOR"));
    ASSERT_FALSE(firc_fake_ipt_chain_exists(r.fake, "nat", "FIRC_REDIR"));

    for (int i = 0; i < 2; i++) {
        ASSERT_EQ(FIRC_OK, firc_app_rebuild_netfilter(r.app, NULL));
        ASSERT(firc_fake_ipt_chain_exists(r.fake, "nat", "FIRC_DNSOR"));
        ASSERT_EQ_FMT((size_t)1, count_rule(r.fake, "nat", "PREROUTING", k_remap_jump, 2), "%zu");
        ASSERT_EQ_FMT((size_t)1, redirects_of(&r, 1, 3603), "%zu");
        ASSERT_EQ_FMT((size_t)1, redir_jumps(&r), "%zu");
        size_t redir_at = index_of_jump(&r, "FIRC_REDIR"), dnat_at = index_of_jump(&r, "FIRC_DNAT");
        ASSERT(dnat_at != SIZE_MAX);
        ASSERT_LT(redir_at, dnat_at);
    }
    tun_rig_down(&r);
    PASS();
}

GREATEST_MAIN_DEFS();

int main(int argc, char **argv) {
    GREATEST_MAIN_BEGIN();
    RUN_TEST(rebuild_restores_the_table_after_a_wipe);
    RUN_TEST(rebuild_does_not_duplicate_jumps);
    RUN_TEST(rebuild_drops_chains_left_by_a_previous_run);
    RUN_TEST(rebuild_keeps_other_writers_rules);
    RUN_TEST(rebuild_aborts_on_a_raised_cancel);
    RUN_TEST(a_pass_writes_the_dnat_chain_and_commits_the_pool);
    RUN_TEST(an_incremental_pass_sweeps_a_table_moved_since_its_write);
    RUN_TEST(a_foreign_write_shows_as_a_moved_table_until_the_next_pass);
    RUN_TEST(a_table_firc_never_wrote_has_not_moved);
    RUN_TEST(port_remap_uses_the_configured_chain_prefix);
    RUN_TEST(a_new_link_address_is_caught_by_the_next_pass);
    RUN_TEST(a_moved_link_address_leaves_no_rule_for_the_old_one);
    RUN_TEST(an_address_moved_while_dns_was_down_is_the_one_armed);
    RUN_TEST(the_last_link_address_going_empties_the_chain_and_keeps_the_jump);
    RUN_TEST(a_change_in_the_second_address_is_seen_and_both_are_written);
    RUN_TEST(an_ipv6_change_past_the_fourth_byte_is_a_change);
    RUN_TEST(the_same_bytes_in_another_family_are_a_change);
    RUN_TEST(the_same_link_addresses_report_no_change);
    RUN_TEST(a_change_takes_the_netfilter_lock_once_and_the_same_addresses_never);
    RUN_TEST(the_committer_writes_a_new_link_address_by_itself);
    RUN_TEST(the_same_addresses_ask_for_no_pass);
    RUN_TEST(an_event_on_another_interface_reads_no_addresses);
    RUN_TEST(a_re_read_of_everything_needs_no_interface_name);
    RUN_TEST(a_failed_re_read_keeps_the_old_addresses);
    RUN_TEST(a_daemon_without_the_redirect_ignores_link_events);
    RUN_TEST(collection_reads_every_address_of_a_link_and_only_its_own);
    RUN_TEST(collection_holds_more_addresses_than_its_first_allocation);
    RUN_TEST(a_link_that_does_not_exist_is_skipped_and_named_in_the_log);
    RUN_TEST(a_missing_link_is_not_logged_again_while_nothing_changes);
    RUN_TEST(a_link_losing_its_address_is_logged_when_it_happens);
    RUN_TEST(only_links_that_do_not_exist_collect_nothing);
    RUN_TEST(a_failed_read_of_the_interfaces_is_an_error);
    RUN_TEST(the_remap_enables_after_the_start_clean_and_the_barrier);
    RUN_TEST(destroying_the_app_takes_the_dnat_chain_back);
    RUN_TEST(a_pass_puts_the_pool_reject_barrier_first_in_forward);
    RUN_TEST(a_full_pass_is_one_write_per_table);
    RUN_TEST(a_full_pass_puts_the_barrier_back_first);
    RUN_TEST(the_stop_keeps_only_the_barrier);
    RUN_TEST(the_clean_with_the_pool_keeps_the_barrier);
    RUN_TEST(the_purge_takes_the_barrier_as_well);
    RUN_TEST(a_full_pass_clears_the_flows_of_the_window_it_opened);
    RUN_TEST(an_incremental_pass_opens_no_window_and_clears_nothing);
    RUN_TEST(the_sweep_also_happens_when_the_pass_is_reported_through_the_loop);
    RUN_TEST(a_full_pass_reads_every_table_again);
    RUN_TEST(a_pass_after_the_firmware_rewrote_nat_writes_it_back);
    RUN_TEST(a_full_pass_after_the_firmware_rewrote_filter_puts_the_barrier_back);
    RUN_TEST(a_sweep_that_could_not_finish_waits_for_the_next_full_pass);
    RUN_TEST(an_incremental_pass_reported_through_the_loop_clears_nothing);
    RUN_TEST(a_refused_nat_sweep_leaves_the_marks);
    RUN_TEST(the_start_clean_retries_a_lost_race);
    RUN_TEST(the_start_clean_does_not_retry_a_refusal);
    RUN_TEST(a_tunnel_group_with_a_port_gets_its_redirect);
    RUN_TEST(a_pass_over_the_same_pool_and_groups_walks_no_addresses);
    RUN_TEST(a_moved_address_of_the_same_group_is_written_and_pushed);
    RUN_TEST(a_group_leaving_over_the_same_pool_takes_its_addresses_along);
    RUN_TEST(a_tunnel_device_change_over_the_same_pool_moves_its_pairs);
    RUN_TEST(a_refused_pass_walks_the_addresses_again);
    RUN_TEST(no_port_no_redirect_and_dnat_stays);
    RUN_TEST(a_left_out_group_gets_no_redirect);
    RUN_TEST(a_missing_redirect_target_keeps_nat_written);
    RUN_TEST(a_refused_redirect_keeps_nat_written);
    RUN_TEST(a_missing_addrtype_match_keeps_nat_written);
    RUN_TEST(denying_segments_keep_the_tun_path);
    RUN_TEST(the_skip_list_reaches_the_loop_with_the_report);
    RUN_TEST(an_out_only_deny_keeps_its_segment_off_redir);
    RUN_TEST(the_return_follows_the_list_at_the_next_full_pass);
    RUN_TEST(an_unreadable_acl_stages_no_redirect);
    RUN_TEST(a_deny_without_an_exact_iface_stages_no_redirect);
    RUN_TEST(a_moved_filter_table_restarts_the_pass);
    RUN_TEST(no_redirected_group_reads_no_list);
    RUN_TEST(an_unreadable_list_says_acl_through_the_loop);
    RUN_TEST(a_deny_without_an_exact_iface_says_acl);
    RUN_TEST(a_missing_redirect_target_says_kernel);
    RUN_TEST(a_refused_redirect_says_refused);
    RUN_TEST(no_redirected_group_says_no_reason);
    RUN_TEST(a_default_route_puts_its_device_in_every_groups_chain);
    RUN_TEST(the_home_segment_and_app_link_are_never_a_wan);
    RUN_TEST(a_wan_that_vanished_is_still_returned_for);
    RUN_TEST(an_unmoved_default_route_asks_for_no_pass);
    RUN_TEST(a_network_of_the_router_asks_for_a_pass_only_under_a_wide_rule);
    RUN_TEST(a_network_of_the_router_is_one_the_firmware_calls_its_own);
    RUN_TEST(an_interface_without_carrier_stays_a_network_of_the_router);
    RUN_TEST(a_kernel_without_addrtype_still_writes_the_subnet_rules);
    RUN_TEST(a_dscp_rule_adds_its_lines_and_leaves_none_behind);
    RUN_TEST(a_kernel_without_dscp_writes_the_rest_and_says_so_once);
    RUN_TEST(a_router_past_the_cap_of_networks_is_said_once);
    RUN_TEST(a_pass_that_writes_the_marks_ends_the_flows_that_went_past_them);
    RUN_TEST(a_network_coming_back_ends_the_flows_its_group_took_meanwhile);
    RUN_TEST(a_sweep_that_failed_is_repeated_by_the_next_pass);
    RUN_TEST(a_sweep_that_failed_is_repeated_without_a_pass);
    RUN_TEST(a_device_the_table_did_not_know_is_looked_at_once_more);
    RUN_TEST(a_set_that_took_a_new_prefix_is_a_reason_to_look);
    RUN_TEST(a_group_whose_set_is_not_written_ends_nothing);
    RUN_TEST(a_group_the_kernel_refused_ends_nothing);
    RUN_TEST(a_group_whose_selector_is_not_published_ends_nothing);
    RUN_TEST(marks_written_in_ipv6_alone_are_a_reason_to_look);
    RUN_TEST(interface_addresses_lose_their_label_and_gain_their_far_end);
    RUN_TEST(a_failed_route_read_keeps_the_wans_and_says_so);
    RUN_TEST(a_wan_whose_link_is_down_is_still_returned_for);
    RUN_TEST(a_failed_look_at_a_known_wan_keeps_it);
    RUN_TEST(a_vanished_wan_gives_way_to_sixteen_live_ones);
    GREATEST_MAIN_END();
}
