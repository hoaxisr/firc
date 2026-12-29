#include "greatest.h"

#include <errno.h>
#include <netinet/in.h>
#include <string.h>
#include <sys/socket.h>

#include "fake_conntrack.h"
#include "firc/misrouted.h"

#define V6(...) (const uint8_t[16]) { __VA_ARGS__ }

static const uint8_t k_pc[4] = {192, 168, 1, 10}, k_wan[4] = {203, 0, 113, 7}, k_tun[4] = {10, 98, 0, 2};
static const uint8_t k_covered[4] = {93, 184, 216, 34};
static const uint8_t k_pc6[16] = {0xfd, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x10};
static const uint8_t k_tun6[16] = {0xfd, 0x98, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2};
static const uint8_t k_covered6[16] = {0x20, 0x01, 0x0d, 0xb8, 0, 5, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1};

static const firc_ifaddr_t k_addrs[] = {
    {"br0", AF_INET, 24, false, {192, 168, 1, 1}, false},
    {"br1", AF_INET, 24, false, {192, 168, 2, 1}, false},
    {"ppp0", AF_INET, 32, false, {203, 0, 113, 7}, false},
    {"nwg8", AF_INET, 32, false, {10, 98, 0, 2}, false},
    {"br0", AF_INET6, 64, false, {0xfd, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1}, false},
    {"br0", AF_INET6, 64, false, {0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1}, false},
    {"br1", AF_INET6, 64, false, {0xfd, 0, 0, 2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1}, false},
    {"ppp0", AF_INET6, 64, false, {0x20, 0x01, 0x0d, 0xb8, 0, 9, 0, 0, 0, 0, 0, 0, 0, 0, 0, 7}, false},
    {"nwg8", AF_INET6, 128, false, {0xfd, 0x98, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2}, false},
};
enum { N_ADDRS = sizeof(k_addrs) / sizeof(k_addrs[0]) };
static const firc_nf_wans_t k_wans = {.name = {"ppp0"}, .n = 1};
static const firc_ipv4_subnet_t k_sub4[] = {{{10, 1, 0, 0}, 16, 0, ""}, {{93, 184, 216, 0}, 24, 0, ""}};
static const firc_ipv6_subnet_t k_sub6[] = {{{0x20, 0x01, 0x0d, 0xb8, 0, 5}, 48, 0, ""}};
static const firc_ipv4_subnet_t k_all4[] = {{{0}, 0, 0, ""}};
static const firc_ipv6_subnet_t k_all6[] = {{{0}, 0, 0, ""}};

typedef struct {
    fake_ct_t *kernel;
    firc_ct_t *ct;
    firc_misrouted_group_t group[2];
    firc_misrouted_t m;
    firc_nf_nets_t nets;
    size_t unsure;
} fx_t;

static bool not_a_wan(void *ud, const char *iface, bool peer) {
    (void)ud;
    (void)peer;
    return strcmp(iface, "ppp0") != 0;
}

static bool nets_of(fx_t *f, const firc_ifaddr_t *addrs, size_t n) {
    bool fit = false;
    return firc_nf_nets_from(addrs, n, not_a_wan, NULL, NULL, &f->nets, &fit) == FIRC_OK && fit;
}

static bool up(fx_t *f) {
    memset(f, 0, sizeof(*f));
    f->group[0] = (firc_misrouted_group_t){.iface = "nwg8", .v4 = k_sub4, .n4 = 2, .v6 = k_sub6, .n6 = 1};
    f->m = (firc_misrouted_t){.groups = f->group, .n_groups = 1, .addrs = k_addrs,
                              .n_addrs = sizeof(k_addrs) / sizeof(k_addrs[0]), .wans = &k_wans, .nets = &f->nets};
    f->kernel = fake_ct_start(&f->ct);
    return nets_of(f, k_addrs, N_ADDRS) && f->nets.n == 4 && f->kernel != NULL;
}

static void down(fx_t *f) {
    firc_ct_close(f->ct);
    fake_ct_stop(f->kernel);
}

static void group_of_everything(fx_t *f) {
    f->group[0] = (firc_misrouted_group_t){.iface = "nwg8", .v4 = k_all4, .n4 = 1, .v6 = k_all6, .n6 = 1};
}

static void flow4(fx_t *f, const uint8_t *src, const uint8_t *dst, const uint8_t *left_as, uint32_t mark) {
    fake_ct_add(f->kernel, AF_INET, src, dst, dst, mark);
    fake_ct_last_left_as(f->kernel, left_as);
}

static void flow6(fx_t *f, const uint8_t *src, const uint8_t *dst, const uint8_t *left_as, uint32_t mark) {
    fake_ct_add(f->kernel, AF_INET6, src, dst, dst, mark);
    fake_ct_last_left_as(f->kernel, left_as);
}

static size_t swept(fx_t *f) {
    size_t n = 99;
    return firc_misrouted_sweep(f->ct, &f->m, &n, &f->unsure) == FIRC_OK ? n : 99;
}

TEST a_flow_a_rule_covers_goes_when_it_left_by_the_wan(void) {
    fx_t f;
    ASSERT(up(&f));
    static const uint8_t other[4] = {93, 184, 217, 34}, in_tunnel[4] = {93, 184, 216, 35}, marked[4] = {10, 1, 255, 255};
    flow4(&f, k_pc, k_covered, k_wan, 0);
    flow4(&f, k_pc, marked, k_wan, 0x40010000);
    flow4(&f, k_pc, other, k_wan, 0);
    flow4(&f, k_pc, in_tunnel, k_tun, 0x40010000);
    ASSERT_EQ_FMT((size_t)2, swept(&f), "%zu");
    ASSERT(fake_ct_deleted(f.kernel, k_covered, 4));
    ASSERTm("a mark does not move a flow that is already out", fake_ct_deleted(f.kernel, marked, 4));
    ASSERT_EQ_FMTm("nothing is left to do", (size_t)0, swept(&f), "%zu");
    down(&f);
    PASS();
}

TEST a_rule_of_ports_takes_only_its_ports(void) {
    static const firc_ipv4_subnet_t rule[] = {{{8, 8, 0, 0}, 16, IPPROTO_UDP, "53,1000:2000"}};
    static const struct {
        uint8_t proto;
        uint16_t port;
        bool goes;
    } k[] = {{IPPROTO_UDP, 53, true},    {IPPROTO_UDP, 1000, true},  {IPPROTO_UDP, 2000, true}, {IPPROTO_UDP, 2001, false},
             {IPPROTO_UDP, 999, false},  {IPPROTO_UDP, 54, false},   {IPPROTO_TCP, 53, false}};
    fx_t f;
    ASSERT(up(&f));
    f.group[0].v4 = rule;
    f.group[0].n4 = 1;
    for (uint8_t i = 0; i < 7; i++) {
        const uint8_t dst[4] = {8, 8, 1, i};
        flow4(&f, k_pc, dst, k_wan, 0);
        fake_ct_last_goes_to(f.kernel, k[i].proto, k[i].port);
    }
    const uint8_t outside[4] = {8, 9, 1, 1};
    flow4(&f, k_pc, outside, k_wan, 0);
    fake_ct_last_goes_to(f.kernel, IPPROTO_UDP, 53);
    ASSERT_EQ_FMT((size_t)3, swept(&f), "%zu");
    for (uint8_t i = 0; i < 7; i++) {
        const uint8_t dst[4] = {8, 8, 1, i};
        ASSERT_EQ(k[i].goes, fake_ct_deleted(f.kernel, dst, 4));
    }
    down(&f);
    PASS();
}

TEST a_protocol_rule_without_ports_takes_every_port_of_it(void) {
    static const firc_ipv4_subnet_t rule[] = {{{8, 8, 0, 0}, 16, IPPROTO_UDP, ""}};
    static const uint8_t udp[4] = {8, 8, 1, 1}, tcp[4] = {8, 8, 1, 2};
    fx_t f;
    ASSERT(up(&f));
    f.group[0].v4 = rule;
    f.group[0].n4 = 1;
    flow4(&f, k_pc, udp, k_wan, 0);
    fake_ct_last_goes_to(f.kernel, IPPROTO_UDP, 47002);
    flow4(&f, k_pc, tcp, k_wan, 0);
    ASSERT_EQ_FMT((size_t)1, swept(&f), "%zu");
    ASSERT(fake_ct_deleted(f.kernel, udp, 4));
    down(&f);
    PASS();
}

TEST an_ipv6_flow_never_rewritten_did_not_go_by_the_group(void) {
    fx_t f;
    ASSERT(up(&f));
    uint8_t marked[16], tunnel[16], other[16];
    memcpy(marked, k_covered6, 16);
    memcpy(tunnel, k_covered6, 16);
    memcpy(other, k_covered6, 16);
    marked[15] = 2;
    tunnel[15] = 3;
    other[5] = 6;
    flow6(&f, k_pc6, k_covered6, k_pc6, 0);
    flow6(&f, k_pc6, marked, k_pc6, 0x40010000);
    flow6(&f, k_pc6, tunnel, k_tun6, 0x40010000);
    flow6(&f, k_pc6, other, k_pc6, 0);
    ASSERT_EQ_FMT((size_t)2, swept(&f), "%zu");
    ASSERT(fake_ct_deleted(f.kernel, k_covered6, 16));
    ASSERT(fake_ct_deleted(f.kernel, marked, 16));
    down(&f);
    PASS();
}

TEST traffic_a_rule_of_everything_does_not_steer_is_left_alone(void) {
    static const uint8_t lan2[4] = {192, 168, 2, 20}, remote[4] = {198, 51, 100, 9}, site[4] = {1, 1, 1, 1};
    static const uint8_t mcast[4] = {239, 255, 255, 250}, router[4] = {192, 168, 1, 1}, local[4] = {127, 0, 0, 1};
    fx_t f;
    ASSERT(up(&f));
    group_of_everything(&f);
    flow4(&f, k_pc, lan2, k_pc, 0);
    flow4(&f, k_pc, lan2, router, 0);
    flow4(&f, k_pc, router, k_pc, 0);
    flow4(&f, k_pc, k_wan, k_pc, 0);
    flow4(&f, k_pc, mcast, k_pc, 0);
    flow4(&f, remote, lan2, remote, 0);
    flow4(&f, remote, site, k_wan, 0);
    flow4(&f, k_wan, site, k_wan, 0);
    flow4(&f, router, site, k_wan, 0);
    flow4(&f, k_pc, site, k_wan, 0x40000000);
    flow4(&f, k_pc, site, k_wan, 0x4ffffaaa);
    fake_ct_add(f.kernel, AF_INET, k_pc, site, local, 0x40010000);
    flow6(&f, k_pc6, V6(0xfd, 0, 0, 2, [15] = 9), k_pc6, 0);
    flow6(&f, k_pc6, V6(0xff, 2, [15] = 0xfb), k_pc6, 0);
    flow6(&f, V6(0xfe, 0x80, [15] = 5), V6(0xfe, 0x80, [15] = 6), V6(0xfe, 0x80, [15] = 5), 0);
    flow6(&f, V6(0x20, 1, 0xd, 0xb8, 0, 9, [15] = 8), k_pc6, V6(0x20, 1, 0xd, 0xb8, 0, 9, [15] = 8), 0);
    ASSERT_EQ_FMT((size_t)0, swept(&f), "%zu");
    flow4(&f, k_pc, k_covered, k_wan, 0xffffaaa);
    flow6(&f, k_pc6, k_covered6, k_pc6, 0);
    ASSERT_EQ_FMTm("a device of a firmware policy is steered like any other", (size_t)2, swept(&f), "%zu");
    down(&f);
    PASS();
}

TEST a_flow_to_the_lan_that_a_rule_names_goes(void) {
    static const firc_ipv4_subnet_t lan2[] = {{{192, 168, 2, 0}, 24, 0, ""}};
    static const firc_ipv6_subnet_t all_and_lan2[] = {{{0}, 0, 0, ""}, {{0xfd, 0, 0, 2}, 64, 0, ""}};
    static const uint8_t b[4] = {192, 168, 2, 20}, home[4] = {192, 168, 1, 20};
    static const uint8_t b6[16] = {0xfd, 0, 0, 2, [15] = 9}, home6[16] = {0xfd, 0, 0, 1, [15] = 9};
    fx_t f;
    ASSERT(up(&f));
    group_of_everything(&f);
    f.group[0].v6 = all_and_lan2;
    f.group[0].n6 = 2;
    f.group[1] = (firc_misrouted_group_t){.iface = "nwg9", .v4 = lan2, .n4 = 1};
    f.m.n_groups = 2;
    flow4(&f, k_pc, b, k_pc, 0);
    flow4(&f, k_pc, home, k_pc, 0);
    flow6(&f, k_pc6, b6, k_pc6, 0);
    flow6(&f, k_pc6, home6, k_pc6, 0);
    ASSERT_EQ_FMT((size_t)2, swept(&f), "%zu");
    ASSERTm("the next group's rule for the network owns it", fake_ct_deleted(f.kernel, b, 4));
    ASSERTm("the group's own rule for the network beats its ::/0", fake_ct_deleted(f.kernel, b6, 16));
    down(&f);
    PASS();
}

TEST a_flow_the_group_took_before_its_network_came_back_goes(void) {
    static const uint8_t b[4] = {192, 168, 2, 20}, b6[16] = {0xfd, 0, 0, 2, [15] = 9};
    fx_t f;
    ASSERT(up(&f));
    group_of_everything(&f);
    f.group[0].mark = 0x00010000;
    flow4(&f, k_pc, b, k_tun, 0x40010000);
    flow6(&f, k_pc6, b6, k_tun6, 0x40010000);
    ASSERT_EQ_FMT((size_t)2, swept(&f), "%zu");
    ASSERT(fake_ct_deleted(f.kernel, b, 4));
    ASSERT(fake_ct_deleted(f.kernel, b6, 16));
    down(&f);
    PASS();
}

TEST the_routers_own_marked_flow_to_a_network_stays(void) {
    static const uint8_t b[4] = {192, 168, 2, 20};
    fx_t f;
    ASSERT(up(&f));
    group_of_everything(&f);
    f.group[0].mark = 0x00010000;
    flow4(&f, k_tun, b, k_tun, 0x40010000);
    ASSERT_EQ_FMT((size_t)0, swept(&f), "%zu");
    down(&f);
    PASS();
}

TEST a_marked_flow_that_still_belongs_to_its_rule_stays(void) {
    static const firc_ipv4_subnet_t lans_and_lan2[] = {{{192, 168, 0, 0}, 16, 0, ""},
                                                       {{192, 168, 2, 0}, 24, IPPROTO_UDP, ""},
                                                       {{198, 0, 0, 0}, 8, 0, ""}};
    static const firc_ipv4_subnet_t narrow[] = {{{10, 1, 0, 0}, 16, 0, ""}};
    static const uint8_t b[4] = {192, 168, 2, 20}, elsewhere[4] = {172, 20, 0, 5}, fake[4] = {198, 19, 0, 5};
    fx_t f;
    ASSERT(up(&f));
    group_of_everything(&f);
    f.group[0].v4 = lans_and_lan2;
    f.group[0].n4 = 3;
    f.nets.v[f.nets.n++] = (firc_nf_prefix_t){.family = 4, .cidr = 12, .addr = {198, 16, 0, 0}};
    f.group[0].mark = 0x00010000;
    f.group[1] = (firc_misrouted_group_t){.iface = "nwg9", .v4 = narrow, .n4 = 1, .mark = 0x00020000};
    f.m.n_groups = 2;
    firc_fakeip_cfg_t c = {.v4 = {.base = {{198, 18}, 4}, .pool_cidr = 15, .chunk_cidr = 24},
                           .v6 = {.base = {{0xfd, 0x37}, 16}, .pool_cidr = 48, .chunk_cidr = 64},
                           .max_names = 64, .idle_secs = 86400, .clamp_secs = 300};
    firc_fakeip_t *pool = NULL;
    ASSERT_EQ(FIRC_OK, firc_fakeip_new(&c, &pool));
    f.m.pool = pool;
    flow4(&f, k_pc, b, k_tun, 0x40010000);
    fake_ct_last_goes_to(f.kernel, IPPROTO_UDP, 53);
    flow4(&f, k_pc, fake, k_tun, 0x40010000);
    flow4(&f, k_pc, elsewhere, k_tun, 0x40010000);
    flow4(&f, k_pc, b, k_tun, 0x40020000);
    flow4(&f, k_pc, b, k_tun, 0x40030000);
    flow4(&f, k_pc, b, k_tun, 0x00010000);
    ASSERT_EQ_FMT((size_t)0, swept(&f), "%zu");
    f.group[1] = (firc_misrouted_group_t){.iface = "nwg9", .v4 = k_all4, .n4 = 1, .mark = 0x00ff0000};
    flow4(&f, k_pc, b, k_tun, 0x4ffffa05);
    ASSERT_EQ_FMTm("a firmware policy's mark is no group's", (size_t)0, swept(&f), "%zu");
    f.group[0].n4 = 1;
    ASSERT_EQ_FMTm("without its exact rule the first goes", (size_t)1, swept(&f), "%zu");
    firc_fakeip_free(pool);
    down(&f);
    PASS();
}

TEST a_fake_address_is_not_a_subnet_rules_business(void) {
    static const uint8_t fake[4] = {198, 19, 0, 5};
    fx_t f;
    ASSERT(up(&f));
    group_of_everything(&f);
    firc_fakeip_cfg_t c = {.v4 = {.base = {{198, 18}, 4}, .pool_cidr = 15, .chunk_cidr = 24},
                           .v6 = {.base = {{0xfd, 0x37}, 16}, .pool_cidr = 48, .chunk_cidr = 64},
                           .max_names = 64, .idle_secs = 86400, .clamp_secs = 300};
    firc_fakeip_t *pool = NULL;
    ASSERT_EQ(FIRC_OK, firc_fakeip_new(&c, &pool));
    flow4(&f, k_pc, fake, k_wan, 0);
    flow6(&f, k_pc6, V6(0xfd, 0x37, [15] = 1), k_pc6, 0);
    f.m.pool = pool;
    ASSERT_EQ_FMT((size_t)0, swept(&f), "%zu");
    f.m.pool = NULL;
    ASSERT_EQ_FMTm("the pool alone kept them", (size_t)2, swept(&f), "%zu");
    firc_fakeip_free(pool);
    down(&f);
    PASS();
}

TEST a_device_the_selector_leaves_out_keeps_its_flows(void) {
    static const uint8_t tv[4] = {192, 168, 1, 11};
    static const char *const deny[] = {"192.168.1.11"};
    fx_t f;
    ASSERT(up(&f));
    firc_devsel_t *sel = NULL;
    ASSERT_EQ(FIRC_OK, firc_devsel_compile(NULL, 0, deny, 1, &sel));
    f.group[0].devices = sel;
    static const uint8_t second[4] = {93, 184, 216, 36};
    flow4(&f, tv, k_covered, k_wan, 0);
    flow4(&f, k_pc, second, k_wan, 0);
    ASSERT_EQ_FMT((size_t)1, swept(&f), "%zu");
    ASSERT(fake_ct_deleted(f.kernel, second, 4));
    firc_devsel_free(sel);
    down(&f);
    PASS();
}

TEST a_group_that_goes_by_the_wan_itself_owns_its_flows(void) {
    fx_t f;
    ASSERT(up(&f));
    f.m.n_groups = 2;
    f.group[1] = f.group[0];
    f.group[0] = (firc_misrouted_group_t){.iface = "ppp0", .v4 = k_all4, .n4 = 1};
    flow4(&f, k_pc, k_covered, k_wan, 0x40020000);
    ASSERT_EQ_FMT((size_t)0, swept(&f), "%zu");
    f.group[0] = f.group[1];
    f.group[1] = (firc_misrouted_group_t){.iface = "ppp0", .v4 = k_all4, .n4 = 1};
    ASSERT_EQ_FMTm("the group in front marks it", (size_t)1, swept(&f), "%zu");
    down(&f);
    PASS();
}

TEST a_connection_a_dscp_rule_took_is_not_another_group_s(void) {
    fx_t f;
    ASSERT(up(&f));
    f.m.n_groups = 2;
    f.group[1] = (firc_misrouted_group_t){.iface = "ppp0", .mark = 0x20000, .by_dscp = true};
    static const uint8_t plain[4] = {93, 184, 216, 35};
    flow4(&f, k_pc, k_covered, k_wan, 0x40020000);
    flow4(&f, k_pc, plain, k_wan, 0);
    ASSERT_EQ_FMT((size_t)1, swept(&f), "%zu");
    ASSERT(fake_ct_deleted(f.kernel, plain, 4));
    f.group[1].by_dscp = false;
    ASSERT_EQ_FMTm("a group without the rule loses it", (size_t)1, swept(&f), "%zu");
    down(&f);
    PASS();
}

TEST a_group_with_a_dscp_rule_still_loses_what_left_past_its_subnets(void) {
    fx_t f;
    ASSERT(up(&f));
    f.group[0].mark = 0x10000;
    f.group[0].by_dscp = true;
    flow4(&f, k_pc, k_covered, k_wan, 0x40010000);
    ASSERT_EQ_FMT((size_t)1, swept(&f), "%zu");
    down(&f);
    PASS();
}

static const firc_mac_t k_mac = {{2, 0, 0, 0, 0, 0x10}};

static size_t table_device(const firc_ip_t *client, firc_ip_t *out, size_t cap, firc_mac_t *mac, void *ud) {
    (void)out;
    (void)cap;
    const uint8_t *known = ud;
    memset(mac, 0, sizeof(*mac));
    if (known != NULL && memcmp(client->b, known, 4) == 0) { *mac = k_mac; }
    return 0;
}

static bool policy_of_all(const char *policy, const firc_ip_t *client, void *ud) {
    (void)policy;
    (void)client;
    (void)ud;
    return true;
}

TEST the_chain_as_written_decides_which_devices_are_steered(void) {
    static firc_nf_source_t addr = {.kind = FIRC_NF_SRC_ADDR, .family = 4, .prefix = 32, .addr = {192, 168, 1, 10}};
    static firc_nf_source_t other = {.kind = FIRC_NF_SRC_ADDR, .family = 4, .prefix = 32, .addr = {192, 168, 1, 11}};
    static firc_nf_source_t mac = {.kind = FIRC_NF_SRC_MAC, .mac = {2, 0, 0, 0, 0, 0x10}};
    static firc_nf_source_t mac2 = {.kind = FIRC_NF_SRC_MAC, .mac = {2, 0, 0, 0, 0, 0x11}};
    static firc_nf_source_t mark = {.kind = FIRC_NF_SRC_MARK, .mark = 0xffffaaa};
    static firc_nf_source_t mark_net[2], mac_addr[2];
    mark_net[0] = mark;
    mark_net[1] = mac_addr[1] = (firc_nf_source_t){.kind = FIRC_NF_SRC_ADDR, .family = 4, .prefix = 24,
                                                   .addr = {192, 168, 1, 0}};
    mac_addr[0] = mac2;
    enum { KEPT, GOES, UNSURE };
    const struct {
        const char *name;
        bool active, allow_all;
        firc_nf_source_t *deny, *allow;
        size_t n_allow;
        bool known;
        int is;
    } k[] = {
        {"no selector", false, false, NULL, NULL, 0, false, GOES},
        {"nobody resolved yet", true, false, NULL, NULL, 0, true, KEPT},
        {"allowed by address", true, false, NULL, &addr, 1, true, GOES},
        {"another address allowed", true, false, NULL, &other, 1, true, KEPT},
        {"allowed by mac", true, false, NULL, &mac, 1, true, GOES},
        {"allowed by mac, not in the table", true, false, NULL, &mac, 1, false, UNSURE},
        {"another mac allowed", true, false, NULL, &mac2, 1, true, KEPT},
        {"allowed by policy", true, false, NULL, &mark, 1, true, GOES},
        {"allowed by policy, not in the table", true, false, NULL, &mark, 1, false, UNSURE},
        {"allowed by the policy's network, not in the table", true, false, NULL, mark_net, 2, false, GOES},
        {"allowed by network beside a mac, not in the table", true, false, NULL, mac_addr, 2, false, GOES},
        {"denied by address", true, true, &addr, NULL, 0, true, KEPT},
        {"another address denied", true, true, &other, NULL, 0, false, GOES},
        {"denied by mac", true, true, &mac, NULL, 0, true, KEPT},
        {"another mac denied", true, true, &mac2, NULL, 0, true, GOES},
        {"a mac denied, not in the table", true, true, &mac2, NULL, 0, false, UNSURE},
        {"a policy denied, not in the table", true, true, &mark, NULL, 0, false, UNSURE},
        {"another address allowed, a mac denied, not in the table", true, false, &mac2, &other, 1, false, KEPT},
    };
    for (size_t i = 0; i < sizeof(k) / sizeof(k[0]); i++) {
        fx_t f;
        ASSERT(up(&f));
        firc_nf_devices_t d = {.active = k[i].active, .allow_all = k[i].allow_all, .deny = k[i].deny,
                               .n_deny = k[i].deny != NULL, .allow = k[i].allow, .n_allow = k[i].n_allow};
        f.group[0].rendered = &d;
        f.m.device = table_device;
        f.m.ud = k[i].known ? (void *)k_pc : NULL;
        flow4(&f, k_pc, k_covered, k_wan, 0);
        ASSERT_EQ_FMTm(k[i].name, (size_t)(k[i].is == GOES), swept(&f), "%zu");
        ASSERT_EQ_FMTm(k[i].name, (size_t)(k[i].is == UNSURE), f.unsure, "%zu");
        down(&f);
    }
    PASS();
}

TEST a_policy_in_the_selector_is_asked_of_the_table(void) {
    static firc_nf_source_t mark = {.kind = FIRC_NF_SRC_MARK, .mark = 0xffffaaa};
    static const char *const deny[] = {"policy:tv"};
    fx_t f;
    ASSERT(up(&f));
    firc_devsel_t *sel = NULL;
    ASSERT_EQ(FIRC_OK, firc_devsel_compile(NULL, 0, deny, 1, &sel));
    firc_nf_devices_t d = {.active = true, .allow_all = true, .deny = &mark, .n_deny = 1};
    f.group[0].devices = sel;
    f.group[0].rendered = &d;
    f.m.device = table_device;
    f.m.ud = (void *)k_pc;
    f.m.policy = policy_of_all;
    flow4(&f, k_pc, k_covered, k_wan, 0);
    ASSERT_EQ_FMT((size_t)0, swept(&f), "%zu");
    f.m.policy = NULL;
    ASSERT_EQ_FMT((size_t)1, swept(&f), "%zu");
    firc_devsel_free(sel);
    down(&f);
    PASS();
}

TEST a_device_the_first_group_does_not_take_belongs_to_the_next(void) {
    static firc_nf_source_t other = {.kind = FIRC_NF_SRC_ADDR, .family = 4, .prefix = 32, .addr = {192, 168, 1, 11}};
    static firc_nf_source_t mac = {.kind = FIRC_NF_SRC_MAC, .mac = {2, 0, 0, 0, 0, 0x10}};
    fx_t f;
    ASSERT(up(&f));
    firc_nf_devices_t d = {.active = true, .allow = &mac, .n_allow = 1};
    f.group[1] = f.group[0];
    f.group[0] = (firc_misrouted_group_t){.iface = "ppp0", .v4 = k_all4, .n4 = 1, .rendered = &d};
    f.m.n_groups = 2;
    flow4(&f, k_pc, k_covered, k_wan, 0);
    ASSERT_EQ_FMTm("the first may have taken it", (size_t)0, swept(&f), "%zu");
    d.allow = &other;
    ASSERT_EQ_FMT((size_t)1, swept(&f), "%zu");
    down(&f);
    PASS();
}

TEST an_address_the_wan_and_the_group_share_says_nothing(void) {
    firc_ifaddr_t addrs[N_ADDRS + 1];
    memcpy(addrs, k_addrs, sizeof(k_addrs));
    addrs[N_ADDRS] = (firc_ifaddr_t){"nwg8", AF_INET, 32, false, {203, 0, 113, 7}, false};
    fx_t f;
    ASSERT(up(&f));
    flow4(&f, k_pc, k_covered, k_wan, 0x40010000);
    f.m.addrs = addrs;
    f.m.n_addrs = N_ADDRS + 1;
    ASSERT_EQ_FMT((size_t)0, swept(&f), "%zu");
    memcpy(addrs[N_ADDRS].iface, "nwg9", 5);
    ASSERT_EQ_FMT((size_t)1, swept(&f), "%zu");
    down(&f);
    PASS();
}

TEST a_client_at_the_far_end_of_a_link_is_a_lan_client(void) {
    static const uint8_t vpn[4] = {172, 16, 3, 33}, gate[4] = {203, 0, 113, 1}, site[4] = {93, 184, 216, 40};
    firc_ifaddr_t addrs[N_ADDRS + 3];
    memcpy(addrs, k_addrs, sizeof(k_addrs));
    addrs[N_ADDRS] = (firc_ifaddr_t){"sstp0", AF_INET, 32, false, {172, 16, 3, 1}, false};
    addrs[N_ADDRS + 1] = (firc_ifaddr_t){"sstp0", AF_INET, 32, true, {172, 16, 3, 33}, false};
    addrs[N_ADDRS + 2] = (firc_ifaddr_t){"ppp0", AF_INET, 32, true, {203, 0, 113, 1}, false};
    fx_t f;
    ASSERT(up(&f));
    group_of_everything(&f);
    flow4(&f, vpn, k_covered, k_wan, 0);
    flow4(&f, k_pc, vpn, k_pc, 0);
    flow4(&f, k_pc, site, gate, 0);
    f.m.addrs = addrs;
    f.m.n_addrs = N_ADDRS + 3;
    ASSERT(nets_of(&f, addrs, N_ADDRS + 3));
    ASSERT_EQ_FMT((size_t)1, swept(&f), "%zu");
    ASSERT(fake_ct_deleted(f.kernel, k_covered, 4));
    down(&f);
    PASS();
}

TEST more_flows_than_one_dump_holds_go_in_two_sweeps(void) {
    fx_t f;
    ASSERT(up(&f));
    group_of_everything(&f);
    for (unsigned i = 0; i < 4150; i++) {
        const uint8_t dst[4] = {93, 184, (uint8_t)(i >> 8), (uint8_t)i};
        flow4(&f, k_pc, dst, k_wan, 0);
    }
    size_t n = 0;
    ASSERT_EQ(FIRC_ERR_AGAIN, firc_misrouted_sweep(f.ct, &f.m, &n, &f.unsure));
    ASSERT_EQ_FMT((size_t)4096, n, "%zu");
    ASSERT_EQ_FMT((size_t)54, swept(&f), "%zu");
    down(&f);
    PASS();
}

TEST a_dump_that_fails_is_reported(void) {
    fx_t f;
    ASSERT(up(&f));
    size_t n = 0;
    fake_ct_fail_next_dump(f.kernel, EPERM);
    ASSERT(firc_misrouted_sweep(f.ct, &f.m, &n, &f.unsure) != FIRC_OK);
    f.m.n_groups = 0;
    size_t dumps = fake_ct_dumps(f.kernel);
    ASSERT_EQ(FIRC_OK, firc_misrouted_sweep(f.ct, &f.m, &n, &f.unsure));
    ASSERT_EQ_FMTm("no rule, no dump", dumps, fake_ct_dumps(f.kernel), "%zu");
    down(&f);
    PASS();
}

GREATEST_MAIN_DEFS();
int main(int argc, char **argv) {
    GREATEST_MAIN_BEGIN();
    RUN_TEST(a_flow_a_rule_covers_goes_when_it_left_by_the_wan);
    RUN_TEST(a_rule_of_ports_takes_only_its_ports);
    RUN_TEST(a_protocol_rule_without_ports_takes_every_port_of_it);
    RUN_TEST(an_ipv6_flow_never_rewritten_did_not_go_by_the_group);
    RUN_TEST(traffic_a_rule_of_everything_does_not_steer_is_left_alone);
    RUN_TEST(a_flow_to_the_lan_that_a_rule_names_goes);
    RUN_TEST(a_flow_the_group_took_before_its_network_came_back_goes);
    RUN_TEST(the_routers_own_marked_flow_to_a_network_stays);
    RUN_TEST(a_marked_flow_that_still_belongs_to_its_rule_stays);
    RUN_TEST(a_fake_address_is_not_a_subnet_rules_business);
    RUN_TEST(a_device_the_selector_leaves_out_keeps_its_flows);
    RUN_TEST(a_group_that_goes_by_the_wan_itself_owns_its_flows);
    RUN_TEST(a_connection_a_dscp_rule_took_is_not_another_group_s);
    RUN_TEST(a_group_with_a_dscp_rule_still_loses_what_left_past_its_subnets);
    RUN_TEST(the_chain_as_written_decides_which_devices_are_steered);
    RUN_TEST(a_policy_in_the_selector_is_asked_of_the_table);
    RUN_TEST(a_device_the_first_group_does_not_take_belongs_to_the_next);
    RUN_TEST(an_address_the_wan_and_the_group_share_says_nothing);
    RUN_TEST(a_client_at_the_far_end_of_a_link_is_a_lan_client);
    RUN_TEST(more_flows_than_one_dump_holds_go_in_two_sweeps);
    RUN_TEST(a_dump_that_fails_is_reported);
    GREATEST_MAIN_END();
}
