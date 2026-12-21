#include "greatest.h"
#include "test_ids.h"

#include <arpa/inet.h>
#include <netinet/in.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "firc/dnspipeline.h"
#include "firc/fakeip.h"
#include "firc/hosts.h"
#include "firc/log.h"
#include "firc/resolveroute.h"
#include "firc/rulesnap.h"

static firc_group_t *group(const char *name, const char *iface, uint8_t id_last)
{
    firc_group_t *g = firc_group_new();
    firc_strset(&g->name, name);
    firc_strset(&g->iface, iface);
    g->enable = true;
    g->id.b[3] = id_last;
    return g;
}

static firc_resolver_addr_t addr(const char *s)
{
    firc_resolver_addr_t a;
    (void)firc_resolver_addr_parse(s, &a);
    return a;
}

#define MARK1 0x40010000u

/* Catches: server, firmware and none taken in another order, `tunnel: false` routed, or a blackhole. */
TEST precedence_is_server_then_firmware_then_none(void)
{
    firc_group_t *own = group("own", "nwg0", 1);
    firc_strset(&own->resolve.server, "8.8.8.8");
    firc_group_t *fw = group("fw", "nwg0", 2);
    firc_group_t *none = group("none", "nwg1", 3);
    firc_group_t *off = group("off", "nwg0", 4);
    off->resolve.tunnel = false;
    firc_group_t *bh = group("bh", "blackhole", 5);
    firc_strset(&bh->resolve.server, "9.9.9.9");

    firc_resolver_addr_t nwg0[2] = {addr("9.9.9.9"), addr("1.0.0.1")};
    firc_resolve_input_t in[] = {
        {.group = own, .mark = MARK1, .firmware = nwg0, .n_firmware = 2},
        {.group = fw, .mark = MARK1, .firmware = nwg0, .n_firmware = 2},
        {.group = none, .mark = MARK1},
        {.group = off, .mark = MARK1, .firmware = nwg0, .n_firmware = 2},
        {.group = bh, .mark = MARK1, .blackhole = true},
    };
    firc_resolve_table_t t = {0};
    ASSERT_EQ(FIRC_OK, firc_resolve_table_build(in, 5, NULL, &t));
    ASSERT_EQ((size_t)5, t.n);

    ASSERT_EQ(FIRC_RESOLVE_SOURCE_GROUP, t.items[0].source);
    ASSERT_EQ((size_t)1, t.items[0].n_servers);
    ASSERT_EQ(8, t.items[0].servers[0].ip.b[0]);
    ASSERT(firc_resolve_route_usable(&t.items[0]));

    ASSERT_EQ(FIRC_RESOLVE_SOURCE_FIRMWARE, t.items[1].source);
    ASSERT_EQ((size_t)2, t.items[1].n_servers);
    ASSERT_EQ(9, t.items[1].servers[0].ip.b[0]);

    ASSERT_EQ(FIRC_RESOLVE_SOURCE_NONE, t.items[2].source);
    ASSERT_FALSE(firc_resolve_route_usable(&t.items[2]));

    ASSERT_EQ(FIRC_RESOLVE_SOURCE_OFF, t.items[3].source);
    ASSERT_EQ((size_t)0, t.items[3].n_servers);
    ASSERT_FALSE(firc_resolve_route_usable(&t.items[3]));

    ASSERT_EQ(FIRC_RESOLVE_SOURCE_NONE, t.items[4].source);
    ASSERT(t.items[4].blackhole);
    ASSERT_FALSE(firc_resolve_route_usable(&t.items[4]));

    ASSERT_STR_EQ("nwg0", t.items[0].iface);
    ASSERT_STR_EQ("own", t.items[0].group_name);
    ASSERT_EQ(MARK1, t.items[0].mark);

    firc_resolve_table_free(&t);
    firc_group_t *all[] = {own, fw, none, off, bh};
    for (int i = 0; i < 5; i++) { firc_group_free(all[i]); }
    PASS();
}

/* Catches: the route's group name cut by bytes, leaving half an emoji. */
TEST a_long_group_name_is_cut_on_a_character_in_the_route(void)
{
    char name[200] = "a";
    for (int i = 0; i < 20; i++) { strcat(name, "\xf0\x9f\x98\x80"); }
    firc_group_t *g = group(name, "nwg0", 1);
    firc_resolve_input_t in[] = {{.group = g, .mark = MARK1}};
    firc_resolve_table_t t = {0};
    ASSERT_EQ(FIRC_OK, firc_resolve_table_build(in, 1, NULL, &t));
    ASSERT_EQ((size_t)61, strlen(t.items[0].group_name));
    ASSERT(memcmp(name, t.items[0].group_name, 61) == 0);
    firc_resolve_table_free(&t);
    firc_group_free(g);
    PASS();
}

/* Catches: a group with mark 0 counted as usable, so its query leaves by the WAN. */
TEST a_group_with_no_mark_is_not_usable(void)
{
    firc_group_t *g = group("g", "nwg0", 1);
    firc_strset(&g->resolve.server, "9.9.9.9");
    firc_resolve_input_t in = {.group = g, .mark = 0};
    firc_resolve_table_t t = {0};
    ASSERT_EQ(FIRC_OK, firc_resolve_table_build(&in, 1, NULL, &t));
    ASSERT_EQ(FIRC_RESOLVE_SOURCE_GROUP, t.items[0].source);
    ASSERT_EQ((size_t)1, t.items[0].n_servers);
    ASSERT_FALSE(firc_resolve_route_usable(&t.items[0]));
    firc_resolve_table_free(&t);
    firc_group_free(g);
    PASS();
}

TEST v4_first_and_v6_only_with_a_v6_route(void)
{
    firc_group_t *g = group("g", "nwg0", 1);
    firc_resolver_addr_t fw[3] = {addr("2620:fe::fe"), addr("9.9.9.9"), addr("2620:fe::9")};
    firc_resolve_input_t in = {.group = g, .mark = MARK1, .firmware = fw, .n_firmware = 3, .v6_route = true};
    firc_resolve_table_t t = {0};
    ASSERT_EQ(FIRC_OK, firc_resolve_table_build(&in, 1, NULL, &t));
    ASSERT_EQ((size_t)3, t.items[0].n_servers);
    ASSERT_EQ(4, t.items[0].servers[0].ip.len);
    ASSERT_EQ(0xfe, t.items[0].servers[1].ip.b[15]);
    ASSERT_EQ(0x09, t.items[0].servers[2].ip.b[15]);
    firc_resolve_table_free(&t);

    in.v6_route = false;
    ASSERT_EQ(FIRC_OK, firc_resolve_table_build(&in, 1, NULL, &t));
    ASSERT_EQ((size_t)1, t.items[0].n_servers);
    ASSERT_EQ(4, t.items[0].servers[0].ip.len);
    firc_resolve_table_free(&t);

    firc_strset(&g->resolve.server, "[2620:fe::fe]:53");
    ASSERT_EQ(FIRC_OK, firc_resolve_table_build(&in, 1, NULL, &t));
    ASSERT_EQ(FIRC_RESOLVE_SOURCE_GROUP, t.items[0].source);
    ASSERT_EQ((size_t)0, t.items[0].n_servers);
    firc_resolve_table_free(&t);
    firc_group_free(g);
    PASS();
}

/* Catches: only the first of several own servers kept, their order lost, or the list sent to the firmware's. */
TEST a_groups_own_servers_are_all_routed_in_order(void)
{
    firc_group_t *g = group("g", "nwg0", 1);
    firc_strset(&g->resolve.server, "1.1.1.1, 9.9.9.9:5353");
    firc_resolver_addr_t fw[1] = {addr("8.8.8.8")};
    firc_resolve_input_t in = {.group = g, .mark = MARK1, .firmware = fw, .n_firmware = 1};
    firc_resolve_table_t t = {0};
    ASSERT_EQ(FIRC_OK, firc_resolve_table_build(&in, 1, NULL, &t));
    ASSERT_EQ(FIRC_RESOLVE_SOURCE_GROUP, t.items[0].source);
    ASSERT_EQ((size_t)2, t.items[0].n_servers);
    ASSERT_EQ(1, t.items[0].servers[0].ip.b[0]);
    ASSERT_EQ(53, t.items[0].servers[0].port);
    ASSERT_EQ(9, t.items[0].servers[1].ip.b[0]);
    ASSERT_EQ(5353, t.items[0].servers[1].port);
    char buf[256];
    ASSERT(firc_resolve_route_describe(&t.items[0], buf, sizeof(buf)) > 0);
    ASSERT_STR_EQ("resolves through nwg0: 1.1.1.1, 9.9.9.9:5353 (resolve.server)", buf);
    firc_resolve_table_free(&t);
    firc_group_free(g);
    PASS();
}

TEST a_doh_entry_adds_no_server_to_the_route(void)
{
    firc_group_t *g = group("g", "nwg0", 1);
    firc_strset(&g->resolve.server, "https://a.example/d, 9.9.9.9, https://b.example/d");
    firc_resolve_input_t in = {.group = g, .mark = MARK1, .v6_route = true};
    firc_resolve_table_t t = {0};
    ASSERT_EQ(FIRC_OK, firc_resolve_table_build(&in, 1, NULL, &t));
    ASSERT_EQ(FIRC_RESOLVE_SOURCE_GROUP, t.items[0].source);
    ASSERT_EQ((size_t)1, t.items[0].n_servers);
    ASSERT_EQ(9, t.items[0].servers[0].ip.b[0]);
    ASSERT_FALSE(t.items[0].servers[0].doh);
    firc_resolve_table_free(&t);
    firc_strset(&g->resolve.server, "https://a.example/d");
    ASSERT_EQ(FIRC_OK, firc_resolve_table_build(&in, 1, NULL, &t));
    ASSERT_EQ((size_t)0, t.items[0].n_servers);
    firc_resolve_table_free(&t);
    firc_group_free(g);
    PASS();
}

/* Catches: an own IPv6 server kept without an IPv6 route, or put ahead of an IPv4 one. */
TEST an_own_v6_server_needs_a_v6_route(void)
{
    firc_group_t *g = group("g", "nwg0", 1);
    firc_strset(&g->resolve.server, "[2620:fe::fe]:53, 9.9.9.9");
    firc_resolve_input_t in = {.group = g, .mark = MARK1};
    firc_resolve_table_t t = {0};
    ASSERT_EQ(FIRC_OK, firc_resolve_table_build(&in, 1, NULL, &t));
    ASSERT_EQ(FIRC_RESOLVE_SOURCE_GROUP, t.items[0].source);
    ASSERT_EQ((size_t)1, t.items[0].n_servers);
    ASSERT_EQ(4, t.items[0].servers[0].ip.len);
    ASSERT_EQ(9, t.items[0].servers[0].ip.b[0]);
    firc_resolve_table_free(&t);

    in.v6_route = true;
    ASSERT_EQ(FIRC_OK, firc_resolve_table_build(&in, 1, NULL, &t));
    ASSERT_EQ((size_t)2, t.items[0].n_servers);
    ASSERT_EQ(4, t.items[0].servers[0].ip.len);
    ASSERT_EQ(16, t.items[0].servers[1].ip.len);
    ASSERT_EQ(0xfe, t.items[0].servers[1].ip.b[15]);
    firc_resolve_table_free(&t);
    firc_group_free(g);
    PASS();
}

/* Catches: a rebuild bumping the generation with nothing changed, or keeping it on a real change. */
TEST the_generation_moves_only_on_a_real_change(void)
{
    firc_group_t *g = group("g", "nwg0", 1);
    firc_group_t *h = group("h", "nwg1", 2);
    firc_resolver_addr_t fw[1] = {addr("9.9.9.9")};
    firc_resolve_input_t in[2] = {
        {.group = g, .mark = MARK1, .firmware = fw, .n_firmware = 1},
        {.group = h, .mark = 0x40020000u, .firmware = fw, .n_firmware = 1},
    };
    firc_resolve_table_t t1 = {0}, t2 = {0}, t3 = {0}, t4 = {0}, t5 = {0};
    ASSERT_EQ(FIRC_OK, firc_resolve_table_build(in, 2, NULL, &t1));
    ASSERT(t1.items[0].gen != 0 && t1.items[1].gen != 0 && t1.items[0].gen != t1.items[1].gen);

    ASSERT_EQ(FIRC_OK, firc_resolve_table_build(in, 2, &t1, &t2));
    ASSERT_EQ(t1.items[0].gen, t2.items[0].gen);
    ASSERT_EQ(t1.items[1].gen, t2.items[1].gen);

    in[0].mark = 0x40030000u;
    ASSERT_EQ(FIRC_OK, firc_resolve_table_build(in, 2, &t2, &t3));
    ASSERT(t3.items[0].gen != t2.items[0].gen);
    ASSERT(t3.items[0].gen > t2.last_gen);
    ASSERT_EQ(t2.items[1].gen, t3.items[1].gen);

    firc_strset(&h->iface, "nwg2");
    ASSERT_EQ(FIRC_OK, firc_resolve_table_build(in, 2, &t3, &t4));
    ASSERT(t4.items[1].gen != t3.items[1].gen);

    firc_resolver_addr_t fw2[1] = {addr("1.0.0.1")};
    in[0].firmware = fw2;
    ASSERT_EQ(FIRC_OK, firc_resolve_table_build(in, 2, &t4, &t5));
    ASSERT(t5.items[0].gen != t4.items[0].gen);

    firc_resolve_table_t *all[] = {&t1, &t2, &t3, &t4, &t5};
    for (int i = 0; i < 5; i++) { firc_resolve_table_free(all[i]); }
    firc_group_free(g);
    firc_group_free(h);
    PASS();
}

/* Catches: a block group described as a blackhole one, or either described by the other's sentence. */
TEST a_block_route_says_firc_answers_its_names(void)
{
    firc_group_t *g = group("bk", "block", 1);
    firc_resolve_input_t in = {.group = g, .iface = "block", .mark = MARK1, .blackhole = true};
    firc_resolve_table_t t = {0};
    char buf[256];
    ASSERT_EQ(FIRC_OK, firc_resolve_table_build(&in, 1, NULL, &t));
    firc_resolve_route_describe(&t.items[0], buf, sizeof(buf));
    ASSERT_STR_EQ("uses the common upstream: its names are answered by firc", buf);
    firc_resolve_table_free(&t);
    in.iface = "blackhole";
    ASSERT_EQ(FIRC_OK, firc_resolve_table_build(&in, 1, NULL, &t));
    firc_resolve_route_describe(&t.items[0], buf, sizeof(buf));
    ASSERT_STR_EQ("uses the common upstream: a blackhole group has no tunnel", buf);
    firc_resolve_table_free(&t);
    firc_group_free(g);
    PASS();
}

TEST a_hosts_route_says_it_answers_its_names_itself(void)
{
    firc_group_t *g = group("hs", FIRC_IFACE_HOSTS, 1);
    firc_resolve_input_t in = {.group = g, .iface = FIRC_IFACE_HOSTS, .mark = MARK1, .blackhole = true};
    firc_resolve_table_t t = {0};
    char buf[256];
    ASSERT_EQ(FIRC_OK, firc_resolve_table_build(&in, 1, NULL, &t));
    firc_resolve_route_describe(&t.items[0], buf, sizeof(buf));
    ASSERT_STR_EQ("answers its names itself", buf);
    firc_resolve_table_free(&t);
    firc_group_free(g);
    PASS();
}

/* Catches: the log line missing the interface, servers or source, or "not through the tunnel". */
TEST each_route_is_described_for_the_log(void)
{
    firc_group_t *g = group("nl", "nwg0", 1);
    firc_resolver_addr_t fw[2] = {addr("9.9.9.9"), addr("1.0.0.1")};
    firc_resolve_input_t in = {.group = g, .mark = MARK1, .firmware = fw, .n_firmware = 2};
    firc_resolve_table_t t = {0};
    char buf[256];

    ASSERT_EQ(FIRC_OK, firc_resolve_table_build(&in, 1, NULL, &t));
    ASSERT(firc_resolve_route_describe(&t.items[0], buf, sizeof(buf)) > 0);
    ASSERT_STR_EQ("resolves through nwg0: 9.9.9.9, 1.0.0.1 (the firmware's for nwg0)", buf);
    firc_resolve_table_free(&t);

    firc_strset(&g->resolve.server, "[2620:fe::fe]:853");
    in.v6_route = true;
    ASSERT_EQ(FIRC_OK, firc_resolve_table_build(&in, 1, NULL, &t));
    firc_resolve_route_describe(&t.items[0], buf, sizeof(buf));
    ASSERT_STR_EQ("resolves through nwg0: [2620:fe::fe]:853 (resolve.server)", buf);
    firc_resolve_table_free(&t);

    in.firmware = NULL;
    in.n_firmware = 0;
    free(g->resolve.server);
    g->resolve.server = NULL;
    ASSERT_EQ(FIRC_OK, firc_resolve_table_build(&in, 1, NULL, &t));
    firc_resolve_route_describe(&t.items[0], buf, sizeof(buf));
    ASSERT_STR_EQ("uses the common upstream: the firmware binds no resolver to nwg0", buf);
    firc_resolve_table_free(&t);

    g->resolve.tunnel = false;
    ASSERT_EQ(FIRC_OK, firc_resolve_table_build(&in, 1, NULL, &t));
    firc_resolve_route_describe(&t.items[0], buf, sizeof(buf));
    ASSERT_STR_EQ("uses the common upstream: resolving through the tunnel is off", buf);
    firc_resolve_table_free(&t);

    g->resolve.tunnel = true;
    firc_strset(&g->resolve.server, "9.9.9.9");
    in.mark = 0;
    ASSERT_EQ(FIRC_OK, firc_resolve_table_build(&in, 1, NULL, &t));
    firc_resolve_route_describe(&t.items[0], buf, sizeof(buf));
    ASSERT_STR_EQ("uses the common upstream until nwg0 is routed (9.9.9.9, resolve.server)", buf);
    firc_resolve_table_free(&t);

    free(g->resolve.server);
    g->resolve.server = NULL;
    firc_resolver_addr_t fw_v6[1] = {addr("2620:fe::9")};
    in.mark = MARK1;
    in.firmware = fw_v6;
    in.n_firmware = 1;
    in.v6_route = false;
    ASSERT_EQ(FIRC_OK, firc_resolve_table_build(&in, 1, NULL, &t));
    firc_resolve_route_describe(&t.items[0], buf, sizeof(buf));
    ASSERT_STR_EQ("uses the common upstream: its resolvers for nwg0 are IPv6 and nwg0 has no IPv6 route", buf);
    firc_resolve_table_free(&t);

    firc_strset(&g->resolve.server, "2620:fe::9");
    in.firmware = NULL;
    in.n_firmware = 0;
    ASSERT_EQ(FIRC_OK, firc_resolve_table_build(&in, 1, NULL, &t));
    firc_resolve_route_describe(&t.items[0], buf, sizeof(buf));
    ASSERT_STR_EQ("uses the common upstream: resolve.server names only IPv6 resolvers and nwg0 has no IPv6 route",
                  buf);
    firc_resolve_table_free(&t);

    firc_strset(&g->resolve.server, "2620:fe::9, [2620:fe::fe]:5353");
    ASSERT_EQ(FIRC_OK, firc_resolve_table_build(&in, 1, NULL, &t));
    firc_resolve_route_describe(&t.items[0], buf, sizeof(buf));
    ASSERT_STR_EQ("uses the common upstream: resolve.server names only IPv6 resolvers and nwg0 has no IPv6 route",
                  buf);
    firc_resolve_table_free(&t);
    firc_group_free(g);
    PASS();
}

static size_t publish_logged(firc_resolve_router_t *r, firc_resolve_table_t *t, char *out, size_t cap)
{
    int fds[2];
    if (pipe(fds) != 0) { return 0; }
    firc_log_set_output_floor(FIRC_LOG_INFO);
    firc_log_set_fd(fds[1]);
    firc_resolve_router_publish(r, t);
    firc_log_set_fd(STDOUT_FILENO);
    close(fds[1]);
    ssize_t n = read(fds[0], out, cap - 1);
    close(fds[0]);
    if (n < 0) { n = 0; }
    out[n] = '\0';
    return (size_t)n;
}

/* Catches: an unchanged group logged on every publish, a change unsaid, or a copy freed by a publish. */
TEST a_publish_logs_what_changed_and_hands_out_copies(void)
{
    firc_resolve_router_t *r = firc_resolve_router_new(NULL);
    ASSERT(r != NULL);
    firc_group_t *g = group("nl", "nwg0", 1);
    firc_group_t *h = group("de", "nwg1", 2);
    firc_resolver_addr_t fw[1] = {addr("9.9.9.9")};
    firc_resolve_input_t in[2] = {
        {.group = g, .mark = MARK1, .firmware = fw, .n_firmware = 1},
        {.group = h, .mark = 0x40020000u},
    };
    char log[2048];
    firc_resolve_table_t t = {0};
    ASSERT_EQ(FIRC_OK, firc_resolve_table_build(in, 2, firc_resolve_router_table(r), &t));
    publish_logged(r, &t, log, sizeof(log));
    ASSERT_EQ(NULL, t.items);
    ASSERTm(log, strstr(log, "group \"nl\" resolves through nwg0: 9.9.9.9") != NULL);
    ASSERTm(log, strstr(log, "group \"de\" uses the common upstream") != NULL);

    firc_resolve_route_t copy;
    ASSERT(firc_resolve_router_route(r, g->id, &copy));

    ASSERT_EQ(FIRC_OK, firc_resolve_table_build(in, 2, firc_resolve_router_table(r), &t));
    publish_logged(r, &t, log, sizeof(log));
    ASSERT_STR_EQm("nothing changed, nothing said", "", log);

    firc_resolver_addr_t fw2[1] = {addr("1.0.0.1")};
    in[0].firmware = fw2;
    ASSERT_EQ(FIRC_OK, firc_resolve_table_build(in, 2, firc_resolve_router_table(r), &t));
    publish_logged(r, &t, log, sizeof(log));
    ASSERTm(log, strstr(log, "group \"nl\" resolves through nwg0: 1.0.0.1") != NULL);
    ASSERTm(log, strstr(log, "\"de\"") == NULL);

    ASSERT_EQ(9, copy.servers[0].ip.b[0]);
    ASSERT_STR_EQ("nwg0", copy.iface);

    firc_id_t unknown = {0};
    ASSERT_FALSE(firc_resolve_router_route(r, unknown, &copy));
    firc_resolve_router_free(r);
    firc_group_free(g);
    firc_group_free(h);
    PASS();
}

static firc_dns_msg_t *query(const char *name, uint16_t qtype)
{
    uint8_t b[300] = {0};
    b[1] = 0x42;
    b[2] = 0x01;
    b[5] = 1;
    size_t p = 12;
    for (const char *s = name; *s != '\0';) {
        const char *dot = strchr(s, '.');
        size_t l = dot != NULL ? (size_t)(dot - s) : strlen(s);
        b[p++] = (uint8_t)l;
        memcpy(b + p, s, l);
        p += l;
        s += l + (dot != NULL ? 1 : 0);
    }
    b[p++] = 0;
    b[p++] = (uint8_t)(qtype >> 8);
    b[p++] = (uint8_t)qtype;
    b[p++] = 0;
    b[p++] = 1;
    firc_dns_msg_t *m = NULL;
    return firc_dns_msg_parse(b, p, &m) == FIRC_OK ? m : NULL;
}

static void add_namespace_rule(firc_group_t *g, const char *domain)
{
    firc_rule_t *r = firc_rule_new();
    r->id = test_random_id();
    firc_strset(&r->type, "namespace");
    firc_strset(&r->rule, domain);
    r->enable = true;
    firc_group_add_rule(g, r);
}

typedef struct {
    firc_config_t cfg;
    firc_dns_pipeline_t *pl;
    firc_resolve_router_t *router;
} decide_fx_t;

/* Five groups: one routed, and one for each way a query must not be routed. */
static bool decide_fx_up(decide_fx_t *fx)
{
    memset(fx, 0, sizeof(*fx));
    if (firc_config_init_defaults(&fx->cfg) != FIRC_OK) { return false; }
    const char *names[] = {"nl", "off", "none", "unmarked", "bh"};
    const char *doms[] = {"example.com", "off.test", "none.test", "unmarked.test", "bh.test"};
    const char *ifs[] = {"nwg0", "nwg0", "nwg1", "nwg0", "blackhole"};
    for (int i = 0; i < 5; i++) {
        firc_group_t *g = group(names[i], ifs[i], (uint8_t)(i + 1));
        add_namespace_rule(g, doms[i]);
        firc_config_add_group(&fx->cfg, g);
    }
    firc_group_t **gs = fx->cfg.groups;
    gs[0]->devices.allow = calloc(1, sizeof(char *));
    gs[0]->devices.allow[0] = strdup("192.168.1.0/24");
    gs[0]->devices.n_allow = 1;
    gs[1]->resolve.tunnel = false;
    firc_strset(&gs[3]->resolve.server, "8.8.8.8");
    firc_strset(&gs[4]->resolve.server, "8.8.8.8");

    fx->pl = firc_dns_pipeline_create();
    fx->router = firc_resolve_router_new(fx->pl);
    if (fx->pl == NULL || fx->router == NULL) { return false; }
    firc_dns_pipeline_set_snapshot(fx->pl, firc_ruleset_snapshot_build(&fx->cfg));

    static firc_resolver_addr_t fw[1];
    fw[0] = addr("9.9.9.9");
    firc_resolve_input_t in[5] = {
        {.group = gs[0], .mark = MARK1, .firmware = fw, .n_firmware = 1},
        {.group = gs[1], .mark = MARK1, .firmware = fw, .n_firmware = 1},
        {.group = gs[2], .mark = MARK1},
        {.group = gs[3], .mark = 0},
        {.group = gs[4], .mark = MARK1, .blackhole = true},
    };
    firc_resolve_table_t t;
    if (firc_resolve_table_build(in, 5, NULL, &t) != FIRC_OK) { return false; }
    firc_resolve_router_publish(fx->router, &t);
    return true;
}

static void decide_fx_down(decide_fx_t *fx)
{
    firc_resolve_router_free(fx->router);
    firc_dns_pipeline_destroy(fx->pl);
    firc_config_clear(&fx->cfg);
}

static bool decide(decide_fx_t *fx, const char *name, uint16_t qtype, const char *client,
                   firc_dnsproxy_route_t *out)
{
    firc_ip_t c = {.len = 4};
    const firc_ip_t *cp = NULL;
    if (client != NULL) {
        inet_pton(AF_INET, client, c.b);
        cp = &c;
    }
    firc_dns_msg_t *q = query(name, qtype);
    bool got = firc_resolve_router_decide(fx->router, q, cp, out);
    firc_dns_msg_free(q);
    return got;
}

/* Catches: the mark, server, port or group name not copied, or the route read from a replaced table. */
TEST the_owner_of_a_covered_query_is_routed_by_value(void)
{
    decide_fx_t fx;
    ASSERT(decide_fx_up(&fx));
    firc_dnsproxy_route_t r;
    ASSERT(decide(&fx, "a.example.com", 1 , "192.168.1.5", &r));
    ASSERT_EQ(MARK1, r.mark);
    ASSERT_EQ((size_t)1, r.n_servers);
    const struct sockaddr_in *s4 = (const struct sockaddr_in *)&r.servers[0];
    ASSERT_EQ(AF_INET, s4->sin_family);
    ASSERT_EQ(htons(53), s4->sin_port);
    ASSERT_EQ(htonl(0x09090909u), s4->sin_addr.s_addr);
    ASSERT_EQ((socklen_t)sizeof(struct sockaddr_in), r.server_lens[0]);
    ASSERT(firc_id_equal(fx.cfg.groups[0]->id, r.group_id));
    ASSERT_STR_EQ("nl", r.group_name);
    ASSERT(r.gen != 0);
    ASSERT_FALSE(r.blocked);

    firc_resolve_table_t empty = {0};
    firc_resolve_router_publish(fx.router, &empty);
    ASSERT_EQ(htonl(0x09090909u), s4->sin_addr.s_addr);
    ASSERT_FALSE(decide(&fx, "a.example.com", 1, "192.168.1.5", &r));
    decide_fx_down(&fx);
    PASS();
}

/* Catches: a block owner dropped for want of a route, its answer not carried, or its route row used. */
TEST a_block_owner_is_claimed_without_a_route(void)
{
    firc_config_t cfg;
    ASSERT_EQ(FIRC_OK, firc_config_init_defaults(&cfg));
    firc_group_t *ads = group("ads", "block", 1);
    ads->block = FIRC_BLOCK_NXDOMAIN;
    add_namespace_rule(ads, "ads.test");
    firc_config_add_group(&cfg, ads);
    firc_dns_pipeline_t *pl = firc_dns_pipeline_create();
    firc_resolve_router_t *router = firc_resolve_router_new(pl);
    ASSERT(pl != NULL && router != NULL);
    firc_dns_pipeline_set_snapshot(pl, firc_ruleset_snapshot_build(&cfg));

    firc_dns_msg_t *q = query("x.ads.test", 1);
    ASSERT(q != NULL);
    firc_ip_t c = {{192, 168, 1, 5}, 4};
    firc_dnsproxy_route_t r;
    memset(&r, 0x5a, sizeof(r));
    ASSERT(firc_resolve_router_decide(router, q, &c, &r));
    ASSERT(r.blocked);
    ASSERT_EQ(FIRC_BLOCK_NXDOMAIN, r.answer);

    firc_resolver_addr_t fw[1] = {addr("9.9.9.9")};
    firc_resolve_input_t in[1] = {{.group = ads, .mark = MARK1, .firmware = fw, .n_firmware = 1}};
    firc_resolve_table_t t;
    ASSERT_EQ(FIRC_OK, firc_resolve_table_build(in, 1, NULL, &t));
    firc_resolve_router_publish(router, &t);
    memset(&r, 0x5a, sizeof(r));
    ASSERT(firc_resolve_router_decide(router, q, &c, &r));
    ASSERT(r.blocked);
    ASSERT(firc_id_equal(ads->id, r.owner));
    ASSERT_EQ(FIRC_BLOCK_NXDOMAIN, r.answer);
    ASSERT_EQ(0u, r.mark);
    ASSERT_EQ((size_t)0, r.n_servers);

    firc_dns_msg_free(q);
    firc_resolve_router_free(router);
    firc_dns_pipeline_destroy(pl);
    firc_config_clear(&cfg);
    PASS();
}

static void add_answer_rule(firc_group_t *g, const char *domain, const char *answer)
{
    firc_rule_t *r = firc_rule_new();
    r->id = test_random_id();
    firc_strset(&r->type, "domain");
    firc_strset(&r->rule, domain);
    firc_strset(&r->answer, answer);
    r->enable = true;
    firc_group_add_rule(g, r);
}

static void admit_only(firc_group_t *g, const char *cidr)
{
    g->devices.allow = calloc(1, sizeof(char *));
    g->devices.allow[0] = strdup(cidr);
    g->devices.n_allow = 1;
}

typedef struct {
    firc_config_t cfg;
    firc_dns_pipeline_t *pl;
    firc_resolve_router_t *router;
} hosts_fx_t;

static firc_group_t *hosts_fx_group(hosts_fx_t *fx, const char *name, const char *iface, uint8_t id)
{
    firc_group_t *g = group(name, iface, id);
    firc_config_add_group(&fx->cfg, g);
    return g;
}

static bool hosts_fx_up(hosts_fx_t *fx)
{
    fx->pl = firc_dns_pipeline_create();
    fx->router = firc_resolve_router_new(fx->pl);
    if (fx->pl == NULL || fx->router == NULL) { return false; }
    firc_dns_pipeline_set_snapshot(fx->pl, firc_ruleset_snapshot_build(&fx->cfg));
    return true;
}

static void hosts_fx_down(hosts_fx_t *fx)
{
    firc_resolve_router_free(fx->router);
    firc_dns_pipeline_destroy(fx->pl);
    firc_config_clear(&fx->cfg);
}

static bool hosts_decide(hosts_fx_t *fx, const char *name, uint16_t qtype, const char *client, firc_dnsproxy_route_t *out)
{
    firc_ip_t c = {.len = 4};
    inet_pton(AF_INET, client, c.b);
    firc_dns_msg_t *q = query(name, qtype);
    memset(out, 0x5a, sizeof(*out));
    bool got = firc_resolve_router_decide(fx->router, q, &c, out);
    firc_dns_msg_free(q);
    return got;
}

TEST a_hosts_owner_is_claimed_with_its_addresses(void)
{
    hosts_fx_t fx;
    memset(&fx, 0, sizeof(fx));
    ASSERT_EQ(FIRC_OK, firc_config_init_defaults(&fx.cfg));
    firc_group_t *h = hosts_fx_group(&fx, "h", FIRC_IFACE_HOSTS, 1);
    add_answer_rule(h, "a.test", "10.0.0.1");
    add_answer_rule(h, "a.test", "10.0.0.2");
    add_answer_rule(h, "a.test", "fd00::1");
    ASSERT(hosts_fx_up(&fx));
    firc_dnsproxy_route_t r;
    ASSERT(hosts_decide(&fx, "a.test", FIRC_DNS_TYPE_AAAA, "192.168.1.5", &r));
    ASSERT(r.hosts != NULL);
    ASSERT_FALSE(r.blocked);
    ASSERT(firc_id_equal(h->id, r.owner));
    ASSERT(firc_id_equal(h->id, r.group_id));
    ASSERT_EQ(0u, r.mark);
    ASSERT_EQ((size_t)0, r.n_servers);
    ASSERT_FALSE(r.dns_only);
    firc_hosts_reply_t got = *r.hosts;
    free(r.hosts);
    ASSERT_EQ(0u, (unsigned)got.n_cname);
    ASSERT_FALSE(got.upstream);
    ASSERT_FALSE(got.servfail);
    ASSERT_EQ(2u, (unsigned)got.final.n4);
    ASSERT_MEM_EQ("\x0a\x00\x00\x01", got.final.v4[0], 4);
    ASSERT_MEM_EQ("\x0a\x00\x00\x02", got.final.v4[1], 4);
    ASSERT_EQ(1u, (unsigned)got.final.n6);
    ASSERT_EQ(0xfd, got.final.v6[0][0]);
    ASSERT_EQ(0x01, got.final.v6[0][15]);

    firc_dns_msg_t *q = query("a.test", 1);
    q->questions[0].qclass = 3;
    firc_ip_t c = {{192, 168, 1, 5}, 4};
    memset(&r, 0x5a, sizeof(r));
    ASSERT_FALSE(firc_resolve_router_decide(fx.router, q, &c, &r));
    ASSERT(r.hosts == NULL);
    firc_dns_msg_free(q);
    hosts_fx_down(&fx);
    PASS();
}

TEST a_hosts_owner_whose_table_misses_the_name_is_servfail(void)
{
    hosts_fx_t fx;
    memset(&fx, 0, sizeof(fx));
    ASSERT_EQ(FIRC_OK, firc_config_init_defaults(&fx.cfg));
    firc_group_t *h = hosts_fx_group(&fx, "h", FIRC_IFACE_HOSTS, 1);
    add_answer_rule(h, "a.test", "10.0.0.1");
    fx.pl = firc_dns_pipeline_create();
    fx.router = firc_resolve_router_new(fx.pl);
    ASSERT(fx.pl != NULL && fx.router != NULL);
    firc_ruleset_snapshot_t *snap = firc_ruleset_snapshot_build(&fx.cfg);
    ASSERT(snap != NULL && snap->n_groups == 1 && snap->groups[0]->answers != NULL);
    firc_hosts_table_free(snap->groups[0]->answers);
    snap->groups[0]->answers = firc_hosts_table_new();
    firc_dns_pipeline_set_snapshot(fx.pl, snap);
    firc_dnsproxy_route_t r;
    ASSERT(hosts_decide(&fx, "a.test", FIRC_DNS_TYPE_A, "192.168.1.5", &r));
    ASSERT(r.hosts != NULL);
    firc_hosts_reply_t got = *r.hosts;
    free(r.hosts);
    hosts_fx_down(&fx);
    ASSERT_EQ(0u, (unsigned)got.n_cname);
    ASSERT_FALSE(got.upstream);
    ASSERT(got.servfail);
    PASS();
}

TEST a_hosts_chain_follows_hosts_targets(void)
{
    hosts_fx_t fx;
    memset(&fx, 0, sizeof(fx));
    ASSERT_EQ(FIRC_OK, firc_config_init_defaults(&fx.cfg));
    firc_group_t *h1 = hosts_fx_group(&fx, "h1", FIRC_IFACE_HOSTS, 1);
    add_answer_rule(h1, "a.test", "b.test");
    add_answer_rule(h1, "c.test", "10.0.0.3");
    firc_group_t *h2 = hosts_fx_group(&fx, "h2", FIRC_IFACE_HOSTS, 2);
    add_answer_rule(h2, "b.test", "c.test");
    ASSERT(hosts_fx_up(&fx));
    firc_dnsproxy_route_t r;
    ASSERT(hosts_decide(&fx, "A.Test", FIRC_DNS_TYPE_A, "192.168.1.5", &r));
    ASSERT(r.hosts != NULL);
    ASSERT(firc_id_equal(h1->id, r.owner));
    firc_hosts_reply_t got = *r.hosts;
    free(r.hosts);
    ASSERT_EQ(2u, (unsigned)got.n_cname);
    ASSERT_STR_EQ("b.test", got.cname[0]);
    ASSERT_STR_EQ("c.test", got.cname[1]);
    ASSERT_FALSE(got.upstream);
    ASSERT_FALSE(got.servfail);
    ASSERT_EQ(1u, (unsigned)got.final.n4);
    ASSERT_MEM_EQ("\x0a\x00\x00\x03", got.final.v4[0], 4);
    hosts_fx_down(&fx);
    PASS();
}

TEST a_hosts_loop_is_servfail(void)
{
    hosts_fx_t fx;
    memset(&fx, 0, sizeof(fx));
    ASSERT_EQ(FIRC_OK, firc_config_init_defaults(&fx.cfg));
    firc_group_t *h = hosts_fx_group(&fx, "h", FIRC_IFACE_HOSTS, 1);
    add_answer_rule(h, "a.test", "b.test");
    add_answer_rule(h, "b.test", "a.test");
    add_answer_rule(h, "self.test", "self.test");
    ASSERT(hosts_fx_up(&fx));
    const char *names[] = {"a.test", "self.test"};
    for (size_t i = 0; i < 2; i++) {
        firc_dnsproxy_route_t r;
        ASSERT(hosts_decide(&fx, names[i], FIRC_DNS_TYPE_A, "192.168.1.5", &r));
        ASSERT(r.hosts != NULL);
        bool servfail = r.hosts->servfail;
        free(r.hosts);
        ASSERT(servfail);
    }
    hosts_fx_down(&fx);
    PASS();
}

TEST a_ninth_step_is_servfail(void)
{
    hosts_fx_t fx;
    memset(&fx, 0, sizeof(fx));
    ASSERT_EQ(FIRC_OK, firc_config_init_defaults(&fx.cfg));
    firc_group_t *h = hosts_fx_group(&fx, "h", FIRC_IFACE_HOSTS, 1);
    for (int i = 0; i < 9; i++) {
        char from[16], to[16];
        snprintf(from, sizeof(from), "n%d.test", i);
        snprintf(to, sizeof(to), "n%d.test", i + 1);
        add_answer_rule(h, from, to);
    }
    add_answer_rule(h, "n9.test", "10.0.0.9");
    ASSERT(hosts_fx_up(&fx));
    firc_dnsproxy_route_t r;
    ASSERT(hosts_decide(&fx, "n0.test", FIRC_DNS_TYPE_A, "192.168.1.5", &r));
    ASSERT(r.hosts != NULL);
    firc_hosts_reply_t nine = *r.hosts;
    free(r.hosts);
    ASSERT(nine.servfail);
    ASSERT(nine.n_cname <= 8);
    ASSERT_EQ(0u, (unsigned)nine.final.n4);
    ASSERT(hosts_decide(&fx, "n1.test", FIRC_DNS_TYPE_A, "192.168.1.5", &r));
    ASSERT(r.hosts != NULL);
    firc_hosts_reply_t got = *r.hosts;
    free(r.hosts);
    ASSERT_FALSE(got.servfail);
    ASSERT_EQ(8u, (unsigned)got.n_cname);
    ASSERT_STR_EQ("n2.test", got.cname[0]);
    ASSERT_STR_EQ("n9.test", got.cname[7]);
    ASSERT_EQ(1u, (unsigned)got.final.n4);
    ASSERT_MEM_EQ("\x0a\x00\x00\x09", got.final.v4[0], 4);
    hosts_fx_down(&fx);
    PASS();
}

TEST a_chain_leaving_the_hosts_groups_goes_upstream(void)
{
    hosts_fx_t fx;
    memset(&fx, 0, sizeof(fx));
    ASSERT_EQ(FIRC_OK, firc_config_init_defaults(&fx.cfg));
    firc_group_t *h = hosts_fx_group(&fx, "h", FIRC_IFACE_HOSTS, 1);
    add_answer_rule(h, "out.test", "www.example.com");
    add_answer_rule(h, "nobody.test", "www.example.org");
    add_answer_rule(h, "x.test", "lan.test");
    firc_group_t *routed = hosts_fx_group(&fx, "nl", "nwg0", 2);
    add_namespace_rule(routed, "example.com");
    firc_group_t *lan = hosts_fx_group(&fx, "lan", FIRC_IFACE_HOSTS, 3);
    add_answer_rule(lan, "lan.test", "10.0.0.4");
    admit_only(lan, "192.168.1.0/24");
    ASSERT(hosts_fx_up(&fx));

    const char *names[] = {"out.test", "nobody.test"};
    const char *targets[] = {"www.example.com", "www.example.org"};
    for (size_t i = 0; i < 2; i++) {
        firc_dnsproxy_route_t r;
        ASSERT(hosts_decide(&fx, names[i], FIRC_DNS_TYPE_A, "192.168.1.5", &r));
        ASSERT(r.hosts != NULL);
        firc_hosts_reply_t got = *r.hosts;
        free(r.hosts);
        ASSERT(got.upstream);
        ASSERT_FALSE(got.servfail);
        ASSERT_EQ(1u, (unsigned)got.n_cname);
        ASSERT_STR_EQ(targets[i], got.cname[0]);
        ASSERT_EQ(0u, (unsigned)got.final.n4);
    }

    firc_dnsproxy_route_t r;
    ASSERT(hosts_decide(&fx, "x.test", FIRC_DNS_TYPE_A, "10.0.0.5", &r));
    ASSERT(r.hosts != NULL);
    bool denied_upstream = r.hosts->upstream;
    free(r.hosts);
    ASSERT(denied_upstream);
    ASSERT(hosts_decide(&fx, "x.test", FIRC_DNS_TYPE_A, "192.168.1.5", &r));
    ASSERT(r.hosts != NULL);
    firc_hosts_reply_t got = *r.hosts;
    free(r.hosts);
    ASSERT_FALSE(got.upstream);
    ASSERT_EQ(1u, (unsigned)got.final.n4);
    ASSERT_MEM_EQ("\x0a\x00\x00\x04", got.final.v4[0], 4);
    hosts_fx_down(&fx);
    PASS();
}

TEST a_device_the_hosts_group_denies_gets_the_next_group(void)
{
    hosts_fx_t fx;
    memset(&fx, 0, sizeof(fx));
    ASSERT_EQ(FIRC_OK, firc_config_init_defaults(&fx.cfg));
    firc_group_t *h = hosts_fx_group(&fx, "h", FIRC_IFACE_HOSTS, 1);
    add_answer_rule(h, "a.test", "10.0.0.1");
    admit_only(h, "192.168.1.0/24");
    firc_group_t *ads = hosts_fx_group(&fx, "ads", FIRC_IFACE_BLOCK, 2);
    ads->block = FIRC_BLOCK_NXDOMAIN;
    add_namespace_rule(ads, "a.test");
    ASSERT(hosts_fx_up(&fx));
    firc_dnsproxy_route_t r;
    ASSERT(hosts_decide(&fx, "a.test", FIRC_DNS_TYPE_A, "10.0.0.5", &r));
    ASSERT(r.blocked);
    ASSERT(r.hosts == NULL);
    ASSERT(firc_id_equal(ads->id, r.owner));
    ASSERT(hosts_decide(&fx, "a.test", FIRC_DNS_TYPE_A, "192.168.1.5", &r));
    ASSERT_FALSE(r.blocked);
    ASSERT(r.hosts != NULL);
    free(r.hosts);
    hosts_fx_down(&fx);
    PASS();
}

static bool chain_from(hosts_fx_t *fx, const firc_group_t *owner, const char *qname, firc_hosts_reply_t *h)
{
    firc_dnsproxy_route_t out;
    if (!hosts_decide(fx, qname, FIRC_DNS_TYPE_A, "192.168.1.5", &out) || out.hosts == NULL) { return false; }
    *h = *out.hosts;
    free(out.hosts);
    return firc_id_equal(owner->id, out.group_id) && firc_id_equal(owner->id, out.owner) && !out.blocked;
}

static bool claims(hosts_fx_t *fx, const char *qname)
{
    firc_dnsproxy_route_t out;
    bool got = hosts_decide(fx, qname, FIRC_DNS_TYPE_A, "192.168.1.5", &out);
    bool claimed = got && out.hosts != NULL;
    free(claimed ? out.hosts : NULL);
    return claimed;
}

TEST a_routing_chain_follows_a_hosts_name(void)
{
    hosts_fx_t fx;
    memset(&fx, 0, sizeof(fx));
    ASSERT_EQ(FIRC_OK, firc_config_init_defaults(&fx.cfg));
    firc_group_t *r = hosts_fx_group(&fx, "r", "nwg0", 1);
    add_answer_rule(r, "a.test", "b.test");
    firc_group_t *h = hosts_fx_group(&fx, "h", FIRC_IFACE_HOSTS, 2);
    add_answer_rule(h, "b.test", "10.0.0.2");
    ASSERT(hosts_fx_up(&fx));
    firc_hosts_reply_t got;
    ASSERT(chain_from(&fx, r, "a.test", &got));
    ASSERT(got.routed);
    ASSERT_FALSE(got.upstream);
    ASSERT_FALSE(got.servfail);
    ASSERT_EQ(1u, (unsigned)got.n_cname);
    ASSERT_STR_EQ("b.test", got.cname[0]);
    ASSERT_EQ(1u, (unsigned)got.final.n4);
    ASSERT_MEM_EQ("\x0a\x00\x00\x02", got.final.v4[0], 4);
    hosts_fx_down(&fx);
    PASS();
}

TEST a_routing_chain_follows_another_routing_answer(void)
{
    hosts_fx_t fx;
    memset(&fx, 0, sizeof(fx));
    ASSERT_EQ(FIRC_OK, firc_config_init_defaults(&fx.cfg));
    firc_group_t *r1 = hosts_fx_group(&fx, "r1", "nwg0", 1);
    add_answer_rule(r1, "a.test", "b.test");
    add_answer_rule(r1, "x.test", "plain.test");
    add_answer_rule(r1, "self.test", "own.test");
    add_answer_rule(r1, "own.test", "fd00::7");
    firc_group_t *r2 = hosts_fx_group(&fx, "r2", "nwg1", 2);
    add_answer_rule(r2, "b.test", "10.8.0.5");
    add_namespace_rule(r2, "plain.test");
    ASSERT(hosts_fx_up(&fx));

    firc_hosts_reply_t got;
    ASSERT(chain_from(&fx, r1, "a.test", &got));
    ASSERT(got.routed);
    ASSERT_FALSE(got.upstream);
    ASSERT_FALSE(got.servfail);
    ASSERT_EQ(1u, (unsigned)got.n_cname);
    ASSERT_STR_EQ("b.test", got.cname[0]);
    ASSERT_EQ(1u, (unsigned)got.final.n4);
    ASSERT_MEM_EQ("\x0a\x08\x00\x05", got.final.v4[0], 4);

    firc_hosts_reply_t out;
    ASSERT(chain_from(&fx, r1, "x.test", &out));
    ASSERT(out.upstream);
    ASSERT_FALSE(out.servfail);
    ASSERT_EQ(1u, (unsigned)out.n_cname);
    ASSERT_STR_EQ("plain.test", out.cname[0]);
    ASSERT_EQ(0u, (unsigned)out.final.n4);

    firc_hosts_reply_t own;
    ASSERT(chain_from(&fx, r1, "self.test", &own));
    ASSERT_FALSE(own.upstream);
    ASSERT_FALSE(own.servfail);
    ASSERT_EQ(1u, (unsigned)own.n_cname);
    ASSERT_EQ(1u, (unsigned)own.final.n6);
    ASSERT_EQ(0xfd, own.final.v6[0][0]);
    ASSERT_EQ(0x07, own.final.v6[0][15]);
    hosts_fx_down(&fx);
    PASS();
}

TEST a_hosts_chain_does_not_follow_a_routing_answer(void)
{
    hosts_fx_t fx;
    memset(&fx, 0, sizeof(fx));
    ASSERT_EQ(FIRC_OK, firc_config_init_defaults(&fx.cfg));
    firc_group_t *h = hosts_fx_group(&fx, "h", FIRC_IFACE_HOSTS, 1);
    add_answer_rule(h, "a.test", "b.test");
    firc_group_t *r = hosts_fx_group(&fx, "r", "nwg0", 2);
    add_answer_rule(r, "b.test", "10.8.0.5");
    ASSERT(hosts_fx_up(&fx));
    firc_hosts_reply_t got;
    ASSERT(chain_from(&fx, h, "a.test", &got));
    ASSERT_FALSE(got.routed);
    ASSERT(got.upstream);
    ASSERT_FALSE(got.servfail);
    ASSERT_EQ(1u, (unsigned)got.n_cname);
    ASSERT_STR_EQ("b.test", got.cname[0]);
    ASSERT_EQ(0u, (unsigned)got.final.n4);
    hosts_fx_down(&fx);
    PASS();
}

TEST a_routing_chain_ninth_step_is_servfail(void)
{
    hosts_fx_t fx;
    memset(&fx, 0, sizeof(fx));
    ASSERT_EQ(FIRC_OK, firc_config_init_defaults(&fx.cfg));
    firc_group_t *r1 = hosts_fx_group(&fx, "r1", "nwg0", 1);
    firc_group_t *r2 = hosts_fx_group(&fx, "r2", "nwg1", 2);
    for (int i = 0; i < 9; i++) {
        char from[16], to[16];
        snprintf(from, sizeof(from), "n%d.test", i);
        snprintf(to, sizeof(to), "n%d.test", i + 1);
        add_answer_rule(i % 2 == 0 ? r1 : r2, from, to);
    }
    add_answer_rule(r2, "n9.test", "10.0.0.9");
    ASSERT(hosts_fx_up(&fx));
    firc_hosts_reply_t nine;
    ASSERT(chain_from(&fx, r1, "n0.test", &nine));
    ASSERT(nine.servfail);
    ASSERT_FALSE(nine.upstream);
    ASSERT_EQ(FIRC_HOSTS_CHAIN, (int)nine.n_cname);
    ASSERT_EQ(0u, (unsigned)nine.final.n4);
    firc_hosts_reply_t eight;
    ASSERT(chain_from(&fx, r2, "n1.test", &eight));
    ASSERT_FALSE(eight.servfail);
    ASSERT_FALSE(eight.upstream);
    ASSERT_EQ(8u, (unsigned)eight.n_cname);
    ASSERT_STR_EQ("n2.test", eight.cname[0]);
    ASSERT_STR_EQ("n9.test", eight.cname[7]);
    ASSERT_EQ(1u, (unsigned)eight.final.n4);
    ASSERT_MEM_EQ("\x0a\x00\x00\x09", eight.final.v4[0], 4);
    hosts_fx_down(&fx);
    PASS();
}

TEST a_hosts_group_claim_is_unchanged(void)
{
    hosts_fx_t fx;
    memset(&fx, 0, sizeof(fx));
    ASSERT_EQ(FIRC_OK, firc_config_init_defaults(&fx.cfg));
    firc_group_t *h = hosts_fx_group(&fx, "h", FIRC_IFACE_HOSTS, 1);
    add_answer_rule(h, "a.test", "10.0.0.1");
    firc_group_t *r = hosts_fx_group(&fx, "r", "nwg0", 2);
    add_answer_rule(r, "pin.test", "10.8.0.5");
    add_namespace_rule(r, "plain.test");
    firc_group_t *bare = hosts_fx_group(&fx, "bare", "nwg1", 3);
    add_namespace_rule(bare, "bare.test");
    ASSERT(hosts_fx_up(&fx));
    ASSERT(claims(&fx, "a.test"));
    ASSERT(claims(&fx, "pin.test"));
    ASSERT_FALSE(claims(&fx, "x.plain.test"));
    ASSERT_FALSE(claims(&fx, "x.bare.test"));
    firc_hosts_reply_t got;
    ASSERT(chain_from(&fx, h, "a.test", &got));
    ASSERT_FALSE(got.routed);
    hosts_fx_down(&fx);
    PASS();
}

static bool answered_fx_up(hosts_fx_t *fx, bool publish)
{
    memset(fx, 0, sizeof(*fx));
    if (firc_config_init_defaults(&fx->cfg) != FIRC_OK) { return false; }
    firc_group_t *r = hosts_fx_group(fx, "r", "nwg0", 1);
    add_answer_rule(r, "pin.test", "10.8.0.5");
    add_namespace_rule(r, "plain.test");
    firc_group_t *off = hosts_fx_group(fx, "off", "nwg1", 2);
    off->resolve.tunnel = false;
    add_answer_rule(off, "offpin.test", "10.8.0.6");
    if (!hosts_fx_up(fx)) { return false; }
    if (!publish) { return true; }
    static firc_resolver_addr_t fw[1];
    fw[0] = addr("9.9.9.9");
    firc_resolve_input_t in[2] = {
        {.group = r, .mark = MARK1, .firmware = fw, .n_firmware = 1},
        {.group = off, .mark = MARK1, .firmware = fw, .n_firmware = 1},
    };
    firc_resolve_table_t t;
    if (firc_resolve_table_build(in, 2, NULL, &t) != FIRC_OK) { return false; }
    firc_resolve_router_publish(fx->router, &t);
    return true;
}

TEST an_answered_name_of_a_routing_group_is_claimed_with_its_route(void)
{
    hosts_fx_t fx;
    ASSERT(answered_fx_up(&fx, true));
    firc_group_t *r = fx.cfg.groups[0];
    const uint16_t types[] = {FIRC_DNS_TYPE_A, FIRC_DNS_TYPE_AAAA, FIRC_DNS_TYPE_MX};
    for (size_t i = 0; i < 3; i++) {
        firc_dnsproxy_route_t out;
        ASSERT(hosts_decide(&fx, "pin.test", types[i], "192.168.1.5", &out));
        ASSERT(out.hosts != NULL);
        firc_hosts_reply_t got = *out.hosts;
        free(out.hosts);
        ASSERT(got.routed);
        ASSERT_FALSE(got.upstream);
        ASSERT_FALSE(got.servfail);
        ASSERT_EQ(1u, (unsigned)got.final.n4);
        ASSERT_MEM_EQ("\x0a\x08\x00\x05", got.final.v4[0], 4);
        ASSERT_FALSE(out.blocked);
        ASSERT_FALSE(out.dns_only);
        ASSERT(firc_id_equal(r->id, out.owner));
        ASSERT(firc_id_equal(r->id, out.group_id));
        ASSERT_STR_EQ("r", out.group_name);
        ASSERT_EQ(MARK1, out.mark);
        ASSERT(out.gen != 0);
        ASSERT_EQ((size_t)1, out.n_servers);
        const struct sockaddr_in *s4 = (const struct sockaddr_in *)&out.servers[0];
        ASSERT_EQ(AF_INET, s4->sin_family);
        ASSERT_EQ(htons(53), s4->sin_port);
        ASSERT_EQ(htonl(0x09090909u), s4->sin_addr.s_addr);
    }
    firc_dns_msg_t *q = query("pin.test", FIRC_DNS_TYPE_A);
    q->questions[0].qclass = 3;
    firc_ip_t c = {{192, 168, 1, 5}, 4};
    firc_dnsproxy_route_t out;
    memset(&out, 0x5a, sizeof(out));
    ASSERT(firc_resolve_router_decide(fx.router, q, &c, &out));
    ASSERT(out.hosts == NULL);
    ASSERT_EQ(MARK1, out.mark);
    firc_dns_msg_free(q);
    hosts_fx_down(&fx);
    PASS();
}

TEST an_unanswered_name_of_the_same_group_is_routed_as_before(void)
{
    hosts_fx_t fx;
    ASSERT(answered_fx_up(&fx, true));
    firc_dnsproxy_route_t out;
    ASSERT(hosts_decide(&fx, "x.plain.test", FIRC_DNS_TYPE_A, "192.168.1.5", &out));
    ASSERT(out.hosts == NULL);
    ASSERT_FALSE(out.blocked);
    ASSERT(firc_id_equal(fx.cfg.groups[0]->id, out.owner));
    ASSERT_EQ(MARK1, out.mark);
    ASSERT_EQ((size_t)1, out.n_servers);
    hosts_fx_down(&fx);
    PASS();
}

TEST a_down_group_claims_with_no_servers(void)
{
    hosts_fx_t fx;
    ASSERT(answered_fx_up(&fx, false));
    firc_dnsproxy_route_t out;
    ASSERT(hosts_decide(&fx, "pin.test", FIRC_DNS_TYPE_A, "192.168.1.5", &out));
    ASSERT(out.hosts != NULL);
    bool routed = out.hosts->routed;
    free(out.hosts);
    ASSERT(routed);
    ASSERT(firc_id_equal(fx.cfg.groups[0]->id, out.owner));
    ASSERT_EQ(0u, out.mark);
    ASSERT_EQ((size_t)0, out.n_servers);
    ASSERT_FALSE(hosts_decide(&fx, "x.plain.test", FIRC_DNS_TYPE_A, "192.168.1.5", &out));
    ASSERT(out.hosts == NULL);
    hosts_fx_down(&fx);

    ASSERT(answered_fx_up(&fx, true));
    ASSERT(hosts_decide(&fx, "offpin.test", FIRC_DNS_TYPE_A, "192.168.1.5", &out));
    ASSERT(out.hosts != NULL);
    free(out.hosts);
    ASSERT(firc_id_equal(fx.cfg.groups[1]->id, out.owner));
    ASSERT_EQ(0u, out.mark);
    ASSERT_EQ((size_t)0, out.n_servers);
    hosts_fx_down(&fx);
    PASS();
}

TEST a_hosts_claim_never_carries_a_route(void)
{
    hosts_fx_t fx;
    memset(&fx, 0, sizeof(fx));
    ASSERT_EQ(FIRC_OK, firc_config_init_defaults(&fx.cfg));
    firc_group_t *h = hosts_fx_group(&fx, "h", FIRC_IFACE_HOSTS, 1);
    add_answer_rule(h, "a.test", "target.test");
    ASSERT(hosts_fx_up(&fx));
    static firc_resolver_addr_t fw[1];
    fw[0] = addr("9.9.9.9");
    firc_resolve_input_t in[1] = {{.group = h, .mark = MARK1, .firmware = fw, .n_firmware = 1}};
    firc_resolve_table_t t;
    ASSERT_EQ(FIRC_OK, firc_resolve_table_build(in, 1, NULL, &t));
    firc_resolve_router_publish(fx.router, &t);
    firc_dnsproxy_route_t out;
    ASSERT(hosts_decide(&fx, "a.test", FIRC_DNS_TYPE_A, "192.168.1.5", &out));
    ASSERT(out.hosts != NULL);
    free(out.hosts);
    ASSERT_EQ(0u, out.mark);
    ASSERT_EQ((size_t)0, out.n_servers);
    hosts_fx_down(&fx);
    PASS();
}

TEST a_denied_device_skips_the_answer(void)
{
    hosts_fx_t fx;
    memset(&fx, 0, sizeof(fx));
    ASSERT_EQ(FIRC_OK, firc_config_init_defaults(&fx.cfg));
    firc_group_t *r = hosts_fx_group(&fx, "r", "nwg0", 1);
    add_answer_rule(r, "pin.test", "10.8.0.5");
    admit_only(r, "192.168.1.0/24");
    firc_group_t *next = hosts_fx_group(&fx, "next", "nwg1", 2);
    add_namespace_rule(next, "pin.test");
    ASSERT(hosts_fx_up(&fx));
    static firc_resolver_addr_t fw[1];
    fw[0] = addr("9.9.9.9");
    firc_resolve_input_t in[2] = {
        {.group = r, .mark = MARK1, .firmware = fw, .n_firmware = 1},
        {.group = next, .mark = MARK1 + 0x10000u, .firmware = fw, .n_firmware = 1},
    };
    firc_resolve_table_t t;
    ASSERT_EQ(FIRC_OK, firc_resolve_table_build(in, 2, NULL, &t));
    firc_resolve_router_publish(fx.router, &t);
    firc_dnsproxy_route_t out;
    ASSERT(hosts_decide(&fx, "pin.test", FIRC_DNS_TYPE_A, "10.0.0.5", &out));
    ASSERT(out.hosts == NULL);
    ASSERT(firc_id_equal(next->id, out.owner));
    ASSERT_EQ(MARK1 + 0x10000u, out.mark);
    ASSERT(hosts_decide(&fx, "pin.test", FIRC_DNS_TYPE_A, "192.168.1.5", &out));
    ASSERT(out.hosts != NULL);
    free(out.hosts);
    ASSERT(firc_id_equal(r->id, out.owner));
    hosts_fx_down(&fx);
    PASS();
}

/* Catches: the owner of a declined, routed or blocked query left unset, or another group's id reported. */
TEST the_owner_is_reported_when_the_route_is_declined(void)
{
    decide_fx_t fx;
    ASSERT(decide_fx_up(&fx));
    firc_dnsproxy_route_t r;
    memset(&r, 0x5a, sizeof(r));
    ASSERT_FALSE(decide(&fx, "x.bh.test", 1, "192.168.1.5", &r));
    ASSERT(firc_id_equal(fx.cfg.groups[4]->id, r.owner));
    memset(&r, 0x5a, sizeof(r));
    ASSERT_FALSE(decide(&fx, "x.off.test", 1, "192.168.1.5", &r));
    ASSERT(firc_id_equal(fx.cfg.groups[1]->id, r.owner));
    memset(&r, 0x5a, sizeof(r));
    ASSERT(decide(&fx, "a.example.com", 1, "192.168.1.5", &r));
    ASSERT(firc_id_equal(fx.cfg.groups[0]->id, r.owner));
    decide_fx_down(&fx);
    PASS();
}

/* Catches: the router stricter than the selector for an unknown client. */
TEST a_query_with_no_client_address_is_routed_like_the_pipeline_covers_it(void)
{
    decide_fx_t fx;
    ASSERT(decide_fx_up(&fx));
    firc_dnsproxy_route_t r;
    ASSERT(decide(&fx, "a.example.com", 1, NULL, &r));
    ASSERT_EQ(MARK1, r.mark);
    decide_fx_down(&fx);
    PASS();
}

/* Catches: the routing decision filtering on qtype. */
TEST every_query_type_is_routed(void)
{
    decide_fx_t fx;
    ASSERT(decide_fx_up(&fx));
    firc_dnsproxy_route_t r;
    const uint16_t types[] = {1, 28, 16 , 15 , 65 , 33 };
    for (size_t i = 0; i < sizeof(types) / sizeof(types[0]); i++) {
        ASSERTm("qtype", decide(&fx, "a.example.com", types[i], "192.168.1.5", &r));
    }
    decide_fx_down(&fx);
    PASS();
}

/* Catches: an unowned, uncovered, off, resolverless, unmarked or blackhole query tunnelled. */
TEST what_is_not_routed_goes_to_the_common_upstream(void)
{
    decide_fx_t fx;
    ASSERT(decide_fx_up(&fx));
    firc_dnsproxy_route_t r;
    ASSERT_FALSEm("no owner", decide(&fx, "a.example.org", 1, "192.168.1.5", &r));
    ASSERT_FALSEm("not covered", decide(&fx, "a.example.com", 1, "10.0.0.5", &r));
    ASSERT_FALSEm("switch off", decide(&fx, "x.off.test", 1, "192.168.1.5", &r));
    ASSERT_FALSEm("no resolver", decide(&fx, "x.none.test", 1, "192.168.1.5", &r));
    ASSERT_FALSEm("mark 0", decide(&fx, "x.unmarked.test", 1, "192.168.1.5", &r));
    ASSERT_FALSEm("blackhole", decide(&fx, "x.bh.test", 1, "192.168.1.5", &r));
    firc_resolve_router_t *bare = firc_resolve_router_new(NULL);
    firc_dns_msg_t *q = query("a.example.com", 1);
    firc_ip_t c = {.b = {192, 168, 1, 5}, .len = 4};
    ASSERT_FALSEm("no pipeline", firc_resolve_router_decide(bare, q, &c, &r));
    firc_dns_msg_free(q);
    firc_resolve_router_free(bare);
    decide_fx_down(&fx);
    PASS();
}

/* Catches: the router's owner fixed by the first match, or a device falling through when its group cannot resolve. */
TEST a_lower_groups_device_is_resolved_by_its_group_and_never_through_another(void)
{
    decide_fx_t fx;
    memset(&fx, 0, sizeof(fx));
    ASSERT_EQ(FIRC_OK, firc_config_init_defaults(&fx.cfg));
    firc_group_t *a = group("a", "nwg0", 1);
    add_namespace_rule(a, "shared.test");
    a->devices.allow = calloc(1, sizeof(char *));
    a->devices.allow[0] = strdup("192.168.1.5");
    a->devices.n_allow = 1;
    firc_config_add_group(&fx.cfg, a);
    firc_group_t *b = group("b", "nwg1", 2);
    add_namespace_rule(b, "shared.test");
    firc_config_add_group(&fx.cfg, b);
    fx.pl = firc_dns_pipeline_create();
    fx.router = firc_resolve_router_new(fx.pl);
    ASSERT(fx.pl != NULL && fx.router != NULL);
    firc_dns_pipeline_set_snapshot(fx.pl, firc_ruleset_snapshot_build(&fx.cfg));
    static firc_resolver_addr_t fw[1];
    fw[0] = addr("9.9.9.9");
    firc_resolve_input_t in[2] = {
        {.group = a, .mark = 0, .firmware = fw, .n_firmware = 1},
        {.group = b, .mark = MARK1, .firmware = fw, .n_firmware = 1},
    };
    firc_resolve_table_t t;
    ASSERT_EQ(FIRC_OK, firc_resolve_table_build(in, 2, NULL, &t));
    firc_resolve_router_publish(fx.router, &t);
    firc_dnsproxy_route_t r;
    ASSERT_FALSEm("A's device stays with A, which cannot resolve", decide(&fx, "x.shared.test", 1, "192.168.1.5", &r));
    ASSERTm("B's device goes to B's resolver", decide(&fx, "x.shared.test", 1, "192.168.1.9", &r));
    ASSERT(firc_id_equal(b->id, r.group_id));
    decide_fx_down(&fx);
    PASS();
}

/* Catches: an unchanged group reported stale, a changed one missed, or rewired taken for removed. */
TEST the_stale_groups_are_the_removed_and_the_rewired(void)
{
    firc_group_t *g = group("g", "nwg0", 1), *h = group("h", "nwg1", 2), *k = group("k", "nwg2", 3);
    firc_resolver_addr_t fw[1] = {addr("9.9.9.9")};
    firc_resolve_input_t in[3] = {
        {.group = g, .mark = MARK1, .firmware = fw, .n_firmware = 1},
        {.group = h, .mark = 0x40020000u, .firmware = fw, .n_firmware = 1},
        {.group = k, .mark = 0x40030000u, .firmware = fw, .n_firmware = 1},
    };
    firc_resolve_table_t a = {0}, b = {0};
    ASSERT_EQ(FIRC_OK, firc_resolve_table_build(in, 3, NULL, &a));
    in[1].mark = 0x40040000u;
    ASSERT_EQ(FIRC_OK, firc_resolve_table_build(in, 2, &a, &b));
    firc_id_t out[4];
    size_t n = firc_resolve_table_stale(&a, &b, out, 4);
    ASSERT_EQ((size_t)2, n);
    ASSERT(firc_id_equal(out[0], h->id));
    ASSERT(firc_id_equal(out[1], k->id));
    ASSERT_EQm("cap bounds the list", (size_t)1, firc_resolve_table_stale(&a, &b, out, 1));
    ASSERT(firc_id_equal(out[0], h->id));
    ASSERT_EQ((size_t)0, firc_resolve_table_stale(&b, &b, out, 4));
    ASSERT_EQ((size_t)0, firc_resolve_table_stale(NULL, &b, out, 4));

    ASSERT_EQm("only k is gone", (size_t)1, firc_resolve_table_gone(&a, &b, out, 4));
    ASSERT(firc_id_equal(out[0], k->id));
    ASSERT_EQ((size_t)0, firc_resolve_table_gone(&b, &b, out, 4));
    ASSERT_EQ((size_t)0, firc_resolve_table_gone(NULL, &b, out, 4));
    firc_resolve_table_t empty = {0};
    ASSERT_EQm("everything is gone from an empty table", (size_t)2, firc_resolve_table_gone(&b, &empty, out, 4));
    firc_resolve_table_free(&a);
    firc_resolve_table_free(&b);
    firc_group_free(g);
    firc_group_free(h);
    firc_group_free(k);
    PASS();
}

static firc_dns_msg_t *aaaa_reply(const char *name)
{
    uint8_t b[300] = {0};
    b[1] = 0x42;
    b[2] = 0x81;
    b[3] = 0x80;
    b[5] = 1;
    b[7] = 1;
    size_t p = 12;
    for (const char *s = name; *s != '\0';) {
        const char *dot = strchr(s, '.');
        size_t l = dot != NULL ? (size_t)(dot - s) : strlen(s);
        b[p++] = (uint8_t)l;
        memcpy(b + p, s, l);
        p += l;
        s += l + (dot != NULL ? 1 : 0);
    }
    b[p++] = 0;
    const uint8_t tail[] = {0, 28, 0, 1, 0xc0, 12, 0, 28, 0, 1, 0, 0, 0, 60, 0, 16,
                            0x26, 0x06, 0x47, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1};
    memcpy(b + p, tail, sizeof(tail));
    p += sizeof(tail);
    firc_dns_msg_t *m = NULL;
    return firc_dns_msg_parse(b, p, &m) == FIRC_OK ? m : NULL;
}

static size_t answers_after(firc_dns_pipeline_t *pl, const char *name)
{
    firc_dns_msg_t *m = aaaa_reply(name);
    if (m == NULL) { return 99; }
    (void)firc_dns_pipeline_handle_message(pl, m, 1000, NULL, NULL);
    size_t n = m->n_answers;
    firc_dns_msg_free(m);
    return n;
}

/* Catches: the v6 flag not carried into the published route, or a republish not reaching the pipeline. */
TEST a_published_v6_flag_reaches_the_answer_and_flips_with_the_next_publish(void)
{
    firc_config_t cfg;
    ASSERT_EQ(FIRC_OK, firc_config_init_defaults(&cfg));
    firc_group_t *g = group("wg", "nwg0", 1);
    add_namespace_rule(g, "example.com");
    firc_config_add_group(&cfg, g);
    firc_fakeip_cfg_t pc = {0};
    pc.v4.base = (firc_ip_t){.b = {198, 18}, .len = 4};
    pc.v4.pool_cidr = 15;
    pc.v4.chunk_cidr = 24;
    pc.v6.base = (firc_ip_t){.b = {0xfd, 0x37, 0x9a}, .len = 16};
    pc.v6.pool_cidr = 48;
    pc.v6.chunk_cidr = 64;
    pc.max_names = 16;
    pc.idle_secs = 86400;
    pc.clamp_secs = 300;
    firc_fakeip_t *pool = NULL;
    ASSERT_EQ(FIRC_OK, firc_fakeip_new(&pc, &pool));
    firc_dns_pipeline_t *pl = firc_dns_pipeline_create();
    firc_resolve_router_t *r = firc_resolve_router_new(pl);
    ASSERT(pl != NULL && r != NULL);
    firc_dns_pipeline_set_snapshot(pl, firc_ruleset_snapshot_build(&cfg));
    firc_dns_pipeline_set_pool(pl, pool, 300);
    firc_dns_pipeline_set_v6_fn(pl, firc_resolve_router_carries_v6, r);

    firc_id_t unknown = {0};
    ASSERT_FALSEm("nothing published: no group carries v6", firc_resolve_router_carries_v6(r, g->id));
    firc_resolve_input_t in = {.group = g, .mark = MARK1, .v6_route = false};
    firc_resolve_table_t t = {0};
    ASSERT_EQ(FIRC_OK, firc_resolve_table_build(&in, 1, firc_resolve_router_table(r), &t));
    firc_resolve_router_publish(r, &t);
    ASSERT_EQ_FMTm("no v6 route: NODATA", (size_t)0, answers_after(pl, "a.example.com"), "%zu");

    in.v6_route = true;
    ASSERT_EQ(FIRC_OK, firc_resolve_table_build(&in, 1, firc_resolve_router_table(r), &t));
    firc_resolve_router_publish(r, &t);
    ASSERT(firc_resolve_router_carries_v6(r, g->id));
    ASSERT_FALSEm("a group the table lacks", firc_resolve_router_carries_v6(r, unknown));
    ASSERT_EQ_FMTm("a v6 route: the fake AAAA", (size_t)1, answers_after(pl, "a.example.com"), "%zu");

    in.v6_route = false;
    ASSERT_EQ(FIRC_OK, firc_resolve_table_build(&in, 1, firc_resolve_router_table(r), &t));
    firc_resolve_router_publish(r, &t);
    ASSERT_EQ_FMTm("and back", (size_t)0, answers_after(pl, "a.example.com"), "%zu");

    firc_resolve_router_free(r);
    firc_dns_pipeline_destroy(pl);
    firc_fakeip_free(pool);
    firc_config_clear(&cfg);
    PASS();
}

/* Catches: the cross flag granted on v6 alone, on kernel TCP alone, or for a group the table lacks. */
TEST cross_v6_needs_both_v6_and_kernel_tcp(void)
{
    firc_group_t *g[4] = {group("none", "tunvless0", 1), group("v6", "tunvless0", 2), group("ktcp", "tunvless0", 3),
                          group("both", "tunvless0", 4)};
    firc_resolve_input_t in[] = {
        {.group = g[0], .mark = MARK1, .v6_route = false, .ktcp = false},
        {.group = g[1], .mark = MARK1, .v6_route = true, .ktcp = false},
        {.group = g[2], .mark = MARK1, .v6_route = false, .ktcp = true},
        {.group = g[3], .mark = MARK1, .v6_route = true, .ktcp = true},
    };
    firc_resolve_router_t *r = firc_resolve_router_new(NULL);
    ASSERT(r != NULL);
    firc_resolve_table_t t = {0};
    ASSERT_EQ(FIRC_OK, firc_resolve_table_build(in, 4, NULL, &t));
    firc_resolve_router_publish(r, &t);
    ASSERT_FALSE(firc_resolve_router_cross_v6(r, g[0]->id));
    ASSERT_FALSE(firc_resolve_router_cross_v6(r, g[1]->id));
    ASSERT_FALSE(firc_resolve_router_cross_v6(r, g[2]->id));
    ASSERT(firc_resolve_router_cross_v6(r, g[3]->id));
    firc_id_t unknown = {0};
    ASSERT_FALSE(firc_resolve_router_cross_v6(r, unknown));
    ASSERT_FALSE(firc_resolve_router_cross_v6(NULL, g[3]->id));
    firc_resolve_router_free(r);
    for (size_t i = 0; i < 4; i++) { firc_group_free(g[i]); }
    PASS();
}

TEST a_route_names_the_active_entry_not_the_first(void)
{
    firc_group_t *g = group("listed", "up0", 1);
    firc_resolve_input_t in[] = {
        {.group = g, .mark = MARK1, .iface = "up1"},
        {.group = g, .mark = MARK1, .iface = NULL},
    };
    firc_resolve_table_t t = {0};
    ASSERT_EQ(FIRC_OK, firc_resolve_table_build(in, 2, NULL, &t));
    ASSERT_EQ((size_t)2, t.n);
    ASSERT_STR_EQ("up1", t.items[0].iface);
    ASSERT_STR_EQ("up0", t.items[1].iface);
    firc_resolve_table_free(&t);
    firc_group_free(g);
    PASS();
}

static const char *interned_urls[8];

static uint16_t fake_intern(void *ud, const char *url)
{
    (void)ud;
    for (uint16_t i = 0; i < 8 && interned_urls[i] != NULL; i++) {
        if (strcmp(interned_urls[i], url) == 0) { return (uint16_t)(i + 1); }
    }
    return 0;
}

static void intern_reset(const char *a, const char *b)
{
    memset(interned_urls, 0, sizeof(interned_urls));
    interned_urls[0] = a;
    interned_urls[1] = b;
}

TEST a_dns_group_is_usable_without_a_mark(void)
{
    firc_group_t *g = group("d", "dns", 1);
    firc_strset(&g->resolve.server, "9.9.9.9");
    firc_resolve_input_t in = {.group = g, .mark = 0};
    firc_resolve_table_t t = {0};
    ASSERT_EQ(FIRC_OK, firc_resolve_table_build(&in, 1, NULL, &t));
    ASSERT(t.items[0].dns_only);
    ASSERT_EQ((uint32_t)0, t.items[0].mark);
    ASSERT_EQ(FIRC_RESOLVE_SOURCE_GROUP, t.items[0].source);
    ASSERT_EQ((size_t)1, t.items[0].n_servers);
    ASSERT(firc_resolve_route_usable(&t.items[0]));
    firc_resolve_table_free(&t);
    firc_group_free(g);
    PASS();
}

TEST a_routed_group_without_a_mark_stays_unusable_with_doh(void)
{
    intern_reset("https://a.example/d", NULL);
    firc_group_t *g = group("g", "nwg0", 1);
    firc_strset(&g->resolve.server, "https://a.example/d");
    firc_resolve_input_t in = {.group = g, .mark = 0, .intern = fake_intern};
    firc_resolve_table_t t = {0};
    ASSERT_EQ(FIRC_OK, firc_resolve_table_build(&in, 1, NULL, &t));
    ASSERT_EQ((size_t)1, t.items[0].n_servers);
    ASSERT_FALSE(t.items[0].dns_only);
    ASSERT_FALSE(firc_resolve_route_usable(&t.items[0]));
    firc_resolve_table_free(&t);
    firc_group_free(g);
    PASS();
}

TEST a_dns_group_never_takes_the_firmwares_resolvers(void)
{
    firc_group_t *g = group("d", "dns", 1);
    firc_resolver_addr_t fw[1] = {addr("1.1.1.1")};
    firc_resolve_input_t in = {.group = g, .mark = MARK1, .firmware = fw, .n_firmware = 1};
    firc_resolve_table_t t = {0};
    ASSERT_EQ(FIRC_OK, firc_resolve_table_build(&in, 1, NULL, &t));
    ASSERT_EQ(FIRC_RESOLVE_SOURCE_GROUP, t.items[0].source);
    ASSERT_EQ((size_t)0, t.items[0].n_servers);
    ASSERT_EQ((uint32_t)0, t.items[0].mark);
    ASSERT_FALSE(firc_resolve_route_usable(&t.items[0]));
    firc_resolve_table_free(&t);
    firc_group_free(g);
    PASS();
}

static int route_no_fallback(const char *iface, bool tunnel, bool fallback)
{
    firc_group_t *g = group("g", iface, 1);
    g->resolve.tunnel = tunnel;
    g->resolve.fallback = fallback;
    firc_resolve_input_t in = {.group = g, .mark = 0x10000};
    firc_resolve_table_t t = {0};
    int out = firc_resolve_table_build(&in, 1, NULL, &t) == FIRC_OK && t.n == 1 ? (int)t.items[0].no_fallback : -1;
    firc_resolve_table_free(&t);
    firc_group_free(g);
    return out;
}

TEST a_routing_group_without_fallback_is_no_fallback(void)
{
    ASSERT_EQ(1, route_no_fallback("nwg0", true, false));
    ASSERT_EQ(0, route_no_fallback("nwg0", true, true));
    ASSERT_EQ(1, route_no_fallback("dns", true, false));
    PASS();
}

TEST a_tunnel_off_group_is_never_no_fallback(void)
{
    ASSERT_EQ(0, route_no_fallback("nwg0", false, false));
    ASSERT_EQ(1, route_no_fallback("dns", false, false));
    PASS();
}

TEST a_block_hosts_or_blackhole_group_is_never_no_fallback(void)
{
    ASSERT_EQ(0, route_no_fallback("block", true, false));
    ASSERT_EQ(0, route_no_fallback("hosts", true, false));
    ASSERT_EQ(0, route_no_fallback("blackhole", true, false));
    PASS();
}

TEST a_dns_route_carries_no_fallback(void)
{
    firc_group_t *g = group("d", "dns", 1);
    firc_strset(&g->resolve.server, "9.9.9.9");
    firc_resolve_input_t in = {.group = g};
    firc_resolve_table_t t = {0};
    ASSERT_EQ(FIRC_OK, firc_resolve_table_build(&in, 1, NULL, &t));
    ASSERT_FALSE(t.items[0].no_fallback);
    firc_resolve_table_free(&t);
    g->resolve.fallback = false;
    ASSERT_EQ(FIRC_OK, firc_resolve_table_build(&in, 1, NULL, &t));
    ASSERT(t.items[0].no_fallback);
    firc_resolve_table_free(&t);
    firc_group_free(g);
    PASS();
}

TEST a_doh_entry_reaches_the_route_as_a_url_id(void)
{
    intern_reset("https://a.example/d", "https://b.example/q");
    firc_group_t *g = group("g", "nwg0", 1);
    firc_strset(&g->resolve.server, "https://b.example/q, 9.9.9.9, https://a.example/d");
    firc_resolve_input_t in = {.group = g, .mark = MARK1, .intern = fake_intern};
    firc_resolve_table_t t = {0};
    ASSERT_EQ(FIRC_OK, firc_resolve_table_build(&in, 1, NULL, &t));
    const firc_resolve_route_t *r = &t.items[0];
    ASSERT_EQ((size_t)3, r->n_servers);
    ASSERT_FALSE(r->servers[0].doh);
    ASSERT_EQ((uint16_t)0, r->url_ids[0]);
    ASSERT(r->servers[1].doh);
    ASSERT_EQ((uint16_t)2, r->url_ids[1]);
    ASSERT(r->servers[2].doh);
    ASSERT_EQ((uint16_t)1, r->url_ids[2]);
    ASSERT_EQ(MARK1, r->mark);
    firc_resolve_table_free(&t);
    firc_group_free(g);
    PASS();
}

TEST a_doh_entry_is_dropped_when_the_intern_refuses_it(void)
{
    intern_reset(NULL, NULL);
    firc_group_t *g = group("g", "nwg0", 1);
    firc_strset(&g->resolve.server, "https://a.example/d, 9.9.9.9");
    firc_resolve_input_t in = {.group = g, .mark = MARK1, .intern = fake_intern};
    firc_resolve_table_t t = {0};
    ASSERT_EQ(FIRC_OK, firc_resolve_table_build(&in, 1, NULL, &t));
    ASSERT_EQ((size_t)1, t.items[0].n_servers);
    ASSERT_FALSE(t.items[0].servers[0].doh);
    firc_resolve_table_free(&t);
    firc_group_free(g);
    PASS();
}

TEST a_change_of_url_is_a_new_generation(void)
{
    intern_reset("https://a.example/d", "https://b.example/d");
    firc_group_t *g = group("d", "dns", 1);
    firc_strset(&g->resolve.server, "https://a.example/d");
    firc_resolve_input_t in = {.group = g, .intern = fake_intern};
    firc_resolve_table_t t1 = {0}, t2 = {0}, t3 = {0};
    ASSERT_EQ(FIRC_OK, firc_resolve_table_build(&in, 1, NULL, &t1));
    ASSERT_EQ(FIRC_OK, firc_resolve_table_build(&in, 1, &t1, &t2));
    ASSERT_EQ(t1.items[0].gen, t2.items[0].gen);
    firc_strset(&g->resolve.server, "https://b.example/d");
    ASSERT_EQ(FIRC_OK, firc_resolve_table_build(&in, 1, &t2, &t3));
    ASSERT(t3.items[0].gen != t2.items[0].gen);
    firc_resolve_table_free(&t1);
    firc_resolve_table_free(&t2);
    firc_resolve_table_free(&t3);
    firc_group_free(g);
    PASS();
}

TEST the_router_mark_is_the_published_routes_whatever_its_generation(void)
{
    firc_resolve_router_t *r = firc_resolve_router_new(NULL);
    ASSERT(r != NULL);
    firc_group_t *g = group("g", "nwg0", 1);
    firc_strset(&g->resolve.server, "1.1.1.1");
    firc_resolve_input_t in = {.group = g, .mark = MARK1};
    uint32_t mark = 7;
    ASSERT_FALSE(firc_resolve_router_mark(r, g->id, &mark));
    firc_resolve_table_t t = {0};
    ASSERT_EQ(FIRC_OK, firc_resolve_table_build(&in, 1, firc_resolve_router_table(r), &t));
    firc_resolve_router_publish(r, &t);
    uint64_t gen1 = firc_resolve_router_table(r)->items[0].gen;
    ASSERT(firc_resolve_router_mark(r, g->id, &mark));
    ASSERT_EQ_FMT(MARK1, mark, "%x");
    firc_strset(&g->resolve.server, "9.9.9.9");
    ASSERT_EQ(FIRC_OK, firc_resolve_table_build(&in, 1, firc_resolve_router_table(r), &t));
    firc_resolve_router_publish(r, &t);
    ASSERT(firc_resolve_router_table(r)->items[0].gen != gen1);
    ASSERT(firc_resolve_router_mark(r, g->id, &mark));
    ASSERT_EQ_FMT(MARK1, mark, "%x");
    in.mark = MARK1 + 0x10000u;
    ASSERT_EQ(FIRC_OK, firc_resolve_table_build(&in, 1, firc_resolve_router_table(r), &t));
    firc_resolve_router_publish(r, &t);
    ASSERT(firc_resolve_router_mark(r, g->id, &mark));
    ASSERT_EQ_FMT(MARK1 + 0x10000u, mark, "%x");
    firc_id_t other = g->id;
    other.b[3] = 2;
    ASSERT_FALSE(firc_resolve_router_mark(r, other, &mark));
    firc_resolve_router_free(r);
    firc_group_free(g);
    PASS();
}

TEST a_fallback_flip_alone_is_a_new_generation(void)
{
    firc_group_t *g = group("d", "dns", 1);
    firc_strset(&g->resolve.server, "9.9.9.9");
    firc_resolve_input_t in = {.group = g};
    firc_resolve_table_t t1 = {0}, t2 = {0}, t3 = {0};
    ASSERT_EQ(FIRC_OK, firc_resolve_table_build(&in, 1, NULL, &t1));
    g->resolve.fallback = false;
    ASSERT_EQ(FIRC_OK, firc_resolve_table_build(&in, 1, &t1, &t2));
    ASSERT(t2.items[0].gen != t1.items[0].gen);
    g->resolve.fallback = true;
    ASSERT_EQ(FIRC_OK, firc_resolve_table_build(&in, 1, &t2, &t3));
    ASSERT(t3.items[0].gen != t2.items[0].gen);
    firc_resolve_table_free(&t1);
    firc_resolve_table_free(&t2);
    firc_resolve_table_free(&t3);
    firc_group_free(g);
    PASS();
}

TEST without_a_v6_route_a_v6_literal_drops_and_the_doh_stays(void)
{
    intern_reset("https://a.example/d", NULL);
    firc_group_t *g = group("g", "nwg0", 1);
    firc_strset(&g->resolve.server, "2001:db8::1, https://a.example/d");
    firc_resolve_input_t in = {.group = g, .mark = MARK1, .intern = fake_intern};
    firc_resolve_table_t t = {0};
    ASSERT_EQ(FIRC_OK, firc_resolve_table_build(&in, 1, NULL, &t));
    ASSERT_EQ((size_t)1, t.items[0].n_servers);
    ASSERT(t.items[0].servers[0].doh);
    ASSERT_EQ((uint16_t)1, t.items[0].url_ids[0]);
    firc_resolve_table_free(&t);
    in.v6_route = true;
    ASSERT_EQ(FIRC_OK, firc_resolve_table_build(&in, 1, NULL, &t));
    ASSERT_EQ((size_t)2, t.items[0].n_servers);
    ASSERT_FALSE(t.items[0].servers[0].doh);
    ASSERT(t.items[0].servers[1].doh);
    firc_resolve_table_free(&t);
    firc_group_free(g);
    PASS();
}

TEST a_dns_route_says_where_its_names_go(void)
{
    intern_reset("https://dns.example:8443/dns-query", NULL);
    firc_group_t *g = group("d", "dns", 1);
    firc_strset(&g->resolve.server, "9.9.9.9, https://dns.example:8443/dns-query");
    firc_resolve_input_t in = {.group = g, .intern = fake_intern};
    firc_resolve_table_t t = {0};
    ASSERT_EQ(FIRC_OK, firc_resolve_table_build(&in, 1, NULL, &t));
    char buf[512];
    ASSERT(firc_resolve_route_describe(&t.items[0], buf, sizeof(buf)) > 0);
    ASSERT_STR_EQ("answers its names from resolve.server: 9.9.9.9, https://dns.example:8443/dns-query,"
                  " the common upstream answers when they fail", buf);
    firc_resolve_table_free(&t);
    g->resolve.fallback = false;
    ASSERT_EQ(FIRC_OK, firc_resolve_table_build(&in, 1, NULL, &t));
    ASSERT(firc_resolve_route_describe(&t.items[0], buf, sizeof(buf)) > 0);
    ASSERT_STR_EQ("answers its names from resolve.server: 9.9.9.9, https://dns.example:8443/dns-query,"
                  " never the common upstream", buf);
    firc_resolve_table_free(&t);
    firc_strset(&g->resolve.server, "https://gone.example/d");
    ASSERT_EQ(FIRC_OK, firc_resolve_table_build(&in, 1, NULL, &t));
    ASSERT(firc_resolve_route_describe(&t.items[0], buf, sizeof(buf)) > 0);
    ASSERT_STR_EQ("answers its names from resolve.server: no usable server, never the common upstream", buf);
    firc_resolve_table_free(&t);
    firc_group_free(g);
    PASS();
}

TEST a_dns_group_with_tunnel_off_still_has_its_route(void)
{
    firc_group_t *g = group("d", "dns", 1);
    firc_strset(&g->resolve.server, "9.9.9.9");
    g->resolve.tunnel = false;
    firc_resolve_input_t in = {.group = g};
    firc_resolve_table_t t = {0};
    ASSERT_EQ(FIRC_OK, firc_resolve_table_build(&in, 1, NULL, &t));
    ASSERT_EQ(FIRC_RESOLVE_SOURCE_GROUP, t.items[0].source);
    ASSERT(firc_resolve_route_usable(&t.items[0]));
    firc_resolve_table_free(&t);
    firc_group_free(g);
    PASS();
}

typedef struct {
    firc_config_t cfg;
    firc_dns_pipeline_t *pl;
    firc_resolve_router_t *router;
} dns_fx_t;

static void dns_fx_up(dns_fx_t *fx, const char *server, bool fallback, bool publish)
{
    memset(fx, 0, sizeof(*fx));
    firc_config_init_defaults(&fx->cfg);
    firc_group_t *g = group("d", "dns", 1);
    add_namespace_rule(g, "dns.test");
    if (server != NULL) { firc_strset(&g->resolve.server, server); }
    g->resolve.fallback = fallback;
    firc_config_add_group(&fx->cfg, g);
    fx->pl = firc_dns_pipeline_create();
    fx->router = firc_resolve_router_new(fx->pl);
    firc_dns_pipeline_set_snapshot(fx->pl, firc_ruleset_snapshot_build(&fx->cfg));
    if (publish) {
        firc_resolve_input_t in = {.group = g, .intern = fake_intern};
        firc_resolve_table_t t;
        firc_resolve_table_build(&in, 1, NULL, &t);
        firc_resolve_router_publish(fx->router, &t);
    }
}

static void dns_fx_down(dns_fx_t *fx)
{
    firc_resolve_router_free(fx->router);
    firc_dns_pipeline_destroy(fx->pl);
    firc_config_clear(&fx->cfg);
}

static bool dns_decide(dns_fx_t *fx, firc_dnsproxy_route_t *out)
{
    firc_ip_t c = {{192, 168, 1, 5}, 4};
    firc_dns_msg_t *q = query("a.dns.test", 1);
    bool got = firc_resolve_router_decide(fx->router, q, &c, out);
    firc_dns_msg_free(q);
    return got;
}

TEST a_dns_owner_is_claimed_with_its_servers_and_doh_ids(void)
{
    intern_reset("https://a.example/d", NULL);
    dns_fx_t fx;
    dns_fx_up(&fx, "9.9.9.9, https://a.example/d", false, true);
    firc_dnsproxy_route_t r;
    ASSERT(dns_decide(&fx, &r));
    ASSERT(r.dns_only);
    ASSERT(r.no_fallback);
    ASSERT_EQ((uint32_t)0, r.mark);
    ASSERT_EQ((size_t)2, r.n_servers);
    ASSERT_EQ((socklen_t)sizeof(struct sockaddr_in), r.server_lens[0]);
    ASSERT_EQ((uint16_t)0, r.url_ids[0]);
    ASSERT_EQ((socklen_t)0, r.server_lens[1]);
    ASSERT_EQ((uint16_t)1, r.url_ids[1]);
    ASSERT(firc_id_equal(fx.cfg.groups[0]->id, r.group_id));
    ASSERT_STR_EQ("d", r.group_name);
    ASSERT(r.gen != 0);
    dns_fx_down(&fx);
    PASS();
}

TEST a_dns_owner_with_fallback_is_claimed_with_fallback(void)
{
    dns_fx_t fx;
    dns_fx_up(&fx, "9.9.9.9", true, true);
    firc_dnsproxy_route_t r;
    ASSERT(dns_decide(&fx, &r));
    ASSERT(r.dns_only);
    ASSERT_FALSE(r.no_fallback);
    dns_fx_down(&fx);
    PASS();
}

TEST a_refused_doh_url_is_warned_with_its_group_once_per_build(void)
{
    intern_reset("https://ok.example/d", NULL);
    firc_group_t *g = group("g", "nwg0", 1);
    firc_strset(&g->resolve.server, "https://a.example/d, https://ok.example/d");
    firc_resolve_input_t in = {.group = g, .mark = MARK1, .intern = fake_intern};
    firc_resolve_table_t t = {0};
    int fds[2];
    ASSERT_EQ(0, pipe(fds));
    firc_log_set_output_floor(FIRC_LOG_INFO);
    firc_log_set_fd(fds[1]);
    ASSERT_EQ(FIRC_OK, firc_resolve_table_build(&in, 1, NULL, &t));
    firc_log_set_fd(STDOUT_FILENO);
    close(fds[1]);
    char log[1024];
    ssize_t n = read(fds[0], log, sizeof(log) - 1);
    close(fds[0]);
    ASSERT(n > 0);
    log[n] = '\0';
    ASSERTm(log, strstr(log, "https://a.example/d") != NULL);
    ASSERTm(log, strstr(log, "\"g\"") != NULL);
    ASSERTm(log, strstr(log, "https://ok.example/d") == NULL);
    const char *first = strstr(log, "https://a.example/d");
    ASSERTm(log, strstr(first + 1, "https://a.example/d") == NULL);
    firc_resolve_table_free(&t);
    firc_group_free(g);
    PASS();
}

TEST a_dns_owner_without_a_usable_server_is_still_claimed(void)
{
    intern_reset(NULL, NULL);
    dns_fx_t fx;
    dns_fx_up(&fx, "https://gone.example/d", false, true);
    firc_dnsproxy_route_t r;
    ASSERT(dns_decide(&fx, &r));
    ASSERT(r.dns_only);
    ASSERT(r.no_fallback);
    ASSERT_EQ((size_t)0, r.n_servers);
    ASSERT_EQ((uint32_t)0, r.mark);
    dns_fx_down(&fx);
    PASS();
}

TEST a_dns_owner_before_the_table_is_published_is_still_claimed(void)
{
    dns_fx_t fx;
    dns_fx_up(&fx, "9.9.9.9", false, false);
    firc_dnsproxy_route_t r;
    ASSERT(dns_decide(&fx, &r));
    ASSERT(r.dns_only);
    ASSERT(r.no_fallback);
    ASSERT_EQ((size_t)0, r.n_servers);
    ASSERT(firc_id_equal(fx.cfg.groups[0]->id, r.group_id));
    dns_fx_down(&fx);
    dns_fx_up(&fx, "9.9.9.9", true, false);
    ASSERT(dns_decide(&fx, &r));
    ASSERT_FALSE(r.no_fallback);
    dns_fx_down(&fx);
    PASS();
}

TEST a_routed_owner_carries_its_doh_id_and_its_mark(void)
{
    intern_reset("https://a.example/d", NULL);
    firc_config_t cfg;
    firc_config_init_defaults(&cfg);
    firc_group_t *g = group("g", "nwg0", 1);
    add_namespace_rule(g, "dns.test");
    firc_strset(&g->resolve.server, "https://a.example/d");
    firc_config_add_group(&cfg, g);
    firc_dns_pipeline_t *pl = firc_dns_pipeline_create();
    firc_resolve_router_t *router = firc_resolve_router_new(pl);
    firc_dns_pipeline_set_snapshot(pl, firc_ruleset_snapshot_build(&cfg));
    firc_resolve_input_t in = {.group = g, .mark = MARK1, .intern = fake_intern};
    firc_resolve_table_t t;
    firc_resolve_table_build(&in, 1, NULL, &t);
    firc_resolve_router_publish(router, &t);
    firc_ip_t c = {{192, 168, 1, 5}, 4};
    firc_dns_msg_t *q = query("a.dns.test", 1);
    firc_dnsproxy_route_t r;
    ASSERT(firc_resolve_router_decide(router, q, &c, &r));
    firc_dns_msg_free(q);
    ASSERT_FALSE(r.dns_only);
    ASSERT_EQ(MARK1, r.mark);
    ASSERT_EQ((size_t)1, r.n_servers);
    ASSERT_EQ((socklen_t)0, r.server_lens[0]);
    ASSERT_EQ((uint16_t)1, r.url_ids[0]);
    firc_resolve_router_free(router);
    firc_dns_pipeline_destroy(pl);
    firc_config_clear(&cfg);
    PASS();
}

TEST a_routed_owner_without_a_usable_route_is_still_declined(void)
{
    firc_config_t cfg;
    firc_config_init_defaults(&cfg);
    firc_group_t *g = group("g", "nwg0", 1);
    add_namespace_rule(g, "dns.test");
    firc_strset(&g->resolve.server, "9.9.9.9");
    firc_config_add_group(&cfg, g);
    firc_dns_pipeline_t *pl = firc_dns_pipeline_create();
    firc_resolve_router_t *router = firc_resolve_router_new(pl);
    firc_dns_pipeline_set_snapshot(pl, firc_ruleset_snapshot_build(&cfg));
    firc_resolve_input_t in = {.group = g, .mark = 0};
    firc_resolve_table_t t;
    firc_resolve_table_build(&in, 1, NULL, &t);
    firc_resolve_router_publish(router, &t);
    firc_ip_t c = {{192, 168, 1, 5}, 4};
    firc_dns_msg_t *q = query("a.dns.test", 1);
    firc_dnsproxy_route_t r;
    ASSERT_FALSE(firc_resolve_router_decide(router, q, &c, &r));
    firc_dns_msg_free(q);
    firc_resolve_router_free(router);
    firc_dns_pipeline_destroy(pl);
    firc_config_clear(&cfg);
    PASS();
}

static uint16_t fake_dot_intern(void *ud, const char *url)
{
    (void)ud;
    if (strcmp(url, "tls://dot.example:853#dot.example") == 0) { return 7; }
    if (strcmp(url, "tls://[2001:db8::53]") == 0) { return 8; }
    return 0;
}

TEST a_dot_entry_reaches_route_and_filters_v6_without_route(void)
{
    firc_group_t *g = group("g", "nwg0", 1);
    firc_strset(&g->resolve.server, "tls://[2001:db8::53], tls://dot.example:853#dot.example, 9.9.9.9");
    firc_resolve_input_t in = {.group = g, .mark = MARK1, .v6_route = false, .dot_intern = fake_dot_intern};
    firc_resolve_table_t t = {0};
    ASSERT_EQ(FIRC_OK, firc_resolve_table_build(&in, 1, NULL, &t));
    ASSERT_EQ((size_t)2, t.items[0].n_servers);
    ASSERT_FALSE(t.items[0].servers[0].dot);
    ASSERT_EQ((uint16_t)0, t.items[0].dot_ids[0]);
    ASSERT(t.items[0].servers[1].dot);
    ASSERT_EQ((uint16_t)7, t.items[0].dot_ids[1]);

    in.v6_route = true;
    firc_resolve_table_t t2 = {0};
    ASSERT_EQ(FIRC_OK, firc_resolve_table_build(&in, 1, &t, &t2));
    ASSERT_EQ((size_t)3, t2.items[0].n_servers);
    ASSERT(t2.items[0].gen != t.items[0].gen);
    ASSERT_EQ((uint16_t)8, t2.items[0].dot_ids[1]);

    firc_resolve_table_free(&t2);
    firc_resolve_table_free(&t);
    firc_group_free(g);
    PASS();
}

TEST a_groups_own_route_is_handed_out_by_id_with_its_mark_and_servers(void)
{
    firc_group_t *g = group("g", "nwg0", 1);
    firc_strset(&g->resolve.server, "9.9.9.9, 1.0.0.1");
    firc_group_t *off = group("off", "nwg0", 2);
    off->resolve.tunnel = false;
    firc_group_t *cold = group("cold", "nwg0", 3);
    firc_strset(&cold->resolve.server, "9.9.9.9");
    firc_resolve_router_t *router = firc_resolve_router_new(NULL);
    firc_resolve_input_t in[3] = {{.group = g, .mark = MARK1}, {.group = off, .mark = MARK1}, {.group = cold, .mark = 0}};
    firc_resolve_table_t t;
    ASSERT_EQ(FIRC_OK, firc_resolve_table_build(in, 3, NULL, &t));
    firc_resolve_router_publish(router, &t);
    firc_dnsproxy_route_t r;
    memset(&r, 0xff, sizeof(r));
    ASSERT(firc_resolve_router_group_route(router, g->id, &r));
    ASSERT_EQ(MARK1, r.mark);
    ASSERT(firc_id_equal(g->id, r.group_id));
    ASSERT_EQ((size_t)2, r.n_servers);
    struct sockaddr_in *s0 = (struct sockaddr_in *)&r.servers[0];
    ASSERT_EQ(AF_INET, s0->sin_family);
    ASSERT_EQ(htonl(0x09090909u), s0->sin_addr.s_addr);
    ASSERT_EQ(htons(53), s0->sin_port);
    ASSERT_FALSE(r.dns_only);
    ASSERT_FALSE(r.blocked);
    ASSERT_FALSE(firc_resolve_router_group_route(router, off->id, &r));
    ASSERT_FALSE(firc_resolve_router_group_route(router, cold->id, &r));
    firc_id_t none = {{9, 9, 9, 9}};
    ASSERT_FALSE(firc_resolve_router_group_route(router, none, &r));
    firc_resolve_router_free(router);
    firc_group_free(g);
    firc_group_free(off);
    firc_group_free(cold);
    PASS();
}

TEST a_groups_own_route_carries_its_no_fallback(void)
{
    firc_group_t *strict = group("strict", "nwg0", 1);
    firc_strset(&strict->resolve.server, "9.9.9.9");
    strict->resolve.fallback = false;
    firc_group_t *open = group("open", "nwg0", 2);
    firc_strset(&open->resolve.server, "9.9.9.9");
    firc_group_t *cold = group("cold", "nwg0", 3);
    firc_strset(&cold->resolve.server, "9.9.9.9");
    cold->resolve.fallback = false;
    firc_resolve_router_t *router = firc_resolve_router_new(NULL);
    firc_resolve_input_t in[3] = {
        {.group = strict, .mark = MARK1}, {.group = open, .mark = MARK1}, {.group = cold, .mark = 0}};
    firc_resolve_table_t t;
    ASSERT_EQ(FIRC_OK, firc_resolve_table_build(in, 3, NULL, &t));
    firc_resolve_router_publish(router, &t);
    firc_dnsproxy_route_t r;
    memset(&r, 0, sizeof(r));
    ASSERT(firc_resolve_router_group_route(router, strict->id, &r));
    ASSERT(r.no_fallback);
    ASSERT_FALSE(r.servfail);
    memset(&r, 0xff, sizeof(r));
    ASSERT(firc_resolve_router_group_route(router, open->id, &r));
    ASSERT_FALSE(r.no_fallback);
    ASSERT_FALSE(r.servfail);
    memset(&r, 0, sizeof(r));
    ASSERT(firc_resolve_router_group_route(router, cold->id, &r));
    ASSERT(r.no_fallback);
    ASSERT(r.servfail);
    ASSERT_EQ((size_t)0, r.n_servers);
    ASSERT(firc_id_equal(cold->id, r.group_id));
    firc_resolve_router_free(router);
    firc_group_free(strict);
    firc_group_free(open);
    firc_group_free(cold);
    PASS();
}

TEST plain_resolver_for_a_service_check(void)
{
    firc_resolver_addr_t fw[2] = {addr("9.9.9.9"), addr("192.168.1.1")};
    fw[0].doh = true;
    char out[64] = "";
    uint16_t port = 0;
    firc_group_t *g = group("g", "nwg0", 1);
    firc_strset(&g->resolve.server, "https://1.1.1.1/dns-query, 8.8.4.4:5353");
    ASSERT(firc_resolve_plain_for(g, fw, 2, out, sizeof(out), &port));
    ASSERT_STR_EQ("8.8.4.4", out);
    ASSERT_EQ_FMT(5353u, (unsigned)port, "%u");
    firc_strset(&g->resolve.server, "https://1.1.1.1/dns-query");
    ASSERT_FALSEm("a DoH-only group resolver leaves the common upstream", firc_resolve_plain_for(g, fw, 2, out,
                                                                                               sizeof(out), &port));
    firc_strset(&g->resolve.server, "");
    ASSERT(firc_resolve_plain_for(g, fw, 2, out, sizeof(out), &port));
    ASSERT_STR_EQ("192.168.1.1", out);
    ASSERT_EQ_FMT(53u, (unsigned)port, "%u");
    firc_strset(&g->resolve.server, "[2001:db8::53]");
    ASSERT(firc_resolve_plain_for(g, fw, 2, out, sizeof(out), &port));
    ASSERT_STR_EQ("2001:db8::53", out);
    firc_strset(&g->resolve.server, "");
    ASSERT_FALSEm("no firmware resolver leaves the common upstream", firc_resolve_plain_for(g, NULL, 0, out,
                                                                                          sizeof(out), &port));
    firc_strset(&g->resolve.server, "8.8.8.8");
    g->resolve.tunnel = false;
    ASSERT_FALSEm("tunnel: false keeps the common upstream", firc_resolve_plain_for(g, fw, 2, out, sizeof(out), &port));
    firc_group_free(g);
    PASS();
}

TEST pool_resolvers_are_skipped_for_a_service_check(void)
{
    firc_fakeip_cfg_t pc = {0};
    pc.v4.base = (firc_ip_t){.b = {198, 18}, .len = 4};
    pc.v4.pool_cidr = 15;
    pc.v4.chunk_cidr = 24;
    pc.v6.base = (firc_ip_t){.b = {0xfd, 0x37, 0x9a}, .len = 16};
    pc.v6.pool_cidr = 48;
    pc.v6.chunk_cidr = 64;
    pc.max_names = 16;
    pc.idle_secs = 86400;
    pc.clamp_secs = 300;
    firc_fakeip_t *pool = NULL;
    ASSERT_EQ(FIRC_OK, firc_fakeip_new(&pc, &pool));
    firc_resolver_addr_t fw[4] = {addr("198.19.255.1"), addr("[fd37:9a00::53]"), addr("198.20.0.1"),
                                  addr("192.168.1.1")};
    ASSERT_EQ_FMT((size_t)2, firc_resolve_drop_pool(fw, 4, pool), "%zu");
    char out[64] = "";
    uint16_t port = 0;
    firc_group_t *g = group("g", "nwg0", 1);
    ASSERT(firc_resolve_plain_for(g, fw, firc_resolve_drop_pool(fw, 2, pool), out, sizeof(out), &port));
    ASSERT_STR_EQ("198.20.0.1", out);
    ASSERT_STR_EQ("192.168.1.1", inet_ntop(AF_INET, fw[1].ip.b, out, sizeof(out)));
    ASSERT_EQ_FMT((size_t)4, firc_resolve_drop_pool(fw, 4, NULL), "%zu");
    firc_group_free(g);
    firc_fakeip_free(pool);
    PASS();
}

GREATEST_MAIN_DEFS();

#define DESYNC_DOH1 "https://1.1.1.1/dns-query"
#define DESYNC_DOH2 "https://8.8.8.8/dns-query"

TEST a_desync_group_without_a_server_asks_the_default_doh(void)
{
    intern_reset(DESYNC_DOH1, DESYNC_DOH2);
    firc_group_t *g = group("d", "tunvless3", 1);
    firc_resolver_addr_t fw[1] = {addr("9.9.9.9")};
    firc_resolve_input_t in = {.group = g, .mark = MARK1, .desync = true, .firmware = fw, .n_firmware = 1,
                               .intern = fake_intern};
    firc_resolve_table_t t = {0};
    ASSERT_EQ(FIRC_OK, firc_resolve_table_build(&in, 1, NULL, &t));
    const firc_resolve_route_t *r = &t.items[0];
    ASSERT_EQ(FIRC_RESOLVE_SOURCE_DESYNC_DEFAULT, r->source);
    ASSERT_STR_EQ("desync-default", firc_resolve_source_name(r->source));
    ASSERT_EQ((size_t)2, r->n_servers);
    ASSERT(r->servers[0].doh);
    ASSERT(r->servers[1].doh);
    ASSERT_STR_EQ(DESYNC_DOH1, r->urls[0]);
    ASSERT_STR_EQ(DESYNC_DOH2, r->urls[1]);
    ASSERT_EQ((uint16_t)1, r->url_ids[0]);
    ASSERT_EQ((uint16_t)2, r->url_ids[1]);
    ASSERT_EQ(MARK1, r->mark);
    ASSERT_FALSE(r->no_fallback);
    ASSERT(firc_resolve_route_usable(r));
    char buf[256];
    firc_resolve_route_describe(r, buf, sizeof(buf));
    ASSERT_STR_EQ("resolves through tunvless3: " DESYNC_DOH1 ", " DESYNC_DOH2 " (firc's DoH default for a desync tunnel)",
                  buf);
    firc_resolve_table_free(&t);
    firc_group_free(g);
    PASS();
}

TEST a_desync_groups_own_server_wins_over_the_default(void)
{
    intern_reset(DESYNC_DOH1, DESYNC_DOH2);
    firc_group_t *g = group("d", "tunvless3", 1);
    firc_strset(&g->resolve.server, "9.9.9.9");
    firc_resolve_input_t in = {.group = g, .mark = MARK1, .desync = true, .intern = fake_intern};
    firc_resolve_table_t t = {0};
    ASSERT_EQ(FIRC_OK, firc_resolve_table_build(&in, 1, NULL, &t));
    ASSERT_EQ(FIRC_RESOLVE_SOURCE_GROUP, t.items[0].source);
    ASSERT_EQ((size_t)1, t.items[0].n_servers);
    ASSERT_FALSE(t.items[0].servers[0].doh);
    ASSERT_EQ(9, t.items[0].servers[0].ip.b[0]);
    firc_resolve_table_free(&t);
    firc_group_free(g);
    PASS();
}

TEST the_desync_default_needs_the_tunnel_flag_and_a_route(void)
{
    intern_reset(DESYNC_DOH1, DESYNC_DOH2);
    firc_group_t *g = group("d", "tunvless3", 1);
    firc_resolve_input_t in = {.group = g, .mark = MARK1, .intern = fake_intern};
    firc_resolve_table_t t = {0};
    ASSERT_EQ(FIRC_OK, firc_resolve_table_build(&in, 1, NULL, &t));
    ASSERT_EQ(FIRC_RESOLVE_SOURCE_NONE, t.items[0].source);
    ASSERT_EQ((size_t)0, t.items[0].n_servers);
    firc_resolve_table_free(&t);

    in.desync = true;
    g->resolve.tunnel = false;
    ASSERT_EQ(FIRC_OK, firc_resolve_table_build(&in, 1, NULL, &t));
    ASSERT_EQ(FIRC_RESOLVE_SOURCE_OFF, t.items[0].source);
    ASSERT_EQ((size_t)0, t.items[0].n_servers);
    firc_resolve_table_free(&t);

    g->resolve.tunnel = true;
    in.blackhole = true;
    ASSERT_EQ(FIRC_OK, firc_resolve_table_build(&in, 1, NULL, &t));
    ASSERT_EQ(FIRC_RESOLVE_SOURCE_NONE, t.items[0].source);
    firc_resolve_table_free(&t);
    firc_group_free(g);
    PASS();
}

TEST a_desync_default_refused_by_the_doh_client_says_so(void)
{
    intern_reset(NULL, NULL);
    firc_group_t *g = group("d", "tunvless3", 1);
    firc_resolve_input_t in = {.group = g, .mark = MARK1, .desync = true, .intern = fake_intern};
    firc_resolve_table_t t = {0};
    ASSERT_EQ(FIRC_OK, firc_resolve_table_build(&in, 1, NULL, &t));
    ASSERT_EQ(FIRC_RESOLVE_SOURCE_DESYNC_DEFAULT, t.items[0].source);
    ASSERT_EQ((size_t)0, t.items[0].n_servers);
    char buf[256];
    firc_resolve_route_describe(&t.items[0], buf, sizeof(buf));
    ASSERT_STR_EQ("uses the common upstream: firc's DoH default for a desync tunnel has no DoH client", buf);
    firc_resolve_table_free(&t);
    firc_group_free(g);
    PASS();
}

TEST a_group_whose_doh_servers_found_no_room_says_so(void)
{
    intern_reset(NULL, NULL);
    firc_group_t *g = group("g", "nwg0", 1);
    firc_strset(&g->resolve.server, "https://a.example/d");
    firc_resolve_input_t in = {.group = g, .mark = MARK1, .intern = fake_intern};
    firc_resolve_table_t t = {0};
    ASSERT_EQ(FIRC_OK, firc_resolve_table_build(&in, 1, NULL, &t));
    ASSERT_EQ((size_t)0, t.items[0].n_servers);
    char buf[256];
    firc_resolve_route_describe(&t.items[0], buf, sizeof(buf));
    ASSERT_STR_EQ("uses the common upstream: resolve.server's DoH servers found no room or no DoH client", buf);
    firc_resolve_table_free(&t);
    firc_group_free(g);
    PASS();
}

static firc_id_t fetch_id(void)
{
    firc_id_t id;
    memset(&id, 0xff, sizeof(id));
    return id;
}

static char kept_urls[8][FIRC_RESOLVER_URL_MAX + 1];
static size_t n_kept;
static size_t n_interned;

static void fake_keep(void *ud, const char *url)
{
    (void)ud;
    if (n_kept < 8) { snprintf(kept_urls[n_kept], sizeof(kept_urls[n_kept]), "%s", url); }
    n_kept++;
}

static uint16_t counting_intern(void *ud, const char *url)
{
    n_interned++;
    return fake_intern(ud, url);
}

static firc_resolve_input_t fetch_input(const firc_resolver_addr_t *fw, size_t n_fw)
{
    n_kept = 0;
    n_interned = 0;
    memset(kept_urls, 0, sizeof(kept_urls));
    intern_reset(DESYNC_DOH1, DESYNC_DOH2);
    return (firc_resolve_input_t){.fetch_id = fetch_id(), .fetch_target = "tun1", .iface = "tun1", .mark = MARK1,
                                  .firmware = fw, .n_firmware = n_fw, .intern = counting_intern, .keep = fake_keep};
}

static size_t build_logged(const firc_resolve_input_t *in, size_t n, firc_resolve_table_t *t, char *out, size_t cap)
{
    int fds[2];
    if (pipe(fds) != 0) { return 0; }
    firc_log_set_output_floor(FIRC_LOG_INFO);
    firc_log_set_fd(fds[1]);
    firc_err_t err = firc_resolve_table_build(in, n, NULL, t);
    firc_log_set_fd(STDOUT_FILENO);
    close(fds[1]);
    ssize_t got = read(fds[0], out, cap - 1);
    close(fds[0]);
    if (got < 0) { got = 0; }
    out[got] = '\0';
    return err == FIRC_OK ? (size_t)got : 0;
}

TEST a_fetch_route_without_firmware_resolvers_asks_the_doh_default_on_its_mark(void)
{
    firc_resolve_input_t in = fetch_input(NULL, 0);
    firc_resolve_table_t t = {0};
    ASSERT_EQ(FIRC_OK, firc_resolve_table_build(&in, 1, NULL, &t));
    ASSERT_EQ((size_t)1, t.n);
    const firc_resolve_route_t *r = &t.items[0];
    ASSERT(r->fetch);
    ASSERT(firc_id_equal(fetch_id(), r->group_id));
    ASSERT_EQ(MARK1, r->mark);
    ASSERT(r->no_fallback);
    ASSERT_EQ(FIRC_RESOLVE_SOURCE_DESYNC_DEFAULT, r->source);
    ASSERT_EQ((size_t)2, r->n_servers);
    ASSERT(r->servers[0].doh);
    ASSERT_STR_EQ(DESYNC_DOH1, r->urls[0]);
    ASSERT_STR_EQ(DESYNC_DOH2, r->urls[1]);
    ASSERT_EQ((uint16_t)1, r->url_ids[0]);
    ASSERT_EQ((uint16_t)2, r->url_ids[1]);
    ASSERT(firc_resolve_route_usable(r));
    firc_resolve_table_free(&t);
    PASS();
}

TEST a_fetch_route_of_an_interface_asks_its_firmware_resolvers_and_no_doh(void)
{
    firc_resolver_addr_t fw[1] = {addr("9.9.9.9")};
    firc_resolve_input_t in = fetch_input(fw, 1);
    in.fetch_target = "iface:wg0";
    in.iface = "wg0";
    firc_resolve_table_t t = {0};
    ASSERT_EQ(FIRC_OK, firc_resolve_table_build(&in, 1, NULL, &t));
    const firc_resolve_route_t *r = &t.items[0];
    ASSERT_EQ(FIRC_RESOLVE_SOURCE_FIRMWARE, r->source);
    ASSERT_EQ((size_t)1, r->n_servers);
    ASSERT_FALSE(r->servers[0].doh);
    ASSERT_EQ(9, r->servers[0].ip.b[0]);
    ASSERT_EQ((uint16_t)0, r->url_ids[0]);
    ASSERT_EQ((size_t)0, n_interned);
    ASSERT_EQ((size_t)0, n_kept);
    ASSERT_STR_EQ("wg0", r->iface);
    ASSERT(r->no_fallback);
    firc_resolve_table_free(&t);
    PASS();
}

TEST a_fetch_routes_v6_firmware_resolver_needs_a_v6_route(void)
{
    firc_resolver_addr_t fw[2] = {addr("2001:db8::53"), addr("9.9.9.9")};
    firc_resolve_input_t in = fetch_input(fw, 2);
    firc_resolve_table_t t = {0};
    ASSERT_EQ(FIRC_OK, firc_resolve_table_build(&in, 1, NULL, &t));
    ASSERT_EQ((size_t)1, t.items[0].n_servers);
    ASSERT_EQ((uint8_t)4, t.items[0].servers[0].ip.len);
    ASSERT_FALSE(t.items[0].v6);
    firc_resolve_table_free(&t);
    in.v6_route = true;
    ASSERT_EQ(FIRC_OK, firc_resolve_table_build(&in, 1, NULL, &t));
    ASSERT_EQ((size_t)2, t.items[0].n_servers);
    ASSERT_EQ((uint8_t)4, t.items[0].servers[0].ip.len);
    ASSERT_EQ((uint8_t)16, t.items[0].servers[1].ip.len);
    ASSERT(t.items[0].v6);
    firc_resolve_table_free(&t);
    PASS();
}

TEST a_fetch_route_whose_firmware_leaves_no_server_takes_the_doh_default(void)
{
    firc_resolver_addr_t fw[1] = {addr("2001:db8::53")};
    firc_resolve_input_t in = fetch_input(fw, 1);
    firc_resolve_table_t t = {0};
    ASSERT_EQ(FIRC_OK, firc_resolve_table_build(&in, 1, NULL, &t));
    ASSERT_EQ(FIRC_RESOLVE_SOURCE_DESYNC_DEFAULT, t.items[0].source);
    ASSERT_EQ((size_t)2, t.items[0].n_servers);
    ASSERT_STR_EQ(DESYNC_DOH1, t.items[0].urls[0]);
    firc_resolve_table_free(&t);
    PASS();
}

TEST a_fetch_routes_doh_urls_are_kept_in_the_keep_pass(void)
{
    firc_resolve_input_t in = fetch_input(NULL, 0);
    firc_resolve_table_t t = {0};
    ASSERT_EQ(FIRC_OK, firc_resolve_table_build(&in, 1, NULL, &t));
    ASSERT_EQ((size_t)2, n_kept);
    ASSERT_STR_EQ(DESYNC_DOH1, kept_urls[0]);
    ASSERT_STR_EQ(DESYNC_DOH2, kept_urls[1]);
    ASSERT_EQ((size_t)2, n_interned);
    firc_resolve_table_free(&t);
    PASS();
}

TEST a_fetch_route_is_handed_out_by_its_id_without_fallback(void)
{
    firc_resolve_router_t *router = firc_resolve_router_new(NULL);
    ASSERT(router != NULL);
    firc_resolve_input_t in = fetch_input(NULL, 0);
    firc_resolve_table_t t = {0};
    ASSERT_EQ(FIRC_OK, firc_resolve_table_build(&in, 1, NULL, &t));
    uint64_t gen = t.items[0].gen;
    firc_resolve_router_publish(router, &t);
    firc_dnsproxy_route_t out;
    ASSERT(firc_resolve_router_group_route(router, fetch_id(), &out));
    ASSERT_FALSE(out.servfail);
    ASSERT(out.no_fallback);
    ASSERT_EQ(MARK1, out.mark);
    ASSERT_EQ(gen, out.gen);
    ASSERT_EQ((size_t)2, out.n_servers);
    ASSERT_EQ((uint16_t)1, out.url_ids[0]);
    ASSERT_EQ((uint16_t)2, out.url_ids[1]);
    ASSERT(firc_id_equal(fetch_id(), out.group_id));
    uint32_t mark = 0;
    ASSERT(firc_resolve_router_mark(router, fetch_id(), &mark));
    ASSERT_EQ(MARK1, mark);
    firc_resolve_router_free(router);
    PASS();
}

TEST a_fetch_route_without_a_doh_client_is_servfail(void)
{
    firc_resolve_router_t *router = firc_resolve_router_new(NULL);
    ASSERT(router != NULL);
    firc_resolve_input_t in = fetch_input(NULL, 0);
    in.intern = NULL;
    in.keep = NULL;
    firc_resolve_table_t t = {0};
    char log[1024];
    build_logged(&in, 1, &t, log, sizeof(log));
    ASSERT_EQ((size_t)1, t.n);
    ASSERT_EQ((size_t)0, t.items[0].n_servers);
    ASSERTm(log, strstr(log, "tunnels: fetch route through tun1: DoH server " DESYNC_DOH1
                             " dropped, no room or no DoH client") != NULL);
    ASSERTm(log, strstr(log, "group \"") == NULL);
    firc_resolve_router_publish(router, &t);
    firc_dnsproxy_route_t out;
    ASSERT(firc_resolve_router_group_route(router, fetch_id(), &out));
    ASSERT(out.servfail);
    ASSERT_EQ((size_t)0, out.n_servers);
    firc_resolve_router_free(router);
    PASS();
}

TEST a_fetch_route_keeps_its_gen_until_its_mark_changes(void)
{
    firc_resolve_input_t in = fetch_input(NULL, 0);
    firc_resolve_table_t a = {0}, b = {0}, c = {0};
    ASSERT_EQ(FIRC_OK, firc_resolve_table_build(&in, 1, NULL, &a));
    ASSERT_EQ(FIRC_OK, firc_resolve_table_build(&in, 1, &a, &b));
    ASSERT_EQ(a.items[0].gen, b.items[0].gen);
    in.mark = 0x40020000u;
    ASSERT_EQ(FIRC_OK, firc_resolve_table_build(&in, 1, &b, &c));
    ASSERT(c.items[0].gen > b.items[0].gen);
    ASSERT_EQ(0x40020000u, c.items[0].mark);
    firc_resolve_table_free(&a);
    firc_resolve_table_free(&b);
    firc_resolve_table_free(&c);
    PASS();
}

TEST a_published_fetch_route_logs_no_group_line(void)
{
    firc_resolve_router_t *router = firc_resolve_router_new(NULL);
    ASSERT(router != NULL);
    firc_group_t *g = group("nl", "nwg0", 1);
    firc_resolver_addr_t fw[1] = {addr("9.9.9.9")};
    firc_resolve_input_t in[2] = {{.group = g, .mark = MARK1, .firmware = fw, .n_firmware = 1},
                                  fetch_input(NULL, 0)};
    firc_resolve_table_t t = {0};
    ASSERT_EQ(FIRC_OK, firc_resolve_table_build(in, 2, NULL, &t));
    char log[2048];
    publish_logged(router, &t, log, sizeof(log));
    ASSERTm(log, strstr(log, "group \"nl\" resolves through nwg0: 9.9.9.9") != NULL);
    ASSERTm(log, strstr(log, "group \"\"") == NULL);
    ASSERTm(log, strstr(log, "tun1") == NULL);
    firc_resolve_router_free(router);
    firc_group_free(g);
    PASS();
}

typedef struct {
    firc_config_t cfg;
    firc_dns_pipeline_t *pl;
    firc_resolve_router_t *router;
    firc_group_t *g;
} nf_fx_t;

static bool nf_up(nf_fx_t *fx, const char *iface, bool fallback, bool tunnel)
{
    memset(fx, 0, sizeof(*fx));
    if (firc_config_init_defaults(&fx->cfg) != FIRC_OK) { return false; }
    fx->g = group("nf", iface, 1);
    fx->g->resolve.fallback = fallback;
    fx->g->resolve.tunnel = tunnel;
    if (strcmp(iface, "block") == 0) { fx->g->block = FIRC_BLOCK_NXDOMAIN; }
    firc_strset(&fx->g->resolve.server, "9.9.9.9");
    add_namespace_rule(fx->g, "nf.test");
    firc_config_add_group(&fx->cfg, fx->g);
    fx->pl = firc_dns_pipeline_create();
    fx->router = firc_resolve_router_new(fx->pl);
    if (fx->pl == NULL || fx->router == NULL) { return false; }
    firc_dns_pipeline_set_snapshot(fx->pl, firc_ruleset_snapshot_build(&fx->cfg));
    return true;
}

static void nf_publish(nf_fx_t *fx, uint32_t mark, bool blackhole)
{
    firc_resolve_input_t in = {.group = fx->g, .mark = mark, .blackhole = blackhole};
    firc_resolve_table_t t;
    if (firc_resolve_table_build(&in, 1, NULL, &t) == FIRC_OK) { firc_resolve_router_publish(fx->router, &t); }
}

static bool nf_decide(nf_fx_t *fx, uint16_t qclass, firc_dnsproxy_route_t *out)
{
    firc_dns_msg_t *q = query("a.nf.test", FIRC_DNS_TYPE_A);
    if (q == NULL) { return false; }
    q->questions[0].qclass = qclass;
    firc_ip_t c = {{192, 168, 1, 5}, 4};
    memset(out, 0x5a, sizeof(*out));
    bool got = firc_resolve_router_decide(fx->router, q, &c, out);
    firc_dns_msg_free(q);
    return got;
}

static void nf_down(nf_fx_t *fx)
{
    firc_resolve_router_free(fx->router);
    firc_dns_pipeline_destroy(fx->pl);
    firc_config_clear(&fx->cfg);
}

TEST a_usable_no_fallback_routing_owner_carries_no_fallback(void)
{
    for (int fallback = 0; fallback < 2; fallback++) {
        nf_fx_t fx;
        ASSERT(nf_up(&fx, "nwg0", fallback != 0, true));
        nf_publish(&fx, MARK1, false);
        firc_dnsproxy_route_t r;
        ASSERT(nf_decide(&fx, FIRC_DNS_CLASS_IN, &r));
        ASSERT_EQ(fallback == 0, r.no_fallback);
        ASSERT_FALSE(r.servfail);
        ASSERT_FALSE(r.dns_only);
        ASSERT_FALSE(r.blocked);
        ASSERT(r.hosts == NULL);
        ASSERT_EQ(MARK1, r.mark);
        ASSERT_EQ((size_t)1, r.n_servers);
        ASSERT(firc_id_equal(fx.g->id, r.owner));
        nf_down(&fx);
    }
    PASS();
}

TEST a_no_fallback_owner_with_an_unusable_route_is_servfail(void)
{
    for (int fallback = 0; fallback < 2; fallback++) {
        nf_fx_t fx;
        ASSERT(nf_up(&fx, "nwg0", fallback != 0, true));
        nf_publish(&fx, 0, false);
        firc_dnsproxy_route_t r;
        bool got = nf_decide(&fx, FIRC_DNS_CLASS_IN, &r);
        ASSERT(firc_id_equal(fx.g->id, r.owner));
        if (fallback) {
            ASSERT_FALSE(got);
        } else {
            ASSERT(got);
            ASSERT(r.servfail);
            ASSERT_FALSE(r.blocked);
            ASSERT(r.hosts == NULL);
            ASSERT_EQ((size_t)0, r.n_servers);
        }
        nf_down(&fx);
    }
    PASS();
}

TEST a_no_fallback_list_group_with_every_entry_dead_is_servfail(void)
{
    nf_fx_t fx;
    ASSERT(nf_up(&fx, "nwg0", false, true));
    nf_publish(&fx, MARK1, true);
    firc_dnsproxy_route_t r;
    ASSERT(nf_decide(&fx, FIRC_DNS_CLASS_IN, &r));
    ASSERT(r.servfail);
    ASSERT(firc_id_equal(fx.g->id, r.owner));
    ASSERT_EQ((size_t)0, r.n_servers);
    nf_down(&fx);
    PASS();
}

TEST a_no_fallback_owner_with_no_route_is_servfail(void)
{
    nf_fx_t fx;
    ASSERT(nf_up(&fx, "nwg0", false, true));
    firc_dnsproxy_route_t r;
    ASSERT(nf_decide(&fx, FIRC_DNS_CLASS_IN, &r));
    ASSERT(r.servfail);
    ASSERT(firc_id_equal(fx.g->id, r.owner));
    ASSERT(firc_id_equal(fx.g->id, r.group_id));
    nf_down(&fx);
    PASS();
}

TEST a_tunnel_off_owner_still_goes_upstream(void)
{
    nf_fx_t fx;
    ASSERT(nf_up(&fx, "nwg0", false, false));
    nf_publish(&fx, MARK1, false);
    firc_dnsproxy_route_t r;
    ASSERT_FALSE(nf_decide(&fx, FIRC_DNS_CLASS_IN, &r));
    ASSERT_FALSE(r.servfail);
    ASSERT(firc_id_equal(fx.g->id, r.owner));
    nf_down(&fx);
    PASS();
}

TEST a_block_groups_unblockable_query_still_goes_upstream(void)
{
    nf_fx_t fx;
    ASSERT(nf_up(&fx, "block", false, true));
    nf_publish(&fx, MARK1, true);
    firc_dnsproxy_route_t r;
    ASSERT(nf_decide(&fx, FIRC_DNS_CLASS_IN, &r));
    ASSERT(r.blocked);
    ASSERT_FALSE(nf_decide(&fx, 3, &r));
    ASSERT_FALSE(r.servfail);
    ASSERT_FALSE(r.blocked);
    nf_down(&fx);
    PASS();
}

TEST the_describe_of_a_no_fallback_route_names_servfail(void)
{
    firc_group_t *g = group("nl", "nwg0", 1);
    g->resolve.fallback = false;
    firc_strset(&g->resolve.server, "9.9.9.9");
    firc_resolve_input_t in = {.group = g, .mark = MARK1};
    firc_resolve_table_t t = {0};
    char buf[256];
    ASSERT_EQ(FIRC_OK, firc_resolve_table_build(&in, 1, NULL, &t));
    firc_resolve_route_describe(&t.items[0], buf, sizeof(buf));
    ASSERT_STR_EQ("resolves through nwg0: 9.9.9.9 (resolve.server); answers SERVFAIL when its resolver fails", buf);
    firc_resolve_table_free(&t);
    in.mark = 0;
    ASSERT_EQ(FIRC_OK, firc_resolve_table_build(&in, 1, NULL, &t));
    firc_resolve_route_describe(&t.items[0], buf, sizeof(buf));
    ASSERT_STR_EQ("answers SERVFAIL until nwg0 is routed (9.9.9.9, resolve.server)", buf);
    firc_resolve_table_free(&t);
    free(g->resolve.server);
    g->resolve.server = NULL;
    in.mark = MARK1;
    ASSERT_EQ(FIRC_OK, firc_resolve_table_build(&in, 1, NULL, &t));
    firc_resolve_route_describe(&t.items[0], buf, sizeof(buf));
    ASSERT_STR_EQ("answers SERVFAIL: the firmware binds no resolver to nwg0", buf);
    firc_resolve_table_free(&t);
    in.blackhole = true;
    ASSERT_EQ(FIRC_OK, firc_resolve_table_build(&in, 1, NULL, &t));
    firc_resolve_route_describe(&t.items[0], buf, sizeof(buf));
    ASSERT_STR_EQ("answers SERVFAIL: a blackhole group has no tunnel", buf);
    firc_resolve_table_free(&t);
    g->resolve.fallback = true;
    in.blackhole = false;
    firc_strset(&g->resolve.server, "9.9.9.9");
    ASSERT_EQ(FIRC_OK, firc_resolve_table_build(&in, 1, NULL, &t));
    firc_resolve_route_describe(&t.items[0], buf, sizeof(buf));
    ASSERT_STR_EQ("resolves through nwg0: 9.9.9.9 (resolve.server)", buf);
    firc_resolve_table_free(&t);
    firc_group_free(g);
    PASS();
}

int main(int argc, char **argv)
{
    GREATEST_MAIN_BEGIN();
    RUN_TEST(precedence_is_server_then_firmware_then_none);
    RUN_TEST(a_long_group_name_is_cut_on_a_character_in_the_route);
    RUN_TEST(a_group_with_no_mark_is_not_usable);
    RUN_TEST(v4_first_and_v6_only_with_a_v6_route);
    RUN_TEST(a_groups_own_servers_are_all_routed_in_order);
    RUN_TEST(a_doh_entry_adds_no_server_to_the_route);
    RUN_TEST(an_own_v6_server_needs_a_v6_route);
    RUN_TEST(the_generation_moves_only_on_a_real_change);
    RUN_TEST(each_route_is_described_for_the_log);
    RUN_TEST(a_block_route_says_firc_answers_its_names);
    RUN_TEST(a_hosts_route_says_it_answers_its_names_itself);
    RUN_TEST(a_publish_logs_what_changed_and_hands_out_copies);
    RUN_TEST(the_owner_of_a_covered_query_is_routed_by_value);
    RUN_TEST(a_query_with_no_client_address_is_routed_like_the_pipeline_covers_it);
    RUN_TEST(every_query_type_is_routed);
    RUN_TEST(what_is_not_routed_goes_to_the_common_upstream);
    RUN_TEST(a_lower_groups_device_is_resolved_by_its_group_and_never_through_another);
    RUN_TEST(the_stale_groups_are_the_removed_and_the_rewired);
    RUN_TEST(a_published_v6_flag_reaches_the_answer_and_flips_with_the_next_publish);
    RUN_TEST(a_route_names_the_active_entry_not_the_first);
    RUN_TEST(cross_v6_needs_both_v6_and_kernel_tcp);
    RUN_TEST(a_block_owner_is_claimed_without_a_route);
    RUN_TEST(a_hosts_owner_is_claimed_with_its_addresses);
    RUN_TEST(a_hosts_owner_whose_table_misses_the_name_is_servfail);
    RUN_TEST(a_hosts_chain_follows_hosts_targets);
    RUN_TEST(a_hosts_loop_is_servfail);
    RUN_TEST(a_ninth_step_is_servfail);
    RUN_TEST(a_chain_leaving_the_hosts_groups_goes_upstream);
    RUN_TEST(a_routing_chain_follows_a_hosts_name);
    RUN_TEST(a_routing_chain_follows_another_routing_answer);
    RUN_TEST(a_hosts_chain_does_not_follow_a_routing_answer);
    RUN_TEST(a_routing_chain_ninth_step_is_servfail);
    RUN_TEST(a_hosts_group_claim_is_unchanged);
    RUN_TEST(an_answered_name_of_a_routing_group_is_claimed_with_its_route);
    RUN_TEST(an_unanswered_name_of_the_same_group_is_routed_as_before);
    RUN_TEST(a_down_group_claims_with_no_servers);
    RUN_TEST(a_denied_device_skips_the_answer);
    RUN_TEST(a_hosts_claim_never_carries_a_route);
    RUN_TEST(a_device_the_hosts_group_denies_gets_the_next_group);
    RUN_TEST(the_owner_is_reported_when_the_route_is_declined);
    RUN_TEST(a_dns_group_is_usable_without_a_mark);
    RUN_TEST(a_routed_group_without_a_mark_stays_unusable_with_doh);
    RUN_TEST(a_dns_group_never_takes_the_firmwares_resolvers);
    RUN_TEST(a_dns_route_carries_no_fallback);
    RUN_TEST(a_routing_group_without_fallback_is_no_fallback);
    RUN_TEST(a_tunnel_off_group_is_never_no_fallback);
    RUN_TEST(a_block_hosts_or_blackhole_group_is_never_no_fallback);
    RUN_TEST(a_doh_entry_reaches_the_route_as_a_url_id);
    RUN_TEST(a_doh_entry_is_dropped_when_the_intern_refuses_it);
    RUN_TEST(a_change_of_url_is_a_new_generation);
    RUN_TEST(a_dns_route_says_where_its_names_go);
    RUN_TEST(a_dns_group_with_tunnel_off_still_has_its_route);
    RUN_TEST(a_dns_owner_is_claimed_with_its_servers_and_doh_ids);
    RUN_TEST(a_dns_owner_with_fallback_is_claimed_with_fallback);
    RUN_TEST(a_refused_doh_url_is_warned_with_its_group_once_per_build);
    RUN_TEST(a_dns_owner_without_a_usable_server_is_still_claimed);
    RUN_TEST(a_dns_owner_before_the_table_is_published_is_still_claimed);
    RUN_TEST(a_routed_owner_carries_its_doh_id_and_its_mark);
    RUN_TEST(a_routed_owner_without_a_usable_route_is_still_declined);
    RUN_TEST(a_groups_own_route_is_handed_out_by_id_with_its_mark_and_servers);
    RUN_TEST(a_groups_own_route_carries_its_no_fallback);
    RUN_TEST(a_desync_group_without_a_server_asks_the_default_doh);
    RUN_TEST(a_desync_groups_own_server_wins_over_the_default);
    RUN_TEST(the_desync_default_needs_the_tunnel_flag_and_a_route);
    RUN_TEST(a_desync_default_refused_by_the_doh_client_says_so);
    RUN_TEST(a_group_whose_doh_servers_found_no_room_says_so);
    RUN_TEST(a_fetch_route_without_firmware_resolvers_asks_the_doh_default_on_its_mark);
    RUN_TEST(a_fetch_route_of_an_interface_asks_its_firmware_resolvers_and_no_doh);
    RUN_TEST(a_fetch_routes_v6_firmware_resolver_needs_a_v6_route);
    RUN_TEST(a_fetch_route_whose_firmware_leaves_no_server_takes_the_doh_default);
    RUN_TEST(a_fetch_routes_doh_urls_are_kept_in_the_keep_pass);
    RUN_TEST(a_fetch_route_is_handed_out_by_its_id_without_fallback);
    RUN_TEST(a_fetch_route_without_a_doh_client_is_servfail);
    RUN_TEST(a_fetch_route_keeps_its_gen_until_its_mark_changes);
    RUN_TEST(a_published_fetch_route_logs_no_group_line);
    RUN_TEST(a_fallback_flip_alone_is_a_new_generation);
    RUN_TEST(the_router_mark_is_the_published_routes_whatever_its_generation);
    RUN_TEST(without_a_v6_route_a_v6_literal_drops_and_the_doh_stays);
    RUN_TEST(plain_resolver_for_a_service_check);
    RUN_TEST(pool_resolvers_are_skipped_for_a_service_check);
    RUN_TEST(a_dot_entry_reaches_route_and_filters_v6_without_route);
    RUN_TEST(a_usable_no_fallback_routing_owner_carries_no_fallback);
    RUN_TEST(a_no_fallback_owner_with_an_unusable_route_is_servfail);
    RUN_TEST(a_no_fallback_list_group_with_every_entry_dead_is_servfail);
    RUN_TEST(a_no_fallback_owner_with_no_route_is_servfail);
    RUN_TEST(a_tunnel_off_owner_still_goes_upstream);
    RUN_TEST(a_block_groups_unblockable_query_still_goes_upstream);
    RUN_TEST(the_describe_of_a_no_fallback_route_names_servfail);
    GREATEST_MAIN_END();
}
