#include "greatest.h"

#include <netinet/in.h>
#include <stdlib.h>
#include <string.h>

#include "firc/listindex.h"
#include "firc/runsort.h"
#include "test_group_lists_util.h"

typedef struct {
    int key;
    int at;
} item_t;

static size_t g_cmps;

static int by_key(const void *a, const void *b)
{
    g_cmps++;
    return ((const item_t *)a)->key - ((const item_t *)b)->key;
}

TEST a_run_sort_orders_and_keeps_equals_in_place(void)
{
    item_t v[] = {{5, 0}, {1, 1}, {3, 2}, {3, 3}, {9, 4}, {2, 5}, {3, 6}, {1, 7}, {0, 8}};
    const item_t want[] = {{0, 8}, {1, 1}, {1, 7}, {2, 5}, {3, 2}, {3, 3}, {3, 6}, {5, 0}, {9, 4}};
    firc_runsort(v, 9, sizeof(v[0]), by_key);
    ASSERT_MEM_EQ(want, v, sizeof(v));
    PASS();
}

TEST a_run_sort_of_reversed_input_of_every_length(void)
{
    item_t v[40];
    for (int n = 0; n <= 40; n++) {
        for (int i = 0; i < n; i++) { v[i] = (item_t){n - i, 0}; }
        firc_runsort(v, (size_t)n, sizeof(v[0]), by_key);
        for (int i = 0; i < n; i++) { ASSERT_EQ_FMT(i + 1, v[i].key, "%d"); }
    }
    PASS();
}

TEST sorted_input_is_compared_once(void)
{
    static item_t v[1000];
    for (int i = 0; i < 1000; i++) { v[i] = (item_t){i / 2, i}; }
    g_cmps = 0;
    firc_runsort(v, 1000, sizeof(v[0]), by_key);
    ASSERT_EQ_FMT((size_t)999, g_cmps, "%zu");
    PASS();
}

static void hand(firc_group_t *g, const char *type, const char *text, const char *proto, const char *ports, bool on)
{
    firc_rule_t *r = firc_rule_new();
    firc_rule_set_type(r, type);
    firc_strset(&r->rule, text);
    if (proto != NULL) { firc_strset(&r->proto, proto); }
    if (ports != NULL) { firc_strset(&r->ports, ports); }
    r->enable = on;
    firc_group_add_rule(g, r);
}

static bool is4(const firc_ipv4_subnet_t *s, const char *want_addr, uint8_t cidr, uint8_t proto, const char *ports)
{
    firc_ipv4_subnet_t w;
    return firc_rule_parse_subnet4(want_addr, &w) && memcmp(w.addr, s->addr, 4) == 0 && s->cidr == cidr &&
           s->proto == proto && strcmp(firc_ports_text(s->ports), ports) == 0;
}

TEST a_groups_subnets_are_one_sorted_set_of_its_rules_and_lists(void)
{
    firc_group_t *g = firc_group_new();
    hand(g, "subnet", "10.9.0.0/16", "tcp", "443,1000-2000", true);
    hand(g, "subnet", "10.3.0.0/16", NULL, NULL, true);
    hand(g, "subnet", "10.8.0.0/16", NULL, NULL, false);
    hand(g, "subnet", "10.7.0.0/16", NULL, "53", true);
    hand(g, "domain", "a.test", NULL, NULL, true);
    firc_group_list_t *a = test_group_add_list_at(g, "http://a.test/l"), *b = test_group_add_list_at(g, "http://b.test/l");
    firc_sub_rules_push(&a->rules, "10.5.0.0/16", "subnet", true, (firc_id_t){{1, 0, 0, 0}});
    firc_sub_rules_push(&a->rules, "10.3.0.0/16", "subnet", true, (firc_id_t){{1, 1, 0, 0}});
    firc_sub_rules_push(&a->rules, "10.6.0.0/16", "subnet", false, (firc_id_t){{1, 2, 0, 0}});
    firc_sub_rules_push_spec(&b->rules, "10.4.0.0/16", "subnet", true, (firc_id_t){{2, 0, 0, 0}}, "udp", "05-7");
    firc_sub_rules_push(&b->rules, "2001:db8::/32", "subnet6", true, (firc_id_t){{2, 1, 0, 0}});
    firc_sub_rules_push(&b->rules, "10.0.0.0/8", "subnet", true, (firc_id_t){{2, 2, 0, 0}});

    firc_subnets_t s;
    ASSERT_EQ(FIRC_OK, firc_group_subnets(g, &s));
    ASSERT_EQ_FMT((size_t)5, s.n4, "%zu");
    ASSERT(is4(&s.v4[0], "10.0.0.0/8", 8, 0, ""));
    ASSERT(is4(&s.v4[1], "10.3.0.0/16", 16, 0, ""));
    ASSERT(is4(&s.v4[2], "10.4.0.0/16", 16, IPPROTO_UDP, "5:7"));
    ASSERT(is4(&s.v4[3], "10.5.0.0/16", 16, 0, ""));
    ASSERT(is4(&s.v4[4], "10.9.0.0/16", 16, IPPROTO_TCP, "443,1000:2000"));
    ASSERT_EQ_FMT((size_t)1, s.n6, "%zu");
    ASSERT_EQ(32, s.v6[0].cidr);

    firc_group_free(g);
    ASSERT(is4(&s.v4[2], "10.4.0.0/16", 16, IPPROTO_UDP, "5:7"));
    firc_subnets_free(&s);
    PASS();
}

TEST subnets_differ_by_protocol_and_ports(void)
{
    const char *const spec[][2] = {{NULL, NULL}, {"tcp", NULL}, {"udp", NULL}, {"tcp", "80"}, {"tcp", "81"}};
    enum { N = sizeof(spec) / sizeof(spec[0]) };
    for (size_t i = 0; i < N; i++) {
        for (size_t j = 0; j < N; j++) {
            firc_group_t *g = firc_group_new();
            hand(g, "subnet", "10.0.0.0/8", spec[i][0], spec[i][1], true);
            firc_subnets_t a, b;
            ASSERT_EQ(FIRC_OK, firc_group_subnets(g, &a));
            firc_strset(&g->rules[0]->proto, spec[j][0] != NULL ? spec[j][0] : "");
            firc_strset(&g->rules[0]->ports, spec[j][1] != NULL ? spec[j][1] : "");
            ASSERT_EQ(FIRC_OK, firc_group_subnets(g, &b));
            ASSERT_EQ(i == j, firc_subnets_equal(&a, &b));
            hand(g, "subnet", "10.0.0.0/8", spec[i][0], spec[i][1], true);
            firc_subnets_free(&b);
            ASSERT_EQ(FIRC_OK, firc_group_subnets(g, &b));
            ASSERT_EQ_FMT((size_t)(i == j ? 1 : 2), b.n4, "%zu");
            firc_subnets_free(&a);
            firc_subnets_free(&b);
            firc_group_free(g);
        }
    }
    PASS();
}

GREATEST_MAIN_DEFS();

int main(int argc, char **argv)
{
    GREATEST_MAIN_BEGIN();
    RUN_TEST(a_run_sort_orders_and_keeps_equals_in_place);
    RUN_TEST(a_run_sort_of_reversed_input_of_every_length);
    RUN_TEST(sorted_input_is_compared_once);
    RUN_TEST(a_groups_subnets_are_one_sorted_set_of_its_rules_and_lists);
    RUN_TEST(subnets_differ_by_protocol_and_ports);
    GREATEST_MAIN_END();
}
