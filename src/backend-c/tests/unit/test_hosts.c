#include "greatest.h"
#include <stdio.h>

#include <stdlib.h>
#include <string.h>

#include "firc/hosts.h"

static firc_hosts_table_t *tbl(const char *const *rows, size_t n)
{
    firc_hosts_table_t *t = firc_hosts_table_new();
    for (size_t i = 0; i < n; i++) {
        if (firc_hosts_table_add(t, rows[3 * i], rows[3 * i + 1], rows[3 * i + 2], false) != FIRC_OK) {
            abort();
        }
    }
    return t;
}

TEST an_exact_name_gets_every_address_of_its_pattern(void)
{
    const char *rows[] = {"domain", "a.lan", "10.0.0.1", "domain", "a.lan", "10.0.0.2"};
    firc_hosts_table_t *t = tbl(rows, 2);
    firc_hosts_answer_t a;
    ASSERT(firc_hosts_table_lookup(t, "a.lan", &a));
    ASSERT_EQ(2, a.n4);
    ASSERT_EQ(0, a.n6);
    ASSERT_FALSE(a.has_cname);
    static const uint8_t w1[4] = {10, 0, 0, 1}, w2[4] = {10, 0, 0, 2};
    ASSERT_MEM_EQ(w1, a.v4[0], 4);
    ASSERT_MEM_EQ(w2, a.v4[1], 4);
    firc_hosts_table_free(t);
    PASS();
}

TEST a_namespace_rule_answers_a_subdomain(void)
{
    const char *rows[] = {"namespace", "Lan", "10.0.0.5"};
    firc_hosts_table_t *t = tbl(rows, 1);
    firc_hosts_answer_t a;
    ASSERT(firc_hosts_table_lookup(t, "x.y.lan", &a));
    ASSERT_EQ(1, a.n4);
    ASSERT(firc_hosts_table_lookup(t, "lan", &a));
    ASSERT_FALSE(firc_hosts_table_lookup(t, "xlan", &a));
    firc_hosts_table_free(t);
    PASS();
}

TEST an_earlier_wildcard_wins_over_a_later_exact_rule(void)
{
    const char *rows[] = {"wildcard", "*.lan", "10.0.0.9", "domain", "a.lan", "10.0.0.1"};
    firc_hosts_table_t *t = tbl(rows, 2);
    firc_hosts_answer_t a;
    ASSERT(firc_hosts_table_lookup(t, "a.lan", &a));
    ASSERT_EQ(1, a.n4);
    static const uint8_t w[4] = {10, 0, 0, 9};
    ASSERT_MEM_EQ(w, a.v4[0], 4);
    firc_hosts_table_free(t);
    PASS();
}

TEST a_later_exact_rule_wins_over_a_later_wildcard(void)
{
    const char *rows[] = {"domain", "a.lan", "10.0.0.1", "wildcard", "*.lan", "10.0.0.9"};
    firc_hosts_table_t *t = tbl(rows, 2);
    firc_hosts_answer_t a;
    ASSERT(firc_hosts_table_lookup(t, "a.lan", &a));
    ASSERT_EQ(1, a.n4);
    static const uint8_t w[4] = {10, 0, 0, 1};
    ASSERT_MEM_EQ(w, a.v4[0], 4);
    ASSERT(firc_hosts_table_lookup(t, "b.lan", &a));
    static const uint8_t w9[4] = {10, 0, 0, 9};
    ASSERT_MEM_EQ(w9, a.v4[0], 4);
    firc_hosts_table_free(t);
    PASS();
}

TEST a_later_namespace_does_not_mix_into_an_exact_hit(void)
{
    const char *rows[] = {"domain", "a.lan", "10.0.0.1", "namespace", "lan", "10.0.0.7"};
    firc_hosts_table_t *t = tbl(rows, 2);
    firc_hosts_answer_t a;
    ASSERT(firc_hosts_table_lookup(t, "a.lan", &a));
    ASSERT_EQ(1, a.n4);
    static const uint8_t w[4] = {10, 0, 0, 1};
    ASSERT_MEM_EQ(w, a.v4[0], 4);
    firc_hosts_table_free(t);
    PASS();
}

TEST a_cname_hides_addresses_beside_it(void)
{
    const char *rows[] = {"domain", "a.lan", "10.0.0.1", "domain", "a.lan", "Target.Example.",
                          "domain", "a.lan", "::1",      "domain", "a.lan", "other.example"};
    firc_hosts_table_t *t = tbl(rows, 4);
    firc_hosts_answer_t a;
    ASSERT(firc_hosts_table_lookup(t, "a.lan", &a));
    ASSERT(a.has_cname);
    ASSERT_STR_EQ("target.example", a.cname);
    ASSERT_EQ(0, a.n4);
    ASSERT_EQ(0, a.n6);
    firc_hosts_table_free(t);
    PASS();
}

TEST both_families_are_kept_apart(void)
{
    const char *rows[] = {"domain", "a.lan", "10.0.0.1", "domain", "a.lan", "fd00::1"};
    firc_hosts_table_t *t = tbl(rows, 2);
    firc_hosts_answer_t a;
    ASSERT(firc_hosts_table_lookup(t, "a.lan", &a));
    ASSERT_EQ(1, a.n4);
    ASSERT_EQ(1, a.n6);
    ASSERT_EQ(0xfd, a.v6[0][0]);
    ASSERT_EQ(1, a.v6[0][15]);
    firc_hosts_table_free(t);
    PASS();
}

TEST a_ninth_address_is_dropped(void)
{
    firc_hosts_table_t *t = firc_hosts_table_new();
    char ip[32];
    for (int i = 1; i <= 9; i++) {
        snprintf(ip, sizeof(ip), "10.0.0.%d", i);
        ASSERT_EQ(FIRC_OK, firc_hosts_table_add(t, "domain", "a.lan", ip, false));
    }
    firc_hosts_answer_t a;
    ASSERT(firc_hosts_table_lookup(t, "a.lan", &a));
    ASSERT_EQ(8, a.n4);
    ASSERT_EQ(8, a.v4[7][3]);
    firc_hosts_table_free(t);
    PASS();
}

TEST a_duplicate_address_counts_once(void)
{
    const char *rows[] = {"domain", "a.lan", "10.0.0.1", "domain", "a.lan", "10.0.0.1",
                          "domain", "a.lan", "fd00::1",  "domain", "a.lan", "fd00::1"};
    firc_hosts_table_t *t = tbl(rows, 4);
    firc_hosts_answer_t a;
    ASSERT(firc_hosts_table_lookup(t, "a.lan", &a));
    ASSERT_EQ(1, a.n4);
    ASSERT_EQ(1, a.n6);
    firc_hosts_table_free(t);
    PASS();
}

TEST an_unknown_name_finds_nothing(void)
{
    const char *rows[] = {"domain", "a.lan", "10.0.0.1", "namespace", "x.org", "10.0.0.2"};
    firc_hosts_table_t *t = tbl(rows, 2);
    firc_hosts_answer_t a;
    ASSERT_FALSE(firc_hosts_table_lookup(t, "b.lan", &a));
    ASSERT_FALSE(firc_hosts_table_lookup(t, "a.lan.", &a));
    firc_hosts_table_free(t);
    PASS();
}

TEST a_regex_rule_answers(void)
{
    const char *rows[] = {"regex", "^ho?st[0-9]+\\.lan$", "10.0.0.3"};
    firc_hosts_table_t *t = tbl(rows, 1);
    firc_hosts_answer_t a;
    ASSERT(firc_hosts_table_lookup(t, "host42.lan", &a));
    ASSERT_EQ(1, a.n4);
    ASSERT_FALSE(firc_hosts_table_lookup(t, "hosts.lan", &a));
    firc_hosts_table_free(t);
    PASS();
}

TEST an_unusable_rule_or_answer_is_refused_and_not_stored(void)
{
    firc_hosts_table_t *t = firc_hosts_table_new();
    ASSERT_EQ(FIRC_ERR_INVAL, firc_hosts_table_add(t, "domain", "a.lan", "bad answer", false));
    ASSERT_EQ(FIRC_ERR_INVAL, firc_hosts_table_add(t, "regex", "(", "10.0.0.1", false));
    ASSERT_EQ(FIRC_ERR_INVAL, firc_hosts_table_add(t, "subnet", "10.0.0.0/8", "10.0.0.1", false));
    firc_hosts_answer_t a;
    ASSERT_FALSE(firc_hosts_table_lookup(t, "a.lan", &a));
    firc_hosts_table_free(t);
    PASS();
}

TEST a_borrowed_rule_answers_like_a_copied_one(void)
{
    static char rule[] = "a.lan";
    static char ans[] = "10.0.0.1";
    firc_hosts_table_t *t = firc_hosts_table_new();
    ASSERT_EQ(FIRC_OK, firc_hosts_table_add(t, "domain", rule, ans, true));
    firc_hosts_answer_t a;
    ASSERT(firc_hosts_table_lookup(t, "a.lan", &a));
    ASSERT_EQ(1, a.n4);
    firc_hosts_table_free(t);
    PASS();
}

TEST many_domain_entries_all_resolve(void)
{
    firc_hosts_table_t *t = firc_hosts_table_new();
    char name[32], ip[32];
    for (int i = 0; i < 3000; i++) {
        snprintf(name, sizeof(name), "h%d.lan", i);
        snprintf(ip, sizeof(ip), "10.1.%d.%d", i / 250, i % 250 + 1);
        ASSERT_EQ(FIRC_OK, firc_hosts_table_add(t, "domain", name, ip, false));
    }
    firc_hosts_answer_t a;
    ASSERT(firc_hosts_table_lookup(t, "h2999.lan", &a));
    ASSERT_EQ(1, a.n4);
    ASSERT_EQ(11, a.v4[0][2]);
    ASSERT_EQ(250, a.v4[0][3]);
    ASSERT_FALSE(firc_hosts_table_lookup(t, "h3000.lan", &a));
    firc_hosts_table_free(t);
    PASS();
}

TEST a_ninth_ipv6_address_is_dropped(void)
{
    firc_hosts_table_t *t = firc_hosts_table_new();
    char ip[32];
    for (int i = 1; i <= 9; i++) {
        snprintf(ip, sizeof(ip), "fd00::%d", i);
        ASSERT_EQ(FIRC_OK, firc_hosts_table_add(t, "domain", "a.lan", ip, false));
    }
    firc_hosts_answer_t a;
    ASSERT(firc_hosts_table_lookup(t, "a.lan", &a));
    ASSERT_EQ(8, a.n6);
    ASSERT_EQ(8, a.v6[7][15]);
    firc_hosts_table_free(t);
    PASS();
}

TEST the_same_text_under_two_types_stays_in_two_groups(void)
{
    const char *rows[] = {"domain", "a.lan", "10.0.0.1", "namespace", "a.lan", "10.0.0.2"};
    firc_hosts_table_t *t = tbl(rows, 2);
    firc_hosts_answer_t a;
    ASSERT(firc_hosts_table_lookup(t, "a.lan", &a));
    ASSERT_EQ(1, a.n4);
    ASSERT_EQ(1, a.v4[0][3]);
    ASSERT(firc_hosts_table_lookup(t, "x.a.lan", &a));
    ASSERT_EQ(1, a.n4);
    ASSERT_EQ(2, a.v4[0][3]);
    firc_hosts_table_free(t);
    PASS();
}

TEST a_namespace_probing_past_a_neighbour_does_not_join_the_domain_group(void)
{
    enum { N = 300 };
    firc_hosts_table_t *t = firc_hosts_table_new();
    char name[32], dom[32], ns[32];
    for (int i = 0; i < N; i++) {
        snprintf(name, sizeof(name), "h%d.lan", i);
        snprintf(dom, sizeof(dom), "10.1.%d.%d", i / 256, i % 256);
        snprintf(ns, sizeof(ns), "10.2.%d.%d", i / 256, i % 256);
        ASSERT_EQ(FIRC_OK, firc_hosts_table_add(t, "domain", name, dom, false));
        ASSERT_EQ(FIRC_OK, firc_hosts_table_add(t, "namespace", name, ns, false));
    }
    for (int i = 0; i < N; i++) {
        firc_hosts_answer_t a;
        snprintf(name, sizeof(name), "h%d.lan", i);
        ASSERT(firc_hosts_table_lookup(t, name, &a));
        ASSERT_EQ(1, a.n4);
        ASSERT_EQ(1, a.v4[0][1]);
        ASSERT_EQ(i / 256, a.v4[0][2]);
        ASSERT_EQ(i % 256, a.v4[0][3]);
        snprintf(name, sizeof(name), "x.h%d.lan", i);
        ASSERT(firc_hosts_table_lookup(t, name, &a));
        ASSERT_EQ(1, a.n4);
        ASSERT_EQ(2, a.v4[0][1]);
        ASSERT_EQ(i / 256, a.v4[0][2]);
        ASSERT_EQ(i % 256, a.v4[0][3]);
    }
    firc_hosts_table_free(t);
    PASS();
}

GREATEST_MAIN_DEFS();

int main(int argc, char **argv)
{
    GREATEST_MAIN_BEGIN();
    RUN_TEST(an_exact_name_gets_every_address_of_its_pattern);
    RUN_TEST(a_namespace_rule_answers_a_subdomain);
    RUN_TEST(an_earlier_wildcard_wins_over_a_later_exact_rule);
    RUN_TEST(a_later_exact_rule_wins_over_a_later_wildcard);
    RUN_TEST(a_later_namespace_does_not_mix_into_an_exact_hit);
    RUN_TEST(a_cname_hides_addresses_beside_it);
    RUN_TEST(both_families_are_kept_apart);
    RUN_TEST(a_ninth_address_is_dropped);
    RUN_TEST(a_ninth_ipv6_address_is_dropped);
    RUN_TEST(the_same_text_under_two_types_stays_in_two_groups);
    RUN_TEST(a_namespace_probing_past_a_neighbour_does_not_join_the_domain_group);
    RUN_TEST(a_duplicate_address_counts_once);
    RUN_TEST(an_unknown_name_finds_nothing);
    RUN_TEST(a_regex_rule_answers);
    RUN_TEST(an_unusable_rule_or_answer_is_refused_and_not_stored);
    RUN_TEST(a_borrowed_rule_answers_like_a_copied_one);
    RUN_TEST(many_domain_entries_all_resolve);
    GREATEST_MAIN_END();
}
