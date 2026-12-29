#include "greatest.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "fake_iptables.h"
#include "firc/netfilter_cleaner.h"
#include "firc/redir.h"

typedef struct {
    firc_fake_ipt_t *fake;
    firc_ipt_t *ipt;
} rig_t;

static const char *const k_foreign[] = {"-i", "eth0", "-j", "ACCEPT"};
static const char *const k_jump[] = {"-p", "tcp", "-m", "mark", "--mark", "0x40000000/0x40000000", "-m", "addrtype",
                                     "!", "--dst-type", "LOCAL", "-j", "FIRC_REDIR"};
static const firc_redir_group_t k_two[] = {{.mark = 0x40050000u, .port = 3603}, {.mark = 0x40060000u, .port = 3600}};

static const char *const k_acl_jump[] = {"-j", "_NDM_ACL_IN"};
static const char *const k_acl_rule[] = {"-i", "br0", "-j", "ACCEPT"};
static const char *const k_accept[] = {"-p", "tcp", "-m", "mark", "--mark", "0x40000000/0x40000000", "-m",
                                       "conntrack", "--ctstate", "DNAT", "-m", "tcp", "--dport", "3600:3699", "-j", "ACCEPT"};
static const char *const k_input_jump[] = {"-j", "FIRC_REDIRIN"};

static bool rig_up_fam(rig_t *r, firc_ipt_proto_t fam) {
    r->fake = firc_fake_ipt_new(fam);
    const char *const *rules[1] = {k_foreign};
    size_t lens[1] = {4};
    firc_fake_ipt_set_initial_rules(r->fake, "nat", "PREROUTING", rules, lens, 1);
    const char *const *acl[1] = {k_acl_rule};
    size_t acl_lens[1] = {4};
    firc_fake_ipt_set_initial_rules(r->fake, "filter", "_NDM_ACL_IN", acl, acl_lens, 1);
    const char *const *input[1] = {k_acl_jump};
    size_t input_lens[1] = {2};
    firc_fake_ipt_set_initial_rules(r->fake, "filter", "INPUT", input, input_lens, 1);
    r->ipt = firc_ipt_new(firc_fake_ipt_as_xt(r->fake), "FIRC_");
    return r->ipt != NULL;
}

static bool rig_up(rig_t *r) { return rig_up_fam(r, FIRC_IPT_PROTO_IPV4); }

static void rig_down(rig_t *r) {
    firc_ipt_free(r->ipt);
}

static firc_err_t write_groups(rig_t *r, const firc_redir_group_t *g, size_t n) {
    firc_err_t err = firc_netfilter_register_base_chains(r->ipt, NULL);
    if (err == FIRC_OK) { err = firc_redir_build_rules(r->ipt, "FIRC_", g, n, NULL, 0, NULL); }
    if (err != FIRC_OK) {
        firc_ipt_discard(r->ipt);
        return err;
    }
    return firc_ipt_commit(r->ipt);
}

static bool parts_are(const firc_ipt_rule_t *rule, const char *const *want, size_t n) {
    if (rule->n_parts != n) { return false; }
    for (size_t i = 0; i < n; i++) {
        if (strcmp(rule->parts[i], want[i]) != 0) { return false; }
    }
    return true;
}

static size_t jumps_in(rig_t *r) {
    firc_ipt_rule_t *const *rules = NULL;
    size_t n = 0, found = 0;
    if (!firc_fake_ipt_get_rules(r->fake, "nat", "PREROUTING", &rules, &n)) { return 0; }
    for (size_t i = 0; i < n; i++) { found += parts_are(rules[i], k_jump, 13) ? 1u : 0u; }
    return found;
}

/* Catches: a group's REDIRECT lost, merged, sent to another port, or matched on the wrong mark. */
TEST redir_holds_one_redirect_per_group(void) {
    rig_t r;
    ASSERT(rig_up(&r));
    ASSERT_EQ(FIRC_OK, write_groups(&r, k_two, 2));
    firc_ipt_rule_t *const *rules = NULL;
    size_t n = 0;
    ASSERT(firc_fake_ipt_get_rules(r.fake, "nat", "FIRC_REDIR", &rules, &n));
    ASSERT_EQ_FMT((size_t)4, n, "%zu");
    static const char *const first[] = {"-p", "tcp", "-m", "mark", "--mark", "0x40050000/0x40ff0000",
                                        "-j", "REDIRECT", "--to-ports", "3603"};
    static const char *const second[] = {"-p", "tcp", "-m", "mark", "--mark", "0x40060000/0x40ff0000",
                                         "-j", "REDIRECT", "--to-ports", "3600"};
    ASSERT(parts_are(rules[2], first, 10));
    ASSERT(parts_are(rules[3], second, 10));
    rig_down(&r);
    PASS();
}

TEST addressless_ipsec_servers_return_before_every_redirect(void) {
    rig_t r;
    ASSERT(rig_up(&r));
    ASSERT_EQ(FIRC_OK, write_groups(&r, k_two, 2));
    firc_ipt_rule_t *const *rules = NULL;
    size_t n = 0;
    ASSERT(firc_fake_ipt_get_rules(r.fake, "nat", "FIRC_REDIR", &rules, &n));
    ASSERT_EQ_FMT((size_t)4, n, "%zu");
    static const char *const ikev1[] = {"-i", "xfrms1", "-j", "RETURN"};
    static const char *const ikev2[] = {"-i", "xfrms2", "-j", "RETURN"};
    ASSERT(parts_are(rules[0], ikev1, 4));
    ASSERT(parts_are(rules[1], ikev2, 4));
    rig_down(&r);
    PASS();
}

/* Catches: an empty chain left behind, or a jump into it, when no group has a REDIRECT. */
TEST no_group_stages_no_chain(void) {
    rig_t r;
    ASSERT(rig_up(&r));
    ASSERT_EQ(FIRC_OK, write_groups(&r, NULL, 0));
    ASSERT_FALSE(firc_fake_ipt_chain_exists(r.fake, "nat", "FIRC_REDIR"));
    ASSERT_EQ(FIRC_OK, write_groups(&r, k_two, 2));
    ASSERT(firc_fake_ipt_chain_exists(r.fake, "nat", "FIRC_REDIR"));
    ASSERT_EQ(FIRC_OK, write_groups(&r, k_two, 0));
    ASSERT_FALSE(firc_fake_ipt_chain_exists(r.fake, "nat", "FIRC_REDIR"));
    ASSERT_EQ_FMT((size_t)0, jumps_in(&r), "%zu");
    firc_ipt_rule_t *const *rules = NULL;
    size_t n = 0;
    ASSERT(firc_fake_ipt_get_rules(r.fake, "nat", "PREROUTING", &rules, &n));
    ASSERT_EQ_FMT((size_t)1, n, "%zu");
    rig_down(&r);
    PASS();
}

/* Catches: the jump appended behind other rules, or taking UDP and other protocols too. */
TEST the_jump_is_inserted_at_1_and_tcp_only(void) {
    rig_t r;
    ASSERT(rig_up(&r));
    ASSERT_EQ(FIRC_OK, write_groups(&r, k_two, 2));
    firc_ipt_rule_t *const *rules = NULL;
    size_t n = 0;
    ASSERT(firc_fake_ipt_get_rules(r.fake, "nat", "PREROUTING", &rules, &n));
    ASSERT_EQ_FMT((size_t)2, n, "%zu");
    ASSERT(rules[0]->n_parts > 2);
    ASSERT_STR_EQ("-p", rules[0]->parts[0]);
    ASSERT_STR_EQ("tcp", rules[0]->parts[1]);
    ASSERT_STR_EQ("FIRC_REDIR", rules[0]->parts[rules[0]->n_parts - 1]);
    ASSERT(parts_are(rules[1], k_foreign, 4));
    rig_down(&r);
    PASS();
}

/* Catches: the router's own addresses redirected to tunvless, or the invert lost. */
TEST the_jump_excludes_local_destinations(void) {
    rig_t r;
    ASSERT(rig_up(&r));
    ASSERT_EQ(FIRC_OK, write_groups(&r, k_two, 2));
    ASSERT_EQ_FMT((size_t)1, jumps_in(&r), "%zu");
    rig_down(&r);
    PASS();
}

static firc_err_t write_skipping(rig_t *r, const firc_redir_group_t *g, size_t n, const char (*skip)[16], size_t ns) {
    firc_err_t err = firc_netfilter_register_base_chains(r->ipt, NULL);
    if (err == FIRC_OK) { err = firc_redir_build_rules(r->ipt, "FIRC_", g, n, skip, ns, NULL); }
    if (err != FIRC_OK) {
        firc_ipt_discard(r->ipt);
        return err;
    }
    return firc_ipt_commit(r->ipt);
}

/* Catches: a RETURN behind the REDIRECTs (it would never match), one per group instead of one per interface, or the -i lost. */
TEST skipped_interfaces_return_ahead_of_every_redirect(void) {
    static const char skip[2][16] = {"ppp0", "br1"};
    rig_t r;
    ASSERT(rig_up(&r));
    ASSERT_EQ(FIRC_OK, write_skipping(&r, k_two, 2, skip, 2));
    firc_ipt_rule_t *const *rules = NULL;
    size_t n = 0;
    ASSERT(firc_fake_ipt_get_rules(r.fake, "nat", "FIRC_REDIR", &rules, &n));
    ASSERT_EQ_FMT((size_t)6, n, "%zu");
    static const char *const ret0[] = {"-i", "ppp0", "-j", "RETURN"};
    static const char *const ret1[] = {"-i", "br1", "-j", "RETURN"};
    ASSERT(parts_are(rules[0], ret0, 4));
    ASSERT(parts_are(rules[1], ret1, 4));
    ASSERT_STR_EQ("xfrms1", rules[2]->parts[1]);
    ASSERT_STR_EQ("xfrms2", rules[3]->parts[1]);
    ASSERT_STR_EQ("REDIRECT", rules[4]->parts[7]);
    ASSERT_STR_EQ("REDIRECT", rules[5]->parts[7]);
    rig_down(&r);
    PASS();
}

/* Catches: a REDIR chain of RETURNs alone (and its jump) left when no group is redirected. */
TEST skips_without_a_group_stage_nothing(void) {
    static const char skip[1][16] = {"ppp0"};
    rig_t r;
    ASSERT(rig_up(&r));
    ASSERT_EQ(FIRC_OK, write_skipping(&r, NULL, 0, skip, 1));
    ASSERT_FALSE(firc_fake_ipt_chain_exists(r.fake, "nat", "FIRC_REDIR"));
    ASSERT_EQ_FMT((size_t)0, jumps_in(&r), "%zu");
    rig_down(&r);
    PASS();
}

static firc_err_t write_input(rig_t *r, bool with_groups, bool with_input, bool full) {
    firc_err_t err = firc_netfilter_register_base_chains(r->ipt, NULL);
    if (err == FIRC_OK && with_groups) { err = firc_redir_build_rules(r->ipt, "FIRC_", k_two, 2, NULL, 0, NULL); }
    if (err == FIRC_OK && with_input) { err = firc_redir_build_input(r->ipt, "FIRC_"); }
    if (err != FIRC_OK) {
        firc_ipt_discard(r->ipt);
        return err;
    }
    return full ? firc_ipt_commit_full(r->ipt) : firc_ipt_commit(r->ipt);
}

static bool chains_equal(rig_t *a, rig_t *b, const char *table, const char *chain) {
    firc_ipt_rule_t *const *ra = NULL, *const *rb = NULL;
    size_t na = 0, nb = 0;
    if (!firc_fake_ipt_get_rules(a->fake, table, chain, &ra, &na) ||
        !firc_fake_ipt_get_rules(b->fake, table, chain, &rb, &nb) || na != nb) {
        return false;
    }
    for (size_t i = 0; i < na; i++) {
        if (!firc_ipt_rule_equal(ra[i], rb[i])) { return false; }
    }
    return true;
}

TEST the_v6_chain_and_jump_equal_the_v4_ones(void) {
    static const char skip[1][16] = {"br1"};
    rig_t v4, v6;
    ASSERT(rig_up_fam(&v4, FIRC_IPT_PROTO_IPV4));
    ASSERT(rig_up_fam(&v6, FIRC_IPT_PROTO_IPV6));
    ASSERT_EQ(FIRC_OK, write_skipping(&v4, k_two, 2, skip, 1));
    ASSERT_EQ(FIRC_OK, write_skipping(&v6, k_two, 2, skip, 1));
    firc_ipt_rule_t *const *rules = NULL;
    size_t n = 0;
    ASSERT(firc_fake_ipt_get_rules(v6.fake, "nat", "FIRC_REDIR", &rules, &n));
    ASSERT_EQ_FMT((size_t)5, n, "%zu");
    ASSERT(chains_equal(&v4, &v6, "nat", "FIRC_REDIR"));
    ASSERT(chains_equal(&v4, &v6, "nat", "PREROUTING"));
    ASSERT_EQ_FMT((size_t)1, jumps_in(&v6), "%zu");
    ASSERT(firc_fake_ipt_get_rules(v6.fake, "nat", "PREROUTING", &rules, &n));
    ASSERT(parts_are(rules[0], k_jump, 13));
    ASSERT(parts_are(rules[1], k_foreign, 4));
    rig_down(&v4);
    rig_down(&v6);
    PASS();
}

TEST a_v6_engine_with_no_group_stages_nothing(void) {
    rig_t r;
    ASSERT(rig_up_fam(&r, FIRC_IPT_PROTO_IPV6));
    ASSERT_EQ(FIRC_OK, write_groups(&r, k_two, 2));
    ASSERT_EQ(FIRC_OK, write_groups(&r, k_two, 0));
    ASSERT_FALSE(firc_fake_ipt_chain_exists(r.fake, "nat", "FIRC_REDIR"));
    ASSERT_EQ_FMT((size_t)0, jumps_in(&r), "%zu");
    rig_down(&r);
    PASS();
}

TEST the_input_accept_is_one_rule_in_its_own_chain_behind_the_acl_jump(void) {
    rig_t r;
    ASSERT(rig_up_fam(&r, FIRC_IPT_PROTO_IPV6));
    ASSERT_EQ(FIRC_OK, write_input(&r, true, true, false));
    firc_ipt_rule_t *const *rules = NULL;
    size_t n = 0;
    ASSERT(firc_fake_ipt_get_rules(r.fake, "filter", "FIRC_REDIRIN", &rules, &n));
    ASSERT_EQ_FMT((size_t)1, n, "%zu");
    ASSERT(parts_are(rules[0], k_accept, 16));
    ASSERT(firc_fake_ipt_get_rules(r.fake, "filter", "INPUT", &rules, &n));
    ASSERT_EQ_FMT((size_t)2, n, "%zu");
    ASSERT(parts_are(rules[0], k_acl_jump, 2));
    ASSERT(parts_are(rules[1], k_input_jump, 2));
    ASSERT(firc_fake_ipt_get_rules(r.fake, "filter", "_NDM_ACL_IN", &rules, &n));
    ASSERT_EQ_FMT((size_t)1, n, "%zu");
    rig_down(&r);
    PASS();
}

TEST the_input_jump_stays_behind_the_acl_jump_on_every_kind_of_pass(void) {
    rig_t r;
    ASSERT(rig_up_fam(&r, FIRC_IPT_PROTO_IPV6));
    for (int pass = 0; pass < 3; pass++) {
        ASSERT_EQ(FIRC_OK, write_input(&r, true, true, pass == 2));
        firc_ipt_rule_t *const *rules = NULL;
        size_t n = 0;
        ASSERT(firc_fake_ipt_get_rules(r.fake, "filter", "INPUT", &rules, &n));
        ASSERT_EQ_FMT((size_t)2, n, "%zu");
        ASSERT(parts_are(rules[0], k_acl_jump, 2));
        ASSERT(parts_are(rules[1], k_input_jump, 2));
    }
    rig_down(&r);
    PASS();
}

TEST a_pass_without_the_input_accept_removes_its_chain_and_jump(void) {
    rig_t r;
    ASSERT(rig_up_fam(&r, FIRC_IPT_PROTO_IPV6));
    ASSERT_EQ(FIRC_OK, write_input(&r, true, true, false));
    ASSERT(firc_fake_ipt_chain_exists(r.fake, "filter", "FIRC_REDIRIN"));
    ASSERT_EQ(FIRC_OK, write_input(&r, true, false, false));
    ASSERT_FALSE(firc_fake_ipt_chain_exists(r.fake, "filter", "FIRC_REDIRIN"));
    firc_ipt_rule_t *const *rules = NULL;
    size_t n = 0;
    ASSERT(firc_fake_ipt_get_rules(r.fake, "filter", "INPUT", &rules, &n));
    ASSERT_EQ_FMT((size_t)1, n, "%zu");
    ASSERT(parts_are(rules[0], k_acl_jump, 2));
    rig_down(&r);
    PASS();
}

TEST the_input_accept_refuses_missing_arguments(void) {
    rig_t r;
    ASSERT(rig_up_fam(&r, FIRC_IPT_PROTO_IPV6));
    ASSERT_EQ(FIRC_ERR_INVAL, firc_redir_build_input(NULL, "FIRC_"));
    ASSERT_EQ(FIRC_ERR_INVAL, firc_redir_build_input(r.ipt, NULL));
    rig_down(&r);
    PASS();
}

static firc_fakeip_snapshot_t *chunks_of(const char *const *ids, size_t n, firc_fakeip_t **pool) {
    firc_fakeip_cfg_t c = {.max_names = 64, .idle_secs = 86400, .clamp_secs = 300};
    c.v4.base = (firc_ip_t){.len = 4, .b = {198, 18}};
    c.v4.pool_cidr = 15;
    c.v4.chunk_cidr = 24;
    c.v6.base = (firc_ip_t){.len = 16, .b = {0xfd, 0x37}};
    c.v6.pool_cidr = 48;
    c.v6.chunk_cidr = 64;
    if (firc_fakeip_new(&c, pool) != FIRC_OK) { return NULL; }
    for (size_t i = 0; i < n; i++) {
        firc_ip_t v4, v6;
        if (firc_fakeip_get(*pool, "a.example.com", ids[i], 1000, &v4, &v6) != FIRC_OK) { return NULL; }
    }
    return firc_fakeip_snapshot_take(*pool);
}

static bool line_is(const firc_ipt_rule_t *rule, const char *want) {
    char *text = firc_ipt_rule_string(rule);
    bool same = text != NULL && strcmp(text, want) == 0;
    if (!same) { fprintf(stderr, "%s\n", text != NULL ? text : "-"); }
    free(text);
    return same;
}

#define TO_3603 " -p tcp -m mark --mark 0x40050000/0x40ff0000 -j REDIRECT --to-ports 3603"

TEST a_group_that_takes_any_address_leaves_fakes_of_other_tunnels(void) {
    static const char *const ids[] = {"far", "own", "peer"};
    static const firc_redir_group_t g[] = {
        {.mark = 0x40050000u, .port = 3603, .id = "own", .foreign_fakes = true},
        {.mark = 0x40060000u, .port = 3603, .id = "peer"},
        {.mark = 0x40070000u, .port = 3600, .id = "far"},
    };
    static const char *const want[2][4] = {
        {"-d 198.18.1.0/24" TO_3603, "-d 198.18.2.0/24" TO_3603,
         "-d 198.18.0.0/15 -p tcp -m mark --mark 0x40050000/0x40ff0000 -j RETURN",
         "-p tcp -m mark --mark 0x40050000/0x40ff0000 -j REDIRECT --to-ports 3603"},
        {"-d fd37:0:0:1::/64" TO_3603, "-d fd37:0:0:2::/64" TO_3603,
         "-d fd37::/48 -p tcp -m mark --mark 0x40050000/0x40ff0000 -j RETURN",
         "-p tcp -m mark --mark 0x40050000/0x40ff0000 -j REDIRECT --to-ports 3603"},
    };
    firc_fakeip_t *pool = NULL;
    firc_fakeip_snapshot_t *snap = chunks_of(ids, 3, &pool);
    ASSERT(snap != NULL);
    for (size_t f = 0; f < 2; f++) {
        rig_t r;
        ASSERT(rig_up_fam(&r, f == 0 ? FIRC_IPT_PROTO_IPV4 : FIRC_IPT_PROTO_IPV6));
        ASSERT_EQ(FIRC_OK, firc_netfilter_register_base_chains(r.ipt, NULL));
        ASSERT_EQ(FIRC_OK, firc_redir_build_rules(r.ipt, "FIRC_", g, 3, NULL, 0, snap));
        ASSERT_EQ(FIRC_OK, firc_ipt_commit(r.ipt));
        firc_ipt_rule_t *const *rules = NULL;
        size_t n = 0;
        ASSERT(firc_fake_ipt_get_rules(r.fake, "nat", "FIRC_REDIR", &rules, &n));
        ASSERT_EQ_FMT((size_t)8, n, "%zu");
        for (size_t i = 0; i < 4; i++) { ASSERT(line_is(rules[2 + i], want[f][i])); }
        ASSERT(line_is(rules[6], "-p tcp -m mark --mark 0x40060000/0x40ff0000 -j REDIRECT --to-ports 3603"));
        ASSERT(line_is(rules[7], "-p tcp -m mark --mark 0x40070000/0x40ff0000 -j REDIRECT --to-ports 3600"));
        rig_down(&r);
    }
    firc_fakeip_snapshot_free(snap);
    firc_fakeip_free(pool);
    PASS();
}

GREATEST_MAIN_DEFS();

int main(int argc, char **argv) {
    GREATEST_MAIN_BEGIN();
    RUN_TEST(redir_holds_one_redirect_per_group);
    RUN_TEST(addressless_ipsec_servers_return_before_every_redirect);
    RUN_TEST(no_group_stages_no_chain);
    RUN_TEST(the_jump_is_inserted_at_1_and_tcp_only);
    RUN_TEST(the_jump_excludes_local_destinations);
    RUN_TEST(the_v6_chain_and_jump_equal_the_v4_ones);
    RUN_TEST(a_v6_engine_with_no_group_stages_nothing);
    RUN_TEST(the_input_accept_is_one_rule_in_its_own_chain_behind_the_acl_jump);
    RUN_TEST(the_input_jump_stays_behind_the_acl_jump_on_every_kind_of_pass);
    RUN_TEST(a_pass_without_the_input_accept_removes_its_chain_and_jump);
    RUN_TEST(the_input_accept_refuses_missing_arguments);
    RUN_TEST(skipped_interfaces_return_ahead_of_every_redirect);
    RUN_TEST(skips_without_a_group_stage_nothing);
    RUN_TEST(a_group_that_takes_any_address_leaves_fakes_of_other_tunnels);
    GREATEST_MAIN_END();
}
