#include "greatest.h"
#include "test_subnets_util.h"

#include <stdlib.h>
#include <string.h>
#include <netinet/in.h>

#include "fake_iptables.h"
#include "firc/ipset_to_link.h"
#include "firc/seal.h"
#include "firc/netfilter_cleaner.h"
#include "firc/mark.h"
#include "firc/fakeip.h"
#include "firc/models.h"
#include "firc/hostsval.h"

static bool has_rule(firc_fake_ipt_t *f, const char *table, const char *chain,
                     const char *const *want, size_t n_want)
{
    firc_ipt_rule_t *const *rules = NULL;
    size_t n = 0;
    if (!firc_fake_ipt_get_rules(f, table, chain, &rules, &n)) { return false; }
    for (size_t i = 0; i < n; i++) {
        if (rules[i]->n_parts != n_want) { continue; }
        size_t j = 0;
        for (; j < n_want; j++) {
            if (strcmp(rules[i]->parts[j], want[j]) != 0) { break; }
        }
        if (j == n_want) { return true; }
    }
    return false;
}

static bool any_arg_equals(firc_fake_ipt_t *f, const char *table, const char *chain,
                           const char *needle)
{
    firc_ipt_rule_t *const *rules = NULL;
    size_t n = 0;
    if (!firc_fake_ipt_get_rules(f, table, chain, &rules, &n)) { return false; }
    for (size_t i = 0; i < n; i++) {
        for (size_t j = 0; j < rules[i]->n_parts; j++) {
            if (strcmp(rules[i]->parts[j], needle) == 0) { return true; }
        }
    }
    return false;
}

TEST the_mark_is_written_masked(void)
{
    firc_fake_ipt_t *f = firc_fake_ipt_new(FIRC_IPT_PROTO_IPV4);
    ASSERT(f != NULL);
    firc_ipt_t *ipt = firc_ipt_new(firc_fake_ipt_as_xt(f), "FIRC_");
    ASSERT(ipt != NULL);
    firc_netfilter_register_base_chains(ipt, NULL);

    uint32_t mark = 0;
    ASSERT(firc_mark_for_field(1, &mark));
    ASSERT_EQ(FIRC_OK, firc_ipset_to_link_build_rules(ipt, "FIRC_g1", "nwg0", mark, 1, NULL, NULL));
    firc_fake_xt_set(firc_fake_ipt_xt(f), "FIRC_g1S4", 1);
    const firc_ipv4_subnet_t p[] = {{.addr = {10, 0, 0, 0}, .cidr = 8}};
    ASSERT_EQ(FIRC_OK, firc_ipset_to_link_build_subnet_rules(ipt, "FIRC_g1", mark, p, 1, NULL, 0));
    ASSERT_EQ(FIRC_OK, firc_ipt_commit(ipt));

    ASSERT_FALSEm("--set-mark writes all 32 bits and must never be emitted",
                  any_arg_equals(f, "mangle", "FIRC_g1", "--set-mark"));
    ASSERTm("--set-xmark is the masked form", any_arg_equals(f, "mangle", "FIRC_g1", "--set-xmark"));
    ASSERTm("group 1's mark is the group field plus the handled bit, over firc's mask",
            any_arg_equals(f, "mangle", "FIRC_g1", "0x40010000/0x40ff0000"));

    firc_ipt_free(ipt);
    PASS();
}

TEST the_masquerade_matches_the_mark_and_the_interface(void)
{
    firc_fake_ipt_t *f = firc_fake_ipt_new(FIRC_IPT_PROTO_IPV4);
    ASSERT(f != NULL);
    firc_ipt_t *ipt = firc_ipt_new(firc_fake_ipt_as_xt(f), "FIRC_");
    ASSERT(ipt != NULL);
    firc_netfilter_register_base_chains(ipt, NULL);

    uint32_t mark = 0;
    ASSERT(firc_mark_for_field(2, &mark));
    ASSERT_EQ(FIRC_OK, firc_ipset_to_link_build_rules(ipt, "FIRC_g2", "nwg1", mark, 2, NULL, NULL));
    ASSERT_EQ(FIRC_OK, firc_ipt_commit(ipt));

    static const char *want[] = {"-o",     "nwg1",                "-m", "mark",
                                 "--mark", "0x20000/0xff0000",    "-j", "MASQUERADE"};
    ASSERTm("anchored on the interface as well as the mark", has_rule(f, "nat", "FIRC_g2", want, 8));

    firc_ipt_free(ipt);
    PASS();
}

/* Catches: a masquerade rule naming "blackhole" as a device, failing the whole commit. */
TEST a_blackhole_group_gets_no_masquerade(void)
{
    firc_fake_ipt_t *f = firc_fake_ipt_new(FIRC_IPT_PROTO_IPV4);
    ASSERT(f != NULL);
    firc_ipt_t *ipt = firc_ipt_new(firc_fake_ipt_as_xt(f), "FIRC_");
    ASSERT(ipt != NULL);
    firc_netfilter_register_base_chains(ipt, NULL);

    uint32_t mark = 0;
    ASSERT(firc_mark_for_field(3, &mark));
    ASSERT_EQ(FIRC_OK, firc_ipset_to_link_build_rules(ipt, "FIRC_bh", "blackhole", mark, 3, NULL, NULL));
    firc_fake_xt_set(firc_fake_ipt_xt(f), "FIRC_bhS4", 1);
    const firc_ipv4_subnet_t p[] = {{.addr = {10, 0, 0, 0}, .cidr = 8}};
    ASSERT_EQ(FIRC_OK, firc_ipset_to_link_build_subnet_rules(ipt, "FIRC_bh", mark, p, 1, NULL, 0));
    ASSERT_EQ(FIRC_OK, firc_ipt_commit(ipt));

    ASSERT_FALSE(any_arg_equals(f, "nat", "FIRC_bh", "MASQUERADE"));
    ASSERT_FALSE(any_arg_equals(f, "filter", "FIRC_bh", "blackhole"));
    ASSERT(any_arg_equals(f, "mangle", "FIRC_bh", "--set-xmark"));
    firc_ipt_free(ipt);
    PASS();
}

/* Catches: a masquerade rule naming "block" as a device, failing the whole commit. */
TEST a_block_group_gets_no_masquerade(void)
{
    firc_fake_ipt_t *f = firc_fake_ipt_new(FIRC_IPT_PROTO_IPV4);
    ASSERT(f != NULL);
    firc_ipt_t *ipt = firc_ipt_new(firc_fake_ipt_as_xt(f), "FIRC_");
    ASSERT(ipt != NULL);
    firc_netfilter_register_base_chains(ipt, NULL);

    uint32_t mark = 0;
    ASSERT(firc_mark_for_field(3, &mark));
    ASSERT_EQ(FIRC_OK, firc_ipset_to_link_build_rules(ipt, "FIRC_bk", "block", mark, 3, NULL, NULL));
    firc_fake_xt_set(firc_fake_ipt_xt(f), "FIRC_bkS4", 1);
    const firc_ipv4_subnet_t p[] = {{.addr = {10, 0, 0, 0}, .cidr = 8}};
    ASSERT_EQ(FIRC_OK, firc_ipset_to_link_build_subnet_rules(ipt, "FIRC_bk", mark, p, 1, NULL, 0));
    ASSERT_EQ(FIRC_OK, firc_ipt_commit(ipt));

    ASSERT_FALSE(any_arg_equals(f, "nat", "FIRC_bk", "MASQUERADE"));
    ASSERT_FALSE(any_arg_equals(f, "filter", "FIRC_bk", "block"));
    ASSERT(any_arg_equals(f, "mangle", "FIRC_bk", "--set-xmark"));
    firc_ipt_free(ipt);
    PASS();
}

/* Catches: the CONNMARK save rule Keenetic needs missing from a MARK carrier. */
TEST the_connmark_rule_keenetic_needs_is_still_emitted(void)
{
    firc_fake_ipt_t *f = firc_fake_ipt_new(FIRC_IPT_PROTO_IPV4);
    ASSERT(f != NULL);
    firc_ipt_t *ipt = firc_ipt_new(firc_fake_ipt_as_xt(f), "FIRC_");
    ASSERT(ipt != NULL);
    firc_netfilter_register_base_chains(ipt, NULL);

    uint32_t mark = 0;
    ASSERT(firc_mark_for_field(1, &mark));
    ASSERT_EQ(FIRC_OK, firc_ipset_to_link_build_rules(ipt, "FIRC_g1", "nwg0", mark, 1, NULL, NULL));
    firc_fake_xt_set(firc_fake_ipt_xt(f), "FIRC_g1S4", 1);
    const firc_ipv4_subnet_t p[] = {{.addr = {10, 0, 0, 0}, .cidr = 8}};
    ASSERT_EQ(FIRC_OK, firc_ipset_to_link_build_subnet_rules(ipt, "FIRC_g1", mark, p, 1, NULL, 0));
    ASSERT_EQ(FIRC_OK, firc_ipt_commit(ipt));

    ASSERTm("CONNMARK rides on every MARK carrier",
            any_arg_equals(f, "mangle", "FIRC_g1", "CONNMARK"));
    ASSERT(any_arg_equals(f, "mangle", "FIRC_g1", "--save-mark"));

    firc_ipt_free(ipt);
    PASS();
}

/* A /22 pool in /26 chunks where one group holds two: 64 names spill into 198.18.0.64. */
static firc_fakeip_t *pool_with_two_v4_chunks(void) {
    firc_fakeip_cfg_t c = {0};
    c.v4.base.len = 4;
    c.v4.base.b[0] = 198;
    c.v4.base.b[1] = 18;
    c.v4.pool_cidr = 22;
    c.v4.chunk_cidr = 26;
    c.v6.base.len = 16;
    c.v6.base.b[0] = 0xfd;
    c.v6.base.b[1] = 0x37;
    c.v6.base.b[2] = 0x9a;
    c.v6.pool_cidr = 48;
    c.v6.chunk_cidr = 64;
    c.max_names = 4096;
    c.idle_secs = 86400;
    c.clamp_secs = 300;

    firc_fakeip_t *f = NULL;
    if (firc_fakeip_new(&c, &f) != FIRC_OK) { return NULL; }
    char name[64];
    firc_ip_t v4, v6;
    for (int i = 0; i < 64; i++) {
        snprintf(name, sizeof(name), "n%d.example.com", i);
        if (firc_fakeip_get(f, name, "g1", 1000, &v4, &v6) != FIRC_OK) {
            firc_fakeip_free(f);
            return NULL;
        }
    }
    return f;
}

TEST every_chunk_a_group_holds_becomes_a_rule(void)
{
    firc_fakeip_t *pool = pool_with_two_v4_chunks();
    ASSERT(pool != NULL);
    firc_fakeip_snapshot_t *snap = firc_fakeip_snapshot_take(pool);
    ASSERT(snap != NULL);

    firc_fake_ipt_t *f = firc_fake_ipt_new(FIRC_IPT_PROTO_IPV4);
    firc_ipt_t *ipt = firc_ipt_new(firc_fake_ipt_as_xt(f), "FIRC_");
    firc_netfilter_register_base_chains(ipt, NULL);

    uint32_t mark = 0;
    ASSERT(firc_mark_for_field(1, &mark));
    ASSERT_EQ(FIRC_OK, firc_ipset_to_link_build_rules(ipt, "FIRC_g1", "nwg0", mark, 1,
                                                      snap, "g1"));
    ASSERT_EQ(FIRC_OK, firc_ipt_commit(ipt));

    static const char *m0[] = {"-d", "198.18.0.0/26", "-j", "MARK", "--set-xmark",
                               "0x40010000/0x40ff0000"};
    static const char *m1[] = {"-d", "198.18.0.64/26", "-j", "MARK", "--set-xmark",
                               "0x40010000/0x40ff0000"};
    ASSERTm("the chunk being filled", has_rule(f, "mangle", "FIRC_g1", m0, 6));
    ASSERTm("and the one filled before it", has_rule(f, "mangle", "FIRC_g1", m1, 6));

    static const char *acc[] = {"-o",     "nwg0",             "-m", "mark",
                                "--mark", "0x10000/0xff0000", "-j", "ACCEPT"};
    ASSERTm("the forward accept anchors on the mark", has_rule(f, "filter", "FIRC_g1", acc, 8));
    ASSERT_FALSEm("a destination match in FORWARD sees the real address, never a chunk",
                  any_arg_equals(f, "filter", "FIRC_g1", "-d"));

    static const char *c0[] = {"-d", "198.18.0.0/26", "-j", "CONNMARK", "--save-mark", "--nfmask", "0x40ff0000", "--ctmask", "0x40ff0000"};
    ASSERTm("in the form iptables-save echoes, or every commit rewrites the chain",
            has_rule(f, "mangle", "FIRC_g1", c0, 9));

    ASSERT_FALSEm("a v6 prefix in the v4 table would be refused by the kernel and take "
                  "every other rule in the same buffer down with it",
                  any_arg_equals(f, "mangle", "FIRC_g1", "fd37:9a00::/64"));
    firc_ipt_rule_t *const *rules = NULL;
    size_t n = 0;
    firc_fake_ipt_get_rules(f, "mangle", "FIRC_g1", &rules, &n);
    for (size_t i = 0; i < n; i++) {
        for (size_t j = 0; j < rules[i]->n_parts; j++) {
            if (strchr(rules[i]->parts[j], ':') != NULL) { FAILm("a v6 address reached the v4 table"); }
        }
    }

    firc_ipt_free(ipt);
    firc_fakeip_snapshot_free(snap);
    firc_fakeip_free(pool);
    PASS();
}

/* Catches: the accept, masquerade or chunk rules written to the v4 engine only. */
TEST the_v6_table_gets_the_same_rules_with_v6_chunks(void)
{
    firc_fakeip_t *pool = pool_with_two_v4_chunks();
    ASSERT(pool != NULL);
    firc_fakeip_snapshot_t *snap = firc_fakeip_snapshot_take(pool);

    firc_fake_ipt_t *f = firc_fake_ipt_new(FIRC_IPT_PROTO_IPV6);
    firc_ipt_t *ipt = firc_ipt_new(firc_fake_ipt_as_xt(f), "FIRC_");
    firc_netfilter_register_base_chains(NULL, ipt);

    uint32_t mark = 0;
    ASSERT(firc_mark_for_field(1, &mark));
    ASSERT_EQ(FIRC_OK, firc_ipset_to_link_build_rules(ipt, "FIRC_g1", "nwg0", mark, 1,
                                                      snap, "g1"));
    ASSERT_EQ(FIRC_OK, firc_ipt_commit(ipt));

    static const char *acc[] = {"-o",     "nwg0",             "-m", "mark",
                                "--mark", "0x10000/0xff0000", "-j", "ACCEPT"};
    ASSERT(has_rule(f, "filter", "FIRC_g1", acc, 8));
    static const char *masq[] = {"-o",     "nwg0",             "-m", "mark",
                                 "--mark", "0x10000/0xff0000", "-j", "MASQUERADE"};
    ASSERT(has_rule(f, "nat", "FIRC_g1", masq, 8));
    static const char *m6[] = {"-d", "fd37:9a00::/64", "-j", "MARK", "--set-xmark",
                               "0x40010000/0x40ff0000"};
    ASSERTm("the group's v6 chunk", has_rule(f, "mangle", "FIRC_g1", m6, 6));
    static const char *c6[] = {"-d", "fd37:9a00::/64", "-j", "CONNMARK", "--save-mark", "--nfmask", "0x40ff0000", "--ctmask", "0x40ff0000"};
    ASSERTm("and its CONNMARK, which Keenetic needs in both families",
            has_rule(f, "mangle", "FIRC_g1", c6, 9));
    ASSERT_FALSEm("a destination match in FORWARD sees the real address, never a chunk",
                  any_arg_equals(f, "filter", "FIRC_g1", "-d"));
    ASSERT_FALSEm("a v4 prefix in the v6 table would be refused by the kernel",
                  any_arg_equals(f, "mangle", "FIRC_g1", "198.18.0.0/26"));

    firc_ipt_free(ipt);
    firc_fakeip_snapshot_free(snap);
    firc_fakeip_free(pool);
    PASS();
}

/* Catches: a subnet rule written as nothing, into the wrong family's table, or outside mangle. */
TEST a_subnet_rule_is_a_static_mark_rule_in_the_groups_chain(void)
{
    firc_fake_ipt_t *f4 = firc_fake_ipt_new(FIRC_IPT_PROTO_IPV4);
    firc_ipt_t *ipt4 = firc_ipt_new(firc_fake_ipt_as_xt(f4), "FIRC_");
    firc_netfilter_register_base_chains(ipt4, NULL);
    firc_fake_ipt_t *f6 = firc_fake_ipt_new(FIRC_IPT_PROTO_IPV6);
    firc_ipt_t *ipt6 = firc_ipt_new(firc_fake_ipt_as_xt(f6), "FIRC_");
    firc_netfilter_register_base_chains(NULL, ipt6);

    uint32_t mark = 0;
    ASSERT(firc_mark_for_field(1, &mark));
    const firc_ipv4_subnet_t v4[] = {{.addr = {10, 1, 0, 0}, .cidr = 16, .proto = IPPROTO_TCP},
                                     {.addr = {0, 0, 0, 0}, .cidr = 0}};
    const firc_ipv6_subnet_t v6[] = {{.addr = {0x20, 0x01, 0x0d, 0xb8}, .cidr = 32, .proto = IPPROTO_TCP}};
    for (int fam = 0; fam < 2; fam++) {
        firc_ipt_t *ipt = fam == 0 ? ipt4 : ipt6;
        ASSERT_EQ(FIRC_OK, firc_ipset_to_link_build_rules(ipt, "FIRC_g1", "nwg0", mark, 1,
                                                          NULL, NULL));
        ASSERT_EQ(FIRC_OK, firc_ipset_to_link_build_subnet_rules(ipt, "FIRC_g1", mark, v4, 2, v6, 1));
        ASSERT_EQ(FIRC_OK, firc_ipt_commit(ipt));
    }

    static const char *m1[] = {"-d", "10.1.0.0/16", "-p", "tcp", "-m", "conntrack", "--ctdir", "ORIGINAL", "-m",
                               "mark", "!", "--mark", "0x40000000/0x40000000", "-j", "MARK", "--set-xmark",
                               "0x40010000/0x40ff0000"};
    static const char *c1[] = {"-d", "10.1.0.0/16", "-p", "tcp", "-m", "conntrack", "--ctdir", "ORIGINAL",
                               "-j", "CONNMARK", "--save-mark", "--nfmask", "0x40ff0000", "--ctmask", "0x40ff0000"};
    static const char *m0[] = {"-m", "conntrack", "--ctdir", "ORIGINAL", "-m", "mark", "!", "--mark",
                               "0x40000000/0x40000000", "-j", "MARK", "--set-xmark", "0x40010000/0x40ff0000"};
    static const char *m6[] = {"-d", "2001:db8::/32", "-p", "tcp", "-m", "conntrack", "--ctdir", "ORIGINAL", "-m",
                               "mark", "!", "--mark", "0x40000000/0x40000000", "-j", "MARK", "--set-xmark",
                               "0x40010000/0x40ff0000"};
    static const char *c6[] = {"-d", "2001:db8::/32", "-p", "tcp", "-m", "conntrack", "--ctdir", "ORIGINAL",
                               "-j", "CONNMARK", "--save-mark", "--nfmask", "0x40ff0000", "--ctmask", "0x40ff0000"};
    ASSERT(has_rule(f4, "mangle", "FIRC_g1", m1, 17));
    ASSERT(has_rule(f4, "mangle", "FIRC_g1", c1, 15));
    ASSERTm("a /0 is one rule with no destination at all", has_rule(f4, "mangle", "FIRC_g1", m0, 13));
    ASSERT_FALSEm("iptables-save would never echo this form back",
                  any_arg_equals(f4, "mangle", "FIRC_g1", "0.0.0.0/0"));
    ASSERT(has_rule(f6, "mangle", "FIRC_g1", m6, 17));
    ASSERT(has_rule(f6, "mangle", "FIRC_g1", c6, 15));
    ASSERT_FALSEm("v6 prefix in the v4 table", any_arg_equals(f4, "mangle", "FIRC_g1", "2001:db8::/32"));
    ASSERT_FALSEm("v4 prefix in the v6 table", any_arg_equals(f6, "mangle", "FIRC_g1", "10.1.0.0/16"));
    ASSERT_FALSEm("nothing of it in filter", any_arg_equals(f4, "filter", "FIRC_g1", "10.1.0.0/16"));
    ASSERT_FALSEm("nothing of it in nat", any_arg_equals(f4, "nat", "FIRC_g1", "10.1.0.0/16"));

    firc_ipt_free(ipt4);
    firc_ipt_free(ipt6);
    PASS();
}

/* Catches: a subnet rule's protocol or ports left off its MARK or CONNMARK, or worded unlike iptables-save. */
TEST a_subnet_rule_with_a_protocol_marks_that_protocol_only(void) {
    firc_fake_ipt_t *f4 = firc_fake_ipt_new(FIRC_IPT_PROTO_IPV4);
    firc_ipt_t *ipt4 = firc_ipt_new(firc_fake_ipt_as_xt(f4), "FIRC_");
    firc_netfilter_register_base_chains(ipt4, NULL);
    uint32_t mark = 0;
    ASSERT(firc_mark_for_field(1, &mark));
    const firc_ipv4_subnet_t v4[] = {
        {.addr = {10, 1, 0, 0}, .cidr = 16, .proto = IPPROTO_UDP, .ports = "53"},
        {.addr = {10, 2, 0, 0}, .cidr = 16, .proto = IPPROTO_TCP, .ports = "443,1000:2000"},
        {.addr = {10, 3, 0, 0}, .cidr = 16, .proto = IPPROTO_UDP},
        {.addr = {0, 0, 0, 0}, .cidr = 0, .proto = IPPROTO_UDP, .ports = "51820"},
    };
    ASSERT_EQ(FIRC_OK, firc_ipset_to_link_build_rules(ipt4, "FIRC_g1", "nwg0", mark, 1, NULL, NULL));
    ASSERT_EQ(FIRC_OK, firc_ipset_to_link_build_subnet_rules(ipt4, "FIRC_g1", mark, v4, 4, NULL, 0));
    ASSERT_EQ(FIRC_OK, firc_ipt_commit(ipt4));

    static const char *m1[] = {"-d", "10.1.0.0/16", "-p", "udp", "-m", "conntrack", "--ctdir", "ORIGINAL",
                               "-m", "mark", "!", "--mark", "0x40000000/0x40000000", "-m", "udp", "--dport", "53",
                               "-j", "MARK", "--set-xmark", "0x40010000/0x40ff0000"};
    static const char *c1[] = {"-d", "10.1.0.0/16", "-p", "udp", "-m", "conntrack", "--ctdir", "ORIGINAL",
                               "-m", "udp", "--dport", "53", "-j", "CONNMARK", "--save-mark",
                               "--nfmask", "0x40ff0000", "--ctmask", "0x40ff0000"};
    static const char *m2[] = {"-d", "10.2.0.0/16", "-p", "tcp", "-m", "conntrack", "--ctdir", "ORIGINAL",
                               "-m", "mark", "!", "--mark", "0x40000000/0x40000000", "-m", "multiport", "--dports",
                               "443,1000:2000", "-j", "MARK", "--set-xmark", "0x40010000/0x40ff0000"};
    static const char *m3[] = {"-d", "10.3.0.0/16", "-p", "udp", "-m", "conntrack", "--ctdir", "ORIGINAL",
                               "-m", "mark", "!", "--mark", "0x40000000/0x40000000", "-j", "MARK", "--set-xmark",
                               "0x40010000/0x40ff0000"};
    static const char *m0[] = {"-p", "udp", "-m", "conntrack", "--ctdir", "ORIGINAL", "-m", "mark",
                               "!", "--mark", "0x40000000/0x40000000", "-m", "udp", "--dport", "51820", "-j", "MARK",
                               "--set-xmark", "0x40010000/0x40ff0000"};
    ASSERTm("udp, one port", has_rule(f4, "mangle", "FIRC_g1", m1, 21));
    ASSERTm("the CONNMARK twin carries the same match", has_rule(f4, "mangle", "FIRC_g1", c1, 19));
    ASSERTm("tcp, a list, through multiport", has_rule(f4, "mangle", "FIRC_g1", m2, 21));
    ASSERTm("a protocol without ports", has_rule(f4, "mangle", "FIRC_g1", m3, 17));
    ASSERTm("a /0 with a protocol still has no -d", has_rule(f4, "mangle", "FIRC_g1", m0, 19));
    const firc_ipv4_subnet_t widened[] = {{.addr = {10, 4, 0, 0}, .cidr = 16, .ports = "53"}};
    ASSERT_EQm("ports without a protocol are refused, not written wide",
               FIRC_ERR_INVAL, firc_ipset_to_link_build_subnet_rules(ipt4, "FIRC_g1", mark, widened, 1, NULL, 0));
    firc_ipt_free(ipt4);
    PASS();
}

/* Catches: a rewrite keeping a removed prefix, or duplicating the PREROUTING jump. */
TEST a_rewrite_drops_a_removed_prefix_and_keeps_one_jump(void)
{
    firc_fake_ipt_t *f = firc_fake_ipt_new(FIRC_IPT_PROTO_IPV4);
    firc_ipt_t *ipt = firc_ipt_new(firc_fake_ipt_as_xt(f), "FIRC_");
    firc_netfilter_register_base_chains(ipt, NULL);
    uint32_t mark = 0;
    ASSERT(firc_mark_for_field(1, &mark));
    const firc_ipv4_subnet_t two[] = {{.addr = {10, 1, 0, 0}, .cidr = 16, .proto = IPPROTO_TCP},
                                      {.addr = {10, 2, 0, 0}, .cidr = 16, .proto = IPPROTO_TCP}};

    ASSERT_EQ(FIRC_OK, firc_ipset_to_link_build_rules(ipt, "FIRC_g1", "nwg0", mark, 1, NULL, NULL));
    ASSERT_EQ(FIRC_OK, firc_ipset_to_link_build_subnet_rules(ipt, "FIRC_g1", mark, two, 2, NULL, 0));
    ASSERT_EQ(FIRC_OK, firc_ipt_commit(ipt));
    ASSERT(any_arg_equals(f, "mangle", "FIRC_g1", "10.2.0.0/16"));

    ASSERT_EQ(FIRC_OK, firc_netfilter_register_base_chains(ipt, NULL));
    ASSERT_EQ(FIRC_OK, firc_ipset_to_link_build_rules(ipt, "FIRC_g1", "nwg0", mark, 1, NULL, NULL));
    ASSERT_EQ(FIRC_OK, firc_ipset_to_link_build_subnet_rules(ipt, "FIRC_g1", mark, two, 1, NULL, 0));
    ASSERT_EQ(FIRC_OK, firc_ipt_commit(ipt));
    ASSERT(any_arg_equals(f, "mangle", "FIRC_g1", "10.1.0.0/16"));
    ASSERT_FALSEm("the removed prefix is gone", any_arg_equals(f, "mangle", "FIRC_g1", "10.2.0.0/16"));

    firc_ipt_rule_t *const *rules = NULL;
    size_t n = 0, jumps = 0;
    ASSERT(firc_fake_ipt_get_rules(f, "mangle", "FIRC_GROUPS", &rules, &n));
    for (size_t i = 0; i < n; i++) {
        jumps += rules[i]->n_parts == 2 && strcmp(rules[i]->parts[1], "FIRC_g1") == 0;
    }
    ASSERT_EQ_FMTm("one jump, however many writes", (size_t)1, jumps, "%zu");

    firc_ipt_free(ipt);
    PASS();
}

TEST prefixes_set_on_the_object_reach_both_engines(void)
{
    firc_fake_ipt_t *f4 = firc_fake_ipt_new(FIRC_IPT_PROTO_IPV4);
    firc_ipt_t *ipt4 = firc_ipt_new(firc_fake_ipt_as_xt(f4), "FIRC_");
    firc_netfilter_register_base_chains(ipt4, NULL);
    firc_fake_ipt_t *f6 = firc_fake_ipt_new(FIRC_IPT_PROTO_IPV6);
    firc_ipt_t *ipt6 = firc_ipt_new(firc_fake_ipt_as_xt(f6), "FIRC_");
    firc_netfilter_register_base_chains(NULL, ipt6);

    firc_fake_xt_set(firc_fake_ipt_xt(f4), "FIRC_g1S4", 1);
    firc_fake_xt_set(firc_fake_ipt_xt(f6), "FIRC_g1S6", 2);
    firc_ipset_to_link_t *l = firc_ipset_to_link_new("FIRC_g1", "nwg0", ipt4, ipt6, NULL, 100,
                                                     NULL, "g1", NULL, NULL);
    ASSERT(l != NULL);
    const firc_ipv4_subnet_t v4[] = {{.addr = {10, 1, 0, 0}, .cidr = 16}};
    const firc_ipv6_subnet_t v6[] = {{.addr = {0x20, 0x01, 0x0d, 0xb8}, .cidr = 32}};
    ASSERT_EQ(FIRC_OK, link_set_subnets(l, v4, 1, v6, 1, NULL));
    ASSERT_EQ(FIRC_OK, firc_ipset_to_link_stage_for_test(l));
    ASSERT_EQ(FIRC_OK, firc_ipt_commit(ipt4));
    ASSERT_EQ(FIRC_OK, firc_ipt_commit(ipt6));

    ASSERT(any_arg_equals(f4, "mangle", "FIRC_g1", "FIRC_g1S4"));
    ASSERT(any_arg_equals(f6, "mangle", "FIRC_g1", "FIRC_g1S6"));
    ASSERT_FALSE(any_arg_equals(f4, "mangle", "FIRC_g1", "FIRC_g1S6"));
    ASSERT_FALSE(any_arg_equals(f6, "mangle", "FIRC_g1", "FIRC_g1S4"));

    ASSERT_EQ(FIRC_OK, link_set_subnets(l, NULL, 0, NULL, 0, NULL));
    ASSERT_EQ(FIRC_OK, firc_netfilter_register_base_chains(ipt4, ipt6));
    ASSERT_EQ(FIRC_OK, firc_ipset_to_link_stage_for_test(l));
    ASSERT_EQ(FIRC_OK, firc_ipt_commit(ipt4));
    ASSERT_FALSE(any_arg_equals(f4, "mangle", "FIRC_g1", "FIRC_g1S4"));

    firc_ipset_to_link_free(l);
    firc_ipt_free(ipt4);
    firc_ipt_free(ipt6);
    PASS();
}

static const firc_fakeip_snapshot_t *give_snapshot(void *ud) {
    return ud;
}

TEST a_subnet_rule_leaves_other_groups_fake_addresses_alone(void) {
    firc_fakeip_t *pool = pool_with_two_v4_chunks();
    firc_fakeip_snapshot_t *snap = firc_fakeip_snapshot_take(pool);
    firc_fake_ipt_t *f = firc_fake_ipt_new(FIRC_IPT_PROTO_IPV4);
    firc_ipt_t *ipt = firc_ipt_new(firc_fake_ipt_as_xt(f), "FIRC_");
    firc_fake_xt_set(firc_fake_ipt_xt(f), "FIRC_g1S4", 1);
    firc_ipset_to_link_t *l =
        firc_ipset_to_link_new("FIRC_g1", "nwg0", ipt, NULL, NULL, 100, NULL, "g1", give_snapshot, snap);
    ASSERT(l != NULL);
    const firc_ipv4_subnet_t all[] = {{.cidr = 0, .proto = IPPROTO_UDP}};
    for (size_t n = 0; n < 2; n++) {
        ASSERT_EQ(FIRC_OK, link_set_subnets(l, all, n, NULL, 0, NULL));
        ASSERT_EQ(FIRC_OK, firc_netfilter_register_base_chains(ipt, NULL));
        ASSERT_EQ(FIRC_OK, firc_ipset_to_link_stage_for_test(l));
        ASSERT_EQ(FIRC_OK, firc_ipt_commit(ipt));
        firc_ipt_rule_t *const *v = NULL;
        size_t len = 0, chunk = SIZE_MAX, leave = SIZE_MAX, subnet = SIZE_MAX;
        ASSERT(firc_fake_ipt_get_rules(f, "mangle", "FIRC_g1", &v, &len));
        for (size_t i = 0; i < len; i++) {
            char *text = firc_ipt_rule_string(v[i]);
            if (strstr(text, "-d 198.18.0.64/26 -j CONNMARK") != NULL) { chunk = i; }
            if (strcmp(text, "-d 198.18.0.0/22 -j RETURN") == 0) { leave = i; }
            if (subnet == SIZE_MAX && strstr(text, "-p udp") != NULL) { subnet = i; }
            free(text);
        }
        ASSERT(chunk != SIZE_MAX);
        ASSERT_EQ(n == 1, leave != SIZE_MAX);
        ASSERT(n == 0 || (chunk < leave && leave < subnet && subnet != SIZE_MAX));
    }
    firc_ipset_to_link_free(l);
    firc_fakeip_snapshot_free(snap);
    firc_fakeip_free(pool);
    firc_ipt_free(ipt);
    PASS();
}

/* Catches: chunk rules built from the running pass's snapshot instead of the current one. */
TEST the_chunk_rules_come_from_the_snapshot_the_object_is_given(void)
{
    firc_fakeip_t *pool = pool_with_two_v4_chunks();
    firc_fakeip_snapshot_t *snap = firc_fakeip_snapshot_take(pool);
    firc_fake_ipt_t *f4 = firc_fake_ipt_new(FIRC_IPT_PROTO_IPV4);
    firc_ipt_t *ipt4 = firc_ipt_new(firc_fake_ipt_as_xt(f4), "FIRC_");
    firc_netfilter_register_base_chains(ipt4, NULL);

    firc_ipset_to_link_t *l = firc_ipset_to_link_new("FIRC_g1", "nwg0", ipt4, NULL, NULL, 100,
                                                     NULL, "g1", give_snapshot, snap);
    ASSERT(l != NULL);
    ASSERT_EQ(FIRC_OK, firc_ipset_to_link_stage_for_test(l));
    ASSERT_EQ(FIRC_OK, firc_ipt_commit(ipt4));
    ASSERT(any_arg_equals(f4, "mangle", "FIRC_g1", "198.18.0.0/26"));
    ASSERT(any_arg_equals(f4, "mangle", "FIRC_g1", "198.18.0.64/26"));

    firc_ipset_to_link_free(l);
    firc_ipt_free(ipt4);
    firc_fakeip_snapshot_free(snap);
    firc_fakeip_free(pool);
    PASS();
}

/* Catches: chunk rules emitted for a group that holds no chunks. */
TEST a_group_with_no_chunks_emits_no_chunk_rules(void)
{
    firc_fakeip_t *pool = pool_with_two_v4_chunks();
    ASSERT(pool != NULL);
    firc_fakeip_snapshot_t *snap = firc_fakeip_snapshot_take(pool);
    ASSERT(snap != NULL);

    firc_fake_ipt_t *f = firc_fake_ipt_new(FIRC_IPT_PROTO_IPV4);
    firc_ipt_t *ipt = firc_ipt_new(firc_fake_ipt_as_xt(f), "FIRC_");
    firc_netfilter_register_base_chains(ipt, NULL);

    uint32_t mark = 0;
    ASSERT(firc_mark_for_field(2, &mark));
    ASSERT_EQ(FIRC_OK, firc_ipset_to_link_build_rules(ipt, "FIRC_g2", "nwg1", mark, 2,
                                                      snap, "g2"));
    ASSERT_EQ(FIRC_OK, firc_ipt_commit(ipt));

    ASSERT_FALSEm("another group's chunk must never appear here",
                  any_arg_equals(f, "mangle", "FIRC_g2", "198.18.0.0/26"));
    ASSERT_FALSE(any_arg_equals(f, "mangle", "FIRC_g2", "198.18.0.64/26"));

    firc_ipt_free(ipt);
    firc_fakeip_snapshot_free(snap);
    firc_fakeip_free(pool);
    PASS();
}

/* Whether the chain's rules are, in order, the given lines (each rule's words joined by spaces). */
static bool rules_are(firc_fake_ipt_t *f, const char *table, const char *chain, const char *const *want,
                      size_t n_want)
{
    firc_ipt_rule_t *const *rules = NULL;
    size_t n = 0;
    if (!firc_fake_ipt_get_rules(f, table, chain, &rules, &n) || n != n_want) { return false; }
    for (size_t i = 0; i < n; i++) {
        char *text = firc_ipt_rule_string(rules[i]);
        bool same = text != NULL && strcmp(text, want[i]) == 0;
        free(text);
        if (!same) { return false; }
    }
    return true;
}

static size_t rule_count(firc_fake_ipt_t *f, const char *table, const char *chain)
{
    firc_ipt_rule_t *const *rules = NULL;
    size_t n = 0;
    return firc_fake_ipt_get_rules(f, table, chain, &rules, &n) ? n : 0;
}

static firc_nf_source_t v4_src(uint8_t a, uint8_t b, uint8_t c, uint8_t d, uint8_t prefix)
{
    firc_nf_source_t s;
    memset(&s, 0, sizeof(s));
    s.kind = FIRC_NF_SRC_ADDR;
    s.family = 4;
    s.prefix = prefix;
    s.addr[0] = a;
    s.addr[1] = b;
    s.addr[2] = c;
    s.addr[3] = d;
    return s;
}

static firc_nf_source_t fd00_30(void)
{
    firc_nf_source_t s;
    memset(&s, 0, sizeof(s));
    s.kind = FIRC_NF_SRC_ADDR;
    s.family = 6;
    s.prefix = 128;
    s.addr[0] = 0xfd;
    s.addr[15] = 0x30;
    return s;
}

static firc_nf_source_t mac_src(void)
{
    firc_nf_source_t s;
    memset(&s, 0, sizeof(s));
    s.kind = FIRC_NF_SRC_MAC;
    const uint8_t mac[6] = {0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff};
    memcpy(s.mac, mac, 6);
    return s;
}

static firc_nf_source_t mark_src(uint32_t mark)
{
    firc_nf_source_t s;
    memset(&s, 0, sizeof(s));
    s.kind = FIRC_NF_SRC_MARK;
    s.mark = mark;
    return s;
}

typedef struct {
    firc_fakeip_t *pool;
    firc_fakeip_snapshot_t *snap;
    firc_fake_ipt_t *f;
    firc_ipt_t *ipt;
} built_t;

static firc_ipt_t *sealing_engine(firc_fake_ipt_t *f)
{
    firc_fake_xt_add_raw(firc_fake_ipt_xt(f));
    firc_xt_t *xt = firc_fake_ipt_as_xt(f);
    firc_xt_probe_seal(xt);
    return firc_ipt_new(xt, "FIRC_");
}

static bool build_g1_list(built_t *b, firc_ipt_proto_t proto, const char *const *ifaces, size_t n_ifaces,
                          const firc_nf_devices_t *dev, const firc_ipv4_subnet_t *v4, size_t n4,
                          const firc_ipv6_subnet_t *v6, size_t n6, const firc_nf_wans_t *wans,
                          const firc_nf_nets_t *nets)
{
    memset(b, 0, sizeof(*b));
    b->pool = pool_with_two_v4_chunks();
    if (b->pool == NULL) { return false; }
    b->snap = firc_fakeip_snapshot_take(b->pool);
    b->f = firc_fake_ipt_new(proto);
    b->ipt = sealing_engine(b->f);
    if (b->snap == NULL || b->ipt == NULL) { return false; }
    firc_fake_xt_set(firc_fake_ipt_xt(b->f), proto == FIRC_IPT_PROTO_IPV6 ? "FIRC_g1S6" : "FIRC_g1S4", 1);
    if (proto == FIRC_IPT_PROTO_IPV6) {
        firc_netfilter_register_base_chains(NULL, b->ipt);
    } else {
        firc_netfilter_register_base_chains(b->ipt, NULL);
    }
    uint32_t mark = 0;
    if (!firc_mark_for_field(5, &mark)) { return false; }
    return firc_seal_build_rules(b->ipt) == FIRC_OK &&
           firc_ipset_to_link_build_rules_list(b->ipt, "FIRC_g1", ifaces, n_ifaces, mark, 5, b->snap, "g1", dev) == FIRC_OK &&
           firc_ipset_to_link_build_subnet_rules_dev(b->ipt, "FIRC_g1", mark, v4, n4, v6, n6, dev, wans, nets) ==
               FIRC_OK &&
           firc_ipset_to_link_build_guard(b->ipt, "FIRC_g1", b->snap, "g1", v4, n4, v6, n6, nets, 0, 0) == FIRC_OK &&
           firc_ipset_to_link_build_guard(b->ipt, "FIRC_g2", b->snap, "none", NULL, 0, NULL, 0, nets, 0, 0) == FIRC_OK &&
           firc_ipt_commit(b->ipt) == FIRC_OK;
}

static bool build_g1_subnets(built_t *b, firc_ipt_proto_t proto, const firc_nf_devices_t *dev,
                             const firc_ipv4_subnet_t *v4, size_t n4, const firc_ipv6_subnet_t *v6, size_t n6)
{
    static const char *const nwg0[] = {"nwg0"};
    return build_g1_list(b, proto, nwg0, 1, dev, v4, n4, v6, n6, NULL, NULL);
}

static bool build_g1(built_t *b, firc_ipt_proto_t proto, const firc_nf_devices_t *dev)
{
    return build_g1_subnets(b, proto, dev, NULL, 0, NULL, 0);
}

static void built_free(built_t *b)
{
    firc_ipt_free(b->ipt);
    firc_fakeip_snapshot_free(b->snap);
    firc_fakeip_free(b->pool);
}

#define F5 "0x40050000/0x40ff0000"
#define F5_CONNMARK "-m mark --mark " F5 " -j CONNMARK --save-mark --nfmask 0x40ff0000 --ctmask 0x40ff0000"

static firc_ipt_t *set_engine(firc_ipt_proto_t proto, firc_fake_ipt_t **f, const char *set) {
    *f = firc_fake_ipt_new(proto);
    firc_ipt_t *ipt = firc_ipt_new(firc_fake_ipt_as_xt(*f), "firc");
    if (set != NULL) { firc_fake_xt_set(firc_fake_ipt_xt(*f), set, 3); }
    firc_ipt_register_chain_override(ipt, "mangle", "fircA");
    firc_ipt_register_chain_override(ipt, "mangle", "fircAD");
    return ipt;
}

#define G1_LOCAL "-m addrtype --dst-type LOCAL -j RETURN"
#define A_GUARD "-m conntrack --ctdir ORIGINAL -m mark ! --mark 0x40000000/0x40000000"
#define A_MARK "-j MARK --set-xmark 0x40010000/0x40ff0000"
#define A_SAVE "-m conntrack --ctdir ORIGINAL -j CONNMARK --save-mark --nfmask 0x40ff0000 --ctmask 0x40ff0000"
#define A_SET_SAVE(set) \
    "-m conntrack --ctdir ORIGINAL -m set --match-set " set " dst -j CONNMARK --save-mark --nfmask 0x40ff0000 --ctmask 0x40ff0000"

TEST bare_prefixes_become_one_set_rule_pair_per_family(void) {
    uint32_t mark = 0;
    ASSERT(firc_mark_for_field(1, &mark));
    const firc_ipv4_subnet_t v4[] = {{.addr = {10, 1, 0, 0}, .cidr = 16}, {.addr = {192, 0, 2, 0}, .cidr = 24}};
    const firc_ipv6_subnet_t v6[] = {{.addr = {0x20, 0x01, 0x0d, 0xb8}, .cidr = 32}};
    firc_fake_ipt_t *f4, *f6;
    firc_ipt_t *ipt4 = set_engine(FIRC_IPT_PROTO_IPV4, &f4, "fircAS4");
    firc_ipt_t *ipt6 = set_engine(FIRC_IPT_PROTO_IPV6, &f6, "fircAS6");
    ASSERT_EQ(FIRC_OK, firc_ipset_to_link_build_subnet_rules(ipt4, "fircA", mark, v4, 2, v6, 1));
    ASSERT_EQ(FIRC_OK, firc_ipset_to_link_build_subnet_rules(ipt6, "fircA", mark, v4, 2, v6, 1));
    ASSERT_EQ(FIRC_OK, firc_ipt_commit(ipt4));
    ASSERT_EQ(FIRC_OK, firc_ipt_commit(ipt6));
    static const char *const want4[] = {
        G1_LOCAL,
        A_GUARD " -m set --match-set fircAS4 dst " A_MARK,
        A_SET_SAVE("fircAS4"),
    };
    static const char *const want6[] = {
        G1_LOCAL,
        A_GUARD " -m set --match-set fircAS6 dst " A_MARK,
        A_SET_SAVE("fircAS6"),
    };
    ASSERT(rules_are(f4, "mangle", "fircA", want4, 3));
    ASSERT(rules_are(f6, "mangle", "fircA", want6, 3));
    firc_ipt_free(ipt4);
    firc_ipt_free(ipt6);
    PASS();
}

TEST a_selector_group_s_bare_prefixes_are_one_jump(void) {
    uint32_t mark = 0;
    ASSERT(firc_mark_for_field(1, &mark));
    firc_nf_source_t allow[] = {mac_src()};
    firc_nf_devices_t dev = {.active = true, .allow = allow, .n_allow = 1};
    const firc_ipv4_subnet_t v4[] = {{.addr = {10, 1, 0, 0}, .cidr = 16}, {.addr = {192, 0, 2, 0}, .cidr = 24}};
    const firc_ipv6_subnet_t v6[] = {{.addr = {0x20, 0x01, 0x0d, 0xb8}, .cidr = 32}};
    firc_fake_ipt_t *f4, *f6;
    firc_ipt_t *ipt4 = set_engine(FIRC_IPT_PROTO_IPV4, &f4, "fircAS4");
    firc_ipt_t *ipt6 = set_engine(FIRC_IPT_PROTO_IPV6, &f6, "fircAS6");
    ASSERT_EQ(FIRC_OK, firc_ipset_to_link_build_subnet_rules_dev(ipt4, "fircA", mark, v4, 2, v6, 1, &dev, NULL, NULL));
    ASSERT_EQ(FIRC_OK, firc_ipset_to_link_build_subnet_rules_dev(ipt6, "fircA", mark, v4, 2, v6, 1, &dev, NULL, NULL));
    ASSERT_EQ(FIRC_OK, firc_ipt_commit(ipt4));
    ASSERT_EQ(FIRC_OK, firc_ipt_commit(ipt6));
    static const char *const want4[] = {G1_LOCAL, A_GUARD " -m set --match-set fircAS4 dst -j fircAD"};
    static const char *const want6[] = {G1_LOCAL, A_GUARD " -m set --match-set fircAS6 dst -j fircAD"};
    ASSERT(rules_are(f4, "mangle", "fircA", want4, 2));
    ASSERT(rules_are(f6, "mangle", "fircA", want6, 2));
    firc_ipt_free(ipt4);
    firc_ipt_free(ipt6);
    PASS();
}

TEST a_protocol_rule_and_a_slash_zero_stay_rules(void) {
    uint32_t mark = 0;
    ASSERT(firc_mark_for_field(1, &mark));
    const firc_ipv4_subnet_t v4[] = {
        {.addr = {10, 9, 0, 0}, .cidr = 16, .proto = IPPROTO_TCP, .ports = "443"},
        {.addr = {0, 0, 0, 0}, .cidr = 0},
        {.addr = {10, 1, 0, 0}, .cidr = 16},
    };
    firc_fake_ipt_t *f4;
    firc_ipt_t *ipt4 = set_engine(FIRC_IPT_PROTO_IPV4, &f4, "fircAS4");
    ASSERT_EQ(FIRC_OK, firc_ipset_to_link_build_subnet_rules(ipt4, "fircA", mark, v4, 3, NULL, 0));
    ASSERT_EQ(FIRC_OK, firc_ipt_commit(ipt4));
    static const char *const want[] = {
        G1_LOCAL,
        A_GUARD " -m set --match-set fircAS4 dst " A_MARK,
        A_SET_SAVE("fircAS4"),
        "-d 10.9.0.0/16 -p tcp " A_GUARD " -m tcp --dport 443 " A_MARK,
        "-d 10.9.0.0/16 -p tcp -m conntrack --ctdir ORIGINAL -m tcp --dport 443 -j CONNMARK --save-mark --nfmask "
        "0x40ff0000 --ctmask 0x40ff0000",
        A_GUARD " " A_MARK,
        A_SAVE,
    };
    ASSERT(rules_are(f4, "mangle", "fircA", want, 7));
    firc_ipt_free(ipt4);
    PASS();
}

TEST a_group_with_no_bare_prefix_names_no_set(void) {
    uint32_t mark = 0;
    ASSERT(firc_mark_for_field(1, &mark));
    const firc_ipv4_subnet_t v4[] = {
        {.addr = {10, 9, 0, 0}, .cidr = 16, .proto = IPPROTO_TCP, .ports = "443"},
        {.addr = {0, 0, 0, 0}, .cidr = 0},
    };
    const firc_ipv4_subnet_t bare4[] = {{.addr = {10, 1, 0, 0}, .cidr = 16}};
    firc_fake_ipt_t *f4, *f6;
    firc_ipt_t *ipt4 = set_engine(FIRC_IPT_PROTO_IPV4, &f4, NULL);
    firc_ipt_t *ipt6 = set_engine(FIRC_IPT_PROTO_IPV6, &f6, NULL);
    ASSERT_EQ(FIRC_OK, firc_ipset_to_link_build_subnet_rules(ipt4, "fircA", mark, v4, 2, NULL, 0));
    ASSERT_EQ(FIRC_OK, firc_ipset_to_link_build_subnet_rules(ipt6, "fircA", mark, bare4, 1, NULL, 0));
    ASSERT_EQ(FIRC_OK, firc_ipt_commit(ipt4));
    ASSERT_EQ(FIRC_OK, firc_ipt_commit(ipt6));
    ASSERT_EQ_FMT((size_t)5, rule_count(f4, "mangle", "fircA"), "%zu");
    ASSERT_FALSE(any_arg_equals(f4, "mangle", "fircA", "set"));
    ASSERT_EQ_FMT((size_t)0, rule_count(f6, "mangle", "fircA"), "%zu");
    firc_ipt_free(ipt4);
    firc_ipt_free(ipt6);
    PASS();
}

/* Catches: an inactive selector still writing the devices jump or chain. */
TEST a_group_without_a_selector_marks_its_chunks_as_before(void)
{
    firc_nf_devices_t none = {0};
    built_t b;
    ASSERT(build_g1(&b, FIRC_IPT_PROTO_IPV4, &none));
    static const char *mk[] = {"-d", "198.18.0.0/26", "-j", "MARK", "--set-xmark", "0x40050000/0x40ff0000"};
    ASSERT(has_rule(b.f, "mangle", "FIRC_g1", mk, 6));
    static const char *cm[] = {"-d", "198.18.0.64/26", "-j", "CONNMARK", "--save-mark", "--nfmask", "0x40ff0000", "--ctmask", "0x40ff0000"};
    ASSERT(has_rule(b.f, "mangle", "FIRC_g1", cm, 9));
    ASSERT_FALSE(firc_fake_ipt_chain_exists(b.f, "mangle", "FIRC_g1D"));
    built_free(&b);
    PASS();
}

/* Catches: a selector group's chunk still marking, a chunk not jumped, or a MAC written in lower case. */
TEST a_selector_group_jumps_from_each_chunk_to_its_devices_chain(void)
{
    firc_nf_source_t allow[] = {mac_src()};
    firc_nf_devices_t dev = {.active = true, .allow = allow, .n_allow = 1};
    built_t b;
    ASSERT(build_g1(&b, FIRC_IPT_PROTO_IPV4, &dev));
    static const char *j0[] = {"-d", "198.18.0.0/26", "-j", "FIRC_g1D"};
    static const char *j1[] = {"-d", "198.18.0.64/26", "-j", "FIRC_g1D"};
    ASSERT(has_rule(b.f, "mangle", "FIRC_g1", j0, 4));
    ASSERT(has_rule(b.f, "mangle", "FIRC_g1", j1, 4));
    ASSERT_EQ_FMTm("the ctdir return and two jumps, nothing else", (size_t)3, rule_count(b.f, "mangle", "FIRC_g1"), "%zu");
    ASSERT_FALSE(any_arg_equals(b.f, "mangle", "FIRC_g1", "--set-xmark"));
    static const char *const want[] = {
        "-m mac --mac-source AA:BB:CC:DD:EE:FF -j MARK --set-xmark " F5,
        F5_CONNMARK,
    };
    ASSERT(rules_are(b.f, "mangle", "FIRC_g1D", want, 2));
    built_free(&b);
    PASS();
}

TEST a_selector_group_s_subnet_rule_jumps_to_its_devices_chain(void)
{
    firc_nf_source_t allow[] = {mac_src()};
    firc_nf_devices_t dev = {.active = true, .allow = allow, .n_allow = 1};
    const firc_ipv4_subnet_t v4[] = {
        {.addr = {10, 1, 0, 0}, .cidr = 16},
        {.addr = {10, 2, 0, 0}, .cidr = 16, .proto = IPPROTO_TCP, .ports = "443,1000:2000"},
        {.addr = {0, 0, 0, 0}, .cidr = 0, .proto = IPPROTO_UDP, .ports = "51820"},
    };
    const firc_ipv6_subnet_t v6[] = {{.addr = {0x20, 0x01, 0x0d, 0xb8}, .cidr = 32}};
    built_t b4, b6;
    ASSERT(build_g1_subnets(&b4, FIRC_IPT_PROTO_IPV4, &dev, v4, 3, v6, 1));
    ASSERT(build_g1_subnets(&b6, FIRC_IPT_PROTO_IPV6, &dev, v4, 3, v6, 1));

    static const char *j1[] = {"-m", "conntrack", "--ctdir", "ORIGINAL", "-m", "mark", "!", "--mark",
                               "0x40000000/0x40000000", "-m", "set", "--match-set", "FIRC_g1S4", "dst", "-j", "FIRC_g1D"};
    static const char *j2[] = {"-d", "10.2.0.0/16", "-p", "tcp", "-m", "conntrack", "--ctdir", "ORIGINAL",
                               "-m", "mark", "!", "--mark", "0x40000000/0x40000000", "-m", "multiport",
                               "--dports", "443,1000:2000", "-j", "FIRC_g1D"};
    static const char *j0[] = {"-p", "udp", "-m", "conntrack", "--ctdir", "ORIGINAL", "-m", "mark", "!",
                               "--mark", "0x40000000/0x40000000", "-m", "udp", "--dport", "51820", "-j",
                               "FIRC_g1D"};
    static const char *j6[] = {"-m", "conntrack", "--ctdir", "ORIGINAL", "-m", "mark", "!", "--mark",
                               "0x40000000/0x40000000", "-m", "set", "--match-set", "FIRC_g1S6", "dst", "-j", "FIRC_g1D"};
    ASSERT(has_rule(b4.f, "mangle", "FIRC_g1", j1, 16));
    ASSERT(has_rule(b4.f, "mangle", "FIRC_g1", j2, 19));
    ASSERT(has_rule(b4.f, "mangle", "FIRC_g1", j0, 17));
    ASSERT_EQ_FMTm("the ctdir return, two chunk jumps, the local return, three subnet jumps", (size_t)7,
                   rule_count(b4.f, "mangle", "FIRC_g1"), "%zu");
    ASSERT_FALSE(any_arg_equals(b4.f, "mangle", "FIRC_g1", "--set-xmark"));
    ASSERT_FALSE(any_arg_equals(b4.f, "mangle", "FIRC_g1", "CONNMARK"));
    ASSERT_FALSE(any_arg_equals(b4.f, "mangle", "FIRC_g1", "0.0.0.0/0"));
    static const char *const want[] = {
        "-m mac --mac-source AA:BB:CC:DD:EE:FF -j MARK --set-xmark " F5,
        F5_CONNMARK,
    };
    ASSERT(rules_are(b4.f, "mangle", "FIRC_g1D", want, 2));

    ASSERT(has_rule(b6.f, "mangle", "FIRC_g1", j6, 16));
    ASSERT_EQ_FMT((size_t)4, rule_count(b6.f, "mangle", "FIRC_g1"), "%zu");
    ASSERT_FALSE(any_arg_equals(b6.f, "mangle", "FIRC_g1", "10.1.0.0/16"));
    ASSERT_FALSE(any_arg_equals(b6.f, "mangle", "FIRC_g1", "--set-xmark"));
    ASSERT(rules_are(b6.f, "mangle", "FIRC_g1D", want, 2));
    built_free(&b4);
    built_free(&b6);
    PASS();
}

/* Catches: an inactive or absent selector writing the subnet jump to a devices chain that does not exist. */
TEST a_group_without_a_selector_keeps_its_subnet_mark_and_connmark(void)
{
    const firc_ipv4_subnet_t v4[] = {{.addr = {10, 1, 0, 0}, .cidr = 16}};
    static const char *m1[] = {"-m", "conntrack", "--ctdir", "ORIGINAL", "-m", "mark", "!", "--mark",
                               "0x40000000/0x40000000", "-m", "set", "--match-set", "FIRC_g1S4", "dst", "-j", "MARK",
                               "--set-xmark", "0x40050000/0x40ff0000"};
    static const char *c1[] = {"-m", "conntrack", "--ctdir", "ORIGINAL", "-m", "set", "--match-set", "FIRC_g1S4",
                               "dst", "-j", "CONNMARK", "--save-mark", "--nfmask", "0x40ff0000", "--ctmask",
                               "0x40ff0000"};
    firc_nf_devices_t none = {0};
    const firc_nf_devices_t *cases[] = {&none, NULL};
    for (size_t i = 0; i < 2; i++) {
        built_t b;
        ASSERT(build_g1_subnets(&b, FIRC_IPT_PROTO_IPV4, cases[i], v4, 1, NULL, 0));
        ASSERT(has_rule(b.f, "mangle", "FIRC_g1", m1, 18));
        ASSERT(has_rule(b.f, "mangle", "FIRC_g1", c1, 16));
        ASSERT_FALSE(any_arg_equals(b.f, "mangle", "FIRC_g1", "FIRC_g1D"));
        ASSERT_FALSE(firc_fake_ipt_chain_exists(b.f, "mangle", "FIRC_g1D"));
        built_free(&b);
    }
    PASS();
}

/* Catches: an empty allow list marking nobody, or the MARK written before the RETURN. */
TEST everyone_except_a_denied_address_is_one_return_and_one_mark(void)
{
    firc_nf_source_t deny[] = {v4_src(192, 168, 1, 30, 32)};
    firc_nf_devices_t dev = {.active = true, .allow_all = true, .deny = deny, .n_deny = 1};
    built_t b;
    ASSERT(build_g1(&b, FIRC_IPT_PROTO_IPV4, &dev));
    static const char *const want[] = {
        "-s 192.168.1.30/32 -j RETURN",
        "-j MARK --set-xmark " F5,
        F5_CONNMARK,
    };
    ASSERT(rules_are(b.f, "mangle", "FIRC_g1D", want, 3));
    built_free(&b);
    PASS();
}

/* Catches: a policy mark written unmasked, with a leading zero, under another mask, or misplaced. */
TEST a_policy_is_matched_by_its_mark_outside_firc_s_bits(void)
{
    firc_nf_source_t allow[] = {mark_src(0x0f00faabu)};
    firc_nf_source_t deny[] = {mark_src(0x0ffffaadu)};
    firc_nf_devices_t dev = {.active = true, .allow = allow, .n_allow = 1, .deny = deny, .n_deny = 1};
    built_t b;
    ASSERT(build_g1(&b, FIRC_IPT_PROTO_IPV4, &dev));
    static const char *const want[] = {
        "-m mark --mark 0xf00faad/0xbf00ffff -j RETURN",
        "-m mark --mark 0xf00faab/0xbf00ffff -j MARK --set-xmark " F5,
        F5_CONNMARK,
    };
    ASSERT(rules_are(b.f, "mangle", "FIRC_g1D", want, 3));
    built_free(&b);
    PASS();
}

/* Catches: a v4 source written to ip6tables, v6 left out, or the v6 group chain still marking. */
TEST each_family_gets_its_own_sources(void)
{
    firc_nf_source_t deny[] = {v4_src(192, 168, 1, 30, 32), fd00_30()};
    firc_nf_source_t allow[] = {mac_src()};
    firc_nf_devices_t dev = {.active = true, .deny = deny, .n_deny = 2, .allow = allow, .n_allow = 1};
    built_t b4, b6;
    ASSERT(build_g1(&b4, FIRC_IPT_PROTO_IPV4, &dev));
    ASSERT(build_g1(&b6, FIRC_IPT_PROTO_IPV6, &dev));
    static const char *const want4[] = {
        "-s 192.168.1.30/32 -j RETURN",
        "-m mac --mac-source AA:BB:CC:DD:EE:FF -j MARK --set-xmark " F5,
        F5_CONNMARK,
    };
    static const char *const want6[] = {
        "-s fd00::30/128 -j RETURN",
        "-m mac --mac-source AA:BB:CC:DD:EE:FF -j MARK --set-xmark " F5,
        F5_CONNMARK,
    };
    ASSERT(rules_are(b4.f, "mangle", "FIRC_g1D", want4, 3));
    ASSERT(rules_are(b6.f, "mangle", "FIRC_g1D", want6, 3));
    static const char *j6[] = {"-d", "fd37:9a00::/64", "-j", "FIRC_g1D"};
    ASSERT(has_rule(b6.f, "mangle", "FIRC_g1", j6, 4));
    built_free(&b4);
    built_free(&b6);
    PASS();
}

/* Catches: `-s 0.0.0.0/0` written, or a /0 reaching the other family. */
TEST a_whole_family_entry_is_written_without_a_source(void)
{
    firc_nf_source_t allow[] = {v4_src(0, 0, 0, 0, 0)};
    firc_nf_devices_t dev = {.active = true, .allow = allow, .n_allow = 1};
    built_t b4, b6;
    ASSERT(build_g1(&b4, FIRC_IPT_PROTO_IPV4, &dev));
    ASSERT(build_g1(&b6, FIRC_IPT_PROTO_IPV6, &dev));
    static const char *const want4[] = {"-j MARK --set-xmark " F5, F5_CONNMARK};
    static const char *const want6[] = {F5_CONNMARK};
    ASSERT(rules_are(b4.f, "mangle", "FIRC_g1D", want4, 2));
    ASSERT(rules_are(b6.f, "mangle", "FIRC_g1D", want6, 1));
    built_free(&b4);
    built_free(&b6);
    PASS();
}

/* Catches: an allow list that renders nothing read as allow everyone. */
TEST an_allow_list_that_renders_nothing_marks_nobody(void)
{
    firc_nf_devices_t dev = {.active = true, .allow_all = false};
    built_t b;
    ASSERT(build_g1(&b, FIRC_IPT_PROTO_IPV4, &dev));
    static const char *const want[] = {F5_CONNMARK};
    ASSERT(rules_are(b.f, "mangle", "FIRC_g1D", want, 1));
    ASSERT_FALSE(any_arg_equals(b.f, "mangle", "FIRC_g1", "--set-xmark"));
    built_free(&b);
    PASS();
}

/* Catches: unchanged devices read as changed, new ones as unchanged, or the build ignoring its copy. */
TEST devices_set_on_the_object_reach_the_pass(void)
{
    firc_fake_ipt_t *f4 = firc_fake_ipt_new(FIRC_IPT_PROTO_IPV4);
    firc_ipt_t *ipt4 = firc_ipt_new(firc_fake_ipt_as_xt(f4), "FIRC_");
    firc_netfilter_register_base_chains(ipt4, NULL);
    firc_ipset_to_link_t *l = firc_ipset_to_link_new("FIRC_g1", "nwg0", ipt4, NULL, NULL, 100, NULL, "g1", NULL, NULL);
    ASSERT(l != NULL);
    firc_nf_source_t allow[] = {mac_src()};
    firc_nf_devices_t dev = {.active = true, .allow = allow, .n_allow = 1};
    bool changed = false;
    ASSERT_EQ(FIRC_OK, firc_ipset_to_link_set_devices(l, &dev, &changed));
    ASSERTm("new devices are a change", changed);
    ASSERT_EQ(FIRC_OK, firc_ipset_to_link_set_devices(l, &dev, &changed));
    ASSERT_FALSEm("the same ones are not", changed);
    ASSERT_EQ(FIRC_OK, firc_ipset_to_link_stage_for_test(l));
    ASSERT_EQ(FIRC_OK, firc_ipt_commit(ipt4));
    ASSERT(any_arg_equals(f4, "mangle", "FIRC_g1D", "AA:BB:CC:DD:EE:FF"));
    firc_nf_devices_t none = {0};
    ASSERT_EQ(FIRC_OK, firc_ipset_to_link_set_devices(l, &none, &changed));
    ASSERTm("an emptied selector is a change", changed);
    firc_ipset_to_link_free(l);
    firc_ipt_free(ipt4);
    PASS();
}

/* Catches: the link's pass handing the subnet builder no selector, or a stale one, while its chunks jump. */
TEST subnets_and_devices_set_on_the_object_jump_together(void)
{
    firc_fake_ipt_t *f4 = firc_fake_ipt_new(FIRC_IPT_PROTO_IPV4);
    firc_ipt_t *ipt4 = firc_ipt_new(firc_fake_ipt_as_xt(f4), "FIRC_");
    firc_netfilter_register_base_chains(ipt4, NULL);
    firc_fake_ipt_t *f6 = firc_fake_ipt_new(FIRC_IPT_PROTO_IPV6);
    firc_ipt_t *ipt6 = firc_ipt_new(firc_fake_ipt_as_xt(f6), "FIRC_");
    firc_netfilter_register_base_chains(NULL, ipt6);
    firc_fake_xt_set(firc_fake_ipt_xt(f4), "FIRC_g1S4", 1);
    firc_fake_xt_set(firc_fake_ipt_xt(f6), "FIRC_g1S6", 2);
    firc_ipset_to_link_t *l = firc_ipset_to_link_new("FIRC_g1", "nwg0", ipt4, ipt6, NULL, 100, NULL, "g1", NULL, NULL);
    ASSERT(l != NULL);
    firc_nf_source_t allow[] = {mac_src()};
    firc_nf_devices_t dev = {.active = true, .allow = allow, .n_allow = 1};
    ASSERT_EQ(FIRC_OK, firc_ipset_to_link_set_devices(l, &dev, NULL));
    const firc_ipv4_subnet_t v4[] = {{.addr = {10, 1, 0, 0}, .cidr = 16}};
    const firc_ipv6_subnet_t v6[] = {{.addr = {0x20, 0x01, 0x0d, 0xb8}, .cidr = 32}};
    ASSERT_EQ(FIRC_OK, link_set_subnets(l, v4, 1, v6, 1, NULL));
    ASSERT_EQ(FIRC_OK, firc_ipset_to_link_stage_for_test(l));
    ASSERT_EQ(FIRC_OK, firc_ipt_commit(ipt4));
    ASSERT_EQ(FIRC_OK, firc_ipt_commit(ipt6));

    static const char *j4[] = {"-m", "conntrack", "--ctdir", "ORIGINAL", "-m", "mark", "!", "--mark",
                               "0x40000000/0x40000000", "-m", "set", "--match-set", "FIRC_g1S4", "dst", "-j", "FIRC_g1D"};
    static const char *j6[] = {"-m", "conntrack", "--ctdir", "ORIGINAL", "-m", "mark", "!", "--mark",
                               "0x40000000/0x40000000", "-m", "set", "--match-set", "FIRC_g1S6", "dst", "-j", "FIRC_g1D"};
    ASSERT(has_rule(f4, "mangle", "FIRC_g1", j4, 16));
    ASSERT(has_rule(f6, "mangle", "FIRC_g1", j6, 16));
    ASSERT(firc_fake_ipt_chain_exists(f4, "mangle", "FIRC_g1D"));
    ASSERT(firc_fake_ipt_chain_exists(f6, "mangle", "FIRC_g1D"));

    firc_nf_devices_t none = {0};
    ASSERT_EQ(FIRC_OK, firc_ipset_to_link_set_devices(l, &none, NULL));
    ASSERT_EQ(FIRC_OK, firc_netfilter_register_base_chains(ipt4, ipt6));
    ASSERT_EQ(FIRC_OK, firc_ipset_to_link_stage_for_test(l));
    ASSERT_EQ(FIRC_OK, firc_ipt_commit(ipt4));
    ASSERT_EQ(FIRC_OK, firc_ipt_commit(ipt6));
    ASSERT(any_arg_equals(f4, "mangle", "FIRC_g1", "MARK"));
    ASSERT(any_arg_equals(f6, "mangle", "FIRC_g1", "MARK"));
    ASSERT_FALSE(any_arg_equals(f4, "mangle", "FIRC_g1", "FIRC_g1D"));
    ASSERT_FALSE(any_arg_equals(f6, "mangle", "FIRC_g1", "FIRC_g1D"));

    firc_ipset_to_link_free(l);
    firc_ipt_free(ipt4);
    firc_ipt_free(ipt6);
    PASS();
}

/* Catches: sources compared by struct bytes instead of by what they render. */
TEST a_source_is_compared_by_what_it_renders(void)
{
    firc_nf_source_t a = mac_src(), b;
    memset(&b, 0xff, sizeof(b));
    b.kind = FIRC_NF_SRC_MAC;
    memcpy(b.mac, a.mac, 6);
    firc_nf_devices_t d1 = {.active = true}, d2 = {.active = true};
    ASSERT_EQ(FIRC_OK, firc_nf_devices_push(&d1, false, &a));
    ASSERT_EQ(FIRC_OK, firc_nf_devices_push(&d1, false, &b));
    ASSERT_EQ_FMTm("the same MAC is one source", (size_t)1, d1.n_allow, "%zu");
    ASSERT_EQ(FIRC_OK, firc_nf_devices_push(&d2, false, &b));
    ASSERTm("equal whatever the padding", firc_nf_devices_equal(&d1, &d2));

    firc_nf_source_t m1 = mark_src(0x0ffffaadu), m2 = mark_src(0x4f01faadu);
    ASSERT_EQ(FIRC_OK, firc_nf_devices_push(&d1, true, &m1));
    ASSERT_EQ(FIRC_OK, firc_nf_devices_push(&d1, true, &m2));
    ASSERT_EQ_FMTm("marks equal outside firc's bits are one source", (size_t)1, d1.n_deny, "%zu");

    firc_nf_source_t other = mac_src();
    other.mac[5] = 0x00;
    ASSERT_EQ(FIRC_OK, firc_nf_devices_push(&d1, false, &other));
    ASSERT_EQ_FMTm("another MAC is another source", (size_t)2, d1.n_allow, "%zu");
    ASSERT_FALSE(firc_nf_devices_equal(&d1, &d2));
    firc_nf_devices_clear(&d1);
    firc_nf_devices_clear(&d2);
    ASSERT_EQ_FMT((size_t)0, d1.n_allow, "%zu");
    PASS();
}

/* One MAC source per value of its last byte. */
static firc_nf_source_t mac_n(uint8_t last)
{
    firc_nf_source_t s = mac_src();
    s.mac[5] = last;
    return s;
}

/* A devices copy built by push: `deny` and `allow` are last MAC bytes, 0-ended. */
static firc_nf_devices_t devs(bool allow_all, const uint8_t *deny, const uint8_t *allow)
{
    firc_nf_devices_t d = {.active = true, .allow_all = allow_all};
    for (size_t i = 0; deny != NULL && deny[i] != 0; i++) {
        firc_nf_source_t x = mac_n(deny[i]);
        if (firc_nf_devices_push(&d, true, &x) != FIRC_OK) { abort(); }
    }
    for (size_t i = 0; allow != NULL && allow[i] != 0; i++) {
        firc_nf_source_t x = mac_n(allow[i]);
        if (firc_nf_devices_push(&d, false, &x) != FIRC_OK) { abort(); }
    }
    return d;
}

/* Catches: narrowing judged by count or order instead of by set, or a widening taken for one. */
TEST a_narrowing_render_is_a_gained_deny_or_a_lost_allow(void)
{
    static const uint8_t n1[] = {1, 0}, n2[] = {2, 0}, n12[] = {1, 2, 0}, n21[] = {2, 1, 0};
    firc_nf_devices_t off = {0};
    struct {
        firc_nf_devices_t was, now;
        bool narrows;
    } k[] = {
        {devs(true, n1, NULL), devs(true, n1, NULL), false},
        {devs(true, NULL, NULL), devs(true, n1, NULL), true},
        {devs(true, n12, NULL), devs(true, n1, NULL), false},
        {devs(false, NULL, n12), devs(false, NULL, n1), true},
        {devs(false, NULL, n1), devs(false, NULL, n12), false},
        {devs(true, NULL, NULL), devs(false, NULL, n1), true},
        {devs(false, NULL, n1), devs(true, NULL, NULL), false},
        {devs(true, n12, NULL), devs(true, n21, NULL), false},
        {devs(false, NULL, n1), devs(false, NULL, n2), true},
        {off, devs(true, n1, NULL), true},
        {off, devs(true, NULL, NULL), false},
        {devs(true, n1, NULL), off, false},
        {devs(false, n1, n1), devs(false, n2, n1), true},
        {off, devs(false, NULL, n1), true},
    };
    for (size_t i = 0; i < sizeof(k) / sizeof(k[0]); i++) {
        bool got = firc_nf_devices_narrows(&k[i].was, &k[i].now);
        firc_nf_devices_clear(&k[i].was);
        firc_nf_devices_clear(&k[i].now);
        if (got != k[i].narrows) {
            static char row[32];
            snprintf(row, sizeof(row), "row %zu", i + 1);
            FAILm(row);
        }
    }
    firc_nf_devices_t a = {.active = true, .allow_all = true}, b = a;
    firc_nf_source_t m1 = mark_src(0x0ffffaadu), m2 = mark_src(0x4f01faadu);
    ASSERT_EQ(FIRC_OK, firc_nf_devices_push(&a, true, &m1));
    ASSERT_EQ(FIRC_OK, firc_nf_devices_push(&b, true, &m2));
    bool masked = firc_nf_devices_narrows(&a, &b);
    firc_nf_devices_clear(&a);
    firc_nf_devices_clear(&b);
    ASSERT_FALSEm("the same mark under firc's mask", masked);
    PASS();
}

/* Catches: a chain that marked nobody read as narrowed when its deny list grows, flushing flows it never marked. */
TEST a_chain_that_marked_nobody_cannot_narrow(void)
{
    static const uint8_t n1[] = {1, 0}, n12[] = {1, 2, 0};
    struct {
        firc_nf_devices_t was, now;
        bool narrows;
    } k[] = {
        {devs(false, NULL, NULL), devs(true, n1, NULL), false},
        {devs(false, n1, NULL), devs(true, n12, NULL), false},
        {devs(false, NULL, NULL), devs(false, n1, NULL), false},
        {devs(false, n1, NULL), devs(false, n12, n1), false},
        {devs(false, NULL, n1), devs(false, n1, n1), true},
    };
    for (size_t i = 0; i < sizeof(k) / sizeof(k[0]); i++) {
        bool got = firc_nf_devices_narrows(&k[i].was, &k[i].now);
        firc_nf_devices_clear(&k[i].was);
        firc_nf_devices_clear(&k[i].now);
        if (got != k[i].narrows) {
            static char row[32];
            snprintf(row, sizeof(row), "row %zu", i + 1);
            FAILm(row);
        }
    }
    PASS();
}

typedef struct {
    const firc_ipv4_subnet_t *v4[3];
    const firc_ipv6_subnet_t *v6[2];
} subnet_set_t;

static firc_err_t set_prefixes(const subnet_set_t *set, firc_nf_prefixes_t *out)
{
    firc_ipv4_subnet_t v4[3];
    firc_ipv6_subnet_t v6[2];
    size_t n4 = 0, n6 = 0;
    for (; n4 < 3 && set->v4[n4] != NULL; n4++) { v4[n4] = *set->v4[n4]; }
    for (; n6 < 2 && set->v6[n6] != NULL; n6++) { v6[n6] = *set->v6[n6]; }
    return firc_nf_prefixes_of(v4, n4, v6, n6, out);
}

static bool set_narrows(const subnet_set_t *was, const subnet_set_t *now, bool *got)
{
    firc_nf_prefixes_t a = {0}, b = {0};
    bool ok = set_prefixes(was, &a) == FIRC_OK && set_prefixes(now, &b) == FIRC_OK;
    if (ok) { *got = firc_nf_prefixes_narrow(&a, &b); }
    firc_nf_prefixes_clear(&a);
    firc_nf_prefixes_clear(&b);
    return ok;
}

/* Catches: a removed prefix missed, a kept or wider one read as a removal, host bits or proto compared, families mixed. */
TEST a_subnet_set_narrows_only_when_a_prefix_loses_all_cover(void)
{
    static const firc_ipv4_subnet_t a16 = {.addr = {10, 1, 0, 0}, .cidr = 16};
    static const firc_ipv4_subnet_t b16 = {.addr = {10, 2, 0, 0}, .cidr = 16};
    static const firc_ipv4_subnet_t a15 = {.addr = {10, 0, 0, 0}, .cidr = 15};
    static const firc_ipv4_subnet_t a16_host = {.addr = {10, 1, 2, 3}, .cidr = 16};
    static const firc_ipv4_subnet_t a16_tcp = {.addr = {10, 1, 0, 0}, .cidr = 16, .proto = IPPROTO_TCP, .ports = "443"};
    static const firc_ipv4_subnet_t all4 = {.cidr = 0};
    static const firc_ipv4_subnet_t ten8 = {.addr = {10, 0, 0, 0}, .cidr = 8};
    static const firc_ipv6_subnet_t d32 = {.addr = {0x20, 0x01, 0x0d, 0xb8}, .cidr = 32};
    static const firc_ipv6_subnet_t d48 = {.addr = {0x20, 0x01, 0x0d, 0xb8, 0x00, 0x01}, .cidr = 48};
    static const struct {
        subnet_set_t was, now;
        bool narrows;
    } k[] = {
        {{{&a16}, {NULL}}, {{&a16}, {NULL}}, false},
        {{{&a16}, {NULL}}, {{NULL}, {NULL}}, true},
        {{{&a16}, {NULL}}, {{&a15}, {NULL}}, false},
        {{{&a15}, {NULL}}, {{&a16}, {NULL}}, true},
        {{{&a16, &b16}, {NULL}}, {{&b16, &a16}, {NULL}}, false},
        {{{&a16, &b16}, {NULL}}, {{&b16}, {NULL}}, true},
        {{{&a16}, {NULL}}, {{&a16_tcp}, {NULL}}, false},
        {{{&a16_host}, {NULL}}, {{&a16}, {NULL}}, false},
        {{{&a16}, {NULL}}, {{&a16_host}, {NULL}}, false},
        {{{&all4}, {NULL}}, {{&ten8}, {NULL}}, true},
        {{{&ten8}, {NULL}}, {{&all4}, {NULL}}, false},
        {{{NULL}, {NULL}}, {{&ten8}, {NULL}}, false},
        {{{NULL}, {&d32}}, {{NULL}, {&d32}}, false},
        {{{NULL}, {&d32}}, {{&all4}, {NULL}}, true},
        {{{NULL}, {&d48}}, {{NULL}, {&d32}}, false},
        {{{NULL}, {&d32}}, {{NULL}, {&d48}}, true},
    };
    for (size_t i = 0; i < sizeof(k) / sizeof(k[0]); i++) {
        bool got = false;
        static char row[32];
        snprintf(row, sizeof(row), "row %zu", i + 1);
        if (!set_narrows(&k[i].was, &k[i].now, &got) || got != k[i].narrows) { FAILm(row); }
    }
    PASS();
}

TEST a_link_reports_the_prefixes_it_holds(void)
{
    firc_fake_ipt_t *f4 = firc_fake_ipt_new(FIRC_IPT_PROTO_IPV4);
    firc_ipt_t *ipt4 = firc_ipt_new(firc_fake_ipt_as_xt(f4), "FIRC_");
    firc_netfilter_register_base_chains(ipt4, NULL);
    firc_ipset_to_link_t *l = firc_ipset_to_link_new("FIRC_g1", "nwg0", ipt4, NULL, NULL, 100, NULL, "g1", NULL, NULL);
    ASSERT(l != NULL);
    const firc_ipv4_subnet_t v4[] = {{.addr = {10, 1, 0, 0}, .cidr = 16}, {.addr = {10, 2, 0, 0}, .cidr = 16}};
    ASSERT_EQ(FIRC_OK, link_set_subnets(l, v4, 2, NULL, 0, NULL));
    firc_nf_prefixes_t was = {0}, now = {0}, kept = {0};
    ASSERT_EQ(FIRC_OK, firc_ipset_to_link_prefixes(l, &was));
    ASSERT_EQ_FMT((size_t)2, was.n, "%zu");
    ASSERT_EQ(FIRC_OK, link_set_subnets(l, v4 + 1, 1, NULL, 0, NULL));
    ASSERT_EQ(FIRC_OK, firc_ipset_to_link_prefixes(l, &now));
    ASSERT_EQ(FIRC_OK, firc_nf_prefixes_of(v4 + 1, 1, NULL, 0, &kept));
    bool dropped = firc_nf_prefixes_narrow(&was, &now);
    bool same = !firc_nf_prefixes_narrow(&now, &kept) && !firc_nf_prefixes_narrow(&kept, &now);
    firc_nf_prefixes_clear(&was);
    firc_nf_prefixes_clear(&now);
    firc_nf_prefixes_clear(&kept);
    firc_ipset_to_link_free(l);
    firc_ipt_free(ipt4);
    ASSERTm("10.1.0.0/16 left", dropped);
    ASSERTm("what is left is 10.2.0.0/16", same);
    PASS();
}

TEST bare_is_no_protocol_and_a_length(void)
{
    const firc_ipv4_subnet_t a = {.addr = {10, 1, 0, 0}, .cidr = 16};
    const firc_ipv4_subnet_t b = {.addr = {0, 0, 0, 0}, .cidr = 0};
    const firc_ipv4_subnet_t c = {.addr = {10, 9, 0, 0}, .cidr = 16, .proto = 6, .ports = "443"};
    const firc_ipv6_subnet_t d = {.addr = {0x20, 0x01, 0x0d, 0xb8}, .cidr = 32};
    const firc_ipv6_subnet_t e = {.cidr = 0};
    const firc_ipv6_subnet_t f = {.addr = {0x20, 0x01, 0x0d, 0xb8}, .cidr = 32, .proto = 17};
    ASSERT(firc_subnet4_is_bare(&a, NULL));
    ASSERT_FALSE(firc_subnet4_is_bare(&b, NULL));
    ASSERT_FALSE(firc_subnet4_is_bare(&c, NULL));
    ASSERT(firc_subnet6_is_bare(&d, NULL));
    ASSERT_FALSE(firc_subnet6_is_bare(&e, NULL));
    ASSERT_FALSE(firc_subnet6_is_bare(&f, NULL));
    PASS();
}

static firc_ipset_to_link_t *bare_link(const firc_ipv4_subnet_t *v4, size_t n4, const firc_ipv6_subnet_t *v6,
                                       size_t n6)
{
    firc_ipset_to_link_t *l = firc_ipset_to_link_new("FIRC_g1", "nwg0", NULL, NULL, NULL, 100, NULL, "g1", NULL, NULL);
    if (l != NULL && link_set_subnets(l, v4, n4, v6, n6, NULL) != FIRC_OK) {
        firc_ipset_to_link_free(l);
        return NULL;
    }
    return l;
}

TEST bare_lists_are_sorted_unique_and_per_family(void)
{
    const firc_ipv4_subnet_t v4[] = {
        {.addr = {10, 2, 0, 0}, .cidr = 16}, {.addr = {10, 1, 0, 0}, .cidr = 16}, {.addr = {10, 2, 0, 0}, .cidr = 16},
        {.addr = {0, 0, 0, 0}, .cidr = 0},   {.addr = {10, 9, 0, 0}, .cidr = 16, .proto = 6, .ports = "443"},
        {.addr = {10, 1, 2, 3}, .cidr = 16},
    };
    const firc_ipv6_subnet_t v6[] = {{.addr = {0x20, 0x01, 0x0d, 0xb8}, .cidr = 32}, {.cidr = 0}};
    firc_ipset_to_link_t *l = bare_link(v4, 6, v6, 2);
    ASSERT(l != NULL);
    firc_nf_prefixes_t b4 = {0}, b6 = {0};
    ASSERT_EQ(FIRC_OK, firc_ipset_to_link_bare(l, 4, &b4));
    ASSERT_EQ(FIRC_OK, firc_ipset_to_link_bare(l, 6, &b6));
    ASSERT_EQ_FMT((size_t)2, b4.n, "%zu");
    ASSERT_EQ_FMT((size_t)1, b6.n, "%zu");
    if (b4.n == 2) {
        ASSERT_EQ_FMT(4, (int)b4.v[0].family, "%d");
        ASSERT_EQ_FMT(1, (int)b4.v[0].addr[1], "%d");
        ASSERT_EQ_FMT(0, (int)b4.v[0].addr[2], "%d");
        ASSERT_EQ_FMT(0, (int)b4.v[0].addr[3], "%d");
        ASSERT_EQ_FMT(2, (int)b4.v[1].addr[1], "%d");
    }
    if (b6.n == 1) {
        ASSERT_EQ_FMT(6, (int)b6.v[0].family, "%d");
        ASSERT_EQ_FMT(32, (int)b6.v[0].cidr, "%d");
    }
    firc_nf_prefixes_t bad = {0};
    ASSERT_EQ(FIRC_ERR_INVAL, firc_ipset_to_link_bare(l, 5, &bad));
    ASSERT_EQ_FMT((size_t)0, bad.n, "%zu");
    firc_nf_prefixes_clear(&b4);
    firc_nf_prefixes_clear(&b6);
    firc_ipset_to_link_free(l);
    PASS();
}

static firc_nf_print_t print_of(const firc_ipv4_subnet_t *v4, size_t n4)
{
    firc_nf_print_t r = {0};
    firc_ipset_to_link_t *l = bare_link(v4, n4, NULL, 0);
    firc_nf_prefixes_t b = {0};
    if (l != NULL && firc_ipset_to_link_bare(l, 4, &b) == FIRC_OK) { r = firc_nf_prefixes_print(&b); }
    firc_nf_prefixes_clear(&b);
    firc_ipset_to_link_free(l);
    return r;
}

TEST a_print_is_the_same_for_the_same_set_in_any_input_order(void)
{
    const firc_ipv4_subnet_t fwd[] = {{.addr = {10, 1, 0, 0}, .cidr = 16}, {.addr = {10, 2, 0, 0}, .cidr = 16}};
    const firc_ipv4_subnet_t rev[] = {{.addr = {10, 2, 0, 0}, .cidr = 16}, {.addr = {10, 1, 0, 0}, .cidr = 16}};
    firc_nf_print_t a = print_of(fwd, 2), b = print_of(rev, 2);
    ASSERT_EQ_FMT((size_t)2, a.n, "%zu");
    ASSERT_EQ_FMT(a.n, b.n, "%zu");
    ASSERT(a.hash == b.hash);
    PASS();
}

TEST a_print_of_v6_prefixes_hashes_all_sixteen_bytes(void)
{
    const firc_ipv6_subnet_t a[] = {{.addr = {0x20, 0x01, 0x0d, 0xb8, 0, 1}, .cidr = 48}};
    const firc_ipv6_subnet_t b[] = {{.addr = {0x20, 0x01, 0x0d, 0xb8, 0, 2}, .cidr = 48}};
    firc_nf_print_t p[2] = {{0}, {0}};
    const firc_ipv6_subnet_t *in[2] = {a, b};
    for (int i = 0; i < 2; i++) {
        firc_ipset_to_link_t *l = bare_link(NULL, 0, in[i], 1);
        ASSERT(l != NULL);
        firc_nf_prefixes_t bare = {0};
        ASSERT_EQ(FIRC_OK, firc_ipset_to_link_bare(l, 6, &bare));
        p[i] = firc_nf_prefixes_print(&bare);
        firc_nf_prefixes_clear(&bare);
        firc_ipset_to_link_free(l);
    }
    ASSERT_EQ_FMT(p[0].n, p[1].n, "%zu");
    ASSERT_EQ_FMT((size_t)1, p[0].n, "%zu");
    ASSERT(p[0].hash != p[1].hash);
    PASS();
}

TEST a_print_differs_for_one_swapped_prefix_of_equal_count(void)
{
    const firc_ipv4_subnet_t one[] = {{.addr = {10, 1, 0, 0}, .cidr = 16}, {.addr = {10, 2, 0, 0}, .cidr = 16}};
    const firc_ipv4_subnet_t addr[] = {{.addr = {10, 1, 0, 0}, .cidr = 16}, {.addr = {10, 3, 0, 0}, .cidr = 16}};
    const firc_ipv4_subnet_t len[] = {{.addr = {10, 1, 0, 0}, .cidr = 16}, {.addr = {10, 2, 0, 0}, .cidr = 24}};
    firc_nf_print_t a = print_of(one, 2), b = print_of(addr, 2), c = print_of(len, 2);
    ASSERT_EQ_FMT(a.n, b.n, "%zu");
    ASSERT_EQ_FMT(a.n, c.n, "%zu");
    ASSERT(a.hash != b.hash);
    ASSERT(a.hash != c.hash);
    PASS();
}

TEST the_print_of_one_prefix_is_this_number(void)
{
    const firc_ipv4_subnet_t one[] = {{.addr = {10, 1, 0, 0}, .cidr = 16}};
    firc_nf_print_t p = print_of(one, 1);
    ASSERT_EQ_FMT((size_t)1, p.n, "%zu");
    ASSERT(p.hash == 0x67364f2d9721332aULL);
    firc_nf_prefixes_t none = {0};
    firc_nf_print_t e = firc_nf_prefixes_print(&none);
    ASSERT_EQ_FMT((size_t)0, e.n, "%zu");
    ASSERT(e.hash == 0xcbf29ce484222325ULL);
    PASS();
}

TEST set_names_are_chain_letter_family(void)
{
    char out[FIRC_SET_NAME_MAX];
    ASSERT_EQ(FIRC_OK, firc_ipset_to_link_set_name_of("fircA", 4, false, out, sizeof(out)));
    ASSERT_STR_EQ("fircAS4", out);
    ASSERT_EQ(FIRC_OK, firc_ipset_to_link_set_name_of("fircA", 6, true, out, sizeof(out)));
    ASSERT_STR_EQ("fircAT6", out);
    ASSERT_EQ(FIRC_OK, firc_ipset_to_link_set_name_of("fircA", 6, false, out, sizeof(out)));
    ASSERT_STR_EQ("fircAS6", out);
    ASSERT_EQ(FIRC_OK, firc_ipset_to_link_set_name_of("fircA", 4, true, out, sizeof(out)));
    ASSERT_STR_EQ("fircAT4", out);
    PASS();
}

TEST a_chain_too_long_for_a_set_name_is_refused(void)
{
    char out[FIRC_SET_NAME_MAX];
    char chain[31];
    memset(chain, 'c', 30);
    chain[30] = 0;
    ASSERT_EQ(FIRC_ERR_INVAL, firc_ipset_to_link_set_name_of(chain, 4, false, out, sizeof(out)));
    char wide[64];
    ASSERT_EQ(FIRC_ERR_INVAL, firc_ipset_to_link_set_name_of(chain, 4, false, wide, sizeof(wide)));
    chain[29] = 0;
    ASSERT_EQ(FIRC_OK, firc_ipset_to_link_set_name_of(chain, 4, false, out, sizeof(out)));
    ASSERT_EQ_FMT((size_t)(FIRC_SET_NAME_MAX - 1), strlen(out), "%zu");
    ASSERT_EQ(FIRC_OK, firc_ipset_to_link_set_name_of(chain, 4, false, wide, sizeof(wide)));
    ASSERT_EQ_FMT((size_t)31, strlen(wide), "%zu");
    ASSERT_EQ(FIRC_ERR_INVAL, firc_ipset_to_link_set_name_of("fircA", 5, false, out, sizeof(out)));
    PASS();
}

TEST a_link_names_its_chain(void)
{
    firc_ipset_to_link_t *l = bare_link(NULL, 0, NULL, 0);
    ASSERT(l != NULL);
    ASSERT_STR_EQ("FIRC_g1", firc_ipset_to_link_chain(l));
    firc_ipset_to_link_free(l);
    PASS();
}

/* Catches: push growing by one instead of doubling, or losing the duplicate check when it grows. */
TEST push_doubles_its_room_and_keeps_the_duplicate_scan(void)
{
    firc_nf_devices_t d = {.active = true};
    size_t room[10] = {0};
    for (uint8_t i = 1; i <= 9; i++) {
        firc_nf_source_t x = mac_n(i);
        ASSERT_EQ(FIRC_OK, firc_nf_devices_push(&d, false, &x));
        room[i] = d.cap_allow;
    }
    ASSERT_EQ_FMT((size_t)4, room[4], "%zu");
    ASSERT_EQ_FMT((size_t)8, room[5], "%zu");
    ASSERT_EQ_FMT((size_t)8, room[8], "%zu");
    ASSERT_EQ_FMT((size_t)16, room[9], "%zu");
    firc_nf_source_t again = mac_n(3);
    ASSERT_EQ(FIRC_OK, firc_nf_devices_push(&d, false, &again));
    ASSERT_EQ_FMTm("a duplicate is not appended", (size_t)9, d.n_allow, "%zu");
    for (size_t i = 0; i < d.n_allow; i++) { ASSERT_EQ_FMT((unsigned)(i + 1), (unsigned)d.allow[i].mac[5], "%u"); }
    firc_nf_devices_t c;
    ASSERT_EQ(FIRC_OK, firc_nf_devices_copy(&c, &d));
    ASSERTm("a copy is equal", firc_nf_devices_equal(&c, &d));
    firc_nf_devices_clear(&c);
    firc_nf_devices_clear(&d);
    PASS();
}

static int rule_index(firc_fake_ipt_t *f, const char *table, const char *chain, const char *const *want, size_t n_want)
{
    firc_ipt_rule_t *const *rules = NULL;
    size_t n = 0;
    if (!firc_fake_ipt_get_rules(f, table, chain, &rules, &n)) { return -1; }
    for (size_t i = 0; i < n; i++) {
        if (rules[i]->n_parts != n_want) { continue; }
        size_t j = 0;
        while (j < n_want && strcmp(rules[i]->parts[j], want[j]) == 0) { j++; }
        if (j == n_want) { return (int)i; }
    }
    return -1;
}

static size_t rules_in(firc_fake_ipt_t *f, const char *table, const char *chain)
{
    firc_ipt_rule_t *const *rules = NULL;
    size_t n = 0;
    return firc_fake_ipt_get_rules(f, table, chain, &rules, &n) ? n : 0;
}

static const char *k_unmarked_return[] = {"-m", "mark", "--mark", "0x0/0x40000000", "-j", "RETURN"};

/* Catches: no guard, a guard on the field alone, without --ctdir or ! -i, conntrack read before the mark, no early return for unmarked traffic, one family only, or jumped behind the firmware's accept. */
TEST a_group_drops_its_marked_flow_leaving_by_another_interface(void)
{
    static const firc_ipt_proto_t fams[] = {FIRC_IPT_PROTO_IPV4, FIRC_IPT_PROTO_IPV6};
    for (size_t k = 0; k < 2; k++) {
        firc_fake_ipt_t *f = firc_fake_ipt_new(fams[k]);
        static const char *accept[] = {"-o", "ppp0", "-j", "ACCEPT"};
        const char *const *seed[] = {accept};
        const size_t lens[] = {4};
        ASSERT_EQ(FIRC_OK, firc_fake_ipt_set_initial_rules(f, "filter", "FORWARD", seed, lens, 1));
        firc_ipt_t *ipt = firc_ipt_new(firc_fake_ipt_as_xt(f), "FIRC_");
        firc_netfilter_register_base_chains(k == 0 ? ipt : NULL, k == 0 ? NULL : ipt);
        uint32_t mark = 0;
        ASSERT(firc_mark_for_field(1, &mark));
        ASSERT_EQ(FIRC_OK, firc_ipset_to_link_build_rules(ipt, "FIRC_g1", "nwg0", mark, 1, NULL, NULL));
        ASSERT_EQ(FIRC_OK, firc_ipt_commit(ipt));

        static const char *guard[] = {"!", "-i", "nwg0", "!", "-o", "nwg0", "-m", "mark", "--mark", "0x40010000/0x40ff0000",
                                      "-m", "conntrack", "--ctdir", "ORIGINAL", "-j", "DROP"};
        ASSERT_EQ_FMT((size_t)2, rules_in(f, "filter", "FIRC_EGRESS"), "%zu");
        ASSERT_EQ(0, rule_index(f, "filter", "FIRC_EGRESS", k_unmarked_return, 6));
        ASSERT_EQ(1, rule_index(f, "filter", "FIRC_EGRESS", guard, 16));
        static const char *jump[] = {"-j", "FIRC_EGRESS"};
        int at = rule_index(f, "filter", "FORWARD", jump, 2);
        ASSERT(at >= 0);
        ASSERT_LT(at, rule_index(f, "filter", "FORWARD", accept, 4));
        firc_ipt_free(ipt);
    }
    PASS();
}

/* Catches: a blackhole group without a guard, or one that lets a marked flow out by an interface named blackhole. */
TEST a_blackhole_group_drops_its_marked_flow_by_every_interface(void)
{
    firc_fake_ipt_t *f = firc_fake_ipt_new(FIRC_IPT_PROTO_IPV4);
    firc_ipt_t *ipt = firc_ipt_new(firc_fake_ipt_as_xt(f), "FIRC_");
    firc_netfilter_register_base_chains(ipt, NULL);
    uint32_t mark = 0;
    ASSERT(firc_mark_for_field(3, &mark));
    ASSERT_EQ(FIRC_OK, firc_ipset_to_link_build_rules(ipt, "FIRC_bh", "blackhole", mark, 3, NULL, NULL));
    ASSERT_EQ(FIRC_OK, firc_ipt_commit(ipt));
    static const char *guard[] = {"-m", "mark", "--mark", "0x40030000/0x40ff0000", "-m", "conntrack", "--ctdir",
                                  "ORIGINAL", "-j", "DROP"};
    ASSERT_EQ_FMT((size_t)2, rules_in(f, "filter", "FIRC_EGRESS"), "%zu");
    ASSERT_EQ(1, rule_index(f, "filter", "FIRC_EGRESS", guard, 10));
    firc_ipt_free(ipt);
    PASS();
}

/* Catches: a block group without a guard, or one that lets a marked flow out by an interface named block. */
TEST a_block_group_drops_its_marked_flow_by_every_interface(void)
{
    firc_fake_ipt_t *f = firc_fake_ipt_new(FIRC_IPT_PROTO_IPV4);
    firc_ipt_t *ipt = firc_ipt_new(firc_fake_ipt_as_xt(f), "FIRC_");
    firc_netfilter_register_base_chains(ipt, NULL);
    uint32_t mark = 0;
    ASSERT(firc_mark_for_field(3, &mark));
    ASSERT_EQ(FIRC_OK, firc_ipset_to_link_build_rules(ipt, "FIRC_bk", "block", mark, 3, NULL, NULL));
    ASSERT_EQ(FIRC_OK, firc_ipt_commit(ipt));
    static const char *guard[] = {"-m", "mark", "--mark", "0x40030000/0x40ff0000", "-m", "conntrack", "--ctdir",
                                  "ORIGINAL", "-j", "DROP"};
    ASSERT_EQ_FMT((size_t)2, rules_in(f, "filter", "FIRC_EGRESS"), "%zu");
    ASSERT_EQ(1, rule_index(f, "filter", "FIRC_EGRESS", guard, 10));
    firc_ipt_free(ipt);
    PASS();
}

/* Catches: each group opening the dispatch chain anew (only the last group's guard survives), a second early return, or a jump per group. */
TEST every_group_shares_one_dispatch_chain_and_one_jump(void)
{
    firc_fake_ipt_t *f = firc_fake_ipt_new(FIRC_IPT_PROTO_IPV4);
    firc_ipt_t *ipt = firc_ipt_new(firc_fake_ipt_as_xt(f), "FIRC_");
    firc_netfilter_register_base_chains(ipt, NULL);
    uint32_t m1 = 0, m2 = 0;
    ASSERT(firc_mark_for_field(1, &m1) && firc_mark_for_field(2, &m2));
    ASSERT_EQ(FIRC_OK, firc_ipset_to_link_build_rules(ipt, "FIRC_g1", "nwg0", m1, 1, NULL, NULL));
    ASSERT_EQ(FIRC_OK, firc_ipset_to_link_build_rules(ipt, "FIRC_g2", "nwg1", m2, 2, NULL, NULL));
    ASSERT_EQ(FIRC_OK, firc_ipt_commit(ipt));
    static const char *g1[] = {"!", "-i", "nwg0", "!", "-o", "nwg0", "-m", "mark", "--mark", "0x40010000/0x40ff0000",
                               "-m", "conntrack", "--ctdir", "ORIGINAL", "-j", "DROP"};
    static const char *g2[] = {"!", "-i", "nwg1", "!", "-o", "nwg1", "-m", "mark", "--mark", "0x40020000/0x40ff0000",
                               "-m", "conntrack", "--ctdir", "ORIGINAL", "-j", "DROP"};
    ASSERT_EQ_FMT((size_t)3, rules_in(f, "filter", "FIRC_EGRESS"), "%zu");
    ASSERT_EQ(0, rule_index(f, "filter", "FIRC_EGRESS", k_unmarked_return, 6));
    ASSERT_EQ(1, rule_index(f, "filter", "FIRC_EGRESS", g1, 16));
    ASSERT_EQ(2, rule_index(f, "filter", "FIRC_EGRESS", g2, 16));
    firc_ipt_rule_t *const *fwd = NULL;
    size_t n = 0, jumps = 0;
    ASSERT(firc_fake_ipt_get_rules(f, "filter", "FORWARD", &fwd, &n));
    for (size_t i = 0; i < n; i++) {
        if (fwd[i]->n_parts == 2 && strcmp(fwd[i]->parts[1], "FIRC_EGRESS") == 0) { jumps++; }
    }
    ASSERT_EQ_FMT((size_t)1, jumps, "%zu");
    firc_ipt_free(ipt);
    PASS();
}

#define G1_REPLY "-m conntrack --ctdir REPLY -j RETURN"
#define G1_MARK " -j MARK --set-xmark " F5
#define G1_SAVE " -j CONNMARK --save-mark --nfmask 0x40ff0000 --ctmask 0x40ff0000"

TEST a_wan_is_returned_for_after_the_chunks_and_before_the_subnets(void)
{
    static const char *const nwg0[] = {"nwg0"};
    static const firc_nf_wans_t two = {.name = {"nwg2", "ppp0"}, .n = 2};
    static const firc_ipv4_subnet_t v4[] = {{.addr = {10, 1, 0, 0}, .cidr = 16}, {.addr = {0}, .cidr = 0}};
    static const firc_ipv6_subnet_t v6[] = {{.addr = {0x20, 0x01, 0x0d, 0xb8}, .cidr = 32}, {.addr = {0}, .cidr = 0}};
    static const char *const want4[] = {
        G1_REPLY,
        "-d 198.18.0.64/26" G1_MARK,
        "-d 198.18.0.64/26" G1_SAVE,
        "-d 198.18.0.0/26" G1_MARK,
        "-d 198.18.0.0/26" G1_SAVE,
        "-i nwg2 -j RETURN",
        "-i ppp0 -j RETURN",
        G1_LOCAL,
        A_GUARD " -m set --match-set FIRC_g1S4 dst" G1_MARK,
        A_SET_SAVE("FIRC_g1S4"),
        A_GUARD G1_MARK,
        A_SAVE,
    };
    static const char *const want6[] = {
        G1_REPLY,
        "-d fd37:9a00::/64" G1_MARK,
        "-d fd37:9a00::/64" G1_SAVE,
        "-i nwg2 -j RETURN",
        "-i ppp0 -j RETURN",
        G1_LOCAL,
        A_GUARD " -m set --match-set FIRC_g1S6 dst" G1_MARK,
        A_SET_SAVE("FIRC_g1S6"),
        A_GUARD G1_MARK,
        A_SAVE,
    };
    static const char *const none6[] = {
        G1_REPLY,
        "-d fd37:9a00::/64" G1_MARK,
        "-d fd37:9a00::/64" G1_SAVE,
        G1_LOCAL,
        A_GUARD " -m set --match-set FIRC_g1S6 dst" G1_MARK,
        A_SET_SAVE("FIRC_g1S6"),
        A_GUARD G1_MARK,
        A_SAVE,
    };
    built_t b4, b6, n6;
    ASSERT(build_g1_list(&b4, FIRC_IPT_PROTO_IPV4, nwg0, 1, NULL, v4, 2, v6, 2, &two, NULL));
    ASSERT(build_g1_list(&b6, FIRC_IPT_PROTO_IPV6, nwg0, 1, NULL, v4, 2, v6, 2, &two, NULL));
    ASSERT(build_g1_list(&n6, FIRC_IPT_PROTO_IPV6, nwg0, 1, NULL, v4, 2, v6, 2, NULL, NULL));
    ASSERT(rules_are(b4.f, "mangle", "FIRC_g1", want4, 12));
    ASSERT(rules_are(b6.f, "mangle", "FIRC_g1", want6, 10));
    ASSERT(rules_are(n6.f, "mangle", "FIRC_g1", none6, 8));
    built_free(&b4);
    built_free(&b6);
    built_free(&n6);
    PASS();
}

TEST a_group_without_subnet_rules_has_no_wan_return(void)
{
    static const char *const nwg0[] = {"nwg0"};
    static const firc_nf_wans_t one = {.name = {"ppp0"}, .n = 1};
    static const firc_ipv4_subnet_t v4[] = {{.addr = {0}, .cidr = 0}};
    static const firc_ipv6_subnet_t v6[] = {{.addr = {0}, .cidr = 0}};
    static const char *const want4[] = {
        G1_REPLY,
        "-d 198.18.0.64/26" G1_MARK,
        "-d 198.18.0.64/26" G1_SAVE,
        "-d 198.18.0.0/26" G1_MARK,
        "-d 198.18.0.0/26" G1_SAVE,
    };
    static const char *const want6[] = {
        G1_REPLY,
        "-d fd37:9a00::/64" G1_MARK,
        "-d fd37:9a00::/64" G1_SAVE,
    };
    built_t b4, b6;
    ASSERT(build_g1_list(&b4, FIRC_IPT_PROTO_IPV4, nwg0, 1, NULL, NULL, 0, v6, 1, &one, NULL));
    ASSERT(build_g1_list(&b6, FIRC_IPT_PROTO_IPV6, nwg0, 1, NULL, v4, 1, NULL, 0, &one, NULL));
    ASSERT(rules_are(b4.f, "mangle", "FIRC_g1", want4, 5));
    ASSERT(rules_are(b6.f, "mangle", "FIRC_g1", want6, 3));
    built_free(&b4);
    built_free(&b6);
    PASS();
}

TEST a_selector_a_blackhole_and_a_list_group_return_for_a_wan_too(void)
{
    static const char *const nwg0[] = {"nwg0"};
    static const char *const sink[] = {"blackhole"};
    static const char *const list[] = {"nwg0", "nwg1"};
    static const firc_nf_wans_t one = {.name = {"ppp0"}, .n = 1};
    static const firc_ipv4_subnet_t all4[] = {{.addr = {0}, .cidr = 0}};
    firc_nf_source_t allow[] = {mac_src()};
    firc_nf_devices_t dev = {.active = true, .allow = allow, .n_allow = 1};
    static const char *const jumps[] = {
        G1_REPLY,
        "-d 198.18.0.64/26 -j FIRC_g1D",
        "-d 198.18.0.0/26 -j FIRC_g1D",
        "-i ppp0 -j RETURN",
        G1_LOCAL,
        A_GUARD " -j FIRC_g1D",
    };
    static const char *const marks[] = {
        G1_REPLY,
        "-d 198.18.0.64/26" G1_MARK,
        "-d 198.18.0.64/26" G1_SAVE,
        "-d 198.18.0.0/26" G1_MARK,
        "-d 198.18.0.0/26" G1_SAVE,
        "-i ppp0 -j RETURN",
        G1_LOCAL,
        A_GUARD G1_MARK,
        A_SAVE,
    };
    built_t selector, blackhole, several;
    ASSERT(build_g1_list(&selector, FIRC_IPT_PROTO_IPV4, nwg0, 1, &dev, all4, 1, NULL, 0, &one, NULL));
    ASSERT(build_g1_list(&blackhole, FIRC_IPT_PROTO_IPV4, sink, 1, NULL, all4, 1, NULL, 0, &one, NULL));
    ASSERT(build_g1_list(&several, FIRC_IPT_PROTO_IPV4, list, 2, NULL, all4, 1, NULL, 0, &one, NULL));
    ASSERT(rules_are(selector.f, "mangle", "FIRC_g1", jumps, 6));
    ASSERT(rules_are(blackhole.f, "mangle", "FIRC_g1", marks, 9));
    ASSERT(rules_are(several.f, "mangle", "FIRC_g1", marks, 9));
    built_free(&selector);
    built_free(&blackhole);
    built_free(&several);
    PASS();
}

static const firc_nf_nets_t k_nets = {
    .v = {{.family = 4, .cidr = 24, .addr = {10, 10, 1, 0}},
          {.family = 4, .cidr = 24, .addr = {192, 168, 5, 0}},
          {.family = 6, .cidr = 64, .addr = {0x20, 0x01, 0x0d, 0xb8, 0, 5}},
          {.family = 6, .cidr = 64, .addr = {0xfd, 0x10, 0, 1}}},
    .n = 4,
};

TEST a_wide_rule_marks_after_the_returns_for_the_networks_it_holds(void)
{
    static const char *const nwg0[] = {"nwg0"};
    static const firc_nf_wans_t one = {.name = {"ppp0"}, .n = 1};
    static const firc_ipv4_subnet_t v4[] = {
        {.addr = {0}, .cidr = 0},
        {.addr = {10, 0, 0, 0}, .cidr = 8},
        {.addr = {10, 10, 1, 0}, .cidr = 24},
        {.addr = {10, 20, 0, 0}, .cidr = 16},
        {.addr = {172, 16, 0, 0}, .cidr = 12, .proto = IPPROTO_TCP, .ports = "443"},
        {.addr = {10, 0, 0, 0}, .cidr = 8, .proto = IPPROTO_UDP, .ports = "53"},
    };
    static const firc_ipv6_subnet_t v6[] = {
        {.addr = {0x20, 0x01, 0x0d, 0xb8}, .cidr = 32},
        {.addr = {0xfd, 0x10, 0, 1}, .cidr = 64},
    };
    static const char *const want4[] = {
        G1_REPLY,
        "-d 198.18.0.64/26" G1_MARK,
        "-d 198.18.0.64/26" G1_SAVE,
        "-d 198.18.0.0/26" G1_MARK,
        "-d 198.18.0.0/26" G1_SAVE,
        "-i ppp0 -j RETURN",
        G1_LOCAL,
        A_GUARD " -m set --match-set FIRC_g1S4 dst" G1_MARK,
        A_SET_SAVE("FIRC_g1S4"),
        "-d 172.16.0.0/12 -p tcp " A_GUARD " -m tcp --dport 443" G1_MARK,
        "-d 172.16.0.0/12 -p tcp -m conntrack --ctdir ORIGINAL -m tcp --dport 443" G1_SAVE,
        "-d 10.10.1.0/24 -j RETURN",
        "-d 192.168.5.0/24 -j RETURN",
        A_GUARD G1_MARK,
        A_SAVE,
        "-d 10.0.0.0/8 " A_GUARD G1_MARK,
        "-d 10.0.0.0/8 " A_SAVE,
        "-d 10.0.0.0/8 -p udp " A_GUARD " -m udp --dport 53" G1_MARK,
        "-d 10.0.0.0/8 -p udp -m conntrack --ctdir ORIGINAL -m udp --dport 53" G1_SAVE,
    };
    static const char *const want6[] = {
        G1_REPLY,
        "-d fd37:9a00::/64" G1_MARK,
        "-d fd37:9a00::/64" G1_SAVE,
        "-i ppp0 -j RETURN",
        G1_LOCAL,
        A_GUARD " -m set --match-set FIRC_g1S6 dst" G1_MARK,
        A_SET_SAVE("FIRC_g1S6"),
        "-d 2001:db8:5::/64 -j RETURN",
        "-d 2001:db8::/32 " A_GUARD G1_MARK,
        "-d 2001:db8::/32 " A_SAVE,
    };
    built_t b4, b6;
    ASSERT(build_g1_list(&b4, FIRC_IPT_PROTO_IPV4, nwg0, 1, NULL, v4, 6, v6, 2, &one, &k_nets));
    ASSERT(build_g1_list(&b6, FIRC_IPT_PROTO_IPV6, nwg0, 1, NULL, v4, 6, v6, 2, &one, &k_nets));
    ASSERT(rules_are(b4.f, "mangle", "FIRC_g1", want4, 19));
    ASSERT(rules_are(b6.f, "mangle", "FIRC_g1", want6, 10));
    built_free(&b4);
    built_free(&b6);
    firc_nf_prefixes_t set4 = {0}, all4 = {0}, set6 = {0};
    ASSERT_EQ(FIRC_OK, firc_nf_prefixes_bare(v4, 6, v6, 2, 4, &k_nets, &set4));
    ASSERT_EQ(FIRC_OK, firc_nf_prefixes_bare(v4, 6, v6, 2, 4, NULL, &all4));
    ASSERT_EQ(FIRC_OK, firc_nf_prefixes_bare(v4, 6, v6, 2, 6, &k_nets, &set6));
    ASSERT_EQ_FMT((size_t)2, set4.n, "%zu");
    ASSERT_EQ_FMT((size_t)3, all4.n, "%zu");
    ASSERT_EQ_FMT((size_t)1, set6.n, "%zu");
    if (set4.n == 2 && set6.n == 1) {
        ASSERT_EQ_FMT(20, (int)set4.v[0].addr[1], "%d");
        ASSERT_EQ_FMT(24, (int)set4.v[1].cidr, "%d");
        ASSERT_EQ_FMT(0xfd, (int)set6.v[0].addr[0], "%d");
    }
    firc_nf_prefixes_clear(&set4);
    firc_nf_prefixes_clear(&all4);
    firc_nf_prefixes_clear(&set6);
    PASS();
}

#define FAKE "-m conntrack --ctorigdst "
#define NOT_POOL "-m conntrack --ctstate DNAT -j RETURN"

TEST the_guard_drops_what_the_group_would_have_marked(void)
{
    static const firc_nf_wans_t one = {.name = {"ppp0"}, .n = 1};
    static const firc_ipv4_subnet_t v4[] = {
        {.addr = {0}, .cidr = 0},
        {.addr = {10, 10, 1, 0}, .cidr = 24},
        {.addr = {172, 16, 0, 0}, .cidr = 12, .proto = IPPROTO_TCP, .ports = "443"},
        {.addr = {10, 0, 0, 0}, .cidr = 8, .proto = IPPROTO_UDP, .ports = "53,123"},
    };
    static const firc_ipv6_subnet_t v6[] = {{.addr = {0x20, 0x01, 0x0d, 0xb8}, .cidr = 32}};
    static const char *const want4[] = {
        FAKE "198.18.0.64/26 -j DROP",
        FAKE "198.18.0.0/26 -j DROP",
        NOT_POOL,
        "-m set --match-set FIRC_g1S4 dst -j DROP",
        "-d 172.16.0.0/12 -p tcp -m tcp --dport 443 -j DROP",
        "-d 10.10.1.0/24 -j RETURN",
        "-d 192.168.5.0/24 -j RETURN",
        "-j DROP",
        "-d 10.0.0.0/8 -p udp -m multiport --dports 53,123 -j DROP",
    };
    static const char *const want6[] = {
        FAKE "fd37:9a00::/64 -j DROP", NOT_POOL, "-d 2001:db8:5::/64 -j RETURN", "-d 2001:db8::/32 -j DROP",
    };
    static const char *const guard[] = {
        "-m ndmmark --mark 0x10000000/0x10000000 -j RETURN",
        "-m conntrack --ctdir REPLY -j RETURN",
        "-j FIRC_g1G",
    };
    static const char *const post[] = {"-j FIRC_GUARD"};
    static const char *const nwg0[] = {"nwg0"};
    firc_nf_devices_t dev = {.active = true};
    const firc_nf_source_t mac = mac_src();
    ASSERT_EQ(FIRC_OK, firc_nf_devices_push(&dev, false, &mac));
    built_t b4, b6;
    ASSERT(build_g1_list(&b4, FIRC_IPT_PROTO_IPV4, nwg0, 1, &dev, v4, 4, v6, 1, &one, &k_nets));
    ASSERT(build_g1_list(&b6, FIRC_IPT_PROTO_IPV6, nwg0, 1, NULL, v4, 4, v6, 1, &one, &k_nets));
    ASSERT(rules_are(b4.f, "raw_out", "FIRC_g1G", want4, 9));
    ASSERT(rules_are(b6.f, "raw_out", "FIRC_g1G", want6, 4));
    firc_fake_ipt_t *const f[] = {b4.f, b6.f};
    for (size_t i = 0; i < 2; i++) {
        ASSERT(rules_are(f[i], "raw_out", "FIRC_GUARD", guard, 3));
        ASSERT(rules_are(f[i], "raw_out", "POSTROUTING", post, 1));
    }
    built_free(&b4);
    built_free(&b6);
    firc_nf_devices_clear(&dev);
    PASS();
}

TEST every_packet_is_sealed_anew_ahead_of_the_groups(void)
{
    static const char *const unseal[] = {"-m ndmmark --mark 0x10000000/0x10000000 -j NDMMARK --set-xmark 0x4/0x10000004"};
    static const char *const own[] = {"-m ndmmark --mark 0x0/0x10000000 -j NDMMARK --set-xmark 0x10000000/0x10000000"};
    static const char *const seal[] = {"-p udp -m udp --dport 67:68 -j NDMMARK --set-xmark 0x10000000/0x10000000",
                                       "-m ndmmark --mark 0x0/0x10000000 -j NDMMARK --set-xmark 0x10000004/0x4"};
    static const char *const raw_pre[] = {"-j FIRC_UNSEAL"}, *const raw_out[] = {"-j FIRC_OWN"};
    static const char *const pre[] = {"-j FIRC_SEAL", "-j FIRC_GROUPS"};
    static const firc_ipt_proto_t fams[] = {FIRC_IPT_PROTO_IPV4, FIRC_IPT_PROTO_IPV6};
    static const firc_ipv4_subnet_t v4[] = {{.addr = {10, 1, 0, 0}, .cidr = 16, .proto = IPPROTO_TCP}};
    for (size_t i = 0; i < 2; i++) {
        built_t b;
        ASSERT(build_g1_subnets(&b, fams[i], NULL, v4, 1, NULL, 0));
        ASSERT(rules_are(b.f, "raw", "FIRC_UNSEAL", unseal, 1));
        ASSERT(rules_are(b.f, "raw", "FIRC_OWN", own, 1));
        ASSERT(rules_are(b.f, "raw", "PREROUTING", raw_pre, 1));
        ASSERT(rules_are(b.f, "raw", "OUTPUT", raw_out, 1));
        ASSERT(rules_are(b.f, "mangle", "FIRC_SEAL", seal, 2));
        ASSERT(rules_are(b.f, "mangle", "PREROUTING", pre, 2));
        built_free(&b);
    }
    PASS();
}

TEST the_seal_comes_before_rules_that_were_there(void)
{
    static const char *const at[][3] = {{"raw", "PREROUTING", "-j FIRC_UNSEAL"},
                                        {"raw", "OUTPUT", "-j FIRC_OWN"},
                                        {"mangle", "PREROUTING", "-j FIRC_SEAL"},
                                        {"raw_out", "POSTROUTING", "-j FIRC_GUARD"}};
    static const char *accept[] = {"-p", "udp", "-j", "ACCEPT"};
    const char *const *foreign[1] = {accept};
    size_t len[1] = {4};
    firc_fake_ipt_t *f = firc_fake_ipt_new(FIRC_IPT_PROTO_IPV4);
    firc_ipt_t *ipt = sealing_engine(f);
    for (size_t i = 0; i < 4; i++) { firc_fake_ipt_set_initial_rules(f, at[i][0], at[i][1], foreign, len, 1); }
    ASSERT_EQ(FIRC_OK, firc_seal_build_rules(ipt));
    ASSERT_EQ(FIRC_OK, firc_ipt_commit(ipt));
    for (size_t i = 0; i < 4; i++) {
        const char *want[] = {at[i][2], "-p udp -j ACCEPT"};
        ASSERT(rules_are(f, at[i][0], at[i][1], want, 2));
    }
    firc_ipt_free(ipt);
    PASS();
}

TEST a_kernel_that_cannot_seal_gets_no_guard(void)
{
    firc_fake_ipt_t *f = firc_fake_ipt_new(FIRC_IPT_PROTO_IPV4);
    firc_fake_xt_add_raw(firc_fake_ipt_xt(f));
    firc_fake_xt_lack(firc_fake_ipt_xt(f), true, "NDMMARK", 1);
    firc_xt_t *xt = firc_fake_ipt_as_xt(f);
    firc_xt_probe_seal(xt);
    firc_ipt_t *ipt = firc_ipt_new(xt, "FIRC_");
    static const firc_ipv4_subnet_t v4[] = {{.addr = {10, 1, 0, 0}, .cidr = 16, .proto = IPPROTO_TCP}};
    ASSERT_EQ(FIRC_OK, firc_netfilter_register_base_chains(ipt, NULL));
    ASSERT_EQ(FIRC_OK, firc_seal_build_rules(ipt));
    ASSERT_EQ(FIRC_OK, firc_ipset_to_link_build_guard(ipt, "FIRC_g1", NULL, "g1", v4, 1, NULL, 0, NULL, 0, 0));
    ASSERT_EQ(FIRC_OK, firc_ipt_commit(ipt));
    static const char *const tables[] = {"mangle", "raw", "raw_out"};
    for (size_t i = 0; i < 3; i++) {
        char *text = firc_fake_ipt_print(f, tables[i]);
        ASSERT(text != NULL && strstr(text, "FIRC_") == NULL);
        free(text);
    }
    firc_ipt_free(ipt);
    PASS();
}

TEST a_link_takes_its_set_print_anew_when_the_networks_move(void)
{
    static const firc_ipv4_subnet_t v4[] = {{.addr = {10, 0, 0, 0}, .cidr = 8}};
    firc_ipset_to_link_t *l = firc_ipset_to_link_new("FIRC_g1", "nwg0", NULL, NULL, NULL, 100, NULL, "g1", NULL, NULL);
    ASSERT(l != NULL);
    ASSERT_EQ(FIRC_OK, link_set_subnets(l, v4, 1, NULL, 0, NULL));
    ASSERT_EQ_FMT((size_t)1, firc_ipset_to_link_bare_print(l, 4).n, "%zu");
    firc_ipset_to_link_set_nets(l, &k_nets);
    ASSERT_EQ_FMT((size_t)0, firc_ipset_to_link_bare_print(l, 4).n, "%zu");
    firc_ipset_to_link_set_nets(l, NULL);
    ASSERT_EQ_FMT((size_t)1, firc_ipset_to_link_bare_print(l, 4).n, "%zu");
    firc_ipset_to_link_free(l);
    PASS();
}

static bool br0_or_a_peer(void *ud, const char *iface, bool peer)
{
    (void)ud;
    return peer ? strcmp(iface, "ppp0") != 0 : strcmp(iface, "br0") == 0;
}

static bool any_iface(void *ud, const char *iface, bool peer)
{
    (void)ud;
    (void)iface;
    (void)peer;
    return true;
}

TEST the_router_s_networks_are_its_lan_prefixes(void)
{
    static const firc_ifaddr_t addrs[] = {
        {"br0", AF_INET, 24, false, {192, 168, 1, 1}, false},
        {"br0", AF_INET, 24, false, {192, 168, 1, 77}, false},
        {"ppp0", AF_INET, 24, false, {100, 64, 5, 9}, false},
        {"ppp0", AF_INET, 32, true, {100, 64, 5, 1}, false},
        {"eth3", AF_INET, 19, false, {10, 20, 0, 5}, false},
        {"nwg1", AF_INET, 24, false, {172, 16, 6, 1}, true},
        {"nwg0", AF_INET, 32, false, {10, 9, 9, 9}, false},
        {"sstp0", AF_INET, 24, true, {172, 16, 9, 33}, false},
        {"tun9", AF_INET, 24, false, {198, 18, 1, 1}, false},
        {"br0", AF_INET6, 64, false, {0xfe, 0x80, [15] = 1}, false},
        {"br0", AF_INET6, 64, false, {0xfd, 0, 0, 1, [15] = 1}, false},
        {"br0", AF_INET6, 128, false, {0xfd, 0, 0, 1, [15] = 2}, false},
    };
    firc_fakeip_t *pool = pool_with_two_v4_chunks();
    ASSERT(pool != NULL);
    firc_nf_nets_t nets;
    bool fit = false;
    firc_err_t err = firc_nf_nets_from(addrs, sizeof(addrs) / sizeof(addrs[0]), br0_or_a_peer, NULL, pool, &nets, &fit);
    firc_fakeip_free(pool);
    ASSERT_EQ(FIRC_OK, err);
    ASSERT(fit);
    ASSERT_EQ_FMT((size_t)3, nets.n, "%zu");
    const firc_nf_prefix_t lan4 = {.family = 4, .cidr = 24, .addr = {192, 168, 1, 0}};
    const firc_nf_prefix_t peer = {.family = 4, .cidr = 32, .addr = {172, 16, 9, 33}};
    const firc_nf_prefix_t lan6 = {.family = 6, .cidr = 64, .addr = {0xfd, 0, 0, 1}};
    ASSERT_MEM_EQ(&lan4, &nets.v[0], sizeof(lan4));
    ASSERT_MEM_EQ(&peer, &nets.v[1], sizeof(peer));
    ASSERT_MEM_EQ(&lan6, &nets.v[2], sizeof(lan6));
    PASS();
}

static size_t nets_of(const firc_nf_nets_t *nets, uint8_t family, uint8_t cidr)
{
    size_t n = 0;
    for (size_t i = 0; i < nets->n; i++) { n += nets->v[i].family == family && nets->v[i].cidr == cidr; }
    return n;
}

TEST at_the_cap_lan_networks_go_first_and_each_family_keeps_room(void)
{
    firc_ifaddr_t a[80];
    size_t n = 0;
    for (uint8_t i = 0; i < 70; i++) { a[n++] = (firc_ifaddr_t){"br0", AF_INET, 24, false, {10, 0, i, 1}, false}; }
    for (uint8_t i = 0; i < 3; i++) { a[n++] = (firc_ifaddr_t){"ppp9", AF_INET, 32, true, {172, 16, 9, i}, false}; }
    for (uint8_t i = 0; i < 2; i++) { a[n++] = (firc_ifaddr_t){"br0", AF_INET6, 64, false, {0xfd, 0, 0, i, [15] = 1}, false}; }
    firc_nf_nets_t nets;
    bool fit = true;
    ASSERT_EQ(FIRC_OK, firc_nf_nets_from(a, n, any_iface, NULL, NULL, &nets, &fit));
    ASSERT_FALSE(fit);
    ASSERT_EQ_FMT((size_t)FIRC_NF_NETS_MAX, nets.n, "%zu");
    ASSERT_EQ_FMT((size_t)62, nets_of(&nets, 4, 24), "%zu");
    ASSERT_EQ_FMT((size_t)0, nets_of(&nets, 4, 32), "%zu");
    ASSERT_EQ_FMT((size_t)2, nets_of(&nets, 6, 64), "%zu");
    n = 0;
    for (uint8_t i = 0; i < 60; i++) { a[n++] = (firc_ifaddr_t){"br0", AF_INET, 24, false, {10, 0, i, 1}, false}; }
    for (uint8_t i = 0; i < 10; i++) { a[n++] = (firc_ifaddr_t){"ppp9", AF_INET, 32, true, {172, 16, 9, i}, false}; }
    ASSERT_EQ(FIRC_OK, firc_nf_nets_from(a, n, any_iface, NULL, NULL, &nets, &fit));
    ASSERT_FALSE(fit);
    ASSERT_EQ_FMT((size_t)60, nets_of(&nets, 4, 24), "%zu");
    ASSERT_EQ_FMT((size_t)4, nets_of(&nets, 4, 32), "%zu");
    n = 0;
    for (uint8_t i = 0; i < 20; i++) { a[n++] = (firc_ifaddr_t){"br0", AF_INET, 24, false, {10, 0, i, 1}, false}; }
    for (uint8_t i = 0; i < 50; i++) { a[n++] = (firc_ifaddr_t){"br0", AF_INET6, 64, false, {0xfd, 0, 0, i, [15] = 1}, false}; }
    ASSERT_EQ(FIRC_OK, firc_nf_nets_from(a, n, any_iface, NULL, NULL, &nets, &fit));
    ASSERT_FALSE(fit);
    ASSERT_EQ_FMT((size_t)20, nets_of(&nets, 4, 24), "%zu");
    ASSERT_EQ_FMT((size_t)44, nets_of(&nets, 6, 64), "%zu");
    PASS();
}

static char *built_filter(const char *const *ifs, size_t n, char **nat)
{
    firc_fake_ipt_t *f = firc_fake_ipt_new(FIRC_IPT_PROTO_IPV4);
    firc_ipt_t *ipt = firc_ipt_new(firc_fake_ipt_as_xt(f), "FIRC_");
    firc_netfilter_register_base_chains(ipt, NULL);
    uint32_t mark = 0;
    (void)firc_mark_for_field(1, &mark);
    char *text = NULL;
    if (firc_ipset_to_link_build_rules_list(ipt, "FIRC_0000ac01", ifs, n, mark, 1, NULL, NULL, NULL) == FIRC_OK &&
        firc_ipt_commit(ipt) == FIRC_OK) {
        text = firc_fake_ipt_print(f, "filter");
        if (nat != NULL) { *nat = firc_fake_ipt_print(f, "nat"); }
    }
    firc_ipt_free(ipt);
    return text;
}

TEST a_list_group_accepts_and_masquerades_through_every_entry(void)
{
    const char *const ifs[] = {"nwg1", "tunvless0"};
    char *nat = NULL;
    char *flt = built_filter(ifs, 2, &nat);
    ASSERT(flt != NULL && nat != NULL);
    ASSERT(strstr(flt, "-A FIRC_0000ac01 -o nwg1 -m mark --mark 0x10000/0xff0000 -j ACCEPT\n") != NULL);
    ASSERT(strstr(flt, "-A FIRC_0000ac01 -o tunvless0 -m mark --mark 0x10000/0xff0000 -j ACCEPT\n") != NULL);
    ASSERT(strstr(nat, "-A FIRC_0000ac01 -o nwg1 -m mark --mark 0x10000/0xff0000 -j MASQUERADE\n") != NULL);
    ASSERT(strstr(nat, "-A FIRC_0000ac01 -o tunvless0 -m mark --mark 0x10000/0xff0000 -j MASQUERADE\n") != NULL);
    free(flt);
    free(nat);
    PASS();
}

TEST the_egress_subchain_returns_only_listed_interfaces(void)
{
    const char *const ifs[] = {"nwg1", "tunvless0"};
    char *flt = built_filter(ifs, 2, NULL);
    ASSERT(flt != NULL);
    ASSERT(strstr(flt, "-A FIRC_EGRESS -m mark --mark 0x40010000/0x40ff0000 -m conntrack --ctdir ORIGINAL "
                       "-j FIRC_0000ac01E\n") != NULL);
    ASSERT(strstr(flt, "-A FIRC_0000ac01E -i nwg1 -j RETURN\n"
                       "-A FIRC_0000ac01E -o nwg1 -j RETURN\n"
                       "-A FIRC_0000ac01E -i tunvless0 -j RETURN\n"
                       "-A FIRC_0000ac01E -o tunvless0 -j RETURN\n"
                       "-A FIRC_0000ac01E -j DROP\n") != NULL);
    ASSERT_EQ(NULL, strstr(flt, "! -i nwg1"));
    free(flt);
    PASS();
}

TEST a_one_entry_group_keeps_its_single_egress_rule(void)
{
    const char *const ifs[] = {"nwg1"};
    char *flt = built_filter(ifs, 1, NULL);
    ASSERT(flt != NULL);
    ASSERT(strstr(flt, "-A FIRC_EGRESS ! -i nwg1 ! -o nwg1 -m mark --mark 0x40010000/0x40ff0000 -m conntrack "
                       "--ctdir ORIGINAL -j DROP\n") != NULL);
    ASSERT_EQ(NULL, strstr(flt, ":FIRC_0000ac01E "));
    free(flt);
    PASS();
}

static bool print_is(firc_nf_print_t got, const firc_nf_prefix_t *want, size_t n)
{
    firc_nf_prefixes_t w = {.v = (firc_nf_prefix_t *)want, .n = n};
    firc_nf_print_t p = firc_nf_prefixes_print(&w);
    return got.n == p.n && got.hash == p.hash;
}

TEST a_link_prints_its_bare_prefixes_when_it_takes_them(void)
{
    const firc_ipv4_subnet_t v4[] = {
        {.addr = {10, 2, 0, 3}, .cidr = 16}, {.addr = {10, 1, 0, 0}, .cidr = 16}, {.addr = {10, 2, 0, 0}, .cidr = 16},
        {.addr = {10, 9, 0, 0}, .cidr = 16, .proto = 6, .ports = "443"}, {.addr = {0, 0, 0, 0}, .cidr = 0},
    };
    const firc_ipv6_subnet_t v6[] = {{.addr = {0x20, 0x01, 0x0d, 0xb8}, .cidr = 32}};
    const firc_nf_prefix_t want4[] = {{.family = 4, .cidr = 16, .addr = {10, 1, 0, 0}},
                                      {.family = 4, .cidr = 16, .addr = {10, 2, 0, 0}}};
    const firc_nf_prefix_t want6[] = {{.family = 6, .cidr = 32, .addr = {0x20, 0x01, 0x0d, 0xb8}}};
    firc_ipset_to_link_t *l = bare_link(v4, 5, v6, 1);
    ASSERT(l != NULL);
    ASSERT(print_is(firc_ipset_to_link_bare_print(l, 4), want4, 2));
    ASSERT(print_is(firc_ipset_to_link_bare_print(l, 6), want6, 1));
    ASSERT_EQ(FIRC_OK, link_set_subnets(l, v4, 5, v6, 1, NULL));
    ASSERT(print_is(firc_ipset_to_link_bare_print(l, 4), want4, 2));
    ASSERT_EQ(FIRC_OK, link_set_subnets(l, &v4[1], 1, NULL, 0, NULL));
    ASSERT(print_is(firc_ipset_to_link_bare_print(l, 4), want4, 1));
    ASSERT_EQ_FMT((size_t)0, firc_ipset_to_link_bare_print(l, 6).n, "%zu");
    firc_ipset_to_link_free(l);
    PASS();
}

TEST a_link_says_whether_its_subnets_changed(void)
{
    firc_ipset_to_link_t *l = bare_link(NULL, 0, NULL, 0);
    ASSERT(l != NULL);
    const firc_ipv4_subnet_t v4[] = {{.addr = {10, 0, 0, 2}, .cidr = 32, .proto = 6, .ports = "443"},
                                     {.addr = {10, 0, 0, 1}, .cidr = 32}};
    const firc_ipv4_subnet_t swapped[] = {v4[1], v4[0], v4[1]};
    const firc_ipv6_subnet_t v6[] = {{.addr = {0x20, 1, 0x0d, 0xb8}, .cidr = 32}};
    bool changed = false;
    ASSERT_EQ(FIRC_OK, link_set_subnets(l, v4, 2, v6, 1, &changed));
    ASSERT(changed);
    const firc_nf_prefix_t want4[] = {{.family = 4, .cidr = 32, .addr = {10, 0, 0, 1}}};
    const firc_nf_prefix_t want6[] = {{.family = 6, .cidr = 32, .addr = {0x20, 1, 0x0d, 0xb8}}};
    ASSERT(print_is(firc_ipset_to_link_bare_print(l, 4), want4, 1));
    ASSERT(print_is(firc_ipset_to_link_bare_print(l, 6), want6, 1));
    ASSERT_EQ(FIRC_OK, link_set_subnets(l, swapped, 3, v6, 1, &changed));
    ASSERT_FALSE(changed);
    ASSERT_EQ(FIRC_OK, link_set_subnets(l, v4, 2, NULL, 0, &changed));
    ASSERT(changed);
    ASSERT_EQ(FIRC_OK, link_set_subnets(l, NULL, 0, NULL, 0, &changed));
    ASSERT(changed);
    ASSERT(print_is(firc_ipset_to_link_bare_print(l, 4), NULL, 0));
    ASSERT(print_is(firc_ipset_to_link_bare_print(l, 6), NULL, 0));
    firc_ipset_to_link_free(l);
    PASS();
}

GREATEST_MAIN_DEFS();

static firc_group_t *answer_group(const char *iface, const char *type, const char *text, const char *answer)
{
    firc_group_t *g = firc_group_new();
    if (g == NULL) { return NULL; }
    const char *const names[] = {iface};
    firc_rule_t *r = firc_rule_new();
    if (r == NULL || firc_group_set_ifaces(g, names, 1) != FIRC_OK || firc_rule_set_type(r, type) != FIRC_OK ||
        firc_strset(&r->rule, text) != FIRC_OK || firc_strset(&r->answer, answer) != FIRC_OK ||
        firc_group_add_rule(g, r) != FIRC_OK) {
        firc_group_free(g);
        return NULL;
    }
    return g;
}

TEST a_routing_group_rule_may_carry_an_answer(void)
{
    firc_group_t *g = answer_group("nwg0", "domain", "nas.home", "10.8.0.5");
    ASSERT(g != NULL);
    const char *field = NULL;
    size_t idx = 0;
    ASSERT_EQ(NULL, firc_group_hosts_check(g, &field, &idx));
    firc_group_free(g);
    PASS();
}

TEST an_answer_in_a_block_dns_or_blackhole_group_is_refused(void)
{
    static const char *const ifaces[] = {"block", "dns", "blackhole"};
    for (size_t i = 0; i < sizeof(ifaces) / sizeof(ifaces[0]); i++) {
        firc_group_t *g = answer_group(ifaces[i], "domain", "nas.home", "10.8.0.5");
        ASSERT(g != NULL);
        const char *field = NULL;
        size_t idx = 0;
        const char *why = firc_group_hosts_check(g, &field, &idx);
        ASSERT_STR_EQm(ifaces[i], "answer is not for a rule of a group whose interface is block, dns or blackhole",
                       why != NULL ? why : "(null)");
        ASSERT_STR_EQm(ifaces[i], "answer", field);
        ASSERT_EQm(ifaces[i], 0u, (unsigned)idx);
        firc_group_free(g);
    }
    PASS();
}

TEST a_subnet_rule_with_an_answer_is_refused(void)
{
    static const char *const types[] = {"subnet", "subnet6"};
    static const char *const texts[] = {"10.0.0.0/8", "fd00::/8"};
    for (size_t i = 0; i < 2; i++) {
        firc_group_t *g = answer_group("nwg0", types[i], texts[i], "10.8.0.5");
        ASSERT(g != NULL);
        const char *field = NULL;
        size_t idx = 0;
        const char *why = firc_group_hosts_check(g, &field, &idx);
        ASSERT_STR_EQm(types[i], "a subnet rule has no answer", why != NULL ? why : "(null)");
        ASSERT_STR_EQm(types[i], "type", field);
        ASSERT_EQm(types[i], 0u, (unsigned)idx);
        firc_group_free(g);
    }
    PASS();
}

TEST a_sink_answer_in_a_routing_group_is_refused(void)
{
    static const char *const sinks[] = {"127.0.0.5", "0.0.0.0", "::1", "::ffff:127.0.0.1"};
    for (size_t i = 0; i < sizeof(sinks) / sizeof(sinks[0]); i++) {
        firc_group_t *g = answer_group("nwg0", "domain", "nas.home", sinks[i]);
        ASSERT(g != NULL);
        const char *field = NULL;
        size_t idx = 0;
        const char *why = firc_group_hosts_check(g, &field, &idx);
        ASSERT_STR_EQm(sinks[i], "a sink address cannot be the answer of a routing group", why != NULL ? why : "(null)");
        ASSERT_STR_EQm(sinks[i], "answer", field);
        ASSERT_EQm(sinks[i], 0u, (unsigned)idx);
        firc_group_free(g);
    }
    PASS();
}

TEST a_sink_answer_in_a_hosts_group_is_accepted(void)
{
    static const char *const sinks[] = {"127.0.0.5", "0.0.0.0", "::1", "::ffff:127.0.0.1"};
    for (size_t i = 0; i < sizeof(sinks) / sizeof(sinks[0]); i++) {
        firc_group_t *g = answer_group("hosts", "domain", "nas.home", sinks[i]);
        ASSERT(g != NULL);
        const char *field = NULL;
        size_t idx = 0;
        ASSERT_EQm(sinks[i], NULL, firc_group_hosts_check(g, &field, &idx));
        firc_group_free(g);
    }
    PASS();
}

TEST a_cname_answer_in_a_routing_group_is_accepted(void)
{
    firc_group_t *g = answer_group("nwg0", "domain", "nas.home", "Gateway.Home.");
    ASSERT(g != NULL);
    const char *field = NULL;
    size_t idx = 0;
    ASSERT_EQ(NULL, firc_group_hosts_check(g, &field, &idx));
    firc_group_free(g);
    PASS();
}

TEST a_malformed_answer_in_a_routing_group_is_refused(void)
{
    static const char *const bad[] = {"tv..lan", "10.0.0 .1", "host.123"};
    static const char *const why[] = {NULL, "an answer holds no spaces", "a name answer cannot end in a number"};
    for (size_t i = 0; i < 3; i++) {
        firc_hosts_value_t v;
        const char *expect = NULL;
        ASSERT(!firc_hosts_value_parse(bad[i], &v, &expect));
        if (why[i] != NULL) { ASSERT_STR_EQm(bad[i], why[i], expect); }
        firc_group_t *g = answer_group("nwg0", "domain", "nas.home", bad[i]);
        ASSERT(g != NULL);
        const char *field = NULL;
        size_t idx = 0;
        const char *got = firc_group_hosts_check(g, &field, &idx);
        ASSERT_STR_EQm(bad[i], expect, got != NULL ? got : "(null)");
        ASSERT_STR_EQm(bad[i], "answer", field);
        ASSERT_EQm(bad[i], 0u, (unsigned)idx);
        firc_group_free(g);
    }
    PASS();
}

int main(int argc, char **argv)
{
    GREATEST_MAIN_BEGIN();
    RUN_TEST(the_mark_is_written_masked);
    RUN_TEST(the_masquerade_matches_the_mark_and_the_interface);
    RUN_TEST(a_blackhole_group_gets_no_masquerade);
    RUN_TEST(a_block_group_gets_no_masquerade);
    RUN_TEST(a_group_drops_its_marked_flow_leaving_by_another_interface);
    RUN_TEST(a_blackhole_group_drops_its_marked_flow_by_every_interface);
    RUN_TEST(a_block_group_drops_its_marked_flow_by_every_interface);
    RUN_TEST(every_group_shares_one_dispatch_chain_and_one_jump);
    RUN_TEST(the_connmark_rule_keenetic_needs_is_still_emitted);
    RUN_TEST(every_chunk_a_group_holds_becomes_a_rule);
    RUN_TEST(the_v6_table_gets_the_same_rules_with_v6_chunks);
    RUN_TEST(a_subnet_rule_is_a_static_mark_rule_in_the_groups_chain);
    RUN_TEST(a_subnet_rule_with_a_protocol_marks_that_protocol_only);
    RUN_TEST(bare_prefixes_become_one_set_rule_pair_per_family);
    RUN_TEST(a_selector_group_s_bare_prefixes_are_one_jump);
    RUN_TEST(a_protocol_rule_and_a_slash_zero_stay_rules);
    RUN_TEST(a_group_with_no_bare_prefix_names_no_set);
    RUN_TEST(a_rewrite_drops_a_removed_prefix_and_keeps_one_jump);
    RUN_TEST(prefixes_set_on_the_object_reach_both_engines);
    RUN_TEST(the_chunk_rules_come_from_the_snapshot_the_object_is_given);
    RUN_TEST(a_subnet_rule_leaves_other_groups_fake_addresses_alone);
    RUN_TEST(a_group_with_no_chunks_emits_no_chunk_rules);
    RUN_TEST(a_group_without_a_selector_marks_its_chunks_as_before);
    RUN_TEST(a_selector_group_jumps_from_each_chunk_to_its_devices_chain);
    RUN_TEST(a_selector_group_s_subnet_rule_jumps_to_its_devices_chain);
    RUN_TEST(a_group_without_a_selector_keeps_its_subnet_mark_and_connmark);
    RUN_TEST(everyone_except_a_denied_address_is_one_return_and_one_mark);
    RUN_TEST(a_policy_is_matched_by_its_mark_outside_firc_s_bits);
    RUN_TEST(each_family_gets_its_own_sources);
    RUN_TEST(a_whole_family_entry_is_written_without_a_source);
    RUN_TEST(an_allow_list_that_renders_nothing_marks_nobody);
    RUN_TEST(devices_set_on_the_object_reach_the_pass);
    RUN_TEST(subnets_and_devices_set_on_the_object_jump_together);
    RUN_TEST(a_source_is_compared_by_what_it_renders);
    RUN_TEST(a_narrowing_render_is_a_gained_deny_or_a_lost_allow);
    RUN_TEST(a_chain_that_marked_nobody_cannot_narrow);
    RUN_TEST(push_doubles_its_room_and_keeps_the_duplicate_scan);
    RUN_TEST(a_subnet_set_narrows_only_when_a_prefix_loses_all_cover);
    RUN_TEST(a_link_reports_the_prefixes_it_holds);
    RUN_TEST(bare_is_no_protocol_and_a_length);
    RUN_TEST(bare_lists_are_sorted_unique_and_per_family);
    RUN_TEST(a_link_prints_its_bare_prefixes_when_it_takes_them);
    RUN_TEST(a_link_says_whether_its_subnets_changed);
    RUN_TEST(a_print_is_the_same_for_the_same_set_in_any_input_order);
    RUN_TEST(a_print_of_v6_prefixes_hashes_all_sixteen_bytes);
    RUN_TEST(a_print_differs_for_one_swapped_prefix_of_equal_count);
    RUN_TEST(the_print_of_one_prefix_is_this_number);
    RUN_TEST(set_names_are_chain_letter_family);
    RUN_TEST(a_chain_too_long_for_a_set_name_is_refused);
    RUN_TEST(a_link_names_its_chain);
    RUN_TEST(a_wan_is_returned_for_after_the_chunks_and_before_the_subnets);
    RUN_TEST(a_group_without_subnet_rules_has_no_wan_return);
    RUN_TEST(a_wide_rule_marks_after_the_returns_for_the_networks_it_holds);
    RUN_TEST(the_guard_drops_what_the_group_would_have_marked);
    RUN_TEST(every_packet_is_sealed_anew_ahead_of_the_groups);
    RUN_TEST(the_seal_comes_before_rules_that_were_there);
    RUN_TEST(a_kernel_that_cannot_seal_gets_no_guard);
    RUN_TEST(a_link_takes_its_set_print_anew_when_the_networks_move);
    RUN_TEST(the_router_s_networks_are_its_lan_prefixes);
    RUN_TEST(at_the_cap_lan_networks_go_first_and_each_family_keeps_room);
    RUN_TEST(a_selector_a_blackhole_and_a_list_group_return_for_a_wan_too);
    RUN_TEST(a_list_group_accepts_and_masquerades_through_every_entry);
    RUN_TEST(the_egress_subchain_returns_only_listed_interfaces);
    RUN_TEST(a_one_entry_group_keeps_its_single_egress_rule);
    RUN_TEST(a_routing_group_rule_may_carry_an_answer);
    RUN_TEST(an_answer_in_a_block_dns_or_blackhole_group_is_refused);
    RUN_TEST(a_subnet_rule_with_an_answer_is_refused);
    RUN_TEST(a_sink_answer_in_a_routing_group_is_refused);
    RUN_TEST(a_sink_answer_in_a_hosts_group_is_accepted);
    RUN_TEST(a_cname_answer_in_a_routing_group_is_accepted);
    RUN_TEST(a_malformed_answer_in_a_routing_group_is_refused);
    GREATEST_MAIN_END();
}
