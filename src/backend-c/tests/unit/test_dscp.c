#include "greatest.h"

#include <netinet/in.h>
#include <stdlib.h>
#include <string.h>

#include "fake_iptables.h"
#include "fake_xtables.h"
#include "firc/dscp.h"
#include "firc/keepmark.h"
#include "firc/netfilter_cleaner.h"
#include "firc/seal.h"

#define F5 "0x40050000/0x40ff0000"
#define F6 "0x40060000/0x40ff0000"
#define SAVE " -j CONNMARK --save-mark --nfmask 0x40ff0000 --ctmask 0x40ff0000"
#define FREE "-m mark ! --mark 0x40000000/0x40000000 "

static const firc_nf_wans_t k_wans = {.name = {"ppp0"}, .n = 1};
static const firc_nf_nets_t k_nets = {
    .v = {{.family = 4, .cidr = 24, .addr = {192, 168, 5, 0}}, {.family = 6, .cidr = 64, .addr = {0xfd, 0x10, 0, 1}}},
    .n = 2,
};

static bool chain_is(firc_fake_ipt_t *f, const char *table, const char *chain, const char *const *want, size_t n_want) {
    firc_ipt_rule_t *const *rules = NULL;
    size_t n = 0;
    if (!firc_fake_ipt_get_rules(f, table, chain, &rules, &n) || n != n_want) { return false; }
    for (size_t i = 0; i < n; i++) {
        char *text = firc_ipt_rule_string(rules[i]);
        bool same = text != NULL && strcmp(text, want[i]) == 0;
        if (!same) { fprintf(stderr, "%s %s %zu: %s\n", table, chain, i, text != NULL ? text : "-"); }
        free(text);
        if (!same) { return false; }
    }
    return true;
}

static firc_ipt_t *engine(firc_ipt_proto_t proto, bool addrtype, firc_fake_ipt_t **f) {
    *f = firc_fake_ipt_new(proto);
    firc_fake_xt_add_raw(firc_fake_ipt_xt(*f));
    if (!addrtype) { firc_fake_xt_lack(firc_fake_ipt_xt(*f), false, "addrtype", 1); }
    firc_xt_t *xt = firc_fake_ipt_as_xt(*f);
    (void)firc_xt_probe(xt);
    firc_xt_probe_seal(xt);
    firc_ipt_t *ipt = firc_ipt_new(xt, "FIRC_");
    if (ipt != NULL) {
        firc_netfilter_register_base_chains(proto == FIRC_IPT_PROTO_IPV4 ? ipt : NULL,
                                            proto == FIRC_IPT_PROTO_IPV6 ? ipt : NULL);
    }
    return ipt;
}

static firc_err_t write_pass(firc_ipt_t *ipt, const firc_dscp_group_t *g, size_t n) {
    static const char *const chains[] = {"FIRC_a", "FIRC_b", "FIRC_bD"};
    firc_err_t err = firc_dscp_build_rules(ipt, g, n, &k_wans, &k_nets);
    for (size_t i = 0; err == FIRC_OK && i < 3; i++) {
        err = firc_ipt_register_chain_override(ipt, "mangle", chains[i]);
        if (err == FIRC_OK && i < 2) { err = firc_keepmark_add_group(ipt, chains[i]); }
    }
    return err == FIRC_OK ? firc_ipt_commit(ipt) : err;
}

TEST a_marked_packet_is_taken_ahead_of_every_group(void) {
    static const firc_dscp_group_t g[] = {
        {.chain = "FIRC_b", .mark = 0x40060000u, .with_devices = true, .values = UINT64_C(1) << 8},
        {.chain = "FIRC_a", .mark = 0x40050000u, .values = UINT64_C(1) << 1 | UINT64_C(1) << 63},
    };
    static const char *const pre[] = {"-j FIRC_GROUPS"};
    static const char *const groups[] = {
        "-j FIRC_DSCP",
        "-m mark --mark " F6 " -j RETURN",
        "-m mark --mark " F5 " -j RETURN",
        "-j FIRC_a",
        "-j FIRC_b",
    };
    for (size_t i = 0; i < 2; i++) {
        const char *const want[] = {
            "-m conntrack --ctdir REPLY -j RETURN",
            "-m connmark --mark " F6 " -j FIRC_bD",
            "-m connmark --mark " F5 " -j MARK --set-xmark " F5,
            "-m conntrack --ctstatus CONFIRMED -j RETURN", "-m conntrack --ctstate INVALID -j RETURN",
            "-i ppp0 -j RETURN",
            "-m addrtype --dst-type LOCAL -j RETURN",
            i == 0 ? "-d 192.168.5.0/24 -j RETURN" : "-d fd10:1::/64 -j RETURN",
            FREE "-m dscp --dscp 0x08 -j FIRC_bD",
            FREE "-m dscp --dscp 0x01 -j MARK --set-xmark " F5,
            "-m dscp --dscp 0x01" SAVE,
            FREE "-m dscp --dscp 0x3f -j MARK --set-xmark " F5,
            "-m dscp --dscp 0x3f" SAVE,
        };
        firc_fake_ipt_t *f = NULL;
        firc_ipt_t *ipt = engine(i == 0 ? FIRC_IPT_PROTO_IPV4 : FIRC_IPT_PROTO_IPV6, true, &f);
        ASSERT_EQ(FIRC_OK, write_pass(ipt, g, 2));
        ASSERT(chain_is(f, "mangle", "PREROUTING", pre, 1));
        ASSERT(chain_is(f, "mangle", "FIRC_GROUPS", groups, 5));
        ASSERT(chain_is(f, "mangle", "FIRC_DSCP", want, 13));
        firc_ipt_free(ipt);
    }
    PASS();
}

TEST without_addrtype_the_chain_has_no_local_return(void) {
    static const firc_dscp_group_t g[] = {{.chain = "FIRC_b", .mark = 0x40060000u, .with_devices = true, .values = 2}};
    static const char *const want[] = {
        "-m conntrack --ctdir REPLY -j RETURN", "-m connmark --mark " F6 " -j FIRC_bD",
        "-m conntrack --ctstatus CONFIRMED -j RETURN", "-m conntrack --ctstate INVALID -j RETURN", "-i ppp0 -j RETURN", "-d 192.168.5.0/24 -j RETURN",
        FREE "-m dscp --dscp 0x01 -j FIRC_bD",
    };
    firc_fake_ipt_t *f = NULL;
    firc_ipt_t *ipt = engine(FIRC_IPT_PROTO_IPV4, false, &f);
    ASSERT_EQ(FIRC_OK, write_pass(ipt, g, 1));
    ASSERT(chain_is(f, "mangle", "FIRC_DSCP", want, 7));
    firc_ipt_free(ipt);
    PASS();
}

TEST no_dscp_group_stages_nothing(void) {
    static const char *const groups[] = {"-j FIRC_a", "-j FIRC_b"};
    firc_fake_ipt_t *f = NULL;
    firc_ipt_t *ipt = engine(FIRC_IPT_PROTO_IPV4, true, &f);
    ASSERT_EQ(FIRC_OK, write_pass(ipt, NULL, 0));
    ASSERT(chain_is(f, "mangle", "FIRC_GROUPS", groups, 2));
    char *text = firc_fake_ipt_print(f, "mangle");
    ASSERT(text != NULL && strstr(text, "FIRC_DSCP") == NULL);
    free(text);
    firc_ipt_free(ipt);
    PASS();
}

static firc_err_t write_guard(firc_ipt_t *ipt, const firc_ipv4_subnet_t *v4, size_t n4, uint64_t values) {
    firc_err_t err = firc_seal_build_rules(ipt);
    if (err == FIRC_OK) {
        err = firc_ipset_to_link_build_guard(ipt, "FIRC_a", NULL, "a", v4, n4, NULL, 0, &k_nets, 0x40050000u, values);
    }
    return err == FIRC_OK ? firc_ipt_commit(ipt) : err;
}

TEST the_guard_holds_marked_packets_and_the_group_s_connections(void) {
    static const firc_ipv4_subnet_t v4[] = {{.addr = {172, 16, 0, 0}, .cidr = 12, .proto = IPPROTO_TCP}};
    static const char *const alone[] = {
        "-m conntrack --ctstate DNAT -j RETURN", "-m connmark --mark " F5 " -j DROP",
        "-m conntrack --ctstatus CONFIRMED -j RETURN", "-m conntrack --ctstate INVALID -j RETURN", "-d fd10:1::/64 -j RETURN", "-m dscp --dscp 0x2e -j DROP",
    };
    static const char *const beside[] = {
        "-m conntrack --ctstate DNAT -j RETURN", "-m connmark --mark " F5 " -j DROP", "-d 172.16.0.0/12 -p tcp -j DROP",
        "-m conntrack --ctstatus CONFIRMED -j RETURN", "-m conntrack --ctstate INVALID -j RETURN", "-d 192.168.5.0/24 -j RETURN", "-m dscp --dscp 0x2e -j DROP",
    };
    firc_fake_ipt_t *f4 = NULL, *f6 = NULL;
    firc_ipt_t *ipt4 = engine(FIRC_IPT_PROTO_IPV4, true, &f4), *ipt6 = engine(FIRC_IPT_PROTO_IPV6, true, &f6);
    ASSERT_EQ(FIRC_OK, write_guard(ipt4, v4, 1, UINT64_C(1) << 46));
    ASSERT_EQ(FIRC_OK, write_guard(ipt6, v4, 1, UINT64_C(1) << 46));
    ASSERT(chain_is(f4, "raw_out", "FIRC_aG", beside, 7));
    ASSERT(chain_is(f6, "raw_out", "FIRC_aG", alone, 6));
    firc_ipt_free(ipt4);
    firc_ipt_free(ipt6);
    PASS();
}

SUITE(dscp_suite) {
    RUN_TEST(a_marked_packet_is_taken_ahead_of_every_group);
    RUN_TEST(without_addrtype_the_chain_has_no_local_return);
    RUN_TEST(no_dscp_group_stages_nothing);
    RUN_TEST(the_guard_holds_marked_packets_and_the_group_s_connections);
}

GREATEST_MAIN_DEFS();

int main(int argc, char **argv) {
    GREATEST_MAIN_BEGIN();
    RUN_SUITE(dscp_suite);
    GREATEST_MAIN_END();
}
