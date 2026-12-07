#include "greatest.h"

#include <string.h>

#include "fake_iptables.h"
#include "firc/localmark.h"
#include "firc/netfilter_cleaner.h"

typedef struct {
    firc_fake_ipt_t *fake;
    firc_ipt_t *ipt;
} rig_t;

static const char *const k_foreign[] = {"-o", "ppp0", "-j", "ACCEPT"};
static const char *const k_jump[] = {"-j", "FIRC_LOCAL"};
static const char *const k_zapret_mark[] = {"-m", "mark", "--mark", "0x40000000/0x40ff0000", "-j", "RETURN"};
static const char *const k_save[] = {"-m", "mark", "--mark", "0x40000000/0x40000000", "-j", "CONNMARK", "--save-mark",
                                     "--nfmask", "0x40ff0000", "--ctmask", "0x40ff0000"};
static const char *const k_marked[] = {"-m", "mark", "!", "--mark", "0x0/0x40ff0000", "-j", "RETURN"};
static const char *const k_zapret_ct[] = {"-m", "connmark", "--mark", "0x40000000/0x40ff0000", "-j", "RETURN"};
static const char *const k_restore[] = {"-m", "conntrack", "--ctdir", "ORIGINAL", "-m", "connmark", "--mark",
                                        "0x40000000/0x40000000", "-j", "CONNMARK", "--restore-mark", "--nfmask",
                                        "0x40ff0000", "--ctmask", "0x40ff0000"};

static bool rig_up(rig_t *r, firc_ipt_proto_t fam) {
    r->fake = firc_fake_ipt_new(fam);
    const char *const *rules[1] = {k_foreign};
    size_t lens[1] = {4};
    firc_fake_ipt_set_initial_rules(r->fake, "mangle", "OUTPUT", rules, lens, 1);
    r->ipt = firc_ipt_new(firc_fake_ipt_as_xt(r->fake), "FIRC_");
    return r->ipt != NULL;
}

static void rig_down(rig_t *r) { firc_ipt_free(r->ipt); }

static firc_err_t write_pass(rig_t *r, bool keep) {
    bool v6 = firc_ipt_proto(r->ipt) == FIRC_IPT_PROTO_IPV6;
    firc_err_t err = v6 ? firc_netfilter_register_base_chains(NULL, r->ipt) : firc_netfilter_register_base_chains(r->ipt, NULL);
    if (err == FIRC_OK && keep) { err = firc_localmark_build_rules(r->ipt, "FIRC_"); }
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

static enum greatest_test_res keeps_the_field_on_the_connection_in(firc_ipt_proto_t fam) {
    rig_t r;
    ASSERT(rig_up(&r, fam));
    ASSERT_EQ(FIRC_OK, write_pass(&r, true));
    firc_ipt_rule_t *const *rules = NULL;
    size_t n = 0;
    ASSERT(firc_fake_ipt_get_rules(r.fake, "mangle", "FIRC_LOCAL", &rules, &n));
    ASSERT_EQ_FMT((size_t)5, n, "%zu");
    ASSERT(parts_are(rules[0], k_zapret_mark, 6));
    ASSERT(parts_are(rules[1], k_save, 11));
    ASSERT(parts_are(rules[2], k_marked, 7));
    ASSERT(parts_are(rules[3], k_zapret_ct, 6));
    ASSERT(parts_are(rules[4], k_restore, 15));
    ASSERT(firc_fake_ipt_get_rules(r.fake, "mangle", "OUTPUT", &rules, &n));
    ASSERT_EQ_FMT((size_t)2, n, "%zu");
    ASSERT(parts_are(rules[0], k_jump, 2));
    ASSERT(parts_are(rules[1], k_foreign, 4));
    rig_down(&r);
    PASS();
}

TEST v4_saves_and_restores_the_field_jumped_from_output(void) {
    return keeps_the_field_on_the_connection_in(FIRC_IPT_PROTO_IPV4);
}

TEST v6_saves_and_restores_the_field_jumped_from_output(void) {
    return keeps_the_field_on_the_connection_in(FIRC_IPT_PROTO_IPV6);
}

static enum greatest_test_res leaves_when_unstaged_in(firc_ipt_proto_t fam) {
    rig_t r;
    ASSERT(rig_up(&r, fam));
    ASSERT_EQ(FIRC_OK, write_pass(&r, true));
    ASSERT(firc_fake_ipt_chain_exists(r.fake, "mangle", "FIRC_LOCAL"));
    ASSERT_EQ(FIRC_OK, write_pass(&r, false));
    ASSERT_FALSE(firc_fake_ipt_chain_exists(r.fake, "mangle", "FIRC_LOCAL"));
    firc_ipt_rule_t *const *rules = NULL;
    size_t n = 0;
    ASSERT(firc_fake_ipt_get_rules(r.fake, "mangle", "OUTPUT", &rules, &n));
    ASSERT_EQ_FMT((size_t)1, n, "%zu");
    ASSERT(parts_are(rules[0], k_foreign, 4));
    rig_down(&r);
    PASS();
}

TEST an_unstaged_pass_drops_the_chain_and_its_jump(void) {
    CHECK_CALL(leaves_when_unstaged_in(FIRC_IPT_PROTO_IPV4));
    return leaves_when_unstaged_in(FIRC_IPT_PROTO_IPV6);
}

TEST a_bad_call_is_refused(void) {
    rig_t r;
    ASSERT(rig_up(&r, FIRC_IPT_PROTO_IPV4));
    ASSERT_EQ(FIRC_ERR_INVAL, firc_localmark_build_rules(NULL, "FIRC_"));
    ASSERT_EQ(FIRC_ERR_INVAL, firc_localmark_build_rules(r.ipt, NULL));
    rig_down(&r);
    PASS();
}

GREATEST_MAIN_DEFS();

int main(int argc, char **argv) {
    GREATEST_MAIN_BEGIN();
    RUN_TEST(v4_saves_and_restores_the_field_jumped_from_output);
    RUN_TEST(v6_saves_and_restores_the_field_jumped_from_output);
    RUN_TEST(an_unstaged_pass_drops_the_chain_and_its_jump);
    RUN_TEST(a_bad_call_is_refused);
    GREATEST_MAIN_END();
}
