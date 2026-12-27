#include "greatest.h"

#include <stdlib.h>
#include <string.h>

#include "fake_iptables.h"
#include "fake_xtables.h"
#include "firc/keepmark.h"
#include "firc/netfilter_cleaner.h"

typedef struct {
    firc_fake_ipt_t *fake;
    firc_ipt_t *ipt;
} rig_t;

static const char *const k_ttl[] = {"-j", "_NDM_PREROUTING_TTL"};
static const char *const k_alias[] = {"-j", "_NDM_HOTSPOT_PREROUTING_MANG"};
static const char *const k_policy[] = {"-j", "_NDM_HOTSPOT_PREROUTING_MANGL"};
static const char *const k_last[] = {"-i", "ppp0", "-j", "ACCEPT"};
static const char *const k_stamp[] = {"-i", "br0", "-j", "CONNMARK", "--save-mark"};
static const char *const k_jump[] = {"-m", "connmark", "--mark", "0x40000000/0x40000000", "-j", "FIRC_KEEP"};
static const char *const k_no_group[] = {"-m", "connmark", "--mark", "0x40000000/0x40ff0000", "-j", "RETURN"};
static const char *const k_undo[] = {"-j", "MARK", "--set-xmark", "0x0/0xffffffff"};
static const char *const k_answer[] = {"-m", "conntrack", "--ctdir", "REPLY", "-j", "ACCEPT"};
static const char *const k_restore[] = {"-j",       "CONNMARK",   "--restore-mark", "--nfmask",
                                        "0xffffffff", "--ctmask", "0xbf00ffff"};
static const char *const k_groups[] = {"-j", "FIRC_GROUPS"};
static const char *const k_first[] = {"-j", "FIRC_a"};
static const char *const k_second[] = {"-j", "FIRC_b"};
static const char *const k_marked[] = {"-m", "mark", "--mark", "0x40000000/0x40000000", "-j", "ACCEPT"};
static const char *const k_done[] = {"-j", "ACCEPT"};

static bool parts_are(const firc_ipt_rule_t *rule, const char *const *want, size_t n) {
    if (rule->n_parts != n) { return false; }
    for (size_t i = 0; i < n; i++) {
        if (strcmp(rule->parts[i], want[i]) != 0) { return false; }
    }
    return true;
}

static bool rename_chain(rig_t *r, const char *from, const char *to) {
    firc_xt_info_t info;
    uint8_t *blob = NULL;
    if (!firc_fake_xt_blob(firc_fake_ipt_xt(r->fake), "mangle", &info, &blob)) { return false; }
    size_t found = 0;
    for (size_t i = 0; i + 30 <= info.size; i++) {
        if (strncmp((const char *)blob + i, from, 30) != 0) { continue; }
        memset(blob + i, 0, 30);
        memcpy(blob + i, to, strlen(to));
        found++;
    }
    bool ok = found == 1 && firc_fake_xt_load(firc_fake_ipt_xt(r->fake), "mangle", &info, blob);
    free(blob);
    return ok;
}

static bool rig_up(rig_t *r, bool firmware) {
    r->fake = firc_fake_ipt_new(FIRC_IPT_PROTO_IPV4);
    const char *const *stamp[] = {k_stamp};
    const size_t stamp_len[] = {5};
    const char *const *rules[] = {k_ttl, k_alias, k_last};
    const size_t lens[] = {2, 2, 4};
    const char *const *bare[] = {k_last};
    const size_t bare_len[] = {4};
    firc_err_t err = FIRC_OK;
    if (firmware) {
        err = firc_fake_ipt_set_initial_rules(r->fake, "mangle", "_NDM_PREROUTING_TTL", stamp, stamp_len, 1);
        if (err == FIRC_OK) {
            err = firc_fake_ipt_set_initial_rules(r->fake, "mangle", k_alias[1], stamp, stamp_len, 1);
        }
        if (err == FIRC_OK) { err = firc_fake_ipt_set_initial_rules(r->fake, "mangle", "PREROUTING", rules, lens, 3); }
        if (err == FIRC_OK && !rename_chain(r, k_alias[1], k_policy[1])) { err = FIRC_ERR_IO; }
    } else {
        err = firc_fake_ipt_set_initial_rules(r->fake, "mangle", "PREROUTING", bare, bare_len, 1);
    }
    r->ipt = firc_ipt_new(firc_fake_ipt_as_xt(r->fake), "FIRC_");
    return err == FIRC_OK && r->ipt != NULL;
}

static firc_err_t write_pass(rig_t *r, const char *groups, bool full) {
    firc_err_t err = firc_netfilter_register_base_chains(r->ipt, NULL);
    for (const char *g = groups; err == FIRC_OK && *g != '\0'; g++) {
        const char chain[] = {'F', 'I', 'R', 'C', '_', *g, '\0'};
        err = firc_ipt_register_chain_override(r->ipt, "mangle", chain);
        if (err == FIRC_OK) { err = firc_keepmark_add_group(r->ipt, chain); }
    }
    if (err == FIRC_OK) { err = firc_keepmark_build_rules(r->ipt); }
    if (err != FIRC_OK) {
        firc_ipt_discard(r->ipt);
        return err;
    }
    return full ? firc_ipt_commit_full(r->ipt) : firc_ipt_commit(r->ipt);
}

static size_t rules_of(rig_t *r, const char *chain, firc_ipt_rule_t *const **rules) {
    size_t n = 0;
    return firc_fake_ipt_get_rules(r->fake, "mangle", chain, rules, &n) ? n : 0;
}

static bool guards_the_policy_chain(rig_t *r) {
    firc_ipt_rule_t *const *v = NULL;
    return rules_of(r, "PREROUTING", &v) == 5 && parts_are(v[0], k_ttl, 2) && parts_are(v[1], k_jump, 6) &&
           parts_are(v[2], k_policy, 2) && parts_are(v[3], k_last, 4) && parts_are(v[4], k_groups, 2);
}

TEST a_marked_flow_is_decided_again_ahead_of_the_policy_chain(void) {
    rig_t r;
    ASSERT(rig_up(&r, true));
    ASSERT_EQ(FIRC_OK, write_pass(&r, "ab", false));
    firc_ipt_rule_t *const *v = NULL;
    ASSERT_EQ_FMT((size_t)6, rules_of(&r, "FIRC_KEEP", &v), "%zu");
    ASSERT(parts_are(v[0], k_no_group, 6));
    ASSERT(parts_are(v[1], k_answer, 6));
    ASSERT(parts_are(v[2], k_restore, 7));
    ASSERT(parts_are(v[3], k_groups, 2));
    ASSERT(parts_are(v[4], k_marked, 6));
    ASSERT(parts_are(v[5], k_undo, 4));
    ASSERT(guards_the_policy_chain(&r));
    ASSERT_EQ(FIRC_OK, write_pass(&r, "ab", true));
    ASSERT(guards_the_policy_chain(&r));
    firc_ipt_free(r.ipt);
    PASS();
}

TEST groups_are_asked_in_the_order_of_the_last_pass(void) {
    rig_t r;
    ASSERT(rig_up(&r, true));
    ASSERT_EQ(FIRC_OK, write_pass(&r, "ab", false));
    firc_ipt_rule_t *const *v = NULL;
    ASSERT_EQ_FMT((size_t)2, rules_of(&r, "FIRC_GROUPS", &v), "%zu");
    ASSERT(parts_are(v[0], k_first, 2) && parts_are(v[1], k_second, 2));
    ASSERT_EQ(FIRC_OK, write_pass(&r, "ba", false));
    ASSERT_EQ_FMT((size_t)2, rules_of(&r, "FIRC_GROUPS", &v), "%zu");
    ASSERT(parts_are(v[0], k_second, 2) && parts_are(v[1], k_first, 2));
    ASSERT_EQ(FIRC_OK, write_pass(&r, "a", false));
    ASSERT_EQ_FMT((size_t)1, rules_of(&r, "FIRC_GROUPS", &v), "%zu");
    ASSERT(guards_the_policy_chain(&r));
    firc_ipt_free(r.ipt);
    PASS();
}

TEST a_jump_left_behind_the_policy_chain_moves_ahead_of_it(void) {
    for (int full = 0; full < 2; full++) {
        rig_t r;
        ASSERT(rig_up(&r, true));
        ASSERT_EQ(FIRC_OK, write_pass(&r, "a", false));
        const char *const *late[] = {k_ttl, k_alias, k_jump, k_last};
        const size_t lens[] = {2, 2, 6, 4};
        ASSERT(rename_chain(&r, k_policy[1], k_alias[1]));
        ASSERT_EQ(FIRC_OK, firc_fake_ipt_set_initial_rules(r.fake, "mangle", "PREROUTING", late, lens, 4));
        ASSERT(rename_chain(&r, k_alias[1], k_policy[1]));
        ASSERT_EQ(FIRC_OK, write_pass(&r, "ab", full == 1));
        ASSERT(guards_the_policy_chain(&r));
        firc_ipt_free(r.ipt);
    }
    PASS();
}

TEST a_router_without_the_policy_chain_gets_no_jump(void) {
    rig_t r;
    ASSERT(rig_up(&r, false));
    ASSERT_EQ(FIRC_OK, write_pass(&r, "a", true));
    firc_ipt_rule_t *const *v = NULL;
    ASSERT_EQ_FMT((size_t)2, rules_of(&r, "PREROUTING", &v), "%zu");
    ASSERT(parts_are(v[0], k_last, 4) && parts_are(v[1], k_groups, 2));
    firc_ipt_free(r.ipt);
    PASS();
}

TEST a_jump_goes_with_the_firmware_s_chain(void) {
    rig_t r;
    ASSERT(rig_up(&r, true));
    ASSERT_EQ(FIRC_OK, write_pass(&r, "a", false));
    const char *const *bare[] = {k_ttl, k_jump, k_last};
    const size_t lens[] = {2, 6, 4};
    ASSERT_EQ(FIRC_OK, firc_fake_ipt_set_initial_rules(r.fake, "mangle", "PREROUTING", bare, lens, 3));
    ASSERT_EQ(FIRC_OK, write_pass(&r, "ab", false));
    firc_ipt_rule_t *const *v = NULL;
    ASSERT_EQ_FMT((size_t)3, rules_of(&r, "PREROUTING", &v), "%zu");
    ASSERT(parts_are(v[0], k_ttl, 2) && parts_are(v[1], k_last, 4) && parts_are(v[2], k_groups, 2));
    firc_ipt_free(r.ipt);
    PASS();
}

TEST copies_of_the_jump_come_down_to_one_ahead_of_the_policy_chain(void) {
    rig_t r;
    ASSERT(rig_up(&r, true));
    ASSERT_EQ(FIRC_OK, write_pass(&r, "a", false));
    ASSERT(rename_chain(&r, k_policy[1], k_alias[1]));
    const char *const *twice[] = {k_jump, k_ttl, k_alias, k_jump, k_last};
    const size_t lens[] = {6, 2, 2, 6, 4};
    ASSERT_EQ(FIRC_OK, firc_fake_ipt_set_initial_rules(r.fake, "mangle", "PREROUTING", twice, lens, 5));
    ASSERT(rename_chain(&r, k_alias[1], k_policy[1]));
    ASSERT_EQ(FIRC_OK, write_pass(&r, "ab", false));
    ASSERT(guards_the_policy_chain(&r));
    firc_ipt_free(r.ipt);
    PASS();
}

TEST a_pass_with_no_group_drops_the_chains_and_the_jumps(void) {
    rig_t r;
    ASSERT(rig_up(&r, true));
    ASSERT_EQ(FIRC_OK, write_pass(&r, "a", false));
    ASSERT_EQ(FIRC_OK, write_pass(&r, "", false));
    ASSERT_FALSE(firc_fake_ipt_chain_exists(r.fake, "mangle", "FIRC_KEEP"));
    ASSERT_FALSE(firc_fake_ipt_chain_exists(r.fake, "mangle", "FIRC_GROUPS"));
    firc_ipt_rule_t *const *v = NULL;
    ASSERT_EQ_FMT((size_t)3, rules_of(&r, "PREROUTING", &v), "%zu");
    firc_ipt_free(r.ipt);
    PASS();
}

TEST a_bad_call_is_refused(void) {
    rig_t r;
    ASSERT(rig_up(&r, true));
    ASSERT_EQ(FIRC_ERR_INVAL, firc_keepmark_build_rules(NULL));
    ASSERT_EQ(FIRC_ERR_INVAL, firc_keepmark_add_group(r.ipt, NULL));
    ASSERT_EQ(FIRC_OK, firc_ipt_register_chain_patch(r.ipt, "mangle", "PREROUTING"));
    ASSERT_EQ(FIRC_ERR_INVAL, firc_ipt_insert_before(r.ipt, "mangle", "PREROUTING", NULL, k_done, 2));
    ASSERT_EQ(FIRC_ERR_INVAL, firc_ipt_insert_before(r.ipt, "mangle", "PREROUTING",
                                                    "a_chain_name_of_thirty_two_bytes", k_done, 2));
    firc_ipt_free(r.ipt);
    PASS();
}

GREATEST_MAIN_DEFS();

int main(int argc, char **argv) {
    GREATEST_MAIN_BEGIN();
    RUN_TEST(a_marked_flow_is_decided_again_ahead_of_the_policy_chain);
    RUN_TEST(groups_are_asked_in_the_order_of_the_last_pass);
    RUN_TEST(a_jump_left_behind_the_policy_chain_moves_ahead_of_it);
    RUN_TEST(a_router_without_the_policy_chain_gets_no_jump);
    RUN_TEST(a_jump_goes_with_the_firmware_s_chain);
    RUN_TEST(copies_of_the_jump_come_down_to_one_ahead_of_the_policy_chain);
    RUN_TEST(a_pass_with_no_group_drops_the_chains_and_the_jumps);
    RUN_TEST(a_bad_call_is_refused);
    GREATEST_MAIN_END();
}
