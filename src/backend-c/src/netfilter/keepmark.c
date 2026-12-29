#include "firc/keepmark.h"

#include <stdio.h>

#include "firc/mark.h"

#define CHAIN_MAX 64

static bool chain_of(const firc_ipt_t *ipt, const char *suffix, char out[CHAIN_MAX]) {
    return snprintf(out, CHAIN_MAX, "%s%s", firc_ipt_prefix(ipt), suffix) < CHAIN_MAX;
}

firc_err_t firc_keepmark_open_groups(firc_ipt_t *ipt) {
    char groups[CHAIN_MAX];
    if (ipt == NULL || !chain_of(ipt, FIRC_KEEPMARK_GROUPS_SUFFIX, groups)) { return FIRC_ERR_INVAL; }
    if (firc_ipt_staged(ipt, "mangle", groups)) { return FIRC_OK; }
    firc_err_t err = firc_ipt_register_chain_override(ipt, "mangle", groups);
    const char *jump[] = {"-j", groups};
    return err == FIRC_OK ? firc_ipt_append(ipt, "mangle", "PREROUTING", jump, 2) : err;
}

firc_err_t firc_keepmark_add_group(firc_ipt_t *ipt, const char *group_chain) {
    char groups[CHAIN_MAX];
    if (ipt == NULL || group_chain == NULL || !chain_of(ipt, FIRC_KEEPMARK_GROUPS_SUFFIX, groups)) { return FIRC_ERR_INVAL; }
    firc_err_t err = firc_keepmark_open_groups(ipt);
    if (err != FIRC_OK) { return err; }
    const char *jump[] = {"-j", group_chain};
    return firc_ipt_append(ipt, "mangle", groups, jump, 2);
}

firc_err_t firc_keepmark_build_rules(firc_ipt_t *ipt) {
    char groups[CHAIN_MAX], keep[CHAIN_MAX];
    if (ipt == NULL || !chain_of(ipt, FIRC_KEEPMARK_GROUPS_SUFFIX, groups) ||
        !chain_of(ipt, FIRC_KEEPMARK_CHAIN_SUFFIX, keep)) {
        return FIRC_ERR_INVAL;
    }
    if (!firc_ipt_staged(ipt, "mangle", groups)) { return FIRC_OK; }
    char no_group[32], handled[32], not_ours[16];
    snprintf(no_group, sizeof(no_group), "0x%x/0x%x", FIRC_MARK_HANDLED, FIRC_MARK_WRITE_MASK);
    snprintf(handled, sizeof(handled), "0x%x/0x%x", FIRC_MARK_HANDLED, FIRC_MARK_HANDLED);
    snprintf(not_ours, sizeof(not_ours), "0x%x", FIRC_MARK_POLICY_MASK);
    const char *foreign[] = {"-m", "connmark", "--mark", no_group, "-j", "RETURN"};
    const char *answer[] = {"-m", "conntrack", "--ctdir", "REPLY", "-j", "ACCEPT"};
    const char *restore[] = {"-j", "CONNMARK", "--restore-mark", "--nfmask", "0xffffffff", "--ctmask", not_ours};
    const char *decide[] = {"-j", groups};
    const char *done[] = {"-m", "mark", "--mark", handled, "-j", "ACCEPT"};
    const char *undo[] = {"-j", "MARK", "--set-xmark", "0x0/0xffffffff"};
    firc_err_t err = firc_ipt_register_chain_override(ipt, "mangle", keep);
    if (err == FIRC_OK) { err = firc_ipt_append(ipt, "mangle", keep, foreign, 6); }
    if (err == FIRC_OK) { err = firc_ipt_append(ipt, "mangle", keep, answer, 6); }
    if (err == FIRC_OK) { err = firc_ipt_append(ipt, "mangle", keep, restore, 7); }
    if (err == FIRC_OK) { err = firc_ipt_append(ipt, "mangle", keep, decide, 2); }
    if (err == FIRC_OK) { err = firc_ipt_append(ipt, "mangle", keep, done, 6); }
    if (err == FIRC_OK) { err = firc_ipt_append(ipt, "mangle", keep, undo, 4); }
    const char *jump[] = {"-m", "connmark", "--mark", handled, "-j", keep};
    return err == FIRC_OK ? firc_ipt_insert_before(ipt, "mangle", "PREROUTING", FIRC_FIRMWARE_POLICY_CHAIN, jump, 6) : err;
}
