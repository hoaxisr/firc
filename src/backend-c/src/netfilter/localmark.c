#include "firc/localmark.h"

#include <stdio.h>

#include "firc/mark.h"

firc_err_t firc_localmark_build_rules(firc_ipt_t *ipt, const char *chain_prefix) {
    if (ipt == NULL || chain_prefix == NULL) { return FIRC_ERR_INVAL; }
    char chain[128];
    if (snprintf(chain, sizeof(chain), "%s%s", chain_prefix, FIRC_LOCALMARK_CHAIN_SUFFIX) >= (int)sizeof(chain)) {
        return FIRC_ERR_INVAL;
    }
    char handled[32], bit[32], none[32], mask[16];
    snprintf(handled, sizeof(handled), "0x%x/0x%x", FIRC_MARK_HANDLED, FIRC_MARK_WRITE_MASK);
    snprintf(bit, sizeof(bit), "0x%x/0x%x", FIRC_MARK_HANDLED, FIRC_MARK_HANDLED);
    snprintf(none, sizeof(none), "0x0/0x%x", FIRC_MARK_WRITE_MASK);
    snprintf(mask, sizeof(mask), "0x%x", FIRC_MARK_WRITE_MASK);
    const char *zapret_mark[] = {"-m", "mark", "--mark", handled, "-j", "RETURN"};
    const char *save[] = {"-m", "mark", "--mark", bit, "-j", "CONNMARK", "--save-mark", "--nfmask", mask, "--ctmask", mask};
    const char *marked[] = {"-m", "mark", "!", "--mark", none, "-j", "RETURN"};
    const char *zapret_ct[] = {"-m", "connmark", "--mark", handled, "-j", "RETURN"};
    const char *restore[] = {"-m", "conntrack", "--ctdir", "ORIGINAL", "-m", "connmark", "--mark", bit, "-j", "CONNMARK",
                             "--restore-mark", "--nfmask", mask, "--ctmask", mask};
    struct {
        const char *const *parts;
        size_t n;
    } rules[] = {{zapret_mark, 6}, {save, 11}, {marked, 7}, {zapret_ct, 6}, {restore, 15}};
    firc_err_t err = firc_ipt_register_chain_override(ipt, "mangle", chain);
    for (size_t i = 0; err == FIRC_OK && i < sizeof(rules) / sizeof(rules[0]); i++) {
        err = firc_ipt_append(ipt, "mangle", chain, rules[i].parts, rules[i].n);
    }
    if (err == FIRC_OK) { err = firc_ipt_register_chain_patch(ipt, "mangle", "OUTPUT"); }
    const char *jump[] = {"-j", chain};
    return err == FIRC_OK ? firc_ipt_insert(ipt, "mangle", "OUTPUT", 1, jump, 2) : err;
}
