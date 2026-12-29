#include "firc/seal.h"

#include <stdio.h>

#define SEAL "0x10000000"
#define FORWARDED "0x4"
#define BOTH "0x10000004"
#define PUT(xmark) "-j", "NDMMARK", "--set-xmark", xmark
#define BARE "-m", "ndmmark", "--mark", "0x0/" SEAL
#define SEALED "-m", "ndmmark", "--mark", SEAL "/" SEAL

static firc_err_t open_chain(firc_ipt_t *ipt, const char *table, const char *builtin, const char *suffix,
                             char *chain, size_t cap) {
    if (snprintf(chain, cap, "%s%s", firc_ipt_prefix(ipt), suffix) >= (int)cap) { return FIRC_ERR_INVAL; }
    firc_err_t err = firc_ipt_register_chain_patch(ipt, table, builtin);
    if (err == FIRC_OK) { err = firc_ipt_register_chain_override(ipt, table, chain); }
    const char *jump[] = {"-j", chain};
    return err == FIRC_OK ? firc_ipt_insert(ipt, table, builtin, 1, jump, 2) : err;
}

firc_err_t firc_seal_build_rules(firc_ipt_t *ipt) {
    if (!firc_ipt_seals(ipt)) { return FIRC_OK; }
    static const char *const unseal[] = {SEALED, PUT(FORWARDED "/" BOTH)};
    static const char *const own[] = {BARE, PUT(SEAL "/" SEAL)};
    static const char *const dhcp[] = {"-p", "udp", "--dport", "67:68", PUT(SEAL "/" SEAL)};
    static const char *const seal[] = {BARE, PUT(BOTH "/" FORWARDED)};
    static const char *const sealed[] = {SEALED, "-j", "RETURN"};
    static const char *const answer[] = {"-m", "conntrack", "--ctdir", "REPLY", "-j", "RETURN"};
    static const struct {
        const char *table, *builtin, *suffix;
        const char *const *rule[2];
        size_t n[2];
    } chains[] = {
        {"raw", "PREROUTING", "UNSEAL", {unseal}, {8}},
        {"raw", "OUTPUT", "OWN", {own}, {8}},
        {"mangle", "PREROUTING", "SEAL", {dhcp, seal}, {8, 8}},
        {"raw_out", "POSTROUTING", FIRC_SEAL_GUARD_SUFFIX, {sealed, answer}, {6, 6}},
    };
    char chain[64];
    firc_err_t err = FIRC_OK;
    for (size_t i = 0; err == FIRC_OK && i < sizeof(chains) / sizeof(chains[0]); i++) {
        err = open_chain(ipt, chains[i].table, chains[i].builtin, chains[i].suffix, chain, sizeof(chain));
        for (size_t r = 0; err == FIRC_OK && r < 2 && chains[i].n[r] > 0; r++) {
            err = firc_ipt_append(ipt, chains[i].table, chain, chains[i].rule[r], chains[i].n[r]);
        }
    }
    return err;
}
