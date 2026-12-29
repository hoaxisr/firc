#include "firc/dscp.h"

#include <arpa/inet.h>
#include <stdio.h>
#include <sys/socket.h>

#include "firc/keepmark.h"
#include "firc/mark.h"

#define CHAIN_MAX 128
#define VALUES 64u

static firc_err_t confirmed_and_own_nets_return(firc_ipt_t *ipt, const char *table, const char *chain,
                                                const firc_nf_wans_t *wans, const firc_nf_nets_t *nets) {
    bool is6 = firc_ipt_proto(ipt) == FIRC_IPT_PROTO_IPV6;
    const char *running[] = {"-m", "conntrack", "--ctstatus", "CONFIRMED", "-j", "RETURN"};
    const char *stray[] = {"-m", "conntrack", "--ctstate", "INVALID", "-j", "RETURN"};
    firc_err_t err = firc_ipt_append(ipt, table, chain, running, 6);
    if (err == FIRC_OK) { err = firc_ipt_append(ipt, table, chain, stray, 6); }
    for (size_t i = 0; err == FIRC_OK && wans != NULL && i < wans->n; i++) {
        const char *in[] = {"-i", wans->name[i], "-j", "RETURN"};
        err = firc_ipt_append(ipt, table, chain, in, 4);
    }
    if (err == FIRC_OK && wans != NULL && firc_ipt_has(ipt, "addrtype")) {
        const char *local[] = {"-m", "addrtype", "--dst-type", "LOCAL", "-j", "RETURN"};
        err = firc_ipt_append(ipt, table, chain, local, 6);
    }
    for (size_t i = 0; err == FIRC_OK && nets != NULL && i < nets->n; i++) {
        const firc_nf_prefix_t *p = &nets->v[i];
        if ((p->family == 6) != is6) { continue; }
        char addr[INET6_ADDRSTRLEN], cidr[64];
        if (inet_ntop(is6 ? AF_INET6 : AF_INET, p->addr, addr, sizeof(addr)) == NULL) { return FIRC_ERR_INVAL; }
        snprintf(cidr, sizeof(cidr), "%s/%u", addr, (unsigned)p->cidr);
        const char *own[] = {"-d", cidr, "-j", "RETURN"};
        err = firc_ipt_append(ipt, table, chain, own, 4);
    }
    return err;
}

static firc_err_t take_value(firc_ipt_t *ipt, const char *chain, const firc_dscp_group_t *g, const char *mark,
                             const char *devices, unsigned value) {
    char handled[32], text[12];
    snprintf(handled, sizeof(handled), "0x%x/0x%x", FIRC_MARK_HANDLED, FIRC_MARK_HANDLED);
    snprintf(text, sizeof(text), "0x%02x", value);
    const char *take[] = {"-m", "mark", "!", "--mark", handled, "-m", "dscp", "--dscp", text,
                          "-j", g->with_devices ? devices : "MARK", "--set-xmark", mark};
    firc_err_t err = firc_ipt_append(ipt, "mangle", chain, take, g->with_devices ? 11 : 13);
    if (err != FIRC_OK || g->with_devices) { return err; }
    const char *save[] = {"-m", "dscp", "--dscp", text, "-j", "CONNMARK", "--save-mark",
                          "--nfmask", "0x40ff0000", "--ctmask", "0x40ff0000"};
    return firc_ipt_append(ipt, "mangle", chain, save, 11);
}

firc_err_t firc_dscp_build_rules(firc_ipt_t *ipt, const firc_dscp_group_t *g, size_t n, const firc_nf_wans_t *wans,
                                 const firc_nf_nets_t *nets) {
    if (ipt == NULL || (n > 0 && g == NULL) || wans == NULL) { return FIRC_ERR_INVAL; }
    if (n == 0) { return FIRC_OK; }
    char groups[CHAIN_MAX], chain[CHAIN_MAX], devices[CHAIN_MAX], mark[32];
    if (snprintf(groups, sizeof(groups), "%s%s", firc_ipt_prefix(ipt), FIRC_KEEPMARK_GROUPS_SUFFIX) >= CHAIN_MAX ||
        snprintf(chain, sizeof(chain), "%s%s", firc_ipt_prefix(ipt), FIRC_DSCP_CHAIN_SUFFIX) >= CHAIN_MAX) {
        return FIRC_ERR_INVAL;
    }
    const char *jump[] = {"-j", chain};
    const char *reply[] = {"-m", "conntrack", "--ctdir", "REPLY", "-j", "RETURN"};
    firc_err_t err = firc_keepmark_open_groups(ipt);
    if (err == FIRC_OK) { err = firc_ipt_register_chain_override(ipt, "mangle", chain); }
    if (err == FIRC_OK) { err = firc_ipt_append(ipt, "mangle", groups, jump, 2); }
    if (err == FIRC_OK) { err = firc_ipt_append(ipt, "mangle", chain, reply, 6); }
    for (size_t i = 0; err == FIRC_OK && i < n; i++) {
        snprintf(mark, sizeof(mark), "0x%x/0x%x", g[i].mark, FIRC_MARK_WRITE_MASK);
        err = firc_ipset_to_link_devices_chain_of(g[i].chain, devices, sizeof(devices));
        const char *taken[] = {"-m", "mark", "--mark", mark, "-j", "RETURN"};
        const char *hold[] = {"-m", "connmark", "--mark", mark, "-j", g[i].with_devices ? devices : "MARK",
                              "--set-xmark", mark};
        if (err == FIRC_OK) { err = firc_ipt_append(ipt, "mangle", groups, taken, 6); }
        if (err == FIRC_OK) { err = firc_ipt_append(ipt, "mangle", chain, hold, g[i].with_devices ? 6 : 8); }
    }
    if (err == FIRC_OK) { err = confirmed_and_own_nets_return(ipt, "mangle", chain, wans, nets); }
    for (size_t i = 0; err == FIRC_OK && i < n; i++) {
        snprintf(mark, sizeof(mark), "0x%x/0x%x", g[i].mark, FIRC_MARK_WRITE_MASK);
        err = firc_ipset_to_link_devices_chain_of(g[i].chain, devices, sizeof(devices));
        for (unsigned v = 0; err == FIRC_OK && v < VALUES; v++) {
            if ((g[i].values >> v & 1u) != 0) { err = take_value(ipt, chain, &g[i], mark, devices, v); }
        }
    }
    return err;
}

firc_err_t firc_dscp_build_guard(firc_ipt_t *ipt, const char *chain, uint64_t values, const firc_nf_nets_t *nets) {
    firc_err_t err = confirmed_and_own_nets_return(ipt, "raw_out", chain, NULL, nets);
    for (unsigned v = 0; err == FIRC_OK && v < VALUES; v++) {
        if ((values >> v & 1u) == 0) { continue; }
        char text[12];
        snprintf(text, sizeof(text), "0x%02x", v);
        const char *drop[] = {"-m", "dscp", "--dscp", text, "-j", "DROP"};
        err = firc_ipt_append(ipt, "raw_out", chain, drop, 6);
    }
    return err;
}
