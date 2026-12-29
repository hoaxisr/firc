#include "firc/redir.h"

#include <arpa/inet.h>
#include <stdio.h>
#include <sys/socket.h>

#include "firc/mark.h"

typedef struct {
    firc_ipt_t *ipt;
    const char *chain, *mark, *port;
    unsigned family;
    firc_err_t err;
} fakes_t;

static void fakes_line(fakes_t *f, const firc_ip_t *base, uint8_t prefix, bool ours) {
    char addr[INET6_ADDRSTRLEN], cidr[64];
    if (inet_ntop(base->len == 4 ? AF_INET : AF_INET6, base->b, addr, sizeof(addr)) == NULL) {
        f->err = FIRC_ERR_INVAL;
        return;
    }
    snprintf(cidr, sizeof(cidr), "%s/%u", addr, (unsigned)prefix);
    const char *rule[] = {"-d", cidr, "-p", "tcp", "-m", "mark", "--mark", f->mark,
                          "-j", ours ? "REDIRECT" : "RETURN", "--to-ports", f->port};
    f->err = firc_ipt_append(f->ipt, "nat", f->chain, rule, ours ? 12 : 10);
}

static void own_chunk(void *ud, const char *group_id, unsigned family, const firc_ip_t *base, uint8_t prefix) {
    fakes_t *f = ud;
    (void)group_id;
    if (family == f->family && f->err == FIRC_OK) { fakes_line(f, base, prefix, true); }
}

static firc_err_t leave_foreign_fakes(fakes_t *f, const firc_redir_group_t *g, size_t n, uint16_t port,
                                      const firc_fakeip_snapshot_t *snap) {
    firc_ip_t base;
    uint8_t len = 0;
    if (snap == NULL || !firc_fakeip_snapshot_pool_prefix(snap, f->family, &base, &len)) { return FIRC_OK; }
    for (size_t i = 0; i < n; i++) {
        if (g[i].port == port) { firc_fakeip_snapshot_walk_chunks(snap, g[i].id, own_chunk, f); }
    }
    if (f->err == FIRC_OK) { fakes_line(f, &base, len, false); }
    return f->err;
}

firc_err_t firc_redir_build_rules(firc_ipt_t *ipt, const char *chain_prefix, const firc_redir_group_t *g, size_t n,
                                  const char (*skip)[16], size_t n_skip, const firc_fakeip_snapshot_t *snap) {
    if (ipt == NULL || chain_prefix == NULL || (n > 0 && g == NULL) ||
        (n_skip > 0 && skip == NULL)) { return FIRC_ERR_INVAL; }
    if (n == 0) { return FIRC_OK; }

    char chain[128];
    if (snprintf(chain, sizeof(chain), "%s%s", chain_prefix, FIRC_REDIR_CHAIN_SUFFIX) >= (int)sizeof(chain)) {
        return FIRC_ERR_INVAL;
    }
    firc_err_t err = firc_ipt_register_chain_override(ipt, "nat", chain);
    if (err != FIRC_OK) { return err; }

    for (size_t i = 0; i < n_skip; i++) {
        const char *ret[] = {"-i", skip[i], "-j", "RETURN"};
        err = firc_ipt_append(ipt, "nat", chain, ret, 4);
        if (err != FIRC_OK) { return err; }
    }

    static const char *const k_addressless[] = {"xfrms1", "xfrms2"};
    for (size_t i = 0; i < sizeof(k_addressless) / sizeof(k_addressless[0]); i++) {
        const char *ret[] = {"-i", k_addressless[i], "-j", "RETURN"};
        err = firc_ipt_append(ipt, "nat", chain, ret, 4);
        if (err != FIRC_OK) { return err; }
    }

    for (size_t i = 0; i < n; i++) {
        char mark[32], port[8];
        snprintf(mark, sizeof(mark), "0x%x/0x%x", g[i].mark, FIRC_MARK_WRITE_MASK);
        snprintf(port, sizeof(port), "%u", (unsigned)g[i].port);
        fakes_t fakes = {.ipt = ipt, .chain = chain, .mark = mark, .port = port, .err = FIRC_OK,
                         .family = firc_ipt_proto(ipt) == FIRC_IPT_PROTO_IPV6 ? FIRC_FAM_V6 : FIRC_FAM_V4};
        err = g[i].foreign_fakes ? leave_foreign_fakes(&fakes, g, n, g[i].port, snap) : FIRC_OK;
        if (err != FIRC_OK) { return err; }
        const char *rule[] = {"-p", "tcp", "-m", "mark", "--mark", mark, "-j", "REDIRECT", "--to-ports", port};
        err = firc_ipt_append(ipt, "nat", chain, rule, 10);
        if (err != FIRC_OK) { return err; }
    }

    err = firc_ipt_register_chain_patch(ipt, "nat", "PREROUTING");
    if (err != FIRC_OK) { return err; }
    char handled[32];
    snprintf(handled, sizeof(handled), "0x%x/0x%x", FIRC_MARK_HANDLED, FIRC_MARK_HANDLED);
    const char *jump[] = {"-p", "tcp", "-m", "mark", "--mark", handled, "-m", "addrtype", "!", "--dst-type", "LOCAL",
                          "-j", chain};
    return firc_ipt_insert(ipt, "nat", "PREROUTING", 1, jump, 13);
}

firc_err_t firc_redir_build_input(firc_ipt_t *ipt, const char *chain_prefix) {
    if (ipt == NULL || chain_prefix == NULL) { return FIRC_ERR_INVAL; }
    char chain[128];
    if (snprintf(chain, sizeof(chain), "%s%s", chain_prefix, FIRC_REDIR_INPUT_CHAIN_SUFFIX) >= (int)sizeof(chain)) {
        return FIRC_ERR_INVAL;
    }
    firc_err_t err = firc_ipt_register_chain_override(ipt, "filter", chain);
    if (err != FIRC_OK) { return err; }
    char handled[32];
    snprintf(handled, sizeof(handled), "0x%x/0x%x", FIRC_MARK_HANDLED, FIRC_MARK_HANDLED);
    const char *rule[] = {"-p", "tcp", "-m", "mark", "--mark", handled, "-m", "conntrack", "--ctstate", "DNAT",
                          "-m", "tcp", "--dport", FIRC_REDIR_PORTS, "-j", "ACCEPT"};
    err = firc_ipt_append(ipt, "filter", chain, rule, 16);
    if (err != FIRC_OK) { return err; }
    err = firc_ipt_register_chain_patch(ipt, "filter", "INPUT");
    if (err != FIRC_OK) { return err; }
    const char *jump[] = {"-j", chain};
    return firc_ipt_append(ipt, "filter", "INPUT", jump, 2);
}
