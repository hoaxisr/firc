#include "firc/ipset_to_link.h"
#include "firc/models.h"
#include "firc/log.h"
#include "firc/logrep.h"
#include "firc/keepmark.h"
#include "firc/mark.h"
#include "firc/runsort.h"

#include <linux/rtnetlink.h>
#include <netinet/in.h>
#include "firc/pool_reject.h"

#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <arpa/inet.h>
#include <sys/socket.h>

typedef struct family_state {
    bool rule_added;
    bool fallback_added;
    firc_iface_route_t route;
} family_state_t;

struct firc_ipset_to_link {
    char *chain_name;
    char *ifaces[FIRC_IPSET_TO_LINK_IFACES_MAX];
    size_t n_ifaces;
    size_t active;
    bool blocked;
    bool reply_added[FIRC_IPSET_TO_LINK_IFACES_MAX];
    firc_ipt_t *ipt4;
    firc_ipt_t *ipt6;
    firc_rtnl_t *rtnl;
    const firc_fakeip_t *pool; /* loop thread only */
    const firc_fakeip_snapshot_t *(*snap)(void *ud);
    void *snap_ud;
    firc_tunnel_dev_fn tunnel_dev;
    void *tunnel_ud;
    const firc_nf_wans_t *wans;
    const firc_nf_nets_t *nets;
    char *group_id;
    firc_subnets_t subs;
    firc_nf_print_t bare_print[2];
    firc_nf_devices_t dev;
    bool pool_rejected;
    uint32_t start_idx;

    bool enabled;
    uint32_t mark;       /* what the MARK rule writes: group field + handled bit */
    uint32_t mark_field; /* 1..FIRC_MARK_MAX_GROUPS; 0 until enable */
    uint32_t table;
    family_state_t v4, v6;
    bool v6_known, v6_carries;
    firc_logrep_t link_missing;
};

firc_ipset_to_link_t *firc_ipset_to_link_new(const char *chain_name, const char *iface_name,
                                         firc_ipt_t *ipt4, firc_ipt_t *ipt6,
                                         firc_rtnl_t *rtnl, uint32_t start_idx,
                                         const firc_fakeip_t *pool, const char *group_id,
                                         const firc_fakeip_snapshot_t *(*snap)(void *ud),
                                         void *snap_ud) {
    firc_ipset_to_link_t *l = calloc(1, sizeof(*l));
    if (!l) { return NULL; }
    l->chain_name = strdup(chain_name);
    l->ifaces[0] = strdup(iface_name);
    l->n_ifaces = 1;
    if (!l->chain_name || !l->ifaces[0]) {
        free(l->chain_name);
        free(l->ifaces[0]);
        free(l);
        return NULL;
    }
    l->ipt4 = ipt4;
    l->ipt6 = ipt6;
    l->rtnl = rtnl;
    l->pool = pool;
    l->snap = snap;
    l->snap_ud = snap_ud;
    l->group_id = group_id ? strdup(group_id) : NULL;
    if (group_id && !l->group_id) {
        free(l->chain_name);
        free(l->ifaces[0]);
        free(l);
        return NULL;
    }
    l->start_idx = start_idx;
    return l;
}

static const char *active_name(const firc_ipset_to_link_t *l) { return l->ifaces[l->active]; }

bool firc_iface_is_sink(const char *iface) {
    return iface != NULL && (strcmp(iface, FIRC_IPSET_TO_LINK_BLACKHOLE) == 0 || strcmp(iface, FIRC_IFACE_BLOCK) == 0);
}

static bool is_blackhole(const firc_ipset_to_link_t *l) { return l->n_ifaces == 1 && firc_iface_is_sink(l->ifaces[0]); }

void firc_ipset_to_link_free(firc_ipset_to_link_t *l) {
    if (!l) { return; }
    free(l->chain_name);
    for (size_t i = 0; i < l->n_ifaces; i++) { free(l->ifaces[i]); }
    free(l->group_id);
    firc_subnets_free(&l->subs);
    firc_nf_devices_clear(&l->dev);
    free(l);
}

typedef struct {
    firc_ipt_t *ipt;
    const char *table;
    const char *chain;
    const char *mark_str;
    const char *jump;
} spot_t;

typedef struct {
    spot_t at;
    unsigned want_family;
    firc_err_t err;
} chunk_emit_t;

static firc_err_t put(const spot_t *at, const char *const *parts, size_t n) {
    return firc_ipt_append(at->ipt, at->table, at->chain, parts, n);
}

static void emit_chunk_rule(void *ud, const char *group_id, unsigned family,
                            const firc_ip_t *base, uint8_t prefix) {
    chunk_emit_t *e = ud;
    (void)group_id;
    if (family != e->want_family || e->err != FIRC_OK) { return; }

    char cidr[64];
    char addr[INET6_ADDRSTRLEN];
    if (inet_ntop(base->len == 4 ? AF_INET : AF_INET6, base->b, addr, sizeof(addr)) == NULL) {
        e->err = FIRC_ERR_INVAL;
        return;
    }
    if (snprintf(cidr, sizeof(cidr), "%s/%u", addr, prefix) >= (int)sizeof(cidr)) {
        e->err = FIRC_ERR_INVAL;
        return;
    }

    if (e->at.mark_str == NULL) {
        const char *drop[] = {"-m", "conntrack", "--ctorigdst", cidr, "-j", e->at.jump != NULL ? e->at.jump : "DROP"};
        e->err = put(&e->at, drop, 6);
        return;
    }
    if (e->at.jump != NULL) {
        const char *j[] = {"-d", cidr, "-j", e->at.jump};
        e->err = put(&e->at, j, 4);
        return;
    }

    const char *mk[] = {"-d", cidr, "-j", "MARK", "--set-xmark", e->at.mark_str};
    e->err = put(&e->at, mk, 6);
    if (e->err != FIRC_OK) { return; }
    const char *cm[] = {"-d", cidr, "-j", "CONNMARK", "--save-mark", "--nfmask", "0x40ff0000", "--ctmask", "0x40ff0000"};
    e->err = put(&e->at, cm, 9);
}

firc_err_t firc_ipset_to_link_devices_chain_of(const char *chain, char *out, size_t cap) {
    int n = snprintf(out, cap, "%s%s", chain, FIRC_DEVICES_CHAIN_SUFFIX);
    return n < 0 || (size_t)n >= cap ? FIRC_ERR_INVAL : FIRC_OK;
}

/* Match parts, none for a /0; false for the other family. */
static bool source_match(const firc_nf_source_t *s, bool is6, char *text, size_t cap, const char **parts,
                         size_t *n) {
    *n = 0;
    switch (s->kind) {
    case FIRC_NF_SRC_ADDR: {
        if ((s->family == 6) != is6) { return false; }
        if (s->prefix == 0) { return true; }
        char a[INET6_ADDRSTRLEN];
        if (inet_ntop(is6 ? AF_INET6 : AF_INET, s->addr, a, sizeof(a)) == NULL) { return false; }
        snprintf(text, cap, "%s/%u", a, s->prefix);
        parts[(*n)++] = "-s";
        parts[(*n)++] = text;
        return true;
    }
    case FIRC_NF_SRC_MAC:
        snprintf(text, cap, "%02X:%02X:%02X:%02X:%02X:%02X", s->mac[0], s->mac[1], s->mac[2], s->mac[3],
                 s->mac[4], s->mac[5]);
        parts[(*n)++] = "-m";
        parts[(*n)++] = "mac";
        parts[(*n)++] = "--mac-source";
        parts[(*n)++] = text;
        return true;
    case FIRC_NF_SRC_MARK:
        /* Every bit but firc's: an earlier firc chain may have written ours. */
        snprintf(text, cap, "0x%x/0x%x", s->mark & FIRC_MARK_POLICY_MASK, FIRC_MARK_POLICY_MASK);
        parts[(*n)++] = "-m";
        parts[(*n)++] = "mark";
        parts[(*n)++] = "--mark";
        parts[(*n)++] = text;
        return true;
    default:
        return false;
    }
}

static firc_err_t emit_devices_chain(const spot_t *at, const firc_nf_devices_t *dev) {
    bool is6 = firc_ipt_proto(at->ipt) == FIRC_IPT_PROTO_IPV6;
    firc_err_t err = firc_ipt_register_chain_override(at->ipt, at->table, at->chain);
    if (err != FIRC_OK) { return err; }
    const char *mark[] = {"-j", "MARK", "--set-xmark", at->mark_str}, *drop[] = {"-j", "DROP"};
    const char *const *take = at->mark_str != NULL ? mark : drop;
    size_t n_take = at->mark_str != NULL ? 4 : 2;
    char text[64];
    const char *r[12];
    size_t n = 0;
    for (size_t i = 0; i < dev->n_deny; i++) {
        if (!source_match(&dev->deny[i], is6, text, sizeof(text), r, &n)) { continue; }
        r[n++] = "-j";
        r[n++] = "RETURN";
        err = put(at, r, n);
        if (err != FIRC_OK) { return err; }
    }
    if (dev->allow_all) {
        err = put(at, take, n_take);
        if (err != FIRC_OK) { return err; }
    } else {
        for (size_t i = 0; i < dev->n_allow; i++) {
            if (!source_match(&dev->allow[i], is6, text, sizeof(text), r, &n)) { continue; }
            for (size_t k = 0; k < n_take; k++) { r[n++] = take[k]; }
            err = put(at, r, n);
            if (err != FIRC_OK) { return err; }
        }
    }
    if (at->mark_str == NULL) { return FIRC_OK; }
    const char *cm[] = {"-m", "mark", "--mark", at->mark_str, "-j", "CONNMARK", "--save-mark",
                        "--nfmask", "0x40ff0000", "--ctmask", "0x40ff0000"};
    return put(at, cm, 11);
}

static firc_err_t open_egress(firc_ipt_t *ipt, const char *chain) {
    firc_err_t err = firc_ipt_register_chain_override(ipt, "filter", chain);
    if (err != FIRC_OK) { return err; }
    char handled[32];
    snprintf(handled, sizeof(handled), "0x0/0x%x", FIRC_MARK_HANDLED);
    const char *unmarked[] = {"-m", "mark", "--mark", handled, "-j", "RETURN"};
    err = firc_ipt_append(ipt, "filter", chain, unmarked, 6);
    if (err != FIRC_OK) { return err; }
    const char *jump[] = {"-j", chain};
    return firc_ipt_insert(ipt, "filter", "FORWARD", 1, jump, 2);
}

static firc_err_t append_guard(firc_ipt_t *ipt, const char *iface, const char *mark_str) {
    char chain[128];
    int n = snprintf(chain, sizeof(chain), "%s%s", firc_ipt_prefix(ipt), FIRC_EGRESS_CHAIN_SUFFIX);
    if (n < 0 || (size_t)n >= sizeof(chain)) { return FIRC_ERR_INVAL; }
    const char *guard[] = {"!", "-i", iface, "!", "-o", iface, "-m", "mark", "--mark", mark_str,
                           "-m", "conntrack", "--ctdir", "ORIGINAL", "-j", "DROP"};
    const char *const *rule = iface != NULL ? guard : guard + 6;
    size_t len = iface != NULL ? 16 : 10;
    firc_err_t err = firc_ipt_append(ipt, "filter", chain, rule, len);
    if (err != FIRC_ERR_STATE) { return err; }
    err = open_egress(ipt, chain);
    return err != FIRC_OK ? err : firc_ipt_append(ipt, "filter", chain, rule, len);
}

static firc_err_t append_guard_list(firc_ipt_t *ipt, const char *chain_name, const char *const *ifaces, size_t n,
                                    const char *mark_str) {
    char echain[128], chain[128];
    int w = snprintf(echain, sizeof(echain), "%s%s", chain_name, FIRC_EGRESS_LIST_SUFFIX);
    int v = snprintf(chain, sizeof(chain), "%s%s", firc_ipt_prefix(ipt), FIRC_EGRESS_CHAIN_SUFFIX);
    if (w < 0 || (size_t)w >= sizeof(echain) || v < 0 || (size_t)v >= sizeof(chain)) { return FIRC_ERR_INVAL; }
    firc_err_t err = firc_ipt_register_chain_override(ipt, "filter", echain);
    for (size_t i = 0; err == FIRC_OK && i < n; i++) {
        const char *in[] = {"-i", ifaces[i], "-j", "RETURN"};
        const char *out[] = {"-o", ifaces[i], "-j", "RETURN"};
        err = firc_ipt_append(ipt, "filter", echain, in, 4);
        if (err == FIRC_OK) { err = firc_ipt_append(ipt, "filter", echain, out, 4); }
    }
    const char *drop[] = {"-j", "DROP"};
    if (err == FIRC_OK) { err = firc_ipt_append(ipt, "filter", echain, drop, 2); }
    if (err != FIRC_OK) { return err; }
    const char *jump[] = {"-m", "mark", "--mark", mark_str, "-m", "conntrack", "--ctdir", "ORIGINAL", "-j", echain};
    err = firc_ipt_append(ipt, "filter", chain, jump, 10);
    if (err != FIRC_ERR_STATE) { return err; }
    err = open_egress(ipt, chain);
    return err != FIRC_OK ? err : firc_ipt_append(ipt, "filter", chain, jump, 10);
}

firc_err_t firc_ipset_to_link_build_rules_list(firc_ipt_t *ipt, const char *chain_name, const char *const *ifaces,
                                               size_t n, uint32_t mark, uint32_t mark_field,
                                               const firc_fakeip_snapshot_t *snap, const char *group_id,
                                               const firc_nf_devices_t *dev) {
    if (!ipt) { return FIRC_OK; }
    if (n == 0 || n > FIRC_IPSET_TO_LINK_IFACES_MAX) { return FIRC_ERR_INVAL; }
    bool with_dev = dev != NULL && dev->active;
    char dchain[128];
    if (with_dev && firc_ipset_to_link_devices_chain_of(chain_name, dchain, sizeof(dchain)) != FIRC_OK) {
        return FIRC_ERR_INVAL;
    }

    firc_err_t err = firc_ipt_register_chain_override(ipt, "filter", chain_name);
    if (err != FIRC_OK) { return err; }

    /* Masked on both sides: bits outside FIRC_MARK_WRITE_MASK are not ours. */
    char mark_str[32], match_str[32];
    snprintf(mark_str, sizeof(mark_str), "0x%x/0x%x", mark, FIRC_MARK_WRITE_MASK);
    snprintf(match_str, sizeof(match_str), "0x%x/0x%x", firc_mark_group_value(mark_field),
             FIRC_MARK_GROUP_MASK);

    bool blackhole = n == 1 && firc_iface_is_sink(ifaces[0]);
    /* FORWARD sees the real address, so match the mark, not the chunk. */
    for (size_t i = 0; !blackhole && i < n; i++) {
        const char *acc[] = {"-o", ifaces[i], "-m", "mark", "--mark", match_str, "-j", "ACCEPT"};
        err = firc_ipt_append(ipt, "filter", chain_name, acc, 8);
        if (err != FIRC_OK) { return err; }
    }
    const char *fwd_args[] = {"-j", chain_name};
    err = firc_ipt_append(ipt, "filter", "FORWARD", fwd_args, 2);
    if (err != FIRC_OK) { return err; }

    err = n > 1 ? append_guard_list(ipt, chain_name, ifaces, n, mark_str)
                : append_guard(ipt, blackhole ? NULL : ifaces[0], mark_str);
    if (err != FIRC_OK) { return err; }

    err = firc_ipt_register_chain_override(ipt, "mangle", chain_name);
    if (err != FIRC_OK) { return err; }
    const char *mangle1[] = {"-m", "conntrack", "--ctdir", "REPLY", "-j", "RETURN"};
    err = firc_ipt_append(ipt, "mangle", chain_name, mangle1, 6);
    if (err != FIRC_OK) { return err; }
    err = firc_keepmark_add_group(ipt, chain_name);
    if (err != FIRC_OK) { return err; }

    err = firc_ipt_register_chain_override(ipt, "nat", chain_name);
    if (err != FIRC_OK) { return err; }
    /* POSTROUTING sees the real address: match the mark and the output interface. */
    for (size_t i = 0; !blackhole && i < n; i++) {
        const char *nat1[] = {"-o", ifaces[i], "-m", "mark", "--mark", match_str, "-j", "MASQUERADE"};
        err = firc_ipt_append(ipt, "nat", chain_name, nat1, 8);
        if (err != FIRC_OK) { return err; }
    }
    const char *post_args[] = {"-j", chain_name};
    err = firc_ipt_append(ipt, "nat", "POSTROUTING", post_args, 2);
    if (err != FIRC_OK) { return err; }

    if (snap != NULL && group_id != NULL) {
        chunk_emit_t e = {
            .at = {.ipt = ipt, .table = "mangle", .chain = chain_name, .mark_str = mark_str, .jump = with_dev ? dchain : NULL},
            .want_family = firc_ipt_proto(ipt) == FIRC_IPT_PROTO_IPV6 ? FIRC_FAM_V6 : FIRC_FAM_V4,
            .err = FIRC_OK,
        };
        firc_fakeip_snapshot_walk_chunks(snap, group_id, emit_chunk_rule, &e);
        if (e.err != FIRC_OK) { return e.err; }
    }

    const spot_t devices = {.ipt = ipt, .table = "mangle", .chain = dchain, .mark_str = mark_str};
    return with_dev ? emit_devices_chain(&devices, dev) : FIRC_OK;
}

firc_err_t firc_ipset_to_link_build_rules_dev(firc_ipt_t *ipt, const char *chain_name, const char *iface_name,
                                              uint32_t mark, uint32_t mark_field,
                                              const firc_fakeip_snapshot_t *snap, const char *group_id,
                                              const firc_nf_devices_t *dev) {
    return firc_ipset_to_link_build_rules_list(ipt, chain_name, &iface_name, 1, mark, mark_field, snap, group_id,
                                               dev);
}

firc_err_t firc_ipset_to_link_build_rules(firc_ipt_t *ipt, const char *chain_name, const char *iface_name,
                                          uint32_t mark, uint32_t mark_field,
                                          const firc_fakeip_snapshot_t *snap, const char *group_id) {
    return firc_ipset_to_link_build_rules_dev(ipt, chain_name, iface_name, mark, mark_field, snap, group_id,
                                              NULL);
}

static firc_err_t leave_pool_to_chunks(const firc_ipset_to_link_t *l, firc_ipt_t *ipt, const firc_fakeip_snapshot_t *snap) {
    bool v6 = ipt != NULL && firc_ipt_proto(ipt) == FIRC_IPT_PROTO_IPV6;
    firc_ip_t base;
    uint8_t len = 0;
    if (ipt == NULL || snap == NULL || (v6 ? l->subs.n6 : l->subs.n4) == 0 ||
        !firc_fakeip_snapshot_pool_prefix(snap, v6 ? FIRC_FAM_V6 : FIRC_FAM_V4, &base, &len)) {
        return FIRC_OK;
    }
    char addr[INET6_ADDRSTRLEN], cidr[64];
    if (inet_ntop(v6 ? AF_INET6 : AF_INET, base.b, addr, sizeof(addr)) == NULL) { return FIRC_ERR_INVAL; }
    snprintf(cidr, sizeof(cidr), "%s/%u", addr, len);
    const char *pool[] = {"-d", cidr, "-j", "RETURN"};
    return firc_ipt_append(ipt, "mangle", l->chain_name, pool, 4);
}

static firc_err_t build_iptables_rules(firc_ipset_to_link_t *l, firc_ipt_t *ipt) {
    const firc_fakeip_snapshot_t *snap = l->snap ? l->snap(l->snap_ud) : NULL;
    firc_err_t err = firc_ipset_to_link_build_rules_list(ipt, l->chain_name, (const char *const *)l->ifaces,
                                                         l->n_ifaces, l->mark, l->mark_field,
                                                         snap, l->group_id, &l->dev);
    if (err == FIRC_OK) { err = leave_pool_to_chunks(l, ipt, snap); }
    if (err != FIRC_OK) { return err; }
    err = firc_ipset_to_link_build_subnet_rules_dev(ipt, l->chain_name, l->mark, l->subs.v4, l->subs.n4,
                                                    l->subs.v6, l->subs.n6, &l->dev, l->wans, l->nets);
    if (err != FIRC_OK) { return err; }
    return firc_ipset_to_link_build_gap(ipt, l->chain_name, snap, l->group_id, l->subs.v4, l->subs.n4, l->subs.v6,
                                        l->subs.n6, &l->dev, l->wans, l->nets);
}

static firc_nf_print_t print_bare(const firc_subnets_t *s, uint8_t family, const firc_nf_nets_t *nets);

static void reprint(firc_ipset_to_link_t *l) {
    l->bare_print[0] = print_bare(&l->subs, 4, l->nets);
    l->bare_print[1] = print_bare(&l->subs, 6, l->nets);
}

void firc_ipset_to_link_set_nets(firc_ipset_to_link_t *l, const firc_nf_nets_t *nets) {
    l->nets = nets;
    reprint(l);
}

void firc_ipset_to_link_take_subnets(firc_ipset_to_link_t *l, firc_subnets_t *s, bool *changed) {
    bool same = firc_subnets_equal(&l->subs, s);
    if (changed) { *changed = !same; }
    if (same) { return; }
    firc_subnets_free(&l->subs);
    l->subs = *s;
    memset(s, 0, sizeof(*s));
    reprint(l);
}

static void mask_prefix(uint8_t *addr, unsigned cidr, size_t len) {
    for (size_t i = 0; i < len; i++) {
        unsigned bit = 8u * (unsigned)i;
        unsigned keep = cidr >= bit + 8u ? 8u : cidr > bit ? cidr - bit : 0u;
        addr[i] &= (uint8_t)(0xffu << (8u - keep));
    }
}

static int prefix_cmp(const void *a, const void *b) {
    const firc_nf_prefix_t *x = a, *y = b;
    if (x->family != y->family) { return x->family < y->family ? -1 : 1; }
    if (x->cidr != y->cidr) { return x->cidr < y->cidr ? -1 : 1; }
    return memcmp(x->addr, y->addr, sizeof(x->addr));
}

static uint8_t prefix_address(uint8_t *out, const uint8_t *addr, size_t len, uint8_t cidr, uint8_t max) {
    cidr = cidr < max ? cidr : max;
    memcpy(out, addr, len);
    mask_prefix(out, cidr, len);
    return cidr;
}

static void put_prefix(firc_nf_prefix_t *p, uint8_t family, const uint8_t *addr, size_t len, uint8_t cidr,
                       uint8_t max) {
    p->family = family;
    p->cidr = prefix_address(p->addr, addr, len, cidr, max);
}

firc_err_t firc_nf_prefixes_of(const firc_ipv4_subnet_t *v4, size_t n4, const firc_ipv6_subnet_t *v6, size_t n6,
                               firc_nf_prefixes_t *out) {
    out->v = NULL;
    out->n = 0;
    size_t n = n4 + n6;
    if (n == 0) { return FIRC_OK; }
    firc_nf_prefix_t *v = calloc(n, sizeof(*v));
    if (v == NULL) { return FIRC_ERR_NOMEM; }
    for (size_t i = 0; i < n4; i++) { put_prefix(&v[i], 4, v4[i].addr, 4, v4[i].cidr, 32); }
    for (size_t i = 0; i < n6; i++) { put_prefix(&v[n4 + i], 6, v6[i].addr, 16, v6[i].cidr, 128); }
    firc_runsort(v, n, sizeof(*v), prefix_cmp);
    out->v = v;
    out->n = n;
    return FIRC_OK;
}

firc_err_t firc_ipset_to_link_prefixes(const firc_ipset_to_link_t *l, firc_nf_prefixes_t *out) {
    return firc_nf_prefixes_of(l->subs.v4, l->subs.n4, l->subs.v6, l->subs.n6, out);
}

void firc_ipset_to_link_subnets(const firc_ipset_to_link_t *l, const firc_ipv4_subnet_t **v4, size_t *n4,
                                const firc_ipv6_subnet_t **v6, size_t *n6) {
    *v4 = l->subs.v4;
    *n4 = l->subs.n4;
    *v6 = l->subs.v6;
    *n6 = l->subs.n6;
}

static bool in_prefix(const uint8_t *addr, const uint8_t *base, unsigned len) {
    size_t whole = len / 8u;
    if (memcmp(addr, base, whole) != 0) { return false; }
    unsigned rest = len % 8u;
    return rest == 0 || ((addr[whole] ^ base[whole]) >> (8u - rest)) == 0;
}

static bool holds(const firc_nf_prefix_t *c, uint8_t family, const uint8_t *addr, uint8_t cidr) {
    return c->family == family && c->cidr > cidr && in_prefix(c->addr, addr, cidr);
}

bool firc_nf_wide(const firc_nf_nets_t *nets, uint8_t family, const uint8_t *addr, uint8_t cidr) {
    for (size_t i = 0; nets != NULL && i < nets->n; i++) {
        if (holds(&nets->v[i], family, addr, cidr)) { return true; }
    }
    return false;
}

static size_t take_nets(firc_nf_nets_t *out, const firc_nf_prefix_t *c, size_t n, uint8_t family, bool peers,
                        size_t room) {
    size_t taken = 0;
    for (size_t i = 0; i < n && taken < room; i++) {
        if (c[i].family != family || (c[i].cidr == (family == 6 ? 128 : 32)) != peers) { continue; }
        out->v[out->n++] = c[i];
        taken++;
    }
    return taken;
}

firc_err_t firc_nf_nets_from(const firc_ifaddr_t *addrs, size_t n, firc_nf_own_fn own, void *ud,
                             const firc_fakeip_t *pool, firc_nf_nets_t *out, bool *fit) {
    memset(out, 0, sizeof(*out));
    *fit = true;
    firc_ip_t base[2];
    uint8_t len[2] = {0, 0};
    for (unsigned f = 0; pool != NULL && f < 2; f++) {
        if (!firc_fakeip_pool_prefix(pool, f == 0 ? FIRC_FAM_V4 : FIRC_FAM_V6, &base[f], &len[f])) { len[f] = 0; }
    }
    firc_nf_prefix_t *c = n > 0 ? calloc(n, sizeof(*c)) : NULL;
    if (n > 0 && c == NULL) { return FIRC_ERR_NOMEM; }
    size_t k = 0, per[2] = {0, 0};
    for (size_t i = 0; i < n; i++) {
        const firc_ifaddr_t *a = &addrs[i];
        bool six = a->family == AF_INET6;
        uint8_t max = six ? 128 : 32;
        if ((a->family != AF_INET && !six) || a->down || a->prefix == 0 || (!a->peer && a->prefix >= max) ||
            !own(ud, a->iface, a->peer) || (six && a->addr[0] == 0xfe && (a->addr[1] & 0xc0) == 0x80)) {
            continue;
        }
        firc_nf_prefix_t p = {0};
        put_prefix(&p, six ? 6 : 4, a->addr, six ? 16 : 4, a->peer ? max : a->prefix, max);
        if (len[six] > 0 && p.cidr >= len[six] && in_prefix(p.addr, base[six].b, len[six])) { continue; }
        bool known = false;
        for (size_t j = 0; j < k && !known; j++) { known = prefix_cmp(&c[j], &p) == 0; }
        if (known) { continue; }
        c[k++] = p;
        per[six]++;
    }
    if (k > 0) { qsort(c, k, sizeof(*c), prefix_cmp); }
    size_t half = FIRC_NF_NETS_MAX / 2;
    size_t room[2] = {per[0] < half ? per[0] : half, per[1] < half ? per[1] : half};
    size_t spare = FIRC_NF_NETS_MAX - room[0] - room[1];
    for (int f = 0; f < 2; f++) {
        size_t more = per[f] - room[f] < spare ? per[f] - room[f] : spare;
        room[f] += more;
        spare -= more;
    }
    for (int f = 0; f < 2; f++) {
        uint8_t family = f == 0 ? 4 : 6;
        size_t got = take_nets(out, c, k, family, false, room[f]);
        take_nets(out, c, k, family, true, room[f] - got);
    }
    free(c);
    qsort(out->v, out->n, sizeof(out->v[0]), prefix_cmp);
    *fit = out->n == k;
    return FIRC_OK;
}

bool firc_subnet4_is_bare(const firc_ipv4_subnet_t *s, const firc_nf_nets_t *nets) {
    return s->proto == 0 && s->cidr != 0 && !firc_nf_wide(nets, 4, s->addr, s->cidr);
}

bool firc_subnet6_is_bare(const firc_ipv6_subnet_t *s, const firc_nf_nets_t *nets) {
    return s->proto == 0 && s->cidr != 0 && !firc_nf_wide(nets, 6, s->addr, s->cidr);
}

static _Atomic size_t g_bare_builds;

size_t firc_ipset_to_link_bare_builds_for_test(void) { return g_bare_builds; }

firc_nf_print_t firc_ipset_to_link_bare_print(const firc_ipset_to_link_t *l, uint8_t family) {
    return family == 4 ? l->bare_print[0] : family == 6 ? l->bare_print[1] : (firc_nf_print_t){0, 0};
}

firc_err_t firc_nf_prefixes_bare(const firc_ipv4_subnet_t *sub4, size_t n_sub4, const firc_ipv6_subnet_t *sub6,
                                 size_t n_sub6, uint8_t family, const firc_nf_nets_t *nets, firc_nf_prefixes_t *out) {
    out->v = NULL;
    out->n = 0;
    if (family != 4 && family != 6) { return FIRC_ERR_INVAL; }
    size_t k = 0;
    if (family == 4) {
        for (size_t i = 0; i < n_sub4; i++) { k += firc_subnet4_is_bare(&sub4[i], nets); }
    } else {
        for (size_t i = 0; i < n_sub6; i++) { k += firc_subnet6_is_bare(&sub6[i], nets); }
    }
    if (k == 0) { return FIRC_OK; }
    firc_nf_prefix_t *v = calloc(k, sizeof(*v));
    if (v == NULL) { return FIRC_ERR_NOMEM; }
    firc_nf_prefixes_t bare = {.v = v, .n = 0};
    if (family == 4) {
        for (size_t i = 0; i < n_sub4; i++) {
            if (!firc_subnet4_is_bare(&sub4[i], nets)) { continue; }
            put_prefix(&v[bare.n++], 4, sub4[i].addr, 4, sub4[i].cidr, 32);
        }
    } else {
        for (size_t i = 0; i < n_sub6; i++) {
            if (!firc_subnet6_is_bare(&sub6[i], nets)) { continue; }
            put_prefix(&v[bare.n++], 6, sub6[i].addr, 16, sub6[i].cidr, 128);
        }
    }
    firc_runsort(v, bare.n, sizeof(*v), prefix_cmp);
    size_t u = 0;
    for (size_t i = 0; i < bare.n; i++) {
        if (u == 0 || prefix_cmp(&v[u - 1], &v[i]) != 0) { v[u++] = v[i]; }
    }
    out->v = v;
    out->n = u;
    return FIRC_OK;
}

firc_err_t firc_ipset_to_link_bare(const firc_ipset_to_link_t *l, uint8_t family, firc_nf_prefixes_t *out) {
    g_bare_builds++;
    return firc_nf_prefixes_bare(l->subs.v4, l->subs.n4, l->subs.v6, l->subs.n6, family, l->nets, out);
}

static const uint64_t prefix_hash_init = UINT64_C(0xcbf29ce484222325);

static uint64_t prefix_hash_add(uint64_t hash, uint8_t cidr, const uint8_t *addr, size_t len) {
    hash = (hash ^ cidr) * UINT64_C(0x100000001b3);
    for (size_t j = 0; j < len; j++) { hash = (hash ^ addr[j]) * UINT64_C(0x100000001b3); }
    return hash;
}

firc_nf_print_t firc_nf_prefixes_print(const firc_nf_prefixes_t *p) {
    uint64_t h = prefix_hash_init;
    for (size_t i = 0; i < p->n; i++) {
        const firc_nf_prefix_t *prefix = &p->v[i];
        h = prefix_hash_add(h, prefix->cidr, prefix->addr, prefix->family == 6 ? 16 : 4);
    }
    return (firc_nf_print_t){.n = p->n, .hash = h};
}

static firc_nf_print_t print_bare(const firc_subnets_t *s, uint8_t family, const firc_nf_nets_t *nets) {
    firc_nf_print_t print = {.n = 0, .hash = prefix_hash_init};
    firc_nf_prefix_t last = {0};
    bool six = family == 6;
    for (size_t i = 0; i < (six ? s->n6 : s->n4); i++) {
        if (six ? !firc_subnet6_is_bare(&s->v6[i], nets) : !firc_subnet4_is_bare(&s->v4[i], nets)) { continue; }
        firc_nf_prefix_t p = {0};
        put_prefix(&p, family, six ? s->v6[i].addr : s->v4[i].addr, six ? 16 : 4, six ? s->v6[i].cidr : s->v4[i].cidr,
                   six ? 128 : 32);
        if (print.n > 0 && prefix_cmp(&last, &p) == 0) { continue; }
        print.hash = prefix_hash_add(print.hash, p.cidr, p.addr, six ? 16 : 4);
        print.n++;
        last = p;
    }
    return print;
}

firc_err_t firc_ipset_to_link_set_name_of(const char *chain, uint8_t family, bool scratch, char *out, size_t cap) {
    if (family != 4 && family != 6) { return FIRC_ERR_INVAL; }
    size_t lim = cap < FIRC_SET_NAME_MAX ? cap : FIRC_SET_NAME_MAX;
    int n = snprintf(out, cap, "%s%c%u", chain, scratch ? 'T' : 'S', (unsigned)family);
    return n < 0 || (size_t)n >= lim ? FIRC_ERR_INVAL : FIRC_OK;
}

const char *firc_ipset_to_link_chain(const firc_ipset_to_link_t *l) {
    return l->chain_name;
}

void firc_nf_prefixes_lengths(const firc_nf_prefixes_t *now, bool present[2][129]) {
    memset(present, 0, 2 * sizeof(present[0]));
    for (size_t i = 0; i < now->n; i++) { present[now->v[i].family == 6][now->v[i].cidr] = true; }
}

bool firc_nf_prefixes_cover(const firc_nf_prefixes_t *now, bool present[2][129], const firc_nf_prefix_t *w) {
    size_t len = w->family == 6 ? 16 : 4;
    for (unsigned c = 0; c <= w->cidr; c++) {
        if (!present[w->family == 6][c]) { continue; }
        firc_nf_prefix_t key = {.family = w->family, .cidr = (uint8_t)c};
        memcpy(key.addr, w->addr, len);
        mask_prefix(key.addr, c, len);
        if (bsearch(&key, now->v, now->n, sizeof(*now->v), prefix_cmp) != NULL) { return true; }
    }
    return false;
}

static bool kept_at(const firc_nf_prefixes_t *now, size_t *at, const firc_nf_prefix_t *w) {
    while (*at < now->n && prefix_cmp(&now->v[*at], w) < 0) { (*at)++; }
    return *at < now->n && prefix_cmp(&now->v[*at], w) == 0;
}

bool firc_nf_prefixes_narrow(const firc_nf_prefixes_t *was, const firc_nf_prefixes_t *now) {
    bool present[2][129];
    firc_nf_prefixes_lengths(now, present);
    size_t at = 0;
    for (size_t i = 0; i < was->n; i++) {
        if (!kept_at(now, &at, &was->v[i]) && !firc_nf_prefixes_cover(now, present, &was->v[i])) { return true; }
    }
    return false;
}

firc_err_t firc_nf_prefixes_lost(const firc_nf_prefixes_t *was, const firc_nf_prefixes_t *now, firc_nf_prefixes_t *out) {
    out->v = NULL;
    out->n = 0;
    if (was->n == 0) { return FIRC_OK; }
    firc_nf_prefix_t *v = malloc(was->n * sizeof(*v));
    if (v == NULL) { return FIRC_ERR_NOMEM; }
    bool present[2][129];
    firc_nf_prefixes_lengths(now, present);
    size_t n = 0, at = 0;
    for (size_t i = 0; i < was->n; i++) {
        if (!kept_at(now, &at, &was->v[i]) && !firc_nf_prefixes_cover(now, present, &was->v[i])) { v[n++] = was->v[i]; }
    }
    if (n == 0) {
        free(v);
        return FIRC_OK;
    }
    out->v = v;
    out->n = n;
    return FIRC_OK;
}

firc_err_t firc_nf_prefixes_join(firc_nf_prefixes_t *to, const firc_nf_prefix_t *p, size_t n) {
    if (n == 0) { return FIRC_OK; }
    firc_nf_prefix_t *add = malloc(n * sizeof(*add));
    firc_nf_prefix_t *out = malloc((to->n + n) * sizeof(*out));
    if (add == NULL || out == NULL) {
        free(add);
        free(out);
        return FIRC_ERR_NOMEM;
    }
    memcpy(add, p, n * sizeof(*add));
    firc_runsort(add, n, sizeof(*add), prefix_cmp);
    size_t i = 0, j = 0, k = 0;
    while (i < to->n || j < n) {
        const firc_nf_prefix_t *next = j >= n || (i < to->n && prefix_cmp(&to->v[i], &add[j]) <= 0) ? &to->v[i++] : &add[j++];
        if (k == 0 || prefix_cmp(&out[k - 1], next) != 0) { out[k++] = *next; }
    }
    free(add);
    free(to->v);
    to->v = out;
    to->n = k;
    return FIRC_OK;
}

void firc_nf_prefixes_clear(firc_nf_prefixes_t *p) {
    if (p == NULL) { return; }
    free(p->v);
    p->v = NULL;
    p->n = 0;
}

void firc_nf_devices_clear(firc_nf_devices_t *d) {
    if (d == NULL) { return; }
    free(d->deny);
    free(d->allow);
    memset(d, 0, sizeof(*d));
}

/* Only the fields of the source's kind, never memcmp: the padding is garbage. */
static bool source_equal(const firc_nf_source_t *a, const firc_nf_source_t *b) {
    if (a->kind != b->kind) { return false; }
    switch (a->kind) {
    case FIRC_NF_SRC_ADDR:
        return a->family == b->family && a->prefix == b->prefix &&
               memcmp(a->addr, b->addr, a->family == 6 ? 16 : 4) == 0;
    case FIRC_NF_SRC_MAC:
        return memcmp(a->mac, b->mac, sizeof(a->mac)) == 0;
    case FIRC_NF_SRC_MARK:
        return ((a->mark ^ b->mark) & FIRC_MARK_POLICY_MASK) == 0;
    default:
        return true;
    }
}

static bool sources_equal(const firc_nf_source_t *a, const firc_nf_source_t *b, size_t n) {
    for (size_t i = 0; i < n; i++) {
        if (!source_equal(&a[i], &b[i])) { return false; }
    }
    return true;
}

firc_err_t firc_nf_devices_push(firc_nf_devices_t *d, bool deny, const firc_nf_source_t *s) {
    firc_nf_source_t **v = deny ? &d->deny : &d->allow;
    size_t *n = deny ? &d->n_deny : &d->n_allow;
    size_t *cap = deny ? &d->cap_deny : &d->cap_allow;
    for (size_t i = 0; i < *n; i++) {
        if (source_equal(&(*v)[i], s)) { return FIRC_OK; }
    }
    if (*n >= *cap) {
        size_t room = *n != 0 ? *n * 2 : 4;
        firc_nf_source_t *grown = realloc(*v, room * sizeof(*grown));
        if (grown == NULL) { return FIRC_ERR_NOMEM; }
        *v = grown;
        *cap = room;
    }
    (*v)[(*n)++] = *s;
    return FIRC_OK;
}

bool firc_nf_devices_equal(const firc_nf_devices_t *a, const firc_nf_devices_t *b) {
    return a->active == b->active && a->allow_all == b->allow_all && a->n_deny == b->n_deny &&
           a->n_allow == b->n_allow && sources_equal(a->deny, b->deny, a->n_deny) &&
           sources_equal(a->allow, b->allow, a->n_allow);
}

static bool source_in(const firc_nf_source_t *s, const firc_nf_source_t *v, size_t n) {
    for (size_t i = 0; i < n; i++) {
        if (source_equal(s, &v[i])) { return true; }
    }
    return false;
}

/* An inactive chain counts as marking every device. */
bool firc_nf_devices_narrows(const firc_nf_devices_t *was, const firc_nf_devices_t *now) {
    if (was->active && !was->allow_all && was->n_allow == 0) { return false; }
    bool was_all = !was->active || was->allow_all;
    bool now_all = !now->active || now->allow_all;
    size_t was_deny = was->active ? was->n_deny : 0;
    size_t now_deny = now->active ? now->n_deny : 0;
    for (size_t i = 0; i < now_deny; i++) {
        if (!source_in(&now->deny[i], was->deny, was_deny)) { return true; }
    }
    if (now_all) { return false; }
    if (was_all) { return true; }
    for (size_t i = 0; i < was->n_allow; i++) {
        if (!source_in(&was->allow[i], now->allow, now->n_allow)) { return true; }
    }
    return false;
}

static firc_err_t sources_copy(const firc_nf_source_t *src, size_t n, firc_nf_source_t **out) {
    *out = NULL;
    if (n == 0) { return FIRC_OK; }
    *out = malloc(n * sizeof(**out));
    if (*out == NULL) { return FIRC_ERR_NOMEM; }
    memcpy(*out, src, n * sizeof(**out));
    return FIRC_OK;
}

firc_err_t firc_nf_devices_copy(firc_nf_devices_t *dst, const firc_nf_devices_t *src) {
    firc_nf_devices_t c = {.active = src->active, .allow_all = src->allow_all, .n_deny = src->n_deny,
                           .n_allow = src->n_allow, .cap_deny = src->n_deny, .cap_allow = src->n_allow};
    firc_err_t err = sources_copy(src->deny, src->n_deny, &c.deny);
    if (err == FIRC_OK) { err = sources_copy(src->allow, src->n_allow, &c.allow); }
    if (err != FIRC_OK) {
        firc_nf_devices_clear(&c);
        memset(dst, 0, sizeof(*dst));
        return err;
    }
    *dst = c;
    return FIRC_OK;
}

firc_err_t firc_ipset_to_link_set_devices(firc_ipset_to_link_t *l, const firc_nf_devices_t *d, bool *changed) {
    if (l == NULL || d == NULL) { return FIRC_ERR_INVAL; }
    bool same = firc_nf_devices_equal(&l->dev, d);
    if (changed) { *changed = !same; }
    if (same) { return FIRC_OK; }
    firc_nf_devices_t c;
    firc_err_t err = firc_nf_devices_copy(&c, d);
    if (err != FIRC_OK) { return err; }
    firc_nf_devices_clear(&l->dev);
    l->dev = c;
    return FIRC_OK;
}

const firc_nf_devices_t *firc_ipset_to_link_devices(const firc_ipset_to_link_t *l) { return &l->dev; }

static const char *proto_name(uint8_t proto) {
    return proto == IPPROTO_TCP ? "tcp" : proto == IPPROTO_UDP ? "udp" : NULL;
}

static firc_err_t emit_subnet_rule(const spot_t *at, const char *const *dst, size_t nd, const char *const *set, size_t ns,
                                   uint8_t proto, const char *ports) {
    char handled[32];
    snprintf(handled, sizeof(handled), "0x%x/0x%x", FIRC_MARK_HANDLED, FIRC_MARK_HANDLED);
    const char *pn = proto_name(proto);
    const char *head[8];
    size_t nh = 0;
    for (size_t i = 0; i < nd; i++) { head[nh++] = dst[i]; }
    if (pn != NULL) { head[nh++] = "-p"; head[nh++] = pn; }
    const char *pm[4];
    size_t np = 0;
    if (pn != NULL && firc_ports_text(ports)[0] != '\0') {
        bool list = strchr(ports, ',') != NULL;
        pm[np++] = "-m";
        pm[np++] = list ? "multiport" : pn;
        pm[np++] = list ? "--dports" : "--dport";
        pm[np++] = ports;
    }
    const char *mk[32], *cm[32];
    size_t nm = 0, nc = 0;
    for (size_t i = 0; i < nh; i++) { mk[nm++] = head[i]; cm[nc++] = head[i]; }
    const char *dir[] = {"-m", "conntrack", "--ctdir", "ORIGINAL"};
    const char *unm[] = {"-m", "mark", "!", "--mark", handled};
    if (at->mark_str != NULL) {
        for (size_t i = 0; i < 4; i++) { mk[nm++] = dir[i]; cm[nc++] = dir[i]; }
        for (size_t i = 0; i < 5; i++) { mk[nm++] = unm[i]; }
    }
    for (size_t i = 0; i < ns; i++) { mk[nm++] = set[i]; cm[nc++] = set[i]; }
    for (size_t i = 0; i < np; i++) { mk[nm++] = pm[i]; cm[nc++] = pm[i]; }
    if (at->jump != NULL || at->mark_str == NULL) {
        mk[nm++] = "-j";
        mk[nm++] = at->jump != NULL ? at->jump : "DROP";
        return put(at, mk, nm);
    }
    const char *tgt[] = {"-j", "MARK", "--set-xmark", at->mark_str};
    for (size_t i = 0; i < 4; i++) { mk[nm++] = tgt[i]; }
    firc_err_t err = put(at, mk, nm);
    if (err != FIRC_OK) { return err; }
    const char *save[] = {"-j", "CONNMARK", "--save-mark", "--nfmask", "0x40ff0000", "--ctmask", "0x40ff0000"};
    for (size_t i = 0; i < 7; i++) { cm[nc++] = save[i]; }
    return put(at, cm, nc);
}

static firc_err_t emit_singles(const spot_t *at, const firc_ipv4_subnet_t *v4, const firc_ipv6_subnet_t *v6, size_t n,
                               const firc_nf_nets_t *nets, bool wide) {
    bool is6 = v6 != NULL;
    uint8_t fam = is6 ? 6 : 4;
    char addr[INET6_ADDRSTRLEN], cidr[64];
    for (size_t i = 0; i < n; i++) {
        const uint8_t *raw = is6 ? v6[i].addr : v4[i].addr;
        uint8_t prefix = is6 ? v6[i].cidr : v4[i].cidr;
        bool bare = is6 ? firc_subnet6_is_bare(&v6[i], nets) : firc_subnet4_is_bare(&v4[i], nets);
        if (bare || firc_nf_wide(nets, fam, raw, prefix) != wide) { continue; }
        if (inet_ntop(is6 ? AF_INET6 : AF_INET, raw, addr, sizeof(addr)) == NULL) { return FIRC_ERR_INVAL; }
        snprintf(cidr, sizeof(cidr), "%s/%u", addr, (unsigned)prefix);
        const char *dst[] = {"-d", cidr};
        firc_err_t err = emit_subnet_rule(at, dst, prefix != 0 ? 2 : 0, NULL, 0, is6 ? v6[i].proto : v4[i].proto,
                                          is6 ? v6[i].ports : v4[i].ports);
        if (err != FIRC_OK) { return err; }
    }
    return FIRC_OK;
}

static firc_err_t emit_net_returns(const spot_t *at, const firc_ipv4_subnet_t *v4, const firc_ipv6_subnet_t *v6, size_t n,
                                   const firc_nf_nets_t *nets) {
    bool is6 = v6 != NULL;
    uint8_t fam = is6 ? 6 : 4;
    char addr[INET6_ADDRSTRLEN], cidr[64];
    for (size_t k = 0; nets != NULL && k < nets->n; k++) {
        const firc_nf_prefix_t *c = &nets->v[k];
        bool held = false;
        for (size_t i = 0; i < n && !held; i++) {
            held = holds(c, fam, is6 ? v6[i].addr : v4[i].addr, is6 ? v6[i].cidr : v4[i].cidr);
        }
        if (!held) { continue; }
        if (inet_ntop(is6 ? AF_INET6 : AF_INET, c->addr, addr, sizeof(addr)) == NULL) { return FIRC_ERR_INVAL; }
        snprintf(cidr, sizeof(cidr), "%s/%u", addr, (unsigned)c->cidr);
        const char *ret[] = {"-d", cidr, "-j", "RETURN"};
        firc_err_t err = put(at, ret, 4);
        if (err != FIRC_OK) { return err; }
    }
    return FIRC_OK;
}

static firc_err_t build_subnets(const spot_t *at, const char *chain_name, const firc_ipv4_subnet_t *v4, size_t n4,
                                const firc_ipv6_subnet_t *v6, size_t n6, const firc_nf_wans_t *wans,
                                const firc_nf_nets_t *nets) {
    bool is6 = firc_ipt_proto(at->ipt) == FIRC_IPT_PROTO_IPV6;
    size_t n = is6 ? n6 : n4;
    const firc_ipv4_subnet_t *f4 = is6 ? NULL : v4;
    const firc_ipv6_subnet_t *f6 = is6 ? v6 : NULL;
    if (n == 0) { return FIRC_OK; }
    bool any_bare = false;
    for (size_t i = 0; i < n; i++) {
        if ((is6 ? v6[i].proto : v4[i].proto) == 0 && firc_ports_text(is6 ? v6[i].ports : v4[i].ports)[0] != '\0') {
            return FIRC_ERR_INVAL;
        }
        any_bare = any_bare || (is6 ? firc_subnet6_is_bare(&v6[i], nets) : firc_subnet4_is_bare(&v4[i], nets));
    }
    for (size_t i = 0; wans != NULL && i < wans->n; i++) {
        const char *in[] = {"-i", wans->name[i], "-j", "RETURN"};
        firc_err_t err = put(at, in, 4);
        if (err != FIRC_OK) { return err; }
    }
    firc_err_t err = FIRC_OK;
    if (at->mark_str == NULL) {
        const char *other[] = {"-m", "conntrack", "--ctstate", "DNAT", "-j", "RETURN"};
        err = put(at, other, 6);
    } else if (firc_ipt_has(at->ipt, "addrtype")) {
        const char *local[] = {"-m", "addrtype", "--dst-type", "LOCAL", "-j", "RETURN"};
        err = put(at, local, 6);
    }
    if (err != FIRC_OK) { return err; }
    if (any_bare) {
        char set[FIRC_SET_NAME_MAX];
        err = firc_ipset_to_link_set_name_of(chain_name, is6 ? 6 : 4, false, set, sizeof(set));
        if (err != FIRC_OK) { return err; }
        const char *dst[] = {"-m", "set", "--match-set", set, "dst"};
        err = emit_subnet_rule(at, NULL, 0, dst, 5, 0, "");
        if (err != FIRC_OK) { return err; }
    }
    err = emit_singles(at, f4, f6, n, nets, false);
    if (err == FIRC_OK) { err = emit_net_returns(at, f4, f6, n, nets); }
    if (err == FIRC_OK) { err = emit_singles(at, f4, f6, n, nets, true); }
    return err;
}

firc_err_t firc_ipset_to_link_build_subnet_rules_dev(firc_ipt_t *ipt, const char *chain_name, uint32_t mark,
                                                     const firc_ipv4_subnet_t *v4, size_t n4,
                                                     const firc_ipv6_subnet_t *v6, size_t n6,
                                                     const firc_nf_devices_t *dev, const firc_nf_wans_t *wans,
                                                     const firc_nf_nets_t *nets) {
    if (!ipt) { return FIRC_OK; }
    bool with_dev = dev != NULL && dev->active;
    char dchain[128];
    if (with_dev && firc_ipset_to_link_devices_chain_of(chain_name, dchain, sizeof(dchain)) != FIRC_OK) {
        return FIRC_ERR_INVAL;
    }
    char mark_str[32];
    snprintf(mark_str, sizeof(mark_str), "0x%x/0x%x", mark, FIRC_MARK_WRITE_MASK);
    const spot_t at = {.ipt = ipt, .table = "mangle", .chain = chain_name, .mark_str = mark_str,
                       .jump = with_dev ? dchain : NULL};
    return build_subnets(&at, chain_name, v4, n4, v6, n6, wans, nets);
}

static void count_chunk(void *ud, const char *group_id, unsigned family, const firc_ip_t *base, uint8_t prefix) {
    (void)group_id;
    (void)base;
    (void)prefix;
    size_t *n = ud;
    n[family == FIRC_FAM_V6]++;
}

static firc_err_t open_gap(firc_ipt_t *ipt, const char *gchain) {
    char gap[128];
    int w = snprintf(gap, sizeof(gap), "%s%s", firc_ipt_prefix(ipt), FIRC_GAP_CHAIN_SUFFIX);
    if (w < 0 || (size_t)w >= sizeof(gap)) { return FIRC_ERR_INVAL; }
    firc_err_t err = firc_ipt_register_chain_override(ipt, "filter", gchain);
    if (err == FIRC_OK && !firc_ipt_staged(ipt, "filter", gap)) {
        char unmarked[32], policy[32];
        snprintf(unmarked, sizeof(unmarked), "0x0/0x%x", FIRC_MARK_HANDLED);
        snprintf(policy, sizeof(policy), "0x%x/0x%x", FIRC_MARK_FIRMWARE, FIRC_MARK_FIRMWARE_MASK);
        const char *fresh[] = {"-m", "mark", "--mark", unmarked, "-m", "conntrack", "--ctstate", "NEW", "-j", gap};
        const char *stamped[] = {"-m", "mark", "--mark", unmarked, "-m", "connmark", "--mark", policy, "-m", "conntrack",
                                 "--ctstate", "ESTABLISHED", "--ctdir", "ORIGINAL", "-j", gap};
        err = firc_ipt_register_chain_override(ipt, "filter", gap);
        if (err == FIRC_OK) { err = firc_ipt_insert(ipt, "filter", "FORWARD", 1, stamped, 16); }
        if (err == FIRC_OK) { err = firc_ipt_insert(ipt, "filter", "FORWARD", 1, fresh, 10); }
    }
    const char *jump[] = {"-j", gchain};
    return err == FIRC_OK ? firc_ipt_append(ipt, "filter", gap, jump, 2) : err;
}

firc_err_t firc_ipset_to_link_build_gap(firc_ipt_t *ipt, const char *chain_name, const firc_fakeip_snapshot_t *snap,
                                        const char *group_id, const firc_ipv4_subnet_t *v4, size_t n4,
                                        const firc_ipv6_subnet_t *v6, size_t n6, const firc_nf_devices_t *dev,
                                        const firc_nf_wans_t *wans, const firc_nf_nets_t *nets) {
    if (!ipt) { return FIRC_OK; }
    bool is6 = firc_ipt_proto(ipt) == FIRC_IPT_PROTO_IPV6;
    bool named = snap != NULL && group_id != NULL;
    size_t chunks[2] = {0, 0};
    if (named) { firc_fakeip_snapshot_walk_chunks(snap, group_id, count_chunk, chunks); }
    if (chunks[is6] == 0 && (is6 ? n6 : n4) == 0) { return FIRC_OK; }
    bool with_dev = dev != NULL && dev->active;
    char gchain[128], dchain[128];
    int w = snprintf(gchain, sizeof(gchain), "%s%s", chain_name, FIRC_GAP_GROUP_SUFFIX);
    if (w < 0 || (size_t)w >= sizeof(gchain) ||
        firc_ipset_to_link_devices_chain_of(chain_name, dchain, sizeof(dchain)) != FIRC_OK) {
        return FIRC_ERR_INVAL;
    }
    const spot_t devices = {.ipt = ipt, .table = "filter", .chain = dchain};
    firc_err_t err = with_dev ? emit_devices_chain(&devices, dev) : FIRC_OK;
    if (err == FIRC_OK) { err = open_gap(ipt, gchain); }
    if (err != FIRC_OK) { return err; }
    chunk_emit_t e = {
        .at = {.ipt = ipt, .table = "filter", .chain = gchain, .jump = with_dev ? dchain : NULL},
        .want_family = is6 ? FIRC_FAM_V6 : FIRC_FAM_V4,
        .err = FIRC_OK,
    };
    if (named) { firc_fakeip_snapshot_walk_chunks(snap, group_id, emit_chunk_rule, &e); }
    return e.err != FIRC_OK ? e.err : build_subnets(&e.at, chain_name, v4, n4, v6, n6, wans, nets);
}

firc_err_t firc_ipset_to_link_build_subnet_rules(firc_ipt_t *ipt, const char *chain_name,
                                                 uint32_t mark, const firc_ipv4_subnet_t *v4,
                                                 size_t n4, const firc_ipv6_subnet_t *v6,
                                                 size_t n6) {
    return firc_ipset_to_link_build_subnet_rules_dev(ipt, chain_name, mark, v4, n4, v6, n6, NULL, NULL, NULL);
}

firc_err_t firc_ipset_to_link_stage_for_test(firc_ipset_to_link_t *l) {
    if (!l) { return FIRC_ERR_INVAL; }
    firc_err_t e4 = build_iptables_rules(l, l->ipt4);
    firc_err_t e6 = build_iptables_rules(l, l->ipt6);
    return e4 != FIRC_OK ? e4 : e6;
}

firc_err_t firc_ipset_to_link_prepare_iptables(firc_ipset_to_link_t *l) {
    if (!l || !l->enabled) { return FIRC_OK; }

    firc_err_t e4 = build_iptables_rules(l, l->ipt4);
    firc_err_t e6 = build_iptables_rules(l, l->ipt6);
    return e4 != FIRC_OK ? e4 : e6;
}

static firc_err_t insert_ip_rule(firc_ipset_to_link_t *l, const char **failed) {
    /* Reject routes before the rule: a marked packet must never take the group's default. */
    if (l->pool != NULL) {
        l->pool_rejected = true; /* set first: rollback removes a half-installed pair */
        firc_err_t err = firc_pool_reject_install(l->rtnl, l->pool, l->table,
                                                  FIRC_POOL_REJECT_METRIC_GROUP);
        if (err != FIRC_OK) { *failed = "pool reject route"; return err; }
    } else {
        FIRC_WARN("no address pool for chain %s: its table cannot reject pool traffic",
                  l->chain_name);
    }
    /* The reply twin goes in before the rule it guards. */
    if (l->ipt4 && !is_blackhole(l)) {
        uint32_t value = firc_mark_group_value(l->mark_field);
        for (size_t i = 0; i < l->n_ifaces; i++) {
            (void)firc_rtnl_rule_del_reply(l->rtnl, AF_INET, value, FIRC_MARK_GROUP_MASK, l->ifaces[i], RT_TABLE_MAIN,
                                           FIRC_RULE_PRIORITY_REPLY);
            firc_err_t rerr = firc_rtnl_rule_add_reply(l->rtnl, AF_INET, value, FIRC_MARK_GROUP_MASK, l->ifaces[i],
                                                       RT_TABLE_MAIN, FIRC_RULE_PRIORITY_REPLY);
            if (rerr != FIRC_OK) {
                *failed = "ip rule";
                return rerr;
            }
            l->reply_added[i] = true;
        }
    }
    if (l->ipt4) {
        (void)firc_rtnl_rule_del(l->rtnl, AF_INET, firc_mark_group_value(l->mark_field), FIRC_MARK_GROUP_MASK, l->table, firc_rule_priority_for_field(l->mark_field));
        firc_err_t err = firc_rtnl_rule_add(l->rtnl, AF_INET, firc_mark_group_value(l->mark_field), FIRC_MARK_GROUP_MASK, l->table, firc_rule_priority_for_field(l->mark_field));
        if (err != FIRC_OK) { *failed = "ip rule"; return err; }
        l->v4.rule_added = true;
    }
    if (l->ipt6) {
        (void)firc_rtnl_rule_del(l->rtnl, AF_INET6, firc_mark_group_value(l->mark_field), FIRC_MARK_GROUP_MASK, l->table, firc_rule_priority_for_field(l->mark_field));
        firc_err_t err = firc_rtnl_rule_add(l->rtnl, AF_INET6, firc_mark_group_value(l->mark_field), FIRC_MARK_GROUP_MASK, l->table, firc_rule_priority_for_field(l->mark_field));
        if (err != FIRC_OK) { *failed = "ip rule"; return err; }
        l->v6.rule_added = true;
    }

    return FIRC_OK;
}

static firc_err_t delete_ip_rule(firc_ipset_to_link_t *l) {
    firc_err_t first_err = FIRC_OK;
    /* Rules out before reject routes, or a marked packet takes the default. */
    if (l->v4.rule_added) {
        firc_err_t err = firc_rtnl_rule_del(l->rtnl, AF_INET, firc_mark_group_value(l->mark_field), FIRC_MARK_GROUP_MASK, l->table, firc_rule_priority_for_field(l->mark_field));
        if (err != FIRC_OK && first_err == FIRC_OK) { first_err = err; }
        l->v4.rule_added = false;
    }
    for (size_t i = 0; i < l->n_ifaces; i++) {
        if (!l->reply_added[i]) { continue; }
        firc_err_t err = firc_rtnl_rule_del_reply(l->rtnl, AF_INET, firc_mark_group_value(l->mark_field),
                                                  FIRC_MARK_GROUP_MASK, l->ifaces[i], RT_TABLE_MAIN,
                                                  FIRC_RULE_PRIORITY_REPLY);
        if (err != FIRC_OK && first_err == FIRC_OK) { first_err = err; }
        l->reply_added[i] = false;
    }
    if (l->v6.rule_added) {
        firc_err_t err = firc_rtnl_rule_del(l->rtnl, AF_INET6, firc_mark_group_value(l->mark_field), FIRC_MARK_GROUP_MASK, l->table, firc_rule_priority_for_field(l->mark_field));
        if (err != FIRC_OK && first_err == FIRC_OK) { first_err = err; }
        l->v6.rule_added = false;
    }
    if (l->pool_rejected && l->pool != NULL) {
        firc_err_t err = firc_pool_reject_remove(l->rtnl, l->pool, l->table,
                                                 FIRC_POOL_REJECT_METRIC_GROUP);
        if (err != FIRC_OK && first_err == FIRC_OK) { first_err = err; }
        l->pool_rejected = false;
    }
    return first_err;
}

firc_err_t firc_iface_route_update(firc_rtnl_t *r, int family, uint32_t table, const char *iface_name,
                                  int ifindex, bool point_to_point, firc_iface_route_t *st) {
    bool has_gw = false;
    uint8_t gw[16] = {0};
    uint8_t gw_len = 0;

    if (!point_to_point) {
        bool found;
        bool gatewayless = false;
        firc_err_t err =
            firc_rtnl_gateway_for_iface2(r, family, ifindex, &found, gw, &gw_len, &gatewayless);
        if (err == FIRC_OK && !found && gatewayless) {
            /* On-link default: drop the learnt gateway, or a dead one stays forever. */
            FIRC_DEBUG("%s has a default route with no gateway; the group's default follows it", iface_name);
        } else if (err != FIRC_OK || !found) {
            /* No default found is not "no gateway": keep the last one rather than write a dev-only route. */
            if (err != FIRC_OK) {
                FIRC_WARN("gateway lookup failed for %s: %s; keeping the gateway last written", iface_name,
                          firc_err_str(err));
            } else if (st->has_gw) {
                FIRC_DEBUG("no default route on %s yet; keeping the gateway last written", iface_name);
            }
            if (st->has_gw) {
                has_gw = true;
                gw_len = st->gw_len;
                memcpy(gw, st->gw, sizeof(gw));
            }
        } else {
            has_gw = true;
        }
    }

    /* Always rewritten with NLM_F_REPLACE: link-down purges device routes behind our back. */
    bool unavailable = false;
    firc_err_t err = firc_rtnl_route_add_iface(r, family, table, FIRC_IFACE_ROUTE_METRIC, ifindex,
                                               has_gw ? gw : NULL, gw_len, &unavailable);
    if (err != FIRC_OK) { return err; }
    if (unavailable) {
        FIRC_DEBUG("interface %s is down or not ready for this IP family, skipping route", iface_name);
        st->present = false;
        return FIRC_OK;
    }

    st->present = true;
    st->has_gw = has_gw;
    st->gw_len = gw_len;
    memcpy(st->gw, gw, sizeof(st->gw));
    return FIRC_OK;
}

firc_err_t firc_iface_route_remove(firc_rtnl_t *r, int family, uint32_t table, const char *iface_name,
                                  firc_iface_route_t *st) {
    if (!st->present) { return FIRC_OK; }
    firc_link_info_t li;
    bool found;
    firc_rtnl_link_by_name(r, iface_name, &li, &found);
    int ifindex = found ? li.ifindex : 0;
    st->present = false;
    return firc_rtnl_route_del_iface(r, family, table, FIRC_IFACE_ROUTE_METRIC, ifindex,
                                     st->has_gw ? st->gw : NULL, st->gw_len);
}

static firc_err_t update_iface_route(firc_ipset_to_link_t *l, int family, int ifindex,
                                   bool point_to_point, family_state_t *fs) {
    return firc_iface_route_update(l->rtnl, family, l->table, active_name(l), ifindex, point_to_point,
                                   &fs->route);
}

static void keep_first(firc_err_t *first, firc_err_t err) {
    if (*first == FIRC_OK) { *first = err; }
}

static uint8_t fallback_type(int family) { return family == AF_INET6 ? RTN_UNREACHABLE : RTN_BLACKHOLE; }

static firc_err_t update_v6_route(firc_ipset_to_link_t *l, const firc_link_info_t *li) {
    bool carries = false;
    firc_err_t err = firc_rtnl_iface_carries_v6(l->rtnl, li->ifindex, &carries);
    if (err != FIRC_OK) { return err; }
    err = carries ? update_iface_route(l, AF_INET6, li->ifindex, li->point_to_point, &l->v6)
                  : firc_iface_route_remove(l->rtnl, AF_INET6, l->table, active_name(l), &l->v6.route);
    if (err != FIRC_OK) { return err; }
    if (carries != l->v6_carries || !l->v6_known) {
        if (!carries) {
            FIRC_DEBUG("%s carries no IPv6: its group's names get no IPv6 address", active_name(l));
        } else if (l->v6_known) {
            FIRC_DEBUG("%s carries IPv6 again: its group's names get IPv6 addresses", active_name(l));
        }
        l->v6_known = true;
        l->v6_carries = carries;
    }
    return FIRC_OK;
}

static firc_err_t update_iface_routes(firc_ipset_to_link_t *l, const firc_link_info_t *li) {
    firc_err_t first = FIRC_OK;
    if (l->ipt4) { keep_first(&first, update_iface_route(l, AF_INET, li->ifindex, li->point_to_point, &l->v4)); }
    if (l->ipt6) { keep_first(&first, update_v6_route(l, li)); }
    return first;
}

static firc_err_t add_fallback(firc_ipset_to_link_t *l, int family, family_state_t *fs) {
    firc_err_t err = firc_rtnl_route_add_reject(l->rtnl, family, l->table, 20, fallback_type(family));
    if (err == FIRC_OK) { fs->fallback_added = true; }
    return err;
}

static bool say_missing(firc_ipset_to_link_t *l, bool found, const firc_link_info_t *li) {
    if (!found) {
        bool ours = l->tunnel_dev != NULL && l->tunnel_dev(l->tunnel_ud, active_name(l));
        firc_log_level_t level = ours ? FIRC_LOG_INFO : FIRC_LOG_WARN;
        firc_logrep_fail(&l->link_missing, level, NULL, "interface %s not found, it can be caught later",
                         active_name(l));
        return true;
    }
    if (!li->up) {
        firc_logrep_fail(&l->link_missing, FIRC_LOG_WARN, NULL, "interface %s is down", active_name(l));
        return true;
    }
    return false;
}

static firc_err_t insert_iface_route(firc_ipset_to_link_t *l) {
    firc_link_info_t li;
    bool found;
    firc_err_t err = firc_rtnl_link_by_name(l->rtnl, active_name(l), &li, &found);
    if (err != FIRC_OK) { return err; }
    if (say_missing(l, found, &li)) { return FIRC_OK; }
    (void)firc_logrep_ok(&l->link_missing, NULL, "interface %s", active_name(l));
    return update_iface_routes(l, &li);
}

static firc_err_t insert_ip_route(firc_ipset_to_link_t *l) {
    firc_err_t first = FIRC_OK;
    if (l->ipt4) { keep_first(&first, add_fallback(l, AF_INET, &l->v4)); }
    if (l->ipt6) { keep_first(&first, add_fallback(l, AF_INET6, &l->v6)); }
    if (is_blackhole(l) || l->blocked) { return first; }
    keep_first(&first, insert_iface_route(l));
    return first;
}

static firc_err_t delete_ip_route(firc_ipset_to_link_t *l) {
    firc_err_t first_err = FIRC_OK;

    firc_err_t e4 = firc_iface_route_remove(l->rtnl, AF_INET, l->table, active_name(l), &l->v4.route);
    if (e4 != FIRC_OK && first_err == FIRC_OK) { first_err = e4; }
    firc_err_t e6 = firc_iface_route_remove(l->rtnl, AF_INET6, l->table, active_name(l), &l->v6.route);
    if (e6 != FIRC_OK && first_err == FIRC_OK) { first_err = e6; }
    if (l->v4.fallback_added) {
        firc_err_t err = firc_rtnl_route_del_reject(l->rtnl, AF_INET, l->table, 20, fallback_type(AF_INET));
        if (err != FIRC_OK && first_err == FIRC_OK) { first_err = err; }
        l->v4.fallback_added = false;
    }
    if (l->v6.fallback_added) {
        firc_err_t err = firc_rtnl_route_del_reject(l->rtnl, AF_INET6, l->table, 20, fallback_type(AF_INET6));
        if (err != FIRC_OK && first_err == FIRC_OK) { first_err = err; }
        l->v6.fallback_added = false;
    }
    return first_err;
}

/* A zero group value would match every unmarked flow on the router. */
void firc_ipset_to_link_flush_mark(firc_ct_t *ct, uint32_t group_value, const char *who) {
    if (ct == NULL || group_value == 0) { return; }
    size_t dropped = 0;
    /* Handled bit in value and mask: the field alone would flush firmware-policy flows. */
    firc_err_t err = firc_ct_flush_by_mark(ct, group_value | FIRC_MARK_HANDLED,
                                           FIRC_MARK_GROUP_MASK | FIRC_MARK_HANDLED, &dropped);
    if (dropped > 0) {
        FIRC_DEBUG("dropped %zu live flow(s) of %s", dropped, who);
    }
    if (err != FIRC_OK) {
        FIRC_WARN("could not drop all of %s's live flows: %s; any left keep their old route "
                  "until they end",
                  who, firc_err_str(err));
    }
}

uint32_t firc_ipset_to_link_mark_field(const firc_ipset_to_link_t *l) {
    return l == NULL ? 0 : l->mark_field;
}

bool firc_ipset_to_link_has_iface_route(const firc_ipset_to_link_t *l, int family) {
    if (l == NULL) { return false; }
    return family == AF_INET6 ? l->v6.route.present : l->v4.route.present;
}

static firc_err_t teardown(firc_ipset_to_link_t *l) {
    /* Rule first, then routes, so the rule never points at an emptying table. */
    firc_err_t e2 = delete_ip_rule(l);
    firc_err_t e1 = delete_ip_route(l);
    if (e1 != FIRC_OK) { return e1; }
    return e2;
}

firc_err_t firc_ipset_to_link_enable(firc_ipset_to_link_t *l, const char **step) {
    if (l->enabled) { return FIRC_OK; }
    const char *failed = NULL;

    uint32_t idx;
    firc_err_t err = firc_rtnl_alloc_mark_table(l->rtnl, l->start_idx, &idx);
    if (err != FIRC_OK) {
        if (step) { *step = "routing table"; }
        return err;
    }
    l->table = idx;
    uint32_t field = 0;
    /* By group id, so a re-created group keeps the field its live flows carry. */
    firc_err_t ferr = firc_rtnl_alloc_mark_field_for(l->rtnl, l->group_id, &field);
    if (ferr != FIRC_OK) {
        if (step) { *step = "mark field"; }
        return ferr;
    }
    l->mark_field = field;
    if (!firc_mark_for_field(field, &l->mark)) {
        if (step) { *step = "mark field"; }
        return FIRC_ERR_LIMIT;
    }

    /* Routes before the rule that points at them. */
    err = insert_ip_route(l);
    if (err != FIRC_OK) { failed = "route"; }
    if (err == FIRC_OK) { err = insert_ip_rule(l, &failed); }

    if (err != FIRC_OK) {
        teardown(l);
        if (step) { *step = failed; }
        return err;
    }

    l->enabled = true;
    FIRC_DEBUG("using ip table and mark 0x%x for chain %s", l->mark, l->chain_name);
    return FIRC_OK;
}

firc_err_t firc_ipset_to_link_disable(firc_ipset_to_link_t *l) {
    if (!l->enabled) { return FIRC_OK; }
    l->enabled = false;
    return teardown(l);
}

static bool holds_reply(const firc_ipset_to_link_t *l, const char *iif) {
    for (size_t i = 0; i < l->n_ifaces; i++) {
        if (l->reply_added[i] && strcmp(l->ifaces[i], iif) == 0) { return true; }
    }
    return false;
}

firc_err_t firc_ipset_to_link_release(firc_ipset_to_link_t *l, const firc_ipset_to_link_t *newer) {
    if (newer != NULL && newer->mark_field == l->mark_field) {
        for (size_t i = 0; i < l->n_ifaces; i++) {
            if (l->reply_added[i] && holds_reply(newer, l->ifaces[i])) { l->reply_added[i] = false; }
        }
    }
    firc_err_t err = firc_ipset_to_link_disable(l);
    firc_ipset_to_link_free(l);
    return err;
}

firc_err_t firc_ipset_to_link_set_ifaces(firc_ipset_to_link_t *l, const char *const *names, size_t n, size_t active,
                                         bool blocked) {
    if (l == NULL || l->enabled || n == 0 || n > FIRC_IPSET_TO_LINK_IFACES_MAX || active >= n) {
        return FIRC_ERR_INVAL;
    }
    char *copy[FIRC_IPSET_TO_LINK_IFACES_MAX] = {NULL};
    for (size_t i = 0; i < n; i++) {
        copy[i] = strdup(names[i]);
        if (copy[i] == NULL) {
            for (size_t k = 0; k < i; k++) { free(copy[k]); }
            return FIRC_ERR_NOMEM;
        }
    }
    for (size_t i = 0; i < l->n_ifaces; i++) { free(l->ifaces[i]); }
    memcpy(l->ifaces, copy, sizeof(copy));
    l->n_ifaces = n;
    l->active = active;
    l->blocked = blocked;
    return FIRC_OK;
}

firc_err_t firc_ipset_to_link_set_active(firc_ipset_to_link_t *l, size_t to, bool blocked) {
    if (l == NULL || to >= l->n_ifaces) { return FIRC_ERR_INVAL; }
    if (!l->enabled) {
        l->active = to;
        l->blocked = blocked;
        return FIRC_OK;
    }
    firc_err_t first = FIRC_OK;
    if (to != l->active || blocked) {
        keep_first(&first, firc_iface_route_remove(l->rtnl, AF_INET, l->table, active_name(l), &l->v4.route));
        keep_first(&first, firc_iface_route_remove(l->rtnl, AF_INET6, l->table, active_name(l), &l->v6.route));
        memset(&l->v4.route, 0, sizeof(l->v4.route));
        memset(&l->v6.route, 0, sizeof(l->v6.route));
        l->v6_known = false;
        firc_logrep_reset(&l->link_missing);
    }
    l->active = to;
    l->blocked = blocked;
    if (!blocked && !is_blackhole(l)) { keep_first(&first, insert_iface_route(l)); }
    return first;
}

size_t firc_ipset_to_link_active(const firc_ipset_to_link_t *l, bool *blocked) {
    if (blocked != NULL) { *blocked = l->blocked; }
    return l->active;
}

const char *firc_ipset_to_link_active_iface(const firc_ipset_to_link_t *l) { return active_name(l); }

firc_err_t firc_ipset_to_link_on_link_up(firc_ipset_to_link_t *l) {
    if (!l->enabled || l->blocked) { return FIRC_OK; }
    return insert_ip_route(l);
}

void firc_ipset_to_link_set_tunnel_dev(firc_ipset_to_link_t *l, firc_tunnel_dev_fn fn, void *ud) {
    l->tunnel_dev = fn;
    l->tunnel_ud = ud;
}

void firc_ipset_to_link_set_wans(firc_ipset_to_link_t *l, const firc_nf_wans_t *wans) { l->wans = wans; }

void firc_ipset_to_link_remind(firc_ipset_to_link_t *l) {
    if (!l->enabled || l->blocked || l->link_missing.count == 0 || is_blackhole(l)) { return; }
    firc_link_info_t li;
    bool found;
    if (firc_rtnl_link_by_name(l->rtnl, active_name(l), &li, &found) != FIRC_OK) { return; }
    if (found && li.up) {
        (void)firc_logrep_ok(&l->link_missing, NULL, "interface %s", active_name(l));
    } else if (firc_logrep_due(&l->link_missing, UINT64_MAX)) {
        (void)say_missing(l, found, &li);
    }
}

firc_err_t firc_ipset_to_link_on_addr_change(firc_ipset_to_link_t *l) {
    if (!l->enabled || l->blocked || is_blackhole(l)) { return FIRC_OK; }

    firc_link_info_t li;
    bool found;
    firc_err_t err = firc_rtnl_link_by_name(l->rtnl, active_name(l), &li, &found);
    if (err != FIRC_OK) { return err; }
    if (!found) { return FIRC_OK; }
    /* A down link's routes would be refused; link-up puts them back. */
    if (!li.up) { return FIRC_OK; }

    return update_iface_routes(l, &li);
}

