#include "xt_internal.h"

static bool standard_permit(firc_ipt_proto_t fam, const firc_xt_entry_t *e) {
    if (e->fallthrough) { return true; }
    const uint8_t *tg = e->bytes + firc_xt_rd16(e->bytes + firc_xt_at_toff(fam));
    if (tg[2] != '\0') { return false; }
    int32_t v = (int32_t)firc_xt_rd32(tg + 32);
    return v == XT_VERDICT_ACCEPT || v == XT_VERDICT_RETURN;
}

static bool chain_permits(firc_xt_table_t *t, const char *name) {
    firc_xt_chain_t *c = firc_xt_find_chain(t, name);
    if (c == NULL || c->hook >= 0) { return false; }
    for (size_t i = 0; i < c->n_rules; i++) {
        if (!standard_permit(t->fam, &c->rules[i])) { return false; }
    }
    return true;
}

static bool exact_iface(firc_ipt_proto_t fam, const firc_xt_entry_t *e, bool egress, char name[16]) {
    const uint8_t *ip = e->bytes;
    size_t in_at, out_at, in_mask_at, out_mask_at, inv_at;
    if (fam == FIRC_IPT_PROTO_IPV6) {
        in_at = offsetof(xt_ip6t_ip6_t, iniface);
        out_at = offsetof(xt_ip6t_ip6_t, outiface);
        in_mask_at = offsetof(xt_ip6t_ip6_t, iniface_mask);
        out_mask_at = offsetof(xt_ip6t_ip6_t, outiface_mask);
        inv_at = offsetof(xt_ip6t_ip6_t, invflags);
    } else {
        in_at = offsetof(xt_ipt_ip_t, iniface);
        out_at = offsetof(xt_ipt_ip_t, outiface);
        in_mask_at = offsetof(xt_ipt_ip_t, iniface_mask);
        out_mask_at = offsetof(xt_ipt_ip_t, outiface_mask);
        inv_at = offsetof(xt_ipt_ip_t, invflags);
    }
    uint8_t inv = ip[inv_at];
    const char *iface = (const char *)ip + (egress ? out_at : in_at);
    const uint8_t *mask = ip + (egress ? out_mask_at : in_mask_at);
    size_t n = strnlen(iface, 16);
    if (n == 0 || n >= 16 || (inv & (egress ? XT_INV_VIA_OUT : XT_INV_VIA_IN)) != 0 || mask[n] != 0xff) { return false; }
    memcpy(name, iface, n);
    name[n] = '\0';
    return true;
}

static bool listed(const firc_xt_acl_t *a, const char *name) {
    for (size_t i = 0; i < a->n; i++) {
        if (strcmp(a->iface[i], name) == 0) { return true; }
    }
    return false;
}

static firc_err_t judge_chain(firc_xt_table_t *t, const char *chain, bool egress, firc_xt_acl_t *out) {
    firc_xt_chain_t *c = firc_xt_find_chain(t, chain);
    if (c == NULL) { return FIRC_OK; }
    for (size_t i = 0; i < c->n_rules; i++) {
        const firc_xt_entry_t *e = &c->rules[i];
        bool permits = e->jump[0] != '\0' ? chain_permits(t, e->jump) : standard_permit(t->fam, e);
        if (permits) { continue; }
        char name[16] = {0};
        if (!exact_iface(t->fam, e, egress, name)) {
            out->all = true;
            continue;
        }
        if (listed(out, name)) { continue; }
        if (out->n == FIRC_XT_ACL_MAX) { return FIRC_ERR_LIMIT; }
        memcpy(out->iface[out->n++], name, sizeof(name));
    }
    return FIRC_OK;
}

firc_err_t firc_xt_acl_judge(firc_xt_table_t *t, const char *in_chain, const char *out_chain, firc_xt_acl_t *out) {
    memset(out, 0, sizeof(*out));
    firc_err_t err = judge_chain(t, in_chain, false, out);
    return err == FIRC_OK ? judge_chain(t, out_chain, true, out) : err;
}
