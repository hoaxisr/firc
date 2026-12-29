#include "firc/misrouted.h"

#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>

#include "firc/mark.h"

typedef struct {
    firc_nf_prefix_t prefix;
    uint8_t proto;
    const char *ports;
    bool wide;
} narrow_t;

typedef struct {
    firc_nf_prefixes_t bare[2];
    firc_nf_nets_t returned;
    bool lengths[2][2][129];
    narrow_t *narrow;
    size_t n_narrow;
} index_t;

typedef struct {
    const firc_misrouted_t *m;
    index_t *index;
    firc_ip_t pool[2];
    uint8_t pool_len[2];
    size_t *unsure;
} sweep_t;

static void index_return(index_t *x, const firc_nf_nets_t *nets, const firc_nf_prefix_t *wide) {
    for (size_t k = 0; nets != NULL && k < nets->n; k++) {
        const firc_nf_nets_t one = {.v = {nets->v[k]}, .n = 1};
        if (!firc_nf_wide(&one, wide->family, wide->addr, wide->cidr)) { continue; }
        bool known = false;
        for (size_t j = 0; j < x->returned.n && !known; j++) {
            known = memcmp(&x->returned.v[j], &nets->v[k], sizeof(nets->v[k])) == 0;
        }
        if (!known) { x->returned.v[x->returned.n++] = nets->v[k]; }
    }
}

static firc_err_t index_build(index_t *x, const firc_misrouted_group_t *g, const firc_nf_nets_t *nets) {
    firc_err_t err = firc_nf_prefixes_bare(g->v4, g->n4, g->v6, g->n6, 4, nets, &x->bare[0]);
    if (err == FIRC_OK) { err = firc_nf_prefixes_bare(g->v4, g->n4, g->v6, g->n6, 6, nets, &x->bare[1]); }
    if (err != FIRC_OK) { return err; }
    for (int f = 0; f < 2; f++) { firc_nf_prefixes_lengths(&x->bare[f], x->lengths[f]); }
    size_t n = g->n4 + g->n6 - x->bare[0].n - x->bare[1].n;
    if (n == 0) { return FIRC_OK; }
    x->narrow = calloc(n, sizeof(*x->narrow));
    if (x->narrow == NULL) { return FIRC_ERR_NOMEM; }
    for (size_t i = 0; i < g->n4; i++) {
        const firc_ipv4_subnet_t *s = &g->v4[i];
        if (firc_subnet4_is_bare(s, nets)) { continue; }
        narrow_t *r = &x->narrow[x->n_narrow++];
        *r = (narrow_t){.prefix = {.family = 4, .cidr = s->cidr}, .proto = s->proto, .ports = s->ports,
                        .wide = firc_nf_wide(nets, 4, s->addr, s->cidr)};
        memcpy(r->prefix.addr, s->addr, 4);
        if (r->wide) { index_return(x, nets, &r->prefix); }
    }
    for (size_t i = 0; i < g->n6; i++) {
        const firc_ipv6_subnet_t *s = &g->v6[i];
        if (firc_subnet6_is_bare(s, nets)) { continue; }
        narrow_t *r = &x->narrow[x->n_narrow++];
        *r = (narrow_t){.prefix = {.family = 6, .cidr = s->cidr}, .proto = s->proto, .ports = s->ports,
                        .wide = firc_nf_wide(nets, 6, s->addr, s->cidr)};
        memcpy(r->prefix.addr, s->addr, 16);
        if (r->wide) { index_return(x, nets, &r->prefix); }
    }
    return FIRC_OK;
}

static bool in_prefix(const uint8_t *addr, const uint8_t *base, unsigned len) {
    size_t whole = len / 8u;
    if (memcmp(addr, base, whole) != 0) { return false; }
    unsigned rest = len % 8u;
    return rest == 0 || ((addr[whole] ^ base[whole]) >> (8u - rest)) == 0;
}

static bool port_listed(const char *ports, unsigned port) {
    if (firc_ports_text(ports)[0] == '\0') { return true; }
    for (const char *p = ports; *p != '\0';) {
        char *end = NULL;
        unsigned long lo = strtoul(p, &end, 10), hi = lo;
        if (*end == ':') { hi = strtoul(end + 1, &end, 10); }
        if (port >= lo && port <= hi) { return true; }
        if (*end != ',') { break; }
        p = end + 1;
    }
    return false;
}

static bool returned_for(const index_t *x, const firc_ct_flow_t *f) {
    uint8_t family = f->family == AF_INET6 ? 6 : 4;
    for (size_t k = 0; k < x->returned.n; k++) {
        const firc_nf_prefix_t *c = &x->returned.v[k];
        if (c->family == family && in_prefix(f->dst, c->addr, c->cidr)) { return true; }
    }
    return false;
}

static bool covers(index_t *x, const firc_ct_flow_t *f) {
    bool six = f->family == AF_INET6;
    firc_nf_prefix_t host = {.family = six ? 6 : 4, .cidr = six ? 128 : 32};
    memcpy(host.addr, f->dst, six ? 16 : 4);
    if (firc_nf_prefixes_cover(&x->bare[six], x->lengths[six], &host)) { return true; }
    bool returned = returned_for(x, f);
    for (size_t i = 0; i < x->n_narrow; i++) {
        const narrow_t *r = &x->narrow[i];
        if (r->prefix.family == host.family && !(r->wide && returned) &&
            in_prefix(f->dst, r->prefix.addr, r->prefix.cidr) &&
            (r->proto == 0 || (r->proto == f->proto && port_listed(r->ports, f->dport)))) {
            return true;
        }
    }
    return false;
}

static bool is_wan(const firc_misrouted_t *m, const char *iface) {
    for (size_t i = 0; m->wans != NULL && i < m->wans->n; i++) {
        if (strcmp(m->wans->name[i], iface) == 0) { return true; }
    }
    return false;
}

static bool own_addr(const firc_misrouted_t *m, uint8_t family, const uint8_t *addr) {
    for (size_t i = 0; i < m->n_addrs; i++) {
        const firc_ifaddr_t *a = &m->addrs[i];
        if (!a->peer && a->family == family && memcmp(a->addr, addr, sizeof(a->addr)) == 0) { return true; }
    }
    return false;
}

static bool behind_lan(const firc_misrouted_t *m, uint8_t family, const uint8_t *addr) {
    for (size_t i = 0; i < m->n_addrs; i++) {
        const firc_ifaddr_t *a = &m->addrs[i];
        if (a->family == family && a->prefix > 0 && in_prefix(addr, a->addr, a->prefix) && !is_wan(m, a->iface)) {
            return true;
        }
    }
    return false;
}

static bool not_unicast(uint8_t family, const uint8_t *addr) {
    if (family == AF_INET) { return addr[0] >= 224; }
    return addr[0] == 0xff || (addr[0] == 0xfe && (addr[1] & 0xc0) == 0x80);
}

static bool left_by(const firc_misrouted_t *m, const firc_ct_flow_t *f, const char *iface) {
    for (size_t i = 0; i < m->n_addrs; i++) {
        const firc_ifaddr_t *a = &m->addrs[i];
        if (!a->peer && a->family == f->family && memcmp(a->addr, f->reply_dst, sizeof(a->addr)) == 0 &&
            (iface != NULL ? strcmp(a->iface, iface) == 0 : is_wan(m, a->iface))) {
            return true;
        }
    }
    return false;
}

typedef enum { ADMITS_NO, ADMITS_YES, ADMITS_UNSURE } admits_t;

typedef struct {
    firc_ip_t addr;
    firc_mac_t mac;
    bool known;
} client_t;

static bool source_is(const firc_nf_source_t *s, const client_t *c, bool *unsure) {
    if (s->kind == FIRC_NF_SRC_ADDR) {
        return s->family == (c->addr.len == 16 ? 6 : 4) && in_prefix(c->addr.b, s->addr, s->prefix);
    }
    *unsure = *unsure || !c->known;
    return s->kind == FIRC_NF_SRC_MAC && c->known && memcmp(s->mac, c->mac.b, sizeof(s->mac)) == 0;
}

static admits_t admits(const firc_misrouted_t *m, const firc_misrouted_group_t *g, const client_t *c) {
    if (g->unsure) { return ADMITS_UNSURE; }
    const firc_nf_devices_t *d = g->rendered;
    bool active = d != NULL && d->active, listed = !active || d->allow_all, may_deny = false, may_allow = false;
    for (size_t i = 0; active && i < d->n_deny; i++) {
        if (source_is(&d->deny[i], c, &may_deny)) { return ADMITS_NO; }
    }
    for (size_t i = 0; !listed && i < d->n_allow; i++) {
        listed = source_is(&d->allow[i], c, &may_allow) || (d->allow[i].kind == FIRC_NF_SRC_MARK && c->known);
    }
    if (!listed && !may_allow) { return ADMITS_NO; }
    if (!listed || may_deny) { return ADMITS_UNSURE; }
    bool allowed = g->devices == NULL || firc_devsel_allows(g->devices, &c->addr, m->policy, m->device, m->ud);
    return allowed ? ADMITS_YES : ADMITS_NO;
}

static bool taken_before_its_return(const sweep_t *s, const firc_ct_flow_t *f) {
    uint32_t field = f->mark & FIRC_MARK_GROUP_MASK;
    bool six = f->family == AF_INET6;
    if ((f->mark & FIRC_MARK_HANDLED) == 0 || field == 0 || firc_mark_is_firmware(f->mark) ||
        own_addr(s->m, f->family, f->src) ||
        (s->pool_len[six] > 0 && in_prefix(f->dst, s->pool[six].b, s->pool_len[six]))) {
        return false;
    }
    for (size_t i = 0; i < s->m->n_groups; i++) {
        if (s->m->groups[i].mark == field) { return returned_for(&s->index[i], f) && !covers(&s->index[i], f); }
    }
    return false;
}

static bool misrouted(void *ud, const firc_ct_flow_t *f) {
    const sweep_t *s = ud;
    const firc_misrouted_t *m = s->m;
    bool six = f->family == AF_INET6;
    if (taken_before_its_return(s, f)) { return true; }
    if ((f->mark & FIRC_MARK_HANDLED) != 0 &&
        ((f->mark & FIRC_MARK_GROUP_MASK) == 0 || firc_mark_is_firmware(f->mark))) {
        return false;
    }
    bool plain = memcmp(f->reply_dst, f->src, sizeof(f->src)) == 0;
    if (plain ? memcmp(f->reply_src, f->dst, sizeof(f->dst)) != 0 : !left_by(m, f, NULL)) { return false; }
    if (not_unicast(f->family, f->dst) || own_addr(m, f->family, f->dst) || own_addr(m, f->family, f->src) ||
        !behind_lan(m, f->family, f->src)) {
        return false;
    }
    if (s->pool_len[six] > 0 && in_prefix(f->dst, s->pool[six].b, s->pool_len[six])) { return false; }

    uint32_t field = (f->mark & FIRC_MARK_HANDLED) != 0 ? f->mark & FIRC_MARK_GROUP_MASK : 0;
    bool by_dscp = false;
    for (size_t i = 0; i < m->n_groups && field != 0; i++) {
        by_dscp = by_dscp || (m->groups[i].by_dscp && m->groups[i].mark == field);
    }
    client_t c = {.addr = {.len = six ? 16 : 4}};
    bool asked = false;
    memcpy(c.addr.b, f->src, c.addr.len);
    for (size_t i = 0; i < m->n_groups; i++) {
        const firc_misrouted_group_t *g = &m->groups[i];
        if ((by_dscp && g->mark != field) || !covers(&s->index[i], f)) { continue; }
        if (!asked && m->device != NULL && g->rendered != NULL && g->rendered->active) {
            static const firc_mac_t none;
            firc_ip_t others[FIRC_DEVSEL_MAX_DEVICE_ADDRS];
            (void)m->device(&c.addr, others, FIRC_DEVSEL_MAX_DEVICE_ADDRS, &c.mac, m->ud);
            c.known = memcmp(&c.mac, &none, sizeof(none)) != 0;
            asked = true;
        }
        admits_t a = admits(m, g, &c);
        if (a == ADMITS_NO) { continue; }
        bool elsewhere = plain || !left_by(m, f, g->iface);
        *s->unsure += a == ADMITS_UNSURE && elsewhere;
        return a == ADMITS_YES && elsewhere;
    }
    return false;
}

firc_err_t firc_misrouted_sweep(firc_ct_t *ct, const firc_misrouted_t *m, size_t *dropped, size_t *unsure) {
    *dropped = 0;
    *unsure = 0;
    if (m->n_groups == 0) { return FIRC_OK; }
    sweep_t s = {.m = m, .unsure = unsure, .index = calloc(m->n_groups, sizeof(*s.index))};
    if (s.index == NULL) { return FIRC_ERR_NOMEM; }
    for (unsigned f = 0; m->pool != NULL && f < 2; f++) {
        if (!firc_fakeip_pool_prefix(m->pool, f == 0 ? FIRC_FAM_V4 : FIRC_FAM_V6, &s.pool[f], &s.pool_len[f])) {
            s.pool_len[f] = 0;
        }
    }
    firc_err_t err = FIRC_OK;
    for (size_t i = 0; i < m->n_groups && err == FIRC_OK; i++) {
        err = index_build(&s.index[i], &m->groups[i], m->nets);
    }
    if (err == FIRC_OK) { err = firc_ct_flush_wanted(ct, misrouted, &s, dropped); }
    for (size_t i = 0; i < m->n_groups; i++) {
        firc_nf_prefixes_clear(&s.index[i].bare[0]);
        firc_nf_prefixes_clear(&s.index[i].bare[1]);
        free(s.index[i].narrow);
    }
    free(s.index);
    return err;
}
