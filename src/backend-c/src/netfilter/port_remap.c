#include "firc/port_remap.h"

#include <arpa/inet.h>
#include <errno.h>
#include <ifaddrs.h>
#include <netinet/in.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>

#include "firc/log.h"
#include "firc/settings.h"
#include "firc/fakeip_addr.h"

struct firc_port_remap {
    char *chain_name;
    firc_remap_addr_t *addrs;
    size_t n_addrs;
    uint16_t from, to;
    firc_ipt_t *ipt4, *ipt6;
    bool enabled;
    firc_app_config_t *capture;
};

firc_port_remap_t *firc_port_remap_new(const char *chain_prefix, uint16_t from, uint16_t to,
                                   const firc_remap_addr_t *addrs, size_t n_addrs, firc_ipt_t *ipt4,
                                   firc_ipt_t *ipt6) {
    if (!chain_prefix) { return NULL; }
    firc_port_remap_t *p = calloc(1, sizeof(*p));
    if (!p) { return NULL; }

    static const char suffix[] = "DNSOR";
    size_t prefix_len = strlen(chain_prefix);
    if (prefix_len > SIZE_MAX - sizeof(suffix)) {
        free(p);
        return NULL;
    }
    p->chain_name = malloc(prefix_len + sizeof(suffix));
    if (!p->chain_name) {
        free(p);
        return NULL;
    }
    memcpy(p->chain_name, chain_prefix, prefix_len);
    memcpy(p->chain_name + prefix_len, suffix, sizeof(suffix));

    if (n_addrs > 0) {
        p->addrs = calloc(n_addrs, sizeof(*p->addrs));
        if (!p->addrs) {
            free(p->chain_name);
            free(p);
            return NULL;
        }
        memcpy(p->addrs, addrs, n_addrs * sizeof(*p->addrs));
    }
    p->n_addrs = n_addrs;
    p->from = from;
    p->to = to;
    p->ipt4 = ipt4;
    p->ipt6 = ipt6;
    return p;
}

static bool same_addr(const firc_remap_addr_t *a, const firc_remap_addr_t *b) {
    return a->family == b->family && a->iplen == b->iplen && memcmp(a->ip, b->ip, a->iplen) == 0;
}

bool firc_port_remap_same_addrs(const firc_port_remap_t *p, const firc_remap_addr_t *addrs, size_t n) {
    if (n != p->n_addrs) { return false; }
    for (size_t i = 0; i < n; i++) {
        if (!same_addr(&addrs[i], &p->addrs[i])) { return false; }
    }
    return true;
}

firc_err_t firc_port_remap_set_addrs(firc_port_remap_t *p, const firc_remap_addr_t *addrs, size_t n) {
    firc_remap_addr_t *copy = NULL;
    if (n > 0) {
        copy = calloc(n, sizeof(*copy));
        if (copy == NULL) { return FIRC_ERR_NOMEM; }
        memcpy(copy, addrs, n * sizeof(*copy));
    }
    free(p->addrs);
    p->addrs = copy;
    p->n_addrs = n;
    return FIRC_OK;
}

static bool remap_addr_of(const struct ifaddrs *a, firc_remap_addr_t *out) {
    memset(out, 0, sizeof(*out));
    if (a->ifa_addr == NULL) { return false; }
    if (a->ifa_addr->sa_family == AF_INET) {
        struct sockaddr_in sin;
        memcpy(&sin, a->ifa_addr, sizeof(sin));
        out->family = AF_INET;
        out->iplen = 4;
        memcpy(out->ip, &sin.sin_addr, 4);
        return true;
    }
    if (a->ifa_addr->sa_family == AF_INET6) {
        struct sockaddr_in6 sin6;
        memcpy(&sin6, a->ifa_addr, sizeof(sin6));
        out->family = AF_INET6;
        out->iplen = 16;
        memcpy(out->ip, &sin6.sin6_addr, 16);
        return true;
    }
    return false;
}

firc_err_t firc_port_remap_collect(char *const *names, size_t n_names, bool warn, firc_remap_addr_t **out,
                                   size_t *out_n) {
    *out = NULL;
    *out_n = 0;
    if (n_names == 0) { return FIRC_OK; }

    struct ifaddrs *ifap = NULL;
    if (getifaddrs(&ifap) != 0) { return firc_err_from_errno(errno); }

    size_t cap = 0;
    size_t n = 0;
    firc_remap_addr_t *arr = NULL;
    for (size_t i = 0; i < n_names; i++) {
        bool found = false;
        for (const struct ifaddrs *a = ifap; a != NULL; a = a->ifa_next) {
            firc_remap_addr_t addr;
            if (strcmp(a->ifa_name, names[i]) != 0 || !remap_addr_of(a, &addr)) { continue; }
            found = true;
            if (n == cap) {
                size_t ncap = cap ? cap * 2 : 8;
                firc_remap_addr_t *grown = realloc(arr, ncap * sizeof(*grown));
                if (grown == NULL) {
                    free(arr);
                    freeifaddrs(ifap);
                    return FIRC_ERR_NOMEM;
                }
                arr = grown;
                cap = ncap;
            }
            arr[n++] = addr;
        }
        if (!found && warn) { FIRC_WARN("link %s has no address: DNS sent to it is not redirected", names[i]); }
    }
    freeifaddrs(ifap);
    *out = arr;
    *out_n = n;
    return FIRC_OK;
}

firc_err_t firc_port_remap_configure_capture(firc_port_remap_t *p, const firc_app_config_t *cfg) {
    if (p == NULL || p->enabled) { return FIRC_ERR_INVAL; }
    firc_app_config_t *copy = NULL;
    if (cfg->dns_proxy.force_remap53) {
        const char *field = NULL, *why = NULL;
        if (firc_app_config_check(cfg, &field, &why) != FIRC_OK) { return FIRC_ERR_INVAL; }
        copy = calloc(1, sizeof(*copy));
        if (copy == NULL) { return FIRC_ERR_NOMEM; }
        firc_err_t err = firc_app_config_copy(copy, cfg);
        if (err != FIRC_OK) { firc_app_config_clear(copy); free(copy); return err; }
    }
    if (p->capture != NULL) { firc_app_config_clear(p->capture); free(p->capture); }
    p->capture = copy;
    return FIRC_OK;
}

void firc_port_remap_free(firc_port_remap_t *p) {
    if (!p) { return; }
    if (p->capture != NULL) { firc_app_config_clear(p->capture); free(p->capture); }
    free(p->chain_name);
    free(p->addrs);
    free(p);
}

static bool capture_link(const firc_app_config_t *cfg, const char *name) {
    for (size_t i = 0; i < cfg->n_link; i++) {
        if (strcmp(cfg->link[i], name) == 0) { return true; }
    }
    return false;
}

/* Local destinations bypass only the new capture, never the existing router remap above it. */
static firc_err_t capture_skip(firc_port_remap_t *p, firc_ipt_t *ipt, const char *cidr) {
    const char *args[] = {"-d", cidr, "-j", "RETURN"};
    firc_err_t err = firc_ipt_append(ipt, "nat", p->chain_name, args, 4);
    if (err == FIRC_OK) { err = firc_ipt_append(ipt, "filter", p->chain_name, args, 4); }
    return err;
}

static unsigned mask_bits(const uint8_t *mask, size_t len) {
    unsigned bits = 0;
    for (size_t i = 0; i < len; i++) {
        for (unsigned b = 0; b < 8; b++) { bits += ((unsigned)mask[i] >> b) & 1u; }
    }
    return bits;
}

static firc_err_t build_capture(firc_port_remap_t *p, firc_ipt_t *ipt) {
    bool v6 = firc_ipt_proto(ipt) == FIRC_IPT_PROTO_IPV6;
    int family = v6 ? AF_INET6 : AF_INET;
    firc_err_t err = firc_ipt_register_chain_override(ipt, "filter", p->chain_name);
    if (err != FIRC_OK) { return err; }
    const char *special4[] = {"0.0.0.0/8", "127.0.0.0/8", "169.254.0.0/16", "224.0.0.0/4", "255.255.255.255/32"};
    const char *special6[] = {"::/128", "::1/128", "fe80::/10", "ff00::/8"};
    const char *const *special = v6 ? special6 : special4;
    size_t n_special = v6 ? sizeof(special6) / sizeof(special6[0]) : sizeof(special4) / sizeof(special4[0]);
    for (size_t i = 0; err == FIRC_OK && i < n_special; i++) { err = capture_skip(p, ipt, special[i]); }
    for (size_t i = 0; err == FIRC_OK && i < p->capture->dns_proxy.n_force_remap53_exclude; i++) {
        const char *text = p->capture->dns_proxy.force_remap53_exclude[i];
        firc_ip_t ip = {{0}, 0};
        uint8_t prefix = 0;
        if (!firc_ip_parse_cidr(text, &ip, &prefix)) { return FIRC_ERR_INVAL; }
        if (ip.len == (v6 ? 16 : 4)) { err = capture_skip(p, ipt, text); }
    }
    if (err != FIRC_OK) { return err; }

    struct ifaddrs *ifap = NULL;
    if (getifaddrs(&ifap) != 0) { return firc_err_from_errno(errno); }
    /* All addresses belonging to the router are local. Connected LAN prefixes are local too,
     * including public LAN prefixes; routed internal networks can be added explicitly. */
    for (const struct ifaddrs *a = ifap; err == FIRC_OK && a != NULL; a = a->ifa_next) {
        firc_remap_addr_t addr, mask;
        if (!remap_addr_of(a, &addr) || addr.family != family) { continue; }
        char host[INET6_ADDRSTRLEN], cidr[INET6_ADDRSTRLEN + 12];
        if (inet_ntop(family, addr.ip, host, sizeof(host)) == NULL) { err = FIRC_ERR_INVAL; break; }
        err = capture_skip(p, ipt, host);
        if (err != FIRC_OK || !capture_link(p->capture, a->ifa_name) || a->ifa_netmask == NULL) { continue; }
        struct ifaddrs m = {.ifa_addr = a->ifa_netmask};
        if (!remap_addr_of(&m, &mask) || mask.family != family) { continue; }
        unsigned bits = mask_bits(mask.ip, mask.iplen);
        if (bits == 0) { continue; } /* never turn a malformed mask into a global bypass */
        snprintf(cidr, sizeof(cidr), "%s/%u", host, bits);
        err = capture_skip(p, ipt, cidr);
    }

    char port[8];
    snprintf(port, sizeof(port), "%u", p->from);
    for (size_t i = 0; err == FIRC_OK && i < p->capture->n_link; i++) {
        const char *iface = p->capture->link[i];
        firc_remap_addr_t target;
        bool found = false;
        for (const struct ifaddrs *a = ifap; a != NULL; a = a->ifa_next) {
            if (strcmp(a->ifa_name, iface) != 0 || !remap_addr_of(a, &target) || target.family != family) { continue; }
            found = true;
            break;
        }
        char to_port[8];
        snprintf(to_port, sizeof(to_port), "%u", p->to);
        const char *protos[] = {"tcp", "udp"};
        for (size_t k = 0; err == FIRC_OK && k < 2; k++) {
            if (found) {
                const char *nat[] = {"-i", iface, "-p", protos[k], "--dport", port,
                                     "-j", "REDIRECT", "--to-ports", to_port};
                err = firc_ipt_append(ipt, "nat", p->chain_name, nat, 10);
            }
            /* A family without an address must not silently fall through to an external DNS.
             * Also covers stale conntrack sessions that predate the NAT interception. */
            const char *drop[] = {"-i", iface, "-p", protos[k], "--dport", port, "-j", "DROP"};
            if (err == FIRC_OK) { err = firc_ipt_append(ipt, "filter", p->chain_name, drop, 8); }
        }
    }
    freeifaddrs(ifap);
    const char *jump[] = {"-j", p->chain_name};
    if (err == FIRC_OK) { err = firc_ipt_register_chain_patch(ipt, "filter", "FORWARD"); }
    if (err == FIRC_OK) { err = firc_ipt_insert(ipt, "filter", "FORWARD", 1, jump, 2); }
    return err;
}


static firc_err_t build_rules(firc_port_remap_t *p, firc_ipt_t *ipt) {
    if (!ipt) { return FIRC_OK; }
    firc_ipt_proto_t proto = firc_ipt_proto(ipt);

    firc_err_t err = firc_ipt_register_chain_override(ipt, "nat", p->chain_name);
    if (err != FIRC_OK) { return err; }

    char from_str[8];
    char to_dest[16];
    snprintf(from_str, sizeof(from_str), "%u", p->from);
    snprintf(to_dest, sizeof(to_dest), ":%u", p->to);

    for (size_t i = 0; i < p->n_addrs; i++) {
        bool matches = (proto == FIRC_IPT_PROTO_IPV4 && p->addrs[i].iplen == 4) ||
                       (proto == FIRC_IPT_PROTO_IPV6 && p->addrs[i].iplen == 16);
        if (!matches) { continue; }

        char ip_str[INET6_ADDRSTRLEN];
        inet_ntop(p->addrs[i].iplen == 4 ? AF_INET : AF_INET6, p->addrs[i].ip, ip_str,
                  sizeof(ip_str));

        const char *tcp_args[] = {"-p", "tcp", "-d", ip_str, "--dport", from_str,
                                  "-j", "DNAT", "--to-destination", to_dest};
        err = firc_ipt_append(ipt, "nat", p->chain_name, tcp_args, 10);
        if (err != FIRC_OK) { return err; }

        const char *udp_args[] = {"-p", "udp", "-d", ip_str, "--dport", from_str,
                                  "-j", "DNAT", "--to-destination", to_dest};
        err = firc_ipt_append(ipt, "nat", p->chain_name, udp_args, 10);
        if (err != FIRC_OK) { return err; }
    }

    if (p->capture != NULL) {
        err = build_capture(p, ipt);
        if (err != FIRC_OK) { return err; }
    }
    err = firc_ipt_register_chain_patch(ipt, "nat", "PREROUTING");
    if (err != FIRC_OK) { return err; }
    const char *pre_args[] = {"-j", p->chain_name};
    err = firc_ipt_insert(ipt, "nat", "PREROUTING", 1, pre_args, 2);
    if (err != FIRC_OK) { return err; }

    return FIRC_OK;
}

static firc_err_t insert_rules(firc_port_remap_t *p, firc_ipt_t *ipt) {
    if (!ipt) { return FIRC_OK; }

    firc_err_t err = build_rules(p, ipt);
    if (err != FIRC_OK) { return err; }
    return firc_ipt_commit(ipt);
}

firc_err_t firc_port_remap_prepare_iptables(firc_port_remap_t *p) {
    if (!p || !p->enabled) { return FIRC_OK; }

    firc_err_t e4 = build_rules(p, p->ipt4);
    firc_err_t e6 = build_rules(p, p->ipt6);
    return e4 != FIRC_OK ? e4 : e6;
}

static firc_err_t delete_rules(firc_port_remap_t *p, firc_ipt_t *ipt) {
    if (!ipt) { return FIRC_OK; }
    firc_err_t err = firc_ipt_register_chain_patch(ipt, "nat", "PREROUTING");
    if (err == FIRC_OK) { err = firc_ipt_register_chain_patch(ipt, "nat", "POSTROUTING"); }
    if (err != FIRC_OK) {
        firc_ipt_discard(ipt);
        return err;
    }
    if (p->capture != NULL) {
        err = firc_ipt_register_chain_patch(ipt, "filter", "FORWARD");
        if (err != FIRC_OK) { firc_ipt_discard(ipt); return err; }
    }
    return firc_ipt_commit(ipt);
}

firc_err_t firc_port_remap_enable(firc_port_remap_t *p) {
    if (p->enabled) { return FIRC_OK; }

    firc_err_t err = insert_rules(p, p->ipt4);
    if (err == FIRC_OK) { err = insert_rules(p, p->ipt6); }
    if (err != FIRC_OK) {
        delete_rules(p, p->ipt4);
        delete_rules(p, p->ipt6);
        return err;
    }
    p->enabled = true;
    return FIRC_OK;
}

void firc_port_remap_arm(firc_port_remap_t *p) {
    if (p != NULL) { p->enabled = true; }
}

firc_err_t firc_port_remap_disable(firc_port_remap_t *p) {
    if (!p->enabled) { return FIRC_OK; }
    p->enabled = false;

    firc_err_t e1 = delete_rules(p, p->ipt4);
    firc_err_t e2 = delete_rules(p, p->ipt6);
    return e1 != FIRC_OK ? e1 : e2;
}
