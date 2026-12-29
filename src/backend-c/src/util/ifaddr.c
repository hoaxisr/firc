#include "firc/ifaddr.h"

#include <arpa/inet.h>
#include <errno.h>
#include <linux/if.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <ifaddrs.h>
#include <netinet/in.h>
#include <string.h>
#include <sys/socket.h>

int firc_iface_ipv4(const char *name, char *out, size_t cap) {
    struct ifaddrs *list = NULL;
    if (name == NULL || cap == 0 || getifaddrs(&list) != 0) { return -1; }
    int rc = -1;
    for (const struct ifaddrs *a = list; a != NULL; a = a->ifa_next) {
        if (a->ifa_addr != NULL && a->ifa_addr->sa_family == AF_INET && strcmp(a->ifa_name, name) == 0) {
            if (inet_ntop(AF_INET, &((const struct sockaddr_in *)(const void *)a->ifa_addr)->sin_addr, out,
                          (socklen_t)cap) != NULL) {
                rc = 0;
            }
            break;
        }
    }
    freeifaddrs(list);
    return rc;
}

static const uint8_t *sockaddr_bytes(const struct sockaddr *sa, size_t *len) {
    if (sa == NULL) { return NULL; }
    if (sa->sa_family == AF_INET) {
        *len = 4;
        return (const uint8_t *)&((const struct sockaddr_in *)(const void *)sa)->sin_addr;
    }
    if (sa->sa_family == AF_INET6) {
        *len = 16;
        return (const uint8_t *)&((const struct sockaddr_in6 *)(const void *)sa)->sin6_addr;
    }
    return NULL;
}

firc_err_t firc_ifaddr_list(firc_ifaddr_t **out, size_t *n) {
    *out = NULL;
    *n = 0;
    struct ifaddrs *list = NULL;
    if (getifaddrs(&list) != 0) { return firc_err_from_errno(errno); }
    size_t cap = 0;
    for (const struct ifaddrs *a = list; a != NULL; a = a->ifa_next) { cap++; }
    firc_ifaddr_t *v = calloc(cap != 0 ? 2 * cap : 1, sizeof(*v));
    if (v == NULL) {
        freeifaddrs(list);
        return FIRC_ERR_NOMEM;
    }
    size_t k = 0;
    for (const struct ifaddrs *a = list; a != NULL; a = a->ifa_next) {
        size_t len = 0, mlen = 0;
        const uint8_t *addr = sockaddr_bytes(a->ifa_addr, &len), *mask = sockaddr_bytes(a->ifa_netmask, &mlen);
        if (addr == NULL || (a->ifa_flags & IFF_LOOPBACK) != 0) { continue; }
        snprintf(v[k].iface, sizeof(v[k].iface), "%.*s", (int)strcspn(a->ifa_name, ":"), a->ifa_name);
        v[k].family = (uint8_t)a->ifa_addr->sa_family;
        v[k].down = (a->ifa_flags & IFF_UP) == 0;
        memcpy(v[k].addr, addr, len);
        v[k].prefix = (uint8_t)(len * 8);
        if (mask != NULL && mlen == len) {
            v[k].prefix = 0;
            for (size_t i = 0; i < len; i++) { v[k].prefix = (uint8_t)(v[k].prefix + __builtin_popcount(mask[i])); }
        }
        k++;
        size_t plen = 0;
        const uint8_t *far = (a->ifa_flags & IFF_POINTOPOINT) != 0 ? sockaddr_bytes(a->ifa_dstaddr, &plen) : NULL;
        if (far == NULL || plen != len || memcmp(far, addr, len) == 0) { continue; }
        v[k] = v[k - 1];
        v[k].peer = true;
        memcpy(v[k].addr, far, len);
        k++;
    }
    freeifaddrs(list);
    *out = v;
    *n = k;
    return FIRC_OK;
}

size_t firc_ifnet4_list(firc_ifnet4_t *out, size_t cap) {
    struct ifaddrs *list = NULL;
    if (out == NULL || cap == 0 || getifaddrs(&list) != 0) { return 0; }
    size_t n = 0;
    for (const struct ifaddrs *a = list; a != NULL && n < cap; a = a->ifa_next) {
        if (a->ifa_addr == NULL || a->ifa_netmask == NULL || a->ifa_addr->sa_family != AF_INET ||
            (a->ifa_flags & IFF_LOOPBACK) != 0 || strlen(a->ifa_name) >= sizeof(out[n].name)) {
            continue;
        }
        uint32_t addr = ntohl(((const struct sockaddr_in *)(const void *)a->ifa_addr)->sin_addr.s_addr);
        uint32_t mask = ntohl(((const struct sockaddr_in *)(const void *)a->ifa_netmask)->sin_addr.s_addr);
        snprintf(out[n].name, sizeof(out[n].name), "%s", a->ifa_name);
        out[n].net = addr & mask;
        out[n].mask = mask;
        n++;
    }
    freeifaddrs(list);
    return n;
}

const char *firc_ifnet4_find(const firc_ifnet4_t *nets, size_t n, const char *ip) {
    struct in_addr in;
    if (nets == NULL || ip == NULL || inet_pton(AF_INET, ip, &in) != 1) { return NULL; }
    uint32_t v = ntohl(in.s_addr);
    for (size_t i = 0; i < n; i++) {
        if ((v & nets[i].mask) == nets[i].net) { return nets[i].name; }
    }
    return NULL;
}

static bool in_link(const char *name, char *const *link, size_t n_link) {
    for (size_t i = 0; i < n_link; i++) {
        if (strcmp(name, link[i]) == 0) { return true; }
    }
    return false;
}

void firc_ifnet4_link_first(firc_ifnet4_t *nets, size_t n, char *const *link, size_t n_link) {
    size_t front = 0;
    for (size_t i = 0; i < n; i++) {
        if (!in_link(nets[i].name, link, n_link)) { continue; }
        firc_ifnet4_t hit = nets[i];
        memmove(&nets[front + 1], &nets[front], (i - front) * sizeof(*nets));
        nets[front++] = hit;
    }
}
