/* IPv4/IPv6 prefixes for UDP hopping (finalmask.udp udphop remoteIPs).
 * Prefixes are kept in network byte order so picking a host address is the same on every target. */
#ifndef TUNVLESS_HOPIP_H
#define TUNVLESS_HOPIP_H

#include <arpa/inet.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#define HOPIP_MAX 16

struct hopip {
    uint8_t family, bits;
    uint8_t addr[16];
};

static inline int hopip_parse(const char *s, struct hopip *out) {
    const char *sl = strchr(s, '/');
    size_t l = sl ? (size_t)(sl - s) : strlen(s);
    char a[48];
    uint8_t b[16];
    if (!l || l >= sizeof a || (sl && strchr(sl + 1, '/'))) return -1;
    memcpy(a, s, l);
    a[l] = '\0';
    int v6 = strchr(a, ':') != NULL;
    if (inet_pton(v6 ? AF_INET6 : AF_INET, a, b) != 1) return -1;
    unsigned max = v6 ? 128 : 32, bits = max;
    if (sl) {
        const char *d = sl + 1;
        size_t dl = strlen(d);
        if (!dl || dl > 3 || (dl > 1 && d[0] == '0')) return -1;
        bits = 0;
        for (size_t i = 0; i < dl; i++) {
            if (d[i] < '0' || d[i] > '9') return -1;
            bits = bits * 10 + (unsigned)(d[i] - '0');
        }
        if (bits > max) return -1;
    }
    memset(out, 0, sizeof *out);
    out->family = v6 ? 6 : 4;
    out->bits = (uint8_t)bits;
    memcpy(out->addr, b, v6 ? 16 : 4);
    return 0;
}

static inline int hopip_addr_text(const struct hopip *p, char *buf, size_t cap) {
    return inet_ntop(p->family == 6 ? AF_INET6 : AF_INET, p->addr, buf, (socklen_t)cap) ? 0 : -1;
}

/* Canonical prefix text: a full-length prefix has no "/bits", as netip.Prefix.String() writes it. */
static inline int hopip_text(const struct hopip *p, char *buf, size_t cap) {
    if (hopip_addr_text(p, buf, cap) != 0) return -1;
    unsigned max = p->family == 6 ? 128 : 32;
    if (p->bits == max) return 0;
    size_t n = strlen(buf);
    if (n + 5 >= cap) return -1;
    snprintf(buf + n, cap - n, "/%u", (unsigned)p->bits);
    return 0;
}

/* A random address in the prefix, network bits untouched, host bits drawn from rand32. */
static inline void hopip_pick(const struct hopip *p, uint32_t (*rand32)(void), uint8_t out[16]) {
    size_t len = p->family == 6 ? 16 : 4;
    memset(out, 0, 16);
    memcpy(out, p->addr, len);
    unsigned full = p->bits / 8, rem = p->bits % 8;
    if (full >= len) return;
    uint8_t r[16] = { 0 };
    for (size_t i = 0; i < len; i += 4) {
        uint32_t x = rand32();
        for (size_t k = 0; k < 4 && i + k < len; k++) r[i + k] = (uint8_t)(x >> (8 * k));
    }
    if (rem) {
        uint8_t mask = (uint8_t)(0xffu << (8 - rem));
        out[full] = (uint8_t)((out[full] & mask) | (r[full] & (uint8_t)~mask));
        full++;
    }
    for (size_t i = full; i < len; i++) out[i] = r[i];
}

#endif
