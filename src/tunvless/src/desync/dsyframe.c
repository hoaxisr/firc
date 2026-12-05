#include "dsyframe.h"

#include <string.h>

#include "../lib/osrand.h"

#define IPH 20
#define TCPH 20
#define WINDOW 502
#define CHUNK_MAX 1120

static void put16(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)(v >> 8);
    p[1] = (uint8_t)v;
}

static void put32(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)(v >> 24);
    p[1] = (uint8_t)(v >> 16);
    p[2] = (uint8_t)(v >> 8);
    p[3] = (uint8_t)v;
}

static uint32_t sum16(const uint8_t *b, size_t n, uint32_t s) {
    size_t i;
    for (i = 0; i + 1 < n; i += 2) s += (uint32_t)b[i] << 8 | b[i + 1];
    if (n & 1) s += (uint32_t)b[n - 1] << 8;
    return s;
}

static uint16_t finish(uint32_t s) {
    while (s >> 16) s = (s & 0xffff) + (s >> 16);
    return (uint16_t)~s;
}

size_t dsy_frame(const struct dsy_tuple *t, const struct dsy_pkt *p, const uint8_t *payload, uint16_t len, uint32_t rel, uint8_t *out, size_t cap) {
    size_t optlen = (t->ts_ok ? 12 : 0) + (p->md5 ? 20 : 0);
    size_t total = IPH + TCPH + optlen + len;
    if (cap < total) return 0;
    uint8_t *ip = out, *tcp = out + IPH, *o = tcp + TCPH;
    memset(out, 0, IPH + TCPH + optlen);

    ip[0] = 0x45;
    put16(ip + 2, (uint32_t)total);
    put16(ip + 6, 0x4000);
    ip[8] = t->ttl;
    ip[9] = 6;
    memcpy(ip + 12, &t->saddr, 4);
    memcpy(ip + 16, &t->daddr, 4);
    put16(ip + 10, finish(sum16(ip, IPH, 0)));

    memcpy(tcp, &t->sport, 2);
    memcpy(tcp + 2, &t->dport, 2);
    put32(tcp + 4, t->snd_nxt + p->off + rel + (uint32_t)p->seq_delta);
    put32(tcp + 8, t->rcv_nxt);
    tcp[12] = (uint8_t)(((TCPH + optlen) / 4) << 4);
    tcp[13] = 0x18;
    put16(tcp + 14, WINDOW);

    if (t->ts_ok) {
        o[0] = 1;
        o[1] = 1;
        o[2] = 8;
        o[3] = 10;
        put32(o + 4, t->tsval + (uint32_t)p->ts_delta);
        o += 12;
    }
    if (p->md5) {
        o[0] = 19;
        o[1] = 18;
        if (os_rand_seed(o + 2, 16) != 0) memset(o + 2, 0xa5, 16);
        o[18] = 1;
        o[19] = 1;
    }
    memcpy(tcp + TCPH + optlen, payload, len);

    size_t tl = total - IPH;
    uint32_t ph = sum16(ip + 12, 8, 0) + 6 + (uint32_t)tl;
    put16(tcp + 16, finish(sum16(tcp, tl, ph)));
    return total;
}

uint16_t dsy_chunk(uint32_t pmtu) {
    if (pmtu == 0) return CHUNK_MAX;
    if (pmtu <= 80) return 0;
    uint32_t c = pmtu - 20 - 60;
    return (uint16_t)(c < CHUNK_MAX ? c : CHUNK_MAX);
}
