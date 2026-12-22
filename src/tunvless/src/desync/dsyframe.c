#include "dsyframe.h"

#include <errno.h>
#include <string.h>

#include "../lib/osrand.h"

#define IPH 20
#define TCPH 20
#define TS_OPT 12
#define MD5_OPT 20
#define MSS_MAX 1460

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
    size_t optlen = (t->ts_ok ? TS_OPT : 0) + (p->md5 ? MD5_OPT : 0);
    size_t total = IPH + TCPH + optlen + len;
    if (cap < total) return 0;
    uint8_t *ip = out, *tcp = out + IPH, *o = tcp + TCPH;
    memset(out, 0, IPH + TCPH + optlen);

    ip[0] = 0x45;
    put16(ip + 2, (uint32_t)total);
    put16(ip + 4, t->id);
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
    put16(tcp + 14, t->window);

    if (t->ts_ok) {
        o[0] = 1;
        o[1] = 1;
        o[2] = 8;
        o[3] = 10;
        put32(o + 4, t->tsval + (uint32_t)p->ts_delta);
        o += TS_OPT;
    }
    if (p->md5) {
        o[0] = 19;
        o[1] = 18;
        if (os_rand_seed(o + 2, 16) != 0) memset(o + 2, 0xa5, 16);
    }
    memcpy(tcp + TCPH + optlen, payload, len);

    size_t tl = total - IPH;
    uint32_t ph = sum16(ip + 12, 8, 0) + 6 + (uint32_t)tl;
    put16(tcp + 16, finish(sum16(tcp, tl, ph)));
    return total;
}

uint16_t dsy_seg(uint32_t snd_mss, const struct dsy_pkt *p) {
    uint32_t opts = p->md5 ? MD5_OPT : 0, mss = snd_mss < MSS_MAX ? snd_mss : MSS_MAX;
    return (uint16_t)(mss > opts ? mss - opts : 0);
}

static int emit_pkt(struct dsy_tuple *t, const struct dsy_plan *pl, const struct dsy_pkt *p, const struct dsy_sink *to) {
    uint8_t frame[1600];
    uint16_t seg = dsy_seg(t->snd_mss, p);
    uint32_t rel = 0;
    do {
        uint16_t len = (uint16_t)(p->len - rel < seg ? p->len - rel : seg);
        size_t n = dsy_frame(t, p, pl->buf + p->data + rel, len, rel, frame, sizeof frame);
        if (n == 0) {
            errno = EIO;
            return -1;
        }
        for (int r = 0; r < p->rep; r++)
            if (to->frame(to->ctx, frame, n)) return -1;
        t->id = t->id == 0xffff ? 1 : (uint16_t)(t->id + 1);
        rel += seg;
    } while (rel < p->len);
    return 0;
}

static int overlap_taken(const struct dsy_plan *pl, int i, uint32_t snd_mss) {
    const struct dsy_pkt *z = &pl->pkt[i];
    if (z->ovl == 0 || z->fake) return 0;
    for (int j = i + 1; j < pl->n; j++) {
        const struct dsy_pkt *k = &pl->pkt[j];
        uint32_t seg = dsy_seg(snd_mss, k), rel = 0;
        if (k->fake) continue;
        do {
            rel = rel + seg < k->len ? rel + seg : k->len;
            if (k->off + rel - z->off < z->ovl) return 1;
        } while (rel < k->len);
    }
    return 0;
}

static int unplayable(const struct dsy_plan *pl, uint32_t snd_mss) {
    for (int i = 0; i < pl->n; i++)
        if (dsy_seg(snd_mss, &pl->pkt[i]) == 0) return DSY_ESKIP;
    for (int i = 0; i < pl->n; i++)
        if (overlap_taken(pl, i, snd_mss)) return DSY_ENOHOST;
    return 0;
}

int dsy_emit(const struct dsy_tuple *t, const struct dsy_plan *pl, const struct dsy_hello *h, const struct dsy_sink *to) {
    struct dsy_tuple at = *t;
    int covered = pl->dropped ? dsy_plan_covered_at(pl, h) : -1;
    int skip = unplayable(pl, t->snd_mss);
    if (skip) return skip;
    for (int i = 0; i < pl->n; i++) {
        if (i == covered && to->hello(to->ctx)) return -1;
        if (emit_pkt(&at, pl, &pl->pkt[i], to)) return -1;
    }
    return 0;
}
