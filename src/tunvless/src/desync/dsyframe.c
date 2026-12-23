#include "dsyframe.h"

#include <errno.h>
#include <string.h>

#include "../lib/osrand.h"

#define IPH 20
#define TCPH 20
#define TS_OPT 12
#define MD5_OPT 20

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

static size_t syn_options(const struct dsy_tuple *t, int ts_up, uint8_t *o) {
    uint8_t ts[TS_OPT - 2] = {8, 10};
    size_t n = 0;
    put32(ts + 2, t->tsval);
    if (t->ts_ok && ts_up) {
        memcpy(o, ts, sizeof ts);
        n = sizeof ts;
    }
    o[n++] = 2;
    o[n++] = 4;
    put16(o + n, t->syn_mss);
    n += 2;
    if (t->ts_ok || t->sack) {
        if (!t->ts_ok) o[n++] = 1, o[n++] = 1;
        o[n++] = t->sack ? 4 : 1;
        o[n++] = t->sack ? 2 : 1;
    }
    if (t->ts_ok && !ts_up) {
        memcpy(o + n, ts, sizeof ts);
        n += sizeof ts;
    }
    if (t->scaled) {
        o[n++] = 1;
        o[n++] = 3;
        o[n++] = 3;
        o[n++] = t->scale;
    }
    return n;
}

size_t dsy_frame(const struct dsy_tuple *t, const struct dsy_pkt *p, const uint8_t *payload, uint16_t len, uint32_t rel, uint8_t *out, size_t cap) {
    uint8_t syn[TS_OPT + 8];
    struct dsy_tuple late = *t;
    late.tsval += (uint32_t)p->ts_delta;
    size_t own = t->syn_mss ? syn_options(&late, p->ts_up, syn) : t->ts_ok ? TS_OPT : 0;
    size_t optlen = own + (p->md5 ? MD5_OPT : 0);
    size_t total = IPH + TCPH + optlen + len;
    if (cap < total) return 0;
    uint8_t *ip = out, *tcp = out + IPH, *o = tcp + TCPH;
    memset(out, 0, IPH + TCPH + optlen);

    ip[0] = 0x45;
    put16(ip + 2, (uint32_t)total);
    put16(ip + 4, t->id);
    put16(ip + 6, 0x4000);
    ip[8] = p->odd.ttl ? p->odd.ttl : t->ttl;
    ip[9] = 6;
    memcpy(ip + 12, &t->saddr, 4);
    memcpy(ip + 16, &t->daddr, 4);
    put16(ip + 10, finish(sum16(ip, IPH, 0)));

    memcpy(tcp, &t->sport, 2);
    memcpy(tcp + 2, &t->dport, 2);
    put32(tcp + 4, t->snd_nxt + p->off + rel + (uint32_t)p->seq_delta);
    put32(tcp + 8, t->rcv_nxt + (uint32_t)p->odd.ack);
    tcp[12] = (uint8_t)(((TCPH + optlen) / 4) << 4);
    tcp[13] = (uint8_t)((t->flags & ~p->odd.unset) | (rel ? p->odd.set & ~DSY_URG : p->odd.set));
    put16(tcp + 14, t->window);

    if (p->urgent) {
        uint32_t at = p->urgent - 1u;
        if (at ? at > rel && at <= rel + len : !rel) {
            tcp[13] |= DSY_URG;
            put16(tcp + 18, at ? at - rel : 0);
        }
    }
    if (t->syn_mss) {
        memcpy(o, syn, own);
        o += own;
    } else if (t->ts_ok) {
        uint8_t *ts = o + (p->ts_up ? 0 : 2), *nop = o + (p->ts_up ? 10 : 0);
        ts[0] = 8;
        ts[1] = 10;
        put32(ts + 2, t->tsval + (uint32_t)p->ts_delta);
        put32(ts + 6, t->tsecr);
        nop[0] = nop[1] = 1;
        o += TS_OPT;
    }
    if (p->md5) {
        o[0] = 19;
        o[1] = 18;
        if (os_rand_seed(o + 2, 16) != 0) memset(o + 2, 0xa5, 16);
    }
    if (len) memcpy(tcp + TCPH + optlen, payload, len);

    size_t tl = total - IPH;
    uint32_t ph = sum16(ip + 12, 8, 0) + 6 + (uint32_t)tl;
    uint32_t sum = finish(sum16(tcp, tl, ph));
    if (p->odd.badsum) {
        uint8_t r[2] = {0};
        os_rand_seed(r, sizeof r);
        sum ^= 1 + (uint32_t)(r[0] << 8 | r[1]) % 0xfffe;
    }
    put16(tcp + 16, sum);
    return total;
}

struct ids {
    uint16_t first, next[2];
};

static int next_id(struct ids *s, enum dsy_ip_id mode, uint16_t *id) {
    uint8_t r[2];
    *id = 0;
    if (mode == DSY_ID_ZERO) return 0;
    *id = s->first;
    if (mode == DSY_ID_NONE) return 0;
    if (mode == DSY_ID_RND) {
        if (os_rand_seed(r, sizeof r)) return -1;
        *id = (uint16_t)(r[0] << 8 | r[1]);
        if (!*id) *id = 1;
        return 0;
    }
    uint16_t *next = &s->next[mode == DSY_ID_CONN];
    if (*next) *id = *next;
    *next = *id == 0xffff ? 1 : (uint16_t)(*id + 1);
    return 0;
}

static int emit_pkt(struct dsy_tuple *t, struct ids *ids, const struct dsy_plan *pl, const struct dsy_pkt *p, const struct dsy_sink *to) {
    uint8_t frame[1600];
    uint16_t seg = dsy_seg(t->snd_mss, p);
    uint32_t rel = 0;
    do {
        uint16_t len = (uint16_t)(p->len - rel < seg ? p->len - rel : seg);
        size_t n = next_id(ids, p->ip_id, &t->id) ? 0 : dsy_frame(t, p, pl->buf + p->data + rel, len, rel, frame, sizeof frame);
        if (n == 0) {
            errno = EIO;
            return -1;
        }
        for (int r = 0; r < p->rep; r++)
            if (to->frame(to->ctx, frame, n)) return -1;
        rel += seg;
    } while (rel < p->len);
    return 0;
}

int dsy_emit(const struct dsy_tuple *t, const struct dsy_plan *pl, const struct dsy_hello *h, const struct dsy_sink *to) {
    struct dsy_tuple at = *t;
    struct ids ids = {.first = t->id};
    struct dsy_delivery got;
    int rc = dsy_plan_deliver(pl, h, t->snd_mss, t->ts_ok, t->waited, &got);
    if (rc) return !dsy_plan_deliver(pl, h, t->snd_mss, t->ts_ok, 0, &got) ? DSY_ELATE : rc;
    if (!pl->dropped && got.reach > (uint64_t)t->snd_cwnd * t->snd_mss) return DSY_ESKIP;
    at.flags = h->end > t->snd_mss ? DSY_ACK : DSY_ACK | DSY_PSH;
    for (int i = 0; i < pl->n; i++) {
        if (pl->dropped && i == got.whole && to->hello(to->ctx)) return -1;
        if (emit_pkt(&at, &ids, pl, &pl->pkt[i], to)) return -1;
    }
    return 0;
}
