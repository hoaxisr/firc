#include <stdlib.h>
#include <string.h>

#include "hy2gecko.h"
#include "osrand.h"

#define MARK 0x80
#define HEAD 5
#define SALT 8
#define PARTS_MIN 2

size_t hy2_gecko_frame(uint8_t *out, size_t cap, uint8_t msg, unsigned idx, unsigned total, uint16_t pad, const uint8_t *chunk, size_t n) {
    if (total < PARTS_MIN || total > HY2_GECKO_PARTS || idx >= total) return 0;
    if (cap < HEAD + (size_t)pad || cap - HEAD - pad < n) return 0;
    out[0] = MARK;
    out[1] = msg;
    out[2] = (uint8_t)(idx << 4 | total);
    out[3] = (uint8_t)(pad >> 8);
    out[4] = (uint8_t)pad;
    memcpy(out + HEAD + pad, chunk, n);
    return HEAD + pad + n;
}

static void msg_free(struct hy2_gecko_rx *r, struct hy2_gecko_msg *m) {
    for (unsigned i = 0; i < HY2_GECKO_PARTS; i++) free(m->part[i]);
    memset(m, 0, sizeof *m);
    r->open--;
}

void hy2_gecko_expire(struct hy2_gecko_rx *r, uint64_t now_ms) {
    for (unsigned i = 0; r->open && i < HY2_GECKO_OPEN; i++)
        if (r->m[i].total && now_ms - r->m[i].born >= HY2_GECKO_TTL_MS) msg_free(r, &r->m[i]);
}

void hy2_gecko_clear(struct hy2_gecko_rx *r) {
    for (unsigned i = 0; r->open && i < HY2_GECKO_OPEN; i++)
        if (r->m[i].total) msg_free(r, &r->m[i]);
}

static struct hy2_gecko_msg *msg_find(struct hy2_gecko_rx *r, uint8_t id, unsigned total) {
    struct hy2_gecko_msg *spare = NULL;
    for (unsigned i = 0; i < HY2_GECKO_OPEN; i++) {
        struct hy2_gecko_msg *m = &r->m[i];
        if (!m->total) { if (!spare) spare = m; }
        else if (m->id == id) return m->total == total ? m : NULL;
    }
    return spare;
}

size_t hy2_gecko_accept(struct hy2_gecko_rx *r, uint64_t now_ms, const uint8_t *in, size_t n, uint8_t *out, size_t cap) {
    if (n < HEAD || !(in[0] & MARK)) return 0;
    unsigned idx = in[2] >> 4, total = in[2] & 15;
    size_t skip = HEAD + ((size_t)in[3] << 8 | in[4]);
    if (total < PARTS_MIN || total > HY2_GECKO_PARTS || idx >= total || skip > n) return 0;
    uint8_t id = in[1];
    in += skip;
    n -= skip;
    hy2_gecko_expire(r, now_ms);
    struct hy2_gecko_msg *m = msg_find(r, id, total);
    if (!m || (m->have >> idx & 1) || n > (size_t)HY2_GECKO_MSG_MAX - m->sum) return 0;
    uint8_t *d = NULL;
    if (n) {
        if (!(d = malloc(n))) return 0;
        memcpy(d, in, n);
    }
    if (!m->total) {
        m->born = now_ms;
        m->id = id;
        m->total = (uint8_t)total;
        r->open++;
    }
    m->part[idx] = d;
    m->len[idx] = (uint16_t)n;
    m->sum = (uint16_t)(m->sum + n);
    m->have |= (uint8_t)(1u << idx);
    if (m->have != (1u << total) - 1) return 0;
    size_t o = 0;
    for (unsigned i = 0; i < total && m->sum <= cap; i++) {
        if (m->len[i]) memcpy(out + o, m->part[i], m->len[i]);
        o += m->len[i];
    }
    msg_free(r, m);
    return o;
}

static size_t pick(const uint8_t *rnd, size_t n) {
    return ((uint32_t)rnd[0] << 24 | (uint32_t)rnd[1] << 16 | (uint32_t)rnd[2] << 8 | rnd[3]) % n;
}

size_t hy2_gecko_cut(struct hy2_gecko *g, const struct hy2_salamander *s, const uint8_t *src, size_t n, uint8_t *dst, size_t cap,
                     size_t lens[HY2_GECKO_PARTS]) {
    uint8_t rnd[4 + 4 * HY2_GECKO_PARTS];
    if (os_rand_seed(rnd, sizeof rnd) != 0) return 0;
    unsigned total = PARTS_MIN + (unsigned)pick(rnd, HY2_GECKO_PARTS - PARTS_MIN + 1);
    size_t each = n / total, last = n - each * (total - 1), all = 0;
    for (unsigned i = 0; i < total; i++) {
        size_t base = SALT + HEAD + (i + 1 < total ? each : last);
        size_t lo = base > g->min ? base : g->min;
        lens[i] = lo > g->max ? base : lo + pick(rnd + 4 + 4 * i, g->max - lo + 1);
        all += lens[i];
    }
    if (all > cap || os_rand_seed(dst, (unsigned)all) != 0) return 0;
    uint8_t msg = ++g->msg;
    for (unsigned i = 0; i < total; i++) {
        size_t c = i + 1 < total ? each : last;
        uint8_t salt[SALT];
        memcpy(salt, dst, SALT);
        size_t w = hy2_gecko_frame(dst + SALT, lens[i] - SALT, msg, i, total, (uint16_t)(lens[i] - SALT - HEAD - c), src, c);
        hy2_salamander_wrap(s, salt, dst, dst + SALT, w);
        dst += lens[i];
        src += c;
    }
    return total;
}
