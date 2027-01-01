#include "fmts.h"
#include <pthread.h>
#include <stdlib.h>
#include <string.h>
#include "osrand.h"
#include "scrypto.h"
#include "transport.h"

#define EPOCH 16384
#define PASS 256
#define CHUNK 32768

enum { SKIP = -1, BAD = -2 };

static const char *const ascii_label[2] = { "tsudoku ascii up", "tsudoku ascii down" };
static const char *const hello_label[2] = { "tsudoku up", "tsudoku down" };
static const char oom[] = "tsudoku: out of memory";
static const char bad_ascii[] = "tsudoku: malformed ASCII stream";
static const char bad_group[] = "tsudoku: malformed group";

static const uint8_t templates[32][5] = {
    {0, 1, 4, 10, 15}, {0, 1, 4, 11, 14}, {0, 1, 5, 10, 15}, {0, 1, 5, 11, 14}, {0, 4, 5, 10, 15}, {0, 4, 5, 11, 14},
    {0, 5, 10, 11, 14}, {0, 5, 10, 11, 15}, {0, 5, 10, 14, 15}, {0, 5, 11, 14, 15}, {1, 4, 5, 10, 15}, {1, 4, 5, 11, 14},
    {1, 4, 10, 11, 14}, {1, 4, 10, 11, 15}, {1, 4, 10, 14, 15}, {1, 4, 11, 14, 15}, {2, 3, 6, 8, 13}, {2, 3, 6, 9, 12},
    {2, 3, 7, 8, 13}, {2, 3, 7, 9, 12}, {2, 6, 7, 8, 13}, {2, 6, 7, 9, 12}, {2, 7, 8, 9, 12}, {2, 7, 8, 9, 13},
    {2, 7, 8, 12, 13}, {2, 7, 9, 12, 13}, {3, 6, 7, 8, 13}, {3, 6, 7, 9, 12}, {3, 6, 8, 9, 12}, {3, 6, 8, 9, 13},
    {3, 6, 8, 12, 13}, {3, 6, 9, 12, 13},
};

static struct ts_base base;
static uint8_t alphabet[93], digit[256];
static pthread_once_t once = PTHREAD_ONCE_INIT;

static unsigned cell(uint32_t g, unsigned c) {
    return g >> 2 * c & 3;
}

static int fits(uint32_t g, unsigned i, unsigned v) {
    for (unsigned k = 0; k < i; k++)
        if (cell(g, k) == v && (k / 4 == i / 4 || k % 4 == i % 4 || (k / 8 == i / 8 && k % 4 / 2 == i % 4 / 2))) return 0;
    return 1;
}

static unsigned fill(uint32_t g, unsigned i, unsigned n) {
    if (i == 16) {
        base.grid[n] = g;
        return n + 1;
    }
    for (unsigned v = 0; v < 4; v++)
        if (fits(g, i, v)) n = fill(g | v << 2 * i, i + 1, n);
    return n;
}

static int matches(uint32_t mask, uint32_t val, unsigned *g) {
    int n = 0;
    for (unsigned i = 0; i < TS_GRIDS && n < 2; i++)
        if ((base.grid[i] & mask) == val) {
            *g = i;
            n++;
        }
    return n;
}

static unsigned quads(uint32_t g, unsigned n) {
    for (unsigned a = 0; a < 16; a++)
        for (unsigned b = a + 1; b < 16; b++)
            for (unsigned c = b + 1; c < 16; c++)
                for (unsigned d = c + 1; d < 16; d++) {
                    uint32_t m = 3u << 2 * a | 3u << 2 * b | 3u << 2 * c | 3u << 2 * d;
                    unsigned one;
                    if (matches(m, g & m, &one) == 1) base.quad[n++] = (uint16_t)(a | b << 4 | c << 8 | d << 12);
                }
    return n;
}

static void build(void) {
    uint32_t seen[12];
    unsigned n = 0, k = 0;
    fill(0, 0, 0);
    for (unsigned i = 0; i < TS_GRIDS; i++) {
        uint32_t g = base.grid[i], key = 0;
        unsigned name[4], c;
        for (c = 0; c < 4; c++) name[cell(g, c)] = c;
        for (c = 0; c < 16; c++) key |= (uint32_t)name[cell(g, c)] << 2 * c;
        for (c = 0; c < n && seen[c] != key; c++) {}
        if (c == n) {
            seen[n++] = key;
            k = quads(g, k);
            base.off[n] = (uint16_t)k;
        }
        base.cls[i] = (uint8_t)c;
    }
    memset(digit, 0xff, sizeof digit);
    for (unsigned b = 0, d = 0; b < 256; b++)
        if (!(b & 0x90) || (b & 0xf8) == 0x10 || (b & 0xf8) == 0x80 || (b >= 0x30 && b <= 0x3c)) {
            alphabet[d] = (uint8_t)b;
            digit[b] = (uint8_t)d++;
        }
}

const struct ts_base *ts_base(void) {
    pthread_once(&once, build);
    return &base;
}

void ts_stream_init(struct ts_stream *s, const uint8_t *key, size_t n, const char *label) {
    s->ctr = 0;
    s->off = sizeof s->b;
    s->fail = sc_hmac(SC_SHA256, key, n, label, strlen(label), s->k) != 0;
}

static uint32_t word(struct ts_stream *s) {
    if (s->off == sizeof s->b) {
        uint8_t c[8] = { 0, 0, 0, 0, (uint8_t)(s->ctr >> 24), (uint8_t)(s->ctr >> 16), (uint8_t)(s->ctr >> 8),
                         (uint8_t)s->ctr };
        s->ctr++;
        s->off = 0;
        if (s->fail || sc_hmac(SC_SHA256, s->k, sizeof s->k, c, sizeof c, s->b)) {
            s->fail = 1;
            memset(s->b, 0, sizeof s->b);
        }
    }
    const uint8_t *p = s->b + s->off;
    s->off = (uint8_t)(s->off + 4);
    return (uint32_t)p[0] << 24 | (uint32_t)p[1] << 16 | (uint32_t)p[2] << 8 | p[3];
}

uint32_t ts_draw(struct ts_stream *s, uint32_t n) {
    uint32_t over = (0u - n) % n, v;
    do v = word(s);
    while (over && v >= 0u - over);
    return v % n;
}

void ts_perm(struct ts_stream *s, uint16_t p[TS_GRIDS]) {
    for (unsigned i = 0; i < TS_GRIDS; i++) p[i] = (uint16_t)i;
    for (unsigned i = TS_GRIDS - 1; i > 0; i--) {
        uint32_t j = ts_draw(s, i + 1);
        uint16_t t = p[i];
        p[i] = p[j];
        p[j] = t;
    }
}

static int ascii_keys(struct ts_stream *s, const uint8_t key[16], int dir, uint16_t grid[TS_GRIDS]) {
    ts_base();
    ts_stream_init(s, key, 16, ascii_label[dir]);
    ts_perm(s, grid);
    return s->fail ? -1 : 0;
}

static void packed_keys(struct ts_stream *s, const uint8_t key[16], int dir, const uint8_t hello[TS_HELLO],
                        uint16_t grid[TS_GRIDS]) {
    uint8_t k[32];
    if (sc_hmac2(SC_SHA256, key, 16, hello_label[dir], strlen(hello_label[dir]), hello, TS_HELLO, k)) {
        s->fail = 1;
        return;
    }
    ts_stream_init(s, k, sizeof k, "tsudoku packed grid");
    ts_perm(s, grid);
    if (s->fail) return;
    ts_stream_init(s, k, sizeof k, "tsudoku packed templates");
}

static void symbols(struct ts_stream *s, int low, uint16_t sym[TS_GRIDS], uint16_t *spare) {
    const uint8_t *t = templates[ts_draw(s, 32)];
    uint16_t at[1024];
    memset(at, 0xff, sizeof at);
    for (unsigned i = 0; i < TS_GRIDS; i++) {
        uint32_t g = base.grid[i];
        sym[i] = (uint16_t)(cell(g, t[0]) | cell(g, t[1]) << 2 | cell(g, t[2]) << 4 | cell(g, t[3]) << 6 |
                            cell(g, t[4]) << 8);
        at[sym[i]] = (uint16_t)i;
    }
    if (low) {
        for (unsigned w = 0, r = 0; w < 1024; w++)
            if (at[w] != 0xffff) sym[at[w]] = (uint16_t)r++;
    } else if (spare) {
        for (unsigned w = 0; w < 1024; w++)
            if (at[w] == 0xffff) *spare++ = (uint16_t)w;
    }
}

static uint64_t draw64(uint64_t *r) {
    *r += UINT64_C(0xa0761d6478bd642f);
    uint64_t a = *r, b = a ^ UINT64_C(0xe7037ed1a0b428db);
    uint32_t a0 = (uint32_t)a, a1 = (uint32_t)(a >> 32), b0 = (uint32_t)b, b1 = (uint32_t)(b >> 32);
    uint64_t p = (uint64_t)a0 * b0, q = (uint64_t)a0 * b1, t = (uint64_t)a1 * b0;
    uint64_t mid = (p >> 32) + (uint32_t)q + (uint32_t)t;
    return ((uint64_t)a1 * b1 + (q >> 32) + (t >> 32) + (mid >> 32)) ^ (mid << 32 | (uint32_t)p);
}

static int seed(uint64_t *r) {
    unsigned char b[8];
    if (os_rand_seed(b, sizeof b)) return -1;
    *r = 0;
    for (int i = 7; i >= 0; i--) *r = *r << 8 | b[i];
    return 0;
}

static void pad_init(struct ts_padder *p, uint32_t rate, uint64_t x) {
    p->rate = rate;
    p->inv = rate ? ((INT64_C(1) << 32) + rate - 1) / rate : 0;
    p->u = 1 + (uint32_t)(x >> 48);
    p->due = p->u * p->inv;
}

static uint32_t pad_gap(const struct ts_padder *p) {
    if (!p->inv) return UINT32_MAX;
    return p->due <= 0 ? 0 : (uint32_t)((p->due + UINT32_MAX) >> 32);
}

static void pad_passed(struct ts_padder *p, uint32_t n) {
    if (p->inv) p->due -= (int64_t)n << 32;
}

static void pad_spent(struct ts_padder *p, uint64_t x) {
    uint32_t u = 1 + (uint32_t)(x >> 48);
    int64_t a = p->due + (int64_t)(65536 + u - p->u) * p->inv, b = (int64_t)(65536 + u) * p->inv;
    p->due = a < b ? a : b;
    p->u = u;
}

int ts_enc_init(struct ts_enc *e, const struct fm_ts *c, int dir) {
    memset(e, 0, sizeof *e);
    memcpy(e->key, c->key, sizeof e->key);
    e->dir = (uint8_t)dir;
    e->low = c->low;
    if (seed(&e->r) || ascii_keys(&e->s, e->key, dir, e->grid)) return -1;
    pad_init(&e->pd, c->rate, draw64(&e->r));
    return 0;
}

static unsigned char *put_ascii(struct ts_enc *e, const unsigned char *d, size_t n, unsigned char *o) {
    for (size_t i = 0; i < n; i++) {
        unsigned g = e->grid[d[i]], c = base.cls[g];
        uint64_t x = draw64(&e->r);
        uint32_t q = base.quad[base.off[c] + (uint32_t)((x >> 32) * (uint32_t)(base.off[c + 1] - base.off[c]) >> 32)];
        unsigned char h[4];
        for (unsigned k = 0; k < 4; k++) {
            unsigned p = q >> 4 * k & 15, v = cell(base.grid[g], p);
            h[k] = (unsigned char)(e->low ? v << 5 | p : 0x40 | v << 4 | p);
            if (h[k] == 0x7f) h[k] = '\n';
        }
        for (unsigned k = 3; k > 0; k--, x >>= 8) {
            unsigned j = (unsigned)(x & 0xff) % (k + 1);
            unsigned char t = h[k];
            h[k] = h[j];
            h[j] = t;
        }
        for (unsigned k = 0; k < 4; k++) {
            while (!pad_gap(&e->pd)) {
                x = draw64(&e->r);
                pad_spent(&e->pd, x);
                *o++ = (unsigned char)(!e->low ? 0x20 | (x & 31) : (x & 8 ? 0x80 : 0x10) | (x & 7));
            }
            pad_passed(&e->pd, 1);
            *o++ = h[k];
        }
    }
    return o;
}

static void enc_epoch(struct ts_enc *e) {
    uint16_t sym[TS_GRIDS];
    symbols(&e->s, e->low, sym, e->pool);
    for (unsigned i = 0; i < 256; i++) e->sym[i] = sym[e->grid[i]];
    e->pads = e->low ? 32 : 768;
    for (unsigned i = 256; i < TS_GRIDS; i++) e->pool[e->pads - TS_GRIDS + i] = sym[e->grid[i]];
    e->left = EPOCH;
}

static int enc_packed(struct ts_enc *e) {
    packed_keys(&e->s, e->key, e->dir, e->hello, e->grid);
    if (e->s.fail || seed(&e->r)) return -1;
    pad_init(&e->pd, e->pd.rate, draw64(&e->r));
    enc_epoch(e);
    return 0;
}

static unsigned char *groups(const uint16_t *s, unsigned n, int low, unsigned char *o) {
    if (!low) {
        for (; n; n -= 4, s += 4, o += 5) {
            uint32_t v = s[0] | (uint32_t)s[1] << 10 | (uint32_t)s[2] << 20 | (uint32_t)s[3] << 30;
            o[0] = (unsigned char)v;
            o[1] = (unsigned char)(v >> 8);
            o[2] = (unsigned char)(v >> 16);
            o[3] = (unsigned char)(v >> 24);
            o[4] = (unsigned char)(s[3] >> 2);
        }
        return o;
    }
    for (; n; n -= 4, s += 4, o += 5) {
        uint32_t a = (uint32_t)s[0] * 288 + s[1], t = a * 5103 + (uint32_t)s[2] * 288 + s[3];
        uint32_t hi = a * 9 + t / 8649, lo = t % 8649, d = hi / 93;
        o[0] = alphabet[d / 93];
        o[1] = alphabet[d % 93];
        o[2] = alphabet[hi % 93];
        o[3] = alphabet[lo / 93];
        o[4] = alphabet[lo % 93];
    }
    return o;
}

static unsigned char *put_packed(struct ts_enc *e, const unsigned char *d, size_t n, unsigned tail, unsigned char *o) {
    uint16_t sym[PASS];
    while (n || tail) {
        unsigned lim = e->left < PASS ? e->left : PASS, m = 0;
        for (;;) {
            uint32_t k = pad_gap(&e->pd);
            if (k > lim - m) k = lim - m;
            if (k > n) k = (uint32_t)n;
            for (uint32_t i = 0; i < k; i++) sym[m + i] = e->sym[d[i]];
            pad_passed(&e->pd, k);
            m += k;
            d += k;
            n -= k;
            if (m == lim || (!n && !tail && !(m & 3))) break;
            uint64_t x = draw64(&e->r);
            pad_spent(&e->pd, x);
            sym[m++] = e->pool[(uint64_t)(uint32_t)x * e->pads >> 32];
            if (!n && tail) tail--;
        }
        o = groups(sym, m, e->low, o);
        e->left = (uint16_t)(e->left - m);
        if (!e->left) enc_epoch(e);
    }
    return o;
}

int ts_send(struct ts_enc *e, const unsigned char *d, size_t n, fm_emit_fn emit, void *arg) {
    if (!n) return 0;
    size_t a = (size_t)(TS_HELLO - e->sent), k;
    if (a > n) a = n;
    int blur = n - a <= CHUNK;
    k = blur ? n - a : CHUNK;
    unsigned char *b = malloc(8 * a + 8 + (k + (size_t)((uint64_t)k * e->pd.rate >> 16) + 255 + 6 + 3) / 4 * 5), *o = b;
    int rc = 0;
    if (!b) goto fail;
    if (a) {
        o = put_ascii(e, d, a, o);
        memcpy(e->hello + e->sent, d, a);
        e->sent = (uint8_t)(e->sent + a);
        d += a;
        n -= a;
        if (e->sent == TS_HELLO && enc_packed(e)) goto fail;
    }
    do {
        k = n < CHUNK ? n : CHUNK;
        o = put_packed(e, d, k, blur && n ? (unsigned)(draw64(&e->r) >> 56) : 0, o);
        if (e->s.fail) goto fail;
        rc = emit(arg, b, (size_t)(o - b), 0);
        o = b;
        d += k;
        n -= k;
    } while (n && !rc);
    free(b);
    return rc;
fail:
    free(b);
    e->oom = 1;
    return TR_EIO;
}

int ts_dec_init(struct ts_dec *d, const struct fm_ts *c, int dir) {
    memset(d, 0, sizeof *d);
    memcpy(d->key, c->key, sizeof d->key);
    d->dir = (uint8_t)dir;
    d->low = c->low;
    return ascii_keys(&d->s, d->key, dir, d->grid);
}

static void dec_epoch(struct ts_dec *d) {
    uint16_t sym[TS_GRIDS];
    symbols(&d->s, d->low, sym, NULL);
    memset(d->byte, 0xff, sizeof d->byte);
    for (unsigned i = 0; i < 256; i++) d->byte[sym[d->grid[i]]] = (int16_t)i;
    d->left = EPOCH;
}

static int get_ascii(struct ts_dec *d, unsigned c) {
    unsigned g = 0, b;
    if (!d->low && c == '\n') c = 0x7f;
    if (d->low ? (c & 0xf8) == 0x10 || (c & 0xf8) == 0x80 : (c & 0xe0) == 0x20) return SKIP;
    if (d->low ? c & 0x90 : (c & 0xc0) != 0x40) return BAD;
    unsigned v = d->low ? c >> 5 : c >> 4 & 3, at = c & 15;
    if (d->mask >> 2 * at & 3 && cell(d->val, at) != v) return BAD;
    d->mask |= 3u << 2 * at;
    d->val |= (uint32_t)v << 2 * at;
    if (++d->hints < 4) return SKIP;
    int one = matches(d->mask, d->val, &g) == 1;
    d->hints = 0;
    d->mask = d->val = 0;
    for (b = 0; b < 256 && d->grid[b] != g; b++) {}
    return one && b < 256 ? (int)b : BAD;
}

static size_t four(const int16_t *t, uint32_t a, uint32_t b, uint32_t c, uint32_t e, unsigned char *o) {
    int v = t[a];
    size_t n = v >= 0;
    o[0] = (unsigned char)v;
    v = t[b];
    o[n] = (unsigned char)v;
    n += v >= 0;
    v = t[c];
    o[n] = (unsigned char)v;
    n += v >= 0;
    v = t[e];
    o[n] = (unsigned char)v;
    return n + (v >= 0);
}

static size_t get_packed(struct ts_dec *d, const unsigned char *s, size_t n, unsigned char *o) {
    size_t w = 0;
    for (; n >= 5; n -= 5, s += 5) {
        if (!d->low) {
            uint32_t v = s[0] | (uint32_t)s[1] << 8 | (uint32_t)s[2] << 16 | (uint32_t)s[3] << 24;
            w += four(d->byte, v & 1023, v >> 10 & 1023, v >> 20 & 1023, v >> 30 | (uint32_t)s[4] << 2, o + w);
        } else {
            unsigned a = digit[s[0]], b = digit[s[1]], c = digit[s[2]], e = digit[s[3]], f = digit[s[4]];
            uint64_t v = (uint64_t)((a * 93 + b) * 93 + c) * 8649 + (e * 93 + f);
            uint32_t u = (uint32_t)(v >> 10), q = u / 81, r = u % 81 << 10 | ((uint32_t)v & 1023);
            if (((a | b | c | e | f) & 0x80) || q >= 288 * 288) {
                d->bad = bad_group;
                return 0;
            }
            w += four(d->byte, q / 288, q % 288, r / 288, r % 288, o + w);
        }
        if (!(d->left = (uint16_t)(d->left - 4))) dec_epoch(d);
    }
    return w;
}

long ts_recv(struct ts_dec *d, unsigned char *b, size_t n, size_t cap) {
    size_t i = 0, w = 0;
    if (d->bad) return -1;
    for (; i < n && d->got < TS_HELLO; i++) {
        int c = get_ascii(d, b[i]);
        if (c == SKIP) continue;
        if (c == BAD) {
            d->bad = bad_ascii;
            return -1;
        }
        b[w++] = d->hello[d->got++] = (uint8_t)c;
        if (d->got < TS_HELLO) continue;
        packed_keys(&d->s, d->key, d->dir, d->hello, d->grid);
        if (!d->s.fail) dec_epoch(d);
    }
    if (d->got == TS_HELLO) {
        unsigned char raw[20], out[24], *rest = raw;
        size_t h = d->carry_n, k = sizeof raw - h, m = d->held_n;
        if (k > n - i) k = n - i;
        memcpy(raw, d->carry, h);
        memcpy(raw + h, b + i, k);
        memcpy(out, d->held, m);
        h += k;
        i += k;
        m += get_packed(d, raw, h, out + m);
        k = m < cap - w ? m : cap - w;
        memcpy(b + w, out, k);
        w += k;
        d->held_n = (uint8_t)(m - k);
        memcpy(d->held, out + k, m - k);
        if (h == sizeof raw) {
            w += get_packed(d, b + i, n - i, b + w);
            h = n - i;
            rest = b + i;
        }
        d->carry_n = (uint8_t)(h % 5);
        memcpy(d->carry, rest + h - h % 5, h % 5);
    }
    if (d->s.fail) d->bad = oom;
    return d->bad ? -1 : (long)w;
}

struct ts_st { struct ts_enc enc; struct ts_dec dec; };

static int ts_init(void *st, const struct fm_mask *m) {
    struct ts_st *s = st;
    return ts_enc_init(&s->enc, &m->u.ts, TS_UP) || ts_dec_init(&s->dec, &m->u.ts, TS_DOWN) ? -1 : 0;
}

static int ts_wr(struct fm_layer *me, const unsigned char *d, size_t n, fm_emit_fn emit, void *arg) {
    return ts_send(&((struct ts_st *)me->st)->enc, d, n, emit, arg);
}

static long ts_rd(struct fm_layer *me, unsigned char *d, size_t n, size_t cap) {
    return ts_recv(&((struct ts_st *)me->st)->dec, d, n, cap);
}

static int ts_pending(const struct fm_layer *me) {
    return ((const struct ts_st *)me->st)->dec.held_n > 0;
}

static const char *ts_why(const struct fm_layer *me) {
    const struct ts_st *s = me->st;
    return s->enc.oom ? oom : s->dec.bad;
}

static unsigned ts_grow(const struct fm_mask *m) {
    return (65536 + m->u.ts.rate) * 5 > 2 * 4 * 65536 ? 3 : 2;
}

const struct fm_ops fm_ts_ops = { .splice = 0, .st_size = sizeof(struct ts_st), .init = ts_init, .wr = ts_wr,
                                  .rd = ts_rd, .pending = ts_pending, .why = ts_why, .grow = ts_grow };
