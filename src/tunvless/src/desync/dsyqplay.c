#include "dsyqplay.h"

#include <stdlib.h>
#include <string.h>

#include "../lib/osrand.h"
#include "dsyhello.h"
#include "dsyquic.h"
#include "dsystrat.h"
#include "dsyudp.h"

#define FRAMES_MAX 40
#define PLAIN_MAX 4096

struct frame {
    size_t off, len;
    const uint8_t *p;
};

struct held {
    struct dsy_qinit q;
    uint64_t pn;
    uint8_t plain[PLAIN_MAX];
    size_t plain_len;
    struct frame f[FRAMES_MAX];
    int nf;
    uint8_t other[PLAIN_MAX];
    size_t other_len;
};

struct work {
    struct held h[DSYQ_HELD_MAX];
    uint8_t stream[4096];
    uint8_t decoy[4096];
    size_t decoy_len;
    struct dsy_hello hello;
    uint8_t plain[PLAIN_MAX];
    uint8_t sealed[PLAIN_MAX];
};

static int rd_var(const uint8_t *d, size_t n, size_t *p, uint64_t *v) {
    if (*p >= n) return -1;
    size_t len = (size_t)1 << (d[*p] >> 6);
    if (n - *p < len) return -1;
    uint64_t x = d[*p] & 0x3f;
    for (size_t i = 1; i < len; i++) x = x << 8 | d[*p + i];
    *p += len;
    *v = x;
    return 0;
}

static size_t wr_var(uint8_t *d, uint64_t v) {
    if (v < 64) {
        d[0] = (uint8_t)v;
        return 1;
    }
    if (v < 16384) {
        d[0] = (uint8_t)(0x40 | v >> 8);
        d[1] = (uint8_t)v;
        return 2;
    }
    d[0] = (uint8_t)(0x80 | v >> 24);
    d[1] = (uint8_t)(v >> 16);
    d[2] = (uint8_t)(v >> 8);
    d[3] = (uint8_t)v;
    return 4;
}

static int split_frames(struct held *h) {
    const uint8_t *d = h->plain;
    size_t n = h->plain_len, p = 0;
    h->nf = 0;
    h->other_len = 0;
    while (p < n) {
        size_t start = p;
        uint8_t t = d[p++];
        uint64_t a, b, c;
        if (t == 0x00) continue;
        if (t == 0x01) {
            h->other[h->other_len++] = t;
            continue;
        }
        if (t == 0x02 || t == 0x03) {
            if (rd_var(d, n, &p, &a) || rd_var(d, n, &p, &a) || rd_var(d, n, &p, &c) || rd_var(d, n, &p, &a)) return -1;
            if (c > n) return -1;
            for (uint64_t i = 0; i < c; i++)
                if (rd_var(d, n, &p, &a) || rd_var(d, n, &p, &b)) return -1;
            if (t == 0x03)
                for (int i = 0; i < 3; i++)
                    if (rd_var(d, n, &p, &a)) return -1;
            memcpy(h->other + h->other_len, d + start, p - start);
            h->other_len += p - start;
            continue;
        }
        if (t != 0x06) return -1;
        if (rd_var(d, n, &p, &a) || rd_var(d, n, &p, &b)) return -1;
        if (b > n - p || a > 4096 || b > 4096 - a || h->nf == FRAMES_MAX) return -1;
        h->f[h->nf++] = (struct frame){(size_t)a, (size_t)b, d + p};
        p += (size_t)b;
    }
    return 0;
}

static int open_held(struct held *h, const uint8_t *d, size_t n) {
    if (dsyq_parse(d, n, &h->q) != 0) return -1;
    if (dsyq_open(&h->q, d, n, h->plain, sizeof h->plain, &h->plain_len, &h->pn) != 0) return -1;
    return split_frames(h);
}

static int hello_of(struct work *w, int nheld) {
    uint8_t got[4096] = {0};
    for (int i = 0; i < nheld; i++)
        for (int k = 0; k < w->h[i].nf; k++) {
            struct frame *f = &w->h[i].f[k];
            memcpy(w->stream + f->off, f->p, f->len);
            memset(got + f->off, 1, f->len);
        }
    size_t have = 0;
    while (have < sizeof got && got[have]) have++;
    return dsy_hello_parse_hs(w->stream, have, &w->hello) == 1 && w->hello.has_host ? 0 : -1;
}

static size_t rd16(const uint8_t *p) { return (size_t)p[0] << 8 | p[1]; }

static void wr16(uint8_t *p, size_t v) {
    p[0] = (uint8_t)(v >> 8);
    p[1] = (uint8_t)v;
}

static int make_decoy(struct work *w) {
    const struct dsy_hello *h = &w->hello;
    size_t l = strlen(DSYQ_DECOY), old = h->host_end - h->host, n = h->end;
    size_t total = n - old + l;
    if (total > sizeof w->decoy) return -1;
    memcpy(w->decoy, w->stream, h->host);
    memcpy(w->decoy + h->host, DSYQ_DECOY, l);
    memcpy(w->decoy + h->host + l, w->stream + h->host_end, n - h->host_end);
    size_t hs = total - 4;
    w->decoy[1] = (uint8_t)(hs >> 16);
    w->decoy[2] = (uint8_t)(hs >> 8);
    w->decoy[3] = (uint8_t)hs;
    wr16(w->decoy + h->extlen, rd16(w->stream + h->extlen) - old + l);
    wr16(w->decoy + h->sniext - 2, rd16(w->stream + h->sniext - 2) - old + l);
    wr16(w->decoy + h->sniext, rd16(w->stream + h->sniext) - old + l);
    wr16(w->decoy + h->host - 2, l);
    w->decoy_len = total;
    return 0;
}

static uint8_t *take(struct dsy_qplan *out, size_t *used, size_t n, uint8_t ttl) {
    if (out->nd >= (int)(sizeof out->d / sizeof out->d[0]) || n > sizeof out->store - *used) return NULL;
    uint8_t *p = out->store + *used;
    out->d[out->nd++] = (struct dsy_qdgram){.p = p, .n = n, .rep = 1, .ttl = ttl};
    *used += n;
    return p;
}

static int seal_into(struct dsy_qplan *out, size_t *used, uint8_t ttl, const struct dsy_qinit *q, uint64_t pn,
                     const uint8_t *plain, size_t pl, size_t pad_to, const uint8_t *tail, size_t tail_len, size_t limit, uint8_t *scratch) {
    size_t sn = 0;
    if (dsyq_seal(q, pn, plain, pl, pad_to, scratch, PLAIN_MAX, &sn) != 0) return -1;
    if (sn + tail_len > limit) return -1;
    uint8_t *p = take(out, used, sn + tail_len, ttl);
    if (!p) return -1;
    memcpy(p, scratch, sn);
    memcpy(p + sn, tail, tail_len);
    return 0;
}

static int by_off(const void *a, const void *b) {
    const struct frame *x = a, *y = b;
    return x->off < y->off ? -1 : x->off > y->off;
}

static int arrange(struct frame *f, int nf, const size_t *cuts, size_t ncuts, int order, size_t host) {
    struct frame o[FRAMES_MAX];
    int n = 0;
    for (int k = 0; k < nf; k++) {
        size_t a = f[k].off, end = f[k].off + f[k].len;
        for (size_t c = 0; c < ncuts; c++) {
            if (cuts[c] <= a || cuts[c] >= end) continue;
            if (n == FRAMES_MAX) return -1;
            o[n++] = (struct frame){a, cuts[c] - a, f[k].p + (a - f[k].off)};
            a = cuts[c];
        }
        if (n == FRAMES_MAX) return -1;
        o[n++] = (struct frame){a, end - a, f[k].p + (a - f[k].off)};
    }
    qsort(o, (size_t)n, sizeof o[0], by_off);
    if (order == 1)
        for (int i = 0; i < n / 2; i++) {
            struct frame t = o[i];
            o[i] = o[n - 1 - i];
            o[n - 1 - i] = t;
        }
    if (order == 2)
        for (int i = 0; i < n; i++)
            if (o[i].off <= host && host < o[i].off + o[i].len) {
                struct frame t = o[i];
                memmove(o + i, o + i + 1, (size_t)(n - 1 - i) * sizeof o[0]);
                o[n - 1] = t;
                break;
            }
    memcpy(f, o, (size_t)n * sizeof o[0]);
    return n;
}

static int encode(uint8_t *plain, const uint8_t *other, size_t other_len, const struct frame *f, int nf, size_t *out) {
    size_t pl = other_len;
    memcpy(plain, other, pl);
    for (int k = 0; k < nf; k++) {
        if (pl + 9 + f[k].len > PLAIN_MAX) return -1;
        plain[pl++] = 0x06;
        pl += wr_var(plain + pl, f[k].off);
        pl += wr_var(plain + pl, f[k].len);
        memcpy(plain + pl, f[k].p, f[k].len);
        pl += f[k].len;
    }
    *out = pl;
    return 0;
}

static int host_datagram(const struct work *w, int nheld) {
    for (int j = 0; j < nheld; j++)
        for (int k = 0; k < w->h[j].nf; k++)
            if (w->h[j].f[k].off <= w->hello.host && w->hello.host < w->h[j].f[k].off + w->h[j].f[k].len) return j;
    return -1;
}

static int own_ids(const struct dsy_qinit *real, struct dsy_qinit *fake) {
    uint8_t dcid[20], scid[20];
    uint8_t sl = real->scid_len < 4 ? 8 : real->scid_len;
    if (os_rand_seed(dcid, real->dcid_len) != 0 || os_rand_seed(scid, sl) != 0) return -1;
    if (dsyq_client_keys(fake, real->version, dcid, real->dcid_len, scid, sl) != 0) return -1;
    fake->token = real->token;
    fake->token_len = real->token_len;
    return 0;
}

static int sni_fake(struct work *w, int j, const struct dsy_qinit *ids, size_t n, size_t mtu_cap, uint8_t ttl,
                    struct dsy_qplan *out, size_t *used) {
    struct held *h = &w->h[j];
    struct frame f[FRAMES_MAX + 1];
    int nf = 0;
    size_t covered = 0;
    for (int k = 0; k < h->nf; k++) {
        size_t a = h->f[k].off, b = a + h->f[k].len;
        if (b > covered) covered = b;
        if (a >= w->decoy_len) continue;
        if (b > w->decoy_len) b = w->decoy_len;
        f[nf++] = (struct frame){a, b - a, w->decoy + a};
    }
    if (covered == w->hello.end && w->decoy_len > covered)
        f[nf++] = (struct frame){covered, w->decoy_len - covered, w->decoy + covered};
    size_t pl;
    if (encode(w->plain, NULL, 0, f, nf, &pl) != 0) return -1;
    size_t pad = n > 1200 ? n : 1200;
    return seal_into(out, used, ttl, ids, h->pn, w->plain, pl, pad, w->plain, 0, pad > mtu_cap ? pad : mtu_cap, w->sealed);
}

static int add_fakes(const struct dsy_qprofile *pr, struct work *w, const uint8_t *const *held, const size_t *held_n,
                     int nheld, int sock_ttl, size_t mtu_cap, struct dsy_qplan *out, size_t *used) {
    if (pr->fake == QF_SNI) {
        int j = host_datagram(w, nheld);
        struct dsy_qinit ids;
        if (j < 0 || own_ids(&w->h[j].q, &ids) != 0) return -1;
        for (int r = 0; r < pr->repeats; r++)
            if (sni_fake(w, j, &ids, held_n[j], mtu_cap, 3, out, used) != 0) return -1;
        return 0;
    }
    uint8_t ttl = pr->fake_ttl ? pr->fake_ttl : (uint8_t)sock_ttl;
    int upto = pr->out_range < nheld ? pr->out_range : nheld;
    for (int j = 0; j < upto; j++) {
        struct dsy_qinit q;
        if (dsyq_parse(held[j], held_n[j], &q) != 0) return -1;
        for (int r = 0; r < pr->repeats; r++) {
            uint8_t *p = take(out, used, held_n[j], ttl);
            if (!p) return -1;
            memcpy(p, held[j], q.pn_off);
            if (os_rand_seed(p + q.pn_off, (unsigned)(held_n[j] - q.pn_off)) != 0) return -1;
        }
    }
    return 0;
}

int dsyq_plan(const struct dsy_qprofile *pr, const uint8_t *const *held, const size_t *held_n, int nheld, int sock_ttl,
              int mtu, struct dsy_qplan *out) {
    if (nheld < 1 || nheld > DSYQ_HELD_MAX) return -1;
    out->nd = 0;
    size_t used = 0;
    uint8_t real_ttl = (uint8_t)sock_ttl;
    int rewrite = pr->split[0] || pr->order || pr->resize;
    int need_hello = pr->split[0] || pr->order == 2 || pr->fake == QF_SNI;
    struct work *w = NULL;
    int rc = -1;
    if (rewrite || pr->fake == QF_SNI) {
        w = malloc(sizeof *w);
        if (!w) return -1;
        for (int j = 0; j < nheld; j++)
            if (open_held(&w->h[j], held[j], held_n[j]) != 0) goto done;
        if (need_hello && hello_of(w, nheld) != 0) goto done;
        if (pr->fake == QF_SNI && make_decoy(w) != 0) goto done;
    }
    size_t mtu_cap = mtu > 28 ? (size_t)mtu - 28 : 0;
    if (pr->fake != QF_NONE && pr->repeats && add_fakes(pr, w, held, held_n, nheld, sock_ttl, mtu_cap, out, &used) != 0)
        goto done;
    size_t cuts[8];
    size_t ncuts = pr->split[0] ? dsy_cuts(&w->hello, pr->split, cuts, 8) : 0;
    for (int j = 0; j < nheld; j++) {
        size_t n = held_n[j], target = n;
        if (pr->resize) {
            target = n + pr->resize < mtu_cap ? n + pr->resize : mtu_cap;
            if (target < n) target = n;
        }
        if (!rewrite || (!pr->split[0] && !pr->order && target == n)) {
            uint8_t *p = take(out, &used, n, real_ttl);
            if (!p) goto done;
            memcpy(p, held[j], n);
            continue;
        }
        struct held *h = &w->h[j];
        struct frame f[FRAMES_MAX];
        memcpy(f, h->f, (size_t)h->nf * sizeof f[0]);
        int nf = arrange(f, h->nf, cuts, ncuts, pr->order, need_hello ? w->hello.host : 0);
        if (nf < 0) goto done;
        size_t pl;
        size_t tail = n - h->q.pkt_len;
        size_t whole = target > 1200 ? target : 1200;
        size_t limit = whole > mtu_cap ? whole : mtu_cap;
        if (encode(w->plain, h->other, h->other_len, f, nf, &pl) != 0 ||
            seal_into(out, &used, real_ttl, &h->q, h->pn, w->plain, pl, whole - tail, held[j] + h->q.pkt_len, tail, limit,
                      w->sealed) != 0)
            goto done;
    }
    rc = 0;
done:
    free(w);
    if (rc != 0) out->nd = 0;
    return rc;
}

int dsyq_slot_plan(int slot, const uint8_t *const *held, const size_t *held_n, int nheld, int sock_ttl, int mtu,
                   struct dsy_qplan *out) {
    const struct dsy_profile *own = dsystrat_quic(slot);
    struct dsy_qprofile row = {0};
    if (own) return dsy_udp_plan(own, held, held_n, nheld, sock_ttl, mtu, out);
    if (slot && dsy_qgolden(slot, &row) != 0) return -1;
    return dsyq_plan(&row, held, held_n, nheld, sock_ttl, mtu, out);
}
