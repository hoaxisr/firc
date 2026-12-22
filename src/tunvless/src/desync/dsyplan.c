#include "dsyplan.h"

#include <stdlib.h>
#include <string.h>

#include "dsyblob.h"
#include "../lib/osrand.h"

#define NO_AT ((size_t)-1)

struct mods {
    int32_t seq, ts;
    uint8_t md5;
    uint16_t repeats;
};

static int emit(struct dsy_plan *o, size_t at, size_t len, uint32_t off, int fake, const struct mods *m) {
    if (o->n >= 64) return -1;
    o->pkt[o->n++] = (struct dsy_pkt){
        .off = off,
        .len = (uint16_t)len,
        .data = (uint16_t)at,
        .fake = (uint8_t)fake,
        .seq_delta = m->seq,
        .ts_delta = m->ts,
        .md5 = m->md5,
        .rep = m->repeats,
    };
    return 0;
}

static int stash(struct dsy_plan *o, size_t zeros, const uint8_t *src, size_t n, size_t *at) {
    if (zeros + n > sizeof o->buf - o->used) return -1;
    *at = o->used;
    memset(o->buf + o->used, 0, zeros);
    memcpy(o->buf + o->used + zeros, src, n);
    o->used += zeros + n;
    return 0;
}

static int piece(struct dsy_plan *o, const uint8_t *d, size_t d_at, size_t start, size_t end, size_t zeros, int fake,
                 const struct mods *m) {
    size_t at;
    if (zeros == 0 && d_at != NO_AT) at = d_at + start;
    else if (stash(o, zeros, d + start, end - start, &at)) return -1;
    if (emit(o, at, end - start + zeros, (uint32_t)start - (uint32_t)zeros, fake, m)) return -1;
    o->pkt[o->n - 1].ovl = (uint16_t)zeros;
    return 0;
}

static int in_header(const uint8_t *d, size_t dn, size_t i) {
    size_t p = 0;
    while (p + 5 <= dn) {
        if (i < p + 5) return 1;
        p += 5 + (((size_t)d[p + 3] << 8) | d[p + 4]);
        if (i < p) return 0;
    }
    return 0;
}

static int decoy_name(size_t n, const char *tmpl, char *out) {
    static const char alnum[] = "abcdefghijklmnopqrstuvwxyz0123456789";
    static const char *const tlds[6] = {"com", "org", "net", "edu", "gov", "biz"};
    size_t tl = strlen(tmpl), prefix = n;
    if (tl && n <= tl) {
        memcpy(out, tmpl + tl - n, n);
        return 0;
    }
    if (!tl && n >= 7) {
        unsigned char c;
        if (os_rand_seed(&c, 1)) return -1;
        tmpl = tlds[c % 6];
        tl = 3;
    }
    if (tl) prefix -= tl + 1;
    if (prefix && os_rand_seed((unsigned char *)out, (unsigned int)prefix)) return -1;
    for (size_t i = 0; i < prefix; i++) out[i] = alnum[(unsigned char)out[i] % (i ? 36 : 26)];
    if (tl) {
        out[prefix] = '.';
        memcpy(out + prefix + 1, tmpl, tl);
    }
    return 0;
}

static int hostfakesplit(struct dsy_plan *o, const struct dsy_stage *s, const struct dsy_hello *dh, const uint8_t *d,
                         size_t dn, size_t d_at, const struct mods *m) {
    static const struct mods real = {0, 0, 0, 1};
    size_t hs = dh->host, he = dh->host_end, n = 0, at, j = 0;
    char *name;
    if (piece(o, d, d_at, 0, hs, 0, 0, &real)) return -1;
    for (size_t i = hs; i < he; i++) n += !in_header(d, dn, i);
    name = malloc(n);
    if (name == NULL) return -1;
    if (decoy_name(n, s->host, name) || stash(o, 0, d + hs, he - hs, &at)) {
        free(name);
        return -1;
    }
    for (size_t i = hs; i < he; i++)
        if (!in_header(d, dn, i)) o->buf[at + i - hs] = (uint8_t)name[j++];
    free(name);
    if (emit(o, at, he - hs, (uint32_t)hs, 1, m)) return -1;
    if (piece(o, d, d_at, hs, he, 0, 0, &real)) return -1;
    if (emit(o, at, he - hs, (uint32_t)hs, 1, m)) return -1;
    return piece(o, d, d_at, he, dn, 0, 0, &real);
}

static int cut(struct dsy_plan *o, const struct dsy_stage *s, const struct dsy_hello *dh, const uint8_t *d, size_t dn,
               size_t d_at, const struct mods *m, int *handled) {
    size_t bounds[66], nb;
    size_t nc = dsy_cuts(dh, s->pos, bounds + 1, 64);
    int disorder = s->kind == DSY_MULTIDISORDER;
    if (nc == 0) return 0;
    bounds[0] = 0;
    bounds[nc + 1] = dn;
    nb = nc + 2;
    for (size_t step = 0; step < nb - 1; step++) {
        size_t idx = disorder ? nb - 2 - step : step, zeros = 0;
        if (!disorder && idx == 0) zeros = s->seqovl;
        else if (disorder && idx == 1 && s->seqovl < bounds[1]) zeros = s->seqovl;
        if (piece(o, d, d_at, bounds[idx], bounds[idx + 1], zeros, s->blob[0] != 0, m)) return -1;
    }
    *handled = 1;
    return 0;
}

static int plan(const struct dsy_hello *h, const struct dsy_profile *p, struct dsy_plan *o) {
    if (p->nstages > 2) return -1;
    for (int i = 0; i < p->nstages; i++) {
        const struct dsy_stage *s = &p->stage[i];
        struct mods m = {s->tcp_seq, s->tcp_ts, s->tcp_md5, s->repeats ? s->repeats : 1};
        struct dsy_hello dh = *h;
        const uint8_t *d = h->b;
        size_t dn = h->end, d_at = NO_AT;
        int handled = 0, r;
        if (s->blob[0]) {
            if (dsy_blob(h, s->blob, s->sni[0] ? s->sni : NULL, o->buf + o->used, sizeof o->buf - o->used, &dn)) return -1;
            d_at = o->used;
            d = o->buf + d_at;
            o->used += dn;
            if (dsy_hello_parse(d, dn, &dh) != 1) {
                memset(&dh, 0, sizeof dh);
                dh.b = d;
                dh.n = dn;
                dh.end = dn;
            }
        }
        switch (s->kind) {
        case DSY_FAKE:
            r = piece(o, d, d_at, 0, dn, 0, 1, &m);
            break;
        case DSY_MULTISPLIT:
        case DSY_MULTIDISORDER:
            r = cut(o, s, &dh, d, dn, d_at, &m, &handled);
            break;
        case DSY_HOSTFAKESPLIT:
            if (!dh.has_host) return DSY_ENOHOST;
            r = hostfakesplit(o, s, &dh, d, dn, d_at, &m);
            handled = 1;
            break;
        default:
            return -1;
        }
        if (r) return r;
        if (handled && !s->nodrop) {
            o->dropped = 1;
            break;
        }
    }
    return 0;
}

int dsy_plan_build(const struct dsy_hello *h, const struct dsy_profile *p, struct dsy_plan *out) {
    out->n = 0;
    out->used = 0;
    out->dropped = 0;
    int r = plan(h, p, out);
    if (r) {
        out->n = 0;
        out->used = 0;
    }
    return r == -1 ? DSY_ESKIP : r;
}

int dsy_plan_covered_at(const struct dsy_plan *p, const struct dsy_hello *h) {
    uint8_t seen[8192];
    size_t left = h->end;
    if (h->end > sizeof seen) return -1;
    memset(seen, 0, h->end);
    for (int i = 0; i < p->n; i++) {
        const struct dsy_pkt *k = &p->pkt[i];
        if (k->fake) continue;
        for (uint32_t j = 0; j < k->len; j++) {
            uint32_t pos = k->off + j;
            if (pos >= h->end || seen[pos] || p->buf[k->data + j] != h->b[pos]) continue;
            seen[pos] = 1;
            if (--left == 0) return i;
        }
    }
    return -1;
}
