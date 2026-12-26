#include "dsyplan.h"

#include <stdlib.h>
#include <string.h>

#include "dsyblob.h"
#include "../lib/osrand.h"

#define MSS_MAX 1460
#define MD5_OPT 20
#define NO_AT ((size_t)-1)
#define TS_SLACK 1
#define ACK_WINDOW 65536
#define HOPS 64

struct mods {
    int32_t seq, ts;
    uint8_t md5, ts_up, ip_id, stage;
    uint16_t repeats, urgent;
    struct dsy_odd odd;
};

static int give_up(struct dsy_plan *o, enum dsy_skip why) {
    o->skip = (uint8_t)why;
    return -1;
}

static int emit(struct dsy_plan *o, size_t at, size_t len, uint32_t off, const struct mods *m) {
    if (o->n >= DSY_PKTS_MAX) return give_up(o, DSY_SKIP_SEGMENTS);
    o->pkt[o->n++] = (struct dsy_pkt){
        .off = off,
        .len = (uint16_t)len,
        .data = (uint16_t)at,
        .stage = m->stage,
        .seq_delta = m->seq,
        .ts_delta = m->ts,
        .md5 = m->md5,
        .ts_up = m->ts_up,
        .ip_id = m->ip_id,
        .rep = m->repeats,
        .odd = m->odd,
        .urgent = m->urgent,
    };
    return 0;
}

struct fill {
    size_t at, n, len;
};

static int blob(struct dsy_plan *o, const struct dsy_hello *h, const char *name, const char *sni, uint8_t mods,
                uint16_t share, size_t *at, size_t *n) {
    for (int i = 0; i < o->nshared; i++)
        if (share && o->shared[i].share == share) {
            *at = o->shared[i].at;
            *n = o->shared[i].n;
            return 0;
        }
    *at = o->used;
    int r = dsy_blob(h, name, sni, mods, o->buf + o->used, sizeof o->buf - o->used, n);
    if (r) return give_up(o, r == DSY_BLOB_SYSTEM ? DSY_SKIP_SYSTEM : DSY_SKIP_BUFFER);
    o->used += *n;
    o->shared[o->nshared].share = share;
    o->shared[o->nshared].at = (uint16_t)*at;
    o->shared[o->nshared++].n = (uint16_t)*n;
    return 0;
}

static int stash(struct dsy_plan *o, const struct fill *f, const uint8_t *src, size_t n, size_t *at) {
    uint8_t *to = o->buf + o->used;
    if (f->len + n > sizeof o->buf - o->used) return give_up(o, DSY_SKIP_BUFFER);
    *at = o->used;
    if (!f->n) memset(to, 0, f->len);
    for (size_t i = 0; f->n && i < f->len; i += f->n) memcpy(to + i, o->buf + f->at, f->len - i < f->n ? f->len - i : f->n);
    memcpy(to + f->len, src, n);
    o->used += f->len + n;
    return 0;
}

static const struct fill none;

static int piece(struct dsy_plan *o, const uint8_t *d, size_t d_at, size_t start, size_t end, const struct fill *f,
                 const struct mods *m) {
    size_t at;
    if (f->len == 0 && d_at != NO_AT) at = d_at + start;
    else if (stash(o, f, d + start, end - start, &at)) return -1;
    return emit(o, at, end - start + f->len, (uint32_t)start - (uint32_t)f->len, m);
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
    size_t tl = strlen(tmpl), prefix = n;
    if (tl && n <= tl) {
        memcpy(out, tmpl + tl - n, n);
        return 0;
    }
    if (n && os_rand_seed((unsigned char *)out, (unsigned int)n)) return -1;
    if (!tl && n >= 7) {
        tmpl = dsy_tlds[(unsigned char)out[n - 1] % 6];
        tl = 3;
    }
    if (tl) prefix -= tl + 1;
    for (size_t i = 0; i < prefix; i++) out[i] = dsy_alnum[(unsigned char)out[i] % (i ? 36 : 26)];
    if (tl) {
        out[prefix] = '.';
        memcpy(out + prefix + 1, tmpl, tl);
    }
    return 0;
}

static int fake_name(struct dsy_plan *o, const struct dsy_stage *s, const uint8_t *d, size_t dn, size_t hs, size_t he,
                     size_t *at) {
    size_t n = 0, j = 0;
    char *name;
    for (size_t i = hs; i < he; i++) n += !in_header(d, dn, i);
    name = malloc(n);
    if (name == NULL) return give_up(o, DSY_SKIP_SYSTEM);
    if (decoy_name(n, s->host, name)) {
        free(name);
        return give_up(o, DSY_SKIP_SYSTEM);
    }
    if (stash(o, &none, d + hs, he - hs, at)) {
        free(name);
        return -1;
    }
    for (size_t i = hs; i < he; i++)
        if (!in_header(d, dn, i)) o->buf[*at + i - hs] = (uint8_t)name[j++];
    free(name);
    return 0;
}

static int hostfakesplit(struct dsy_plan *o, const struct dsy_stage *s, const struct dsy_hello *dh, const uint8_t *d,
                         size_t dn, size_t d_at, const struct mods *m, int *handled) {
    const struct mods real = {.ts_up = m->ts_up, .ip_id = m->ip_id, .stage = m->stage, .repeats = 1};
    size_t hs = dh->host, he = dh->host_end, at, mid, tail;
    if (!dh->has_host) return 0;
    *handled = 1;
    if (!dsy_pos(dh, s->midhost, &mid) || mid <= hs || mid >= he) mid = he;
    if (!dsy_pos(dh, s->disorder_after, &tail) || tail <= he) tail = dn;
    if (fake_name(o, s, d, dn, hs, he, &at)) return -1;
    if (piece(o, d, d_at, 0, hs, &none, &real)) return -1;
    if (!(s->nofake & 1) && emit(o, at, he - hs, (uint32_t)hs, m)) return -1;
    if (piece(o, d, d_at, hs, mid, &none, &real)) return -1;
    if (mid < he && piece(o, d, d_at, mid, he, &none, &real)) return -1;
    if (!(s->nofake & 2) && emit(o, at, he - hs, (uint32_t)hs, m)) return -1;
    if (tail < dn && piece(o, d, d_at, tail, dn, &none, &real)) return -1;
    return piece(o, d, d_at, he, tail, &none, &real);
}

static int overlap(struct dsy_plan *o, const struct dsy_stage *s, const struct dsy_hello *h, const struct dsy_hello *dh,
                   size_t below, struct fill *f) {
    size_t v;
    memset(f, 0, sizeof *f);
    if (s->kind != DSY_MULTIDISORDER && s->kind != DSY_FAKEDDISORDER) f->len = (size_t)atol(s->seqovl);
    else if (dsy_pos(dh, s->seqovl, &v) && v < below) f->len = v;
    return f->len && s->pattern[0] ? blob(o, h, s->pattern, s->pattern_sni, s->pattern_mods, s->pattern_share, &f->at, &f->n) : 0;
}

static int cut(struct dsy_plan *o, const struct dsy_stage *s, const struct dsy_hello *h, const struct dsy_hello *dh,
               const uint8_t *d, size_t dn, size_t d_at, const struct mods *m, int *handled) {
    size_t bounds[66], nb;
    size_t nc = dsy_cuts(dh, s->pos, bounds + 1, 64);
    int disorder = s->kind == DSY_MULTIDISORDER;
    struct fill f;
    if (nc == 0) return 0;
    if (overlap(o, s, h, dh, bounds[1], &f)) return -1;
    bounds[0] = 0;
    bounds[nc + 1] = dn;
    nb = nc + 2;
    for (size_t step = 0; step < nb - 1; step++) {
        size_t idx = disorder ? nb - 2 - step : step;
        if (piece(o, d, d_at, bounds[idx], bounds[idx + 1], idx == (size_t)disorder ? &f : &none, m))
            return -1;
    }
    *handled = 1;
    return 0;
}

static int faked(struct dsy_plan *o, const struct dsy_stage *s, const struct dsy_hello *h, const struct dsy_hello *dh,
                 const uint8_t *d, size_t dn, size_t d_at, const struct mods *m, int *handled) {
    const struct mods real = {.ts_up = m->ts_up, .ip_id = m->ip_id, .stage = m->stage, .repeats = 1};
    struct fill f, all = {.len = dn};
    size_t pos, at;
    if (!dsy_pos(dh, s->pos, &pos) || pos == 0) return 0;
    if (s->fill[0] && blob(o, h, s->fill, s->fill_sni, s->fill_mods, s->fill_share, &all.at, &all.n)) return -1;
    if (stash(o, &all, d, 0, &at) || overlap(o, s, h, dh, pos, &f)) return -1;
    for (int half = 0; half < 2; half++) {
        int second = half != (s->kind == DSY_FAKEDDISORDER), off = s->nofake >> 2 * half;
        size_t from = second ? pos : 0, to = second ? dn : pos;
        if (!(off & 1) && emit(o, at + from, to - from, (uint32_t)from, m)) return -1;
        if (piece(o, d, d_at, from, to, half ? &none : &f, &real)) return -1;
        if (!(off & 2) && emit(o, at + from, to - from, (uint32_t)from, m)) return -1;
    }
    *handled = 1;
    return 0;
}

static int range(struct dsy_plan *o, const struct dsy_stage *s, const struct dsy_hello *h, const struct dsy_hello *dh,
                 const uint8_t *d, size_t dn, size_t d_at, const struct mods *m) {
    char first[sizeof s->pos];
    const char *second = strchr(s->pos, ',') + 1;
    struct fill f;
    size_t from, to;
    int a, b;
    memcpy(first, s->pos, (size_t)(second - 1 - s->pos));
    first[second - 1 - s->pos] = 0;
    a = dsy_pos(dh, first, &from);
    b = dsy_pos(dh, second, &to);
    if (!a && !b) return 0;
    if (!a) from = 0;
    if (!b) to = dn - 1;
    if (from > to) return 0;
    if (overlap(o, s, h, dh, 0, &f)) return -1;
    return piece(o, d, d_at, from, to + 1, &f, m);
}

static int with_urgent_byte(struct dsy_plan *o, const struct dsy_stage *s, const struct dsy_hello *h, struct mods *m) {
    uint8_t *to = o->buf + o->used;
    size_t at = 0;
    m->urgent = 1;
    if (!strcmp(s->urp, "e")) at = h->end;
    else if (strcmp(s->urp, "b") && !dsy_pos(h, s->urp, &at)) return 0;
    if (strcmp(s->urp, "b")) m->urgent = (uint16_t)(at + 2);
    if (h->end + 1 > sizeof o->buf - o->used) return give_up(o, DSY_SKIP_BUFFER);
    memcpy(to, h->b, at);
    to[at] = s->oob;
    memcpy(to + at + 1, h->b + at, h->end - at);
    o->used += h->end + 1;
    o->oob = (uint8_t)(o->n + 1);
    return emit(o, (size_t)(to - o->buf), h->end + 1, 0, m);
}

int dsy_in_handshake(const struct dsy_stage *s) {
    return s->kind == DSY_SYNDATA || s->kind == DSY_WSSIZE || s->kind == DSY_SEND || s->kind == DSY_PKTMOD;
}

int dsy_own_handshake(const struct dsy_profile *p) {
    for (int i = 0; i < p->nstages; i++)
        if (dsy_in_handshake(&p->stage[i])) return 1;
    return 0;
}

int dsy_warms(const struct dsy_profile *p) {
    for (int i = 0; i < p->nstages; i++)
        if (p->stage[i].kind == DSY_WSSIZE && p->stage[i].warm) return 1;
    return 0;
}

void dsy_warmed(const struct dsy_profile *p, struct dsy_profile *out) {
    struct dsy_profile w = *p;
    w.nstages = 0;
    for (int i = 0; i < p->nstages; i++)
        if (!dsy_in_handshake(&p->stage[i])) w.stage[w.nstages++] = p->stage[i];
    memset(&w.stage[w.nstages], 0, (size_t)(DSY_STAGES - w.nstages) * sizeof *w.stage);
    *out = w;
}

static int plan(const struct dsy_hello *h, const struct dsy_profile *p, struct dsy_plan *o) {
    int narrow = 0;
    for (int i = 0; i < p->nstages; i++) {
        const struct dsy_stage *s = &p->stage[i];
        struct mods m = {s->tcp_seq, s->tcp_ts, s->tcp_md5, s->ts_up, s->ip_id, (uint8_t)(i + 1), s->repeats ? s->repeats : 1, 0, s->odd};
        struct dsy_hello dh = *h;
        const uint8_t *d = h->b;
        size_t dn = h->end, d_at = NO_AT;
        int handled = 0, r;
        if (s->kind == DSY_WSSIZE && s->wsize) narrow = i + 1;
        if (dsy_in_handshake(s)) continue;
        if (s->blob[0]) {
            if (blob(o, h, s->blob, s->sni, s->mods, s->share, &d_at, &dn)) return -1;
            d = o->buf + d_at;
            dsy_blob_markers(d, dn, &dh);
        }
        switch (s->kind) {
        case DSY_FAKE:
            r = piece(o, d, d_at, 0, dn, &none, &m);
            break;
        case DSY_MULTISPLIT:
        case DSY_MULTIDISORDER:
            r = cut(o, s, h, &dh, d, dn, d_at, &m, &handled);
            break;
        case DSY_HOSTFAKESPLIT:
            r = hostfakesplit(o, s, &dh, d, dn, d_at, &m, &handled);
            break;
        case DSY_FAKEDSPLIT:
        case DSY_FAKEDDISORDER:
            r = faked(o, s, h, &dh, d, dn, d_at, &m, &handled);
            break;
        case DSY_TCPSEG:
            r = range(o, s, h, &dh, d, dn, d_at, &m);
            break;
        case DSY_OOB:
            r = with_urgent_byte(o, s, h, &m);
            handled = o->oob != 0;
            break;
        case DSY_DROP:
            handled = 1;
            r = 0;
            break;
        default:
            return give_up(o, DSY_SKIP_SYSTEM);
        }
        if (r) return r;
        if (handled && !s->nodrop) o->dropped = 1;
    }
    if (narrow && !o->dropped) {
        const struct mods own = {.stage = (uint8_t)narrow, .repeats = 1, .ip_id = DSY_ID_NONE};
        o->dropped = 1;
        return piece(o, h->b, NO_AT, 0, h->end, &none, &own);
    }
    return 0;
}

int dsy_plan_build(const struct dsy_hello *h, const struct dsy_profile *p, struct dsy_plan *out) {
    out->n = 0;
    out->used = 0;
    out->dropped = out->skip = out->nshared = out->oob = 0;
    if (plan(h, p, out) == 0) return 0;
    out->n = 0;
    out->used = 0;
    return DSY_ESKIP;
}

uint16_t dsy_seg(uint32_t snd_mss, const struct dsy_pkt *p) {
    uint32_t opts = p->md5 ? MD5_OPT : 0, mss = snd_mss < MSS_MAX ? snd_mss : MSS_MAX;
    return (uint16_t)(mss > opts ? mss - opts : 0);
}

static int fits(const struct dsy_plan *p, uint32_t snd_mss) {
    size_t frames = 0, bytes = 0;
    for (int i = 0; i < p->n; i++) {
        const struct dsy_pkt *k = &p->pkt[i];
        size_t seg = dsy_seg(snd_mss, k);
        if (seg == 0) return 0;
        frames += (k->len > seg ? (k->len + seg - 1) / seg : 1) * k->rep;
        bytes += (size_t)k->len * k->rep;
    }
    return frames <= DSY_FRAMES_MAX && bytes <= DSY_BYTES_MAX;
}

struct server {
    const struct dsy_plan *p;
    const struct dsy_hello *h;
    const struct dsy_pkt *by;
    int64_t next, end, bad, seen, reach;
    uint32_t snd_mss;
    int ts_ok, nheld;
    struct {
        uint16_t rel;
        uint8_t pkt;
    } held[DSY_FRAMES_MAX];
};

static int spoiled(struct server *v, const struct dsy_pkt *k, int64_t at) {
    v->by = k;
    v->bad = at;
    return -1;
}

static int64_t first_wrong(const struct server *v, int64_t from, const uint8_t *b, int64_t to) {
    int64_t i = from > v->next ? from : v->next;
    while (i < to && i < v->end && b[i - from] == v->h->b[i]) i++;
    return i < to ? i : -1;
}

static int reads_held(struct server *v) {
    for (;;) {
        const struct dsy_pkt *pick = NULL;
        const uint8_t *b = NULL;
        int64_t from = 0, to = 0, bad;
        for (int i = 0; i < v->nheld; i++) {
            const struct dsy_pkt *k = &v->p->pkt[v->held[i].pkt];
            uint32_t rel = v->held[i].rel, seg = dsy_seg(v->snd_mss, k);
            int64_t at = (int64_t)(int32_t)k->off + k->seq_delta + rel, end = at + (k->len - rel < seg ? k->len - rel : seg);
            if (at > v->next || end <= v->next || (pick && (at > from || (at == from && end <= to)))) continue;
            pick = k;
            from = at;
            to = end;
            b = v->p->buf + k->data + rel;
        }
        if (!pick) return 0;
        bad = first_wrong(v, from, b, to);
        if (bad >= 0) return spoiled(v, pick, bad);
        v->next = to;
    }
}

const char *dsy_odd_name(const struct dsy_odd *o) {
    const char *ttl = o->ttl ? "ip_ttl" : o->min ? "ip_autottl" : NULL;
    return o->badsum ? "badsum" : o->ack ? "tcp_ack" : o->set ? "tcp_flags_set" : o->unset ? "tcp_flags_unset" : ttl;
}

int dsy_pkt_bare(const struct dsy_pkt *k) { return !k->seq_delta && !k->ts_delta && !k->md5 && !dsy_odd_name(&k->odd); }

int dsy_odd_dropped(const struct dsy_odd *o) {
    int dies = o->min ? o->delta < 0 : o->ttl && o->ttl < HOPS;
    return o->badsum || o->set & DSY_SYN || (o->unset & ~o->set & DSY_ACK) || dies || o->ack > 0 || o->ack < -ACK_WINDOW;
}

static int takes_packet(struct server *v, const struct dsy_pkt *k, const uint8_t *b) {
    int64_t start = (int64_t)(int32_t)k->off + k->seq_delta;
    uint32_t seg = dsy_seg(v->snd_mss, k);
    int newer = k->ts_delta > TS_SLACK, old_ack = k->odd.ack < -ACK_WINDOW, checked = k->ts_up && v->ts_ok;
    struct dsy_odd odd = k->odd;
    if (old_ack) odd.ack = 0;
    if (k->md5 || dsy_odd_dropped(&odd) || v->seen - k->ts_delta > TS_SLACK) return 0;
    if (k->urgent) {
        if (v->next || v->nheld) return spoiled(v, k, 0);
        v->next = v->reach = v->end;
        return 0;
    }
    for (uint32_t rel = 0; rel < k->len; rel += seg) {
        int64_t from = start + rel, to = from + (k->len - rel < seg ? k->len - rel : seg), bad;
        if (to < 0 || from >= DSY_SERVER_WINDOW || (old_ack && (checked || !from || from != v->next))) continue;
        bad = first_wrong(v, from, b + rel, to);
        if (newer || to > v->end || k->odd.set & DSY_URG || (k->odd.ack < 0 && to > v->next)) return spoiled(v, k, bad < 0 ? to : bad);
        if (to > v->reach) v->reach = to;
        if (from > v->next) {
            v->held[v->nheld].rel = (uint16_t)rel;
            v->held[v->nheld++].pkt = (uint8_t)(k - v->p->pkt);
            continue;
        }
        if (bad >= 0) return spoiled(v, k, bad);
        if (to > v->next) v->next = to;
        if (from <= 0 && k->ts_delta > v->seen) v->seen = k->ts_delta;
        if (reads_held(v)) return -1;
    }
    return 0;
}

int dsy_plan_deliver(const struct dsy_plan *p, const struct dsy_hello *h, uint32_t snd_mss, int ts_ok, uint32_t waited, struct dsy_delivery *out) {
    struct server v = {.p = p, .h = h, .end = (int64_t)h->end, .snd_mss = snd_mss, .ts_ok = ts_ok, .seen = -(int64_t)waited};
    const struct dsy_pkt own = {.len = (uint16_t)h->end};
    *out = (struct dsy_delivery){.whole = -1};
    if (h->end > DSY_HELLO_MAX) return DSY_ESKIP;
    if (!fits(p, snd_mss)) {
        out->skip = DSY_SKIP_FRAMES;
        return DSY_ESKIP;
    }
    for (int i = 0; i < p->n && !out->skip; i++) {
        const struct dsy_pkt *k = &p->pkt[i];
        if (takes_packet(&v, k, p->buf + k->data)) out->skip = DSY_SKIP_SPOILED;
        if (out->whole < 0 && v.next == v.end) out->whole = i;
    }
    out->reach = (uint32_t)v.reach;
    if (!out->skip && !p->dropped && takes_packet(&v, &own, h->b)) out->skip = DSY_SKIP_SPOILED;
    if (!out->skip && v.next < v.end) out->skip = DSY_SKIP_LOST;
    if (v.by) {
        out->stage = v.by->stage;
        out->bare = dsy_pkt_bare(v.by);
    }
    out->at = (uint32_t)v.bad;
    return out->skip ? DSY_ESPOILED : 0;
}
