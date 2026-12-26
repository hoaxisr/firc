#include "dsydesc.h"

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "dsyblob.h"
#include "dsyhello.h"

_Static_assert(sizeof((struct dsy_part *)0)->arg >= sizeof((struct dsy_stage *)0)->pos, "a position list fits whole");

struct parts {
    struct dsy_part *v;
    size_t cap, n;
};

static void add(struct parts *to, const char *kind, const char *arg, size_t n) {
    struct dsy_part *p;
    if (to->n == to->cap) return;
    p = &to->v[to->n++];
    memset(p, 0, sizeof *p);
    snprintf(p->kind, sizeof p->kind, "%s", kind);
    if (n >= sizeof p->arg) n = sizeof p->arg - 1;
    for (size_t i = 0; i < n; i++) p->arg[i] = arg[i] > ' ' && arg[i] < 0x7f ? arg[i] : '?';
}

static int is_the_hello(const struct dsy_stage *s) { return !strcmp(s->blob, "reasm_data") && !s->sni[0] && !s->mods; }

static struct dsy_hello hello_of(const struct dsy_stage *s, uint8_t *b) {
    uint8_t mods = s->mods & (uint8_t)~(DSY_RND | DSY_RNDSNI);
    struct dsy_hello client, h = {0};
    size_t n;
    if (dsy_hello_parse(dsy_fake_default_tls, sizeof dsy_fake_default_tls, &client) != 1) return h;
    if (!s->blob[0]) return client;
    if (b && !dsy_blob(&client, s->blob, s->sni, mods, b, DSY_BLOB_MAX, &n)) dsy_blob_markers(b, n, &h);
    return h;
}

static void add_fake(struct parts *to, const struct dsy_stage *s, const struct dsy_hello *h) {
    int unknown = s->mods & DSY_RNDSNI || (!strcmp(s->blob, "reasm_data") && !s->sni[0]);
    if (unknown || !h->has_host) add(to, "fake", "", 0);
    else add(to, "fake", (const char *)h->b + h->host, h->host_end - h->host);
}

static void add_text(struct parts *to, const char *kind, const char *arg) { add(to, kind, arg, strlen(arg)); }

static int add_cuts(struct parts *to, const char *kind, const char *pos) {
    char arg[sizeof((struct dsy_part *)0)->arg];
    size_t n = 0, l;
    for (; *pos; pos += l + (pos[l] == ',')) {
        l = strcspn(pos, ",");
        if (!strncmp(pos, "method", 6)) continue;
        if (n) arg[n++] = ',';
        memcpy(arg + n, pos, l);
        n += l;
    }
    if (n) add(to, kind, arg, n);
    return n > 0;
}

static int overlaps(const struct dsy_stage *s, const struct dsy_hello *h) {
    size_t cut[64], v;
    if (!s->seqovl[0] || !strcmp(s->seqovl, "0")) return 0;
    if (s->kind != DSY_MULTIDISORDER && s->kind != DSY_FAKEDDISORDER) return 1;
    if (!dsy_cuts(h, s->pos, cut, sizeof cut / sizeof *cut)) cut[0] = SIZE_MAX;
    return dsy_pos(h, s->seqovl, &v) && v && v < cut[0];
}

static void add_host_cuts(struct parts *to, const struct dsy_stage *s, const struct dsy_hello *h) {
    char cuts[sizeof s->midhost + 16];
    size_t at;
    if (h->has_host && dsy_pos(h, s->disorder_after, &at) && at > h->host_end) {
        add_text(to, "raw", "hostfakesplit");
        return;
    }
    if (h->has_host && dsy_pos(h, s->midhost, &at) && at > h->host && at < h->host_end)
        snprintf(cuts, sizeof cuts, "host,%s,endhost", s->midhost);
    else snprintf(cuts, sizeof cuts, "host,endhost");
    add_text(to, "split", cuts);
}

static void add_stage(struct parts *to, const struct dsy_stage *s) {
    enum { HOST_FAKES = 3, HALF_FAKES = 15 };
    int bare = (s->nofake & HALF_FAKES) == HALF_FAKES, cuts = 1;
    uint8_t *b = s->blob[0] ? malloc(DSY_BLOB_MAX) : NULL;
    struct dsy_hello h = hello_of(s, b);
    if (s->kind == DSY_FAKE || (s->blob[0] && s->kind != DSY_SYNDATA && !is_the_hello(s))) add_fake(to, s, &h);
    switch (s->kind) {
    case DSY_FAKE: break;
    case DSY_MULTISPLIT: cuts = add_cuts(to, "split", s->pos); break;
    case DSY_MULTIDISORDER: cuts = add_cuts(to, "disorder", s->pos); break;
    case DSY_FAKEDSPLIT: cuts = add_cuts(to, bare ? "split" : "fakedsplit", s->pos); break;
    case DSY_FAKEDDISORDER: cuts = add_cuts(to, bare ? "disorder" : "fakeddisorder", s->pos); break;
    case DSY_HOSTFAKESPLIT:
        if ((s->nofake & HOST_FAKES) == HOST_FAKES) add_host_cuts(to, s, &h);
        else add_text(to, "hostfake", s->host);
        break;
    case DSY_TCPSEG: add_text(to, "raw", "tcpseg"); break;
    case DSY_DROP: add_text(to, "raw", "drop"); break;
    case DSY_SYNDATA: add_text(to, "syndata", ""); break;
    case DSY_SEND: add_text(to, "syncopy", ""); break;
    case DSY_PKTMOD: add_text(to, "ackhide", ""); break;
    case DSY_WSSIZE:
        add_text(to, s->warm ? "warm" : "window", "");
        break;
    case DSY_OOB: add_text(to, "urgent", ""); break;
    default: break;
    }
    if (cuts && overlaps(s, &h)) add_text(to, "overlap", s->seqovl);
    free(b);
}

static void add_number(struct parts *to, const char *kind, int v) {
    char n[16];
    snprintf(n, sizeof n, "%d", v);
    add_text(to, kind, n);
}

static void add_udp_stage(struct parts *to, const struct dsy_stage *s) {
    if (s->kind == DSY_FAKE) {
        uint8_t *b = malloc(DSY_BLOB_MAX);
        struct dsy_hello h = hello_of(s, b);
        add_fake(to, s, &h);
        free(b);
    }
    if (s->kind == DSY_UDPLEN) add_number(to, "pad", s->grow);
    if (s->kind == DSY_SEND && !s->frag) add_text(to, "raw", "send");
    if (s->frag) add_number(to, s->frag_disorder ? "fragback" : "frag", s->frag);
    if (s->repeats > 1) add_number(to, "times", s->repeats);
    if (s->kind == DSY_DROP) add_text(to, "raw", "drop");
}

static int fragments_all(const struct dsy_profile *p) {
    int cut = 0, dropped = 0;
    for (int i = 0; i < p->nstages; i++) {
        cut |= p->stage[i].kind == DSY_SEND && p->stage[i].frag;
        dropped |= p->stage[i].kind == DSY_DROP;
    }
    return cut && dropped;
}

int dsy_describe(const struct dsy_profile *p, struct dsy_part *out, size_t cap) {
    struct parts to = {out, cap, 0};
    int cut = p->proto == DSY_QUIC && fragments_all(p);
    for (int i = 0; i < p->nstages; i++)
        if (p->proto == DSY_TCP) add_stage(&to, &p->stage[i]);
        else if (!cut || p->stage[i].kind != DSY_DROP) add_udp_stage(&to, &p->stage[i]);
    return (int)to.n;
}

int dsy_qdescribe(const struct dsy_qprofile *q, struct dsy_part *out, size_t cap) {
    struct parts to = {out, cap, 0};
    char n[16];
    if (q->fake == QF_GEN) {
        snprintf(n, sizeof n, "%u,%u", q->repeats, q->out_range);
        add_text(&to, "noise", n);
        if (!q->fake_ttl) add_text(&to, "reaches", "");
    }
    if (q->fake == QF_SNI) {
        add_text(&to, "fake", DSYQ_DECOY);
        snprintf(n, sizeof n, "%u", q->repeats);
        if (q->repeats > 1) add_text(&to, "times", n);
    }
    if (q->resize) {
        snprintf(n, sizeof n, "%u", q->resize);
        add_text(&to, "pad", n);
    }
    if (q->split[0]) add_text(&to, "split", q->split);
    if (q->order) add_text(&to, q->order == 1 ? "reverse" : "hostlast", "");
    return (int)to.n;
}
