#include "firc/tunnodes.h"
#include "firc/utf8.h"

#include <arpa/inet.h>
#include <regex.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>

#include "../transport/fmask.h"
#include "vless.h"
#include "vlink.h"

#define LINK_BUF VLESS_LINK_MAX
#define KEY_SUFFIX_ROOM 8
#define NODES_PER_BODY ((size_t)FIRC_TUN_MAX_NODES * 4)
#define ROWS_MAX ((size_t)FIRC_TUN_MAX_NODES * 8)

_Static_assert(NODES_PER_BODY <= VLESS_SUB_NODES_MAX, "a body must fit the parser's table of long values");

pthread_mutex_t firc_tun_parse_mutex = PTHREAD_MUTEX_INITIALIZER;
static size_t g_parses;
static bool g_fail;

typedef struct {
    firc_tun_node_t row;
    char base[192];
    size_t seq;
    bool filtered, used;
} cand_t;

typedef struct {
    cand_t *v;
    size_t n, cap;
    const firc_tunnel_t *t;
    regex_t re, re_not;
    bool have_re, have_re_not;
    char *buf;
    size_t total, matched;
    size_t seen, sinks;
    char sink_name[FIRC_TUN_SAID_MAX + 1];
    bool *known;
    bool want_info;
    bool refused;
    firc_err_t err;
} build_t;

typedef struct {
    build_t *b;
    const firc_tun_src_t *src;
    size_t seq;
    size_t *useq;
    size_t n_useq, cap_useq;
} skip_ctx_t;

static void encode_name(char *dst, size_t cap, const char *name)
{
    static const char hx[] = "0123456789ABCDEF";
    size_t o = 0;
    for (const unsigned char *p = (const unsigned char *)name; *p != 0; p++) {
        bool esc = *p == '%' || *p == ':' || *p == '#' || *p < 0x20 || *p == 0x7f;
        size_t need = esc ? 3 : 1;
        if (o + need >= cap) {
            break;
        }
        if (esc) {
            dst[o++] = '%';
            dst[o++] = hx[*p >> 4];
            dst[o++] = hx[*p & 15];
        } else {
            dst[o++] = (char)*p;
        }
    }
    dst[o] = 0;
}

static cand_t *push(build_t *b)
{
    if (b->n >= ROWS_MAX) {
        b->refused = true;
        return NULL;
    }
    if (b->n == b->cap) {
        size_t cap = b->cap == 0 ? 64 : b->cap * 2;
        cand_t *g = realloc(b->v, cap * sizeof *g);
        if (g == NULL) {
            b->err = FIRC_ERR_NOMEM;
            return NULL;
        }
        b->v = g;
        b->cap = cap;
    }
    cand_t *c = &b->v[b->n++];
    memset(c, 0, sizeof *c);
    return c;
}

static const char *source_label(const firc_tun_src_t *src)
{
    return src->kind == FIRC_TUN_SRC_LINK ? "link" : src->sub.name;
}

static bool filtered_out(const build_t *b, const firc_tun_src_t *src, const char *name)
{
    if (src->kind != FIRC_TUN_SRC_SUB) {
        return false;
    }
    return (b->have_re && regexec(&b->re, name, 0, NULL, 0) != 0) ||
           (b->have_re_not && regexec(&b->re_not, name, 0, NULL, 0) == 0);
}

static void fm_types(const char *fm, char *out, size_t cap)
{
    static const char *const names[] = {"", "filter", "fragment", "header-custom", "tsudoku"};
    struct fm_cfg cfg = {0};
    char why[8];
    if (fm == NULL || fm_parse(fm, strlen(fm), &cfg, why, sizeof why) != 0) {
        return;
    }
    for (size_t i = 0; i < cfg.n; i++) {
        unsigned k = (unsigned)cfg.m[i].kind;
        const char *nm = k < sizeof names / sizeof *names ? names[k] : "";
        if (nm[0] == 0 || strstr(out, nm) != NULL) {
            continue;
        }
        size_t o = strlen(out);
        snprintf(out + o, cap - o, "%s%s", o > 0 ? ", " : "", nm);
    }
    fm_cfg_free(&cfg);
}

static const char *alpn_of(const struct vless_node *n)
{
    if (n->proto == VLESS_PROTO_HY2) {
        return "h3";
    }
    if (n->proto == VLESS_PROTO_TT) {
        return "h2";
    }
    if (strcmp(n->security, "tls") != 0 && strcmp(n->security, "reality") != 0) {
        return "";
    }
    if (strcmp(n->type, "grpc") == 0 || strcmp(n->type, "xhttp") == 0) {
        return "h2";
    }
    return strcmp(n->type, "ws") == 0 || strcmp(n->type, "httpupgrade") == 0 ? "http/1.1" : "";
}

static void shown(char *out, size_t cap, const char *v, char stop, const struct vless_node *n)
{
    const char *sec[3] = {n->uuid, n->auth != NULL ? n->auth : "", ""};
    if (n->proto == VLESS_PROTO_TT && n->auth != NULL && n->auth[n->tt_ulen] == ':') {
        sec[2] = n->auth + n->tt_ulen + 1;
    }
    size_t o = 0;
    while (*v != 0 && *v != stop && o + 1 < cap) {
        size_t hit = 0;
        for (size_t k = 0; k < 3; k++) {
            size_t l = strlen(sec[k]);
            if (l > hit && strncmp(v, sec[k], l) == 0) {
                hit = l;
            }
        }
        if (hit == 0) {
            out[o++] = *v++;
            continue;
        }
        if (o + sizeof "•••" > cap) {
            break;
        }
        memcpy(out + o, "•••", sizeof "•••" - 1);
        o += sizeof "•••" - 1;
        v += hit;
    }
    out[o] = 0;
    out[firc_utf8_clamp(out, (int)o)] = 0;
}

static firc_tun_info_t *info_of(const struct vless_node *n, bool insecure)
{
    firc_tun_info_t *f = calloc(1, sizeof *f);
    if (f == NULL) {
        return NULL;
    }
    shown(f->host, sizeof f->host, n->host, 0, n);
    f->port = n->port;
    f->proto = n->proto;
    f->insecure = strcmp(n->security, "tls") == 0 && (n->allow_insecure != 0 || insecure);
    shown(f->transport, sizeof f->transport, n->proto == VLESS_PROTO_TT ? "h2" : n->type, 0, n);
    shown(f->mode, sizeof f->mode, n->mode, 0, n);
    shown(f->path, sizeof f->path, n->path, '?', n);
    shown(f->host_header, sizeof f->host_header, n->http_host, 0, n);
    shown(f->service, sizeof f->service, n->service, 0, n);
    shown(f->security, sizeof f->security, n->security, 0, n);
    shown(f->sni, sizeof f->sni, n->sni, 0, n);
    snprintf(f->alpn, sizeof f->alpn, "%s", alpn_of(n));
    shown(f->fp, sizeof f->fp, n->fp, 0, n);
    shown(f->flow, sizeof f->flow, n->flow, 0, n);
    shown(f->obfs, sizeof f->obfs, n->obfs, 0, n);
    fm_types(n->fm, f->obfs, sizeof f->obfs);
    shown(f->ports, sizeof f->ports, n->ports, 0, n);
    return f;
}

static cand_t *add_cand(build_t *b, const firc_tun_src_t *src, const char *name, size_t seq,
                        const struct vless_node *n)
{
    cand_t *c = push(b);
    if (c == NULL) {
        return NULL;
    }
    if (b->want_info && n != NULL && strchr(n->host, '@') == NULL &&
        (c->row.info = info_of(n, b->t->insecure)) == NULL) {
        b->err = FIRC_ERR_NOMEM;
    }
    char cut[128];
    snprintf(cut, sizeof cut, "%s", name);
    vless_name_cut(cut);
    snprintf(c->row.name, sizeof c->row.name, "%.100s", cut);
    snprintf(c->row.source, sizeof c->row.source, "%s", source_label(src));
    char enc[192];
    encode_name(enc, sizeof enc - 9 - KEY_SUFFIX_ROOM, c->row.name);
    snprintf(c->base, sizeof c->base, "%.8s:%.182s", src->id, enc);
    c->seq = seq;
    c->filtered = filtered_out(b, src, c->row.name);
    return c;
}

static void add_skipped(build_t *b, const firc_tun_src_t *src, const char *name, const char *reason, size_t seq,
                        const struct vless_node *n)
{
    cand_t *c = add_cand(b, src, name, seq, n);
    if (c != NULL) {
        snprintf(c->row.skip_reason, sizeof c->row.skip_reason, "%s", reason);
    }
}

static bool is_sink(const struct vless_node *n)
{
    if (n->port <= 1) {
        return true;
    }
    char host[sizeof n->host];
    snprintf(host, sizeof host, "%s", n->host[0] == '[' ? n->host + 1 : n->host);
    char *end = strchr(host, ']');
    if (end != NULL) {
        *end = '\0';
    }
    unsigned char a[16];
    memset(a, 0, sizeof a);
    if (inet_pton(AF_INET, host, a) != 1) {
        memset(a, 0, sizeof a);
        if (inet_pton(AF_INET6, host, a) != 1) {
            return false;
        }
    }
    for (size_t i = 0; i < sizeof a; i++) {
        if (a[i] != 0) {
            return false;
        }
    }
    return true;
}

static void note_node(build_t *b, const struct vless_node *n)
{
    b->seen++;
    const struct vless_node *dl = vless_dl(n);
    if (!(is_sink(n) || (dl != NULL && dl->port > 0 && is_sink(dl))) || b->sinks++ > 0) {
        return;
    }
    char said[sizeof n->name];
    size_t o = 0;
    for (const unsigned char *p = (const unsigned char *)n->name; *p != 0 && o + 1 < sizeof said; p++) {
        if (p[0] == 0xc2 && p[1] >= 0x80 && p[1] <= 0x9f) {
            p++;
            continue;
        }
        if (*p < 0x20 || *p == 0x7f) {
            continue;
        }
        said[o++] = (char)*p;
    }
    said[o] = '\0';
    vless_name_cut(said);
    snprintf(b->sink_name, sizeof b->sink_name, "%.120s", said);
}

static void add_node(build_t *b, const firc_tun_src_t *src, struct vless_node *n, size_t seq)
{
    vless_name_cut(n->name);
    note_node(b, n);
    size_t len = vless_node_link(n, b->buf, LINK_BUF);
    if (len == 0) {
        add_skipped(b, src, n->name, "cannot be written as a link", seq, n);
        return;
    }
    b->total++;
    if (filtered_out(b, src, n->name)) {
        (void)add_cand(b, src, n->name, seq, NULL);
        return;
    }
    b->matched++;
    cand_t *c = add_cand(b, src, n->name, seq, n);
    if (c == NULL) {
        return;
    }
    c->row.link = malloc(len + 1);
    if (c->row.link == NULL) {
        b->err = FIRC_ERR_NOMEM;
        return;
    }
    memcpy(c->row.link, b->buf, len + 1);
    c->row.link_len = len;
}

static void on_node(void *ud, const struct vless_node *n, const char *reason)
{
    skip_ctx_t *s = ud;
    size_t seq = s->seq++;
    if (reason != NULL) {
        note_node(s->b, n);
        add_skipped(s->b, s->src, n->name, reason, seq, n);
    } else if (s->n_useq < s->cap_useq) {
        s->useq[s->n_useq++] = seq;
    }
}

static void parse_link(build_t *b, const firc_tun_src_t *src)
{
    struct vless_node n;
    memset(&n, 0, sizeof n);
    int r = vless_parse_url(src->link, &n);
    if (r == 0) {
        add_node(b, src, &n, 0);
    } else {
        add_skipped(b, src, r > 0 ? n.name : "", r > 0 ? n.skip_reason : "cannot parse the link", 0, r > 0 ? &n : NULL);
    }
}

static const firc_tun_body_t *find_body(const firc_tun_body_t *bodies, size_t n, const char *url, uint32_t mark,
                                        uint64_t hsig)
{
    for (size_t i = 0; i < n; i++) {
        if (bodies[i].mark == mark && bodies[i].hsig == hsig && bodies[i].url != NULL &&
            strcmp(bodies[i].url, url) == 0) {
            return &bodies[i];
        }
    }
    return NULL;
}

static void parse_body(build_t *b, const firc_tun_src_t *src, const firc_tun_body_t *body)
{
    char *raw = malloc(body->len + 1);
    char *dec = malloc(body->len + 16);
    if (raw == NULL || dec == NULL) {
        free(raw);
        free(dec);
        b->err = FIRC_ERR_NOMEM;
        return;
    }
    memcpy(raw, body->body, body->len);
    raw[body->len] = 0;
    dec[0] = 0;
    const char *text = vless_sub_text(raw, body->len, dec, body->len + 16);
    size_t hint = 1 + vless_sub_count(text);
    if (hint > NODES_PER_BODY) {
        hint = NODES_PER_BODY;
    }
    struct vless_node *nodes = calloc(hint, sizeof *nodes);
    size_t *useq = calloc(hint, sizeof *useq);
    if (nodes == NULL || useq == NULL) {
        free(nodes);
        free(useq);
        free(raw);
        free(dec);
        b->err = FIRC_ERR_NOMEM;
        return;
    }
    size_t first = b->n;
    skip_ctx_t sk = {b, src, 0, useq, 0, hint};
    vless_set_node_hook(on_node, &sk);
    size_t cnt = vless_parse_sub(text, nodes, hint, NULL);
    vless_set_node_hook(NULL, NULL);
    size_t n_skipped = b->n - first;
    cand_t *skipped = NULL;
    if (n_skipped > 0) {
        skipped = malloc(n_skipped * sizeof *skipped);
        if (skipped == NULL) {
            b->err = FIRC_ERR_NOMEM;
        } else {
            memcpy(skipped, &b->v[first], n_skipped * sizeof *skipped);
        }
        b->n = first;
    }
    for (size_t i = 0; i < cnt && i < hint && b->err == FIRC_OK; i++) {
        add_node(b, src, &nodes[i], i < sk.n_useq ? useq[i] : sk.seq + i);
    }
    for (size_t i = 0; skipped != NULL && i < n_skipped && b->err == FIRC_OK; i++) {
        cand_t *c = push(b);
        if (c != NULL) {
            *c = skipped[i];
        }
    }
    free(skipped);
    free(useq);
    free(nodes);
    free(raw);
    free(dec);
}

static int by_base(const void *x, const void *y)
{
    const cand_t *a = *(cand_t *const *)x;
    const cand_t *b = *(cand_t *const *)y;
    int r = strcmp(a->base, b->base);
    if (r != 0) {
        return r;
    }
    return a->seq < b->seq ? -1 : a->seq > b->seq ? 1 : 0;
}

static int by_key(const void *x, const void *y)
{
    return strcmp((*(cand_t *const *)x)->row.key, (*(cand_t *const *)y)->row.key);
}

static cand_t **sorted_index(build_t *b, size_t from, size_t to, int (*cmp)(const void *, const void *))
{
    cand_t **ix = malloc((to - from + 1) * sizeof *ix);
    if (ix == NULL) {
        b->err = FIRC_ERR_NOMEM;
        return NULL;
    }
    for (size_t i = from; i < to; i++) {
        ix[i - from] = &b->v[i];
    }
    qsort(ix, to - from, sizeof *ix, cmp);
    return ix;
}

static void number_source(build_t *b, size_t from, size_t to)
{
    cand_t **ix = sorted_index(b, from, to, by_base);
    if (ix == NULL) {
        return;
    }
    size_t k = 0;
    for (size_t i = 0; i < to - from; i++) {
        cand_t *c = ix[i];
        k = (i > 0 && strcmp(ix[i - 1]->base, c->base) == 0) ? k + 1 : 1;
        if (k == 1) {
            snprintf(c->row.key, sizeof c->row.key, "%s", c->base);
        } else {
            char suffix[24];
            snprintf(suffix, sizeof suffix, "#%zu", k);
            snprintf(c->row.key, sizeof c->row.key, "%.183s%.8s", c->base, suffix);
        }
    }
    free(ix);
}

static void collect(build_t *b, uint32_t mark, const firc_tun_body_t *bodies, size_t n_bodies)
{
    const firc_tunnel_t *t = b->t;
    for (int pass = 0; pass < 2; pass++) {
        firc_tun_src_kind_t kind = pass == 0 ? FIRC_TUN_SRC_LINK : FIRC_TUN_SRC_SUB;
        for (size_t i = 0; i < t->n_src && b->err == FIRC_OK; i++) {
            const firc_tun_src_t *src = &t->src[i];
            if (src->kind != kind) {
                continue;
            }
            size_t from = b->n;
            b->refused = false;
            sl_intern_reset();
            bool have = true;
            if (kind == FIRC_TUN_SRC_LINK) {
                parse_link(b, src);
            } else {
                const firc_tun_body_t *body = find_body(bodies, n_bodies, src->sub.url, mark, firc_tun_sub_sig(&src->sub));
                have = body != NULL;
                if (have) {
                    parse_body(b, src, body);
                }
            }
            if (b->known != NULL) {
                b->known[i] = have && !b->refused;
            }
            if (b->err == FIRC_OK && b->n > from) {
                number_source(b, from, b->n);
            }
        }
    }
}

static int cmp_str(const void *x, const void *y)
{
    return strcmp(*(char *const *)x, *(char *const *)y);
}

static bool in_list(char *const *sorted, size_t n, const char *key)
{
    return n > 0 && bsearch(&key, sorted, n, sizeof *sorted, cmp_str) != NULL;
}

static cand_t *find_key(const build_t *b, cand_t *const *ix, const char *key)
{
    size_t lo = 0, hi = b->n;
    while (lo < hi) {
        size_t mid = lo + (hi - lo) / 2;
        int r = strcmp(ix[mid]->row.key, key);
        if (r == 0) {
            return ix[mid];
        }
        if (r < 0) {
            lo = mid + 1;
        } else {
            hi = mid;
        }
    }
    return NULL;
}

typedef struct {
    firc_tun_nodes_t *out;
    char **excl;
    size_t n_excl;
    size_t sent;
} emit_t;

static void emit(emit_t *e, firc_tun_node_t *row, bool is_new)
{
    row->is_new = is_new;
    if (in_list(e->excl, e->n_excl, row->key)) {
        row->excluded = true;
    }
    if (row->link != NULL && !row->excluded && e->sent >= FIRC_TUN_MAX_NODES) {
        row->over_cap = true;
    }
    if (row->link != NULL && (row->excluded || row->over_cap)) {
        free(row->link);
        row->link = NULL;
        row->link_len = 0;
    }
    if (row->link != NULL) {
        e->sent++;
    }
    e->out->v[e->out->n++] = *row;
    row->link = NULL;
    row->link_len = 0;
    row->info = NULL;
}

static bool order_seen(const firc_tunnel_t *t, size_t i)
{
    for (size_t j = 0; j < i; j++) {
        if (strcmp(t->order[j], t->order[i]) == 0) {
            return true;
        }
    }
    return false;
}

static void assemble(build_t *b, firc_tun_nodes_t *out)
{
    const firc_tunnel_t *t = b->t;
    out->v = calloc(b->n + 1, sizeof *out->v);
    cand_t **ix = sorted_index(b, 0, b->n, by_key);
    char **excl = t->n_exclude > 0 ? malloc(t->n_exclude * sizeof *excl) : NULL;
    if (out->v == NULL || ix == NULL || (t->n_exclude > 0 && excl == NULL)) {
        b->err = FIRC_ERR_NOMEM;
        free(ix);
        free(excl);
        return;
    }
    if (excl != NULL) {
        memcpy(excl, t->exclude, t->n_exclude * sizeof *excl);
        qsort(excl, t->n_exclude, sizeof *excl, cmp_str);
    }
    emit_t e = {out, excl, t->n_exclude, 0};
    for (size_t i = 0; i < t->n_order; i++) {
        if (order_seen(t, i)) {
            continue;
        }
        cand_t *c = find_key(b, ix, t->order[i]);
        if (c != NULL && !c->used) {
            c->used = true;
            if (!c->filtered) {
                emit(&e, &c->row, false);
            }
        }
    }
    for (size_t i = 0; i < b->n; i++) {
        cand_t *c = &b->v[i];
        if (!c->used && !c->filtered) {
            c->used = true;
            emit(&e, &c->row, true);
        }
    }
    free(ix);
    free(excl);
}

static void build_free(build_t *b)
{
    for (size_t i = 0; i < b->n; i++) {
        free(b->v[i].row.link);
        free(b->v[i].row.info);
    }
    free(b->v);
    free(b->buf);
    if (b->have_re) {
        regfree(&b->re);
    }
    if (b->have_re_not) {
        regfree(&b->re_not);
    }
}

static firc_err_t build(const firc_tunnel_t *t, uint32_t mark, const firc_tun_body_t *bodies, size_t n_bodies,
                        bool info, firc_tun_nodes_t *out)
{
    memset(out, 0, sizeof *out);
    build_t b = {.t = t, .want_info = info, .err = FIRC_OK};
    if (t->filter != NULL && t->filter[0] != 0) {
        if (regcomp(&b.re, t->filter, REG_EXTENDED | REG_ICASE | REG_NOSUB) != 0) {
            return FIRC_ERR_INVAL;
        }
        b.have_re = true;
    }
    if (t->filter_not != NULL && t->filter_not[0] != 0) {
        if (regcomp(&b.re_not, t->filter_not, REG_EXTENDED | REG_ICASE | REG_NOSUB) != 0) {
            build_free(&b);
            return FIRC_ERR_INVAL;
        }
        b.have_re_not = true;
    }
    b.buf = malloc(LINK_BUF);
    if (b.buf == NULL) {
        build_free(&b);
        return FIRC_ERR_NOMEM;
    }
    pthread_mutex_lock(&firc_tun_parse_mutex);
    sl_intern_reset();
    vless_set_insecure(t->insecure ? 1 : 0);
    collect(&b, mark, bodies, n_bodies);
    g_parses++;
    vless_set_insecure(0);
    sl_intern_reset();
    pthread_mutex_unlock(&firc_tun_parse_mutex);
    if (b.err == FIRC_OK) {
        assemble(&b, out);
    }
    out->total = b.total;
    out->matched = b.matched;
    out->seen = b.seen;
    out->sinks = b.sinks;
    memcpy(out->sink_name, b.sink_name, sizeof out->sink_name);
    firc_err_t err = b.err;
    build_free(&b);
    if (err != FIRC_OK) {
        firc_tun_nodes_free(out);
    }
    return err;
}

firc_err_t firc_tun_nodes_build(const firc_tunnel_t *t, uint32_t mark, const firc_tun_body_t *bodies,
                                size_t n_bodies, firc_tun_nodes_t *out)
{
    return build(t, mark, bodies, n_bodies, false, out);
}

firc_err_t firc_tun_nodes_build_info(const firc_tunnel_t *t, uint32_t mark, const firc_tun_body_t *bodies,
                                     size_t n_bodies, firc_tun_nodes_t *out)
{
    return build(t, mark, bodies, n_bodies, true, out);
}

firc_err_t firc_tun_nodes_links_of(const firc_tunnel_t *t, uint32_t mark, const firc_tun_body_t *bodies,
                                   size_t n_bodies, const char *const *keys, size_t n_keys, char **links)
{
    for (size_t i = 0; i < n_keys; i++) {
        links[i] = NULL;
    }
    if (g_fail) {
        return FIRC_ERR_NOMEM;
    }
    build_t b = {.t = t, .err = FIRC_OK};
    b.buf = malloc(LINK_BUF);
    if (b.buf == NULL) {
        return FIRC_ERR_NOMEM;
    }
    pthread_mutex_lock(&firc_tun_parse_mutex);
    sl_intern_reset();
    vless_set_insecure(t->insecure ? 1 : 0);
    collect(&b, mark, bodies, n_bodies);
    g_parses++;
    vless_set_insecure(0);
    sl_intern_reset();
    pthread_mutex_unlock(&firc_tun_parse_mutex);
    for (size_t k = 0; b.err == FIRC_OK && k < n_keys; k++) {
        for (size_t i = 0; links[k] == NULL && i < b.n; i++) {
            if (b.v[i].row.link != NULL && strcmp(b.v[i].row.key, keys[k]) == 0) {
                links[k] = strdup(b.v[i].row.link);
                b.err = links[k] == NULL ? FIRC_ERR_NOMEM : FIRC_OK;
            }
        }
    }
    firc_err_t err = b.err;
    build_free(&b);
    for (size_t k = 0; err != FIRC_OK && k < n_keys; k++) {
        free(links[k]);
        links[k] = NULL;
    }
    return err;
}

static bool key_given(const build_t *b, cand_t *const *ix, const char *key)
{
    const firc_tunnel_t *t = b->t;
    const char *colon = strchr(key, ':');
    for (size_t i = 0; colon != NULL && i < t->n_src; i++) {
        if (strlen(t->src[i].id) == (size_t)(colon - key) && strncmp(t->src[i].id, key, (size_t)(colon - key)) == 0) {
            return !b->known[i] || find_key(b, ix, key) != NULL;
        }
    }
    return true;
}

static size_t drop_ungiven(const build_t *b, cand_t *const *ix, char **keys, size_t *n)
{
    size_t kept = 0;
    for (size_t i = 0; i < *n; i++) {
        if (key_given(b, ix, keys[i])) {
            keys[kept++] = keys[i];
        } else {
            free(keys[i]);
        }
    }
    size_t gone = *n - kept;
    *n = kept;
    return gone;
}

firc_err_t firc_tun_nodes_prune(firc_tunnel_t *t, uint32_t mark, const firc_tun_body_t *bodies, size_t n_bodies,
                                size_t *dropped)
{
    *dropped = 0;
    build_t b = {.t = t, .err = FIRC_OK};
    b.buf = malloc(LINK_BUF);
    b.known = calloc(t->n_src + 1, sizeof *b.known);
    if (b.buf == NULL || b.known == NULL) {
        free(b.known);
        build_free(&b);
        return FIRC_ERR_NOMEM;
    }
    pthread_mutex_lock(&firc_tun_parse_mutex);
    sl_intern_reset();
    vless_set_insecure(t->insecure ? 1 : 0);
    collect(&b, mark, bodies, n_bodies);
    g_parses++;
    vless_set_insecure(0);
    sl_intern_reset();
    pthread_mutex_unlock(&firc_tun_parse_mutex);
    cand_t **ix = b.err == FIRC_OK ? sorted_index(&b, 0, b.n, by_key) : NULL;
    if (ix != NULL) {
        *dropped = drop_ungiven(&b, ix, t->order, &t->n_order) + drop_ungiven(&b, ix, t->exclude, &t->n_exclude);
    }
    free(ix);
    free(b.known);
    firc_err_t err = b.err;
    build_free(&b);
    return err;
}

size_t firc_tun_nodes_parses_for_test(void)
{
    pthread_mutex_lock(&firc_tun_parse_mutex);
    size_t n = g_parses;
    pthread_mutex_unlock(&firc_tun_parse_mutex);
    return n;
}

void firc_tun_nodes_set_fail_for_test(bool fail)
{
    g_fail = fail;
}

void firc_tun_nodes_free(firc_tun_nodes_t *n)
{
    if (n == NULL) {
        return;
    }
    for (size_t i = 0; i < n->n; i++) {
        free(n->v[i].link);
        free(n->v[i].info);
    }
    free(n->v);
    memset(n, 0, sizeof *n);
}
