#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>

#include "h2wire.h"
#include "tscratch.h"
#include "ua.h"

static __thread int g_last_status;

enum lk { LK_F, LK_X, LK_S };
struct lf { const char *name, *value; enum lk kind; size_t ua; };

#define LF_UA(name, kind, field) { name, NULL, kind, offsetof(struct ua_set, field) }

#define LF_FETCH \
    { "accept", "*/*", LK_S, 0 }, \
    { "sec-fetch-site", "same-origin", LK_F, 0 }, \
    { "sec-fetch-mode", "cors", LK_F, 0 }, \
    { "sec-fetch-dest", "empty", LK_F, 0 }, \
    { "accept-language", "en-US,en;q=0.9", LK_F, 0 }, \
    { "cache-control", "no-cache", LK_S, 0 }, \
    { "pragma", "no-cache", LK_S, 0 }

static const struct lf lk_chrome[] = {
    LF_UA("sec-ch-ua", LK_X, ch_chrome),
    { "sec-ch-ua-mobile", "?0", LK_X, 0 },
    { "sec-ch-ua-platform", "\"Windows\"", LK_X, 0 },
    { "dnt", "1", LK_X, 0 },
    LF_UA("user-agent", LK_F, chrome),
    { "priority", "u=1, i", LK_S, 0 },
    LF_FETCH,
};
static const struct lf lk_edge[] = {
    LF_UA("sec-ch-ua", LK_X, ch_edge),
    { "sec-ch-ua-mobile", "?0", LK_X, 0 },
    { "sec-ch-ua-platform", "\"Windows\"", LK_X, 0 },
    { "dnt", "1", LK_X, 0 },
    LF_UA("user-agent", LK_F, edge),
    { "priority", "u=1, i", LK_S, 0 },
    LF_FETCH,
};
static const struct lf lk_firefox[] = {
    LF_UA("user-agent", LK_F, firefox),
    LF_FETCH,
};
static const struct lf lk_safari[] = {
    LF_UA("user-agent", LK_F, safari),
    { "priority", "u=3, i", LK_S, 0 },
    LF_FETCH,
};
static const struct lf lk_curl[] = {
    LF_UA("user-agent", LK_F, curl),
};

struct look { const struct lf *l; size_t n, head; };

#define NELEM(a) (sizeof(a) / sizeof((a)[0]))
#define LOOK(t) { t, NELEM(t), NELEM(t) - 4 }

static const struct look looks[H2L_NONE + 1] = {
    [H2L_CHROME] = LOOK(lk_chrome),
    [H2L_EDGE] = LOOK(lk_edge),
    [H2L_FIREFOX] = LOOK(lk_firefox),
    [H2L_SAFARI] = LOOK(lk_safari),
    [H2L_CURL] = { lk_curl, NELEM(lk_curl), NELEM(lk_curl) },
};

static int hf_set(const struct h2_req *r, const char *name) {
    for (size_t i = 0; i < r->fields_n; i++)
        if (strcasecmp(r->fields[i].name, name) == 0) return r->fields[i].value[0] != '\0';
    return 0;
}

static const struct look *look_of(const struct h2_req *r) {
    return &looks[r->look];
}

static int look_takes(const struct look *k, const struct h2_req *r, const char *name) {
    for (size_t i = 0; i < k->n; i++)
        if (strcasecmp(k->l[i].name, name) == 0)
            return k->l[i].kind == LK_F || (k->l[i].kind == LK_S && !hf_set(r, name));
    return 0;
}

static const char *const go_drop[] = {
    "host", "content-length", "connection", "proxy-connection", "transfer-encoding", "upgrade", "keep-alive",
};

struct gl {
    struct h2w_list *o;
    struct h2wire_scratch *s;
    const struct ua_set *ua;
    const struct h2w_order *order;
    size_t rn, bn;
    int over;
};

static struct h2wire_scratch *scratch(void) {
    return ts_get(TS_H2WIRE, sizeof(struct h2wire_scratch));
}

static void gl_rest(struct gl *g, const char *name, const char *value) {
    if (g->rn >= H2W_FIELDS_MAX) { g->over = 1; return; }
    g->s->rest[g->rn++] = (struct h2_field){ name, value };
}

static const char *gl_copy(struct gl *g, const char *s, size_t n, int lower) {
    if (g->bn + n + 1 > sizeof g->o->buf) { g->over = 1; return s; }
    char *c = g->o->buf + g->bn;
    for (size_t i = 0; i < n; i++) c[i] = (char)(lower && s[i] >= 'A' && s[i] <= 'Z' ? s[i] + ('a' - 'A') : s[i]);
    c[n] = '\0';
    g->bn += n + 1;
    return c;
}

static const char *gl_lower(struct gl *g, const char *name) {
    for (const char *c = name; *c; c++)
        if (*c >= 'A' && *c <= 'Z') return gl_copy(g, name, strlen(name), 1);
    return name;
}

static void gl_look(struct gl *g, const struct look *k, size_t from, size_t to, const struct h2_req *r) {
    for (size_t i = from; i < to; i++) {
        const struct lf *l = &k->l[i];
        if (l->kind != LK_S || !hf_set(r, l->name)) gl_rest(g, l->name, l->value ? l->value : (const char *)g->ua + l->ua);
    }
}

static void gl_cookie(struct gl *g, const char *v) {
    for (const char *p; (p = strchr(v, ';')); ) {
        gl_rest(g, "cookie", gl_copy(g, v, (size_t)(p - v), 0));
        for (v = p + 1; *v == ' '; v++) {}
    }
    if (*v) gl_rest(g, "cookie", v);
}

static int gl_user(struct gl *g, const struct h2_req *r) {
    int ua = 0;
    for (size_t i = 0; i < r->fields_n; i++) {
        const char *nm = r->fields[i].name, *v = r->fields[i].value;
        int drop = look_takes(look_of(r), r, nm);
        for (size_t k = 0; k < NELEM(go_drop); k++) drop |= strcasecmp(nm, go_drop[k]) == 0;
        drop |= g->order->te && strcasecmp(nm, "te") == 0;
        if (strcasecmp(nm, "user-agent") == 0) {
            if (r->look == H2L_GOLANG) continue;
            drop |= ua || !v[0];
            ua = 1;
        }
        if (drop) continue;
        if (strcasecmp(nm, "cookie") == 0) gl_cookie(g, v);
        else gl_rest(g, gl_lower(g, nm), v);
    }
    return ua;
}

static void gl_out(struct gl *g, const char *name, const char *value) {
    if (g->o->n >= H2W_FIELDS_MAX) { g->over = 1; return; }
    g->o->f[g->o->n++] = (struct h2_field){ name, value };
}

static int gl_has(const struct gl *g, const char *name) {
    for (size_t i = 0; i < g->rn; i++)
        if (strcmp(g->s->rest[i].name, name) == 0) return 1;
    return 0;
}

static int go_cl(const struct h2_req *r) {
    if (r->body_len > 0) return 1;
    if (r->body_len < 0) return 0;
    return !strcmp(r->method, "POST") || !strcmp(r->method, "PUT") || !strcmp(r->method, "PATCH");
}

static const char *const chromium_order[] = {
    "content-length", "pragma", "cache-control", "", "sec-ch-ua-platform", "user-agent", "sec-ch-ua", "dnt", "content-type",
    "sec-ch-ua-mobile", "accept", "origin", "sec-fetch-site", "sec-fetch-mode", "sec-fetch-dest", "referer",
    "accept-encoding", "accept-language", "cookie", "priority",
};
static const char *const firefox_order[] = {
    "user-agent", "accept", "accept-language", "accept-encoding", "referer", "", "content-type", "authorization",
    "content-length", "origin", "cookie", "upgrade-insecure-requests", "sec-fetch-dest", "sec-fetch-mode",
    "sec-fetch-site", "sec-fetch-user", "priority", "pragma", "cache-control", "te",
};

const struct h2w_order H2W_CHROMIUM = { "masp", chromium_order, NELEM(chromium_order), NULL };
const struct h2w_order H2W_FIREFOX = { "mpas", firefox_order, NELEM(firefox_order), "trailers" };

static uint8_t rank_of(const struct h2w_order *o, const char *name) {
    uint8_t other = 0;
    for (uint8_t i = 0; i < o->name_n; i++) {
        if (!o->name[i][0]) other = i;
        else if (!strcmp(name, o->name[i])) return i;
    }
    return other;
}

static int canon(const char *s, size_t i) {
    int c = (unsigned char)s[i];
    return c >= 'a' && c <= 'z' && (!i || s[i - 1] == '-') ? c - ('a' - 'A') : c;
}

static int canon_cmp(const char *a, const char *b) {
    size_t i = 0;
    while (a[i] && a[i] == b[i]) i++;
    return canon(a, i) - canon(b, i);
}

static void gl_sort(struct gl *g) {
    struct h2wire_scratch *s = g->s;
    for (size_t i = 0; i < g->rn; i++) {
        struct h2_field f = s->rest[i];
        uint8_t r = rank_of(g->order, f.name);
        size_t j = i;
        for (; j && (s->rank[j - 1] > r || (s->rank[j - 1] == r && canon_cmp(s->rest[j - 1].name, f.name) > 0)); j--) {
            s->rest[j] = s->rest[j - 1];
            s->rank[j] = s->rank[j - 1];
        }
        s->rest[j] = f;
        s->rank[j] = r;
    }
}

static void gl_pseudo(struct gl *g, const struct h2_req *r) {
    for (const char *p = g->order->pseudo; *p; p++) {
        if (*p == 'm') gl_out(g, ":method", r->method);
        else if (*p == 'a') gl_out(g, ":authority", r->authority);
        else if (*p == 's') gl_out(g, ":scheme", r->plain ? "http" : "https");
        else gl_out(g, ":path", r->path);
    }
}

int h2w_fields(const struct h2_req *r, uint32_t day, const struct h2w_order *o, struct h2w_list *out) {
    struct h2wire_scratch *s = scratch();
    if (!s) return H2_EIO;
    struct gl g = { out, s, ua_get(day), o, 0, 0, 0 };
    out->n = 0;
    gl_pseudo(&g, r);
    if (go_cl(r)) {
        char n[24];
        int k = snprintf(n, sizeof n, "%lld", (long long)r->body_len);
        gl_rest(&g, "content-length", gl_copy(&g, n, (size_t)k, 0));
    }
    if (o->te) gl_rest(&g, "te", o->te);
    const struct look *k = look_of(r);
    gl_look(&g, k, 0, k->head, r);
    int ua = gl_user(&g, r) || look_takes(k, r, "user-agent");
    gl_look(&g, k, k->head, k->n, r);
    if (r->content_type) gl_rest(&g, "content-type", r->content_type);
    if (!r->no_encoding && !gl_has(&g, "accept-encoding") && !gl_has(&g, "range") && strcmp(r->method, "HEAD"))
        gl_rest(&g, "accept-encoding", "gzip");
    if (g.over) return H2_ETOOBIG;
    gl_sort(&g);
    for (size_t i = 0; i < g.rn; i++) gl_out(&g, s->rest[i].name, s->rest[i].value);
    if (!ua) gl_out(&g, "user-agent", "Go-http-client/2.0");
    return g.over ? H2_ETOOBIG : 0;
}

static int digit(char c) { return c >= '0' && c <= '9'; }
static int lower(char c) { return c >= 'a' && c <= 'z'; }
static int alpha(char c) { return lower(c) || (c >= 'A' && c <= 'Z'); }
static int among(char c, const char *set) { return c && strchr(set, c); }

static size_t sf_key(const char *s) {
    size_t i = 0;
    if (lower(*s) || *s == '*')
        while (lower(s[i]) || digit(s[i]) || among(s[i], "_-.*")) i++;
    return i;
}

static size_t sf_num(const char *s) {
    size_t a = *s == '-', i = a, dot = 0;
    for (; digit(s[i]) || (s[i] == '.' && !dot && i > a); i++)
        if (s[i] == '.') dot = i;
    if (i == a || i - a > (dot ? 16u : 15u)) return 0;
    return dot && (i == dot + 1 || i > dot + 4) ? 0 : i;
}

static size_t sf_item(const char *s) {
    size_t i = 0;
    if (*s == '-' || digit(*s)) return sf_num(s);
    if (*s == '?') return s[1] == '0' || s[1] == '1' ? 2 : 0;
    if (alpha(*s) || *s == '*') {
        while (alpha(s[i]) || digit(s[i]) || among(s[i], "!#$%&'*+-.^_`|~:/")) i++;
        return i;
    }
    if (*s != '"') return 0;
    for (i = 1; s[i] && s[i] != '"'; i++)
        if (s[i] < ' ' || s[i] > '~' || (s[i] == '\\' && !among(s[++i], "\"\\"))) return 0;
    return s[i] ? i + 1 : 0;
}

static size_t sf_member(const char *s, int *val) {
    size_t i = sf_key(s), n;
    *val = 0;
    if (!i) return 0;
    if (s[i] == '=') {
        *val = (int)++i;
        if (!(n = sf_item(s + i))) return 0;
        i += n;
    }
    while (s[i] == ';') {
        i++;
        i += strspn(s + i, " \t");
        if (!(n = sf_key(s + i))) return 0;
        i += n;
        if (s[i] != '=') continue;
        if (!(n = sf_item(s + ++i))) return 0;
        i += n;
    }
    return i;
}

uint8_t h2w_weight(const char *priority, const uint8_t weight[8]) {
    int u = 1, val;
    for (size_t n; (n = sf_member(priority, &val)); ) {
        if (val == 2 && *priority == 'u') {
            size_t k = sf_num(priority + 2);
            long v = k && !memchr(priority + 2, '.', k) ? strtol(priority + 2, NULL, 10) : -1;
            if (v >= 0 && v <= 7) u = (int)v;
        }
        priority += n;
        priority += strspn(priority, " \t");
        if (*priority == ',') priority++;
        priority += strspn(priority, " \t");
    }
    return weight[u];
}

size_t h2w_list_size(const struct h2_req *r, uint32_t day, const struct h2w_order *o) {
    struct h2wire_scratch *x = scratch();
    size_t s = 0;
    if (!x || h2w_fields(r, day, o, &x->l)) return SIZE_MAX;
    for (size_t i = 0; i < x->l.n; i++) s += strlen(x->l.f[i].name) + strlen(x->l.f[i].value) + 32;
    return s;
}

/* The response status from the first bytes of HEADERS, without the dynamic table. In practice
 * the server sends ":status 200" as index 8, the single byte 0x88. Anything unknown gives -1,
 * NOT an error: a guessed status is worse than none, and the read shows whether data came. */
int h2w_status(const unsigned char *p, size_t n) {
    size_t i = 0;
    /* A dynamic table size update (001xxxxx) comes first, if at all. Its value is an integer
     * with a 5-bit prefix: with 0x1F in the low bits it continues in the next bytes, high bit
     * set. */
    while (i < n && (p[i] & 0xE0) == 0x20) {
        int cont = (p[i] & 0x1F) == 0x1F;
        i++;
        if (!cont) continue;
        while (i < n && (p[i] & 0x80)) i++;
        if (i < n) i++;
    }
    if (i >= n) return 0;
    switch (p[i]) {
        case 0x88: return 200;
        case 0x89: return 204;
        case 0x8A: return 206;
        case 0x8B: return 304;
        case 0x8C: return 400;
        case 0x8D: return 404;
        case 0x8E: return 500;
        default: {
            /* A literal with a :status name (indices 8 to 14): the value as three digits. */
            unsigned idx = (p[i] & 0xC0) == 0x40 ? p[i] & 0x3Fu : (p[i] & 0xE0) == 0 ? p[i] & 0x0Fu : 0;
            if (idx >= 8 && idx <= 14 && i + 2 < n) {
                size_t len = p[i + 1] & 0x7F;
                if (!(p[i + 1] & 0x80) && len == 3 && i + 4 < n) {
                    const unsigned char *v = p + i + 2;
                    if (v[0] < '0' || v[0] > '9' || v[1] < '0' || v[1] > '9' || v[2] < '0' || v[2] > '9')
                        return -1;
                    return (v[0] - '0') * 100 + (v[1] - '0') * 10 + (v[2] - '0');
                }
                /* The same value in Huffman code: three digits take 15 to 18 bits. */
                if ((p[i + 1] & 0x80) && len >= 2 && len <= 3 && i + 1 + len < n) {
                    int v = status_huff(p + i + 2, len);
                    if (v >= 100) return v;
                }
            }
            return -1;
        }
    }
}

size_t h2w_settings_preface(unsigned char *out, size_t cap, const uint16_t *id, const uint32_t *val, size_t n,
                             uint32_t inc) {
    size_t len = 24 + 9 + 6 * n + (inc ? 13 : 0);
    if (cap < len) return 0;
    memcpy(out, "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n", 24);
    h2w_frame_hdr(out + 24, (uint32_t)(6 * n), FR_SETTINGS, 0, 0);
    for (size_t i = 0; i < n; i++) {
        unsigned char *e = out + 33 + 6 * i;
        e[0] = (unsigned char)(id[i] >> 8);
        e[1] = (unsigned char)id[i];
        put32(e + 2, val[i]);
    }
    if (!inc) return len;
    h2w_frame_hdr(out + 33 + 6 * n, 4, FR_WINDOW_UPDATE, 0, 0);
    put32(out + 42 + 6 * n, inc);
    return len;
}

int h2_last_status(void) { return g_last_status; }

void h2_note_end(int rc, int status) {
    if (rc == H2_ESTATUS || rc == H2_EGRPCST) g_last_status = status;
}

const char *h2_strerror(int rc) {
    static __thread char why[64];
    switch (rc) {
        case H2_EIO: return "HTTP/2 connection lost";
        case H2_EPROTO: return "unexpected HTTP/2 frame";
        case H2_ESTATUS:
            if (g_last_status <= 0) return "server answered with a status other than 200";
            snprintf(why, sizeof why, "server answered %d instead of 200", g_last_status);
            return why;
        case H2_EGRPCST:
            snprintf(why, sizeof why, "server answered grpc-status %d", g_last_status);
            return why;
        case H2_ERESET: return "stream closed by the server (RST/GOAWAY)";
        case H2_ETOOBIG: return "HTTP/2 frame too large";
        case H2_EWINDOW: return "HTTP/2 window closed";
        case H2_EFULL: return "no free HTTP/2 stream on the connection";
        case H2_EFLOW: return "HTTP/2 flow control window overrun by the server";
        default: return "unknown HTTP/2 error";
    }
}
