#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <unistd.h>
#include <errno.h>
#include <poll.h>
#include <time.h>
#include "osrand.h"

#include "transport.h"
#include "fmlink.h"
#include "trpath.h"
#include "ua.h"

/* ---- helpers: randomness, base64, SHA-1 ------------------------------------------------ */

/* Random bytes from the kernel. Randomness in the project comes from getrandom directly
 * (reality.c, trxhttp.c, vision.c), and the request key and frame mask have no reason to differ.
 * A failure fails the connection instead of using zeros: a predictable mask is exactly what RFC
 * 6455 (10.3) introduces masking against. */
int tr_h1_random(unsigned char *out, size_t n) {
    size_t got = 0;
    while (got < n) {
        ssize_t r = os_getrandom(out + got, n - got, 0);
        if (r < 0) {
            if (errno == EINTR) continue;
            return -1;
        }
        got += (size_t)r;
    }
    return 0;
}

static size_t b64_std(const unsigned char *in, size_t n, char *out) {
    static const char T[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    size_t o = 0;
    for (size_t i = 0; i < n; i += 3) {
        unsigned v = (unsigned)in[i] << 16;
        if (i + 1 < n) v |= (unsigned)in[i + 1] << 8;
        if (i + 2 < n) v |= in[i + 2];
        out[o++] = T[(v >> 18) & 63];
        out[o++] = T[(v >> 12) & 63];
        out[o++] = i + 1 < n ? T[(v >> 6) & 63] : '=';
        out[o++] = i + 2 < n ? T[v & 63] : '=';
    }
    out[o] = '\0';
    return o;
}

/* SHA-1 (FIPS 180-4), only for Sec-WebSocket-Accept.
 *
 * Our own rather than sc_hash(SC_SHA1) of the scrypto layer, on purpose. Accept is not
 * protection: it only proves that a server that understood the WebSocket request answered, not
 * a cache or proxy returning someone else's 101 (RFC 6455, 1.3). And the unit tests of this
 * transport (wsmatch, xhupmatch) are built without the crypto library, so with the layer's SHA-1
 * they could no longer check it. Forty lines for one check per connection are cheaper. */
struct sha1 { uint32_t h[5]; unsigned char b[64]; size_t bn; uint64_t len; };

static uint32_t rol(uint32_t x, int k) { return (x << k) | (x >> (32 - k)); }

static void sha1_block(struct sha1 *s, const unsigned char *p) {
    uint32_t w[80];
    for (int i = 0; i < 16; i++)
        w[i] = ((uint32_t)p[4 * i] << 24) | ((uint32_t)p[4 * i + 1] << 16) |
               ((uint32_t)p[4 * i + 2] << 8) | p[4 * i + 3];
    for (int i = 16; i < 80; i++) w[i] = rol(w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16], 1);
    uint32_t a = s->h[0], b = s->h[1], c = s->h[2], d = s->h[3], e = s->h[4];
    for (int i = 0; i < 80; i++) {
        uint32_t f, k;
        if (i < 20)      { f = (b & c) | (~b & d);          k = 0x5A827999; }
        else if (i < 40) { f = b ^ c ^ d;                   k = 0x6ED9EBA1; }
        else if (i < 60) { f = (b & c) | (b & d) | (c & d); k = 0x8F1BBCDC; }
        else             { f = b ^ c ^ d;                   k = 0xCA62C1D6; }
        uint32_t t = rol(a, 5) + f + e + k + w[i];
        e = d; d = c; c = rol(b, 30); b = a; a = t;
    }
    s->h[0] += a; s->h[1] += b; s->h[2] += c; s->h[3] += d; s->h[4] += e;
}

static void sha1_update(struct sha1 *s, const void *d, size_t n) {
    const unsigned char *p = d;
    s->len += n;
    while (n) {
        size_t take = 64 - s->bn;
        if (take > n) take = n;
        memcpy(s->b + s->bn, p, take);
        s->bn += take; p += take; n -= take;
        if (s->bn == 64) { sha1_block(s, s->b); s->bn = 0; }
    }
}

static void sha1(const void *d, size_t n, unsigned char out[20]) {
    struct sha1 s = { { 0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476, 0xC3D2E1F0 }, { 0 }, 0, 0 };
    sha1_update(&s, d, n);
    uint64_t bits = s.len * 8;
    unsigned char pad = 0x80;
    sha1_update(&s, &pad, 1);
    unsigned char z = 0;
    while (s.bn != 56) sha1_update(&s, &z, 1);
    unsigned char l[8];
    for (int i = 0; i < 8; i++) l[i] = (unsigned char)(bits >> (56 - 8 * i));
    sha1_update(&s, l, 8);
    for (int i = 0; i < 5; i++) {
        out[4 * i] = (unsigned char)(s.h[i] >> 24); out[4 * i + 1] = (unsigned char)(s.h[i] >> 16);
        out[4 * i + 2] = (unsigned char)(s.h[i] >> 8); out[4 * i + 3] = (unsigned char)s.h[i];
    }
}

void tr_ws_accept(const char *key, char out[29]) {
    char buf[96];
    int n = snprintf(buf, sizeof(buf), "%s258EAFA5-E914-47DA-95CA-C5AB0DC85B11", key);
    unsigned char h[20];
    sha1(buf, n > 0 && (size_t)n < sizeof(buf) ? (size_t)n : 0, h);
    b64_std(h, sizeof(h), out);
}

/* ---- request headers: the net/http map -------------------------------------------------- */

#define HM_MAX 40
struct hent { char k[48]; const char *v; size_t vn; };
struct hmap { struct hent e[HM_MAX]; size_t n; int over; };

static int token_char(unsigned char c) {
    if (c >= 'a' && c <= 'z') return 1;
    if (c >= 'A' && c <= 'Z') return 1;
    if (c >= '0' && c <= '9') return 1;
    return strchr("!#$%&'*+-.^_`|~", c) != NULL && c != '\0';
}

static void canon(const char *k, size_t kn, char *out, size_t cap) {
    size_t n = kn < cap - 1 ? kn : cap - 1;
    int ok = 1;
    for (size_t i = 0; i < n; i++) if (!token_char((unsigned char)k[i])) ok = 0;
    int up = 1;
    for (size_t i = 0; i < n; i++) {
        char c = k[i];
        if (ok) {
            if (up && c >= 'a' && c <= 'z') c = (char)(c - 32);
            else if (!up && c >= 'A' && c <= 'Z') c = (char)(c + 32);
            up = c == '-';
        }
        out[i] = c;
    }
    out[n] = '\0';
}

static void hm_add(struct hmap *m, const char *k, const char *v, size_t vn) {
    if (m->n >= HM_MAX) { m->over = 1; return; }
    snprintf(m->e[m->n].k, sizeof(m->e[m->n].k), "%s", k);
    m->e[m->n].v = v;
    m->e[m->n].vn = vn;
    m->n++;
}

static void hm_del(struct hmap *m, const char *k) {
    size_t o = 0;
    for (size_t i = 0; i < m->n; i++)
        if (strcmp(m->e[i].k, k) != 0) m->e[o++] = m->e[i];
    m->n = o;
}

static void hm_set(struct hmap *m, const char *k, const char *v) {
    hm_del(m, k);
    hm_add(m, k, v, strlen(v));
}

static const struct hent *hm_get(const struct hmap *m, const char *k) {
    for (size_t i = 0; i < m->n; i++)
        if (!strcmp(m->e[i].k, k)) return &m->e[i];
    return NULL;
}

static void hm_set_empty(struct hmap *m, const char *k, const char *v) {
    const struct hent *e = hm_get(m, k);
    if (!e || !e->vn) hm_set(m, k, v);
}

enum browser { BR_CHROME, BR_EDGE, BR_FIREFOX, BR_SAFARI, BR_CURL, BR_GOLANG };

static int hm_has(const struct hent *e, const char *w) { return e && memmem(e->v, e->vn, w, strlen(w)); }

static void masquerade(struct hmap *m, enum browser b, int tls) {
    const struct ua_set *u = ua_get(ua_day());
    switch (b) {
    case BR_CHROME: hm_set(m, "User-Agent", u->chrome); break;
    case BR_EDGE: hm_set(m, "User-Agent", u->edge); break;
    case BR_FIREFOX: hm_set(m, "User-Agent", u->firefox); break;
    case BR_SAFARI: hm_set(m, "User-Agent", u->safari); break;
    case BR_GOLANG: hm_del(m, "User-Agent"); return;
    case BR_CURL: hm_set(m, "User-Agent", u->curl); return;
    }
    hm_set(m, "Accept-Language", "en-US,en;q=0.9");
    hm_set_empty(m, "Cache-Control", "no-cache");
    hm_set_empty(m, "Pragma", "no-cache");
    hm_set_empty(m, "Accept-Encoding", tls ? "gzip, deflate, br, zstd" : "gzip, deflate");
    if (b == BR_CHROME || b == BR_EDGE) return;
    hm_set_empty(m, "Accept", "*/*");
    if (b == BR_SAFARI) hm_set_empty(m, "Priority", "u=3, i");
    if (!tls) return;
    hm_set(m, "Sec-Fetch-Mode", "websocket");
    hm_set(m, "Sec-Fetch-Dest", b == BR_SAFARI ? "websocket" : "empty");
    hm_set(m, "Sec-Fetch-Site", "same-origin");
}

static void default_look(struct hmap *m, enum browser own, int tls) {
    static const struct { const char *w; enum browser b; } W[] = {
        { "chrome", BR_CHROME }, { "firefox", BR_FIREFOX }, { "safari", BR_SAFARI },
        { "edge", BR_EDGE }, { "curl", BR_CURL }, { "golang", BR_GOLANG },
    };
    const struct hent *ua = hm_get(m, "User-Agent");
    if (!ua) { masquerade(m, own, tls); return; }
    for (size_t i = 0; i < sizeof(W) / sizeof(*W); i++)
        if (ua->vn == strlen(W[i].w) && !memcmp(ua->v, W[i].w, ua->vn)) { masquerade(m, W[i].b, tls); return; }
}

struct wb { char *p; size_t n, cap; int over; };

static void w_s(struct wb *b, const char *s, size_t n) {
    if (b->n + n >= b->cap) { b->over = 1; return; }
    memcpy(b->p + b->n, s, n);
    b->n += n;
}
static void w_z(struct wb *b, const char *s) { w_s(b, s, strlen(s)); }

static int is_blank(char c) { return c == ' ' || c == '\t' || c == '\r'; }

static void trim(const char **v, size_t *vn) {
    while (*vn && is_blank(**v)) { (*v)++; (*vn)--; }
    while (*vn && is_blank((*v)[*vn - 1])) (*vn)--;
}

static int eqfold(const char *a, size_t an, const char *b) { return an == strlen(b) && !strncasecmp(a, b, an); }

static void w_header(struct wb *b, const char *k, const char *v, size_t vn) {
    trim(&v, &vn);
    w_z(b, k);
    w_z(b, ": ");
    size_t at = b->n;
    w_s(b, v, vn);
    for (; at < b->n; at++) if (b->p[at] == '\r') b->p[at] = ' ';
    w_z(b, "\r\n");
}

static const char *const CHROMIUM[] = {
    "Host", "Connection", "Pragma", "Cache-Control", "User-Agent", "Upgrade", "Origin", "Sec-WebSocket-Version",
    "Accept-Encoding", "Accept-Language", "", "Cookie", "Sec-WebSocket-Key", "Sec-WebSocket-Extensions",
    "Sec-WebSocket-Protocol", NULL,
};
static const char *const FIREFOX[] = {
    "Host", "User-Agent", "Accept", "Accept-Language", "Accept-Encoding", "Sec-WebSocket-Version", "Origin",
    "Sec-WebSocket-Protocol", "Sec-WebSocket-Extensions", "", "Sec-WebSocket-Key", "Connection", "Cookie",
    "Sec-Fetch-Dest", "Sec-Fetch-Mode", "Sec-Fetch-Site", "Pragma", "Cache-Control", "Upgrade", NULL,
};
static const char *const SAFARI[] = {
    "Host", "Origin", "Pragma", "Sec-Fetch-Site", "Sec-WebSocket-Protocol", "Sec-WebSocket-Version", "Sec-Fetch-Mode",
    "User-Agent", "Sec-WebSocket-Extensions", "Cache-Control", "Sec-Fetch-Dest", "Accept", "Accept-Language",
    "Priority", "Accept-Encoding", "", "Cookie", "Sec-WebSocket-Key", "Connection", "Upgrade", NULL,
};

typedef int (*name_cmp)(const char *, const char *);

static int in_order(const char *const *order, const char *k, name_cmp cmp) {
    for (; *order; order++) if (!cmp(*order, k)) return 1;
    return 0;
}

static size_t hm_sorted(const struct hmap *m, const char *const *skip, name_cmp cmp, size_t ord[HM_MAX]) {
    size_t n = 0;
    for (size_t i = 0; i < m->n; i++) {
        const char *k = m->e[i].k;
        if (in_order(skip, k, cmp)) continue;
        size_t j = n++;
        for (; j > 0 && strcmp(m->e[ord[j - 1]].k, k) > 0; j--) ord[j] = ord[j - 1];
        ord[j] = i;
    }
    return n;
}

static void w_present(struct wb *b, const char *k, const struct hent *e) {
    const char *v = e->v;
    size_t vn = e->vn;
    trim(&v, &vn);
    if (vn) w_header(b, k, v, vn);
}

static void w_browser(struct wb *b, const struct hmap *m, const char *const *order) {
    size_t ord[HM_MAX], n = hm_sorted(m, order, strcasecmp, ord);
    for (const char *const *o = order; *o; o++) {
        if (**o) {
            for (size_t i = 0; i < m->n; i++) if (!strcasecmp(m->e[i].k, *o)) w_present(b, *o, &m->e[i]);
        } else {
            for (size_t j = 0; j < n; j++) w_present(b, m->e[ord[j]].k, &m->e[ord[j]]);
        }
    }
}

static void w_golang(struct wb *b, const struct hmap *m) {
    static const char *const OWN[] = { "Host", "User-Agent", "Content-Length", "Transfer-Encoding", "Trailer", NULL };
    size_t ord[HM_MAX], n = hm_sorted(m, OWN, strcmp, ord);
    w_present(b, "Host", hm_get(m, "Host"));
    w_present(b, "User-Agent", hm_get(m, "User-Agent"));
    for (size_t j = 0; j < n; j++) w_header(b, m->e[ord[j]].k, m->e[ord[j]].v, m->e[ord[j]].vn);
}

static const char *host_of(const struct tr_node *n, char *buf, size_t cap) {
    if (n->http_host && n->http_host[0]) return n->http_host;
    if (n->sni && n->sni[0]) return n->sni;
    return tr_host_literal(n->host, buf, cap);
}

static void hm_set_absent(struct hmap *m, const char *k, const char *v) {
    if (!hm_get(m, k)) hm_set(m, k, v);
}

static void own_headers(struct hmap *m, const char *h, int ws) {
    while (*h) {
        const char *eol = strchr(h, '\n');
        size_t ln = eol ? (size_t)(eol - h) : strlen(h);
        const char *colon = memchr(h, ':', ln);
        if (colon) {
            char k[sizeof(m->e[0].k)];
            size_t kn = (size_t)(colon - h), vn = ln - kn - 1;
            const char *v = colon + 1;
            trim(&v, &vn);
            if (ws) canon(h, kn, k, sizeof(k));
            else snprintf(k, sizeof(k), "%.*s", (int)kn, h);
            hm_add(m, k, v, vn);
        }
        h += ln + (eol ? 1 : 0);
    }
}

size_t tr_h1_request(const struct tr_node *n, int ws, const char *key, const char *proto,
                     char *out, size_t cap, int *firefox) {
    char target[1024], hostbuf[160], origin[320];
    if (tr_upgrade_target(n->path ? n->path : "", ws, target, sizeof(target), NULL) != 0) return 0;

    struct hmap m;
    m.n = 0;
    m.over = 0;
    int tls = !tr_plain(n->security);
    const char *host = host_of(n, hostbuf, sizeof(hostbuf));
    own_headers(&m, n->headers ? n->headers : "", ws);
    default_look(&m, ws && tr_browser(n) == H2B_FIREFOX ? BR_FIREFOX : BR_CHROME, tls);
    hm_set(&m, "Host", host);
    hm_set_absent(&m, "User-Agent", "Go-http-client/1.1");
    hm_set(&m, "Connection", "Upgrade");
    hm_set(&m, "Upgrade", "websocket");

    struct wb b = { out, 0, cap, 0 };
    w_z(&b, "GET ");
    w_z(&b, target);
    w_z(&b, " HTTP/1.1\r\n");
    const struct hent *ua = hm_get(&m, "User-Agent");
    *firefox = ws && hm_has(ua, "Firefox/");
    if (ws) {
        int safari = !*firefox && hm_has(ua, "Safari/") && !hm_has(ua, "Chrome/");
        int on = snprintf(origin, sizeof(origin), "%s://%s", tls ? "https" : "http", host);
        if (on < 0 || (size_t)on >= sizeof(origin)) return 0;
        hm_set_absent(&m, "Origin", origin);
        if (proto) hm_set(&m, "Sec-Websocket-Protocol", proto);
        hm_set(&m, "Sec-Websocket-Key", key);
        hm_set(&m, "Sec-Websocket-Version", "13");
        hm_set(&m, "Sec-Websocket-Extensions",
               *firefox || safari ? "permessage-deflate" : "permessage-deflate; client_max_window_bits");
        w_browser(&b, &m, *firefox ? FIREFOX : safari ? SAFARI : CHROMIUM);
    } else {
        hm_set_absent(&m, "Sec-Websocket-Key", key);
        hm_set_absent(&m, "Sec-Websocket-Version", "13");
        w_golang(&b, &m);
    }
    w_z(&b, "\r\n");
    if (b.over || m.over) return 0;
    out[b.n] = '\0';
    return b.n;
}

/* ---- response ---------------------------------------------------------------------------- */

/* Response header limit. A 101 response is about a hundred bytes; 16 KB is enough for any proxy,
 * and without a limit a server sending an endless line would hold the connector until the
 * connect timeout. */
#define H1_RESP_MAX 16384

#define SEEN_UP   1u
#define SEEN_CONN 2u
#define SEEN_ACC  4u

/* Status line by the http.ReadResponse rules: "HTTP/x.y CODE reason", CODE exactly three digits. */
static int status_of(const char *l, size_t n) {
    if (n < 12 || strncmp(l, "HTTP/", 5) != 0) return -1;
    if (l[5] < '0' || l[5] > '9' || l[6] != '.' || l[7] < '0' || l[7] > '9' || l[8] != ' ') return -1;
    if (l[9] < '0' || l[9] > '9' || l[10] < '0' || l[10] > '9' || l[11] < '0' || l[11] > '9') return -1;
    if (n > 12 && l[12] != ' ') return -1;
    return (l[9] - '0') * 100 + (l[10] - '0') * 10 + (l[11] - '0');
}

static void resp_line(struct h1_resp *r, int ws, const char *accept) {
    const char *l = r->line;
    size_t n = r->line_n;
    if (n && l[n - 1] == '\r') n--;
    if (!r->status) {
        int st = status_of(l, n);
        if (st < 0) { r->bad = 1; return; }
        r->status = st;
        return;
    }
    if (!n) { r->done = 1; return; }
    if (l[0] == ' ' || l[0] == '\t') return;      /* continuation line: not ours */
    const char *colon = memchr(l, ':', n);
    if (!colon) return;
    size_t kn = (size_t)(colon - l);
    const char *v = colon + 1;
    size_t vn = n - kn - 1;
    trim(&v, &vn);
    if (eqfold(l, kn, "Upgrade")) {
        if (!(r->seen & SEEN_UP)) r->up_ok = (uint8_t)eqfold(v, vn, "websocket");
        r->seen |= SEEN_UP;
    } else if (eqfold(l, kn, "Connection")) {
        if (!(r->seen & SEEN_CONN)) r->conn_ok = (uint8_t)eqfold(v, vn, "upgrade");
        r->seen |= SEEN_CONN;
    } else if (ws && eqfold(l, kn, "Sec-WebSocket-Accept") && !(r->seen & SEEN_ACC)) {
        r->acc_ok = (uint8_t)(accept && vn == strlen(accept) && !memcmp(v, accept, vn));
        r->seen |= SEEN_ACC;
    }
}

void tr_h1_resp_feed(struct h1_resp *r, int ws, const char *accept,
                     const unsigned char *in, size_t n, size_t *used) {
    size_t i = 0;
    while (i < n && !r->done && !r->bad) {
        unsigned char c = in[i++];
        if (++r->total > H1_RESP_MAX) { r->bad = 1; break; }
        if (c == '\n') {
            resp_line(r, ws, accept);
            r->line_n = 0;
            continue;
        }
        /* A line longer than the buffer is cut, not rejected: the headers we need are short,
         * and a long proxy line (Set-Cookie, CSP) is legal and not needed. A cut line with a
         * name we need gives a value mismatch, i.e. an honest failure. */
        if (r->line_n < sizeof(r->line)) r->line[r->line_n++] = (char)c;
    }
    *used = i;
}

int tr_h1_resp_verdict(const struct h1_resp *r, int ws) {
    if (r->bad || !r->done) return TR_EUPTOOBIG;
    if (r->status != 101) return TR_EUPSTATUS;
    if (ws) return r->acc_ok ? 0 : TR_EWSACCEPT;
    return r->up_ok && r->conn_ok ? 0 : TR_ENOUPGRADE;
}

/* The status of the last TR_EUPSTATUS failure, for the text (transport_strerror). Per thread:
 * connectors fail in parallel. */
static __thread int g_last_status;
int tr_h1_last_status(void) { return g_last_status; }

static int64_t mono_ms(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (int64_t)ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
}

/* base64.RawURLEncoding, Xray's early data encoding ("RawURLEncoding is support by both
 * V2Ray/V2Fly and XRay", websocket/dialer.go): the URL alphabet, no `=` padding. */
static size_t b64_url(const unsigned char *in, size_t n, char *out) {
    static const char T[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    size_t o = 0;
    for (size_t i = 0; i < n; i += 3) {
        unsigned v = (unsigned)in[i] << 16;
        if (i + 1 < n) v |= (unsigned)in[i + 1] << 8;
        if (i + 2 < n) v |= in[i + 2];
        out[o++] = T[(v >> 18) & 63];
        out[o++] = T[(v >> 12) & 63];
        if (i + 1 < n) out[o++] = T[(v >> 6) & 63];
        if (i + 2 < n) out[o++] = T[v & 63];
    }
    out[o] = '\0';
    return o;
}

int tr_h1_send(struct transport *t, int ws, const unsigned char *ed, size_t ed_n) {
    struct h1_state *s = &t->h1;
    unsigned char r[16];
    char key[32];
    int firefox = 0;
    if (tr_h1_random(r, sizeof(r)) != 0) return TR_EIO;
    b64_std(r, sizeof(r), key);
    if (ws) tr_ws_accept(key, s->accept);
    size_t bn = ed ? (ed_n + 2) / 3 * 4 + 1 : 0;
    size_t cap = 4096 + bn;
    char *req = malloc(cap + bn);
    if (!req) return TR_EIO;
    char *proto = NULL;
    if (ed) { proto = req + cap; b64_url(ed, ed_n, proto); }
    size_t rn = tr_h1_request(&s->node, ws, key, proto, req, cap, &firefox);
    s->firefox = (uint8_t)firefox;
    int rc = rn ? tr_link_write(&t->link, (const unsigned char *)req, rn) : TR_EUPTOOBIG;
    free(req);
    return rc;
}

int tr_h1_keep(struct transport *t, const unsigned char *d, size_t n) {
    struct h1_state *s = &t->h1;
    if (!n) return 0;
    s->stash = malloc(n);
    if (!s->stash) return TR_EIO;
    memcpy(s->stash, d, n);
    s->stash_n = (uint32_t)n;
    s->stash_off = 0;
    return 0;
}

int tr_h1_lazy(struct transport *t, int ws, const unsigned char *in, size_t n, size_t *used) {
    struct h1_state *s = &t->h1;
    *used = 0;
    if (!s->resp) return TR_EIO;
    tr_h1_resp_feed(s->resp, ws, ws ? s->accept : NULL, in, n, used);
    if (s->resp->bad) return TR_EUPTOOBIG;
    if (!s->resp->done) return 0;
    int rc = tr_h1_resp_verdict(s->resp, ws);
    if (rc == TR_EUPSTATUS) g_last_status = s->resp->status;
    free(s->resp);
    s->resp = NULL;
    if (rc) return rc;
    s->phase = H1_OPEN;
    s->upgraded = 1;
    return 1;
}

static int h1_wait(struct transport *t, int ws, int timeout_s) {
    int rc;
    const char *accept = t->h1.accept;
    struct h1_resp r;
    memset(&r, 0, sizeof(r));
    int64_t deadline = mono_ms() + (int64_t)(timeout_s > 0 ? timeout_s : 8) * 1000;
    unsigned char raw[4096];
    for (;;) {
        const unsigned char *in = NULL;
        size_t got = 0;
        if (!t->link.plain && tls13_has_record(&t->link.tls)) {
            rc = tls13_read_ref(&t->link.tls, &in, &got);
            if (rc) return rc;
        } else {
            int64_t left = deadline - mono_ms();
            if (left <= 0) return TR_EUPTIMEOUT;
            if (!fm_pending(t->link.tls.fm)) {
                struct pollfd p = { .fd = t->link.fd, .events = POLLIN, .revents = 0 };
                int pr = poll(&p, 1, (int)left);
                if (pr < 0 && errno == EINTR) continue;
                if (pr <= 0) return pr == 0 ? TR_EUPTIMEOUT : TR_EIO;
            }
            if (t->link.plain) {
                ssize_t k = tr_lk_recv(&t->link, raw, sizeof(raw), 0);
                if (k == 0) return TR_ECLOSED;
                if (k < 0) {
                    if (errno == EINTR) continue;
                    if (errno == EPROTO) return TR_EMASK;
                    return errno == EAGAIN || errno == EWOULDBLOCK ? TR_EUPTIMEOUT : TR_EIO;
                }
                in = raw;
                got = (size_t)k;
            } else {
                rc = tls13_read_ref(&t->link.tls, &in, &got);
                if (rc) return rc;
            }
        }
        if (!got) continue;
        size_t used = 0;
        tr_h1_resp_feed(&r, ws, ws ? accept : NULL, in, got, &used);
        if (r.bad) return TR_EUPTOOBIG;
        if (!r.done) continue;
        rc = tr_h1_resp_verdict(&r, ws);
        if (rc == TR_EUPSTATUS) g_last_status = r.status;
        if (rc) return rc;
        rc = tr_h1_keep(t, in + used, got - used);
        if (rc) return rc;
        t->h1.upgraded = 1;
        return 0;
    }
}

/* Opening by Ed, as in Xray:
 *   ws, Ed > 0          delayDialConn: nothing is sent until the first write (trws.c, H1_DEFER).
 *                       Xray defers even the TCP connect; we open TCP and TLS in advance: the
 *                       bytes on the wire are the same, only the timing is earlier;
 *   httpupgrade, Ed > 0 the request at once, the response read by the first read (Xray's ConnRF,
 *                       H1_WAIT): client data follows the request without waiting for the 101.
 *                       Over TLS or Reality only, see below;
 *   Ed == 0             request and response synchronously. */
int tr_h1_upgrade(struct transport *t, const struct tr_node *n, int ws, int timeout_s) {
    struct h1_state *s = &t->h1;
    s->node = *n;
    char target[1024];
    if (tr_upgrade_target_ed(n->path ? n->path : "", ws, target, sizeof(target), NULL, &s->ed) != 0)
        return TR_EUPTOOBIG;
    if (ws && s->ed) { s->phase = H1_DEFER; return 0; }
    int rc = tr_h1_send(t, ws, NULL, 0);
    if (rc) return rc;
    /* httpupgrade with Ed > 0 does not wait for the response, but only over TLS or REALITY.
     * Without TLS (security=none) it waits as with Ed == 0: Xray's httpupgrade server reads the
     * request through bufio and then hands over the bare connection (hub.go), so data that came
     * with the request in ONE TCP segment is lost. Seen on Xray 26.3.27: our request and first
     * write sent back to back gave "invalid request version" on every connection. The Xray
     * client avoids it only because its first write goes later, in a separate segment. Over TLS
     * the server reads one whole TLS record and no more, and nothing is lost. The bytes on the
     * wire are Xray's in both cases; only the moment of the first write differs. */
    if (s->ed && !t->link.plain) {
        s->resp = calloc(1, sizeof(*s->resp));
        if (!s->resp) return TR_EIO;
        s->phase = H1_WAIT;
        return 0;
    }
    return h1_wait(t, ws, timeout_s);
}

void tr_h1_free(struct transport *t) {
    free(t->h1.stash);
    t->h1.stash = NULL;
    t->h1.stash_n = t->h1.stash_off = 0;
    free(t->h1.resp);
    t->h1.resp = NULL;
    free(t->h1.q);
    t->h1.q = NULL;
    t->h1.q_n = t->h1.q_cap = 0;
}

/* ---- the httpupgrade transport ------------------------------------------------------------- */

static int hu_open(struct transport *t, const struct tr_node *n, int timeout_s) {
    return tr_h1_upgrade(t, n, 0, timeout_s);
}

/* Like Xray's ConnRF.Write: the stream as is, in H1_WAIT too; a write does not wait for the 101. */
static int hu_write(struct transport *t, const unsigned char *d, size_t n) {
    return tr_link_write(&t->link, d, n);
}

/* Deferred 101 response (Ed > 0): the first read finishes the response, and what follows is
 * already the stream (Xray's ConnRF.Read returns the data buffered past the response in the
 * same call). */
static int hu_read_wait(struct transport *t, unsigned char *d, size_t cap, size_t *got) {
    const unsigned char *in = d;
    size_t n = 0;
    int rc = tls13_read_ref(&t->link.tls, &in, &n);
    if (rc) return rc;
    if (!n) return 0;
    size_t used = 0;
    rc = tr_h1_lazy(t, 0, in, n, &used);
    if (rc <= 0) return rc;
    size_t rest = n - used;
    if (rest > cap) return H2_ETOOBIG;
    memmove(d, in + used, rest);
    *got = rest;
    return 0;
}

/* First the rest that came with the 101 response: it is the start of the stream, and returning
 * it after the next socket read would reorder bytes. */
static int hu_read(struct transport *t, unsigned char *d, size_t cap, size_t *got) {
    struct h1_state *s = &t->h1;
    if (s->phase == H1_WAIT) return hu_read_wait(t, d, cap, got);
    if (s->stash) {
        size_t left = s->stash_n - s->stash_off;
        size_t take = left < cap ? left : cap;
        memcpy(d, s->stash + s->stash_off, take);
        s->stash_off += (uint32_t)take;
        *got = take;
        if (s->stash_off >= s->stash_n) tr_h1_free(t);
        return 0;
    }
    return tr_link_read(&t->link, d, cap, got);
}

static int hu_pending(const struct transport *t) { return t->h1.stash != NULL; }

static int hu_busy(const struct transport *t) { return t->h1.phase == H1_WAIT; }

static void hu_close(struct transport *t) { tr_h1_free(t); }

/* zc = 1: after the 101 the data sits in the TLS records as is, as with tcp, and zero-copy reads
 * work while nothing is stashed and the response is parsed (transport_read_zc asks pending and
 * busy). */
const struct transport_ops tr_httpupgrade = {
    .name = "httpupgrade", .alpn = "http/1.1", .zc = 1,
    .open = hu_open, .write = hu_write, .read = hu_read,
    .close = hu_close, .pending = hu_pending, .busy = hu_busy,
};
