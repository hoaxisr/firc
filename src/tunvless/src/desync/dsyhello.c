#include "dsyhello.h"

#include <stdlib.h>
#include <string.h>

#define HS_MAX 16384

static size_t be16(const uint8_t *p) { return ((size_t)p[0] << 8) | p[1]; }

void dsy_hello_host(struct dsy_hello *h, const uint8_t *b, const uint16_t *wire, size_t s, size_t n) {
#define AT(i) (wire ? wire[i] : (i))
    size_t ld = 0, ps = s;
    int dots = 0;
    for (size_t i = s; i < s + n; i++) {
        if (b[AT(i)] != '.') continue;
        if (dots) ps = ld + 1;
        ld = i;
        dots++;
    }
    h->has_host = 1;
    h->host = AT(s);
    h->host_end = AT(s + n - 1) + 1;
    if (dots) {
        size_t len = ld - ps;
        h->sld = AT(ps);
        h->endsld = AT(ld - 1) + 1;
        h->mid = AT(ps + len / 2 + (len == 1));
    }
#undef AT
}

static int hello_walk(const uint8_t *b, const uint16_t *wire, size_t need, struct dsy_hello *h) {
#define HS(i) b[wire[i]]
    size_t p = 39;
    if (need < p + 1) return -1;
    p += HS(38);
    if (need < p + 2) return -1;
    p += 2 + ((size_t)HS(p) << 8 | HS(p + 1));
    if (need < p + 1) return -1;
    p += 1 + HS(p);
    if (need < p + 2) return -1;
    size_t extend = p + 2 + ((size_t)HS(p) << 8 | HS(p + 1));
    if (extend > need) return -1;
    h->extlen = wire[p];
    p += 2;
    while (p + 4 <= extend) {
        size_t type = (size_t)HS(p) << 8 | HS(p + 1);
        size_t elen = (size_t)HS(p + 2) << 8 | HS(p + 3);
        if (p + 4 + elen > extend) return -1;
        size_t q = p + 4;
        if (type == 0 && !h->has_host && elen >= 5 && HS(q + 2) == 0) {
            size_t nl = (size_t)HS(q + 3) << 8 | HS(q + 4);
            if (nl > 0 && 5 + nl <= elen) {
                h->sniext = wire[q];
                dsy_hello_host(h, b, wire, q + 5, nl);
            }
        }
        p += 4 + elen;
    }
    return 1;
#undef HS
}

int dsy_hello_parse(const uint8_t *b, size_t n, struct dsy_hello *h) {
    size_t pos = 0, got = 0, need = 0;
    memset(h, 0, sizeof *h);
    h->b = b;
    h->n = n;
    uint16_t *wire = malloc(HS_MAX * sizeof *wire);
    if (wire == NULL) return -1;
    int r = 0;
    for (;;) {
        if (n - pos < 1) break;
        if (b[pos] != 0x16) { r = -1; break; }
        if (n - pos < 2) break;
        if (b[pos + 1] != 0x03) { r = -1; break; }
        if (n - pos < 5) break;
        size_t len = be16(b + pos + 3);
        if (len == 0 || got + len > HS_MAX + 4 || pos + 5 + len > 65536) { r = -1; break; }
        size_t take = n - pos - 5 < len ? n - pos - 5 : len;
        for (size_t i = 0; i < take && got + i < HS_MAX; i++) wire[got + i] = (uint16_t)(pos + 5 + i);
        got += take;
        if (got >= 1 && b[wire[0]] != 0x01) { r = -1; break; }
        if (got >= 4 && need == 0) {
            need = 4 + (((size_t)b[wire[1]] << 16) | ((size_t)b[wire[2]] << 8) | b[wire[3]]);
            if (need > HS_MAX) { r = -1; break; }
        }
        if (need != 0 && got >= need) {
            if (take < len) break;
            h->end = pos + 5 + len;
            r = hello_walk(b, wire, need, h);
            break;
        }
        if (take < len) break;
        pos += 5 + len;
    }
    free(wire);
    if (r != 1) {
        memset(h, 0, sizeof *h);
        h->b = b;
        h->n = n;
    }
    return r;
}

static size_t handshake_head(const uint8_t *b, size_t n, uint8_t *out, size_t cap) {
    size_t got = 0;
    for (size_t p = 0; got < cap && p + 5 < n && b[p] == 0x16;) {
        size_t len = be16(b + p + 3), take = n - p - 5 < len ? n - p - 5 : len;
        if (take > cap - got) take = cap - got;
        memcpy(out + got, b + p + 5, take);
        got += take;
        p += 5 + len;
    }
    return got;
}

enum { SID = 39, TLS13 = 0x13 };

int dsy_answer_provable(const uint8_t *answer, size_t n) {
    uint8_t his[SID + 32 + 1];
    size_t got = handshake_head(answer, n, his, sizeof his);
    if (got < SID || his[0] != 0x02 || got <= (size_t)SID + his[SID - 1] || his[SID + his[SID - 1]] != TLS13) return 0;
    return be16(answer + 3) >= 4 + ((size_t)his[1] << 16 | (size_t)his[2] << 8 | his[3]);
}

int dsy_hello_answered(const uint8_t *hello, size_t hn, const uint8_t *answer, size_t n) {
    uint8_t ours[SID + 32], his[SID + 32 + 1];
    size_t got, len;
    if (n && answer[0] != 0x16) return 1;
    got = handshake_head(answer, n, his, sizeof his);
    if (got && his[0] != 0x02) return 1;
    if (got < SID) return 0;
    len = his[SID - 1];
    if (len > 32) return 1;
    if (got <= SID + len) return 0;
    if (his[SID + len] != TLS13) return 1;
    got = handshake_head(hello, hn, ours, sizeof ours);
    if (got < SID || got < (size_t)SID + ours[SID - 1]) return 1;
    return ours[SID - 1] == len && !memcmp(ours + SID, his + SID, len) ? 1 : -1;
}

int dsy_hello_parse_hs(const uint8_t *hs, size_t n, struct dsy_hello *out) {
    memset(out, 0, sizeof *out);
    out->b = hs;
    out->n = n;
    if (n < 1) return 0;
    if (hs[0] != 0x01) return -1;
    if (n < 4) return 0;
    size_t need = 4 + (((size_t)hs[1] << 16) | ((size_t)hs[2] << 8) | hs[3]);
    if (need > HS_MAX) return -1;
    if (n < need) return 0;
    uint16_t *wire = malloc(need * sizeof *wire);
    if (wire == NULL) return -1;
    for (size_t i = 0; i < need; i++) wire[i] = (uint16_t)i;
    out->end = need;
    int r = hello_walk(hs, wire, need, out);
    free(wire);
    if (r != 1) {
        memset(out, 0, sizeof *out);
        out->b = hs;
        out->n = n;
    }
    return r;
}

static int parse_signed(const char *s, long *v) {
    char *e;
    if (*s == 0) return 0;
    *v = strtol(s, &e, 10);
    return *e == 0 && e != s;
}

int dsy_pos(const struct dsy_hello *h, const char *token, size_t *out) {
    long n;
    if (parse_signed(token, &n)) {
        if (n < 0) n += (long)h->end;
        if (n < 0 || (size_t)n >= h->end) return 0;
        *out = (size_t)n;
        return 1;
    }
    size_t l = strcspn(token, "+-");
    long delta = 0;
    if (token[l] != 0 && !parse_signed(token + l, &delta)) return 0;
    long base;
    if (l == 6 && memcmp(token, "extlen", 6) == 0) base = (long)h->extlen;
    else if (!h->has_host) return 0;
    else if ((l == 3 && memcmp(token, "sni", 3) == 0) || (l == 4 && memcmp(token, "host", 4) == 0)) base = (long)h->host;
    else if (l == 7 && memcmp(token, "endhost", 7) == 0) base = (long)h->host_end;
    else if (l == 6 && memcmp(token, "sniext", 6) == 0) base = (long)h->sniext;
    else if (l == 3 && memcmp(token, "sld", 3) == 0) base = (long)h->sld;
    else if (l == 6 && memcmp(token, "midsld", 6) == 0) base = (long)h->mid;
    else if (l == 6 && memcmp(token, "endsld", 6) == 0) base = (long)h->endsld;
    else return 0;
    if (base == 0) return 0;
    base += delta;
    if (base < 0 || (size_t)base >= h->end) return 0;
    *out = (size_t)base;
    return 1;
}

static int cmp_size(const void *a, const void *b) {
    size_t x = *(const size_t *)a, y = *(const size_t *)b;
    return x < y ? -1 : x > y;
}

size_t dsy_cuts(const struct dsy_hello *h, const char *spec, size_t *cuts, size_t max) {
    size_t n = 0;
    char tok[48];
    while (*spec) {
        size_t l = strcspn(spec, ",");
        if (l < sizeof tok) {
            memcpy(tok, spec, l);
            tok[l] = 0;
            size_t v;
            if (dsy_pos(h, tok, &v) && v > 0 && v < h->end && n < max) cuts[n++] = v;
        }
        spec += l;
        if (*spec == ',') spec++;
    }
    qsort(cuts, n, sizeof *cuts, cmp_size);
    size_t w = 0;
    for (size_t i = 0; i < n; i++)
        if (w == 0 || cuts[w - 1] != cuts[i]) cuts[w++] = cuts[i];
    return w;
}
