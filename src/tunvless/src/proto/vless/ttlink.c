#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "ttlink.h"
#include "sublink.h"
#include "vlink.h"

#define TT_ADDRS_MAX 64

struct span { const unsigned char *p; size_t n; uint8_t set; };

struct tt_in {
    struct span host, user, pass, csni, cert, crp, crk, name, sub;
    struct span addr[TT_ADDRS_MAX];
    size_t naddr;
    uint8_t v6, skip, antidpi, upstream, prof;
};

static int bad(struct vless_node *n, const char *what) {
    snprintf(n->skip_reason, sizeof n->skip_reason, TT_BAD "%s", what);
    return 1;
}

static int refuse(struct vless_node *n, const char *why) {
    snprintf(n->skip_reason, sizeof n->skip_reason, "%s", why);
    return 1;
}

static int b64v(int c) {
    if (c >= 'A' && c <= 'Z') return c - 'A';
    if (c >= 'a' && c <= 'z') return c - 'a' + 26;
    if (c >= '0' && c <= '9') return c - '0' + 52;
    if (c == '-') return 62;
    if (c == '_') return 63;
    return -1;
}

static unsigned char *b64url(const char *s, size_t n, size_t *out_n) {
    if (n % 4 == 1) return NULL;
    unsigned char *o = malloc(n / 4 * 3 + 3);
    if (!o) return NULL;
    size_t k = 0;
    uint32_t acc = 0;
    int bits = 0;
    for (size_t i = 0; i < n; i++) {
        int v = b64v((unsigned char)s[i]);
        if (v < 0) { free(o); return NULL; }
        acc = acc << 6 | (uint32_t)v;
        bits += 6;
        if (bits >= 8) {
            bits -= 8;
            o[k++] = (unsigned char)(acc >> bits);
        }
    }
    if (bits && (acc & ((1u << bits) - 1))) { free(o); return NULL; }
    *out_n = k;
    return o;
}

static int varint(const unsigned char *p, size_t n, size_t *off, uint64_t *v) {
    if (*off >= n) return -1;
    size_t len = (size_t)1 << (p[*off] >> 6);
    if (len > n - *off) return -1;
    uint64_t x = p[*off] & 0x3f;
    for (size_t i = 1; i < len; i++) x = x << 8 | p[*off + i];
    *off += len;
    *v = x;
    return 0;
}

static int utf8_ok(const unsigned char *s, size_t n) {
    size_t i = 0;
    while (i < n) {
        unsigned c = s[i];
        size_t k;
        uint32_t cp;
        if (c < 0x80) { i++; continue; }
        if (c >= 0xC2 && c <= 0xDF) { k = 1; cp = c & 0x1F; }
        else if (c >= 0xE0 && c <= 0xEF) { k = 2; cp = c & 0x0F; }
        else if (c >= 0xF0 && c <= 0xF4) { k = 3; cp = c & 0x07; }
        else return 0;
        if (k > n - i - 1) return 0;
        for (size_t j = 1; j <= k; j++) {
            if ((s[i + j] & 0xC0) != 0x80) return 0;
            cp = cp << 6 | (s[i + j] & 0x3F);
        }
        if ((k == 2 && cp < 0x800) || (k == 3 && (cp < 0x10000 || cp > 0x10FFFF)) ||
            (cp >= 0xD800 && cp <= 0xDFFF))
            return 0;
        i += k + 1;
    }
    return 1;
}

static int hex_ok(const unsigned char *s, size_t n) {
    if (n % 2) return 0;
    for (size_t i = 0; i < n; i++)
        if (!strchr("0123456789abcdefABCDEF", s[i]) || !s[i]) return 0;
    return 1;
}

static int has_nul(const struct span *s) { return s->set && memchr(s->p, 0, s->n) != NULL; }

static char *dupz(const struct span *s) {
    char *d = malloc(s->n + 1);
    if (!d) return NULL;
    memcpy(d, s->p, s->n);
    d[s->n] = '\0';
    return d;
}

static int dns_ok(const unsigned char *p, size_t n) {
    size_t off = 0;
    while (off < n) {
        uint64_t l;
        if (varint(p, n, &off, &l) || l > n - off || !utf8_ok(p + off, (size_t)l)) return 0;
        off += (size_t)l;
    }
    return 1;
}

static int der_count(const unsigned char *p, size_t n) {
    size_t off = 0;
    int count = 0;
    while (off < n) {
        if (n - off < 2 || p[off] != 0x30) return -1;
        size_t hl = 2, l = p[off + 1];
        if (l & 0x80) {
            size_t k = l & 0x7F;
            if (k == 0 || k > 3 || k > n - off - 2) return -1;
            l = 0;
            for (size_t i = 0; i < k; i++) l = l << 8 | p[off + 2 + i];
            hl += k;
        }
        if (l > n - off - hl) return -1;
        off += hl + l;
        count++;
    }
    return count;
}

static int take(struct tt_in *in, uint64_t tag, const unsigned char *v, size_t vn, struct vless_node *n) {
    struct span s = { v, vn, 1 };
    switch (tag) {
    case 0x00: {
        size_t off = 0;
        uint64_t ver;
        if (varint(v, vn, &off, &ver)) return bad(n, "version does not parse");
        if (ver > 2) return bad(n, "version above 2");
        return 0;
    }
    case 0x01: case 0x02: case 0x03: case 0x05: case 0x06: case 0x0B: case 0x0C: case 0x0E: case 0x0F:
        if (!utf8_ok(v, vn)) return bad(n, "invalid UTF-8");
        break;
    case 0x04: case 0x07: case 0x0A:
        if (vn != 1 || v[0] > 1) return bad(n, "invalid boolean");
        break;
    case 0x09:
        if (vn != 1 || v[0] < 1 || v[0] > 2) return bad(n, "invalid upstream protocol");
        break;
    case 0x10:
        if (vn != 1 || v[0] > 6) return bad(n, "invalid tls_profile");
        break;
    case 0x0D:
        if (!dns_ok(v, vn)) return bad(n, "invalid DNS upstream list");
        break;
    }
    switch (tag) {
    case 0x01: in->host = s; break;
    case 0x02:
        if (in->naddr < TT_ADDRS_MAX) in->addr[in->naddr++] = s;
        break;
    case 0x03: in->csni = s; break;
    case 0x04: in->v6 = v[0]; break;
    case 0x05: in->user = s; break;
    case 0x06: in->pass = s; break;
    case 0x07: in->skip = v[0]; break;
    case 0x08: in->cert = s; break;
    case 0x09: in->upstream = v[0]; break;
    case 0x0A: in->antidpi = v[0]; break;
    case 0x0B: {
        const unsigned char *sl = memchr(v, '/', vn);
        size_t pn = sl ? (size_t)(sl - v) : vn;
        if (!hex_ok(v, pn) || (sl && !hex_ok(sl + 1, vn - pn - 1))) return bad(n, "client_random prefix is not hex");
        in->crp = s;
        break;
    }
    case 0x0C: in->name = s; break;
    case 0x0E: in->sub = s; break;
    case 0x0F:
        if (!hex_ok(v, vn)) return bad(n, "client_random key is not hex");
        in->crk = s;
        break;
    case 0x10: in->prof = v[0]; break;
    }
    return 0;
}

static int addr_split(const struct span *a, char *host, size_t hcap, uint16_t *port) {
    if (!a->n || a->p[0] == '|' || a->n >= 300 || memchr(a->p, 0, a->n)) return 0;
    char s[300];
    memcpy(s, a->p, a->n);
    s[a->n] = '\0';
    if (strpbrk(s, "\n\r\t ,")) return 0;
    char *colon;
    if (s[0] == '[') {
        char *rb = strchr(s, ']');
        if (!rb || rb[1] != ':') return 0;
        *rb = '\0';
        colon = rb + 1;
        memmove(s, s + 1, (size_t)(rb - s));
    } else {
        colon = strrchr(s, ':');
        if (!colon) return 0;
        *colon = '\0';
    }
    const char *ps = colon + 1;
    size_t pl = strlen(ps);
    if (!s[0] || !pl || pl > 5 || strspn(ps, "0123456789") != pl) return 0;
    unsigned long v = strtoul(ps, NULL, 10);
    size_t hl = strlen(s);
    if (v < 1 || v > 65535 || hl >= hcap || sl_host_leads_nowhere(s)) return 0;
    memcpy(host, s, hl + 1);
    *port = (uint16_t)v;
    return 1;
}

static const char *intern_span(const unsigned char *p, size_t n) {
    return sl_intern((const char *)p, n);
}

static char *b64enc(const unsigned char *p, size_t n, int url) {
    const char *a = url ? "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
                        : "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    char *o = malloc((n + 2) / 3 * 4 + 1);
    if (!o) return NULL;
    size_t k = 0;
    for (size_t i = 0; i < n; i += 3) {
        uint32_t x = (uint32_t)p[i] << 16 | (i + 1 < n ? (uint32_t)p[i + 1] << 8 : 0) | (i + 2 < n ? p[i + 2] : 0);
        o[k++] = a[x >> 18 & 63];
        o[k++] = a[x >> 12 & 63];
        if (i + 1 < n) o[k++] = a[x >> 6 & 63];
        else if (!url) o[k++] = '=';
        if (i + 2 < n) o[k++] = a[x & 63];
        else if (!url) o[k++] = '=';
    }
    o[k] = '\0';
    return o;
}

static size_t crp_head(const struct span *c) {
    const unsigned char *sl = memchr(c->p, '/', c->n);
    return sl ? (size_t)(sl - c->p) : c->n;
}

static int fill(struct vless_node *n, const struct tt_in *in) {
    char *host = dupz(&in->host);
    if (!host) return refuse(n, TT_FULL);
    char *bar = strchr(host, '|');
    char *vcn = bar ? bar + 1 : host;
    if (bar) *bar = '\0';
    char sni[512];
    int csni = in->csni.set && in->csni.n;
    if (csni) snprintf(sni, sizeof sni, "%.*s", (int)(in->csni.n < 500 ? in->csni.n : 500), (const char *)in->csni.p);
    else snprintf(sni, sizeof sni, "%s", host);
    int rc = 0;
    char addrs[TT_ADDRS_MAX * 300];
    size_t al = 0;
    for (size_t i = 0; i < in->naddr; i++) {
        char h[sizeof n->host];
        uint16_t port;
        if (!addr_split(&in->addr[i], h, sizeof h, &port)) continue;
        if (!n->host[0]) { snprintf(n->host, sizeof n->host, "%s", h); n->port = port; }
        al += (size_t)snprintf(addrs + al, sizeof addrs - al, "%s%.*s", al ? "\n" : "", (int)in->addr[i].n,
                               (const char *)in->addr[i].p);
    }
    if (in->name.set) snprintf(n->name, sizeof n->name, "%.*s", (int)in->name.n, (const char *)in->name.p);
    else snprintf(n->name, sizeof n->name, "TrustTunnel (%s%s%s)", host, bar ? "|" : "", bar ? vcn : "");
    sl_utf8_trim_tail(n->name);
    n->proto = VLESS_PROTO_TT;
    snprintf(n->security, sizeof n->security, "tls");
    size_t vl = strlen(vcn);
    if (in->upstream == 2) rc = refuse(n, TT_H3);
    else if (has_nul(&in->host) || has_nul(&in->user) || has_nul(&in->pass) || has_nul(&in->csni) ||
             has_nul(&in->name) || has_nul(&in->crp) || has_nul(&in->crk))
        rc = refuse(n, TT_NUL);
    else if (in->crp.set && in->crp.n && in->crp.p[in->crp.n - 1] == '/') rc = refuse(n, TT_MASK);
    else if (in->crp.set && crp_head(&in->crp) > 64) rc = refuse(n, TT_CRLONG);
    else if (bar && csni) rc = refuse(n, TT_PIPE);
    else if (strlen(sni) > 127 || vl > 127) rc = refuse(n, TT_LONG);
    else if (strchr(vcn, ',') || vcn[0] == ' ' || vcn[0] == '\t' || (vl && (vcn[vl - 1] == ' ' || vcn[vl - 1] == '\t')))
        rc = refuse(n, TT_NAME);
    else if (!sl_host_is_name(sni)) rc = refuse(n, TT_SNI_IP);
    else if (!al) rc = refuse(n, TT_NOADDR);
    if (!rc && in->cert.set) {
        int c = der_count(in->cert.p, in->cert.n);
        if (c < 0) rc = bad(n, "certificate is not DER");
        else if (c > TT_CERT_MAX || in->cert.n > TT_CERT_BYTES) rc = refuse(n, TT_CERT);
    }
    if (rc) { free(host); return rc; }
    memcpy(n->sni, sni, strlen(sni) + 1);
    n->tt_sni_set = in->csni.set;
    n->tt_name_set = in->name.set;
    n->vcn = sl_intern(vcn, vl);
    n->tt_addrs = sl_intern(addrs, al);
    char *auth = malloc(in->user.n + in->pass.n + 2);
    if (auth) {
        memcpy(auth, in->user.p, in->user.n);
        auth[in->user.n] = ':';
        memcpy(auth + in->user.n + 1, in->pass.p, in->pass.n);
        n->auth = sl_intern(auth, in->user.n + in->pass.n + 1);
        free(auth);
    } else n->auth = SL_FULL;
    n->tt_ulen = (uint16_t)in->user.n;
    n->tt_prof = in->prof;
    if (in->prof != 0xFF) snprintf(n->fp, sizeof n->fp, "%s", in->prof == 3 ? "firefox" : "chrome");
    n->allow_insecure = in->skip;
    n->tt_v6 = in->v6;
    n->tt_antidpi = in->antidpi;
    if (in->cert.set) {
        char *c = b64enc(in->cert.p, in->cert.n, 0);
        n->tt_ca = c ? sl_intern(c, strlen(c)) : SL_FULL;
        free(c);
    }
    if (in->crp.set) n->tt_crp = intern_span(in->crp.p, in->crp.n);
    if (in->crk.set) n->tt_crk = intern_span(in->crk.p, in->crk.n);
    free(host);
    if (n->vcn == SL_FULL || n->tt_addrs == SL_FULL || n->auth == SL_FULL || n->tt_ca == SL_FULL ||
        n->tt_crp == SL_FULL || n->tt_crk == SL_FULL)
        return refuse(n, TT_FULL);
    return 0;
}

int tt_link_parse(const char *url, struct vless_node *n) {
    memset(n, 0, sizeof *n);
    const char *p;
    if (!strncmp(url, "tt://?", 6)) p = url + 6;
    else if (!strncmp(url, "tt://", 5)) p = url + 5;
    else return -1;
    snprintf(n->name, sizeof n->name, "TrustTunnel");
    size_t pn = strlen(p);
    if (strlen(url) >= VLESS_LINK_MAX) return bad(n, "too long");
    size_t rn = 0;
    unsigned char *raw = b64url(p, pn, &rn);
    if (!raw) return bad(n, "not base64url");
    struct tt_in in;
    memset(&in, 0, sizeof in);
    in.v6 = 1;
    in.upstream = 1;
    in.prof = 0xFF;
    size_t off = 0;
    int rc = 0;
    while (off < rn) {
        uint64_t tag, len;
        if (varint(raw, rn, &off, &tag) || varint(raw, rn, &off, &len)) { rc = bad(n, "truncated"); break; }
        if (len > rn - off) { rc = bad(n, "truncated"); break; }
        if ((rc = take(&in, tag, raw + off, (size_t)len, n))) break;
        off += (size_t)len;
    }
    if (!rc) {
        if (in.sub.set && (in.sub.n < 8 || memcmp(in.sub.p, "https://", 8))) rc = bad(n, "subscription URL is not https");
        else if (!in.sub.set && (!in.host.n || !in.naddr || !in.user.n || !in.pass.n))
            rc = bad(n, "a required field is missing");
        else if (in.sub.set && (!in.host.n || !in.naddr || !in.user.n || !in.pass.n)) rc = refuse(n, TT_SUB);
        else rc = fill(n, &in);
    }
    free(raw);
    return rc;
}

static size_t tt_var(unsigned char *o, size_t v) {
    if (v < 64) { o[0] = (unsigned char)v; return 1; }
    if (v < 16384) { o[0] = (unsigned char)(0x40 | v >> 8); o[1] = (unsigned char)v; return 2; }
    o[0] = (unsigned char)(0x80 | v >> 24);
    o[1] = (unsigned char)(v >> 16);
    o[2] = (unsigned char)(v >> 8);
    o[3] = (unsigned char)v;
    return 4;
}

static size_t tt_tlv(unsigned char *o, unsigned tag, const void *v, size_t n) {
    size_t k = tt_var(o, tag);
    k += tt_var(o + k, n);
    memcpy(o + k, v, n);
    return k + n;
}

char *tt_link_build(const struct vless_node *n) {
    if (n->proto != VLESS_PROTO_TT || !n->auth || !n->tt_addrs || !n->vcn || n->tt_ulen > strlen(n->auth))
        return NULL;
    size_t cn = n->tt_ca ? strlen(n->tt_ca) : 0;
    size_t cap = 64 + 3 * sizeof n->sni + strlen(n->auth) + 2 * strlen(n->tt_addrs) + 8 * TT_ADDRS_MAX +
                 sizeof n->name + (n->tt_crp ? strlen(n->tt_crp) : 0) + (n->tt_crk ? strlen(n->tt_crk) : 0) + cn;
    unsigned char *b = malloc(cap);
    char *cert = cn ? malloc(cn) : NULL;
    if (!b || (cn && !cert)) { free(b); free(cert); return NULL; }
    static const unsigned char ver = 2, no = 0, yes = 1;
    char host[2 * sizeof n->sni + 2];
    if (n->tt_sni_set || !strcmp(n->sni, n->vcn)) snprintf(host, sizeof host, "%s", n->vcn);
    else snprintf(host, sizeof host, "%s|%s", n->sni, n->vcn);
    size_t k = tt_tlv(b, 0x00, &ver, 1);
    k += tt_tlv(b + k, 0x01, host, strlen(host));
    k += tt_tlv(b + k, 0x05, n->auth, n->tt_ulen);
    k += tt_tlv(b + k, 0x06, n->auth + n->tt_ulen + 1, strlen(n->auth + n->tt_ulen + 1));
    for (const char *a = n->tt_addrs; *a;) {
        size_t l = strcspn(a, "\n");
        k += tt_tlv(b + k, 0x02, a, l);
        a += l + (a[l] != 0);
    }
    if (n->tt_crp && n->tt_crp[0]) k += tt_tlv(b + k, 0x0B, n->tt_crp, strlen(n->tt_crp));
    if (n->tt_crk && n->tt_crk[0]) k += tt_tlv(b + k, 0x0F, n->tt_crk, strlen(n->tt_crk));
    if (n->tt_prof != 0xFF) k += tt_tlv(b + k, 0x10, &n->tt_prof, 1);
    if (n->tt_sni_set) k += tt_tlv(b + k, 0x03, n->sni, strlen(n->sni));
    if (!n->tt_v6) k += tt_tlv(b + k, 0x04, &no, 1);
    if (n->allow_insecure) k += tt_tlv(b + k, 0x07, &yes, 1);
    if (n->tt_antidpi) k += tt_tlv(b + k, 0x0A, &yes, 1);
    if (cn) k += tt_tlv(b + k, 0x08, cert, b64_decode(n->tt_ca, cn, cert, cn));
    if (n->tt_name_set) k += tt_tlv(b + k, 0x0C, n->name, strlen(n->name));
    free(cert);
    char *e = b64enc(b, k, 1);
    free(b);
    if (!e) return NULL;
    char *out = malloc(strlen(e) + 7);
    if (out) { memcpy(out, "tt://?", 6); memcpy(out + 6, e, strlen(e) + 1); }
    free(e);
    return out;
}

void vless_node_hosts(const struct vless_node *n, void (*fn)(void *ud, const char *host, uint16_t port), void *ud) {
    const struct vless_node *d = vless_dl(n);
    if (!n->tt_addrs) fn(ud, n->host, n->port);
    if (d) fn(ud, d->host, d->port);
    for (const char *p = n->tt_addrs; p && *p;) {
        size_t k = strcspn(p, "\n");
        struct span a = { (const unsigned char *)p, k, 1 };
        char h[sizeof n->host];
        uint16_t port;
        if (addr_split(&a, h, sizeof h, &port)) fn(ud, h, port);
        p += k + (p[k] != 0);
    }
}
