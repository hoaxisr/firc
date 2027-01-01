#include <arpa/inet.h>
#include <stdio.h>
#include <string.h>
#include <strings.h>

#include "transport.h"
#include "xconn.h"

#define GR_DATA 8192
#define GR_OVER 8
#define GR_TAG  0x0a
#define GR_PING_WAIT_S 15

static int put(char *out, size_t cap, size_t *at, const char *s, size_t n) {
    if (*at + n >= cap) return H2_ETOOBIG;
    memcpy(out + *at, s, n);
    *at += n;
    out[*at] = '\0';
    return 0;
}

static int escape(char *out, size_t cap, size_t *at, const char *s, size_t n) {
    static const char hx[] = "0123456789ABCDEF";
    int rc = 0;
    for (size_t i = 0; i < n && !rc; i++) {
        unsigned char c = (unsigned char)s[i];
        if ((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') ||
            (c && strchr("-_.~$&+=:@", c))) {
            rc = put(out, cap, at, s + i, 1);
        } else {
            const char e[3] = { '%', hx[c >> 4], hx[c & 15] };
            rc = put(out, cap, at, e, 3);
        }
    }
    return rc;
}

static int path_of(const char *service, int multi, char *out, size_t cap) {
    size_t at = 0;
    int rc = put(out, cap, &at, "/", 1);
    if (service[0] != '/') {
        const char *name = multi ? "/TunMulti" : "/Tun";
        if (!rc) rc = escape(out, cap, &at, service, strlen(service));
        return rc ? rc : put(out, cap, &at, name, strlen(name));
    }
    const char *last = strrchr(service, '/');
    for (const char *p = service + 1; p < last && !rc;) {
        const char *e = strchr(p, '/');
        rc = escape(out, cap, &at, p, (size_t)(e - p));
        if (!rc) rc = put(out, cap, &at, "/", 1);
        p = e + 1;
    }
    if (last == service && !rc) rc = put(out, cap, &at, "/", 1);
    const char *name = last + 1, *bar = strchr(name, '|');
    if (multi && bar) {
        name = bar + 1;
        bar = strchr(name, '|');
    }
    return rc ? rc : escape(out, cap, &at, name, bar ? (size_t)(bar - name) : strlen(name));
}

static int is_ip(const char *host) {
    unsigned char a[16];
    return inet_pton(AF_INET, host, a) == 1 || inet_pton(AF_INET6, host, a) == 1;
}

static int authority_of(const struct tr_node *n, char *out, size_t cap) {
    const int reality = !tr_plain(n->security) && !strcmp(n->security, "reality");
    const char *a = NULL;
    if (n->http_host && n->http_host[0]) a = n->http_host;
    else if (!tr_plain(n->security) && !reality && n->sni && n->sni[0]) a = n->sni;
    else if (!reality && !is_ip(n->host)) a = n->host;
    char lit[160];
    int k = a ? snprintf(out, cap, "%s", a)
              : snprintf(out, cap, "%s:%u", tr_host_literal(n->host, lit, sizeof lit), (unsigned)n->port);
    return k < 0 || (size_t)k >= cap ? H2_ETOOBIG : 0;
}

static int agent_of(const char *h, char *out, size_t cap) {
    out[0] = '\0';
    while (h && *h) {
        size_t n = strcspn(h, "\n");
        if (n > 11 && !strncasecmp(h, "User-Agent:", 11)) {
            const char *v = h + 11, *e = h + n;
            while (v < e && (*v == ' ' || *v == '\t')) v++;
            while (e > v && (e[-1] == ' ' || e[-1] == '\t')) e--;
            size_t at = 0;
            return put(out, cap, &at, v, (size_t)(e - v));
        }
        h += n + (h[n] == '\n');
    }
    return 0;
}

int gr_side(struct xh_side *s, const struct tr_node *n) {
    memset(s, 0, sizeof *s);
    s->plain = (uint8_t)tr_plain(n->security);
    s->browser = (uint8_t)tr_browser(n);
    s->opts.xmux.set = 1;
    s->opts.xmux.max_conns = (struct xm_range){ 1, 1 };
    s->opts.h2.ping_ns = n->grpc_ping ? n->grpc_ping * INT64_C(1000000000) : -1;
    s->opts.h2.ping_wait_ns = (n->grpc_wait ? n->grpc_wait : GR_PING_WAIT_S) * INT64_C(1000000000);
    s->opts.h2.stream = n->grpc_win;
    int rc = authority_of(n, s->authority, sizeof s->authority);
    if (!rc) rc = agent_of(n->headers, s->agent, sizeof s->agent);
    return rc ? rc : path_of(n->service, n->mode && !strcmp(n->mode, "multi"), s->base_path, sizeof s->base_path);
}

void gr_request(const struct xh_side *s, struct h2_req *r, struct h2_field f[2]) {
    memset(r, 0, sizeof *r);
    r->authority = s->authority;
    r->path = s->base_path;
    r->method = "POST";
    r->content_type = "application/grpc";
    r->body_len = -1;
    r->plain = s->plain;
    r->no_encoding = 1;
    r->look = s->agent[0] ? xh_ua_look(s->agent, strlen(s->agent)) : h2m_browser(s->browser)->look;
    f[0] = (struct h2_field){ "te", "trailers" };
    f[1] = (struct h2_field){ "user-agent", s->agent };
    r->fields = f;
    r->fields_n = s->agent[0] && r->look == H2L_NONE ? 2 : 1;
}

static size_t head_of(unsigned char h[GR_OVER], size_t n) {
    size_t k = 6;
    h[0] = 0;
    h[5] = GR_TAG;
    for (size_t v = n; ; v >>= 7) {
        h[k++] = (unsigned char)(v >= 128 ? (v & 0x7f) | 0x80 : v);
        if (v < 128) break;
    }
    put32(h + 1, (uint32_t)(k - 5 + n));
    return k;
}

int gr_write(struct transport *t, const unsigned char *d, size_t n) {
    struct xc_q q = { 0 };
    int rc = 0;
    if (!n) return 0;
    for (size_t off = 0; off < n && !rc;) {
        unsigned char h[GR_OVER];
        size_t k = n - off < GR_DATA ? n - off : GR_DATA;
        if (xc_q_push(&q, h, head_of(h, k)) || xc_q_push(&q, d + off, k)) rc = TR_EIO;
        off += k;
    }
    if (!rc) rc = xh_send_q(t, &q);
    xc_q_drop(&q);
    return rc;
}

int gr_unwrap(struct grpc_de *de, unsigned char *d, size_t n, size_t *out_n) {
    size_t o = 0;
    *out_n = 0;
    for (size_t i = 0; i < n;) {
        if (de->skip) {
            size_t k = de->skip < n - i ? de->skip : n - i;
            de->skip = (uint8_t)(de->skip - k);
            i += k;
        } else if (de->field) {
            unsigned char b = d[i++];
            if (de->shift == 63 && b > 1) return TR_EGRPC;
            de->left |= (uint64_t)(b & 0x7f) << de->shift;
            de->shift = (uint8_t)(de->shift + 7);
            de->field = b >> 7;
        } else if (de->left) {
            size_t k = de->left < n - i ? (size_t)de->left : n - i;
            memmove(d + o, d + i, k);
            de->left -= k;
            o += k;
            i += k;
        } else if (d[i] == 0) {
            de->skip = 4;
            i++;
        } else if (d[i] == GR_TAG) {
            de->field = 1;
            de->shift = 0;
            i++;
        } else {
            return TR_EGRPC;
        }
    }
    *out_n = o;
    return 0;
}

int gr_read(struct transport *t, unsigned char *d, size_t cap, size_t *got) {
    size_t n = 0;
    *got = 0;
    int rc = tr_xhttp.read(t, d, cap, &n);
    if (!rc && (rc = gr_unwrap(&t->xh.f.de, d, n, got))) t->xh.f.end = rc;
    return rc;
}

long gr_room(struct transport *t) {
    long r = tr_xhttp.room(t), rest = r % (GR_DATA + GR_OVER) - GR_OVER;
    return r / (GR_DATA + GR_OVER) * GR_DATA + (rest > 0 ? rest : 0);
}
