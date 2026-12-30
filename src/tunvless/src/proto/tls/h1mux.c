#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>

#include "h1mux.h"
#include "ua.h"

enum { RX_IDLE, RX_HEAD, RX_SIZE, RX_CHUNK, RX_CRLF, RX_TRAIL, RX_BODY, RX_CLOSE, RX_SKIP };
enum { TX_DONE, TX_KNOWN, TX_CHUNKED };

struct h1m {
    uint8_t rx, tx, first, close, chunked, sized, crs;
    int status;
    int64_t left, tx_left;
    uint32_t budget, piece;
    size_t line_n;
    char line[128];
};

static int live(const struct h2m *m) { return m->st_cap && (m->st[0].state & H2M_ST_LIVE); }

static int die(struct h2m *m, int rc) {
    if (!m->dead) m->dead = rc;
    return m->dead;
}

static int out(struct h2m *m, const void *d, size_t n, unsigned flags) {
    int rc = m->cb.out(m->cb.ctx, d, n, flags);
    return rc ? die(m, rc) : 0;
}

static int text(struct h2m *m, const char *s, unsigned flags) { return out(m, s, strlen(s), flags); }

int h1m_start(struct h2m *m, const struct h2m_cb *cb, const struct h2m_conf *c) {
    memset(m, 0, sizeof *m);
    m->cb = *cb;
    m->conf = c;
    m->day = ua_day();
    m->st = calloc(1, sizeof *m->st);
    m->h1 = calloc(1, sizeof *m->h1);
    if (!m->st || !m->h1) {
        h2m_free(m);
        return H2_EIO;
    }
    m->st_cap = 1;
    m->next_sid = 1;
    m->peer_max_streams = m->peer_max_set = m->peer_settings_seen = 1;
    m->peer_max_frame = DEFAULT_MAX_FRAME;
    m->send_win_conn = m->send_win_top = m->peer_init_win = H1_WINDOW;
    return 0;
}

static const char *spelled(const char *name) {
    static const char *const own[] = { "DNT", "Sec-CH-UA", "Sec-CH-UA-Mobile", "Sec-CH-UA-Platform" };
    for (size_t i = 0; i < sizeof own / sizeof *own; i++)
        if (!strcasecmp(name, own[i])) return own[i];
    return NULL;
}

static int letter(const char *name, const char *own, size_t i) {
    if (own) return (unsigned char)own[i];
    int c = (unsigned char)name[i];
    return c >= 'a' && c <= 'z' && (!i || name[i - 1] == '-') ? c - ('a' - 'A') : c;
}

static int name_cmp(const char *a, const char *b) {
    const char *oa = spelled(a), *ob = spelled(b);
    size_t i = 0;
    while (a[i] && b[i] && letter(a, oa, i) == letter(b, ob, i)) i++;
    return letter(a, oa, i) - letter(b, ob, i);
}

static int field(struct h2m *m, const char *name, const char *value) {
    const char *own = spelled(name);
    char b[64];
    size_t k = 0;
    int rc = 0;
    for (size_t i = 0; name[i] && !rc; i++) {
        b[k++] = (char)letter(name, own, i);
        if (k == sizeof b) {
            rc = out(m, b, k, 0);
            k = 0;
        }
    }
    if (!rc && k) rc = out(m, b, k, 0);
    if (!rc) rc = text(m, ": ", 0);
    if (!rc) rc = text(m, value, 0);
    return rc ? rc : text(m, "\r\n", 0);
}

static int asked(const struct h2_req *r, const char *name) {
    for (size_t i = 0; i < r->fields_n; i++)
        if (!strcasecmp(r->fields[i].name, name)) return 1;
    return 0;
}

static int cookies(struct h2m *m, const struct h2_req *r) {
    const char *lead = "Cookie: ";
    int rc = 0;
    for (size_t i = 0; i < r->fields_n && !rc; i++) {
        if (strcasecmp(r->fields[i].name, "cookie")) continue;
        rc = text(m, lead, 0);
        if (!rc) rc = text(m, r->fields[i].value, 0);
        lead = "; ";
    }
    return rc ? rc : text(m, "\r\n", 0);
}

int h1m_open(struct h2m *m, const struct h2w_list *l, const struct h2_req *r) {
    struct h1m *h = m->h1;
    const struct h2_field *f[H2W_FIELDS_MAX];
    size_t n = 0;
    const char *ua = NULL, *len = NULL;
    int own_gzip = asked(r, "accept-encoding");
    for (size_t i = 0; i < l->n; i++) {
        const char *name = l->f[i].name;
        if (name[0] == ':') continue;
        if (!strcmp(name, "user-agent")) ua = l->f[i].value;
        else if (!strcmp(name, "content-length")) len = l->f[i].value;
        else if (strcmp(name, "accept-encoding") || own_gzip) f[n++] = &l->f[i];
    }
    for (size_t i = 1; i < n; i++) {
        const struct h2_field *x = f[i];
        size_t j = i;
        for (; j && name_cmp(f[j - 1]->name, x->name) > 0; j--) f[j] = f[j - 1];
        f[j] = x;
    }
    const int chunked = !r->end_stream && r->body_len < 0;
    int rc = text(m, r->method, 0);
    if (!rc) rc = text(m, " ", 0);
    if (!rc) rc = text(m, r->path, 0);
    if (!rc) rc = text(m, " HTTP/1.1\r\nHost: ", 0);
    if (!rc) rc = text(m, r->authority, 0);
    if (!rc) rc = text(m, "\r\nUser-Agent: ", 0);
    if (!rc) rc = text(m, !ua || !strcmp(ua, "Go-http-client/2.0") ? "Go-http-client/1.1" : ua, 0);
    if (!rc) rc = text(m, "\r\n", 0);
    if (!rc && chunked) rc = text(m, "Transfer-Encoding: chunked\r\n", 0);
    if (!rc && !chunked && len) rc = field(m, "content-length", len);
    int cookie = 0;
    for (size_t i = 0; i < n && !rc; i++) {
        if (strcmp(f[i]->name, "cookie")) rc = field(m, f[i]->name, f[i]->value);
        else if (!cookie++) rc = cookies(m, r);
    }
    if (!rc && !r->packet) {
        if (!own_gzip && !asked(r, "range") && strcmp(r->method, "HEAD")) rc = text(m, "Accept-Encoding: gzip\r\n", 0);
        if (!rc) rc = text(m, "Connection: close\r\n", 0);
    }
    const int bare = r->end_stream || r->body_len <= 0;
    if (!rc) rc = text(m, "\r\n", bare ? H2M_END : 0);
    if (rc) return rc;
    struct h2m_stream *s = &m->st[0];
    s->sid = m->next_sid;
    s->send_win = H1_WINDOW;
    s->in = (struct h2m_in){ 0 };
    s->state = (uint8_t)(H2M_ST_LIVE | (r->end_stream ? H2M_ST_LOCAL_END : 0));
    m->next_sid += 2;
    m->open_n = 1;
    h->tx = r->end_stream ? TX_DONE : chunked ? TX_CHUNKED : TX_KNOWN;
    h->tx_left = r->body_len > 0 ? r->body_len : 0;
    h->rx = RX_HEAD;
    h->first = 1;
    h->budget = H1_HEAD_MAX;
    h->line_n = 0;
    h->crs = 0;
    return 0;
}

static int sent(struct h2m *m) {
    if (m->up_end) m->h1->tx = TX_DONE;
    return 0;
}

int h1m_send_begin(struct h2m *m, size_t n, int end) {
    struct h1m *h = m->h1;
    struct h2m_stream *s = &m->st[0];
    if (!live(m)) return H2_ERESET;
    if ((s->state & H2M_ST_LOCAL_END) || m->up_left) return H2_EPROTO;
    if (n >= H1_WINDOW) return H2_ETOOBIG;
    if (h->tx == TX_KNOWN && ((int64_t)n > h->tx_left || (end && (int64_t)n != h->tx_left))) return H2_EPROTO;
    if (end) s->state |= H2M_ST_LOCAL_END;
    m->up_left = (uint32_t)n;
    m->up_end = end ? 1 : 0;
    h->piece = 0;
    if (h->tx == TX_KNOWN) h->tx_left -= (int64_t)n;
    if (n) return 0;
    if (end && h->tx == TX_CHUNKED) {
        int rc = text(m, "0\r\n\r\n", H2M_END);
        if (rc) return rc;
    }
    return sent(m);
}

static int chunk(struct h2m *m, const unsigned char *d, size_t k, size_t *took) {
    struct h1m *h = m->h1;
    int rc = 0;
    if (!h->piece) {
        char b[16];
        h->piece = m->up_left < H1_CHUNK ? m->up_left : H1_CHUNK;
        rc = out(m, b, (size_t)snprintf(b, sizeof b, "%x\r\n", (unsigned)h->piece), 0);
    }
    if (k > h->piece) k = h->piece;
    if (!rc) rc = out(m, d, k, H2M_PAY);
    *took = k;
    m->up_left -= (uint32_t)k;
    h->piece -= (uint32_t)k;
    if (rc || h->piece) return rc;
    return text(m, m->up_left || !m->up_end ? "\r\n" : "\r\n0\r\n\r\n", H2M_END);
}

int h1m_send_put(struct h2m *m, const unsigned char *d, size_t k) {
    if (k > m->up_left) return H2_EPROTO;
    if (!k) return 0;
    int rc = 0;
    if (m->h1->tx != TX_CHUNKED) {
        m->up_left -= (uint32_t)k;
        rc = out(m, d, k, H2M_PAY | (m->up_left ? 0 : H2M_END));
    }
    for (size_t took; m->h1->tx == TX_CHUNKED && k && !rc; d += took, k -= took) rc = chunk(m, d, k, &took);
    return rc || m->up_left ? rc : sent(m);
}

static void retire(struct h2m *m) {
    if (m->goaway) return;
    m->goaway = 1;
    m->goaway_last = m->next_sid - 2;
    m->cb.goaway(m->cb.ctx, m->goaway_last, 0);
}

static void drop_slot(struct h2m *m) {
    m->st[0].state = 0;
    m->open_n = 0;
}

int h1m_reset(struct h2m *m) {
    struct h1m *h = m->h1;
    if (!live(m)) return H2_ERESET;
    int rc = h->tx == TX_CHUNKED && !m->up_left ? text(m, "0\r\n\r\n", H2M_END) : 0;
    h->tx = TX_DONE;
    h->rx = RX_SKIP;
    m->up_left = 0;
    drop_slot(m);
    retire(m);
    return rc;
}

static int finish(struct h2m *m) {
    struct h1m *h = m->h1;
    const struct h2m_in in = { 0 };
    int cut = h->tx != TX_DONE;
    h->rx = h->close || cut ? RX_SKIP : RX_IDLE;
    h->tx = TX_DONE;
    m->up_left = 0;
    m->answered++;
    if (h->rx == RX_SKIP) retire(m);
    drop_slot(m);
    m->cb.end(m->cb.ctx, 0, 0, &in);
    return 0;
}

static const char *value_of(const char *line, const char *name) {
    size_t n = strlen(name);
    if (strncasecmp(line, name, n) || line[n] != ':') return NULL;
    line += n + 1;
    return line + strspn(line, " \t");
}

static int number(const char *s, int base, int64_t *v) {
    int64_t x = 0;
    size_t i = 0;
    for (;; i++) {
        int c = (unsigned char)s[i], d;
        if (c >= '0' && c <= '9') d = c - '0';
        else if (base == 16 && c >= 'a' && c <= 'f') d = c - 'a' + 10;
        else if (base == 16 && c >= 'A' && c <= 'F') d = c - 'A' + 10;
        else break;
        if (x > (INT64_MAX - d) / base) return -1;
        x = x * base + d;
    }
    if (!i) return -1;
    i += strspn(s + i, " \t");
    if (s[i] && !(base == 16 && s[i] == ';')) return -1;
    *v = x;
    return 0;
}

static int has_token(const char *v, const char *tok) {
    size_t n = strlen(tok);
    while (*v) {
        v += strspn(v, " \t,");
        size_t k = strcspn(v, " \t,");
        if (k == n && !strncasecmp(v, tok, n)) return 1;
        v += k;
    }
    return 0;
}

static int status_line(struct h1m *h) {
    const char *l = h->line;
    if (strncmp(l, "HTTP/1.", 7) || l[7] < '0' || l[7] > '9' || l[8] != ' ') return H2_EPROTO;
    int v = 0;
    for (int i = 9; i < 12; i++) {
        if (l[i] < '0' || l[i] > '9') return H2_EPROTO;
        v = v * 10 + (l[i] - '0');
    }
    if (l[12] && l[12] != ' ') return H2_EPROTO;
    if (v < 100) return H2_EPROTO;
    h->status = v;
    h->close = l[7] == '0';
    h->chunked = h->sized = 0;
    h->left = 0;
    return 0;
}

static int header_line(struct h1m *h, int cut) {
    const char *v;
    if (cut && (value_of(h->line, "transfer-encoding") || value_of(h->line, "content-length"))) return H2_EPROTO;
    if ((v = value_of(h->line, "transfer-encoding"))) {
        if (h->chunked || strcasecmp(v, "chunked")) return H2_EPROTO;
        h->chunked = 1;
    } else if ((v = value_of(h->line, "content-length"))) {
        int64_t n;
        if (number(v, 10, &n) || (h->sized && n != h->left)) return H2_EPROTO;
        h->sized = 1;
        h->left = n;
    } else if ((v = value_of(h->line, "connection"))) {
        if (cut || has_token(v, "close")) h->close = 1;
    }
    return 0;
}

static int head_end(struct h2m *m) {
    struct h1m *h = m->h1;
    h->first = 1;
    h->budget = H1_HEAD_MAX;
    if (h->status < 200 && h->status != 101) return 0;
    int none = h->status == 204 || h->status == 304;
    if (!none && !h->chunked && !h->sized) h->close = 1;
    h->rx = none ? RX_HEAD : h->chunked ? RX_SIZE : h->sized ? RX_BODY : RX_CLOSE;
    if (h->close) retire(m);
    m->cb.status(m->cb.ctx, 0, h->status);
    if (m->dead || !live(m)) return m->dead;
    return none || (h->rx == RX_BODY && !h->left) ? finish(m) : 0;
}

static int line_done(struct h2m *m) {
    struct h1m *h = m->h1;
    size_t n = h->line_n;
    h->line_n = 0;
    size_t k = n < sizeof h->line ? n : sizeof h->line - 1;
    while (k && (h->line[k - 1] == ' ' || h->line[k - 1] == '\t')) k--;
    h->line[k] = '\0';
    if (h->rx == RX_SIZE) {
        if (number(h->line, 16, &h->left)) return H2_EPROTO;
        h->rx = h->left ? RX_CHUNK : RX_TRAIL;
        h->budget = H1_HEAD_MAX;
        return 0;
    }
    if (h->rx == RX_TRAIL) return n ? 0 : finish(m);
    if (h->first) {
        h->first = 0;
        return status_line(h);
    }
    return n ? header_line(h, n >= sizeof h->line) : head_end(m);
}

static int line_byte(struct h2m *m, char c) {
    struct h1m *h = m->h1;
    if (!h->budget--) return H2_ETOOBIG;
    if (c == '\n') {
        h->crs = 0;
        return line_done(m);
    }
    if (h->crs) {
        if (h->line_n < sizeof h->line) h->line[h->line_n] = '\r';
        h->line_n++;
        h->crs = 0;
    }
    if (c == '\r') {
        h->crs = 1;
        return 0;
    }
    if (h->line_n < sizeof h->line) h->line[h->line_n] = c;
    h->line_n++;
    return 0;
}

int h1m_feed(struct h2m *m, const unsigned char *d, size_t n) {
    struct h1m *h = m->h1;
    for (size_t p = 0; p < n && !m->dead;) {
        int rc = 0;
        switch (h->rx) {
            case RX_SKIP: return 0;
            case RX_IDLE: rc = H2_EPROTO; break;
            case RX_CRLF:
                if (d[p] != (h->crs ? '\n' : '\r')) {
                    rc = H2_EPROTO;
                    break;
                }
                p++;
                h->crs = !h->crs;
                if (!h->crs) h->rx = RX_SIZE;
                break;
            case RX_CHUNK:
            case RX_BODY:
            case RX_CLOSE: {
                size_t k = n - p;
                if (h->rx != RX_CLOSE) {
                    if ((int64_t)k > h->left) k = (size_t)h->left;
                    h->left -= (int64_t)k;
                }
                const unsigned char *at = d + p;
                p += k;
                m->cb.data(m->cb.ctx, 0, at, k);
                if (m->dead || h->rx == RX_SKIP || h->rx == RX_CLOSE || h->left) break;
                if (h->rx == RX_CHUNK) h->rx = RX_CRLF;
                else rc = finish(m);
                break;
            }
            default: rc = line_byte(m, (char)d[p++]);
        }
        if (rc) return die(m, rc);
    }
    return m->dead;
}

int h2m_eof(struct h2m *m) {
    if (!m->h1 || m->dead || m->h1->rx != RX_CLOSE) return 0;
    finish(m);
    return 1;
}
