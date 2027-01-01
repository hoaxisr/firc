#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdlib.h>
#include <string.h>

#include "transport.h"
#include "tscratch.h"
#include "wsinfl.h"

enum { WS_OP_BINARY = 2, WS_OP_CLOSE = 8, WS_OP_PING = 9, WS_OP_PONG = 10 };

#define WS_CTL_MAX 125
#define WS_RECORD 16384
#define WS_HEAD 16
#define WS_HEAD_ALONE 1000
#define WS_QMAX (256 * 1024)

struct ws_scratch {
    _Alignas(unsigned long) unsigned char b[WS_HEAD + WS_RECORD];
};

typedef unsigned long word __attribute__((may_alias));
struct loose { word w; } __attribute__((packed, may_alias));

void tr_ws_mask(unsigned char *out, const unsigned char *in, size_t n, const unsigned char key[4], size_t phase) {
    unsigned char kb[sizeof(word)];
    size_t i = 0;
    for (; i < n && (uintptr_t)(out + i) % sizeof(word); i++) out[i] = in[i] ^ key[(phase + i) & 3];
    for (size_t j = 0; j < sizeof(kb); j++) kb[j] = key[(phase + i + j) & 3];
    const word k = ((const struct loose *)(const void *)kb)->w;
    for (; n - i >= sizeof(word); i += sizeof(word))
        *(word *)(void *)(out + i) = ((const struct loose *)(const void *)(in + i))->w ^ k;
    for (; i < n; i++) out[i] = in[i] ^ key[(phase + i) & 3];
}

static size_t ws_head(unsigned char out[14], int op, size_t n, const unsigned char key[4]) {
    size_t h = 2;
    out[0] = (unsigned char)(0x80 | op);
    if (n > 65535) {
        out[1] = 0x80 | 127;
        for (int i = 0; i < 8; i++) out[h++] = (unsigned char)((uint64_t)n >> (56 - 8 * i));
    } else if (n > 125) {
        out[1] = 0x80 | 126;
        out[h++] = (unsigned char)(n >> 8);
        out[h++] = (unsigned char)n;
    } else {
        out[1] = (unsigned char)(0x80 | n);
    }
    memcpy(out + h, key, 4);
    return h + 4;
}

static void ws_ctl(struct ws_rx *r) {
    if (r->op == WS_OP_PING) {
        r->pong_due = 1;
        r->pong_n = r->ctl_n;
        memcpy(r->pong, r->ctl, r->ctl_n);
    } else if (r->op == WS_OP_CLOSE) {
        r->closed = 1;
        r->close_code = r->comp ? 1006 : r->ctl_n >= 2 ? (uint16_t)((r->ctl[0] << 8) | r->ctl[1]) : 1000;
    }
}

static void ws_frame_end(struct ws_rx *r) {
    r->in_payload = 0;
    if (r->op > WS_OP_BINARY) ws_ctl(r);
    else r->tail = r->comp && r->fin;
}

static int ws_frame_begin(struct ws_rx *r) {
    unsigned b0 = r->hdr[0], op = b0 & 0x0f, l7 = r->hdr[1] & 0x7f;
    size_t h = 2;
    r->left = l7;
    if (l7 >= 126) {
        r->left = 0;
        for (size_t end = l7 == 126 ? 4 : 10; h < end; h++) r->left = (r->left << 8) | r->hdr[h];
    }
    r->masked = r->hdr[1] >> 7;
    if (r->masked) memcpy(r->mask, r->hdr + h, 4);
    r->phase = 0;
    r->hdr_n = 0;
    r->op = (uint8_t)op;
    r->ctl_n = 0;
    r->in_payload = 1;
    if (op > WS_OP_BINARY) {
        if (r->left > WS_CTL_MAX) return TR_EWSFRAME;
    } else {
        r->fin = (uint8_t)(b0 >> 7);
        if (op && r->comp) return TR_EWSFRAME;
        if (op && (b0 & 0x40)) {
            if (!r->infl && !(r->infl = wsinfl_new())) return TR_EIO;
            if (wsinfl_begin(r->infl)) return TR_EIO;
            r->comp = 1;
        }
    }
    if (!r->left) ws_frame_end(r);
    return 0;
}

static size_t ws_head_need(const struct ws_rx *r) {
    if (r->hdr_n < 2) return 2;
    unsigned l7 = r->hdr[1] & 0x7f;
    return 2 + (l7 == 126 ? 2 : l7 == 127 ? 8 : 0) + (r->hdr[1] & 0x80 ? 4 : 0);
}

static int ws_held(const struct ws_rx *r) { return r->more || r->tail; }

static int ws_unhold(struct ws_rx *r, unsigned char *out, size_t cap, size_t *k) {
    size_t used;
    int rc = r->tail ? wsinfl_finish(r->infl, out, cap, k) : wsinfl_run(r->infl, NULL, 0, &used, out, cap, k);
    if (r->tail && rc != 1) r->comp = 0;
    r->tail = r->tail && rc == 1;
    r->more = rc == 1;
    return rc < 0 ? TR_EWSFRAME : 0;
}

static int ws_payload(struct ws_rx *r, const unsigned char *in, size_t n, unsigned char *out, size_t cap,
                      size_t *used, size_t *k) {
    size_t take = n < r->left ? n : (size_t)r->left;
    int rc = 0;
    *k = 0;
    if (r->op > WS_OP_BINARY) {
        out = r->ctl + r->ctl_n;
        r->ctl_n = (uint8_t)(r->ctl_n + take);
    } else if (!r->comp) {
        if (take > cap) take = cap;
        *k = take;
    }
    if (r->op <= WS_OP_BINARY && r->comp) {
        unsigned char plain[256];
        if (r->masked) {
            if (take > sizeof(plain)) take = sizeof(plain);
            tr_ws_mask(plain, in, take, r->mask, r->phase);
            in = plain;
        }
        rc = wsinfl_run(r->infl, in, take, &take, out, cap, k);
        r->more = rc == 1;
    } else if (r->masked) {
        tr_ws_mask(out, in, take, r->mask, r->phase);
    } else {
        memcpy(out, in, take);
    }
    *used = take;
    r->left -= take;
    r->phase = (uint8_t)((r->phase + take) & 3);
    if (!r->left) ws_frame_end(r);
    return rc < 0 ? TR_EWSFRAME : 0;
}

int tr_ws_parse(struct ws_rx *r, const unsigned char *in, size_t n, unsigned char *out, size_t cap,
                size_t *out_n, size_t *used) {
    size_t i = 0, o = 0;
    int rc = 0;
    while (!rc && !r->closed) {
        size_t eaten = 0, k = 0;
        if (ws_held(r)) {
            if (o == cap) break;
            rc = ws_unhold(r, out + o, cap - o, &k);
        } else if (i == n) {
            break;
        } else if (r->in_payload) {
            if (r->op <= WS_OP_BINARY && o == cap) break;
            rc = ws_payload(r, in + i, n - i, out + o, cap - o, &eaten, &k);
        } else {
            r->hdr[r->hdr_n++] = in[i];
            eaten = 1;
            if (r->hdr_n == ws_head_need(r)) rc = ws_frame_begin(r);
        }
        i += eaten;
        o += k;
    }
    *out_n = o;
    *used = r->closed ? n : i;
    return rc;
}

static int mask_key(unsigned char key[4]) {
    static __thread unsigned char pool[256];
    static __thread unsigned left;
    if (left < 4) {
        if (tr_h1_random(pool, sizeof(pool)) != 0) return -1;
        left = sizeof(pool);
    }
    memcpy(key, pool + sizeof(pool) - left, 4);
    left -= 4;
    return 0;
}

static int ws_send(struct transport *t, int op, const unsigned char *d, size_t n) {
    struct h1_state *s = &t->h1;
    struct ws_scratch *w = ts_get(TS_WS, sizeof(*w));
    unsigned char key[4], head[14];
    if (s->wr_closed) return TR_ECLOSED;
    if (!w || mask_key(key) != 0) return TR_EIO;
    unsigned char *body = w->b + WS_HEAD;
    size_t h = ws_head(head, op, n, key), off = 0;
    memcpy(body - h, head, h);
    s->wr_closed = 1;
    if (s->firefox && n > WS_HEAD_ALONE) {
        int rc = tr_link_write(&t->link, body - h, h);
        if (rc) return rc;
        h = 0;
    }
    do {
        size_t take = n - off < WS_RECORD - h ? n - off : WS_RECORD - h;
        tr_ws_mask(body, d + off, take, key, off);
        int rc = tr_link_write(&t->link, body - h, h + take);
        if (rc) return rc;
        off += take;
        h = 0;
    } while (off < n);
    s->wr_closed = op == WS_OP_CLOSE;
    return 0;
}

static int ws_answer(struct transport *t) {
    struct ws_rx *r = &t->h1.rx;
    if (r->closed) {
        (void)ws_send(t, WS_OP_CLOSE, r->ctl, r->ctl_n);
        return 0;
    }
    if (!r->pong_due) return 0;
    r->pong_due = 0;
    return ws_send(t, WS_OP_PONG, r->pong, r->pong_n);
}

static int ws_open(struct transport *t, const struct tr_node *n, int timeout_s) {
    return tr_h1_upgrade(t, n, 1, timeout_s);
}

static int q_push(struct h1_state *s, const unsigned char *d, size_t n) {
    size_t need = (size_t)s->q_n + 4 + n;
    if (need > WS_QMAX) return H2_EWINDOW;
    if (need > s->q_cap) {
        size_t cap = s->q_cap ? s->q_cap : 8192;
        while (cap < need) cap *= 2;
        unsigned char *q = realloc(s->q, cap);
        if (!q) return TR_EIO;
        s->q = q;
        s->q_cap = (uint32_t)cap;
    }
    unsigned char *p = s->q + s->q_n;
    p[0] = (unsigned char)(n >> 24); p[1] = (unsigned char)(n >> 16);
    p[2] = (unsigned char)(n >> 8);  p[3] = (unsigned char)n;
    memcpy(p + 4, d, n);
    s->q_n = (uint32_t)need;
    return 0;
}

static int q_flush(struct transport *t) {
    struct h1_state *s = &t->h1;
    size_t off = 0;
    int rc = 0;
    while (!rc && off + 4 <= s->q_n) {
        const unsigned char *p = s->q + off;
        size_t n = ((size_t)p[0] << 24) | ((size_t)p[1] << 16) | ((size_t)p[2] << 8) | p[3];
        rc = ws_send(t, WS_OP_BINARY, p + 4, n);
        off += 4 + n;
    }
    free(s->q);
    s->q = NULL;
    s->q_n = s->q_cap = 0;
    return rc;
}

static int ws_write(struct transport *t, const unsigned char *d, size_t n) {
    struct h1_state *s = &t->h1;
    if (!n && s->phase != H1_DEFER) return 0;
    if (s->phase == H1_OPEN) return ws_send(t, WS_OP_BINARY, d, n);
    if (s->phase == H1_WAIT) return q_push(s, d, n);
    int early = n <= s->ed;
    int rc = early ? 0 : q_push(s, d, n);
    if (rc) return rc;
    s->resp = calloc(1, sizeof(*s->resp));
    if (!s->resp) return TR_EIO;
    rc = tr_h1_send(t, 1, early ? d : NULL, n);
    if (rc) return rc;
    s->phase = H1_WAIT;
    return 0;
}

static int ws_link_read(struct transport *t, const unsigned char **in, size_t *n) {
    if (!t->link.plain) return tls13_read_ref(&t->link.tls, in, n);
    struct ws_scratch *w = ts_get(TS_WS, sizeof(*w));
    if (!w) return TR_EIO;
    ssize_t k = tr_lk_recv(&t->link, w->b, sizeof(w->b), 0);
    if (k < 0 && errno == EINTR) return 0;
    if (k <= 0) return tr_lk_err(&t->link, k);
    *in = w->b;
    *n = (size_t)k;
    return 0;
}

static int ws_read_stash(struct transport *t, unsigned char *d, size_t cap, size_t *got) {
    struct h1_state *s = &t->h1;
    size_t used = 0;
    int rc = tr_ws_parse(&s->rx, s->stash ? s->stash + s->stash_off : NULL, s->stash_n - s->stash_off, d, cap, got,
                         &used);
    s->stash_off += (uint32_t)used;
    if (s->stash_off == s->stash_n) tr_h1_free(t);
    return rc;
}

static int ws_read_link(struct transport *t, unsigned char *d, size_t cap, size_t *got) {
    struct h1_state *s = &t->h1;
    const unsigned char *in = NULL;
    size_t n = 0, used = 0;
    int rc = ws_link_read(t, &in, &n);
    if (rc || !n) return rc;
    if (s->phase == H1_DEFER) return TR_EWSFRAME;
    if (s->phase == H1_WAIT) {
        rc = tr_h1_lazy(t, 1, in, n, &used);
        if (rc <= 0) return rc;
        rc = tr_h1_keep(t, in + used, n - used);
        if (!rc) rc = q_flush(t);
        return rc || !s->stash ? rc : ws_read_stash(t, d, cap, got);
    }
    rc = tr_ws_parse(&s->rx, in, n, d, cap, got, &used);
    return rc ? rc : tr_h1_keep(t, in + used, n - used);
}

static int ws_read(struct transport *t, unsigned char *d, size_t cap, size_t *got) {
    struct ws_rx *r = &t->h1.rx;
    int rc = 0;
    if (!r->closed) {
        rc = t->h1.stash || ws_held(r) ? ws_read_stash(t, d, cap, got) : ws_read_link(t, d, cap, got);
        if (!rc) rc = ws_answer(t);
    }
    if (rc || !r->closed || *got) return rc;
    return r->close_code == 1000 ? TR_ECLOSED : TR_EWSCLOSE;
}

static int ws_pending(const struct transport *t) {
    return t->h1.stash || ws_held(&t->h1.rx) || t->h1.rx.closed;
}

static void ws_close(struct transport *t) {
    struct h1_state *s = &t->h1;
    if (s->upgraded && !s->wr_closed && t->link.fd >= 0) {
        int fl = fcntl(t->link.fd, F_GETFL, 0);
        if (fl >= 0 && fcntl(t->link.fd, F_SETFL, fl | O_NONBLOCK) == 0) (void)ws_send(t, WS_OP_CLOSE, NULL, 0);
    }
    wsinfl_free(s->rx.infl);
    s->rx.infl = NULL;
    tr_h1_free(t);
}

const struct transport_ops tr_ws = {
    .name = "ws", .alpn = "http/1.1", .zc = 0,
    .open = ws_open, .write = ws_write, .read = ws_read,
    .close = ws_close, .pending = ws_pending,
};
