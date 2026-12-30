#define _GNU_SOURCE
#include <arpa/inet.h>
#include <stddef.h>
#include <stdio.h>
#include <pthread.h>
#include <stdlib.h>
#include <string.h>
#include <sys/epoll.h>

#include "ttdial.h"
#include "sublink.h"
#include "xconn.h"
#include "client.h"
#include "svcget.h"
#include "ratelog.h"

#define LOG_W "tunvless[warn]: "

#define TT_TICK_MS 1000
#define TT_WAIT_MS 10000
#define TT_AUTH_MAX 768
#define NO_LINK 0xFF
#define TT_UOWNER 0xFFFE
#define TT_COWNER 0xFFFD
#define TT_SESS 3
#define TT_SESS_CONNS 8
#define TT_CHECK_MS 30000
#define TT_CHECK_TMO 7000
#define TT_ALIVE_MS 5000
#define TT_ALIVE_N 64
#define TT_BACK_N 8
#define TT_BACK_MS 1000
#define TT_BACK_MAX 10000
#define TT_UHDR 40u
#define TT_UMAX ((65535u - 8) + 40 - 4)
#define TT_QN 64
#define TT_QBYTES (64u * 1024)
#define TT_APP "trusttunnel_client"

enum { S_NONE, S_OPEN, S_WAIT, S_STREAM, S_END };

static const uint16_t TT_ID[5] = { 0x1, 0x2, 0x3, 0x4, 0x5 };
static const uint32_t TT_VAL[5] = { 65536, 0, 1000, 131072, 16384 };
static const struct h2m_conf TT_H2 = {
    .set_id = TT_ID, .set_val = TT_VAL, .set_n = 5, .conn_inc = 8388608 - 65535, .stream_win = 131072,
    .table = 65536, .end_data = 1, .no_ping = 1, .stream_max = 4194304,
};

struct tt_dg { struct tt_dg *next; uint16_t n; struct udp_snd from; unsigned char d[]; };

struct tl {
    struct xconn *x;
    const struct vless_node *node;
    struct tt_sess *head;
    struct xs u, chk;
    uint64_t used_ms, chk_at, chk_last, chk_rx;
    uint32_t gen, uleft;
    uint8_t used, dialing, watched, in, out, gone, auth, uh_n, ukeep, chk_ok, active;
    unsigned char uh[TT_UHDR];
    struct tt_sess *uto;
    uint16_t upay_n;
    unsigned char *upay;
};

static __thread struct tl g_l[MUX_TT_LINKS];
static __thread struct mux_host g_h;
static __thread uint64_t g_now, g_tick;
static __thread uint8_t g_ticked;
static __thread char g_why[160];
static __thread struct { const void *node; uint64_t until, step; } g_back[TT_BACK_N];

static unsigned back_at(const void *node) {
    unsigned k = 0;
    for (unsigned i = 0; i < TT_BACK_N; i++) {
        if (g_back[i].node == node) return i;
        if (g_back[i].until < g_back[k].until) k = i;
    }
    if (g_back[k].node != node) {
        g_back[k].node = node;
        g_back[k].until = g_back[k].step = 0;
    }
    return k;
}

static void back_fail(const void *node) {
    unsigned k = back_at(node);
    uint64_t st = g_back[k].step ? g_back[k].step * 13 / 10 : TT_BACK_MS;
    g_back[k].step = st > TT_BACK_MAX ? TT_BACK_MAX : st;
    g_back[k].until = g_now + g_back[k].step;
}

static void back_ok(const void *node) {
    unsigned k = back_at(node);
    g_back[k].until = g_back[k].step = 0;
}

static int back_on(const void *node) {
    for (unsigned i = 0; i < TT_BACK_N; i++)
        if (g_back[i].node == node) return g_now < g_back[i].until;
    return 0;
}
static unsigned char g_src4[16], g_src6[16];
static pthread_mutex_t g_alive_mu = PTHREAD_MUTEX_INITIALIZER;
static struct { const void *node; uint64_t at; } g_alive[TT_ALIVE_N];

static void alive_put(const void *node) {
    uint64_t now = tr_mono_ms();
    pthread_mutex_lock(&g_alive_mu);
    unsigned k = 0;
    for (unsigned i = 0; i < TT_ALIVE_N; i++) {
        if (g_alive[i].node == node) { k = i; break; }
        if (g_alive[i].at < g_alive[k].at) k = i;
    }
    g_alive[k].node = node;
    g_alive[k].at = now;
    pthread_mutex_unlock(&g_alive_mu);
}

static int alive_fresh(const void *node) {
    uint64_t now = tr_mono_ms();
    int ok = 0;
    pthread_mutex_lock(&g_alive_mu);
    for (unsigned i = 0; i < TT_ALIVE_N && !ok; i++)
        ok = g_alive[i].node == node && now - g_alive[i].at < TT_ALIVE_MS;
    pthread_mutex_unlock(&g_alive_mu);
    return ok;
}

void tt_udp_source(uint32_t v4_be, const unsigned char v6[16]) {
    memcpy(g_src4, &v4_be, 4);
    memcpy(g_src6, v6, 16);
}

static unsigned idx(const struct tl *l) { return (unsigned)(l - g_l); }

static void wake(const struct tt_sess *s, unsigned what, int rc) {
    if (g_h.wake) g_h.wake(g_h.arg, s->owner, what, rc);
}

static struct tl *link_of(const struct tt_sess *s) {
    if (s->li >= MUX_TT_LINKS) return NULL;
    struct tl *l = &g_l[s->li];
    return l->used && l->gen == s->lgen ? l : NULL;
}

static void list_add(struct tl *l, struct tt_sess *s) {
    s->prev = NULL;
    s->next = NULL;
    struct tt_sess **p = &l->head;
    while (*p) {
        s->prev = *p;
        p = &(*p)->next;
    }
    *p = s;
    s->li = (uint8_t)idx(l);
    s->lgen = l->gen;
}

static void list_del(struct tl *l, struct tt_sess *s) {
    if (s->prev) s->prev->next = s->next;
    else if (l->head == s) l->head = s->next;
    if (s->next) s->next->prev = s->prev;
    s->prev = s->next = NULL;
    s->li = NO_LINK;
}

static void unwatch(struct tl *l) {
    if (l->watched && g_h.watch) g_h.watch(g_h.idx_base + idx(l), l->x->link.fd, 0);
    l->watched = l->in = l->out = 0;
}

static void link_free(struct tl *l) {
    unwatch(l);
    for (struct tt_sess *s = l->head; s;) {
        struct tt_sess *n = s->next;
        s->prev = s->next = NULL;
        s->li = NO_LINK;
        s = n;
    }
    xconn_free(l->x);
    free(l->upay);
    uint32_t gen = l->gen + 1;
    memset(l, 0, sizeof *l);
    l->gen = gen;
}

static void link_check(struct tl *l) {
    if (l->used && !l->dialing && !l->head && (l->gone || l->x->state == XC_DEAD)) link_free(l);
}

static void end_wait(struct tl *l, struct tt_sess *s, int rc) {
    list_del(l, s);
    s->st = S_END;
    s->why_rc = rc;
    wake(s, XW_DONE, rc);
}

static void fail_waiting(struct tl *l, int rc) {
    for (struct tt_sess *s = l->head; s;) {
        struct tt_sess *n = s->next;
        if (s->st == S_WAIT) end_wait(l, s, rc);
        s = n;
    }
}

static int usable(const struct tl *l) {
    return l->used && !l->dialing && !l->gone && l->x->state == XC_LIVE && !l->x->retired && !l->x->h2.goaway;
}

static size_t b64(const unsigned char *p, size_t n, char *o) {
    static const char a[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    size_t k = 0;
    for (size_t i = 0; i < n; i += 3) {
        uint32_t x = (uint32_t)p[i] << 16 | (i + 1 < n ? (uint32_t)p[i + 1] << 8 : 0) | (i + 2 < n ? p[i + 2] : 0);
        o[k++] = a[x >> 18 & 63];
        o[k++] = a[x >> 12 & 63];
        o[k++] = i + 1 < n ? a[x >> 6 & 63] : '=';
        o[k++] = i + 2 < n ? a[x & 63] : '=';
    }
    o[k] = 0;
    return k;
}

static int fields_open(struct xconn *x, const struct vless_node *node, const char *authority, const char *ua,
                       uint16_t owner, struct xs *out) {
    char auth[TT_AUTH_MAX];
    const char *cred = node->auth ? node->auth : "";
    size_t cn = strlen(cred);
    if (cn > (sizeof auth - 7) / 4 * 3) return TT_EAUTH;
    memcpy(auth, "Basic ", 6);
    b64((const unsigned char *)cred, cn, auth + 6);
    const struct h2_field f[4] = {
        { ":method", "CONNECT" },
        { ":authority", authority },
        { "user-agent", ua },
        { "proxy-authorization", auth },
    };
    return xs_open_fields(x, f, 4, owner, out);
}

static int stream_open(struct xconn *x, const struct vless_node *node, struct tt_sess *s) {
    char authority[sizeof s->host + 10];
    int v6 = strchr(s->host, ':') != NULL;
    snprintf(authority, sizeof authority, "%s%s%s:%u", v6 ? "[" : "", s->host, v6 ? "]" : "", s->port);
    return fields_open(x, node, authority, "Linux " TT_APP, s->owner, &s->s);
}

static int open_stream(struct tl *l, struct tt_sess *s) {
    int rc = stream_open(l->x, l->node, s);
    if (rc == 0) {
        s->st = S_STREAM;
        l->used_ms = g_now;
    }
    return rc;
}

static void q_drop(struct tt_sess *s) {
    while (s->qh) {
        struct tt_dg *d = s->qh;
        s->qh = d->next;
        free(d);
    }
    s->qt = NULL;
    s->qn = 0;
    s->qbytes = 0;
}

static int sender_v4(const unsigned char *a) {
    for (int i = 0; i < 12; i++)
        if (a[i]) return 0;
    return 1;
}

static void q_put(struct tt_sess *s, const unsigned char *h, const unsigned char *d, size_t n) {
    if (s->qn >= TT_QN || s->qbytes + n > TT_QBYTES) return;
    struct tt_dg *g = malloc(sizeof *g + n);
    if (!g) return;
    g->next = NULL;
    g->n = (uint16_t)n;
    if (sender_v4(h + 4)) {
        memset(&g->from.a, 0, sizeof g->from.a);
        memcpy(g->from.a.b, h + 16, 4);
        g->from.v6 = 0;
    } else {
        g->from.v6 = (uint8_t)fk_from_v6(&g->from.a, h + 4);
    }
    g->from.port = (uint16_t)(h[20] << 8 | h[21]);
    g->from.has = g->from.port != 0;
    memcpy(g->d, d, n);
    if (s->qt) s->qt->next = g;
    else s->qh = g;
    s->qt = g;
    s->qn++;
    s->qbytes += (uint32_t)n;
    if (s->qn == 1) wake(s, XW_READ, 0);
}

static void udp_end(struct tl *l, int rc) {
    for (struct tt_sess *s = l->head; s; s = s->next)
        if (s->udp && s->st == S_STREAM && !s->uend) {
            s->uend = 1;
            s->why_rc = rc;
            wake(s, XW_READ, 0);
        }
    if (l->u.x) xs_close(&l->u);
    l->uh_n = 0;
    l->uleft = 0;
}

static int udp_open(struct tl *l) {
    if (l->u.x) return 0;
    if (!l->upay && !(l->upay = malloc(UDP_DGRAM_MAX))) return TR_EIO;
    l->uh_n = 0;
    l->uleft = 0;
    return fields_open(l->x, l->node, "_udp2", "Linux _udp2", TT_UOWNER, &l->u);
}

static void put_addr(unsigned char *o, const unsigned char *a, int v6) {
    if (v6) memcpy(o, a, 16);
    else {
        memset(o, 0, 12);
        memcpy(o + 12, a, 4);
    }
}

static struct tt_sess *udp_flow(struct tl *l, const unsigned char *h) {
    union fk_addr from;
    int v4 = sender_v4(h + 4), map4 = !v4 && !fk_from_v6(&from, h + 4);
    uint16_t sp = (uint16_t)(h[20] << 8 | h[21]), dp = (uint16_t)(h[38] << 8 | h[39]);
    unsigned char me[2][16];
    put_addr(me[0], g_src4, 0);
    put_addr(me[1], g_src6, 1);
    struct tt_sess *shared = NULL;
    for (struct tt_sess *s = l->head; s; s = s->next) {
        unsigned char a[16];
        put_addr(a, s->dst, s->v6);
        if (!s->udp || s->st != S_STREAM || s->uend || s->wport != dp || memcmp(h + 22, me[s->v6], 16)) continue;
        if (s->shared) {
            if (!shared && (s->v6 == !v4 || map4)) shared = s;
        } else if (s->v6 == !v4 && s->port == sp && !memcmp(a, h + 4, 16)) {
            return s;
        }
    }
    return shared;
}

static void udp_feed(struct tl *l, const unsigned char *p, size_t n) {
    while (n) {
        if (l->uh_n < TT_UHDR) {
            size_t k = TT_UHDR - l->uh_n < n ? TT_UHDR - l->uh_n : n;
            memcpy(l->uh + l->uh_n, p, k);
            l->uh_n = (uint8_t)(l->uh_n + k);
            p += k;
            n -= k;
            if (l->uh_n < TT_UHDR) return;
            uint32_t len = (uint32_t)l->uh[0] << 24 | (uint32_t)l->uh[1] << 16 | (uint32_t)l->uh[2] << 8 | l->uh[3];
            l->uleft = len >= TT_UHDR - 4 && len <= TT_UMAX ? len - (TT_UHDR - 4) : 0;
            l->uto = len >= TT_UHDR - 4 && len <= TT_UMAX ? udp_flow(l, l->uh) : NULL;
            l->ukeep = l->uto && l->uleft <= UDP_DGRAM_MAX;
            l->upay_n = 0;
            if (l->uleft) continue;
            if (l->uto && l->ukeep && len == TT_UHDR - 4) q_put(l->uto, l->uh, l->upay, 0);
            l->uh_n = 0;
            continue;
        }
        size_t k = l->uleft < n ? l->uleft : n;
        if (l->ukeep) memcpy(l->upay + l->upay_n, p, k);
        l->upay_n = (uint16_t)(l->upay_n + (l->ukeep ? k : 0));
        l->uleft -= (uint32_t)k;
        p += k;
        n -= k;
        if (l->uleft) continue;
        if (l->ukeep && l->uto) q_put(l->uto, l->uh, l->upay, l->upay_n);
        l->uh_n = 0;
    }
}

static void udp_drain(struct tl *l) {
    if (!l->u.x) return;
    unsigned char b[XC_CHUNK];
    for (;;) {
        size_t got = 0;
        int rc = xs_read(&l->u, b, sizeof b, &got);
        if (got) udp_feed(l, b, got);
        int st = xs_status(&l->u);
        if (rc || (st && st != 200)) {
            udp_end(l, l->auth ? TT_EAUTH : st && st != 200 ? TT_EUDP : rc);
            return;
        }
        if (!got) return;
    }
}

static int udp_go(struct tl *l, struct tt_sess *s) {
    int rc = udp_open(l);
    if (rc) return rc;
    s->st = S_STREAM;
    l->used_ms = g_now;
    return 0;
}

static void serve(struct tl *l) {
    for (struct tt_sess *s = l->head; s && usable(l);) {
        struct tt_sess *n = s->next;
        if (s->st == S_WAIT && s->udp) {
            int rc = udp_go(l, s);
            if (rc == H2_EFULL) return;
            if (rc) end_wait(l, s, rc);
            else wake(s, XW_DONE, 0);
        } else if (s->st == S_WAIT) {
            int rc = open_stream(l, s);
            if (rc == H2_EFULL) return;
            if (rc) end_wait(l, s, rc);
        }
        s = n;
    }
}

static void link_dead(struct tl *l, int rc) {
    if (!l->chk_ok && !l->gone) back_fail(l->node);
    unwatch(l);
    fail_waiting(l, rc);
    udp_end(l, rc);
    for (struct tt_sess *s = l->head; s; s = s->next)
        if (!s->udp && s->st == S_STREAM && s->s.x) {
            s->why_rc = rc;
            wake(s, xs_status(&s->s) ? XW_READ : XW_DONE, rc);
        }
    l->gone = 1;
    link_check(l);
}

static void auth_check(struct tl *l) {
    if (l->auth) return;
    int bad = l->x->goaway_code == 0x64 || (l->u.x && xs_status(&l->u) == 407) ||
              (l->chk.x && xs_status(&l->chk) == 407);
    for (struct tt_sess *s = l->head; s && !bad; s = s->next)
        bad = s->st == S_STREAM && s->s.x && xs_status(&s->s) == 407;
    if (!bad) return;
    l->auth = 1;
    l->x->retired = 1;
    if (g_h.seen) g_h.seen(&l->x->ref, TT_EAUTH, 0);
    for (unsigned i = 0; i < MUX_TT_LINKS; i++) {
        struct tl *o = &g_l[i];
        if (o == l || !o->used || o->node != l->node || o->auth) continue;
        o->auth = 1;
        if (o->dialing) continue;
        o->x->retired = 1;
        if (o->x->state == XC_LIVE) xconn_fail(o->x, TT_EAUTH);
    }
}

static void check_send(struct tl *l) {
    if (l->chk.x || !usable(l)) return;
    if (fields_open(l->x, l->node, "_check", "Linux unknown", TT_COWNER, &l->chk)) return;
    l->chk_at = g_now;
    l->chk_rx = l->x->last_rx_ms;
    l->active = 0;
    xconn_flush(l->x);
}

static void check_done(struct tl *l) {
    if (!l->chk.x) return;
    int st = xs_status(&l->chk), end = xs_end(&l->chk);
    if (st == 200) {
        xs_close(&l->chk);
        l->chk_ok = 1;
        l->chk_last = g_now;
        alive_put(l->node);
        back_ok(l->node);
        return;
    }
    int bad = (st && st != 200) || (end && end != H2_ERESET);
    if (!bad && g_now - l->chk_at >= TT_CHECK_TMO) {
        if (l->x->last_rx_ms > l->chk_rx) {
            xs_close(&l->chk);
            l->chk_ok = 1;
            l->chk_last = g_now;
            alive_put(l->node);
            return;
        }
        bad = 1;
    }
    if (!bad) return;
    xs_close(&l->chk);
    l->chk_ok = 0;
    if (!l->auth) xconn_fail(l->x, TT_ECHECK);
}

static void after(struct tl *l) {
    struct xconn *x = l->x;
    if (x->state != XC_DIALING) auth_check(l);
    if (x->state == XC_DEAD) {
        link_dead(l, l->auth ? TT_EAUTH : x->rc ? x->rc : TR_EIO);
        return;
    }
    if (x->state != XC_LIVE) return;
    udp_drain(l);
    check_done(l);
    if (x->state != XC_LIVE) {
        link_dead(l, x->rc ? x->rc : TT_ECHECK);
        return;
    }
    if (x->retired || x->h2.goaway) {
        fail_waiting(l, l->auth ? TT_EAUTH : XC_EGOAWAY);
        l->gone = 1;
    }
    serve(l);
    if (!l->chk_last && !l->chk.x) check_send(l);
    if (!l->head && l->gone) {
        link_free(l);
        return;
    }
    uint8_t out = xconn_wants_out(x) ? 1 : 0, in = xconn_wants_in(x) ? 1 : 0;
    if (l->watched && out == l->out && in == l->in) return;
    unsigned ev = (in ? EPOLLIN : 0u) | (out ? EPOLLOUT : 0u);
    if (g_h.watch && !g_h.watch(g_h.idx_base + idx(l), x->link.fd, ev ? ev : EPOLLHUP)) {
        l->watched = 1;
        l->out = out;
        l->in = in;
        return;
    }
    xconn_fail(x, TR_EIO);
    link_dead(l, TR_EIO);
}

static struct tl *slot_for_link(void) {
    struct tl *lru = NULL;
    for (unsigned i = 0; i < MUX_TT_LINKS; i++) {
        struct tl *l = &g_l[i];
        if (!l->used) return l;
        if (!l->dialing && !l->head && (!lru || l->used_ms < lru->used_ms)) lru = l;
    }
    if (lru) link_free(lru);
    return lru;
}

static int stale(const struct tl *l) { return g_h.stale && g_h.stale(&l->x->ref); }

static int fits(const struct tl *l, const struct vless_node *n) {
    return l->used && l->node == n && !l->gone && !l->auth && l->x->state != XC_DEAD && !l->x->retired && !stale(l);
}

static unsigned conns(const struct tl *l) {
    unsigned c = 0;
    for (const struct tt_sess *s = l->head; s; s = s->next) c++;
    return c;
}

static struct tl *link_new(const struct vless_node *n, const struct xc_ref *ref) {
    struct tl *l = slot_for_link();
    if (!l || !g_h.submit) return NULL;
    struct tr_node tn;
    sl_tr_node(n, &tn);
    struct xconn *x = xconn_new_conf(&tn, -1, 1, &TT_H2);
    if (!x) return NULL;
    if (ref) x->ref = *ref;
    if (g_h.submit(x, &x->done)) {
        xconn_free(x);
        return NULL;
    }
    uint32_t gen = l->gen;
    memset(l, 0, sizeof *l);
    l->gen = gen;
    l->used = l->dialing = 1;
    l->x = x;
    l->node = n;
    l->used_ms = g_now;
    return l;
}

static void wport_pick(struct tl *l, struct tt_sess *s) {
    s->wport = s->sport;
    for (unsigned tries = 0; tries < 65536; tries++) {
        int clash = 0;
        for (struct tt_sess *o = l->head; o && !clash; o = o->next)
            clash = o != s && o->udp && o->v6 == s->v6 && o->wport == s->wport &&
                    (o->shared || s->shared || (o->port == s->port && !memcmp(o->dst, s->dst, 16)));
        if (!clash) return;
        s->wport = (uint16_t)(s->wport + 1 ? s->wport + 1 : 1);
    }
}

static int m_attach(const void *ctx, void *sess, uint16_t owner, const struct xc_ref *ref) {
    struct tt_sess *s = sess;
    s->owner = owner;
    s->until = g_now + (g_h.wait_ms ? g_h.wait_ms : TT_WAIT_MS);
    struct tl *l = NULL, *least = NULL;
    unsigned k = 0, lc = 0;
    for (unsigned i = 0; i < MUX_TT_LINKS && !l; i++) {
        struct tl *o = &g_l[i];
        if (!fits(o, ctx)) continue;
        k++;
        unsigned c = conns(o);
        if (c < TT_SESS_CONNS) l = o;
        else if (!least || c < lc) {
            least = o;
            lc = c;
        }
    }
    if (!l && !least && back_on(ctx)) return TT_EBACK;
    if (!l && k < TT_SESS) l = link_new(ctx, ref);
    if (!l) l = least;
    if (!l) return TT_ELINKS;
    list_add(l, s);
    s->st = S_WAIT;
    if (s->udp) wport_pick(l, s);
    if (usable(l)) serve(l);
    if (s->udp && s->st == S_STREAM) return XA_READY;
    return s->st == S_END ? s->why_rc : XA_WAIT;
}

static int m_dial(const void *ctx, void *link, int timeout_s) {
    (void)ctx;
    return xconn_dial(link, timeout_s);
}

static void adopt(struct tl *l, uint64_t now) {
    l->dialing = 0;
    struct xconn *x = l->x;
    if (xconn_adopt(x, now)) {
        link_dead(l, x->rc ? x->rc : TR_EIO);
        return;
    }
    l->used_ms = now;
    after(l);
    if (!l->used || l->x != x || x->state != XC_LIVE) return;
    xconn_io(x, EPOLLIN, now);
    after(l);
}

static void m_host(const struct mux_host *h) {
    if (h) g_h = *h;
    else memset(&g_h, 0, sizeof g_h);
}

static int m_event(unsigned i, uint32_t ev) {
    if (i >= MUX_TT_LINKS) return 0;
    struct tl *l = &g_l[i];
    if (!l->used || l->dialing || l->x->state != XC_LIVE) return 0;
    xconn_io(l->x, ev, g_now);
    after(l);
    return 0;
}

static int deadlines(struct tl *l, uint64_t now) {
    int due = 0;
    for (struct tt_sess *s = l->head; s;) {
        struct tt_sess *n = s->next;
        int waiting = s->st == S_WAIT || (s->st == S_STREAM && s->s.x && !xs_status(&s->s) && !xs_failed(&s->s));
        if (waiting && now >= s->until) {
            if (s->st == S_STREAM) xs_close(&s->s);
            end_wait(l, s, TT_ETIME);
        } else if (waiting) {
            int ms = (int)(s->until - now);
            if (!due || ms < due) due = ms;
        }
        s = n;
    }
    return due;
}

static void tick(uint64_t now) {
    for (unsigned i = 0; i < MUX_TT_LINKS; i++) {
        struct tl *l = &g_l[i];
        if (!l->used || l->dialing || l->x->state != XC_LIVE) continue;
        if ((xconn_tick(l->x, now) == XC_IDLE || stale(l)) && !l->head) {
            link_free(l);
            continue;
        }
        if (stale(l)) l->x->retired = 1;
        if ((l->active || l->head) && !l->chk.x && now - l->chk_last >= TT_CHECK_MS) check_send(l);
        if (l->chk_ok && !l->auth && (now - l->chk_last < TT_CHECK_MS + TT_CHECK_TMO || now - l->x->last_rx_ms < TT_CHECK_MS))
            alive_put(l->node);
        after(l);
    }
}

static void teardown(void) {
    for (unsigned i = 0; i < MUX_TT_LINKS; i++) {
        struct tl *l = &g_l[i];
        if (!l->used || (l->dialing && !__atomic_load_n(&l->x->done, __ATOMIC_ACQUIRE))) continue;
        link_free(l);
    }
    g_ticked = 0;
    memset(g_back, 0, sizeof g_back);
}

static int m_pass(uint64_t now, int phase) {
    g_now = now;
    if (phase == MUXP_EXIT) {
        teardown();
        return 0;
    }
    int due = 0;
    for (unsigned i = 0; i < MUX_TT_LINKS; i++) {
        struct tl *l = &g_l[i];
        if (!l->used) continue;
        if (l->dialing) {
            if (phase == MUXP_EARLY && __atomic_load_n(&l->x->done, __ATOMIC_ACQUIRE)) adopt(l, now);
            else if (phase == MUXP_LATE) {
                int d = deadlines(l, now);
                if (d && (!due || d < due)) due = d;
            }
            continue;
        }
        if (phase == MUXP_LATE) {
            int d = deadlines(l, now);
            if (d && (!due || d < due)) due = d;
        }
        if (l->x->state == XC_LIVE) {
            l->x->now_ms = now;
            if (phase == MUXP_LATE) xconn_flush(l->x);
        }
        after(l);
        if (phase == MUXP_LATE && l->used) link_check(l);
    }
    if (phase == MUXP_LATE && (!g_ticked || now >= g_tick + TT_TICK_MS)) {
        g_ticked = 1;
        g_tick = now;
        tick(now);
    }
    return due;
}

static int m_cut(const void *sess) {
    const struct tt_sess *s = sess;
    int e = s->udp ? (s->uend ? s->why_rc : 0) : s->st == S_STREAM && s->s.x ? xs_end(&s->s) : s->st == S_END ? s->why_rc : 0;
    if (!e || e == H2_ERESET || e == H2_ESTATUS || e == TT_EUDP) return 0;
    return e == XC_EGOAWAY || e == XC_EREFUSED ? 2 : 1;
}

static int m_busy(void) {
    int n = 0;
    for (unsigned i = 0; i < MUX_TT_LINKS; i++)
        n += g_l[i].used && g_l[i].dialing && !__atomic_load_n(&g_l[i].x->done, __ATOMIC_ACQUIRE);
    return n;
}

static void m_dropped(void *link) {
    for (unsigned i = 0; i < MUX_TT_LINKS; i++) {
        struct tl *l = &g_l[i];
        if (!l->used || l->x != link) continue;
        fail_waiting(l, TR_ECLOSED);
        link_free(l);
        return;
    }
    xconn_free(link);
}

static int m_shares(const void *ctx) {
    (void)ctx;
    return 1;
}

static const char *d_peer(const void *ctx) { return ((const struct vless_node *)ctx)->host; }

static void d_describe(const void *ctx, char *out, size_t n) {
    const struct vless_node *node = ctx;
    snprintf(out, n, "%s (%s:%u trusttunnel)", node->name, node->host, node->port);
}

static const char *d_strerror(int rc) {
    switch (rc) {
    case TT_EAUTH: return "authentication or connection limit (the node answered 407)";
    case TT_ELINKS: return "no room for another TrustTunnel session on this loop";
    case TT_EUDP: return "the node refused UDP";
    case TT_ETIME: return "the node did not answer the CONNECT in time";
    case TT_ECHECK: return "the session failed its health check";
    case TT_EBACK: return "the node's last session failed; a new one opens shortly";
    case XC_EGOAWAY: return "the node closed the session";
    case H2_ESTATUS: return "the node refused the CONNECT";
    case TR_ENONODE: return "no live node";
    case TR_ECLOSED: return "the session was closed";
    default: return vless_strerror(rc);
    }
}

static const char *d_why(const void *sess, int rc) {
    const struct tt_sess *s = sess;
    if (rc != H2_ESTATUS || s->st != S_STREAM || !s->s.x) return d_strerror(rc);
    int st = xs_status(&s->s), w = xs_warn(&s->s);
    if (st == 407) return d_strerror(TT_EAUTH);
    if (st == 502 && w == 301) return "destination unreachable (the node answered 502, X-Warning 301)";
    if (st == 502 && w == 302) return "destination timed out (the node answered 502, X-Warning 302)";
    snprintf(g_why, sizeof g_why, "the node answered %d to the CONNECT", st);
    return g_why;
}

static void d_ck(const struct tt_sess *s, int rc, const struct vless_node *n) {
    struct ck k;
    int st = rc == H2_ESTATUS && s && s->st == S_STREAM && s->s.x ? xs_status(&s->s) : 0;
    int w = st ? xs_warn(&s->s) : 0;
    if (rc == TT_EAUTH || st == 407) ck_fill(&k, CK_TT_AUTH, NULL);
    else if (st == 502 && (w == 301 || w == 302)) ck_fill(&k, CK_TARGET_UNREACHABLE, NULL);
    else if (rc == H2_ESTATUS) ck_fill_int(&k, CK_H2_STATUS, st);
    else if (rc == TT_ETIME) ck_fill(&k, CK_TT_CONNECT_TIMEOUT, NULL);
    else if (rc == XC_EGOAWAY) ck_fill(&k, CK_CLOSED, NULL);
    else if (rc == TT_ELINKS) ck_fill(&k, CK_LOCAL, NULL);
    else transport_ck(rc, n, &k);
    ck_set(k.code, k.arg);
}

static int d_connect(const void *ctx, void *sess, int timeout_s) {
    (void)ctx;
    (void)sess;
    (void)timeout_s;
    return TT_ELINKS;
}

static void d_take(void *dst, void *src) {
    (void)dst;
    (void)src;
}

static void d_close(void *sess) {
    struct tt_sess *s = sess;
    struct tl *l = link_of(s);
    if (s->s.x) xs_close(&s->s);
    q_drop(s);
    if (l) {
        list_del(l, s);
        int udp = 0;
        for (struct tt_sess *o = l->head; o && !udp; o = o->next) udp = o->udp;
        if (!udp && l->u.x) udp_end(l, 0);
        link_check(l);
    }
    s->li = NO_LINK;
    s->st = S_NONE;
}

static void d_clear(void *sess) {
    struct tt_sess *s = sess;
    memset(s, 0, offsetof(struct tt_sess, host));
    s->li = NO_LINK;
    s->host[0] = 0;
}

static int d_fd(const void *sess) {
    (void)sess;
    return -1;
}

static int d_has_data(const void *sess) {
    const struct tt_sess *s = sess;
    if (s->udp) return s->qh || s->uend;
    return s->fin || (s->st == S_STREAM && s->s.x && xs_ready(&s->s));
}

static int d_flow_open(const void *ctx, void *sess, const struct flow_key *k, int udp, int quic) {
    (void)ctx;
    (void)quic;
    struct tt_sess *s = sess;
    d_clear(s);
    s->udp = (uint8_t)(udp != 0);
    s->shared = k->shared;
    s->v6 = k->v6;
    memcpy(s->dst, k->dst.b, 16);
    s->sport = k->sport;
    s->st = S_OPEN;
    s->port = k->dport;
    return inet_ntop(k->v6 ? AF_INET6 : AF_INET, k->dst.b, s->host, sizeof s->host) ? 0 : -1;
}

static int d_set_host(void *sess, const char *host) {
    struct tt_sess *s = sess;
    size_t n = host ? strlen(host) : 0;
    if (!n || n >= sizeof s->host) return -1;
    if (s->udp) {
        static struct ratelog said;
        unsigned held;
        char more[48];
        if (ratelog_take(&said, ratelog_now(), 60, &held))
            fprintf(stderr, LOG_W "TrustTunnel carries UDP to addresses only, a datagram to a name is dropped%s\n",
                    ratelog_more(more, sizeof more, held));
        return -1;
    }
    memcpy(s->host, host, n + 1);
    return 0;
}

static int d_send(const void *ctx, void *sess, const struct flow_key *k, int udp, const unsigned char *d, size_t n) {
    (void)ctx;
    struct tt_sess *s = sess;
    struct tl *al = link_of(s);
    if (al) al->active = 1;
    if (udp) {
        struct tl *l = link_of(s);
        if (!l || s->st != S_STREAM || s->uend || !l->u.x) return SEND_FATAL;
        static __thread unsigned char fb[TT_UHDR + 1 + sizeof TT_APP + UDP_DGRAM_MAX];
        if (s->shared) {
            if (n < TT_UHDR || n > sizeof fb || k->v6 != s->v6) return SEND_FATAL;
            memcpy(fb, d, n);
            put_addr(fb + 22, k->dst.b, k->v6);
            fb[38] = (unsigned char)(k->dport >> 8);
            fb[39] = (unsigned char)k->dport;
            d = fb;
        }
        int rc = xs_send(&l->u, d, n, 0);
        return rc == 0 ? SEND_OK : rc == H2_EWINDOW ? SEND_AGAIN : SEND_FATAL;
    }
    if (s->fin || s->st != S_STREAM || !s->s.x) return SEND_FATAL;
    if (!n) return SEND_OK;
    int rc = xs_send(&s->s, d, n, 0);
    return rc == 0 ? SEND_OK : rc == H2_EWINDOW ? SEND_AGAIN : SEND_FATAL;
}

static long d_room(const void *ctx, void *sess) {
    (void)ctx;
    struct tt_sess *s = sess;
    return s->st == S_STREAM && s->s.x && !s->fin ? xs_room(&s->s) : 0;
}

static int d_finish(const void *ctx, void *sess) {
    (void)ctx;
    struct tt_sess *s = sess;
    if (s->udp) return SEND_OK;
    if (s->st == S_STREAM && s->s.x) xs_close_code(&s->s, 0);
    s->fin = 1;
    return SEND_OK;
}

static size_t d_frame(const void *ctx, const void *sess, const unsigned char *p, size_t n, unsigned char *out,
                      size_t cap) {
    (void)ctx;
    const struct tt_sess *s = sess;
    size_t an = sizeof TT_APP - 1, fn = TT_UHDR + 1 + an + n;
    if (fn > cap || n > UDP_DGRAM_MAX) return 0;
    uint32_t len = (uint32_t)(fn - 4);
    out[0] = (unsigned char)(len >> 24);
    out[1] = (unsigned char)(len >> 16);
    out[2] = (unsigned char)(len >> 8);
    out[3] = (unsigned char)len;
    put_addr(out + 4, s->v6 ? g_src6 : g_src4, s->v6);
    out[20] = (unsigned char)(s->wport >> 8);
    out[21] = (unsigned char)s->wport;
    put_addr(out + 22, s->dst, s->v6);
    out[38] = (unsigned char)(s->port >> 8);
    out[39] = (unsigned char)s->port;
    out[40] = (unsigned char)an;
    memcpy(out + 41, TT_APP, an);
    if (n) memcpy(out + 41 + an, p, n);
    return fn;
}

static int d_read(void *sess, unsigned char *buf, size_t cap, const unsigned char **data, size_t *got) {
    struct tt_sess *s = sess;
    *data = buf;
    *got = 0;
    if (s->udp) {
        if (!s->qh) return s->uend || s->st != S_STREAM ? 1 : 0;
        *data = s->qh->d;
        *got = s->qh->n;
        return 0;
    }
    if (s->fin || s->st != S_STREAM || !s->s.x) return 1;
    int rc = xs_read(&s->s, buf, cap, got);
    return *got ? 0 : rc ? 1 : 0;
}

static int d_deliver(const void *ctx, void *sess, int udp, const unsigned char *d, size_t n, dialer_emit_fn emit,
                     void *arg) {
    (void)ctx;
    struct tt_sess *s = sess;
    struct tl *al = link_of(s);
    if (al && n) al->active = 1;
    if (!udp) return n && emit(arg, d, n) ? -1 : 0;
    if (!s->qh) return 0;
    struct tt_dg *g = s->qh;
    s->snd = g->from;
    int rc = emit(arg, d, n) ? -1 : 0;
    s->snd.has = 0;
    s->qh = g->next;
    if (!s->qh) s->qt = NULL;
    s->qn--;
    s->qbytes -= g->n;
    free(g);
    return rc;
}

static int d_sender(const void *sess, union fk_addr *a, uint8_t *v6, uint16_t *port) {
    return udp_snd_get(&((const struct tt_sess *)sess)->snd, a, v6, port);
}

const struct dialer_mux tt_mux = {
    .host = m_host, .attach = m_attach, .dial = m_dial, .event = m_event, .pass = m_pass, .cut = m_cut,
    .busy = m_busy, .dropped = m_dropped, .shares = m_shares,
};

const struct dialer_ops tt_dialer = {
    .name = "trusttunnel",
    .caps = DC_REACH | DC_NO_UDP_NAME,
    .sess_size = sizeof(struct tt_sess),
    .peer = d_peer,
    .describe = d_describe,
    .strerror = d_strerror,
    .why = d_why,
    .connect = d_connect,
    .take = d_take,
    .close = d_close,
    .clear = d_clear,
    .fd = d_fd,
    .has_data = d_has_data,
    .flow_open = d_flow_open,
    .send = d_send,
    .room = d_room,
    .finish = d_finish,
    .dgram_frame = d_frame,
    .read = d_read,
    .deliver = d_deliver,
    .set_host = d_set_host,
    .sender = d_sender,
    .mux = &tt_mux,
};

static int probe_once(const struct vless_node *n, uint64_t dl, char *why, size_t why_n, int *hs, int *ttfb,
                      const struct probe_target *tg, int *ours) {
    *ours = 0;
    struct tr_node tn;
    sl_tr_node(n, &tn);
    struct xconn *x = xconn_new_conf(&tn, -1, 0, &TT_H2);
    if (!x) {
        snprintf(why, why_n, "out of memory");
        ck_set(CK_LOCAL, NULL);
        return TR_EIO;
    }
    uint64_t t0 = tr_mono_ms(), left = dl > t0 ? dl - t0 : 0;
    int rc = xconn_dial(x, left > 1000 ? (int)((left + 999) / 1000) : 1);
    struct tt_sess s;
    memset(&s, 0, sizeof s);
    if (!rc) {
        if (hs) *hs = (int)(tr_mono_ms() - t0);
        s.port = tg->port;
        if (tg->url) snprintf(s.host, sizeof s.host, "%s", tg->host);
        else inet_ntop(tg->ip_len == 16 ? AF_INET6 : AF_INET, tg->ip, s.host, sizeof s.host);
        rc = stream_open(x, n, &s);
    }
    while (!rc && !xs_status(&s.s) && !xs_failed(&s.s) && tr_mono_ms() < dl) xs_wait(&s.s, 200);
    if (!rc && xs_status(&s.s) != 200) {
        s.st = S_STREAM;
        int st = xs_status(&s.s);
        rc = st == 407 ? TT_EAUTH : st ? H2_ESTATUS : xs_failed(&s.s) ? (x->rc ? x->rc : H2_ERESET) : TT_ETIME;
        snprintf(why, why_n, "%s", d_why(&s, rc));
        d_ck(&s, rc, n);
        *ours = rc == H2_ESTATUS || rc == TT_ETIME;
    }
    uint8_t get[PROBE_REQ_CAP];
    size_t gn = rc ? 0 : probe_request(tg, n->fp, get, sizeof get);
    if (!rc && !gn) {
        rc = H2_EIO;
        snprintf(why, why_n, "the check request does not fit");
        ck_set(CK_LOCAL, NULL);
    } else if (!rc) {
        *ours = 1;
        uint64_t t1 = tr_mono_ms();
        rc = xs_send(&s.s, get, gn, 0);
        unsigned char b[512], body[16];
        size_t bn = 0, need = probe_verdict_min(tg);
        while (!rc && bn < need && tr_mono_ms() < dl) {
            size_t got = 0;
            rc = xs_read(&s.s, b, sizeof b, &got);
            if (got && !bn && ttfb) *ttfb = (int)(tr_mono_ms() - t1);
            size_t k = got < sizeof body - bn ? got : sizeof body - bn;
            memcpy(body + bn, b, k);
            bn += k;
            if (!rc && !got) xs_wait(&s.s, 200);
        }
        if (!bn && rc && rc != TT_ETIME) {
            snprintf(why, why_n, "%s", d_why(&s, rc));
            d_ck(&s, rc, n);
        } else if (!bn) {
            rc = TT_ETIME;
            snprintf(why, why_n, "the target sent no data through the node");
            ck_set(CK_TARGET_NO_DATA, NULL);
        } else if (probe_verdict(tg, body, bn, why, why_n)) {
            rc = H2_EIO;
        } else {
            rc = 0;
            snprintf(why, why_n, "ok");
        }
    } else if (!why[0] || rc != H2_ESTATUS) {
        snprintf(why, why_n, "%s", d_strerror(rc));
        d_ck(NULL, rc, n);
    }
    if (s.s.x) xs_close(&s.s);
    xconn_free(x);
    return rc;
}

static uint64_t probe_half(uint64_t until) {
    uint64_t now = tr_mono_ms();
    return until > now ? now + (until - now) / 2 : now;
}

static int probe_set(const struct vless_node *n, uint64_t until, char *why, size_t why_n, int *hs, int *ttfb,
                     const struct probe_target *tg, size_t count, size_t *which, int *ours) {
    *which = 0;
    int rc = probe_once(n, count > 1 ? probe_half(until) : until, why, why_n, hs, ttfb, &tg[0], ours);
    if (count > 1 && (rc == TT_ETIME || rc == H2_ESTATUS)) {
        *which = 1;
        rc = probe_once(n, until, why, why_n, hs, ttfb, &tg[1], ours);
    }
    return rc;
}

static uint64_t probe_until(int timeout_s) { return tr_mono_ms() + (uint64_t)(timeout_s > 0 ? timeout_s : 8) * 1000; }

struct tfb { const struct vless_node *n; uint64_t until; int *hs, *ttfb; };

static int tt_builtin(void *u, char *why, size_t why_n, size_t *which) {
    struct tfb *f = u;
    int ours;
    if (why_n) why[0] = 0;
    return probe_set(f->n, f->until, why, why_n, f->hs, f->ttfb, PROBE_TARGETS,
                     sizeof PROBE_TARGETS / sizeof PROBE_TARGETS[0], which, &ours);
}

static int tt_probe_timed_ex(const struct vless_node *n, int timeout_s, char *why, size_t why_n,
                             int *hs, int *ttfb, int skip_alive) {
    if (hs) *hs = -1;
    if (ttfb) *ttfb = -1;
    if (why_n) why[0] = 0;
    if (!skip_alive && alive_fresh(n)) {
        snprintf(why, why_n, "ok, a live session passed its check");
        return 0;
    }
    size_t count, which;
    int ours;
    const struct probe_target *tg = probe_v4_targets(&count);
    uint64_t until = probe_until(timeout_s);
    int rc = probe_set(n, tg[0].url ? probe_half(until) : until, why, why_n, hs, ttfb, tg, count, &which, &ours);
    if (!tg[0].url) return rc;
    struct tfb f = { n, until, hs, ttfb };
    return probe_fallback(rc, ours, why, why_n, tt_builtin, &f);
}

int tt_probe_timed(const struct vless_node *n, int timeout_s, char *why, size_t why_n, int *hs, int *ttfb) {
    return tt_probe_timed_ex(n, timeout_s, why, why_n, hs, ttfb, 0);
}

int tt_probe_live(const struct vless_node *n, int timeout_s, char *why, size_t why_n, int *hs, int *ttfb) {
    return tt_probe_timed_ex(n, timeout_s, why, why_n, hs, ttfb, 1);
}

int tt_probe6(const struct vless_node *n, int timeout_s, char *why, size_t why_n) {
    if (why_n) why[0] = 0;
    if (n->tt_v6 && alive_fresh(n)) {
        snprintf(why, why_n, "ok, a live session passed its check");
        return 0;
    }
    size_t which;
    int ours;
    return probe_set(n, probe_until(timeout_s), why, why_n, NULL, NULL, PROBE6_TARGETS,
                     sizeof PROBE6_TARGETS / sizeof PROBE6_TARGETS[0], &which, &ours);
}

int tt_probe_ping(const struct vless_node *n, int v6, int timeout_s, char *why, size_t why_n, int *hs) {
    if (hs) *hs = -1;
    if (why_n) why[0] = 0;
    if (v6 && !n->tt_v6) {
        snprintf(why, why_n, "the link says the node has no IPv6");
        return TT_EUDP;
    }
    if (alive_fresh(n)) {
        snprintf(why, why_n, "ok, a live session passed its check");
        return 0;
    }
    struct tr_node tn;
    sl_tr_node(n, &tn);
    struct xconn *x = xconn_new_conf(&tn, -1, 0, &TT_H2);
    if (!x) {
        snprintf(why, why_n, "out of memory");
        ck_set(CK_LOCAL, NULL);
        return TR_EIO;
    }
    uint64_t t0 = tr_mono_ms();
    int rc = xconn_dial(x, timeout_s);
    if (!rc && hs) *hs = (int)(tr_mono_ms() - t0);
    snprintf(why, why_n, "%s", rc ? d_strerror(rc) : "ok, TLS and HTTP/2 up");
    if (rc) d_ck(NULL, rc, n);
    xconn_free(x);
    return rc;
}

struct tsvc {
    struct xconn *x;
    struct tt_sess s;
    uint64_t end;
    svc_stop_fn stop;
    void *stop_u;
};

static long tsvc_rd(void *u, unsigned char *b, size_t cap) {
    struct tsvc *t = u;
    for (;;) {
        size_t got = 0;
        int rc = xs_read(&t->s.s, b, cap, &got);
        if (got) return (long)got;
        if (rc) return xs_failed(&t->s.s) ? -1 : 0;
        if (t->stop && t->stop(t->stop_u)) return SVC_ECANCEL;
        uint64_t now = tr_mono_ms();
        if (now >= t->end) return SVC_ETIMEOUT;
        xs_wait(&t->s.s, t->end - now < 200 ? (int)(t->end - now) : 200);
    }
}

static long tsvc_wr(void *u, const unsigned char *b, size_t n) {
    struct tsvc *t = u;
    if (!n) return 0;
    for (;;) {
        if (t->stop && t->stop(t->stop_u)) return SVC_ECANCEL;
        uint64_t now = tr_mono_ms();
        if (now >= t->end) return SVC_ETIMEOUT;
        if (!t->x || t->x->state != XC_LIVE) return -1;
        if (xs_end(&t->s.s)) return -1;
        long room = xs_room(&t->s.s);
        if (room > 0) {
            size_t chunk = n < (size_t)room ? n : (size_t)room;
            int rc = xs_send(&t->s.s, b, chunk, 0);
            if (rc == 0) return (long)chunk;
            if (rc != H2_EWINDOW) return -1;
        }
        if (xconn_wait_io(t->x, t->end - now < 200 ? (int)(t->end - now) : 200)) return -1;
    }
}

static void tsvc_close(void *u) {
    struct tsvc *t = u;
    if (t->s.s.x) xs_close(&t->s.s);
    xconn_free(t->x);
    free(t);
}

static int tsvc_failed(void *u) {
    const struct tsvc *t = u;
    return t->x->state != XC_LIVE && t->x->rc != 0;
}

static size_t tsvc_unread(void *u) {
    const struct tsvc *t = u;
    return (size_t)t->x->held_n + tls13_buffered(&t->x->link.tls) + svc_fd_unread(t->x->link.fd);
}

int tt_svc_open_ex(const struct vless_node *n, const char *host, uint16_t port, uint64_t dl_ms,
                   svc_stop_fn stop, void *stop_u, int *hs_ms, struct svc_stream *out, char *why, size_t why_n) {
    if (hs_ms) *hs_ms = -1;
    if (why_n) why[0] = 0;
    if (stop && stop(stop_u)) {
        snprintf(why, why_n, "canceled");
        return SVC_ECANCEL;
    }
    uint64_t t0 = tr_mono_ms();
    if (t0 >= dl_ms) {
        snprintf(why, why_n, "no answer in time");
        ck_set(CK_TT_CONNECT_TIMEOUT, NULL);
        return SVC_ETIMEOUT;
    }
    struct tsvc *t = calloc(1, sizeof *t);
    struct tr_node tn;
    sl_tr_node(n, &tn);
    if (!t || !(t->x = xconn_new_conf(&tn, -1, 0, &TT_H2))) {
        free(t);
        snprintf(why, why_n, "out of memory");
        ck_set(CK_LOCAL, NULL);
        return -1;
    }
    t->end = dl_ms;
    t->stop = stop;
    t->stop_u = stop_u;
    uint64_t left = dl_ms - t0;
    int tmo_s = left > 1000 ? (int)((left + 999) / 1000) : 1;
    int rc = xconn_dial(t->x, tmo_s);
    if (!rc) {
        if (hs_ms) {
            int dt = (int)(tr_mono_ms() - t0);
            *hs_ms = dt > 0 ? dt : 1;
        }
        t->s.port = port;
        snprintf(t->s.host, sizeof t->s.host, "%s", host);
        rc = stream_open(t->x, n, &t->s);
    }
    if (rc) {
        snprintf(why, why_n, "%s", d_strerror(rc));
        d_ck(&t->s, rc, n);
        tsvc_close(t);
        return -1;
    }
    while (!xs_status(&t->s.s) && !xs_failed(&t->s.s) && tr_mono_ms() < t->end) {
        if (stop && stop(stop_u)) {
            snprintf(why, why_n, "canceled");
            tsvc_close(t);
            return SVC_ECANCEL;
        }
        xs_wait(&t->s.s, 200);
    }
    int st = xs_status(&t->s.s);
    if (st != 200) {
        t->s.st = S_STREAM;
        int failed = xs_failed(&t->s.s);
        int drc = st == 407 ? TT_EAUTH : st ? H2_ESTATUS : failed ? (t->x->rc ? t->x->rc : H2_ERESET) : TT_ETIME;
        int ours = st && st != 407;
        if (st) snprintf(why, why_n, "the node answered CONNECT with %d", st);
        else snprintf(why, why_n, "%s", failed ? "the node reset the CONNECT" : "no CONNECT answer in time");
        d_ck(&t->s, drc, n);
        tsvc_close(t);
        if (ours) return 1;
        return !st && !failed ? SVC_ETIMEOUT : -1;
    }
    out->io = (struct tls13_io){ .rd = tsvc_rd, .wr = tsvc_wr, .u = t };
    out->close = tsvc_close;
    out->node_failed = tsvc_failed;
    out->unread = tsvc_unread;
    out->u = t;
    out->stop = stop;
    out->stop_u = stop_u;
    return 0;
}

int tt_svc_open(const struct vless_node *n, const char *host, uint16_t port, int timeout_s, struct svc_stream *out,
                char *why, size_t why_n) {
    struct ck keep;
    ck_get(&keep);
    uint64_t dl_ms = probe_until(timeout_s);
    int rc = tt_svc_open_ex(n, host, port, dl_ms, NULL, NULL, NULL, out, why, why_n);
    ck_set(keep.code, keep.arg);
    if (rc == 1 || rc == SVC_ETIMEOUT) return 1;
    return rc ? -1 : 0;
}
