#define _GNU_SOURCE
#include <arpa/inet.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/epoll.h>

#include "ttdial.h"
#include "sublink.h"
#include "xconn.h"
#include "client.h"

#define TT_TICK_MS 1000
#define TT_WAIT_MS 10000
#define TT_AUTH_MAX 768
#define NO_LINK 0xFF

enum { S_NONE, S_OPEN, S_WAIT, S_STREAM, S_END };

static const uint16_t TT_ID[5] = { 0x1, 0x2, 0x3, 0x4, 0x5 };
static const uint32_t TT_VAL[5] = { 65536, 0, 1000, 131072, 16384 };
static const struct h2m_conf TT_H2 = { TT_ID, TT_VAL, 5, 8388608 - 65535, 131072, 65536, 1, 1, 4194304 };

struct tl {
    struct xconn *x;
    const struct vless_node *node;
    struct tt_sess *head;
    uint64_t used_ms;
    uint32_t gen;
    uint8_t used, dialing, watched, in, out, gone, auth;
};

static __thread struct tl g_l[MUX_TT_LINKS];
static __thread struct mux_host g_h;
static __thread uint64_t g_now, g_tick;
static __thread uint8_t g_ticked;
static __thread char g_why[160];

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

static int stream_open(struct xconn *x, const struct vless_node *node, struct tt_sess *s) {
    char authority[sizeof s->host + 10], auth[TT_AUTH_MAX];
    const char *cred = node->auth ? node->auth : "";
    size_t cn = strlen(cred);
    if (cn > (sizeof auth - 7) / 4 * 3) return TT_EAUTH;
    memcpy(auth, "Basic ", 6);
    b64((const unsigned char *)cred, cn, auth + 6);
    int v6 = strchr(s->host, ':') != NULL;
    snprintf(authority, sizeof authority, "%s%s%s:%u", v6 ? "[" : "", s->host, v6 ? "]" : "", s->port);
    const struct h2_field f[4] = {
        { ":method", "CONNECT" },
        { ":authority", authority },
        { "user-agent", "Linux trusttunnel_client" },
        { "proxy-authorization", auth },
    };
    return xs_open_fields(x, f, 4, s->owner, &s->s);
}

static int open_stream(struct tl *l, struct tt_sess *s) {
    int rc = stream_open(l->x, l->node, s);
    if (rc == 0) {
        s->st = S_STREAM;
        l->used_ms = g_now;
    }
    return rc;
}

static void serve(struct tl *l) {
    for (struct tt_sess *s = l->head; s && usable(l);) {
        struct tt_sess *n = s->next;
        if (s->st == S_WAIT) {
            int rc = open_stream(l, s);
            if (rc == H2_EFULL) return;
            if (rc) end_wait(l, s, rc);
        }
        s = n;
    }
}

static void link_dead(struct tl *l, int rc) {
    unwatch(l);
    fail_waiting(l, rc);
    l->gone = 1;
    link_check(l);
}

static void auth_check(struct tl *l) {
    if (l->auth) return;
    int bad = l->x->goaway_code == 0x64;
    for (struct tt_sess *s = l->head; s && !bad; s = s->next)
        bad = s->st == S_STREAM && s->s.x && xs_status(&s->s) == 407;
    if (!bad) return;
    l->auth = 1;
    l->x->retired = 1;
    if (g_h.seen) g_h.seen(&l->x->ref, TT_EAUTH, 0);
}

static void after(struct tl *l) {
    struct xconn *x = l->x;
    if (x->state != XC_DIALING) auth_check(l);
    if (x->state == XC_DEAD) {
        link_dead(l, l->auth ? TT_EAUTH : x->rc ? x->rc : TR_EIO);
        return;
    }
    if (x->state != XC_LIVE) return;
    if (x->retired || x->h2.goaway) {
        fail_waiting(l, l->auth ? TT_EAUTH : XC_EGOAWAY);
        l->gone = 1;
    }
    serve(l);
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

static struct tl *find(const struct vless_node *n) {
    for (unsigned i = 0; i < MUX_TT_LINKS; i++) {
        struct tl *l = &g_l[i];
        if (l->used && l->node == n && !l->gone && !l->auth && l->x->state != XC_DEAD && !l->x->retired &&
            !stale(l))
            return l;
    }
    return NULL;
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

static int m_attach(const void *ctx, void *sess, uint16_t owner, const struct xc_ref *ref) {
    struct tt_sess *s = sess;
    if (s->udp) return TT_EUDP;
    s->owner = owner;
    s->until = g_now + (g_h.wait_ms ? g_h.wait_ms : TT_WAIT_MS);
    struct tl *l = find(ctx);
    if (!l) l = link_new(ctx, ref);
    if (!l) return TT_ELINKS;
    list_add(l, s);
    s->st = S_WAIT;
    if (usable(l)) serve(l);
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
    int e = s->st == S_STREAM && s->s.x ? xs_end(&s->s) : s->st == S_END ? s->why_rc : 0;
    if (!e || e == H2_ERESET || e == H2_ESTATUS) return 0;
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
    case TT_EUDP: return "TrustTunnel carries no UDP yet";
    case TT_ETIME: return "the node did not answer the CONNECT in time";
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
    if (l) {
        list_del(l, s);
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
    return s->fin || (s->st == S_STREAM && s->s.x && xs_ready(&s->s));
}

static int d_flow_open(const void *ctx, void *sess, const struct flow_key *k, int udp) {
    (void)ctx;
    struct tt_sess *s = sess;
    d_clear(s);
    if (udp) return -1;
    s->st = S_OPEN;
    s->port = k->dport;
    return inet_ntop(k->v6 ? AF_INET6 : AF_INET, k->dst.b, s->host, sizeof s->host) ? 0 : -1;
}

static int d_set_host(void *sess, const char *host) {
    struct tt_sess *s = sess;
    size_t n = host ? strlen(host) : 0;
    if (!n || n >= sizeof s->host) return -1;
    memcpy(s->host, host, n + 1);
    return 0;
}

static int d_send(const void *ctx, void *sess, const struct flow_key *k, int udp, const unsigned char *d, size_t n) {
    (void)ctx;
    (void)k;
    struct tt_sess *s = sess;
    if (udp || s->fin || s->st != S_STREAM || !s->s.x) return SEND_FATAL;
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
    if (s->st == S_STREAM && s->s.x) xs_close_code(&s->s, 0);
    s->fin = 1;
    return SEND_OK;
}

static size_t d_frame(const void *ctx, const void *sess, const unsigned char *p, size_t n, unsigned char *out,
                      size_t cap) {
    (void)ctx;
    (void)sess;
    (void)p;
    (void)n;
    (void)out;
    (void)cap;
    return 0;
}

static int d_read(void *sess, unsigned char *buf, size_t cap, const unsigned char **data, size_t *got) {
    struct tt_sess *s = sess;
    *data = buf;
    *got = 0;
    if (s->fin || s->st != S_STREAM || !s->s.x) return 1;
    int rc = xs_read(&s->s, buf, cap, got);
    return *got ? 0 : rc ? 1 : 0;
}

static int d_deliver(const void *ctx, void *sess, int udp, const unsigned char *d, size_t n, dialer_emit_fn emit,
                     void *arg) {
    (void)ctx;
    (void)sess;
    (void)udp;
    return n && emit(arg, d, n) ? -1 : 0;
}

const struct dialer_mux tt_mux = {
    .host = m_host, .attach = m_attach, .dial = m_dial, .event = m_event, .pass = m_pass, .cut = m_cut,
    .busy = m_busy, .dropped = m_dropped, .shares = m_shares,
};

const struct dialer_ops tt_dialer = {
    .name = "trusttunnel",
    .caps = DC_REACH | DC_NO_UDP,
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
    .mux = &tt_mux,
};

static int probe_once(const struct vless_node *n, int timeout_s, char *why, size_t why_n, int *hs, int *ttfb,
                      const struct probe_target *tg) {
    struct tr_node tn;
    sl_tr_node(n, &tn);
    struct xconn *x = xconn_new_conf(&tn, -1, 0, &TT_H2);
    if (!x) {
        snprintf(why, why_n, "out of memory");
        return TR_EIO;
    }
    uint64_t t0 = tr_mono_ms(), dl = t0 + (uint64_t)(timeout_s > 0 ? timeout_s : 8) * 1000;
    int rc = xconn_dial(x, timeout_s);
    struct tt_sess s;
    memset(&s, 0, sizeof s);
    if (!rc) {
        if (hs) *hs = (int)(tr_mono_ms() - t0);
        s.port = 80;
        inet_ntop(tg->ip_len == 16 ? AF_INET6 : AF_INET, tg->ip, s.host, sizeof s.host);
        rc = stream_open(x, n, &s);
    }
    while (!rc && !xs_status(&s.s) && !xs_failed(&s.s) && tr_mono_ms() < dl) xs_wait(&s.s, 200);
    if (!rc && xs_status(&s.s) != 200) {
        s.st = S_STREAM;
        int st = xs_status(&s.s);
        rc = st == 407 ? TT_EAUTH : st ? H2_ESTATUS : xs_failed(&s.s) ? (x->rc ? x->rc : H2_ERESET) : TT_ETIME;
        snprintf(why, why_n, "%s", d_why(&s, rc));
    }
    char get[128];
    size_t gn = probe_get(tg, get, sizeof get);
    if (!rc) {
        uint64_t t1 = tr_mono_ms();
        rc = xs_send(&s.s, (const unsigned char *)get, gn, 0);
        unsigned char b[512];
        size_t got = 0;
        while (!rc && !got && tr_mono_ms() < dl) {
            rc = xs_read(&s.s, b, sizeof b, &got);
            if (!rc && !got) xs_wait(&s.s, 200);
        }
        if (got && ttfb) *ttfb = (int)(tr_mono_ms() - t1);
        if (!got) {
            if (!rc) rc = TT_ETIME;
            snprintf(why, why_n, "the target sent no data through the node");
        } else {
            rc = 0;
            snprintf(why, why_n, "ok");
        }
    } else if (!why[0] || rc != H2_ESTATUS) {
        snprintf(why, why_n, "%s", d_strerror(rc));
    }
    if (s.s.x) xs_close(&s.s);
    xconn_free(x);
    return rc;
}

static int probe_set(const struct vless_node *n, int timeout_s, char *why, size_t why_n, int *hs, int *ttfb,
                     const struct probe_target *tg) {
    int rc = probe_once(n, timeout_s, why, why_n, hs, ttfb, &tg[0]);
    if (rc == TT_ETIME || rc == H2_ESTATUS) rc = probe_once(n, timeout_s, why, why_n, hs, ttfb, &tg[1]);
    return rc;
}

int tt_probe_timed(const struct vless_node *n, int timeout_s, char *why, size_t why_n, int *hs, int *ttfb) {
    if (hs) *hs = -1;
    if (ttfb) *ttfb = -1;
    if (why_n) why[0] = 0;
    return probe_set(n, timeout_s, why, why_n, hs, ttfb, PROBE_TARGETS);
}

int tt_probe6(const struct vless_node *n, int timeout_s, char *why, size_t why_n) {
    if (why_n) why[0] = 0;
    return probe_set(n, timeout_s, why, why_n, NULL, NULL, PROBE6_TARGETS);
}
