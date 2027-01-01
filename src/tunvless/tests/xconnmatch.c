#define main vlessmatch_main
#include "vlessmatch.c"
#undef main

#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <sys/epoll.h>
#include <sys/ioctl.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <arpa/inet.h>
#include <time.h>
#include <unistd.h>

#include "xconn.h"
#include "trxmux.h"
#include "tspeer.h"
#include "ttdial.h"
#include "hpack.h"
#include "roots.h"
#include "svcget.h"
#include "svcpeer.h"

ssize_t __real_send(int fd, const void *b, size_t n, int fl);
static long g_send_ok, g_send_again;

void *__real_malloc(size_t n);
static int g_chunk_fail;
static int g_hs_fail, g_hs_tries;

void *__wrap_malloc(size_t n) {
    if (g_hs_fail && n == 81920) {
        g_hs_tries++;
        errno = ENOMEM;
        return NULL;
    }
    if (g_chunk_fail && n >= XC_CHUNK) {
        g_chunk_fail = 0;
        errno = ENOMEM;
        return NULL;
    }
    return __real_malloc(n);
}

void *__real_calloc(size_t k, size_t n);
static size_t g_cfail;
static int g_cfail_tries;

void *__wrap_calloc(size_t k, size_t n) {
    if (g_cfail && k * n == g_cfail) {
        g_cfail_tries++;
        errno = ENOMEM;
        return NULL;
    }
    return __real_calloc(k, n);
}

ssize_t __wrap_send(int fd, const void *b, size_t n, int fl) {
    ssize_t r = __real_send(fd, b, n, fl);
    if (r >= 0) g_send_ok++;
    else if (errno == EAGAIN || errno == EWOULDBLOCK) g_send_again++;
    return r;
}

struct wk { uint16_t owner; unsigned what; int rc; };
static struct wk g_wk[1024];
static int g_wk_n;

static void rec_wake(void *arg, uint16_t owner, unsigned what, int rc) {
    (void)arg;
    if (g_wk_n < (int)(sizeof g_wk / sizeof g_wk[0])) g_wk[g_wk_n++] = (struct wk){ owner, what, rc };
}

static void rec_hot(void *ud) { ++*(int *)ud; }

static const struct xc_host HOST = { rec_wake, NULL, 0, rec_hot };

static int wakes(uint16_t owner, unsigned what) {
    int k = 0;
    for (int i = 0; i < g_wk_n; i++)
        if (g_wk[i].owner == owner && g_wk[i].what == what) k++;
    return k;
}

static int wake_rc(uint16_t owner, unsigned what) {
    for (int i = 0; i < g_wk_n; i++)
        if (g_wk[i].owner == owner && g_wk[i].what == what) return g_wk[i].rc;
    return 12345;
}

static uint64_t mono_us(void) {
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return (uint64_t)t.tv_sec * 1000000u + (uint64_t)t.tv_nsec / 1000u;
}

static uint16_t g_port;

static int listen_lo(int rcvbuf) {
    int l = socket(AF_INET, SOCK_STREAM, 0);
    int one = 1;
    setsockopt(l, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one);
    if (rcvbuf) setsockopt(l, SOL_SOCKET, SO_RCVBUF, &rcvbuf, sizeof rcvbuf);
    struct sockaddr_in a = { .sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK) };
    socklen_t al = sizeof a;
    if (bind(l, (struct sockaddr *)&a, sizeof a) || listen(l, 8) ||
        getsockname(l, (struct sockaddr *)&a, &al)) {
        close(l);
        return -1;
    }
    g_port = ntohs(a.sin_port);
    return l;
}

static struct tr_node plain_node(uint16_t port) {
    struct tr_node n;
    memset(&n, 0, sizeof n);
    n.host = "127.0.0.1";
    n.port = port;
    n.type = "xhttp";
    n.security = "none";
    n.sni = "";
    n.fp = "chrome";
    return n;
}

static char g_pbk[64];

static struct tr_node tls_node(uint16_t port) {
    struct tr_node n = plain_node(port);
    n.security = "reality";
    n.sni = "www.example.com";
    n.pbk = g_pbk;
    n.sid = "0123456789abcdef";
    return n;
}

static size_t peer_drain(int fd, unsigned char *b, size_t cap, int wait_ms) {
    size_t n = 0;
    while (n < cap) {
        struct pollfd p = { .fd = fd, .events = POLLIN };
        if (poll(&p, 1, wait_ms) <= 0) break;
        ssize_t r = read(fd, b + n, cap - n);
        if (r <= 0) break;
        n += (size_t)r;
    }
    return n;
}

static int fd_pending(int fd) {
    int v = -1;
    ioctl(fd, FIONREAD, &v);
    return v;
}

static size_t frame(unsigned char *o, uint32_t len, unsigned type, unsigned flags, uint32_t sid, const void *body) {
    o[0] = (unsigned char)(len >> 16);
    o[1] = (unsigned char)(len >> 8);
    o[2] = (unsigned char)len;
    o[3] = (unsigned char)type;
    o[4] = (unsigned char)flags;
    o[5] = (unsigned char)((sid >> 24) & 0x7f);
    o[6] = (unsigned char)(sid >> 16);
    o[7] = (unsigned char)(sid >> 8);
    o[8] = (unsigned char)sid;
    if (len && body) memcpy(o + 9, body, len);
    else if (len) memset(o + 9, 'q', len);
    return 9 + len;
}

static void pw(int fd, unsigned type, unsigned flags, uint32_t sid, const void *body, uint32_t len) {
    static unsigned char b[9 + 65536];
    size_t n = frame(b, len, type, flags, sid, body);
    wr_all(fd, b, n);
}

static void pw_u32(int fd, unsigned type, uint32_t sid, uint32_t v) {
    unsigned char b[4] = { (unsigned char)(v >> 24), (unsigned char)(v >> 16), (unsigned char)(v >> 8),
                           (unsigned char)v };
    pw(fd, type, 0, sid, b, 4);
}

static void pw_settings_win(int fd, uint32_t init) {
    unsigned char s[6] = { 0, 4, (unsigned char)(init >> 24), (unsigned char)(init >> 16),
                           (unsigned char)(init >> 8), (unsigned char)init };
    pw(fd, FR_SETTINGS, 0, 0, s, 6);
}

static const unsigned char ST200[1] = { 0x88 };

struct fv { unsigned type, flags; uint32_t sid, len; const unsigned char *p; };

static uint32_t be32(const unsigned char *p) {
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) | ((uint32_t)p[2] << 8) | p[3];
}

static int parse(const unsigned char *b, size_t n, struct fv *f, int max) {
    size_t i = 0;
    int k = 0;
    if (n >= 24 && !memcmp(b, "PRI * HTTP/2.0", 14)) i = 24;
    while (i + 9 <= n && k < max) {
        uint32_t len = ((uint32_t)b[i] << 16) | ((uint32_t)b[i + 1] << 8) | b[i + 2];
        if (i + 9 + len > n) break;
        f[k].len = len;
        f[k].type = b[i + 3];
        f[k].flags = b[i + 4];
        f[k].sid = be32(b + i + 5) & 0x7fffffffu;
        f[k].p = b + i + 9;
        k++;
        i += 9 + len;
    }
    return k;
}

static unsigned char g_pb[1 << 21];
static struct fv g_fv[8192];

static int peer_frames(int fd, int wait_ms) {
    size_t n = peer_drain(fd, g_pb, sizeof g_pb, wait_ms);
    return parse(g_pb, n, g_fv, (int)(sizeof g_fv / sizeof g_fv[0]));
}

static int count_type(int k, unsigned type, long sid) {
    int c = 0;
    for (int i = 0; i < k; i++)
        if (g_fv[i].type == type && (sid < 0 || g_fv[i].sid == (uint32_t)sid)) c++;
    return c;
}

static long wu_sum(int k, uint32_t sid, int *frames, uint32_t *min_inc) {
    long s = 0;
    int c = 0;
    uint32_t mn = UINT32_MAX;
    for (int i = 0; i < k; i++)
        if (g_fv[i].type == FR_WINDOW_UPDATE && g_fv[i].sid == sid && g_fv[i].len == 4) {
            uint32_t v = be32(g_fv[i].p) & 0x7fffffffu;
            s += v;
            c++;
            if (v < mn) mn = v;
        }
    if (frames) *frames = c;
    if (min_inc) *min_inc = mn;
    return s;
}

struct pl { struct xconn *x; int pfd; size_t pre_n; };

static int open_bare(struct pl *p, int shared, int64_t ka, int peer_rcvbuf, uint64_t now) {
    p->x = NULL;
    p->pfd = -1;
    int l = listen_lo(peer_rcvbuf);
    if (l < 0) return -1;
    struct tr_node n = plain_node(g_port);
    p->x = xconn_new(&n, ka, shared);
    if (!p->x) {
        close(l);
        return -1;
    }
    int rc = xconn_dial(p->x, 3);
    p->pfd = accept(l, NULL, NULL);
    setsockopt(p->pfd, IPPROTO_TCP, TCP_NODELAY, &(int){ 1 }, sizeof(int));
    close(l);
    unsigned char b[128];
    p->pre_n = p->pfd >= 0 ? peer_drain(p->pfd, b, sizeof b, 30) : 0;
    if (!rc && shared) rc = xconn_adopt(p->x, now);
    return rc;
}

static int io_in(struct xconn *x, uint64_t now) {
    struct pollfd p = { .fd = x->link.fd, .events = POLLIN };
    poll(&p, 1, 200);
    return xconn_io(x, EPOLLIN, now);
}

static int open_plain(struct pl *p, int shared, int64_t ka, int peer_rcvbuf, uint64_t now) {
    int rc = open_bare(p, shared, ka, peer_rcvbuf, now);
    if (rc || !shared || p->x->h2.h1) return rc;
    unsigned char ack[9];
    pw(p->pfd, FR_SETTINGS, 0, 0, NULL, 0);
    rc = io_in(p->x, now);
    xconn_flush(p->x);
    return rc || peer_drain(p->pfd, ack, sizeof ack, 200) != sizeof ack;
}

static void close_plain(struct pl *p) {
    if (p->x) xconn_free(p->x);
    if (p->pfd >= 0) close(p->pfd);
    p->x = NULL;
    p->pfd = -1;
}

static int wu_is(int k, int i, uint32_t sid, uint32_t v) {
    return i < k && g_fv[i].type == FR_WINDOW_UPDATE && g_fv[i].sid == sid && be32(g_fv[i].p) == v;
}

static int rst_is(int k, int i, uint32_t sid) {
    return i < k && g_fv[i].type == FR_RST_STREAM && g_fv[i].sid == sid && be32(g_fv[i].p) == 8;
}

static void low_hold(struct xconn *x, int32_t hold) {
    static struct h2m_conf c;
    c = H2M_CHROMIUM;
    c.hold_conn = c.hold_stream = hold;
    x->h2.conf = &c;
    x->h2.in_conn.hold = hold;
}

static const struct h2_req RQ_GET = { .authority = "a.example", .path = "/d", .method = "GET", .end_stream = 1 };
static const struct h2_req RQ_POST = { .authority = "a.example", .path = "/u", .method = "POST" };

static unsigned char g_big[1 << 20];

struct bg { int fd; const unsigned char *b; size_t n; pthread_t th; };

static void *bg_run(void *a) {
    struct bg *g = a;
    wr_all(g->fd, g->b, g->n);
    return NULL;
}

static void bg_start(struct bg *g, int fd, const unsigned char *b, size_t n) {
    g->fd = fd;
    g->b = b;
    g->n = n;
    pthread_create(&g->th, NULL, bg_run, g);
}

static size_t read_all_of(const struct xs *s, unsigned char *out, size_t cap, int *end) {
    size_t tot = 0, got = 0;
    *end = 0;
    for (;;) {
        int rc = xs_read(s, out ? out + tot : g_pb, out ? cap - tot : sizeof g_pb, &got);
        if (rc) {
            *end = rc;
            break;
        }
        if (!got) break;
        tot += got;
    }
    return tot;
}

struct tp {
    struct srv s;
    struct plan pl;
    int lfd;
    pthread_t th;
    struct dir *cd, *sd;
};

static void *tp_run(void *a) {
    struct tp *p = a;
    p->s.fd = accept(p->lfd, NULL, NULL);
    if (p->s.fd < 0) return NULL;
    struct timeval tv = { .tv_sec = 3 };
    setsockopt(p->s.fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);
    return server_half(&p->s);
}

static int tp_start_rcv(struct tp *p, const char *alpn, int rcvbuf) {
    memset(p, 0, sizeof *p);
    p->pl.name = "xconn";
    p->pl.reality_ok = 1;
    p->pl.alpn = alpn;
    p->s.plan = &p->pl;
    p->s.fd = -1;
    p->lfd = listen_lo(rcvbuf);
    if (p->lfd < 0) return -1;
    return pthread_create(&p->th, NULL, tp_run, p);
}

static int tp_start(struct tp *p, const char *alpn) { return tp_start_rcv(p, alpn, 0); }

static int tp_finish(struct tp *p) {
    pthread_join(p->th, NULL);
    close(p->lfd);
    p->lfd = -1;
    if (p->s.rc || p->s.fd < 0) return -1;
    unsigned char zeros[HLEN] = { 0 }, empty[HLEN], derived[HLEN], master[HLEN], th[HLEN];
    unsigned char c_ap[HLEN], s_ap[HLEN];
    if (sc_hash(SC_SHA256, zeros, 0, empty)) return -1;
    if (xlabel(p->s.hs, "derived", empty, HLEN, derived, HLEN)) return -1;
    if (sc_hkdf_extract(SC_SHA256, derived, HLEN, zeros, HLEN, master)) return -1;
    tr_snapshot(&p->s.tr, th);
    if (xlabel(master, "c ap traffic", th, HLEN, c_ap, HLEN)) return -1;
    if (xlabel(master, "s ap traffic", th, HLEN, s_ap, HLEN)) return -1;
    p->cd = calloc(1, sizeof *p->cd);
    p->sd = calloc(1, sizeof *p->sd);
    if (!p->cd || !p->sd) return -1;
    if (client_finished(&p->s, p->cd) != 1) return -1;
    if (dir_set(p->cd, c_ap) || dir_set(p->sd, s_ap)) return -1;
    return 0;
}

static void tp_free(struct tp *p) {
    if (p->th && p->lfd >= 0) {
        pthread_join(p->th, NULL);
        close(p->lfd);
    }
    if (p->cd && p->cd->ready) sc_aead_free(&p->cd->g);
    if (p->sd && p->sd->ready) sc_aead_free(&p->sd->g);
    free(p->cd);
    free(p->sd);
    if (p->s.fd >= 0) close(p->s.fd);
    p->s.fd = -1;
}

static int tp_seal(struct dir *d, int fd, const unsigned char *msg, size_t n) {
    static unsigned char out[5 + 16384 + 17];
    if (n > 16384) return -1;
    size_t total = n + 1 + 16;
    out[0] = 0x17; out[1] = 0x03; out[2] = 0x03;
    out[3] = (unsigned char)(total >> 8); out[4] = (unsigned char)total;
    memcpy(out + 5, msg, n);
    out[5 + n] = 0x17;
    unsigned char nonce[12];
    dir_nonce(d, nonce);
    if (sc_aead_seal(&d->g, nonce, out, 5, out + 5, n + 1, out + 5 + n + 1)) return -1;
    d->seq++;
    return wr_all(fd, out, 5 + total);
}

static unsigned char g_rec[16384 + 256];

static void t_seal_is_write(void) {
    struct tp p;
    check("seal: peer starts", 0, tp_start(&p, "h2"));
    struct tr_node n = tls_node(g_port);
    struct tr_link l;
    memset(&l, 0, sizeof l);
    int rc = tr_link_open(&l, &n, "h2", 3);
    check("seal: handshake", 0, rc);
    check("seal: peer keys", 0, tp_finish(&p));
    struct tls13 *b = calloc(1, sizeof *b);
    b->fd = -1;
    b->ready = 1;
    b->wr.aead = l.tls.wr.aead;
    b->wr.key_n = l.tls.wr.key_n;
    memcpy(b->wr.key, l.tls.wr.key, sizeof b->wr.key);
    memcpy(b->wr.iv, l.tls.wr.iv, sizeof b->wr.iv);
    b->wr_seq = l.tls.wr_seq;
    check("seal: copy keyed", 0, tls13_keys_setup(&b->wr));
    unsigned char msg[100];
    for (int i = 0; i < 100; i++) msg[i] = (unsigned char)(i * 7 + 1);
    unsigned char sealed[2][160];
    size_t sn[2] = { 0, 0 };
    check("seal: first record sealed", 0, tls13_seal(b, msg, 100, sealed[0], sizeof sealed[0], &sn[0]));
    check("seal: second record sealed", 0, tls13_seal(b, msg, 100, sealed[1], sizeof sealed[1], &sn[1]));
    check("seal: one record of 5 + 100 + 1 + 16 bytes", 122, (long)sn[0]);
    check("seal: room too small refused", TLS13_ETOOBIG, tls13_seal(b, msg, 100, g_rec, 121, &sn[1]));
    check("seal: write 1", 0, tls13_write(&l.tls, msg, 100));
    check("seal: write 2", 0, tls13_write(&l.tls, msg, 100));
    unsigned char wire[244];
    size_t got = 0;
    while (got < sizeof wire) {
        ssize_t r = recv(p.s.fd, wire + got, sizeof wire - got, MSG_PEEK);
        if (r <= 0) break;
        got = (size_t)r;
        if (got < sizeof wire) usleep(1000);
    }
    check("seal: two records on the wire", 244, (long)got);
    check("seal: first record equals tls13_write", 0, memcmp(wire, sealed[0], 122));
    check("seal: second record equals tls13_write", 0, memcmp(wire + 122, sealed[1], 122));
    size_t on = 0;
    unsigned char inner = 0;
    check("seal: peer opens record 0", 0, rec_open(p.cd, p.s.fd, g_rec, sizeof g_rec, &on, &inner));
    check("seal: peer opens record 1 (fresh nonce)", 0, rec_open(p.cd, p.s.fd, g_rec, sizeof g_rec, &on, &inner));
    check("seal: plaintext back", 0, on == 100 ? memcmp(g_rec, msg, 100) : -1);
    tls13_keys_free(&b->wr);
    free(b);
    tr_link_close(&l);
    tp_free(&p);
}

static int peer_lens(struct tp *p, size_t *lens, int max, int want) {
    int k = 0;
    while (k < max && k < want) {
        size_t n = 0;
        unsigned char inner = 0;
        if (rec_open(p->cd, p->s.fd, g_rec, sizeof g_rec, &n, &inner)) break;
        lens[k++] = n;
    }
    return k;
}

struct rw { struct tr_link *l; size_t n; int rc; pthread_t th; };

static void *rw_run(void *a) {
    struct rw *w = a;
    unsigned char *buf = calloc(1, w->n ? w->n : 1);
    w->rc = buf ? tls13_write(&w->l->tls, buf, w->n) : -1;
    free(buf);
    return NULL;
}

static int recs_open(struct tp *p, struct tr_link *l, const char *what) {
    char nm[64];
    snprintf(nm, sizeof nm, "%s: peer starts", what);
    check(nm, 0, tp_start(p, "h2"));
    struct tr_node n = tls_node(g_port);
    memset(l, 0, sizeof *l);
    snprintf(nm, sizeof nm, "%s: handshake", what);
    check(nm, 0, tr_link_open(l, &n, "h2", 3));
    snprintf(nm, sizeof nm, "%s: peer keys", what);
    int rc = tp_finish(p);
    check(nm, 0, rc);
    return rc;
}

static void recs_expect(const char *what, struct tp *p, const size_t *want, int n) {
    size_t got[128];
    int k = peer_lens(p, got, 128, n);
    check(what, n, k);
    for (int i = 0; i < k && i < n; i++) {
        if (got[i] != want[i]) {
            printf("  %s: record %d is %zu, want %zu\n", what, i + 1, got[i], want[i]);
            check(what, (long)want[i], (long)got[i]);
            return;
        }
    }
}

static void t_recs_full(void) {
    struct tp p;
    struct tr_link l;
    if (recs_open(&p, &l, "recs full")) {
        tr_link_close(&l);
        tp_free(&p);
        return;
    }
    struct rw w = { .l = &l, .n = 40000 };
    int started = pthread_create(&w.th, NULL, rw_run, &w);
    check("recs full: writer starts", 0, started);
    static const size_t want[3] = { 16384, 16384, 7232 };
    recs_expect("recs full: lengths", &p, want, 3);
    shutdown(l.fd, SHUT_RDWR);
    if (!started) pthread_join(w.th, NULL);
    check("recs full: write", 0, started ? -1 : w.rc);
    tr_link_close(&l);
    tp_free(&p);
}

static void t_recs_per_write(void) {
    struct tp p;
    struct tr_link l;
    if (recs_open(&p, &l, "recs per write")) {
        tr_link_close(&l);
        tp_free(&p);
        return;
    }
    unsigned char *buf = calloc(1, 8192);
    check("recs per write: empty write", 0, tls13_write(&l.tls, NULL, 0));
    check("recs per write: 1 B", 0, tls13_write(&l.tls, buf, 1));
    check("recs per write: 8192 B", 0, tls13_write(&l.tls, buf, 8192));
    check("recs per write: 2000 B", 0, tls13_write(&l.tls, buf, 2000));
    free(buf);
    static const size_t want[3] = { 1, 8192, 2000 };
    recs_expect("recs per write: lengths", &p, want, 3);
    size_t extra[1];
    struct timeval tv = { .tv_usec = 200000 };
    setsockopt(p.s.fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);
    check("recs per write: no fourth record", 0, peer_lens(&p, extra, 1, 1));
    tr_link_close(&l);
    tp_free(&p);
}

static void t_seal_room(void) {
    struct tp p;
    struct tr_link l;
    if (recs_open(&p, &l, "seal room")) {
        tr_link_close(&l);
        tp_free(&p);
        return;
    }
    struct tls13 *b = calloc(1, sizeof *b);
    b->fd = -1;
    b->ready = 1;
    b->wr.aead = l.tls.wr.aead;
    b->wr.key_n = l.tls.wr.key_n;
    memcpy(b->wr.key, l.tls.wr.key, sizeof b->wr.key);
    memcpy(b->wr.iv, l.tls.wr.iv, sizeof b->wr.iv);
    check("seal room: copy keyed", 0, tls13_keys_setup(&b->wr));
    static unsigned char msg[20000], out[20100];
    size_t on = 0;
    b->wr_seq = 0;
    check("seal room: 5021 refused", TLS13_ETOOBIG, tls13_seal(b, msg, 5000, out, 5021, &on));
    check("seal room: refusal keeps wr_seq", 0, (long)b->wr_seq);
    check("seal room: 5022 fits", 0, tls13_seal(b, msg, 5000, out, 5022, &on));
    check("seal room: 5022 bytes", 5022, (long)on);
    check("seal room: one record", 1, (long)b->wr_seq);
    check("seal room: 20043 refused", TLS13_ETOOBIG, tls13_seal(b, msg, 20000, out, 20043, &on));
    check("seal room: 20044 fits", 0, tls13_seal(b, msg, 20000, out, 20044, &on));
    check("seal room: 20044 bytes", 20044, (long)on);
    check("seal room: two more records", 3, (long)b->wr_seq);
    check("seal room: the first one full", 16384 + 22, (long)(((out[3] << 8) | out[4]) + 5));
    tls13_keys_free(&b->wr);
    free(b);
    tr_link_close(&l);
    tp_free(&p);
}

static const unsigned char PREFACE70[70] = {
    0x50, 0x52, 0x49, 0x20, 0x2a, 0x20, 0x48, 0x54, 0x54, 0x50, 0x2f, 0x32, 0x2e, 0x30, 0x0d, 0x0a, 0x0d, 0x0a,
    0x53, 0x4d, 0x0d, 0x0a, 0x0d, 0x0a,
    0x00, 0x00, 0x18, 0x04, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x01, 0x00, 0x01, 0x00, 0x00,
    0x00, 0x02, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x04, 0x00, 0x60, 0x00, 0x00,
    0x00, 0x06, 0x00, 0x04, 0x00, 0x00,
    0x00, 0x00, 0x04, 0x08, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0xef, 0x00, 0x01,
};

static size_t dial_on(struct xconn *x, int l, int *pfd) {
    int rc = xconn_dial(x, 3);
    if (!rc) rc = xconn_adopt(x, 0);
    *pfd = accept(l, NULL, NULL);
    close(l);
    unsigned char b[256];
    size_t n = peer_drain(*pfd, b, sizeof b, 30);
    if (rc) return 2000;
    if (n == 70 && memcmp(b, PREFACE70, 70)) return 1000;
    return n;
}

static void t_dial_preface(void) {
    int fd0 = fd_count();
    int l = listen_lo(0);
    struct tr_node n = plain_node(g_port);
    struct xconn *x = xconn_new(&n, 0, 0);
    check("dial: plain ok", 0, xconn_dial(x, 3));
    int pfd = accept(l, NULL, NULL);
    close(l);
    unsigned char b[256];
    size_t got = peer_drain(pfd, b, sizeof b, 30);
    check("dial: 70 preface bytes", 70, (long)got);
    check("dial: Chromium's preface", 0, got == 70 ? memcmp(b, PREFACE70, 70) : -1);
    xconn_free(x);
    check("dial: nothing after the preface", 0, (long)peer_drain(pfd, b, sizeof b, 30));
    close(pfd);
    l = listen_lo(0);
    n = plain_node(g_port);
    x = xconn_new(&n, 0, 1);
    check("dial: shared link, the 70 B preface", 70, (long)dial_on(x, l, &pfd));
    xconn_free(x);
    close(pfd);
    check("dial: descriptors back to the start", fd0, fd_count());
}

static void t_alpn_any(void) {
    int fd0 = fd_count();
    struct tp p;
    check("alpn any: peer starts", 0, tp_start(&p, "http/1.1"));
    struct tr_node n = tls_node(g_port);
    struct xconn *x = xconn_new(&n, 0, 1);
    /* catches: the TR_ENOH2 close kept */
    check("alpn any: http/1.1 dialled", 0, xconn_dial(x, 3));
    check("alpn any: peer keys", 0, tp_finish(&p));
    size_t got = 0;
    unsigned char inner = 0;
    check("alpn any: preface record opens", 0, rec_open(p.cd, p.s.fd, g_rec, sizeof g_rec, &got, &inner));
    check("alpn any: 70 B preface", 70, (long)got);
    check("alpn any: Chromium's preface", 0, got == 70 ? memcmp(g_rec, PREFACE70, 70) : -1);
    xconn_free(x);
    tp_free(&p);
    check("alpn any: descriptors back to the start", fd0, fd_count());
}

static int fill_windows(struct pl *p) {
    pw_settings_win(p->pfd, 0x7fffffff);
    pw_u32(p->pfd, FR_WINDOW_UPDATE, 0, 0x7fffffff - 65535);
    int rc = io_in(p->x, 0);
    if (!rc) rc = xconn_flush(p->x);
    peer_drain(p->pfd, g_pb, sizeof g_pb, 10);
    return rc;
}

static void small_sndbuf(struct xconn *x) {
    int v = 4096;
    setsockopt(x->link.fd, SOL_SOCKET, SO_SNDBUF, &v, sizeof v);
}

static void t_send_never_blocks(void) {
    struct pl p;
    check("never blocks: link", 0, open_plain(&p, 1, 0, 4096, 0));
    small_sndbuf(p.x);
    check("never blocks: windows", 0, fill_windows(&p));
    struct xs s;
    check("never blocks: open", 0, xs_open(p.x, &RQ_POST, 1, &s));
    xconn_flush(p.x);
    int slow = 0, unforced = 0, bad = 0, it = 0;
    for (; it < 200 && xc_queued() < 262144; it++) {
        long r = xs_room(&s);
        uint64_t t0 = mono_us();
        if (xs_send(&s, g_big, (size_t)r, 0)) bad++;
        uint64_t t1 = mono_us();
        long ag = g_send_again;
        xconn_flush(p.x);
        uint64_t t2 = mono_us();
        if (t1 - t0 >= 5000 || t2 - t1 >= 5000) slow++;
        if (xc_queued() > 0 && g_send_again == ag) unforced++;
    }
    check("never blocks: queue reached 262144", 1, xc_queued() >= 262144);
    check("never blocks: every send accepted", 0, bad);
    check("never blocks: every call under 5 ms", 0, slow);
    check("never blocks: bytes stay queued only after EAGAIN", 0, unforced);
    check("never blocks: no room at a full queue", 0, xs_room(&s));
    check("never blocks: wants out", 1, xconn_wants_out(p.x));
    close_plain(&p);
    check("never blocks: queue released at free", 0, (long)xc_queued());
}

static void t_room_sum_fits(void) {
    struct pl p;
    check("room sum: link", 0, open_plain(&p, 1, 0, 0, 0));
    pw_settings_win(p.pfd, 1048576);
    pw_u32(p.pfd, FR_WINDOW_UPDATE, 0, 1048576 - 65535);
    io_in(p.x, 0);
    struct xs s[3];
    for (int i = 0; i < 3; i++) xs_open(p.x, &RQ_POST, (uint16_t)(1 + i), &s[i]);
    for (int i = 0; i < 3; i++) xs_send(&s[i], g_big, 1, 0);
    xconn_flush(p.x);
    peer_drain(p.pfd, g_pb, sizeof g_pb, 10);
    pw_u32(p.pfd, FR_WINDOW_UPDATE, 0, 3);
    io_in(p.x, 0);
    check("room sum: queue empty", 0, (long)xc_queued());
    check("room sum: connection window 1 MiB", 1048576, h2m_conn_room(&p.x->h2));
    long r[3];
    for (int i = 0; i < 3; i++) r[i] = xs_room(&s[i]);
    check("room sum: room A 262144/3", 87381, r[0]);
    check("room sum: room B 262144/3", 87381, r[1]);
    check("room sum: room C 262144/3", 87381, r[2]);
    int ok = 0;
    for (int i = 0; i < 3; i++) ok += xs_send(&s[i], g_big, (size_t)r[i], 0) == 0;
    check("room sum: three sends accepted", 3, ok);
    check("room sum: queue 262143", 262143, (long)xc_queued());
    close_plain(&p);
}

static void t_post_room_no_share(void) {
    struct pl p;
    check("post room: link", 0, open_plain(&p, 1, 0, 0, 0));
    pw_settings_win(p.pfd, 1048576);
    pw_u32(p.pfd, FR_WINDOW_UPDATE, 0, 1048576 - 65535);
    io_in(p.x, 0);
    struct xs s[3];
    xs_open(p.x, &RQ_POST, 1, &s[0]);
    xs_open(p.x, &RQ_POST, 1, &s[1]);
    xs_open(p.x, &RQ_POST, 2, &s[2]);
    for (int i = 0; i < 3; i++) xs_send(&s[i], g_big, 1, 0);
    xconn_flush(p.x);
    peer_drain(p.pfd, g_pb, sizeof g_pb, 10);
    pw_u32(p.pfd, FR_WINDOW_UPDATE, 0, 3);
    io_in(p.x, 0);
    check("post room: past the stream window", 2000000, xc_post_room(p.x, 2000000));
    check("post room: 200000 queued unflushed", 0, xs_send(&s[0], g_big, 200000, 0));
    check("post room: connection room 848576 left", 848576, h2m_conn_room(&p.x->h2) - (long)p.x->pend_n);
    check("post room: the connection room only guards", 2000000, xc_post_room(p.x, 2000000));
    close_plain(&p);
}

static void t_q_skip_across_chunks(void) {
    struct xc_q q = { 0 };
    static unsigned char got[40000];
    xc_q_push(&q, g_big, 40000);
    /* catches: a skip that stops at the first chunk, drops past the bytes asked, or miscounts what it dropped */
    check("skip: 20000 dropped across two chunks", 20000, (long)xc_q_skip(&q, 20000));
    check("skip: 20000 left", 20000, (long)q.n);
    check("skip: the rest starts after the skipped bytes", 20000, (long)xc_q_peek(&q, got, sizeof got));
    check("skip: the bytes", 0, memcmp(got, g_big + 20000, 20000));
    check("skip: past the end drops what is there", 20000, (long)xc_q_skip(&q, 50000));
    check("skip: empty", 0, (long)q.n);
    check("skip: no chunk kept", 1, q.head == NULL && q.tail == NULL);
    check("skip: nothing from an empty queue", 0, (long)xc_q_skip(&q, 1));
    xc_q_drop(&q);
}

static void spend_window(struct pl *p) {
    p->x->h2.send_win_conn = 0;
}

static void t_granted_room_is_accepted(void) {
    struct pl a, b, c;
    open_plain(&a, 1, 0, 0, 0);
    open_plain(&b, 1, 0, 0, 0);
    open_plain(&c, 1, 0, 0, 0);
    fill_windows(&a);
    fill_windows(&b);
    struct xs sa, sb, sc;
    xs_open(a.x, &RQ_POST, 1, &sa);
    xs_open(b.x, &RQ_POST, 2, &sb);
    xs_open(c.x, &RQ_POST, 3, &sc);
    check("granted: c sends past its share of 64/65", 0, xs_send(&sc, g_big, 64535, 0));
    check("granted: c connection window", 65535 - 64526, h2m_conn_room(&c.x->h2));
    long r = xs_room(&sc);
    check("granted: the send-ahead less the 9 held", XC_PEND_STREAM - 9, r);
    check("granted: window room accepted", 0, xs_send(&sc, g_big, (size_t)r, 0));
    int refused = 0, zero = 0, full = 0, own_full = 0;
    for (int k = 0; k < 20; k++) {
        long level = (long)k * 300000 / 19;
        long need = level - (long)b.x->q_pay;
        while (need > 0) {
            long m = need > (long)sizeof g_big ? (long)sizeof g_big : need;
            xs_send(&sb, g_big, (size_t)m, 0);
            need -= m;
        }
        int over = a.x->q_pay >= XC_OUT_HIGH;
        long ra = xs_room(&sa);
        own_full += over;
        if (over) full += ra == 0;
        else if (ra <= 0) zero++;
        else if (xs_send(&sa, g_big, (size_t)ra, 0) != 0) refused++;
    }
    check("granted: no room refused at 20 queue levels", 0, refused);
    check("granted: room never 0 while its own link is below full", 0, zero);
    check("granted: its own link filled at some level", 1, own_full > 0);
    check("granted: room 0 at every level its own link is full", own_full, full);
    close_plain(&a);
    close_plain(&b);
    close_plain(&c);
}

static void t_room_wakes_below_low(void) {
    struct pl p;
    open_plain(&p, 1, 0, 4096, 0);
    small_sndbuf(p.x);
    fill_windows(&p);
    struct xs s[3];
    for (int i = 0; i < 3; i++) xs_open(p.x, &RQ_POST, (uint16_t)(21 + i), &s[i]);
    xconn_flush(p.x);
    for (int it = 0; it < 400 && xc_queued() < XC_OUT_HIGH; it++) {
        xs_send(&s[0], g_big, (size_t)xs_room(&s[0]), 0);
        xconn_flush(p.x);
    }
    check("low: queue full", 1, xc_queued() >= XC_OUT_HIGH);
    check("low: no room A at a full queue", 0, xs_room(&s[0]));
    check("low: quiet B gets one MSS at a full queue", XC_MSS, xs_room(&s[1]));
    check("low: B's MSS accepted", 0, xs_send(&s[1], g_big, XC_MSS, 0));
    check("low: then no room B at a full queue", 0, xs_room(&s[1]));
    g_wk_n = 0;
    int early = 0, late = 0, above = 0;
    uint64_t dl = mono_us() + 10000000;
    while (mono_us() < dl && (xc_queued() || xconn_wants_out(p.x))) {
        unsigned char b[4096];
        struct pollfd q = { .fd = p.pfd, .events = POLLIN };
        if (poll(&q, 1, 5) > 0 && read(p.pfd, b, sizeof b) <= 0) break;
        int before = g_wk_n;
        xconn_io(p.x, EPOLLOUT, 0);
        if (xc_queued() >= XC_OUT_LOW) above++;
        if (g_wk_n > before && xc_queued() >= XC_OUT_LOW) early++;
        if (!g_wk_n && xc_queued() < XC_OUT_LOW) late++;
    }
    check("low: the queue passed through high and low water", 1, above > 1);
    check("low: queue drained", 0, (long)xc_queued());
    check("low: no wake at or above low water", 0, early);
    check("low: wakes once below low water", 0, late);
    check("low: owner 21 woken once", 1, wakes(21, XW_ROOM));
    check("low: owner 22 woken once", 1, wakes(22, XW_ROOM));
    check("low: owner 23 never asked, not woken", 0, wakes(23, XW_ROOM));
    close_plain(&p);
}

static void fill_link(struct pl *p, struct xs *s) {
    for (int it = 0; it < 2000 && p->x->q_pay < XC_OUT_HIGH; it++) {
        long r = xs_room(s);
        if (r > 0) xs_send(s, g_big, (size_t)r, 0);
        xconn_flush(p->x);
    }
}

static void drain_below_low(struct pl *p) {
    uint64_t dl = mono_us() + 5000000;
    while (mono_us() < dl && p->x->q_pay >= XC_OUT_LOW) {
        peer_drain(p->pfd, g_pb, sizeof g_pb, 1);
        xconn_io(p->x, EPOLLOUT, 0);
    }
}

static void t_full_link_leaves_other_links(void) {
    struct pl a, c;
    open_plain(&a, 1, 0, 4096, 0);
    small_sndbuf(a.x);
    fill_windows(&a);
    open_plain(&c, 1, 0, 0, 0);
    struct xs sa, sc;
    xs_open(a.x, &RQ_POST, 51, &sa);
    xs_open(c.x, &RQ_POST, 52, &sc);
    xconn_flush(c.x);
    peer_drain(c.pfd, g_pb, sizeof g_pb, 10);
    fill_link(&a, &sa);
    check("other links: link A full", 1, a.x->q_pay >= XC_OUT_HIGH);
    check("other links: C sends past its share of 64/65", 0, xs_send(&sc, g_big, 64535, 0));
    long r = xs_room(&sc);
    check("other links: C has the send-ahead less the 9 held", XC_PEND_STREAM - 9, r);
    check("other links: C's send-ahead accepted", 0, xs_send(&sc, g_big, (size_t)r, 0));
    check("other links: C holds the send-ahead", XC_PEND_STREAM, (long)c.x->pend_n);
    fill_windows(&c);
    uint64_t dl = mono_us() + 2000000;
    while (mono_us() < dl && (c.x->pend_n || xconn_wants_out(c.x))) {
        io_in(c.x, 0);
        xconn_flush(c.x);
        peer_drain(c.pfd, g_pb, sizeof g_pb, 1);
    }
    check("other links: C's send-ahead left once its window opened", 0, (long)c.x->pend_n);
    check("other links: C's queue went to the wire", 0, (long)c.x->q_pay);
    check("other links: A still full", 1, a.x->q_pay >= XC_OUT_HIGH);
    close_plain(&a);
    close_plain(&c);
}

static void t_five_full_links_leave_a_sixth(void) {
    struct pl l[5], f;
    struct xs s[5], sf;
    for (int i = 0; i < 5; i++) {
        open_plain(&l[i], 1, 0, 4096, 0);
        small_sndbuf(l[i].x);
        fill_windows(&l[i]);
        xs_open(l[i].x, &RQ_POST, (uint16_t)(61 + i), &s[i]);
        fill_link(&l[i], &s[i]);
    }
    check("sixth: five links full", 1, xc_queued() >= 5 * XC_OUT_HIGH);
    open_plain(&f, 1, 0, 0, 0);
    fill_windows(&f);
    xs_open(f.x, &RQ_POST, 66, &sf);
    check("sixth: a new stream on a sixth link has more than one MSS of room", 1, xs_room(&sf) > XC_MSS);
    check("sixth: its 32 bytes accepted", 0, xs_send(&sf, g_big, 32, 0));
    xconn_flush(f.x);
    check("sixth: they left in the same pass", 0, (long)f.x->q_pay);
    for (int i = 0; i < 5; i++) close_plain(&l[i]);
    close_plain(&f);
}

static void t_light_stream_behind_bulk_on_its_link(void) {
    struct pl p;
    open_plain(&p, 1, 0, 4096, 0);
    small_sndbuf(p.x);
    fill_windows(&p);
    struct xs bulk, light;
    xs_open(p.x, &RQ_POST, 71, &bulk);
    xs_open(p.x, &RQ_POST, 72, &light);
    xconn_flush(p.x);
    fill_link(&p, &bulk);
    check("behind bulk: link full", 1, p.x->q_pay >= XC_OUT_HIGH);
    check("behind bulk: the bulk stream has no room", 0, xs_room(&bulk));
    check("behind bulk: the light stream gets one MSS", XC_MSS, xs_room(&light));
    check("behind bulk: its 32 bytes accepted", 0, xs_send(&light, g_big, 32, 0));
    check("behind bulk: then it waits its turn", 0, xs_room(&light));
    uint64_t dl = mono_us() + 5000000;
    while (mono_us() < dl && (p.x->q_pay || xconn_wants_out(p.x))) {
        peer_drain(p.pfd, g_pb, sizeof g_pb, 1);
        xconn_io(p.x, EPOLLOUT, 0);
    }
    check("behind bulk: everything reached the wire", 0, (long)p.x->q_pay);
    close_plain(&p);
}

static void t_light_streams_bounded(void) {
    struct pl p;
    open_plain(&p, 1, 0, 4096, 0);
    small_sndbuf(p.x);
    fill_windows(&p);
    static struct xs s[200];
    int n = 0;
    while (n < 200 && !xs_open(p.x, &RQ_POST, (uint16_t)(100 + n), &s[n])) n++;
    check("many light: 200 streams", 200, n);
    xconn_flush(p.x);
    size_t peak = 0;
    for (int round = 0; round < 50; round++) {
        for (int i = 0; i < n; i++) {
            long r = xs_room(&s[i]);
            if (r > 0) xs_send(&s[i], g_big, (size_t)r, 0);
            if (p.x->q_pay > peak) peak = p.x->q_pay;
        }
        xconn_flush(p.x);
        peer_drain(p.pfd, g_pb, 8192, 1);
    }
    check("many light: grants past HIGH happened", 1, peak > XC_OUT_HIGH);
    check("many light: the link stays under HIGH + LOW + one MSS", 1, peak < XC_OUT_HIGH + XC_OUT_LOW + XC_MSS);
    close_plain(&p);
}

static void t_bulk_stream_bounded(void) {
    struct pl p;
    open_plain(&p, 1, 0, 4096, 0);
    small_sndbuf(p.x);
    fill_windows(&p);
    struct xs s;
    xs_open(p.x, &RQ_POST, 81, &s);
    xconn_flush(p.x);
    size_t peak = 0;
    for (int i = 0; i < 1000; i++) {
        long r = xs_room(&s);
        if (r > 0) xs_send(&s, g_big, (size_t)r, 0);
        if (p.x->q_pay > peak) peak = p.x->q_pay;
        xconn_flush(p.x);
    }
    check("bulk: the link filled", 1, peak >= XC_OUT_HIGH);
    check("bulk: the link stays under HIGH + one MSS", 1, peak < XC_OUT_HIGH + XC_MSS);
    close_plain(&p);
}

static void t_low_water_per_link(void) {
    struct pl a, b;
    open_plain(&a, 1, 0, 4096, 0);
    open_plain(&b, 1, 0, 4096, 0);
    small_sndbuf(a.x);
    small_sndbuf(b.x);
    fill_windows(&a);
    fill_windows(&b);
    struct xs sa, sb;
    xs_open(a.x, &RQ_POST, 91, &sa);
    xs_open(b.x, &RQ_POST, 92, &sb);
    fill_link(&b, &sb);
    fill_link(&a, &sa);
    check("low per link: A's stream starved at its full link", 0, xs_room(&sa));
    g_wk_n = 0;
    drain_below_low(&a);
    check("low per link: A fell below low water", 1, a.x->q_pay < XC_OUT_LOW);
    check("low per link: B keeps the loop above low water", 1, xc_queued() >= XC_OUT_LOW);
    check("low per link: A's stream woken once", 1, wakes(91, XW_ROOM));
    check("low per link: B's stream, on a full link, not woken", 0, wakes(92, XW_ROOM));
    check("low per link: room for A's stream", 1, xs_room(&sa) > 0);
    close_plain(&a);
    close_plain(&b);
}

static void t_loop_cap_leaves_held_bytes_a_way(void) {
    struct pl a, b;
    open_plain(&a, 1, 0, 0, 0);
    open_plain(&b, 1, 0, 0, 0);
    fill_windows(&a);
    struct xs sa, sb;
    xs_open(a.x, &RQ_POST, 33, &sa);
    xs_open(b.x, &RQ_POST, 34, &sb);
    xs_send(&sb, g_big, 67535, 0);
    xconn_flush(b.x);
    long held = (long)b.x->pend_n;
    check("cap way: 67535 - 64 * 65535 / 65 held", 3009, held);
    for (int i = 0; i < 200 && xc_queued() < XC_LOOP_CAP; i++) xs_send(&sa, g_big, 300000, 0);
    check("cap way: a link of one flow holds the loop at its cap", 1, xc_queued() >= XC_LOOP_CAP);
    pw_u32(b.pfd, FR_WINDOW_UPDATE, 0, 100000);
    pw_u32(b.pfd, FR_WINDOW_UPDATE, 1, 100000);
    io_in(b.x, 0);
    xconn_flush(b.x);
    check("cap way: the shared link still sends what it held", 0, (long)b.x->pend_n);
    check("cap way: the loop was at its cap", 1, xc_queued() >= XC_LOOP_CAP);
    close_plain(&a);
    check("cap way: nothing counted after", 0, (long)xc_queued());
    close_plain(&b);
}

static void t_own_link_is_not_counted(void) {
    struct pl p;
    struct xs s;
    open_plain(&p, 0, 0, 4096, 0);
    small_sndbuf(p.x);
    fill_windows(&p);
    xs_open(p.x, &RQ_POST, 35, &s);
    fill_link(&p, &s);
    check("count: a link of its own flow is not counted", 1, p.x->q_pay >= XC_OUT_HIGH && !xc_queued());
    close_plain(&p);
}

static void link_end_wakes(int how) {
    struct pl a, b;
    open_plain(&a, 1, 0, 0, 0);
    open_plain(&b, 1, 0, 0, 0);
    fill_windows(&a);
    fill_windows(&b);
    struct xs sa, sb;
    xs_open(a.x, &RQ_POST, 31, &sa);
    xs_open(b.x, &RQ_POST, 32, &sb);
    xs_send(&sb, g_big, 1000, 0);
    for (int i = 0; i < 200 && xc_queued() < XC_LOOP_CAP; i++) xs_send(&sa, g_big, 300000, 0);
    check("link end: A holds the loop at its cap", 1, xc_queued() >= XC_LOOP_CAP);
    check("link end: B, with bytes queued, starved by the loop cap", 0, xs_room(&sb));
    g_wk_n = 0;
    if (how == 2) {
        for (int i = 0; i < 20000 && a.x->q_pay; i++) {
            peer_drain(a.pfd, g_pb, sizeof g_pb, 0);
            xconn_flush(a.x);
        }
    } else if (how) {
        xconn_free(a.x);
        a.x = NULL;
    } else {
        xconn_fail(a.x, H2_EIO);
    }
    check("link end: queue below low water", 1, xc_queued() < XC_OUT_LOW);
    check(how == 2 ? "link end: B woken by the drain" : how ? "link end: B woken by the free" : "link end: B woken by the failure",
          1, wakes(32, XW_ROOM));
    check("link end: room for B", 1, xs_room(&sb) > 0);
    close_plain(&a);
    close_plain(&b);
}

static void t_link_end_wakes_starved(void) {
    for (int how = 0; how < 3; how++) link_end_wakes(how);
}

static void t_control_ignores_high_water(void) {
    struct pl a, b;
    open_plain(&a, 1, 0, 0, 0);
    open_plain(&b, 1, 0, 0, 0);
    fill_windows(&a);
    fill_windows(&b);
    struct xs sa, sb;
    xs_open(a.x, &RQ_POST, 1, &sa);
    xs_open(b.x, &RQ_POST, 2, &sb);
    xconn_flush(b.x);
    peer_drain(b.pfd, g_pb, sizeof g_pb, 10);
    xs_send(&sa, g_big, 204800, 0);
    xs_send(&sb, g_big, 102400, 0);
    check("control: thread queue above high water", 1, xc_queued() > XC_OUT_HIGH);
    pw(b.pfd, FR_PING, 0, 0, "12345678", 8);
    check("control: ping read", 0, io_in(b.x, 0));
    size_t n = 0;
    uint64_t dl = mono_us() + 3000000;
    while (mono_us() < dl) {
        xconn_flush(b.x);
        n += peer_drain(b.pfd, g_pb + n, sizeof g_pb - n, 10);
        if (!xconn_wants_out(b.x) && n) break;
    }
    int k = parse(g_pb, n, g_fv, 8192);
    long before = 0, after = 0;
    int ack = -1;
    for (int i = 0; i < k; i++) {
        if (g_fv[i].type == FR_PING && (g_fv[i].flags & FLAG_ACK)) ack = i;
        else if (g_fv[i].type == FR_DATA) {
            if (ack < 0) before += g_fv[i].len;
            else after += g_fv[i].len;
        }
    }
    check("control: PING ACK sent", 1, ack >= 0);
    check("control: ACK carries the opaque data", 0, ack >= 0 ? memcmp(g_fv[ack].p, "12345678", 8) : -1);
    check("control: all DATA ahead of the ACK", 102400, before);
    check("control: no DATA after the ACK", 0, after);
    close_plain(&a);
    close_plain(&b);
}

static long g_flood_sent;

static long flood(unsigned type, unsigned flags, uint32_t len, int reads, long *peak) {
    struct pl p;
    open_plain(&p, 1, 0, 4096, 0);
    small_sndbuf(p.x);
    fcntl(p.pfd, F_SETFL, fcntl(p.pfd, F_GETFL) | O_NONBLOCK);
    static unsigned char b[64 * 17];
    size_t n = 0;
    for (int i = 0; i < 64; i++) n += frame(b + n, len, type, flags, 0, "12345678");
    long sent = 0;
    *peak = 0;
    uint64_t dl = mono_us() + 10000000;
    while (mono_us() < dl && sent < (4L << 20) && p.x->state == XC_LIVE) {
        ssize_t w = write(p.pfd, b, n);
        if (w > 0) sent += w;
        xconn_io(p.x, EPOLLIN | EPOLLOUT, 0);
        while (reads && read(p.pfd, g_pb, sizeof g_pb) > 0) {}
        long q = (long)p.x->out.n;
        if (q > *peak) *peak = q;
    }
    long st = p.x->state;
    g_flood_sent = sent;
    close_plain(&p);
    return st;
}

static void t_control_flood_closes(void) {
    long peak = 0;
    check("flood: PING flood closes the link", XC_DEAD, flood(FR_PING, 0, 8, 0, &peak));
    check("flood: PING ACKs held to 262144", 1, peak <= 262144);
    check("flood: SETTINGS flood closes the link", XC_DEAD, flood(FR_SETTINGS, 0, 0, 0, &peak));
    check("flood: SETTINGS ACKs held to 262144", 1, peak <= 262144);
    check("flood: a reading peer gets 4 MiB of PINGs answered", XC_LIVE, flood(FR_PING, 0, 8, 1, &peak));
    check("flood: all 4 MiB went in", 1, g_flood_sent >= (4L << 20));
}

static void t_coalesced_credit_over_ceiling(void) {
    struct pl p;
    open_plain(&p, 1, 0, 0, 0);
    low_hold(p.x, 4095);
    xconn_discard(p.x);
    struct xs u;
    xs_open(p.x, &RQ_POST, 1, &u);
    p.x->q_ctl = XC_CTL_MAX - 4;
    p.x->st[u.slot].disc = 1u << 20;
    xconn_flush(p.x);
    check("ceiling: the link is dead in the same pass", XC_DEAD, p.x->state);
    close_plain(&p);
}

static int tls_link_rcv(struct tp *p, struct xconn **x, int rcvbuf) {
    if (tp_start_rcv(p, "h2", rcvbuf)) return -1;
    struct tr_node n = tls_node(g_port);
    *x = xconn_new(&n, 0, 1);
    int rc = xconn_dial(*x, 3);
    if (tp_finish(p)) return rc ? rc : -2;
    return rc;
}

static int tls_link(struct tp *p, struct xconn **x) { return tls_link_rcv(p, x, 0); }

static void t_control_flood_tls(void) {
    struct tp p;
    struct xconn *x;
    check("flood tls: link", 0, tls_link_rcv(&p, &x, 4096));
    xconn_adopt(x, 0);
    small_sndbuf(x);
    static unsigned char msg[16384];
    size_t m = 0;
    while (m + 9 <= sizeof msg) m += frame(msg + m, 0, FR_SETTINGS, 0, 0, NULL);
    long peak = 0, peak_ctl = 0, sent = 0;
    uint64_t dl = mono_us() + 10000000;
    while (mono_us() < dl && sent < (8L << 20) && x->state == XC_LIVE) {
        if (tp_seal(p.sd, p.s.fd, msg, m)) break;
        sent += (long)m;
        xconn_io(x, EPOLLIN | EPOLLOUT, 0);
        if ((long)x->out.n > peak) peak = (long)x->out.n;
        if ((long)x->q_ctl > peak_ctl) peak_ctl = (long)x->q_ctl;
    }
    check("flood tls: SETTINGS flood closes the link", XC_DEAD, x->state);
    check("flood tls: queued ACK records held to 262144", 1, peak <= 262144);
    check("flood tls: control count held to the ceiling", 1, peak_ctl <= XC_CTL_MAX);
    xconn_free(x);
    tp_free(&p);
}

static void t_control_ceiling_counts_records(void) {
    static const unsigned char op[8] = { 1, 2, 3, 4, 5, 6, 7, 8 };
    struct tp p;
    struct xconn *x;
    check("ceiling records: tls link", 0, tls_link(&p, &x));
    xconn_adopt(x, 0);
    x->q_ctl = XC_CTL_MAX - 30;
    unsigned char msg[32];
    size_t m = frame(msg, 8, FR_PING, 0, 0, op);
    tp_seal(p.sd, p.s.fd, msg, m);
    io_in(x, 0);
    check("ceiling records: a 39 B PING ACK record past 30 B left fails the link", XC_DEAD, x->state);
    xconn_free(x);
    tp_free(&p);
    struct pl q;
    open_plain(&q, 1, 0, 0, 0);
    q.x->q_ctl = XC_CTL_MAX - 30;
    pw(q.pfd, FR_PING, 0, 0, op, 8);
    io_in(q.x, 0);
    check("ceiling records: a 17 B plain PING ACK within 30 B left is taken", XC_LIVE, q.x->state);
    xconn_flush(q.x);
    check("ceiling records: the plain PING ACK went out", 17, (long)peer_drain(q.pfd, g_pb, sizeof g_pb, 30));
    close_plain(&q);
}

static void t_staging_per_link(void) {
    struct tp p[2];
    struct xconn *x[2];
    for (int i = 0; i < 2; i++) {
        check("staging: tls link", 0, tls_link(&p[i], &x[i]));
        xconn_adopt(x[i], 0);
    }
    struct xs s[2];
    for (int i = 0; i < 2; i++) xs_open(x[i], &RQ_GET, (uint16_t)i, &s[i]);
    for (int i = 0; i < 2; i++) xconn_flush(x[i]);
    for (int i = 0; i < 2; i++) {
        size_t n = 0;
        unsigned char inner = 0;
        int rc = rec_open(p[i].cd, p[i].s.fd, g_rec, sizeof g_rec, &n, &inner);
        check("staging: preface record opens", 0, rc);
        check("staging: preface record holds the preface", 70, (long)n);
        rc = rec_open(p[i].cd, p[i].s.fd, g_rec, sizeof g_rec, &n, &inner);
        check("staging: frame record opens with this link's keys", 0, rc);
        struct fv f[4];
        int k = rc ? 0 : parse(g_rec, n, f, 4);
        check("staging: one frame in the record", 1, k);
        check("staging: it is this link's HEADERS", FR_HEADERS, k ? (long)f[0].type : -1);
        check("staging: the frame fills the record", (long)n, k ? (long)(9 + f[0].len) : -1);
        usleep(20000);
        check("staging: nothing more on this socket", 0, fd_pending(p[i].s.fd));
    }
    for (int i = 0; i < 2; i++) {
        xconn_free(x[i]);
        tp_free(&p[i]);
    }
}

static int next_rec(struct tp *p, struct fv *f, int max, size_t *n) {
    unsigned char inner = 0;
    *n = 0;
    if (rec_open(p->cd, p->s.fd, g_rec, sizeof g_rec, n, &inner)) return -1;
    return parse(g_rec, *n, f, max);
}

static void t_records_alone(void) {
    struct tp p;
    struct xconn *x;
    struct fv f[8];
    size_t n = 0;
    check("alone: tls link", 0, tls_link(&p, &x));
    xconn_adopt(x, 0);
    struct xs g, u;
    check("alone: GET opened", 0, xs_open(x, &RQ_GET, 1, &g));
    xconn_flush(x);
    unsigned char inner = 0;
    check("alone: preface record opens", 0, rec_open(p.cd, p.s.fd, g_rec, sizeof g_rec, &n, &inner));
    check("alone: preface record 70 B", 70, (long)n);
    int k = next_rec(&p, f, 8, &n);
    check("alone: HEADERS record one frame", 1, k);
    check("alone: HEADERS record is HEADERS", FR_HEADERS, k == 1 ? (long)f[0].type : -1);
    check("alone: HEADERS record holds only it", (long)n, k == 1 ? (long)(9 + f[0].len) : -1);
    static const unsigned char op[8] = { 9, 8, 7, 6, 5, 4, 3, 2 };
    unsigned char msg[64];
    size_t m = frame(msg, 0, FR_SETTINGS, 0, 0, NULL);
    m += frame(msg + m, 8, FR_PING, 0, 0, op);
    check("alone: peer writes SETTINGS and PING", 0, tp_seal(p.sd, p.s.fd, msg, m));
    io_in(x, 0);
    xconn_flush(x);
    k = next_rec(&p, f, 8, &n);
    check("alone: SETTINGS ACK record 9 B", 9, (long)n);
    check("alone: SETTINGS ACK alone", 1, k == 1 && f[0].type == FR_SETTINGS && f[0].flags == FLAG_ACK);
    k = next_rec(&p, f, 8, &n);
    check("alone: PING ACK record 17 B", 17, (long)n);
    check("alone: PING ACK alone", 1, k == 1 && f[0].type == FR_PING && f[0].flags == FLAG_ACK);
    check("alone: POST opened", 0, xs_open(x, &RQ_POST, 2, &u));
    check("alone: 100 B sent", 0, xs_send(&u, g_big, 100, 0));
    xconn_flush(x);
    k = next_rec(&p, f, 8, &n);
    check("alone: POST HEADERS record one frame", 1, k);
    check("alone: POST HEADERS record is HEADERS", FR_HEADERS, k == 1 ? (long)f[0].type : -1);
    check("alone: POST HEADERS record holds only it", (long)n, k == 1 ? (long)(9 + f[0].len) : -1);
    k = next_rec(&p, f, 8, &n);
    check("alone: DATA record 109 B", 109, (long)n);
    check("alone: DATA record is one DATA of 100", 1, k == 1 && f[0].type == FR_DATA && f[0].len == 100);
    usleep(20000);
    check("alone: nothing more", 0, fd_pending(p.s.fd));
    xconn_free(x);
    tp_free(&p);
}

static int rec_lens(struct tp *p, size_t *lens, unsigned char (*head)[9], int want) {
    int k = 0;
    while (k < want) {
        size_t n = 0;
        unsigned char inner = 0;
        if (rec_open(p->cd, p->s.fd, g_rec, sizeof g_rec, &n, &inner)) break;
        lens[k] = n;
        if (head) memcpy(head[k], g_rec, n < 9 ? n : 9);
        k++;
    }
    return k;
}

static void lens_expect(const char *what, const size_t *got, const size_t *want, int n) {
    for (int i = 0; i < n; i++) {
        if (got[i] == want[i]) continue;
        printf("  %s: record %d is %zu, want %zu; got", what, i + 1, got[i], want[i]);
        for (int j = 0; j < n; j++) printf(" %zu", got[j]);
        printf("\n");
        check(what, (long)want[i], (long)got[i]);
        return;
    }
    check(what, 0, 0);
}

static int is_data_head(const unsigned char *h, uint32_t len, uint32_t sid) {
    uint32_t l = ((uint32_t)h[0] << 16) | ((uint32_t)h[1] << 8) | h[2];
    return l == len && h[3] == FR_DATA && (be32(h + 5) & 0x7fffffffu) == sid;
}

static void get_flushed(struct tp *p, struct xconn *x, const char *what) {
    struct xs g;
    char nm[80];
    snprintf(nm, sizeof nm, "%s: GET opened", what);
    check(nm, 0, xs_open(x, &RQ_GET, 1, &g));
    xconn_flush(x);
    size_t lens[2];
    snprintf(nm, sizeof nm, "%s: preface and GET HEADERS records", what);
    check(nm, 2, rec_lens(p, lens, NULL, 2));
}

static void t_units_in_records(void) {
    struct tp p;
    struct xconn *x;
    check("units: tls link", 0, tls_link(&p, &x));
    xconn_adopt(x, 0);
    get_flushed(&p, x, "units");
    struct xs u;
    check("units: POST opened", 0, xs_open(x, &RQ_POST, 2, &u));
    check("units: 40000 B sent", 0, xs_send(&u, g_big, 40000, 0));
    xconn_flush(x);
    size_t got[3] = { 0 };
    unsigned char head[3][9];
    check("units: POST HEADERS record", 1, rec_lens(&p, got, NULL, 1));
    check("units: three DATA records", 3, rec_lens(&p, got, head, 3));
    static const size_t want[3] = { 16384, 16384, 7259 };
    lens_expect("units: 16384 / 16384 / 7259", got, want, 3);
    check("units: DATA 16375 fills record 1", 1, is_data_head(head[0], 16375, u.sid));
    check("units: DATA 16375 fills record 2", 1, is_data_head(head[1], 16375, u.sid));
    check("units: DATA 7250 in record 3", 1, is_data_head(head[2], 7250, u.sid));
    usleep(20000);
    check("units: nothing more", 0, fd_pending(p.s.fd));
    xconn_free(x);
    tp_free(&p);
}

static void t_flush_keeps_unit(void) {
    struct tp p;
    struct xconn *x;
    check("keep unit: tls link", 0, tls_link(&p, &x));
    xconn_adopt(x, 0);
    struct xs u;
    check("keep unit: POST opened", 0, xs_open(x, &RQ_POST, 2, &u));
    xconn_flush(x);
    size_t got[2] = { 0 };
    check("keep unit: preface and POST HEADERS", 2, rec_lens(&p, got, NULL, 2));
    uint16_t slot = x->st[u.slot].h2slot;
    check("keep unit: DATA of 3000 begun", 0, h2m_send_begin(&x->h2, slot, 3000, 0));
    check("keep unit: first 1000 B put", 0, h2m_send_put(&x->h2, g_big, 1000));
    xconn_flush(x);
    usleep(20000);
    check("keep unit: no record for part of the unit", 0, fd_pending(p.s.fd));
    check("keep unit: last 2000 B put", 0, h2m_send_put(&x->h2, g_big + 1000, 2000));
    xconn_flush(x);
    struct fv f[4];
    size_t n = 0;
    int k = next_rec(&p, f, 4, &n);
    check("keep unit: one record of 3009 B", 3009, (long)n);
    check("keep unit: it holds the whole DATA frame", 1, k == 1 && f[0].type == FR_DATA && f[0].len == 3000);
    usleep(20000);
    check("keep unit: nothing more", 0, fd_pending(p.s.fd));
    xconn_free(x);
    tp_free(&p);
}

static void t_slow_stream_does_not_stop_fast(void) {
    struct pl p;
    open_plain(&p, 1, 0, 0, 0);
    struct xs a, b;
    xs_open(p.x, &RQ_GET, 1, &a);
    xs_open(p.x, &RQ_GET, 2, &b);
    xconn_flush(p.x);
    peer_drain(p.pfd, g_pb, sizeof g_pb, 10);
    unsigned char *buf = malloc(896 * (9 + 16384) + 64);
    size_t m = 0;
    m += frame(buf + m, 1, FR_HEADERS, FLAG_END_HEADERS, 1, ST200);
    m += frame(buf + m, 1, FR_HEADERS, FLAG_END_HEADERS, 3, ST200);
    static unsigned char fa[16384], fb[16384];
    memset(fa, 'a', sizeof fa);
    memset(fb, 'b', sizeof fb);
    for (int i = 0; i < 512; i++) {
        if (i < 384) m += frame(buf + m, 16384, FR_DATA, 0, 1, fa);
        m += frame(buf + m, 16384, FR_DATA, 0, 3, fb);
    }
    struct bg g;
    bg_start(&g, p.pfd, buf, m);
    size_t bgot = 0;
    int bad = 0, rc = 0;
    uint64_t dl = mono_us() + 20000000;
    while (mono_us() < dl && bgot < 8388608) {
        struct pollfd q = { .fd = p.x->link.fd, .events = POLLIN };
        if (poll(&q, 1, 50) > 0) rc |= xconn_io(p.x, EPOLLIN, 0);
        xconn_flush(p.x);
        peer_drain(p.pfd, g_pb, sizeof g_pb, 0);
        size_t got;
        while (!xs_read(&b, g_pb, sizeof g_pb, &got) && got) {
            for (size_t i = 0; i < got; i++) bad += g_pb[i] != 'b';
            bgot += got;
        }
    }
    pthread_join(g.th, NULL);
    for (int i = 0; i < 20; i++) {
        struct pollfd q = { .fd = p.x->link.fd, .events = POLLIN };
        if (poll(&q, 1, 10) <= 0) break;
        rc |= xconn_io(p.x, EPOLLIN, 0);
    }
    check("slow: no link error", 0, rc);
    check("slow: B read all 8 MiB", 8388608, (long)bgot);
    check("slow: B bytes are B's", 0, bad);
    check("slow: the socket was read to empty", 0, fd_pending(p.x->link.fd));
    check("slow: A held its whole 6 MiB window", 6291456, (long)p.x->held_n);
    int end;
    check("slow: A held all 6291456", 6291456, (long)read_all_of(&a, NULL, 0, &end));
    free(buf);
    close_plain(&p);
}

static void t_stream_credit_on_consumption(void) {
    struct pl p;
    open_plain(&p, 1, 0, 0, 0);
    low_hold(p.x, 4095);
    struct xs a;
    xs_open(p.x, &RQ_GET, 1, &a);
    xconn_flush(p.x);
    peer_drain(p.pfd, g_pb, sizeof g_pb, 10);
    pw(p.pfd, FR_HEADERS, FLAG_END_HEADERS, 1, ST200, 1);
    pw(p.pfd, FR_DATA, 0, 1, NULL, 16384);
    pw(p.pfd, FR_DATA, 0, 1, NULL, 16384);
    pw(p.pfd, FR_DATA, 0, 1, NULL, 7232);
    for (int i = 0; i < 10; i++) {
        struct pollfd q = { .fd = p.x->link.fd, .events = POLLIN };
        if (poll(&q, 1, 20) <= 0) break;
        xconn_io(p.x, EPOLLIN, 0);
    }
    xconn_flush(p.x);
    int k = peer_frames(p.pfd, 20);
    check("consumption: connection credit 40000 on arrival", 40000, wu_sum(k, 0, NULL, NULL));
    check("consumption: no stream credit on arrival", 0, wu_sum(k, 1, NULL, NULL));
    size_t got = 0;
    xs_read(&a, g_big, sizeof g_big, &got);
    check("consumption: 40000 read", 40000, (long)got);
    xconn_flush(p.x);
    k = peer_frames(p.pfd, 20);
    int nf = 0;
    uint32_t mn = 0;
    check("consumption: stream credit 40000", 40000, wu_sum(k, 1, &nf, &mn));
    check("consumption: in five reads of at most 8192", 5, nf);
    check("consumption: the last slice 7232", 7232, (long)mn);
    check("consumption: no connection credit on reading", 0, count_type(k, FR_WINDOW_UPDATE, 0));
    close_plain(&p);
}

static void t_credit_read_units(void) {
    struct tp p;
    struct xconn *x;
    struct fv f[8];
    size_t n = 0;
    check("read units: tls link", 0, tls_link(&p, &x));
    xconn_adopt(x, 0);
    low_hold(x, 4095);
    struct xs g;
    check("read units: GET opened", 0, xs_open(x, &RQ_GET, 1, &g));
    xconn_flush(x);
    unsigned char inner = 0;
    rec_open(p.cd, p.s.fd, g_rec, sizeof g_rec, &n, &inner);
    rec_open(p.cd, p.s.fd, g_rec, sizeof g_rec, &n, &inner);
    static unsigned char msg[16384];
    size_t m = frame(msg, 1, FR_HEADERS, FLAG_END_HEADERS, 1, ST200);
    m += frame(msg + m, 10000, FR_DATA, 0, 1, NULL);
    tp_seal(p.sd, p.s.fd, msg, m);
    m = frame(msg, 10000, FR_DATA, 0, 1, NULL);
    tp_seal(p.sd, p.s.fd, msg, m);
    for (int i = 0; i < 10 && xs_status(&g) != 200; i++) io_in(x, 0);
    for (int i = 0; i < 10 && x->held_n < 20000; i++) io_in(x, 0);
    check("read units: 20000 held", 20000, (long)x->held_n);
    xconn_flush(x);
    int k = next_rec(&p, f, 8, &n);
    check("read units: WU(0, 10000) on arrival", 1, k == 1 && f[0].sid == 0 && be32(f[0].p) == 10000);
    k = next_rec(&p, f, 8, &n);
    check("read units: and for the second frame", 1, k == 1 && f[0].sid == 0 && be32(f[0].p) == 10000);
    size_t got = 0;
    check("read units: one read of 20000", 0, xs_read(&g, g_big, 20000, &got));
    check("read units: got 20000", 20000, (long)got);
    xconn_flush(x);
    k = next_rec(&p, f, 8, &n);
    check("read units: WU(1, 8192) alone", 1, k == 1 && f[0].sid == 1 && be32(f[0].p) == 8192);
    k = next_rec(&p, f, 8, &n);
    check("read units: WU(1, 8192) again", 1, k == 1 && f[0].sid == 1 && be32(f[0].p) == 8192);
    usleep(20000);
    check("read units: 3616 kept", 0, fd_pending(p.s.fd));
    m = frame(msg, 1000, FR_DATA, 0, 1, NULL);
    tp_seal(p.sd, p.s.fd, msg, m);
    for (int i = 0; i < 10 && !x->held_n; i++) io_in(x, 0);
    check("read units: 1000 read", 0, xs_read(&g, g_big, 1000, &got));
    xconn_flush(x);
    k = next_rec(&p, f, 8, &n);
    check("read units: WU(1, 4616) alone", 1, k == 1 && f[0].sid == 1 && be32(f[0].p) == 4616);
    usleep(20000);
    check("read units: nothing more", 0, fd_pending(p.s.fd));
    xs_close(&g);
    xconn_free(x);
    tp_free(&p);
}

static void t_nowner_credit(void) {
    struct pl p;
    open_plain(&p, 1, 0, 0, 0);
    low_hold(p.x, 4095);
    struct xs u;
    xs_open(p.x, &RQ_POST, 1, &u);
    xs_send(&u, g_big, 10, 1);
    xconn_flush(p.x);
    peer_drain(p.pfd, g_pb, sizeof g_pb, 10);
    xs_close(&u);
    check("nowner: the POST waits for its answer", 1, (long)xconn_streams(p.x));
    xconn_flush(p.x);
    check("nowner: nothing sent at the hand-off", 0, (long)peer_drain(p.pfd, g_pb, sizeof g_pb, 10));
    static const unsigned char op[8] = { 1, 2, 3, 4, 5, 6, 7, 8 };
    static unsigned char msg[9 + 1 + 9 + 8192 + 9 + 8];
    size_t m = frame(msg, 1, FR_HEADERS, FLAG_END_HEADERS, 1, ST200);
    m += frame(msg + m, 8192, FR_DATA, 0, 1, NULL);
    m += frame(msg + m, 8, FR_PING, 0, 0, op);
    wr_all(p.pfd, msg, m);
    for (int i = 0; i < 10 && !xconn_wants_out(p.x); i++) io_in(p.x, 0);
    xconn_flush(p.x);
    int k = peer_frames(p.pfd, 20);
    check("nowner: three frames", 3, k);
    check("nowner: WU(0, 8192) first, on arrival", 1, k == 3 && wu_is(k, 0, 0, 8192));
    check("nowner: then the PING ACK of the same read", 1, k == 3 && g_fv[1].type == FR_PING);
    check("nowner: then WU(1, 8192)", 1, k == 3 && g_fv[2].sid == 1 && be32(g_fv[2].p) == 8192);
    check("nowner: nothing held", 0, (long)p.x->held_n);
    pw(p.pfd, FR_DATA, FLAG_END_STREAM, 1, NULL, 8192);
    for (int i = 0; i < 10 && xconn_streams(p.x); i++) io_in(p.x, 0);
    xconn_flush(p.x);
    k = peer_frames(p.pfd, 20);
    check("nowner: the ended answer still credited, conn", 8192, wu_sum(k, 0, NULL, NULL));
    check("nowner: the ended answer still credited, stream", 8192, wu_sum(k, 1, NULL, NULL));
    check("nowner: the entry freed after", 0, (long)xconn_streams(p.x));
    close_plain(&p);
}

static void answer_20000(int fd, unsigned end) {
    static unsigned char msg[9 + 1 + 9 + 16384 + 9 + 3616];
    size_t m = frame(msg, 1, FR_HEADERS, FLAG_END_HEADERS, 1, ST200);
    m += frame(msg + m, 16384, FR_DATA, 0, 1, NULL);
    m += frame(msg + m, 3616, FR_DATA, end, 1, NULL);
    wr_all(fd, msg, m);
}

static void t_close_refund_open(void) {
    struct pl p;
    open_plain(&p, 1, 0, 0, 0);
    low_hold(p.x, 4095);
    struct xs g;
    xs_open(p.x, &RQ_GET, 1, &g);
    xconn_flush(p.x);
    peer_drain(p.pfd, g_pb, sizeof g_pb, 10);
    answer_20000(p.pfd, 0);
    for (int i = 0; i < 10 && p.x->held_n < 20000; i++) io_in(p.x, 0);
    check("refund open: 20000 held", 20000, (long)p.x->held_n);
    xconn_flush(p.x);
    int k = peer_frames(p.pfd, 20);
    check("refund open: WU(0, 16384) alone on arrival", 1, k == 1 && wu_is(k, 0, 0, 16384));
    xs_close(&g);
    xconn_flush(p.x);
    k = peer_frames(p.pfd, 20);
    check("refund open: RST_STREAM(1, CANCEL) alone", 1, k == 1 && rst_is(k, 0, 1));
    check("refund open: the unread bytes not credited again", 3616, p.x->h2.in_conn.unsent);
    check("refund open: nothing held", 0, (long)p.x->held_n);
    close_plain(&p);
}

static void t_close_refund_ended(void) {
    struct pl p;
    open_plain(&p, 1, 0, 0, 0);
    low_hold(p.x, 4095);
    struct xs g;
    xs_open(p.x, &RQ_GET, 1, &g);
    xconn_flush(p.x);
    peer_drain(p.pfd, g_pb, sizeof g_pb, 10);
    answer_20000(p.pfd, FLAG_END_STREAM);
    for (int i = 0; i < 10 && !xs_ready(&g); i++) io_in(p.x, 0);
    for (int i = 0; i < 10 && p.x->held_n < 20000; i++) io_in(p.x, 0);
    check("refund ended: 20000 held", 20000, (long)p.x->held_n);
    check("refund ended: the stream ended", 1, (long)p.x->st[g.slot].ended);
    xs_close(&g);
    xconn_flush(p.x);
    int k = peer_frames(p.pfd, 20);
    check("refund ended: WU(0, 16384) of the arrival alone, no RST", 1, k == 1 && wu_is(k, 0, 0, 16384));
    check("refund ended: the unread bytes not credited again", 3616, p.x->h2.in_conn.unsent);
    check("refund ended: nothing held", 0, (long)p.x->held_n);
    check("refund ended: no stream left", 0, (long)xconn_streams(p.x));
    close_plain(&p);
}

static void t_close_refund_nowner(void) {
    struct pl p;
    open_plain(&p, 1, 0, 0, 0);
    low_hold(p.x, 4095);
    struct xs u;
    xs_open(p.x, &RQ_POST, 1, &u);
    xs_send(&u, g_big, 10, 1);
    xconn_flush(p.x);
    peer_drain(p.pfd, g_pb, sizeof g_pb, 10);
    pw(p.pfd, FR_DATA, 0, 1, NULL, 5000);
    for (int i = 0; i < 10 && p.x->held_n < 5000; i++) io_in(p.x, 0);
    check("refund nowner: 5000 held", 5000, (long)p.x->held_n);
    xs_close(&u);
    check("refund nowner: handed off", 1, (long)xconn_streams(p.x));
    xconn_flush(p.x);
    int k = peer_frames(p.pfd, 20);
    check("refund nowner: WU(0, 5000) of the arrival alone, no RST", 1, k == 1 && wu_is(k, 0, 0, 5000));
    check("refund nowner: nothing held", 0, (long)p.x->held_n);
    pw(p.pfd, FR_HEADERS, FLAG_END_HEADERS, 1, ST200, 1);
    pw(p.pfd, FR_DATA, 0, 1, NULL, 8192);
    for (int i = 0; i < 10 && !xconn_wants_out(p.x); i++) io_in(p.x, 0);
    xconn_flush(p.x);
    k = peer_frames(p.pfd, 20);
    check("refund nowner: a later read two frames", 2, k);
    check("refund nowner: WU(0, 8192)", 1, k == 2 && g_fv[0].sid == 0 && be32(g_fv[0].p) == 8192);
    check("refund nowner: WU(1, 8192)", 1, k == 2 && g_fv[1].sid == 1 && be32(g_fv[1].p) == 8192);
    close_plain(&p);
}

static void t_dead_link_no_refund(void) {
    struct pl p;
    open_plain(&p, 1, 0, 0, 0);
    struct xs g;
    xs_open(p.x, &RQ_GET, 1, &g);
    xconn_flush(p.x);
    peer_drain(p.pfd, g_pb, sizeof g_pb, 10);
    answer_20000(p.pfd, 0);
    shutdown(p.pfd, SHUT_WR);
    for (int i = 0; i < 10 && p.x->state == XC_LIVE; i++) io_in(p.x, 0);
    check("dead refund: the link died", XC_DEAD, p.x->state);
    check("dead refund: 20000 still held", 20000, (long)p.x->held_n);
    static unsigned char b[20000];
    size_t got = 0;
    check("dead refund: a read of 12000", 0, xs_read(&g, b, 12000, &got));
    check("dead refund: 12000 read", 12000, (long)got);
    check("dead refund: 8000 left", 8000, (long)p.x->held_n);
    uint64_t q = p.x->pt_q;
    xs_close(&g);
    check("dead refund: nothing written", 0, (long)(p.x->pt_q - q));
    check("dead refund: nothing queued", 0, (long)p.x->out.n);
    check("dead refund: held back to 0", 0, (long)p.x->held_n);
    xconn_flush(p.x);
    check("dead refund: nothing on the wire", 0, (long)peer_drain(p.pfd, g_pb, sizeof g_pb, 10));
    close_plain(&p);
}

static void t_nowner_freed_on_fail(void) {
    struct pl p;
    open_plain(&p, 1, 0, 0, 0);
    struct xs u;
    xs_open(p.x, &RQ_POST, 1, &u);
    xs_send(&u, g_big, 10, 1);
    xconn_flush(p.x);
    peer_drain(p.pfd, g_pb, sizeof g_pb, 10);
    xs_close(&u);
    unsigned char msg[256];
    size_t m = frame(msg, 1, FR_HEADERS, FLAG_END_HEADERS, 1, ST200);
    m += frame(msg + m, 100, FR_DATA, FLAG_END_STREAM, 1, NULL);
    m += frame(msg + m, 1, FR_CONTINUATION, FLAG_END_HEADERS, 1, ST200);
    wr_all(p.pfd, msg, m);
    for (int i = 0; i < 10 && p.x->state == XC_LIVE; i++) io_in(p.x, 0);
    check("nowner fail: the link died", XC_DEAD, p.x->state);
    check("nowner fail: the ended answer freed", 0, (long)xconn_streams(p.x));
    close_plain(&p);
}

static void t_discard_close_credit(void) {
    struct pl p;
    open_plain(&p, 1, 0, 0, 0);
    low_hold(p.x, 4095);
    xconn_discard(p.x);
    struct xs u;
    xs_open(p.x, &RQ_POST, 1, &u);
    xconn_flush(p.x);
    peer_drain(p.pfd, g_pb, sizeof g_pb, 10);
    unsigned char msg[16384];
    size_t m = frame(msg, 1, FR_HEADERS, FLAG_END_HEADERS, 1, ST200);
    m += frame(msg + m, 5000, FR_DATA, 0, 1, NULL);
    m += frame(msg + m, 5000, FR_DATA, 0, 1, NULL);
    wr_all(p.pfd, msg, m);
    for (int i = 0; i < 10 && !xconn_wants_out(p.x); i++) io_in(p.x, 0);
    xs_close(&u);
    xconn_flush(p.x);
    int k = peer_frames(p.pfd, 20);
    check("discard close: four frames", 4, k);
    check("discard close: WU(1, 5000) for the first", 1, wu_is(k, 0, 1, 5000));
    check("discard close: WU(0, 5000) of its arrival", 1, wu_is(k, 1, 0, 5000));
    check("discard close: WU(0, 5000) of the second", 1, wu_is(k, 2, 0, 5000));
    check("discard close: RST_STREAM(1, CANCEL), the waiting 5000 dropped", 1, rst_is(k, 3, 1));
    close_plain(&p);
}

static void t_nowner_discard_gate(void) {
    struct pl p;
    open_plain(&p, 1, 0, 0, 0);
    low_hold(p.x, 4095);
    xconn_discard(p.x);
    struct xs u;
    xs_open(p.x, &RQ_POST, 1, &u);
    xs_send(&u, g_big, 10, 1);
    xconn_flush(p.x);
    peer_drain(p.pfd, g_pb, sizeof g_pb, 10);
    uint16_t idx = u.slot;
    xs_close(&u);
    pw(p.pfd, FR_HEADERS, FLAG_END_HEADERS, 1, ST200, 1);
    pw(p.pfd, FR_DATA, 0, 1, NULL, 5000);
    for (int i = 0; i < 10 && !xconn_wants_out(p.x); i++) io_in(p.x, 0);
    check("nowner gate: one pair queued", 26, (long)(p.x->pt_q - p.x->pt_s));
    pw(p.pfd, FR_DATA, FLAG_END_STREAM, 1, NULL, 5000);
    for (int i = 0; i < 10 && !p.x->st[idx].ended; i++) io_in(p.x, 0);
    check("nowner gate: and the second arrival, no stream credit", 39, (long)(p.x->pt_q - p.x->pt_s));
    check("nowner gate: 5000 wait for it", 5000, (long)p.x->st[idx].disc);
    check("nowner gate: the ended entry kept for its credit", 1, (long)xconn_streams(p.x));
    xconn_flush(p.x);
    xconn_flush(p.x);
    int k = peer_frames(p.pfd, 20);
    check("nowner gate: two pairs in all", 4, k);
    check("nowner gate: connection 10000", 10000, wu_sum(k, 0, NULL, NULL));
    check("nowner gate: stream 10000", 10000, wu_sum(k, 1, NULL, NULL));
    check("nowner gate: the entry freed once paid", 0, (long)xconn_streams(p.x));
    close_plain(&p);
}

static void t_credit_held_while_blocked(void) {
    struct tp p;
    struct xconn *x;
    struct fv f[64];
    size_t n = 0;
    check("blocked: tls link", 0, tls_link_rcv(&p, &x, 4096));
    xconn_adopt(x, 0);
    low_hold(x, 1);
    struct xs s[16];
    for (int i = 0; i < 16; i++) xs_open(x, &RQ_GET, (uint16_t)i, &s[i]);
    xconn_flush(x);
    unsigned char inner = 0;
    usleep(20000);
    while (fd_pending(p.s.fd) > 0 && !rec_open(p.cd, p.s.fd, g_rec, sizeof g_rec, &n, &inner)) {}
    small_sndbuf(x);
    static unsigned char msg[16384];
    size_t m = 0;
    for (int i = 0; i < 16; i++) m += frame(msg + m, 1, FR_HEADERS, FLAG_END_HEADERS, (uint32_t)(2 * i + 1), ST200);
    tp_seal(p.sd, p.s.fd, msg, m);
    long left[16], peak = 0, got = 0;
    for (int i = 0; i < 16; i++) left[i] = 983040;
    for (int more = 1; more && x->state == XC_LIVE;) {
        more = 0;
        for (int i = 0; i < 16 && x->state == XC_LIVE; i++) {
            if (!left[i]) continue;
            uint32_t k = left[i] < 1024 ? (uint32_t)left[i] : 1024;
            left[i] -= k;
            more = 1;
            m = frame(msg, k, FR_DATA, left[i] ? 0 : FLAG_END_STREAM, (uint32_t)(2 * i + 1), NULL);
            if (tp_seal(p.sd, p.s.fd, msg, m)) break;
            xconn_io(x, EPOLLIN | EPOLLOUT, 0);
            for (int j = 0; j < 16; j++) {
                size_t r = 0;
                while (!xs_read(&s[j], g_big, sizeof g_big, &r) && r) got += (long)r;
            }
            if ((long)x->q_ctl > peak) peak = (long)x->q_ctl;
        }
    }
    for (int i = 0; i < 20 && got < 15728640; i++) {
        io_in(x, 0);
        for (int j = 0; j < 16; j++) {
            size_t r = 0;
            while (!xs_read(&s[j], g_big, sizeof g_big, &r) && r) got += (long)r;
        }
    }
    check("blocked: no link error", 0, x->rc);
    check("blocked: the link lives", XC_LIVE, x->state);
    check("blocked: the whole 15 MiB window read", 15728640, got);
    check("blocked: the socket was blocked", 1, xconn_wants_out(x));
    check("blocked: control reached the hold, not the ceiling", 1, peak >= XC_CTL_HOLD && peak <= XC_CTL_MAX);
    long sum[17] = { 0 };
    uint64_t dl = mono_us() + 20000000;
    while (mono_us() < dl && x->state == XC_LIVE) {
        xconn_flush(x);
        int all = sum[0] >= 15728640;
        for (int i = 1; i <= 16; i++) all &= sum[i] >= 983040;
        if (all) break;
        struct pollfd q = { .fd = p.s.fd, .events = POLLIN };
        if (poll(&q, 1, 50) <= 0) continue;
        if (rec_open(p.cd, p.s.fd, g_rec, sizeof g_rec, &n, &inner)) break;
        int k = parse(g_rec, n, f, 64);
        for (int i = 0; i < k; i++)
            if (f[i].type == FR_WINDOW_UPDATE && f[i].len == 4 && f[i].sid <= 31 && f[i].sid % 2 == (f[i].sid ? 1 : 0))
                sum[f[i].sid ? (f[i].sid + 1) / 2 : 0] += be32(f[i].p);
    }
    check("blocked: connection credit once drained", 15728640, sum[0]);
    int ok = 1;
    for (int i = 1; i <= 16; i++) ok &= sum[i] == 983040;
    check("blocked: every stream's credit once drained", 1, ok);
    for (int i = 0; i < 16; i++) xs_close(&s[i]);
    xconn_free(x);
    tp_free(&p);
}

static int pings(int k, unsigned char op[8]) {
    int c = 0;
    for (int i = 0; i < k; i++)
        if (g_fv[i].type == FR_PING && !(g_fv[i].flags & FLAG_ACK) && g_fv[i].len == 8) {
            c++;
            if (op) memcpy(op, g_fv[i].p, 8);
        }
    return c;
}

static int tick_pings(struct pl *p, uint64_t now, int *rc) {
    *rc = xconn_tick(p->x, now);
    xconn_flush(p->x);
    return pings(peer_frames(p->pfd, 5), NULL);
}

static void answered(struct pl *p, uint32_t sid) {
    xconn_flush(p->x);
    peer_drain(p->pfd, g_pb, sizeof g_pb, 10);
    pw(p->pfd, FR_HEADERS, FLAG_END_HEADERS, sid, ST200, 1);
    io_in(p->x, 0);
    xconn_flush(p->x);
    peer_drain(p->pfd, g_pb, sizeof g_pb, 10);
}

static void t_keepalive(void) {
    struct pl p;
    struct xs s;
    int rc;
    open_plain(&p, 1, 45, 0, 0);
    xs_open(p.x, &RQ_GET, 5, &s);
    answered(&p, 1);
    g_wk_n = 0;
    check("keepalive: no PING at 44999", 0, tick_pings(&p, 44999, &rc));
    check("keepalive: PING at 45000", 1, tick_pings(&p, 45000, &rc));
    check("keepalive: tick 0 with the PING out", 0, rc);
    check("keepalive: 59999 still waits", 0, (tick_pings(&p, 59999, &rc), rc));
    check("keepalive: 60000 PING timeout", XC_EPING, xconn_tick(p.x, 60000));
    check("keepalive: owner woken with the timeout", 1, wakes(5, XW_READ));
    check("keepalive: wake carries XC_EPING", XC_EPING, wake_rc(5, XW_READ));
    size_t got;
    check("keepalive: the flow reads XC_EPING", XC_EPING, xs_read(&s, g_pb, 64, &got));
    xs_close(&s);
    close_plain(&p);

    open_plain(&p, 1, 45, 0, 0);
    xs_open(p.x, &RQ_GET, 5, &s);
    answered(&p, 1);
    xconn_tick(p.x, 45000);
    xconn_flush(p.x);
    unsigned char op[8] = { 0 };
    check("keepalive: PING to answer", 1, pings(peer_frames(p.pfd, 5), op));
    pw(p.pfd, FR_PING, FLAG_ACK, 0, op, 8);
    check("keepalive: ACK read at 59999", 0, io_in(p.x, 59999));
    check("keepalive: no error at 60000 after the ACK", 0, xconn_tick(p.x, 60000));
    check("keepalive: no PING at 104998", 0, tick_pings(&p, 104998, &rc));
    check("keepalive: next PING at 104999", 1, tick_pings(&p, 104999, &rc));
    xs_close(&s);
    close_plain(&p);

    open_plain(&p, 1, 2, 0, 0);
    xs_open(p.x, &RQ_GET, 5, &s);
    answered(&p, 1);
    check("keepalive 2: none at 1999", 0, tick_pings(&p, 1999, &rc));
    check("keepalive 2: PING at 2000", 1, tick_pings(&p, 2000, &rc));
    xs_close(&s);
    close_plain(&p);

    for (int64_t ka = -1; ka <= 0; ka++) {
        open_plain(&p, 1, ka, 0, 0);
        xs_open(p.x, &RQ_GET, 5, &s);
        answered(&p, 1);
        int bad = 0;
        for (uint64_t t = 0; t <= 600000; t += 1000) {
            if (xconn_tick(p.x, t)) bad++;
            xconn_flush(p.x);
        }
        int n = pings(peer_frames(p.pfd, 10), NULL);
        check(ka ? "keepalive off: no PING in 10 min" : "keepalive unset: no PING of an idle link", 0, n);
        check(ka ? "keepalive off: no tick error" : "keepalive unset: no tick error", 0, bad);
        xs_close(&s);
        close_plain(&p);
    }

    open_plain(&p, 1, INT64_MAX, 0, 0);
    check("keepalive endless: no PING at once", 0, tick_pings(&p, 200000, &rc));
    close_plain(&p);
}

static void t_h2_params_conf(void) {
    static const uint32_t T = 65536, S = 6291456;
    static const struct { const char *what; struct xh_h2 p; uint32_t table, frame, stream, inc; int32_t hold_s, hold_c; uint8_t arrival; } r[] = {
        { "none", { 0 }, T, 16384, S, 15663105, 3047424, 7618560, 1 },
        { "table 4096", { .table = 4096 }, 4096, 16384, S, 15663105, 3047424, 7618560, 1 },
        { "table 2^32", { .table = 4294967296 }, T, 16384, S, 15663105, 3047424, 7618560, 1 },
        { "frame 32768", { .frame = 32768 }, T, 32768, S, 15663105, 3047424, 7618560, 1 },
        { "frame 16384", { .frame = 16384 }, T, 16384, S, 15663105, 3047424, 7618560, 1 },
        { "frame 16383", { .frame = 16383 }, T, 1048576, S, 15663105, 3047424, 7618560, 1 },
        { "frame -1", { .frame = -1 }, T, 1048576, S, 15663105, 3047424, 7618560, 1 },
        { "frame 2^24", { .frame = 16777216 }, T, 1048576, S, 15663105, 3047424, 7618560, 1 },
        { "stream 1 MiB", { .stream = 1048576 }, T, 16384, 1048576, 15663105, 507904, 7618560, 1 },
        { "stream -1", { .stream = -1 }, T, 16384, S, 15663105, 3047424, 7618560, 1 },
        { "stream 16 MiB, cut to 6", { .stream = 16777216 }, T, 16384, S, 15663105, 3047424, 7618560, 1 },
        { "conn 1 MiB", { .conn = 1048576 }, T, 16384, S, 983041, 3047424, 0, 0 },
        { "conn 65535", { .conn = 65535 }, T, 16384, S, 0, 3047424, 0, 0 },
        { "conn 65534", { .conn = 65534 }, T, 16384, S, 15663105, 3047424, 7618560, 1 },
        { "conn 1 GiB, cut to 15 MiB", { .conn = 1073741824 }, T, 16384, S, 15663105, 3047424, 0, 0 },
        { "conn 2^31", { .conn = 2147483648 }, T, 16384, S, 15663105, 3047424, 7618560, 1 },
    };
    char what[96];
    for (size_t i = 0; i < sizeof r / sizeof *r; i++) {
        struct h2m_conf_own o;
        h2m_conf_of(&r[i].p, &H2M_CHROMIUM, &o);
        int f5 = r[i].frame != 16384;
        const uint32_t *v = o.c.set_val;
        snprintf(what, sizeof what, "h2 conf %s: settings", r[i].what);
        check(what, 1, o.c.set_n == 4 + f5 && o.c.set_id[0] == 1 && v[0] == r[i].table && o.c.set_id[1] == 2 && !v[1] &&
              o.c.set_id[2] == 4 && v[2] == r[i].stream && (!f5 || (o.c.set_id[3] == 5 && v[3] == r[i].frame)) &&
              o.c.set_id[3 + f5] == 6 && v[3 + f5] == 262144);
        snprintf(what, sizeof what, "h2 conf %s: windows and limits", r[i].what);
        check(what, 1, o.c.conn_inc == r[i].inc && (uint32_t)o.c.stream_win == r[i].stream && o.c.hold_stream == r[i].hold_s &&
              o.c.hold_conn == r[i].hold_c && o.c.arrival == r[i].arrival && o.c.frame_in == r[i].frame && o.c.browser == 1);
    }
}

static void t_h2_params_firefox(void) {
    static const uint32_t T = 65536, S = 6291456, D = 131072, C = 12517377;
    static const struct { const char *what; struct xh_h2 p; uint32_t table, set, frame, stream, inc; int32_t hold_s, hold_c; uint8_t arrival; } r[] = {
        { "none", { 0 }, T, D, 16384, S, C, 2097151, 4194303, 1 },
        { "table 4096", { .table = 4096 }, 4096, D, 16384, S, C, 2097151, 4194303, 1 },
        { "frame 32768", { .frame = 32768 }, T, D, 32768, S, C, 2097151, 4194303, 1 },
        { "frame 16383", { .frame = 16383 }, T, D, 1048576, S, C, 2097151, 4194303, 1 },
        { "stream 1 MiB", { .stream = 1048576 }, T, D, 16384, 1048576, C, 349524, 4194303, 1 },
        { "stream 64 KiB", { .stream = 65536 }, T, 65536, 16384, 65536, C, 21844, 4194303, 1 },
        { "stream 2", { .stream = 2 }, T, 2, 16384, 2, C, 0, 4194303, 1 },
        { "stream 12 MiB, cut to 6", { .stream = 12582912 }, T, D, 16384, S, C, 2097151, 4194303, 1 },
        { "conn 1 MiB", { .conn = 1048576 }, T, D, 16384, S, 983041, 2097151, 0, 0 },
        { "conn 65534", { .conn = 65534 }, T, D, 16384, S, C, 2097151, 4194303, 1 },
        { "conn 16 MiB, cut to 12", { .conn = 16777216 }, T, D, 16384, S, C, 2097151, 0, 0 },
    };
    char what[96];
    for (size_t i = 0; i < sizeof r / sizeof *r; i++) {
        struct h2m_conf_own o;
        h2m_conf_of(&r[i].p, &H2M_FIREFOX, &o);
        const uint32_t *v = o.c.set_val;
        const uint16_t *id = o.c.set_id;
        snprintf(what, sizeof what, "h2 conf firefox, %s: settings 1, 2, 4, 5", r[i].what);
        check(what, 1, o.c.set_n == 4 && id[0] == 1 && v[0] == r[i].table && id[1] == 2 && !v[1] && id[2] == 4 &&
              v[2] == r[i].set && id[3] == 5 && v[3] == r[i].frame);
        snprintf(what, sizeof what, "h2 conf firefox, %s: windows and limits", r[i].what);
        check(what, 1, o.c.conn_inc == r[i].inc && (uint32_t)o.c.stream_win == r[i].stream && o.c.hold_stream == r[i].hold_s &&
              o.c.hold_conn == r[i].hold_c && o.c.arrival == r[i].arrival && o.c.frame_in == r[i].frame &&
              o.c.browser == H2B_FIREFOX && o.c.first_sid == 3 && o.c.data_max == 16000);
    }
}

static int open_as(struct pl *p, const char *fp, int64_t ka, const struct xh_h2 *h, uint64_t now, unsigned char *pre) {
    p->pfd = -1;
    int l = listen_lo(0);
    if (l < 0) exit(2);
    struct tr_node n = plain_node(g_port);
    n.security = "reality";
    n.fp = fp;
    p->x = xconn_new(&n, ka, 1);
    if (!p->x) exit(2);
    p->x->node.security = "none";
    if (h) xconn_params(p->x, h);
    int rc = xconn_dial(p->x, 3);
    p->pfd = accept(l, NULL, NULL);
    setsockopt(p->pfd, IPPROTO_TCP, TCP_NODELAY, &(int){ 1 }, sizeof(int));
    close(l);
    p->pre_n = peer_drain(p->pfd, pre, 128, 30);
    return rc ? rc : xconn_adopt(p->x, now);
}

static void settle(struct pl *p, uint64_t now) {
    unsigned char ack[9];
    pw(p->pfd, FR_SETTINGS, 0, 0, NULL, 0);
    io_in(p->x, now);
    xconn_flush(p->x);
    peer_drain(p->pfd, ack, sizeof ack, 200);
}

static void t_fp_picks_the_conf(void) {
    static const char *const FP[] = { "chrome", "safari", "", "edge", "firefox" };
    static const unsigned char win[6] = { 0, 4, 0, 2, 0, 0 };
    unsigned char pre[5][128];
    struct pl p;
    char what[64];
    for (int i = 0; i < 5; i++) {
        memset(pre[i], 0, sizeof pre[i]);
        check("fp conf: opened", 0, open_as(&p, FP[i], 0, NULL, 0, pre[i]));
        check("fp conf: 70 bytes of preface", 70, (long)p.pre_n);
        close_plain(&p);
        snprintf(what, sizeof what, "fp conf: \"%s\" %s Chrome", FP[i], i < 4 ? "speaks as" : "does not speak as");
        check(what, i < 4, !memcmp(pre[0], pre[i], 70));
    }
    check("fp conf: firefox has a stream window of 128 KiB in SETTINGS", 0, memcmp(pre[4] + 45, win, 6));
}

static void t_firefox_idle_ping(void) {
    static const struct xh_h2 own = { .ping_ns = 20000000000 }, off = { .ping_ns = -1 };
    static const struct { const char *what; int64_t ka; const struct xh_h2 *h; long at; } K[] = {
        { "firefox idle ping: 58 s of its own", 0, NULL, 58000 },
        { "firefox idle ping: the keepalive of 45", 45, NULL, 45000 },
        { "firefox idle ping: SendPingTimeout of 20 s", 0, &own, 20000 },
        { "firefox idle ping: a negative keepalive, none", -1, NULL, 0 },
        { "firefox idle ping: a negative SendPingTimeout, none", 0, &off, 0 },
    };
    unsigned char pre[128];
    for (size_t i = 0; i < sizeof K / sizeof *K; i++) {
        struct pl p;
        struct xs s;
        int rc;
        open_as(&p, "firefox", K[i].ka, K[i].h, 0, pre);
        settle(&p, 0);
        xs_open(p.x, &RQ_GET, 1, &s);
        answered(&p, 3);
        const long at = K[i].at ? K[i].at : 250000;
        check(K[i].what, 0, tick_pings(&p, (uint64_t)at - 1, &rc));
        check(K[i].what, K[i].at != 0, tick_pings(&p, (uint64_t)at, &rc));
        if (K[i].at) check(K[i].what, XC_EPING, xconn_tick(p.x, (uint64_t)at + 15000));
        xs_close(&s);
        close_plain(&p);
    }
    struct pl p;
    struct xs s;
    open_as(&p, "firefox", -1, NULL, 1000, pre);
    settle(&p, 1000);
    p.x->now_ms = 30000;
    xs_open(p.x, &RQ_GET, 1, &s);
    xconn_flush(p.x);
    int k = peer_frames(p.pfd, 10);
    check("firefox idle ping: none with the HEADERS after a silence", 1,
          k == 2 && g_fv[0].type == FR_HEADERS && wu_is(k, 1, 3, 6160384));
    xs_close(&s);
    close_plain(&p);
    open_as(&p, "firefox", 0, NULL, 5000, pre);
    check("firefox settings: 9999 ms are allowed", 0, xconn_tick(p.x, 14999));
    check("firefox settings: 10 s without them end the link", XC_EPING, xconn_tick(p.x, 15000));
    close_plain(&p);
}

static void stalled(struct pl *p, struct xs *s) {
    unsigned char pre[128];
    open_as(p, "firefox", 0, NULL, 0, pre);
    settle(p, 0);
    xs_open(p->x, &RQ_GET, 1, s);
    xconn_flush(p->x);
    peer_drain(p->pfd, pre, sizeof pre, 10);
    long win = p->x->h2.st[p->x->st[s->slot].h2slot].in.avail;
    size_t cap = (size_t)(win / 16384 + 2) * (16384 + 9), n = 0;
    unsigned char *b = malloc(cap);
    if (!b) exit(2);
    n = frame(b, 1, FR_HEADERS, FLAG_END_HEADERS, 3, ST200);
    for (long at = 0; at < win; at += 16384) n += frame(b + n, win - at < 16384 ? (uint32_t)(win - at) : 16384, FR_DATA, 0, 3, NULL);
    struct bg g;
    bg_start(&g, p->pfd, b, n);
    for (int still = 0; still < 5 && p->x->held_n < win && xconn_wants_in(p->x);) {
        int64_t was = p->x->held_n;
        io_in(p->x, 0);
        still = p->x->held_n == was ? still + 1 : 0;
    }
    if (p->x->held_n < win) shutdown(p->pfd, SHUT_RDWR);
    pthread_join(g.th, NULL);
    free(b);
}

static void t_firefox_stalled_clients(void) {
    struct pl a, b;
    struct xs sa, sb;
    const uint32_t soft = XC_RX_BUDGET / 2, hard = xc_rx_hard(2);
    xc_budget_set(soft, hard, XC_RX_RESUME(hard));
    stalled(&a, &sa);
    check("firefox budget: a stalled client holds its window, 6 MiB", 6291456, (long)xc_held());
    check("firefox budget: under the soft half of two loops, credit goes on", 1, xc_held() < (int64_t)soft);
    stalled(&b, &sb);
    check("firefox budget: two hold 12 MiB", 12582912, (long)xc_held());
    check("firefox budget: and pause no link", 1, xconn_wants_in(a.x) && xconn_wants_in(b.x));
    xs_close(&sa);
    xs_close(&sb);
    close_plain(&a);
    close_plain(&b);
    check("firefox budget: all given back", 0, (long)xc_held());
    xc_budget_set(XC_RX_BUDGET, XC_RX_HARD, XC_RX_RESUME(XC_RX_HARD));
}

static void t_h2_params_times(void) {
    struct pl p;
    int rc;
    struct xs s;
    static const struct xh_h2 pings = { .ping_ns = 20000000000, .ping_wait_ns = 1500000000 };
    open_plain(&p, 1, 45, 0, 0);
    xconn_params(p.x, &pings);
    xs_open(p.x, &RQ_GET, 5, &s);
    answered(&p, 1);
    check("h2 times: no PING at 19999", 0, tick_pings(&p, 19999, &rc));
    check("h2 times: SendPingTimeout over the keepalive of 45", 1, tick_pings(&p, 20000, &rc));
    check("h2 times: 21499 still waits", 0, xconn_tick(p.x, 21499));
    check("h2 times: PingTimeout 1.5 s", XC_EPING, xconn_tick(p.x, 21500));
    xs_close(&s);
    close_plain(&p);

    static const struct xh_h2 low = { .ping_ns = 5, .ping_wait_ns = -1 };
    open_plain(&p, 1, 0, 0, 0);
    xconn_params(p.x, &low);
    xs_open(p.x, &RQ_GET, 5, &s);
    answered(&p, 1);
    check("h2 times low: no PING at 999", 0, tick_pings(&p, 999, &rc));
    check("h2 times low: at least 1 s", 1, tick_pings(&p, 1000, &rc));
    check("h2 times low: a negative wait is 15 s", 0, xconn_tick(p.x, 15999));
    check("h2 times low: gone at 16000", XC_EPING, xconn_tick(p.x, 16000));
    xs_close(&s);
    close_plain(&p);

    static const struct xh_h2 off = { .ping_ns = -20000000000 };
    open_plain(&p, 1, 0, 0, 0);
    xconn_params(p.x, &off);
    xs_open(p.x, &RQ_GET, 5, &s);
    answered(&p, 1);
    check("h2 times negative: no idle PING", 0, tick_pings(&p, 200000, &rc));
    struct xs t;
    xs_open(p.x, &RQ_GET, 6, &t);
    xconn_flush(p.x);
    int k = peer_frames(p.pfd, 10);
    check("h2 times negative: the request goes", 1, count_type(k, FR_HEADERS, 3));
    check("h2 times negative: and no PING with it", 0, count_type(k, FR_PING, -1));
    check("h2 times negative: silence is not judged", 0, tick_pings(&p, 230000, &rc) || rc);
    xs_close(&t);
    xs_close(&s);
    close_plain(&p);
}

static void t_h2_params_write_timeout(void) {
    static const struct xh_h2 w = { .write_ns = 2000000000 };
    struct pl p;
    struct xs s;
    open_plain(&p, 1, 0, 4096, 0);
    xconn_params(p.x, &w);
    small_sndbuf(p.x);
    fill_windows(&p);
    xs_open(p.x, &RQ_POST, 1, &s);
    check("write timeout: idle for long, no error", 0, xconn_tick(p.x, 9000));
    for (int i = 0; i < 16; i++) xs_send(&s, g_big, 16384, 0);
    xconn_flush(p.x);
    check("write timeout: the socket is blocked", 1, xconn_wants_out(p.x));
    check("write timeout: counted from the first tick", 0, xconn_tick(p.x, 10000));
    check("write timeout: 1999 ms", 0, xconn_tick(p.x, 11999));
    peer_drain(p.pfd, g_pb, 65536, 20);
    xconn_flush(p.x);
    check("write timeout: more is still queued", 1, xconn_wants_out(p.x));
    check("write timeout: progress starts it again", 0, xconn_tick(p.x, 12000));
    check("write timeout: 1999 ms after it", 0, xconn_tick(p.x, 13999));
    check("write timeout: 2 s without a byte", TR_EIO, xconn_tick(p.x, 14000));
    xs_close(&s);
    close_plain(&p);
}

static void t_idle_close(void) {
    struct pl p;
    open_plain(&p, 1, 0, 0, 0);
    check("idle: 299999 open", 0, xconn_tick(p.x, 299999));
    check("idle: 300000 closes", XC_IDLE, xconn_tick(p.x, 300000));
    close_plain(&p);

    open_plain(&p, 1, 2, 0, 0);
    int bad = 0, seen = 0;
    for (uint64_t t = 1000; t < 300000; t += 1000) {
        if (xconn_tick(p.x, t)) bad++;
        xconn_flush(p.x);
        unsigned char op[8];
        if (pings(peer_frames(p.pfd, 1), op)) {
            seen++;
            pw(p.pfd, FR_PING, FLAG_ACK, 0, op, 8);
            io_in(p.x, t);
        }
    }
    check("idle: PINGs went out", 1, seen >= 100);
    check("idle: PINGs and ACKs change nothing", 0, bad);
    check("idle: 299999 with PINGs open", 0, xconn_tick(p.x, 299999));
    check("idle: 300000 with PINGs closes", XC_IDLE, xconn_tick(p.x, 300000));
    close_plain(&p);

    open_plain(&p, 1, -1, 0, 0);
    check("idle: open at 200000", 0, xconn_tick(p.x, 200000));
    struct xs s;
    xs_open(p.x, &RQ_GET, 8, &s);
    xconn_flush(p.x);
    peer_drain(p.pfd, g_pb, sizeof g_pb, 10);
    pw(p.pfd, FR_HEADERS, FLAG_END_HEADERS, 1, ST200, 1);
    pw(p.pfd, FR_DATA, FLAG_END_STREAM, 1, "z", 1);
    io_in(p.x, 210000);
    int end;
    read_all_of(&s, NULL, 0, &end);
    xs_close(&s);
    g_wk_n = 0;
    check("idle: the count restarted at 210000", 0, xconn_tick(p.x, 300000));
    check("idle: 509999 open", 0, xconn_tick(p.x, 509999));
    check("idle: 510000 closes", XC_IDLE, xconn_tick(p.x, 510000));
    check("idle: no owner woken", 0, g_wk_n);
    close_plain(&p);
}

static void t_orphan_post_times_out(void) {
    struct pl p;
    open_plain(&p, 1, 0, 0, 0);
    struct xs s, h;
    xs_open(p.x, &RQ_POST, 3, &s);
    xs_send(&s, (const unsigned char *)"x", 1, 1);
    xs_close(&s);
    xs_open(p.x, &RQ_POST, 4, &h);
    xs_send(&h, (const unsigned char *)"y", 1, 1);
    xconn_flush(p.x);
    peer_drain(p.pfd, g_pb, sizeof g_pb, 10);
    check("orphan: both counted", 2, xconn_streams(p.x));
    check("orphan: nothing at 29999", 0, xconn_tick(p.x, 29999));
    xconn_flush(p.x);
    check("orphan: no frame at 29999", 0, peer_frames(p.pfd, 10));
    g_wk_n = 0;
    xconn_tick(p.x, 30000);
    xconn_flush(p.x);
    unsigned char b[64];
    size_t n = peer_drain(p.pfd, b, sizeof b, 10);
    static const unsigned char want[26] = { 0, 0, 4, 3, 0, 0, 0, 0, 1, 0, 0, 0, 8,
                                            0, 0, 4, 3, 0, 0, 0, 0, 3, 0, 0, 0, 8 };
    check("orphan: RST_STREAM CANCEL on both and no more", 26, (long)n);
    check("orphan: the two frames", 0, memcmp(b, want, 26));
    check("orphan: released one gone", 1, xconn_streams(p.x));
    check("orphan: held one's owner woken", 1, wakes(4, XW_READ));
    size_t got;
    check("orphan: held one reads a reset", H2_ERESET, xs_read(&h, b, sizeof b, &got));
    xs_close(&h);
    check("orphan: streams back to 0", 0, xconn_streams(p.x));
    close_plain(&p);
}

static void t_orphan_answered_open(void) {
    struct pl p;
    open_plain(&p, 1, -1, 0, 0);
    struct xs s, h;
    xs_open(p.x, &RQ_POST, 3, &s);
    xs_send(&s, (const unsigned char *)"x", 1, 1);
    xs_close(&s);
    xs_open(p.x, &RQ_POST, 4, &h);
    xs_send(&h, (const unsigned char *)"y", 1, 1);
    xconn_flush(p.x);
    peer_drain(p.pfd, g_pb, sizeof g_pb, 10);
    pw(p.pfd, FR_HEADERS, FLAG_END_HEADERS, 1, ST200, 1);
    pw(p.pfd, FR_HEADERS, FLAG_END_HEADERS, 3, ST200, 1);
    check("orphan 200: answers read", 0, io_in(p.x, 1000));
    check("orphan 200: both counted", 2, xconn_streams(p.x));
    check("orphan 200: kept at 29999", 0, xconn_tick(p.x, 29999));
    check("orphan 200: both counted at 29999", 2, xconn_streams(p.x));
    xconn_tick(p.x, 30000);
    xconn_flush(p.x);
    unsigned char b[64];
    size_t n = peer_drain(p.pfd, b, sizeof b, 10);
    static const unsigned char want[13] = { 0, 0, 4, 3, 0, 0, 0, 0, 1, 0, 0, 0, 8 };
    check("orphan 200: RST_STREAM CANCEL at 30000", 13, (long)n);
    check("orphan 200: bytes", 0, n == 13 ? memcmp(b, want, 13) : -1);
    check("orphan 200: the orphan released, the owned one kept", 1, xconn_streams(p.x));
    xs_close(&h);
    check("orphan 200: streams back to 0", 0, xconn_streams(p.x));
    close_plain(&p);
}

static void t_fail_fans_out(void) {
    struct pl p;
    open_plain(&p, 1, 0, 0, 0);
    struct xs s[3];
    static const uint16_t own[3] = { 7, 9, 11 };
    for (int i = 0; i < 3; i++) xs_open(p.x, &RQ_GET, own[i], &s[i]);
    xconn_flush(p.x);
    peer_drain(p.pfd, g_pb, sizeof g_pb, 10);
    for (int i = 0; i < 3; i++) {
        pw(p.pfd, FR_HEADERS, FLAG_END_HEADERS, (uint32_t)(1 + 2 * i), ST200, 1);
        pw(p.pfd, FR_DATA, 0, (uint32_t)(1 + 2 * i), "0123456789", 10);
    }
    io_in(p.x, 0);
    g_wk_n = 0;
    close(p.pfd);
    p.pfd = -1;
    check("fail: peer close", TR_ECLOSED, io_in(p.x, 0));
    check("fail: three wakes", 3, g_wk_n);
    for (int i = 0; i < 3; i++) {
        check("fail: one wake per owner", 1, wakes(own[i], XW_READ));
        check("fail: wake carries the error", TR_ECLOSED, wake_rc(own[i], XW_READ));
        unsigned char b[64];
        size_t got = 0;
        check("fail: buffered first", 0, xs_read(&s[i], b, sizeof b, &got));
        check("fail: its 10 bytes", 10, (long)got);
        check("fail: then the error", TR_ECLOSED, xs_read(&s[i], b, sizeof b, &got));
    }
    close_plain(&p);
}

static void goaway_case(uint32_t last, uint32_t code, int reset5) {
    struct pl p;
    open_plain(&p, 1, 0, 0, 0);
    struct xs s[3];
    for (int i = 0; i < 3; i++) xs_open(p.x, &RQ_GET, (uint16_t)(1 + 2 * i), &s[i]);
    xconn_flush(p.x);
    peer_drain(p.pfd, g_pb, sizeof g_pb, 10);
    unsigned char ga[8] = { (unsigned char)(last >> 24), (unsigned char)(last >> 16), (unsigned char)(last >> 8),
                            (unsigned char)last, (unsigned char)(code >> 24), (unsigned char)(code >> 16),
                            (unsigned char)(code >> 8), (unsigned char)code };
    g_wk_n = 0;
    pw(p.pfd, FR_GOAWAY, 0, 0, ga, 8);
    check("goaway: read", 0, io_in(p.x, 0));
    check("goaway: retired", 1, p.x->retired);
    struct xs t;
    check("goaway: no new stream", H2_ERESET, xs_open(p.x, &RQ_GET, 9, &t));
    unsigned char b[64];
    size_t got = 0;
    check("goaway: stream 5's owner woken", reset5, wakes(5, XW_READ));
    check("goaway: stream 5", reset5 ? XC_EGOAWAY : 0, xs_read(&s[2], b, sizeof b, &got));
    check("goaway: stream 1 untouched", 0, xs_read(&s[0], b, sizeof b, &got));
    for (int i = 0; i < 3 - reset5; i++) {
        uint32_t sid = (uint32_t)(1 + 2 * i);
        pw(p.pfd, FR_HEADERS, FLAG_END_HEADERS, sid, ST200, 1);
        pw(p.pfd, FR_DATA, 0, sid, "aa", 2);
    }
    io_in(p.x, 0);
    for (int i = 0; i < 3 - reset5; i++) {
        xs_read(&s[i], b, sizeof b, &got);
        check("goaway: below last keeps receiving", 2, (long)got);
    }
    if (reset5) xs_close(&s[2]);
    for (int i = 0; i < 3 - reset5; i++) {
        check("goaway: link stays while a stream is open", 0, xconn_tick(p.x, 1000));
        pw(p.pfd, FR_DATA, FLAG_END_STREAM, (uint32_t)(1 + 2 * i), "e", 1);
        io_in(p.x, 0);
        int end;
        check("goaway: stream ends on its END_STREAM", 1, (long)read_all_of(&s[i], b, sizeof b, &end));
        check("goaway: end code", H2_ERESET, end);
        xs_close(&s[i]);
    }
    check("goaway: closes after the last", XC_IDLE, xconn_tick(p.x, 1000));
    close_plain(&p);
}

static void t_goaway_above_resets(void) { goaway_case(3, 0, 1); }

static void t_goaway_error_code(void) { goaway_case(5, 2, 0); }

static void t_close_maps_rst(void) {
    struct pl p;
    open_plain(&p, 1, 0, 0, 0);
    struct xs g, q, e;
    xs_open(p.x, &RQ_GET, 1, &g);
    xs_open(p.x, &RQ_POST, 2, &q);
    xs_send(&q, (const unsigned char *)"x", 1, 1);
    xs_open(p.x, &RQ_GET, 3, &e);
    xconn_flush(p.x);
    peer_drain(p.pfd, g_pb, sizeof g_pb, 10);
    pw(p.pfd, FR_HEADERS, FLAG_END_HEADERS, 1, ST200, 1);
    pw(p.pfd, FR_DATA, 0, 1, "hi", 2);
    pw(p.pfd, FR_HEADERS, FLAG_END_HEADERS | FLAG_END_STREAM, 5, ST200, 1);
    io_in(p.x, 0);
    xs_close(&g);
    xconn_flush(p.x);
    unsigned char b[64];
    size_t n = peer_drain(p.pfd, b, sizeof b, 10);
    static const unsigned char rst1[13] = { 0, 0, 4, 3, 0, 0, 0, 0, 1, 0, 0, 0, 8 };
    check("close: GET gets RST_STREAM CANCEL", 13, (long)n);
    check("close: RST bytes", 0, n == 13 ? memcmp(b, rst1, 13) : -1);
    xs_close(&q);
    xconn_flush(p.x);
    check("close: waiting POST sends nothing", 0, (long)peer_drain(p.pfd, b, sizeof b, 10));
    check("close: waiting POST still counted", 2, xconn_streams(p.x));
    xs_close(&e);
    xconn_flush(p.x);
    check("close: peer-ended stream sends nothing", 0, (long)peer_drain(p.pfd, b, sizeof b, 10));
    check("close: only the POST left", 1, xconn_streams(p.x));
    pw(p.pfd, FR_HEADERS, FLAG_END_HEADERS | FLAG_END_STREAM, 3, ST200, 1);
    io_in(p.x, 0);
    check("close: POST released by its answer", 0, xconn_streams(p.x));
    xconn_flush(p.x);
    check("close: answer needs no frame", 0, (long)peer_drain(p.pfd, b, sizeof b, 10));
    close_plain(&p);
}

static void t_private_reads_on_demand(void) {
    struct tp p;
    tp_start(&p, "h2");
    struct tr_node n = tls_node(g_port);
    struct xconn *x = xconn_new(&n, 0, 0);
    check("private: dial", 0, xconn_dial(x, 3));
    check("private: peer", 0, tp_finish(&p));
    low_hold(x, 4095);
    size_t rn;
    unsigned char inner;
    rec_open(p.cd, p.s.fd, g_rec, sizeof g_rec, &rn, &inner);
    struct xs s;
    check("private: open", 0, xs_open(x, &RQ_GET, 1, &s));
    check("private: HEADERS sent at once", 0, rec_open(p.cd, p.s.fd, g_rec, sizeof g_rec, &rn, &inner));
    static unsigned char msg[16384];
    size_t m = frame(msg, 1, FR_HEADERS, FLAG_END_HEADERS, 1, ST200);
    m += frame(msg + m, 12000, FR_DATA, 0, 1, NULL);
    tp_seal(p.sd, p.s.fd, msg, m);
    m = frame(msg, 12000, FR_DATA, 0, 1, NULL);
    tp_seal(p.sd, p.s.fd, msg, m);
    tp_seal(p.sd, p.s.fd, msg, m);
    for (int i = 0; i < 200 && fd_pending(x->link.fd) < 12041 + 2 * 12031; i++) usleep(1000);
    check("private: three records waiting", 12041 + 2 * 12031, fd_pending(x->link.fd));
    for (int i = 0; i < 3; i++) {
        size_t got = 0;
        check("private: read", 0, xs_read(&s, g_big, 16384, &got));
        check("private: exactly one record's data", 12000, (long)got);
        check("private: nothing else buffered", 0, xs_ready(&s));
        if (i < 2) check("private: the socket holds the rest", 1, fd_pending(x->link.fd) > 0);
    }
    int k = 0, recs = 0;
    long sum0 = 0, sum1 = 0;
    usleep(20000);
    while (fd_pending(p.s.fd) > 0 && !rec_open(p.cd, p.s.fd, g_rec, sizeof g_rec, &rn, &inner)) {
        struct fv f[16];
        k = parse(g_rec, rn, f, 16);
        recs++;
        for (int i = 0; i < k; i++)
            if (f[i].type == FR_WINDOW_UPDATE && f[i].len == 4) {
                if (f[i].sid == 0) sum0 += be32(f[i].p);
                if (f[i].sid == 1) sum1 += be32(f[i].p);
            }
    }
    check("private: connection credit on arrival", 36000, sum0);
    check("private: stream credit on consumption, 8192 + 12000 + 12000", 32192, sum1);
    check("private: one record per credit", 6, recs);
    xs_close(&s);
    xconn_free(x);
    tp_free(&p);
}

struct drv { int fd; long body; int bad, end; };

static void *drv_peer(void *a) {
    struct drv *d = a;
    int v = 4096;
    setsockopt(d->fd, SOL_SOCKET, SO_SNDBUF, &v, sizeof v);
    pw_settings_win(d->fd, 16u << 20);
    pw_u32(d->fd, FR_WINDOW_UPDATE, 0, 16u << 20);
    pw(d->fd, FR_HEADERS, FLAG_END_HEADERS, 1, ST200, 1);
    for (int i = 0; i < 32; i++) pw(d->fd, FR_DATA, 0, 1, NULL, 16384);
    static unsigned char in[1 << 21];
    size_t n = 0, at = 0;
    uint64_t dl = mono_us() + 20000000;
    while (!d->end && mono_us() < dl) {
        if (n == sizeof in) break;
        size_t want = sizeof in - n < 16384 ? sizeof in - n : 16384;
        ssize_t r = read(d->fd, in + n, want);
        if (r <= 0) break;
        n += (size_t)r;
        for (;;) {
            if (at < 24 && n >= 24 && !memcmp(in, "PRI ", 4)) at = 24;
            if (n - at < 9) break;
            uint32_t len = ((uint32_t)in[at] << 16) | ((uint32_t)in[at + 1] << 8) | in[at + 2];
            if (n - at < 9 + len) break;
            if (in[at + 3] == FR_DATA && (be32(in + at + 5) & 0x7fffffffu) == 1) {
                for (uint32_t i = 0; i < len; i++)
                    d->bad += in[at + 9 + i] != (unsigned char)((d->body + i) % 251);
                d->body += len;
                if (in[at + 4] & FLAG_END_STREAM) d->end = 1;
            }
            at += 9 + len;
        }
        usleep(10000);
    }
    pw(d->fd, FR_DATA, FLAG_END_STREAM, 1, "done", 4);
    return NULL;
}

static void t_private_driver(void) {
    for (size_t i = 0; i < sizeof g_big; i++) g_big[i] = (unsigned char)(i % 251);
    int l = listen_lo(4096);
    struct tr_node n = plain_node(g_port);
    struct xconn *x = xconn_new(&n, 0, 0);
    check("driver: dial", 0, xconn_dial(x, 3));
    small_sndbuf(x);
    struct drv d = { .fd = accept(l, NULL, NULL) };
    close(l);
    struct xs s;
    xs_open(x, &RQ_POST, 1, &s);
    pthread_t th;
    pthread_create(&th, NULL, drv_peer, &d);
    size_t sent = 0, got = 0, tot = 0;
    int rc = 0, end = 0;
    uint64_t t0 = mono_us(), dl = t0 + 15000000;
    while (sent < sizeof g_big && !rc && mono_us() < dl) {
        long r = xs_room(&s);
        if (r > 0 && !xconn_wants_out(x)) {
            size_t k = sizeof g_big - sent < (size_t)r ? sizeof g_big - sent : (size_t)r;
            rc = xs_send(&s, g_big + sent, k, sent + k == sizeof g_big);
            if (!rc) sent += k;
        } else if (xs_wait(&s, 2000) > 0) {
            int r2;
            while (!(r2 = xs_read(&s, g_pb, sizeof g_pb, &got)) && got) tot += got;
            if (r2) end = r2;
        }
    }
    while (xconn_wants_out(x) && mono_us() < dl) xs_wait(&s, 2000);
    uint64_t t_post = mono_us() - t0;
    check("driver: 1 MiB POST written", (long)sizeof g_big, (long)sent);
    check("driver: POST done within 4 s", 1, t_post < 4000000);
    check("driver: no error", 0, rc);
    while (!end && mono_us() < dl) {
        if (xs_wait(&s, 2000) < 0) break;
        int r2;
        while (!(r2 = xs_read(&s, g_pb, sizeof g_pb, &got)) && got) tot += got;
        if (r2) end = r2;
    }
    pthread_join(th, NULL);
    check("driver: peer got the whole body", (long)sizeof g_big, d.body);
    check("driver: body intact", 0, d.bad);
    check("driver: answer read", 524288 + 4, (long)tot);
    check("driver: answer ended", H2_ERESET, end);
    check("driver: in time", 1, mono_us() < dl);
    xs_close(&s);
    xconn_free(x);
    close(d.fd);
}

static void t_wake_dedup(void) {
    struct pl p;
    open_plain(&p, 1, 0, 0, 0);
    struct xs a, b, c;
    xs_open(p.x, &RQ_GET, 31, &a);
    xs_open(p.x, &RQ_POST, 31, &b);
    xs_open(p.x, &RQ_GET, 32, &c);
    xconn_flush(p.x);
    peer_drain(p.pfd, g_pb, sizeof g_pb, 10);
    pw(p.pfd, FR_HEADERS, FLAG_END_HEADERS, 1, ST200, 1);
    pw(p.pfd, FR_DATA, 0, 1, "aa", 2);
    pw(p.pfd, FR_HEADERS, FLAG_END_HEADERS, 3, ST200, 1);
    pw(p.pfd, FR_DATA, 0, 3, "bb", 2);
    pw(p.pfd, FR_DATA, 0, 1, "cc", 2);
    pw(p.pfd, FR_HEADERS, FLAG_END_HEADERS, 5, ST200, 1);
    pw(p.pfd, FR_DATA, 0, 5, "dd", 2);
    g_wk_n = 0;
    io_in(p.x, 0);
    check("dedup: one wake for an owner with two streams", 1, wakes(31, XW_READ));
    check("dedup: the other owner woken too", 1, wakes(32, XW_READ));
    check("dedup: two wakes in all", 2, g_wk_n);
    close_plain(&p);
}

static void t_status_refusal(void) {
    struct pl p;
    open_plain(&p, 1, 0, 0, 0);
    struct xs s;
    xs_open(p.x, &RQ_GET, 4, &s);
    xconn_flush(p.x);
    peer_drain(p.pfd, g_pb, sizeof g_pb, 10);
    static const unsigned char st404[5] = { 0x48, 0x03, '4', '0', '4' };
    pw(p.pfd, FR_HEADERS, FLAG_END_HEADERS, 1, st404, 5);
    pw(p.pfd, FR_DATA, 0, 1, "not found", 9);
    g_wk_n = 0;
    io_in(p.x, 0);
    xconn_flush(p.x);
    unsigned char b[64];
    size_t n = peer_drain(p.pfd, b, sizeof b, 10);
    static const unsigned char rst1[13] = { 0, 0, 4, 3, 0, 0, 0, 0, 1, 0, 0, 0, 8 };
    check("status: refusal reset with CANCEL", 0, n == 13 ? memcmp(b, rst1, 13) : -1);
    check("status: owner woken", 1, wakes(4, XW_READ));
    size_t got;
    check("status: the flow reads H2_ESTATUS", H2_ESTATUS, xs_read(&s, b, sizeof b, &got));
    check("status: the status kept", 404, xs_status(&s));
    xs_close(&s);
    check("status: nothing left", 0, xconn_streams(p.x));
    close_plain(&p);
}

static void t_window_wakes(void) {
    struct pl p;
    open_plain(&p, 1, 0, 0, 0);
    struct xs a, b;
    xs_open(p.x, &RQ_POST, 41, &a);
    xs_open(p.x, &RQ_POST, 42, &b);
    check("window: a leaves 65535 - 64526 = 1009, 9 held", 0, xs_send(&a, g_big, 64535, 0));
    check("window: room is 64 * 1009 / 65 = 993 and 64 KiB to hold", 66529, xs_room(&b));
    g_wk_n = 0;
    xconn_flush(p.x);
    peer_drain(p.pfd, g_pb, sizeof g_pb, 10);
    check("window: low water does not wake a window wait", 0, wakes(42, XW_ROOM));
    pw_u32(p.pfd, FR_WINDOW_UPDATE, 0, 40000);
    io_in(p.x, 0);
    check("window: the waiting flow woken", 1, wakes(42, XW_ROOM));
    check("window: the flow that never asked, not woken", 0, wakes(41, XW_ROOM));
    check("window: of 41000 a may take 20500, 64 / 65 of the rest and 64 KiB to hold", 20184 + 65536, xs_room(&b));
    close_plain(&p);
}

static void t_private_writes_at_once(void) {
    int l = listen_lo(0);
    struct tr_node n = plain_node(g_port);
    struct xconn *x = xconn_new(&n, 0, 0);
    xconn_dial(x, 3);
    int pfd = accept(l, NULL, NULL);
    close(l);
    peer_drain(pfd, g_pb, sizeof g_pb, 10);
    struct xs s;
    xs_open(x, &RQ_POST, 1, &s);
    check("private write: HEADERS out at once", 1, count_type(peer_frames(pfd, 10), FR_HEADERS, 1));
    check("private write: send", 0, xs_send(&s, (const unsigned char *)"abc", 3, 0));
    int k = peer_frames(pfd, 10);
    check("private write: DATA out at once", 1, count_type(k, FR_DATA, 1));
    check("private write: its bytes", 0, k == 1 && g_fv[0].len == 3 ? memcmp(g_fv[0].p, "abc", 3) : -1);
    check("private write: nothing left queued", 0, xconn_wants_out(x));
    xs_close(&s);
    xconn_free(x);
    close(pfd);
}

static void t_get_closed_early(void) {
    struct pl p;
    open_plain(&p, 1, 0, 0, 0);
    struct xs g;
    xs_open(p.x, &RQ_GET, 1, &g);
    xconn_flush(p.x);
    peer_drain(p.pfd, g_pb, sizeof g_pb, 10);
    xs_close(&g);
    xconn_flush(p.x);
    unsigned char b[64];
    size_t n = peer_drain(p.pfd, b, sizeof b, 10);
    static const unsigned char rst1[13] = { 0, 0, 4, 3, 0, 0, 0, 0, 1, 0, 0, 0, 8 };
    check("early GET: RST_STREAM CANCEL at once, alone", 13, (long)n);
    check("early GET: RST bytes", 0, n == 13 ? memcmp(b, rst1, 13) : -1);
    check("early GET: no stream left", 0, xconn_streams(p.x));
    struct xs h;
    xs_open(p.x, &RQ_GET, 2, &h);
    pw(p.pfd, FR_HEADERS, FLAG_END_HEADERS, 3, ST200, 1);
    io_in(p.x, 0);
    xconn_flush(p.x);
    peer_drain(p.pfd, g_pb, sizeof g_pb, 10);
    xconn_tick(p.x, 30000);
    xconn_flush(p.x);
    check("early GET: an owned GET is not reset at 30 s", 0, (long)peer_drain(p.pfd, b, sizeof b, 10));
    size_t got;
    check("early GET: still open", 0, xs_read(&h, b, sizeof b, &got));
    xs_close(&h);
    close_plain(&p);
}

static void t_chunk_boundary_pay(void) {
    struct pl p;
    open_plain(&p, 1, 0, 0, 0);
    struct xs s;
    xs_open(p.x, &RQ_POST, 1, &s);
    xconn_flush(p.x);
    peer_drain(p.pfd, g_pb, sizeof g_pb, 10);
    check("boundary: send 16375", 0, xs_send(&s, g_big, 16375, 0));
    xconn_flush(p.x);
    int k = peer_frames(p.pfd, 10);
    check("boundary: one 16384-byte frame read", 1, k == 1 && g_fv[0].len == 16375);
    check("boundary: nothing queued", 0, (long)xc_queued());
    check("boundary: nothing to send", 0, xconn_wants_out(p.x));
    close_plain(&p);
}

static void t_two_flushes_one_turn(void) {
    struct pl p;
    open_plain(&p, 1, 0, 0, 0);
    fill_windows(&p);
    struct xs s[2];
    for (int i = 0; i < 2; i++) xs_open(p.x, &RQ_POST, (uint16_t)(51 + i), &s[i]);
    for (int i = 0; i < 2; i++) xs_send(&s[i], g_big, 1, 0);
    xconn_flush(p.x);
    xconn_flush(p.x);
    peer_drain(p.pfd, g_pb, sizeof g_pb, 10);
    check("turn: queue empty", 0, (long)xc_queued());
    check("turn: room still shared by two", XC_OUT_HIGH / 2, xs_room(&s[0]));
    close_plain(&p);
}

struct fl_run { uint16_t port; int open_rc; unsigned left; struct xconn *x; pthread_barrier_t made, freed; };

static void *fl_thread(void *arg) {
    struct fl_run *r = arg;
    struct tr_node n = plain_node(r->port);
    r->x = xconn_new(&n, 0, 0);
    struct xs s;
    r->open_rc = xconn_dial(r->x, 3) ? -1 : xs_open(r->x, &RQ_GET, 1, &s);
    pthread_barrier_wait(&r->made);
    pthread_barrier_wait(&r->freed);
    r->left = xc_free_n();
    return NULL;
}

static void t_private_thread_keeps_no_chunks(void) {
    int l = listen_lo(0);
    static struct fl_run r;
    r.port = g_port;
    r.open_rc = -1;
    r.left = 99;
    pthread_barrier_init(&r.made, NULL, 2);
    pthread_barrier_init(&r.freed, NULL, 2);
    pthread_t th;
    int made = pthread_create(&th, NULL, fl_thread, &r) == 0;
    int pfd = made ? accept(l, NULL, NULL) : -1;
    if (made) {
        pthread_barrier_wait(&r.made);
        xconn_free(r.x);
        pthread_barrier_wait(&r.freed);
        pthread_join(th, NULL);
    }
    check("free list: the request went out", 0, r.open_rc);
    check("free list: the opening thread keeps no chunk", 0, (long)r.left);
    pthread_barrier_destroy(&r.made);
    pthread_barrier_destroy(&r.freed);
    if (pfd >= 0) close(pfd);
    close(l);
}

static unsigned char g_pat[1 << 18];

static size_t data_of(int k, uint32_t sid, unsigned char *out, size_t cap, int *end) {
    size_t n = 0;
    *end = 0;
    for (int i = 0; i < k; i++) {
        if (g_fv[i].type != FR_DATA || g_fv[i].sid != sid) continue;
        if (n + g_fv[i].len <= cap) memcpy(out + n, g_fv[i].p, g_fv[i].len);
        n += g_fv[i].len;
        if (g_fv[i].flags & FLAG_END_STREAM) *end = g_fv[i].len ? 1 : 2;
    }
    return n;
}

static void pat_fill(void) {
    for (size_t i = 0; i < sizeof g_pat; i++) g_pat[i] = (unsigned char)(i * 7 + i / 251);
}

static void t_share_of_the_window(void) {
    struct pl p;
    static unsigned char got[1 << 17];
    int end;
    open_plain(&p, 1, 0, 0, 0);
    struct xs a, b, c;
    int low = 0;
    socklen_t ln = sizeof low;
    getsockopt(p.x->link.fd, IPPROTO_TCP, TCP_NOTSENT_LOWAT, &low, &ln);
    check("share: 16 KiB unsent in the kernel", 16384, low);
    xs_open(p.x, &RQ_POST, 71, &a);
    xs_open(p.x, &RQ_POST, 72, &b);
    xs_open(p.x, &RQ_POST, 73, &c);
    check("share: room is 64 * 65535 / 65 and 64 KiB to hold", 64526 + 65536, xs_room(&a));
    check("share: a stopped site is sent more than fits", 0, xs_send(&a, g_big, 70000, 0));
    check("share: 65535 - 64526 left", 1009, h2m_conn_room(&p.x->h2));
    check("share: a second one too", 0, xs_send(&b, g_big, 5000, 0));
    check("share: 1009 - 64 * 1009 / 65 left", 16, h2m_conn_room(&p.x->h2));
    check("share: a third flow", 0, xs_send(&c, g_big, 5000, 0));
    xconn_flush(p.x);
    int k = peer_frames(p.pfd, 20);
    check("share: 64526 of the first on the wire", 64526, (long)data_of(k, 1, got, sizeof got, &end));
    check("share: 993 of the second", 993, (long)data_of(k, 3, got, sizeof got, &end));
    check("share: 64 * 16 / 65 = 15 of the third", 15, (long)data_of(k, 5, got, sizeof got, &end));
    pw_u32(p.pfd, FR_WINDOW_UPDATE, 0, 999);
    io_in(p.x, 0);
    xconn_flush(p.x);
    k = peer_frames(p.pfd, 20);
    check("share: of 1000 the first gets nothing", 0, (long)data_of(k, 1, got, sizeof got, &end));
    check("share: the second (64 * 1000 - 993) / 65", 969, (long)data_of(k, 3, got, sizeof got, &end));
    check("share: the third (64 * 31 - 15) / 65", 30, (long)data_of(k, 5, got, sizeof got, &end));
    xs_close(&a);
    xs_close(&b);
    xs_close(&c);
    close_plain(&p);

    open_plain(&p, 1, 0, 0, 0);
    xs_open(p.x, &RQ_POST, 74, &a);
    check("share: all of it sent", 0, xs_send(&a, g_big, 64526, 0));
    xconn_flush(p.x);
    peer_drain(p.pfd, g_pb, sizeof g_pb, 10);
    check("share: only the send-ahead left", 65536, xs_room(&a));
    g_wk_n = 0;
    pw_u32(p.pfd, FR_WINDOW_UPDATE, 0, 100);
    io_in(p.x, 0);
    check("share: the connection's window wakes it", 1, wakes(74, XW_ROOM));
    xs_close(&a);
    close_plain(&p);

    open_plain(&p, 0, 0, 0, 0);
    xs_open(p.x, &RQ_POST, 75, &a);
    check("share: a link of one flow has all of its window", 65535, xs_room(&a));
    xs_close(&a);
    close_plain(&p);

    open_plain(&p, 1, 0, 0, 0);
    fill_windows(&p);
    xs_open(p.x, &RQ_POST, 76, &a);
    check("share: the largest window does not overflow", XC_OUT_HIGH, xs_room(&a));
    p.x->h2.st[0].send_win = 0x7fffffff - (1 << 26);
    check("share: nor with 64 MiB unread", XC_OUT_HIGH, xs_room(&a));
    xs_close(&a);
    close_plain(&p);
}

static size_t half_refresh(int32_t init, int idler, size_t total) {
    static unsigned char got[1 << 20];
    struct pl p;
    struct xs a, b;
    open_plain(&p, 1, 0, 0, 0);
    pw_settings_win(p.pfd, (uint32_t)init);
    io_in(p.x, 0);
    xs_open(p.x, &RQ_POST, 81, &a);
    xs_open(p.x, &RQ_POST, 82, &b);
    if (idler) xs_send(&b, g_big, 100, 0);
    size_t in = 0, sent = 0, conn = 0, strm = 0;
    for (int idle = 0; in < total && idle < 20;) {
        long r = xs_room(&a);
        if (r > 0 && sent < total) {
            size_t k = (size_t)r < total - sent ? (size_t)r : total - sent;
            if (xs_send(&a, g_big, k, 0)) break;
            sent += k;
        }
        xconn_flush(p.x);
        int end, k = peer_frames(p.pfd, 1);
        size_t n = data_of(k, 1, got, sizeof got, &end);
        idle = n ? 0 : idle + 1;
        in += n;
        strm += n;
        conn += n + data_of(k, 3, got, sizeof got, &end);
        int told = 0;
        if (conn > 65535 / 2) {
            pw_u32(p.pfd, FR_WINDOW_UPDATE, 0, (uint32_t)conn);
            conn = 0;
            told = 1;
        }
        if (strm > (size_t)init / 2) {
            pw_u32(p.pfd, FR_WINDOW_UPDATE, 1, (uint32_t)strm);
            strm = 0;
            told = 1;
        }
        if (told) io_in(p.x, 0);
    }
    xs_close(&a);
    xs_close(&b);
    close_plain(&p);
    return in;
}

static void t_share_beside_a_wide_stream_window(void) {
    check("wide stream: 6 MiB over 65535, all of 8 MiB", 8 << 20, (long)half_refresh(6 << 20, 0, 8 << 20));
    check("wide stream: 16 MiB over 65535", 8 << 20, (long)half_refresh(16 << 20, 0, 8 << 20));
    check("wide stream: beside a stream with 100 bytes not credited", 8 << 20, (long)half_refresh(6 << 20, 1, 8 << 20));
}

static void t_share_of_a_window_grown_since(void) {
    struct pl p;
    struct xs a;
    open_plain(&p, 1, 0, 0, 0);
    pw_settings_win(p.pfd, 4 << 20);
    pw_u32(p.pfd, FR_WINDOW_UPDATE, 0, (1 << 20) - 65535);
    io_in(p.x, 0);
    xs_open(p.x, &RQ_POST, 83, &a);
    check("grown window: a stopped site is sent more than fits", 0, xs_send(&a, g_big, 1040000, 0));
    check("grown window: 1048576 - 64 * 1048576 / 65 left", 16132, h2m_conn_room(&p.x->h2));
    xs_close(&a);
    close_plain(&p);
}

static void t_share_too_small_for_a_flow(void) {
    struct pl p;
    open_plain(&p, 1, 0, 0, 0);
    check("lets in: a new link", 1, xc_lets_in(p.x));
    p.x->h2.send_win_conn = 1483;
    check("lets in: 64 * 1483 / 65 = 1460", 1, xc_lets_in(p.x));
    p.x->h2.send_win_conn = 1482;
    check("lets in: 64 * 1482 / 65 = 1459, under an MSS", 0, xc_lets_in(p.x));
    close_plain(&p);
}

static void t_overshoot_held_then_sent(void) {
    pat_fill();
    struct pl p;
    open_plain(&p, 1, 0, 0, 0);
    struct xs s;
    xs_open(p.x, &RQ_POST, 51, &s);
    check("held: 64535 sent at once", 0, xs_send(&s, g_pat, 64535, 0));
    check("held: 1460 past the share taken", 0, xs_send(&s, g_pat + 64535, 1460, 0));
    check("held: room only to hold, less what is held", 65536 - 1469, xs_room(&s));
    check("held: 9 + 1460 bytes held", 1469, (long)p.x->pend_n);
    xconn_flush(p.x);
    static unsigned char got[1 << 18];
    int end;
    size_t n = data_of(peer_frames(p.pfd, 20), 1, got, sizeof got, &end);
    check("held: 64 * 65535 / 65 went out", 64526, (long)n);
    pw_u32(p.pfd, FR_WINDOW_UPDATE, 0, 5000);
    pw_u32(p.pfd, FR_WINDOW_UPDATE, 1, 5000);
    io_in(p.x, 0);
    xconn_flush(p.x);
    n += data_of(peer_frames(p.pfd, 20), 1, got + n, sizeof got - n, &end);
    check("held: the rest after the WINDOW_UPDATE", 65995, (long)n);
    check("held: bytes in order", 0, n == 65995 ? memcmp(got, g_pat, n) : -1);
    check("held: nothing queued after", 0, (long)xc_queued());
    check("held: nothing held after", 0, (long)p.x->pend_n);
    check("held: (64 * 4540 - 60995) / 65 = 3531 of the 4540 left, and 64 KiB to hold", 69067, xs_room(&s));
    xs_close(&s);
    close_plain(&p);
}

static void t_room_counts_held(void) {
    struct pl p;
    open_plain(&p, 1, 0, 0, 0);
    struct xs s, t;
    xs_open(p.x, &RQ_POST, 64, &s);
    xs_open(p.x, &RQ_POST, 65, &t);
    check("count held: the stream window and 3000 more", 0, xs_send(&s, g_big, 68535, 0));
    xconn_flush(p.x);
    peer_drain(p.pfd, g_pb, sizeof g_pb, 20);
    pw_u32(p.pfd, FR_WINDOW_UPDATE, 0, 10000);
    io_in(p.x, 0);
    check("count held: still held behind the stream window", 3000, (long)p.x->pend_n);
    check("count held: room of another flow, (10000 - 3000) / 2 and 64 KiB to hold", 69036, xs_room(&t));
    check("count held: a 5000 POST, 10000 - 3000 held = 7000 >= min(5000, 16384)", 5000, xc_post_room(p.x, 5000));
    check("count held: a 100000 POST waits, 7000 < 16384", 0, xc_post_room(p.x, 100000));
    xs_close(&t);
    check("count held: past the window, 8000 more", 0, xs_send(&s, g_big, 8000, 0));
    check("count held: 11000 held against a 10000 window", 11000, (long)p.x->pend_n);
    check("count held: no new POST while 11000 held cover the 10000 window", 0, xc_post_room(p.x, 1));
    xs_close(&s);
    close_plain(&p);
}

static void t_headroom_from_a_pool(void) {
    struct pl p;
    open_plain(&p, 1, 0, 0, 0);
    struct xs o, s[5];
    xs_open(p.x, &RQ_POST, 80, &o);
    for (int i = 0; i < 5; i++) xs_open(p.x, &RQ_POST, (uint16_t)(81 + i), &s[i]);
    check("pool: another uploader", 0, xs_send(&o, g_big, 1000, 0));
    xconn_flush(p.x);
    peer_drain(p.pfd, g_pb, sizeof g_pb, 20);
    spend_window(&p);
    static const long want[5] = { 65536, 65536, 65536, 32768, 16384 };
    long held = 0;
    int refused = 0;
    for (int i = 0; i < 5; i++) {
        long r = xs_room(&s[i]);
        check("pool: room shrinks with what is held", want[i], r);
        refused += xs_send(&s[i], g_big, (size_t)r, 0) != 0;
        held += r;
    }
    check("pool: every room taken", 0, refused);
    check("pool: all of it held", held, (long)p.x->pend_n);
    check("pool: within half the limit", 1, held <= XC_PEND_MAX / 2);
    for (int i = 0; i < 5; i++) xs_close(&s[i]);
    xs_close(&o);
    close_plain(&p);
}

static void t_pend_one_frame(void) {
    static const unsigned char mf[6] = { 0, 5, 0, 0x10, 0, 0 };
    struct pl p;
    open_plain(&p, 1, 0, 0, 0);
    pw(p.pfd, FR_SETTINGS, 0, 0, mf, 6);
    io_in(p.x, 0);
    xconn_flush(p.x);
    peer_drain(p.pfd, g_pb, sizeof g_pb, 10);
    struct xs s;
    xs_open(p.x, &RQ_POST, 1, &s);
    /* catches: held bytes sent in 16 KiB pieces once the window opens */
    check("pend frame: 100,000 taken", 0, xs_send(&s, g_big, 100000, 0));
    check("pend frame: 100,000 - 64,526 held", 35474, (long)p.x->pend_n);
    xconn_flush(p.x);
    int k = peer_frames(p.pfd, 20);
    check("pend frame: one DATA now", 1, count_type(k, FR_DATA, 1));
    check("pend frame: of 64,526", 64526, k > 1 ? (long)g_fv[k - 1].len : -1);
    static const unsigned char inc[4] = { 0, 0x01, 0x86, 0xa0 };
    unsigned char wu[26];
    size_t m = frame(wu, 4, FR_WINDOW_UPDATE, 0, 1, inc);
    m += frame(wu + m, 4, FR_WINDOW_UPDATE, 0, 0, inc);
    check("pend frame: both windows opened in one write", (long)m, (long)write(p.pfd, wu, m));
    io_in(p.x, 0);
    xconn_flush(p.x);
    k = peer_frames(p.pfd, 20);
    check("pend frame: the held bytes as one DATA", 1, count_type(k, FR_DATA, 1));
    long len = -1;
    for (int i = 0; i < k; i++)
        if (g_fv[i].type == FR_DATA) len = (long)g_fv[i].len;
    check("pend frame: of 35,474", 35474, len);
    check("pend frame: nothing held", 0, (long)p.x->pend_n);
    check("pend frame: the pool back", (long)xc_pend_limit(), (long)xc_pend_free());
    xs_close(&s);
    close_plain(&p);
}

static void t_pend_flush_write_fails(void) {
    struct pl p;
    open_plain(&p, 1, 0, 0, 0);
    struct xs s;
    xs_open(p.x, &RQ_POST, 67, &s);
    spend_window(&p);
    check("held write fails: 300000 held", 0, xs_send(&s, g_big, 300000, 0));
    check("held write fails: the pool spent", (long)(xc_pend_limit() - 300000), (long)xc_pend_free());
    pw_u32(p.pfd, FR_WINDOW_UPDATE, 0, 100000);
    g_chunk_fail = 1;
    io_in(p.x, 0);
    int armed = g_chunk_fail;
    g_chunk_fail = 0;
    check("held write fails: the frame's chunk refused", 0, armed);
    check("held write fails: the link dies", XC_DEAD, p.x->state);
    check("held write fails: nothing held", 0, (long)p.x->pend_n);
    check("held write fails: the pool whole again", (long)xc_pend_limit(), (long)xc_pend_free());
    xs_close(&s);
    close_plain(&p);
}

static void t_cancel_ceiling(void) {
    struct tp p;
    struct xconn *x;
    struct xs s;
    check("cancel ceiling: tls link", 0, tls_link(&p, &x));
    xconn_adopt(x, 0);
    xs_open(x, &RQ_GET, 1, &s);
    xconn_flush(x);
    x->q_ctl = XC_CTL_MAX - 35;
    xs_close(&s);
    check("cancel ceiling: RST, one 35 B record, within 35 B left", XC_LIVE, x->state);
    xconn_free(x);
    tp_free(&p);
    check("cancel ceiling: tls link again", 0, tls_link(&p, &x));
    xconn_adopt(x, 0);
    xs_open(x, &RQ_GET, 1, &s);
    xconn_flush(x);
    x->q_ctl = XC_CTL_MAX - 34;
    xs_close(&s);
    check("cancel ceiling: past 34 B left fails the link", XC_DEAD, x->state);
    xconn_free(x);
    tp_free(&p);
}

static void t_held_keeps_order_and_end(void) {
    pat_fill();
    struct pl p;
    open_plain(&p, 1, 0, 0, 0);
    struct xs s;
    xs_open(p.x, &RQ_POST, 52, &s);
    spend_window(&p);
    check("order: first write held whole", 0, xs_send(&s, g_pat, 3000, 0));
    check("order: second write held behind it", 0, xs_send(&s, g_pat + 3000, 2000, 0));
    check("order: the end held behind both", 0, xs_send(&s, NULL, 0, 1));
    xconn_flush(p.x);
    static unsigned char got[1 << 16];
    int end;
    size_t n = data_of(peer_frames(p.pfd, 20), 1, got, sizeof got, &end);
    check("order: nothing of the held stream yet", 0, (long)n);
    pw_u32(p.pfd, FR_WINDOW_UPDATE, 0, 10000);
    io_in(p.x, 0);
    xconn_flush(p.x);
    n = data_of(peer_frames(p.pfd, 20), 1, got, sizeof got, &end);
    check("order: all 5000 bytes went", 5000, (long)n);
    check("order: in the order written", 0, n == 5000 ? memcmp(got, g_pat, n) : -1);
    check("order: END_STREAM on the last data frame, not an empty one", 1, end);
    xs_close(&s);
    close_plain(&p);
}

static void t_held_flush_rotates(void) {
    struct pl p;
    open_plain(&p, 1, 0, 0, 0);
    struct xs a, b;
    xs_open(p.x, &RQ_POST, 91, &a);
    xs_open(p.x, &RQ_POST, 92, &b);
    spend_window(&p);
    check("rotate: a holds 20000", 0, xs_send(&a, g_big, 20000, 0));
    check("rotate: b holds 20000", 0, xs_send(&b, g_big, 20000, 0));
    xconn_flush(p.x);
    peer_drain(p.pfd, g_pb, sizeof g_pb, 20);
    static unsigned char got[1 << 16];
    int end;
    pw_u32(p.pfd, FR_WINDOW_UPDATE, 0, 10000);
    io_in(p.x, 0);
    xconn_flush(p.x);
    int k = peer_frames(p.pfd, 20);
    check("rotate: 64 * 10000 / 65 of the first window to a", 9846, (long)data_of(k, 1, got, sizeof got, &end));
    check("rotate: 64 * 154 / 65 to b", 151, (long)data_of(k, 3, got, sizeof got, &end));
    pw_u32(p.pfd, FR_WINDOW_UPDATE, 0, 10000);
    io_in(p.x, 0);
    xconn_flush(p.x);
    k = peer_frames(p.pfd, 20);
    check("rotate: (64 * 10003 - 151) / 65 of the second to b, not a again", 9846,
          (long)data_of(k, 3, got, sizeof got, &end));
    check("rotate: a has (64 * 157 - 9846) / 65 until its turn", 3, (long)data_of(k, 1, got, sizeof got, &end));
    xs_close(&a);
    xs_close(&b);
    close_plain(&p);
}

static void t_held_bounded(void) {
    struct pl p;
    open_plain(&p, 1, 0, 0, 0);
    struct xs a, b;
    xs_open(p.x, &RQ_POST, 54, &a);
    xs_open(p.x, &RQ_POST, 55, &b);
    spend_window(&p);
    check("bound: half the limit held for a", 0, xs_send(&a, g_big, XC_PEND_MAX / 2, 0));
    check("bound: the other half held for b", 0, xs_send(&b, g_big, XC_PEND_MAX / 2, 0));
    check("bound: one byte past the limit refused", H2_EWINDOW, xs_send(&a, g_big, 1, 0));
    xs_close(&a);
    xs_close(&b);
    xconn_flush(p.x);
    check("bound: closing frees the held bytes", 0, (long)p.x->pend_n);
    struct xs c;
    xs_open(p.x, &RQ_POST, 57, &c);
    check("bound: the limit is free again", 0, xs_send(&c, g_big, XC_PEND_MAX, 0));
    xs_close(&c);
    xc_pend_set(100000);
    xs_open(p.x, &RQ_POST, 63, &c);
    check("bound: a set limit of 100000 holds 100000", 0, xs_send(&c, g_big, 100000, 0));
    check("bound: one byte past the set limit refused", H2_EWINDOW, xs_send(&c, g_big, 1, 0));
    xs_close(&c);
    xc_pend_set(XC_PEND_MAX);
    close_plain(&p);
}

static void t_room_within_held_limit(void) {
    xc_pend_set(40000);
    struct pl p;
    open_plain(&p, 1, 0, 0, 0);
    struct xs a, b;
    xs_open(p.x, &RQ_POST, 64, &a);
    xs_open(p.x, &RQ_POST, 65, &b);
    xs_send(&a, g_big, 1, 0);
    xs_send(&b, g_big, 1, 0);
    xconn_flush(p.x);
    peer_drain(p.pfd, g_pb, sizeof g_pb, 10);
    long ra = xs_room(&a), rb = xs_room(&b);
    check("held room: a gets (64 * (65533 - 32766) - 1) / 65 + 40000 / 2", 52262, ra);
    check("held room: b gets the same", 52262, rb);
    check("held room: a's room accepted", 0, xs_send(&a, g_big, (size_t)ra, 0));
    check("held room: b's room accepted", 0, xs_send(&b, g_big, (size_t)rb, 0));
    check("held room: b holds 52262 - (64 * 13271 - 1) / 65", 39196, (long)p.x->pend_n);
    check("held room: half of the 804 the limit has left", 402, xs_room(&b));
    check("held room: the rest of it accepted", 0, xs_send(&b, g_big, 804, 0));
    check("held room: none once the limit is spent", 0, xs_room(&b));
    xs_close(&a);
    xs_close(&b);
    close_plain(&p);
    xc_pend_set(XC_PEND_MAX);
}

static void t_private_overshoot_refused(void) {
    struct pl p;
    open_plain(&p, 0, 0, 0, 0);
    struct xs s;
    xs_open(p.x, &RQ_POST, 58, &s);
    check("private: 65535 fits", 0, xs_send(&s, g_big, 65535, 0));
    check("private: past the window refused", H2_EWINDOW, xs_send(&s, g_big, 1, 0));
    xs_close(&s);
    close_plain(&p);
}

static void t_fail_drops_held(void) {
    struct pl p;
    open_plain(&p, 1, 0, 0, 0);
    struct xs s, o;
    xs_open(p.x, &RQ_POST, 59, &s);
    xs_open(p.x, &RQ_POST, 60, &o);
    xs_send(&o, g_big, 65535, 0);
    check("fail: held", 0, xs_send(&s, g_big, 10000, 0));
    xconn_fail(p.x, TR_EIO);
    check("fail: held bytes released", 0, (long)p.x->pend_n);
    xs_close(&s);
    xs_close(&o);
    close_plain(&p);
    open_plain(&p, 1, 0, 0, 0);
    xs_open(p.x, &RQ_POST, 61, &o);
    spend_window(&p);
    xs_open(p.x, &RQ_POST, 62, &s);
    check("fail: the whole limit after a failure", 0, xs_send(&s, g_big, XC_PEND_MAX, 0));
    xs_close(&s);
    xs_close(&o);
    close_plain(&p);
}

static struct xconn *g_bx[4];

static void held_ok(const char *what) {
    int64_t s = 0;
    for (int i = 0; i < 4; i++)
        if (g_bx[i]) s += g_bx[i]->held_n;
    check(what, (long)s, (long)xc_held());
}

static unsigned char g_pour[4][12 * (9 + 16384) + 64];

static size_t pour_frames(unsigned char *b, uint32_t sid, int n16k, uint32_t tail) {
    size_t m = 0;
    for (int i = 0; i < n16k; i++) m += frame(b + m, 16384, FR_DATA, 0, sid, NULL);
    if (tail) m += frame(b + m, tail, FR_DATA, 0, sid, NULL);
    return m;
}

static void budget_off(void) {
    xc_budget_set(XC_RX_BUDGET, XC_RX_HARD, XC_RX_RESUME(XC_RX_HARD));
    memset(g_bx, 0, sizeof g_bx);
}

static void io_until_held(struct pl *p, int64_t n, uint64_t now) {
    for (int i = 0; i < 100 && p->x->held_n < n; i++) io_in(p->x, now);
}

static void io_until_paused(struct xconn *w, struct pl *p, uint64_t now) {
    for (int i = 0; i < 100 && xconn_wants_in(w); i++) io_in(p->x, now);
}

static void wait_pending(int fd) {
    for (int i = 0; i < 100 && fd_pending(fd) <= 0; i++) usleep(2000);
}

static void soft3(struct pl *p, struct xs *a, struct xs *b, struct xs *c) {
    xc_budget_set(65536, 1048576, 917504);
    open_plain(p, 1, 0, 0, 0);
    low_hold(p->x, 4095);
    g_bx[0] = p->x;
    xs_open(p->x, &RQ_GET, 1, a);
    xs_open(p->x, &RQ_GET, 2, b);
    xs_open(p->x, &RQ_GET, 3, c);
    xconn_flush(p->x);
    peer_drain(p->pfd, g_pb, sizeof g_pb, 10);
    unsigned char *q = g_pour[0];
    size_t m = frame(q, 1, FR_HEADERS, FLAG_END_HEADERS, 1, ST200);
    m += frame(q + m, 1, FR_HEADERS, FLAG_END_HEADERS, 3, ST200);
    m += frame(q + m, 1, FR_HEADERS, FLAG_END_HEADERS, 5, ST200);
    m += pour_frames(q + m, 1, 4, 4464);
    m += pour_frames(q + m, 3, 0, 8192);
    m += pour_frames(q + m, 5, 0, 8192);
    struct bg g;
    bg_start(&g, p->pfd, q, m);
    io_until_held(p, 86384, 0);
    pthread_join(g.th, NULL);
    xconn_flush(p->x);
    peer_drain(p->pfd, g_pb, sizeof g_pb, 10);
}

static void t_soft_withholds_holders(void) {
    struct pl p;
    struct xs a, b, c;
    soft3(&p, &a, &b, &c);
    check("soft: 86384 held", 86384, (long)p.x->held_n);
    held_ok("soft: xc_held is the links' sum");
    long s0 = g_send_ok;
    size_t got = 0;
    xs_read(&c, g_big, 8192, &got);
    xconn_flush(p.x);
    int k = peer_frames(p.pfd, 20);
    check("soft: C read all it held, credited", 1, k == 1 && wu_is(k, 0, 5, 8192));
    held_ok("soft: sum after C");
    xs_read(&b, g_big, 4096, &got);
    xconn_flush(p.x);
    k = peer_frames(p.pfd, 20);
    check("soft: B still holds, nothing sent", 0, k);
    held_ok("soft: sum after B");
    xs_read(&b, g_big, 4096, &got);
    xconn_flush(p.x);
    k = peer_frames(p.pfd, 20);
    check("soft: B emptied, WU(3, 8192)", 1, k == 1 && wu_is(k, 0, 3, 8192));
    xs_read(&a, g_big, 8192, &got);
    xconn_flush(p.x);
    k = peer_frames(p.pfd, 20);
    check("soft: under the budget A credited", 1, k == 1 && wu_is(k, 0, 1, 8192));
    check("soft: three sends", 3, g_send_ok - s0);
    held_ok("soft: sum at the end");
    close_plain(&p);
    budget_off();
}

static void t_release_on_close(void) {
    struct pl p;
    struct xs a, b, c;
    soft3(&p, &a, &b, &c);
    size_t got = 0;
    xs_read(&c, g_big, 8192, &got);
    xs_read(&b, g_big, 4096, &got);
    xconn_flush(p.x);
    peer_drain(p.pfd, g_pb, sizeof g_pb, 20);
    xs_close(&a);
    xconn_flush(p.x);
    int k = peer_frames(p.pfd, 20);
    check("release: two frames", 2, k);
    check("release: RST_STREAM(1, CANCEL)", 1, rst_is(k, 0, 1));
    check("release: WU(3, 4096) alone", 1, wu_is(k, 1, 3, 4096));
    check("release: B holds its 4096", 4096, (long)p.x->held_n);
    held_ok("release: sum");
    close_plain(&p);
    budget_off();
}

static void ceiling_at(struct pl *p, int slot, struct xs *a, uint16_t owner, uint64_t now) {
    open_plain(p, 1, 0, 0, now);
    g_bx[slot] = p->x;
    xs_open(p->x, &RQ_GET, owner, a);
    xconn_flush(p->x);
    peer_drain(p->pfd, g_pb, sizeof g_pb, 10);
}

static void ceiling_link(struct pl *p, int slot, struct xs *a, uint16_t owner) { ceiling_at(p, slot, a, owner, 0); }

static void pour_bg(struct pl *p, int slot, struct bg *g, uint32_t sid, int n16k, uint32_t tail, int hdr) {
    unsigned char *q = g_pour[slot];
    size_t m = hdr ? frame(q, 1, FR_HEADERS, FLAG_END_HEADERS, sid, ST200) : 0;
    m += pour_frames(q + m, sid, n16k, tail);
    bg_start(g, p->pfd, q, m);
}

static void t_hard_share_of_a_loop(void) {
    static const unsigned mib[4][2] = { { 1, 32 }, { 2, 16 }, { 4, 12 }, { 8, 12 } };
    for (int i = 0; i < 4; i++)
        check("share: a loop's hard ceiling, never under two windows", (long)mib[i][1] << 20, (long)xc_rx_hard(mib[i][0]));
}

static void t_hard_ceiling_pauses(void) {
    xc_budget_set(65536, 131072, 122880);
    struct pl p1, p2;
    struct xs a, b;
    struct bg g;
    ceiling_link(&p1, 0, &a, 1);
    pour_bg(&p1, 0, &g, 1, 9, 0, 1);
    io_until_paused(p1.x, &p1, 0);
    check("ceiling: L1 stopped at the ceiling", 1, p1.x->held_n >= 131072 && p1.x->held_n < 147456);
    check("ceiling: L1 paused", 0, xconn_wants_in(p1.x));
    held_ok("ceiling: sum after L1");
    pthread_join(g.th, NULL);
    ceiling_link(&p2, 1, &b, 2);
    pw(p2.pfd, FR_HEADERS, FLAG_END_HEADERS, 1, ST200, 1);
    pw(p2.pfd, FR_DATA, 0, 1, NULL, 1000);
    wait_pending(p2.x->link.fd);
    int pend = fd_pending(p2.x->link.fd);
    xconn_io(p2.x, EPOLLIN, 0);
    check("ceiling: L2 read nothing", 0, (long)p2.x->held_n);
    check("ceiling: L2's socket untouched", pend, fd_pending(p2.x->link.fd));
    check("ceiling: L2 paused", 0, xconn_wants_in(p2.x));
    int hot = 0;
    p2.x->ud = &hot;
    size_t got = 0;
    xs_read(&a, g_big, 30000, &got);
    check("ceiling: 30000 read", 30000, (long)got);
    check("ceiling: held under resume", 1, xc_held() >= 101072 && xc_held() < 117456);
    check("ceiling: L1 resumed", 1, xconn_wants_in(p1.x));
    check("ceiling: L2 resumed", 1, xconn_wants_in(p2.x));
    check("ceiling: L2 has work again", 1, hot);
    held_ok("ceiling: sum after the read");
    xconn_io(p2.x, EPOLLIN, 0);
    check("ceiling: L2 delivers 1000", 1000, (long)p2.x->held_n);
    held_ok("ceiling: sum at the end");
    close_plain(&p1);
    close_plain(&p2);
    budget_off();
}

static void t_ceiling_reader_paused(void) {
    xc_budget_set(65536, 131072, 122880);
    struct pl p3, p4;
    struct xs a, b;
    struct bg g;
    ceiling_link(&p3, 0, &a, 1);
    pour_bg(&p3, 0, &g, 1, 6, 1696, 1);
    io_until_held(&p3, 100000, 0);
    pthread_join(g.th, NULL);
    check("reader: L3 holds 100000", 100000, (long)p3.x->held_n);
    check("reader: L3 not paused under the ceiling", 1, xconn_wants_in(p3.x));
    ceiling_link(&p4, 1, &b, 2);
    pour_bg(&p4, 1, &g, 1, 4, 0, 1);
    io_until_paused(p3.x, &p4, 0);
    check("reader: the ceiling crossed", 1, xc_held() >= 131072);
    check("reader: L4 held at most one read past it", 1, p4.x->held_n >= 31072 && p4.x->held_n < 47456);
    check("reader: L3, the largest, paused", 0, xconn_wants_in(p3.x));
    check("reader: L4 not paused", 1, xconn_wants_in(p4.x));
    held_ok("reader: sum");
    pthread_join(g.th, NULL);
    wait_pending(p4.x->link.fd);
    int64_t h4 = p4.x->held_n;
    xconn_io(p4.x, EPOLLIN, 0);
    check("reader: L4's next pass reads nothing", (long)h4, (long)p4.x->held_n);
    check("reader: and pauses L4", 0, xconn_wants_in(p4.x));
    held_ok("reader: sum at the end");
    close_plain(&p3);
    close_plain(&p4);
    budget_off();
}

static void t_resume_with_stalled_holders(void) {
    xc_budget_set(65536, 131072, 122880);
    struct pl p0, p1;
    struct xs a, b;
    struct bg g;
    ceiling_link(&p0, 0, &a, 1);
    pour_bg(&p0, 0, &g, 1, 3, 10848, 1);
    io_until_held(&p0, 60000, 0);
    pthread_join(g.th, NULL);
    check("stalled: L0 holds 60000", 60000, (long)p0.x->held_n);
    ceiling_link(&p1, 1, &b, 2);
    pour_bg(&p1, 1, &g, 1, 5, 0, 1);
    io_until_paused(p1.x, &p1, 0);
    pthread_join(g.th, NULL);
    check("stalled: L1 holds more than L0", 1, p1.x->held_n > 60000);
    check("stalled: L1 paused", 0, xconn_wants_in(p1.x));
    check("stalled: L0 not paused", 1, xconn_wants_in(p0.x));
    size_t got = 0;
    xs_read(&b, g_big, 30000, &got);
    check("stalled: held under resume, over soft", 1, xc_held() >= 101072 && xc_held() < 117456);
    check("stalled: L1 resumed", 1, xconn_wants_in(p1.x));
    held_ok("stalled: sum");
    close_plain(&p0);
    close_plain(&p1);
    budget_off();
}

static void ab_link(struct pl *p, struct xs *a, struct xs *b) {
    xc_budget_set(65536, 131072, 122880);
    open_plain(p, 1, 0, 0, 0);
    g_bx[0] = p->x;
    xs_open(p->x, &RQ_GET, 1, a);
    xs_open(p->x, &RQ_GET, 2, b);
    xconn_flush(p->x);
    peer_drain(p->pfd, g_pb, sizeof g_pb, 10);
    unsigned char *q = g_pour[0];
    size_t m = frame(q, 1, FR_HEADERS, FLAG_END_HEADERS, 1, ST200);
    m += frame(q + m, 1, FR_HEADERS, FLAG_END_HEADERS, 3, ST200);
    m += pour_frames(q + m, 3, 0, 2000);
    m += pour_frames(q + m, 1, 9, 0);
    struct bg g;
    bg_start(&g, p->pfd, q, m);
    io_until_paused(p->x, p, 0);
    pthread_join(g.th, NULL);
    xconn_flush(p->x);
    peer_drain(p->pfd, g_pb, sizeof g_pb, 10);
}

static void t_ceiling_stall_reset(void) {
    struct pl p;
    struct xs a, b;
    ab_link(&p, &a, &b);
    check("stall: L1 paused", 0, xconn_wants_in(p.x));
    check("stall: A crossed the ceiling", 1, p.x->held_n >= 131072);
    g_wk_n = 0;
    xconn_tick(p.x, 20000);
    size_t got = 0;
    xs_read(&b, g_big, 1000, &got);
    check("stall: B read 1000", 1000, (long)got);
    check("stall: 29999 nothing", 0, xconn_tick(p.x, 29999));
    xconn_flush(p.x);
    check("stall: nothing sent before 30000", 0, peer_frames(p.pfd, 20));
    check("stall: still paused", 0, xconn_wants_in(p.x));
    check("stall: 30000 ticks clean", 0, xconn_tick(p.x, 30000));
    xconn_flush(p.x);
    int k = peer_frames(p.pfd, 20);
    check("stall: one frame", 1, k);
    check("stall: RST_STREAM(1, CANCEL)", 1, rst_is(k, 0, 1));
    check("stall: A's owner woken", 1, wakes(1, XW_READ));
    check("stall: with H2_ERESET", H2_ERESET, wake_rc(1, XW_READ));
    check("stall: A reads the reset", H2_ERESET, xs_read(&a, g_big, 100, &got));
    check("stall: B's 1000 held", 1000, (long)xc_held());
    check("stall: L1 resumed", 1, xconn_wants_in(p.x));
    held_ok("stall: sum");
    close_plain(&p);
    budget_off();
}

static void t_pause_stream_ends(void) {
    struct pl p;
    struct xs a, b;
    ab_link(&p, &a, &b);
    check("ends: paused", 0, xconn_wants_in(p.x));
    int64_t h = xc_held(), ha = p.x->held_n - 2000;
    xs_close(&a);
    check("ends: held less exactly A's bytes", (long)(h - ha), (long)xc_held());
    check("ends: B's 2000 left", 2000, (long)xc_held());
    check("ends: resumed", 1, xconn_wants_in(p.x));
    held_ok("ends: sum");
    close_plain(&p);
    budget_off();
}

static void t_pause_link_dies(void) {
    xc_budget_set(65536, 131072, 122880);
    struct pl p1, p2;
    struct xs a, b;
    struct bg g;
    ceiling_link(&p1, 0, &a, 1);
    pour_bg(&p1, 0, &g, 1, 9, 0, 1);
    io_until_paused(p1.x, &p1, 0);
    pthread_join(g.th, NULL);
    int64_t ha = p1.x->held_n;
    ceiling_link(&p2, 1, &b, 2);
    pw(p2.pfd, FR_HEADERS, FLAG_END_HEADERS, 1, ST200, 1);
    pw(p2.pfd, FR_DATA, 0, 1, NULL, 1000);
    wait_pending(p2.x->link.fd);
    xconn_io(p2.x, EPOLLIN, 0);
    check("dies: L2 paused", 0, xconn_wants_in(p2.x));
    xconn_fail(p1.x, TR_EIO);
    held_ok("dies: sum after the failure");
    int end = 0;
    size_t n = read_all_of(&a, g_big, sizeof g_big, &end);
    check("dies: A reads its held bytes", (long)ha, (long)n);
    check("dies: then the error", TR_EIO, end);
    xs_close(&a);
    check("dies: nothing held", 0, (long)xc_held());
    check("dies: L2 resumed", 1, xconn_wants_in(p2.x));
    held_ok("dies: sum");
    xconn_io(p2.x, EPOLLIN, 0);
    check("dies: L2 delivers 1000", 1000, (long)p2.x->held_n);
    close_plain(&p1);
    close_plain(&p2);
    budget_off();
}

static void t_pause_no_keepalive(void) {
    xc_budget_set(65536, 131072, 122880);
    struct pl p;
    struct xs a;
    struct bg g;
    int rc;
    ceiling_link(&p, 0, &a, 1);
    p.x->keepalive_ms = 45000;
    pour_bg(&p, 0, &g, 1, 9, 0, 1);
    io_until_paused(p.x, &p, 0);
    pthread_join(g.th, NULL);
    xconn_flush(p.x);
    peer_drain(p.pfd, g_pb, sizeof g_pb, 10);
    check("no ping: paused", 0, xconn_wants_in(p.x));
    size_t got = 0;
    check("no ping: tick 29000", 0, tick_pings(&p, 29000, &rc));
    xs_read(&a, g_big, 1, &got);
    check("no ping: tick 58000", 0, tick_pings(&p, 58000, &rc));
    xs_read(&a, g_big, 1, &got);
    check("no ping: none at 60000", 0, tick_pings(&p, 60000, &rc));
    check("no ping: tick 60000 clean", 0, rc);
    check("no ping: link live", XC_LIVE, p.x->state);
    check("no ping: still paused", 0, xconn_wants_in(p.x));
    xs_read(&a, g_big, (size_t)(p.x->held_n - 122879), &got);
    check("no ping: under resume", 122879, (long)xc_held());
    check("no ping: resumed", 1, xconn_wants_in(p.x));
    check("no ping: none at 61000", 0, tick_pings(&p, 61000, &rc));
    check("no ping: none at 104999", 0, tick_pings(&p, 104999, &rc));
    check("no ping: PING at 105000", 1, tick_pings(&p, 105000, &rc));
    held_ok("no ping: sum");
    close_plain(&p);
    budget_off();
}


static void paused_at(struct pl *p, int slot, struct xs *a, uint64_t now) {
    struct bg g;
    ceiling_at(p, slot, a, (uint16_t)(slot + 1), now);
    pour_bg(p, slot, &g, 1, 9, 0, 1);
    io_until_paused(p->x, p, now);
    pthread_join(g.th, NULL);
    xconn_flush(p->x);
    peer_drain(p->pfd, g_pb, sizeof g_pb, 10);
}

static int rst_after_tick(struct pl *p, uint64_t now) {
    xconn_tick(p->x, now);
    xconn_flush(p->x);
    int k = peer_frames(p->pfd, 20);
    return count_type(k, FR_RST_STREAM, -1);
}

static void t_pause_count_cleared(void) {
    xc_budget_set(65536, 131072, 122880);
    struct pl p1, p2, p3, p4;
    struct xs a, b, c, d;
    int end = 0;
    paused_at(&p1, 0, &a, 0);
    check("count: L1 paused", 0, xconn_wants_in(p1.x));
    xconn_fail(p1.x, TR_EIO);
    read_all_of(&a, g_big, sizeof g_big, &end);
    xs_close(&a);
    check("count: nothing held after the dead link", 0, (long)xc_held());
    paused_at(&p2, 1, &b, 100000);
    check("count: L2 paused at 100000", 0, xconn_wants_in(p2.x));
    check("count: no reset at 129999", 0, rst_after_tick(&p2, 129999));
    check("count: reset at 130000", 1, rst_after_tick(&p2, 130000));
    xs_close(&b);
    close_plain(&p2);
    paused_at(&p3, 2, &c, 200000);
    check("count: L3 paused", 0, xconn_wants_in(p3.x));
    close_plain(&p3);
    g_bx[2] = NULL;
    check("count: nothing held after the free", 0, (long)xc_held());
    paused_at(&p4, 3, &d, 300000);
    check("count: L4 paused at 300000", 0, xconn_wants_in(p4.x));
    check("count: no reset at 329999", 0, rst_after_tick(&p4, 329999));
    check("count: reset at 330000", 1, rst_after_tick(&p4, 330000));
    xs_close(&d);
    close_plain(&p4);
    close_plain(&p1);
    budget_off();
}

static void t_stall_clock_restarts(void) {
    xc_budget_set(65536, 131072, 16384);
    struct pl p;
    struct xs a, b;
    open_plain(&p, 1, 0, 0, 0);
    g_bx[0] = p.x;
    xs_open(p.x, &RQ_GET, 1, &a);
    xs_open(p.x, &RQ_GET, 2, &b);
    xconn_flush(p.x);
    peer_drain(p.pfd, g_pb, sizeof g_pb, 10);
    unsigned char *q = g_pour[0];
    size_t m = frame(q, 1, FR_HEADERS, FLAG_END_HEADERS, 1, ST200);
    m += frame(q + m, 1, FR_HEADERS, FLAG_END_HEADERS, 3, ST200);
    m += pour_frames(q + m, 1, 5, 0);
    m += pour_frames(q + m, 3, 4, 0);
    struct bg g;
    bg_start(&g, p.pfd, q, m);
    io_until_paused(p.x, &p, 0);
    pthread_join(g.th, NULL);
    xconn_flush(p.x);
    peer_drain(p.pfd, g_pb, sizeof g_pb, 10);
    check("clock: paused", 0, xconn_wants_in(p.x));
    check("clock: A's 81920 reset at 30000", 1, rst_after_tick(&p, 30000));
    check("clock: B still over resume, paused", 0, xconn_wants_in(p.x));
    check("clock: no second reset at 30001", 0, rst_after_tick(&p, 30001));
    check("clock: none at 30999", 0, rst_after_tick(&p, 30999));
    check("clock: B reset at 31000", 1, rst_after_tick(&p, 31000));
    check("clock: resumed", 1, xconn_wants_in(p.x));
    held_ok("clock: sum");
    close_plain(&p);
    budget_off();
}

static void t_paused_hangup_fails(void) {
    xc_budget_set(65536, 131072, 122880);
    struct pl p;
    struct xs a;
    paused_at(&p, 0, &a, 0);
    int64_t h = p.x->held_n;
    check("hangup: paused", 0, xconn_wants_in(p.x));
    check("hangup: EPOLLHUP fails it", TR_EIO, xconn_io(p.x, EPOLLHUP, 0));
    check("hangup: dead", XC_DEAD, p.x->state);
    check("hangup: nothing read", (long)h, (long)p.x->held_n);
    held_ok("hangup: sum");
    close_plain(&p);
    budget_off();
}

static void t_dead_pause_uncounted(void) {
    xc_budget_set(65536, 131072, 122880);
    struct pl p1, p2;
    struct xs a, b;
    paused_at(&p1, 0, &a, 0);
    int64_t h = xc_held();
    xconn_fail(p1.x, TR_EIO);
    ceiling_at(&p2, 1, &b, 2, 100000);
    pw(p2.pfd, FR_HEADERS, FLAG_END_HEADERS, 1, ST200, 1);
    pw(p2.pfd, FR_DATA, 0, 1, NULL, 1000);
    wait_pending(p2.x->link.fd);
    xconn_io(p2.x, EPOLLIN, 100000);
    check("dead pause: L2 paused at 100000", 0, xconn_wants_in(p2.x));
    xconn_tick(p2.x, 129999);
    check("dead pause: A kept at 129999", (long)h, (long)xc_held());
    xconn_tick(p2.x, 130000);
    check("dead pause: A dropped at 130000", 0, (long)xc_held());
    check("dead pause: L2 resumed", 1, xconn_wants_in(p2.x));
    held_ok("dead pause: sum");
    xs_close(&a);
    close_plain(&p1);
    close_plain(&p2);
    budget_off();
}

static void t_pause_holds_ping_clock(void) {
    xc_budget_set(65536, 131072, 122880);
    struct pl p;
    struct xs a;
    struct bg g;
    int rc;
    ceiling_at(&p, 0, &a, 1, 0);
    p.x->keepalive_ms = 45000;
    check("ping clock: PING at 45000", 1, tick_pings(&p, 45000, &rc));
    pour_bg(&p, 0, &g, 1, 9, 0, 1);
    io_until_paused(p.x, &p, 50000);
    pthread_join(g.th, NULL);
    xconn_flush(p.x);
    peer_drain(p.pfd, g_pb, sizeof g_pb, 10);
    check("ping clock: paused at 50000", 0, xconn_wants_in(p.x));
    check("ping clock: no timeout at 60000 while paused", 0, xconn_tick(p.x, 60000));
    check("ping clock: tick 70000", 0, xconn_tick(p.x, 70000));
    size_t got = 0;
    xs_read(&a, g_big, (size_t)(p.x->held_n - 122879), &got);
    check("ping clock: resumed at 70000", 1, xconn_wants_in(p.x));
    check("ping clock: no timeout at 84999", 0, xconn_tick(p.x, 84999));
    check("ping clock: timeout at 85000", XC_EPING, xconn_tick(p.x, 85000));
    xs_close(&a);
    close_plain(&p);
    budget_off();
}

static void t_private_read_no_progress(void) {
    xc_budget_set(65536, 131072, 122880);
    struct pl pp, p1;
    struct xs b, a;
    open_plain(&pp, 0, 0, 0, 0);
    xs_open(pp.x, &RQ_GET, 2, &b);
    xconn_flush(pp.x);
    peer_drain(pp.pfd, g_pb, sizeof g_pb, 10);
    pw(pp.pfd, FR_HEADERS, FLAG_END_HEADERS, 1, ST200, 1);
    pw(pp.pfd, FR_DATA, 0, 1, NULL, 1000);
    wait_pending(pp.x->link.fd);
    paused_at(&p1, 0, &a, 100000);
    check("private read: L1 paused at 100000", 0, xconn_wants_in(p1.x));
    check("private read: none at 110000", 0, rst_after_tick(&p1, 110000));
    size_t got = 0;
    for (int i = 0; i < 20 && !got; i++) xs_read(&b, g_big, 100, &got);
    check("private read: 100 read", 100, (long)got);
    g_wk_n = 0;
    check("private read: no reset at 110001", 0, rst_after_tick(&p1, 110001));
    check("private read: none at 129999", 0, rst_after_tick(&p1, 129999));
    check("private read: reset at 130000", 1, rst_after_tick(&p1, 130000));
    close_plain(&p1);
    xs_close(&b);
    close_plain(&pp);
    budget_off();
}

static void t_dead_read_progress_now(void) {
    xc_budget_set(65536, 131072, 122880);
    struct pl p2, p1;
    struct xs b, a;
    ceiling_at(&p2, 1, &b, 2, 0);
    pw(p2.pfd, FR_HEADERS, FLAG_END_HEADERS, 1, ST200, 1);
    pw(p2.pfd, FR_DATA, 0, 1, NULL, 1000);
    wait_pending(p2.x->link.fd);
    xconn_io(p2.x, EPOLLIN, 0);
    check("dead read: L2 holds 1000", 1000, (long)p2.x->held_n);
    xconn_fail(p2.x, TR_EIO);
    paused_at(&p1, 0, &a, 100000);
    check("dead read: L1 paused at 100000", 0, xconn_wants_in(p1.x));
    xconn_tick(p1.x, 105000);
    size_t got = 0;
    xs_read(&b, g_big, 100, &got);
    check("dead read: 100 read at 105000", 100, (long)got);
    check("dead read: no reset at 125000", 0, rst_after_tick(&p1, 125000));
    xs_read(&a, g_big, 1, &got);
    check("dead read: A read 1 at 125000", 1, (long)got);
    int64_t h = xc_held();
    xconn_tick(p1.x, 134999);
    check("dead read: B kept at 134999", (long)h, (long)xc_held());
    g_wk_n = 0;
    xconn_tick(p1.x, 135000);
    check("dead read: B reset at 135000", H2_ERESET, wake_rc(2, XW_READ));
    check("dead read: B's 900 dropped", (long)(h - 900), (long)xc_held());
    check("dead read: A still paused", 0, xconn_wants_in(p1.x));
    check("dead read: A reset at 155000", 1, rst_after_tick(&p1, 155000));
    xs_close(&a);
    xs_close(&b);
    close_plain(&p1);
    close_plain(&p2);
    budget_off();
}

static int rst_sid(struct pl *p, uint64_t now) {
    xconn_tick(p->x, now);
    xconn_flush(p->x);
    int k = peer_frames(p->pfd, 20), n = 0;
    uint32_t sid = 0;
    for (int i = 0; i < k; i++)
        if (g_fv[i].type == FR_RST_STREAM) {
            n++;
            sid = g_fv[i].sid;
        }
    return n == 1 ? (int)sid : -n;
}

static void t_stall_steps(void) {
    xc_budget_set(65536, 131072, 40000);
    struct pl p;
    struct xs s[6];
    open_plain(&p, 1, 0, 0, 0);
    g_bx[0] = p.x;
    for (int i = 0; i < 6; i++) xs_open(p.x, &RQ_GET, (uint16_t)(i + 1), &s[i]);
    xconn_flush(p.x);
    peer_drain(p.pfd, g_pb, sizeof g_pb, 10);
    unsigned char *q = g_pour[0];
    size_t m = 0;
    for (int i = 0; i < 6; i++) m += frame(q + m, 1, FR_HEADERS, FLAG_END_HEADERS, (uint32_t)(2 * i + 1), ST200);
    for (int i = 0; i < 6; i++) m += pour_frames(q + m, (uint32_t)(2 * i + 1), 1, 5616);
    struct bg g;
    bg_start(&g, p.pfd, q, m);
    io_until_paused(p.x, &p, 0);
    pthread_join(g.th, NULL);
    xconn_flush(p.x);
    peer_drain(p.pfd, g_pb, sizeof g_pb, 10);
    check("steps: paused", 0, xconn_wants_in(p.x));
    check("steps: held in [131072, 132000]", 1, xc_held() >= 131072 && xc_held() <= 132000);
    check("steps: none at 29999", 0, rst_sid(&p, 29999));
    check("steps: sid 1 at 30000", 1, rst_sid(&p, 30000));
    check("steps: none at 30999", 0, rst_sid(&p, 30999));
    check("steps: sid 3 at 31000", 3, rst_sid(&p, 31000));
    check("steps: sid 5 at 32000", 5, rst_sid(&p, 32000));
    check("steps: sid 7 at 33000", 7, rst_sid(&p, 33000));
    check("steps: still paused over 40000", 0, xconn_wants_in(p.x));
    check("steps: sid 9 at 34000", 9, rst_sid(&p, 34000));
    check("steps: under resume, resumed", 1, xc_held() < 40000 && xconn_wants_in(p.x));
    check("steps: none at 35000", 0, rst_sid(&p, 35000));
    check("steps: none at 64000", 0, rst_sid(&p, 64000));
    check("steps: F keeps its bytes", 1, p.x->held_n > 21000);
    held_ok("steps: sum");
    m = pour_frames(q, 11, 7, 0);
    bg_start(&g, p.pfd, q, m);
    io_until_paused(p.x, &p, 40000);
    pthread_join(g.th, NULL);
    check("steps: a new episode paused at 40000", 0, xconn_wants_in(p.x));
    check("steps: the new episode waits, none at 41000", 0, rst_sid(&p, 41000));
    check("steps: none at 69999", 0, rst_sid(&p, 69999));
    check("steps: sid 11 at 70000", 11, rst_sid(&p, 70000));
    for (int i = 0; i < 6; i++) xs_close(&s[i]);
    close_plain(&p);
    budget_off();
}

static void steps_setup(struct pl *p, struct xs *s) {
    xc_budget_set(65536, 131072, 40000);
    open_plain(p, 1, 0, 0, 0);
    g_bx[0] = p->x;
    for (int i = 0; i < 6; i++) xs_open(p->x, &RQ_GET, (uint16_t)(i + 1), &s[i]);
    xconn_flush(p->x);
    peer_drain(p->pfd, g_pb, sizeof g_pb, 10);
    unsigned char *q = g_pour[0];
    size_t m = 0;
    for (int i = 0; i < 6; i++) m += frame(q + m, 1, FR_HEADERS, FLAG_END_HEADERS, (uint32_t)(2 * i + 1), ST200);
    for (int i = 0; i < 6; i++) m += pour_frames(q + m, (uint32_t)(2 * i + 1), 1, 5616);
    struct bg g;
    bg_start(&g, p->pfd, q, m);
    io_until_paused(p->x, p, 0);
    pthread_join(g.th, NULL);
    xconn_flush(p->x);
    peer_drain(p->pfd, g_pb, sizeof g_pb, 10);
}

static void t_episode_read_between_ticks(void) {
    struct pl p;
    struct xs s[6];
    steps_setup(&p, s);
    xc_budget_set(65536, 131072, 10000);
    check("episode read: paused", 0, xconn_wants_in(p.x));
    check("episode read: sid 1 at 30000", 1, rst_sid(&p, 30000));
    size_t got = 0;
    p.x->now_ms = 30200;
    xs_read(&s[5], g_big, 100, &got);
    check("episode read: sid 11 read 100 at 30200", 100, (long)got);
    p.x->now_ms = 30500;
    xs_read(&s[2], g_big, 100, &got);
    check("episode read: sid 5 read 100 at 30500", 100, (long)got);
    xconn_flush(p.x);
    peer_drain(p.pfd, g_pb, sizeof g_pb, 10);
    check("episode read: sid 3 at 31000", 3, rst_sid(&p, 31000));
    check("episode read: sid 7 at 32000", 7, rst_sid(&p, 32000));
    check("episode read: sid 9 at 33000", 9, rst_sid(&p, 33000));
    check("episode read: readers over resume, paused", 0, xconn_wants_in(p.x));
    check("episode read: readers spared at 34000", 0, rst_sid(&p, 34000));
    check("episode read: spared at 60000, read 29800 ms ago", 0, rst_sid(&p, 60000));
    check("episode read: sid 11 at 60200", 11, rst_sid(&p, 60200));
    check("episode read: sid 5 waits a second, none at 60500", 0, rst_sid(&p, 60500));
    check("episode read: none at 61199", 0, rst_sid(&p, 61199));
    check("episode read: sid 5 at 61200", 5, rst_sid(&p, 61200));
    for (int i = 0; i < 6; i++) xs_close(&s[i]);
    close_plain(&p);
    budget_off();
}

static void t_storm_bound(void) {
    struct pl p;
    struct xs s[6];
    steps_setup(&p, s);
    check("storm: sid 1 at 30000", 1, rst_sid(&p, 30000));
    check("storm: same now again none", 0, rst_sid(&p, 30000));
    check("storm: none at 30999", 0, rst_sid(&p, 30999));
    check("storm: sid 3 at 31000", 3, rst_sid(&p, 31000));
    check("storm: none at 31999", 0, rst_sid(&p, 31999));
    for (int i = 0; i < 6; i++) xs_close(&s[i]);
    close_plain(&p);
    budget_off();
}

static void t_stall_with_reader_elsewhere(void) {
    xc_budget_set(65536, 131072, 122880);
    struct pl p2, p1;
    struct xs b, a;
    ceiling_at(&p2, 1, &b, 2, 0);
    pw(p2.pfd, FR_HEADERS, FLAG_END_HEADERS, 1, ST200, 1);
    pw(p2.pfd, FR_DATA, 0, 1, NULL, 1000);
    wait_pending(p2.x->link.fd);
    xconn_io(p2.x, EPOLLIN, 0);
    check("reader elsewhere: L2 holds 1000", 1000, (long)p2.x->held_n);
    paused_at(&p1, 0, &a, 0);
    check("reader elsewhere: L1 paused", 0, xconn_wants_in(p1.x));
    size_t got = 0;
    for (uint64_t t = 10000; t <= 20000; t += 10000) {
        xconn_tick(p2.x, t - 5000);
        xs_read(&b, g_big, 100, &got);
        check("reader elsewhere: L2 read 100", 100, (long)got);
        check("reader elsewhere: no reset before 30000", 0, rst_after_tick(&p1, t));
    }
    xconn_tick(p2.x, 25000);
    xs_read(&b, g_big, 100, &got);
    check("reader elsewhere: none at 29999", 0, rst_after_tick(&p1, 29999));
    check("reader elsewhere: A reset at 30000", 1, rst_after_tick(&p1, 30000));
    check("reader elsewhere: L1 resumed", 1, xconn_wants_in(p1.x));
    check("reader elsewhere: B keeps its 700", 700, (long)xc_held());
    xconn_tick(p2.x, 35000);
    xs_read(&b, g_big, 100, &got);
    check("reader elsewhere: B still reads", 100, (long)got);
    held_ok("reader elsewhere: sum");
    xs_close(&a);
    xs_close(&b);
    close_plain(&p1);
    close_plain(&p2);
    budget_off();
}

static void t_stall_holder_fills_late(void) {
    xc_budget_set(65536, 131072, 122880);
    struct pl p2, p1;
    struct xs c, a;
    ceiling_at(&p2, 1, &c, 2, 0);
    paused_at(&p1, 0, &a, 0);
    xc_budget_set(65536, 131072, 40000);
    p1.x->now_ms = 1000;
    size_t got = 0;
    xs_read(&a, g_big, 50000, &got);
    check("fills late: A read 50000 at 1000", 50000, (long)got);
    check("fills late: L1 still paused", 0, xconn_wants_in(p1.x));
    check("fills late: none at 2000", 0, rst_after_tick(&p1, 2000));
    pw(p2.pfd, FR_HEADERS, FLAG_END_HEADERS, 1, ST200, 1);
    pw(p2.pfd, FR_DATA, 0, 1, NULL, 1000);
    wait_pending(p2.x->link.fd);
    xconn_io(p2.x, EPOLLIN, 5000);
    check("fills late: C holds 1000", 1000, (long)p2.x->held_n);
    for (uint64_t t = 10000; t < 30000; t += 10000) check("fills late: none", 0, rst_after_tick(&p1, t));
    check("fills late: none at 29999", 0, rst_after_tick(&p1, 29999));
    g_wk_n = 0;
    check("fills late: A spared at 30000", 0, rst_after_tick(&p1, 30000));
    check("fills late: C reset at 30000", H2_ERESET, wake_rc(2, XW_READ));
    check("fills late: C's 1000 dropped", 0, (long)p2.x->held_n);
    check("fills late: A reset at 31000", 1, rst_after_tick(&p1, 31000));
    held_ok("fills late: sum");
    xs_close(&a);
    xs_close(&c);
    close_plain(&p1);
    close_plain(&p2);
    budget_off();
}

static unsigned char g_fmx_peer[1 << 17];

static size_t fm_peer_post(int pfd, struct tp *tls, uint32_t sid, size_t want, int *same) {
    size_t have = 0, n = 0, sum = 0;
    *same = 1;
    for (int i = 0; i < 200 && sum < want; i++) {
        if (tls) {
            unsigned char inner = 0;
            size_t rn = 0;
            if (rec_open(tls->cd, tls->s.fd, g_fmx_peer + have, sizeof g_fmx_peer - have, &rn, &inner)) break;
            have += rn;
        } else {
            size_t k = peer_drain(pfd, g_fmx_peer + have, sizeof g_fmx_peer - have, 20);
            have += k;
        }
        struct fv f[256];
        int k = parse(g_fmx_peer, have, f, 256);
        sum = 0;
        n = 0;
        for (int j = 0; j < k; j++) {
            if (f[j].type != FR_DATA || f[j].sid != sid) continue;
            if (n + f[j].len > want || memcmp(f[j].p, g_big + n, f[j].len)) *same = 0;
            n += f[j].len;
            sum += f[j].len;
        }
    }
    if (sum != want) *same = 0;
    return sum;
}

static size_t fm_get_body(struct xconn *x, const struct xs *g, unsigned char *out, size_t cap) {
    size_t have = 0;
    for (int i = 0; i < 100 && have < 3; i++) {
        if (x->shared) io_in(x, 0);
        else usleep(2000);
        size_t got = 0;
        if (xs_read(g, out + have, cap - have, &got)) break;
        have += got;
    }
    return have;
}

static void x55_plain(int shared, const char *ts) {
    const char *nm = ts ? shared ? "ts xconn plain shared" : "ts xconn plain private"
                        : shared ? "x55 xconn plain shared" : "x55 xconn plain private";
    char what[96];
    int fd0 = fd_count();
    int l = listen_lo(0);
    uint16_t sp = g_port;
    int rl = listen_lo(0);
    struct fmrelay r;
    g_fmr_ts = ts ? tsp_cfg(ts) : NULL;
    if (ts) {
        snprintf(what, sizeof what, "%s: the relay's settings", nm);
        check(what, 1, g_fmr_ts != NULL);
    }
    fmrelay_listen(&r, rl, sp);
    g_fmr_ts = NULL;
    struct tr_node n = plain_node(g_port);
    n.fm = ts;
    fm_use(ts ? NULL : &FMT_X55, 0);
    struct xconn *x = xconn_new(&n, 0, shared);
    int rc = xconn_dial(x, 3);
    fm_use(NULL, 0);
    snprintf(what, sizeof what, "%s: dial", nm);
    check(what, 0, rc);
    int pfd = rc ? -1 : accept(l, NULL, NULL);
    close(l);
    if (pfd < 0) {
        xconn_free(x);
        fmrelay_join(&r);
        return;
    }
    if (shared) xconn_adopt(x, 0);
    unsigned char b[256];
    size_t got = peer_drain(pfd, b, sizeof b, 100);
    snprintf(what, sizeof what, "%s: Chromium's preface through the chain", nm);
    check(what, 1, got == 70 && !memcmp(b, PREFACE70, 70));
    struct xs g, u;
    snprintf(what, sizeof what, "%s: GET opened", nm);
    check(what, 0, xs_open(x, &RQ_GET, 1, &g));
    xconn_flush(x);
    int k = peer_frames(pfd, 100);
    snprintf(what, sizeof what, "%s: GET HEADERS at the peer", nm);
    check(what, 1, count_type(k, FR_HEADERS, g.sid));
    pw(pfd, FR_HEADERS, FLAG_END_HEADERS, g.sid, ST200, 1);
    pw(pfd, FR_DATA, FLAG_END_STREAM, g.sid, "abc", 3);
    unsigned char body[8];
    got = fm_get_body(x, &g, body, sizeof body);
    snprintf(what, sizeof what, "%s: GET body read", nm);
    check(what, 1, got == 3 && !memcmp(body, "abc", 3));
    snprintf(what, sizeof what, "%s: POST opened", nm);
    check(what, 0, xs_open(x, &RQ_POST, 2, &u));
    snprintf(what, sizeof what, "%s: 40000 B sent", nm);
    check(what, 0, xs_send(&u, g_big, 40000, 1));
    for (int i = 0; i < 50 && xconn_wants_out(x); i++) {
        xconn_flush(x);
        usleep(2000);
    }
    int same = 0;
    size_t sum = fm_peer_post(pfd, NULL, u.sid, 40000, &same);
    snprintf(what, sizeof what, "%s: the peer got 40000 B of POST body", nm);
    check(what, 40000, (long)sum);
    snprintf(what, sizeof what, "%s: the body is the bytes sent", nm);
    check(what, 1, same);
    xconn_free(x);
    close(pfd);
    fmrelay_join(&r);
    snprintf(what, sizeof what, "%s: the relay carried it", nm);
    check(what, 1, r.n[0] >= (ts ? 5 : 4) * (70 + 40000) / 4 && r.n[1] > 0);
    snprintf(what, sizeof what, "%s: descriptors back", nm);
    check(what, fd0, fd_count());
}

static void t_fm_x55_xconn_plain(void) {
    x55_plain(0, NULL);
    x55_plain(1, NULL);
}

static void t_fm_ts_xconn_plain(void) {
    x55_plain(0, TS_NODE);
    x55_plain(1, TS_NODE);
}

static void x55_tls(int shared, const char *ts) {
    const char *nm = ts ? shared ? "ts xconn tls shared" : "ts xconn tls private" : "x55 xconn tls";
    char what[96];
    int fd0 = fd_count();
    struct tp p;
    snprintf(what, sizeof what, "%s: peer starts", nm);
    check(what, 0, tp_start(&p, "h2"));
    uint16_t sp = g_port;
    int rl = listen_lo(0);
    struct fmrelay r;
    g_fmr_ts = ts ? tsp_cfg(ts) : NULL;
    if (ts) {
        snprintf(what, sizeof what, "%s: the relay's settings", nm);
        check(what, 1, g_fmr_ts != NULL);
    }
    fmrelay_listen(&r, rl, sp);
    g_fmr_ts = NULL;
    struct tr_node n = tls_node(g_port);
    n.fm = ts;
    fm_use(ts ? NULL : &FMT_X55, 0);
    struct xconn *x = xconn_new(&n, 0, shared);
    int rc = xconn_dial(x, 3);
    fm_use(NULL, 0);
    snprintf(what, sizeof what, "%s: dial", nm);
    check(what, 0, rc);
    int keys = tp_finish(&p);
    snprintf(what, sizeof what, "%s: peer keys", nm);
    check(what, 0, keys);
    if (rc || keys) {
        xconn_free(x);
        tp_free(&p);
        fmrelay_join(&r);
        return;
    }
    if (shared) xconn_adopt(x, 0);
    size_t rn = 0;
    unsigned char inner = 0;
    snprintf(what, sizeof what, "%s: preface record opens", nm);
    check(what, 0, rec_open(p.cd, p.s.fd, g_rec, sizeof g_rec, &rn, &inner));
    snprintf(what, sizeof what, "%s: Chromium's preface", nm);
    check(what, 1, rn == 70 && !memcmp(g_rec, PREFACE70, 70));
    struct xs g, u;
    snprintf(what, sizeof what, "%s: GET opened", nm);
    check(what, 0, xs_open(x, &RQ_GET, 1, &g));
    xconn_flush(x);
    struct fv f[8];
    int k = next_rec(&p, f, 8, &rn);
    snprintf(what, sizeof what, "%s: GET HEADERS at the peer", nm);
    check(what, 1, k == 1 && f[0].type == FR_HEADERS);
    unsigned char msg[64];
    size_t m = frame(msg, 1, FR_HEADERS, FLAG_END_HEADERS, g.sid, ST200);
    m += frame(msg + m, 3, FR_DATA, FLAG_END_STREAM, g.sid, "abc");
    snprintf(what, sizeof what, "%s: peer answers", nm);
    check(what, 0, tp_seal(p.sd, p.s.fd, msg, m));
    unsigned char body[8];
    size_t got = fm_get_body(x, &g, body, sizeof body);
    snprintf(what, sizeof what, "%s: GET body read", nm);
    check(what, 1, got == 3 && !memcmp(body, "abc", 3));
    snprintf(what, sizeof what, "%s: POST opened", nm);
    check(what, 0, xs_open(x, &RQ_POST, 2, &u));
    snprintf(what, sizeof what, "%s: 40000 B sent", nm);
    check(what, 0, xs_send(&u, g_big, 40000, 1));
    for (int i = 0; i < 50 && xconn_wants_out(x); i++) {
        xconn_flush(x);
        usleep(2000);
    }
    int same = 0;
    snprintf(what, sizeof what, "%s: the peer got 40000 B of POST body", nm);
    check(what, 40000, (long)fm_peer_post(-1, &p, u.sid, 40000, &same));
    snprintf(what, sizeof what, "%s: the body is the bytes sent", nm);
    check(what, 1, same);
    xconn_free(x);
    tp_free(&p);
    fmrelay_join(&r);
    snprintf(what, sizeof what, "%s: the relay carried it", nm);
    check(what, 1, r.n[0] >= (ts ? 5 : 4) * 40000 / 4 && r.n[1] > 0);
    snprintf(what, sizeof what, "%s: descriptors back", nm);
    check(what, fd0, fd_count());
}

static void t_fm_x55_xconn_tls(void) {
    x55_tls(1, NULL);
}

static void t_fm_ts_xconn_tls(void) {
    x55_tls(0, TS_NODE);
    x55_tls(1, TS_NODE);
}

static void t_ccs_fin_one_write(void) {
    struct tp p;
    check("ccs+fin: peer starts", 0, tp_start(&p, "h2"));
    struct tr_node n = tls_node(g_port);
    struct tr_link l;
    memset(&l, 0, sizeof l);
    g_fmt_rec_k = 0;
    fm_use(&FMT_REC, 0);
    int rc = tr_link_open(&l, &n, "h2", 3);
    fm_use(NULL, 0);
    check("ccs+fin: handshake", 0, rc);
    int keys = tp_finish(&p);
    check("ccs+fin: peer keys", 0, keys);
    if (rc || keys) {
        tr_link_close(&l);
        tp_free(&p);
        return;
    }
    check("ccs+fin: two writes for the handshake", 2, (long)g_fmt_rec_k);
    size_t hello = 5 + ((size_t)g_fmt_rec_head[0][3] << 8 | g_fmt_rec_head[0][4]);
    check("ccs+fin: write 1 is the whole ClientHello record", 1,
          g_fmt_rec_head[0][0] == 0x16 && g_fmt_rec_n[0] == hello);
    check("ccs+fin: write 2 is 6 + 5 + 4 + 32 + 1 + 16 = 64 B", 64, (long)g_fmt_rec_n[1]);
    check("ccs+fin: write 2 is CCS then a sealed record", 1,
          !memcmp(g_fmt_rec_head[1], "\x14\x03\x03\x00\x01\x01\x17\x03", 8));
    unsigned char buf[3000];
    memset(buf, 0x2a, sizeof buf);
    check("ccs+fin: 3000 B written", 0, tls13_write(&l.tls, buf, sizeof buf));
    check("ccs+fin: 100 B written", 0, tls13_write(&l.tls, buf, 100));
    check("ccs+fin: one write per record, two records", 4, (long)g_fmt_rec_k);
    check("ccs+fin: 3000 + 22 then 100 + 22", 1, g_fmt_rec_n[2] == 3022 && g_fmt_rec_n[3] == 122);
    check("ccs+fin: application records counted alone", 2, (long)l.tls.wr_seq);
    size_t lens[2];
    check("ccs+fin: the peer opens both", 2, peer_lens(&p, lens, 2, 2));
    check("ccs+fin: plaintext 3000 and 100", 1, lens[0] == 3000 && lens[1] == 100);
    tr_link_close(&l);
    tp_free(&p);
}

static size_t g_fcc_n[1024];
static size_t g_fcc_k;
static unsigned char g_fcc_h[5];

static int fcc_wr(struct fm_layer *me, const unsigned char *d, size_t n, fm_emit_fn emit, void *arg) {
    (void)me;
    if (!g_fcc_k && n == 5) memcpy(g_fcc_h, d, 5);
    if (g_fcc_k < 1024) g_fcc_n[g_fcc_k] = n;
    g_fcc_k++;
    return emit(arg, d, n, 0);
}

static const struct fm_ops FMT_FCC = { .splice = 1, .wr = fcc_wr };
static const char g_fcc_json[] = "{\"tcp\":[{\"type\":\"fragment\",\"settings\":{\"packets\":\"1-3\",\"length\":5}}]}";

static struct fm_link *fcc_new(const struct tr_node *n) {
    (void)n;
    const struct fm_cfg *c = fm_cfg_get(g_fcc_json);
    if (!c) return NULL;
    const struct fm_ops *o[2] = { &fm_frag_ops, &FMT_FCC };
    const struct fm_mask *m[2] = { &c->m[0], &g_fmt_mask };
    return fm_link_new_ops(o, m, 2);
}

static size_t fcc_cut(size_t *at, size_t total) {
    size_t sum = 0, k = 0;
    while (*at < g_fcc_k && *at < 1024 && sum < total) {
        size_t n = g_fcc_n[(*at)++];
        if (sum + n < total && n != 5) return 0;
        if (n > 5) return 0;
        sum += n;
        k++;
    }
    return sum == total ? k : 0;
}

static void t_frag_ccs_count(void) {
    /* catches: the write count drifting by one through a separate CCS write */
    struct tp p;
    check("frag ccs: peer starts", 0, tp_start(&p, "h2"));
    struct tr_node n = tls_node(g_port);
    struct tr_link l;
    memset(&l, 0, sizeof l);
    g_fcc_k = 0;
    g_fm_new = fcc_new;
    int rc = tr_link_open(&l, &n, "h2", 3);
    g_fm_new = NULL;
    check("frag ccs: handshake", 0, rc);
    int keys = tp_finish(&p);
    check("frag ccs: peer keys", 0, keys);
    if (rc || keys) {
        tr_link_close(&l);
        tp_free(&p);
        return;
    }
    unsigned char buf[3000];
    memset(buf, 0x2a, sizeof buf);
    check("frag ccs: 3000 B written", 0, tls13_write(&l.tls, buf, sizeof buf));
    check("frag ccs: 100 B written", 0, tls13_write(&l.tls, buf, 100));
    size_t at = 0, hello = 5 + ((size_t)g_fcc_h[3] << 8 | g_fcc_h[4]);
    check("frag ccs: the first piece is a hello header", 1, g_fcc_h[0] == 0x16 && hello > 5);
    size_t hk = fcc_cut(&at, hello);
    check("frag ccs: the hello in 5 B pieces", (long)((hello + 4) / 5), (long)hk);
    size_t ck = at;
    check("frag ccs: CCS + Finished as 12 x 5 + 4", 13, (long)fcc_cut(&at, 64));
    check("frag ccs: its last piece 4 B", 4, (long)g_fcc_n[ck + 12]);
    check("frag ccs: the first record in 5 B pieces, 604 x 5 + 2", 605, (long)fcc_cut(&at, 3022));
    check("frag ccs: the fourth write whole", 1, at + 1 == g_fcc_k && g_fcc_n[at] == 122);
    size_t lens[2];
    check("frag ccs: the peer opens both", 2, peer_lens(&p, lens, 2, 2));
    check("frag ccs: plaintext 3000 and 100", 1, lens[0] == 3000 && lens[1] == 100);
    tr_link_close(&l);
    tp_free(&p);
}

static unsigned char g_gp[1 << 16];
static size_t g_gp_n;

static uint64_t gap_ms(void) { return mono_us() / 1000; }

static void gap_drain(int pfd) {
    for (;;) {
        ssize_t r = recv(pfd, g_gp + g_gp_n, sizeof g_gp - g_gp_n, MSG_DONTWAIT);
        if (r <= 0) return;
        g_gp_n += (size_t)r;
    }
}

static long gap_body(uint32_t sid, int *data_last) {
    struct fv f[256];
    int k = parse(g_gp, g_gp_n, f, 256);
    long sum = 0;
    *data_last = -1;
    for (int j = 0; j < k; j++) {
        if (f[j].type != FR_DATA || f[j].sid != sid) continue;
        if (memcmp(f[j].p, g_big + sum, f[j].len)) return -1;
        sum += f[j].len;
        *data_last = j;
    }
    return sum;
}

static int gap_ack(void) {
    struct fv f[256];
    int k = parse(g_gp, g_gp_n, f, 256);
    for (int j = 0; j < k; j++)
        if (f[j].type == FR_PING && (f[j].flags & FLAG_ACK)) return j;
    return -1;
}

static struct xconn *gap_dial(const struct fm_ops *o, int *pfd) {
    int l = listen_lo(0);
    struct tr_node n = plain_node(g_port);
    fm_use(o, 0);
    struct xconn *x = xconn_new(&n, 0, 0);
    int rc = x ? xconn_dial(x, 3) : -1;
    fm_use(NULL, 0);
    *pfd = rc ? -1 : accept(l, NULL, NULL);
    close(l);
    if (*pfd < 0) {
        xconn_free(x);
        return NULL;
    }
    g_gp_n = 0;
    peer_drain(*pfd, g_gp, sizeof g_gp, 50);
    g_gp_n = 0;
    return x;
}

static void gap_wait_in(int fd) {
    struct pollfd p = { .fd = fd, .events = POLLIN };
    poll(&p, 1, 200);
}

static void t_xconn_gap(void) {
    int pfd;
    struct xconn *x = gap_dial(&FMT_GAP, &pfd);
    if (!x) {
        check("gap: dial", 0, 1);
        return;
    }
    struct xs u;
    uint64_t t0 = gap_ms(), tb = t0;
    check("gap: POST opened", 0, xs_open(x, &RQ_POST, 2, &u));
    uint64_t ta = gap_ms();
    check("gap: 250 B sent", 0, xs_send(&u, g_big, 250, 1));
    int due = xconn_due(x, tb);
    check("gap: due 30 ms after the first flush", 1, due >= 30 && (uint64_t)due <= 30 + (ta - tb));
    check("gap: nothing to poll for while the gap runs", 0, xconn_wants_out(x));
    usleep(5000);
    gap_drain(pfd);
    int last = -1;
    check("gap: no body before the gap", 0, gap_body(u.sid, &last));
    pw(pfd, FR_PING, 0, 0, "12345678", 8);
    gap_wait_in(x->link.fd);
    check("gap: the PING is read during the gap", 0, xconn_io(x, EPOLLIN, gap_ms()));
    uint64_t body_at = 0, ack_at = 0;
    while (gap_ms() < t0 + 500 && !(body_at && ack_at)) {
        if (xconn_due(x, gap_ms()) == 0) xconn_flush(x);
        gap_drain(pfd);
        if (!body_at && gap_body(u.sid, &last) == 250) body_at = gap_ms();
        if (!ack_at && gap_ack() >= 0) ack_at = gap_ms();
        usleep(1000);
    }
    check("gap: the peer got the 250 B in order", 250, gap_body(u.sid, &last));
    check("gap: the last 50 not before 60 ms", 1, body_at >= t0 + 60);
    check("gap: the PING answered after the body", 1, ack_at && gap_ack() > last);
    xs_close(&u);
    xconn_free(x);
    close(pfd);
}

static void t_xconn_gap_read_flush(void) {
    int pfd;
    struct xconn *x = gap_dial(&FMT_GAPZ, &pfd);
    if (!x) {
        check("gap read: dial", 0, 1);
        return;
    }
    struct xs u;
    uint64_t t0 = gap_ms();
    check("gap read: POST opened", 0, xs_open(x, &RQ_POST, 2, &u));
    pw(pfd, FR_PING, 0, 0, "12345678", 8);
    gap_wait_in(x->link.fd);
    unsigned char b[16];
    size_t got = 0;
    check("gap read: read", 0, xs_read(&u, b, sizeof b, &got));
    usleep(5000);
    gap_drain(pfd);
    check("gap read: the PING ACK waits behind the gap", -1, gap_ack());
    check("gap read: a due time is reported", 1, xconn_due(x, gap_ms()) > 0);
    uint64_t ack_at = 0;
    while (gap_ms() < t0 + 300 && !ack_at) {
        if (xconn_due(x, gap_ms()) == 0) xconn_flush(x);
        gap_drain(pfd);
        if (gap_ack() >= 0) ack_at = gap_ms();
        usleep(1000);
    }
    check("gap read: the ACK leaves, not before its due time", 1, ack_at >= t0 + 30);
    xs_close(&u);
    xconn_free(x);
    close(pfd);
}

static void t_xconn_wait_gap(void) {
    int pfd;
    struct xconn *x = gap_dial(&FMT_GAP, &pfd);
    if (!x) {
        check("wait gap: dial", 0, 1);
        return;
    }
    struct xs u;
    uint64_t t0 = gap_ms();
    check("wait gap: POST opened", 0, xs_open(x, &RQ_POST, 2, &u));
    check("wait gap: 250 B sent", 0, xs_send(&u, g_big, 250, 1));
    int last = -1, bad = 0;
    uint64_t body_at = 0;
    while (!bad && !body_at && gap_ms() < t0 + 2000) {
        bad = xconn_wait_io(x, 200);
        gap_drain(pfd);
        if (gap_body(u.sid, &last) == 250) body_at = gap_ms();
    }
    check("wait gap: the link stays up", 0, bad);
    check("wait gap: the body not before its gaps", 1, body_at >= t0 + 60);
    check("wait gap: the body before one whole slice", 1, body_at && body_at < t0 + 200);
    xs_close(&u);
    xconn_free(x);
    close(pfd);
}

static void t_xconn_gap_empty(void) {
    int pfd;
    struct xconn *x = gap_dial(&FMT_GAPZ, &pfd);
    if (!x) {
        check("gap zero: dial", 0, 1);
        return;
    }
    struct xs u;
    uint64_t t0 = gap_ms();
    check("gap zero: POST opened", 0, xs_open(x, &RQ_POST, 2, &u));
    check("gap zero: 250 B sent", 0, xs_send(&u, g_big, 250, 1));
    int last = -1;
    uint64_t body_at = 0;
    while (gap_ms() < t0 + 300 && !body_at) {
        if (xconn_due(x, gap_ms()) == 0) xconn_flush(x);
        gap_drain(pfd);
        if (gap_body(u.sid, &last) == 250) body_at = gap_ms();
        usleep(1000);
    }
    check("gap zero: the body after the HEADERS' gap", 1, body_at >= t0 + 30);
    xs_close(&u);
    xconn_free(x);
    close(pfd);
    x = gap_dial(&FMT_EAT, &pfd);
    if (!x) {
        check("gap eat: dial", 0, 1);
        return;
    }
    check("gap eat: POST opened", 0, xs_open(x, &RQ_POST, 2, &u));
    check("gap eat: 250 B sent", 0, xs_send(&u, g_big, 250, 1));
    xconn_flush(x);
    check("gap eat: nothing left queued", 1, !xconn_wants_out(x) && !x->q_pay && !x->q_ctl && !x->out.head);
    xs_close(&u);
    xconn_free(x);
    close(pfd);
}

static void t_transport_due(void) {
    static struct transport t;
    memset(&t, 0, sizeof t);
    check("transport due: no transport, nothing waits", 0, transport_due(&t, gap_ms(), &(int){ 0 }));
    int sp[2];
    if (socketpair(AF_UNIX, SOCK_STREAM, 0, sp)) {
        check("transport due: socketpair", 0, 1);
        return;
    }
    t.fr = &tr_tcp;
    t.link.fd = sp[0];
    t.link.plain = 1;
    int next = 7;
    check("transport due: unmasked link, ok", 0, transport_due(&t, gap_ms(), &next));
    check("transport due: unmasked link, nothing waits", -1, next);
    check("transport due: unmasked link, no mask room", -1, transport_mask_room(&t));
    for (g_cfail = 64; g_cfail < 1024 && !g_cfail_tries; g_cfail += 8) {
        transport_set_loop(&t);
        if (!g_cfail_tries) fm_link_free(t.link.tls.fm);
        if (!g_cfail_tries) t.link.tls.fm = NULL;
    }
    check("transport due: no memory for a tail", 1, g_cfail_tries > 0 && !t.link.tls.fm);
    g_cfail = g_cfail_tries = 0;
    check("transport due: such a link writes as before", 0, transport_write(&t, g_big, 100));
    check("transport due: and to the peer", 100, (long)recv(sp[1], g_gp, 100, MSG_DONTWAIT));
    const struct fm_ops *o[1] = { &FMT_GAP };
    const struct fm_mask *m[1] = { &g_fmt_mask };
    t.link.tls.fm = fm_link_new_ops(o, m, 1);
    transport_set_loop(&t);
    uint64_t t0 = gap_ms(), tb = t0;
    check("transport due: 250 B written", 0, transport_write(&t, g_big, 250));
    uint64_t ta = gap_ms();
    g_gp_n = 0;
    gap_drain(sp[1]);
    check("transport due: the first piece leaves at once", 100, (long)g_gp_n);
    check("transport due: room is 65536 less 150 B and two pieces", 65536 - 150 - 16, transport_mask_room(&t));
    check("transport due: ok", 0, transport_due(&t, tb, &next));
    check("transport due: 30 ms to the next piece", 1, next >= 30 && (uint64_t)next <= 30 + (ta - tb));
    while (g_gp_n < 250 && gap_ms() < t0 + 300) {
        if (!transport_due(&t, gap_ms(), &next) && next > 0) usleep(1000);
        gap_drain(sp[1]);
    }
    check("transport due: all 250 B in order", 1, g_gp_n == 250 && !memcmp(g_gp, g_big, 250));
    check("transport due: not before 60 ms", 1, gap_ms() >= t0 + 60);
    check("transport due: room back to 65536", 65536, transport_mask_room(&t));
    tr_link_close(&t.link);
    close(sp[1]);
}

static void t_xconn_piece_cost(void) {
    int pfd;
    g_fmt_one_gap = 0;
    struct xconn *x = gap_dial(&FMT_ONE, &pfd);
    if (!x) {
        check("piece cost: dial", 0, 1);
        return;
    }
    g_fmt_one_gap = 1000;
    struct xs u;
    check("piece cost: POST opened", 0, xs_open(x, &RQ_POST, 2, &u));
    check("piece cost: 8 KiB sent", 0, xs_send(&u, g_big, 8192, 0));
    check("piece cost: each 1 B piece counted at 32 B or more", 1, x->q_pay >= 8192u * (1 + 32));
    check("piece cost: the room is down to its floor", 1, xs_room(&u) <= XC_MSS);
    int rc = 0;
    for (int i = 0; i < 4 && !rc; i++) rc = xs_send(&u, g_big, 8192, 0);
    check("piece cost: over the hard cap the link fails", TR_EIO, rc);
    check("piece cost: nothing counted after the failure", 0, (long)x->q_pay);
    xs_close(&u);
    xconn_free(x);
    close(pfd);
}

static void *g_gs_link;
static int *g_gs_done;

static int gs_submit(void *link, int *done) {
    g_gs_link = link;
    g_gs_done = done;
    return 0;
}

static int gs_watch(unsigned idx, int fd, unsigned ev) {
    (void)idx; (void)fd; (void)ev;
    return 0;
}

static const struct mux_host GS_HOST = { gs_submit, gs_watch, rec_wake, NULL, 1, 8000, 0, NULL, NULL, NULL, 0 };

static void t_xconn_gap_shared(void) {
    static struct transport t;
    static char key[4];
    memset(&t, 0, sizeof t);
    g_gs_link = NULL;
    tr_xmux_host(&GS_HOST, NULL);
    int l = listen_lo(0);
    struct tr_node n = plain_node(g_port);
    n.path = "/x";
    n.mode = "stream-one";
    n.xhx = "xmux.maxConnections=1\n";
    struct xc_ref ref = { key, 0, 0 };
    tr_xmux_pass(gap_ms(), MUXP_EARLY);
    check("gap shared: the flow waits for a link", XA_WAIT, tr_xmux_attach(&t, &n, key, NULL, 1, &ref));
    int rc = -1;
    if (g_gs_link) {
        fm_use(&FMT_GAP, 0);
        rc = tr_xmux_dial(g_gs_link, 3);
        fm_use(NULL, 0);
        __atomic_store_n(g_gs_done, 1, __ATOMIC_RELEASE);
    }
    check("gap shared: dial", 0, rc);
    int pfd = rc ? -1 : accept(l, NULL, NULL);
    close(l);
    if (pfd >= 0) {
        peer_drain(pfd, g_gp, sizeof g_gp, 50);
        g_gp_n = 0;
        tr_xmux_pass(gap_ms(), MUXP_EARLY);
        check("gap shared: the flow is on the link", 1, t.xh.f.one.x != NULL);
        check("gap shared: 250 B written", 0, t.xh.f.one.x ? transport_write(&t, g_big, 250) : -1);
        uint64_t t0 = gap_ms(), tb = t0;
        int due = tr_xmux_pass(t0, MUXP_LATE);
        uint64_t ta = gap_ms();
        int ld = xconn_due(t.xh.f.one.x, tb);
        check("gap shared: the link's gap is 30 ms from the pass", 1, ld >= 30 && (uint64_t)ld <= 30 + (ta - tb));
        check("gap shared: the pass asks to be woken within it", 1, due > 0 && due <= ld);
        int last = -1;
        uint64_t body_at = 0;
        while (gap_ms() < t0 + 500 && !body_at) {
            int d = tr_xmux_pass(gap_ms(), MUXP_LATE);
            gap_drain(pfd);
            if (gap_body(t.xh.f.one.sid, &last) == 250) body_at = gap_ms();
            usleep(d > 0 ? 1000 : 2000);
        }
        check("gap shared: the peer got the 250 B in order", 250, gap_body(t.xh.f.one.sid, &last));
        check("gap shared: after the gaps", 1, body_at >= t0 + 60);
    }
    if (t.fr) transport_close(&t);
    tr_xmux_pass(gap_ms(), MUXP_EXIT);
    if (pfd >= 0) close(pfd);
    tr_xmux_host(NULL, NULL);
    xc_set_host(&HOST);
}

static void t_handshake_no_memory(void) {
    int sv[2];
    if (socketpair(AF_UNIX, SOCK_STREAM, 0, sv)) {
        check("no memory: socketpair", 0, 1);
        return;
    }
    static const unsigned char alert[7] = { 0x15, 0x03, 0x03, 0x00, 0x02, 0x02, 0x50 };
    check("no memory: alert queued", 0, wr_all(sv[1], alert, sizeof alert));
    shutdown(sv[1], SHUT_WR);
    unsigned char hello[64] = { 0x16, 0x03, 0x01, 0x00, 59, 0x01 };
    unsigned char priv[32] = { 1 };
    struct tls13 *t = calloc(1, sizeof *t);
    if (!t) {
        check("no memory: tls13", 0, 1);
        close(sv[0]);
        close(sv[1]);
        return;
    }
    g_hs_tries = 0;
    g_hs_fail = 1;
    int rc = tls13_handshake(t, sv[0], hello, sizeof hello, priv);
    g_hs_fail = 0;
    int unread = -1;
    ioctl(sv[0], FIONREAD, &unread);
    unsigned char b, left[sizeof alert];
    while (recv(sv[0], left, sizeof left, MSG_DONTWAIT) > 0) {}
    close(sv[0]);
    struct timeval tv = { .tv_sec = 2 };
    setsockopt(sv[1], SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);
    ssize_t r = recv(sv[1], &b, 1, 0);
    check("no memory: TLS13_EIO", TLS13_EIO, rc);
    check("no memory: one block of 81920 asked for", 1, g_hs_tries);
    check("no memory: the server's record left unread", (long)sizeof alert, unread);
    check("no memory: EOF before any byte", 0, (long)r);
    close(sv[1]);
    free(t);
}

struct nsx { struct xconn *x; int rc, state, xrc, tries, again; };

static void nsx_fail(void) {
    g_cfail_tries = 0;
    g_cfail = sizeof(struct xconn_scratch);
}

static void *nsx_new(void *a) {
    struct nsx *s = a;
    nsx_fail();
    struct tr_node n = plain_node(g_port);
    s->x = xconn_new(&n, 0, 0);
    g_cfail = 0;
    s->tries = g_cfail_tries;
    struct xconn *y = xconn_new(&n, 0, 0);
    s->again = y != NULL;
    xconn_free(y);
    return NULL;
}

static void *nsx_dial(void *a) {
    struct nsx *s = a;
    nsx_fail();
    s->rc = xconn_dial(s->x, 3);
    g_cfail = 0;
    s->tries = g_cfail_tries;
    s->state = s->x->state;
    s->xrc = s->x->rc;
    return NULL;
}

static void *nsx_adopt(void *a) {
    struct nsx *s = a;
    nsx_fail();
    s->rc = xconn_adopt(s->x, 0);
    g_cfail = 0;
    s->tries = g_cfail_tries;
    s->state = s->x->state;
    s->xrc = s->x->rc;
    xconn_free(s->x);
    s->x = NULL;
    return NULL;
}

static int nsx_run(void *(*f)(void *), struct nsx *s) {
    pthread_t th;
    if (pthread_create(&th, NULL, f, s)) return 0;
    pthread_join(th, NULL);
    return 1;
}

static void t_xconn_adopt_no_scratch(void) {
    struct nsx s;
    memset(&s, 0, sizeof s);
    int l = listen_lo(0);
    check("no scratch: listener", 1, l >= 0);
    if (l < 0) return;
    check("no scratch: new ran", 1, nsx_run(nsx_new, &s));
    check("no scratch: new asks for one scratch block", 1, s.tries);
    check("no scratch: new gives NULL", 1, s.x == NULL);
    check("no scratch: the next new succeeds", 1, s.again);

    struct tr_node n = plain_node(g_port);
    memset(&s, 0, sizeof s);
    s.x = xconn_new(&n, 0, 0);
    check("no scratch: dial ran", 1, s.x && nsx_run(nsx_dial, &s));
    struct pollfd pl = { .fd = l, .events = POLLIN };
    int pending = poll(&pl, 1, 300);
    check("no scratch: dial asks for one scratch block", 1, s.tries);
    check("no scratch: dial fails with H2_EIO", H2_EIO, s.rc);
    check("no scratch: dial leaves the link dead", XC_DEAD, s.state);
    check("no scratch: dial keeps the error", H2_EIO, s.xrc);
    check("no scratch: dial connects nowhere", 0, pending);
    if (s.x) xconn_free(s.x);

    memset(&s, 0, sizeof s);
    s.x = xconn_new(&n, 0, 1);
    int rc = s.x ? xconn_dial(s.x, 3) : -1;
    int pfd = accept(l, NULL, NULL);
    unsigned char b[128];
    if (pfd >= 0) peer_drain(pfd, b, sizeof b, 30);
    check("no scratch: shared link dialled", 0, rc);
    check("no scratch: adopt ran", 1, s.x && nsx_run(nsx_adopt, &s));
    check("no scratch: adopt asks for one scratch block", 1, s.tries);
    check("no scratch: adopt fails with H2_EIO", H2_EIO, s.rc);
    check("no scratch: adopt leaves the link dead", XC_DEAD, s.state);
    check("no scratch: adopt keeps the error", H2_EIO, s.xrc);
    long eof = -1;
    if (pfd >= 0) {
        struct timeval tv = { .tv_sec = 2 };
        setsockopt(pfd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);
        eof = (long)recv(pfd, b, sizeof b, 0);
        close(pfd);
    }
    check("no scratch: the peer sees the link closed", 0, eof);
    close(l);
}

struct nsl { struct xconn *x; struct xs *s; int rc, state, xrc, tries; };

static void *nsl_seal(void *a) {
    struct nsl *s = a;
    nsx_fail();
    s->rc = xs_open(s->x, &RQ_GET, 1, s->s);
    g_cfail = 0;
    s->tries = g_cfail_tries;
    s->state = s->x->state;
    s->xrc = s->x->rc;
    return NULL;
}

static void *nsl_read_one(void *a) {
    struct nsl *s = a;
    unsigned char b[64];
    size_t got = 0;
    nsx_fail();
    s->rc = xs_read(s->s, b, sizeof b, &got);
    g_cfail = 0;
    s->tries = g_cfail_tries;
    s->state = s->x->state;
    s->xrc = s->x->rc;
    return NULL;
}

static void *nsl_read_pass(void *a) {
    struct nsl *s = a;
    nsx_fail();
    s->rc = xconn_io(s->x, EPOLLIN, 0);
    g_cfail = 0;
    s->tries = g_cfail_tries;
    s->state = s->x->state;
    s->xrc = s->x->rc;
    return NULL;
}

static int nsl_run(void *(*f)(void *), struct nsl *s) {
    pthread_t th;
    if (pthread_create(&th, NULL, f, s)) return 0;
    pthread_join(th, NULL);
    return 1;
}

static void t_xconn_seal_no_scratch(void) {
    struct tp p;
    tp_start(&p, "h2");
    struct tr_node n = tls_node(g_port);
    struct xconn *x = xconn_new(&n, 0, 0);
    struct xs st;
    check("seal no scratch: dial", 0, x ? xconn_dial(x, 3) : -1);
    check("seal no scratch: peer", 0, tp_finish(&p));
    struct nsl s = { x, &st, 1, 0, 0, 0 };
    check("seal no scratch: thread ran", 1, x && nsl_run(nsl_seal, &s));
    check("seal no scratch: one scratch block asked for", 1, s.tries);
    check("seal no scratch: open fails with H2_EIO", H2_EIO, s.rc);
    check("seal no scratch: the link is dead", XC_DEAD, s.state);
    check("seal no scratch: with H2_EIO", H2_EIO, s.xrc);
    if (x) xconn_free(x);
    tp_free(&p);
}

static void t_xconn_read_one_no_scratch(void) {
    struct pl p;
    check("read_one no scratch: private link", 0, open_plain(&p, 0, 0, 0, 0));
    struct xs st;
    check("read_one no scratch: stream", 0, p.x ? xs_open(p.x, &RQ_GET, 1, &st) : -1);
    struct nsl s = { p.x, &st, 1, 0, 0, 0 };
    check("read_one no scratch: thread ran", 1, p.x && nsl_run(nsl_read_one, &s));
    check("read_one no scratch: one scratch block asked for", 1, s.tries);
    check("read_one no scratch: the read fails with H2_EIO", H2_EIO, s.rc);
    check("read_one no scratch: the link is dead", XC_DEAD, s.state);
    check("read_one no scratch: with H2_EIO", H2_EIO, s.xrc);
    close_plain(&p);
}

static void t_xconn_read_pass_no_scratch(void) {
    struct pl p;
    check("read_pass no scratch: shared link", 0, open_plain(&p, 1, 0, 0, 0));
    struct nsl s = { p.x, NULL, 1, 0, 0, 0 };
    check("read_pass no scratch: thread ran", 1, p.x && nsl_run(nsl_read_pass, &s));
    check("read_pass no scratch: one scratch block asked for", 1, s.tries);
    check("read_pass no scratch: io fails with H2_EIO", H2_EIO, s.rc);
    check("read_pass no scratch: the link is dead", XC_DEAD, s.state);
    check("read_pass no scratch: with H2_EIO", H2_EIO, s.xrc);
    close_plain(&p);
}

#define TS_C0 "{\"tcp\":[{\"type\":\"tsudoku\",\"settings\":{\"password\":\"00010203-0405-0607-0809-0a0b0c0d0e0f\"}}]}"
#define TS_C1 "{\"tcp\":[{\"type\":\"tsudoku\",\"settings\":{\"password\":\"00010203-0405-0607-0809-0a0b0c0d0e0f\",\"paddingRate\":1}}]}"

#define TS_REC_OVER 22L
#define TS_TAIL 330L
#define TS_PIECE_COST (sizeof(void *) == 8 ? 64L : 56L)

static long g_grow_calls;
unsigned __real_fm_grow(const struct fm_link *l);
unsigned __wrap_fm_grow(const struct fm_link *l) {
    g_grow_calls++;
    return __real_fm_grow(l);
}

struct tsp { int fd; struct ts_dec dec; struct ts_enc enc; unsigned char *pt; size_t n, cap; };

static int tsp_init(struct tsp *q, int fd, const char *fm) {
    const struct fm_ts *c = tsp_cfg(fm);
    memset(q, 0, sizeof *q);
    q->fd = fd;
    q->cap = 8u << 20;
    q->pt = malloc(q->cap);
    return !c || !q->pt || ts_dec_init(&q->dec, c, TS_UP) || ts_enc_init(&q->enc, c, TS_DOWN) ? -1 : 0;
}

static void tsp_free(struct tsp *q) {
    free(q->pt);
    q->pt = NULL;
}

static size_t tsp_pull(struct tsp *q, int wait_ms) {
    static unsigned char raw[1 << 16];
    size_t got = 0;
    for (;;) {
        struct pollfd p = { .fd = q->fd, .events = POLLIN };
        if (poll(&p, 1, got ? 0 : wait_ms) <= 0) break;
        ssize_t r = recv(q->fd, raw, sizeof raw, MSG_DONTWAIT);
        if (r <= 0 || q->n + (size_t)r > q->cap) break;
        got += (size_t)r;
        long k = ts_recv(&q->dec, raw, (size_t)r, sizeof raw);
        if (k < 0) break;
        memcpy(q->pt + q->n, raw, (size_t)k);
        q->n += (size_t)k;
    }
    return got;
}

static void tsp_frame(struct tsp *q, unsigned type, unsigned flags, uint32_t sid, const void *body, uint32_t len) {
    unsigned char f[9 + 64], w[1024];
    size_t n = frame(f, len, type, flags, sid, body);
    wr_all(q->fd, w, tsp_pack(&q->enc, f, n, w));
}

static void tsp_open_windows(struct tsp *q) {
    unsigned char s[6] = { 0, 4, 0x7f, 0xff, 0xff, 0xff };
    unsigned char u[4] = { 0x7f, 0xff, 0x00, 0x00 };
    tsp_frame(q, FR_SETTINGS, 0, 0, s, 6);
    tsp_frame(q, FR_WINDOW_UPDATE, 0, 0, u, 4);
}

struct tssum { size_t bytes[8]; int end[8], frames, bad; };

static void tsp_sum(const struct tsp *q, const uint32_t *sid, int ns, struct tssum *o) {
    static struct fv f[65536];
    memset(o, 0, sizeof *o);
    int k = parse(q->pt, q->n, f, 65536);
    for (int j = 0; j < k; j++) {
        if (f[j].type != FR_DATA) continue;
        for (int i = 0; i < ns; i++) {
            if (f[j].sid != sid[i]) continue;
            if (o->bytes[i] + f[j].len > sizeof g_big || memcmp(f[j].p, g_big + o->bytes[i], f[j].len)) o->bad = 1;
            o->bytes[i] += f[j].len;
            if (f[j].flags & FLAG_END_STREAM) o->end[i] = 1;
            o->frames++;
        }
    }
}

static int open_ts(struct pl *p, struct tsp *q, int shared, const char *fm, uint64_t now) {
    p->x = NULL;
    p->pfd = -1;
    q->pt = NULL;
    int l = listen_lo(4096);
    if (l < 0) return -1;
    struct tr_node n = plain_node(g_port);
    n.fm = fm;
    p->x = xconn_new(&n, 0, shared);
    int rc = p->x ? xconn_dial(p->x, 3) : -1;
    p->pfd = rc ? -1 : accept(l, NULL, NULL);
    close(l);
    if (rc || p->pfd < 0 || tsp_init(q, p->pfd, fm)) return -1;
    tsp_pull(q, 30);
    return shared ? xconn_adopt(p->x, now) : 0;
}

static void ts_close(struct pl *p, struct tsp *q) {
    close_plain(p);
    tsp_free(q);
}

static long ts_queue(const struct xconn *x) {
    return x->shared ? (long)xc_queued() + (long)(xc_pend_limit() - xc_pend_free()) : (long)x->q_pay;
}

static void window_once(int shared, const char *fm, long g, int ns) {
    char nm[64], what[160];
    snprintf(nm, sizeof nm, "ts window %s g=%ld x%d", shared ? "shared" : "private", g, ns);
    struct pl p;
    struct tsp q;
    int ok = open_ts(&p, &q, shared, fm, 0) == 0;
    snprintf(what, sizeof what, "%s: dial", nm);
    check(what, 1, ok);
    if (!ok) {
        ts_close(&p, &q);
        return;
    }
    small_sndbuf(p.x);
    tsp_open_windows(&q);
    io_in(p.x, 0);
    xconn_flush(p.x);
    tsp_pull(&q, 10);
    struct xs s[20];
    for (int i = 0; i < ns; i++) xs_open(p.x, &RQ_POST, (uint16_t)(1 + i), &s[i]);
    xconn_flush(p.x);
    tsp_pull(&q, 10);
    for (int i = 0; i < 400 && !p.x->out.head; i++) {
        xs_send(&s[0], g_big, 4096, 0);
        xconn_flush(p.x);
    }
    for (int i = 0; i < ns; i++) xs_send(&s[i], g_big, 1, 0);
    xconn_flush(p.x);
    snprintf(what, sizeof what, "%s: the socket is full", nm);
    check(what, 1, p.x->out.head != NULL && ts_queue(p.x) < XC_OUT_HIGH / 2);
    long q0 = ts_queue(p.x), r[20], each = (XC_OUT_HIGH - q0) / g / ns, sum = 0;
    int same = 1;
    for (int i = 0; i < ns; i++) {
        r[i] = xs_room(&s[i]);
        same &= r[i] == each;
        sum += r[i];
    }
    snprintf(what, sizeof what, "%s: each room is (H - q) / g / %d", nm, ns);
    check(what, 1, same);
    int rc = 0;
    long sends = 0;
    for (int i = 0; i < ns; i++)
        for (long off = 0; off < r[i]; off += XC_MSS) {
            long k = r[i] - off < XC_MSS ? r[i] - off : XC_MSS;
            rc |= xs_send(&s[i], g_big, (size_t)k, 0);
            xconn_flush(p.x);
            sends++;
        }
    snprintf(what, sizeof what, "%s: %ld B in %ld sends, no TR_EIO", nm, sum, sends);
    check(what, 1, rc == 0 && p.x->state == XC_LIVE);
    long bound = XC_OUT_HIGH + sends * (g * (9 + TS_REC_OVER) + TS_TAIL + TS_PIECE_COST);
    snprintf(what, sizeof what, "%s: queue %ld, wire %ld <= %ld", nm, (long)p.x->q_pay, (long)p.x->out.n, bound);
    check(what, 1, (long)p.x->q_pay <= bound && (long)p.x->out.n <= bound);
    int open = 1;
    for (int k = 0; k < 10000 && open && !rc; k++) {
        open = 0;
        for (int i = 0; i < ns; i++) {
            long f = xs_room(&s[i]);
            if (f <= 0) continue;
            open = 1;
            rc |= xs_send(&s[i], g_big, (size_t)(f < XC_MSS ? f : XC_MSS), 0);
            xconn_flush(p.x);
        }
    }
    snprintf(what, sizeof what, "%s: sent till no room, no TR_EIO", nm);
    check(what, 1, !open && rc == 0 && p.x->state == XC_LIVE);
    snprintf(what, sizeof what, "%s: queue %ld, wire %ld still <= %ld", nm, (long)p.x->q_pay, (long)p.x->out.n, bound);
    check(what, 1, (long)p.x->q_pay <= bound && (long)p.x->out.n <= bound);
    ts_close(&p, &q);
}

static void t_ts_xconn_window_once(void) {
    window_once(0, TS_C0, 2, 1);
    window_once(0, TS_C1, 3, 1);
    window_once(1, TS_C0, 2, 1);
    window_once(1, TS_C1, 3, 1);
    window_once(1, TS_C1, 3, 20);
}

static int ts_fill_pend(struct pl *p, struct tsp *q, struct xs *s, size_t *sent, int ns) {
    uint64_t end = mono_us() + 5000000;
    while (mono_us() < end) {
        int any = 0;
        for (int i = 0; i < ns; i++) {
            long r = xs_room(&s[i]);
            if (r < 1024) continue;
            if (xs_send(&s[i], g_big + sent[i], (size_t)r, 0)) return -1;
            sent[i] += (size_t)r;
            any = 1;
        }
        xconn_flush(p->x);
        tsp_pull(q, 2);
        if (!any && !xc_queued() && !p->x->out.head) break;
    }
    for (int i = 0; i < ns; i++)
        if (xs_send(&s[i], NULL, 0, 1)) return -1;
    return 0;
}

static void t_count_of_a_masked_link(void) {
    struct pl p;
    struct tsp q;
    struct xs s;
    if (open_ts(&p, &q, 1, TS_C1, 0)) {
        check("masked count: link", 0, 1);
        ts_close(&p, &q);
        return;
    }
    small_sndbuf(p.x);
    tsp_open_windows(&q);
    io_in(p.x, 0);
    xs_open(p.x, &RQ_POST, 36, &s);
    fill_link(&p, &s);
    check("masked count: the padding is counted too", 1, p.x->q_pay >= XC_OUT_HIGH);
    check("masked count: the loop holds what the link holds", (long)p.x->q_pay, (long)xc_queued());
    ts_close(&p, &q);
    check("masked count: nothing left", 0, (long)xc_queued());
}

static void t_ts_pend_flush_gate(void) {
    struct pl p;
    struct tsp q;
    int ok = open_ts(&p, &q, 1, TS_C1, 0) == 0;
    check("ts pend gate: dial", 1, ok);
    if (!ok) {
        ts_close(&p, &q);
        return;
    }
    small_sndbuf(p.x);
    struct xs s[5];
    uint32_t sid[5];
    size_t sent[5] = { 0 };
    for (int i = 0; i < 4; i++) {
        xs_open(p.x, &RQ_POST, (uint16_t)(1 + i), &s[i]);
        sid[i] = s[i].sid;
    }
    xconn_flush(p.x);
    tsp_pull(&q, 10);
    check("ts pend gate: four uploads fill their pend", 0, ts_fill_pend(&p, &q, s, sent, 4));
    long pend = (long)(xc_pend_limit() - xc_pend_free());
    check("ts pend gate: 252 KiB held, 2.4 queues of wire, the queue empty", 1,
          pend > 4 * (XC_PEND_STREAM - 1024) && !xc_queued() && !p.x->out.head);
    g_grow_calls = 0;
    for (int i = 0; i < 1000; i++) xconn_flush(p.x);
    check("ts pend gate: 1,000 flushes with nothing completing run no pend flush", 0, g_grow_calls);
    struct tssum a;
    tsp_sum(&q, sid, 4, &a);
    int f0 = a.frames;
    tsp_open_windows(&q);
    int rc = io_in(p.x, 0);
    long qmax = (long)p.x->q_pay, wmax = (long)p.x->out.n;
    for (int i = 0; i < 20; i++) {
        rc |= xconn_flush(p.x);
        if ((long)p.x->q_pay > qmax) qmax = (long)p.x->q_pay;
        if ((long)p.x->out.n > wmax) wmax = (long)p.x->out.n;
    }
    check("ts pend gate: the window opens, no TR_EIO", 1, rc == 0 && p.x->state == XC_LIVE);
    check("ts pend gate: the queue under the 1 MiB cap", 1, qmax < 4 * XC_OUT_HIGH && wmax < 4 * XC_OUT_HIGH);
    uint64_t t0 = mono_us();
    int done = 0;
    while (!done && mono_us() < t0 + 1000000) {
        tsp_pull(&q, 2);
        xconn_io(p.x, EPOLLOUT, 0);
        if ((long)p.x->q_pay > qmax) qmax = (long)p.x->q_pay;
        if ((long)p.x->out.n > wmax) wmax = (long)p.x->out.n;
        tsp_sum(&q, sid, 4, &a);
        done = !a.bad;
        for (int i = 0; i < 4; i++) done &= a.bytes[i] == sent[i] && a.end[i];
    }
    check("ts pend gate: every byte and end of stream in 1 s, no frame from the peer", 1, done);
    long bound = XC_OUT_HIGH + (long)(a.frames - f0) * (3 * (9 + TS_REC_OVER) + TS_TAIL + TS_PIECE_COST);
    char what[128];
    snprintf(what, sizeof what, "ts pend gate: queue %ld, wire %ld <= %ld", qmax, wmax, bound);
    check(what, 1, qmax <= bound && wmax <= bound);
    xs_open(p.x, &RQ_POST, 5, &s[4]);
    sid[4] = s[4].sid;
    long kicks = 0;
    size_t more = 0;
    for (int i = 0; i < 64; i++) {
        long r = xs_room(&s[4]);
        if (r > 16384) r = 16384;
        if (r > 0 && !xs_send(&s[4], g_big + more, (size_t)r, 0)) more += (size_t)r;
        long b = g_grow_calls;
        xconn_flush(p.x);
        kicks += g_grow_calls - b;
        tsp_pull(&q, 2);
    }
    tsp_sum(&q, sid + 4, 1, &a);
    check("ts pend gate: chunks complete with nothing held", 1,
          a.bytes[0] > 0 && !a.bad && xc_pend_free() == xc_pend_limit());
    check("ts pend gate: and no pend flush runs", 0, kicks);
    ts_close(&p, &q);

    struct pl A, B;
    struct tsp qb;
    ok = open_plain(&A, 1, 0, 4096, 0) == 0 && open_ts(&B, &qb, 1, TS_C1, 0) == 0;
    check("ts pend gate two: dial", 1, ok);
    if (!ok) {
        close_plain(&A);
        ts_close(&B, &qb);
        return;
    }
    small_sndbuf(A.x);
    small_sndbuf(B.x);
    fill_windows(&A);
    struct xs sb[2], sa;
    uint32_t bsid[2];
    size_t bsent[2] = { 0 };
    for (int i = 0; i < 2; i++) {
        xs_open(B.x, &RQ_POST, (uint16_t)(11 + i), &sb[i]);
        bsid[i] = sb[i].sid;
    }
    xconn_flush(B.x);
    tsp_pull(&qb, 10);
    check("ts pend gate two: the second xconn fills its pend", 0, ts_fill_pend(&B, &qb, sb, bsent, 2));
    xs_open(A.x, &RQ_POST, 10, &sa);
    for (int i = 0; i < 80 && xc_queued() < XC_LOOP_CAP; i++) {
        xs_send(&sa, g_big, 65536, 0);
        xconn_flush(A.x);
    }
    check("ts pend gate two: the first fills the loop to its cap", 1, xc_queued() >= XC_LOOP_CAP);
    tsp_open_windows(&qb);
    io_in(B.x, 0);
    size_t left = B.x->pend_n;
    check("ts pend gate two: at the loop cap the second holds the rest behind its first bytes", 1,
          left > 0 && B.x->q_pay > 0 && xc_queued() >= XC_LOOP_CAP);
    struct tssum b;
    uint64_t t1 = mono_us();
    while (B.x->pend_n == left && mono_us() < t1 + 1000000) {
        peer_drain(A.pfd, g_pb, sizeof g_pb, 1);
        xconn_io(A.x, EPOLLOUT, 0);
    }
    check("ts pend gate two: the first's drain stages more of it", 1, B.x->pend_n < left);
    t1 = mono_us();
    done = 0;
    while (!done && mono_us() < t1 + 1000000) {
        peer_drain(A.pfd, g_pb, sizeof g_pb, 1);
        xconn_io(A.x, EPOLLOUT, 0);
        tsp_pull(&qb, 1);
        if (xconn_wants_out(B.x)) xconn_io(B.x, EPOLLOUT, 0);
        tsp_sum(&qb, bsid, 2, &b);
        done = !b.bad && b.bytes[0] == bsent[0] && b.bytes[1] == bsent[1] && b.end[0] && b.end[1];
    }
    check("ts pend gate two: the second's pend arrives in 1 s, no frame from either peer", 1, done);
    close_plain(&A);
    ts_close(&B, &qb);
}

static void pend_kick_end(int how) {
    struct pl A, B;
    struct tsp qb;
    int ok = open_plain(&A, 1, 0, 4096, 0) == 0 && open_ts(&B, &qb, 1, TS_C1, 0) == 0;
    check("ts pend fail: dial", 1, ok);
    if (!ok) {
        close_plain(&A);
        ts_close(&B, &qb);
        return;
    }
    small_sndbuf(A.x);
    small_sndbuf(B.x);
    fill_windows(&A);
    struct xs sb[2], sa;
    uint32_t bsid[2];
    size_t bsent[2] = { 0 };
    for (int i = 0; i < 2; i++) {
        xs_open(B.x, &RQ_POST, (uint16_t)(21 + i), &sb[i]);
        bsid[i] = sb[i].sid;
    }
    xconn_flush(B.x);
    tsp_pull(&qb, 10);
    check("ts pend fail: the second xconn fills its pend", 0, ts_fill_pend(&B, &qb, sb, bsent, 2));
    xs_open(A.x, &RQ_POST, 20, &sa);
    for (int i = 0; i < 80 && xc_queued() < XC_LOOP_CAP; i++) {
        xs_send(&sa, g_big, 65536, 0);
        xconn_flush(A.x);
    }
    check("ts pend fail: the first fills the loop to its cap", 1, xc_queued() >= XC_LOOP_CAP);
    tsp_open_windows(&qb);
    io_in(B.x, 0);
    size_t left = B.x->pend_n;
    check("ts pend fail: at the loop cap the second holds the rest behind its first bytes", 1,
          left > 0 && B.x->q_pay > 0 && xc_queued() >= XC_LOOP_CAP);
    if (how) {
        xconn_free(A.x);
        A.x = NULL;
    } else {
        xconn_fail(A.x, TR_EIO);
    }
    check(how ? "ts pend fail: the free stages the second's pend" : "ts pend fail: the failure stages the second's pend", 1,
          B.x->pend_n < left);
    struct tssum b;
    uint64_t t1 = mono_us();
    int done = 0;
    while (!done && mono_us() < t1 + 1000000) {
        tsp_pull(&qb, 1);
        if (xconn_wants_out(B.x)) xconn_io(B.x, EPOLLOUT, 0);
        tsp_sum(&qb, bsid, 2, &b);
        done = !b.bad && b.bytes[0] == bsent[0] && b.bytes[1] == bsent[1] && b.end[0] && b.end[1];
    }
    check("ts pend fail: the second's pend arrives in 1 s, nothing else completing", 1, done);
    close_plain(&A);
    ts_close(&B, &qb);
}

static void t_ts_pend_kick_on_fail(void) {
    pend_kick_end(0);
    pend_kick_end(1);
}

static void t_private_send_delivers_wakes(void) {
    /* catches: wakes queued by a private send's flush left until the next xconn_io */
    struct pl P, B;
    int ok = open_plain(&P, 0, 0, 1 << 20, 0) == 0 && open_plain(&B, 1, 0, 1 << 20, 0) == 0;
    check("private wakes: dial", 1, ok);
    if (!ok) {
        close_plain(&P);
        close_plain(&B);
        return;
    }
    fill_windows(&P);
    fill_windows(&B);
    struct xs sb, sq;
    xs_open(B.x, &RQ_POST, 31, &sb);
    xconn_flush(B.x);
    peer_drain(B.pfd, g_pb, sizeof g_pb, 10);
    int32_t win = B.x->h2.send_win_conn;
    for (int round = 0; round < 2; round++) {
        B.x->h2.send_win_conn = 0;
        size_t q = B.x->q_pay;
        int rc = xs_send(&sb, g_big, 4096, 0);
        B.x->q_pay = XC_OUT_HIGH;
        xs_room(&sb);
        B.x->q_pay = q;
        B.x->h2.send_win_conn = win;
        check(round ? "private wakes: send: pend held, queue empty" : "private wakes: open: pend held, queue empty", 1,
              rc == 0 && B.x->pend_n == 4096 && !xc_queued());
        g_wk_n = 0;
        if (round) rc = xs_send(&sq, g_big, 100, 0);
        else rc = xs_open(P.x, &RQ_POST, 30, &sq);
        check(round ? "private wakes: the private send flushes the pend" : "private wakes: the private open flushes the pend",
              1, rc == 0 && B.x->pend_n == 0);
        check(round ? "private wakes: B woken by the private send" : "private wakes: B woken by the private open", 1,
              wakes(31, XW_ROOM));
        peer_drain(B.pfd, g_pb, sizeof g_pb, 10);
        peer_drain(P.pfd, g_pb, sizeof g_pb, 10);
    }
    close_plain(&P);
    close_plain(&B);
}

static void t_ts_window_floor(void) {
    struct pl p;
    struct tsp q;
    int ok = open_ts(&p, &q, 0, TS_C1, 0) == 0;
    check("ts window floor: dial", 1, ok);
    if (!ok) {
        ts_close(&p, &q);
        return;
    }
    struct xs u;
    xs_open(p.x, &RQ_POST, 1, &u);
    xconn_flush(p.x);
    tsp_pull(&q, 10);
    p.x->h2.send_win_conn = 1000;
    long w = h2m_room(&p.x->h2, p.x->st[u.slot].h2slot);
    check("ts window floor: empty queue, stream window open, connection window 1,000", 1,
          !p.x->q_pay && !p.x->out.head && w == 1000);
    check("ts window floor: the room is min(XC_MSS, w)", w < XC_MSS ? w : XC_MSS, xs_room(&u));
    ts_close(&p, &q);
}


static const uint16_t TT_XID[5] = { 0x1, 0x2, 0x3, 0x4, 0x5 };
static const uint32_t TT_XVAL[5] = { 65536, 0, 1000, 131072, 16384 };
static const struct h2m_conf TT_X = {
    .set_id = TT_XID, .set_val = TT_XVAL, .set_n = 5, .conn_inc = 8388608 - 65535, .stream_win = 131072,
    .table = 65536, .end_data = 1, .stream_max = 4194304,
};
static const struct h2_field TT_XREQ[2] = { { ":method", "CONNECT" }, { ":authority", "example.com:443" } };

static int open_tt(struct pl *p, unsigned char *pre) {
    p->x = NULL;
    p->pfd = -1;
    int l = listen_lo(0);
    if (l < 0) return -1;
    struct tr_node n = plain_node(g_port);
    p->x = xconn_new_conf(&n, -1, 1, &TT_X);
    if (!p->x) {
        close(l);
        return -1;
    }
    int rc = xconn_dial(p->x, 3);
    p->pfd = accept(l, NULL, NULL);
    close(l);
    p->pre_n = p->pfd >= 0 ? peer_drain(p->pfd, pre, 128, 30) : 0;
    if (!rc) rc = xconn_adopt(p->x, 0);
    return rc;
}

struct fr_at { int found; unsigned flags; uint32_t len; size_t body; };

static struct fr_at frame_in(const unsigned char *b, size_t n, unsigned type, uint32_t sid, int nth) {
    struct fr_at r = { 0, 0, 0, 0 };
    size_t p = 0;
    while (p + 9 <= n) {
        uint32_t len = ((uint32_t)b[p] << 16) | ((uint32_t)b[p + 1] << 8) | b[p + 2];
        uint32_t fsid = ((uint32_t)(b[p + 5] & 0x7f) << 24) | ((uint32_t)b[p + 6] << 16) | ((uint32_t)b[p + 7] << 8) |
                        b[p + 8];
        if (b[p + 3] == type && fsid == sid && nth-- == 0) {
            r = (struct fr_at){ 1, b[p + 4], len, p + 9 };
            return r;
        }
        p += 9 + len;
    }
    return r;
}

static void t_tt_link(void) {
    struct pl p;
    unsigned char pre[128];
    check("tt link: opened", 0, open_tt(&p, pre));
    check("tt link: a 76-byte preface", 76, (long)p.pre_n);
    check("tt link: SETTINGS of 30 bytes", 30, (long)((pre[24] << 16) | (pre[25] << 8) | pre[26]));
    struct xs s;
    check("tt link: a stream from a field list", 0, xs_open_fields(p.x, TT_XREQ, 2, 7, &s));
    xconn_flush(p.x);
    size_t n = peer_drain(p.pfd, g_pb, sizeof g_pb, 30);
    struct fr_at h = frame_in(g_pb, n, FR_HEADERS, 1, 0);
    check("tt link: HEADERS with END_HEADERS only", 1, h.found && h.flags == FLAG_END_HEADERS);
    g_wk_n = 0;
    pw(p.pfd, FR_HEADERS, FLAG_END_HEADERS, 1, ST200, 1);
    io_in(p.x, 0);
    check("tt link: 200 wakes the flow as done", 1, wakes(7, XW_DONE));
    check("tt link: with 0", 0, wake_rc(7, XW_DONE));
    xconn_flush(p.x);
    n = peer_drain(p.pfd, g_pb, sizeof g_pb, 30);
    struct fr_at wu = frame_in(g_pb, n, FR_WINDOW_UPDATE, 1, 0);
    check("tt link: 200 raises the stream window to 4 MiB", 4194304 - 131072,
          wu.found && wu.len == 4 ? (long)(((uint32_t)g_pb[wu.body] << 24 | (uint32_t)g_pb[wu.body + 1] << 16 |
                                            (uint32_t)g_pb[wu.body + 2] << 8 | g_pb[wu.body + 3]) & 0x7fffffffu)
                                  : -1);
    static const unsigned char st403[] = { 0x08, 0x03, '4', '0', '3', 0x40, 0x09, 'x', '-', 'w', 'a', 'r', 'n', 'i',
                                           'n', 'g', 0x03, '3', '0', '2' };
    struct xs t;
    xs_open_fields(p.x, TT_XREQ, 2, 9, &t);
    xconn_flush(p.x);
    peer_drain(p.pfd, g_pb, sizeof g_pb, 30);
    g_wk_n = 0;
    pw(p.pfd, FR_HEADERS, FLAG_END_HEADERS, 3, st403, sizeof st403);
    io_in(p.x, 0);
    xconn_flush(p.x);
    n = peer_drain(p.pfd, g_pb, sizeof g_pb, 30);
    check("tt link: 403 wakes the flow as done with the status error", H2_ESTATUS, wake_rc(9, XW_DONE));
    check("tt link: and no RST_STREAM of ours", 0, frame_in(g_pb, n, FR_RST_STREAM, 3, 0).found);
    check("tt link: its x-warning is kept", 302, xs_warn(&t));
    xs_close(&t);
    pw(p.pfd, FR_DATA, FLAG_END_STREAM, 1, "hi", 2);
    io_in(p.x, 0);
    xconn_flush(p.x);
    n = peer_drain(p.pfd, g_pb, sizeof g_pb, 30);
    struct fr_at d = frame_in(g_pb, n, FR_DATA, 1, 0);
    check("tt link: a server end is answered with an empty END_STREAM", 1,
          d.found && d.flags == FLAG_END_STREAM && d.len == 0);
    check("tt link: not with RST_STREAM", 0, frame_in(g_pb, n, FR_RST_STREAM, 1, 0).found);
    int end;
    unsigned char b[16];
    check("tt link: the data before the end is read", 2, (long)read_all_of(&s, b, sizeof b, &end));
    check("tt link: then the end", H2_ERESET, end);
    xs_close(&s);
    struct xs u;
    xs_open_fields(p.x, TT_XREQ, 2, 11, &u);
    xconn_flush(p.x);
    peer_drain(p.pfd, g_pb, sizeof g_pb, 30);
    xs_close_code(&u, 0);
    xconn_flush(p.x);
    n = peer_drain(p.pfd, g_pb, sizeof g_pb, 30);
    struct fr_at r = frame_in(g_pb, n, FR_RST_STREAM, 5, 0);
    check("tt link: a graceful close is RST_STREAM NO_ERROR", 1, r.found && g_pb[r.body + 3] == 0);
    unsigned char ga[8] = { 0, 0, 0, 0, 0, 0, 0, 0x64 };
    pw(p.pfd, FR_GOAWAY, 0, 0, ga, 8);
    io_in(p.x, 0);
    check("tt link: the GOAWAY code is kept", 0x64, (long)p.x->goaway_code);
    close_plain(&p);
}

static void t_tt_end_behind_queue(void) {
    struct pl p;
    unsigned char pre[128];
    open_tt(&p, pre);
    unsigned char st[6] = { 0x00, 0x04, 0, 0, 0, 4 };
    pw(p.pfd, FR_SETTINGS, 0, 0, st, 6);
    io_in(p.x, 0);
    struct xs s;
    xs_open_fields(p.x, TT_XREQ, 2, 7, &s);
    pw(p.pfd, FR_HEADERS, FLAG_END_HEADERS, 1, ST200, 1);
    io_in(p.x, 0);
    check("tt queue: ten bytes into a four-byte window", 0, xs_send(&s, (const unsigned char *)"0123456789", 10, 0));
    xconn_flush(p.x);
    peer_drain(p.pfd, g_pb, sizeof g_pb, 30);
    pw(p.pfd, FR_DATA, FLAG_END_STREAM, 1, NULL, 0);
    io_in(p.x, 0);
    xconn_flush(p.x);
    size_t n = peer_drain(p.pfd, g_pb, sizeof g_pb, 30);
    check("tt queue: no end while our data waits", 0, frame_in(g_pb, n, FR_DATA, 1, 0).found);
    pw_u32(p.pfd, FR_WINDOW_UPDATE, 1, 100);
    io_in(p.x, 0);
    xconn_flush(p.x);
    n = peer_drain(p.pfd, g_pb, sizeof g_pb, 30);
    struct fr_at d = frame_in(g_pb, n, FR_DATA, 1, 0);
    check("tt queue: the rest goes, and carries the end", 1, d.found && d.len == 6 && d.flags == FLAG_END_STREAM);
    check("tt queue: nothing after it", 0, frame_in(g_pb, n, FR_DATA, 1, 1).found);
    check("tt queue: the stream is gone from the link", 0, (long)h2m_open_n(&p.x->h2));
    xs_close(&s);
    close_plain(&p);
}

static void t_tt_reset_before_status(void) {
    struct pl p;
    unsigned char pre[128];
    open_tt(&p, pre);
    struct xs s;
    xs_open_fields(p.x, TT_XREQ, 2, 7, &s);
    xconn_flush(p.x);
    peer_drain(p.pfd, g_pb, sizeof g_pb, 30);
    g_wk_n = 0;
    pw_u32(p.pfd, FR_RST_STREAM, 1, 7);
    io_in(p.x, 0);
    check("tt reset: a reset before any status wakes the flow as done", 1, wakes(7, XW_DONE | XW_READ));
    check("tt reset: with its error", XC_EREFUSED, wake_rc(7, XW_DONE | XW_READ));
    xs_close(&s);
    close_plain(&p);
}

static struct xconn *g_ttsub[8];
static int *g_ttdone[8], g_ttdialed[8];
static int g_ttsub_n, g_ttseen_n, g_ttseen_rc;

static int ttd_submit(void *link, int *done) {
    if (g_ttsub_n >= 8) return -1;
    g_ttsub[g_ttsub_n] = link;
    g_ttdialed[g_ttsub_n] = 0;
    g_ttdone[g_ttsub_n++] = done;
    return 0;
}

static int ttd_watch(unsigned i, int fd, unsigned ev) {
    (void)i;
    (void)fd;
    (void)ev;
    return 0;
}

static void ttd_seen(const struct xc_ref *r, int rc, uint64_t started) {
    (void)r;
    (void)started;
    g_ttseen_n++;
    g_ttseen_rc = rc;
}

static const struct mux_host TTH = { ttd_submit, ttd_watch, rec_wake, NULL, 1, 2000, 0, ttd_seen, NULL, NULL, 0 };

struct ttd { struct vless_node n; int lfd, pfd; uint64_t now; unsigned char pre[128]; size_t pre_n; };
static struct tt_sess g_tts[128];
static struct hpd g_tthd;

static void ttd_node(struct ttd *t) {
    memset(t, 0, sizeof *t);
    t->pfd = -1;
    t->lfd = listen_lo(0);
    snprintf(t->n.host, sizeof t->n.host, "%s", "127.0.0.1");
    t->n.port = g_port;
    snprintf(t->n.security, sizeof t->n.security, "%s", "none");
    snprintf(t->n.type, sizeof t->n.type, "%s", "tcp");
    snprintf(t->n.sni, sizeof t->n.sni, "%s", "vpn.example.invalid");
    snprintf(t->n.name, sizeof t->n.name, "%s", "tt");
    t->n.proto = VLESS_PROTO_TT;
    t->n.auth = "u:p";
    t->now = 1000;
    g_ttsub_n = g_ttseen_n = g_ttseen_rc = 0;
    g_wk_n = 0;
    hpd_init(&g_tthd, 65536);
    tt_mux.host(&TTH);
    static const unsigned char a6[16] = { 0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 203, 0, 113, 9 };
    tt_udp_source(htonl(0xcb007109u), a6);
}

static int ttd_flow(struct ttd *t, int i, const char *host) {
    struct flow_key k;
    memset(&k, 0, sizeof k);
    k.dst.b[0] = 1;
    k.dst.b[1] = 2;
    k.dst.b[2] = 3;
    k.dst.b[3] = 4;
    k.dport = 443;
    tt_dialer.clear(&g_tts[i]);
    if (tt_dialer.flow_open(&t->n, &g_tts[i], &k, 0, 0)) return -1;
    if (host && tt_dialer.set_host(&g_tts[i], host)) return -1;
    struct xc_ref r = { &t->n, 0, 0 };
    return tt_mux.attach(&t->n, &g_tts[i], (uint16_t)i, &r);
}

static int ttd_dial(struct ttd *t) {
    if (!g_ttsub_n) return -1;
    int rc = tt_mux.dial(&t->n, g_ttsub[g_ttsub_n - 1], 3);
    t->pfd = accept(t->lfd, NULL, NULL);
    if (t->pfd >= 0) setsockopt(t->pfd, IPPROTO_TCP, TCP_NODELAY, &(int){ 1 }, sizeof(int));
    t->pre_n = t->pfd >= 0 ? peer_drain(t->pfd, t->pre, sizeof t->pre, 30) : 0;
    __atomic_store_n(g_ttdone[g_ttsub_n - 1], 1, __ATOMIC_RELEASE);
    g_ttdialed[g_ttsub_n - 1] = 1;
    tt_mux.pass(t->now, MUXP_EARLY);
    return rc;
}

static void ttd_turn(struct ttd *t) {
    tt_mux.pass(t->now, MUXP_EARLY);
    tt_mux.event(0, EPOLLIN);
    tt_mux.pass(t->now, MUXP_LATE);
}

static void ttd_done(struct ttd *t) {
    for (int i = 0; i < g_ttsub_n; i++)
        if (!g_ttdialed[i]) __atomic_store_n(g_ttdone[i], 1, __ATOMIC_RELEASE);
    for (int i = 0; i < 128; i++) tt_dialer.close(&g_tts[i]);
    tt_mux.pass(t->now, MUXP_EXIT);
    if (t->pfd >= 0) close(t->pfd);
    if (t->lfd >= 0) close(t->lfd);
}

struct hfl { char f[8][128]; int n; };

static void hfl_put(void *arg, const unsigned char *name, size_t nl, const unsigned char *v, size_t vl) {
    struct hfl *h = arg;
    if (h->n < 8) snprintf(h->f[h->n++], sizeof h->f[0], "%.*s: %.*s", (int)nl, name, (int)vl, v);
}

static int ttd_headers(size_t n, uint32_t sid, struct hfl *h) {
    static struct hpd_scratch sc;
    struct hfl skip;
    memset(h, 0, sizeof *h);
    int rc = -1;
    for (size_t p = 0; p + 9 <= n;) {
        uint32_t len = (uint32_t)g_pb[p] << 16 | (uint32_t)g_pb[p + 1] << 8 | g_pb[p + 2];
        uint32_t id = ((uint32_t)g_pb[p + 5] << 24 | (uint32_t)g_pb[p + 6] << 16 | (uint32_t)g_pb[p + 7] << 8 | g_pb[p + 8]) & 0x7fffffffu;
        if (p + 9 + len > n) break;
        if (g_pb[p + 3] == FR_HEADERS) {
            memset(&skip, 0, sizeof skip);
            int r = hpd_block(&g_tthd, &sc, g_pb + p + 9, len, hfl_put, id == sid ? h : &skip);
            if (id == sid) rc = r;
        }
        p += 9 + len;
    }
    return rc;
}

static int wake_has(uint16_t owner, unsigned bit) {
    for (int i = 0; i < g_wk_n; i++)
        if (g_wk[i].owner == owner && (g_wk[i].what & bit)) return 1;
    return 0;
}

static int wake_rc_has(uint16_t owner, unsigned bit) {
    for (int i = 0; i < g_wk_n; i++)
        if (g_wk[i].owner == owner && (g_wk[i].what & bit)) return g_wk[i].rc;
    return 12345;
}

static int ttd_count(size_t n, unsigned type) {
    int k = 0;
    for (uint32_t sid = 1; sid < 1000; sid += 2) k += frame_in(g_pb, n, type, sid, 0).found;
    return k;
}

static void t_ttd_request(void) {
    struct ttd t;
    ttd_node(&t);
    check("ttd: a flow waits for its session", XA_WAIT, ttd_flow(&t, 1, NULL));
    check("ttd: the session is dialled on a connector", 1, g_ttsub_n);
    check("ttd: the dial succeeds", 0, ttd_dial(&t));
    check("ttd: the reference preface", 76, (long)t.pre_n);
    check("ttd: SETTINGS 65536/0/1000/131072/16384 in that order", 1,
          t.pre_n == 76 && !memcmp(t.pre + 24 + 9, "\x00\x01\x00\x01\x00\x00\x00\x02\x00\x00\x00\x00\x00\x03\x00\x00\x03\xe8"
                                                  "\x00\x04\x00\x02\x00\x00\x00\x05\x00\x00\x40\x00", 30));
    check("ttd: the connection window raised by 8 MiB - 65535", 8388608 - 65535,
          t.pre_n == 76 ? (long)((uint32_t)t.pre[72] << 24 | (uint32_t)t.pre[73] << 16 | (uint32_t)t.pre[74] << 8 |
                                 t.pre[75])
                        : -1);
    xconn_flush(g_ttsub[0]);
    size_t n = peer_drain(t.pfd, g_pb, sizeof g_pb, 50);
    struct hfl h;
    check("ttd: the CONNECT request decodes", 0, ttd_headers(n, 1, &h));
    check_str("ttd: :method first", ":method: CONNECT", h.f[0]);
    check_str("ttd: :authority second", ":authority: 1.2.3.4:443", h.f[1]);
    check_str("ttd: the reference user-agent", "user-agent: Linux trusttunnel_client", h.f[2]);
    check_str("ttd: padded standard base64 credentials", "proxy-authorization: Basic dTpw", h.f[3]);
    check("ttd: four fields, no :scheme or :path", 4, h.n);
    check("ttd: no END_STREAM on the request", 1, (frame_in(g_pb, n, FR_HEADERS, 1, 0).flags & FLAG_END_STREAM) == 0);
    pw(t.pfd, FR_SETTINGS, 0, 0, NULL, 0);
    pw(t.pfd, FR_HEADERS, FLAG_END_HEADERS, 1, ST200, 1);
    ttd_turn(&t);
    check("ttd: 200 opens the flow", 0, wake_rc(1, XW_DONE));
    check("ttd: client bytes go out", SEND_OK, tt_dialer.send(&t.n, &g_tts[1], NULL, 0, (const unsigned char *)"ping", 4));
    tt_mux.pass(t.now, MUXP_LATE);
    n = peer_drain(t.pfd, g_pb, sizeof g_pb, 50);
    struct fr_at d = frame_in(g_pb, n, FR_DATA, 1, 0);
    check("ttd: as DATA on the stream", 1, d.found && d.len == 4 && !memcmp(g_pb + d.body, "ping", 4));
    pw(t.pfd, FR_DATA, 0, 1, "pong", 4);
    ttd_turn(&t);
    unsigned char b[64];
    const unsigned char *at = NULL;
    size_t got = 0;
    check("ttd: the node's bytes are read", 0, tt_dialer.read(&g_tts[1], b, sizeof b, &at, &got));
    check("ttd: all of them", 1, got == 4 && !memcmp(at, "pong", 4));
    check("ttd: FIN finishes", SEND_OK, tt_dialer.finish(&t.n, &g_tts[1]));
    check("ttd: the LAN side ends in the same turn", 1, tt_dialer.read(&g_tts[1], b, sizeof b, &at, &got));
    tt_mux.pass(t.now, MUXP_LATE);
    n = peer_drain(t.pfd, g_pb, sizeof g_pb, 50);
    struct fr_at r = frame_in(g_pb, n, FR_RST_STREAM, 1, 0);
    check("ttd: FIN is RST_STREAM NO_ERROR", 1, r.found && r.len == 4 && !memcmp(g_pb + r.body, "\0\0\0\0", 4));
    struct flow_key uk;
    memset(&uk, 0, sizeof uk);
    uk.dport = 443;
    tt_dialer.clear(&g_tts[7]);
    check("ttd: a UDP flow opens", 0, tt_dialer.flow_open(&t.n, &g_tts[7], &uk, 1, 0));
    check("ttd: UDP takes no name", -1, tt_dialer.set_host(&g_tts[7], "example.com"));
    check("ttd: and the pool is told so", DC_NO_UDP_NAME, tt_dialer.caps & DC_NO_UDP_NAME);
    tt_dialer.clear(&g_tts[7]);
    check("ttd: set_host puts the name in :authority", XA_WAIT, ttd_flow(&t, 3, "example.com"));
    tt_mux.pass(t.now, MUXP_LATE);
    n = peer_drain(t.pfd, g_pb, sizeof g_pb, 50);
    check("ttd: on the same session", 1, g_ttsub_n);
    check("ttd: decodes", 0, ttd_headers(n, 5, &h));
    check_str("ttd: the name", ":authority: example.com:443", h.f[1]);
    ttd_done(&t);
}

static void t_ttd_statuses(void) {
    struct ttd t;
    ttd_node(&t);
    ttd_flow(&t, 1, NULL);
    ttd_flow(&t, 2, NULL);
    ttd_dial(&t);
    tt_mux.pass(t.now, MUXP_LATE);
    peer_drain(t.pfd, g_pb, sizeof g_pb, 50);
    static const unsigned char st502[] = { 0x08, 0x03, '5', '0', '2', 0x40, 0x09, 'x', '-', 'w', 'a', 'r', 'n', 'i',
                                           'n', 'g', 0x03, '3', '0', '1' };
    pw(t.pfd, FR_HEADERS, FLAG_END_HEADERS, 3, st502, sizeof st502);
    ttd_turn(&t);
    check("ttd: 502 ends the flow", H2_ESTATUS, wake_rc(2, XW_DONE));
    check_str("ttd: X-Warning 301 reads as unreachable", "destination unreachable",
              tt_dialer.why(&g_tts[2], H2_ESTATUS));
    check("ttd: the other flow still waits", 12345, wake_rc(1, XW_DONE));
    static const unsigned char st407[] = { 0x08, 0x03, '4', '0', '7' };
    pw(t.pfd, FR_HEADERS, FLAG_END_HEADERS, 1, st407, sizeof st407);
    ttd_turn(&t);
    check("ttd: 407 ends the flow", H2_ESTATUS, wake_rc(1, XW_DONE));
    check_str("ttd: as authentication or connection limit", "authentication or connection limit",
              tt_dialer.why(&g_tts[1], H2_ESTATUS));
    check("ttd: 407 reaches the node's health once", 1, g_ttseen_n);
    check("ttd: as TT_EAUTH", TT_EAUTH, g_ttseen_rc);
    check("ttd: a new flow is not put on that session", XA_WAIT, ttd_flow(&t, 4, NULL));
    check("ttd: it gets a session of its own", 2, g_ttsub_n);
    ttd_done(&t);
}

static void t_ttd_deadline_and_death(void) {
    struct ttd t;
    ttd_node(&t);
    ttd_flow(&t, 1, NULL);
    ttd_dial(&t);
    tt_mux.pass(t.now, MUXP_LATE);
    peer_drain(t.pfd, g_pb, sizeof g_pb, 50);
    t.now += 1999;
    tt_mux.pass(t.now, MUXP_LATE);
    check("ttd: before the deadline the flow waits", 12345, wake_rc(1, XW_DONE));
    t.now += 1;
    tt_mux.pass(t.now, MUXP_LATE);
    check("ttd: a server that never answers ends the flow at the deadline", TT_ETIME, wake_rc(1, XW_DONE));
    size_t n = peer_drain(t.pfd, g_pb, sizeof g_pb, 50);
    check("ttd: and its stream is cancelled", 1, frame_in(g_pb, n, FR_RST_STREAM, 1, 0).found);
    g_wk_n = 0;
    ttd_flow(&t, 2, NULL);
    pw(t.pfd, FR_HEADERS, FLAG_END_HEADERS, 5, ST200, 1);
    ttd_turn(&t);
    check("ttd: the next flow opens", 0, wake_rc(2, XW_DONE));
    close(t.pfd);
    t.pfd = -1;
    ttd_turn(&t);
    check("ttd: session death cuts an open flow as 1", 1, tt_mux.cut(&g_tts[2]));
    ttd_done(&t);
}

static int ttd_dial_k(struct ttd *t, int k) {
    if (k >= g_ttsub_n) return -1;
    tt_mux.dial(&t->n, g_ttsub[k], 3);
    int fd = accept(t->lfd, NULL, NULL);
    unsigned char pre[128];
    if (fd >= 0) peer_drain(fd, pre, sizeof pre, 30);
    __atomic_store_n(g_ttdone[k], 1, __ATOMIC_RELEASE);
    g_ttdialed[k] = 1;
    tt_mux.pass(t->now, MUXP_EARLY);
    return fd;
}

static void t_ttd_sessions(void) {
    struct ttd t;
    ttd_node(&t);
    for (int i = 0; i < 8; i++) ttd_flow(&t, i, NULL);
    check("ttd: 8 flows on one session", 1, g_ttsub_n);
    ttd_flow(&t, 8, NULL);
    check("ttd: the 9th opens a second session", 2, g_ttsub_n);
    for (int i = 9; i < 24; i++) ttd_flow(&t, i, NULL);
    check("ttd: 24 flows on 3 sessions", 3, g_ttsub_n);
    ttd_flow(&t, 24, NULL);
    check("ttd: no 4th session", 3, g_ttsub_n);
    check("ttd: the 25th goes to the least loaded", 1, g_tts[24].li == g_tts[0].li);
    check("ttd: each session its own", 1, g_tts[0].li != g_tts[8].li && g_tts[8].li != g_tts[16].li);
    ttd_done(&t);
}

static void t_ttd_stream_limit(void) {
    struct ttd t;
    ttd_node(&t);
    for (int i = 0; i < 128; i++) ttd_flow(&t, i, NULL);
    for (int i = 0; i < 173; i++) {
        struct flow_key k;
        memset(&k, 0, sizeof k);
        k.dst.b[0] = 1;
        k.dport = 443;
        static struct tt_sess more[173];
        tt_dialer.clear(&more[i]);
        tt_dialer.flow_open(&t.n, &more[i], &k, 0, 0);
        struct xc_ref r = { &t.n, 0, 0 };
        tt_mux.attach(&t.n, &more[i], (uint16_t)(128 + i), &r);
    }
    check("ttd: 301 flows on 3 sessions", 3, g_ttsub_n);
    int fd[3], ok = 1, total = 0, big = -1;
    for (int k = 0; k < 3; k++) fd[k] = ttd_dial_k(&t, k);
    tt_mux.pass(t.now, MUXP_LATE);
    for (int k = 0; k < 3; k++) {
        size_t n = peer_drain(fd[k], g_pb, sizeof g_pb, 100);
        int c = ttd_count(n, FR_HEADERS);
        ok &= c <= 100;
        total += c;
        if (c == 100 && big < 0 && frame_in(g_pb, n, FR_HEADERS, 199, 0).found) big = k;
    }
    check("ttd: no session opens over 100 before the server's SETTINGS", 1, ok);
    check("ttd: 300 open, one waits", 300, total);
    static const unsigned char set[6] = { 0x00, 0x03, 0x00, 0x00, 0x03, 0xe8 };
    for (int k = 0; k < 3; k++) pw(fd[k], FR_SETTINGS, 0, 0, set, 6);
    for (unsigned i = 0; i < 3; i++) tt_mux.event(i, EPOLLIN);
    tt_mux.pass(t.now, MUXP_LATE);
    int opened = 0;
    for (int k = 0; k < 3; k++) {
        size_t n = peer_drain(fd[k], g_pb, sizeof g_pb, 100);
        opened += ttd_count(n, FR_HEADERS);
    }
    check("ttd: on the server's SETTINGS the waiting flow and each deferred _check open", 4, opened);
    for (int k = 0; k < 3; k++) if (fd[k] >= 0) close(fd[k]);
    ttd_done(&t);
}

static void t_ttd_goaway_and_udp(void) {
    struct ttd t;
    ttd_node(&t);
    ttd_flow(&t, 1, NULL);
    ttd_dial(&t);
    tt_mux.pass(t.now, MUXP_LATE);
    peer_drain(t.pfd, g_pb, sizeof g_pb, 100);
    unsigned char ga[8] = { 0, 0, 0, 0, 0, 0, 0, 0x64 };
    pw(t.pfd, FR_GOAWAY, 0, 0, ga, 8);
    ttd_turn(&t);
    check("ttd: GOAWAY 0x64 reaches the node's health as authentication", TT_EAUTH, g_ttseen_rc);
    ttd_flow(&t, 2, NULL);
    check("ttd: and the next flow gets a new session", 2, g_ttsub_n);
    ttd_done(&t);
}

struct ttp { int lfd, status, sent_data; unsigned char got[4096]; size_t got_n; };

static void *ttp_run(void *a) {
    struct ttp *p = a;
    int fd = accept(p->lfd, NULL, NULL);
    if (fd < 0) return NULL;
    p->got_n = peer_drain(fd, p->got, sizeof p->got, 300);
    pw(fd, FR_SETTINGS, 0, 0, NULL, 0);
    if (p->status == 200) pw(fd, FR_HEADERS, FLAG_END_HEADERS, 1, ST200, 1);
    else if (p->status == 407) pw(fd, FR_HEADERS, FLAG_END_HEADERS, 1, "\x08\x03" "407", 5);
    if (p->status == 200) {
        unsigned char b[4096];
        size_t n = peer_drain(fd, b, sizeof b, 500);
        p->sent_data = frame_in(b, n, FR_DATA, 1, 0).found;
        pw(fd, FR_DATA, 0, 1, "HTTP/1.1 301", 12);
    }
    peer_drain(fd, p->got + p->got_n, sizeof p->got - p->got_n, 300);
    close(fd);
    return NULL;
}

static int ttp_probe(int status, char *why, size_t wn, int *hs, int *ttfb, struct ttp *p) {
    struct ttd t;
    ttd_node(&t);
    memset(p, 0, sizeof *p);
    p->lfd = t.lfd;
    p->status = status;
    pthread_t th;
    pthread_create(&th, NULL, ttp_run, p);
    int rc = tt_probe_timed(&t.n, 2, why, wn, hs, ttfb);
    pthread_join(th, NULL);
    ttd_done(&t);
    return rc;
}

static void t_ttd_probe(void) {
    struct ttp p;
    char why[256];
    int hs = -1, ttfb = -1;
    check("ttd probe: a node answering 200 and data passes", 0, ttp_probe(200, why, sizeof why, &hs, &ttfb, &p));
    check("ttd probe: the GET went through the CONNECT", 1, p.sent_data);
    check("ttd probe: timings measured", 1, hs >= 0 && ttfb >= 0);
    check("ttd probe: 407 fails as authentication", TT_EAUTH, ttp_probe(407, why, sizeof why, NULL, NULL, &p));
    check_str("ttd probe: with the reason", "authentication or connection limit", why);
}


struct tsv { int lfd, status, relay; struct svp sv; };

static void tsv_pump(int fd, int peer) {
    static unsigned char in[65536];
    size_t in_n = 0;
    unsigned char b[16384];
    for (;;) {
        struct pollfd p[2] = { { .fd = fd, .events = POLLIN }, { .fd = peer, .events = POLLIN } };
        if (poll(p, 2, 5000) <= 0) return;
        if (p[1].revents & (POLLIN | POLLHUP)) {
            ssize_t r = read(peer, b, sizeof b);
            if (r <= 0) {
                pw(fd, FR_DATA, FLAG_END_STREAM, 1, NULL, 0);
                return;
            }
            pw(fd, FR_DATA, 0, 1, b, (uint32_t)r);
        }
        if (p[0].revents & (POLLIN | POLLHUP)) {
            ssize_t r = read(fd, in + in_n, sizeof in - in_n);
            if (r <= 0) return;
            in_n += (size_t)r;
            size_t at = 0;
            while (in_n - at >= 9) {
                uint32_t len = (uint32_t)in[at] << 16 | (uint32_t)in[at + 1] << 8 | in[at + 2];
                if (in_n - at < 9 + len) break;
                uint32_t sid = be32(in + at + 5) & 0x7fffffffu;
                if (in[at + 3] == FR_DATA && sid == 1 && len && send(peer, in + at + 9, len, MSG_NOSIGNAL) < 0) return;
                at += 9 + len;
            }
            memmove(in, in + at, in_n - at);
            in_n -= at;
        }
    }
}

static void *tsv_run(void *a) {
    struct tsv *p = a;
    struct pollfd pl = { .fd = p->lfd, .events = POLLIN };
    if (poll(&pl, 1, 4000) <= 0) return NULL;
    int fd = accept(p->lfd, NULL, NULL);
    if (fd < 0) return NULL;
    unsigned char b[4096];
    peer_drain(fd, b, sizeof b, 300);
    pw(fd, FR_SETTINGS, 0, 0, NULL, 0);
    char st[6] = { 0x08, 0x03 };
    if (p->status == 200) pw(fd, FR_HEADERS, FLAG_END_HEADERS, 1, ST200, 1);
    else {
        snprintf(st + 2, 4, "%d", p->status);
        pw(fd, FR_HEADERS, FLAG_END_HEADERS, 1, st, 5);
    }
    if (p->status == 200 && p->relay) tsv_pump(fd, p->sv.peer);
    else peer_drain(fd, b, sizeof b, p->status == 200 ? 5000 : 300);
    close(fd);
    return NULL;
}

static int tsv_get(const char *url, int status, int tls, const char *answer, int timeout_s, int listen, struct tsv *p,
                   int *st, long *ms) {
    struct ttd t;
    ttd_node(&t);
    memset(p, 0, sizeof *p);
    p->lfd = t.lfd;
    p->status = status;
    p->relay = answer != NULL;
    if (p->relay) svp_start(&p->sv, tls, answer);
    pthread_t th;
    if (listen) pthread_create(&th, NULL, tsv_run, p);
    else {
        close(t.lfd);
        t.lfd = -1;
    }
    struct svc_url u;
    char e[128], why[256] = "";
    probe_url_parse(url, &u.t, u.host, u.path, e, sizeof e);
    snprintf(u.url, sizeof u.url, "%s", url);
    *st = -7;
    struct timespec a, b;
    clock_gettime(CLOCK_MONOTONIC, &a);
    int rc = svc_get_with(tt_svc_open, &t.n, &u, timeout_s, st, why, sizeof why);
    clock_gettime(CLOCK_MONOTONIC, &b);
    *ms = (long)(b.tv_sec - a.tv_sec) * 1000 + (b.tv_nsec - a.tv_nsec) / 1000000;
    if (listen) pthread_join(th, NULL);
    if (p->relay) svp_join(&p->sv);
    ttd_done(&t);
    printf("     why: %s\n", why);
    return rc;
}

static void tt_svc_http_403_fails(void) {
    struct tsv p;
    int st;
    long ms;
    int rc = tsv_get("http://" SVP_HOST "/x", 200, 0, "HTTP/1.1 403 Forbidden\r\n\r\n", 3, 1, &p, &st, &ms);
    check("tt svc http 403: fails", 0, rc);
    check("tt svc http 403: the status", 403, st);
    check("tt svc http 403: the service saw the GET", 1, !strncmp(p.sv.req, "GET /x HTTP/1.1\r\nHost: " SVP_HOST "\r\n", 36));
}

static void tt_svc_http_204_passes(void) {
    struct tsv p;
    int st;
    long ms;
    int rc = tsv_get("http://" SVP_HOST ":8080/gen_204", 200, 0, "HTTP/1.1 204 No Content\r\n\r\n", 3, 1, &p, &st, &ms);
    check("tt svc http 204: passes", 1, rc);
    check("tt svc http 204: the status", 204, st);
}

static void tt_svc_https_200_passes(void) {
    struct tsv p;
    int st;
    long ms;
    int rc = tsv_get("https://" SVP_HOST "/p", 200, 1, "HTTP/1.1 200 OK\r\n\r\n", 3, 1, &p, &st, &ms);
    check("tt svc https 200: passes", 1, rc);
    check("tt svc https 200: the status", 200, st);
    check("tt svc https 200: TLS accepted", 1, p.sv.accepted);
    check("tt svc https 200: the GET inside TLS", 1, !strncmp(p.sv.req, "GET /p HTTP/1.1\r\n", 17));
}

static void tt_svc_timeout_fails_with_zero_status(void) {
    struct tsv p;
    int st;
    long ms;
    int rc = tsv_get("http://" SVP_HOST "/", 200, 0, NULL, 1, 1, &p, &st, &ms);
    check("tt svc silent: fails", 0, rc);
    check("tt svc silent: no status", 0, st);
    check("tt svc silent: within the timeout", 1, ms >= 900 && ms < 1600);
}

static void tt_svc_unreachable_fails_with_zero_status(void) {
    struct tsv p;
    int st;
    long ms;
    int rc = tsv_get("http://" SVP_HOST "/", 502, 0, NULL, 3, 1, &p, &st, &ms);
    check("tt svc CONNECT 502: fails", 0, rc);
    check("tt svc CONNECT 502: no status", 0, st);
}

static void tt_svc_dial_fail_minus_one(void) {
    struct tsv p;
    int st;
    long ms;
    check("tt svc nothing listens: -1", -1, tsv_get("http://" SVP_HOST "/", 200, 0, NULL, 2, 0, &p, &st, &ms));
    check("tt svc nothing listens: no status", 0, st);
    check("tt svc 407: -1", -1, tsv_get("http://" SVP_HOST "/", 407, 0, NULL, 2, 1, &p, &st, &ms));
}

static void t_tt_svc(void) {
    if (svp_init() != 0) {
        check("tt svc fixture", 0, -1);
        return;
    }
    tls_set_cert_roots(svp_roots());
    tt_svc_http_403_fails();
    tt_svc_http_204_passes();
    tt_svc_https_200_passes();
    tt_svc_timeout_fails_with_zero_status();
    tt_svc_unreachable_fails_with_zero_status();
    tt_svc_dial_fail_minus_one();
    tls_set_cert_roots(NULL);
    svp_done();
}

struct ttq { int lfd, n, accepted, hold, timeout_s; int status[3]; const char *answer[3]; unsigned char got[3][4096]; size_t got_n[3]; };

static void *ttq_run(void *a) {
    struct ttq *p = a;
    for (int i = 0; i < p->n; i++) {
        struct pollfd pl = { .fd = p->lfd, .events = POLLIN };
        if (poll(&pl, 1, 4000) <= 0) return NULL;
        int fd = accept(p->lfd, NULL, NULL);
        if (fd < 0) return NULL;
        p->accepted++;
        p->got_n[i] = peer_drain(fd, p->got[i], sizeof p->got[i], 300);
        pw(fd, FR_SETTINGS, 0, 0, NULL, 0);
        char st[6] = { 0x08, 0x03 };
        if (p->status[i] == 200) pw(fd, FR_HEADERS, FLAG_END_HEADERS, 1, ST200, 1);
        else {
            snprintf(st + 2, 4, "%d", p->status[i]);
            pw(fd, FR_HEADERS, FLAG_END_HEADERS, 1, st, 5);
        }
        if (p->status[i] == 200) {
            size_t n = peer_drain(fd, p->got[i] + p->got_n[i], sizeof p->got[i] - p->got_n[i], 500);
            p->got_n[i] += n;
            if (p->answer[i]) pw(fd, FR_DATA, 0, 1, p->answer[i], (uint32_t)strlen(p->answer[i]));
        }
        peer_drain(fd, p->got[i] + p->got_n[i], sizeof p->got[i] - p->got_n[i], p->hold ? 5000 : 300);
        close(fd);
    }
    return NULL;
}

static int ttq_probe(const char *url, struct ttq *p, char *why, size_t wn) {
    struct ttd t;
    ttd_node(&t);
    p->lfd = t.lfd;
    p->accepted = 0;
    char e[128];
    probe_url_reset();
    probe_url_set(url, e, sizeof e);
    pthread_t th;
    pthread_create(&th, NULL, ttq_run, p);
    int rc = tt_probe_timed(&t.n, p->timeout_s ? p->timeout_s : 4, why, wn, NULL, NULL);
    pthread_join(th, NULL);
    probe_url_reset();
    ttd_done(&t);
    printf("     why: %s\n", why);
    return rc;
}

static void t_ttd_probe_url(void) {
    static const char url[] = "http://check.test:8080/gen_204";
    static const char get[] = "GET /gen_204 HTTP/1.1\r\nHost: check.test:8080\r\n";
    char why[384];
    struct ttq p;

    memset(&p, 0, sizeof p);
    p.n = 1;
    p.status[0] = 200;
    p.answer[0] = "HTTP/1.1 204 No Content\r\n\r\n";
    check("ttd url 204: passes", 0, ttq_probe(url, &p, why, sizeof why));
    check("ttd url 204: one connection", 1, p.accepted);
    check("ttd url 204: the request asks the URL", 1, memmem(p.got[0], p.got_n[0], get, sizeof get - 1) != NULL);

    memset(&p, 0, sizeof p);
    p.n = 2;
    p.status[0] = p.status[1] = 200;
    p.answer[0] = "HTTP/1.1 200 OK\r\n\r\n";
    p.answer[1] = "HTTP/1.1 301";
    check("ttd url 200, 1.1.1.1 answers: passes", 0, ttq_probe(url, &p, why, sizeof why));
    check("ttd url 200, 1.1.1.1 answers: two connections", 2, p.accepted);
    check("ttd url 200, 1.1.1.1 answers: the reason", 1,
          strstr(why, "gen_204 failed (the check URL answered 200, not 204), 1.1.1.1 answered") != NULL);
    check("ttd url 200, 1.1.1.1 answers: the second asks 1.1.1.1", 1,
          memmem(p.got[1], p.got_n[1], "Host: 1.1.1.1\r\n", 15) != NULL);

    memset(&p, 0, sizeof p);
    p.n = 2;
    p.status[0] = 502;
    p.status[1] = 200;
    p.answer[1] = "HTTP/1.1 301";
    check("ttd url host unreachable, 1.1.1.1 answers: passes", 0, ttq_probe(url, &p, why, sizeof why));
    check("ttd url host unreachable: the reason names the URL", 1, strstr(why, "gen_204 failed (") != NULL);

    memset(&p, 0, sizeof p);
    p.n = 2;
    p.status[0] = 407;
    check("ttd url 407: fails as authentication", TT_EAUTH, ttq_probe(url, &p, why, sizeof why));
    check("ttd url 407: no built-in tried", 1, p.accepted);

    memset(&p, 0, sizeof p);
    p.n = 3;
    p.status[0] = 200;
    p.answer[0] = "HTTP/1.1 200 OK\r\n\r\n";
    p.status[1] = p.status[2] = 502;
    check("ttd url 200, built-ins refused: fails as I/O", H2_EIO, ttq_probe(url, &p, why, sizeof why));
    check("ttd url 200, built-ins refused: three connections", 3, p.accepted);
    check("ttd url 200, built-ins refused: names the URL's answer", 1, strstr(why, "answered 200, not 204") != NULL);

    memset(&p, 0, sizeof p);
    p.n = 3;
    p.hold = 1;
    p.timeout_s = 2;
    p.status[0] = p.status[1] = p.status[2] = 200;
    struct timespec a, b;
    clock_gettime(CLOCK_MONOTONIC, &a);
    int src = ttq_probe(url, &p, why, sizeof why);
    clock_gettime(CLOCK_MONOTONIC, &b);
    long ms = (long)(b.tv_sec - a.tv_sec) * 1000 + (b.tv_nsec - a.tv_nsec) / 1000000;
    check("ttd url and built-ins silent: fails", 1, src != 0);
    check("ttd url and built-ins silent: three connections", 3, p.accepted);
    check("ttd url and built-ins silent: within the timeout", 1, ms < 2600);
}

struct ttc { int lfd, n, accepted, silent, empty, after; const unsigned char *hdr; size_t hdr_n; };

static void *ttc_run(void *a) {
    struct ttc *p = a;
    unsigned char b[4096];
    for (int i = 0; i < p->n; i++) {
        struct pollfd pl = { .fd = p->lfd, .events = POLLIN };
        if (poll(&pl, 1, 4000) <= 0) return NULL;
        int fd = accept(p->lfd, NULL, NULL);
        if (fd < 0) return NULL;
        p->accepted++;
        peer_drain(fd, b, sizeof b, 300);
        pw(fd, FR_SETTINGS, 0, 0, NULL, 0);
        if (p->empty || p->after) pw(fd, FR_HEADERS, FLAG_END_HEADERS, 1, ST200, 1);
        if (p->after) {
            peer_drain(fd, b, sizeof b, 300);
            static const unsigned char err2[4] = { 0, 0, 0, 2 };
            static const unsigned char ga[8] = { 0, 0, 0, 0, 0, 0, 0, 2 };
            if (p->after == 1) pw(fd, FR_RST_STREAM, 0, 1, err2, 4);
            else pw(fd, FR_GOAWAY, 0, 0, ga, 8);
        } else if (p->empty) {
        } else if (!p->silent) pw(fd, FR_HEADERS, FLAG_END_HEADERS, 1, p->hdr, (uint32_t)p->hdr_n);
        peer_drain(fd, b, sizeof b, p->silent || p->empty ? 5000 : 300);
        close(fd);
    }
    return NULL;
}

static int ttc_probe(struct ttc *p, char *why, size_t wn, struct ck *k) {
    struct ttd t;
    ttd_node(&t);
    p->lfd = t.lfd;
    p->accepted = 0;
    pthread_t th;
    pthread_create(&th, NULL, ttc_run, p);
    memset(k, 0x5a, sizeof *k);
    ck_clear();
    int rc = tt_probe_timed(&t.n, 2, why, wn, NULL, NULL);
    ck_get(k);
    pthread_join(th, NULL);
    ttd_done(&t);
    return rc;
}

static void t_ttd_probe_codes(void) {
    char why[256];
    struct ck k;
    struct ttc p;
    static const unsigned char st407[] = { 0x08, 0x03, '4', '0', '7' };
    static const unsigned char st403[] = { 0x08, 0x03, '4', '0', '3' };
    static const unsigned char st502[] = { 0x08, 0x03, '5', '0', '2', 0x40, 0x09, 'x', '-', 'w', 'a', 'r', 'n', 'i',
                                           'n', 'g', 0x03, '3', '0', '1' };
    memset(&p, 0, sizeof p);
    p.n = 1;
    p.hdr = st407;
    p.hdr_n = sizeof st407;
    check("ttd code 407: fails", TT_EAUTH, ttc_probe(&p, why, sizeof why, &k));
    check_str("ttd code 407: tt_auth", "tt_auth", ck_name(k.code));
    check_str("ttd code 407: no arg", "", k.arg);
    memset(&p, 0, sizeof p);
    p.n = 2;
    p.hdr = st502;
    p.hdr_n = sizeof st502;
    check("ttd code 502 x-warning 301: fails", H2_ESTATUS, ttc_probe(&p, why, sizeof why, &k));
    check_str("ttd code 502 x-warning 301: target_unreachable", "target_unreachable", ck_name(k.code));
    check_str("ttd code 502 x-warning 301: no arg", "", k.arg);
    static const unsigned char st502b[] = { 0x08, 0x03, '5', '0', '2', 0x40, 0x09, 'x', '-', 'w', 'a', 'r', 'n', 'i',
                                            'n', 'g', 0x03, '3', '0', '2' };
    memset(&p, 0, sizeof p);
    p.n = 2;
    p.hdr = st502b;
    p.hdr_n = sizeof st502b;
    check("ttd code 502 x-warning 302: fails", H2_ESTATUS, ttc_probe(&p, why, sizeof why, &k));
    check_str("ttd code 502 x-warning 302: target_unreachable", "target_unreachable", ck_name(k.code));
    memset(&p, 0, sizeof p);
    p.n = 2;
    p.hdr = st502;
    p.hdr_n = 5;
    check("ttd code 502 without x-warning: fails", H2_ESTATUS, ttc_probe(&p, why, sizeof why, &k));
    check_str("ttd code 502 without x-warning: h2_status", "h2_status", ck_name(k.code));
    check_str("ttd code 502 without x-warning: arg", "502", k.arg);
    memset(&p, 0, sizeof p);
    p.n = 2;
    p.hdr = st403;
    p.hdr_n = sizeof st403;
    check("ttd code 403: fails", H2_ESTATUS, ttc_probe(&p, why, sizeof why, &k));
    check_str("ttd code 403: h2_status", "h2_status", ck_name(k.code));
    check_str("ttd code 403: arg", "403", k.arg);
    memset(&p, 0, sizeof p);
    p.n = 2;
    p.silent = 1;
    check("ttd code no CONNECT answer: fails", TT_ETIME, ttc_probe(&p, why, sizeof why, &k));
    check_str("ttd code no CONNECT answer: tt_connect_timeout", "tt_connect_timeout", ck_name(k.code));
    memset(&p, 0, sizeof p);
    p.n = 2;
    p.empty = 1;
    check("ttd code 200 with no body: fails", 1, ttc_probe(&p, why, sizeof why, &k) != 0);
    check_str("ttd code 200 with no body: target_no_data", "target_no_data", ck_name(k.code));
    check_str("ttd code 200 with no body: why", "the target sent no data through the node", why);
    memset(&p, 0, sizeof p);
    p.n = 2;
    p.after = 1;
    check("ttd code reset after 200: fails", 1, ttc_probe(&p, why, sizeof why, &k) != 0);
    printf("     why: %s\n", why);
    check_str("ttd code reset after 200: h2", "h2", ck_name(k.code));
    memset(&p, 0, sizeof p);
    p.n = 2;
    p.after = 2;
    check("ttd code goaway after 200: fails", 1, ttc_probe(&p, why, sizeof why, &k) != 0);
    printf("     why: %s\n", why);
    check_str("ttd code goaway after 200: closed", "closed", ck_name(k.code));
}

static int g_tt_shared;

static int ttd_uflow(struct ttd *t, int i, uint16_t sport, int v6, uint16_t dport) {
    struct flow_key k;
    memset(&k, 0, sizeof k);
    if (v6) {
        static const unsigned char d6[16] = { 0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1 };
        memcpy(k.dst.b, d6, 16);
        k.v6 = 1;
    } else {
        k.dst.b[0] = 1;
        k.dst.b[1] = 2;
        k.dst.b[2] = 3;
        k.dst.b[3] = 4;
    }
    k.sport = sport;
    k.dport = dport;
    k.proto = 17;
    k.shared = (uint8_t)g_tt_shared;
    tt_dialer.clear(&g_tts[i]);
    if (tt_dialer.flow_open(&t->n, &g_tts[i], &k, 1, 0)) return -1;
    struct xc_ref r = { &t->n, 0, 0 };
    return tt_mux.attach(&t->n, &g_tts[i], (uint16_t)i, &r);
}

static size_t ttd_sframe(unsigned char *o, uint16_t sport, uint16_t dport, const void *pay, size_t n, uint32_t len) {
    if (!len) len = (uint32_t)(36 + n);
    o[0] = (unsigned char)(len >> 24);
    o[1] = (unsigned char)(len >> 16);
    o[2] = (unsigned char)(len >> 8);
    o[3] = (unsigned char)len;
    memset(o + 4, 0, 36);
    o[16] = 1;
    o[17] = 2;
    o[18] = 3;
    o[19] = 4;
    o[20] = (unsigned char)(sport >> 8);
    o[21] = (unsigned char)sport;
    o[34] = 203;
    o[35] = 0;
    o[36] = 113;
    o[37] = 9;
    o[38] = (unsigned char)(dport >> 8);
    o[39] = (unsigned char)dport;
    if (n) memcpy(o + 40, pay, n);
    return 40 + n;
}

static char g_ttgot[8192];
static size_t g_ttgot_n;
static const void *g_ttsess;
static struct { int has; uint8_t v6; uint16_t port; union fk_addr a; } g_ttsnd;

static int ttd_emit(void *arg, const unsigned char *p, size_t n) {
    (void)arg;
    memset(&g_ttsnd, 0, sizeof g_ttsnd);
    if (g_ttsess && tt_dialer.sender) {
        memset(&g_ttsnd.a, 0xee, sizeof g_ttsnd.a);
        g_ttsnd.has = tt_dialer.sender(g_ttsess, &g_ttsnd.a, &g_ttsnd.v6, &g_ttsnd.port);
    }
    if (n > sizeof g_ttgot) return -1;
    memcpy(g_ttgot, p, n);
    g_ttgot_n = n;
    return 0;
}

static int ttd_uread(int i, char *out, size_t cap) {
    unsigned char b[64];
    const unsigned char *at = NULL;
    size_t got = 0;
    int rc = tt_dialer.read(&g_tts[i], b, sizeof b, &at, &got);
    if (rc) return -1;
    if (!got && !g_tts[i].qh) return 0;
    g_ttgot_n = 0;
    g_ttsess = &g_tts[i];
    tt_dialer.deliver(NULL, &g_tts[i], 1, at, got, ttd_emit, NULL);
    snprintf(out, cap, "%.*s", (int)g_ttgot_n, g_ttgot);
    return 1;
}

static void t_ttdu_frames(void) {
    struct ttd t;
    ttd_node(&t);
    check("ttdu: a UDP flow waits for its session", XA_WAIT, ttd_uflow(&t, 1, 5000, 0, 53));
    ttd_dial(&t);
    check("ttdu: woken with 0 when the session comes up", 0, wake_rc(1, XW_DONE));
    tt_mux.pass(t.now, MUXP_LATE);
    size_t n = peer_drain(t.pfd, g_pb, sizeof g_pb, 50);
    struct hfl h;
    check("ttdu: the _udp2 request decodes", 0, ttd_headers(n, 1, &h));
    check_str("ttdu: :authority _udp2", ":authority: _udp2", h.f[1]);
    check_str("ttdu: user-agent Linux _udp2", "user-agent: Linux _udp2", h.f[2]);
    check_str("ttdu: credentials", "proxy-authorization: Basic dTpw", h.f[3]);
    unsigned char fb[256];
    size_t fn = tt_dialer.dgram_frame(&t.n, &g_tts[1], (const unsigned char *)"hey", 3, fb, sizeof fb);
    static const unsigned char want4[] = { 0, 0, 0, 58, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 203, 0, 113, 9, 0x13, 0x88,
                                           0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 2, 3, 4, 0, 53, 18,
                                           't', 'r', 'u', 's', 't', 't', 'u', 'n', 'n', 'e', 'l', '_', 'c', 'l', 'i', 'e',
                                           'n', 't', 'h', 'e', 'y' };
    check("ttdu: an IPv4 frame byte for byte", 1, fn == sizeof want4 && !memcmp(fb, want4, fn));
    check("ttdu: a datagram goes out before any status", SEND_OK, tt_dialer.send(&t.n, &g_tts[1], NULL, 1, fb, fn));
    tt_mux.pass(t.now, MUXP_LATE);
    n = peer_drain(t.pfd, g_pb, sizeof g_pb, 50);
    struct fr_at d = frame_in(g_pb, n, FR_DATA, 1, 0);
    check("ttdu: as DATA on _udp2", 1, d.found && d.len == fn && !memcmp(g_pb + d.body, fb, fn));
    check("ttdu: a second flow is ready at once", XA_READY, ttd_uflow(&t, 2, 5001, 0, 53));
    check("ttdu: a v6 flow too", XA_READY, ttd_uflow(&t, 3, 5002, 1, 53));
    tt_mux.pass(t.now, MUXP_LATE);
    n = peer_drain(t.pfd, g_pb, sizeof g_pb, 50);
    check("ttdu: on the same _udp2", 0, frame_in(g_pb, n, FR_HEADERS, 3, 0).found);
    fn = tt_dialer.dgram_frame(&t.n, &g_tts[3], (const unsigned char *)"v6", 2, fb, sizeof fb);
    static const unsigned char src6[16] = { 0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 203, 0, 113, 9 };
    static const unsigned char dst6[16] = { 0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1 };
    check("ttdu: an IPv6 frame carries both addresses whole", 1,
          fn == 41 + 18 + 2 && !memcmp(fb + 4, src6, 16) && !memcmp(fb + 22, dst6, 16));
    pw(t.pfd, FR_HEADERS, FLAG_END_HEADERS, 1, ST200, 1);
    unsigned char sf[9000];
    size_t a = ttd_sframe(sf, 53, 5000, "ans1", 4, 0);
    pw(t.pfd, FR_DATA, 0, 1, sf, 10);
    pw(t.pfd, FR_DATA, 0, 1, sf + 10, 25);
    pw(t.pfd, FR_DATA, 0, 1, sf + 35, (uint32_t)(a - 35));
    size_t b = ttd_sframe(sf, 53, 5001, "ans2", 4, 0);
    b += ttd_sframe(sf + b, 53, 5000, "ans3", 4, 0);
    pw(t.pfd, FR_DATA, 0, 1, sf, (uint32_t)b);
    ttd_turn(&t);
    char got[64] = "";
    check("ttdu: a frame split over three DATA frames reaches its flow", 1, ttd_uread(1, got, sizeof got));
    check_str("ttdu: whole", "ans1", got);
    check("ttdu: two frames in one DATA frame", 1, ttd_uread(1, got, sizeof got));
    check_str("ttdu: each to its flow", "ans3", got);
    check("ttdu: the other flow's", 1, ttd_uread(2, got, sizeof got) == 1 && !strcmp(got, "ans2"));
    size_t c = ttd_sframe(sf, 53, 5000, NULL, 0, 20);
    c += ttd_sframe(sf + c, 53, 9999, "lost", 4, 0);
    static unsigned char big[5000];
    c += ttd_sframe(sf + c, 53, 5000, big, sizeof big, 0);
    c += ttd_sframe(sf + c, 53, 5000, "after", 5, 0);
    pw(t.pfd, FR_DATA, 0, 1, sf, (uint32_t)c);
    ttd_turn(&t);
    check("ttdu: a short length, an unknown pair and a datagram over 4096 are dropped", 1,
          ttd_uread(1, got, sizeof got) == 1 && !strcmp(got, "after") && !g_tts[1].qh);
    ttd_done(&t);
}

static int tt_sender_of(const void *s) {
    union fk_addr a;
    uint8_t v6;
    uint16_t p;
    return tt_dialer.sender ? tt_dialer.sender(s, &a, &v6, &p) : 0;
}

static size_t ttd_from4(unsigned char *o, const unsigned char ip[4], uint16_t rport, uint16_t wport, const void *pay, size_t n) {
    size_t k = ttd_sframe(o, rport, wport, pay, n, 0);
    memset(o + 4, 0, 16);
    memcpy(o + 16, ip, 4);
    return k;
}

static size_t ttd_from6(unsigned char *o, const unsigned char ip[16], uint16_t rport, uint16_t wport, const void *pay, size_t n) {
    static const unsigned char me6[16] = { 0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 203, 0, 113, 9 };
    size_t k = ttd_sframe(o, rport, wport, pay, n, 0);
    memcpy(o + 4, ip, 16);
    memcpy(o + 22, me6, 16);
    return k;
}

static struct flow_key ttd_key(const char *ip, uint16_t dport) {
    struct flow_key k;
    memset(&k, 0, sizeof k);
    if (inet_pton(AF_INET6, ip, k.dst.b) == 1) k.v6 = 1;
    else inet_pton(AF_INET, ip, k.dst.b);
    k.dport = dport;
    k.proto = 17;
    return k;
}

static int ttd_sent_matches(struct ttd *t, const unsigned char *want, size_t wn) {
    tt_mux.pass(t->now, MUXP_LATE);
    size_t n = peer_drain(t->pfd, g_pb, sizeof g_pb, 50);
    struct fr_at d = frame_in(g_pb, n, FR_DATA, 1, 0);
    return d.found && d.len == wn && !memcmp(g_pb + d.body, want, wn);
}

static void each_datagram_goes_to_its_own_address(void) {
    struct ttd t;
    ttd_node(&t);
    g_tt_shared = 1;
    ttd_uflow(&t, 1, 5000, 0, 53);
    g_tt_shared = 0;
    ttd_dial(&t);
    tt_mux.pass(t.now, MUXP_LATE);
    peer_drain(t.pfd, g_pb, sizeof g_pb, 50);
    unsigned char fb[256], w[256];
    size_t fn = tt_dialer.dgram_frame(&t.n, &g_tts[1], (const unsigned char *)"hey", 3, fb, sizeof fb);
    struct flow_key k1 = ttd_key("1.2.3.4", 53);
    check("own addr: the opening address", SEND_OK, tt_dialer.send(&t.n, &g_tts[1], &k1, 1, fb, fn));
    check("own addr: the frame as built", 1, ttd_sent_matches(&t, fb, fn));
    struct flow_key k2 = ttd_key("5.6.7.8", 443);
    check("own addr: another address", SEND_OK, tt_dialer.send(&t.n, &g_tts[1], &k2, 1, fb, fn));
    memcpy(w, fb, fn);
    memset(w + 22, 0, 12);
    w[34] = 5;
    w[35] = 6;
    w[36] = 7;
    w[37] = 8;
    w[38] = 0x01;
    w[39] = 0xbb;
    check("own addr: the destination of its key, the rest as built", 1, ttd_sent_matches(&t, w, fn));
    check("own addr: the caller's frame is untouched", 1, fb[22 + 15] == 4 && fb[39] == 53);
    check("own addr: an unshared flow ready", XA_READY, ttd_uflow(&t, 2, 5001, 0, 53));
    unsigned char fu[256];
    size_t un = tt_dialer.dgram_frame(&t.n, &g_tts[2], (const unsigned char *)"u", 1, fu, sizeof fu);
    check("own addr: an unshared send with another key", SEND_OK, tt_dialer.send(&t.n, &g_tts[2], &k2, 1, fu, un));
    check("own addr: goes as framed", 1, ttd_sent_matches(&t, fu, un));
    g_tt_shared = 1;
    ttd_uflow(&t, 3, 5002, 1, 53);
    g_tt_shared = 0;
    unsigned char f6[256], w6[256];
    size_t n6 = tt_dialer.dgram_frame(&t.n, &g_tts[3], (const unsigned char *)"v6", 2, f6, sizeof f6);
    struct flow_key k6 = ttd_key("2001:db8::5", 8443);
    check("own addr: a v6 destination", SEND_OK, tt_dialer.send(&t.n, &g_tts[3], &k6, 1, f6, n6));
    memcpy(w6, f6, n6);
    inet_pton(AF_INET6, "2001:db8::5", w6 + 22);
    w6[38] = 0x20;
    w6[39] = 0xfb;
    check("own addr: all sixteen bytes and the port", 1, ttd_sent_matches(&t, w6, n6));
    ttd_done(&t);
}

static void each_queued_answer_keeps_its_sender(void) {
    struct ttd t;
    ttd_node(&t);
    g_tt_shared = 1;
    ttd_uflow(&t, 1, 5000, 0, 53);
    ttd_uflow(&t, 2, 5002, 1, 53);
    g_tt_shared = 0;
    ttd_dial(&t);
    tt_mux.pass(t.now, MUXP_LATE);
    peer_drain(t.pfd, g_pb, sizeof g_pb, 50);
    pw(t.pfd, FR_HEADERS, FLAG_END_HEADERS, 1, ST200, 1);
    static const unsigned char a1[4] = { 1, 2, 3, 4 }, a2[4] = { 5, 6, 7, 8 };
    static const unsigned char b1[16] = { 0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 7 };
    static const unsigned char b2[16] = { 0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 8 };
    unsigned char sf[512];
    size_t c = ttd_from4(sf, a1, 53, 5000, "one", 3);
    c += ttd_from4(sf + c, a2, 443, 5000, "two", 3);
    c += ttd_from6(sf + c, b1, 5353, 5002, "six", 3);
    c += ttd_from6(sf + c, b2, 99, 5002, "eig", 3);
    pw(t.pfd, FR_DATA, 0, 1, sf, (uint32_t)c);
    ttd_turn(&t);
    char got[16] = "";
    check("sender: none before a delivery", 0, tt_sender_of(&g_tts[1]));
    union fk_addr w;
    memset(&w, 0, sizeof w);
    memcpy(w.b, a1, 4);
    check("sender: first read", 1, ttd_uread(1, got, sizeof got));
    check_str("sender: first data", "one", got);
    check("sender: first is 1.2.3.4:53", 1, g_ttsnd.has && !g_ttsnd.v6 && g_ttsnd.port == 53 && !memcmp(g_ttsnd.a.b, w.b, 16));
    memcpy(w.b, a2, 4);
    check("sender: second read", 1, ttd_uread(1, got, sizeof got));
    check_str("sender: second data", "two", got);
    check("sender: second is 5.6.7.8:443", 1, g_ttsnd.has && !g_ttsnd.v6 && g_ttsnd.port == 443 && !memcmp(g_ttsnd.a.b, w.b, 16));
    check("sender: v6 first read", 1, ttd_uread(2, got, sizeof got));
    check("sender: v6 first is [2001:db8::7]:5353", 1, g_ttsnd.has && g_ttsnd.v6 && g_ttsnd.port == 5353 && !memcmp(g_ttsnd.a.b, b1, 16));
    check("sender: v6 second read", 1, ttd_uread(2, got, sizeof got));
    check_str("sender: v6 second data", "eig", got);
    check("sender: v6 second is [2001:db8::8]:99", 1, g_ttsnd.has && g_ttsnd.v6 && g_ttsnd.port == 99 && !memcmp(g_ttsnd.a.b, b2, 16));
    check("sender: none after the delivery", 0, tt_sender_of(&g_tts[2]));
    ttd_done(&t);
}

static void a_shared_flow_takes_answers_from_any_address(void) {
    struct ttd t;
    ttd_node(&t);
    g_tt_shared = 1;
    ttd_uflow(&t, 1, 5000, 0, 53);
    g_tt_shared = 0;
    ttd_uflow(&t, 2, 5001, 0, 53);
    ttd_dial(&t);
    tt_mux.pass(t.now, MUXP_LATE);
    peer_drain(t.pfd, g_pb, sizeof g_pb, 50);
    pw(t.pfd, FR_HEADERS, FLAG_END_HEADERS, 1, ST200, 1);
    static const unsigned char other[4] = { 9, 9, 9, 9 };
    unsigned char sf[512];
    size_t c = ttd_from4(sf, other, 1234, 5000, "any", 3);
    c += ttd_from4(sf + c, other, 1234, 5001, "no", 2);
    c += ttd_from4(sf + c, other, 1234, 5999, "lost", 4);
    pw(t.pfd, FR_DATA, 0, 1, sf, (uint32_t)c);
    ttd_turn(&t);
    char got[16] = "";
    check("any addr: the shared flow reads an answer from a stranger", 1, ttd_uread(1, got, sizeof got));
    check_str("any addr: whole", "any", got);
    check("any addr: the unshared flow still needs its own sender", 0, ttd_uread(2, got, sizeof got));
    static const unsigned char own[4] = { 1, 2, 3, 4 };
    c = ttd_from4(sf, own, 53, 5001, "yes", 3);
    pw(t.pfd, FR_DATA, 0, 1, sf, (uint32_t)c);
    ttd_turn(&t);
    check("any addr: the unshared flow reads its own", 1, ttd_uread(2, got, sizeof got));

    g_tt_shared = 1;
    ttd_uflow(&t, 3, 5100, 0, 53);
    g_tt_shared = 0;
    ttd_uflow(&t, 4, 5101, 0, 53);
    g_tts[4].wport = 5100;
    c = ttd_from4(sf, own, 53, 5100, "exact", 5);
    pw(t.pfd, FR_DATA, 0, 1, sf, (uint32_t)c);
    ttd_turn(&t);
    check("any addr: the exact flow wins over the shared one", 1, g_tts[4].qn == 1 && g_tts[3].qn == 0);
    c = ttd_from4(sf, other, 7, 5100, "rest", 4);
    pw(t.pfd, FR_DATA, 0, 1, sf, (uint32_t)c);
    ttd_turn(&t);
    check("any addr: another sender goes to the shared one", 1, g_tts[4].qn == 1 && g_tts[3].qn == 1);

    g_tt_shared = 1;
    ttd_uflow(&t, 5, 5200, 0, 53);
    g_tt_shared = 0;
    g_tts[5].wport = 5300;
    ttd_uflow(&t, 6, 5201, 0, 53);
    g_tts[6].wport = 5300;
    g_tt_shared = 1;
    ttd_uflow(&t, 7, 5202, 0, 53);
    g_tt_shared = 0;
    g_tts[7].wport = 5300;
    c = ttd_from4(sf, own, 53, 5300, "exact2", 6);
    pw(t.pfd, FR_DATA, 0, 1, sf, (uint32_t)c);
    ttd_turn(&t);
    check("any addr: the exact flow wins whatever the list order", 1, g_tts[6].qn == 1 && g_tts[5].qn == 0 && g_tts[7].qn == 0);
    static const unsigned char b6[16] = { 0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 7 };
    c = ttd_from6(sf, b6, 53, 5000, "v6", 2);
    pw(t.pfd, FR_DATA, 0, 1, sf, (uint32_t)c);
    ttd_turn(&t);
    check("any addr: an IPv6 answer does not reach an IPv4 shared flow", 0, ttd_uread(1, got, sizeof got));
    check("any addr: nothing queued", 0, g_tts[1].qn);
    ttd_done(&t);
}

static void a_mapped_sender_is_ipv4_to_a_shared_flow(void) {
    struct ttd t;
    ttd_node(&t);
    g_tt_shared = 1;
    ttd_uflow(&t, 1, 5000, 0, 53);
    ttd_uflow(&t, 2, 5002, 1, 53);
    g_tt_shared = 0;
    ttd_uflow(&t, 3, 5003, 0, 53);
    ttd_dial(&t);
    tt_mux.pass(t.now, MUXP_LATE);
    peer_drain(t.pfd, g_pb, sizeof g_pb, 50);
    pw(t.pfd, FR_HEADERS, FLAG_END_HEADERS, 1, ST200, 1);
    static const unsigned char m4[4] = { 9, 8, 7, 6 }, own[4] = { 1, 2, 3, 4 };
    unsigned char sf[512];
    size_t c = ttd_from4(sf, m4, 443, 5000, "m4", 2);
    memset(sf + 4, 0, 10);
    sf[14] = 0xff;
    sf[15] = 0xff;
    pw(t.pfd, FR_DATA, 0, 1, sf, (uint32_t)c);
    static const unsigned char mp[16] = { 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 9, 8, 7, 6 };
    c = ttd_from6(sf, mp, 80, 5002, "m6", 2);
    pw(t.pfd, FR_DATA, 0, 1, sf, (uint32_t)c);
    c = ttd_from4(sf, own, 53, 5003, "u4", 2);
    sf[14] = 0xff;
    sf[15] = 0xff;
    pw(t.pfd, FR_DATA, 0, 1, sf, (uint32_t)c);
    ttd_turn(&t);
    char got[16] = "";
    union fk_addr w;
    memset(&w, 0, sizeof w);
    memcpy(w.b, m4, 4);
    check("mapped: a v4 shared flow reads it", 1, ttd_uread(1, got, sizeof got));
    check_str("mapped: v4 data", "m4", got);
    check("mapped: v4 sender is 9.8.7.6:443", 1, g_ttsnd.has && !g_ttsnd.v6 && g_ttsnd.port == 443 && !memcmp(g_ttsnd.a.b, w.b, 16));
    check("mapped: a v6 shared flow reads it", 1, ttd_uread(2, got, sizeof got));
    check_str("mapped: v6 data", "m6", got);
    check("mapped: v6 sender is 9.8.7.6:80 as IPv4", 1, g_ttsnd.has && !g_ttsnd.v6 && g_ttsnd.port == 80 && !memcmp(g_ttsnd.a.b, w.b, 16));
    check("mapped: an unshared flow does not take it", 0, ttd_uread(3, got, sizeof got));
    c = ttd_from4(sf, m4, 0, 5000, "p0", 2);
    pw(t.pfd, FR_DATA, 0, 1, sf, (uint32_t)c);
    ttd_turn(&t);
    check("mapped: port 0 still delivers", 1, ttd_uread(1, got, sizeof got));
    check_str("mapped: port 0 data", "p0", got);
    check("mapped: port 0 is no sender", 0, g_ttsnd.has);
    ttd_done(&t);
}

static void a_shared_send_keeps_big_datagrams_and_its_family(void) {
    struct ttd t;
    ttd_node(&t);
    g_tt_shared = 1;
    ttd_uflow(&t, 1, 5000, 0, 53);
    ttd_uflow(&t, 2, 5002, 1, 53);
    g_tt_shared = 0;
    ttd_dial(&t);
    tt_mux.pass(t.now, MUXP_LATE);
    peer_drain(t.pfd, g_pb, sizeof g_pb, 50);
    static unsigned char big[4096], fb[4096 + 128], w[4096 + 128];
    memset(big, 'z', sizeof big);
    size_t fn = tt_dialer.dgram_frame(&t.n, &g_tts[1], big, sizeof big, fb, sizeof fb);
    struct flow_key k = ttd_key("5.6.7.8", 443);
    check("big: a 4096-byte shared send", SEND_OK, tt_dialer.send(&t.n, &g_tts[1], &k, 1, fb, fn));
    memcpy(w, fb, fn);
    memset(w + 22, 0, 12);
    w[34] = 5;
    w[35] = 6;
    w[36] = 7;
    w[37] = 8;
    w[38] = 0x01;
    w[39] = 0xbb;
    check("big: it goes whole to its address", 1, fn > 4096 && ttd_sent_matches(&t, w, fn));
    struct flow_key k6 = ttd_key("2001:db8::5", 8443);
    check("big: a v6 key on a v4 shared flow", SEND_FATAL, tt_dialer.send(&t.n, &g_tts[1], &k6, 1, fb, fn));
    size_t n6 = tt_dialer.dgram_frame(&t.n, &g_tts[2], big, 10, fb, sizeof fb);
    check("big: a v4 key on a v6 shared flow", SEND_FATAL, tt_dialer.send(&t.n, &g_tts[2], &k, 1, fb, n6));
    check("big: a v6 key on it is fine", SEND_OK, tt_dialer.send(&t.n, &g_tts[2], &k6, 1, fb, n6));
    ttd_done(&t);
}

static void a_shared_and_another_flow_never_share_a_source_port(void) {
    struct ttd t;
    ttd_node(&t);
    unsigned char fb[128];
    g_tt_shared = 1;
    ttd_uflow(&t, 1, 6000, 0, 53);
    g_tt_shared = 0;
    ttd_dial(&t);
    ttd_uflow(&t, 2, 6000, 0, 54);
    tt_dialer.dgram_frame(&t.n, &g_tts[2], (const unsigned char *)"x", 1, fb, sizeof fb);
    check("ports: an unshared flow beside a shared one takes the next", 6001, fb[20] << 8 | fb[21]);
    ttd_uflow(&t, 3, 6100, 0, 53);
    g_tt_shared = 1;
    ttd_uflow(&t, 4, 6100, 0, 54);
    g_tt_shared = 0;
    tt_dialer.dgram_frame(&t.n, &g_tts[4], (const unsigned char *)"x", 1, fb, sizeof fb);
    check("ports: a shared flow beside an unshared one takes the next", 6101, fb[20] << 8 | fb[21]);
    ttd_uflow(&t, 5, 6200, 0, 53);
    ttd_uflow(&t, 6, 6200, 0, 54);
    tt_dialer.dgram_frame(&t.n, &g_tts[6], (const unsigned char *)"x", 1, fb, sizeof fb);
    check("ports: two unshared flows to different ports keep one source port", 6200, fb[20] << 8 | fb[21]);
    g_tt_shared = 1;
    ttd_uflow(&t, 7, 6300, 0, 53);
    ttd_uflow(&t, 8, 6300, 0, 54);
    g_tt_shared = 0;
    tt_dialer.dgram_frame(&t.n, &g_tts[8], (const unsigned char *)"x", 1, fb, sizeof fb);
    check("ports: two shared flows never share one", 6301, fb[20] << 8 | fb[21]);
    ttd_done(&t);
}

static void t_ttdu_ports_and_queue(void) {
    struct ttd t;
    ttd_node(&t);
    ttd_uflow(&t, 1, 6000, 0, 53);
    ttd_dial(&t);
    check("ttdu: the same port to the same destination", XA_READY, ttd_uflow(&t, 2, 6000, 0, 53));
    unsigned char fb[128];
    tt_dialer.dgram_frame(&t.n, &g_tts[2], (const unsigned char *)"x", 1, fb, sizeof fb);
    check("ttdu: takes the next port", 6001, fb[20] << 8 | fb[21]);
    tt_mux.pass(t.now, MUXP_LATE);
    peer_drain(t.pfd, g_pb, sizeof g_pb, 50);
    unsigned char sf[4096];
    size_t a = ttd_sframe(sf, 53, 6001, "two", 3, 0);
    pw(t.pfd, FR_DATA, 0, 1, sf, (uint32_t)a);
    ttd_turn(&t);
    char got[16] = "";
    check("ttdu: and the reply to it finds its flow", 1, ttd_uread(2, got, sizeof got) == 1 && !strcmp(got, "two"));
    check("ttdu: not the other", 0, ttd_uread(1, got, sizeof got));
    for (int i = 0; i < 70; i++) {
        a = ttd_sframe(sf, 53, 6000, "q", 1, 0);
        pw(t.pfd, FR_DATA, 0, 1, sf, (uint32_t)a);
    }
    ttd_turn(&t);
    check("ttdu: a flow queues at most 64 datagrams", 64, g_tts[1].qn);
    tt_dialer.close(&g_tts[1]);
    tt_dialer.close(&g_tts[2]);
    tt_mux.pass(t.now, MUXP_LATE);
    size_t n = peer_drain(t.pfd, g_pb, sizeof g_pb, 50);
    check("ttdu: the last UDP flow gone, _udp2 is reset", 1, frame_in(g_pb, n, FR_RST_STREAM, 1, 0).found);
    ttd_done(&t);
}

static void t_ttdu_refused_and_death(void) {
    struct ttd t;
    ttd_node(&t);
    ttd_uflow(&t, 1, 7000, 0, 53);
    ttd_dial(&t);
    tt_mux.pass(t.now, MUXP_LATE);
    peer_drain(t.pfd, g_pb, sizeof g_pb, 50);
    static const unsigned char st403[] = { 0x08, 0x03, '4', '0', '3' };
    pw(t.pfd, FR_HEADERS, FLAG_END_HEADERS, 1, st403, sizeof st403);
    ttd_turn(&t);
    char got[16];
    check("ttdu: a non-200 on _udp2 ends the UDP flows", -1, ttd_uread(1, got, sizeof got));
    check_str("ttdu: as a refusal", "refused UDP", tt_dialer.why(&g_tts[1], g_tts[1].why_rc));
    check("ttdu: not as a lost node", 0, tt_mux.cut(&g_tts[1]));
    check("ttdu: the next UDP flow is ready", XA_READY, ttd_uflow(&t, 2, 7001, 0, 53));
    tt_mux.pass(t.now, MUXP_LATE);
    size_t n = peer_drain(t.pfd, g_pb, sizeof g_pb, 50);
    check("ttdu: on a new _udp2", 1, frame_in(g_pb, n, FR_HEADERS, 5, 0).found);
    static const unsigned char st407[] = { 0x08, 0x03, '4', '0', '7' };
    pw(t.pfd, FR_HEADERS, FLAG_END_HEADERS, 5, st407, sizeof st407);
    ttd_turn(&t);
    check("ttdu: 407 on _udp2 is authentication", TT_EAUTH, g_tts[2].why_rc);
    check("ttdu: and reaches the node's health", TT_EAUTH, g_ttseen_rc);
    ttd_done(&t);
    ttd_node(&t);
    ttd_uflow(&t, 1, 7100, 0, 53);
    ttd_dial(&t);
    tt_mux.pass(t.now, MUXP_LATE);
    close(t.pfd);
    t.pfd = -1;
    ttd_turn(&t);
    check("ttdu: session death ends the UDP flows", -1, ttd_uread(1, got, sizeof got));
    check("ttdu: as a lost node", 1, tt_mux.cut(&g_tts[1]));
    ttd_done(&t);
}


static void t_ttd_check(void) {
    struct ttd t;
    ttd_node(&t);
    ttd_flow(&t, 1, NULL);
    ttd_dial(&t);
    tt_mux.pass(t.now, MUXP_LATE);
    size_t n = peer_drain(t.pfd, g_pb, sizeof g_pb, 50);
    struct hfl h;
    check("ttd check: a new session sends _check", 0, ttd_headers(n, 3, &h));
    check_str("ttd check: :authority _check", ":authority: _check", h.f[1]);
    check_str("ttd check: user-agent Linux unknown", "user-agent: Linux unknown", h.f[2]);
    char why[128];
    check("ttd check: before its answer the probe dials", 1, g_ttsub_n == 1);
    pw(t.pfd, FR_HEADERS, FLAG_END_HEADERS | FLAG_END_STREAM, 3, ST200, 1);
    pw(t.pfd, FR_HEADERS, FLAG_END_HEADERS, 1, ST200, 1);
    ttd_turn(&t);
    check("ttd check: 200 with END_STREAM passes, the flow lives", 0, wake_rc(1, XW_DONE));
    check("ttd check: the probe answers from the live session", 0, tt_probe_timed(&t.n, 2, why, sizeof why, NULL, NULL));
    check_str("ttd check: without a connection", "live session", why);
    char why2[128] = "";
    int hs_live = 77;
    check("ttd check: the pool's ping answers from it too", 0, tt_probe_ping(&t.n, 0, 2, why2, sizeof why2, &hs_live));
    check_str("ttd check: also without a connection", "live session", why2);
    check("ttd check: a ping from the live session has no dial time", -1, hs_live);
    t.now += 31000;
    tt_mux.pass(t.now, MUXP_LATE);
    n = peer_drain(t.pfd, g_pb, sizeof g_pb, 50);
    check("ttd check: a session with flows is checked every 30 s", 1, frame_in(g_pb, n, FR_HEADERS, 5, 0).found);
    pw(t.pfd, FR_HEADERS, FLAG_END_HEADERS | FLAG_END_STREAM, 5, ST200, 1);
    ttd_turn(&t);
    t.now += 31000;
    tt_mux.pass(t.now, MUXP_LATE);
    n = peer_drain(t.pfd, g_pb, sizeof g_pb, 50);
    check("ttd check: the next one", 1, frame_in(g_pb, n, FR_HEADERS, 7, 0).found);
    t.now += 3000;
    pw(t.pfd, FR_DATA, 0, 1, "in", 2);
    ttd_turn(&t);
    t.now += 5000;
    tt_mux.pass(t.now, MUXP_LATE);
    check("ttd check: inbound bytes cancel a late check", 0, tt_mux.cut(&g_tts[1]));
    t.now += 31000;
    tt_mux.pass(t.now, MUXP_LATE);
    peer_drain(t.pfd, g_pb, sizeof g_pb, 50);
    t.now += 7000;
    tt_mux.pass(t.now, MUXP_LATE);
    tt_mux.pass(t.now, MUXP_LATE);
    check("ttd check: 7 s without an answer ends the session", 1, tt_mux.cut(&g_tts[1]));
    ttd_done(&t);
    ttd_node(&t);
    ttd_flow(&t, 1, NULL);
    ttd_dial(&t);
    tt_mux.pass(t.now, MUXP_LATE);
    peer_drain(t.pfd, g_pb, sizeof g_pb, 50);
    static const unsigned char st403[] = { 0x08, 0x03, '4', '0', '3' };
    pw(t.pfd, FR_HEADERS, FLAG_END_HEADERS, 3, st403, sizeof st403);
    ttd_turn(&t);
    tt_mux.pass(t.now, MUXP_LATE);
    check("ttd check: a non-200 check ends the session, the flow cut", TT_ECHECK, wake_rc_has(1, XW_DONE));
    ttd_done(&t);
}

static int lfd_pending(int lfd) {
    struct pollfd p = { .fd = lfd, .events = POLLIN };
    if (poll(&p, 1, 0) <= 0) return 0;
    int fd = accept(lfd, NULL, NULL);
    if (fd < 0) return 0;
    close(fd);
    return 1;
}

static void t_a_live_probe_of_a_fresh_tt_node_dials(void) {
    struct ttd t;
    ttd_node(&t);
    ttd_flow(&t, 1, NULL);
    ttd_dial(&t);
    tt_mux.pass(t.now, MUXP_LATE);
    peer_drain(t.pfd, g_pb, sizeof g_pb, 50);
    pw(t.pfd, FR_HEADERS, FLAG_END_HEADERS | FLAG_END_STREAM, 3, ST200, 1);
    pw(t.pfd, FR_HEADERS, FLAG_END_HEADERS, 1, ST200, 1);
    ttd_turn(&t);
    char why[128];
    check("tt live probe: the plain probe answers from the session", 0,
          tt_probe_timed(&t.n, 1, why, sizeof why, NULL, NULL));
    check("tt live probe: the plain probe dialed nothing", 0, lfd_pending(t.lfd));
    (void)tt_probe_live(&t.n, 1, why, sizeof why, NULL, NULL);
    check("tt live probe: the live probe dialed the node", 1, lfd_pending(t.lfd));
    ttd_done(&t);
}

static void t_ttd_fatal_all(void) {
    struct ttd t;
    ttd_node(&t);
    for (int i = 0; i < 9; i++) ttd_flow(&t, i, NULL);
    int f0 = ttd_dial_k(&t, 0), f1 = ttd_dial_k(&t, 1);
    tt_mux.pass(t.now, MUXP_LATE);
    peer_drain(f0, g_pb, sizeof g_pb, 50);
    peer_drain(f1, g_pb, sizeof g_pb, 50);
    static const unsigned char st407[] = { 0x08, 0x03, '4', '0', '7' };
    pw(f0, FR_HEADERS, FLAG_END_HEADERS, 1, st407, sizeof st407);
    tt_mux.event(0, EPOLLIN);
    tt_mux.pass(t.now, MUXP_LATE);
    tt_mux.pass(t.now, MUXP_LATE);
    check("ttd fatal: 407 on one session", TT_EAUTH, g_ttseen_rc);
    check("ttd fatal: ends the node's other session too", TT_EAUTH, wake_rc_has(8, XW_DONE));
    if (f0 >= 0) close(f0);
    if (f1 >= 0) close(f1);
    ttd_done(&t);
}


static void t_ttd_backoff(void) {
    struct ttd t;
    ttd_node(&t);
    ttd_flow(&t, 1, NULL);
    ttd_dial(&t);
    tt_mux.pass(t.now, MUXP_LATE);
    close(t.pfd);
    t.pfd = -1;
    ttd_turn(&t);
    tt_dialer.close(&g_tts[1]);
    check("ttd back: a session dead before its check holds new ones", TT_EBACK, ttd_flow(&t, 2, NULL));
    check("ttd back: no dial", 1, g_ttsub_n);
    t.now += 1000;
    tt_mux.pass(t.now, MUXP_EARLY);
    check("ttd back: after 1 s a flow opens a new session", XA_WAIT, ttd_flow(&t, 3, NULL));
    check("ttd back: dialled", 2, g_ttsub_n);
    ttd_done(&t);
}

struct ttping { int lfd; unsigned char got[512]; size_t n; };

static void *ttping_run(void *a) {
    struct ttping *p = a;
    int fd = accept(p->lfd, NULL, NULL);
    if (fd < 0) return NULL;
    p->n = peer_drain(fd, p->got, sizeof p->got, 300);
    close(fd);
    return NULL;
}

static void t_ttd_ping(void) {
    struct ttd t;
    ttd_node(&t);
    struct ttping p = { t.lfd, { 0 }, 0 };
    pthread_t th;
    pthread_create(&th, NULL, ttping_run, &p);
    char why[128];
    int hs = -9;
    int rc = tt_probe_ping(&t.n, 0, 2, why, sizeof why, &hs);
    pthread_join(th, NULL);
    check("ttd ping: TLS and HTTP/2 up pass", 0, rc);
    check("ttd ping: a dial reports its time", 1, hs >= 0 && hs < 2000);
    check("ttd ping: no request the server would count", 0,
          p.n > 24 ? frame_in(p.got + 24, p.n - 24, FR_HEADERS, 1, 0).found : 1);
    t.n.tt_v6 = 0;
    check("ttd ping: IPv6 only when the link says so", 1, tt_probe_ping(&t.n, 1, 2, why, sizeof why, NULL) != 0);
    ttd_done(&t);
}

static void t_ttd_dropped(void) {
    struct ttd t;
    ttd_node(&t);
    ttd_flow(&t, 1, NULL);
    tt_mux.dropped(g_ttsub[0]);
    g_ttdialed[0] = 1;
    check("ttd: a link dropped at exit ends its waiting flow", TR_ECLOSED, wake_rc(1, XW_DONE));
    check("ttd: nothing left dialling", 0, tt_mux.busy());
    ttd_done(&t);
}

static int (*g_http1)(const char *security, const char *alpn);

static void h1_text(int fd, const char *s) { wr_all(fd, (const unsigned char *)s, strlen(s)); }

static const char *h1_take(int fd) {
    static char b[65536];
    size_t n = peer_drain(fd, (unsigned char *)b, sizeof b - 1, 30);
    b[n] = '\0';
    return b;
}

static int opt_of(int fd, int name) {
    int v = -1;
    socklen_t l = sizeof v;
    getsockopt(fd, IPPROTO_TCP, name, &v, &l);
    return v;
}

static void t_h1_version(void) {
    static const struct { const char *name, *security, *alpn; int want; } V[] = {
        { "h1 version: no security", "none", NULL, 1 }, { "h1 version: nor named", NULL, "", 1 },
        { "h1 version: REALITY", "reality", "http/1.1", 0 }, { "h1 version: TLS before its handshake", "tls", NULL, 0 },
        { "h1 version: TLS, h2", "tls", "h2", 0 }, { "h1 version: TLS, no ALPN", "tls", "", 1 },
        { "h1 version: TLS, http/1.1", "tls", "http/1.1", 1 }, { "h1 version: TLS, something else", "tls", "h3", TR_ENOH2 },
    };
    for (size_t i = 0; i < sizeof V / sizeof *V; i++) check(V[i].name, V[i].want, g_http1(V[i].security, V[i].alpn));
}

static void t_h1_requests(void) {
    struct pl p;
    check("h1: link", 0, open_plain(&p, 1, 0, 0, 0));
    check("h1: nothing before the request", 0, (long)p.pre_n);
    struct xs s, t;
    check("h1: GET", 0, xs_open(p.x, &RQ_GET, 1, &s));
    check("h1: one request at a time", H2_EFULL, xs_open(p.x, &RQ_GET, 2, &t));
    xconn_flush(p.x);
    check("h1: its first line", 0, strncmp(h1_take(p.pfd), "GET /d HTTP/1.1\r\nHost: a.example\r\n", 34));
    h1_text(p.pfd, "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\n\r\n");
    g_wk_n = 0;
    check("h1: answer", 0, io_in(p.x, 0));
    check("h1: the owner is told", 1, wakes(1, XW_READ) > 0);
    unsigned char b[16];
    int end;
    check("h1: body", 5, (long)read_all_of(&s, b, sizeof b, &end));
    check("h1: a clean end", H2_ERESET, end);
    check("h1:   not a failure", 0, xs_failed(&s));
    xs_close(&s);
    check("h1: the link serves on", 0, p.x->retired);
    check("h1: a second GET", 0, xs_open(p.x, &RQ_GET, 1, &s));
    h1_text(p.pfd, "HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: 0\r\n\r\n");
    check("h1: answer with close", 0, io_in(p.x, 0));
    check("h1: the link is retired", 1, p.x->retired);
    xs_close(&s);
    check("h1: idle and retired, it goes", XC_IDLE, xconn_tick(p.x, 1));
    close_plain(&p);
}

static void t_h1_ends(void) {
    static const struct { const char *name, *body; int end; } E[] = {
        { "h1 end: chunks cut", "Transfer-Encoding: chunked\r\n\r\n9\r\nhello", TR_ECLOSED },
        { "h1 end: length cut", "Content-Length: 9\r\n\r\nhello", TR_ECLOSED },
        { "h1 end: until close", "\r\nhello", H2_ERESET },
    };
    for (size_t i = 0; i < sizeof E / sizeof *E; i++) {
        struct pl p;
        open_plain(&p, 1, 0, 0, 0);
        struct xs s;
        xs_open(p.x, &RQ_GET, 1, &s);
        xconn_flush(p.x);
        h1_take(p.pfd);
        h1_text(p.pfd, "HTTP/1.1 200 OK\r\n");
        h1_text(p.pfd, E[i].body);
        shutdown(p.pfd, SHUT_WR);
        for (int k = 0; k < 20 && p.x->state == XC_LIVE; k++) io_in(p.x, 0);
        unsigned char b[16];
        int end;
        check(E[i].name, 5, (long)read_all_of(&s, b, sizeof b, &end));
        check(E[i].name, E[i].end, end);
        check(E[i].name, E[i].end != H2_ERESET, xs_failed(&s));
        xs_close(&s);
        close_plain(&p);
    }
}

static void t_h1_hold(void) {
    struct pl p;
    open_plain(&p, 1, 0, 0, 0);
    struct xs s;
    xs_open(p.x, &RQ_GET, 1, &s);
    xconn_flush(p.x);
    h1_take(p.pfd);
    h1_text(p.pfd, "HTTP/1.1 200 OK\r\n\r\n");
    struct bg g;
    bg_start(&g, p.pfd, g_big, sizeof g_big);
    for (int k = 0; k < 200 && xconn_wants_in(p.x); k++) io_in(p.x, 0);
    long held = (long)p.x->held_n;
    check("h1 hold: stops at 64 KiB", 1, held >= 65536 && held < 65536 + 16384);
    check("h1 hold: outside the budget of HTTP/2", 0, (long)xc_held());
    check("h1 hold: no event reads on", 0, xconn_io(p.x, EPOLLIN, 0));
    check("h1 hold:   held as before", held, (long)p.x->held_n);
    size_t got = 0;
    xs_read(&s, g_pb, 20000, &got);
    check("h1 hold: a read lets it on", 1, xconn_wants_in(p.x));
    size_t tot = got;
    for (int k = 0; k < 2000 && tot < sizeof g_big; k++) {
        io_in(p.x, 0);
        int end;
        tot += read_all_of(&s, NULL, 0, &end);
    }
    check("h1 hold: every byte arrives", (long)sizeof g_big, (long)tot);
    pthread_join(g.th, NULL);
    bg_start(&g, p.pfd, g_big, 200000);
    for (int k = 0; k < 200 && xconn_wants_in(p.x); k++) io_in(p.x, 0);
    held = (long)p.x->held_n;
    check("h1 hold: a dead peer ends the link", TR_EIO, xconn_io(p.x, EPOLLHUP | EPOLLERR, 0));
    int end;
    check("h1 hold:   what was held is read", held, (long)read_all_of(&s, NULL, 0, &end));
    check("h1 hold:   then the error", TR_EIO, end);
    pthread_join(g.th, NULL);
    xs_close(&s);
    close_plain(&p);
}

static void t_h1_silence(void) {
    struct pl p;
    open_plain(&p, 1, 0, 0, 0);
    check("h1 silence: no threshold, the link's own period", 45 / 4, opt_of(p.x->link.fd, TCP_KEEPINTVL));
    check("h1 silence:   unacknowledged data too", 45000, opt_of(p.x->link.fd, TCP_USER_TIMEOUT));
    check("h1 silence: no PING of HTTP/2", 0, xconn_tick(p.x, 46000));
    check("h1 silence:   nothing to send", 0, xconn_wants_out(p.x));
    check("h1 silence:   nor is it missed", 0, xconn_tick(p.x, 90000));
    close_plain(&p);
    struct xc_host h = HOST;
    h.silence_s = 20;
    xc_set_host(&h);
    open_plain(&p, 1, 0, 0, 0);
    check("h1 silence: the loop's threshold", 20, opt_of(p.x->link.fd, TCP_KEEPIDLE));
    close_plain(&p);
    xc_set_host(&HOST);
}

static void t_settings_timeout(void) {
    struct pl p;
    struct xs s;
    unsigned char pre[128];
    size_t got;
    for (int64_t ka = -1; ka <= 0; ka++) {
        open_bare(&p, 1, ka, 0, 5000);
        xs_open(p.x, &RQ_GET, 5, &s);
        g_wk_n = 0;
        check("settings: none for 9999 ms", 0, xconn_tick(p.x, 14999));
        check("settings: none for 10 s ends the link", XC_EPING, xconn_tick(p.x, 15000));
        check("settings: the flow is woken", XC_EPING, wake_rc(5, XW_READ));
        check("settings: and reads the error", XC_EPING, xs_read(&s, g_pb, 64, &got));
        xs_close(&s);
        close_plain(&p);
    }
    open_bare(&p, 1, 0, 0, 5000);
    pw(p.pfd, FR_SETTINGS, FLAG_ACK, 0, NULL, 0);
    io_in(p.x, 14000);
    check("settings: an ACK is not the server's own", XC_EPING, xconn_tick(p.x, 15000));
    close_plain(&p);
    open_bare(&p, 1, 0, 0, 5000);
    pw(p.pfd, FR_SETTINGS, 0, 0, NULL, 0);
    io_in(p.x, 14999);
    check("settings: in time, the link lives", 0, xconn_tick(p.x, 60000));
    close_plain(&p);
    open_tt(&p, pre);
    check("settings: a TrustTunnel link is not judged", 0, xconn_tick(p.x, 60000));
    close_plain(&p);
}

static int ping_at(int k, int i, unsigned char id) {
    static const unsigned char z[7];
    return i < k && g_fv[i].type == FR_PING && !g_fv[i].flags && !g_fv[i].sid && g_fv[i].len == 8 &&
           !memcmp(g_fv[i].p, z, 7) && g_fv[i].p[7] == id;
}

static int sent(struct pl *p) {
    xconn_flush(p->x);
    return peer_frames(p->pfd, 10);
}

static void t_preface_ping(void) {
    struct pl p;
    struct xs s[4], u;
    open_plain(&p, 1, 0, 0, 1000);
    p.x->now_ms = 11000;
    xs_open(p.x, &RQ_GET, 1, &s[0]);
    int k = sent(&p);
    check("preface ping: 10 s of silence is not enough", 1, k == 1 && g_fv[0].type == FR_HEADERS);
    p.x->now_ms = 11001;
    xs_open(p.x, &RQ_GET, 2, &s[1]);
    k = sent(&p);
    check("preface ping: past 10 s one follows the HEADERS", 1, k == 2 && g_fv[0].type == FR_HEADERS && ping_at(k, 1, 1));
    p.x->now_ms = 12000;
    xs_open(p.x, &RQ_POST, 3, &u);
    xs_send(&u, g_big, 40000, 0);
    k = sent(&p);
    check("preface ping: one at a time", 1, k == 4 && !count_type(k, FR_PING, -1));
    check("preface ping: 9999 ms are allowed", 0, xconn_tick(p.x, 21000));
    pw_u32(p.pfd, FR_WINDOW_UPDATE, 0, 1);
    io_in(p.x, 21000);
    check("preface ping: any frame answers it", 0, xconn_tick(p.x, 21001));
    check("preface ping: silence alone is no fault", 0, xconn_tick(p.x, 60000));
    check("preface ping: nor does it send", 0, sent(&p));
    xs_send(&u, g_big, 20000, 0);
    k = sent(&p);
    check("preface ping: the second goes ahead of the DATA", 1, k == 3 && ping_at(k, 0, 2) && g_fv[1].type == FR_DATA &&
          g_fv[2].type == FR_DATA);
    g_wk_n = 0;
    check("preface ping: 69999 waits", 0, xconn_tick(p.x, 69999));
    check("preface ping: 10 s without a byte end the link", XC_EPING, xconn_tick(p.x, 70000));
    check("preface ping: every flow is woken", 1, wake_rc(1, XW_READ) == XC_EPING && wake_rc(2, XW_READ) == XC_EPING &&
          wake_rc(3, XW_READ) == XC_EPING);
    size_t got;
    check("preface ping: a flow reads the error", XC_EPING, xs_read(&s[1], g_pb, 64, &got));
    check("preface ping: three streams cut", 3, p.x->cut_n);
    xs_close(&s[0]);
    xs_close(&s[1]);
    xs_close(&u);
    close_plain(&p);

    open_plain(&p, 1, 20, 0, 0);
    p.x->now_ms = 19999;
    xs_open(p.x, &RQ_GET, 1, &s[0]);
    k = sent(&p);
    check("preface ping: none where a period is set", 1, k == 1 && g_fv[0].type == FR_HEADERS);
    xs_close(&s[0]);
    close_plain(&p);

    unsigned char pre[128];
    open_tt(&p, pre);
    p.x->now_ms = 60000;
    xs_open_fields(p.x, TT_XREQ, 2, 1, &s[0]);
    k = sent(&p);
    check("preface ping: none on a TrustTunnel link", 1, k == 1 && g_fv[0].type == FR_HEADERS);
    xs_close(&s[0]);
    close_plain(&p);
}

static void t_preface_ping_paused(void) {
    xc_budget_set(65536, 131072, 122880);
    struct pl p1, p2;
    struct xs a, b, c;
    ceiling_at(&p2, 1, &b, 2, 0);
    p2.x->now_ms = 20000;
    xs_open(p2.x, &RQ_GET, 3, &c);
    check("preface ping paused: out at 20000", 1, pings(sent(&p2), NULL));
    paused_at(&p1, 0, &a, 20000);
    pw_u32(p2.pfd, FR_WINDOW_UPDATE, 0, 1);
    wait_pending(p2.x->link.fd);
    xconn_io(p2.x, EPOLLIN, 21000);
    check("preface ping paused: we stopped reading", 0, xconn_wants_in(p2.x));
    check("preface ping paused: our pause is no silence", 0, xconn_tick(p2.x, 40000));
    xs_close(&a);
    close_plain(&p1);
    check("preface ping paused: read again", 1, xconn_wants_in(p2.x));
    check("preface ping paused: the wait starts over", 0, xconn_tick(p2.x, 49999));
    check("preface ping paused: and ends", XC_EPING, xconn_tick(p2.x, 50000));
    xs_close(&b);
    xs_close(&c);
    close_plain(&p2);

    ceiling_at(&p2, 1, &b, 2, 0);
    paused_at(&p1, 0, &a, 0);
    xconn_io(p2.x, EPOLLIN, 1000);
    p2.x->now_ms = 25000;
    xs_open(p2.x, &RQ_GET, 3, &c);
    check("preface ping paused: none while we do not read", 0, pings(sent(&p2), NULL));
    xs_close(&a);
    xs_close(&b);
    xs_close(&c);
    close_plain(&p1);
    close_plain(&p2);

    open_bare(&p2, 1, 0, 0, 0);
    paused_at(&p1, 0, &a, 0);
    xconn_io(p2.x, EPOLLIN, 1000);
    check("settings paused: our pause is no silence", 0, xconn_tick(p2.x, 20000));
    xs_close(&a);
    close_plain(&p1);
    check("settings paused: the wait starts over", 0, xconn_tick(p2.x, 29999));
    check("settings paused: and ends", XC_EPING, xconn_tick(p2.x, 30000));
    close_plain(&p2);
    budget_off();
}

static void t_preface_ping_private(void) {
    struct pl p;
    struct xs a, b;
    open_plain(&p, 0, 0, 0, 0);
    xs_open(p.x, &RQ_GET, 1, &a);
    int k = sent(&p);
    check("preface ping private: a new link sends none", 1, k == 1 && g_fv[0].type == FR_HEADERS);
    p.x->last_rx_ms -= 20000;
    xs_open(p.x, &RQ_GET, 2, &b);
    k = sent(&p);
    check("preface ping private: by the real clock", 1, k == 2 && ping_at(k, 1, 1));
    pw(p.pfd, FR_HEADERS, FLAG_END_HEADERS, 1, ST200, 1);
    wait_pending(p.x->link.fd);
    size_t got;
    xs_read(&a, g_pb, 64, &got);
    check("preface ping private: a read answers it", 0, (long)p.x->hung_at_ms);
    xs_close(&a);
    xs_close(&b);
    close_plain(&p);
}

static void t_late_updates_clock(void) {
    struct pl p;
    struct xs s;
    size_t got;
    open_plain(&p, 1, 0, 0, 100000);
    p.x->now_ms = 101000;
    xs_open(p.x, &RQ_GET, 1, &s);
    sent(&p);
    pw(p.pfd, FR_HEADERS, FLAG_END_HEADERS, 1, ST200, 1);
    pw(p.pfd, FR_DATA, 0, 1, NULL, 100);
    io_in(p.x, 104999);
    xs_read(&s, g_pb, 100, &got);
    check("late updates: held for 5 s from the start", 0, sent(&p));
    pw(p.pfd, FR_DATA, 0, 1, NULL, 50);
    io_in(p.x, 105000);
    int k = sent(&p);
    check("late updates: the connection's at 5 s", 1, k == 1 && wu_is(k, 0, 0, 150));
    p.x->now_ms = 106000;
    xs_read(&s, g_pb, 100, &got);
    k = sent(&p);
    check("late updates: the stream's 5 s from its open, as it is read", 1, k == 1 && wu_is(k, 0, 1, 150));
    xs_close(&s);
    close_plain(&p);
}

static void t_browser_of_a_node(void) {
    static const struct { const char *security, *fp; enum h2_browser want; } V[] = {
        { "reality", "firefox", H2B_FIREFOX }, { "tls", "Firefox", H2B_FIREFOX }, { "tls", "chrome", H2B_CHROMIUM },
        { "reality", "safari", H2B_CHROMIUM }, { "tls", "", H2B_CHROMIUM }, { "tls", NULL, H2B_CHROMIUM },
        { "none", "firefox", H2B_CHROMIUM }, { NULL, "firefox", H2B_CHROMIUM },
    };
    char what[96];
    for (size_t i = 0; i < sizeof V / sizeof *V; i++) {
        struct tr_node n = { .security = V[i].security, .fp = V[i].fp };
        snprintf(what, sizeof what, "browser: security %s, fp %s", V[i].security ? V[i].security : "-", V[i].fp ? V[i].fp : "-");
        check(what, V[i].want, tr_browser(&n));
    }
}

static void t_h2_silence(void) {
    struct pl p;
    unsigned char pre[128];
    open_plain(&p, 1, -1, 0, 0);
    check("h2 silence: 45 s without a threshold", 45000, opt_of(p.x->link.fd, TCP_USER_TIMEOUT));
    close_plain(&p);
    struct xc_host h = HOST;
    h.silence_s = 20;
    xc_set_host(&h);
    open_plain(&p, 1, 0, 0, 0);
    check("h2 silence: the loop's threshold", 20000, opt_of(p.x->link.fd, TCP_USER_TIMEOUT));
    close_plain(&p);
    open_tt(&p, pre);
    check("h2 silence: not a TrustTunnel link", 0, opt_of(p.x->link.fd, TCP_USER_TIMEOUT));
    close_plain(&p);
    xc_set_host(&HOST);
}

static void t_h1(void) {
    xc_http1 = g_http1;
    t_h1_version();
    t_h1_requests();
    t_h1_ends();
    t_h1_hold();
    t_h1_silence();
    xc_http1 = h2_only;
}

int main(void) {
    g_http1 = xc_http1;
    xc_http1 = h2_only;
    signal(SIGPIPE, SIG_IGN);
    setvbuf(stdout, NULL, _IOLBF, 0);
    xc_set_host(&HOST);
    if (xc_x25519_keypair(g_rs_priv, g_rs_pub) != 0) return 1;
    b64url(g_rs_pub, 32, g_pbk);

    t_h1();
    t_h2_silence();
    t_settings_timeout();
    t_preface_ping();
    t_preface_ping_paused();
    t_preface_ping_private();
    t_late_updates_clock();
    t_browser_of_a_node();
    t_tt_link();
    t_tt_end_behind_queue();
    t_tt_reset_before_status();
    t_ttd_request();
    t_ttd_statuses();
    t_ttd_deadline_and_death();
    t_ttd_sessions();
    t_ttd_stream_limit();
    t_ttd_goaway_and_udp();
    t_ttd_dropped();
    t_ttd_probe();
    t_ttd_probe_url();
    t_ttd_probe_codes();
    t_ttdu_frames();
    t_ttdu_ports_and_queue();
    each_datagram_goes_to_its_own_address();
    each_queued_answer_keeps_its_sender();
    a_shared_flow_takes_answers_from_any_address();
    a_mapped_sender_is_ipv4_to_a_shared_flow();
    a_shared_send_keeps_big_datagrams_and_its_family();
    a_shared_and_another_flow_never_share_a_source_port();
    t_ttdu_refused_and_death();
    t_ttd_fatal_all();
    t_ttd_backoff();
    t_ttd_ping();
    t_ttd_check();
    t_a_live_probe_of_a_fresh_tt_node_dials();
    t_seal_is_write();
    t_recs_full();
    t_recs_per_write();
    t_seal_room();
    t_dial_preface();
    t_alpn_any();
    t_pend_one_frame();
    t_pend_flush_write_fails();
    t_cancel_ceiling();
    t_send_never_blocks();
    t_room_sum_fits();
    t_post_room_no_share();
    t_q_skip_across_chunks();
    t_granted_room_is_accepted();
    t_room_wakes_below_low();
    t_full_link_leaves_other_links();
    t_five_full_links_leave_a_sixth();
    t_light_stream_behind_bulk_on_its_link();
    t_light_streams_bounded();
    t_bulk_stream_bounded();
    t_low_water_per_link();
    t_link_end_wakes_starved();
    t_control_ignores_high_water();
    t_control_flood_closes();
    t_control_flood_tls();
    t_control_ceiling_counts_records();
    t_staging_per_link();
    t_records_alone();
    t_units_in_records();
    t_flush_keeps_unit();
    t_slow_stream_does_not_stop_fast();
    t_stream_credit_on_consumption();
    t_credit_read_units();
    t_nowner_credit();
    t_nowner_freed_on_fail();
    t_close_refund_open();
    t_close_refund_ended();
    t_close_refund_nowner();
    t_dead_link_no_refund();
    t_discard_close_credit();
    t_nowner_discard_gate();
    t_credit_held_while_blocked();
    t_keepalive();
    t_h2_params_conf();
    t_h2_params_firefox();
    t_fp_picks_the_conf();
    t_firefox_idle_ping();
    t_firefox_stalled_clients();
    t_h2_params_times();
    t_h2_params_write_timeout();
    t_idle_close();
    t_orphan_post_times_out();
    t_orphan_answered_open();
    t_fail_fans_out();
    t_goaway_above_resets();
    t_goaway_error_code();
    t_close_maps_rst();
    t_private_reads_on_demand();
    t_private_driver();
    t_wake_dedup();
    t_status_refusal();
    t_window_wakes();
    t_share_of_the_window();
    t_share_beside_a_wide_stream_window();
    t_share_of_a_window_grown_since();
    t_share_too_small_for_a_flow();
    t_own_link_is_not_counted();
    t_loop_cap_leaves_held_bytes_a_way();
    t_private_writes_at_once();
    t_private_thread_keeps_no_chunks();
    t_get_closed_early();
    t_chunk_boundary_pay();
    t_two_flushes_one_turn();
    t_overshoot_held_then_sent();
    t_coalesced_credit_over_ceiling();
    t_room_counts_held();
    t_headroom_from_a_pool();
    t_held_keeps_order_and_end();
    t_held_flush_rotates();
    t_held_bounded();
    t_room_within_held_limit();
    t_private_overshoot_refused();
    t_fail_drops_held();
    t_soft_withholds_holders();
    t_release_on_close();
    t_hard_share_of_a_loop();
    t_hard_ceiling_pauses();
    t_ceiling_reader_paused();
    t_resume_with_stalled_holders();
    t_ceiling_stall_reset();
    t_pause_stream_ends();
    t_pause_link_dies();
    t_pause_no_keepalive();
    t_pause_count_cleared();
    t_stall_clock_restarts();
    t_paused_hangup_fails();
    t_dead_pause_uncounted();
    t_pause_holds_ping_clock();
    t_private_read_no_progress();
    t_dead_read_progress_now();
    t_stall_steps();
    t_episode_read_between_ticks();
    t_storm_bound();
    t_stall_with_reader_elsewhere();
    t_stall_holder_fills_late();
    t_fm_x55_xconn_plain();
    t_fm_x55_xconn_tls();
    t_fm_ts_xconn_plain();
    t_fm_ts_xconn_tls();
    t_ccs_fin_one_write();
    t_frag_ccs_count();
    t_xconn_gap();
    t_xconn_gap_read_flush();
    t_xconn_gap_empty();
    t_xconn_wait_gap();
    t_xconn_gap_shared();
    t_transport_due();
    t_xconn_piece_cost();
    t_ts_xconn_window_once();
    t_ts_pend_flush_gate();
    t_count_of_a_masked_link();
    t_ts_pend_kick_on_fail();
    t_private_send_delivers_wakes();
    t_ts_window_floor();
    t_handshake_no_memory();
    t_xconn_adopt_no_scratch();
    t_xconn_seal_no_scratch();
    t_xconn_read_one_no_scratch();
    t_xconn_read_pass_no_scratch();
    t_tt_svc();

    printf("\nxconnmatch: %s (%d failed)\n", fails ? "FAIL" : "ok", fails);
    return fails ? 1 : 0;
}
