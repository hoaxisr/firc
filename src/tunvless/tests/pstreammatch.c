#define _GNU_SOURCE
#include <errno.h>
#include <poll.h>
#include <pthread.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>
#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/epoll.h>
#include <sys/socket.h>

#include <wolfssl/wolfcrypt/settings.h>
#include <wolfssl/ssl.h>
#include "quic.h"
#include "hy2conn.h"
#include "hy2node.h"
#include "hy2check.h"
#include "client.h"
#include "ckcode.h"
#include "pstream.h"
#include "urlcheck.h"
#include "pstream_tls.h"
#include "vision.h"
#include "vless_proto.h"
#include "h2wire.h"
#include "tls13.h"
#include "reality.h"
#include "roots.h"
#include "scrypto.h"
#include "certgen.h"
#include "psloop.h"
#include "unit.h"

static unsigned g_tx = 1;
static int g_nb;

static uint64_t ms_now(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000u + (uint64_t)ts.tv_nsec / 1000000u;
}

static uint64_t hp_ms(void) { return ms_now(); }

#include "hy2peer.h"

static uint8_t *g_pat;
static const size_t G_PAT_N = 3u * 1024u * 1024u;
static unsigned char g_ca[2048], g_leaf[2048], g_key[512];
static size_t g_ca_n, g_leaf_n, g_key_n;
static unsigned char g_ip_leaf[2048], g_ip_key[512];
static size_t g_ip_leaf_n, g_ip_key_n;
static char g_roots[64];

static int certs_make(void) {
    struct tcg_key *ck = tcg_key_new(), *lk = tcg_key_new(), *ipk = tcg_key_new();
    if (!ck || !lk || !ipk) { tcg_key_free(ck); tcg_key_free(lk); tcg_key_free(ipk); return -1; }
    static const unsigned char ip4[4] = { 127, 0, 0, 1 };
    char pem[4096];
    int ok = tcg_issue(ck, "ps-ca", NULL, 1, NULL, NULL, 0, g_ca, sizeof g_ca, &g_ca_n) == 0 &&
             tcg_issue(lk, "node.test", NULL, 0, ck, g_ca, g_ca_n, g_leaf, sizeof g_leaf, &g_leaf_n) == 0 &&
             tcg_key_der(lk, g_key, sizeof g_key, &g_key_n) == 0 &&
             tcg_issue_ip4(ipk, "127.0.0.1", ip4, ck, g_ca, g_ca_n, g_ip_leaf, sizeof g_ip_leaf, &g_ip_leaf_n) == 0 &&
             tcg_key_der(ipk, g_ip_key, sizeof g_ip_key, &g_ip_key_n) == 0 &&
             tcg_der_to_pem(g_ca, g_ca_n, pem, sizeof pem) == 0;
    tcg_key_free(ck);
    tcg_key_free(lk);
    tcg_key_free(ipk);
    if (!ok) return -1;
    snprintf(g_roots, sizeof g_roots, "/tmp/pstreammatch-ca-XXXXXX");
    int fd = mkstemp(g_roots);
    if (fd < 0) return -1;
    size_t n = strlen(pem);
    ssize_t w = write(fd, pem, n);
    close(fd);
    if (w != (ssize_t)n) return -1;
    tls_set_cert_roots(g_roots);
    return 0;
}

enum vmode { VM_OK, VM_SPLIT_HDR, VM_REJECT, VM_STALL, VM_VISION };

struct vsrv {
    int lfd;
    uint16_t port;
    enum vmode mode;
    uint8_t atyp;
    char target[128];
    pthread_t th;
};

static void *vsrv_run(void *arg) {
    struct vsrv *s = arg;
    int fd = accept(s->lfd, NULL, NULL);
    if (fd < 0) return NULL;
    unsigned char buf[2048];
    size_t n = 0;
    while (n < sizeof buf) {
        ssize_t r = read(fd, buf + n, sizeof buf - n);
        if (r <= 0) break;
        n += (size_t)r;
        if (s->mode == VM_VISION) {
            if (n >= 40) break;
        } else if (memmem(buf, n, "\r\n\r\n", 4)) {
            break;
        }
    }
    if (n > 21) {
        size_t off = 18 + buf[17];
        if (off + 4 <= n) {
            s->atyp = buf[off + 3];
            if (s->atyp == 2 && off + 5 <= n) {
                size_t dn = buf[off + 4];
                if (off + 5 + dn <= n && dn < sizeof s->target) {
                    memcpy(s->target, buf + off + 5, dn);
                    s->target[dn] = 0;
                }
            }
        }
    }
    static const unsigned char hdr[2] = { 0, 0 };
    static const char resp[] = "HTTP/1.1 204 No Content\r\n\r\n";
    if (s->mode == VM_REJECT) {
        static const char bad[] = "HTTP/1.1 200 OK\r\n\r\n";
        (void)send(fd, bad, sizeof(bad) - 1, MSG_NOSIGNAL);
    } else if (s->mode == VM_STALL) {
        (void)send(fd, hdr, 2, MSG_NOSIGNAL);
        struct pollfd pf = { .fd = fd, .events = POLLIN };
        (void)poll(&pf, 1, (int)(2000u * g_tx));
    } else if (s->mode == VM_VISION) {
        unsigned char uuid[16], f[128];
        vless_uuid_parse("11111111-2222-3333-4444-555555555555", uuid);
        size_t p1 = 10, p2 = sizeof(resp) - 1 - p1, off = 0;
        memcpy(f + off, uuid, 16); off += 16;
        f[off++] = 0x00; f[off++] = 0; f[off++] = (unsigned char)p1; f[off++] = 0; f[off++] = 4;
        memcpy(f + off, resp, p1); off += p1;
        memset(f + off, 0x55, 4); off += 4;
        f[off++] = 0x01; f[off++] = 0; f[off++] = (unsigned char)p2; f[off++] = 0; f[off++] = 3;
        memcpy(f + off, resp + p1, p2); off += p2;
        memset(f + off, 0xaa, 3); off += 3;
        (void)send(fd, hdr, 2, MSG_NOSIGNAL);
        (void)send(fd, f, off, MSG_NOSIGNAL);
    } else if (s->mode == VM_SPLIT_HDR) {
        (void)send(fd, hdr, 1, MSG_NOSIGNAL);
        usleep(50000);
        (void)send(fd, hdr + 1, 1, MSG_NOSIGNAL);
        usleep(50000);
        (void)send(fd, resp, sizeof(resp) - 1, MSG_NOSIGNAL);
    } else {
        (void)send(fd, hdr, 2, MSG_NOSIGNAL);
        (void)send(fd, resp, sizeof(resp) - 1, MSG_NOSIGNAL);
    }
    close(fd);
    return NULL;
}

static int vsrv_start(struct vsrv *s, enum vmode mode) {
    memset(s, 0, sizeof *s);
    s->mode = mode;
    s->lfd = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (s->lfd < 0) return -1;
    struct sockaddr_in a = { .sin_family = AF_INET };
    inet_pton(AF_INET, "127.0.0.1", &a.sin_addr);
    socklen_t al = sizeof a;
    if (bind(s->lfd, (struct sockaddr *)&a, sizeof a) != 0 ||
        listen(s->lfd, 4) != 0 ||
        getsockname(s->lfd, (struct sockaddr *)&a, &al) != 0) {
        close(s->lfd);
        return -1;
    }
    s->port = ntohs(a.sin_port);
    return pthread_create(&s->th, NULL, vsrv_run, s);
}

static void vsrv_stop(struct vsrv *s) {
    pthread_join(s->th, NULL);
    close(s->lfd);
}

static void vless_node_plain(struct vless_node *n, uint16_t port) {
    memset(n, 0, sizeof *n);
    snprintf(n->name, sizeof n->name, "vl-test");
    snprintf(n->host, sizeof n->host, "127.0.0.1");
    n->port = port;
    snprintf(n->uuid, sizeof n->uuid, "11111111-2222-3333-4444-555555555555");
    snprintf(n->type, sizeof n->type, "tcp");
    snprintf(n->security, sizeof n->security, "none");
}

static int stop_always(void *ud) { (void)ud; return 1; }
static int stop_after_ms(void *ud) { return ms_now() >= *(uint64_t *)ud; }

static void test_vless_pstream(void) {
    struct vsrv s;
    check("vless domain: server starts", 0, vsrv_start(&s, VM_OK));
    struct vless_node n;
    vless_node_plain(&n, s.port);
    struct pstream *ps = NULL;
    char why[128] = "";
    int hs = -1;
    uint64_t dl = ms_now() + 3000ull * g_tx;
    int rc = pstream_open(&n, "example.test", 80, dl, NULL, NULL, &ps, &hs, why, sizeof why);
    check("vless domain: open ok", 0, rc);
    check("vless domain: handshake measured", 1, hs >= 0);
    static const char req[] = "HEAD / HTTP/1.1\r\nHost: example.test\r\nConnection: close\r\n\r\n";
    rc = pstream_write(ps, (const unsigned char *)req, sizeof(req) - 1, dl, NULL, NULL);
    check("vless domain: write ok", 0, rc);
    unsigned char buf[256];
    size_t total = 0, got = 0;
    while ((rc = pstream_read(ps, buf + total, sizeof(buf) - 1 - total, &got, dl, NULL, NULL)) == 0 && got > 0)
        total += got;
    buf[total] = 0;
    pstream_close(ps);
    vsrv_stop(&s);
    check("vless domain: clean EOF", 0, rc);
    check("vless domain: ATYP is DOMAIN (2)", 2, s.atyp);
    check_str("vless domain: target host sent", "example.test", s.target);
    check("vless domain: got 204 response", 1, strstr((char *)buf, "204 No Content") != NULL);

    check("vless ip4: server starts", 0, vsrv_start(&s, VM_SPLIT_HDR));
    vless_node_plain(&n, s.port);
    dl = ms_now() + 3000ull * g_tx;
    rc = pstream_open(&n, "1.1.1.1", 80, dl, NULL, NULL, &ps, NULL, why, sizeof why);
    check("vless ip4 split: open ok", 0, rc);
    rc = pstream_write(ps, (const unsigned char *)req, sizeof(req) - 1, dl, NULL, NULL);
    check("vless ip4 split: write ok", 0, rc);
    total = 0;
    while ((rc = pstream_read(ps, buf + total, sizeof(buf) - 1 - total, &got, dl, NULL, NULL)) == 0 && got > 0)
        total += got;
    buf[total] = 0;
    pstream_close(ps);
    vsrv_stop(&s);
    check("vless ip4 split: clean EOF", 0, rc);
    check("vless ip4 split: ATYP is IPV4 (1)", 1, s.atyp);
    check("vless ip4 split: got 204 after 1-byte split", 1, strstr((char *)buf, "204 No Content") != NULL);

    check("vless reject: server starts", 0, vsrv_start(&s, VM_REJECT));
    vless_node_plain(&n, s.port);
    dl = ms_now() + 3000ull * g_tx;
    ck_clear();
    rc = pstream_open(&n, "example.test", 80, dl, NULL, NULL, &ps, NULL, why, sizeof why);
    check("vless reject: open ok", 0, rc);
    rc = pstream_write(ps, (const unsigned char *)req, sizeof(req) - 1, dl, NULL, NULL);
    check("vless reject: write ok", 0, rc);
    rc = pstream_read(ps, buf, sizeof buf, &got, dl, NULL, NULL);
    pstream_close(ps);
    vsrv_stop(&s);
    check("vless reject: VLESS_CONN_EREJECTED", VLESS_CONN_EREJECTED, rc);
    struct ck vck;
    ck_get(&vck);
    check("vless reject plain: CK_OTHER (not CK_DECOY)", CK_OTHER, vck.code);

    rc = pstream_open(&n, "example.test", 80, ms_now() + 3000ull * g_tx, stop_always, NULL, &ps, NULL, why, sizeof why);
    check("vless cancel: PSTREAM_ECANCEL", PSTREAM_ECANCEL, rc);

    check("vless stall timeout: server starts", 0, vsrv_start(&s, VM_STALL));
    vless_node_plain(&n, s.port);
    uint64_t t0 = ms_now();
    rc = pstream_open(&n, "example.test", 80, t0 + 5000ull * g_tx, NULL, NULL, &ps, NULL, why, sizeof why);
    check("vless stall timeout: open ok", 0, rc);
    rc = pstream_write(ps, (const unsigned char *)req, sizeof(req) - 1, t0 + 5000ull * g_tx, NULL, NULL);
    check("vless stall timeout: write ok", 0, rc);
    uint64_t r0 = ms_now();
    rc = pstream_read(ps, buf, sizeof buf, &got, r0 + 80, NULL, NULL);
    uint64_t rdt = ms_now() - r0;
    pstream_close(ps);
    vsrv_stop(&s);
    check("vless stall timeout: PSTREAM_ETIMEOUT", PSTREAM_ETIMEOUT, rc);
    check("vless stall timeout: bounded well under SO_RCVTIMEO", 1, rdt < 500ull * g_tx);

    check("vless stall stop: server starts", 0, vsrv_start(&s, VM_STALL));
    vless_node_plain(&n, s.port);
    rc = pstream_open(&n, "example.test", 80, ms_now() + 5000ull * g_tx, NULL, NULL, &ps, NULL, why, sizeof why);
    check("vless stall stop: open ok", 0, rc);
    rc = pstream_write(ps, (const unsigned char *)req, sizeof(req) - 1, ms_now() + 5000ull * g_tx, NULL, NULL);
    check("vless stall stop: write ok", 0, rc);
    uint64_t stop_at = ms_now() + 60;
    r0 = ms_now();
    rc = pstream_read(ps, buf, sizeof buf, &got, r0 + 5000ull * g_tx, stop_after_ms, &stop_at);
    rdt = ms_now() - r0;
    pstream_close(ps);
    vsrv_stop(&s);
    check("vless stall stop: PSTREAM_ECANCEL", PSTREAM_ECANCEL, rc);
    check("vless stall stop: canceled promptly", 1, rdt < 500ull * g_tx);

    check("vless vision: server starts", 0, vsrv_start(&s, VM_VISION));
    vless_node_plain(&n, s.port);
    snprintf(n.flow, sizeof n.flow, "xtls-rprx-vision");
    rc = pstream_open(&n, "example.test", 80, ms_now() + 5000ull * g_tx, NULL, NULL, &ps, NULL, why, sizeof why);
    check("vless vision: open ok", 0, rc);
    rc = pstream_write(ps, (const unsigned char *)req, sizeof(req) - 1, ms_now() + 5000ull * g_tx, NULL, NULL);
    check("vless vision: write ok", 0, rc);
    total = 0;
    while ((rc = pstream_read(ps, buf + total, sizeof(buf) - 1 - total, &got, ms_now() + 5000ull * g_tx, NULL, NULL)) == 0 && got > 0)
        total += got;
    buf[total] = 0;
    pstream_close(ps);
    vsrv_stop(&s);
    check("vless vision: clean EOF", 0, rc);
    check("vless vision: unwrapped 204 response", 1, strstr((char *)buf, "204 No Content") != NULL);
}

struct hsrv {
    struct hy2peer p;
    pthread_t th;
    int stop, running, fin_after_send;
};

static struct hsrv g_hsrv;

static void *hsrv_main(void *arg) {
    struct hsrv *s = arg;
    int ep = epoll_create1(EPOLL_CLOEXEC);
    struct epoll_event ev = { .events = EPOLLIN };
    epoll_ctl(ep, EPOLL_CTL_ADD, qc_fd(s->p.q), &ev);
    while (!__atomic_load_n(&s->stop, __ATOMIC_ACQUIRE)) {
        int t = qc_timeout_ms(s->p.q);
        if (t < 0 || t > 10) t = 10;
        struct epoll_event e;
        if (epoll_wait(ep, &e, 1, t) > 0) (void)qc_on_readable(s->p.q);
        if (qc_timeout_ms(s->p.q) == 0) (void)qc_on_timer(s->p.q);
        if (s->fin_after_send) {
            for (int i = 0; i < HP_MAXST; i++)
                if (s->p.st[i].used && s->p.st[i].responded && !s->p.st[i].out.fin)
                    s->p.st[i].out.fin = 1;
        }
        hp_drain(&s->p);
        qc_flush(s->p.q);
    }
    close(ep);
    return NULL;
}

static uint16_t hsrv_start(struct hsrv *s, size_t send_bytes, int refuse) {
    memset(s, 0, sizeof *s);
    s->fin_after_send = send_bytes > 0;
    hp_init(&s->p, g_pat);
    s->p.echo = 0;
    s->p.keep = 1;
    s->p.send_bytes = send_bytes;
    s->p.refuse = refuse;
    struct qc_srv_cfg sc;
    memset(&sc, 0, sizeof sc);
    sc.bind_host = "127.0.0.1";
    sc.alpn = "h3";
    sc.cert_der = g_leaf;
    sc.cert_n = g_leaf_n;
    sc.key_der = g_key;
    sc.key_n = g_key_n;
    sc.datagram_max = 1200;
    sc.no_batch = g_nb;
    if (hp_listen(&s->p, &sc) != 0) return 0;
    if (pthread_create(&s->th, NULL, hsrv_main, s) != 0) return 0;
    s->running = 1;
    return qc_local_port(s->p.q);
}

static void hsrv_stop(struct hsrv *s) {
    if (s->running) {
        __atomic_store_n(&s->stop, 1, __ATOMIC_RELEASE);
        pthread_join(s->th, NULL);
        s->running = 0;
    }
    hp_free(&s->p);
}

static void test_hy2_pstream_3mib(void) {
    const size_t want = G_PAT_N;
    uint16_t port = hsrv_start(&g_hsrv, want, 0);
    check("hy2 3MiB: peer listens", 1, port != 0);
    struct vless_node n;
    memset(&n, 0, sizeof n);
    snprintf(n.name, sizeof n.name, "hy2-ps");
    snprintf(n.host, sizeof n.host, "127.0.0.1");
    n.port = port;
    n.proto = VLESS_PROTO_HY2;
    snprintf(n.type, sizeof n.type, "quic");
    snprintf(n.security, sizeof n.security, "tls");
    snprintf(n.sni, sizeof n.sni, "node.test");
    n.auth = "secret";

    struct pstream *ps = NULL;
    char why[160] = "";
    int hs = -1;
    uint64_t dl = ms_now() + 15000ull * g_tx;
    int rc = pstream_open(&n, "download.test", 443, dl, NULL, NULL, &ps, &hs, why, sizeof why);
    check("hy2 3MiB: open ok", 0, rc);
    check("hy2 3MiB: handshake measured", 1, hs >= 0);
    static const char req[] = "GET /file HTTP/1.1\r\nHost: download.test\r\n\r\n";
    rc = pstream_write(ps, (const unsigned char *)req, sizeof(req) - 1, dl, NULL, NULL);
    check("hy2 3MiB: write ok", 0, rc);

    unsigned char *buf = malloc(16384);
    size_t total = 0, got = 0;
    while ((rc = pstream_read(ps, buf, 16384, &got, dl, NULL, NULL)) == 0 && got > 0)
        total += got;
    free(buf);
    pstream_close(ps);
    hsrv_stop(&g_hsrv);
    check("hy2 3MiB: clean EOF", 0, rc);
    check("hy2 3MiB: all 3 MiB received past 2 MiB window", (long)want, (long)total);

    port = hsrv_start(&g_hsrv, 0, 1);
    n.port = port;
    dl = ms_now() + 5000ull * g_tx;
    ck_clear();
    rc = pstream_open(&n, "blocked.test", 443, dl, NULL, NULL, &ps, NULL, why, sizeof why);
    check("hy2 refuse: open ok", 0, rc);
    (void)pstream_write(ps, (const unsigned char *)req, sizeof(req) - 1, dl, NULL, NULL);
    unsigned char tmp[64];
    rc = pstream_read(ps, tmp, sizeof tmp, &got, dl, NULL, NULL);
    pstream_close(ps);
    hsrv_stop(&g_hsrv);
    check("hy2 refuse: error not clean EOF", 1, rc < 0);
    struct ck hck;
    ck_get(&hck);
    check("hy2 refuse: CK_TARGET_UNREACHABLE", CK_TARGET_UNREACHABLE, hck.code);
}

struct mock_io { int mode; int read_calls, write_calls; };

static ssize_t mock_read(void *ctx, unsigned char *buf, size_t cap, int may_wait) {
    (void)buf; (void)cap; (void)may_wait;
    struct mock_io *m = ctx;
    m->read_calls++;
    if (m->mode == 0) { errno = ETIMEDOUT; return -1; }
    return 0;
}

static ssize_t mock_write(void *ctx, const unsigned char *buf, size_t n) {
    (void)buf;
    struct mock_io *m = ctx;
    m->write_calls++;
    return (ssize_t)n;
}

static void test_tls13_io_hooks(void) {
    static const struct tls13_io ops = { .read = mock_read, .write = mock_write };
    struct reality_cfg cfg = { .sni = "example.test", .plain = 1, .pq = 0 };
    struct reality_carrier car = { .alpn_http11 = 1 };
    struct reality_state *rst = calloc(1, sizeof *rst);
    unsigned char hello[2560];
    size_t hn = 0;
    int rc = reality_build_hello_carry(&cfg, rst, &car, hello, sizeof hello, &hn);
    check("tls13_io: plain ClientHello built", 0, rc);

    struct tls13 *t = calloc(1, sizeof *t);
    struct mock_io m = { .mode = 0 };
    t->io = &ops;
    t->io_ctx = &m;
    struct tls13_auth auth = { .host = "example.test", .cert_algs = reality_cert_algs(REALITY_FP_CHROME) };
    rc = tls13_handshake_auth(t, -1, hello, hn, rst->priv, &auth);
    check("tls13_io: ETIMEDOUT maps to TLS13_ETIMEOUT", TLS13_ETIMEOUT, rc);
    check("tls13_io: io callback preserved across memset", 1, t->io == &ops && m.read_calls > 0);
    tls13_free(t);

    m = (struct mock_io){ .mode = 1 };
    t->io = &ops;
    t->io_ctx = &m;
    rc = tls13_handshake_auth(t, -1, hello, hn, rst->priv, &auth);
    check("tls13_io: EOF maps to TLS13_ECLOSED", TLS13_ECLOSED, rc);
    tls13_free(t);

    free(t);
    free(rst);
}

struct https_vsrv {
    int lfd;
    uint16_t port;
    int accept_n;
    int status_2;
    int delay2_ms;
    pthread_t th;
};

static void *https_vsrv_run(void *arg) {
    struct https_vsrv *s = arg;
    for (int k = 0; k < s->accept_n; k++) {
        int fd = accept(s->lfd, NULL, NULL);
        if (fd < 0) break;
        unsigned char b[512];
        ssize_t n = recv(fd, b, sizeof b, 0);
        if (n < 22) { close(fd); continue; }
        size_t off = 18 + b[17];
        if (off + 4 > (size_t)n) { close(fd); continue; }
        uint8_t atyp = b[off + 3];
        size_t hdr_end = off + 4;
        if (atyp == 1) hdr_end += 4;
        else if (atyp == 2 && hdr_end < (size_t)n) hdr_end += 1 + b[hdr_end];
        else if (atyp == 3) hdr_end += 16;
        if (hdr_end > (size_t)n) { close(fd); continue; }
        static const unsigned char vhdr[2] = { 0, 0 };
        (void)send(fd, vhdr, 2, MSG_NOSIGNAL);
        while ((size_t)n < sizeof b && !memmem(b + hdr_end, (size_t)n - hdr_end, "\r\n\r\n", 4)) {
            ssize_t r = recv(fd, b + n, sizeof b - (size_t)n, 0);
            if (r <= 0) break;
            n += r;
        }
        int second = (k & 1) == 1;
        if (second && s->delay2_ms > 0) usleep((useconds_t)s->delay2_ms * 1000u);
        char resp[128];
        int code = (second && s->status_2) ? s->status_2 : 204;
        int rn = snprintf(resp, sizeof resp, "HTTP/1.1 %d OK\r\nContent-Length: 0\r\n\r\n", code);
        (void)send(fd, resp, (size_t)rn, MSG_NOSIGNAL);
        close(fd);
    }
    return NULL;
}

enum tls_eof_mode { TM_RAW_EOF = 0, TM_NOTIFY = 1, TM_MID_TRUNC = 2, TM_ALERT = 3 };

struct tls_srv {
    int lfd;
    uint16_t port;
    int accept_n;
    int use_ip_cert;
    enum tls_eof_mode eof_mode;
    pthread_t th;
};

struct ws_io_ctx {
    int fd;
    int inject_bad;
    size_t inject_off;
};

static int ws_recv_cb(WOLFSSL *ssl, char *buf, int sz, void *ctx) {
    (void)ssl;
    int fd = *(int *)ctx;
    ssize_t r = recv(fd, buf, (size_t)sz, 0);
    if (r == 0) return WOLFSSL_CBIO_ERR_CONN_CLOSE;
    if (r < 0) return errno == EINTR ? WOLFSSL_CBIO_ERR_WANT_READ : WOLFSSL_CBIO_ERR_GENERAL;
    return (int)r;
}

static int ws_recv_cb_ex(WOLFSSL *ssl, char *buf, int sz, void *ctx) {
    (void)ssl;
    struct ws_io_ctx *ic = ctx;
    if (ic->inject_bad) {
        static const unsigned char bad[22] = { 0x17, 0x03, 0x03, 0x00, 0x11, 0xaa };
        if (ic->inject_off >= sizeof bad) return WOLFSSL_CBIO_ERR_CONN_CLOSE;
        size_t avail = sizeof(bad) - ic->inject_off;
        size_t take = (size_t)sz < avail ? (size_t)sz : avail;
        memcpy(buf, bad + ic->inject_off, take);
        ic->inject_off += take;
        return (int)take;
    }
    return ws_recv_cb(ssl, buf, sz, &ic->fd);
}

static int ws_send_cb(WOLFSSL *ssl, char *buf, int sz, void *ctx) {
    (void)ssl;
    int fd = *(int *)ctx;
    ssize_t w = send(fd, buf, (size_t)sz, MSG_NOSIGNAL);
    if (w <= 0) return errno == EINTR ? WOLFSSL_CBIO_ERR_WANT_WRITE : WOLFSSL_CBIO_ERR_GENERAL;
    return (int)w;
}

static int ws_send_cb_ex(WOLFSSL *ssl, char *buf, int sz, void *ctx) {
    struct ws_io_ctx *ic = ctx;
    return ws_send_cb(ssl, buf, sz, &ic->fd);
}

static void *tls_srv_run(void *arg) {
    struct tls_srv *s = arg;
    WOLFSSL_CTX *ctx = wolfSSL_CTX_new(wolfTLSv1_3_server_method());
    if (!ctx) return NULL;
    wolfSSL_CTX_SetIORecv(ctx, ws_recv_cb_ex);
    wolfSSL_CTX_SetIOSend(ctx, ws_send_cb_ex);
    const unsigned char *cert = s->use_ip_cert ? g_ip_leaf : g_leaf;
    size_t cert_n = s->use_ip_cert ? g_ip_leaf_n : g_leaf_n;
    const unsigned char *key = s->use_ip_cert ? g_ip_key : g_key;
    size_t key_n = s->use_ip_cert ? g_ip_key_n : g_key_n;
    wolfSSL_CTX_use_certificate_buffer(ctx, cert, (long)cert_n, WOLFSSL_FILETYPE_ASN1);
    wolfSSL_CTX_use_PrivateKey_buffer(ctx, key, (long)key_n, WOLFSSL_FILETYPE_ASN1);
    for (int k = 0; k < s->accept_n; k++) {
        int fd = accept(s->lfd, NULL, NULL);
        if (fd < 0) break;
        struct ws_io_ctx ic = { .fd = fd, .inject_bad = 0 };
        WOLFSSL *ssl = wolfSSL_new(ctx);
        if (ssl) {
            wolfSSL_SetIOReadCtx(ssl, &ic);
            wolfSSL_SetIOWriteCtx(ssl, &ic);
            if (wolfSSL_accept(ssl) == WOLFSSL_SUCCESS) {
                char req[512];
                int r = wolfSSL_read(ssl, req, (int)sizeof(req) - 1);
                if (r > 0) {
                    static const char resp[] = "HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n";
                    (void)wolfSSL_write(ssl, resp, (int)sizeof(resp) - 1);
                    if (s->eof_mode == TM_NOTIFY) {
                        (void)wolfSSL_shutdown(ssl);
                    } else if (s->eof_mode == TM_MID_TRUNC) {
                        static const unsigned char part[6] = { 0x17, 0x03, 0x03, 0x00, 0x20, 0x55 };
                        (void)send(fd, part, sizeof part, MSG_NOSIGNAL);
                    } else if (s->eof_mode == TM_ALERT) {
                        ic.inject_bad = 1;
                        (void)wolfSSL_read(ssl, req, 16);
                    }
                }
            }
            wolfSSL_free(ssl);
        }
        close(fd);
    }
    wolfSSL_CTX_free(ctx);
    return NULL;
}

struct tt_srv {
    int lfd;
    uint16_t port;
    int rst_second;
    int accept_n;
    uint32_t init_win;
    size_t want_rx;
    pthread_t th;
};

static int ws_read_all(WOLFSSL *ssl, unsigned char *buf, size_t n) {
    size_t got = 0;
    while (got < n) {
        int r = wolfSSL_read(ssl, buf + got, (int)(n - got));
        if (r <= 0) return -1;
        got += (size_t)r;
    }
    return 0;
}

static void *tt_srv_run(void *arg) {
    struct tt_srv *s = arg;
    WOLFSSL_CTX *ctx = wolfSSL_CTX_new(wolfTLSv1_3_server_method());
    if (!ctx) return NULL;
    wolfSSL_CTX_SetIORecv(ctx, ws_recv_cb);
    wolfSSL_CTX_SetIOSend(ctx, ws_send_cb);
    wolfSSL_CTX_use_certificate_buffer(ctx, g_leaf, (long)g_leaf_n, WOLFSSL_FILETYPE_ASN1);
    wolfSSL_CTX_use_PrivateKey_buffer(ctx, g_key, (long)g_key_n, WOLFSSL_FILETYPE_ASN1);
    int acc = s->accept_n ? s->accept_n : 2;
    for (int k = 0; k < acc; k++) {
        int fd = accept(s->lfd, NULL, NULL);
        if (fd < 0) break;
        WOLFSSL *ssl = wolfSSL_new(ctx);
        if (ssl) {
            char alpn[] = "h2";
            wolfSSL_UseALPN(ssl, alpn, 2, WOLFSSL_ALPN_CONTINUE_ON_MISMATCH);
            wolfSSL_SetIOReadCtx(ssl, &fd);
            wolfSSL_SetIOWriteCtx(ssl, &fd);
            if (wolfSSL_accept(ssl) == WOLFSSL_SUCCESS) {
                unsigned char pre[24];
                if (ws_read_all(ssl, pre, 24) == 0 &&
                    !memcmp(pre, "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n", 24)) {
                    if (s->init_win) {
                        unsigned char srv_set[15] = {
                            0, 0, 6, FR_SETTINGS, 0, 0, 0, 0, 0,
                            0, 4,
                            (unsigned char)(s->init_win >> 24), (unsigned char)(s->init_win >> 16),
                            (unsigned char)(s->init_win >> 8), (unsigned char)s->init_win,
                        };
                        (void)wolfSSL_write(ssl, srv_set, sizeof srv_set);
                    } else {
                        static const unsigned char srv_set[9] = { 0, 0, 0, FR_SETTINGS, 0, 0, 0, 0, 0 };
                        (void)wolfSSL_write(ssl, srv_set, sizeof srv_set);
                    }
                    int replied = 0, sent_ok = 0;
                    size_t rx_total = 0;
                    for (;;) {
                        unsigned char fh[9], pay[4096];
                        if (ws_read_all(ssl, fh, 9) != 0) break;
                        size_t flen = ((size_t)fh[0] << 16) | ((size_t)fh[1] << 8) | fh[2];
                        uint8_t ftype = fh[3], fflags = fh[4];
                        uint32_t fsid = ((uint32_t)(fh[5] & 0x7f) << 24) | ((uint32_t)fh[6] << 16) |
                                        ((uint32_t)fh[7] << 8) | fh[8];
                        if (flen > sizeof pay || (flen && ws_read_all(ssl, pay, flen) != 0)) break;
                        if (ftype == FR_SETTINGS && !(fflags & FLAG_ACK)) {
                            static const unsigned char ack[9] = { 0, 0, 0, FR_SETTINGS, FLAG_ACK, 0, 0, 0, 0 };
                            (void)wolfSSL_write(ssl, ack, sizeof ack);
                        } else if (ftype == FR_HEADERS && fsid) {
                            unsigned char rh[10] = { 0, 0, 1, FR_HEADERS, FLAG_END_HEADERS,
                                                     (unsigned char)(fsid >> 24), (unsigned char)(fsid >> 16),
                                                     (unsigned char)(fsid >> 8), (unsigned char)fsid, 0x88 };
                            (void)wolfSSL_write(ssl, rh, sizeof rh);
                        } else if (ftype == FR_DATA && fsid && !replied) {
                            rx_total += flen;
                            if (s->want_rx && !sent_ok) {
                                sent_ok = 1;
                                unsigned char okf[13] = {
                                    0, 0, 4, FR_DATA, 0,
                                    (unsigned char)(fsid >> 24), (unsigned char)(fsid >> 16),
                                    (unsigned char)(fsid >> 8), (unsigned char)fsid,
                                    0, 0, 'O', 'K',
                                };
                                (void)wolfSSL_write(ssl, okf, sizeof okf);
                            }
                            if (s->want_rx && rx_total < s->want_rx) {
                                uint32_t inc = (uint32_t)(flen ? flen : 512);
                                unsigned char wu[26] = {
                                    0, 0, 4, FR_WINDOW_UPDATE, 0, 0, 0, 0, 0,
                                    (unsigned char)(inc >> 24), (unsigned char)(inc >> 16),
                                    (unsigned char)(inc >> 8), (unsigned char)inc,
                                    0, 0, 4, FR_WINDOW_UPDATE, 0,
                                    (unsigned char)(fsid >> 24), (unsigned char)(fsid >> 16),
                                    (unsigned char)(fsid >> 8), (unsigned char)fsid,
                                    (unsigned char)(inc >> 24), (unsigned char)(inc >> 16),
                                    (unsigned char)(inc >> 8), (unsigned char)inc,
                                };
                                (void)wolfSSL_write(ssl, wu, sizeof wu);
                                continue;
                            }
                            replied = 1;
                            if (k == 1 && s->rst_second) {
                                unsigned char rst[13] = { 0, 0, 4, FR_RST_STREAM, 0,
                                                          (unsigned char)(fsid >> 24), (unsigned char)(fsid >> 16),
                                                          (unsigned char)(fsid >> 8), (unsigned char)fsid,
                                                          0, 0, 0, 8 };
                                (void)wolfSSL_write(ssl, rst, sizeof rst);
                            } else {
                                static const char resp[] = "HTTP/1.1 204 No Content\r\n\r\n";
                                size_t rn = sizeof(resp) - 1;
                                unsigned char df[9 + sizeof resp];
                                df[0] = 0; df[1] = 0; df[2] = (unsigned char)rn;
                                df[3] = FR_DATA; df[4] = FLAG_END_STREAM;
                                df[5] = (unsigned char)(fsid >> 24); df[6] = (unsigned char)(fsid >> 16);
                                df[7] = (unsigned char)(fsid >> 8); df[8] = (unsigned char)fsid;
                                memcpy(df + 9, resp, rn);
                                (void)wolfSSL_write(ssl, df, (int)(9 + rn));
                            }
                            break;
                        }
                    }
                }
            }
            wolfSSL_free(ssl);
        }
        close(fd);
    }
    wolfSSL_CTX_free(ctx);
    return NULL;
}

static void test_tt_pstream(void) {
    struct tt_srv ts = { .lfd = -1, .rst_second = 1 };
    ts.lfd = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
    struct sockaddr_in a = { .sin_family = AF_INET };
    inet_pton(AF_INET, "127.0.0.1", &a.sin_addr);
    socklen_t al = sizeof a;
    int ok = bind(ts.lfd, (struct sockaddr *)&a, sizeof a) == 0 &&
             listen(ts.lfd, 4) == 0 &&
             getsockname(ts.lfd, (struct sockaddr *)&a, &al) == 0;
    check("tt_pstream: server starts", 1, ok);
    ts.port = ntohs(a.sin_port);
    pthread_create(&ts.th, NULL, tt_srv_run, &ts);

    struct vless_node n;
    memset(&n, 0, sizeof n);
    n.proto = VLESS_PROTO_TT;
    snprintf(n.name, sizeof n.name, "tt-ps");
    snprintf(n.host, sizeof n.host, "127.0.0.1");
    n.port = ts.port;
    snprintf(n.security, sizeof n.security, "tls");
    snprintf(n.sni, sizeof n.sni, "node.test");
    n.auth = "u:p";
    n.tt_ulen = 1;

    struct pstream *ps = NULL;
    char why[160] = "";
    int hs_ms = -1;
    uint64_t t0 = ms_now();
    int rc = pstream_open(&n, "example.com", 80, t0 + 5000ull * g_tx, NULL, NULL, &ps, &hs_ms, why, sizeof why);
    uint64_t open_dt = ms_now() - t0;
    uint64_t connect_dt = (hs_ms >= 0 && open_dt >= (uint64_t)hs_ms) ? open_dt - (uint64_t)hs_ms : 0;
    check("tt_pstream: open ok", 0, rc);
    check("tt_pstream: CONNECT wakes immediately", 1, hs_ms >= 0 && connect_dt < 150ull * g_tx);
    static const char req[] = "HEAD / HTTP/1.1\r\nHost: example.com\r\n\r\n";
    rc = pstream_write(ps, (const unsigned char *)req, sizeof(req) - 1, ms_now() + 5000ull * g_tx, NULL, NULL);
    check("tt_pstream: write ok", 0, rc);
    unsigned char buf[256];
    size_t got = 0, total = 0;
    while ((rc = pstream_read(ps, buf + total, sizeof(buf) - 1 - total, &got, ms_now() + 5000ull * g_tx, NULL, NULL)) == 0 && got > 0)
        total += got;
    buf[total] = 0;
    pstream_close(ps);
    check("tt_pstream: clean END_STREAM EOF", 0, rc);
    check("tt_pstream: got 204 response", 1, strstr((char *)buf, "204 No Content") != NULL);

    rc = pstream_open(&n, "example.com", 80, ms_now() + 5000ull * g_tx, NULL, NULL, &ps, NULL, why, sizeof why);
    check("tt_pstream rst: open ok", 0, rc);
    (void)pstream_write(ps, (const unsigned char *)req, sizeof(req) - 1, ms_now() + 5000ull * g_tx, NULL, NULL);
    rc = pstream_read(ps, buf, sizeof buf, &got, ms_now() + 5000ull * g_tx, NULL, NULL);
    pstream_close(ps);
    check("tt_pstream rst: RST_STREAM returns error not EOF", 1, rc < 0);

    pthread_join(ts.th, NULL);
    close(ts.lfd);

    /* VLESS xhttp stream-one with a peer H2 window smaller than 8192 exercises room clamping + H2_EWINDOW wait. */
    struct tt_srv xs = { .lfd = -1, .accept_n = 1, .init_win = 512, .want_rx = 34 + 10 + 2048 };
    xs.lfd = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
    memset(&a, 0, sizeof a);
    a.sin_family = AF_INET;
    inet_pton(AF_INET, "127.0.0.1", &a.sin_addr);
    al = sizeof a;
    ok = bind(xs.lfd, (struct sockaddr *)&a, sizeof a) == 0 &&
         listen(xs.lfd, 4) == 0 &&
         getsockname(xs.lfd, (struct sockaddr *)&a, &al) == 0;
    check("vless xhttp small-win: server starts", 1, ok);
    xs.port = ntohs(a.sin_port);
    pthread_create(&xs.th, NULL, tt_srv_run, &xs);

    struct vless_node xn;
    memset(&xn, 0, sizeof xn);
    xn.proto = VLESS_PROTO_VLESS;
    snprintf(xn.name, sizeof xn.name, "vless-xh");
    snprintf(xn.host, sizeof xn.host, "127.0.0.1");
    xn.port = xs.port;
    snprintf(xn.uuid, sizeof xn.uuid, "11111111-1111-1111-1111-111111111111");
    snprintf(xn.type, sizeof xn.type, "xhttp");
    snprintf(xn.mode, sizeof xn.mode, "stream-one");
    snprintf(xn.path, sizeof xn.path, "/");
    snprintf(xn.security, sizeof xn.security, "tls");
    snprintf(xn.sni, sizeof xn.sni, "node.test");

    ps = NULL;
    rc = pstream_open(&xn, "example.com", 80, ms_now() + 5000ull * g_tx, NULL, NULL, &ps, NULL, why, sizeof why);
    check("vless xhttp small-win: open ok", 0, rc);
    if (rc == 0) {
        /* Prime one small round-trip so the client processes peer SETTINGS(INITIAL_WINDOW_SIZE=512). */
        rc = pstream_write(ps, (const unsigned char *)"0123456789", 10, ms_now() + 5000ull * g_tx, NULL, NULL);
        total = 0;
        while (rc == 0 && total < 2) {
            rc = pstream_read(ps, buf + total, 2 - total, &got, ms_now() + 5000ull * g_tx, NULL, NULL);
            if (got == 0) break;
            total += got;
        }
        check("vless xhttp small-win: peer SETTINGS synced", 1, rc == 0 && total == 2 && !memcmp(buf, "OK", 2));
        unsigned char big[2048];
        memset(big, 'A', sizeof big);
        rc = pstream_write(ps, big, sizeof big, ms_now() + 5000ull * g_tx, NULL, NULL);
        check("vless xhttp small-win: 2 KiB write succeeds across 512B H2 window", 0, rc);
        total = 0;
        while ((rc = pstream_read(ps, buf + total, sizeof(buf) - 1 - total, &got, ms_now() + 5000ull * g_tx, NULL, NULL)) == 0 && got > 0)
            total += got;
        buf[total] = 0;
        pstream_close(ps);
        check("vless xhttp small-win: clean EOF and 204 response", 1,
              rc == 0 && strstr((char *)buf, "204 No Content") != NULL);
    }
    pthread_join(xs.th, NULL);
    close(xs.lfd);
}

static void test_https_urlcheck(void) {
    struct tls_srv ts = { .lfd = -1, .accept_n = 3 };
    ts.lfd = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
    struct sockaddr_in a = { .sin_family = AF_INET };
    inet_pton(AF_INET, "127.0.0.1", &a.sin_addr);
    socklen_t al = sizeof a;
    int ok = bind(ts.lfd, (struct sockaddr *)&a, sizeof a) == 0 &&
             listen(ts.lfd, 4) == 0 &&
             getsockname(ts.lfd, (struct sockaddr *)&a, &al) == 0;
    check("https tls_srv: starts", 1, ok);
    ts.port = ntohs(a.sin_port);
    pthread_create(&ts.th, NULL, tls_srv_run, &ts);

    struct pstream *raw = psloop_dial(ts.port), *tls = NULL;
    char why[128] = "";
    uint64_t dl = ms_now() + 5000ull * g_tx;
    int rc = pstream_tls_wrap(raw, "node.test", dl, NULL, NULL, &tls, why, sizeof why);
    check("pstream_tls_wrap: verifies node.test against CA", 0, rc);
    if (rc == 0) {
        struct url_parts u;
        struct status_spec sp;
        urlcheck_parse("https://node.test/generate_204", &u, why, sizeof why);
        status_spec_parse("204", &sp);
        int ttfb = -1;
        rc = urlcheck_http_probe(tls, &u, &sp, dl, NULL, NULL, &ttfb, why, sizeof why);
        check("pstream_tls_wrap: HTTPS HEAD 204 succeeds", 0, rc);
        check("  ttfb >= 1 ms", 1, ttfb >= 1);
        pstream_close(tls);
    }

    raw = psloop_dial(ts.port);
    tls = NULL;
    rc = pstream_tls_wrap(raw, "other.test", ms_now() + 5000ull * g_tx, NULL, NULL, &tls, why, sizeof why);
    check("pstream_tls_wrap: wrong hostname rejected strictly", 1, rc != 0 && tls == NULL);

    vless_set_insecure(1);
    raw = psloop_dial(ts.port);
    tls = NULL;
    rc = pstream_tls_wrap(raw, "other.test", ms_now() + 5000ull * g_tx, NULL, NULL, &tls, why, sizeof why);
    vless_set_insecure(0);
    check("pstream_tls_wrap: --insecure accepts mismatched hostname", 0, rc);
    pstream_close(tls);

    pthread_join(ts.th, NULL);
    close(ts.lfd);

    check("pstream_tls_wrap: Chrome cert_algs advertises Brotli", 1,
          (reality_cert_algs(REALITY_FP_CHROME) & (1u << 2)) != 0);

    struct https_vsrv hs1 = { .lfd = -1, .accept_n = 2, .status_2 = 204, .delay2_ms = 35 };
    hs1.lfd = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
    memset(&a, 0, sizeof a);
    a.sin_family = AF_INET;
    inet_pton(AF_INET, "127.0.0.1", &a.sin_addr);
    al = sizeof a;
    ok = bind(hs1.lfd, (struct sockaddr *)&a, sizeof a) == 0 &&
         listen(hs1.lfd, 8) == 0 &&
         getsockname(hs1.lfd, (struct sockaddr *)&a, &al) == 0;
    check("multi-url vsrv 1: starts", 1, ok);
    hs1.port = ntohs(a.sin_port);
    pthread_create(&hs1.th, NULL, https_vsrv_run, &hs1);

    struct vless_node vn;
    vless_node_plain(&vn, hs1.port);
    struct url_parts urls[2];
    struct status_spec sp;
    urlcheck_parse("http://a.test/1", &urls[0], why, sizeof why);
    urlcheck_parse("http://b.test/2", &urls[1], why, sizeof why);
    status_spec_parse("204", &sp);
    int hms = -1, ttfb = -1;
    rc = urlcheck_node(&vn, urls, 2, &sp, 5 * (int)g_tx, NULL, NULL, &hms, &ttfb, why, sizeof why);
    check("urlcheck_node: 2 URLs pass with max(ttfb)", 0, rc);
    check("  ttfb reflects slower 2nd URL (>= 25ms)", 1, ttfb >= 25);
    pthread_join(hs1.th, NULL);
    close(hs1.lfd);

    struct https_vsrv hs2 = { .lfd = -1, .accept_n = 2, .status_2 = 403, .delay2_ms = 0 };
    hs2.lfd = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
    memset(&a, 0, sizeof a);
    a.sin_family = AF_INET;
    inet_pton(AF_INET, "127.0.0.1", &a.sin_addr);
    al = sizeof a;
    ok = bind(hs2.lfd, (struct sockaddr *)&a, sizeof a) == 0 &&
         listen(hs2.lfd, 8) == 0 &&
         getsockname(hs2.lfd, (struct sockaddr *)&a, &al) == 0;
    check("multi-url vsrv 2: starts", 1, ok);
    hs2.port = ntohs(a.sin_port);
    pthread_create(&hs2.th, NULL, https_vsrv_run, &hs2);

    vless_node_plain(&vn, hs2.port);
    rc = urlcheck_node(&vn, urls, 2, &sp, 5 * (int)g_tx, NULL, NULL, &hms, &ttfb, why, sizeof why);
    check("urlcheck_node: 2nd URL status 403 fails check", 1, rc != 0);
    pthread_join(hs2.th, NULL);
    close(hs2.lfd);
}

static int decoy_ps_write(struct pstream *s, const unsigned char *buf, size_t n,
                          uint64_t dl_ms, pstream_stop_fn stop, void *ud) {
    (void)s; (void)buf; (void)n; (void)dl_ms; (void)stop; (void)ud;
    return 0;
}

static int decoy_ps_read(struct pstream *s, unsigned char *buf, size_t cap, size_t *got,
                         uint64_t dl_ms, pstream_stop_fn stop, void *ud) {
    (void)s; (void)buf; (void)cap; (void)dl_ms; (void)stop; (void)ud;
    *got = 0;
    ck_set(CK_DECOY, NULL);
    return VLESS_CONN_EREJECTED;
}

static void decoy_ps_close(struct pstream *s) { free(s); }

static const struct pstream_ops g_decoy_ps_ops = {
    .write = decoy_ps_write,
    .read = decoy_ps_read,
    .close = decoy_ps_close,
};

static int tls_srv_start(struct tls_srv *ts, int accept_n, int use_ip_cert, enum tls_eof_mode mode) {
    memset(ts, 0, sizeof *ts);
    ts->lfd = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
    ts->accept_n = accept_n;
    ts->use_ip_cert = use_ip_cert;
    ts->eof_mode = mode;
    struct sockaddr_in a = { .sin_family = AF_INET };
    inet_pton(AF_INET, "127.0.0.1", &a.sin_addr);
    socklen_t al = sizeof a;
    if (bind(ts->lfd, (struct sockaddr *)&a, sizeof a) != 0 ||
        listen(ts->lfd, 8) != 0 ||
        getsockname(ts->lfd, (struct sockaddr *)&a, &al) != 0) {
        close(ts->lfd);
        return -1;
    }
    ts->port = ntohs(a.sin_port);
    return pthread_create(&ts->th, NULL, tls_srv_run, ts);
}

static void tls_srv_stop(struct tls_srv *ts) {
    pthread_join(ts->th, NULL);
    close(ts->lfd);
}

static void test_https_eof_and_ip(void) {
    static const char req[] = "HEAD / HTTP/1.1\r\nHost: node.test\r\nConnection: close\r\n\r\n";
    unsigned char buf[256];
    char why[128] = "";
    size_t got = 0, total = 0;
    uint64_t dl;

    /* 1. TLS13_ENOTIFY (explicit close_notify) -> clean EOF. */
    struct tls_srv ts;
    check("tls eof notify: starts", 0, tls_srv_start(&ts, 1, 0, TM_NOTIFY));
    struct pstream *tls = NULL;
    dl = ms_now() + 5000ull * g_tx;
    int rc = pstream_tls_wrap(psloop_dial(ts.port), "node.test", dl, NULL, NULL, &tls, why, sizeof why);
    check("tls eof notify: wrap ok", 0, rc);
    if (rc == 0) {
        rc = pstream_write(tls, (const unsigned char *)req, sizeof(req) - 1, dl, NULL, NULL);
        total = 0;
        while (rc == 0 && (rc = pstream_read(tls, buf + total, sizeof(buf) - 1 - total, &got, dl, NULL, NULL)) == 0 && got > 0)
            total += got;
        pstream_close(tls);
        check("tls eof notify: clean EOF after 204", 1, rc == 0 && total > 10);
    }
    tls_srv_stop(&ts);

    /* 2. Record-boundary TCP EOF without close_notify -> clean EOF. */
    check("tls eof raw: starts", 0, tls_srv_start(&ts, 1, 0, TM_RAW_EOF));
    tls = NULL;
    dl = ms_now() + 5000ull * g_tx;
    rc = pstream_tls_wrap(psloop_dial(ts.port), "node.test", dl, NULL, NULL, &tls, why, sizeof why);
    check("tls eof raw: wrap ok", 0, rc);
    if (rc == 0) {
        rc = pstream_write(tls, (const unsigned char *)req, sizeof(req) - 1, dl, NULL, NULL);
        total = 0;
        while (rc == 0 && (rc = pstream_read(tls, buf + total, sizeof(buf) - 1 - total, &got, dl, NULL, NULL)) == 0 && got > 0)
            total += got;
        pstream_close(tls);
        check("tls eof raw: clean EOF on record boundary", 1, rc == 0 && total > 10);
    }
    tls_srv_stop(&ts);

    /* 3. Mid-record truncation (saw_eof=1, tls13_buffered>0) -> hard error. */
    check("tls mid trunc: starts", 0, tls_srv_start(&ts, 1, 0, TM_MID_TRUNC));
    tls = NULL;
    dl = ms_now() + 5000ull * g_tx;
    rc = pstream_tls_wrap(psloop_dial(ts.port), "node.test", dl, NULL, NULL, &tls, why, sizeof why);
    check("tls mid trunc: wrap ok", 0, rc);
    if (rc == 0) {
        rc = pstream_write(tls, (const unsigned char *)req, sizeof(req) - 1, dl, NULL, NULL);
        total = 0;
        while (rc == 0 && (rc = pstream_read(tls, buf + total, sizeof(buf) - 1 - total, &got, dl, NULL, NULL)) == 0 && got > 0)
            total += got;
        pstream_close(tls);
        check("tls mid trunc: rejected as error (not EOF)", 1, rc < 0 && total > 10);
    }
    tls_srv_stop(&ts);

    /* 4. Encrypted fatal TLS alert (saw_eof=0) -> hard error. */
    check("tls fatal alert: starts", 0, tls_srv_start(&ts, 1, 0, TM_ALERT));
    tls = NULL;
    dl = ms_now() + 5000ull * g_tx;
    rc = pstream_tls_wrap(psloop_dial(ts.port), "node.test", dl, NULL, NULL, &tls, why, sizeof why);
    check("tls fatal alert: wrap ok", 0, rc);
    if (rc == 0) {
        rc = pstream_write(tls, (const unsigned char *)req, sizeof(req) - 1, dl, NULL, NULL);
        total = 0;
        while (rc == 0 && (rc = pstream_read(tls, buf + total, sizeof(buf) - 1 - total, &got, dl, NULL, NULL)) == 0 && got > 0)
            total += got;
        pstream_close(tls);
        check("tls fatal alert: rejected as error (not EOF)", 1, rc < 0 && total > 10);
    }
    tls_srv_stop(&ts);

    /* 5. IP-literal auth.host verified strictly with IP SAN and empty SNI. */
    check("tls ip literal: starts", 0, tls_srv_start(&ts, 1, 1, TM_NOTIFY));
    tls = NULL;
    dl = ms_now() + 5000ull * g_tx;
    rc = pstream_tls_wrap(psloop_dial(ts.port), "127.0.0.1", dl, NULL, NULL, &tls, why, sizeof why);
    check("tls ip literal: strict cert check passes for 127.0.0.1", 0, rc);
    if (rc == 0) pstream_close(tls);
    tls_srv_stop(&ts);

    /* 6. Proxy-layer CK_DECOY emitted during handshake is preserved by pstream_tls_wrap. */
    struct pstream *dps = calloc(1, sizeof *dps);
    dps->ops = &g_decoy_ps_ops;
    ck_clear();
    tls = NULL;
    rc = pstream_tls_wrap(dps, "node.test", ms_now() + 5000ull * g_tx, NULL, NULL, &tls, why, sizeof why);
    struct ck dck;
    ck_get(&dck);
    check("tls wrap ck preserve: handshake fails", 1, rc < 0 && tls == NULL);
    check("tls wrap ck preserve: CK_DECOY not overwritten", CK_DECOY, dck.code);
}

int main(void) {
    signal(SIGPIPE, SIG_IGN);
    const char *tx = getenv("QC_TEST_TIME_X");
    if (tx && atoi(tx) > 0) {
        int v = atoi(tx);
        g_tx = (unsigned)(v > 16 ? 16 : v);
    }
    const char *nb = getenv("QC_TEST_NO_BATCH");
    g_nb = nb && !strcmp(nb, "1");
    hy2_no_batch = g_nb;
    g_pat = malloc(G_PAT_N);
    if (!g_pat) return 1;
    for (size_t i = 0; i < G_PAT_N; i++) g_pat[i] = (uint8_t)(i * 31 + 7);
    if (certs_make() != 0) { free(g_pat); fprintf(stderr, "certs_make failed\n"); return 1; }
    test_vless_pstream();
    test_hy2_pstream_3mib();
    test_tt_pstream();
    test_tls13_io_hooks();
    test_https_urlcheck();
    test_https_eof_and_ip();
    if (g_roots[0]) unlink(g_roots);
    free(g_pat);
    return unit_done("pstreammatch");
}
