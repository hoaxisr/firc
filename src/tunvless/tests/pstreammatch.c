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

#include "quic.h"
#include "hy2conn.h"
#include "hy2node.h"
#include "hy2check.h"
#include "client.h"
#include "ckcode.h"
#include "pstream.h"
#include "tls13.h"
#include "reality.h"
#include "roots.h"
#include "scrypto.h"
#include "certgen.h"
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
static char g_roots[64];

static int certs_make(void) {
    struct tcg_key *ck = tcg_key_new(), *lk = tcg_key_new();
    if (!ck || !lk) { tcg_key_free(ck); tcg_key_free(lk); return -1; }
    char pem[4096];
    int ok = tcg_issue(ck, "ps-ca", NULL, 1, NULL, NULL, 0, g_ca, sizeof g_ca, &g_ca_n) == 0 &&
             tcg_issue(lk, "node.test", NULL, 0, ck, g_ca, g_ca_n, g_leaf, sizeof g_leaf, &g_leaf_n) == 0 &&
             tcg_key_der(lk, g_key, sizeof g_key, &g_key_n) == 0 &&
             tcg_der_to_pem(g_ca, g_ca_n, pem, sizeof pem) == 0;
    tcg_key_free(ck);
    tcg_key_free(lk);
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

enum vmode { VM_OK, VM_SPLIT_HDR, VM_REJECT };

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
    unsigned char buf[1024];
    size_t n = 0;
    while (n < sizeof buf) {
        ssize_t r = read(fd, buf + n, sizeof buf - n);
        if (r <= 0) break;
        n += (size_t)r;
        if (memmem(buf, n, "\r\n\r\n", 4)) break;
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
    struct ck ck;
    ck_get(&ck);
    check("vless reject plain: CK_OTHER (not CK_DECOY)", CK_OTHER, ck.code);

    rc = pstream_open(&n, "example.test", 80, ms_now() + 3000ull * g_tx, stop_always, NULL, &ps, NULL, why, sizeof why);
    check("vless cancel: PSTREAM_ECANCEL", PSTREAM_ECANCEL, rc);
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
    struct ck ck;
    ck_get(&ck);
    check("hy2 refuse: CK_TARGET_UNREACHABLE", CK_TARGET_UNREACHABLE, ck.code);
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
    test_tls13_io_hooks();
    if (g_roots[0]) unlink(g_roots);
    free(g_pat);
    return unit_done("pstreammatch");
}
