#define _GNU_SOURCE
#include <errno.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <unistd.h>

#include <wolfssl/wolfcrypt/settings.h>
#include <wolfssl/ssl.h>

#include "certgen.h"
#include "reality.h"
#include "svcurl.h"
#include "tls13.h"
#include "unit.h"

#define SVC_HOST "svc.example"

static unsigned char g_leaf[2048], g_key[512];
static size_t g_leaf_n, g_key_n;
static char g_roots[4096];
static long g_wr_after;

static int fixture(void) {
    struct tcg_key *rk = tcg_key_new(), *lk = tcg_key_new();
    unsigned char root[2048];
    size_t root_n = 0;
    static char pem[4096];
    int rc = -1;
    if (!rk || !lk) goto out;
    if (tcg_issue(rk, "tlsio root", NULL, 1, NULL, NULL, 0, root, sizeof root, &root_n) != 0) goto out;
    if (tcg_issue(lk, SVC_HOST, NULL, 0, rk, root, root_n, g_leaf, sizeof g_leaf, &g_leaf_n) != 0) goto out;
    if (tcg_key_der(lk, g_key, sizeof g_key, &g_key_n) != 0) goto out;
    if (tcg_der_to_pem(root, root_n, pem, sizeof pem) != 0) goto out;
    const char *dir = getenv("TMPDIR");
    if ((size_t)snprintf(g_roots, sizeof g_roots, "%s/tlsiomatch-XXXXXX", dir && dir[0] ? dir : "/tmp") >= sizeof g_roots)
        goto out;
    int fd = mkstemp(g_roots);
    if (fd < 0) goto out;
    size_t n = strlen(pem);
    rc = write(fd, pem, n) == (ssize_t)n ? 0 : -1;
    close(fd);
    if (rc != 0) unlink(g_roots);
out:
    tcg_key_free(rk);
    tcg_key_free(lk);
    return rc;
}

static int sv_recv(WOLFSSL *s, char *b, int n, void *u) {
    (void)s;
    ssize_t r = read(*(int *)u, b, (size_t)n);
    if (r > 0) return (int)r;
    if (r == 0) return WOLFSSL_CBIO_ERR_CONN_CLOSE;
    return errno == EINTR ? WOLFSSL_CBIO_ERR_ISR : WOLFSSL_CBIO_ERR_GENERAL;
}

static int sv_send(WOLFSSL *s, char *b, int n, void *u) {
    (void)s;
    ssize_t w = send(*(int *)u, b, (size_t)n, MSG_NOSIGNAL);
    if (w > 0) return (int)w;
    return errno == EINTR ? WOLFSSL_CBIO_ERR_ISR : WOLFSSL_CBIO_ERR_CONN_CLOSE;
}

struct server {
    int fd;
    int accepted;
    char req[256];
};

static void *serve(void *arg) {
    struct server *s = arg;
    WOLFSSL_CTX *ctx = wolfSSL_CTX_new(wolfTLSv1_3_server_method());
    WOLFSSL *ssl = NULL;
    if (!ctx) goto out;
    if (wolfSSL_CTX_use_certificate_buffer(ctx, g_leaf, (long)g_leaf_n, WOLFSSL_FILETYPE_ASN1) != WOLFSSL_SUCCESS ||
        wolfSSL_CTX_use_PrivateKey_buffer(ctx, g_key, (long)g_key_n, WOLFSSL_FILETYPE_ASN1) != WOLFSSL_SUCCESS)
        goto out;
    wolfSSL_CTX_SetIORecv(ctx, sv_recv);
    wolfSSL_CTX_SetIOSend(ctx, sv_send);
    if (!(ssl = wolfSSL_new(ctx))) goto out;
    wolfSSL_SetIOReadCtx(ssl, &s->fd);
    wolfSSL_SetIOWriteCtx(ssl, &s->fd);
    if (wolfSSL_accept(ssl) != WOLFSSL_SUCCESS) goto out;
    s->accepted = 1;
    size_t got = 0;
    while (got + 1 < sizeof s->req && !strstr(s->req, "\r\n\r\n")) {
        int r = wolfSSL_read(ssl, s->req + got, (int)(sizeof s->req - 1 - got));
        if (r <= 0) goto out;
        got += (size_t)r;
        s->req[got] = 0;
    }
    const char *ans = "HTTP/1.1 403 X\r\n\r\n";
    wolfSSL_write(ssl, ans, (int)strlen(ans));
out:
    wolfSSL_free(ssl);
    wolfSSL_CTX_free(ctx);
    close(s->fd);
    return NULL;
}

static long fd_rd(void *u, unsigned char *b, size_t cap) {
    for (;;) {
        ssize_t r = read(*(int *)u, b, cap);
        if (r >= 0) return (long)r;
        if (errno == EINTR) continue;
        return errno == EAGAIN || errno == EWOULDBLOCK ? -2 : -1;
    }
}

static long fd_wr(void *u, const unsigned char *b, size_t n) {
    for (;;) {
        ssize_t w = send(*(int *)u, b, n, MSG_NOSIGNAL);
        if (w >= 0) return (long)w;
        if (errno != EINTR) return -1;
    }
}

static int send_hello(const struct tls13_io *io, const unsigned char *h, size_t n) {
    for (size_t o = 0; o < n;) {
        long w = io->wr(io->u, h + o, n - o);
        if (w <= 0) return -1;
        o += (size_t)w;
    }
    return 0;
}

struct run {
    int hs;
    int status;
    int parsed;
    int accepted;
    int wrc;
    char req[256];
};

static long fixed_wr(void *u, const unsigned char *b, size_t n) {
    (void)u; (void)b; (void)n;
    return g_wr_after;
}

static void run_case(const char *host, struct run *out) {
    memset(out, 0, sizeof *out);
    out->hs = 1;
    int sv[2];
    if (socketpair(AF_UNIX, SOCK_STREAM, 0, sv) != 0) return;
    struct timeval tv = { 5, 0 };
    setsockopt(sv[0], SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);
    setsockopt(sv[1], SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);
    struct server s = { .fd = sv[1] };
    pthread_t th;
    if (pthread_create(&th, NULL, serve, &s) != 0) { close(sv[0]); close(sv[1]); return; }

    int cfd = sv[0];
    struct tls13_io io = { .rd = fd_rd, .wr = fd_wr, .u = &cfd };
    struct reality_cfg cfg = { .sni = SVC_HOST, .plain = 1 };
    struct reality_state rst;
    static unsigned char hello[4096];
    size_t hello_n = 0;
    struct tls13 *t = calloc(1, sizeof *t);
    if (t && reality_build_hello(&cfg, &rst, hello, sizeof hello, &hello_n) == 0 &&
        send_hello(&io, hello, hello_n) == 0) {
        struct tls13_auth auth = { .host = host, .roots = g_roots,
                                   .cert_algs = reality_cert_algs(reality_fp_of(NULL)) };
        out->hs = tls13_handshake_io(t, &io, hello, hello_n, rst.priv, &auth);
        if (out->hs == 0) {
            const char *req = "GET / HTTP/1.1\r\nHost: " SVC_HOST "\r\nConnection: close\r\n\r\n";
            if (g_wr_after) io.wr = fixed_wr;
            out->wrc = tls13_write(t, (const unsigned char *)req, strlen(req));
            if (out->wrc == 0) {
                unsigned char acc[512];
                size_t acc_n = 0;
                for (int i = 0; i < 64 && out->parsed == 0; i++) {
                    size_t got = 0;
                    if (tls13_read(t, acc + acc_n, sizeof acc - acc_n, &got) != 0) break;
                    acc_n += got;
                    out->parsed = svc_status(acc, acc_n, &out->status);
                }
            }
        }
        tls13_free(t);
    }
    free(t);
    shutdown(cfd, SHUT_RDWR);
    pthread_join(th, NULL);
    close(cfd);
    out->accepted = s.accepted;
    memcpy(out->req, s.req, sizeof out->req);
}

static void tls_io_handshake_and_get(void) {
    struct run r;
    run_case(SVC_HOST, &r);
    check("io: handshake succeeds", 0, r.hs);
    check("io: server accepted", 1, r.accepted);
    check("io: server saw the GET", 1, strncmp(r.req, "GET / HTTP/1.1\r\n", 16) == 0);
    check("io: status line parsed", 1, r.parsed);
    check("io: status is 403", 403, r.status);
}

static void tls_io_wrong_host_refused(void) {
    struct run r;
    run_case("other.example", &r);
    check("io: wrong host is a cert error", TLS13_ECERT, r.hs);
    check("io: nothing parsed on a wrong host", 0, r.parsed);
}

static void tls_io_write_codes(void) {
    struct run r;
    g_wr_after = -2;
    run_case(SVC_HOST, &r);
    check("io: handshake before a stalled write", 0, r.hs);
    check("io: write -2 is a timeout", TLS13_ETIMEOUT, r.wrc);
    g_wr_after = -1;
    run_case(SVC_HOST, &r);
    check("io: write -1 is an I/O error", TLS13_EIO, r.wrc);
    g_wr_after = 0;
}

static long silent_rd(void *u, unsigned char *b, size_t cap) {
    (void)u; (void)b; (void)cap;
    return -2;
}

static long closed_rd(void *u, unsigned char *b, size_t cap) {
    (void)u; (void)b; (void)cap;
    return 0;
}

static long broken_rd(void *u, unsigned char *b, size_t cap) {
    (void)u; (void)b; (void)cap;
    return -1;
}

static void tls_io_read_codes(void) {
    struct reality_cfg cfg = { .sni = SVC_HOST, .plain = 1 };
    struct reality_state rst;
    static unsigned char hello[4096];
    size_t hello_n = 0;
    check("codes: hello built", 0, reality_build_hello(&cfg, &rst, hello, sizeof hello, &hello_n));
    struct tls13_auth auth = { .host = SVC_HOST, .roots = g_roots };
    struct tls13 *t = calloc(1, sizeof *t);
    if (!t) return;
    struct tls13_io io = { .rd = silent_rd, .wr = fd_wr, .u = NULL };
    check("codes: -2 is a timeout", TLS13_ETIMEOUT, tls13_handshake_io(t, &io, hello, hello_n, rst.priv, &auth));
    tls13_free(t);
    io.rd = closed_rd;
    check("codes: 0 is closed", TLS13_ECLOSED, tls13_handshake_io(t, &io, hello, hello_n, rst.priv, &auth));
    tls13_free(t);
    io.rd = broken_rd;
    check("codes: -1 is an I/O error", TLS13_EIO, tls13_handshake_io(t, &io, hello, hello_n, rst.priv, &auth));
    tls13_free(t);
    struct tls13_auth empty = { .host = "" };
    check("codes: an empty host is refused", TLS13_ECERT, tls13_handshake_io(t, &io, hello, hello_n, rst.priv, &empty));
    tls13_free(t);
    free(t);
}

int main(void) {
    wolfSSL_Init();
    if (fixture() != 0) {
        check("fixture", 0, -1);
        return unit_done("tlsiomatch");
    }
    tls_io_handshake_and_get();
    tls_io_wrong_host_refused();
    tls_io_read_codes();
    tls_io_write_codes();
    unlink(g_roots);
    wolfSSL_Cleanup();
    return unit_done("tlsiomatch");
}
